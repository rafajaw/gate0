use crate::backend::probe_backend;
use crate::config::Config;
use crate::crypto::{SymmetricKey, load_master_key};
use crate::extension::{Extension, ExtensionRequest};
use crate::http::{ApiError, ResponseBody, respond_bytes, respond_json};
use crate::manifest::{ExecutorKeyEntry, LoadedManifest, Manifest, is_same_owner};
use crate::store::{AcceptedPolicyFile, Account, Database, PolicyFileCommit};
use crate::util::{compute_sha256, encode_base64, read_unix_milliseconds};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, broadcast};

const EVENT_CHANNEL_CAPACITY: usize = 1024;
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const PANEL_HTML: &str = include_str!("panel.html");
const LLMS_TXT: &str = include_str!("../../llms.txt");
const SERVICE_WORKER_JS: &str = include_str!("sw.js");
const WEB_MANIFEST: &str = include_str!("manifest.webmanifest");
const ICON_SVG: &str = include_str!("icon.svg");
// The Ledger module: Ledger's client and its dependencies, bundled offline from the vendored packages by
// ops/ledger/build.sh. The panel fetches and runs it only when an operator picks the Ledger.
const LEDGER_SIGNER_JS: &str = include_str!("ledger-signer.js");

#[derive(Clone, Debug)]
pub struct LiveEvent {
    pub account_id: i64,
    pub event_name: &'static str,
    pub data: Value,
}

pub struct AppState {
    pub config: Config,
    pub database: Database,
    pub master_key: Option<SymmetricKey>,
    pub extension: Arc<dyn Extension>,
    pub inference_slots: Arc<Semaphore>,
    // A hash-based signature costs a fraction of a CPU-second, so only one per core runs at once and the rest wait their
    // turn instead of starving every other request.
    pub signing_slots: Semaphore,
    pub events: broadcast::Sender<LiveEvent>,
    pub scorings_in_flight: Mutex<HashMap<i64, usize>>,
    pub last_poll_ms: Mutex<HashMap<i64, i64>>,
    pub last_alert_ms: Mutex<HashMap<i64, i64>>,
    // A waiting action's request holds a notification here. An operator decision, or the sweeper's timeout denial, wakes
    // it. One server process holds the waiters; a multi-replica server needs LISTEN/NOTIFY.
    pub pending_notifications: Mutex<HashMap<i64, Arc<Notify>>>,
    // The verified signed policy file: the account's only source of truth. The last-known-good config stays here if a
    // reload fails. It is None only while create-account bootstraps an account, before any file can be signed.
    pub manifest: RwLock<Option<Arc<LoadedManifest>>>,
    // One policy reload at a time: accepting a file, syncing its executor keys and swapping it in are not interleaved.
    pub policy_reload: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn emit(&self, account_id: i64, event_name: &'static str, data: Value) {
        let _no_listeners_is_fine = self.events.send(LiveEvent {
            account_id,
            event_name,
            data,
        });
    }
}

// *SECURITY*  -  The panel shows attacker-written text; the policy allows only two scripts, each pinned by its hash, and no
// other origin: the panel's own inline script, and the Ledger module, which the panel runs inline only when an operator
// picks the Ledger. Any other bytes, from gate0 or elsewhere, are refused by the browser.
fn respond_panel() -> Response<ResponseBody> {
    static CONTENT_SECURITY_POLICY: OnceLock<String> = OnceLock::new();
    let policy = CONTENT_SECURITY_POLICY.get_or_init(|| {
        let script = PANEL_HTML.split("<script>").nth(1).and_then(|rest| rest.split("</script>").next()).expect("the panel has one inline script");
        let panel_hash = encode_base64(&compute_sha256(script.as_bytes()));
        let ledger_hash = encode_base64(&compute_sha256(LEDGER_SIGNER_JS.as_bytes()));
        format!("default-src 'none'; script-src 'sha256-{panel_hash}' 'sha256-{ledger_hash}'; style-src 'unsafe-inline'; connect-src 'self'; img-src data: 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    });
    let mut response = respond_bytes(
        200,
        "text/html; charset=utf-8",
        Bytes::from_static(PANEL_HTML.as_bytes()),
    );
    response.headers_mut().insert(
        "Content-Security-Policy",
        policy.parse().expect("the policy is a valid header value"),
    );
    response.headers_mut().insert(
        "Referrer-Policy",
        "no-referrer".parse().expect("a valid header value"),
    );
    response
}

// The module is served as plain text to the panel's fetch; it runs only as the inline script whose hash the CSP pins.
fn respond_ledger_module() -> Response<ResponseBody> {
    let mut response = respond_bytes(
        200,
        "text/javascript; charset=utf-8",
        Bytes::from_static(LEDGER_SIGNER_JS.as_bytes()),
    );
    response.headers_mut().insert(
        "X-Content-Type-Options",
        "nosniff".parse().expect("a valid header value"),
    );
    response
}

pub async fn build_state(
    config: Config,
    extension: Arc<dyn Extension>,
) -> Result<Arc<AppState>, String> {
    let database_url = std::env::var(&config.database_url_env).map_err(|_| {
        format!(
            "set {} to the Postgres URL, for example postgres://gate0:secret@127.0.0.1:5432/gate0",
            config.database_url_env
        )
    })?;
    let master_key = load_master_key(&config.master_key_env)?;
    // *SECURITY*  -  Without a master key every body is stored as plain text, where shredding cannot reach it. A server
    // starts that way only when its config says so, for development.
    if master_key.is_none() && !config.allow_unencrypted_storage {
        return Err(format!(
            "{} is empty, and gate0 does not store actions unencrypted unless told to: set it to 64 hex characters (openssl rand -hex 32), or, for a development server only, set allow_unencrypted_storage = true in the config",
            config.master_key_env
        ));
    }
    if master_key.is_none() {
        eprintln!(
            "gate0: {} is empty and allow_unencrypted_storage is set, so actions, examples and signing keys are stored as plain text",
            config.master_key_env
        );
    }

    let database = Database::connect(&database_url).await?;
    database.apply_schema().await?;
    if let Some(extension_schema_sql) = extension.read_schema_sql() {
        database
            .apply_schema_text(crate::store::EXTENSION_SCHEMA_NAME, extension_schema_sql)
            .await?;
    }
    let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
    let inference_slots = Arc::new(Semaphore::new(
        config.request.max_concurrent_inference_calls,
    ));
    let signing_slots = Semaphore::new(
        std::thread::available_parallelism()
            .map(|cores| cores.get())
            .unwrap_or(1),
    );
    Ok(Arc::new(AppState {
        config,
        database,
        master_key,
        extension,
        inference_slots,
        signing_slots,
        events,
        scorings_in_flight: Mutex::new(HashMap::new()),
        last_poll_ms: Mutex::new(HashMap::new()),
        last_alert_ms: Mutex::new(HashMap::new()),
        pending_notifications: Mutex::new(HashMap::new()),
        policy_reload: tokio::sync::Mutex::new(()),
        manifest: RwLock::new(None),
    }))
}

// *SECURITY*  -  The signed policy file is the account's only source of truth. A missing, malformed or wrongly signed
// file stops the server, never a fallback to an unsigned config. create-account does not call this: the account may not
// exist yet when the operator first runs the command, and the owner signs the first file afterwards.
pub async fn load_manifest_at_startup(state: &AppState) -> Result<(), String> {
    let _one_reload_at_a_time = state.policy_reload.lock().await;
    let verified = verify_policy_file(state, &state.config.policy_file).await.map_err(|error| format!("{error}\ncreate the owner-signed file first, on the owner's own machine and outside any repository: `gate0 owner-key --out <a private folder>/owner.key`, write policy.toml from policy.example.toml, then `gate0 sign-policy --file policy.toml --key-file <a private folder>/owner.key`, and set policy_file to the signed file"))?;
    commit_policy_file(state, verified, None).await
}

// A policy file that passed every check, with what accepting it writes. Nothing is written until commit_policy_file.
pub struct VerifiedPolicyFile {
    pub account: Account,
    pub loaded: LoadedManifest,
    pub executor_keys: Vec<ExecutorKeyEntry>,
    // None when the file is the version already accepted, loaded again.
    acceptance: Option<PolicyAcceptance>,
}

struct PolicyAcceptance {
    accepted: AcceptedPolicyFile,
    named_owner: String,
    is_owner_moving: bool,
}

// *SECURITY*  -  A policy file is accepted whole or not at all. Its version and hash, the owner it names and its executor
// keys are written in one transaction, and the file replaces the one in memory only after that commit, so a failure, a
// crash or a concurrent loader leaves the previous generation everywhere. Callers hold state.policy_reload.
pub async fn commit_policy_file(
    state: &AppState,
    verified: VerifiedPolicyFile,
    audit: Option<crate::store::PolicyFileAudit<'_>>,
) -> Result<(), String> {
    let commit = PolicyFileCommit {
        account_id: verified.account.account_id,
        accepted: verified
            .acceptance
            .as_ref()
            .map(|acceptance| &acceptance.accepted),
        named_owner: verified
            .acceptance
            .as_ref()
            .map(|acceptance| acceptance.named_owner.as_str())
            .unwrap_or(""),
        bound_owner: verified.account.owner_public_key.as_deref(),
        is_owner_moving: verified
            .acceptance
            .as_ref()
            .is_some_and(|acceptance| acceptance.is_owner_moving),
        executor_keys: &verified.executor_keys,
        now_ms: read_unix_milliseconds(),
        audit,
    };
    state
        .database
        .commit_policy_file(&commit)
        .await
        .map_err(|error| {
            format!(
                "cannot accept the policy file for account {}: {error}",
                verified.account.name
            )
        })?;
    *state
        .manifest
        .write()
        .expect("the manifest lock is never poisoned") = Some(Arc::new(verified.loaded));
    Ok(())
}

// *SECURITY*  -  The owner key is trusted on first use, then only through what it signs. A file must be
// signed by the key the account trusts now; when it names another owner, it hands the account to that key, and the next
// file must be signed by it. A version is accepted once, with one hash, and only the highest accepted version may load
// again, so an older signed file never comes back. This only checks: commit_policy_file writes.
// *SECURITY*  -  The file and its signature are read once, and every check, the version, the hash and the signature, is made
// on those same bytes: a file replaced while it loads can never pair one file's version with another's signature.
pub async fn verify_policy_file(
    state: &AppState,
    path: &Path,
) -> Result<VerifiedPolicyFile, String> {
    let (text, signature, sha256) = crate::manifest::read_manifest_files(path)
        .map_err(|error| format!("{error} ({})", path.display()))?;
    let unverified: Manifest = toml::from_str(&text).map_err(|error| {
        format!(
            "the policy file {} is not valid TOML: {error}",
            path.display()
        )
    })?;
    let account = state
        .database
        .load_account_by_name(&unverified.account.name, state.master_key.as_ref())
        .await
        .map_err(|error| format!("cannot load the account named by the policy file: {error}"))?;
    let version = i64::try_from(unverified.account.version).map_err(|_| {
        format!(
            "the policy file's version {} is too large",
            unverified.account.version
        )
    })?;
    let verify_read_bytes = |trusted_owner: &str| -> Result<LoadedManifest, String> {
        let manifest = crate::manifest::verify_manifest_text(&text, &signature, trusted_owner)?;
        if manifest.account.name != account.name {
            return Err(format!(
                "the policy file names account {:?} but this server is {:?}",
                manifest.account.name, account.name
            ));
        }
        Ok(LoadedManifest {
            manifest,
            sha256: sha256.clone(),
            signature: signature.clone(),
            text: text.clone(),
        })
    };

    let highest = state
        .database
        .find_highest_accepted_policy(account.account_id)
        .await?;
    if let Some(highest) = &highest {
        if version < highest.version {
            return Err(format!(
                "the policy file is v{version}, older than v{}, the highest account {} accepted; sign the file as v{}",
                highest.version,
                account.name,
                highest.version + 1
            ));
        }
        if version == highest.version {
            if sha256 != highest.sha256 {
                return Err(format!(
                    "v{version} was already accepted for account {} with another file (sha256 {}); raise the version to {} and sign again",
                    account.name,
                    highest.sha256,
                    version + 1
                ));
            }
            let loaded = verify_read_bytes(&highest.signer)?;
            let executor_keys = loaded.manifest.resolved_executor_keys(account.account_id)?;
            return Ok(VerifiedPolicyFile {
                account,
                loaded,
                executor_keys,
                acceptance: None,
            });
        }
    }

    let trusted_owner = account
        .owner_public_key
        .clone()
        .unwrap_or_else(|| unverified.account.owner_key.clone());
    let loaded = verify_read_bytes(&trusted_owner)?;
    let executor_keys = loaded.manifest.resolved_executor_keys(account.account_id)?;
    let named_owner = loaded.manifest.account.owner_key.clone();
    let is_owner_moving = account
        .owner_public_key
        .as_deref()
        .is_none_or(|bound| !is_same_owner(bound, &named_owner));
    let accepted = AcceptedPolicyFile {
        version,
        sha256: loaded.sha256.clone(),
        signer: trusted_owner,
    };
    Ok(VerifiedPolicyFile {
        account,
        loaded,
        executor_keys,
        acceptance: Some(PolicyAcceptance {
            accepted,
            named_owner,
            is_owner_moving,
        }),
    })
}

pub async fn probe_all_backends(config: &Config) -> Result<(), String> {
    for (backend_name, backend) in &config.backends {
        probe_backend(
            backend_name,
            backend,
            config.scoring.minimum_label_probability_mass,
        )
        .await?;
        eprintln!(
            "gate0: backend {backend_name} ({}) returns logprobs and reads yes/no correctly",
            backend.base_url
        );
        if crate::backend::is_openrouter_backend(backend) {
            let routing = crate::backend::read_openrouter_routing(backend);
            eprintln!(
                "gate0: backend {backend_name} routes through OpenRouter with provider = {}",
                Value::Object(routing.clone())
            );
            if routing.get("zdr") != Some(&Value::Bool(true)) {
                eprintln!(
                    "gate0: WARNING backend {backend_name} allows endpoints that retain data (provider.zdr is not true)"
                );
            }
        }
    }
    Ok(())
}

pub async fn serve(config: Config, extension: Arc<dyn Extension>) -> Result<(), String> {
    probe_all_backends(&config).await?;
    let state = build_state(config, extension).await?;
    load_manifest_at_startup(&state).await?;
    if state.config.oidc.is_some()
        && state.extension.describe_login_options()["oidc"] != json!(true)
    {
        eprintln!(
            "gate0: the [oidc] section is set, but company login is off: it is part of the Enterprise Edition and needs a license"
        );
    }
    let listener = TcpListener::bind(&state.config.listen)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", state.config.listen))?;
    eprintln!("gate0: listening on http://{}", state.config.listen);
    tokio::spawn(crate::review::run_review_sweeper(state.clone()));
    tokio::select! {
        listened = run_listener(listener, state) => listened,
        signal_name = wait_for_shutdown_signal() =>
        {
            eprintln!("gate0: received {signal_name}, shutting down");
            Ok(())
        }
    }
}

// As PID 1 in a container the process gets no default SIGTERM handling, so it must handle the signal itself.
pub async fn wait_for_shutdown_signal() -> &'static str {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("the SIGTERM handler must install");
    tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = tokio::signal::ctrl_c() => "SIGINT",
    }
}

pub async fn run_listener(listener: TcpListener, state: Arc<AppState>) -> Result<(), String> {
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| format!("accept failed: {error}"))?;
        let connection_state = state.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let request_state = connection_state.clone();
                async move { Ok::<_, Infallible>(route_request(request_state, request).await) }
            });
            // *SECURITY*  -  A client that trickles its headers is dropped instead of holding a connection forever.
            let _closed_connection_is_fine = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

// *SECURITY*  -  This table is the whole network-facing surface of the core. An edition can add routes of its own, which are
// asked for last and can never replace one of these.
async fn route_request(state: Arc<AppState>, request: Request<Incoming>) -> Response<ResponseBody> {
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or_default().to_string();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let method = request.method().clone();

    let result = match (&method, segments.as_slice()) {
        (&Method::POST, ["v1", "action"]) => crate::api::handle_post_action(&state, request).await,
        (&Method::POST, ["v1", "keys", "claim"]) => {
            crate::api::handle_post_key_claim(&state, request).await
        }
        (&Method::POST, ["v1", "action", sha256, nonce]) => {
            crate::api::handle_post_poll(&state, request, sha256, nonce).await
        }
        (&Method::GET, [".well-known", "gate0-keys"]) => {
            crate::api::handle_get_public_keys(&state).await
        }
        (&Method::GET, ["v1", "config"]) => crate::admin::handle_get_config(&state, request).await,
        (&Method::POST, ["v1", "admin", operation_name]) => {
            crate::admin::handle_post_admin_operation(&state, request, operation_name).await
        }
        (&Method::GET, ["v1", "admin", "events"]) => {
            crate::admin::handle_get_admin_events(&state, request).await
        }
        (&Method::POST, ["mcp"]) => crate::mcp::handle_post_mcp(&state, request).await,
        (&Method::GET, ["login", "options"]) => {
            Ok(respond_json(200, &state.extension.describe_login_options()))
        }
        (&Method::GET, ["llms.txt"]) => Ok(respond_bytes(
            200,
            "text/plain; charset=utf-8",
            Bytes::from_static(LLMS_TXT.as_bytes()),
        )),
        (&Method::GET, ["sw.js"]) => Ok(respond_bytes(
            200,
            "text/javascript; charset=utf-8",
            Bytes::from_static(SERVICE_WORKER_JS.as_bytes()),
        )),
        (&Method::GET, ["manifest.webmanifest"]) => Ok(respond_bytes(
            200,
            "application/manifest+json",
            Bytes::from_static(WEB_MANIFEST.as_bytes()),
        )),
        (&Method::GET, ["icon.svg"]) => Ok(respond_bytes(
            200,
            "image/svg+xml",
            Bytes::from_static(ICON_SVG.as_bytes()),
        )),
        (&Method::GET, ["ledger-signer.js"]) => Ok(respond_ledger_module()),
        (&Method::GET, [""]) | (&Method::GET, ["panel"]) => Ok(respond_panel()),
        (&Method::GET, ["health"]) => Ok(respond_json(200, &json!({ "ok": true }))),
        (_, ["mcp"]) => Err(ApiError::new(
            405,
            format!("{method} /mcp is not supported"),
            "this MCP endpoint takes JSON-RPC messages by POST only (no server-initiated stream)",
        )),
        _ => match state
            .extension
            .handle_request(ExtensionRequest {
                state: &state,
                method: &method,
                segments: &segments,
                query: &query,
            })
            .await
        {
            Some(answer) => answer,
            None => Err(ApiError::new(
                404,
                format!("no endpoint {method} {path}"),
                "see /llms.txt for the endpoints: POST /v1/action, POST /v1/action/<sha256>/<nonce> (signed poll), GET /.well-known/gate0-keys, GET /v1/config, POST /v1/admin/<operation>, POST /mcp",
            )),
        },
    };
    result.unwrap_or_else(ApiError::into_response)
}
