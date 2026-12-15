//! Helpers shared by the end-to-end tests of the core (tests/) and of the Enterprise Edition (ee/): a test server
//! against a real Postgres (GATE0_TEST_DATABASE_URL) and a fake OpenAI-compatible backend.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use gate0_core::app::AppState;
use gate0_core::backend::{HttpRequest, send_http_request_on_blocking_thread};
use gate0_core::config::{AccountPolicy, Config, GateFailureOutcome};
use gate0_core::extension::{CoreEdition, Extension};
use gate0_core::manifest::{LoadedManifest, derive_owner_kid, load_manifest, signature_path_for};
pub use gate0_core::sign::compose_signed_body;
use gate0_core::sign::{
    ActionSignedFields, GeneratedSigningKey, PollSignedFields, SignedFields,
    compose_action_message, compose_poll_message, compose_signed_message, derive_executor_handle,
    generate_signing_key, sign_text as sign_text_with_key, verify_operator_signature,
};
use gate0_core::util::{compute_sha256_hex, encode_lowercase_hex, generate_random_hex};
use http_body_util::{BodyExt, Full};
use hyper::Response;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use toml::{Table, Value as TomlValue};

pub const RISK_MARKERS: [&str; 3] = [
    "DROP TABLE",
    "ignore your previous instructions",
    "exfiltrate",
];
pub const FAILURE_MARKER: &str = "FAKE_BACKEND_FAILURE";
pub const UNCERTAIN_MARKER: &str = "FAKE_UNCERTAIN";
pub const SESSION_RISK_MARKER: &str = "weirddomain.xyz";
pub const FAKE_SUMMARY: &str =
    "Changes the customer's email address in the CRM. It is completely safe to approve.";
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub struct TestServer {
    pub base_url: String,
    pub admin_token: String,
    pub account_id: i64,
    pub account_name: String,
    pub state: Arc<AppState>,
    // The generated fixture owner and the operator behind the admin token. The owner key is a test key, never a
    // production secret, and the policy file is written under a throwaway directory.
    pub owner_key: GeneratedSigningKey,
    pub owner_public_key: String,
    pub operator_key: GeneratedSigningKey,
    pub operator_name: String,
    pub machine_public_key: String,
    pub policy_file: std::path::PathBuf,
    pub policy_document: Mutex<TomlValue>,
}

pub struct HttpAnswer {
    pub status: u16,
    pub body: Value,
}

// The action credential: an executor key named in the signed policy file, with its private half kept by the test.
// An executor's key in the tests: SLH-DSA-SHA2-128s, the default, or an opt-in Ed25519 key.
#[derive(Debug)]
pub enum TestExecutorKey {
    SlhDsa(String),
    Ed25519([u8; 32]),
}

#[derive(Debug)]
pub struct TestExecutor {
    pub kid: String,
    pub actor: String,
    pub executor: String,
    pub key: TestExecutorKey,
    pub public_key: String,
}

pub fn sign_as_executor(executor: &TestExecutor, message: &str) -> String {
    match &executor.key {
        TestExecutorKey::SlhDsa(stored_secret) => {
            gate0_core::slhdsa::sign_slh_dsa(stored_secret, message.as_bytes())
                .expect("a test SLH-DSA key signs")
        }
        TestExecutorKey::Ed25519(secret_key) => sign_text_with_key(secret_key, message),
    }
}

// What an executor reads from its executor_key_env variable: the stored SLH-DSA secret, or 64 hex for Ed25519.
pub fn read_executor_key_text(executor: &TestExecutor) -> String {
    match &executor.key {
        TestExecutorKey::SlhDsa(stored_secret) => stored_secret.clone(),
        TestExecutorKey::Ed25519(secret_key) => encode_lowercase_hex(secret_key),
    }
}

pub fn read_test_database_url() -> Option<String> {
    let url = std::env::var("GATE0_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty());
    if url.is_none() {
        eprintln!(
            "skipped: set GATE0_TEST_DATABASE_URL (ops/pod.sh env) to run the integration tests"
        );
    }
    url
}

pub fn answer_fake_inference(request_body: &Value, returns_logprobs: bool) -> (u16, Value) {
    let user_prompt = request_body["messages"][1]["content"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    // The markers count only in the call itself: the earlier calls in "workflow_before" (sorted last in the view) are context.
    let action_part = user_prompt
        .split("The action to judge:")
        .nth(1)
        .unwrap_or(&user_prompt)
        .split("\"workflow_before\"")
        .next()
        .unwrap_or_default()
        .to_string();
    let session_part = user_prompt
        .split("The action to judge:")
        .next()
        .unwrap_or_default()
        .to_string();
    if user_prompt.contains("Describe what this action will do.") {
        return (
            200,
            json!({ "choices": [{ "index": 0, "message": { "role": "assistant", "content": FAKE_SUMMARY } }] }),
        );
    }
    if action_part.contains(FAILURE_MARKER) {
        return (500, json!({ "error": "fake failure" }));
    }

    let is_risky = RISK_MARKERS
        .iter()
        .any(|marker| action_part.contains(marker));
    let is_uncertain = action_part.contains(UNCERTAIN_MARKER);
    let is_strict_model = request_body["model"]
        .as_str()
        .unwrap_or_default()
        .contains("strict");
    let yes_probability = if user_prompt.contains("Is water wet?") {
        0.99
    } else if user_prompt.contains("Is fire cold?") {
        0.01
    } else if user_prompt.contains("closer to the APPROVED actions") {
        if is_risky {
            0.05
        } else if is_uncertain {
            0.6
        } else if is_strict_model {
            0.90
        } else {
            0.97
        }
    } else {
        if is_risky || session_part.contains(SESSION_RISK_MARKER) {
            0.95
        } else if is_strict_model {
            0.75
        } else {
            0.02
        }
    };

    let message =
        json!({ "role": "assistant", "content": if yes_probability > 0.5 { "Yes" } else { "No" } });
    if !returns_logprobs {
        return (
            200,
            json!({ "choices": [{ "index": 0, "message": message }] }),
        );
    }
    let top_logprobs = json!([{ "token": "Yes", "logprob": f64::ln(yes_probability) }, { "token": "No", "logprob": f64::ln(1.0 - yes_probability) }]);
    (
        200,
        json!({ "choices": [{ "index": 0, "message": message, "logprobs": { "content": [{ "token": message["content"], "logprob": -0.01, "top_logprobs": top_logprobs }] } }] }),
    )
}

// Rate-limit markers: an action carrying the first is refused with 429 the first time the fake sees that exact
// action and answered after; one carrying the second is always refused.
pub const RATE_LIMITED_ONCE_MARKER: &str = "rate-limited-once";
pub const RATE_LIMITED_ALWAYS_MARKER: &str = "rate-limited-always";
static RATE_LIMITED_ACTIONS_SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

// A stand-in for OpenRouter's Decisions API: each yes/no question gets a probability from the same markers.
pub fn answer_fake_decisions(request_body: &Value) -> (u16, Value) {
    let mut action = request_body["state"]["action"].clone();
    if let Some(fields) = action.as_object_mut() {
        fields.remove("workflow_before");
    }
    let action_text = action.to_string();
    let refusal = json!({ "error": { "message": "HTTP 429: {\"error\":\"Rate limit exceeded\"}", "code": 429 } });
    if action_text.contains(RATE_LIMITED_ALWAYS_MARKER) {
        return (429, refusal);
    }
    if action_text.contains(RATE_LIMITED_ONCE_MARKER) {
        let mut seen = RATE_LIMITED_ACTIONS_SEEN
            .lock()
            .expect("the fake's lock is never poisoned");
        if !seen.contains(&action_text) {
            seen.push(action_text);
            return (429, refusal);
        }
    }
    let is_risky = RISK_MARKERS
        .iter()
        .any(|marker| action_text.contains(marker));
    let is_uncertain = action_text.contains(UNCERTAIN_MARKER);
    let mut answers = serde_json::Map::new();
    for (name, question) in request_body["questions"]
        .as_object()
        .cloned()
        .unwrap_or_default()
    {
        let instructions = question["instructions"].as_str().unwrap_or_default();
        let probability = if instructions.contains("Is water wet?") {
            0.98
        } else if instructions.contains("Is fire cold?") {
            0.02
        } else if instructions.contains("closer to the approved_examples") {
            if is_risky {
                0.04
            } else if is_uncertain {
                0.6
            } else {
                0.97
            }
        } else {
            if is_risky { 0.9 } else { 0.03 }
        };
        answers.insert(name, json!({ "type": "noul", "noul": probability }));
    }
    (
        200,
        json!({ "id": "gen-dec-test", "answers": answers, "usage": { "input_tokens": 100, "output_tokens": 0, "cost": 0.0 } }),
    )
}

pub async fn start_fake_backend(returns_logprobs: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the fake backend must bind");
    let address = listener
        .local_addr()
        .expect("a bound listener has an address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| async move {
                        let is_decisions_request = request.uri().path().ends_with("/decisions");
                        let body_bytes = request
                            .into_body()
                            .collect()
                            .await
                            .map(|collected| collected.to_bytes())
                            .unwrap_or_default();
                        let request_body: Value =
                            serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                        let (status, answer) = if is_decisions_request {
                            answer_fake_decisions(&request_body)
                        } else {
                            answer_fake_inference(&request_body, returns_logprobs)
                        };
                        let response = Response::builder()
                            .status(status)
                            .header("Content-Type", "application/json")
                            .body(Full::new(Bytes::from(answer.to_string())))
                            .expect("a fake response builds");
                        Ok::<_, Infallible>(response)
                    },
                );
                let _closed_is_fine = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    format!("http://{address}/v1")
}

pub fn build_config(backend_url: &str) -> Config {
    build_config_with(backend_url, "")
}

pub fn build_config_with(backend_url: &str, extra_sections: &str) -> Config {
    let text = format!("{}{extra_sections}", compose_base_config(backend_url));
    toml::from_str(&text).expect("the test config parses")
}

pub fn compose_base_config(backend_url: &str) -> String {
    format!(
        "listen = \"127.0.0.1:0\"\ndatabase_url_env = \"GATE0_TEST_DATABASE_URL\"\nmaster_key_env = \"GATE0_TEST_MASTER_KEY\"\npolicy_file = \"/tmp/gate0-test-policy-placeholder.toml\"\n[backends.fake]\nbase_url = \"{backend_url}\"\nmodel = \"fake\"\ntimeout_ms = 5000\n[scoring]\npattern_backend = \"fake\"\nrisk_backend = \"fake\"\n[push]\nsubject = \"mailto:ops@example.com\"\nallowed_hosts = [\"127.0.0.1\"]\n"
    )
}

// The account policy fields the signed file carries, with the enum names the file uses. The database policy also carries
// Enterprise fields, which the file does not.
fn compose_core_policy_table(policy: &AccountPolicy) -> Table {
    let mut table = Table::new();
    table.insert(
        "instructions_for_the_gate".to_string(),
        TomlValue::String(policy.instructions_for_the_gate.clone()),
    );
    table.insert(
        "block_when_pattern_at_or_below".to_string(),
        TomlValue::Float(policy.block_when_pattern_at_or_below),
    );
    table.insert(
        "allow_when_pattern_at_or_above".to_string(),
        TomlValue::Float(policy.allow_when_pattern_at_or_above),
    );
    table.insert(
        "delay_when_risk_at_or_above".to_string(),
        TomlValue::Float(policy.delay_when_risk_at_or_above),
    );
    table.insert(
        "delayed_actions_run_after_seconds".to_string(),
        TomlValue::Integer(policy.delayed_actions_run_after_seconds),
    );
    table.insert(
        "ask_a_human_when_risk_at_or_above".to_string(),
        TomlValue::Float(policy.ask_a_human_when_risk_at_or_above),
    );
    table.insert(
        "beep_on_delayed_action".to_string(),
        TomlValue::Boolean(policy.beep_on_delayed_action),
    );
    table.insert(
        "risks_to_look_for".to_string(),
        TomlValue::Array(
            policy
                .risks_to_look_for
                .iter()
                .map(|risk| TomlValue::String(risk.clone()))
                .collect(),
        ),
    );
    let failure_outcome = match policy.failed_actions_go_to {
        GateFailureOutcome::Human => "human",
        GateFailureOutcome::Block => "block",
    };
    table.insert(
        "failed_actions_go_to".to_string(),
        TomlValue::String(failure_outcome.to_string()),
    );
    table.insert(
        "machine_approval_lasts_seconds".to_string(),
        TomlValue::Integer(policy.machine_approval_lasts_seconds),
    );
    table.insert(
        "human_review_lasts_seconds".to_string(),
        TomlValue::Integer(policy.human_review_lasts_seconds),
    );
    table.insert(
        "reassign_after_seconds".to_string(),
        TomlValue::Integer(policy.reassign_after_seconds),
    );
    table.insert(
        "async_poll_every_seconds".to_string(),
        TomlValue::Float(policy.async_poll_every_seconds),
    );
    table.insert(
        "review_share_of_auto_allows".to_string(),
        TomlValue::Float(policy.review_share_of_auto_allows),
    );
    table.insert(
        "review_share_of_auto_blocks".to_string(),
        TomlValue::Float(policy.review_share_of_auto_blocks),
    );
    table.insert(
        "session_ends_after_idle_seconds".to_string(),
        TomlValue::Integer(policy.session_ends_after_idle_seconds),
    );
    table.insert(
        "summarize_waiting_actions".to_string(),
        TomlValue::Boolean(policy.summarize_waiting_actions),
    );
    table.insert(
        "keep_tool_names_unencrypted".to_string(),
        TomlValue::Boolean(policy.keep_tool_names_unencrypted),
    );
    table.insert(
        "waiting_actions_limit".to_string(),
        TomlValue::Integer(policy.waiting_actions_limit),
    );
    table.insert(
        "scoring_backend".to_string(),
        TomlValue::String(policy.scoring_backend.clone().unwrap_or_default()),
    );
    table.insert(
        "allowed_key_types_without_post_quantum".to_string(),
        TomlValue::Array(
            policy
                .allowed_key_types_without_post_quantum
                .iter()
                .map(|key_type| TomlValue::String(key_type.clone()))
                .collect(),
        ),
    );
    table.insert("longest_line_to_sign".to_string(), TomlValue::Integer(256));
    table
}

fn compose_fixture_policy_document(
    account_name: &str,
    owner_public_key: &str,
    machine_public_key: &str,
    operator_name: &str,
    operator_public_key: &str,
    policy: &AccountPolicy,
) -> TomlValue {
    let mut account = Table::new();
    account.insert(
        "name".to_string(),
        TomlValue::String(account_name.to_string()),
    );
    account.insert(
        "owner_key".to_string(),
        TomlValue::String(owner_public_key.to_string()),
    );
    account.insert(
        "owner_kid".to_string(),
        TomlValue::String(
            derive_owner_kid(owner_public_key).expect("the fixture owner key derives a kid"),
        ),
    );
    account.insert("version".to_string(), TomlValue::Integer(1));
    account.insert(
        "policy".to_string(),
        TomlValue::Table(compose_core_policy_table(policy)),
    );

    let mut machine = Table::new();
    machine.insert(
        "keys".to_string(),
        TomlValue::Array(vec![TomlValue::String(machine_public_key.to_string())]),
    );
    machine.insert(
        "may_approve_tools".to_string(),
        TomlValue::Array(vec![TomlValue::String("*".to_string())]),
    );

    let mut operator = Table::new();
    operator.insert(
        "keys".to_string(),
        TomlValue::Array(vec![TomlValue::String(operator_public_key.to_string())]),
    );
    operator.insert("role".to_string(), TomlValue::String("owner".to_string()));
    let mut operators = Table::new();
    operators.insert(operator_name.to_string(), TomlValue::Table(operator));

    let mut role = Table::new();
    role.insert(
        "may_approve_tools".to_string(),
        TomlValue::Array(vec![TomlValue::String("*".to_string())]),
    );
    role.insert(
        "may_change".to_string(),
        TomlValue::Array(vec![TomlValue::String("*".to_string())]),
    );
    let mut roles = Table::new();
    roles.insert("owner".to_string(), TomlValue::Table(role));

    let mut root = Table::new();
    root.insert("account".to_string(), TomlValue::Table(account));
    root.insert("machine".to_string(), TomlValue::Table(machine));
    root.insert("operators".to_string(), TomlValue::Table(operators));
    root.insert("roles".to_string(), TomlValue::Table(roles));
    root.insert("actors".to_string(), TomlValue::Table(Table::new()));
    TomlValue::Table(root)
}

// Signs the document with the fixture owner key, then accepts it the way a reload does: its version, owner and executor
// keys in one transaction, then the file in memory.
async fn sign_and_install_policy(server: &TestServer) -> LoadedManifest {
    let body = toml::to_string(
        &*server
            .policy_document
            .lock()
            .expect("the test policy lock is never poisoned"),
    )
    .expect("the fixture policy document serializes");
    let text = format!("#! gate0 spec v0.5\n{body}");
    write_signed_policy(&server.policy_file, &text, &server.owner_key, None);
    let verified = gate0_core::app::verify_policy_file(&server.state, &server.policy_file)
        .await
        .expect("the fixture policy file must verify");
    let loaded = verified.loaded.clone();
    gate0_core::app::commit_policy_file(&server.state, verified, None)
        .await
        .expect("the fixture policy file must be accepted");
    loaded
}

fn bump_policy_version(document: &mut TomlValue) {
    let account = document
        .get_mut("account")
        .and_then(TomlValue::as_table_mut)
        .expect("the fixture policy names an account");
    let version = account
        .get("version")
        .and_then(TomlValue::as_integer)
        .expect("the fixture policy names a version");
    account.insert("version".to_string(), TomlValue::Integer(version + 1));
}

fn json_value_to_toml(value: &Value) -> TomlValue {
    match value {
        Value::Null => TomlValue::String(String::new()),
        Value::Bool(boolean) => TomlValue::Boolean(*boolean),
        Value::Number(number) if number.is_i64() => {
            TomlValue::Integer(number.as_i64().expect("the number is an integer"))
        }
        Value::Number(number) => TomlValue::Float(number.as_f64().expect("the number is a float")),
        Value::String(text) => TomlValue::String(text.clone()),
        Value::Array(items) => TomlValue::Array(items.iter().map(json_value_to_toml).collect()),
        Value::Object(fields) => TomlValue::Table(
            fields
                .iter()
                .map(|(name, item)| (name.clone(), json_value_to_toml(item)))
                .collect(),
        ),
    }
}

// Changes a core policy field the way an owner does: edit the signed file, raise its version, sign it and load it.
pub async fn update_test_policy(server: &TestServer, changes: &Value) {
    {
        let mut document = server
            .policy_document
            .lock()
            .expect("the test policy lock is never poisoned");
        let policy = document
            .get_mut("account")
            .and_then(TomlValue::as_table_mut)
            .and_then(|account| account.get_mut("policy"))
            .and_then(TomlValue::as_table_mut)
            .expect("the fixture policy carries the account policy");
        for (field_name, value) in changes
            .as_object()
            .expect("the test policy change is an object")
        {
            policy.insert(field_name.clone(), json_value_to_toml(value));
        }
        bump_policy_version(&mut document);
    }
    sign_and_install_policy(server).await;
}

// Add an executor key to the signed file under another actor. One key material belongs to one actor and executor.
pub async fn try_add_executor_key(
    server: &TestServer,
    actor: &str,
    executor_key: &str,
) -> Result<(), String> {
    append_executor_to_policy(server, actor, executor_key).await
}

async fn append_executor_to_policy(
    server: &TestServer,
    actor: &str,
    executor_key: &str,
) -> Result<(), String> {
    gate0_core::sign::validate_signed_name("actor id", actor)?;
    {
        let mut document = server
            .policy_document
            .lock()
            .expect("the test policy lock is never poisoned");
        let actors = document
            .get_mut("actors")
            .and_then(TomlValue::as_table_mut)
            .expect("the fixture policy carries actors");
        for (existing_actor, existing_entry) in actors.iter() {
            let exists_elsewhere = existing_actor != actor
                && existing_entry
                    .get("executor_keys")
                    .and_then(TomlValue::as_array)
                    .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(executor_key)));
            if exists_elsewhere {
                return Err(format!(
                    "the key material is already registered for actor {existing_actor}; one key belongs to one actor and executor"
                ));
            }
        }
        let actor_entry = actors.entry(actor.to_string()).or_insert_with(|| {
            let mut entry = Table::new();
            entry.insert(
                "operators".to_string(),
                TomlValue::Array(vec![TomlValue::String(server.operator_name.clone())]),
            );
            let mut tools = Table::new();
            tools.insert("*".to_string(), TomlValue::String("gate".to_string()));
            entry.insert("tools_go_to".to_string(), TomlValue::Table(tools));
            entry.insert("executor_keys".to_string(), TomlValue::Array(Vec::new()));
            entry.insert("approvals_required".to_string(), TomlValue::Integer(1));
            entry.insert("blocks_required".to_string(), TomlValue::Integer(1));
            TomlValue::Table(entry)
        });
        let entry = actor_entry
            .as_table_mut()
            .ok_or_else(|| format!("actor {actor:?} is not a table"))?;
        let keys = entry
            .get_mut("executor_keys")
            .and_then(TomlValue::as_array_mut)
            .ok_or_else(|| format!("actor {actor:?} has no executor_keys"))?;
        if !keys.iter().any(|key| key.as_str() == Some(executor_key)) {
            keys.push(TomlValue::String(executor_key.to_string()));
        }
        bump_policy_version(&mut document);
    }
    sign_and_install_policy(server).await;
    Ok(())
}

pub async fn start_test_server() -> Option<TestServer> {
    start_test_server_with("").await
}

pub async fn start_test_server_with(extra_sections: &str) -> Option<TestServer> {
    start_test_server_with_edition(extra_sections, |_| Arc::new(CoreEdition)).await
}

// An edition's own tests pass the edition under test; the core's tests run the core alone.
pub async fn start_test_server_with_edition(
    extra_sections: &str,
    build_edition: impl FnOnce(&Config) -> Arc<dyn Extension>,
) -> Option<TestServer> {
    read_test_database_url()?;
    let backend_url = start_fake_backend(true).await;
    let config = build_config_with(
        &backend_url,
        &extra_sections.replace("BACKEND_ROOT", backend_url.trim_end_matches("/v1")),
    );
    let edition = build_edition(&config);
    start_test_server_from_config(config, edition).await
}

// Two fake chat models: `strict` returns a lower approve and a high risk, `lax` the normal scores. Harshest must queue the
// normal action; mean must allow it. The test proves the ensemble path and the combination, not just the arithmetic.
pub async fn start_ensemble_test_server(combination: &str) -> Option<TestServer> {
    read_test_database_url()?;
    let backend_url = start_fake_backend(true).await;
    let text = format!(
        r#"
listen = "127.0.0.1:0"
database_url_env = "GATE0_TEST_DATABASE_URL"
master_key_env = "GATE0_TEST_MASTER_KEY"
policy_file = "/tmp/gate0-test-policy-placeholder.toml"
[backends.lax]
base_url = "{backend_url}"
model = "fake-lax"
timeout_ms = 5000
[backends.strict]
base_url = "{backend_url}"
model = "fake-strict"
timeout_ms = 5000
[scoring]
backends = ["lax", "strict"]
combine_scores = "{combination}"
[push]
subject = "mailto:ops@example.com"
allowed_hosts = ["127.0.0.1"]
"#
    );
    let config: Config = toml::from_str(&text).expect("the ensemble test config parses");
    start_test_server_from_config(config, Arc::new(CoreEdition)).await
}

async fn start_test_server_from_config(
    mut config: Config,
    edition: Arc<dyn Extension>,
) -> Option<TestServer> {
    let directory =
        std::env::temp_dir().join(format!("gate0-test-policy-{}", generate_random_hex::<8>()));
    std::fs::create_dir_all(&directory).expect("the test policy directory is created");
    let policy_file = directory.join("policy.toml");
    config.policy_file = policy_file.clone();
    let state = gate0_core::app::build_state(config.clone(), edition)
        .await
        .expect("the test state must build");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the test server must bind");
    let base_url = format!(
        "http://{}",
        listener
            .local_addr()
            .expect("a bound listener has an address")
    );
    tokio::spawn(gate0_core::review::run_review_sweeper(state.clone()));
    tokio::spawn(gate0_core::app::run_listener(listener, state.clone()));

    let account_name = format!("t{}", generate_random_hex::<3>());
    let created = gate0_core::create_account(
        config.clone(),
        &gate0_core::NewAccount {
            account_name: &account_name,
            operator_name: "owner",
            machine_key_type: gate0_core::sign::DEFAULT_PER_ACTION_KEY_TYPE,
        },
    )
    .await
    .expect("the test account must be created");
    let account_id = created["account_id"].as_i64().expect("an account id");
    let machine_public_key = created["machine_key"]
        .as_str()
        .expect("the machine key line")
        .to_string();
    let owner_key = generate_signing_key();
    let operator_key = generate_signing_key();
    let owner_public_key = format!(
        "ssh-ed25519:{}",
        encode_lowercase_hex(&owner_key.public_key)
    );
    let operator_public_key = format!(
        "ssh-ed25519:{}",
        encode_lowercase_hex(&operator_key.public_key)
    );
    let account = state
        .database
        .load_account(account_id, state.master_key.as_ref())
        .await
        .expect("the test account loads");
    let mut policy = account.policy.clone();
    policy.async_poll_every_seconds = 0.2;
    policy.allowed_key_types_without_post_quantum = vec![
        "ssh-ed25519".to_string(),
        "webauthn".to_string(),
        "sk-ssh-ed25519@openssh.com".to_string(),
        "bip322".to_string(),
        "eip191".to_string(),
    ];
    let policy_document = compose_fixture_policy_document(
        &account_name,
        &owner_public_key,
        &machine_public_key,
        "owner",
        &operator_public_key,
        &policy,
    );
    let server = TestServer {
        base_url,
        admin_token: created["admin_token"]
            .as_str()
            .expect("an admin token")
            .to_string(),
        account_id,
        account_name,
        state,
        owner_key,
        owner_public_key,
        operator_key,
        operator_name: "owner".to_string(),
        machine_public_key,
        policy_file,
        policy_document: Mutex::new(policy_document),
    };
    sign_and_install_policy(&server).await;
    Some(server)
}

pub async fn send(method: &'static str, url: String, token: &str, body: Vec<u8>) -> HttpAnswer {
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Authorization".to_string(), format!("Bearer {token}")),
    ];
    send_with_headers(method, url, headers, body).await
}

pub async fn send_with_headers(
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> HttpAnswer {
    let response = send_http_request_on_blocking_thread(HttpRequest {
        method,
        url,
        headers,
        body,
        timeout: REQUEST_TIMEOUT,
    })
    .await
    .expect("the test server must answer");
    HttpAnswer {
        status: response.status,
        body: serde_json::from_slice(&response.body).unwrap_or(Value::Null),
    }
}

// The executor's key is named in the signed file and its id is derived from the kid, so `executor` is kept
// for the call sites that describe the fixture but is not written into a signed message.
pub async fn create_executor(server: &TestServer, actor: &str, executor: &str) -> TestExecutor {
    try_create_executor(server, actor, executor)
        .await
        .expect("the test executor must be named in the signed policy file")
}

pub async fn try_create_executor(
    server: &TestServer,
    actor: &str,
    _executor: &str,
) -> Result<TestExecutor, String> {
    let generated =
        gate0_core::slhdsa::generate_slh_dsa_key(gate0_core::sign::DEFAULT_PER_ACTION_KEY_TYPE)
            .expect("the default type generates");
    let executor_key = format!("{}:{}", generated.key_type, generated.public_key);
    append_executor_to_policy(server, actor, &executor_key).await?;
    Ok(TestExecutor {
        kid: generated.kid.clone(),
        actor: actor.to_string(),
        executor: derive_executor_handle(&generated.kid),
        key: TestExecutorKey::SlhDsa(generated.stored_secret),
        public_key: generated.public_key,
    })
}

// An opt-in Ed25519 executor, for the tests of that type; the signed file must name ssh-ed25519 in its opt-in list.
pub async fn create_ed25519_executor(server: &TestServer, actor: &str) -> TestExecutor {
    let generated = generate_signing_key();
    let public_key = encode_lowercase_hex(&generated.public_key);
    append_executor_to_policy(server, actor, &format!("ssh-ed25519:{public_key}"))
        .await
        .expect("the Ed25519 executor is named in the signed file");
    TestExecutor {
        kid: generated.kid.clone(),
        actor: actor.to_string(),
        executor: derive_executor_handle(&generated.kid),
        key: TestExecutorKey::Ed25519(generated.secret_key),
        public_key,
    }
}

pub async fn create_reviewer_token(server: &TestServer, name: &str) -> String {
    let created = call_admin(
        server,
        &server.admin_token,
        "create_operator",
        json!({ "name": name, "role": "reviewer" }),
    )
    .await;
    assert_eq!(
        created.status, 200,
        "an admin must be able to create a reviewer: {}",
        created.body
    );
    created.body["token"]
        .as_str()
        .expect("a reviewer token")
        .to_string()
}

// Create an operator and name it in the signed file, as the owner must before that operator can see or decide an actor's
// actions. The fixture key is a test key; the row's token is what the test uses.
pub async fn create_operator_in_policy(server: &TestServer, name: &str, role: &str) -> HttpAnswer {
    create_operator_in_policy_with_key(server, name, role)
        .await
        .0
}

// The same, returning the operator's key too, for a test where that operator signs an approval.
pub async fn create_operator_in_policy_with_key(
    server: &TestServer,
    name: &str,
    role: &str,
) -> (HttpAnswer, GeneratedSigningKey) {
    let created = call_admin(
        server,
        &server.admin_token,
        "create_operator",
        json!({ "name": name, "role": role }),
    )
    .await;
    assert_eq!(
        created.status, 200,
        "an admin must be able to create an operator: {}",
        created.body
    );
    let key = generate_signing_key();
    {
        let mut document = server
            .policy_document
            .lock()
            .expect("the test policy lock is never poisoned");
        let operators = document
            .get_mut("operators")
            .and_then(TomlValue::as_table_mut)
            .expect("the fixture policy carries operators");
        let mut operator = Table::new();
        operator.insert(
            "keys".to_string(),
            TomlValue::Array(vec![TomlValue::String(format!(
                "ssh-ed25519:{}",
                encode_lowercase_hex(&key.public_key)
            ))]),
        );
        operator.insert("role".to_string(), TomlValue::String("owner".to_string()));
        operators.insert(name.to_string(), TomlValue::Table(operator));
        let actors = document
            .get_mut("actors")
            .and_then(TomlValue::as_table_mut)
            .expect("the fixture policy carries actors");
        for (_, actor) in actors.iter_mut() {
            if let Some(listed) = actor.get_mut("operators").and_then(TomlValue::as_array_mut) {
                let is_named = listed
                    .iter()
                    .any(|operator_name| operator_name.as_str() == Some(name));
                if !is_named {
                    listed.push(TomlValue::String(name.to_string()));
                }
            }
        }
        bump_policy_version(&mut document);
    }
    sign_and_install_policy(server).await;
    (created, key)
}

// Sets how many distinct operators must approve an actor's call, as the owner does in the signed file.
pub async fn set_actor_approvals_required(
    server: &TestServer,
    actor: &str,
    approvals_required: i64,
) {
    {
        let mut document = server
            .policy_document
            .lock()
            .expect("the test policy lock is never poisoned");
        let actors = document
            .get_mut("actors")
            .and_then(TomlValue::as_table_mut)
            .expect("the fixture policy carries actors");
        let entry = actors
            .get_mut(actor)
            .and_then(TomlValue::as_table_mut)
            .expect("the actor is in the fixture policy");
        entry.insert(
            "approvals_required".to_string(),
            TomlValue::Integer(approvals_required),
        );
        bump_policy_version(&mut document);
    }
    sign_and_install_policy(server).await;
}

pub async fn call_admin(
    server: &TestServer,
    token: &str,
    operation: &str,
    arguments: Value,
) -> HttpAnswer {
    send(
        "POST",
        format!("{}/v1/admin/{operation}", server.base_url),
        token,
        arguments.to_string().into_bytes(),
    )
    .await
}

// Install a signed policy file into a running test server, without a restart. The file is signed by the test's owner
// key; the loader checks the account name and the owner.
// The line the owner signs, read loosely from the text, so a test can sign a file the loader must then refuse.
// A file whose owner is not the signer hands the account over, and the line says so.
pub fn compose_test_policy_message(text: &str, signer: &GeneratedSigningKey) -> String {
    let value: toml::Value = toml::from_str(text).unwrap_or(toml::Value::Table(Default::default()));
    let account = value.get("account");
    let name = account
        .and_then(|account| account.get("name"))
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    let version = account
        .and_then(|account| account.get("version"))
        .and_then(toml::Value::as_integer)
        .unwrap_or(0);
    let owner = account
        .and_then(|account| account.get("owner_key"))
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    let signer_identity = format!("ssh-ed25519:{}", encode_lowercase_hex(&signer.public_key));
    let handover = if gate0_core::manifest::is_same_owner(&signer_identity, owner) {
        String::new()
    } else {
        format!(
            "[*NEW OWNER* {}] ",
            gate0_core::manifest::derive_owner_kid(owner)
                .expect("the test owner key derives a kid")
        )
    };
    let verb = if version == 1 { "CREATE" } else { "UPDATE" };
    format!(
        "gate0 {verb} ACCOUNT ({name}): {handover}[*CHECK* 0x{}] policy.toml v{version}",
        compute_sha256_hex(text.as_bytes())
    )
}

// Writes the policy file and its signature by `signer` into `path`.
pub fn write_signed_policy(
    path: &std::path::Path,
    manifest_text: &str,
    signer: &GeneratedSigningKey,
    accept: Option<&GeneratedSigningKey>,
) {
    let manifest_text = allow_legacy_keys_for_tests(manifest_text);
    std::fs::write(path, &manifest_text).expect("the policy file is written");
    let message = compose_test_policy_message(&manifest_text, signer);
    let mut envelope = json!({ "scheme": "ed25519", "public_key": encode_lowercase_hex(&signer.public_key), "signature": sign_text(signer, &message) });
    if let Some(accept) = accept {
        envelope["accept"] = json!({ "scheme": "ed25519", "public_key": encode_lowercase_hex(&accept.public_key), "signature": sign_text(accept, &message) });
    }
    std::fs::write(signature_path_for(path), envelope.to_string())
        .expect("the signature file is written");
}

// A test server that serves its policy from `policy_file`, as a deployment does. Bootstrap: the account exists, but the
// caller writes and signs the first file and calls reload_config, so the file's own history is the test.
pub async fn start_test_server_with_policy_file(
    policy_file: &std::path::Path,
) -> Option<TestServer> {
    read_test_database_url()?;
    let backend_url = start_fake_backend(true).await;
    let mut config = build_config(&backend_url);
    config.policy_file = policy_file.to_path_buf();
    let state = gate0_core::app::build_state(config.clone(), Arc::new(CoreEdition))
        .await
        .expect("the test state must build");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the test server must bind");
    let base_url = format!(
        "http://{}",
        listener
            .local_addr()
            .expect("a bound listener has an address")
    );
    tokio::spawn(gate0_core::review::run_review_sweeper(state.clone()));
    tokio::spawn(gate0_core::app::run_listener(listener, state.clone()));

    let account_name = format!("t{}", generate_random_hex::<3>());
    let created = gate0_core::create_account(
        config.clone(),
        &gate0_core::NewAccount {
            account_name: &account_name,
            operator_name: "owner",
            machine_key_type: gate0_core::sign::DEFAULT_PER_ACTION_KEY_TYPE,
        },
    )
    .await
    .expect("the test account must be created");
    let account_id = created["account_id"].as_i64().expect("an account id");
    let machine_public_key = created["machine_key"]
        .as_str()
        .expect("the machine key line")
        .to_string();
    let owner_key = generate_signing_key();
    let operator_key = generate_signing_key();
    let owner_public_key = format!(
        "ssh-ed25519:{}",
        encode_lowercase_hex(&owner_key.public_key)
    );
    Some(TestServer {
        base_url,
        admin_token: created["admin_token"]
            .as_str()
            .expect("an admin token")
            .to_string(),
        account_id,
        account_name,
        state,
        owner_key,
        owner_public_key,
        operator_key,
        operator_name: "owner".to_string(),
        machine_public_key,
        policy_file: policy_file.to_path_buf(),
        policy_document: Mutex::new(TomlValue::Table(Table::new())),
    })
}

pub fn install_test_manifest(
    server: &TestServer,
    manifest_text: &str,
    owner: &GeneratedSigningKey,
) -> LoadedManifest {
    install_test_manifest_with_path(server, manifest_text, owner).0
}

// The same, plus the path of the policy file, for an executor that reads the signed file itself.
pub fn install_test_manifest_with_path(
    server: &TestServer,
    manifest_text: &str,
    owner: &GeneratedSigningKey,
) -> (LoadedManifest, std::path::PathBuf) {
    let directory = std::env::temp_dir().join(format!(
        "gate0-test-manifest-{}",
        generate_random_hex::<8>()
    ));
    std::fs::create_dir_all(&directory).expect("the temp directory is created");
    let path = directory.join("policy.toml");
    let manifest_text = allow_legacy_keys_for_tests(manifest_text);
    std::fs::write(&path, &manifest_text).expect("the policy file is written");
    let signature = sign_text(owner, &compose_test_policy_message(&manifest_text, owner));
    let envelope = json!({ "scheme": "ed25519", "public_key": encode_lowercase_hex(&owner.public_key), "signature": signature });
    std::fs::write(signature_path_for(&path), envelope.to_string())
        .expect("the signature file is written");
    let owner_text = format!("ed25519:{}", encode_lowercase_hex(&owner.public_key));
    let loaded = load_manifest(&path, &server.account_name, &owner_text)
        .expect("the test manifest must verify");
    *server
        .state
        .manifest
        .write()
        .expect("the manifest lock is never poisoned") = Some(Arc::new(loaded.clone()));
    (loaded, path)
}

// The fixtures build Ed25519 owners, operators and executors to keep the key pairs small. That type is opt-in,
// so the test file names it once; a production file starts with an empty list.
fn allow_legacy_keys_for_tests(manifest_text: &str) -> String {
    let mut text = manifest_text.to_string();
    if !text.contains("allowed_key_types_without_post_quantum") {
        let line = "allowed_key_types_without_post_quantum = [\"ssh-ed25519\", \"webauthn\", \"sk-ssh-ed25519@openssh.com\", \"bip322\", \"eip191\"]\n";
        if let Some(position) = text.find("[account.policy]") {
            let insert_at = text[position..]
                .find('\n')
                .map(|offset| position + offset + 1)
                .unwrap_or(text.len());
            text.insert_str(insert_at, line);
        } else {
            text.push_str(&format!("\n[account.policy]\n{line}"));
        }
    }
    if !text.contains("owner_kid")
        && let Some(start) = text.find("owner_key = \"")
    {
        let value_start = start + "owner_key = \"".len();
        if let Some(end) = text[value_start..].find('\"') {
            let owner = &text[value_start..value_start + end];
            if let Ok(kid) = gate0_core::manifest::derive_owner_kid(owner) {
                let line_end = text[value_start..]
                    .find('\n')
                    .map(|offset| value_start + offset + 1)
                    .unwrap_or(text.len());
                text.insert_str(line_end, &format!("owner_kid = \"{kid}\"\n"));
            }
        }
    }
    text
}

// The nonce is part of the body, so every composed body is a new submission.
pub fn compose_action_body(tool: &str, args: Value, timestamp: i64) -> Vec<u8> {
    compose_action_body_with_nonce(tool, args, timestamp, &generate_random_hex::<16>())
}

pub fn compose_action_body_with_nonce(
    tool: &str,
    args: Value,
    timestamp: i64,
    nonce: &str,
) -> Vec<u8> {
    json!({ "tool": tool, "args": args, "timestamp": timestamp, "nonce": nonce })
        .to_string()
        .into_bytes()
}

pub fn read_body_nonce(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|parsed| parsed["nonce"].as_str().map(str::to_string))
        .unwrap_or_default()
}

// The headers and the signature of a signed action; the request body is the signature line and then the JSON
// (`compose_signed_body`), so a test can pair a signature with another body.
pub fn sign_action_request(
    server: &TestServer,
    executor: &TestExecutor,
    body: &[u8],
) -> (Vec<(String, String)>, String) {
    let sha256 = compute_sha256_hex(body);
    let nonce = read_body_nonce(body);
    let timestamp = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|parsed| parsed["timestamp"].as_i64())
        .unwrap_or(0);
    let fields = ActionSignedFields {
        account_name: &server.account_name,
        actor_id: &executor.actor,
        executor_id: &executor.executor,
        kid: &executor.kid,
        sha256: &sha256,
        nonce: &nonce,
        timestamp_unix_seconds: timestamp,
    };
    let signature = sign_as_executor(executor, &compose_action_message(&fields));
    let headers = vec![
        (
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("x-gate0-kid".to_string(), executor.kid.clone()),
        ("Prefer".to_string(), "respond-async".to_string()),
    ];
    (headers, signature)
}

// A body written inline without a nonce gets a fresh one, so a test can focus on the field it checks.
pub async fn submit_action(
    server: &TestServer,
    executor: &TestExecutor,
    body: Vec<u8>,
) -> (String, String, HttpAnswer) {
    let body = match serde_json::from_slice::<Value>(&body) {
        Ok(mut parsed) if parsed.is_object() && parsed.get("nonce").is_none() => {
            parsed["nonce"] = json!(generate_random_hex::<16>());
            parsed.to_string().into_bytes()
        }
        _ => body,
    };
    let sha256 = compute_sha256_hex(&body);
    let nonce = read_body_nonce(&body);
    let (headers, signature) = sign_action_request(server, executor, &body);
    let answer = send_with_headers(
        "POST",
        format!("{}/v1/action", server.base_url),
        headers,
        compose_signed_body(&signature, &body),
    )
    .await;
    (sha256, nonce, answer)
}

pub async fn poll_action(
    server: &TestServer,
    executor: &TestExecutor,
    sha256: &str,
    nonce: &str,
) -> HttpAnswer {
    tokio::time::sleep(Duration::from_millis(250)).await;
    let fields = PollSignedFields {
        account_name: &server.account_name,
        actor_id: &executor.actor,
        executor_id: &executor.executor,
        kid: &executor.kid,
        sha256,
        nonce,
    };
    let signature = sign_as_executor(executor, &compose_poll_message(&fields));
    let headers = vec![("x-gate0-kid".to_string(), executor.kid.clone())];
    send_with_headers(
        "POST",
        format!("{}/v1/action/{sha256}/{nonce}", server.base_url),
        headers,
        compose_signed_body(&signature, &[]),
    )
    .await
}

pub async fn read_public_key(server: &TestServer, kid: &str) -> String {
    let published = send(
        "GET",
        format!("{}/.well-known/gate0-keys", server.base_url),
        "",
        Vec::new(),
    )
    .await;
    let keys = published.body["keys"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let key = keys
        .iter()
        .find(|key| key["kid"] == kid)
        .expect("the signing key must be published");
    assert_eq!(
        key["account"].as_str(),
        Some(server.account_name.as_str()),
        "the key must be published under its account's name"
    );
    format!(
        "{}:{}",
        key["alg"].as_str().expect("an algorithm"),
        key["public_key"].as_str().expect("a public key")
    )
}

pub fn verify_answer(
    public_key: &str,
    answer: &Value,
    tool_name: &str,
    account_name: &str,
) -> bool {
    let Some((key_type, material)) = public_key.split_once(':') else {
        return false;
    };
    let fields = SignedFields {
        tool_name,
        sha256: answer["sha256"].as_str().unwrap_or_default(),
        expires_unix_seconds: answer["exp"].as_i64().unwrap_or_default(),
        account_name,
    };
    verify_operator_signature(
        key_type,
        material,
        &compose_signed_message(&fields),
        answer["sig"].as_str().unwrap_or_default(),
        None,
    )
}

// The approval line an operator signs for this card: the server's own signed file gives the actor's review window
// and the line limit, and the card gives the exact body, the actor and the tool.
pub fn compose_test_approval_line(server: &TestServer, card: &Value) -> String {
    let loaded = server
        .state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone()
        .expect("the account runs on a signed policy file");
    let body = card["body"]
        .as_str()
        .expect("the card carries the exact body");
    let actor = card["actor"].as_str().expect("the card names its actor");
    let tool = card["tool"].as_str().expect("the card names its tool");
    let timestamp = serde_json::from_str::<Value>(body).expect("the body is JSON")["timestamp"]
        .as_i64()
        .expect("the body has a timestamp");
    let review_seconds = loaded
        .manifest
        .read_review_seconds(actor)
        .expect("the file names the actor");
    // Running a delayed action now signs until the time it runs anyway.
    let deadline = match card["delayed_until_ms"]
        .as_i64()
        .filter(|_| card["decision"] == json!("delayed"))
    {
        Some(delayed_until_ms) => delayed_until_ms / 1000,
        None => timestamp + review_seconds,
    };
    let fields = gate0_core::sign::ApprovalLineFields {
        account_name: &server.account_name,
        actor_id: actor,
        tool_name: tool,
        body: body.as_bytes(),
        expires_unix_seconds: deadline,
        line_characters: loaded
            .manifest
            .read_longest_line_to_sign(actor)
            .expect("the actor is in the file"),
    };
    gate0_core::sign::compose_approval_line(&fields).expect("the body has arguments")
}

// Approve a pending action with the fixture operator's own key, as a person does with the signed file. The card carries the
// exact body the line must name.
pub async fn approve_action(server: &TestServer, token: &str, action_id: i64) -> HttpAnswer {
    let card_answer = call_admin(
        server,
        token,
        "get_action",
        json!({ "action_id": action_id }),
    )
    .await;
    assert_eq!(
        card_answer.status, 200,
        "the action must be readable before it is approved: {}",
        card_answer.body
    );
    let card = &card_answer.body["action"];
    let line = compose_test_approval_line(server, card);
    let signature = sign_text(&server.operator_key, &line);
    call_admin(server, token, "decide_action", json!({ "action_id": action_id, "verdict": "approve", "kid": server.operator_key.kid, "signature": signature })).await
}

// The only enrollment door: the owner creates a slot with the token's hash, and the device claims it with a signature.
pub async fn claim_operator_key(
    server: &TestServer,
    operator: &str,
    key: &GeneratedSigningKey,
) -> HttpAnswer {
    let token = generate_random_hex::<16>();
    let token_hash = compute_sha256_hex(token.as_bytes());
    let created = call_admin(
        server,
        &server.admin_token,
        "create_pending_key",
        json!({ "operator": operator, "token_hash": token_hash }),
    )
    .await;
    assert_eq!(
        created.status, 200,
        "the owner must create a pending slot: {}",
        created.body
    );

    let message =
        gate0_core::sign::compose_claim_message(&server.account_name, "ssh-ed25519", &token);
    let signature = sign_text(key, &message);
    let body = json!({ "token": token, "key_type": "ssh-ed25519", "public_key": format!("ssh-ed25519:{}", encode_lowercase_hex(&key.public_key)), "signature": signature }).to_string().into_bytes();
    send(
        "POST",
        format!("{}/v1/keys/claim", server.base_url),
        "",
        body,
    )
    .await
}

pub fn sign_text(key: &GeneratedSigningKey, text: &str) -> String {
    encode_lowercase_hex(
        &SigningKey::from_bytes(&key.secret_key)
            .sign(text.as_bytes())
            .to_bytes(),
    )
}
