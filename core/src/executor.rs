// The executor's side of gate0, shared by `gate0 proxy` and `gate0-hook`: the executor's key, the signed round trip to
// gate0, the check of a signed allow against the owner-signed policy file, and the state file that keeps what the
// executor accepted between runs.

use crate::backend::{HttpRequest, send_http_request_on_blocking_thread};
use crate::manifest::{ApprovalKey, LoadedManifest, load_manifest_for_executor};
use crate::sign::{
    ActionSignedFields, ApprovalLineFields, PollSignedFields, SignedFields, compose_approval_line,
    compose_signed_message, convert_to_tool_name, derive_executor_key_id, derive_public_key,
    validate_tool_name, verify_operator_signature,
};
use crate::util::{
    compute_sha256_hex, decode_hex_array, encode_lowercase_hex, format_unix_seconds_as_utc,
    generate_random_hex, read_unix_seconds,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const GATE0_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const MINIMUM_POLL_INTERVAL_MS: i64 = 250;
const MAXIMUM_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
// How often a repeated call asks gate0 whether people released its delayed action early, before the action's own time.
const EARLY_RELEASE_CHECK_SECONDS: i64 = 10;
pub const DEFAULT_EXECUTOR_KEY_ENV: &str = "GATE0_EXECUTOR_KEY";
// The reason an executor gives when gate0's decision itself was a block, as opposed to an answer that failed a check.
pub const BLOCKED_BY_GATE0: &str = "gate0 blocked this action";

// The executor's key: a stored secret gate0's own code signs with (SLH-DSA, the default, or the hybrid), or an opt-in
// Ed25519 key.
enum ExecutorSecret {
    Ed25519([u8; 32]),
    Stored { key_type: String, secret: Vec<u8> },
}

// The names an executor signs with: they lead every message it signs, so they are checked once, here.
pub struct ExecutorNames<'names> {
    pub gate0_url: &'names str,
    pub account_name: &'names str,
    pub actor: &'names str,
    pub executor: &'names str,
}

// *SECURITY*  -  The executor's private key lives here and is used only to sign its own actions and polls.
pub struct ExecutorIdentity {
    pub gate0_url: String,
    pub account_name: String,
    pub actor: String,
    pub executor: String,
    pub kid: String,
    secret: ExecutorSecret,
}

impl ExecutorIdentity {
    pub fn load(
        names: &ExecutorNames,
        key_text: &str,
        key_source: &str,
    ) -> Result<ExecutorIdentity, String> {
        crate::sign::validate_account_name(names.account_name)?;
        crate::sign::validate_signed_name("actor id", names.actor)?;
        crate::sign::validate_signed_name("executor id", names.executor)?;
        let (secret, kid) = parse_executor_secret(key_text, key_source)?;
        Ok(ExecutorIdentity {
            gate0_url: names.gate0_url.trim_end_matches('/').to_string(),
            account_name: names.account_name.to_string(),
            actor: names.actor.to_string(),
            executor: names.executor.to_string(),
            kid,
            secret,
        })
    }

    async fn sign(&self, message: String) -> Result<String, String> {
        match &self.secret {
            ExecutorSecret::Ed25519(secret_key) => Ok(crate::sign::sign_text(secret_key, &message)),
            ExecutorSecret::Stored { key_type, secret } => {
                crate::sign::sign_with_stored_secret_on_blocking_thread(
                    key_type.clone(),
                    secret.clone(),
                    message,
                )
                .await
            }
        }
    }
}

fn parse_executor_secret(text: &str, key_source: &str) -> Result<(ExecutorSecret, String), String> {
    let trimmed = text.trim();
    if trimmed.starts_with("slh-dsa-") {
        let (key_type, public_key) = crate::slhdsa::read_slh_dsa_secret(trimmed)
            .map_err(|error| format!("{key_source}: {error}"))?;
        let kid = derive_executor_key_id(key_type, &public_key);
        return Ok((
            ExecutorSecret::Stored {
                key_type: key_type.to_string(),
                secret: trimmed.as_bytes().to_vec(),
            },
            kid,
        ));
    }
    if trimmed.starts_with('{') {
        let secret = crate::hybrid::decode_hybrid_secret(trimmed.as_bytes())
            .map_err(|error| format!("{key_source}: {error}"))?;
        let kid = crate::hybrid::derive_hybrid_key_id(&secret.public_key);
        return Ok((
            ExecutorSecret::Stored {
                key_type: crate::hybrid::KEY_TYPE_HYBRID.to_string(),
                secret: trimmed.as_bytes().to_vec(),
            },
            kid,
        ));
    }
    let secret_key = decode_hex_array::<32>(trimmed).ok_or_else(|| format!("{key_source} must hold the contents of the file gate0 executor-key wrote, or exactly 32 bytes as 64 lowercase hex characters for an opt-in Ed25519 key"))?;
    let public_key = encode_lowercase_hex(&derive_public_key(&secret_key));
    Ok((
        ExecutorSecret::Ed25519(secret_key),
        derive_executor_key_id(crate::sign::KEY_TYPE_SSH_ED25519, &public_key),
    ))
}

// The executor's key text and where it came from: a file only its owner can read, or an environment variable.
pub fn read_executor_key_text(
    key_file: Option<&Path>,
    key_env: &str,
    trusted_owner: &FileOwner,
) -> Result<(String, String), String> {
    let Some(path) = key_file else {
        let text = std::env::var(key_env).map_err(|_| format!("set {key_env} to the executor's key, the contents of the file gate0 executor-key wrote (or 64 hex for an opt-in Ed25519 key), or name that file in executor_key_file"))?;
        return Ok((text, key_env.to_string()));
    };
    check_private_file(path, "the executor key file", trusted_owner)?;
    let text = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "cannot read the executor key file {}: {error}",
            path.display()
        )
    })?;
    Ok((text, path.display().to_string()))
}

// Who owns the executor's config, and so who alone may own the files it trusts. Elsewhere than Unix, file permissions are
// the operating system's ACLs, which gate0 does not read: keep these files in a folder only you can write.
pub struct FileOwner {
    #[cfg(unix)]
    uid: u32,
}

impl FileOwner {
    pub fn of(config_path: &Path) -> Result<FileOwner, String> {
        let metadata = std::fs::metadata(config_path).map_err(|error| {
            format!("cannot read the config {}: {error}", config_path.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(FileOwner {
                uid: metadata.uid(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Ok(FileOwner {})
        }
    }
}

// *SECURITY*  -  A key file and the state file are the config owner's alone: refused when another user owns them or their
// folder, when the group or others may read or write them, or when the folder lets the group or others replace them.
// Whoever could write them could write the config's owner pin as well, so they add no trust the config does not have.
#[cfg(unix)]
fn check_private_file(path: &Path, what: &str, trusted_owner: &FileOwner) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let folder_metadata = std::fs::metadata(folder).map_err(|error| {
        format!(
            "cannot read the folder of {what} {}: {error}",
            path.display()
        )
    })?;
    if folder_metadata.uid() != trusted_owner.uid || folder_metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{what} {} is in a folder another user owns or may write ({}, mode {:o}); keep it in a folder only the config's owner can write: chmod 700 {}",
            path.display(),
            folder.display(),
            folder_metadata.mode() & 0o7777,
            folder.display()
        ));
    }
    let Ok(metadata) = std::fs::metadata(path) else {
        return Ok(());
    };
    if metadata.uid() != trusted_owner.uid || metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "{what} {} is open to other users or owned by another user (mode {:o}); it must be the config owner's alone: chmod 600 {}",
            path.display(),
            metadata.mode() & 0o7777,
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_file(_path: &Path, _what: &str, _trusted_owner: &FileOwner) -> Result<(), String> {
    Ok(())
}

// The call an executor sends: the exact body gate0 hashes and the executor runs, and what is inside it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentCall {
    pub body: String,
    pub sha256: String,
    pub nonce: String,
    pub timestamp: i64,
    pub tool_name: String,
}

impl SentCall {
    // The tool, its arguments, the second it is sent in and a fresh nonce, with the actor's reason and the earlier calls of
    // the session when there are any.
    pub fn compose(
        tool_name: &str,
        arguments: &Value,
        context: Option<&Value>,
        previous: &[Value],
        timestamp: i64,
    ) -> SentCall {
        let nonce = generate_random_hex::<16>();
        let mut body =
            json!({ "tool": tool_name, "args": arguments, "timestamp": timestamp, "nonce": nonce });
        if let Some(context) = context {
            body["context"] = context.clone();
        }
        if !previous.is_empty() {
            body["previous"] = Value::Array(previous.to_vec());
        }
        let body = serde_json::to_string(&body).expect("a JSON value always serializes");
        let sha256 = compute_sha256_hex(body.as_bytes());
        SentCall {
            body,
            sha256,
            nonce,
            timestamp,
            tool_name: tool_name.to_string(),
        }
    }
}

// A call gate0 delayed, kept by its tool and arguments so the same call, made again, asks about this action instead of
// starting a new delay.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayedCall {
    pub call: SentCall,
    pub delayed_until: i64,
    // The last second this executor asked gate0 about the call, so a repeated call checks for an early release at most
    // every EARLY_RELEASE_CHECK_SECONDS.
    pub checked_at: i64,
}

// *SECURITY*  -  gate0 signs only allowlisted tool names, so an executor turns every other character of the harness's or
// the upstream's name into `_`; the tool still receives its own name. Two names that become the same gate0 name would read
// alike on a wallet's screen and in a rule, so the first name seen for a gate0 name is kept in the state file and any other
// is refused, across restarts too.
pub fn convert_and_pin_tool_name(
    state_file: &ExecutorStateFile,
    account_name: &str,
    original_name: &str,
) -> Result<String, String> {
    let tool_name = convert_to_tool_name(original_name);
    validate_tool_name(&tool_name)
        .map_err(|error| format!("the tool {original_name:?} cannot be gated: {error}"))?;
    state_file.update(account_name, |state| {
        let origin = state.tool_name_origins.entry(tool_name.clone()).or_insert_with(|| original_name.to_string());
        if origin != original_name {
            return Err(format!("the tools {origin:?} and {original_name:?} both become {tool_name:?} at gate0; rename one of them, or give each its own executor config and state file"));
        }
        Ok(())
    })?;
    Ok(tool_name)
}

pub fn compute_call_identity(tool_name: &str, arguments: &Value) -> String {
    compute_sha256_hex(format!("{tool_name}\n{arguments}").as_bytes())
}

pub fn describe_delayed_call(delayed_until: i64) -> String {
    format!(
        "gate0 delayed this call until {}, so a person can stop it: it can run then unless a person blocks it, or sooner if people release it early. Make the same call again to run it.",
        format_unix_seconds_as_utc(delayed_until)
    )
}

pub enum DelayedCallTake {
    NotWaiting,
    NotDue(i64),
    // Before its time: ask gate0 whether people released it early. The call stays waiting; it is taken only on an allow.
    CheckEarly(DelayedCall),
    Taken(DelayedCall),
}

// *SECURITY*  -  A due delayed call is taken out of the map under its lock, so of two callers resuming the same call only
// one can run it; the other finds no waiting call. Before its time the entry stays, and a repeated call may ask gate0
// about it at most every EARLY_RELEASE_CHECK_SECONDS.
pub fn take_due_delayed_call(
    delayed_calls: &mut BTreeMap<String, DelayedCall>,
    call_identity: &str,
    now_second: i64,
) -> DelayedCallTake {
    let Some(delayed) = delayed_calls.get_mut(call_identity) else {
        return DelayedCallTake::NotWaiting;
    };
    if now_second >= delayed.delayed_until {
        return DelayedCallTake::Taken(
            delayed_calls
                .remove(call_identity)
                .expect("the entry was just found under the same lock"),
        );
    }
    let next_check = delayed.checked_at + EARLY_RELEASE_CHECK_SECONDS;
    if now_second < next_check {
        return DelayedCallTake::NotDue(delayed.delayed_until);
    }
    delayed.checked_at = now_second;
    DelayedCallTake::CheckEarly(delayed.clone())
}

// *SECURITY*  -  A call people released early is taken only after gate0's allow for it verified, and only if the same
// action still waits, under the same lock as above: of two callers that both saw the release, one runs it.
pub fn take_released_delayed_call(
    delayed_calls: &mut BTreeMap<String, DelayedCall>,
    call_identity: &str,
    sha256: &str,
) -> bool {
    let is_waiting = delayed_calls
        .get(call_identity)
        .is_some_and(|delayed| delayed.call.sha256 == sha256);
    if is_waiting {
        delayed_calls.remove(call_identity);
    }
    is_waiting
}

// What an executor keeps between runs: the policy file it last accepted (its version, hash, the key that signed it and the
// owner it names), so a restart never accepts an older file or forgets a handover; the original name behind each gate0
// tool name; and, for a hook that lives for one call, the calls gate0 delayed. Every field is written every time; a file
// missing one is refused.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorState {
    pub account: String,
    pub policy_version: Option<u64>,
    pub policy_sha256: Option<String>,
    pub policy_signer: Option<String>,
    pub owner_key: Option<String>,
    pub tool_name_origins: BTreeMap<String, String>,
    pub delayed_calls: BTreeMap<String, DelayedCall>,
}

impl ExecutorState {
    fn start(account_name: &str) -> ExecutorState {
        ExecutorState {
            account: account_name.to_string(),
            policy_version: None,
            policy_sha256: None,
            policy_signer: None,
            owner_key: None,
            tool_name_origins: BTreeMap::new(),
            delayed_calls: BTreeMap::new(),
        }
    }
}

// The state file beside a config, for an executor whose config names none.
pub fn compose_default_state_path(config_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.state", config_path.display()))
}

pub struct ExecutorStateFile {
    path: PathBuf,
    trusted_owner: FileOwner,
}

impl ExecutorStateFile {
    pub fn new(path: PathBuf, trusted_owner: FileOwner) -> ExecutorStateFile {
        ExecutorStateFile {
            path,
            trusted_owner,
        }
    }

    // *SECURITY*  -  One process at a time reads, changes and writes the state, under an exclusive lock on a file beside
    // it. The new state goes to a temporary file that is renamed over the old one, so a crash leaves one whole state. A
    // change that fails writes nothing. A missing file starts empty; a damaged or foreign one is refused, never reset.
    pub fn update<T>(
        &self,
        account_name: &str,
        change: impl FnOnce(&mut ExecutorState) -> Result<T, String>,
    ) -> Result<T, String> {
        check_private_file(&self.path, "the executor state file", &self.trusted_owner)?;
        let lock_path = PathBuf::from(format!("{}.lock", self.path.display()));
        let lock_file = open_private_file(&lock_path, false)?;
        lock_file
            .lock()
            .map_err(|error| format!("cannot lock {}: {error}", lock_path.display()))?;

        let mut state = match std::fs::File::open(&self.path) {
            Ok(file) => {
                let mut text = String::new();
                file.take(MAXIMUM_STATE_FILE_BYTES)
                    .read_to_string(&mut text)
                    .map_err(|error| {
                        format!(
                            "cannot read the executor state file {}: {error}",
                            self.path.display()
                        )
                    })?;
                serde_json::from_str::<ExecutorState>(&text).map_err(|error| format!("the executor state file {} is damaged ({error}); delete it only if you trust the current policy file, which the next run then accepts as the first", self.path.display()))?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ExecutorState::start(account_name)
            }
            Err(error) => {
                return Err(format!(
                    "cannot open the executor state file {}: {error}",
                    self.path.display()
                ));
            }
        };
        if state.account != account_name {
            return Err(format!(
                "the executor state file {} belongs to account {:?}, not {account_name:?}; give each executor its own state_file",
                self.path.display(),
                state.account
            ));
        }

        let result = change(&mut state)?;
        let temporary_path = PathBuf::from(format!("{}.new", self.path.display()));
        let mut temporary = open_private_file(&temporary_path, true)?;
        let text = serde_json::to_string(&state).expect("the executor state always serializes");
        temporary
            .write_all(text.as_bytes())
            .and_then(|_| temporary.sync_all())
            .map_err(|error| format!("cannot write {}: {error}", temporary_path.display()))?;
        std::fs::rename(&temporary_path, &self.path).map_err(|error| {
            format!(
                "cannot replace the executor state file {}: {error}",
                self.path.display()
            )
        })?;
        Ok(result)
    }
}

// A file created for the owner alone; `is_replaced` truncates it.
fn open_private_file(path: &Path, is_replaced: bool) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(is_replaced);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))
}

// The owner-signed policy file, as this executor trusts it.
pub struct PolicyTrust {
    policy_file: PathBuf,
    pinned_owner: String,
    pub state_file: ExecutorStateFile,
    accepted: Mutex<Option<Arc<LoadedManifest>>>,
}

impl PolicyTrust {
    pub fn new(
        policy_file: PathBuf,
        owner_public_key: &str,
        state_file: ExecutorStateFile,
    ) -> PolicyTrust {
        let pinned_owner = if owner_public_key.contains(':') {
            owner_public_key.to_string()
        } else {
            format!("ed25519:{owner_public_key}")
        };
        PolicyTrust {
            policy_file,
            pinned_owner,
            state_file,
            accepted: Mutex::new(None),
        }
    }

    // *SECURITY*  -  The executor trusts its pinned owner key first, then the owner named by the last file it accepted,
    // which the state file keeps, so a handover is followed across restarts. The file it already accepted is checked again
    // against the key that signed it, as the server does: a handover file is signed by the old owner, so a restart still
    // loads it. The version never goes back and one version is one file, across restarts too. A file for another account
    // is refused before the state changes.
    pub fn load_current_policy(&self, account_name: &str) -> Result<Arc<LoadedManifest>, String> {
        let file_bytes = std::fs::read(&self.policy_file)
            .map_err(|error| format!("the policy file could not be read: {error}"))?;
        let file_sha256 = compute_sha256_hex(&file_bytes);
        let mut accepted = self
            .accepted
            .lock()
            .expect("the policy lock is never poisoned");
        if let Some(current) = accepted.as_ref()
            && current.sha256 == file_sha256
        {
            return Ok(current.clone());
        }

        let loaded = self.state_file.update(account_name, |state| {
            let named_owner = state.owner_key.clone().unwrap_or_else(|| self.pinned_owner.clone());
            let is_accepted_file = state.policy_sha256.as_deref() == Some(file_sha256.as_str());
            let trusted_owner = if is_accepted_file { state.policy_signer.clone().unwrap_or(named_owner) } else { named_owner };
            let loaded = load_manifest_for_executor(&self.policy_file, &trusted_owner)?;
            if loaded.manifest.account.name != account_name {
                return Err(format!("the policy file names account {:?} but this executor is for {account_name:?}", loaded.manifest.account.name));
            }
            let version = loaded.manifest.account.version;
            if let Some(floor) = state.policy_version {
                if version < floor {
                    return Err(format!("the policy file is v{version}, older than v{floor}, which this executor already accepted; a version never goes back"));
                }
                if version == floor && state.policy_sha256.as_deref() != Some(loaded.sha256.as_str()) {
                    return Err(format!("the policy file is v{version}, which this executor accepted with other bytes; one version is one file"));
                }
            }
            state.policy_version = Some(version);
            state.policy_sha256 = Some(loaded.sha256.clone());
            state.policy_signer = Some(trusted_owner);
            state.owner_key = Some(loaded.manifest.account.owner_key.clone());
            Ok(loaded)
        })?;
        let loaded = Arc::new(loaded);
        *accepted = Some(loaded.clone());
        Ok(loaded)
    }
}

// *SECURITY*  -  The executor signs the action with its key; no bearer token is used on the action path. It asks gate0 to
// hold the request until the decision, and waits for it no longer than wait_seconds.
pub async fn submit_action(
    identity: &ExecutorIdentity,
    call: &SentCall,
    wait_seconds: u64,
) -> Result<(u16, Value), String> {
    let fields = ActionSignedFields {
        account_name: &identity.account_name,
        actor_id: &identity.actor,
        executor_id: &identity.executor,
        kid: &identity.kid,
        sha256: &call.sha256,
        nonce: &call.nonce,
        timestamp_unix_seconds: call.timestamp,
    };
    let signature = identity
        .sign(crate::sign::compose_action_message(&fields))
        .await?;
    let headers = vec![
        (
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("x-gate0-kid".to_string(), identity.kid.clone()),
        ("Prefer".to_string(), "wait".to_string()),
    ];
    let request = HttpRequest {
        method: "POST",
        url: format!("{}/v1/action", identity.gate0_url),
        headers,
        body: crate::sign::compose_signed_body(&signature, call.body.as_bytes()),
        timeout: Duration::from_secs(wait_seconds),
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    Ok((
        response.status,
        serde_json::from_slice(&response.body).unwrap_or(Value::Null),
    ))
}

// The poll message names only the action, so its signature is made once per action and sent with every poll of it.
pub async fn poll_action(
    identity: &ExecutorIdentity,
    call: &SentCall,
    poll_signature: &mut Option<String>,
    timeout: Duration,
) -> Result<(u16, Value), String> {
    let signature = match poll_signature {
        Some(signature) => signature.clone(),
        None => {
            let fields = PollSignedFields {
                account_name: &identity.account_name,
                actor_id: &identity.actor,
                executor_id: &identity.executor,
                kid: &identity.kid,
                sha256: &call.sha256,
                nonce: &call.nonce,
            };
            let signature = identity
                .sign(crate::sign::compose_poll_message(&fields))
                .await?;
            *poll_signature = Some(signature.clone());
            signature
        }
    };
    let headers = vec![
        (
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("x-gate0-kid".to_string(), identity.kid.clone()),
    ];
    let request = HttpRequest {
        method: "POST",
        url: format!(
            "{}/v1/action/{}/{}",
            identity.gate0_url, call.sha256, call.nonce
        ),
        headers,
        body: crate::sign::compose_signed_body(&signature, &[]),
        timeout: timeout.min(GATE0_CALL_TIMEOUT),
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    Ok((
        response.status,
        serde_json::from_slice(&response.body).unwrap_or(Value::Null),
    ))
}

fn describe_missing_decision(wait_seconds: u64) -> String {
    format!(
        "no decision within {wait_seconds} s (pending_timeout_seconds); blocked by the executor"
    )
}

pub fn describe_gate0_error(status: u16, value: &Value) -> String {
    format!(
        "gate0 answered {status}: {} ({})",
        value["error"].as_str().unwrap_or("no error text"),
        value["fix"].as_str().unwrap_or("no fix given")
    )
}

// The one gate0 round trip. A 202 (not decided yet) is polled with the same key until a final answer or the wait ends;
// only a 200 is final, and only its allow is signed and verified, so a verification failure is an error, never an allow.
// A delay that ends after the wait comes back as its 202 answer, with delayed_until.
pub async fn request_decision(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    call: &SentCall,
    wait_seconds: u64,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(wait_seconds);
    // *SECURITY*  -  gate0 holds the request until its own review deadline, which may come after this executor's wait. The
    // executor stops at its wait: every sleep and every poll is cut to the time left, and an allow that arrives after the
    // wait is refused, so a hook ends before the harness's own timeout for it and never runs a call its caller gave up on.
    // The action stays undecided at gate0 until a person or the review deadline blocks it. Only a 202 waits: a 429 on
    // the submission means gate0 did not take the action, and is refused, never polled.
    let (mut status, mut decision) = match submit_action(identity, call, wait_seconds).await {
        Ok(answer) => answer,
        Err(_) if Instant::now() >= deadline => {
            return Err(describe_missing_decision(wait_seconds));
        }
        Err(error) => return Err(error),
    };
    if status == 429 {
        return Err(describe_gate0_error(status, &decision));
    }
    let mut poll_signature = None;
    loop {
        let is_waiting = status == 202 || status == 429;
        if !is_waiting {
            break;
        }
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(describe_missing_decision(wait_seconds));
        }
        let wait = Duration::from_millis(
            decision["retry_ms"]
                .as_i64()
                .unwrap_or(0)
                .max(MINIMUM_POLL_INTERVAL_MS) as u64,
        );
        let is_delayed = status == 202 && decision["delayed_until"].is_i64();
        if is_delayed && wait >= time_left {
            return Ok(decision);
        }
        if wait >= time_left {
            return Err(describe_missing_decision(wait_seconds));
        }
        tokio::time::sleep(wait).await;
        let time_left = deadline.saturating_duration_since(Instant::now());
        (status, decision) = match poll_action(identity, call, &mut poll_signature, time_left).await
        {
            Ok(answer) => answer,
            Err(_) if Instant::now() >= deadline => {
                return Err(describe_missing_decision(wait_seconds));
            }
            Err(error) => return Err(error),
        };
    }
    if status != 200 {
        return Err(describe_gate0_error(status, &decision));
    }
    if decision["allow"] == json!(true) {
        if Instant::now() >= deadline {
            return Err(format!(
                "gate0's allow came after the {wait_seconds} s wait (pending_timeout_seconds); blocked by the executor, because its caller may have given up"
            ));
        }
        verify_signed_allow(identity, trust, &decision, call)?;
    }
    Ok(decision)
}

pub enum DelayedOutcome {
    // gate0's signed allow, verified: run the call.
    Allowed,
    // Still delayed, until the new time: keep the call and refuse it for now.
    StillDelayed(DelayedCall),
    // gate0 could not be asked: keep the call and refuse it for now.
    Unanswered(DelayedCall, String),
    // Blocked, or an answer that does not verify: drop the call and refuse it.
    Refused(String),
}

// *SECURITY*  -  A call gate0 delayed is not submitted again: the executor asks gate0 about the delayed action itself, so
// the delay is not restarted, and runs it only on gate0's signed approval of those exact bytes. An answer that may change
// (a 429, a server error, no answer) keeps the call for the next try; a final one (a block, an unknown or expired action)
// drops it.
pub async fn ask_about_delayed_call(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    delayed: DelayedCall,
    wait_seconds: u64,
) -> DelayedOutcome {
    let (status, decision) = match poll_action(
        identity,
        &delayed.call,
        &mut None,
        Duration::from_secs(wait_seconds),
    )
    .await
    {
        Ok(answer) => answer,
        Err(error) => return DelayedOutcome::Unanswered(delayed, error),
    };
    if let Some(delayed_until) = decision["delayed_until"].as_i64().filter(|_| status == 202) {
        return DelayedOutcome::StillDelayed(DelayedCall {
            delayed_until,
            ..delayed
        });
    }
    let may_change = status == 202 || status == 429 || status >= 500;
    if may_change {
        return DelayedOutcome::Unanswered(delayed, describe_gate0_error(status, &decision));
    }
    if status != 200 {
        return DelayedOutcome::Refused(describe_gate0_error(status, &decision));
    }
    if decision["allow"] != json!(true) {
        return DelayedOutcome::Refused(BLOCKED_BY_GATE0.to_string());
    }
    match verify_signed_allow(identity, trust, &decision, &delayed.call) {
        Ok(()) => DelayedOutcome::Allowed,
        Err(error) => DelayedOutcome::Refused(error),
    }
}

pub fn verify_signed_allow(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    decision: &Value,
    call: &SentCall,
) -> Result<(), String> {
    if decision["sha256"].as_str() != Some(call.sha256.as_str())
        || decision["nonce"].as_str() != Some(call.nonce.as_str())
    {
        return Err("gate0's answer is for another action".to_string());
    }
    if decision["account"].as_str() != Some(identity.account_name.as_str()) {
        return Err("gate0's answer is for another account".to_string());
    }
    crate::sign::validate_tool_name(&call.tool_name)
        .map_err(|error| format!("the call cannot carry a signed approval: {error}"))?;
    verify_policy_approval(identity, trust, decision, call)
}

fn verify_one_signature(
    key: &ApprovalKey,
    message: &str,
    signature: &str,
    kid: &str,
) -> Result<(), String> {
    if !verify_operator_signature(
        &key.key_type,
        &key.public_key,
        message,
        signature,
        key.wallet_address.as_deref(),
    ) {
        return Err(format!(
            "the approval signature does not verify for the {} key {kid}",
            key.key_type
        ));
    }
    Ok(())
}

// *SECURITY*  -  The executor loads the owner-signed policy file, verifies its signature with the trusted owner key, and
// trusts only the machine key or the operator keys the file grants the tool. A file that does not verify blocks the
// call. A wallet key is verified against the address the signed file names, never one gate0 sends. Operators' approvals
// are checked against the line rebuilt from this executor's own body, its actor and the call's deadline, so gate0 cannot
// pass on an approval made for another call, another actor or other arguments; and the executor counts the distinct
// operators itself against the actor's approvals_required, so gate0 cannot turn one approval into a quorum.
fn verify_policy_approval(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    decision: &Value,
    call: &SentCall,
) -> Result<(), String> {
    // *SECURITY*  -  An allow carries exactly one proof: gate0's machine signature (`kid`, `sig`) or the operators'
    // `approvals`. An answer with both, neither, or a malformed one is refused, never read as whichever form verifies.
    let has_machine_fields = !decision["kid"].is_null() || !decision["sig"].is_null();
    let has_approvals = !decision["approvals"].is_null();
    if has_machine_fields && has_approvals {
        return Err("gate0's allow carries both a machine signature and operators' approvals; an allow carries exactly one".to_string());
    }
    if has_approvals
        && !decision["approvals"]
            .as_array()
            .is_some_and(|approvals| !approvals.is_empty())
    {
        return Err("gate0's allow carries malformed operators' approvals".to_string());
    }
    if !has_approvals && (!decision["kid"].is_string() || !decision["sig"].is_string()) {
        return Err("gate0's allow carries no valid signature".to_string());
    }
    let loaded = trust.load_current_policy(&identity.account_name)?;
    if !loaded
        .manifest
        .names_executor_key(&identity.actor, &identity.kid)
    {
        return Err(format!(
            "the signed policy file does not name this executor's key {} for actor {}; ask the owner to add it",
            identity.kid, identity.actor
        ));
    }
    let Some(approvals) = decision["approvals"].as_array() else {
        let kid = decision["kid"].as_str().unwrap_or_default();
        if !loaded.manifest.is_machine_kid(kid) {
            return Err(format!(
                "gate0's allow is signed by {kid:?}, which is not a machine key of the signed policy file"
            ));
        }
        let machine_key =
            loaded
                .manifest
                .find_decision_key(&identity.actor, kid, &call.tool_name)?;
        let expires_unix_seconds = decision["exp"].as_i64().unwrap_or(0);
        if expires_unix_seconds <= read_unix_seconds() {
            return Err("the approval has already expired".to_string());
        }
        let message = compose_signed_message(&SignedFields {
            tool_name: &call.tool_name,
            sha256: &call.sha256,
            expires_unix_seconds,
            account_name: &identity.account_name,
        });
        return verify_one_signature(
            &machine_key,
            &message,
            decision["sig"].as_str().unwrap_or_default(),
            kid,
        );
    };

    let deadline = call.timestamp + loaded.manifest.read_review_seconds(&identity.actor)?;
    if deadline <= read_unix_seconds() {
        return Err("the call's deadline has passed; the approval came too late".to_string());
    }
    // *SECURITY*  -  The answer must agree with the deadline this executor derives: an `exp` that differs is an
    // inconsistent answer, refused rather than trusted either way.
    if decision["exp"].as_i64() != Some(deadline) {
        return Err(format!(
            "gate0's answer says exp {}, but this call's deadline is {deadline}",
            decision["exp"]
        ));
    }
    let fields = ApprovalLineFields {
        account_name: &identity.account_name,
        actor_id: &identity.actor,
        tool_name: &call.tool_name,
        body: call.body.as_bytes(),
        expires_unix_seconds: deadline,
        line_characters: loaded.manifest.read_longest_line_to_sign(&identity.actor)?,
    };
    let line = compose_approval_line(&fields)?;

    let approvals_required = loaded
        .manifest
        .resolve_actor(&identity.actor)?
        .approvals_required as usize;
    let mut approving_operators = HashSet::new();
    for approval in approvals {
        let kid = approval["kid"].as_str().unwrap_or_default();
        let operator_key =
            loaded
                .manifest
                .find_approval_key(&identity.actor, kid, &call.tool_name)?;
        verify_one_signature(
            &operator_key,
            &line,
            approval["sig"].as_str().unwrap_or_default(),
            kid,
        )?;
        approving_operators.insert(operator_key.operator);
    }
    if approving_operators.len() < approvals_required {
        return Err(format!(
            "gate0's allow carries the approvals of {} distinct operators, but the signed policy file requires {approvals_required} for actor {}",
            approving_operators.len(),
            identity.actor
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // *SECURITY*  -  Two resumptions of one delayed call: only the first gets it, so it can run at most once.
    #[test]
    fn a_due_delayed_call_is_taken_once() {
        let mut delayed_calls = BTreeMap::new();
        let call = SentCall {
            body: String::new(),
            sha256: "s".to_string(),
            nonce: "n".to_string(),
            timestamp: 1,
            tool_name: "t".to_string(),
        };
        delayed_calls.insert(
            "call".to_string(),
            DelayedCall {
                call,
                delayed_until: 100,
                checked_at: 85,
            },
        );
        assert!(
            matches!(
                take_due_delayed_call(&mut delayed_calls, "call", 90),
                DelayedCallTake::NotDue(100)
            ),
            "before its time, and soon after a check, the call waits and stays"
        );
        assert!(
            matches!(
                take_due_delayed_call(&mut delayed_calls, "call", 95),
                DelayedCallTake::CheckEarly(_)
            ),
            "a repeated call may ask whether people released it early"
        );
        assert!(
            matches!(
                take_due_delayed_call(&mut delayed_calls, "call", 96),
                DelayedCallTake::NotDue(100)
            ),
            "the call still waits after an early check, and the next check waits its turn"
        );
        assert!(
            !take_released_delayed_call(&mut delayed_calls, "call", "other"),
            "an early release takes only the same action"
        );
        assert!(
            matches!(
                take_due_delayed_call(&mut delayed_calls, "call", 100),
                DelayedCallTake::Taken(_)
            ),
            "the first caller after its time takes it"
        );
        assert!(
            matches!(
                take_due_delayed_call(&mut delayed_calls, "call", 100),
                DelayedCallTake::NotWaiting
            ),
            "a second caller finds nothing to run"
        );
    }

    // *SECURITY*  -  A state file another user may write is refused, and so is one in a folder others may write; a state
    // file that changes nothing is never written when its change fails.
    #[cfg(unix)]
    #[test]
    fn the_state_file_is_refused_when_other_users_may_write_it_or_its_folder() {
        use std::os::unix::fs::PermissionsExt;
        let folder =
            std::env::temp_dir().join(format!("gate0-state-test-{}", generate_random_hex::<6>()));
        std::fs::create_dir_all(&folder).expect("the test folder is created");
        let config = folder.join("hook.toml");
        std::fs::write(&config, "").expect("the test config is written");
        let state_path = folder.join("hook.toml.state");

        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("the folder becomes private");
        let state_file = ExecutorStateFile::new(
            state_path.clone(),
            FileOwner::of(&config).expect("the config has an owner"),
        );
        state_file
            .update("acme", |state| {
                state.policy_version = Some(3);
                Ok(())
            })
            .expect("a private state file is written");
        let refused_change: Result<(), String> = state_file.update("acme", |state| {
            state.policy_version = Some(1);
            Err("refused".to_string())
        });
        assert!(refused_change.is_err(), "a failed change is an error");
        assert_eq!(
            state_file.update("acme", |state| Ok(state.policy_version)),
            Ok(Some(3)),
            "a failed change must write nothing"
        );
        assert!(
            state_file.update("other", |_| Ok(())).is_err(),
            "a state file of another account must be refused"
        );

        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o666))
            .expect("the state file is opened up");
        assert!(
            state_file.update("acme", |_| Ok(())).is_err(),
            "a state file others may write must be refused"
        );
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))
            .expect("the state file is private again");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o777))
            .expect("the folder is opened up");
        assert!(
            state_file.update("acme", |_| Ok(())).is_err(),
            "a state file in a folder others may write must be refused"
        );
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("the folder is private again");
        std::fs::remove_dir_all(&folder).expect("the test folder is removed");
    }

    // *SECURITY*  -  Two tool names that become one gate0 name are refused, the second one, across restarts.
    #[cfg(unix)]
    #[test]
    fn two_tool_names_that_become_one_gate0_name_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let folder =
            std::env::temp_dir().join(format!("gate0-tool-names-{}", generate_random_hex::<6>()));
        std::fs::create_dir_all(&folder).expect("the test folder is created");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("the folder becomes private");
        let config = folder.join("hook.toml");
        std::fs::write(&config, "").expect("the test config is written");
        let open_state = || {
            ExecutorStateFile::new(
                folder.join("hook.toml.state"),
                FileOwner::of(&config).expect("the config has an owner"),
            )
        };
        assert_eq!(
            convert_and_pin_tool_name(&open_state(), "acme", "mcp__my-server__query"),
            Ok("mcp__my_server__query".to_string()),
            "a name with a dash is converted and pinned"
        );
        assert!(
            convert_and_pin_tool_name(&open_state(), "acme", "mcp__my_server__query").is_err(),
            "another name that becomes the same gate0 name must be refused, after a restart too"
        );
        assert!(
            convert_and_pin_tool_name(&open_state(), "acme", "mcp__my-server__query").is_ok(),
            "the pinned name keeps working"
        );
        assert!(
            convert_and_pin_tool_name(&open_state(), "acme", &"t".repeat(65)).is_err(),
            "a name longer than 64 characters cannot be gated"
        );
        std::fs::remove_dir_all(&folder).expect("the test folder is removed");
    }

    // *SECURITY*  -  After a handover the state names the new owner, but the file that made the handover is signed by the
    // old one: a restarted executor must still load that file, then follow the new owner and refuse the old one.
    #[cfg(unix)]
    #[test]
    fn a_restarted_executor_loads_the_handover_file_and_then_trusts_only_the_new_owner() {
        use crate::manifest::{
            OwnerSecret, sign_policy_file_with_key, sign_policy_file_with_key_and_accept,
        };
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!(
            "gate0-handover-restart-{}",
            generate_random_hex::<6>()
        ));
        std::fs::create_dir_all(&folder).expect("the test folder is created");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("the folder becomes private");
        let config = folder.join("hook.toml");
        std::fs::write(&config, "").expect("the test config is written");
        let policy_path = folder.join("policy.toml");
        let (first, second) = (
            crate::sign::generate_signing_key(),
            crate::sign::generate_signing_key(),
        );
        let first_owner = format!(
            "ssh-ed25519:{}",
            crate::util::encode_lowercase_hex(&first.public_key)
        );
        let second_owner = format!(
            "ssh-ed25519:{}",
            crate::util::encode_lowercase_hex(&second.public_key)
        );
        let start_executor = || {
            PolicyTrust::new(
                policy_path.clone(),
                &first_owner,
                ExecutorStateFile::new(
                    folder.join("hook.toml.state"),
                    FileOwner::of(&config).expect("the config has an owner"),
                ),
            )
        };

        std::fs::write(
            &policy_path,
            crate::manifest::tests::valid_file(&first_owner),
        )
        .expect("v1 is written");
        sign_policy_file_with_key(&policy_path, &OwnerSecret::Ed25519(first.secret_key))
            .expect("the first owner signs v1");
        assert!(
            start_executor().load_current_policy("acme").is_ok(),
            "the pinned owner's v1 loads"
        );

        std::fs::write(
            &policy_path,
            crate::manifest::tests::valid_file(&second_owner).replace("version = 1", "version = 2"),
        )
        .expect("v2 is written");
        sign_policy_file_with_key_and_accept(
            &policy_path,
            &OwnerSecret::Ed25519(first.secret_key),
            &OwnerSecret::Ed25519(second.secret_key),
        )
        .expect("the first owner hands over and the second accepts");
        assert!(
            start_executor().load_current_policy("acme").is_ok(),
            "the handover file loads"
        );
        let restarted = start_executor().load_current_policy("acme");
        assert!(
            restarted.is_ok(),
            "a restarted executor must still load the handover file the old owner signed: {:?}",
            restarted.err()
        );

        std::fs::write(
            &policy_path,
            crate::manifest::tests::valid_file(&second_owner).replace("version = 1", "version = 3"),
        )
        .expect("v3 is written");
        sign_policy_file_with_key_and_accept(
            &policy_path,
            &OwnerSecret::Ed25519(first.secret_key),
            &OwnerSecret::Ed25519(second.secret_key),
        )
        .expect("the old owner signs v3 with an accept");
        assert!(
            start_executor().load_current_policy("acme").is_err(),
            "after the handover the old owner's signature on a new version must be refused"
        );
        sign_policy_file_with_key(&policy_path, &OwnerSecret::Ed25519(second.secret_key))
            .expect("the new owner signs v3");
        assert!(
            start_executor().load_current_policy("acme").is_ok(),
            "the new owner's v3 loads"
        );
        std::fs::remove_dir_all(&folder).expect("the test folder is removed");
    }
}
