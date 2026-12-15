// gate0's always-on review strip: a thin, borderless, always-on-top window at the top center of the
// screen. It slides down when an action waits, with Block on the left and Approve on the right. Hovering it marks the
// operator online; its background polls never do. It signs approvals with this device's own key, asks the
// operator's FIDO security key itself through ssh-keygen, or shows the exact text for a hardware wallet, whichever the
// signed policy file names; no one pastes a command. A passkey needs a platform
// authenticator, which WebKitGTK on Linux lacks: the strip says so and points to the panel.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use gate0_core::backend::{HttpRequest, send_http_request_on_blocking_thread};
use gate0_core::eip191::KEY_TYPE_EIP191;
use gate0_core::fido::{KEY_TYPE_FIDO_ED25519, SSHSIG_NAMESPACE};
use gate0_core::sign::{
    ADVISORY_NOT_COMPLIANT_LABEL, ApprovalLineFields, DEFAULT_PER_ACTION_KEY_TYPE,
    MAXIMUM_APPROVAL_LINE_CHARACTERS, MINIMUM_APPROVAL_LINE_CHARACTERS, compose_approval_line,
    compose_claim_message, derive_operator_key_id, read_exact_arguments_text,
    sign_with_stored_secret_on_blocking_thread, validate_account_name, validate_pending_token,
    validate_signed_name, validate_tool_name,
};
use gate0_core::slhdsa::{generate_slh_dsa_key, read_slh_dsa_secret};
use gate0_core::util::{compute_sha256_hex, read_unix_seconds};
use gate0_core::wallet::KEY_TYPE_BIP322;
use gate0_core::webauthn::KEY_TYPE_WEBAUTHN;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{LogicalSize, Manager, PhysicalPosition, State, WebviewWindow};

// The strip is 680 px wide; the window keeps 24 px on each side, where the count badge hangs off its left edge.
const STRIP_WIDTH: f64 = 728.0;
const COLLAPSED_HEIGHT: f64 = 64.0;
// An open panel's window fits its content, as the page measured it, up to the monitor's height less this margin.
const SCREEN_MARGIN: f64 = 48.0;
// Used only when the page sent no height or the monitor is unknown.
const OPEN_PANEL_FALLBACK_HEIGHT: f64 = 560.0;
const GATE0_TIMEOUT: Duration = Duration::from_secs(15);
const CONFIG_FILE: &str = "config.json";
const DEVICE_KEY_FILE: &str = "device.key";
const DEVICE_KEY_TYPE: &str = DEFAULT_PER_ACTION_KEY_TYPE;
const CONFIG_DIRECTORY_ENV: &str = "GATE0_STRIP_CONFIG_DIR";
const QUEUE_LIMIT: i64 = 50;
const SECURITY_KEY_ENV: &str = "GATE0_STRIP_SECURITY_KEY";
const SECURITY_KEY_TOUCH_TIME: Duration = Duration::from_secs(60);
const SECURITY_KEY_POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Serialize, Deserialize)]
struct StripConfig {
    gate0_url: String,
    token: String,
}

// The device key is a software operator key: SLH-DSA-SHA2-128s, gate0's default for a key that signs on every action. Its
// stored secret names its type, and its public half is kept beside it.
struct DeviceKey {
    stored_secret: String,
    public_key: String,
}

struct StripState {
    config_directory: PathBuf,
    config: Mutex<Option<StripConfig>>,
    device_key: DeviceKey,
    prepared_approval: Mutex<Option<PreparedApproval>>,
}

// *SECURITY*  -  The approval terms the operator was shown, frozen until they decide: the strip signs exactly this line
// with this signer, never terms fetched again after the operator looked.
struct PreparedApproval {
    action_id: i64,
    line: String,
    signer: OwnSigner,
}

impl StripState {
    fn read_config(&self) -> Result<StripConfig, String> {
        self.config
            .lock()
            .expect("the config lock is never poisoned")
            .clone()
            .ok_or_else(|| "the strip is not connected to gate0 yet".to_string())
    }

    fn read_device_kid(&self) -> String {
        derive_operator_key_id(DEVICE_KEY_TYPE, &self.device_key.public_key)
    }
}

// *SECURITY*  -  The token and the device key are readable by this user only.
fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    file.write_all(contents)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

fn load_or_create_device_key(config_directory: &Path) -> Result<DeviceKey, String> {
    let path = config_directory.join(DEVICE_KEY_FILE);
    if let Ok(text) = std::fs::read_to_string(&path) {
        let stored_secret = text.trim().to_string();
        let (key_type, public_key) = read_slh_dsa_secret(&stored_secret).map_err(|error| format!("{} is not this strip's {DEVICE_KEY_TYPE} device key ({error}); delete it to make a new one, then claim it again", path.display()))?;
        if key_type != DEVICE_KEY_TYPE {
            return Err(format!(
                "{} holds a {key_type} key, not {DEVICE_KEY_TYPE}; delete it to make a new one, then claim it again",
                path.display()
            ));
        }
        return Ok(DeviceKey {
            stored_secret,
            public_key,
        });
    }
    let generated = generate_slh_dsa_key(DEVICE_KEY_TYPE)?;
    write_private_file(&path, generated.stored_secret.as_bytes())?;
    Ok(DeviceKey {
        stored_secret: generated.stored_secret,
        public_key: generated.public_key,
    })
}

// SLH-DSA takes about a fifth of a second to sign, so the device key signs on a blocking thread.
async fn sign_with_device_key(device_key: &DeviceKey, line: &str) -> Result<String, String> {
    sign_with_stored_secret_on_blocking_thread(
        DEVICE_KEY_TYPE.to_string(),
        device_key.stored_secret.as_bytes().to_vec(),
        line.to_string(),
    )
    .await
}

fn read_config_file(config_directory: &Path) -> Option<StripConfig> {
    let text = std::fs::read_to_string(config_directory.join(CONFIG_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

async fn call_gate0(
    config: &StripConfig,
    operation: &str,
    arguments: Value,
) -> Result<Value, String> {
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "Authorization".to_string(),
            format!("Bearer {}", config.token),
        ),
    ];
    let request = HttpRequest {
        method: "POST",
        url: format!("{}/v1/admin/{operation}", config.gate0_url),
        headers,
        body: arguments.to_string().into_bytes(),
        timeout: GATE0_TIMEOUT,
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    let answer: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    if response.status != 200 {
        return Err(format!(
            "{} ({})",
            answer["error"].as_str().unwrap_or("gate0 refused the call"),
            answer["fix"].as_str().unwrap_or("no fix given")
        ));
    }
    Ok(answer)
}

#[tauri::command]
fn read_status(state: State<'_, StripState>) -> Value {
    let config = state
        .config
        .lock()
        .expect("the config lock is never poisoned")
        .clone();
    json!({ "configured": config.is_some(), "gate0_url": config.map(|config| config.gate0_url), "device_key": format!("{DEVICE_KEY_TYPE}:{}", state.device_key.public_key), "device_kid": state.read_device_kid() })
}

// The only enrollment door: the owner issues a pending token, and a key claims it with a signature.
async fn post_key_claim(gate0_url: &str, body: Value) -> Result<(), String> {
    let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let request = HttpRequest {
        method: "POST",
        url: format!("{}/v1/keys/claim", gate0_url.trim().trim_end_matches('/')),
        headers,
        body: body.to_string().into_bytes(),
        timeout: GATE0_TIMEOUT,
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    if response.status != 200 {
        let answer: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        return Err(format!(
            "{} ({})",
            answer["error"]
                .as_str()
                .unwrap_or("gate0 refused the claim"),
            answer["fix"].as_str().unwrap_or("no fix given")
        ));
    }
    Ok(())
}

// The account a claim names comes from gate0's published keys: a claim may come before the strip holds a token. A wrong
// name only makes gate0 refuse the claim.
async fn read_published_account_name(gate0_url: &str) -> Result<String, String> {
    let request = HttpRequest {
        method: "GET",
        url: format!(
            "{}/.well-known/gate0-keys",
            gate0_url.trim().trim_end_matches('/')
        ),
        headers: Vec::new(),
        body: Vec::new(),
        timeout: GATE0_TIMEOUT,
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    let published: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let account_name = published["keys"][0]["account"]
        .as_str()
        .ok_or("gate0 publishes no account name at /.well-known/gate0-keys")?
        .to_string();
    validate_account_name(&account_name)?;
    Ok(account_name)
}

// The line a key signs to claim a pending slot: "gate0 CLAIM KEY (<account>): <key_type> <token>".
fn compose_claim_line(
    account_name: &str,
    key_type: &str,
    pending_token: &str,
) -> Result<String, String> {
    validate_account_name(account_name)?;
    validate_pending_token(pending_token.trim())?;
    Ok(compose_claim_message(
        account_name,
        key_type,
        pending_token.trim(),
    ))
}

async fn claim_pending_key(
    config: &StripConfig,
    account_name: &str,
    device_key: &DeviceKey,
    pending_token: &str,
) -> Result<(), String> {
    let message = compose_claim_line(account_name, DEVICE_KEY_TYPE, pending_token)?;
    let body = json!({ "token": pending_token.trim(), "key_type": DEVICE_KEY_TYPE, "public_key": format!("{DEVICE_KEY_TYPE}:{}", device_key.public_key), "signature": sign_with_device_key(device_key, &message).await? });
    post_key_claim(&config.gate0_url, body).await
}

// The OpenSSH security key the strip signs with: GATE0_STRIP_SECURITY_KEY, or ~/.ssh/id_ed25519_sk.
fn locate_security_key() -> Result<PathBuf, String> {
    if let Ok(path) = std::env::var(SECURITY_KEY_ENV) {
        return Ok(PathBuf::from(path));
    }
    let home = std::env::var("HOME").map_err(|_| {
        format!("set {SECURITY_KEY_ENV} to your security key's file (id_ed25519_sk)")
    })?;
    Ok(Path::new(&home).join(".ssh").join("id_ed25519_sk"))
}

// *SECURITY*  -  The strip runs the user's own ssh-keygen with the line on standard input and no shell, so nothing an actor
// wrote can run as a command. The key blinks, the operator touches it, and an unanswered touch ends the signing.
fn sign_with_security_key(message: &str) -> Result<String, String> {
    let key_file = locate_security_key()?;
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_file)
        .args(["-n", SSHSIG_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!(
                "cannot run ssh-keygen (OpenSSH 8.2 or newer signs with a security key): {error}"
            )
        })?;
    {
        let mut input = child.stdin.take().expect("ssh-keygen's input is piped");
        input
            .write_all(message.as_bytes())
            .map_err(|error| format!("cannot hand the line to ssh-keygen: {error}"))?;
    }
    let touch_deadline = Instant::now() + SECURITY_KEY_TOUCH_TIME;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("ssh-keygen failed: {error}"))?
        {
            break status;
        }
        if Instant::now() > touch_deadline {
            let _ = child.kill();
            return Err(format!(
                "the security key was not touched within {} s; approve again",
                SECURITY_KEY_TOUCH_TIME.as_secs()
            ));
        }
        std::thread::sleep(SECURITY_KEY_POLL);
    };
    let mut signature = String::new();
    let mut errors = String::new();
    child
        .stdout
        .take()
        .expect("ssh-keygen's output is piped")
        .read_to_string(&mut signature)
        .map_err(|error| format!("cannot read ssh-keygen's signature: {error}"))?;
    child
        .stderr
        .take()
        .expect("ssh-keygen's errors are piped")
        .read_to_string(&mut errors)
        .map_err(|error| format!("cannot read ssh-keygen's errors: {error}"))?;
    if !status.success() || !signature.contains("BEGIN SSH SIGNATURE") {
        return Err(format!(
            "ssh-keygen did not sign with {}: {}",
            key_file.display(),
            errors.trim()
        ));
    }
    Ok(signature)
}

async fn sign_with_security_key_in_background(message: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || sign_with_security_key(&message))
        .await
        .map_err(|error| format!("the security-key signing stopped: {error}"))?
}

// A wallet claims a slot in two steps: the strip composes the claim line, the operator signs it on the wallet, and the
// strip sends the signature with the address. gate0 stores only the address's hash. The wallet is a
// Bitcoin wallet (bip322) or an Ethereum wallet (eip191).
fn read_wallet_key_type(key_type: &str) -> Result<&'static str, String> {
    match key_type {
        KEY_TYPE_BIP322 => Ok(KEY_TYPE_BIP322),
        KEY_TYPE_EIP191 => Ok(KEY_TYPE_EIP191),
        other => Err(format!(
            "{other:?} is not a wallet type; choose bip322 or eip191"
        )),
    }
}

#[tauri::command]
async fn compose_wallet_claim(
    gate0_url: String,
    pending_token: String,
    key_type: String,
) -> Result<Value, String> {
    let account_name = read_published_account_name(&gate0_url).await?;
    Ok(
        json!({ "message": compose_claim_line(&account_name, read_wallet_key_type(&key_type)?, &pending_token)? }),
    )
}

#[tauri::command]
async fn claim_wallet_key(
    gate0_url: String,
    pending_token: String,
    key_type: String,
    address: String,
    signature: String,
) -> Result<(), String> {
    let body = json!({ "token": pending_token.trim(), "key_type": read_wallet_key_type(&key_type)?, "public_key": address.trim(), "signature": signature.trim() });
    post_key_claim(&gate0_url, body).await
}

// The security key claims its slot here: the strip reads the key's public line, signs the claim line with ssh-keygen while
// the operator touches the key, and sends both.
#[tauri::command]
async fn claim_security_key(gate0_url: String, pending_token: String) -> Result<(), String> {
    let account_name = read_published_account_name(&gate0_url).await?;
    let message = compose_claim_line(&account_name, KEY_TYPE_FIDO_ED25519, &pending_token)?;
    let public_key_file = locate_security_key()?.with_extension("pub");
    let public_key = std::fs::read_to_string(&public_key_file)
        .map_err(|error| format!("cannot read {}: {error}", public_key_file.display()))?;
    let signature = sign_with_security_key_in_background(message).await?;
    let body = json!({ "token": pending_token.trim(), "key_type": KEY_TYPE_FIDO_ED25519, "public_key": public_key.trim(), "signature": signature.trim() });
    post_key_claim(&gate0_url, body).await
}

#[tauri::command]
async fn configure(
    state: State<'_, StripState>,
    gate0_url: String,
    token: String,
    pending_token: String,
) -> Result<Value, String> {
    let config = StripConfig {
        gate0_url: gate0_url.trim().trim_end_matches('/').to_string(),
        token: token.trim().to_string(),
    };
    let session = call_gate0(&config, "get_session", json!({})).await?;
    if session["operator_id"].is_null() {
        return Err("use an operator's token here, not a machine token".to_string());
    }
    if !pending_token.trim().is_empty() {
        let account_name = session["account_name"]
            .as_str()
            .ok_or("gate0 sent no account name")?;
        claim_pending_key(&config, account_name, &state.device_key, &pending_token).await?;
    }

    let config_text = serde_json::to_vec_pretty(&config).expect("a config always serializes");
    write_private_file(&state.config_directory.join(CONFIG_FILE), &config_text)?;
    *state
        .config
        .lock()
        .expect("the config lock is never poisoned") = Some(config);
    Ok(session)
}

// The background poll passes "presence": "away", so a strip left running does not keep its operator marked online.
#[tauri::command]
async fn poll_queue(state: State<'_, StripState>) -> Result<Value, String> {
    let config = state.read_config()?;
    let session = call_gate0(&config, "get_session", json!({ "presence": "away" })).await?;
    let queue = call_gate0(
        &config,
        "list_queue",
        json!({ "lane": "pending", "limit": QUEUE_LIMIT, "presence": "away" }),
    )
    .await?;
    let operator_id = session["operator_id"].clone();
    let items: Vec<Value> = queue["actions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|item| {
            item["assigned_operator_id"].is_null() || item["assigned_operator_id"] == operator_id
        })
        .collect();
    // A delayed action runs by itself unless someone blocks it, so the strip announces it too.
    let samples = call_gate0(
        &config,
        "list_queue",
        json!({ "lane": "samples", "limit": QUEUE_LIMIT, "presence": "away" }),
    )
    .await?;
    let delayed: Vec<Value> = samples["actions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|item| item["decision"] == json!("delayed"))
        .collect();
    let policy = call_gate0(&config, "get_policy", json!({ "presence": "away" })).await?;
    let beeps = policy["policy"]["beep_on_delayed_action"] == json!(true);
    Ok(
        json!({ "items": items, "delayed": delayed, "operator": session["operator_name"], "beep_on_delayed_action": beeps }),
    )
}

#[tauri::command]
async fn mark_present(state: State<'_, StripState>) -> Result<(), String> {
    call_gate0(&state.read_config()?, "get_session", json!({}))
        .await
        .map(|_| ())
}

// Which of the operator's keys signs an approval here: this device's key when the signed file names it, else a FIDO
// security key the strip asks through ssh-keygen, else a wallet the operator signs on.
enum OwnSigner {
    Device,
    SecurityKey {
        kid: String,
        label: String,
    },
    Wallet {
        key_type: &'static str,
        kid: String,
        address: String,
        label: String,
    },
}

async fn select_own_signer(
    state: &StripState,
    config: &StripConfig,
    signers: &Value,
) -> Result<OwnSigner, String> {
    let session = call_gate0(config, "get_session", json!({ "presence": "away" })).await?;
    let operator_name = session["operator_name"]
        .as_str()
        .ok_or("gate0 sent no operator name")?;
    let own_keys: Vec<Value> = signers["operators"][operator_name]["keys"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|key| key["retired"] == json!(false))
        .collect();
    let device_kid = state.read_device_kid();
    if own_keys.iter().any(|key| key["kid"] == json!(device_kid)) {
        return Ok(OwnSigner::Device);
    }
    let read_kid = |key: &Value| {
        key["kid"]
            .as_str()
            .map(str::to_string)
            .ok_or("gate0 sent a key without its kid".to_string())
    };
    if let Some(key) = own_keys
        .iter()
        .find(|key| key["key_type"] == json!(KEY_TYPE_FIDO_ED25519))
    {
        let kid = read_kid(key)?;
        return Ok(OwnSigner::SecurityKey {
            label: format!("security key · {kid} · {ADVISORY_NOT_COMPLIANT_LABEL}"),
            kid,
        });
    }
    for wallet_type in [KEY_TYPE_BIP322, KEY_TYPE_EIP191] {
        let Some(key) = own_keys
            .iter()
            .find(|key| key["key_type"] == json!(wallet_type))
        else {
            continue;
        };
        let kid = read_kid(key)?;
        let address = key["key"]
            .as_str()
            .and_then(|text| text.strip_prefix(&format!("{wallet_type}:")))
            .ok_or("gate0 sent a wallet key without its address")?
            .to_string();
        return Ok(OwnSigner::Wallet {
            key_type: wallet_type,
            label: format!("wallet · {kid} · {address} · {ADVISORY_NOT_COMPLIANT_LABEL}"),
            kid,
            address,
        });
    }
    if own_keys
        .iter()
        .any(|key| key["key_type"] == json!(KEY_TYPE_WEBAUTHN))
    {
        return Err("the signed file names a passkey for you, and this strip cannot use one (WebKitGTK has no passkey support): approve in the panel, or claim this device's key".to_string());
    }
    Ok(OwnSigner::Device)
}

// *SECURITY*  -  The line an operator signs, rebuilt here from the action gate0 holds with the composer gate0 and the executors
// use: the account from the session, the actor and the exact body from the action, the deadline from the body's
// timestamp and the actor's review window in the signed file. The strip never signs a line its page hands it.
async fn compose_approval_terms(
    config: &StripConfig,
    signers: &Value,
    action_id: i64,
) -> Result<Value, String> {
    let session = call_gate0(config, "get_session", json!({ "presence": "away" })).await?;
    let account_name = session["account_name"]
        .as_str()
        .ok_or("gate0 sent no account name")?
        .to_string();
    validate_account_name(&account_name)?;
    let action = call_gate0(
        config,
        "get_action",
        json!({ "action_id": action_id, "presence": "away" }),
    )
    .await?["action"]
        .clone();
    let body = action["body"]
        .as_str()
        .ok_or("gate0 sent the action without its body")?
        .to_string();
    let actor_id = action["actor"]
        .as_str()
        .ok_or("gate0 sent the action without its actor")?
        .to_string();
    validate_signed_name("actor id", &actor_id)?;
    let parsed: Value = serde_json::from_str(&body)
        .map_err(|_| "the action's body is not JSON, so no approval can name it".to_string())?;
    let tool_name = parsed["tool"]
        .as_str()
        .ok_or("the action's body names no tool")?
        .to_string();
    validate_tool_name(&tool_name)?;
    let timestamp = parsed["timestamp"]
        .as_i64()
        .ok_or("the action's body has no timestamp")?;
    let review_seconds = signers["actors"][&actor_id]["human_review_lasts_seconds"]
        .as_i64()
        .ok_or("the signed policy file gives this actor no review window")?;
    let line_characters = signers["actors"][&actor_id]["longest_line_to_sign"]
        .as_u64()
        .map(|limit| limit as usize)
        .filter(|limit| {
            (MINIMUM_APPROVAL_LINE_CHARACTERS..=MAXIMUM_APPROVAL_LINE_CHARACTERS).contains(limit)
        })
        .ok_or("gate0 sent an approval line limit outside 256 to 640")?;
    let deadline = timestamp + review_seconds;
    if deadline <= read_unix_seconds() {
        return Err("this call's deadline has passed; the actor must send it again".to_string());
    }

    let line = compose_approval_line(&ApprovalLineFields {
        account_name: &account_name,
        actor_id: &actor_id,
        tool_name: &tool_name,
        body: body.as_bytes(),
        expires_unix_seconds: deadline,
        line_characters,
    })?;
    // Every line carries the body's hash; a cut one is exactly the limit long and ends in the marker, which no JSON value
    // can end in.
    let is_cut = line.len() == line_characters && line.ends_with("...[TRUNCATED]");
    let is_exact_body =
        action["sha256"].as_str() == Some(compute_sha256_hex(body.as_bytes()).as_str());
    let arguments = read_exact_arguments_text(body.as_bytes())?;
    Ok(
        json!({ "line": line, "is_cut": is_cut, "account": account_name, "actor": actor_id, "tool": tool_name, "arguments": arguments, "body": body, "body_bytes": body.len(), "sha256": action["sha256"], "is_exact_body": is_exact_body, "deadline": deadline }),
    )
}

// What the approval page shows before anything is signed: the signer, the action's terms and the exact line, which stay
// frozen for decide.
// *SECURITY*  -  The body gate0 sends now must be the very body the operator was shown, and it must hash to the action's
// sha256: an action that changed after the operator looked is refused, and they look again.
#[tauri::command]
async fn prepare_approval(
    state: State<'_, StripState>,
    action_id: i64,
    shown_body: String,
) -> Result<Value, String> {
    let config = state.read_config()?;
    let signers = call_gate0(&config, "get_signers", json!({ "presence": "away" })).await?;
    let signer = select_own_signer(&state, &config, &signers).await?;
    let mut terms = compose_approval_terms(&config, &signers, action_id).await?;
    if terms["body"].as_str() != Some(shown_body.as_str()) {
        return Err(
            "this action changed after it was shown: look at it again before approving".to_string(),
        );
    }
    if terms["is_exact_body"] != json!(true) {
        return Err("gate0 sent a body that does not hash to the action's sha256; approve nothing and tell the owner".to_string());
    }

    let (signer_name, label, address) = match &signer {
        OwnSigner::Device => (
            "device",
            format!("device key · {ADVISORY_NOT_COMPLIANT_LABEL}"),
            None,
        ),
        OwnSigner::SecurityKey { label, .. } => (KEY_TYPE_FIDO_ED25519, label.clone(), None),
        OwnSigner::Wallet {
            key_type,
            label,
            address,
            ..
        } => (*key_type, label.clone(), Some(address.clone())),
    };
    terms["signer"] = json!(signer_name);
    terms["key_label"] = json!(label);
    terms["address"] = json!(address);
    let line = terms["line"]
        .as_str()
        .expect("the terms carry the line")
        .to_string();
    *state
        .prepared_approval
        .lock()
        .expect("the approval lock is never poisoned") = Some(PreparedApproval {
        action_id,
        line,
        signer,
    });
    Ok(terms)
}

// *SECURITY*  -  The approval is signed over the line prepare_approval froze for this action, the one the operator was
// shown: with this device's key, or by the operator's security key through ssh-keygen, or it carries the proof the
// operator made in a wallet over that line. No expiry is sent: an approval lasts until its call's deadline.
#[tauri::command]
async fn decide(
    state: State<'_, StripState>,
    action_id: i64,
    verdict: String,
    wallet_approval: Option<Value>,
) -> Result<Value, String> {
    let config = state.read_config()?;
    let mut arguments = json!({ "action_id": action_id, "verdict": verdict });
    if verdict != "approve" {
        return call_gate0(&config, "decide_action", arguments).await;
    }

    let prepared = state
        .prepared_approval
        .lock()
        .expect("the approval lock is never poisoned")
        .take();
    let prepared = prepared
        .filter(|prepared| prepared.action_id == action_id)
        .ok_or("approve again: the strip signs only the terms it has just shown")?;
    match prepared.signer {
        OwnSigner::Wallet { kid, address, .. } => {
            let wallet =
                wallet_approval.ok_or("approve with the wallet's proof over the line shown")?;
            arguments["kid"] = json!(kid);
            arguments["signature"] = json!(
                wallet["signature"]
                    .as_str()
                    .ok_or("paste the wallet's signature")?
                    .trim()
            );
            arguments["address"] = json!(address);
        }
        OwnSigner::SecurityKey { kid, .. } => {
            arguments["kid"] = json!(kid);
            arguments["signature"] = json!(
                sign_with_security_key_in_background(prepared.line)
                    .await?
                    .trim()
            );
        }
        OwnSigner::Device => {
            arguments["kid"] = json!(state.read_device_kid());
            arguments["signature"] =
                json!(sign_with_device_key(&state.device_key, &prepared.line).await?);
        }
    }
    call_gate0(&config, "decide_action", arguments).await
}

// The strip sits at the top center of its monitor. Wayland compositors may ignore the position and always-on-top requests;
// on KDE a window rule fixes both, or the strip runs under XWayland (README).
#[tauri::command]
fn place_strip(
    window: WebviewWindow,
    mode: String,
    content_height: Option<f64>,
) -> Result<(), String> {
    if mode == "hidden" {
        return window.hide().map_err(|error| error.to_string());
    }
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());
    let is_open_panel = matches!(mode.as_str(), "expanded" | "wallet" | "setup");
    let height = if is_open_panel {
        let measured = content_height
            .filter(|height| height.is_finite() && *height > 0.0)
            .unwrap_or(OPEN_PANEL_FALLBACK_HEIGHT);
        let tallest = monitor
            .as_ref()
            .map(|monitor| monitor.size().height as f64 / monitor.scale_factor() - SCREEN_MARGIN)
            .unwrap_or(OPEN_PANEL_FALLBACK_HEIGHT);
        measured.min(tallest).max(COLLAPSED_HEIGHT)
    } else {
        COLLAPSED_HEIGHT
    };
    window
        .set_size(LogicalSize::new(STRIP_WIDTH, height))
        .map_err(|error| error.to_string())?;
    if let Some(monitor) = monitor {
        let width_pixels = (STRIP_WIDTH * monitor.scale_factor()) as i32;
        let left = monitor.position().x + (monitor.size().width as i32 - width_pixels) / 2;
        window
            .set_position(PhysicalPosition::new(left, monitor.position().y))
            .map_err(|error| error.to_string())?;
    }
    // *SECURITY*  -  Only the setup form and the signing dialog take the keyboard, each after the operator asked for it. A
    // waiting action never does: the window refuses focus as it appears, so typing elsewhere is neither interrupted nor able
    // to decide it.
    let takes_keyboard = mode == "setup" || mode == "wallet";
    window
        .set_focusable(takes_keyboard)
        .map_err(|error| error.to_string())?;
    window.show().map_err(|error| error.to_string())?;
    window
        .set_always_on_top(true)
        .map_err(|error| error.to_string())?;
    if takes_keyboard {
        window.set_focus().map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let config_directory = match std::env::var(CONFIG_DIRECTORY_ENV) {
                Ok(directory) => PathBuf::from(directory),
                Err(_) => app.path().app_config_dir()?,
            };
            std::fs::create_dir_all(&config_directory)?;
            let device_key = load_or_create_device_key(&config_directory)?;
            let config = read_config_file(&config_directory);
            app.manage(StripState {
                config_directory,
                config: Mutex::new(config),
                device_key,
                prepared_approval: Mutex::new(None),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            read_status,
            configure,
            compose_wallet_claim,
            claim_wallet_key,
            claim_security_key,
            poll_queue,
            mark_present,
            prepare_approval,
            decide,
            place_strip
        ])
        .run(tauri::generate_context!())
        .expect("the strip must start");
}
