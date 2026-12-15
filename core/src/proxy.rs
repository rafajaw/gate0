// `gate0 proxy`: an MCP wrapper an MCP client starts in place of a tool server, over stdin and stdout. It gates every
// tools/call: it signs the action with the executor key, waits for gate0's decision, verifies the signed allow against
// the owner-signed policy file and forwards the call only then. It opens no port.

use crate::backend::{HttpRequest, HttpResponse, send_http_request_on_blocking_thread};
use crate::executor::{
    BLOCKED_BY_GATE0, DEFAULT_EXECUTOR_KEY_ENV, DelayedCall, DelayedCallTake, DelayedOutcome,
    ExecutorIdentity, ExecutorNames, ExecutorStateFile, FileOwner, PolicyTrust, SentCall,
    ask_about_delayed_call, compose_default_state_path, compute_call_identity,
    convert_and_pin_tool_name, describe_delayed_call, read_executor_key_text, request_decision,
    take_due_delayed_call, take_released_delayed_call,
};
use crate::mcp::compose_json_rpc_error;
use crate::util::{read_unix_seconds, truncate_text};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};

const UPSTREAM_HTTP_TIMEOUT: Duration = Duration::from_secs(300);
const REMEMBERED_CALLS: usize = 3;
const JSON_RPC_PARSE_ERROR: i64 = -32700;
const JSON_RPC_INTERNAL_ERROR: i64 = -32603;
const JSON_RPC_INVALID_REQUEST: i64 = -32600;
const MCP_NOTIFICATION_PREFIX: &str = "notifications/";
const TOOL_CALL_METHOD: &str = "tools/call";
const CANCELLED_NOTIFICATION: &str = "notifications/cancelled";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub gate0_url: String,
    // The account's name, as the signed policy file and `gate0 create-account` name it. It leads every signed message.
    pub account_name: String,
    // The executor's key: a file only the config's owner can read, or else this environment variable.
    #[serde(default)]
    pub executor_key_file: Option<PathBuf>,
    #[serde(default = "default_executor_key_env")]
    pub executor_key_env: String,
    pub executor: String,
    pub actor: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_pending_timeout_seconds")]
    pub pending_timeout_seconds: u64,
    #[serde(default)]
    pub upstream_command: Vec<String>,
    #[serde(default)]
    pub upstream_url: Option<String>,
    // The trusted owner key and the owner-signed policy file the proxy verifies every decision against. Both are required:
    // the proxy never falls back to keys gate0 publishes.
    pub owner_public_key: String,
    pub policy_file: PathBuf,
    // Where the proxy keeps the policy version and owner it accepted, so a restart never goes back; <config>.state by
    // default. It and its folder must be the config owner's alone.
    #[serde(default)]
    pub state_file: Option<PathBuf>,
}

fn default_executor_key_env() -> String {
    DEFAULT_EXECUTOR_KEY_ENV.to_string()
}

fn default_pending_timeout_seconds() -> u64 {
    120
}

enum Upstream {
    Stdio {
        stdin: tokio::sync::Mutex<ChildStdin>,
        waiting: Arc<Mutex<HashMap<String, oneshot::Sender<Value>>>>,
        _child: Box<Child>,
    },
    Http {
        url: String,
        session_id: Mutex<Option<String>>,
        downstream: mpsc::Sender<Value>,
    },
}

struct ProxyState {
    config: ProxyConfig,
    identity: ExecutorIdentity,
    trust: PolicyTrust,
    upstream: Upstream,
    recent_calls: Mutex<VecDeque<Value>>,
    delayed_calls: Mutex<BTreeMap<String, DelayedCall>>,
    // The ids of the requests the client cancelled while they waited, as JSON text.
    cancelled_requests: Mutex<HashSet<String>>,
}

// Why the proxy does not run a call: gate0 blocked it, or delayed it and the model should call again later.
enum CallRefusal {
    Blocked(String),
    Delayed(String),
}

pub async fn run_proxy(config_path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|error| format!("cannot read proxy config {config_path}: {error}"))?;
    let config: ProxyConfig = toml::from_str(&text).map_err(|error| {
        let detail = error.to_string();
        if detail.contains("owner_public_key") || detail.contains("policy_file") {
            return format!("proxy config {config_path} is invalid: {detail}. The proxy needs the owner's public key and the owner-signed policy file: set owner_public_key to the line `gate0 owner-key` prints, and policy_file to policy.toml signed with `gate0 sign-policy`");
        }
        if detail.contains("listen") {
            return format!("proxy config {config_path} is invalid: {detail}. The proxy opens no port: an MCP client starts it over stdin and stdout, and a harness runs gate0-hook instead");
        }
        format!("proxy config {config_path} is invalid: {detail}")
    })?;
    let config_owner = FileOwner::of(Path::new(config_path))?;
    let (key_text, key_source) = read_executor_key_text(
        config.executor_key_file.as_deref(),
        &config.executor_key_env,
        &config_owner,
    )?;
    let names = ExecutorNames {
        gate0_url: &config.gate0_url,
        account_name: &config.account_name,
        actor: &config.actor,
        executor: &config.executor,
    };
    let identity = ExecutorIdentity::load(&names, &key_text, &key_source)
        .map_err(|error| format!("proxy config {config_path}: {error}"))?;
    let state_path = config
        .state_file
        .clone()
        .unwrap_or_else(|| compose_default_state_path(Path::new(config_path)));
    let trust = PolicyTrust::new(
        config.policy_file.clone(),
        &config.owner_public_key,
        ExecutorStateFile::new(state_path, config_owner),
    );

    let (downstream_sender, downstream_receiver) = mpsc::channel::<Value>(256);
    let upstream = start_upstream(&config, downstream_sender.clone()).await?;
    let state = Arc::new(ProxyState {
        config,
        identity,
        trust,
        upstream,
        recent_calls: Mutex::new(VecDeque::new()),
        delayed_calls: Mutex::new(BTreeMap::new()),
        cancelled_requests: Mutex::new(HashSet::new()),
    });
    serve_downstream_stdio(state, downstream_sender, downstream_receiver).await
}

// *SECURITY*  -  The upstream MCP server is third-party code. It inherits the proxy's environment, except the variable that
// holds the executor's private key: the key never leaves this process.
fn compose_upstream_command(
    config: &ProxyConfig,
    program: &str,
    program_arguments: &[String],
) -> Command {
    let mut command = Command::new(program);
    command
        .args(program_arguments)
        .env_remove(&config.executor_key_env)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true);
    command
}

async fn start_upstream(
    config: &ProxyConfig,
    downstream: mpsc::Sender<Value>,
) -> Result<Upstream, String> {
    if let Some(url) = &config.upstream_url {
        return Ok(Upstream::Http {
            url: url.clone(),
            session_id: Mutex::new(None),
            downstream,
        });
    }
    let Some((program, program_arguments)) = config.upstream_command.split_first() else {
        return Err("set upstream_command (a stdio MCP server) or upstream_url (a Streamable HTTP MCP server)".to_string());
    };

    let mut child = compose_upstream_command(config, program, program_arguments)
        .spawn()
        .map_err(|error| format!("cannot start upstream {program}: {error}"))?;
    let stdin = child.stdin.take().expect("stdin was piped");
    let stdout = child.stdout.take().expect("stdout was piped");
    let waiting: Arc<Mutex<HashMap<String, oneshot::Sender<Value>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let reader_waiting = waiting.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let is_response = message.get("method").is_none() && message.get("id").is_some();
            let waiter = if is_response {
                reader_waiting
                    .lock()
                    .expect("the waiting map is never poisoned")
                    .remove(&message["id"].to_string())
            } else {
                None
            };
            match waiter {
                Some(waiter) => {
                    let _requester_may_have_left = waiter.send(message);
                }
                None => {
                    let _downstream_may_have_left = downstream.send(message).await;
                }
            }
        }
        eprintln!("gate0-proxy: upstream closed its output");
    });
    Ok(Upstream::Stdio {
        stdin: tokio::sync::Mutex::new(stdin),
        waiting,
        _child: Box::new(child),
    })
}

impl Upstream {
    async fn write_line(
        stdin: &tokio::sync::Mutex<ChildStdin>,
        message: &Value,
    ) -> Result<(), String> {
        let mut line = message.to_string().into_bytes();
        line.push(b'\n');
        let mut stdin = stdin.lock().await;
        stdin
            .write_all(&line)
            .await
            .map_err(|error| format!("cannot write to upstream: {error}"))?;
        stdin
            .flush()
            .await
            .map_err(|error| format!("cannot write to upstream: {error}"))
    }

    async fn post_http(
        url: &str,
        session_id: &Mutex<Option<String>>,
        message: &Value,
    ) -> Result<HttpResponse, String> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
        ];
        if let Some(session) = session_id
            .lock()
            .expect("the session lock is never poisoned")
            .clone()
        {
            headers.push(("Mcp-Session-Id".to_string(), session));
        }

        let request = HttpRequest {
            method: "POST",
            url: url.to_string(),
            headers,
            body: message.to_string().into_bytes(),
            timeout: UPSTREAM_HTTP_TIMEOUT,
        };
        let response = send_http_request_on_blocking_thread(request).await?;
        if let Some(session) = response.find_header("mcp-session-id") {
            *session_id
                .lock()
                .expect("the session lock is never poisoned") = Some(session.to_string());
        }
        Ok(response)
    }

    async fn request(&self, message: &Value) -> Result<Value, String> {
        let request_id = &message["id"];
        match self {
            Upstream::Stdio { stdin, waiting, .. } => {
                let (sender, receiver) = oneshot::channel();
                waiting
                    .lock()
                    .expect("the waiting map is never poisoned")
                    .insert(request_id.to_string(), sender);
                Upstream::write_line(stdin, message).await?;
                receiver
                    .await
                    .map_err(|_| "the upstream MCP server exited before answering".to_string())
            }
            Upstream::Http {
                url,
                session_id,
                downstream,
            } => {
                let response = Upstream::post_http(url, session_id, message).await?;
                if response.status != 200 {
                    return Err(format!(
                        "upstream answered HTTP {}: {}",
                        response.status,
                        truncate_text(&String::from_utf8_lossy(&response.body), 300)
                    ));
                }

                let mut answer = None;
                for received in read_mcp_messages(&response)? {
                    let is_this_reply =
                        received["id"] == *request_id && received.get("method").is_none();
                    if is_this_reply && answer.is_some() {
                        return Err("the upstream answered this request twice".to_string());
                    }
                    if is_this_reply {
                        answer = Some(received);
                    } else {
                        let _downstream_may_have_left = downstream.send(received).await;
                    }
                }
                answer.ok_or_else(|| {
                    "the upstream answered without a response to this request".to_string()
                })
            }
        }
    }

    async fn send(&self, message: &Value) -> Result<(), String> {
        match self {
            Upstream::Stdio { stdin, .. } => Upstream::write_line(stdin, message).await,
            Upstream::Http {
                url,
                session_id,
                downstream,
            } => {
                let response = Upstream::post_http(url, session_id, message).await?;
                for received in read_mcp_messages(&response)? {
                    let _downstream_may_have_left = downstream.send(received).await;
                }
                Ok(())
            }
        }
    }
}

// *SECURITY*  -  An upstream reply that is not valid JSON, or an event whose data is not, is an error rather than nothing: a
// silently dropped message could hide the reply to a tool call.
fn read_mcp_messages(response: &HttpResponse) -> Result<Vec<Value>, String> {
    let body_text = std::str::from_utf8(&response.body)
        .map_err(|_| "the upstream's reply is not UTF-8".to_string())?;
    let is_event_stream = response
        .find_header("content-type")
        .map(|content_type| content_type.contains("text/event-stream"))
        .unwrap_or(false);
    if !is_event_stream {
        if body_text.trim().is_empty() {
            return Ok(Vec::new());
        }
        return match serde_json::from_str::<Value>(body_text)
            .map_err(|error| format!("the upstream's reply is not JSON: {error}"))?
        {
            Value::Array(messages) => Ok(messages),
            message => Ok(vec![message]),
        };
    }

    let normalized = body_text.replace("\r\n", "\n");
    let mut messages = Vec::new();
    for event in normalized.split("\n\n") {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim_start)
            .collect();
        if data.is_empty() {
            continue;
        }
        messages.push(
            serde_json::from_str::<Value>(&data.join("\n"))
                .map_err(|error| format!("an upstream event's data is not JSON: {error}"))?,
        );
    }
    Ok(messages)
}

// *SECURITY*  -  The executor signs with the type its key names: SLH-DSA, both halves of the hybrid, or Ed25519 for an
// opt-in key. A failure produces no signature, so the action never leaves the proxy. SLH-DSA signs on a blocking thread.
fn describe_gate0_refusal(decision: &Value) -> CallRefusal {
    match decision["delayed_until"].as_i64() {
        Some(delayed_until) => CallRefusal::Delayed(describe_delayed_call(delayed_until)),
        None => CallRefusal::Blocked(BLOCKED_BY_GATE0.to_string()),
    }
}

async fn authorize_tool_call(
    state: &ProxyState,
    upstream_tool_name: &str,
    arguments: &Value,
) -> Result<(String, String), CallRefusal> {
    let tool_name =
        convert_upstream_tool_name(state, upstream_tool_name).map_err(CallRefusal::Blocked)?;
    let call_identity = compute_call_identity(&tool_name, arguments);
    if let Some(call) = resume_delayed_call(state, &call_identity).await? {
        return Ok((call.sha256, call.nonce));
    }
    let timestamp = read_unix_seconds();
    let previous: Vec<Value> = state
        .recent_calls
        .lock()
        .expect("the calls lock is never poisoned")
        .iter()
        .cloned()
        .collect();
    let call = SentCall::compose(&tool_name, arguments, None, &previous, timestamp);

    let decision = request_decision(
        &state.identity,
        &state.trust,
        &call,
        state.config.pending_timeout_seconds,
    )
    .await
    .map_err(CallRefusal::Blocked)?;
    if let Some(delayed_until) = decision["delayed_until"].as_i64() {
        let checked_at = call.timestamp;
        state
            .delayed_calls
            .lock()
            .expect("the delayed-call lock is never poisoned")
            .insert(
                call_identity,
                DelayedCall {
                    call,
                    delayed_until,
                    checked_at,
                },
            );
        return Err(CallRefusal::Delayed(describe_delayed_call(delayed_until)));
    }
    if decision["allow"] != json!(true) {
        return Err(describe_gate0_refusal(&decision));
    }
    Ok((call.sha256, call.nonce))
}

// *SECURITY*  -  A call gate0 delayed is not submitted again: when the same tool and arguments come back, the proxy asks
// gate0 about the delayed action itself, and runs it only on gate0's signed approval of those exact bytes. Returns the
// call it may run, or None when no such call is waiting.
async fn resume_delayed_call(
    state: &ProxyState,
    call_identity: &str,
) -> Result<Option<SentCall>, CallRefusal> {
    let taken = take_due_delayed_call(
        &mut state
            .delayed_calls
            .lock()
            .expect("the delayed-call lock is never poisoned"),
        call_identity,
        read_unix_seconds(),
    );
    let delayed = match taken {
        DelayedCallTake::NotWaiting => return Ok(None),
        DelayedCallTake::NotDue(delayed_until) => {
            return Err(CallRefusal::Delayed(describe_delayed_call(delayed_until)));
        }
        DelayedCallTake::CheckEarly(delayed) => {
            return check_early_release(state, call_identity, delayed).await;
        }
        DelayedCallTake::Taken(delayed) => delayed,
    };
    let call = delayed.call.clone();
    let keep_waiting = |delayed: DelayedCall| {
        state
            .delayed_calls
            .lock()
            .expect("the delayed-call lock is never poisoned")
            .insert(call_identity.to_string(), delayed);
    };
    match ask_about_delayed_call(
        &state.identity,
        &state.trust,
        delayed,
        state.config.pending_timeout_seconds,
    )
    .await
    {
        DelayedOutcome::Allowed => Ok(Some(call)),
        DelayedOutcome::StillDelayed(delayed) => {
            let delayed_until = delayed.delayed_until;
            keep_waiting(delayed);
            Err(CallRefusal::Delayed(describe_delayed_call(delayed_until)))
        }
        DelayedOutcome::Unanswered(delayed, error) => {
            keep_waiting(delayed);
            Err(CallRefusal::Blocked(error))
        }
        DelayedOutcome::Refused(reason) => Err(CallRefusal::Blocked(reason)),
    }
}

// Before a delayed call's time: run it only if people released it early and gate0's allow verifies; otherwise it keeps
// waiting, unless gate0's answer is final.
async fn check_early_release(
    state: &ProxyState,
    call_identity: &str,
    delayed: DelayedCall,
) -> Result<Option<SentCall>, CallRefusal> {
    let call = delayed.call.clone();
    let take_it = || {
        take_released_delayed_call(
            &mut state
                .delayed_calls
                .lock()
                .expect("the delayed-call lock is never poisoned"),
            call_identity,
            &call.sha256,
        )
    };
    match ask_about_delayed_call(
        &state.identity,
        &state.trust,
        delayed,
        state.config.pending_timeout_seconds,
    )
    .await
    {
        DelayedOutcome::Allowed => {
            if take_it() {
                Ok(Some(call.clone()))
            } else {
                Err(CallRefusal::Blocked(
                    "another request already took this released call".to_string(),
                ))
            }
        }
        DelayedOutcome::StillDelayed(delayed) => Err(CallRefusal::Delayed(describe_delayed_call(
            delayed.delayed_until,
        ))),
        DelayedOutcome::Unanswered(_, error) => Err(CallRefusal::Blocked(error)),
        DelayedOutcome::Refused(reason) => {
            take_it();
            Err(CallRefusal::Blocked(reason))
        }
    }
}

// The upstream's own name stays the upstream's; gate0 sees the allowlisted name, pinned to its origin in the state file.
fn convert_upstream_tool_name(state: &ProxyState, upstream_name: &str) -> Result<String, String> {
    convert_and_pin_tool_name(
        &state.trust.state_file,
        &state.identity.account_name,
        upstream_name,
    )
}

// Only the text of a result is kept, shortened, in MCP's CallToolResult shape.
// *SECURITY*  -  The proxy keeps only which earlier calls it forwarded and whether each failed, never their outputs: the next
// call names them in "previous" so gate0 sees the session, and no tool output leaves this proxy.
fn remember_forwarded_call(
    state: &ProxyState,
    action_sha256: &str,
    action_nonce: &str,
    response: &Value,
) {
    let is_error = response["result"]["isError"] == json!(true) || response.get("error").is_some();
    let mut recent = state
        .recent_calls
        .lock()
        .expect("the calls lock is never poisoned");
    recent.push_back(
        json!({ "action": format!("{action_sha256}/{action_nonce}"), "is_error": is_error }),
    );
    if recent.len() > REMEMBERED_CALLS {
        recent.pop_front();
    }
}

// What a downstream client may send through the proxy: one JSON-RPC 2.0 object at a time.
#[derive(Debug, PartialEq, Eq)]
enum DownstreamMessage {
    // A request with a method and an id; a tools/call request is gated, every other method is forwarded.
    Request,
    // An MCP notification: a `notifications/` method and no id. It executes nothing, so it is forwarded.
    Notification,
    // A reply to a request the upstream sent: an id, no method, and a result or an error.
    Reply,
}

// *SECURITY*  -  One classifier for both transports, so no message reaches the upstream without passing through it. A batch
// (an array), a tools/call without an id, a method that is not text, or any other shape is refused here: an upstream that
// accepted it could run a tool the gate never saw.
fn classify_downstream_message(message: &Value) -> Result<DownstreamMessage, String> {
    let Some(object) = message.as_object() else {
        return Err(
            "send one JSON-RPC object at a time; a batch or any other value is refused".to_string(),
        );
    };
    if object.get("jsonrpc") != Some(&json!("2.0")) {
        return Err("a message must say \"jsonrpc\": \"2.0\"".to_string());
    }
    let has_id = object
        .get("id")
        .is_some_and(|id| id.is_string() || id.is_i64() || id.is_u64());
    match object.get("method") {
        Some(Value::String(_)) if has_id => Ok(DownstreamMessage::Request),
        Some(Value::String(method))
            if method.starts_with(MCP_NOTIFICATION_PREFIX) && object.get("id").is_none() =>
        {
            Ok(DownstreamMessage::Notification)
        }
        Some(Value::String(method)) => Err(format!(
            "{method} needs an id: only an MCP notification ({MCP_NOTIFICATION_PREFIX}…) may come without one"
        )),
        Some(_) => Err("a message's method must be text".to_string()),
        None => {
            let has_one_outcome = object.contains_key("result") != object.contains_key("error");
            if has_id && has_one_outcome {
                return Ok(DownstreamMessage::Reply);
            }
            Err("a message without a method must be a reply: an id and exactly one of result or error".to_string())
        }
    }
}

// The answer to one request, or None for a tool call the client cancelled while it waited: it is never forwarded, and per
// MCP a cancelled request gets no answer.
async fn answer_downstream_request(state: &ProxyState, message: Value) -> Option<Value> {
    let id = message["id"].clone();
    let is_tool_call = message["method"] == TOOL_CALL_METHOD;
    let mut authorized_action: Option<(String, String)> = None;
    if is_tool_call {
        let tool_name = message["params"]["name"].as_str().unwrap_or_default();
        let arguments = message["params"]
            .get("arguments")
            .cloned()
            .unwrap_or(json!({}));
        match authorize_tool_call(state, tool_name, &arguments).await {
            Ok(action) => authorized_action = Some(action),
            Err(CallRefusal::Blocked(reason)) => {
                eprintln!("gate0-proxy: blocked {tool_name}: {reason}");
                // A plain block reads as one sentence; a refusal for a failed check says which check.
                let text = if reason == BLOCKED_BY_GATE0 {
                    "gate0 blocked this tool call.".to_string()
                } else {
                    format!("gate0 blocked this tool call: {reason}")
                };
                return Some(
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": text }], "isError": true } }),
                );
            }
            Err(CallRefusal::Delayed(message)) => {
                eprintln!("gate0-proxy: delayed {tool_name}: {message}");
                return Some(
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": message }], "isError": true } }),
                );
            }
        }
        // *SECURITY*  -  A client that gave up on a call, here by cancelling it, must never be surprised by it running later:
        // an allow that arrives after the cancellation forwards nothing.
        if state
            .cancelled_requests
            .lock()
            .expect("the cancellation lock is never poisoned")
            .remove(&id.to_string())
        {
            eprintln!(
                "gate0-proxy: the client cancelled request {id}; its approved call is not forwarded"
            );
            return None;
        }
    }

    match state.upstream.request(&message).await {
        Ok(response) => {
            if let Some((sha256, nonce)) = &authorized_action {
                remember_forwarded_call(state, sha256, nonce, &response);
            }
            Some(response)
        }
        Err(error) => Some(compose_json_rpc_error(&id, JSON_RPC_INTERNAL_ERROR, &error)),
    }
}

async fn serve_downstream_stdio(
    state: Arc<ProxyState>,
    downstream_sender: mpsc::Sender<Value>,
    mut downstream_receiver: mpsc::Receiver<Value>,
) -> Result<(), String> {
    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(message) = downstream_receiver.recv().await {
            let mut line = message.to_string().into_bytes();
            line.push(b'\n');
            if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
                return;
            }
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|error| format!("cannot read stdin: {error}"))?
    {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            let _client_may_have_left = downstream_sender
                .send(compose_json_rpc_error(
                    &Value::Null,
                    JSON_RPC_PARSE_ERROR,
                    "invalid JSON",
                ))
                .await;
            continue;
        };

        match classify_downstream_message(&message) {
            Ok(DownstreamMessage::Request) => {}
            Ok(DownstreamMessage::Notification | DownstreamMessage::Reply) => {
                // The upstream hears the cancellation too, for a call it already runs.
                if message["method"] == CANCELLED_NOTIFICATION {
                    state
                        .cancelled_requests
                        .lock()
                        .expect("the cancellation lock is never poisoned")
                        .insert(message["params"]["requestId"].to_string());
                }
                if let Err(error) = state.upstream.send(&message).await {
                    eprintln!("gate0-proxy: {error}");
                }
                continue;
            }
            Err(reason) => {
                let _client_may_have_left = downstream_sender
                    .send(compose_json_rpc_error(
                        &Value::Null,
                        JSON_RPC_INVALID_REQUEST,
                        &reason,
                    ))
                    .await;
                continue;
            }
        }

        let request_state = state.clone();
        let sender = downstream_sender.clone();
        tokio::spawn(async move {
            let id = message["id"].to_string();
            let response = answer_downstream_request(&request_state, message).await;
            // A cancellation that came after the call was answered names nothing left to stop.
            request_state
                .cancelled_requests
                .lock()
                .expect("the cancellation lock is never poisoned")
                .remove(&id);
            if let Some(response) = response {
                let _client_may_have_left = sender.send(response).await;
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // *SECURITY*  -  Every shape that could carry a tool call past the gate is refused before it reaches the upstream.
    #[test]
    fn only_single_json_rpc_messages_reach_the_upstream_and_every_tool_call_is_a_request() {
        let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "drop_table", "arguments": { } } });
        assert_eq!(
            classify_downstream_message(&call),
            Ok(DownstreamMessage::Request),
            "a tool call with an id is a request, and requests are gated"
        );
        assert!(
            classify_downstream_message(&json!([call.clone()])).is_err(),
            "a batch must be refused: it would carry the tool call past the gate"
        );
        assert!(classify_downstream_message(&json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "drop_table" } })).is_err(), "a tool call without an id must be refused");
        assert!(
            classify_downstream_message(&json!({ "jsonrpc": "2.0", "method": "tools/list" }))
                .is_err(),
            "only an MCP notification may come without an id"
        );
        assert!(
            classify_downstream_message(&json!({ "jsonrpc": "2.0", "id": 2, "method": 7 }))
                .is_err(),
            "a method must be text"
        );
        assert!(
            classify_downstream_message(&json!({ "id": 3, "method": "tools/call" })).is_err(),
            "a message without jsonrpc 2.0 must be refused"
        );
        assert!(
            classify_downstream_message(
                &json!({ "jsonrpc": "2.0", "id": { "nested": true }, "method": "tools/call" })
            )
            .is_err(),
            "an id must be a string or an integer"
        );
        assert!(
            classify_downstream_message(&json!({ "jsonrpc": "2.0", "id": 4 })).is_err(),
            "a reply needs a result or an error"
        );
        assert!(
            classify_downstream_message(
                &json!({ "jsonrpc": "2.0", "id": 4, "result": { }, "error": { } })
            )
            .is_err(),
            "a reply has exactly one outcome"
        );
        assert_eq!(
            classify_downstream_message(
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
            ),
            Ok(DownstreamMessage::Notification),
            "an MCP notification is forwarded"
        );
        assert_eq!(
            classify_downstream_message(
                &json!({ "jsonrpc": "2.0", "id": "s1", "result": { "roots": [] } })
            ),
            Ok(DownstreamMessage::Reply),
            "a reply to the upstream's request is forwarded"
        );
        assert_eq!(
            classify_downstream_message(
                &json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" })
            ),
            Ok(DownstreamMessage::Request),
            "other requests are forwarded through the request path"
        );
    }

    #[test]
    fn the_upstream_child_never_inherits_the_executor_key() {
        let config: ProxyConfig = toml::from_str(
            r#"
gate0_url = "http://127.0.0.1:8080"
account_name = "acme"
executor_key_env = "CUSTOM_EXECUTOR_KEY_NAME"
executor = "k0000000"
actor = "support"
owner_public_key = "slh-dsa-sha2-256s:x"
policy_file = "/nonexistent/policy.toml"
upstream_command = ["/bin/true"]
"#,
        )
        .expect("the test config parses");
        let command = compose_upstream_command(&config, "/bin/true", &[]);
        let removed: Vec<_> = command
            .as_std()
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_os_string())
            .collect();
        assert_eq!(
            removed,
            vec![std::ffi::OsString::from("CUSTOM_EXECUTOR_KEY_NAME")],
            "the child must not see the configured executor key variable, whatever its name"
        );
    }
}
