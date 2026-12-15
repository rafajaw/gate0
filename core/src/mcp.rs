use crate::admin::{execute_operation, list_operations};
use crate::app::AppState;
use crate::auth::{SCOPE_REVIEWER, authenticate, has_scope};
use crate::backend::{HttpRequest, send_http_request_on_blocking_thread};
use crate::http::{ApiError, ResponseBody, read_body_limited, respond_empty, respond_json};
use crate::store::TokenRecord;
use hyper::body::Incoming;
use hyper::{Request, Response};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const MAXIMUM_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(120);
const JSON_RPC_METHOD_NOT_FOUND: i64 = -32601;
const JSON_RPC_INVALID_REQUEST: i64 = -32600;
const JSON_RPC_GATE0_ERROR: i64 = -32000;

pub fn negotiate_protocol_version(requested_version: Option<&str>) -> &'static str {
    SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .find(|supported| Some(**supported) == requested_version)
        .copied()
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0])
}

pub fn compose_json_rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

async fn answer_mcp_request(state: &AppState, token: &TokenRecord, message: &Value) -> Value {
    let id = &message["id"];
    let method = message["method"].as_str().unwrap_or_default();
    let result = match method {
        "initialize" => json!({
            "protocolVersion": negotiate_protocol_version(message["params"]["protocolVersion"].as_str()),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "gate0-admin", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "gate0 admin tools: read the review queue, decide actions, tune thresholds and forbidden topics, manage examples, keys, operators and tokens. Scores and bodies are sensitive; decisions are audited.",
        }),
        "ping" => json!({}),
        "tools/list" => {
            let tools: Vec<Value> = list_operations(state).filter(|operation| has_scope(token, operation.scope)).map(|operation| json!({ "name": operation.name, "description": operation.description, "inputSchema": serde_json::from_str::<Value>(operation.input_schema).expect("operation schemas are valid JSON") })).collect();
            json!({ "tools": tools })
        }
        "tools/call" => {
            let tool_name = message["params"]["name"].as_str().unwrap_or_default();
            let arguments = message["params"]
                .get("arguments")
                .cloned()
                .unwrap_or(json!({}));
            match execute_operation(state, token, tool_name, &arguments).await {
                Ok(value) => {
                    json!({ "content": [{ "type": "text", "text": value.to_string() }], "structuredContent": value, "isError": false })
                }
                Err(error) => {
                    json!({ "content": [{ "type": "text", "text": json!({ "error": error.error, "fix": error.fix }).to_string() }], "isError": true })
                }
            }
        }
        _ => {
            return compose_json_rpc_error(
                id,
                JSON_RPC_METHOD_NOT_FOUND,
                &format!("method {method} is not supported by gate0-admin"),
            );
        }
    };
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub async fn handle_post_mcp(
    state: &AppState,
    request: Request<Incoming>,
) -> Result<Response<ResponseBody>, ApiError> {
    let token = authenticate(state, request.headers(), SCOPE_REVIEWER).await?;
    let body = read_body_limited(request.into_body(), MAXIMUM_MCP_BODY_BYTES).await?;
    let message: Value = serde_json::from_slice(&body).map_err(|error| {
        ApiError::bad_request(
            format!("not a JSON-RPC message: {error}"),
            "POST one JSON-RPC 2.0 object per request",
        )
    })?;
    if !message.is_object() {
        return Ok(respond_json(
            400,
            &compose_json_rpc_error(
                &Value::Null,
                JSON_RPC_INVALID_REQUEST,
                "send one JSON-RPC object per request; batches are not supported",
            ),
        ));
    }

    let is_request = message.get("id").is_some() && message.get("method").is_some();
    if !is_request {
        return Ok(respond_empty(202));
    }
    Ok(respond_json(
        200,
        &answer_mcp_request(state, &token, &message).await,
    ))
}

pub async fn run_stdio_bridge(gate0_url: &str, token: &str) -> Result<(), String> {
    let endpoint = format!("{}/mcp", gate0_url.trim_end_matches('/'));
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|error| format!("cannot read stdin: {error}"))?
    {
        if line.trim().is_empty() {
            continue;
        }

        let request_id = serde_json::from_str::<Value>(&line)
            .ok()
            .map(|message| message["id"].clone())
            .unwrap_or(Value::Null);
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
            ("Authorization".to_string(), format!("Bearer {token}")),
        ];
        let request = HttpRequest {
            method: "POST",
            url: endpoint.clone(),
            headers,
            body: line.into_bytes(),
            timeout: BRIDGE_TIMEOUT,
        };
        let response = send_http_request_on_blocking_thread(request).await?;
        if response.status == 202 || response.body.is_empty() {
            continue;
        }

        let mut reply = if response.status == 200 {
            response.body
        } else {
            compose_json_rpc_error(
                &request_id,
                JSON_RPC_GATE0_ERROR,
                &String::from_utf8_lossy(&response.body),
            )
            .to_string()
            .into_bytes()
        };
        reply.push(b'\n');
        stdout
            .write_all(&reply)
            .await
            .map_err(|error| format!("cannot write stdout: {error}"))?;
        stdout
            .flush()
            .await
            .map_err(|error| format!("cannot write stdout: {error}"))?;
    }
    Ok(())
}
