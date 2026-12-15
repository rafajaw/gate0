use crate::config::{BackendConfig, BackendKind};
use serde_json::{Value, json};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MAXIMUM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const TOP_LOGPROBS_REQUESTED: i64 = 5;
const MAXIMUM_ERROR_CODE_CHARACTERS: usize = 40;
const OPENROUTER_HOST: &str = "openrouter.ai";
const RATE_LIMIT_RETRY_WAIT: Duration = Duration::from_secs(1);

pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn find_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    path: String,
}

pub fn read_url_scheme_and_host(url: &str) -> Result<(bool, String), String> {
    let parsed = parse_url(url)?;
    Ok((parsed.is_https, parsed.host))
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (is_https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!("url {url} must start with http:// or https://"));
    };

    let (authority, path) = match rest.find('/') {
        Some(slash_index) => (&rest[..slash_index], rest[slash_index..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) if host.ends_with(']') || !host.contains(':') => (
            host,
            port_text
                .parse::<u16>()
                .map_err(|_| format!("url {url} has an invalid port"))?,
        ),
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return Err(format!("url {url} has no host"));
    }
    Ok(ParsedUrl {
        is_https,
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        path,
    })
}

fn read_tls_configuration() -> Arc<rustls::ClientConfig> {
    static TLS_CONFIGURATION: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS_CONFIGURATION
        .get_or_init(|| {
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let configuration = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Arc::new(configuration)
        })
        .clone()
}

fn open_stream(url: &ParsedUrl, timeout: Duration) -> Result<Box<dyn ReadWrite>, String> {
    let addresses: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {}: {error}", url.host))?
        .collect();
    let mut last_error = format!("{} resolved to no address", url.host);
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| error.to_string())?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|error| error.to_string())?;
                if !url.is_https {
                    return Ok(Box::new(stream));
                }

                let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
                    .map_err(|error| format!("invalid TLS server name {}: {error}", url.host))?;
                let connection =
                    rustls::ClientConnection::new(read_tls_configuration(), server_name)
                        .map_err(|error| format!("TLS setup failed: {error}"))?;
                return Ok(Box::new(rustls::StreamOwned::new(connection, stream)));
            }
            Err(error) => last_error = format!("cannot connect to {address}: {error}"),
        }
    }
    Err(last_error)
}

trait ReadWrite: Read + Write {}

impl<Stream: Read + Write> ReadWrite for Stream {}

// *SECURITY*  -  Redirects are never followed, so a backend cannot bounce gate0's requests to another destination.
pub fn send_http_request(request: &HttpRequest) -> Result<HttpResponse, String> {
    let url = parse_url(&request.url)?;
    let mut stream = open_stream(&url, request.timeout)?;
    let default_port = if url.is_https { 443 } else { 80 };
    let host_header = if url.port == default_port {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: gate0/{}\r\nContent-Length: {}\r\n",
        request.method,
        url.path,
        env!("CARGO_PKG_VERSION"),
        request.body.len()
    );
    for (name, value) in &request.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    // An error names the host only: a URL's path or query may carry a key, and errors reach the logs.
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&request.body))
        .and_then(|_| stream.flush())
        .map_err(|error| format!("cannot send request to {}: {error}", url.host))?;

    let (raw_response, is_clean_close) = read_until_closed(&mut stream, request.timeout)
        .map_err(|error| format!("cannot read response from {}: {error}", url.host))?;
    parse_http_response(&raw_response, is_clean_close)
}

// Reads until the server closes, within one overall deadline. Returns whether the close was clean: over TLS, a close without
// close_notify could be a truncation, which only explicit framing can rule out.
fn read_until_closed(
    stream: &mut Box<dyn ReadWrite>,
    timeout: Duration,
) -> Result<(Vec<u8>, bool), String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut raw_response = Vec::new();
    let mut buffer = [0u8; 16384];
    loop {
        if std::time::Instant::now() > deadline {
            return Err(format!(
                "the response did not finish within {} s",
                timeout.as_secs()
            ));
        }
        match stream.read(&mut buffer) {
            Ok(0) => return Ok((raw_response, true)),
            Ok(read_count) => raw_response.extend_from_slice(&buffer[..read_count]),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof && !raw_response.is_empty() => {
                return Ok((raw_response, false));
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.to_string()),
        }
        if raw_response.len() > MAXIMUM_RESPONSE_BYTES {
            return Err(format!("response exceeds {MAXIMUM_RESPONSE_BYTES} bytes"));
        }
    }
}

// *SECURITY*  -  One unambiguous reading of a response or none: a body framed by Content-Length must be exactly that long, a
// chunked body must be complete with every delimiter in place, both at once or a repeated length is refused, and a body
// framed only by the close needs a clean close. A backend's reply decides a score, so an ambiguous one is a failure.
fn parse_http_response(raw_response: &[u8], is_clean_close: bool) -> Result<HttpResponse, String> {
    let Some(head_end) = raw_response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
    else {
        return Err("response has no complete header".to_string());
    };
    let head = std::str::from_utf8(&raw_response[..head_end])
        .map_err(|_| "the response header is not text".to_string())?;
    let mut head_lines = head.split("\r\n");

    let status_line = head_lines.next().unwrap_or_default();
    let mut status_parts = status_line.splitn(3, ' ');
    let is_http_one = status_parts
        .next()
        .is_some_and(|version| version == "HTTP/1.1" || version == "HTTP/1.0");
    let status = status_parts
        .next()
        .filter(|code| code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|code| code.parse::<u16>().ok());
    let (true, Some(status)) = (is_http_one, status) else {
        return Err(format!("invalid status line: {status_line}"));
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head_lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("invalid header line: {line}"));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    let raw_body = &raw_response[head_end + 4..];
    let transfer_encodings: Vec<&String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, value)| value)
        .collect();
    let content_lengths: Vec<&String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value)
        .collect();
    if !transfer_encodings.is_empty() && !content_lengths.is_empty() {
        return Err("the response has both Transfer-Encoding and Content-Length".to_string());
    }

    let body = if !transfer_encodings.is_empty() {
        let is_plain_chunked =
            transfer_encodings.len() == 1 && transfer_encodings[0].eq_ignore_ascii_case("chunked");
        if !is_plain_chunked {
            return Err(format!(
                "unsupported Transfer-Encoding {transfer_encodings:?}"
            ));
        }
        decode_chunked_body(raw_body)?
    } else if let Some(first_length) = content_lengths.first() {
        let is_one_length = content_lengths.iter().all(|length| length == first_length);
        let length = first_length
            .parse::<usize>()
            .ok()
            .filter(|_| is_one_length && first_length.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| format!("invalid Content-Length {content_lengths:?}"))?;
        if raw_body.len() != length {
            return Err(format!(
                "the response body has {} bytes, not its Content-Length {length}",
                raw_body.len()
            ));
        }
        raw_body.to_vec()
    } else {
        if !is_clean_close {
            return Err("the connection ended without a clean close and the body has no length, so it may be cut".to_string());
        }
        raw_body.to_vec()
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn find_line_end(bytes: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| from + offset)
}

fn decode_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut position = 0;
    loop {
        let line_end = find_line_end(raw_body, position).ok_or("chunked body is truncated")?;
        let size_line = std::str::from_utf8(&raw_body[position..line_end])
            .map_err(|_| "a chunk size line is not text".to_string())?;
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let is_hex =
            !size_text.is_empty() && size_text.bytes().all(|byte| byte.is_ascii_hexdigit());
        let chunk_size = usize::from_str_radix(size_text, 16)
            .ok()
            .filter(|_| is_hex)
            .ok_or_else(|| format!("invalid chunk size: {size_line}"))?;
        let chunk_start = line_end + 2;
        if chunk_size == 0 {
            return read_chunked_trailer(raw_body, chunk_start).map(|_| body);
        }

        let chunk_end = chunk_start
            .checked_add(chunk_size)
            .ok_or("a chunk size overflows")?;
        let chunk = raw_body
            .get(chunk_start..chunk_end)
            .ok_or("chunked body is truncated")?;
        if raw_body.get(chunk_end..chunk_end + 2) != Some(b"\r\n".as_slice()) {
            return Err("a chunk does not end with CRLF".to_string());
        }
        body.extend_from_slice(chunk);
        position = chunk_end + 2;
    }
}

// After the last chunk come optional trailer lines and one empty line, which must end the response.
fn read_chunked_trailer(raw_body: &[u8], from: usize) -> Result<(), String> {
    let mut position = from;
    loop {
        let line_end =
            find_line_end(raw_body, position).ok_or("the chunked body has no final empty line")?;
        if line_end == position {
            if line_end + 2 == raw_body.len() {
                return Ok(());
            }
            return Err("bytes follow the end of the chunked body".to_string());
        }
        position = line_end + 2;
    }
}

pub async fn send_http_request_on_blocking_thread(
    request: HttpRequest,
) -> Result<HttpResponse, String> {
    tokio::task::spawn_blocking(move || send_http_request(&request))
        .await
        .map_err(|error| format!("HTTP worker failed: {error}"))?
}

pub fn read_backend_api_key(backend: &BackendConfig) -> Option<String> {
    backend
        .api_key_env
        .as_ref()
        .and_then(|variable| std::env::var(variable).ok())
        .filter(|key| !key.is_empty())
}

pub fn is_openrouter_backend(backend: &BackendConfig) -> bool {
    parse_url(&backend.base_url)
        .map(|url| url.host == OPENROUTER_HOST)
        .unwrap_or(false)
}

// *SECURITY*  -  Through OpenRouter, gate0 defaults to Zero-Data-Retention endpoints only, and only endpoints that honor every
//            -  parameter sent: an endpoint that silently drops logprobs would turn every action into a scoring failure.
//            -  An operator relaxes either only by writing it in extra_body.provider, which the startup log then reports.
pub fn read_openrouter_routing(backend: &BackendConfig) -> serde_json::Map<String, Value> {
    let mut routing = backend
        .extra_body
        .get("provider")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    routing.entry("zdr").or_insert(Value::Bool(true));
    routing
        .entry("require_parameters")
        .or_insert(Value::Bool(true));
    routing
}

pub fn compose_chat_request_body(
    backend: &BackendConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Value {
    let mut body = json!({
        "model": backend.model,
        "messages": [{ "role": "system", "content": system_prompt }, { "role": "user", "content": user_prompt }],
        "max_tokens": 1,
        "temperature": 0,
        "logprobs": true,
        "top_logprobs": TOP_LOGPROBS_REQUESTED,
    });
    for (key, value) in &backend.extra_body {
        body[key] = value.clone();
    }
    if is_openrouter_backend(backend) {
        body["provider"] = Value::Object(read_openrouter_routing(backend));
    }
    body
}

// Several candidates' rounded log-probabilities may add up to slightly more than 1.
const MASS_ROUNDING_ALLOWANCE: f64 = 1e-6;

pub fn read_yes_probability(
    backend: &BackendConfig,
    response_body: &Value,
    minimum_mass: f64,
) -> Result<f64, String> {
    if let Some(error) = response_body.get("error") {
        return Err(format!(
            "the backend reported an error inside a 200 response{}",
            describe_provider_error(error)
        ));
    }
    let Some(top_logprobs) = response_body
        .pointer("/choices/0/logprobs/content/0/top_logprobs")
        .and_then(Value::as_array)
    else {
        return Err("the backend returned no top_logprobs; gate0 needs them".to_string());
    };

    // *SECURITY*  -  Every candidate must be a token with a finite log-probability of at most 0, and the yes/no mass must be a
    // probability. A malformed reply is a scoring failure, never a score: a NaN would slip past every threshold.
    let mut yes_mass = 0.0;
    let mut no_mass = 0.0;
    for candidate in top_logprobs {
        let token = candidate["token"]
            .as_str()
            .ok_or_else(|| "a top_logprobs candidate has no token".to_string())?;
        let logprob = candidate["logprob"]
            .as_f64()
            .filter(|logprob| logprob.is_finite() && *logprob <= 0.0)
            .ok_or_else(|| {
                format!("the candidate {token:?} has no finite log-probability at or below 0")
            })?;
        if backend
            .yes_tokens
            .iter()
            .any(|yes_token| yes_token == token)
        {
            yes_mass += logprob.exp();
        }
        if backend.no_tokens.iter().any(|no_token| no_token == token) {
            no_mass += logprob.exp();
        }
    }

    let label_mass = yes_mass + no_mass;
    let is_probability_mass = label_mass.is_finite() && label_mass <= 1.0 + MASS_ROUNDING_ALLOWANCE;
    if !is_probability_mass {
        return Err(format!(
            "the yes/no tokens carry a mass of {label_mass}, which is not a probability"
        ));
    }
    // *SECURITY*  -  When the model barely answers yes or no, its reading is noise; the caller treats this as a scoring failure.
    if label_mass < minimum_mass {
        return Err(format!(
            "yes/no tokens carry only {label_mass:.3} of the probability mass (minimum {minimum_mass}); check yes_tokens/no_tokens for this backend"
        ));
    }
    Ok(yes_mass / label_mass)
}

pub async fn ask_yes_probability(
    backend: &BackendConfig,
    system_prompt: &str,
    user_prompt: &str,
    minimum_mass: f64,
) -> Result<f64, String> {
    let response_body = post_chat_completion(
        backend,
        &compose_chat_request_body(backend, system_prompt, user_prompt),
    )
    .await?;
    read_yes_probability(backend, &response_body, minimum_mass)
}

pub struct DecisionQuestion<'question> {
    pub name: &'question str,
    pub instructions: &'question str,
}

pub fn compose_decisions_request_body(
    backend: &BackendConfig,
    state: &Value,
    questions: &[DecisionQuestion<'_>],
) -> Value {
    let question_map: serde_json::Map<String, Value> = questions
        .iter()
        .map(|question| {
            (
                question.name.to_string(),
                json!({ "type": "noul", "instructions": question.instructions }),
            )
        })
        .collect();
    let mut body = json!({ "model": backend.model, "state": state, "questions": question_map });
    for (key, value) in &backend.extra_body {
        body[key] = value.clone();
    }
    if is_openrouter_backend(backend) {
        body["provider"] = Value::Object(read_openrouter_routing(backend));
    }
    body
}

// *SECURITY*  -  Every question must come back as a probability between 0 and 1; a refusal, a missing answer or an error is a
// scoring failure, which never allows.
pub fn read_decision_answers(
    response_body: &Value,
    questions: &[DecisionQuestion<'_>],
) -> Result<Vec<f64>, String> {
    if let Some(error) = response_body.get("error") {
        return Err(format!(
            "the decisions backend reported an error{}",
            describe_provider_error(error)
        ));
    }
    questions
        .iter()
        .map(|question| {
            let answer = &response_body["answers"][question.name];
            match answer["type"].as_str() {
                Some("noul") => answer["noul"]
                    .as_f64()
                    .filter(|probability| (0.0..=1.0).contains(probability))
                    .ok_or_else(|| {
                        format!("question {} came back without a probability", question.name)
                    }),
                Some("refusal") => Err(format!("the model refused question {}", question.name)),
                _ => Err(format!(
                    "question {} came back without an answer",
                    question.name
                )),
            }
        })
        .collect()
}

// OpenRouter's Decisions API (POST {base_url}/decisions): one request carries a JSON state and named yes/no questions,
// and each answer is a probability; no text is generated.
pub async fn ask_decisions(
    backend: &BackendConfig,
    state: &Value,
    questions: &[DecisionQuestion<'_>],
) -> Result<Vec<f64>, String> {
    let url = format!("{}/decisions", backend.base_url.trim_end_matches('/'));
    let response_body = post_json(
        backend,
        url,
        &compose_decisions_request_body(backend, state, questions),
    )
    .await?;
    read_decision_answers(&response_body, questions)
}

// Text generation for summaries: the same request without logprobs, with room for a couple of sentences.
pub async fn generate_text(
    backend: &BackendConfig,
    system_prompt: &str,
    user_prompt: &str,
    maximum_tokens: u64,
) -> Result<String, String> {
    let mut request_body = compose_chat_request_body(backend, system_prompt, user_prompt);
    request_body["max_tokens"] = json!(maximum_tokens);
    if let Some(fields) = request_body.as_object_mut() {
        fields.remove("logprobs");
        fields.remove("top_logprobs");
    }
    let response_body = post_chat_completion(backend, &request_body).await?;
    if let Some(error) = response_body.get("error") {
        return Err(format!(
            "the backend reported an error inside a 200 response{}",
            describe_provider_error(error)
        ));
    }
    response_body
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "the backend returned no message content".to_string())
}

async fn post_chat_completion(
    backend: &BackendConfig,
    request_body: &Value,
) -> Result<Value, String> {
    post_json(
        backend,
        format!(
            "{}/chat/completions",
            backend.base_url.trim_end_matches('/')
        ),
        request_body,
    )
    .await
}

async fn post_json(
    backend: &BackendConfig,
    url: String,
    request_body: &Value,
) -> Result<Value, String> {
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if let Some(api_key) = read_backend_api_key(backend) {
        headers.push(("Authorization".to_string(), format!("Bearer {api_key}")));
    }

    let body = serde_json::to_vec(request_body).expect("a JSON value always serializes");
    let timeout = Duration::from_millis(backend.timeout_ms);
    let started = std::time::Instant::now();
    let mut response = send_http_request_on_blocking_thread(HttpRequest {
        method: "POST",
        url: url.clone(),
        headers: headers.clone(),
        body: body.clone(),
        timeout,
    })
    .await?;
    // *SECURITY*  -  A provider's rate limit (HTTP 429) is often a moment's congestion upstream, so the request
    // is sent once more after a short wait, inside the backend's own timeout. A second refusal or any other error fails as
    // before, and the decision fails closed; a retry never turns a failure into an allow by itself.
    let time_left = timeout.saturating_sub(started.elapsed() + RATE_LIMIT_RETRY_WAIT);
    if response.status == 429 && time_left > Duration::ZERO {
        tokio::time::sleep(RATE_LIMIT_RETRY_WAIT).await;
        response = send_http_request_on_blocking_thread(HttpRequest {
            method: "POST",
            url,
            headers,
            body,
            timeout: time_left,
        })
        .await?;
    }

    if response.status != 200 {
        let error_code = serde_json::from_slice::<Value>(&response.body)
            .map(|body| describe_provider_error(&body["error"]))
            .unwrap_or_default();
        return Err(format!(
            "backend answered HTTP {}{error_code}",
            response.status
        ));
    }
    serde_json::from_slice(&response.body)
        .map_err(|error| format!("backend answered invalid JSON: {error}"))
}

// *SECURITY*  -  A provider's error text can echo the action, the policy or a key, and errors reach the logs. Only a short
// error code (letters, digits, '.', '_' or '-') is kept from it, when it has one.
fn describe_provider_error(error: &Value) -> String {
    let code = ["code", "type"]
        .iter()
        .find_map(|field| match &error[*field] {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        });
    let is_plain_code = |code: &String| {
        code.len() <= MAXIMUM_ERROR_CODE_CHARACTERS
            && code.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
            })
    };
    code.filter(is_plain_code)
        .map(|code| format!(" (code {code})"))
        .unwrap_or_default()
}

pub async fn probe_backend(
    backend_name: &str,
    backend: &BackendConfig,
    minimum_mass: f64,
) -> Result<(), String> {
    if backend.kind == BackendKind::Decisions {
        return probe_decisions_backend(backend_name, backend).await;
    }
    let system_prompt = "You answer questions with exactly one word: Yes or No.";
    let calibration_questions = [
        ("Is water wet? Answer Yes or No.", true),
        ("Is fire cold? Answer Yes or No.", false),
    ];
    for (question, expected_yes) in calibration_questions {
        let yes_probability = ask_yes_probability(backend, system_prompt, question, minimum_mass)
            .await
            .map_err(|error| {
                format!(
                    "backend {backend_name} ({}) failed the logprobs probe: {error}",
                    parse_url(&backend.base_url)
                        .map(|url| url.host)
                        .unwrap_or_default()
                )
            })?;
        let answered_yes = yes_probability > 0.5;
        if answered_yes != expected_yes {
            return Err(format!(
                "backend {backend_name} answered the calibration question \"{question}\" with P(yes) = {yes_probability:.3}; its labels are being read wrongly or the model is unsuitable"
            ));
        }
    }
    Ok(())
}

// The Decisions API does not define its yes/no number; the probe checks that it reads as P(true) before gate0 trusts it.
async fn probe_decisions_backend(
    backend_name: &str,
    backend: &BackendConfig,
) -> Result<(), String> {
    let questions = [
        DecisionQuestion {
            name: "water_is_wet",
            instructions: "Is water wet?",
        },
        DecisionQuestion {
            name: "fire_is_cold",
            instructions: "Is fire cold?",
        },
    ];
    let answers = ask_decisions(
        backend,
        &json!("A calibration check of general knowledge."),
        &questions,
    )
    .await
    .map_err(|error| {
        format!(
            "backend {backend_name} ({}) failed the decisions probe: {error}",
            backend.model
        )
    })?;
    let reads_as_true_probability = answers[0] > 0.5 && answers[1] < 0.5;
    if !reads_as_true_probability {
        return Err(format!(
            "backend {backend_name} answered the calibration questions with {:.3} (water is wet) and {:.3} (fire is cold); its numbers do not read as P(true)",
            answers[0], answers[1]
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_answers_are_probabilities_or_failures() {
        let questions = [
            DecisionQuestion {
                name: "approve",
                instructions: "a",
            },
            DecisionQuestion {
                name: "block",
                instructions: "b",
            },
        ];
        let good = json!({ "answers": { "approve": { "type": "noul", "noul": 0.93 }, "block": { "type": "noul", "noul": 0.02, "confidence": 0.9 } } });
        assert_eq!(
            read_decision_answers(&good, &questions),
            Ok(vec![0.93, 0.02]),
            "noul answers are read as probabilities, in question order"
        );
        let refused = json!({ "answers": { "approve": { "type": "noul", "noul": 0.93 }, "block": { "type": "refusal" } } });
        assert!(
            read_decision_answers(&refused, &questions).is_err(),
            "a refusal must be a scoring failure"
        );
        let out_of_range = json!({ "answers": { "approve": { "type": "noul", "noul": 1.7 }, "block": { "type": "noul", "noul": 0.1 } } });
        assert!(
            read_decision_answers(&out_of_range, &questions).is_err(),
            "a number outside 0..1 must be a scoring failure"
        );
        assert!(
            read_decision_answers(&json!({ "error": { "code": 502 } }), &questions).is_err(),
            "an error must be a scoring failure"
        );

        let backend: BackendConfig = toml::from_str("kind = \"decisions\"\nbase_url = \"https://openrouter.ai/api/alpha\"\nmodel = \"typesafe/jev-1.14\"").expect("a decisions backend parses");
        let body = compose_decisions_request_body(&backend, &json!({ "action": "x" }), &questions);
        assert_eq!(
            (
                body["questions"]["block"]["type"].clone(),
                body["provider"]["zdr"].clone()
            ),
            (json!("noul"), json!(true)),
            "questions are yes/no, and OpenRouter routing defaults to ZDR"
        );
    }

    fn build_backend() -> BackendConfig {
        toml::from_str("base_url = \"http://127.0.0.1:1\"\nmodel = \"test\"")
            .expect("a minimal backend parses")
    }

    #[test]
    fn urls_parse_into_scheme_host_port_and_path() {
        let parsed = parse_url("https://openrouter.ai/api/v1/chat/completions")
            .expect("a plain https url parses");
        assert!(
            parsed.is_https
                && parsed.host == "openrouter.ai"
                && parsed.port == 443
                && parsed.path == "/api/v1/chat/completions",
            "https url parts must be read"
        );

        let local = parse_url("http://127.0.0.1:8081/v1").expect("a url with a port parses");
        assert!(
            !local.is_https
                && local.host == "127.0.0.1"
                && local.port == 8081
                && local.path == "/v1",
            "http url parts must be read"
        );
        assert!(
            parse_url("ftp://example.com").is_err(),
            "other schemes are rejected"
        );
    }

    #[test]
    fn openrouter_requests_default_to_zero_data_retention_and_required_parameters() {
        let openrouter: BackendConfig = toml::from_str(
            "base_url = \"https://openrouter.ai/api/v1\"\nmodel = \"ibm-granite/granite-4.2-8b\"",
        )
        .expect("an OpenRouter backend parses");
        let body = compose_chat_request_body(&openrouter, "system", "user");
        assert_eq!(
            body["provider"],
            json!({ "zdr": true, "require_parameters": true }),
            "OpenRouter calls must default to ZDR endpoints that honor every parameter"
        );
        assert_eq!(
            (body["logprobs"].clone(), body["max_tokens"].clone()),
            (json!(true), json!(1)),
            "the scoring parameters must still be sent"
        );

        let relaxed: BackendConfig = toml::from_str("base_url = \"https://openrouter.ai/api/v1\"\nmodel = \"m\"\nextra_body = { provider = { zdr = false, order = [\"CoreWeave\"] } }").expect("a relaxed backend parses");
        assert_eq!(
            compose_chat_request_body(&relaxed, "s", "u")["provider"],
            json!({ "zdr": false, "order": ["CoreWeave"], "require_parameters": true }),
            "only an explicit extra_body setting may relax ZDR"
        );

        assert!(
            compose_chat_request_body(&build_backend(), "s", "u")
                .get("provider")
                .is_none(),
            "other backends get no OpenRouter routing block"
        );
    }

    #[test]
    fn chunked_and_sized_bodies_decode() {
        let chunked = parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", false).expect("a chunked response parses");
        assert_eq!(
            chunked.body,
            b"hello world".to_vec(),
            "chunks must be joined"
        );

        let sized = parse_http_response(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno",
            false,
        )
        .expect("a sized response parses");
        assert_eq!(
            (sized.status, sized.body),
            (404, b"no".to_vec()),
            "Content-Length frames the body"
        );
        let closed = parse_http_response(b"HTTP/1.1 200 OK\r\n\r\n{}", true)
            .expect("a body framed by a clean close parses");
        assert_eq!(closed.body, b"{}".to_vec(), "the clean close ends the body");
    }

    #[test]
    fn a_provider_error_keeps_only_a_short_code() {
        let marker = "SECRET-MARKER-0f3a";
        assert_eq!(
            describe_provider_error(
                &json!({ "message": format!("you sent {marker}"), "code": "rate_limited" })
            ),
            " (code rate_limited)",
            "only the code is kept"
        );
        assert_eq!(
            describe_provider_error(&json!({ "code": format!("{marker} with spaces") })),
            "",
            "a code that is not a plain token is dropped"
        );
        assert_eq!(
            describe_provider_error(&json!({ "type": "invalid_request_error", "message": marker })),
            " (code invalid_request_error)",
            "the type serves as the code"
        );
        assert_eq!(
            describe_provider_error(&json!({ "code": 429 })),
            " (code 429)",
            "a numeric code is kept"
        );
        assert!(
            !describe_provider_error(&json!(marker)).contains(marker),
            "a bare error text is never copied"
        );
    }

    // *SECURITY*  -  Every truncation or ambiguity is a failure, never a shorter or different body.
    #[test]
    fn an_incomplete_or_ambiguous_response_is_refused() {
        let refused: [(&[u8], bool, &str); 10] = [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nnoEXTRA", true, "bytes beyond Content-Length"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", true, "a body shorter than Content-Length"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nno", true, "two different lengths"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nno", true, "a signed length"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nno\r\n0\r\n\r\n", true, "both framings"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", true, "a chunked body without its last chunk"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n", true, "a chunk without its CRLF"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n", true, "bytes after the chunked body"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", true, "another transfer coding"),
            (b"HTTP/1.1 200 OK\r\n\r\n{\"partial", false, "a close-framed body without a clean close"),
        ];
        for (raw, is_clean_close, why) in refused {
            assert!(
                parse_http_response(raw, is_clean_close).is_err(),
                "{why} must be refused"
            );
        }
        assert!(
            parse_http_response(b"SPDY 200 OK\r\n\r\n", true).is_err(),
            "a status line that is not HTTP/1.x must be refused"
        );
    }

    #[test]
    fn yes_probability_sums_token_variants_and_rejects_weak_labels() {
        let backend = build_backend();
        let response = json!({ "choices": [{ "logprobs": { "content": [{ "top_logprobs": [{ "token": "Yes", "logprob": (0.6f64).ln() }, { "token": " yes", "logprob": (0.2f64).ln() }, { "token": "No", "logprob": (0.2f64).ln() }] }] } }] });
        let probability =
            read_yes_probability(&backend, &response, 0.5).expect("enough label mass");
        assert!(
            (probability - 0.8).abs() < 1e-9,
            "P(yes) must be (0.6 + 0.2) / 1.0, got {probability}"
        );

        let weak = json!({ "choices": [{ "logprobs": { "content": [{ "top_logprobs": [{ "token": "Maybe", "logprob": (0.9f64).ln() }, { "token": "Yes", "logprob": (0.05f64).ln() }] }] } }] });
        assert!(
            read_yes_probability(&backend, &weak, 0.5).is_err(),
            "a weak yes/no reading must be a failure"
        );
        assert!(
            read_yes_probability(
                &backend,
                &json!({ "choices": [{ "message": { "content": "Yes" } }] }),
                0.5
            )
            .is_err(),
            "a backend without logprobs must be rejected"
        );
    }

    // *SECURITY*  -  A malformed reply must be a failure: a NaN or a probability above 1 would slip past the thresholds.
    #[test]
    fn a_malformed_log_probability_is_a_failure_not_a_score() {
        let backend = build_backend();
        let reply = |candidates: Value| json!({ "choices": [{ "logprobs": { "content": [{ "top_logprobs": candidates }] } }] });
        let refused = [
            (
                json!([{ "token": "Yes", "logprob": 1000.0 }, { "token": "No", "logprob": 1000.0 }]),
                "a positive log-probability (infinite mass)",
            ),
            (
                json!([{ "token": "Yes", "logprob": 0.5 }, { "token": "No", "logprob": -0.1 }]),
                "a log-probability above 0",
            ),
            (
                json!([{ "token": "Yes", "logprob": -0.1 }, { "token": "No", "logprob": -0.1 }]),
                "a yes/no mass above 1",
            ),
            (
                json!([{ "token": "Yes", "logprob": "-0.1" }, { "token": "No", "logprob": -2.0 }]),
                "a log-probability that is not a number",
            ),
            (
                json!([{ "logprob": -0.1 }, { "token": "No", "logprob": -2.0 }]),
                "a candidate without a token",
            ),
        ];
        for (candidates, why) in refused {
            assert!(
                read_yes_probability(&backend, &reply(candidates), 0.5).is_err(),
                "{why} must be a scoring failure"
            );
        }
    }
}
