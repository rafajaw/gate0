use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::HeaderMap;
use hyper::{Response, StatusCode};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

pub type ResponseBody = BoxBody<Bytes, Infallible>;

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub error: String,
    pub fix: String,
    pub retry_ms: Option<i64>,
}

impl ApiError {
    pub fn new(status: u16, error: impl Into<String>, fix: impl Into<String>) -> ApiError {
        ApiError {
            status,
            error: error.into(),
            fix: fix.into(),
            retry_ms: None,
        }
    }

    pub fn bad_request(error: impl Into<String>, fix: impl Into<String>) -> ApiError {
        ApiError::new(400, error, fix)
    }

    pub fn from_database(error: String) -> ApiError {
        eprintln!("gate0: {error}");
        ApiError::new(
            503,
            "gate0's database is unavailable",
            "retry after a few seconds; if it persists, the operator of this gate0 must check Postgres",
        )
    }

    pub fn into_response(self) -> Response<ResponseBody> {
        let mut body = json!({ "error": self.error, "fix": self.fix });
        if let Some(retry_ms) = self.retry_ms {
            body["retry_ms"] = json!(retry_ms);
        }
        respond_json(self.status, &body)
    }
}

pub fn respond_json(status: u16, value: &Value) -> Response<ResponseBody> {
    let body_bytes = serde_json::to_vec(value).expect("a JSON value always serializes");
    respond_bytes(status, "application/json", Bytes::from(body_bytes))
}

pub fn respond_bytes(status: u16, content_type: &str, body: Bytes) -> Response<ResponseBody> {
    Response::builder()
        .status(StatusCode::from_u16(status).expect("callers pass valid status codes"))
        .header("Content-Type", content_type)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(Full::new(body).boxed())
        .expect("a response with valid headers always builds")
}

pub fn respond_empty(status: u16) -> Response<ResponseBody> {
    respond_bytes(status, "text/plain", Bytes::new())
}

struct ChannelBody {
    receiver: mpsc::Receiver<Bytes>,
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.receiver
            .poll_recv(context)
            .map(|chunk| chunk.map(|bytes| Ok(Frame::data(bytes))))
    }
}

pub fn respond_event_stream(receiver: mpsc::Receiver<Bytes>) -> Response<ResponseBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "text/event-stream")
        .header("Cache-Control", "no-store")
        .body(BoxBody::new(ChannelBody { receiver }))
        .expect("a response with valid headers always builds")
}

pub fn compose_event(event_name: &str, data: &Value) -> Bytes {
    Bytes::from(format!("event: {event_name}\ndata: {data}\n\n"))
}

pub async fn read_body_limited(body: Incoming, maximum_bytes: usize) -> Result<Bytes, ApiError> {
    let collected = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(body, maximum_bytes).collect(),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            408,
            format!(
                "the body did not arrive within {} s",
                BODY_READ_TIMEOUT.as_secs()
            ),
            "send the whole body promptly",
        )
    })?;
    match collected {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(_) => Err(ApiError::new(
            413,
            format!("the body is larger than {maximum_bytes} bytes or was cut off"),
            format!(
                "send at most {maximum_bytes} bytes; move large context out of the action and send a summary instead"
            ),
        )),
    }
}

pub fn read_bearer_token(headers: &HeaderMap) -> Option<String> {
    let header_value = headers.get("authorization")?.to_str().ok()?;
    let token = header_value
        .strip_prefix("Bearer ")
        .or_else(|| header_value.strip_prefix("bearer "))?;
    Some(token.trim().to_string())
}

pub fn read_json_object(bytes: &[u8]) -> Result<Value, ApiError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        ApiError::bad_request(
            format!("the body is not valid JSON: {error}"),
            "send a JSON object",
        )
    })?;
    if !value.is_object() {
        return Err(ApiError::bad_request(
            "the body must be a JSON object",
            "wrap the parameters in an object, for example {\"limit\": 50}",
        ));
    }
    Ok(value)
}
