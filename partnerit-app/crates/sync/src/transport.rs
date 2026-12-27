//! The wire: what the uploader asks of the server, as a trait (so the uploader's decisions are tested with a fake) and
//! its HTTP implementation.

use std::{
    collections::HashMap,
    sync::Once,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::queue::{QueuedItem, Stream};

/// The server's answer to a stored batch.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Answer {
    /// Highest contiguous stored number of the stream.
    pub acked: u64,
    #[serde(default)]
    pub results: Vec<ItemAnswer>,
    /// Numbers of audit records that did not continue the hash chain (stored and flagged on the server).
    #[serde(default)]
    pub chain_breaks: Vec<u64>,
    /// The systems the batch's items are about that were deleted on the server. Absent from an older server, and for a system
    /// the server does not tell this user about.
    #[serde(default)]
    pub deleted_systems: Vec<DeletedSystem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeletedSystem {
    pub system_id: String,
    #[serde(default)]
    pub deleted_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ItemAnswer {
    pub number: u64,
    /// `stored`, `duplicate`, `conflict` or `rejected`.
    pub status: String,
    pub rule: Option<String>,
    pub stored_sha256: Option<String>,
    pub offered_sha256: Option<String>,
}

/// What `GET /api/sync/state` returns: the server's highest contiguous number per stream.
pub type ServerState = HashMap<Stream, u64>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No answer: connection, DNS, TLS, timeout.
    Network(String),
    /// 401. `code` is the server's `error`: `device_revoked`, `user_disabled`, or a plain one such as `invalid_token`.
    Unauthorized { code: String },
    /// 429.
    RateLimited { retry_after: Option<u64> },
    /// 413: `batch_too_large`, `item_too_large` or `request_too_large`.
    TooLarge { code: String, number: Option<u64> },
    /// 409: the batch leaves a gap; the server's stream continues at `expected`.
    Gap { expected: u64, acked: u64 },
    /// 5xx.
    Server { status: u16 },
    /// 410 `system_deleted`: the system was deleted on the server, and this user may know it.
    SystemDeleted { deleted_at: String },
    /// Any other refusal (400 and the like): the request itself is wrong.
    Refused { status: u16, code: String, message: String },
    /// An answer this client cannot read.
    Malformed(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Network(e) => write!(f, "network error: {e}"),
            TransportError::Unauthorized { code } => write!(f, "refused (401 {code})"),
            TransportError::RateLimited { retry_after } => write!(f, "rate limited (retry after {retry_after:?} s)"),
            TransportError::TooLarge { code, .. } => write!(f, "too large (413 {code})"),
            TransportError::Gap { expected, .. } => write!(f, "the server expects number {expected}"),
            TransportError::Server { status } => write!(f, "server error {status}"),
            TransportError::SystemDeleted { deleted_at } => write!(f, "refused (410 system_deleted): deleted at {deleted_at}"),
            TransportError::Refused { status, code, message } => write!(f, "refused ({status} {code}): {message}"),
            TransportError::Malformed(e) => write!(f, "unreadable answer: {e}"),
        }
    }
}

pub trait Transport: Send + Sync {
    /// `POST /api/sync/batch` with the items of one stream, in order.
    fn post_batch(&self, token: &str, stream: Stream, items: &[QueuedItem]) -> Result<Answer, TransportError>;
    /// `GET /api/sync/state`.
    fn state(&self, token: &str) -> Result<ServerState, TransportError>;
}

static TLS_PROVIDER: Once = Once::new();

/// reqwest is built without a crypto provider. This installs rustls' `aws-lc-rs` provider once, as partnerit-auth does
/// (the application's one provider since job-yd4.5 (3); it was `ring`); a provider that another crate installed
/// earlier stays.
pub(crate) fn install_tls_provider() {
    TLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Blocking HTTP client for the server's intake.
pub struct HttpTransport {
    client: reqwest::blocking::Client,
    base: String,
}

impl HttpTransport {
    /// `base` is the server's address without a path (`https://host` or, for tests, `http://127.0.0.1:port`).
    pub fn new(base: &str, timeout: Duration) -> Result<HttpTransport, TransportError> {
        install_tls_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("partnerit-sync")
            .build()
            .map_err(|_| TransportError::Network("the HTTP client could not be created".into()))?;
        Ok(HttpTransport { client, base: base.trim_end_matches('/').to_string() })
    }
}

#[derive(Serialize)]
struct WireItem<'a> {
    number: u64,
    sha256: &'a str,
    // The payload goes out exactly as it was hashed.
    payload: &'a RawValue,
}

#[derive(Serialize)]
struct WireBatch<'a> {
    v: u32,
    stream: &'a str,
    items: Vec<WireItem<'a>>,
}

#[derive(Deserialize, Default)]
struct ErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
    expected: Option<u64>,
    acked: Option<u64>,
    number: Option<u64>,
}

#[derive(Deserialize)]
struct StateBody {
    streams: HashMap<String, StreamState>,
}

#[derive(Deserialize)]
struct StreamState {
    acked: u64,
}

fn network(e: reqwest::Error) -> TransportError {
    TransportError::Network(e.without_url().to_string())
}

fn classify(resp: reqwest::blocking::Response) -> Result<String, TransportError> {
    let status = resp.status().as_u16();
    let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    let text = resp.text().map_err(network)?;
    if status == 200 {
        return Ok(text);
    }
    let body: ErrorBody = serde_json::from_str(&text).unwrap_or_default();
    Err(match status {
        401 => TransportError::Unauthorized { code: if body.error.is_empty() { "invalid_token".into() } else { body.error } },
        409 if body.error == "gap" => match body.expected {
            Some(expected) => TransportError::Gap { expected, acked: body.acked.unwrap_or(expected.saturating_sub(1)) },
            None => TransportError::Malformed("a gap answer without the expected number".into()),
        },
        413 => TransportError::TooLarge { code: body.error, number: body.number },
        429 => TransportError::RateLimited { retry_after },
        500..=599 => TransportError::Server { status },
        _ => TransportError::Refused { status, code: body.error, message: body.message },
    })
}

impl Transport for HttpTransport {
    fn post_batch(&self, token: &str, stream: Stream, items: &[QueuedItem]) -> Result<Answer, TransportError> {
        let mut wire = Vec::with_capacity(items.len());
        for item in items {
            let payload: &RawValue = serde_json::from_str(&item.payload).map_err(|e| TransportError::Malformed(format!("a queued payload is not JSON: {e}")))?;
            wire.push(WireItem { number: item.number, sha256: &item.sha256, payload });
        }
        let body = serde_json::to_vec(&WireBatch { v: 1, stream: stream.as_str(), items: wire }).map_err(|e| TransportError::Malformed(e.to_string()))?;
        let resp = self
            .client
            .post(format!("{}/api/sync/batch", self.base))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .map_err(network)?;
        let text = classify(resp)?;
        serde_json::from_str(&text).map_err(|e| TransportError::Malformed(e.to_string()))
    }

    fn state(&self, token: &str) -> Result<ServerState, TransportError> {
        let resp = self.client.get(format!("{}/api/sync/state", self.base)).bearer_auth(token).send().map_err(network)?;
        let text = classify(resp)?;
        let body: StateBody = serde_json::from_str(&text).map_err(|e| TransportError::Malformed(e.to_string()))?;
        Ok(body.streams.into_iter().filter_map(|(name, s)| Stream::parse(&name).map(|stream| (stream, s.acked))).collect())
    }
}
