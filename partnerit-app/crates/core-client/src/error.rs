//! Errors of the client: transport, protocol, remote (JSON-RPC) and lifecycle failures.

use serde::Deserialize;

pub type Result<T> = std::result::Result<T, Error>;

/// The `error.data` object of a JSON-RPC error from the core. `kind` is a stable identifier
/// such as `not_found`, `name_taken` or `live`.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct RpcErrorData {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub hint: Option<String>,
}

/// A JSON-RPC error returned by the core.
#[derive(Debug, Clone, Deserialize, PartialEq, thiserror::Error)]
#[error("rpc error {code}: {message}{}", .data.as_ref().and_then(|d| d.kind.as_deref()).map(|k| format!(" [{k}]")).unwrap_or_default())]
pub struct RpcError {
    pub code: i64,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub data: Option<RpcErrorData>,
}

impl RpcError {
    pub fn kind(&self) -> Option<&str> {
        self.data.as_ref().and_then(|d| d.kind.as_deref())
    }
    pub fn hint(&self) -> Option<&str> {
        self.data.as_ref().and_then(|d| d.hint.as_deref())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("invalid JSON from the core: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// The connection to the core is gone; take a new connection (and a new snapshot).
    #[error("the connection to the core was lost")]
    Disconnected,
    #[error("timed out: {0}")]
    Timeout(&'static str),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// `terminal.read` with `lines > 0` was requested without the explicit opt-in.
    #[error("terminal.read with history lines is refused unless the caller opts in (alternate-screen hazard)")]
    HistoryReadRefused,
    #[error("not supported by this attach: {0}")]
    Unsupported(&'static str),
    #[error("could not start the core: {0}")]
    Launch(String),
    #[error("the terminal closed before the first paint: {0}")]
    ClosedEarly(String),
}

impl Error {
    /// The `data.kind` of a remote error, if this is one.
    pub fn rpc_kind(&self) -> Option<&str> {
        match self {
            Error::Rpc(e) => e.kind(),
            _ => None,
        }
    }
}
