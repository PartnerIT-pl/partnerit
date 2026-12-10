//! Errors returned to the page: a stable code plus data. The page translates the code (`errors.<code>` in its
//! catalogues); log lines stay in English.

use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub data: Value,
}

impl ApiError {
    pub fn new(code: &'static str) -> Self {
        ApiError { code, data: Value::Null }
    }

    pub fn with(code: &'static str, data: Value) -> Self {
        ApiError { code, data }
    }
}

impl From<partnerit_core_client::Error> for ApiError {
    fn from(e: partnerit_core_client::Error) -> Self {
        use partnerit_core_client::Error as E;
        match &e {
            E::Rpc(r) if r.kind() == Some("not_found") => ApiError::new("terminal_not_found"),
            E::Disconnected => ApiError::new("core_disconnected"),
            E::Timeout(_) | E::Launch(_) => {
                ApiError::with("core_start_failed", json!({ "detail": e.to_string() }))
            }
            _ => ApiError::with("core_error", json!({ "detail": e.to_string() })),
        }
    }
}
