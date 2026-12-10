//! The state of the window's tools (the audit writer, the MCP host, the SSH, RDP, VNC and web layers, the stores) as
//! the page sees it, and the reason when they did not start.
//!
//! Without the tools the window runs without the guards and without the audit, so a failed start must be visible and
//! must be retried by the user. The state is `starting`, `ready`, `failed` or `signed_out`; a failure carries a stable
//! code and an English detail (paths are allowed, secrets never appear in it). The page reads it with the command
//! `tools_status`, follows the event [`EVENT`] and retries with `tools_retry` (see `services.rs`).

use crate::error::ApiError;
use crate::services::Services;
use partnerit_audit::AuditError;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;
use tauri::State;

/// The event that carries the state of the tools to the page (the payload of `tools_status`), whenever it changes.
pub const EVENT: &str = "tools-status";
/// The audit record kind written when the tools did not start but the audit log could be opened.
pub const START_FAILED_KIND: &str = "tools_start_failed";

/// Another process (or a stale one) holds the audit log.
pub const AUDIT_LOCKED: &str = "audit_locked";
/// The audit log cannot be opened or written (permissions, a damaged file, the file of another device, the disk).
pub const AUDIT_UNWRITABLE: &str = "audit_unwritable";
/// Another process holds a store of the window (the registry, the knowledge base, the synchronisation queue).
pub const STORE_LOCKED: &str = "store_locked";
/// Any other reason.
pub const OTHER: &str = "other";

/// Why the tools did not start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    pub code: &'static str,
    pub detail: String,
}

/// The payload of the command `tools_status` and of the event `tools-status`:
/// `{ "state": "starting" | "ready" | "failed" | "signed_out", "reason"?: { "code", "detail" } }`.
/// `reason` is present only in the state `failed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolsStatus {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
}

/// A failed start of the tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartFailure {
    pub code: &'static str,
    pub detail: String,
}

impl StartFailure {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        StartFailure { code, detail: detail.into() }
    }

    pub fn reason(&self) -> Reason {
        Reason { code: self.code, detail: self.detail.clone() }
    }

    /// An audit log that could not be opened, by the kind of the error.
    pub fn from_audit(path: &std::path::Path, e: &AuditError) -> Self {
        let code = match e {
            AuditError::Locked(_) => AUDIT_LOCKED,
            _ => AUDIT_UNWRITABLE,
        };
        StartFailure::new(code, format!("the audit log {} could not be opened: {e}", path.display()))
    }

    /// A store that another process holds (`what` names it, `error` is the store's own text, which names the path).
    pub fn store_locked(what: &str, error: impl std::fmt::Display) -> Self {
        StartFailure::new(STORE_LOCKED, format!("{what} is held by another process: {error}"))
    }
}

/// Every failure that has no code of its own is `other`.
impl From<String> for StartFailure {
    fn from(detail: String) -> Self {
        StartFailure::new(OTHER, detail)
    }
}

impl std::fmt::Display for StartFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// The state from what the services know: whether they run, the last failure and whether a login wants them.
pub fn status_of(running: bool, starting: bool, failure: Option<&StartFailure>, wanted: bool) -> ToolsStatus {
    if running {
        ToolsStatus { state: "ready", reason: None }
    } else if starting {
        ToolsStatus { state: "starting", reason: None }
    } else if let Some(f) = failure {
        ToolsStatus { state: "failed", reason: Some(f.reason()) }
    } else if wanted {
        ToolsStatus { state: "starting", reason: None }
    } else {
        ToolsStatus { state: "signed_out", reason: None }
    }
}

/// The error of a command that needs the tools while they failed to start: `tools_failed` with `{code, detail}` of
/// the reason (the page's `errors.tools_failed`). An agent launch gets this instead of running unguarded.
pub fn refusal(failure: &StartFailure) -> ApiError {
    ApiError::with("tools_failed", json!({ "code": failure.code, "detail": failure.detail }))
}

// ---- commands of the page

/// The state of the tools now.
#[tauri::command]
pub fn tools_status(services: State<'_, Arc<Services>>) -> ToolsStatus {
    services.tools_status()
}

/// Starts the tools again (after the other process released what it held) and returns the new state.
#[tauri::command]
pub async fn tools_retry(services: State<'_, Arc<Services>>) -> Result<ToolsStatus, ApiError> {
    services.gate_may_start_work()?;
    Ok(services.retry_tools().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_follows_what_the_services_know() {
        let f = StartFailure::new(AUDIT_LOCKED, "x");
        assert_eq!(status_of(true, false, None, true).state, "ready");
        assert_eq!(status_of(false, true, Some(&f), true).state, "starting");
        assert_eq!(status_of(false, false, Some(&f), true).state, "failed");
        assert_eq!(status_of(false, false, None, true).state, "starting");
        assert_eq!(status_of(false, false, None, false).state, "signed_out");
    }

    #[test]
    fn the_payload_has_the_documented_shape() {
        let f = StartFailure::new(STORE_LOCKED, "the registry is held");
        let v = serde_json::to_value(status_of(false, false, Some(&f), true)).unwrap();
        assert_eq!(v, json!({"state": "failed", "reason": {"code": "store_locked", "detail": "the registry is held"}}));
        let v = serde_json::to_value(status_of(true, false, None, true)).unwrap();
        assert_eq!(v, json!({"state": "ready"}));
    }

    #[test]
    fn the_refusal_names_the_reason() {
        let e = refusal(&StartFailure::new(AUDIT_LOCKED, "locked"));
        assert_eq!(e.code, "tools_failed");
        assert_eq!(e.data["code"], "audit_locked");
    }
}
