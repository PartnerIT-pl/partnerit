//! The state of the window's tools (the audit writer, the MCP host, the SSH, RDP, VNC and web layers, the stores) as
//! the page sees it, and the reason when they did not start.
//!
//! Without the tools the window runs without the guards and without the audit, so a failed start must be visible and
//! must be retried by the user. The state is `starting`, `ready`, `failed` or `signed_out`; a failure carries a stable
//! code and an English detail (paths are allowed, secrets never appear in it). The page reads it with the command
//! `tools_status`, follows the event [`EVENT`] and retries with `tools_retry` (see `services.rs`).

use crate::error::ApiError;
use crate::services::Services;
use partnerit_audit::{AuditError, LogFailure};
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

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
/// `{ "state": "starting" | "ready" | "failed" | "signed_out", "reason"?: { "code", "detail" }, "audit"?: { "code", "operation",
/// "reason", "since", "retrying" } }`.
/// `reason` is present only in the state `failed`. `audit` is present only in the state `ready`, while the audit log of the running tools
/// cannot be written: they run, but every tool call and every guarded action of an agent is refused until it can be written again
/// ([`LogFailure`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolsStatus {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<LogFailure>,
}

impl ToolsStatus {
    fn new(state: &'static str) -> Self {
        ToolsStatus { state, reason: None, audit: None }
    }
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
        ToolsStatus::new("ready")
    } else if starting {
        ToolsStatus::new("starting")
    } else if let Some(f) = failure {
        ToolsStatus { reason: Some(f.reason()), ..ToolsStatus::new("failed") }
    } else if wanted {
        ToolsStatus::new("starting")
    } else {
        ToolsStatus::new("signed_out")
    }
}

/// The error of a command that needs the tools while they failed to start: `tools_failed` with `{code, detail}` of
/// the reason (the page's `errors.tools_failed`). An agent launch gets this instead of running unguarded.
pub fn refusal(failure: &StartFailure) -> ApiError {
    ApiError::with("tools_failed", json!({ "code": failure.code, "detail": failure.detail }))
}

// ---- commands of the page

/// The state of the tools now.
pub fn tools_status(services: &Arc<Services>) -> ToolsStatus {
    services.tools_status()
}

/// Starts the tools again (after the other process released what it held) and returns the new state. When they run and their audit log
/// cannot be written, the log is tried at once.
pub async fn tools_retry(services: &Arc<Services>) -> Result<ToolsStatus, ApiError> {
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

    /// job-r8jq: the disk is full while the tools run. The page hears of it, may ask for a try, and hears of the end.
    #[test]
    fn a_log_that_cannot_be_written_is_told_to_the_page_until_it_can() {
        use crate::services::{Services, ServicesConfig};
        use std::sync::{Mutex, atomic::{AtomicBool, Ordering::SeqCst}};
        use std::time::{Duration, Instant};
        #[derive(Default)]
        struct Page(Mutex<Vec<serde_json::Value>>);
        impl crate::ui::UiPort for Page {
            fn emit(&self, event: &str, payload: &serde_json::value::RawValue) {
                if event == EVENT {
                    self.0.lock().unwrap().push(serde_json::from_str(payload.get()).unwrap());
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let page = Arc::new(Page::default());
        let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
        crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
        let services = Services::new(ServicesConfig {
            ui: page.clone(),
            gate: crate::gate::Gate::new(true),
            manager,
            data_dir: dir.path().join("data"),
            runtime_dir: dir.path().join("run"),
            resource_dir: None,
            program: dir.path().join("bin/partnerit-core"),
            core: partnerit_audit::CoreContext { instance: "core-fake".into(), host: "host-fake".into(), account: "account-fake".into() },
            standalone: true,
            hooks: Default::default(),
            kube: None,
        });
        services.want();
        crate::rt::handle().block_on(services.start());
        let running = services.running().expect("the services run");
        let last = || page.0.lock().unwrap().last().cloned().unwrap();
        let heard = |what: &str, f: &dyn Fn(&serde_json::Value) -> bool| {
            let until = Instant::now() + Duration::from_secs(20);
            while !f(&last()) {
                assert!(Instant::now() < until, "{what}: {}", last());
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        assert_eq!(last(), json!({"state": "ready"}));

        let full = Arc::new(AtomicBool::new(true));
        let f = full.clone();
        running.audit().set_retry(Duration::from_secs(3600));
        running.audit().set_write(move |mut file, bytes| if f.load(SeqCst) { Err(std::io::ErrorKind::StorageFull.into()) } else { std::io::Write::write_all(&mut file, bytes) });
        let event = || partnerit_audit::Event::Unknown { kind: "x".into(), data: json!({}) };
        assert!(running.audit().append(&Default::default(), event()).is_err());
        heard("the failure", &|s| s["audit"]["code"] == "disk_full");
        let told = last();
        assert_eq!((&told["state"], &told["audit"]["operation"], &told["audit"]["retrying"]), (&json!("ready"), &json!("write"), &json!(true)), "{told}");
        assert!(told["audit"]["since"].is_string() && told["audit"]["reason"].is_string() && told.get("reason").is_none(), "{told}");
        // "Try again" of the person, first in vain.
        let retry = || crate::rt::handle().block_on(tools_retry(&services)).unwrap();
        assert!(retry().audit.is_some());
        full.store(false, SeqCst);
        assert_eq!(retry(), ToolsStatus::new("ready"));
        heard("the end", &|s| *s == json!({"state": "ready"}));
        running.audit().append(&Default::default(), event()).unwrap();
        partnerit_audit::verify(running.audit().path()).unwrap();
        drop(running);
        services.stop_blocking(crate::services::Ending::CoreStopped);
    }

    #[test]
    fn the_refusal_names_the_reason() {
        let e = refusal(&StartFailure::new(AUDIT_LOCKED, "locked"));
        assert_eq!(e.code, "tools_failed");
        assert_eq!(e.data["code"], "audit_locked");
    }
}
