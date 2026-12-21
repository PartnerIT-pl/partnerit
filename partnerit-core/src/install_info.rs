//! What the core tells its window about its own installation, and the window's update records (job-q59c).
//!
//! Two commands of the core itself, by `ui.call` from the window's authenticated link (not in the services' command
//! table, so an agent cannot reach them):
//! - `core_install_info` answers `{version, install}`: the core's version (the one the link compares) and how its
//!   program is installed on this computer ([`partnerit_install::detect`]: `kind`, `os`, `arch`, `path`, `package`,
//!   `repository`, `writable`, `distro`). The window shows it in its status bar and proposes the update command that fits
//!   (a core on a jumphost is updated by the person in a terminal tab; the window never runs a privileged command on
//!   another computer). Read once per process: the installation does not change under a running core (an upgrade
//!   restarts it).
//! - `core_update_record {event, from, to, method, detail?}` writes `app_update_started` (`event: "started"`) or
//!   `app_update_failed` (`event: "failed"`) to the core's audit log, for an update of the window that its window
//!   started. `from` and `to` are versions, `method` the way of the update, `detail` the reason of a failure (at most
//!   500 characters). Answers `{recorded}`; refused with `update_record_invalid` for anything else.

use partnerit_services::error::ApiError;
use partnerit_services::services::{Services, APP_UPDATE_FAILED, APP_UPDATE_STARTED};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

/// The command that reports the installation.
pub const COMMAND: &str = "core_install_info";
/// The command that records an update of the window.
pub const RECORD: &str = "core_update_record";

/// `{version, install}` of this process (detected at the first call).
pub fn info() -> Value {
    static INFO: OnceLock<Value> = OnceLock::new();
    INFO.get_or_init(|| {
        let exe = std::env::current_exe().ok().map(|p| std::fs::canonicalize(&p).unwrap_or(p)).unwrap_or_default();
        let install = partnerit_install::detect(&partnerit_install::Facts { exe: &exe, os: std::env::consts::OS, arch: std::env::consts::ARCH }, &partnerit_install::SystemProbe);
        json!({ "version": partnerit_link::VERSION, "install": install })
    })
    .clone()
}

/// What `core_update_record` takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub event: String,
    pub from: String,
    pub to: String,
    pub method: String,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Checks a record and writes it.
pub fn record(services: &Services, args: &str) -> Result<Value, ApiError> {
    let invalid = || ApiError::new("update_record_invalid");
    let r: Record = serde_json::from_str(args).map_err(|_| invalid())?;
    let (kind, data) = check(r).ok_or_else(invalid)?;
    match services.record_app_update(kind, data) {
        Ok(()) => Ok(json!({ "recorded": true })),
        Err(e) => {
            eprintln!("[PartnerIT] the update of the window was not recorded in the audit log: {e}");
            Ok(json!({ "recorded": false }))
        }
    }
}

/// The record's kind and data, when every field is what it should be.
fn check(r: Record) -> Option<(&'static str, Value)> {
    let kind = match r.event.as_str() {
        "started" => APP_UPDATE_STARTED,
        "failed" => APP_UPDATE_FAILED,
        _ => return None,
    };
    let word = |s: &str| !s.is_empty() && s.len() <= 40 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
    if !word(&r.from) || !word(&r.to) || !word(&r.method) {
        return None;
    }
    let mut data = json!({ "from": r.from, "to": r.to, "method": r.method });
    if let Some(d) = r.detail {
        if kind != APP_UPDATE_FAILED {
            return None;
        }
        data["detail"] = Value::String(d.chars().filter(|c| !c.is_control()).take(500).collect());
    }
    Some((kind, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(event: &str, detail: Option<&str>) -> Record {
        Record { event: event.into(), from: "0.2.9".into(), to: "0.3.0".into(), method: "package".into(), detail: detail.map(str::to_string) }
    }

    #[test]
    fn the_info_names_the_version_and_the_installation() {
        let v = info();
        assert_eq!(v["version"], partnerit_link::VERSION);
        assert_eq!(v["install"]["os"], std::env::consts::OS);
        assert!(v["install"]["kind"].is_string());
    }

    #[test]
    fn records_are_started_or_failed_with_plain_fields() {
        let (kind, data) = check(rec("started", None)).unwrap();
        assert_eq!(kind, "app_update_started");
        assert_eq!(data, json!({ "from": "0.2.9", "to": "0.3.0", "method": "package" }));
        let (kind, data) = check(rec("failed", Some("pkexec: dismissed\n"))).unwrap();
        assert_eq!(kind, "app_update_failed");
        assert_eq!(data["detail"], "pkexec: dismissed");
        assert!(check(rec("done", None)).is_none());
        assert!(check(rec("started", Some("x"))).is_none(), "a detail only on a failure");
        let mut r = rec("started", None);
        r.method = "rm -rf /".into();
        assert!(check(r).is_none());
    }
}
