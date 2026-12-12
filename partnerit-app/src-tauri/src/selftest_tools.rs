//! Test-only access to the application's tools for the window self-test. This module exists only with the
//! `ui-selftest` feature (see `main.rs`), which also turns on `partnerit-mcp/test-driver`; a default-feature build has neither,
//! and `scripts/check-release-has-no-test-driver.sh` fails when this module is reachable without the feature or its
//! command names are in a default-feature executable.
//!
//! * `selftest_tool_call` runs one tool call through the core's MCP host, as if it came from an agent of the core's
//!   fixed test conversation (same login check, same audit records; no agent is started). It is the core's own
//!   test-only command (`test_tool_call`, `partnerit-core/src/test_driver.rs`), so it answers only from a core built
//!   with the `test-driver` feature.
//! * `selftest_ssh_target` gives the page the test container's address and its visibly fake password from the test's
//!   environment (`PARTNERIT_SELFTEST_SSH_TARGET`, `PARTNERIT_SELFTEST_SSH_PORT`, `PARTNERIT_SELFTEST_SSH_PASSWORD`); the page types the
//!   password into the password window like a user. It is never in a file of the repository.
//! * `selftest_web_target` gives the web case the test pages' address (`PARTNERIT_SELFTEST_WEB_URL`).
//! * `selftest_pids_alive` says which of the given processes still run.
//!
//! Everything answers only when `PARTNERIT_UI_SELFTEST=1`.

use crate::core_link::{CoreLink, PageError};
use crate::error::ApiError;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::State;

fn enabled() -> Result<(), ApiError> {
    if crate::selftest::enabled() {
        Ok(())
    } else {
        Err(ApiError::new("not_available"))
    }
}

#[derive(Serialize)]
pub struct SshTarget {
    pub target: String,
    pub port: u16,
    pub password: String,
}

#[tauri::command]
pub fn selftest_ssh_target() -> Result<SshTarget, ApiError> {
    enabled()?;
    let get = |k: &str| std::env::var(k).map_err(|_| ApiError::with("not_available", json!({ "detail": k })));
    Ok(SshTarget {
        target: get("PARTNERIT_SELFTEST_SSH_TARGET")?,
        port: get("PARTNERIT_SELFTEST_SSH_PORT")?.parse().map_err(|_| ApiError::new("not_available"))?,
        password: get("PARTNERIT_SELFTEST_SSH_PASSWORD")?,
    })
}

/// The RDP case's own target (`PARTNERIT_SELFTEST_RDP_TARGET`, `_PORT`, `_PASSWORD`); it falls back to nothing.
#[tauri::command]
pub fn selftest_rdp_target() -> Result<SshTarget, ApiError> {
    enabled()?;
    let get = |k: &str| std::env::var(k).map_err(|_| ApiError::with("not_available", json!({ "detail": k })));
    Ok(SshTarget {
        target: get("PARTNERIT_SELFTEST_RDP_TARGET")?,
        port: get("PARTNERIT_SELFTEST_RDP_PORT")?.parse().map_err(|_| ApiError::new("not_available"))?,
        password: get("PARTNERIT_SELFTEST_RDP_PASSWORD")?,
    })
}

#[derive(Serialize)]
pub struct WebTarget {
    /// The address of the test pages (`http://127.0.0.1:<port>`), as the page opens it through `tmux_web_open`.
    pub url: String,
}

/// The web case's own target (`PARTNERIT_SELFTEST_WEB_URL`: the base address of the test pages container,
/// `tests/web/`). The pages hold visibly fake passwords; nothing secret is passed.
#[tauri::command]
pub fn selftest_web_target() -> Result<WebTarget, ApiError> {
    enabled()?;
    let url = std::env::var("PARTNERIT_SELFTEST_WEB_URL").map_err(|_| ApiError::with("not_available", json!({ "detail": "PARTNERIT_SELFTEST_WEB_URL" })))?;
    Ok(WebTarget { url })
}

#[derive(Serialize, serde::Deserialize)]
pub struct CallResult {
    pub text: String,
    pub is_error: bool,
}

/// One tool call through the core's test driver. `second` (the second conversation of the sessions case) is refused:
/// the core's test driver has one conversation.
#[tauri::command]
pub async fn selftest_tool_call(link: State<'_, Arc<CoreLink>>, tool: String, arguments: Value, second: Option<bool>) -> Result<CallResult, PageError> {
    enabled()?;
    if second.unwrap_or(false) {
        return Err(PageError::new("not_available"));
    }
    let result = link.call_json("test_tool_call", json!({ "tool": tool, "args": arguments })).await?;
    serde_json::from_value(result).map_err(|_| PageError::new("parse_error"))
}

/// Marks a point of the run for the script that drives it (a file `signal-<name>` in the self-test's directory).
pub fn signal(name: &str) {
    if let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR") {
        let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("signal-{safe}")), b"");
    }
}

/// Which of the given process ids still run (a zombie does not count). The agent case uses it for the child processes of an
/// agent's program: they must be gone after the tab closed, not only the program itself.
#[tauri::command]
pub fn selftest_pids_alive(pids: Vec<u32>) -> Result<Vec<u32>, ApiError> {
    enabled()?;
    Ok(pids.into_iter().filter(|p| pid_runs(*p)).collect())
}

fn pid_runs(pid: u32) -> bool {
    // The state letter follows the command name, which is in parentheses and may itself hold spaces and parentheses.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().chars().next().is_some_and(|c| c != 'Z' && c != 'X')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_process_is_alive_and_a_gone_one_is_not() {
        assert!(pid_runs(std::process::id()));
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        assert!(pid_runs(pid));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!pid_runs(pid), "a reaped child is gone");
        assert!(!pid_runs(u32::MAX - 1));
    }
}
