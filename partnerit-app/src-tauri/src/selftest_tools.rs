//! Test-only access to the application's tools for the window self-test. This module exists only with the
//! `ui-selftest` feature (see `main.rs`), which also turns on `partnerit-mcp/test-driver`; a default-feature build has neither,
//! and `scripts/check-release-has-no-test-driver.sh` fails when this module is reachable without the feature or its
//! command names are in a default-feature executable.
//!
//! * `selftest_tool_call` runs one tool call through the host, as if it came from an agent of the fixed test
//!   conversation [`CONVERSATION`], or of the second one when the call names it (same login check, same audit
//!   records). No agent is started.
//! * `selftest_ssh_target` gives the page the test container's address and its visibly fake password from the test's
//!   environment (`PARTNERIT_SELFTEST_SSH_TARGET`, `PARTNERIT_SELFTEST_SSH_PORT`, `PARTNERIT_SELFTEST_SSH_PASSWORD`); the page types the
//!   password into the password window like a user. It is never in a file of the repository.
//! * `selftest_web_target` gives the web case the test pages' address (`PARTNERIT_SELFTEST_WEB_URL`).
//! * `selftest_ssh_state` reports what is left of the SSH layer: sessions, `ssh` processes of the application (found by
//!   their password socket in the environment) and the socket file.
//! * [`adjust_ssh`] isolates `ssh` of the self-test from the owner's SSH configuration (no `~/.ssh/config`, a private
//!   known-hosts file, no agent keys, password only, one attempt), as the headless test driver does.
//! * `selftest_agent_start` starts an agent with a first prompt and a model (the paid cases); `selftest_agent_state`
//!   reports the agent programs started and still running (by exact pid), the launch directories left, the MCP socket,
//!   the tools offered and the hosts recorded; [`adjust_guard_wait`] shortens the guard deadline.
//!
//! Everything answers only when `PARTNERIT_UI_SELFTEST=1`.

use crate::error::ApiError;
use crate::services::Services;
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_ssh::SshSettings;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tauri::State;

/// The conversation of every self-test tool call.
pub const CONVERSATION: &str = "conv-window-selftest";
/// The second conversation of the sessions case (a different short identifier, so the panel tells them apart).
pub const SECOND_CONVERSATION: &str = "second-window-selftest";

/// Whether `c` is one of the self-test's conversations (the sessions panel names it "window self-test").
pub fn is_selftest(c: &ConversationId) -> bool {
    c.as_str() == CONVERSATION || c.as_str() == SECOND_CONVERSATION
}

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

#[derive(Serialize)]
pub struct CallResult {
    pub text: String,
    pub is_error: bool,
}

#[tauri::command]
pub async fn selftest_tool_call(
    services: State<'_, Arc<Services>>,
    tool: String,
    arguments: Value,
    second: Option<bool>,
) -> Result<CallResult, ApiError> {
    enabled()?;
    let running = services.running().ok_or_else(|| ApiError::new("services_stopped"))?;
    let id = if second.unwrap_or(false) { SECOND_CONVERSATION } else { CONVERSATION };
    let conversation = ConversationId::native(id).map_err(|_| ApiError::new("unknown"))?;
    let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, &tool, arguments.as_object().cloned()).await;
    Ok(CallResult { text, is_error })
}

#[derive(Serialize)]
pub struct SshState {
    pub running: bool,
    pub sessions: usize,
    pub ssh_processes: usize,
    pub askpass_socket: bool,
}

#[tauri::command]
pub fn selftest_ssh_state(services: State<'_, Arc<Services>>) -> Result<SshState, ApiError> {
    enabled()?;
    Ok(state_of(&services))
}

pub fn state_of(services: &Services) -> SshState {
    let running = services.running();
    let socket = services.last_socket();
    SshState {
        running: running.is_some(),
        sessions: running.map(|r| r.ssh.list().len()).unwrap_or(0),
        ssh_processes: socket.as_deref().map(processes_with_socket).unwrap_or(0),
        askpass_socket: socket.is_some_and(|s| s.exists()),
    }
}

/// [`state_of`] once no `ssh` process is left, or after three seconds (a killed process takes a moment to go).
pub fn settled_state(services: &Services) -> SshState {
    let mut state = state_of(services);
    for _ in 0..30 {
        if state.ssh_processes == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        state = state_of(services);
    }
    state
}

/// Processes of this user whose environment names the password socket: the `ssh` the application started.
pub fn processes_with_socket(socket: &Path) -> usize {
    let needle = format!("PARTNERIT_ASKPASS_SOCK={}", socket.display());
    let Ok(dir) = std::fs::read_dir("/proc") else { return 0 };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
        .filter(|e| {
            std::fs::read(e.path().join("environ")).is_ok_and(|env| env.split(|b| *b == 0).any(|v| v == needle.as_bytes()))
        })
        .count()
}

/// Starts an agent like the page's "Start agent", with two test-only options: a first prompt for the CLI and a model
/// (the paid cases of `tests/e2e-window.sh` use them). This command exists only in the self-test build, so the
/// release build's `agent_start` cannot be given a prompt or a model.
#[tauri::command]
pub async fn selftest_agent_start(
    services: State<'_, Arc<Services>>,
    manager: State<'_, Arc<crate::bundled_core::Manager>>,
    gate: State<'_, Arc<crate::gate::Gate>>,
    request: crate::agents::StartRequest,
    prompt: Option<String>,
    model: Option<String>,
) -> Result<crate::agents::AgentView, ApiError> {
    enabled()?;
    crate::agents::start_with(&services, &manager, &gate, request, crate::agents::Extra { prompt, model }).await
}

#[derive(Serialize)]
pub struct AgentState {
    /// The services run (after a login).
    pub running: bool,
    /// Agent programs the window started in this process, and those still running (exact pid and start time).
    pub started: usize,
    pub alive: Vec<u32>,
    /// Entries left in the directory of the launch directories.
    pub launch_dirs: usize,
    pub mcp_socket: bool,
    /// The tools the host offers.
    pub tools: Vec<String>,
    /// Hosts in the registry of hosts and systems.
    pub hosts: usize,
    /// From the test's environment: the work directory of the agent case (`PARTNERIT_SELFTEST_AGENT_WORKDIR`), the CLI of a
    /// paid run (`PARTNERIT_SELFTEST_AGENT_CLI`) and its model (`PARTNERIT_SELFTEST_AGENT_MODEL`).
    pub workdir: Option<String>,
    pub cli: Option<String>,
    pub model: Option<String>,
    /// The launches as the page gets them (with the start and the current directory).
    pub agents: Vec<crate::agents::AgentView>,
    /// The latest launches of this login whose program ended by itself (what `agent_ended` carried).
    pub ended: Vec<crate::agents::AgentEnded>,
}

#[tauri::command]
pub fn selftest_agent_state(services: State<'_, Arc<Services>>) -> Result<AgentState, ApiError> {
    enabled()?;
    let running = services.running();
    let launches = services.runtime_dir().join("launches");
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    Ok(AgentState {
        running: running.is_some(),
        started: services.agent_processes_started(),
        alive: services.agent_processes_alive(),
        launch_dirs: std::fs::read_dir(&launches).map(|d| d.count()).unwrap_or(0),
        mcp_socket: running.as_ref().is_some_and(|r| r.mcp_dir.join(partnerit_mcp::SOCKET_NAME).exists())
            || services.runtime_dir().join("mcp").join(partnerit_mcp::SOCKET_NAME).exists(),
        tools: running.as_ref().map(|r| r.host.registry().names()).unwrap_or_default(),
        hosts: running.as_ref().and_then(|r| r.systems.as_ref()).map(|s| s.hosts().len()).unwrap_or(0),
        workdir: env("PARTNERIT_SELFTEST_AGENT_WORKDIR"),
        cli: env("PARTNERIT_SELFTEST_AGENT_CLI"),
        model: env("PARTNERIT_SELFTEST_AGENT_MODEL"),
        agents: running.as_ref().map(|r| r.agents.views()).unwrap_or_default(),
        ended: running.as_ref().map(|r| r.agents.ended_by_itself()).unwrap_or_default(),
    })
}

/// The self-test's guard deadline (`PARTNERIT_SELFTEST_GUARD_S`), so the free case does not wait the full time.
pub fn adjust_guard_wait(wait: &mut Duration) {
    if !crate::selftest::enabled() {
        return;
    }
    if let Some(s) = std::env::var("PARTNERIT_SELFTEST_GUARD_S").ok().and_then(|v| v.parse::<u64>().ok()) {
        *wait = Duration::from_secs(s);
    }
}

/// The self-test's `ssh`: nothing of the owner's SSH configuration, keys or known hosts.
pub fn adjust_ssh(settings: &mut SshSettings) {
    if !crate::selftest::enabled() {
        return;
    }
    let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR").map(PathBuf::from) else { return };
    let home = dir.join("ssh-home");
    let _ = std::fs::create_dir_all(&home);
    settings.env.clear();
    settings.env.insert("HOME".into(), home.to_string_lossy().into_owned());
    settings.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    settings.env.insert("LANG".into(), "C.UTF-8".into());
    settings.env.insert("TERM".into(), "xterm-256color".into());
    settings.extra_args = [
        "-F",
        "/dev/null",
        "-o",
        &format!("UserKnownHostsFile={}", home.join("known_hosts").display()),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "StrictHostKeyChecking=ask",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "NumberOfPasswordPrompts=1",
    ]
    .map(String::from)
    .to_vec();
    settings.connect_wait = Duration::from_secs(60);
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
