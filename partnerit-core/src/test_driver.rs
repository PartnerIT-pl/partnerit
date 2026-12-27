//! Test-only parts of the core. They exist only with the `test-driver` feature, which also turns on
//! `partnerit-mcp/test-driver`; `partnerit-app/scripts/check-release-has-no-test-driver.sh` fails when a default-feature
//! build of a package has that feature or names these commands.
//!
//! - `ui.call {command: "test_tool_call", args: {tool, args, second?}}` runs one tool call through the services' MCP
//!   host, as if an agent of the fixed test conversation [`CONVERSATION`] made it (or of [`SECOND_CONVERSATION`] with
//!   `second: true`; the sessions case of the window self-test needs two conversations): the same checks, the same
//!   audit records; no agent is started. It answers `{text, is_error}`. With `after_ms` and `label` the call is made
//!   later in the background and `{collect: label}` reads its result (a call while no window is linked). With `workspace`
//!   the call is made by an agent of that workspace: a conversation of its own ([`workspace_conversation`]) whose launch is
//!   registered with the first call, without a program.
//! - `ui.call {command: "test_ssh_state"}` reports what is left of the SSH layer: whether the services run, their SSH
//!   sessions, the `ssh` processes the core started (found by the password socket in their environment; on Windows, the
//!   core's `ssh.exe` descendants) and whether the socket file exists.
//! - [`isolate_ssh`]: the `ssh` of a test core uses nothing of the account's SSH configuration (no `~/.ssh/config`, a
//!   known-hosts file of its own under the core's data directory, no agent keys, password only, one attempt). A core
//!   built with this feature always isolates it, unless the test that starts it gives its own adjustment.
//! - `serve --test-login-tuning <timers>` ([`LoginTuning`]): the login's timers, so a test sees a revocation within
//!   seconds, lets the offline time run out and sees a login completed too late refused.
//! - `ui.call {command: "test_agent_start", args: {request, prompt?, model?}}` starts an agent like the page's "Start
//!   agent" (`agent_start`), with the two options only a test gives: a first prompt for the CLI and a model (the paid
//!   cases). `ui.call {command: "test_agent_state"}` reports the agent programs started and still running (exact pid),
//!   the launch directories left, the MCP socket, the tools the host offers, the registry's hosts, the launches and the
//!   latest ends by the program itself.
//! - `ui.call {command: "test_observe_host", args: {after_ms, name}}` has the registry record a new host `<name>` that
//!   much later, in the background, and announce it (`registry_host_observed`) as a connect does: the window self-test
//!   uses it to have an event happen while its link is down (a gap).
//! - `serve --test-guard-wait <seconds>` shortens the wait for an agent launch's guard; `serve --test-home <dir>` gives
//!   the core (and every program it starts) another `HOME`, so a test can start a launch in `~` without touching the
//!   account's home. A started core takes nothing from its starter's environment, so these are options, not variables.

use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_services::dispatch::Commands;
use partnerit_services::error::ApiError;
use partnerit_ssh::SshSettings;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const COMMAND: &str = "test_tool_call";
pub const SSH_STATE: &str = "test_ssh_state";
pub const AGENT_START: &str = "test_agent_start";
pub const AGENT_STATE: &str = "test_agent_state";
pub const OBSERVE_HOST: &str = "test_observe_host";
/// The serve option of the guard's wait ([`guard_wait_flag`]).
pub const GUARD_WAIT_FLAG: &str = "--test-guard-wait";
/// The serve option of the core's `HOME` ([`home_flag`]).
pub const HOME_FLAG: &str = "--test-home";
/// The serve option of the login's timers ([`LoginTuning`]).
pub const LOGIN_TUNING_FLAG: &str = "--test-login-tuning";
/// The conversation of the test tool calls.
pub const CONVERSATION: &str = "conv-core-test";
/// The second conversation (a different short identifier, so the sessions panel tells them apart).
pub const SECOND_CONVERSATION: &str = "second-core-test";

/// The conversation of the test tool calls made in a workspace. Each workspace has its own, because a launch keeps its workspace.
pub fn workspace_conversation(workspace: &str) -> String {
    format!("ws-core-test-{workspace}")
}

/// Whether `c` is one of the test conversations (the sessions panel shows them as the self-test's own).
pub fn is_test_conversation(c: &ConversationId) -> bool {
    c.as_str() == CONVERSATION || c.as_str() == SECOND_CONVERSATION
}

/// The results of the deferred tool calls, by their labels (see [`call`]).
static DEFERRED: std::sync::Mutex<std::collections::BTreeMap<String, Value>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// `test_tool_call`. With `after_ms` and `label` the call is made that much later, in the background, and the answer
/// is `{deferred: label}` at once: a test can have a tool called while no window is linked (the RDP connection that
/// carries the link has ended) and read the result after it links again with `{collect: label}`, which answers the
/// kept `{text, is_error}` (null while the call has not ended) and forgets it.
pub async fn call(commands: &Commands, raw: &RawValue) -> Result<Box<RawValue>, ApiError> {
    #[derive(Deserialize)]
    struct A {
        #[serde(default)]
        tool: String,
        #[serde(default)]
        args: Option<Map<String, Value>>,
        #[serde(default)]
        second: bool,
        #[serde(default)]
        after_ms: Option<u64>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        collect: Option<String>,
        #[serde(default)]
        workspace: Option<String>,
    }
    let a: A = serde_json::from_str(raw.get()).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))?;
    let lock = || DEFERRED.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(label) = a.collect {
        let kept = lock().remove(&label).unwrap_or(Value::Null);
        return Ok(serde_json::value::to_raw_value(&kept).expect("serialises"));
    }
    let running = commands.services.running().ok_or_else(|| ApiError::new("services_stopped"))?;
    let id = match &a.workspace {
        Some(w) => workspace_conversation(w),
        None if a.second => SECOND_CONVERSATION.into(),
        None => CONVERSATION.into(),
    };
    let conversation = ConversationId::native(&id).map_err(|_| ApiError::new("unknown"))?;
    if a.workspace.is_some() {
        // A later call finds the launch registered already, with the same workspace.
        let _ = running.host.launches().register_in(&conversation, CliKind::Claude, a.workspace.clone());
    }
    if let (Some(after), Some(label)) = (a.after_ms, a.label.clone()) {
        let (tool, args) = (a.tool, a.args);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(after)).await;
            let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, &tool, args).await;
            DEFERRED.lock().unwrap_or_else(|p| p.into_inner()).insert(label, json!({ "text": text, "is_error": is_error }));
        });
        return Ok(serde_json::value::to_raw_value(&json!({ "deferred": a.label })).expect("serialises"));
    }
    let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, &a.tool, a.args).await;
    Ok(serde_json::value::to_raw_value(&json!({ "text": text, "is_error": is_error })).expect("serialises"))
}

/// `test_agent_start`: the page's `agent_start` with a first prompt and a model; answers the launch's view.
pub async fn agent_start(commands: &Commands, raw: &RawValue) -> Result<Box<RawValue>, ApiError> {
    #[derive(Deserialize)]
    struct A {
        request: partnerit_services::agents::StartRequest,
        #[serde(default)]
        prompt: Option<String>,
        #[serde(default)]
        model: Option<String>,
    }
    let a: A = serde_json::from_str(raw.get()).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))?;
    let extra = partnerit_services::agents::Extra { prompt: a.prompt, model: a.model, workspace: None };
    let view = partnerit_services::agents::start_with(&commands.services, &commands.manager, &commands.gate, a.request, extra).await?;
    serde_json::value::to_raw_value(&view).map_err(|e| ApiError::with("core_error", json!({ "detail": e.to_string() })))
}

/// `test_observe_host`: records a new host `name` in the registry after `after_ms` and announces it like a connect;
/// answers `{scheduled: name}` at once.
pub fn observe_host(commands: &Commands, raw: &RawValue) -> Result<Box<RawValue>, ApiError> {
    #[derive(Deserialize)]
    struct A {
        after_ms: u64,
        name: String,
    }
    let a: A = serde_json::from_str(raw.get()).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))?;
    let running = commands.services.running().ok_or_else(|| ApiError::new("services_stopped"))?;
    let systems = running.systems.clone().ok_or_else(|| ApiError::new("registry_unavailable"))?;
    let services = Arc::downgrade(&commands.services);
    let name = a.name.clone();
    tokio::spawn(async move {
        use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};
        tokio::time::sleep(Duration::from_millis(a.after_ms)).await;
        let Ok(fingerprint) = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeGapFingerprint{name}")) else { return };
        if let Ok(Observation::New { host }) = systems.observe(&Evidence::new(&format!("{name}.example.test"), 22, Some(&name), vec![fingerprint])) {
            partnerit_services::registry::announce_new_host(&services, host);
        }
    });
    Ok(serde_json::value::to_raw_value(&json!({ "scheduled": a.name })).expect("serialises"))
}

/// `test_agent_state`: `{running, started, alive, launch_dirs, mcp_socket, tools, hosts, agents, ended}`.
pub fn agent_state(commands: &Commands) -> Box<RawValue> {
    let services = &commands.services;
    let running = services.running();
    let launches = services.runtime_dir().join("launches");
    let state = json!({
        "running": running.is_some(),
        "started": services.agent_processes_started(),
        "alive": services.agent_processes_alive(),
        "launch_dirs": std::fs::read_dir(&launches).map(|d| d.count()).unwrap_or(0),
        "mcp_socket": running.as_ref().is_some_and(|r| r.mcp_dir.join(partnerit_mcp::SOCKET_NAME).exists()) || services.runtime_dir().join("mcp").join(partnerit_mcp::SOCKET_NAME).exists(),
        "tools": running.as_ref().map(|r| r.host.registry().names()).unwrap_or_default(),
        "hosts": running.as_ref().and_then(|r| r.systems.as_ref()).map(|s| s.hosts().len()).unwrap_or(0),
        "agents": running.as_ref().map(|r| r.agents.views()).unwrap_or_default(),
        "ended": running.as_ref().map(|r| r.agents.ended_by_itself()).unwrap_or_default(),
    });
    serde_json::value::to_raw_value(&state).expect("serialises")
}

/// `test_ssh_state`: `{running, sessions, ssh_processes, askpass_socket}`.
pub fn ssh_state(commands: &Commands) -> Box<RawValue> {
    let running = commands.services.running();
    let socket = commands.services.last_socket();
    let state = json!({
        "running": running.is_some(),
        "sessions": running.map(|r| r.ssh.list().len()).unwrap_or(0),
        "ssh_processes": socket.as_deref().map(processes_with_socket).unwrap_or(0),
        "askpass_socket": socket.is_some_and(|s| s.exists()),
    });
    serde_json::value::to_raw_value(&state).expect("serialises")
}

/// Processes of this account whose environment names the password socket: the `ssh` the core started.
#[cfg(not(windows))]
fn processes_with_socket(socket: &Path) -> usize {
    let needle = format!("PARTNERIT_ASKPASS_SOCK={}", socket.display());
    let Ok(dir) = std::fs::read_dir("/proc") else { return 0 };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
        .filter(|e| std::fs::read(e.path().join("environ")).is_ok_and(|env| env.split(|b| *b == 0).any(|v| v == needle.as_bytes())))
        .count()
}

/// Windows has no `/proc`, and another process's environment cannot be read without reading its memory, so the
/// `ssh` the core started are found as the `ssh.exe` processes among this core's descendants (job-778k): a terminal's
/// program is a child of the core (ConPTY), and only this core's own `ssh` use its password pipe, so the count is the
/// same as on Linux. The `socket` is not needed for that.
#[cfg(windows)]
fn processes_with_socket(_socket: &Path) -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    // SAFETY: a snapshot handle is closed below; `entry` is plain data with its size set as the calls require.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return 0;
    }
    let mut processes: Vec<(u32, u32, String)> = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let len = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
        processes.push((entry.th32ProcessID, entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..len])));
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    descendants_named(&processes, std::process::id(), "ssh.exe")
}

/// The processes below `root` (by parent id, each visited once) whose image name is `name`, without case.
#[cfg(any(windows, test))]
fn descendants_named(processes: &[(u32, u32, String)], root: u32, name: &str) -> usize {
    let mut seen = std::collections::BTreeSet::from([root]);
    let mut queue = vec![root];
    let mut count = 0;
    while let Some(parent) = queue.pop() {
        for (pid, ppid, image) in processes {
            // A process whose parent id is its own (the idle process) is not its own descendant.
            if *ppid == parent && *pid != parent && seen.insert(*pid) {
                count += usize::from(image.eq_ignore_ascii_case(name));
                queue.push(*pid);
            }
        }
    }
    count
}

/// The `ssh` of a test core: `home` is its HOME and holds its known-hosts file.
pub fn isolate_ssh(home: PathBuf) -> Arc<dyn Fn(&mut SshSettings) + Send + Sync> {
    Arc::new(move |s: &mut SshSettings| {
        let _ = std::fs::create_dir_all(&home);
        // Windows: the product's own environment stays, because OpenSSH needs the variables of a logon there and `ssh-keygen` is
        // found through its PATH: a test core identifies its hosts as the product does.
        #[cfg(not(windows))]
        {
            s.env.clear();
            s.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        }
        s.env.insert("HOME".into(), home.to_string_lossy().into_owned());
        s.env.insert("LANG".into(), "C.UTF-8".into());
        s.env.insert("TERM".into(), "xterm-256color".into());
        s.extra_args = [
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
        s.connect_wait = Duration::from_secs(60);
    })
}

/// The login's timers of a test run, in seconds (`tick=1,renew=3,retry=2,leeway=0,grace=4,timeout=0,refresh=2`); a name left out
/// keeps the product's value. The self-test shortens them so a revocation is seen within seconds (`renew`), the offline
/// time can run out (`grace`) and a login can come too late (`timeout`). The port of the window's former tuning
/// (`selftest_login.rs` before job-4lj.7), now that the login is the core's; unlike it, an unknown name or a bad number is
/// refused rather than ignored, so a typo in a test cannot pass unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoginTuning {
    /// How often the ticket is looked at (more than zero).
    pub tick: Option<u64>,
    pub renew: Option<i64>,
    pub retry: Option<i64>,
    pub leeway: Option<i64>,
    pub grace: Option<i64>,
    /// The time limit of one login (zero: every completion comes too late).
    pub timeout: Option<u64>,
    /// How often the organisation's workspaces and systems are read from the server (more than zero), also the wait before the
    /// first time: ten minutes in the product (`partnerit_services::registry_refresh`), too long for a test with two windows.
    pub refresh: Option<u64>,
}

impl LoginTuning {
    pub fn parse(text: &str) -> Result<LoginTuning, String> {
        let mut t = LoginTuning::default();
        for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let bad = || format!("{LOGIN_TUNING_FLAG}: not a name=seconds pair: {part}");
            let (name, value) = part.split_once('=').ok_or_else(bad)?;
            let n = value.trim().parse::<u64>().map_err(|_| bad())?;
            let signed = i64::try_from(n).map_err(|_| bad())?;
            match name.trim() {
                "tick" if n > 0 => t.tick = Some(n),
                "renew" => t.renew = Some(signed),
                "retry" => t.retry = Some(signed),
                "leeway" => t.leeway = Some(signed),
                "grace" => t.grace = Some(signed),
                "timeout" => t.timeout = Some(n),
                "refresh" if n > 0 => t.refresh = Some(n),
                _ => return Err(bad()),
            }
        }
        Ok(t)
    }

    /// Sets the timers of the login's configuration (all but `tick`, which is the core's loop, and `refresh`, the services').
    pub fn apply(&self, config: &mut partnerit_auth::AuthConfig) {
        if let Some(v) = self.renew {
            config.renew_interval_secs = v;
        }
        if let Some(v) = self.retry {
            config.retry_interval_secs = v;
        }
        if let Some(v) = self.leeway {
            config.leeway_secs = v;
        }
        if let Some(v) = self.grace {
            config.offline_grace_secs = v;
        }
        if let Some(v) = self.timeout {
            config.login_timeout = Duration::from_secs(v);
        }
    }

    /// The login's settings with these timers.
    pub fn adjust(self, settings: &mut crate::login::LoginSettings) {
        if let Some(s) = self.tick {
            settings.tick = Duration::from_secs(s);
        }
        if let Some(s) = self.refresh {
            partnerit_services::registry_refresh::set_test_interval(Duration::from_secs(s));
        }
        settings.adjust = Some(Arc::new(move |c: &mut partnerit_auth::AuthConfig| self.apply(c)));
    }
}

/// Takes `--test-login-tuning <timers>` out of `args`: the timers' text when given (checked), and the other arguments.
pub fn login_tuning_flag(args: Vec<String>) -> Result<(Option<String>, Vec<String>), String> {
    let mut tuning = None;
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == LOGIN_TUNING_FLAG {
            let v = it.next().ok_or_else(|| format!("{LOGIN_TUNING_FLAG} needs the timers (tick=1,renew=3,…)"))?;
            LoginTuning::parse(&v)?;
            tuning = Some(v);
        } else {
            rest.push(a);
        }
    }
    Ok((tuning, rest))
}

/// Takes `flag <value>` out of `args`: the value when given, and the other arguments.
fn value_flag(args: Vec<String>, flag: &str) -> Result<(Option<String>, Vec<String>), String> {
    let mut value = None;
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == flag {
            value = Some(it.next().ok_or_else(|| format!("{flag} needs a value"))?);
        } else {
            rest.push(a);
        }
    }
    Ok((value, rest))
}

/// Takes `--test-guard-wait <seconds>` out of `args`: the wait in seconds (more than zero) and the other arguments.
pub fn guard_wait_flag(args: Vec<String>) -> Result<(Option<u64>, Vec<String>), String> {
    let (value, rest) = value_flag(args, GUARD_WAIT_FLAG)?;
    let wait = value.map(|v| v.parse::<u64>().ok().filter(|s| *s > 0).ok_or_else(|| format!("{GUARD_WAIT_FLAG}: not a number of seconds above zero: {v}"))).transpose()?;
    Ok((wait, rest))
}

/// The hook that gives an agent launch's guard `seconds` to show.
pub fn guard_wait_hook(seconds: u64) -> Arc<dyn Fn(&mut Duration) + Send + Sync> {
    Arc::new(move |wait: &mut Duration| *wait = Duration::from_secs(seconds))
}

/// Takes `--test-home <dir>` (an absolute path of an existing directory) out of `args`.
pub fn home_flag(args: Vec<String>) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let (value, rest) = value_flag(args, HOME_FLAG)?;
    let home = value
        .map(|v| {
            let dir = PathBuf::from(&v);
            if dir.is_absolute() && dir.is_dir() { Ok(dir) } else { Err(format!("{HOME_FLAG}: not an absolute path of a directory: {v}")) }
        })
        .transpose()?;
    Ok((home, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guard_wait_and_home_flags_are_taken_out_of_the_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(guard_wait_flag(args(&["--server", "x", "--test-guard-wait", "4"])).unwrap(), (Some(4), args(&["--server", "x"])));
        assert_eq!(guard_wait_flag(args(&["--server", "x"])).unwrap(), (None, args(&["--server", "x"])));
        assert!(guard_wait_flag(args(&["--test-guard-wait"])).is_err());
        assert!(guard_wait_flag(args(&["--test-guard-wait", "0"])).is_err());
        assert!(guard_wait_flag(args(&["--test-guard-wait", "soon"])).is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().display().to_string();
        assert_eq!(home_flag(args(&["--test-home", &path, "--verbose"])).unwrap(), (Some(dir.path().to_path_buf()), args(&["--verbose"])));
        assert!(home_flag(args(&["--test-home", "relative/dir"])).is_err());
        assert!(home_flag(args(&["--test-home", "/nonexistent-test-home-dir"])).is_err());
        let mut wait = Duration::from_secs(60);
        guard_wait_hook(4)(&mut wait);
        assert_eq!(wait, Duration::from_secs(4));
    }

    #[test]
    fn the_login_tuning_flag_is_taken_out_of_the_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let timers = "tick=1,renew=3,retry=2,leeway=0,grace=4,timeout=0";
        assert_eq!(login_tuning_flag(args(&["--server", "x", "--test-login-tuning", timers])).unwrap(), (Some(timers.to_string()), args(&["--server", "x"])));
        assert_eq!(login_tuning_flag(args(&["--server", "x"])).unwrap(), (None, args(&["--server", "x"])));
        assert!(login_tuning_flag(args(&["--test-login-tuning"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "renew=soon"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "renwe=3"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "tick=0"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "refresh=0"])).is_err());
        assert_eq!(LoginTuning::parse("tick=1,refresh=3").unwrap().refresh, Some(3));
    }

    #[test]
    fn the_login_tuning_sets_the_timers_it_names_only() {
        let t = LoginTuning::parse("renew=3, grace=4,timeout=0").unwrap();
        let mut c = partnerit_auth::AuthConfig::new("https://server.invalid", "/nonexistent");
        let product = c.clone();
        t.apply(&mut c);
        assert_eq!((c.renew_interval_secs, c.offline_grace_secs, c.login_timeout), (3, 4, Duration::ZERO));
        assert_eq!((c.retry_interval_secs, c.leeway_secs), (product.retry_interval_secs, product.leeway_secs));
    }

    #[test]
    fn both_test_conversations_are_the_test_s_own() {
        assert!(is_test_conversation(&ConversationId::native(CONVERSATION).unwrap()));
        assert!(is_test_conversation(&ConversationId::native(SECOND_CONVERSATION).unwrap()));
        assert!(!is_test_conversation(&ConversationId::native("conv-of-an-agent").unwrap()));
    }

    #[test]
    fn the_ssh_of_a_core_are_its_descendants_named_ssh_exe() {
        let p = |pid: u32, ppid: u32, name: &str| (pid, ppid, name.to_string());
        // 10 is the core: a terminal's ssh (11), an ssh under a shell (13 under 12), its askpass (14, not counted); an
        // ssh of another program (21 under 20) and the idle process (0, its own parent) are not the core's.
        let processes =
            [p(0, 0, "[System Process]"), p(10, 1, "partnerit-core.exe"), p(11, 10, "ssh.exe"), p(12, 10, "cmd.exe"), p(13, 12, "SSH.EXE"), p(14, 13, "partnerit-core.exe"), p(20, 1, "x.exe"), p(21, 20, "ssh.exe")];
        assert_eq!(descendants_named(&processes, 10, "ssh.exe"), 2);
        assert_eq!(descendants_named(&processes, 0, "ssh.exe"), 0, "the idle process names no children here");
        assert_eq!(descendants_named(&processes, 99, "ssh.exe"), 0);
    }
}
