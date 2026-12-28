//! Agent CLIs (Claude Code, Copilot CLI, Codex CLI) started from the window, guarded by the application (work package 1.3b).
//!
//! The model is the headless test driver's interactive launch (`tests/driver/src/main.rs`, `cmd_interactive`): the
//! conversation identity is assigned here, the launch is registered on the MCP host (MCP token and hook key),
//! `partnerit-agents` writes the launch directory (MCP configuration, hook settings, instructions, deny rules), and the CLI
//! runs as the program of a new terminal in the window's private core session, shown as a tab.
//!
//! Lifecycle of one launch:
//! - [`Agents::start`]: register on the host, prepare the directory under `<runtime directory>/launches` (mode 0700),
//!   take the conversation's desktop (`display.rs`: on a link that is not local, the conversation's display session
//!   starts before the CLI and the CLI gets its `DISPLAY`), open the terminal, record the program's pid. Any failure
//!   after the registration ends the launch again;
//! - while it runs, the page sees an [`AgentView`] per launch (event [`AGENTS_EVENT`]): the CLI, the directory, the
//!   guard state and the tools it used. Never the launch token, the hook key or anything the agent was told;
//! - it ends when the tab is closed, when the program ends by itself, and for every launch when the login ends or the
//!   window closes ([`Agents::end_all`], called before the SSH sessions end). Ending kills the terminal's program,
//!   waits for its pid to go, ends the launch on the host (its credentials stop working, `agent_stopped` is written,
//!   with how it ended), removes the launch directory and ends the conversation's display session;
//! - a program that ended by itself (the user typed `/exit`, the CLI crashed) ends its launch the same way, the launch
//!   leaves the list, and the page gets [`AGENT_ENDED_EVENT`] with the terminal and the exit code, so it can close the
//!   tab (job-4ga). The terminal itself stays in the core, finished, until the tab is closed.
//!
//! Working directory (job-gpf): the launch keeps the directory it was started in and follows the directory its CLI
//! reports with every hook event (`cwd`; for example after Copilot CLI's `/cd`). The host keeps the current one (the
//! approval gate measures a held command there when the event itself names none) and announces changes
//! ([`HostEvent::Directory`]); the page sees both.
//!
//! Activity (job-5ur7): whether the agent works, asks the person something or has finished ([`AgentView::activity`]). The host keeps it
//! from the hook events; the watcher of the program's end also tells it what the terminal shows (`agent_watch.rs`).
//!
//! Guard state: a launch is guarded when its session-start hook and the MCP initialisation arrived from the expected
//! helper processes (`partnerit_mcp::GuardState`). The window waits [`GUARD_WAIT`] for it, counted from the start or, for
//! an interactive Copilot CLI or Codex CLI launch, from the user's first prompt (job-8vg.24); after that the launch is shown,
//! plainly, as not guarded (and the host writes `agent_launched` with `guarded: false` and the reasons). The state shown
//! is re-read from the host on every event of the launch, so a launch whose signals arrive late is shown as it is now;
//! the audit keeps what was true at the deadline.

use crate::pty_host::Manager;
use crate::error::ApiError;
use crate::gate::Gate;
use partnerit_agents::cli_state::{cli_state, CliState, Login};
use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, PreparedLaunch};
use partnerit_core_client::{Client, HistoryPolicy, Output, RunSpec};
use partnerit_identity::ConversationId;
use crate::display::programs::Decision;
use partnerit_mcp::{Activity, CliKind, EndedBy, GuardState, Host, HostEvent, LaunchEnd};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use crate::agent_watch::{self, AgentWatch};
use crate::rt;
use crate::ui::{self, UiPort};
use crate::workspaces::{Places, WorkspaceRef};

/// The event that carries the agent launches to the page.
/// Tells whether a conversation is one of the self-test's own (only the self-test build passes one).
pub type TestConversation = Arc<dyn Fn(&ConversationId) -> bool + Send + Sync>;

pub const AGENTS_EVENT: &str = "agents";

/// The event that tells the page that the program of an agent's tab ended by itself ([`AgentEnded`]). Sent once per
/// launch, after the launch has ended, and before the [`AGENTS_EVENT`] that no longer lists it. Not sent when the
/// user closed the tab or when the login ended.
pub const AGENT_ENDED_EVENT: &str = "agent_ended";

/// How many of the latest [`AgentEnded`] are kept: the self-test and the page (after a gap in the link, see
/// [`agents_ended`]) can read them back.
const ENDED_KEPT: usize = 16;

/// How long a launch has to report its session-start hook and its MCP initialisation before it is shown as not
/// guarded. The test driver has no such wait (it reads the guard state when its run ends); 30 s is the hook timeout
/// the launch configures (`partnerit_agents::HOOK_TIMEOUT_S`). It counts from the start, except for an interactive
/// Copilot CLI launch without a first prompt: Copilot reports its session start only with the user's first prompt, so
/// the wait counts from that prompt ([`deadline_waits_for_prompt`], job-8vg.24); Codex CLI does the same. The launch asks
/// Copilot's folder-trust question only for a project that brings code of its own.
pub const GUARD_WAIT: Duration = Duration::from_secs(partnerit_agents::HOOK_TIMEOUT_S);

/// Longest wait for a killed program's pid to go.
const KILL_WAIT: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---- pure helpers

/// The executable name and the product name of a CLI.
pub fn cli_names(cli: CliKind) -> (&'static str, &'static str) {
    match cli {
        CliKind::Claude => ("claude", "Claude Code"),
        CliKind::Copilot => ("copilot", "GitHub Copilot CLI"),
        CliKind::Codex => ("codex", "Codex CLI"),
        CliKind::OpenCode => ("opencode", "OpenCode"),
        CliKind::Pi => ("pi", "Pi"),
        CliKind::Grok => ("grok", "Grok Build"),
        CliKind::Antigravity => ("agy", "Antigravity CLI"),
    }
}

/// The first executable called `name` on a search path (moved to `partnerit-agents`, which reads the CLIs' states).
pub use partnerit_agents::cli_state::find_program;

/// The variables the state of the CLIs is read with: the launch's environment without the launch's own variables,
/// plus `COPILOT_HOME`, `CODEX_HOME`, `PI_CODING_AGENT_DIR`, `GROK_HOME` and `GROK_AUTH_PATH` when the core has them (the launches read the
/// user's Copilot, Pi and Grok Build configuration, and link the user's Codex login, from there; a launch's own `CODEX_HOME` and
/// `GROK_HOME` are its launch directory's).
pub fn probe_env(get: impl Fn(&str) -> Option<String>) -> BTreeMap<String, String> {
    let mut env = agent_env(&get, &BTreeMap::new());
    // Windows (job-213): the status commands run with exactly this environment, and a Windows program needs the
    // variables of a logon (`SystemRoot`, `USERPROFILE`, `APPDATA`, …), which an agent's terminal gets from the core's
    // own environment of the terminals.
    for k in WINDOWS_LOGON_ENV.iter().filter(|_| cfg!(windows)) {
        if let Some(v) = get(k).filter(|v| !v.is_empty()) {
            env.entry((*k).to_string()).or_insert(v);
        }
    }
    for k in ["COPILOT_HOME", "CODEX_HOME", "PI_CODING_AGENT_DIR", "GROK_HOME", "GROK_AUTH_PATH"] {
        if let Some(h) = get(k).filter(|h| !h.is_empty()) {
            env.insert(k.into(), h);
        }
    }
    env
}

/// The state of one agent CLI on this core, as the page sees it (command `agent_clis`):
/// `{ cli, name, command, installed, program, outside_path, login, method, detail, login_command }`.
/// `login` is `logged_in`, `not_logged_in`, `unknown`, or `null` when the CLI is not installed; `method` says how it
/// is logged in (Claude Code's `authMethod`, for Copilot CLI the token variable's name or `stored_login`, for Codex CLI
/// `chatgpt`, `api_key`, `access_token`, `other` or the token variable's name); `detail`
/// says why the state is `unknown`, or that only the older Cursor CLI is installed in place of Grok Build
/// ([`partnerit_agents::cli_state::CURSOR_AGENT_ONLY`]). No credential, e-mail address or account name is ever part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentCli {
    pub cli: &'static str,
    pub name: &'static str,
    pub command: &'static str,
    pub installed: bool,
    pub program: Option<String>,
    pub outside_path: Option<String>,
    pub login: Option<&'static str>,
    pub method: Option<String>,
    pub detail: Option<String>,
    pub login_command: &'static str,
    /// Why this core cannot start the CLI at all, whether it is installed or not: the text with which a start is refused
    /// (`agent_start_failed`'s `detail`), so that the start dialog can say it before (job-y6ir). `None`: nothing speaks against it.
    pub unavailable: Option<String>,
}

/// The reason against a start that is known before one, from this system and the variable `AGY_ADC_AUTH`. Only Antigravity CLI has any.
fn unavailable(cli: CliKind, windows: bool, adc: Option<&std::ffi::OsStr>) -> Option<String> {
    (cli == CliKind::Antigravity).then(|| partnerit_agents::antigravity::check_system(windows, adc).err()).flatten()
}

impl AgentCli {
    pub fn of(s: &CliState) -> AgentCli {
        let (command, name) = cli_names(s.cli);
        AgentCli {
            cli: s.cli.as_str(),
            name,
            command,
            installed: s.installed(),
            program: s.program.as_ref().map(|p| p.display().to_string()),
            outside_path: s.outside_path.as_ref().map(|p| p.display().to_string()),
            login: s.login.map(Login::as_str),
            method: s.method.clone(),
            detail: s.detail.clone(),
            login_command: s.login_command(),
            // The same two values as at the launch.
            unavailable: unavailable(s.cli, cfg!(windows), std::env::var_os("AGY_ADC_AUTH").as_deref()),
        }
    }
}

/// The program to launch for `s`, or the reason the launch is refused:
/// - `agent_cli_missing` `{name, command, outside_path, detail}` when the CLI is not on the core's search path
///   (`outside_path` names where it was found outside it, or is `null`);
/// - `agent_cli_not_logged_in` `{name, command, login_command}` when it is installed but not logged in under the
///   core's account. A state that could not be read (`unknown`) does not refuse the launch. OpenCode is the
///   exception: without a connection it still runs on OpenCode's free models
///   ([`partnerit_agents::cli_state::OPENCODE_FREE_ONLY`]; owner's decision 2026-12-15 on the OpenCode design's open
///   question 3), so it is launched.
pub fn launchable(s: &CliState) -> Result<PathBuf, ApiError> {
    let (command, name) = cli_names(s.cli);
    let Some(program) = s.program.clone() else {
        let outside = s.outside_path.as_ref().map(|p| p.display().to_string());
        return Err(ApiError::with("agent_cli_missing", json!({ "name": name, "command": command, "outside_path": outside, "detail": s.detail })));
    };
    if s.login == Some(Login::NotLoggedIn) && s.cli != CliKind::OpenCode {
        return Err(ApiError::with(
            "agent_cli_not_logged_in",
            json!({ "name": name, "command": command, "login_command": s.login_command() }),
        ));
    }
    Ok(program)
}

/// The states of every CLI ([`CliKind::ALL`]), read with `env` (off the async runtime: the status commands are
/// processes), at the same time: one that waits for a network does not hold up the others.
pub async fn cli_states(env: BTreeMap<String, String>) -> Vec<CliState> {
    let env = Arc::new(env);
    each_cli(move |c| cli_state(c, &env)).await
}

/// `read` for every CLI, each on a thread of its own; the results in the order of [`CliKind::ALL`].
async fn each_cli<T: Send + 'static>(read: impl Fn(CliKind) -> T + Clone + Send + 'static) -> Vec<T> {
    let tasks = CliKind::ALL.map(|c| {
        let read = read.clone();
        tokio::task::spawn_blocking(move || read(c))
    });
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await);
    }
    all
}

/// The state of `cli`, read with `env`.
pub async fn one_cli_state(cli: CliKind, env: BTreeMap<String, String>) -> Result<CliState, ApiError> {
    tokio::task::spawn_blocking(move || cli_state(cli, &env))
        .await
        .map_err(|e| ApiError::with("agent_start_failed", json!({ "detail": e.to_string() })))
}

/// The name of the shared default working directory in the home of the core's account (owner's decision, 2026-12-15).
pub const DEFAULT_DIRECTORY_NAME: &str = "PartnerIT";

/// The shared default working directory of agents on this core: `PartnerIT` in the account's home, written with the
/// separators of the core's own operating system (the window may run on another one, for example through a jumphost).
pub fn default_directory(home: Option<&Path>) -> Result<PathBuf, ApiError> {
    default_directory_in(home, None)
}

/// [`default_directory`] for an agent that starts in a workspace: `PartnerIT/workspace-<first 8 characters of the id>`, so
/// that the files an agent leaves, and the memory the CLIs keep per directory, do not carry notes from one workspace to
/// another. The identifier and not the name, because a rename must not lose the folder. Only a person-typed directory is used
/// as typed.
pub fn default_directory_in(home: Option<&Path>, workspace: Option<&str>) -> Result<PathBuf, ApiError> {
    let shared = default_directory_of(home)?;
    let Some(id) = workspace.map(str::trim).filter(|w| !w.is_empty()) else { return Ok(shared) };
    let short: String = id.chars().take(8).collect();
    // An identifier is a UUID: nothing else may become part of a path.
    if short.len() != 8 || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::with("agent_directory_invalid", json!({ "detail": "" })));
    }
    Ok(shared.join(format!("workspace-{}", short.to_ascii_lowercase())))
}

fn default_directory_of(home: Option<&Path>) -> Result<PathBuf, ApiError> {
    home.map(|h| h.join(DEFAULT_DIRECTORY_NAME)).ok_or_else(|| ApiError::with("agent_directory_invalid", json!({ "detail": "" })))
}

/// Creates `path` and the missing parents; an existing directory is not an error and keeps its permissions. On Unix a
/// new directory is owner-only (0700); on Windows it inherits the access list of the profile.
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// The path that the text of a directory field names (see [`resolve_directory`]), whether or not it exists.
fn typed_path(input: &str, home: Option<&Path>, workspace: Option<&str>) -> Result<PathBuf, ApiError> {
    Ok(match (input.trim(), home) {
        ("", _) => default_directory_in(home, workspace)?,
        ("~", Some(h)) => h.to_path_buf(),
        ("~", None) => return Err(ApiError::with("agent_directory_invalid", json!({ "detail": "" }))),
        (s, Some(h)) if s.starts_with("~/") || (cfg!(windows) && s.starts_with("~\\")) => h.join(&s[2..]),
        (s, _) => PathBuf::from(s),
    })
}

/// The working directory the user chose. Empty means the shared default folder [`DEFAULT_DIRECTORY_NAME`] in the home
/// directory, which is created when missing (only this case creates anything). `~` is the home directory itself and
/// `~/…` is under it, so an explicit choice never becomes the default. Any other value must be an absolute path. The
/// result is an absolute path of an existing directory.
pub fn resolve_directory(input: &str, home: Option<&Path>) -> Result<PathBuf, ApiError> {
    resolve_directory_in(input, home, None)
}

/// [`resolve_directory`] for an agent that starts in `workspace`: the empty value is that workspace's own folder
/// ([`default_directory_in`]), created when missing.
pub fn resolve_directory_in(input: &str, home: Option<&Path>, workspace: Option<&str>) -> Result<PathBuf, ApiError> {
    let invalid = |detail: &str| ApiError::with("agent_directory_invalid", json!({ "detail": detail }));
    let path = typed_path(input, home, workspace)?;
    if input.trim().is_empty() {
        create_private_directory(&path).map_err(|_| invalid(&path.display().to_string()))?;
    }
    if !path.is_absolute() {
        return Err(invalid(&path.display().to_string()));
    }
    // Without Windows' extended-length prefix (`\\?\C:\…`), which many CLIs do not take as a working directory (job-213).
    let canonical = partnerit_agents::launcher::canonical(&path).map_err(|_| invalid(&path.display().to_string()))?;
    if !canonical.is_dir() {
        return Err(invalid(&path.display().to_string()));
    }
    Ok(canonical)
}

/// A new conversation identity: a random UUID (version 4 form). The random part comes first, because leases and job
/// names show the first 8 characters.
pub fn new_conversation() -> Result<ConversationId, ApiError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| ApiError::with("agent_start_failed", json!({ "detail": e.to_string() })))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let id = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    ConversationId::native(&id).map_err(|e| ApiError::with("agent_start_failed", json!({ "detail": e.to_string() })))
}

/// Variables of this process the agent's terminal gets besides the shell terminal's list: the session bus and the
/// runtime directory (Copilot CLI keeps its login in the system keyring), the XDG directories, the CLIs' own login
/// variables and proxies. The headless driver passes its whole environment minus the stripped prefixes of
/// `partnerit-agents`; the window passes an allow-list instead (its environment may carry the variables of whatever started
/// it), so the list names what the CLIs need. Pi's, OpenCode's and Grok Build's provider variables are added from
/// [`partnerit_agents::cli_state::provider_env`].
const AGENT_ENV: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "ANTHROPIC_API_KEY",
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    // Codex CLI's login variables (work package C1): `codex exec` is logged in by them without `auth.json`.
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
    // Where kubectl, the AWS CLI, the Azure CLI and the Google Cloud CLI keep their configuration: paths, no secrets (job-iwj4.4). An agent then sees the
    // contexts the core found.
    "KUBECONFIG",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    // The directory of the Azure CLI's profile (a path); the token caches in it are never read by PartnerIT.
    "AZURE_CONFIG_DIR",
    // The directory of the Google Cloud CLI's configurations (a path); the credential files in it are never read by PartnerIT.
    "CLOUDSDK_CONFIG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// The Windows variables of a logon that the core gives every terminal's program (`partnerit-core-client`'s allow-list
/// of the terminals' environment), so the status commands of [`probe_env`] get them too.
const WINDOWS_LOGON_ENV: &[&str] = &[
    "USERPROFILE", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH", "PATHEXT", "SystemRoot", "SystemDrive", "windir",
    "ComSpec", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
    "CommonProgramFiles", "ALLUSERSPROFILE", "PUBLIC", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
];

/// The account's home directory in this process: `HOME`; on Windows, where `HOME` is usually not set, `USERPROFILE`.
fn home_dir() -> Option<PathBuf> {
    let get = |k: &str| std::env::var_os(k).filter(|h| !h.is_empty()).map(PathBuf::from);
    get("HOME").or_else(|| if cfg!(windows) { get("USERPROFILE") } else { None })
}

/// The environment of an agent's terminal: the shell terminal's list, [`AGENT_ENV`], then the launch's own variables.
pub fn agent_env(get: impl Fn(&str) -> Option<String>, launch: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = crate::terminals::terminal_env(&get);
    // Pi's and OpenCode's provider variables (owner's decision, 2026-12-15): into the process only, as CODEX_API_KEY.
    for k in AGENT_ENV.iter().copied().chain(partnerit_agents::cli_state::provider_env()) {
        if let Some(v) = get(k).filter(|v| !v.is_empty()) {
            env.insert(k.to_string(), v);
        }
    }
    env.extend(launch.iter().map(|(k, v)| (k.clone(), v.clone())));
    env
}

/// A process identified exactly: its pid and its start time (field 22 of `/proc/<pid>/stat`), so a reused pid is
/// never taken for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId {
    pub pid: u32,
    start: u64,
}

impl ProcessId {
    pub fn of(pid: u32) -> Option<ProcessId> {
        stat_of(pid).map(|(start, _)| ProcessId { pid, start })
    }

    /// The process still exists (not a zombie) and is the same one.
    pub fn alive(&self) -> bool {
        stat_of(self.pid).is_some_and(|(start, state)| start == self.start && state != 'Z' && state != 'X')
    }
}

/// (start time, state) on Windows (job-213): the process's creation time, and `R` while it runs, `Z` once it has
/// exited (a handle someone still holds keeps an exited process's record, like a zombie).
#[cfg(windows)]
fn stat_of(pid: u32) -> Option<(u64, char)> {
    partnerit_agents::windows_process_state(pid).map(|(start, running)| (start, if running { 'R' } else { 'Z' }))
}

/// (start time, state) from `/proc/<pid>/stat`.
#[cfg(not(any(target_os = "macos", windows)))]
fn stat_of(pid: u32) -> Option<(u64, char)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces: fields are counted after the last `)`.
    let rest = &text[text.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let state = fields.first()?.chars().next()?;
    // Field 3 is the state (index 0 here), field 22 the start time (index 19).
    Some((fields.get(19)?.parse().ok()?, state))
}

/// (start time, state) from `proc_pidinfo(PROC_PIDTBSDINFO)`. macOS has no `/proc` (a deliberate difference from the
/// Linux path): the start time is the microseconds since the epoch, the state is `Z` for a zombie.
#[cfg(target_os = "macos")]
fn stat_of(pid: u32) -> Option<(u64, char)> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: `info` is plain data, valid for the stated size; the call writes at most that many bytes.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    if n != size {
        return None;
    }
    let state = if info.pbi_status == libc::SZOMB { 'Z' } else { 'R' };
    Some((info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec, state))
}

/// How a launch whose terminal stream ended ended: from the stream's last item (`None`: the stream stopped without
/// one, the connection to the core was lost).
pub fn end_of_stream(closed: Option<partnerit_core_client::CloseReason>) -> LaunchEnd {
    match closed {
        Some(r) => LaunchEnd { by: EndedBy::ProgramEnded, reason: Some(r.reason), exit_code: r.exit_code, signal: r.signal },
        None => LaunchEnd { reason: Some("connection_lost".into()), ..LaunchEnd::by(EndedBy::ProgramEnded) },
    }
}

/// How a launch ended, from the core's record of its terminal (`None`: the terminal is gone from the core). `None`
/// while the program still runs.
pub fn end_of_record(terminal: Option<partnerit_core_client::Terminal>) -> Option<LaunchEnd> {
    match terminal {
        Some(t) if t.is_live() => None,
        Some(t) => Some(LaunchEnd { by: EndedBy::ProgramEnded, reason: t.reason, exit_code: t.exit_code, signal: t.signal }),
        None => Some(LaunchEnd { reason: Some("gone".into()), ..LaunchEnd::by(EndedBy::ProgramEnded) }),
    }
}

// ---- what the page sees

/// The arguments that give an interactive launch its first prompt; the launch puts them last, after options that take
/// one value each. Claude Code takes the prompt as its positional argument. Copilot CLI takes it with `-i` (start
/// interactive and run this prompt). Codex CLI takes it as its positional argument too (`codex [PROMPT]`). OpenCode's
/// TUI takes it with `--prompt` (design `agent-clis-opencode.md`). Pi takes a positional message; `--` goes first, so
/// a prompt that starts with `-` or `@` is not read as an option or a file; Grok Build the same (it would read a prompt
/// `login` as its subcommand).
pub fn first_prompt_args(cli: CliKind, prompt: String) -> Vec<String> {
    match cli {
        CliKind::Claude | CliKind::Codex => vec![prompt],
        CliKind::Copilot | CliKind::Antigravity => vec!["-i".to_string(), prompt],
        CliKind::OpenCode => vec!["--prompt".to_string(), prompt],
        CliKind::Pi | CliKind::Grok => vec!["--".to_string(), prompt],
    }
}

/// Whether the guard deadline of a launch counts from the user's first prompt instead of the start (job-8vg.24):
/// Copilot CLI runs its session-start hook only with the first prompt (checked with 1.0.124: not at start, not after
/// the folder-trust question, not for a slash command); so does Codex CLI (0.177.4: `SessionStart` and every other hook
/// fire only with the first prompt, design agent-clis-codex.md E12). A launch given a first prompt (`-i`, the
/// self-test) starts with it, so its deadline counts from the start, like every Claude Code launch. OpenCode's guard plugin sends its
/// session-start event when its server starts, before any prompt (spike job-oltp.1, case T), so it counts from the
/// start too; Grok Build runs its session-start hook at start as well (2.0.25). Antigravity CLI runs `SessionStart` with the
/// first prompt, not at the start of its screen (agy 1.6.3).
pub fn deadline_waits_for_prompt(cli: CliKind, first_prompt: Option<&str>) -> bool {
    matches!(cli, CliKind::Copilot | CliKind::Codex | CliKind::Antigravity) && first_prompt.is_none_or(str::is_empty)
}

/// The guard state shown for a launch. `waited` is how long its deadline has been counting (`None`: it waits for the
/// first prompt, see [`deadline_waits_for_prompt`]). Lost tools do not come back, so nothing is waited for then.
pub fn guard_shown(state: GuardState, ended: bool, waited: Option<Duration>, wait: Duration) -> Guard {
    if state.guarded() {
        Guard::Guarded
    } else if ended || state.tools_lost || waited.is_some_and(|w| w >= wait) {
        Guard::NotGuarded
    } else {
        Guard::Checking
    }
}

/// Guard state as the page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    /// Within [`GUARD_WAIT`] of the start (or of the first prompt, see [`deadline_waits_for_prompt`]), the signals have
    /// not all arrived yet.
    Checking,
    Guarded,
    NotGuarded,
}

/// One launch for the page. No credential and no text of the agent's conversation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentView {
    /// The terminal's address: the tab of the launch.
    pub terminal: String,
    /// The launch's conversation, the identifier its audit records carry (the audit view filters by it).
    pub conversation: String,
    pub cli: &'static str,
    /// The directory the launch was started in.
    pub directory: String,
    /// The directory the CLI reported last with a hook event; the start directory until it reports another one.
    pub current_directory: String,
    pub guard: Guard,
    /// With `guard` `not_guarded`: why, as the codes of [`GuardState::missing_codes`]; otherwise empty.
    pub not_guarded_because: Vec<&'static str>,
    /// The guard check waits for the user's first prompt before its deadline counts (an interactive Copilot CLI
    /// launch, whose session-start hook runs only with the first prompt); `guard` is `checking` meanwhile.
    pub waiting_for_prompt: bool,
    /// The session-start hook reported to the application.
    pub hooks: bool,
    /// The MCP server of the application was initialised with this launch's token.
    pub tools: bool,
    /// The prompt hook is known to check this launch's prompts: it reported, or the CLI has it in the same place as its other
    /// hooks. False for an Antigravity CLI launch whose plugin has not reported, which is then shown as not guarded.
    pub prompts: bool,
    /// The launch has ended. An ended launch leaves the list, so this is true only in a view taken while it ends.
    pub ended: bool,
    /// What the agent is doing now, and since when (milliseconds since the epoch, as in the other lists of the page). See
    /// `partnerit_mcp::activity`.
    pub activity: Activity,
    /// Names of the application's tools this launch called, sorted.
    pub used: Vec<String>,
    /// What the preparation of the launch reported but went on despite (a project turning hooks off, an unreadable
    /// settings file, an MCP name clash, ...), in English; file paths and names, never file contents. Empty when
    /// there was nothing to say. The same texts are in the audit record `agent_launch_warnings` and on stderr.
    pub launch_warnings: Vec<String>,
    /// The workspace the launch was started in, with its name; `None` is a launch without one, which sees everything. It
    /// never changes, but a workspace that was deleted is shown as the first live one above it; without one the name is empty.
    pub workspace: Option<WorkspaceRef>,
}

/// The payload of [`AGENT_ENDED_EVENT`]: the program of an agent's tab ended by itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentEnded {
    /// The terminal's address: the tab of the launch.
    pub terminal: String,
    pub conversation: String,
    pub cli: &'static str,
    /// The terminal core's word: `exited` (the program exited, `exit_code` is set), `killed` (by a signal, `signal`
    /// is set), or `connection_lost` / `gone` when the core could not say.
    pub reason: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

/// Remembers the end of a launch: the latest [`ENDED_KEPT`], oldest first, each launch once (it ends once).
fn keep_ended(kept: &mut Vec<AgentEnded>, ended: AgentEnded) {
    kept.push(ended);
    let over = kept.len().saturating_sub(ENDED_KEPT);
    kept.drain(..over);
}

// ---- the launches

/// A first prompt for the CLI and a model: set by the self-test build (`selftest_agent_start`) and, for the prompt, by
/// `agent_start` with an issue. `workspace` is the workspace the launch is started in, checked by [`start_with`]; it goes into
/// the launch table at registration and has no setter after that.
#[derive(Debug, Clone, Default)]
pub struct Extra {
    pub prompt: Option<String>,
    pub model: Option<String>,
    pub workspace: Option<String>,
}

pub struct Launch {
    pub conversation: ConversationId,
    pub cli: CliKind,
    pub terminal: String,
    pub process: Option<ProcessId>,
    directory: PathBuf,
    /// The directory the CLI reported last (job-gpf); starts as `directory`.
    current: Mutex<String>,
    /// When the guard deadline started counting: at the start, or for an interactive Copilot CLI launch without a
    /// first prompt, at the user's first prompt (job-8vg.24). `None` while it waits for that prompt.
    deadline_from: Mutex<Option<Instant>>,
    /// The launch directory (for the hook-independent signal of Copilot's first prompt).
    launch_dir: PathBuf,
    /// Dropping it removes the launch directory.
    prepared: Mutex<Option<PreparedLaunch>>,
    used: Mutex<BTreeSet<String>>,
    /// The warnings of the launch's preparation, shown in [`AgentView::launch_warnings`].
    warnings: Vec<String>,
    /// The guard state when the launch ended.
    final_guard: Mutex<Option<GuardState>>,
    ended: AtomicBool,
}

/// The agent launches of one login. Owned by the services of that login.
pub struct Agents {
    ui: Arc<dyn UiPort>,
    host: Arc<Host>,
    client: Client,
    socket: PathBuf,
    runtime_dir: PathBuf,
    /// The program's own executable: the launch files run it as `mcp-bridge` and `hook-bridge`.
    program: PathBuf,
    guard_wait: Duration,
    launches: Mutex<BTreeMap<u64, Arc<Launch>>>,
    next: AtomicU64,
    /// Every program started, for the self-test's check that none is left (also after this login).
    started: Arc<Mutex<Vec<ProcessId>>>,
    /// The watchers of the launches (each launch's guard and end).
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// The watcher of the host's events, for the life of the services: "end all" ends the launches and keeps it.
    host_watcher: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Tells the self-test's own conversations apart (only the self-test build sets it).
    test_conversation: Option<TestConversation>,
    /// The latest [`AgentEnded`] of this login, for the self-test and `agents_ended` ([`ENDED_KEPT`] at most).
    ended: Mutex<Vec<AgentEnded>>,
    /// The list as the page has it, so that an event which changes nothing in it is not sent.
    sent: Mutex<Vec<AgentView>>,
    /// The display sessions (`display.rs`): a launch gets its conversation's desktop, and a conversation's display
    /// session ends with its launch. Set once by the services.
    displays: std::sync::OnceLock<Arc<crate::display::DisplayLayer>>,
    /// The families of the person's own sessions (job-w646.3): the end of a launch returns to the person every session
    /// the person handed to its conversation (design job-w646.1, 7.6). Set once by the services; weak, so the agents
    /// never keep a layer alive.
    persons: std::sync::OnceLock<Vec<std::sync::Weak<dyn partnerit_tool_common::person::PersonSessions>>>,
    /// What this core adds to the instructions of a launch: the clusters it reaches. From memory. Set once by the services.
    core_instructions: std::sync::OnceLock<CoreInstructions>,
    /// Told about the end of every launch, with who it was (`holds.rs`: its pending holds are cancelled). Set once.
    conversation_end: std::sync::OnceLock<ConversationEnd>,
    /// The registry that names the workspaces of the launches (set once by the services; without it a launch's workspace is
    /// shown by its identifier only).
    registry: std::sync::OnceLock<Arc<partnerit_systems::Registry>>,
}

/// See [`Agents::set_core_instructions`].
pub type CoreInstructions = Box<dyn Fn(&partnerit_mcp::LaunchScope) -> Option<String> + Send + Sync>;

/// See [`Agents::on_conversation_end`].
pub type ConversationEnd = Box<dyn Fn(&ConversationId, crate::sessions::HolderView) + Send + Sync>;

impl Agents {
    /// `guard_wait` is [`GUARD_WAIT`] unless the self-test shortened it; `test_conversation` is set only by the self-test.
    // Each argument is a different part of the launches; a parameter struct would only move the list.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ui: Arc<dyn UiPort>,
        host: Arc<Host>,
        client: Client,
        socket: PathBuf,
        runtime_dir: PathBuf,
        program: PathBuf,
        started: Arc<Mutex<Vec<ProcessId>>>,
        guard_wait: Duration,
        test_conversation: Option<TestConversation>,
    ) -> Arc<Agents> {
        let agents = Arc::new(Agents {
            ui,
            host,
            client,
            socket,
            runtime_dir,
            program,
            guard_wait,
            launches: Mutex::new(BTreeMap::new()),
            next: AtomicU64::new(1),
            started,
            tasks: Mutex::new(Vec::new()),
            host_watcher: Mutex::new(None),
            test_conversation,
            ended: Mutex::new(Vec::new()),
            sent: Mutex::new(Vec::new()),
            displays: std::sync::OnceLock::new(),
            persons: std::sync::OnceLock::new(),
            core_instructions: std::sync::OnceLock::new(),
            conversation_end: std::sync::OnceLock::new(),
            registry: std::sync::OnceLock::new(),
        });
        // Launch directories an earlier run of the application left when it ended without removing them (a crash, a
        // kill): they hold launch credentials and Copilot CLI's session state with unredacted tool results (job-5d5.1).
        for d in partnerit_agents::remove_stale_launch_dirs(&agents.launches_dir()) {
            eprintln!("[partnerit] removed the launch directory {} left by an application process that ended", d.display());
        }
        // The same for the scratch directories of the CLIs' status commands; one may hold a copy of a configuration with a key in it.
        for d in partnerit_agents::cli_state::remove_stale_scratch_dirs(&std::env::temp_dir()) {
            eprintln!("[partnerit] removed the scratch directory {} left by an application process that ended", d.display());
        }
        // The host's events of a launch change what the page shows.
        let weak = Arc::downgrade(&agents);
        let mut rx = agents.host.subscribe();
        let watcher = rt::spawn(async move {
            loop {
                let e = match rx.recv().await {
                    Ok(e) => e,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // What was missed may have changed the list.
                        let Some(agents) = weak.upgrade() else { return };
                        agents.emit_changes();
                        continue;
                    }
                    Err(_) => return,
                };
                let Some(agents) = weak.upgrade() else { return };
                agents.on_host_event(e);
            }
        });
        *lock(&agents.host_watcher) = Some(watcher);
        agents
    }

    /// The display sessions the launches take their desktop from (set once; later calls are ignored).
    pub fn set_displays(&self, displays: Arc<crate::display::DisplayLayer>) {
        let _ = self.displays.set(displays);
    }

    /// The registry that gives the names of the workspaces of the launches (set once; later calls are ignored).
    pub fn set_registry(&self, registry: Arc<partnerit_systems::Registry>) {
        let _ = self.registry.set(registry);
    }

    /// The workspace `conversation` was started in, with its name; `None` for a launch without one, and for a conversation
    /// the window did not start.
    pub fn workspace_of(&self, conversation: &ConversationId) -> Option<WorkspaceRef> {
        let id = self.host.launches().scope(conversation).workspace?;
        Some(match self.registry.get() {
            Some(r) => Places::of(r).named(&id),
            None => WorkspaceRef { id, name: String::new() },
        })
    }

    /// The text every launch gets after the common instructions, asked for at each launch (set once).
    pub fn set_core_instructions(&self, text: CoreInstructions) {
        let _ = self.core_instructions.set(text);
    }

    /// The desktop of a program started for `conversation` (`display.rs`).
    async fn graphical_env(&self, conversation: &ConversationId) -> crate::display::GraphicalEnv {
        match self.displays.get() {
            // An agent launch never gets the display a link forwards from the person's X server.
            Some(d) => d.graphical_env(&crate::display::Owner::Conversation(conversation.clone()), None).await,
            None => crate::display::GraphicalEnv::Inherited,
        }
    }

    /// The families of the person's own sessions, for the end of a launch (job-w646.3). Set once.
    pub fn set_person_sessions(&self, families: Vec<std::sync::Weak<dyn partnerit_tool_common::person::PersonSessions>>) {
        let _ = self.persons.set(families);
    }

    /// `told` runs once for every launch that ends, after its credentials stopped working (so it can make no new call),
    /// with the launch as a session row names its holder. Set once; later calls are ignored.
    pub fn on_conversation_end(&self, told: ConversationEnd) {
        let _ = self.conversation_end.set(told);
    }

    /// Returns to the person every session they handed to `conversation`.
    fn return_person_sessions(&self, conversation: &ConversationId) {
        for f in self.persons.get().into_iter().flatten().filter_map(std::sync::Weak::upgrade) {
            f.release_to_person(conversation);
        }
    }

    /// The conversation of the running launch in `terminal`.
    pub fn conversation_of_terminal(&self, terminal: &str) -> Option<ConversationId> {
        lock(&self.launches).values().find(|l| l.terminal == terminal).map(|l| l.conversation.clone())
    }

    /// The terminal of the running launch of `conversation`.
    pub fn terminal_of(&self, conversation: &ConversationId) -> Option<String> {
        self.by_conversation(conversation).map(|l| l.terminal.clone())
    }

    /// What becomes of the conversation's display session and its programs (`display/programs.rs`). With "end all" and the
    /// end of the login the display sessions end right after the agents, all at once (`services.rs`).
    async fn end_display(&self, l: &Launch, by: EndedBy, programs: Option<Decision>) {
        if let Some(d) = self.displays.get().filter(|_| by != EndedBy::SessionEnded) {
            d.agent_ended(&l.conversation, l.cli.as_str(), programs).await;
        }
    }

    /// A conversation of the self-test itself (its direct tool calls), shown as such in the sessions panel.
    pub fn is_test_conversation(&self, c: &ConversationId) -> bool {
        self.test_conversation.as_ref().is_some_and(|f| f(c))
    }

    /// Where the launch directories go.
    pub fn launches_dir(&self) -> PathBuf {
        self.runtime_dir.join("launches")
    }

    fn by_conversation(&self, c: &ConversationId) -> Option<Arc<Launch>> {
        lock(&self.launches).values().find(|l| &l.conversation == c).cloned()
    }

    /// The identifier of the launch whose conversation is `conversation` (the full form the `agents` list carries);
    /// `None` for a conversation the window did not start. The sessions panel's takeover gives a session only to one of
    /// these.
    pub fn conversation_id(&self, conversation: &str) -> Option<ConversationId> {
        lock(&self.launches).values().find(|l| l.conversation.as_str() == conversation).map(|l| l.conversation.clone())
    }

    /// The CLI and the terminal (the tab) of the launch that runs `conversation`: who holds a session, for the sessions
    /// panel. `None` for a conversation the window did not start.
    pub fn launch_of(&self, conversation: &ConversationId) -> Option<(&'static str, String)> {
        self.by_conversation(conversation).map(|l| (l.cli.as_str(), l.terminal.clone()))
    }

    /// The CLI of the launch that runs the conversation with this identifier (the incident inbox names the agent).
    pub fn cli_of_conversation(&self, conversation: &str) -> Option<&'static str> {
        lock(&self.launches).values().find(|l| l.conversation.as_str() == conversation).map(|l| l.cli.as_str())
    }

    fn on_host_event(&self, e: HostEvent) {
        let changed = match &e {
            HostEvent::Hook { conversation, .. }
            | HostEvent::Activity { conversation, .. }
            | HostEvent::Guarded { conversation }
            | HostEvent::ToolsLost { conversation } => self.by_conversation(conversation).is_some(),
            HostEvent::ToolFinished { conversation, tool: Some(tool), .. } => match self.by_conversation(conversation) {
                Some(l) => lock(&l.used).insert(tool.clone()),
                None => false,
            },
            HostEvent::Directory { conversation, directory } => match self.by_conversation(conversation) {
                Some(l) => {
                    *lock(&l.current) = directory.clone();
                    true
                }
                None => false,
            },
            _ => false,
        };
        if changed {
            self.emit_changes();
        }
    }

    fn view_of(&self, l: &Launch) -> AgentView {
        self.view_with(l, self.workspace_of(&l.conversation))
    }

    fn view_with(&self, l: &Launch, workspace: Option<WorkspaceRef>) -> AgentView {
        let ended = l.ended.load(Ordering::SeqCst);
        let state = if ended { *lock(&l.final_guard) } else { self.host.guard_state(&l.conversation) }.unwrap_or_else(|| GuardState::of(l.cli));
        let deadline_from = *lock(&l.deadline_from);
        let guard = guard_shown(state, ended, deadline_from.map(|t| t.elapsed()), self.guard_wait);
        AgentView {
            terminal: l.terminal.clone(),
            conversation: l.conversation.as_str().to_string(),
            cli: l.cli.as_str(),
            directory: l.directory.display().to_string(),
            current_directory: lock(&l.current).clone(),
            guard,
            not_guarded_because: if guard == Guard::NotGuarded { state.missing_codes() } else { Vec::new() },
            waiting_for_prompt: !ended && deadline_from.is_none() && !state.guarded() && !state.tools_lost,
            hooks: state.session_start,
            tools: state.mcp_initialized,
            prompts: state.prompt_hook,
            ended,
            activity: if ended { Activity::default() } else { self.host.activity(&l.conversation) },
            used: lock(&l.used).iter().cloned().collect(),
            launch_warnings: l.warnings.clone(),
            workspace,
        }
    }

    pub fn views(&self) -> Vec<AgentView> {
        let all: Vec<Arc<Launch>> = lock(&self.launches).values().cloned().collect();
        // The names are read once for the list.
        let places = self.registry.get().map(|r| Places::of(r));
        all.iter()
            .map(|l| {
                let workspace = self.host.launches().scope(&l.conversation).workspace.map(|id| match &places {
                    Some(p) => p.named(&id),
                    None => WorkspaceRef { id, name: String::new() },
                });
                self.view_with(l, workspace)
            })
            .collect()
    }

    pub fn emit(&self) {
        self.send_list(true);
    }

    /// Sends the list when it is another one than the page has: most hook events of an agent change nothing in it.
    fn emit_changes(&self) {
        self.send_list(false);
    }

    /// Read and sent under one lock, so that the page gets the lists in their order.
    fn send_list(&self, always: bool) {
        let mut sent = lock(&self.sent);
        let views = self.views();
        if always || *sent != views {
            ui::emit(&*self.ui, AGENTS_EVENT, views.clone());
            *sent = views;
        }
    }

    /// The latest launches of this login whose program ended by itself, oldest first (read by the self-test and by
    /// the page after a gap in the link: `agent_ended` is sent once and not replayed).
    pub fn ended_by_itself(&self) -> Vec<AgentEnded> {
        lock(&self.ended).clone()
    }

    /// Starts `cli` in `directory` as the program of a new terminal of the window. The caller has checked the gate.
    pub async fn start(
        self: &Arc<Self>,
        manager: &Manager,
        gate: &Gate,
        cli: CliKind,
        directory: &str,
        size: (u16, u16),
        extra: Extra,
    ) -> Result<AgentView, ApiError> {
        let home = home_dir();
        let workdir = resolve_directory_in(directory, home.as_deref(), extra.workspace.as_deref())?;
        let waits_for_prompt = deadline_waits_for_prompt(cli, extra.prompt.as_deref());
        // The CLI must be installed and logged in under the core's account: a CLI that is not would stop at its own
        // login prompt in the terminal.
        let program = launchable(&one_cli_state(cli, probe_env(|k| std::env::var(k).ok())).await?)?;
        if !self.program.is_file() {
            return Err(ApiError::with("agent_bridge_missing", json!({ "detail": self.program.display().to_string() })));
        }
        let conversation = new_conversation()?;
        let failed = |e: String| ApiError::with("agent_start_failed", json!({ "detail": e }));
        // The workspace is the person's choice at the start (`workspaces::check_launch`); there is no way to change it later.
        let secrets = self.host.register_launch_in(&conversation, cli, extra.workspace.clone()).map_err(|e| failed(e.to_string()))?;
        let start_directory = workdir.display().to_string();
        self.host.set_launch_directory(&conversation, &start_directory);
        // From here on, every failure ends the launch again (its credentials must not outlive it).
        let mut display_warning = None;
        let result = async {
            let extra_args = extra.prompt.filter(|p| !p.is_empty()).map(|p| first_prompt_args(cli, p)).unwrap_or_default();
            let request = LaunchRequest {
                cli,
                program,
                workdir: workdir.clone(),
                conversation: conversation.clone(),
                mode: Mode::Interactive,
                model: extra.model,
                runtime_dir: self.launches_dir(),
                bridges: Bridges { program: self.program.clone(), socket: self.socket.clone() },
                copilot_config: home.as_deref().map(partnerit_agents::default_copilot_config),
                // The window runs the CLI with the user's own configuration (owner's decision, 2026-12-10, job-k55).
                claude_user_settings: None,
                user_config: true,
                home: home.clone().unwrap_or_default(),
                extra_args,
                core_instructions: self.core_instructions.get().and_then(|f| f(&self.host.launches().scope(&conversation))),
            };
            let prepared = prepare(&request, &secrets).map_err(|e| failed(e.to_string()))?;
            // The conversation's desktop: on a link that is not local, its display session, started before the CLI.
            let graphics = self.graphical_env(&conversation).await;
            display_warning = graphics.warning();
            // They quote names from a project's files.
            let warnings: Vec<String> = prepared.warnings().iter().cloned().chain(display_warning.clone()).map(|w| one_line(&w)).collect();
            for w in &warnings {
                eprintln!("[PartnerIT] agent launch: {w}");
            }
            self.host.record_launch_warnings(&conversation, cli, &warnings);
            let argv: Vec<String> = prepared.argv().into_iter().map(|a| a.to_string_lossy().into_owned()).collect();
            let mut env = agent_env(|k| std::env::var(k).ok(), prepared.env());
            graphics.apply(&mut env);
            let mut labels = BTreeMap::new();
            labels.insert("kind".to_string(), "agent".to_string());
            labels.insert("cli".to_string(), cli.as_str().to_string());
            let spec = RunSpec {
                argv,
                cwd: Some(prepared.workdir().to_string_lossy().into_owned()),
                env,
                labels,
                size: Some(crate::terminals::clamp_size(size.0, size.1)),
                // The core requires unique names among live terminals and a second launch of the same CLI is
                // allowed, so the core picks the name, as for plain terminals; the tab title comes from `cli`.
                name: None,
            };
            let t = crate::terminals::open_spec(manager, gate, spec).await?;
            Ok::<_, ApiError>((prepared, t))
        }
        .await;
        drop(secrets);
        let (prepared, t) = match result {
            Ok(v) => v,
            Err(e) => {
                self.host.end_launch_as(&conversation, &LaunchEnd::by(EndedBy::StartFailed));
                if let Some(d) = self.displays.get() {
                    d.start_failed(&conversation).await;
                }
                return Err(e);
            }
        };
        let pid = match t.pid {
            Some(p) => Some(p),
            None => self.client.get(&t.address).await.ok().and_then(|t| t.pid),
        };
        let process = pid.and_then(ProcessId::of);
        if let Some(p) = process {
            lock(&self.started).push(p);
        }
        let launch_dir = prepared.dir().to_path_buf();
        let launch = Arc::new(Launch {
            conversation: conversation.clone(),
            cli,
            terminal: t.address.clone(),
            process,
            directory: workdir,
            // A hook event that arrived while the terminal was being made may already have moved it.
            current: Mutex::new(self.host.launch_directory(&conversation).unwrap_or(start_directory)),
            deadline_from: Mutex::new(if waits_for_prompt { None } else { Some(Instant::now()) }),
            launch_dir,
            warnings: prepared.warnings().iter().cloned().chain(display_warning).collect(),
            prepared: Mutex::new(Some(prepared)),
            used: Mutex::new(BTreeSet::new()),
            final_guard: Mutex::new(None),
            ended: AtomicBool::new(false),
        });
        let key = self.next.fetch_add(1, Ordering::SeqCst);
        lock(&self.launches).insert(key, launch.clone());
        self.watch(&launch, manager);
        self.emit();
        Ok(self.view_of(&launch))
    }

    /// The guard deadline and the end of the program.
    fn watch(self: &Arc<Self>, launch: &Arc<Launch>, manager: &Manager) {
        let guard = {
            let agents = Arc::downgrade(self);
            let launch = Arc::downgrade(launch);
            let host = Arc::downgrade(&self.host);
            let wait = self.guard_wait;
            rt::spawn(async move {
                let conversation = match launch.upgrade() {
                    Some(l) => l.conversation.clone(),
                    None => return,
                };
                let Some(host) = host.upgrade() else { return };
                // An interactive Copilot CLI or Codex CLI launch runs its session-start hook only with the user's first
                // prompt (job-8vg.24), so its deadline counts from that prompt. The launch shows `checking` until then.
                // The hook-independent signal exists for Copilot (its session log) and for Antigravity CLI (the MCP `initialize`,
                // which agy sends with the first prompt, so a launch whose hooks do not run is still shown as not guarded);
                // for Codex the host's session-start event is the first prompt, and a launch whose hooks Codex skips is
                // caught before the spawn by the trust check of `prepare` (work package C1).
                let pending = launch.upgrade().filter(|l| lock(&l.deadline_from).is_none()).map(|l| (l.launch_dir.clone(), l.cli));
                if let Some((dir, cli)) = pending {
                    let prompted = || {
                        (cli == CliKind::Copilot && partnerit_agents::copilot_prompt_submitted(&dir))
                            || (cli == CliKind::Antigravity && host.guard_state(&conversation).is_some_and(|s| s.mcp_initialized))
                    };
                    if !host.wait_first_prompt(&conversation, prompted).await {
                        return;
                    }
                    if let Some(l) = launch.upgrade() {
                        lock(&l.deadline_from).get_or_insert_with(Instant::now);
                    }
                    if let Some(a) = agents.upgrade() {
                        a.emit();
                    }
                }
                // Writes `agent_launched` with `guarded: false` and the reasons when the deadline passes.
                host.wait_guarded(&conversation, wait).await;
                drop(host);
                if let Some(a) = agents.upgrade() {
                    a.emit();
                }
            })
        };
        let attached = manager.core_now().ok().and_then(|core| core.term(&launch.terminal).ok()).map(|t| t.attached().subscribe());
        let ended = {
            let agents = Arc::downgrade(self);
            let launch = launch.clone();
            let client = self.client.clone();
            rt::spawn(async move {
                let end = if let Some(mut sub) = attached {
                    let mut watch = AgentWatch::new(launch.cli, launch.launch_dir.clone());
                    let mut tick = tokio::time::interval(agent_watch::TICK);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            o = sub.recv() => match o {
                                Some(Output::Closed(r)) => break end_of_stream(Some(r)),
                                None => break end_of_stream(None),
                                Some(Output::Data(b)) => {
                                    if let Some(a) = agents.upgrade() {
                                        watch.output(&b, &a.host, &launch.conversation);
                                    }
                                }
                                Some(Output::Lagged) => watch.lagged(),
                                Some(Output::Repaint(_)) => {}
                            },
                            _ = tick.tick() => {
                                let screen = match watch.wants_screen() {
                                    true => tokio::time::timeout(agent_watch::TICK, client.read(&launch.terminal, 0, HistoryPolicy::Refuse)).await.ok(),
                                    false => None,
                                };
                                if let Some(a) = agents.upgrade() {
                                    if let Some(Ok(s)) = screen {
                                        watch.screen(&s.text, &a.host, &launch.conversation);
                                    }
                                    watch.tick(&a.host, &launch.conversation);
                                }
                            }
                        }
                    }
                } else {
                    // No attach handle (the terminal is already gone): ask the core.
                    loop {
                        match end_of_record(client.get(&launch.terminal).await.ok()) {
                            Some(end) => break end,
                            None => tokio::time::sleep(Duration::from_millis(500)).await,
                        }
                    }
                };
                let Some(a) = agents.upgrade() else { return };
                // In a task of its own: `end_all` aborts the watchers, and an end cut off half-way would leave the
                // launch's credentials working. This task is not in `tasks`, so it always completes.
                rt::spawn(async move { a.program_ended(&launch, end).await });
            })
        };
        lock(&self.tasks).extend([guard, ended]);
    }

    /// The program of `l` ended by itself: the launch ends like a closed tab's, leaves the list, and the page is told.
    /// Nothing happens when the tab was closed or the login ended first (the launch is no longer in the list then:
    /// those paths take it out before they kill the program).
    async fn program_ended(&self, l: &Arc<Launch>, end: LaunchEnd) {
        let found = {
            let mut map = lock(&self.launches);
            let key = map.iter().find(|(_, x)| Arc::ptr_eq(x, l)).map(|(k, _)| *k);
            key.and_then(|k| map.remove(&k))
        };
        if found.is_none() {
            return;
        }
        let ended = AgentEnded {
            terminal: l.terminal.clone(),
            conversation: l.conversation.as_str().to_string(),
            cli: l.cli.as_str(),
            reason: end.reason.clone().unwrap_or_else(|| "unknown".into()),
            exit_code: end.exit_code,
            signal: end.signal,
        };
        self.end(l, &end, None).await;
        {
            keep_ended(&mut lock(&self.ended), ended.clone());
        }
        ui::emit(&*self.ui, AGENT_ENDED_EVENT, ended);
        self.emit();
    }

    /// Ends one launch: the program is killed and its pid awaited, then the launch ends on the host (with how it
    /// ended) and its directory is removed. Runs once per launch.
    /// `programs` is the person's decision about the programs on its display session, when they were asked.
    async fn end(&self, l: &Launch, how: &LaunchEnd, programs: Option<Decision>) {
        if l.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        // `None` when the launch ended on the host already (`end_launches`), which kept its last state.
        if let Some(state) = self.host.guard_state(&l.conversation) {
            *lock(&l.final_guard) = Some(state);
        }
        match self.client.kill(&l.terminal).await {
            Ok(_) => {}
            Err(e) if matches!(e.rpc_kind(), Some("not_found" | "not_live" | "finished")) => {}
            Err(e) => eprintln!("[PartnerIT] kill of the agent terminal {}: {e}", l.terminal),
        }
        if let Some(p) = l.process {
            let deadline = Instant::now() + KILL_WAIT;
            while p.alive() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if p.alive() {
                eprintln!("[PartnerIT] the agent program {} did not end after the kill", p.pid);
            }
        }
        if let Some(state) = self.host.end_launch_as(&l.conversation, how) {
            *lock(&l.final_guard) = Some(state);
        }
        lock(&l.prepared).take();
        // The conversation has ended: the sessions the person handed it go back to the person.
        self.return_person_sessions(&l.conversation);
        if let Some(told) = self.conversation_end.get() {
            let who = crate::sessions::HolderView { kind: "agent", id: l.conversation.short().to_string(), cli: Some(l.cli.as_str()), terminal: Some(l.terminal.clone()), workspace: self.workspace_of(&l.conversation) };
            told(&l.conversation, who);
        }
        // After the program: what is left on its display session now did not end with its terminal.
        self.end_display(l, how.by, programs).await;
    }

    /// The tab of `terminal` is closing, or the person ends a launch that has no tab (`by` is then
    /// [`EndedBy::PersonEnded`]): its launch ends and is forgotten. False when the terminal is not an agent's.
    /// `programs` is the person's decision about the programs on its display session; without one they go on and the
    /// person is asked.
    pub async fn close_terminal(&self, terminal: &str, programs: Option<Decision>, by: EndedBy) -> bool {
        let found = {
            let mut map = lock(&self.launches);
            let key = map.iter().find(|(_, l)| l.terminal == terminal).map(|(k, _)| *k);
            key.and_then(|k| map.remove(&k))
        };
        let Some(l) = found else { return false };
        self.end(&l, &LaunchEnd::by(by), programs).await;
        self.emit();
        true
    }

    /// Ends every launch (the end of the login, the window closing) and stops the watchers.
    pub async fn end_all(self: &Arc<Self>) {
        if let Some(w) = lock(&self.host_watcher).take() {
            w.abort();
        }
        self.end_launches().await;
    }

    /// Ends every launch and its watchers; the agents stay usable ("end all" on the core). The credentials of all of them
    /// stop working first. The programs are then ended side by side, each in a task of its own that goes on when the
    /// caller stops waiting, so a program that is slow to end leaves no other one running.
    pub async fn end_launches(self: &Arc<Self>) {
        let all: Vec<Arc<Launch>> = std::mem::take(&mut *lock(&self.launches)).into_values().collect();
        for t in lock(&self.tasks).drain(..) {
            t.abort();
        }
        let how = || LaunchEnd::by(EndedBy::SessionEnded);
        for l in all.iter().filter(|l| !l.ended.load(Ordering::SeqCst)) {
            if let Some(state) = self.host.end_launch_as(&l.conversation, &how()) {
                *lock(&l.final_guard) = Some(state);
            }
        }
        let ends: Vec<_> = all
            .into_iter()
            .map(|l| {
                let me = self.clone();
                rt::spawn(async move { me.end(&l, &how(), None).await })
            })
            .collect();
        for e in ends {
            let _ = e.await;
        }
    }
}

/// The page's request to start an agent.
#[derive(Debug, Deserialize)]
pub struct StartRequest {
    /// `claude` or `copilot`.
    pub cli: String,
    /// The working directory; empty means the shared `PartnerIT` folder in the core account's home (created when
    /// missing), `~` the home directory itself.
    pub directory: String,
    pub cols: u16,
    pub rows: u16,
    /// An issue to give to the agent as its first task (`issues.rs`): the core writes the first prompt from it.
    #[serde(default)]
    pub issue: Option<crate::issues::IssueRef>,
    /// The workspace to start the agent in (its identifier); `null` starts it without one, which sees everything. Absent is
    /// the same, except with an issue: then the agent starts in the workspace of the issue's system. The person's `null`
    /// stands also with an issue. Errors: `workspace_unknown`, `workspace_unavailable` (the registry or the knowledge base is
    /// not open).
    #[serde(default, deserialize_with = "given")]
    pub workspace: Option<Option<String>>,
}

pub fn parse_cli(s: &str) -> Result<CliKind, ApiError> {
    CliKind::parse(s).ok_or_else(|| ApiError::with("agent_cli_unknown", json!({ "detail": s })))
}

/// Starts an agent with `extra` (only the self-test build passes anything but the default).
pub async fn start_with(
    services: &crate::services::Services,
    manager: &Manager,
    gate: &Gate,
    request: StartRequest,
    mut extra: Extra,
) -> Result<AgentView, ApiError> {
    gate.may_start_work()?;
    let cli = parse_cli(&request.cli)?;
    let running = services.require()?;
    // The choice of the person: checked before anything is prepared, and the launch table keeps it for the launch's life.
    extra.workspace = crate::workspaces::check_launch(&running, request.workspace.as_ref().map_or(extra.workspace.as_deref(), |w| w.as_deref()))?;
    // The contexts of the agent's kubectl may have changed since the last launch. Beside the launch, which never waits
    // for it; a file that did not change is not read.
    running.discover_contexts();
    let workspace = extra.workspace.clone();
    let view = running.agents.start(manager, gate, cli, &request.directory, (request.cols, request.rows), extra).await?;
    // The conversation's workspace is found later through this record (audit view and incidents).
    if let Some(workspace) = workspace {
        crate::workspaces::write_launch_record(services, &running, &view.conversation, &workspace);
    }
    Ok(view)
}

// ---- commands of the page

/// Starts Claude Code, Copilot CLI or Codex CLI in a new terminal of the window, guarded by the application.
/// A field that is there, also as `null`: `Some(None)` is the person's "no workspace", `None` is no word about it.
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

pub async fn agent_start(services: &Arc<crate::services::Services>, manager: &Manager, gate: &Gate, mut request: StartRequest) -> Result<AgentView, ApiError> {
    let Some(issue) = request.issue.clone() else {
        return start_with(&services, &manager, &gate, request, Extra::default()).await;
    };
    // An issue given to the agent: its first prompt names the issue and says to claim it (job-37e2.1).
    gate.may_start_work()?;
    let task = crate::issues::agent_task_for(services, issue).await?;
    // A request that says nothing of a workspace starts the agent where the issue's system is: it must see that system.
    request.workspace.get_or_insert_with(|| task.workspace.clone());
    let extra = Extra { prompt: Some(task.prompt.clone()), ..Extra::default() };
    let view = start_with(&services, &manager, &gate, request, extra).await?;
    crate::issues::agent_given(services, task, &view.conversation, view.cli);
    Ok(view)
}

/// Which agent CLIs are installed on this core and whether each is logged in under the core's account (read anew on
/// every call).
pub async fn agent_clis() -> Vec<AgentCli> {
    cli_states(probe_env(|k| std::env::var(k).ok())).await.iter().map(AgentCli::of).collect()
}

/// Where an empty working directory leads on this core: the shared `PartnerIT` folder in the home of the account that
/// runs the core, in this core's own notation. Read-only: the folder is created only when an agent starts with it.
/// With a `workspace` it is the folder of that workspace under the shared one ([`default_directory_in`]).
pub fn agent_default_directory(workspace: Option<&str>) -> Result<DefaultDirectory, ApiError> {
    let path = default_directory_in(home_dir().as_deref(), workspace)?;
    Ok(DefaultDirectory { path: path.display().to_string(), exists: path.is_dir() })
}

/// The answer of `agent_default_directory`.
#[derive(Debug, Serialize)]
pub struct DefaultDirectory {
    pub path: String,
    /// Whether the folder exists already (it is created at the first launch that uses it).
    pub exists: bool,
}

/// What a start in `directory` would find on this core, without creating anything or refusing: the window asks it for a
/// directory it remembers, which may have gone since.
pub fn agent_directory_check(directory: &str, workspace: Option<&str>) -> DirectoryCheck {
    directory_check_in(directory, home_dir().as_deref(), workspace)
}

#[cfg(test)]
fn directory_check(input: &str, home: Option<&Path>) -> DirectoryCheck {
    directory_check_in(input, home, None)
}

fn directory_check_in(input: &str, home: Option<&Path>, workspace: Option<&str>) -> DirectoryCheck {
    let Ok(path) = typed_path(input, home, workspace) else { return DirectoryCheck { path: String::new(), state: "invalid" } };
    let state = match std::fs::metadata(&path) {
        _ if !path.is_absolute() => "invalid",
        Ok(m) if m.is_dir() => "ok",
        Ok(_) => "not_a_directory",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && input.trim().is_empty() => "new",
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => "missing",
        Err(_) => "unreadable",
    };
    DirectoryCheck { path: path.display().to_string(), state }
}

/// The answer of `agent_directory_check`.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DirectoryCheck {
    /// The whole path in the core's own notation; empty when the text names none.
    pub path: String,
    /// `ok`; `new` (the shared folder, which the start creates); `missing`; `not_a_directory`; `unreadable` (the account
    /// may not look at it); `invalid` (not an absolute path, or an account without a home).
    pub state: &'static str,
}

/// The agent launches of this login (the page reads them once, then follows `agents`).
pub fn agents_list(services: &Arc<crate::services::Services>) -> Vec<AgentView> {
    services.running().map(|r| r.agents.views()).unwrap_or_default()
}

/// The latest launches whose program ended by itself, oldest first. The page reads them after a gap in its link to
/// the core (`core-events-missed`), because `agent_ended` is sent once and not replayed; it skips the ones it has.
pub fn agents_ended(services: &Arc<crate::services::Services>) -> Vec<AgentEnded> {
    services.running().map(|r| r.agents.ended_by_itself()).unwrap_or_default()
}

/// A text on one line, with the characters that are not seen, or that turn the direction of the text, written out.
fn one_line(text: &str) -> String {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    text.chars().map(|c| if hidden(c) { c.escape_unicode().to_string() } else { c.to_string() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_warning_is_one_line_of_visible_characters() {
        assert_eq!(one_line("server \u{1b}[2J\nżółw\u{202e}x"), "server \\u{1b}[2J\\u{a}żółw\\u{202e}x");
    }

    #[test]
    fn a_start_request_tells_no_workspace_from_no_word_about_it() {
        let read = |extra: &str| serde_json::from_str::<StartRequest>(&format!("{{\"cli\":\"claude\",\"directory\":\"\",\"cols\":80,\"rows\":24{extra}}}")).unwrap().workspace;
        assert_eq!(read(""), None);
        assert_eq!(read(",\"workspace\":null"), Some(None), "the person chose no workspace; an issue does not change it");
        assert_eq!(read(",\"workspace\":\"w\""), Some(Some("w".into())));
    }

    /// What the start dialog gets from a core on Windows: Antigravity CLI cannot start there, installed or not, and it is the only one.
    #[test]
    #[cfg(windows)]
    fn a_windows_core_says_that_antigravity_cannot_start_there() {
        let env = probe_env(|k| std::env::var(k).ok());
        for c in CliKind::ALL {
            let v = serde_json::to_value(AgentCli::of(&cli_state(c, &env))).unwrap();
            println!("{}: installed={} unavailable={}", c.as_str(), v["installed"], v["unavailable"]);
            assert_eq!(v["unavailable"].as_str().is_some_and(|t| t.contains("Windows")), c == CliKind::Antigravity, "{v}");
        }
    }

    /// job-213, on a Windows test account with every CLI installed and none of them logged in: the core finds each
    /// (npm's `.cmd` launchers included), reads its state with the environment the launch's status commands get, and
    /// refuses or launches as on Linux: OpenCode is launched (free models), the others are refused with the login
    /// command to run. `#[ignore]`d and SKIP unless `PARTNERIT_WIN_CLIS=1`; it prints each CLI's state.
    #[test]
    #[cfg(windows)]
    #[ignore = "needs every agent CLI installed and not logged in: set PARTNERIT_WIN_CLIS=1"]
    fn installed_clis_are_found_and_read_as_not_logged_in() {
        if std::env::var("PARTNERIT_WIN_CLIS").as_deref() != Ok("1") {
            println!("SKIP: PARTNERIT_WIN_CLIS is not 1");
            return;
        }
        let env = probe_env(|k| std::env::var(k).ok());
        for c in CliKind::ALL {
            let s = cli_state(c, &env);
            let verdict = launchable(&s).map(|p| p.display().to_string()).map_err(|e| format!("{} {}", e.code, e.data));
            println!(
                "{}: program={:?} outside_path={:?} login={:?} method={:?} detail={:?} login_command={:?} -> {verdict:?}",
                c.as_str(),
                s.program,
                s.outside_path,
                s.login,
                s.method,
                s.detail,
                s.login_command()
            );
            assert!(s.program.is_some(), "{} is not found", c.as_str());
            assert_ne!(s.login, Some(Login::LoggedIn), "{}: no CLI is logged in on the test account", c.as_str());
            match c {
                CliKind::OpenCode => assert!(verdict.is_ok(), "OpenCode runs on its free models without a login: {verdict:?}"),
                _ if s.login == Some(Login::NotLoggedIn) => {
                    let e = verdict.unwrap_err();
                    assert!(e.starts_with("agent_cli_not_logged_in") && e.contains("login_command"), "{e}");
                }
                _ => println!("  {}: the login state could not be read; the launch is not refused for it (as on Linux)", c.as_str()),
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn the_cli_is_found_on_path_only_as_an_executable_file() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("claude"), "not executable").unwrap();
        std::fs::write(b.join("claude"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(b.join("claude"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([&a, &b]).unwrap();
        assert_eq!(find_program("claude", Some(&path)), Some(b.join("claude")));
        assert_eq!(find_program("copilot", Some(&path)), None, "a missing CLI is reported, not guessed");
        assert_eq!(find_program("claude", None), None);
        let relative = std::env::join_paths(["bin"]).unwrap();
        assert_eq!(find_program("claude", Some(&relative)), None, "relative PATH entries are skipped");
    }

    #[test]
    fn the_directory_defaults_to_home_and_must_exist() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(home.join("work")).unwrap();
        std::fs::write(home.join("file"), "x").unwrap();
        // Without the extended-length prefix on Windows (job-213); the same as canonicalize elsewhere.
        let canon = |p: &Path| partnerit_agents::launcher::canonical(p).unwrap();
        assert_eq!(resolve_directory("~", Some(&home)).unwrap(), canon(&home));
        assert_eq!(resolve_directory("  ~ ", Some(&home)).unwrap(), canon(&home));
        assert_eq!(resolve_directory("~/work", Some(&home)).unwrap(), canon(&home.join("work")));
        assert_eq!(resolve_directory(home.join("work").to_str().unwrap(), None).unwrap(), canon(&home.join("work")));
        for bad in ["relative/dir", "~/missing", "~/file"] {
            assert_eq!(resolve_directory(bad, Some(&home)).unwrap_err().code, "agent_directory_invalid", "{bad}");
        }
        assert_eq!(resolve_directory("", None).unwrap_err().code, "agent_directory_invalid");
    }

    /// Owner's decision, 2026-12-15: an empty directory is the shared `PartnerIT` folder in the home, created when
    /// missing (owner-only on Unix), never an error when it exists, and only the empty value creates it.
    #[test]
    fn the_empty_directory_is_the_shared_folder_created_when_missing() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let shared = home.join(DEFAULT_DIRECTORY_NAME);
        assert_eq!(default_directory(Some(&home)).unwrap(), shared);
        assert_eq!(default_directory(None).unwrap_err().code, "agent_directory_invalid");
        // An explicit choice neither creates the folder nor becomes it.
        resolve_directory("~", Some(&home)).unwrap();
        assert!(resolve_directory("~/PartnerIT", Some(&home)).is_err());
        assert!(!shared.exists());
        let canon = |p: &Path| partnerit_agents::launcher::canonical(p).unwrap();
        assert_eq!(resolve_directory("", Some(&home)).unwrap(), canon(&shared));
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&shared).unwrap().permissions()) & 0o777, 0o700);
        // It exists now: no error, and its files stay.
        std::fs::write(shared.join("keep"), "x").unwrap();
        assert_eq!(resolve_directory("  ", Some(&home)).unwrap(), canon(&shared));
        assert!(shared.join("keep").is_file());
        assert_eq!(resolve_directory("~/PartnerIT", Some(&home)).unwrap(), canon(&shared));
        // A file in its place is an invalid directory, not a panic.
        let other = d.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join(DEFAULT_DIRECTORY_NAME), "x").unwrap();
        assert_eq!(resolve_directory("", Some(&other)).unwrap_err().code, "agent_directory_invalid");
    }

    #[test]
    fn a_remembered_directory_is_checked_without_creating_or_refusing() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().to_path_buf();
        std::fs::create_dir(home.join("demo")).unwrap();
        std::fs::write(home.join("file"), "x").unwrap();
        let state = |t: &str| directory_check(t, Some(&home)).state;
        assert_eq!((state("~/demo"), state("~"), state("~/gone"), state("~/file"), state("~/file/below"), state("demo")), ("ok", "ok", "missing", "not_a_directory", "missing", "invalid"));
        assert_eq!((state(""), home.join(DEFAULT_DIRECTORY_NAME).exists()), ("new", false));
        assert_eq!(directory_check("~/demo", Some(&home)).path, home.join("demo").display().to_string());
        assert_eq!(directory_check("", None).state, "invalid");
    }

    #[test]
    fn the_default_directory_is_reported_without_creating_it() {
        let d = agent_default_directory(None).map(|r| r.path).unwrap_or_default();
        assert!(d.is_empty() || d.ends_with(DEFAULT_DIRECTORY_NAME), "{d}");
    }

    #[test]
    fn conversation_ids_are_random_and_start_with_the_random_part() {
        let a = new_conversation().unwrap();
        let b = new_conversation().unwrap();
        assert_ne!(a.as_str(), b.as_str());
        assert_eq!(a.as_str().len(), 36);
        assert_ne!(a.id8(), b.id8());
    }

    #[test]
    fn the_agent_environment_is_an_allow_list_plus_the_launch() {
        let launch: BTreeMap<String, String> = [("COPILOT_HOME".to_string(), "/run/x/copilot-home".to_string())].into();
        let env = agent_env(
            |k| match k {
                "HOME" => Some("/home/x".into()),
                "DBUS_SESSION_BUS_ADDRESS" => Some("unix:path=/run/user/1/bus".into()),
                "TMUX" => Some("/tmp/tmux-1000/default,1,0".into()),
                "CLAUDE_CODE_SESSION_ID" => Some("outer-session".into()),
                "KUBECONFIG" => Some("/home/x/.kube/a".into()),
                "AWS_SECRET_ACCESS" => Some("fake-not-real".into()),
                _ => None,
            },
            &launch,
        );
        assert_eq!(env.get("KUBECONFIG").map(String::as_str), Some("/home/x/.kube/a"));
        assert!(!env.contains_key("AWS_CONFIG_FILE") && !env.contains_key("AWS_SECRET_ACCESS"));
        assert_eq!(env.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str), Some("unix:path=/run/user/1/bus"));
        assert_eq!(env.get("COPILOT_HOME").map(String::as_str), Some("/run/x/copilot-home"));
        assert!(!env.contains_key("TMUX") && !env.contains_key("CLAUDE_CODE_SESSION_ID"));
    }

    #[test]
    fn pi_and_opencode_provider_variables_reach_the_agent_environment() {
        let env = agent_env(
            |k| match k {
                "OPENROUTER_API_KEY" => Some("fake-key-not-real".into()),
                "AWS_REGION" => Some("eu-central-1".into()),
                "CURSOR_API_KEY" => Some("fake-key-not-real".into()),
                "GROK_FOLDER_TRUST" => Some("0".into()),
                "SOME_OTHER_API_KEY" => Some("fake-key-not-real".into()),
                _ => None,
            },
            &BTreeMap::new(),
        );
        assert_eq!(env.get("OPENROUTER_API_KEY").map(String::as_str), Some("fake-key-not-real"));
        assert_eq!(env.get("AWS_REGION").map(String::as_str), Some("eu-central-1"));
        assert!(env.contains_key("CURSOR_API_KEY") && !env.contains_key("GROK_FOLDER_TRUST"));
        assert!(!env.contains_key("SOME_OTHER_API_KEY"), "only the named providers' variables pass");
    }

    #[test]
    fn a_process_is_identified_by_pid_and_start_time() {
        let me = ProcessId::of(std::process::id()).unwrap();
        assert!(me.alive());
        assert!(!ProcessId { start: me.start + 1, ..me }.alive(), "another start time is another process");
        let mut child = if cfg!(windows) { std::process::Command::new("cmd.exe").args(["/c", "exit 0"]).spawn() } else { std::process::Command::new("true").spawn() }.unwrap();
        let p = ProcessId::of(child.id());
        child.wait().unwrap();
        assert!(p.is_none_or(|p| !p.alive()), "a reaped child is gone");
    }

    /// job-4ga: the end of a program that ended by itself carries the core's reason and exit code to the audit record
    /// and to the page.
    #[test]
    fn a_program_that_ended_by_itself_ends_its_launch_with_the_exit_code() {
        let closed = |raw: serde_json::Value| partnerit_core_client::CloseReason {
            reason: raw["reason"].as_str().unwrap().into(),
            exit_code: raw["exit_code"].as_i64().map(|v| v as i32),
            signal: raw["signal"].as_i64().map(|v| v as i32),
            raw,
        };
        let e = end_of_stream(Some(closed(json!({"reason": "exited", "exit_code": 3}))));
        assert_eq!(e, LaunchEnd { by: EndedBy::ProgramEnded, reason: Some("exited".into()), exit_code: Some(3), signal: None });
        let e = end_of_stream(Some(closed(json!({"reason": "killed", "signal": 9}))));
        assert_eq!((e.reason.as_deref(), e.exit_code, e.signal), (Some("killed"), None, Some(9)));
        assert_eq!(end_of_stream(None).reason.as_deref(), Some("connection_lost"));
        assert_eq!(end_of_stream(None).by, EndedBy::ProgramEnded);

        let record = |v: serde_json::Value| serde_json::from_value::<partnerit_core_client::Terminal>(v).unwrap();
        assert_eq!(end_of_record(Some(record(json!({"address": "t1", "state": "live"})))), None, "still running");
        let e = end_of_record(Some(record(json!({"address": "t1", "state": "finished", "reason": "exited", "exit_code": 0})))).unwrap();
        assert_eq!((e.by, e.reason.as_deref(), e.exit_code), (EndedBy::ProgramEnded, Some("exited"), Some(0)));
        assert_eq!(end_of_record(None).and_then(|e| e.reason).as_deref(), Some("gone"));
    }

    /// job-8vg.24: an interactive Copilot CLI or Codex CLI launch without a first prompt waits for it before its guard
    /// deadline counts; Claude Code and a launch given a first prompt count from the start.
    /// "End all" gives the ends a time limit. Programs that ignore the hang-up and the request to end take seconds each:
    /// past the limit every credential is refused already, and every program still ends.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ending_all_launches_ends_every_program_although_the_caller_stops_waiting() {
        use partnerit_core_client::{EnvPolicy, InProcessTransport};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = EnvPolicy::private(dir.path()).unwrap().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
        let pty = partnerit_pty::server::Core::with_environment(env, "/".into());
        let transport = InProcessTransport::new(move |d| {
            tokio::spawn(pty.clone().serve_connection(d.read, d.write));
        });
        let client = Client::connect(Arc::new(transport), format!("partnerit-test-owner-{}", std::process::id()), Default::default()).await.unwrap();
        let config = partnerit_audit::WriterConfig { device_id: "device-test-end-all".into() };
        let audit = Arc::new(partnerit_audit::Writer::open(&dir.path().join("a.jsonl"), config, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(partnerit_audit::SystemClock)).unwrap());
        let host = Host::new(partnerit_mcp::HostConfig { app_version: "0".into(), user_id: None }, audit);
        let agents = Agents::new(Arc::new(ui::NoUi), host.clone(), client.clone(), dir.path().join("mcp.sock"), dir.path().into(), "/bin/false".into(), Arc::default(), GUARD_WAIT, None);
        let mut launches = Vec::new();
        for i in 0..5u64 {
            let conversation = new_conversation().unwrap();
            host.register_launch(&conversation, CliKind::ALL[0]).unwrap();
            let t = client.run(RunSpec { argv: ["sh", "-c", "trap '' HUP TERM; echo ready; while :; do sleep 0.2; done"].map(String::from).into(), ..RunSpec::default() }).await.unwrap();
            let launch = Arc::new(Launch {
                conversation,
                cli: CliKind::ALL[0],
                terminal: t.address.clone(),
                process: t.pid.and_then(ProcessId::of),
                directory: dir.path().into(),
                current: Mutex::new(String::new()),
                deadline_from: Mutex::new(None),
                launch_dir: dir.path().into(),
                prepared: Mutex::new(None),
                used: Mutex::new(BTreeSet::new()),
                warnings: Vec::new(),
                final_guard: Mutex::new(None),
                ended: AtomicBool::new(false),
            });
            lock(&agents.launches).insert(i, launch.clone());
            launches.push(launch);
        }
        // The programs ignore the signals from here on.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(launches.iter().all(|l| l.process.unwrap().alive()));
        assert!(tokio::time::timeout(Duration::from_millis(200), agents.end_launches()).await.is_err(), "they take longer than that");
        assert!(launches.iter().all(|l| host.guard_state(&l.conversation).is_none()), "no launch may use the tools any more");
        assert!(launches.iter().all(|l| lock(&l.final_guard).is_some()));
        // One after another they would take ten seconds (a second for each signal of each).
        let deadline = Instant::now() + Duration::from_secs(7);
        while launches.iter().any(|l| l.process.unwrap().alive()) {
            assert!(Instant::now() < deadline, "a program still runs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// An agent whose program is `argv`, in a real terminal and watched, with what the page gets of it (job-5ur7).
    #[cfg(unix)]
    struct Watched {
        dir: tempfile::TempDir,
        core: Arc<crate::pty_host::Terminals>,
        host: Arc<Host>,
        page: Arc<Page>,
        launch: Arc<Launch>,
        key: String,
        _keep: (Arc<Agents>, Manager),
    }

    #[cfg(unix)]
    #[derive(Default)]
    struct Page(Mutex<Vec<serde_json::Value>>);

    #[cfg(unix)]
    impl ui::UiPort for Page {
        fn emit(&self, event: &str, payload: &serde_json::value::RawValue) {
            if event == AGENTS_EVENT {
                lock(&self.0).push(serde_json::from_str(payload.get()).unwrap());
            }
        }
    }

    #[cfg(unix)]
    impl Watched {
        async fn start(cli: CliKind, argv: &[&str]) -> Watched {
            let dir = tempfile::tempdir().unwrap();
            let manager = Manager::new(vec![("PATH".into(), "/usr/bin:/bin".into())], "/".into());
            let core = manager.start().await.unwrap();
            let config = partnerit_audit::WriterConfig { device_id: "device-test-activity".into() };
            let audit = Arc::new(partnerit_audit::Writer::open(&dir.path().join("a.jsonl"), config, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(partnerit_audit::SystemClock)).unwrap());
            let host = Host::new(partnerit_mcp::HostConfig { app_version: "0".into(), user_id: None }, audit);
            let page = Arc::new(Page::default());
            let agents = Agents::new(page.clone(), host.clone(), core.client.clone(), dir.path().join("mcp.sock"), dir.path().into(), "/bin/false".into(), Arc::default(), GUARD_WAIT, None);
            let conversation = new_conversation().unwrap();
            let key = host.register_launch(&conversation, cli).unwrap().hook_key().to_string();
            let gate = crate::gate::Gate::new(true);
            let t = crate::terminals::open_spec(&manager, &gate, RunSpec { argv: argv.iter().map(|a| a.to_string()).collect(), ..RunSpec::default() }).await.unwrap();
            let launch = Arc::new(Launch {
                conversation,
                cli,
                terminal: t.address.clone(),
                process: t.pid.and_then(ProcessId::of),
                directory: dir.path().into(),
                current: Mutex::new(String::new()),
                deadline_from: Mutex::new(None),
                launch_dir: dir.path().into(),
                prepared: Mutex::new(None),
                used: Mutex::new(BTreeSet::new()),
                warnings: Vec::new(),
                final_guard: Mutex::new(None),
                ended: AtomicBool::new(false),
            });
            lock(&agents.launches).insert(1, launch.clone());
            agents.watch(&launch, &manager);
            Watched { dir, core, host, page, launch, key, _keep: (agents, manager) }
        }

        fn send(&self, event: &str, payload: serde_json::Value) {
            self.host.handle_hook(&self.key, self.launch.cli, event, payload.to_string().as_bytes());
        }

        fn lists(&self) -> usize {
            lock(&self.page.0).len()
        }

        /// The state in each list, without those that repeat it.
        fn states(&self) -> Vec<String> {
            let mut all: Vec<String> = lock(&self.page.0).iter().map(|v| v[0]["activity"]["state"].as_str().unwrap_or("not listed").to_string()).collect();
            all.dedup();
            all
        }

        async fn until(&self, state: &str) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while self.states().last().is_none_or(|s| s != state) {
                assert!(Instant::now() < deadline, "{state} was not heard: {:?}", self.states());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// What the page gets of an agent in a real terminal: one list per change of the state, and the end of a turn that Copilot CLI tells
    /// only in its session log.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_page_hears_once_per_change_what_an_agent_is_doing() {
        let a = Watched::start(CliKind::Copilot, &["sleep", "60"]).await;
        let session = a.dir.path().join("copilot-home/session-state/fake-session");
        std::fs::create_dir_all(&session).unwrap();
        a.send("sessionStart", json!({"sessionId": "s", "source": "new"}));
        a.send("userPromptSubmitted", json!({"sessionId": "s", "prompt": "FAKE"}));
        a.until("working").await;
        // The guard state of the launch changes with the events, too: from here on nothing else does.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let before = a.lists();
        let call = json!({"sessionId": "s", "toolCallId": "c1", "toolName": "view", "toolArgs": {"path": "/tmp/fake"}});
        for _ in 0..5 {
            a.send("preToolUse", call.clone());
            a.send("postToolUse", call.clone());
        }
        a.send("preToolUse", call);
        // The log exists before the interruption, as that of a running program does.
        let log = session.join("events.jsonl");
        std::fs::write(&log, "{\"type\":\"user.message\",\"data\":{\"content\":\"FAKE\"}}\n").unwrap();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(a.lists(), before, "calls that change nothing send nothing");
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b"{\"type\":\"abort\",\"data\":{\"reason\":\"user_initiated\"}}\n").unwrap();
        a.until("done").await;
        assert_eq!(a.lists(), before + 1);
        assert!(!serde_json::to_string(&*lock(&a.page.0)).unwrap().contains("FAKE"));
        // The end of the program.
        crate::terminals::discard(&a.core, &a.launch.terminal).await;
        a.until("not listed").await;
    }

    /// The dialog of Antigravity CLI on the screen that the core keeps, drawn in two halves, then the box for the prompt in its place.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dialog_on_the_screen_of_antigravity_waits_for_the_person() {
        let script = r"sleep 1
            printf '\033[2J\033[HRun this command?\n  4. No, cancel\n\n  ↑/↓ Navigate · tab Amend\n'; sleep .1
            printf 'esc to cancel    Gemini 4 Neon · ⚑ 1 needs you · alt+[ agents'; read x
            printf '\033[2J\033[H● Ran (make)\n────────\n>\n────────\nesc to cancel    Gemini 4 Neon'; sleep 60";
        let a = Watched::start(CliKind::Antigravity, &["sh", "-c", script]).await;
        a.send("PreToolUse", json!({"conversationId": "m", "rootConversationId": "m", "toolCall": {"id": "f1", "name": "run_command", "args": {"CommandLine": "FAKE"}}}));
        a.until("needs_person").await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        a.core.term(&a.launch.terminal).unwrap().attached().send_input(b"\n").unwrap();
        a.until("working").await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(a.states(), ["working", "needs_person", "working"]);
    }

    /// The title of Codex CLI ends its question at once, although its tool goes on and little is drawn.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_title_of_codex_ends_its_question_at_once() {
        let script = r"read x; printf '\033]0;[ ! ] Action Required | FAKE\007'; read x; printf '\033]0;⠋ FAKE\007'; sleep 60";
        let a = Watched::start(CliKind::Codex, &["sh", "-c", script]).await;
        a.send("UserPromptSubmit", json!({"session_id": "s", "prompt": "FAKE"}));
        a.send("PreToolUse", json!({"session_id": "s", "tool_name": "view_image", "tool_input": {}, "tool_use_id": "c1"}));
        a.send("PermissionRequest", json!({"session_id": "s", "tool_name": "view_image", "tool_input": {}}));
        a.until("needs_person").await;
        let term = a.core.term(&a.launch.terminal).unwrap();
        term.attached().send_input(b"\n").unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let answered = Instant::now();
        term.attached().send_input(b"\n").unwrap();
        a.until("working").await;
        assert!(answered.elapsed() < Duration::from_millis(900), "not only with the next tick: {:?}", answered.elapsed());
        assert_eq!(a.states().iter().filter(|s| *s == "needs_person").count(), 1, "{:?}", a.states());
        assert!(!serde_json::to_string(&*lock(&a.page.0)).unwrap().contains("Action Required"));
    }

    #[test]
    fn the_copilot_guard_deadline_counts_from_the_first_prompt() {
        assert!(deadline_waits_for_prompt(CliKind::Copilot, None));
        assert!(deadline_waits_for_prompt(CliKind::Copilot, Some("")));
        assert!(!deadline_waits_for_prompt(CliKind::Copilot, Some("say hi")));
        assert!(!deadline_waits_for_prompt(CliKind::Claude, None));
        assert!(deadline_waits_for_prompt(CliKind::Antigravity, None) && deadline_waits_for_prompt(CliKind::Antigravity, Some("")));
        assert!(!deadline_waits_for_prompt(CliKind::Antigravity, Some("say hi")));
        assert!(deadline_waits_for_prompt(CliKind::Codex, None));
        assert!(deadline_waits_for_prompt(CliKind::Codex, Some("")));
        assert!(!deadline_waits_for_prompt(CliKind::Codex, Some("say hi")));
        assert!(!deadline_waits_for_prompt(CliKind::OpenCode, None));

        let wait = Duration::from_secs(30);
        let none = GuardState::default();
        let hooks_only = GuardState { session_start: true, prompt_hook: true, ..none };
        let both = GuardState { mcp_initialized: true, ..hooks_only };
        // Waiting for the first prompt: checking however long the program has run, unless it ended.
        assert_eq!(guard_shown(none, false, None, wait), Guard::Checking);
        assert_eq!(guard_shown(none, true, None, wait), Guard::NotGuarded);
        // Counting: checking within the wait, not guarded after it, guarded as soon as both signals are there.
        assert_eq!(guard_shown(hooks_only, false, Some(Duration::from_secs(29)), wait), Guard::Checking);
        assert_eq!(guard_shown(hooks_only, false, Some(wait), wait), Guard::NotGuarded);
        assert_eq!(guard_shown(both, false, None, wait), Guard::Guarded);
        assert_eq!(guard_shown(both, true, Some(Duration::from_secs(99)), wait), Guard::Guarded);
        // job-mip5: tools that are gone are shown at once, also before the first prompt.
        let lost = GuardState { tools_lost: true, ..hooks_only };
        assert_eq!(guard_shown(lost, false, Some(Duration::from_secs(1)), wait), Guard::NotGuarded);
        assert_eq!(guard_shown(lost, false, None, wait), Guard::NotGuarded);
        // job-k55: the user's own `disableAllHooks: true` also turns off the launch's hooks (probe, Claude Code
        // 2.1.341): the MCP server starts but no session-start hook arrives, so the launch shows as not guarded.
        let mcp_only = GuardState { session_start: false, ..both };
        assert_eq!(guard_shown(mcp_only, false, Some(Duration::from_secs(29)), wait), Guard::Checking);
        assert_eq!(guard_shown(mcp_only, false, Some(wait), wait), Guard::NotGuarded);
        // Antigravity CLI: hooks and tools reported but no prompt check (its plugin is missing): never guarded, and the view says why.
        let no_prompts = GuardState { session_start: true, mcp_initialized: true, ..GuardState::of(CliKind::Antigravity) };
        assert!(!GuardState::of(CliKind::Antigravity).prompt_hook && GuardState::of(CliKind::Claude).prompt_hook);
        assert_eq!(guard_shown(no_prompts, false, Some(Duration::from_secs(29)), wait), Guard::Checking);
        assert_eq!(guard_shown(no_prompts, false, Some(wait), wait), Guard::NotGuarded);
        assert_eq!(guard_shown(no_prompts, true, None, wait), Guard::NotGuarded);
    }

    /// job-4lj.101: an agent that ends while the page's link is down is still there when the page reads the ended
    /// list after the gap, once, in the order it ended; only the latest `ENDED_KEPT` are kept.
    #[test]
    fn an_end_during_a_gap_is_read_back_once_in_order() {
        let ended = |n: usize| AgentEnded {
            terminal: format!("t{n}"),
            conversation: format!("c{n}"),
            cli: "claude",
            reason: "exited".into(),
            exit_code: Some(0),
            signal: None,
        };
        let mut kept = Vec::new();
        keep_ended(&mut kept, ended(1));
        keep_ended(&mut kept, ended(2));
        let read: Vec<_> = kept.iter().map(|e| e.conversation.as_str()).collect();
        assert_eq!(read, ["c1", "c2"]);
        let v = serde_json::to_value(&kept).unwrap();
        assert_eq!(v[1]["terminal"], "t2");
        assert_eq!(v[1]["exit_code"], 0);
        for n in 3..=ENDED_KEPT + 3 {
            keep_ended(&mut kept, ended(n));
        }
        assert_eq!(kept.len(), ENDED_KEPT);
        assert_eq!(kept.first().unwrap().conversation, "c4");
        assert_eq!(kept.last().unwrap().conversation, format!("c{}", ENDED_KEPT + 3));
    }

    /// job-y6ir: the start dialog hears that a core on Windows cannot start Antigravity CLI, in the words of the refusal.
    #[test]
    fn a_cli_that_this_core_cannot_start_says_why_before_the_start() {
        let adc = Some(std::ffi::OsStr::new("true"));
        for cli in CliKind::ALL {
            let agy = cli == CliKind::Antigravity;
            assert_eq!(unavailable(cli, true, None).is_some_and(|t| t.contains("on Windows")), agy, "{cli}");
            assert_eq!(unavailable(cli, false, adc).is_some_and(|t| t.contains("AGY_ADC_AUTH")), agy, "{cli}");
            assert_eq!(unavailable(cli, false, None), None, "{cli}");
        }
    }

    /// The page's contract: both directories in the view, and the payload of `agent_ended`.
    #[test]
    fn the_page_gets_both_directories_and_the_end_of_a_program() {
        let v = serde_json::to_value(AgentView {
            terminal: "t1".into(),
            conversation: "c1".into(),
            cli: "copilot",
            directory: "/w".into(),
            current_directory: "/w/other".into(),
            guard: Guard::NotGuarded,
            not_guarded_because: vec!["tools_lost"],
            waiting_for_prompt: false,
            hooks: true,
            tools: true,
            prompts: true,
            ended: false,
            activity: Activity { state: partnerit_mcp::ActivityState::NeedsPerson, since: 1_798_000_000_000 },
            used: vec![],
            launch_warnings: vec!["the project settings file /w/.claude/settings.json could not be read".into()],
            workspace: None,
        })
        .unwrap();
        assert_eq!(v["launch_warnings"], json!(["the project settings file /w/.claude/settings.json could not be read"]));
        assert_eq!((v["directory"].as_str(), v["current_directory"].as_str()), (Some("/w"), Some("/w/other")));
        assert_eq!(v["waiting_for_prompt"], json!(false));
        assert_eq!(v["prompts"], json!(true));
        assert_eq!(v["activity"], json!({"state": "needs_person", "since": 1_798_000_000_000u64}));
        assert_eq!((&v["guard"], &v["not_guarded_because"]), (&json!("not_guarded"), &json!(["tools_lost"])));
        let e = serde_json::to_value(AgentEnded {
            terminal: "t1".into(),
            conversation: "c1".into(),
            cli: "claude",
            reason: "exited".into(),
            exit_code: Some(3),
            signal: None,
        })
        .unwrap();
        assert_eq!(e, json!({"terminal": "t1", "conversation": "c1", "cli": "claude", "reason": "exited", "exit_code": 3, "signal": null}));
    }

    /// A fake core account: `claude`, `copilot`, `codex` and `pi` on its `~/.local/bin`, Claude Code logged in when
    /// `$HOME/logged-in` exists (its status command answers as Claude Code 2.1.341 does), Copilot CLI by its
    /// configuration, Codex CLI by its `login status`, Pi when `$HOME/.pi/agent/auth.json` exists (its `--list-models`
    /// lists a row then), Grok Build when `$HOME/.grok/auth.json` exists. OpenCode is not installed.
    #[cfg(unix)]
    fn fake_account(root: &Path) -> (PathBuf, BTreeMap<String, String>) {
        use std::os::unix::fs::PermissionsExt;
        let home = root.join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let claude = r#"#!/bin/sh
if [ -e "$HOME/logged-in" ]; then echo '{"loggedIn": true, "authMethod": "claude.ai"}'
else echo '{"loggedIn": false, "authMethod": "none"}'; exit 1; fi
"#;
        let codex = r#"#!/bin/sh
if [ -e "$HOME/logged-in" ]; then echo 'Logged in using ChatGPT'
else echo 'Not logged in'; exit 1; fi
"#;
        let pi = r#"#!/bin/sh
echo "provider  model  context"
[ -L "$3/auth.json" ] && echo "anthropic  claude-fake  200K"
exit 0
"#;
        let grok = r#"#!/bin/sh
[ "$1" = models ] || { echo '{"status":"none","isAuthenticated":false}'; exit 0; }
if [ -e "$GROK_AUTH_PATH" ]; then echo 'You are logged in with grok.com.'
else echo 'You are not authenticated.'; fi
"#;
        for (name, body) in [("grok", grok), ("claude", claude), ("copilot", "#!/bin/sh\nexit 0\n"), ("codex", codex), ("pi", pi)] {
            std::fs::write(bin.join(name), body).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let vars: BTreeMap<String, String> = [("HOME", home.display().to_string()), ("PATH", bin.display().to_string())]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let env = probe_env(|k| vars.get(k).cloned());
        (home, env)
    }

    #[test]
    #[cfg(unix)]
    fn a_launch_of_a_cli_that_is_not_logged_in_is_refused_with_the_reason() {
        let t = tempfile::tempdir().unwrap();
        let (home, env) = fake_account(t.path());
        crate::rt::block_on(async {
            // Every CLI kind is probed; the fake account has every CLI but OpenCode and Antigravity CLI, which are left out here.
            let all = cli_states(env.clone()).await;
            assert_eq!(all.iter().map(|s| s.cli).collect::<Vec<_>>(), CliKind::ALL);
            let installed = |v: Vec<CliState>| v.into_iter().filter(|s| !matches!(s.cli, CliKind::OpenCode | CliKind::Antigravity)).collect::<Vec<_>>();
            let states = installed(all);
            let page: Vec<serde_json::Value> = states.iter().map(|s| serde_json::to_value(AgentCli::of(s)).unwrap()).collect();
            assert_eq!(page[0]["cli"], "claude");
            assert_eq!(page[0]["installed"], true);
            assert_eq!(page[0].get("unavailable"), Some(&serde_json::Value::Null));
            assert_eq!(page[0]["login"], "not_logged_in");
            assert_eq!(page[1]["login"], "not_logged_in");
            assert_eq!(page[1]["login_command"], "copilot login");
            assert_eq!((page[2]["cli"].as_str(), page[2]["login"].as_str()), (Some("codex"), Some("not_logged_in")));
            assert_eq!(page[2]["login_command"], "codex login --device-auth");
            assert_eq!(page[3]["cli"], "pi");
            assert_eq!(page[3]["login"], "not_logged_in");
            assert_eq!(page[3]["login_command"], "pi auth login");
            assert_eq!((page[4]["cli"].as_str(), page[4]["name"].as_str(), page[4]["login"].as_str()), (Some("grok"), Some("Grok Build"), Some("not_logged_in")));
            assert_eq!(page[4]["login_command"], "grok login --device-auth");
            for s in &states {
                let e = launchable(s).unwrap_err();
                assert_eq!(e.code, "agent_cli_not_logged_in");
                assert_eq!(e.data["command"], s.cli.as_str());
                assert_eq!(e.data["login_command"], s.login_command());
            }

            std::fs::write(home.join("logged-in"), "").unwrap();
            std::fs::create_dir_all(home.join(".pi/agent")).unwrap();
            std::fs::write(home.join(".pi/agent/auth.json"), "{}").unwrap();
            std::fs::create_dir_all(home.join(".grok")).unwrap();
            std::fs::write(home.join(".grok/auth.json"), "{}").unwrap();
            std::fs::create_dir_all(home.join(".copilot")).unwrap();
            std::fs::write(home.join(".copilot/config.json"), r#"{"loggedInUsers": [{"host": "https://github.com", "login": "fake-user"}]}"#)
                .unwrap();
            for s in installed(cli_states(env.clone()).await) {
                assert_eq!(launchable(&s).unwrap(), home.join(".local/bin").join(s.cli.as_str()));
                assert!(!serde_json::to_string(&AgentCli::of(&s)).unwrap().contains("fake-user"));
            }

            std::fs::remove_file(home.join(".local/bin/copilot")).unwrap();
            let s = one_cli_state(CliKind::Copilot, env.clone()).await.unwrap();
            let e = launchable(&s).unwrap_err();
            assert_eq!((e.code, e.data["outside_path"].clone()), ("agent_cli_missing", serde_json::Value::Null));
            assert_eq!(serde_json::to_value(AgentCli::of(&s)).unwrap()["login"], serde_json::Value::Null);
        });
    }

    /// Every CLI is read at the same time (each read here waits until all have begun), and the order stays.
    #[test]
    fn the_states_are_read_side_by_side_and_keep_their_order() {
        let begun = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read = move |c: CliKind| {
            begun.fetch_add(1, Ordering::SeqCst);
            let started = std::time::Instant::now();
            while begun.load(Ordering::SeqCst) < CliKind::ALL.len() && started.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            (c, begun.load(Ordering::SeqCst))
        };
        assert_eq!(crate::rt::block_on(each_cli(read)), CliKind::ALL.map(|c| (c, CliKind::ALL.len())));
    }

    #[test]
    fn a_state_that_could_not_be_read_does_not_refuse_the_launch() {
        let s = CliState {
            cli: CliKind::Claude,
            program: Some(PathBuf::from("/usr/bin/claude")),
            outside_path: None,
            login: Some(Login::Unknown),
            method: None,
            detail: Some("no answer".into()),
        };
        assert_eq!(launchable(&s).unwrap(), PathBuf::from("/usr/bin/claude"));
    }

    #[test]
    fn the_probe_gets_the_copilot_home_of_the_core() {
        let env = probe_env(|k| match k {
            "HOME" => Some("/home/u".into()),
            "COPILOT_HOME" => Some("/srv/copilot".into()),
            "CODEX_HOME" => Some("/srv/codex".into()),
            "CODEX_API_KEY" => Some("fake-key-not-real".into()),
            "SECRET_OF_THE_STARTER" => Some("x".into()),
            _ => None,
        });
        assert_eq!(env.get("COPILOT_HOME").map(String::as_str), Some("/srv/copilot"));
        assert_eq!(env.get("CODEX_HOME").map(String::as_str), Some("/srv/codex"));
        assert_eq!(env.get("CODEX_API_KEY").map(String::as_str), Some("fake-key-not-real"));
        assert!(!env.contains_key("SECRET_OF_THE_STARTER"));
    }

    /// The first prompt of an interactive launch: Pi's goes after `--`, so a prompt that looks like an option stays
    /// one value; its guard deadline does not wait for a prompt.
    #[test]
    fn the_first_prompt_of_each_cli_goes_in_its_own_form() {
        assert_eq!(first_prompt_args(CliKind::Claude, "say hi".into()), ["say hi"]);
        assert_eq!(first_prompt_args(CliKind::Copilot, "say hi".into()), ["-i", "say hi"]);
        assert_eq!(first_prompt_args(CliKind::Antigravity, "-x hello".into()), ["-i", "-x hello"]);
        assert_eq!(first_prompt_args(CliKind::Pi, "--help".into()), ["--", "--help"]);
        assert_eq!(first_prompt_args(CliKind::Grok, "login".into()), ["--", "login"]);
        assert!(!deadline_waits_for_prompt(CliKind::Grok, None));
        assert_eq!(first_prompt_args(CliKind::Codex, "say hi".into()), ["say hi"]);
        assert_eq!(first_prompt_args(CliKind::OpenCode, "say hi".into()), ["--prompt", "say hi"]);
        assert!(!deadline_waits_for_prompt(CliKind::Pi, None));
        assert!(!deadline_waits_for_prompt(CliKind::Pi, Some("")));
    }

    #[test]
    fn the_probe_gets_the_pi_agent_directory_of_the_core() {
        let env = probe_env(|k| (k == "PI_CODING_AGENT_DIR").then(|| "/srv/pi".into()));
        assert_eq!(env.get("PI_CODING_AGENT_DIR").map(String::as_str), Some("/srv/pi"));
        assert!(!probe_env(|_| None).contains_key("PI_CODING_AGENT_DIR"));
        // Grok Build's gateway goes with its key, to the status commands and to the agent's terminal.
        let vars = |k: &str| (k == "XAI_API_KEY" || k == "GROK_MODELS_BASE_URL" || k == "GROK_AUTH_PATH").then(|| "fake".to_string());
        assert!(["XAI_API_KEY", "GROK_MODELS_BASE_URL", "GROK_AUTH_PATH"].iter().all(|k| probe_env(vars).contains_key(*k)));
        let terminal = agent_env(vars, &BTreeMap::new());
        assert!(terminal.contains_key("GROK_MODELS_BASE_URL") && !terminal.contains_key("GROK_AUTH_PATH"), "the launch names the login file itself");
    }

    /// OpenCode without a connection is launched (free models only); the other CLIs are refused when not logged in.
    #[test]
    fn opencode_without_a_connection_is_launched_on_its_free_models() {
        let state = |cli| CliState {
            cli,
            program: Some(PathBuf::from("/fake/bin").join(cli.as_str())),
            outside_path: None,
            login: Some(Login::NotLoggedIn),
            method: None,
            detail: (cli == CliKind::OpenCode).then(|| partnerit_agents::cli_state::OPENCODE_FREE_ONLY.to_string()),
        };
        assert_eq!(launchable(&state(CliKind::OpenCode)).unwrap(), PathBuf::from("/fake/bin/opencode"));
        for cli in CliKind::ALL.into_iter().filter(|c| *c != CliKind::OpenCode) {
            assert_eq!(launchable(&state(cli)).unwrap_err().code, "agent_cli_not_logged_in", "{cli}");
        }
    }

    #[test]
    fn unknown_cli_names_are_refused() {
        assert_eq!(parse_cli("claude").unwrap(), CliKind::Claude);
        assert_eq!(parse_cli("opencode").unwrap(), CliKind::OpenCode);
        assert_eq!(cli_names(CliKind::OpenCode), ("opencode", "OpenCode"));
        assert_eq!(parse_cli("Claude").unwrap_err().code, "agent_cli_unknown");
        assert_eq!(parse_cli("codex").unwrap(), CliKind::Codex);
    }

    /// Every CLI has a name for the page, and the command is its executable.
    #[test]
    fn every_cli_has_a_command_and_a_name() {
        assert_eq!(cli_names(CliKind::Codex), ("codex", "Codex CLI"));
        for c in CliKind::ALL {
            let (command, name) = cli_names(c);
            assert_eq!(command, partnerit_agents::cli_state::command_name(c));
            assert!(!name.is_empty());
        }
    }
}
