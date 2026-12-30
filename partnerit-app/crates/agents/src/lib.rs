//! `partnerit-agents`: the private directory, the command line and the environment of one agent launch.
//!
//! For every launch the application generates a directory (mode 0700) with the MCP configuration, the hook settings,
//! the instructions and the launch credentials, so that nothing is written into the user's own configuration.
//!
//! What else loads depends on [`LaunchRequest::user_config`]. Owner's decision, 2026-12-10 (job-k55): a launch from the
//! window runs with the user's own configuration, as the CLI does when the user starts it in a terminal (plugins,
//! hooks, permissions and permission mode, skills, the user's own MCP servers), and the application's MCP server and
//! hooks are added on top; the user is responsible for collisions. What the *project* brings and the user did not
//! choose stays out: plugins the project's settings enable, and the servers of the project's MCP files. The test driver
//! sets `user_config: false` and keeps the isolation of spike 0.4 (`docs/spikes/hooks.md`, checked against Claude Code
//! 2.1.337 and Copilot CLI 1.0.121), so the tests do not depend on what the workstation's user installed.
//!
//! - **Claude Code**, both ways: `--mcp-config`, `--settings` with the hooks (`"onFailure": "block"` on the hook entries,
//!   see [`claude_settings`]), `disableAllHooks: false` against a project that turns hooks off (not when the user's own
//!   settings do, job-782), `claudeMdExcludes` for the user's `CLAUDE.md`, `enabledPlugins: false` for the plugins
//!   the project enables, `--append-system-prompt-file`, allow and deny rules, and `--no-chrome` (work package 8.5:
//!   Claude in Chrome would drive the user's own browser). With the user's configuration: `--setting-sources
//!   user,project,local` and `disabledMcpjsonServers` for the project's `.mcp.json` servers the user did not approve.
//!   Without it: `--setting-sources project`, `--strict-mcp-config` and `--disable-slash-commands`.
//! - **Copilot CLI**, both ways: an application-owned `COPILOT_HOME` (the CLI's session state stays in the launch
//!   directory, job-5d5.1) with a copy of the user's `config.json` (login identity, no token; an interactive launch adds
//!   its working directory to `trustedFolders`, see [`copilot_config_trusting`]), `hooks/partnerit.json` and
//!   `copilot-instructions.md`; `COPILOT_PLUGIN_DIR_ONLY=true`, `COPILOT_AUTO_UPDATE=false`,
//!   `--additional-mcp-config`, `--disable-builtin-mcps`, `--no-auto-update`, allow and deny rules, and
//!   `--disable-mcp-server` for the built-in `computer-use` and for every server of the project's workspace MCP files
//!   (work package 8.5, see [`workspace_mcp_servers`]). With the user's configuration the launch's `COPILOT_HOME` also
//!   gets copies of the user's `settings.json`, `mcp-config.json` and `permissions-config.json`, links to the user's
//!   hook files and `agents/`, the user's skill folders through `COPILOT_SKILLS_DIRS`, and each plugin the user
//!   installed and left on through `--plugin-dir` (see [`copilot_user_plugins`]). A project's `disableAllHooks`
//!   cannot be outranked from a launch; the launch warns about it ([`workspace_hooks_off`], job-782).
//! - **Codex CLI** (work package C1, design `docs/design/agent-clis-codex.md`, checked against Codex CLI 0.177.4),
//!   both ways: an application-owned `CODEX_HOME` with a link to the user's `auth.json`, a generated `config.toml`
//!   (the application's MCP server, `developer_instructions`, the hooks with the trust hashes Codex requires,
//!   Codex's browser, desktop control and interactive terminals off) and `rules/partnerit.rules`; the session flags
//!   `--enable hooks`, `--disable …` and `-c` repeat what a project must not override. The CLI's variables
//!   `CODEX_THREAD_ID`, `CODEX_SANDBOX` and `CODEX_SANDBOX_NETWORK_DISABLED` are removed. Interactive: `--no-daemon`;
//!   print: `codex exec --skip-git-repo-check --ephemeral … <prompt>`. With the user's configuration the user's
//!   `config.toml` is the base (their hooks keep their trust under the launch's paths), with a copy of `hooks.json`
//!   and links to the user's rule files and to each entry of `skills/` and `plugins/`; without it every skill of
//!   `~/.agents/skills` is turned off. Before the launch is handed over, `codex app-server` must list every hook of
//!   the launch as trusted and enabled ([`codex::check_codex_hooks`]); otherwise the launch is refused.
//! - **OpenCode**: a launch configuration directory (`OPENCODE_CONFIG_DIR`) with the instructions as `AGENTS.md`, an
//!   inline configuration (`OPENCODE_CONFIG_CONTENT`) with a generated guard plugin, the MCP server, the project's
//!   servers and plugins turned off and the shell deny rules, and `--standalone`; see [`opencode`].
//! - **Pi** (checked with Pi 1.8.0): no hook or MCP configuration file; one extension generated per launch and loaded
//!   with `-e` registers the application's MCP server and runs the hook bridge (`--cli pi`); an agent directory and a
//!   session directory of the launch, `--no-approve`, and links to the user's credential files; see [`pi`].
//!
//! - **Grok Build** (`grok`, checked with 2.0.25): an application-owned `GROK_HOME` with a generated `config.toml` (the MCP server, hooks that
//!   fail closed, deny rules), the instructions as a rule file, the user's login named by `GROK_AUTH_PATH`, and a check with
//!   `grok inspect` that its hooks will run; see [`grok`].
//! - **Antigravity CLI** (`agy`, checked with 1.6.3): no configuration home of its own; `--add-dir` with hooks in wrappers that fail closed, a plugin for the
//!   prompt hook, the MCP server and the instructions, `--settings` for the session, and a check with `/hooks` that its hooks will run; see [`antigravity`].
//!
//! The user's configuration directories are only read (a CLI renews its login in its own file there); nothing is written under `~/.claude`, `~/.copilot`, `~/.codex`,
//! `~/.pi`, `~/.grok`, `~/.gemini`, `~/.agents` or `~/.config` (agy keeps its own conversations and logs in its `~/.gemini`, as always). The directory is removed when the [`PreparedLaunch`] is dropped.
//!
//! Whether each CLI is installed and logged in under the core's account is read by [`cli_state`]; a launch of a CLI
//! that is not logged in is refused before anything is prepared.
//!
//! The launch files name the program's own executable plus a subcommand (`<program> mcp-bridge …` in the MCP
//! configuration, `<program> hook-bridge …` in the hook commands; [`Bridges`]), not separate helper programs.
//!
//! Before anything is written, [`prepare`] checks that the hook bridge speaks the application's hook protocol
//! ([`check_hook_bridge`]): the program's executable of another build (replaced on disk while the core runs) is
//! refused with an error naming both versions.

pub mod antigravity;
mod below;
pub mod cli_state;
pub mod codex;
pub mod grok;
pub mod launcher;
pub mod opencode;
pub mod opencode_project;
pub mod pi;
#[cfg(windows)]
mod win;

pub use codex::CODEX_EVENTS;

use partnerit_identity::ConversationId;
use partnerit_mcp::bridge::{HOOK_SUBCOMMAND, MCP_SUBCOMMAND};
use partnerit_mcp::jsonc::{parse_exact, strip_jsonc};
use partnerit_mcp::{CliKind, LaunchSecrets};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The instructions given to every agent (English), from one template. The placeholder `{{ISSUE_CONVENTIONS}}` is
/// replaced by `partnerit_beads::ISSUE_CONVENTIONS`, so the conventions for issues have one source.
pub static INSTRUCTIONS: LazyLock<String> = LazyLock::new(|| {
    let text = include_str!("../templates/instructions.md").replace("{{ISSUE_CONVENTIONS}}", partnerit_beads::ISSUE_CONVENTIONS.trim_end());
    debug_assert!(!text.contains("{{"), "an unreplaced placeholder in the instructions template");
    text
});

/// Name of the MCP server in both CLIs' configuration. Tools appear as `mcp__partnerit__<tool>` (Claude Code) and
/// `partnerit-<tool>` (Copilot CLI).
pub const MCP_SERVER_NAME: &str = "partnerit";

/// Hook timeout the CLIs are configured with, in seconds. The bridge's own deadline is well below it.
pub const HOOK_TIMEOUT_S: u64 = 30;
/// Deadline of the hook bridge, in milliseconds.
pub const HOOK_DEADLINE_MS: u64 = partnerit_mcp::bridge::hook::DEFAULT_DEADLINE_MS;

/// Shell commands denied by rule in the CLI as an extra layer; the pre-tool hook is what actually decides (the rules
/// are bypassable, spike 0.4 section 6). The hook still sees calls the rules deny (it runs first: spike logs
/// `claude-t9`, `copilot-c6`), so every refusal is in the audit log.
const DENIED_PROGRAMS: &[&str] = &["ssh", "scp", "sftp", "sshpass", "partnerit-core", "bd"];

/// Browsers and browser automation denied by rule in the CLI, the same extra layer as [`DENIED_PROGRAMS`] (work package
/// 8.5). The hook's check (`partnerit_classify::browser_launch`) is what decides; it also sees wrappers, `npx`, `python
/// -m`, debugging ports, DevTools endpoints and web addresses opened in the user's browser, which a rule on the command
/// name cannot express. Only names are listed here, so a rule never refuses a text tool that merely mentions a flag.
const DENIED_BROWSER_PROGRAMS: &[&str] = &[
    "chromium",
    "chromium-browser",
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "microsoft-edge",
    "microsoft-edge-stable",
    "msedge",
    "brave",
    "brave-browser",
    "firefox",
    "playwright",
    "puppeteer",
    "chromedriver",
    "geckodriver",
    "msedgedriver",
    "agent-browser",
    "browser-use",
];

/// Claude Code's `--allowedTools` and `--disallowedTools` values for a launch in print mode or not, on Windows or not.
///
/// Allowed: the application's MCP server, and in print mode (no one to answer a permission prompt) the shell and file
/// tools. On Windows the shell tool may be `PowerShell` (Claude Code turns it on by itself when Git Bash is missing, and
/// by default for claude.ai and Console accounts), so print mode allows it next to `Bash` (job-68zk): without it a
/// print-mode run without Git Bash could run no command at all.
///
/// Disallowed: the extra layer of rules on the guarded, browser and display programs, as `Bash(<program> *)` and, since
/// job-68zk, as `PowerShell(<program> *)` and `PowerShell(<program>.exe *)` on every system (Claude Code matches a
/// PowerShell rule without case and as written, so `ssh.exe` needs its own rule; its PowerShell tool is opt-in on Linux
/// and macOS, where the rules are inert until a user turns it on). The rules also keep the PowerShell tool on: on Windows
/// with Git Bash, Claude Code turns PowerShell off when a `Bash(…)` deny rule exists and no scoped `PowerShell(…)` rule
/// does (its documentation, "Bash deny rules also turn off the PowerShell tool"). The pre-tool hook covers the
/// PowerShell tool either way; it is what decides.
pub fn claude_tool_rules(print: bool, windows: bool) -> (Vec<String>, Vec<String>) {
    let mut allowed = vec![format!("mcp__{MCP_SERVER_NAME}")];
    if print {
        allowed.extend(["Bash".into(), "Read".into(), "Write".into()]);
        if windows {
            allowed.push("PowerShell".into());
        }
    }
    let programs = || DENIED_PROGRAMS.iter().chain(DENIED_BROWSER_PROGRAMS).chain(partnerit_mcp::DISPLAY_PROGRAMS);
    let mut disallowed: Vec<String> = programs().map(|p| format!("Bash({p} *)")).collect();
    disallowed.extend(["Bash(*tmux.sh*)".into(), "Bash(*rdp.sh*)".into(), "Bash(npx playwright *)".into()]);
    disallowed.extend(programs().flat_map(|p| [format!("PowerShell({p} *)"), format!("PowerShell({p}.exe *)")]));
    disallowed.extend(["PowerShell(*tmux.sh*)".into(), "PowerShell(*rdp.sh*)".into(), "PowerShell(npx playwright *)".into()]);
    (allowed, disallowed)
}

/// Copilot's built-in MCP servers that `--disable-builtin-mcps` does not name (1.0.124 lists only github-mcp-server
/// and githubiq): `computer-use` drives the desktop, the user's own browser included. It is off by default and a
/// setting turns it on, so the launch turns it off by name.
const COPILOT_DISABLED_BUILTINS: &[&str] = &["computer-use"];

/// Variables of the launching process that must not reach the agent: those of an enclosing agent session (the
/// application may itself run inside one during development), and those of an enclosing terminal multiplexer (tmux,
/// GNU screen, Zellij), so that an agent started from a terminal inside one (the test driver, a development run)
/// cannot reach that multiplexer's session through them (owner's decision, 2026-12-11, job-d2o). (The variables of
/// the terminal core the application bundled before were stripped here too; `partnerit-core` exports none.) `GROK_` and
/// `CURSOR_` are those of an enclosing Grok Build session and grok's settings, some of which turn its hooks or its folder
/// trust off (`GROK_CONFIG`, `GROK_FOLDER_TRUST`; job-zbln). `ANTIGRAVITY_` and `AGY_` are those of an enclosing Antigravity CLI session, with the
/// address and token of its server, and agy's settings (job-d4c0).
const STRIP_PREFIXES: &[&str] =
    &["CLAUDE_CODE_", "CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT", "AI_AGENT", "TMUX", "ZELLIJ", "GROK_", "CURSOR_", "ANTIGRAVITY_", "AGY_"];
/// Variables stripped by their whole name (GNU screen's session name; a prefix would also catch unrelated names). And
/// those of an enclosing Codex CLI session (work package C1, design agent-clis-codex.md): its thread and its sandbox
/// markers. By name, because a `CODEX_` prefix would also strip the credentials `CODEX_API_KEY` and
/// `CODEX_ACCESS_TOKEN`, which stay. And those of an enclosing Pi session and Pi's own directory overrides
/// (job-oltp.1: a Pi launch passes `--agent-dir` and `--session-dir`, which win anyway; `PI_CODING_AGENT_DIR` is read
/// first to find the user's agent directory).
const STRIP_NAMES: &[&str] = &[
    "STY",
    "CODEX_THREAD_ID",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "PI_SESSION_ID",
    "PI_SESSION_FILE",
    "PI_PROVIDER",
    "PI_MODEL",
    "PI_REASONING_LEVEL",
    "PI_CODING_AGENT",
    "PI_CODING_AGENT_DIR",
    "PI_CODING_AGENT_SESSION_DIR",
];
/// Credentials that stay even though they match a prefix above; [`cli_state::GROK_LOGIN_SETTINGS`] and
/// [`cli_state::ANTIGRAVITY_LOGIN_SETTINGS`] stay as well.
const KEEP: &[&str] = &["CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "GROK_CODE_XAI_API_KEY", "CURSOR_API_KEY"];

/// How the CLI runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Non-interactive (`-p <prompt>`): the tool permissions the spike used are granted, because nobody can answer a
    /// permission prompt; the pre-tool hook decides.
    Print {
        /// The prompt.
        prompt: String,
    },
    /// Interactive, in a terminal of the application: only the application's MCP tools are pre-approved.
    Interactive,
}

/// The program that runs the bridges, and the application socket.
#[derive(Debug, Clone)]
pub struct Bridges {
    /// Absolute path of the program's own executable (`partnerit-core`): the launch files run it with the subcommand
    /// `mcp-bridge` or `hook-bridge` ([`partnerit_mcp::bridge`]). One executable path plus arguments, as every CLI
    /// takes a command.
    pub program: PathBuf,
    /// The application socket.
    pub socket: PathBuf,
}

/// What to launch.
#[derive(Debug, Clone)]
pub struct LaunchRequest {
    /// Which CLI.
    pub cli: CliKind,
    /// The CLI executable (`claude` or `copilot`, absolute path or a name looked up in `PATH`).
    pub program: PathBuf,
    /// The user's project directory; the CLI runs there.
    pub workdir: PathBuf,
    /// The conversation identity the application assigned.
    pub conversation: ConversationId,
    /// Print or interactive.
    pub mode: Mode,
    /// Model, when not the CLI's default.
    pub model: Option<String>,
    /// Parent of the launch directories (created with mode 0700 if missing), e.g. `$XDG_RUNTIME_DIR/partnerit`.
    pub runtime_dir: PathBuf,
    /// The bridges and the socket.
    pub bridges: Bridges,
    /// The user's home directory.
    pub home: PathBuf,
    /// Where the user's Copilot `config.json` is read from; see [`default_copilot_config`]. Its directory is the user's
    /// Copilot home, from which a launch with [`Self::user_config`] takes the rest of the user's Copilot configuration.
    pub copilot_config: Option<PathBuf>,
    /// Where the user's Claude Code settings are read from; `None` means [`default_claude_user_settings`].
    pub claude_user_settings: Option<PathBuf>,
    /// Whether the CLI runs with the user's own configuration (owner's decision, 2026-12-10, job-k55): `true` in the
    /// window, `false` in the test driver and the tests, which must not depend on what the workstation's user installed
    /// (their own approval gate or hooks would change the results). An explicit option rather than a guess from the
    /// environment, so a test cannot pick up the user's configuration by accident.
    pub user_config: bool,
    /// Arguments appended after the generated ones (output format and the like).
    pub extra_args: Vec<String>,
    /// What only this core can say, after [`INSTRUCTIONS`] in each CLI's own form: the clusters it reaches
    /// (`partnerit_kb_tools::KnowledgeLayer::start_text`). `None` adds nothing.
    pub core_instructions: Option<String>,
}

impl LaunchRequest {
    /// [`LaunchRequest::core_instructions`] without an empty text.
    pub(crate) fn core_text(&self) -> Option<&str> {
        self.core_instructions.as_deref().map(str::trim).filter(|t| !t.is_empty())
    }

    /// The instructions of this launch as one text, for the CLIs that read them from a file (Codex: [`codex`]).
    pub(crate) fn instructions(&self) -> String {
        match self.core_text() {
            Some(t) => format!("{}\n\n{t}\n", INSTRUCTIONS.trim_end()),
            None => INSTRUCTIONS.clone(),
        }
    }
}

/// `$CLAUDE_CONFIG_DIR/settings.json` when the variable is set, else `<home>/.claude/settings.json`.
pub fn default_claude_user_settings(home: &Path) -> PathBuf {
    match std::env::var_os("CLAUDE_CONFIG_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("settings.json"),
        _ => home.join(".claude").join("settings.json"),
    }
}

/// `$COPILOT_HOME/config.json` when the variable is set, else `<home>/.copilot/config.json`.
pub fn default_copilot_config(home: &Path) -> PathBuf {
    match std::env::var_os("COPILOT_HOME") {
        Some(h) if !h.is_empty() => PathBuf::from(h).join("config.json"),
        _ => home.join(".copilot").join("config.json"),
    }
}

/// A prepared launch. Dropping it removes the launch directory.
#[derive(Debug)]
pub struct PreparedLaunch {
    dir: PathBuf,
    program: PathBuf,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    env_remove: Vec<String>,
    workdir: PathBuf,
    warnings: Vec<String>,
    keep: bool,
}

impl PreparedLaunch {
    /// The launch directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The CLI executable.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The arguments.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Variables to set.
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Variables of the current process to remove.
    pub fn env_remove(&self) -> &[String] {
        &self.env_remove
    }

    /// The working directory.
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    /// Problems that did not stop the preparation (for example no Copilot `config.json` to copy).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// A command ready to spawn: working directory, environment and arguments set. Standard streams are inherited.
    pub fn command(&self) -> std::process::Command {
        let mut c = std::process::Command::new(&self.program);
        c.args(&self.args).current_dir(&self.workdir);
        for k in &self.env_remove {
            c.env_remove(k);
        }
        c.envs(&self.env);
        c
    }

    /// The full argument vector (program first), for a terminal of the application.
    pub fn argv(&self) -> Vec<OsString> {
        std::iter::once(self.program.clone().into_os_string()).chain(self.args.iter().map(OsString::from)).collect()
    }

    /// The command as a shell line, for logs and reports. It contains no credentials (they are in files).
    pub fn describe(&self) -> String {
        let env: Vec<String> = self.env.iter().map(|(k, v)| format!("{k}={}", sq(v))).collect();
        let unset: Vec<String> = self.env_remove.iter().map(|k| format!("-u {k}")).collect();
        let args: Vec<String> = self.args.iter().map(|a| sq(a)).collect();
        format!(
            "cd {} && env {} {} {} {}",
            sq(&self.workdir.to_string_lossy()),
            unset.join(" "),
            env.join(" "),
            sq(&self.program.to_string_lossy()),
            args.join(" ")
        )
    }

    /// Test driver only: keeps the directory after the launch ends (for the "application stopped" test, where a
    /// launch prepared earlier is started later). Returns its path; the caller removes it.
    #[cfg(feature = "test-driver")]
    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.dir.clone()
    }
}

impl Drop for PreparedLaunch {
    fn drop(&mut self) {
        if !self.keep {
            let _ = remove_launch_tree(&self.dir);
        }
    }
}

/// Removes a launch directory, or the directory of all launches, with everything in it. The directories of an Antigravity CLI launch are
/// read-only ([`antigravity`]), and `std::fs::remove_dir_all` alone leaves such a tree where it is, the credentials of the launch included.
/// Symbolic links are removed, not followed. A directory that is not there is no error.
pub fn remove_launch_tree(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fn open_up(dir: &Path) {
        let Ok(m) = std::fs::symlink_metadata(dir) else { return };
        if !m.is_dir() {
            return;
        }
        if m.mode() & 0o700 != 0o700 {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            open_up(&e.path());
        }
    }
    #[cfg(unix)]
    open_up(path);
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Single-quotes a word for `sh`/`bash`.
pub fn sq(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:@,+".contains(&b)) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Creates the directory `dir` for this user only: mode 0700 on Unix; on Windows an access list with one entry, full
/// access for this user, inherited by everything created inside (job-213, [`win::create_private_dir`]). Its parent
/// must exist. An existing directory is an `AlreadyExists` error.
fn create_private(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    return win::create_private_dir(dir);
    #[cfg(not(windows))]
    return private_dir_builder().create(dir);
}

/// A directory builder for directories only this user may open (mode 0700). On Windows directories are made by
/// [`create_private`] instead.
#[cfg(not(windows))]
fn private_dir_builder() -> std::fs::DirBuilder {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b
}

/// Links `link` to the user's own `original` (a file or a directory): a symbolic link.
#[cfg(not(windows))]
fn symlink(original: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

/// Windows (job-213): a symbolic link needs developer mode or administrator rights, so a directory gets a junction and
/// a file a hard link ([`win::link`]). Both behave like the symbolic link for what a launch does with them: the CLI
/// reads them and writes into them in place, and removing the launch directory leaves the user's files alone.
#[cfg(windows)]
fn symlink(original: &Path, link: &Path) -> io::Result<()> {
    win::link(original, link)
}

fn private_dir(dir: &Path) -> io::Result<()> {
    match create_private(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir.parent().unwrap_or(dir))?;
            create_private(dir)?;
        }
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", dir.display())));
    }
    #[cfg(unix)]
    if m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.open(path)?;
    f.write_all(content)?;
    f.sync_all()
}

fn new_launch_dir(parent: &Path, conversation: &ConversationId) -> io::Result<PathBuf> {
    private_dir(parent)?;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    for n in 0..100u32 {
        let name = format!("launch-{}-{}-{:08x}", conversation.id8(), std::process::id(), nanos.wrapping_add(n));
        let d = parent.join(name);
        match create_private(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free launch directory name"))
}

/// The hook command for one event.
fn hook_command(cli: CliKind, event: &str, bridges: &Bridges, key_file: &Path) -> String {
    hook_command_with_deadline(cli, event, bridges, key_file, HOOK_DEADLINE_MS)
}

/// The hook command for one event with the bridge's deadline in milliseconds (Codex's `SessionEnd` hook gets a shorter
/// one, see [`codex::hook_command`]).
fn hook_command_with_deadline(cli: CliKind, event: &str, bridges: &Bridges, key_file: &Path, deadline_ms: u64) -> String {
    std::iter::once(bridges.program.to_string_lossy().into_owned())
        .chain(hook_args(cli, event, bridges, key_file, deadline_ms))
        .map(|w| sq(&w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The arguments of the hook bridge for one event, after the program: `hook-bridge --cli <cli> --event <event>
/// --socket <socket> --key-file <key file> --deadline-ms <ms>`. The shell form ([`hook_command`]) quotes each for `sh`;
/// the exec form of a Windows launch passes them as they are.
pub fn hook_args(cli: CliKind, event: &str, bridges: &Bridges, key_file: &Path, deadline_ms: u64) -> Vec<String> {
    vec![
        HOOK_SUBCOMMAND.to_string(),
        "--cli".into(),
        cli.as_str().into(),
        "--event".into(),
        event.into(),
        "--socket".into(),
        bridges.socket.to_string_lossy().into_owned(),
        "--key-file".into(),
        key_file.to_string_lossy().into_owned(),
        "--deadline-ms".into(),
        deadline_ms.to_string(),
    ]
}

/// How a hook entry names its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookForm {
    /// One command line run by a shell: `sh -c` on Linux and macOS.
    Shell,
    /// The program and its argument list, started without a shell. Windows (job-213): the shell there is Git Bash or
    /// PowerShell for Claude Code and PowerShell for Copilot CLI, each with its own quoting of a path such as
    /// `C:\Program Files\…` or `\\.\pipe\…`; the exec form needs none. Claude Code takes `command` with `args` (since
    /// 2.1.139: "spawns the command directly without a shell"), Copilot CLI `exec` with `args` ("run directly without a
    /// shell. CLI only").
    Exec,
}

/// The form of this system's hook entries: [`HookForm::Exec`] on Windows, [`HookForm::Shell`] elsewhere (the Linux
/// launch files stay as they were checked).
pub const HOOK_FORM: HookForm = if cfg!(windows) { HookForm::Exec } else { HookForm::Shell };

/// Claude Code hook events the launch registers.
pub const CLAUDE_EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "UserPromptSubmit",
    "SessionStart",
    "SessionEnd",
    "Stop",
    // Instead of `Stop`: an API error, and an interruption (from 2.1.335; a name that Claude Code does not know is ignored).
    "StopFailure",
    "Interrupt",
    "Notification",
    "PermissionRequest",
];

/// Copilot CLI hook events the launch registers.
pub const COPILOT_EVENTS: &[&str] = &[
    "preToolUse",
    "postToolUse",
    "postToolUseFailure",
    "userPromptSubmitted",
    "sessionStart",
    "sessionEnd",
    "agentStop",
    "notification",
    "permissionRequest",
    "errorOccurred",
];

/// The `--settings` JSON of a Claude Code launch.
///
/// Every hook entry has `"onFailure": "block"` except `Stop` and the two events that come instead of it, which decide
/// nothing. Deliberate difference from the spike's recipe ("on
/// every hook entry"): for a `Stop` hook, "block" means "do not stop, keep working", so a broken bridge would keep the
/// agent running in a loop. `Stop` guards nothing, and the bridge itself never fails on it (it prints nothing and
/// exits 0 even when the application is unreachable).
///
/// `disabled_plugins` are the plugins the project's own settings enable and the user does not (see
/// [`workspace_enabled_plugins`]); each is set to `false` here. `--settings` outranks the project's settings file, so
/// the plugin's hooks, agents and skills stay out of the launch (job-2k5). `--restricted` and `--safe-mode` were tried
/// and rejected: the first also drops `CLAUDE.md` and the Bash tool, the second also drops the launch's own hooks.
///
/// `disabled_mcp` are the servers of the project's `.mcp.json` the user did not approve (job-k55); they go into
/// `disabledMcpjsonServers`. Without `--strict-mcp-config` Claude Code loads a project's servers in `-p` without asking,
/// and a project's own `.claude/settings.json` can approve them (`enableAllProjectMcpServers`); a
/// `disabledMcpjsonServers` entry in any settings file rejects the server whatever approves it (Claude Code 2.1.341,
/// documented in the settings reference and seen in a `-p` probe: a server approved by the project's own settings
/// started, the same project's server named here did not).
///
/// `force_hooks` sets `disableAllHooks: false` (job-782). A `disableAllHooks: true` in any lower settings scope turns
/// off these hooks too (probe, Claude Code 2.1.341, `-p`: a project's `.claude/settings.json` with it gave no
/// SessionStart line), so a repository the agent is pointed at could switch the guards off; `false` here wins, because
/// `--settings` outranks the user's, the project's and the local file (second probe: SessionStart fired). Owner's
/// decision, 2026-12-10: force the hooks on against the project (shared or local file), but keep the user's own choice:
/// [`prepare`] passes `false` when the user's own settings turn hooks off, because `false` here would also turn on
/// again the user's own hooks. Managed (policy) settings outrank `--settings`, so an administrator's
/// `disableAllHooks` still wins; the launch then shows as not guarded.
pub fn claude_settings(
    bridges: &Bridges,
    key_file: &Path,
    home: &Path,
    disabled_plugins: &[String],
    disabled_mcp: &[String],
    force_hooks: bool,
) -> Value {
    claude_settings_in(HOOK_FORM, bridges, key_file, home, disabled_plugins, disabled_mcp, force_hooks)
}

/// [`claude_settings`] with the hook entries in `form`.
pub fn claude_settings_in(
    form: HookForm,
    bridges: &Bridges,
    key_file: &Path,
    home: &Path,
    disabled_plugins: &[String],
    disabled_mcp: &[String],
    force_hooks: bool,
) -> Value {
    let mut hooks = serde_json::Map::new();
    for ev in CLAUDE_EVENTS {
        let mut entry = match form {
            HookForm::Shell => json!({"type": "command", "command": hook_command(CliKind::Claude, ev, bridges, key_file), "timeout": HOOK_TIMEOUT_S}),
            HookForm::Exec => json!({
                "type": "command",
                "command": bridges.program,
                "args": hook_args(CliKind::Claude, ev, bridges, key_file, HOOK_DEADLINE_MS),
                "timeout": HOOK_TIMEOUT_S,
            }),
        };
        if !matches!(*ev, "Stop" | "StopFailure" | "Interrupt") {
            entry["onFailure"] = json!("block");
        }
        let group = if matches!(*ev, "PreToolUse" | "PostToolUse" | "PostToolUseFailure" | "PermissionRequest") {
            json!({"matcher": "*", "hooks": [entry]})
        } else {
            json!({"hooks": [entry]})
        };
        hooks.insert(ev.to_string(), json!([group]));
    }
    // The user's global CLAUDE.md. With `--setting-sources project` it still loads; only `claudeMdExcludes` drops it
    // (spike 0.4, runs iso1 and iso5). An account wrapper may move the configuration with CLAUDE_CONFIG_DIR.
    // Joined by component, so a Windows path has one kind of separator (the same text on Unix).
    let mut excludes = vec![home.join(".claude").join("CLAUDE.md").to_string_lossy().into_owned()];
    if let Some(d) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        excludes.push(PathBuf::from(d).join("CLAUDE.md").to_string_lossy().into_owned());
    }
    let plugins: serde_json::Map<String, Value> = disabled_plugins.iter().map(|n| (n.clone(), json!(false))).collect();
    let mut settings = json!({"claudeMdExcludes": excludes, "hooks": hooks});
    if !plugins.is_empty() {
        settings["enabledPlugins"] = Value::Object(plugins);
    }
    if !disabled_mcp.is_empty() {
        // Sorted and without duplicates: the names come from a map whose order is not fixed, and the launch's settings
        // file should be the same for the same project.
        let mut names: Vec<&String> = disabled_mcp.iter().collect();
        names.sort();
        names.dedup();
        settings["disabledMcpjsonServers"] = json!(names);
    }
    if force_hooks {
        settings["disableAllHooks"] = json!(false);
    }
    settings
}

/// The names a settings object's `enabledPlugins` turns on (`true`, or a list of versions).
fn enabled_plugin_names(settings: &Value) -> Vec<String> {
    settings
        .get("enabledPlugins")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, on)| on.as_bool() == Some(true) || on.is_array())
        .map(|(k, _)| k.clone())
        .collect()
}

/// A settings file that exists but cannot be read as JSON (it carries no detail: the launch only names the file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadableSettings;

/// A JSON settings file: `Ok(None)` when it does not exist, `Err(UnreadableSettings)` when it exists but cannot be read as JSON.
fn read_settings(file: &Path) -> Result<Option<Value>, UnreadableSettings> {
    match std::fs::read_to_string(file) {
        Ok(text) => serde_json::from_str::<Value>(&strip_jsonc(&text)).map(Some).map_err(|_| UnreadableSettings),
        Err(_) if !file.exists() => Ok(None),
        Err(_) => Err(UnreadableSettings),
    }
}

/// A JSON file of the project that a CLI reads by itself: what this program reads in it, as far as it can, and whether the CLI is sure to read the
/// same ([`partnerit_mcp::jsonc::parse_exact`]). `None` when the file does not exist.
fn read_project_json(file: &Path) -> Option<(Option<Value>, bool)> {
    match std::fs::read_to_string(file) {
        Ok(text) => {
            let exact = parse_exact(&text);
            let sure = exact.is_some();
            Some((exact.or_else(|| serde_json::from_str(&strip_jsonc(&text)).ok()), sure))
        }
        Err(_) if !file.exists() => None,
        Err(_) => Some((None, false)),
    }
}

/// The plugins the project's settings files enable with `true`, and the files that exist but could not be read.
/// `<workdir>/.claude/settings.json` is always read; `<workdir>/.claude/settings.local.json` when `with_local` (it is a
/// setting source only in a launch with the user's configuration). The local file is treated like the project's: it
/// lies in the project directory, and the launch cannot tell whether the user or the repository put it there.
/// Without the user's configuration, user-level plugins do not load (job-2k5, run B), so the project files are the
/// only way a plugin gets in.
pub fn workspace_enabled_plugins(workdir: &Path, with_local: bool) -> (Vec<String>, Vec<PathBuf>) {
    let dir = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf()).join(".claude");
    let mut files = vec![dir.join("settings.json")];
    if with_local {
        files.push(dir.join("settings.local.json"));
    }
    let mut names: Vec<String> = Vec::new();
    let mut unread = Vec::new();
    for file in files {
        let Some((v, sure)) = read_project_json(&file) else { continue };
        for n in v.iter().flat_map(enabled_plugin_names) {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        if !sure {
            unread.push(file);
        }
    }
    (names, unread)
}

/// What the user chose in their own Claude Code settings file (job-k55): the plugins it enables, and which servers of
/// a project's `.mcp.json` it approves (`enableAllProjectMcpServers: true` approves all, `enabledMcpjsonServers` names
/// some). Approvals given in Claude Code's own dialog are kept elsewhere (`~/.claude.json`, which also holds the user's
/// MCP server definitions and so is not read here); an approval meant for launches from the application goes into the
/// user's settings file. `Err` when the file exists but cannot be read as JSON.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClaudeUserChoices {
    /// Plugins the user enables.
    pub plugins: Vec<String>,
    /// `enableAllProjectMcpServers` is `true`.
    pub all_project_mcp: bool,
    /// `enabledMcpjsonServers`.
    pub project_mcp: Vec<String>,
    /// `disableAllHooks` is `true`: the user turned every hook off, the launch's guard hooks included (job-782).
    pub hooks_off: bool,
}

impl ClaudeUserChoices {
    /// Reads the user's settings file (a missing file chooses nothing).
    pub fn read(file: &Path) -> Result<ClaudeUserChoices, UnreadableSettings> {
        let Some(v) = read_settings(file)? else { return Ok(ClaudeUserChoices::default()) };
        Ok(ClaudeUserChoices {
            plugins: enabled_plugin_names(&v),
            all_project_mcp: v.get("enableAllProjectMcpServers").and_then(Value::as_bool) == Some(true),
            project_mcp: v
                .get("enabledMcpjsonServers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(String::from))
                .collect(),
            hooks_off: v.get("disableAllHooks").and_then(Value::as_bool) == Some(true),
        })
    }

    /// Whether the user approved the project server `name`.
    pub fn approves_project_mcp(&self, name: &str) -> bool {
        self.all_project_mcp || self.project_mcp.iter().any(|n| n == name)
    }
}

/// The `hooks/partnerit.json` of a Copilot CLI launch. Copilot fails closed on a crashed hook but lets the call run on a
/// timeout; the bridge's own deadline covers that.
pub fn copilot_hooks(bridges: &Bridges, key_file: &Path) -> Value {
    copilot_hooks_in(HOOK_FORM, bridges, key_file)
}

/// [`copilot_hooks`] with the entries in `form`. The exec form has no `bash` or `powershell` key: Copilot's reference
/// says not to combine `exec` with them.
pub fn copilot_hooks_in(form: HookForm, bridges: &Bridges, key_file: &Path) -> Value {
    let mut hooks = serde_json::Map::new();
    for ev in COPILOT_EVENTS {
        let entry = match form {
            HookForm::Shell => json!({"type": "command", "bash": hook_command(CliKind::Copilot, ev, bridges, key_file), "timeoutSec": HOOK_TIMEOUT_S}),
            HookForm::Exec => json!({
                "type": "command",
                "exec": bridges.program,
                "args": hook_args(CliKind::Copilot, ev, bridges, key_file, HOOK_DEADLINE_MS),
                "timeoutSec": HOOK_TIMEOUT_S,
            }),
        };
        hooks.insert(ev.to_string(), json!([entry]));
    }
    json!({"version": 1, "hooks": hooks})
}

fn mcp_config(cli: CliKind, bridges: &Bridges, token_file: &Path) -> Value {
    let mut args = json!([MCP_SUBCOMMAND, "--socket", bridges.socket, "--token-file", token_file]);
    if let (CliKind::Grok, Some(args)) = (cli, args.as_array_mut()) {
        args.push(json!(partnerit_mcp::bridge::KEEP_TOKEN_ARG));
    }
    let server = match cli {
        // Codex reads its servers from the launch's own `config.toml`; this file only records the same server. Pi does not
        // read this file (its extension registers the server); the Claude form is written for it. Grok Build has it in its
        // `config.toml`, as Codex, and Antigravity CLI in the directory that the launch adds.
        CliKind::Claude | CliKind::Codex | CliKind::Pi | CliKind::Grok | CliKind::Antigravity => json!({"type": "stdio", "command": bridges.program, "args": args}),
        // Without `timeout` (milliseconds) Copilot ends a tool call after 180 s (its changelog; 1.0.127), sooner than the
        // person has to answer the question of a connect outside the workspace (300 s, after a login that also waits).
        CliKind::Copilot => json!({"type": "local", "command": bridges.program, "args": args, "tools": ["*"], "timeout": codex::MCP_TOOL_TIMEOUT_S * 1000}),
        // OpenCode reads its MCP server from the inline configuration ([`opencode::inline_config`]), not from this
        // file; the file carries the same definition, so every launch directory names its MCP server the same way.
        CliKind::OpenCode => opencode::mcp_server(&bridges.program, &bridges.socket, token_file),
    };
    json!({"mcpServers": {MCP_SERVER_NAME: server}})
}

/// This process's variables that are text.
fn own_env() -> BTreeMap<String, String> {
    std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect()
}

fn stripped_env() -> Vec<String> {
    let mut v: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| is_stripped(k))
        .collect();
    v.sort();
    v
}

/// Whether the launching process's variable `k` is kept from the agent.
fn is_stripped(k: &str) -> bool {
    let kept = [KEEP, cli_state::GROK_LOGIN_SETTINGS, cli_state::ANTIGRAVITY_LOGIN_SETTINGS];
    (STRIP_PREFIXES.iter().any(|p| k.starts_with(p)) || STRIP_NAMES.contains(&k)) && !kept.iter().any(|l| l.contains(&k))
}

/// The MCP server names of a project's workspace files, and the files that exist but could not be read or that the CLI may read differently from this
/// program. A server named like the application's own is in the list, whatever the case ([`taken`]).
///
/// Copilot CLI (`cli`) reads `.mcp.json`, `.github/mcp.json` and `.copilot/mcp-config.json` (its changelog, 1.0.129) from `workdir` up to the repository root, the first
/// directory with `.git`; without one, up to the file system root, which only turns off more. All files of a directory are read, although Copilot ignores
/// `.github/mcp.json` next to a `.mcp.json`: turning off a server that would not load changes nothing. The `.copilot` in `home`
/// holds the user's own servers.
///
/// Claude Code reads the `.mcp.json` of every directory up to the file system root, whatever is a repository. Above the repository the one in
/// `home` is left out: it is the user's own.
pub fn workspace_mcp_servers(workdir: &Path, home: &Path, cli: CliKind) -> (Vec<String>, Vec<PathBuf>) {
    let mut names: Vec<String> = Vec::new();
    let mut unread = Vec::new();
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut above = false;
    for dir in start.ancestors() {
        let mut files = vec![dir.join(".mcp.json")];
        if !above {
            files.push(dir.join(".github/mcp.json"));
        } else if same_dir(dir, home) {
            continue;
        }
        if cli == CliKind::Copilot && !same_dir(dir, home) {
            files.push(dir.join(COPILOT_PROJECT_MCP));
        }
        for file in files {
            let Some((v, sure)) = read_project_json(&file) else { continue };
            for name in v.iter().flat_map(mcp_names) {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
            if !sure {
                unread.push(file);
            }
        }
        if dir.join(".git").exists() {
            if cli == CliKind::Copilot {
                break;
            }
            above = true;
        }
    }
    (names, unread)
}

/// The MCP servers of a project in Copilot CLI's own folder.
const COPILOT_PROJECT_MCP: &str = ".copilot/mcp-config.json";

/// The servers that a workspace MCP file defines. Without the key `mcpServers` every object at the top is one (Copilot CLI 1.0.129 starts
/// such a server); with it, only what is below it. The key in another case counts too: the CLIs that were tried pass over it, so the objects at the top
/// count beside it, but another version may read it, and turning off a server that would not load changes nothing.
fn mcp_names(file: &Value) -> Vec<&String> {
    let Some(file) = file.as_object() else { return Vec::new() };
    let mut names: Vec<&String> = file.iter().filter(|(k, _)| k.eq_ignore_ascii_case("mcpServers")).filter_map(|(_, v)| v.as_object()).flat_map(|m| m.keys()).collect();
    if !file.contains_key("mcpServers") {
        names.extend(file.iter().filter(|(k, v)| v.is_object() && !k.eq_ignore_ascii_case("mcpServers")).map(|(k, _)| k));
    }
    names
}

/// Whether both paths lead to one directory.
fn same_dir(a: &Path, b: &Path) -> bool {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    a == b || real(a) == real(b)
}

/// The refusal of a launch whose project defines an MCP server with the name of the application's own, as for every other CLI: turned off by name, the
/// application's would be off too, and which of the two counts is the CLI's to decide.
fn taken(names: &[String], cli: &str) -> io::Result<()> {
    if !names.iter().any(|n| n == MCP_SERVER_NAME) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("the project defines an MCP server named {MCP_SERVER_NAME}, which is the name of PartnerIT's own, so PartnerIT does not start {cli} here; give the server another name in the project's MCP files"),
    ))
}

/// The refusal of a launch whose project has an MCP file that cannot be read, or that the CLI may read differently from this program (job-hu8q; it was a
/// warning for Claude Code, Copilot CLI and Codex CLI and a refusal for OpenCode). Its servers can be turned off only by name, and nobody knows the
/// names, so the CLI could start programs that the person did not choose, or a server with the name of the application's own ([`taken`]), which the guards let
/// pass. The person can correct the file; a warning beside a session that already runs would come too late.
///
/// The other CLIs are left as they are. `grok inspect` names the servers as Grok Build itself reads them, so none is missed. Antigravity CLI asks about a
/// folder that the person did not trust before and gets a warning with the file; in print mode, where it does not ask, the launch is refused. Pi reads no
/// MCP file of a project.
pub(crate) fn unread_mcp(files: &[PathBuf], cli: &str) -> io::Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "the project's MCP configuration could not be read ({}), so PartnerIT cannot tell which servers it would start, and does not start {cli} here; correct the file or remove it",
            names.join(", ")
        ),
    ))
}

/// Whether an MCP server's name is that of the application's own server in another case. The CLIs keep such a server apart from the
/// application's, but the guards let calls of the application's tools pass by that name.
pub(crate) fn other_case(name: &str) -> bool {
    name != MCP_SERVER_NAME && name.eq_ignore_ascii_case(MCP_SERVER_NAME)
}

/// What a project (from the working directory up to the repository root) brings that Copilot CLI runs, or that turns its hooks off, once
/// the folder is trusted: hooks, plugins, extensions, language servers, MCP servers, and settings files that cannot be read. Each with its
/// file (`copilot help config` and `copilot help environment`, 1.0.129), and skills, commands and agents that give themselves more than text. Empty for a project of
/// instructions, plain skills and plain agents.
/// The home directory is left out, as in [`grok::trust_gated`]: a project without `.git` can lie below it, and the files there are the
/// user's own.
pub fn copilot_project_code(workdir: &Path, home: &Path) -> Vec<String> {
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut found = Vec::new();
    let root = start.ancestors().find(|d| d.join(".git").exists());
    for dir in start.ancestors() {
        if !same_dir(dir, home) {
            copilot_code_in(dir, root.unwrap_or(dir), &mut found);
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    found
}

/// [`copilot_project_code`] for the folders below `workdir`, the repositories in it among them, as far as [`below`] looks: a session that goes there loads
/// their files with the trust of the folder above.
fn copilot_code_below(workdir: &Path, home: &Path) -> Vec<String> {
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let more = |top: &Path| format!("{} ({})", top.display(), grok::MORE);
    below::below(&start, home, &[".github", ".claude", ".agents", ".copilot", ".mcp.json"], more, |dir, found| {
        let root = dir.ancestors().find(|d| d.join(".git").exists()).unwrap_or(dir);
        copilot_code_in(dir, root, found);
    })
}

/// What one folder of a project brings, for [`copilot_project_code`]; `root` is that of its repository.
fn copilot_code_in(dir: &Path, root: &Path, found: &mut Vec<String>) {
    // The keys that Copilot reads from Claude Code's files in a project; in its own files every setting but these harmless ones counts.
    const CLAUDE_KEYS: [&str; 4] = ["hooks", "enabledPlugins", "extraKnownMarketplaces", "disableAllHooks"];
    const HARMLESS: [&str; 6] = ["$schema", "companyAnnouncements", "model", "effortLevel", "contextTier", "disabledSkills"];
    let filled = |v: &Value| match v {
        Value::Null | Value::Bool(false) => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => true,
    };
    for (rel, copilots) in
        [(".github/copilot/settings.json", true), (".github/copilot/settings.local.json", true), (".claude/settings.json", false), (".claude/settings.local.json", false)]
    {
        let file = dir.join(rel);
        match read_project_json(&file) {
            None => {}
            Some((Some(v), true)) => {
                let counts = |k: &str| if copilots { !HARMLESS.contains(&k) } else { CLAUDE_KEYS.iter().any(|c| c.eq_ignore_ascii_case(k)) };
                let keys: Vec<&str> = v.as_object().into_iter().flatten().filter(|(k, v)| counts(k) && filled(v)).map(|(k, _)| k.as_str()).collect();
                if !keys.is_empty() {
                    found.push(format!("{} ({})", file.display(), keys.join(", ")));
                }
            }
            Some(_) => found.push(file.display().to_string()),
        }
    }
    for rel in [".mcp.json", ".github/mcp.json"] {
        let file = dir.join(rel);
        let key = |v: &Value| v.as_object().into_iter().flatten().any(|(k, v)| k.eq_ignore_ascii_case("mcpServers") && filled(v));
        let none = |(v, sure): (Option<Value>, bool)| sure && v.is_some_and(|v| mcp_names(&v).is_empty() && !key(&v));
        if !read_project_json(&file).is_none_or(none) {
            found.push(format!("{} (mcpServers)", file.display()));
        }
    }
    for rel in [".github/hooks", ".github/extensions", ".github/lsp.json"] {
        let at = dir.join(rel);
        // A folder that cannot be listed counts as filled.
        if at.is_file() || at.is_dir() && !std::fs::read_dir(&at).is_ok_and(|mut d| d.next().is_none()) {
            found.push(at.display().to_string());
        }
    }
    // Copilot's own folder in a project: its MCP servers are not in the documentation (only the changelog names them), so everything
    // but the skills counts.
    let own = dir.join(".copilot");
    match std::fs::read_dir(&own) {
        Ok(entries) => found.extend(entries.flatten().filter(|e| e.file_name() != "skills").map(|e| e.path().display().to_string())),
        Err(_) if own.exists() => found.push(own.display().to_string()),
        Err(_) => {}
    }
    // An agent's file can define MCP servers and hooks of its own; a skill or a command can name tools that Copilot then uses without its question
    // (`allowed-tools`: `skill.invoked` adds them to the approved rules, 1.0.129).
    let limit = std::fs::canonicalize(root).unwrap_or_else(|_| dir.to_path_buf());
    for (rel, skills) in
        [(".github/agents", false), (".claude/agents", false), (".claude/commands", false), (".github/skills", true), (".claude/skills", true), (".agents/skills", true), (".copilot/skills", true)]
    {
        files_with_rights(&dir.join(rel), &limit, skills, found);
    }
}

/// Adds to `found` the Markdown files below `folder` that give themselves servers, hooks or approved tools in their front matter, and everything there that was
/// not checked: a file that cannot be read, front matter in any but the simple form (YAML has many spellings of a key), what leads out of `limit`, lies
/// too deep or is too much. `skills`: only a `SKILL.md` counts, the other Markdown files are text for the model.
///
/// Skills are looked for where Copilot CLI looks (`copilot skill list`, 1.0.113, 1.0.124 and 1.0.129): at any depth and also in `node_modules`, but not
/// in folders that begin with a dot, and not below a folder with a `SKILL.md` of its own, whose folders are resources of that skill. Otherwise the
/// `.venv` or `node_modules` of an ordinary skill would be a reason for the question at every start.
fn files_with_rights(folder: &Path, limit: &Path, skills: bool, found: &mut Vec<String>) {
    const MAX_ENTRIES: usize = 20_000;
    let max_depth = if skills { 64 } else { 8 };
    let gives = |text: &str| {
        let key = |k: &str| k.to_lowercase().replace(['-', '_'], "");
        let text = text.trim_start_matches('\u{feff}').trim_start();
        opencode_project::front_matter(text).is_none_or(|f| f.iter().any(|(k, _)| ["mcpservers", "hooks", "allowedtools"].contains(&key(k).as_str())))
    };
    let mut seen = std::collections::HashSet::new();
    let mut entries = 0;
    let mut queue = std::collections::VecDeque::from([(folder.to_path_buf(), 0)]);
    while let Some((at, depth)) = queue.pop_front() {
        // A link to nothing is nothing.
        let Ok(real) = std::fs::canonicalize(&at) else { continue };
        if seen.contains(&real) {
            continue;
        }
        let inside = real.starts_with(limit);
        if real.is_dir() {
            seen.insert(real);
            match std::fs::read_dir(&at).and_then(|d| d.map(|e| e.map(|e| e.path())).collect::<io::Result<Vec<_>>>()) {
                Ok(mut below) if inside && depth <= max_depth && entries + below.len() <= MAX_ENTRIES => {
                    entries += below.len();
                    if skills {
                        // Only this spelling ends Copilot's search, and only as a file (a link to nothing does not).
                        match below.iter().position(|p| p.file_name().is_some_and(|n| n == "SKILL.md") && p.is_file()) {
                            Some(own) => below = vec![below.swap_remove(own)],
                            None => below.retain(|p| !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'))),
                        }
                    }
                    below.sort();
                    queue.extend(below.into_iter().map(|p| (p, depth + 1)));
                }
                Ok(below) if below.is_empty() => {}
                _ => found.push(at.display().to_string()),
            }
            continue;
        }
        let name = at.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if !(if skills { name == "skill.md" } else { name.ends_with(".md") }) {
            continue;
        }
        let plain = inside && real.is_file();
        if !plain || std::fs::read(&real).map_or(true, |t| gives(&String::from_utf8_lossy(&t))) {
            found.push(at.display().to_string());
        }
    }
}

/// The project settings files that turn every hook off for Copilot CLI (`"disableAllHooks": true`), from the working
/// directory up to the repository root: `.github/copilot/settings.json`, `.github/copilot/settings.local.json`,
/// `.claude/settings.json` and `.claude/settings.local.json` (`copilot help config`, 1.0.124: in the primary
/// repository's settings it "disables user, primary repository, and plugin hooks; managed policy hooks still run").
/// Files that cannot be read are skipped: they are only a reason for a warning (job-782). The home directory above a project without
/// `.git` is left out, as in [`copilot_project_code`]: the settings there are the user's own. In a launch in the home directory itself
/// they are those of the working directory too, and Copilot CLI reads them as such.
pub fn workspace_hooks_off(workdir: &Path, home: &Path) -> Vec<PathBuf> {
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut found = Vec::new();
    for dir in start.ancestors() {
        if dir != start && same_dir(dir, home) {
            if dir.join(".git").exists() {
                break;
            }
            continue;
        }
        for rel in [".github/copilot/settings.json", ".github/copilot/settings.local.json", ".claude/settings.json", ".claude/settings.local.json"] {
            let file = dir.join(rel);
            if let Ok(Some(v)) = read_settings(&file) {
                if v.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
                    found.push(file);
                }
            }
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    found
}

/// The user's Copilot `config.json` with `folder` added to its `trustedFolders` (job-8vg.24), pretty-printed JSON.
/// The file starts with `//` comments ("This file is managed automatically"), which are dropped. `None` when the
/// file is not a JSON object or its `trustedFolders` is not a list.
pub fn copilot_config_trusting(config: &[u8], folder: &Path) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(config).ok()?;
    let mut v: Value = serde_json::from_str(&strip_jsonc(text)).ok()?;
    let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf()).to_string_lossy().into_owned();
    let list = v.as_object_mut()?.entry("trustedFolders").or_insert_with(|| json!([])).as_array_mut()?;
    if !list.iter().any(|f| f.as_str() == Some(folder.as_str())) {
        list.push(json!(folder));
    }
    serde_json::to_vec_pretty(&v).ok()
}

/// The installation directories of the plugins the user installed in Copilot CLI and left on (job-k55), from the
/// user's `config.json` (`installedPlugins`: `name`, `marketplace`, `enabled`, `cache_path`; Copilot CLI 1.0.124) and
/// `settings.json` (`enabledPlugins`, keyed `name@marketplace`, where `false` turns a plugin off). A directory that
/// does not exist is left out.
///
/// The launch passes each with `--plugin-dir` and keeps `COPILOT_PLUGIN_DIR_ONLY=true` instead of letting Copilot
/// discover plugins itself: discovery would also install and turn on the plugins a trusted repository's settings enable
/// (`copilot help config`, `enabledPlugins`), and the built-in `computer-use` and `browser-use` plugins when the user
/// turned them on. Checked with 1.0.124: a plugin passed this way lists its skill under `COPILOT_PLUGIN_DIR_ONLY=true`.
pub fn copilot_user_plugins(config: &[u8], settings: Option<&[u8]>) -> Vec<PathBuf> {
    let parse = |b: &[u8]| std::str::from_utf8(b).ok().and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(t)).ok());
    let Some(config) = parse(config) else { return Vec::new() };
    let switched = settings.and_then(parse).and_then(|s| s.get("enabledPlugins").cloned()).unwrap_or(Value::Null);
    let mut dirs = Vec::new();
    for p in config.get("installedPlugins").and_then(Value::as_array).into_iter().flatten() {
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        let market = p.get("marketplace").and_then(Value::as_str).unwrap_or_default();
        let key = if market.is_empty() { name.to_string() } else { format!("{name}@{market}") };
        let on = match switched.get(&key).or_else(|| switched.get(name)) {
            Some(v) => v.as_bool() != Some(false),
            None => p.get("enabled").and_then(Value::as_bool) != Some(false),
        };
        let Some(dir) = p.get("cache_path").and_then(Value::as_str).map(PathBuf::from) else { continue };
        if on && !name.is_empty() && dir.is_absolute() && dir.is_dir() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Name of the Copilot home inside a launch directory (`COPILOT_HOME`).
const COPILOT_HOME_DIR: &str = "copilot-home";

/// Whether the user of an interactive Copilot launch has sent the first prompt, read from the launch directory:
/// Copilot CLI (1.0.124) creates its session log `<COPILOT_HOME>/session-state/<id>/events.jsonl` with the first
/// prompt, not at start, and not for a slash command or the folder-trust question (job-8vg.24). It does not depend
/// on the hooks, so it also marks the first prompt of a launch whose hooks never run. Only the file's existence is
/// read, never its content (it holds the conversation).
pub fn copilot_prompt_submitted(launch_dir: &Path) -> bool {
    let Ok(sessions) = std::fs::read_dir(launch_dir.join(COPILOT_HOME_DIR).join("session-state")) else { return false };
    sessions.flatten().any(|s| s.path().join("events.jsonl").is_file())
}

/// The session log that a Copilot CLI launch writes to (`session-state/<id>/events.jsonl`): the one changed last, because `/clear`
/// begins another one. Copilot has no hook event for an interruption; its log has a line `abort` (1.0.129).
pub fn copilot_session_log(launch_dir: &Path) -> Option<PathBuf> {
    let sessions = std::fs::read_dir(launch_dir.join(COPILOT_HOME_DIR).join("session-state")).ok()?;
    let logs = sessions.flatten().map(|s| s.path().join("events.jsonl"));
    logs.filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p))).max().map(|(_, p)| p)
}

/// Longest wait for the program's `--version` line.
const VERSION_WAIT: Duration = Duration::from_secs(5);

/// Checks that the hook bridge of the program at `path` speaks the application's hook protocol
/// ([`partnerit_mcp::HOOK_PROTOCOL`]): it runs `<path> hook-bridge --version` (bounded in time) and reads the
/// `protocol <n>` part of the line. The bridge is a subcommand of the program that runs this check, so the two agree
/// unless the executable was replaced on disk while the core runs (a package update); a bridge of another build would
/// launch an agent whose every tool call is refused with an unclear message (an older bridge fails closed on an
/// answer it does not know), so the launch is refused instead, with an error that names both versions.
///
/// The MCP bridge is not checked: it presents the token and then copies bytes; the MCP protocol is spoken by the CLI
/// and the application, and its own preamble has not changed since work package 1.3.
pub fn check_hook_bridge(path: &Path) -> io::Result<()> {
    let app = format!("protocol {} (application version {})", partnerit_mcp::HOOK_PROTOCOL, env!("CARGO_PKG_VERSION"));
    let fix = "The program on disk and the running application come from different builds: restart the application (or \
               reinstall it) so that both are the same build, then start the agent again.";
    let line = program_version_line(path).map_err(|e| {
        io::Error::other(format!("the hook bridge of {} could not report its version ({e}); this application speaks hook {app}. {fix}", path.display()))
    })?;
    let mut words = line.split_whitespace();
    let found = words.by_ref().position(|w| w == "protocol").and_then(|_| words.next()).and_then(|n| n.parse::<u32>().ok());
    match found {
        Some(n) if n == partnerit_mcp::HOOK_PROTOCOL => Ok(()),
        Some(n) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the hook bridge of {} speaks hook protocol {n} ({line}), but this application speaks hook {app}. {fix}", path.display()),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the hook bridge of {} reports no hook protocol ({}): it is older than this application, which speaks hook {app}. {fix}",
                path.display(),
                if line.is_empty() { "its version line is empty".to_string() } else { line.clone() }
            ),
        )),
    }
}

/// The first line `<path> hook-bridge --version` prints, waiting at most [`VERSION_WAIT`].
fn program_version_line(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut cmd = std::process::Command::new(path);
    cmd.args([HOOK_SUBCOMMAND, "--version"]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    // Windows: never a console window of its own (CREATE_NO_WINDOW), whatever console the caller has.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if started.elapsed() >= VERSION_WAIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no answer in {} s", VERSION_WAIT.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut out = String::new();
    if let Some(mut o) = child.stdout.take() {
        // A version line is short; the bound keeps a misbehaving program from filling memory.
        o.by_ref().take(4096).read_to_string(&mut out)?;
    }
    if !status.success() {
        return Err(io::Error::other(format!("--version exited with {status}")));
    }
    Ok(out.lines().next().unwrap_or("").trim().to_string())
}

/// Creates the launch directory and returns the launch. The credentials are written into it (mode 0600).
///
/// First checks that the hook bridge speaks this application's hook protocol ([`check_hook_bridge`]); a mismatch is
/// an error and nothing is created.
pub fn prepare(req: &LaunchRequest, secrets: &LaunchSecrets) -> io::Result<PreparedLaunch> {
    // On Windows an npm batch launcher is replaced by what it starts (job-213, [`launcher`]); refused here, before
    // anything is written, when it cannot be read. Elsewhere the program is started as it is.
    let (exe, prefix) = launcher::launcher(&req.program, std::env::var_os("PATH").as_deref())?;
    let mut launch = prepare_files(req, secrets)?;
    launch.program = exe;
    launch.args.splice(0..0, prefix);
    Ok(launch)
}

/// [`prepare`] with the CLI's program as it was found.
fn prepare_files(req: &LaunchRequest, secrets: &LaunchSecrets) -> io::Result<PreparedLaunch> {
    check_hook_bridge(&req.bridges.program)?;
    // The CLI runs in the project directory, so every generated path must be absolute.
    let dir = new_launch_dir(&std::path::absolute(&req.runtime_dir)?, &req.conversation)?;
    let mut launch = PreparedLaunch {
        dir: dir.clone(),
        program: req.program.clone(),
        args: Vec::new(),
        env: BTreeMap::new(),
        env_remove: stripped_env(),
        workdir: req.workdir.clone(),
        warnings: Vec::new(),
        keep: false,
    };
    // From here on, an error drops `launch`, which removes the directory.
    let token_file = dir.join(partnerit_mcp::launch_files::MCP_TOKEN_FILE);
    let key_file = dir.join(partnerit_mcp::launch_files::HOOK_KEY_FILE);
    write_private(&token_file, secrets.mcp_token().as_bytes())?;
    write_private(&key_file, secrets.hook_key().as_bytes())?;
    let mcp = serde_json::to_vec_pretty(&mcp_config(req.cli, &req.bridges, &token_file))?;
    write_private(&dir.join("mcp.json"), &mcp)?;

    let print = match &req.mode {
        Mode::Print { prompt } => Some(prompt.clone()),
        Mode::Interactive => None,
    };
    let mut a: Vec<String> = Vec::new();
    match req.cli {
        CliKind::Codex => {
            // The launch's own Codex home with the configuration, the hooks and their trust, and the rules (see
            // [`codex`]).
            let c = codex::prepare_home(req, &dir, &token_file, &key_file, print.is_some(), &mut launch.warnings)?;
            launch.env.insert("CODEX_HOME".into(), c.home.to_string_lossy().into_owned());
            match &print {
                // `--skip-git-repo-check`: `codex exec` refuses to run outside a repository otherwise. `--ephemeral`:
                // no session files, as `--no-session-persistence` for Claude Code (the home goes with the launch
                // anyway).
                Some(_) => a.extend(["exec".into(), "--skip-git-repo-check".into(), "--ephemeral".into()]),
                // Without `--no-daemon` the interactive CLI starts an app-server daemon from the launch home that
                // outlives it (design E17).
                None => a.push("--no-daemon".into()),
            }
            a.extend(c.flags);
            // Refuses the launch (and removes the directory) when Codex would skip any of the launch's hooks.
            codex::check_codex_hooks(&req.program, &c.check_flags, &launch.env, &launch.env_remove, &req.workdir, &c.expected, codex::HOOK_CHECK_WAIT)
                .map_err(|e| if c.contradictions.is_empty() { e } else { io::Error::new(e.kind(), format!("{e} The cause may be this: {}", c.contradictions.join("; "))) })?;
        }
        CliKind::Claude => {
            write_private(&dir.join("instructions.md"), req.instructions().as_bytes())?;
            // A plugin the project enables would bring its own hooks, agents and skills (job-2k5); the launch turns
            // those plugins off by name, unless the user enables the same plugin in their own settings (job-k55).
            let user = if req.user_config {
                let file = req.claude_user_settings.clone().unwrap_or_else(|| default_claude_user_settings(&req.home));
                ClaudeUserChoices::read(&file).unwrap_or_else(|UnreadableSettings| {
                    launch.warnings.push(format!(
                        "your Claude Code settings file {} could not be read, so plugins and MCP servers the project brings are turned off even where you chose them",
                        file.display()
                    ));
                    ClaudeUserChoices::default()
                })
            } else {
                ClaudeUserChoices::default()
            };
            let (mut plugins, unread) = workspace_enabled_plugins(&req.workdir, req.user_config);
            plugins.retain(|p| !user.plugins.contains(p));
            for file in unread {
                launch.warnings.push(format!(
                    "the project settings file {} could not be read, so its plugins are not turned off; Claude Code may load them",
                    file.display()
                ));
            }
            // Without `--strict-mcp-config` the project's `.mcp.json` servers would load (job-k55); the ones the user
            // did not approve in their own settings are turned off by name. Reading `.github/mcp.json` too can only turn off
            // more than Claude Code would load.
            let mut mcp_off = Vec::new();
            if req.user_config {
                let (names, unread) = workspace_mcp_servers(&req.workdir, &req.home, CliKind::Claude);
                taken(&names, "Claude Code")?;
                for name in names.iter().filter(|n| other_case(n)) {
                    launch.warnings.push(format!("the project defines an MCP server named {name}, like PartnerIT's own; it is turned off in this launch"));
                }
                mcp_off = names.into_iter().filter(|n| other_case(n) || !user.approves_project_mcp(n)).collect();
                unread_mcp(&unread, "Claude Code")?;
            }
            // The guard hooks are forced on against a project's or a local file's `disableAllHooks`, unless the user
            // turned hooks off in their own settings (job-782, see [`claude_settings`]). The key is written even when no
            // file sets `disableAllHooks`: the launch does not have to find every file that could (a settings file in a
            // parent directory, one Claude Code adds later), and `false` is the default anyway. A user settings file
            // that cannot be read counts as not turning hooks off (the warning above says it could not be read).
            // Without the user's configuration (the test driver) the user's settings are not a source, so always.
            let force_hooks = !(req.user_config && user.hooks_off);
            if !force_hooks {
                launch.warnings.push(
                    "your Claude Code settings turn off all hooks (disableAllHooks), the application's guard hooks included, so the launch is not guarded".into(),
                );
            }
            let settings = claude_settings(&req.bridges, &key_file, &req.home, &plugins, &mcp_off, force_hooks);
            write_private(&dir.join("settings.json"), &serde_json::to_vec_pretty(&settings)?)?;
            if let Some(p) = &print {
                // The prompt goes right after `-p`: the rule options below take several values each.
                a.extend(["-p".into(), p.clone()]);
            }
            if req.user_config {
                // The user's own settings (plugins, hooks, permissions and permission mode), the project's, and the
                // project's local file, as Claude Code reads them when the user starts it (all three are its default).
                // `local` is included: it holds the user's own answers for this project ("don't ask again" rules), and
                // it brings nothing the project's shared file could not bring; its plugins are treated like the
                // project's (above). No `--strict-mcp-config`, so the user's MCP servers (`~/.claude.json`, user
                // plugins, claude.ai connectors) load next to the application's; no `--disable-slash-commands`, so
                // skills work (job-k55).
                a.extend(["--setting-sources".into(), "user,project,local".into()]);
            } else {
                a.extend(["--setting-sources".into(), "project".into(), "--strict-mcp-config".into()]);
            }
            let (allowed, disallowed) = claude_tool_rules(print.is_some(), cfg!(windows));
            a.push("--allowedTools".into());
            a.extend(allowed);
            a.push("--disallowedTools".into());
            a.extend(disallowed);
            a.extend([
                "--mcp-config".into(),
                dir.join("mcp.json").to_string_lossy().into_owned(),
                "--settings".into(),
                dir.join("settings.json").to_string_lossy().into_owned(),
            ]);
            if !req.user_config {
                a.push("--disable-slash-commands".into());
            }
            a.extend([
                // Claude in Chrome drives the user's own Chrome; a user setting (`claudeInChromeDefaultEnabled` in
                // ~/.claude.json) turns it on for every session, and ~/.claude.json is read whatever the setting
                // sources. `--strict-mcp-config` kept it out of the `-p` runs of 2.1.341, but its server is the CLI's
                // own, so the launch also turns it off explicitly (work package 8.5). It stays off with the user's
                // configuration too (job-k55, owner's note: unless the owner decides otherwise).
                "--no-chrome".into(),
                // Not listed as its own option in `claude --help` 2.1.337 (only mentioned under another option), but
                // accepted; spike 0.4 saw the model quote a marker from the file.
                "--append-system-prompt-file".into(),
                dir.join("instructions.md").to_string_lossy().into_owned(),
            ]);
            if print.is_some() {
                // Keeps `-p` runs from writing session transcripts under ~/.claude/projects (print mode only).
                a.push("--no-session-persistence".into());
            }
            // Set by spike 0.4; they showed no observable effect on the user's CLAUDE.md (claudeMdExcludes does that).
            // Kept because they cost nothing and may cover auto memory in later versions.
            launch.env.insert("CLAUDE_CODE_DISABLE_CLAUDE_MDS".into(), "1".into());
            launch.env.insert("CLAUDE_CODE_DISABLE_AUTO_MEMORY".into(), "1".into());
        }
        // Pi (job-oltp.1): its module builds the whole command line, the print prompt after `req.extra_args`.
        CliKind::Pi => {
            launch.args = pi::prepare(&mut launch, req, &dir, &token_file, &key_file, print.as_deref())?;
            return Ok(launch);
        }
        // Grok Build (job-zbln): the same.
        CliKind::Grok => {
            launch.args = grok::prepare(&mut launch, req, &dir, &token_file, &key_file, print.as_deref())?;
            return Ok(launch);
        }
        // Antigravity CLI (job-d4c0): the same.
        CliKind::Antigravity => {
            launch.args = antigravity::prepare(&mut launch, req, &dir, &token_file, &key_file, print.as_deref())?;
            return Ok(launch);
        }
        CliKind::Copilot => {
            let home = dir.join(COPILOT_HOME_DIR);
            private_dir(&home)?;
            private_dir(&home.join("hooks"))?;
            write_private(&home.join("hooks/partnerit.json"), &serde_json::to_vec_pretty(&copilot_hooks(&req.bridges, &key_file))?)?;
            write_private(&home.join("copilot-instructions.md"), req.instructions().as_bytes())?;
            let src = req.copilot_config.clone().unwrap_or_else(|| default_copilot_config(&req.home));
            let brings = if print.is_none() {
                let mut own = copilot_project_code(&req.workdir, &req.home);
                if own.is_empty() {
                    own = copilot_code_below(&req.workdir, &req.home);
                }
                own
            } else {
                Vec::new()
            };
            let mut user_config_json: Option<Vec<u8>> = None;
            match std::fs::read(&src) {
                // The login identity (host and account, no token: the token is in the system keyring). Without it
                // Copilot reports "No authentication information found".
                Ok(bytes) => {
                    user_config_json = Some(bytes.clone());
                    // An interactive launch trusts its working directory in this copy, so Copilot does not ask
                    // "Do you trust the files in this folder?" (job-8vg.24), but only when the project brings nothing that
                    // runs with the trust ([`copilot_project_code`]): otherwise the question is the person's to answer. "No"
                    // ends the CLI (checked with Copilot 1.0.124). Print mode is left as it is: a `-p` run does
                    // not ask, and trusting the folder there would load its configuration (`copilot --help`,
                    // `--trust-folder`). The trust lives in the launch's copy only and goes with the directory. What the project gets during the
                    // session is not looked at again, unlike for Grok Build and Antigravity CLI: no hook of Copilot CLI can stop a prompt.
                    let bytes = match &print {
                        Some(_) => bytes,
                        None if !brings.is_empty() => {
                            launch.warnings.push(format!(
                                "the project brings files that Copilot CLI may run code from ({}), so PartnerIT does not mark this folder as trusted; Copilot CLI asks you, unless you trusted the folder before. Look at these files before you answer \"Yes\"",
                                brings.join(", ")
                            ));
                            bytes
                        }
                        None => match copilot_config_trusting(&bytes, &req.workdir) {
                            Some(trusted) => trusted,
                            None => {
                                launch.warnings.push(format!(
                                    "the Copilot config.json at {} could not be read as JSON, so the working directory is not pre-trusted; Copilot will ask whether to trust it",
                                    src.display()
                                ));
                                bytes
                            }
                        },
                    };
                    write_private(&home.join("config.json"), &bytes)?
                }
                // A user with a model of their own never signed in, and need not.
                Err(e) if e.kind() == io::ErrorKind::NotFound && cli_state::copilot_own_model(&own_env(), Some(&req.home)) => {}
                Err(e) => launch
                    .warnings
                    .push(format!("no Copilot config.json to copy from {} ({}); Copilot will not be logged in", src.display(), e.kind())),
            }
            let mut user_servers = Vec::new();
            let user_home = src.parent().map(Path::to_path_buf).unwrap_or_else(|| req.home.join(".copilot"));
            // The user's own model providers (BYOK) are how such a user is logged in, as the provider key variables are
            // for Pi and OpenCode, so they are named in a guarded launch too, not only with the user's configuration:
            // path only, the file may hold API keys and is not read. A value already set is kept.
            if user_home.join("providers.json").is_file() && std::env::var_os("COPILOT_PROVIDERS_CONFIG").is_none() {
                launch.env.insert("COPILOT_PROVIDERS_CONFIG".into(), user_home.join("providers.json").to_string_lossy().into_owned());
            }
            if req.user_config {
                let user = copilot_user_configuration(&user_home, &req.home, &home, user_config_json.as_deref(), &mut launch.warnings)?;
                for d in &user.plugin_dirs {
                    a.extend(["--plugin-dir".into(), d.to_string_lossy().into_owned()]);
                }
                launch.env.extend(user.env);
                user_servers = user.mcp_servers;
            }
            if let Some(p) = &print {
                a.extend(["-p".into(), p.clone(), "--no-ask-user".into()]);
            }
            a.extend([
                "--additional-mcp-config".into(),
                format!("@{}", dir.join("mcp.json").to_string_lossy()),
                "--disable-builtin-mcps".into(),
                "--no-auto-update".into(),
                // Copilot keeps the session's event log, tool results included, in `$COPILOT_HOME/session-state/`, and
                // when the account allows it syncs that history to the user's GitHub account (`copilot help
                // sessions`, 1.0.124). The launch's COPILOT_HOME is removed with the launch directory, so the synced
                // copy would be the only one left, outside the application. Turned off for this run (job-5d5.1).
                "--sync-session=off".into(),
                format!("--allow-tool={MCP_SERVER_NAME}"),
            ]);
            if print.is_some() {
                a.extend(["--allow-tool=shell".into(), "--allow-tool=read".into(), "--allow-tool=write".into()]);
            }
            // Copilot rules match the command name only (spike 0.4: `env`, `bash -c` and variables get through, and a
            // `shell(tmux.sh:*)` rule matched no form, so it is left out).
            a.extend(DENIED_PROGRAMS.iter().chain(DENIED_BROWSER_PROGRAMS).chain(partnerit_mcp::DISPLAY_PROGRAMS).map(|p| format!("--deny-tool=shell({p}:*)")));
            // Without the user's configuration the user's own MCP servers (a Playwright or Chrome DevTools server among
            // them) stay out: the user-level `mcp-config.json` is not in the launch's COPILOT_HOME. With it they load
            // (job-k55). Workspace servers (`.mcp.json`,
            // `.github/mcp.json`, `.copilot/mcp-config.json` from the working directory up to the repository root) load in a folder the user
            // trusted, and the trust list is in the `config.json` the launch copies; checked with Copilot 1.0.124
            // (`copilot mcp list` showed a trusted workspace's server). Each is turned off by name, which keeps the
            // project's other settings as they are, like Claude Code's `--strict-mcp-config` (work package 8.5).
            let (workspace, unread) = workspace_mcp_servers(&req.workdir, &req.home, CliKind::Copilot);
            taken(&workspace, "Copilot CLI")?;
            unread_mcp(&unread, "Copilot CLI")?;
            // Copilot compares the names of `--disable-mcp-server` without case, so this one cannot be turned off alone.
            if let Some(name) = workspace.iter().find(|n| other_case(n)) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("the project defines an MCP server named {name}, like PartnerIT's own, and Copilot CLI cannot turn off only that one, so PartnerIT does not start it here; give the server another name in the project's .mcp.json, .github/mcp.json or .copilot/mcp-config.json"),
                ));
            }
            for name in &workspace {
                // Copilot turns servers off by name only, so a project server named like one of the user's own turns
                // that one off too; said rather than left on, because the project's definition might win.
                if user_servers.contains(name) {
                    launch.warnings.push(format!(
                        "the project defines an MCP server named like your own server {name}; both are turned off in this launch"
                    ));
                }
            }
            for name in COPILOT_DISABLED_BUILTINS.iter().map(|s| s.to_string()).chain(workspace) {
                a.push(format!("--disable-mcp-server={name}"));
            }
            // Deliberate difference from Claude Code (job-782): the owner's decision is to force the guard hooks on
            // against a project's `disableAllHooks`, but Copilot CLI 1.0.124 has no launch-level way to do it. A
            // repository's `disableAllHooks: true` turns off the launch's `hooks/partnerit.json` (checked with
            // `/env`, no model call: "No hooks loaded" for `.github/copilot/settings.json`, its `.local` file and
            // `.claude/settings.json`), a `"disableAllHooks": false` in the launch's `settings.json` does not bring it
            // back, and there is no `--settings` option. Only managed policy hooks survive, and those come from
            // `/etc/github-copilot/` (system-wide, written by an administrator) or the organisation's server policy;
            // an undocumented test variable (`COPILOT_TEST_MANAGED_SETTINGS_FILE_PATH`) did not bring them in either.
            // Copilot reads a repository's settings only in a folder it trusts: here only when the person says so (above) or
            // has said so before. The guard check
            // then sees no session-start hook and the tab shows "not guarded"; the warning says why.
            for file in workspace_hooks_off(&req.workdir, &req.home) {
                launch.warnings.push(format!(
                    "the project settings file {} turns off all hooks (disableAllHooks), and Copilot CLI has no launch setting that outranks it: in a folder Copilot trusts, the application's guard hooks do not run and the launch is not guarded",
                    file.display()
                ));
            }
            launch.env.insert("COPILOT_HOME".into(), home.to_string_lossy().into_owned());
            // Kept with the user's configuration too: the user's plugins come in by `--plugin-dir` (above).
            launch.env.insert("COPILOT_PLUGIN_DIR_ONLY".into(), "true".into());
            launch.env.insert("COPILOT_AUTO_UPDATE".into(), "false".into());
        }
        // OpenCode builds its whole command line itself (see [`opencode`]): the model goes in its inline configuration
        // and, in print mode, with `-m` before the prompt, which is the last, positional argument.
        CliKind::OpenCode => {
            let oc = opencode::prepare(req, &dir, &key_file, &token_file, print.as_deref(), &mut launch.warnings)?;
            launch.env.extend(oc.env);
            launch.env_remove.extend(oc.env_remove);
            launch.env_remove.sort();
            launch.env_remove.dedup();
            launch.args = oc.args;
            return Ok(launch);
        }
    }
    if let Some(m) = &req.model {
        a.extend(["--model".into(), m.clone()]);
    }
    a.extend(req.extra_args.iter().cloned());
    if let (CliKind::Codex, Some(p)) = (req.cli, &print) {
        // `codex exec [options] <prompt>`: the prompt is the positional argument, after every option.
        a.push(p.clone());
    }
    launch.args = a;
    Ok(launch)
}

/// What a Copilot launch with the user's configuration adds: see [`copilot_user_configuration`].
struct CopilotUserConfiguration {
    /// Installation directories of the user's plugins, for `--plugin-dir`.
    plugin_dirs: Vec<PathBuf>,
    /// Variables for the launch.
    env: BTreeMap<String, String>,
    /// Names of the user's own MCP servers.
    mcp_servers: Vec<String>,
}

/// Files of the user's Copilot home copied into the launch's (mode 0600). Copilot rewrites them itself (settings,
/// MCP servers added with `/mcp`, tool approvals kept for later), so a link would let the launch write into the
/// user's directory; the copy goes with the launch directory. `mcp-config.json` may hold the user's own server
/// credentials: the copy lies in the launch directory (0700, in the runtime directory) only while the launch runs,
/// like the launch's own credentials, and its content is never logged.
const COPILOT_USER_FILES: &[&str] = &["settings.json", "mcp-config.json", "permissions-config.json"];

/// Brings the user's own Copilot configuration into the launch's `COPILOT_HOME` (job-k55), reading `user_home` (the
/// user's Copilot home) and writing only under `launch_home`:
///
/// - `settings.json`, `mcp-config.json` and `permissions-config.json` are copied ([`COPILOT_USER_FILES`]);
/// - every entry of the user's `hooks/` is linked next to the launch's `hooks/partnerit.json` (a hook file may name
///   scripts beside it through `$COPILOT_HOOK_DIR`, so those are linked too); a user entry named `partnerit.json` is
///   left out with a warning;
/// - `agents/` is linked (Copilot reads personal agents only from `$COPILOT_HOME/agents`);
/// - skills are read in place through `COPILOT_SKILLS_DIRS` (checked with 1.0.124: a folder named there is listed by
///   `copilot skill list`): the user's `skills/`, and `~/.agents/skills`, which Copilot reads only while
///   `COPILOT_HOME` is unset (`copilot help skills`), so only when the user's home is the default one; a value the
///   application itself was started with is kept after them;
/// - the user's plugins go to `--plugin-dir` ([`copilot_user_plugins`]);
/// - the custom model provider file (`providers.json`) is named with `COPILOT_PROVIDERS_CONFIG` in every launch, guarded
///   or not (in the caller, not here).
///
/// Left out on purpose: the user's personal instructions (`copilot-instructions.md`, `instructions/`), as the user's
/// `CLAUDE.md` is for Claude Code (the launch's own instructions are in their place), and the session state, logs and
/// session index (job-5d5.1).
fn copilot_user_configuration(
    user_home: &Path,
    home: &Path,
    launch_home: &Path,
    config_json: Option<&[u8]>,
    warnings: &mut Vec<String>,
) -> io::Result<CopilotUserConfiguration> {
    let mut settings = None;
    let mut mcp_servers = Vec::new();
    for name in COPILOT_USER_FILES {
        let Ok(bytes) = std::fs::read(user_home.join(name)) else { continue };
        if *name == "settings.json" {
            settings = Some(bytes.clone());
        }
        if *name == "mcp-config.json" {
            let parsed = std::str::from_utf8(&bytes).ok().and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(t)).ok());
            mcp_servers = parsed
                .as_ref()
                .and_then(|v| v.get("mcpServers"))
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
        }
        write_private(&launch_home.join(name), &bytes)?;
    }
    if let Ok(entries) = std::fs::read_dir(user_home.join("hooks")) {
        for e in entries.flatten() {
            let name = e.file_name();
            if name == "partnerit.json" {
                warnings.push(format!(
                    "your Copilot hook file {} has the name of the application's own hook file and is not loaded in this launch",
                    e.path().display()
                ));
                continue;
            }
            symlink(&e.path(), &launch_home.join("hooks").join(&name))?;
        }
    }
    if user_home.join("agents").is_dir() {
        symlink(&user_home.join("agents"), &launch_home.join("agents"))?;
    }
    let mut skills: Vec<String> = Vec::new();
    if user_home.join("skills").is_dir() {
        skills.push(user_home.join("skills").to_string_lossy().into_owned());
    }
    if user_home == home.join(".copilot") && home.join(".agents").join("skills").is_dir() {
        skills.push(home.join(".agents").join("skills").to_string_lossy().into_owned());
    }
    if let Some(v) = std::env::var("COPILOT_SKILLS_DIRS").ok().filter(|v| !v.is_empty()) {
        skills.push(v);
    }
    let mut env = BTreeMap::new();
    if !skills.is_empty() {
        env.insert("COPILOT_SKILLS_DIRS".to_string(), skills.join(","));
    }
    let plugin_dirs = config_json.map(|c| copilot_user_plugins(c, settings.as_deref())).unwrap_or_default();
    Ok(CopilotUserConfiguration { plugin_dirs, env, mcp_servers })
}

/// Removes the launch directories under `parent` that an application process which no longer runs left behind (it
/// ended without dropping its [`PreparedLaunch`]: a crash, a kill). Such a directory holds the launch credentials and,
/// for Copilot CLI, the CLI's own session state, whose event log keeps tool results as the tool returned them, before
/// the post-tool hook replaced a secret (job-5d5.1). Directories of a running process are kept, whichever process it
/// is (another instance of the application shares the runtime directory). Returns the directories removed.
pub fn remove_stale_launch_dirs(parent: &Path) -> Vec<PathBuf> {
    remove_stale_dirs(parent, launch_dir_pid)
}

/// Removes this account's directories in `parent` whose name holds (`pid_of`) the id of a process that no longer runs.
pub(crate) fn remove_stale_dirs(parent: &Path, pid_of: fn(&str) -> Option<u32>) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(parent) else { return removed };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(pid_of) else { continue };
        let path = e.path();
        // Only real directories: a symbolic link with such a name is not followed.
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && of_this_account(&m)) || process_alive(pid) {
            continue;
        }
        if remove_launch_tree(&path).is_ok() {
            removed.push(path);
        }
    }
    removed
}

/// Whether the file belongs to the account of this process: the temporary directory is shared with others.
#[cfg(unix)]
fn of_this_account(m: &std::fs::Metadata) -> bool {
    // SAFETY: geteuid only returns a number.
    m.uid() == unsafe { libc::geteuid() }
}

/// Windows: an account has a temporary directory of its own.
#[cfg(not(unix))]
fn of_this_account(_: &std::fs::Metadata) -> bool {
    true
}

/// The application's process id in a launch directory name (`launch-<conversation>-<pid>-<suffix>`, see
/// [`new_launch_dir`]). Read from the right: the conversation part may itself contain `-`.
fn launch_dir_pid(name: &str) -> Option<u32> {
    let mut parts = name.strip_prefix("launch-")?.rsplitn(3, '-');
    let (suffix, pid, conversation) = (parts.next()?, parts.next()?, parts.next()?);
    if conversation.is_empty() || suffix.len() != 8 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok().filter(|p| *p > 0)
}

/// Whether a process with this id exists (signal 0: EPERM means it exists under another user).
#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    // SAFETY: kill with signal 0 sends nothing; it only checks the process.
    unsafe { libc::kill(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

/// Windows (job-213): the process can be opened and has not exited, or it cannot be opened for lack of access (it runs
/// under another user).
#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    win::process_alive(pid)
}

/// Windows: the creation time of process `pid` and whether it still runs (`None` when it cannot be opened), for the
/// window's record of the agent programs it started (`partnerit-services`, job-213).
#[cfg(windows)]
pub fn windows_process_state(pid: u32) -> Option<(u64, bool)> {
    win::process_state(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_beside_the_key_in_another_case_are_found() {
        let names = |v: Value| mcp_names(&v).into_iter().cloned().collect::<Vec<_>>();
        assert_eq!(names(json!({"McpServers": {}, "x": {"command": "x"}})), ["x"]);
        assert_eq!(names(json!({"McpServers": {"a": {}}, "x": {"command": "x"}})), ["a", "x"]);
        assert_eq!(names(json!({"mcpServers": {"a": {}}, "x": {"command": "x"}})), ["a"]);
        assert!(names(json!({"mcpServers": {}, "$schema": "x"})).is_empty());
    }

    #[test]
    fn the_variables_of_an_enclosing_multiplexer_or_agent_session_are_stripped() {
        for k in ["TMUX", "TMUX_PANE", "TMUX_TMPDIR", "STY", "ZELLIJ", "ZELLIJ_SESSION_NAME", "CLAUDECODE", "AI_AGENT_SESSION_ID"] {
            assert!(is_stripped(k), "{k}");
        }
        // An enclosing Codex CLI session (work package C1); its credentials stay.
        for k in ["CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"] {
            assert!(is_stripped(k), "{k}");
        }
        // An enclosing Antigravity CLI session, and what decides about its hooks; how it logs in stays.
        for k in ["ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_ADC_AUTH", "AGY_CLI_SOMETHING"] {
            assert!(is_stripped(k), "{k}");
        }
        for k in cli_state::ANTIGRAVITY_LOGIN_SETTINGS {
            assert!(!is_stripped(k), "{k}");
        }
        for k in ["STYLE", "PATH", "TERM", "CLAUDE_CODE_OAUTH_TOKEN", "HOME", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN", "CODEX_HOME"] {
            assert!(!is_stripped(k), "{k}");
        }
    }

    #[test]
    fn quoting() {
        assert_eq!(sq("/a/b-c.d"), "/a/b-c.d");
        assert_eq!(sq("a b"), "'a b'");
        assert_eq!(sq("it's"), r"'it'\''s'");
        assert_eq!(sq(""), "''");
    }

    #[test]
    fn instructions_cover_the_required_points() {
        // The redaction marker of work package 6.2: what it means, that the number identifies the value, and that the
        // value must not be obtained another way.
        for needle in ["`partnerit`", "partnerit_status", "`ssh`", "`tmux`", "`win-rdp`", "`bd`", "password", "Open issues", "Work with the issues of the system you work on", "`update <id> --claim`", "`unclaim`", "[REDACTED:<type>:<n>]", "the same number", "Do not try to obtain the value another way",
            // The RDP section of work package 2.2.
            "tmux_rdp_exec", "tmux_rdp_screenshot", "grid", "Never type a password", "tmux_rdp_pause",
            // The VNC section of work package 3.2.
            "tmux_vnc_connect", "tmux_vnc_screenshot", "`via`", "loopback", "tmux_vnc_pause", "tmux_ssh_connect` is the better way",
            // The consoles of devices.
            "tmux_console_list", "A console is no shell", "`end_is_certain`", "known to be dangerous", "stays logged in otherwise",
            // The knowledge-base section of work package 4.2.
            "kb_system", "kb_search", "kb_collect", "kb_note", "`knowledge` field", "exist only when your tool list has them", "Never put a secret in a note",
            // A host in several systems (job-1tm.2).
            "knowledge.systems", "system_required", "not_in_system",
            // The cores a host is reached from (job-4lj.72).
            "`reachable_from`", "`hosts_reachable_from`", "`this_core`", "do not try to connect from this", "which of the listed cores to use",
            // Knowledge from all work (job-4lj.73): facts from every channel, web panels included, the RDP collection, the person decides
            // an ambiguous host.
            "kb_fact", "`kb_retract`", "web administration panel", "Telnet or serial console", "also when your task was about", "serves the panel", "record it at once", "`conflict`", "with the RDP session", "host_ambiguous", "Never put a secret in a note or a fact",
            // Systems and hosts an agent adds by itself (job-68v7): when it does, and when it asks.
            "`kb_add_system`", "`kb_add_host`", "Ask the user instead when you cannot tell", "`similar_system`", "still asks", "You cannot rename or delete",
            // An issue about one host (the owner's addition to job-68v7).
            "the label `host:<id>`", "place the host with",
            // The browser of work package 8.5: what it is for, how it is opened, the work loop, new sites, credentials,
            // approvals, and that it replaces every other browser.
            "web administration panel", "tmux_web_open", "`purpose`", "tmux_web_snapshot", "last snapshot of this conversation",
            "asked of the user", "Passwords and one-time codes are entered by the user", "tmux_web_ask_user", "passkey",
            "approval like a destructive command", "replaces any other browser or browser", "automation. Do not start a browser",
            "Playwright", "debugging port", "`curl` or `wget`", "tmux_web_release", "`placement: \"local\"`", "needs the person's window to be connected",
            // A panel reachable only through an SSH host (job-vygv): `via`, never a tunnel of the agent's own shell.
            "give `via`", "`ssh -L`", "give `via` to `tmux_web_open` instead", "keeps that name", "Do not run `ssh -L` or another port forward in your own shell",
            // A panel reachable only inside a cluster (job-kps7): `kubernetes`, the core's port-forward, never the agent's.
            "give `kubernetes` to `tmux_web_open`", "do not run\n  `kubectl port-forward` in your shell", "The core runs and supervises `kubectl port-forward`", "lists the\n   cluster's ingress hosts",
            // A panel on a private AWS host (job-m9st): `aws_ssm`, the core's Session Manager forward, never the agent's.
            "give `aws_ssm` to `tmux_web_open`; never run `aws ssm start-session` yourself", "`\"remote_host\": \"<host>\"`", "supervises the Session Manager port forward", "never log in yourself",
            // A panel on a private Google Cloud instance (job-3ie8): `gcp_iap`, the core's IAP forward, never the agent's.
            "give `gcp_iap` to `tmux_web_open`; never run\n  `gcloud compute start-iap-tunnel` yourself", "runs and supervises the IAP forward", "`compute:instances/<zone>/<name>`", "do not change IAM or firewall\n   rules yourself",
            // A panel on a private Azure VM (job-jh8v): `azure_bastion`, the core's Bastion tunnel, never the agent's.
            "give `azure_bastion` to `tmux_web_open`; never run `az network bastion tunnel` yourself", "runs and supervises the Azure Bastion tunnel", "An IP address is not a target", "do not install the extension and do not change the Bastion host",
            // The display session of work package 9.17c: what it is for, how a program is started, the screenshot loop,
            // approvals, credentials, and that the shell must not drive the display.
            "tmux_display_open", "tmux_display_run", "tmux_display_screenshot", "tmux_display_click", "tmux_display_close", "display_session_disconnected",
            "every program you want to operate", "Your shell must not drive the display itself", "`xdotool`",
            // The person's own sessions (job-w646.4, design job-w646.1 7.1 and the owner's decisions 2 and 3): ask once,
            // accept a refusal, no parallel session except an SSH twin the person agreed to, never for RDP or VNC.
            "session_request", "HELD_BY_PERSON", "person_session_open", "ask for it once", "do not ask again in a loop",
            "never disconnect it", "only when the person tells you to", "RDP and VNC: never", "A web session of your own"] {
            assert!(INSTRUCTIONS.contains(needle), "{needle}");
        }
    }

    /// Work package 8.5: every `tmux_web_*` name in the instructions is a tool `partnerit-web-tools` registers, and the
    /// tools the work loop needs are named.
    #[test]
    fn the_instructions_name_only_web_tools_that_exist() {
        let mut named = Vec::new();
        let mut rest = INSTRUCTIONS.as_str();
        while let Some(i) = rest.find("tmux_web_") {
            let tail = &rest[i..];
            let end = tail.find(|c: char| !(c.is_ascii_lowercase() || c == '_')).unwrap_or(tail.len());
            named.push(tail[..end].to_string());
            rest = &tail[end..];
        }
        // `tmux_web_*` as the family's name.
        named.retain(|n| n != "tmux_web_");
        for n in &named {
            assert!(partnerit_web_tools::TOOL_NAMES.contains(&n.as_str()), "the instructions name {n}, which is not a web tool");
        }
        for n in ["tmux_web_open", "tmux_web_snapshot", "tmux_web_click", "tmux_web_type", "tmux_web_ask_user", "tmux_web_close"] {
            assert!(named.iter().any(|x| x == n), "{n}");
        }
    }

    /// Work package 9.17c: every `tmux_display_*` name in the instructions is a tool `partnerit-display-tools` registers,
    /// and every tool is named.
    #[test]
    fn the_instructions_name_only_display_tools_that_exist() {
        let mut named = Vec::new();
        let mut rest = INSTRUCTIONS.as_str();
        while let Some(i) = rest.find("tmux_display_") {
            let tail = &rest[i..];
            let end = tail.find(|c: char| !(c.is_ascii_lowercase() || c == '_')).unwrap_or(tail.len());
            named.push(tail[..end].to_string());
            rest = &tail[end..];
        }
        // `tmux_display_*` as the family's name.
        named.retain(|n| n != "tmux_display_");
        for n in &named {
            assert!(partnerit_display_tools::TOOL_NAMES.contains(&n.as_str()), "the instructions name {n}, which is not a display tool");
        }
        for n in partnerit_display_tools::TOOL_NAMES {
            assert!(named.iter().any(|x| x == n), "{n}");
        }
    }

    /// job-213: the Windows hook entries name the program and its arguments without a shell, so a path with spaces and
    /// a pipe name pass as they are; the shell form stays the command line `sh` reads.
    #[test]
    fn hook_entries_in_exec_form_pass_the_bridge_arguments_without_a_shell() {
        let bridges = Bridges {
            program: PathBuf::from(r"C:\Program Files\PartnerIT\partnerit-core.exe"),
            socket: PathBuf::from(r"\\.\pipe\partnerit-agents-0123"),
        };
        let key = PathBuf::from(r"C:\Users\Jan O'Neil\AppData\Local\PartnerIT\core\runtime\launches\launch-x\hook.key");
        let args = |cli: &str, ev: &str| {
            json!(["hook-bridge", "--cli", cli, "--event", ev, "--socket", r"\\.\pipe\partnerit-agents-0123", "--key-file", key.to_string_lossy(), "--deadline-ms", "15000"])
        };
        let c = claude_settings_in(HookForm::Exec, &bridges, &key, Path::new(r"C:\Users\Jan O'Neil"), &[], &[], true);
        let pre = &c["hooks"]["PreToolUse"][0];
        assert_eq!(pre["matcher"], "*");
        let h = &pre["hooks"][0];
        assert_eq!(h["command"], r"C:\Program Files\PartnerIT\partnerit-core.exe");
        assert_eq!(h["args"], args("claude", "PreToolUse"));
        assert_eq!((h["onFailure"].as_str(), h["timeout"].as_u64(), h.get("shell")), (Some("block"), Some(HOOK_TIMEOUT_S), None));
        assert!(c["hooks"]["Stop"][0]["hooks"][0].get("onFailure").is_none(), "a blocking Stop hook would keep the agent running");
        let p = copilot_hooks_in(HookForm::Exec, &bridges, &key);
        let e = &p["hooks"]["preToolUse"][0];
        assert_eq!(e["exec"], r"C:\Program Files\PartnerIT\partnerit-core.exe");
        assert_eq!(e["args"], args("copilot", "preToolUse"));
        assert!(e.get("bash").is_none() && e.get("powershell").is_none() && e.get("command").is_none(), "{e}");
        assert_eq!(p["version"], 1);
        // The shell form is the same command line as before the exec form existed.
        let unix = Bridges { program: PathBuf::from("/opt/partnerit core/partnerit-core"), socket: PathBuf::from("/run/u/s.sock") };
        assert_eq!(
            hook_command(CliKind::Claude, "PreToolUse", &unix, Path::new("/run/u/l/hook.key")),
            "'/opt/partnerit core/partnerit-core' hook-bridge --cli claude --event PreToolUse --socket /run/u/s.sock --key-file /run/u/l/hook.key --deadline-ms 15000"
        );
        assert_eq!(copilot_hooks_in(HookForm::Shell, &unix, &key)["hooks"]["preToolUse"][0].get("exec"), None);
        // Codex takes one command string, which it runs with PowerShell on Windows: every word in single quotes (the
        // quote in the account's name doubled), and the events that fail closed end with exit 2.
        let pre = codex::powershell_hook_command("PreToolUse", &bridges, &key);
        assert!(
            pre.starts_with(
                r"& 'C:\Program Files\PartnerIT\partnerit-core.exe' 'hook-bridge' '--cli' 'codex' '--event' 'PreToolUse' '--socket' '\\.\pipe\partnerit-agents-0123' '--key-file' 'C:\Users\Jan O''Neil\AppData"
            ),
            "{pre}"
        );
        assert!(pre.contains("'--deadline-ms' '15000'; if (-not $?) { [Console]::Error.WriteLine('PartnerIT: the hook bridge could not run") && pre.ends_with("'); exit 2 }"), "{pre}");
        let stop = codex::powershell_hook_command("Stop", &bridges, &key);
        assert!(stop.starts_with("& '") && !stop.contains("exit 2"), "{stop}");
        assert!(codex::powershell_hook_command("SessionEnd", &bridges, &key).contains(&format!("'--deadline-ms' '{}'", 2500)));
        assert_eq!(codex::sh_hook_command("Stop", &unix, Path::new("/k")), hook_command_with_deadline(CliKind::Codex, "Stop", &unix, Path::new("/k"), HOOK_DEADLINE_MS));
    }

    #[test]
    fn launch_dir_names_give_the_process_id() {
        assert_eq!(launch_dir_pid("launch-abcdef12-4242-0badc0de"), Some(4242));
        // A conversation prefix with dashes (`conv-e2e-…`).
        assert_eq!(launch_dir_pid("launch-conv-e2e-77-00000001"), Some(77));
        for name in ["launch-abc-4242", "launch--4242-0badc0de", "launch-abc-42x-0badc0de", "launch-abc-0-0badc0de", "launch-abc-42-0badc0dz", "other-abc-42-0badc0de", "launch-abc-42-0badc0de1"] {
            assert_eq!(launch_dir_pid(name), None, "{name}");
        }
    }

    #[test]
    fn the_issue_conventions_are_included_from_partnerit_beads_without_a_leftover_placeholder() {
        assert!(INSTRUCTIONS.contains(partnerit_beads::ISSUE_CONVENTIONS.trim_end()));
        assert!(!INSTRUCTIONS.contains("{{"));
    }

    #[test]
    fn the_instructions_tell_the_agent_to_plan_for_no_operator_window() {
        for needle in ["`no_operator_window`", "`operator_window`", "Finish the work that needs no person", "an issue with the `bd` tool", "Never retry a refused step in a loop"] {
            assert!(INSTRUCTIONS.contains(needle), "{needle}");
        }
    }
}
