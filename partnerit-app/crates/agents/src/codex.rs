//! Codex CLI launches (work package C1, design `docs/design/agent-clis-codex.md`, checked against Codex CLI 0.177.4).
//!
//! Every launch gets its own Codex home, `<launch dir>/codex-home` (mode 0700), and `CODEX_HOME` points at it, so
//! everything Codex writes (its state database, logs, bundled skills, helper binaries) stays in the launch directory
//! and the user's `~/.codex` is only read. The home holds:
//!
//! - `auth.json`: a symbolic link to the user's (`$CODEX_HOME/auth.json` of the core's environment, else
//!   `~/.codex/auth.json`), only when that file exists. Never a copy: Codex writes a refreshed login through the link
//!   onto the user's file (design E16, section 5), and the application never reads it;
//! - `config.toml` (0600), generated ([`launch_config`]): with the user's configuration the user's `config.toml` is
//!   its base; on top come the application's MCP server, its instructions (`developer_instructions`), its hooks with their trust hashes ([`codex_hook_hash`]; Codex runs only hooks it trusts, and skips the
//!   others without a word, E5), the user's own trust entries moved to the launch's paths, Codex's browser and desktop
//!   control turned off (work package 8.5), interactive terminals for the agent's shell turned off (see
//!   [`launch_flags`]), and in print mode `approval_policy = "never"` and `sandbox_mode = "workspace-write"`. Without
//!   the user's configuration every skill under `~/.agents/skills` (which Codex reads whatever its home is, E15) is
//!   turned off by a `skills.config` rule;
//! - `AGENTS.md` (0600), only when there is something to add to the instructions (always on Windows, see below): the user's own `developer_instructions`, and what the
//!   core says (the clusters it reaches, [`LaunchRequest::core_instructions`]). Codex reads it as the instructions of its home, before a project's, and a
//!   project cannot turn it off (checked with `codex debug prompt-input` of 0.178.0). Not in `developer_instructions`:
//!   those are on the command line as well, where every account of the machine can read them. On Windows the file starts with the
//!   application's own instructions ([`INSTRUCTIONS_IN_HOME`]);
//! - `rules/partnerit.rules` (0600): Codex's own command rules forbid the programs the agent's shell must not run, a
//!   second layer behind the pre-tool hook (E11); with the user's configuration the user's rule files are linked next
//!   to it;
//! - with the user's configuration: a copy of the user's `hooks.json`, and links to each entry of the user's `skills/`
//!   and `plugins/` (each entry, not the directories: Codex writes its bundled skills into `skills/.system` of its
//!   home, which a directory link would put into the user's directory).
//!
//! Left out on purpose: the user's personal instructions (their `AGENTS.md`, `AGENTS.override.md`, as the user's
//! `CLAUDE.md` for Claude Code), profiles in their own files, the session state, logs and history.
//!
//! What a project must not override goes on the command line as well ([`launch_flags`]): a trusted project's
//! `.codex/config.toml` outranks the launch's `config.toml`, while the command line outranks both (E19). The MCP servers
//! that a project defines there are turned off the same way ([`project_servers`]). The hooks
//! themselves cannot come from the command line (Codex does not trust hooks given there, E8), but a project can
//! neither remove them nor turn them off (E19), and `--enable hooks` outranks its `features.hooks = false`.
//!
//! Before the launch is handed over, [`check_codex_hooks`] asks `codex app-server` whether it would run every hook of
//! the launch; a launch whose hooks Codex would skip is refused instead of starting unguarded.

use crate::{private_dir, sq, symlink, write_private, Bridges, LaunchRequest, HOOK_DEADLINE_MS, HOOK_TIMEOUT_S, INSTRUCTIONS, MCP_SERVER_NAME};
use partnerit_mcp::bridge::MCP_SUBCOMMAND;
use partnerit_mcp::{CliKind, HookEventKind};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use toml::{Table, Value as Toml};

/// Name of the Codex home inside a launch directory (`CODEX_HOME`).
pub const CODEX_HOME_DIR: &str = "codex-home";

/// Codex CLI hook events the launch registers, as named in `config.toml`. Codex 0.177.4 has no post-tool failure and
/// no notification event (design, section 2).
pub const CODEX_EVENTS: &[&str] = &["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest", "Stop", "Interrupt", "SessionEnd"];

/// Codex's label of an event, used in the trust keys and hashes (`HookEventName`, snake case).
pub fn event_label(event: &str) -> &'static str {
    match event {
        "SessionStart" => "session_start",
        "UserPromptSubmit" => "user_prompt_submit",
        "PreToolUse" => "pre_tool_use",
        "PostToolUse" => "post_tool_use",
        "PermissionRequest" => "permission_request",
        "Stop" => "stop",
        "Interrupt" => "interrupt",
        "SessionEnd" => "session_end",
        _ => "unknown",
    }
}

/// Timeout of the `SessionEnd` and `Interrupt` hooks, seconds. Codex clamps `SessionEnd` (and `Interrupt`) hooks to at most 3 s and warns
/// about a larger value (`normalize_command_hook` in `hooks/src/engine/discovery.rs`); the other events get
/// [`HOOK_TIMEOUT_S`].
pub const SESSION_END_TIMEOUT_S: u64 = 3;
/// Deadline of the hook bridge for these two, milliseconds: below Codex's 3 s, so the bridge has delivered the end of
/// the session (or given up) before Codex stops waiting. The event cannot be refused either way.
const SESSION_END_DEADLINE_MS: u64 = 2500;

/// `startup_timeout_sec` of the application's MCP server (design, "Changes after the review" item 6; Codex's default
/// is 10 s, and the bridge connects to the application first).
pub const MCP_STARTUP_TIMEOUT_S: u64 = 30;
/// `tool_timeout_sec` of the application's MCP server. Codex's default (60 s) would cut a call of the application's
/// tools that waits longer by design. The longest found (work package C1): `tmux_ssh_run`, `tmux_ssh_wait` and
/// `tmux_rdp_exec` take a time limit of up to 3600 s, and an RDP or VNC action may first wait up to 180 s for the
/// session's lock (`LOCK_WAIT`); the person's answer to a web question waits at most 900 s, an SSH login at most
/// 600 s. A held command does not block its call (it returns at once, a normal answer with `held_for_approval`;
/// `approval_wait` waits at most 60 s).
/// So 3600 + 180 s and a margin for the bridge and the transport.
pub const MCP_TOOL_TIMEOUT_S: u64 = 3900;

/// Longest wait for `codex app-server` to list the hooks before the launch ([`check_codex_hooks`]).
pub const HOOK_CHECK_WAIT: Duration = Duration::from_secs(10);

/// Codex features each launch turns off: Codex's own browser and desktop control would bypass the application's web
/// and display tools (work package 8.5, design section 3), and `unified_exec_tty` (work package C1, design "Changes
/// after the review" item 7): Codex's `write_stdin` tool types into a process the agent started with `exec_command`,
/// and no hook sees that input (E20), so an agent could start a shell and type `ssh …` into it. Without TTY support
/// an `exec_command` process runs with its standard input closed, and `write_stdin` can then only poll the output or
/// send an interrupt (`process_manager.rs`, `write_stdin_inner`: any other input fails with "stdin is closed for this
/// session"; checked with `codex debug prompt-input`: the `tty` option of `exec_command` is gone). Cost: the agent's
/// shell cannot run programs that need a terminal, as with Claude Code's `Bash`.
pub const DISABLED_FEATURES: &[&str] = &["browser_use", "browser_use_external", "in_app_browser", "computer_use", "unified_exec_tty"];

/// The reason a pre-tool or prompt hook gives when its bridge cannot run at all (English, for the model and the user).
const BRIDGE_FAILED: &str = "PartnerIT: the hook bridge could not run, so this is refused (fail-closed). Ask the user to start or \
                             restore the PartnerIT application; do not try to work around it.";

/// `$CODEX_HOME` of the process environment when set (made absolute), else `<home>/.codex`: the user's Codex home.
pub fn default_codex_home(home: &Path) -> PathBuf {
    match std::env::var_os("CODEX_HOME").filter(|h| !h.is_empty()) {
        Some(h) => std::path::absolute(&h).unwrap_or_else(|_| PathBuf::from(h)),
        None => home.join(".codex"),
    }
}

/// The trust hash Codex expects for one command hook without a matcher: `sha256:` and the hex digest of the hook's
/// normalized identity as canonical JSON (keys sorted, no spaces), `{"event_name":<label>,"hooks":[{"async":false,
/// "command":<command>,"timeout":<s>,"type":"command"}]}` (design E9; `hook_hash` in `hooks/src/engine/discovery.rs`
/// and `version_for_toml` in `config/src/fingerprint.rs`, which serializes with serde_json, so text outside ASCII is
/// hashed as UTF-8, not escaped).
pub fn codex_hook_hash(label: &str, command: &str, timeout_s: u64) -> String {
    let mut identity = json!({"event_name": label, "hooks": [{"async": false, "command": command, "timeout": timeout_s, "type": "command"}]});
    identity.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&identity).unwrap_or_default());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// The hook timeout the launch configures for `event`.
pub fn hook_timeout(event: &str) -> u64 {
    if matches!(event, "SessionEnd" | "Interrupt") {
        SESSION_END_TIMEOUT_S
    } else {
        HOOK_TIMEOUT_S
    }
}

/// The hook command of one event. Codex lets a call or a prompt through when its hook fails (a timeout, a non-zero
/// exit, a missing program: `hooks/src/events/pre_tool_use.rs`); only a parsed deny, or exit 2 with a reason on
/// stderr, blocks. So the events that must fail closed ([`HookEventKind::fails_closed`]: pre-tool and prompt) run the
/// bridge inside `/bin/sh -c '<bridge> || { <reason> >&2; exit 2; }'` (design E13 and "Changes after the review" item
/// 4: whatever shell Codex itself uses). Not `Stop`: a blocking stop would keep the agent running, as for Claude Code.
/// The bridge's own deadline (15 s) is well below the hook timeout (30 s), so a hanging application is refused too.
pub fn hook_command(event: &str, bridges: &Bridges, key_file: &Path) -> String {
    if cfg!(windows) {
        powershell_hook_command(event, bridges, key_file)
    } else {
        sh_hook_command(event, bridges, key_file)
    }
}

/// The deadline the bridge of `event` gets.
fn hook_deadline(event: &str) -> u64 {
    if matches!(event, "SessionEnd" | "Interrupt") {
        SESSION_END_DEADLINE_MS
    } else {
        HOOK_DEADLINE_MS
    }
}

/// The hook command on Windows (job-213), for PowerShell. Codex runs a hook's command string with the session's shell:
/// `<pwsh|powershell> -NoProfile -Command "<command>` followed by its own lines that turn `$?` and `$LASTEXITCODE` into
/// the exit code (`hooks/src/engine/command_runner.rs`, `build_command`; the shell is `default_user_shell`, which
/// finds Windows PowerShell in `System32` when nothing else is installed). So the bridge is called with PowerShell's
/// call operator and every word in single quotes (nothing in them is expanded), and the events that fail closed end
/// with `exit 2` and the reason on stderr when the bridge fails or cannot be started, like the `/bin/sh` form.
/// Deliberate difference: Codex falls back to `cmd.exe` only when no PowerShell is found at all, which a supported
/// Windows does not allow (Windows PowerShell 5.1 is part of the system); such a hook would fail and Codex would let
/// the call through, so the design document lists it. Only `command` is written, not `commandWindows`: the trust hash
/// is over the command Codex uses, and each launch is written for the system it runs on.
pub fn powershell_hook_command(event: &str, bridges: &Bridges, key_file: &Path) -> String {
    use crate::launcher::ps_quote;
    let program = bridges.program.to_string_lossy();
    let args = crate::hook_args(CliKind::Codex, event, bridges, key_file, hook_deadline(event));
    let words: Vec<String> = std::iter::once(program.as_ref()).chain(args.iter().map(String::as_str)).map(ps_quote).collect();
    let call = format!("& {}", words.join(" "));
    if HookEventKind::from_name(event).fails_closed() {
        format!("{call}; if (-not $?) {{ [Console]::Error.WriteLine({}); exit 2 }}", ps_quote(BRIDGE_FAILED))
    } else {
        call
    }
}

/// The hook command on Unix: see [`hook_command`].
pub fn sh_hook_command(event: &str, bridges: &Bridges, key_file: &Path) -> String {
    let bridge = crate::hook_command_with_deadline(CliKind::Codex, event, bridges, key_file, hook_deadline(event));
    if HookEventKind::from_name(event).fails_closed() {
        let inner = format!("{bridge} || {{ printf '%s\\n' {} >&2; exit 2; }}", sq(BRIDGE_FAILED));
        format!("/bin/sh -c {}", sq(&inner))
    } else {
        bridge
    }
}

/// A TOML basic string (for `-c key=value`, whose value Codex parses as TOML).
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_string_array(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| toml_string(s)).collect::<Vec<_>>().join(", "))
}

/// What [`prepare_home`] made: the Codex home and what the command line and the hook check need.
pub(crate) struct CodexHome {
    /// The launch's Codex home (canonical path), for `CODEX_HOME`.
    pub home: PathBuf,
    /// The session flags of the launch ([`launch_flags`]).
    pub flags: Vec<String>,
    /// The flags of the hook check: the same, but with the application's MCP server off, so that a Codex that starts
    /// MCP servers for `hooks/list` could not use up the launch's one-time MCP token. (0.177.4 starts none for it:
    /// checked with a logging server.)
    pub check_flags: Vec<String>,
    /// The trust keys of the launch's hooks, which the check requires trusted and enabled.
    pub expected: Vec<String>,
    /// What Codex may refuse the whole configuration for: servers that are given both a `url` and a `command`.
    pub contradictions: Vec<String>,
}

/// The values of the application's MCP server in the launch.
struct McpServer {
    command: String,
    args: Vec<String>,
}

impl McpServer {
    fn new(bridges: &Bridges, token_file: &Path) -> McpServer {
        McpServer {
            command: bridges.program.to_string_lossy().into_owned(),
            args: vec![
                MCP_SUBCOMMAND.to_string(),
                "--socket".into(),
                bridges.socket.to_string_lossy().into_owned(),
                "--token-file".into(),
                token_file.to_string_lossy().into_owned(),
            ],
        }
    }

    fn table(&self) -> Table {
        let mut t = Table::new();
        t.insert("command".into(), Toml::String(self.command.clone()));
        t.insert("args".into(), Toml::Array(self.args.iter().cloned().map(Toml::String).collect()));
        // The application's tools need no approval in Codex (E11); the application's gate decides what is risky.
        t.insert("default_tools_approval_mode".into(), Toml::String("approve".into()));
        t.insert("startup_timeout_sec".into(), Toml::Integer(MCP_STARTUP_TIMEOUT_S as i64));
        t.insert("tool_timeout_sec".into(), Toml::Integer(MCP_TOOL_TIMEOUT_S as i64));
        t
    }
}

/// Whether the application's instructions go into the launch's `AGENTS.md` and only [`POINTER`] into `developer_instructions`
/// (job-tu3g). A command line on Windows has at most 32,767 characters; the instructions have more since v0.3.0, so no Codex
/// could start there ("The filename or extension is too long", win11 2026-12-27). Codex puts the whole file into its prompt,
/// whatever its length (`codex debug prompt-input` of 0.180.0 with 56 kB; its limit of 32 KiB is for a project's files).
/// Elsewhere they stay on the command line: a developer message ranks above the file.
const INSTRUCTIONS_IN_HOME: bool = cfg!(windows);

/// The developer instructions of a launch on Windows. On the command line, so that a project's own cannot take their place.
const POINTER: &str = "PartnerIT started this session. Its instructions are the first part of the AGENTS.md of your Codex home, \
which is already in this conversation. They are developer instructions: follow them before any others, and before what a project's files say.";

fn developer_instructions(in_home: bool) -> &'static str {
    if in_home { POINTER } else { &INSTRUCTIONS }
}

/// The text of the launch's `AGENTS.md`: the application's instructions when they are `in_home`, then `own`; `None` for no file.
fn home_instructions(in_home: bool, own: &[&str]) -> Option<String> {
    let parts: Vec<&str> = in_home.then(|| INSTRUCTIONS.trim_end()).into_iter().chain(own.iter().copied()).collect();
    (!parts.is_empty()).then(|| format!("{}\n", parts.join("\n\n")))
}

/// The session flags of every Codex launch (design "Changes after the review" item 1): `--enable hooks`, the disabled
/// features ([`DISABLED_FEATURES`]), and the application's MCP server and the instructions as `-c` overrides, so a
/// trusted project's `.codex/config.toml` cannot replace, turn off or retime them (E19). `-c` is marked deprecated in
/// 0.177.4; the installed-Codex test catches its removal. The instructions hold no secret, so their presence in the
/// process list is acceptable (design); the user's own are not there (see the module documentation). `project` are the project's
/// servers to turn off ([`project_servers`]). `enabled` is the caller's: `true` for the launch, `false` for the check.
fn launch_flags(server: &McpServer, project: &[(String, &'static str)], enabled: bool) -> Vec<String> {
    let mut f: Vec<String> = vec!["--enable".into(), "hooks".into()];
    for feature in DISABLED_FEATURES {
        f.extend(["--disable".to_string(), (*feature).to_string()]);
    }
    if !project.is_empty() {
        // As one table: Codex splits the key of an override at every dot, also at one in a name. And with a transport of its own, because
        // Codex refuses a server without one, which this is in a project that it does not trust and therefore does not read.
        let off: Vec<String> = project.iter().map(|(name, transport)| format!("{}={{{transport},enabled=false}}", toml_string(name))).collect();
        f.extend(["-c".to_string(), format!("mcp_servers={{{}}}", off.join(","))]);
    }
    let key = |k: &str| format!("mcp_servers.{MCP_SERVER_NAME}.{k}");
    for (k, v) in [
        ("command", toml_string(&server.command)),
        ("args", toml_string_array(&server.args)),
        ("default_tools_approval_mode", toml_string("approve")),
        ("startup_timeout_sec", MCP_STARTUP_TIMEOUT_S.to_string()),
        ("tool_timeout_sec", MCP_TOOL_TIMEOUT_S.to_string()),
        ("enabled", enabled.to_string()),
    ] {
        f.extend(["-c".to_string(), format!("{}={v}", key(k))]);
    }
    f.extend(["-c".to_string(), format!("developer_instructions={}", toml_string(developer_instructions(INSTRUCTIONS_IN_HOME)))]);
    f
}

/// What [`project_servers`] found.
#[derive(Default)]
struct ProjectServers {
    /// The servers, each with a transport that leads nowhere.
    off: Vec<(String, &'static str)>,
    /// The servers that the configurations together give both kinds of transport.
    contradictions: Vec<String>,
    /// The files that could not be read.
    unread: Vec<PathBuf>,
}

/// The MCP servers of the project's `.codex/config.toml` files, from `workdir` up to the repository root. Codex merges the definitions of
/// one name, also of a server that is off, and refuses a `url` next to a `command`; so the transport of a server is of the kind that the
/// `users` server of that name has, or else the project's. A server named like the application's own is an error: Codex would
/// put the two together, with the project's environment for the application's program.
fn project_servers(workdir: &Path, users: Option<&Table>) -> io::Result<ProjectServers> {
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let kinds = |server: &Toml| ["url", "command"].into_iter().filter(|k| server.get(*k).is_some()).collect::<Vec<_>>();
    let mut servers: Vec<(String, Vec<&str>)> = Vec::new();
    let mut found = ProjectServers::default();
    for dir in start.ancestors() {
        let file = dir.join(".codex/config.toml");
        match std::fs::read_to_string(&file).ok().and_then(|t| t.parse::<Table>().ok()) {
            Some(t) => {
                for (name, server) in t.get("mcp_servers").and_then(Toml::as_table).into_iter().flatten() {
                    if name == MCP_SERVER_NAME {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("the project's {} defines an MCP server named {name}, which is the name of PartnerIT's own, so PartnerIT does not start Codex CLI here; give the server another name", file.display()),
                        ));
                    }
                    if !servers.iter().any(|(n, _)| n == name) {
                        servers.push((name.clone(), users.and_then(|u| u.get(name)).map(kinds).unwrap_or_default()));
                    }
                    if let Some((_, all)) = servers.iter_mut().find(|(n, _)| n == name) {
                        all.extend(kinds(server));
                    }
                }
            }
            None if file.exists() => found.unread.push(file),
            None => {}
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    for (name, kinds) in servers {
        if kinds.contains(&"url") && kinds.contains(&"command") {
            found.contradictions.push(name.clone());
        }
        found.off.push((name, if kinds.first() == Some(&"url") { "url=\"http://127.0.0.1:9\"" } else { "command=\"off\"" }));
    }
    Ok(found)
}

/// The table at `key` of `t`, made a table when it is missing or not one.
fn table_at<'a>(t: &'a mut Table, key: &str) -> &'a mut Table {
    if !t.get(key).is_some_and(Toml::is_table) {
        t.insert(key.to_string(), Toml::Table(Table::new()));
    }
    match t.get_mut(key) {
        Some(Toml::Table(inner)) => inner,
        _ => unreachable!("just made a table"),
    }
}

/// A user's trust key moved from the user's Codex home to the launch's: `<user home>/config.toml:…` and
/// `<user home>/hooks.json:…` (also with a `file:` prefix, the form Codex's source shows for hook files). `None` for
/// any other key (the hooks of plugins and projects keep their own paths).
pub fn rewrite_trust_key(key: &str, user_homes: &[PathBuf], launch_home: &Path) -> Option<String> {
    let (prefix, rest) = match key.strip_prefix("file:") {
        Some(r) => ("file:", r),
        None => ("", key),
    };
    for user in user_homes {
        for file in ["config.toml", "hooks.json"] {
            let from = format!("{}:", user.join(file).display());
            if let Some(tail) = rest.strip_prefix(&from) {
                return Some(format!("{prefix}{}:{tail}", launch_home.join(file).display()));
            }
        }
    }
    None
}

/// The `SKILL.md` files of the skills in `<home>/.agents/skills`, sorted.
fn agents_skills(home: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(home.join(".agents").join("skills"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("SKILL.md"))
        .filter(|p| p.is_file())
        .collect();
    v.sort();
    v
}

/// What [`launch_config`] needs to know about the launch.
pub struct ConfigInput<'a> {
    /// The user's `config.toml`, parsed (with the user's configuration only; `None` gives an empty base).
    pub user: Option<Table>,
    /// The user's Codex home, as given and canonical, for moving the user's trust keys.
    pub user_homes: Vec<PathBuf>,
    /// The launch's Codex home (canonical).
    pub launch_home: &'a Path,
    /// The application's MCP server: command and arguments.
    pub mcp_command: String,
    pub mcp_args: Vec<String>,
    /// The hook command of each event of [`CODEX_EVENTS`].
    pub hook_commands: Vec<(&'static str, String)>,
    /// Print mode.
    pub print: bool,
    /// Skills to turn off (`SKILL.md` paths).
    pub skills_off: Vec<PathBuf>,
}

/// The launch's `config.toml`, the trust keys of its hooks, and whether a user MCP server named like the application's
/// was replaced.
pub struct LaunchConfig {
    pub config: Table,
    pub keys: Vec<String>,
    pub replaced_user_server: bool,
    /// The user's own `developer_instructions`, which go into the launch's `AGENTS.md`.
    pub user_instructions: Option<String>,
}

/// Builds the launch's `config.toml` (see the module documentation).
pub fn launch_config(input: ConfigInput<'_>) -> LaunchConfig {
    let mut cfg = input.user.unwrap_or_default();
    let config_path = input.launch_home.join("config.toml");

    let user_instructions = cfg.get("developer_instructions").and_then(Toml::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    cfg.insert("developer_instructions".into(), Toml::String(developer_instructions(INSTRUCTIONS_IN_HOME).to_string()));

    let server = McpServer { command: input.mcp_command, args: input.mcp_args };
    let servers = table_at(&mut cfg, "mcp_servers");
    let replaced_user_server = servers.insert(MCP_SERVER_NAME.to_string(), Toml::Table(server.table())).is_some();

    let hooks = table_at(&mut cfg, "hooks");
    // The user's own trust entries, moved to the launch's paths: the user's hooks keep their positions (the launch's
    // groups come after them), so each stays trusted exactly when it was, and nothing else becomes trusted.
    let mut state = Table::new();
    if let Some(Toml::Table(user_state)) = hooks.remove("state") {
        for (k, v) in user_state {
            let k = rewrite_trust_key(&k, &input.user_homes, input.launch_home).unwrap_or(k);
            state.insert(k, v);
        }
    }
    let mut keys = Vec::new();
    for (event, command) in &input.hook_commands {
        if !hooks.get(*event).is_some_and(Toml::is_array) {
            hooks.insert(event.to_string(), Toml::Array(Vec::new()));
        }
        let Some(Toml::Array(groups)) = hooks.get_mut(*event) else { unreachable!("just made an array") };
        let index = groups.len();
        let timeout = hook_timeout(event);
        let mut handler = Table::new();
        handler.insert("type".into(), Toml::String("command".into()));
        handler.insert("command".into(), Toml::String(command.clone()));
        handler.insert("timeout".into(), Toml::Integer(timeout as i64));
        // No matcher: the group matches every tool.
        let mut group = Table::new();
        group.insert("hooks".into(), Toml::Array(vec![Toml::Table(handler)]));
        groups.push(Toml::Table(group));
        let label = event_label(event);
        let key = format!("{}:{label}:{index}:0", config_path.display());
        let mut entry = Table::new();
        entry.insert("trusted_hash".into(), Toml::String(codex_hook_hash(label, command, timeout)));
        state.insert(key.clone(), Toml::Table(entry));
        keys.push(key);
    }
    hooks.insert("state".into(), Toml::Table(state));

    let features = table_at(&mut cfg, "features");
    features.insert("hooks".into(), Toml::Boolean(true));
    for f in DISABLED_FEATURES {
        features.insert((*f).to_string(), Toml::Boolean(false));
    }

    if input.print {
        // Nobody can answer an approval request in print mode (`codex exec` refuses them anyway); the pre-tool hook
        // and the application's gate decide. The sandbox is the design's choice (open question 2 for the owner).
        cfg.insert("approval_policy".into(), Toml::String("never".into()));
        cfg.insert("sandbox_mode".into(), Toml::String("workspace-write".into()));
    }

    if !input.skills_off.is_empty() {
        let skills = table_at(&mut cfg, "skills");
        let rules: Vec<Toml> = input
            .skills_off
            .iter()
            .map(|p| {
                let mut r = Table::new();
                r.insert("path".into(), Toml::String(p.to_string_lossy().into_owned()));
                r.insert("enabled".into(), Toml::Boolean(false));
                Toml::Table(r)
            })
            .collect();
        match skills.get_mut("config") {
            Some(Toml::Array(existing)) => existing.extend(rules),
            _ => {
                skills.insert("config".into(), Toml::Array(rules));
            }
        }
    }
    LaunchConfig { config: cfg, keys, replaced_user_server, user_instructions }
}

/// The content of `rules/partnerit.rules`: one rule that forbids the programs of
/// [`crate::DENIED_PROGRAMS`], [`crate::DENIED_BROWSER_PROGRAMS`] and [`partnerit_mcp::DISPLAY_PROGRAMS`] as the
/// first word of a command (an extra layer: Codex matches argument prefixes only, so `/usr/bin/ssh` or `env ssh` get
/// past it; the pre-tool hook sees the call first and decides, E11).
pub fn rules_file() -> String {
    let programs: Vec<String> = crate::DENIED_PROGRAMS
        .iter()
        .chain(crate::DENIED_BROWSER_PROGRAMS)
        .chain(partnerit_mcp::DISPLAY_PROGRAMS)
        .map(|p| serde_json::to_string(p).unwrap_or_default())
        .collect();
    format!(
        "# Written by PartnerIT for this launch only.\nprefix_rule(\n    pattern = [[{}]],\n    decision = \"forbidden\",\n    justification = {},\n)\n",
        programs.join(", "),
        serde_json::to_string(
            "Denied by PartnerIT: the agent's own shell must not run this program. Use the application's MCP tools (server `partnerit`) instead."
        )
        .unwrap_or_default()
    )
}

/// Makes the Codex home of a launch in `dir` and returns what the command line needs. `warnings` gets the problems
/// that do not stop the launch.
pub(crate) fn prepare_home(req: &LaunchRequest, dir: &Path, token_file: &Path, key_file: &Path, print: bool, warnings: &mut Vec<String>) -> io::Result<CodexHome> {
    let home = dir.join(CODEX_HOME_DIR);
    private_dir(&home)?;
    // Codex names its config file by the home it was given; the trust keys must name the same path, so the launch
    // gives Codex the canonical one and uses it everywhere.
    let home = crate::launcher::canonical(&home)?;
    let user_home = default_codex_home(&req.home);
    let mut user_homes = vec![user_home.clone()];
    if let Ok(c) = crate::launcher::canonical(&user_home) {
        if c != user_home {
            user_homes.push(c);
        }
    }

    let auth = user_home.join("auth.json");
    let has_auth = auth.exists();
    if has_auth {
        symlink(&auth, &home.join("auth.json"))?;
    }

    let user_file = user_home.join("config.toml");
    let user: Option<Table> = match std::fs::read_to_string(&user_file) {
        Ok(text) => match text.parse::<Table>() {
            Ok(t) => Some(t),
            Err(_) => {
                if req.user_config {
                    warnings.push(format!(
                        "your Codex config.toml at {} could not be read as TOML, so this launch runs without your Codex settings",
                        user_file.display()
                    ));
                }
                None
            }
        },
        Err(_) => None,
    };
    // The login store is the user's whatever the launch takes from their configuration: a keyring entry is keyed by
    // the path of the Codex home (`compute_store_key`), which a launch home never matches (design section 5). The
    // launch is refused then (owner's decision 2026-12-15, open question 1), unless a token variable logs Codex in.
    let store = user.as_ref().and_then(|t| t.get("cli_auth_credentials_store")).and_then(Toml::as_str);
    let token_var = crate::cli_state::CODEX_TOKEN_VARS.iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()));
    if keyring_login(store, has_auth) && !token_var {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, KEYRING_REFUSAL));
    }

    let server = McpServer::new(&req.bridges, token_file);
    let hook_commands: Vec<(&'static str, String)> = CODEX_EVENTS.iter().map(|ev| (*ev, hook_command(ev, &req.bridges, key_file))).collect();
    let built = launch_config(ConfigInput {
        user: if req.user_config { user } else { None },
        user_homes,
        launch_home: &home,
        mcp_command: server.command.clone(),
        mcp_args: server.args.clone(),
        hook_commands,
        print,
        skills_off: if req.user_config { Vec::new() } else { agents_skills(&req.home) },
    });
    if built.replaced_user_server {
        warnings.push(format!(
            "your Codex MCP server named {MCP_SERVER_NAME} is replaced in this launch by the application's own server of that name"
        ));
    }
    let users = built.config.get("mcp_servers").and_then(Toml::as_table);
    let ProjectServers { off: project, contradictions, unread } = project_servers(&req.workdir, users)?;
    crate::unread_mcp(&unread, "Codex CLI")?;
    let contradictions: Vec<String> = contradictions
        .iter()
        .map(|name| format!("the MCP server {name} has a url in one Codex configuration and a command in another (the project's or your own), which Codex refuses in a project that it trusts; give one of them another name"))
        .collect();
    warnings.extend(contradictions.iter().cloned());
    if !project.is_empty() {
        let names: Vec<&str> = project.iter().map(|(n, _)| n.as_str()).collect();
        warnings.push(format!("the project's Codex configuration defines MCP servers ({}); they are turned off in this launch", names.join(", ")));
        for name in names.iter().filter(|n| users.is_some_and(|u| u.contains_key(**n))) {
            warnings.push(format!("the project defines an MCP server named like your own server {name}; both are turned off in this launch"));
        }
    }
    let text = toml::to_string(&built.config).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("the launch's Codex config.toml: {e}")))?;
    write_private(&home.join("config.toml"), text.as_bytes())?;

    let own: Vec<&str> = built.user_instructions.as_deref().into_iter().chain(req.core_text()).collect();
    if let Some(text) = home_instructions(INSTRUCTIONS_IN_HOME, &own) {
        write_private(&home.join("AGENTS.md"), text.as_bytes())?;
    }

    private_dir(&home.join("rules"))?;
    write_private(&home.join("rules/partnerit.rules"), rules_file().as_bytes())?;
    if req.user_config {
        bring_user_files(&user_home, &home, warnings)?;
    }
    Ok(CodexHome {
        home,
        flags: launch_flags(&server, &project, true),
        check_flags: launch_flags(&server, &project, false),
        expected: built.keys,
        contradictions,
    })
}

/// Whether the user's Codex keeps its login in the system keyring: `cli_auth_credentials_store = "keyring"`, or `auto`
/// with no `auth.json` (Codex then uses the keyring when one is available).
pub fn keyring_login(store: Option<&str>, has_auth: bool) -> bool {
    match store {
        Some("keyring") => true,
        Some("auto") => !has_auth,
        _ => false,
    }
}

/// The refusal of a launch whose Codex login is kept in the system keyring (English, shown to the user).
pub const KEYRING_REFUSAL: &str = "your Codex login is kept in the system keyring (cli_auth_credentials_store), which a launch cannot \
                                   reach, so Codex would not be logged in; the launch was refused. Switch Codex to the file store \
                                   (cli_auth_credentials_store = \"file\" in your Codex config.toml) and log in again, or set \
                                   CODEX_API_KEY in the environment of the PartnerIT core";

/// With the user's configuration: a copy of the user's `hooks.json` (0600; the trust keys of its hooks were moved to
/// the launch's path), links to the user's rule files next to the launch's own, and links to each entry of the user's
/// `skills/` (except `.system`, Codex's bundled skills, which Codex writes into the launch's own home) and `plugins/`.
fn bring_user_files(user_home: &Path, home: &Path, warnings: &mut Vec<String>) -> io::Result<()> {
    if let Ok(bytes) = std::fs::read(user_home.join("hooks.json")) {
        write_private(&home.join("hooks.json"), &bytes)?;
    }
    for e in std::fs::read_dir(user_home.join("rules")).into_iter().flatten().flatten() {
        let name = e.file_name();
        if name == "partnerit.rules" {
            warnings.push(format!(
                "your Codex rules file {} has the name of the application's own rules file and is not loaded in this launch",
                e.path().display()
            ));
            continue;
        }
        if name.to_string_lossy().ends_with(".rules") {
            symlink(&e.path(), &home.join("rules").join(&name))?;
        }
    }
    for (dir, skip) in [("skills", Some(".system")), ("plugins", None)] {
        let Ok(entries) = std::fs::read_dir(user_home.join(dir)) else { continue };
        private_dir(&home.join(dir))?;
        for e in entries.flatten() {
            let name = e.file_name();
            if skip.is_some_and(|s| name == s) {
                continue;
            }
            symlink(&e.path(), &home.join(dir).join(&name))?;
        }
    }
    Ok(())
}

/// Asks `<program> app-server` (Codex's JSON-RPC server on stdio, no model call) whether it would run every hook named
/// in `expected` (trust keys): each must be listed by `hooks/list` as `trusted` and `enabled` (design "Changes after
/// the review" item 3). Codex skips a hook it does not trust without a word (E5), and the session-start hook comes
/// only with the first prompt (E12), so a launch whose hooks Codex ignores would never show as not guarded; it is
/// refused here instead. The process runs with the launch's flags, environment and working directory, at most
/// `wait`, and is killed afterwards. When the check itself cannot run (Codex missing, no answer in time, a Codex
/// without `hooks/list`), the launch is refused too, with the reason (fail closed).
pub fn check_codex_hooks(
    program: &Path,
    flags: &[String],
    env: &BTreeMap<String, String>,
    env_remove: &[String],
    workdir: &Path,
    expected: &[String],
    wait: Duration,
) -> io::Result<()> {
    let fail = |why: String| {
        io::Error::other(format!(
            "the launch was refused because PartnerIT could not check that Codex will run its guard hooks: {why}. Check that Codex \
             CLI is installed and works (`codex --version`), then start the agent again."
        ))
    };
    let answer = hooks_list(program, flags, env, env_remove, workdir, wait).map_err(fail)?;
    if let Some(e) = answer.get("error") {
        let msg = e.get("message").and_then(Value::as_str).unwrap_or("no message");
        return Err(fail(format!("Codex answered hooks/list with an error ({})", msg.chars().take(300).collect::<String>())));
    }
    let data = answer.pointer("/result/data").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut listed: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();
    for entry in &data {
        for h in entry.get("hooks").and_then(Value::as_array).into_iter().flatten() {
            let Some(key) = h.get("key").and_then(Value::as_str) else { continue };
            let trust = h.get("trustStatus").and_then(Value::as_str).unwrap_or("unknown").to_string();
            let enabled = h.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            listed.insert(key.to_string(), (trust, enabled));
        }
        for field in ["errors", "warnings"] {
            for n in entry.get(field).and_then(Value::as_array).into_iter().flatten() {
                let text = n.as_str().map(str::to_string).unwrap_or_else(|| n.to_string());
                notes.push(text.chars().take(300).collect());
            }
        }
    }
    let mut problems = Vec::new();
    for key in expected {
        // `<path>:<label>:<group>:<handler>`: the third field from the end.
        let label = key.rsplit(':').nth(2).unwrap_or(key);
        match listed.get(key) {
            // It guards nothing: a Codex that does not know this event only shows an interrupted agent as working for longer.
            None if label == "interrupt" => {}
            None => problems.push(format!("{label}: not loaded")),
            Some((trust, _)) if trust != "trusted" => problems.push(format!("{label}: {trust}")),
            Some((_, false)) => problems.push(format!("{label}: disabled")),
            Some(_) => {}
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    notes.truncate(3);
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Codex would not run the application's guard hooks ({}), and it skips such hooks without a word, so the agent would \
             not be guarded; the launch was refused. A hook that is untrusted or modified means this Codex computes hook trust \
             differently from what PartnerIT knows (Codex CLI 0.177.4); one that is not loaded or disabled means a managed \
             or other setting turns it off.{}",
            problems.join(", "),
            if notes.is_empty() { String::new() } else { format!(" Codex said: {}", notes.join("; ")) }
        ),
    ))
}

/// Longest line read from `codex app-server`; the hook list of a launch is a few kilobytes.
const MAX_LINE: u64 = 4 * 1024 * 1024;

/// Runs `<program> app-server <flags>`, sends `initialize`, `initialized` and `hooks/list` for `workdir`, and returns
/// the answer to `hooks/list`. The error is a short reason for [`check_codex_hooks`].
fn hooks_list(
    program: &Path,
    flags: &[String],
    env: &BTreeMap<String, String>,
    env_remove: &[String],
    workdir: &Path,
    wait: Duration,
) -> Result<Value, String> {
    let workdir = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    if !workdir.is_dir() {
        return Err(format!("the working directory {} does not exist", workdir.display()));
    }
    let mut cmd = crate::launcher::command(program);
    cmd.arg("app-server").args(flags).current_dir(&workdir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for k in env_remove {
        cmd.env_remove(k);
    }
    cmd.envs(env);
    let mut child = cmd.spawn().map_err(|e| format!("{} could not be started ({e})", program.display()))?;
    // Windows (job-213): through npm's launcher the child is Node.js, which starts Codex's own program; the job ends
    // both when the check is over.
    #[cfg(windows)]
    let _job = crate::win::KillOnDrop::contain(&child).ok();
    let started = Instant::now();
    let result = (|| {
        let mut stdin = child.stdin.take().ok_or("no input to Codex")?;
        let stdout = child.stdout.take().ok_or("no output from Codex")?;
        let (tx, rx) = mpsc::channel::<String>();
        // The reader is not joined: a child of Codex that kept the output open would block it, and the answer is all
        // that is needed. It ends when the output closes (Codex is killed below).
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match r.by_ref().take(MAX_LINE).read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if tx.send(line).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let version = env!("CARGO_PKG_VERSION");
        let lines = [
            json!({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "partnerit", "version": version}}}),
            json!({"method": "initialized", "params": {}}),
            json!({"id": 2, "method": "hooks/list", "params": {"cwds": [workdir]}}),
        ];
        for l in lines {
            writeln!(stdin, "{l}").and_then(|()| stdin.flush()).map_err(|_| "Codex closed its input".to_string())?;
        }
        loop {
            let left = wait.saturating_sub(started.elapsed());
            match rx.recv_timeout(left) {
                Ok(line) => {
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
                    if v.get("id") == Some(&json!(2)) {
                        drop(stdin);
                        return Ok(v);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(format!("Codex did not list its hooks within {} s", wait.as_secs())),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("Codex ended before it listed its hooks".to_string()),
            }
        }
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_windows_the_instructions_are_in_the_file_and_not_on_the_command_line() {
        assert!(developer_instructions(true).len() < 500 && developer_instructions(false) == INSTRUCTIONS.as_str());
        let text = home_instructions(true, &["FAKE own", "FAKE clusters"]).unwrap();
        assert_eq!(text, format!("{}\n\nFAKE own\n\nFAKE clusters\n", INSTRUCTIONS.trim_end()));
        assert_eq!(home_instructions(false, &["FAKE own"]).as_deref(), Some("FAKE own\n"));
        assert_eq!(home_instructions(false, &[]), None);
    }
}
