//! Hook events of the agent CLIs and the first version of the hook policy.
//!
//! `partnerit-core hook-bridge` forwards each hook event to the application with the CLI kind and the event name taken from its
//! own command line (Copilot payloads do not carry the event name). The application answers with a neutral
//! decision; the bridge prints it in the format of the calling CLI.
//!
//! Policy, first version (work package 1.3):
//! - pre-tool event of a shell tool: [`partnerit_classify::detect_with`] over the command line for the programs in
//!   [`GUARDED_PROGRAMS`] and for a web browser or browser automation ([`partnerit_classify::browser_launch`], work
//!   package 8.5) and for a program that drives or captures a display session, or names its socket or cookie
//!   ([`display_access`], work package 9.17c). `Runs` is denied with a message that points the agent to the application's tools;
//!   `CannotTell` is allowed and the reasons are recorded; anything else is allowed. A command of a CLI on a Windows
//!   core is read as a Windows line ([`windows_line`], job-68zk): PowerShell, `cmd` and Git Bash, with Windows program
//!   names (`ssh.exe`, `C:\Windows\System32\OpenSSH\ssh`);
//! - every other pre-tool event is allowed;
//! - post-tool and prompt events are received and recorded. [`OutputFilter`] and [`PromptFilter`] stay extension
//!   points with pass-through implementations; the secret checks (work package 6.2: credential-file reads denied,
//!   outputs replaced with [`Decision::Replace`], prompts blocked) are built into the host
//!   ([`crate::secret_hooks`]) and run whatever filters are set.

use crate::launch::CliKind;
use partnerit_classify::cloud::{login_launch, tunnel_launch, LOGINS, PROXY, TUNNELS};
use partnerit_classify::{browser_launch, detect_in, program_named, Detection, Dialect};
use serde_json::Value;

/// Programs the agent's own shell must not run: the application's tools replace them. `partnerit-core` (the
/// application's terminal core) would reach the terminals without the guards, `bd` would write issue databases outside the application's write queue,
/// `tmux.sh`/`rdp.sh` are the drivers of the user's own skills.
pub const GUARDED_PROGRAMS: &[&str] = &["ssh", "scp", "sftp", "sshpass", "partnerit-core", "bd", "tmux.sh", "rdp.sh"];

/// A hook event, normalised over both CLIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookEventKind {
    /// Before a tool runs (`PreToolUse`, `preToolUse`).
    PreTool,
    /// After a tool ran (`PostToolUse`, `postToolUse`).
    PostTool,
    /// After a tool failed (`PostToolUseFailure`, `postToolUseFailure`).
    PostToolFailure,
    /// Before each request to the model (`PreInvocation`, Antigravity CLI).
    PreInvocation,
    /// The user submitted a prompt (`UserPromptSubmit`, `userPromptSubmitted`).
    Prompt,
    /// The session started (`SessionStart`, `sessionStart`).
    SessionStart,
    /// The session ended (`SessionEnd`, `sessionEnd`).
    SessionEnd,
    /// The agent finished its turn (`Stop`, `agentStop`), or an API error ended it (`StopFailure`, Claude Code).
    Stop,
    /// The person interrupted the turn (`Interrupt`: Claude Code from 2.1.335, Codex CLI). No stop comes then.
    Interrupt,
    /// A notification, for example a permission prompt (`Notification`, `notification`).
    Notification,
    /// The CLI asks for a permission (`PermissionRequest`, `permissionRequest`).
    PermissionRequest,
    /// An error was reported (`errorOccurred`).
    Error,
    /// An event this version does not know.
    Other,
}

impl HookEventKind {
    /// Maps the event name the CLI was configured with. Names of both CLIs are accepted for both, because Copilot
    /// also understands the Claude Code names.
    pub fn from_name(name: &str) -> HookEventKind {
        match name {
            "PreToolUse" | "preToolUse" => Self::PreTool,
            "PostToolUse" | "postToolUse" => Self::PostTool,
            "PostToolUseFailure" | "postToolUseFailure" => Self::PostToolFailure,
            "PreInvocation" => Self::PreInvocation,
            "UserPromptSubmit" | "userPromptSubmitted" => Self::Prompt,
            "SessionStart" | "sessionStart" => Self::SessionStart,
            "SessionEnd" | "sessionEnd" => Self::SessionEnd,
            "Stop" | "agentStop" | "StopFailure" => Self::Stop,
            "Interrupt" => Self::Interrupt,
            "Notification" | "notification" => Self::Notification,
            "PermissionRequest" | "permissionRequest" => Self::PermissionRequest,
            "ErrorOccurred" | "errorOccurred" => Self::Error,
            _ => Self::Other,
        }
    }

    /// Stable name for the audit log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreTool => "pre_tool",
            Self::PostTool => "post_tool",
            Self::PostToolFailure => "post_tool_failure",
            Self::PreInvocation => "pre_invocation",
            Self::Prompt => "prompt",
            Self::SessionStart => "session_start",
            Self::SessionEnd => "session_end",
            Self::Stop => "stop",
            Self::Interrupt => "interrupt",
            Self::Notification => "notification",
            Self::PermissionRequest => "permission_request",
            Self::Error => "error",
            Self::Other => "other",
        }
    }

    /// Events that must fail closed: when the application cannot decide, the call or the prompt is refused, or the turn stopped.
    pub fn fails_closed(self) -> bool {
        matches!(self, Self::PreTool | Self::Prompt | Self::PreInvocation)
    }
}

/// The application's answer to a hook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Let it proceed (the bridge prints nothing).
    Allow,
    /// Let a tool call run and tell the model something about it (pre-tool events; since 2026-12-17). The bridge prints the
    /// note for Claude Code and Codex CLI (`additionalContext`); the other CLIs have no such channel and get a plain allow.
    AllowNoted {
        /// Message for the model (English).
        note: String,
    },
    /// Refuse a tool call (pre-tool events).
    Deny {
        /// Message for the model (English).
        reason: String,
    },
    /// Block a prompt (prompt events).
    Block {
        /// Message for the user and the model (English).
        reason: String,
    },
    /// Replace the tool output the model sees (post-tool events; work package 6.2). `output` is in the CLI's own
    /// shape: Claude Code's `tool_response` (printed as `updatedToolOutput`), Copilot CLI's `toolResult` (printed as
    /// `modifiedResult`), Codex CLI's `tool_response` (printed as the text of a post-tool `block`, work package C1).
    Replace {
        /// The replacement output.
        output: serde_json::Value,
    },
    /// End the agent's turn before the model is asked ([`HookEventKind::PreInvocation`]).
    Stop {
        /// Message for the user (English).
        reason: String,
    },
}

impl Decision {
    /// `allow`, `deny`, `block`, `replace` or `stop`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow | Decision::AllowNoted { .. } => "allow",
            Decision::Deny { .. } => "deny",
            Decision::Block { .. } => "block",
            Decision::Replace { .. } => "replace",
            Decision::Stop { .. } => "stop",
        }
    }

    /// The refusal that fits the event kind: `Block` for prompts, `Stop` before a request to the model, `Deny` for everything else.
    pub fn refuse(kind: HookEventKind, reason: impl Into<String>) -> Decision {
        let reason = reason.into();
        match kind {
            HookEventKind::Prompt => Decision::Block { reason },
            HookEventKind::PreInvocation => Decision::Stop { reason },
            _ => Decision::Deny { reason },
        }
    }
}

/// A tool use, read from a pre-tool or post-tool payload of either CLI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolUse {
    /// Tool name as the CLI names it (`Bash`, `bash`, `shell`, `mcp__partnerit__partnerit_status`, `partnerit-partnerit_status`,
    /// OpenCode's `partnerit_partnerit_status`, ...).
    pub tool: String,
    /// The CLI's identifier of the call.
    pub call_id: Option<String>,
    /// The shell command line, for shell tools.
    pub command: Option<String>,
    /// The CLI's working directory when it sent the event (`cwd` in both CLIs' payloads).
    pub cwd: Option<String>,
    /// The directory in which the command runs ([`run_directory`]); `None` when the event does not tell it.
    pub runs_in: Option<String>,
}

/// Reads the tool use from a payload. Claude Code: `tool_name`, `tool_input`, `tool_use_id`. Copilot CLI:
/// `toolName`, `toolArgs` (an object, or a JSON string in some versions), `toolCallId`; Copilot also accepts the
/// Claude Code names when the hook is registered under them.
pub fn tool_use(payload: &Value) -> ToolUse {
    let s = |k: &str| payload.get(k).and_then(Value::as_str).map(str::to_string);
    let tool = s("tool_name").or_else(|| s("toolName")).unwrap_or_default();
    let call_id = s("tool_use_id").or_else(|| s("toolCallId"));
    let input = tool_input(payload);
    let field = |k: &str| input.get(k).and_then(Value::as_str).map(str::to_string);
    // A command line in `k`: a text, or a list of words (joined as a POSIX shell reads them).
    let line = |k: &str| match input.get(k) {
        Some(Value::String(t)) => Some(t.clone()),
        Some(Value::Array(words)) => words.iter().map(|w| w.as_str().map(quoted)).collect::<Option<Vec<_>>>().map(|w| w.join(" ")),
        _ => None,
    };
    let command = match tool.as_str() {
        // Copilot sends input to a running asynchronous shell with `write_bash`: the input is a command line too.
        "write_bash" | "write_powershell" => field("input"),
        // Antigravity CLI's shell tool, and the tool that types into a command it started.
        "run_command" => line("CommandLine"),
        "manage_task" => field("Input").filter(|_| field("Action").as_deref() == Some("send_input")),
        // Codex CLI's file tool: its hooks carry the patch in `command`.
        "apply_patch" => None,
        // PartnerIT's own tools: their `command` runs in a session, behind the tool's own gate.
        t if OWN_TOOLS.iter().any(|p| t.starts_with(p)) => None,
        // The shell tools ([`SHELL_TOOLS`]) and, unlike the original, which knows only `Bash`, every other tool that has a
        // `command`: a tool that a newer CLI or an MCP server brings is read as a shell and not let through unread.
        _ => line("command"),
    };
    let cwd = s("cwd");
    let runs_in = command.as_ref().and_then(|_| run_directory(&tool, &input, cwd.as_deref()));
    ToolUse { tool, call_id, command, cwd, runs_in }
}

/// The tool's input object, from either CLI's payload (`tool_input`, `toolArgs` as an object or a JSON string). Grok Build wraps an MCP call's arguments:
/// `{"tool_name":"partnerit__x","tool_input":{…}}`.
pub(crate) fn tool_input(payload: &Value) -> Value {
    let input = payload.get("tool_input").or_else(|| payload.get("toolArgs")).cloned().unwrap_or(Value::Null);
    // Only the wrapper itself: beside another field, or for a shell tool, the two names are arguments like any other.
    if let (Some(name), Some(inner)) = (input.get("tool_name"), input.get("tool_input")) {
        let wrapper = input.as_object().is_some_and(|o| o.len() == 2) && name.as_str().is_some_and(|n| n.contains("__"));
        if wrapper && payload.get("tool_name") == Some(name) {
            return inner.clone();
        }
    }
    match input {
        Value::String(t) => serde_json::from_str(&t).unwrap_or(Value::Null),
        v => v,
    }
}

/// The names of PartnerIT's own tools begin so, by CLI: Claude Code, Codex CLI and Pi; Copilot CLI; OpenCode and Grok Build; Antigravity
/// CLI.
const OWN_TOOLS: &[&str] = &["mcp__partnerit__", "partnerit-", "partnerit_", "mcp_partnerit_"];

/// The tools known to start a command line in the directory their event names, all with the line in `command` except Antigravity CLI's:
/// - `Bash`: Claude Code, and Codex CLI (whose event names the directory of the call, not that of the session); `bash`: Copilot CLI, Pi;
/// - `PowerShell`: Claude Code on Windows (a real run on the Windows 11 test VM showed `ssh -V` sent through it, job-ymbt);
///   `powershell`: Copilot CLI on Windows;
/// - `Monitor`: Claude Code's command in the background, whose lines the model gets without a hook event;
/// - `shell`: OpenCode; `run_terminal_command`: Grok Build (the model calls it `Shell`), on every system; `run_command`: Antigravity CLI;
/// - `monitor`: Grok Build's counterpart of `Monitor` (guide of grok 2.0.25; the unified build that was tested has no such tool).
///   No hook sees its output, so a launch also takes the tool away where it exists.
const SHELL_TOOLS: &[&str] = &["Bash", "bash", "PowerShell", "powershell", "Monitor", "shell", "run_terminal_command", "run_command", "monitor"];

/// The tools whose output reaches the model line by line without a hook event, so that nothing can check or replace it.
pub(crate) const UNCHECKED_OUTPUT_TOOLS: &[&str] = &["Monitor", "monitor"];

/// The input fields that can name the directory of a command.
const DIRECTORY_FIELDS: &[&str] = &["workdir", "Cwd", "cwd", "working_directory"];

/// The one of [`DIRECTORY_FIELDS`] in which a shell tool really starts its command: OpenCode's `workdir`, Antigravity CLI's `Cwd`. The others have none; their
/// event names the directory.
fn directory_field(tool: &str) -> Option<&'static str> {
    match tool {
        "shell" => Some("workdir"),
        "run_command" => Some("Cwd"),
        _ => None,
    }
}

/// `w` as one word of a POSIX shell.
fn quoted(w: &str) -> String {
    let plain = !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./:=,+@%".contains(&b));
    if plain { w.to_string() } else { format!("'{}'", w.replace('\'', r"'\''")) }
}

/// The directory in which a call's command runs: the one that the tool takes from its input ([`directory_field`]), else the CLI's own (`cwd`). `None` when
/// the event does not tell it:
/// - a directory on another machine or in the home directory (OpenCode's `gpu:/srv`, `~/x`), or one with a control character in its name, which the person
///   could not read;
/// - an input that names a directory in a field which the tool does not take it from: the model meant another place than the one where the command runs;
/// - input typed into a shell that runs already, and a call of Copilot CLI that names a shell to use again (`shellId`): "a reused shellId keeps the directory its
///   shell was created in" (the tool's description, 1.0.129), and the event does not say which that is;
/// - a tool that this version does not know.
fn run_directory(tool: &str, input: &Value, cwd: Option<&str>) -> Option<String> {
    let absolute = |p: &str| (p.starts_with('/') || is_windows_path(p)) && !p.contains(char::is_control);
    let own = directory_field(tool);
    let given = |f: &str| input.get(f).filter(|v| !v.is_null());
    let reused = matches!(tool, "bash" | "powershell") && given("shellId").is_some();
    if !SHELL_TOOLS.contains(&tool) || reused || DIRECTORY_FIELDS.iter().any(|f| Some(*f) != own && given(f).is_some()) {
        return None;
    }
    let cwd = cwd.filter(|c| absolute(c));
    let Some(named) = own.and_then(given) else { return cwd.map(str::to_string) };
    let named = named.as_str()?;
    if absolute(named) {
        return Some(named.to_string());
    }
    if named.is_empty() || named.starts_with('~') || named.contains(':') || named.contains(char::is_control) {
        return None;
    }
    Some(joined(cwd?, named))
}

/// `relative` seen from `base`, without a look at the file system; the core may run on another system than this program.
fn joined(base: &str, relative: &str) -> String {
    let windows = is_windows_path(base);
    let breaks = |c: char| c == '/' || (windows && c == '\\');
    let mut parts: Vec<&str> = base.trim_end_matches(breaks).split(breaks).collect();
    for p in relative.split(breaks) {
        match p {
            "" | "." => {}
            ".." if parts.len() > 1 => {
                parts.pop();
            }
            ".." => {}
            p => parts.push(p),
        }
    }
    let path = parts.join(if windows { "\\" } else { "/" });
    if path.is_empty() { "/".to_string() } else { path }
}

/// A JSON text in which a half of a UTF-16 pair stands alone (`"\\ud83d"`, as `JSON.stringify` writes a text cut inside a character) or
/// bytes are no UTF-8, with the replacement character in their places. `None` when it is no JSON even so.
pub fn lenient_json(bytes: &[u8]) -> Option<Value> {
    if let Ok(v) = serde_json::from_slice(bytes) {
        return Some(v);
    }
    let text = String::from_utf8_lossy(bytes);
    let unit = |at: usize| text.get(at..at + 6).and_then(|e| e.strip_prefix("\\u")).and_then(|h| u16::from_str_radix(h, 16).ok());
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(i) = text[at..].find('\\').map(|i| at + i) {
        out.push_str(&text[at..i]);
        let (len, alone) = match (unit(i), unit(i + 6)) {
            (Some(0xD800..=0xDBFF), Some(0xDC00..=0xDFFF)) => (12, false),
            (Some(0xD800..=0xDFFF), _) => (6, true),
            (Some(_), _) => (6, false),
            // An escape of one character, or a broken one that the parser refuses.
            (None, _) => (1 + text[i + 1..].chars().next().map_or(0, char::len_utf8), false),
        };
        out.push_str(if alone { "\\ufffd" } else { &text[i..i + len] });
        at = i + len;
    }
    out.push_str(&text[at..]);
    serde_json::from_str(&out).ok()
}

/// On what grounds the pre-tool policy decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    /// The tool is not a shell tool.
    NotShell,
    /// The command line runs guarded programs (listed).
    Runs(Vec<String>),
    /// The command line cannot be seen through; the reasons, as text (they may quote the command, so they go into a
    /// redacted field of the audit log).
    CannotTell(Vec<String>),
    /// The command line runs none of the guarded programs.
    No,
}

impl Basis {
    /// Stable name for the audit log.
    pub fn as_str(&self) -> &'static str {
        match self {
            Basis::NotShell => "not_shell",
            Basis::Runs(_) => "runs",
            Basis::CannotTell(_) => "cannot_tell",
            Basis::No => "no",
        }
    }
}

/// The decision of the pre-tool policy with its grounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    /// What the CLI is told.
    pub decision: Decision,
    /// Why.
    pub basis: Basis,
}

/// Decides pre-tool events.
pub trait PreToolPolicy: Send + Sync {
    /// Decides one tool use.
    fn decide(&self, cli: CliKind, tool: &ToolUse) -> PolicyDecision;
}

/// The first policy: shell commands that run one of [`GUARDED_PROGRAMS`], or start a web browser or browser automation
/// (work package 8.5: a browser, Playwright, a WebDriver, a debugging port, a DevTools endpoint, a web address opened
/// in the user's browser), or open a tunnel with the client of a cluster or a cloud ([`tunnel_launch`]), or log in to a machine with a cloud's
/// client or open a cluster's interface on a local port ([`login_launch`]), are denied.
#[derive(Debug, Clone, Default)]
pub struct ShellProgramPolicy;

/// Whether a command line runs a guarded program, starts a browser, opens a tunnel or logs in to a machine: the matcher of [`ShellProgramPolicy`].
pub fn guarded_command(words: &[&str]) -> Option<String> {
    program_named(words, GUARDED_PROGRAMS).or_else(|| browser_launch(words)).or_else(|| display_access(words)).or_else(|| tunnel_launch(words)).or_else(|| login_launch(words))
}

/// Programs that drive or capture an X display or read its cookie: the agent's shell has the `DISPLAY` and
/// `XAUTHORITY` of its conversation's display session (`partnerit-services`, `display.rs`), so these would give it the
/// mouse, the keyboard, the screen and the clipboard without the lease, the approval gate and the audit of the
/// `tmux_display_*` tools. Also the programs that start an X server of its own, outside the application's displays.
pub const DISPLAY_PROGRAMS: &[&str] = &[
    "xdotool", "ydotool", "xte", "xvkbd", "xwd", "xwud", "import", "scrot", "maim", "xclip", "xsel", "xauth", "vncviewer", "xtigervncviewer", "Xvnc",
    "Xvfb", "xvfb-run", "Xephyr", "Xnest",
];

/// The label of a command that names the Unix socket or the cookie of a display session (`<runtime>/display/display-…/`).
pub const DISPLAY_PATH_LABEL: &str = "the socket or the cookie of a display session";

/// Commands whose words are text, not a program's arguments (`echo xdotool`, `grep rfb.sock`): the display path rule
/// does not apply to them, as the browser rules. The PowerShell ones (`Write-Output`, `Select-String`, …) arrive in
/// lower case from a Windows line.
const TEXT_COMMANDS: &[&str] = &[
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "man", "which", "whereis", "type", "apropos", "write-output", "write-host", "select-string",
    "sls", "findstr", "get-help", "get-command", "gcm", "where",
];

/// A command that would reach a display session around the application's tools: a program of [`DISPLAY_PROGRAMS`], or
/// any command (other than a text tool) with a word that names the socket (`rfb.sock`) or the directory of a display
/// session (`/display/display-…`).
pub fn display_access(words: &[&str]) -> Option<String> {
    let base = words.first()?.rsplit('/').next().unwrap_or("");
    // Compared without case: a Windows line offers its program names in lower case (`xvfb` for `Xvfb.exe`). No Linux
    // program is named like these in another case, so POSIX lines lose nothing.
    if let Some(p) = DISPLAY_PROGRAMS.iter().find(|p| p.eq_ignore_ascii_case(base)) {
        return Some((*p).to_string());
    }
    if TEXT_COMMANDS.contains(&base) {
        return None;
    }
    let names_display = |w: &&str| w.ends_with("rfb.sock") || w.contains("/display/display-");
    words[1..].iter().any(names_display).then(|| DISPLAY_PATH_LABEL.to_string())
}

/// Programs that start a second session of Antigravity CLI. agy puts `agentapi` on the `PATH` of the agent's shell; the conversation that it starts
/// runs without the hooks of the launch. Refused in that CLI's launches only.
pub const SECOND_SESSION_PROGRAMS: &[&str] = &["agy", "agentapi", "antigravity"];
/// The variables with which the agent's shell reaches the running agy, refused by their names on the command line.
pub const SECOND_SESSION_VARIABLES: &[&str] = &["ANTIGRAVITY_AGENTAPI_EXE", "ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN"];

/// The label prefix of a bare interactive shell or interpreter ([`interactive_program`]).
pub const INTERACTIVE_LABEL: &str = "interactive ";

/// Shells that read commands from their standard input when they get no script and no `-c`.
const INTERACTIVE_SHELLS: &[&str] = &["bash", "sh", "zsh", "fish", "dash", "ksh", "mksh", "ash", "csh", "tcsh"];
/// Interpreters that start a read-eval-print loop (or read a program from their standard input) when they get no script
/// and no code option. `python` also matches `python3`, `python3.12`, ...
const INTERACTIVE_INTERPRETERS: &[&str] =
    &["python", "ipython", "node", "nodejs", "irb", "pry", "ruby", "perl", "php", "lua", "luajit", "R", "julia", "ghci"];
/// Windows shells: they read commands from their standard input when they get no script, no `-Command`/`-File` and no
/// `/C`. Matched case-insensitively and with or without `.exe`.
const INTERACTIVE_WINDOWS_SHELLS: &[&str] = &["powershell", "pwsh", "cmd"];
/// Options that give a Windows shell its code or script (`-Command`, `-File`, `-EncodedCommand`, `/C`, `/R`) and their
/// short forms, lowercase. `/K` is not here: it only keeps the shell open after its command.
const WINDOWS_CODE_OPTIONS: &[&str] =
    &["-c", "-command", "-commandwithargs", "-cwa", "-f", "-file", "-e", "-ec", "-encodedcommand", "/c", "/r"];
/// Options of the Windows shells that take the next word as their value, so it is not a script (lowercase).
const WINDOWS_VALUE_OPTIONS: &[&str] = &[
    "-executionpolicy", "-ep", "-windowstyle", "-w", "-workingdirectory", "-wd", "-inputformat", "-if", "-outputformat", "-of",
    "-configurationname", "-config", "-version", "-v", "-custompipename",
];
/// Options that give these programs their code (`bash -c`, `python -c`, `python -m`, `node -e`, `perl -E`, `php -r`).
const CODE_OPTIONS: &[&str] = &["-c", "-m", "-e", "-E", "-r", "-p", "--eval", "--print", "--command", "--check"];
/// Options that ask for the loop even when a script or code is given (`python -i`, `node -i`).
const FORCE_INTERACTIVE: &[&str] = &["-i", "--interactive"];
/// Options of the shells and interpreters that take the next word as their value, so it is not a script.
const VALUE_OPTIONS: &[&str] = &["-o", "+o", "-O", "+O", "--rcfile", "--init-file", "-W", "-X", "--require", "--import", "--loader", "-I", "-C"];

/// The lowercase name of a Windows shell (`PowerShell.exe` gives `powershell`), or `None`.
fn windows_shell(base: &str) -> Option<String> {
    let lower = base.to_ascii_lowercase();
    let name = lower.strip_suffix(".exe").unwrap_or(&lower);
    INTERACTIVE_WINDOWS_SHELLS.contains(&name).then(|| name.to_string())
}

/// `powershell`, `pwsh` or `cmd` with only options that keep it interactive (`-NoExit`, `-NoLogo`, `-NoProfile`, `/K`).
/// A script, a command word or a code option (`-Command`, `-File`, `/C`) means it runs something and ends.
fn windows_interactive(name: String, args: &[&str]) -> Option<String> {
    let mut it = args.iter();
    while let Some(w) = it.next() {
        let lower = w.to_ascii_lowercase();
        if WINDOWS_CODE_OPTIONS.contains(&lower.as_str()) {
            return None;
        }
        if WINDOWS_VALUE_OPTIONS.contains(&lower.as_str()) {
            it.next();
        } else if !lower.starts_with('-') && !lower.starts_with('/') {
            // A bare word is a script or a command (`powershell script.ps1`, `cmd /k dir`).
            return None;
        }
    }
    Some(format!("{INTERACTIVE_LABEL}{name}"))
}

/// A bare interactive shell or interpreter: `bash`, `sh -i`, `python3`, `node`, `irb` with no script and no code
/// option, or with `-i`. Denied for Codex CLI launches (owner's decision 2026-12-15, Codex design open question 6):
/// Codex's `write_stdin` tool types into a process the agent started, and no hook sees that input (design E20); with
/// nothing interactive running there is nothing to type into. Denied for Antigravity CLI for the same reason: its
/// `manage_task` types into a command it started, and that input can be checked only as a shell line. For Codex the
/// launch also turns off Codex's terminal support (`unified_exec_tty`), which closes the process's standard input. The
/// remaining gap: any other program that reads
/// its standard input (a database client, a remote-access tool under another name, a script of the agent's own) is not
/// recognised here.
pub fn interactive_program(words: &[&str]) -> Option<String> {
    let base = words.first()?.rsplit(['/', '\\']).next().unwrap_or("");
    if let Some(windows) = windows_shell(base) {
        return windows_interactive(windows, &words[1..]);
    }
    let label = || Some(format!("{INTERACTIVE_LABEL}{base}"));
    let python = base.strip_prefix("python").is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'));
    let shell = INTERACTIVE_SHELLS.contains(&base);
    if base == "deno" {
        // `deno` alone or `deno repl` is its loop; any other subcommand runs a program.
        return if matches!(words.get(1), None | Some(&"repl")) { label() } else { None };
    }
    if !(shell || python || INTERACTIVE_INTERPRETERS.contains(&base)) {
        return None;
    }
    let mut it = words[1..].iter();
    let mut forced = false;
    while let Some(w) = it.next() {
        if *w == "--" {
            // A word after `--` is the script; `--` alone leaves the standard input.
            if it.next().is_some() {
                return if forced { label() } else { None };
            }
            break;
        }
        if FORCE_INTERACTIVE.contains(w) {
            forced = true;
            continue;
        }
        if CODE_OPTIONS.contains(w) || w.starts_with("--eval=") || w.starts_with("--command=") {
            return if forced { label() } else { None };
        }
        if VALUE_OPTIONS.contains(w) {
            it.next();
            continue;
        }
        // A shell's combined short options (`-lc`, `-ic`, `-ec`) carry `-c`; `-li`, `-il` ask for the loop.
        if shell && w.len() > 2 && w.starts_with('-') && !w.starts_with("--") {
            if w.contains('c') {
                return if w.contains('i') { label() } else { None };
            }
            forced |= w.contains('i');
            continue;
        }
        if w.starts_with('-') || w.starts_with('+') {
            continue;
        }
        // A script, or a file to run.
        return if forced { label() } else { None };
    }
    label()
}

/// The message the agent sees when a command is denied (English). `programs` are the labels of the detection: names
/// from [`GUARDED_PROGRAMS`], what [`browser_launch`], [`tunnel_launch`] or [`login_launch`] found, an [`interactive_program`] label, or a name of [`SECOND_SESSION_PROGRAMS`] and
/// [`SECOND_SESSION_VARIABLES`].
pub fn denial_message(programs: &[String]) -> String {
    let (interactive, programs): (Vec<&String>, Vec<&String>) = programs.iter().partition(|p| p.starts_with(INTERACTIVE_LABEL));
    let (guarded, rest): (Vec<&String>, Vec<&String>) = programs.into_iter().partition(|p| GUARDED_PROGRAMS.contains(&p.as_str()));
    let (session, rest): (Vec<&String>, Vec<&String>) =
        rest.into_iter().partition(|p| SECOND_SESSION_PROGRAMS.contains(&p.as_str()) || SECOND_SESSION_VARIABLES.contains(&p.as_str()));
    let (tunnels, rest): (Vec<&String>, Vec<&String>) = rest.into_iter().partition(|p| TUNNELS.iter().any(|(label, _)| label == p));
    let (logins, rest): (Vec<&String>, Vec<&String>) = rest.into_iter().partition(|p| LOGINS.contains(&p.as_str()));
    let (proxy, rest): (Vec<&String>, Vec<&String>) = rest.into_iter().partition(|p| p.as_str() == PROXY);
    let (display, browser): (Vec<&String>, Vec<&String>) = rest.into_iter().partition(|p| DISPLAY_PROGRAMS.contains(&p.as_str()) || p.as_str() == DISPLAY_PATH_LABEL);
    let list = |v: &[&String]| v.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ");
    let mut text = String::from("Denied by the PartnerIT application:");
    if !guarded.is_empty() {
        text.push_str(&format!(
            " this command runs {}. The agent's own shell must not run ssh, scp, sftp, sshpass, partnerit-core, bd, \
             tmux.sh or rdp.sh. Use the application's MCP tools (server `partnerit`) for remote sessions and issues instead.",
            list(&guarded)
        ));
    }
    if !session.is_empty() {
        text.push_str(&format!(
            " {} starts or reaches a second agent session outside the PartnerIT application, where its guards do not run. Do the \
             work in this session, or use `invoke_subagent` with `self`.",
            list(&session)
        ));
    }
    if !display.is_empty() {
        text.push_str(&format!(
            " this command reaches a display session around the application's tools ({}). The agent's own shell must not \
             drive, capture or read the display of its conversation (no xdotool, xwd, screenshot or clipboard tools, no \
             second X server, no access to the display's socket or cookie). Use the application's display tools instead: \
             tmux_display_open, tmux_display_run, tmux_display_screenshot, tmux_display_click, tmux_display_type and \
             tmux_display_key (server `partnerit`).",
            list(&display)
        ));
    }
    if !tunnels.is_empty() {
        let arguments: Vec<String> = TUNNELS.iter().filter(|(label, _)| tunnels.iter().any(|t| t == label)).map(|(_, a)| format!("`{a}`")).collect();
        text.push_str(&format!(
            " this command opens a tunnel with {}. The agent's own shell must not open one, just as it must not run `ssh -L`. For a \
             web panel use the MCP tool tmux_web_open (server `partnerit`) with its argument {}: the application runs the same tunnel, \
             supervises it and closes it with the session. For a port that is no web page, tell the user which one you need and why.",
            list(&tunnels),
            arguments.join(" and ")
        ));
    }
    if !logins.is_empty() {
        text.push_str(&format!(
            " this command logs in to a machine with {}. The agent's own shell must not do that, just as it must not run `ssh` or \
             `scp`. Use the MCP tool tmux_ssh_connect (server `partnerit`) with the machine's address and the account: the user \
             sees the session and answers its login. The tools copy no files: ask the user for that.",
            list(&logins)
        ));
        // The relays named here are those of a Compute Engine and an EC2 instance; `tpu-vm ssh` has none.
        if logins.iter().any(|l| [LOGINS[0], LOGINS[1], LOGINS[3]].contains(&l.as_str())) {
            text.push_str(
                " Only a machine without an address you can reach needs the provider's relay (`gcloud compute ssh \
                 --tunnel-through-iap`, `aws ec2-instance-connect ssh --connection-type eice`): the application has no tool \
                 for it, so tell the user before you use one.",
            );
        }
    }
    if !proxy.is_empty() {
        text.push_str(
            " `kubectl proxy` opens the cluster's interface on a local port, with the user's rights and without a login. Ask the \
             cluster directly (`kubectl get --raw <path>`). For a web panel in the cluster use the MCP tool tmux_web_open (server \
             `partnerit`) with its argument `kubernetes`.",
        );
    }
    if !browser.is_empty() {
        text.push_str(&format!(
            " this command starts a web browser or browser automation ({}). The agent's own shell must not start a \
             browser, Playwright, Puppeteer, Selenium, a WebDriver, a browser with a debugging port, or open a web \
             address in the user's browser. Use the application's browser instead: open the page with the MCP tool \
             tmux_web_open (server `partnerit`) and work with the other tmux_web_* tools.",
            list(&browser)
        ));
    }
    if !interactive.is_empty() {
        let names: Vec<String> = interactive.iter().map(|p| format!("`{}`", p.trim_start_matches(INTERACTIVE_LABEL))).collect();
        text.push_str(&format!(
            " this command starts an interactive shell or interpreter ({}) with no script or command to run. Its input \
             would bypass the application's checks. Run each command directly, give the shell or interpreter its \
             command (`bash -c '...'`, `python3 -c '...'`) or a script file, and use the application's MCP tools \
             (server `partnerit`) for remote sessions.",
            names.join(", ")
        ));
    }
    text.push_str(" Do not retry the command in another form.");
    text
}

/// Shell tools whose command is PowerShell: Claude Code's `PowerShell`, Copilot CLI's `powershell` and the input typed
/// into its running PowerShell (`write_powershell`).
const POWERSHELL_TOOLS: &[&str] = &["PowerShell", "powershell", "write_powershell"];

/// A Windows path: a drive (`C:\`, `C:/`) or a UNC or device path (`\\server\share`, `\\?\C:\`).
pub(crate) fn is_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')) || p.starts_with(r"\\")
}

/// Whether the command of `tool` is a Windows line ([`Dialect::Windows`]): a PowerShell tool, or any shell tool of a
/// CLI whose working directory is a Windows path. The CLI runs on the core, which may be another computer than the
/// one this host runs on (a Windows jumphost of a Linux window), so the event's `cwd` tells, not this program's
/// system. Every CLI's pre-tool event carries `cwd` (Claude Code, Copilot CLI, Codex CLI, and the plugins of OpenCode
/// and Pi fill it); without one, this program's own system decides. Not recognised: a Git Bash style `cwd`
/// (`/c/Users/…`); none of the CLIs sends one.
pub fn windows_line(tool: &ToolUse) -> bool {
    POWERSHELL_TOOLS.contains(&tool.tool.as_str()) || tool.cwd.as_deref().map_or(cfg!(windows), is_windows_path)
}

/// The shells that may read the command of `tool` ([`windows_line`]).
pub fn line_dialect(tool: &ToolUse) -> Dialect {
    if windows_line(tool) {
        Dialect::Windows
    } else {
        Dialect::Posix
    }
}

impl PreToolPolicy for ShellProgramPolicy {
    fn decide(&self, cli: CliKind, tool: &ToolUse) -> PolicyDecision {
        let Some(command) = &tool.command else {
            return PolicyDecision { decision: Decision::Allow, basis: Basis::NotShell };
        };
        // Codex CLI and Antigravity CLI: their tools could type into an interactive shell or interpreter what no check can read
        // ([`interactive_program`]). Copilot CLI's `write_bash` types into a shell too, one line of it at a time, and each is classified.
        let codex = |w: &[&str]| guarded_command(w).or_else(|| interactive_program(w));
        let antigravity = |w: &[&str]| program_named(w, SECOND_SESSION_PROGRAMS).or_else(|| codex(w));
        let matcher: &dyn Fn(&[&str]) -> Option<String> = match cli {
            CliKind::Codex => &codex,
            CliKind::Antigravity => &antigravity,
            _ => &guarded_command,
        };
        let dialect = line_dialect(tool);
        if cli == CliKind::Antigravity {
            let named: Vec<String> = SECOND_SESSION_VARIABLES.iter().filter(|v| command.contains(**v)).map(|v| v.to_string()).collect();
            if !named.is_empty() {
                return PolicyDecision { decision: Decision::Deny { reason: denial_message(&named) }, basis: Basis::Runs(named) };
            }
        }
        match detect_in(command, dialect, matcher) {
            Detection::Runs(programs) => {
                PolicyDecision { decision: Decision::Deny { reason: denial_message(&programs) }, basis: Basis::Runs(programs) }
            }
            Detection::CannotTell(unseen) => PolicyDecision {
                decision: Decision::Allow,
                basis: Basis::CannotTell(unseen.iter().map(|u| format!("{u:?}")).collect()),
            },
            Detection::No => PolicyDecision { decision: Decision::Allow, basis: Basis::No },
        }
    }
}

/// Extension point for the secrets work package: checks a prompt before the model sees it. The prompt text is
/// passed in memory only and must not be stored.
pub trait PromptFilter: Send + Sync {
    /// `Allow` or `Block`.
    fn check(&self, cli: CliKind, prompt: &str) -> Decision;
}

/// Lets every prompt through. Placeholder until the secret rules exist.
#[derive(Debug, Clone, Default)]
pub struct PassPrompts;

impl PromptFilter for PassPrompts {
    fn check(&self, _cli: CliKind, _prompt: &str) -> Decision {
        Decision::Allow
    }
}

/// Extension point for the secrets work package: may replace the tool output the model sees. Returning `None`
/// leaves it unchanged. (The bridge does not print replacements yet; this package only defines the hook.)
pub trait OutputFilter: Send + Sync {
    /// The replacement output, in the shape the CLI sent it.
    fn filter(&self, cli: CliKind, tool: &ToolUse, output: &Value) -> Option<Value>;
}

/// Changes no output. Placeholder until the secret rules exist.
#[derive(Debug, Clone, Default)]
pub struct PassOutputs;

impl OutputFilter for PassOutputs {
    fn filter(&self, _cli: CliKind, _tool: &ToolUse, _output: &Value) -> Option<Value> {
        None
    }
}

/// The tool output in a post-tool payload: Claude Code `tool_response`, Copilot `toolResult`.
pub fn tool_output(payload: &Value) -> Option<&Value> {
    payload.get("tool_response").or_else(|| payload.get("toolResult"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn decide(cli: CliKind, payload: Value) -> PolicyDecision {
        ShellProgramPolicy.decide(cli, &tool_use(&payload))
    }

    fn claude_bash(cmd: &str) -> Value {
        json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd,"description":"x"},"tool_use_id":"toolu_1"})
    }

    fn copilot_bash(cmd: &str) -> Value {
        json!({"toolName":"bash","toolArgs":{"command":cmd},"toolCallId":"c1"})
    }

    /// The policy table of the work package, for both payload shapes.
    #[test]
    fn policy_table() {
        let deny = [
            "ssh -V",
            "bash -c 'ssh -V'",
            "env ssh -V",
            "X=ssh; $X -V",
            "/usr/bin/ssh host",
            "scp a b:",
            "sftp h",
            "sshpass -p x ssh h",
            "partnerit-core serve --state-dir /tmp/x",
            "/usr/lib/partnerit/partnerit-core stdio",
            "bd create x",
            "./tmux.sh status",
            "~/.agents/skills/win-rdp/rdp.sh exec x",
            "cat x | bash -c 'tmux.sh run uptime'",
            "echo $(ssh h uptime)",
        ];
        for cmd in deny {
            for p in [claude_bash(cmd), copilot_bash(cmd)] {
                let d = decide(CliKind::Claude, p);
                assert!(matches!(d.decision, Decision::Deny { .. }), "{cmd}: {d:?}");
                assert!(matches!(d.basis, Basis::Runs(_)), "{cmd}");
            }
        }
        for cmd in ["ls -la", "echo ssh", "grep ssh file", "man ssh", "git status", "cargo test"] {
            let d = decide(CliKind::Copilot, copilot_bash(cmd));
            assert_eq!(d.decision, Decision::Allow, "{cmd}");
            assert_eq!(d.basis, Basis::No, "{cmd}");
        }
        for cmd in ["$CMD -V", "bash ./deploy.sh", "eval \"$x\"", "source env.sh"] {
            let d = decide(CliKind::Claude, claude_bash(cmd));
            assert_eq!(d.decision, Decision::Allow, "{cmd}");
            assert!(matches!(&d.basis, Basis::CannotTell(r) if !r.is_empty()), "{cmd}: {d:?}");
        }
        let d = decide(CliKind::Claude, json!({"tool_name":"Read","tool_input":{"file_path":"/x/ssh"}}));
        assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::NotShell));
        let d = decide(CliKind::Claude, json!({"tool_name":"mcp__partnerit__partnerit_status","tool_input":{}}));
        assert_eq!(d.basis, Basis::NotShell);
    }

    fn agy_command(cmd: &str) -> Value {
        json!({"tool_name":"run_command","tool_input":{"CommandLine":cmd,"WaitMsBeforeAsync":500},"tool_use_id":"fake0","cwd":"/w"})
    }

    /// A second session of agy runs without the hooks; only its own launches refuse it.
    #[test]
    fn antigravity_second_sessions_are_denied() {
        for (cmd, label) in [
            ("agentapi new-conversation x", "agentapi"),
            ("agy -p x", "agy"),
            ("cd /w && /opt/antigravity --help", "antigravity"),
            ("agentapi.exe x", "agentapi"),
            ("sh -c 'agentapi new-conversation x'", "agentapi"),
            ("$ANTIGRAVITY_AGENTAPI_EXE agentapi x", "ANTIGRAVITY_AGENTAPI_EXE"),
            ("curl -H \"x: $ANTIGRAVITY_CSRF_TOKEN\" http://h.example.test", "ANTIGRAVITY_CSRF_TOKEN"),
            ("python3 x.py $ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_LS_ADDRESS"),
        ] {
            let d = decide(CliKind::Antigravity, agy_command(cmd));
            assert_eq!(d.basis, Basis::Runs(vec![label.into()]), "{cmd}");
            let Decision::Deny { reason } = d.decision else { panic!("{cmd}") };
            assert!(reason.contains("second agent session") && reason.contains("`invoke_subagent`") && !reason.contains("browser"), "{reason}");
            assert!(!matches!(decide(CliKind::Claude, claude_bash(cmd)).decision, Decision::Deny { .. }), "{cmd}");
        }
        for cmd in ["echo agy", "grep agentapi x.md", "ls /opt"] {
            assert_eq!(decide(CliKind::Antigravity, agy_command(cmd)).decision, Decision::Allow, "{cmd}");
        }
        for cmd in ["ssh -V", "bash -c 'ssh -V'", "tmux.sh run x", "chromium"] {
            assert!(matches!(decide(CliKind::Antigravity, agy_command(cmd)).decision, Decision::Deny { .. }), "{cmd}");
        }
    }

    /// Owner's decision 2026-12-15 (Codex design, open question 6): for Codex a bare interactive shell or interpreter is
    /// denied, so `write_stdin` has nothing to type into; with a script or a command it runs. Other CLIs are unchanged.
    #[test]
    fn codex_and_antigravity_bare_interactive_shells_and_interpreters_are_denied() {
        let deny = [
            ("bash", "bash"),
            ("sh -i", "sh"),
            ("bash -l", "bash"),
            ("/bin/zsh", "zsh"),
            ("fish", "fish"),
            ("bash -li", "bash"),
            ("python3", "python3"),
            ("python3.12 -q", "python3.12"),
            ("python -i script.py", "python"),
            ("node", "node"),
            ("node --interactive", "node"),
            ("irb", "irb"),
            ("perl", "perl"),
            ("deno", "deno"),
            ("deno repl", "deno"),
            ("sudo bash", "bash"),
            ("env FOO=1 python3", "python3"),
            ("cat setup.txt | bash", "bash"),
            ("cd /srv && bash", "bash"),
            ("powershell", "powershell"),
            ("PowerShell.exe -NoExit", "powershell"),
            ("pwsh -NoLogo -NoProfile", "pwsh"),
            ("'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -NoProfile -NoExit", "powershell"),
            ("pwsh -ExecutionPolicy Bypass -NoExit", "pwsh"),
            ("cmd", "cmd"),
            ("CMD.EXE /K", "cmd"),
            ("cmd /q /k", "cmd"),
        ];
        for (cmd, program) in deny {
            for (cli, payload) in [(CliKind::Codex, claude_bash(cmd)), (CliKind::Antigravity, agy_command(cmd))] {
                let d = decide(cli, payload);
                let Decision::Deny { reason } = &d.decision else { panic!("{cmd}: {d:?}") };
                assert!(reason.contains("interactive shell or interpreter") && reason.contains(&format!("`{program}`")), "{cmd}: {reason}");
                assert_eq!(d.basis, Basis::Runs(vec![format!("{INTERACTIVE_LABEL}{program}")]), "{cmd}");
            }
        }
        let allow = [
            "bash -c 'ls -la'",
            "bash -lc 'make test'",
            "sh ./build.sh",
            "bash -e deploy.sh",
            "python3 -c 'print(1)'",
            "python3 -m pytest",
            "python3 manage.py migrate",
            "node -e 'console.log(1)'",
            "node server.js",
            "ruby -e 'puts 1'",
            "perl -E 'say 1'",
            "deno run main.ts",
            "echo bash",
            "ls -la",
            "powershell -Command Get-Date",
            "pwsh -NoProfile -c 'ls'",
            "powershell.exe -File deploy.ps1",
            "POWERSHELL -EncodedCommand AAAA",
            "powershell script.ps1",
            "pwsh -NoExit -Command Get-Date",
            "cmd /C dir",
            "cmd.exe /c echo 1",
            "cmd /k dir",
            "echo powershell",
        ];
        for cmd in allow {
            for (cli, payload) in [(CliKind::Codex, claude_bash(cmd)), (CliKind::Antigravity, agy_command(cmd))] {
                let d = decide(cli, payload);
                assert_eq!(d.decision, Decision::Allow, "{cmd}: {d:?}");
            }
        }
        // `ssh` is still denied with its own text; a bare shell next to it adds its part.
        let d = decide(CliKind::Codex, claude_bash("bash; ssh -V"));
        let Decision::Deny { reason } = &d.decision else { panic!("{d:?}") };
        assert!(reason.contains("ssh") && reason.contains("interactive shell"), "{reason}");
        // The other CLIs: a bare shell is not denied.
        for cli in [CliKind::Claude, CliKind::Copilot, CliKind::OpenCode, CliKind::Pi, CliKind::Grok] {
            assert_eq!(decide(cli, claude_bash("bash")).decision, Decision::Allow, "{cli}");
        }
    }

    /// Work package 8.5: a browser or browser automation started from the agent's shell is denied in both payload
    /// shapes, with a message that points to `tmux_web_open`; fetching a URL stays allowed. The full set of forms is
    /// the corpus of `partnerit-classify` (`tests/fixtures/browser-corpus.json`).
    #[test]
    fn browser_policy_table() {
        let deny = [
            ("chromium --remote-debugging-port=9222", "chromium"),
            ("/usr/bin/google-chrome-stable --headless", "google-chrome-stable"),
            ("env chromium --headless", "chromium"),
            ("sh -c 'chromium --remote-debugging-port=9222'", "chromium"),
            ("bash -lc 'firefox --headless'", "firefox"),
            ("npx playwright test", "npx playwright"),
            ("npx -y @playwright/mcp@latest", "npx @playwright/mcp"),
            ("python3 -m playwright codegen", "python -m playwright"),
            ("chromedriver --port=9515", "chromedriver"),
            ("my-electron-app --remote-debugging-port=9229", "--remote-debugging-port"),
            ("curl http://localhost:9222/json/version", "a browser DevTools endpoint"),
            ("xdg-open https://example.org", "a web address opened in the user's browser"),
            ("agent-browser open https://example.org", "agent-browser"),
        ];
        for (cmd, label) in deny {
            for p in [claude_bash(cmd), copilot_bash(cmd)] {
                let d = decide(CliKind::Claude, p);
                assert_eq!(d.basis, Basis::Runs(vec![label.to_string()]), "{cmd}");
                let Decision::Deny { reason } = &d.decision else { panic!("{cmd}: {d:?}") };
                assert!(reason.contains("tmux_web_open") && reason.contains(label) && !reason.contains("must not run ssh"), "{cmd}: {reason}");
            }
        }
        for cmd in ["curl https://example.org", "wget -qO- https://example.org/health", "curl http://localhost:8080/", "echo chromium", "grep -rn remote-debugging-port src", "npm install playwright", "xdg-open report.pdf"] {
            for p in [claude_bash(cmd), copilot_bash(cmd)] {
                let d = decide(CliKind::Copilot, p);
                assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::No), "{cmd}");
            }
        }
        // One line with both kinds: one message that names both.
        let d = decide(CliKind::Claude, claude_bash("ssh h true; chromium"));
        assert_eq!(d.basis, Basis::Runs(vec!["ssh".into(), "chromium".into()]));
        let Decision::Deny { reason } = d.decision else { panic!() };
        assert!(reason.contains("must not run ssh") && reason.contains("tmux_web_open"), "{reason}");
        // The ssh message is unchanged in substance.
        let d = decide(CliKind::Claude, claude_bash("ssh -V"));
        let Decision::Deny { reason } = d.decision else { panic!() };
        assert!(reason.contains("application's MCP tools") && !reason.contains("tmux_web_open"), "{reason}");
    }

    /// job-ffgg: the path of a Windows shell, quoted or not, from every directory a Windows core sends.
    #[test]
    fn bare_windows_shells_are_denied_by_their_path() {
        for cwd in [r"C:\Users\User", "C:/work", r"\\server\share"] {
            for (cmd, program) in [
                (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell"),
                (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NoExit", "powershell"),
                (r"& C:\Windows\System32\cmd.exe /k", "cmd"),
                (r"cd C:\work; C:\Windows\System32\cmd.exe", "cmd"),
                (r"C:\Tools\pwsh -NoLogo", "pwsh"),
                (r"& 'C:\Program Files\PowerShell\7\pwsh.exe'", "pwsh"),
                (r"C:\Python312\python.exe", "python"),
                (r"C:\Tools\node.exe -i", "node"),
            ] {
                for (cli, p) in [
                    (CliKind::Codex, json!({"tool_name":"Bash","tool_input":{"command":cmd},"cwd":cwd})),
                    (CliKind::Antigravity, json!({"tool_name":"run_command","tool_input":{"CommandLine":cmd},"cwd":cwd})),
                ] {
                    let d = decide(cli, p);
                    assert_eq!(d.basis, Basis::Runs(vec![format!("{INTERACTIVE_LABEL}{program}")]), "{cli} {cwd} {cmd}");
                }
            }
            for cmd in [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -File C:\work\x.ps1", r"C:\Windows\System32\cmd.exe /c dir", r"C:\Python312\python.exe C:\work\x.py", r"type C:\work\powershell.exe"] {
                let d = decide(CliKind::Codex, json!({"tool_name":"Bash","tool_input":{"command":cmd},"cwd":cwd}));
                assert_eq!(d.decision, Decision::Allow, "{cwd} {cmd}: {d:?}");
            }
        }
    }

    /// job-xsm5: a tunnel of a cluster or cloud client is refused like `ssh`, with the argument of `tmux_web_open` that does the same;
    /// the forms of the commands are tested in `partnerit-classify` (`cloud/tunnels.rs`).
    #[test]
    fn tunnels_are_denied_with_their_replacement() {
        for (cmd, label, argument) in [
            ("kubectl --context prod port-forward svc/grafana 3000:80 &", "kubectl port-forward", "`kubernetes`"),
            ("aws ssm start-session --target i-0 --document-name AWS-StartPortForwardingSession", "aws ssm start-session (port forwarding)", "`aws_ssm`"),
            ("gcloud compute start-iap-tunnel vm-1 443", "gcloud compute start-iap-tunnel", "`gcp_iap`"),
            ("az network bastion tunnel --name b", "az network bastion tunnel", "`azure_bastion`"),
        ] {
            for (cli, p) in [(CliKind::Claude, claude_bash(cmd)), (CliKind::Copilot, copilot_bash(cmd)), (CliKind::Codex, claude_bash(cmd)), (CliKind::Antigravity, agy_command(cmd))] {
                let d = decide(cli, p);
                assert_eq!(d.basis, Basis::Runs(vec![label.to_string()]), "{cmd}");
                let Decision::Deny { reason } = &d.decision else { panic!("{cmd}: {d:?}") };
                assert!(reason.contains("tmux_web_open") && reason.contains(argument) && reason.contains(label), "{reason}");
                assert!(!reason.contains("web browser") && !reason.contains("must not run ssh"), "{reason}");
                assert_eq!(TUNNELS.iter().filter(|(_, a)| reason.contains(&format!("`{a}`"))).count(), 1, "{reason}");
            }
        }
        for cmd in ["kubectl get pods", "aws ssm start-session --target i-0", "echo kubectl port-forward x 1", "az network bastion list"] {
            assert_eq!(decide(CliKind::Claude, claude_bash(cmd)).decision, Decision::Allow, "{cmd}");
        }
    }

    /// job-nx1l: a login on a machine with a cloud's client and `kubectl proxy` are refused with the tool that replaces them; the forms
    /// of the commands are tested in `partnerit-classify` (`cloud/logins.rs`).
    #[test]
    fn cloud_logins_and_the_cluster_proxy_are_denied_with_their_replacement() {
        for (cmd, label, tool, relay) in [
            ("gcloud beta compute ssh vm-1 --zone z", "gcloud compute ssh", "tmux_ssh_connect", true),
            ("gcloud compute scp x vm-1:/tmp", "gcloud compute scp", "tmux_ssh_connect", true),
            ("az ssh vm --ip 10.0.0.4", "az ssh vm", "tmux_ssh_connect", false),
            ("aws ec2-instance-connect ssh --instance-id i-0", "aws ec2-instance-connect ssh", "tmux_ssh_connect", true),
            ("kubectl proxy --port=8001 &", "kubectl proxy", "tmux_web_open", false),
            ("gcloud compute tpus tpu-vm ssh my-tpu --zone z", "gcloud compute tpus tpu-vm ssh", "tmux_ssh_connect", false),
            ("gcloud alpha compute tpus tpu-vm scp x my-tpu:/tmp", "gcloud compute tpus tpu-vm scp", "tmux_ssh_connect", false),
        ] {
            for (cli, p) in [(CliKind::Claude, claude_bash(cmd)), (CliKind::Copilot, copilot_bash(cmd)), (CliKind::Codex, claude_bash(cmd)), (CliKind::Antigravity, agy_command(cmd))] {
                let d = decide(cli, p);
                assert_eq!(d.basis, Basis::Runs(vec![label.to_string()]), "{cmd}");
                let Decision::Deny { reason } = &d.decision else { panic!("{cmd}: {d:?}") };
                assert!(reason.contains(tool) && reason.contains(label), "{reason}");
                assert_eq!(reason.contains("--tunnel-through-iap"), relay, "{reason}");
                assert!(!reason.contains("web browser") && !reason.contains("partnerit-core"), "{reason}");
            }
        }
        for cmd in ["gcloud compute ssh vm-1 --tunnel-through-iap", "az network bastion ssh --name b", "aws ssm start-session --target i-0", "kubectl exec -it web-0 -- sh", "gcloud compute instances list", "aws ec2-instance-connect open-tunnel --instance-id i-0", "az ssh arc -g rg -n arc-1", "gcloud cloud-shell ssh", "gcloud workstations ssh ws-1", "gcloud compute tpus tpu-vm list"] {
            assert_eq!(decide(CliKind::Claude, claude_bash(cmd)).decision, Decision::Allow, "{cmd}");
        }
    }

    /// Work package 9.17c: the agent's shell has the `DISPLAY` and `XAUTHORITY` of its conversation's display session, so
    /// the programs that drive or capture an X display, and the paths of the display's socket and cookie, are denied
    /// with a message that points to the `tmux_display_*` tools; the same words as text stay allowed.
    #[test]
    fn display_policy_table() {
        let deny = [
            ("xdotool click 1", "xdotool"),
            ("/usr/bin/xdotool key Return", "xdotool"),
            ("env DISPLAY=:5 xwd -root -out /tmp/x.xwd", "xwd"),
            ("sh -c 'import -window root /tmp/s.png'", "import"),
            ("xclip -selection clipboard -o", "xclip"),
            ("xauth list", "xauth"),
            ("Xvfb :99 &", "Xvfb"),
            ("cat /run/user/1000/partnerit/display/display-ab12cd34/xauth", DISPLAY_PATH_LABEL),
            ("socat - UNIX-CONNECT:/run/user/1000/partnerit/display/display-person/rfb.sock", DISPLAY_PATH_LABEL),
            ("vncviewer ./rfb.sock", "vncviewer"),
        ];
        for (cmd, label) in deny {
            for p in [claude_bash(cmd), copilot_bash(cmd)] {
                let d = decide(CliKind::Claude, p);
                assert_eq!(d.basis, Basis::Runs(vec![label.to_string()]), "{cmd}");
                let Decision::Deny { reason } = &d.decision else { panic!("{cmd}: {d:?}") };
                assert!(reason.contains("tmux_display_screenshot") && reason.contains(label) && !reason.contains("must not run ssh") && !reason.contains("tmux_web_open"), "{cmd}: {reason}");
            }
        }
        for cmd in ["echo xdotool", "grep -rn rfb.sock src", "man xwd", "ls /home/a/projects/display-app", "cargo test display", "which xdotool", "python3 display.py"] {
            for p in [claude_bash(cmd), copilot_bash(cmd)] {
                let d = decide(CliKind::Copilot, p);
                assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::No), "{cmd}");
            }
        }
    }

    #[test]
    fn copilot_variants_are_read() {
        // toolArgs as a JSON string.
        let d = decide(CliKind::Copilot, json!({"toolName":"bash","toolArgs":"{\"command\":\"ssh -V\"}"}));
        assert!(matches!(d.decision, Decision::Deny { .. }));
        // Input typed into a running asynchronous shell.
        let d = decide(CliKind::Copilot, json!({"toolName":"write_bash","toolArgs":{"shellId":"1","input":"ssh h\n"}}));
        assert!(matches!(d.decision, Decision::Deny { .. }));
        let u = tool_use(&copilot_bash("ls"));
        assert_eq!((u.tool.as_str(), u.call_id.as_deref()), ("bash", Some("c1")));
    }

    /// Claude Code on Windows: its `PowerShell` tool is a shell tool like `Bash`.
    #[test]
    fn claude_powershell_is_classified_like_bash() {
        let ps = |cmd: &str| json!({"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":cmd,"description":"x"},"tool_use_id":"toolu_1"});
        for cmd in ["ssh -V", "Get-Date; ssh -V", "ssh -V | Out-String"] {
            let d = decide(CliKind::Claude, ps(cmd));
            assert!(matches!(d.decision, Decision::Deny { .. }) && matches!(d.basis, Basis::Runs(_)), "{cmd}: {d:?}");
        }
        let d = decide(CliKind::Claude, ps("Get-ChildItem"));
        assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::No));
        assert_eq!(tool_use(&ps("ls")).command.as_deref(), Some("ls"));
    }

    /// job-68zk: on a Windows core every CLI's shell tool, in the payload shape the CLI sends, with Windows program names
    /// and PowerShell, `cmd` and Git Bash forms.
    #[test]
    fn windows_command_lines_of_every_cli() {
        const CWD: &str = r"C:\Users\User\work dir";
        let payloads = |cmd: &str| -> Vec<(CliKind, Value)> {
            vec![
                (CliKind::Claude, json!({"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":cmd,"description":"x"},"tool_use_id":"toolu_1","cwd":CWD})),
                (CliKind::Claude, json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd,"description":"x"},"tool_use_id":"toolu_1","cwd":CWD})),
                (CliKind::Copilot, json!({"toolName":"powershell","toolArgs":{"command":cmd},"toolCallId":"c1","cwd":CWD})),
                (CliKind::Copilot, json!({"toolName":"write_powershell","toolArgs":{"shellId":"1","input":cmd},"toolCallId":"c1","cwd":CWD})),
                // Codex sends its PowerShell lines as `Bash`.
                (CliKind::Codex, json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd},"tool_use_id":"call_1","cwd":CWD})),
                (CliKind::OpenCode, json!({"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":cmd,"workdir":CWD},"tool_use_id":"call_1","cwd":CWD})),
                (CliKind::Pi, json!({"hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":cmd},"tool_use_id":"call_1","cwd":CWD})),
            ]
        };
        let deny = [
            ("ssh.exe -V", "ssh"),
            ("ssh.EXE admin@host", "ssh"),
            (r"C:\Windows\System32\OpenSSH\ssh -V", "ssh"),
            (r"& 'C:\Program Files\OpenSSH\ssh.exe' admin@host", "ssh"),
            ("Get-Date; ssh.exe -V | Out-String", "ssh"),
            ("$out = ssh host uptime", "ssh"),
            ("Start-Process ssh -ArgumentList 'host'", "ssh"),
            ("cmd /c ssh -V", "ssh"),
            (r#"powershell -NoProfile -Command "ssh -V""#, "ssh"),
            ("iex 'ssh -V'", "ssh"),
            ("/c/Windows/System32/OpenSSH/ssh.exe -V", "ssh"),
            ("scp.exe a h:b", "scp"),
            ("sftp.exe h", "sftp"),
            (r#""C:\Program Files\PartnerIT\partnerit-core.exe" stdio"#, "partnerit-core"),
            (r"C:\PartnerIT\partnerit-core.exe stdio", "partnerit-core"),
            ("bd.exe list", "bd"),
            (r"& 'C:\Program Files\Google\Chrome\Application\chrome.exe' --headless", "chrome"),
            ("Start-Process 'https://example.org'", "a web address opened in the user's browser"),
            ("Xvfb.exe :99", "Xvfb"),
        ];
        let mut wrong = Vec::new();
        for (cmd, label) in deny {
            for (cli, p) in payloads(cmd) {
                let d = decide(cli, p.clone());
                let denied = matches!(&d.decision, Decision::Deny { reason } if reason.contains(&format!("`{label}`")));
                if !denied || d.basis != Basis::Runs(vec![label.to_string()]) {
                    wrong.push(format!("{cli} {} {cmd:?}: {d:?}", p["tool_name"].as_str().or(p["toolName"].as_str()).unwrap_or("?")));
                }
            }
        }
        for cmd in ["Get-Content ssh.txt", "echo ssh", "Write-Output xdotool", "myssh.exe -V", r"C:\tools\sshd\x.exe", "sshd.exe -t", "Get-ChildItem", "git status", "where.exe ssh"] {
            for (cli, p) in payloads(cmd) {
                let d = decide(cli, p);
                if (d.decision.clone(), d.basis.clone()) != (Decision::Allow, Basis::No) {
                    wrong.push(format!("{cli} {cmd:?}: {d:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // The guarded names keep the ssh message; a display program keeps its own.
        let Decision::Deny { reason } = decide(CliKind::Claude, payloads("ssh.exe -V")[0].1.clone()).decision else { panic!() };
        assert!(reason.contains("must not run ssh") && !reason.contains("tmux_web_open"), "{reason}");
        let Decision::Deny { reason } = decide(CliKind::Claude, payloads("Xvfb.exe :99")[0].1.clone()).decision else { panic!() };
        assert!(reason.contains("tmux_display_screenshot"), "{reason}");
    }

    /// A shell tool on a Linux or macOS core keeps the POSIX rules: case matters and `\` escapes.
    #[test]
    fn posix_cores_keep_posix_rules() {
        let bash = |cmd: &str| json!({"tool_name":"Bash","tool_input":{"command":cmd},"cwd":"/home/u/work"});
        for cmd in ["SSH -V", r"C:\Windows\System32\OpenSSH\ssh -V"] {
            assert_eq!(decide(CliKind::Claude, bash(cmd)).decision, Decision::Allow, "{cmd}");
        }
        // WSL runs Windows programs by their `.exe` name.
        assert!(matches!(decide(CliKind::Claude, bash("ssh.exe -V")).decision, Decision::Deny { .. }));
    }

    #[test]
    fn windows_lines_are_recognised_by_tool_and_directory() {
        let tool = |name: &str, cwd: Option<&str>| ToolUse { tool: name.into(), call_id: None, command: Some("x".into()), cwd: cwd.map(str::to_string), runs_in: None };
        for cwd in [r"C:\Users\User", "c:/work", r"\\server\share\x", r"\\?\C:\Users\User"] {
            assert!(windows_line(&tool("Bash", Some(cwd))), "{cwd}");
        }
        for cwd in ["/home/u", "/c/Users/User", "relative", "C:"] {
            assert!(!windows_line(&tool("Bash", Some(cwd))), "{cwd}");
        }
        for name in POWERSHELL_TOOLS {
            assert!(windows_line(&tool(name, Some("/home/u"))), "{name}");
        }
        assert_eq!(windows_line(&tool("bash", None)), cfg!(windows));
    }

    /// OpenCode's plugin sends Claude-shaped payloads; its shell tool is `shell` with `command` and `workdir`.
    #[test]
    fn opencode_shell_is_classified_like_bash() {
        let shell = |cmd: &str| json!({"hook_event_name":"PreToolUse","session_id":"ses_1","tool_name":"shell",
            "tool_input":{"command":cmd,"workdir":"/srv/w","timeout":1000},"tool_use_id":"call_1","cwd":"/srv/w"});
        for cmd in ["ssh -V", "env ssh -V", "bash -c 'ssh -V'", "/usr/bin/ssh -V", "bd list"] {
            let d = decide(CliKind::OpenCode, shell(cmd));
            assert!(matches!(d.decision, Decision::Deny { .. }) && matches!(d.basis, Basis::Runs(_)), "{cmd}: {d:?}");
        }
        let d = decide(CliKind::OpenCode, shell("ls -la"));
        assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::No));
        let u = tool_use(&shell("ls"));
        assert_eq!(
            (u.tool.as_str(), u.call_id.as_deref(), u.command.as_deref(), u.cwd.as_deref()),
            ("shell", Some("call_1"), Some("ls"), Some("/srv/w"))
        );
        // OpenCode's MCP tools (`<server>_<tool>`) and its file tools are not shell tools.
        for (tool, input) in [("partnerit_partnerit_status", json!({})), ("read", json!({"path":"/x/ssh"}))] {
            let d = decide(CliKind::OpenCode, json!({"tool_name":tool,"tool_input":input}));
            assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::NotShell), "{tool}");
        }
    }

    /// Claude Code's `Monitor`, and any tool that this version does not know and that has a `command`: read as a shell. PartnerIT's own
    /// tools have a gate of their own, and Codex CLI's file tool has a patch there.
    #[test]
    fn every_tool_with_a_command_is_read_as_a_shell() {
        let call = |tool: &str, input: Value| json!({"tool_name": tool, "tool_input": input, "cwd": "/srv/w"});
        for (cli, tool) in [(CliKind::Claude, "Monitor"), (CliKind::Claude, "NextYearsShell"), (CliKind::OpenCode, "other_run"), (CliKind::Claude, "mcp__mine__exec")] {
            let d = decide(cli, call(tool, json!({"command": "ssh -V"})));
            assert!(matches!(d.decision, Decision::Deny { .. }), "{tool}: {d:?}");
            assert_eq!(decide(cli, call(tool, json!({"command": "ls"}))).basis, Basis::No, "{tool}");
        }
        assert!(matches!(decide(CliKind::Codex, call("shell", json!({"command": ["bash", "-lc", "ssh -V"]}))).basis, Basis::Runs(_)), "a list of words");
        assert_eq!(tool_use(&call("shell", json!({"command": ["echo", "it's $x"]}))).command.as_deref(), Some(r"echo 'it'\''s $x'"));
        for tool in ["mcp__partnerit__tmux_ssh_run", "partnerit-tmux_ssh_run", "partnerit_tmux_ssh_run", "partnerit__tmux_ssh_run", "apply_patch"] {
            assert_eq!(decide(CliKind::Claude, call(tool, json!({"command": "ssh -V"}))).basis, Basis::NotShell, "{tool}");
        }
        // A WebSocket that `Monitor` watches is no command.
        assert_eq!(decide(CliKind::Claude, call("Monitor", json!({"ws": {"url": "wss://example.test"}}))).basis, Basis::NotShell);
    }

    /// An approval is bound to the directory in which the command runs, and not to a guess.
    #[test]
    fn the_directory_of_a_command_is_the_one_it_runs_in() {
        let of = |tool: &str, input: Value, cwd: Option<&str>| tool_use(&json!({"tool_name": tool, "tool_input": input, "cwd": cwd})).runs_in;
        let shell = |workdir: &str| of("shell", json!({"command": "x", "workdir": workdir}), Some("/srv/w"));
        // job-espc: absolute is what is absolute on either system, whatever this program runs on, because the CLI may run on another.
        for (cwd, workdir) in [("/srv/w", "/srv/x"), (r"C:\w", r"D:\x"), (r"C:\w", "D:/x"), (r"C:\w", r"\\server\share\x")] {
            assert_eq!(of("shell", json!({"command": "x", "workdir": workdir}), Some(cwd)).as_deref(), Some(workdir));
            assert_eq!(of("Bash", json!({"command": "x"}), Some(cwd)).as_deref(), Some(cwd));
        }
        assert_eq!(of("shell", json!({"command": "x"}), Some("/srv/w")).as_deref(), Some("/srv/w"));
        assert_eq!(shell("/srv/other").as_deref(), Some("/srv/other"));
        assert_eq!(shell("sub/./x").as_deref(), Some("/srv/w/sub/x"));
        assert_eq!(shell("../../..").as_deref(), Some("/"));
        for unknown in ["gpu:/srv", "gpu:~/x", "~/x", "~", ""] {
            assert_eq!(shell(unknown), None, "{unknown}");
        }
        assert_eq!(of("shell", json!({"command": "x", "workdir": "sub"}), None), None);
        assert_eq!(of("shell", json!({"command": "x", "workdir": r"..\b"}), Some(r"C:\w\a")).as_deref(), Some(r"C:\w\b"));
        assert_eq!(of("run_command", json!({"CommandLine": "x", "Cwd": "/srv/a"}), Some("/srv/w")).as_deref(), Some("/srv/a"));
        assert_eq!(of("Bash", json!({"command": "x"}), Some("/srv/w")).as_deref(), Some("/srv/w"));
        // Typed into a shell that runs already, and a tool that says nothing about it.
        assert_eq!(of("write_bash", json!({"input": "x"}), Some("/srv/w")), None);
        assert_eq!(of("NextYearsShell", json!({"command": "x"}), Some("/srv/w")), None);
        assert_eq!(of("NextYearsShell", json!({"command": "x", "cwd": "/srv/a"}), Some("/srv/w")), None);
        // A field that the tool does not read says that the model meant another place.
        for (tool, input) in [
            ("bash", json!({"command": "x", "workdir": "/srv/a"})),
            ("Bash", json!({"command": "x", "cwd": "/srv/w"})),
            ("run_command", json!({"CommandLine": "x", "Cwd": "/srv/a", "workdir": "/srv/b"})),
            ("shell", json!({"command": "x", "cwd": "/srv/a"})),
        ] {
            assert_eq!(of(tool, input.clone(), Some("/srv/w")), None, "{input}");
        }
        assert_eq!(of("shell", json!({"command": "x", "workdir": null}), Some("/srv/w")).as_deref(), Some("/srv/w"));
        assert_eq!(of("run_command", json!({"CommandLine": "x"}), Some("/srv/w")).as_deref(), Some("/srv/w"));
        // Copilot CLI: a shell that is used again may have been made elsewhere.
        assert_eq!(of("bash", json!({"command": "x", "shellId": "build"}), Some("/srv/w")), None);
        assert_eq!(of("powershell", json!({"command": "x", "shellId": "1"}), Some(r"C:\w")), None);
        // A name that the person could not read as it is.
        assert_eq!((shell("/srv/a\nb"), shell("a\u{1b}[2K"), of("Bash", json!({"command": "x"}), Some("/srv/a\nb"))), (None, None, None));
    }

    #[test]
    fn json_with_a_broken_character_is_still_read() {
        let read = |t: &str| lenient_json(t.as_bytes());
        assert_eq!(read(r#"{"a":"x\ud83d y"}"#), Some(json!({"a": "x\u{fffd} y"})));
        assert_eq!(read(r#"{"a":"\udc00\ud83d\ude00\\ud83d\ud83d"}"#), Some(json!({"a": "\u{fffd}\u{1f600}\\ud83d\u{fffd}"})));
        assert_eq!(lenient_json(b"{\"a\":\"x\xff\"}"), Some(json!({"a": "x\u{fffd}"})));
        for broken in [r#"{"a":"#, r#"{"a":"\"#, "\\", r#"{"a":"\u12"}"#, r#"{"a":"\é"}"#] {
            assert_eq!(read(broken), None, "{broken}");
        }
    }

    /// Grok Build names its shell tool `run_terminal_command` in hook events, whatever the model calls; an MCP tool is
    /// `<server>__<tool>` with its arguments wrapped (captured from grok 2.0.25).
    #[test]
    fn grok_shell_is_classified_like_bash() {
        let shell = |cmd: &str| json!({"hookEventName":"PreToolUse","hook_event_name":"PreToolUse","tool_name":"run_terminal_command",
            "tool_input":{"command":cmd,"description":"x","block_until_ms":30000},"tool_use_id":"call_1","toolInputTruncated":false,"cwd":"/srv/w"});
        for cmd in ["ssh -V", "env ssh -V", "bash -c 'ssh -V'", "/usr/bin/ssh -V", "bd list"] {
            let d = decide(CliKind::Grok, shell(cmd));
            assert!(matches!(d.decision, Decision::Deny { .. }) && matches!(d.basis, Basis::Runs(_)), "{cmd}: {d:?}");
        }
        let monitor = |cmd: &str| json!({"tool_name":"monitor","tool_input":{"command":cmd,"description":"x","persistent":true},"cwd":"/srv/w"});
        assert!(matches!(decide(CliKind::Grok, monitor("while true; do ssh -V; done")).basis, Basis::Runs(_)));
        assert_eq!(decide(CliKind::Grok, monitor("tail -f x.log")).basis, Basis::No);
        let d = decide(CliKind::Grok, shell("ls -la"));
        assert_eq!((d.decision, d.basis), (Decision::Allow, Basis::No));
        assert_eq!(tool_use(&shell("ls")).cwd.as_deref(), Some("/srv/w"));
        let mcp = json!({"tool_name":"partnerit__partnerit_status","tool_input":{"tool_name":"partnerit__partnerit_status","tool_input":{}}});
        assert_eq!(decide(CliKind::Grok, mcp).basis, Basis::NotShell);
        // A command that another MCP server gets is read in its wrapping too; one of the application's own tools has its own gate.
        let wrapped = |tool: &str| json!({"tool_name": tool, "tool_input": {"tool_name": tool, "tool_input": {"command": "ssh -V"}}});
        assert!(matches!(decide(CliKind::Grok, wrapped("box__exec")).basis, Basis::Runs(_)));
        assert_eq!(decide(CliKind::Grok, wrapped("partnerit__tmux_ssh_run")).basis, Basis::NotShell);
        let beside = json!({"tool_name": "bash", "tool_input": {"command": "ssh -V", "tool_name": "bash", "tool_input": {"command": "ls"}}});
        assert_eq!(tool_use(&beside).command.as_deref(), Some("ssh -V"));
    }

    #[test]
    fn event_names_of_both_clis() {
        assert_eq!(HookEventKind::from_name("PreToolUse"), HookEventKind::PreTool);
        assert_eq!(HookEventKind::from_name("preToolUse"), HookEventKind::PreTool);
        assert_eq!(HookEventKind::from_name("userPromptSubmitted"), HookEventKind::Prompt);
        assert_eq!(HookEventKind::from_name("agentStop"), HookEventKind::Stop);
        assert_eq!(HookEventKind::from_name("whatever"), HookEventKind::Other);
        assert_eq!(HookEventKind::from_name("PreInvocation"), HookEventKind::PreInvocation);
        assert_eq!(Decision::refuse(HookEventKind::PreInvocation, "x"), Decision::Stop { reason: "x".into() });
        assert!(HookEventKind::Prompt.fails_closed() && !HookEventKind::PostTool.fails_closed());
    }
}
