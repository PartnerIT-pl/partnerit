//! Hook events of the agent CLIs and the first version of the hook policy.
//!
//! `partnerit-hook-bridge` forwards each hook event to the application with the CLI kind and the event name taken from its
//! own command line (Copilot payloads do not carry the event name). The application answers with a neutral
//! decision; the bridge prints it in the format of the calling CLI.
//!
//! Policy, first version (work package 1.3):
//! - pre-tool event of a shell tool: [`partnerit_classify::detect_programs`] over the command line for the programs in
//!   [`GUARDED_PROGRAMS`]. `Runs` is denied with a message that points the agent to the application's tools;
//!   `CannotTell` is allowed and the reasons are recorded; anything else is allowed;
//! - every other pre-tool event is allowed;
//! - post-tool and prompt events are received and recorded. [`OutputFilter`] and [`PromptFilter`] stay extension
//!   points with pass-through implementations; the secret checks (work package 6.2: credential-file reads denied,
//!   outputs replaced with [`Decision::Replace`], prompts blocked) are built into the host
//!   ([`crate::secret_hooks`]) and run whatever filters are set.

use crate::launch::CliKind;
use partnerit_classify::{detect_programs, Detection};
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
    /// The user submitted a prompt (`UserPromptSubmit`, `userPromptSubmitted`).
    Prompt,
    /// The session started (`SessionStart`, `sessionStart`).
    SessionStart,
    /// The session ended (`SessionEnd`, `sessionEnd`).
    SessionEnd,
    /// The agent finished its turn (`Stop`, `agentStop`).
    Stop,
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
            "UserPromptSubmit" | "userPromptSubmitted" => Self::Prompt,
            "SessionStart" | "sessionStart" => Self::SessionStart,
            "SessionEnd" | "sessionEnd" => Self::SessionEnd,
            "Stop" | "agentStop" => Self::Stop,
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
            Self::Prompt => "prompt",
            Self::SessionStart => "session_start",
            Self::SessionEnd => "session_end",
            Self::Stop => "stop",
            Self::Notification => "notification",
            Self::PermissionRequest => "permission_request",
            Self::Error => "error",
            Self::Other => "other",
        }
    }

    /// Events that must fail closed: when the application cannot decide, the call or the prompt is refused.
    pub fn fails_closed(self) -> bool {
        matches!(self, Self::PreTool | Self::Prompt)
    }
}

/// The application's answer to a hook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Let it proceed (the bridge prints nothing).
    Allow,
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
    /// `modifiedResult`).
    Replace {
        /// The replacement output.
        output: serde_json::Value,
    },
}

impl Decision {
    /// `allow`, `deny`, `block` or `replace`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny { .. } => "deny",
            Decision::Block { .. } => "block",
            Decision::Replace { .. } => "replace",
        }
    }

    /// The refusal that fits the event kind: `Block` for prompts, `Deny` for everything else.
    pub fn refuse(kind: HookEventKind, reason: impl Into<String>) -> Decision {
        if kind == HookEventKind::Prompt {
            Decision::Block { reason: reason.into() }
        } else {
            Decision::Deny { reason: reason.into() }
        }
    }
}

/// A tool use, read from a pre-tool or post-tool payload of either CLI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolUse {
    /// Tool name as the CLI names it (`Bash`, `bash`, `mcp__partnerit__partnerit_status`, `partnerit-partnerit_status`, ...).
    pub tool: String,
    /// The CLI's identifier of the call.
    pub call_id: Option<String>,
    /// The shell command line, for shell tools.
    pub command: Option<String>,
    /// The CLI's working directory when it sent the event (`cwd` in both CLIs' payloads).
    pub cwd: Option<String>,
}

/// Reads the tool use from a payload. Claude Code: `tool_name`, `tool_input`, `tool_use_id`. Copilot CLI:
/// `toolName`, `toolArgs` (an object, or a JSON string in some versions), `toolCallId`; Copilot also accepts the
/// Claude Code names when the hook is registered under them.
pub fn tool_use(payload: &Value) -> ToolUse {
    let s = |k: &str| payload.get(k).and_then(Value::as_str).map(str::to_string);
    let tool = s("tool_name").or_else(|| s("toolName")).unwrap_or_default();
    let call_id = s("tool_use_id").or_else(|| s("toolCallId"));
    let mut input = payload.get("tool_input").or_else(|| payload.get("toolArgs")).cloned().unwrap_or(Value::Null);
    if let Value::String(text) = &input {
        if let Ok(v) = serde_json::from_str::<Value>(text) {
            input = v;
        }
    }
    let field = |k: &str| input.get(k).and_then(Value::as_str).map(str::to_string);
    let command = match tool.as_str() {
        // Claude Code `Bash`; Copilot `bash` (Linux, macOS) and `powershell` (Windows).
        "Bash" | "bash" | "powershell" => field("command"),
        // Copilot sends input to a running asynchronous shell with `write_bash`: the input is a command line too.
        "write_bash" | "write_powershell" => field("input"),
        _ => None,
    };
    ToolUse { tool, call_id, command, cwd: s("cwd") }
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

/// The first policy: shell commands that run one of [`GUARDED_PROGRAMS`] are denied.
#[derive(Debug, Clone, Default)]
pub struct ShellProgramPolicy;

/// The message the agent sees when a command is denied (English).
pub fn denial_message(programs: &[String]) -> String {
    format!(
        "Denied by the partnerit application: this command runs {}. The agent's own shell must not run ssh, scp, \
         sftp, sshpass, partnerit-core, bd, tmux.sh or rdp.sh. Use the application's MCP tools (server `partnerit`) for remote \
         sessions and issues instead, and do not retry the command in another form.",
        programs.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ")
    )
}

impl PreToolPolicy for ShellProgramPolicy {
    fn decide(&self, _cli: CliKind, tool: &ToolUse) -> PolicyDecision {
        let Some(command) = &tool.command else {
            return PolicyDecision { decision: Decision::Allow, basis: Basis::NotShell };
        };
        match detect_programs(command, GUARDED_PROGRAMS) {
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
            "partnerit-core --socket /tmp/x/core.sock",
            "/usr/lib/partnerit/partnerit-core --no-parent-watch --socket /tmp/x/core.sock",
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

    #[test]
    fn event_names_of_both_clis() {
        assert_eq!(HookEventKind::from_name("PreToolUse"), HookEventKind::PreTool);
        assert_eq!(HookEventKind::from_name("preToolUse"), HookEventKind::PreTool);
        assert_eq!(HookEventKind::from_name("userPromptSubmitted"), HookEventKind::Prompt);
        assert_eq!(HookEventKind::from_name("agentStop"), HookEventKind::Stop);
        assert_eq!(HookEventKind::from_name("whatever"), HookEventKind::Other);
        assert!(HookEventKind::Prompt.fails_closed() && !HookEventKind::PostTool.fails_closed());
    }
}
