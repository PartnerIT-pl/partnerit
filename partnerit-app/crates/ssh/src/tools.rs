//! The `tmux_ssh_*` MCP tools: the original's subcommands (`tmux.sh connect|run|status|sessions|capture|keys|send-raw|
//! start|jobs|log|wait|stop|clean|su|release`) as tools of the application, plus `disconnect`.
//!
//! The names keep the `tmux_` prefix of the original driver, so instructions and habits carry over; there is no tmux
//! underneath. Not ported as tools: `takeover` (the user's action in the sessions panel), `follow` (a streaming
//! subcommand; `tmux_ssh_log` and `tmux_ssh_wait` cover it), `local`, `targets`, `defaults`, `attach` (the window shows
//! the terminals), `--force` (the user's approval through the approval gate replaces it: `approval`).
//!
//! Results are JSON objects in English. They never contain what the human typed (passwords, codes, answers): those go
//! from the window to `ssh` or the terminal only. Secrets in what the server printed are replaced by
//! `[REDACTED:<type>:<n>]` before the result is returned ([`crate::shield`]).

use crate::guard::summarise_args;
use crate::manager::{Fail, SshManager, Target};
use crate::shield::{CallInfo, CALL};
use partnerit_mcp::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolError, ToolHandler, ToolOutput, ToolSpec};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &[
    "tmux_ssh_connect",
    "tmux_ssh_run",
    "tmux_ssh_status",
    "tmux_ssh_sessions",
    "tmux_ssh_capture",
    "tmux_ssh_keys",
    "tmux_ssh_send_raw",
    "tmux_ssh_start",
    "tmux_ssh_jobs",
    "tmux_ssh_log",
    "tmux_ssh_wait",
    "tmux_ssh_stop",
    "tmux_ssh_clean",
    "tmux_ssh_su",
    "tmux_ssh_release",
    "tmux_ssh_disconnect",
];

const SESSION: &str = "Session name (ai-...). Optional: without it, the session this conversation holds, or the only session.";

fn session_prop() -> Value {
    json!({"type": "string", "description": SESSION})
}

const APPROVAL: &str = "Only when repeating a call the application held for the user's approval: the approval id (ap-...) after approval_wait reported it approved. Valid once, for exactly the same arguments.";

fn approval_prop() -> Value {
    json!({"type": "string", "description": APPROVAL})
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn str_arg<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn need<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str, Fail> {
    str_arg(a, k).ok_or_else(|| Fail::usage(format!("parameter `{k}` is required")))
}

fn int_arg(a: &Map<String, Value>, k: &str) -> Option<i64> {
    a.get(k).and_then(Value::as_i64)
}

fn secs(a: &Map<String, Value>, k: &str, max: u64) -> Result<Option<Duration>, Fail> {
    match int_arg(a, k) {
        None => Ok(None),
        Some(n) if n >= 1 && n as u64 <= max => Ok(Some(Duration::from_secs(n as u64))),
        Some(n) => Err(Fail::usage(format!("`{k}` must be 1..{max} seconds (got {n})"))),
    }
}

fn lines(a: &Map<String, Value>, k: &str, default: usize) -> Result<usize, Fail> {
    match int_arg(a, k) {
        None => Ok(default),
        Some(n) if (1..=100_000).contains(&n) => Ok(n as usize),
        Some(n) => Err(Fail::usage(format!("`{k}` must be 1..100000 (got {n})"))),
    }
}

fn done(r: Result<Value, Fail>) -> Result<ToolOutput, ToolError> {
    match r {
        Ok(v) => Ok(ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())),
        Err(f) => Err(ToolError::new(f.kind, serde_json::to_string_pretty(&f.to_json()).unwrap_or_default())),
    }
}

fn handler<F, Fut>(mgr: &Arc<SshManager>, f: F) -> ToolHandler
where
    F: Fn(Arc<SshManager>, CallContext, Map<String, Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, Fail>> + Send + 'static,
{
    let mgr = mgr.clone();
    let f = Arc::new(f);
    Arc::new(move |ctx, args| {
        let fut = f(mgr.clone(), ctx, args);
        Box::pin(async move { done(fut.await) })
    })
}

/// Registers the tools on `registry`. Each call writes an audit summary of its arguments in which a detected secret is
/// replaced by its rule (see [`summarise_args`]).
pub fn register_tools(registry: &Registry, mgr: &Arc<SshManager>) -> Result<(), RegistryError> {
    let summary: ArgSummary = Arc::new(summarise_args);
    let reg = |name: &str, reach: Reach, description: &str, input_schema: Value, h: ToolHandler| {
        // The call being served, for the incidents of its result (crate::shield).
        let tool = name.to_string();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, args| {
            let info = CallInfo::new(&tool, &ctx.call_id, &args);
            Box::pin(CALL.scope(info, h(ctx, args)))
        });
        registry.register_with_summary(ToolSpec { name: name.into(), description: description.into(), input_schema, reach }, h, Some(summary.clone()))
    };

    reg(
        "tmux_ssh_connect",
        Reach::Connects,
        "Open an SSH session to a server in a terminal of the PartnerIT application, visible to the user. Ask the user for the host (DNS name or IP), the SSH port and the account name first; NEVER ask for a password. The user answers the password, MFA code, host-key question and security-key touch in the application's password window; you never see them. Returns the session name (ai-<host>) and the remote identity when the remote shell prompt appears. If it times out, the login is still waiting for the user. Do what the answer says: normally check with tmux_ssh_status and do not connect again; but when the answer tells you to call tmux_ssh_connect again with the same arguments (the user is being asked about a host outside your workspace), do that: the second call joins the pending connection and does not open another one. `twin` opens a second, separate session to the same target (when another conversation holds the first one).",
        schema(
            json!({
                "target": {"type": "string", "description": "ACCOUNT@HOST, for example admin@web01.example.com or admin@10.0.0.5"},
                "port": {"type": "integer", "description": "SSH port, default 22"},
                "twin": {"type": "boolean", "description": "Open a separate twin session even if one to this target exists"},
                "name": {"type": "string", "description": "Optional fixed session name ai-<host-or-task>"},
                "timeout_s": {"type": "integer", "description": "Longest wait for the login, seconds (default 90)"},
            }),
            &["target"],
        ),
        handler(mgr, |m, c, a| async move {
            let target = Target::parse(need(&a, "target")?, int_arg(&a, "port"))?;
            let wait = secs(&a, "timeout_s", 600)?;
            let twin = a.get("twin").and_then(Value::as_bool).unwrap_or(false);
            m.connect(&c.conversation, target, str_arg(&a, "name").map(str::to_string), twin, wait).await
        }),
    )?;

    reg(
        "tmux_ssh_run",
        Reach::Session,
        "Run one shell command on the server in the SSH session and return its output and exit code. The command must finish by itself (no editors, pagers or prompts: use flags like --no-pager, -y only when the user agreed). A destructive or risky command (deleting, git reset --hard, stopping services, migrations, ...) is not sent: it is held for the user's approval with its measured impact, and the result is the error held_for_approval with an approval id. Then call approval_wait with that id; if it reports approved, repeat this exact call with `approval` set to the id. Keep passwords and other secrets out of the command (let the program read a file or a variable the user prepared): a command with one is recorded as an incident. For long jobs use tmux_ssh_start. Refuses when the terminal is not at a free shell prompt.",
        schema(
            json!({
                "command": {"type": "string", "description": "The shell command"},
                "session": session_prop(),
                "timeout_s": {"type": "integer", "description": "Longest run time, seconds (default 100). On timeout the terminal is marked blocked."},
                "approval": approval_prop(),
            }),
            &["command"],
        ),
        handler(mgr, |m, c, a| async move {
            let cmd = need(&a, "command")?.to_string();
            let t = secs(&a, "timeout_s", 3600)?;
            m.run(&c.conversation, str_arg(&a, "session"), &cmd, t, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_status",
        Reach::Session,
        "State of an SSH session: READY, BUSY (a command runs or a prompt waits), BLOCKED (after a failure; check with tmux_ssh_capture), CONNECTING (the user is still logging in). Does not take the session.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.status(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_ssh_sessions",
        Reach::Session,
        "List the SSH sessions with their target, state and which conversation holds them. Do not use a session held by another conversation; ask the user.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { Ok(m.sessions(&c.conversation)) }),
    )?;

    reg(
        "tmux_ssh_capture",
        Reach::Session,
        "Show the last lines of the session's terminal screen (only what appeared since this conversation took the session).",
        schema(json!({"session": session_prop(), "lines": {"type": "integer", "description": "Number of lines (default 50)"}}), &[]),
        handler(mgr, |m, c, a| async move {
            let n = lines(&a, "lines", 50)?;
            m.capture(&c.conversation, str_arg(&a, "session"), n).await
        }),
    )?;

    reg(
        "tmux_ssh_keys",
        Reach::Session,
        "Send keys to the session's terminal, e.g. [\"C-c\"], [\"q\"], [\"Escape\"], [\"Enter\"]: to stop a command or leave a pager. Returns the screen. A shell prompt coming back clears the BLOCKED state.",
        schema(
            json!({"keys": {"type": "array", "items": {"type": "string"}, "description": "Key names (tmux send-keys syntax)"}, "session": session_prop(), "approval": approval_prop()}),
            &["keys"],
        ),
        handler(mgr, |m, c, a| async move {
            let keys: Vec<String> = a.get("keys").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            if keys.is_empty() {
                return Err(Fail::usage("parameter `keys` is required: a list of key names"));
            }
            m.keys(&c.conversation, str_arg(&a, "session"), &keys, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_send_raw",
        Reach::Session,
        "Type text and Enter into the session's terminal without the shell-prompt check: to answer a program's question (y/n, a menu choice). Never use it for passwords; at a password prompt text with a secret is refused, and the user answers. Destructive or risky text is held for the user's approval (see tmux_ssh_run).",
        schema(json!({"text": {"type": "string", "description": "The text to type"}, "session": session_prop(), "approval": approval_prop()}), &["text"]),
        handler(mgr, |m, c, a| async move {
            let text = a.get("text").and_then(Value::as_str).unwrap_or_default().to_string();
            m.send_raw(&c.conversation, str_arg(&a, "session"), &text, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_start",
        Reach::Session,
        "Start a long command as a background job on the server (it survives the session); returns the job id. Follow it with tmux_ssh_log and tmux_ssh_wait. A destructive or risky command is held for the user's approval first (see tmux_ssh_run).",
        schema(json!({"command": {"type": "string"}, "session": session_prop(), "approval": approval_prop()}), &["command"]),
        handler(mgr, |m, c, a| async move {
            let cmd = need(&a, "command")?.to_string();
            m.start(&c.conversation, str_arg(&a, "session"), &cmd, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_jobs",
        Reach::Session,
        "List this conversation's background jobs on the server with their state.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.jobs(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_ssh_log",
        Reach::Session,
        "Show the last lines of a background job's log.",
        schema(json!({"job": {"type": "string"}, "lines": {"type": "integer", "description": "default 50"}, "session": session_prop()}), &["job"]),
        handler(mgr, |m, c, a| async move {
            let job = need(&a, "job")?.to_string();
            let n = lines(&a, "lines", 50)?;
            m.log(&c.conversation, str_arg(&a, "session"), &job, n).await
        }),
    )?;

    reg(
        "tmux_ssh_wait",
        Reach::Session,
        "Wait for a background job to end and return its exit code; a timeout means it still runs.",
        schema(json!({"job": {"type": "string"}, "timeout_s": {"type": "integer", "description": "default 100"}, "session": session_prop()}), &["job"]),
        handler(mgr, |m, c, a| async move {
            let job = need(&a, "job")?.to_string();
            let t = secs(&a, "timeout_s", 3600)?;
            m.wait(&c.conversation, str_arg(&a, "session"), &job, t).await
        }),
    )?;

    reg(
        "tmux_ssh_stop",
        Reach::Session,
        "Stop a background job of this conversation (SIGTERM to its process group).",
        schema(json!({"job": {"type": "string"}, "session": session_prop()}), &["job"]),
        handler(mgr, |m, c, a| async move {
            let job = need(&a, "job")?.to_string();
            m.stop(&c.conversation, str_arg(&a, "session"), &job).await
        }),
    )?;

    reg(
        "tmux_ssh_clean",
        Reach::Session,
        "Delete the files of this conversation's finished background jobs.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.clean(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_ssh_su",
        Reach::Session,
        "Switch the session to another account with `su - <account>` (root by default). The user types the password in the application's password window; you never see it and must never ask for it. Give the purpose: the user sees it in the window.",
        schema(
            json!({
                "account": {"type": "string", "description": "default root"},
                "purpose": {"type": "string", "description": "Why the account is needed (shown to the user)"},
                "timeout_s": {"type": "integer", "description": "Longest wait for su's password prompt (default 20)"},
                "session": session_prop(),
            }),
            &[],
        ),
        handler(mgr, |m, c, a| async move {
            let account = str_arg(&a, "account").unwrap_or("root").to_string();
            let purpose = str_arg(&a, "purpose").map(str::to_string);
            let t = secs(&a, "timeout_s", 300)?;
            m.su(&c.conversation, str_arg(&a, "session"), &account, purpose.as_deref(), t).await
        }),
    )?;

    reg(
        "tmux_ssh_release",
        Reach::Session,
        "Release this conversation's hold on the session, so another conversation may use it at once. The connection stays open.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.release(&c.conversation, str_arg(&a, "session")) }),
    )?;

    reg(
        "tmux_ssh_disconnect",
        Reach::Session,
        "Close the SSH session (ends ssh and removes its terminal). Background jobs on the server keep running.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.disconnect(&c.conversation, str_arg(&a, "session")).await }),
    )?;
    Ok(())
}
