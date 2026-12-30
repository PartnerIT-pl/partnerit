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

use crate::guard::{summarise_args, summarise_typed};
use crate::manager::{Fail, SshManager, Target};
use crate::shield::{CallInfo, CALL};
use partnerit_tool_common::limits;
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
    "tmux_ssh_prompt",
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
    str_arg(a, k).ok_or_else(|| Fail::usage(limits::missing(k, "the tool has nothing to act on without it", "Give it a non-empty value and call again.")))
}

fn int_arg(a: &Map<String, Value>, k: &str) -> Option<i64> {
    a.get(k).and_then(Value::as_i64)
}

/// What to do instead of a wait longer than the limit.
const LONG_WORK: &str = "For longer work start a background job with tmux_ssh_start and follow it with tmux_ssh_log and tmux_ssh_wait.";

fn secs(a: &Map<String, Value>, k: &str, max: u64, advice: &str) -> Result<Option<Duration>, Fail> {
    match int_arg(a, k) {
        None => Ok(None),
        Some(n) if n >= 1 && n as u64 <= max => Ok(Some(Duration::from_secs(n as u64))),
        Some(n) => Err(Fail::usage(limits::out_of_range(
            k,
            n,
            1,
            max,
            "seconds",
            "one call may not keep the session's terminal and its lock longer than that, because every other call on the session waits for it",
            advice,
        ))),
    }
}

fn lines(a: &Map<String, Value>, k: &str, default: usize) -> Result<usize, Fail> {
    match int_arg(a, k) {
        None => Ok(default),
        Some(n) if (1..=100_000).contains(&n) => Ok(n as usize),
        Some(n) => Err(Fail::usage(limits::out_of_range(
            k,
            n,
            1,
            100_000,
            "lines",
            "a longer window would exceed the size of one tool result",
            "Ask for fewer lines, or read the output in parts.",
        ))),
    }
}

fn done(r: Result<Value, Fail>) -> Result<ToolOutput, ToolError> {
    match r {
        Ok(v) => Ok(ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())),
        // Not done yet, and not a failure: a normal result (job-mltw, `partnerit_mcp::pending`).
        Err(f) => match &f.pending {
            Some(note) => Ok(note.output(f.kind, &f.to_json())),
            None => Err(ToolError::new(f.kind, serde_json::to_string_pretty(&f.to_json()).unwrap_or_default())),
        },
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
    // The line that an input completes is known to the session only.
    let typed_summary: ArgSummary = {
        let mgr = mgr.clone();
        Arc::new(move |args| summarise_typed(args, mgr.completed_secret(args).as_deref()))
    };
    let reg = |name: &str, reach: Reach, description: &str, input_schema: Value, h: ToolHandler| {
        // The call being served, for the incidents of its result (crate::shield).
        let tool = name.to_string();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, args| {
            let info = CallInfo::new(&tool, &ctx.call_id, &args);
            Box::pin(CALL.scope(info, h(ctx, args)))
        });
        let summary = if matches!(name, "tmux_ssh_keys" | "tmux_ssh_send_raw") { &typed_summary } else { &summary };
        registry.register_with_summary(ToolSpec { name: name.into(), description: description.into(), input_schema, reach }, h, Some(summary.clone()))
    };

    reg(
        "tmux_ssh_connect",
        Reach::Connects,
        "Open an SSH session to a server in a terminal of the PartnerIT application, visible to the user. Ask the user for the host (DNS name or IP), the SSH port and the account name first; NEVER ask for a password. The user answers the password, MFA code, host-key question and security-key touch in the application's password window; you never see them. Returns the session name (ai-<host>) and the remote identity when the remote shell prompt appears. State NO_SHELL: the login is finished, but a menu or another program is on the screen instead of a shell (firewalls and other appliances), or a shell whose prompt is not known: read it with tmux_ssh_capture and do what `next` says. If it times out, the login is still waiting for the user. Do what the answer says: normally check with tmux_ssh_status and do not connect again; but when the answer tells you to call tmux_ssh_connect again with the same arguments (the user is being asked about a host outside your workspace), do that: the second call joins the pending connection and does not open another one. `twin` opens a second, separate session to the same target (when another conversation holds the first one).",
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
            let wait = secs(&a, "timeout_s", 600, "Connect with a shorter timeout and check the state with tmux_ssh_status afterwards: the connection goes on while the user answers the password window.")?;
            let twin = a.get("twin").and_then(Value::as_bool).unwrap_or(false);
            m.connect(&c.conversation, target, str_arg(&a, "name").map(str::to_string), twin, wait).await
        }),
    )?;

    reg(
        "tmux_ssh_run",
        Reach::Session,
        "Run one shell command on the server in the SSH session and return its output and exit code. The command must finish by itself (no editors, pagers or prompts: use flags like --no-pager, -y only when the user agreed). A destructive or risky command (deleting, git reset --hard, stopping services, migrations, ...) is not sent: it is held for the user's approval with its measured impact, and the result is a normal answer (not an error) whose first line starts with \"NOT RUN — held for the user's approval\", with held_for_approval and an approval id. Then call approval_wait with that id; if it reports approved, repeat this exact call with `approval` set to the id. Keep passwords and other secrets out of the command (let the program read a file or a variable the user prepared): a command with one is recorded as an incident. For long jobs use tmux_ssh_start. A command with a tab or another control character is refused (the shell would read it as a key): write it as an escape. Refuses when the terminal is not at a free shell prompt.",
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
            let t = secs(&a, "timeout_s", 3600, LONG_WORK)?;
            m.run(&c.conversation, str_arg(&a, "session"), &cmd, t, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_status",
        Reach::Session,
        "State of an SSH session: READY, BUSY (not at a known shell prompt), NO_SHELL (logged in, but a menu or another program instead of a shell), BLOCKED (after a failure; check with tmux_ssh_capture), CONNECTING (the user is still logging in). `showing` says what is on the screen: full_screen_program, question, password_question, unrecognised_line or output (a command runs); `next` says what to do. Does not take the session.",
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
        "Look at the session's terminal: its last lines (only what appeared since this conversation took the session). While a full-screen program runs (top, less, an installer, a menu drawn with boxes), or with as_shown, you get a screenshot as text instead: `screen` has the rows exactly as displayed, with `size`, `cursor` and `highlighted` (rows, columns and text drawn in reverse video or on another background: usually the selected entry; rows and columns count from 1).",
        schema(
            json!({
                "session": session_prop(),
                "lines": {"type": "integer", "description": "Number of lines (default 50); not used for a screenshot"},
                "as_shown": {"type": "boolean", "description": "Always give the screenshot form"},
                "wait_s": {"type": "integer", "description": "First wait until the screen stops changing, at most this many seconds (1 to 30)"},
            }),
            &[],
        ),
        handler(mgr, |m, c, a| async move {
            let n = lines(&a, "lines", 50)?;
            let wait = secs(&a, "wait_s", crate::manager::screen::MAX_STILL_WAIT.as_secs(), "Look at the screen without a wait and call again later.")?.unwrap_or_default();
            let as_shown = a.get("as_shown").and_then(Value::as_bool).unwrap_or(false);
            m.look(&c.conversation, str_arg(&a, "session"), n, as_shown, wait).await
        }),
    )?;

    // A tool of its own and not an option of `run`: it types something else than was asked for, and its success changes what the
    // other tools accept.
    reg(
        "tmux_ssh_prompt",
        Reach::Session,
        "Tell the application that the last line on the screen is a shell prompt which it does not recognise (tmux_ssh_run refused, status BUSY or NO_SHELL with showing unrecognised_line). Look with tmux_ssh_capture first, and use it only when a shell waits for a command there; never at a question, a menu or a password field. The application types one harmless line (echo and pwd) and believes only the shell's answer; then the prompt is recognised for the rest of the session. csh and tcsh get a plain /bin/sh inside them for tmux_ssh_run.",
        schema(json!({"line": {"type": "string", "description": "The last line of the screen, as tmux_ssh_capture showed it"}, "session": session_prop()}), &["line"]),
        handler(mgr, |m, c, a| async move {
            let line = need(&a, "line")?.to_string();
            m.prompt(&c.conversation, str_arg(&a, "session"), &line).await
        }),
    )?;

    reg(
        "tmux_ssh_keys",
        Reach::Session,
        "Send keys to the session's terminal, e.g. [\"C-c\"], [\"q\"], [\"Escape\"], [\"Enter\"]: to stop a command, leave a pager or work in a full-screen program (arrows, Tab, Space, F1 to F12, PageDown, M-x for Alt, S-Tab). In such a program press one key at a time and look at the returned screenshot before the next one. Returns the screen. Enter or Space on a highlighted menu entry that resets, reboots, stops or changes something is held for the user's approval, and so is a call that moves the selection and presses Enter in a menu with such an entry. A shell prompt coming back clears the BLOCKED state. The keys are typed one after another with nothing between them; destructive or risky text, also when it completes what an earlier call typed, is held for the user's approval (see tmux_ssh_run). At a shell prompt send Enter in a call of its own after an editing key (an arrow, Tab, Escape, C-r): the result \"NOT SENT\" says so. Nothing is typed while the user answers the password question of tmux_ssh_su.",
        schema(
            json!({"keys": {"type": "array", "items": {"type": "string"}, "description": "Key names (tmux send-keys syntax)"}, "session": session_prop(), "approval": approval_prop()}),
            &["keys"],
        ),
        handler(mgr, |m, c, a| async move {
            let keys: Vec<String> = a.get("keys").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            if keys.is_empty() {
                return Err(Fail::usage(limits::missing("keys", "a list of key names to press (for example C-c, q, Enter)", "Give at least one key and call again.")));
            }
            if keys.len() > partnerit_term_proto::typed::MAX_KEYS {
                return Err(Fail::usage(partnerit_term_proto::typed::too_many_keys(keys.len())));
            }
            m.keys(&c.conversation, str_arg(&a, "session"), &keys, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_ssh_send_raw",
        Reach::Session,
        "Type text and Enter into the session's terminal without the shell-prompt check: to answer a program's question (y/n, a menu choice). Never use it for passwords; at a password prompt text with a secret is refused, and the user answers. Destructive or risky text, and the number of a menu entry that resets, reboots, stops or changes something, is held for the user's approval (see tmux_ssh_run).",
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
        "Wait for a background job to end and return its exit code. When `timeout_s` passes first, the answer (not an error) starts with STILL RUNNING: the job goes on; wait again or read its output with tmux_ssh_log.",
        schema(json!({"job": {"type": "string"}, "timeout_s": {"type": "integer", "description": "default 100"}, "session": session_prop()}), &["job"]),
        handler(mgr, |m, c, a| async move {
            let job = need(&a, "job")?.to_string();
            let t = secs(&a, "timeout_s", 3600, LONG_WORK)?;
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
        "Switch the session to another account with `su - <account>` (root by default). The user types the password in the application's password window; you never see it and must never ask for it. Give the purpose: the user sees it in the window. The system's own su is started, whatever the shell calls `su`; `su_not_trusted` means that it could not be made sure of, and nothing was asked.",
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
            let t = secs(&a, "timeout_s", 300, "Use a shorter timeout; su answers within seconds once the password is typed.")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    /// Owner's request, 2026-12-17: a refusal says the value, the limit, why, and that nothing was done.
    #[test]
    fn an_argument_refusal_names_the_value_the_limit_and_the_reason() {
        let m = secs(&args(json!({"timeout_s": 7200})), "timeout_s", 3600, LONG_WORK).unwrap_err().message;
        assert!(m.contains("`timeout_s` is 7200 seconds") && m.contains("1 to 3600 seconds"), "{m}");
        assert!(m.contains("because") && m.contains("Nothing was done") && m.contains("tmux_ssh_start"), "{m}");

        let m = lines(&args(json!({"lines": 0})), "lines", 50).unwrap_err().message;
        assert!(m.contains("`lines` is 0 lines") && m.contains("1 to 100000") && m.contains("size of one tool result"), "{m}");

        let m = need(&args(json!({})), "session").unwrap_err().message;
        assert!(m.contains("`session` is required") && m.contains("Nothing was done"), "{m}");
    }

    #[test]
    fn a_refused_target_says_what_is_wrong_and_what_to_ask() {
        let m = Target::parse("web01", None).unwrap_err().message;
        assert!(m.contains("ACCOUNT@HOST") && m.contains("ssh needs both") && m.contains("never for the password"), "{m}");
        let m = Target::parse("root@web01", Some(70000)).unwrap_err().message;
        assert!(m.contains("`port` is 70000") && m.contains("1 to 65535") && m.contains("16 bits") && m.contains("Nothing was done"), "{m}");
        let m = Target::parse("-oProxyCommand=x@web01", None).unwrap_err().message;
        assert!(m.contains("not accepted") && m.contains("option") && m.contains("Nothing was done"), "{m}");
    }

    #[test]
    fn a_terminal_refusal_of_the_protocol_layer_says_whether_anything_was_sent() {
        use partnerit_term_proto::TermError;
        for e in [
            TermError::Locked { secs: 60 },
            TermError::Usage("`command` is empty: run needs a command to type into the terminal. Nothing was sent. Give the command line.".into()),
            TermError::Timeout { what: "(5 s): job job-ab is still running after the wait: running".into(), blocked: false },
        ] {
            let m = e.to_string();
            assert!(m.contains("Nothing was") || m.contains("not stopped"), "{m}");
        }
        let blocked = TermError::Timeout { what: "the command did not return to the prompt within 100 s.".into(), blocked: true }.to_string();
        assert!(blocked.contains("100 s") && blocked.contains("may still be running") && blocked.contains("BLOCKED"), "{blocked}");
        let waiting = TermError::Timeout { what: "(5 s): job job-ab is still running".into(), blocked: false }.to_string();
        assert!(!waiting.contains("BLOCKED") && waiting.contains("keeps running in the background"), "{waiting}");
    }
}
