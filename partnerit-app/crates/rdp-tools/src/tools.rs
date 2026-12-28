//! The `tmux_rdp_*` MCP tools: the original's subcommands (`rdp.sh connect|status|sessions|release|screenshot|move|
//! scroll|click|type|key|exec|agent|read|put|log|pause|resume`) as tools of the application, plus `disconnect`.
//!
//! The names keep the `tmux_` prefix of the SSH tools, so agents find both families the same way; there is neither
//! tmux nor `xfreerdp` underneath. Not ported as tools: `takeover` (the user's action in the sessions panel, as in the
//! SSH tools), `display`, `view`, `stop`, `targets`, `defaults` (the window), `exec --okno`, `--force` (the user's
//! approval through the approval gate replaces it: `approval`). `agent` is `tmux_rdp_worker`.
//!
//! Results are JSON objects in English; `tmux_rdp_screenshot` adds the PNG (or a JPEG, see `desktop_tools::grid::screenshot`) as an image content block
//! (`partnerit_mcp::ToolOutput::text_with_image`). They never contain what the human typed. Secrets in what the server
//! printed are replaced by `[REDACTED:<type>:<n>]` before the result is returned.

use crate::guard::summarise_args;
use crate::manager::{Fail, RdpManager};
use partnerit_desktop_tools::shield::{CallInfo, CALL};
use partnerit_desktop_tools::tool::{done, int_arg, need, need_int, region_arg, schema, str_arg};
use partnerit_mcp::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolHandler, ToolOutput, ToolSpec};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &[
    "tmux_rdp_connect",
    "tmux_rdp_status",
    "tmux_rdp_sessions",
    "tmux_rdp_release",
    "tmux_rdp_disconnect",
    "tmux_rdp_screenshot",
    "tmux_rdp_move",
    "tmux_rdp_click",
    "tmux_rdp_scroll",
    "tmux_rdp_type",
    "tmux_rdp_key",
    "tmux_rdp_exec",
    "tmux_rdp_worker",
    "tmux_rdp_log",
    "tmux_rdp_put",
    "tmux_rdp_read",
    "tmux_rdp_pause",
    "tmux_rdp_resume",
];

const SESSION: &str = "RDP session name (ai-...). Optional: without it, the session this conversation holds, or the only session.";
const APPROVAL: &str = "Only when repeating a call the application held for the user's approval: the approval id (ap-...) after approval_wait reported it approved. Valid once, for exactly the same arguments.";

fn session_prop() -> Value {
    json!({"type": "string", "description": SESSION})
}

fn approval_prop() -> Value {
    json!({"type": "string", "description": APPROVAL})
}

fn handler<F, Fut>(mgr: &Arc<RdpManager>, f: F) -> ToolHandler
where
    F: Fn(Arc<RdpManager>, CallContext, Map<String, Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, Fail>> + Send + 'static,
{
    let mgr = mgr.clone();
    let f = Arc::new(f);
    Arc::new(move |ctx, args| {
        let fut = f(mgr.clone(), ctx, args);
        Box::pin(async move { done(fut.await) })
    })
}

fn xy_props(extra: Value) -> Value {
    partnerit_desktop_tools::tool::xy_props(session_prop(), extra)
}

/// Registers the tools on `registry`. Each call writes an audit summary of its arguments ([`summarise_args`]:
/// coordinates, key names, the length of typed text, the PowerShell command unless it holds a secret).
pub fn register_tools(registry: &Registry, mgr: &Arc<RdpManager>) -> Result<(), RegistryError> {
    let summary: ArgSummary = Arc::new(summarise_args);
    let reg = |name: &str, reach: Reach, description: &str, input_schema: Value, h: ToolHandler| {
        let tool = name.to_string();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, args| {
            let info = CallInfo::new(&tool, &ctx.call_id, &args);
            Box::pin(CALL.scope(info, h(ctx, args)))
        });
        registry.register_with_summary(ToolSpec { name: name.into(), description: description.into(), input_schema, reach }, h, Some(summary.clone()))
    };

    reg(
        "tmux_rdp_connect",
        Reach::Connects,
        "Open a remote desktop (RDP) session to a Windows server with the PartnerIT application's own RDP client, visible to the user in the application. Ask the user for the host (DNS name or IP), the RDP port and the account name (and the domain for a domain account) first; NEVER ask for a password. The user accepts the server's certificate and types the password in the application's window; you never see them. For a Windows server in Azure (or any computer joined to Microsoft Entra) that takes Entra accounts, give sign_in \"entra\": the user then signs in on Microsoft's page in the window. On success the PowerShell worker for tmux_rdp_exec is started (Win+R). Returns the session name, the computer name, the desktop size, the certificate fingerprint and whether the worker runs.",
        schema(
            json!({
                "host": {"type": "string", "description": "DNS name or IP address of the server"},
                "port": {"type": "integer", "description": "RDP port, default 3389"},
                "account": {"type": "string", "description": "Account name (no password)"},
                "domain": {"type": "string", "description": "Windows domain of the account, if any"},
                "sign_in": {"type": "string", "enum": ["password", "entra"], "description": "default password; entra: the user signs in with a Microsoft Entra account (the account is then user@example.com, without a domain)"},
                "device_name": {"type": "string", "description": "Only with sign_in entra: the computer's host name in Microsoft Entra, needed when `host` is an IP address, a tunnel's local address or another name"},
                "name": {"type": "string", "description": "Optional session name ai-<host-or-task>"},
            }),
            &["host", "account"],
        ),
        handler(mgr, |m, c, a| async move {
            let host = need(&a, "host")?.to_string();
            let account = need(&a, "account")?.to_string();
            let (port, domain, device, name) = (int_arg(&a, "port"), str_arg(&a, "domain"), str_arg(&a, "device_name"), str_arg(&a, "name"));
            match str_arg(&a, "sign_in").unwrap_or("password") {
                "password" if device.is_none() => m.connect(&c.conversation, &host, port, &account, domain, name).await,
                "entra" if domain.is_none() => m.connect_entra(&c.conversation, &host, port, &account, device, name).await,
                "password" => Err(Fail::usage("`device_name` goes only with sign_in \"entra\". Nothing was done.")),
                "entra" => Err(Fail::usage("A Microsoft Entra account has no `domain`: it is user@example.com. Nothing was done.")),
                _ => Err(Fail::usage("`sign_in` is \"password\" or \"entra\". Nothing was done.")),
            }
        }),
    )?;

    reg(
        "tmux_rdp_status",
        Reach::Session,
        "State of an RDP session: READY or PAUSED (the user has control), the computer, the desktop size, the PowerShell worker, the lease. Does not take the session.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.status(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_rdp_sessions",
        Reach::Session,
        "List the RDP sessions with their target, state and which conversation holds them. Do not use a session held by another conversation; ask the user.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { Ok(m.sessions(&c.conversation)) }),
    )?;

    reg(
        "tmux_rdp_release",
        Reach::Session,
        "Release this conversation's hold on the RDP session, so another conversation may use it at once. The connection stays open.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.release(&c.conversation, str_arg(&a, "session")) }),
    )?;

    reg(
        "tmux_rdp_disconnect",
        Reach::Session,
        "Close the RDP connection (the Windows session stays signed in on the server) and remove the session's share directory.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.disconnect(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    {
        let mgr2 = mgr.clone();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, a: Map<String, Value>| {
            let m = mgr2.clone();
            Box::pin(async move {
                let region = match region_arg(&a) {
                    Ok(r) => r,
                    Err(f) => return done(Err(f)),
                };
                let grid = a.get("grid").and_then(Value::as_bool).unwrap_or(true);
                match m.screenshot(&ctx.conversation, str_arg(&a, "session"), region, grid).await {
                    Ok((v, image)) => Ok(ToolOutput::text_with_image(serde_json::to_string_pretty(&v).unwrap_or_default(), image)),
                    Err(f) => done(Err(f)),
                }
            })
        });
        reg(
            "tmux_rdp_screenshot",
            Reach::Session,
            "Take a screenshot of the remote desktop: a PNG image (a JPEG at the best quality that fits only when the PNG would be over the 2 MiB limit; the result says which) with a red coordinate grid every 100 px (labels give desktop coordinates; click there). The picture is never scaled. Optional `region` cuts a part at full resolution (the grid keeps desktop coordinates). Prefer tmux_rdp_exec to reading text off the screen (its text output is redacted); take a screenshot before and after every GUI action. The picture is not checked for secrets (secret detection reads text only), so whatever the desktop shows reaches you as it is and no incident is recorded; do not open a file or a window with credentials to read it off the screen.",
            schema(
                json!({
                    "region": {"type": "object", "description": "Part of the desktop: {x, y, width, height} in desktop pixels", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}, "width": {"type": "integer"}, "height": {"type": "integer"}}},
                    "grid": {"type": "boolean", "description": "Draw the grid (default true)"},
                    "session": session_prop(),
                }),
                &[],
            ),
            h,
        )?;
    }

    reg(
        "tmux_rdp_move",
        Reach::Session,
        "Move the mouse pointer to desktop coordinates (from the screenshot's grid).",
        schema(xy_props(json!({})), &["x", "y"]),
        handler(mgr, |m, c, a| async move {
            let (x, y) = (need_int(&a, "x")?, need_int(&a, "y")?);
            m.move_to(&c.conversation, str_arg(&a, "session"), x, y).await
        }),
    )?;

    reg(
        "tmux_rdp_click",
        Reach::Session,
        "Click at desktop coordinates (from the screenshot's grid). `button`: left (default), right, middle or double. Give `label`, the text of the element you click: a label that looks irreversible (Delete, Format, Shut down, Uninstall, ...) is held for the user's approval (repeat with `approval`, see tmux_rdp_exec).",
        schema(
            xy_props(json!({
                "button": {"type": "string", "enum": ["left", "right", "middle", "double"], "description": "default left"},
                "label": {"type": "string", "description": "The visible text of the element clicked"},
                "approval": approval_prop(),
            })),
            &["x", "y"],
        ),
        handler(mgr, |m, c, a| async move {
            let (x, y) = (need_int(&a, "x")?, need_int(&a, "y")?);
            let button = str_arg(&a, "button").unwrap_or("left").to_string();
            m.click(&c.conversation, str_arg(&a, "session"), x, y, &button, str_arg(&a, "label"), str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_rdp_scroll",
        Reach::Session,
        "Scroll the mouse wheel at desktop coordinates: `direction` up or down, `clicks` notches (1-99, default 3).",
        schema(
            xy_props(json!({
                "direction": {"type": "string", "enum": ["up", "down"], "description": "default down"},
                "clicks": {"type": "integer", "description": "Wheel notches, 1-99 (default 3)"},
            })),
            &["x", "y"],
        ),
        handler(mgr, |m, c, a| async move {
            let (x, y) = (need_int(&a, "x")?, need_int(&a, "y")?);
            let up = match str_arg(&a, "direction").unwrap_or("down") {
                "up" => true,
                "down" => false,
                other => return Err(partnerit_desktop_tools::tool::bad_direction(other)),
            };
            m.scroll(&c.conversation, str_arg(&a, "session"), x, y, up, int_arg(&a, "clicks").unwrap_or(3)).await
        }),
    )?;

    reg(
        "tmux_rdp_type",
        Reach::Session,
        "Type text into the active window of the remote desktop (Unicode, independent of the keyboard layout). Newline characters press Enter. Never type a password or another secret: the user types credentials, and a secret you type is recorded as an incident. Text that looks like a destructive PowerShell command is held for the user's approval (see tmux_rdp_exec). For commands prefer tmux_rdp_exec.",
        schema(json!({"text": {"type": "string"}, "session": session_prop(), "approval": approval_prop()}), &["text"]),
        handler(mgr, |m, c, a| async move {
            let text = a.get("text").and_then(Value::as_str).unwrap_or_default().to_string();
            m.type_text(&c.conversation, str_arg(&a, "session"), &text, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_rdp_key",
        Reach::Session,
        &format!(
            "Press keys in the remote desktop, in order, for example [\"Return\"], [\"ctrl+c\"], [\"alt+Tab\"], [\"super+r\"]. Each item is {}. alt+F4, ctrl+alt+Delete and super+l are held for the user's approval.",
            crate::keys::accepted()
        ),
        schema(json!({"keys": {"type": "array", "items": {"type": "string"}}, "session": session_prop(), "approval": approval_prop()}), &["keys"]),
        handler(mgr, |m, c, a| async move {
            let keys: Vec<String> = a.get("keys").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            m.key(&c.conversation, str_arg(&a, "session"), &keys, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_rdp_exec",
        Reach::Session,
        "Run a PowerShell command on the Windows server through the application's PowerShell worker in the RDP session, and return its output (as text) and exit code. Prefer this to reading the screen. The worker keeps its state between calls (current directory, variables), like one console. A destructive or risky command (Stop-Service, Remove-Item -Recurse, Restart-Computer, ...) is not sent: it is held for the user's approval with its measured impact, and the result is a normal answer (not an error) whose first line starts with \"NOT RUN — held for the user's approval\", with held_for_approval and an approval id. Then call approval_wait with that id; if it reports approved, repeat this exact call with `approval` set to the id. Keep passwords and other secrets out of the command (let the program read a file or a variable the user prepared): a command with one is recorded as an incident. On a time limit the command may still run: read <job>.out later with tmux_rdp_read.",
        schema(
            json!({
                "command": {"type": "string", "description": "The PowerShell command"},
                "timeout_s": {"type": "integer", "description": "Time limit, seconds (default 60)"},
                "session": session_prop(),
                "approval": approval_prop(),
            }),
            &["command"],
        ),
        handler(mgr, |m, c, a| async move {
            let cmd = need(&a, "command")?.to_string();
            let t = match int_arg(&a, "timeout_s") {
                None => None,
                Some(n) if n >= 1 && n as u64 <= crate::manager::MAX_EXEC_SECS => Some(Duration::from_secs(n as u64)),
                Some(n) => return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                    "timeout_s",
                    n,
                    1,
                    crate::manager::MAX_EXEC_SECS,
                    "seconds",
                    "the worker runs one job at a time, so a longer limit would keep every later command of the session waiting",
                    "Split the work into shorter commands, or let it run and read its output later with tmux_rdp_read (a command that hits its limit keeps running).",
                ))),
            };
            m.exec(&c.conversation, str_arg(&a, "session"), &cmd, t, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_rdp_worker",
        Reach::Session,
        "The PowerShell worker of tmux_rdp_exec: `action` start (a new worker through Win+R; the old one ends after its command), status, or stop.",
        schema(json!({"action": {"type": "string", "enum": ["start", "status", "stop"]}, "session": session_prop()}), &["action"]),
        handler(mgr, |m, c, a| async move {
            let action = need(&a, "action")?.to_string();
            m.worker(&c.conversation, str_arg(&a, "session"), &action).await
        }),
    )?;

    reg(
        "tmux_rdp_log",
        Reach::Session,
        "Show this conversation's entries of the session's PowerShell log (every tmux_rdp_exec with its command, exit code and output).",
        schema(json!({"lines": {"type": "integer", "description": "Last lines (default 30)"}, "session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move {
            let n = match int_arg(&a, "lines") {
                None => 30,
                Some(n) if (1..=100_000).contains(&n) => n as usize,
                Some(n) => return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                    "lines",
                    n,
                    1,
                    100_000,
                    "lines",
                    "a longer window would exceed the size of one tool result",
                    "Ask for fewer lines.",
                ))),
            };
            m.log(&c.conversation, str_arg(&a, "session"), n).await
        }),
    )?;

    reg(
        "tmux_rdp_put",
        Reach::Session,
        "Write a text file to the session's share; in the Windows session it is \\\\tsclient\\ai\\<file>. Content with a secret is refused. Up to 1 MiB.",
        schema(json!({"file": {"type": "string", "description": "Plain file name, no path"}, "content": {"type": "string"}, "session": session_prop()}), &["file", "content"]),
        handler(mgr, |m, c, a| async move {
            let file = need(&a, "file")?.to_string();
            let content = a.get("content").and_then(Value::as_str).ok_or_else(|| Fail::usage(partnerit_tool_common::limits::missing("content", "the text to write into the file (an empty string is allowed)", "Give the content and call again.")))?.to_string();
            m.put(&c.conversation, str_arg(&a, "session"), &file, &content).await
        }),
    )?;

    reg(
        "tmux_rdp_read",
        Reach::Session,
        "Read a file of the session's share (\\\\tsclient\\ai\\<file> in the Windows session): a file a command wrote there, or <job>.out of a tmux_rdp_exec that hit its time limit. Plain file name only.",
        schema(json!({"file": {"type": "string", "description": "Plain file name, no path"}, "session": session_prop()}), &["file"]),
        handler(mgr, |m, c, a| async move {
            let file = need(&a, "file")?.to_string();
            m.read(&c.conversation, str_arg(&a, "session"), &file).await
        }),
    )?;

    reg(
        "tmux_rdp_pause",
        Reach::Session,
        "Hand the remote desktop to the user (for example to type a password or decide something on the screen): every key is released, and your input tools and tmux_rdp_exec refuse until the user hands control back. Only the user can resume.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.pause(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_rdp_resume",
        Reach::Session,
        "Check whether you have control again. While the user has control (pause) this refuses and changes nothing: only the user resumes.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.resume(&c.conversation, str_arg(&a, "session")) }),
    )?;
    Ok(())
}
