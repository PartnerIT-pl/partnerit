//! The `tmux_vnc_*` MCP tools. There is no VNC driver in the original; the tools follow the RDP tools (`tmux_rdp_*`,
//! ported from `rdp.sh`) with the same names, argument shapes, results and codes where VNC has the notion. Not here:
//! `exec`, `worker`, `put`, `read` and `log` (VNC has no channel for a worker or files: commands are typed into a
//! terminal on the desktop and read off a screenshot), and clipboard tools (the RDP tools have none either).
//!
//! Results are JSON objects in English; `tmux_vnc_screenshot` adds the PNG (or a JPEG, see `desktop_tools::grid::screenshot`) as an image content block. They never
//! contain what the human typed. Secrets in result text are replaced by `[REDACTED:<type>:<n>]`.

use crate::manager::{Via, VncManager};
use partnerit_desktop_tools::guard::{self, ANY_SHELL};
use partnerit_desktop_tools::shield::{CallInfo, CALL};
use partnerit_desktop_tools::tool::{done, int_arg, need_int, region_arg, schema, str_arg};
use partnerit_desktop_tools::Fail;
use partnerit_mcp::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolHandler, ToolOutput, ToolSpec};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::Arc;

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &[
    "tmux_vnc_connect",
    "tmux_vnc_status",
    "tmux_vnc_sessions",
    "tmux_vnc_release",
    "tmux_vnc_disconnect",
    "tmux_vnc_screenshot",
    "tmux_vnc_move",
    "tmux_vnc_click",
    "tmux_vnc_scroll",
    "tmux_vnc_type",
    "tmux_vnc_key",
    "tmux_vnc_pause",
    "tmux_vnc_resume",
];

const SESSION: &str = "VNC session name (ai-...). Optional: without it, the session this conversation holds, or the only session.";
const APPROVAL: &str = "Only when repeating a call the application held for the user's approval: the approval id (ap-...) after approval_wait reported it approved. Valid once, for exactly the same arguments.";

fn session_prop() -> Value {
    json!({"type": "string", "description": SESSION})
}

fn approval_prop() -> Value {
    json!({"type": "string", "description": APPROVAL})
}

fn xy_props(extra: Value) -> Value {
    partnerit_desktop_tools::tool::xy_props(session_prop(), extra)
}

fn handler<F, Fut>(mgr: &Arc<VncManager>, f: F) -> ToolHandler
where
    F: Fn(Arc<VncManager>, CallContext, Map<String, Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, Fail>> + Send + 'static,
{
    let mgr = mgr.clone();
    let f = Arc::new(f);
    Arc::new(move |ctx, args| {
        let fut = f(mgr.clone(), ctx, args);
        Box::pin(async move { done(fut.await) })
    })
}

/// The audit summary of a call's arguments: coordinates, key names, the length of typed text (withheld with the rule
/// when it holds a secret). Typed text is checked as a POSIX and a PowerShell command line.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    guard::summarise_args(args, ANY_SHELL)
}

fn via_arg(a: &Map<String, Value>) -> Result<Option<Via>, Fail> {
    match a.get("via") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(Via { target: s.clone(), port: None })),
        Some(Value::Object(o)) => {
            let target = o.get("target").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Fail::usage("`via` has no `target`: the tunnel needs the SSH account and host to go through, as <account>@<ssh host>. Nothing was done. Give `via.target`, or leave `via` out for a direct connection."))?;
            let port = match o.get("port") {
                None | Some(Value::Null) => None,
                Some(p) => Some(p.as_i64().ok_or_else(|| Fail::usage("`via.port` is not a whole number: it is the TCP port of the SSH server (usually 22). Nothing was done. Give an integer, or leave `via.port` out for 22."))?),
            };
            Ok(Some(Via { target: target.to_string(), port }))
        }
        Some(_) => Err(Fail::usage("`via` has the wrong form: it is the SSH host to tunnel through, either a string <account>@<ssh host> or {\"target\": \"<account>@<ssh host>\", \"port\": 22}. Nothing was done. Give it in one of these forms.")),
    }
}

/// Registers the tools on `registry`. Each call writes one audit record with the summary of its arguments
/// ([`summarise_args`]).
pub fn register_tools(registry: &Registry, mgr: &Arc<VncManager>) -> Result<(), RegistryError> {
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
        "tmux_vnc_connect",
        Reach::Connects,
        "Open a VNC session to a graphical desktop (Linux, macOS, Windows with a VNC server) with the PartnerIT application's own VNC client, visible to the user in the application. VNC has no command channel: commands are typed into a terminal on the desktop and their output read from a screenshot, so when the host also has SSH, tmux_ssh_connect is the better way to run commands. Ask the user for the host and the port or display number first; NEVER ask for a password: the user types the VNC password in the application's window and you never see it. VNC is NOT encrypted: a direct connection to an address that is not loopback (127.0.0.1, ::1) sends the desktop and every key across the network readable, and its password check is weak. When the host has SSH, prefer `via`, the SSH account and host to tunnel through (the user answers the SSH questions in the window too); then `host` is the VNC server as the SSH host sees it (default localhost). Without `via` the application connects directly to `host`; do not type secrets into such a desktop. If the person has their own session to the desktop (owner \"person\" in tmux_vnc_sessions), do not connect: ask for it with session_request. Returns the session name, the desktop size, the security type (none means the server asked for no password), whether the password was cut to 8 characters (classic VNC uses only 8), and the route (direct or SSH tunnel).",
        schema(
            json!({
                "host": {"type": "string", "description": "The VNC server: without `via` its address (a direct connection, not encrypted unless it is loopback); with `via`, the host as the SSH host sees it (default localhost)"},
                "port": {"type": "integer", "description": "VNC port (default 5900); or give `display`"},
                "display": {"type": "integer", "description": "Display number N, port 5900+N (instead of `port`)"},
                "via": {
                    "type": "object",
                    "description": "SSH tunnel for a server that is not on this machine (no password: the user types it in the window)",
                    "properties": {"target": {"type": "string", "description": "<account>@<ssh host>"}, "port": {"type": "integer", "description": "SSH port, default 22"}},
                    "required": ["target"],
                },
                "account": {"type": "string", "description": "Only for an Apple Remote Desktop server that asks for a macOS account: the account name (no password)"},
                "name": {"type": "string", "description": "Optional session name ai-<host-or-task>"},
            }),
            &[],
        ),
        handler(mgr, |m, c, a| async move {
            let via = via_arg(&a)?;
            m.connect(&c.conversation, str_arg(&a, "host"), int_arg(&a, "port"), int_arg(&a, "display"), via, str_arg(&a, "account"), str_arg(&a, "name")).await
        }),
    )?;

    reg(
        "tmux_vnc_status",
        Reach::Session,
        "State of a VNC session: READY or PAUSED (the user has control), the server, the desktop size, the route (direct or SSH tunnel), the lease. Does not take the session.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.status(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_vnc_sessions",
        Reach::Session,
        "List the VNC sessions with their target, route, state and which conversation holds them. Do not use a session held by another conversation; ask the user.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { Ok(m.sessions(&c.conversation)) }),
    )?;

    reg(
        "tmux_vnc_release",
        Reach::Session,
        "Release this conversation's hold on the VNC session, so another conversation may use it at once. The connection stays open.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.release(&c.conversation, str_arg(&a, "session")) }),
    )?;

    reg(
        "tmux_vnc_disconnect",
        Reach::Session,
        "Close the VNC connection and its SSH tunnel, if any (the desktop itself keeps running on the server).",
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
            "tmux_vnc_screenshot",
            Reach::Session,
            "Take a screenshot of the VNC desktop: a PNG image (a JPEG at the best quality that fits only when the PNG would be over the 2 MiB limit; the result says which) with a red coordinate grid every 100 px (labels give desktop coordinates; click there). The picture is never scaled. Optional `region` cuts a part at full resolution (the grid keeps desktop coordinates). This is also how you read the output of a command you typed into a terminal; take a screenshot before and after every action. The picture is not checked for secrets (secret detection reads text only), so whatever the desktop shows reaches you as it is and no incident is recorded; do not open a file or a window with credentials to read it off the screen.",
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
        "tmux_vnc_move",
        Reach::Session,
        "Move the mouse pointer to desktop coordinates (from the screenshot's grid).",
        schema(xy_props(json!({})), &["x", "y"]),
        handler(mgr, |m, c, a| async move {
            let (x, y) = (need_int(&a, "x")?, need_int(&a, "y")?);
            m.move_to(&c.conversation, str_arg(&a, "session"), x, y).await
        }),
    )?;

    reg(
        "tmux_vnc_click",
        Reach::Session,
        "Click at desktop coordinates (from the screenshot's grid). `button`: left (default), right, middle or double. Give `label`, the text of the element you click: a label that looks irreversible (Delete, Format, Shut down, Uninstall, ...) is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat the call with `approval`).",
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
        "tmux_vnc_scroll",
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
        "tmux_vnc_type",
        Reach::Session,
        "Type text into the focused window of the VNC desktop (Unicode, independent of the keyboard layout). Newline characters press Enter, so a line ending in a newline runs in a terminal; click the terminal first and read the output with tmux_vnc_screenshot. Calls on one session run one at a time, in no fixed order when sent in parallel: send a click, the text and a key one after another, each after the previous result. Never type a password or another secret: the user types credentials, and a secret you type is recorded as an incident. Text that looks like a destructive shell or PowerShell command is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat this exact call with `approval`).",
        schema(json!({"text": {"type": "string"}, "session": session_prop(), "approval": approval_prop()}), &["text"]),
        handler(mgr, |m, c, a| async move {
            let text = a.get("text").and_then(Value::as_str).unwrap_or_default().to_string();
            m.type_text(&c.conversation, str_arg(&a, "session"), &text, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_vnc_key",
        Reach::Session,
        &format!(
            "Press keys in the VNC desktop, in order, for example [\"Return\"], [\"ctrl+c\"], [\"alt+Tab\"]. Each item is {}. alt+F4, ctrl+alt+Delete and super+l are held for the user's approval. Send it after the tmux_vnc_type it follows has returned (parallel calls have no order).",
            crate::keys::accepted()
        ),
        schema(json!({"keys": {"type": "array", "items": {"type": "string"}}, "session": session_prop(), "approval": approval_prop()}), &["keys"]),
        handler(mgr, |m, c, a| async move {
            let keys: Vec<String> = a.get("keys").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            m.key(&c.conversation, str_arg(&a, "session"), &keys, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_vnc_pause",
        Reach::Session,
        "Hand the VNC desktop to the user (for example to type a password or decide something on the screen): every key is released, and your input tools refuse until the user hands control back. Only the user can resume.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.pause(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_vnc_resume",
        Reach::Session,
        "Check whether you have control again. While the user has control (pause) this refuses and changes nothing: only the user resumes.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.resume(&c.conversation, str_arg(&a, "session")) }),
    )?;
    Ok(())
}
