//! The `tmux_display_*` MCP tools. They follow the VNC tools (`tmux_vnc_*`) with the same argument shapes, results and
//! codes where the display session has the notion; the differences are in `manager.rs`. Not here: a `session` argument
//! (the session is the conversation's own), `move`, `scroll`, `pause`, `resume`, `release` (the person types into the
//! display at any time and the session is never offered to another conversation) and clipboard tools.
//!
//! Results are JSON objects in English; `tmux_display_screenshot` adds the PNG (or a JPEG, see
//! `desktop_tools::grid::screenshot`) as an image content block. They never contain what the person typed or what a
//! program printed. Secrets in result text are replaced by `[REDACTED:<type>:<n>]`.

use crate::manager::DisplayManager;
use partnerit_desktop_tools::guard::{self, ANY_SHELL};
use partnerit_desktop_tools::shield::{CallInfo, CALL};
use partnerit_desktop_tools::tool::{done, need, need_int, region_arg, schema, str_arg};
use partnerit_desktop_tools::Fail;
use partnerit_mcp::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolHandler, ToolOutput, ToolSpec};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::Arc;

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &[
    "tmux_display_open",
    "tmux_display_run",
    "tmux_display_screenshot",
    "tmux_display_click",
    "tmux_display_type",
    "tmux_display_key",
    "tmux_display_close",
];

const APPROVAL: &str = "Only when repeating a call the application held for the user's approval: the approval id (ap-...) after approval_wait reported it approved. Valid once, for exactly the same arguments.";

fn approval_prop() -> Value {
    json!({"type": "string", "description": APPROVAL})
}

fn handler<F, Fut>(mgr: &Arc<DisplayManager>, f: F) -> ToolHandler
where
    F: Fn(Arc<DisplayManager>, CallContext, Map<String, Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, Fail>> + Send + 'static,
{
    let mgr = mgr.clone();
    let f = Arc::new(f);
    Arc::new(move |ctx, args| {
        let fut = f(mgr.clone(), ctx, args);
        Box::pin(async move { done(fut.await) })
    })
}

/// The audit summary of a call's arguments: coordinates, key names, the command, the length of typed text (withheld
/// with the rule when it holds a secret). Typed text and commands are checked as a POSIX and a PowerShell command line.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    guard::summarise_args(args, ANY_SHELL)
}

/// Registers the tools on `registry`. Each call writes one audit record with the summary of its arguments
/// ([`summarise_args`]).
pub fn register_tools(registry: &Registry, mgr: &Arc<DisplayManager>) -> Result<(), RegistryError> {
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
        "tmux_display_open",
        Reach::NoTarget,
        "Open this conversation's display session: a desktop the application owns for programs with a graphical interface (GTK, Qt, Electron, a terminal emulator), which the user sees in the application and you see and operate with the other tmux_display_* tools. One session per conversation; calling this again returns it. Programs started by the tmux_display_run tool appear in it; where a program your own shell starts opens depends on the link (it may be the user's own desktop), so start every program you want to operate with tmux_display_run. The tool exists for a program that has a window and no other way in: prefer a terminal command (tmux_ssh_*) or a web page (tmux_web_*) when they can do the work. There is no password to ask for: the display is private to the application's core. Returns the session name, the display (for example :5) and the desktop size. Refused with display_sessions_off when the core's display sessions are switched off and with display_source_missing when the display server (TigerVNC Xvnc) is not installed on the core's computer: tell the user, do not look for another route.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { m.open(&c.conversation).await }),
    )?;

    reg(
        "tmux_display_run",
        Reach::NoTarget,
        "Start a program with a graphical interface in this conversation's display session. `command` is a command line of the core's shell, for example `xterm` or `python3 app.py`; it runs in a terminal of the application that the user sees (what the program prints is shown there, not returned here) with the display's variables, so its window appears in the display session; add `&` or use a program that detaches only when you want to keep the terminal free. The command is checked like text typed into a terminal: a destructive or risky command is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat this exact call with `approval`). Keep passwords and other secrets off the command line (let the program read a file or a variable the user prepared): a command with one is recorded as an incident. Opens the display session when it is not open yet. The result says whether the terminal's program ended at once (a program that is not installed ends with exit code 127); take a screenshot to see the window. The program ends with the display session.",
        schema(json!({"command": {"type": "string", "description": "The command line to start"}, "approval": approval_prop()}), &["command"]),
        handler(mgr, |m, c, a| async move {
            let command = need(&a, "command")?.to_string();
            m.run(&c.conversation, &command, str_arg(&a, "approval")).await
        }),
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
                match m.screenshot(&ctx.conversation, region, grid).await {
                    Ok((v, image)) => Ok(ToolOutput::text_with_image(serde_json::to_string_pretty(&v).unwrap_or_default(), image)),
                    Err(f) => done(Err(f)),
                }
            })
        });
        reg(
            "tmux_display_screenshot",
            Reach::NoTarget,
            "Take a screenshot of the display session: a PNG image (a JPEG at the best quality that fits only when the PNG would be over the 2 MiB limit; the result says which) with a red coordinate grid every 100 px (labels give desktop coordinates; click there). The picture is never scaled. Optional `region` cuts a part at full resolution (the grid keeps desktop coordinates). Take a screenshot before and after every action. The picture is not checked for secrets (secret detection reads text only), so whatever the program shows reaches you as it is and no incident is recorded; do not open a file or a window with credentials to read it off the screen.",
            schema(
                json!({
                    "region": {"type": "object", "description": "Part of the desktop: {x, y, width, height} in desktop pixels", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}, "width": {"type": "integer"}, "height": {"type": "integer"}}},
                    "grid": {"type": "boolean", "description": "Draw the grid (default true)"},
                }),
                &[],
            ),
            h,
        )?;
    }

    reg(
        "tmux_display_click",
        Reach::NoTarget,
        "Click at desktop coordinates (from the screenshot's grid). `button`: left (default), right, middle or double. Give `label`, the text of the element you click: a label that looks irreversible (Delete, Format, Shut down, Uninstall, ...) is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat the call with `approval`).",
        schema(
            json!({
                "x": {"type": "integer", "description": "Desktop x in pixels (read it off the screenshot's grid)"},
                "y": {"type": "integer", "description": "Desktop y in pixels"},
                "button": {"type": "string", "enum": ["left", "right", "middle", "double"], "description": "default left"},
                "label": {"type": "string", "description": "The visible text of the element clicked"},
                "approval": approval_prop(),
            }),
            &["x", "y"],
        ),
        handler(mgr, |m, c, a| async move {
            let (x, y) = (need_int(&a, "x")?, need_int(&a, "y")?);
            let button = str_arg(&a, "button").unwrap_or("left").to_string();
            m.click(&c.conversation, x, y, &button, str_arg(&a, "label"), str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_display_type",
        Reach::NoTarget,
        "Type text into the focused window of the display session (Unicode, independent of the keyboard layout). Newline characters press Enter, so a line ending in a newline runs in a terminal; click the window first. Calls of this conversation run one at a time, in no fixed order when sent in parallel: send a click, the text and a key one after another, each after the previous result. Never type a password or another secret: the user types credentials in the application's view of the display session, and a secret you type is recorded as an incident. Text that looks like a destructive command is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat this exact call with `approval`).",
        schema(json!({"text": {"type": "string"}, "approval": approval_prop()}), &["text"]),
        handler(mgr, |m, c, a| async move {
            let text = a.get("text").and_then(Value::as_str).unwrap_or_default().to_string();
            m.type_text(&c.conversation, &text, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_display_key",
        Reach::NoTarget,
        &format!(
            "Press keys in the display session, in order, for example [\"Return\"], [\"ctrl+c\"], [\"alt+Tab\"]. Each item is {}. alt+F4, ctrl+alt+Delete and super+l are held for the user's approval. Send it after the tmux_display_type it follows has returned (parallel calls have no order).",
            partnerit_vnc_tools::keys::accepted()
        ),
        schema(json!({"keys": {"type": "array", "items": {"type": "string"}}, "approval": approval_prop()}), &["keys"]),
        handler(mgr, |m, c, a| async move {
            let keys: Vec<String> = a.get("keys").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            m.key(&c.conversation, &keys, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_display_close",
        Reach::NoTarget,
        "Close this conversation's display session: its programs end with it and the user's view of it closes. Use it when the graphical work is done. Programs started afterwards need tmux_display_open again.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { m.close(&c.conversation).await }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendFuture, Desktop, DisplayBackend, DisplaySettings, Program, Refusal};
    use partnerit_audit::{SystemClock, Writer, WriterConfig};
    use partnerit_identity::ConversationId;

    /// A backend that offers no display session.
    struct Nothing;

    impl DisplayBackend for Nothing {
        fn open<'a>(&'a self, _who: &'a ConversationId) -> BackendFuture<'a, Desktop> {
            Box::pin(async { Err(Refusal::new("display_sessions_off", "display sessions are switched off on this core")) })
        }
        fn current(&self, _who: &ConversationId) -> Option<Desktop> {
            None
        }
        fn shown(&self, _desktop: &Desktop) -> Result<(), Refusal> {
            Ok(())
        }
        fn run<'a>(&'a self, _desktop: &'a Desktop, _command: &'a str) -> BackendFuture<'a, Program> {
            Box::pin(async { Err(Refusal::new("no_session", "none")) })
        }
        fn close<'a>(&'a self, _who: &'a ConversationId) -> BackendFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
    }

    fn manager() -> (Arc<DisplayManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(
            Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-display-tools".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
        );
        (DisplayManager::new(audit, Arc::new(Nothing), DisplaySettings::default()), dir)
    }

    /// Owner's request, 2026-12-17: the refusals before an action give the value, the reason and what was done.
    #[tokio::test]
    async fn the_refusals_before_an_action_say_what_came_why_and_that_nothing_was_done() {
        let (mgr, _dir) = manager();
        let who = ConversationId::native("conv-display-refusals").unwrap();
        let m = mgr.run(&who, "", None).await.unwrap_err().message;
        assert!(m.contains("`command` is required") && m.contains("Nothing was done"), "{m}");
        let m = mgr.run(&who, "xterm\u{7}", None).await.unwrap_err().message;
        assert!(m.contains("U+0007") && m.contains("key press") && m.contains("Nothing was started"), "{m}");
        let m = mgr.type_text(&who, "a\u{1b}b", None).await.unwrap_err().message;
        assert!(m.contains("U+001B") && m.contains("tmux_display_key") && m.contains("Nothing was typed"), "{m}");
        let m = mgr.type_text(&who, "", None).await.unwrap_err().message;
        assert!(m.contains("`text` is required") && m.contains("Nothing was done"), "{m}");
    }

    #[test]
    fn the_registry_offers_the_seven_tools_and_none_takes_a_session() {
        let (mgr, _dir) = manager();
        let registry = Registry::default();
        register_tools(&registry, &mgr).unwrap();
        let mut names = TOOL_NAMES.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        names.sort();
        assert_eq!(registry.names(), names);
        for spec in registry.specs() {
            assert!(spec.input_schema["properties"].get("session").is_none(), "{} takes a session", spec.name);
            assert!(!spec.description.is_empty());
        }
        let run = registry.specs().into_iter().find(|s| s.name == "tmux_display_run").unwrap();
        assert_eq!(run.input_schema["required"], json!(["command"]));
    }

    #[test]
    fn the_audit_summary_withholds_a_secret_and_keeps_a_command() {
        let args = |v: Value| v.as_object().unwrap().clone();
        let fake = ["gh", "p_", &"FaKeDiSpLaY0T0k".repeat(3)[..36]].concat();
        let s = summarise_args(&args(json!({"command": format!("curl -H {fake} x")})));
        assert!(!s.contains(&fake) && s.contains("withheld"), "{s}");
        let s = summarise_args(&args(json!({"command": "xterm -e top"})));
        assert!(s.contains("xterm -e top"), "{s}");
        let s = summarise_args(&args(json!({"text": "hello", "label": "OK"})));
        assert!(s.contains("[typed text: 5 characters]") && s.contains("OK") && !s.contains("hello"), "{s}");
    }

    #[tokio::test]
    async fn a_core_without_display_sessions_refuses_with_its_reason_and_a_call_without_a_session_says_what_to_do() {
        let (mgr, _dir) = manager();
        let who = ConversationId::native("conversation-display-stub").unwrap();
        let f = mgr.open(&who).await.unwrap_err();
        assert_eq!((f.kind, f.code), ("display_sessions_off", partnerit_desktop_tools::code::NOT_AVAILABLE), "{}", f.message);
        assert!(f.message.contains("Nothing was started"), "{}", f.message);
        let f = mgr.run(&who, "xterm", None).await.unwrap_err();
        assert_eq!(f.kind, "display_sessions_off");
        let f = mgr.click(&who, 1, 1, "left", None, None).await.unwrap_err();
        assert_eq!(f.kind, "no_session");
        assert!(f.message.contains("tmux_display_open"), "{}", f.message);
        let f = mgr.screenshot(&who, None, true).await.map(|_| ()).unwrap_err();
        assert_eq!(f.kind, "no_session");
        assert_eq!(mgr.run(&who, "  ", None).await.unwrap_err().kind, "usage");
    }
}
