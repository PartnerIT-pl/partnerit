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
        "Start a program with a graphical interface in this conversation's display session. `command` is a command line of the core's shell, for example `xterm` or `python3 app.py`; it runs in a terminal of the application that the user sees (what the program prints is shown there, not returned here) with the display's variables, so its window appears in the display session; add `&` or use a program that detaches only when you want to keep the terminal free. The command is checked like text typed into a terminal: a destructive or risky command is held for the user's approval (the result is a normal answer, not an error, whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait, and if it reports approved repeat this exact call with `approval`). Keep passwords and other secrets off the command line (let the program read a file or a variable the user prepared): a command with one is recorded as an incident. Opens the display session when it is not open yet. The result says whether the terminal's program ended at once (a program that is not installed ends with exit code 127); take a screenshot to see the window. On Windows the program's window gets the keyboard; while it has not appeared, typing is refused with display_program_not_ready. The program ends with the display session.",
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
#[path = "../../tool-common/test-support/scripted_rfb.rs"]
mod scripted_rfb;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendFuture, Desktop, DisplayBackend, DisplaySettings, Program, Refusal};
    use partnerit_audit::{SystemClock, Writer, WriterConfig};
    use partnerit_identity::ConversationId;

    /// A backend that offers no display session, with the reason.
    struct Nothing(Refusal);

    impl DisplayBackend for Nothing {
        fn open<'a>(&'a self, _who: &'a ConversationId) -> BackendFuture<'a, Desktop> {
            Box::pin(async { Err(self.0.clone()) })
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
        manager_without(Refusal::new("display_sessions_off", "display sessions are switched off on this core"))
    }

    fn manager_without(reason: Refusal) -> (Arc<DisplayManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(
            Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-display-tools".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
        );
        (DisplayManager::new(audit, Arc::new(Nothing(reason)), DisplaySettings::default()), dir)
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

    /// job-fy51: with the PartnerIT window on the desktop the advice is to close that window; to unlock the session helps only
    /// when that is what is wrong.
    #[tokio::test]
    async fn the_window_on_the_desktop_and_a_locked_desktop_have_their_own_advice() {
        let who = ConversationId::native("conversation-display-window-here").unwrap();
        let (mgr, _dir) = manager_without(Refusal::new("display_window_here", "the PartnerIT window is open on the desktop of this display session"));
        let f = mgr.open(&who).await.unwrap_err();
        assert_eq!(f.kind, "display_window_here");
        assert!(f.message.contains("when the PartnerIT window on that desktop is closed") && f.message.contains("does not change that") && f.message.contains("Nothing was sent"), "{}", f.message);
        let (mgr, _dir) = manager_without(Refusal::new("display_session_disconnected", "the desktop of this display session is disconnected or locked"));
        let f = mgr.open(&who).await.unwrap_err();
        assert!(f.message.contains("unlock the session at the computer") && !f.message.contains("is closed"), "{}", f.message);
    }

    /// A running display on a scripted server.
    /// The second value: whether the program started last has its window.
    struct Running(Desktop, Arc<std::sync::atomic::AtomicBool>);

    impl DisplayBackend for Running {
        fn open<'a>(&'a self, _who: &'a ConversationId) -> BackendFuture<'a, Desktop> {
            Box::pin(async { Ok(self.0.clone()) })
        }
        fn current(&self, _who: &ConversationId) -> Option<Desktop> {
            Some(self.0.clone())
        }
        fn shown(&self, _desktop: &Desktop) -> Result<(), Refusal> {
            Ok(())
        }
        fn run<'a>(&'a self, _desktop: &'a Desktop, _command: &'a str) -> BackendFuture<'a, Program> {
            Box::pin(async { Err(Refusal::new("no_session", "none")) })
        }
        fn focus<'a>(&'a self, _desktop: &'a Desktop) -> BackendFuture<'a, ()> {
            Box::pin(async { if self.1.load(std::sync::atomic::Ordering::SeqCst) { Ok(()) } else { Err(Refusal::new("display_program_not_ready", "no window yet")) } })
        }
        fn close<'a>(&'a self, _who: &'a ConversationId) -> BackendFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
    }

    struct NoPassword;

    impl partnerit_vnc::CredentialSource<partnerit_vnc::CredentialRequest, partnerit_vnc::CredentialAnswer> for NoPassword {
        fn credentials(&self, _r: partnerit_vnc::CredentialRequest) -> partnerit_vnc::CredentialFuture {
            Box::pin(async { partnerit_vnc::CredentialAnswer::Cancel })
        }
    }

    /// job-6gq4, job-hg7x: a display has the same guard as the other desktops, for a line in pieces and for an input that waits, and an
    /// approval does not outlive what the person types into the same display.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_line_is_judged_whole_and_the_persons_input_ends_an_approval() {
        use partnerit_approvals::{ApprovalId, Approvals, Config, PanelDecision};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let keys: scripted_rfb::Keys = Arc::default();
        let pointer: scripted_rfb::Pointer = Arc::default();
        let (k, p) = (keys.clone(), pointer.clone());
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = scripted_rfb::serve(s, p, k).await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let target = partnerit_vnc::Target::new("127.0.0.1", addr.port()).unwrap();
        let vnc = Arc::new(partnerit_vnc::connect_stream(stream, &target, &partnerit_vnc::ConnectOptions::default(), &NoPassword).await.unwrap());
        let dir = tempfile::tempdir().unwrap();
        let audit =
            Arc::new(Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-display-tools".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mgr = DisplayManager::new(audit, Arc::new(Running(Desktop { name: "display-test".into(), vnc: vnc.clone(), label: ":0".into() }, ready.clone())), DisplaySettings::default());
        mgr.set_approvals(approvals);
        let who = ConversationId::native("conversation-display-line").unwrap();
        let end = || format!("-rf /srv/{}\n", "fake");

        // job-4e9f: nothing is typed while the program's window is not there; a click is not refused.
        for f in [mgr.type_text(&who, "rm ", None).await.unwrap_err(), mgr.key(&who, &["Enter".into()], None).await.unwrap_err()] {
            assert_eq!(f.kind, "display_program_not_ready");
            assert!(f.message.contains("Nothing was typed"), "{}", f.message);
        }
        assert!(keys.lock().unwrap().is_empty());
        ready.store(true, std::sync::atomic::Ordering::SeqCst);

        let (first, second) = tokio::join!(mgr.type_text(&who, "rm ", None), async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            mgr.type_text(&who, &end(), None).await
        });
        first.unwrap_or_else(|f| panic!("{}", f.message));
        let f = second.unwrap_err();
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap().to_string();
        assert!(format!("{:?}", panel.pending()).contains("rm -rf /srv/fake"));
        panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        use partnerit_vnc::InputEvent::{MouseButton, MouseMove};
        let click = [true, false].map(|down| MouseButton { button: partnerit_vnc::MouseButton::Left, down });
        vnc.input_from_user(&click).await.unwrap();
        let f = mgr.type_text(&who, &end(), Some(&id)).await.unwrap_err();
        // The line it was given for is not the one that is there now.
        assert_eq!(f.kind, "approval_not_valid", "{}", f.message);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(keys.lock().unwrap().len(), 3, "only the first piece was typed");

        // What the person did before the hold is part of what is approved. The pointer's way to the approvals does not withdraw
        // it, and the text goes to the window that had the keys at the hold: the one under the pointer.
        vnc.input_from_user(&[MouseMove { x: 9, y: 8 }]).await.unwrap();
        vnc.input_from_user(&click).await.unwrap();
        let f = mgr.type_text(&who, "rm -rf /srv/other\n", None).await.unwrap_err();
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().unwrap().to_string();
        panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        vnc.input_from_user(&[MouseMove { x: 40, y: 30 }]).await.unwrap();
        mgr.type_text(&who, "rm -rf /srv/other\n", Some(&id)).await.unwrap_or_else(|f| panic!("{}", f.message));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(keys.lock().unwrap().len() > 3);
        assert_eq!(pointer.lock().unwrap().last(), Some(&(0, 9, 8)));

        // The agent repeats a waiting call after the person used the display: the same question, now about the desktop as it is,
        // so the approval that follows lets the text through, to the window under the pointer of then.
        let held = |r: Result<Value, Fail>| {
            let f = r.unwrap_err();
            assert_eq!(f.kind, "held_for_approval", "{}", f.message);
            f.data["approval"].as_str().unwrap().to_string()
        };
        let third = "rm -rf /srv/third\n";
        let id = held(mgr.type_text(&who, third, None).await);
        vnc.input_from_user(&[MouseMove { x: 21, y: 22 }]).await.unwrap();
        vnc.input_from_user(&click).await.unwrap();
        assert_eq!(held(mgr.type_text(&who, third, None).await), id);
        assert_eq!(panel.pending().len(), 1);
        // Only the way of the pointer to the approvals: nothing changes.
        vnc.input_from_user(&[MouseMove { x: 50, y: 40 }]).await.unwrap();
        assert_eq!(held(mgr.type_text(&who, third, None).await), id);
        panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        mgr.type_text(&who, third, Some(&id)).await.unwrap_or_else(|f| panic!("{}", f.message));
        // The display's server reads what was sent in its own time.
        for _ in 0..100 {
            if pointer.lock().unwrap().last() == Some(&(0, 21, 22)) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(pointer.lock().unwrap().last(), Some(&(0, 21, 22)));

        // An approval that was given before the person used the display is not extended: the repeated call is a new question.
        let fourth = "rm -rf /srv/fourth\n";
        let old = held(mgr.type_text(&who, fourth, None).await);
        panel.decide(&ApprovalId::from(old.as_str()), PanelDecision::Approve).unwrap();
        vnc.input_from_user(&click).await.unwrap();
        let new = held(mgr.type_text(&who, fourth, None).await);
        assert_ne!(new, old);
        panel.decide(&ApprovalId::from(new.as_str()), PanelDecision::Approve).unwrap();
        assert_eq!(mgr.type_text(&who, fourth, Some(&old)).await.unwrap_err().kind, "session_changed");
        mgr.type_text(&who, fourth, Some(&new)).await.unwrap_or_else(|f| panic!("{}", f.message));

        // A line approved without its Return: the pointer's way does not end the approval, what the person does there does.
        let ret = ["Return".to_string()];
        for person_acts in [false, true] {
            let fifth = "rm -rf /srv/fifth";
            let id = held(mgr.type_text(&who, fifth, None).await);
            panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
            mgr.type_text(&who, fifth, Some(&id)).await.unwrap_or_else(|f| panic!("{}", f.message));
            vnc.input_from_user(&[MouseMove { x: 30, y: 20 }]).await.unwrap();
            if person_acts {
                vnc.input_from_user(&click).await.unwrap();
            }
            let r = mgr.key(&who, &ret, None).await;
            if !person_acts {
                r.unwrap_or_else(|f| panic!("{}", f.message));
                continue;
            }
            let id = held(r);
            assert!(format!("{:?}", panel.pending()).contains("input of the person"), "{:?}", panel.pending());
            panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
            mgr.key(&who, &ret, Some(&id)).await.unwrap_or_else(|f| panic!("{}", f.message));
        }

        // Input that failed on its way: how much of it is on the line is not known.
        vnc.pause_input().await.unwrap();
        mgr.type_text(&who, "ls", None).await.unwrap_err();
        vnc.resume_input();
        held(mgr.key(&who, &ret, None).await);
    }

    /// job-hg7x, the shared gate: the report of a command (`exec` of the RDP tools) is measured, so after other input the
    /// repeated call is a new question and not the old report.
    #[tokio::test]
    async fn a_measured_command_is_held_anew_after_other_input() {
        use partnerit_approvals::{Approvals, Config};
        use partnerit_desktop_tools::ctx::{DesktopCtx, Transport};
        use partnerit_desktop_tools::gate::{Gate, GateCall};
        use partnerit_desktop_tools::guard::{Block, POWERSHELL};
        use partnerit_desktop_tools::shield::Shield;
        let dir = tempfile::tempdir().unwrap();
        let audit =
            Arc::new(Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-display-tools".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let (approvals, _panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), None));
        let gate = Gate::new();
        gate.set(approvals);
        let ctx = DesktopCtx::new(Transport::Rdp, 1, "ai-fake", None, "win.example.test");
        let who = ConversationId::native("conversation-measured").unwrap();
        let held = async |tool: &'static str| {
            let call = GateCall { transport: Transport::Rdp, ctx: &ctx, who: &who, tool, field: "command", text: "Remove-Item x -Recurse", sent: None, approval: None, what: "sent", shells: POWERSHELL, secret: None, menu: None };
            let block = Block::NeedsApproval { rule: None, risks: vec!["deletes files".into()] };
            let mut sh = Shield::new(None, Default::default(), Default::default(), "tmux_rdp_exec");
            let f = gate.gui(&audit, &call, Some(block), || false, None, None, &mut sh).await.unwrap_err();
            f.data["approval"].as_str().unwrap().to_string()
        };
        let (command, typed) = (held("exec").await, held("type").await);
        assert_eq!((held("exec").await, held("type").await), (command.clone(), typed.clone()));
        ctx.note_send();
        assert_eq!(held("type").await, typed);
        assert_ne!(held("exec").await, command);
    }
}
