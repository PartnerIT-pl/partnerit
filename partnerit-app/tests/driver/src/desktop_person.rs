//! `rdp-person-cases` and `vnc-person-cases` (job-w646.5): the person's own RDP session against the xrdp container and
//! the person's own VNC sessions against the TigerVNC containers (direct, and through an SSH tunnel in the person's
//! name), test code only. The person is played through the managers' window calls, as the services' `user_rdp_open` /
//! `user_vnc_open` and the view make them; the conversations' tool calls meet the person's custody (also an agent's own
//! connect to the same desktop: refused, the owner's decision 2); the hand-over is the conversation's `session_request`,
//! answered as the window answers it (`HandOver::answer`); then take back, a second hand-over and the delegate's release,
//! a request while no window is attached, and the person's Disconnect. Every check is listed in `summary.json` and the
//! steps in `<state>/rdp-person-cases.json` or `<state>/vnc-person-cases.json`; the audit log is `<state>/audit.jsonl`.

use super::rdp::{conversation, err_kind, Cases, Rdp};
use super::ssh::Ssh;
use super::vnc::Vnc;
use super::{hand_over, start_app, usage, write_summary, App, Opts, R};
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_services::handover::{HandOver, HandoverChoice};
use partnerit_tool_common::person::PersonSessions;
use serde_json::{json, Value};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The person, as the window's signed-in user (the managers' `user_id` in the driver).
const PERSON: &str = "user-test-driver";
const PURPOSE: &str = "check the desktop's terminal";

/// Counts the events of the hand-over queue (0 during a call: nothing was asked).
#[derive(Default)]
struct CountingUi {
    handover_events: AtomicUsize,
}

impl partnerit_services::ui::UiPort for CountingUi {
    fn emit(&self, event: &str, _payload: &serde_json::value::RawValue) {
        if event == partnerit_services::handover::EVENT {
            self.handover_events.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn records(state: &Path) -> Vec<Value> {
    std::fs::read_to_string(state.join("audit.jsonl")).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn kinds_of(state: &Path, kind: &str) -> Vec<Value> {
    records(state).into_iter().filter(|r| r["kind"] == kind).collect()
}

/// The hand-over composed as `Services::start` composes it, with one family; `here` plays the attached window.
struct Window {
    h: Arc<HandOver>,
    ui: Arc<CountingUi>,
    here: Arc<AtomicBool>,
    _family: Arc<dyn PersonSessions>,
}

fn window(app: &App, family: Arc<dyn PersonSessions>) -> R<Window> {
    let ui = Arc::new(CountingUi::default());
    let here = Arc::new(AtomicBool::new(true));
    let h = HandOver::new(app.audit.clone(), Some(PERSON.into()), ui.clone());
    let present = here.clone();
    let operator = partnerit_approvals::Operator::new(Arc::new(move || present.load(Ordering::SeqCst)), Arc::new(partnerit_secrets::AuditRedactor));
    operator.set_audit(Some((app.audit.clone(), Some(PERSON.into()))));
    h.set_operator(operator);
    h.add_family(Arc::downgrade(&family));
    partnerit_services::handover::register_tool(app.host.registry(), &h).map_err(|e| format!("register session_request: {e:?}"))?;
    Ok(Window { h, ui, here, _family: family })
}

/// One `session_request` of `conv` for `protocol`'s session `name`; with `answer` the driver plays the window. Recorded
/// as a step; returns the result, what the window saw and the number of hand-over events.
#[allow(clippy::too_many_arguments)]
async fn request(k: &mut Cases<'_>, app: &App, w: &Window, protocol: &str, conv: &ConversationId, step: &str, name: &str, answer: Option<HandoverChoice>) -> (Value, Value, usize) {
    let args = json!({"protocol": protocol, "session": name, "purpose": PURPOSE});
    let before = w.ui.handover_events.load(Ordering::SeqCst);
    let call = {
        let (host, c, a) = (app.host.clone(), conv.clone(), args.as_object().cloned());
        tokio::spawn(async move { host.call_tool_direct(&c, CliKind::Claude, "session_request", a).await })
    };
    let mut seen = Value::Null;
    if let Some(choice) = answer {
        seen = json!({"question": null, "answered": false});
        for _ in 0..400 {
            if let Some(q) = w.h.view().questions.into_iter().find_map(hand_over).filter(|q| q.session == name && q.conversation == conv.as_str()) {
                let answered = w.h.answer(q.id, choice, None);
                seen = json!({"question": q, "answered": answered.is_ok()});
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let (text, is_error) = match tokio::time::timeout(Duration::from_secs(120), call).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => (format!("the call's task failed: {e}"), true),
        Err(_) => ("the call did not return within 120 s".to_string(), true),
    };
    let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
    let events = w.ui.handover_events.load(Ordering::SeqCst) - before;
    k.steps.push(json!({"step": step, "conversation": conv.as_str(), "tool": "session_request", "arguments": args, "is_error": is_error, "result": result, "window": seen, "handover_events": events}));
    (result, seen, events)
}

/// The person's input through the manager, as a future.
type InputFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// What the RDP and VNC cases share after the open: the protocol's tool names and the person's input through the
/// manager (the view's path).
struct Kind<'a> {
    /// `rdp` or `vnc`.
    protocol: &'static str,
    /// `RDP` or `VNC` in the tools' texts.
    label: &'static str,
    person_input: &'a (dyn Fn() -> InputFuture + Sync),
}

fn tool(kind: &Kind<'_>, verb: &str) -> String {
    format!("tmux_{}_{verb}", kind.protocol)
}

/// Steps 2 to 7 of both protocols on the person's session `name` (see the module).
#[allow(clippy::too_many_arguments)]
async fn custody_cases(k: &mut Cases<'_>, app: &App, w: &Window, family: &dyn PersonSessions, kind: &Kind<'_>, st: &Path, name: &str, connect_args: Value) {
    let (c1, c2) = (conversation("first"), conversation("second"));
    let p = kind.protocol;
    let input = kind.person_input;

    // ---- 2. the conversations' calls meet the person's custody: nothing read, nothing sent
    let v = k.call("agent-screenshot-refused", &c1, &tool(kind, "screenshot"), json!({"session": name})).await;
    k.check(
        &format!("refused: an agent's screenshot of the person's {} session is refused (person_session_open, code 10)", kind.label),
        err_kind(&v) == "person_session_open" && v["exit_code"] == 10 && v["state"] == "HELD_BY_PERSON",
        v.clone(),
    );
    let v = k.call("agent-click-refused", &c1, &tool(kind, "click"), json!({"session": name, "x": 5, "y": 5})).await;
    k.check("refused: its click is refused", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("agent-pause-refused", &c1, &tool(kind, "pause"), json!({"session": name})).await;
    k.check("refused: an agent cannot pause the person's session", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("agent-unnamed", &c1, &tool(kind, "status"), json!({})).await;
    k.check("refused: without a session name the person's session is not picked (no_session)", err_kind(&v) == "no_session", v.clone());
    let v = k.call("agent-connect-refused", &c1, &tool(kind, "connect"), connect_args).await;
    k.check(
        "refused: an agent's own connection to the person's desktop is refused, pointing at session_request (the owner's decision 2)",
        err_kind(&v) == "person_session_open" && v.to_string().contains("session_request"),
        v.clone(),
    );
    let v = k.call("agent-sessions", &c1, &tool(kind, "sessions"), json!({})).await;
    let listed = v["sessions"].as_array().cloned().unwrap_or_default();
    k.check(
        "listing: the sessions tool shows the person's session with the owner, the state and how to ask",
        listed.len() == 1 && listed[0]["session"] == name && listed[0]["owner"] == "person" && listed[0]["state"] == "HELD_BY_PERSON" && listed[0]["request"] == "session_request",
        v.clone(),
    );
    let refused = kinds_of(st, &format!("{p}_person_refused"));
    k.check(
        &format!("refused: each refusal is recorded as {p}_person_refused under the conversation"),
        refused.len() >= 4 && refused.iter().all(|r| r["conversation"] == c1.as_str()),
        json!({"records": refused.len()}),
    );
    let i = input().await;
    k.check("person: the person's input passes while they hold the session", i.is_ok(), json!({"error": i.err()}));

    // ---- 3. the hand-over through session_request
    let (v, seen, events) = request(k, app, w, p, &c1, "hand-over", name, Some(HandoverChoice::Grant)).await;
    k.check(
        &format!("hand-over: session_request is granted; the window's question names the {} session; the result says the desktop is as the person left it", kind.label),
        v["outcome"] == "granted" && seen["answered"] == true && seen["question"]["protocol"] == p && seen["question"]["session"] == name && events > 0 && v.to_string().contains(&format!("handed you {} session", kind.label)),
        json!({"result": v, "window": seen}),
    );
    let all = records(st);
    let pos = |kind: &str| all.iter().position(|r| r["kind"] == kind && r["conversation"] == c1.as_str());
    let (rq, ho, an) = (pos("session_handover_requested"), pos("session_handed_over"), pos("session_handover_answered"));
    k.check(
        "hand-over: the request, the hand-over (share_lines 0) and the answer are recorded under the conversation, the request first",
        rq.is_some() && ho.is_some() && an.is_some() && rq < ho && rq < an && ho.is_some_and(|i| all[i]["data"]["share_lines"] == 0),
        json!({"requested": rq, "handed_over": ho, "answered": an}),
    );
    let (v, is_error, images) = k.call_full("delegate-screenshot", &c1, &tool(kind, "screenshot"), json!({"session": name})).await;
    k.check("delegate: the conversation takes a screenshot of the desktop the person left", !is_error && err_kind(&v).is_empty() && !images.is_empty(), json!({"error": err_kind(&v), "images": images.len()}));
    let finished = records(st).into_iter().filter(|r| r["kind"] == "tool_call_finished" && r["data"]["tool"] == tool(kind, "screenshot").as_str() && r["conversation"] == c1.as_str()).count();
    k.check("delegate: its tool call is recorded under its conversation", finished >= 1, json!({"finished": finished}));
    let i = input().await;
    k.check("delegate: the person's input stops while the session is handed over", i.as_ref().is_err_and(|e| e == "session_handed_over"), json!({"error": i.err()}));
    let v = k.call("other-refused", &c2, &tool(kind, "status"), json!({"session": name})).await;
    k.check("delegate: a second conversation is refused (person_session_open)", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("delegate-disconnect-refused", &c1, &tool(kind, "disconnect"), json!({"session": name})).await;
    k.check("delegate: it may not disconnect the person's session (person_session, code 10)", err_kind(&v) == "person_session" && v["exit_code"] == 10, v.clone());

    // ---- 4. take back
    let r = family.take_back(name, PERSON);
    k.check("take back: the person takes the session back from the conversation", r.as_ref().is_ok_and(|c| c == &c1), json!({"result": format!("{r:?}")}));
    let v = k.call("delegate-after-take-back", &c1, &tool(kind, "screenshot"), json!({"session": name})).await;
    k.check(
        "take back: the conversation's next call is refused and says the person took it back",
        err_kind(&v) == "person_session_open" && v.to_string().contains(&format!("took {} session", kind.label)),
        v.clone(),
    );
    let tb = kinds_of(st, "session_taken_back");
    k.check("take back: session_taken_back names the conversation it came from, under the person", tb.iter().any(|r| r["data"]["from"] == c1.as_str() && r["conversation"].is_null()), json!({"records": tb}));
    let i = input().await;
    k.check("take back: the person's input passes again", i.is_ok(), json!({"error": i.err()}));

    // ---- 5. a second hand-over, then the delegate's release
    let (v, _, _) = request(k, app, w, p, &c1, "hand-over-again", name, Some(HandoverChoice::Grant)).await;
    let rel = k.call("delegate-release", &c1, &tool(kind, "release"), json!({"session": name})).await;
    let i = input().await;
    k.check(
        "release: after a second hand-over the conversation releases the session and it is back in the person's control",
        v["outcome"] == "granted" && rel["lease"].as_str().unwrap_or_default().contains("back with the person") && i.is_ok(),
        json!({"request": v, "release": rel, "input": i.err()}),
    );
    let ret = kinds_of(st, "session_returned");
    k.check("release: session_returned is recorded", ret.iter().any(|r| r["data"]["reason"] == "released" && r["conversation"] == c1.as_str()), json!({"records": ret}));

    // ---- 6. a refused request, and with the window detached a request refused at once and never asked
    let (v, _, _) = request(k, app, w, p, &c2, "request-refused", name, Some(HandoverChoice::Refuse)).await;
    let i = input().await;
    k.check("refused: the person refuses a request (refused, code 10); the session stays with the person", err_kind(&v) == "refused" && v["exit_code"] == 10 && i.is_ok(), json!({"result": v, "input": i.err()}));
    w.here.store(false, Ordering::SeqCst);
    let (v, _, events) = request(k, app, w, p, &c1, "request-no-window", name, None).await;
    w.here.store(true, Ordering::SeqCst);
    k.check("no window: session_request is refused at once with no_operator_window, nothing asked", err_kind(&v) == "no_operator_window" && events == 0, v.clone());
}

fn finish_cases(o: &Opts, file: &str, k: &mut Cases<'_>) -> R<(bool, Vec<Value>)> {
    std::fs::write(o.state.join(file), serde_json::to_vec_pretty(&k.steps)?)?;
    let checks = std::mem::take(&mut k.checks);
    let ok = checks.iter().all(|c| c["ok"] == true);
    Ok((ok, checks))
}

/// `rdp-person-cases --rdp-script FILE --rdp-standin SCRIPT --rdp-host H --rdp-port N --rdp-account A`.
pub(crate) async fn cmd_rdp_person_cases(o: Opts) -> R<()> {
    let script = o.rdp_script.clone().unwrap_or_else(|| usage());
    let host = o.rdp_host.clone().unwrap_or_else(|| usage());
    let port = o.rdp_port.unwrap_or_else(|| usage());
    let account = o.rdp_account.clone().unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let rdp = Rdp::start(&o, &script, &app)?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let mut k = Cases { app: &app, shot_tool: "tmux_rdp_screenshot", hide: "test-only-fake-password".to_string(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };
    let st = o.state.clone();
    let family: Arc<dyn PersonSessions> = rdp.mgr.clone();
    let w = window(&app, family.clone())?;

    // ---- 1. the person opens it (as `user_rdp_open` does); the expected certificate is not this server's
    let opened = rdp
        .mgr
        .open_person(partnerit_rdp_tools::PersonOpen {
            host: host.clone(),
            port: Some(i64::from(port)),
            account: account.clone(),
            by: PERSON.into(),
            host_id: Some("fakehostrdp".into()),
            label: Some("xrdp-e2e.example.test".into()),
            expect: vec![format!("SHA256:{}", "0".repeat(64))],
            expect_devices: vec![],
            domain: None,
            entra: false,
            device_name: None,
            attempt: Default::default(),
        })
        .await;
    let name = opened.as_ref().map(|p| p.session.clone()).unwrap_or_default();
    k.check(
        "open: the person's session is named user-<label>, reports the certificate that differs from the registry's, and is in the person's control",
        name == "user-xrdp-e2e" && opened.as_ref().is_ok_and(|p| p.host_differs) && rdp.mgr.user_has_control(&name),
        json!({"session": name, "error": opened.as_ref().err().map(|f| f.message.clone()), "host_differs": opened.as_ref().ok().map(|p| p.host_differs)}),
    );
    let c = kinds_of(&st, "rdp_connected");
    k.check(
        "open: one rdp_connected record, with opened_by user, the host and host_differs, and no conversation; no worker started",
        c.len() == 1 && c[0]["data"]["opened_by"] == "user" && c[0]["data"]["host_id"] == "fakehostrdp" && c[0]["data"]["host_differs"] == true && c[0]["conversation"].is_null() && kinds_of(&st, "rdp_worker").is_empty(),
        json!({"rdp_connected": c, "rdp_worker": kinds_of(&st, "rdp_worker").len()}),
    );

    let mgr = rdp.mgr.clone();
    let n = name.clone();
    let input = move || -> InputFuture {
        let (mgr, n) = (mgr.clone(), n.clone());
        Box::pin(async move { mgr.user_input(&n, &[partnerit_rdp::InputEvent::MouseMove { x: 5, y: 5 }]).await.map_err(|f| f.kind.to_string()) })
    };
    let kind = Kind { protocol: "rdp", label: "RDP", person_input: &input };
    let connect = json!({"host": host, "port": port, "account": "other-account"});
    custody_cases(&mut k, &app, &w, &*family, &kind, &st, &name, connect).await;
    let v = k.call("agent-worker-refused", &conversation("third"), "tmux_rdp_worker", json!({"action": "start", "session": name})).await;
    k.check("refused: the worker cannot be started in the person's session while the person holds it", err_kind(&v) == "person_session_open", v.clone());

    // ---- 7. the person ends it
    let ended = rdp.mgr.disconnect_by_user(&name, PERSON).await;
    let d = kinds_of(&st, "rdp_disconnect");
    k.check(
        "end: the person's Disconnect ends the session; rdp_disconnect has opened_by user and no conversation",
        ended && rdp.mgr.list().is_empty() && d.iter().any(|r| r["data"]["opened_by"] == "user" && r["conversation"].is_null()),
        json!({"records": d}),
    );

    let (ok, checks) = finish_cases(&o, "rdp-person-cases.json", &mut k)?;
    drop(w);
    let rdp_summary = rdp.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"ok": ok, "checks": checks, "session": name, "rdp": rdp_summary}))?;
    if !ok {
        return Err("some RDP person cases failed (see summary.json)".into());
    }
    Ok(())
}

/// `vnc-person-cases --vnc-script FILE --vnc-port N --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: the
/// direct session to 127.0.0.1:N goes through every step; then a second person session through the SSH tunnel (the
/// TigerVNC server on the SSH container's loopback) is opened, refused to an agent, handed over once and ended.
pub(crate) async fn cmd_vnc_person_cases(o: Opts) -> R<()> {
    let script = o.vnc_script.clone().unwrap_or_else(|| usage());
    let port = o.vnc_port.unwrap_or_else(|| usage());
    let ssh_target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let ssh_port = o.ssh_port.unwrap_or_else(|| usage());
    let ssh_script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let ssh = Ssh::start(&o, &ssh_script, &app).await?;
    let vnc = Vnc::start(&script, &app, Some(&ssh))?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let mut k = Cases { app: &app, shot_tool: "tmux_vnc_screenshot", hide: "test-only-fake-vnc-pw".to_string(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };
    let st = o.state.clone();
    let family: Arc<dyn PersonSessions> = vnc.mgr.clone();
    let w = window(&app, family.clone())?;

    // ---- 1. the person opens the direct session (as `user_vnc_open` does)
    let opened = vnc
        .mgr
        .open_person(partnerit_vnc_tools::PersonOpen { host: Some("127.0.0.1".into()), port: Some(i64::from(port)), by: PERSON.into(), host_id: Some("fakehostvnc".into()), ..Default::default() })
        .await;
    let name = opened.as_ref().map(|p| p.session.clone()).unwrap_or_default();
    k.check(
        "open: the person's direct session is named user-<host>-vnc-<port>, loopback, and in the person's control",
        name == format!("user-127-0-0-1-vnc-{port}") && opened.as_ref().is_ok_and(|p| p.route == "direct (loopback)") && vnc.mgr.user_has_control(&name),
        json!({"session": name, "error": opened.as_ref().err().map(|f| f.message.clone()), "route": opened.as_ref().ok().map(|p| p.route.clone())}),
    );
    let c = kinds_of(&st, "vnc_connected");
    k.check(
        "open: vnc_connected has opened_by user and the host, and no conversation",
        c.iter().any(|r| r["data"]["opened_by"] == "user" && r["data"]["host_id"] == "fakehostvnc" && r["conversation"].is_null()),
        json!({"vnc_connected": c}),
    );

    let mgr = vnc.mgr.clone();
    let n = name.clone();
    let input = move || -> InputFuture {
        let (mgr, n) = (mgr.clone(), n.clone());
        Box::pin(async move { mgr.user_input(&n, &[partnerit_vnc::InputEvent::MouseMove { x: 5, y: 5 }]).await.map_err(|f| f.kind.to_string()) })
    };
    let kind = Kind { protocol: "vnc", label: "VNC", person_input: &input };
    let connect = json!({"host": "127.0.0.1", "port": port});
    custody_cases(&mut k, &app, &w, &*family, &kind, &st, &name, connect).await;
    let ended = vnc.mgr.disconnect_by_user(&name, PERSON).await;
    let d = kinds_of(&st, "vnc_disconnect");
    k.check(
        "end: the person's Disconnect ends the direct session; vnc_disconnect has opened_by user and no conversation",
        ended && vnc.mgr.list().is_empty() && d.iter().any(|r| r["data"]["opened_by"] == "user" && r["conversation"].is_null()),
        json!({"records": d}),
    );

    // ---- 8. the person's session through an SSH tunnel opened in the person's name
    let c3 = conversation("third");
    let via = partnerit_vnc_tools::Via { target: ssh_target.clone(), port: Some(i64::from(ssh_port)) };
    let t = vnc.mgr.open_person(partnerit_vnc_tools::PersonOpen { host: None, display: Some(1), via: Some(via.clone()), by: PERSON.into(), ..Default::default() }).await;
    let tname = t.as_ref().map(|p| p.session.clone()).unwrap_or_default();
    let ssh_end = format!("{ssh_target}:{ssh_port}");
    let fw = ssh.mgr.forwards();
    k.check(
        "tunnel: the person's session through the SSH host is encrypted, its route names the SSH end, and its tunnel is in the person's name (no conversation)",
        t.as_ref().is_ok_and(|p| p.encrypted && p.route.contains(&ssh_end)) && fw.len() == 1,
        json!({"session": tname, "error": t.as_ref().err().map(|f| f.message.clone()), "route": t.as_ref().ok().map(|p| p.route.clone()), "forwards": fw.len()}),
    );
    let opened_fw = kinds_of(&st, "ssh_forward_opened");
    k.check("tunnel: ssh_forward_opened is recorded without a conversation", !opened_fw.is_empty() && opened_fw.iter().all(|r| r["conversation"].is_null()), json!({"records": opened_fw}));
    let v = k.call("agent-tunnel-connect-refused", &c3, "tmux_vnc_connect", json!({"host": "localhost", "display": 1, "via": {"target": ssh_target, "port": ssh_port}})).await;
    k.check("tunnel: an agent's own connection to the same desktop through the same SSH host is refused", err_kind(&v) == "person_session_open", v.clone());
    let (v, _, _) = request(&mut k, &app, &w, "vnc", &c3, "tunnel-hand-over", &tname, Some(HandoverChoice::Grant)).await;
    let (s, is_error, images) = k.call_full("tunnel-delegate-screenshot", &c3, "tmux_vnc_screenshot", json!({"session": tname})).await;
    k.check("tunnel: the hand-over works through the tunnel; the delegate takes a screenshot", v["outcome"] == "granted" && !is_error && err_kind(&s).is_empty() && !images.is_empty(), json!({"request": v, "error": err_kind(&s)}));
    let ended = vnc.mgr.disconnect_by_user(&tname, PERSON).await;
    k.check("tunnel: the person's Disconnect ends the session and closes its tunnel", ended && vnc.mgr.list().is_empty() && ssh.mgr.forwards().is_empty(), json!({"forwards": ssh.mgr.forwards().len()}));

    let (ok, checks) = finish_cases(&o, "vnc-person-cases.json", &mut k)?;
    drop(w);
    let vnc_summary = vnc.finish().await;
    let ssh_summary = ssh.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"ok": ok, "checks": checks, "sessions": [name, tname], "vnc": vnc_summary, "ssh": ssh_summary}))?;
    if !ok {
        return Err("some VNC person cases failed (see summary.json)".into());
    }
    Ok(())
}
