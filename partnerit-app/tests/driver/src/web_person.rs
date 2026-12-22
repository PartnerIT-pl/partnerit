//! `web-person-cases` (job-w646.6): the person's own web session against the test-page container (`tests/web`), test
//! code only. The person is played through the web layer's window calls, as the services' `user_web_open` and the
//! page's view make them; one conversation's tool calls meet the person's custody; the hand-over is the conversation's
//! `session_request`, answered as the window answers it (`HandOver::answer`); then take back, a second hand-over and
//! the delegate's release, a request while no window is attached, and the person's Disconnect. Every check is listed in
//! `summary.json` and the steps in `<state>/web-person-cases.json`; the audit log is `<state>/audit.jsonl`.

use super::rdp::{conversation, err_kind, Cases};
use super::web::Web;
use super::{hand_over, start_app, usage, write_summary, App, Opts, R};
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_services::handover::{HandOver, HandoverChoice};
use partnerit_tool_common::person::PersonSessions;
use partnerit_web_tools::PersonOpen;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The person, as the window's signed-in user.
const PERSON: &str = "user-test-driver";
const PURPOSE: &str = "check the test pages' table";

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

/// The audit records as JSON values.
fn records(state: &Path) -> Vec<Value> {
    std::fs::read_to_string(state.join("audit.jsonl")).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn kinds_of(state: &Path, kind: &str) -> Vec<Value> {
    records(state).into_iter().filter(|r| r["kind"] == kind).collect()
}

/// One `session_request` of `conv` for the web session `name`; with `answer` the driver plays the window. Recorded as
/// a step; returns the result and what the window saw.
#[allow(clippy::too_many_arguments)]
async fn request(k: &mut Cases<'_>, app: &App, h: &HandOver, ui: &CountingUi, conv: &ConversationId, step: &str, name: &str, answer: Option<HandoverChoice>) -> (Value, Value, usize) {
    let args = json!({"protocol": "web", "session": name, "purpose": PURPOSE});
    let before = ui.handover_events.load(Ordering::SeqCst);
    let call = {
        let (host, c, a) = (app.host.clone(), conv.clone(), args.as_object().cloned());
        tokio::spawn(async move { host.call_tool_direct(&c, CliKind::Claude, "session_request", a).await })
    };
    let mut window = Value::Null;
    if let Some(choice) = answer {
        window = json!({"question": null, "answered": false});
        for _ in 0..400 {
            if let Some(q) = h.view().questions.into_iter().find_map(hand_over).filter(|q| q.session == name && q.conversation == conv.as_str()) {
                let answered = h.answer(q.id, choice, None);
                window = json!({"question": q, "answered": answered.is_ok()});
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
    let events = ui.handover_events.load(Ordering::SeqCst) - before;
    k.steps.push(json!({"step": step, "conversation": conv.as_str(), "tool": "session_request", "arguments": args, "is_error": is_error, "result": result, "window": window, "handover_events": events}));
    (result, window, events)
}

pub(crate) async fn cmd_web_person_cases(o: Opts) -> R<()> {
    let script = o.web_script.clone().unwrap_or_else(|| usage());
    let http = o.web_http_port.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let web = Web::start(&script, &app)?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let mut k = Cases { app: &app, shot_tool: "tmux_web_screenshot", hide: "FAKE-password-123".to_string(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };
    let origin = format!("http://127.0.0.1:{http}");
    let st = o.state.clone();

    // The hand-over composed as `Services::start` composes it, with the web layer's person sessions.
    let ui = Arc::new(CountingUi::default());
    let here = Arc::new(AtomicBool::new(true));
    let h = HandOver::new(app.audit.clone(), Some(PERSON.into()), ui.clone());
    let present = here.clone();
    let operator = partnerit_approvals::Operator::new(Arc::new(move || present.load(Ordering::SeqCst)), Arc::new(partnerit_secrets::AuditRedactor));
    operator.set_audit(Some((app.audit.clone(), Some(PERSON.into()))));
    h.set_operator(operator);
    let family: Arc<dyn PersonSessions> = web.mgr.clone();
    h.add_family(Arc::downgrade(&family));
    partnerit_services::handover::register_tool(app.host.registry(), &h).map_err(|e| format!("register session_request: {e:?}"))?;

    // ---- 1. the person opens the panel (as `user_web_open` does)
    let opened = web.mgr.open_person(PersonOpen { url: format!("{origin}/"), by: PERSON.into(), host_id: Some("fakehostweb".into()), entry: Some("8701".into()), label: None, attempt: Default::default(), ..Default::default() }).await;
    let name = opened.as_ref().map(|p| p.session.clone()).unwrap_or_default();
    let mut loaded = false;
    for _ in 0..300 {
        loaded = web.mgr.list().iter().any(|i| i.name == name && i.person.as_ref().is_some_and(|p| p.loaded));
        if loaded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let row = web.mgr.list().into_iter().find(|i| i.name == name);
    k.check(
        "open: the person's session is named user-web-<host>-<port>, loads the panel and is in the person's control",
        name == format!("user-web-127-0-0-1-{http}") && loaded && row.as_ref().is_some_and(|r| r.state == "PAUSED" && r.paused_by.as_deref() == Some(PERSON)),
        json!({"session": name, "loaded": loaded, "state": row.as_ref().map(|r| r.state), "error": opened.as_ref().err().map(|f| f.message.clone())}),
    );
    let w = kinds_of(&st, "web_opened");
    let allowed = kinds_of(&st, "web_origin_allowed");
    k.check(
        "open: web_opened has opened_by user and the host, and no conversation; the panel's origin is allowed by the user",
        w.iter().any(|r| r["data"]["opened_by"] == "user" && r["data"]["host_id"] == "fakehostweb" && r["conversation"].is_null())
            && allowed.iter().any(|r| r["data"]["by"] == "user" && r["data"]["origin"] == origin.as_str() && r["conversation"].is_null()),
        json!({"web_opened": w, "web_origin_allowed": allowed}),
    );
    let nav = web.mgr.user_navigate(&name, &format!("{origin}/table")).await;
    k.check("person: the person navigates from the window's address bar", nav.is_ok(), json!({"error": nav.err().map(|f| f.kind)}));

    // ---- 2. a conversation's calls meet the person's custody: nothing read, nothing sent
    let v = k.call("agent-snapshot-refused", &c1, "tmux_web_snapshot", json!({"session": name})).await;
    k.check(
        "refused: an agent's snapshot of the person's session is refused (person_session_open, code 10) and shows nothing of the page",
        err_kind(&v) == "person_session_open" && v["exit_code"] == 10 && !v.to_string().contains("vm-001"),
        v.clone(),
    );
    let v = k.call("agent-status-refused", &c1, "tmux_web_status", json!({"session": name})).await;
    k.check("refused: its status is refused too", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("agent-navigate-refused", &c1, "tmux_web_navigate", json!({"session": name, "url": format!("{origin}/login")})).await;
    k.check("refused: its navigate is refused", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("agent-unnamed", &c1, "tmux_web_snapshot", json!({})).await;
    k.check("refused: without a session name the person's session is not picked (no_session)", err_kind(&v) == "no_session", v.clone());
    let v = k.call("agent-sessions", &c1, "tmux_web_sessions", json!({})).await;
    let listed = v["sessions"].as_array().cloned().unwrap_or_default();
    k.check(
        "listing: tmux_web_sessions shows the person's session with the owner, the state and how to ask, and nothing of the page",
        listed.len() == 1
            && listed[0]["owner"] == "person"
            && listed[0]["state"] == "HELD_BY_PERSON"
            && listed[0]["request"] == "session_request"
            && listed[0].get("title").is_none()
            && listed[0].get("url").is_none(),
        v.clone(),
    );
    let refused = kinds_of(&st, "web_person_refused");
    k.check(
        "refused: each refusal is recorded as web_person_refused under the conversation",
        refused.len() >= 3 && refused.iter().all(|r| r["conversation"] == c1.as_str()),
        json!({"records": refused.len()}),
    );

    // ---- 3. the agent's own session to the same panel is allowed (the owner's decision 2)
    let v = k.call("agent-own-open", &c1, "tmux_web_open", json!({"url": format!("{origin}/"), "purpose": "read the test pages", "name": "ai-web-own"})).await;
    let own = v["session"].as_str().unwrap_or_default().to_string();
    k.check(
        "own session: an agent may open its own session to the same panel; the result names the person's session",
        err_kind(&v).is_empty() && !own.is_empty() && own != name && v.to_string().contains(&name),
        v.clone(),
    );
    k.call("agent-own-close", &c1, "tmux_web_close", json!({"session": own})).await;

    // ---- 4. the hand-over through session_request
    let (v, window, events) = request(&mut k, &app, &h, &ui, &c1, "hand-over", &name, Some(HandoverChoice::Grant)).await;
    k.check(
        "hand-over: session_request is granted; the window's question names the web session, the conversation and what it inherits",
        v["outcome"] == "granted" && window["answered"] == true && window["question"]["protocol"] == "web" && window["question"]["session"] == name.as_str() && events > 0,
        json!({"result": v, "window": window}),
    );
    let all = records(&st);
    let pos = |kind: &str| all.iter().position(|r| r["kind"] == kind && r["conversation"] == c1.as_str());
    let (rq, ho, an) = (pos("session_handover_requested"), pos("session_handed_over"), pos("session_handover_answered"));
    k.check(
        "hand-over: the request, the hand-over and the answer are recorded under the conversation, the request first",
        rq.is_some() && ho.is_some() && an.is_some() && rq < ho && rq < an,
        json!({"requested": rq, "handed_over": ho, "answered": an}),
    );
    let v = k.call("delegate-snapshot", &c1, "tmux_web_snapshot", json!({"session": name})).await;
    k.check(
        "delegate: the conversation reads the page the person left (the table), and its first result says the person handed it over",
        err_kind(&v).is_empty() && v.to_string().contains("vm-001") && v.to_string().contains("handed you web session"),
        json!({"error": err_kind(&v), "notes": v["notes"]}),
    );
    let finished = records(&st).into_iter().filter(|r| r["kind"] == "tool_call_finished" && r["data"]["tool"] == "tmux_web_snapshot" && r["conversation"] == c1.as_str()).count();
    k.check("delegate: its tool call is recorded under its conversation", finished >= 1, json!({"finished": finished}));
    let person_nav = web.mgr.user_navigate(&name, &format!("{origin}/")).await;
    k.check("delegate: the person's navigation stops while the session is handed over (view only)", person_nav.is_err(), json!({"error": person_nav.err().map(|f| f.kind)}));
    let v = k.call("other-refused", &c2, "tmux_web_snapshot", json!({"session": name})).await;
    k.check("delegate: a second conversation is refused (person_session_open)", err_kind(&v) == "person_session_open", v.clone());
    let v = k.call("delegate-close-refused", &c1, "tmux_web_close", json!({"session": name})).await;
    k.check("delegate: it may not close the person's session (person_session, code 10)", err_kind(&v) == "person_session" && v["exit_code"] == 10, v.clone());

    // ---- 5. take back
    let r = PersonSessions::take_back(&*web.mgr, &name, PERSON);
    k.check("take back: the person takes the session back from the conversation", r.as_ref().is_ok_and(|c| c == &c1), json!({"result": format!("{r:?}")}));
    let v = k.call("delegate-after-take-back", &c1, "tmux_web_snapshot", json!({"session": name})).await;
    k.check(
        "take back: the conversation's next call is refused and says the person took it back",
        err_kind(&v) == "person_session_open" && v.to_string().contains("took web session"),
        v.clone(),
    );
    let tb = kinds_of(&st, "session_taken_back");
    k.check("take back: session_taken_back names the conversation it came from, under the person", tb.iter().any(|r| r["data"]["from"] == c1.as_str() && r["conversation"].is_null()), json!({"records": tb}));

    // ---- 6. a second hand-over, then the delegate's release
    let (v, _, _) = request(&mut k, &app, &h, &ui, &c1, "hand-over-again", &name, Some(HandoverChoice::Grant)).await;
    let rel = k.call("delegate-release", &c1, "tmux_web_release", json!({"session": name})).await;
    let back = web.mgr.list().into_iter().find(|i| i.name == name).is_some_and(|i| i.state == "PAUSED" && i.person.is_some_and(|p| p.delegate.is_none()));
    k.check(
        "release: after a second hand-over the conversation releases the session and it is back in the person's control",
        v["outcome"] == "granted" && rel["lease"].as_str().unwrap_or_default().contains("back with the person") && back,
        json!({"request": v, "release": rel, "back": back}),
    );
    let ret = kinds_of(&st, "session_returned");
    k.check("release: session_returned is recorded", ret.iter().any(|r| r["data"]["reason"] == "released" && r["conversation"] == c1.as_str()), json!({"records": ret}));

    // ---- 7. with the window detached, the request is refused at once and never asked
    here.store(false, Ordering::SeqCst);
    let (v, _, events) = request(&mut k, &app, &h, &ui, &c1, "request-no-window", &name, None).await;
    here.store(true, Ordering::SeqCst);
    k.check("no window: session_request is refused at once with no_operator_window, nothing asked", err_kind(&v) == "no_operator_window" && events == 0, v.clone());

    // ---- 8. the person ends it
    let ended = web.mgr.disconnect_by_user(&name, PERSON).await;
    let e = kinds_of(&st, "web_ended");
    k.check(
        "end: the person's Disconnect ends the session; web_ended has opened_by user and no conversation",
        ended && e.iter().any(|r| r["data"]["session"] == name.as_str() && r["data"]["opened_by"] == "user" && r["conversation"].is_null()),
        json!({"records": e}),
    );

    std::fs::write(o.state.join("web-person-cases.json"), serde_json::to_vec_pretty(&k.steps)?)?;
    let checks = std::mem::take(&mut k.checks);
    let ok = checks.iter().all(|c| c["ok"] == true);
    drop(family);
    let web_summary = web.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"ok": ok, "checks": checks, "conversations": [c1.as_str(), c2.as_str()], "session": name, "web": web_summary}))?;
    if !ok {
        return Err("some web person cases failed (see summary.json)".into());
    }
    Ok(())
}
