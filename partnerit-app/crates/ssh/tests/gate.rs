//! The approval gate in the SSH tools, against the test sshd container (work package 1.7b): a destructive command is
//! held with its impact measured read-only in the same session, the panel (here: the test) decides, and only the
//! repeated call with the approval id sends it, once. Through the manager and through the MCP host, for `run`,
//! `start`, `keys` and `send_raw`; redemption with another command, conversation or session; a time-out; a secret that
//! is never held; the measurement's own commands recorded as internal; and a server without `base64`.

mod common;

use common::*;
use partnerit_approvals::{Approvals, ApprovalId, Config, Panel, PanelDecision, State};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const FILES: usize = 7;
const LIMIT: Duration = Duration::from_secs(10);

fn id_of(f: &partnerit_ssh::Fail) -> ApprovalId {
    ApprovalId::from(f.data["approval"].as_str().unwrap_or_else(|| panic!("no approval id: {} {}", f.message, f.data)))
}

fn exists(sshd: &Sshd, dir: &str) -> bool {
    sshd.exec(&format!("test -e {dir} && echo yes || echo no")).trim() == "yes"
}

fn notes(r: &partnerit_gate::Report) -> String {
    r.sections.iter().map(|s| s.notes_en()).collect::<Vec<_>>().join(" ")
}

fn pending_summary(panel: &Panel, id: &ApprovalId) -> String {
    panel.pending().into_iter().find(|s| &s.id == id).map(|s| s.summary).unwrap_or_else(|| panic!("{id} is not pending"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destructive_commands_are_held_measured_decided_and_redeemed_once() {
    let Some(sshd) = Sshd::start("destructive_commands_are_held") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let mut cfg = Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into()));
    cfg.hold_limit = LIMIT;
    let (svc, panel) = Approvals::new(fx.audit.clone(), cfg);
    assert!(m.set_approvals(svc.clone()));
    assert!(!m.set_approvals(svc.clone()), "set once");
    let (c1, c2) = (conv(41), conv(42));
    // Directories of the tested account, a known number of files each.
    sshd.exec(&format!(
        "for d in a b d g h k n s; do mkdir -p /tmp/partnerit-gate/$d/build/sub && for i in $(seq 1 {FILES}); do echo x > /tmp/partnerit-gate/$d/build/sub/f$i; done; done; mkdir -p /tmp/partnerit-gate/e; chown -R tester:tester /tmp/partnerit-gate"
    ));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let name = v["session"].as_str().unwrap().to_string();

    // ---- run, Cancel: measured before the hold, nothing sent; the repeat with the id is refused.
    let a = "rm -rf /tmp/partnerit-gate/a/build";
    let f = err_of(m.run(&c1, None, a, None, None).await, "held_for_approval");
    let ia = id_of(&f);
    assert!(f.message.contains(ia.as_str()) && f.message.contains("approval_wait"), "{}", f.message);
    let impact = f.data["impact"].as_str().unwrap().to_string();
    assert!(impact.starts_with(&format!("delete {FILES} files")), "{impact}");
    assert_eq!(pending_summary(&panel, &ia), impact, "the pending report has the file count");
    let report = &panel.pending()[0].report;
    assert!(report.sections[0].server.as_deref().is_some_and(|s| s.contains(CONTAINER_HOSTNAME)), "{report:?}");
    assert!(exists(&sshd, "/tmp/partnerit-gate/a/build/sub/f1"), "the measurement is read-only");
    // The measurement's lines went through the session as internal commands; the command itself was not sent.
    let sent = fx.audit_records("ssh_command_sent");
    let internal: Vec<&Value> = sent.iter().filter(|r| r.to_string().contains("partnerit-gate impact measurement")).collect();
    assert!(!internal.is_empty() && internal.iter().all(|r| r.to_string().contains("\"internal\":true")), "{internal:?}");
    assert!(!sent.iter().any(|r| r.to_string().contains(a)), "the held command was sent");
    assert!(!fx.audit_text().lines().any(|l| l.contains("approval_requested") && l.contains("partnerit-gate impact measurement")), "a measurement line was held");
    // Repeating without the id finds the same hold.
    assert_eq!(id_of(&err_of(m.run(&c1, None, a, None, None).await, "held_for_approval")), ia);
    panel.decide(&ia, PanelDecision::Cancel).unwrap();
    assert_eq!(svc.wait(c1.as_str(), ia.as_str(), Duration::from_secs(2)).await.unwrap().state, State::Cancelled);
    let f = err_of(m.run(&c1, None, a, None, Some(ia.as_str())).await, "approval_not_valid");
    assert!(f.message.contains("cancelled"), "{}", f.message);
    assert!(exists(&sshd, "/tmp/partnerit-gate/a/build"));

    // ---- run, Approve: another command, another send kind, another session are refused; then once.
    let b = "rm -rf /tmp/partnerit-gate/b/build";
    let ib = id_of(&err_of(m.run(&c1, None, b, None, None).await, "held_for_approval"));
    panel.decide(&ib, PanelDecision::Approve).unwrap();
    assert!(err_of(m.run(&c1, None, a, None, Some(ib.as_str())).await, "approval_not_valid").message.contains("different command"));
    assert!(err_of(m.start(&c1, None, b, Some(ib.as_str())).await, "approval_not_valid").message.contains("different command"));
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, true, None).await.unwrap();
    let twin = v["session"].as_str().unwrap().to_string();
    assert!(err_of(m.run(&c1, Some(&twin), b, None, Some(ib.as_str())).await, "approval_not_valid").message.contains("different session"));
    m.disconnect(&c1, Some(&twin)).await.unwrap();
    assert!(exists(&sshd, "/tmp/partnerit-gate/b/build"));
    let v = m.run(&c1, Some(&name), b, None, Some(ib.as_str())).await.unwrap();
    assert_eq!(v["exit_code"], 0, "{v}");
    assert!(!exists(&sshd, "/tmp/partnerit-gate/b/build"), "approved and repeated: removed");
    assert!(err_of(m.run(&c1, None, b, None, Some(ib.as_str())).await, "approval_not_valid").message.contains("already used"));
    // A stray id on a harmless command is reported, not ignored.
    err_of(m.run(&c1, None, "true", None, Some("ap-1-not-a-real-one")).await, "approval_not_valid");

    // ---- a relative path (the brief's `rm -rf build`): a risk, not a destructive pattern of the original, measured in
    // the session's working directory (the tester's home).
    sshd.exec(&format!("mkdir -p /home/tester/build/sub && for i in $(seq 1 {FILES}); do echo x > /home/tester/build/sub/f$i; done; chown -R tester:tester /home/tester/build"));
    let rel = "rm -rf build";
    let f = err_of(m.run(&c1, None, rel, None, None).await, "held_for_approval");
    let ir = id_of(&f);
    assert!(f.data["impact"].as_str().unwrap().starts_with(&format!("delete {FILES} files")), "{}", f.data);
    let hold = fx.audit_records("approval_hold").into_iter().find(|r| r.to_string().contains(ir.as_str())).unwrap();
    assert_eq!(hold["data"]["forced"], false, "{hold}");
    assert!(hold["data"]["risks"].as_array().is_some_and(|r| !r.is_empty()), "{hold}");
    panel.decide(&ir, PanelDecision::Cancel).unwrap();
    err_of(m.run(&c1, None, rel, None, Some(ir.as_str())).await, "approval_not_valid");
    assert!(exists(&sshd, "/home/tester/build/sub/f1"), "cancelled: kept");
    let ir = id_of(&err_of(m.run(&c1, None, rel, None, None).await, "held_for_approval"));
    assert_eq!(pending_summary(&panel, &ir), format!("delete {FILES} files (about {} KB)", FILES * 4));
    panel.decide(&ir, PanelDecision::Approve).unwrap();
    assert_eq!(m.run(&c1, None, rel, None, Some(ir.as_str())).await.unwrap()["exit_code"], 0);
    assert!(!exists(&sshd, "/home/tester/build"), "approved: removed");
    assert!(err_of(m.run(&c1, None, rel, None, Some(ir.as_str())).await, "approval_not_valid").message.contains("already used"));

    // ---- start: held, approved, the job runs.
    let d = "rm -rf /tmp/partnerit-gate/d/build";
    let id_d = id_of(&err_of(m.start(&c1, None, d, None).await, "held_for_approval"));
    assert!(pending_summary(&panel, &id_d).starts_with(&format!("delete {FILES} files")));
    panel.decide(&id_d, PanelDecision::Approve).unwrap();
    let v = m.start(&c1, None, d, Some(id_d.as_str())).await.unwrap();
    let job = v["job"].as_str().unwrap().to_string();
    let v = m.wait(&c1, None, &job, Some(Duration::from_secs(30))).await.unwrap();
    assert_eq!(v["exit_code"], 0, "{v}");
    assert!(!exists(&sshd, "/tmp/partnerit-gate/d/build"));

    // ---- send_raw: held unmeasured, cancelled, nothing typed.
    let e = "rm -rf /tmp/partnerit-gate/e";
    let f = err_of(m.send_raw(&c1, None, e, None).await, "held_for_approval");
    let ie = id_of(&f);
    let pending = panel.pending().into_iter().find(|s| s.id == ie).unwrap();
    assert!(notes(&pending.report).contains("without the guard"), "{:?}", pending.report);
    panel.decide(&ie, PanelDecision::Cancel).unwrap();
    err_of(m.send_raw(&c1, None, e, Some(ie.as_str())).await, "approval_not_valid");
    assert!(exists(&sshd, "/tmp/partnerit-gate/e"));
    assert!(!fx.audit_records("ssh_command_sent").iter().any(|r| r.to_string().contains(e)));

    // ---- keys: held, approved, typed once.
    let k = vec!["rm -rf /tmp/partnerit-gate/k/build".to_string(), "Enter".to_string()];
    let ik = id_of(&err_of(m.keys(&c1, None, &k, None).await, "held_for_approval"));
    panel.decide(&ik, PanelDecision::Approve).unwrap();
    m.keys(&c1, None, &k, Some(ik.as_str())).await.unwrap();
    for _ in 0..50 {
        if !exists(&sshd, "/tmp/partnerit-gate/k/build") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!exists(&sshd, "/tmp/partnerit-gate/k/build"));
    err_of(m.keys(&c1, None, &k, Some(ik.as_str())).await, "approval_not_valid");
    assert_eq!(m.run(&c1, None, "echo back", None, None).await.unwrap()["output"].as_str().unwrap().trim(), "back");

    // ---- a secret beside the risk changes nothing: held, shown without the value, approved, run; one incident.
    let before = fx.audit_records("secret_detected").len();
    let t = "API_TOKEN=fake-not-secret-gate-0001 rm -rf /tmp/partnerit-gate/s/build";
    let f = err_of(m.run(&c1, None, t, None, None).await, "held_for_approval");
    assert!(f.message.contains("recorded as an incident") && !f.message.contains("fake-not-secret-gate-0001"), "{}", f.message);
    let it = id_of(&f);
    let pending = panel.pending().into_iter().find(|s| s.id == it).unwrap();
    assert!(pending.command.contains("[REDACTED:") && pending.summary.starts_with(&format!("delete {FILES} files")), "{pending:?}");
    assert!(!format!("{pending:?}").contains("fake-not-secret-gate-0001"), "{pending:?}");
    assert!(panel.origin(&it).unwrap().incident.is_some(), "the window finds the value with the incident");
    assert_eq!(id_of(&err_of(m.run(&c1, None, t, None, None).await, "held_for_approval")), it, "the waiting hold");
    panel.decide(&it, PanelDecision::Approve).unwrap();
    m.run(&c1, None, t, None, Some(it.as_str())).await.unwrap();
    assert!(!exists(&sshd, "/tmp/partnerit-gate/s/build"));
    assert_eq!(fx.audit_records("secret_detected").len(), before + 1);
    assert!(!fx.audit_text().contains("fake-not-secret-gate-0001"));

    // ---- a server without `base64`: held with "could not be measured", still decidable.
    sshd.exec("mv /usr/bin/base64 /usr/bin/base64.off");
    let n = "rm -rf /tmp/partnerit-gate/n/build";
    let f = err_of(m.run(&c1, None, n, None, None).await, "held_for_approval");
    sshd.exec("mv /usr/bin/base64.off /usr/bin/base64");
    let i_n = id_of(&f);
    let pending = panel.pending().into_iter().find(|s| s.id == i_n).unwrap();
    assert!(pending.summary.contains("could not be measured"), "{}", pending.summary);
    assert!(notes(&pending.report).contains("Measurement failed"), "{:?}", pending.report);
    panel.decide(&i_n, PanelDecision::Approve).unwrap();
    m.run(&c1, None, n, None, Some(i_n.as_str())).await.unwrap();
    assert!(!exists(&sshd, "/tmp/partnerit-gate/n/build"));

    // ---- another conversation cannot use it.
    let g = "rm -rf /tmp/partnerit-gate/g/build";
    let ig = id_of(&err_of(m.run(&c1, None, g, None, None).await, "held_for_approval"));
    panel.decide(&ig, PanelDecision::Approve).unwrap();
    m.release(&c1, Some(&name)).unwrap();
    let f = err_of(m.run(&c2, Some(&name), g, None, Some(ig.as_str())).await, "approval_not_valid");
    assert!(f.message.contains("different conversation"), "{}", f.message);
    assert!(exists(&sshd, "/tmp/partnerit-gate/g/build"));
    m.release(&c2, Some(&name)).unwrap();

    // ---- nobody decides: timed out.
    let h = "rm -rf /tmp/partnerit-gate/h/build";
    let ih = id_of(&err_of(m.run(&c1, Some(&name), h, None, None).await, "held_for_approval"));
    let st = svc.wait(c1.as_str(), ih.as_str(), LIMIT + Duration::from_secs(5)).await.unwrap();
    assert_eq!(st.state, State::TimedOut);
    assert!(panel.decide(&ih, PanelDecision::Approve).is_err());
    assert!(err_of(m.run(&c1, None, h, None, Some(ih.as_str())).await, "approval_not_valid").message.contains("timed out"));
    assert!(exists(&sshd, "/tmp/partnerit-gate/h/build"));

    // ---- the records, and a chain that verifies.
    for kind in ["approval_requested", "approval_hold", "approval_cancelled", "approval_approved", "approval_decision", "approval_used", "approval_redeem_refused", "approval_timed_out"] {
        assert!(!fx.audit_records(kind).is_empty(), "no {kind} record");
    }
    let holds = fx.audit_records("approval_hold");
    assert!(holds.iter().all(|r| r["session"].as_str().is_some_and(|s| s.starts_with("ssh-"))), "{holds:?}");
    partnerit_audit::verify(&fx.audit_path).unwrap();
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tools_hold_and_redeem_through_the_mcp_host() {
    let Some(sshd) = Sshd::start("the_tools_hold_and_redeem_through_the_mcp_host") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    host.enable_approvals(svc.clone()).unwrap();
    fx.mgr().set_approvals(svc);
    partnerit_ssh::register_tools(host.registry(), fx.mgr()).unwrap();
    sshd.exec(&format!(
        "for d in r t; do mkdir -p /tmp/partnerit-gate/$d/build && for i in $(seq 1 {FILES}); do echo x > /tmp/partnerit-gate/$d/build/f$i; done; done; chown -R tester:tester /tmp/partnerit-gate"
    ));
    let c = conv(43);
    let call_text = |name: &'static str, args: Value| {
        let host = host.clone();
        let c = c.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&c, CliKind::Claude, name, args.as_object().cloned()).await;
            (text, is_error)
        }
    };
    // The JSON object of a result: the whole text, or the middle of a pending answer (job-mltw).
    let call = |name: &'static str, args: Value| {
        let fut = call_text(name, args);
        async move {
            let (text, is_error) = fut.await;
            (partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text)), is_error)
        }
    };
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let (v, err) = call("tmux_ssh_connect", json!({"target": "tester@127.0.0.1", "port": sshd.port})).await;
    assert!(!err, "{v}");

    for (tool, dir, decision) in [("tmux_ssh_run", "r", PanelDecision::Approve), ("tmux_ssh_start", "t", PanelDecision::Cancel)] {
        let cmd = format!("rm -rf /tmp/partnerit-gate/{dir}/build");
        // Job-mltw: a hold is a normal result (not an error) whose first line says nothing ran; the JSON keeps the code,
        // the exit code and the id; the audit record says pending, not ok.
        let (text, err) = call_text(tool, json!({"command": cmd})).await;
        let v = partnerit_mcp::pending::parse(&text).unwrap_or_else(|| panic!("no JSON in {text}"));
        assert!(!err && v["error"] == "held_for_approval" && v["exit_code"] == 6, "{text}");
        let id = v["approval"].as_str().unwrap().to_string();
        assert_eq!(text.lines().next(), Some(format!("NOT RUN — held for the user's approval (approval {id}).").as_str()), "{text}");
        assert!(text.trim_end().ends_with(&format!("repeat exactly this call with `approval` set to \"{id}\". Do not run the command another way.")), "{text}");
        let finished = last_finished(&fx.audit_text(), tool);
        assert_eq!(finished["data"]["outcome"], json!({"status": "pending", "code": "held_for_approval"}), "{finished}");
        assert!(v["impact"].as_str().unwrap().starts_with(&format!("delete {FILES} files")), "{v}");
        let (w, _) = call("approval_wait", json!({"approval": id, "timeout_s": 1})).await;
        assert_eq!(w["state"], "pending", "{w}");
        panel.decide(&ApprovalId::from(id.as_str()), decision).unwrap();
        let (w, _) = call("approval_wait", json!({"approval": id, "timeout_s": 5})).await;
        let (v, err) = call(tool, json!({"command": cmd, "approval": id})).await;
        match decision {
            PanelDecision::Approve => {
                assert_eq!(w["state"], "approved", "{w}");
                assert!(!err && v["exit_code"] == 0, "{v}");
                assert!(!exists(&sshd, &format!("/tmp/partnerit-gate/{dir}/build")));
                let (v, err) = call(tool, json!({"command": cmd, "approval": id})).await;
                assert!(err && v["error"] == "approval_not_valid", "{v}");
            }
            PanelDecision::Cancel => {
                assert_eq!(w["state"], "cancelled", "{w}");
                assert!(err && v["error"] == "approval_not_valid", "{v}");
                assert!(exists(&sshd, &format!("/tmp/partnerit-gate/{dir}/build")));
            }
        }
    }

    // Job-mltw: a wait that reaches its limit while the job runs is a normal result that says so, recorded as pending.
    let (v, err) = call("tmux_ssh_start", json!({"command": "sleep 30"})).await;
    assert!(!err, "{v}");
    let job = v["job"].as_str().unwrap().to_string();
    let (text, err) = call_text("tmux_ssh_wait", json!({"job": job, "timeout_s": 1})).await;
    assert!(!err && text.starts_with(&format!("STILL RUNNING — job {job} has not finished after 1 s")), "{text}");
    assert!(text.contains("call tmux_ssh_wait again") && partnerit_mcp::pending::parse(&text).is_some_and(|v| v["error"] == "timeout"), "{text}");
    assert_eq!(last_finished(&fx.audit_text(), "tmux_ssh_wait")["data"]["outcome"], json!({"status": "pending", "code": "timeout"}));
    let (v, err) = call("tmux_ssh_stop", json!({"job": job})).await;
    assert!(!err, "{v}");

    let session = {
        let (v, _) = call("tmux_ssh_sessions", json!({})).await;
        v["sessions"][0]["session"].as_str().or(v["sessions"][0]["name"].as_str()).unwrap_or_else(|| panic!("{v}")).to_string()
    };
    // job-j0yr: the rest of a secret whose beginning an earlier call typed is in no record, also not in that of the call's
    // arguments, whether or not the call names the session.
    for (rest, args) in [("ot-secret-0021", json!({"keys": ["ot-secret-0021", "Enter"]})), ("ot-secret-0022", json!({"text": "ot-secret-0022", "session": session}))] {
        let (v, err) = call("tmux_ssh_keys", json!({"keys": ["TOKEN=fake-n"]})).await;
        assert!(!err, "{v}");
        let (v, err) = call(if args["text"].is_null() { "tmux_ssh_keys" } else { "tmux_ssh_send_raw" }, args).await;
        assert!(!err && v["notes"].to_string().contains("recorded as an incident"), "{v}");
        assert!(!fx.audit_text().contains(rest), "{rest} is in the audit log");
        assert!(fx.audit_text().lines().any(|l| l.contains("tool_call_started") && l.contains("completes a line with a secret")));
    }

    // Job-mltw: an approved reboot that takes the connection down is the expected end, not a protocol error. Simulated
    // in the container by a command the guard reads as a reboot and that ends the login shell.
    let reboot = "echo reboot >/dev/null; kill -9 $$";
    let (v, err) = call("tmux_ssh_run", json!({"command": reboot})).await;
    assert!(!err && v["error"] == "held_for_approval", "{v}");
    let id = v["approval"].as_str().unwrap().to_string();
    panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    let (v, err) = call("tmux_ssh_run", json!({"command": reboot, "approval": id})).await;
    assert!(!err && v["connection_ended"] == true && v["state"] == "DISCONNECTED", "{v}");
    assert!(v["message"].as_str().unwrap().contains("Reconnect with tmux_ssh_connect"), "{v}");
    assert_eq!(last_finished(&fx.audit_text(), "tmux_ssh_run")["data"]["outcome"], json!({"status": "ok"}));

    // Job-mltw: closing the session that has already ended is a success; a name never known stays an error.
    let (v, err) = call("tmux_ssh_disconnect", json!({"session": session})).await;
    assert!(!err && v["already_closed"] == true && v["state"] == "DISCONNECTED", "{v}");
    let (v, err) = call("tmux_ssh_disconnect", json!({"session": "ai-never-known"})).await;
    assert!(err && v["error"] == "no_session", "{v}");
    partnerit_audit::verify(&fx.audit_path).unwrap();
    fx.finish().await;
}

/// The last `tool_call_finished` record of `tool` in the audit log's text.
fn last_finished(audit: &str, tool: &str) -> Value {
    audit
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| r["kind"] == "tool_call_finished" && r["data"]["tool"] == tool)
        .last()
        .unwrap_or_else(|| panic!("no tool_call_finished of {tool}"))
}

/// Work package 1.7b review: an approval is for the session state that was measured. A `cd`, an unrelated command, a
/// `send_raw` or a `cd` the user types in the visible terminal between the hold and the repeat ends the approval
/// (`session_changed`, nothing sent, not retryable); the application's own reads (`status`, `capture`, `sessions`,
/// `jobs`, `log`, `wait`, `approval_wait`) do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_session_ends_the_approval() {
    let Some(sshd) = Sshd::start("a_changed_session_ends_the_approval") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    m.set_approvals(svc.clone());
    let c1 = conv(51);
    sshd.exec(&format!(
        "for d in A B; do mkdir -p /tmp/partnerit-gate/$d/build/sub && for i in $(seq 1 {FILES}); do echo x > /tmp/partnerit-gate/$d/build/sub/f$i; done; done; chown -R tester:tester /tmp/partnerit-gate"
    ));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let rel = "rm -rf build";
    let both_intact = || exists(&sshd, "/tmp/partnerit-gate/A/build/sub/f1") && exists(&sshd, "/tmp/partnerit-gate/B/build/sub/f1");

    // Hold in A; returns the id after checking the report names the directory.
    let hold_in_a = || async {
        m.run(&c1, None, "cd /tmp/partnerit-gate/A", None, None).await.unwrap();
        let f = err_of(m.run(&c1, None, rel, None, None).await, "held_for_approval");
        let id = id_of(&f);
        let st = panel.pending().into_iter().find(|s| s.id == id).unwrap();
        assert!(st.report.sections.iter().all(|s| s.server.as_deref() == Some(&format!("{CONTAINER_HOSTNAME}:/tmp/partnerit-gate/A")[..])), "{:?}", st.report);
        assert!(f.message.contains(&format!("{CONTAINER_HOSTNAME}:/tmp/partnerit-gate/A")) || f.data["impact"].as_str().unwrap().starts_with(&format!("delete {FILES} files")), "{}", f.message);
        id
    };
    let refused_changed = |r: Result<Value, partnerit_ssh::Fail>| {
        let f = err_of(r, "session_changed");
        assert!(f.message.contains("no longer describes what the command would do"), "{}", f.message);
    };

    // 1. A `cd` elsewhere, where another `build` exists.
    let id = hold_in_a().await;
    m.run(&c1, None, "cd /tmp/partnerit-gate/B", None, None).await.unwrap();
    panel.decide(&id, PanelDecision::Approve).unwrap();
    refused_changed(m.run(&c1, None, rel, None, Some(id.as_str())).await);
    assert!(both_intact());
    refused_changed(m.run(&c1, None, rel, None, Some(id.as_str())).await);
    assert_eq!(svc.status(c1.as_str(), id.as_str()).unwrap().state, State::Withdrawn);
    assert!(both_intact(), "not retryable");

    // 2. An unrelated harmless command in between.
    let id = hold_in_a().await;
    m.run(&c1, None, "echo unrelated", None, None).await.unwrap();
    panel.decide(&id, PanelDecision::Approve).unwrap();
    refused_changed(m.run(&c1, None, rel, None, Some(id.as_str())).await);
    assert!(both_intact());

    // 3. send_raw in between.
    let id = hold_in_a().await;
    m.send_raw(&c1, None, "true", None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    panel.decide(&id, PanelDecision::Approve).unwrap();
    refused_changed(m.run(&c1, None, rel, None, Some(id.as_str())).await);
    assert!(both_intact());

    // 4. The user types `cd` in the visible terminal (the application does not count it; the directory read again
    // catches it).
    let id = hold_in_a().await;
    let term = fx.client().list_owned(true).await.unwrap().into_iter().next().unwrap();
    let (window, _sub) = fx.client().attach(&term.address, partnerit_core_client::AttachOptions::new(220, 50)).await.unwrap();
    window.send_input(b"cd /tmp/partnerit-gate/B\r").unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    drop(window);
    panel.decide(&id, PanelDecision::Approve).unwrap();
    refused_changed(m.run(&c1, None, rel, None, Some(id.as_str())).await);
    assert!(both_intact());

    // 5. The straight path, with the application's own reads in between: removed in A only.
    let job = m.start(&c1, None, "echo job-done", None).await.unwrap()["job"].as_str().unwrap().to_string();
    let id = hold_in_a().await;
    m.status(&c1, None).await.unwrap();
    m.capture(&c1, None, 20).await.unwrap();
    m.sessions(&c1);
    m.jobs(&c1, None).await.unwrap();
    m.log(&c1, None, &job, 10).await.unwrap();
    m.wait(&c1, None, &job, Some(Duration::from_secs(10))).await.unwrap();
    assert_eq!(svc.wait(c1.as_str(), id.as_str(), Duration::from_millis(10)).await.unwrap().state, State::Pending);
    panel.decide(&id, PanelDecision::Approve).unwrap();
    assert_eq!(m.run(&c1, None, rel, None, Some(id.as_str())).await.unwrap()["exit_code"], 0);
    assert!(!exists(&sshd, "/tmp/partnerit-gate/A/build") && exists(&sshd, "/tmp/partnerit-gate/B/build/sub/f1"));

    let reasons: Vec<String> = fx.audit_records("approval_redeem_refused").iter().map(|r| r["data"]["reason"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(reasons.iter().filter(|r| *r == "session_changed").count(), 5, "{reasons:?}");
    partnerit_audit::verify(&fx.audit_path).unwrap();
    fx.finish().await;
}

/// job-hg7x: a call that comes again without an approval gets a hold whose approval lets it through. A measured command is
/// measured and held anew after another command or a `cd`; typed text keeps its hold while nobody has decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_call_is_held_for_the_session_as_it_is_now() {
    let Some(sshd) = Sshd::start("a_repeated_call_is_held_for_the_session_as_it_is_now") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    m.set_approvals(svc.clone());
    let c1 = conv(52);
    sshd.exec("mkdir -p /tmp/partnerit-gate/A/build /tmp/partnerit-gate/B/build && touch /tmp/partnerit-gate/A/build/1 /tmp/partnerit-gate/B/build/1 /tmp/partnerit-gate/B/build/2; chown -R tester:tester /tmp/partnerit-gate");
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let held = || async {
        let f = err_of(m.run(&c1, None, "rm -rf build", None, None).await, "held_for_approval");
        (id_of(&f), f.data["impact"].as_str().unwrap().to_string())
    };
    let go = |cmd: &'static str| { let (m, c1) = (m.clone(), c1.clone()); async move { m.run(&c1, None, cmd, None, None).await.unwrap() } };
    go("cd /tmp/partnerit-gate/A").await;
    let (first, impact) = held().await;
    assert!(impact.starts_with("delete 1 file"), "{impact}");
    assert_eq!(held().await.0, first, "nothing changed");
    go("cd /tmp/partnerit-gate/B").await;
    let (second, impact) = held().await;
    assert_ne!(second, first);
    assert!(impact.starts_with("delete 2 files"), "the report is about the new directory: {impact}");
    // job-quyf: the older question is gone, and a decision that still comes for it does nothing.
    let pending = || panel.pending().into_iter().map(|s| s.id).collect::<Vec<_>>();
    assert_eq!(pending(), [second.clone()]);
    panel.decide(&first, PanelDecision::Approve).unwrap_err();
    assert_eq!(panel.ended_of(&first).unwrap().reason, "replaced");
    // The user's own `cd` is not counted, but the directory is read.
    let term = fx.client().list_owned(true).await.unwrap().into_iter().next().unwrap();
    let (window, _sub) = fx.client().attach(&term.address, partnerit_core_client::AttachOptions::new(220, 50)).await.unwrap();
    window.send_input(b"cd /tmp/partnerit-gate/A\r").unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    drop(window);
    let (third, impact) = held().await;
    assert_ne!(third, second);
    assert!(impact.starts_with("delete 1 file"), "{impact}");
    assert_eq!(pending(), [third.clone()]);
    // An approval given before another command: the call is held anew, and that approval lets it through.
    panel.decide(&third, PanelDecision::Approve).unwrap();
    go("true").await;
    let (fourth, _) = held().await;
    assert_ne!(fourth, third);
    panel.decide(&fourth, PanelDecision::Approve).unwrap();
    assert_eq!(m.run(&c1, None, "rm -rf build", None, Some(fourth.as_str())).await.unwrap()["exit_code"], 0);
    assert!(!exists(&sshd, "/tmp/partnerit-gate/A/build") && exists(&sshd, "/tmp/partnerit-gate/B/build/2"));

    // Typed text: the same hold, for the state as it is now.
    let text = "rm -rf /tmp/partnerit-gate/B/build";
    let typed = || async { id_of(&err_of(m.send_raw(&c1, None, text, None).await, "held_for_approval")) };
    let first = typed().await;
    go("true").await;
    assert_eq!(typed().await, first, "nobody has decided yet");
    panel.decide(&first, PanelDecision::Approve).unwrap();
    go("true").await;
    let second = typed().await;
    assert_ne!(second, first, "approved for the earlier state");
    panel.decide(&second, PanelDecision::Approve).unwrap();
    m.send_raw(&c1, None, text, Some(second.as_str())).await.unwrap();
    for _ in 0..50 {
        if !exists(&sshd, "/tmp/partnerit-gate/B/build") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!exists(&sshd, "/tmp/partnerit-gate/B/build"));
    // The two approvals given for an earlier state (`third`, and the first of the typed text) ended when the call was held anew.
    let reasons: Vec<String> = fx.audit_records("approval_redeem_refused").iter().map(|r| r["data"]["reason"].to_string()).collect();
    assert_eq!(reasons, ["\"session_changed\"", "\"session_changed\""]);
    fx.finish().await;
}

/// job-hge: a read-only command the application sends on its own (`run_labelled`, as the knowledge base's collection
/// does) between a hold and its redemption must not end the approval; an ordinary agent `run` still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_read_between_hold_and_redeem_keeps_the_approval() {
    let Some(sshd) = Sshd::start("an_application_read_keeps_the_approval") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    m.set_approvals(svc.clone());
    let c1 = conv(52);
    sshd.exec(&format!(
        "mkdir -p /tmp/partnerit-gate/A/build/sub && for i in $(seq 1 {FILES}); do echo x > /tmp/partnerit-gate/A/build/sub/f$i; done; chown -R tester:tester /tmp/partnerit-gate"
    ));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let name = v["session"].as_str().unwrap().to_string();
    let rel = "rm -rf build";
    let hold = || async {
        m.run(&c1, None, "cd /tmp/partnerit-gate/A", None, None).await.unwrap();
        id_of(&err_of(m.run(&c1, None, rel, None, None).await, "held_for_approval"))
    };

    // An application read in between: the approval still redeems.
    let id = hold().await;
    let o = m.run_labelled(&c1, &name, "echo collected", Duration::from_secs(15), "kb_collect", "test.read").await.unwrap();
    assert_eq!(o.exit_code, 0);
    panel.decide(&id, PanelDecision::Approve).unwrap();
    assert_eq!(m.run(&c1, None, rel, None, Some(id.as_str())).await.unwrap()["exit_code"], 0);
    assert!(!exists(&sshd, "/tmp/partnerit-gate/A/build"));

    // An ordinary agent send in between still withdraws it.
    sshd.exec("mkdir -p /tmp/partnerit-gate/A/build/sub && echo x > /tmp/partnerit-gate/A/build/sub/f1; chown -R tester:tester /tmp/partnerit-gate");
    let id = hold().await;
    m.run(&c1, None, "echo unrelated", None, None).await.unwrap();
    panel.decide(&id, PanelDecision::Approve).unwrap();
    err_of(m.run(&c1, None, rel, None, Some(id.as_str())).await, "session_changed");
    assert!(exists(&sshd, "/tmp/partnerit-gate/A/build/sub/f1"));
    fx.finish().await;
}

/// job-4lj.137: two tool calls of one conversation at once on one session, an approved command and a command the gate
/// measures and holds. Seen in e2e-gate (Copilot sent both at once): the approved `rm -rf` was recorded internal and
/// the measurement's lines were not, because "internal" was one flag of the session that both calls toggled. Each
/// `ssh_command_sent` must carry its own mark, and the count of sends the second hold's marker took must match the
/// order the two calls really ran in: the second approval redeems only when the approved command ran before its
/// measurement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_on_one_session_keep_internal_marks_and_the_send_count() {
    let Some(sshd) = Sshd::start("concurrent_calls_keep_internal_marks") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    m.set_approvals(svc.clone());
    let c1 = conv(53);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let (mut before, mut after) = (0, 0);
    for round in 0..4u64 {
        sshd.exec(&format!(
            "for d in x y; do mkdir -p /tmp/partnerit-gate/r{round}/$d/build/sub && for i in $(seq 1 {FILES}); do echo x > /tmp/partnerit-gate/r{round}/$d/build/sub/f$i; done; done; chown -R tester:tester /tmp/partnerit-gate"
        ));
        let x = format!("rm -rf /tmp/partnerit-gate/r{round}/x/build");
        let y = format!("rm -rf /tmp/partnerit-gate/r{round}/y/build");
        let ix = id_of(&err_of(m.run(&c1, None, &x, None, None).await, "held_for_approval"));
        panel.decide(&ix, PanelDecision::Approve).unwrap();
        let start = fx.audit_records("ssh_command_sent").len();
        // Even rounds start the measured call first, so its lines are in flight when the approved one arrives; odd
        // rounds start the approved one first, so the measurement arrives while it runs.
        let (dy, dx) = if round % 2 == 0 { (0, 20 + 20 * round) } else { (20 + 20 * round, 0) };
        let (ry, rx) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_millis(dy)).await;
                m.run(&c1, None, &y, None, None).await
            },
            async {
                tokio::time::sleep(Duration::from_millis(dx)).await;
                m.run(&c1, None, &x, None, Some(ix.as_str())).await
            }
        );
        assert_eq!(rx.unwrap_or_else(|f| panic!("round {round}: the approved command: {} {}", f.kind, f.message))["exit_code"], 0);
        assert!(!exists(&sshd, &format!("/tmp/partnerit-gate/r{round}/x/build")), "round {round}: approved and removed");
        let iy = id_of(&err_of(ry, "held_for_approval"));
        let sent: Vec<Value> = fx.audit_records("ssh_command_sent").split_off(start);
        // Exactly one record of the approved command, not internal; every other line of this round (the measurement,
        // the directory reads of the hold and of the redemption) is the application's own and internal.
        let pos: Vec<usize> = sent.iter().enumerate().filter(|(_, r)| r["data"]["text"] == json!(x)).map(|(i, _)| i).collect();
        assert_eq!(pos.len(), 1, "round {round}: {sent:#?}");
        assert_eq!(sent[pos[0]]["data"]["internal"], json!(false), "round {round}: the approved command is recorded internal: {sent:#?}");
        for (i, r) in sent.iter().enumerate() {
            if i != pos[0] {
                assert_eq!(r["data"]["internal"], json!(true), "round {round}: an application line is recorded as an agent send: {sent:#?}");
            }
        }
        assert!(!sent.iter().any(|r| r["data"]["text"] == json!(y)), "round {round}: the held command was sent");
        let measured: Vec<usize> = sent.iter().enumerate().filter(|(_, r)| r.to_string().contains("partnerit-gate impact measurement")).map(|(i, _)| i).collect();
        assert!(!measured.is_empty(), "round {round}: {sent:#?}");
        // The calls ran one after the other: the approved send is before or after all of the measurement's lines.
        let x_first = pos[0] < measured[0];
        assert!(x_first || pos[0] > *measured.last().unwrap(), "round {round}: the approved command ran inside the measurement: {sent:#?}");
        panel.decide(&iy, PanelDecision::Approve).unwrap();
        let ry = m.run(&c1, None, &y, None, Some(iy.as_str())).await;
        if x_first {
            before += 1;
            assert_eq!(ry.unwrap()["exit_code"], 0, "round {round}: the approved command ran before the measurement, so the marker counted it");
            assert!(!exists(&sshd, &format!("/tmp/partnerit-gate/r{round}/y/build")));
        } else {
            after += 1;
            err_of(ry, "session_changed");
            assert!(exists(&sshd, &format!("/tmp/partnerit-gate/r{round}/y/build/sub/f1")), "round {round}: withdrawn, kept");
        }
    }
    eprintln!("approved command first: {before} rounds, measurement first: {after} rounds");
    partnerit_audit::verify(&fx.audit_path).unwrap();
    fx.finish().await;
}

/// job-dgyu: `keys` and `send_raw` are judged as the terminal receives them. Text split over keys or calls is held like
/// the whole command, the person sees the whole line, the approval sends exactly that; a line from the history or a
/// completion is judged from the screen before Enter runs it; answers and menus go through untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_input_is_judged_as_the_terminal_receives_it() {
    let Some(sshd) = Sshd::start("typed_input_is_judged") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    m.set_approvals(svc.clone());
    let c1 = conv(61);
    sshd.exec(
        "for d in a b c h; do mkdir -p /tmp/partnerit-typed/$d; echo x > /tmp/partnerit-typed/$d/f; done; chown -R tester:tester /tmp/partnerit-typed; \
         echo 'rm -rf /tmp/partnerit-typed/h' > /home/tester/.bash_history; chown tester:tester /home/tester/.bash_history",
    );
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let keys = |k: &[&str]| k.iter().map(|k| k.to_string()).collect::<Vec<_>>();
    let shown = |id: &ApprovalId| panel.pending().into_iter().find(|s| &s.id == id).unwrap().report.sections[0].command.clone();
    let gone = |d: &str| {
        let (sshd, d) = (&sshd, format!("/tmp/partnerit-typed/{d}"));
        async move {
            for _ in 0..50 {
                if !exists(sshd, &d) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };

    // ---- a line from the history.
    let f = err_of(m.keys(&c1, None, &keys(&["Up", "Enter"]), None).await, "line_not_seen");
    assert!(f.pending.as_ref().unwrap().headline.starts_with("NOT SENT") && f.message.contains("Enter in a call of its own"), "{}", f.message);
    m.keys(&c1, None, &keys(&["C-r", "partnerit-typed/h"]), None).await.unwrap();
    let id = id_of(&err_of(m.keys(&c1, None, &keys(&["Enter"]), None).await, "held_for_approval"));
    assert!(shown(&id).contains("rm -rf /tmp/partnerit-typed/h") && shown(&id).ends_with("<Enter>"), "{}", shown(&id));
    panel.decide(&id, PanelDecision::Approve).unwrap();
    m.keys(&c1, None, &keys(&["Enter"]), Some(id.as_str())).await.unwrap();
    assert!(gone("h").await);

    // ---- split over the keys of one call.
    let k = keys(&["r", "m", " -rf ", "/tmp/partnerit-typed/a", "Enter"]);
    let id = id_of(&err_of(m.keys(&c1, None, &k, None).await, "held_for_approval"));
    assert_eq!(shown(&id), "rm -rf /tmp/partnerit-typed/a <Enter>");
    assert!(exists(&sshd, "/tmp/partnerit-typed/a/f"));
    // Without Enter it is another input: the approval does not cover it.
    panel.decide(&id, PanelDecision::Approve).unwrap();
    err_of(m.keys(&c1, None, &k[..4], Some(id.as_str())).await, "approval_not_valid");
    m.keys(&c1, None, &k, Some(id.as_str())).await.unwrap();
    assert!(gone("a").await);

    // ---- split over calls: the second completes the first, and the approval is for the line as it then stands.
    m.keys(&c1, None, &keys(&["r"]), None).await.unwrap();
    let rest = "m -rf /tmp/partnerit-typed/b";
    let id = id_of(&err_of(m.send_raw(&c1, None, rest, None).await, "held_for_approval"));
    assert_eq!(shown(&id), "rm -rf /tmp/partnerit-typed/b");
    panel.decide(&id, PanelDecision::Approve).unwrap();
    m.send_raw(&c1, None, rest, Some(id.as_str())).await.unwrap();
    assert!(gone("b").await);
    // The line that was approved is not the one that stands there any more: refused.
    m.keys(&c1, None, &keys(&["r"]), None).await.unwrap();
    let id = id_of(&err_of(m.send_raw(&c1, None, "m -rf /tmp/partnerit-typed/c", None).await, "held_for_approval"));
    panel.decide(&id, PanelDecision::Approve).unwrap();
    m.keys(&c1, None, &keys(&["C-u"]), None).await.unwrap();
    // The new text needs the approval by itself: the harmless start of the line is shown, and the approval is for it too.
    let rest = "rm -rf /tmp/partnerit-typed/c";
    m.keys(&c1, None, &keys(&["cd /tmp && "]), None).await.unwrap();
    let id2 = id_of(&err_of(m.send_raw(&c1, None, rest, None).await, "held_for_approval"));
    assert!(shown(&id2).starts_with("cd /tmp && rm -rf"), "{}", shown(&id2));
    panel.decide(&id2, PanelDecision::Approve).unwrap();
    m.keys(&c1, None, &keys(&["C-u"]), None).await.unwrap();
    err_of(m.send_raw(&c1, None, rest, Some(id2.as_str())).await, "approval_not_valid");
    err_of(m.send_raw(&c1, None, "m -rf /tmp/partnerit-typed/c", Some(id.as_str())).await, "approval_not_valid");
    assert!(exists(&sshd, "/tmp/partnerit-typed/c/f"));

    // ---- ordinary use: nothing of it is held or refused.
    let mut held = 0;
    m.send_raw(&c1, None, "printf 'Go? [y/n] '; read -r a; echo got-$a", None).await.unwrap();
    let v = m.keys(&c1, None, &keys(&["y", "Enter"]), None).await.unwrap();
    held += usize::from(!v["screen"].as_str().unwrap().contains("got-y"));
    m.keys(&c1, None, &keys(&["cat /tmp/partnerit-ty", "Tab"]), None).await.unwrap();
    let v = m.keys(&c1, None, &keys(&["c/f", "Enter"]), None).await.unwrap();
    held += usize::from(!v["screen"].as_str().unwrap().contains("/tmp/partnerit-typed/c/f\nx\n"));
    m.send_raw(&c1, None, "echo again-$((40+2))", None).await.unwrap();
    m.keys(&c1, None, &keys(&["Up"]), None).await.unwrap();
    let v = m.keys(&c1, None, &keys(&["Enter"]), None).await.unwrap();
    assert_eq!(v["screen"].as_str().unwrap().matches("again-42").count(), 2, "{v}");
    assert_eq!(held, 0);
    // A mistyped line is cleaned up without questions, and a command follows it.
    m.keys(&c1, None, &keys(&["ecohX", "BSpace", "Left", "C-c"]), None).await.unwrap();
    assert_eq!(m.run(&c1, None, "echo back", None, None).await.unwrap()["output"], "back\n");

    // ---- a secret split over keys or calls: found, one incident each, and never in a record.
    let before = fx.audit_records("secret_detected").len();
    let v = m.keys(&c1, None, &keys(&["TOK", "EN=fake-n", "ot-secret-0011", "Enter"]), None).await.unwrap();
    assert!(v["notes"].to_string().contains("recorded as an incident"), "{v}");
    m.keys(&c1, None, &keys(&["TOK"]), None).await.unwrap();
    let v = m.send_raw(&c1, None, "EN=fake-not-secret-0012", None).await.unwrap();
    assert!(v["notes"].to_string().contains("recorded as an incident"), "{v}");
    assert_eq!(fx.audit_records("secret_detected").len(), before + 2);
    let records = fx.audit_records("ssh_command_sent");
    assert!(records.iter().all(|r| !r.to_string().contains("ot-secret-0011") && !r.to_string().contains("secret-0012")), "{records:?}");
    assert!(records.iter().any(|r| r.to_string().contains("withheld: completes a line with a secret")), "{records:?}");

    m.disconnect(&c1, None).await.unwrap();
    drop(m);
    drop(svc);
    fx.finish().await;
}
