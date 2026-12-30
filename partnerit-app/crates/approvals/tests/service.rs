//! The approvals service with a real audit log: holds, the panel's decisions, the agent's waits and redemptions, the
//! time-out written by the timer, the local hold measured in the background, and the audit records with a chain that
//! verifies.

use std::sync::Arc;
use std::time::Duration;

use partnerit_approvals::{Approvals, Config, HoldSpec, PanelDecision, State};
use partnerit_audit::{HeldMenu, MenuChoice, Redacted, Redactor, SystemClock, Writer, WriterConfig};
use partnerit_gate::report::{Outcome, Report};

struct NoRedaction;

impl Redactor for NoRedaction {
    fn redact(&self, text: &str) -> Redacted {
        Redacted { text: text.to_string(), hits: Vec::new() }
    }
}

struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Fx {
        Fx { dir: tempfile::tempdir().unwrap() }
    }

    fn service(&self, limit: Duration) -> (Arc<Approvals>, partnerit_approvals::Panel) {
        let audit = Arc::new(Writer::open(self.dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
        let mut cfg = Config::new(Arc::new(NoRedaction), Some("user-test".into()));
        cfg.hold_limit = limit;
        Approvals::new(audit, cfg)
    }

    fn records(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn kinds(&self) -> Vec<String> {
        self.records().iter().map(|r| r["kind"].as_str().unwrap().to_string()).collect()
    }

    fn verify(&self) {
        let head = partnerit_audit::verify(self.dir.path().join("audit.jsonl")).unwrap_or_else(|e| panic!("the chain does not verify: {e}"));
        assert_eq!(head.count as usize, self.records().len());
    }
}

fn spec(cmd: &str, conv: &str, session: Option<&str>) -> HoldSpec {
    HoldSpec {
        display: cmd.into(),
        exact: format!("ssh run\n{cmd}"),
        conversation: conv.into(),
        session: session.map(str::to_string),
        origin: "ssh run".into(),
        forced: false,
        rule: None,
        risks: vec!["remove".into()],
        incident: None,
        menu: None,
    }
}

fn report(files: u64) -> Report {
    Report {
        sections: vec![partnerit_gate::report::Section {
            title: "ssh run · rm -rf".into(),
            server: Some("host:/srv".into()),
            command: "rm -rf build".into(),
            outcome: Outcome::RemoveFiles { files, bytes: 4096, capped_at: None },
            items: vec![],
            more: 0,
            notes: vec![],
        }],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_approve_redeem_and_records() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let mut changes = panel.subscribe();
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));

    // Cancel.
    let st = svc.hold(&s, report(7)).unwrap();
    assert_eq!(st.state, State::Pending);
    assert!(changes.has_changed().unwrap(), "the panel is notified of a new hold");
    changes.borrow_and_update();
    let pending = panel.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].summary, "delete 7 files (about 4.0 KB)");
    assert!(svc.existing(&s.exact, "conv-a", Some("ssh-1")).is_some(), "a repeated call finds the waiting hold");
    panel.decide(&st.id, PanelDecision::Cancel).unwrap();
    let w = svc.wait("conv-a", st.id.as_str(), Duration::from_secs(1)).await.unwrap();
    assert_eq!(w.state, State::Cancelled);
    assert!(Approvals::agent_text(&w).contains("the user pressed Cancel"));
    let e = svc.redeem(st.id.as_str(), &s.exact, "conv-a", Some("ssh-1")).unwrap_err();
    assert!(e.contains("the user cancelled it"), "{e}");
    assert!(panel.decide(&st.id, PanelDecision::Approve).is_err(), "a decided hold is not decided again");

    // Approve: wrong command, conversation and session are refused and do not use it up; then once.
    let st = svc.hold(&s, report(7)).unwrap();
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    let id = st.id.as_str();
    assert!(svc.redeem(id, "ssh run\nrm -rf other", "conv-a", Some("ssh-1")).unwrap_err().contains("different command"));
    assert!(svc.redeem(id, &s.exact, "conv-b", Some("ssh-1")).unwrap_err().contains("different conversation"));
    assert!(svc.redeem(id, &s.exact, "conv-a", Some("ssh-2")).unwrap_err().contains("different session"));
    assert!(svc.redeem(id, "ssh start\nrm -rf build", "conv-a", Some("ssh-1")).unwrap_err().contains("different command"), "the send kind is part of the binding");
    svc.redeem(id, &s.exact, "conv-a", Some("ssh-1")).unwrap();
    assert!(svc.redeem(id, &s.exact, "conv-a", Some("ssh-1")).unwrap_err().contains("already used"));
    assert!(svc.redeem("ap-999-ffffffff", &s.exact, "conv-a", Some("ssh-1")).unwrap_err().contains("no such approval"));
    // Another conversation cannot read the state.
    assert!(svc.wait("conv-b", id, Duration::ZERO).await.is_none());
    assert!(svc.status("conv-a", id).unwrap().used);

    let kinds = fx.kinds();
    for k in ["approval_requested", "approval_hold", "approval_cancelled", "approval_approved", "approval_decision", "approval_used", "approval_redeem_refused"] {
        assert!(kinds.iter().any(|x| x == k), "no {k} record in {kinds:?}");
    }
    let decisions: Vec<_> = fx.records().into_iter().filter(|r| r["kind"] == "approval_decision").collect();
    assert!(decisions.iter().all(|r| r["data"]["decided_by"] == "user" && r["data"]["via"] == "panel"), "{decisions:?}");
    let refused: Vec<String> = fx.records().iter().filter(|r| r["kind"] == "approval_redeem_refused").map(|r| r["data"]["reason"].as_str().unwrap().to_string()).collect();
    assert_eq!(refused, ["cancelled", "other_command", "other_conversation", "other_session", "other_command", "already_used", "not_found"]);
    let hold = fx.records().into_iter().find(|r| r["kind"] == "approval_hold").unwrap();
    assert_eq!(hold["data"]["risks"], serde_json::json!(["remove"]));
    assert_eq!(hold["session"], "ssh-1");
    fx.verify();
}

/// The window reads the entry of a menu from the hold, from its end and from both records; another hold has no such field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_entry_of_a_menu_is_with_the_hold_and_its_records() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(60));
    let menu = HeldMenu {
        how: MenuChoice::Typed,
        key: Some("5".into()),
        words: Some("Reboot system".into()),
        question: None,
        unread: None,
        row: None,
        says: "menu entry 5: Reboot system".into(),
    };
    let st = svc.hold(&HoldSpec { risks: vec![menu.says.clone()], menu: Some(menu.clone()), ..spec("5", "conv-a", Some("ssh-1")) }, Report::default()).unwrap();
    svc.hold(&spec("rm -rf build", "conv-a", Some("ssh-1")), report(1)).unwrap();
    assert_eq!(panel.origin(&st.id).unwrap().menu, Some(menu.clone()));
    panel.decide(&st.id, PanelDecision::Cancel).unwrap();
    assert_eq!(panel.origin(&st.id).unwrap().menu, Some(menu), "after the decision too");
    let json = serde_json::json!({"how": "typed", "key": "5", "words": "Reboot system", "question": null, "unread": null, "row": null, "says": "menu entry 5: Reboot system"});
    for kind in ["approval_requested", "approval_hold"] {
        let r: Vec<_> = fx.records().into_iter().filter(|r| r["kind"] == kind).collect();
        assert_eq!((r.len(), &r[0]["data"]["menu"]), (2, &json), "{kind}");
        assert!(r[1]["data"].get("menu").is_none(), "{kind}: {}", r[1]);
    }
    fx.verify();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_decides_the_timer_records_the_time_out() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_millis(300));
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));
    let st = svc.hold(&s, report(1)).unwrap();
    // Nobody waits and nobody decides: the timer still writes the time-out.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(fx.kinds().iter().any(|k| k == "approval_timed_out"), "{:?}", fx.kinds());
    assert!(panel.pending().is_empty());
    assert!(panel.decide(&st.id, PanelDecision::Approve).is_err(), "a decision after the limit does not count");
    let w = svc.wait("conv-a", st.id.as_str(), Duration::ZERO).await.unwrap();
    assert_eq!(w.state, State::TimedOut);
    // The configured limit, not the default ten minutes.
    let t = Approvals::agent_text(&w);
    assert!(t.contains("no answer within 0 s") && !t.contains("10 minutes"), "{t}");
    assert!(svc.redeem(st.id.as_str(), &s.exact, "conv-a", Some("ssh-1")).unwrap_err().contains("timed out"));
    fx.verify();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_returns_on_the_decision() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let st = svc.hold(&spec("git reset --hard", "conv-a", None), Report::default()).unwrap();
    let svc2 = svc.clone();
    let id = st.id.to_string();
    let waiter = tokio::spawn(async move { svc2.wait("conv-a", &id, Duration::from_secs(20)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let w = svc.wait("conv-a", st.id.as_str(), Duration::from_millis(50)).await.unwrap();
    assert_eq!(w.state, State::Pending);
    assert!(Approvals::agent_text(&w).contains("Call approval_wait again"));
    let started = std::time::Instant::now();
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    assert_eq!(waiter.await.unwrap().unwrap().state, State::Approved);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// The question whether the person knows a kubeconfig reaches the measurement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kubectl_hold_uses_only_a_kubeconfig_that_is_known() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let work = tempfile::tempdir().unwrap();
    // It does not exist, so nothing is contacted when it is used.
    let file = work.path().join("own.yaml").display().to_string();
    // Quoted: the shell would take the backslashes of a Windows path away.
    let command = format!("kubectl --kubeconfig '{file}' --context x delete ns shop");
    for (conv, known, refused) in [("conv-a", false, true), ("conv-b", true, false)] {
        let risks = partnerit_classify::guard::assess_local(&command);
        let own = file.clone();
        let clusters = partnerit_approvals::KnownClusters { kubeconfig: Arc::new(move |f| known && f == own), ..Default::default() };
        let st = svc.hold_local_on(&spec(&command, conv, None), &command, risks, Some(work.path().to_path_buf()), clusters).unwrap();
        let mut held = None;
        for _ in 0..400 {
            held = panel.pending().into_iter().find(|x| x.id == st.id && !x.measuring);
            if held.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let report = format!("{:?}", held.expect("the background measurement did not finish").report);
        assert_eq!(report.contains("OtherKubeconfig"), refused, "{report}");
    }
}

/// What a local `rm -rf` is told as. Its measurement is a script for `bash`; an ordinary Windows has none in `PATH` (Git for Windows
/// adds only its `cmd` folder), and the person is then told that nothing was measured.
fn measured(told: &str) -> &str {
    let bash = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|d| d.join("bash.exe").is_file());
    if cfg!(windows) && !bash { "rm -rf (could not be measured)" } else { told }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_hold_is_measured_in_the_background_and_redeemed_once() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let work = tempfile::tempdir().unwrap();
    for i in 0..6 {
        std::fs::create_dir_all(work.path().join("build/sub")).unwrap();
        std::fs::write(work.path().join(format!("build/sub/f{i}")), b"x").unwrap();
    }
    let risks = partnerit_classify::guard::assess_local("rm -rf build");
    let mut s = spec("rm -rf build", "conv-l", None);
    s.exact = format!("local shell\n{}\nrm -rf build", work.path().display());
    s.origin = "local shell".into();
    let st = svc.hold_local(&s, "rm -rf build", risks, Some(work.path().to_path_buf())).unwrap();
    // The report arrives by itself.
    let mut report = None;
    for _ in 0..100 {
        let p = panel.pending();
        if let Some(x) = p.iter().find(|x| x.id == st.id && !x.measuring) {
            report = Some(x.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let report = report.expect("the background measurement did not finish");
    assert!(report.summary.starts_with(measured("delete 6 files")), "{}", report.summary);
    assert!(fx.kinds().iter().any(|k| k == "approval_measured"));
    assert!(work.path().join("build").exists(), "the measurement is read-only");

    assert!(svc.redeem_matching(&s.exact, "conv-l", None).is_none(), "not approved yet");
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    assert!(svc.redeem_matching("local shell\n/elsewhere\nrm -rf build", "conv-l", None).is_none(), "another directory");
    assert!(svc.redeem_matching(&s.exact, "conv-other", None).is_none(), "another conversation");
    assert_eq!(svc.redeem_matching(&s.exact, "conv-l", None), Some(st.id.clone()));
    assert!(svc.redeem_matching(&s.exact, "conv-l", None).is_none(), "once");

    // Without a working directory the hold exists and says it was not measured.
    let st = svc.hold_local(&s, "rm -rf build", partnerit_classify::guard::assess_local("rm -rf build"), None).unwrap();
    let st = svc.status("conv-l", st.id.as_str()).unwrap();
    assert!(!st.measuring && st.summary.contains("could not be measured"), "{}", st.summary);
    fx.verify();
}

/// A redactor that changes the text: the measurement still runs on the real command, and the panel, the agent and the
/// audit log see only the redacted one.
struct HidesBuild;

impl Redactor for HidesBuild {
    fn redact(&self, text: &str) -> Redacted {
        Redacted { text: text.replace("build", "[hidden]"), hits: Vec::new() }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn measured_on_the_real_command_shown_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(HidesBuild), Arc::new(SystemClock)).unwrap());
    let (svc, panel) = Approvals::new(audit, Config::new(Arc::new(HidesBuild), Some("user-test".into())));
    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(work.path().join("build")).unwrap();
    for i in 0..4 {
        std::fs::write(work.path().join(format!("build/f{i}")), b"x").unwrap();
    }
    let mut s = spec("rm -rf build", "conv-r", None);
    s.display = svc.redact("rm -rf build");
    assert_eq!(s.display, "rm -rf [hidden]");
    s.exact = format!("local shell\n{}\nrm -rf build", work.path().display());
    let st = svc.hold_local(&s, "rm -rf build", partnerit_classify::guard::assess_local("rm -rf build"), Some(work.path().to_path_buf())).unwrap();
    let mut done = None;
    for _ in 0..100 {
        if let Some(x) = panel.pending().into_iter().find(|x| x.id == st.id && !x.measuring) {
            done = Some(x);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let done = done.expect("measured");
    assert!(done.summary.starts_with(measured("delete 4 files")), "measured on the real path: {}", done.summary);
    assert_eq!(done.command, "rm -rf [hidden]");
    assert!(done.report.sections.iter().all(|x| x.command == "rm -rf [hidden]"), "{:?}", done.report);
    let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(!log.contains("rm -rf build"), "the audit log has the real text");

    // A report measured by the caller (the SSH tools) is shown with the redacted text too.
    let mut r = report(2);
    r.sections[0].command = "rm -rf build".into();
    let mut s2 = spec("rm -rf build", "conv-r", Some("ssh-1"));
    s2.display = "rm -rf [hidden]".into();
    let st = svc.hold(&s2, r).unwrap();
    assert!(st.report.sections.iter().all(|x| x.command == "rm -rf [hidden]"));
}

/// Work package 1.7b review: an approval whose session changed is withdrawn before it is used, recorded as
/// `session_changed`, and cannot be retried; an unchanged session redeems it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redeem_checked_withdraws_when_the_session_changed() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));
    let st = svc.hold(&s, report(3)).unwrap();
    let id = st.id.as_str();
    // Not approved yet: the session check is not even asked.
    let asked = std::sync::atomic::AtomicBool::new(false);
    let e = svc.redeem_checked(id, &s.exact, "conv-a", Some("ssh-1"), || async { asked.store(true, std::sync::atomic::Ordering::SeqCst); true }).await.unwrap_err();
    assert!(e.contains("not decided yet") && !asked.load(std::sync::atomic::Ordering::SeqCst), "{e}");
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    let e = svc.redeem_checked(id, &s.exact, "conv-a", Some("ssh-1"), || async { false }).await.unwrap_err();
    assert!(e.contains("no longer describes what the command would do"), "{e}");
    let after = svc.status("conv-a", id).unwrap();
    assert_eq!(after.state, State::Withdrawn);
    assert!(!after.used);
    assert!(svc.redeem_checked(id, &s.exact, "conv-a", Some("ssh-1"), || async { true }).await.is_err(), "not retryable");
    let reasons: Vec<String> = fx.records().iter().filter(|r| r["kind"] == "approval_redeem_refused").map(|r| r["data"]["reason"].as_str().unwrap().to_string()).collect();
    assert_eq!(reasons, ["pending", "session_changed", "session_changed"]);
    // Unchanged: used once.
    let st = svc.hold(&s, report(3)).unwrap();
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    svc.redeem_checked(st.id.as_str(), &s.exact, "conv-a", Some("ssh-1"), || async { true }).await.unwrap();
    assert!(svc.status("conv-a", st.id.as_str()).unwrap().used);
    fx.verify();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_the_login_cancels_every_pending_hold_as_the_application() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let a = svc.hold(&spec("rm -rf a", "conv-a", Some("ssh-1")), report(3)).unwrap();
    let b = svc.hold(&spec("rm -rf b", "conv-a", Some("ssh-1")), report(4)).unwrap();
    let decided = svc.hold(&spec("rm -rf c", "conv-a", Some("ssh-1")), report(5)).unwrap();
    panel.decide(&decided.id, PanelDecision::Approve).unwrap();
    let origin = panel.origin(&a.id).unwrap();
    assert_eq!((origin.origin.as_str(), origin.cwd), ("ssh run", None));

    assert_eq!(panel.cancel_all_pending(), 2);
    assert!(panel.pending().is_empty());
    for id in [&a.id, &b.id] {
        assert_eq!(svc.status("conv-a", id.as_str()).unwrap().state, State::Cancelled);
    }
    assert_eq!(svc.status("conv-a", decided.id.as_str()).unwrap().state, State::Approved, "a decided hold is left alone");
    let by: Vec<(String, String)> = fx
        .records()
        .into_iter()
        .filter(|r| r["kind"] == "approval_decision")
        .map(|r| (r["data"]["decided_by"].as_str().unwrap().to_string(), r["data"]["via"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(by, [("user".into(), "panel".into()), ("application".into(), "end_of_login".into()), ("application".into(), "end_of_login".into())]);
    fx.verify();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_window_a_call_is_refused_with_its_impact_and_a_detach_cancels_the_pending_holds() {
    use partnerit_approvals::{HoldError, Operator};
    use std::sync::atomic::{AtomicBool, Ordering};
    let fx = Fx::new();
    let audit = Arc::new(Writer::open(fx.dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
    let here = Arc::new(AtomicBool::new(true));
    let h = here.clone();
    let operator = Operator::new(Arc::new(move || h.load(Ordering::SeqCst)), Arc::new(NoRedaction));
    operator.set_audit(Some((audit.clone(), Some("user-test".into()))));
    let mut cfg = Config::new(Arc::new(NoRedaction), Some("user-test".into()));
    cfg.operator = operator.clone();
    let (svc, panel) = Approvals::new(audit, cfg);

    // Attached: held as always. Then the window detaches: the pending hold is cancelled at once, and the agent's wait
    // says why.
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));
    let st = svc.hold(&s, report(7)).unwrap();
    here.store(false, Ordering::SeqCst);
    assert_eq!(panel.cancel_pending_without_window(), 1);
    let w = svc.wait("conv-a", st.id.as_str(), Duration::from_secs(1)).await.unwrap();
    assert_eq!(w.state, State::Cancelled);
    let text = svc.text_for(&w);
    assert!(text.contains("no operator window is connected") && !text.contains("pressed Cancel"), "{text}");

    // No window: refused at once, nothing held, the impact in the refusal.
    let e = svc.hold(&spec("rm -rf dist", "conv-a", Some("ssh-1")), report(3)).unwrap_err();
    assert_eq!(e, HoldError::NoOperatorWindow { summary: "delete 3 files (about 4.0 KB)".into() });
    assert!(e.agent_text().contains("delete 3 files") && e.agent_text().contains("NOTHING ran"));
    assert!(panel.pending().is_empty(), "nothing waits");
    let local = HoldSpec { origin: "local shell".into(), session: None, ..spec("git reset --hard", "conv-b", None) };
    let e = svc.hold_local(&local, "git reset --hard", Vec::new(), None).unwrap_err();
    assert!(matches!(&e, HoldError::NoOperatorWindow { summary } if summary.contains("remove") && summary.contains("not measured")), "{e:?}");
    assert!(panel.pending().is_empty());

    let steps = operator.refused_steps();
    assert_eq!(
        steps.iter().map(|s| (s.kind.as_str(), s.conversation.as_deref())).collect::<Vec<_>>(),
        [("approval", Some("conv-a")), ("approval", Some("conv-a")), ("approval", Some("conv-b"))]
    );
    assert!(steps[1].summary.contains("rm -rf dist") && steps[1].summary.contains("delete 3 files"));
    let records = fx.records();
    assert_eq!(records.iter().filter(|r| r["kind"] == "operator_step_refused").count(), 3);
    let decision = records.iter().find(|r| r["kind"] == "approval_decision").unwrap();
    assert_eq!((decision["data"]["decided_by"].as_str(), decision["data"]["via"].as_str()), (Some("application"), Some("no_operator_window")));
    fx.verify();
}

/// job-7qhx.15: what the window reads about a hold that no longer waits: state, reason and time, for every way it can
/// end; a late decision changes neither the state nor the recorded source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_that_ended_says_how_why_and_when() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let hold = |cmd: &str, conv: &str| svc.hold(&spec(cmd, conv, Some("ssh-1")), report(1)).unwrap().id;
    let approved = hold("rm -rf a", "conv-a");
    let cancelled = hold("rm -rf b", "conv-a");
    let of_ended_agent = hold("rm -rf c", "conv-a");
    let of_other = hold("rm -rf d", "conv-b");
    assert!(panel.ended().is_empty() && panel.ended_of(&approved).is_none(), "a pending hold has not ended");
    panel.decide(&approved, PanelDecision::Approve).unwrap();
    panel.decide(&cancelled, PanelDecision::Cancel).unwrap();
    assert_eq!(panel.cancel_pending_of("conv-a"), 1);
    assert_eq!(panel.pending().iter().map(|s| s.id.clone()).collect::<Vec<_>>(), [of_other.clone()], "another agent's hold goes on waiting");
    // Too late: nothing changes, and the record keeps its source.
    assert!(panel.decide(&of_ended_agent, PanelDecision::Approve).is_err());
    assert_eq!(panel.cancel_all_pending(), 1);
    let ended = |id| {
        let e = panel.ended_of(id).unwrap();
        assert!(e.ended_ms >= before, "{e:?}");
        (e.status.state, e.reason)
    };
    assert_eq!(ended(&approved), (State::Approved, "panel"));
    assert_eq!(ended(&cancelled), (State::Cancelled, "panel"));
    assert_eq!(ended(&of_ended_agent), (State::Cancelled, "agent_ended"));
    assert_eq!(ended(&of_other), (State::Cancelled, "end_of_login"));
    assert!(svc.redeem(of_ended_agent.as_str(), &spec("rm -rf c", "conv-a", Some("ssh-1")).exact, "conv-a", Some("ssh-1")).is_err());
    // The approved one is withdrawn because its session changed.
    let exact = spec("rm -rf a", "conv-a", Some("ssh-1")).exact;
    svc.redeem_checked(approved.as_str(), &exact, "conv-a", Some("ssh-1"), || async { false }).await.unwrap_err();
    assert_eq!(ended(&approved), (State::Withdrawn, "session_changed"));
    let by: Vec<(String, String)> = fx
        .records()
        .into_iter()
        .filter(|r| r["kind"] == "approval_decision")
        .map(|r| (r["data"]["decided_by"].as_str().unwrap().to_string(), r["data"]["via"].as_str().unwrap().to_string()))
        .collect();
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(by, [s("user", "panel"), s("user", "panel"), s("application", "agent_ended"), s("application", "end_of_login")]);

    // Bounded.
    for i in 0..partnerit_approvals::MAX_ENDED + 3 {
        let id = hold(&format!("rm -rf n{i}"), "conv-a");
        panel.decide(&id, PanelDecision::Cancel).unwrap();
    }
    assert_eq!(panel.ended().len(), partnerit_approvals::MAX_ENDED);
    fx.verify();
}

/// job-7qhx.15: nothing that expired can be approved or run, the window reads it as timed out, and a call repeated after
/// its approval expired unused is held anew instead of finding the dead approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_hold_is_never_approved_and_an_expired_approval_is_not_found_again() {
    let fx = Fx::new();
    let limit = Duration::from_millis(400);
    let (svc, panel) = fx.service(limit);
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));
    let st = svc.hold(&s, report(1)).unwrap();
    tokio::time::sleep(limit + Duration::from_millis(50)).await;
    assert_eq!(panel.decide(&st.id, PanelDecision::Approve), Err(partnerit_gate::hold::DecideError::AlreadyDecided(State::TimedOut)));
    let e = panel.ended_of(&st.id).unwrap();
    assert_eq!((e.status.state, e.reason), (State::TimedOut, "no_answer"));
    assert!(svc.redeem(st.id.as_str(), &s.exact, "conv-a", Some("ssh-1")).is_err());
    assert!(!fx.kinds().iter().any(|k| k == "approval_approved" || k == "approval_decision" || k == "approval_used"), "{:?}", fx.kinds());

    let st = svc.hold(&s, report(1)).unwrap();
    panel.decide(&st.id, PanelDecision::Approve).unwrap();
    assert!(svc.existing(&s.exact, "conv-a", Some("ssh-1")).is_some());
    tokio::time::sleep(limit + Duration::from_millis(50)).await;
    assert!(svc.existing(&s.exact, "conv-a", Some("ssh-1")).is_none());
    let w = svc.wait("conv-a", st.id.as_str(), Duration::ZERO).await.unwrap();
    assert!(svc.text_for(&w).contains("the approval has expired"), "{}", svc.text_for(&w));
    fx.verify();
}

/// job-quyf: a call that is held again leaves one question. The older one is withdrawn with its reason, a decision that comes
/// for it is refused as ended, and an approval given to it does not carry over to the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_hold_of_the_same_call_replaces_the_older_one() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let s = spec("rm -rf build", "conv-a", Some("ssh-1"));
    // Neither another command, nor another session or conversation.
    let others = [spec("rm -rf other", "conv-a", Some("ssh-1")), spec("rm -rf build", "conv-a", Some("ssh-2")), spec("rm -rf build", "conv-b", Some("ssh-1"))].map(|o| svc.hold(&o, report(1)).unwrap().id);
    let first = svc.hold(&s, report(1)).unwrap().id;
    let waiting = {
        let (svc, id) = (svc.clone(), first.clone());
        tokio::spawn(async move { svc.wait("conv-a", id.as_str(), Duration::from_secs(20)).await.unwrap() })
    };
    let second = svc.hold(&s, report(2)).unwrap().id;
    let pending: Vec<_> = panel.pending().into_iter().map(|p| p.id).filter(|id| !others.contains(id)).collect();
    assert_eq!(pending, [second.clone()], "one question for the call");
    assert_eq!(panel.pending().len(), 4);

    // The person's click on the older question: refused, with how it ended.
    assert_eq!(panel.decide(&first, PanelDecision::Approve), Err(partnerit_gate::hold::DecideError::AlreadyDecided(State::Cancelled)));
    let e = panel.ended_of(&first).unwrap();
    assert_eq!((e.status.state, e.reason), (State::Cancelled, "replaced"));
    assert_eq!(svc.status("conv-a", second.as_str()).unwrap().state, State::Pending, "the decision is not one on the new question");
    // The agent that waited for it is told which one to wait for.
    let text = svc.text_for(&waiting.await.unwrap());
    assert!(text.contains(second.as_str()) && text.contains("did NOT run") && !text.contains("Cancel"), "{text}");
    let text = svc.redeem(first.as_str(), &s.exact, "conv-a", Some("ssh-1")).unwrap_err();
    assert!(text.contains(second.as_str()), "{text}");
    let text = svc.redeem(first.as_str(), &s.exact, "conv-b", Some("ssh-1")).unwrap_err();
    assert!(!text.contains(second.as_str()), "another conversation learns nothing: {text}");

    // Approved just before the call is held again.
    panel.decide(&second, PanelDecision::Approve).unwrap();
    let third = svc.hold(&s, report(3)).unwrap().id;
    let e = panel.ended_of(&second).unwrap();
    assert_eq!((e.status.state, e.reason), (State::Withdrawn, "session_changed"));
    for id in [&first, &second, &third] {
        assert!(svc.redeem(id.as_str(), &s.exact, "conv-a", Some("ssh-1")).is_err(), "nobody has approved the new question");
    }
    assert!(svc.redeem_matching(&s.exact, "conv-a", Some("ssh-1")).is_none());
    panel.decide(&third, PanelDecision::Approve).unwrap();
    svc.redeem(third.as_str(), &s.exact, "conv-a", Some("ssh-1")).unwrap();
    // A used approval is no older question.
    svc.hold(&s, report(3)).unwrap();
    assert!(svc.status("conv-a", third.as_str()).unwrap().used);

    let records = fx.records();
    let decision = records.iter().find(|r| r["kind"] == "approval_decision" && r["data"]["approval_id"] == first.as_str()).unwrap();
    assert_eq!(decision["data"], serde_json::json!({"approval_id": first.as_str(), "decision": "cancel", "decided_by": "application", "via": "replaced", "replaced_by": second.as_str()}));
    assert_eq!(records.iter().filter(|r| r["kind"] == "approval_approved").count(), 2);
    fx.verify();
}

/// The person decides while the call is held again: either decision order leaves one question and nothing approved unseen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_in_the_same_moment_counts_for_the_older_question_only() {
    let fx = Fx::new();
    let (svc, panel) = fx.service(Duration::from_secs(600));
    let panel = Arc::new(panel);
    for i in 0..40 {
        let s = spec(&format!("rm -rf b{i}"), "conv-a", Some("ssh-1"));
        let old = svc.hold(&s, report(1)).unwrap().id;
        let (p, id) = (panel.clone(), old.clone());
        let decided = tokio::task::spawn_blocking(move || p.decide(&id, PanelDecision::Approve));
        let new = svc.hold(&s, report(2)).unwrap().id;
        let decided = decided.await.unwrap();
        let end = panel.ended_of(&old).unwrap();
        match decided {
            Ok(_) => assert_eq!((end.status.state, end.reason), (State::Withdrawn, "session_changed")),
            Err(_) => assert_eq!((end.status.state, end.reason), (State::Cancelled, "replaced")),
        }
        assert_eq!(svc.status("conv-a", new.as_str()).unwrap().state, State::Pending);
        assert!(svc.redeem(old.as_str(), &s.exact, "conv-a", Some("ssh-1")).is_err());
    }
    fx.verify();
}
