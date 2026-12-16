//! The hold flow with an injected clock: Cancel, Proceed, no decision, single use, binding,
//! two-phase wait, observer events, and the texts for the agent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use partnerit_gate::agent_text;
use partnerit_gate::hold::{Binding, DecideError, RedeemError};
use partnerit_gate::report::{Note, Outcome, Report, Section};
use partnerit_gate::{ApprovalId, Decision, Gate, GateEvent, GateEventKind, HoldRequest, ManualClock, Observer, State};

#[derive(Default)]
struct Recorder(Mutex<Vec<(GateEventKind, String, String)>>);

impl Observer for Recorder {
    fn event(&self, e: &GateEvent) {
        self.0.lock().unwrap().push((e.kind, e.id.to_string(), e.summary.clone()));
    }
}

impl Recorder {
    fn kinds(&self, id: &ApprovalId) -> Vec<GateEventKind> {
        self.0.lock().unwrap().iter().filter(|(_, i, _)| i == id.as_str()).map(|(k, _, _)| *k).collect()
    }
}

const LIMIT: Duration = Duration::from_secs(600);

fn report() -> Report {
    Report {
        sections: vec![Section {
            title: "rm -rf".into(),
            server: Some("web01:/srv".into()),
            command: "rm -rf build".into(),
            outcome: Outcome::RemoveFiles { files: 3, bytes: 3072, capped_at: None },
            items: vec!["build/a".into(), "build/b".into(), "build/c".into()],
            more: 0,
            notes: vec![Note::Paths { targets: vec!["build".into()] }],
        }],
    }
}

fn request(command: &str) -> HoldRequest {
    HoldRequest { command: command.into(), conversation: "conv-test-1".into(), session: Some("ai-web01".into()), forced: false, report: report() }
}

fn gate() -> (Gate<ManualClock>, ManualClock, Arc<Recorder>) {
    let clock = ManualClock::new(1_000);
    let rec = Arc::new(Recorder::default());
    (Gate::new(clock.clone(), rec.clone()), clock, rec)
}

#[tokio::test]
async fn cancel_refuses_with_the_summary() {
    let (g, _, rec) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    assert_eq!(g.status(&id).unwrap().state, State::Pending);
    assert_eq!(g.decide(&id, Decision::Cancel), Ok(State::Cancelled));
    let s = g.wait(&id, Duration::ZERO).await.unwrap();
    assert_eq!(s.state, State::Cancelled);
    let text = agent_text::for_status(&s);
    assert_eq!(text, "The approval gate held this command and did NOT run it (web01:/srv): the user pressed Cancel. The effect would have been: delete 3 files (about 3.0 KB). Do not retry unless the user asks for it.");
    assert_eq!(g.decide(&id, Decision::Proceed), Err(DecideError::AlreadyDecided(State::Cancelled)));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::NotApproved(State::Cancelled)));
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::Cancelled]);
}

#[tokio::test]
async fn proceed_is_single_use_and_bound() {
    let (g, _, rec) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::NotApproved(State::Pending)));
    assert_eq!(g.decide(&id, Decision::Proceed), Ok(State::Approved));
    let s = g.status(&id).unwrap();
    assert_eq!(agent_text::for_status(&s), format!("The user approved the command (web01:/srv). Repeat the same call with approval {id} to run it. The approval is valid once, only for this exact command, conversation and session."));
    // Not valid for a different command, conversation or session; a mismatch does not use it up.
    assert_eq!(g.redeem(&id, "rm -rf build2", "conv-test-1", Some("ai-web01")), Err(RedeemError::Mismatch(Binding::Command)));
    assert_eq!(g.redeem(&id, "rm -rf build ", "conv-test-1", Some("ai-web01")), Err(RedeemError::Mismatch(Binding::Command)));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-2", Some("ai-web01")), Err(RedeemError::Mismatch(Binding::Conversation)));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-db01")), Err(RedeemError::Mismatch(Binding::Session)));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", None), Err(RedeemError::Mismatch(Binding::Session)));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Ok(()));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::AlreadyUsed));
    assert!(g.status(&id).unwrap().used);
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::Approved, GateEventKind::Used]);
    assert_eq!(g.redeem(&ApprovalId::from("ap-0-none"), "x", "conv-test-1", None), Err(RedeemError::NotFound));
}

#[tokio::test]
async fn redacted_display_but_exact_binding() {
    // Two different commands with the same redacted display text are told apart.
    let (g, _, _) = gate();
    let id = g.hold(request("deploy --token [hidden]"), "deploy --token FAKE-TOKEN-1");
    g.decide(&id, Decision::Proceed).unwrap();
    assert_eq!(g.redeem(&id, "deploy --token FAKE-TOKEN-2", "conv-test-1", Some("ai-web01")), Err(RedeemError::Mismatch(Binding::Command)));
    assert_eq!(g.redeem(&id, "deploy --token FAKE-TOKEN-1", "conv-test-1", Some("ai-web01")), Ok(()));
}

#[tokio::test]
async fn no_decision_times_out_at_the_limit_not_earlier() {
    let (g, clock, rec) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    clock.advance(LIMIT - Duration::from_millis(1));
    assert_eq!(g.status(&id).unwrap().state, State::Pending);
    assert_eq!(g.status(&id).unwrap().remaining, Duration::from_millis(1));
    clock.advance(Duration::from_millis(1));
    // `now - start > limit` in the original: exactly at the limit it is still pending.
    assert_eq!(g.status(&id).unwrap().state, State::Pending);
    assert_eq!(g.expire_due(), 0);
    clock.advance(Duration::from_millis(1));
    assert_eq!(g.expire_due(), 1);
    assert_eq!(g.expire_due(), 0);
    let s = g.status(&id).unwrap();
    assert_eq!(s.state, State::TimedOut);
    assert!(agent_text::for_status(&s).contains("did NOT run it (web01:/srv): no answer within 10 minutes."));
    // A Proceed after the limit does not count.
    assert_eq!(g.decide(&id, Decision::Proceed), Err(DecideError::AlreadyDecided(State::TimedOut)));
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::TimedOut]);
}

#[tokio::test]
async fn decide_checks_the_limit_itself() {
    let (g, clock, rec) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    clock.advance(LIMIT + Duration::from_millis(1));
    assert_eq!(g.decide(&id, Decision::Proceed), Err(DecideError::AlreadyDecided(State::TimedOut)));
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::TimedOut]);
}

#[tokio::test]
async fn approval_expires_when_not_used_in_time() {
    let (g, clock, _) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    g.decide(&id, Decision::Proceed).unwrap();
    clock.advance(LIMIT + Duration::from_millis(1));
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::Expired));
}

/// Lets spawned tasks run until they block.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn wait_returns_on_decision() {
    let (g, _, _) = gate();
    let g = Arc::new(g);
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    // Phase one returns at once.
    assert!(agent_text::held(&id, &g.status(&id).unwrap().summary).starts_with(&format!("The application is holding this command for the user's approval (approval {id}); it has NOT run.")));
    let waiter = tokio::spawn({
        let (g, id) = (g.clone(), id.clone());
        async move { g.wait(&id, Duration::from_secs(60)).await }
    });
    settle().await;
    assert!(!waiter.is_finished());
    g.decide(&id, Decision::Proceed).unwrap();
    let s = tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap().unwrap();
    assert_eq!(s.state, State::Approved);
}

#[tokio::test]
async fn wait_returns_pending_at_max_wait() {
    let (g, clock, _) = gate();
    let g = Arc::new(g);
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    let waiter = tokio::spawn({
        let (g, id) = (g.clone(), id.clone());
        async move { g.wait(&id, Duration::from_secs(30)).await }
    });
    settle().await;
    clock.advance(Duration::from_secs(29));
    settle().await;
    assert!(!waiter.is_finished());
    clock.advance(Duration::from_secs(1));
    let s = tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap().unwrap();
    assert_eq!(s.state, State::Pending);
    assert_eq!(s.remaining, LIMIT - Duration::from_secs(30));
    assert!(agent_text::for_status(&s).starts_with(&format!("The user has not decided yet (approval {id}; refused automatically in 9 min 30 s).")));
    // An unknown approval.
    assert!(g.wait(&ApprovalId::from("ap-0-none"), Duration::ZERO).await.is_none());
}

#[tokio::test]
async fn wait_returns_timed_out_at_the_hold_limit() {
    let (g, clock, rec) = gate();
    let g = Arc::new(g);
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    let waiter = tokio::spawn({
        let (g, id) = (g.clone(), id.clone());
        async move { g.wait(&id, Duration::from_secs(3600)).await }
    });
    settle().await;
    clock.advance(LIMIT);
    settle().await;
    assert!(!waiter.is_finished(), "timed out at the limit, one moment too early");
    clock.advance(Duration::from_millis(1));
    let s = tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap().unwrap();
    assert_eq!(s.state, State::TimedOut);
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::TimedOut]);
}

#[tokio::test]
async fn several_holds_and_events_in_order() {
    let (g, clock, rec) = gate();
    let a = g.hold(request("rm -rf a"), "rm -rf a");
    let b = g.hold(request("rm -rf b"), "rm -rf b");
    let c = g.hold(request("rm -rf c"), "rm -rf c");
    assert_ne!(a, b);
    assert_eq!(g.pending().iter().map(|s| s.id.clone()).collect::<Vec<_>>(), [a.clone(), b.clone(), c.clone()]);
    g.decide(&b, Decision::Cancel).unwrap();
    g.decide(&a, Decision::Proceed).unwrap();
    clock.advance(LIMIT + Duration::from_millis(1));
    g.expire_due();
    let all: Vec<(GateEventKind, String)> = rec.0.lock().unwrap().iter().map(|(k, i, _)| (*k, i.clone())).collect();
    let s = |id: &ApprovalId| id.to_string();
    assert_eq!(
        all,
        [
            (GateEventKind::Requested, s(&a)),
            (GateEventKind::Requested, s(&b)),
            (GateEventKind::Requested, s(&c)),
            (GateEventKind::Cancelled, s(&b)),
            (GateEventKind::Approved, s(&a)),
            (GateEventKind::TimedOut, s(&c)),
        ]
    );
    assert!(rec.0.lock().unwrap().iter().all(|(_, _, summary)| summary == "delete 3 files (about 3.0 KB)"));
    assert!(g.pending().is_empty());
    clock.advance(Duration::from_secs(10));
    assert_eq!(g.prune(Duration::from_secs(5)), 3);
    assert!(g.status(&a).is_none());
}

#[test]
fn texts_for_the_agent() {
    use partnerit_classify::guard::{assess_posix, powershell_guard, Context};
    use partnerit_classify::{Assessment, Refusal};
    let Assessment::Refused(r) = assess_posix("rm -rf /var/x", Context::Interactive, false) else { panic!() };
    assert!(matches!(r, Refusal::Destructive(_)));
    let t = agent_text::refused(r);
    assert!(t.starts_with("BLOCKED (irreversible operation, rule ") && t.contains("repeat the call with force"), "{t}");
    let Assessment::Refused(r) = assess_posix("exit", Context::Interactive, false) else { panic!() };
    assert!(agent_text::refused(r).starts_with("BLOCKED: this command would end the login shell"));
    let Assessment::Refused(r) = assess_posix("PASSWORD=fake-value-1 ./deploy", Context::Interactive, true) else { panic!() };
    let t = agent_text::refused(r);
    assert!(t.starts_with("BLOCKED (secret on the command line, rule ") && !t.contains("fake-value-1"), "{t}");
    assert!(powershell_guard("Remove-Item C:\\temp\\x -Recurse -Force", false).is_err());
    assert_eq!(agent_text::denied(&[], agent_text::WHY_INTERRUPTED, "delete 1 file (about 10 B)"), "The approval gate held this command and did NOT run it: the turn was interrupted. The effect would have been: delete 1 file (about 10 B). Do not retry unless the user asks for it.");
    assert_eq!(agent_text::where_suffix(&["a:/x".into(), "b:/y".into()]), " (a:/x, b:/y)");
    assert!(agent_text::GUARD_FAILED.contains("not run"));
    let id = ApprovalId::from("ap-1-test");
    assert_eq!(agent_text::not_valid(&id, &RedeemError::AlreadyUsed), "Approval ap-1-test is not valid for this call: it was already used once. The command was NOT run. Do not retry unless the user asks for it.");
}

/// Work package 1.7b: a hold registered before its measurement ends gets its report later; the lookup by binding finds
/// it without an id (the local hook's repeated command carries none).
#[tokio::test]
async fn measuring_hold_gets_its_report_and_is_found_by_binding() {
    let (g, _, rec) = gate();
    let req = HoldRequest { report: Report::default(), session: None, ..request("rm -rf build") };
    let id = g.hold_measuring(req, "local\nrm -rf build", agent_text::MEASURING);
    let s = g.status(&id).unwrap();
    assert!(s.measuring && s.report.sections.is_empty() && s.summary == agent_text::MEASURING);
    assert_eq!(g.pending().len(), 1, "the panel sees the hold while it is measured");
    assert!(g.set_report(&id, report()));
    assert!(!g.set_report(&id, report()), "only once");
    let s = g.status(&id).unwrap();
    assert!(!s.measuring && s.summary == "delete 3 files (about 3.0 KB)");
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::Measured]);

    let found = g.matching("local\nrm -rf build", "conv-test-1", None);
    assert_eq!(found.iter().map(|s| &s.id).collect::<Vec<_>>(), [&id]);
    assert!(g.matching("local\nrm -rf build ", "conv-test-1", None).is_empty(), "exact text only");
    assert!(g.matching("local\nrm -rf build", "conv-other", None).is_empty());
    assert!(g.matching("local\nrm -rf build", "conv-test-1", Some("ai-web01")).is_empty());
    // A second hold of the same binding comes first.
    let id2 = g.hold(HoldRequest { session: None, ..request("rm -rf build") }, "local\nrm -rf build");
    assert_eq!(g.matching("local\nrm -rf build", "conv-test-1", None)[0].id, id2);

    // The approved text for a command of the agent's own shell says to repeat it unchanged, not to pass an id.
    g.decide(&id, Decision::Proceed).unwrap();
    let t = agent_text::for_status(&g.status(&id).unwrap());
    assert!(t.contains("Run exactly the same shell command again") && !t.contains("Repeat the same call with approval"), "{t}");
    let t = agent_text::for_status(&{
        let i = g.hold(request("rm -rf build"), "x");
        g.decide(&i, Decision::Proceed).unwrap();
        g.status(&i).unwrap()
    });
    assert!(t.contains("Repeat the same call with approval"), "{t}");
}

/// Work package 1.7b review: a check that does not use the approval up, the withdrawal of an approval whose session
/// changed, and the configured limit in the time-out text.
#[tokio::test]
async fn check_withdraw_and_the_configured_limit() {
    let (g, clock, rec) = gate();
    let id = g.hold(request("rm -rf build"), "rm -rf build");
    assert_eq!(g.check_redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::NotApproved(State::Pending)));
    assert!(!g.withdraw(&id), "only an approved one");
    g.decide(&id, Decision::Proceed).unwrap();
    assert_eq!(g.check_redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Ok(()));
    assert_eq!(g.check_redeem(&id, "rm -rf other", "conv-test-1", Some("ai-web01")), Err(RedeemError::Mismatch(Binding::Command)));
    assert!(!g.status(&id).unwrap().used, "a check does not use it");
    assert!(g.withdraw(&id));
    assert!(!g.withdraw(&id), "once");
    let s = g.status(&id).unwrap();
    assert_eq!(s.state, State::Withdrawn);
    assert!(!s.used);
    assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", Some("ai-web01")), Err(RedeemError::NotApproved(State::Withdrawn)));
    assert_eq!(rec.kinds(&id), [GateEventKind::Requested, GateEventKind::Approved, GateEventKind::Withdrawn]);
    assert!(agent_text::for_status(&s).contains("the approval no longer describes what the command would do"), "{}", agent_text::for_status(&s));
    assert!(agent_text::not_valid(&id, &RedeemError::NotApproved(State::Withdrawn)).contains("send the call again without approval"));

    // A gate with a 90-second limit says so in the time-out text.
    let g2: Gate<ManualClock> = Gate::new(clock.clone(), Arc::new(partnerit_gate::hold::NoObserver)).with_limit(Duration::from_secs(90));
    let id2 = g2.hold(request("rm -rf build"), "rm -rf build");
    clock.advance(Duration::from_secs(91));
    let s = g2.wait(&id2, Duration::ZERO).await.unwrap();
    assert_eq!(s.state, State::TimedOut);
    let t = agent_text::for_status(&s);
    assert!(t.contains("no answer within 1 min 30 s") && !t.contains("10 minutes"), "{t}");
    assert_eq!(agent_text::limit_text(Duration::from_secs(600)), "10 minutes");
}

/// job-7qhx.15: an approval nobody used in time reads as expired, and the agent is not told to repeat the call; the list
/// of what no longer waits is bounded and has the latest first.
#[tokio::test]
async fn an_unused_approval_expires_and_the_ended_list_is_bounded() {
    let (g, clock, _) = gate();
    for session in [Some("ai-web01".to_string()), None] {
        let id = g.hold(HoldRequest { session: session.clone(), ..request("rm -rf build") }, "rm -rf build");
        g.decide(&id, Decision::Proceed).unwrap();
        clock.advance(LIMIT);
        assert!(!g.status(&id).unwrap().expired, "at the limit it is still valid, as `redeem` says");
        assert_eq!(g.check_redeem(&id, "rm -rf build", "conv-test-1", session.as_deref()), Ok(()));
        clock.advance(Duration::from_millis(1));
        let s = g.wait(&id, Duration::ZERO).await.unwrap();
        assert!(s.expired && s.state == State::Approved && !s.used);
        assert_eq!(g.redeem(&id, "rm -rf build", "conv-test-1", session.as_deref()), Err(RedeemError::Expired));
        let t = agent_text::for_status(&s);
        assert!(t.contains("did NOT run") && t.contains("the approval has expired") && t.contains("Do not retry"), "{t}");
        assert!(!t.contains("Repeat the same call") && !t.contains("Run exactly"), "{t}");
    }
    assert_eq!(g.prune(Duration::ZERO), 2);

    let a = g.hold(request("rm -rf a"), "rm -rf a");
    let b = g.hold(request("rm -rf b"), "rm -rf b");
    clock.advance(Duration::from_secs(1));
    g.decide(&b, Decision::Cancel).unwrap();
    let waits = g.hold(request("rm -rf c"), "rm -rf c");
    clock.advance(LIMIT);
    let ids = |max| g.ended(max).iter().map(|s| (s.id.clone(), s.state)).collect::<Vec<_>>();
    assert_eq!(ids(10), [(a.clone(), State::TimedOut), (b, State::Cancelled)]);
    assert_eq!(ids(1), [(a, State::TimedOut)]);
    assert_eq!(g.status(&waits).unwrap().state, State::Pending);
}
