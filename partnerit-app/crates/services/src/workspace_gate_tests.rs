//! The gate with a registry, a launch table and a queue of its own; the window is the test, the sessions are facts.

use super::*;
use crate::handover::{SessionsQuestionView, EVENT};
use crate::operator::NO_OPERATOR_WINDOW;
use crate::ui::UiPort;
use partnerit_audit::{SystemClock, WriterConfig};
use partnerit_mcp::{CliKind, HostConfig, LaunchEnd};
use partnerit_systems::{Fingerprint, FingerprintKind};
use serde_json::value::RawValue;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
struct Page(Mutex<Vec<(String, Value)>>);

impl UiPort for Page {
    fn emit(&self, event: &str, payload: &RawValue) {
        self.0.lock().unwrap().push((event.into(), serde_json::from_str(payload.get()).unwrap()));
    }
}

#[derive(Default)]
struct Sessions(Mutex<HashMap<(String, String), Facts>>);

impl SessionFacts for Arc<Sessions> {
    fn facts(&self, protocol: &str, session: &str) -> Option<Facts> {
        self.0.lock().unwrap().get(&(protocol.to_string(), session.to_string())).cloned()
    }
}

struct Fx {
    dir: tempfile::TempDir,
    host: Arc<partnerit_mcp::Host>,
    registry: Arc<Registry>,
    sessions: Arc<Sessions>,
    page: Arc<Page>,
    here: Arc<AtomicBool>,
    handover: Arc<HandOver>,
    gate: Arc<WindowGate>,
    announced: Arc<Mutex<Vec<String>>>,
    /// The agent's workspace, and another one with a host in it.
    mine: String,
    other: String,
    theirs: Host,
}

fn key(n: u8) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeKeyOfTheGateTests{n}")).unwrap()
}

fn evidence(host: &str, name: &str, n: u8) -> Evidence {
    Evidence::new(host, 22, Some(name), vec![key(n)])
}

fn conv(n: &str) -> ConversationId {
    ConversationId::native(&format!("conv-gate-{n}-00000000000000000000")).unwrap()
}

fn fx_with(limit: Duration) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-gate".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let host = partnerit_mcp::Host::new(HostConfig { app_version: "test".into(), user_id: None }, audit.clone());
    let registry = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let mine = registry.create_workspace("Alpha", None, "user-test").unwrap().id;
    let top = registry.create_workspace("Customers", None, "user-test").unwrap().id;
    let other = registry.create_workspace("Beta", Some(&top), "user-test").unwrap().id;
    let Observation::New { host: theirs } = registry.observe(&evidence("db01.example.test", "db01", 1)).unwrap() else { panic!("a new host") };
    registry.set_host_workspace(&theirs.id, Some(&other)).unwrap();
    let page = Arc::new(Page::default());
    let handover = HandOver::new(audit.clone(), Some("user-test".into()), page.clone());
    let (operator, here) = crate::operator::switchable();
    handover.set_operator(operator);
    let sessions = Arc::new(Sessions::default());
    let announced = Arc::new(Mutex::new(Vec::new()));
    let told = announced.clone();
    let gate = WindowGate::with_limit(&host, Some(registry.clone()), Box::new(sessions.clone()), handover.clone(), audit, Some("user-test".into()), Box::new(move |h| told.lock().unwrap().push(h.id.clone())), limit);
    Fx { dir, host, registry, sessions, page, here, handover, gate, announced, mine, other, theirs }
}

fn fx() -> Fx {
    fx_with(Duration::from_secs(60))
}

impl Fx {
    /// An agent that runs in "Alpha".
    fn agent(&self, n: &str) -> ConversationId {
        let c = conv(n);
        self.host.launches().register_in(&c, CliKind::Claude, Some(self.mine.clone())).unwrap();
        c
    }

    fn session(&self, protocol: &str, name: &str, facts: Facts) {
        self.sessions.0.lock().unwrap().insert((protocol.into(), name.into()), facts);
    }

    fn connect(&self, who: &ConversationId, target: &str) -> tokio::task::JoinHandle<Result<(), GateRefusal>> {
        let (gate, who, to) = (self.gate.clone(), who.clone(), vec![Address::new(target, Some("admin"))]);
        tokio::spawn(async move { gate.before_connect(&who, &to, "ssh").await })
    }

    fn identify(&self, who: &ConversationId, session: &str) -> tokio::task::JoinHandle<Result<(), GateRefusal>> {
        let (gate, who, session) = (self.gate.clone(), who.clone(), session.to_string());
        tokio::spawn(async move { gate.identified(&who, "ssh", &session).await })
    }

    fn questions(&self) -> Vec<ConnectQuestionView> {
        self.handover.view().questions.into_iter().filter_map(|q| if let SessionsQuestionView::Connect(q) = q { Some(q) } else { None }).collect()
    }

    async fn question(&self) -> ConnectQuestionView {
        for _ in 0..400 {
            if let Some(q) = self.questions().into_iter().next() {
                return q;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no question was asked")
    }

    fn records(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default();
        text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|r| r["kind"].as_str().is_some_and(|k| k.starts_with(KIND))).collect()
    }

    fn outcomes(&self) -> Vec<String> {
        self.records().iter().filter(|r| r["kind"] == ANSWERED).map(|r| r["data"]["outcome"].as_str().unwrap().to_string()).collect()
    }

    fn granted(&self, who: &ConversationId) -> Vec<String> {
        self.host.launches().scope(who).granted
    }
}

fn own(who: &ConversationId, address: &str, evidence: Option<Evidence>, passed: bool) -> Facts {
    Facts { standing: SessionStanding { opener: Some(who.clone()), delegate: None, passed, address: address.into(), account: Some("admin".into()) }, evidence, ..Facts::default() }
}

/// Nothing for the agent names what is outside.
fn says_nothing(r: &GateRefusal) {
    for word in ["db01", "Beta", "Alpha", "Customers"] {
        assert!(!r.message.contains(word), "{word} in: {}", r.message);
    }
}

#[tokio::test]
async fn an_agent_without_a_workspace_is_never_asked_about_and_never_waits() {
    let f = fx();
    let free = conv("free");
    f.host.launches().register(&free, CliKind::Claude).unwrap();
    for who in [&free, &conv("nobody")] {
        assert!(!f.gate.scoped(who));
        f.gate.before_connect(who, &[Address::new("db01.example.test:22", None)], "ssh").await.unwrap();
        f.gate.identified(who, "ssh", "no-such-session").await.unwrap();
        f.gate.records(who, "kubernetes", std::slice::from_ref(&f.theirs.id)).await.unwrap();
        assert!(f.gate.usable(who, "ssh", "no-such-session"));
        assert!(f.gate.outside_of_origin(who, "https://db01.example.test").is_none());
    }
    assert!(f.page.0.lock().unwrap().is_empty() && f.records().is_empty());
}

#[tokio::test]
async fn an_outside_address_is_asked_about_once_and_the_yes_lasts_until_the_launch_ends() {
    let f = fx();
    let a = f.agent("a");
    let call = f.connect(&a, "DB01.example.test:2222");
    let q = f.question().await;
    assert_eq!((q.kind, q.stage, q.protocol.as_str(), q.address.as_str(), q.account.as_deref()), ("workspace_connect", "address", "ssh", "DB01.example.test:2222", Some("admin")));
    assert_eq!((q.agent_workspace.name.as_str(), q.agent_workspace.path.as_slice()), ("Alpha", &["Alpha".to_string()][..]));
    assert_eq!((q.hosts.len(), q.hosts[0].name.as_str(), q.hosts[0].id.as_str()), (1, "db01", f.theirs.id.as_str()));
    assert_eq!(q.hosts[0].workspaces, vec![WorkspaceRef { id: f.other.clone(), name: "Beta".into(), path: vec!["Customers".into(), "Beta".into()] }]);
    assert_eq!((q.conversation.as_str(), q.expires_at_ms - q.asked_at_ms), (a.as_str(), 60_000));
    assert!(!call.is_finished(), "the connect waits: nothing was sent");
    assert_eq!(f.handover.answer(q.id, HandoverChoice::Grant, None), Err(AnswerError::WrongKind));
    assert_eq!(f.handover.answer(q.id, HandoverChoice::Allow, Some(3)), Err(AnswerError::WrongKind));
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    assert_eq!(f.handover.answer(q.id, HandoverChoice::Allow, None), Err(AnswerError::NotFound));
    assert_eq!(f.granted(&a), vec![f.theirs.id.clone()]);
    f.gate.before_connect(&a, &[Address::new("db01.example.test:3389", None)], "rdp").await.unwrap();
    assert!(f.questions().is_empty(), "another protocol, the same host: no second question");
    let recs = f.records();
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r["conversation"] == a.as_str() && r["host"] == f.theirs.id.as_str()), "{recs:?}");
    assert_eq!(recs[0]["data"], json!({"stage": "address", "protocol": "ssh", "address": "DB01.example.test:2222", "workspace": f.mine, "host_workspaces": [f.other], "hosts": [f.theirs.id]}));
    assert_eq!(recs[1]["data"]["outcome"], "allowed");
    let shown = f.page.0.lock().unwrap().clone();
    assert!(shown.iter().all(|(e, _)| e == EVENT));
    assert_eq!(shown.last().unwrap().1["questions"], json!([]));
    // Another agent of the same workspace is asked about for itself.
    let b = f.agent("b");
    let call = f.connect(&b, "db01.example.test");
    let q = f.question().await;
    f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
    call.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn an_address_nobody_has_or_a_host_in_scope_has_is_not_asked_about() {
    let f = fx();
    let a = f.agent("a");
    f.gate.before_connect(&a, &[Address::new("new.example.test:22", None)], "ssh").await.unwrap();
    // Two networks with one private address: the host in scope decides.
    let Observation::New { host } = f.registry.observe(&evidence("10.0.0.5", "web01", 2)).unwrap() else { panic!() };
    f.registry.set_host_workspace(&host.id, Some(&f.mine)).unwrap();
    f.registry.observe(&evidence("10.0.0.5", "other", 3)).unwrap();
    f.gate.before_connect(&a, &[Address::new("10.0.0.5:22", None)], "ssh").await.unwrap();
    assert!(f.records().is_empty());
}

#[tokio::test]
async fn a_refusal_is_not_asked_about_again_at_once() {
    let f = fx();
    let a = f.agent("a");
    for _ in 0..2 {
        // Its time is over.
        f.gate.refusals().iter_mut().for_each(|r| r.until = Instant::now());
        let call = f.connect(&a, "db01.example.test:22");
        let q = f.question().await;
        f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
        let r = call.await.unwrap().unwrap_err();
        assert_eq!((r.outcome, r.kind(), r.exit_code()), (GateOutcome::Refused, "outside_workspace", 10));
        assert!(r.message.contains("Do not ask again") && r.message.contains("another way"), "{}", r.message);
        says_nothing(&r);
    }
    // Twice refused, so for twice as long.
    let left = f.gate.refusals()[0].until - Instant::now();
    assert!(left > REFUSED_FOR && left <= REFUSED_FOR * 2, "{left:?}");
    let shown = f.page.0.lock().unwrap().len();
    for target in ["db01.example.test:22", "db01.example.test:3389"] {
        let r = tokio::time::timeout(Duration::from_secs(5), f.connect(&a, target)).await.expect("no question").unwrap().unwrap_err();
        assert_eq!(r.outcome, GateOutcome::Refused);
    }
    assert_eq!(f.page.0.lock().unwrap().len(), shown, "nothing was shown");
    assert_eq!(f.outcomes(), ["refused"; 4]);
    assert!(f.granted(&a).is_empty());
    // The refusal is the one agent's.
    let b = f.agent("b");
    let call = f.connect(&b, "db01.example.test:22");
    let q = f.question().await;
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
}

#[tokio::test]
async fn an_agent_has_a_bounded_number_of_questions_open() {
    let f = fx();
    let a = f.agent("a");
    let mut calls = Vec::new();
    for n in 0..MAX_OPEN as u8 + 2 {
        let name = format!("srv{n}");
        let Observation::New { host } = f.registry.observe(&evidence(&format!("{name}.example.test"), &name, 20 + n)).unwrap() else { panic!() };
        f.registry.set_host_workspace(&host.id, Some(&f.other)).unwrap();
        calls.push(f.connect(&a, &format!("{name}.example.test:22")));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.questions().len(), MAX_OPEN);
    // The others come when there is room.
    for _ in 0..calls.len() {
        let q = f.question().await;
        f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    }
    for c in calls {
        c.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn no_answer_in_time_refuses() {
    let f = fx_with(Duration::from_millis(200));
    let a = f.agent("a");
    let r = f.connect(&a, "db01.example.test:22").await.unwrap().unwrap_err();
    assert_eq!((r.outcome, r.kind()), (GateOutcome::TimedOut, "timed_out"));
    says_nothing(&r);
    assert!(f.questions().is_empty());
    assert_eq!(f.outcomes(), ["timed_out"]);
}

#[tokio::test]
async fn nobody_at_the_window_refuses_at_once_and_a_window_that_closes_refuses_what_waits() {
    let f = fx();
    let a = f.agent("a");
    let call = f.connect(&a, "db01.example.test:22");
    f.question().await;
    f.here.store(false, Ordering::SeqCst);
    f.handover.refuse_open();
    let r = call.await.unwrap().unwrap_err();
    assert_eq!((r.outcome, r.kind(), r.exit_code()), (GateOutcome::NoOperatorWindow, NO_OPERATOR_WINDOW, 6));
    let shown = f.page.0.lock().unwrap().len();
    let started = Instant::now();
    let r = f.connect(&a, "db01.example.test:22").await.unwrap().unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(1) && r.message.contains(NO_OPERATOR_TEXT), "{}", r.message);
    says_nothing(&r);
    assert_eq!(f.page.0.lock().unwrap().len(), shown, "no question was shown");
    assert_eq!(f.outcomes(), [NO_OPERATOR_WINDOW, NO_OPERATOR_WINDOW]);
}

#[tokio::test]
async fn two_calls_for_one_host_share_the_question_and_a_dropped_one_does_not_take_it_along() {
    let f = fx();
    let a = f.agent("a");
    let first = f.connect(&a, "db01.example.test:22");
    let q = f.question().await;
    let second = f.connect(&a, "db01.example.test:2200");
    let third = f.connect(&a, "db01.example.test");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(f.questions().len(), 1);
    first.abort();
    let _ = first.await;
    assert_eq!(f.questions().len(), 1, "others still wait for it");
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    second.await.unwrap().unwrap();
    third.await.unwrap().unwrap();
    assert_eq!(f.records().len(), 2, "one question, one answer");
}

#[tokio::test]
async fn the_last_waiting_call_takes_the_question_along_and_so_does_the_end_of_the_launch() {
    let f = fx();
    let a = f.agent("a");
    let call = f.connect(&a, "db01.example.test:22");
    let q = f.question().await;
    call.abort();
    let _ = call.await;
    assert!(f.questions().is_empty());
    assert_eq!(f.handover.answer(q.id, HandoverChoice::Allow, None), Err(AnswerError::NotFound));
    let call = f.connect(&a, "db01.example.test:22");
    let q = f.question().await;
    f.host.end_launch_as(&a, &LaunchEnd::by(partnerit_mcp::EndedBy::TabClosed));
    // The person's yes meets a launch that is gone: it allows nothing.
    let _ = f.handover.answer(q.id, HandoverChoice::Allow, None);
    let r = call.await.unwrap().unwrap_err();
    assert_eq!(r.outcome, GateOutcome::ConversationEnded);
    assert!(f.granted(&a).is_empty() && f.questions().is_empty());
    assert_eq!(f.outcomes(), ["conversation_ended", "conversation_ended"]);
    // A launch that ended without an answer, too.
    let b = f.agent("b");
    let call = f.connect(&b, "db01.example.test:22");
    f.question().await;
    f.host.end_launch(&b);
    assert_eq!(call.await.unwrap().unwrap_err().outcome, GateOutcome::ConversationEnded);
}

#[tokio::test]
async fn a_machine_known_by_another_address_is_asked_about_after_the_login() {
    let f = fx();
    let a = f.agent("a");
    f.gate.before_connect(&a, &[Address::new("10.9.9.9:22", None)], "ssh").await.unwrap();
    f.session("ssh", "ai-x", own(&a, "10.9.9.9:22", Some(evidence("10.9.9.9", "db01", 1)), false));
    assert!(!f.gate.usable(&a, "ssh", "ai-x"));
    let call = f.identify(&a, "ai-x");
    let q = f.question().await;
    assert_eq!((q.stage, q.address.as_str(), q.hosts[0].name.as_str()), ("identity", "10.9.9.9:22", "db01"));
    assert!(!f.gate.usable(&a, "ssh", "ai-x"), "not before the answer");
    f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
    let r = call.await.unwrap().unwrap_err();
    says_nothing(&r);
    assert_eq!(f.registry.host(&f.theirs.id).unwrap().addresses.len(), 1, "nothing was recorded");
    f.gate.refusals().clear();
    let call = f.identify(&a, "ai-x");
    let q = f.question().await;
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    f.session("ssh", "ai-x", own(&a, "10.9.9.9:22", Some(evidence("10.9.9.9", "db01", 1)), true));
    assert!(f.gate.usable(&a, "ssh", "ai-x"));
    assert!(f.announced.lock().unwrap().is_empty(), "it is no new host");
}

#[tokio::test]
async fn an_unknown_machine_is_recorded_in_the_workspace_of_the_agent_before_anybody_else_sees_it() {
    let f = fx();
    let a = f.agent("a");
    let seen = evidence("new.example.test", "new01", 7);
    f.session("ssh", "ai-new", own(&a, "new.example.test:22", Some(seen.clone()), false));
    f.gate.identified(&a, "ssh", "ai-new").await.unwrap();
    let Observation::Known { host, .. } = f.registry.observe(&seen).unwrap() else { panic!("the observers find it known") };
    assert_eq!(f.registry.host_workspaces()[&host.id], vec![f.mine.clone()]);
    assert_eq!(*f.announced.lock().unwrap(), vec![host.id.clone()]);
    f.gate.identified(&a, "ssh", "ai-new").await.unwrap();
    assert_eq!(f.announced.lock().unwrap().len(), 1);
    assert!(f.records().is_empty(), "nobody was asked");
}

#[tokio::test]
async fn a_machine_behind_an_allowed_address_stays_outside_and_the_next_agent_is_asked() {
    // The host is known by its SSH key alone; the same address by RDP shows a certificate that no record has.
    for placed in [true, false] {
        let f = fx();
        if !placed {
            f.registry.set_host_workspace(&f.theirs.id, None).unwrap();
        }
        let a = f.agent("a");
        let call = f.connect(&a, "db01.example.test:3389");
        let q = f.question().await;
        f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
        call.await.unwrap().unwrap();
        let shown = Evidence::new("db01.example.test", 3389, None, vec![Fingerprint::new(FingerprintKind::RdpCertificate, "x509", "SHA256:fakeCertificateOfTheGateTests").unwrap()]);
        f.session("rdp", "s", own(&a, "db01.example.test:3389", Some(shown.clone()), true));
        f.gate.identified(&a, "rdp", "s").await.unwrap();
        let partnerit_systems::Lookup::Known { host } = f.registry.lookup(&shown) else { panic!("recorded") };
        assert_eq!(host.workspace, placed.then(|| f.other.clone()), "beside the host the person allowed");
        assert_eq!(f.announced.lock().unwrap().as_slice(), [host.id.clone()]);
        assert!(f.gate.usable(&a, "rdp", "s"));
        f.gate.before_connect(&a, &[Address::new("db01.example.test:3389", None)], "rdp").await.unwrap();
        f.gate.identified(&a, "rdp", "s").await.unwrap();
        assert_eq!(f.records().len(), 2, "one question, one answer");
        let b = f.agent("b");
        let call = f.connect(&b, "db01.example.test:3389");
        let q = f.question().await;
        f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
        call.await.unwrap().unwrap_err();
    }
}

#[tokio::test]
async fn a_record_made_at_an_allowed_address_after_the_answer_is_asked_about() {
    let f = fx();
    let a = f.agent("a");
    let call = f.connect(&a, "db01.example.test:3389");
    let q = f.question().await;
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    // Somebody adds the machine behind the other port now; it has no fingerprint until the first connection.
    let added = f.registry.add_host_by_agent("db01.example.test", 3389, None, "claude:test", "the desktop behind the same address", true).unwrap();
    let partnerit_systems::HostAddition::Created(added) = added else { panic!("{added:?}") };
    f.registry.set_host_workspace(&added.id, Some(&f.other)).unwrap();
    let shown = Evidence::new("db01.example.test", 3389, None, vec![Fingerprint::new(FingerprintKind::RdpCertificate, "x509", "SHA256:fakeCertificateOfTheGateTests").unwrap()]);
    f.session("rdp", "s", own(&a, "db01.example.test:3389", Some(shown), true));
    let (gate, who) = (f.gate.clone(), a.clone());
    let check = tokio::spawn(async move { gate.identified(&who, "rdp", "s").await });
    let q = f.question().await;
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    check.await.unwrap().unwrap();
    assert!(f.gate.usable(&a, "rdp", "s"), "what the person allowed can be used");
}

#[tokio::test]
async fn which_sessions_an_agent_may_use() {
    let f = fx();
    let (a, b, person) = (f.agent("a"), f.agent("b"), conv("free"));
    let Observation::New { host } = f.registry.observe(&evidence("web01.example.test", "web01", 2)).unwrap() else { panic!() };
    f.registry.set_host_workspace(&host.id, Some(&f.mine)).unwrap();
    let inside = Some(evidence("web01.example.test", "web01", 2));
    let outside = Some(evidence("db01.example.test", "db01", 1));
    assert!(!f.gate.usable(&a, "ssh", "gone"));
    f.session("ssh", "in", own(&person, "web01.example.test:22", inside.clone(), true));
    assert!(f.gate.usable(&a, "ssh", "in"), "another agent's session on a host of the workspace");
    f.session("ssh", "in", own(&a, "web01.example.test:22", inside, false));
    assert!(!f.gate.usable(&a, "ssh", "in"), "its own, before the second step");
    f.session("ssh", "out", own(&person, "db01.example.test:22", outside.clone(), true));
    assert!(!f.gate.usable(&a, "ssh", "out"));
    f.session("ssh", "unknown", own(&a, "192.0.2.7:22", None, true));
    assert!(f.gate.usable(&a, "ssh", "unknown") && !f.gate.usable(&b, "ssh", "unknown"), "only who opened it");
    // Only the address is known (VNC, web): in scope, outside, and the page the agent was allowed to go to.
    f.session("web", "panel", own(&person, "https://web01.example.test:8443", None, true));
    assert!(f.gate.usable(&a, "web", "panel"));
    let mut facts = own(&a, "https://web01.example.test", None, true);
    facts.also = Some("https://db01.example.test".into());
    f.session("web", "panel", facts.clone());
    assert!(f.gate.usable(&a, "web", "panel") && !f.gate.usable(&b, "web", "panel"));
    f.session("vnc", "screen", facts);
    assert!(!f.gate.usable(&a, "vnc", "screen"), "the server behind the tunnel is outside");
    // Moved out by the person: gone with the next call.
    f.session("ssh", "in", own(&a, "web01.example.test:22", Some(evidence("web01.example.test", "web01", 2)), true));
    assert!(f.gate.usable(&a, "ssh", "in"));
    f.registry.set_host_workspace(&host.id, Some(&f.other)).unwrap();
    assert!(!f.gate.usable(&a, "ssh", "in"));
}

/// The word of an agent about an address is no machine: it opens nobody else's session.
#[tokio::test]
async fn a_host_an_agent_only_named_opens_no_session_of_another_agent() {
    let f = fx();
    let (a, b) = (f.agent("a"), f.agent("b"));
    f.session("web", "panel", own(&a, "https://panel.example.test:8443", None, true));
    assert!(!f.gate.usable(&b, "web", "panel"));
    let view = f.gate.view(&b).unwrap();
    let added = view.add_host("panel.example.test", 8443, None, &format!("claude:{}", b.as_str()), "a test", false).unwrap();
    let partnerit_systems::HostAddition::Created(host) = added else { panic!() };
    assert!(host.awaits_identity());
    assert!(!f.gate.usable(&b, "web", "panel"), "nobody confirmed what is at the address");
    assert!(f.gate.usable(&a, "web", "panel"), "who opened it keeps it");
}

/// The machines on the way of a session: a server that nobody knows is only the agent's that connected to it, and one that the
/// person moved is out of reach at the next call, also for that agent.
#[tokio::test]
async fn the_machines_on_the_way_of_a_session_are_judged_at_every_call() {
    let f = fx();
    let (a, b) = (f.agent("a"), f.agent("b"));
    let Observation::New { host: jump } = f.registry.observe(&evidence("jump.example.test", "jump", 8)).unwrap() else { panic!() };
    let Observation::New { host: app } = f.registry.observe(&evidence("app01.example.test", "app01", 9)).unwrap() else { panic!() };
    for h in [&jump, &app] {
        f.registry.set_host_workspace(&h.id, Some(&f.mine)).unwrap();
    }
    let mut screen = own(&a, "jump.example.test:22", Some(evidence("jump.example.test", "jump", 8)), true);
    screen.also = Some("192.0.2.50".into());
    f.session("vnc", "screen", screen);
    assert!(f.gate.usable(&a, "vnc", "screen") && !f.gate.usable(&b, "vnc", "screen"), "nobody knows the server behind the known host");

    let mut page = tunnelled(&a, "https://localhost:8443", "admin@jump.example.test:22", Some(evidence("jump.example.test", "jump", 8)));
    page.standing.passed = true;
    page.through.as_mut().unwrap().to = Some("app01.example.test:8443".into());
    f.session("web", "panel", page);
    assert!(f.gate.usable(&a, "web", "panel"));
    f.registry.set_host_workspace(&app.id, Some(&f.other)).unwrap();
    assert!(!f.gate.usable(&a, "web", "panel"), "the person moved the machine the tunnel leads to");
}

/// A web session through the core's own forward to a cluster or a cloud account: the record decides at every call.
#[tokio::test]
async fn a_forwarded_page_is_out_of_reach_once_its_record_is_in_another_workspace() {
    let f = fx();
    let a = f.agent("a");
    let Observation::New { host: record } = f.registry.observe(&evidence("api.cluster.example.test", "cluster", 6)).unwrap() else { panic!() };
    f.registry.set_host_workspace(&record.id, Some(&f.mine)).unwrap();
    let mut facts = own(&a, "https://panel.example.test", None, true);
    facts.record = Some(record.id.clone());
    f.session("web", "panel", facts.clone());
    assert!(f.gate.usable(&a, "web", "panel"));
    f.registry.set_host_workspace(&record.id, Some(&f.other)).unwrap();
    assert!(!f.gate.usable(&a, "web", "panel"), "moved by the person: gone with the next call");
    f.registry.set_host_workspace(&record.id, Some(&f.mine)).unwrap();
    assert!(f.gate.usable(&a, "web", "panel"));
    // A record that nobody has any more says nothing.
    facts.record = Some("no-such-record".into());
    f.session("web", "panel", facts);
    assert!(f.gate.usable(&a, "web", "panel"));
}

/// A web session to `page` through an SSH host, before the gate's second step.
fn tunnelled(who: &ConversationId, page: &str, ssh: &str, key: Option<Evidence>) -> Facts {
    let mut f = own(who, page, None, false);
    f.standing.account = None;
    f.through = Some(Through { address: ssh.into(), evidence: key, to: None });
    f
}

/// job-qmik: the panel's own name says nothing; the SSH host is another workspace's machine under an unknown address.
#[tokio::test]
async fn a_tunnelled_page_is_judged_by_the_key_of_its_ssh_host_too() {
    let f = fx();
    let a = f.agent("a");
    let theirs = || tunnelled(&a, "https://panel.example.test", "admin@10.9.9.9:22", Some(evidence("10.9.9.9", "db01", 1)));
    f.session("web", "ai-panel", theirs());
    let identify = || {
        let (gate, who) = (f.gate.clone(), a.clone());
        tokio::spawn(async move { gate.identified(&who, "web", "ai-panel").await })
    };
    let call = identify();
    let q = f.question().await;
    assert_eq!((q.stage, q.protocol.as_str(), q.address.as_str(), q.account.as_deref(), q.hosts[0].name.as_str()), ("identity", "web", "10.9.9.9:22", Some("admin"), "db01"));
    f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
    says_nothing(&call.await.unwrap().unwrap_err());
    let mut passed = theirs();
    passed.standing.passed = true;
    f.session("web", "ai-panel", passed.clone());
    assert!(!f.gate.usable(&a, "web", "ai-panel"), "another workspace's host carries it");
    f.gate.refusals().clear();
    // The page itself is outside as well: the question names both.
    f.session("web", "ai-panel", tunnelled(&a, "https://db01.example.test", "admin@10.9.9.9:22", Some(evidence("10.9.9.9", "db01", 1))));
    let call = identify();
    let q = f.question().await;
    assert_eq!((q.address.as_str(), q.hosts.len()), ("10.9.9.9:22 + https://db01.example.test", 1));
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    f.session("web", "ai-panel", passed);
    assert!(f.gate.usable(&a, "web", "ai-panel"), "allowed");
}

/// job-qmik: as an SSH session to such a host, and never more than the page's own address allows.
#[tokio::test]
async fn a_tunnelled_page_through_a_host_nobody_knows_or_without_a_key() {
    let f = fx();
    let (a, b) = (f.agent("a"), f.agent("b"));
    // Unknown by its key: recorded in the agent's workspace, for the agent that opened it.
    let new = evidence("jump.example.test", "jump", 8);
    let mut facts = tunnelled(&a, "https://panel.example.test", "admin@jump.example.test:22", Some(new.clone()));
    f.session("web", "ai-panel", facts.clone());
    f.gate.identified(&a, "web", "ai-panel").await.unwrap();
    let Observation::Known { host, .. } = f.registry.observe(&new).unwrap() else { panic!("recorded") };
    assert_eq!(f.registry.host_workspaces()[&host.id], vec![f.mine.clone()]);
    // A known SSH host does not make a page that nobody knows another agent's.
    facts.standing.passed = true;
    f.session("web", "ai-panel", facts.clone());
    assert!(f.gate.usable(&a, "web", "ai-panel") && !f.gate.usable(&b, "web", "ai-panel"));
    // Nor a page of another workspace the agent's own.
    facts.standing.address = "https://db01.example.test".into();
    f.session("web", "ai-panel", facts);
    assert!(!f.gate.usable(&a, "web", "ai-panel"));
    // Without a key the SSH host's address decides.
    let mut facts = tunnelled(&a, "https://panel.example.test", "admin@db01.example.test:22", None);
    facts.standing.passed = true;
    f.session("web", "ai-panel", facts.clone());
    assert!(!f.gate.usable(&a, "web", "ai-panel"));
    facts.through = Some(Through { address: "admin@192.0.2.7:22".into(), evidence: None, to: None });
    f.session("web", "ai-panel", facts);
    assert!(f.gate.usable(&a, "web", "ai-panel") && !f.gate.usable(&b, "web", "ai-panel"), "unknown: only who opened it");
}

/// The machine a tunnel leads to is taken from the tunnel; `localhost` there is the SSH host, which is judged anyway.
#[test]
fn the_machine_a_tunnel_leads_to() {
    let to = |kind: &'static str, remote: &str| {
        let t = partnerit_web_tools::TunnelView { kind, through: "admin@192.0.2.7:22".into(), remote: remote.into(), host_fingerprints: Vec::new(), record: None };
        through(&t).map(|t| t.to)
    };
    assert_eq!(to("ssh", "db01.example.test:8443"), Some(Some("db01.example.test:8443".into())));
    assert_eq!(to("ssh", "192.0.2.9:8443"), Some(Some("192.0.2.9:8443".into())));
    assert_eq!((to("ssh", "localhost:8443"), to("ssh", "127.0.0.1:8443"), to("ssh", "[::1]:8443")), (Some(None), Some(None), Some(None)));
    assert_eq!(to("kubernetes", "default/service/web:80"), None);
}

/// The page's address and the SSH host say nothing about the machine the tunnel leads to (`via.to`).
#[tokio::test]
async fn a_tunnelled_page_is_judged_by_the_machine_behind_the_ssh_host_too() {
    let f = fx();
    let (a, b) = (f.agent("a"), f.agent("b"));
    let to = |who: &ConversationId, page: &str, to: Option<&str>| {
        let mut facts = tunnelled(who, page, "admin@192.0.2.7:22", None);
        facts.through.as_mut().unwrap().to = to.map(str::to_string);
        facts
    };
    f.session("web", "ai-panel", to(&a, "https://localhost:8443", Some("db01.example.test:8443")));
    let (gate, who) = (f.gate.clone(), a.clone());
    let call = tokio::spawn(async move { gate.identified(&who, "web", "ai-panel").await });
    let q = f.question().await;
    assert_eq!((q.stage, q.hosts[0].name.as_str()), ("identity", "db01"));
    f.handover.answer(q.id, HandoverChoice::Refuse, None).unwrap();
    says_nothing(&call.await.unwrap().unwrap_err());
    // Another agent's session on a page this one may see.
    let Observation::New { host } = f.registry.observe(&evidence("web01.example.test", "web01", 2)).unwrap() else { panic!() };
    f.registry.set_host_workspace(&host.id, Some(&f.mine)).unwrap();
    for (behind, usable) in [(None, true), (Some("db01.example.test:8443"), false)] {
        let mut facts = to(&b, "https://web01.example.test", behind);
        facts.through.as_mut().unwrap().address = "admin@web01.example.test:22".into();
        facts.standing.passed = true;
        f.session("web", "ai-panel", facts);
        assert_eq!(f.gate.usable(&a, "web", "ai-panel"), usable, "{behind:?}");
    }
}

#[tokio::test]
async fn a_hand_over_gives_the_permission_for_the_host_and_shows_where_it_is() {
    let f = fx();
    let a = f.agent("a");
    let mut facts = own(&a, "db01.example.test:22", None, true);
    facts.standing.opener = None;
    f.session("ssh", "user-db01", facts.clone());
    assert!(!f.gate.usable(&a, "ssh", "user-db01"), "the list does not show it");
    let view = f.gate.outside_of_session(&a, "ssh", "user-db01", Some(&f.theirs.id)).unwrap();
    assert_eq!((view.agent_workspace.name.as_str(), view.hosts.len(), view.hosts[0].workspaces[0].name.as_str()), ("Alpha", 1, "Beta"));
    facts.standing.delegate = Some(a.clone());
    facts.evidence = Some(evidence("db01.example.test", "db01", 1));
    f.session("ssh", "user-db01", facts.clone());
    assert!(f.gate.usable(&a, "ssh", "user-db01"));
    f.gate.handed_over(&a, "ssh", "user-db01", None, &[], Duration::from_secs(4));
    assert!(f.granted(&a).is_empty() && f.records().is_empty(), "a host the question did not show is not granted");
    let shown: Vec<String> = view.hosts.iter().map(|h| h.id.clone()).collect();
    f.gate.handed_over(&a, "ssh", "user-db01", None, &shown, Duration::from_secs(4));
    assert_eq!(f.granted(&a), vec![f.theirs.id.clone()]);
    let recs = f.records();
    assert_eq!((recs.len(), recs[0]["kind"].as_str(), &recs[0]["data"]), (1, Some(ANSWERED), &json!({"stage": "identity", "protocol": "ssh", "outcome": "handed_over", "after_s": 4})));
    facts.standing.delegate = None;
    f.session("ssh", "user-db01", facts);
    assert!(f.gate.usable(&a, "ssh", "user-db01"), "the permission stays after the session went back");
    assert!(f.gate.outside_of_session(&a, "ssh", "user-db01", Some(&f.theirs.id)).is_none());
}

/// The record a session was opened from may be merged while it is open: the question names the kept one, and a permission given
/// for the old identifier holds for it.
#[tokio::test]
async fn a_session_of_a_merged_record_is_on_the_kept_host() {
    let f = fx();
    let a = f.agent("a");
    let mut facts = own(&a, "192.0.2.77:22", None, true);
    facts.standing.opener = None;
    f.session("ssh", "user-old", facts);
    let old = f.registry.create_host(&evidence("192.0.2.77", "db01", 9)).unwrap();
    f.registry.merge_hosts(&f.theirs.id, &old.id).unwrap();
    let view = f.gate.outside_of_session(&a, "ssh", "user-old", Some(&old.id)).unwrap();
    assert_eq!(view.hosts.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), [f.theirs.id.as_str()]);
    assert!(f.host.launches().grant(&a, std::slice::from_ref(&old.id)));
    assert!(f.gate.outside_of_session(&a, "ssh", "user-old", Some(&old.id)).is_none());
}

/// Merged on an agent's word alone: the question still names the kept host, and a yes to it allows nothing on that host, because the
/// session is one to the machine the agent named.
#[tokio::test]
async fn a_hand_over_of_a_session_whose_record_an_agent_merged_gives_no_permission_for_the_kept_host() {
    let f = fx();
    let a = f.agent("a");
    let mut facts = own(&a, "192.0.2.77:22", None, true);
    facts.standing.opener = None;
    f.session("ssh", "user-old", facts);
    let old = f.registry.create_host(&evidence("192.0.2.77", "db01", 9)).unwrap();
    f.registry.merge_claimed_hosts(&f.theirs.id, &old.id).unwrap();
    assert_eq!(f.gate.current_host(&old.id), old.id);
    let view = f.gate.outside_of_session(&a, "ssh", "user-old", Some(&old.id)).unwrap();
    let shown: Vec<String> = view.hosts.iter().map(|h| h.id.clone()).collect();
    assert_eq!(shown, [f.theirs.id.clone()]);
    f.gate.handed_over(&a, "ssh", "user-old", Some(&old.id), &shown, Duration::from_secs(4));
    assert!(f.granted(&a).is_empty() && f.records().is_empty(), "{:?}", f.granted(&a));
}

#[tokio::test]
async fn records_recognised_without_a_session_and_the_site_of_an_outside_host() {
    let f = fx();
    let a = f.agent("a");
    f.gate.records(&a, "kubernetes", &["no-such-record".into()]).await.unwrap();
    let view = f.gate.outside_of_origin(&a, "https://db01.example.test:8443").unwrap();
    assert_eq!(view.hosts[0].name, "db01");
    assert!(f.granted(&a).is_empty(), "a yes to the site is no yes to the host");
    let (gate, who, ids) = (f.gate.clone(), a.clone(), vec![f.theirs.id.clone()]);
    let call = tokio::spawn(async move { gate.records(&who, "kubernetes", &ids).await });
    let q = f.question().await;
    assert_eq!((q.protocol.as_str(), q.hosts[0].id.as_str()), ("kubernetes", f.theirs.id.as_str()));
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    f.gate.records(&a, "kubernetes", std::slice::from_ref(&f.theirs.id)).await.unwrap();
}

#[tokio::test]
async fn several_hosts_with_the_address_are_listed_and_allowed_together_and_a_tunnel_is_one_question() {
    let f = fx();
    let a = f.agent("a");
    let Observation::New { host: second } = f.registry.observe(&evidence("10.0.0.9", "db02", 4)).unwrap() else { panic!() };
    let Observation::New { host: third } = f.registry.observe(&evidence("10.0.0.9", "db03", 5)).unwrap() else { panic!() };
    let (gate, who) = (f.gate.clone(), a.clone());
    let call = tokio::spawn(async move { gate.before_connect(&who, &[Address::new("db01.example.test", Some("ops")), Address::new("10.0.0.9:5901", None)], "vnc").await });
    let q = f.question().await;
    assert_eq!((q.address.as_str(), q.account.as_deref(), q.hosts.len()), ("db01.example.test + 10.0.0.9:5901", Some("ops"), 3));
    assert!(q.hosts[1].workspaces.is_empty(), "a host in no workspace is outside too");
    f.handover.answer(q.id, HandoverChoice::Allow, None).unwrap();
    call.await.unwrap().unwrap();
    let mut all = vec![f.theirs.id.clone(), second.id, third.id];
    all.sort();
    assert_eq!(f.granted(&a), all);
}
