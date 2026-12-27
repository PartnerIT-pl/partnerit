//! job-jxay: the approval gate's check that the session is unchanged and the approved input are one step.
//!
//! A scripted RFB server on 127.0.0.1 (no password, a 64x48 desktop) records the pointer events it receives, in order.
//! The test holds the session's action lock itself, as a long action of another call would, queues two calls behind it
//! (a plain move and the approved click of a held call) and lets them go. Inside the crate because the lock is private.

use super::*;
use partnerit_approvals::{ApprovalId, Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::net::TcpListener;

#[path = "../../../tool-common/test-support/scripted_rfb.rs"]
mod scripted_rfb;
use scripted_rfb::{serve, Keys, Pointer};

struct NoPassword;

impl VncResponder for NoPassword {
    fn password(&self, _req: PasswordRequest) -> PasswordFuture {
        Box::pin(async { PasswordAnswer::Cancel })
    }
}

struct Fx {
    _dir: tempfile::TempDir,
    m: Arc<VncManager>,
    panel: Panel,
    pointer: Pointer,
    keys: Keys,
    who: ConversationId,
    name: String,
}

async fn fx() -> Fx {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pointer: Pointer = Arc::default();
    let p = pointer.clone();
    let keys: Keys = Arc::default();
    let k = keys.clone();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = serve(s, p, k).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let m = VncManager::new(audit, Arc::new(NoPassword), VncSettings::default());
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-jxay-vnc").unwrap();
    let v = m.connect(&who, Some("127.0.0.1"), Some(i64::from(port)), None, None, None, None).await.unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    let name = v["session"].as_str().unwrap().to_string();
    Fx { _dir: dir, m, panel, pointer, keys, who, name }
}

impl Fx {
    /// A click on a "Delete" label, held, then approved by the panel: its approval id.
    async fn approved_click(&self, x: i64, y: i64) -> String {
        let f = self.m.click(&self.who, None, x, y, "left", Some("Delete"), None).await.expect_err("held");
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
        self.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        id
    }

    /// What the server got typed so far, Return as a line end.
    fn typed(&self) -> String {
        self.keys.lock().unwrap().iter().map(|k| if *k == 0xff0d { '\n' } else { char::from_u32(*k).unwrap_or('?') }).collect()
    }

    async fn typed_at_last(&self, want: &str) {
        let until = Instant::now() + Duration::from_secs(5);
        while self.typed() != want && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(self.typed(), want);
    }

    /// The pointer events at (x, y), waiting a little for those still on their way.
    async fn at(&self, x: u16, y: u16, want: usize) -> Vec<usize> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let got: Vec<usize> = self.pointer.lock().unwrap().iter().enumerate().filter(|(_, e)| (e.1, e.2) == (x, y)).map(|(i, _)| i).collect();
            if got.len() >= want || Instant::now() > until {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Lets the spawned call run up to where it waits (for the lock, the stand-in of a long action).
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// A plain input that was already waiting for the session when an approved click arrived: it goes first, and then the
/// approved click finds the session changed and sends nothing. Before job-jxay the click passed the gate's check at
/// once, waited behind the move and was sent after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_input_queued_before_an_approved_click_withdraws_it() {
    let fx = fx().await;
    let id = fx.approved_click(10, 10).await;
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    let long_action = s.action.lock().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let plain = tokio::spawn(async move { m.move_to(&who, None, 20, 20).await });
    settle().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let approved = tokio::spawn(async move { m.click(&who, None, 10, 10, "left", Some("Delete"), Some(&id)).await });
    settle().await;
    drop(long_action);
    plain.await.unwrap().unwrap_or_else(|f| panic!("the move: {} {}", f.kind, f.message));
    let r = approved.await.unwrap();
    let f = r.expect_err("the approved click was sent after another input that came after its check");
    assert_eq!(f.kind, "session_changed", "{}", f.message);
    assert_eq!(fx.at(20, 20, 1).await.len(), 1, "the move: {:?}", fx.pointer.lock().unwrap());
    assert!(fx.at(10, 10, 1).await.is_empty(), "the withdrawn click reached the server: {:?}", fx.pointer.lock().unwrap());
    fx.m.end_all("ended", "test finished").await;
}

/// An approved click that waits first is checked and sent before the plain input behind it: all of its events reach
/// the server before the move's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_click_queued_first_is_sent_with_nothing_between() {
    let fx = fx().await;
    let id = fx.approved_click(11, 11).await;
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    let long_action = s.action.lock().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let approved = tokio::spawn(async move { m.click(&who, None, 11, 11, "left", Some("Delete"), Some(&id)).await });
    settle().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let plain = tokio::spawn(async move { m.move_to(&who, None, 21, 21).await });
    settle().await;
    drop(long_action);
    let v = approved.await.unwrap().unwrap_or_else(|f| panic!("the approved click: {} {}", f.kind, f.message));
    assert_eq!(v["clicked"], json!([11, 11]));
    plain.await.unwrap().unwrap_or_else(|f| panic!("the move: {} {}", f.kind, f.message));
    // The move, the press and the release of the click, then the plain move.
    let click = fx.at(11, 11, 3).await;
    let moved = fx.at(21, 21, 1).await;
    assert!(click.len() >= 3 && moved.len() == 1, "{:?}", fx.pointer.lock().unwrap());
    assert!(click.iter().all(|i| *i < moved[0]), "an input came between the approved click's events: {:?}", fx.pointer.lock().unwrap());
    fx.m.end_all("ended", "test finished").await;
}

/// The person's own session is theirs from the moment it can be found (`add_session` asserts the hold), and typing for an
/// agent stops when they take it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persons_session_is_held_from_the_start_and_taken_back_at_once() {
    use partnerit_tool_common::person::PersonSessions;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let keys: Keys = Arc::default();
    let k = keys.clone();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = serve(s, Arc::default(), k).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let m = VncManager::new(audit, Arc::new(NoPassword), VncSettings::default());
    let o = m.open_person(PersonOpen { host: Some("127.0.0.1".into()), port: Some(i64::from(port)), by: "user-test".into(), ..Default::default() }).await.unwrap_or_else(|f| panic!("{}", f.message));
    let who = ConversationId::external("conversation-delegate-vnc").unwrap();
    m.request(&o.session, &who).unwrap();
    m.hand_over(&o.session, &who, 0).await.unwrap_or_else(|e| panic!("{e:?}"));
    let long = "word ".repeat(60_000);
    let (m2, w, n, text) = (m.clone(), who.clone(), o.session.clone(), long.clone());
    let typing = tokio::spawn(async move { m2.type_text(&w, Some(&n), &text, None).await });
    while keys.lock().unwrap().len() < 10 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    m.take_back(&o.session, "user-test").unwrap();
    assert_eq!(typing.await.unwrap().expect_err("typed on").kind, "paused");
    settle().await;
    let n = keys.lock().unwrap().len();
    assert!(n < long.len() / 2, "{n} of {} characters", long.len());
    m.end_all("ended", "test finished").await;
}

/// job-6gq4: the window gets one line, so the guard sees one line, however it was cut into calls and keys; the person reads
/// all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_typed_in_several_calls_is_judged_as_one() {
    let fx = fx().await;
    let (m, who) = (&fx.m, &fx.who);
    let keys = |k: &[&str]| k.iter().map(|k| k.to_string()).collect::<Vec<_>>();
    m.type_text(who, None, "rm ", None).await.unwrap_or_else(|f| panic!("{}", f.message));
    m.click(who, None, 5, 5, "left", None, None).await.unwrap_or_else(|f| panic!("{}", f.message));
    let f = m.type_text(who, None, "-rf /srv/fake\n", None).await.expect_err("the second half of a destructive line");
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap().to_string();
    let shown = fx.panel.pending();
    assert!(format!("{shown:?}").contains("rm  <click> -rf /srv/fake"), "{shown:?}");
    // The approval is for this text in this place, and for nothing else.
    let f = m.type_text(who, None, "-rf /srv/other\n", Some(&id)).await.expect_err("another text");
    assert_ne!(f.kind, "held_for_approval", "{}", f.message);
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    m.type_text(who, None, "-rf /srv/fake\n", Some(&id)).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    fx.typed_at_last("rm -rf /srv/fake\n").await;

    // One key at a time.
    fx.keys.lock().unwrap().clear();
    m.key(who, None, &keys(&["r", "m", "space", "-", "r"]), None).await.expect_err("held already: `rm -r`");
    m.key(who, None, &keys(&["r", "m", "space"]), None).await.unwrap_or_else(|f| panic!("{}", f.message));
    let f = m.key(who, None, &keys(&["-", "r", "f", "space", "x", "Return"]), None).await.expect_err("the line of keys");
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    // Another name of a combination that closes a window.
    assert_eq!(m.key(who, None, &keys(&["shift+alt+f4"]), None).await.unwrap_err().kind, "held_for_approval");
    // Harmless lines in pieces pass.
    m.key(who, None, &keys(&["Return"]), None).await.unwrap_or_else(|f| panic!("{}", f.message));
    m.type_text(who, None, "ls", None).await.unwrap();
    m.type_text(who, None, " -la\n", None).await.unwrap();
    fx.typed_at_last("rm \nls -la\n").await;
    m.end_all("ended", "test finished").await;
}

/// Two calls at once: the second is judged with what the first typed, not with the line as it was when it came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_completed_by_a_waiting_call_is_judged_when_its_turn_comes() {
    let fx = fx().await;
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    let long_action = s.action.lock().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let first = tokio::spawn(async move { m.type_text(&who, None, "rm ", None).await });
    settle().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let second = tokio::spawn(async move { m.type_text(&who, None, "-rf /srv/fake\n", None).await });
    settle().await;
    drop(long_action);
    first.await.unwrap().unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(second.await.unwrap().expect_err("held").kind, "held_for_approval");
    fx.typed_at_last("rm ").await;
    fx.m.end_all("ended", "test finished").await;
}

/// The session went to another conversation while a call waited, or while it was typing: nothing more of it is sent, and it
/// gets no picture of the other's work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_lost_the_session_sends_and_sees_nothing() {
    let fx = fx().await;
    let other = ConversationId::external("conversation-other-vnc").unwrap();
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    fx.m.type_text(&fx.who, None, "a", None).await.unwrap();
    let long_action = s.action.lock().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let typing = tokio::spawn(async move { m.type_text(&who, None, "b", None).await });
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let looking = tokio::spawn(async move { m.screenshot(&who, None, None, false).await.map(|_| ()) });
    settle().await;
    fx.m.takeover(&fx.name, &other, Consent::Granted).unwrap();
    drop(long_action);
    assert_eq!(typing.await.unwrap().expect_err("typed into the other's session").kind, "held_by_other_conversation");
    assert_eq!(looking.await.unwrap().expect_err("saw the other's session").kind, "held_by_other_conversation");
    fx.m.type_text(&other, None, "c", None).await.unwrap_or_else(|f| panic!("{}", f.message));
    fx.typed_at_last("ac").await;

    // While it types.
    let long = "word ".repeat(60_000);
    let (m, text) = (fx.m.clone(), long.clone());
    let typing = tokio::spawn(async move { m.type_text(&other, None, &text, None).await });
    while fx.keys.lock().unwrap().len() < 10 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Paused and let go again at once: the call does not go on.
    assert!(fx.m.pause_by_user(&fx.name, "user-test").await && fx.m.resume_by_user(&fx.name));
    assert_eq!(typing.await.unwrap().expect_err("typed on").kind, "paused");
    settle().await;
    let n = fx.keys.lock().unwrap().len();
    assert!(n < long.len() / 2, "{n} of {} characters", long.len());
    fx.m.end_all("ended", "test finished").await;
}

#[path = "../../../tool-common/test-support/scripted_gate.rs"]
mod scripted_gate;

/// An agent of a workspace: nothing is sent before the first answer, the session is not the agent's before the second, and a
/// refusal or an agent that stops leaves none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_two_workspace_questions_of_a_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(s, Arc::default(), Arc::default()));
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let m = VncManager::new(audit, Arc::new(NoPassword), VncSettings::default());
    let (agent, free) = (ConversationId::external("conversation-ws-agent").unwrap(), ConversationId::external("conversation-ws-free").unwrap());
    let weak = Arc::downgrade(&m);
    let gate = scripted_gate::ScriptedGate::new(&agent, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    assert!(m.set_workspace_gate(gate.clone()));
    let connect = |who: &ConversationId| {
        let (m, who) = (m.clone(), who.clone());
        tokio::spawn(async move { m.connect(&who, Some("127.0.0.1"), Some(i64::from(port)), None, None, None, None).await })
    };
    let gone = || async {
        let until = Instant::now() + Duration::from_secs(10);
        while !m.list().is_empty() {
            assert!(Instant::now() < until, "the session is still there");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    let call = connect(&agent);
    gate.asked(1).await;
    settle().await;
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "nothing was sent");
    assert_eq!(gate.calls(), [format!("connect vnc 127.0.0.1:{port}")]);
    gate.answers(Some(false), None);
    assert_eq!(call.await.unwrap().unwrap_err().kind, "outside_workspace");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    gate.answers(Some(true), None);
    let call = connect(&agent);
    gate.asked(3).await;
    let name = m.list()[0].name.clone();
    assert_eq!(gate.calls()[2], format!("identified vnc {name}"));
    assert_eq!(m.sessions(&agent)["sessions"], json!([]));
    assert!(m.move_to(&agent, Some(&name), 5, 5).await.is_err() && m.move_to(&agent, None, 5, 5).await.is_err());
    gate.answers(Some(true), Some(false));
    assert_eq!(call.await.unwrap().unwrap_err().kind, "outside_workspace");
    gone().await;

    gate.answers(Some(true), None);
    let call = connect(&agent);
    gate.asked(5).await;
    call.abort();
    gone().await;

    gate.answers(Some(true), Some(true));
    let v = connect(&agent).await.unwrap().unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    m.move_to(&agent, v["session"].as_str(), 5, 5).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(m.sessions(&agent)["sessions"].as_array().unwrap().len(), 1);
    m.end_all("ended", "test").await;

    // An agent in no workspace: the gate is not asked.
    gate.answers(None, None);
    let n = gate.calls().len();
    connect(&free).await.unwrap().unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    assert_eq!(gate.calls().len(), n);
    m.end_all("ended", "test finished").await;
}

/// What the agent left on a line is not known after the person used the keyboard or the mouse, or after an input that stopped
/// on its way: the end of such a line waits. A pointer that only passes over the desktop changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persons_input_and_an_interruption_make_the_line_unknown() {
    use partnerit_vnc::InputEvent;
    let fx = fx().await;
    let (m, who) = (&fx.m, &fx.who);
    let enter = || async { m.key(who, None, &["Return".to_string()], None).await };
    let text = |t: &'static str| async move { m.type_text(who, None, t, None).await.unwrap_or_else(|f| panic!("{}", f.message)) };
    let name = fx.name.as_str();
    let person = |events: Vec<InputEvent>| async move {
        assert!(m.pause_by_user(name, "user-test").await);
        m.user_input(name, &events).await.unwrap_or_else(|f| panic!("{}", f.message));
        assert!(m.resume_by_user(name));
    };
    text("ls").await;
    person(vec![InputEvent::MouseMove { x: 30, y: 30 }]).await;
    enter().await.unwrap_or_else(|f| panic!("only a move: {}", f.message));
    // On an empty line the person's input is theirs.
    person(vec![InputEvent::Key { keysym: 0x78, down: true }, InputEvent::Key { keysym: 0x78, down: false }]).await;
    text("ls\n").await;
    text("ls").await;
    person(vec![InputEvent::Key { keysym: 0x78, down: true }, InputEvent::Key { keysym: 0x78, down: false }]).await;
    let held = |r: Result<Value, Fail>| {
        let f = r.expect_err("not held");
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap().to_string();
        let shown = fx.panel.pending().into_iter().find(|p| p.id.as_str() == id).unwrap().command;
        (id, shown)
    };
    let (id, shown) = held(enter().await);
    assert!(shown.starts_with("ls") && shown.contains("input of the person"), "{shown}");
    // Approved, it ends the line, and the next one is known.
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    m.key(who, None, &["Return".to_string()], Some(&id)).await.unwrap_or_else(|f| panic!("{}", f.message));
    text("ls\n").await;
    // A long text that the person's taking of the control cuts.
    let long = "word ".repeat(60_000);
    let before = fx.keys.lock().unwrap().len();
    let (m2, w) = (fx.m.clone(), fx.who.clone());
    let typing = tokio::spawn(async move { m2.type_text(&w, None, &long, None).await });
    while fx.keys.lock().unwrap().len() < before + 10 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    person(vec![InputEvent::MouseMove { x: 31, y: 31 }]).await;
    assert_eq!(typing.await.unwrap().expect_err("typed on").kind, "paused");
    held(enter().await);
    m.end_all("ended", "test finished").await;
}

/// A tunnel whose end the test decides.
struct FakeTunnel {
    port: u16,
    end: Arc<tokio::sync::watch::Sender<Option<String>>>,
}

impl Tunnel for FakeTunnel {
    fn local_end(&self) -> TunnelEnd {
        TunnelEnd::Tcp(self.port)
    }
    fn ssh_target(&self) -> String {
        "tester@ssh.example:22".into()
    }
    fn remote(&self) -> String {
        "127.0.0.1:5901".into()
    }
    fn host_fingerprints(&self) -> Vec<String> {
        vec![]
    }
    fn ended(&self) -> Option<String> {
        self.end.borrow().clone()
    }
    fn wait_ended(&self) -> crate::tunnel::BoxFuture<'_, String> {
        let mut end = self.end.subscribe();
        Box::pin(async move { end.wait_for(|e| e.is_some()).await.unwrap().clone().unwrap() })
    }
    fn close<'a>(&'a self, reason: &'a str) -> crate::tunnel::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.end.send_if_modified(|e| {
                let open = e.is_none();
                if open {
                    *e = Some(reason.into());
                }
                open
            });
        })
    }
}

struct FakeTunnels(u16, Arc<tokio::sync::watch::Sender<Option<String>>>);

impl Tunnels for FakeTunnels {
    fn open<'a>(&'a self, _: &'a ConversationId, _: &'a str, _: Option<i64>, _: &'a str, _: u16, _: &'a str) -> crate::tunnel::BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async { Ok(Box::new(FakeTunnel { port: self.0, end: self.1.clone() }) as Box<dyn Tunnel>) })
    }
}

/// A closed tunnel is told from a closed connection (job-80x), whichever of the two is noticed first; a server that
/// closes the connection while the tunnel stays is not the tunnel's end, although the session then closes the tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_knows_whether_its_tunnel_ended_it() {
    for case in ["the tunnel first", "the stream first", "only the stream"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = serve(s, Arc::default(), Arc::default()).await;
        });
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let m = VncManager::new(audit, Arc::new(NoPassword), VncSettings::default());
        let end = Arc::new(tokio::sync::watch::Sender::new(None));
        m.set_tunnels(Arc::new(FakeTunnels(port, end.clone())));
        let who = ConversationId::external("conversation-80x").unwrap();
        let via = Via { target: "tester@ssh.example".into(), port: None };
        let v = m.connect(&who, Some("127.0.0.1"), Some(5901), None, Some(via), None, None).await.unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
        let s = m.session(v["session"].as_str().unwrap()).unwrap();
        let why = "the SSH tunnel ended (test)";
        if case != "the tunnel first" {
            server.abort();
            s.vnc().wait_ended().await;
        }
        if case != "only the stream" {
            end.send_replace(Some(why.into()));
        }
        assert_eq!(s.ended_with_tunnel().await.as_deref(), (case != "only the stream").then_some(why), "{case}");
    }
}
