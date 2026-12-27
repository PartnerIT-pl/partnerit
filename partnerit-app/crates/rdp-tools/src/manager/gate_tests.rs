//! job-jxay: the approval gate's check that the session is unchanged and the approved input are one step.
//!
//! Against the local xrdp container of `crates/rdp/tests/xrdp.rs` (`tests/xrdp/`: a visibly fake account, published on
//! 127.0.0.1 only, named `partnerit-rdp-tools-gate-<pid>` and removed when the test ends). The test holds the session's
//! action lock itself, as a long action of another call would, queues two calls behind it (a plain move and the
//! approved click of a held call) and lets them go. What the X server of the session saw is read from the container:
//! the raw button presses of its input log and the pointer's position. Inside the crate because the lock is private.
//! Without docker the test prints SKIP and passes.

use super::*;
use partnerit_approvals::{ApprovalId, Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, WriterConfig};
use std::process::{Command, Stdio};

const IMAGE: &str = "partnerit-rdp-xrdp:test";
pub(super) const USER: &str = "tester";
/// The fake password of the test image (`tests/xrdp/Dockerfile`).
const PASSWORD: &str = "test-only-fake-password";

pub(super) fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("docker").args(args).stdin(Stdio::null()).output()
}

pub(super) struct Container {
    pub(super) name: String,
    pub(super) port: u16,
}

impl Drop for Container {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = docker(&["rm", "-f", &self.name]);
    }
}

impl Container {
    /// `partnerit-rdp-tools-<what>-<pid>`.
    pub(super) fn start(what: &str) -> Result<Container, String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/xrdp");
        let out = docker(&["build", "-q", "-t", IMAGE, dir.to_str().ok_or("path")?]).map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("docker build: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let name = format!("partnerit-rdp-tools-{what}-{}", std::process::id());
        let _ = docker(&["rm", "-f", &name]);
        let out = docker(&["run", "-d", "--name", &name, "--device", "/dev/fuse", "--cap-add", "SYS_ADMIN", "-p", "127.0.0.1::3389", IMAGE]).map_err(|e| e.to_string())?;
        let mut c = Container { name, port: 0 };
        if !out.status.success() {
            return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let out = docker(&["port", &c.name, "3389/tcp"]).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        c.port = text.lines().filter_map(|l| l.strip_prefix("127.0.0.1:")).find_map(|p| p.trim().parse().ok()).ok_or_else(|| format!("no 127.0.0.1 port in {text:?}"))?;
        Ok(c)
    }

    pub(super) fn sh(&self, user: bool, script: &str) -> String {
        let mut args: Vec<String> = vec!["exec".into()];
        if user {
            let log = self.sh(false, "tail -n1 /tmp/partnerit-rdp/session.log 2>/dev/null");
            let display = log.split_whitespace().find_map(|w| w.strip_prefix("DISPLAY=")).unwrap_or(":10").to_string();
            args.extend(["-u".into(), USER.into(), "-e".into(), format!("DISPLAY={display}"), "-e".into(), "XAUTHORITY=/home/tester/.Xauthority".into()]);
        }
        args.extend([self.name.clone(), "sh".into(), "-c".into(), script.into()]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        docker(&args).map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    }

    /// Raw button presses the session's X server saw (`xinput test-xi2 --root`, `tests/xrdp/startwm.sh`).
    fn presses(&self) -> usize {
        self.sh(false, "grep -c RawButtonPress /tmp/partnerit-rdp/xi2.log 2>/dev/null").trim().parse().unwrap_or(0)
    }

    fn pointer(&self) -> String {
        self.sh(true, "xdotool getmouselocation").trim().to_string()
    }
}

pub(super) struct Answers;

impl RdpResponder for Answers {
    fn certificate(&self, _req: CertificateRequest) -> TrustFuture {
        Box::pin(async { TrustAnswer::Accept })
    }
    fn password(&self, _req: PasswordRequest) -> PasswordFuture {
        Box::pin(async { PasswordAnswer::Password(Secret::new(PASSWORD.to_string())) })
    }
}

/// Lets the spawned call run up to where it waits (for the lock, the stand-in of a long action).
async fn settle() {
    tokio::time::sleep(Duration::from_millis(500)).await;
}

pub(super) async fn poll<T>(max: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if start.elapsed() >= max {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// A click on a "Delete" label, held, then approved by the panel: its approval id.
async fn approved_click(m: &RdpManager, panel: &Panel, who: &ConversationId, x: i64, y: i64) -> String {
    let f = m.click(who, None, x, y, "left", Some("Delete"), None).await.expect_err("held");
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
    panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    id
}

/// Two scenarios on one session (a second connection would take over the first, so one container and one session):
/// - a plain move already waiting when an approved click arrives goes first, and the click then finds the session
///   changed and sends nothing (before job-jxay it passed the gate's check at once and was sent after the move);
/// - an approved click waiting first is checked and sent before the move behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_input_is_checked_and_sent_with_no_other_input_between() {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).map(|o| !o.status.success()).unwrap_or(true) {
        println!("SKIP: docker is not available");
        return;
    }
    let c = Container::start("gate").expect("container");
    let up = poll(Duration::from_secs(30), || std::net::TcpStream::connect(("127.0.0.1", c.port)).ok()).await;
    assert!(up.is_some(), "xrdp did not listen");
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let mut settings = RdpSettings::new(dir.path().join("drives"), dir.path().join("known_hosts"));
    // A worker that never runs, started by a click where the test clicks nowhere else.
    settings.worker = WorkerStart::Custom { script_name: "none.ps1".into(), script: Vec::new(), steps: vec![StartStep::Click(300, 300)] };
    (settings.worker_settle, settings.worker_wait) = (Duration::from_millis(100), Duration::from_millis(100));
    settings.ready_wait = Duration::from_secs(60);
    let m = RdpManager::new(audit, Arc::new(Answers), settings);
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-jxay-rdp").unwrap();
    // Docker's port proxy accepts before xrdp listens inside the container: retry a refused connection for a while.
    let start = Instant::now();
    let v = loop {
        match m.connect(&who, "127.0.0.1", Some(i64::from(c.port)), USER, None, Some("ai-jxay")).await {
            Ok(v) => break v,
            Err(f) if f.kind == "connect_failed" && start.elapsed() < Duration::from_secs(30) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(f) => panic!("connect: {} {}", f.kind, f.message),
        }
    };
    assert_eq!(v["state"], "READY", "{v}");
    let s = m.resolve(&who, Some("ai-jxay")).unwrap();
    // The input logger starts with the session's window manager.
    assert!(poll(Duration::from_secs(20), || c.sh(false, "test -s /tmp/partnerit-rdp/xi2.log && echo y").contains('y').then_some(())).await.is_some(), "no input log");

    // A plain input queued before the approved click.
    let id = approved_click(&m, &panel, &who, 100, 100).await;
    let before = c.presses();
    let long_action = s.action.lock().await;
    let (m2, w) = (m.clone(), who.clone());
    let plain = tokio::spawn(async move { m2.move_to(&w, None, 200, 200).await });
    settle().await;
    let (m2, w, i) = (m.clone(), who.clone(), id.clone());
    let approved = tokio::spawn(async move { m2.click(&w, None, 100, 100, "left", Some("Delete"), Some(&i)).await });
    settle().await;
    drop(long_action);
    plain.await.unwrap().unwrap_or_else(|f| panic!("the move: {} {}", f.kind, f.message));
    let f = approved.await.unwrap().expect_err("the approved click was sent after another input that came after its check");
    assert_eq!(f.kind, "session_changed", "{}", f.message);
    let at = poll(Duration::from_secs(10), || {
        let p = c.pointer();
        p.contains("x:200 y:200").then_some(p)
    })
    .await;
    assert!(at.is_some(), "the move did not arrive: {}", c.pointer());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.presses(), before, "the withdrawn click reached the session");

    // The approved click queued first.
    let id = approved_click(&m, &panel, &who, 110, 110).await;
    let before = c.presses();
    let long_action = s.action.lock().await;
    let (m2, w, i) = (m.clone(), who.clone(), id.clone());
    let approved = tokio::spawn(async move { m2.click(&w, None, 110, 110, "left", Some("Delete"), Some(&i)).await });
    settle().await;
    let (m2, w) = (m.clone(), who.clone());
    let plain = tokio::spawn(async move { m2.move_to(&w, None, 210, 210).await });
    settle().await;
    drop(long_action);
    let v = approved.await.unwrap().unwrap_or_else(|f| panic!("the approved click: {} {}", f.kind, f.message));
    assert_eq!(v["approval"], id.as_str());
    plain.await.unwrap().unwrap_or_else(|f| panic!("the move: {} {}", f.kind, f.message));
    // The click arrived, and the move after it: the pointer ends where the move put it, not where the click was.
    assert!(poll(Duration::from_secs(10), || (c.presses() > before).then_some(())).await.is_some(), "the approved click was not seen in the session");
    let at = poll(Duration::from_secs(10), || {
        let p = c.pointer();
        p.contains("x:210 y:210").then_some(p)
    })
    .await;
    assert!(at.is_some(), "the move did not come after the click: {}", c.pointer());

    // job-6gq4: a line in two calls is judged as one; a call that lost the session while it waited does nothing in it, and its job
    // does not run in the other's hands.
    let other = ConversationId::external("conversation-other-rdp").unwrap();
    m.type_text(&who, None, "Stop-Serv", None).await.unwrap_or_else(|f| panic!("{}", f.message));
    let f = m.type_text(&who, None, "ice W3SVC\n", None).await.expect_err("the end of a held line");
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    let long_action = s.action.lock().await;
    let (m2, w) = (m.clone(), who.clone());
    let typing = tokio::spawn(async move { m2.type_text(&w, None, "x", None).await.map(|_| ()) });
    let (m2, w) = (m.clone(), who.clone());
    let looking = tokio::spawn(async move { m2.screenshot(&w, None, None, false).await.map(|_| ()) });
    let (m2, w) = (m.clone(), who.clone());
    let writing = tokio::spawn(async move { m2.put(&w, None, "lost.txt", "x").await.map(|_| ()) });
    let (m2, w, s2) = (m.clone(), who.clone(), s.clone());
    let job = tokio::spawn(async move { m2.run_job(&s2, &w, "job-lost-1", "Get-Date", Duration::from_secs(60), false, None).await.map(|_| ()) });
    settle().await;
    let queued = || std::fs::read_dir(s.share.queue()).unwrap().count();
    assert_eq!(queued(), 1);
    m.takeover("ai-jxay", &other, Consent::Granted).unwrap();
    drop(long_action);
    for (what, call) in [("type", typing), ("screenshot", looking), ("put", writing), ("exec", job)] {
        assert_eq!(call.await.unwrap().expect_err(what).kind, "held_by_other_conversation", "{what}");
    }
    assert!(queued() == 0 && !s.share.path("lost.txt").exists());
    m.takeover("ai-jxay", &who, Consent::Granted).unwrap();
    // While it types: 200 characters take 3 s.
    let (m2, w) = (m.clone(), who.clone());
    let typing = tokio::spawn(async move { m2.type_text(&w, None, &"y".repeat(200), None).await.map(|_| ()) });
    settle().await;
    assert!(m.pause_by_user("ai-jxay", "user-test").await && m.resume_by_user("ai-jxay"));
    assert_eq!(typing.await.unwrap().expect_err("typed on").kind, "paused");

    // A worker start types into the session: an approval given before it is withdrawn (job-75pj).
    let id = approved_click(&m, &panel, &who, 120, 120).await;
    let before = c.presses();
    m.start_worker(&s, &who, Duration::ZERO).await;
    assert!(poll(Duration::from_secs(10), || (c.presses() == before + 1).then_some(())).await.is_some(), "the start's click was not seen");
    let f = m.click(&who, None, 120, 120, "left", Some("Delete"), Some(&id)).await.expect_err("the approved click was sent after a worker start");
    assert_eq!(f.kind, "session_changed", "{}", f.message);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.presses(), before + 1, "the withdrawn click reached the session");
    m.end_all("ended", "test finished").await;

    the_two_workspace_questions_of_a_connect(&m, c.port).await;
    m.end_all("ended", "test finished").await;
}

#[path = "../../../tool-common/test-support/scripted_gate.rs"]
mod scripted_gate;

/// An agent of a workspace, on the same container: nothing is sent before the first answer, the session is not the agent's
/// before the second, and a refusal or an agent that stops leaves none.
async fn the_two_workspace_questions_of_a_connect(m: &Arc<RdpManager>, port: u16) {
    let agent = ConversationId::external("conversation-ws-agent").unwrap();
    let weak = Arc::downgrade(m);
    let gate = scripted_gate::ScriptedGate::new(&agent, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    assert!(m.set_workspace_gate(gate.clone()));
    let connect = || {
        let (m, who) = (m.clone(), agent.clone());
        tokio::spawn(async move { m.connect(&who, "127.0.0.1", Some(i64::from(port)), USER, None, None).await })
    };
    let gone = || poll(Duration::from_secs(15), || m.list().is_empty().then_some(()));

    let call = connect();
    gate.asked(1).await;
    settle().await;
    assert!(m.list().is_empty() && !call.is_finished());
    assert_eq!(gate.calls(), [format!("connect rdp 127.0.0.1:{port}")]);
    gate.answers(Some(false), None);
    assert_eq!(call.await.unwrap().unwrap_err().kind, "outside_workspace");
    assert!(m.list().is_empty());

    gate.answers(Some(true), None);
    let call = connect();
    gate.asked(3).await;
    let name = m.list()[0].name.clone();
    assert_eq!(gate.calls()[2], format!("identified rdp {name}"));
    assert_eq!(m.sessions(&agent)["sessions"], json!([]));
    assert!(m.move_to(&agent, Some(&name), 5, 5).await.is_err() && m.move_to(&agent, None, 5, 5).await.is_err());
    gate.answers(Some(true), Some(false));
    assert_eq!(call.await.unwrap().unwrap_err().kind, "outside_workspace");
    assert!(gone().await.is_some(), "the refused session is still there");

    gate.answers(Some(true), None);
    let call = connect();
    gate.asked(5).await;
    call.abort();
    assert!(gone().await.is_some(), "the session of an agent that stopped is still there");

    gate.answers(Some(true), Some(true));
    let v = connect().await.unwrap().unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    m.move_to(&agent, v["session"].as_str(), 5, 5).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(m.sessions(&agent)["sessions"].as_array().unwrap().len(), 1);
}
