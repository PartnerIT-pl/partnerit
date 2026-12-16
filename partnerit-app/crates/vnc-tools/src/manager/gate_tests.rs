//! job-jxay: the approval gate's check that the session is unchanged and the approved input are one step.
//!
//! A scripted RFB server on 127.0.0.1 (no password, a 64x48 desktop) records the pointer events it receives, in order.
//! The test holds the session's action lock itself, as a long action of another call would, queues two calls behind it
//! (a plain move and the approved click of a held call) and lets them go. Inside the crate because the lock is private.

use super::*;
use partnerit_approvals::{ApprovalId, Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const W: u16 = 64;
const H: u16 = 48;

/// Pointer events as the server received them: (button mask, x, y).
type Pointer = Arc<Mutex<Vec<(u8, u16, u16)>>>;

struct NoPassword;

impl VncResponder for NoPassword {
    fn password(&self, _req: PasswordRequest) -> PasswordFuture {
        Box::pin(async { PasswordAnswer::Cancel })
    }
}

async fn frame(s: &mut TcpStream) -> std::io::Result<()> {
    let mut m = vec![0u8, 0, 0, 1];
    for v in [0, 0, W, H] {
        m.extend(v.to_be_bytes());
    }
    m.extend(0i32.to_be_bytes());
    m.extend(std::iter::repeat_n(0x80u8, usize::from(W) * usize::from(H) * 4));
    s.write_all(&m).await
}

/// RFB 3.8 without authentication; a whole raw frame for the first and every non-incremental update request, nothing
/// for an incremental one (the session asks again only after an update).
async fn serve(mut s: TcpStream, pointer: Pointer) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n").await?;
    s.read_exact(&mut [0u8; 12]).await?;
    s.write_all(&[1, 1]).await?;
    s.read_exact(&mut [0u8; 1]).await?;
    s.write_all(&0u32.to_be_bytes()).await?;
    s.read_exact(&mut [0u8; 1]).await?;
    let mut init = Vec::new();
    init.extend(W.to_be_bytes());
    init.extend(H.to_be_bytes());
    // 32 bits per pixel, depth 24, little endian, true colour, 255 per channel, shifts 0/8/16.
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    init.extend(4u32.to_be_bytes());
    init.extend(b"test");
    s.write_all(&init).await?;
    let mut first = true;
    loop {
        match s.read_u8().await? {
            0 => {
                s.read_exact(&mut [0u8; 19]).await?;
            }
            2 => {
                s.read_u8().await?;
                let n = s.read_u16().await?;
                let mut e = vec![0u8; usize::from(n) * 4];
                s.read_exact(&mut e).await?;
            }
            3 => {
                let incremental = s.read_u8().await? != 0;
                s.read_exact(&mut [0u8; 8]).await?;
                if first || !incremental {
                    first = false;
                    frame(&mut s).await?;
                }
            }
            4 => {
                s.read_exact(&mut [0u8; 7]).await?;
            }
            5 => {
                let mask = s.read_u8().await?;
                let x = s.read_u16().await?;
                let y = s.read_u16().await?;
                pointer.lock().unwrap().push((mask, x, y));
            }
            6 => {
                s.read_exact(&mut [0u8; 3]).await?;
                let n = s.read_u32().await?;
                let mut t = vec![0u8; n as usize];
                s.read_exact(&mut t).await?;
            }
            other => return Err(std::io::Error::other(format!("unexpected client message {other}"))),
        }
    }
}

struct Fx {
    _dir: tempfile::TempDir,
    m: Arc<VncManager>,
    panel: Panel,
    pointer: Pointer,
    who: ConversationId,
    name: String,
}

async fn fx() -> Fx {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pointer: Pointer = Arc::default();
    let p = pointer.clone();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = serve(s, p).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let m = VncManager::new(audit, Arc::new(NoPassword), VncSettings::default());
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-jxay-vnc").unwrap();
    let v = m.connect(&who, Some("127.0.0.1"), Some(i64::from(port)), None, None, None, None).await.unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    let name = v["session"].as_str().unwrap().to_string();
    Fx { _dir: dir, m, panel, pointer, who, name }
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
    fx.m.end_all("test finished").await;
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
    fx.m.end_all("test finished").await;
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
            tokio::spawn(serve(s, Arc::default()));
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
    m.end_all("test").await;

    // An agent in no workspace: the gate is not asked.
    gate.answers(None, None);
    let n = gate.calls().len();
    connect(&free).await.unwrap().unwrap_or_else(|f| panic!("connect: {} {}", f.kind, f.message));
    assert_eq!(gate.calls().len(), n);
    m.end_all("test finished").await;
}
