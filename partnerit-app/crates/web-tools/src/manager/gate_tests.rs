//! job-jxay: the approval gate's check that the session is unchanged and the approved action are one step.
//!
//! A one-page HTTP server on 127.0.0.1 inside the test: two buttons, "Note" and "Delete", each appending its word to a
//! line of the page, so the page itself records which clicks arrived and in which order. The test holds the session's
//! action lock itself, as a long action of another call would, queues two clicks behind it (a plain one and the
//! approved one of a held call) and lets them go. A third button renames "Note" to "Remove", a name the gate holds
//! (job-4edi). Inside the crate because the lock is private. Skips without a
//! Chromium-family browser, as `tests/web_tools.rs`.

use super::*;
use partnerit_approvals::{ApprovalId, Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PAGE: &str = "<!doctype html><html><head><title>Gate order</title></head><body>\
<button id=\"n\" onclick=\"note(this.textContent.toLowerCase())\">Note</button> <button onclick=\"note('delete')\">Delete</button>\
<button onclick=\"document.getElementById('n').textContent = 'Remove'\">Rename</button>\
<p id=\"log\">clicked:</p>\
<script>function note(w) { document.getElementById('log').textContent += ' ' + w; }</script></body></html>";

pub(super) struct Allow;

impl WebResponder for Allow {
    fn origin(&self, _q: OriginQuestion) -> Answer<OriginAnswer> {
        Box::pin(async { OriginAnswer::Allow })
    }
    fn certificate(&self, _q: CertificateQuestion) -> Answer<CertificateAnswer> {
        Box::pin(async { CertificateAnswer::Accept })
    }
    fn secret(&self, _q: SecretQuestion) -> Answer<SecretAnswer> {
        Box::pin(async { SecretAnswer::Cancel })
    }
    fn auth(&self, _q: AuthQuestion) -> Answer<AuthAnswer> {
        Box::pin(async { AuthAnswer::Cancel })
    }
    fn ask_user(&self, _q: UserRequest) -> Answer<UserAnswer> {
        Box::pin(async { UserAnswer::Declined })
    }
}

/// Serves [`PAGE`] for every request; its address.
pub(super) async fn page_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let (status, body) = if req.starts_with(b"GET / ") { ("200 OK", PAGE) } else { ("404 Not Found", "") };
                let head = format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/")
}

struct Fx {
    _dir: tempfile::TempDir,
    m: Arc<WebManager>,
    panel: Panel,
    who: ConversationId,
    name: String,
}

async fn fx() -> Option<Fx> {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let url = page_server().await;
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
    settings.user_id = Some("user-test".into());
    let m = WebManager::new(audit, Arc::new(Allow), settings);
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-jxay-web").unwrap();
    let v = m.open(&who, &url, "check the order of approved clicks", None).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let name = v["session"].as_str().unwrap().to_string();
    Some(Fx { _dir: dir, m, panel, who, name })
}

impl Fx {
    async fn snapshot(&self) -> String {
        let v = self.m.snapshot(&self.who, None).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message));
        v["text"].as_str().unwrap().to_string()
    }

    async fn button(&self, name: &str) -> String {
        let snap = self.snapshot().await;
        let head = format!("- button \"{name}\"");
        let line = snap.lines().map(str::trim_start).find(|l| l.starts_with(&head)).unwrap_or_else(|| panic!("no button {name:?} in\n{snap}"));
        line.rsplit_once("[ref=").unwrap().1.split(']').next().unwrap().to_string()
    }

    /// The click on "Delete", held, then approved by the panel: its reference and approval id.
    async fn approved_delete(&self) -> (String, String) {
        let del = self.button("Delete").await;
        let f = self.m.click(&self.who, None, &del, None).await.expect_err("held");
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
        self.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        (del, id)
    }

    /// What the page recorded.
    async fn clicked(&self) -> String {
        let snap = self.snapshot().await;
        // The line is `- paragraph "clicked: <words>" [ref=…]` (or the text alone).
        snap.lines().find_map(|l| l.split_once("clicked:").map(|(_, r)| r.split('"').next().unwrap_or_default().trim().to_string())).unwrap_or_else(|| panic!("no log line in\n{snap}"))
    }
}

/// job-hg7x: a repeated call gets a hold whose approval lets it through, also after other actions in the session. While nobody has
/// decided it is the same hold; an approval given before those actions is not good for the call, so that is held anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_call_is_held_for_the_session_as_it_is_now() {
    let Some(fx) = fx().await else { return };
    let del = fx.button("Delete").await;
    let held = || async {
        let f = fx.m.click(&fx.who, None, &del, None).await.expect_err("held");
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        ApprovalId::from(f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap())
    };
    let note = || async { drop(fx.m.click(&fx.who, None, &fx.button("Note").await, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message))) };
    let first = held().await;
    assert_eq!(held().await, first, "nothing changed");
    note().await;
    assert_eq!(held().await, first, "nobody has decided yet");
    fx.panel.decide(&first, PanelDecision::Approve).unwrap();
    assert_eq!(held().await, first, "approved for this state");
    note().await;
    let second = held().await;
    assert_ne!(second, first, "the approval was for the earlier state");
    assert_eq!(fx.m.click(&fx.who, None, &del, Some(first.as_str())).await.expect_err("refused").kind, "session_changed");
    fx.panel.decide(&second, PanelDecision::Approve).unwrap();
    fx.m.click(&fx.who, None, &del, Some(second.as_str())).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!(fx.clicked().await, "note note delete");
    fx.m.end_all("ended_all", "test finished").await;
}

/// Lets the spawned call run up to where it waits (for the lock, the stand-in of a long action).
async fn settle() {
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// A plain click that was already waiting for the session when the approved click arrived: it goes first, and then the
/// approved click finds the session changed and does nothing. Before job-jxay the approved click passed the gate's
/// check at once, waited behind the plain one and was done after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_queued_before_an_approved_click_withdraws_it() {
    for _ in 0..5 {
        let Some(fx) = fx().await else { return };
        let (del, id) = fx.approved_delete().await;
        let note = fx.button("Note").await;
        let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
        let long_action = s.action.lock().await;
        let (m, who) = (fx.m.clone(), fx.who.clone());
        let plain = tokio::spawn(async move { m.click(&who, None, &note, None).await });
        settle().await;
        let (m, who) = (fx.m.clone(), fx.who.clone());
        let approved = tokio::spawn(async move { m.click(&who, None, &del, Some(&id)).await });
        settle().await;
        drop(long_action);
        plain.await.unwrap().unwrap_or_else(|f| panic!("the plain click: {} {}", f.kind, f.message));
        let approved = approved.await.unwrap();
        let clicked = fx.clicked().await;
        fx.m.end_all("ended_all", "test finished").await;
        match approved {
            Err(f) => {
                assert_eq!(f.kind, "session_changed", "{}", f.message);
                assert_eq!(clicked, "note", "the withdrawn click must not have run");
                return;
            }
            // On a busy computer the plain click still described its button when the approved one queued, which then went first.
            Ok(_) => assert_eq!(clicked, "delete note", "the approved click was done after another action that came after its check"),
        }
    }
    panic!("the plain click never queued first");
}

/// An approved click that waits first is checked and done before the plain click behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_click_queued_first_is_done_with_nothing_between() {
    let Some(fx) = fx().await else { return };
    let (del, id) = fx.approved_delete().await;
    let note = fx.button("Note").await;
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    let long_action = s.action.lock().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let approved = tokio::spawn(async move { m.click(&who, None, &del, Some(&id)).await });
    settle().await;
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let plain = tokio::spawn(async move { m.click(&who, None, &note, None).await });
    settle().await;
    drop(long_action);
    approved.await.unwrap().unwrap_or_else(|f| panic!("the approved click: {} {}", f.kind, f.message));
    plain.await.unwrap().unwrap_or_else(|f| panic!("the plain click: {} {}", f.kind, f.message));
    assert_eq!(fx.clicked().await, "delete note");
    fx.m.end_all("ended_all", "test finished").await;
}

/// job-4edi: a plain click on "Note" waits for the session; meanwhile the page renames the button to "Remove", a name the
/// gate holds. The click is described again under the lock and refused as changed: neither done unapproved nor recorded
/// as a click on "Note". Before job-4edi the description was read only before the lock, so the click went through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_element_renamed_while_the_click_waits_is_not_clicked() {
    let Some(fx) = fx().await else { return };
    let note = fx.button("Note").await;
    let rename = fx.button("Rename").await;
    let s = fx.m.resolve(&fx.who, Some(&fx.name)).unwrap();
    let long_action = s.action.lock().await;
    let (m, who, r) = (fx.m.clone(), fx.who.clone(), note.clone());
    let plain = tokio::spawn(async move { m.click(&who, None, &r, None).await });
    settle().await;
    // The page's own change, not an action of the tools (the test holds the lock).
    s.web.click(&rename).await.unwrap();
    drop(long_action);
    let f = plain.await.unwrap().expect_err("the renamed button was clicked");
    assert_eq!(f.kind, "element_changed", "{}", f.message);
    assert!(f.message.contains("Remove"), "{}", f.message);
    assert_eq!(fx.clicked().await, "", "the renamed button must not have been clicked");
    let audit = std::fs::read_to_string(fx._dir.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains("\"web_click\""), "a click was recorded");
    // Called again, the click is held for the new name.
    let removed = fx.button("Remove").await;
    let f = fx.m.click(&fx.who, None, &removed, None).await.expect_err("held");
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    fx.m.end_all("ended_all", "test finished").await;
}
