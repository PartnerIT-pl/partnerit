//! job-6e5j: what the agent reads when a load ended because a certificate was not accepted, for every reason, with a real
//! browser. Before, it was only `net::ERR_ABORTED`. And job-lvkq: a question nobody answered is no decision, so the next
//! navigation asks again; job-grqo: the window reads the same in the session's state.
//!
//! The panel is `openssl s_server` on 127.0.0.1 behind a front that can close every connection but the browser's (told by
//! the GREASE cipher suites of RFC 8701, which Chromium offers and this application does not), so that the application
//! cannot read the certificate. Skips, with a message, without `openssl` or a Chromium-family browser.

use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use std::process::{Child, Command, Stdio};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

/// How the window answers a certificate question.
#[derive(Clone, Copy, PartialEq)]
enum Window {
    Accepts,
    Refuses,
    Silent,
    Absent,
}

struct Script(Arc<Mutex<Window>>, Arc<AtomicUsize>);

impl WebResponder for Script {
    fn origin(&self, _q: OriginQuestion) -> Answer<OriginAnswer> {
        Box::pin(async { OriginAnswer::Allow })
    }
    fn certificate(&self, _q: CertificateQuestion) -> Answer<CertificateAnswer> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let window = *self.0.lock().unwrap();
        Box::pin(async move {
            match window {
                Window::Accepts => CertificateAnswer::Accept,
                Window::Silent => std::future::pending().await,
                Window::Refuses | Window::Absent => CertificateAnswer::Refuse,
            }
        })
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
    fn operator_attached(&self) -> bool {
        *self.0.lock().unwrap() != Window::Absent
    }
}

struct Panel(Child);

impl Drop for Panel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn is_browser(hello: &[u8]) -> bool {
    // Record and message headers, version, random, session id, then the suites.
    let Some(&session) = hello.get(43) else { return false };
    let at = 44 + usize::from(session);
    let Some(len) = hello.get(at..at + 2).map(|l| usize::from(u16::from_be_bytes([l[0], l[1]]))) else { return false };
    hello.get(at + 2..at + 2 + len).is_some_and(|s| s.chunks_exact(2).any(|c| c[0] == c[1] && c[0] & 0x0f == 0x0a))
}

/// The panel and the port of its front; while `hidden` is set only the browser gets through.
async fn panel(dir: &std::path::Path, hidden: Arc<AtomicBool>) -> Option<(Panel, u16)> {
    let (crt, key) = (dir.join("panel.crt"), dir.join("panel.key"));
    let made = Command::new("openssl")
        .args(["req", "-x509", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=panel.example.test", "-days", "30", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&crt)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("SKIPPED: no openssl");
        return None;
    }
    let mut child = Command::new("openssl").args(["s_server", "-www", "-accept", "127.0.0.1:0", "-cert"]).arg(&crt).arg("-key").arg(&key).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let out = tokio::process::ChildStdout::from_std(child.stdout.take().unwrap()).unwrap();
    let child = Panel(child);
    let mut lines = tokio::io::BufReader::new(out).lines();
    let port: u16 = loop {
        let line = lines.next_line().await.unwrap().expect("the panel listens");
        if let Some(p) = line.strip_prefix("ACCEPT ").and_then(|a| a.rsplit_once(':')) {
            break p.1.trim().parse().unwrap();
        }
    };
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = front.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = front.accept().await {
            let hidden = hidden.load(Ordering::SeqCst);
            tokio::spawn(async move {
                // The suites are at the beginning of the hello; the whole of it may come in parts.
                let mut hello = vec![0u8; 400];
                let mut n = 0;
                while n < 150 {
                    match a.read(&mut hello[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(more) => n += more,
                    }
                }
                if hidden && !is_browser(&hello[..n]) {
                    return;
                }
                let Ok(mut b) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else { return };
                if b.write_all(&hello[..n]).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    Some((child, at))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_reads_why_a_certificate_was_not_accepted() {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let hidden = Arc::new(AtomicBool::new(false));
    let Some((_panel, port)) = panel(dir.path(), hidden.clone()).await else { return };
    let (window, asked) = (Arc::new(Mutex::new(Window::Refuses)), Arc::new(AtomicUsize::new(0)));
    let audit_file = dir.path().join("audit.jsonl");
    let audit = Arc::new(Writer::open(&audit_file, WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
    settings.question_timeout = Duration::from_secs(2);
    let m = WebManager::new(audit, Arc::new(Script(window.clone(), asked.clone())), settings);
    let who = ConversationId::external("conversation-6e5j-web").unwrap();
    let origin = format!("https://127.0.0.1:{port}");
    let url = format!("{origin}/");

    let cases: [(Window, bool, usize, &str, &[&str]); 4] = [
        (Window::Refuses, false, 1, "refused", &["the user refused the certificate", "until the session ends", "tell the user"]),
        (Window::Silent, false, 2, "timeout", &["nobody answered", "nothing was decided", "tmux_web_navigate again"]),
        (Window::Absent, false, 2, "no_window", &["no operator window is connected", "nothing was decided", "tmux_web_navigate again", "do not retry"]),
        (Window::Accepts, true, 0, "unreadable", &["could not read that certificate", "never accepted", "tmux_web_navigate once more"]),
    ];
    for (answer, hide, questions, reason, texts) in cases {
        *window.lock().unwrap() = answer;
        hidden.store(hide, Ordering::SeqCst);
        asked.store(0, Ordering::SeqCst);
        let check = |v: &Value| {
            let said = v["load_error"].as_str().unwrap_or_else(|| panic!("no load_error: {v}"));
            assert!(!said.contains("ERR_ABORTED") && said.contains(&origin) && said.contains("ERR_CERT_AUTHORITY_INVALID"), "{said}");
            texts.iter().for_each(|t| assert!(said.contains(t), "{t:?} is not in: {said}"));
            assert!(answer == Window::Refuses || !said.contains("until the session ends"), "{said}");
            assert!(!said.contains("tmux_web_close"), "{said}");
            let notice = m.session("ai-panel").unwrap().certificate_notice();
            assert_eq!(notice, Some(CertificateNotice { origin: origin.clone(), url: url.clone(), error: "ERR_CERT_AUTHORITY_INVALID".into(), reason }));
            assert_eq!((v["loaded"] == true, v["operator_window"] == "none"), (false, answer == Window::Absent), "{v}");
        };
        check(&m.open(&who, &url, "look at the panel", Some("ai-panel")).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message)));
        // Again in the same session: what the person refused stays refused without a question, and the reason is still said;
        // what nobody decided is asked again.
        check(&m.navigate(&who, None, &url).await.unwrap_or_else(|f| panic!("navigate: {} {}", f.kind, f.message)));
        assert_eq!(asked.load(Ordering::SeqCst), questions);
        assert!(!dir.path().join("known-web-certificates").exists(), "nothing was accepted");
        m.close(&who, None).await.unwrap_or_else(|f| panic!("close: {} {}", f.kind, f.message));
    }

    // Accepted, the page opens; an error of another kind stays the browser's own.
    hidden.store(false, Ordering::SeqCst);
    let v = m.open(&who, &url, "look at the panel", Some("ai-panel")).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    assert!(v["loaded"] == true && v["load_error"].is_null(), "{v}");
    let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let v = m.navigate(&who, None, &format!("https://127.0.0.1:{nobody}/")).await.unwrap_or_else(|f| panic!("navigate: {} {}", f.kind, f.message));
    assert_eq!(v["load_error"], "net::ERR_CONNECTION_REFUSED", "{v}");
    m.end_all("ended_all", "test finished").await;
    let audit = std::fs::read_to_string(audit_file).unwrap();
    assert!(audit.contains("no_fingerprint"), "{audit}");
}

#[test]
fn a_blocked_certificate_is_said_too() {
    let said = certificate_text("https://panel.example.test", None, true);
    assert!(said.contains("another certificate than the one that was checked") && said.contains("tell the user"), "{said}");
    assert!(certificate_text("https://panel.example.test", None, false).contains("was not accepted"));
    // Nobody answered the question about it: the block stays until they accept, and navigating again asks them.
    for why in ["timeout", NO_OPERATOR_WINDOW] {
        let refused = CertificateRefused { why, error: partnerit_web::CERT_DIFFERS_FROM_CHECK.into() };
        let said = certificate_text("https://panel.example.test", Some(&refused), true);
        assert!(said.contains("another certificate") && said.contains("nothing was accepted") && said.contains("tmux_web_navigate again") && !said.contains("tmux_web_close"), "{said}");
    }
}

/// Pages on plain HTTP that ask for `panel` again and again by themselves: `/fetch` in the background, `/leave` as the tab's
/// own page. Their title counts the attempts.
async fn restless(panel: String) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            let mut got = vec![0u8; 4096];
            let n = a.read(&mut got).await.unwrap_or(0);
            let act = if got[..n].starts_with(b"GET /leave") { format!("location.href='{panel}'") } else { format!("fetch('{panel}',{{mode:'no-cors'}}).then(()=>{{document.title='REACHED'}}).catch(()=>{{}})") };
            let page = format!("<!doctype html><title>0</title><p>restless</p><script>let n=0;setInterval(()=>{{document.title=String(++n);{act}}},300)</script>");
            let _ = a.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
        }
    });
    port
}

/// job-lvkq: after a question nobody answered, what the page does by itself asks nothing; a navigation that is asked for
/// asks again, and after a yes the page opens. job-grqo: what the window is told on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_navigation_that_is_asked_for_asks_again() {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let Some((_panel, port)) = panel(dir.path(), Arc::new(AtomicBool::new(false))).await else { return };
    let (window, asked) = (Arc::new(Mutex::new(Window::Silent)), Arc::new(AtomicUsize::new(0)));
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
    settings.question_timeout = Duration::from_secs(1);
    let m = WebManager::new(audit, Arc::new(Script(window.clone(), asked.clone())), settings);
    let who = ConversationId::external("conversation-lvkq-web").unwrap();
    let url = format!("https://127.0.0.1:{port}/");
    let pages = format!("http://127.0.0.1:{}", restless(url.clone()).await);
    let count = || asked.load(Ordering::SeqCst);
    let ok = |r: Result<Value, Fail>| r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));

    // The page's own requests: one question for all of them, and nothing about a page the tab did not get.
    ok(m.open(&who, &format!("{pages}/fetch"), "look at the page", Some("ai-panel")).await);
    let s = m.session("ai-panel").unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let attempts = s.web.page_info(&s.current_tab()).await.unwrap().title;
    assert!(attempts.parse::<u32>().is_ok_and(|n| n >= 8), "the page asked on, and got nothing: {attempts}");
    assert_eq!((count(), s.certificate_notice()), (1, None));

    // A page that wants to leave for the panel: the navigation to it was asked for, so one more question; its own ones after
    // that ask nothing, and the window is told why the tab does not get the panel.
    ok(m.navigate(&who, None, &format!("{pages}/leave")).await);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(count(), 2);
    let until = Instant::now() + Duration::from_secs(5);
    // Between two attempts of the page the notice is away for a moment.
    while s.certificate_notice().map(|n| n.reason) != Some("timeout") {
        assert!(Instant::now() < until, "no notice");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Another page of the agent's choice: the notice goes.
    let v = ok(m.navigate(&who, None, &format!("{pages}/fetch")).await);
    assert!(v["loaded"] == true && s.certificate_notice().is_none(), "{v}");
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Asked for, asked again; and after a yes the page opens.
    *window.lock().unwrap() = Window::Accepts;
    let before = count();
    let v = ok(m.navigate(&who, None, &url).await);
    assert!(v["loaded"] == true && v["load_error"].is_null(), "{v}");
    assert_eq!((count(), s.certificate_notice()), (before + 1, None));
    m.end_all("ended_all", "test finished").await;
}
