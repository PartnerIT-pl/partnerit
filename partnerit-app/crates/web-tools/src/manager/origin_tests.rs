//! job-2fww: a question about a new site that nobody answered is no decision. The next navigation asks again, what the page
//! does by itself asks nothing, and only the person's refusal stays for the session. With a real browser; skips, with a
//! message, without a Chromium-family one.

use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How the window answers a question about a new site.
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
        self.1.fetch_add(1, Ordering::SeqCst);
        let window = *self.0.lock().unwrap();
        Box::pin(async move {
            match window {
                Window::Accepts => OriginAnswer::Allow,
                Window::Silent => std::future::pending().await,
                Window::Refuses | Window::Absent => OriginAnswer::Refuse,
            }
        })
    }
    fn certificate(&self, _q: CertificateQuestion) -> Answer<CertificateAnswer> {
        Box::pin(async { CertificateAnswer::Refuse })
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

/// Pages on plain HTTP. `/leave` and `/frames` ask for `other` again and again by themselves, as the tab's own page and in
/// frames, and count the attempts in their title.
async fn pages(other: String) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            let other = other.clone();
            tokio::spawn(async move {
                let mut got = vec![0u8; 4096];
                let n = a.read(&mut got).await.unwrap_or(0);
                let act = if got[..n].starts_with(b"GET /leave") {
                    format!("location.href='{other}'")
                } else if got[..n].starts_with(b"GET /frames") {
                    format!("const f=document.createElement('iframe');f.src='{other}';document.body.append(f)")
                } else {
                    String::new()
                };
                let page = format!("<!doctype html><title>0</title><body><p>a page</p><script>let n=0;setInterval(()=>{{document.title=String(++n);{act}}},300)</script>");
                let _ = a.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
            });
        }
    });
    port
}

struct Fx {
    _dir: tempfile::TempDir,
    m: Arc<WebManager>,
    who: ConversationId,
    window: Arc<Mutex<Window>>,
    asked: Arc<AtomicUsize>,
    /// The site the session is opened on, and one new to it.
    here: String,
    other: String,
    audit: PathBuf,
}

impl Fx {
    async fn new(window: Window) -> Option<Fx> {
        if let Err(e) = partnerit_web::find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let (window, asked) = (Arc::new(Mutex::new(window)), Arc::new(AtomicUsize::new(0)));
        let audit_file = dir.path().join("audit.jsonl");
        let audit = Arc::new(Writer::open(&audit_file, WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
        settings.question_timeout = Duration::from_secs(1);
        let m = WebManager::new(audit, Arc::new(Script(window.clone(), asked.clone())), settings);
        let who = ConversationId::external("conversation-2fww-web").unwrap();
        let other = format!("http://127.0.0.1:{}", pages(String::new()).await);
        let here = format!("http://127.0.0.1:{}", pages(format!("{other}/")).await);
        Some(Fx { _dir: dir, m, who, window, asked, here, other, audit: audit_file })
    }

    fn count(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn set(&self, w: Window) {
        *self.window.lock().unwrap() = w;
    }

    async fn open(&self, path: &str) {
        let url = format!("{}{path}", self.here);
        self.m.open(&self.who, &url, "look at the page", Some("ai-panel")).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    }

    async fn go(&self, site: &str) -> Result<Value, Fail> {
        self.m.navigate(&self.who, None, &format!("{site}/")).await
    }

    fn records(&self) -> String {
        std::fs::read_to_string(&self.audit).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_no_answer_the_next_navigation_asks_again() {
    let Some(fx) = Fx::new(Window::Silent).await else { return };
    fx.open("/").await;
    for asked in 1..=2 {
        let f = fx.go(&fx.other).await.unwrap_err();
        assert_eq!((f.code, f.kind), (code::TIMEOUT, "origin_unanswered"), "{}", f.message);
        assert!(f.message.contains(&fx.other) && f.message.contains("nothing was decided") && !f.message.contains("refused"), "{}", f.message);
        assert_eq!(fx.count(), asked);
    }
    fx.set(Window::Accepts);
    let v = fx.go(&fx.other).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!((v["loaded"] == true, fx.count()), (true, 3), "{v}");
    assert!(fx.records().contains("\"by\":\"timeout\""));
    fx.m.end_all("ended_all", "test finished").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_by_the_person_stays() {
    let Some(fx) = Fx::new(Window::Refuses).await else { return };
    fx.open("/").await;
    for _ in 0..2 {
        let f = fx.go(&fx.other).await.unwrap_err();
        assert_eq!((f.code, f.kind), (code::BLOCKED, "origin_refused"), "{}", f.message);
        assert!(f.message.contains("The user refused") && f.message.contains("Do not try it again"), "{}", f.message);
        fx.set(Window::Accepts);
    }
    assert_eq!(fx.count(), 1);
    fx.m.end_all("ended_all", "test finished").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_no_answer_the_page_itself_asks_nothing() {
    for path in ["/leave", "/frames"] {
        let Some(fx) = Fx::new(Window::Silent).await else { return };
        fx.open(path).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let s = fx.m.session("ai-panel").unwrap();
        let attempts = s.web.page_info(&s.current_tab()).await.unwrap().title;
        assert!(attempts.parse::<u32>().is_ok_and(|n| n >= 8), "{path} asked on: {attempts}");
        assert_eq!(fx.count(), 1, "{path}");
        assert_eq!(s.web.origin_decision(&fx.other), None, "{path}");
        if path == "/leave" {
            assert!(fx.records().contains("\"by\":\"unanswered\""));
        }
        fx.m.end_all("ended_all", "test finished").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_window_nothing_is_decided() {
    let Some(fx) = Fx::new(Window::Absent).await else { return };
    fx.open("/").await;
    let f = fx.go(&fx.other).await.unwrap_err();
    assert_eq!((f.code, f.kind), (code::BLOCKED, NO_OPERATOR_WINDOW), "{}", f.message);
    assert!(f.message.contains("nothing was decided") && !f.message.contains("until the session ends"), "{}", f.message);
    fx.set(Window::Accepts);
    let v = fx.go(&fx.other).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert!(v["loaded"] == true, "{v}");
    fx.m.end_all("ended_all", "test finished").await;
}
