//! The web library against a real headless browser and the test pages' container (`tests/web`).
//!
//! Skips with a message when no Chromium-family browser is installed or Docker is not available. Each test starts its
//! own container (`partnerit-web-<pid>-<n>`, published on 127.0.0.1 only, removed when the test ends) and its own
//! browser; at most two browsers run at once (a session takes 370–520 MiB, spike 8.0).

use partnerit_web::*;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};

static IMAGE: OnceLock<String> = OnceLock::new();
static BROWSERS: Semaphore = Semaphore::const_new(2);
static SEQ: AtomicUsize = AtomicUsize::new(0);
const WAIT: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------------------------------------------
// The environment

fn skip_reason() -> Option<String> {
    static R: OnceLock<Option<String>> = OnceLock::new();
    R.get_or_init(|| {
        if let Err(e) = find_browser(None) {
            return Some(format!("no Chromium-family browser: {e}"));
        }
        let ok = std::process::Command::new("docker").args(["info", "--format", "{{.ServerVersion}}"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        if !matches!(ok, Ok(s) if s.success()) {
            return Some("Docker is not available".into());
        }
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/web");
        match ensure_image(&dir) {
            Ok(tag) => {
                let _ = IMAGE.set(tag);
                None
            }
            Err(e) => panic!("{e}"),
        }
    })
    .clone()
}

/// The tag of the test pages image: a short hash of the `tests/web` contents (the same pipeline as the shell scripts:
/// sha256 of the sorted `sha256sum` listing), so checkouts with different pages never share a tag.
fn image_tag(dir: &Path) -> String {
    let out = std::process::Command::new("sh")
        .args(["-c", "cd \"$1\" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12", "sh"])
        .arg(dir)
        .output()
        .expect("sh runs");
    assert!(out.status.success(), "hash of the test pages: {}", String::from_utf8_lossy(&out.stderr));
    format!("partnerit-web-test:{}", String::from_utf8_lossy(&out.stdout).trim())
}

/// Builds the image from `dir` only when its tag is missing; tags of other contents are left alone.
fn ensure_image(dir: &Path) -> std::result::Result<String, String> {
    let tag = image_tag(dir);
    let present = std::process::Command::new("docker").args(["image", "inspect", &tag]).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| e.to_string())?;
    if !present.success() {
        let out = std::process::Command::new("docker").args(["build", "-q", "-t", &tag]).arg(dir).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("docker build of the test pages failed: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }
    Ok(tag)
}

fn image() -> &'static str {
    IMAGE.get().expect("skip_reason ran first")
}

macro_rules! skip_without_browser {
    () => {
        if let Some(r) = skip_reason() {
            eprintln!("SKIPPED: {r}");
            return;
        }
    };
}

fn docker(args: &[&str]) -> std::process::Output {
    std::process::Command::new("docker").args(args).stdin(Stdio::null()).output().expect("docker runs")
}

struct Container {
    name: String,
    http: u16,
    https: u16,
}

impl Drop for Container {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = docker(&["rm", "-f", &self.name]);
    }
}

fn host_port(name: &str, port: &str) -> u16 {
    let out = docker(&["port", name, port]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("127.0.0.1:"))
        .find_map(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("no 127.0.0.1 port for {port}"))
}

impl Container {
    fn start() -> Container {
        let name = format!("partnerit-web-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst));
        let out = docker(&["run", "-d", "--name", &name, "-p", "127.0.0.1::8701", "-p", "127.0.0.1::8702", image()]);
        assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
        let mut c = Container { name, http: 0, https: 0 };
        c.http = host_port(&c.name, "8701/tcp");
        c.https = host_port(&c.name, "8702/tcp");
        let until = Instant::now() + Duration::from_secs(15);
        while std::net::TcpStream::connect(("127.0.0.1", c.http)).is_err() || c.get("/control/cert").is_none() {
            assert!(Instant::now() < until, "the test pages did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        c
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.http)
    }
    fn cross(&self, path: &str) -> String {
        format!("http://localhost:{}{path}", self.http)
    }

    /// A plain HTTP/1.0 request to the container (control endpoints).
    fn request(&self, method: &str, path: &str) -> Option<String> {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", self.http)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        write!(s, "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n").ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).ok()?;
        out.split_once("\r\n\r\n").map(|(_, b)| b.to_owned())
    }
    fn get(&self, path: &str) -> Option<String> {
        self.request("GET", path)
    }
    fn cert(&self) -> String {
        let v: serde_json::Value = serde_json::from_str(&self.get("/control/cert").unwrap()).unwrap();
        v["sha256"].as_str().unwrap().to_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A session with its events recorded

#[derive(Clone, Copy, PartialEq)]
enum Nav {
    AllowAll,
    Manual,
}

struct H {
    ws: WebSession,
    tab: String,
    c: Container,
    log: Arc<Mutex<Vec<SessionEvent>>>,
    notify: Arc<Notify>,
    _nav: Arc<Mutex<Nav>>,
    profile_root: tempfile::TempDir,
    downloads: tempfile::TempDir,
    _permit: tokio::sync::SemaphorePermit<'static>,
}

impl H {
    async fn new(nav: Nav) -> H {
        let permit = BROWSERS.acquire().await.unwrap();
        let c = Container::start();
        let profile_root = tempfile::tempdir().unwrap();
        let downloads = tempfile::tempdir().unwrap();
        let opts = SessionOptions::new(profile_root.path(), downloads.path());
        let (ws, mut rx) = WebSession::launch(opts).await.expect("the browser starts");
        let tab = ws.first_tab().expect("a first tab");
        let log = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let nav = Arc::new(Mutex::new(nav));
        {
            let (log, notify, nav, ws) = (log.clone(), notify.clone(), nav.clone(), ws.clone());
            tokio::spawn(async move {
                while let Some(e) = rx.recv().await {
                    if let SessionEvent::Navigation(n) = &e {
                        if n.question && *nav.lock().unwrap() == Nav::AllowAll {
                            ws.answer_navigation(n.id, true).unwrap();
                        }
                    }
                    log.lock().unwrap().push(e);
                    notify.notify_waiters();
                }
            });
        }
        H { ws, tab, c, log, notify, _nav: nav, profile_root, downloads, _permit: permit }
    }

    fn mark(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    /// The first event from `from` on that `f` accepts.
    async fn wait_event<T>(&self, from: usize, what: &str, f: impl Fn(&SessionEvent) -> Option<T>) -> T {
        let until = Instant::now() + WAIT;
        loop {
            let n = self.notify.notified();
            if let Some(t) = self.log.lock().unwrap()[from..].iter().find_map(&f) {
                return t;
            }
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no event: {what}; events: {:#?}", &self.log.lock().unwrap()[from..]);
            let _ = tokio::time::timeout(left.min(Duration::from_millis(200)), n).await;
        }
    }

    fn events_since(&self, from: usize) -> Vec<SessionEvent> {
        self.log.lock().unwrap()[from..].to_vec()
    }

    async fn open(&self, path: &str) -> Navigated {
        self.ws.navigate(&self.tab, &self.c.url(path), WAIT).await.unwrap_or_else(|e| panic!("navigate {path}: {e}"))
    }

    /// As the tool layer does it: the field's state is read when the user is asked.
    async fn fill(&self, reference: &str, value: &str) -> partnerit_web::Result<ElementInfo> {
        let state = self.ws.field_state(reference).await?;
        self.ws.fill_secret(reference, value, &state).await
    }

    async fn snap(&self) -> String {
        self.ws.snapshot(&self.tab).await.expect("snapshot").text
    }

    /// Polls the snapshot until it contains `text`.
    async fn snap_until(&self, text: &str) -> String {
        let until = Instant::now() + WAIT;
        loop {
            let s = self.snap().await;
            if s.contains(text) {
                return s;
            }
            assert!(Instant::now() < until, "the page never showed {text:?}:\n{s}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Ends the session and checks that the profile is gone.
    async fn finish(self) {
        let profile = self.ws.browser().profile_dir().to_path_buf();
        self.ws.close().await.expect("close");
        assert!(!profile.exists(), "the profile {} is left", profile.display());
        assert_eq!(self.ws.end_reason(), Some(EndReason::ClientDisconnect));
        drop(self.profile_root);
        drop(self.downloads);
    }
}

/// The references of lines `- <role> "<name>"…`.
fn refs(snapshot: &str, role: &str, name: &str) -> Vec<String> {
    let head = format!("- {role} {}", serde_json::to_string(name).unwrap());
    snapshot
        .lines()
        .filter(|l| l.trim_start().starts_with(&head))
        .filter_map(|l| l.rsplit_once("[ref=").map(|(_, r)| r.trim_end_matches(']').to_owned()))
        .collect()
}

fn one_ref(snapshot: &str, role: &str, name: &str) -> String {
    refs(snapshot, role, name).into_iter().next().unwrap_or_else(|| panic!("no {role} {name:?} in:\n{snapshot}"))
}

fn line_of<'a>(snapshot: &'a str, role: &str, name: &str) -> &'a str {
    let head = format!("- {role} {}", serde_json::to_string(name).unwrap());
    snapshot.lines().find(|l| l.trim_start().starts_with(&head)).unwrap_or_else(|| panic!("no {role} {name:?} in:\n{snapshot}"))
}

// ---------------------------------------------------------------------------------------------------------------
// The browser process

#[cfg(target_os = "linux")]
fn group_alive(pid: u32) -> bool {
    unsafe { libc::kill(-(pid as i32), 0) == 0 }
}

#[cfg(target_os = "linux")]
fn wait_group_gone(pid: u32, within: Duration) -> Duration {
    let t0 = Instant::now();
    while group_alive(pid) {
        assert!(t0.elapsed() < within, "the browser's processes are still running after {within:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
    t0.elapsed()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn browser_ends_when_its_pipe_closes() {
    skip_without_browser!();
    let _permit = BROWSERS.acquire().await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let (b, _events) = Browser::launch(&LaunchOptions::new(root.path())).await.unwrap();
    assert!(b.version().contains('/'), "version {:?}", b.version());
    let pid = b.pid();
    assert!(group_alive(pid));
    // No debugging port: nothing listens for the browser.
    let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap();
    assert!(cmdline.contains("--remote-debugging-pipe") && !cmdline.contains("--remote-debugging-port"));
    b.connection().close_pipe();
    let took = wait_group_gone(pid, Duration::from_secs(5));
    eprintln!("browser gone {took:?} after its pipe closed");
    // The profile stays until it is removed; `close` removes it.
    assert!(b.profile_dir().exists());
    let profile = b.profile_dir().to_path_buf();
    b.close().await.unwrap();
    assert!(!profile.exists());
}

/// Run as a child process by `browser_ends_with_its_killed_owner`: starts a browser, says where, and waits to be killed.
#[test]
fn owner_child() {
    let Ok(root) = std::env::var("PARTNERIT_WEB_OWNER_ROOT") else { return };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (b, _events) = Browser::launch(&LaunchOptions::new(root)).await.unwrap();
        println!("OWNER pid={} profile={}", b.pid(), b.profile_dir().display());
        tokio::time::sleep(Duration::from_secs(120)).await;
        drop(b);
    });
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn browser_ends_with_its_killed_owner() {
    use std::io::BufRead;
    skip_without_browser!();
    let _permit = BROWSERS.acquire().await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "owner_child", "--nocapture", "--test-threads=1"])
        .env("PARTNERIT_WEB_OWNER_ROOT", root.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let line = std::io::BufReader::new(out).lines().map_while(|l| l.ok()).find(|l| l.contains("OWNER ")).expect("the child started a browser");
    // The test harness prints `test owner_child ... ` before the child's own line.
    let line = line.split_once("OWNER ").unwrap().1.to_owned();
    let pid: u32 = line.split_whitespace().find_map(|w| w.strip_prefix("pid=")).unwrap().parse().unwrap();
    let profile = std::path::PathBuf::from(line.split_once("profile=").unwrap().1);
    assert!(group_alive(pid) && profile.exists());
    child.kill().unwrap();
    child.wait().unwrap();
    let took = wait_group_gone(pid, Duration::from_secs(5));
    eprintln!("browser gone {took:?} after its owner was killed");
    // Nothing is left but the profile, which the sweep at the next start removes.
    assert!(profile.exists());
    let r = sweep(root.path());
    assert_eq!(r.removed, vec![profile.clone()]);
    assert!(!profile.exists());
}

// ---------------------------------------------------------------------------------------------------------------
// Navigation

#[tokio::test(flavor = "multi_thread")]
async fn navigation_held_new_origin_asked_refusal_remembered() {
    skip_without_browser!();
    let h = H::new(Nav::Manual).await;
    let origin = format!("http://127.0.0.1:{}", h.c.http);
    // A new origin: the request is held until the answer.
    let m = h.mark();
    let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), h.c.url("/table"));
    let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
    let q = h.wait_event(m, "navigation question", |e| match e {
        SessionEvent::Navigation(n) if n.question => Some(n.clone()),
        _ => None,
    })
    .await;
    assert_eq!((q.origin.as_str(), q.top_level, q.cause.as_deref(), q.redirect), (origin.as_str(), true, Some("api"), false));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!nav.is_finished(), "the navigation went on before the answer");
    assert_eq!(h.ws.tabs()[0].url, "about:blank");
    h.ws.answer_navigation(q.id, true).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert!(n.loaded && n.url.ends_with("/table") && n.title == "Virtual machines", "{n:?}");
    // The same origin again: no question, only the record.
    let m = h.mark();
    h.open("/admin").await;
    let ev = h.events_since(m);
    assert!(ev.iter().any(|e| matches!(e, SessionEvent::Navigation(n) if !n.question && !n.refused && n.url.ends_with("/admin"))), "{ev:#?}");
    // Another origin, refused: the navigation fails and the page stays.
    let m = h.mark();
    let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), h.c.cross("/table"));
    let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
    let q = h.wait_event(m, "second question", |e| match e {
        SessionEvent::Navigation(n) if n.question => Some(n.clone()),
        _ => None,
    })
    .await;
    assert_eq!(q.origin, format!("http://localhost:{}", h.c.http));
    h.ws.answer_navigation(q.id, false).unwrap();
    assert!(matches!(nav.await.unwrap(), Err(WebError::NavigationRefused(_))));
    // Refusal remembered: refused again without a question.
    let m = h.mark();
    assert!(matches!(h.ws.navigate(&h.tab, &h.c.cross("/long"), WAIT).await, Err(WebError::NavigationRefused(_))));
    assert!(!h.events_since(m).iter().any(|e| matches!(e, SessionEvent::Navigation(n) if n.question)));
    assert!(h.events_since(m).iter().any(|e| matches!(e, SessionEvent::Navigation(n) if n.refused)), "the event says it was refused");
    assert_eq!(h.ws.origin_decision(&q.origin), Some(false));
    // A link to the refused origin (a click, not the library's navigation) is held and refused the same way.
    h.ws.decide_origin(&origin, true);
    h.open("/").await;
    let s = h.snap().await;
    let m = h.mark();
    h.ws.click(&one_ref(&s, "link", "redirect to another origin")).await.unwrap();
    let hop = h
        .wait_event(m, "redirect hop refused", |e| match e {
            SessionEvent::Navigation(n) if n.redirect => Some(n.clone()),
            _ => None,
        })
        .await;
    assert!(!hop.question && hop.origin.contains("localhost"));
    h.finish().await;
}

/// The window reads the address again only when the session says that something changed. Two addresses with the same title
/// differ in nothing but the address: each move between them must be reported with the new one.
#[tokio::test(flavor = "multi_thread")]
async fn every_new_address_is_reported_also_with_the_same_title() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    let reported = |end: &'static str| move |e: &SessionEvent| matches!(e, SessionEvent::TabChanged { url, .. } if url.ends_with(end)).then_some(());
    h.open("/table").await;
    for _ in 0..5 {
        let m = h.mark();
        h.open("/table?again").await;
        h.wait_event(m, "the address opened", reported("/table?again")).await;
        let m = h.mark();
        let n = h.ws.back(&h.tab, WAIT).await.unwrap();
        assert!(n.url.ends_with("/table") && n.title == "Virtual machines", "{n:?}");
        h.wait_event(m, "the address before", reported("/table")).await;
    }
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn redirect_hop_and_new_tab_are_held() {
    skip_without_browser!();
    let h = H::new(Nav::Manual).await;
    h.ws.decide_origin(&format!("http://127.0.0.1:{}", h.c.http), true);
    // A redirect to another origin: the first hop goes on (known origin), the second is a question.
    let m = h.mark();
    let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), h.c.url(&format!("/redirect?to={}", h.c.cross("/table"))));
    let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
    let q = h
        .wait_event(m, "redirect question", |e| match e {
            SessionEvent::Navigation(n) if n.question => Some(n.clone()),
            _ => None,
        })
        .await;
    assert!(q.redirect && q.top_level && q.cause.as_deref() == Some("redirect") && q.url == h.c.cross("/table"), "{q:?}");
    assert!(h.events_since(m).iter().any(|e| matches!(e, SessionEvent::Navigation(n) if !n.question && n.url.contains("/redirect"))));
    h.ws.answer_navigation(q.id, true).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert_eq!(n.url, h.c.cross("/table"));

    // A new tab opened by the page towards a new origin: reported, and its first request held.
    let h2 = H::new(Nav::Manual).await;
    h2.ws.decide_origin(&format!("http://127.0.0.1:{}", h2.c.http), true);
    h2.open("/widgets").await;
    let s = h2.snap().await;
    let m = h2.mark();
    h2.ws.click(&one_ref(&s, "link", "new tab to another origin")).await.unwrap();
    let new_tab = h2
        .wait_event(m, "tab opened", |e| match e {
            SessionEvent::TabOpened { tab, opener: Some(o), .. } if *o == h2.tab => Some(tab.clone()),
            _ => None,
        })
        .await;
    let q = h2
        .wait_event(m, "question of the new tab", |e| match e {
            SessionEvent::Navigation(n) if n.question => Some(n.clone()),
            _ => None,
        })
        .await;
    assert_eq!((q.tab.as_str(), q.top_level), (new_tab.as_str(), true));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t = h2.ws.tabs().into_iter().find(|t| t.tab == new_tab).unwrap();
    assert!(!t.url.contains("/table"), "the new tab loaded before the answer: {t:?}");
    h2.ws.answer_navigation(q.id, true).unwrap();
    assert!(h2.ws.wait_for_load(&new_tab, WAIT).await.unwrap());
    let snap = h2.ws.snapshot(&new_tab).await.unwrap();
    assert_eq!(snap.title, "Virtual machines");
    assert_eq!(h2.ws.tabs().len(), 2);
    h2.ws.close_tab(&new_tab).await.unwrap();
    h2.wait_event(m, "tab closed", |e| matches!(e, SessionEvent::TabClosed { tab } if *tab == new_tab).then_some(())).await;
    h.finish().await;
    h2.finish().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Snapshot and actions

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_click_type_and_stale_reference() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/admin").await;
    let snap = h.ws.snapshot(&h.tab).await.unwrap();
    eprintln!("admin page: {} lines with references, {} bytes", snap.elements, snap.text.len());
    assert!((10_000..60_000).contains(&snap.text.len()), "{}", snap.text.len());
    assert_eq!(refs(&snap.text, "button", "Delete").len(), 50);
    assert!(snap.text.contains("- link \"host-07.example.test\""));
    assert_eq!(snap.title, "Administration panel");

    h.open("/table").await;
    let s = h.snap().await;
    let deletes = refs(&s, "button", "Delete");
    assert_eq!(deletes.len(), 10);
    let out = h.ws.click(&deletes[2]).await.unwrap();
    let el = out.element.unwrap();
    assert_eq!((el.role.as_str(), el.name.as_str(), el.tag.as_str()), ("button", "Delete", "button"));
    let s2 = h.snap_until("deleted vm-3 trusted=true").await;
    // The DOM changed: the other buttons keep their references.
    let after = refs(&s2, "button", "Delete");
    let mut expected = deletes.clone();
    expected.remove(2);
    assert_eq!(after, expected);
    // An older reference still works in the same document.
    h.ws.click(&deletes[4]).await.unwrap();
    h.snap_until("deleted vm-5").await;
    // After a reload the old references are stale; new ones work.
    h.ws.reload(&h.tab, WAIT).await.unwrap();
    assert!(matches!(h.ws.click(&deletes[5]).await, Err(WebError::StaleReference(_))));
    assert!(matches!(h.ws.describe("e999999").await, Err(WebError::UnknownReference(_))));
    let s3 = h.snap().await;
    assert!(s3.contains("nothing deleted"));
    assert!(!refs(&s3, "button", "Delete").iter().any(|r| deletes.contains(r)));

    // Typed text by reference.
    h.open("/login").await;
    let s = h.snap().await;
    h.ws.type_text(&one_ref(&s, "textbox", "User"), "admin", false).await.unwrap();
    let s = h.snap().await;
    assert!(line_of(&s, "textbox", "User").contains("value=\"admin\""), "{s}");
    h.ws.type_text(&one_ref(&s, "textbox", "User"), "operator", true).await.unwrap();
    assert!(line_of(&h.snap().await, "textbox", "User").contains("value=\"operator\""));
    // A key with modifiers: select all and delete.
    h.ws.focus(&one_ref(&s, "textbox", "User")).await.unwrap();
    h.ws.key(&h.tab, &KeyPress::parse("Control+a").unwrap()).await.unwrap();
    h.ws.key(&h.tab, &KeyPress::parse("Backspace").unwrap()).await.unwrap();
    assert!(!line_of(&h.snap().await, "textbox", "User").contains("value="));
    // A screenshot of the page and of one element.
    let png = h.ws.screenshot(&h.tab, None).await.unwrap();
    assert_eq!(&png[1..4], b"PNG");
    let button = h.ws.screenshot(&h.tab, Some(&one_ref(&s, "button", "Sign in"))).await.unwrap();
    assert!(&button[1..4] == b"PNG" && button.len() < png.len());
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_fields_found_never_shown_never_typed() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/frames").await;
    // The cross-origin frame is a target of its own: wait until it is attached and loaded.
    let until = Instant::now() + WAIT;
    let fields = loop {
        let f = h.ws.secret_fields(&h.tab).await.unwrap();
        if f.len() >= 8 || Instant::now() > until {
            break f;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let mut got: Vec<(SecretKind, FrameKind, Option<ShadowKind>)> = fields.iter().map(|f| (f.kind, f.frame, f.shadow)).collect();
    got.sort_by_key(|g| format!("{g:?}"));
    let mut want = vec![
        (SecretKind::Password, FrameKind::Main, None),
        (SecretKind::Password, FrameKind::Main, Some(ShadowKind::Open)),
        (SecretKind::Password, FrameKind::Main, Some(ShadowKind::Closed)),
        (SecretKind::OneTimeCode, FrameKind::Main, Some(ShadowKind::Closed)),
        (SecretKind::Password, FrameKind::SameProcessFrame, None),
        (SecretKind::OneTimeCode, FrameKind::SameProcessFrame, None),
        (SecretKind::Password, FrameKind::CrossProcessFrame, None),
        (SecretKind::OneTimeCode, FrameKind::CrossProcessFrame, None),
    ];
    want.sort_by_key(|g| format!("{g:?}"));
    assert_eq!(got, want);
    // No value of them in any snapshot (they carry visibly fake values from the start).
    let snap = h.ws.snapshot(&h.tab).await.unwrap();
    assert!(!snap.text.contains("FAKE-"), "a secret value leaked:\n{}", snap.text);
    assert_eq!(snap.secret_fields, 8);
    assert!(snap.text.contains("\"Frame code\" one-time-code"), "the frames are not in the snapshot:\n{}", snap.text);
    assert!(snap.text.contains("\"Closed code\" one-time-code"));
    // Typing into them is refused, in every place.
    for f in &fields {
        match h.ws.type_text(&f.reference, "typed-by-agent", false).await {
            Err(WebError::RefusedField(k)) => assert_eq!(k, f.kind),
            other => panic!("typing into {f:?}: {other:?}"),
        }
    }
    // The window's entry point fills one (here the cross-origin frame's), and its value stays out of snapshots.
    let cross = fields.iter().find(|f| f.frame == FrameKind::CrossProcessFrame && f.kind == SecretKind::Password).unwrap();
    let e = h.fill(&cross.reference, "FAKE-filled-by-window").await.unwrap();
    assert!(e.edited_by_user && e.secret == Some(SecretKind::Password));
    assert!(!h.snap().await.contains("FAKE-"));

    // A login done through the window's entry point.
    h.open("/login").await;
    let s = h.snap().await;
    h.ws.type_text(&one_ref(&s, "textbox", "User"), "admin", false).await.unwrap();
    let pw = one_ref(&s, "textbox", "Password");
    assert!(matches!(h.ws.type_text(&pw, "FAKE-password-123", false).await, Err(WebError::RefusedField(SecretKind::Password))));
    h.fill(&pw, "FAKE-password-123").await.unwrap();
    h.fill(&one_ref(&s, "textbox", "One-time code"), "123456").await.unwrap();
    let s = h.snap().await;
    // (The page's own hint text names the fake password; the fields must not show their values.)
    assert!(!line_of(&s, "textbox", "Password").contains("FAKE") && !s.contains("123456"), "{s}");
    assert!(line_of(&s, "textbox", "Password").contains(" password") && line_of(&s, "textbox", "One-time code").contains(" one-time-code"));
    let out = h.ws.click(&one_ref(&s, "button", "Sign in")).await.unwrap();
    assert_eq!(out.element.unwrap().name, "Sign in");
    h.snap_until("Signed in").await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn user_edited_fields_are_reported_without_values() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/login").await;
    let s = h.snap().await;
    let comment = one_ref(&s, "textbox", "Comment");
    let user = one_ref(&s, "textbox", "User");
    assert_eq!(h.ws.begin_user_control().await, 1);
    // The user types through the view's input path.
    for (r, text) in [(&comment, "typed by the user, zażółć"), (&user, "someone")] {
        let (x, y, w, hh) = h.ws.bounds(r).await.unwrap();
        h.ws.input_from_user(
            &h.tab,
            &[
                UserInput::Move { x: x + w / 2.0, y: y + hh / 2.0 },
                UserInput::Button { button: MouseButton::Left, down: true },
                UserInput::Button { button: MouseButton::Left, down: false },
                UserInput::Text { text: text.into() },
            ],
        )
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let edited = h.ws.end_user_control().await;
    let mut names: Vec<&str> = edited.iter().map(|e| e.name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["Comment", "User"]);
    assert!(edited.iter().all(|e| e.edited_by_user));
    let s = h.snap().await;
    assert!(line_of(&s, "textbox", "Comment").contains("edited-by-user"), "{s}");
    assert!(!s.contains("typed by the user") && !s.contains("someone"), "{s}");
    assert_eq!(h.ws.edited_fields(&h.tab).len(), 2);
    // Loaded again: the page's data again, nothing edited.
    h.ws.reload(&h.tab, WAIT).await.unwrap();
    assert!(h.ws.edited_fields(&h.tab).is_empty());
    assert!(!h.snap().await.contains("edited-by-user"));
    h.finish().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Events the owner answers

#[tokio::test(flavor = "multi_thread")]
async fn dialogs_auth_file_chooser_and_download_are_answered() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/widgets").await;
    let s = h.snap().await;
    // alert: the click returns with the dialog; input is refused until it is answered.
    let m = h.mark();
    let out = h.ws.click(&one_ref(&s, "button", "alert")).await.unwrap();
    let d = out.dialog.expect("the dialog");
    assert_eq!((d.kind.as_str(), d.message.as_str()), ("alert", "FAKE alert text"));
    h.wait_event(m, "dialog event", |e| matches!(e, SessionEvent::Dialog(_)).then_some(())).await;
    assert!(matches!(h.ws.click(&one_ref(&s, "button", "confirm")).await, Err(WebError::DialogOpen)));
    assert!(matches!(h.ws.snapshot(&h.tab).await, Err(WebError::DialogOpen)));
    h.ws.answer_dialog(&h.tab, true, None).unwrap();
    h.wait_event(m, "dialog closed", |e| matches!(e, SessionEvent::DialogClosed { .. }).then_some(())).await;
    assert!(matches!(h.ws.answer_dialog(&h.tab, true, None), Err(WebError::NoDialog)));
    // confirm and prompt.
    let out = h.ws.click(&one_ref(&s, "button", "confirm")).await.unwrap();
    assert_eq!(out.dialog.unwrap().kind, "confirm");
    h.ws.answer_dialog(&h.tab, true, None).unwrap();
    let out = h.ws.click(&one_ref(&s, "button", "prompt")).await.unwrap();
    assert_eq!(out.dialog.unwrap().default_prompt, "x");
    h.ws.answer_dialog(&h.tab, true, Some("Zażółć")).unwrap();
    h.snap_until("prompt=Zażółć").await;
    let snap = h.snap().await;
    assert!(snap.contains("confirm=true"));

    // File chooser.
    let file = h.downloads.path().join("fake-upload.txt");
    std::fs::write(&file, "fake\n").unwrap();
    let m = h.mark();
    h.ws.click(&one_ref(&snap, "button", "Upload")).await.unwrap_or_else(|_| panic!("{snap}"));
    let fc = h.wait_event(m, "file chooser", |e| match e {
        SessionEvent::FileChooser(f) => Some(f.clone()),
        _ => None,
    })
    .await;
    assert!(!fc.multiple && fc.reference.is_some());
    h.ws.answer_file_chooser(fc.id, &[file]).await.unwrap();
    h.snap_until("file=fake-upload.txt").await;

    // Download.
    let m = h.mark();
    h.ws.click(&one_ref(&snap, "link", "download a file")).await.unwrap();
    let (id, name) = h
        .wait_event(m, "download started", |e| match e {
            SessionEvent::DownloadStarted { id, suggested_name, .. } => Some((id.clone(), suggested_name.clone())),
            _ => None,
        })
        .await;
    assert_eq!(name, "fake-report.txt");
    let path = h
        .wait_event(m, "download finished", |e| match e {
            SessionEvent::DownloadFinished { id: i, completed: true, path: Some(p), .. } if *i == id => Some(p.clone()),
            _ => None,
        })
        .await;
    assert_eq!(path.file_name().unwrap(), "fake-report.txt");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "fake report\n");

    // beforeunload: armed by a trusted click, then a navigation is held by the dialog.
    h.ws.click(&one_ref(&snap, "checkbox", "beforeunload")).await.unwrap();
    let n = h.ws.navigate(&h.tab, &h.c.url("/table"), WAIT).await.unwrap();
    assert_eq!(n.dialog.expect("beforeunload dialog").kind, "beforeunload");
    h.ws.answer_dialog(&h.tab, true, None).unwrap();
    h.snap_until("Virtual machines").await;

    // HTTP authentication.
    let m = h.mark();
    let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), h.c.url("/basic"));
    let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
    let a = h
        .wait_event(m, "auth", |e| match e {
            SessionEvent::Auth(a) => Some(a.clone()),
            _ => None,
        })
        .await;
    assert_eq!((a.scheme.as_str(), a.realm.as_str(), a.proxy, a.document), ("basic", "partnerit-test", false, true));
    assert_eq!(a.origin, format!("http://127.0.0.1:{}", h.c.http));
    h.ws.answer_auth(a.id, AuthAnswer::Provide { username: "admin".into(), password: "FAKE-password-123".into() }).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert_eq!(n.title, "Basic auth passed");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_asked_per_origin_and_fingerprint() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    let a = format!("https://127.0.0.1:{}", h.c.https);
    let b = format!("https://localhost:{}", h.c.https);
    let fp = h.c.cert();
    let question = |h: &H, url: String| {
        let (ws, tab) = (h.ws.clone(), h.tab.clone());
        tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await })
    };
    let cert_q = |e: &SessionEvent| match e {
        SessionEvent::Certificate(c) => Some(c.clone()),
        _ => None,
    };
    // First origin: asked with the fingerprint; accepted.
    let m = h.mark();
    let nav = question(&h, format!("{a}/"));
    let q = h.wait_event(m, "certificate question", cert_q).await;
    assert_eq!((q.origin.as_str(), q.fingerprint.as_deref()), (a.as_str(), Some(fp.as_str())));
    assert!(q.error.contains("CERT"), "{q:?}");
    h.ws.answer_certificate(q.id, true).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert_eq!(n.title, "PartnerIT web test pages");
    // The same origin and certificate: not asked again.
    let m = h.mark();
    let n = h.ws.navigate(&h.tab, &format!("{a}/table"), WAIT).await.unwrap();
    assert_eq!(n.title, "Virtual machines");
    assert!(!h.events_since(m).iter().any(|e| cert_q(e).is_some()));
    // Another origin with the same certificate: asked again; refused, and no warning page.
    let m = h.mark();
    let nav = question(&h, format!("{b}/"));
    let q = h.wait_event(m, "certificate question for another origin", cert_q).await;
    assert_eq!((q.origin.as_str(), q.fingerprint.as_deref()), (b.as_str(), Some(fp.as_str())));
    h.ws.answer_certificate(q.id, false).unwrap();
    let n = nav.await.unwrap().unwrap();
    // The browser aborts the navigation (`net::ERR_ABORTED`) and the page stays where it was.
    assert!(n.error.is_some() && !n.url.contains("localhost"), "{n:?}");
    let s = h.ws.snapshot(&h.tab).await.unwrap();
    assert_eq!(s.title, "Virtual machines");
    assert!(!s.title.contains("Privacy") && !s.text.contains("Proceed to") && !s.text.contains("not private"), "{}\n{}", s.title, s.text);
    // A changed certificate on the accepted origin: asked again.
    let rotated: serde_json::Value = serde_json::from_str(&h.c.request("POST", "/control/rotate-cert").unwrap()).unwrap();
    let fp2 = rotated["sha256"].as_str().unwrap().to_owned();
    assert_ne!(fp, fp2);
    let m = h.mark();
    let nav = question(&h, format!("{a}/long"));
    let q = h.wait_event(m, "certificate question after a change", cert_q).await;
    assert_eq!((q.origin.as_str(), q.fingerprint.as_deref()), (a.as_str(), Some(fp2.as_str())));
    h.ws.answer_certificate(q.id, true).unwrap();
    assert_eq!(nav.await.unwrap().unwrap().title, "Long page");
    // Changed again, and nobody answers (job-lvkq): the page stays, and a reload asks again.
    h.c.request("POST", "/control/rotate-cert").unwrap();
    let m = h.mark();
    let nav = question(&h, format!("{a}/table"));
    let q = h.wait_event(m, "certificate question after the second change", cert_q).await;
    h.ws.leave_certificate(q.id).unwrap();
    assert_eq!(nav.await.unwrap().unwrap().refused_certificate.as_deref(), Some(a.as_str()));
    assert_eq!(h.ws.page_without_certificate(&h.tab), Some(format!("{a}/table")));
    let m = h.mark();
    let (ws, tab) = (h.ws.clone(), h.tab.clone());
    let nav = tokio::spawn(async move { ws.reload(&tab, WAIT).await });
    let q2 = h.wait_event(m, "certificate question of the reload", cert_q).await;
    assert_eq!((&q2.origin, &q2.fingerprint), (&q.origin, &q.fingerprint));
    assert_eq!(h.ws.page_without_certificate(&h.tab), None);
    h.ws.answer_certificate(q2.id, true).unwrap();
    // The page before, or the one not opened when the browser has not dropped that navigation yet.
    let title = nav.await.unwrap().unwrap().title;
    assert!(title == "Long page" || title == "Virtual machines", "{title}");
    h.finish().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The view source

#[tokio::test(flavor = "multi_thread")]
async fn screencast_flow_control_and_trusted_user_input() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/anim").await;
    let mut frames = h.ws.view(&h.tab, (800, 600), 2, Screencast::default()).await.unwrap();
    // The page changes every 30 ms; without acknowledgements no more than 2 frames come.
    let mut got = Vec::new();
    let until = Instant::now() + Duration::from_millis(1500);
    while let Ok(Some(f)) = tokio::time::timeout(until.saturating_duration_since(Instant::now()), frames.next()).await {
        got.push(f);
    }
    assert_eq!(got.len(), 2, "frames without acknowledgement");
    assert_eq!(h.ws.unacked_frames(&h.tab), 2);
    assert_eq!((got[0].width, got[0].height), (800, 600));
    assert_eq!(png_size(&got[0].png), Some((800, 600)), "a lossless picture of the viewport");
    // Acknowledged: more come.
    frames.ack(2);
    let mut more = 0;
    let until = Instant::now() + Duration::from_millis(1500);
    while let Ok(Some(_)) = tokio::time::timeout(until.saturating_duration_since(Instant::now()), frames.next()).await {
        more += 1;
        frames.ack(1);
    }
    eprintln!("{more} frames in 1.5 s with acknowledgements");
    assert!(more >= 5, "{more}");
    // A size change: the frames follow.
    h.ws.resize_view(&h.tab, (640, 480)).await.unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let f = tokio::time::timeout(Duration::from_secs(2), frames.next()).await.unwrap().unwrap();
        frames.ack(1);
        if (f.width, f.height) == (640, 480) {
            break;
        }
        assert!(Instant::now() < until, "the frame size did not follow");
    }
    // Scaled down: smaller pictures, with the viewport's size to show them at.
    h.ws.set_screencast(&h.tab, Screencast { scale: 0.5, every_nth_frame: 2 }).await.unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let f = tokio::time::timeout(Duration::from_secs(2), frames.next()).await.unwrap().unwrap();
        frames.ack(1);
        if (f.width, f.height) == (320, 240) {
            assert_eq!((f.view_width, f.view_height), (640, 480));
            break;
        }
        assert!(Instant::now() < until, "the frames were not scaled");
    }
    drop(frames);

    // The user's input reaches the page as trusted events, with Polish letters typed and through AltGr.
    h.open("/events").await;
    let s = h.snap().await;
    let field = one_ref(&s, "textbox", "Text field");
    let (x, y, w, hh) = h.ws.bounds(&field).await.unwrap();
    let k = |code: &str, key: &str, down| UserInput::Key { code: code.into(), key: Some(key.into()), down };
    h.ws.input_from_user(
        &h.tab,
        &[
            UserInput::Move { x: x + w / 2.0, y: y + hh / 2.0 },
            UserInput::Button { button: MouseButton::Left, down: true },
            UserInput::Button { button: MouseButton::Left, down: false },
            k("KeyA", "a", true),
            k("KeyA", "a", false),
            k("ShiftLeft", "Shift", true),
            k("KeyB", "B", true),
            k("KeyB", "B", false),
            k("ShiftLeft", "Shift", false),
            UserInput::Text { text: "ż".into() },
            k("AltRight", "AltGraph", true),
            UserInput::Text { text: "ą".into() },
            k("AltRight", "AltGraph", false),
            UserInput::Wheel { vertical: true, units: -120.0 },
        ],
    )
    .unwrap();
    let s = h.snap_until("wheel:").await;
    assert!(line_of(&s, "textbox", "Text field").contains("value=\"aBżą\""), "{s}");
    let events = s.lines().find(|l| l.contains("events ")).unwrap();
    for part in ["click:T", "mousedown:T", "keydown:TT", "input:TTTT", "wheel:T"] {
        assert!(events.contains(part), "{part} in {events}");
    }
    assert!(!events.contains('F'), "an untrusted event: {events}");
    assert!(h.ws.pointer(&h.tab).0 > 0.0);
    h.finish().await;
}

/// job-h4x9: cookies survive an SSO-style redirect round-trip whose sign-in stand-in, like the login page of a real
/// single sign-on service, gives no cookie to a user agent that names a headless browser. The page also reads the
/// cookie switch and sees the client-hint brands (the user agent is replaced, its client hints are kept).
#[tokio::test(flavor = "multi_thread")]
async fn cookies_survive_a_sign_in_round_trip() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    assert!(h.ws.browser().user_agent().contains("HeadlessChrome/"), "{}", h.ws.browser().user_agent());
    let n = h.open("/sso/start").await;
    assert!(n.url.contains("/sso/done"), "{n:?}");
    let s = h.snap_until("Cookie check: round=1 app=").await;
    assert!(s.contains("Cookie check: round=1 app=yes idp=yes js=yes enabled=true headless=no brands="), "{s}");
    assert!(!s.contains("brands=none") && !s.contains("brands=0"), "the page sees no client hints:\n{s}");
    // A tab the page opens starts paused; its requests carry the replaced user agent from the first one.
    let m = h.mark();
    h.ws.click(&one_ref(&s, "link", "sign in again in a new tab")).await.unwrap();
    let new_tab = h
        .wait_event(m, "tab opened", |e| match e {
            SessionEvent::TabOpened { tab, opener: Some(o), .. } if *o == h.tab => Some(tab.clone()),
            _ => None,
        })
        .await;
    let until = Instant::now() + WAIT;
    loop {
        let t = h.ws.snapshot(&new_tab).await.map(|s| s.text).unwrap_or_default();
        if t.contains("Cookie check: round=2 app=") {
            assert!(t.contains("Cookie check: round=2 app=yes idp=yes js=yes enabled=true headless=no brands="), "{t}");
            assert!(!t.contains("brands=0"), "{t}");
            break;
        }
        assert!(Instant::now() < until, "the new tab never showed its result:\n{t}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn select_options_are_exposed_and_chosen() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/widgets").await;
    let s = h.snap().await;
    let sel = one_ref(&s, "combobox", "Fruit");
    assert!(h.ws.focused_select(&h.tab).await.unwrap().is_none());
    h.ws.focus(&sel).await.unwrap();
    let info = h.ws.focused_select(&h.tab).await.unwrap().expect("the focused select");
    let labels: Vec<&str> = info.options.iter().map(|o| o.label.as_str()).collect();
    assert_eq!(labels, vec!["alpha", "beta", "gamma", "delta"]);
    assert!(info.options[0].selected && !info.multiple && info.bounds.is_some());
    // The window's list answers with an index; an agent names the label.
    h.ws.select_option(&info.reference, &OptionChoice::Index(2)).await.unwrap();
    h.snap_until("select=g").await;
    let out = h.ws.select_option(&sel, &OptionChoice::Label("Delta".into())).await.unwrap();
    assert_eq!(out.element.unwrap().role, "combobox");
    h.snap_until("select=d").await;
    assert!(matches!(h.ws.select_option(&sel, &OptionChoice::Value("zzz".into())).await, Err(WebError::NoSuchOption(_))));
    let not_select = one_ref(&s, "button", "alert");
    assert!(matches!(h.ws.select_option(&not_select, &OptionChoice::Index(0)).await, Err(WebError::WrongElement(_))));
    h.finish().await;
}

/// job-1zq: the choice reaches the page as a user's keyboard input: trusted `input` and `change`, one of each a choice,
/// no option in between, options in `<optgroup>` counted, disabled ones refused, the selection read back.
#[tokio::test(flavor = "multi_thread")]
async fn select_option_is_trusted_input() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/select").await;
    let s = h.snap().await;
    let plan = one_ref(&s, "combobox", "Plan");
    let info = h.ws.select_options(&plan).await.unwrap();
    let disabled: Vec<&str> = info.options.iter().filter(|o| o.disabled).map(|o| o.label.as_str()).collect();
    assert_eq!(disabled, vec!["small", "large"], "an option in a disabled optgroup is disabled too");

    // The last option of the last group, an option of the first group, one right after a disabled group, the first.
    h.ws.select_option(&plan, &OptionChoice::Label("giant".into())).await.unwrap();
    h.ws.select_option(&plan, &OptionChoice::Value("t1".into())).await.unwrap();
    h.ws.select_option(&plan, &OptionChoice::Label("huge".into())).await.unwrap();
    h.ws.select_option(&plan, &OptionChoice::Index(0)).await.unwrap();
    h.ws.select_option(&plan, &OptionChoice::Label("giant".into())).await.unwrap();
    // Already the selection: nothing fires, as for a user who picks it again.
    h.ws.select_option(&plan, &OptionChoice::Label("giant".into())).await.unwrap();
    for refused in ["small", "large"] {
        match h.ws.select_option(&plan, &OptionChoice::Label(refused.into())).await {
            Err(WebError::WrongElement(d)) => assert!(d.contains("disabled"), "{d}"),
            r => panic!("{refused}: {r:?}"),
        }
    }
    let s = h.snap_until("plan changes: h2 t1 h1 none h2").await;
    assert!(s.contains("plan changes: h2 t1 h1 none h2\""), "no option in between and no repeated change:\n{s}");
    let events = s.lines().find(|l| l.contains("plan events:")).unwrap();
    for part in ["input=h2:T change=h2:T input=t1:T change=t1:T input=h1:T change=h1:T input=none:T change=none:T input=h2:T change=h2:T"] {
        assert!(events.contains(part), "{part} in {events}");
    }
    assert!(!events.contains(":F"), "an untrusted event: {events}");

    // A page that ignores events made by a script takes the choice, also while the browser's own list is open (a
    // click opened it, as the user's click in the window does; the keys then go to that list).
    let region = one_ref(&s, "combobox", "Region");
    h.ws.click(&region).await.unwrap();
    h.ws.select_option(&region, &OptionChoice::Label("Asia".into())).await.unwrap();
    h.snap_until("region state=ap").await;

    // A list box with several options selected: the choice becomes the only selected option.
    let tags = one_ref(&s, "listbox", "Tags");
    h.ws.select_option(&tags, &OptionChoice::Label("queue".into())).await.unwrap();
    let s = h.snap_until("change=q:T").await;
    let events = s.lines().find(|l| l.contains("tags events:")).unwrap();
    assert!(events.contains("input=q:T change=q:T") && !events.contains(":F"), "{events}");
    let tags_now = h.ws.select_options(&tags).await.unwrap();
    let selected: Vec<&str> = tags_now.options.iter().filter(|o| o.selected).map(|o| o.label.as_str()).collect();
    assert_eq!(selected, vec!["queue"]);

    let locked = one_ref(&s, "combobox", "Locked");
    assert!(matches!(h.ws.select_option(&locked, &OptionChoice::Index(1)).await, Err(WebError::WrongElement(_))));
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn focused_element_and_the_default_button_of_a_form() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/login").await;
    let s = h.snap().await;
    assert!(h.ws.focused(&h.tab).await.unwrap().is_none(), "nothing is focused on a fresh page");
    let user = one_ref(&s, "textbox", "User");
    h.ws.focus(&user).await.unwrap();
    let f = h.ws.focused(&h.tab).await.unwrap().expect("the focused field");
    assert_eq!((f.role.as_str(), f.name.as_str()), ("textbox", "User"));
    // Enter in the field submits the form through its first submit button.
    let enter = partnerit_web::KeyPress::parse("Enter").unwrap();
    let a = h.ws.key_activation(&h.tab, None, &enter).await.unwrap();
    assert_eq!(a.element.as_ref().map(|e| e.reference.as_str()), Some(user.as_str()));
    assert_eq!(a.also.iter().map(|b| (b.role.as_str(), b.name.as_str())).collect::<Vec<_>>(), [("button", "Sign in")]);
    // A textarea does not submit on Enter; a button is no field; another key submits nothing.
    for (role, name) in [("textbox", "Comment"), ("button", "Sign in")] {
        assert!(h.ws.key_activation(&h.tab, Some(&one_ref(&s, role, name)), &enter).await.unwrap().also.is_empty(), "{name}");
    }
    assert!(h.ws.key_activation(&h.tab, None, &partnerit_web::KeyPress::parse("Tab").unwrap()).await.unwrap().also.is_empty());
    // A focused button.
    h.open("/table").await;
    let s = h.snap().await;
    let del = one_ref(&s, "button", "Delete");
    h.ws.focus(&del).await.unwrap();
    let f = h.ws.focused(&h.tab).await.unwrap().expect("the focused button");
    assert_eq!((f.role.as_str(), f.name.as_str(), f.reference.as_str()), ("button", "Delete", del.as_str()));
    // Its box where the viewport shows it, without scrolling: the same as the scrolling one for a visible element.
    let vb = h.ws.visible_bounds(&del).await.unwrap().expect("a laid-out button");
    let b = h.ws.bounds(&del).await.unwrap();
    assert!(vb.2 > 0.0 && vb.3 > 0.0 && (vb.0 - b.0).abs() < 1.0 && (vb.1 - b.1).abs() < 1.0, "{vb:?} {b:?}");
    // The page's current title from the browser, and the listed tab refreshed with it.
    let p = h.ws.page_info(&h.tab).await.unwrap();
    assert_eq!(p.title, "Virtual machines");
    assert!(h.ws.tabs().iter().any(|t| t.tab == h.tab && t.title == "Virtual machines"));
    h.finish().await;
}

/// job-7vpp: a view that stopped acknowledging (the window's tab was hidden) while the agent worked had the browser skip
/// the later changes; once it acknowledged, the browser sent nothing more on a still page, and the view stayed on an
/// intermediate picture. Now the view gets the current page soon after it catches up.
#[tokio::test(flavor = "multi_thread")]
async fn a_view_that_catches_up_gets_the_current_page() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    h.open("/login").await;
    let mut frames = h.ws.view(&h.tab, (800, 600), 3, Screencast::default()).await.unwrap();
    // Shown: every frame is acknowledged until the page is still.
    let until = Instant::now() + Duration::from_millis(1500);
    while let Ok(Some(_)) = tokio::time::timeout(until.saturating_duration_since(Instant::now()), frames.next()).await {
        frames.ack(1);
    }
    // Hidden: frames are taken but not acknowledged while the agent goes on working.
    h.open("/table").await;
    h.ws.navigate(&h.tab, &h.c.url("/admin"), WAIT).await.unwrap();
    let snap = h.snap().await;
    h.ws.click(&refs(&snap, "link", "Hosts").into_iter().next().expect("a Hosts link")).await.unwrap();
    let mut held = Vec::new();
    while let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(800), frames.next()).await {
        held.push(f);
    }
    assert_eq!(h.ws.unacked_frames(&h.tab), 3, "the browser's frames in flight reached the limit ({} taken)", held.len());
    let last_held = held.last().expect("frames while hidden").clone();
    // Shown again: what was taken is acknowledged; a frame of the current page follows on a still page.
    frames.ack(held.len());
    let f = tokio::time::timeout(SETTLE + Duration::from_secs(3), frames.next()).await.expect("a frame after catching up").expect("the view runs");
    frames.ack(1);
    assert!(f.seq > last_held.seq);
    assert_ne!(f.png, last_held.png, "the frame after catching up shows the page as it is now");
    // And nothing more on the still page: the restart is not repeated.
    let mut more = 0;
    while let Ok(Some(_)) = tokio::time::timeout(SETTLE * 3, frames.next()).await {
        more += 1;
        frames.ack(1);
    }
    assert!(more <= 1, "{more} frames on a still page after the current one");
    drop(frames);
    h.finish().await;
}


// ---------------------------------------------------------------------------------------------------------------
// The tab's state after the library's own navigation

/// A one-page HTTP server on 127.0.0.1 for a page of the test's own (every path answers `body`).
fn serve_page(body: &'static str) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = write!(s, "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        }
    });
    port
}

/// Polls the listed tab until `f` accepts it.
async fn listed_until(h: &H, what: &str, within: Duration, f: impl Fn(&TabInfo) -> bool) -> TabInfo {
    let until = Instant::now() + within;
    loop {
        let t = h.ws.tabs().into_iter().find(|t| t.tab == h.tab).expect("the tab");
        if f(&t) {
            return t;
        }
        assert!(Instant::now() < until, "{what}: the tab is listed as {t:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// job-ling, job-lho6: the browser's answer to a navigation comes by another way than its events, and a load event of the
/// document before counted as the new one's, so a navigation could return while the tab was still listed at the old
/// address (a new session's tab at about:blank). The listed tab must show the new page as soon as the call returns.
#[tokio::test(flavor = "multi_thread")]
async fn a_navigation_returns_with_the_tab_listed_at_its_page() {
    skip_without_browser!();
    for _ in 0..3 {
        let h = H::new(Nav::AllowAll).await;
        let https = format!("https://127.0.0.1:{}", h.c.https);
        h.ws.decide_certificate(&https, &h.c.cert(), true);
        let redirect = h.c.url(&format!("/redirect?to={}", h.c.cross("/long")));
        for url in [h.c.url("/login"), h.c.cross("/table"), format!("{https}/widgets"), redirect] {
            let n = h.ws.navigate(&h.tab, &url, WAIT).await.unwrap();
            let listed = h.ws.tabs().into_iter().find(|t| t.tab == h.tab).unwrap();
            assert!(n.loaded, "{n:?}");
            assert_eq!(listed.url, n.url, "listed when {url} returned");
        }
        h.finish().await;
    }
}

/// job-2zi: the browser reports a new address before the new document has its title, and does not report a change of the
/// title, so the listed title stayed the address. The listed tab gets the page's title after the load, and a title the
/// page sets by script a moment later.
#[tokio::test(flavor = "multi_thread")]
async fn the_listed_title_follows_the_page() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    let port = serve_page("<!doctype html><title>First title</title><p>A page of the test</p><script>setTimeout(() => { document.title = 'Later title' }, 400)</script>");
    let m = h.mark();
    let n = h.ws.navigate(&h.tab, &format!("http://127.0.0.1:{port}/"), WAIT).await.unwrap();
    assert_eq!(n.title, "First title");
    listed_until(&h, "the title after the load", Duration::from_secs(5), |t| t.title == "First title" || t.title == "Later title").await;
    listed_until(&h, "the title set by script", Duration::from_secs(5), |t| t.title == "Later title").await;
    h.wait_event(m, "the title reported", |e| matches!(e, SessionEvent::TabChanged { title, .. } if title == "Later title").then_some(())).await;
    // The test pages too: their titles are in the document.
    h.open("/table").await;
    listed_until(&h, "the title of the table page", Duration::from_secs(5), |t| t.title == "Virtual machines").await;
    h.finish().await;
}

/// A page that closes its own window at a click or a key press: the browser does not answer the release of the button or the
/// key any more, and the action ends at once, as one that was done.
#[tokio::test(flavor = "multi_thread")]
async fn an_action_that_closes_the_page_ends_at_once() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    let port = serve_page("<!doctype html><title>Popup</title><button onclick=\"window.open('/popup')\">Open</button><button onclick='window.close()'>Done</button><button onkeydown='window.close()'>Press</button><button onmousedown='window.close()'>Hold</button>");
    h.ws.navigate(&h.tab, &format!("http://127.0.0.1:{port}/"), WAIT).await.unwrap();
    let find = |s: &str, name: &str| s.lines().find(|l| l.contains(&format!("button \"{name}\""))).unwrap_or_else(|| panic!("no {name} in\n{s}")).rsplit_once("[ref=").unwrap().1.split(']').next().unwrap().to_owned();
    for name in ["Done", "Press", "Hold"] {
        let m = h.mark();
        h.ws.click(&find(&h.snap().await, "Open")).await.unwrap();
        let popup = h.wait_event(m, "the popup", |e| if let SessionEvent::TabOpened { tab, .. } = e { Some(tab.clone()) } else { None }).await;
        assert!(h.ws.wait_for_load(&popup, WAIT).await.unwrap());
        let snap = h.ws.snapshot(&popup).await.unwrap().text;
        let button = find(&snap, name);
        let at = Instant::now();
        let r = if name == "Press" {
            h.ws.focus(&button).await.unwrap();
            h.ws.key(&popup, &KeyPress::parse("Space").unwrap()).await
        } else {
            h.ws.click(&button).await
        };
        // Closed at the press already ("Press", "Hold"): the browser may not answer even that, and whether it arrived is not known.
        assert!(r.is_ok() || name != "Done" && matches!(r, Err(WebError::TargetGone(_) | WebError::NoSuchTab(_))), "{name}: {r:?}");
        assert!(at.elapsed() < Duration::from_secs(5), "{name}: {:?}", at.elapsed());
        h.wait_event(m, "the popup closed", |e| matches!(e, SessionEvent::TabClosed { tab, .. } if *tab == popup).then_some(())).await;
        assert!(h.snap().await.contains("Open"), "the other tab is read as before");
    }
    h.finish().await;
}

/// job-4wo: a redirect to a refused origin left the browser's own "blocked" page (in the system's language) as the tab's
/// document, and the agent read it. The tab keeps the page it had, and the navigation fails naming the refused address.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_redirect_keeps_the_page_before() {
    skip_without_browser!();
    let h = H::new(Nav::Manual).await;
    h.ws.decide_origin(&format!("http://127.0.0.1:{}", h.c.http), true);
    h.ws.decide_origin(&format!("http://localhost:{}", h.c.http), false);
    h.open("/table").await;
    let to = h.c.cross("/long");
    let e = h.ws.navigate(&h.tab, &h.c.url(&format!("/redirect?to={to}")), WAIT).await.expect_err("a refused redirect");
    match &e {
        WebError::NavigationRefused(d) => assert!(d.contains("localhost") && d.ends_with("/long"), "{e}"),
        other => panic!("{other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = h.ws.snapshot(&h.tab).await.unwrap();
    assert_eq!(s.title, "Virtual machines", "{}", s.text);
    let listed = h.ws.tabs().into_iter().find(|t| t.tab == h.tab).unwrap();
    assert!(listed.url.ends_with("/table") && !listed.url.starts_with("chrome-error"), "{listed:?}");
    // A question answered with a refusal: the same.
    let m = h.mark();
    let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), h.c.url(&format!("/redirect?to=https://127.0.0.1:{}/login", h.c.https)));
    let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
    let q = h
        .wait_event(m, "the redirect's question", |e| match e {
            SessionEvent::Navigation(n) if n.question => Some(n.clone()),
            _ => None,
        })
        .await;
    h.ws.answer_navigation(q.id, false).unwrap();
    assert!(matches!(nav.await.unwrap(), Err(WebError::NavigationRefused(_))));
    assert_eq!(h.ws.snapshot(&h.tab).await.unwrap().title, "Virtual machines");
    // A link to a refused origin (the page's own navigation): the page stays too.
    h.open("/").await;
    let s = h.snap().await;
    h.ws.click(&one_ref(&s, "link", "redirect to another origin")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    let s = h.ws.snapshot(&h.tab).await.unwrap();
    assert_eq!(s.title, "PartnerIT web test pages", "{}", s.text);
    h.finish().await;
}

/// job-3wnj: Back right after a navigation to another site, while the browser swaps the tab's page, answered
/// `Not attached to an active page`. It must wait for the new page instead.
#[tokio::test(flavor = "multi_thread")]
async fn back_during_a_page_swap_goes_back() {
    skip_without_browser!();
    let h = H::new(Nav::AllowAll).await;
    let https = format!("https://127.0.0.1:{}", h.c.https);
    h.ws.decide_certificate(&https, &h.c.cert(), true);
    for round in 0..5 {
        h.ws.navigate(&h.tab, &h.c.cross("/table"), WAIT).await.unwrap();
        // Not awaited: Back is pressed as soon as the tab lists the new site, while the page may still be swapped.
        let (ws, tab, url) = (h.ws.clone(), h.tab.clone(), format!("{https}/widgets"));
        let nav = tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await });
        listed_until(&h, "the other site", WAIT, |t| t.url.starts_with(&https)).await;
        let n = h.ws.back(&h.tab, WAIT).await.unwrap_or_else(|e| panic!("round {round}: {e}"));
        let _ = nav.await;
        assert!(n.url.ends_with("/table"), "round {round}: {n:?}");
        listed_until(&h, "the page before", WAIT, |t| t.url.ends_with("/table")).await;
    }
    h.finish().await;
}

/// A page that asks for one new site after another holds one request a frame, and only so many questions are open.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_cannot_hold_requests_without_end() {
    skip_without_browser!();
    let h = H::new(Nav::Manual).await;
    let port = serve_page("<!doctype html><title>Frames</title><script>for(let i=0;i<120;i++){const f=document.createElement('iframe');f.src='http://127.0.0.1:'+(2000+i)+'/';document.documentElement.append(f)}</script>");
    h.ws.decide_origin(&format!("http://127.0.0.1:{port}"), true);
    let questions = || h.events_since(0).iter().filter(|e| matches!(e, SessionEvent::Navigation(n) if n.question)).count();
    let _ = h.ws.navigate(&h.tab, &format!("http://127.0.0.1:{port}/"), Duration::from_secs(5)).await;
    let until = Instant::now() + Duration::from_secs(20);
    while questions() < 50 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(questions(), 50);
    h.finish().await;
}
