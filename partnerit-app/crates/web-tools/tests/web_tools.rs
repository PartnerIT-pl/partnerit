//! The web tools against a real headless browser and the test pages' container (`tests/web`), with a scripted
//! responder in place of the window and the approvals panel decided by the test.
//!
//! Skips with a message when no Chromium-family browser is installed or Docker is not available. Each test starts its
//! own container (`partnerit-web-tools-<pid>-<n>`, published on 127.0.0.1 only, removed when the test ends) and its
//! own manager; at most two browsers run at once.

use partnerit_approvals::{ApprovalId, Approvals, Config as ApprovalsConfig, Panel, PanelDecision};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_lease::Consent;
use partnerit_secrets::{AuditRedactor, Incident, IncidentSink};
use partnerit_web::find_browser;
use partnerit_web_tools::*;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

static IMAGE: OnceLock<String> = OnceLock::new();
static BROWSERS: Semaphore = Semaphore::const_new(2);
static SEQ: AtomicUsize = AtomicUsize::new(0);
/// The test pages' fake password (`tests/web/server.py`).
const PASSWORD: &str = "FAKE-password-123";
/// The fake AWS secret access key of `/secret`.
const SECRET_KEY: &str = "FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake";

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
fn ensure_image(dir: &Path) -> Result<String, String> {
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
        let name = format!("partnerit-web-tools-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst));
        let out = docker(&["run", "-d", "--name", &name, "-p", "127.0.0.1::8701", "-p", "127.0.0.1::8702", image()]);
        assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
        let mut c = Container { name, http: 0, https: 0 };
        c.http = host_port(&c.name, "8701/tcp");
        c.https = host_port(&c.name, "8702/tcp");
        let until = Instant::now() + Duration::from_secs(15);
        while c.get("/control/cert").is_none() {
            assert!(Instant::now() < until, "the test pages did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        c
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.http)
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.http)
    }

    fn cross_origin(&self) -> String {
        format!("http://localhost:{}", self.http)
    }

    fn get(&self, path: &str) -> Option<String> {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", self.http)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        write!(s, "GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).ok()?;
        out.split_once("\r\n\r\n").map(|(_, b)| b.to_owned())
    }

    fn cert(&self) -> String {
        let v: Value = serde_json::from_str(&self.get("/control/cert").unwrap()).unwrap();
        v["sha256"].as_str().unwrap().to_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The scripted window

#[derive(Default)]
struct Asked {
    origins: Vec<OriginQuestion>,
    certificates: Vec<CertificateQuestion>,
    secrets: Vec<SecretQuestion>,
    auth: Vec<AuthQuestion>,
    users: Vec<UserRequest>,
}

type UserStep = Box<dyn Fn(Arc<WebManager>, UserRequest) -> Answer<UserAnswer> + Send + Sync>;

/// The window's answers, from the test: origins by origin (refused when not listed), certificates accepted for the
/// listed origins, the fake password for a password field (a one-time code is cancelled), and `ask_user` by a step.
struct Script {
    origins: Mutex<HashMap<String, bool>>,
    certificates: Mutex<HashMap<String, bool>>,
    asked: Mutex<Asked>,
    manager: OnceLock<Weak<WebManager>>,
    user: Mutex<Option<UserStep>>,
    /// When set, a certificate question is answered only after the test notifies it (job-0nd).
    certificate_hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

impl Script {
    fn new() -> Arc<Script> {
        Arc::new(Script { origins: Mutex::default(), certificates: Mutex::default(), asked: Mutex::default(), manager: OnceLock::new(), user: Mutex::new(None), certificate_hold: Mutex::new(None) })
    }
    fn origin(&self, origin: &str, allow: bool) {
        self.origins.lock().unwrap().insert(origin.to_string(), allow);
    }
    fn certificate(&self, origin: &str, accept: bool) {
        self.certificates.lock().unwrap().insert(origin.to_string(), accept);
    }
    fn asked<T>(&self, f: impl FnOnce(&Asked) -> T) -> T {
        f(&self.asked.lock().unwrap())
    }
}

impl WebResponder for Script {
    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer> {
        let allow = self.origins.lock().unwrap().get(&q.origin).copied().unwrap_or(false);
        self.asked.lock().unwrap().origins.push(q);
        Box::pin(async move { if allow { OriginAnswer::Allow } else { OriginAnswer::Refuse } })
    }
    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer> {
        let accept = self.certificates.lock().unwrap().get(&q.origin).copied().unwrap_or(false);
        self.asked.lock().unwrap().certificates.push(q);
        let hold = self.certificate_hold.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(h) = hold {
                h.notified().await;
            }
            if accept { CertificateAnswer::Accept } else { CertificateAnswer::Refuse }
        })
    }
    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        let password = q.kind == partnerit_web::SecretKind::Password;
        self.asked.lock().unwrap().secrets.push(q);
        Box::pin(async move { if password { SecretAnswer::Provide(Secret::new(PASSWORD)) } else { SecretAnswer::Cancel } })
    }
    fn auth(&self, q: AuthQuestion) -> Answer<AuthAnswer> {
        self.asked.lock().unwrap().auth.push(q);
        Box::pin(async move { AuthAnswer::Provide { username: "admin".into(), password: Secret::new(PASSWORD) } })
    }
    fn ask_user(&self, q: UserRequest) -> Answer<UserAnswer> {
        self.asked.lock().unwrap().users.push(q.clone());
        let m = self.manager.get().and_then(Weak::upgrade).expect("the manager");
        match &*self.user.lock().unwrap() {
            Some(step) => step(m, q),
            None => Box::pin(async { UserAnswer::Declined }),
        }
    }
}

/// Incidents as the application's sink gets them.
#[derive(Default)]
struct Incidents(Mutex<Vec<Incident>>);

impl IncidentSink for Incidents {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The fixture

struct Fx {
    c: Container,
    dir: tempfile::TempDir,
    m: Arc<WebManager>,
    script: Arc<Script>,
    panel: Panel,
    incidents: Arc<Incidents>,
    /// Every tool result and error, as the agent would get it (JSON text).
    seen: Mutex<Vec<String>>,
    _permit: tokio::sync::SemaphorePermit<'static>,
}

fn conv(id: &str) -> ConversationId {
    ConversationId::external(id).unwrap()
}

impl Fx {
    async fn new() -> Fx {
        let permit = BROWSERS.acquire().await.unwrap();
        let c = tokio::task::spawn_blocking(Container::start).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(AuditRedactor), Arc::new(SystemClock)).unwrap());
        let (approvals, panel) = Approvals::new(audit.clone(), ApprovalsConfig::new(Arc::new(AuditRedactor), Some("user-test".into())));
        let script = Script::new();
        let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
        settings.user_id = Some("user-test".into());
        settings.question_timeout = Duration::from_secs(20);
        let m = WebManager::new(audit, script.clone(), settings);
        let _ = script.manager.set(Arc::downgrade(&m));
        m.set_approvals(approvals);
        let incidents = Arc::new(Incidents::default());
        m.set_incident_sink(incidents.clone());
        Fx { c, dir, m, script, panel, incidents, seen: Mutex::new(Vec::new()), _permit: permit }
    }

    fn keep(&self, r: &Result<Value, Fail>) {
        let text = match r {
            Ok(v) => v.to_string(),
            Err(f) => format!("{} {} {}", f.kind, f.message, f.data),
        };
        self.seen.lock().unwrap().push(text);
    }

    fn ok(&self, r: Result<Value, Fail>) -> Value {
        self.keep(&r);
        r.unwrap_or_else(|f| panic!("{} {}: {} {}", f.code, f.kind, f.message, f.data))
    }

    fn err(&self, r: Result<Value, Fail>) -> Fail {
        self.keep(&r);
        match r {
            Ok(v) => panic!("expected an error, got {v}"),
            Err(f) => f,
        }
    }

    async fn snapshot(&self, who: &ConversationId) -> String {
        let v = self.ok(self.m.snapshot(who, None).await);
        v["text"].as_str().unwrap().to_string()
    }

    fn audit_text(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap()
    }

    fn records(&self) -> Vec<Value> {
        self.audit_text().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn of_kind(&self, kind: &str) -> Vec<Value> {
        self.records().into_iter().filter(|r| r["kind"] == kind).collect()
    }

    /// The chain verifies, and no URL in the log keeps its query or fragment.
    fn verify_audit(&self) {
        let head = partnerit_audit::verify(self.dir.path().join("audit.jsonl")).unwrap_or_else(|e| panic!("the chain does not verify: {e}"));
        assert_eq!(head.count as usize, self.records().len());
        fn urls<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
            match v {
                Value::String(s) if s.starts_with("http://") || s.starts_with("https://") || s.contains("127.0.0.1:") => out.push(s),
                Value::Array(a) => a.iter().for_each(|x| urls(x, out)),
                Value::Object(o) => o.values().for_each(|x| urls(x, out)),
                _ => {}
            }
        }
        for r in self.records() {
            let mut found = Vec::new();
            urls(&r, &mut found);
            for u in found {
                assert!(!u.contains('?') && !u.contains('#'), "a URL with a query or fragment in the audit: {r}");
            }
        }
    }

    /// The fake password is in no result, audit record or incident (the test pages do not print it, job-k4b).
    fn assert_no_password(&self) {
        for s in self.seen.lock().unwrap().iter() {
            assert!(!s.contains(PASSWORD), "the password in a result: {s}");
        }
        assert!(!self.audit_text().contains(PASSWORD), "the password in the audit log");
        for i in self.incidents.0.lock().unwrap().iter() {
            assert!(!serde_json::to_string(i).unwrap().contains(PASSWORD));
        }
    }

    async fn finish(self) {
        self.m.end_all("ended_all", "test finished").await;
        self.verify_audit();
    }
}

fn line_with<'a>(snapshot: &'a str, role: &str, name: &str) -> &'a str {
    let head = format!("- {role} \"{name}\"");
    snapshot.lines().map(str::trim_start).find(|l| l.starts_with(&head)).unwrap_or_else(|| panic!("no {role} {name:?} in\n{snapshot}"))
}

fn reference(snapshot: &str, role: &str, name: &str) -> String {
    let l = line_with(snapshot, role, name);
    l.rsplit_once("[ref=").unwrap().1.split(']').next().unwrap().to_string()
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The cases

#[tokio::test(flavor = "multi_thread")]
async fn open_snapshot_type_click_lease_and_takeover() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let (a, b) = (conv("conversation-a-1111"), conv("conversation-b-2222"));
    // The URL's query and fragment never reach the audit.
    let v = fx.ok(fx.m.open(&a, &fx.c.url("/table?token=FAKE-query-value#frag"), "check the virtual machines", None).await);
    let name = v["session"].as_str().unwrap().to_string();
    assert_eq!(name, format!("ai-web-127-0-0-1-{}", fx.c.http));
    assert_eq!(v["page"]["title"], "Virtual machines");
    // A reference needs this conversation's snapshot first.
    let f = fx.err(fx.m.click(&a, None, "e1", None).await);
    assert_eq!(f.kind, "no_snapshot");
    let snap = fx.snapshot(&a).await;
    assert!(snap.contains("vm-001"), "{snap}");
    // Type and click by reference (a harmless one: the Login link of the navigation).
    let login = reference(&snap, "link", "login");
    fx.ok(fx.m.click(&a, None, &login, None).await);
    let snap = fx.snapshot(&a).await;
    let user = reference(&snap, "textbox", "User");
    let v = fx.ok(fx.m.type_text(&a, None, &user, "admin", true, None).await);
    assert_eq!(v["typed_characters"], 5);
    assert!(line_with(&fx.snapshot(&a).await, "textbox", "User").contains("value=\"admin\""));
    // Another conversation is refused while a holds the session.
    let f = fx.err(fx.m.snapshot(&b, Some(&name)).await);
    assert_eq!((f.code, f.kind), (code::NOT_OWNER, "held_by_other_conversation"));
    let f = fx.err(fx.m.status(&b, Some(&name)).await);
    assert_eq!(f.kind, "held_by_other_conversation");
    // The user's takeover gives it to b; a's references are not b's, and a has lost it.
    assert_eq!(fx.m.takeover(&name, &b, Consent::Granted).unwrap(), Some(a.clone()));
    let f = fx.err(fx.m.click(&b, Some(&name), &user, None).await);
    assert_eq!(f.kind, "no_snapshot");
    let snap = fx.snapshot(&b).await;
    assert!(snap.contains("Sign in"));
    let f = fx.err(fx.m.snapshot(&a, Some(&name)).await);
    assert!(f.message.contains("LOST"), "{}", f.message);
    // The registry path: the tools as an agent calls them.
    let host = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "test".into(), user_id: Some("user-test".into()) }, audit_of(&fx));
    register_tools(host.registry(), &fx.m).unwrap();
    let (text, is_error) = host.call_tool_direct(&b, partnerit_mcp::CliKind::Claude, "tmux_web_snapshot", Some(serde_json::Map::new())).await;
    fx.seen.lock().unwrap().push(text.clone());
    assert!(!is_error && text.contains("[ref="), "{text}");
    let (text, is_error) = host.call_tool_direct(&a, partnerit_mcp::CliKind::Claude, "tmux_web_snapshot", Some(serde_json::Map::new())).await;
    assert!(is_error && text.contains("LOST"), "{text}");
    // job-awg2: the audit record of a refused call names the refusal kind (`outcome.code`), not only that it failed.
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    let (text, is_error) = host.call_tool_direct(&b, partnerit_mcp::CliKind::Claude, "tmux_web_snapshot", Some(serde_json::Map::new())).await;
    // Job-mltw: the user's pause is a normal answer that says nothing was done, recorded as pending (not ok, not an error).
    assert!(!is_error && text.starts_with(&format!("NOT DONE — the user has control of session '{name}'.")) && text.contains("\"paused\""), "{text}");
    assert!(fx.m.resume_by_user(&name).await.is_some());
    let codes = |status: &str| -> Vec<String> {
        fx.of_kind("tool_call_finished").iter().filter(|r| r["data"]["outcome"]["status"] == status).map(|r| r["data"]["outcome"]["code"].as_str().unwrap_or_default().to_string()).collect()
    };
    assert_eq!(codes("error"), ["held_by_other_conversation"], "{:?}", fx.of_kind("tool_call_finished"));
    assert_eq!(codes("pending"), ["paused"], "{:?}", fx.of_kind("tool_call_finished"));
    for t in TOOL_NAMES {
        assert!(t.starts_with("tmux_web_"));
    }
    assert!(!TOOL_NAMES.iter().any(|t| t.contains("eval") || t.contains("script")));
    // Records.
    assert!(!fx.audit_text().contains("FAKE-query-value") && !fx.audit_text().contains("frag"));
    assert_eq!(fx.of_kind("web_opened").len(), 1);
    assert!(fx.of_kind("lease_taken_over").len() == 1, "{:?}", fx.of_kind("lease_taken_over"));
    assert_eq!(fx.of_kind("web_text")[0]["data"]["length"], 5);
    assert!(!fx.of_kind("web_text")[0].to_string().contains("\"admin\""));
    assert!(!fx.of_kind("web_lease_refused").is_empty());
    fx.finish().await;
}

/// The manager's audit writer, through a second handle is not possible (the file is locked): the host shares it.
fn audit_of(fx: &Fx) -> Arc<Writer> {
    fx.m.audit()
}

#[tokio::test(flavor = "multi_thread")]
async fn new_origins_are_asked_and_a_refusal_is_remembered() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let cross = fx.c.cross_origin();
    fx.ok(fx.m.open(&a, &fx.c.url("/"), "read the test pages", None).await);
    let snap = fx.snapshot(&a).await;
    // A link that redirects to another origin: the hop is held and asked; refused.
    let redir = reference(&snap, "link", "redirect to another origin");
    fx.keep(&fx.m.click(&a, None, &redir, None).await);
    wait_until("the origin question", || fx.script.asked(|q| q.origins.len() == 1)).await;
    let q = fx.script.asked(|q| q.origins[0].clone());
    assert_eq!(q.origin, cross);
    assert!(!q.url.contains('?'), "{q:?}");
    wait_until("the refusal record", || !fx.of_kind("web_origin_refused").is_empty()).await;
    // Remembered: navigating there is refused without asking again.
    let f = fx.err(fx.m.navigate(&a, None, &format!("{cross}/login")).await);
    assert_eq!(f.kind, "origin_refused");
    assert_eq!(fx.script.asked(|q| q.origins.len()), 1);
    // The refused hop leaves the browser's own "blocked" page, not the other origin's content.
    let snap = fx.snapshot(&a).await;
    assert!(!snap.contains("vm-001"), "{snap}");
    // Who decided.
    let allowed = fx.of_kind("web_origin_allowed");
    assert_eq!((allowed[0]["data"]["origin"].as_str().unwrap(), allowed[0]["data"]["by"].as_str().unwrap()), (fx.c.origin().as_str(), "agent"));
    let refused = fx.of_kind("web_origin_refused");
    assert_eq!(refused.len(), 1);
    assert_eq!((refused[0]["data"]["origin"].as_str().unwrap(), refused[0]["data"]["by"].as_str().unwrap()), (cross.as_str(), "user"));
    // The page leads there again: refused by the same answer, and recorded as refused, not as an opened page (job-96pk).
    fx.ok(fx.m.navigate(&a, None, &fx.c.url("/")).await);
    let snap = fx.snapshot(&a).await;
    fx.keep(&fx.m.click(&a, None, &reference(&snap, "link", "redirect to another origin"), None).await);
    wait_until("the second refusal record", || fx.of_kind("web_origin_refused").len() == 2).await;
    let second = &fx.of_kind("web_origin_refused")[1]["data"];
    assert_eq!((second["origin"].as_str().unwrap(), second["by"].as_str().unwrap()), (cross.as_str(), "remembered"));
    assert_eq!(fx.script.asked(|q| q.origins.len()), 1);
    assert!(!fx.of_kind("web_navigated").iter().any(|r| r["data"]["url"].as_str().is_some_and(|u| u.starts_with(&cross))), "{:#?}", fx.of_kind("web_navigated"));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_tab_to_another_origin_is_asked_and_becomes_current() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let cross = fx.c.cross_origin();
    fx.script.origin(&cross, true);
    fx.ok(fx.m.open(&a, &fx.c.url("/widgets"), "test new tabs", None).await);
    let snap = fx.snapshot(&a).await;
    let link = reference(&snap, "link", "new tab to another origin");
    fx.ok(fx.m.click(&a, None, &link, None).await);
    wait_until("the origin question", || fx.script.asked(|q| q.origins.len() == 1)).await;
    wait_until("the new tab", || fx.m.list()[0].tabs == 2).await;
    let v = fx.ok(fx.m.wait(&a, None, WaitFor::Text("vm-001".into()), Duration::from_secs(15)).await);
    assert_eq!(v["found"], true, "{v}");
    let tabs = fx.ok(fx.m.tabs(&a, None, "list", None).await);
    let cur: Vec<&Value> = tabs["tabs"].as_array().unwrap().iter().filter(|t| t["current"] == true).collect();
    assert!(cur[0]["url"].as_str().unwrap().starts_with(&cross), "{tabs}");
    assert_eq!(cur[0]["opened_by_page"], true);
    let allowed = fx.of_kind("web_origin_allowed");
    assert!(allowed.iter().any(|r| r["data"]["origin"] == cross.as_str() && r["data"]["by"] == "user"), "{allowed:?}");
    // Closing it falls back to the first tab.
    let id = cur[0]["tab"].as_str().unwrap().to_string();
    fx.ok(fx.m.tabs(&a, None, "close", Some(&id)).await);
    wait_until("one tab", || fx.m.list()[0].tabs == 1).await;
    assert_eq!(fx.ok(fx.m.status(&a, None).await)["page"]["title"], "Widgets");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_is_held_redeemed_once_and_void_after_later_input() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let v = fx.ok(fx.m.open(&a, &fx.c.url("/table"), "remove an old virtual machine", None).await);
    let name = v["session"].as_str().unwrap().to_string();
    let snap = fx.snapshot(&a).await;
    let del = reference(&snap, "button", "Delete");
    // Held, with the origin, the element and its picture.
    let f = fx.err(fx.m.click(&a, None, &del, None).await);
    assert_eq!((f.code, f.kind), (code::BLOCKED, "held_for_approval"), "{}", f.message);
    assert_eq!(f.data["origin"], fx.c.origin());
    assert_eq!(f.data["element"]["name"], "Delete");
    let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
    let png = fx.m.held_picture(&id).expect("a picture of the element");
    assert!(png.starts_with(b"\x89PNG"));
    // Nothing happened yet.
    assert!(fx.snapshot(&a).await.contains("nothing deleted"));
    // The panel approves; the repeated call goes through once.
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    let v = fx.ok(fx.m.click(&a, None, &del, Some(&id)).await);
    assert_eq!(v["approval"], id.as_str());
    let snap = fx.snapshot(&a).await;
    assert!(snap.contains("deleted vm-1 trusted=true"), "{snap}");
    let f = fx.err(fx.m.click(&a, None, &reference(&snap, "button", "Delete"), Some(&id)).await);
    assert_eq!(f.code, code::BLOCKED);
    assert!(fx.snapshot(&a).await.contains("deleted vm-1 "));
    // A second hold, approved, then the user's input in the session: the approval is void.
    let snap = fx.snapshot(&a).await;
    let del2 = reference(&snap, "button", "Delete");
    let f = fx.err(fx.m.click(&a, None, &del2, None).await);
    let id2 = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap().to_string();
    assert_ne!(id, id2);
    fx.panel.decide(&ApprovalId::from(id2.as_str()), PanelDecision::Approve).unwrap();
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    fx.m.user_input(&name, &[partnerit_web::UserInput::Move { x: 5.0, y: 5.0 }]).unwrap();
    assert_eq!(fx.m.resume_by_user(&name).await, Some(0));
    let f = fx.err(fx.m.click(&a, None, &del2, Some(&id2)).await);
    assert_eq!(f.kind, "session_changed", "{}", f.message);
    assert!(fx.snapshot(&a).await.contains("deleted vm-1 "), "the second Delete must not have run");
    // Records: the hold and the click with its element.
    assert!(!fx.of_kind("approval_requested").is_empty() || fx.records().iter().any(|r| r["kind"].as_str().unwrap().starts_with("approval_")));
    let clicks = fx.of_kind("web_click");
    assert_eq!(clicks.len(), 1);
    assert_eq!(clicks[0]["data"]["name"], "Delete");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_field_is_refused_and_asked_and_the_login_completes() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    fx.ok(fx.m.open(&a, &fx.c.url("/login"), "sign in to the test panel", None).await);
    let snap = fx.snapshot(&a).await;
    // The page does not print the password anywhere.
    assert!(!snap.contains(PASSWORD), "{snap}");
    let (user, pw, otp) = (reference(&snap, "textbox", "User"), reference(&snap, "textbox", "Password"), reference(&snap, "textbox", "One-time code"));
    fx.ok(fx.m.type_text(&a, None, &user, "admin", true, None).await);
    // The agent's text never reaches a password field; the user is asked and provides it.
    let f = fx.err(fx.m.type_text(&a, None, &pw, "guess", true, None).await);
    assert_eq!((f.kind, f.data["user_answer"].as_str()), ("refused_field", Some("provided")), "{}", f.message);
    let q = fx.script.asked(|q| q.secrets[0].clone());
    assert_eq!((q.name.as_str(), q.origin.as_str()), ("Password", fx.c.origin().as_str()));
    // A key that types a character into it is refused the same way; a one-time code cancelled by the user.
    let f = fx.err(fx.m.key(&a, None, "x", Some(&pw), None).await);
    assert_eq!(f.kind, "refused_field");
    let f = fx.err(fx.m.type_text(&a, None, &otp, "123456", true, None).await);
    assert_eq!((f.kind, f.data["user_answer"].as_str()), ("refused_field", Some("cancelled")));
    // The field holds the user's value without showing it; the form signs in.
    let snap = fx.snapshot(&a).await;
    assert!(!line_with(&snap, "textbox", "Password").contains("value="), "{snap}");
    // A screenshot covers the password and one-time-code fields.
    let (v, png) = fx.m.screenshot(&a, None, None).await.unwrap();
    assert!(png.starts_with(b"\x89PNG") && v["masked_fields"].as_u64().unwrap() >= 2, "{v}");
    fx.seen.lock().unwrap().push(v.to_string());
    // The last provided value was the second answer (the key press asked again): sign in.
    fx.ok(fx.m.click(&a, None, &reference(&snap, "button", "Sign in"), None).await);
    let v = fx.ok(fx.m.wait(&a, None, WaitFor::Text("ok".into()), Duration::from_secs(10)).await);
    assert_eq!(v["page"]["title"], "Signed in", "{v}");
    // Records: provided and cancelled, without values.
    let provided = fx.of_kind("web_secret_provided");
    assert!(!provided.is_empty() && provided[0]["data"]["kind"] == "password");
    assert_eq!(fx.of_kind("web_secret_cancelled")[0]["data"]["kind"], "one-time-code");
    assert!(fx.of_kind("web_input_blocked").iter().all(|r| r["data"]["category"] == "secret_field"));
    // HTTP authentication: asked, answered by the user, the page passes.
    fx.ok(fx.m.navigate(&a, None, &fx.c.url("/basic")).await);
    let v = fx.ok(fx.m.wait(&a, None, WaitFor::Text("You are in".into()), Duration::from_secs(10)).await);
    assert_eq!(v["found"], true, "{v}");
    assert_eq!(fx.script.asked(|q| q.auth.len()), 1);
    assert!(fx.of_kind("web_secret_provided").iter().any(|r| r["data"]["kind"] == "http_auth"));
    fx.assert_no_password();
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_on_the_page_are_redacted_and_typed_secrets_are_incidents() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    fx.ok(fx.m.open(&a, &fx.c.url("/secret"), "read the credentials report", None).await);
    let snap = fx.snapshot(&a).await;
    // The secret access key is replaced (the key id alone is an identifier the detector leaves).
    assert!(snap.contains("[REDACTED:aws-secret-key:1]"), "{snap}");
    assert!(!snap.contains(SECRET_KEY), "{snap}");
    let n = fx.incidents.0.lock().unwrap().len();
    assert_eq!(n, 1, "one incident for the page");
    {
        let inc = fx.incidents.0.lock().unwrap();
        let i = serde_json::to_value(&inc[0]).unwrap();
        assert_eq!(i["where"]["host"], fx.c.origin(), "{i}");
        // The session key is `web-<uid>` (job-8vg.51), not the session number.
        assert!(i["where"]["session"].as_str().is_some_and(|k| k.starts_with("web-") && k.len() > "web-".len()), "{i}");
        assert!(!i.to_string().contains(SECRET_KEY));
    }
    // No picture of a page with a secret.
    let f = match fx.m.screenshot(&a, None, None).await {
        Ok((v, _)) => panic!("a screenshot of a page with a secret: {v}"),
        Err(f) => f,
    };
    assert_eq!(f.kind, "secret_on_page");
    // Typing a fake secret into a plain field: typed, with one incident, also when the page shows it back.
    fx.ok(fx.m.navigate(&a, None, &fx.c.url("/login")).await);
    let snap = fx.snapshot(&a).await;
    let comment = reference(&snap, "textbox", "Comment");
    let before = fx.incidents.0.lock().unwrap().len();
    let v = fx.ok(fx.m.type_text(&a, None, &comment, &format!("aws_secret_access_key = {SECRET_KEY}"), true, None).await);
    assert!(v["notes"].to_string().contains("recorded as an incident"), "{v}");
    assert!(line_with(&fx.snapshot(&a).await, "textbox", "Comment").contains("[REDACTED:"));
    {
        let inc = fx.incidents.0.lock().unwrap();
        assert_eq!(inc.len(), before + 1);
        let i = serde_json::to_value(&inc[before]).unwrap();
        assert_eq!((i["route"].as_str(), i["command"].as_str()), (Some("command"), Some("ran")), "{i}");
    }
    // Emptied again for the picture below.
    let snap = fx.snapshot(&a).await;
    fx.ok(fx.m.type_text(&a, None, &reference(&snap, "textbox", "Comment"), "none", true, None).await);
    // A screenshot of a page without one works.
    let (v, png) = fx.m.screenshot(&a, None, None).await.unwrap();
    assert!(png.starts_with(b"\x89PNG"), "{v}");
    assert!(!fx.audit_text().contains(SECRET_KEY));
    for s in fx.seen.lock().unwrap().iter() {
        assert!(!s.contains(SECRET_KEY), "{s}");
    }
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_asked_with_fingerprint_accepted_and_remembered_for_its_origin() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let https = format!("https://127.0.0.1:{}", fx.c.https);
    let other = format!("https://localhost:{}", fx.c.https);
    let fp = fx.c.cert();
    fx.script.certificate(&https, true);
    fx.script.origin(&other, true);
    let v = fx.ok(fx.m.open(&a, &format!("{https}/table"), "check the TLS panel", Some("ai-web-tls")).await);
    assert_eq!(v["page"]["title"], "Virtual machines", "{v}");
    let q = fx.script.asked(|q| q.certificates[0].clone());
    assert_eq!((q.origin.as_str(), q.fingerprint.as_str(), q.known.is_none()), (https.as_str(), fp.as_str(), true));
    let known = std::fs::read_to_string(fx.dir.path().join("known-web-certificates")).unwrap();
    assert_eq!(known.lines().collect::<Vec<_>>(), vec![format!("{https} {fp}")]);
    // Another origin with the same certificate: asked again (refused by the script), not remembered.
    let v = fx.ok(fx.m.navigate(&a, None, &format!("{other}/login")).await);
    let said = v["load_error"].as_str().unwrap_or_default();
    assert!(said.contains("the user refused the certificate") && said.contains(&other), "{v}");
    assert_eq!(fx.script.asked(|q| q.certificates.len()), 2);
    assert_eq!(std::fs::read_to_string(fx.dir.path().join("known-web-certificates")).unwrap(), known);
    // A new session to the remembered origin: not asked.
    fx.ok(fx.m.close(&a, None).await);
    // The record says who ended it (job-oppf).
    let ended = fx.of_kind("web_ended");
    assert_eq!(ended.last().unwrap()["data"]["code"], "agent_disconnected", "{ended:?}");
    // Job-mltw: closing the session that has already ended is a success; a name never known stays an error.
    let v = fx.ok(fx.m.close(&a, Some("ai-web-tls")).await);
    assert!(v["already_closed"] == true && v["state"] == "CLOSED", "{v}");
    assert_eq!(fx.err(fx.m.close(&a, Some("ai-web-never-known")).await).kind, "no_session");
    fx.ok(fx.m.open(&a, &format!("{https}/login"), "check the TLS panel again", Some("ai-web-tls")).await);
    assert_eq!(fx.ok(fx.m.status(&a, None).await)["page"]["title"], "Login");
    assert_eq!(fx.script.asked(|q| q.certificates.len()), 2);
    let recs = fx.of_kind("web_certificate");
    assert!(recs.iter().any(|r| r["data"]["outcome"] == "accepted" && r["data"]["by"] == "user" && r["data"]["fingerprint"] == fp.as_str()), "{recs:?}");
    assert!(recs.iter().any(|r| r["data"]["outcome"] == "refused" && r["data"]["origin"] == other.as_str()), "{recs:?}");
    fx.finish().await;
}

/// job-0nd: a certificate question during one session's first load does not hold up another session's open (the open
/// lock used to be held through the first load, up to the question limit).
#[tokio::test(flavor = "multi_thread")]
async fn a_question_in_one_open_does_not_hold_up_another_open() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let (a, b) = (conv("conversation-a-1111"), conv("conversation-b-2222"));
    let https = format!("https://127.0.0.1:{}", fx.c.https);
    fx.script.certificate(&https, true);
    let hold = Arc::new(tokio::sync::Notify::new());
    *fx.script.certificate_hold.lock().unwrap() = Some(hold.clone());
    let (m, url) = (fx.m.clone(), format!("{https}/table"));
    let first = tokio::spawn(async move { m.open(&a, &url, "check the TLS panel", Some("ai-web-tls")).await });
    wait_until("the certificate question", || fx.script.asked(|q| q.certificates.len()) == 1).await;
    let started = Instant::now();
    let second = tokio::time::timeout(Duration::from_secs(15), fx.m.open(&b, &fx.c.url("/login"), "sign in to the test panel", Some("ai-web-plain"))).await.expect("the second open waited for the first one's question");
    let v = fx.ok(second);
    assert_eq!(v["page"]["title"], "Login", "{v}");
    if first.is_finished() {
        panic!("the first open ended before its question was answered, {:?} after the second one began: {:?}", started.elapsed(), first.await);
    }
    eprintln!("the second open took {:?} while the first one's question was open", started.elapsed());
    // A third open of the first one's name is still refused while that session loads.
    let f = fx.err(fx.m.open(&b, &format!("{https}/login"), "check the TLS panel", Some("ai-web-tls")).await);
    assert_eq!(f.kind, "already_open", "{}", f.message);
    hold.notify_one();
    let v = fx.ok(tokio::time::timeout(Duration::from_secs(30), first).await.expect("the first open ends after the answer").unwrap());
    assert_eq!(v["page"]["title"], "Virtual machines", "{v}");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn paused_by_the_user_then_edits_reported_without_values() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let v = fx.ok(fx.m.open(&a, &fx.c.url("/login"), "sign in to the test panel", None).await);
    let name = v["session"].as_str().unwrap().to_string();
    let snap = fx.snapshot(&a).await;
    let user = reference(&snap, "textbox", "User");
    // The agent asks; the user takes the page, types the account into the User field, and gives it back.
    let user_ref = user.clone();
    *fx.script.user.lock().unwrap() = Some(Box::new(move |m: Arc<WebManager>, q: UserRequest| {
        let user_ref = user_ref.clone();
        Box::pin(async move {
            let name = q.session.clone();
            assert!(m.pause_by_user(&name, "user-test").await);
            // While paused the agents are refused (another conversation of the same agent, here).
            let other = ConversationId::external("conversation-a-1111").unwrap();
            assert_eq!(m.snapshot(&other, Some(&name)).await.unwrap_err().kind, "paused");
            let s = m.session(&name).unwrap();
            let b = s.web().bounds(&user_ref).await.unwrap();
            let (x, y) = (b.0 + b.2 / 2.0, b.1 + b.3 / 2.0);
            use partnerit_web::{MouseButton, UserInput};
            m.user_input(&name, &[UserInput::Move { x, y }, UserInput::Button { button: MouseButton::Left, down: true }, UserInput::Button { button: MouseButton::Left, down: false }]).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            m.user_input(&name, &[UserInput::Text { text: "admin".into() }]).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(m.resume_by_user(&name).await, Some(1));
            UserAnswer::Done
        })
    }));
    let v = fx.ok(fx.m.ask_user(&a, None, "Please type the account name into the User field.", None).await);
    assert_eq!(v["outcome"], "done", "{v}");
    assert_eq!(v["edited_by_user"][0]["name"], "User", "{v}");
    assert_eq!(v["edited_by_user"][0]["reference"], user.as_str());
    // The agent's input while paused was refused; now it is back. The edited field shows no value.
    let snap = fx.snapshot(&a).await;
    let line = line_with(&snap, "textbox", "User");
    assert!(!line.contains("admin"), "{line}");
    let v = fx.ok(fx.m.snapshot(&a, None).await);
    assert_eq!(v["edited_by_user"][0]["name"], "User", "{v}");
    // The user's input reached the page: the form signs in with it.
    let f = fx.err(fx.m.type_text(&a, None, &reference(&snap, "textbox", "Password"), "x", true, None).await);
    assert_eq!(f.data["user_answer"], "provided");
    fx.ok(fx.m.click(&a, None, &reference(&snap, "button", "Sign in"), None).await);
    let v = fx.ok(fx.m.wait(&a, None, WaitFor::Text("ok".into()), Duration::from_secs(10)).await);
    assert_eq!(v["page"]["title"], "Signed in", "{v}");
    // Input from the user is refused when not paused.
    assert_eq!(fx.m.user_input(&name, &[partnerit_web::UserInput::Text { text: "x".into() }]).unwrap_err().kind, "not_paused");
    let asked = fx.of_kind("web_user_asked");
    assert_eq!(asked[0]["data"]["outcome"], "done");
    assert_eq!(fx.of_kind("web_paused").len(), 1);
    assert_eq!(fx.of_kind("web_resumed")[0]["data"]["edited_fields"], 1);
    fx.assert_no_password();
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn end_all_closes_the_browser_and_removes_the_profile() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let a = conv("conversation-a-1111");
    let v = fx.ok(fx.m.open(&a, &fx.c.url("/"), "read the index", None).await);
    let name = v["session"].as_str().unwrap().to_string();
    let s = fx.m.session(&name).unwrap();
    let profile = s.web().browser().profile_dir().to_path_buf();
    let pid = s.web().browser().pid();
    assert!(profile.exists());
    drop(s);
    assert_eq!(fx.m.end_all("login_ended", "logout").await, 1);
    assert!(!profile.exists(), "the profile is removed");
    // The browser's process group is gone.
    let until = Instant::now() + Duration::from_secs(10);
    while Path::new(&format!("/proc/{pid}")).exists() && std::fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| !s.contains(") Z ")).unwrap_or(false) {
        assert!(Instant::now() < until, "the browser still runs");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(fx.m.list().is_empty());
    let ended = fx.of_kind("web_ended");
    assert_eq!(ended.len(), 1);
    assert_eq!((ended[0]["data"]["code"].as_str(), ended[0]["data"]["reason"].as_str()), (Some("login_ended"), Some("logout")));
    let f = fx.err(fx.m.snapshot(&a, Some(&name)).await);
    assert!(f.message.contains("ended"), "{}", f.message);
    fx.finish().await;
}

#[path = "../../tool-common/test-support/scripted_gate.rs"]
mod scripted_gate;

/// An agent of a workspace: no page is requested before the first answer, the session is not the agent's before the second,
/// and the question about another origin says which agent asks.
#[tokio::test(flavor = "multi_thread")]
async fn the_two_workspace_questions_of_an_open() {
    skip_without_browser!();
    let fx = Fx::new().await;
    let (agent, free) = (conv("conversation-ws-agent"), conv("conversation-ws-free"));
    let weak = Arc::downgrade(&fx.m);
    let gate = scripted_gate::ScriptedGate::new(&agent, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    assert!(fx.m.set_workspace_gate(gate.clone()));
    let open = |who: &ConversationId| {
        let (m, who, url) = (fx.m.clone(), who.clone(), fx.c.url("/table"));
        tokio::spawn(async move { m.open(&who, &url, "check the virtual machines", None).await })
    };

    let call = open(&agent);
    gate.asked(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(fx.m.list().is_empty(), "no browser before the answer");
    assert_eq!(gate.calls(), [format!("connect web {}", fx.c.origin())]);
    gate.answers(Some(false), None);
    assert_eq!(fx.err(call.await.unwrap()).kind, "outside_workspace");
    assert!(fx.m.list().is_empty());

    gate.answers(Some(true), None);
    let call = open(&agent);
    gate.asked(3).await;
    let name = fx.m.list()[0].name.clone();
    assert_eq!(gate.calls()[2], format!("identified web {name}"));
    assert_eq!(fx.m.sessions(&agent)["sessions"], serde_json::json!([]));
    fx.err(fx.m.snapshot(&agent, Some(&name)).await);
    fx.err(fx.m.snapshot(&agent, None).await);
    gate.answers(Some(true), Some(false));
    assert_eq!(fx.err(call.await.unwrap()).kind, "outside_workspace");
    wait_until("the refused session to end", || fx.m.list().is_empty()).await;

    gate.answers(Some(true), None);
    let call = open(&agent);
    gate.asked(5).await;
    call.abort();
    wait_until("the session of an agent that stopped to end", || fx.m.list().is_empty()).await;

    gate.answers(Some(true), Some(true));
    fx.ok(open(&agent).await.unwrap());
    assert!(fx.snapshot(&agent).await.contains("vm-001"));
    fx.err(fx.m.navigate(&agent, None, &format!("{}/table", fx.c.cross_origin())).await);
    assert_eq!(fx.script.asked.lock().unwrap().origins.last().unwrap().conversation.as_ref(), Some(&agent));
    fx.m.end_all("ended_all", "test").await;

    // An agent in no workspace: the gate is not asked.
    gate.answers(None, None);
    let n = gate.calls().len();
    fx.ok(open(&free).await.unwrap());
    assert_eq!(gate.calls().len(), n);
    fx.finish().await;
}
