//! What is kept of a session whose tunnel ended ([`WebManager::lost`]): who had it, and what happens to it when its name is
//! used again. The SSH layer is a stand-in whose tunnel leads straight to a page server of the test and ends when the test
//! says so. The tests with a session skip without a Chromium-family browser.

use super::super::gate_tests::Allow;
use super::super::page_tests::serve;
use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::person::PersonSessions;

const URL: &str = "http://panel.example.test/";

/// The tunnel's end and the permission to finish its closing, both set by the test.
struct Ssh {
    port: u16,
    /// While false, an open waits as for the person's answer to a question of `ssh`.
    may_open: watch::Sender<bool>,
    opened: AtomicUsize,
    /// Opens that ended because their attempt was cancelled.
    cancelled: AtomicUsize,
    closed: Arc<AtomicUsize>,
    end: watch::Sender<bool>,
    may_close: watch::Sender<bool>,
}

struct SshEnd {
    port: u16,
    closed: Arc<AtomicUsize>,
    end: watch::Receiver<bool>,
    may_close: watch::Receiver<bool>,
}

impl Ssh {
    async fn may_open(&self) {
        let _ = self.may_open.subscribe().wait_for(|m| *m).await;
    }

    fn tunnel(&self) -> Box<dyn Tunnel> {
        self.end.send_replace(false);
        self.opened.fetch_add(1, Ordering::SeqCst);
        Box::new(SshEnd { port: self.port, closed: self.closed.clone(), end: self.end.subscribe(), may_close: self.may_close.subscribe() })
    }
}

impl Tunnels for Ssh {
    fn open<'a>(&'a self, _: &'a ConversationId, target: &'a str, port: Option<i64>, host: &'a str, remote: u16, name: &'a str, attempt: &'a Attempt) -> crate::tunnel::BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        self.open_for_person(target, port, host, remote, name, attempt)
    }
    fn open_for_person<'a>(&'a self, _: &'a str, _: Option<i64>, _: &'a str, _: u16, _: &'a str, attempt: &'a Attempt) -> crate::tunnel::BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        // As the SSH layer: a cancelled attempt ends `ssh` at once.
        Box::pin(async move {
            tokio::select! {
                _ = self.may_open() => Ok(self.tunnel()),
                _ = attempt.cancelled() => {
                    self.cancelled.fetch_add(1, Ordering::SeqCst);
                    Err(Fail::new(code::BUSY, "cancelled", "cancelled"))
                }
            }
        })
    }
}

impl Tunnel for SshEnd {
    fn local_end(&self) -> LocalEnd {
        LocalEnd::Tcp(self.port)
    }
    fn kind(&self) -> &'static str {
        "ssh"
    }
    fn through(&self) -> String {
        "tester@bastion.example.test:22".into()
    }
    fn remote(&self) -> String {
        "panel.example.test:80".into()
    }
    fn host_fingerprints(&self) -> Vec<String> {
        Vec::new()
    }
    fn ended(&self) -> Option<String> {
        self.end.borrow().then(|| "the connection was lost".into())
    }
    fn wait_ended(&self) -> crate::tunnel::BoxFuture<'_, String> {
        let mut end = self.end.clone();
        Box::pin(async move {
            let _ = end.wait_for(|e| *e).await;
            "the connection was lost".into()
        })
    }
    fn close<'a>(&'a self, _: &'a str) -> crate::tunnel::BoxFuture<'a, ()> {
        let mut may = self.may_close.clone();
        Box::pin(async move {
            self.closed.fetch_add(1, Ordering::SeqCst);
            let _ = may.wait_for(|m| *m).await;
        })
    }
}

/// Keeps the questions; the answer to a new address is the test's, a certificate is accepted, a password cancelled.
#[derive(Default)]
struct Asked {
    refuse: AtomicBool,
    origins: Mutex<Vec<OriginQuestion>>,
    certificates: Mutex<Vec<CertificateQuestion>>,
    secrets: Mutex<Vec<SecretQuestion>>,
    hosts: AtomicUsize,
}

impl WebResponder for Asked {
    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer> {
        self.origins.lock().unwrap().push(q);
        let a = if self.refuse.load(Ordering::SeqCst) { OriginAnswer::Refuse } else { OriginAnswer::Allow };
        Box::pin(async move { a })
    }
    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer> {
        self.certificates.lock().unwrap().push(q);
        Box::pin(async { CertificateAnswer::Accept })
    }
    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        self.secrets.lock().unwrap().push(q);
        Box::pin(async { SecretAnswer::Cancel })
    }
    fn auth(&self, _q: AuthQuestion) -> Answer<AuthAnswer> {
        Box::pin(async { AuthAnswer::Cancel })
    }
    fn ask_user(&self, _q: UserRequest) -> Answer<UserAnswer> {
        Box::pin(async { UserAnswer::Declined })
    }
    /// Left open.
    fn host(&self, _q: HostQuestion) -> Answer<OriginAnswer> {
        self.hosts.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

fn manager(dir: &std::path::Path) -> Arc<WebManager> {
    manager_asking(dir, Arc::new(Allow))
}

fn manager_asking(dir: &std::path::Path, responder: Arc<dyn WebResponder>) -> Arc<WebManager> {
    let audit = Arc::new(Writer::open(dir.join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let mut settings = WebSettings::new(dir.join("runtime"), dir.join("known-web-certificates"));
    settings.user_id = Some("user-test".into());
    WebManager::new(audit, responder, settings)
}

/// A manager with the stand-in SSH layer; `None` without a browser.
async fn tunnelled(dir: &std::path::Path) -> Option<(Arc<WebManager>, Arc<Ssh>)> {
    tunnelled_asking(dir, Arc::new(Allow)).await
}

async fn tunnelled_asking(dir: &std::path::Path, responder: Arc<dyn WebResponder>) -> Option<(Arc<WebManager>, Arc<Ssh>)> {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let port = serve(&[("/", "<!doctype html><title>Panel</title><label>Password <input type=password></label>")]).await;
    let ssh = Arc::new(Ssh { port, may_open: watch::channel(true).0, opened: AtomicUsize::new(0), cancelled: AtomicUsize::new(0), closed: Arc::default(), end: watch::channel(false).0, may_close: watch::channel(true).0 });
    let m = manager_asking(dir, responder);
    assert!(m.set_tunnels(ssh.clone()));
    Some((m, ssh))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    // A session leaves the list when its browser's profile is removed. Measured on Windows with the browsers of eight tests at
    // once: up to 6 s for the browser's end and 15 s for the removal alone, so 30 s were sometimes too few.
    let end = Instant::now() + Duration::from_secs(90);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn via() -> WebVia {
    WebVia::parse("tester@bastion.example.test").unwrap()
}

fn kube() -> WebThrough {
    WebThrough::Kubernetes(WebKube { context: "demo".into(), namespace: "shop".into(), service: Some("grafana".into()), port: 3000, ..Default::default() })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_persons_session_that_an_agent_had_is_kept_without_the_persons_part() {
    let dir = tempfile::tempdir().unwrap();
    let Some((m, ssh)) = tunnelled(dir.path()).await else { return };
    let who = ConversationId::external("conversation-lost-web").unwrap();
    for handed in [false, true] {
        let o = m.open_person(PersonOpen { url: URL.into(), by: "user-test".into(), via: Some(via()), ..Default::default() }).await.unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
        until("the panel did not load", || m.list().iter().any(|i| i.person.as_ref().is_some_and(|p| p.loaded))).await;
        PersonSessions::request(&*m, &o.session, &who).unwrap();
        if handed {
            m.hand_over(&o.session, &who, 0).await.unwrap_or_else(|e| panic!("hand_over: {e:?}"));
        }
        ssh.end.send_replace(true);
        until("the session did not end with its tunnel", || m.list().is_empty()).await;
        let lost = m.lost();
        assert_eq!(lost.iter().map(|i| (i.name.as_str(), i.state)).collect::<Vec<_>>(), [(o.session.as_str(), "ENDED")]);
        match &lost[0].person {
            // A row with the person's part and no delegate, after one with a delegate, reads as "the agent gave it back".
            p if handed => assert_eq!(*p, None),
            p => assert_eq!(p.as_ref().map(|p| (p.by.as_str(), p.requests.len())), Some(("user-test", 0))),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_is_still_closing_does_not_come_back_over_the_retry() {
    let dir = tempfile::tempdir().unwrap();
    let Some((m, ssh)) = tunnelled(dir.path()).await else { return };
    let who = ConversationId::external("conversation-lost-web").unwrap();
    m.open_through(&who, URL, "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    ssh.may_close.send_replace(false);
    ssh.end.send_replace(true);
    until("the browser did not end with the tunnel", || m.list().iter().all(|i| i.state == "ENDED")).await;
    assert_eq!(m.list().len(), 1, "the tunnel is still closing");
    let retry = m.opening("ai-panel", &kube());
    ssh.may_close.send_replace(true);
    until("the session did not leave the list", || m.list().is_empty()).await;
    assert_eq!((m.lost(), m.opening_tunnels().len()), (Vec::new(), 1));
    drop(retry);
}

/// job-dfbi: the person's Disconnect ends a session through SSH that is still being opened, an agent's and their own: `ssh`
/// ends with its question, and no tunnel comes later. When only the agent's call ends, the tunnel that comes is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_through_ssh_is_disconnected_while_it_opens() {
    let dir = tempfile::tempdir().unwrap();
    let Some((m, ssh)) = tunnelled(dir.path()).await else { return };
    let who = ConversationId::external("conversation-stop-web").unwrap();
    let open = || {
        let (m, who) = (m.clone(), who.clone());
        tokio::spawn(async move { m.open_through(&who, URL, "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await })
    };
    ssh.may_open.send_replace(false);
    let call = open();
    until("the open did not start", || m.is_opening("ai-panel")).await;
    assert!(m.opening_tunnels().is_empty(), "the SSH layer lists its own tunnels");
    assert!(m.disconnect_by_user("ai-panel", "user-test").await);
    let f = tokio::time::timeout(Duration::from_secs(5), call).await.expect("the open ends at once").unwrap().unwrap_err();
    assert_eq!(f.kind, "cancelled", "{}", f.message);
    assert!(!m.is_opening("ai-panel") && !m.disconnect_by_user("ai-panel", "user-test").await);
    until("ssh was not ended", || ssh.cancelled.load(Ordering::SeqCst) == 1).await;

    // The agent's call ends by itself, and the person answers the question of `ssh` after all.
    let call = open();
    until("the second open did not start", || m.is_opening("ai-panel")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    call.abort();
    until("the open is still listed", || !m.is_opening("ai-panel")).await;
    ssh.may_open.send_replace(true);
    until("the late tunnel was not closed", || ssh.closed.load(Ordering::SeqCst) == 1).await;
    assert_eq!((ssh.opened.load(Ordering::SeqCst), ssh.cancelled.load(Ordering::SeqCst), m.list().len()), (1, 1, 0));

    // The person's own: its attempt is cancelled, so no tunnel comes.
    ssh.may_open.send_replace(false);
    let attempt = Attempt::new(|_| {});
    let call = {
        let (m, attempt) = (m.clone(), attempt.clone());
        tokio::spawn(async move { m.open_person(PersonOpen { url: URL.into(), by: "user-test".into(), via: Some(via()), attempt, ..Default::default() }).await })
    };
    until("the person's open did not start", || !m.openings.lock().unwrap().is_empty()).await;
    let name = m.openings.lock().unwrap()[0].view.name.clone();
    assert!(m.disconnect_by_user(&name, "user-test").await);
    let f = tokio::time::timeout(Duration::from_secs(5), call).await.expect("the open ends at once").unwrap().unwrap_err();
    assert_eq!(f.kind, "cancelled", "{}", f.message);
    tokio::time::timeout(Duration::from_secs(5), attempt.cancelled()).await.expect("the attempt is cancelled");
    until("ssh was not ended", || ssh.cancelled.load(Ordering::SeqCst) == 2).await;
    ssh.may_open.send_replace(true);

    // The name is free again.
    open().await.unwrap().unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    assert_eq!((ssh.opened.load(Ordering::SeqCst), m.list().len()), (2, 1));
    m.end_all("ended_all", "test finished").await;
}

fn end() -> Option<crate::responder::ReachedThrough> {
    Some(crate::responder::ReachedThrough { kind: "ssh", through: "tester@bastion.example.test:22".into(), remote: "panel.example.test:80".into() })
}

/// The address an agent gives does not say where a tunnel to another host or port ends, so the person is asked before
/// anything is opened, once for the pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_tunnel_that_ends_elsewhere_than_the_address_says_waits_for_the_person() {
    let dir = tempfile::tempdir().unwrap();
    let asked = Arc::new(Asked::default());
    let Some((m, _ssh)) = tunnelled_asking(dir.path(), asked.clone()).await else { return };
    let who = ConversationId::external("conversation-end-web").unwrap();
    let to = |to: &str| Some(WebThrough::Ssh(WebVia { to: Some(to.into()), ..via() }));
    asked.refuse.store(true, Ordering::SeqCst);
    let f = m.open_through(&who, URL, "read the panel", Some("ai-panel"), None, to("localhost:8443")).await.unwrap_err();
    assert_eq!((f.code, f.kind), (code::BLOCKED, "origin_refused"), "{}", f.message);
    assert!(f.message.contains("localhost:8443") && m.list().is_empty());
    let q = asked.origins.lock().unwrap().pop().expect("asked");
    assert!(q.before_opening);
    let t = q.tunnel.expect("the end of the tunnel");
    assert_eq!((q.origin.as_str(), q.cause.as_deref(), t.through.as_str(), t.remote.as_str()), ("http://panel.example.test", Some("api"), "tester@bastion.example.test", "localhost:8443"));
    asked.refuse.store(false, Ordering::SeqCst);
    for (name, destination, questions) in [("ai-one", "localhost:8443", 1), ("ai-two", "localhost:8443", 1), ("ai-three", "localhost:8444", 2), ("ai-four", "panel.example.test:80", 2)] {
        m.open_through(&who, URL, "read the panel", Some(name), None, to(destination)).await.unwrap_or_else(|f| panic!("open {name}: {} {}", f.kind, f.message));
        assert_eq!(asked.origins.lock().unwrap().len(), questions, "{name}");
    }
    // A question of the open session names the tunnel too, but its answer is for the session.
    let s = m.by_name("ai-four").unwrap();
    let other_scheme = partnerit_web::NavigationRequest {
        id: 0,
        tab: s.current_tab(),
        url: "https://panel.example.test:80/".into(),
        origin: "https://panel.example.test:80".into(),
        top_level: true,
        frame_id: "F1".into(),
        cause: Some("anchorClick".into()),
        redirect: false,
        question: true,
        unanswered: false, refused: false,
    };
    m.ask_origin(&s, other_scheme).await;
    let q = asked.origins.lock().unwrap().pop().expect("asked");
    assert!(q.tunnel.is_some() && !q.before_opening);
    let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(log.lines().any(|l| l.contains("web_origin_refused") && l.contains("localhost:8443")) && log.lines().any(|l| l.contains("web_origin_allowed") && l.contains("localhost:8444")));
    m.end_all("ended_all", "test finished").await;
}

/// The questions, the approvals and the results of a tunnelled page say where it is; those of another site do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnelled_page_is_named_with_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let asked = Arc::new(Asked::default());
    let Some((m, _ssh)) = tunnelled_asking(dir.path(), asked.clone()).await else { return };
    let who = ConversationId::external("conversation-end-web").unwrap();
    let v = m.open_through(&who, URL, "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let label = "the SSH tunnel through tester@bastion.example.test:22 to panel.example.test:80";
    assert_eq!(v["page"]["reached_through"], label);
    let s = m.by_name("ai-panel").unwrap();
    assert!(shown_place(&s, &s.current_tab(), &("http://panel.example.test".into(), None, false)).ends_with(&format!("(reached through {label})")));
    assert!(!shown_place(&s, &s.current_tab(), &("https://sso.example.test".into(), Some("http://panel.example.test".into()), false)).contains("reached through"));
    let v = m.snapshot(&who, None).await.unwrap();
    let field = find_element(v["text"].as_str().unwrap(), Some("textbox"), Some("Password")).expect("the field");
    m.type_text(&who, None, &field.0, "x", false, None).await.expect_err("a password is the person's");
    let q = asked.secrets.lock().unwrap().pop().expect("asked");
    assert_eq!((q.origin.as_str(), q.tunnel), ("http://panel.example.test", end()));
    m.end_all("ended_all", "test finished").await;
}

/// A certificate accepted behind a tunnel counts for that end only, not for the address as such; one accepted for the address
/// does not count behind a tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_is_remembered_with_the_end_that_presented_it() {
    let dir = tempfile::tempdir().unwrap();
    let asked = Arc::new(Asked::default());
    let Some((m, _ssh)) = tunnelled_asking(dir.path(), asked.clone()).await else { return };
    let who = ConversationId::external("conversation-end-web").unwrap();
    let (direct, tunnel) = (vec!["AB"; 32].join(":"), vec!["CD"; 32].join(":"));
    let origin = "http://panel.example.test";
    m.known.set(origin, &direct).unwrap();
    m.open_through(&who, URL, "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let s = m.by_name("ai-panel").unwrap();
    assert_eq!(s.web.certificate_decision(origin, &direct), None);
    let shown = |fp: &str| partnerit_web::CertificateQuestion { id: 9_999, url: URL.into(), origin: origin.into(), error: "ERR_CERT_AUTHORITY_INVALID".into(), fingerprint: Some(fp.into()), proved: true };
    m.ask_certificate(&s, shown(&tunnel)).await;
    let q = asked.certificates.lock().unwrap().pop().expect("asked");
    assert_eq!((q.known, q.unread, q.tunnel), (None, false, end()));
    assert_eq!(m.known.get(origin).unwrap(), Some(direct), "the address itself keeps its own");
    m.open_through(&who, URL, "read it again", Some("ai-again"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    assert_eq!(m.by_name("ai-again").unwrap().web.certificate_decision(origin, &tunnel), Some(true), "the same end");
    // Known, and shown without a proof of its key: asked, and not as a changed one.
    m.ask_certificate(&s, shown(&tunnel)).await;
    assert!(asked.certificates.lock().unwrap().is_empty(), "known and proved");
    m.ask_certificate(&s, partnerit_web::CertificateQuestion { proved: false, ..shown(&tunnel) }).await;
    let q = asked.certificates.lock().unwrap().pop().expect("asked");
    assert_eq!((q.known, q.unread, q.fingerprint), (None, false, tunnel.clone()));
    // A list that cannot be read: said in the question, beside the browser's own error.
    std::fs::write(dir.path().join("known-web-certificates"), [0xff, 0xfe]).unwrap();
    m.ask_certificate(&s, shown(&tunnel)).await;
    let q = asked.certificates.lock().unwrap().pop().expect("asked");
    assert_eq!((q.known, q.unread, q.error.as_str()), (None, true, "ERR_CERT_AUTHORITY_INVALID"));
    m.end_all("ended_all", "test finished").await;
}

/// A tunnel whose session never came to be is closed all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_without_a_session_is_closed() {
    struct Counted(SshEnd, Arc<AtomicUsize>);
    impl Tunnel for Counted {
        fn local_end(&self) -> LocalEnd {
            self.0.local_end()
        }
        fn kind(&self) -> &'static str {
            "azure_bastion"
        }
        fn through(&self) -> String {
            String::new()
        }
        fn remote(&self) -> String {
            String::new()
        }
        fn host_fingerprints(&self) -> Vec<String> {
            Vec::new()
        }
        fn ended(&self) -> Option<String> {
            None
        }
        fn wait_ended(&self) -> crate::tunnel::BoxFuture<'_, String> {
            self.0.wait_ended()
        }
        fn close<'a>(&'a self, _: &'a str) -> crate::tunnel::BoxFuture<'a, ()> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }
    let closed = Arc::new(AtomicUsize::new(0));
    let tunnel = || {
        let end = SshEnd { port: 1, closed: Arc::default(), end: watch::channel(false).1, may_close: watch::channel(true).1 };
        SessionTunnel::new(Arc::new(Counted(end, closed.clone())), "panel.example.test".into(), 443)
    };
    drop(tunnel());
    until("the tunnel is still open", || closed.load(Ordering::SeqCst) == 1).await;
    let t = tunnel();
    t.close("the web session ended").await;
    drop(t);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(closed.load(Ordering::SeqCst), 2, "closed once");
}

/// The end of the login stops an open that still waits for its tunnel.
#[tokio::test]
async fn the_end_of_the_login_stops_an_open_on_its_way() {
    let dir = tempfile::tempdir().unwrap();
    let m = manager(dir.path());
    let g = m.opening("ai-panel", &kube());
    assert!(!*g.opening.stop.borrow());
    m.end_all("login_ended", "logged out").await;
    assert!(*g.opening.stop.borrow());
}

/// The page gathers WebRTC candidates without a server and reports how many are UDP ones, which would go past the proxy.
const GATHER: &str = "<p>panel</p><script>(async()=>{let udp=0;if(window.RTCPeerConnection){const pc=new RTCPeerConnection({iceServers:[]});pc.createDataChannel('c');\
    pc.onicecandidate=e=>{if(e.candidate&&/ udp /i.test(e.candidate.candidate))udp++};await pc.setLocalDescription(await pc.createOffer());\
    await new Promise(r=>{const t=setTimeout(r,3000);pc.onicegatheringstatechange=()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);r()}}})}\
    fetch('/report?udp='+udp)})()</script>";

/// A server that counts its connections, answers each with [`GATHER`] and keeps the report of the page.
async fn counting() -> (u16, Arc<AtomicUsize>, Arc<Mutex<Option<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port, n) = (l.local_addr().unwrap().port(), Arc::new(AtomicUsize::new(0)));
    let report = Arc::new(Mutex::new(None));
    let (seen, told) = (n.clone(), report.clone());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let told = told.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut b = [0u8; 4096];
                let got = s.read(&mut b).await.unwrap_or(0);
                if let Some(r) = String::from_utf8_lossy(&b[..got]).strip_prefix("GET /report?") {
                    *told.lock().unwrap() = r.split_whitespace().next().map(str::to_string);
                }
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{GATHER}", GATHER.len()).as_bytes()).await;
            });
        }
    });
    (port, n, report)
}

/// The proxy of a tunnelled session's browser is no way to this computer's services; one the person opens is reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnelled_page_does_not_reach_this_computers_services() {
    let dir = tempfile::tempdir().unwrap();
    let Some((m, _ssh)) = tunnelled(dir.path()).await else { return };
    let who = ConversationId::external("conversation-tunnel-web").unwrap();
    m.open_through(&who, "http://localhost/", "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let s = m.by_name("ai-panel").unwrap();
    let (port, n, report) = counting().await;
    let port_of_proxy = |s: &Session| s.tunnel.as_ref().unwrap().credential.get().is_some();
    assert!(port_of_proxy(&s));
    let slot: SessionSlot = s.tunnel.as_ref().unwrap().session.clone();
    let open = proxy_opener(s.tunnel.as_ref().unwrap().routes.clone(), Arc::downgrade(&m), slot);
    // Also under the name of the far side's machine, at another port than the tunnelled one.
    for host in ["127.0.0.1", "localhost", "[::1]", "0.0.0.0"] {
        assert!(matches!(open(host.into(), port).await, Err(OpenError::Refused(r)) if r == "not_public"), "{host}");
    }
    assert!(open("localhost".into(), 80).await.is_ok(), "the tunnelled panel");
    assert_eq!(n.load(Ordering::SeqCst), 0);
    // The person's answer to a navigation there opens it.
    s.web.decide_origin(&format!("http://127.0.0.1:{port}"), true);
    m.navigate(&who, Some("ai-panel"), &format!("http://127.0.0.1:{port}/")).await.unwrap_or_else(|f| panic!("navigate: {} {}", f.kind, f.message));
    assert!(n.load(Ordering::SeqCst) > 0);
    until("the page's WebRTC report", || report.lock().unwrap().is_some()).await;
    assert_eq!(report.lock().unwrap().as_deref(), Some("udp=0"), "no UDP past the proxy from the core's computer");
    // An answer with public and other addresses, or a public one in between, does not lead back to this computer.
    let at = |a: &[&str]| a.iter().map(|a| std::net::SocketAddr::new(a.parse().unwrap(), port)).collect::<Vec<_>>();
    s.web.decide_origin(&format!("http://rebind.example.test:{port}"), true);
    let verdict = |a: &[&str]| WebManager::relay_verdict(&s, "rebind.example.test", &at(a), true);
    assert_eq!(verdict(&["127.0.0.2", "93.184.216.34"]).1, at(&["93.184.216.34"]));
    assert_eq!(verdict(&["127.0.0.1"]).0, crate::relay_rule::Verdict::Refuse("address_changed"));
    s.relay_first.lock().unwrap().remove("rebind.example.test");
    assert_eq!(verdict(&["127.0.0.1"]).1, at(&["127.0.0.1"]));
    assert_eq!(verdict(&["93.184.216.34"]).1, at(&["93.184.216.34"]));
    assert_eq!(verdict(&["127.0.0.1"]).0, crate::relay_rule::Verdict::Refuse("address_changed"));
    // What it reached first stays the limit.
    s.relay_first.lock().unwrap().insert("127.0.0.1".into(), vec![crate::relay_rule::Reach::Public]);
    assert!(matches!(open("127.0.0.1".into(), port).await, Err(OpenError::Refused(r)) if r == "address_changed"));
}

#[test]
fn the_machine_behind_the_ssh_host_is_named_to_the_workspace_gate() {
    let far = |to: Option<&str>| to.and_then(far_address).map(|a| a.target);
    for own in [None, Some("localhost:8443"), Some("127.0.0.1"), Some("[::1]:80")] {
        assert_eq!(far(own), None, "{own:?}");
    }
    assert_eq!(far(Some("db01.example.test:8443")).as_deref(), Some("db01.example.test:8443"));
    assert_eq!(far(Some("10.0.0.7")).as_deref(), Some("10.0.0.7"));
    let ends = |t: Option<&WebThrough>| addresses("https://panel.example.test", t).into_iter().map(|a| a.target).collect::<Vec<_>>();
    let ssh = WebThrough::Ssh(WebVia { target: "a@bastion".into(), port: None, to: Some("db01.example.test".into()) });
    assert_eq!(ends(Some(&ssh)), ["bastion", "https://panel.example.test", "db01.example.test"]);
    let ssm = |remote: Option<&str>| WebThrough::AwsSsm(WebSsm { profile: "fake".into(), target: "i-0123456789abcdef0".into(), port: 443, remote_host: remote.map(str::to_string) });
    assert_eq!(ends(Some(&ssm(Some("db01.example.test")))), ["https://panel.example.test", "db01.example.test"]);
    assert_eq!(ends(Some(&ssm(None))), ["https://panel.example.test"]);
    assert_eq!(ends(None), ["https://panel.example.test"]);
}

#[tokio::test]
async fn the_kept_row_goes_when_a_tunnel_of_any_kind_is_opened_under_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let m = manager(dir.path());
    for through in [WebThrough::Ssh(via()), kube()] {
        let _ = m.tunnel_failed("ai-panel", URL, "read the panel", Placement::Core, &kube(), Fail::new(code::NOT_AVAILABLE, "failed", "fake"));
        assert_eq!(m.lost().len(), 1);
        let other = m.opening("ai-other", &through);
        assert_eq!(m.lost().len(), 1, "another name leaves it");
        let retry = m.opening("ai-panel", &through);
        assert!(m.lost().is_empty(), "{through:?}");
        drop((other, retry));
    }
}

/// The hosts a page asks about in the local-browser mode count as questions of the page, and a session asks about a bounded
/// number of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pages_questions_about_hosts_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let asked = Arc::new(Asked::default());
    let Some((m, ssh)) = tunnelled_asking(dir.path(), asked.clone()).await else { return };
    let v = m.open(&ConversationId::external("conversation-a-1111").unwrap(), &format!("http://127.0.0.1:{}/", ssh.port), "read the panel", None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    let s = m.session(v["session"].as_str().unwrap()).unwrap();
    let asks: Vec<_> = (0..30)
        .map(|i| {
            let (m, s) = (m.clone(), s.clone());
            tokio::spawn(async move { m.ask_host(&s, &format!("h{i}.example.test"), 443).await })
        })
        .collect();
    until("the questions were not asked", || asked.hosts.load(Ordering::SeqCst) == MAX_PAGE_QUESTIONS && asks.iter().filter(|a| a.is_finished()).count() == 10).await;
    for a in asks {
        if a.is_finished() {
            assert!(!a.await.unwrap());
        } else {
            a.abort();
        }
    }
    until("the questions stayed open", || s.page_questions.load(Ordering::SeqCst) == 0 && s.relay_asks.lock().unwrap().is_empty()).await;
    s.relay_hosts.lock().unwrap().extend((0..MAX_ASKED_HOSTS).map(|i| (format!("a{i}.example.test"), false)));
    assert!(!m.ask_host(&s, "one-more.example.test", 443).await);
    assert_eq!(asked.hosts.load(Ordering::SeqCst), MAX_PAGE_QUESTIONS);
    // A host nobody decided on is refused without a question until a navigation is asked for.
    let public = ["8.8.8.8:443".parse().unwrap()];
    let asks = || matches!(WebManager::relay_verdict(&s, "nobody.example.test", &public, false).0, crate::relay_rule::Verdict::Ask);
    assert!(asks());
    s.relay_undecided.lock().unwrap().insert("nobody.example.test".into(), s.web.navigations_asked());
    assert!(!asks());
    let _ = s.web.reload(&s.current_tab(), Duration::from_secs(10)).await;
    assert!(asks());
    m.end_all("ended_all", "test finished").await;
}
