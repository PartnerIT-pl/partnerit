//! What is kept of a session whose tunnel ended ([`WebManager::lost`]): who had it, and what happens to it when its name is
//! used again. The SSH layer is a stand-in whose tunnel leads straight to a page server of the test and ends when the test
//! says so. The tests with a session skip without a Chromium-family browser.

use super::super::gate_tests::{page_server, Allow};
use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::person::PersonSessions;

const URL: &str = "http://panel.example.test/";

/// The tunnel's end and the permission to finish its closing, both set by the test.
struct Ssh {
    port: u16,
    end: watch::Sender<bool>,
    may_close: watch::Sender<bool>,
}

struct SshEnd {
    port: u16,
    end: watch::Receiver<bool>,
    may_close: watch::Receiver<bool>,
}

impl Ssh {
    fn tunnel(&self) -> Box<dyn Tunnel> {
        self.end.send_replace(false);
        Box::new(SshEnd { port: self.port, end: self.end.subscribe(), may_close: self.may_close.subscribe() })
    }
}

impl Tunnels for Ssh {
    fn open<'a>(&'a self, _: &'a ConversationId, _: &'a str, _: Option<i64>, _: &'a str, _: u16, _: &'a str) -> crate::tunnel::BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async { Ok(self.tunnel()) })
    }
    fn open_for_person<'a>(&'a self, _: &'a str, _: Option<i64>, _: &'a str, _: u16, _: &'a str, _: &'a Attempt) -> crate::tunnel::BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async { Ok(self.tunnel()) })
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
            let _ = may.wait_for(|m| *m).await;
        })
    }
}

fn manager(dir: &std::path::Path) -> Arc<WebManager> {
    let audit = Arc::new(Writer::open(dir.join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let mut settings = WebSettings::new(dir.join("runtime"), dir.join("known-web-certificates"));
    settings.user_id = Some("user-test".into());
    WebManager::new(audit, Arc::new(Allow), settings)
}

/// A manager with the stand-in SSH layer; `None` without a browser.
async fn tunnelled(dir: &std::path::Path) -> Option<(Arc<WebManager>, Arc<Ssh>)> {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let port = page_server().await.trim_end_matches('/').rsplit(':').next().unwrap().parse().unwrap();
    let ssh = Arc::new(Ssh { port, end: watch::channel(false).0, may_close: watch::channel(true).0 });
    let m = manager(dir);
    assert!(m.set_tunnels(ssh.clone()));
    Some((m, ssh))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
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
    let retry = m.opening("ai-panel", &kube()).expect("listed as being opened");
    ssh.may_close.send_replace(true);
    until("the session did not leave the list", || m.list().is_empty()).await;
    assert_eq!((m.lost(), m.opening_tunnels().len()), (Vec::new(), 1));
    drop(retry);
}

/// A server that counts its connections and answers each with a page.
async fn counting() -> (u16, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port, n) = (l.local_addr().unwrap().port(), Arc::new(AtomicUsize::new(0)));
    let seen = n.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<p>panel</p").await;
            });
        }
    });
    (port, n)
}

/// The proxy of a tunnelled session's browser is no way to this computer's services; one the person opens is reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnelled_page_does_not_reach_this_computers_services() {
    let dir = tempfile::tempdir().unwrap();
    let Some((m, _ssh)) = tunnelled(dir.path()).await else { return };
    let who = ConversationId::external("conversation-tunnel-web").unwrap();
    m.open_through(&who, "http://localhost/", "read the panel", Some("ai-panel"), None, Some(WebThrough::Ssh(via()))).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let s = m.by_name("ai-panel").unwrap();
    let (port, n) = counting().await;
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
