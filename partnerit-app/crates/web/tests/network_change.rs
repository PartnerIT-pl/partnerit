//! job-09fc: Chromium gives up a load whose connection is still being set up when a network interface of its computer gets
//! an address, which every start of a container does (`net::ERR_NETWORK_CHANGED`). The session asks for the page again,
//! at most three times, and never sends a second time what a form sent. The change is a real one: the tests start a
//! container of their own while their HTTPS server holds the browser's connection before the TLS handshake.
//!
//! Needs an installed Chromium-family browser, Docker and one of [`IMAGES`] (made by the tests of `partnerit-ssh` and
//! `partnerit-web-tools`); skipped without them.

use partnerit_web::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const WAIT: Duration = Duration::from_secs(20);
const IMAGES: &[&str] = &["partnerit-web-ssh:test", "partnerit-test-sshd:local"];

fn docker(args: &[&str]) -> bool {
    Command::new("docker").args(args).output().is_ok_and(|o| o.status.success())
}

fn image() -> Option<&'static str> {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let found = IMAGES.iter().find(|i| docker(&["image", "inspect", i])).copied();
    if found.is_none() {
        eprintln!("SKIPPED: no Docker, or none of the images {IMAGES:?}");
    }
    found
}

/// A container that runs until it is dropped; its interface comes up about a second after it starts.
struct Container(String);

impl Container {
    fn start(image: &str) -> Container {
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = format!("partnerit-netchange-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        assert!(docker(&["run", "-d", "--rm", "--name", &name, "--entrypoint", "sleep", image, "60"]), "the container did not start");
        Container(name)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        docker(&["rm", "-f", &self.0]);
    }
}

#[derive(Default)]
struct Server {
    /// While set, a new connection gets no handshake, and stays without one until the browser gives it up.
    hold: AtomicBool,
    held: AtomicUsize,
    /// Those the browser gave up.
    lost: AtomicUsize,
    /// "METHOD /path" of the requests that arrived.
    requests: Mutex<Vec<String>>,
}

impl Server {
    /// From now on connections are held (the browser may open more than one).
    fn hold(&self) {
        self.held.store(0, Ordering::SeqCst);
        self.lost.store(0, Ordering::SeqCst);
        self.hold.store(true, Ordering::SeqCst);
    }

    fn count(&self, request: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|r| *r == request).count()
    }
}

/// Starts the server; its origin and the fingerprint of its certificate.
fn serve(server: Arc<Server>) -> (String, String) {
    let kp = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap().self_signed(&kp).unwrap();
    let der: CertificateDer<'static> = c.der().clone();
    let fingerprint = tls::fingerprint_der(&der);
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (config, server) = (config.clone(), server.clone());
            std::thread::spawn(move || answer(&server, config, s));
        }
    });
    (origin, fingerprint)
}

fn answer(server: &Server, config: Arc<rustls::ServerConfig>, mut s: std::net::TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buf = [0u8; 4096];
    if server.hold.load(Ordering::SeqCst) {
        server.held.fetch_add(1, Ordering::SeqCst);
        while s.read(&mut buf).is_ok_and(|n| n > 0) {}
        server.lost.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let Ok(conn) = rustls::ServerConnection::new(config) else { return };
    let mut tls = rustls::StreamOwned::new(conn, s);
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&got).into_owned();
    let request = head.split(' ').take(2).collect::<Vec<_>>().join(" ");
    let (status, more) = match request.as_str() {
        "POST /see-other" => {
            // The connection for the page it leads to is the one that is lost.
            server.hold();
            ("303 See Other", "Location: /linked\r\n")
        }
        _ => ("200 OK", ""),
    };
    server.requests.lock().unwrap().push(request);
    let page = "<!doctype html><title>Panel</title><h1>Virtual machines</h1><a href=/linked>Link</a>\
        <form method=post action=/post><button>Send</button></form><form method=post action=/see-other><button>Send on</button></form>";
    let reply = format!("HTTP/1.1 {status}\r\n{more}Content-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
    let _ = tls.write_all(reply.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

struct Fx {
    server: Arc<Server>,
    origin: String,
    fingerprint: String,
    ws: WebSession,
    tab: String,
    certificates: mpsc::UnboundedReceiver<CertificateQuestion>,
    /// The path and the cause of every load of the page.
    causes: Arc<Mutex<Vec<(String, Option<String>)>>>,
    image: &'static str,
    _alone: tokio::sync::MutexGuard<'static, ()>,
    _dirs: [tempfile::TempDir; 2],
}

async fn fx() -> Option<Fx> {
    // One test at a time: the containers of another would change the network again, and a load is repeated a few times only.
    static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let alone = ALONE.lock().await;
    let image = image()?;
    let server = Arc::new(Server::default());
    let (origin, fingerprint) = serve(server.clone());
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (ws, mut rx) = WebSession::launch(SessionOptions::new(dirs[0].path(), dirs[1].path())).await.expect("the browser starts");
    let tab = ws.first_tab().expect("a first tab");
    let (tx, certificates) = mpsc::unbounded_channel();
    let answering = ws.clone();
    let causes = Arc::new(Mutex::new(Vec::new()));
    let said = causes.clone();
    tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            if let SessionEvent::Navigation(n) = &e {
                said.lock().unwrap().push((n.url[n.origin.len()..].to_owned(), n.cause.clone()));
            }
            match e {
                SessionEvent::Navigation(n) if n.question => answering.answer_navigation(n.id, true).unwrap(),
                SessionEvent::Certificate(q) => drop(tx.send(q)),
                _ => {}
            }
        }
    });
    Some(Fx { server, origin, fingerprint, ws, tab, certificates, causes, image, _alone: alone, _dirs: dirs })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

impl Fx {
    fn navigate(&self, path: &str, wait: Duration, questions: Duration) -> tokio::task::JoinHandle<Result<Navigated>> {
        let (ws, tab, url) = (self.ws.clone(), self.tab.clone(), format!("{}{path}", self.origin));
        tokio::spawn(async move { ws.navigate_asking(&tab, &url, wait, questions).await })
    }

    /// The page with the forms, with its certificate already decided.
    async fn opened(&self) {
        self.ws.decide_certificate(&self.origin, &self.fingerprint, true);
        let n = self.navigate("/", WAIT, Duration::ZERO).await.unwrap().unwrap();
        assert_eq!((n.title.as_str(), n.error), ("Panel", None));
    }

    async fn click(&self, element: &str) {
        let snap = self.ws.snapshot(&self.tab).await.unwrap().text;
        let line = snap.lines().find(|l| l.contains(element)).unwrap_or_else(|| panic!("no {element} in\n{snap}"));
        let reference = line.rsplit_once("[ref=").unwrap().1.split(']').next().unwrap().to_owned();
        self.ws.click(&reference).await.unwrap();
    }

    /// Waits for a held connection and starts a container; connections made from then on are answered.
    async fn network_changes(&self) -> Container {
        until("the browser did not connect", || self.server.held.load(Ordering::SeqCst) > 0).await;
        self.server.hold.store(false, Ordering::SeqCst);
        let image = self.image;
        tokio::task::spawn_blocking(move || Container::start(image)).await.unwrap()
    }

    /// The network changes `times` times, each time while the browser waits for a held connection, or until `over`. Connections
    /// are held on until the last one is lost. The containers run until the caller drops them: their end is a change too.
    async fn network_changes_during(&self, times: usize, over: impl Fn() -> bool) -> Vec<Container> {
        let (held, lost) = (|| self.server.held.load(Ordering::SeqCst), || self.server.lost.load(Ordering::SeqCst));
        let mut running = Vec::new();
        for _ in 0..times {
            until("the browser did not connect", || held() > lost() || over()).await;
            if over() {
                break;
            }
            let image = self.image;
            running.push(tokio::task::spawn_blocking(move || Container::start(image)).await.unwrap());
            until("the connection was not lost", || held() == lost()).await;
        }
        self.server.hold.store(false, Ordering::SeqCst);
        running
    }

    /// The causes of the loads of `path`, each load that was repeated once more.
    fn causes(&self, path: &str) -> Vec<Option<String>> {
        self.causes.lock().unwrap().iter().filter(|(p, _)| p == path).map(|(_, c)| c.clone()).collect()
    }

    fn url(&self) -> String {
        self.ws.tabs().into_iter().find(|t| t.tab == self.tab).unwrap().url
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_load_lost_to_a_network_change_is_repeated() {
    let Some(fx) = fx().await else { return };
    fx.opened().await;

    // Asked for by a call.
    fx.server.hold();
    let nav = fx.navigate("/called", WAIT, Duration::ZERO);
    let c = fx.network_changes().await;
    let n = nav.await.unwrap().unwrap();
    assert_eq!((n.title.as_str(), n.loaded, n.error), ("Panel", true, None));
    assert_eq!(fx.server.count("GET /called"), 1);
    let causes = fx.causes("/called");
    assert!(causes.len() >= 2 && causes.iter().all(|c| c.as_deref() == Some("api")), "{causes:?}");
    drop(c);

    // Asked for by the page: a link. What reads the page waits for the repeated load.
    fx.server.hold();
    fx.click("link \"Link\"").await;
    let c = fx.network_changes().await;
    // Never the browser's error page, which Chromium shows for a second before it tries again by itself.
    let end = Instant::now() + WAIT;
    while fx.server.count("GET /linked") == 0 {
        assert!(Instant::now() < end, "the page of the link did not come");
        if let Ok(s) = fx.ws.snapshot(&fx.tab).await {
            assert!(!s.text.contains("ERR_NETWORK_CHANGED"), "{}", s.text);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fx.ws.wait_for_load(&fx.tab, WAIT).await.unwrap());
    let s = fx.ws.snapshot(&fx.tab).await.unwrap();
    assert!(s.url.ends_with("/linked") && s.text.contains("Virtual machines"), "{} {}", s.url, s.text);
    // The repeat is still the page's: the record of it does not name the agent.
    let causes = fx.causes("/linked");
    assert!(causes.len() >= 2 && causes.iter().all(|c| c.as_deref() == Some("anchorClick")), "{causes:?}");
    drop(c);

    // The page a form's answer leads to: asked for again without the form.
    fx.click("button \"Send on\"").await;
    until("the form was not sent", || fx.server.count("POST /see-other") == 1).await;
    let c = fx.network_changes().await;
    until("the page after the form did not come", || fx.server.count("GET /linked") == 2).await;
    assert_eq!(fx.server.count("POST /see-other"), 1);
    assert!(fx.ws.wait_for_load(&fx.tab, WAIT).await.unwrap() && fx.url().ends_with("/linked"));
    drop(c);

    // What a form sends is not sent again. The connection that is lost had not carried it yet, but nobody can tell.
    fx.server.hold();
    fx.click("button \"Send\"").await;
    let c = fx.network_changes().await;
    until("the browser did not give the load up", || fx.url().starts_with("chrome-error:") || fx.url().ends_with("/post")).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(fx.server.count("POST /post") + fx.server.count("GET /post"), 0, "{:?}", fx.server.requests.lock().unwrap());
    assert!(!fx.ws.snapshot(&fx.tab).await.unwrap().text.contains("Virtual machines"));
    drop(c);
    let _ = fx.ws.close().await;
}

/// The network changes again during the repeated load: it is repeated again. It is given up after the third repeat.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_load_that_is_lost_too_is_repeated_again() {
    let Some(fx) = fx().await else { return };
    fx.opened().await;
    // Asked for by a call.
    fx.server.hold();
    let nav = fx.navigate("/called", WAIT, Duration::ZERO);
    let c = fx.network_changes_during(2, || nav.is_finished()).await;
    let n = nav.await.unwrap().unwrap();
    assert_eq!((n.title.as_str(), n.loaded, n.error), ("Panel", true, None));
    assert_eq!((fx.server.count("GET /called"), c.len()), (1, 2));
    // Back leaves the page: the history has an entry for each load that was lost, and they are passed over.
    fx.ws.back(&fx.tab, WAIT).await.unwrap();
    until("Back did not leave the page", || fx.url() == format!("{}/", fx.origin)).await;
    assert_eq!(fx.server.count("GET /called"), 1);
    drop(c);

    // Asked for by the page. The snapshot waits for the page through both repeats.
    fx.server.hold();
    fx.click("link \"Link\"").await;
    let c = fx.network_changes_during(2, || false).await;
    let s = fx.ws.snapshot(&fx.tab).await.unwrap();
    assert!(s.url.ends_with("/linked") && s.text.contains("Virtual machines"), "{} {}", s.url, s.text);
    assert_eq!(fx.server.count("GET /linked"), 1);
    drop(c);

    // A network that goes on changing: the call says what happened, and nothing is asked for later.
    fx.server.hold();
    let nav = fx.navigate("/never", Duration::from_secs(60), Duration::ZERO);
    let c = fx.network_changes_during(10, || nav.is_finished()).await;
    let n = nav.await.unwrap().unwrap();
    assert!(n.error.as_deref().is_some_and(|e| e.contains("ERR_NETWORK_CHANGED")), "{:?}", n.error);
    assert!(c.len() <= 4, "one load and three repeats: {}", c.len());
    drop(c);
    let _ = fx.ws.close().await;
}

/// The connection the browser makes after the person accepted a certificate is lost: the answer counts for the repeated load,
/// and nobody is asked again.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_certificate_counts_for_the_repeated_load() {
    let Some(mut fx) = fx().await else { return };
    let nav = fx.navigate("/", WAIT, WAIT);
    let q = tokio::time::timeout(WAIT, fx.certificates.recv()).await.expect("a question").unwrap();
    assert_eq!((q.origin.as_str(), q.fingerprint.as_deref()), (fx.origin.as_str(), Some(fx.fingerprint.as_str())));
    fx.server.hold();
    fx.ws.answer_certificate(q.id, true).unwrap();
    let c = fx.network_changes().await;
    let n = nav.await.unwrap().unwrap();
    assert_eq!((n.title.as_str(), n.loaded, n.error), ("Panel", true, None));
    assert!(fx.certificates.try_recv().is_err(), "asked again");
    drop(c);
    let _ = fx.ws.close().await;
}

/// The network changes, more than once, while the question about the certificate is open: the load waits on, there is one
/// question, and its answer is for the page that is asked for then.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_outlives_network_changes() {
    let Some(mut fx) = fx().await else { return };
    let nav = fx.navigate("/", WAIT, WAIT);
    let q = tokio::time::timeout(WAIT, fx.certificates.recv()).await.expect("a question").unwrap();
    for _ in 0..3 {
        let image = fx.image;
        let c = tokio::task::spawn_blocking(move || Container::start(image)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!nav.is_finished(), "the load ended before the answer: {:?}", nav.await);
        tokio::task::spawn_blocking(move || drop(c)).await.unwrap();
    }
    fx.ws.answer_certificate(q.id, true).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert_eq!((n.title.as_str(), n.loaded, n.error), ("Panel", true, None));
    assert!(fx.certificates.try_recv().is_err(), "asked again");
    let _ = fx.ws.close().await;
}

/// The time a person takes to answer is not the page's: after a late answer the call still gives the page (job-xbb4).
#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_still_gives_the_page() {
    let Some(mut fx) = fx().await else { return };
    let short = Duration::from_secs(2);
    let nav = fx.navigate("/", short, WAIT);
    let q = tokio::time::timeout(WAIT, fx.certificates.recv()).await.expect("a question").unwrap();
    tokio::time::sleep(short + Duration::from_secs(2)).await;
    assert!(!nav.is_finished(), "the call waits for the answer");
    fx.ws.answer_certificate(q.id, true).unwrap();
    let n = nav.await.unwrap().unwrap();
    assert_eq!((n.title.as_str(), n.loaded, n.error), ("Panel", true, None));
    // A server that does not answer has only the page's time.
    fx.server.hold();
    let at = Instant::now();
    match fx.navigate("/", short, WAIT).await.unwrap() {
        Err(WebError::NavigationPending(_)) => {}
        // Containers of other programs may have changed the network each time.
        Ok(n) if n.error.as_deref().is_some_and(|e| e.contains("ERR_NETWORK_CHANGED")) => {}
        r => panic!("{r:?}"),
    }
    assert!(at.elapsed() < short + Duration::from_secs(2), "{:?}", at.elapsed());
    let _ = fx.ws.close().await;
}
