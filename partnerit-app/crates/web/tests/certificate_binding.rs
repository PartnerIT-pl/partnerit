//! job-ppmv (audit finding F-16e218e47e): a certificate decision made on this library's own connection must not let
//! the browser keep a page that came with another certificate. The test's HTTPS server gives the library's connection
//! one certificate and the browser another, told apart by the GREASE cipher suites (RFC 8701) that Chromium offers and
//! rustls does not: one way a server, or someone on the way to it, can tell the two connections apart.
//!
//! Needs an installed Chromium-family browser (skipped without one); no container. The certificates are made here.

use partnerit_web::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const WAIT: Duration = Duration::from_secs(20);

struct Cert {
    key: Arc<CertifiedKey>,
    fingerprint: String,
}

fn cert(provider: &rustls::crypto::CryptoProvider) -> Cert {
    let kp = rcgen::KeyPair::generate().expect("key");
    let c = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("params").self_signed(&kp).expect("cert");
    let der: CertificateDer<'static> = c.der().clone();
    let key = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()))).expect("signing key");
    Cert { fingerprint: tls::fingerprint_der(&der), key: Arc::new(CertifiedKey::new(vec![der], key)) }
}

/// The checked certificate for every client but a browser while `split` is on; the browser then gets the other.
#[derive(Debug)]
struct Split {
    checked: Arc<CertifiedKey>,
    other: Arc<CertifiedKey>,
    split: Arc<AtomicBool>,
    /// The other certificate for every client that offers http/1.1 alone, as a browser's WebSocket does.
    split_sockets: Arc<AtomicBool>,
    /// The other certificate for every client: the server has changed it.
    changed: Arc<AtomicBool>,
    offers: Offers,
}

/// Of every connection: whether it was the browser's, and the protocols it offered.
type Offers = Arc<Mutex<Vec<(bool, Vec<Vec<u8>>)>>>;

fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

impl ResolvesServerCert for Split {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let browser = hello.cipher_suites().iter().any(|c| grease(u16::from(*c)));
        let offer: Vec<Vec<u8>> = hello.alpn().into_iter().flatten().map(<[u8]>::to_vec).collect();
        let socket = offer == [b"http/1.1".to_vec()];
        self.offers.lock().unwrap().push((browser, offer));
        Some(if self.changed.load(Ordering::SeqCst) || browser && self.split.load(Ordering::SeqCst) || socket && self.split_sockets.load(Ordering::SeqCst) { self.other.clone() } else { self.checked.clone() })
    }
}

/// The first lines of the requests that arrived; each path belongs to one test.
static REQUESTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Starts the server; returns its port.
fn serve(resolver: Split) -> u16 {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No resumption: every connection shows its certificate.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    let config = Arc::new(config);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(conn) = rustls::ServerConnection::new(config) else { return };
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                REQUESTS.lock().unwrap().push(String::from_utf8_lossy(&got).lines().next().unwrap_or_default().to_owned());
                let page = "<!doctype html><title>Bound page</title><h1>Virtual machines</h1><script>if (location.pathname.startsWith('/live')) new WebSocket(`wss://${location.host}/socket${location.pathname}`)</script>";
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
                let _ = tls.write_all(reply.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    port
}

struct Log {
    events: Arc<Mutex<Vec<SessionEvent>>>,
    notify: Arc<Notify>,
}

impl Log {
    fn mark(&self) -> usize {
        self.events.lock().unwrap().len()
    }
    fn since(&self, from: usize) -> Vec<SessionEvent> {
        self.events.lock().unwrap()[from..].to_vec()
    }
    async fn certificate(&self, from: usize, what: &str) -> CertificateQuestion {
        let until = Instant::now() + WAIT;
        loop {
            let n = self.notify.notified();
            if let Some(q) = self.since(from).into_iter().find_map(|e| match e {
                SessionEvent::Certificate(q) => Some(q),
                _ => None,
            }) {
                return q;
            }
            assert!(Instant::now() < until, "no {what}; events: {:?}", self.since(from));
            let _ = tokio::time::timeout(Duration::from_millis(200), n).await;
        }
    }
}

fn questions(events: &[SessionEvent]) -> Vec<CertificateQuestion> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Certificate(q) => Some(q.clone()),
            _ => None,
        })
        .collect()
}

/// A session with a server of two certificates; every new site is allowed.
struct Bound {
    checked: Cert,
    other: Cert,
    split: Arc<AtomicBool>,
    split_sockets: Arc<AtomicBool>,
    changed: Arc<AtomicBool>,
    offers: Offers,
    origin: String,
    ws: WebSession,
    tab: String,
    log: Log,
    _dirs: [tempfile::TempDir; 2],
}

async fn bound() -> Bound {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let (checked, other) = (cert(&provider), cert(&provider));
    assert_ne!(checked.fingerprint, other.fingerprint);
    let split = Arc::new(AtomicBool::new(false));
    let (split_sockets, changed, offers) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Offers::default());
    let port = serve(Split { checked: checked.key.clone(), other: other.key.clone(), split: split.clone(), split_sockets: split_sockets.clone(), changed: changed.clone(), offers: offers.clone() });
    let origin = format!("https://127.0.0.1:{port}");

    let profile_root = tempfile::tempdir().unwrap();
    let downloads = tempfile::tempdir().unwrap();
    let (ws, mut rx) = WebSession::launch(SessionOptions::new(profile_root.path(), downloads.path())).await.expect("the browser starts");
    let tab = ws.first_tab().expect("a first tab");
    let log = Log { events: Arc::new(Mutex::new(Vec::new())), notify: Arc::new(Notify::new()) };
    {
        let (events, notify, ws) = (log.events.clone(), log.notify.clone(), ws.clone());
        tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let SessionEvent::Navigation(n) = &e {
                    if n.question {
                        ws.answer_navigation(n.id, true).unwrap();
                    }
                }
                events.lock().unwrap().push(e);
                notify.notify_waiters();
            }
        });
    }
    Bound { checked, other, split, split_sockets, changed, offers, origin, ws, tab, log, _dirs: [profile_root, downloads] }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_with_another_certificate_than_the_checked_one_is_not_kept() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let Bound { checked, other, split, origin, ws, tab, log, _dirs, .. } = bound().await;
    // The checked certificate is known (as the application's known certificates are decided ahead).
    ws.decide_certificate(&origin, &checked.fingerprint, true);
    let navigate = |path: &str| {
        let (ws, tab, url) = (ws.clone(), tab.clone(), format!("{origin}{path}"));
        tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await })
    };

    // Both connections get the same certificate: the page loads, nobody is asked.
    let m = log.mark();
    let n = navigate("/same").await.unwrap().expect("the navigation");
    assert_eq!(n.title, "Bound page", "{n:?}");
    assert!(questions(&log.since(m)).is_empty(), "{:?}", log.since(m));

    // The browser gets another certificate than the library's connection: the page is not kept, and the person is
    // asked about the certificate the browser received.
    split.store(true, Ordering::SeqCst);
    let m = log.mark();
    let nav = navigate("/split");
    let q = log.certificate(m, "question about the browser's certificate").await;
    assert_eq!((q.origin.as_str(), q.fingerprint.as_deref(), q.error.as_str()), (origin.as_str(), Some(other.fingerprint.as_str()), "ERR_CERT_DIFFERS_FROM_CHECK"));
    let _ = nav.await;
    let until = Instant::now() + WAIT;
    while ws.tabs().iter().find(|t| t.tab == tab).is_some_and(|t| t.url != "about:blank") {
        assert!(Instant::now() < until, "the tab still shows the page: {:?}", ws.tabs());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let s = ws.snapshot(&tab).await.unwrap();
    assert!(!s.text.contains("Virtual machines"), "{}", s.text);
    // Said after the empty page is there (job-grqo).
    while ws.page_without_certificate(&tab).as_deref() != Some(format!("{origin}/split").as_str()) {
        assert!(Instant::now() < until, "{:?}", ws.page_without_certificate(&tab));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // While unanswered, the origin's certificate errors are refused without a question, the known certificate too.
    let m = log.mark();
    let n = navigate("/again").await.unwrap().expect("the navigation");
    assert!(n.error.is_some() && n.title != "Bound page", "{n:?}");
    assert!(questions(&log.since(m)).is_empty(), "{:?}", log.since(m));
    assert_eq!(ws.page_without_certificate(&tab), Some(format!("{origin}/again")));

    // Nobody answers (job-lvkq): no decision, and no weaker block. The next navigation asks again (job-ce2c), and the
    // checked certificate, decided again meanwhile, does not pass either.
    ws.leave_certificate(q.id).unwrap();
    assert_eq!((ws.certificate_blocked(&origin), ws.certificate_decision(&origin, &other.fingerprint)), (true, None));
    ws.decide_certificate(&origin, &checked.fingerprint, true);
    split.store(false, Ordering::SeqCst);
    let m = log.mark();
    let n = navigate("/blocked").await.unwrap().expect("the navigation");
    assert!(n.error.is_some() && n.title != "Bound page" && ws.certificate_blocked(&origin), "{n:?}");
    let q = log.certificate(m, "the same question again").await;
    assert_eq!((q.fingerprint.as_deref(), q.error.as_str()), (Some(other.fingerprint.as_str()), "ERR_CERT_DIFFERS_FROM_CHECK"));
    assert_eq!(questions(&log.since(m)).len(), 1, "{:?}", log.since(m));

    // The person refuses: it stays refused, and nothing is asked any more.
    ws.answer_certificate(q.id, false).unwrap();
    let m = log.mark();
    let n = navigate("/refused").await.unwrap().expect("the navigation");
    assert!(n.error.is_some() && n.title != "Bound page" && ws.certificate_blocked(&origin), "{n:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(questions(&log.since(m)).is_empty(), "{:?}", log.since(m));
    let _ = ws.close().await;
}

/// The person's answer to that question.
#[tokio::test(flavor = "multi_thread")]
async fn accepting_the_browsers_certificate_lifts_the_block() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let Bound { checked, split, origin, ws, tab, log, _dirs, .. } = bound().await;
    let navigate = |path: &str| {
        let (ws, tab, url) = (ws.clone(), tab.clone(), format!("{origin}{path}"));
        tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await })
    };
    ws.decide_certificate(&origin, &checked.fingerprint, true);
    split.store(true, Ordering::SeqCst);
    let nav = navigate("/split");
    let q = log.certificate(0, "question about the browser's certificate").await;
    let _ = nav.await;

    // Accepting the browser's certificate lifts the block. The checked certificate was decided on the library's
    // connection alone, so it is asked again; accepted, the browser's page (with the accepted certificate) stays.
    ws.answer_certificate(q.id, true).unwrap();
    let m = log.mark();
    let nav = navigate("/accepted");
    let q = log.certificate(m, "question about the checked certificate").await;
    assert_eq!((q.fingerprint.as_deref(), q.error.as_str()), (Some(checked.fingerprint.as_str()), "ERR_CERT_AUTHORITY_INVALID"));
    ws.answer_certificate(q.id, true).unwrap();
    let n = nav.await.unwrap().expect("the navigation");
    assert_eq!(n.title, "Bound page", "{n:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(questions(&log.since(m)).len(), 1, "{:?}", log.since(m));
    assert!(ws.tabs().iter().any(|t| t.tab == tab && t.url.ends_with("/accepted")), "{:?}", ws.tabs());
    let _ = ws.close().await;
}

/// job-5jmu: going back to a page whose certificate is refused by then answers at once, not at the time limit.
#[tokio::test(flavor = "multi_thread")]
async fn going_back_to_a_page_with_a_refused_certificate_answers_at_once() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let Bound { checked, other, changed, origin, ws, tab, _dirs, .. } = bound().await;
    ws.decide_certificate(&origin, &checked.fingerprint, true);
    ws.decide_certificate(&origin, &other.fingerprint, false);
    for path in ["/live", "/other"] {
        let n = ws.navigate(&tab, &format!("{origin}{path}"), WAIT).await.expect("the navigation");
        assert_eq!(n.title, "Bound page", "{n:?}");
    }
    // The server changes to the certificate that is refused. The one of the pages shown stays accepted: withdrawn while the
    // session still checks what those pages came with, it empties the tab, as it should, and there is no page to go back from
    // (job-9wea, `session/notice_tests.rs`).
    changed.store(true, Ordering::SeqCst);

    let asked = Instant::now();
    let n = ws.back(&tab, WAIT).await.expect("the navigation");
    assert!(asked.elapsed() < WAIT / 2, "{:?} {n:?}", asked.elapsed());
    assert_eq!(n.refused_certificate.as_deref(), Some(origin.as_str()), "{n:?}");
    let _ = ws.close().await;
}

/// job-owwt: the WebSocket of a page whose certificate was accepted reaches the server, and nobody is asked twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_uses_the_decision_on_its_pages_certificate() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let Bound { checked, origin, ws, tab, log, offers, _dirs, .. } = bound().await;
    let nav = {
        let (ws, tab, url) = (ws.clone(), tab.clone(), format!("{origin}/live"));
        tokio::spawn(async move { ws.navigate(&tab, &url, WAIT).await })
    };
    let q = log.certificate(0, "question about the page's certificate").await;
    assert_eq!(q.fingerprint.as_deref(), Some(checked.fingerprint.as_str()));
    ws.answer_certificate(q.id, true).unwrap();
    assert_eq!(nav.await.unwrap().expect("the navigation").title, "Bound page");
    let until = Instant::now() + WAIT;
    while !REQUESTS.lock().unwrap().iter().any(|r| r.starts_with("GET /socket/live ")) {
        assert!(Instant::now() < until, "the WebSocket did not reach the server: {:?}", log.since(0));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(questions(&log.since(0)).len(), 1, "{:?}", log.since(0));
    // The certificate was read with the same offer as the browser's WebSocket made.
    let offers = offers.lock().unwrap().clone();
    let of_socket = |browser| offers.contains(&(browser, vec![b"http/1.1".to_vec()]));
    assert!(of_socket(true), "{offers:?}");
    // Seldom the browser reports no error for the WebSocket: then nothing was read for it.
    assert!(of_socket(false) || offers.iter().filter(|(browser, _)| !browser).count() == 1, "{offers:?}");
    let _ = ws.close().await;
}

/// Someone on the way who lets the page through and answers its WebSocket with a certificate of their own: the accepted
/// certificate does not pass that one.
#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_with_another_certificate_is_asked_about() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let Bound { checked, other, split_sockets, origin, ws, tab, log, _dirs, .. } = bound().await;
    ws.decide_certificate(&origin, &checked.fingerprint, true);
    split_sockets.store(true, Ordering::SeqCst);
    let n = ws.navigate(&tab, &format!("{origin}/live-split"), WAIT).await.expect("the navigation");
    assert_eq!(n.title, "Bound page", "{n:?}");
    let q = log.certificate(0, "question about the WebSocket's certificate").await;
    assert_eq!((q.origin, q.fingerprint), (origin, Some(other.fingerprint)));
    tokio::time::sleep(Duration::from_millis(500)).await;
    ws.answer_certificate(q.id, false).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!REQUESTS.lock().unwrap().iter().any(|r| r.starts_with("GET /socket/live-split ")), "the WebSocket reached the server");
    let _ = ws.close().await;
}
