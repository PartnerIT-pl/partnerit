//! job-4x8t: which order of the browser's events shows the notice about a page the tab did not get
//! ([`WebSession::page_without_certificate`]). The browser is a script here, so that the order is exact: every step waits for
//! the command with which the session answers it, never for time.

use super::*;
use crate::window_channel::WindowChannel;

const TAB: &str = "TAB";
const SHOWN: &str = "http://pages.test/shown";
/// Nobody listens there: its certificate cannot be read, so the question carries none.
const PANEL: &str = "https://127.0.0.1:1/";

struct Scripted {
    ws: WebSession,
    questions: mpsc::Receiver<SessionEvent>,
    channel: Arc<WindowChannel>,
    generation: u64,
    commands: mpsc::UnboundedReceiver<Value>,
    steps: u32,
    /// The commands the test answers itself ([`Scripted::answer`]).
    held: Arc<Mutex<Vec<&'static str>>>,
    _dir: tempfile::TempDir,
}

impl Scripted {
    async fn new() -> Scripted {
        let (channel, records) = WindowChannel::new();
        let (generation, mut out) = channel.attach().unwrap();
        let (tx, commands) = mpsc::unbounded_channel();
        let browser = channel.clone();
        let held = Arc::new(Mutex::new(Vec::new()));
        let by_test = held.clone();
        tokio::spawn(async move {
            while let Some(r) = out.recv().await {
                let v: Value = serde_json::from_slice(r.strip_suffix(b"\0").unwrap()).unwrap();
                if v["method"] == "Target.setAutoAttach" && v.get("sessionId").is_none() {
                    let e = json!({"method": "Target.attachedToTarget", "params": {"sessionId": "S", "waitingForDebugger": true, "targetInfo": {"targetId": TAB, "type": "page", "url": "about:blank", "title": ""}}});
                    browser.deliver(generation, e.to_string().into_bytes()).await;
                }
                if !by_test.lock().unwrap().iter().any(|m| v["method"] == *m) {
                    browser.deliver(generation, json!({"id": v["id"], "result": {}}).to_string().into_bytes()).await;
                }
                let _ = tx.send(v);
            }
        });
        let exe = crate::BrowserExe { path: "scripted".into(), kind: crate::BrowserKind::Other };
        let (browser, events) = Browser::in_window(channel.clone(), records, exe, Duration::from_secs(10)).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (ws, questions) = WebSession::start(browser, events, SessionOptions::new(dir.path(), dir.path())).await.unwrap();
        for url in [SHOWN, PANEL] {
            ws.decide_origin(&origin_of(url).unwrap(), true);
        }
        Scripted { ws, questions, channel, generation, commands, steps: 0, held, _dir: dir }
    }

    async fn event(&self, session: Option<&str>, method: &str, params: Value) {
        let mut e = json!({"method": method, "params": params});
        if let Some(s) = session {
            e["sessionId"] = json!(s);
        }
        assert!(self.channel.deliver(self.generation, e.to_string().into_bytes()).await);
    }

    /// The session's next command `method` about `value`.
    async fn command(&mut self, method: &str, key: &str, value: Value) -> Value {
        let wanted = async {
            loop {
                let c = self.commands.recv().await.expect("the session goes on");
                if c["method"] == method && c["params"][key] == value {
                    return c;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), wanted).await.unwrap_or_else(|_| panic!("no {method} {value}"))
    }

    async fn answer(&self, command: &Value, result: Value) {
        assert!(self.channel.deliver(self.generation, json!({"id": command["id"], "result": result}).to_string().into_bytes()).await);
    }

    /// The root frame loads nothing any more: what it began last ended, with or without a document.
    async fn stops(&mut self) {
        self.event(Some("S"), "Page.frameStoppedLoading", json!({"frameId": TAB})).await;
        self.handled().await;
    }

    /// Every event before this has been handled: a request of a session that is no tab's is refused after them.
    async fn handled(&mut self) {
        self.steps += 1;
        let id = format!("nobody-{}", self.steps);
        self.event(Some("NOBODY"), "Fetch.requestPaused", json!({"requestId": id, "frameId": "F", "request": {"url": SHOWN, "method": "GET"}})).await;
        self.command("Fetch.failRequest", "requestId", json!(id)).await;
    }

    async fn begins(&self, loader: &str, url: &str) {
        self.event(Some("S"), "Page.frameStartedNavigating", json!({"frameId": TAB, "loaderId": loader, "navigationType": "differentDocument", "url": url})).await;
    }

    /// This library is asked for the page, and the browser begins to load it.
    async fn asked(&self, loader: &str, url: &str) {
        self.ws.mark_api_nav(TAB, url);
        self.ws.clear_refusal(TAB);
        self.begins(loader, url).await;
    }

    async fn requests(&mut self, loader: &str, url: &str) {
        self.event(Some("S"), "Fetch.requestPaused", json!({"requestId": loader, "frameId": TAB, "request": {"url": url, "method": "GET"}})).await;
        self.command("Fetch.continueRequest", "requestId", json!(loader)).await;
    }

    async fn commits(&mut self, loader: &str, url: &str) {
        self.event(Some("S"), "Page.frameNavigated", json!({"frame": {"id": TAB, "loaderId": loader, "url": url}, "type": "Navigation"})).await;
        self.handled().await;
        assert_eq!(self.ws.inner.st().tabs[TAB].loader, loader);
    }

    /// The browser reports a certificate error of the panel, and the session asks about it: the question.
    async fn certificate_error(&mut self, event: i64) -> u64 {
        self.event(None, "Security.certificateError", json!({"eventId": event, "errorType": "ERR_CERT_AUTHORITY_INVALID", "requestURL": PANEL})).await;
        loop {
            if let SessionEvent::Certificate(q) = self.questions.recv().await.expect("the session goes on") {
                return q.id;
            }
        }
    }

    async fn refused(&mut self, event: i64, question: u64) {
        self.ws.answer_certificate(question, false).unwrap();
        let c = self.command("Security.handleCertificateError", "eventId", json!(event)).await;
        assert_eq!(c["params"]["action"], "cancel", "never accepted");
    }

    async fn certificate_refused(&mut self, event: i64) {
        let q = self.certificate_error(event).await;
        self.refused(event, q).await;
    }

    fn notice(&self) -> Option<String> {
        self.ws.page_without_certificate(TAB)
    }
}

/// The order of Chromium 159 that left the notice over a page that had loaded: the page before begins to leave for the panel
/// while the page asked for is about to come, and its request is held only after that page has come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_navigation_of_the_page_left_behind_shows_no_notice_over_the_new_page() {
    let mut b = Scripted::new().await;
    b.asked("NEW", SHOWN).await;
    b.requests("NEW", SHOWN).await;
    b.begins("OLD", PANEL).await;
    b.commits("NEW", SHOWN).await;
    b.requests("OLD", PANEL).await;
    b.certificate_refused(1).await;
    assert_eq!(b.notice(), None, "the certificate error of the page left behind");
    b.certificate_refused(2).await;
    assert_eq!(b.notice(), None, "what the new page asks for in the background");
}

/// As above, after the library was asked for a place within the panel's page: that is over, and the page's own navigation to
/// the same site is not taken for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_within_the_page_asked_for_before_changes_nothing() {
    let mut b = Scripted::new().await;
    b.ws.mark_api_nav(TAB, &format!("{PANEL}#place"));
    b.event(Some("S"), "Page.frameStartedNavigating", json!({"frameId": TAB, "loaderId": "PLACE", "navigationType": "sameDocument", "url": format!("{PANEL}#place")})).await;
    b.begins("NEW", SHOWN).await;
    b.requests("NEW", SHOWN).await;
    b.begins("OLD", PANEL).await;
    b.commits("NEW", SHOWN).await;
    b.requests("OLD", PANEL).await;
    b.certificate_refused(1).await;
    assert_eq!(b.notice(), None);
}

/// The same navigation with its request held before the new page came, and the certificate refused after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_that_comes_after_the_new_page_shows_no_notice() {
    let mut b = Scripted::new().await;
    b.asked("NEW", SHOWN).await;
    b.requests("NEW", SHOWN).await;
    b.begins("OLD", PANEL).await;
    b.requests("OLD", PANEL).await;
    let q = b.certificate_error(1).await;
    b.commits("NEW", SHOWN).await;
    b.refused(1, q).await;
    assert_eq!(b.notice(), None);
}

/// A navigation that is asked for while another page is about to come is the current one: its refusal shows, before and after
/// that page comes, and the page does not take the notice away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_refusal_of_a_navigation_asked_for_shows_although_a_page_came_meanwhile() {
    // What happened when the page before came: the navigation began, its request was held, its certificate refused.
    for before in 1..=3 {
        let mut b = Scripted::new().await;
        b.begins("FIRST", SHOWN).await;
        b.requests("FIRST", SHOWN).await;
        b.asked("PANEL", PANEL).await;
        for step in 1..=3 {
            if step == 2 {
                b.requests("PANEL", PANEL).await;
            } else if step == 3 {
                b.certificate_refused(1).await;
            }
            if step == before {
                b.commits("FIRST", SHOWN).await;
            }
        }
        assert_eq!(b.notice().as_deref(), Some(PANEL), "{before}");
        // The next page takes it away.
        b.asked("NEXT", SHOWN).await;
        b.requests("NEXT", SHOWN).await;
        b.commits("NEXT", SHOWN).await;
        b.certificate_refused(2).await;
        assert_eq!(b.notice(), None, "{before}");
    }
}

/// The page shown leaves for the panel itself: the tab does not get it, and the notice says so. What still comes of the page
/// before does not take it away, nor does it change whose notice it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_request_does_not_take_a_newer_notice_away() {
    let mut b = Scripted::new().await;
    b.asked("NEW", SHOWN).await;
    b.requests("NEW", SHOWN).await;
    b.begins("OLD", "https://127.0.0.1:1/old").await;
    b.commits("NEW", SHOWN).await;
    b.begins("OWN", PANEL).await;
    b.requests("OWN", PANEL).await;
    b.certificate_refused(1).await;
    assert_eq!(b.notice().as_deref(), Some(PANEL));
    b.requests("OLD", "https://127.0.0.1:1/old").await;
    assert_eq!(b.notice().as_deref(), Some(PANEL));
    b.certificate_refused(2).await;
    assert_eq!(b.notice().as_deref(), Some(PANEL));
}

/// A browser that does not say when a navigation begins: every request counts as the current one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_beginning_a_refusal_still_shows() {
    let mut b = Scripted::new().await;
    b.requests("PANEL", PANEL).await;
    b.certificate_refused(1).await;
    assert_eq!(b.notice().as_deref(), Some(PANEL));
    b.requests("NEW", SHOWN).await;
    b.commits("NEW", SHOWN).await;
    assert_eq!(b.notice(), None);
}

/// job-9fu2: a navigation that ended without a document (a download, an answer 204, one that was stopped) waits for none any
/// more. What the page asks for later in the background is none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_navigation_that_brought_no_document_awaits_none() {
    for asked in [true, false] {
        let mut b = Scripted::new().await;
        b.asked("PAGE", PANEL).await;
        b.requests("PAGE", PANEL).await;
        b.commits("PAGE", PANEL).await;
        b.stops().await;
        let file = format!("{PANEL}file");
        if asked {
            b.asked("FILE", &file).await;
        } else {
            b.begins("FILE", &file).await;
        }
        b.requests("FILE", &file).await;
        b.stops().await;
        b.certificate_refused(1).await;
        assert_eq!(b.notice(), None, "asked for: {asked}");
        // The next one that is refused shows, and its own end does not take the notice away.
        b.begins("OWN", PANEL).await;
        b.requests("OWN", PANEL).await;
        b.certificate_refused(2).await;
        b.stops().await;
        assert_eq!(b.notice().as_deref(), Some(PANEL), "asked for: {asked}");
    }
}

/// A frame of the page that has loaded is not the tab's navigation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_has_loaded_ends_nothing() {
    let mut b = Scripted::new().await;
    b.asked("PANEL", PANEL).await;
    b.requests("PANEL", PANEL).await;
    b.event(Some("S"), "Page.frameStoppedLoading", json!({"frameId": "FRAME"})).await;
    b.handled().await;
    b.certificate_refused(1).await;
    assert_eq!(b.notice().as_deref(), Some(PANEL));
}

/// job-9fu2: a navigation the browser refused to begin was asked for, but the page's own one to the same site later was not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_navigation_that_never_began_lends_its_place_to_no_other() {
    for answer in [json!({"errorText": "net::ERR_ABORTED"}), json!({"errorText": "net::ERR_ABORTED", "loaderId": "NEVER"})] {
        let mut b = Scripted::new().await;
        b.held.lock().unwrap().push("Page.navigate");
        let ws = b.ws.clone();
        let call = tokio::spawn(async move { ws.navigate(TAB, PANEL, Duration::from_secs(20)).await });
        let c = b.command("Page.navigate", "url", json!(PANEL)).await;
        b.answer(&c, answer.clone()).await;
        let _ = call.await.unwrap();
        b.begins("NEW", SHOWN).await;
        b.requests("NEW", SHOWN).await;
        b.begins("OLD", PANEL).await;
        b.commits("NEW", SHOWN).await;
        b.requests("OLD", PANEL).await;
        b.certificate_refused(1).await;
        assert_eq!(b.notice(), None, "{answer}");
    }
}

/// The browser writes the address in its own way, and may answer before or after its event is handled: the loader it names is
/// the navigation that was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_navigation_asked_for_is_known_by_its_loader() {
    for begun_first in [true, false] {
        let mut b = Scripted::new().await;
        b.begins("FIRST", SHOWN).await;
        b.requests("FIRST", SHOWN).await;
        let n = b.ws.mark_api_nav(TAB, "http://127.0.0.1:1/");
        if begun_first {
            b.begins("PANEL", PANEL).await;
            b.handled().await;
        }
        b.ws.asked_loader(TAB, n, Some("PANEL"));
        if !begun_first {
            b.begins("PANEL", PANEL).await;
        }
        b.commits("FIRST", SHOWN).await;
        b.requests("PANEL", PANEL).await;
        b.certificate_refused(1).await;
        assert_eq!(b.notice().as_deref(), Some(PANEL), "{begun_first}");
        assert!(b.ws.inner.st().tabs[TAB].asking_for.is_none());
    }
}

/// job-9wea: an acceptance withdrawn while the certificate of a page that has come is still being checked counts for that
/// page: the tab is emptied, and the person is asked. Nobody accepts the certificate the page came with any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acceptance_withdrawn_during_the_check_empties_the_tab() {
    use base64::Engine;
    let mut b = Scripted::new().await;
    let der = b"FAKE certificate bytes";
    let (origin, fingerprint) = (origin_of(PANEL).unwrap(), crate::tls::fingerprint_der(der));
    b.ws.decide_certificate(&origin, &fingerprint, true);
    b.asked("PANEL", PANEL).await;
    b.requests("PANEL", PANEL).await;
    b.commits("PANEL", PANEL).await;
    b.held.lock().unwrap().push("Page.getNavigationHistory");
    let leaf = base64::engine::general_purpose::STANDARD.encode(der);
    let state = json!({"certificateSecurityState": {"certificate": [leaf], "certificateNetworkError": "net::ERR_CERT_AUTHORITY_INVALID"}});
    b.event(Some("S"), "Security.visibleSecurityStateChanged", json!({"visibleSecurityState": state})).await;
    let check = b.command("Page.getNavigationHistory", "none", Value::Null).await;
    b.ws.decide_certificate(&origin, &fingerprint, false);
    b.answer(&check, json!({"currentIndex": 0, "entries": [{"id": 1, "url": PANEL}]})).await;
    b.command("Page.navigate", "url", json!("about:blank")).await;
    loop {
        if let SessionEvent::Certificate(q) = b.questions.recv().await.expect("the session goes on") {
            assert_eq!((q.error.as_str(), q.fingerprint), (CERT_DIFFERS_FROM_CHECK, Some(fingerprint)));
            break;
        }
    }
    assert!(b.ws.certificate_blocked(&origin));
}
