use super::*;
use crate::links::Links;
use std::sync::atomic::AtomicUsize;

/// `req_cnf` of a key that does not exist.
const REQ_CNF: &str = "eyJraWQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0";

type Log = Arc<Mutex<Vec<(String, Value)>>>;

fn sink() -> (Emit, Log) {
    let log: Log = Arc::default();
    let l = log.clone();
    (Arc::new(move |e: &str, p: Value| lock(&l).push((e.to_string(), p))), log)
}

fn states(log: &Log) -> Vec<String> {
    lock(log).iter().filter(|(e, _)| e == EVENT).map(|(_, p)| format!("{} {} {}", p["core"].as_str().unwrap(), p["id"], p["state"].as_str().unwrap())).collect()
}

fn asked(id: u64) -> Value {
    json!({ "id": id, "kind": KIND, "device_name": "srv01", "account": "tester@example.test", "target": "192.0.2.20:3389", "opened_by": "user", "req_cnf": REQ_CNF, "answerWithinMs": 300_000 })
}

fn question(id: u64) -> Question {
    Question::read("local", &asked(id)).unwrap()
}

#[derive(Clone, Default)]
struct FakeView {
    front: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl FakeView {
    fn counts(&self) -> (usize, usize) {
        (self.front.load(Ordering::SeqCst), self.closed.load(Ordering::SeqCst))
    }
}

impl View for FakeView {
    fn to_front(&self) {
        self.front.fetch_add(1, Ordering::SeqCst);
    }
    fn close(&self) {
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

fn open(views: &Arc<EntraViews>, q: &Question) -> (u64, FakeView) {
    let generation = views.begin(q, None, |_| false).unwrap().expect("a new view");
    let view = FakeView::default();
    views.opened(generation, Box::new(view.clone()));
    (generation, view)
}

async fn until(what: &str, ok: impl Fn() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn there_is_one_view_and_the_same_question_brings_it_to_the_front() {
    let (emit, log) = sink();
    let views = EntraViews::new(emit);
    let (generation, view) = open(&views, &question(1));
    assert_eq!(views.begin(&question(1), None, |_| false).unwrap(), None);
    assert_eq!(view.counts(), (1, 0));
    assert_eq!(views.begin(&question(2), None, |_| false).unwrap_err().code, "entra_view_busy");
    views.cancel("other core", 1);
    views.cancel("local", 2);
    assert_eq!(view.counts(), (1, 0), "a cancel names its question");
    views.cancel("local", 1);
    assert_eq!(view.counts(), (1, 1));
    // The window's own end comes after it, and changes nothing.
    views.window_gone(generation);
    // The person closes the next one; a window made for a sign-in that ended meanwhile goes again.
    let (generation, _) = open(&views, &question(2));
    views.window_gone(generation);
    let late = views.begin(&question(3), None, |_| false).unwrap().unwrap();
    views.cancel("local", 3);
    let view = FakeView::default();
    views.opened(late, Box::new(view.clone()));
    assert_eq!(view.counts(), (0, 1));
    assert_eq!(states(&log), ["local 1 open", "local 1 closed", "local 2 open", "local 2 closed", "local 3 closed"]);
}

#[test]
fn the_view_closes_with_its_question_and_only_with_it() {
    let (emit, log) = sink();
    let prompts = RdpPrompts::new(emit.clone());
    let views = EntraViews::new(emit);
    views.follow(&prompts);
    let list = |qs: Vec<Value>| json!({ "questions": qs });
    for (how, gone) in [("answered or expired", 0), ("the link was lost", 1), ("the core was started again", 2)] {
        prompts.core_event("local", &list(vec![asked(1), asked(2)]));
        let (_, view) = open(&views, &question(1));
        prompts.core_event("local", &list(vec![asked(1)]));
        prompts.core_event("other", &list(vec![]));
        // A page that starts, or another window, reads the list again.
        prompts.pending("local", prompts.asking("local"), Ok(list(vec![asked(1)]))).unwrap();
        assert_eq!(view.counts().1, 0, "{how}");
        match gone {
            0 => prompts.core_event("local", &list(vec![asked(2)])),
            1 => prompts.forget_core("local"),
            _ => {
                let mut another = asked(1);
                another["req_cnf"] = json!("another key");
                prompts.core_event("local", &list(vec![another]));
            }
        }
        assert_eq!(view.counts().1, 1, "{how}");
        assert_eq!(states(&log).last().unwrap(), "local 1 closed", "{how}");
    }
}

#[test]
fn only_a_question_for_a_sign_in_is_taken() {
    let code = |q: Value| Question::read("local", &q).unwrap_err().code;
    assert_eq!(code(json!({ "id": 1, "kind": "password", "device_name": "srv01" })), "prompt_answer_kind");
    let mut bad = asked(1);
    bad["device_name"] = json!("127.0.0.1");
    assert_eq!(code(bad), "entra_view_failed");
}

#[test]
fn the_title_names_the_computer_and_whose_host_is_shown() {
    use partnerit_i18n::Locale;
    let device = Device::parse("srv01").unwrap();
    let at = |u: &str| title(Locale::En, &device, &Url::parse(u).unwrap());
    let t = at("https://login.microsoftonline.com/common/oauth2/nativeclient?code=FAKE&state=FAKE");
    assert!(t.contains("srv01") && t.contains("login.microsoftonline.com") && !t.contains("FAKE") && !t.contains('?'), "{t}");
    assert!(at(&format!("https://login.microsoftonline.com.{}.evil.example/", "a".repeat(60))).contains(".evil.example"), "the end of a long host stays");
    assert_ne!(t, title(Locale::Pl, &device, &Url::parse("https://login.microsoftonline.com/").unwrap()));
}

fn sign_in(port: u16) -> SignIn {
    SignIn::new(&Client::at_loopback(port), &Device::parse("srv01").unwrap(), "tester@example.test", REQ_CNF).unwrap()
}

#[tokio::test]
async fn the_redirect_closes_the_view_and_the_answer_is_sent_once() {
    let (emit, log) = sink();
    let views = EntraViews::new(emit);
    let s = sign_in(fake_authority::start(fake_authority::Page::Post));
    let redirect = Url::parse(&fake_authority::browse(s.url())).unwrap();
    let slot = Mutex::new(Some(s));
    let (generation, view) = open(&views, &question(1));
    assert!(judge(&slot, &Url::parse("https://login.example.test/adfs").unwrap(), |_, _| panic!("no redirect")));
    assert!(!judge(&slot, &Url::parse("http://login.example.test/").unwrap(), |_, _| panic!("no redirect")));
    let sent: Arc<Mutex<Vec<Secret>>> = Arc::default();
    let out = sent.clone();
    let mut handed = None;
    assert!(!judge(&slot, &redirect, |s, code| handed = Some((s, code))), "the redirect is never loaded");
    assert!(!judge(&slot, &redirect, |_, _| panic!("a second redirect")));
    let (s, code) = handed.unwrap();
    views.redirected(generation, s, code, move |v| async move {
        lock(&out).push(v);
        Err(PageError::new("core_not_linked"))
    });
    assert_eq!(view.counts(), (0, 1));
    views.window_gone(generation);
    assert_eq!(states(&log), ["local 1 open", "local 1 finishing"], "the window's end does not stop the sign-in");
    // The answer did not reach the core: the person can try again.
    until("the end", || states(&log).len() == 3).await;
    assert_eq!(states(&log)[2], "local 1 closed");
    let value = lock(&sent).pop().unwrap();
    assert!(value.expose().contains(fake_authority::TOKEN) && matches!(EntraAnswer::from_value(&value), Some(EntraAnswer::SignedIn(_))));
    let told = format!("{:?}", lock(&log));
    assert!(!told.contains(fake_authority::TOKEN) && !told.contains(fake_authority::CODE));
}

#[tokio::test]
async fn a_failure_is_an_answer_too_and_a_cancel_stops_the_exchange() {
    let (emit, log) = sink();
    let views = EntraViews::new(emit);
    let (generation, _) = open(&views, &question(1));
    let sent: Arc<Mutex<Vec<Secret>>> = Arc::default();
    let send = |out: Arc<Mutex<Vec<Secret>>>| {
        move |v| async move {
            lock(&out).push(v);
            Ok(())
        }
    };
    views.redirected(generation, sign_in(fake_authority::start(fake_authority::Page::Post)), Err(EntraError::Declined), send(sent.clone()));
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::Failed(EntraError::Declined))));
    // Answered: it waits for the question to go, and nothing else can begin.
    assert_eq!(views.begin(&question(2), None, |_| false).unwrap_err().code, "entra_view_busy");
    views.cancel("local", 1);

    // An authority that takes the connection and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (generation, _) = open(&views, &question(2));
    views.redirected(generation, sign_in(silent.local_addr().unwrap().port()), Ok(Secret::new(fake_authority::CODE)), send(sent.clone()));
    views.cancel("local", 2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(lock(&sent).len(), 1, "nothing is sent after a cancel");
    assert_eq!(states(&log), ["local 1 open", "local 1 finishing", "local 1 closed", "local 2 open", "local 2 finishing", "local 2 closed"]);
}

/// The question 1 on the list of the core "local", and the sign-ins that follow it.
fn followed() -> (Arc<EntraViews>, Arc<RdpPrompts>, Log) {
    let (emit, log) = sink();
    let prompts = RdpPrompts::new(emit.clone());
    let views = EntraViews::new(emit);
    views.follow(&prompts);
    prompts.core_event("local", &json!({ "questions": [asked(1)] }));
    (views, prompts, log)
}

/// The browser opens Microsoft's address itself, as when the first page cannot be served.
fn no_page(_: &str) -> Option<Page> {
    None
}

fn no_answer(_: Secret) -> std::future::Ready<Result<(), PageError>> {
    panic!("nothing is sent")
}

fn paste(views: &Arc<EntraViews>, id: u64, text: &str) -> String {
    views.pasted("local", id, &Secret::new(text), no_answer).unwrap_err().code
}

#[tokio::test]
async fn a_pasted_address_ends_the_sign_in_in_the_browser() {
    let (views, prompts, log) = followed();
    let port = fake_authority::start(fake_authority::Page::Stays);
    let mut opened = Vec::new();
    let mut start = |s: SignIn| views.sign_in_in_browser(&prompts, &question(1), s, false, "main", no_page, |url| { opened.push(url.to_string()); true });
    start(sign_in(port)).unwrap();
    // The same page again, not a new sign-in: what the person did in the first one counts.
    start(sign_in(port)).unwrap();
    assert_eq!(opened[0], opened[1]);
    assert_eq!(views.address("local", 1).unwrap(), opened[0]);
    assert_eq!(views.address("local", 2).unwrap_err().code, "entra_browser_not_waiting");
    assert_eq!(views.begin(&question(2), None, |_| false).unwrap_err().code, "entra_browser_busy");

    let end = fake_authority::browse(&opened[0]);
    let earlier = sign_in(port);
    for (text, code) in [
        ("", "entra_paste_not_the_address"),
        ("a text from somewhere", "entra_paste_not_the_address"),
        (&opened[0], "entra_paste_not_the_address"),
        (&end.replace("127.0.0.1", "127.0.0.1.evil.example"), "entra_paste_not_the_address"),
        (&fake_authority::browse(earlier.url()), "entra_paste_other_sign_in"),
        (end.split('?').next().unwrap(), "entra_paste_incomplete"),
    ] {
        assert_eq!(paste(&views, 1, text), code, "{text}");
    }
    assert_eq!(paste(&views, 2, &end), "entra_browser_not_waiting", "the address of another question");
    assert_eq!(states(&log), ["local 1 browser", "local 1 browser"], "it still waits");

    // `browse` of the earlier sign-in gave the fake its challenge; the exchange is of this one.
    let end = fake_authority::browse(&opened[0]);
    let sent: Arc<Mutex<Vec<Secret>>> = Arc::default();
    let out = sent.clone();
    views.pasted("local", 1, &Secret::new(format!(" \n{end}\r\n")), move |v| async move { lock(&out).push(v); Ok(()) }).unwrap();
    assert_eq!(paste(&views, 1, &end), "entra_browser_not_waiting", "an address is taken once");
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::SignedIn(_))));
    prompts.core_event("local", &json!({ "questions": [] }));
    assert_eq!(states(&log)[2..], ["local 1 finishing", "local 1 closed"]);
    let told = format!("{:?}", lock(&log));
    assert!(!told.contains(fake_authority::TOKEN) && !told.contains(fake_authority::CODE));
}

#[tokio::test]
async fn an_address_with_microsoft_s_error_is_that_error() {
    let (views, prompts, log) = followed();
    views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |_| true).unwrap();
    let page = Url::parse(&views.address("local", 1).unwrap()).unwrap();
    let state = page.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
    let sent: Arc<Mutex<Vec<Secret>>> = Arc::default();
    let out = sent.clone();
    let end = Secret::new(format!("http://127.0.0.1:1/common/oauth2/nativeclient?error=access_denied&state={state}"));
    views.pasted("local", 1, &end, move |v| async move { lock(&out).push(v); Ok(()) }).unwrap();
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::Failed(EntraError::Declined))));
    assert_eq!(states(&log), ["local 1 browser", "local 1 finishing"]);
}

#[test]
fn a_question_has_one_way_at_a_time_and_a_cancel_ends_either() {
    let (views, prompts, log) = followed();
    let (_, view) = open(&views, &question(1));
    // No browser could be started: the sign-in waits all the same, for an address opened by hand.
    assert_eq!(views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |_| false).unwrap_err().code, "entra_browser_failed");
    assert_eq!(view.counts(), (0, 1), "the view goes");
    let first = views.address("local", 1).unwrap();
    // Back to the view, and to the browser again: what was opened first counts no more.
    let (generation, view) = open(&views, &question(1));
    assert_eq!(views.address("local", 1).unwrap_err().code, "entra_browser_not_waiting");
    views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |url| url != first).unwrap();
    views.window_gone(generation);
    assert_eq!(view.counts().1, 1);
    assert_eq!(states(&log), ["local 1 open", "local 1 browser", "local 1 open", "local 1 browser"], "no `closed` between the two");
    views.cancel("local", 1);
    assert_eq!(paste(&views, 1, &first), "entra_browser_not_waiting");
    // The end of the question; and a question that is gone opens nothing.
    views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |_| true).unwrap();
    prompts.core_event("local", &json!({ "questions": [] }));
    assert_eq!(states(&log)[4..], ["local 1 closed", "local 1 browser", "local 1 closed"]);
    assert_eq!(views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |_| panic!("nothing opens")).unwrap_err().code, "prompt_not_found");
}

/// The question 1 with one fact changed.
fn changed(fact: &str, value: &str) -> Value {
    let mut q = asked(1);
    q[fact] = json!(value);
    q
}

const CHANGES: [(&str, &str); 5] = [("device_name", "srv02"), ("req_cnf", "another key"), ("account", "other@example.test"), ("target", "192.0.2.21:3389"), ("opened_by", "agent")];

/// A core that was taken over sends the question again, for another computer, after the person read it.
#[test]
fn a_question_that_changed_before_the_press_opens_nothing() {
    let read = |shown: &Value, kept: &Value| Question::read("local", kept).unwrap().as_shown(shown).map(drop).map_err(|e| e.code);
    let mut shown = asked(1);
    shown["answerWithinMs"] = json!(1000);
    shown["core"] = json!("local");
    assert_eq!(read(&shown, &asked(1)), Ok(()), "the time left and the page's own fields do not matter");
    assert_eq!(read(&json!({}), &asked(1)), Err("entra_question_changed".into()), "a page that says nothing confirms nothing");
    for (fact, value) in CHANGES {
        assert_eq!(read(&asked(1), &changed(fact, value)), Err("entra_question_changed".into()), "{fact}");
        // Changed between the reading and the start.
        let (views, prompts, log) = followed();
        prompts.core_event("local", &json!({ "questions": [changed(fact, value)] }));
        let e = views.sign_in_in_browser(&prompts, &question(1), sign_in(1), false, "main", no_page, |_| panic!("nothing opens")).unwrap_err();
        assert_eq!(e.code, "entra_question_changed", "{fact}");
        assert_eq!(views.address("local", 1).unwrap_err().code, "entra_browser_not_waiting");
        assert_eq!(states(&log).last().unwrap(), "local 1 closed");
        assert!(prompts.core_question("local", 1).is_some(), "the question stays");
    }
}

#[tokio::test]
async fn a_question_that_changes_ends_its_sign_in_and_nothing_is_sent() {
    // An authority that takes the connection and never answers: the sign-in is being finished when the question changes.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    for (fact, value) in CHANGES {
        let change = json!({ "questions": [changed(fact, value)] });
        let mut older = asked(1);
        older["answerWithinMs"] = json!(1000);
        let same = json!({ "questions": [older] });

        let (views, prompts, log) = followed();
        let (_, view) = open(&views, &question(1));
        prompts.core_event("local", &same);
        assert_eq!(view.counts().1, 0, "the same question with less time left");
        prompts.core_event("local", &change);
        assert_eq!(view.counts().1, 1, "{fact}");
        assert_eq!(states(&log), ["local 1 open", "local 1 closed"], "{fact}");

        let (views, prompts, log) = followed();
        views.sign_in_in_browser(&prompts, &question(1), sign_in(port), false, "main", no_page, |_| true).unwrap();
        let end = views.address("local", 1).unwrap();
        prompts.core_event("local", &change);
        assert_eq!(paste(&views, 1, &end), "entra_browser_not_waiting", "{fact}");
        assert_eq!(states(&log), ["local 1 browser", "local 1 closed"], "{fact}");

        let (views, prompts, log) = followed();
        let (generation, _) = open(&views, &question(1));
        views.redirected(generation, sign_in(port), Ok(Secret::new(fake_authority::CODE)), no_answer);
        prompts.core_event("local", &change);
        assert_eq!(states(&log), ["local 1 open", "local 1 finishing", "local 1 closed"], "{fact}");
        assert!(lock(&views.open).is_none());
    }
}

/// The whole way of the answer over a link: a core's RDP client asks, the window finds the question, the page cannot answer
/// it with a text, and the window's answer reaches the client. A core on a jumphost has the same link.
#[test]
fn the_answer_goes_over_the_link_and_the_page_cannot_give_it() {
    use partnerit_rdp::entra::EntraRequest;
    use partnerit_rdp_tools::manager::RdpResponder as _;
    use crate::links::tests::{dialer_of, pair_and_link};
    let core = crate::cores::tests::with_a_core::TestCore::start_with(None, None);
    let (emit, log) = sink();
    let key = partnerit_link::WindowKeyPair::generate().unwrap();
    // The link can be cut, and does not come back then.
    let sockets: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::default();
    let (kept, dial) = (sockets.clone(), core.dialer());
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gone = cut.clone();
    let dialer: crate::cores::Dialer = Arc::new(move |t| {
        let (kept, dial, gone) = (kept.clone(), dial.clone(), gone.clone());
        Box::pin(async move {
            if gone.load(Ordering::SeqCst) {
                return Err(std::io::ErrorKind::ConnectionRefused.into());
            }
            let socket = dial(t).await?.into_std()?;
            lock(&kept).push(socket.try_clone()?);
            tokio::net::TcpStream::from_std(socket)
        })
    });
    let links = Links::new(crate::core_link::Shared::for_test(emit.clone(), key, dialer_of(vec![("w.test", dialer)])));
    let views = EntraViews::new(emit);
    views.follow(links.shared().rdp().prompts());
    partnerit_services::rt::block_on(async {
        let id = pair_and_link(&links, "w.test", &core, &crate::core_link::Wanted { server: None, key_store: false }).await;
        let link = links.get(&id).unwrap();
        let prompts = links.shared().rdp().prompts().clone();
        let responder = core.services().running().unwrap().rdp.prompts.clone();
        let ask = || {
            tokio::spawn(responder.entra(partnerit_rdp_tools::EntraSignInRequest {
                session: "ai-srv01".into(),
                purpose: "RDP tester@example.test@192.0.2.20:3389".into(),
                request: EntraRequest {
                    target: partnerit_rdp::Target::new("192.0.2.20", 3389).unwrap(),
                    device: Device::parse("srv01").unwrap(),
                    account: "tester@example.test".into(),
                    key_id: REQ_CNF.into(),
                    fingerprint: partnerit_rdp::Fingerprint::of_der(b"fake core certificate"),
                    server_name: None,
                },
            }))
        };
        let signing = ask();
        // Asked of the core at once, without waiting for its event.
        let question_id = 1;
        let q = Question::find(&prompts, &link, &id, question_id).await.unwrap();
        assert_eq!((q.device.as_str(), q.account.as_str(), q.req_cnf.as_str()), ("srv01", "tester@example.test", REQ_CNF));
        assert_eq!(Question::find(&prompts, &link, &id, 99).await.unwrap_err().code, "prompt_not_found");
        let (_, view) = open(&views, &q);

        let value = || Secret::new(format!(r#"{{"access_token":"{}","aad_nonce":"FAKE-ENTRA-NONCE","expires_in":60}}"#, fake_authority::TOKEN));
        let from_page = link.answer_queue("rdp", &json!(question_id), "text", Some(value())).await;
        assert_eq!(from_page.unwrap_err().code, "prompt_answer_kind");
        assert_eq!(view.counts().1, 0, "the question is still open");

        link.answer_entra(question_id, value()).await.unwrap();
        assert!(matches!(signing.await.unwrap(), EntraAnswer::SignedIn(_)));
        until("the view closing with the question", || view.counts().1 == 1).await;
        assert!(!format!("{:?}", lock(&log)).contains(fake_authority::TOKEN), "no token in any event");
        assert_eq!(link.answer_entra(question_id, value()).await.unwrap_err().code, "question_not_found");

        // The next one: the link breaks, and the view goes although nobody took the question off the list.
        let _second = ask();
        let q = Question::find(&prompts, &link, &id, 2).await.unwrap();
        let (_, view) = open(&views, &q);
        cut.store(true, Ordering::SeqCst);
        for socket in lock(&sockets).drain(..) {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        until("the view closing with the link", || view.counts().1 == 1).await;
        assert!(q.still_asked(&prompts).is_ok(), "the list is kept for a resumed link");
        links.end(&id);
    });
}

/// A sign-in in the browser that ends at the application, asked from the window `tab-1`; returns the address that was opened.
fn itself(views: &Arc<EntraViews>, prompts: &RdpPrompts, port: u16) -> String {
    let mut opened = String::new();
    let s = sign_in(port).in_own_browser().back_to_the_application();
    views.sign_in_in_browser(prompts, &question(1), s, false, "tab-1", no_page, |url| { opened = url.to_string(); true }).unwrap();
    opened
}

/// What the event of the state `browser` says about the way back.
fn returns(log: &Log) -> Vec<String> {
    lock(log).iter().filter(|(e, p)| e == EVENT && p["state"] == "browser").map(|(_, p)| p["returns"].as_str().unwrap().to_string()).collect()
}

type Sent = Arc<Mutex<Vec<Secret>>>;

/// An address comes from the desktop; `sent` gets the answer for the core.
fn comes(views: &Arc<EntraViews>, sent: &Sent, address: &str) -> Option<String> {
    let out = sent.clone();
    views.returned(&Secret::new(address), |core, id| {
        assert_eq!((core, id), ("local", 1));
        Some(move |v| async move { lock(&out).push(v); Ok(()) })
    })
}

#[tokio::test]
async fn an_address_that_comes_back_by_itself_ends_the_sign_in_it_belongs_to() {
    let (views, prompts, log) = followed();
    let sent = Sent::default();
    let port = fake_authority::start(fake_authority::Page::Stays);
    let foreign = fake_authority::browse(sign_in(port).back_to_the_application().url());
    assert!(foreign.starts_with("ms-appx-web://microsoft.aad.brokerplugin/a85cf173-"), "{foreign}");
    let nothing = |why: &str| assert_eq!(comes(&views, &sent, &foreign), None, "{why}");
    nothing("no sign-in");
    let (generation, _) = open(&views, &question(1));
    nothing("the view is open");
    views.window_gone(generation);

    let opened = itself(&views, &prompts, port);
    assert_eq!(views.address("local", 1).unwrap(), opened, "it can be copied into another browser");
    let end = fake_authority::browse(&opened);
    let state = end.split_once("state=").unwrap().1;
    let at = end.split('?').next().unwrap();
    for wrong in [
        foreign.clone(),
        format!("{at}?error=access_denied&state=another"),
        format!("{at}?error=access_denied"),
        at.to_string(),
        end.replace("ms-appx-web", "ms-appx"),
        end.replace("a85cf173", "b85cf173"),
        format!("{end}&more={}", "a".repeat(20_000)),
        format!("http://127.0.0.1:{port}/common/oauth2/nativeclient?code=x&state={state}"),
    ] {
        assert_eq!(comes(&views, &sent, &wrong), None, "{wrong}");
    }
    assert_eq!(states(&log)[2..], ["local 1 browser"], "nothing of them changed the waiting sign-in");

    // Of two that arrive, one is taken.
    assert_eq!(comes(&views, &sent, &end).as_deref(), Some("tab-1"), "the window that asked");
    assert_eq!(comes(&views, &sent, &end), None, "it is being finished");
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::SignedIn(_))), "the exchange names the same redirect");
    prompts.core_event("local", &json!({ "questions": [] }));
    assert_eq!(comes(&views, &sent, &end), None, "it is over");
    assert_eq!(states(&log)[2..], ["local 1 browser", "local 1 finishing", "local 1 closed"]);
    assert_eq!((returns(&log), lock(&sent).len()), (vec!["itself".to_string()], 1));
    let told = format!("{:?}", lock(&log));
    assert!(!told.contains(fake_authority::TOKEN) && !told.contains(fake_authority::CODE));
}

#[tokio::test]
async fn microsoft_s_own_refusal_comes_back_too_and_a_lost_core_takes_nothing() {
    let (views, prompts, log) = followed();
    let sent = Sent::default();
    let opened = Url::parse(&itself(&views, &prompts, 1)).unwrap();
    let state = opened.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
    let end = format!("ms-appx-web://microsoft.aad.brokerplugin/a85cf173-4192-42f8-81fa-777a763e6e2c?error=access_denied&state={state}");
    assert_eq!(views.returned(&Secret::new(end.as_str()), |_, _| None::<fn(Secret) -> std::future::Ready<Result<(), PageError>>>), None);
    assert_eq!(states(&log), ["local 1 browser"], "without a link to the core it still waits");
    assert!(comes(&views, &sent, &end).is_some());
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::Failed(EntraError::Declined))));
}

/// The browser did not hand the address over: the person goes on by copying.
#[tokio::test]
async fn a_sign_in_that_would_come_back_by_itself_gives_way_to_a_pasted_one() {
    let (views, prompts, log) = followed();
    let sent = Sent::default();
    let port = fake_authority::start(fake_authority::Page::Stays);
    let first = itself(&views, &prompts, port);
    assert_eq!(itself(&views, &prompts, port), first, "the same page again");
    let mut opened = Vec::new();
    for paste in [true, true, false] {
        views.sign_in_in_browser(&prompts, &question(1), sign_in(port).in_own_browser(), paste, "main", no_page, |url| { opened.push(url.to_string()); true }).unwrap();
    }
    assert_ne!(opened[0], first, "a new page");
    assert_eq!((&opened[1], &opened[2]), (&opened[0], &opened[0]), "and that one from then on");
    // A new state: what the first page still brings is dropped, also when it is pasted.
    let late = fake_authority::browse(&first);
    assert_eq!(comes(&views, &sent, &late), None);
    assert_eq!(paste(&views, 1, &late), "entra_paste_not_the_address");
    let end = fake_authority::browse(&opened[0]);
    assert_eq!(comes(&views, &sent, &end), None, "a pasted address is waited for");
    let out = sent.clone();
    views.pasted("local", 1, &Secret::new(end), move |v| async move { lock(&out).push(v); Ok(()) }).unwrap();
    until("the answer", || !lock(&sent).is_empty()).await;
    assert!(matches!(EntraAnswer::from_value(&lock(&sent)[0]), Some(EntraAnswer::SignedIn(_))));
    assert_eq!(returns(&log), ["itself", "itself", "paste", "paste", "paste"]);
    assert_eq!(states(&log)[5..], ["local 1 finishing"], "no `closed` between the two");
}

/// A first page that asks for nothing but its address, and the state it tells the browser.
fn first_page(authorize: &str) -> Option<Page> {
    let texts = Texts::read(json!({ "lang": "en", "texts": { "readyTitle": "Sign in" } })).unwrap();
    Some(Page::start(&texts, "srv01", authorize).unwrap())
}

fn told(page: &str) -> String {
    let state = Url::parse(page).unwrap().join("state").unwrap();
    fake_authority::get(state.as_str()).rsplit("\r\n").next().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_starts_from_a_page_that_learns_how_the_sign_in_went() {
    const WAITING: &str = r#"{"state":"waiting"}"#;
    const ENDED: &str = r#"{"state":"ended"}"#;
    const DONE: &str = r#"{"state":"done"}"#;
    let (views, prompts, log) = followed();
    let port = fake_authority::start(fake_authority::Page::Stays);
    for to_the_application in [true, false] {
        let mut opened = Vec::new();
        let mut start = |paste: bool| {
            let s = sign_in(port).in_own_browser();
            let s = if to_the_application && !paste { s.back_to_the_application() } else { s };
            views.sign_in_in_browser(&prompts, &question(1), s, paste, "main", first_page, |url| { opened.push(url.to_string()); true }).unwrap();
            opened.last().unwrap().clone()
        };
        let first = start(false);
        assert_eq!(start(false), first, "the same page again");
        assert_eq!(told(&first), WAITING);
        // The link for copying is Microsoft's own, and the page leads to the same sign-in.
        let copied = views.address("local", 1).unwrap();
        assert!(copied.starts_with(&format!("http://127.0.0.1:{port}/common/oauth2/v2.0/authorize?")), "{copied}");
        let pairs = |u: &str| Url::parse(u).unwrap().query_pairs().into_owned().collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(pairs(&fake_authority::through_the_first_page(&first)), pairs(&copied));

        // The person goes on by copying: the first sign-in is replaced, and its page says so.
        let page = if to_the_application { start(true) } else { first.clone() };
        if to_the_application {
            assert_ne!(page, first);
            assert_eq!((told(&first).as_str(), told(&page).as_str()), (ENDED, WAITING));
        }
        let end = fake_authority::browse(&views.address("local", 1).unwrap());
        assert_eq!(paste(&views, 1, "a text from somewhere"), "entra_paste_not_the_address");
        assert_eq!(told(&page), WAITING);
        let sent = Sent::default();
        let out = sent.clone();
        views.pasted("local", 1, &Secret::new(end), move |v| async move { lock(&out).push(v); Ok(()) }).unwrap();
        assert_eq!(told(&page), DONE);
        until("the answer", || !lock(&sent).is_empty()).await;
        views.cancel("local", 1);
        assert_eq!(told(&page), DONE, "it stays done");

        let page = {
            let mut opened = String::new();
            views.sign_in_in_browser(&prompts, &question(1), sign_in(port), false, "main", first_page, |url| { opened = url.to_string(); true }).unwrap();
            opened
        };
        if to_the_application {
            views.cancel("local", 1);
        } else {
            prompts.core_event("local", &json!({ "questions": [] }));
        }
        assert_eq!(told(&page), ENDED, "stopped, or its question went");
    }
    assert!(!format!("{:?}", lock(&log)).contains("/state"));
}

/// The address that comes back by itself is told to the page too, and Microsoft's window ends the page's sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn the_page_learns_of_an_address_that_came_back_and_of_the_other_way() {
    let (views, prompts, _) = followed();
    let port = fake_authority::start(fake_authority::Page::Stays);
    let start = || {
        let mut opened = String::new();
        let s = sign_in(port).in_own_browser().back_to_the_application();
        views.sign_in_in_browser(&prompts, &question(1), s, false, "main", first_page, |url| { opened = url.to_string(); true }).unwrap();
        opened
    };
    let page = start();
    let (generation, _) = open(&views, &question(1));
    assert_eq!(told(&page), r#"{"state":"ended"}"#, "the view took over");
    views.window_gone(generation);
    let page = start();
    let end = fake_authority::browse(&views.address("local", 1).unwrap());
    assert!(comes(&views, &Sent::default(), &end).is_some());
    assert_eq!(told(&page), r#"{"state":"done"}"#);
}
