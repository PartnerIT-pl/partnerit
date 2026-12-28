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
    json!({ "id": id, "kind": KIND, "device_name": "srv01", "account": "tester@example.test", "req_cnf": REQ_CNF })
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
    let generation = views.begin(q).unwrap().expect("a new view");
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
    assert_eq!(views.begin(&question(1)).unwrap(), None);
    assert_eq!(view.counts(), (1, 0));
    assert_eq!(views.begin(&question(2)).unwrap_err().code, "entra_view_busy");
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
    let late = views.begin(&question(3)).unwrap().unwrap();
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
        prompts.pending("local", Ok(list(vec![asked(1)]))).unwrap();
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

/// What the page's script does in the view: opens the page, follows the redirect.
async fn redirect_of(s: &SignIn) -> Url {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let page = Url::parse(s.url()).unwrap();
    let mut answer = String::new();
    for path in ["/common/oauth2/v2.0/authorize", "/signed-in"] {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", page.port().unwrap())).await.unwrap();
        c.write_all(format!("GET {path}?{} HTTP/1.1\r\n\r\n", page.query().unwrap()).as_bytes()).await.unwrap();
        answer.clear();
        c.read_to_string(&mut answer).await.unwrap();
    }
    Url::parse(answer.lines().find_map(|l| l.strip_prefix("Location: ")).unwrap().trim()).unwrap()
}

#[tokio::test]
async fn the_redirect_closes_the_view_and_the_answer_is_sent_once() {
    let (emit, log) = sink();
    let views = EntraViews::new(emit);
    let s = sign_in(fake_authority::start(fake_authority::Page::Post));
    let redirect = redirect_of(&s).await;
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
    assert_eq!(views.begin(&question(2)).unwrap_err().code, "entra_view_busy");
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
        assert!(q.is_open(&prompts), "the list is kept for a resumed link");
        links.end(&id);
    });
}
