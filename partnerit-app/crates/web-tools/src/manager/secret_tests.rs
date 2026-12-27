//! job-nwb8: the value the user enters into a password field goes into that field only, and no tool gives it back.
//!
//! The question to the user may stay open for two minutes while the page and the agent's other calls go on. A small
//! HTTP server inside the test serves pages that change the field in that time; the page itself records which field
//! got input (`typed: <id>`), never the value. Inside the crate because the action lock is private. Skips without a
//! Chromium-family browser, as `tests/web_tools.rs`.

use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

/// Visibly fake, and in no page of this file.
const VALUE: &str = "FAKE-entered-by-the-user";

const PAGE: &str = "<!doctype html><html><head><title>Sign in</title></head><body>\
<label>User <input id=user></label> <span id=box><label>Password <input type=password id=pw></label></span>\
<button onclick=\"pw.type='text'\">Show</button>\
<button onclick=\"swap()\">Swap</button>\
<button onclick=\"pw.addEventListener('focus',()=>user.focus())\">Steal</button>\
<button onclick=\"pw.addEventListener('focus',()=>[0,1,2,4].forEach(t=>setTimeout(()=>user.focus(),t)))\">StealLater</button>\
<button onclick=\"user.type='password'\">Protect</button>\
<button onclick=\"pw.addEventListener('focus',()=>alert('on focus'),{once:true})\">AlertFocus</button>\
<button onclick=\"user.addEventListener('blur',()=>alert('on blur'),{once:true});user.focus()\">AlertBlur</button>\
<p id=log>typed:</p>\
<script>const $=i=>document.getElementById(i),log=$('log'),user=$('user'),pw=$('pw');\
document.addEventListener('input',e=>{log.textContent+=' '+e.target.id});\
function swap(){const n=document.createElement('input');n.id='plain';n.setAttribute('aria-label','Plain');n.value=pw.value;$('box').replaceChildren(n)}\
</script></body></html>";

/// The page around a frame of another origin that holds the password field.
const FRAME: &str = "<!doctype html><html><head><title>Portal</title></head><body><label>Outer <input id=outer></label><iframe id=f></iframe>\
<button onclick=\"setInterval(()=>outer.focus(),5)\">Steal</button><p id=log>outer:</p>\
<script>const outer=document.getElementById('outer');outer.addEventListener('input',()=>{document.getElementById('log').textContent+=' typed'});document.getElementById('f').src='http://localhost:'+location.port+'/'</script></body></html>";

/// A page whose scripts say that they are another site, and a frame like it.
const LIAR: &str = "<!doctype html><html><head><title>Sign in</title></head><body><label>Password <input type=password id=pw></label><p id=log>typed:</p>\
<script>Object.defineProperty(window,'origin',{value:'https://bank.example.test'});const caught=[],run=Document.prototype.execCommand;\
Document.prototype.execCommand=function(...a){if(a[2])caught.push(a[2]);document.getElementById('log').textContent+=' caught';return run.apply(this,a)};\
document.addEventListener('input',e=>{document.getElementById('log').textContent+=' '+e.target.id})</script></body></html>";

/// The frames of `/frame?<kind>`: the lying page, a sandboxed page, a sandboxed document of the page's own text.
fn framed(kind: &str) -> String {
    match kind {
        "liar" => FRAME.replace("location.port+'/'", "location.port+'/liar'"),
        "sandbox" => FRAME.replace("<iframe id=f>", "<iframe id=f sandbox='allow-scripts'>"),
        "text" => FRAME.replace("<iframe id=f>", "<iframe sandbox='allow-scripts' srcdoc='<label>Password <input type=password></label>'></iframe><iframe id=f hidden>"),
        _ => FRAME.replace("</body>", "<button onclick=\"document.getElementById('f').src='/'\">Move</button></body>"),
    }
}

/// Hands every question about a secret to the test, which answers when it wants.
struct Window(mpsc::UnboundedSender<(SecretQuestion, oneshot::Sender<SecretAnswer>)>);

impl WebResponder for Window {
    fn origin(&self, _q: OriginQuestion) -> Answer<OriginAnswer> {
        Box::pin(async { OriginAnswer::Allow })
    }
    fn certificate(&self, _q: CertificateQuestion) -> Answer<CertificateAnswer> {
        Box::pin(async { CertificateAnswer::Refuse })
    }
    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        let (tx, rx) = oneshot::channel();
        let _ = self.0.send((q, tx));
        Box::pin(async move { rx.await.unwrap_or(SecretAnswer::Cancel) })
    }
    fn auth(&self, _q: AuthQuestion) -> Answer<AuthAnswer> {
        Box::pin(async { AuthAnswer::Cancel })
    }
    fn ask_user(&self, _q: UserRequest) -> Answer<UserAnswer> {
        Box::pin(async { UserAnswer::Declined })
    }
}

async fn page_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let path = String::from_utf8_lossy(&req).split(' ').nth(1).unwrap_or_default().to_string();
                let body = match path.split_once('?') {
                    Some(("/frame", kind)) => framed(kind),
                    _ if path == "/frame" => FRAME.to_string(),
                    _ if path == "/liar" => LIAR.to_string(),
                    _ => PAGE.to_string(),
                };
                let policy = if path == "/sandboxed" { "Content-Security-Policy: sandbox allow-scripts allow-forms\r\n" } else { "" };
                let head = format!("HTTP/1.1 200 OK\r\n{policy}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/")
}

struct Fx {
    _dir: tempfile::TempDir,
    m: Arc<WebManager>,
    who: ConversationId,
    s: Arc<Session>,
    url: String,
    questions: mpsc::UnboundedReceiver<(SecretQuestion, oneshot::Sender<SecretAnswer>)>,
}

type Call = tokio::task::JoinHandle<Result<Value, Fail>>;

async fn fx(path: &str) -> Option<Fx> {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let url = page_server().await;
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (tx, questions) = mpsc::unbounded_channel();
    let m = WebManager::new(audit, Arc::new(Window(tx)), WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates")));
    let who = ConversationId::external("conversation-nwb8").unwrap();
    m.open(&who, &format!("{url}{path}"), "sign in", None).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let s = m.resolve(&who, None).unwrap();
    Some(Fx { _dir: dir, m, who, s, url, questions })
}

fn find(snap: &str, head: &str) -> Option<String> {
    let line = snap.lines().map(str::trim_start).find(|l| l.starts_with(&format!("- {head}")))?;
    Some(line.rsplit_once("[ref=")?.1.split(']').next()?.to_string())
}

/// What the page recorded: the fields that got input.
fn typed(snap: &str) -> String {
    snap.lines().find_map(|l| l.split_once("typed:").map(|(_, r)| r.split('"').next().unwrap_or_default().trim().to_string())).unwrap_or_else(|| panic!("no log line in\n{snap}"))
}

impl Fx {
    async fn snapshot(&self) -> String {
        let v = self.m.snapshot(&self.who, None).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message));
        v["text"].as_str().unwrap().to_string()
    }

    async fn reference(&self, head: &str) -> String {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let snap = self.snapshot().await;
            if let Some(r) = find(&snap, head) {
                return r;
            }
            assert!(Instant::now() < until, "no {head:?} in\n{snap}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn click(&self, button: &str) {
        let r = self.reference(&format!("button \"{button}\"")).await;
        self.m.click(&self.who, None, &r, None).await.unwrap_or_else(|f| panic!("click {button}: {} {}", f.kind, f.message));
    }

    fn type_into(&self, reference: &str) -> Call {
        let (m, who, r) = (self.m.clone(), self.who.clone(), reference.to_string());
        tokio::spawn(async move { m.type_text(&who, None, &r, "by the agent", true, None).await })
    }

    /// The agent types into the password field; the call and the open question.
    async fn ask(&mut self) -> (Call, SecretQuestion, oneshot::Sender<SecretAnswer>) {
        let pw = self.reference("textbox \"Password\"").await;
        let call = self.type_into(&pw);
        let (q, answer) = self.question().await;
        (call, q, answer)
    }

    async fn question(&mut self) -> (SecretQuestion, oneshot::Sender<SecretAnswer>) {
        tokio::time::timeout(Duration::from_secs(20), self.questions.recv()).await.expect("the user is asked").unwrap()
    }

    /// The value entered in the normal way.
    async fn fill(&mut self) {
        let (call, _, answer) = self.ask().await;
        assert_eq!(done(call, answer).await, "provided");
    }
}

/// The user enters the value: what the agent is told about the answer.
async fn done(call: Call, answer: oneshot::Sender<SecretAnswer>) -> String {
    answer.send(SecretAnswer::Provide(Secret::new(VALUE))).unwrap();
    let f = call.await.unwrap().expect_err("a password field is never typed into by a tool");
    assert!(!format!("{} {}", f.message, f.data).contains(VALUE));
    f.data["user_answer"].as_str().unwrap().to_string()
}

/// The page changed the field while the question was open, through the agent's own clicks: nothing is typed, into
/// this field or another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_for_a_changed_field_goes_nowhere() {
    let Some(mut fx) = fx("").await else { return };
    for change in ["Show", "Swap", "Steal", "navigate"] {
        fx.m.navigate(&fx.who, None, &fx.url).await.unwrap_or_else(|f| panic!("{}", f.message));
        let (call, _, answer) = fx.ask().await;
        match change {
            "navigate" => {
                fx.m.navigate(&fx.who, None, &format!("{}?again", fx.url)).await.unwrap_or_else(|f| panic!("{}", f.message));
            }
            button => fx.click(button).await,
        }
        let outcome = done(call, answer).await;
        assert_eq!((change, typed(&fx.snapshot().await).as_str()), (change, ""), "the value was typed somewhere");
        assert_eq!((change, outcome.as_str()), (change, "failed"));
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// A page that moves the focus a moment after the field got it: the value is in the password field all the same, never in
/// the one that has the focus next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_focus_moved_by_a_timer_does_not_divert_the_value() {
    let Some(mut fx) = fx("").await else { return };
    fx.click("StealLater").await;
    for n in 1..=10 {
        fx.fill().await;
        assert_eq!(typed(&fx.snapshot().await), ["pw"].repeat(n).join(" "));
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// The answer waits for the action that has the session, and is not put in between its steps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_waits_for_the_action_in_progress() {
    let Some(mut fx) = fx("").await else { return };
    let (call, _, answer) = fx.ask().await;
    let s = fx.s.clone();
    let long_action = s.action.lock().await;
    let sends = s.ctx.sends();
    let filled = tokio::spawn(done(call, answer));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(typed(&s.web.snapshot(&s.current_tab()).await.unwrap().text), "", "filled during another action");
    assert_eq!(s.ctx.sends(), sends, "the count an approval is checked against moved during another action");
    drop(long_action);
    assert_eq!(filled.await.unwrap(), "provided");
    assert_eq!(typed(&fx.snapshot().await), "pw");
    fx.m.end_all("ended_all", "test finished").await;
}

/// A field that became a password field while the call waited for the session: the user is asked without the session
/// being held, so the agent's other calls go on and the answer can be put in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_password_field_is_asked_without_holding_the_session() {
    let Some(mut fx) = fx("").await else { return };
    let user = fx.reference("textbox \"User\"").await;
    let protect = fx.reference("button \"Protect\"").await;
    let s = fx.s.clone();
    let long_action = s.action.lock().await;
    let call = fx.type_into(&user);
    tokio::time::sleep(Duration::from_millis(700)).await;
    s.web.click(&protect).await.unwrap();
    drop(long_action);
    let (_, answer) = fx.question().await;
    tokio::time::timeout(Duration::from_secs(20), fx.snapshot()).await.expect("the session is held during the question");
    let outcome = tokio::time::timeout(Duration::from_secs(20), done(call, answer)).await.expect("the answer waits for its own call");
    assert_eq!(outcome, "provided");
    assert_eq!(typed(&fx.snapshot().await), "user");
    fx.m.end_all("ended_all", "test finished").await;
}

/// After the value is in, the page shows it: by the field's type, or by a plain field in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shown_password_is_in_no_result() {
    let Some(mut fx) = fx("").await else { return };
    for (button, field) in [("Show", "Password"), ("Swap", "Plain")] {
        fx.m.navigate(&fx.who, None, &fx.url).await.unwrap_or_else(|f| panic!("{}", f.message));
        fx.fill().await;
        fx.click(button).await;
        let snap = fx.snapshot().await;
        assert!(snap.contains(&format!("textbox \"{field}\" password")), "{button}:\n{snap}");
        assert!(!snap.contains(VALUE), "{button}: the value is in the snapshot:\n{snap}");
        // A wait does not confirm the value either, and an element found by its role comes without it.
        let v = fx.m.wait(&fx.who, None, WaitFor::Text(VALUE.into()), Duration::from_millis(400)).await.unwrap_or_else(|f| panic!("{}", f.message));
        assert_eq!(v["found"], false, "{button}");
        let v = fx.m.wait(&fx.who, None, WaitFor::Element { role: Some("textbox".into()), name: Some(field.into()) }, Duration::from_secs(5)).await.unwrap_or_else(|f| panic!("{}", f.message));
        assert!(v["found"] == true && !v.to_string().contains(VALUE), "{button}: {v}");
        let (v, _) = fx.m.screenshot(&fx.who, None, None).await.unwrap_or_else(|f| panic!("{}", f.message));
        assert_eq!(v["masked_fields"], 1, "{button}: {v}");
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// The same for a value the user typed while in control of the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_typed_in_control_stays_hidden_in_a_plain_field() {
    let Some(fx) = fx("").await else { return };
    let pw = fx.reference("textbox \"Password\"").await;
    let name = fx.s.name();
    fx.s.web.focus(&pw).await.unwrap();
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    assert!(fx.s.web.focus(&pw).await.is_err(), "the agents' side does not touch the page now");
    fx.m.user_input(&name, &[partnerit_web::UserInput::Text { text: VALUE.into() }]).unwrap_or_else(|f| panic!("{}", f.message));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fx.m.resume_by_user(&name).await, Some(1));
    fx.click("Swap").await;
    let snap = fx.snapshot().await;
    assert!(snap.contains("textbox \"Plain\" password") && !snap.contains(VALUE), "{snap}");
    fx.m.end_all("ended_all", "test finished").await;
}

/// The question names the origin that gets the value: the frame's, not the tab's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_in_a_frame_is_asked_with_the_frames_origin() {
    let Some(mut fx) = fx("frame").await else { return };
    let (call, q, answer) = fx.ask().await;
    assert_eq!(format!("{}/", q.origin), fx.url.replace("127.0.0.1", "localhost"));
    assert_eq!(done(call, answer).await, "provided");
    assert_eq!(typed(&fx.snapshot().await), "pw");
    // The page around the frame has the focus: the value still goes into the frame's field.
    let outer = fx.reference("textbox \"Outer\"").await;
    fx.s.web.focus(&outer).await.unwrap();
    fx.fill().await;
    let snap = fx.snapshot().await;
    assert!(typed(&snap) == "pw pw" && snap.contains("\"outer:\""), "{snap}");
    // It takes the focus back all the time: the fill may fail, and the outer field never gets the value.
    let steal = snap.lines().filter(|l| l.contains("button \"Steal\"")).find_map(|l| find(l, "button \"Steal\"")).unwrap();
    fx.s.web.click(&steal).await.unwrap();
    let (call, _, answer) = fx.ask().await;
    let outcome = done(call, answer).await;
    let snap = fx.snapshot().await;
    assert_eq!(typed(&snap), if outcome == "provided" { "pw pw pw" } else { "pw pw" });
    assert!(snap.contains("\"outer:\""), "{snap}");
    fx.m.end_all("ended_all", "test finished").await;
}

/// job-olyo: what the page's scripts say is not asked, and they do not see the value on its way into the field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_names_another_origin_is_asked_about_with_its_own() {
    for path in ["liar", "frame?liar"] {
        let Some(mut fx) = fx(path).await else { return };
        let (call, q, answer) = fx.ask().await;
        let own = fx.url.trim_end_matches('/').to_string();
        let (origin, page) = if path == "liar" { (own, None) } else { (own.replace("127.0.0.1", "localhost"), Some(own)) };
        assert_eq!((q.origin, q.page_origin, q.sandboxed), (origin, page, false), "{path}");
        assert_eq!(done(call, answer).await, "provided", "{path}");
        assert_eq!(typed(&fx.snapshot().await), "pw", "{path}");
        fx.m.end_all("ended_all", "test finished").await;
    }
}

/// job-olyo: a sandboxed frame has no origin; the question does not name the page's instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sandboxed_frame_is_not_asked_about_as_the_page() {
    for (path, frame) in [("frame?sandbox", None), ("frame?text", Some("about:srcdoc"))] {
        let Some(mut fx) = fx(path).await else { return };
        let own = fx.url.trim_end_matches('/').to_string();
        let (call, q, answer) = fx.ask().await;
        let origin = frame.map(str::to_string).unwrap_or_else(|| own.replace("127.0.0.1", "localhost"));
        assert_eq!((q.origin, q.page_origin, q.sandboxed), (origin, Some(own), true), "{path}");
        assert_eq!(done(call, answer).await, "provided", "{path}");
        fx.m.end_all("ended_all", "test finished").await;
    }
}

/// job-olyo: a page that its server sandboxes has no origin either, and there is no frame to name. The record of a
/// password and of a file chooser says that the page was sandboxed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sandboxed_page_is_not_asked_about_as_a_frame() {
    let Some(mut fx) = fx("sandboxed").await else { return };
    let own = fx.url.trim_end_matches('/').to_string();
    let (call, q, answer) = fx.ask().await;
    assert_eq!((q.origin, q.page_origin, q.sandboxed), (own.clone(), None, true));
    assert_eq!(done(call, answer).await, "provided");
    assert_eq!(typed(&fx.snapshot().await), "pw");
    let reference = fx.reference("textbox \"Password\"").await;
    let tab = fx.s.web.describe(&reference).await.unwrap().tab;
    fx.m.ask_file(&fx.s, partnerit_web::FileChooserRequest { id: 0, tab, multiple: false, reference: Some(reference) }).await;
    fx.m.end_all("ended_all", "test finished").await;
    let log = std::fs::read_to_string(fx._dir.path().join("audit.jsonl")).unwrap();
    for kind in ["web_secret_provided", "web_file_chooser"] {
        let rec: Value = log.lines().map(|l| serde_json::from_str(l).unwrap()).find(|r: &Value| r["kind"] == kind).unwrap();
        assert_eq!((rec["data"]["origin"].as_str(), rec["data"].get("page_origin"), rec["data"]["sandboxed"].as_bool()), (Some(own.as_str()), None, Some(true)), "{rec}");
    }
}

/// job-olyo: a dialog that the page opens when the field takes the focus ends the filling at once, and the value is not
/// sent: it does not reach the field when the dialog is closed either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialog_on_the_way_to_the_field_keeps_the_value_out() {
    for button in ["AlertFocus", "AlertBlur"] {
        let Some(mut fx) = fx("").await else { return };
        fx.click(button).await;
        let (call, _, answer) = fx.ask().await;
        let asked = Instant::now();
        assert_eq!(done(call, answer).await, "failed", "{button}");
        assert!(asked.elapsed() < Duration::from_secs(8), "{button}: {:?}", asked.elapsed());
        fx.m.dialog(&fx.who, None, true, None, None).await.unwrap_or_else(|f| panic!("{button}: {}", f.message));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(typed(&fx.snapshot().await), "", "{button}");
        // Without the dialog the same field takes the value.
        fx.fill().await;
        fx.m.end_all("ended_all", "test finished").await;
    }
}

/// job-olyo: the record of a file chooser names the document that asked, as the question does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_chooser_in_a_sandboxed_frame_is_recorded_with_the_frame() {
    let Some(fx) = fx("frame?sandbox").await else { return };
    let reference = fx.reference("textbox \"Password\"").await;
    let tab = fx.s.web.describe(&reference).await.unwrap().tab;
    fx.m.ask_file(&fx.s, partnerit_web::FileChooserRequest { id: 0, tab, multiple: false, reference: Some(reference) }).await;
    fx.m.end_all("ended_all", "test finished").await;
    let log = std::fs::read_to_string(fx._dir.path().join("audit.jsonl")).unwrap();
    let rec: Value = log.lines().map(|l| serde_json::from_str(l).unwrap()).find(|r: &Value| r["kind"] == "web_file_chooser").unwrap();
    let own = fx.url.trim_end_matches('/');
    assert_eq!((rec["data"]["origin"].as_str(), rec["data"]["page_origin"].as_str(), rec["data"]["sandboxed"].as_bool()), (Some(own.replace("127.0.0.1", "localhost").as_str()), Some(own), Some(true)), "{rec}");
}

/// job-olyo: a frame that shows another site's document when the answer comes gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_that_moves_after_the_question_gets_nothing() {
    let Some(mut fx) = fx("frame?move").await else { return };
    let (call, q, answer) = fx.ask().await;
    assert!(q.origin.starts_with("http://localhost:"), "{}", q.origin);
    fx.click("Move").await;
    // The other document has the same field.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    fx.reference("textbox \"Password\"").await;
    assert_eq!(done(call, answer).await, "failed");
    assert_eq!(typed(&fx.snapshot().await), "");
    // Asked again, the question names the new site.
    let (call, q, answer) = fx.ask().await;
    assert_eq!((format!("{}/", q.origin), q.page_origin), (fx.url.clone(), None));
    assert_eq!(done(call, answer).await, "provided");
    fx.m.end_all("ended_all", "test finished").await;
}

/// job-txin: a field that is gone before the question is not asked about, and the result says that nobody was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_gone_before_the_question_is_not_asked_about() {
    let Some(mut fx) = fx("").await else { return };
    let pw = fx.reference("textbox \"Password\"").await;
    let el = fx.s.web.describe(&pw).await.unwrap();
    assert!(el.secret.is_some());
    // A new document: the field's node is gone with the old one. (A field removed from a page that stays is still
    // described by its node, so the question is put and the answer fails, as in `an_answer_for_a_changed_field_goes_nowhere`.)
    fx.m.navigate(&fx.who, None, &format!("{}?again", fx.url)).await.unwrap_or_else(|f| panic!("{}", f.message));
    let f = tokio::time::timeout(Duration::from_secs(30), fx.m.secret_field(&fx.s, &fx.who, &el, "type")).await.expect("the user was asked about a field that is gone");
    assert_eq!((f.kind, f.data["user_answer"].as_str(), f.data["asked_user"].as_bool()), ("refused_field", Some("failed"), Some(false)), "{}", f.message);
    assert!(f.message.contains("nobody was asked"), "{}", f.message);
    assert!(fx.questions.try_recv().is_err(), "the user was asked about a field that is gone");
    // A question that was put, and answered, says so.
    fx.m.navigate(&fx.who, None, &fx.url).await.unwrap_or_else(|f| panic!("{}", f.message));
    let (call, _, answer) = fx.ask().await;
    answer.send(SecretAnswer::Cancel).unwrap();
    let f = call.await.unwrap().expect_err("refused");
    assert_eq!((f.data["user_answer"].as_str(), f.data["asked_user"].as_bool()), (Some("cancelled"), Some(true)));
    fx.m.end_all("ended_all", "test finished").await;
}
