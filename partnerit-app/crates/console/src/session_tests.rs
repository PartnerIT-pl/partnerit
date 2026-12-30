//! Whole sessions against a scripted switch ([`crate::testing`]): over Telnet on 127.0.0.1 and over a pseudo-terminal pair
//! that stands for a serial cable.

use crate::manager::*;
use crate::serial::LineRequest;
use crate::testing::{pair, serial_switch, telnet_switch, Seen, FAKE_PASSWORD};
use partnerit_approvals::{ApprovalId, Approvals, Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_core_client::{Client, ClientOptions, InProcessTransport, Output};
use partnerit_credentials::Secret;
use partnerit_desktop_tools::Fail;
use partnerit_identity::ConversationId;
use partnerit_lease::Consent;
use partnerit_pty::server::Core;
use partnerit_tool_common::person::{HandOverError, PersonSessions};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The person in the window: gives these answers in turn, then cancels.
#[derive(Default)]
struct Person {
    answers: Mutex<Vec<&'static str>>,
    asked: Mutex<Vec<PasswordRequest>>,
    wait: Mutex<Duration>,
}

impl ConsoleResponder for Person {
    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        self.asked.lock().unwrap().push(req);
        let mut a = self.answers.lock().unwrap();
        let next = (!a.is_empty()).then(|| a.remove(0));
        let wait = *self.wait.lock().unwrap();
        Box::pin(async move {
            tokio::time::sleep(wait).await;
            next.map_or(PasswordAnswer::Cancel, |p| PasswordAnswer::Password(Secret::new(p)))
        })
    }
}

struct Fx {
    dir: tempfile::TempDir,
    m: Arc<ConsoleManager>,
    panel: Panel,
    person: Arc<Person>,
    client: Client,
    who: ConversationId,
}

async fn fx() -> Fx {
    let pty = Core::with_environment(Vec::new(), "/".into());
    let p = pty.clone();
    let transport = InProcessTransport::new(move |d| {
        tokio::spawn(p.clone().serve_connection(d.read, d.write));
    });
    let client = Client::connect(Arc::new(transport), "partnerit-core", ClientOptions::default()).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let person = Arc::new(Person::default());
    let settings = ConsoleSettings { any_device: true, silence: Duration::from_millis(1200), ..Default::default() };
    let m = ConsoleManager::new(pty, client.clone(), audit, person.clone(), settings);
    m.set_approvals(approvals);
    Fx { dir, m, panel, person, client, who: ConversationId::external("conversation-console").unwrap() }
}

fn ok(r: Result<Value, Fail>) -> Value {
    r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message))
}

fn telnet(port: u16) -> Destination {
    Destination::telnet("127.0.0.1", Some(port.into())).unwrap()
}

impl Fx {
    async fn open(&self, to: Destination) -> Value {
        ok(self.m.connect(&self.who, to, None, None, Wanted::default()).await)
    }
    async fn send(&self, text: &str) -> Value {
        ok(self.m.send(&self.who, None, text, None, Wanted::default()).await)
    }
    async fn keys(&self, k: &[&str]) -> Result<Value, Fail> {
        self.m.keys(&self.who, None, &k.iter().map(|k| k.to_string()).collect::<Vec<_>>(), None, Wanted::default()).await
    }
    fn held(&self, r: Result<Value, Fail>) -> String {
        let f = r.expect_err("held");
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        f.data["approval"].as_str().unwrap().to_string()
    }
    /// The field `menu` of a hold, the same for the window and in both records; its `says` is one of the hold's risks and labels.
    fn menu(&self, id: &str) -> Value {
        let menu = serde_json::to_value(self.panel.origin(&ApprovalId::from(id)).unwrap().menu).unwrap();
        let of: Vec<Value> = self.audit().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|r| r["data"]["approval_id"] == id && (r["kind"] == "approval_requested" || r["kind"] == "approval_hold")).collect();
        assert!(of.len() == 2 && of.iter().all(|r| r["data"]["menu"] == menu), "{of:?}");
        assert!(of[1]["data"]["risks"].as_array().unwrap().contains(&menu["says"]), "{of:?}");
        let p = self.panel.pending().into_iter().find(|p| p.id.as_str() == id).unwrap();
        assert!(serde_json::to_value(&p.report).unwrap()["sections"][0]["outcome"]["labels"].as_array().unwrap().contains(&menu["says"]), "{menu}");
        menu
    }
    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap()
    }
}

/// The close reason of a console's terminal, which is what the window's tab reads, once it has ended.
async fn close_reason(mut view: partnerit_core_client::Subscription) -> String {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match view.recv().await {
                Some(Output::Closed(r)) => return r.reason,
                Some(_) => {}
                None => return "the stream ended without a reason".into(),
            }
        }
    })
    .await
    .expect("the terminal ended")
}

fn out(v: &Value) -> &str {
    v["output"].as_str().unwrap()
}

async fn until(seen: &Seen, what: &str) {
    for _ in 0..200 {
        if seen.has(what) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the device did not get {what:?}: {:?}", seen.all());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telnet_login_commands_pages_and_the_end() {
    let (port, seen) = telnet_switch(true, false);
    let fx = fx().await;
    fx.person.answers.lock().unwrap().extend(["fake-wrong", FAKE_PASSWORD]);
    let v = ok(fx.m.connect(&fx.who, telnet(port), Some("fake-admin"), None, Wanted::default()).await);
    assert_eq!((v["ended_by"].as_str(), v["password"].as_str(), v["current_line"].as_str()), (Some("prompt"), Some("provided"), Some("sw-fake#")), "{v:#}");
    assert_eq!((v["encrypted"].as_bool(), &v["exit_code"]), (Some(false), &Value::Null));
    assert!(out(&v).contains("User Access Verification") && v["notes"].to_string().contains("NOT encrypted"), "{v:#}");
    assert!(seen.has("user fake-admin") && seen.has("password wrong") && seen.has("password ok"), "{:?}", seen.all());
    // ECHO and SGA agreed (DO), TTYPE and NAWS offered, the size sent, the rest refused.
    for o in ["option 253 1", "option 253 3", "option 251 24", "option 251 31", "sub [31, 0, 160, 0, 50]", "option 252 39", "option 254 86"] {
        assert!(seen.has(o), "{o}: {:?}", seen.all());
    }
    let asked = fx.person.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!((asked[0].prompt.as_str(), asked[0].interface, asked[0].account.as_deref()), ("Password:", Interface::Telnet, Some("fake-admin")));

    let v = fx.send("show version").await;
    assert_eq!(out(&v), "sw-fake#show version\nFake IOS, Version 1.0\nuptime is 5 weeks\nsw-fake#");
    assert_eq!((v["ended_by"].as_str(), v["end_is_certain"].as_bool()), (Some("prompt"), Some(true)));

    let v = fx.send("show run").await;
    let lines: Vec<String> = (0..15).map(|i| format!("line {i} of the configuration")).collect();
    assert!(out(&v).contains(&lines.join("\n")) && !out(&v).contains("More"), "{v:#}");
    // Page by page, and out of the pager.
    let v = ok(fx.m.send(&fx.who, None, "show run", None, Wanted { pages: Some(0), ..Default::default() }).await);
    assert_eq!(v["ended_by"], "pager");
    let v = ok(fx.m.read(&fx.who, None, Wanted { pages: Some(1), ..Default::default() }).await);
    assert!(v["ended_by"] == "pager" && out(&v).contains("line 9 ") && !out(&v).contains("line 0 "), "{v:#}");
    assert_eq!(ok(fx.keys(&["q"]).await)["ended_by"], "prompt");

    // A silence is no certain end; the rest comes with the next read.
    let v = fx.send("show slow").await;
    assert_eq!((v["ended_by"].as_str(), v["end_is_certain"].as_bool()), (Some("silence"), Some(false)), "{v:#}");
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let v = ok(fx.m.read(&fx.who, None, Wanted::default()).await);
    assert!(out(&v).contains("!!!!!\ndone") && v["ended_by"] == "prompt", "{v:#}");

    // The mode changes, the name stays: a certain end.
    let v = fx.send("configure terminal\nshutdown\nend").await;
    assert!(v["end_is_certain"] == true && v["current_line"] == "sw-fake#" && v["notes"].to_string().contains("take an interface"), "{v:#}");

    let v = fx.send("show ?").await;
    assert!(out(&v).contains("cold restart") && v["current_line"] == "sw-fake#show", "{v:#}");
    ok(fx.keys(&["C-c"]).await);

    let view = fx.m.terminal_handle(v["session"].as_str().unwrap()).unwrap().subscribe();
    let v = fx.send("exit").await;
    assert_eq!(v["ended_by"], "closed", "{v:#}");
    assert_eq!(close_reason(view).await, "connection_closed");
    let f = fx.m.send(&fx.who, None, "show version", None, Wanted::default()).await.expect_err("the session has ended");
    assert_eq!(f.kind, "no_session");
    let log = fx.audit();
    assert!(log.contains("console_connected") && log.contains("\"code\":\"connection_closed\"") && log.contains("console_password_prompt"));
    assert!(!log.contains(FAKE_PASSWORD) && !log.contains("fake-wrong"));
    assert!(fx.client.list_owned(true).await.unwrap().is_empty(), "the terminal is gone with its session");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_dangers_are_held_as_whole_lines_and_an_approval_counts_once() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;

    // In pieces: nothing is held before Enter, and then the whole line.
    ok(fx.keys(&["rel"]).await);
    ok(fx.keys(&["oad"]).await);
    let id = fx.held(fx.keys(&["Enter"]).await);
    let shown = format!("{:?}", fx.panel.pending());
    assert!(shown.contains("reload") && shown.contains("127.0.0.1") && shown.contains("ConsoleUnmeasured") && shown.contains("device-reload"), "{shown}");
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Cancel).unwrap();
    ok(fx.keys(&["C-c"]).await);
    // With the help between the pieces.
    ok(fx.keys(&["rel?"]).await);
    fx.held(fx.keys(&["oad", "Enter"]).await);
    ok(fx.keys(&["C-c"]).await);
    // `C-z` runs the line too.
    fx.held(fx.keys(&["do wr er", "C-z"]).await);
    // One line of a paste holds the whole paste.
    fx.held(fx.m.send(&fx.who, None, "conf t\nhostname fake\nend\nwr er", None, Wanted::default()).await);
    assert!(!seen.all().iter().any(|l| l.contains("hostname")), "nothing of it was sent: {:?}", seen.all());

    let id = fx.held(fx.m.send(&fx.who, None, "reload", None, Wanted::default()).await);
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    let v = ok(fx.m.send(&fx.who, None, "reload", Some(&id), Wanted::default()).await);
    assert_eq!((v["ended_by"].as_str(), v["current_line"].as_str()), (Some("question"), Some("Proceed with reload? [confirm]")), "{v:#}");
    // The answer belongs to the approval.
    ok(fx.keys(&["Enter"]).await);
    until(&seen, "reloading").await;
    let f = fx.m.send(&fx.who, None, "reload", Some(&id), Wanted::default()).await.expect_err("used");
    assert_ne!(f.kind, "held_for_approval");
    assert_eq!(seen.all().iter().filter(|l| *l == "reload").count(), 1);

    // A dangerous question of a command nobody knew: the yes is held, the no is not.
    fx.send("old prompt").await;
    fx.held(fx.keys(&["y"]).await);
    fx.held(fx.m.send(&fx.who, None, "", None, Wanted::default()).await);
    ok(fx.keys(&["n"]).await);
    assert!(seen.has("erase refused") && !seen.has("erased"));
    // A harmless question is answered.
    assert_eq!(fx.send("copy run start").await["ended_by"], "question");
    assert_eq!(fx.send("").await["ended_by"], "prompt");
    assert!(seen.has("filename ''"));

    fx.held(fx.keys(&["Break"]).await);
    let f = fx.keys(&["Break", "Enter"]).await.expect_err("alone");
    assert_eq!(f.kind, "usage");
    // At a shell behind the console the shell's rules apply.
    fx.send("linux").await;
    fx.held(fx.m.send(&fx.who, None, "rm -rf /srv/fake", None, Wanted::default()).await);
    ok(fx.m.send(&fx.who, None, "ls -l /srv", None, Wanted::default()).await);
}

/// What the device gets decides, not how a key is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_spelling_of_a_yes_is_held_and_a_no_passes() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    for no in [&["n"][..], &["C-c"], &["^C"], &["C-z"], &["Escape"]] {
        fx.send("old prompt").await;
        for yes in [&["Enter"][..], &["C-m"], &["C-j"], &["\r"], &["C-u", "y", "Enter"], &["n", "BSpace", "Enter"], &["Space"]] {
            fx.held(fx.keys(yes).await);
        }
        ok(fx.keys(no).await);
    }
    assert!(!seen.has("erased"), "{:?}", seen.all());
    // The line that `C-z` runs, in its other spelling.
    fx.held(fx.keys(&["do wr er", "^Z"]).await);

    assert_eq!(fx.send("junos reboot").await["ended_by"], "question");
    fx.held(fx.m.send(&fx.who, None, "yes", None, Wanted::default()).await);
    ok(fx.m.send(&fx.who, None, "no", None, Wanted::default()).await);
    assert!(seen.has("junos 'no'") && !seen.has("junos 'yes'"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_key_is_pressed_below_a_warning() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    let v = fx.send("wipe").await;
    assert_eq!(v["ended_by"], "question", "{v:#}");
    assert_eq!(ok(fx.m.read(&fx.who, None, Wanted::default()).await)["ended_by"], "question");
    // Any key is the yes, so also the keys that say no elsewhere.
    for key in [&["Space"][..], &["n"], &["q"], &["Escape"], &["C-z"], &["n", "Enter"]] {
        fx.held(fx.keys(key).await);
    }
    fx.held(fx.m.send(&fx.who, None, "n", None, Wanted::default()).await);
    assert!(!seen.has("wiped"));
    ok(fx.keys(&["C-c"]).await);
    assert!(seen.has("wipe left"), "{:?}", seen.all());
}

/// A shell whose prompt has an unknown form, after one that is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_prompt_may_be_a_shells() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    fx.send("strange shell").await;
    fx.held(fx.m.send(&fx.who, None, "systemctl stop fake", None, Wanted::default()).await);
    ok(fx.keys(&["systemctl "]).await);
    fx.held(fx.keys(&["stop fake", "Enter"]).await);
    ok(fx.keys(&["C-c"]).await);
    fx.send("shutdown").await;
    assert!(seen.has("shutdown") && !seen.all().iter().any(|l| l.contains("systemctl")), "{:?}", seen.all());
}

/// At a prompt that is not recognised nothing says that the approved command has ended: the next command does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_covers_the_questions_of_its_command_and_not_a_later_one() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    fx.send("strange shell").await;
    let line = "rm -rf /srv/fake";
    let id = fx.held(fx.m.send(&fx.who, None, line, None, Wanted::default()).await);
    fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
    assert_eq!(ok(fx.m.send(&fx.who, None, line, Some(&id), Wanted::default()).await)["ended_by"], "question");
    // An answer with another command typed ahead is more than the answer.
    fx.held(fx.keys(&["y", "Enter", "wipe", "Enter", "y"]).await);
    // Both questions of the command, and reading between them.
    assert_eq!(ok(fx.keys(&["y"]).await)["ended_by"], "question");
    ok(fx.m.read(&fx.who, None, Wanted::default()).await);
    assert_eq!(ok(fx.keys(&["y"]).await)["ended_by"], "silence");
    assert!(seen.has("first yes") && seen.has("second yes"), "{:?}", seen.all());
    assert_eq!(fx.send("wipe").await["ended_by"], "question");
    fx.held(fx.keys(&["y"]).await);
    ok(fx.keys(&["C-c"]).await);
    assert!(seen.has("wipe left") && !seen.has("wiped"), "{:?}", seen.all());
}

/// The answers to an approved command's question belong to the approval only as long as nobody else had the console.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_ends_when_the_control_changes() {
    let other = ConversationId::external("conversation-other").unwrap();
    for how in ["takeover", "release", "pause", "input"] {
        let (port, seen) = telnet_switch(false, false);
        let fx = fx().await;
        let v = fx.open(telnet(port)).await;
        let name = v["session"].as_str().unwrap().to_string();
        let id = fx.held(fx.m.send(&fx.who, None, "reload", None, Wanted::default()).await);
        fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        assert_eq!(ok(fx.m.send(&fx.who, None, "reload", Some(&id), Wanted::default()).await)["ended_by"], "question");
        let mut who = &fx.who;
        match how {
            "takeover" => {
                fx.m.takeover(&name, &other, Consent::Granted).unwrap();
                who = &other;
            }
            // It goes to another conversation and comes back.
            "release" => {
                fx.m.release(&fx.who, None).unwrap_or_else(|f| panic!("{}", f.message));
                ok(fx.m.read(&other, Some(&name), Wanted::default()).await);
                fx.m.release(&other, Some(&name)).unwrap_or_else(|f| panic!("{}", f.message));
            }
            _ => {
                assert!(fx.m.pause_by_user(&name, "user-test"));
                if how == "input" {
                    // One key ends the question, and another one of the same kind comes.
                    let id = fx.m.list()[0].id;
                    fx.m.window_input(id, b"n", 512).unwrap();
                    until(&seen, "reload refused").await;
                    fx.m.window_input(id, b"wipe\r", 512).unwrap();
                    until(&seen, "wipe").await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                assert!(fx.m.resume_by_user(&name));
            }
        }
        fx.held(fx.m.keys(who, Some(&name), &["y".to_string()], None, Wanted::default()).await);
        assert!(!seen.has("reloading") && !seen.has("wiped"), "{how}: {:?}", seen.all());
        fx.m.end_all("core_stopped", "the test ends").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_reads_only_its_own_part() {
    let (port, _seen) = telnet_switch(false, false);
    let fx = fx().await;
    let name = fx.open(telnet(port)).await["session"].as_str().unwrap().to_string();
    fx.send("show version").await;
    let all = Wanted { lines: Some(200), ..Default::default() };
    assert!(out(&ok(fx.m.read(&fx.who, None, all).await)).contains("uptime"), "its own lines, again");
    fx.m.release(&fx.who, None).unwrap_or_else(|f| panic!("{}", f.message));
    let other = ConversationId::external("conversation-other").unwrap();
    let v = ok(fx.m.read(&other, Some(&name), all).await);
    assert!(!v.to_string().contains("uptime") && v["current_line"] == "sw-fake#", "{v:#}");
    ok(fx.m.send(&other, Some(&name), "copy run start\nfake-name", None, Wanted::default()).await);
    let v = ok(fx.m.read(&other, Some(&name), all).await);
    assert!(out(&v).contains("Destination filename") && !out(&v).contains("uptime"), "{v:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_is_the_persons_and_nothing_else_goes_in_meanwhile() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    fx.person.answers.lock().unwrap().push(FAKE_PASSWORD);
    *fx.person.wait.lock().unwrap() = Duration::from_millis(1500);
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let asking = tokio::spawn(async move { m.send(&who, None, "enable", None, Wanted::default()).await });
    while fx.person.asked.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for r in [fx.keys(&["x"]).await, fx.m.send(&fx.who, None, "fake", None, Wanted::default()).await, fx.m.read(&fx.who, None, Wanted::default()).await] {
        assert_eq!(r.expect_err("the person is answering").kind, "password_question_open");
    }
    let v = ok(asking.await.unwrap());
    assert_eq!((v["password"].as_str(), v["ended_by"].as_str()), (Some("provided"), Some("prompt")), "{v:#}");
    assert!(seen.has("enable ok"), "{:?}", seen.all());

    // The person does not answer: the question stays, and only leaving it is possible.
    *fx.person.wait.lock().unwrap() = Duration::ZERO;
    let v = fx.send("enable").await;
    assert_eq!((v["password"].as_str(), v["ended_by"].as_str()), (Some("cancelled"), Some("password")), "{v:#}");
    assert_eq!(out(&v).matches("Password:").count(), 1, "{v:#}");
    let asked = fx.person.asked.lock().unwrap().len();
    assert_eq!(ok(fx.m.read(&fx.who, None, Wanted::default()).await)["ended_by"], "password");
    assert_eq!(fx.person.asked.lock().unwrap().len(), asked, "one question is asked once");
    assert_eq!(fx.m.send(&fx.who, None, "fake-guess", None, Wanted::default()).await.unwrap_err().kind, "password_prompt");
    assert_eq!(fx.keys(&["fake", "Enter"]).await.unwrap_err().kind, "password_prompt");
    assert_eq!(ok(fx.keys(&["C-c"]).await)["ended_by"], "prompt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_echoed_password_reaches_nobody() {
    let (port, _seen) = telnet_switch(true, true);
    let fx = fx().await;
    fx.person.answers.lock().unwrap().push(FAKE_PASSWORD);
    let v = ok(fx.m.connect(&fx.who, telnet(port), Some("fake-admin"), None, Wanted::default()).await);
    assert_eq!(v["ended_by"], "prompt", "{v:#}");
    assert!(!v.to_string().contains(FAKE_PASSWORD), "{v:#}");
    let v = ok(fx.m.read(&fx.who, None, Wanted { lines: Some(200), ..Default::default() }).await);
    assert!(!v.to_string().contains(FAKE_PASSWORD), "{v:#}");
    assert!(!fx.audit().contains(FAKE_PASSWORD));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serial_console_and_its_unplugging() {
    let (path, seen, device) = serial_switch();
    let fx = fx().await;
    let to = Destination::serial(path.to_str().unwrap(), &LineRequest { baud: Some(115_200), ..Default::default() }).unwrap();
    let v = fx.open(to.clone()).await;
    assert_eq!((v["interface"].as_str(), v["line_settings"].as_str(), v["encrypted"].as_bool(), v["current_line"].as_str()), (Some("serial"), Some("115200 8N1"), Some(true), Some("sw-fake#")), "{v:#}");
    let v = fx.send("show version").await;
    assert!(out(&v).contains("uptime is 5 weeks") && v["end_is_certain"] == true, "{v:#}");
    let f = fx.m.connect(&fx.who, to, None, None, Wanted::default()).await.expect_err("one at a time");
    assert_eq!(f.kind, "already_connected");
    // The adapter is unplugged: the pseudo-terminal's other end closes.
    let view = fx.m.terminal_handle(v["session"].as_str().unwrap()).unwrap().subscribe();
    fx.m.send(&fx.who, None, "exit", None, Wanted::default()).await.unwrap();
    device.join().unwrap();
    assert!(seen.has("exit"));
    for _ in 0..100 {
        if fx.m.list().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fx.m.list().is_empty());
    assert_eq!(close_reason(view).await, "port_gone");
    let log = fx.audit();
    assert!(log.contains("\"code\":\"port_gone\""), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persons_console_is_theirs_until_they_hand_it_over() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    let o = fx.m.open_person(PersonOpen { to: telnet(port), account: None, by: "user-test".into(), host_id: None, label: Some("core-sw.example.test".into()), size: (100, 30), attempt: Default::default() }).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!((o.session.as_str(), o.encrypted), (format!("user-core-sw-telnet-{port}").as_str(), false));
    until(&seen, "sub [31, 0, 100, 0, 30]").await;
    fx.m.window_resize(o.id, 90, 25).unwrap();
    until(&seen, "sub [31, 0, 90, 0, 25]").await;
    fx.m.window_input(o.id, b"show version\r", 512).unwrap();
    until(&seen, "show version").await;

    let (m, who) = (&fx.m, &fx.who);
    assert_eq!(m.connect(who, telnet(port), None, None, Wanted::default()).await.unwrap_err().kind, "person_session_open");
    assert_eq!(m.read(who, Some(&o.session), Wanted::default()).await.unwrap_err().kind, "person_session_open");
    assert_eq!(m.list_for(who)["sessions"][0]["state"], "HELD_BY_PERSON");

    m.request(&o.session, who).unwrap();
    m.window_input(o.id, b"half", 512).unwrap();
    assert!(matches!(m.hand_over(&o.session, who, 0).await, Err(HandOverError::NotReady(_))), "a half-typed line");
    m.window_input(o.id, b"\x03", 512).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    m.request(&o.session, who).unwrap();
    m.hand_over(&o.session, who, 0).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(m.window_input(o.id, b"x", 512).unwrap_err().code(), "session_handed_over");
    let v = ok(m.read(who, None, Wanted { lines: Some(100), ..Default::default() }).await);
    assert!(!out(&v).contains("uptime"), "nothing from before the hand-over: {v:#}");
    let v = ok(m.send(who, None, "show version", None, Wanted::default()).await);
    assert!(out(&v).contains("uptime"), "{v:#}");
    assert_eq!(m.disconnect(who, None).await.unwrap_err().kind, "person_session");

    m.take_back(&o.session, "user-test").unwrap();
    assert_eq!(m.send(who, Some(&o.session), "show version", None, Wanted::default()).await.unwrap_err().kind, "person_session_open");
    // The person's own hand: a BREAK is not held.
    m.break_by_user(&o.session).await.unwrap_or_else(|f| panic!("{}", f.message));
    until(&seen, "BRK").await;
    assert!(m.disconnect_by_user(&o.session, "user-test").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_stops_the_agent_and_lets_the_person_type() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    let v = fx.open(telnet(port)).await;
    let name = v["session"].as_str().unwrap().to_string();
    let id = fx.m.list()[0].id;
    assert_eq!(fx.m.window_input_allowed(id).unwrap_err().code(), "session_not_paused");
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let view = fx.m.terminal_handle(&name).unwrap().subscribe();
    let slow = tokio::spawn(async move { m.send(&who, None, "show slow\nshow version", None, Wanted::default()).await });
    until(&seen, "show slow").await;
    assert!(fx.m.pause_by_user(&name, "user-test"));
    let _ = slow.await.unwrap();
    assert!(!seen.has("show version"), "the next line of the agent did not follow");
    assert_eq!(fx.m.send(&fx.who, None, "show version", None, Wanted::default()).await.unwrap_err().kind, "paused");
    tokio::time::sleep(Duration::from_millis(3000)).await;
    // The person leaves a line; the agent's Enter is judged by what the screen shows.
    fx.m.window_input(id, b"reload", 512).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fx.m.resume_by_user(&name));
    fx.held(fx.keys(&["Enter"]).await);
    // Another conversation: not its session, and a takeover is the person's.
    let other = ConversationId::external("conversation-other").unwrap();
    assert_eq!(fx.m.read(&other, Some(&name), Wanted::default()).await.unwrap_err().kind, "held_by_other_conversation");
    assert_eq!(fx.m.end_all("core_stopped", "the core stops").await, 1);
    assert_eq!(close_reason(view).await, "core_stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_and_dead_servers() {
    let fx = fx().await;
    // Options without end, and nobody reads the answers.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let ask: Vec<u8> = (0..200u8).flat_map(|o| [255, 253, 31, 255, 254, 31, 255, 250, o, 255, 240]).collect();
        while c.write_all(&ask).is_ok() {}
    });
    let started = std::time::Instant::now();
    let r = fx.m.connect(&fx.who, telnet(port), None, Some("ai-flood"), Wanted { wait: Some(5), ..Default::default() }).await;
    assert!(started.elapsed() < Duration::from_secs(30), "{r:?}");
    // Nothing listens.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fx.m.connect(&fx.who, telnet(free), None, None, Wanted::default()).await.expect_err("refused");
    assert_eq!(f.kind, "connect_failed");
    // A silent port: said so, and no end is claimed.
    let (_device, path) = pair();
    let v = ok(fx.m.connect(&fx.who, Destination::serial(path.to_str().unwrap(), &LineRequest::default()).unwrap(), None, None, Wanted::default()).await);
    assert!(v["end_is_certain"] == false && v["notes"].to_string().contains("only after Enter"), "{v:#}");
    fx.m.end_all("core_stopped", "the test ends").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_menu_is_seen_as_text_and_its_entries_are_judged() {
    for serial in [false, true] {
        let (to, seen) = if serial {
            let (path, seen, _) = serial_switch();
            (Destination::serial(path.to_str().unwrap(), &LineRequest::default()).unwrap(), seen)
        } else {
            let (port, seen) = telnet_switch(false, false);
            (telnet(port), seen)
        };
        let fx = fx().await;
        fx.open(to).await;
        let v = fx.send("menu").await;
        let row = |v: &Value, n: usize| v["screen"].as_str().unwrap().lines().nth(n - 1).unwrap_or("").to_string();
        assert_eq!((v["ended_by"].as_str(), v["full_screen"].as_bool(), out(&v)), (Some("full_screen_program"), Some(true), ""), "{v:#}");
        assert_eq!((row(&v, 2).trim(), row(&v, 6).as_str()), ("Fake Switch Menu", "     Reboot Switch"), "{v:#}");
        assert_eq!((v["highlighted"][0]["row"].as_u64(), v["highlighted"][0]["text"].as_str()), (Some(4), Some("Status and Counters")), "{v:#}");
        assert!(!v.to_string().contains("FakeFake") && row(&v, 5).contains("Show the key ghp_[REDACTED"), "{v:#}");

        // A harmless entry, and one with a secret in its words.
        assert!(row(&ok(fx.keys(&["Enter"]).await), 20).contains("chosen: Status"));
        let v = ok(fx.keys(&["Down"]).await);
        assert!(v["highlighted"][0]["row"] == 5 && v["highlighted"][0]["text"].is_null() && row(&v, 5).contains("ghp_[REDACTED") && !v.to_string().contains("FakeFake"), "{v:#}");
        // Two keys at once: nobody has seen where Enter lands.
        let several = fx.menu(&fx.held(fx.keys(&["Down", "Enter"]).await));
        assert!(several["how"] == "several" && several["words"] == "Reboot Switch" && several["unread"].is_null(), "{several}");
        ok(fx.keys(&["Down"]).await);
        let one = fx.menu(&fx.held(fx.keys(&["Enter"]).await));
        assert_eq!(one, json!({"how": "highlighted", "key": null, "words": "Reboot Switch", "question": null, "unread": null, "row": null, "says": "the highlighted menu entry: Reboot Switch"}));
        for keys in [&["Enter"][..], &["C-m"], &["Space"]] {
            fx.held(fx.keys(keys).await);
        }
        fx.held(fx.m.send(&fx.who, None, "", None, Wanted::default()).await);
        let id = fx.held(fx.keys(&["Enter"]).await);
        assert!(fx.panel.pending().iter().any(|p| format!("{:?}", p.report).contains("Reboot Switch")));
        fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        // The approval is for this entry: not for the one that the highlight has moved to.
        ok(fx.keys(&["Up"]).await);
        let f = fx.m.keys(&fx.who, None, &["Enter".to_string()], Some(&id), Wanted::default()).await.unwrap_err();
        assert_eq!(f.kind, "approval_not_valid", "{}", f.message);
        assert!(!seen.has("chosen: Reboot Switch"));
        ok(fx.keys(&["Down"]).await);
        let id = fx.held(fx.keys(&["Enter"]).await);
        fx.panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        let v = ok(fx.m.keys(&fx.who, None, &["Enter".to_string()], Some(&id), Wanted::default()).await);
        assert!(seen.has("chosen: Reboot Switch") && row(&v, 20).contains("chosen: Reboot"), "{v:#}");

        let v = ok(fx.keys(&["q"]).await);
        assert!(v["ended_by"] == "prompt" && v.get("screen").is_none() && v["current_line"] == "sw-fake#", "{v:#}");
        let v = ok(fx.m.read(&fx.who, None, Wanted { as_shown: true, ..Default::default() }).await);
        assert!(v["full_screen"] == false && v["screen"].as_str().unwrap().contains("sw-fake#"), "{v:#}");
        assert!(!fx.audit().contains("FakeFake"));
        fx.m.end_all("core_stopped", "the test ends").await;
    }
}

/// A menu whose entries have numbers that act at once, and one of which is highlighted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_number_is_judged_as_the_device_gets_it() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    fx.open(telnet(port)).await;
    assert!(fx.send("menu numbers").await["screen"].as_str().unwrap().contains("3. Reboot Switch"));
    let told = || fx.panel.pending().iter().any(|p| format!("{:?}", p.report).contains("Reboot Switch"));
    for keys in [&["3", "Return"][..], &["3", "KPEnter"], &["3", "C-m"], &["3", "C-j"], &["C-u", "3", "Enter"], &["x", "BSpace", "3", "Enter"], &["3", "y"], &["3", "3"], &["1", "3"]] {
        fx.held(fx.keys(keys).await);
        assert!(told(), "{keys:?}");
    }
    let typed = fx.menu(&fx.held(fx.keys(&["3"]).await));
    assert_eq!(typed, json!({"how": "typed", "key": "3", "words": "Reboot Switch", "question": null, "unread": null, "row": null, "says": "menu entry 3: Reboot Switch"}));
    // A secret in the words of an entry.
    let secret = fx.menu(&fx.held(fx.keys(&["2"]).await));
    assert!(secret["words"].as_str().unwrap().starts_with("Delete the key ghp_[REDACTED"), "{secret}");
    assert!(!fx.audit().contains("FakeFake") && !format!("{:?}", fx.panel.pending()).contains("FakeFake"));
    // The digit is harmless, the Enter behind another key is not.
    fx.held(fx.keys(&["1", "Enter", "Down", "Enter"]).await);
    assert!(!seen.has("chosen: Status and Counters") && !seen.has("chosen: Reboot Switch"), "{:?}", seen.all());
    assert!(ok(fx.keys(&["1"]).await)["screen"].as_str().unwrap().contains("chosen: Status"));
    ok(fx.keys(&["Down"]).await);
    ok(fx.keys(&["Down"]).await);
    fx.held(fx.keys(&["Enter", "1"]).await);
    ok(fx.keys(&["1"]).await);
    ok(fx.keys(&["4"]).await);
    assert!(!seen.has("chosen: Reboot Switch"));
    ok(fx.keys(&["q"]).await);
    fx.m.end_all("core_stopped", "the test ends").await;
}

/// The menu stands where the password question was, and what the device echoed of the password is nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_menu_behind_a_password_question_is_whole() {
    for program in ["menu login", "menu alt login"] {
        let (port, seen) = telnet_switch(false, true);
        let fx = fx().await;
        fx.open(telnet(port)).await;
        fx.person.answers.lock().unwrap().push(FAKE_PASSWORD);
        let v = fx.send(program).await;
        let screen = v["screen"].as_str().unwrap_or_default();
        assert!(seen.has("menu login ok") && v["password"] == "provided", "{program}: {v:#}");
        assert!(["Fake Switch Menu", "Status and Counters", "Reboot Switch", "Logout"].iter().all(|w| screen.contains(w)), "{program}: {v:#}");
        ok(fx.keys(&["Down"]).await);
        ok(fx.keys(&["Down"]).await);
        fx.held(fx.keys(&["Enter"]).await);
        ok(fx.keys(&["q"]).await);
        let v = ok(fx.m.read(&fx.who, None, Wanted { lines: Some(200), as_shown: true, ..Default::default() }).await);
        assert!(!v.to_string().contains(FAKE_PASSWORD) && v["screen"].as_str().unwrap().contains("sw-fake#"), "{program}: {v:#}");
        assert!(!fx.audit().contains(FAKE_PASSWORD));
        fx.m.end_all("core_stopped", "the test ends").await;
    }
}

/// A page has no lines whose number says when they were written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_from_before_a_conversation_got_the_console_is_withheld() {
    for program in ["menu", "menu alt"] {
        let (port, seen) = telnet_switch(false, false);
        let fx = fx().await;
        let name = fx.open(telnet(port)).await["session"].as_str().unwrap().to_string();
        fx.send("show version").await;
        assert!(fx.send(program).await["screen"].as_str().unwrap().contains("Reboot Switch"));
        ok(fx.keys(&["Down"]).await);
        ok(fx.keys(&["Down"]).await);
        fx.m.release(&fx.who, None).unwrap_or_else(|f| panic!("{}", f.message));

        let other = ConversationId::external("conversation-other").unwrap();
        let secret = |v: &Value| ["Reboot", "Status", "Fake Switch", "uptime"].iter().any(|w| v.to_string().contains(w));
        let key = |k: &str| {
            let (m, other, name, k) = (&fx.m, &other, &name, [k.to_string()]);
            async move { m.keys(other, Some(name), &k, None, Wanted::default()).await }
        };
        for as_shown in [false, true] {
            let v = ok(fx.m.read(&other, Some(&name), Wanted { lines: Some(200), as_shown, ..Default::default() }).await);
            assert!(v["screen_withheld"] == true && v["full_screen"] == true && !secret(&v) && v["notes"].to_string().contains("before this conversation"), "{program}: {v:#}");
        }
        // The highlighted entry is risky: held, and its words are the person's only.
        let f = key("Enter").await.unwrap_err();
        assert!(f.kind == "held_for_approval" && !f.message.contains("Reboot") && !serde_json::to_string(&f.data).unwrap().contains("Reboot"), "{program}: {}", f.message);
        let menu = fx.menu(f.data["approval"].as_str().unwrap());
        assert!(menu["words"].is_null() && menu["unread"] == "hidden" && menu["row"] == 6 && !menu.to_string().contains("Reboot"), "{program}: {menu}");
        assert!(!seen.has("chosen: Reboot Switch"));
        // A key that redraws the old page does not make it theirs.
        let v = ok(key("Up").await);
        assert!(v["screen_withheld"] == true && !secret(&v), "{program}: {v:#}");
        // The program has left. What stood on the screen stays hidden, what follows is theirs, also a page.
        let v = ok(key("q").await);
        assert!(!secret(&v) && v["current_line"] == "sw-fake#", "{program}: {v:#}");
        let v = ok(fx.m.read(&other, Some(&name), Wanted { lines: Some(200), as_shown: true, ..Default::default() }).await);
        assert!(!secret(&v) && v["screen"].as_str().unwrap().contains("sw-fake#"), "{program}: {v:#}");
        if program == "menu alt" {
            // The page is still in the terminal, and showing it again does not make it theirs.
            let v = ok(fx.m.send(&other, Some(&name), "menu back", None, Wanted::default()).await);
            assert!(v["full_screen"] == true && !secret(&v), "{v:#}");
            ok(key("q").await);
        }
        let v = ok(fx.m.send(&other, Some(&name), program, None, Wanted::default()).await);
        assert!(v["screen"].as_str().unwrap().contains("Reboot Switch") && !v.to_string().contains("uptime"), "{program}: {v:#}");
        ok(key("q").await);
        let v = ok(fx.m.send(&other, Some(&name), "show version", None, Wanted::default()).await);
        assert!(out(&v).contains("uptime"), "{program}: {v:#}");
        fx.m.end_all("core_stopped", "the test ends").await;
    }
}

/// What the person did before they handed the console over is theirs, with a full-screen program too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_of_the_person_is_withheld_after_the_hand_over() {
    let (port, seen) = telnet_switch(false, false);
    let fx = fx().await;
    let o = fx.m.open_person(PersonOpen { to: telnet(port), account: None, by: "user-test".into(), host_id: None, label: Some("core-sw.example.test".into()), size: (100, 30), attempt: Default::default() }).await.unwrap_or_else(|f| panic!("{}", f.message));
    until(&seen, "sub [31, 0, 100, 0, 30]").await;
    fx.m.window_input(o.id, b"menu\r", 512).unwrap();
    until(&seen, "menu").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    fx.m.request(&o.session, &fx.who).unwrap();
    fx.m.hand_over(&o.session, &fx.who, 0).await.unwrap_or_else(|e| panic!("{e:?}"));
    let v = ok(fx.m.read(&fx.who, None, Wanted { lines: Some(100), as_shown: true, ..Default::default() }).await);
    assert!(v["screen_withheld"] == true && !v.to_string().contains("Reboot"), "{v:#}");
    let v = ok(fx.keys(&["q"]).await);
    assert!(!v.to_string().contains("Reboot") && v["current_line"] == "sw-fake#", "{v:#}");
    assert!(fx.send("menu").await["screen"].as_str().unwrap().contains("Reboot Switch"));
    fx.m.end_all("core_stopped", "the test ends").await;
}

/// Removes the container of the test, however it ends.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["rm", "-fv", &self.0]).output();
    }
}

/// A real server (busybox telnetd with a login, `tests/console-telnetd`) on 127.0.0.1. Without docker the test prints SKIP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_real_telnet_server_from_the_login_to_the_logout() {
    const PASSWORD: &str = "test-only-fake-telnet-pw";
    let docker = |args: &[&str]| std::process::Command::new("docker").args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if docker(&["version", "--format", "{{.Server.Version}}"]).is_none() {
        println!("SKIP: docker is not available");
        return;
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/console-telnetd");
    docker(&["build", "-q", "-t", "partnerit-console-telnetd:test", dir]).expect("the image");
    let c = Container(format!("partnerit-console-telnetd-{}", std::process::id()));
    docker(&["run", "-d", "--name", &c.0, "-p", "127.0.0.1::23", "partnerit-console-telnetd:test"]).expect("the container");
    let port: u16 = docker(&["port", &c.0, "23/tcp"]).unwrap().lines().find_map(|l| l.strip_prefix("127.0.0.1:")?.parse().ok()).expect("its port");
    tokio::time::sleep(Duration::from_secs(1)).await;

    let fx = fx().await;
    fx.person.answers.lock().unwrap().push(PASSWORD);
    let v = ok(fx.m.connect(&fx.who, telnet(port), Some("tester"), None, Wanted::default()).await);
    assert_eq!((v["password"].as_str(), v["ended_by"].as_str()), (Some("provided"), Some("prompt")), "{v:#}");
    let session = v["session"].as_str().unwrap().to_string();
    let view = fx.m.terminal_handle(&session).unwrap().subscribe();
    let v = fx.send("echo $((40 + 2)); stty size").await;
    assert!(out(&v).contains("\n42\n") && out(&v).contains("50 160") && v["ended_by"] == "prompt", "the size reached the server: {v:#}");
    // A shell's own rules at a shell's prompt.
    fx.held(fx.m.send(&fx.who, None, "rm -rf /home/tester/*", None, Wanted::default()).await);
    let v = fx.send("exit").await;
    assert_eq!(v["ended_by"], "closed", "{v:#}");
    // The server ended it, and the window's tab is told so.
    assert_eq!(close_reason(view).await, "connection_closed");
    let log = fx.audit();
    assert!(log.contains("\"code\":\"connection_closed\"") && !log.contains(PASSWORD), "{log}");
}
