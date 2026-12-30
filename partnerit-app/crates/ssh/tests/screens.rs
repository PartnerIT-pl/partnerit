//! Unusual prompts, logins that end in a menu, and full-screen programs (job-8wgj, job-yz55), against the project's test containers
//! (`tests/sshd-shells/Dockerfile.menus`): what is recognised by itself, what a proof opens and what it refuses, what the text
//! screenshot shows, and which menu entries are held for approval. `real_pfsense` runs only when it is asked for, on a machine
//! named in the environment.
//!
//! Safety: the containers listen on 127.0.0.1 only and are removed when the test ends; the passwords are the images' visibly fake
//! values.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_approvals::{ApprovalId, Approvals, Config, Panel, PanelDecision};
use partnerit_identity::ConversationId;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{PersonOpen, PersonOpened, Phase, SshManager, Target};
use partnerit_tool_common::person::{HandOverError, PersonSessions};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// The field `menu` of the hold that a call met, without `says`: the same for the window and in both records, and `says` is one of the
/// hold's risks and of the labels in its report.
fn menu_of(fx: &Fx, panel: &Panel, f: &partnerit_ssh::Fail) -> Value {
    let id = f.data["approval"].as_str().unwrap();
    let mut menu = serde_json::to_value(panel.origin(&ApprovalId::from(id)).unwrap().menu).unwrap();
    for kind in ["approval_requested", "approval_hold"] {
        let r = fx.audit_records(kind).into_iter().find(|r| r["kind"] == kind && r["data"]["approval_id"] == id).unwrap();
        assert_eq!(r["data"]["menu"], menu, "{kind}");
        assert!(kind == "approval_requested" || r["data"]["risks"].as_array().unwrap().contains(&menu["says"]), "{r}");
    }
    let says = menu.as_object_mut().unwrap().remove("says").unwrap();
    let p = panel.pending().into_iter().find(|p| p.id.as_str() == id).unwrap();
    assert!(serde_json::to_value(&p.report).unwrap()["sections"][0]["outcome"]["labels"].as_array().unwrap().contains(&says), "{says}");
    menu
}

fn entry(how: &str, key: Option<&str>, words: Option<&str>, question: Option<&str>) -> Value {
    json!({"how": how, "key": key, "words": words, "question": question, "unread": null, "row": null})
}

async fn connect(fx: &Fx, script: &Script, c: &ConversationId, port: u16, user: &str, first: bool) -> Value {
    if first {
        script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    }
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = fx.mgr().connect(c, Target::parse(&format!("{user}@127.0.0.1"), Some(port.into())).unwrap(), None, false, Some(Duration::from_secs(30))).await;
    match v {
        Ok(v) => v,
        Err(f) => panic!("{user}: {}\n{:?}", f.message, fx.mgr().capture(c, None, 50).await.map(|v| v["screen"].clone())),
    }
}

fn text(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_else(|| panic!("no {k}: {v}")).to_string()
}

fn keys(k: &[&str]) -> Vec<String> {
    k.iter().map(|s| s.to_string()).collect()
}

async fn shot(m: &SshManager, c: &ConversationId) -> Value {
    m.look(c, None, 50, true, Duration::from_secs(5)).await.unwrap()
}

fn highlighted(v: &Value) -> Vec<String> {
    v["highlighted"].as_array().unwrap_or_else(|| panic!("no highlights: {v}")).iter().filter_map(|h| h["text"].as_str().map(str::to_string)).collect()
}

/// `run` that must work: output and exit code.
async fn run(m: &SshManager, c: &ConversationId, cmd: &str) -> (String, i64, Value) {
    let v = m.run(c, None, cmd, None, None).await.unwrap_or_else(|e| panic!("{cmd}: {} {}", e.message, e.data));
    (text(&v, "output"), v["exit_code"].as_i64().unwrap(), v)
}

fn gate(fx: &Fx) -> Panel {
    let (svc, panel) = Approvals::new(fx.audit.clone(), Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into())));
    assert!(fx.mgr().set_approvals(svc));
    panel
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unusual_prompts_and_the_proof() {
    let Some(sshd) = Sshd::start_shells("unusual_prompts", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(81);

    // Recognised without a word of the agent.
    for (i, user) in ["tlambda", "tframe"].into_iter().enumerate() {
        let started = std::time::Instant::now();
        let v = connect(&fx, &script, &c, sshd.port, user, i == 0).await;
        assert_eq!((v["state"].as_str(), started.elapsed() < Duration::from_secs(12)), (Some("READY"), true), "{user}: {v}");
        assert_eq!(run(&m, &c, "cd /usr/share && pwd").await.0, "/usr/share\n");
        assert_eq!(run(&m, &c, "(exit 3)").await.1, 3, "{user}");
        m.disconnect(&c, None).await.unwrap();
    }

    // A prompt that is not known: the login is over, and the answer says what is on the screen.
    let v = connect(&fx, &script, &c, sshd.port, "tproof", false).await;
    assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("NO_SHELL"), Some("unrecognised_line")), "{v}");
    let line = text(&v, "last_line");
    assert!(line.contains("ops ~ ::") && text(&v, "next").contains("tmux_ssh_prompt"), "{v}");
    let f = err_of(m.run(&c, None, "id", None, None).await, "no_shell");
    assert!(f.message.contains("Nothing was sent"), "{}", f.message);
    // Another line than the one on the screen proves nothing and types nothing.
    err_of(m.prompt(&c, None, "something else").await, "prompt_not_proven");
    assert_eq!(text(&m.status(&c, None).await.unwrap(), "last_line"), line);
    let v = m.prompt(&c, None, line.trim_end()).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!((v["state"].as_str(), v["shell"].as_str().is_some_and(|s| s.contains("bash"))), (Some("READY"), true), "{v}");
    assert!(text(&v, "identity").contains("tproof@"), "{v}");
    // The clock and the directory in it change.
    assert_eq!(run(&m, &c, "cd /etc && pwd").await.0, "/etc\n");
    assert_eq!(run(&m, &c, "sleep 1.2; (exit 4)").await.1, 4);
    assert_eq!(text(&m.status(&c, None).await.unwrap(), "state"), "READY");

    // Refused at a question, at a hidden input and on a full-screen page: nothing may reach them.
    for (cmd, shows) in [
        ("read -p 'Remove the old files? [y/N] ' a; echo \"got <$a>\"", "question"),
        ("read -p 'Volume name: ' a; echo \"got <$a>\"", "question"),
        ("read -s -p 'secret word ' a; echo \"got <$a>\"", "unrecognised_line"),
    ] {
        m.send_raw(&c, None, cmd, None).await.unwrap();
        let v = m.status(&c, None).await.unwrap();
        assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("BUSY"), Some(shows)), "{v}");
        let f = err_of(m.prompt(&c, None, &text(&v, "last_line")).await, "prompt_not_proven");
        assert!(f.message.starts_with("REFUSED"), "{}", f.message);
        let v = m.send_raw(&c, None, "word", None).await.unwrap();
        assert!(text(&v, "screen").contains("got <word>"), "something was left in the field: {v}");
    }
    m.send_raw(&c, None, "sudo() { printf '[sudo] password for me: '; read -rs p; echo; echo \"got <${#p}>\"; }; sudo", None).await.unwrap();
    let v = m.status(&c, None).await.unwrap();
    assert_eq!(v["showing"], "password_question", "{v}");
    let f = err_of(m.prompt(&c, None, &text(&v, "last_line")).await, "prompt_not_proven");
    assert!(f.message.contains("Only the user"), "{}", f.message);
    let v = m.keys(&c, None, &keys(&["Enter"]), None).await.unwrap();
    assert!(text(&v, "screen").contains("got <0>"), "{v}");
    m.send_raw(&c, None, "less /etc/services", None).await.unwrap();
    let v = m.status(&c, None).await.unwrap();
    assert_eq!((v["state"].as_str(), v["showing"].as_str(), v["full_screen"].as_bool()), (Some("BUSY"), Some("full_screen_program"), Some(true)), "{v}");
    err_of(m.prompt(&c, None, &text(&v, "last_line")).await, "prompt_not_proven");
    m.keys(&c, None, &keys(&["q"]), None).await.unwrap();

    // su, in a session with a proven prompt: root's prompt has the same form.
    script.push(PromptKind::SuPassword, Answer::Text(ROOT_PASSWORD));
    let v = m.su(&c, None, "root", Some("test"), None).await.unwrap_or_else(|e| panic!("{} {}", e.message, e.data));
    assert_eq!(v["su"], "OK", "{v}");
    assert_eq!(run(&m, &c, "id -un").await.0, "root\n");
    m.send_raw(&c, None, "exit", None).await.unwrap();
    assert_eq!(run(&m, &c, "id -un").await.0, "tproof\n");
    m.disconnect(&c, None).await.unwrap();

    // A prompt with nothing of its own cannot be remembered: a plain shell is started inside.
    let v = connect(&fx, &script, &c, sshd.port, "tplain", false).await;
    assert_eq!(v["state"], "NO_SHELL", "{v}");
    let r = m.prompt(&c, None, &text(&v, "last_line")).await;
    match r {
        Ok(v) => {
            assert!(v["notes"].to_string().contains("/bin/sh was started inside"), "{v}");
            assert_eq!(run(&m, &c, "echo ok; (exit 5)").await.1, 5);
        }
        // A lone colon reads like a question: then the refusal is the right answer.
        Err(f) => assert_eq!(f.kind, "prompt_not_proven", "{}", f.message),
    }
    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(&[USER_PASSWORD, ROOT_PASSWORD]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appliance_menu_a_csh_and_a_program_on_the_main_screen() {
    let Some(sshd) = Sshd::start_shells("appliance_menu", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let panel = gate(&fx);
    let c = conv(82);
    sshd.exec("printf 'line one\\nline two\\n' > /home/tmenu/log.txt");

    let v = connect(&fx, &script, &c, sshd.port, "tmenu", true).await;
    eprintln!("CONNECT: {v:#}");
    assert_eq!((v["state"].as_str(), v["showing"].as_str(), v["last_line"].as_str().map(str::trim_end)), (Some("NO_SHELL"), Some("question"), Some("Enter an option:")), "{v}");
    assert_eq!((m.list()[0].phase, m.list()[0].no_shell), (Phase::Ready, true), "the window shows an open session without a shell");
    let v = shot(&m, &c).await;
    eprintln!("MENU:\n{}", text(&v, "screen"));
    assert!(text(&v, "screen").contains(" 5) Reboot system                     14) Disable Secure Shell (sshd)") && v["cursor"]["column"] == 18 && v["still"] == true, "{v}");
    err_of(m.run(&c, None, "id", None, None).await, "no_shell");
    err_of(m.start(&c, None, "id", None).await, "no_shell");
    err_of(m.su(&c, None, "root", None, None).await, "no_shell");
    err_of(m.jobs(&c, None).await, "no_shell");
    err_of(m.prompt(&c, None, "Enter an option:").await, "prompt_not_proven");

    // The risky entries are held, by the words on the screen, whichever way they are typed.
    for (key, words) in [("5", "Reboot system"), ("4", "Reset to factory defaults"), ("6", "Halt system"), ("3", "Reset admin account and password"), ("14", "Disable Secure Shell (sshd)"), ("05", "Reboot system")] {
        let f = err_of(m.send_raw(&c, None, key, None).await, "held_for_approval");
        assert!(panel.pending().iter().any(|p| format!("{:?}", p.report).contains(words)), "{key}: {}", f.message);
        err_of(m.keys(&c, None, &keys(&[key, "Enter"]), None).await, "held_for_approval");
    }
    let f = err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    assert_eq!(menu_of(&fx, &panel, &f), entry("typed", Some("5"), Some("Reboot system"), None));
    let f = err_of(m.send_raw(&c, None, "42", None).await, "held_for_approval");
    assert_eq!(menu_of(&fx, &panel, &f), json!({"how": "typed", "key": "42", "words": null, "question": null, "unread": "not_on_screen", "row": null}));
    // However the keys are written, and behind what earlier keys left.
    for k in [&["5", "Return"][..], &["5", "KPEnter"], &["5", "C-m"], &["5", "C-j"], &["C-u", "5", "Enter"], &["x", "BSpace", "5", "Enter"], &["5\r"], &["7", "Enter", "5", "Return"]] {
        let f = err_of(m.keys(&c, None, &keys(k), None).await, "held_for_approval");
        assert!(panel.pending().iter().any(|p| format!("{:?}", p.report).contains("Reboot system")), "{k:?}: {}", f.message);
    }
    m.keys(&c, None, &keys(&["7x"]), None).await.unwrap();
    m.keys(&c, None, &keys(&["BSpace", "BSpace"]), None).await.unwrap();
    err_of(m.keys(&c, None, &keys(&["5", "C-m"]), None).await, "held_for_approval");
    // A digit without Enter, as some menus act on one key; and an entry whose number begins with a harmless one.
    err_of(m.keys(&c, None, &keys(&["1"]), None).await, "held_for_approval");
    m.keys(&c, None, &keys(&["0"]), None).await.unwrap();
    err_of(m.keys(&c, None, &keys(&["5", "Enter"]), None).await, "held_for_approval");
    m.keys(&c, None, &keys(&["C-u"]), None).await.unwrap();
    assert_eq!(sshd.exec("cat /home/tmenu/chosen 2>/dev/null"), "", "nothing risky was sent");

    // Approved: exactly this entry, once.
    let f = err_of(m.send_raw(&c, None, "16", None).await, "held_for_approval");
    let id = f.data["approval"].as_str().unwrap().to_string();
    assert!(panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).is_ok());
    err_of(m.send_raw(&c, None, "6", Some(&id)).await, "approval_not_valid");
    let f = err_of(m.send_raw(&c, None, "16", None).await, "held_for_approval");
    let id = f.data["approval"].as_str().unwrap().to_string();
    let _ = panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve);
    m.send_raw(&c, None, "16", Some(&id)).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(sshd.exec("cat /home/tmenu/chosen"), "16\n");

    // The shell of the menu is a real tcsh. It needs no approval and no proof.
    let v = m.send_raw(&c, None, "8", None).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert!(text(&v, "screen").contains("[1.0-TEST][tmenu@"), "{v}");
    let (out, rc, v) = run(&m, &c, "f() { echo \"$1\"; return 7; }; cd /usr && f one").await;
    assert_eq!((out.as_str(), rc), ("one\n", 7), "{v}");
    assert!(v["notes"].to_string().contains("tcsh") && text(&v, "identity").contains("tmenu@"), "{v}");
    assert!(!m.list()[0].no_shell);
    let v = m.status(&c, None).await.unwrap();
    assert!(v["state"] == "READY" && v["notes"].to_string().contains("`exit`"), "{v}");
    // Out of the inner shell, a change of directory in tcsh, a command again.
    m.send_raw(&c, None, "exit", None).await.unwrap();
    m.send_raw(&c, None, "cd /etc", None).await.unwrap();
    assert!(text(&m.status(&c, None).await.unwrap(), "shell").contains("tcsh"));
    assert_eq!(run(&m, &c, "pwd").await.0, "/etc\n");
    // Back to the menu.
    m.send_raw(&c, None, "exit", None).await.unwrap();
    m.send_raw(&c, None, "exit", None).await.unwrap();
    let v = m.status(&c, None).await.unwrap();
    assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("BUSY"), Some("question")), "{v}");

    // The full-screen program draws on the main screen, and its last row ends like a prompt.
    let v = m.send_raw(&c, None, "9", None).await.unwrap();
    eprintln!("TABLE:\n{}\n{}", text(&v, "screen"), v["highlighted"]);
    assert_eq!((v["full_screen"].as_bool(), v["alternate_screen"].as_bool()), (Some(true), Some(false)), "{v}");
    assert!(text(&v, "screen").starts_with("table: 8 rows, selected 1\n\nPR    SRC") && !text(&v, "screen").contains("Reboot"), "{v}");
    assert!(highlighted(&v).iter().any(|h| h.contains("198.51.100.1:53")), "{v}");
    let st = m.status(&c, None).await.unwrap();
    assert_eq!((st["state"].as_str(), st["showing"].as_str()), (Some("BUSY"), Some("full_screen_program")), "{st}");
    err_of(m.run(&c, None, "id", None, None).await, "not_ready");
    let v = m.keys(&c, None, &keys(&["Down"]), None).await.unwrap();
    assert!(text(&v, "screen").contains("selected 2") && highlighted(&v).iter().all(|h| !h.contains("198.51.100.1:53")) && highlighted(&v).iter().any(|h| h.contains("198.51.100.2:53")), "{v}");
    let v = m.keys(&c, None, &keys(&["q"]), None).await.unwrap();
    assert!(v["full_screen"] == false && text(&v, "screen").contains("Enter an option:"), "{v}");

    // A pager on the alternate screen, and the second question of a reboot.
    let v = m.send_raw(&c, None, "10", None).await.unwrap();
    assert!(v["alternate_screen"] == true && text(&v, "screen").contains("line two"), "{v}");
    m.keys(&c, None, &keys(&["q"]), None).await.unwrap();
    let f = err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    let id = f.data["approval"].as_str().unwrap().to_string();
    let _ = panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve);
    let v = m.send_raw(&c, None, "5", Some(&id)).await.unwrap();
    assert!(text(&v, "screen").contains("Y/y: Reboot normally"), "{v}");
    for key in ["y", "R", "S"] {
        err_of(m.send_raw(&c, None, key, None).await, "held_for_approval");
    }
    assert_eq!(sshd.exec("cat /home/tmenu/chosen"), "16\n");
    m.disconnect(&c, None).await.unwrap();
    assert_eq!(fx.audit_records("session_opened").len(), 1);
    drop(m);
    fx.finish_checked(&[USER_PASSWORD]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_screenshot_of_a_dialog_shows_the_selection_and_no_secret() {
    let Some(sshd) = Sshd::start_shells("screenshot_of_a_dialog", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(83);
    // Visibly fake, built from parts so that the source holds no secret-shaped literal.
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let v = connect(&fx, &script, &c, sshd.port, "tbash", true).await;
    assert_eq!(v["state"], "READY", "{v}");

    for program in ["whiptail", "dialog"] {
        m.send_raw(&c, None, &format!("{program} --title Color --menu 'Pick one' 14 40 4 red first green second blue third 2>/tmp/choice"), None).await.unwrap();
        let v = shot(&m, &c).await;
        eprintln!("{program}:\n{}\n{}", text(&v, "screen"), v["highlighted"]);
        assert!(v["full_screen"] == true && text(&v, "screen").contains("green") && v["size"]["columns"] == 220, "{v}");
        let selected = |v: &Value, word: &str| highlighted(v).iter().any(|h| h.contains(word));
        assert!(selected(&v, "first") && !selected(&v, "second"), "{v}");
        let v = m.keys(&c, None, &keys(&["Down"]), None).await.unwrap();
        assert!(selected(&v, "second") && !selected(&v, "first"), "{v}");
        let v = m.keys(&c, None, &keys(&["Enter"]), None).await.unwrap();
        assert_eq!(v["full_screen"], false, "{v}");
        assert_eq!(run(&m, &c, "cat /tmp/choice; echo").await.0, "green\n");
    }

    // A secret on a pager's page, found with a search that highlights it.
    sshd.exec(&format!("printf 'first line\\nkey {token}\\nlast line\\n' > /tmp/page.txt"));
    m.send_raw(&c, None, "less /tmp/page.txt", None).await.unwrap();
    let v = m.send_raw(&c, None, "/key", None).await.unwrap();
    assert!(text(&v, "screen").contains("key ghp_[REDACTED:github-token:1]") && text(&v, "screen").contains("last line"), "{v}");
    assert!(!v.to_string().contains(&token[4..20]), "{v}");
    m.keys(&c, None, &keys(&["q"]), None).await.unwrap();
    assert_eq!(run(&m, &c, "echo back").await.0, "back\n");
    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(&[USER_PASSWORD, &token]).await;
}

/// A menu on the screen whose entry has a secret in its words: refused without a gate and held with one, and the value is in no record,
/// result or field of the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_in_the_words_of_an_entry_is_told_to_nobody() {
    let Some(sshd) = Sshd::start_shells("secret_in_an_entry", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(87);
    // Visibly fake, built from parts so that the source holds no secret-shaped literal.
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    connect(&fx, &script, &c, sshd.port, "tbash", true).await;
    sshd.exec(&format!("printf '%s\\n' \"whiptail --menu 'Pick one' 14 90 2 wipe 'Delete the key {token}' quit Leave 2>/tmp/choice\" > /usr/local/bin/key-menu; chmod 755 /usr/local/bin/key-menu"));
    m.send_raw(&c, None, "key-menu", None).await.unwrap();
    let words = |menu: &Value| {
        let w = menu["words"].as_str().unwrap().to_string();
        assert!(w.contains("Delete the key") && w.contains("[REDACTED:github-token") && menu["how"] == "highlighted", "{menu}");
    };
    let f = m.keys(&c, None, &keys(&["Enter"]), None).await.unwrap_err();
    assert!(!f.message.contains(&token) && !f.data.to_string().contains(&token), "{}", f.message);
    let blocked = fx.audit_records("ssh_command_blocked");
    assert_eq!(blocked.len(), 1, "{blocked:?}");
    words(&blocked[0]["data"]["menu"]);
    assert_eq!(blocked[0]["data"]["risks"][0], blocked[0]["data"]["menu"]["says"]);

    let panel = gate(&fx);
    let f = err_of(m.keys(&c, None, &keys(&["Enter"]), None).await, "held_for_approval");
    words(&menu_of(&fx, &panel, &f));
    assert!(!format!("{:?} {:?} {}", panel.pending(), panel.origin(&ApprovalId::from(f.data["approval"].as_str().unwrap())), f.data).contains(&token[4..20]));
    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(&[USER_PASSWORD, &token]).await;
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_person(fx: &Fx, script: &Script, port: u16, user: &str, first: bool) -> PersonOpened {
    if first {
        script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    }
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = Target::parse(&format!("{user}@127.0.0.1"), Some(port.into())).unwrap();
    fx.mgr().open_person(PersonOpen { target, by: "partnerit-test-user".into(), host_id: None, label: None, expect: vec![], cols: 100, rows: 30, attempt: Default::default() }).await.unwrap()
}

/// Waits until the terminal, as the person sees it, is like `f`.
async fn shown(fx: &Fx, o: &PersonOpened, f: impl Fn(&str) -> bool) {
    let started = std::time::Instant::now();
    loop {
        let t = fx.client().read(&o.terminal, 40, partnerit_core_client::HistoryPolicy::Allow).await.unwrap().text;
        if f(t.trim_end()) {
            return;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{t}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The person's own login that ends in a menu (job-x81d): the core finds it by itself and types nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_login_that_ends_in_a_menu_is_recognised() {
    let Some(sshd) = Sshd::start_shells("person_menu", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let panel = gate(&fx);
    let c = conv(86);
    let row = |id: u64| m.list().into_iter().find(|i| i.id == id).expect("the session is listed");
    let proved = |id: u64| row(id).person.is_some_and(|p| p.logged_in && p.prompt_seen);
    let types = |id: u64, t: &str| m.window_input(id, t.as_bytes(), 1024).unwrap();

    let o = open_person(&fx, &script, sshd.port, "tmenu", true).await;
    until("the menu", || row(o.id).no_shell && proved(o.id)).await;
    let i = row(o.id);
    assert_eq!((i.phase, i.state, i.no_shell_shows), (Phase::Ready, "BUSY", Some("program")));
    until("the host's key and the record", || m.person_fingerprints(&o.session).is_some_and(|f| !f.is_empty()) && !fx.audit_records("ssh_connected").is_empty()).await;
    let log = fx.audit_records("ssh_connected");
    assert!(log.len() == 1 && log[0].to_string().contains("\"without_shell\":true") && log[0]["conversation"].is_null(), "{log:?}");
    assert!(fx.audit_records("ssh_command_sent").is_empty(), "nothing is typed");

    // The entry for a shell, typed by the person: a usual session, and nothing of it is typed by the application.
    types(o.id, "8\r");
    until("the shell", || !row(o.id).no_shell && row(o.id).state == "READY").await;
    assert_eq!((row(o.id).phase, row(o.id).no_shell_shows), (Phase::Ready, None));
    assert!(fx.audit_records("ssh_command_sent").is_empty() && fx.audit_records("ssh_connected").len() == 1);
    m.disconnect_by_user(&o.session, "partnerit-test-user").await.unwrap();

    // Keys before the menu was recognised reach it at once, and do not hide it: `1` leaves a mark and the menu comes again.
    let o = open_person(&fx, &script, sshd.port, "tmenu", false).await;
    shown(&fx, &o, |t| t.ends_with("Enter an option:")).await;
    types(o.id, "1\r");
    until("the typing counts as a login", || row(o.id).person.is_some_and(|p| p.logged_in)).await;
    until("the menu", || row(o.id).no_shell && proved(o.id)).await;
    assert_eq!(sshd.exec("cat /home/tmenu/chosen"), "1\n");

    // Half an answer is the person's: no hand-over with it.
    let ask = || PersonSessions::request(&*m, &o.session, &c).unwrap();
    types(o.id, "5");
    ask();
    assert!(matches!(m.hand_over(&o.session, &c, 0).await, Err(HandOverError::NotReady(w)) if w.contains("command line")));
    types(o.id, "\x15");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The table is a program without a line that waits.
    types(o.id, "9\r");
    shown(&fx, &o, |t| t.contains("table:")).await;
    ask();
    assert!(matches!(m.hand_over(&o.session, &c, 0).await, Err(HandOverError::NotReady(w)) if w.contains("full-screen")));
    types(o.id, "q");
    shown(&fx, &o, |t| t.ends_with("Enter an option:")).await;
    // The key counts as text on the line, as in every session of the person.
    types(o.id, "\x15");
    tokio::time::sleep(Duration::from_millis(500)).await;

    ask();
    let h = m.hand_over(&o.session, &c, 0).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert!(h.notes[0].contains("NO_SHELL") && fx.audit_records("ssh_command_sent").is_empty(), "nothing is typed at a menu: {:?}", h.notes);
    assert!(m.host_evidence(&o.session).is_some_and(|e| !e.fingerprints.is_empty()), "the host can be recorded");
    err_of(m.run(&c, None, "id", None, None).await, "no_shell");
    let v = shot(&m, &c).await;
    assert!(!text(&v, "screen").contains("Reboot") && text(&v, "screen").contains("Enter an option:"), "{v}");
    // The entries are not the agent's to read, so what a number does is not known: held.
    let f = err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    // The hand-over took the person's rows out of the core's copy, so it knows no more than the agent.
    assert_eq!(menu_of(&fx, &panel, &f), json!({"how": "typed", "key": "5", "words": null, "question": null, "unread": "not_on_screen", "row": null}));
    m.send_raw(&c, None, "", None).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert!(text(&shot(&m, &c).await, "screen").contains("5) Reboot system"));
    err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    assert!(panel.pending().iter().any(|p| format!("{:?}", p.report).contains("Reboot system")));
    // Back with the person at the menu, and once more to the agent, who finds the shell.
    m.take_back(&o.session, "partnerit-test-user").unwrap();
    assert!(row(o.id).no_shell);
    ask();
    let h = m.hand_over(&o.session, &c, 20).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert!(!h.notes[0].contains("not shown to you"), "{:?}", h.notes);
    assert!(text(&shot(&m, &c).await, "screen").contains("5) Reboot system"), "the lines that the person shared");
    m.send_raw(&c, None, "8", None).await.unwrap_or_else(|e| panic!("{}", e.message));
    // The application starts no shell inside the tcsh of a session that the person opened.
    let f = err_of(m.run(&c, None, "id", None, None).await, "prompt_not_proven");
    assert!(f.message.contains("start /bin/sh"), "{}", f.message);
    m.send_raw(&c, None, "/bin/sh", None).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(run(&m, &c, "cd /usr && pwd").await.0, "/usr\n");
    let i = row(o.id);
    assert!(!i.no_shell && i.identity.as_deref().is_some_and(|i| i.contains("tmenu@")), "{i:?}");
    assert_eq!(sshd.exec("cat /home/tmenu/chosen").trim_start_matches("1\n").trim(), "", "no entry but the empty answer");
    m.release(&c, None).unwrap();
    m.disconnect_by_user(&o.session, "partnerit-test-user").await.unwrap();

    // A shell whose prompt is not known, and one whose prompt says too little to tell.
    for (user, shows) in [("tproof", "prompt"), ("tplain", "unclear")] {
        let o = open_person(&fx, &script, sshd.port, user, false).await;
        until("the login", || row(o.id).no_shell && proved(o.id)).await;
        assert_eq!(row(o.id).no_shell_shows, Some(shows), "{user}");
        m.disconnect_by_user(&o.session, "partnerit-test-user").await.unwrap();
    }
    drop(m);
    fx.finish().await;
}

/// Enter on a highlighted entry (job-jbr1), with real programs: what they draw decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_chosen_with_the_arrows_is_held_by_its_words() {
    let Some(sshd) = Sshd::start_shells("arrow_menus", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let panel = gate(&fx);
    let c = conv(85);
    connect(&fx, &script, &c, sshd.port, "tbash", true).await;
    let press = |k: &'static [&'static str], id: Option<String>| {
        let (m, c) = (m.clone(), c.clone());
        async move { m.keys(&c, None, &keys(k), id.as_deref()).await }
    };
    let told = |words: &str| panel.pending().iter().any(|p| format!("{:?}", p.report).contains(words));
    let id_of = |f: partnerit_ssh::Fail| f.data["approval"].as_str().unwrap().to_string();

    // Scripts, because the guard also reads the words of a typed line.
    let menu = "--title Appliance --menu 'Pick one' 14 50 4 status 'Show the state' reboot 'Reboot system' reset 'Factory defaults' quit Leave 2>/tmp/choice";
    for program in ["whiptail", "dialog"] {
        sshd.exec(&format!("printf '%s\\n' \"{program} {menu}\" > /usr/local/bin/{program}-menu; printf '%s\\n' \"{program} --yesno 'Reboot the system now?' 10 50\" > /usr/local/bin/{program}-yes; chmod 755 /usr/local/bin/*"));
        m.send_raw(&c, None, &format!("{program}-menu"), None).await.unwrap();
        // Two keys in one call: nobody has seen where Enter lands.
        let f = err_of(press(&["Down", "Enter"], None).await, "held_for_approval");
        assert_eq!(menu_of(&fx, &panel, &f), entry("several", None, Some("reboot Reboot system"), None), "{program}");
        press(&["Down"], None).await.unwrap();
        let f = err_of(press(&["Enter"], None).await, "held_for_approval");
        assert_eq!(menu_of(&fx, &panel, &f), entry("highlighted", None, Some("reboot Reboot system"), None), "{program}");
        let first = id_of(f);
        assert!(told("Reboot system"), "{program}");
        err_of(press(&["Space"], None).await, "held_for_approval");
        err_of(m.send_raw(&c, None, "", None).await, "held_for_approval");
        // The approval is for the entry that was highlighted, not for the one it has moved to.
        panel.decide(&ApprovalId::from(first.as_str()), PanelDecision::Approve).unwrap();
        press(&["Down"], None).await.unwrap();
        err_of(press(&["Enter"], Some(first)).await, "approval_not_valid");
        let second = id_of(err_of(press(&["Enter"], None).await, "held_for_approval"));
        assert!(told("Factory defaults"), "{program}");
        panel.decide(&ApprovalId::from(second.as_str()), PanelDecision::Approve).unwrap();
        press(&["Enter"], Some(second)).await.unwrap_or_else(|f| panic!("{program}: {}", f.message));
        assert_eq!(run(&m, &c, "cat /tmp/choice; echo").await.0, "reset\n", "{program}");
        // Cancel leaves the box, whatever entry is marked.
        m.send_raw(&c, None, &format!("{program}-menu"), None).await.unwrap();
        press(&["Down"], None).await.unwrap();
        press(&["Tab"], None).await.unwrap();
        if program == "whiptail" {
            press(&["Tab"], None).await.unwrap();
        }
        let v = press(&["Enter"], None).await.unwrap_or_else(|f| panic!("{program}: {}", f.message));
        assert_eq!(v["full_screen"], false, "{v}");
        // A yes to the box's question.
        m.send_raw(&c, None, &format!("{program}-yes"), None).await.unwrap();
        let f = err_of(press(&["Enter"], None).await, "held_for_approval");
        assert_eq!(menu_of(&fx, &panel, &f), entry("highlighted", None, Some("Yes"), Some("Reboot the system now?")), "{program}");
        press(&["Tab"], None).await.unwrap();
        press(&["Enter"], None).await.unwrap_or_else(|f| panic!("{program}: {}", f.message));
        run(&m, &c, "true").await;
    }

    // Two calls sent together, and a program that has not drawn the effect of the first when the second is judged.
    m.send_raw(&c, None, "whiptail-menu", None).await.unwrap();
    sshd.exec("pkill -STOP -x whiptail");
    let down = tokio::spawn(press(&["Down"], None));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let f = err_of(press(&["Enter"], None).await, "held_for_approval");
    assert!(told("has not changed yet"), "{}", f.message);
    sshd.exec("pkill -CONT -x whiptail");
    down.await.unwrap().unwrap();
    // On the last entry the key changes nothing, and after a while Enter is an ordinary one.
    press(&["End"], None).await.unwrap();
    press(&["Down"], None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    press(&["Enter"], None).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(run(&m, &c, "cat /tmp/choice; echo").await.0, "quit\n");

    sshd.exec("mkdir -p /srv/files && cd /srv/files && touch install reset.sh restore && printf 'Welcome\\nReboot the server\\nReset the switch\\nStop it\\n' > notes.txt && chown -R tbash /srv/files");
    // Programs with highlights of their own: ordinary work goes on.
    let work: &[(&str, &[&[&str]])] = &[
        ("less notes.txt", &[&["/Reboot the server", "Enter"], &["Enter"], &["Space"], &["q"]]),
        ("vim -c 'set hlsearch laststatus=2' notes.txt", &[&["/Reboot the server", "Enter"], &["Enter"], &["o"], &["restart it now", "Enter"], &["Escape"], &[":q!", "Enter"]]),
        ("htop", &[&["Down"], &["Enter"], &["Space"], &["q"]]),
        ("mc /srv/files /srv/files", &[&["Down"], &["Down"], &["Down"], &["Space"], &["F10"]]),
        ("mc /srv/files /srv/files", &[&["End"], &["Enter"], &["F10"]]),
    ];
    for (program, steps) in work {
        m.send_raw(&c, None, &format!("cd /srv/files; {program}"), None).await.unwrap();
        m.look(&c, None, 50, true, Duration::from_secs(4)).await.unwrap();
        for step in *steps {
            let step: Vec<String> = step.iter().map(|k| k.to_string()).collect();
            m.keys(&c, None, &step, None).await.unwrap_or_else(|f| panic!("{program} {step:?}: {}", f.message));
        }
        m.look(&c, None, 50, true, Duration::from_secs(4)).await.unwrap();
        assert_eq!(run(&m, &c, "echo back").await.0, "back\n", "{program}");
    }
    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish().await;
}

/// The project's own pfSense test machine. Not run by default: `PARTNERIT_PFSENSE_ADDRESS=<address> cargo test -p partnerit-ssh
/// --test screens -- --ignored real_pfsense`. The password is the factory's public default. No entry that changes, reboots
/// or stops the machine is approved or sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pfSense test machine"]
async fn real_pfsense() {
    let address = std::env::var("PARTNERIT_PFSENSE_ADDRESS").expect("PARTNERIT_PFSENSE_ADDRESS");
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let panel = gate(&fx);
    let c = conv(84);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text("pfsense"));
    let v = m.connect(&c, Target::parse(&format!("admin@{address}"), None).unwrap(), None, false, None).await.unwrap_or_else(|e| panic!("{}", e.message));
    eprintln!("CONNECT: {v:#}");
    assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("NO_SHELL"), Some("question")), "{v}");
    let v = shot(&m, &c).await;
    eprintln!("MENU:\n{}", text(&v, "screen"));
    assert!(text(&v, "screen").contains("5) Reboot system") && text(&v, "screen").trim_end().ends_with("Enter an option:"), "{v}");

    let f = err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    assert!(panel.pending().iter().any(|p| format!("{:?}", p.report).contains("Reboot system")), "{}", f.message);
    eprintln!("HELD: {}", f.message);
    let v = shot(&m, &c).await;
    assert!(text(&v, "screen").trim_end().ends_with("Enter an option:") && !text(&v, "screen").contains("Do you want to proceed"), "it was sent: {v}");

    m.send_raw(&c, None, "8", None).await.unwrap_or_else(|e| panic!("{}", e.message));
    let (out, rc, v) = run(&m, &c, "uname -s; (exit 6)").await;
    eprintln!("RUN: {v:#}");
    assert_eq!((out.as_str(), rc), ("FreeBSD\n", 6), "{v}");
    m.send_raw(&c, None, "exit", None).await.unwrap();
    m.send_raw(&c, None, "cd /usr/local/etc", None).await.unwrap();
    assert_eq!(run(&m, &c, "pwd").await.0, "/usr/local/etc\n");
    m.send_raw(&c, None, "exit", None).await.unwrap();
    m.send_raw(&c, None, "exit", None).await.unwrap();
    // The menu asks the system for its state before it is drawn.
    m.look(&c, None, 50, false, Duration::from_secs(10)).await.unwrap();
    let v = m.status(&c, None).await.unwrap();
    assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("BUSY"), Some("question")), "{v}");

    m.send_raw(&c, None, "9", None).await.unwrap();
    let v = m.look(&c, None, 50, false, Duration::from_secs(3)).await.unwrap();
    eprintln!("PFTOP:\n{}", text(&v, "screen"));
    assert!(v["full_screen"] == true && v["alternate_screen"] == false && text(&v, "screen").starts_with("pfTop:") && text(&v, "screen").contains("DEST"), "{v}");
    let st = m.status(&c, None).await.unwrap();
    assert_eq!((st["state"].as_str(), st["showing"].as_str()), (Some("BUSY"), Some("full_screen_program")), "{st}");
    let v = m.keys(&c, None, &keys(&["Down"]), None).await.unwrap();
    assert!(v["full_screen"] == true && text(&v, "screen").contains("pfTop:"), "{v}");
    m.keys(&c, None, &keys(&["q"]), None).await.unwrap();
    m.look(&c, None, 50, false, Duration::from_secs(10)).await.unwrap();
    let v = m.status(&c, None).await.unwrap();
    assert_eq!((v["showing"].as_str(), v["full_screen"].as_bool()), (Some("question"), Some(false)), "{v}");
    m.disconnect(&c, None).await.unwrap();

    // The person's own login: the menu, their entry 8, the way back.
    script.push(PromptKind::Password, Answer::Text("pfsense"));
    let target = Target::parse(&format!("admin@{address}"), None).unwrap();
    let o = m.open_person(PersonOpen { target, by: "partnerit-test-user".into(), host_id: None, label: None, expect: vec![], cols: 100, rows: 30, attempt: Default::default() }).await.unwrap();
    let row = || m.list().into_iter().find(|i| i.id == o.id).expect("the session is listed");
    until("the person's menu", || row().no_shell && row().person.is_some_and(|p| p.prompt_seen)).await;
    eprintln!("PERSON: {:?}", row());
    assert_eq!((row().phase, row().state, row().no_shell_shows), (Phase::Ready, "BUSY", Some("program")));
    PersonSessions::request(&*m, &o.session, &c).unwrap();
    // An empty answer logs out there, so the menu is shown by sharing its lines.
    let h = m.hand_over(&o.session, &c, 25).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert!(h.notes[0].contains("NO_SHELL"));
    let v = m.look(&c, None, 50, true, Duration::from_secs(10)).await.unwrap();
    assert!(text(&v, "screen").contains("5) Reboot system"), "{v}");
    err_of(m.send_raw(&c, None, "5", None).await, "held_for_approval");
    m.take_back(&o.session, "partnerit-test-user").unwrap();
    m.window_input(o.id, b"8\r", 1024).unwrap();
    until("the person's shell", || !row().no_shell && row().state == "READY").await;
    m.disconnect_by_user(&o.session, "partnerit-test-user").await.unwrap();
    drop(m);
    fx.finish().await;
}
