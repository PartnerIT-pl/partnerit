//! The person's own SSH sessions (design job-w646.1, sections 6 and 7; job-w646.3), against the test sshd container:
//! the open types nothing and names no conversation, every agent call meets the person's custody (nothing sent and
//! nothing read), the connect and resolve rules, the window's input and size in custody, the typed-text flag and the
//! readiness check of the hand-over, the hand-over with a fresh baseline (no line of the person's screen in the agent's
//! reads), the shared lines, the delegate's refused disconnect, take back, release, the conversation's end, and the end
//! of the connection recorded without the screen's last line.

mod common;

use common::*;
use partnerit_lease::CustodyError;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{PersonOpen, SshManager, Target, WindowInputError};
use partnerit_tool_common::person::{HandOverError, PersonSessions};
use serde_json::Value;
use std::time::{Duration, Instant};

const FRAME: usize = 16 * 1024;
const MARKER: &str = "fake-person-marker-0001";
const SHARED: &str = "fake-person-shared-0002";

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn info(m: &SshManager, name: &str) -> partnerit_ssh::SessionInfo {
    m.list().into_iter().find(|i| i.name == name).expect("the session is listed")
}

/// Waits until `f` holds (at most 30 s).
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The person types `text` and waits until the terminal is at a free prompt again.
async fn person_runs(m: &SshManager, id: u64, name: &str, text: &str) {
    m.window_input(id, text.as_bytes(), FRAME).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    until("a free prompt", || info(m, name).state == "READY").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_session_is_held_by_the_person_and_handed_over_only_on_request() {
    let Some(sshd) = Sshd::start("a_person_session_is_held_by_the_person") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (c1, c2) = (conv(71), conv(72));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();

    // ---- the open: named user-<host>, no conversation in the question or the records, nothing typed at login.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let o = m
        .open_person(PersonOpen { target: target(), by: "partnerit-test-user".into(), host_id: None, label: None, expect: vec!["SHA256:fakeNotTheKey".into()], cols: 100, rows: 30, attempt: Default::default() })
        .await
        .unwrap();
    let (name, id) = (o.session.clone(), o.id);
    assert_eq!(name, format!("user-127-0-0-1-{}", sshd.port));
    assert_eq!((o.cols, o.rows), (100, 30));
    until("the login", || info(&m, &name).person.as_ref().is_some_and(|p| p.logged_in)).await;
    until("a free prompt", || info(&m, &name).state == "READY").await;
    assert_eq!(script.conversations.lock().unwrap().iter().filter(|c| c.is_some()).count(), 0, "the person's questions name no conversation");
    let opened = fx.audit_records("ssh_connect");
    assert!(opened.iter().any(|r| r.to_string().contains("\"opened_by\":\"user\"")), "{opened:?}");
    assert!(opened.iter().all(|r| r["conversation"].is_null()), "{opened:?}");
    let connected = fx.audit_records("ssh_connected");
    assert!(connected.iter().any(|r| r.to_string().contains("\"opened_by\":\"user\"") && r["conversation"].is_null()), "{connected:?}");
    assert!(fx.audit_records("ssh_command_sent").is_empty(), "the login types nothing: {:?}", fx.audit_records("ssh_command_sent"));
    let p = info(&m, &name).person.unwrap();
    assert!(p.host_differs, "the expected fingerprint is not the container's key");
    assert!(p.delegate.is_none() && p.requests.is_empty());
    assert!(m.person_fingerprints(&name).is_some_and(|f| !f.is_empty()));
    assert!(m.host_evidence(&name).is_none(), "no host evidence (and no registry observation) before the hand-over");

    // ---- the person types; the window's size follows the tab.
    person_runs(&m, id, &name, &format!("echo {MARKER}\r")).await;
    assert_eq!(m.window_resize(id, 120, 40), Ok(true));
    assert_eq!(m.terminal_size(&name), Some((120, 40)));

    // ---- every agent call meets the person's custody: nothing sent, nothing read.
    let probe = "/tmp/partnerit-person-probe";
    let check = |f: partnerit_ssh::Fail| {
        assert_eq!(f.code, 10, "{}", f.message);
        assert_eq!(f.data["state"], "HELD_BY_PERSON");
        assert!(f.message.contains("session_request") && !f.message.contains(MARKER), "{}", f.message);
    };
    check(err_of(m.run(&c1, Some(&name), &format!("touch {probe}"), None, None).await, "person_session_open"));
    check(err_of(m.status(&c1, Some(&name)).await, "person_session_open"));
    check(err_of(m.capture(&c1, Some(&name), 50).await, "person_session_open"));
    check(err_of(m.send_raw(&c1, Some(&name), "true", None).await, "person_session_open"));
    check(err_of(m.disconnect(&c1, Some(&name)).await, "person_session_open"));
    assert!(fx.audit_records("ssh_person_refused").len() >= 5);
    // Without a name the person's session is never picked.
    let f = err_of(m.run(&c1, None, "true", None, None).await, "no_session");
    assert!(f.message.contains(&name) && f.message.contains("session_request"), "{}", f.message);
    // The agents' list names it, its target and how to ask, nothing else.
    let listed = m.sessions(&c1)["sessions"][0].clone();
    assert_eq!((s(&listed, "owner").as_str(), s(&listed, "state").as_str(), s(&listed, "request").as_str()), ("person", "HELD_BY_PERSON", "session_request"), "{listed}");
    assert!(listed.get("identity").is_none() && listed.get("lease").is_none(), "{listed}");
    // A connect to the same host is refused; a twin session is the agent's own.
    check(err_of(m.connect(&c1, target(), None, false, None).await, "person_session_open"));
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let twin = s(&m.connect(&c1, target(), None, true, None).await.unwrap(), "session");
    assert!(twin.starts_with("ai-"), "{twin}");
    assert_eq!(s(&m.run(&c1, None, "echo twin-ok", None, None).await.unwrap(), "output").trim(), "twin-ok", "without a name: the agent's own session");
    m.disconnect(&c1, Some(&twin)).await.unwrap();
    assert!(!sshd.exec(&format!("test -e {probe} && echo yes || echo no")).contains("yes"), "something was sent to the person's session");

    // ---- the hand-over: only on request, and only at a free prompt with an empty command line.
    assert_eq!(m.hand_over(&name, &c1, 0).await, Err(HandOverError::Custody(CustodyError::NotRequested)));
    m.window_input(id, b"echo $", FRAME).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    PersonSessions::request(&*m, &name, &c1).unwrap();
    assert_eq!(PersonSessions::request(&*m, &name, &c1), Err(CustodyError::RequestOpen));
    match m.hand_over(&name, &c1, 0).await {
        Err(HandOverError::NotReady(why)) => assert!(why.contains("command line"), "{why}"),
        other => panic!("expected not ready, got {other:?}"),
    }
    assert!(m.person_session(&name).unwrap().requests.is_empty(), "a failed check closes the request");
    m.window_input(id, b"\x15", FRAME).expect("the person's input works again");
    m.window_input(id, b"sleep 30\r", FRAME).unwrap();
    until("a busy terminal", || info(&m, &name).state == "BUSY").await;
    PersonSessions::request(&*m, &name, &c1).unwrap();
    match m.hand_over(&name, &c1, 0).await {
        Err(HandOverError::NotReady(why)) => assert!(why.contains("program is running"), "{why}"),
        other => panic!("expected not ready, got {other:?}"),
    }
    m.window_input(id, b"\x03", FRAME).unwrap();
    until("a free prompt", || info(&m, &name).state == "READY").await;
    assert!(fx.audit_records("session_handed_over").is_empty());

    PersonSessions::request(&*m, &name, &c1).unwrap();
    let h = m.hand_over(&name, &c1, 0).await.expect("the hand-over");
    assert!(h.notes[0].contains("handed you") && h.notes[0].contains("tmux_ssh_release"), "{:?}", h.notes);
    let rec = fx.audit_records("session_handed_over");
    assert_eq!(rec.len(), 1);
    assert!(rec[0].to_string().contains(c1.as_str()) && rec[0].to_string().contains("\"how\":\"request\""), "{rec:?}");
    assert!(m.host_evidence(&name).is_some_and(|e| e.machine_name.as_deref() == Some(CONTAINER_HOSTNAME)), "the probe gives the machine name at the hand-over");
    let p = info(&m, &name).person.unwrap();
    assert_eq!(p.delegate.as_ref(), Some(&c1));
    // The person's input stops, the size freezes.
    assert_eq!(m.window_input(id, b"x", FRAME), Err(WindowInputError::HandedOver));
    assert_eq!(m.window_resize(id, 80, 24), Ok(false));
    assert_eq!(m.terminal_size(&name), Some((120, 40)));

    // ---- the delegate works; its reads show nothing from before the hand-over.
    let v = m.run(&c1, Some(&name), "echo agent-ok", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "agent-ok");
    assert!(v["notes"].to_string().contains("the person handed you"), "{v}");
    let v = m.run(&c1, None, "true", None, None).await.unwrap();
    assert_eq!(s(&v, "session"), name, "without a name: the session handed to this conversation");
    assert!(v.get("notes").is_none(), "the note is given once: {v}");
    let screen = s(&m.capture(&c1, None, 200).await.unwrap(), "screen");
    assert!(screen.contains("agent-ok") && !screen.contains(MARKER), "{screen}");
    let st = m.status(&c1, None).await.unwrap();
    assert!(!st.to_string().contains(MARKER), "{st}");
    assert_eq!(s(&m.sessions(&c1)["sessions"][0], "lease"), "this conversation (handed over by the person)");
    // Another conversation is still refused; the delegate may not end the person's connection.
    check(err_of(m.run(&c2, Some(&name), "true", None, None).await, "person_session_open"));
    let f = err_of(m.disconnect(&c1, Some(&name)).await, "person_session");
    assert!(f.message.contains("tmux_ssh_release"), "{}", f.message);

    // ---- take back: the delegate's next call is refused and says so; the person types again. A call at work ends without
    // what the person typed.
    let reads = {
        let (m, c, n) = (m.clone(), c1.clone(), name.clone());
        tokio::spawn(async move { m.run(&c, Some(&n), "while read -r l; do [ \"$l\" = end ] && break; done", Some(Duration::from_secs(30)), None).await })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(m.take_back(&name, "partnerit-test-user"), Ok(c1.clone()));
    assert_eq!(m.take_back(&name, "partnerit-test-user"), Err(CustodyError::NotDelegated));
    assert_eq!(fx.audit_records("session_taken_back").len(), 1);
    m.window_input(id, format!("{MARKER}\rend\r").as_bytes(), FRAME).unwrap();
    let f = err_of(reads.await.unwrap(), "user_took_over");
    assert!(!f.message.contains(MARKER) && f.message.contains("not yours any more"), "{}", f.message);
    until("a free prompt", || info(&m, &name).state == "READY").await;
    let f = err_of(m.run(&c1, Some(&name), "true", None, None).await, "person_session_open");
    assert!(f.message.contains("took session"), "{}", f.message);
    // Job-w646.17: the call without a session name is told the same, not "no_session".
    let f = err_of(m.run(&c1, None, "true", None, None).await, "person_session_open");
    assert!(f.message.contains("took session"), "{}", f.message);
    // Another conversation that never had it still gets no_session for a call without a name.
    err_of(m.run(&c2, None, "true", None, None).await, "no_session");
    person_runs(&m, id, &name, &format!("echo {SHARED}\r")).await;

    // ---- a second hand-over with shared lines; the delegate's release returns the session.
    PersonSessions::request(&*m, &name, &c1).unwrap();
    m.hand_over(&name, &c1, 5).await.expect("the second hand-over");
    let screen = s(&m.capture(&c1, Some(&name), 200).await.unwrap(), "screen");
    assert!(screen.contains(SHARED) && !screen.contains("agent-ok"), "the shared lines, nothing older: {screen}");
    let v = m.release(&c1, Some(&name)).unwrap();
    assert!(s(&v, "lease").contains("back with the person"), "{v}");
    assert_eq!(fx.audit_records("session_returned").len(), 1);
    assert!(m.window_input_allowed(id).is_ok());

    // ---- the conversation's end returns it too.
    PersonSessions::request(&*m, &name, &c2).unwrap();
    m.hand_over(&name, &c2, 0).await.expect("the third hand-over");
    assert_eq!(m.release_to_person(&c2), vec![name.clone()]);
    assert!(fx.audit_records("session_returned").iter().any(|r| r.to_string().contains("conversation_ended")));
    assert!(info(&m, &name).person.unwrap().delegate.is_none());

    // ---- the connection ends: recorded without the screen's last line, the session leaves the list.
    m.window_input(id, b"exit\r", FRAME).unwrap();
    until("the end of the session", || m.list().iter().all(|i| i.name != name)).await;
    let ended = fx.audit_records("ssh_connection_ended");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].to_string().contains("\"opened_by\":\"user\"") && !ended[0].to_string().contains("last_line"), "{ended:?}");
    assert!(!fx.audit_text().contains(MARKER), "the person's typing is not in the audit log");
    fx.finish().await;
}

/// The host is called like a question, and the account has the default prompt of RHEL and Rocky Linux: the agent's own
/// connect finishes, and the person's session is ready and can be handed over (job-9xkx).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_name_with_a_question_word_does_not_hide_the_prompt() {
    let Some(sshd) = Sshd::start_named("a_host_name_with_a_question_word", "otp-login") else { return };
    sshd.exec(r##"printf '%s\n' 'PS1="[\u@\h \W]\\$ "' >> /home/tester/.bashrc"##);
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c1 = conv(73);
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();

    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let c = m.connect(&c1, target(), None, false, None).await.unwrap();
    assert_eq!(s(&c, "last_line").trim(), "[tester@otp-login ~]$", "{c}");
    let own = s(&c, "session");
    assert_eq!(s(&m.run(&c1, Some(&own), "echo own-ok", None, None).await.unwrap(), "output").trim(), "own-ok");
    m.disconnect(&c1, Some(&own)).await.unwrap();

    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let o = m
        .open_person(PersonOpen { target: target(), by: "partnerit-test-user".into(), host_id: None, label: None, expect: vec![], cols: 100, rows: 30, attempt: Default::default() })
        .await
        .unwrap();
    until("a free prompt", || info(&m, &o.session).state == "READY").await;
    PersonSessions::request(&*m, &o.session, &c1).unwrap();
    m.hand_over(&o.session, &c1, 0).await.expect("the session is handed over");
    assert_eq!(s(&m.run(&c1, Some(&o.session), "echo handed-ok", None, None).await.unwrap(), "output").trim(), "handed-ok");
    fx.finish().await;
}

/// The person's configuration reaches the host through a jump host. The key of the jump host is new and accepted in the same
/// launch; it says nothing about the host behind it, whose own key was known before.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_accepted_for_a_jump_host_is_not_taken_for_the_key_of_the_host() {
    let test = "a_key_accepted_for_a_jump_host";
    let (Some(bastion), Some(db)) = (Sshd::start_fresh_keys(test, None), Sshd::start_fresh_keys(test, None)) else { return };
    let address = db.exec("hostname -i").trim().to_string();
    let key = db.exec("cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub").trim().to_string();
    let fingerprint = db.exec("ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub").split_whitespace().nth(1).unwrap().to_string();
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| {
        let home = std::path::PathBuf::from(&s.env["HOME"]);
        let (config, known) = (home.join("config"), home.join("known_hosts"));
        std::fs::write(&known, format!("{address} {key}\n")).unwrap();
        // In the file and not as options: the `ssh` of the jump host reads only the file.
        let text = format!(
            "Host bastion\n HostName 127.0.0.1\n Port {}\n User tester\nHost db01\n HostName {address}\n ProxyJump bastion\nHost *\n UserKnownHostsFile {}\n GlobalKnownHostsFile /dev/null\n StrictHostKeyChecking ask\n HostKeyAlgorithms ssh-ed25519\n IdentityAgent none\n PubkeyAuthentication no\n PreferredAuthentications password\n NumberOfPasswordPrompts 1\n",
            bastion.port,
            known.display()
        );
        std::fs::write(&config, text).unwrap();
        s.extra_args = vec!["-F".into(), config.display().to_string()];
    })
    .await;
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = Target::parse("tester@db01", None).unwrap();
    let o = m.open_person(PersonOpen { target, by: "partnerit-test-user".into(), host_id: None, label: None, expect: vec![fingerprint.clone()], cols: 100, rows: 30, attempt: Default::default() }).await.unwrap();
    until("the login", || info(&m, &o.session).person.as_ref().is_some_and(|p| p.logged_in)).await;
    until("a free prompt", || info(&m, &o.session).state == "READY").await;
    assert_eq!(script.kinds(), [PromptKind::HostKeyUnknown, PromptKind::Password, PromptKind::Password], "only the key of the jump host was asked about");
    let values: Vec<String> = m.person_fingerprints(&o.session).unwrap().into_iter().map(|f| f.value).collect();
    assert_eq!(values, [fingerprint.clone()], "the known key of the host is its evidence");
    assert!(!info(&m, &o.session).person.unwrap().host_differs);
    let connected = fx.audit_records("ssh_connected");
    assert!(connected.iter().any(|r| r["data"]["host_fingerprints"].to_string().contains(&fingerprint)), "{connected:?}");
    fx.finish().await;
}
