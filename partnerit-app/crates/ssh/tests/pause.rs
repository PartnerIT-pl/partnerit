//! The user's pause of a session (work package 1.9), against the test sshd container: every tool that would send
//! something is refused with `paused_by_user` before anything is sent, the read-only tools keep working and show the
//! pause, the lease is not touched, a resume makes the next call check the prompt again, an approval given before the
//! pause is withdrawn, and `disconnect` / `end_all` work on a paused session.

mod common;

use common::*;
use partnerit_approvals::{Approvals, ApprovalId, Config, PanelDecision};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn exists(sshd: &Sshd, path: &str) -> bool {
    sshd.exec(&format!("test -e {path} && echo yes || echo no")).trim() == "yes"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_session_refuses_every_sending_tool_and_resumes_with_the_checks() {
    let Some(sshd) = Sshd::start("a_paused_session_refuses_every_sending_tool") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (c1, c2) = (conv(51), conv(52));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c1, target(), None, false, None).await.unwrap(), "session");
    assert_eq!(s(&m.run(&c1, None, "echo before", None, None).await.unwrap(), "output").trim(), "before");
    let job = s(&m.start(&c1, None, "sleep 4; echo job-done", None).await.unwrap(), "job");
    let l = m.list();
    assert!(l[0].paused.is_none());
    let last = l[0].last_command.clone().unwrap();
    assert_eq!(last.text, "sleep 4; echo job-done");
    assert_eq!(last.conversation.as_ref(), Some(&c1));
    let rec = m.job_records();
    assert_eq!((rec[0].job.as_str(), rec[0].command.as_str(), rec[0].state.as_str(), rec[0].ended), (job.as_str(), "sleep 4; echo job-done", "RUNNING", false));

    // ---- pause: once; the second call changes nothing and records nothing more.
    assert!(m.pause(&name, "partnerit-test-user").unwrap());
    assert!(!m.pause(&name, "partnerit-test-user").unwrap());
    assert_eq!(fx.audit_records("ssh_session_paused").len(), 1);
    assert_eq!(m.pause("ai-nowhere", "partnerit-test-user").unwrap_err().kind, "no_session");
    let l = m.list();
    assert_eq!(l[0].paused.as_ref().map(|p| p.by.as_str()), Some("partnerit-test-user"));
    assert_eq!(l[0].holder.as_ref(), Some(&c1), "a pause does not change the lease");

    // ---- every sending tool is refused, for the holder and for another conversation; nothing arrives.
    let probe = "/tmp/partnerit-paused-probe";
    let cmd = format!("touch {probe}");
    let check = |f: partnerit_ssh::Fail| {
        assert_eq!(f.code, 10);
        assert_eq!(f.data["state"], "PAUSED_BY_USER");
        assert!(f.message.contains("taken over") && f.message.contains("another route") && f.message.contains("later"), "{}", f.message);
    };
    check(err_of(m.run(&c1, None, &cmd, None, None).await, "paused_by_user"));
    check(err_of(m.run(&c2, Some(&name), &cmd, None, None).await, "paused_by_user"));
    check(err_of(m.start(&c1, None, &cmd, None).await, "paused_by_user"));
    check(err_of(m.keys(&c1, None, &[cmd.clone(), "Enter".into()], None).await, "paused_by_user"));
    check(err_of(m.send_raw(&c1, None, &cmd, None).await, "paused_by_user"));
    check(err_of(m.su(&c1, None, "root", None, None).await, "paused_by_user"));
    check(err_of(m.stop(&c1, None, &job).await, "paused_by_user"));
    check(err_of(m.clean(&c1, None).await, "paused_by_user"));
    check(err_of(m.connect(&c1, target(), None, false, None).await, "paused_by_user"));
    std::thread::sleep(Duration::from_millis(500));
    assert!(!exists(&sshd, probe), "something was sent to a paused session");
    let refused = fx.audit_records("ssh_paused_refused");
    assert_eq!(refused.len(), 9, "{refused:?}");
    assert!(refused.iter().any(|r| r.to_string().contains("tmux_ssh_run")) && refused.iter().any(|r| r.to_string().contains("tmux_ssh_connect")));
    let a_refusal = refused.iter().find(|r| r.to_string().contains("tmux_ssh_run")).unwrap().to_string();
    assert!(a_refusal.contains(c1.as_str()) || a_refusal.contains(c1.id8()), "the refused call names its conversation: {a_refusal}");

    // ---- the read-only tools work and show the pause.
    let v = m.status(&c1, Some(&name)).await.unwrap();
    assert_eq!((s(&v, "state").as_str(), v["paused_by_user"].as_bool()), ("READY", Some(true)), "{v}");
    assert_eq!(m.sessions(&c1)["sessions"][0]["paused_by_user"], true);
    // The job tools type their commands into the terminal, so they are refused like the sending tools.
    err_of(m.jobs(&c1, None).await, "paused_by_user");
    err_of(m.log(&c1, None, &job, 5).await, "paused_by_user");
    err_of(m.wait(&c1, None, &job, Some(Duration::from_secs(1))).await, "paused_by_user");
    assert!(m.capture(&c1, None, 5).await.unwrap()["screen"].is_string());
    // The other conversation still gets the lease answer on status (the pause does not hide who holds it).
    err_of(m.status(&c2, Some(&name)).await, "held_by_other_conversation");

    // ---- resume: the shell is detected again, the next call checks the prompt and tells the agent.
    assert!(m.resume(&name, "partnerit-test-user").unwrap());
    assert!(!m.resume(&name, "partnerit-test-user").unwrap());
    assert_eq!(fx.audit_records("ssh_session_resumed").len(), 1);
    assert!(m.list()[0].paused.is_none());
    let v = m.run(&c1, None, "echo after-resume", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "after-resume");
    assert!(v["notes"].to_string().contains("the user had this session"), "{v}");
    let v = m.run(&c1, None, "echo second", None, None).await.unwrap();
    assert!(v.get("notes").is_none(), "the note is shown once: {v}");
    // The job's end is seen through the tools' results.
    let v = m.wait(&c1, None, &job, Some(Duration::from_secs(30))).await.unwrap();
    assert_eq!(v["exit_code"], 0);
    let rec = m.job_records();
    assert!(rec[0].ended && rec[0].state.starts_with("FINISHED rc=0"), "{rec:?}");

    // ---- a dirty or busy terminal after the user's turn is still refused (the same checks as always).
    assert!(m.pause(&name, "partnerit-test-user").unwrap());
    m.resume(&name, "partnerit-test-user").unwrap();
    let mgr = m.clone();
    let c1b = c1.clone();
    let n = name.clone();
    let hold = tokio::spawn(async move { mgr.run(&c1b, Some(&n), "sleep 3", Some(Duration::from_secs(10)), None).await });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(m.list()[0].state, "BUSY");
    hold.await.unwrap().unwrap();

    // ---- end_all works on a paused session (disconnect too, below).
    assert!(m.pause(&name, "partnerit-test-user").unwrap());
    m.disconnect(&c1, Some(&name)).await.unwrap();
    assert_eq!(fx.terminals().await, 0);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name2 = s(&m.connect(&c1, target(), None, false, None).await.unwrap(), "session");
    m.pause(&name2, "partnerit-test-user").unwrap();
    // The user closes it from the panel although c1 holds it and it is paused; recorded without a conversation.
    m.disconnect_by_user(&name2, "partnerit-test-user").await.unwrap();
    assert_eq!(fx.terminals().await, 0);
    assert_eq!(fx.audit_records("ssh_session_disconnected_by_user").len(), 1);
    assert_eq!(m.disconnect_by_user(&name2, "partnerit-test-user").await.unwrap_err().kind, "no_session");
    // end_all (logout, window close) works on a paused session.
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name3 = s(&m.connect(&c1, target(), None, false, None).await.unwrap(), "session");
    m.pause(&name3, "partnerit-test-user").unwrap();
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_from_before_a_pause_is_withdrawn() {
    let Some(sshd) = Sshd::start("an_approval_from_before_a_pause_is_withdrawn") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let mut cfg = Config::new(Arc::new(partnerit_mcp::PassThroughRedactor), Some("partnerit-test-user".into()));
    cfg.hold_limit = Duration::from_secs(20);
    let (svc, panel) = Approvals::new(fx.audit.clone(), cfg);
    assert!(m.set_approvals(svc));
    let c1 = conv(53);
    sshd.exec("mkdir -p /tmp/partnerit-pause/a/build /tmp/partnerit-pause/b/build && echo x > /tmp/partnerit-pause/a/build/f && echo x > /tmp/partnerit-pause/b/build/f && chown -R tester:tester /tmp/partnerit-pause");
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");

    // Control: an approval with no pause in between is redeemed.
    let b = "rm -rf /tmp/partnerit-pause/b/build";
    let f = err_of(m.run(&c1, None, b, None, None).await, "held_for_approval");
    let id_b = ApprovalId::from(f.data["approval"].as_str().unwrap());
    panel.decide(&id_b, PanelDecision::Approve).unwrap();
    assert_eq!(m.run(&c1, None, b, None, Some(id_b.as_str())).await.unwrap()["exit_code"], 0);
    assert!(!exists(&sshd, "/tmp/partnerit-pause/b/build"));

    // The approval is given, then the user pauses and hands the session back: it no longer redeems.
    let a = "rm -rf /tmp/partnerit-pause/a/build";
    let f = err_of(m.run(&c1, None, a, None, None).await, "held_for_approval");
    let id_a = ApprovalId::from(f.data["approval"].as_str().unwrap());
    panel.decide(&id_a, PanelDecision::Approve).unwrap();
    m.pause(&name, "partnerit-test-user").unwrap();
    // While paused the refusal comes first, and the approval is not used up.
    err_of(m.run(&c1, None, a, None, Some(id_a.as_str())).await, "paused_by_user");
    m.resume(&name, "partnerit-test-user").unwrap();
    let f = err_of(m.run(&c1, None, a, None, Some(id_a.as_str())).await, "session_changed");
    assert!(f.message.to_lowercase().contains("changed") || f.message.to_lowercase().contains("again"), "{}", f.message);
    assert!(exists(&sshd, "/tmp/partnerit-pause/a/build"), "the command must not run on an approval from before the pause");
    fx.finish().await;
}

/// What waited or ran when the user took the keyboard: it types nothing more, and what the user types reaches no agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_at_work_ends_with_the_pause_and_the_users_typing_stays_theirs() {
    const TYPED: &str = "typed-by-the-user-0042";
    let Some(sshd) = Sshd::start("a_call_at_work_ends_with_the_pause") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c1 = conv(54);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");
    let id = m.list()[0].id;
    let job = s(&m.start(&c1, None, "sleep 60", None).await.unwrap(), "job");
    let call = |cmd: &'static str| {
        let (m, c) = (m.clone(), c1.clone());
        tokio::spawn(async move { m.run(&c, None, cmd, Some(Duration::from_secs(30)), None).await })
    };

    // One command runs and reads what is typed; another waits for it.
    let reads = call("while read -r l; do [ \"$l\" = end ] && break; done");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let waits = call("touch /tmp/partnerit-late");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(m.pause(&name, "partnerit-test-user").unwrap());
    // Until the user types, the screen shows only what it showed.
    assert!(m.capture(&c1, None, 50).await.unwrap()["screen"].as_str().unwrap().contains("while read"));
    m.window_input(id, format!("{TYPED}\rend\r").as_bytes(), 4096).unwrap();
    let f = err_of(reads.await.unwrap(), "user_took_over");
    assert!(!f.message.contains(TYPED) && !f.data.to_string().contains(TYPED) && f.message.contains("not shown"), "{}", f.message);
    err_of(waits.await.unwrap(), "paused_by_user");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!exists(&sshd, "/tmp/partnerit-late"), "a waiting command was typed into the user's terminal");

    err_of(m.capture(&c1, None, 50).await, "paused_by_user");
    m.window_input(id, format!("echo {TYPED}").as_bytes(), 4096).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let v = m.status(&c1, None).await.unwrap();
    assert!(!v.to_string().contains(TYPED) && v.get("last_line").is_none() && v["state"].is_string(), "{v}");
    m.window_input(id, b"\r", 4096).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Handed back: the agent's view starts after the user's.
    m.resume(&name, "partnerit-test-user").unwrap();
    let v = m.run(&c1, None, "echo again", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "again");
    let v = m.capture(&c1, None, 200).await.unwrap();
    assert!(!v.to_string().contains(TYPED) && s(&v, "screen").contains("again"), "{v}");

    // A wait for a job stops asking.
    let wait = {
        let (m, c, job) = (m.clone(), c1.clone(), job.clone());
        tokio::spawn(async move { m.wait(&c, None, &job, Some(Duration::from_secs(40))).await })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    m.pause(&name, "partnerit-test-user").unwrap();
    let sent = fx.audit_records("ssh_command_sent").len();
    err_of(tokio::time::timeout(Duration::from_secs(20), wait).await.expect("the wait ends").unwrap(), "paused_by_user");
    assert_eq!(fx.audit_records("ssh_command_sent").len(), sent);
    m.resume(&name, "partnerit-test-user").unwrap();
    m.stop(&c1, None, &job).await.unwrap();
    fx.finish().await;
}

/// The person may pause to look at the terminal while `su` asks, and type the password then: what the agent gets says that su
/// ran, not that nothing was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn su_that_the_person_paused_and_answered_is_not_reported_as_unsent() {
    let Some(sshd) = Sshd::start("su_that_the_person_paused") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(55);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");
    script.push(PromptKind::SuPassword, Answer::Late(Duration::from_secs(3), ROOT_PASSWORD));
    let asked = script.kinds().len();
    let su = tokio::spawn({
        let (m, c) = (m.clone(), c.clone());
        async move { m.su(&c, None, "root", Some("test"), None).await }
    });
    while script.kinds().len() == asked {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    m.pause(&name, "partnerit-test-user").unwrap();
    let f = err_of(su.await.unwrap(), "su_not_checked");
    assert!(!f.message.contains("NOTHING") && f.message.contains("Do not repeat su"), "{}", f.message);
    let outcomes: Vec<String> = fx.audit_records("ssh_su").iter().map(|r| r.to_string()).collect();
    assert!(outcomes.len() == 2 && outcomes[1].contains("user_took_over"), "{outcomes:?}");
    m.resume(&name, "partnerit-test-user").unwrap();
    assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "root");
    fx.finish().await;
}

/// job-quyf: the person pauses the session while `su` asks, ends `su` in the terminal and starts something of their own. The
/// question they close then sends no C-c into it. While `su` still asks, closing the question ends it, also in a pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_su_question_closed_in_a_pause_does_not_interrupt_the_person() {
    let Some(sshd) = Sshd::start("a_su_question_closed_in_a_pause") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(56);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");
    let term = fx.client().list_owned(true).await.unwrap().into_iter().next().unwrap();
    let (window, _sub) = fx.client().attach(&term.address, partnerit_core_client::AttachOptions::new(220, 50)).await.unwrap();
    for moves_on in [true, false] {
        // An empty answer is the closed window.
        script.push(PromptKind::SuPassword, Answer::Late(Duration::from_secs(4), ""));
        let asked = script.kinds().len();
        let su = tokio::spawn({
            let (m, c) = (m.clone(), c.clone());
            async move { m.su(&c, None, "root", Some("test"), None).await }
        });
        while script.kinds().len() == asked {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        m.pause(&name, "partnerit-test-user").unwrap();
        if moves_on {
            window.send_input(b"\x03").unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            window.send_input(b"sleep 5 && touch /tmp/partnerit-kept\r").unwrap();
        }
        let f = su.await.unwrap().expect_err("no password was typed");
        assert!(moves_on || f.message.contains("interrupted with C-c"), "{}", f.message);
        assert!(fx.audit_records("ssh_su").last().unwrap().to_string().contains("cancelled"));
        if moves_on {
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert!(sshd.exec("ls /tmp").contains("partnerit-kept"), "the person's command was interrupted: {}", f.message);
        }
        m.resume(&name, "partnerit-test-user").unwrap();
        window.send_input(b"\r").unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "tester");
    }
    fx.finish().await;
}

/// A page that the person had open when they handed the session back stays in the terminal's other screen, and a program can show it
/// again. It is still the person's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_the_person_had_open_is_not_shown_again() {
    const PAGE: &str = "page-of-the-user-0042";
    let Some(sshd) = Sshd::start("a_page_the_person_had_open") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(55);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");
    let id = m.list()[0].id;
    m.pause(&name, "partnerit-test-user").unwrap();
    m.window_input(id, format!("printf '\\033[?1049h\\033[H{PAGE}\\n'; read -r l; printf '\\033[?1049l'\r").as_bytes(), 4096).unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    m.resume(&name, "partnerit-test-user").unwrap();
    let look = || async { m.look(&c, None, 50, true, Duration::ZERO).await.unwrap() };
    let v = look().await;
    assert!(v["full_screen"] == true && !v.to_string().contains(PAGE), "{v}");
    m.keys(&c, None, &["Enter".to_string()], None).await.unwrap();
    for (show, hidden) in [("printf '\\033[?47h'; read -r l; printf '\\033[?47l'", true), ("printf '\\033[?1049hmine-now\\n'; read -r l; printf '\\033[?1049l'", false)] {
        let sent = m.send_raw(&c, None, show, None).await.unwrap();
        let v = look().await;
        assert!(v["full_screen"] == true && !v.to_string().contains(PAGE) && !sent.to_string().contains(PAGE), "{show}: {v}");
        assert_eq!(s(&v, "screen").contains("mine-now"), !hidden, "{v}");
        m.keys(&c, None, &["Enter".to_string()], None).await.unwrap();
    }
    assert_eq!(s(&m.run(&c, None, "echo again", None, None).await.unwrap(), "output").trim(), "again");
    fx.finish().await;
}
