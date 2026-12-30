//! An agent that runs in a workspace connects to the test sshd container: what the two questions hold back.

mod common;
#[path = "../../tool-common/test-support/scripted_gate.rs"]
mod scripted_gate;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use scripted_gate::ScriptedGate;
use std::time::{Duration, Instant};

async fn gone(fx: &Fx) {
    let until = Instant::now() + Duration::from_secs(10);
    while fx.terminals().await > 0 || !fx.mgr().list().is_empty() {
        assert!(Instant::now() < until, "the session is still there: {:?}", fx.mgr().list().iter().map(|s| s.name.clone()).collect::<Vec<_>>());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_two_questions_of_a_connect() {
    let Some(sshd) = Sshd::start("the_two_questions_of_a_connect") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (agent, free) = (conv(1), conv(2));
    let weak = std::sync::Arc::downgrade(&m);
    let gate = ScriptedGate::new(&agent, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    assert!(m.set_workspace_gate(gate.clone()));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let connect = |who: &partnerit_identity::ConversationId| {
        let (m, who, t) = (m.clone(), who.clone(), target());
        tokio::spawn(async move { m.connect(&who, t, None, false, None).await })
    };
    let first = format!("connect ssh 127.0.0.1:{}", sshd.port);

    // Before the first answer nothing is started, not even ssh; a refusal leaves it so.
    let call = connect(&agent);
    gate.asked(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((fx.terminals().await, m.list().len(), script.kinds().len()), (0, 0, 0));
    gate.answers(Some(false), None);
    let f = err_of(call.await.unwrap(), "outside_workspace");
    assert_eq!((f.code, f.message.as_str()), (10, "The test refused."));
    assert_eq!((gate.calls(), script.kinds().len(), fx.terminals().await), (vec![first.clone()], 0, 0));

    // After the login the session is nobody's until the second answer.
    gate.answers(Some(true), None);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let call = connect(&agent);
    gate.asked(3).await;
    let name = m.list()[0].name.clone();
    assert_eq!(gate.calls()[2], format!("identified ssh {name}"));
    let f = err_of(m.run(&agent, None, "touch /tmp/too-early", None, None).await, "connecting");
    assert!(!f.message.contains(CONTAINER_HOSTNAME) && !f.data.to_string().contains(CONTAINER_HOSTNAME), "{} {}", f.message, f.data);
    err_of(m.run(&agent, Some(&name), "touch /tmp/too-early", None, None).await, "connecting");
    assert_eq!(m.sessions(&agent)["sessions"], serde_json::json!([]));
    assert!(m.host_evidence(&name).is_none() && m.evidence_for_gate(&name).is_some(), "no observer records the host yet");
    // The repeated call joins; both get the one answer, and the session goes.
    let again = connect(&agent);
    gate.asked(5).await;
    assert_eq!(m.list().len(), 1, "not a second connection");
    gate.answers(Some(true), Some(false));
    let (a, b) = (call.await.unwrap().unwrap_err(), again.await.unwrap().unwrap_err());
    for f in [a, b] {
        assert!(["outside_workspace", "not_found", "no_session"].contains(&f.kind), "{}: {}", f.kind, f.message);
        assert!(!f.message.contains(CONTAINER_HOSTNAME) && !f.data.to_string().contains(CONTAINER_HOSTNAME), "{} {}", f.message, f.data);
    }
    gone(&fx).await;
    assert_eq!(sshd.exec("test -e /tmp/too-early && echo yes"), "");

    // An agent that stops while the person reads the second question leaves no session.
    gate.answers(Some(true), None);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let n = gate.calls().len();
    let call = connect(&agent);
    gate.asked(n + 2).await;
    call.abort();
    gone(&fx).await;

    // Allowed: a session like any other.
    gate.answers(Some(true), Some(true));
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = connect(&agent).await.unwrap().unwrap();
    let name = v["session"].as_str().unwrap().to_string();
    assert_eq!(v["state"], "READY", "{v}");
    assert!(m.host_evidence(&name).is_some());
    assert_eq!(m.run(&agent, None, "printf allowed", None, None).await.unwrap()["output"].as_str().unwrap().trim(), "allowed");
    assert_eq!(m.sessions(&agent)["sessions"].as_array().unwrap().len(), 1);
    m.disconnect(&agent, Some(&name)).await.unwrap();

    // An agent in no workspace: the gate is not asked, whatever it would say.
    gate.answers(None, None);
    let n = gate.calls().len();
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = connect(&free).await.unwrap().unwrap();
    assert_eq!(v["state"], "READY", "{v}");
    assert_eq!(gate.calls().len(), n);
    m.disconnect(&free, None).await.unwrap();
    fx.finish().await;
}

/// A login that ends in a menu (job-8wgj): the host is judged by its key before the agent sees the menu, and again when a shell has
/// told the machine's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_with_a_menu_is_judged_before_it_is_shown_and_again_with_its_name() {
    let Some(sshd) = Sshd::start_shells("a_host_with_a_menu_is_judged", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let agent = conv(1);
    let weak = std::sync::Arc::downgrade(&m);
    let gate = ScriptedGate::new(&agent, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    assert!(m.set_workspace_gate(gate.clone()));
    let connect = || {
        let (m, who, t) = (m.clone(), agent.clone(), Target::parse("tmenu@127.0.0.1", Some(sshd.port as i64)).unwrap());
        tokio::spawn(async move { m.connect(&who, t, None, false, None).await })
    };
    gate.answers(Some(true), None);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let call = connect();
    gate.asked(2).await;
    let name = m.list()[0].name.clone();
    assert_eq!(gate.calls()[1], format!("identified ssh {name}"));
    assert_eq!(m.evidence_for_gate(&name).unwrap().fingerprints.len(), 1, "the host's key is known without a shell");
    for f in [err_of(m.capture(&agent, None, 50).await, "connecting"), err_of(m.send_raw(&agent, None, "8", None).await, "connecting")] {
        assert!(!f.message.contains("option") && !f.data.to_string().contains("option"), "{} {}", f.message, f.data);
    }
    gate.answers(Some(true), Some(true));
    let v = call.await.unwrap().unwrap();
    assert_eq!((v["state"].as_str(), v["showing"].as_str()), (Some("NO_SHELL"), Some("question")), "{v}");
    let n = gate.calls().len();
    let v = connect().await.unwrap().unwrap();
    assert_eq!(v["state"], "NO_SHELL", "a repeated connect joins: {v}");
    let n = n.max(gate.calls().len());

    // The shell tells the name: the gate is asked again, and its refusal ends the session before the agent sees the shell.
    gate.answers(Some(true), Some(false));
    let f = err_of(m.send_raw(&agent, None, "8", None).await, "outside_workspace");
    assert!(!f.message.contains("tmenu@") && !f.data.to_string().contains("tmenu@"), "{} {}", f.message, f.data);
    assert!(gate.calls().len() > n, "{:?}", gate.calls());
    gone(&fx).await;
    drop(m);
    fx.finish().await;
}

/// From the menu to the shell with keys alone: the question with the machine's name comes before the shell is shown, for the agent that
/// opened the session and for the one that joined it at the menu.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_that_reach_the_shell_of_a_menu_meet_the_question_with_the_name() {
    let Some(sshd) = Sshd::start_shells("keys_that_reach_the_shell", "menus") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (a, b) = (conv(1), conv(2));
    let weak = std::sync::Arc::downgrade(&m);
    let gate = ScriptedGate::new(&a, move |n| weak.upgrade().and_then(|m| m.standing(n)).is_some_and(|s| s.passed));
    gate.knows_also(&b);
    assert!(m.set_workspace_gate(gate.clone()));
    let connect = |who: &partnerit_identity::ConversationId| {
        let (m, who, t) = (m.clone(), who.clone(), Target::parse("tmenu@127.0.0.1", Some(sshd.port as i64)).unwrap());
        async move { m.connect(&who, t, None, false, None).await }
    };
    let press = |who: &partnerit_identity::ConversationId, k: &'static [&'static str]| {
        let (m, who, k) = (m.clone(), who.clone(), k.iter().map(|k| k.to_string()).collect::<Vec<_>>());
        tokio::spawn(async move { m.keys(&who, None, &k, None).await })
    };
    gate.answers(Some(true), Some(true));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    assert_eq!(connect(&a).await.unwrap()["state"], "NO_SHELL");
    m.release(&a, None).unwrap();
    let v = connect(&b).await.unwrap();
    assert_eq!(v["state"], "NO_SHELL", "the second agent joins at the menu: {v}");
    let name = v["session"].as_str().unwrap().to_string();

    // At the menu nothing is asked.
    let n = gate.calls().len();
    press(&b, &["C-u"]).await.unwrap().unwrap();
    m.capture(&b, None, 50).await.unwrap();
    assert_eq!(gate.calls().len(), n, "{:?}", gate.calls());
    gate.answers(Some(true), None);
    let call = press(&b, &["8", "Enter"]);
    gate.asked(n + 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!call.is_finished(), "the shell is shown after the answer");
    assert_ne!(m.list()[0].name, name, "the shell was asked for the machine's name");
    gate.answers(Some(true), Some(true));
    let v = call.await.unwrap().unwrap();
    assert!(v["session"] == m.list()[0].name && v["notes"].to_string().contains("now called"), "{v}");
    m.capture(&b, None, 50).await.unwrap();
    assert_eq!(gate.calls().len(), n + 1, "asked once: {:?}", gate.calls());
    m.release(&b, None).unwrap();

    // The first agent has not been asked with the name yet. Its reading is enough.
    gate.answers(Some(true), Some(false));
    err_of(m.capture(&a, None, 50).await, "outside_workspace");
    assert_eq!(gate.calls().len(), n + 2, "{:?}", gate.calls());
    gone(&fx).await;
    drop(m);
    fx.finish().await;
}
