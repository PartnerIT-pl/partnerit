//! SSH sessions against the test sshd container: connect with the host-key question and the password answered by the
//! scripted window, commands, leases between two conversations, the guard, a blocked terminal, background jobs, `su`,
//! release and disconnect; and connects that fail without leaving a terminal behind.

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use std::time::Duration;

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_run_leases_guard_su_jobs() {
    let Some(sshd) = Sshd::start("connect_run_leases_guard_su_jobs") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let (c1, c2) = (conv(1), conv(2));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();

    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c1, target(), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let name = s(&v, "session");
    assert_eq!(name, format!("ai-{CONTAINER_HOSTNAME}"), "renamed after the remote host, as connect_finish does");
    assert!(s(&v, "identity").ends_with(&format!(":tester@{CONTAINER_HOSTNAME}")), "{v}");
    assert_eq!(script.kinds(), vec![PromptKind::HostKeyUnknown, PromptKind::Password]);

    // Plain output, the true host name, no trailing newline, a failing command, long output.
    let v = m.run(&c1, None, "uptime", None, None).await.unwrap();
    assert_eq!(v["exit_code"], 0);
    assert!(s(&v, "output").contains("load average"), "{v}");
    let v = m.run(&c1, None, "uname -n", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), sshd.exec("uname -n").trim());
    let v = m.run(&c1, None, "printf abc", None, None).await.unwrap();
    // Lines as the original prints them (each ends in a newline); the differential test compares the exact text.
    assert_eq!(s(&v, "output").trim_end(), "abc");
    let v = m.run(&c1, None, "false", None, None).await.unwrap();
    assert_eq!(v["exit_code"], 1);
    let v = m.run(&c1, None, "seq 1 3000", None, None).await.unwrap();
    assert_eq!(s(&v, "output").lines().count(), 3000);
    assert_eq!(s(&v, "output").lines().last(), Some("3000"));

    // A second conversation is refused: nothing sent, the guidance names the twin session and the user's takeover.
    let f = err_of(m.run(&c2, Some(&name), "touch /tmp/second-was-here", None, None).await, "held_by_other_conversation");
    assert_eq!(f.code, 10);
    assert!(f.message.contains("twin true") && f.message.contains("only the user"), "{}", f.message);
    assert_eq!(sshd.exec("test -e /tmp/second-was-here && echo yes"), "");
    err_of(m.status(&c2, Some(&name)).await, "held_by_other_conversation");
    assert!(!fx.audit_records("ssh_lease_refused").is_empty());

    // The user gives it to the second conversation from the window (job-0xe), and back: the one that lost it is told so.
    assert_eq!(m.takeover(&name, &c2, partnerit_lease::Consent::Granted).unwrap(), Some(c1.clone()));
    assert_eq!(s(&m.run(&c2, Some(&name), "echo taken", None, None).await.unwrap(), "output").trim(), "taken");
    let f = err_of(m.run(&c1, Some(&name), "touch /tmp/first-was-here", None, None).await, "held_by_other_conversation");
    assert!(f.message.contains("LOST") && f.message.contains("the user's takeover"), "{}", f.message);
    assert_eq!(sshd.exec("test -e /tmp/first-was-here && echo yes"), "");
    assert_eq!(m.takeover(&name, &c1, partnerit_lease::Consent::Granted).unwrap(), Some(c2.clone()));
    assert_eq!(fx.audit_records("lease_taken_over").len(), 2);

    // A twin session to the same target for the second conversation (the key is known now: only the password).
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c2, target(), None, true, None).await.unwrap();
    let twin = s(&v, "session");
    assert_eq!(twin, format!("ai-{CONTAINER_HOSTNAME}-2"));
    let v = m.run(&c2, Some(&twin), "echo twin-ok", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "twin-ok");
    // Without a name, each conversation gets the session it holds.
    assert_eq!(s(&m.run(&c2, None, "true", None, None).await.unwrap(), "session"), twin);
    assert_eq!(s(&m.run(&c1, None, "true", None, None).await.unwrap(), "session"), name);
    m.disconnect(&c2, Some(&twin)).await.unwrap();

    // The guard: a destructive command is refused before anything is sent, and recorded.
    let f = err_of(m.run(&c1, None, "rm -rf /tmp/guard-probe", None, None).await, "blocked");
    assert!(f.message.contains("approval"), "{}", f.message);
    err_of(m.run(&c1, None, "rm --recursive --force /tmp/guard-probe", None, None).await, "blocked");
    err_of(m.start(&c1, None, "systemctl stop ssh", None).await, "blocked");
    assert!(fx.audit_records("ssh_command_blocked").len() >= 3);
    // A secret stops nothing, also one that only the driver's rules know: it runs, with one incident, also when the output
    // shows the value again; nothing that is written has it.
    let mut incidents = fx.audit_records("secret_detected").len();
    for c in ["PASSWORD=fake-not-secret-0009 sh -c 'echo got-$PASSWORD'", "sshpass -p fake-not-secret-0009 true; echo got-it"] {
        let v = m.run(&c1, None, c, None, None).await.unwrap();
        assert!(s(&v, "output").contains("got-"), "{v}");
        assert!(v["notes"].to_string().contains("recorded as an incident"), "{v}");
        let last = m.status(&c1, None).await.unwrap().to_string();
        assert!(!last.contains("fake-not-secret-0009"), "{last}");
        incidents += 1;
        assert_eq!(fx.audit_records("secret_detected").len(), incidents, "{c}: one incident");
    }
    // The risk beside the secret still counts, and the incident says that nothing ran.
    let f = err_of(m.run(&c1, None, "PASSWORD=fake-not-secret-0009 rm -rf /tmp/guard-probe", None, None).await, "blocked");
    assert!(f.message.contains("approval") && f.message.contains("recorded as an incident") && !f.message.contains("fake-not-secret-0009"), "{}", f.message);
    let v = m.start(&c1, None, "PASSWORD=fake-not-secret-0009 true", None).await.unwrap();
    m.wait(&c1, None, &s(&v, "job"), Some(Duration::from_secs(30))).await.unwrap();
    m.send_raw(&c1, None, "TOKEN=fake-not-secret-0010", None).await.unwrap();
    incidents += 3;
    assert_eq!(fx.audit_records("secret_detected").len(), incidents, "{:?}", fx.audit_records("secret_detected"));
    m.keys(&c1, None, &["C-c".to_string()], None).await.unwrap();
    // At a password prompt nothing with a secret is typed.
    err_of(m.run(&c1, None, "read -rsp 'Password: ' x", Some(Duration::from_secs(2)), None).await, "timeout");
    let f = err_of(m.send_raw(&c1, None, "TOKEN=fake-not-secret-0010", None).await, "blocked");
    assert!(f.message.contains("password"), "{}", f.message);
    assert_eq!(fx.audit_records("secret_detected").len(), incidents + 1);
    m.keys(&c1, None, &["C-c".to_string()], None).await.unwrap();
    assert!(!fx.audit_text().contains("fake-not-secret-0009") && !fx.audit_text().contains("fake-not-secret-0010"));
    assert!(m.job_records().iter().all(|j| !format!("{j:?}").contains("fake-not-secret")));
    assert_eq!(s(&m.run(&c1, None, "echo still-fine", None, None).await.unwrap(), "output").trim(), "still-fine");

    // A timeout leaves the terminal blocked; run refuses until C-c brings the prompt back.
    err_of(m.run(&c1, None, "sleep 30", Some(Duration::from_secs(2)), None).await, "timeout");
    err_of(m.run(&c1, None, "echo x", None, None).await, "terminal_blocked");
    assert_eq!(s(&m.status(&c1, None).await.unwrap(), "state"), "BLOCKED");
    m.keys(&c1, None, &["C-c".to_string()], None).await.unwrap();
    assert_eq!(s(&m.run(&c1, None, "echo back", None, None).await.unwrap(), "output").trim(), "back");

    // Background jobs.
    let v = m.start(&c1, None, "sleep 1; echo job-done", None).await.unwrap();
    let job = s(&v, "job");
    let v = m.wait(&c1, None, &job, Some(Duration::from_secs(30))).await.unwrap();
    assert_eq!(v["exit_code"], 0, "{v}");
    assert!(s(&m.log(&c1, None, &job, 10).await.unwrap(), "log").contains("job-done"));
    assert_eq!(m.jobs(&c1, None).await.unwrap()["jobs"].as_array().unwrap().len(), 2);
    assert_eq!(m.job_records().len(), 2);

    // su: the password comes from the window; the result is root, the history silenced.
    script.push(PromptKind::SuPassword, Answer::Text(ROOT_PASSWORD));
    let v = m.su(&c1, None, "root", Some("test"), None).await.unwrap();
    assert_eq!(s(&v, "su"), "OK", "{v}");
    assert!(s(&v, "identity").starts_with("0:root@"), "{v}");
    assert_eq!(s(&m.run(&c1, None, "id -u", None, None).await.unwrap(), "output").trim(), "0");
    assert_eq!(s(&m.run(&c1, None, "echo ${HISTFILE:-unset}", None, None).await.unwrap(), "output").trim(), "unset");
    assert_eq!(s(&m.su(&c1, None, "root", None, None).await.unwrap(), "su"), "ALREADY");
    let su_text = script.asked.lock().unwrap().last().unwrap().1.clone();
    assert!(su_text.contains("root") && su_text.contains(CONTAINER_HOSTNAME) && su_text.contains("test"), "{su_text}");

    // Release: the second conversation may take the session at once, with a note.
    m.release(&c1, None).unwrap();
    let v = m.run(&c2, Some(&name), "echo taken", None, None).await.unwrap();
    assert!(v["notes"].to_string().contains("took over"), "{v}");
    err_of(m.run(&c1, Some(&name), "echo mine", None, None).await, "held_by_other_conversation");

    // The list for the sessions panel.
    let l = m.list();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].holder.as_ref(), Some(&c2));
    assert_eq!(l[0].state, "READY");

    m.disconnect(&c2, Some(&name)).await.unwrap();
    assert_eq!(fx.terminals().await, 0);
    err_of(m.run(&c2, Some(&name), "true", None, None).await, "no_session");
    for k in ["ssh_connect", "ssh_connected", "session_opened", "session_closed", "ssh_command_sent", "lease_acquired", "lease_released", "lease_taken_over", "askpass_prompt", "ssh_su"] {
        assert!(!fx.audit_records(k).is_empty(), "no {k} record");
    }
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_connects_leave_nothing() {
    let Some(sshd) = Sshd::start("failed_connects_leave_nothing") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(3);
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();

    // The host key refused.
    script.push(PromptKind::HostKeyUnknown, Answer::No);
    let f = err_of(m.connect(&c, target(), None, false, None).await, "connect_failed");
    assert_eq!(f.data["reason"], "host_key_not_accepted", "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    // A wrong password (once; the test settings allow one attempt).
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(WRONG_PASSWORD));
    let f = err_of(m.connect(&c, target(), None, false, None).await, "connect_failed");
    assert_eq!(f.data["reason"], "authentication_failed", "{}", f.message);
    assert_eq!(fx.terminals().await, 0, "a failed connect must not leave a terminal");
    assert!(m.list().is_empty());
    assert_eq!(fx.askpass.as_ref().unwrap().launches(), 0);

    // The user cancels the password window: ssh is ended.
    script.push(PromptKind::Password, Answer::Cancel);
    let f = err_of(m.connect(&c, target(), None, false, None).await, "connect_failed");
    // Strict since job-8vg.36: with one attempt allowed ssh may end on its own right after the cancel, and the
    // remembered cancel still decides the reason.
    assert_eq!(f.data["reason"], "cancelled_by_user", "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    // Nobody listens on the port.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = err_of(m.connect(&c, Target::parse("tester@127.0.0.1", Some(port as i64)).unwrap(), None, false, None).await, "connect_failed");
    assert_eq!(f.data["reason"], "connection_refused", "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    // The user does not answer in time: connect returns, the session waits; disconnect closes the window.
    script.push(PromptKind::Password, Answer::Hang);
    let f = err_of(m.connect(&c, target(), None, false, Some(Duration::from_secs(3))).await, "waiting_for_user");
    assert_eq!(f.code, 5);
    let name = f.data["session"].as_str().unwrap().to_string();
    assert_eq!(err_of(m.status(&c, Some(&name)).await, "connecting").code, 4);
    let dismissed = script.dismissed.lock().unwrap().len();
    m.disconnect(&c, Some(&name)).await.unwrap();
    for _ in 0..100 {
        if script.dismissed.lock().unwrap().len() > dismissed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(script.dismissed.lock().unwrap().len() > dismissed, "the open window must be closed when ssh ends");
    assert_eq!(fx.terminals().await, 0);
    assert_eq!(fx.audit_records("ssh_connect_failed").len(), 4);
    fx.finish().await;
}

/// Decision for the job-8vg.7 note: a short call of a conversation that ends while its long `run` still runs must not
/// end the reservation of that `run`; otherwise the lease expires under it and another conversation gets the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_keep_the_longest_reservation() {
    let Some(sshd) = Sshd::start("concurrent_calls_keep_the_longest_reservation") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| s.lease_ttl = Duration::from_secs(2)).await;
    let m = fx.mgr().clone();
    let (c1, c2) = (conv(21), conv(22));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let name = s(&m.connect(&c1, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap(), "session");

    let m2 = m.clone();
    let c1b = c1.clone();
    let long = tokio::spawn(async move { m2.run(&c1b, None, "sleep 6; echo long-done", Some(Duration::from_secs(20)), None).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    // A short call of the same conversation while the run is in flight.
    m.capture(&c1, None, 5).await.unwrap();
    // Longer than the idle limit after the short call ended: the run's reservation must still hold.
    tokio::time::sleep(Duration::from_secs(3)).await;
    err_of(m.run(&c2, Some(&name), "echo intruder", None, None).await, "held_by_other_conversation");
    let v = long.await.unwrap().unwrap();
    assert_eq!(s(&v, "output").trim(), "long-done");
    // When nothing runs any more, the idle limit applies again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let v = m.run(&c2, Some(&name), "echo after-idle", None, None).await.unwrap();
    assert!(v["notes"].to_string().contains("took over"), "{v}");
    fx.finish().await;
}

/// job-g04a: a login is finished by one call, however many find the prompt at once: the calls after a connect that gave up
/// waiting, and a call next to the connect that still waits. Each session is recorded as opened once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_is_finished_once() {
    let Some(sshd) = Sshd::start("a_login_is_finished_once") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(31);
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let probes = || fx.audit_records("ssh_command_sent").iter().filter(|r| r.to_string().contains("\"text\":\":\"")).count();

    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Late(Duration::from_secs(3), USER_PASSWORD));
    let f = err_of(m.connect(&c, target(), None, false, Some(Duration::from_secs(1))).await, "waiting_for_user");
    let name = f.data["session"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let calls: Vec<_> = (0..4)
        .map(|i| {
            let (m, c, name) = (m.clone(), c.clone(), name.clone());
            tokio::spawn(async move {
                if i % 2 == 0 { m.status(&c, Some(&name)).await } else { m.capture(&c, Some(&name), 5).await }
            })
        })
        .collect();
    for call in calls {
        call.await.unwrap().unwrap();
    }
    assert_eq!((fx.audit_records("session_opened").len(), fx.audit_records("ssh_connected").len(), probes()), (1, 1, 1));

    script.push(PromptKind::Password, Answer::Late(Duration::from_secs(1), USER_PASSWORD));
    let connect = {
        let (m, c, target) = (m.clone(), c.clone(), target());
        tokio::spawn(async move { m.connect(&c, target, Some("ai-second".into()), true, None).await })
    };
    while !connect.is_finished() {
        let _ = m.status(&c, Some("ai-second")).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let v = connect.await.unwrap().unwrap();
    assert_eq!((s(&v, "session"), s(&v, "state"), s(&v, "host")), ("ai-second".into(), "READY".into(), CONTAINER_HOSTNAME.into()), "{v}");
    assert!(!v["host_fingerprints"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!((fx.audit_records("session_opened").len(), fx.audit_records("ssh_connected").len(), probes()), (2, 2, 2));
    drop(m);
    fx.finish().await;
}
