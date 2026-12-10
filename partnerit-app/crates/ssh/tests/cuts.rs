//! job-5d5.6: the terminal's last line, quoted by an error, a status result and the audit records, is cut from the
//! redacted screen. A line from the middle of a private key block on the screen is shown and recorded as the block's
//! marker, and the key is one incident however many cuts quote it.

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use std::time::Duration;

/// A visibly fake, truncated private key (no END line, as `head` leaves it), assembled at run time.
fn fake_key() -> (String, Vec<String>) {
    let body: Vec<String> = (0..5).map(|i| format!("FAKE0KEY0BODY0LINE0{i}{}", "AbCdEfGh0123".repeat(4))).collect();
    let begin = ["-----BEGIN ", "OPENSSH PRIVATE", " KEY-----"].concat();
    (format!("{begin}\n{}\n", body.join("\n")), body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_line_cut_from_its_block_is_redacted_once() {
    let Some(sshd) = Sshd::start("a_key_line_cut_from_its_block_is_redacted_once") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("a_key_line_cut_from_its_block_is_redacted_once", script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();

    let (key, body) = fake_key();
    sshd.exec(&format!("printf '%s' '{key}' > /tmp/fake-key.txt && chmod 644 /tmp/fake-key.txt"));
    // The key reaches the screen after `send_raw` returned its view, so only the cuts below quote it; the last line
    // on the screen is then a body line, which on its own is not a recognisable secret.
    m.send_raw(&c, None, "sleep 2; head -n 6 /tmp/fake-key.txt; sleep 60", None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;

    let f = m.run(&c, None, "echo next", None, None).await.expect_err("the terminal is busy");
    assert!(f.message.contains("[REDACTED:private-key:"), "{}: {}", f.kind, f.message);
    let v = m.status(&c, None).await.unwrap();
    let last = v["last_line"].as_str().unwrap_or_default().to_string();
    assert!(last.contains("[REDACTED:private-key:"), "{v}");

    // The audit record of the refusal quotes the same line, as the marker.
    let refused: Vec<String> = fx.audit_records("ssh_refused").iter().map(|r| r.to_string()).collect();
    assert!(refused.iter().any(|r| r.contains("terminal busy with a prompt: [REDACTED:private-key:")), "{refused:?}");
    let audit = fx.audit_text();
    for line in &body {
        assert!(!f.message.contains(line.as_str()) && !last.contains(line.as_str()), "a body line in a tool result");
        assert!(!audit.contains(line.as_str()), "a body line in the audit log");
    }
    let incidents: Vec<serde_json::Value> = fx.audit_records("secret_detected").into_iter().filter(|r| r.to_string().contains("private-key")).collect();
    assert_eq!(incidents.len(), 1, "one key, one incident across the cuts: {incidents:?}");
    let r = incidents[0].to_string();
    assert!(r.contains(r#""route":"tool_result""#) && r.contains(r#""model":"no""#), "{r}");

    m.keys(&c, None, &["C-c".to_string()], None).await.unwrap();
    m.disconnect(&c, None).await.unwrap();
    fx.finish().await;
}

/// A visibly fake, truncated key like [`fake_key`], with its own body (`seed` keeps two keys apart).
fn fake_key_of(seed: &str) -> String {
    let body: Vec<String> = (0..5).map(|i| format!("FAKE0KEY0{seed}0LINE0{i}{}", "AbCdEfGh0123".repeat(4))).collect();
    let begin = ["-----BEGIN ", "OPENSSH PRIVATE", " KEY-----"].concat();
    format!("{begin}\n{}\n", body.join("\n"))
}

fn private_key_incidents(fx: &Fx) -> usize {
    fx.audit_records("secret_detected").iter().filter(|r| r.to_string().contains("private-key")).count()
}

/// job-5d5.8: a key block that grows between two cuts is the same secret, not a second incident.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_block_that_grows_between_two_cuts_is_one_incident() {
    let Some(sshd) = Sshd::start("a_key_block_that_grows_between_two_cuts_is_one_incident") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("a_key_block_that_grows_between_two_cuts_is_one_incident", script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();

    let key = fake_key_of("GROW");
    sshd.exec(&format!("printf '%s' '{key}' > /tmp/fake-key.txt && chmod 644 /tmp/fake-key.txt"));
    // The header and three body lines first, the last two body lines a few seconds later.
    m.send_raw(&c, None, "sleep 2; head -n 4 /tmp/fake-key.txt; sleep 4; tail -n +5 /tmp/fake-key.txt; sleep 60", None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let first = m.status(&c, None).await.unwrap()["last_line"].as_str().unwrap_or_default().to_string();
    assert!(first.contains("[REDACTED:private-key:1]"), "{first}");
    assert_eq!(private_key_incidents(&fx), 1);

    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = m.status(&c, None).await.unwrap()["last_line"].as_str().unwrap_or_default().to_string();
    assert!(second.contains("[REDACTED:private-key:1]"), "the grown block keeps its marker number: {second}");
    assert_eq!(private_key_incidents(&fx), 1, "the grown block is not a second incident");

    m.keys(&c, None, &["C-c".to_string()], None).await.unwrap();
    m.disconnect(&c, None).await.unwrap();
    fx.finish().await;
}

/// job-5d5.8: the same key in a returned screen (the whole-result path) and in a cut is one incident, whichever
/// path sees it first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_key_in_a_returned_screen_and_in_a_cut_is_one_incident() {
    let Some(sshd) = Sshd::start("the_same_key_in_a_returned_screen_and_in_a_cut_is_one_incident") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("the_same_key_in_a_returned_screen_and_in_a_cut_is_one_incident", script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    for (seed, name) in [("CUTFIRST", "a"), ("SCREENFIRST", "b")] {
        sshd.exec(&format!("printf '%s' '{}' > /tmp/fake-key-{name}.txt && chmod 644 /tmp/fake-key-{name}.txt", fake_key_of(seed)));
    }

    // A cut first (the key appears after `send_raw` returned its view), then the returned screen.
    m.send_raw(&c, None, "sleep 2; head -n 6 /tmp/fake-key-a.txt; sleep 60", None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    m.status(&c, None).await.unwrap();
    assert_eq!(private_key_incidents(&fx), 1, "the cut reported the key");
    let screen = m.capture(&c, None, 30).await.unwrap()["screen"].as_str().unwrap_or_default().to_string();
    assert!(screen.contains("[REDACTED:private-key:1]") && !screen.contains("FAKE0KEY0CUTFIRST"), "{screen}");
    assert_eq!(private_key_incidents(&fx), 1, "the returned screen did not add a second incident");

    // The returned screen first (the key is in the screen of the call), then a cut.
    m.keys(&c, None, &["C-c".to_string()], None).await.unwrap();
    m.send_raw(&c, None, "head -n 6 /tmp/fake-key-b.txt; sleep 60", None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let screen = m.capture(&c, None, 30).await.unwrap()["screen"].as_str().unwrap_or_default().to_string();
    assert!(screen.contains("[REDACTED:private-key:2]"), "{screen}");
    assert_eq!(private_key_incidents(&fx), 2, "the second key is one more incident");
    m.status(&c, None).await.unwrap();
    assert_eq!(private_key_incidents(&fx), 2, "the cut did not add a second incident for it");

    m.keys(&c, None, &["C-c".to_string()], None).await.unwrap();
    m.disconnect(&c, None).await.unwrap();
    fx.finish().await;
}
