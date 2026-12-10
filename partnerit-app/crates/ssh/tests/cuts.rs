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
