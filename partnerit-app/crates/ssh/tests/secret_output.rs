//! job-cdhm: a value that only the command tells (`kubectl get secret x -o jsonpath={.data.password}`) is hidden in every
//! tool result of a session: the output of `run`, the log of a background job, the screen after a timeout or raw input, the
//! terminal's last line, a full-screen program. In the container `kubectl` and `aws` are scripts that print made-up values.

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use std::time::Duration;

/// Words no rule takes for a secret on its own.
const VALUE: &str = "fake words one two";
const OTHER: &str = "FakeOther7value";

/// The tools, as the real ones answer these arguments.
const TOOLS: &str = r#"cat > /usr/local/bin/kubectl <<'END'
#!/bin/sh
case "$*" in
  *missing*) echo 'Error from server (NotFound): secrets "missing" not found' >&2; exit 1 ;;
  *metadata.name*) printf %s db ;;
  *jsonpath*slow*) printf 'fake words one two\n'; sleep 30 ;;
  *jsonpath*other*) printf FakeOther7value ;;
  *jsonpath*) printf 'fake words one two' | base64 | tr -d '\n' ;;
  *) printf 'NAME   TYPE     DATA   AGE\ndb     Opaque   1      3d\n' ;;
esac
END
cat > /usr/local/bin/aws <<'END'
#!/bin/sh
printf '{\n    "Name": "db",\n    "SecretString": "fake words one two",\n    "CreatedDate": "2026-12-16"\n}\n'
END
chmod 755 /usr/local/bin/kubectl /usr/local/bin/aws"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_only_its_command_tells_is_hidden_on_every_path() {
    let Some(sshd) = Sshd::start("a_value_only_its_command_tells_is_hidden_on_every_path") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    sshd.exec(TOOLS);
    m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();

    let out = |v: &serde_json::Value| v["output"].as_str().unwrap_or_default().trim().to_string();
    let get = "kubectl get secret db -o jsonpath={.data.p}";

    // `run`: the value decoded, encoded, and in a JSON answer with its names.
    let v = m.run(&c, None, &format!("{get} | base64 -d"), None, None).await.unwrap();
    assert_eq!(out(&v), "[REDACTED:kubernetes-secret:1]", "{v}");
    let v = m.run(&c, None, get, None, None).await.unwrap();
    assert_eq!(out(&v), "[REDACTED:kubernetes-secret:1]", "the encoded form has the number of the value: {v}");
    let v = m.run(&c, None, "aws secretsmanager get-secret-value --secret-id db", None, None).await.unwrap();
    // The same value under another tool keeps its number; the marker names the kind it was found as here.
    assert!(out(&v).contains("\"Name\": \"db\"") && out(&v).contains("\"SecretString\": \"[REDACTED:secret:1]\"") && out(&v).contains("2026-12-16"), "{v}");

    // Untouched: metadata, an error, an output that does not reach the agent.
    let v = m.run(&c, None, "kubectl get secret", None, None).await.unwrap();
    assert!(out(&v).contains("db     Opaque   1      3d"), "{v}");
    let v = m.run(&c, None, "kubectl get secret db -o jsonpath={.metadata.name}", None, None).await.unwrap();
    assert_eq!(out(&v), "db", "{v}");
    let v = m.run(&c, None, "kubectl get secret missing -o jsonpath={.data.p}", None, None).await.unwrap();
    assert_eq!(out(&v), "Error from server (NotFound): secrets \"missing\" not found", "{v}");
    let v = m.run(&c, None, &format!("{get} | base64 -d | wc -c"), None, None).await.unwrap();
    assert_eq!(out(&v), "18", "{v}");

    // A value seen again in the output of another command.
    let v = m.run(&c, None, "kubectl get secret db -o jsonpath={.data.other}", None, None).await.unwrap();
    assert_eq!(out(&v), "[REDACTED:kubernetes-secret:2]", "{v}");
    let v = m.run(&c, None, "echo Fake''Other7value is set", None, None).await.unwrap();
    assert_eq!(out(&v), "[REDACTED:kubernetes-secret:2] is set", "{v}");

    // A background job, read by its tool and by a command.
    let v = m.start(&c, None, &format!("{get} | base64 -d; echo"), None).await.unwrap();
    let job = v["job"].as_str().unwrap().to_string();
    let log = v["log"].as_str().unwrap().to_string();
    m.wait(&c, None, &job, Some(Duration::from_secs(20))).await.unwrap();
    let v = m.log(&c, None, &job, 50).await.unwrap();
    assert!(v["log"].as_str().unwrap_or_default().starts_with("[REDACTED:kubernetes-secret:1]\n--- status: FINISHED"), "{v}");
    let v = m.run(&c, None, &format!("tail -n 5 {log}"), None, None).await.unwrap();
    assert_eq!(out(&v), "[REDACTED:kubernetes-secret:1]", "{v}");

    // The screen holds all of it; the commands stand above their output.
    let v = m.capture(&c, None, 300).await.unwrap();
    let screen = v["screen"].as_str().unwrap_or_default().to_string();
    assert!(!screen.contains(VALUE) && !screen.contains(OTHER), "{screen}");
    assert!(screen.contains(get) && screen.contains("db     Opaque   1      3d") && screen.contains("secrets \"missing\" not found"), "{screen}");

    // A command that timed out: the value is on the screen, nothing was returned.
    let slow = "kubectl get secret db -o jsonpath={.data.slow}";
    let f = m.run(&c, None, slow, Some(Duration::from_secs(3)), None).await.expect_err("it runs on");
    assert!(!f.message.contains(VALUE) && !f.data.to_string().contains(VALUE), "{}", f.message);
    let v = m.status(&c, None).await.unwrap();
    assert_eq!(v["last_line"].as_str().unwrap_or_default().trim(), "[REDACTED:kubernetes-secret:1]", "{v}");
    let v = m.capture(&c, None, 10).await.unwrap();
    assert!(!v.to_string().contains(VALUE) && v["screen"].as_str().unwrap_or_default().contains("[REDACTED:kubernetes-secret:1]"), "{v}");
    m.keys(&c, None, &["C-c".to_string()], None).await.unwrap();

    // Raw input, and then a full-screen program: it shows no command line.
    m.send_raw(&c, None, &format!("{get} | base64 -d; echo"), None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let v = m.capture(&c, None, 20).await.unwrap();
    assert!(!v.to_string().contains(VALUE), "{v}");
    m.send_raw(&c, None, &format!("{get} | base64 -d | (printf '\\033[?1049h\\033[H'; cat; sleep 4; printf '\\033[?1049l')"), None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let v = m.capture(&c, None, 20).await.unwrap();
    assert_eq!(v["alternate_screen"], true, "{v}");
    assert!(!v.to_string().contains(VALUE) && v.to_string().contains("[REDACTED:kubernetes-secret:"), "{v}");
    tokio::time::sleep(Duration::from_secs(4)).await;

    m.disconnect(&c, None).await.unwrap();

    // The records: incidents that name the rule, never the value.
    let audit = fx.audit_text();
    assert!(!audit.contains(VALUE) && !audit.contains(OTHER), "a value in the audit log");
    let incidents: Vec<String> = fx.audit_records("secret_detected").iter().map(|r| r.to_string()).collect();
    // One incident per value and rule for the session's life: the value, its base64 form and the second value by `kubectl`,
    // the value by `aws`.
    let count = |rule: &str| incidents.iter().filter(|i| i.contains(rule)).count();
    assert_eq!(count("text.secret.output.stored"), 1, "{incidents:#?}");
    // A fourth when the last row above the page was wrapped: the screen model joins it with the page's first row.
    assert!((3..=4).contains(&count("text.secret.output.kubernetes")), "{incidents:#?}");
    assert!(incidents.iter().all(|i| i.contains(r#""model":"no""#)), "{incidents:#?}");
    fx.finish().await;
}

/// A start that ended with an error may have started the job: its log is known by its command all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jobs_and_keys_are_known_by_their_command_too() {
    let Some(sshd) = Sshd::start("jobs_and_keys_are_known") else { return };
    let script = Script::new();
    // The line that starts a job takes half a second.
    let fx = Fx::new(script.clone(), |s| s.term.job_timeout = Duration::from_millis(400)).await;
    let m = fx.mgr().clone();
    let c = conv(2);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    sshd.exec(TOOLS);
    m.connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    err_of(m.start(&c, None, "kubectl get secret db -o jsonpath={.data.p} | base64 -d; echo", None).await, "timeout");
    tokio::time::sleep(Duration::from_secs(1)).await;
    m.keys(&c, None, &["C-u".to_string()], None).await.unwrap();
    let jobs = m.jobs(&c, None).await.unwrap();
    let job = jobs["jobs"][0]["job"].as_str().unwrap_or_else(|| panic!("{jobs}")).to_string();
    let v = m.log(&c, None, &job, 50).await.unwrap();
    assert!(!v.to_string().contains(VALUE) && v["log"].as_str().unwrap().contains("[REDACTED:kubernetes-secret:"), "{v}");

    // Also when a command names the job's script, or the log by a pattern. Several files in one answer: each part of it has
    // its own marker.
    let dir = "$HOME/.ai-jobs";
    for cmd in [format!("cat {dir}/{job}.sh {dir}/{job}.log | tail -n 1"), format!("cat {dir}/*.log"), format!("(cd {dir} && tail -n 5 {}*)", &job[..8])] {
        let v = m.run(&c, None, &cmd, None, None).await.unwrap();
        assert!(!v.to_string().contains(VALUE) && v["output"].as_str().unwrap().contains("[REDACTED:kubernetes-secret:"), "{cmd}: {v}");
    }

    // Keys that run a line are followed like `send_raw`: on a full-screen program's page no command line tells.
    m.keys(&c, None, &[format!("kubectl get secret db -o jsonpath={{.data.p}} | base64 -d | (printf '\\033[?1049h\\033[H'; cat; sleep 4; printf '\\033[?1049l')"), "Enter".into()], None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let v = m.capture(&c, None, 20).await.unwrap();
    assert_eq!(v["alternate_screen"], true, "{v}");
    assert!(!v.to_string().contains(VALUE) && v.to_string().contains("[REDACTED:kubernetes-secret:"), "{v}");
    tokio::time::sleep(Duration::from_secs(4)).await;

    // The same in any place of the call, and with any key that ends a line.
    let page = "kubectl get secret db -o jsonpath={.data.p} | base64 -d | (printf '\\033[?1049h\\033[H'; cat; sleep 4; printf '\\033[?1049l')";
    for keys in [&["cd /tmp", "Enter", page, "Enter"][..], &["C-u", page, "Enter"], &[page, "C-m"], &[page, "C-j"]] {
        let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        let v = m.keys(&c, None, &keys, None).await.unwrap();
        assert!(!v.to_string().contains(VALUE), "{keys:?}: {v}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let v = m.capture(&c, None, 20).await.unwrap();
        assert_eq!(v["alternate_screen"], true, "{keys:?}: {v}");
        assert!(!v.to_string().contains(VALUE) && v.to_string().contains("[REDACTED:kubernetes-secret:"), "{keys:?}: {v}");
        tokio::time::sleep(Duration::from_secs(4)).await;
    }

    // A `*` in another command is no log of the job.
    let v = m.run(&c, None, "cd /tmp; echo 'select count(*)' harmless words", None, None).await.unwrap();
    assert_eq!(v["output"].as_str().unwrap().trim(), "select count(*) harmless words", "{v}");
    fx.finish().await;
}
