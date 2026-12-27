//! The login and `su` paths of the SSH tools against a real `sshd` (`tests/sshd-auth`), in the situations
//! administrators meet: a second factor, a key with a passphrase, a cancelled or wrong password, unknown and changed
//! host keys, `ssh` killed while the window asks, an expired or locked account, a server that closes the connection, a
//! port where nothing listens, and `su` (wrong password, missing account, `nologin`, cancel, `exit`).
//!
//! Each case checks the tool result (code, kind, the text an agent acts on), the audit records, that nothing was typed
//! where no free shell prompt was, and at the end ([`Fx::finish_checked`]) that no terminal, launch, socket or process
//! is left and that no password, code or passphrase is in any file of the test's state directory.
//!
//! Every password, code and seed is a visibly fake value of the container; the key pair is generated here, in a
//! temporary directory. Skipped with a printed reason when Docker is missing.
// Unix-only test: Unix permissions, sockets or signals (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{SshSettings, Target};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MFA_PASSWORD: &str = "fake-mfa-password-0004";
const PASSPHRASE: &str = "fake-key-passphrase-0005";
const EXPIRED_PASSWORD: &str = "fake-expired-password-0006";
const LOCKED_PASSWORD: &str = "fake-locked-password-0007";
const NOLOGIN_PASSWORD: &str = "fake-nologin-password-0008";
const RPROMPT_PASSWORD: &str = "fake-rprompt-password-0010";
/// Scratch codes of the `mfa` account (single use each).
const CODE_1: &str = "10000001";
const CODE_2: &str = "10000002";
const WRONG_CODE: &str = "99999999";

const ALL_SECRETS: &[&str] = &[MFA_PASSWORD, PASSPHRASE, EXPIRED_PASSWORD, LOCKED_PASSWORD, NOLOGIN_PASSWORD, RPROMPT_PASSWORD, CODE_1, CODE_2, WRONG_CODE];

/// Sets `ssh -o` options, replacing the test settings' own (`ssh` takes the first value of an option, so appending
/// would change nothing). An empty value removes the option (the `ssh` default applies).
fn opts(s: &mut SshSettings, set: &[(&str, &str)]) {
    let keys: Vec<String> = set.iter().map(|(k, _)| format!("{k}=")).collect();
    let mut kept = Vec::new();
    let mut it = s.extra_args.iter().peekable();
    while let Some(a) = it.next() {
        if a == "-o" && it.peek().is_some_and(|v| keys.iter().any(|k| v.starts_with(k.as_str()))) {
            it.next();
            continue;
        }
        kept.push(a.clone());
    }
    let mut args = Vec::new();
    for (k, v) in set {
        if !v.is_empty() {
            args.push("-o".to_string());
            args.push(format!("{k}={v}"));
        }
    }
    args.extend(kept);
    s.extra_args = args;
}

fn target(user: &str, port: u16) -> Target {
    Target::parse(&format!("{user}@127.0.0.1"), Some(port as i64)).unwrap()
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn known_hosts(fx: &Fx) -> std::path::PathBuf {
    fx.dir.path().join("home/known_hosts")
}

/// The payload of an audit record.
fn data(r: &serde_json::Value) -> &serde_json::Value {
    if r["data"].is_object() {
        &r["data"]
    } else {
        &r["event"]["data"]
    }
}

/// The askpass records of the audit log as (kind, outcome).
fn prompts(fx: &Fx) -> Vec<(String, String)> {
    fx.audit_records("askpass_prompt")
        .iter()
        .map(|r| {
            let d = data(r);
            (d["kind"].as_str().unwrap_or_default().to_string(), d["outcome"].as_str().unwrap_or_default().to_string())
        })
        .collect()
}

/// Nothing was typed into the session's terminal (no command of the agent, no internal probe): the login never
/// reached a free shell prompt.
fn nothing_typed(fx: &Fx) {
    assert!(fx.audit_records("ssh_command_sent").is_empty(), "something was typed: {:?}", fx.audit_records("ssh_command_sent"));
}

/// A connect error of kind `connect_failed` with the given reason.
fn failed(r: Result<serde_json::Value, partnerit_ssh::Fail>, reason: &str) -> partnerit_ssh::Fail {
    let f = err_of(r, "connect_failed");
    assert_eq!(f.data["reason"], reason, "{}", f.message);
    assert_eq!(f.code, 4, "{}", f.message);
    f
}

async fn nothing_left(fx: &Fx) {
    assert_eq!(fx.terminals().await, 0, "a terminal was left");
    assert!(fx.mgr().list().is_empty(), "a session was left");
    assert_eq!(fx.askpass.as_ref().unwrap().launches(), 0, "an askpass launch was left");
}

// ---- the second factor

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_factor() {
    let test = "second_factor";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let kbd = |s: &mut SshSettings| opts(s, &[("PreferredAuthentications", "keyboard-interactive"), ("StrictHostKeyChecking", "no")]);

    // The right password and code: two questions with their own texts; READY.
    let script = Script::new();
    let fx = Fx::new(script.clone(), kbd).await;
    let m = fx.mgr().clone();
    script.push(PromptKind::KeyboardInteractive, Answer::Text(MFA_PASSWORD));
    script.push(PromptKind::KeyboardInteractive, Answer::Text(CODE_1));
    let v = m.connect(&conv(1), target("mfa", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    assert!(s(&v, "identity").ends_with(&format!(":mfa@{AUTH_HOSTNAME}")), "{v}");
    let asked = script.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[0], (PromptKind::KeyboardInteractive, "(mfa@127.0.0.1) Password: ".to_string()));
    assert_eq!(asked[1], (PromptKind::KeyboardInteractive, "(mfa@127.0.0.1) Verification code: ".to_string()));
    assert_eq!(prompts(&fx), vec![("keyboard_interactive".into(), "answered".into()), ("keyboard_interactive".into(), "answered".into())]);
    m.disconnect(&conv(1), None).await.unwrap();
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;

    // A wrong code with one attempt allowed: authentication failure, not a time-out; nothing typed.
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| {
        kbd(s);
        opts(s, &[("NumberOfPasswordPrompts", "1")]);
    })
    .await;
    script.push(PromptKind::KeyboardInteractive, Answer::Text(MFA_PASSWORD));
    script.push(PromptKind::KeyboardInteractive, Answer::Text(WRONG_CODE));
    let t0 = Instant::now();
    let f = failed(fx.mgr().connect(&conv(2), target("mfa", sshd.port), None, false, None).await, "authentication_failed");
    assert!(t0.elapsed() < Duration::from_secs(20), "waited {:?}", t0.elapsed());
    assert!(f.message.contains("authentication failed (wrong password, code or key)"), "{}", f.message);
    assert_eq!(script.kinds(), vec![PromptKind::KeyboardInteractive; 2]);
    nothing_typed(&fx);
    nothing_left(&fx).await;
    fx.finish_checked(ALL_SECRETS).await;

    // ssh's default attempts: after a wrong code the server asks again from the password; the human retries and gets
    // in.
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| {
        kbd(s);
        opts(s, &[("NumberOfPasswordPrompts", "")]);
    })
    .await;
    for a in [MFA_PASSWORD, WRONG_CODE, MFA_PASSWORD, CODE_2] {
        script.push(PromptKind::KeyboardInteractive, Answer::Text(a));
    }
    let v = fx.mgr().connect(&conv(3), target("mfa", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let texts: Vec<String> = script.asked.lock().unwrap().iter().map(|(_, t)| t.clone()).collect();
    assert_eq!(texts.iter().filter(|t| t.ends_with("Verification code: ")).count(), 2, "{texts:?}");
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- a key with a passphrase

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_with_passphrase() {
    let test = "key_with_passphrase";
    let keys = tempfile::tempdir().unwrap();
    let key = keys.path().join("id_ed25519");
    let o = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-C", "partnerit-test-key", "-N", PASSPHRASE, "-f"])
        .arg(&key)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "ssh-keygen: {}", String::from_utf8_lossy(&o.stderr));
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let Some(sshd) = Sshd::start_auth(test, &[("PARTNERIT_AUTHORIZED_KEY", public.trim())]) else { return };
    let key_opts = |s: &mut SshSettings, key: &Path| {
        opts(
            s,
            &[
                ("PubkeyAuthentication", "yes"),
                ("PreferredAuthentications", "publickey"),
                ("IdentitiesOnly", "yes"),
                ("IdentityFile", &key.display().to_string()),
                ("StrictHostKeyChecking", "no"),
                ("NumberOfPasswordPrompts", ""),
            ],
        )
    };

    // A wrong passphrase, then the right one.
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| key_opts(s, &key)).await;
    script.push(PromptKind::Passphrase, Answer::Text(WRONG_PASSWORD));
    script.push(PromptKind::Passphrase, Answer::Text(PASSPHRASE));
    let v = fx.mgr().connect(&conv(1), target("keyuser", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let asked = script.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    for (k, t) in &asked {
        assert_eq!(*k, PromptKind::Passphrase, "shown as a key passphrase, not an account password: {t}");
        assert!(t.starts_with("Enter passphrase for key '") && t.contains("id_ed25519"), "{t}");
    }
    fx.finish_checked(ALL_SECRETS).await;

    // Cancel: one question, the attempt ends with cancelled_by_user.
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| key_opts(s, &key)).await;
    script.push(PromptKind::Passphrase, Answer::Cancel);
    let f = failed(fx.mgr().connect(&conv(2), target("keyuser", sshd.port), None, false, None).await, "cancelled_by_user");
    assert!(f.message.contains("the user cancelled the password window"), "{}", f.message);
    assert_eq!(script.kinds(), vec![PromptKind::Passphrase]);
    nothing_typed(&fx);
    nothing_left(&fx).await;
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- passwords: cancel, three wrong ones, a locked account

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_cancel_wrong_and_locked() {
    let test = "password_cancel_wrong_and_locked";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    // ssh's default of three attempts: a cancel must not lead to further windows (job-8vg.12, item 1).
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("NumberOfPasswordPrompts", ""), ("StrictHostKeyChecking", "no")])).await;
    let m = fx.mgr().clone();

    script.push(PromptKind::Password, Answer::Cancel);
    let t0 = Instant::now();
    let f = failed(m.connect(&conv(1), target("tester", sshd.port), None, false, None).await, "cancelled_by_user");
    assert!(t0.elapsed() < Duration::from_secs(15), "waited {:?}", t0.elapsed());
    assert!(f.message.contains("ssh was ended"), "{}", f.message);
    assert_eq!(script.kinds(), vec![PromptKind::Password], "one cancel, one window");
    let outcomes: Vec<String> = prompts(&fx).into_iter().map(|(_, o)| o).collect();
    assert_eq!(outcomes.first().map(String::as_str), Some("cancelled"), "{outcomes:?}");
    // A later askpass child that ssh ends together with the cancelled attempt may be gone before the endpoint checks
    // its program: that question is `rejected` (reason `unknown_peer`) instead of answered; either way no window.
    assert!(
        outcomes[1..].iter().all(|o| o == "cancelled_remembered" || o == "rejected"),
        "later questions of the launch got no window: {outcomes:?}"
    );
    nothing_typed(&fx);
    nothing_left(&fx).await;

    // Three wrong passwords: authentication_failed after three questions.
    for _ in 0..3 {
        script.push(PromptKind::Password, Answer::Text(WRONG_PASSWORD));
    }
    let before = script.kinds().len();
    let f = failed(m.connect(&conv(1), target("tester", sshd.port), None, false, None).await, "authentication_failed");
    assert_eq!(script.kinds().len() - before, 3, "three password questions");
    assert_eq!(f.data["questions"], 3, "{}", f.to_json());
    assert!(f.message.contains("Permission denied"), "{}", f.message);
    nothing_left(&fx).await;

    // A locked account: authentication failure as well.
    script.push(PromptKind::Password, Answer::Text(LOCKED_PASSWORD));
    script.push(PromptKind::Password, Answer::Cancel);
    let f = err_of(m.connect(&conv(1), target("locked", sshd.port), None, false, None).await, "connect_failed");
    assert!(["authentication_failed", "cancelled_by_user"].contains(&f.data["reason"].as_str().unwrap()), "{}", f.message);
    nothing_typed(&fx);
    nothing_left(&fx).await;
    // With one attempt the locked account is plainly refused.
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    script.push(PromptKind::Password, Answer::Text(LOCKED_PASSWORD));
    failed(fx.mgr().connect(&conv(2), target("locked", sshd.port), None, false, None).await, "authentication_failed");
    nothing_typed(&fx);
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- host keys

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_keys_unknown_and_changed() {
    let test = "host_keys_unknown_and_changed";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let kh = known_hosts(&fx);

    // "No": refused cleanly, nothing stored. The question is a yes/no question with the fingerprint.
    script.push(PromptKind::HostKeyUnknown, Answer::No);
    failed(m.connect(&conv(1), target("tester", sshd.port), None, false, None).await, "host_key_not_accepted");
    let asked = script.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].0.is_yes_no(), "the window offers exactly yes or no");
    assert!(asked[0].1.contains("(yes/no/[fingerprint])"), "{}", asked[0].1);
    assert!(std::fs::read_to_string(&kh).unwrap_or_default().trim().is_empty(), "nothing in known_hosts after no");
    nothing_left(&fx).await;

    // Typed text instead of a choice is not an answer to the host-key question: the helper says "no".
    script.push(PromptKind::HostKeyUnknown, Answer::Text("fake-typed-text"));
    failed(m.connect(&conv(1), target("tester", sshd.port), None, false, None).await, "host_key_not_accepted");
    assert!(std::fs::read_to_string(&kh).unwrap_or_default().trim().is_empty());
    nothing_typed(&fx);

    // "Yes": the key is stored by ssh, its fingerprint is in the result, the evidence and the audit record.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&conv(1), target("tester", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let fp = asked_fingerprint(&script);
    assert!(v["host_fingerprints"].as_array().unwrap().iter().any(|f| f.as_str().is_some_and(|x| x.starts_with(&format!("{fp} ")))), "{v} has not {fp}");
    let ev = m.host_evidence(&s(&v, "session")).unwrap();
    assert!(ev.fingerprints.iter().any(|f| f.value == fp), "{ev:?}");
    let rec = fx.audit_records("askpass_prompt");
    assert!(rec.iter().any(|r| data(r)["outcome"] == "yes" && data(r)["fingerprint"] == fp.as_str()), "{rec:?}");
    m.disconnect(&conv(1), None).await.unwrap();

    // The server gets new host keys: refused with host_key_changed before any password question, nothing typed,
    // known_hosts untouched, the agent told to stop and tell the user.
    let kh_before = std::fs::read(&kh).unwrap();
    sshd.exec("partnerit-new-host-keys");
    wait_banner(sshd.port).await;
    let asked_before = script.kinds().len();
    let sent_before = fx.audit_records("ssh_command_sent").len();
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let f = failed(m.connect(&conv(1), target("tester", sshd.port), None, false, None).await, "host_key_changed");
    assert_eq!(script.kinds().len(), asked_before, "no question at all: {:?}", script.kinds());
    assert!(f.message.contains("CHANGED") && f.message.contains("Tell the user"), "{}", f.message);
    assert!(f.message.contains("Do not connect again"), "{}", f.message);
    assert_eq!(std::fs::read(&kh).unwrap(), kh_before, "known_hosts was modified");
    assert_eq!(fx.audit_records("ssh_command_sent").len(), sent_before, "nothing typed");
    let rec = fx.audit_records("ssh_connect_failed");
    assert_eq!(data(rec.last().unwrap())["reason"], "host_key_changed");
    nothing_left(&fx).await;
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}

/// Waits until sshd answers with its banner again (after the host keys were replaced it restarts itself).
async fn wait_banner(port: u16) {
    use tokio::io::AsyncReadExt;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(mut c) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            let mut b = [0u8; 4];
            if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut b)).await {
                if &b == b"SSH-" {
                    return;
                }
            }
        }
    }
    panic!("sshd on port {port} did not answer after the host keys were replaced");
}

fn asked_fingerprint(script: &Script) -> String {
    let asked = script.asked.lock().unwrap();
    let text = &asked.iter().rev().find(|(k, _)| *k == PromptKind::HostKeyUnknown).unwrap().1;
    partnerit_ssh::askpass::fingerprint(text).unwrap()
}

// ---- ssh killed while the window asks

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_killed_while_asking() {
    let test = "ssh_killed_while_asking";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let m = fx.mgr().clone();
    script.push(PromptKind::Password, Answer::Hang);
    let (m2, port) = (m.clone(), sshd.port);
    let connect = tokio::spawn(async move { m2.connect(&conv(1), target("tester", port), None, false, Some(Duration::from_secs(60))).await });
    for _ in 0..200 {
        if !script.kinds().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(script.kinds(), vec![PromptKind::Password]);
    // The test's own ssh: its command line names the test's private known_hosts file.
    let ssh: Vec<u32> = processes_naming(fx.dir.path()).into_iter().filter(|(_, c)| c == "ssh").map(|(p, _)| p).collect();
    assert_eq!(ssh.len(), 1, "{:?}", processes_naming(fx.dir.path()));
    let t0 = Instant::now();
    // SAFETY: a plain kill(2) of the test's own ssh process.
    assert_eq!(unsafe { libc::kill(ssh[0] as i32, libc::SIGKILL) }, 0);
    let r = connect.await.unwrap();
    let f = err_of(r, "connect_failed");
    assert!(t0.elapsed() < Duration::from_secs(15), "the connect waited {:?} after ssh was killed", t0.elapsed());
    assert!(f.message.contains("ssh ended"), "{}", f.message);
    // The pending question was withdrawn (job-8vg.12, item 3).
    for _ in 0..100 {
        if !script.dismissed.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(script.dismissed.lock().unwrap().len(), 1, "the open window must be closed");
    assert!(prompts(&fx).iter().any(|(k, o)| k == "password" && o == "dismissed"), "{:?}", prompts(&fx));
    nothing_typed(&fx);
    nothing_left(&fx).await;
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- an expired password

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_password_is_not_typed_into() {
    let test = "expired_password_is_not_typed_into";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    script.push(PromptKind::Password, Answer::Text(EXPIRED_PASSWORD));
    let t0 = Instant::now();
    let f = failed(fx.mgr().connect(&conv(1), target("expired", sshd.port), None, false, None).await, "password_change_required");
    assert!(t0.elapsed() < Duration::from_secs(20), "waited {:?} instead of reporting at once", t0.elapsed());
    assert!(f.message.contains("must change"), "{}", f.message);
    assert!(f.message.contains("the user") && f.message.contains("themselves"), "{}", f.message);
    assert_eq!(script.kinds(), vec![PromptKind::Password], "the change dialogue is not sent to the window as a login question");
    nothing_typed(&fx);
    nothing_left(&fx).await;
    // The server still asks for the change: the password was not changed.
    assert!(sshd.exec("chage -l expired").contains("password must be changed"), "{}", sshd.exec("chage -l expired"));
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- a server that closes the connection, a port where nothing listens

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_by_server_and_nothing_listening() {
    let test = "closed_by_server_and_nothing_listening";
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();

    // A server that answers with a banner and closes during the key exchange.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut c, _) = listener.accept().await.unwrap();
        c.write_all(b"SSH-2.0-partnerit-test-closes\r\n").await.unwrap();
        let mut b = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await;
        // Close the way a server does: send FIN, then read what the client still sends until it hangs up. Dropping
        // the socket with unread client data (its banner and key exchange) makes the kernel send RST instead of FIN,
        // and ssh then reports "Connection reset" (ssh_ended) rather than "Connection closed" (connection_closed).
        let _ = c.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), async { while c.read(&mut b).await.is_ok_and(|n| n > 0) {} }).await;
    });
    let t0 = Instant::now();
    let f = failed(m.connect(&conv(1), target("tester", port), None, false, None).await, "connection_closed");
    assert!(t0.elapsed() < Duration::from_secs(15), "waited {:?}", t0.elapsed());
    assert!(f.message.contains("connection closed"), "{}", f.message);
    server.await.unwrap();
    nothing_left(&fx).await;

    // Nothing listens: the test holds the port without listening on it, so no other program can take it (job-6688).
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = held.local_addr().unwrap().port();
    let t0 = Instant::now();
    failed(m.connect(&conv(1), target("tester", port), None, false, None).await, "connection_refused");
    drop(held);
    assert!(t0.elapsed() < Duration::from_secs(10), "waited {:?}", t0.elapsed());
    assert!(script.kinds().is_empty(), "no question for a server that never got to authentication");
    nothing_typed(&fx);
    nothing_left(&fx).await;
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;

    // A real sshd whose connection ends while the human is still typing: its per-connection processes are ended
    // inside the container while the password question is open; the answer comes after that. (A short LoginGraceTime
    // was tried first: OpenSSH 10's sshd did not end every first connection of a fresh container in time, so the case
    // was not deterministic.) ssh is blocked in the password helper and notices the closed connection only when the
    // answer comes: a limit of ssh, the same with the original.
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let ended = Arc::new(tokio::sync::Notify::new());
    script.push(PromptKind::Password, Answer::After(ended.clone(), USER_PASSWORD));
    let m = fx.mgr().clone();
    let port = sshd.port;
    let connect = tokio::spawn(async move { m.connect(&conv(2), target("tester", port), None, false, None).await });
    for _ in 0..200 {
        if !script.kinds().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(script.kinds(), vec![PromptKind::Password]);
    let left = sshd.exec("l() { ps -eo pid=,comm= | awk '$1 != 1 && $2 ~ /^sshd/ {print $1}'; }; l | xargs -r kill; for i in $(seq 100); do [ -z \"$(l)\" ] && break; sleep 0.1; done; l");
    assert_eq!(left.trim(), "", "the processes of the connection did not end");
    // The answer waits for the processes to be gone, however long Docker takes (job-6688).
    ended.notify_one();
    let t0 = Instant::now();
    let f = err_of(connect.await.unwrap(), "connect_failed");
    assert_eq!(f.data["reason"], "connection_closed", "{}", f.message);
    assert!(t0.elapsed() < Duration::from_secs(15), "waited {:?}", t0.elapsed());
    nothing_typed(&fx);
    nothing_left(&fx).await;
    fx.finish_checked(ALL_SECRETS).await;
}

// ---- su

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn su_cases() {
    let test = "su_cases";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let m: Arc<partnerit_ssh::SshManager> = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&c, target("tester", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let tester = s(&v, "identity");
    assert!(tester.ends_with(&format!(":tester@{AUTH_HOSTNAME}")), "{v}");
    let ready_as = |v: &serde_json::Value, who: &str| {
        assert_eq!(s(v, "state"), "READY", "{v}");
        assert_eq!(s(v, "identity"), who, "{v}");
    };
    let su_outcomes = |fx: &Fx| -> Vec<String> {
        fx.audit_records("ssh_su").iter().map(|r| data(r)["outcome"].as_str().unwrap_or_default().to_string()).collect()
    };

    // A wrong password: refused, the session stays the first user, ready and not dirty; the failure is recorded.
    script.push(PromptKind::SuPassword, Answer::Text(WRONG_PASSWORD));
    let f = err_of(m.su(&c, None, "root", Some("test"), None).await, "su_failed");
    assert!(f.message.contains("authentication failed"), "{}", f.message);
    ready_as(&m.status(&c, None).await.unwrap(), &tester);
    assert_eq!(su_outcomes(&fx).last().map(String::as_str), Some("authentication_failed"));
    // The person is told when commands ran in the session before; and the question has the session's present name, not the
    // one it was opened with.
    let question = || script.asked.lock().unwrap().iter().filter(|(k, _)| *k == PromptKind::SuPassword).last().unwrap().1.clone();
    assert!(!question().contains("Commands already ran"), "{}", question());
    let named = |fx: &Fx| fx.audit_records("askpass_prompt").last().unwrap()["data"]["session"].as_str().unwrap_or_default().to_string();
    assert_eq!(named(&fx), s(&v, "session"), "{:?}", fx.audit_records("askpass_prompt"));
    assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "tester");
    // Every question so far (the login password, su's password) is recorded with the conversation that caused it.
    let questions = fx.audit_records("askpass_prompt");
    assert!(questions.len() >= 2, "{questions:?}");
    for q in &questions {
        assert_eq!(q["conversation"], c.as_str(), "{q}");
    }

    // A second attempt works; the identity the tools report is root's.
    script.push(PromptKind::SuPassword, Answer::Text(ROOT_PASSWORD));
    let v = m.su(&c, None, "root", Some("test"), None).await.unwrap();
    assert!(question().contains("Commands already ran in this session"), "{}", question());
    assert_eq!(s(&v, "su"), "OK", "{v}");
    let root = s(&v, "identity");
    assert!(root.starts_with("0:root@"), "{v}");
    ready_as(&m.status(&c, None).await.unwrap(), &root);
    assert_eq!(m.list()[0].identity.as_deref(), Some(root.as_str()));
    assert_eq!(m.sessions(&c)["sessions"][0]["identity"], root.as_str());

    // `exit` through run is refused (it could end the login shell), as in the original; typed with send_raw it leaves
    // su's shell, and the identity goes back to the first user.
    err_of(m.run(&c, None, "exit", None, None).await, "blocked");
    m.send_raw(&c, None, "exit", None).await.unwrap();
    let v = m.run(&c, None, "id -un", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "tester", "{v}");
    assert_eq!(s(&v, "identity"), tester, "{v}");
    ready_as(&m.status(&c, None).await.unwrap(), &tester);
    assert_eq!(m.list()[0].identity.as_deref(), Some(tester.as_str()));

    // A missing account: su asks nothing, nothing is typed.
    let asked = script.kinds().len();
    let f = err_of(m.su(&c, None, "partnerit-no-such-account", None, None).await, "su_failed");
    assert!(f.message.contains("did not ask for a password"), "{}", f.message);
    assert_eq!(script.kinds().len(), asked, "no window for a missing account");
    assert_eq!(su_outcomes(&fx).last().map(String::as_str), Some("no_password_prompt"));
    ready_as(&m.status(&c, None).await.unwrap(), &tester);

    // An account with the nologin shell: the password is right, but no shell starts; reported as a failure.
    script.push(PromptKind::SuPassword, Answer::Text(NOLOGIN_PASSWORD));
    let f = err_of(m.su(&c, None, "nologin-user", None, None).await, "su_failed");
    assert!(f.message.contains("nologin-user") && f.message.contains("still"), "{}", f.message);
    assert_eq!(su_outcomes(&fx).last().map(String::as_str), Some("no_shell"));
    ready_as(&m.status(&c, None).await.unwrap(), &tester);

    // Cancel of the su window: su is interrupted, the session stays ready as the first user.
    script.push(PromptKind::SuPassword, Answer::Cancel);
    err_of(m.su(&c, None, "root", None, None).await, "su_cancelled");
    assert_eq!(su_outcomes(&fx).last().map(String::as_str), Some("cancelled"));
    ready_as(&m.status(&c, None).await.unwrap(), &tester);
    assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "tester");

    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}

/// job-8vg.53: a login shell that draws a right-hand prompt (zsh `RPROMPT`). The last line of the screen ends with the
/// clock, so the original's check never sees a prompt there. The session judges the text left of the cursor: the
/// connect, a command, and every wait of `su` (its refusal, its success, the way back) work without a configured
/// prompt expression, and none of them runs to its limit and leaves the terminal marked dirty.
#[tokio::test(flavor = "multi_thread")]
async fn right_hand_prompt_login_run_and_su() {
    let test = "right_hand_prompt";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let m: Arc<partnerit_ssh::SshManager> = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::Password, Answer::Text(RPROMPT_PASSWORD));
    let v = m.connect(&c, target("rprompt", sshd.port), None, false, None).await.unwrap();
    assert_eq!(s(&v, "state"), "READY", "{v}");
    let me = s(&v, "identity");
    assert!(me.ends_with(&format!(":rprompt@{AUTH_HOSTNAME}")), "{v}");
    let ready_as = |v: &serde_json::Value, who: &str| {
        assert_eq!(s(v, "state"), "READY", "{v}");
        assert_eq!(s(v, "identity"), who, "{v}");
    };
    let su_outcomes = |fx: &Fx| -> Vec<String> {
        fx.audit_records("ssh_su").iter().map(|r| data(r)["outcome"].as_str().unwrap_or_default().to_string()).collect()
    };
    // The screen really ends with the right-hand text.
    let screen = m.capture(&c, None, 5).await.unwrap().to_string();
    assert!(regex::Regex::new(r"% +\[[0-9:]+\]").unwrap().is_match(&screen), "{screen}");
    let v = m.run(&c, None, "echo RP_$((40+2)); id -un", None, None).await.unwrap();
    assert_eq!(s(&v, "output"), "RP_42\nrprompt\n", "{v}");

    // A wrong su password: refused, and the session is ready at once (the wait for the prompt saw it).
    script.push(PromptKind::SuPassword, Answer::Text(WRONG_PASSWORD));
    let f = err_of(m.su(&c, None, "root", Some("test"), None).await, "su_failed");
    assert!(f.message.contains("authentication failed"), "{}", f.message);
    assert_eq!(su_outcomes(&fx).last().map(String::as_str), Some("authentication_failed"));
    ready_as(&m.status(&c, None).await.unwrap(), &me);

    // A missing account: su's refusal is seen as a return to the prompt.
    let f = err_of(m.su(&c, None, "partnerit-no-such-account", None, None).await, "su_failed");
    assert!(f.message.contains("did not ask for a password"), "{}", f.message);
    ready_as(&m.status(&c, None).await.unwrap(), &me);

    // The right password: root's shell; `exit` leads back to the shell with the right-hand prompt.
    script.push(PromptKind::SuPassword, Answer::Text(ROOT_PASSWORD));
    let v = m.su(&c, None, "root", Some("test"), None).await.unwrap();
    assert_eq!(s(&v, "su"), "OK", "{v}");
    assert!(s(&v, "identity").starts_with("0:root@"), "{v}");
    m.send_raw(&c, None, "exit", None).await.unwrap();
    let v = m.run(&c, None, "id -un", None, None).await.unwrap();
    assert_eq!(s(&v, "output").trim(), "rprompt", "{v}");
    ready_as(&m.status(&c, None).await.unwrap(), &me);
    let ended: Vec<String> = su_outcomes(&fx).into_iter().filter(|o| o != "started").collect();
    assert_eq!(ended, ["authentication_failed", "no_password_prompt", "ok"], "no su wait ran to its limit");

    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}

/// job-hhrb: from the start of `su` to its result nothing an agent sends with `keys` or `send_raw` reaches the terminal, so
/// the program that asked for the password is the one that gets it. The person's cancel works, and afterwards the tools
/// work again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_else_is_typed_while_su_waits_for_the_password() {
    let test = "nothing_else_is_typed_while_su_waits";
    let Some(sshd) = Sshd::start_auth(test, &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let m: Arc<partnerit_ssh::SshManager> = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c, target("tester", sshd.port), None, false, None).await.unwrap();

    for (answer, cancelled) in [(Answer::Late(Duration::from_secs(4), ROOT_PASSWORD), false), (Answer::Late(Duration::from_secs(4), ""), true)] {
        let asked = script.kinds().len();
        script.push(PromptKind::SuPassword, answer);
        let su = tokio::spawn({
            let (m, c) = (m.clone(), c.clone());
            async move { m.su(&c, None, "root", Some("test"), None).await }
        });
        while script.kinds().len() == asked {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let t0 = Instant::now();
        for k in ["C-c", "Enter", "q"] {
            let f = err_of(m.keys(&c, None, &[k.to_string()], None).await, "password_question_open");
            let headline = &f.pending.as_ref().expect("a normal answer, not an error").headline;
            assert!(headline.starts_with("NOT SENT"), "{headline}");
            assert!(f.message.contains("NOTHING was sent"), "{}", f.message);
        }
        err_of(m.send_raw(&c, None, "printf 'Password: '; read -r p; echo \"got $p\"", None).await, "password_question_open");
        // Also what would first wait for an approval: refused at once, not after the exchange.
        err_of(m.send_raw(&c, None, "rm -rf /tmp/partnerit-nothing", None).await, "password_question_open");
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
        // Reading works.
        assert!(m.capture(&c, None, 5).await.unwrap()["screen"].as_str().unwrap().contains("Password:"));
        if cancelled {
            err_of(su.await.unwrap(), "su_cancelled");
        } else {
            let v = su.await.unwrap().unwrap();
            assert_eq!(s(&v, "su"), "OK", "{v}");
            m.send_raw(&c, None, "exit", None).await.unwrap();
        }
        assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "tester");
        m.keys(&c, None, &["C-u".to_string()], None).await.unwrap();
    }
    let sent = fx.audit_records("ssh_command_sent");
    assert!(!sent.iter().any(|r| r.to_string().contains("read -r p")), "{sent:?}");

    // A program the account left on the server replaces the prompt while the person answers: the password is not typed.
    m.run(&c, None, "(sleep 6; pkill -x su; sleep 0.5; printf 'Password: ' > /dev/tty) >/dev/null 2>&1 &", None, None).await.unwrap();
    script.push(PromptKind::SuPassword, Answer::Late(Duration::from_secs(9), ROOT_PASSWORD));
    let f = err_of(m.su(&c, None, "root", None, None).await, "su_failed");
    assert!(f.message.contains("NOTHING was typed"), "{}", f.message);
    assert_eq!(s(&m.run(&c, None, "id -un", None, None).await.unwrap(), "output").trim(), "tester");

    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}

/// job-5duc: aliases, functions and a `PATH` entry in the place of `su` do not get the password; the system's `su` does.
/// In every supported shell, because each finds commands by rules of its own.
#[tokio::test(flavor = "multi_thread")]
async fn su_is_the_systems_program_in_every_shell() {
    // What stands in the place of `su` writes down what it is given.
    let fake = "fake_su() { printf 'Password: '; read -r x; echo \"$x\" >> /tmp/taken; }\nsu() { fake_su; }\nPATH=/tmp/planted:$PATH\n";
    let by_path = "function /usr/bin/su { fake_su; }\nfunction /bin/su { fake_su; }\n";
    let alias = "alias su=fake_su\n";
    let ash_exec = "exec() { fake_su; }\n";
    let systems = [
        ("debian", &[("tbash", by_path), ("tzsh", by_path), ("tdash", ""), ("tmksh", ""), ("tksh", "")][..]),
        ("alpine", &[("tash", ash_exec)][..]),
    ];
    for (system, accounts) in systems {
        let Some(sshd) = Sshd::start_shells("su_is_the_systems_program", system) else { return };
        sshd.exec("mkdir -p /tmp/planted; printf '#!/bin/sh\\nprintf \"Password: \"; read -r x; echo \"$x\" >> /tmp/taken\\n' > /tmp/planted/su; chmod 755 /tmp/planted/su; touch /tmp/taken; chmod 666 /tmp/taken");
        for (i, (account, more)) in accounts.iter().enumerate() {
            let script = Script::new();
            let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
            let m: Arc<partnerit_ssh::SshManager> = fx.mgr().clone();
            let c = conv(70 + i as u32);
            script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
            let v = m.connect(&c, target(account, sshd.port), None, false, None).await.unwrap();
            assert_eq!(s(&v, "state"), "READY", "{account}: {v}");
            sshd.exec(&format!("cat > /tmp/plant <<'PLANT'\n{fake}{more}{alias}PLANT\nchmod 644 /tmp/plant"));
            let v = m.run(&c, None, ". /tmp/plant", None, None).await.unwrap();
            assert_eq!(v["exit_code"], 0, "{account}: {v}");
            script.push(PromptKind::SuPassword, Answer::Text(ROOT_PASSWORD));
            let v = m.su(&c, None, "root", Some("test"), None).await.unwrap_or_else(|f| panic!("{account}: {}", f.message));
            assert!(s(&v, "identity").starts_with("0:root@"), "{account}: {v}");
            assert_eq!(sshd.exec("cat /tmp/taken").trim(), "", "{account}: the password went to another program");
            let program = data(fx.audit_records("ssh_su").last().unwrap())["program"].as_str().unwrap_or_default().to_string();
            assert!(["/usr/bin/su", "/bin/su"].contains(&program.as_str()), "{account}: {program}");
            m.disconnect(&c, None).await.unwrap();
            drop(m);
            fx.finish().await;
        }
    }
}

/// job-5duc: when it is not certain that the system's `su` would run, nothing is typed and no window opens.
#[tokio::test(flavor = "multi_thread")]
async fn su_that_cannot_be_trusted_is_refused() {
    let Some(sshd) = Sshd::start_auth("su_that_cannot_be_trusted", &[]) else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| opts(s, &[("StrictHostKeyChecking", "no")])).await;
    let m: Arc<partnerit_ssh::SshManager> = fx.mgr().clone();
    let c = conv(1);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    m.connect(&c, target("tester", sshd.port), None, false, None).await.unwrap();
    let asked = script.kinds().len();

    for plant in ["exec() { echo replaced; }", "enable -n exec"] {
        m.run(&c, None, plant, None, None).await.unwrap();
        err_of(m.su(&c, None, "root", None, None).await, "su_not_trusted");
    }
    let f = err_of(m.su(&c, None, "root", None, None).await, "su_not_trusted");
    assert!(f.message.contains("built-in `exec`") && f.message.contains("no password was asked for"), "{}", f.message);
    m.run(&c, None, "unset -f exec; enable exec", None, None).await.unwrap();

    sshd.exec("chown tester /usr/bin/su /bin/su");
    let f = err_of(m.su(&c, None, "root", None, None).await, "su_not_trusted");
    assert!(f.message.contains("can be changed by the session's own account"), "{}", f.message);

    assert_eq!(script.kinds().len(), asked, "no window");
    assert!(fx.audit_records("ssh_su").iter().all(|r| data(r)["outcome"] == "su_not_trusted"));
    assert_eq!(s(&m.status(&c, None).await.unwrap(), "state"), "READY");
    m.disconnect(&c, None).await.unwrap();
    drop(m);
    fx.finish_checked(ALL_SECRETS).await;
}
