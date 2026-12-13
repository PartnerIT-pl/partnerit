//! The askpass endpoint and the real `partnerit-askpass` helper, without `ssh`: the protocol, prompt classification on the way,
//! the remembered cancel (job-8vg.12), unknown tokens, and questions dropped when their launch or helper goes away.
// On Windows the endpoint is a named pipe (`partnerit_pipe`); the same cases run there.

mod common;

use common::{helper, Answer, Script};
use partnerit_ssh::askpass::{AskpassConfig, AskpassEvent, AskpassObserver, AskpassService, PromptKind};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// A raw connection to the endpoint, as a helper makes it.
#[cfg(unix)]
type Raw = tokio::net::UnixStream;
#[cfg(windows)]
type Raw = tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(unix)]
async fn open_raw(sock: &std::path::Path) -> Raw {
    Raw::connect(sock).await.unwrap()
}

#[cfg(windows)]
async fn open_raw(sock: &std::path::Path) -> Raw {
    partnerit_pipe::connect(sock.to_str().unwrap()).await.unwrap().0
}

#[derive(Default)]
struct Events(Mutex<Vec<(Option<PromptKind>, &'static str)>>);

impl AskpassObserver for Events {
    fn event(&self, ev: &AskpassEvent) {
        self.0.lock().unwrap().push((ev.kind, ev.outcome));
    }
}

impl Events {
    fn outcomes(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().iter().map(|(_, o)| *o).collect()
    }
}

fn service(dir: &std::path::Path, script: Arc<Script>, ev: Arc<Events>) -> Arc<AskpassService> {
    AskpassService::start(AskpassConfig { dir: dir.join("ap"), helper: helper(), ask_timeout: Duration::from_secs(5) }, script, ev).unwrap()
}

/// Runs the real helper as `ssh` would: the prompt as its argument, the launch's variables in its environment.
async fn run_helper(env: &std::collections::BTreeMap<String, String>, hint: Option<&str>, prompt: &str) -> (i32, String) {
    let mut c = tokio::process::Command::new(helper());
    c.arg(prompt).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(h) = hint {
        c.env("SSH_ASKPASS_PROMPT", h);
    }
    let o = c.output().await.unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn helper_answers_by_kind_and_a_cancel_is_remembered() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    let svc = service(dir.path(), script.clone(), ev.clone());
    let launch = svc.register("ai-test", "ssh tester@127.0.0.1 port 22");
    let env = launch.env();
    assert_eq!(env.get("SSH_ASKPASS_REQUIRE").map(String::as_str), Some("force"));

    // The host key: the helper prints exactly "yes" for Yes, and "no" when the window returned text.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::HostKeyUnknown, Answer::Text("fake-typed-text"));
    let hk = "The authenticity of host '[127.0.0.1]:2222' can't be established.\nED25519 key fingerprint is SHA256:Abc123.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";
    // OpenSSH 10 sends the host-key question with an empty SSH_ASKPASS_PROMPT: classified by text.
    assert_eq!(run_helper(&env, None, hk).await, (0, "yes\n".into()));
    assert_eq!(run_helper(&env, None, hk).await, (0, "no\n".into()));

    // A password.
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    assert_eq!(run_helper(&env, None, "tester@127.0.0.1's password: ").await, (0, "fake-ssh-password-0001\n".into()));

    // A notice is shown without blocking; the helper exits 0 with nothing on stdout.
    assert_eq!(run_helper(&env, Some("none"), "Confirm user presence for key ED25519-SK SHA256:x").await, (0, String::new()));

    // The first cancel ends the launch's questions: the next one is refused without a window.
    script.push(PromptKind::Password, Answer::Cancel);
    script.push(PromptKind::Password, Answer::Text("never-used"));
    assert_eq!(run_helper(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert!(launch.cancelled());
    let asked_before = script.asked.lock().unwrap().len();
    assert_eq!(run_helper(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert_eq!(script.asked.lock().unwrap().len(), asked_before, "a remembered cancel must not open a window");

    assert_eq!(
        script.kinds(),
        vec![PromptKind::HostKeyUnknown, PromptKind::HostKeyUnknown, PromptKind::Password, PromptKind::Password]
    );
    assert_eq!(ev.outcomes(), vec!["yes", "answered", "answered", "notice", "cancelled", "cancelled_remembered"]);

    // A new launch starts clean.
    let launch2 = svc.register("ai-test-2", "ssh tester@127.0.0.1 port 22");
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    assert_eq!(run_helper(&launch2.env(), None, "tester@127.0.0.1's password: ").await.0, 0);

    // A dropped launch's token no longer works.
    drop(launch);
    assert_eq!(run_helper(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert_eq!(ev.outcomes().last(), Some(&"rejected"));
    drop(launch2);
    assert_eq!(svc.launches(), 0);
}

async fn raw_request(sock: &std::path::Path, token: &str, prompt: &str) -> Raw {
    let mut s = open_raw(sock).await;
    let req = serde_json::json!({"v": 1, "token": token, "kind": "secret", "prompt": prompt, "pid": 1, "ppid": 1});
    s.write_all(format!("{req}\n").as_bytes()).await.unwrap();
    s
}

async fn read_reply(s: Raw) -> Option<serde_json::Value> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), BufReader::new(s).read_line(&mut line)).await.expect("reply in time").ok()?;
    (n > 0).then(|| serde_json::from_str(&line).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_questions_are_dropped_with_their_launch_or_helper() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    let svc = service(dir.path(), script.clone(), ev.clone());

    // Unknown token: closed without an answer.
    let s = raw_request(svc.socket_path(), "0123456789abcdef0123456789abcdef", "x's password: ").await;
    assert_eq!(read_reply(s).await, None);

    // The launch ends while the window is open (ssh died): the question is dismissed and not remembered as a cancel.
    let launch = svc.register("ai-a", "p");
    let token = launch.env()["PARTNERIT_ASKPASS_TOKEN"].clone();
    script.push(PromptKind::Password, Answer::Hang);
    let s = raw_request(svc.socket_path(), &token, "tester@h's password: ").await;
    common_wait(|| script.asked.lock().unwrap().len() == 1).await;
    let cancelled = launch.cancelled();
    drop(launch);
    let r = read_reply(s).await.unwrap();
    assert_eq!(r["ok"], false);
    assert!(!cancelled);
    assert_eq!(script.dismissed.lock().unwrap().len(), 1);

    // The helper goes away (its ssh was killed) while the window is open: dismissed too.
    let launch = svc.register("ai-b", "p");
    let token = launch.env()["PARTNERIT_ASKPASS_TOKEN"].clone();
    script.push(PromptKind::Password, Answer::Hang);
    let s = raw_request(svc.socket_path(), &token, "tester@h's password: ").await;
    common_wait(|| script.asked.lock().unwrap().len() == 2).await;
    drop(s);
    common_wait(|| script.dismissed.lock().unwrap().len() == 2).await;
    assert!(!launch.cancelled(), "a dismissed question is not a cancel");

    // A question of the application itself (su) through the same launch.
    script.push(PromptKind::SuPassword, Answer::Text("fake-root-password-0002"));
    match launch.ask(PromptKind::SuPassword, "Password of account root").await {
        partnerit_ssh::PromptAnswer::Text(s) => assert_eq!(s.expose(), "fake-root-password-0002"),
        other => panic!("{other:?}"),
    }
    assert!(ev.outcomes().contains(&"dismissed"));
}

async fn common_wait(mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached");
}
