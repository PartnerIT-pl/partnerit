//! The askpass endpoint and the real askpass mode (the example `askpass_program`, which calls
//! `askpass_mode::run_if_selected` first as `partnerit-core` does), without `ssh`: the protocol, the selector and the
//! argument shape, the requester's executable, prompt classification on the way, the remembered cancel (job-8vg.12),
//! unknown tokens, and questions dropped when their launch or requester goes away.
// On Windows the endpoint is a named pipe (`partnerit_pipe`); the same cases run there.

mod common;

use common::{askpass_program, Answer, Script};
use partnerit_ssh::askpass::{AskpassConfig, AskpassEvent, AskpassObserver, AskpassService, PromptKind};
use partnerit_ssh::askpass_mode::SELECTOR;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// A raw connection to the endpoint, as a requester makes it.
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
struct Events(Mutex<Vec<(Option<PromptKind>, &'static str, Option<&'static str>)>>);

impl AskpassObserver for Events {
    fn event(&self, ev: &AskpassEvent) {
        self.0.lock().unwrap().push((ev.kind, ev.outcome, ev.reason));
    }
}

impl Events {
    fn outcomes(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().iter().map(|(_, o, _)| *o).collect()
    }

    fn reasons(&self) -> Vec<Option<&'static str>> {
        self.0.lock().unwrap().iter().map(|(_, _, r)| *r).collect()
    }
}

/// An endpoint whose requesters must run `program`.
fn service_for(dir: &Path, program: PathBuf, script: Arc<Script>, ev: Arc<Events>) -> Arc<AskpassService> {
    AskpassService::start(AskpassConfig { dir: dir.join("ap"), program, ask_timeout: Duration::from_secs(5) }, script, ev).unwrap()
}

/// An endpoint for the askpass program.
fn service(dir: &Path, script: Arc<Script>, ev: Arc<Events>) -> Arc<AskpassService> {
    service_for(dir, askpass_program(), script, ev)
}

/// What a program run as `ssh` runs it gave back.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs `program` as `ssh` would: `args` as its arguments (`ssh` passes exactly one, the prompt), the launch's
/// variables in its environment and nothing else.
async fn run_program(program: &Path, env: &BTreeMap<String, String>, hint: Option<&str>, args: &[&str]) -> Run {
    let mut c = tokio::process::Command::new(program);
    c.args(args).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // Windows: a program started with an empty environment cannot load its libraries without SystemRoot.
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        c.env("SystemRoot", root);
    }
    if let Some(h) = hint {
        c.env("SSH_ASKPASS_PROMPT", h);
    }
    // A test copies the program and runs the copy at once. A child that another test starts in that moment has the copy open
    // for writing until its own `exec`, and the system runs no such file.
    let mut tries = 0;
    let o = loop {
        match c.output().await {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => tries += 1,
            o => break o.unwrap(),
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    Run { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// The askpass program with one prompt: its exit code and stdout.
async fn run_askpass(env: &BTreeMap<String, String>, hint: Option<&str>, prompt: &str) -> (i32, String) {
    let r = run_program(&askpass_program(), env, hint, &[prompt]).await;
    (r.code, r.stdout)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_askpass_mode_answers_by_kind_and_a_cancel_is_remembered() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    let svc = service(dir.path(), script.clone(), ev.clone());
    let launch = svc.register("ai-test", "ssh tester@127.0.0.1 port 22");
    launch.set_conversation("conv-askpass-test");
    let env = launch.env();
    assert_eq!(env.get("SSH_ASKPASS_REQUIRE").map(String::as_str), Some("force"));
    // `ssh` runs the endpoint's program, which the selector puts in askpass mode.
    assert_eq!(env.get("SSH_ASKPASS").map(PathBuf::from), Some(askpass_program()));
    assert_eq!(env.get(SELECTOR).map(String::as_str), Some("1"));

    // The host key: the askpass mode prints exactly "yes" for Yes, and "no" when the window returned text.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::HostKeyUnknown, Answer::Text("fake-typed-text"));
    let hk = "The authenticity of host '[127.0.0.1]:2222' can't be established.\nED25519 key fingerprint is SHA256:Abc123.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";
    // OpenSSH 10 sends the host-key question with an empty SSH_ASKPASS_PROMPT: classified by text.
    assert_eq!(run_askpass(&env, None, hk).await, (0, "yes\n".into()));
    assert_eq!(run_askpass(&env, None, hk).await, (0, "no\n".into()));

    // The key accepted in a launch belongs to the host that the question named, not to a jump host's target.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    assert_eq!(run_askpass(&env, None, &hk.replace("[127.0.0.1]:2222'", "bastion.example.test (192.0.2.1)'").replace("Abc123", "Jump456")).await.0, 0);
    let names = |n: &str| [n.to_string()];
    assert_eq!(launch.accepted_key(&names("[127.0.0.1]:2222")).as_deref(), Some("SHA256:Abc123"));
    assert_eq!(launch.accepted_key(&names("Bastion.example.test")).as_deref(), Some("SHA256:Jump456"));
    assert_eq!(launch.accepted_key(&names("db01")), None);

    // A password.
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    assert_eq!(run_askpass(&env, None, "tester@127.0.0.1's password: ").await, (0, "fake-ssh-password-0001\n".into()));

    // A prompt that looks like a subcommand or a flag is only a prompt (here classified as another secret question).
    script.push(PromptKind::Other, Answer::Text("fake-other-answer-0004"));
    assert_eq!(run_askpass(&env, None, "--version").await, (0, "fake-other-answer-0004\n".into()));

    // A notice is shown without blocking; the askpass mode exits 0 with nothing on stdout.
    assert_eq!(run_askpass(&env, Some("none"), "Confirm user presence for key ED25519-SK SHA256:x").await, (0, String::new()));

    // The first cancel ends the launch's questions: the next one is refused without a window.
    script.push(PromptKind::Password, Answer::Cancel);
    script.push(PromptKind::Password, Answer::Text("never-used"));
    assert_eq!(run_askpass(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert!(launch.cancelled());
    let asked_before = script.asked.lock().unwrap().len();
    assert_eq!(run_askpass(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert_eq!(script.asked.lock().unwrap().len(), asked_before, "a remembered cancel must not open a window");

    assert_eq!(
        script.kinds(),
        vec![PromptKind::HostKeyUnknown, PromptKind::HostKeyUnknown, PromptKind::HostKeyUnknown, PromptKind::Password, PromptKind::Other, PromptKind::Password]
    );
    // Every question names the conversation that caused it, for the window.
    assert!(script.conversations.lock().unwrap().iter().all(|c| c.as_deref() == Some("conv-askpass-test")));
    assert_eq!(ev.outcomes(), vec!["yes", "answered", "yes", "answered", "answered", "notice", "cancelled", "cancelled_remembered"]);

    // A new launch starts clean.
    let launch2 = svc.register("ai-test-2", "ssh tester@127.0.0.1 port 22");
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    assert_eq!(run_askpass(&launch2.env(), None, "tester@127.0.0.1's password: ").await.0, 0);

    // A dropped launch's token no longer works.
    drop(launch);
    assert_eq!(run_askpass(&env, None, "tester@127.0.0.1's password: ").await.0, 1);
    assert_eq!(ev.outcomes().last(), Some(&"rejected"));
    assert_eq!(ev.reasons().last(), Some(&Some("bad_token")));
    drop(launch2);
    assert_eq!(svc.launches(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_selector_any_other_argument_shape_exits_2_without_asking() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    let svc = service(dir.path(), script.clone(), ev.clone());
    let launch = svc.register("ai-test", "ssh tester@127.0.0.1 port 22");
    let env = launch.env();
    script.push(PromptKind::Password, Answer::Text("never-used"));
    for args in [&[][..], &["stdio", "--pair-for"][..], &["serve", "--state-dir", "/tmp/x"][..]] {
        let r = run_program(&askpass_program(), &env, None, args).await;
        assert_eq!(r.code, 2, "{args:?}: {r:?}");
        assert_eq!(r.stdout, "", "{args:?}");
        assert_eq!(r.stderr.lines().count(), 1, "one line on stderr: {r:?}");
        assert!(r.stderr.contains("exactly one argument"), "{r:?}");
    }
    assert!(script.asked.lock().unwrap().is_empty(), "nothing reached the window");
    assert!(ev.outcomes().is_empty(), "nothing reached the endpoint: {:?}", ev.outcomes());

    // Without the selector the program is not in askpass mode: the prompt reaches nobody.
    let mut plain = env.clone();
    plain.remove(SELECTOR);
    let r = run_program(&askpass_program(), &plain, None, &["tester@127.0.0.1's password: "]).await;
    assert_ne!(r.code, 0, "{r:?}");
    assert_eq!(r.stdout, "");
    assert!(script.asked.lock().unwrap().is_empty() && ev.outcomes().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_requester_that_runs_another_executable_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    let svc = service(dir.path(), script.clone(), ev.clone());
    let launch = svc.register("ai-test", "ssh tester@127.0.0.1 port 22");
    let env = launch.env();

    // The same code under another file: the same askpass mode, but not the executable the endpoint named.
    let foreign = dir.path().join(format!("foreign-askpass{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(askpass_program(), &foreign).unwrap();
    let r = run_program(&foreign, &env, None, &["tester@127.0.0.1's password: "]).await;
    assert_eq!((r.code, r.stdout.as_str()), (1, ""), "{r:?}");
    assert!(r.stderr.contains("closed the question without an answer"), "{r:?}");

    // The test executable itself, with the launch's valid token.
    let s = raw_request(svc.socket_path(), &env["PARTNERIT_ASKPASS_TOKEN"], "tester@127.0.0.1's password: ").await;
    assert_eq!(read_reply(s).await, None);

    assert!(script.asked.lock().unwrap().is_empty(), "a refused requester never reaches the window");
    assert_eq!(ev.outcomes(), vec!["rejected", "rejected"]);
    assert_eq!(ev.reasons(), vec![Some("other_executable"), Some("other_executable")]);
    assert!(!launch.cancelled(), "a refused requester is not a cancel of the launch");

    // The right program still gets its answer.
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    assert_eq!(run_askpass(&env, None, "tester@127.0.0.1's password: ").await, (0, "fake-ssh-password-0001\n".into()));
}

async fn raw_request(sock: &std::path::Path, token: &str, prompt: &str) -> Raw {
    let mut s = open_raw(sock).await;
    let req = serde_json::json!({"v": 1, "token": token, "kind": "secret", "prompt": prompt, "pid": 1, "ppid": 1});
    // The endpoint refuses a requester that runs another executable as soon as it has read the peer's credentials,
    // without reading the request, and closes the connection. This write may then reach a closed socket (EPIPE);
    // that is the refusal itself, and the reply (or its absence) is what the callers check.
    let _ = s.write_all(format!("{req}\n").as_bytes()).await;
    s
}

async fn read_reply(s: Raw) -> Option<serde_json::Value> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), BufReader::new(s).read_line(&mut line)).await.expect("reply in time").ok()?;
    (n > 0).then(|| serde_json::from_str(&line).unwrap())
}

/// Each refusal says why in a fixed word (never the token or the prompt), so the audit log tells them apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_requester_is_recorded_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    // The raw requests come from this test executable, so the endpoint names it as its program.
    let svc = service_for(dir.path(), std::env::current_exe().unwrap(), script.clone(), ev.clone());
    let launch = svc.register("ai-test", "p");
    let token = launch.env()["PARTNERIT_ASKPASS_TOKEN"].clone();

    // An unknown token.
    let s = raw_request(svc.socket_path(), "0123456789abcdef0123456789abcdef", "x's password: ").await;
    assert_eq!(read_reply(s).await, None);
    // A line that is not JSON, a request of another protocol version and a connection closed without a request.
    let mut s = open_raw(svc.socket_path()).await;
    s.write_all(b"not json\n").await.unwrap();
    assert_eq!(read_reply(s).await, None);
    let mut s = open_raw(svc.socket_path()).await;
    s.write_all(format!("{}\n", serde_json::json!({"v": 2, "token": token, "prompt": "x"})).as_bytes()).await.unwrap();
    assert_eq!(read_reply(s).await, None);
    drop(open_raw(svc.socket_path()).await);
    common_wait(|| ev.outcomes().len() == 4).await;

    assert_eq!(ev.outcomes(), vec!["rejected"; 4]);
    assert_eq!(ev.reasons(), vec![Some("bad_token"), Some("malformed"), Some("malformed"), Some("malformed")]);
    // A question that reached the window carries no reason.
    script.push(PromptKind::Password, Answer::Text("fake-ssh-password-0001"));
    let s = raw_request(svc.socket_path(), &token, "tester@h's password: ").await;
    assert!(read_reply(s).await.is_some());
    assert_eq!(ev.reasons().last(), Some(&None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_questions_are_dropped_with_their_launch_or_requester() {
    let dir = tempfile::tempdir().unwrap();
    let script = Script::new();
    let ev = Arc::new(Events::default());
    // The raw requests come from this test executable, so the endpoint names it as its program.
    let svc = service_for(dir.path(), std::env::current_exe().unwrap(), script.clone(), ev.clone());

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

    // The requester goes away (its ssh was killed) while the window is open: dismissed too.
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
