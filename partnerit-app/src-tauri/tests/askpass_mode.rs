//! The window's own executable in askpass mode (design `credential-handoff.md`, WP3): `ssh` of the window's SSH link
//! runs it as `SSH_ASKPASS`, so `main()` must answer the question before anything of the window starts. Run without a
//! display and without a session bus: a window that started its Tauri builder or its single-instance plugin would fail
//! or hang here instead of answering. Being an integration test, this file also makes `cargo test -p partnerit-app`
//! build the window binary, which the unit test of `ssh_link.rs` uses as its askpass program.

use partnerit_ssh::askpass::{NoAskpassObserver, PromptFuture};
use partnerit_ssh::askpass_mode::SELECTOR;
use partnerit_ssh::{AskpassConfig, AskpassService, PromptAnswer, PromptRequest, PromptResponder, Secret};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const WINDOW: &str = env!("CARGO_BIN_EXE_partnerit-app");

/// The window binary with the askpass selector and no display, session bus or other window environment.
fn window(args: &[&str]) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(WINDOW);
    c.args(args)
        .env(SELECTOR, "1")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

async fn output(mut c: tokio::process::Command) -> std::process::Output {
    tokio::time::timeout(Duration::from_secs(30), c.output()).await.expect("the window in askpass mode ends at once").unwrap()
}

#[tokio::test]
async fn a_wrong_argument_shape_exits_2_without_starting_the_window() {
    for args in [&[][..], &["stdio", "--pair-for"][..]] {
        let out = output(window(args)).await;
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(err.starts_with("PartnerIT askpass: "), "{args:?}: one line of the askpass mode: {err}");
    }
    // One argument but no endpoint in the environment: the askpass mode still answers for itself.
    let out = output(window(&["op@jump's password: "])).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
}

/// Answers every question with a fixed, visibly fake password and keeps the question's text.
struct Person(Mutex<Vec<String>>);

impl PromptResponder for Person {
    fn ask(&self, req: PromptRequest) -> PromptFuture {
        self.0.lock().unwrap().push(req.text);
        Box::pin(async { PromptAnswer::Text(Secret::new("fake-window-password-0001")) })
    }
}

#[tokio::test]
async fn the_window_answers_ssh_s_question_through_its_own_endpoint() {
    let base = tempfile::Builder::new().prefix("pit-wa-").tempdir_in(std::env::temp_dir()).unwrap();
    let person = Arc::new(Person(Mutex::default()));
    let cfg = AskpassConfig { dir: base.path().join("a"), program: WINDOW.into(), ask_timeout: Duration::from_secs(20) };
    let service = AskpassService::start(cfg, person.clone(), Arc::new(NoAskpassObserver)).unwrap();
    let launch = service.register("ssh:op@jump", "ssh op@jump");
    let mut c = window(&["op@jump's password: "]);
    c.envs(launch.env());
    let out = output(c).await;
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"fake-window-password-0001\n", "the answer reaches ssh on stdout");
    assert_eq!(*person.0.lock().unwrap(), ["op@jump's password: "]);
}
