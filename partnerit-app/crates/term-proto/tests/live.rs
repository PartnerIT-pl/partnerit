//! Live tests on local shells in pseudo-terminals served in the test's own process. Each test has its own core, shuts it
//! down at the end and asserts that nothing of it is left.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_term_proto::{exit_code, PaneState, RunOptions, ShellKind, TermError, TermSession};
use std::time::Duration;

const BASH: &[&str] = &["/bin/bash", "--norc", "--noprofile"];

/// A shell of the supported set that is installed here.
struct Sh {
    name: &'static str,
    argv: Vec<String>,
    ps1: &'static str,
    /// What the end marker reports: `sh` is bash on some systems (then `BASH_VERSION` is set).
    kind: ShellKind,
}

impl Sh {
    async fn open(&self, fx: &Fx, cfg: partnerit_term_proto::SessionConfig) -> TermSession {
        let argv: Vec<&str> = self.argv.iter().map(String::as_str).collect();
        fx.session(&argv, Some(self.ps1), cfg).await
    }
}

/// The installed shells of the supported set (bash, zsh, POSIX sh, dash); the missing ones are named on stderr.
fn installed_shells() -> Vec<Sh> {
    let mut v = Vec::new();
    for (name, args, ps1) in [
        ("bash", &["--norc", "--noprofile"][..], "[\\u@\\h \\W]\\$ "),
        ("sh", &[][..], "$ "),
        ("zsh", &["-f"][..], "%n@%m %1~ %# "),
        ("dash", &[][..], "$ "),
    ] {
        let Some(path) = which(name) else {
            eprintln!("NOT INSTALLED: {name}");
            continue;
        };
        let real = std::fs::canonicalize(&path).unwrap();
        let kind = match name {
            "bash" => ShellKind::Bash,
            "zsh" => ShellKind::Zsh,
            _ if real.ends_with("bash") => ShellKind::Bash,
            _ => ShellKind::Sh,
        };
        let mut argv = vec![path];
        argv.extend(args.iter().map(|a| a.to_string()));
        v.push(Sh { name, argv, ps1, kind });
    }
    assert!(!v.is_empty(), "no shell of the supported set is installed");
    v
}

/// Waits until the screen reaches `want` and returns the report. The tests wait for the screen condition instead of
/// sampling right after `send_raw` or `keys`: under load the echo can arrive after they return (job-8vg.33).
async fn wait_state(s: &TermSession, want: PaneState) -> partnerit_term_proto::PaneReport {
    match wait_for(Duration::from_secs(10), || Some(s.pane_state()).filter(|r| r.state == want)).await {
        Some(r) => r,
        None => panic!("the screen did not reach {want:?}: {:?}\n{}", s.pane_state(), s.capture(15, None).unwrap_or_default()),
    }
}

/// After a rescue key: the dirty mark is lifted once the prompt is back (at once, or when it is drawn).
async fn expect_cleared(s: &TermSession, out: partnerit_term_proto::InputOutput) {
    if out.dirty != partnerit_term_proto::DirtyClear::Cleared {
        wait_state(s, PaneState::Free).await;
        assert_eq!(s.clear_dirty_if_clean(), partnerit_term_proto::DirtyClear::Cleared, "{}", out.screen);
    }
    assert!(s.dirty().is_none());
}

async fn run(s: &TermSession, cmd: &str) -> partnerit_term_proto::RunOutput {
    match s.run(cmd, RunOptions::default()).await {
        Ok(o) => o,
        Err(e) => panic!("run {cmd:?} failed ({}): {e}\nscreen:\n{}", e.exit_code(), s.capture(20, None).unwrap_or_default()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn run_basics() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;

        let o = run(&s, "echo hello").await;
        assert_eq!((o.output.as_str(), o.exit_code, &o.shell), ("hello\n", 0, &sh.kind));
        assert!(o.notes.iter().any(|n| n.starts_with("Shell of the session: ")), "{:?}", o.notes);
        assert!(o.identity.contains(':') && o.identity.contains('@'), "{}", o.identity);
        let info = s.cached_shell().unwrap();
        assert_eq!(info.kind, sh.kind);
        if sh.kind == ShellKind::Bash {
            assert!(info.version.starts_with('5'), "{info:?}");
        }

        // Multi-line, non-zero exit, stderr, no trailing newline, empty output.
        assert_eq!(run(&s, "printf 'a\\nb\\n\\nc\\n'").await.output, "a\nb\n\nc\n");
        let o = run(&s, "(exit 3)").await;
        assert_eq!((o.output.as_str(), o.exit_code), ("", 3));
        assert_eq!(run(&s, "false").await.exit_code, 1);
        let o = run(&s, "echo to-stderr >&2; echo to-stdout").await;
        assert_eq!(o.output, "to-stderr\nto-stdout\n");
        assert_eq!(run(&s, "printf abc").await.output, "abc\n");
        assert_eq!(run(&s, "true").await.output, "");
        // Marker-like text in the output stays output.
        let o = run(&s, "echo __AIE_deadbeef__ 0 1000:x@y bash; echo __AIB_deadbeef__").await;
        assert_eq!(o.output, "__AIE_deadbeef__ 0 1000:x@y bash\n__AIB_deadbeef__\n");
        // Unicode, quotes, a line longer than the terminal (joined, as capture-pane -J).
        assert_eq!(run(&s, "echo 'zażółć \"x\" $HOME'").await.output, "zażółć \"x\" $HOME\n");
        let long = "x".repeat(300);
        assert_eq!(run(&s, &format!("printf '%s\\n' {long}")).await.output, format!("{long}\n"));
        // State lives on between commands (one shell).
        run(&s, "cd /tmp && K='echo split'").await;
        assert_eq!(run(&s, "pwd; $K words").await.output, "/tmp\nsplit words\n");

        // The human sees the command on a line of its own.
        let screen = s.capture(200, None).unwrap();
        assert!(screen.lines().any(|l| l == "> pwd; $K words"), "{screen}");
        wait_state(&s, PaneState::Free).await;

        // `clear` after the command has started erases the start marker: protocol error (8) and the dirty mark,
        // as in the original (tmux's `clear` empties the history too); `keys C-u` at the prompt recovers.
        let e = s.run("echo a; sleep 0.5; clear; echo b", RunOptions::default()).await.unwrap_err();
        assert_eq!(e.exit_code(), exit_code::PROTOCOL, "{e}");
        assert!(s.dirty().is_some());
        let out = s.keys(&["C-u"], None).await.unwrap();
        expect_cleared(&s, out).await;
        assert_eq!(run(&s, "echo after-clear").await.output, "after-clear\n");

        drop(s);
        fx.finish().await;
        eprintln!("OK run_basics on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn long_output_about_200_kb() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        // 40000 lines, about 229 KB: far past tmux's default history of 2000 lines (where the original loses the
        // start marker and reports a protocol error).
        let o = run(&s, "seq 1 40000").await;
        assert_eq!(o.lines, 40000);
        assert_eq!(o.output.len(), (1..=40000).map(|i: u32| i.to_string().len() + 1).sum::<usize>());
        assert!(o.output.starts_with("1\n2\n3\n") && o.output.ends_with("39999\n40000\n"));
        // One logical line of 200000 characters, wrapped over 1667 rows of the terminal.
        let o = run(&s, "head -c 200000 /dev/zero | tr '\\0' x; echo").await;
        assert_eq!(o.output, format!("{}\n", "x".repeat(200_000)));
        // A line wider than the screen without a trailing newline.
        let o = run(&s, "head -c 500 /dev/zero | tr '\\0' y").await;
        assert_eq!(o.output, format!("{}\n", "y".repeat(500)));
        drop(s);
        fx.finish().await;
        eprintln!("OK long_output_about_200_kb on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn program_waiting_for_input_is_refused_not_typed_into() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        run(&s, "true").await; // detect the shell first

        // `read x` typed raw: a program waits for input.
        s.send_raw("read x", None).await.unwrap();
        wait_state(&s, PaneState::NotAtPrompt).await;
        let e = s.run("echo SHOULD-NOT-BE-TYPED", RunOptions::default()).await.unwrap_err();
        assert!(matches!(e, TermError::NotReady { .. }), "{e}");
        assert_eq!(e.exit_code(), exit_code::NOT_READY);
        assert!(e.to_string().contains("REFUSED"), "{e}");
        assert!(s.dirty().is_none(), "a refusal does not make the terminal dirty");
        // The answer goes to `read`; had the refused command been typed, x would hold it.
        let out = s.send_raw("the-answer", None).await.unwrap();
        assert_eq!(out.dirty, partnerit_term_proto::DirtyClear::NotDirty);
        assert_eq!(run(&s, "echo \"[$x]\"").await.output, "[the-answer]\n");

        // A password-style prompt.
        s.send_raw("printf 'Password: '; read -r x", None).await.unwrap();
        let st = wait_state(&s, PaneState::InteractivePrompt).await;
        assert_eq!(st.last_line, "Password: ");
        let e = s.run("echo nope", RunOptions::default()).await.unwrap_err();
        assert_eq!(e.exit_code(), exit_code::NOT_READY);
        s.send_raw("visibly-fake", None).await.unwrap();
        assert_eq!(run(&s, "echo \"[$x]\"").await.output, "[visibly-fake]\n");

        // A `[y/n]` question.
        s.send_raw("printf 'Continue? [y/n] '; read -r yn", None).await.unwrap();
        wait_state(&s, PaneState::InteractivePrompt).await;
        assert!(s.run("echo nope", RunOptions::default()).await.is_err());
        s.send_raw("y", None).await.unwrap();
        assert_eq!(run(&s, "echo $yn").await.output, "y\n");

        // An unclosed quote: the continuation prompt "> ".
        s.send_raw("echo 'open", None).await.unwrap();
        let st = wait_state(&s, PaneState::InteractivePrompt).await;
        assert_eq!(st.last_line, "> ", "{st:?}");
        let out = s.keys(&["C-c"], None).await.unwrap();
        assert!(!out.alternate_screen);
        wait_state(&s, PaneState::Free).await;
        drop(s);
        fx.finish().await;
        eprintln!("OK program_waiting_for_input_is_refused_not_typed_into on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn full_screen_program_is_detected_by_the_alternate_screen() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        run(&s, "seq 1 1000 > numbers.txt").await;
        s.send_raw("less numbers.txt", None).await.unwrap();
        assert!(wait_for(Duration::from_secs(5), || s.with_model(|m| m.alternate_screen()).then_some(())).await.is_some());
        let st = s.pane_report().await.unwrap();
        assert_eq!(st.state, PaneState::AlternateScreen);
        // The foreground process is reported as data.
        let fg = st.foreground.expect("foreground");
        assert!(fg.name == "less" || fg.name == "bash", "{fg:?}");
        let e = s.run("echo nope", RunOptions::default()).await.unwrap_err();
        assert!(matches!(e, TermError::NotReady { ref report } if report.state == PaneState::AlternateScreen), "{e}");
        let out = s.keys(&["q"], None).await.unwrap();
        assert!(out.keys_text().starts_with(&format!("(alternate_screen={})\n", out.alternate_screen as u8)));
        assert!(wait_for(Duration::from_secs(10), || (!s.with_model(|m| m.alternate_screen())).then_some(())).await.is_some(), "{}", out.keys_text());
        assert_eq!(run(&s, "echo back").await.output, "back\n");

        // vi, when installed: the same detection.
        if let Some(vi) = which("vi").or_else(|| which("nvim")) {
            s.send_raw(&format!("{vi} numbers.txt"), None).await.unwrap();
            let alt = wait_for(Duration::from_secs(5), || s.with_model(|m| m.alternate_screen()).then_some(())).await;
            if alt.is_some() {
                assert_eq!(s.pane_state().state, PaneState::AlternateScreen);
                assert_eq!(s.run("echo nope", RunOptions::default()).await.unwrap_err().exit_code(), exit_code::NOT_READY);
                s.keys(&["Escape", ":q!", "Enter"], None).await.unwrap();
                assert!(wait_for(Duration::from_secs(5), || (s.pane_state().state == PaneState::Free).then_some(())).await.is_some());
            } else {
                // `ex`-style vi without the alternate screen: still not a free prompt.
                eprintln!("NOTE: {vi} did not switch to the alternate screen: {:?}", s.pane_state());
                assert_ne!(s.pane_state().state, PaneState::Free);
                s.keys(&["Escape", ":q!", "Enter"], None).await.unwrap();
                wait_for(Duration::from_secs(5), || (s.pane_state().state == PaneState::Free).then_some(())).await;
            }
            assert_eq!(run(&s, "echo after-vi").await.output, "after-vi\n");
        } else {
            eprintln!("NOTE: no vi installed; only less was tested");
        }
        drop(s);
        fx.finish().await;
        eprintln!("OK full_screen_program_is_detected_by_the_alternate_screen on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn timeout_marks_dirty_and_recovery_works() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        run(&s, "true").await;

        // 1) A program waiting for input: timeout, dirty, refusal, keys C-c lifts the mark.
        let e = s.run("read x", RunOptions { timeout: Some(Duration::from_millis(800)), force: false }).await.unwrap_err();
        assert!(matches!(e, TermError::Timeout { .. }), "{e}");
        assert_eq!(e.exit_code(), exit_code::TIMEOUT);
        assert!(e.to_string().contains("keys C-c"), "the message says how to recover: {e}");
        let reason = s.dirty().expect("dirty after a timeout");
        assert!(reason.contains("timeout"), "{reason}");
        let e = s.run("echo nope", RunOptions::default()).await.unwrap_err();
        assert!(matches!(e, TermError::Dirty { .. }), "{e}");
        assert_eq!(e.exit_code(), exit_code::NOT_READY);
        // capture shows the screen without typing anything.
        let screen = s.capture(10, None).unwrap();
        assert!(!screen.contains("echo nope"), "{screen}");
        let out = s.keys(&["C-c"], None).await.unwrap();
        expect_cleared(&s, out).await;
        assert_eq!(run(&s, "echo recovered").await.output, "recovered\n");

        // 2) A command that is merely slow: wait for its prompt, then keys C-u (SKILL.md's advice) lifts the mark.
        let e = s.run("sleep 3; echo late", RunOptions { timeout: Some(Duration::from_millis(300)), force: false }).await.unwrap_err();
        assert_eq!(e.exit_code(), exit_code::TIMEOUT);
        // While it runs, keys do not lift the mark.
        let out = s.keys(&["C-u"], None).await.unwrap();
        assert_eq!(out.dirty, partnerit_term_proto::DirtyClear::StillBusy);
        assert!(s.dirty().is_some());
        assert!(wait_for(Duration::from_secs(10), || (s.pane_state().state == PaneState::Free).then_some(())).await.is_some());
        let out = s.keys(&["C-u"], None).await.unwrap();
        assert_eq!(out.dirty, partnerit_term_proto::DirtyClear::Cleared);
        assert_eq!(run(&s, "echo again").await.output, "again\n");
        drop(s);
        fx.finish().await;
        eprintln!("OK timeout_marks_dirty_and_recovery_works on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn shell_detection_on_installed_shells() {
    let fx = Fx::new().await;
    let mut tested = Vec::new();
    for sh in installed_shells() {
        let name = sh.name;
        let s = sh.open(&fx, test_config()).await;
        let info = s.shell().await.unwrap_or_else(|e| panic!("{name}: {e}"));
        let real = std::fs::canonicalize(&sh.argv[0]).unwrap();
        eprintln!("SHELL {name} ({}) -> {}", real.display(), info.label());
        assert_eq!(info.kind, sh.kind, "{name}");
        let o = run(&s, "K='echo split'; $K words; echo $((1+2))").await;
        assert_eq!(o.output, "split words\n3\n", "{name}");
        tested.push(name);
        drop(s);
    }
    eprintln!("SHELLS TESTED: {tested:?}");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn capture_since_baseline() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        run(&s, "echo BEFORE-BASELINE").await;
        let b = s.baseline();
        run(&s, "echo AFTER-1; echo AFTER-2").await;
        let since = s.capture(100, Some(b)).unwrap();
        assert!(!since.contains("BEFORE-BASELINE"), "{since}");
        assert!(since.contains("AFTER-1\nAFTER-2\n"), "{since}");
        assert!(since.starts_with("(earlier lines of the terminal predate the baseline; omitted)\n"), "{since}");
        let all = s.capture(100, None).unwrap();
        assert!(all.contains("BEFORE-BASELINE") && all.contains("AFTER-2"));
        assert_eq!(s.capture(1, None).unwrap().lines().count(), 1);
        // Past the screen: the baseline still holds after 5000 lines.
        let b = s.baseline();
        run(&s, "seq 1 5000; echo TAIL").await;
        let since = s.capture(6000, Some(b)).unwrap();
        assert!(since.contains("\n1\n2\n3\n") && since.contains("5000\nTAIL\n"), "{}", &since[..200.min(since.len())]);
        drop(s);
        fx.finish().await;
        eprintln!("OK capture_since_baseline on {}", sh.name);
    }
}

struct BlockWord(&'static str);

impl partnerit_term_proto::PreSendCheck for BlockWord {
    fn check(&self, req: &partnerit_term_proto::SendRequest<'_>) -> Result<(), String> {
        if req.text.contains(self.0) && !req.force {
            Err(format!("test guard: {:?} contains {:?}", req.kind, self.0))
        } else {
            Ok(())
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_send_check_blocks_before_typing() {
    let fx = Fx::new().await;
    let cfg = partnerit_term_proto::SessionConfig { pre_send: std::sync::Arc::new(BlockWord("forbidden-word")), ..test_config() };
    let s = fx.session(BASH, None, cfg).await;
    for e in [
        s.run("echo forbidden-word", RunOptions::default()).await.unwrap_err(),
        s.send_raw("forbidden-word", None).await.unwrap_err(),
        s.keys(&["forbidden-word"], None).await.unwrap_err(),
    ] {
        assert!(matches!(e, TermError::Blocked { .. }), "{e}");
        assert_eq!(e.exit_code(), exit_code::BLOCKED);
    }
    let owner = partnerit_identity::ConversationId::external("partnerit-test-conv-guard").unwrap();
    assert_eq!(s.job_start(&owner, "echo forbidden-word", false).await.unwrap_err().exit_code(), exit_code::BLOCKED);
    assert!(!s.capture(100, None).unwrap().contains("forbidden-word"), "nothing was typed");
    assert_eq!(run(&s, "echo allowed").await.output, "allowed\n");
    let o = s.run("echo forbidden-word", RunOptions { timeout: None, force: true }).await.unwrap();
    assert_eq!(o.output, "forbidden-word\n");
    drop(s);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn late_subscriber_gets_a_repaint_and_a_closed_terminal_is_reported() {
    let fx = Fx::new().await;
    let client = fx.client();
    let mut spec = partnerit_core_client::RunSpec::argv(BASH.iter().copied());
    spec.env = fx.shell_env(None);
    let t = client.run(spec).await.unwrap();
    let (att, first) = client.attach(&t.address, partnerit_core_client::AttachOptions::new(COLS, ROWS)).await.unwrap();
    // The session takes a late subscription (no paint of its own): it must ask for a repaint.
    let late = att.subscribe();
    drop(first);
    let s = TermSession::open(client.clone(), att.clone(), late, COLS, ROWS, test_config()).await.unwrap();
    assert!(s.with_model(|m| m.is_live()));
    assert!(wait_for(Duration::from_secs(5), || (s.pane_state().state == PaneState::Free).then_some(())).await.is_some(), "{:?}", s.pane_state());
    assert_eq!(run(&s, "echo late").await.output, "late\n");

    // The shell ends: the next command reports that the terminal is gone (code 3).
    s.send_raw("exit", None).await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.with_model(|m| matches!(m.status(), partnerit_term_proto::ModelStatus::Closed(_))).then_some(())).await.is_some());
    let e = s.run("echo nope", RunOptions::default()).await.unwrap_err();
    assert!(matches!(e, TermError::TerminalGone { .. }), "{e}");
    assert_eq!(e.exit_code(), exit_code::NO_TERMINAL);
    assert_eq!(s.capture(5, None).unwrap_err().exit_code(), exit_code::NO_TERMINAL);
    drop((s, att));
    fx.finish().await;
}

/// job-8vg.52: viewers of the terminal (the window's page, the sessions panel's Watch view) join, join again and
/// fall behind while a command runs. Each gets a paint of its own; the session's model sees none of it, so the run
/// returns its complete output and exit code and the terminal stays clean.
#[tokio::test(flavor = "multi_thread")]
async fn viewers_joining_and_lagging_do_not_break_a_running_command() {
    let fx = Fx::new().await;
    let s = std::sync::Arc::new(fx.session(BASH, Some("$ "), test_config()).await);
    run(&s, "true").await;
    let generation = s.baseline().generation;
    let want: String = (1..=30_000).map(|i| format!("{i}\n")).collect();
    let task = {
        let s = s.clone();
        tokio::spawn(async move { s.run("for i in $(seq 1 30); do seq $((i*1000-999)) $((i*1000)); sleep 0.1; done", RunOptions::default()).await })
    };
    // Reads a viewer's subscription until it ends or is dropped; counts what it got.
    let drain = |mut sub: partnerit_core_client::Subscription| {
        tokio::spawn(async move {
            let (mut repaints, mut bytes) = (0usize, 0usize);
            while let Ok(Some(o)) = tokio::time::timeout(Duration::from_millis(1500), sub.recv()).await {
                match o {
                    partnerit_core_client::Output::Repaint(_) => repaints += 1,
                    partnerit_core_client::Output::Data(b) => bytes += b.len(),
                    o => panic!("viewer: unexpected {o:?}"),
                }
            }
            (repaints, bytes)
        })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    // A viewer joins, leaves (a closed tab), and joins again (a re-opened tab, a page reload).
    let first_view = s.attached().subscribe_with_paint().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(first_view);
    let view = drain(s.attached().subscribe_with_paint().await.unwrap());
    // A viewer that does not read falls behind its small budget, then recovers with its own repaint.
    let mut slow = s.attached().subscribe_with_paint_budget(8 * 1024).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut lagged = false;
    while let Some(o) = slow.try_recv() {
        lagged |= o == partnerit_core_client::Output::Lagged;
    }
    assert!(lagged, "the slow viewer did not lag");
    slow.repaint().await.unwrap();
    assert!(matches!(slow.recv().await, Some(partnerit_core_client::Output::Repaint(_))), "the slow viewer's own repaint");
    let slow = drain(slow);

    let o = task.await.unwrap().unwrap_or_else(|e| panic!("the run failed while viewers came and went ({}): {e}", e.exit_code()));
    assert_eq!(o.exit_code, 0);
    assert_eq!(o.lines, 30_000);
    assert!(o.output == want, "the output differs; first lines: {:?}", o.output.lines().take(5).collect::<Vec<_>>());
    assert!(s.dirty().is_none(), "{:?}", s.dirty());
    assert_eq!(s.baseline().generation, generation, "the session's model was repainted");
    let (repaints, bytes) = view.await.unwrap();
    assert_eq!(repaints, 1, "the viewer got exactly its own paint");
    assert!(bytes > 100_000, "the viewer saw the command's output: {bytes} bytes");
    let (repaints, _) = slow.await.unwrap();
    assert_eq!(repaints, 0, "nobody else's repaint reached the slow viewer");
    assert_eq!(run(&s, "echo after").await.output, "after\n");
    drop(s);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn background_jobs_with_ownership() {
    for sh in installed_shells() {
        let fx = Fx::new().await;
        let s = sh.open(&fx, test_config()).await;
        let a = partnerit_identity::ConversationId::external("partnerit-test-conv-a1").unwrap();
        let b = partnerit_identity::ConversationId::external("partnerit-test-conv-b2").unwrap();

        let id = s.job_start(&a, "echo J1; sleep 1; echo J2 >&2; printf 'no newline'", false).await.unwrap();
        assert!(partnerit_term_proto::jobs::valid_job_id(&id), "{id}");
        // The files are where the original puts them: $HOME/.ai-jobs/<id>.{wl,sh,pid,log,rc}.
        let dir = fx.home.join(".ai-jobs");
        assert_eq!(std::fs::read_to_string(dir.join(format!("{id}.wl"))).unwrap(), a.as_str());
        assert_eq!(std::fs::read_to_string(dir.join(format!("{id}.sh"))).unwrap(), "echo J1; sleep 1; echo J2 >&2; printf 'no newline'\n");

        let list = s.jobs(&a).await.unwrap();
        assert_eq!(list.entries.len(), 1, "{}", list.text);
        assert_eq!(list.entries[0].id, id);
        assert!(matches!(list.entries[0].state, partnerit_term_proto::JobState::Running { .. } | partnerit_term_proto::JobState::Finished { .. }), "{}", list.text);
        assert_eq!(list.others, 0);

        // Another conversation sees nothing of it and cannot touch it.
        let lb = s.jobs(&b).await.unwrap();
        assert!(lb.entries.is_empty() && lb.others == 1, "{}", lb.text);
        assert!(lb.text.contains("(+1 jobs of other conversations - not shown)"), "{}", lb.text);
        for e in [s.job_stop(&b, &id).await.unwrap_err(), s.job_log(&b, &id, 10).await.unwrap_err(), s.job_wait(&b, &id, None).await.unwrap_err()] {
            assert!(matches!(e, TermError::NotOwner { .. }), "{e}");
            assert_eq!(e.exit_code(), exit_code::NOT_OWNER);
        }
        let fe = s.job_follow(&b, &id, |l| panic!("a foreign job's line reached the other conversation: {l}")).await;
        assert_eq!(fe.exit_code(), exit_code::NOT_OWNER);
        assert!(fe.event_line(&id).contains(" ERROR "), "{fe:?}");
        assert_eq!(s.jobs_clean(&b).await.unwrap(), "");
        assert!(dir.join(format!("{id}.wl")).exists(), "b's clean must not remove a's job");
        assert_eq!(s.job_log(&a, "job-NOT-HEX", 5).await.unwrap_err().exit_code(), exit_code::USAGE);

        // Follow: every line, then the end.
        let mut lines = Vec::new();
        let end = s.job_follow(&a, &id, |l| lines.push(l.to_string())).await;
        assert_eq!(lines, ["J1", "J2", "no newline"]);
        assert!(matches!(end, partnerit_term_proto::FollowEnd::Ended(partnerit_term_proto::JobState::Finished { exit_code: 0, .. })), "{end:?}");
        assert!(end.event_line(&id).starts_with(&format!("__AIJOB__ {id} FINISHED rc=0 time=")), "{}", end.event_line(&id));
        let st = s.job_wait(&a, &id, Some(Duration::from_secs(10))).await.unwrap();
        assert_eq!(st.exit_code(), 0);
        let log = s.job_log(&a, &id, 2).await.unwrap();
        assert!(log.text.starts_with("J2\nno newline--- status: FINISHED rc=0"), "{:?}", log.text);
        assert!(matches!(log.state, Some(partnerit_term_proto::JobState::Finished { exit_code: 0, .. })), "{log:?}");

        // A failing job: wait returns its exit code.
        let id2 = s.job_start(&a, "sleep 0.3; exit 7", false).await.unwrap();
        assert_eq!(s.job_wait(&a, &id2, Some(Duration::from_secs(10))).await.unwrap().exit_code(), 7);

        // A long job: wait times out (5), stop kills the whole process group, then it is interrupted.
        let id3 = s.job_start(&a, "sleep 300 & sleep 300; echo never", false).await.unwrap();
        let e = s.job_wait(&a, &id3, Some(Duration::from_millis(500))).await.unwrap_err();
        assert_eq!(e.exit_code(), exit_code::TIMEOUT, "{e}");
        assert!(e.to_string().contains("RUNNING pid="), "{e}");
        let pid: i32 = std::fs::read_to_string(dir.join(format!("{id3}.pid"))).unwrap().trim().parse().unwrap();
        let out = s.job_stop(&a, &id3).await.unwrap();
        assert_eq!(out, format!("KILLED {pid}\n"));
        assert_eq!(s.job_wait(&a, &id3, Some(Duration::from_secs(10))).await.unwrap(), partnerit_term_proto::JobState::Interrupted);
        // No process of the group is left (checked through /proc, never by name).
        let left: Vec<String> = std::fs::read_dir("/proc").unwrap().flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()))
            .filter(|p| std::fs::read_to_string(format!("/proc/{p}/stat")).ok()
                .and_then(|st| st.rsplit(')').next().and_then(|r| r.split_whitespace().nth(2)).and_then(|g| g.parse::<i32>().ok())) == Some(pid))
            .map(|p| p.to_string()).collect();
        assert!(left.is_empty(), "processes of the stopped job's group are left: {left:?}");

        // Clean removes the caller's finished jobs (the interrupted one has no exit code and stays, as in the original).
        let out = s.jobs_clean(&a).await.unwrap();
        assert!(out.contains(&format!("removed {id}\n")) && out.contains(&format!("removed {id2}\n")), "{out}");
        assert!(!out.contains(&id3));
        assert!(!dir.join(format!("{id}.log")).exists());
        let list = s.jobs(&a).await.unwrap();
        assert_eq!(list.entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), [id3.as_str()]);
        assert_eq!(list.entries[0].state, partnerit_term_proto::JobState::Interrupted);
        assert_eq!(run(&s, "echo still-usable").await.output, "still-usable\n");
        drop(s);
        fx.finish().await;
        eprintln!("OK background_jobs_with_ownership on {}", sh.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn terminal_ending_during_a_command() {
    let fx = Fx::new().await;
    let s = fx.session(BASH, None, test_config()).await;
    run(&s, "true").await;
    // The shell exits inside the command: no end marker ever comes. The run ends at once with the original's
    // "no status" code (8 of read_meta_or_die), not after the timeout.
    let t0 = std::time::Instant::now();
    let e = s.run("exit", RunOptions { timeout: Some(Duration::from_secs(15)), force: false }).await.unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(5), "took {:?}", t0.elapsed());
    assert_eq!(e.exit_code(), exit_code::PROTOCOL, "{e}");
    assert!(e.to_string().contains("terminal ended"), "{e}");
    assert_eq!(s.run("echo nope", RunOptions::default()).await.unwrap_err().exit_code(), exit_code::NO_TERMINAL);
    drop(s);
    fx.finish().await;
}

/// A file with tabs in every position the unit tests cover (a Makefile recipe, TSV fields, a tab from a tab stop,
/// consecutive and trailing tabs) and lines of spaces that end on a tab stop. No line reaches the right margin: a
/// tab there is lost in every terminal, tmux included.
fn tab_file(lines: usize) -> String {
    (0..lines)
        .map(|i| match i % 8 {
            0 => format!("target{i}: dep{i}.c\n"),
            1 => format!("\tcc -O2 -o target{i} dep{i}.c\n"),
            2 => format!("{i}\tname-{i}\t{}\n", i * 3),
            3 => format!("abcdefgh\t{i}\n"),
            4 => format!("a       b {i}\n"),
            5 => format!("\t\t{i}\t\tx\n"),
            6 => format!("col{i}\t\n"),
            _ => format!("plain line {i} with  two spaces\n"),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn tabs_come_back_byte_for_byte() {
    let fx = Fx::new().await;
    let s = fx.session(BASH, Some("$ "), test_config()).await;
    for (name, lines) in [("small.txt", 16), ("tabs.txt", 3000)] {
        let content = tab_file(lines);
        std::fs::write(fx.home.join(name), &content).unwrap();
        let o = run(&s, &format!("cat {name}")).await;
        assert_eq!(o.lines, lines);
        assert!(o.output == content, "{name}: the output differs from the file; first lines: {:?}", o.output.lines().take(8).collect::<Vec<_>>());
        // The same comparison made by the session itself, on the bytes `run` returned.
        let back = format!("back-{name}");
        std::fs::write(fx.home.join(&back), &o.output).unwrap();
        let sums = run(&s, &format!("sha256sum {name} {back} | cut -d' ' -f1; cmp {name} {back} && echo SAME")).await;
        let l: Vec<&str> = sums.output.lines().collect();
        assert_eq!(l.len(), 3, "{}", sums.output);
        assert_eq!(l[0], l[1], "checksums of {name} and of the returned bytes");
        assert_eq!(l[2], "SAME");
    }
    // `capture` returns the tabs of the screen and of the log too.
    let screen = s.capture(5, None).unwrap();
    assert!(screen.lines().any(|l| l == "SAME"), "{screen}");
    let o = run(&s, "printf 'x\\ty\\n'").await;
    assert_eq!(o.output, "x\ty\n");
    assert!(s.capture(10, None).unwrap().lines().any(|l| l == "x\ty"));

    // A repaint: the core paints its own screen, which has no tabs (the limit stated in `screen.rs`).
    let g = s.baseline().generation;
    s.attached().repaint().await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || (s.baseline().generation != g).then_some(())).await.is_some(), "no repaint");
    let after = s.capture(10, None).unwrap();
    assert!(after.lines().any(|l| l == "x       y"), "{after}");
    // Output after the repaint has its tabs again.
    assert_eq!(run(&s, "printf 'p\\tq\\n'").await.output, "p\tq\n");
    drop(s);
    fx.finish().await;
}

/// job-8vg.33: raw input that the terminal has not shown yet holds back the next command. A program draws a line that
/// looks like a prompt and ignores input for a while with echo off: the screen looks free, the typed text is not
/// shown (a slow link or a loaded server looks the same until the echo arrives). A command typed now would go to the
/// program. The session waits for a reaction, then marks the terminal dirty and types nothing.
#[tokio::test(flavor = "multi_thread")]
async fn raw_input_not_yet_shown_holds_back_the_next_command() {
    let fx = Fx::new().await;
    let cfg = partnerit_term_proto::SessionConfig { raw_echo_wait: Duration::from_millis(1500), ..test_config() };
    let s = fx.session(BASH, Some("$ "), cfg).await;
    run(&s, "true").await;
    s.send_raw("stty -echo; printf 'x$ '; sleep 6; stty echo; read -r v", None).await.unwrap();
    let r = wait_for(Duration::from_secs(10), || Some(s.pane_state()).filter(|r| r.last_line == "x$ ")).await.expect("the prompt-like line");
    assert_eq!(r.state, PaneState::Free, "it looks like a prompt");
    s.send_raw("first-input", None).await.unwrap();
    let t0 = std::time::Instant::now();
    let e = s.run("echo SHOULD-NOT-BE-TYPED", RunOptions::default()).await.unwrap_err();
    assert!(matches!(e, TermError::Dirty { .. }), "{e}");
    assert!(e.to_string().contains("no reaction to the last raw input"), "{e}");
    assert!(t0.elapsed() >= Duration::from_millis(1400), "it waited for the echo first: {:?}", t0.elapsed());
    assert!(!s.capture(50, None).unwrap().contains("SHOULD-NOT-BE-TYPED"));
    // When the program reads the waiting input, the shell's prompt follows it on the same line (nothing was echoed).
    assert!(wait_for(Duration::from_secs(15), || (s.pane_state().last_line == "x$ $ ").then_some(())).await.is_some(), "{:?}", s.pane_state());
    let out = s.keys(&["C-u"], None).await.unwrap();
    expect_cleared(&s, out).await;
    assert_eq!(run(&s, "echo \"[$v]\"").await.output, "[first-input]\n");
    drop(s);
    fx.finish().await;
}

/// job-hhrb: while the layer above has a credential typed, `keys` and `send_raw` type nothing; a hung command does not
/// hold them back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_exchange_holds_back_every_other_input() {
    let fx = Fx::new().await;
    let s = std::sync::Arc::new(fx.session(BASH, Some("$ "), test_config()).await);
    run(&s, "true").await;

    let refused = |e: TermError| {
        assert!(matches!(e, TermError::InputHeld), "{e}");
        assert_eq!(e.exit_code(), exit_code::LOCKED);
        assert!(e.to_string().contains("NOTHING was sent"), "{e}");
    };
    let ex = s.exclusive().await.unwrap();
    s.attached().send_input(b"read -rsp 'Password: ' p; echo \"[$p]\"\r").unwrap();
    assert!(wait_for(Duration::from_secs(5), || (s.pane_state().last_line == "Password: ").then_some(())).await.is_some());
    for k in ["C-c", "C-d", "Enter", "x"] {
        refused(s.keys(&[k], None).await.unwrap_err());
    }
    refused(s.send_raw("not-the-password", None).await.unwrap_err());
    // The holder's own bytes arrive, alone.
    s.attached().send_input(b"visibly-fake\r").unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.capture(5, None).unwrap().contains("[visibly-fake]").then_some(())).await.is_some());
    drop(ex);
    assert!(!s.input_held());

    // The hold alone leaves the session's own exchanges alone.
    let hold = s.hold_input();
    refused(s.keys(&["C-c"], None).await.unwrap_err());
    assert_eq!(run(&s, "echo mine").await.output, "mine\n");
    drop(hold);

    // The rescue of a hung command, while its `run` still waits and holds the terminal's lock.
    let hung = tokio::spawn({
        let s = s.clone();
        async move { s.run("sleep 30; echo late", RunOptions { timeout: Some(Duration::from_secs(20)), force: false }).await }
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    let t0 = std::time::Instant::now();
    s.keys(&["C-c"], None).await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || (s.pane_state().state == PaneState::Free).then_some(())).await.is_some());
    assert!(t0.elapsed() < Duration::from_secs(6));
    hung.abort();
    let _ = hung.await;
    assert_eq!(run(&s, "echo after").await.output, "after\n");
    drop(s);
    fx.finish().await;
}

/// Records what the pre-send check is asked to judge, and refuses nothing.
#[derive(Default)]
struct Judged(std::sync::Mutex<Vec<String>>);

impl partnerit_term_proto::PreSendCheck for Judged {
    fn check(&self, req: &partnerit_term_proto::SendRequest<'_>) -> Result<(), String> {
        if let Some(t) = req.typed {
            *self.0.lock().unwrap() = t.readings().iter().map(|r| r.text.clone()).collect();
        }
        Ok(())
    }
}

/// job-dgyu: the check at the moment of typing sees the line as the terminal has it: what earlier calls and the person left
/// there, and nothing from before a command of the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_check_sees_the_line_that_enter_runs() {
    let fx = Fx::new().await;
    let judged = std::sync::Arc::new(Judged::default());
    let mut cfg = test_config();
    cfg.pre_send = judged.clone();
    let s = fx.session(BASH, Some("$ "), cfg).await;
    run(&s, "true").await;
    let seen = |t: &str| judged.0.lock().unwrap().iter().any(|r| r == t);
    let settled = || async { assert!(wait_for(Duration::from_secs(5), || (s.pane_state().state == PaneState::Free).then_some(())).await.is_some()) };

    s.keys(&["ec", "ho o"], None).await.unwrap();
    s.keys(&["ne", "Enter"], None).await.unwrap();
    assert!(seen("echo one"), "{judged:?}", judged = judged.0);
    settled().await;

    // The person's text, which no call typed.
    s.attached().send_input(b"echo from-the-person").unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.capture(3, None).unwrap().contains("from-the-person").then_some(())).await.is_some());
    s.line_changed_by_person();
    s.keys(&["Enter"], None).await.unwrap();
    assert!(seen("echo from-the-person"), "{judged:?}", judged = judged.0);
    settled().await;

    // An editing key and Enter: not in one call; after a look, the shown line is judged.
    let e = s.keys(&["Up", "Enter"], None).await.unwrap_err();
    assert!(matches!(e, TermError::LineUnknown { .. }) && e.exit_code() == exit_code::NOT_READY, "{e}");
    s.keys(&["Up", "Up"], None).await.unwrap();
    s.keys(&["Enter"], None).await.unwrap();
    assert!(seen("echo one"), "{judged:?}", judged = judged.0);
    settled().await;

    // A line that ends like a prompt is not an empty prompt.
    s.keys(&["cho two #"], None).await.unwrap();
    s.keys(&["Home", "e"], None).await.unwrap();
    s.keys(&["Enter"], None).await.unwrap();
    assert!(seen("echo two #"), "{judged:?}", judged = judged.0);
    settled().await;
    // Nothing is left of editing that was taken back: the prompt is the one from before.
    s.keys(&["x"], None).await.unwrap();
    s.keys(&["Left", "Delete"], None).await.unwrap();
    s.keys(&["Enter"], None).await.unwrap();
    settled().await;

    // Neither is one with a second row that looks like the prompt.
    s.keys(&["cho three #", "C-v"], None).await.unwrap();
    s.keys(&["C-j", "$", "Space"], None).await.unwrap();
    s.keys(&["Home"], None).await.unwrap();
    s.keys(&["e"], None).await.unwrap();
    s.keys(&["Enter"], None).await.unwrap();
    assert!(seen("echo three #"), "{judged:?}", judged = judged.0);
    settled().await;
    s.keys(&["C-c"], None).await.unwrap();
    settled().await;

    // Text at the prompt that no call typed, as zsh brings a line back that was put aside.
    s.keys(&["Enter"], None).await.unwrap();
    settled().await;
    s.attached().send_input(b"echo brought-back").unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.capture(3, None).unwrap().contains("brought-back").then_some(())).await.is_some());
    s.keys(&["Enter"], None).await.unwrap();
    assert!(seen("echo brought-back"), "{judged:?}", judged = judged.0);
    settled().await;

    // Keys that a program without a line editor only echoes: the shell will read them later, so Enter is refused.
    s.send_raw("sleep 2", None).await.unwrap();
    s.keys(&["Up"], None).await.unwrap();
    let e = s.keys(&["Enter"], None).await.unwrap_err();
    assert!(matches!(e, TermError::LineUnknown { .. }), "{e}");
    s.keys(&["C-c"], None).await.unwrap();
    settled().await;

    // A command of the session clears the line, and what was typed on it.
    s.keys(&["left"], None).await.unwrap();
    s.keys(&["C-u"], None).await.unwrap();
    assert_eq!(run(&s, "echo back").await.output, "back\n");
    s.keys(&["Enter"], None).await.unwrap();
    assert!(judged.0.lock().unwrap().is_empty(), "{judged:?}", judged = judged.0);

    assert_eq!(s.keys(&vec!["x"; 257], None).await.unwrap_err().exit_code(), exit_code::USAGE);

    // `run` types its command too: a character that is a key there would change what runs.
    for cmd in ["rx\x7fm -rf /tmp/partnerit-x", "echo ok # \x15git reset --hard", "echo a\tb", "echo a\rb", "echo \x1b[A", "echo \u{9b}A"] {
        let e = s.run(cmd, Default::default()).await.unwrap_err();
        assert_eq!(e.exit_code(), exit_code::USAGE, "{cmd:?}: {e}");
        assert!(e.to_string().contains("Nothing was sent"), "{e}");
    }
    assert_eq!(run(&s, "printf 'a\\tb\\n'\necho two").await.output, "a\tb\ntwo\n");
    drop(s);
    fx.finish().await;
}

/// A shell in a full-screen program (tmux, screen): the line is judged there as at the terminal's own prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_on_the_alternate_screen_is_judged_too() {
    let fx = Fx::new().await;
    let judged = std::sync::Arc::new(Judged::default());
    let mut cfg = test_config();
    cfg.pre_send = judged.clone();
    let s = fx.session(BASH, Some("$ "), cfg).await;
    s.send_raw("printf '\\033[?1049h\\033[H'", None).await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.pane_state().alternate_screen.then_some(())).await.is_some());
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.keys(&["cho three"], None).await.unwrap();
    let e = s.keys(&["Home", "e", "Enter"], None).await.unwrap_err();
    assert!(matches!(e, TermError::LineUnknown { .. }), "{e}");
    s.keys(&["Home"], None).await.unwrap();
    s.keys(&["e", "Enter"], None).await.unwrap();
    assert!(judged.0.lock().unwrap().iter().any(|r| r == "echo three"), "{:?}", judged.0);

    // The shell's prompt comes back after a program inside took a key that no shell saw.
    s.keys(&["Enter"], None).await.unwrap();
    s.send_raw("clear; read -rsn1; PS1='me@web:~$ '", None).await.unwrap();
    s.keys(&["q"], None).await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.capture(3, None).unwrap().contains("me@web").then_some(())).await.is_some());
    s.keys(&["cho four"], None).await.unwrap();
    s.keys(&["Home"], None).await.unwrap();
    let e = s.keys(&["Home", "e", "Enter"], None).await.unwrap_err();
    assert!(matches!(e, TermError::LineUnknown { .. }), "{e}");
    s.keys(&["e"], None).await.unwrap();
    s.keys(&["Enter"], None).await.unwrap();
    assert!(judged.0.lock().unwrap().iter().any(|r| r == "echo four"), "{:?}", judged.0);

    // Typed text that ends like a prompt is not taken for one.
    s.send_raw("clear; read -rsn1; PS1='you@web:~$ '", None).await.unwrap();
    s.keys(&["cho five # "], None).await.unwrap();
    assert!(wait_for(Duration::from_secs(5), || s.capture(3, None).unwrap().contains("ho five #").then_some(())).await.is_some());
    for key in ["Home", "e", "End", "Enter"] {
        s.keys(&[key], None).await.unwrap();
    }
    let seen = judged.0.lock().unwrap().clone();
    assert!(seen.iter().any(|r| r.contains("eho five #") || r.contains("echo five #")), "{seen:?}");
    drop(s);
    fx.finish().await;
}

/// The files of a job hold its command and all it prints: other accounts of the server do not get to them.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_jobs_directory_is_the_accounts_own() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new().await;
    let dir = tempfile::tempdir().unwrap();
    let jobs = dir.path().join("jobs");
    std::fs::create_dir(&jobs).unwrap();
    std::fs::set_permissions(&jobs, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cfg = test_config();
    cfg.jobs_dir = jobs.to_str().unwrap().into();
    let s = fx.session(BASH, Some("$ "), cfg).await;
    let me = partnerit_identity::ConversationId::native("partnerit-test-jobs-0001").unwrap();
    let id = s.job_start(&me, "umask; touch made-by-the-job", false).await.unwrap();
    s.job_wait(&me, &id, Some(Duration::from_secs(10))).await.unwrap();
    assert_eq!(std::fs::metadata(&jobs).unwrap().permissions().mode() & 0o777, 0o700);
    let shell = run(&s, "umask; rm -f made-by-the-job").await.output;
    assert_eq!(s.job_log(&me, &id, 5).await.unwrap().text.lines().next(), shell.lines().next(), "the job has the account's own umask");
    drop(s);
    fx.finish().await;
}
