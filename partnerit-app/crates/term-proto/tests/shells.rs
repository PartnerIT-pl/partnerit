//! The shell matrix: the terminal protocol on the login shells administrators meet, not only the build machine's
//! bash. Each account of the test containers (`tests/sshd-shells`, one login shell per account) is reached through a
//! real `ssh` in a terminal of a private core, as the SSH tools reach a server, and goes through the same checks:
//! detection, `run` on awkward input, what the wrapper leaves in the shell and its history, the dirty mark after a
//! timeout, the free-prompt check, background jobs and `su`. fish must be refused the way the original refuses it, and in tcsh a
//! plain `/bin/sh` is started. One test per account, with the account in its name, so `cargo test --test shells zsh` runs one row.
//!
//! Safety: the containers are this project's own (`partnerit-test-shells-...`), published on 127.0.0.1 only, removed when the
//! test ends (also when it panics). The passwords are the images' visibly fake values; `ssh` reads the user password
//! from a throwaway askpass script in the test's temporary directory, and `su` gets the root password the way a human
//! types it. Skipped, loudly, when Docker is missing.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_core_client::{AttachOptions, RunSpec};
use partnerit_identity::ConversationId;
use partnerit_term_proto::{exit_code, DirtyClear, JobState, PaneState, RunOptions, ScreenModel, ScreenOptions, SessionConfig, ShellKind, TermError, TermSession};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

const USER_PASSWORD: &str = "fake-ssh-password-0001";
const ROOT_PASSWORD: &str = "fake-root-password-0002";
const HOSTNAME: &str = "partnerit-shells";

/// The tests share the machine with other work: one at a time keeps the load (and the timing) predictable.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static COUNTER: AtomicU32 = AtomicU32::new(0);

// ---- the containers

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Image {
    Debian,
    Alpine,
}

impl Image {
    fn tag(self) -> &'static str {
        match self {
            Image::Debian => "partnerit-test-shells-debian:local",
            Image::Alpine => "partnerit-test-shells-alpine:local",
        }
    }
    fn dockerfile(self) -> &'static str {
        match self {
            Image::Debian => "Dockerfile.debian",
            Image::Alpine => "Dockerfile.alpine",
        }
    }
}

fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("docker").args(args).stdin(Stdio::null()).output()
}

struct Container {
    name: String,
    port: u16,
}

impl Container {
    /// `None` (with a message) when Docker is not available. Builds the image when it is missing.
    fn start(test: &str, image: Image) -> Option<Container> {
        if docker(&["version", "--format", "{{.Server.Version}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("SKIPPED {test}: docker is not available");
            return None;
        }
        if !docker(&["image", "inspect", image.tag()]).unwrap().status.success() {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/sshd-shells").canonicalize().unwrap();
            let df = dir.join(image.dockerfile());
            let o = docker(&["build", "-q", "-t", image.tag(), "-f", df.to_str().unwrap(), dir.to_str().unwrap()]).unwrap();
            assert!(o.status.success(), "docker build: {}", String::from_utf8_lossy(&o.stderr));
        }
        let name = format!("partnerit-test-shells-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
        assert!(name.starts_with("partnerit-"));
        let o = docker(&["run", "--rm", "-d", "--name", &name, "--hostname", HOSTNAME, "-p", "127.0.0.1::22", image.tag()]).unwrap();
        assert!(o.status.success(), "docker run: {}", String::from_utf8_lossy(&o.stderr));
        // Owned from here: a panic below stops the container.
        let mut c = Container { name, port: 0 };
        let o = docker(&["port", &c.name, "22/tcp"]).unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        c.port = out.lines().find(|l| l.starts_with("127.0.0.1:")).and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("published port");
        let port = c.port;
        for _ in 0..100 {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                use std::io::Read;
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut b = [0u8; 4];
                if s.read_exact(&mut b).is_ok() && &b == b"SSH-" {
                    return Some(c);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("sshd in {} did not answer", c.name);
    }

    /// A command in the container as root: the true state, not read through the tested path.
    fn exec(&self, cmd: &str) -> String {
        let o = docker(&["exec", &self.name, "sh", "-c", cmd]).unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // `--rm`: stopping removes it.
        let _ = docker(&["stop", "-t", "1", &self.name]);
    }
}

// ---- logging in

/// A terminal running `ssh <user>@127.0.0.1` in the private core, with a session on it. The password comes from an
/// askpass script (the fixture's temporary directory); the host key goes to a private known-hosts file.
async fn login(fx: &Fx, c: &Container, user: &str, cfg: SessionConfig, cols: u16, rows: u16) -> TermSession {
    let askpass = fx.dir.path().join("askpass.sh");
    if !askpass.exists() {
        std::fs::write(&askpass, format!("#!/bin/sh\nprintf '%s\\n' '{USER_PASSWORD}'\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let kh = fx.home.join("known_hosts");
    let port = c.port.to_string();
    let target = format!("{user}@127.0.0.1");
    let opts = [
        format!("UserKnownHostsFile={}", kh.display()),
        "GlobalKnownHostsFile=/dev/null".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "IdentityAgent=none".into(),
        "PubkeyAuthentication=no".into(),
        "PreferredAuthentications=password".into(),
        "NumberOfPasswordPrompts=1".into(),
        "LogLevel=ERROR".into(),
    ];
    let mut argv: Vec<String> = vec!["/usr/bin/ssh".into(), "-tt".into(), "-F".into(), "/dev/null".into()];
    for o in opts {
        argv.push("-o".into());
        argv.push(o);
    }
    argv.extend(["-p".to_string(), port, target]);
    let mut env = BTreeMap::new();
    env.insert("HOME".to_string(), fx.home.to_string_lossy().into_owned());
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("TERM".into(), "xterm-256color".into());
    env.insert("SSH_ASKPASS".into(), askpass.to_string_lossy().into_owned());
    env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
    let mut spec = RunSpec::argv(argv);
    spec.env = env;
    spec.cwd = Some(fx.home.to_string_lossy().into_owned());
    spec.size = Some((cols, rows));
    let client = fx.client();
    let t = client.run(spec).await.expect("terminal.run");
    let (att, sub) = client.attach(&t.address, AttachOptions::new(cols, rows)).await.expect("attach");
    let s = TermSession::open(client, att, sub, cols, rows, cfg).await.expect("open session");
    // The shell's first prompt (fish prints a greeting first; a right-hand prompt never reads as free).
    let free = s.wait_screen(Duration::from_secs(20), |m| s.is_free_now(m).then_some(())).await;
    if free.is_none() {
        eprintln!("NOTE {user}: no free prompt after login; last line {:?}", s.pane_state().last_line);
    }
    s
}

fn config() -> SessionConfig {
    SessionConfig { default_timeout: Duration::from_secs(30), poll: Duration::from_millis(300), ..SessionConfig::default() }
}

async fn run(s: &TermSession, cmd: &str) -> partnerit_term_proto::RunOutput {
    match s.run(cmd, RunOptions::default()).await {
        Ok(o) => o,
        Err(e) => panic!("run {cmd:?} failed ({}): {e}\nscreen:\n{}", e.exit_code(), s.capture(25, None).unwrap_or_default()),
    }
}

/// Waits for the screen to reach `want` (the condition of the screen, never a sample taken at once: job-8vg.33).
async fn expect_state(s: &TermSession, want: PaneState, what: &str) -> String {
    let got = s.wait_screen(Duration::from_secs(10), |m| {
        let st = partnerit_term_proto::classify(m.alternate_screen(), &m.last_nonblank_line(), &partnerit_term_proto::PromptPatterns::default());
        (st == want && m.is_live()).then(|| m.last_nonblank_line())
    })
    .await;
    match got {
        Some(line) => line,
        None => panic!("{what}: the screen did not reach {want:?}: {:?}\nscreen:\n{}", s.pane_state(), s.capture(15, None).unwrap_or_default()),
    }
}

/// A command refused because the terminal is not at a free prompt, and nothing of it typed.
async fn expect_refused(s: &TermSession, what: &str) {
    let marker = format!("REFUSED-{}", COUNTER.fetch_add(1, Ordering::Relaxed));
    let e = s.run(&format!("echo {marker}"), RunOptions::default()).await.expect_err(what);
    assert!(matches!(e, TermError::NotReady { .. }), "{what}: {e}");
    assert_eq!(e.exit_code(), exit_code::NOT_READY, "{what}");
    assert!(s.dirty().is_none(), "{what}: a refusal does not make the terminal dirty");
    assert!(!s.capture(200, None).unwrap().contains(&marker), "{what}: the refused command was typed");
}

/// Names of the shell's variables, as `set` lists them (`name=value` lines; values spanning lines are skipped).
fn variable_names(set_output: &str) -> BTreeSet<String> {
    let re = Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)=").unwrap();
    set_output.lines().filter_map(|l| re.captures(l).map(|c| c[1].to_string())).collect()
}

// ---- the rows of the matrix

/// What an account is expected to show.
struct Account {
    user: &'static str,
    image: Image,
    /// What the end marker reports.
    kind: ShellKind,
    /// The shell's history file relative to its home, and whether the wrapped commands are expected in it.
    history: Option<(&'static str, History)>,
    /// `bash` is on the account's PATH (background jobs need it on the server, as in the original).
    has_bash: bool,
    /// zsh: the continuation prompts of `%_` beyond the original's list.
    zsh: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum History {
    /// `unset HISTFILE` keeps every wrapped command out of the file.
    Silenced,
    /// Lines are appended as they are entered: the probe and `unset HISTFILE` itself get in, nothing after.
    ProbeOnly,
    /// The original silences only bash and zsh: this shell keeps the wrapped commands (a limit shared with it).
    Kept,
}

/// The version the port should report: the shell's own variable for bash and zsh, else the login process's name.
fn expected_version(c: &Container, a: &Account) -> String {
    let shell = c.exec(&format!("getent passwd {} | cut -d: -f7", a.user)).trim().to_string();
    match a.kind {
        ShellKind::Bash => c.exec("bash -c 'printf %s \"$BASH_VERSION\"'"),
        ShellKind::Zsh => c.exec("zsh -fc 'printf %s \"$ZSH_VERSION\"'"),
        _ if a.image == Image::Alpine => String::new(), // BusyBox `ps` has no `-p`: the probe prints nothing
        _ => Path::new(&shell).file_name().unwrap().to_string_lossy().into_owned(),
    }
}

async fn matrix(a: Account) {
    let _serial = SERIAL.lock().await;
    let test = format!("matrix_{}", a.user);
    let fx = Fx::new().await;
    let Some(c) = Container::start(&test, a.image) else { return };
    let s = login(&fx, &c, a.user, config(), COLS, ROWS).await;
    let login_shell = c.exec(&format!("getent passwd {} | cut -d: -f7", a.user)).trim().to_string();

    // 1) Detection: the name and version the port reports against what the account really runs.
    let info = s.shell().await.unwrap_or_else(|e| panic!("{}: detection failed: {e}\nscreen:\n{}", a.user, s.capture(20, None).unwrap_or_default()));
    let want = expected_version(&c, &a);
    eprintln!("DETECTED {} (login shell {login_shell}): {:?} version {:?}, expected {:?} {:?}", a.user, info.kind, info.version, a.kind, want);
    assert_eq!(info.kind, a.kind, "{}", a.user);
    assert_eq!(info.version, want, "{}", a.user);

    // 2) run: output and exit code on awkward input.
    let o = run(&s, "echo hello").await;
    assert_eq!((o.output.as_str(), o.exit_code, &o.shell), ("hello\n", 0, &a.kind));
    assert_eq!(o.identity.split_once(':').map(|(_, r)| r), Some(format!("{}@{HOSTNAME}", a.user).as_str()), "{}", o.identity);
    let names_before = variable_names(&run(&s, "set").await.output);
    let o = run(&s, "ls /nonexistent-partnerit-dir").await;
    assert_ne!(o.exit_code, 0);
    assert!(o.output.contains("nonexistent-partnerit-dir"), "{}", o.output);
    assert_eq!(run(&s, "(exit 3)").await.exit_code, 3);
    assert_eq!(run(&s, "false").await.exit_code, 1);
    let o = run(&s, r#"printf '%s\n' "a'b" 'c"d' '$HOME' "back\\slash" 'two  spaces' "$((6*7))""#).await;
    assert_eq!(o.output, "a'b\nc\"d\n$HOME\nback\\slash\ntwo  spaces\n42\n");
    let o = run(&s, "cat <<'EOF'\nliteral $HOME `x` \\n\nsecond line\nEOF\nx=5; cat <<EOF\nexpanded $((x+1))\nEOF").await;
    assert_eq!(o.output, "literal $HOME `x` \\n\nsecond line\nexpanded 6\n");
    assert_eq!(run(&s, "printf '%s\\n' 'zażółć gęślą jaźń ŁÓDŹ'").await.output, "zażółć gęślą jaźń ŁÓDŹ\n");
    assert_eq!(run(&s, "printf abc").await.output, "abc\n");
    // 10 000 lines: the port keeps scrolled lines in its own log (200 000 lines by default), so nothing is cut; the
    // original lost the start marker past tmux's 2000-line history (see `differential.rs`).
    let o = run(&s, "seq 1 10000").await;
    assert_eq!(o.lines, 10000);
    assert!(o.output.starts_with("1\n2\n") && o.output.ends_with("9999\n10000\n"));
    // The session is one shell: the directory and variables survive between commands.
    run(&s, "cd /tmp").await;
    assert_eq!(run(&s, "pwd").await.output, "/tmp\n");
    run(&s, "PARTNERIT_PLAIN=42; export PARTNERIT_EXPORTED=7").await;
    assert_eq!(run(&s, "echo \"$PARTNERIT_PLAIN\"; sh -c 'echo $PARTNERIT_EXPORTED'").await.output, "42\n7\n");
    run(&s, "cd").await;
    // Word splitting of an unquoted variable, as in bash (zsh: `emulate -L sh` in the wrapper).
    assert_eq!(run(&s, "K='echo split'; $K words").await.output, "split words\n");

    // 3) Nothing of the wrapper is left in the shell: the same variable names as before, apart from the test's own.
    let mut names_after = variable_names(&run(&s, "set").await.output);
    for own in ["PARTNERIT_PLAIN", "PARTNERIT_EXPORTED", "K", "x", "OLDPWD", "_"] {
        names_after.remove(own);
    }
    let mut before = names_before.clone();
    before.remove("_");
    let added: Vec<_> = names_after.difference(&before).collect();
    assert!(added.is_empty(), "{}: variables left by runs: {added:?}", a.user);

    // 4) A timeout leaves the terminal dirty with the original's reason; the next run is refused until keys clean it.
    let e = s.run("sleep 4", RunOptions { timeout: Some(Duration::from_secs(1)), force: false }).await.unwrap_err();
    assert!(matches!(e, TermError::Timeout { .. }), "{e}");
    let reason = s.dirty().expect("dirty after a timeout");
    assert!(reason.ends_with("| timeout: the command did not return to the prompt"), "{reason}");
    let e = s.run("echo nope", RunOptions::default()).await.unwrap_err();
    assert!(matches!(e, TermError::Dirty { .. }), "{e}");
    assert_eq!(e.exit_code(), exit_code::NOT_READY);
    let out = s.keys(&["C-c"], None).await.unwrap();
    if out.dirty != DirtyClear::Cleared {
        expect_state(&s, PaneState::Free, "prompt after C-c").await;
        assert_eq!(s.clear_dirty_if_clean(), DirtyClear::Cleared);
    }
    assert_eq!(run(&s, "echo recovered").await.output, "recovered\n");

    // 5) The free-prompt check.
    let line = expect_state(&s, PaneState::Free, "own prompt").await;
    eprintln!("PROMPT {}: {line:?}", a.user);
    // `read`: a program waits for input.
    s.send_raw("read x", None).await.unwrap();
    expect_state(&s, PaneState::NotAtPrompt, "read").await;
    expect_refused(&s, "at read").await;
    s.send_raw("the-answer", None).await.unwrap();
    assert_eq!(run(&s, "echo \"[$x]\"").await.output, "[the-answer]\n");
    // A password-style prompt.
    s.send_raw("printf 'Password: '; read -r x", None).await.unwrap();
    expect_state(&s, PaneState::InteractivePrompt, "password prompt").await;
    expect_refused(&s, "at a password prompt").await;
    s.send_raw("visibly-fake-answer", None).await.unwrap();
    assert_eq!(run(&s, "echo \"[$x]\"").await.output, "[visibly-fake-answer]\n");
    // An unclosed quote: the shell's continuation prompt.
    let mut continuations = vec!["echo 'open"];
    if a.zsh {
        // zsh names the parser state in its PS2 (`%_> `): words the original's list did not have, and several at
        // once. Each of these must read as a continuation, not as a prompt.
        continuations.extend(["echo \"$(", "echo `true", "{", "true &&", "if true", "echo $((", "case x in"]);
    }
    for open in continuations {
        s.send_raw(open, None).await.unwrap();
        let line = expect_state(&s, PaneState::InteractivePrompt, open).await;
        eprintln!("CONTINUATION {} {open:?}: {line:?}", a.user);
        expect_refused(&s, open).await;
        s.keys(&["C-c"], None).await.unwrap();
        expect_state(&s, PaneState::Free, "after C-c").await;
    }
    // A full-screen program. BusyBox `less` does not switch to the alternate screen; its status line (the file name,
    // `:` or `(END)`) is not a prompt, so the terminal is still not free.
    s.send_raw("less /etc/passwd", None).await.unwrap();
    let st = s.wait_screen(Duration::from_secs(10), |m| (m.alternate_screen() || m.visible_lines().iter().any(|l| l.starts_with("root:x:0:0"))).then(|| m.alternate_screen())).await;
    assert!(st.is_some(), "less did not start: {:?}", s.pane_state());
    let report = s.pane_state();
    eprintln!("LESS {}: alternate screen {:?}, state {:?}, last line {:?}", a.user, report.alternate_screen, report.state, report.last_line);
    assert_ne!(report.state, PaneState::Free);
    expect_refused(&s, "inside less").await;
    s.keys(&["q"], None).await.unwrap();
    expect_state(&s, PaneState::Free, "after less").await;

    // 6) Background jobs.
    let me = ConversationId::external("partnerit-test-shells-conv").unwrap();
    let names_before_jobs = variable_names(&run(&s, "set").await.output);
    if a.has_bash {
        let id = s.job_start(&me, "echo J1; sleep 1; echo J2 >&2", false).await.unwrap();
        let list = s.jobs(&me).await.unwrap();
        assert_eq!(list.entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), [id.as_str()], "{}", list.text);
        assert_eq!(s.job_wait(&me, &id, Some(Duration::from_secs(20))).await.unwrap().exit_code(), 0);
        let log = s.job_log(&me, &id, 5).await.unwrap();
        assert!(log.text.starts_with("J1\nJ2\n--- status: FINISHED rc=0"), "{:?}", log.text);
        let mut lines = Vec::new();
        let end = s.job_follow(&me, &id, |l| lines.push(l.to_string())).await;
        assert_eq!(lines, ["J1", "J2"]);
        assert_eq!(end.exit_code(), 0, "{end:?}");
        let long = s.job_start(&me, "sleep 300", false).await.unwrap();
        assert!(matches!(s.job_wait(&me, &long, Some(Duration::from_millis(500))).await.unwrap_err(), TermError::Timeout { .. }));
        assert!(s.job_stop(&me, &long).await.unwrap().starts_with("KILLED "));
        assert_eq!(s.job_wait(&me, &long, Some(Duration::from_secs(10))).await.unwrap(), JobState::Interrupted);
        let out = s.jobs_clean(&me).await.unwrap();
        assert!(out.contains(&format!("removed {id}\n")), "{out}");
        let list = s.jobs(&me).await.unwrap();
        assert_eq!(list.entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), [long.as_str()], "{}", list.text);
    } else {
        // No bash on the server: the job could never run. The start must fail, not hand out an id of a job that
        // will never exist.
        let e = s.job_start(&me, "echo J1", false).await.unwrap_err();
        assert!(matches!(e, TermError::JobStartFailed { .. }), "{e}");
        assert!(e.to_string().contains("bash"), "{e}");
        let list = s.jobs(&me).await.unwrap();
        assert!(list.entries.is_empty(), "{}", list.text);
    }
    let mut names_after_jobs = variable_names(&run(&s, "set").await.output);
    names_after_jobs.remove("_");
    let mut before = names_before_jobs.clone();
    before.remove("_");
    let added: Vec<_> = names_after_jobs.difference(&before).collect();
    assert!(added.is_empty(), "{}: variables left by the job templates: {added:?}", a.user);

    // 7) su to root (a `#` prompt) and back, as `tmux_ssh_su` does it: under the session's lock, the password typed
    // by the human (here the test), then a new detection for the new shell.
    {
        let ex = s.exclusive().await.unwrap();
        let send = |b: &[u8]| s.attached().send_input(b).unwrap();
        send(b"\x15");
        send(b"su - root\r");
        let pw_prompt = Regex::new(r"(?i)(hasło|password)[^:]*:\s*$").unwrap();
        let asked = s.wait_screen(Duration::from_secs(15), |m| pw_prompt.is_match(&m.last_nonblank_line()).then_some(())).await;
        assert!(asked.is_some(), "su asked for no password: {:?}", s.pane_state());
        send(format!("{ROOT_PASSWORD}\r").as_bytes());
        let line = expect_state(&s, PaneState::Free, "root's prompt").await;
        assert!(line.trim_end().ends_with('#'), "root's prompt: {line:?}");
        drop(ex);
    }
    s.forget_shell();
    let root = s.shell().await.unwrap();
    let o = run(&s, "id -u; echo \"$HOME\"").await;
    assert_eq!(o.output, "0\n/root\n");
    eprintln!("SU {} -> root: {:?} {:?}, notes {:?}", a.user, root.kind, root.version, o.notes);
    s.send_raw("exit", None).await.unwrap();
    expect_state(&s, PaneState::Free, "back from su").await;
    let o = run(&s, "id -un").await;
    assert_eq!(o.output, format!("{}\n", a.user));
    assert_eq!(o.shell, a.kind);
    if root.kind != a.kind {
        assert!(o.notes.iter().any(|n| n.contains("the shell changed during the session")), "{:?}", o.notes);
    }

    // 8) Log out; then the history files, read in the container.
    s.send_raw("exit", None).await.unwrap();
    let closed = s.wait_screen(Duration::from_secs(10), |m| matches!(m.status(), partnerit_term_proto::ModelStatus::Closed(_)).then_some(())).await;
    assert!(closed.is_some(), "the login shell did not end: {:?}", s.pane_state());
    if let Some((file, expect)) = a.history {
        let text = c.exec(&format!("cat /home/{}/{file} 2>/dev/null", a.user));
        let wrapped = text.lines().filter(|l| l.contains("__ai_tmux_cmd") || l.contains("__AIB_") || l.contains("__AIE_")).count();
        let later = text.contains("echo hello") || text.contains("seq 1 10000");
        eprintln!("HISTORY {} ~/{file}: {} lines, {wrapped} with the wrapper, later commands {later}", a.user, text.lines().count());
        match expect {
            History::Silenced => assert_eq!((wrapped, later), (0, false), "{}:\n{text}", a.user),
            History::ProbeOnly => assert!(!later && text.contains("unset HISTFILE"), "{}:\n{text}", a.user),
            History::Kept => assert!(later, "{}: expected the wrapped commands (the original does not silence this shell):\n{text}", a.user),
        }
    }
    // Root's history: silenced when root's shell is bash or zsh; BusyBox ash keeps the lines, as in the original.
    let root_hist = c.exec("cat /root/.bash_history /root/.ash_history 2>/dev/null");
    if root.kind.has_histfile() {
        assert!(!root_hist.contains("id -u"), "root's history gained the commands run after su:\n{root_hist}");
    } else {
        eprintln!("HISTORY root ({}): {} lines kept (not silenced, as in the original)", root.kind.name(), root_hist.lines().count());
        assert!(root_hist.contains("id -u"), "{root_hist}");
    }
    drop(s);
    drop(c);
    fx.finish().await;
    eprintln!("OK matrix on {}", a.user);
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_bash() {
    matrix(Account { user: "tbash", image: Image::Debian, kind: ShellKind::Bash, history: Some((".bash_history", History::Silenced)), has_bash: true, zsh: false }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_zsh() {
    matrix(Account { user: "tzsh", image: Image::Debian, kind: ShellKind::Zsh, history: Some((".zsh_history", History::Silenced)), has_bash: true, zsh: true }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_zsh_theme() {
    matrix(Account { user: "tzshtheme", image: Image::Debian, kind: ShellKind::Zsh, history: Some((".zsh_history", History::ProbeOnly)), has_bash: true, zsh: true }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_dash() {
    matrix(Account { user: "tdash", image: Image::Debian, kind: ShellKind::Sh, history: None, has_bash: true, zsh: false }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_mksh() {
    matrix(Account { user: "tmksh", image: Image::Debian, kind: ShellKind::Sh, history: Some((".mksh_history", History::Kept)), has_bash: true, zsh: false }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_ksh93() {
    matrix(Account { user: "tksh", image: Image::Debian, kind: ShellKind::Sh, history: Some((".sh_history", History::Kept)), has_bash: true, zsh: false }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_busybox_ash() {
    matrix(Account { user: "tash", image: Image::Alpine, kind: ShellKind::Sh, history: Some((".ash_history", History::Kept)), has_bash: false, zsh: false }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_busybox_ash_with_bash_for_jobs() {
    matrix(Account { user: "tashjobs", image: Image::Alpine, kind: ShellKind::Sh, history: Some((".ash_history", History::Kept)), has_bash: true, zsh: false }).await;
}

// ---- refused shells

/// fish: the probe gets no answer, the terminal is marked dirty with the original's reason and the port's
/// message (ask the user to switch to bash), nothing more is typed; after the user types `bash` the session works.
async fn refused(user: &str) {
    let _serial = SERIAL.lock().await;
    let test = format!("refused_{user}");
    let fx = Fx::new().await;
    let Some(c) = Container::start(&test, Image::Debian) else { return };
    let cfg = SessionConfig { probe_timeout: Duration::from_secs(5), ..config() };
    let s = login(&fx, &c, user, cfg, COLS, ROWS).await;
    let prompt = expect_state(&s, PaneState::Free, "own prompt").await;
    eprintln!("PROMPT {user}: {prompt:?}");
    let base = s.baseline();
    let e = s.run("echo SHOULD-NOT-RUN", RunOptions::default()).await.unwrap_err();
    assert!(matches!(e, TermError::UnsupportedShell), "{e}");
    assert_eq!(e.exit_code(), exit_code::NOT_READY);
    assert!(e.to_string().contains("ask the user to switch to bash"), "{e}");
    let reason = s.dirty().expect("dirty after the failed probe");
    assert!(reason.ends_with("| shell detection failed: probably fish/csh/tcsh"), "{reason}");
    let screen = s.capture(60, Some(base)).unwrap();
    eprintln!("SCREEN after the probe on {user}:\n{screen}");
    assert!(!screen.contains("SHOULD-NOT-RUN"), "the command was typed after the failed probe:\n{screen}");
    // The probe's own line must not have run by itself: its output would be a version line or the shell's name.
    // (The command stands on a line of its own in the port; a shell that executes line by line would run it.)
    let ran_alone = screen.lines().any(|l| l.trim() == "fish" || l.trim() == "tcsh" || l.trim().starts_with("4.") || l.trim().starts_with("6."));
    assert!(!ran_alone, "the probe's command line ran on its own in {user}:\n{screen}");
    // Refused while dirty; nothing typed.
    assert!(matches!(s.run("echo nope", RunOptions::default()).await.unwrap_err(), TermError::Dirty { .. }));
    // The user switches to bash (simulated with the raw input tools): first back to a clean line, then `bash`.
    let out = s.keys(&["C-c"], None).await.unwrap();
    eprintln!("after C-c on {user}: {:?}\n{}", out.dirty, out.screen);
    expect_state(&s, PaneState::Free, "prompt after C-c").await;
    s.clear_dirty_if_clean();
    assert!(s.dirty().is_none());
    s.send_raw("bash", None).await.unwrap();
    expect_state(&s, PaneState::Free, "bash's prompt").await;
    let o = run(&s, "echo works; ps -p $$ -o comm=").await;
    assert_eq!((o.output.as_str(), &o.shell), ("works\nbash\n", &ShellKind::Bash));
    assert!(o.notes.iter().any(|n| n.starts_with("Shell of the session: bash")), "{:?}", o.notes);
    drop(s);
    drop(c);
    fx.finish().await;
    eprintln!("OK refused {user}");
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_fish() {
    refused("tfish").await;
}

/// tcsh: the original refused it like fish. Here a plain `/bin/sh` is started inside (job-8wgj), the commands run there, `exit`
/// goes back to tcsh, and the next command starts it again.
#[tokio::test(flavor = "multi_thread")]
async fn tcsh_gets_a_plain_shell_inside() {
    let _serial = SERIAL.lock().await;
    let fx = Fx::new().await;
    let Some(c) = Container::start("tcsh_plain_shell", Image::Debian) else { return };
    let s = login(&fx, &c, "ttcsh", config(), COLS, ROWS).await;
    expect_state(&s, PaneState::Free, "tcsh's prompt").await;
    let started = std::time::Instant::now();
    let o = s.run("cd /etc && X=1 && f() { echo \"$X\"; return 4; }; f", RunOptions::default()).await.unwrap();
    eprintln!("SCREEN of tcsh with sh inside ({:?}):\n{}", started.elapsed(), s.capture(60, None).unwrap());
    assert_eq!((o.output.as_str(), o.exit_code, &o.shell), ("1\n", 4, &ShellKind::Sh));
    assert!(o.notes.iter().any(|n| n.contains("tcsh") && n.contains("`exit`")), "{:?}", o.notes);
    assert!(started.elapsed() < Duration::from_secs(12), "tcsh is known by its words, not by a time-out");
    assert_eq!((run(&s, "pwd").await.output.as_str(), s.at_csh_prompt()), ("/etc\n", None));
    assert!(s.inner_shell().is_some());
    // Back in tcsh, whose own directory did not change.
    s.send_raw("exit", None).await.unwrap();
    for _ in 0..50 {
        if s.at_csh_prompt().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(s.at_csh_prompt(), Some("tcsh"));
    assert_eq!(s.inner_shell(), None);
    let o = run(&s, "pwd").await;
    assert_eq!(o.output, "/home/ttcsh\n");
    assert!(o.notes.iter().any(|n| n.contains("tcsh")), "{:?}", o.notes);
    assert!(s.dirty().is_none());
    // Nothing of it in the account's history file but what a person sees in the terminal.
    assert_eq!(c.exec("ls -A /home/ttcsh | grep -i hist; true"), "");
    drop(s);

    // The shell of a session that the person opened is not changed.
    let cfg = SessionConfig { probe_timeout: Duration::from_secs(5), ..config() };
    let s = login(&fx, &c, "ttcsh", cfg, COLS, ROWS).await;
    s.mark_person_origin();
    // The refusal says why, and the terminal is not blocked: the shell is at its prompt again.
    let e = s.run("true", RunOptions::default()).await.unwrap_err();
    assert!(matches!(&e, TermError::PromptNotProven { reason } if reason.contains("tcsh")), "{e:?}");
    assert!(s.inner_shell().is_none() && s.dirty().is_none());
    drop(s);
    drop(c);
    fx.finish().await;
}

/// A right-hand prompt (zsh `RPROMPT`): the last line ends with the clock, not a prompt character. The original
/// refuses every command there until a prompt expression is configured (`AI_TMUX_PROMPT_RE`). The port judges the
/// text left of the cursor (`classify_screen`, job-8vg.53): the session works as it is, and it still refuses while
/// something is typed at the prompt.
#[tokio::test(flavor = "multi_thread")]
async fn zsh_right_prompt_is_judged_left_of_the_cursor() {
    let _serial = SERIAL.lock().await;
    let fx = Fx::new().await;
    let Some(c) = Container::start("zsh_right_prompt", Image::Debian) else { return };
    let s = login(&fx, &c, "tzshrp", config(), COLS, ROWS).await;
    let line = s.wait_screen(Duration::from_secs(10), |m| m.last_nonblank_line().trim_end().ends_with(']').then(|| m.last_nonblank_line())).await.expect("the right prompt");
    eprintln!("PROMPT tzshrp: {line:?}");
    let left = s.wait_screen(Duration::from_secs(5), |m| m.left_of_right_prompt()).await.expect("the shape of a right-hand prompt");
    eprintln!("LEFT tzshrp: {left:?}");
    assert!(left.trim_end().ends_with('%') && !left.contains('['), "{left:?}");

    assert_eq!(run(&s, "echo works").await.output, "works\n");
    let o = run(&s, "seq 1 60; false").await;
    assert_eq!(o.output, (1..=60).map(|i| format!("{i}\n")).collect::<String>());
    assert_eq!(o.exit_code, 1);
    // The right-hand text is on the screen again after a command, and the session is free again.
    s.wait_screen(Duration::from_secs(5), |m| m.left_of_right_prompt()).await.expect("the right-hand prompt after a command");
    assert_eq!(s.pane_state().state, PaneState::Free);

    // Text typed at the prompt and left there: the right-hand text is still drawn, the terminal is not free.
    s.keys(&["l", "s"], None).await.unwrap();
    let typed = s.wait_screen(Duration::from_secs(5), |m| m.last_nonblank_line().contains("% ls").then(|| m.last_nonblank_line())).await.expect("the typed text");
    assert!(typed.trim_end().ends_with(']'), "the right-hand prompt stays next to short typed text: {typed:?}");
    assert_eq!(s.pane_state().state, PaneState::NotAtPrompt);
    expect_refused(&s, "text typed at a prompt with a right-hand part").await;
    s.keys(&["C-u"], None).await.unwrap();
    assert_eq!(run(&s, "echo again").await.output, "again\n");
    drop(s);

    // A prompt expression that covers the right-hand part, as the original needed, still works.
    let cfg = SessionConfig { prompt_re: Some(r"%\s+\[[0-9:]+\]\s*$".into()), ..config() };
    let s = login(&fx, &c, "tzshrp", cfg, COLS, ROWS).await;
    assert_eq!(run(&s, "echo works").await.output, "works\n");
    drop(s);
    drop(c);
    fx.finish().await;
}

// ---- job-8vg.20 on bash: the stream changing under a running command

#[tokio::test(flavor = "multi_thread")]
async fn bash_resize_repaint_and_log_limit_during_a_command() {
    let _serial = SERIAL.lock().await;
    let fx = Fx::new().await;
    let Some(c) = Container::start("bash_stream_events", Image::Debian) else { return };
    let s = Arc::new(login(&fx, &c, "tbash", config(), COLS, ROWS).await);
    run(&s, "true").await;

    // A resize while the command runs: the remote shell gets the new size, later output wraps at the new width, and
    // the result is the same.
    let want: String = (1..=300).map(|i| format!("{i}\n")).collect::<String>() + &"w".repeat(150) + "\nEND\n";
    let task = {
        let s = s.clone();
        tokio::spawn(async move { s.run("sleep 1; seq 1 300; printf '%150s\\n' '' | tr ' ' w; stty size; echo END", RunOptions::default()).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    s.resize(70, 30).unwrap();
    let o = task.await.unwrap().expect("run across a resize");
    assert_eq!(o.output.replace("30 70\n", ""), want, "{}", o.output);
    assert!(o.output.contains("30 70\n"), "the remote side saw the new size: {}", o.output);
    s.resize(COLS, ROWS).unwrap();
    assert_eq!(run(&s, "stty size").await.output, format!("{ROWS} {COLS}\n"));

    // Late viewers join while a command runs, and one of them lags and asks for its own repaint (job-8vg.52). Each
    // gets a paint of its own on a private channel; the session's model and the shared channel see none of it, so
    // the run returns its real output and the terminal stays clean. What still ends a run with the protocol error
    // (8) and the dirty mark: a re-attach of the shared channel itself (`AttachedTerminal::repaint`, for when that
    // channel is in doubt), the session's own model lagging, and output beyond the model's log (below).
    let generation = s.baseline().generation;
    let task = {
        let s = s.clone();
        tokio::spawn(async move { s.run("sleep 1; seq 1 2000; sleep 1; echo after-the-viewers", RunOptions::default()).await })
    };
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut late = s.attached().subscribe_with_paint().await.unwrap();
    let mut lagging = s.attached().subscribe_with_paint_budget(1024).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let mut lagged = false;
    while let Some(o) = lagging.try_recv() {
        lagged |= o == partnerit_core_client::Output::Lagged;
    }
    assert!(lagged, "the viewer with a small budget lagged");
    lagging.repaint().await.unwrap();
    let o = task.await.unwrap().expect("a run while viewers join and lag");
    let want: String = (1..=2000).map(|i| format!("{i}\n")).collect::<String>() + "after-the-viewers\n";
    assert_eq!((o.output.as_str(), o.exit_code), (want.as_str(), 0));
    assert!(s.dirty().is_none(), "{:?}", s.dirty());
    assert_eq!(s.baseline().generation, generation, "the session's model was not repainted");
    assert!(matches!(late.try_recv(), Some(partnerit_core_client::Output::Repaint(_))), "the late viewer starts with its paint");
    assert!(matches!(lagging.try_recv(), Some(partnerit_core_client::Output::Repaint(_))), "the lagging viewer got its own repaint");
    drop((late, lagging));
    expect_state(&s, PaneState::Free, "prompt after the viewers").await;
    assert_eq!(run(&s, "echo after").await.output, "after\n");
    drop(s);

    // Output beyond the model's log: the start marker has left the log, so the output is incomplete. Protocol error
    // and the dirty mark, never a shortened output (the original fails the same way past tmux's history).
    let cfg = SessionConfig { screen: ScreenOptions { log_max_lines: 1000, ..ScreenOptions::default() }, ..config() };
    let s = login(&fx, &c, "tbash", cfg, COLS, ROWS).await;
    assert_eq!(run(&s, "seq 1 900").await.lines, 900);
    let e = s.run("seq 1 5000", RunOptions::default()).await.unwrap_err();
    assert_eq!(e.exit_code(), exit_code::PROTOCOL, "{e}");
    assert!(e.to_string().contains("start marker"), "{e}");
    assert!(s.dirty().is_some());
    assert_eq!(s.keys(&["C-u"], None).await.unwrap().dirty, DirtyClear::Cleared);
    assert_eq!(run(&s, "echo after").await.output, "after\n");
    drop(s);
    drop(c);
    fx.finish().await;
}

// ---- job-8vg.23: capture after a repaint

/// Output wider than the terminal and a tab, then a late subscriber's repaint, then `capture`. The paint (printed by the
/// test, `partnerit-core/PROTOCOL.md` section 5.2) draws a row that the terminal wrapped as one continuous line, so the
/// model keeps the logical line whole; a tab is not in the paint (the screen holds cells), so it reads as spaces. The
/// core bundled before ended every row with `CR LF`, and the wrapped line then read as two (job-8vg.23). `run` is not
/// affected: it reads the live stream, and a re-attach of the shared channel during a run is a protocol error (see
/// `bash_resize_repaint_and_log_limit_during_a_command`).
#[tokio::test(flavor = "multi_thread")]
async fn capture_after_a_repaint_keeps_wrapped_lines_joined() {
    let _serial = SERIAL.lock().await;
    let fx = Fx::new().await;
    let Some(c) = Container::start("capture_after_repaint", Image::Debian) else { return };
    let s = login(&fx, &c, "tbash", config(), 60, 20).await;
    let long = format!("echo {}", "y".repeat(80));
    run(&s, &long).await;
    run(&s, "printf 'x\\ty\\n'").await;
    let before = s.capture(20, None).unwrap();
    assert!(before.lines().any(|l| l == "y".repeat(80)), "{before}");
    assert!(before.lines().any(|l| l == "x\ty"), "{before}");
    let g = s.baseline().generation;
    let late = s.attached().subscribe();
    s.attached().repaint().await.unwrap();
    assert!(s.wait_screen(Duration::from_secs(5), |m| (m.generation() != g).then_some(())).await.is_some(), "no repaint");
    drop(late);
    let paint = s.attached().first_paint();
    eprintln!("PAINT ({} bytes): {:?}", paint.len(), String::from_utf8_lossy(&paint));
    let after = s.capture(20, None).unwrap();
    eprintln!("CAPTURE after the repaint:\n{after}");
    // The 80 y's were one logical line of 60 + 20 cells; after the paint they are still one line.
    assert!(after.lines().any(|l| l == "y".repeat(80)), "{after}");
    assert!(!after.lines().any(|l| l == "y".repeat(60) || l == "y".repeat(20)), "{after}");
    assert!(after.lines().any(|l| l == "x       y"), "{after}");
    // The paint, fed to a fresh model, gives the same screen.
    let mut m = ScreenModel::new(60, 20, ScreenOptions::default());
    m.repaint(&paint);
    assert_eq!(m.visible_lines(), s.with_model(|m| m.visible_lines()));
    drop(s);
    drop(c);
    fx.finish().await;
}

/// A session detected as bash in which the user started tcsh or fish (`exec tcsh`, `su` to an account with that
/// shell): the cached detection still says bash, so the next `run` is typed into tcsh. tcsh executes each typed line
/// on its own; the command must not run by itself (the original's one-line layout made the whole line a syntax error
/// there). The run ends in a timeout and the dirty mark; the command's output never appears.
#[tokio::test(flavor = "multi_thread")]
async fn command_typed_into_tcsh_or_fish_does_not_run() {
    let _serial = SERIAL.lock().await;
    let fx = Fx::new().await;
    let Some(c) = Container::start("typed_into_csh", Image::Debian) else { return };
    for (shell, prompt) in [("tcsh", "set prompt = 'other%# '"), ("fish", "function fish_prompt; echo -n 'other> '; end")] {
        let s = login(&fx, &c, "tbash", config(), COLS, ROWS).await;
        run(&s, "true").await;
        s.send_raw(&format!("exec {shell}"), None).await.unwrap();
        s.wait_screen(Duration::from_secs(10), |m| (m.last_nonblank_line().contains('>') && !m.last_nonblank_line().contains("exec")).then_some(())).await;
        s.send_raw(prompt, None).await.unwrap();
        let line = expect_state(&s, PaneState::Free, "the other shell's prompt").await;
        eprintln!("PROMPT {shell} after exec: {line:?}");
        let base = s.baseline();
        let e = s.run("echo RAN-ALONE-CSH", RunOptions { timeout: Some(Duration::from_secs(4)), force: false }).await.unwrap_err();
        assert!(matches!(e, TermError::Timeout { .. }), "{shell}: {e}");
        assert!(s.dirty().is_some());
        let screen = s.capture(60, Some(base)).unwrap();
        eprintln!("SCREEN of the run typed into {shell}:\n{screen}");
        assert!(!screen.lines().any(|l| l.trim() == "RAN-ALONE-CSH"), "the command ran by itself in {shell}:\n{screen}");
        drop(s);
    }
    drop(c);
    fx.finish().await;
}
