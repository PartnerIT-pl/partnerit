//! One run of an installation over SSH (`core_install`): one login, the composed script (`script.rs`), its output
//! streamed per step, the sudo password written only at sudo's own prompt, the file written only when the computer
//! asked for it.

use super::plan::{Place, Step};
use super::probe::SshTarget;
use super::script::{compose, marker_free_line, wrap, Marker, Markers, Root};
use partnerit_link::process::diagnose;
use partnerit_link::Secret;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::watch;

/// How much of `ssh`'s error output is kept for the diagnosis.
const STDERR_KEEP: usize = 8192;
/// The longest output line passed on.
const LINE_MAX: usize = 4096;
/// What stands for the password if a line ever carried it.
const HIDDEN: &str = "********";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    /// The package of the wanted version is installed and the program answers `--version` (`core_reports`: what it
    /// said; up to v0.2.2 every release's binaries say `0.1.0`).
    Installed { version: String, core_reports: Option<String> },
    /// `code`: `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable`, `remote_shell_unsupported`, `ssh_failed`,
    /// `sudo_password_wrong`, `sudo_not_allowed`, `sudo_needs_tty`, `sudo_failed`, `step_failed` (with the step and its
    /// exit code), `run_interrupted`, `version_mismatch` (with the version found), `core_not_found`,
    /// `download_failed`, `file_unreadable`, `rdp_*` and the RDP link's codes.
    Failed { code: String, step: Option<usize>, detail: Option<String>, version: Option<String> },
    /// The person cancelled (the run, or the sudo question).
    Cancelled { step: Option<usize> },
}

impl Outcome {
    pub fn failed(code: &str, step: Option<usize>, detail: Option<String>) -> Outcome {
        Outcome::Failed { code: code.into(), step, detail, version: None }
    }

    pub fn code(&self) -> &str {
        match self {
            Outcome::Installed { .. } => "installed",
            Outcome::Failed { code, .. } => code,
            Outcome::Cancelled { .. } => "cancelled",
        }
    }
}

/// Where a run reports to: the page's events (`core_install`), or a test's list.
pub trait Sink: Send + Sync {
    /// A step changed: `running`, `done`, `failed`, `skipped`.
    fn step(&self, id: usize, state: &str, rc: Option<i32>);
    /// A line of a step's output (`0`: output outside any step, such as `ssh`'s own messages).
    fn output(&self, id: usize, line: &str);
    /// sudo asks for the account's password: the person's answer, or `None` when they cancelled.
    fn ask_sudo(&self) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>>;
}

/// What a run needs.
pub struct Spec<'a> {
    pub program: &'a OsStr,
    pub target: &'a SshTarget,
    /// The askpass variables of a login that may ask the person; `None`: `BatchMode`.
    pub env: Option<BTreeMap<String, String>>,
    pub steps: &'a [Step],
    pub root: Root,
    /// The file the computer receives (the routes from the window).
    pub file: Option<PathBuf>,
    pub version: &'a str,
}

/// The line with the password replaced, if it ever carried it (it should not: sudo reads it without echo, and no
/// command gets it; this is the second guard).
fn scrub(line: &str, password: Option<&Secret>) -> String {
    let mut l: String = line.chars().take(LINE_MAX).collect();
    if let Some(p) = password.map(Secret::expose).filter(|p| p.len() >= 3) {
        l = l.replace(p, HIDDEN);
    }
    l
}

#[derive(Default)]
struct State {
    user: bool,
    root: bool,
    current: Option<usize>,
    ended: BTreeMap<usize, i32>,
    verify: Vec<String>,
    stderr: Vec<u8>,
    /// Why the window ended the run itself.
    stop: Option<&'static str>,
}

/// sudo's own refusals, read from its messages (the script sets `LC_ALL=C`).
fn sudo_refusal(said: &str) -> Option<&'static str> {
    let l = said.to_ascii_lowercase();
    if l.contains("incorrect password") || l.contains("sorry, try again") {
        Some("sudo_password_wrong")
    } else if l.contains("not in the sudoers") || l.contains("not allowed to execute") || l.contains("may not run sudo") {
        Some("sudo_not_allowed")
    } else if l.contains("must have a tty") || l.contains("a terminal is required") {
        Some("sudo_needs_tty")
    } else {
        None
    }
}

/// Runs the steps of `spec` over one SSH login until they end, fail, or `cancel` turns true.
pub async fn run(spec: Spec<'_>, sink: Arc<dyn Sink>, mut cancel: watch::Receiver<bool>) -> Outcome {
    let markers = Markers::new();
    let remote = spec.steps.iter().filter(|s| matches!(s.place, Place::Remote | Place::RemoteRoot)).cloned().collect::<Vec<_>>();
    let script = compose(&markers, &remote, spec.root);
    let mut c = Command::new(spec.program);
    c.args(spec.target.args(spec.env.is_none(), &wrap(&script))).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    if let Some(env) = &spec.env {
        c.envs(env);
    }
    let mut child = match c.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::failed("ssh_failed", None, Some(format!("ssh could not be started: {e}"))),
    };
    let stdin: Arc<tokio::sync::Mutex<Option<ChildStdin>>> = Arc::new(tokio::sync::Mutex::new(child.stdin.take()));
    let (stdout, stderr) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let state = Arc::new(Mutex::new(State::default()));
    let password: Arc<Mutex<Option<Secret>>> = Arc::default();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let kinds: BTreeMap<usize, &'static str> = spec.steps.iter().map(|s| (s.id, s.kind)).collect();

    // Standard output: the markers and the steps' output.
    let out_task = {
        let (state, sink, stdin, password, markers, file) = (state.clone(), sink.clone(), stdin.clone(), password.clone(), markers.clone(), spec.file.clone());
        let kinds = kinds.clone();
        let stop_tx = stop_tx.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match r.read_until(b'\n', &mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                let line = String::from_utf8_lossy(&buf);
                let line = line.trim_end_matches(['\n', '\r']);
                match markers.parse(line) {
                    Some(Marker::User) => lock(&state).user = true,
                    Some(Marker::Root) => lock(&state).root = true,
                    Some(Marker::Begin(n)) => {
                        lock(&state).current = Some(n);
                        sink.step(n, "running", None);
                    }
                    Some(Marker::Skipped(n)) => sink.step(n, "skipped", None),
                    Some(Marker::End(n, rc)) => {
                        let mut s = lock(&state);
                        s.ended.insert(n, rc);
                        s.current = None;
                        drop(s);
                        sink.step(n, if rc == 0 { "done" } else { "failed" }, Some(rc));
                    }
                    Some(Marker::Receive) => {
                        // The computer waits for the file: write it, then end the input.
                        let (stdin, file, sink, state, stop_tx) = (stdin.clone(), file.clone(), sink.clone(), state.clone(), stop_tx.clone());
                        tokio::spawn(async move {
                            let mut guard = stdin.lock().await;
                            let sent = async {
                                let path = file.ok_or("no file to send")?;
                                let mut f = tokio::fs::File::open(&path).await.map_err(|_| "the file could not be read")?;
                                let w = guard.as_mut().ok_or("the session's input is closed")?;
                                tokio::io::copy(&mut f, w).await.map_err(|_| "the file could not be sent")?;
                                w.flush().await.map_err(|_| "the file could not be sent")?;
                                Ok::<(), &str>(())
                            }
                            .await;
                            *guard = None;
                            if let Err(e) = sent {
                                let current = lock(&state).current.unwrap_or(0);
                                sink.output(current, e);
                                lock(&state).stop = Some("file_unreadable");
                                let _ = stop_tx.send(true);
                            }
                        });
                    }
                    None => {
                        let current = lock(&state).current;
                        let l = scrub(line, lock(&password).as_ref());
                        if let Some(n) = current {
                            if kinds.get(&n) == Some(&"verify") {
                                lock(&state).verify.push(l.clone());
                            }
                        }
                        sink.output(current.unwrap_or(0), &l);
                    }
                }
            }
        })
    };

    // Error output: sudo's prompt (no line end) and `ssh`'s and sudo's messages.
    let err_task = {
        let (state, sink, stdin, password, prompt, stop_tx) = (state.clone(), sink.clone(), stdin.clone(), password.clone(), markers.sudo_prompt(), stop_tx.clone());
        tokio::spawn(async move {
            let mut r = stderr;
            let mut pending: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut prompts = 0u32;
            loop {
                let n = match r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                pending.extend_from_slice(&chunk[..n]);
                loop {
                    if let Some(at) = find(&pending, prompt.as_bytes()) {
                        let before: Vec<u8> = pending.drain(..at + prompt.len()).take(at).collect();
                        emit_lines(&before, &state, &*sink, &password, true);
                        prompts += 1;
                        if prompts > 1 {
                            // sudo asks again: the password was wrong. The window does not try it again.
                            lock(&state).stop = Some("sudo_password_wrong");
                            let _ = stop_tx.send(true);
                            break;
                        }
                        match sink.ask_sudo().await {
                            Some(p) => {
                                let mut guard = stdin.lock().await;
                                if let Some(w) = guard.as_mut() {
                                    // A `Secret` too, so the copy with the line end is zeroed when it goes.
                                    let line = Secret::new(format!("{}\n", p.expose()));
                                    let _ = w.write_all(line.expose().as_bytes()).await;
                                    let _ = w.flush().await;
                                }
                                *lock(&password) = Some(p);
                            }
                            None => {
                                lock(&state).stop = Some("cancelled");
                                let _ = stop_tx.send(true);
                            }
                        }
                        continue;
                    }
                    // Whole lines go on; a partial line waits (it may be the start of the prompt).
                    match pending.iter().rposition(|b| *b == b'\n') {
                        Some(end) => {
                            let lines: Vec<u8> = pending.drain(..=end).collect();
                            emit_lines(&lines, &state, &*sink, &password, true);
                        }
                        None => {}
                    }
                    break;
                }
            }
            emit_lines(&pending, &state, &*sink, &password, true);
        })
    };

    let mut cancelled = false;
    let mut killed = false;
    let status = tokio::select! {
        s = child.wait() => s.ok(),
        _ = async { while cancel.changed().await.is_ok() { if *cancel.borrow() { return; } } std::future::pending::<()>().await } => {
            cancelled = true;
            killed = true;
            let _ = child.kill().await;
            None
        }
        _ = async { while stop_rx.changed().await.is_ok() { if *stop_rx.borrow() { return; } } std::future::pending::<()>().await } => {
            killed = true;
            let _ = child.kill().await;
            None
        }
    };
    let (mut out_task, mut err_task) = (out_task, err_task);
    // The rest of the output; after a kill only briefly (a process `ssh` started may still hold the pipes).
    let drain = if killed { Duration::from_millis(500) } else { Duration::from_secs(5) };
    let _ = tokio::time::timeout(drain, &mut out_task).await;
    let _ = tokio::time::timeout(drain, &mut err_task).await;
    // A question still open (the run ended while sudo waited) is withdrawn with its task.
    out_task.abort();
    err_task.abort();
    drop(stdin.lock().await.take());
    let s = lock(&state);
    let said = String::from_utf8_lossy(&s.stderr).into_owned();
    let last = said.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(|l| scrub(&marker_free_line(l), lock(&password).as_ref()));
    if cancelled || s.stop == Some("cancelled") {
        return Outcome::Cancelled { step: s.current };
    }
    if let Some(code) = s.stop {
        return Outcome::failed(code, s.current, None);
    }
    if !s.user {
        let code = match diagnose(&said, status) {
            Some(e) if e.code() == "remote_core_missing" => "remote_shell_unsupported".to_string(),
            Some(e) => e.code().to_string(),
            None => "ssh_failed".to_string(),
        };
        return Outcome::failed(&code, None, last);
    }
    if remote.iter().any(|st| st.place == Place::RemoteRoot) && !s.root {
        return Outcome::failed(sudo_refusal(&said).unwrap_or("sudo_failed"), None, last);
    }
    if let Some((n, rc)) = s.ended.iter().find(|(_, rc)| **rc != 0) {
        return Outcome::failed("step_failed", Some(*n), Some(format!("exit code {rc}")));
    }
    if let Some(n) = s.current {
        return Outcome::failed("run_interrupted", Some(n), last);
    }
    let reports = s.verify.iter().rev().find_map(|l| l.trim().strip_prefix("partnerit-core ")).map(str::to_string);
    let package = s.verify.iter().rev().find_map(|l| l.trim().strip_prefix("package ")).map(str::to_string);
    match (package, reports) {
        (_, None) => Outcome::failed("core_not_found", None, last),
        (Some(v), Some(r)) if v == spec.version => Outcome::Installed { version: v, core_reports: Some(r) },
        (v, r) => Outcome::Failed { code: "version_mismatch".into(), step: None, detail: r.map(|r| format!("partnerit-core {r}")), version: v },
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Passes the lines of `bytes` on as the current step's output and keeps the end of the error output.
fn emit_lines(bytes: &[u8], state: &Mutex<State>, sink: &dyn Sink, password: &Mutex<Option<Secret>>, keep: bool) {
    if bytes.is_empty() {
        return;
    }
    if keep {
        let mut s = lock(state);
        s.stderr.extend_from_slice(bytes);
        if s.stderr.len() > STDERR_KEEP {
            let cut = s.stderr.len() - STDERR_KEEP;
            s.stderr.drain(..cut);
        }
    }
    let current = lock(state).current.unwrap_or(0);
    for l in String::from_utf8_lossy(bytes).lines() {
        if !l.trim().is_empty() {
            sink.output(current, &scrub(l, lock(password).as_ref()));
        }
    }
}

/// The view of an outcome for the page and the log.
pub fn outcome_value(o: &Outcome) -> Value {
    serde_json::to_value(o).unwrap_or_else(|_| json!({ "state": "failed", "code": "internal" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_never_carries_the_password() {
        let p = Secret::new("fake-sudo-pw-0001");
        assert_eq!(scrub("echo fake-sudo-pw-0001 here", Some(&p)), "echo ******** here");
        assert_eq!(scrub("plain", None), "plain");
        assert_eq!(scrub("a b", Some(&Secret::new("a"))), "a b", "a one-letter password would hide letters, not a secret");
    }

    #[test]
    fn sudo_s_refusals_have_their_codes() {
        assert_eq!(sudo_refusal("Sorry, try again.\nsudo: 1 incorrect password attempt"), Some("sudo_password_wrong"));
        assert_eq!(sudo_refusal("op is not in the sudoers file.  This incident will be reported."), Some("sudo_not_allowed"));
        assert_eq!(sudo_refusal("sudo: sorry, you must have a tty to run sudo"), Some("sudo_needs_tty"));
        assert_eq!(sudo_refusal("anything else"), None);
    }
}
