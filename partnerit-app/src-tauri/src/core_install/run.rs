//! One run of an installation over SSH (`core_install`): one login, the composed script (`script.rs`), its output
//! streamed per step, the sudo password written only at sudo's own prompt, the file written only when the computer
//! asked for it.

use super::plan::{Place, Step};
use super::probe::SshTarget;
use super::script::{compose, marker_free_line, wrap, Marker, Markers, Programs, Received, Root};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::watch;

/// How much of `ssh`'s error output is kept for the diagnosis.
const STDERR_KEEP: usize = 8192;
/// The longest output line passed on.
const LINE_MAX: usize = 4096;
/// The longest line that is waited for: the other computer decides when a line ends, and the window keeps the line until
/// then. What a longer line still says is not shown.
const LINE_WAIT_MAX: usize = 64 * 1024;
/// The line that stands for the rest of such a line.
const LINE_CUT: &str = "[PartnerIT] the computer sent a line longer than 64 KiB; the rest of it is not shown";
/// How many lines of the check after the installation are kept (it prints six): the last ones.
const VERIFY_LINES: usize = 200;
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
    /// said; up to v0.2.2 every release's binaries say `0.1.0`). `path`: the core a link runs (what the link's own
    /// search finds), the one installed.
    Installed { version: String, core_reports: Option<String>, path: Option<String> },
    /// `code`: `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable`, `remote_shell_unsupported`, `ssh_failed`,
    /// `sudo_unexpected` (sudo's prompt came although the plan has no step that sudo runs: nobody was asked and nothing was sent),
    /// `root_program_untrusted` (no `sudo`, `su` or `script` the login account cannot change: `detail` says why; nothing
    /// was asked or sent), `sudo_password_wrong`, `sudo_not_allowed`, `sudo_needs_tty`, `sudo_failed`, `su_password_wrong`, `su_failed`,
    /// `step_failed` (with the step and its exit code), `run_interrupted`, `version_mismatch` (with the version
    /// found), `core_not_found`, `core_shadowed` (installed, but a link would run another core: `detail` names it,
    /// `version` is the installed one), `download_failed`, `file_unreadable`, `windows_elevation_needs_consent`,
    /// `windows_not_administrator`, `windows_uac_declined` (the person answered No or closed the UAC prompt),
    /// `windows_uac_timeout` (nobody answered it in time; a later Yes installs nothing), `windows_uac_unavailable`
    /// (Windows did not start the elevated job), `rdp_*` and the RDP link's codes.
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
    /// The computer asks for a password to become root: `kind` `sudo` (the logged-in account's own password) or `su`
    /// (root's). The person's answer, or `None` when they cancelled.
    fn ask_root(&self, kind: &'static str) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>>;
    /// A Windows run's RDP connection, while it is open (`None` once it closes), so the person can be shown the
    /// session (the UAC prompt of `elevated_uac`).
    fn session(&self, _session: Option<Arc<partnerit_rdp::Session>>) {}
    /// The UAC prompt of step `id` (`elevated_uac`): `waiting` (the prompt is up in the session, the person answers
    /// it), `accepted`, `declined` (No, or the prompt closed), `timed_out`, `failed` (Windows did not start the job).
    fn uac(&self, _id: usize, _state: &'static str) {}
}

/// What a run needs.
pub struct Spec<'a> {
    pub program: &'a OsStr,
    pub target: &'a SshTarget,
    /// The askpass variables of a login that may ask the person; `None`: `BatchMode`.
    pub env: Option<BTreeMap<String, String>>,
    pub steps: &'a [Step],
    pub root: Root,
    /// Where `sudo`, `su` and `script` are taken from.
    pub programs: &'a Programs,
    /// The file the computer receives (the routes from the window).
    pub file: Option<PathBuf>,
    /// The name the steps give it on the computer; the person's own file may have another one.
    pub file_name: Option<&'a str>,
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

/// The unfinished line of a stream, at most [`LINE_WAIT_MAX`] bytes of it.
#[derive(Default)]
struct Pending {
    bytes: Vec<u8>,
    /// The line was longer: its rest is dropped up to its end.
    cut: bool,
}

impl Pending {
    /// Takes what arrived and hands every line that is complete, or too long, to `line` (the bytes, and whether the line
    /// is cut there).
    fn take(&mut self, mut chunk: &[u8], mut line: impl FnMut(&[u8], bool)) {
        while let Some(end) = chunk.iter().position(|b| *b == b'\n') {
            let (this, rest) = chunk.split_at(end + 1);
            chunk = rest;
            if !std::mem::take(&mut self.cut) {
                self.bytes.extend_from_slice(this);
                line(&self.bytes, false);
            }
            self.bytes.clear();
        }
        if !self.cut {
            self.bytes.extend_from_slice(chunk);
            if self.bytes.len() > LINE_WAIT_MAX {
                line(&self.bytes, true);
                self.bytes = Vec::new();
                self.cut = true;
            }
        }
    }
}

#[derive(Default)]
struct State {
    user: bool,
    /// The `su` marker came: `su`'s prompt may follow.
    su: bool,
    /// The window answered `su` (once only).
    su_answered: bool,
    /// What the terminal said between the `su` and the `root` markers (why `su` refused), bounded.
    su_said: String,
    root: bool,
    /// Why no program that gets a password is trusted.
    untrusted: Option<String>,
    current: Option<usize>,
    ended: BTreeMap<usize, i32>,
    verify: Vec<String>,
    stderr: Vec<u8>,
    /// Why the window ended the run itself.
    stop: Option<&'static str>,
}

/// What `su` prints when root's password was wrong (util-linux, shadow; the script sets `LC_ALL=C`).
fn su_refusal(said: &str) -> &'static str {
    let l = said.to_ascii_lowercase();
    if l.contains("authentication failure") || l.contains("incorrect password") || l.contains("sorry") {
        "su_password_wrong"
    } else {
        "su_failed"
    }
}

/// Where `su`'s prompt ends in `pending` (`Password:`, `password for root:`, with LC_ALL=C), or `None`.
fn su_prompt_end(pending: &[u8]) -> Option<usize> {
    let text = pending.to_ascii_lowercase();
    // Only the last, unfinished line: a prompt has no line end yet.
    let start = text.iter().rposition(|b| *b == b'\n').map(|i| i + 1).unwrap_or(0);
    let at = find(&text[start..], b"password")? + start;
    let colon = text[at..].iter().position(|b| *b == b':')? + at;
    let mut end = colon + 1;
    while text.get(end) == Some(&b' ') {
        end += 1;
    }
    (end == text.len()).then_some(end)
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

/// Whether the plan runs a step through sudo, so that its prompt may come. The computer knows the prompt's text from the script,
/// so the text alone does not say that sudo asks.
fn asks_sudo(root: Root, steps: &[Step]) -> bool {
    matches!(root, Root::Sudo | Root::Auto) && steps.iter().any(|s| s.place == Place::RemoteRoot)
}

/// Runs the steps of `spec` over one SSH login until they end, fail, or `cancel` turns true.
pub async fn run(spec: Spec<'_>, sink: Arc<dyn Sink>, mut cancel: watch::Receiver<bool>) -> Outcome {
    let markers = Markers::new();
    let remote = spec.steps.iter().filter(|s| matches!(s.place, Place::Remote | Place::RemoteRoot)).cloned().collect::<Vec<_>>();
    // Under `su` the input stays open after the file (`su` reads root's password from it later), so the computer reads
    // the file by its size.
    let su = spec.root == Root::Su;
    let received = match (&spec.file, su) {
        (Some(f), true) => match tokio::fs::metadata(f).await {
            Ok(m) => Some(Received { name: spec.file_name.map_or_else(|| f.file_name().unwrap_or_default().to_string_lossy().into_owned(), str::to_string), size: m.len() }),
            Err(e) => return Outcome::failed("file_unreadable", None, Some(e.to_string())),
        },
        _ => None,
    };
    let script = compose(&markers, &remote, spec.root, received.as_ref(), spec.programs);
    let mut c = Command::new(spec.program);
    c.args(spec.target.args(spec.env.is_none(), &wrap(&script))).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    super::probe::no_console(&mut c);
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
            let handle = |buf: &[u8]| {
                let line = String::from_utf8_lossy(buf);
                let line = line.trim_end_matches(['\n', '\r']);
                match markers.parse(line) {
                    Some(Marker::User) => lock(&state).user = true,
                    Some(Marker::Su) => lock(&state).su = true,
                    Some(Marker::Root) => lock(&state).root = true,
                    Some(Marker::Untrusted(program, why)) => {
                        sink.output(0, &format!("{program}: {why}"));
                        lock(&state).untrusted = Some(why);
                    }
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
                            if !su || sent.is_err() {
                                *guard = None;
                            }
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
                                let mut s = lock(&state);
                                if s.verify.len() >= VERIFY_LINES {
                                    s.verify.remove(0);
                                }
                                s.verify.push(l.clone());
                            }
                        }
                        {
                            let mut s = lock(&state);
                            if s.su && !s.root && s.su_said.len() < 2000 {
                                s.su_said.push_str(&l);
                                s.su_said.push('\n');
                            }
                        }
                        sink.output(current.unwrap_or(0), &l);
                    }
                }
            };
            let mut r = stdout;
            let mut pending = Pending::default();
            let mut chunk = [0u8; 8192];
            loop {
                let n = match r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                pending.take(&chunk[..n], |line, cut| {
                    handle(line);
                    if cut {
                        sink.output(lock(&state).current.unwrap_or(0), LINE_CUT);
                    }
                });
                // `su`'s prompt has no line end: an unfinished line that asks for a password, between the `su` and the
                // `root` markers, answered once. A later prompt (in a package's output, or `su` asking again) gets
                // nothing.
                let asks = su && {
                    let s = lock(&state);
                    s.su && !s.root && !s.su_answered
                };
                if let Some(end) = asks.then(|| su_prompt_end(&pending.bytes)).flatten() {
                    pending.bytes.drain(..end);
                    lock(&state).su_answered = true;
                    match sink.ask_root("su").await {
                        Some(p) => {
                            let mut guard = stdin.lock().await;
                            if let Some(w) = guard.as_mut() {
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
                }
            }
            if !pending.bytes.is_empty() {
                handle(&pending.bytes);
            }
        })
    };

    // Error output: sudo's prompt (no line end) and `ssh`'s and sudo's messages.
    let sudo = asks_sudo(spec.root, spec.steps);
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
                        if !sudo {
                            lock(&state).stop = Some("sudo_unexpected");
                            let _ = stop_tx.send(true);
                            break;
                        }
                        prompts += 1;
                        if prompts > 1 {
                            // sudo asks again: the password was wrong. The window does not try it again.
                            lock(&state).stop = Some("sudo_password_wrong");
                            let _ = stop_tx.send(true);
                            break;
                        }
                        match sink.ask_root("sudo").await {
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
                        // Too long for sudo's prompt or a message of `ssh`: passed on (cut there), not kept.
                        None if pending.len() > LINE_WAIT_MAX => {
                            let lines = std::mem::take(&mut pending);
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
    if let Some(why) = &s.untrusted {
        return Outcome::failed("root_program_untrusted", None, Some(why.clone()));
    }
    // A failed step first: under `su` and in a per-user installation the receiving step runs before any root step.
    if let Some((n, rc)) = s.ended.iter().find(|(_, rc)| **rc != 0) {
        return Outcome::failed("step_failed", Some(*n), Some(format!("exit code {rc}")));
    }
    if remote.iter().any(|st| st.place == Place::RemoteRoot) && !s.root {
        if su {
            // `su` speaks on the terminal (standard output), not on the error output.
            let why = s.su_said.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(|l| marker_free_line(l)).or(last);
            return Outcome::failed(if s.su { su_refusal(&s.su_said) } else { "su_failed" }, None, why);
        }
        return Outcome::failed(sudo_refusal(&said).unwrap_or("sudo_failed"), None, last);
    }
    if let Some(n) = s.current {
        return Outcome::failed("run_interrupted", Some(n), last);
    }
    let said_in_verify = |key: &str| s.verify.iter().rev().find_map(|l| l.trim().strip_prefix(key)).map(str::to_string);
    let reports = said_in_verify("partnerit-core ");
    let package = said_in_verify("package ");
    let found = said_in_verify("found ").filter(|f| !f.is_empty());
    let same = said_in_verify("same ");
    match (package, reports) {
        (_, None) => Outcome::failed("core_not_found", None, last),
        // Installed, but the link's search finds another core first (a per-user core before the system's, or the
        // other way round): a link would run that one.
        (Some(v), Some(_)) if v == spec.version && same.as_deref() == Some("no") => Outcome::Failed { code: "core_shadowed".into(), step: None, detail: found, version: Some(v) },
        (Some(v), Some(r)) if v == spec.version => Outcome::Installed { version: v, core_reports: Some(r), path: found },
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

    /// A computer that writes sudo's prompt for a plan without a root step gets no question to the person and no password.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_sudo_prompt_is_answered_only_for_a_plan_that_uses_sudo() {
        use std::os::unix::fs::PermissionsExt;
        #[derive(Default)]
        struct Asked(Mutex<Vec<&'static str>>);
        impl Sink for Asked {
            fn step(&self, _: usize, _: &str, _: Option<i32>) {}
            fn output(&self, _: usize, _: &str) {}
            fn ask_root(&self, kind: &'static str) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>> {
                lock(&self.0).push(kind);
                Box::pin(async { None })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        // Stands for the login: it finds the prompt's text in the script it was given.
        let program = dir.path().join("ssh");
        std::fs::write(&program, "#!/bin/sh\nscript=$(printf '%s' \"$*\" | sed -n 's|.*printf %s \\([A-Za-z0-9+/=]*\\) .*|\\1|p' | base64 -d)\nmark=$(printf '%s' \"$script\" | grep -o '@@PIT-[0-9a-f]*' | head -n 1)\nprintf '%s-sudo:' \"$mark\" >&2\nexec sleep 20\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A process that another test forks meanwhile may still have the new file open for writing (ETXTBSY): wait until it runs.
        for _ in 0..200 {
            match std::process::Command::new(&program).stderr(std::process::Stdio::null()).spawn() {
                Ok(mut c) => {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy, "{e}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let target = SshTarget { host: "db01.example.test".into(), user: None, port: None, options: Vec::new() };
        let step = |place: Place| Step { id: 1, kind: "verify", place, condition: None, commands: vec!["true".into()] };
        let ways = [(Place::Remote, Root::Sudo, false), (Place::Remote, Root::Auto, false), (Place::RemoteRoot, Root::Direct, false), (Place::RemoteRoot, Root::Su, false), (Place::RemoteRoot, Root::Sudo, true), (Place::RemoteRoot, Root::Auto, true)];
        for (place, root, asks) in ways {
            let steps = [step(place)];
            assert_eq!(asks_sudo(root, &steps), asks, "{root:?}");
            let sink = Arc::new(Asked::default());
            let (_cancel, cancelled) = watch::channel(false);
            let programs = Programs::stand_ins(dir.path());
            let spec = Spec { program: program.as_os_str(), target: &target, env: None, steps: &steps, root, programs: &programs, file: None, file_name: None, version: "0.0.0" };
            let outcome = tokio::time::timeout(Duration::from_secs(15), run(spec, sink.clone(), cancelled)).await.expect("the run ends");
            assert_eq!(outcome.code(), if asks { "cancelled" } else { "sudo_unexpected" }, "{root:?}");
            assert_eq!(lock(&sink.0).len(), usize::from(asks), "{root:?}");
        }
    }

    #[test]
    fn a_line_without_an_end_is_not_kept_whole() {
        let mut p = Pending::default();
        let mut lines: Vec<(usize, bool)> = Vec::new();
        p.take(b"one\ntw", |l, cut| lines.push((l.len(), cut)));
        p.take(b"o\n", |l, cut| lines.push((l.len(), cut)));
        assert_eq!(lines, [(4, false), (4, false)]);
        for _ in 0..100 {
            p.take(&[b'x'; 8192], |l, cut| lines.push((l.len(), cut)));
            assert!(p.bytes.capacity() <= 2 * (LINE_WAIT_MAX + 8192), "{}", p.bytes.capacity());
        }
        assert_eq!(lines.len(), 3, "one line for the start of it");
        assert!(lines[2].0 > LINE_WAIT_MAX && lines[2].1);
        lines.clear();
        p.take(b"still the long line\nnext\nlast", |l, cut| lines.push((l.len(), cut)));
        assert_eq!(lines, [(5, false)]);
        assert_eq!(p.bytes, b"last");
    }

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
