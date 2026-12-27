//! How a measurement runs: the executor interface, the local executor and the adapter that sends a
//! POSIX measurement through a remote session as one visible line.
//!
//! The crate knows nothing about SSH, RDP or terminals. A caller implements
//! [`PosixExecutor`] (or only [`SessionLineRunner`], wrapped in [`RemotePosixExecutor`]) and
//! [`PowerShellExecutor`] for its sessions; [`LocalExecutor`] runs on this machine.

use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::git::{without_filters, FILTER_QUERY, GIT_ENV, GIT_OPTIONS, GIT_REFUSED, UNREADABLE_CONFIG};
use crate::limits::{GIT_SHORT_TIMEOUT, REMOTE_INNER_LIMIT_SECS, REMOTE_LINE_TIMEOUT, RESOLVE_DIR_TIMEOUT};
use crate::remote::{parse_remote_output, remote_line, CD_SCRIPT};
use crate::report::Unavailable;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Run `argv` (no shell around it) in `dir`, read-only, within `timeout`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosixCommand {
    pub argv: Vec<String>,
    /// The directory as the command line says it (`None`: the session's current directory). May be
    /// relative, `~` or start with `~/`; the executor resolves it.
    pub dir: Option<String>,
    pub timeout: Duration,
}

/// The result of a measurement command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    /// `host:directory` where a remote command ran.
    pub server: Option<String>,
    /// The directory does not exist (nothing ran).
    pub no_dir: bool,
    /// Set when the time limit ended the command: after how many seconds.
    pub timed_out_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    /// The measurement cannot run in this session now.
    Unavailable(Unavailable),
    /// It could not run: the session refused the line, the program could not start, …
    Failed(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Unavailable(u) => f.write_str(u.en()),
            ExecError::Failed(s) => f.write_str(s),
        }
    }
}

/// Runs POSIX measurement commands, locally or in a remote session.
pub trait PosixExecutor: Send + Sync {
    fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>>;
}

/// The state of a remote desktop session as the PowerShell measurement needs it (`rdpInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopState {
    /// The host shown with the sections (the original: `host (session name)`).
    pub server: Option<String>,
    /// A person has control (pause): nothing is sent to the worker.
    pub paused: bool,
    /// The PowerShell worker is running.
    pub worker: bool,
}

/// Runs the PowerShell measurement script in a remote desktop session's worker.
pub trait PowerShellExecutor: Send + Sync {
    /// The session's state; `Err` when there is no session or its state cannot be read.
    fn state(&self) -> BoxFuture<'_, Result<DesktopState, Unavailable>>;
    /// Run `script` in the worker within `timeout`; `stdout` is what the worker printed.
    fn run<'a>(&'a self, script: &'a str, timeout: Duration) -> BoxFuture<'a, Result<ExecOutput, ExecError>>;
}

/// Types one line into a remote shell session and returns what it printed.
pub trait SessionLineRunner: Send + Sync {
    /// `Ok(output)` when the line ran (whatever its exit status), `Err(error text)` when the
    /// session refused it (lease held by another conversation, session busy, guard).
    fn run_line<'a>(&'a self, line: &'a str, timeout: Duration) -> BoxFuture<'a, Result<String, String>>;
}

/// A [`PosixExecutor`] for a remote session: each command becomes [`remote_line`], typed with
/// [`REMOTE_LINE_TIMEOUT`] (the original's `tmux.sh run -t 25`); the command's own time limit is
/// replaced by the runner's 18 s, as in the original.
pub struct RemotePosixExecutor<R> {
    runner: R,
}

impl<R: SessionLineRunner> RemotePosixExecutor<R> {
    pub fn new(runner: R) -> Self {
        RemotePosixExecutor { runner }
    }
}

impl<R: SessionLineRunner> PosixExecutor for RemotePosixExecutor<R> {
    fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        Box::pin(async move {
            let line = remote_line(cmd.dir.as_deref().unwrap_or(""), &cmd.argv);
            let parsed = match self.runner.run_line(&line, REMOTE_LINE_TIMEOUT).await {
                Ok(out) => parse_remote_output(&out, ""),
                Err(e) => parse_remote_output("", &e),
            };
            let out = parsed.map_err(|r| ExecError::Failed(format!("session: {}", r.reason)))?;
            Ok(ExecOutput {
                exit_code: out.exit_code,
                stdout: out.stdout,
                stderr: out.stderr,
                server: Some(out.server),
                no_dir: out.no_dir,
                timed_out_after_secs: out.timed_out.then_some(REMOTE_INNER_LIMIT_SECS),
            })
        })
    }
}

/// How much of each output stream a local measurement keeps.
pub const OUTPUT_CAP: usize = 1024 * 1024;

/// Runs measurement commands on this machine, relative to a base directory (the agent's working
/// directory). Each command runs without a shell around it, with `stdin` from `/dev/null`, pagers
/// set to `cat`, `LC_ALL=C` and the variables of [`crate::git`], in its own process group that is killed when the command
/// ends or its time limit passes, and with each output stream capped at [`OUTPUT_CAP`]. `git` starts no program that the
/// repository names ([`crate::git`]).
#[derive(Debug, Clone)]
pub struct LocalExecutor {
    base: PathBuf,
    env: Vec<(OsString, OsString)>,
    output_cap: usize,
}

impl LocalExecutor {
    pub fn new(base: impl Into<PathBuf>) -> Self {
        LocalExecutor { base: base.into(), env: Vec::new(), output_cap: OUTPUT_CAP }
    }

    /// An environment variable for every command (for example `HOME` or `PATH` in tests).
    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn output_cap(mut self, cap: usize) -> Self {
        self.output_cap = cap;
        self
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    /// `resolveDir`: the physical path of `dir` relative to the base, or `None` (also for `-`).
    async fn resolve_dir(&self, dir: &str) -> Option<PathBuf> {
        if dir == "-" {
            return None;
        }
        let argv = ["bash", "-c", CD_SCRIPT, "partnerit-gate", dir].map(String::from);
        let out = self.spawn(&argv, &self.base, RESOLVE_DIR_TIMEOUT, OUTPUT_CAP).await.ok()?;
        let path = out.stdout.trim();
        (out.exit_code == 0 && !path.is_empty()).then(|| PathBuf::from(path))
    }

    async fn spawn(&self, argv: &[String], dir: &Path, timeout: Duration, cap: usize) -> Result<ExecOutput, ExecError> {
        let Some((program, args)) = argv.split_first() else {
            return Err(ExecError::Failed("empty command".into()));
        };
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("PAGER", "cat")
            .env("GIT_PAGER", "cat")
            .env("SYSTEMD_PAGER", "")
            .envs(GIT_ENV)
            // Untranslated messages: `git clean -n` is read by its `Would remove` lines.
            .env("LC_ALL", "C")
            .envs(kubectl_env(program).iter().copied())
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .kill_on_drop(true);
        if is_kubectl(program) {
            // A plugin that signs in gets no page to open, and no variable of the application.
            let own = std::env::vars_os().map(|(k, _)| k).filter(|k| k.to_string_lossy().starts_with("PARTNERIT_"));
            for name in ["DISPLAY", "WAYLAND_DISPLAY"].map(OsString::from).into_iter().chain(own) {
                cmd.env_remove(name);
            }
        }
        #[cfg(unix)]
        cmd.process_group(0);
        // Windows: never a console window of its own (CREATE_NO_WINDOW), whatever console the caller has.
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd.spawn().map_err(|e| ExecError::Failed(format!("{program}: {e}")))?;
        let pgid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let wait = async {
            let status = tokio::time::timeout(timeout, child.wait()).await;
            // Kill the whole group in both cases, so nothing the command started stays behind.
            #[cfg(unix)]
            kill_group(pgid);
            // Windows has no process group to signal (job-8vg.26): only the command itself is killed when it runs
            // too long, and a process it started may stay behind. Killing the tree by pid after the command ended
            // could hit a reused pid, so it is not done.
            #[cfg(not(unix))]
            {
                let _ = pgid;
                if status.is_err() {
                    let _ = child.start_kill();
                }
            }
            match status {
                Ok(s) => (s, false),
                Err(_) => (child.wait().await, true),
            }
        };
        let ((status, timed_out), out, err) = tokio::join!(wait, read_capped(stdout, cap), read_capped(stderr, cap));
        let status = status.map_err(|e| ExecError::Failed(format!("{program}: {e}")))?;
        Ok(ExecOutput {
            exit_code: exit_code(status),
            stdout: out,
            stderr: err,
            server: None,
            no_dir: false,
            timed_out_after_secs: timed_out.then_some(timeout.as_secs()),
        })
    }
}

/// Whether a program is a client of the cluster ([`crate::kube`]).
fn is_kubectl(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or_default().to_ascii_lowercase();
    matches!(name.strip_suffix(".exe").unwrap_or(&name), "kubectl" | "oc")
}

/// No preferences file, which could add options, and no browser.
fn kubectl_env(program: &str) -> &'static [(&'static str, &'static str)] {
    if is_kubectl(program) { &[("KUBERC", "off"), ("BROWSER", "false")] } else { &[] }
}

impl PosixExecutor for LocalExecutor {
    fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        Box::pin(async move {
            let dir = match &cmd.dir {
                None => self.base.clone(),
                Some(d) => match self.resolve_dir(d).await {
                    Some(p) => p,
                    None => return Ok(ExecOutput { exit_code: 97, no_dir: true, stderr: format!("no such directory: {d}"), ..ExecOutput::default() }),
                },
            };
            if cmd.argv.first().is_none_or(|program| program != "git") {
                return self.spawn(&cmd.argv, &dir, cmd.timeout, self.output_cap).await;
            }
            let git = |args: Vec<String>| std::iter::once("git".to_string()).chain(args).collect::<Vec<_>>();
            let listed = self.spawn(&git(FILTER_QUERY.map(String::from).to_vec()), &dir, GIT_SHORT_TIMEOUT, OUTPUT_CAP).await?;
            let off = match without_filters(listed.exit_code, &listed.stdout) {
                // A list that was cut off may lack a name.
                Ok(_) if listed.stdout.len() >= OUTPUT_CAP => Err(UNREADABLE_CONFIG),
                off => off,
            };
            match off {
                Ok(off) => {
                    let args = GIT_OPTIONS.map(String::from).into_iter().chain(off).chain(cmd.argv[1..].iter().cloned()).collect();
                    self.spawn(&git(args), &dir, cmd.timeout, self.output_cap).await
                }
                Err(why) => Ok(ExecOutput { exit_code: GIT_REFUSED, stderr: why.into(), ..ExecOutput::default() }),
            }
        })
    }
}

#[cfg(unix)]
fn kill_group(pgid: Option<u32>) {
    if let Some(pid) = pgid.and_then(|p| i32::try_from(p).ok()) {
        if pid > 0 {
            // SAFETY: kill(2) with a negative pid signals the process group the child leads; the
            // call has no memory effects. ESRCH (the group is already gone) is ignored.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(unix)]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Windows always has an exit code; there are no signals.
#[cfg(not(unix))]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

/// Reads a stream to its end, keeping at most `cap` bytes (the rest is read and dropped, so the
/// writer never blocks on a full pipe).
async fn read_capped<S: AsyncRead + Unpin>(stream: Option<S>, cap: usize) -> String {
    let Some(mut s) = stream else {
        return String::new();
    };
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn cmd(argv: &[&str], dir: Option<&str>, ms: u64) -> PosixCommand {
        PosixCommand { argv: argv.iter().map(|s| s.to_string()).collect(), dir: dir.map(String::from), timeout: Duration::from_millis(ms) }
    }

    #[tokio::test]
    async fn local_runs_resolves_and_limits() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        let ex = LocalExecutor::new(tmp.path()).output_cap(5);
        let out = ex.run(&cmd(&["bash", "-c", "pwd -P; echo err >&2; exit 3"], Some("sub"), 5000)).await.unwrap();
        assert_eq!(out.exit_code, 3);
        assert_eq!(out.stdout, tmp.path().canonicalize().unwrap().join("sub").display().to_string()[..5].to_string());
        assert_eq!(out.stderr, "err\n");
        let missing = ex.run(&cmd(&["true"], Some("nope"), 5000)).await.unwrap();
        assert!(missing.no_dir);
        assert!(ex.run(&cmd(&["true"], Some("-"), 5000)).await.unwrap().no_dir);
        assert!(matches!(ex.run(&cmd(&["/nonexistent/program"], None, 5000)).await, Err(ExecError::Failed(_))));
    }

    #[tokio::test]
    async fn local_timeout_kills_the_group() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("pid");
        let ex = LocalExecutor::new(tmp.path());
        let script = format!("sleep 30 & echo $! > {}; wait", marker.display());
        let started = std::time::Instant::now();
        let out = ex.run(&cmd(&["bash", "-c", &script], None, 300)).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(out.timed_out_after_secs, Some(0));
        let pid: i32 = std::fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
        // The background `sleep` was in the group and is gone (kill 0 probes for existence).
        // SAFETY: probing a pid with signal 0 has no effect on it.
        // A killed process may stay a zombie for a moment until its new parent reaps it.
        let mut alive = true;
        for _ in 0..50 {
            alive = unsafe { libc::kill(pid, 0) } == 0;
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!alive, "the background process survived the time limit");
    }
}
