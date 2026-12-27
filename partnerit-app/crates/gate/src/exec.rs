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
/// repository names ([`crate::git`]). A program is looked for only in the absolute entries of `PATH` ([`absolute_path`]), which
/// are all that the child gets of it.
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
        let path = absolute_path(self.env.iter().rev().find(|(k, _)| is_path(k)).map(|(_, v)| v.clone()).or_else(|| std::env::var_os("PATH")).as_deref());
        let file = find_program(program, &path).ok_or_else(|| ExecError::Failed(format!("{program}: not found in an absolute directory of PATH")))?;
        let mut cmd = tokio::process::Command::new(file);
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
            .env("PATH", std::env::join_paths(&path).map_err(|e| ExecError::Failed(format!("PATH: {e}")))?)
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

/// The name of `PATH`; Windows compares the names of variables without case (`Path`).
fn is_path(key: &std::ffi::OsStr) -> bool {
    if cfg!(windows) { key.eq_ignore_ascii_case("PATH") } else { key == "PATH" }
}

/// The absolute directories of a `PATH`. A relative or an empty entry (`.`, `./node_modules/.bin`, `::`) means the directory of the
/// measured command: there the measurement would start a program of the project before the person has decided. Without any, those
/// that a Unix system looks in when there is no `PATH`; an empty `PATH` would mean the current directory again.
fn absolute_path(path: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = path.map(|p| std::env::split_paths(p).filter(|d| d.is_absolute()).collect()).unwrap_or_default();
    if dirs.is_empty() && cfg!(unix) { ["/usr/bin", "/bin"].map(PathBuf::from).to_vec() } else { dirs }
}

/// The file of `program`; one that is given with its path is taken as it is. Looked up here and not left to the system: Windows would
/// also look beside the application and in the `PATH` of the application itself.
fn find_program(program: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if program.contains('/') || cfg!(windows) && program.contains(['\\', ':']) {
        return Some(program.into());
    }
    // As the standard library does: a name without an extension is an `.exe`.
    let name = if cfg!(windows) && Path::new(program).extension().is_none() { format!("{program}.exe") } else { program.to_string() };
    dirs.iter().map(|d| d.join(&name)).find(|f| is_program(f))
}

#[cfg(unix)]
fn is_program(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    file.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(file: &Path) -> bool {
    file.is_file()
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

/// The search for a program, on every system.
#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn a_program_is_found_only_in_an_absolute_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, name) = (tmp.path().join("bin"), if cfg!(windows) { "kubectl.exe" } else { "kubectl" });
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join(name), "").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(bin.join(name), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([Path::new(""), Path::new("."), Path::new("node_modules/.bin"), &bin]).unwrap();
        let dirs = absolute_path(Some(&path));
        assert_eq!(dirs, std::slice::from_ref(&bin));
        assert_eq!(find_program("kubectl", &dirs), Some(bin.join(name)));
        assert_eq!(find_program("oc", &dirs), None);
        assert_eq!(find_program("./tool/kubectl", &dirs), Some("./tool/kubectl".into()), "a program with its path is no search");
        for none in [None, Some(""), Some(".")] {
            assert!(absolute_path(none.map(std::ffi::OsStr::new)).iter().all(|d| d.is_absolute()), "{none:?}");
        }
        #[cfg(windows)]
        assert!(absolute_path(Some(r"\tools;C:tools;tools".as_ref())).is_empty() && is_path("Path".as_ref()));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// With such a `PATH` the project's own `kubectl` or `git` would run before the person has decided (review of 2026-12-27, E4).
    #[tokio::test]
    async fn no_program_of_the_project_through_path() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, work) = (tmp.path().join("bin"), tmp.path().join("work"));
        let script = |dir: &Path, name: &str, text: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(name), format!("#!/bin/sh\n{text}\n")).unwrap();
            std::fs::set_permissions(dir.join(name), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        };
        for name in ["kubectl", "oc", "git", "bash"] {
            script(&work, name, "touch ran-project; echo project");
            script(&work.join("tools"), name, "touch ran-project; echo project");
        }
        script(&bin, "kubectl", "echo \"own $PATH\"");
        let (system, own) = (std::env::var("PATH").unwrap(), bin.display());
        for path in [format!(".:{own}:{system}"), format!(":{own}:{system}"), format!("tools:./tools:{own}::{system}:")] {
            let ex = LocalExecutor::new(&work).env("PATH", path);
            let out = ex.run(&cmd(&["kubectl", "get"], Some("."), 5000)).await.unwrap();
            let line = out.stdout.trim().strip_prefix("own ").expect("the person's own kubectl");
            assert!(line.split(':').all(|d| d.starts_with('/')), "the child's PATH: {line}");
            assert!(ex.run(&cmd(&["git", "--version"], None, 5000)).await.unwrap().stdout.starts_with("git version"));
        }
        // No other one is installed: nothing runs.
        let ex = LocalExecutor::new(&work).env("PATH", ".");
        assert!(matches!(ex.run(&cmd(&["kubectl", "get"], None, 5000)).await, Err(ExecError::Failed(_))));
        assert!(!work.join("ran-project").exists());
    }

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
