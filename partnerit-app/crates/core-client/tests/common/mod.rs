//! Shared fixture: the bundled `partnerit-core` started by `Launcher` as a child of the test, on a socket in a private
//! temporary directory, with `EnvPolicy::private` (every `XDG_*` directory under that directory). Dropping the fixture
//! closes the core's parent pipe, so a panicking test leaves no core behind; `finish` stops it and checks the end.
#![allow(dead_code)]

use partnerit_core_client::{bundled_file_name, Client, ClientOptions, CoreProcess, EnvPolicy, Launcher, LauncherConfig, Output, Subscription};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// `partnerit-app/sidecars/bin/partnerit-core-<triple>`, made by `partnerit-app/sidecars/build-core.sh`.
pub fn exe_path() -> Option<PathBuf> {
    Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin").join(bundled_file_name()?))
}

/// `None` (with a message on stderr) when the bundled executable is not there: the test is skipped, loudly.
pub fn exe_or_skip(test: &str) -> Option<PathBuf> {
    match exe_path() {
        Some(p) if p.is_file() => Some(std::fs::canonicalize(p).unwrap()),
        p => {
            eprintln!("SKIPPED {test}: the bundled partnerit-core is not at {p:?}; run partnerit-app/sidecars/build-core.sh");
            None
        }
    }
}

/// A private directory with a short path (socket paths are limited to about 100 bytes).
pub fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("partnerit-t-").tempdir_in("/tmp").unwrap()
}

pub fn launcher(exe: PathBuf, dir: &std::path::Path, client: ClientOptions) -> Launcher {
    Launcher::new(LauncherConfig {
        exe,
        socket: dir.join("run/core.sock"),
        owner: format!("partnerit-test-owner-{}", std::process::id()),
        env: EnvPolicy::private(dir).unwrap(),
        client,
    })
    .unwrap()
}

pub struct Fx {
    pub launcher: Launcher,
    pub core: CoreProcess,
    pub exe: PathBuf,
    pub dir: tempfile::TempDir,
}

impl Fx {
    pub async fn new(test: &str) -> Option<Fx> {
        Fx::with_options(test, ClientOptions::default()).await
    }

    pub async fn with_options(test: &str, client: ClientOptions) -> Option<Fx> {
        let exe = exe_or_skip(test)?;
        let dir = private_dir();
        let launcher = launcher(exe.clone(), dir.path(), client);
        let core = launcher.start().await.expect("start the private core");
        Some(Fx { launcher, core, exe, dir })
    }

    pub async fn connect(&self) -> Client {
        self.core.connect().await.expect("connect to the private core")
    }

    /// Stops the core and asserts that it ended cleanly: exit code 0 within the grace time, socket removed.
    pub async fn finish(mut self) {
        let r = self.core.stop(Duration::from_secs(15)).await.expect("stop");
        assert!(!r.killed, "the core did not end within the grace time");
        assert!(r.status.is_some_and(|s| s.success()), "exit status {:?}", r.status);
        assert!(!r.socket_left, "socket left");
        assert!(!self.core.is_running());
    }
}

/// Collects output until `pred(buffer)` holds. Err on close, or timeout.
pub async fn read_until(sub: &mut Subscription, buf: &mut Vec<u8>, timeout: Duration, pred: impl Fn(&[u8]) -> bool) -> Result<(), String> {
    let end = Instant::now() + timeout;
    loop {
        if pred(buf) {
            return Ok(());
        }
        let left = end.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, sub.recv()).await {
            Err(_) => return Err(format!("timeout; tail: {:?}", String::from_utf8_lossy(&buf[buf.len().saturating_sub(200)..]))),
            Ok(None) => return Err("subscription ended".into()),
            Ok(Some(Output::Data(b))) | Ok(Some(Output::Repaint(b))) => buf.extend_from_slice(&b),
            Ok(Some(Output::Lagged)) => return Err("lagged".into()),
            Ok(Some(Output::Closed(r))) => return Err(format!("closed: {r:?}")),
        }
    }
}

pub fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// `MARK_` followed by a digit: the output, not the input echo (which has `MARK_$RANDOM`).
pub fn marker_out(b: &[u8]) -> bool {
    b.windows(6).any(|w| &w[..5] == b"MARK_" && w[5].is_ascii_digit())
}

/// The process exists and is not a zombie (Linux).
pub fn alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s.rfind(')').and_then(|i| s[i + 1..].split_whitespace().next()).is_some_and(|st| st != "Z" && st != "X"),
        Err(_) => false,
    }
}

/// Waits until `f` returns Some, polling.
pub async fn wait_for<T>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + timeout;
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if Instant::now() >= end {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
