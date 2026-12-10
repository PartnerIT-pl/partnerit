//! Shared fixture: the core as a child of the test, the way the application starts it: a socket in a private
//! temporary directory and a pipe as standard input whose write end the test holds. Driven with the application's
//! own client library.
#![allow(dead_code)]

pub use partnerit_client as client;

use client::{Client, ClientOptions, Output, Subscription, UnixTransport};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_partnerit-core"))
}

/// A private directory with a short path (socket paths are limited to about 100 bytes).
pub fn private_dir() -> tempfile::TempDir {
    let d = tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// The environment programs see: nothing of the test's own, so a test cannot depend on the workstation.
pub fn core_command(socket: &Path, home: &Path) -> Command {
    let mut c = Command::new(exe());
    c.arg("--socket")
        .arg(socket)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", home)
        .env("LANG", "C.UTF-8")
        .env("SHELL", "/bin/sh")
        .current_dir(home)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    c
}

pub struct Core {
    pub child: Option<Child>,
    /// The parent pipe: the core stops when this is dropped.
    pub stdin: Option<ChildStdin>,
    pub socket: PathBuf,
    pub dir: tempfile::TempDir,
    pub owner: String,
}

pub fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The process exists and is not a zombie.
pub fn alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s.rfind(')').and_then(|i| s[i + 1..].split_whitespace().next()).is_some_and(|st| st != "Z" && st != "X"),
        Err(_) => false,
    }
}

/// Every process whose session is `sid` (a terminal's program and everything it started).
pub fn session_members(sid: u32) -> Vec<u32> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let Some(rest) = stat.rfind(')').map(|i| stat[i + 1..].to_string()) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.get(3).and_then(|s| s.parse::<u32>().ok()) == Some(sid) && f[0] != "Z" {
            v.push(pid);
        }
    }
    v
}

impl Core {
    pub fn start() -> Core {
        let dir = private_dir();
        let socket = dir.path().join("core.sock");
        let mut child = core_command(&socket, dir.path()).stdin(Stdio::piped()).spawn().unwrap();
        let stdin = child.stdin.take();
        let mut core = Core {
            child: Some(child),
            stdin,
            socket,
            dir,
            owner: format!("test-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)),
        };
        let ok = wait_until(Duration::from_secs(10), || {
            core.socket.exists() || core.child.as_mut().unwrap().try_wait().unwrap().is_some()
        });
        assert!(ok && core.socket.exists(), "the core did not start listening");
        core
    }

    /// A core started by somebody else (a test's own parent process) listening on `socket`.
    pub fn attach_to(socket: &Path, dir: tempfile::TempDir) -> Core {
        assert!(wait_until(Duration::from_secs(10), || socket.exists()), "the core did not start listening");
        Core {
            child: None,
            stdin: None,
            socket: socket.to_path_buf(),
            dir,
            owner: format!("test-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)),
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    pub async fn connect(&self) -> Client {
        Client::connect(Arc::new(UnixTransport::new(&self.socket)), self.owner.clone(), ClientOptions::default()).await.unwrap()
    }

    /// Waits for the core to exit (at most `timeout`); its exit status.
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let end = Instant::now() + timeout;
        loop {
            if let Some(s) = child.try_wait().unwrap() {
                self.child = None;
                return Some(s);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Closes the parent pipe and checks that the core exits cleanly, removes its socket and leaves none of
    /// `programs` (pids of terminals' programs, as sessions) behind.
    pub fn finish(mut self, programs: &[u32]) {
        self.stdin = None;
        let s = self.wait_exit(Duration::from_secs(15)).expect("the core did not exit after its parent pipe closed");
        assert!(s.success(), "the core's exit status: {s:?}");
        assert!(!self.socket.exists(), "the socket was left behind");
        for p in programs {
            assert!(wait_until(Duration::from_secs(5), || session_members(*p).is_empty()), "processes of session {p} left: {:?}", session_members(*p));
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // A test failed before `finish`: close the parent pipe and wait; kill only the core this test started.
        self.stdin = None;
        if let Some(c) = self.child.as_mut() {
            let end = Instant::now() + Duration::from_secs(10);
            while c.try_wait().ok().flatten().is_none() {
                if Instant::now() >= end {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

pub fn contains(h: &[u8], n: &[u8]) -> bool {
    n.is_empty() || h.windows(n.len()).any(|w| w == n)
}

/// Collects output until `pred(buffer)` holds. Err on close or timeout.
pub async fn read_until(sub: &mut Subscription, buf: &mut Vec<u8>, timeout: Duration, pred: impl Fn(&[u8]) -> bool) -> Result<(), String> {
    let end = tokio::time::Instant::now() + timeout;
    loop {
        if pred(buf) {
            return Ok(());
        }
        match tokio::time::timeout_at(end, sub.recv()).await {
            Err(_) => return Err(format!("timeout; tail: {:?}", String::from_utf8_lossy(&buf[buf.len().saturating_sub(300)..]))),
            Ok(None) => return Err("subscription ended".into()),
            Ok(Some(Output::Data(b))) | Ok(Some(Output::Repaint(b))) => buf.extend_from_slice(&b),
            Ok(Some(Output::Lagged)) => return Err("lagged".into()),
            Ok(Some(Output::Closed(r))) => return Err(format!("closed: {r:?}")),
        }
    }
}

/// Polls `terminal.read` (the screen) until it contains `what`.
pub async fn screen_until(c: &Client, t: &str, what: &str, timeout: Duration) -> String {
    let end = Instant::now() + timeout;
    loop {
        let r = c.read(t, 0, client::HistoryPolicy::Refuse).await.unwrap();
        if r.text.contains(what) {
            return r.text;
        }
        assert!(Instant::now() < end, "{what:?} did not appear; screen:\n{}", r.text);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Polls `terminal.get` until the terminal has finished; its record.
pub async fn finished(c: &Client, t: &str) -> client::Terminal {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let r = c.get(t).await.unwrap();
        if !r.is_live() {
            return r;
        }
        assert!(Instant::now() < end, "{t} did not finish");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn rpc_kind(e: &client::Error) -> Option<String> {
    e.rpc_kind().map(str::to_string)
}
