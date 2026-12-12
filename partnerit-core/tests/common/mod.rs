//! Shared fixture: the pseudo-terminal library (`partnerit-pty`) served in the test's own process, reached through an
//! `InProcessTransport` with the application's own client library, the way the program `partnerit-core` reaches it.
#![allow(dead_code)]

pub use partnerit_client as client;

use client::{Client, ClientOptions, InProcessTransport, Output, Subscription};
use partnerit_pty::server::Core as PtyCore;
use std::ffi::OsString;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A private directory with a short path.
pub fn private_dir() -> tempfile::TempDir {
    let d = tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// The environment programs see: nothing of the test's own, so a test cannot depend on the workstation.
fn environment(home: &std::path::Path) -> Vec<(OsString, OsString)> {
    [("PATH", "/usr/local/bin:/usr/bin:/bin"), ("HOME", home.to_str().unwrap()), ("LANG", "C.UTF-8"), ("SHELL", "/bin/sh")]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
}

pub struct Core {
    pub pty: Arc<PtyCore>,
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
    /// Needs a runtime: the library's heartbeat runs on it.
    pub fn start() -> Core {
        let dir = private_dir();
        let pty = PtyCore::with_environment(environment(dir.path()), dir.path().to_path_buf());
        Core { pty, dir, owner: format!("test-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)) }
    }

    /// The pid of the process that holds the terminals: this test's.
    pub fn pid(&self) -> u32 {
        std::process::id()
    }

    pub async fn connect(&self) -> Client {
        let pty = self.pty.clone();
        let transport = InProcessTransport::new(move |d| {
            tokio::spawn(pty.clone().serve_connection(d.read, d.write));
        });
        Client::connect(Arc::new(transport), self.owner.clone(), ClientOptions::default()).await.unwrap()
    }

    /// A raw byte stream to the library, for a client that speaks the framing itself.
    pub fn raw_connection(&self) -> tokio::io::DuplexStream {
        let (near, far) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(far);
        tokio::spawn(self.pty.clone().serve_connection(r, w));
        near
    }

    /// Shuts the core down and checks that none of `programs` (pids of terminals' programs, as sessions) is left behind.
    pub async fn finish(self, programs: &[u32]) {
        self.pty.shutdown().await;
        for p in programs {
            assert!(wait_until(Duration::from_secs(5), || session_members(*p).is_empty()), "processes of session {p} left: {:?}", session_members(*p));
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
