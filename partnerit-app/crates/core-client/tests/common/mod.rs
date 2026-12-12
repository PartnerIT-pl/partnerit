//! Shared fixture: the pseudo-terminal library (`partnerit-pty`) served in the test's own process, reached through an
//! `InProcessTransport` like the program `partnerit-core` reaches it, with `EnvPolicy::private` (every `XDG_*`
//! directory under a private temporary directory). `finish` ends the programs of the terminals.
#![allow(dead_code)]

use partnerit_core_client::{Client, ClientOptions, EnvPolicy, InProcessTransport, Output, Subscription};
use partnerit_pty::server::Core as PtyCore;
use std::ffi::OsString;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A private directory with a short path.
pub fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("partnerit-t-").tempdir_in("/tmp").unwrap()
}

pub struct Fx {
    pub pty: Arc<PtyCore>,
    pub client: ClientOptions,
    pub dir: tempfile::TempDir,
}

impl Fx {
    pub async fn new() -> Fx {
        Fx::with_options(ClientOptions::default()).await
    }

    pub async fn with_options(client: ClientOptions) -> Fx {
        let dir = private_dir();
        let env: Vec<(OsString, OsString)> = EnvPolicy::private(dir.path()).unwrap().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
        let pty = PtyCore::with_environment(env, "/".into());
        Fx { pty, client, dir }
    }

    pub async fn connect(&self) -> Client {
        let pty = self.pty.clone();
        let transport = InProcessTransport::new(move |d| {
            tokio::spawn(pty.clone().serve_connection(d.read, d.write));
        });
        Client::connect(Arc::new(transport), format!("partnerit-test-owner-{}", std::process::id()), self.client.clone())
            .await
            .expect("connect to the private core")
    }

    /// Ends every program of the terminals and waits for the queued output to be written.
    pub async fn finish(self) {
        self.pty.shutdown().await;
        self.pty.flush(Duration::from_secs(5)).await;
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
