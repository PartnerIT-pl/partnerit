//! Shared fixture: the pseudo-terminal library (`partnerit-pty`) served in the test's own process, and shells in it
//! whose `HOME` is a temporary directory (the core copies the real `HOME`; without the override, background jobs and
//! shell history would land in the owner's home).
//!
//! Safety, as in `core-client`'s tests: the core gets `EnvPolicy::private`; `finish` shuts it down, and a panicking test
//! drops the core, which ends its programs. Nothing here signals a process chosen by name.
#![allow(dead_code)]

use partnerit_core_client::{AttachOptions, Client, EnvPolicy, InProcessTransport, RunSpec};
use partnerit_pty::server::Core as PtyCore;
use partnerit_term_proto::{SessionConfig, TermSession};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const COLS: u16 = 120;
pub const ROWS: u16 = 40;

pub struct Fx {
    pub pty: Arc<PtyCore>,
    pub dir: tempfile::TempDir,
    pub home: PathBuf,
    pub client: Option<Client>,
}

impl Fx {
    pub async fn new() -> Fx {
        let dir = tempfile::Builder::new().prefix("partnerit-t-").tempdir_in("/tmp").unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = EnvPolicy::private(dir.path()).unwrap().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
        let pty = PtyCore::with_environment(env, "/".into());
        let serving = pty.clone();
        let transport = InProcessTransport::new(move |d| {
            tokio::spawn(serving.clone().serve_connection(d.read, d.write));
        });
        let client = Client::connect(Arc::new(transport), format!("partnerit-test-owner-{}", std::process::id()), Default::default())
            .await
            .expect("connect to the private core");
        Fx { pty, dir, home, client: Some(client) }
    }

    pub fn client(&self) -> Client {
        self.client.clone().unwrap()
    }

    /// The environment of a test shell: private `HOME`, a UTF-8 locale (readline mangles 8-bit input in the C
    /// locale), and the given prompt.
    pub fn shell_env(&self, ps1: Option<&str>) -> std::collections::BTreeMap<String, String> {
        let mut env = std::collections::BTreeMap::new();
        env.insert("HOME".into(), self.home.to_string_lossy().into_owned());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert("LC_ALL".into(), "C.UTF-8".into());
        env.insert("HISTFILE".into(), self.home.join(".hist").to_string_lossy().into_owned());
        if let Some(p) = ps1 {
            env.insert("PS1".into(), p.into());
        }
        env
    }

    /// Starts `argv` in a new terminal of the private core and opens a session on its attach.
    pub async fn session(&self, argv: &[&str], ps1: Option<&str>, cfg: SessionConfig) -> TermSession {
        self.session_sized(argv, ps1, cfg, COLS, ROWS).await
    }

    /// [`Fx::session`] with a given size.
    pub async fn session_sized(&self, argv: &[&str], ps1: Option<&str>, cfg: SessionConfig, cols: u16, rows: u16) -> TermSession {
        let mut spec = RunSpec::argv(argv.iter().copied());
        spec.env = self.shell_env(ps1);
        spec.cwd = Some(self.home.to_string_lossy().into_owned());
        spec.size = Some((cols, rows));
        let client = self.client();
        let t = client.run(spec).await.expect("terminal.run");
        let (att, sub) = client.attach(&t.address, AttachOptions::new(cols, rows)).await.expect("attach");
        let s = TermSession::open(client, att, sub, cols, rows, cfg).await.expect("open session");
        // Wait for the shell's first prompt.
        let ok = wait_for(Duration::from_secs(10), || (s.pane_state().state == partnerit_term_proto::PaneState::Free).then_some(())).await;
        assert!(ok.is_some(), "no prompt from {argv:?}: {:?}", s.pane_state());
        s
    }

    /// Shuts the core down: every program of its terminals ends.
    pub async fn finish(mut self) {
        drop(self.client.take());
        self.pty.shutdown().await;
        self.pty.flush(Duration::from_secs(5)).await;
    }
}

/// Polls `f` until it returns `Some`, at most `timeout`.
pub async fn wait_for<T>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let end = std::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if std::time::Instant::now() >= end {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A shell from the supported set if installed: absolute path, or `None`.
pub fn which(name: &str) -> Option<String> {
    for d in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let p = Path::new(d).join(name);
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

/// Short timeouts for tests; the poll of jobs fast.
pub fn test_config() -> SessionConfig {
    SessionConfig { default_timeout: Duration::from_secs(20), poll: Duration::from_millis(200), ..SessionConfig::default() }
}
