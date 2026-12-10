//! Shared fixture: the bundled core started for the test as its child, on a socket in a temporary directory, and shells
//! in it whose `HOME` is that temporary directory too (the core copies the real `HOME`; without the override,
//! background jobs and shell history would land in the owner's home).
//!
//! Safety, as in `core-client`'s tests: the core is the bundled executable, started by `Launcher` with
//! `EnvPolicy::private`; `finish` stops it, and a panicking test drops the handle, which closes the core's parent pipe,
//! so the core ends its programs and exits by itself. Nothing here signals a process chosen by name.
#![allow(dead_code)]

use partnerit_core_client::{bundled_file_name, AttachOptions, Client, CoreProcess, EnvPolicy, Launcher, LauncherConfig, RunSpec};
use partnerit_term_proto::{SessionConfig, TermSession};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const COLS: u16 = 120;
pub const ROWS: u16 = 40;

/// `partnerit-app/sidecars/bin/partnerit-core-<triple>`, made by `partnerit-app/sidecars/build-core.sh`.
pub fn exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin").join(bundled_file_name().unwrap_or_default())
}

pub struct Fx {
    pub launcher: Launcher,
    pub core: CoreProcess,
    pub exe: PathBuf,
    pub dir: tempfile::TempDir,
    pub home: PathBuf,
    pub client: Option<Client>,
}

impl Fx {
    /// `None` (with a message on stderr) when the bundled executable is missing: the test is skipped, loudly.
    pub async fn new(test: &str) -> Option<Fx> {
        let p = exe_path();
        if !p.is_file() {
            eprintln!("SKIPPED {test}: the bundled partnerit-core is not at {}; run partnerit-app/sidecars/build-core.sh", p.display());
            return None;
        }
        let exe = std::fs::canonicalize(p).unwrap();
        // In /tmp: socket paths are limited to about 100 bytes.
        let dir = tempfile::Builder::new().prefix("partnerit-t-").tempdir_in("/tmp").unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let launcher = Launcher::new(LauncherConfig {
            exe: exe.clone(),
            socket: dir.path().join("run/core.sock"),
            owner: format!("partnerit-test-owner-{}", std::process::id()),
            env: EnvPolicy::private(dir.path()).unwrap(),
            client: Default::default(),
        })
        .unwrap();
        let core = launcher.start().await.expect("start the private core");
        let client = core.connect().await.expect("connect to the private core");
        Some(Fx { launcher, core, exe, dir, home, client: Some(client) })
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

    /// Stops the core and asserts that it ended cleanly and removed its socket.
    pub async fn finish(mut self) {
        drop(self.client.take());
        let r = self.core.stop(Duration::from_secs(15)).await.expect("stop the core");
        assert!(!r.killed, "the core did not end within the grace time");
        assert!(r.status.is_some_and(|s| s.success()), "exit status {:?}", r.status);
        assert!(!r.socket_left, "socket left");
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
