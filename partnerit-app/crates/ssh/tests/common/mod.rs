//! Shared fixture of the SSH tests: the bundled core started privately for the test (as in `partnerit-term-proto`'s tests), the
//! test sshd container (`tests/sshd`, bound to 127.0.0.1, named `partnerit-test-sshd-...`, removed at the end), the
//! `partnerit-askpass` helper, and a scripted answerer in place of the window.
//!
//! The passwords are the container's visibly fake test values. `ssh` runs with `-F /dev/null` and a private
//! known-hosts file: it reads the account's real `~/.ssh` whatever `$HOME` says.
#![allow(dead_code)]

use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_core_client::{bundled_file_name, Client, CoreProcess, EnvPolicy, Launcher, LauncherConfig};
use partnerit_ssh::askpass::{AskpassConfig, AskpassService, PromptAnswer, PromptFuture, PromptKind, PromptRequest, PromptResponder, Secret};
use partnerit_ssh::audit::AskpassAudit;
use partnerit_ssh::{SshManager, SshSettings};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const USER_PASSWORD: &str = "fake-ssh-password-0001";
pub const ROOT_PASSWORD: &str = "fake-root-password-0002";
pub const WRONG_PASSWORD: &str = "fake-wrong-password-0003";
pub const IMAGE: &str = "partnerit-test-sshd:local";
pub const CONTAINER_HOSTNAME: &str = "partnerit-sshd-test";
/// The image and host name of the login and `su` cases (`tests/sshd-auth`).
pub const AUTH_IMAGE: &str = "partnerit-test-sshd-auth:local";
pub const AUTH_HOSTNAME: &str = "partnerit-sshd-auth";

static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// Builds `partnerit-askpass` (cheap when fresh) and returns its path.
pub fn helper() -> PathBuf {
    static H: OnceLock<PathBuf> = OnceLock::new();
    H.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let st = Command::new(cargo).args(["build", "-q", "-p", "partnerit-askpass"]).current_dir(app_dir()).status().expect("cargo build partnerit-askpass");
        assert!(st.success(), "building partnerit-askpass failed");
        let target = std::env::var("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|_| app_dir().join("target"));
        let p = target.join("debug/partnerit-askpass");
        assert!(p.is_file(), "{} missing", p.display());
        p
    })
    .clone()
}

// ---- the sshd container

pub struct Sshd {
    pub name: String,
    pub port: u16,
}

fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("docker").args(args).stdin(Stdio::null()).output()
}

impl Sshd {
    /// `None` (loudly) when Docker is not available. Builds the image when missing.
    pub fn start(test: &str) -> Option<Sshd> {
        Self::start_with(test, None, &[])
    }

    /// A container whose sshd has host keys of its own (the image's keys are shared by every container of it), on
    /// the given host port when one is given (the same address, another machine).
    pub fn start_fresh_keys(test: &str, port: Option<u16>) -> Option<Sshd> {
        Self::start_with(test, port, &["sh", "-c", "rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; exec /usr/sbin/sshd -D -e"])
    }

    fn start_with(test: &str, host_port: Option<u16>, command: &[&str]) -> Option<Sshd> {
        Self::start_image(test, IMAGE, "tests/sshd", CONTAINER_HOSTNAME, host_port, &[], command)
    }

    /// The container of the login and `su` cases (`tests/sshd-auth`, image [`AUTH_IMAGE`]): host keys of its own,
    /// `env` passed to its entrypoint (`PARTNERIT_AUTHORIZED_KEY`).
    pub fn start_auth(test: &str, env: &[(&str, &str)]) -> Option<Sshd> {
        Self::start_image(test, AUTH_IMAGE, "tests/sshd-auth", AUTH_HOSTNAME, None, env, &[])
    }

    fn start_image(test: &str, image: &str, context: &str, hostname: &str, host_port: Option<u16>, env: &[(&str, &str)], command: &[&str]) -> Option<Sshd> {
        if docker(&["version", "--format", "{{.Server.Version}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("SKIPPED {test}: docker is not available");
            return None;
        }
        if !docker(&["image", "inspect", image]).unwrap().status.success() {
            let dir = app_dir().join(context);
            let o = docker(&["build", "-q", "-t", image, dir.to_str().unwrap()]).unwrap();
            assert!(o.status.success(), "docker build: {}", String::from_utf8_lossy(&o.stderr));
        }
        let name = format!("partnerit-test-sshd-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
        assert!(name.starts_with("partnerit-"));
        let publish = match host_port {
            Some(p) => format!("127.0.0.1:{p}:22"),
            None => "127.0.0.1::22".to_string(),
        };
        let env: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut args = vec!["run", "--rm", "-d", "--name", &name, "--hostname", hostname, "-p", &publish];
        for e in &env {
            args.extend(["-e", e.as_str()]);
        }
        args.push(image);
        args.extend(command);
        let o = docker(&args).unwrap();
        assert!(o.status.success(), "docker run: {}", String::from_utf8_lossy(&o.stderr));
        let o = docker(&["port", &name, "22/tcp"]).unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let port: u16 = out.lines().find(|l| l.starts_with("127.0.0.1:")).and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("published port");
        let s = Sshd { name, port };
        // Wait for the banner.
        for _ in 0..100 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                use std::io::Read;
                c.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut b = [0u8; 4];
                if c.read_exact(&mut b).is_ok() && &b == b"SSH-" {
                    return Some(s);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("sshd in {} did not answer", s.name);
    }

    /// Runs a command in the container as root (reading the true state, not through the tested path).
    pub fn exec(&self, cmd: &str) -> String {
        let o = docker(&["exec", &self.name, "sh", "-c", cmd]).unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        // `--rm`: stopping removes it.
        let _ = docker(&["stop", "-t", "1", &self.name]);
    }
}

// ---- the scripted answerer

/// Answers by a script: per question kind, the answers in order; no answer left = cancel. Records the kinds asked (never
/// the answers).
#[derive(Default)]
pub struct Script {
    answers: Mutex<BTreeMap<&'static str, VecDeque<Answer>>>,
    pub asked: Mutex<Vec<(PromptKind, String)>>,
    pub dismissed: Mutex<Vec<u64>>,
}

#[derive(Clone)]
pub enum Answer {
    Text(&'static str),
    Yes,
    No,
    Cancel,
    /// Never answers (the window stays open).
    Hang,
    /// Text typed after a pause (the human is slow).
    Late(Duration, &'static str),
}

impl Script {
    pub fn new() -> Arc<Script> {
        Arc::new(Script::default())
    }

    pub fn push(&self, kind: PromptKind, a: Answer) {
        self.answers.lock().unwrap().entry(kind.as_str()).or_default().push_back(a);
    }

    pub fn kinds(&self) -> Vec<PromptKind> {
        self.asked.lock().unwrap().iter().map(|(k, _)| *k).collect()
    }
}

impl PromptResponder for Script {
    fn ask(&self, req: PromptRequest) -> PromptFuture {
        self.asked.lock().unwrap().push((req.kind, req.text.clone()));
        let a = self.answers.lock().unwrap().get_mut(req.kind.as_str()).and_then(|q| q.pop_front()).unwrap_or(Answer::Cancel);
        Box::pin(async move {
            match a {
                Answer::Text(t) => PromptAnswer::Text(Secret::new(t)),
                Answer::Yes => PromptAnswer::Yes,
                Answer::No => PromptAnswer::No,
                Answer::Cancel => PromptAnswer::Cancel,
                Answer::Hang => std::future::pending().await,
                Answer::Late(d, t) => {
                    tokio::time::sleep(d).await;
                    PromptAnswer::Text(Secret::new(t))
                }
            }
        })
    }

    fn dismissed(&self, id: u64) {
        self.dismissed.lock().unwrap().push(id);
    }
}

// ---- the core and the manager

/// `partnerit-app/sidecars/bin/partnerit-core-<triple>`, made by `partnerit-app/sidecars/build-core.sh`.
pub fn core_exe() -> PathBuf {
    app_dir().join("sidecars/bin").join(bundled_file_name().unwrap_or_default())
}

pub struct Fx {
    pub launcher: Launcher,
    /// The core, a child of the test: dropping it (a panicking test) closes its parent pipe and it ends by itself.
    pub core: CoreProcess,
    pub exe: PathBuf,
    pub dir: tempfile::TempDir,
    pub client: Option<Client>,
    pub askpass: Option<Arc<AskpassService>>,
    pub mgr: Option<Arc<SshManager>>,
    pub audit_path: PathBuf,
    /// The writer of the audit log (for services that share it, such as the approvals service).
    pub audit: Arc<Writer>,
    pub script: Arc<Script>,
}

impl Fx {
    pub async fn new(test: &str, script: Arc<Script>, tweak: impl FnOnce(&mut SshSettings)) -> Option<Fx> {
        let p = core_exe();
        if !p.is_file() {
            eprintln!("SKIPPED {test}: the bundled partnerit-core is not at {}; run partnerit-app/sidecars/build-core.sh", p.display());
            return None;
        }
        let exe = std::fs::canonicalize(p).unwrap();
        // In /tmp: socket paths are limited to about 100 bytes.
        let dir = tempfile::Builder::new().prefix("partnerit-test-").tempdir_in("/tmp").unwrap();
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
        let audit_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(
            Writer::open(&audit_path, WriterConfig { device_id: "partnerit-test-device".into() }, Arc::new(partnerit_mcp::PassThroughRedactor), Arc::new(SystemClock)).unwrap(),
        );
        let askpass = AskpassService::start(
            AskpassConfig { dir: dir.path().join("ap"), helper: helper(), ask_timeout: Duration::from_secs(30) },
            script.clone(),
            Arc::new(AskpassAudit::new(audit.clone(), Some("partnerit-test-user".into()))),
        )
        .unwrap();
        let mut settings = test_settings(&home);
        tweak(&mut settings);
        let mgr = SshManager::new(client.clone(), askpass.clone(), audit.clone(), settings);
        Some(Fx { launcher, core, exe, dir, client: Some(client), askpass: Some(askpass), mgr: Some(mgr), audit_path, audit, script })
    }

    pub fn mgr(&self) -> &Arc<SshManager> {
        self.mgr.as_ref().unwrap()
    }

    pub fn client(&self) -> Client {
        self.client.clone().unwrap()
    }

    pub fn audit_text(&self) -> String {
        std::fs::read_to_string(&self.audit_path).unwrap_or_default()
    }

    /// Records of the audit log of the given kind (custom records carry it in `event.kind`, typed ones in `event.type`).
    pub fn audit_records(&self, kind: &str) -> Vec<serde_json::Value> {
        self.audit_text()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|r| {
                let s = r.to_string();
                s.contains(&format!("\"{kind}\""))
            })
            .collect()
    }

    pub async fn terminals(&self) -> usize {
        self.client().list_owned(true).await.unwrap().len()
    }

    /// Ends every session, stops the core and asserts that nothing is left; checks no test password reached the
    /// audit log.
    pub async fn finish(mut self) {
        self.mgr().end_all("test finished").await;
        assert_eq!(self.terminals().await, 0, "terminals left");
        let audit = self.audit_text();
        for pw in [USER_PASSWORD, ROOT_PASSWORD, WRONG_PASSWORD] {
            assert!(!audit.contains(pw), "a test password reached the audit log");
        }
        drop(self.mgr.take());
        let ap = self.askpass.take().unwrap();
        assert_eq!(ap.launches(), 0, "askpass launches left");
        drop(ap);
        drop(self.client.take());
        self.stop_core().await;
    }
}

impl Fx {
    /// [`Fx::finish`] with the checks of the login cases: besides no terminal, no launch and no core process, the
    /// askpass socket is removed, no process of this test is left (an `ssh` or `partnerit-askpass` whose command line or
    /// environment names the test's state directory), and none of `secrets` is in any file of the state directory
    /// (audit log, the core's logs and state, `known_hosts`).
    pub async fn finish_checked(mut self, secrets: &[&str]) {
        self.mgr().end_all("test finished").await;
        assert_eq!(self.terminals().await, 0, "terminals left");
        drop(self.mgr.take());
        let ap = self.askpass.take().unwrap();
        assert_eq!(ap.launches(), 0, "askpass launches left");
        let socket = ap.socket_path().to_path_buf();
        drop(ap);
        assert!(!socket.exists(), "the askpass socket was left at {}", socket.display());
        drop(self.client.take());
        self.stop_core().await;
        let dir = self.dir.path().to_path_buf();
        let mut left = Vec::new();
        for _ in 0..50 {
            left = processes_naming(&dir);
            if left.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(left.is_empty(), "processes of this test left: {left:?}");
        let mut all = [USER_PASSWORD, ROOT_PASSWORD, WRONG_PASSWORD].to_vec();
        all.extend(secrets);
        let files = files_under(&dir);
        // The scan must see the state: the audit log is among the files and the same search finds a known value in it.
        let audit = dir.join("audit.jsonl");
        assert!(files.contains(&audit), "the audit log is not among the scanned files: {files:?}");
        let control = std::fs::read(&audit).unwrap();
        assert!(control.windows(b"partnerit-test-device".len()).any(|w| w == b"partnerit-test-device"), "the scan's positive control failed");
        if std::env::var_os("PARTNERIT_TEST_LIST_SCANNED").is_some() {
            eprintln!("scanned for secrets: {:?}", files.iter().map(|f| f.strip_prefix(&dir).unwrap().display().to_string()).collect::<Vec<_>>());
        }
        for f in files {
            let bytes = std::fs::read(&f).unwrap_or_default();
            for s in &all {
                assert!(!bytes.windows(s.len()).any(|w| w == s.as_bytes()), "a test secret is in {}", f.display());
            }
        }
    }
}

/// Regular files under `dir`, recursively (symbolic links are not followed).
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                todo.push(e.path());
            } else if t.is_file() {
                out.push(e.path());
            }
        }
    }
    out
}

/// Processes of this user whose command line or environment contains `dir` (pid, command name). Only processes of
/// this test name its private state directory: its `ssh` (`UserKnownHostsFile=<dir>/home/...`), its `partnerit-askpass`
/// (`PARTNERIT_ASKPASS_SOCK=<dir>/ap/...`) and its core.
pub fn processes_naming(dir: &Path) -> Vec<(u32, String)> {
    let needle = dir.to_string_lossy().into_owned();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() {
            continue;
        }
        let p = e.path();
        let hit = ["cmdline", "environ"].iter().any(|f| {
            std::fs::read(p.join(f)).map(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes())).unwrap_or(false)
        });
        if hit {
            let comm = std::fs::read_to_string(p.join("comm")).unwrap_or_default().trim().to_string();
            out.push((pid, comm));
        }
    }
    out
}

impl Fx {
    /// Stops the core and asserts that it ended cleanly and removed its socket.
    async fn stop_core(&mut self) {
        let r = self.core.stop(Duration::from_secs(15)).await.expect("stop the core");
        assert!(!r.killed, "the core did not end within the grace time");
        assert!(r.status.is_some_and(|s| s.success()), "exit status {:?}", r.status);
        assert!(!r.socket_left, "socket left");
    }
}

/// Settings of the tests: no user configuration, a private known-hosts file, password authentication only, short
/// timeouts.
pub fn test_settings(home: &Path) -> SshSettings {
    let mut s = SshSettings::from_environment();
    s.env = BTreeMap::new();
    s.env.insert("HOME".into(), home.to_string_lossy().into_owned());
    s.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    s.env.insert("LANG".into(), "C.UTF-8".into());
    s.env.insert("TERM".into(), "xterm-256color".into());
    let kh = home.join("known_hosts");
    s.extra_args = [
        "-F",
        "/dev/null",
        "-o",
        &format!("UserKnownHostsFile={}", kh.display()),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "StrictHostKeyChecking=ask",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "NumberOfPasswordPrompts=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    s.connect_wait = Duration::from_secs(30);
    s.term.default_timeout = Duration::from_secs(20);
    s.term.poll = Duration::from_millis(300);
    s.user_id = Some("partnerit-test-user".into());
    s
}

pub fn conv(n: u32) -> partnerit_identity::ConversationId {
    partnerit_identity::ConversationId::native(&format!("partnerit-test-conversation-{n}")).unwrap()
}

/// Asserts `r` is an error of `kind`, returns it.
pub fn err_of(r: Result<serde_json::Value, partnerit_ssh::Fail>, kind: &str) -> partnerit_ssh::Fail {
    match r {
        Ok(v) => panic!("expected error {kind}, got {v}"),
        Err(f) => {
            assert_eq!(f.kind, kind, "{}", f.message);
            f
        }
    }
}
