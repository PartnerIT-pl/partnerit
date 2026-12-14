//! Shared helpers of the tests of the whole core: a core started in the test's process on a private directory, a
//! window key listed for it, a window's link to it.
#![allow(dead_code)]

use partnerit_core::login::LoginSettings;
use partnerit_core::{Program, Settings};
use partnerit_link::{connect, state_transport, HandshakeError, Options, Questions, Resume, Transport, Welcomed, WindowEnd, WindowHello, WindowKey, WindowKeyPair, WINDOW_TIME_LIMIT};
use partnerit_services::rt;
use partnerit_services::services::TestHooks;
use serde_json::value::RawValue;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub struct Core {
    pub program: Option<Program>,
    pub data: PathBuf,
    pub dir: tempfile::TempDir,
}

/// A fresh directory for a core: in `/tmp` on Unix (short enough for the socket's path), in the system's temporary
/// directory on Windows, where the core listens on a named pipe.
fn fresh_dir() -> tempfile::TempDir {
    let b = tempfile::Builder::new().prefix("pc-").to_owned();
    #[cfg(unix)]
    return b.tempdir_in("/tmp").unwrap();
    #[cfg(windows)]
    return b.tempdir().unwrap();
}

impl Core {
    /// A core on a fresh directory ([`fresh_dir`]), the test's own program directory as its helper directory.
    pub fn start(hooks: TestHooks) -> Core {
        Self::start_with(hooks, PathBuf::from("/nonexistent"))
    }

    pub fn start_with(hooks: TestHooks, helper_dir: PathBuf) -> Core {
        Self::start_in(fresh_dir(), hooks, helper_dir, None)
    }

    /// A core in the server mode of `login`, on a fresh directory.
    pub fn start_server(login: LoginSettings) -> Core {
        Self::start_in(fresh_dir(), Default::default(), PathBuf::from("/nonexistent"), Some(login))
    }

    /// A core on a fresh directory that accepts links over the given transports only.
    pub fn start_switched(switches: partnerit_core::config::Switches) -> Core {
        Self::start_full(fresh_dir(), Default::default(), PathBuf::from("/nonexistent"), None, switches)
    }

    /// A core on `dir` (a directory an earlier core of the test used keeps its data).
    pub fn start_in(dir: tempfile::TempDir, hooks: TestHooks, helper_dir: PathBuf, login: Option<LoginSettings>) -> Core {
        Self::start_full(dir, hooks, helper_dir, login, Default::default())
    }

    fn start_full(dir: tempfile::TempDir, hooks: TestHooks, helper_dir: PathBuf, login: Option<LoginSettings>, switches: partnerit_core::config::Switches) -> Core {
        let data = dir.path().join("data");
        let settings = Settings {
            state_dir: dir.path().join("s"),
            data_dir: data.clone(),
            helper_dir,
            // The core's own program, built by cargo for the integration tests: in askpass mode it answers `ssh`.
            askpass_program: PathBuf::from(env!("CARGO_BIN_EXE_partnerit-core")),
            resource_dir: None,
            env: vec![("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()), ("LANG".into(), "C.UTF-8".into()), ("TERM".into(), "xterm-256color".into())],
            hooks,
            work_mode: partnerit_core::work_mode::WorkModeConfig::fixed(login.as_ref().map(|l| l.server.clone())),
            login,
            switches,
            wss_tls: Default::default(),
            display: true,
            web_local: false,
        };
        let program = rt::block_on(Program::start(settings)).expect("the core starts");
        Core { program: Some(program), data, dir }
    }

    pub fn program(&self) -> &Program {
        self.program.as_ref().unwrap()
    }

    pub fn socket(&self) -> PathBuf {
        self.program().socket().to_path_buf()
    }

    /// Lists `key` in `authorized_windows`.
    pub fn list(&self, key: &WindowKey) {
        std::fs::write(self.data.join(partnerit_core::authorized::FILE), format!("# the test's window\n{} test\n", key.to_text())).unwrap();
    }

    pub fn stop(self) {
        self.stop_keeping_dir();
    }

    /// Stops the core and hands back its directory, for a core that starts again on the same data.
    pub fn stop_keeping_dir(mut self) -> tempfile::TempDir {
        let socket = self.socket();
        self.program.take().unwrap().stop_blocking();
        assert!(!socket.exists(), "the socket is removed");
        self.dir
    }
}

/// A window's link to the core on `socket`, as the window makes it: the window states the local transport, then runs
/// its side of the handshake.
pub async fn link(socket: &Path, key: &WindowKeyPair) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    link_over(socket, key, Transport::Local).await
}

/// The same link over the transport the accepting side states (`partnerit-core stdio` states `ssh`).
pub async fn link_over(socket: &Path, key: &WindowKeyPair, transport: Transport) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    link_as(socket, key, transport, None).await
}

/// The same link with the hello's desktop values.
pub async fn link_as(socket: &Path, key: &WindowKeyPair, transport: Transport, desktop: Option<&RawValue>) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    link_resuming(socket, key, transport, desktop, None).await
}

/// An SSH link whose window forwards X11: the statement `partnerit-core stdio --x11` writes carries `x11` (the login's
/// `DISPLAY` and cookie file path; none when forwarding brought no display).
pub async fn link_ssh_x11(socket: &Path, key: &WindowKeyPair, x11: &[(String, String)]) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, mut w) = open_raw(socket).await;
    partnerit_link::state_ssh_with_x11(&mut w, x11).await.unwrap();
    let hello = WindowHello { id: "window-test", key, resume: None, desktop: None };
    connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default()).await
}

/// A raw connection to the core's link, split: its socket, on Windows its named pipe.
pub async fn open_raw(socket: &Path) -> (Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box<dyn tokio::io::AsyncWrite + Unpin + Send>) {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(socket).await.expect("the socket answers");
    #[cfg(windows)]
    let stream = partnerit_pipe::connect(socket.to_str().unwrap()).await.expect("the pipe answers").0;
    let (r, w) = tokio::io::split(stream);
    (Box::new(r), Box::new(w))
}

/// The same link asking to resume a window session.
pub async fn link_resuming(socket: &Path, key: &WindowKeyPair, transport: Transport, desktop: Option<&RawValue>, resume: Option<&Resume>) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, mut w) = open_raw(socket).await;
    state_transport(&mut w, transport).await.unwrap();
    let hello = WindowHello { id: "window-test", key, resume, desktop };
    connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default()).await
}

/// What a welcome gave to resume its session.
pub fn resume_of(welcomed: &Welcomed) -> Resume {
    Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token.clone() }
}

/// The kinds of the audit records in the log of a core in the standalone mode, in order.
pub fn kinds(data: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(data.join("standalone/audit")).unwrap().flatten() {
        if e.path().extension().is_some_and(|x| x == "jsonl") {
            for l in std::fs::read_to_string(e.path()).unwrap().lines() {
                let v: Value = serde_json::from_str(l).unwrap();
                out.push(v["kind"].as_str().unwrap_or("?").to_string());
            }
        }
    }
    out
}

/// The audit records of `kind` in the log of a core in the standalone mode.
pub fn records(data: &Path, kind: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(data.join("standalone/audit")).unwrap().flatten() {
        if e.path().extension().is_some_and(|x| x == "jsonl") {
            for l in std::fs::read_to_string(e.path()).unwrap().lines() {
                let v: Value = serde_json::from_str(l).unwrap();
                if v["kind"] == kind {
                    out.push(v);
                }
            }
        }
    }
    out
}

pub fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).unwrap()
}

/// `ui.call` of a command, its result as a value.
pub async fn call(window: &WindowEnd, command: &str, args: Value) -> Value {
    let r = window.call(command, &serde_json::value::to_raw_value(&args).unwrap()).await.unwrap_or_else(|e| panic!("{command}: {e:?}"));
    serde_json::from_str(r.get()).unwrap()
}
