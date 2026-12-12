//! Shared helpers of the tests of the whole core: a core started in the test's process on a private directory, a
//! window key listed for it, a window's link to it.
#![allow(dead_code)]

use partnerit_core::login::LoginSettings;
use partnerit_core::{Program, Settings};
use partnerit_link::{connect, state_transport, HandshakeError, Options, Questions, Transport, Welcomed, WindowEnd, WindowHello, WindowKey, WindowKeyPair, WINDOW_TIME_LIMIT};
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

impl Core {
    /// A core on a fresh directory in `/tmp` (short enough for the socket's path), the test's own program directory as
    /// its helper directory.
    pub fn start(hooks: TestHooks) -> Core {
        Self::start_with(hooks, PathBuf::from("/nonexistent"))
    }

    pub fn start_with(hooks: TestHooks, helper_dir: PathBuf) -> Core {
        Self::start_in(tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap(), hooks, helper_dir, None)
    }

    /// A core in the server mode of `login`, on a fresh directory.
    pub fn start_server(login: LoginSettings) -> Core {
        Self::start_in(tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap(), Default::default(), PathBuf::from("/nonexistent"), Some(login))
    }

    /// A core on a fresh directory that accepts links over the given transports only.
    pub fn start_switched(switches: partnerit_core::config::Switches) -> Core {
        Self::start_full(tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap(), Default::default(), PathBuf::from("/nonexistent"), None, switches)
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
            resource_dir: None,
            env: vec![("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()), ("LANG".into(), "C.UTF-8".into()), ("TERM".into(), "xterm-256color".into())],
            hooks,
            login,
            switches,
            display: true,
        };
        // One start at a time: binding a socket sets the process-wide umask for a moment
        // (`partnerit_pty::socket::bind_private`), and a core starting on another test thread would then make its
        // runtime directories without the execute bit.
        static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let program = {
            let _one = STARTING.lock().unwrap_or_else(|p| p.into_inner());
            rt::block_on(Program::start(settings)).expect("the core starts")
        };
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
    let stream = tokio::net::UnixStream::connect(socket).await.expect("the socket answers");
    let (r, mut w) = stream.into_split();
    state_transport(&mut w, transport).await.unwrap();
    let hello = WindowHello { id: "window-test", key, resume: None, desktop, x11: None };
    connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default()).await
}

pub fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).unwrap()
}

/// `ui.call` of a command, its result as a value.
pub async fn call(window: &WindowEnd, command: &str, args: Value) -> Value {
    let r = window.call(command, &serde_json::value::to_raw_value(&args).unwrap()).await.unwrap_or_else(|e| panic!("{command}: {e:?}"));
    serde_json::from_str(r.get()).unwrap()
}
