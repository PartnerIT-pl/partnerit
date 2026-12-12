//! Shared helpers of the tests of the whole core: a core started in the test's process on a private directory, a
//! window key listed for it, a window's link to it.
#![allow(dead_code)]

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
        let dir = tempfile::Builder::new().prefix("pc-").tempdir_in("/tmp").unwrap();
        let data = dir.path().join("data");
        let settings = Settings {
            state_dir: dir.path().join("s"),
            data_dir: data.clone(),
            helper_dir,
            resource_dir: None,
            env: vec![("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()), ("LANG".into(), "C.UTF-8".into()), ("TERM".into(), "xterm-256color".into())],
            hooks,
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

    pub fn stop(mut self) {
        let socket = self.socket();
        self.program.take().unwrap().stop_blocking();
        assert!(!socket.exists(), "the socket is removed");
    }
}

/// A window's link to the core on `socket`, as the window makes it: the window states the local transport, then runs
/// its side of the handshake.
pub async fn link(socket: &Path, key: &WindowKeyPair) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let stream = tokio::net::UnixStream::connect(socket).await.expect("the socket answers");
    let (r, mut w) = stream.into_split();
    state_transport(&mut w, Transport::Local).await.unwrap();
    let hello = WindowHello { id: "window-test", key, resume: None, desktop: None, x11: None };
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
