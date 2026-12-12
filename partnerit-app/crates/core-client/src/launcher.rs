//! Starting the bundled `partnerit-core` as a child of this process, and ending it.
//!
//! The core is started as `partnerit-core --socket <path>` (on Windows `--pipe \\.\pipe\<random name>`) with a pipe as its
//! standard input (`partnerit-core/PROTOCOL.md`, section 1). This process holds the write end of the pipe and never writes to it. When this process ends for any
//! reason, SIGKILL and crashes included, the pipe closes and the core ends every program it started, removes its socket
//! and exits. The core keeps nothing on disk and adopts nothing from an earlier run, so a start never has anything of an
//! earlier run to clean up.
//!
//! This module trusts the executable path it is given: finding the executable is the caller's job. It refuses a path
//! that is not an absolute path to an existing file. The core is always started with an environment built from an
//! allow-list, never inherited whole, because the programs of its terminals inherit it.

use crate::client::{Client, ClientOptions};
use crate::error::{Error, Result};
#[cfg(windows)]
use crate::transport::NamedPipeTransport;
#[cfg(unix)]
use crate::transport::UnixTransport;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::{Child, ChildStdin, Command};

/// Variables copied from this process into the core's environment, which the programs of its terminals inherit
/// (each terminal adds its own on top). Everything else is dropped.
#[cfg(unix)]
const ALLOWED: &[&str] = &[
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "XDG_RUNTIME_DIR", "XDG_STATE_HOME",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS",
];

/// Windows: the variables Windows programs expect from a logon (PowerShell and many others fail without
/// `SystemRoot`). `PSModulePath` is left out on purpose: each PowerShell (5 and 7) builds its own, and one inherited
/// from the other version breaks module loading.
#[cfg(windows)]
const ALLOWED: &[&str] = &[
    "USERPROFILE", "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH",
    "HOME", "PATH", "PATHEXT", "SystemRoot", "SystemDrive", "windir", "ComSpec", "TEMP", "TMP", "APPDATA",
    "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
    "CommonProgramFiles(x86)", "CommonProgramW6432", "ALLUSERSPROFILE", "PUBLIC", "OS", "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "NUMBER_OF_PROCESSORS", "LANG", "LC_ALL", "TERM",
];

/// The command-line flag that names where the core listens.
#[cfg(unix)]
const ENDPOINT_FLAG: &str = "--socket";
#[cfg(windows)]
const ENDPOINT_FLAG: &str = "--pipe";

/// Longest socket path the core accepts (Linux allows 107 bytes, macOS 103).
const MAX_SOCKET_PATH: usize = 103;

/// How long [`Launcher::start`] waits for the core to listen.
const START_TIMEOUT: Duration = Duration::from_secs(10);

/// File name of the core's executable in `partnerit-app/sidecars/bin/`, where `partnerit-app/sidecars/build-core.sh`
/// puts it for the window build: `partnerit-core-<target triple>`, the name Tauri's `externalBin` expects. The tests
/// and the test driver start the core from there. `None` on a platform the application is not built for.
pub fn bundled_file_name() -> Option<String> {
    let triple = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else {
        return None;
    };
    Some(format!("partnerit-core-{triple}{}", if cfg!(windows) { ".exe" } else { "" }))
}

/// The environment the core is started with.
#[derive(Debug, Clone)]
pub struct EnvPolicy {
    vars: BTreeMap<String, String>,
}

impl EnvPolicy {
    /// Production: the allow-listed variables of this process, with the user's real `XDG_*` directories.
    pub fn user() -> EnvPolicy {
        let mut vars = BTreeMap::new();
        for k in ALLOWED {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    vars.insert((*k).to_string(), v);
                }
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        #[cfg(unix)]
        vars.entry("PATH".into()).or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".into());
        EnvPolicy { vars }
    }

    /// Development and tests: every `XDG_*` directory is private under `base` and the user's bus address is left out,
    /// so whatever the programs of the terminals write to those directories stays under `base`.
    #[cfg(unix)]
    pub fn private(base: &Path) -> Result<EnvPolicy> {
        use std::os::unix::fs::PermissionsExt;
        let mut vars = BTreeMap::new();
        for k in ["HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM"] {
            if let Ok(v) = std::env::var(k) {
                vars.insert(k.to_string(), v);
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        vars.entry("PATH".into()).or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".into());
        // The core takes its search path from the account's login shell unless the `path` setting names one: a test
        // core keeps the path its test gave it, whatever the workstation's profile says.
        let path = vars["PATH"].clone();
        vars.insert("PARTNERIT_CORE_PATH".into(), path);
        for (k, d) in [
            ("XDG_RUNTIME_DIR", "run"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
        ] {
            let p = base.join(d);
            std::fs::create_dir_all(&p)?;
            if k == "XDG_RUNTIME_DIR" {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
            }
            vars.insert(k.to_string(), p.to_string_lossy().into_owned());
        }
        Ok(EnvPolicy { vars })
    }

    /// Windows: the allow-listed variables, with the per-user data directories (`APPDATA`, `LOCALAPPDATA`), the
    /// temporary directory and the `XDG_*` directories (some ported tools read them) private under `base`. The
    /// directories need no mode: `base` is under the user's own temporary directory, which other users cannot enter.
    #[cfg(windows)]
    pub fn private(base: &Path) -> Result<EnvPolicy> {
        let mut vars = BTreeMap::new();
        for k in ALLOWED {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    vars.insert((*k).to_string(), v);
                }
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        for (k, d) in [
            ("APPDATA", "appdata"),
            ("LOCALAPPDATA", "localappdata"),
            ("TEMP", "temp"),
            ("TMP", "temp"),
            ("XDG_RUNTIME_DIR", "run"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
        ] {
            let p = base.join(d);
            std::fs::create_dir_all(&p)?;
            vars.insert(k.to_string(), p.to_string_lossy().into_owned());
        }
        Ok(EnvPolicy { vars })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Every variable the core gets.
    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }
}

#[derive(Debug, Clone)]
pub struct LauncherConfig {
    /// Absolute path of the `partnerit-core` executable.
    pub exe: PathBuf,
    /// Where the core listens: an absolute path of at most 103 bytes. Its directory is created with mode 0700 when it
    /// is missing; an existing directory must already be the user's own with mode 0700 (the core refuses anything
    /// else). One path per running core: a second core on the same path is refused.
    ///
    /// Windows: the core listens on a named pipe instead, with a new random name for every start (see
    /// [`Launcher::start`]); this path is checked the same way but not used.
    pub socket: PathBuf,
    /// Value of the `owner` label of this application's terminals.
    pub owner: String,
    pub env: EnvPolicy,
    pub client: ClientOptions,
}

/// A checked configuration from which cores are started.
#[derive(Debug, Clone)]
pub struct Launcher {
    cfg: LauncherConfig,
    exe: PathBuf,
}

impl Launcher {
    pub fn new(cfg: LauncherConfig) -> Result<Launcher> {
        if cfg.owner.is_empty() {
            return Err(Error::InvalidConfig("the owner label must not be empty".into()));
        }
        if !cfg.exe.is_absolute() || !cfg.exe.is_file() {
            return Err(Error::InvalidConfig(format!("{} is not an absolute path to an existing file", cfg.exe.display())));
        }
        if !cfg.socket.is_absolute() || cfg.socket.parent().is_none() {
            return Err(Error::InvalidConfig(format!("socket path {} is not an absolute path in a directory", cfg.socket.display())));
        }
        if cfg.socket.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(Error::InvalidConfig(format!("socket path {} is too long for a Unix socket", cfg.socket.display())));
        }
        let exe = std::fs::canonicalize(&cfg.exe)?;
        Ok(Launcher { exe, cfg })
    }

    pub fn socket_path(&self) -> &Path {
        &self.cfg.socket
    }

    /// The executable that is started (canonical path).
    pub fn exe(&self) -> &Path {
        &self.exe
    }

    /// The environment of the core: the allow-list. Nothing else.
    pub fn child_env(&self) -> &BTreeMap<String, String> {
        self.cfg.env.vars()
    }

    /// Where the next core listens: the configured socket path (its directory made private when missing); on Windows a
    /// new pipe name.
    #[cfg(unix)]
    fn endpoint(&self) -> Result<PathBuf> {
        let dir = self.cfg.socket.parent().expect("checked in new");
        if !dir.exists() {
            create_private_dir(dir)?;
        }
        Ok(self.cfg.socket.clone())
    }

    #[cfg(windows)]
    fn endpoint(&self) -> Result<PathBuf> {
        Ok(PathBuf::from(new_pipe_name()?))
    }

    /// Starts the core and waits until it listens. An exit before that (a refused socket, a bad command line) is an
    /// error with the core's exit status; the reason is on the core's standard error, which this process shares.
    pub async fn start(&self) -> Result<CoreProcess> {
        let endpoint = self.endpoint()?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg(ENDPOINT_FLAG)
            .arg(&endpoint)
            .env_clear()
            .envs(self.child_env())
            .current_dir("/")
            // The parent pipe: `Stdio::piped()` opens it close-on-exec (on Windows not inheritable), so no other child
            // inherits the write end.
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        // A console program started from the window would open a console window of its own.
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd.spawn().map_err(|e| Error::Launch(format!("{}: {e}", self.exe.display())))?;
        let stdin = child.stdin.take();
        let pid = child.id();
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                return Err(Error::Launch(format!("the core exited with {status} before it listened")));
            }
            match listening(&endpoint, pid) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    return Err(e);
                }
            }
            if Instant::now() >= deadline {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(Error::Timeout("waiting for the core socket"));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(CoreProcess {
            child,
            stdin,
            pid,
            endpoint,
            socket: self.cfg.socket.clone(),
            owner: self.cfg.owner.clone(),
            client: self.cfg.client.clone(),
            exited: None,
        })
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    Ok(())
}

/// The core binds and listens in one step, so the socket file means it accepts connections.
#[cfg(unix)]
fn listening(socket: &Path, _pid: Option<u32>) -> Result<bool> {
    Ok(socket.exists())
}

/// The pipe exists and its server is the core just started (a pipe of that name served by any other process is an
/// error: the core refuses such a name, so somebody else made it).
#[cfg(windows)]
fn listening(pipe: &Path, pid: Option<u32>) -> Result<bool> {
    let t = NamedPipeTransport::new(pipe.to_string_lossy(), pid);
    match t.open() {
        Ok(_probe) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(crate::transport::ERROR_PIPE_BUSY) => Ok(false),
        Err(e) => Err(Error::Launch(format!("the core's pipe {}: {e}", pipe.display()))),
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `\\.\pipe\partnerit-core-<this process's id>-<128 random bits>`: nobody can create it first by guessing, and two
/// cores never share it.
#[cfg(windows)]
fn new_pipe_name() -> Result<String> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut bytes = [0u8; 16];
    // SAFETY: the buffer is valid for its length; no algorithm handle with the system-preferred flag.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status < 0 {
        return Err(Error::Launch(format!("no random pipe name: NTSTATUS {status:#010x}")));
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(r"\\.\pipe\partnerit-core-{}-{hex}", std::process::id()))
}

/// What [`CoreProcess::stop`] observed.
#[derive(Debug, Clone, PartialEq)]
pub struct StopReport {
    /// The core's exit status.
    pub status: Option<ExitStatus>,
    /// The core did not exit within the grace time and was killed. The programs it had not ended yet may outlive it.
    pub killed: bool,
    /// The socket file was still there after the exit (expected only after a kill).
    pub socket_left: bool,
}

/// A running core, the child of this process. Dropping it closes the parent pipe, so the core ends by itself.
#[derive(Debug)]
pub struct CoreProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    pid: Option<u32>,
    /// Where it listens: the socket path, or on Windows the pipe name.
    endpoint: PathBuf,
    socket: PathBuf,
    owner: String,
    client: ClientOptions,
    exited: Option<ExitStatus>,
}

impl CoreProcess {
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The configured socket path ([`LauncherConfig::socket`]; on Windows not where the core listens, see
    /// [`CoreProcess::endpoint`]).
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// Where the core listens: the socket path, or on Windows the pipe name (`\\.\pipe\...`).
    pub fn endpoint(&self) -> &Path {
        &self.endpoint
    }

    /// A new connection to this core.
    #[cfg(unix)]
    pub async fn connect(&self) -> Result<Client> {
        let t = Arc::new(UnixTransport::new(self.endpoint.clone()));
        Client::connect(t, self.owner.clone(), self.client.clone()).await
    }

    /// A new connection to this core, over its pipe, accepted only from this very core process.
    #[cfg(windows)]
    pub async fn connect(&self) -> Result<Client> {
        let pid = self.pid.ok_or_else(|| Error::Launch("the core's process id is unknown".into()))?;
        let t = Arc::new(NamedPipeTransport::new(self.endpoint.to_string_lossy(), Some(pid)));
        Client::connect(t, self.owner.clone(), self.client.clone()).await
    }

    /// True while the core process runs.
    pub fn is_running(&mut self) -> bool {
        if self.exited.is_some() {
            return false;
        }
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.exited = Some(status);
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Ends the core and everything it runs: closes the parent pipe, so the core ends its programs (SIGHUP, then
    /// SIGTERM, then SIGKILL, a second apart), removes its socket and exits; waits up to `grace` for that. A core that is
    /// still running then is killed through this handle (never by name or by a pid found elsewhere). Harmless to call
    /// again.
    pub async fn stop(&mut self, grace: Duration) -> Result<StopReport> {
        self.stdin = None;
        let mut killed = false;
        let status = match self.exited {
            Some(s) => s,
            None => match tokio::time::timeout(grace, self.child.wait()).await {
                Ok(s) => s?,
                Err(_) => {
                    killed = true;
                    self.child.start_kill()?;
                    self.child.wait().await?
                }
            },
        };
        self.exited = Some(status);
        // A named pipe is not a file: nothing can be left (`endpoint` names no path on Windows).
        let socket_left = cfg!(unix) && self.endpoint.exists();
        Ok(StopReport { status: Some(status), killed, socket_left })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(exe: PathBuf, socket: PathBuf) -> LauncherConfig {
        LauncherConfig { exe, socket, owner: "partnerit-test".into(), env: EnvPolicy::user(), client: ClientOptions::default() }
    }

    #[test]
    fn configuration_is_checked() {
        let exe = std::env::current_exe().unwrap();
        // An absolute path on this platform (on Windows `/tmp` has no drive and is not absolute).
        let tmp = std::env::temp_dir();
        let sock = tmp.join("x").join("core.sock");
        assert!(Launcher::new(cfg(exe.clone(), sock.clone())).is_ok());
        assert!(Launcher::new(cfg(PathBuf::from("partnerit-core"), sock.clone())).is_err(), "relative executable");
        assert!(Launcher::new(cfg(tmp.join("nonexistent").join("partnerit-core"), sock.clone())).is_err());
        assert!(Launcher::new(cfg(exe.clone(), PathBuf::from("core.sock"))).is_err(), "relative socket");
        let long = tmp.join("d".repeat(100)).join("core.sock");
        assert!(Launcher::new(cfg(exe.clone(), long)).is_err(), "socket path too long");
        let mut no_owner = cfg(exe, sock);
        no_owner.owner.clear();
        assert!(Launcher::new(no_owner).is_err());
    }

    #[test]
    fn the_environment_is_an_allow_list() {
        std::env::set_var("PARTNERIT_LAUNCHER_TEST_VARIABLE", "1");
        let env = EnvPolicy::user();
        assert!(env.vars().keys().all(|k| ALLOWED.contains(&k.as_str())));
        assert!(env.get("PARTNERIT_LAUNCHER_TEST_VARIABLE").is_none());
        assert!(env.get("TERM").is_some());
        std::env::remove_var("PARTNERIT_LAUNCHER_TEST_VARIABLE");
    }
}
