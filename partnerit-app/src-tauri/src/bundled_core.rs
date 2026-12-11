//! Lifecycle of the bundled terminal core, `partnerit-core`, for this window: find it at start-up, start it as a child of
//! this process when the user may work, connect; stop it when the login ends and when the application ends (the
//! owner decided that closing the application ends every session).
//!
//! The core is this process's child on a socket of its own (`<runtime directory>/core/<pid>.sock`; on Windows a named
//! pipe with a random name, see `partnerit_core_client::Launcher::start`), with a pipe as its standard input. If this process ends without stopping it (a crash, SIGKILL), the pipe closes and the core ends every
//! program it started and exits by itself; it keeps nothing on disk. So a start has nothing of an earlier run to close,
//! and a second instance of the window never touches the first one's terminals (each has its own core and socket).

use crate::error::ApiError;
use crate::mode::{self, Isolation};
use crate::sidecar;
use crate::terminals::Term;
use partnerit_core_client::{Client, ClientOptions, CoreProcess, EnvPolicy, Launcher, LauncherConfig};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// Value of the `owner` label on every terminal of this application.
const OWNER: &str = "partnerit-app";

/// How long the core gets to end its programs and exit before it is killed. The core itself takes up to about two
/// seconds (SIGHUP, then SIGTERM and SIGKILL a second apart).
const STOP_GRACE: Duration = Duration::from_secs(10);

/// A running core and the terminals the page has open on it. One attach per terminal lives in `Term` for the life
/// of the terminal.
pub struct Core {
    pub client: Client,
    terms: Mutex<HashMap<String, Arc<Term>>>,
}

impl Core {
    pub fn term(&self, id: &str) -> Result<Arc<Term>, ApiError> {
        self.terms.lock().unwrap().get(id).cloned().ok_or_else(|| ApiError::new("terminal_not_found"))
    }
    pub fn insert(&self, id: String, t: Arc<Term>) {
        self.terms.lock().unwrap().insert(id, t);
    }
    pub fn remove(&self, id: &str) -> Option<Arc<Term>> {
        self.terms.lock().unwrap().remove(id)
    }
}

#[derive(Clone)]
pub enum Phase {
    Starting,
    Ready(Arc<Core>),
    /// Terminals cannot be used in this run: login required, the core was not found, the core did not start.
    Failed(ApiError),
}

pub struct Manager {
    phase: watch::Sender<Phase>,
    launcher: Mutex<Option<Launcher>>,
    /// The core of this run: the running one, or the last one stopped (kept so the self-test can ask whether it ended).
    process: Mutex<Option<CoreProcess>>,
    /// Why the core cannot be started in this run (it was not found); `None` while it can.
    prepare_error: Mutex<Option<ApiError>>,
    /// The core is wanted: set when the user may work, cleared when every session ends. A start that finds it cleared
    /// does nothing, so a login that ends while the core is starting does not leave a core behind.
    wanted: AtomicBool,
    /// Serialises starting and ending the core.
    lifecycle: tokio::sync::Mutex<()>,
    /// The application has ended its core for good (it is exiting).
    ended: AtomicBool,
}

impl Default for Manager {
    fn default() -> Self {
        Self::new()
    }
}

impl Manager {
    /// The core is not started until [`Manager::start_core`]: the window starts it after a login.
    pub fn new() -> Manager {
        Manager {
            phase: watch::Sender::new(Phase::Failed(ApiError::new("login_required"))),
            launcher: Mutex::new(None),
            process: Mutex::new(None),
            prepare_error: Mutex::new(None),
            wanted: AtomicBool::new(false),
            lifecycle: tokio::sync::Mutex::new(()),
            ended: AtomicBool::new(false),
        }
    }

    /// Waits until the core is ready or has failed.
    pub async fn ready(&self) -> Result<Arc<Core>, ApiError> {
        let mut rx = self.phase.subscribe();
        loop {
            match &*rx.borrow_and_update() {
                Phase::Ready(c) => return Ok(c.clone()),
                Phase::Failed(e) => return Err(e.clone()),
                Phase::Starting => {}
            }
            if rx.changed().await.is_err() {
                return Err(ApiError::new("core_disconnected"));
            }
        }
    }

    /// The core if it is ready right now.
    pub fn core_now(&self) -> Result<Arc<Core>, ApiError> {
        match &*self.phase.borrow() {
            Phase::Ready(c) => Ok(c.clone()),
            Phase::Failed(e) => Err(e.clone()),
            Phase::Starting => Err(ApiError::new("core_starting")),
        }
    }

    /// Start of the application, before the login screen: find the core's executable and prepare its configuration.
    /// The core itself is started later by [`Manager::start_core`].
    /// `iso` is the isolation of this build (the window's `mode::current_isolation`).
    pub async fn prepare(&self, resource_dir: Option<PathBuf>, iso: Isolation) {
        let _turn = self.lifecycle.lock().await;
        if let Err(e) = self.prepare_locked(resource_dir.as_deref(), iso) {
            eprintln!("[PartnerIT] terminals unavailable: {} {}", e.code, e.data);
            *self.prepare_error.lock().unwrap() = Some(e);
        }
    }

    fn prepare_locked(&self, resource_dir: Option<&Path>, iso: Isolation) -> Result<(), ApiError> {
        let exe = sidecar::locate(resource_dir)?;
        let user = std::env::var("USER").unwrap_or_default();
        // One socket per process: two instances of the window never share a core.
        let socket = crate::services::runtime_dir(iso, &user).join("core").join(format!("{}.sock", std::process::id()));
        let launcher = Launcher::new(LauncherConfig {
            exe,
            socket,
            owner: OWNER.to_string(),
            env: env_policy(iso)?,
            client: ClientOptions::default(),
        })?;
        *self.launcher.lock().unwrap() = Some(launcher);
        Ok(())
    }

    /// Says at once, before the page hears that the user may work, that the core is coming: a terminal opened in the
    /// meantime waits for it instead of being refused. [`Manager::start_core`] does the work.
    pub fn expect_core(&self) {
        self.wanted.store(true, Ordering::SeqCst);
        if self.ended.load(Ordering::SeqCst) {
            return;
        }
        self.phase.send_if_modified(|phase| {
            if matches!(phase, Phase::Ready(_) | Phase::Starting) {
                false
            } else {
                *phase = Phase::Starting;
                true
            }
        });
    }

    /// Starts the core and connects, when it is not running. Called when the user may work; harmless to call again.
    pub async fn start_core(&self) {
        self.wanted.store(true, Ordering::SeqCst);
        let _turn = self.lifecycle.lock().await;
        if !self.wanted.load(Ordering::SeqCst) || self.ended.load(Ordering::SeqCst) {
            return;
        }
        if matches!(&*self.phase.borrow(), Phase::Ready(_)) {
            return;
        }
        self.phase.send_replace(Phase::Starting);
        match self.connect().await {
            Ok(core) => {
                self.phase.send_replace(Phase::Ready(Arc::new(core)));
            }
            Err(e) => {
                eprintln!("[PartnerIT] terminals unavailable: {} {}", e.code, e.data);
                self.phase.send_replace(Phase::Failed(e));
            }
        }
    }

    async fn connect(&self) -> Result<Core, ApiError> {
        if let Some(e) = self.prepare_error.lock().unwrap().clone() {
            return Err(e);
        }
        let launcher = self.launcher.lock().unwrap().clone().ok_or_else(|| ApiError::new("core_starting"))?;
        // A failed connect drops the new process, which closes its parent pipe: that core ends by itself.
        let process = launcher.start().await?;
        let client = process.connect().await?;
        *self.process.lock().unwrap() = Some(process);
        Ok(Core { client, terms: Mutex::new(HashMap::new()) })
    }

    /// Ends every terminal and stops the core, because the login ended: new terminals are refused with "login
    /// required" until the next login, which starts a new core. Bounded, so a stuck core cannot hold the login screen
    /// back. Call it from a thread that is not a runtime worker.
    pub fn end_all_blocking(&self) {
        self.wanted.store(false, Ordering::SeqCst);
        partnerit_services::rt::block_on(async {
            let _turn = self.lifecycle.lock().await;
            self.phase.send_replace(Phase::Failed(ApiError::new("login_required")));
            self.stop_bounded("at the end of the login").await;
        });
    }

    /// End of the application: stop the core, which ends every terminal. Runs once; bounded, so a stuck core cannot
    /// keep the process alive. Call it from the exit event (or a watchdog thread), never from inside the runtime.
    pub fn stop_blocking(&self) {
        if self.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        self.wanted.store(false, Ordering::SeqCst);
        self.phase.send_replace(Phase::Failed(ApiError::new("core_stopped")));
        partnerit_services::rt::block_on(self.stop_bounded("at exit"));
    }

    async fn stop_bounded(&self, when: &str) {
        let Some(mut process) = self.process.lock().unwrap().take() else { return };
        match tokio::time::timeout(STOP_GRACE + Duration::from_secs(5), process.stop(STOP_GRACE)).await {
            Ok(Ok(r)) if r.killed => eprintln!("[PartnerIT] the terminal core did not end {when} within {STOP_GRACE:?} and was killed"),
            Ok(Ok(r)) => eprintln!("[PartnerIT] the terminal core ended {when}: {:?}", r.status),
            Ok(Err(e)) => eprintln!("[PartnerIT] stopping the terminal core {when} failed: {e}"),
            Err(_) => eprintln!("[PartnerIT] stopping the terminal core {when} timed out"),
        }
        *self.process.lock().unwrap() = Some(process);
    }

    /// For the self-test: what is left of this run's core: (core processes still running, socket present).
    pub fn leftovers(&self) -> (usize, bool) {
        match &mut *self.process.lock().unwrap() {
            Some(p) => (usize::from(p.is_running()), p.socket_path().exists()),
            None => (0, false),
        }
    }
}

fn env_policy(iso: Isolation) -> Result<EnvPolicy, ApiError> {
    match iso {
        Isolation::User => Ok(EnvPolicy::user()),
        Isolation::Private { selftest } => private_policy(selftest),
    }
}

#[cfg(unix)]
fn private_policy(selftest: bool) -> Result<EnvPolicy, ApiError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let user = std::env::var("USER").unwrap_or_default();
    let base = std::env::temp_dir().join(mode::private_dir_name(selftest, &user));
    let fail = |why: String| ApiError::with("core_start_failed", json!({ "detail": why }));
    if !base.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&base).map_err(|e| fail(format!("{}: {e}", base.display())))?;
    }
    // The directory name is predictable, so refuse one that somebody else made.
    // The effective user id comes from `geteuid`, not from the owner of `/proc/self`: macOS has no `/proc`, and the check
    // must not be skipped there.
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if let Ok(m) = std::fs::metadata(&base) {
        if m.uid() != me {
            return Err(fail(format!("{} is not owned by the current user", base.display())));
        }
    }
    EnvPolicy::private(&base).map_err(ApiError::from)
}

/// Windows: the private directory is under the user's own temporary directory (`%LOCALAPPDATA%\Temp`), which other
/// users cannot enter, so a directory of that name made by somebody else cannot be there.
#[cfg(not(unix))]
fn private_policy(selftest: bool) -> Result<EnvPolicy, ApiError> {
    // `USER`, as `prepare_locked` and `services::runtime_dir` read it, so all three name the same directory (Windows has
    // no `USER`: the directory is then `partnerit-dev-u`).
    let user = std::env::var("USER").unwrap_or_default();
    let base = std::env::temp_dir().join(mode::private_dir_name(selftest, &user));
    let fail = |why: String| ApiError::with("core_start_failed", json!({ "detail": why }));
    std::fs::create_dir_all(&base).map_err(|e| fail(format!("{}: {e}", base.display())))?;
    EnvPolicy::private(&base).map_err(ApiError::from)
}
