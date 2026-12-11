//! The login lifecycle of the window: the server address, the login in the system browser, the background renewal,
//! logout, and what the window does when the login ends. The rules of "which screen" and "what does each event do" are
//! pure and live in `screen.rs`; this module joins them to `partnerit-auth`, the bundled core and the page.
//!
//! Threads: `partnerit-auth` blocks on HTTP, so every call into it runs on a plain thread (the tick thread, a `spawn_blocking`
//! task), never on an async worker. The event sink of `partnerit-auth` runs on whichever thread caused the event.

use crate::bundled_core::Manager;
use crate::error::ApiError;
use crate::gate::Gate;
use crate::mode::{self, Isolation};
use crate::screen::{login_error_code, Effect, Screen, UiState};
use crate::services::Services;
use crate::settings::{self, Resolved, ResolvedWorkMode, SettingsFile, Source, UrlError, WorkMode};
use partnerit_auth::{
    AuthConfig, AuthError, AuthEvent, AuthManager, BrowserOpener, CancelToken, EventSink, KeyringTokenStore, MemoryTokenStore,
    SessionState, SystemClock, TokenStore,
};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tauri::{AppHandle, Manager as _, State};

/// Name of the entry in the system key store (the account part is the server address).
const KEYRING_SERVICE: &str = "partnerit";
/// How often the background task calls `AuthManager::tick` (the crate asks for "every few seconds").
const TICK: Duration = Duration::from_secs(5);

/// Where the application keeps its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// The settings file (server address).
    pub config_dir: PathBuf,
    /// Device identity and the cached ticket and keys (`partnerit-auth`).
    pub data_dir: PathBuf,
}

/// Chooses the directories. The installed application uses the platform's directories; a development build and the
/// self-test keep everything under the temporary directory (self-test: its own directory), so a run does not leave
/// state in the user's home.
pub fn app_dirs(iso: Isolation, selftest_dir: Option<PathBuf>, platform: Option<(PathBuf, PathBuf)>, temp: PathBuf, user: &str) -> Option<Paths> {
    if let Some(dir) = selftest_dir {
        return Some(Paths { config_dir: dir.join("config"), data_dir: dir.join("data") });
    }
    match iso {
        Isolation::User => platform.map(|(config_dir, data_dir)| Paths { config_dir, data_dir }),
        Isolation::Private { selftest } => {
            let base = temp.join(mode::private_dir_name(selftest, user)).join("app");
            Some(Paths { config_dir: base.join("config"), data_dir: base.join("data") })
        }
    }
}

/// Test-only replacements, filled only by the `ui-selftest` feature (see `selftest_login.rs`).
pub struct Replacements {
    pub opener: Arc<dyn BrowserOpener>,
    pub store: Arc<dyn TokenStore>,
    pub tune: Arc<dyn Fn(&mut AuthConfig) + Send + Sync>,
    pub tick: Option<Duration>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Account {
    /// The first characters of the user id: what records and incidents name the user by.
    pub id: String,
    /// The display name from the ticket's `name` claim, which the account bar shows instead of `id`; `None` for a
    /// ticket from an older server. Personal data: not logged.
    pub name: Option<String>,
    pub roles: Vec<String>,
}

fn account_of(ticket: partnerit_auth::Ticket) -> Account {
    Account { id: ticket.user_id.chars().take(8).collect(), name: ticket.name, roles: ticket.roles }
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct ServerState {
    pub url: Option<String>,
    pub source: Source,
    /// The code of the error in the address in force (`errors.<code>`).
    pub error: Option<&'static str>,
    pub editable: bool,
}

/// The work mode as the page sees it (`work_mode` of the snapshot).
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct WorkModeState {
    /// `standalone`, `server`, or none while the user has not chosen (the screen is then `mode_choice`).
    pub value: Option<WorkMode>,
    /// `environment` (`PARTNERIT_WORK_MODE`), `file` (the settings file) or `none`.
    pub source: Source,
    /// False when `PARTNERIT_WORK_MODE` pins the mode (and in the development build without login).
    pub editable: bool,
    /// The code of the problem with `PARTNERIT_WORK_MODE` (`errors.<code>`): the variable holds something that is not a mode and
    /// was ignored.
    pub error: Option<&'static str>,
}

/// Everything the page needs to choose and fill a screen.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct AppState {
    pub screen: Screen,
    /// The development build without a login (`dev-no-login`). The standalone work mode is `work_mode.value`.
    pub dev_no_login: bool,
    pub work_mode: WorkModeState,
    /// Empty in the standalone work mode (and in the development build without login).
    pub account: Option<Account>,
    /// Why the user is on the login screen (`login.notice.<code>`).
    pub notice: Option<&'static str>,
    /// A failed renewal (`login.status.<code>`), shown quietly.
    pub status: Option<&'static str>,
    /// New work is refused until the ticket is renewed; open terminals go on.
    pub work_paused: bool,
    pub login_waiting: bool,
    /// The last login ended in this error (`login.error.<code>`).
    pub login_error: Option<&'static str>,
    pub server: ServerState,
    /// False when the system key store is not used: the user logs in at every start.
    pub persistent_store: bool,
}

struct Inner {
    auth: Option<Arc<AuthManager>>,
    ui: UiState,
    server: Resolved,
    file: SettingsFile,
    /// Set while a login waits for the browser.
    cancel: Option<CancelToken>,
    login_error: Option<&'static str>,
    persistent_store: bool,
    last_emitted: Option<String>,
}

pub struct Controller {
    app: AppHandle,
    gate: Arc<Gate>,
    paths: Paths,
    env_url: Option<String>,
    /// The work mode of this process. It does not change while the process runs: a change restarts the application.
    work: ResolvedWorkMode,
    dev_no_login: bool,
    use_keyring: bool,
    replacements: Option<Replacements>,
    memory_store: Arc<MemoryTokenStore>,
    started: AtomicBool,
    /// Held from taking a snapshot to sending it, so that two threads cannot send their snapshots in the wrong order
    /// (a stale "login" screen after the "workspace" one would close the terminals of the page).
    emit_lock: Mutex<()>,
    /// Login events being handled (with their end-all hooks). While it is not zero the page is not told about the state: the tick thread also
    /// sends the state, and without this the login screen could appear while the sessions are still closing.
    ending: std::sync::atomic::AtomicUsize,
    inner: Mutex<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Controller {
    pub fn new(app: AppHandle, gate: Arc<Gate>, paths: Paths, replacements: Option<Replacements>, work: ResolvedWorkMode) -> Arc<Controller> {
        let file = settings::load(&paths.config_dir);
        let env_url = std::env::var(settings::ENV_VAR).ok();
        let server = settings::resolve(env_url.as_deref(), &file);
        let use_keyring = replacements.is_none() && matches!(mode::current_isolation(), Isolation::User);
        Arc::new(Controller {
            app,
            gate,
            paths,
            env_url,
            work,
            dev_no_login: cfg!(feature = "dev-no-login"),
            use_keyring,
            replacements,
            memory_store: Arc::new(MemoryTokenStore::new()),
            started: AtomicBool::new(false),
            emit_lock: Mutex::new(()),
            ending: std::sync::atomic::AtomicUsize::new(0),
            inner: Mutex::new(Inner {
                auth: None,
                ui: UiState::default(),
                server,
                file,
                cancel: None,
                login_error: None,
                persistent_store: true,
                last_emitted: None,
            }),
        })
    }

    // ---- start-up

    /// Start of the application. In this order: find the terminal core (it is started only when the user may work),
    /// restore the login from the stored files and tokens, renew an expired ticket when the server answers, show the
    /// first screen, start the background task. Nothing of an earlier run needs closing: the core of a run ends with
    /// that run's process.
    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        tauri::async_runtime::spawn(async move {
            let manager = this.app.state::<Arc<Manager>>();
            if this.needs_choice() {
                // Nothing starts before the choice: no core, no services, no login.
                lock(&this.inner).ui.startup_done = true;
                this.emit_if_changed();
                return;
            }
            manager.prepare(this.app.path().resource_dir().ok(), crate::mode::current_isolation()).await;
            if this.dev_no_login || this.standalone() {
                manager.expect_core();
                this.app.state::<Arc<Services>>().want();
                lock(&this.inner).ui.startup_done = true;
                this.emit_if_changed();
                crate::services::start_work(this.app.clone()).await;
                return;
            }
            let worker = this.clone();
            let _ = tauri::async_runtime::spawn_blocking(move || worker.restore()).await;
            worker_tick(&this);
        });
    }

    /// Restores the login without the browser. Runs on a plain thread.
    fn restore(self: &Arc<Self>) {
        self.build_auth();
        let auth = lock(&self.inner).auth.clone();
        if let Some(auth) = auth {
            lock(&self.inner).ui.work_open = auth.state() == SessionState::Valid;
            if auth.state() == SessionState::ExpiredRenewing {
                // The stored ticket has run out: renew it now, so that the first screen is the right one. Nothing is
                // running yet, so a server that cannot be reached means the user needs it.
                match auth.renew_now() {
                    Ok(_) => {}
                    Err(e) if e.is_revocation() => {} // the events have set the notice
                    Err(AuthError::Network(_) | AuthError::ServerStatus(_)) => lock(&self.inner).ui.server_needed(),
                    Err(e) => lock(&self.inner).login_error = Some(login_error_code(&e)),
                }
            }
        }
        {
            let mut inner = lock(&self.inner);
            inner.ui.startup_done = true;
        }
        if self.screen() == Screen::Workspace {
            self.expect_work();
        }
        self.emit_if_changed();
    }

    /// Builds the login manager for the address in force (or none when there is no usable address).
    fn build_auth(self: &Arc<Self>) {
        let url = lock(&self.inner).server.url.clone();
        self.gate.set_server_url(url.as_ref().ok().cloned());
        let auth = match url {
            Ok(url) => {
                let store = self.store_for(&url);
                let mut config = AuthConfig::new(url, self.paths.data_dir.clone());
                config.locale = partnerit_i18n::detect();
                if let Some(r) = &self.replacements {
                    (r.tune)(&mut config);
                }
                let weak: Weak<Controller> = Arc::downgrade(self);
                let sink: EventSink = Arc::new(move |event| {
                    if let Some(controller) = weak.upgrade() {
                        controller.on_event(event);
                    }
                });
                match AuthManager::new(config, Arc::new(SystemClock), store, sink) {
                    Ok(auth) => Some(Arc::new(auth)),
                    Err(e) => {
                        eprintln!("[PartnerIT] the login could not be set up: {e}");
                        lock(&self.inner).login_error = Some("unavailable");
                        None
                    }
                }
            }
            Err(_) => None,
        };
        self.gate.set_auth(auth.clone());
        lock(&self.inner).auth = auth;
    }

    /// The system key store when it works, else memory for this run (the refresh token is never written to a file).
    fn store_for(&self, url: &str) -> Arc<dyn TokenStore> {
        if let Some(r) = &self.replacements {
            return r.store.clone();
        }
        if self.use_keyring {
            let store = KeyringTokenStore::new(KEYRING_SERVICE, format!("refresh-token {url}"));
            // Without a Secret Service (Linux) or with a locked store, `load` fails: use memory.
            match store.load() {
                Ok(_) => {
                    lock(&self.inner).persistent_store = true;
                    return Arc::new(store);
                }
                Err(e) => eprintln!("[PartnerIT] the system key store is not usable ({e}); the login is kept in memory only"),
            }
        }
        lock(&self.inner).persistent_store = false;
        self.memory_store.clone()
    }

    /// The standalone work mode is in force: no login, no ticket, no server (not the development build without login).
    fn standalone(&self) -> bool {
        !self.dev_no_login && self.work.mode == Some(WorkMode::Standalone)
    }

    /// The user has not chosen a work mode yet.
    fn needs_choice(&self) -> bool {
        !self.dev_no_login && self.work.mode.is_none()
    }

    fn work_mode_state(&self) -> WorkModeState {
        work_mode_state(&self.work, self.dev_no_login)
    }

    // ---- events

    /// The event sink of `partnerit-auth`. Not called with the manager's internal lock held.
    fn on_event(&self, event: AuthEvent) {
        // Held from before the interface state changes until the hooks are done: the tick thread sends the state too,
        // and must not show the login screen (with its notice) while the sessions are still closing.
        self.ending.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if matches!(event, AuthEvent::LoggedIn { .. }) {
            // The `login` record of the services that start next says the login was interactive.
            self.app.state::<Arc<Services>>().note_interactive_login();
        }
        let effects = lock(&self.inner).ui.apply(&event);
        for effect in effects {
            match effect {
                Effect::StartWork => self.expect_work(),
                // Hooks run before the page hears about it, so a login screen means the terminals are gone.
                Effect::EndAllSessions(reason) => self.gate.end_all(reason),
            }
        }
        self.ending.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.emit_if_changed();
    }

    /// The user may work: the core and the services (MCP host, SSH tools, approvals) are started if they do not run.
    fn expect_work(&self) {
        self.app.state::<Arc<Manager>>().expect_core();
        self.app.state::<Arc<Services>>().want();
        tauri::async_runtime::spawn(crate::services::start_work(self.app.clone()));
    }

    fn screen(&self) -> Screen {
        let inner = lock(&self.inner);
        let state = inner.auth.as_ref().map_or(SessionState::LoggedOut, |a| a.state());
        inner.ui.screen(state)
    }

    pub fn snapshot(&self) -> AppState {
        let inner = lock(&self.inner);
        if self.dev_no_login || self.standalone() {
            // No account: the standalone work mode is the development build's way of running, chosen at run time.
            return AppState {
                screen: inner.ui.screen(SessionState::Valid),
                dev_no_login: self.dev_no_login,
                work_mode: self.work_mode_state(),
                account: None,
                notice: None,
                status: None,
                work_paused: false,
                login_waiting: false,
                login_error: None,
                server: server_state(&inner),
                persistent_store: true,
            };
        }
        if self.needs_choice() {
            return AppState {
                screen: if inner.ui.startup_done { Screen::ModeChoice } else { Screen::Starting },
                dev_no_login: false,
                work_mode: self.work_mode_state(),
                account: None,
                notice: None,
                status: None,
                work_paused: false,
                login_waiting: false,
                login_error: None,
                server: server_state(&inner),
                persistent_store: true,
            };
        }
        let state = inner.auth.as_ref().map_or(SessionState::LoggedOut, |a| a.state());
        let screen = inner.ui.screen(state);
        let on_workspace = screen == Screen::Workspace;
        let account = inner.auth.as_ref().and_then(|a| a.ticket()).filter(|_| on_workspace).map(account_of);
        AppState {
            screen,
            dev_no_login: false,
            work_mode: self.work_mode_state(),
            account,
            notice: if on_workspace { None } else { inner.ui.notice.map(|n| n.code()) },
            status: if on_workspace { inner.ui.status } else { None },
            work_paused: on_workspace && self.gate.may_start_work().is_err(),
            login_waiting: inner.cancel.is_some(),
            login_error: inner.login_error,
            server: server_state(&inner),
            persistent_store: inner.persistent_store,
        }
    }

    /// Sends the state to the page when it differs from the last one sent.
    fn emit_if_changed(&self) {
        let _order = lock(&self.emit_lock);
        if self.ending.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            return; // sent by `on_event` once the hooks are done
        }
        let state = self.snapshot();
        let text = serde_json::to_string(&state).unwrap_or_default();
        {
            let mut inner = lock(&self.inner);
            if inner.last_emitted.as_deref() == Some(text.as_str()) {
                return;
            }
            inner.last_emitted = Some(text);
        }
        crate::page::emit(&self.app, "app-state", state);
    }

    // ---- commands

    fn begin_login(self: &Arc<Self>) -> Result<(), ApiError> {
        if self.standalone() || self.needs_choice() {
            return Err(ApiError::new("login_unavailable"));
        }
        let (auth, token) = {
            let mut inner = lock(&self.inner);
            if inner.cancel.is_some() {
                return Err(ApiError::new("login_in_progress"));
            }
            let Some(auth) = inner.auth.clone() else {
                let code = inner.server.url.as_ref().err().copied().unwrap_or(UrlError::Empty).code();
                return Err(ApiError::new(code));
            };
            let token = CancelToken::new();
            inner.cancel = Some(token.clone());
            inner.login_error = None;
            (auth, token)
        };
        self.emit_if_changed();
        let this = self.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let opener = this.opener();
            let result = auth.login(opener.as_ref(), &token);
            {
                let mut inner = lock(&this.inner);
                inner.cancel = None;
                inner.login_error = result.as_ref().err().map(login_error_code);
            }
            if let Err(e) = &result {
                eprintln!("[PartnerIT] the login did not complete: {e}");
            }
            this.emit_if_changed();
        });
        Ok(())
    }

    fn opener(&self) -> Arc<dyn BrowserOpener> {
        match &self.replacements {
            Some(r) => r.opener.clone(),
            None => Arc::new(crate::browser::SystemBrowser),
        }
    }

    fn cancel_login(&self) {
        if let Some(token) = &lock(&self.inner).cancel {
            token.cancel();
        }
    }

    fn set_server_url(self: &Arc<Self>, input: &str) -> Result<(), ApiError> {
        if self.standalone() || self.needs_choice() {
            return Err(ApiError::new("login_unavailable"));
        }
        {
            let inner = lock(&self.inner);
            if self.env_url.as_deref().is_some_and(|v| !v.trim().is_empty()) {
                return Err(ApiError::new("server_url_from_environment"));
            }
            if inner.cancel.is_some() {
                return Err(ApiError::new("login_in_progress"));
            }
            let state = inner.auth.as_ref().map_or(SessionState::LoggedOut, |a| a.state());
            if inner.ui.screen(state) == Screen::Workspace {
                return Err(ApiError::new("server_url_locked"));
            }
        }
        let url = settings::validate_server_url(input).map_err(|e| ApiError::new(e.code()))?;
        if lock(&self.inner).server.url.as_deref() == Ok(url.as_str()) {
            return Ok(());
        }
        let file = SettingsFile { server_url: Some(url.clone()), ..lock(&self.inner).file.clone() };
        settings::save(&self.paths.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", serde_json::json!({ "detail": e.to_string() })))?;
        {
            let mut inner = lock(&self.inner);
            inner.file = file;
            inner.server = Resolved { url: Ok(url), source: Source::File };
            inner.ui.notice = None;
            inner.login_error = None;
        }
        let _ = self.memory_store.delete(); // a token of the other server is useless here
        self.build_auth();
        self.emit_if_changed();
        Ok(())
    }

    /// Changes the work mode: the setting is written, the change is recorded in the audit log of the mode being left,
    /// every terminal, session and agent ends the way closing the window ends them (the stored login stays), and the
    /// application restarts in the new mode. Runs on a plain thread (it blocks). A release build does not return from
    /// it; a build with `ui-selftest` and `PARTNERIT_UI_SELFTEST=1` ends the work and returns instead of restarting: a restart
    /// would replace the process the test harness reads the report from, and an exit would print a failed report.
    pub(crate) fn set_work_mode(self: &Arc<Self>, input: &str) -> Result<(), ApiError> {
        let new = check_work_mode_change(&self.work, input)?;
        if self.work.mode == Some(new) {
            return Ok(());
        }
        self.cancel_login();
        let file = SettingsFile { work_mode: Some(new.as_str().to_string()), ..lock(&self.inner).file.clone() };
        settings::save(&self.paths.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", serde_json::json!({ "detail": e.to_string() })))?;
        lock(&self.inner).file = file;
        if let Some(old) = self.work.mode {
            // Before the work ends: the writer of the mode being left is still open.
            if let Err(e) = self.app.state::<Arc<Services>>().record_work_mode_change(old.as_str(), new.as_str()) {
                eprintln!("[PartnerIT] the change of the work mode was not recorded in the audit log: {e}");
            }
        }
        // The restart test (`tests/e2e-mode.sh`) asks for the real restart.
        if crate::selftest::enabled() && crate::selftest::mode_restart_target().is_none() {
            crate::selftest::shut_down(&self.app);
            return Ok(());
        }
        crate::selftest::restart_begins();
        // From a thread that is not the main one this triggers the exit events, so the services end and the core is
        // stopped as when the window closes (`selftest::on_exit`), and then the process starts again.
        self.app.restart()
    }

    fn logout(&self) {
        let auth = lock(&self.inner).auth.clone();
        if let Some(auth) = auth {
            if let Err(e) = auth.logout() {
                eprintln!("[PartnerIT] logout: {e}");
            }
        }
        self.emit_if_changed();
    }
}

fn work_mode_state(work: &ResolvedWorkMode, dev_no_login: bool) -> WorkModeState {
    if dev_no_login {
        return WorkModeState { value: None, source: Source::None, editable: false, error: None };
    }
    WorkModeState { value: work.mode, source: work.source, editable: work.source != Source::Environment, error: work.error }
}

/// The new work mode asked for, or why it is refused: `work_mode_from_environment` while `PARTNERIT_WORK_MODE` pins the mode,
/// `work_mode_invalid` for a value that is not a mode.
fn check_work_mode_change(work: &ResolvedWorkMode, input: &str) -> Result<WorkMode, ApiError> {
    if work.source == Source::Environment {
        return Err(ApiError::new("work_mode_from_environment"));
    }
    WorkMode::parse(input).ok_or_else(|| ApiError::new("work_mode_invalid"))
}

fn server_state(inner: &Inner) -> ServerState {
    ServerState {
        url: inner.server.url.as_ref().ok().cloned().or_else(|| inner.file.server_url.clone()),
        source: inner.server.source,
        error: match (&inner.server.url, inner.server.source) {
            (Err(UrlError::Empty), Source::None) => None,
            (Err(e), _) => Some(e.code()),
            _ => None,
        },
        editable: inner.server.source != Source::Environment,
    }
}

/// The background task: `tick` at the cadence the crate expects, then tell the page when the state changed (a ticket
/// that expired is a change that `partnerit-auth` does not announce as an event).
fn worker_tick(controller: &Arc<Controller>) {
    let weak = Arc::downgrade(controller);
    let every = controller.replacements.as_ref().and_then(|r| r.tick).unwrap_or(TICK);
    std::thread::spawn(move || loop {
        std::thread::sleep(every);
        let Some(controller) = weak.upgrade() else { return };
        let auth = lock(&controller.inner).auth.clone();
        if let Some(auth) = auth {
            auth.tick();
        }
        controller.emit_if_changed();
    });
}

// ---- commands of the page

#[tauri::command]
pub fn app_state(controller: State<'_, Arc<Controller>>) -> AppState {
    controller.snapshot()
}

/// Starts the login in the system browser and returns at once; the page follows `app-state` events.
#[tauri::command]
pub fn login_start(controller: State<'_, Arc<Controller>>) -> Result<(), ApiError> {
    controller.inner().begin_login()
}

#[tauri::command]
pub fn login_cancel(controller: State<'_, Arc<Controller>>) {
    controller.cancel_login();
}

/// Logs out: the server is told, every terminal ends, the stored token is deleted.
#[tauri::command]
pub async fn logout(controller: State<'_, Arc<Controller>>) -> Result<(), ApiError> {
    let this = controller.inner().clone();
    tauri::async_runtime::spawn_blocking(move || this.logout()).await.map_err(|_| ApiError::new("unknown"))
}

/// Changes the work mode (`standalone` or `server`) and restarts the application in it; see `Controller::set_work_mode`.
/// Refused with `work_mode_from_environment` when `PARTNERIT_WORK_MODE` pins it and `work_mode_invalid` for any other value.
#[tauri::command]
pub async fn work_mode_set(controller: State<'_, Arc<Controller>>, mode: String) -> Result<(), ApiError> {
    let this = controller.inner().clone();
    tauri::async_runtime::spawn_blocking(move || this.set_work_mode(&mode)).await.map_err(|_| ApiError::new("unknown"))?
}

/// Stores a new server address (only while logged out and when `PARTNERIT_SERVER_URL` is not set).
#[tauri::command]
pub async fn server_url_set(controller: State<'_, Arc<Controller>>, url: String) -> Result<(), ApiError> {
    let this = controller.inner().clone();
    tauri::async_runtime::spawn_blocking(move || this.set_server_url(&url))
        .await
        .map_err(|_| ApiError::new("unknown"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_shows_the_name_and_falls_back_to_the_short_user_id() {
        let ticket = |name: Option<&str>| partnerit_auth::Ticket {
            user_id: "0123456789abcdef".into(),
            name: name.map(str::to_string),
            roles: vec!["operator".into()],
            device_id: "d1".into(),
            issued_at: None,
            expires_at: 100,
        };
        let named = account_of(ticket(Some("Visibly Fake")));
        assert_eq!((named.id.as_str(), named.name.as_deref()), ("01234567", Some("Visibly Fake")));
        let older = account_of(ticket(None));
        assert_eq!((older.id.as_str(), older.name), ("01234567", None), "a ticket from an older server has no name");
    }

    #[test]
    fn the_installed_application_uses_the_platform_directories() {
        let platform = Some((PathBuf::from("/cfg/app"), PathBuf::from("/data/app")));
        let p = app_dirs(Isolation::User, None, platform, PathBuf::from("/tmp"), "u").unwrap();
        assert_eq!(p, Paths { config_dir: "/cfg/app".into(), data_dir: "/data/app".into() });
        assert!(app_dirs(Isolation::User, None, None, PathBuf::from("/tmp"), "u").is_none());
    }

    #[test]
    fn development_and_self_test_runs_keep_their_files_out_of_the_home() {
        let platform = Some((PathBuf::from("/home/u/.config/app"), PathBuf::from("/home/u/.local/share/app")));
        let dev = app_dirs(Isolation::Private { selftest: false }, None, platform.clone(), PathBuf::from("/tmp"), "alice").unwrap();
        assert_eq!(dev.config_dir, PathBuf::from("/tmp/partnerit-dev-alice/app/config"));
        assert_eq!(dev.data_dir, PathBuf::from("/tmp/partnerit-dev-alice/app/data"));
        let test = app_dirs(Isolation::Private { selftest: true }, Some(PathBuf::from("/tmp/run1")), platform, PathBuf::from("/tmp"), "alice").unwrap();
        assert_eq!(test.config_dir, PathBuf::from("/tmp/run1/config"));
        assert_eq!(test.data_dir, PathBuf::from("/tmp/run1/data"));
    }

    fn resolved(mode: Option<WorkMode>, source: Source) -> ResolvedWorkMode {
        ResolvedWorkMode { mode, source, error: None }
    }

    #[test]
    fn a_mode_pinned_by_the_environment_cannot_be_changed() {
        let pinned = resolved(Some(WorkMode::Server), Source::Environment);
        assert_eq!(check_work_mode_change(&pinned, "standalone").unwrap_err().code, "work_mode_from_environment");
        assert_eq!(check_work_mode_change(&pinned, "nonsense").unwrap_err().code, "work_mode_from_environment");
        assert!(!work_mode_state(&pinned, false).editable);
    }

    #[test]
    fn a_change_needs_a_valid_mode_and_is_allowed_when_nothing_pins_it() {
        for work in [resolved(None, Source::None), resolved(Some(WorkMode::Server), Source::File)] {
            assert_eq!(check_work_mode_change(&work, " Standalone ").unwrap(), WorkMode::Standalone);
            assert_eq!(check_work_mode_change(&work, "server").unwrap(), WorkMode::Server);
            assert_eq!(check_work_mode_change(&work, "multi").unwrap_err().code, "work_mode_invalid");
            assert_eq!(check_work_mode_change(&work, "").unwrap_err().code, "work_mode_invalid");
            assert!(work_mode_state(&work, false).editable);
        }
    }

    #[test]
    fn the_snapshot_part_reports_the_value_the_source_and_the_environment_error() {
        let bad_env = ResolvedWorkMode { mode: None, source: Source::None, error: Some("work_mode_env_invalid") };
        let s = work_mode_state(&bad_env, false);
        assert_eq!((s.value, s.source, s.editable, s.error), (None, Source::None, true, Some("work_mode_env_invalid")));
        let json = serde_json::to_value(work_mode_state(&resolved(Some(WorkMode::Standalone), Source::File), false)).unwrap();
        assert_eq!(json, serde_json::json!({ "value": "standalone", "source": "file", "editable": true, "error": null }));
        let dev = work_mode_state(&resolved(Some(WorkMode::Standalone), Source::Environment), true);
        assert_eq!((dev.value, dev.editable), (None, false), "the development build without login has no work mode");
        assert_eq!(serde_json::to_value(Screen::ModeChoice).unwrap(), "mode_choice");
    }

    #[test]
    fn the_server_state_reports_the_error_and_whether_the_address_can_be_edited() {
        let inner = |url: Result<String, UrlError>, source| Inner {
            auth: None,
            ui: UiState::default(),
            server: Resolved { url, source },
            file: SettingsFile::default(),
            cancel: None,
            login_error: None,
            persistent_store: true,
            last_emitted: None,
        };
        let none = server_state(&inner(Err(UrlError::Empty), Source::None));
        assert_eq!((none.url, none.error, none.editable), (None, None, true));
        let bad = server_state(&inner(Err(UrlError::InsecureScheme), Source::Environment));
        assert_eq!((bad.error, bad.editable), (Some("server_url_insecure"), false));
        let ok = server_state(&inner(Ok("https://a.example".into()), Source::File));
        assert_eq!((ok.url.as_deref(), ok.error, ok.editable), (Some("https://a.example"), None, true));
    }
}
