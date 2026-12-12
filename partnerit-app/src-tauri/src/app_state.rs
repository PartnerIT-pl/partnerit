//! What the page shows and the window's settings of the work mode and the server.
//!
//! The window chooses the work mode and the server (its settings file and the `PARTNERIT_WORK_MODE` and
//! `PARTNERIT_SERVER_URL` overrides, `settings.rs`) and has its local core work in them ([`CoreLink::connect`]); the
//! login, the ticket and the work are the core's. The state the page reads (`app_state`, the event `app-state`) is
//! made from the window's settings, the link and the core's login status (`auth.status` and the core's `auth`
//! event, `partnerit-app/crates/link/PROTOCOL.md` section 5.6).
//!
//! Screens: the choice of the work mode while none is chosen (no core is started before it); in the server mode the
//! login screen while the core is not logged in or no server address is known (no core is started without one), the
//! workspace once the core's ticket is valid; in the standalone mode the workspace once the core is linked; the
//! start-up screen while the core is being linked (and while it cannot be, with the reason in `core`).
//!
//! A change of the work mode or of the server goes to the local core, which records `work_mode_changed`, writes the
//! setting and stops; a change of the mode then restarts the window, a change of the server links the core again.
//! A setting the core's system file locks (or its command line sets) is read-only here (`source` `core`).
//!
//! The login view, where the person signs in, is not part of the window yet: `login_start` is refused with
//! `login_view_unavailable` in the server mode.

use crate::core_link::{Change, CoreLink, CoreMode, LinkState, PageError, Wanted};
use crate::error::ApiError;
use crate::mode::{self, Isolation};
use crate::settings::{self, Resolved, ResolvedWorkMode, SettingsFile, Source, UrlError, WorkMode};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, State};

/// The core's commands of its work mode (`partnerit-core/src/work_mode.rs`).
pub const CORE_WORK_MODE: &str = "core_work_mode";
pub const CORE_WORK_MODE_SET: &str = "core_work_mode_set";
/// The core's event of its login status.
pub const AUTH_EVENT: &str = "auth";

/// The arguments of `core_work_mode_set` for a core with `server` (`None`: standalone). `key_store`: the core keeps
/// its refresh token in the workstation's key store (the installed window's own core).
pub fn mode_change(server: Option<&str>, key_store: bool) -> Value {
    match server {
        Some(s) if key_store => json!({ "mode": "server", "server": s, "refresh_token": "key-store" }),
        Some(s) => json!({ "mode": "server", "server": s }),
        None => json!({ "mode": "standalone" }),
    }
}

/// Where the window keeps its settings file.
pub fn config_dir(iso: Isolation, selftest_dir: Option<PathBuf>, platform: Option<PathBuf>, temp: PathBuf, user: &str) -> Option<PathBuf> {
    if let Some(dir) = selftest_dir {
        return Some(dir.join("config"));
    }
    match iso {
        Isolation::User => platform,
        Isolation::Private { selftest } => Some(temp.join(mode::private_dir_name(selftest, user)).join("app").join("config")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Screen {
    /// The core is being linked (or cannot be: `core` says why).
    Starting,
    /// The work mode has not been chosen yet: nothing starts before the choice.
    ModeChoice,
    Login,
    Workspace,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Account {
    /// The first characters of the user id: what records and incidents name the user by.
    pub id: String,
    /// The display name; personal data, not logged.
    pub name: Option<String>,
    pub roles: Vec<String>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct ServerState {
    pub url: Option<String>,
    pub source: Source,
    /// The code of the error in the address in force (`errors.<code>`).
    pub error: Option<&'static str>,
    pub editable: bool,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct WorkModeState {
    /// `standalone`, `server`, or none while the person has not chosen (the screen is then `mode_choice`).
    pub value: Option<WorkMode>,
    /// `environment` (`PARTNERIT_WORK_MODE`), `file` (the settings file), `core` (the core's configuration binds it)
    /// or `none`.
    pub source: Source,
    pub editable: bool,
    /// The code of the problem with `PARTNERIT_WORK_MODE` (`errors.<code>`).
    pub error: Option<&'static str>,
}

/// Everything the page needs to choose and fill a screen.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct AppState {
    pub screen: Screen,
    /// The development build that works standalone without a choice (`dev-no-login`).
    pub dev_no_login: bool,
    pub work_mode: WorkModeState,
    /// The core's account of the login; empty in the standalone mode.
    pub account: Option<Account>,
    /// Why the person is on the login screen (`login.notice.<code>`).
    pub notice: Option<&'static str>,
    /// A failed renewal (`login.status.<code>`).
    pub status: Option<&'static str>,
    /// New work is refused until the core's ticket is renewed; open terminals go on.
    pub work_paused: bool,
    pub login_waiting: bool,
    /// The last login ended in this error (`login.error.<code>`).
    pub login_error: Option<&'static str>,
    pub server: ServerState,
    /// False when the core keeps its refresh token in memory only.
    pub persistent_store: bool,
    /// The link to the local core.
    pub core: LinkState,
}

struct Inner {
    file: SettingsFile,
    server: Resolved,
    /// The core's login status (`auth.status`, the `auth` event).
    auth: Option<Value>,
    last_emitted: Option<String>,
    /// The screen shown while a change of the work mode is under way: the core stops and the link ends on purpose, and
    /// the page keeps its "restarting" state until the window restarts (or, in the self-test, ends).
    changing: Option<Screen>,
}

pub struct Controller {
    app: AppHandle,
    link: Arc<CoreLink>,
    config_dir: PathBuf,
    env_url: Option<String>,
    /// The work mode of the window's settings. It does not change while the process runs: a change restarts it.
    work: ResolvedWorkMode,
    dev_no_login: bool,
    /// The core keeps its refresh token in the workstation's key store (the installed window only).
    key_store: bool,
    emit_lock: Mutex<()>,
    inner: Mutex<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn api(e: PageError) -> ApiErrorOut {
    ApiErrorOut(e)
}

/// The error of the window's own commands: a code of the window or one the core answered.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct ApiErrorOut(PageError);

impl From<ApiError> for ApiErrorOut {
    fn from(e: ApiError) -> ApiErrorOut {
        ApiErrorOut(e.into())
    }
}

impl ApiErrorOut {
    /// The error's code (the self-test's mode restart reports it).
    #[cfg_attr(not(feature = "ui-selftest"), allow(dead_code))]
    pub fn code(&self) -> &str {
        &self.0.code
    }
}

impl Controller {
    pub fn new(app: AppHandle, link: Arc<CoreLink>, config_dir: PathBuf, work: ResolvedWorkMode, key_store: bool) -> Arc<Controller> {
        let file = settings::load(&config_dir);
        let env_url = std::env::var(settings::ENV_VAR).ok();
        let server = settings::resolve(env_url.as_deref(), &file);
        let this = Arc::new(Controller {
            app,
            link: link.clone(),
            config_dir,
            env_url,
            work,
            dev_no_login: cfg!(feature = "dev-no-login"),
            key_store,
            emit_lock: Mutex::new(()),
            inner: Mutex::new(Inner { file, server, auth: None, last_emitted: None, changing: None }),
        });
        let weak = Arc::downgrade(&this);
        link.on_change(Arc::new(move |change| {
            let Some(me) = weak.upgrade() else { return };
            if let Change::Auth(status) = change {
                lock(&me.inner).auth = Some(status);
            }
            me.emit_if_changed();
        }));
        this
    }

    /// Links the core when the work mode and the server are known; otherwise the page shows the choice or the login
    /// screen with the address field, and no core is started.
    pub fn start(self: &Arc<Self>) {
        self.emit_if_changed();
        if let Some(wanted) = self.wanted() {
            let link = self.link.clone();
            tauri::async_runtime::spawn(async move { link.connect(wanted).await });
        }
    }

    /// The mode in force: the core's when its configuration binds it, else the window's.
    fn mode(&self) -> Option<WorkMode> {
        if self.dev_no_login {
            return Some(WorkMode::Standalone);
        }
        match self.core_pins() {
            Some(core) => Some(if core.mode == "server" { WorkMode::Server } else { WorkMode::Standalone }),
            None => self.work.mode,
        }
    }

    /// The core's work mode when its configuration binds it.
    fn core_pins(&self) -> Option<CoreMode> {
        self.link.core_mode().filter(|m| !m.changeable)
    }

    /// The server address in force.
    fn server_url(&self) -> Result<String, UrlError> {
        if let Some(server) = self.core_pins().and_then(|c| c.server) {
            return Ok(server);
        }
        lock(&self.inner).server.url.clone()
    }

    /// The mode the core is to work in; `None` while there is nothing to link (no choice, no address).
    fn wanted(&self) -> Option<Wanted> {
        match self.mode()? {
            WorkMode::Standalone => Some(Wanted { server: None, key_store: self.key_store }),
            WorkMode::Server => self.server_url().ok().map(|url| Wanted { server: Some(url), key_store: self.key_store }),
        }
    }

    fn auth_field<'a>(auth: &'a Option<Value>, key: &str) -> Option<&'a Value> {
        auth.as_ref().and_then(|a| a.get(key))
    }

    pub fn snapshot(&self) -> AppState {
        let core = self.link.state();
        let mode = self.mode();
        let pinned = self.core_pins();
        let inner = lock(&self.inner);
        let linked = matches!(core, LinkState::Linked { .. });
        let logged_in = matches!(Self::auth_field(&inner.auth, "state").and_then(Value::as_str), Some("valid" | "expired_renewing"));
        let screen = match mode {
            _ if inner.changing.is_some() => inner.changing.unwrap_or(Screen::Starting),
            None => Screen::ModeChoice,
            Some(WorkMode::Standalone) if linked => Screen::Workspace,
            Some(WorkMode::Standalone) => Screen::Starting,
            Some(WorkMode::Server) if inner.server.url.is_err() && pinned.is_none() => Screen::Login,
            Some(WorkMode::Server) if linked && logged_in => Screen::Workspace,
            Some(WorkMode::Server) if linked => Screen::Login,
            Some(WorkMode::Server) => Screen::Starting,
        };
        let on_workspace = screen == Screen::Workspace;
        let server_mode = mode == Some(WorkMode::Server);
        let account = Self::auth_field(&inner.auth, "account").filter(|_| on_workspace && server_mode).and_then(|a| {
            Some(Account {
                id: a.get("user_id")?.as_str()?.chars().take(8).collect(),
                name: a.get("name").and_then(Value::as_str).map(str::to_string),
                roles: a.get("roles").and_then(Value::as_array).map(|r| r.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),
            })
        });
        let refusal = Self::auth_field(&inner.auth, "refusal").is_some_and(|r| !r.is_null());
        AppState {
            screen,
            dev_no_login: self.dev_no_login,
            work_mode: self.work_mode_state(pinned.as_ref()),
            account,
            notice: None,
            status: None,
            work_paused: on_workspace && server_mode && refusal,
            login_waiting: server_mode && Self::auth_field(&inner.auth, "login_waiting").and_then(Value::as_bool).unwrap_or(false),
            login_error: None,
            server: self.server_state(&inner, pinned.as_ref()),
            persistent_store: !server_mode || Self::auth_field(&inner.auth, "refresh_token").and_then(|t| t.get("place")).and_then(Value::as_str) != Some("window"),
            core,
        }
    }

    fn work_mode_state(&self, pinned: Option<&CoreMode>) -> WorkModeState {
        if self.dev_no_login {
            return WorkModeState { value: None, source: Source::None, editable: false, error: None };
        }
        if let Some(core) = pinned {
            let value = Some(if core.mode == "server" { WorkMode::Server } else { WorkMode::Standalone });
            return WorkModeState { value, source: Source::Core, editable: false, error: self.work.error };
        }
        WorkModeState { value: self.work.mode, source: self.work.source, editable: self.work.source != Source::Environment, error: self.work.error }
    }

    fn server_state(&self, inner: &Inner, pinned: Option<&CoreMode>) -> ServerState {
        if let Some(server) = pinned.and_then(|c| c.server.clone()) {
            return ServerState { url: Some(server), source: Source::Core, error: None, editable: false };
        }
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

    /// Sends the state to the page when it differs from the last one sent.
    pub fn emit_if_changed(&self) {
        let _order = lock(&self.emit_lock);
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

    fn begin_login(&self) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        // The login view (a later work package) opens the core's `auth.begin` address in a view of the window.
        Err(ApiError::new("login_view_unavailable").into())
    }

    async fn set_server_url(self: &Arc<Self>, input: &str) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        if self.env_url.as_deref().is_some_and(|v| !v.trim().is_empty()) {
            return Err(ApiError::new("server_url_from_environment").into());
        }
        if self.core_pins().is_some() || self.snapshot().screen == Screen::Workspace {
            return Err(ApiError::new("server_url_locked").into());
        }
        let url = settings::validate_server_url(input).map_err(|e| ApiError::new(e.code()))?;
        if lock(&self.inner).server.url.as_deref() == Ok(url.as_str()) {
            return Ok(());
        }
        // The core of the old server writes the new one and stops; the window links it again.
        if matches!(self.link.state(), LinkState::Linked { .. }) {
            self.link.call_json(CORE_WORK_MODE_SET, mode_change(Some(&url), self.key_store)).await.map_err(api)?;
            self.link.close_and_wait_stopped().await.map_err(|e| ApiError::with("core_not_stopped", json!({ "detail": e })))?;
        }
        let file = SettingsFile { server_url: Some(url.clone()), ..lock(&self.inner).file.clone() };
        settings::save(&self.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
        {
            let mut inner = lock(&self.inner);
            inner.file = file;
            inner.server = Resolved { url: Ok(url), source: Source::File };
            inner.auth = None;
        }
        self.start();
        Ok(())
    }

    /// Changes the work mode: the local core records the change, writes its setting and stops, the window's setting is
    /// written, and the window restarts in the new mode. A build with `ui-selftest` and `PARTNERIT_UI_SELFTEST=1` stops
    /// its core and answers instead of restarting (a restart would replace the process the test reads the report
    /// from), unless the restart test asks for the real restart.
    pub(crate) async fn set_work_mode(self: &Arc<Self>, input: &str) -> Result<(), ApiErrorOut> {
        if self.work.source == Source::Environment {
            return Err(ApiError::new("work_mode_from_environment").into());
        }
        if self.core_pins().is_some() {
            return Err(ApiError::new("work_mode_locked").into());
        }
        let new = WorkMode::parse(input).ok_or_else(|| ApiError::new("work_mode_invalid"))?;
        if self.mode() == Some(new) {
            return Ok(());
        }
        let linked = matches!(self.link.state(), LinkState::Linked { .. });
        if linked {
            let change = match new {
                WorkMode::Standalone => mode_change(None, false),
                WorkMode::Server => match self.server_url() {
                    Ok(url) => mode_change(Some(&url), self.key_store),
                    // No address yet: the core records the change and stops; the window asks for the address.
                    Err(_) => json!({ "mode": "server" }),
                },
            };
            let shown = self.snapshot().screen;
            lock(&self.inner).changing = Some(shown);
            if let Err(e) = self.link.call_json(CORE_WORK_MODE_SET, change).await {
                lock(&self.inner).changing = None;
                return Err(api(e));
            }
        }
        // The window's setting is written as soon as the core has taken the change, before the core has stopped: the
        // core ends everything it runs on its way out, and the restart must find the new mode.
        let file = SettingsFile { work_mode: Some(new.as_str().to_string()), ..lock(&self.inner).file.clone() };
        let saved = settings::save(&self.config_dir, &file);
        if saved.is_ok() {
            lock(&self.inner).file = file;
        }
        if linked {
            if let Err(e) = self.link.close_and_wait_stopped().await {
                eprintln!("[PartnerIT] the core did not stop after the change of the work mode: {e}");
            }
        }
        if let Err(e) = saved {
            // The core has changed and stopped already: the restart links it again in the mode it now has.
            eprintln!("[PartnerIT] the window's setting of the work mode was not saved: {e}");
            if !linked {
                lock(&self.inner).changing = None;
                return Err(ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })).into());
            }
        }
        if crate::selftest::enabled() && crate::selftest::mode_restart_target().is_none() {
            crate::selftest::shut_down(&self.app);
            return Ok(());
        }
        crate::selftest::restart_begins();
        self.app.restart()
    }

    async fn logout(&self) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        self.link.call_json("auth.logout", Value::Null).await.map_err(api)?;
        Ok(())
    }
}

// ---- commands of the page

#[tauri::command]
pub fn app_state(controller: State<'_, Arc<Controller>>) -> AppState {
    controller.snapshot()
}

/// Opens the login of the server mode in the window's login view.
#[tauri::command]
pub fn login_start(controller: State<'_, Arc<Controller>>) -> Result<(), ApiErrorOut> {
    controller.begin_login()
}

/// Ends a login in progress. The login view keeps no state of its own yet, so there is nothing to end.
#[tauri::command]
pub fn login_cancel() {}

/// Logs the core out: the server is told, and everything the core runs ends.
#[tauri::command]
pub async fn logout(controller: State<'_, Arc<Controller>>) -> Result<(), ApiErrorOut> {
    controller.inner().clone().logout().await
}

/// Changes the work mode (`standalone` or `server`) and restarts the window in it; see `Controller::set_work_mode`.
#[tauri::command]
pub async fn work_mode_set(controller: State<'_, Arc<Controller>>, mode: String) -> Result<(), ApiErrorOut> {
    controller.inner().clone().set_work_mode(&mode).await
}

/// Stores a new server address (only while logged out and when neither `PARTNERIT_SERVER_URL` nor the core's
/// configuration sets it) and links the core with it.
#[tauri::command]
pub async fn server_url_set(controller: State<'_, Arc<Controller>>, url: String) -> Result<(), ApiErrorOut> {
    controller.inner().clone().set_server_url(&url).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_change_sent_to_the_core_names_the_mode_and_the_token_place() {
        assert_eq!(mode_change(None, true), json!({ "mode": "standalone" }));
        assert_eq!(mode_change(Some("https://a.example"), true), json!({ "mode": "server", "server": "https://a.example", "refresh_token": "key-store" }));
        assert_eq!(mode_change(Some("https://a.example"), false), json!({ "mode": "server", "server": "https://a.example" }));
    }

    #[test]
    fn development_and_self_test_runs_keep_their_settings_out_of_the_home() {
        let platform = Some(PathBuf::from("/home/u/.config/app"));
        assert_eq!(config_dir(Isolation::User, None, platform.clone(), PathBuf::from("/tmp"), "u"), platform);
        assert_eq!(config_dir(Isolation::User, None, None, PathBuf::from("/tmp"), "u"), None);
        let dev = config_dir(Isolation::Private { selftest: false }, None, platform.clone(), PathBuf::from("/tmp"), "alice").unwrap();
        assert_eq!(dev, PathBuf::from("/tmp/partnerit-dev-alice/app/config"));
        let test = config_dir(Isolation::Private { selftest: true }, Some(PathBuf::from("/tmp/run1")), platform, PathBuf::from("/tmp"), "alice").unwrap();
        assert_eq!(test, PathBuf::from("/tmp/run1/config"));
    }

    #[test]
    fn the_screen_names_serialise_as_the_page_reads_them() {
        assert_eq!(serde_json::to_value(Screen::ModeChoice).unwrap(), "mode_choice");
        assert_eq!(serde_json::to_value(Source::Core).unwrap(), "core");
        let failed = serde_json::to_value(LinkState::Failed { code: "core_not_started".into(), detail: "x".into() }).unwrap();
        assert_eq!(failed, json!({ "state": "failed", "code": "core_not_started", "detail": "x" }));
    }
}
