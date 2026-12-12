//! What the page shows and the window's settings of the work mode and the server.
//!
//! The window chooses the work mode and the server (its settings file and the `PARTNERIT_WORK_MODE` and
//! `PARTNERIT_SERVER_URL` overrides, `settings.rs`) and has its local core work in them ([`CoreLink::connect`]); the
//! login, the ticket and the work are the core's. The window links its active core from the list of cores
//! (`cores.rs`): the local core found at the start, or a registered remote core, which is used only when it works in
//! the window's work mode and with its server. The state the page reads (`app_state`, the event `app-state`) is
//! made from the window's settings, the link and the core's login status (`auth.status` and the core's `auth`
//! event, `partnerit-app/crates/link/PROTOCOL.md` section 5.6).
//!
//! Screens: the choice of the work mode while none is chosen (no core is started before it); the registration of a
//! core while the list of cores is empty (no local core was found and none is registered); in the server mode the
//! login screen while the core is not logged in or no server address is known (no core is started without one), the
//! workspace once the core's ticket is valid; in the standalone mode the workspace once the core is linked; the
//! start-up screen while the core is being linked (and while it cannot be, with the reason in `core`).
//!
//! A change of the work mode or of the server goes to the local core (never to a remote one), which records `work_mode_changed`, writes the
//! setting and stops; a change of the mode then restarts the window, a change of the server links the core again.
//! A setting the core's system file locks (or its command line sets) is read-only here (`source` `core`).
//!
//! The login: `login_start` asks the core for the authorization request and shows it in the login view
//! (`login_view.rs`), whose redirect goes to the core; `login_cancel` closes the view; `logout` logs the core out
//! (`auth.logout`). The window keeps the copy of a core's refresh token when the core keeps its own in memory
//! (`token_copy.rs`).
//!
//! Single sign-on (`sso.rs`): when the active core of the server mode is not signed in, or refused the window's copy of
//! its refresh token, the window signs it in by delegation from another core of its list that is signed in with the
//! same server and user, each in turn over a helper link (the local core first). The state is `delegation` in the
//! page's state. Only when no core could sign it in does the person sign in interactively on the login screen.

use crate::core_link::{Change, CoreLink, CoreMode, Endpoint, LinkMark, LinkState, PageError, Wanted};
use crate::cores::{self, Cores};
use crate::sso;
use crate::error::ApiError;
use crate::login_view::{LoginView, Outcome};
use crate::token_copy::{Place, TokenCopies};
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
    /// No core is on the list: the registration of a core (`cores.rs`).
    CoreSetup,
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
    /// The link to the active core.
    pub core: LinkState,
    /// The id of the active core on the list of cores (`cores_list`); `None` while there is none.
    pub active_core: Option<String>,
    /// The single sign-on of the active core by delegation from another core of the list (`sso.rs`); `None` while the
    /// window has not tried it on this core.
    pub delegation: Option<Delegation>,
}

/// The single sign-on of the active core, as the page shows it.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct Delegation {
    /// `signing_in` (the window is signing the core in through another core), `signed_in` (done), or `failed` (no
    /// signed-in core could sign it in: the person signs in interactively).
    pub state: &'static str,
    /// The id on the list of cores of the core that signed it in, or is being asked.
    pub through: Option<String>,
    /// Why it failed: `sso_no_signed_in_core` (no core of the list is signed in with this server and user), or the
    /// refusal of the last core tried (`PROTOCOL.md` section 5.6; `unknown_window_key` and `window_key_revoked` mean
    /// the window's key is not accepted for delegations).
    pub code: Option<String>,
}

/// The window's single sign-on attempts on the active core.
#[derive(Default)]
struct SsoState {
    /// The link and the reason (the copy of the refresh token was refused) of the last attempt: one attempt per link
    /// and reason.
    tried: Option<(LinkMark, bool)>,
    /// The link on which the window answered the core's question for its copy of the refresh token.
    copy_answered: Option<LinkMark>,
    shown: Option<Delegation>,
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
    /// Why the login screen is shown (`login.notice.<code>`): set by the window's logout, cleared by the next login.
    notice: Option<&'static str>,
    /// How the last login in the view ended, when it failed (`login.error.<code>`).
    login_error: Option<&'static str>,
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
    login: Arc<LoginView>,
    copies: Arc<TokenCopies>,
    cores: Arc<Cores>,
    /// The last list of cores sent to the page (`cores-changed`).
    cores_emitted: Mutex<Option<String>>,
    sso: Mutex<SsoState>,
}

/// The page's code (`login.error.<code>`) of the core's error at the end of a login.
fn login_error_code(core: &str) -> &'static str {
    match core {
        "network" | "server_status" => "unreachable",
        "login_timeout" | "no_login_in_progress" => "timeout",
        "device_refused" => "device_refused",
        "rejected" | "authorization_denied" => "refused",
        "protocol" | "ticket_invalid" | "issuer_mismatch" => "protocol",
        "certificate" => "certificate",
        "owner_mismatch" => "owner_mismatch",
        "storage" => "storage",
        _ => "unavailable",
    }
}

/// Where the window keeps its copies of the cores' refresh tokens: the key store for the installed window, files of
/// its private directory for the self-test, memory for a development build.
fn copies_place(installed: bool) -> Place {
    // The self-test's files (selftest_tools.rs).
    #[cfg(feature = "ui-selftest")]
    if let Some(place) = crate::selftest_tools::token_copy_place() {
        return place;
    }
    if installed {
        Place::KeyStore
    } else {
        Place::Memory(Mutex::default())
    }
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
        let cores = Cores::new(&config_dir);
        let this = Arc::new(Controller {
            app,
            link: link.clone(),
            cores,
            cores_emitted: Mutex::new(None),
            config_dir,
            env_url,
            work,
            dev_no_login: cfg!(feature = "dev-no-login"),
            key_store,
            emit_lock: Mutex::new(()),
            inner: Mutex::new(Inner { file, server, auth: None, last_emitted: None, changing: None, notice: None, login_error: None }),
            login: LoginView::new(),
            copies: TokenCopies::new(copies_place(key_store)),
            sso: Mutex::default(),
        });
        let weak = Arc::downgrade(&this);
        link.on_change(Arc::new(move |change| {
            let Some(me) = weak.upgrade() else { return };
            match change {
                Change::Auth(status) => {
                    if let Some(device) = status.get("device_id").and_then(Value::as_str) {
                        me.cores.note_device(device);
                    }
                    me.copies.on_status(&me.link, &status);
                    lock(&me.inner).auth = Some(status.clone());
                    me.consider_sign_in(&status);
                }
                Change::Link => {
                    if !matches!(me.link.state(), LinkState::Linked { .. }) {
                        me.copies.link_changed();
                    }
                }
                Change::RefreshTokenAsked { id, payload } => {
                    let provided = me.copies.on_question(&me.link, &id, &payload);
                    lock(&me.sso).copy_answered = Some(me.link.current_mark());
                    // A copy handed back is judged by the core's next status; without one the core stays as it is.
                    let status = lock(&me.inner).auth.clone();
                    if let (false, Some(status)) = (provided, status) {
                        me.consider_sign_in(&status);
                    }
                    return;
                }
            }
            me.emit_if_changed();
        }));
        this
    }

    /// Signs the active core in by delegation when its status says it needs it (`sso::needs_sign_in`): once per link
    /// and reason, never while the login view is open.
    fn consider_sign_in(self: &Arc<Self>, status: &Value) {
        if self.mode() != Some(WorkMode::Server) || self.login.is_open() {
            return;
        }
        let mark = self.link.current_mark();
        let copy_refused = lock(&self.sso).copy_answered == Some(mark);
        if !sso::needs_sign_in(status, copy_refused) {
            return;
        }
        {
            let mut s = lock(&self.sso);
            if s.tried == Some((mark, copy_refused)) {
                return;
            }
            s.tried = Some((mark, copy_refused));
            s.shown = Some(Delegation { state: "signing_in", through: None, code: None });
        }
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            let outcome = me.sign_in_by_delegation(mark).await;
            if me.link.current_mark() != mark {
                return; // another core or another link: its own attempt decides
            }
            let shown = match outcome {
                Ok(through) => {
                    eprintln!("[PartnerIT] the core was signed in by delegation through the core {through}");
                    Delegation { state: "signed_in", through: Some(through), code: None }
                }
                Err((through, e)) => {
                    eprintln!("[PartnerIT] the core could not be signed in by delegation: {}", e.code);
                    Delegation { state: "failed", through, code: Some(e.code) }
                }
            };
            lock(&me.sso).shown = Some(shown);
            me.emit_if_changed();
        });
    }

    /// The cores of the list that may sign the active one in: the local core first (when it is not the active one),
    /// then the registered cores whose device the window knows, then the others.
    fn delegation_sources(&self) -> Vec<(String, Endpoint)> {
        let active = self.cores.active();
        let mut sources: Vec<(bool, String, Endpoint)> = Vec::new();
        for row in self.cores.view().cores {
            if Some(&row.id) == active.as_ref() {
                continue;
            }
            let Some(endpoint) = self.cores.endpoint(&row.id) else { continue };
            let known = row.id == cores::LOCAL || self.cores.entry(&row.id).is_some_and(|e| e.device_id.is_some());
            sources.push((known, row.id, endpoint));
        }
        sources.sort_by_key(|(known, id, _)| (id != cores::LOCAL, !known));
        sources.into_iter().map(|(_, id, endpoint)| (id, endpoint)).collect()
    }

    /// One single sign-on of the active core: each candidate core in turn over a helper link, until one signs it in.
    /// The id of the core that did; else the last core tried and the reason.
    async fn sign_in_by_delegation(&self, mark: LinkMark) -> Result<String, (Option<String>, PageError)> {
        let target = self.link.link_end().map_err(|e| (None, e))?;
        let mut last = (None, PageError::new("sso_no_signed_in_core"));
        for (id, endpoint) in self.delegation_sources() {
            if self.link.current_mark() != mark || self.login.is_open() {
                return Err((None, PageError::new("sso_cancelled")));
            }
            {
                let mut s = lock(&self.sso);
                s.shown = Some(Delegation { state: "signing_in", through: Some(id.clone()), code: None });
            }
            self.emit_if_changed();
            let helper = match self.link.helper_link(&endpoint).await {
                Ok(end) => end,
                Err(e) => {
                    eprintln!("[PartnerIT] the core {id} was not reached for a delegation: {}", e.code);
                    continue;
                }
            };
            let result = sso::sign_in(&target, &helper, self.link.key()).await;
            if result.is_ok() {
                // The delegating core renewed its ticket for the delegation: its refresh token rotated.
                self.copies.copy_from(&helper).await;
            }
            helper.close();
            match result {
                Ok(_) => return Ok(id),
                // The window's key is not accepted for delegations: no other core can help.
                Err(e) if sso::KEY_REFUSALS.contains(&e.code.as_str()) => return Err((Some(id), e)),
                Err(e) if e.code == "sso_source_not_signed_in" => {}
                Err(e) => last = (Some(id), e),
            }
        }
        Err(last)
    }

    /// Looks for the local core, chooses the active core and links it when the work mode and the server are known;
    /// otherwise the page shows the choice, the registration of a core or the login screen with the address field, and
    /// no core is started.
    pub fn start(self: &Arc<Self>) {
        let endpoint = self.cores.found(self.link.detect_local());
        self.link_core(endpoint);
    }

    /// The list of cores.
    pub fn cores(&self) -> &Arc<Cores> {
        &self.cores
    }

    /// Ends the current link and links `endpoint` (the active core of the list), when the work mode allows a link.
    fn link_core(self: &Arc<Self>, endpoint: Option<Endpoint>) {
        self.login.cancel();
        lock(&self.inner).auth = None;
        lock(&self.sso).shown = None;
        self.copies.link_changed();
        self.link.switch_to(endpoint);
        self.emit_if_changed();
        if self.link.endpoint().is_none() {
            return;
        }
        if let Some(wanted) = self.wanted() {
            let link = self.link.clone();
            tauri::async_runtime::spawn(async move { link.connect(wanted).await });
        }
    }

    /// Looks for the local core again; links the chosen core when the window had none.
    pub(crate) fn detect_cores(self: &Arc<Self>) -> cores::View {
        let local = self.link.detect_local();
        if self.link.endpoint().is_some() {
            // The linked core stays the active one.
            self.cores.note_local(local);
            self.emit_if_changed();
        } else {
            let endpoint = self.cores.found(local);
            self.link_core(endpoint);
        }
        self.cores.view()
    }

    /// Makes a core of the list the active one and links it; the core linked before goes on without a window.
    pub(crate) async fn activate_core(self: &Arc<Self>, id: &str) -> Result<cores::View, ApiErrorOut> {
        let endpoint = self.cores.activate(id).map_err(api)?;
        self.link_core(Some(endpoint));
        Ok(self.cores.view())
    }

    /// Links the active core again, as it is on the list; the list and the settings file stay as they are.
    pub(crate) fn retry_link(self: &Arc<Self>) -> Result<cores::View, ApiErrorOut> {
        let endpoint = self.link.endpoint().ok_or_else(|| api(PageError::new("core_not_found")))?;
        // While the window links a broken link again, "Try again" only ends the pause: the login and the window
        // session stay.
        if !self.link.reconnect_now() {
            self.link_core(Some(endpoint));
        }
        Ok(self.cores.view())
    }

    /// Pairs with a WSS core with the typed code and puts it on the list (see `cores.rs`); it becomes active when the
    /// page asks so or no core is active.
    pub(crate) async fn register_wss(self: &Arc<Self>, request: cores::WssRequest, code: String) -> Result<cores::View, ApiErrorOut> {
        let (target, name) = cores::wss_target(&request).map_err(api)?;
        let code = partnerit_link::PairingCode::parse(&code).ok_or_else(|| api(PageError::new("pairing_code_invalid")))?;
        let paired = cores::pair_wss(self.link.dialer(), &target, &code, &self.link.remote_hello()).await.map_err(|e| api(cores::handshake_error(&e)))?;
        let entry = cores::wss_entry(&target, name, paired);
        let id = entry.id.clone();
        let replaced = self.cores.active().as_deref() == Some(id.as_str());
        self.cores.put(entry).map_err(api)?;
        if request.activate || replaced || self.cores.active().is_none() {
            // A new pairing of the active core replaces its pinned authority: it is linked again with the new one.
            return self.activate_core(&id).await;
        }
        self.emit_if_changed();
        Ok(self.cores.view())
    }

    /// Puts an SSH core on the list.
    pub(crate) async fn register_ssh(self: &Arc<Self>, request: cores::SshRequest) -> Result<cores::View, ApiErrorOut> {
        let entry = cores::ssh_entry(&request).map_err(api)?;
        let id = entry.id.clone();
        self.cores.put(entry).map_err(api)?;
        if request.activate || self.cores.active().is_none() {
            return self.activate_core(&id).await;
        }
        self.emit_if_changed();
        Ok(self.cores.view())
    }

    /// Revokes the window's key on a registered core over its link (`core_window_unpair`), then removes the core from
    /// the list with the window's copy of its refresh token. A core that cannot be reached is removed only with
    /// `force`; its key then stays accepted there. The local core is found at every start and is not removed.
    pub(crate) async fn unregister_core(self: &Arc<Self>, id: &str, force: bool) -> Result<Value, ApiErrorOut> {
        if id == cores::LOCAL {
            return Err(api(PageError::new("core_local_not_removable")));
        }
        let entry = self.cores.entry(id).ok_or_else(|| api(PageError::new("core_not_found")))?;
        let active = self.cores.active().as_deref() == Some(id);
        let revoked = match entry.endpoint() {
            Some(Endpoint::Wss { .. }) if active && matches!(self.link.state(), LinkState::Linked { .. }) => {
                self.link.call_json(cores::UNPAIR, Value::Null).await.map(|v| v["revoked"].as_bool().unwrap_or(false))
            }
            Some(Endpoint::Wss { target, authority }) => match cores::link_wss(self.link.dialer(), &target, &authority, &self.link.remote_hello()).await {
                Ok((_, end, _questions)) => cores::unpair(&end).await,
                Err(e) => Err(cores::handshake_error(&e)),
            },
            Some(Endpoint::Ssh { .. }) if active && matches!(self.link.state(), LinkState::Linked { .. }) => {
                self.link.call_json(cores::UNPAIR, Value::Null).await.map(|v| v["revoked"].as_bool().unwrap_or(false))
            }
            Some(Endpoint::Ssh { destination, options, forward_agent }) => match self.link.link_ssh(&partnerit_link::process::Ssh { destination, options, forward_agent }, None, true).await {
                Ok((_, end, _questions)) => cores::unpair(&end).await,
                Err(e) => Err(cores::handshake_error(&e)),
            },
            Some(Endpoint::Local) | None => Err(PageError::new("core_not_found")),
        };
        let revoked = match revoked {
            Ok(r) => r,
            Err(e) if !force => return Err(api(PageError { code: "core_not_unpaired".into(), data: json!({ "reason": e.code, "detail": e.data }) })),
            Err(e) => {
                eprintln!("[PartnerIT] the core {id} is removed without revoking the window's key: {}", e.code);
                false
            }
        };
        if let Some(device) = &entry.device_id {
            self.copies.forget(device);
        }
        let next = self.cores.remove(id).map_err(api)?;
        if active {
            self.link_core(next);
        } else {
            self.emit_if_changed();
        }
        Ok(json!({ "revoked": revoked }))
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

    /// The local core's work mode when its configuration binds it (a remote core never sets the window's mode).
    fn core_pins(&self) -> Option<CoreMode> {
        self.link.core_mode().filter(|m| !m.changeable && self.link.is_local())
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

    /// The login screen's notice from the core's status (`ended`, PROTOCOL.md 5.6): why the core's last login ended
    /// everything, for an end the window did not ask for itself (a revocation on the server, a logout by another window).
    fn ended_notice(auth: &Option<Value>) -> Option<&'static str> {
        match Self::auth_field(auth, "ended").and_then(Value::as_str) {
            Some("revoked") => Some("revoked"),
            Some("logout") => Some("logout"),
            _ => None,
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
        // A link that broke and is being linked again keeps the workspace: the terminals keep their last picture.
        let linked = core.keeps_workspace();
        let logged_in = matches!(Self::auth_field(&inner.auth, "state").and_then(Value::as_str), Some("valid" | "expired_renewing"));
        let no_core = self.link.endpoint().is_none();
        let screen = match mode {
            _ if inner.changing.is_some() => inner.changing.unwrap_or(Screen::Starting),
            None => Screen::ModeChoice,
            Some(_) if no_core => Screen::CoreSetup,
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
            notice: if screen == Screen::Login { inner.notice.or_else(|| Self::ended_notice(&inner.auth)) } else { None },
            status: None,
            work_paused: on_workspace && server_mode && refusal,
            login_waiting: server_mode && self.login.is_open(),
            login_error: if screen == Screen::Login { inner.login_error } else { None },
            server: self.server_state(&inner, pinned.as_ref()),
            persistent_store: !server_mode || Self::auth_field(&inner.auth, "refresh_token").and_then(|t| t.get("place")).and_then(Value::as_str) != Some("window"),
            core,
            active_core: self.cores.active().filter(|_| !no_core),
            delegation: lock(&self.sso).shown.clone().filter(|_| server_mode),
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

    /// Sends the state and the list of cores to the page when they differ from the last ones sent.
    pub fn emit_if_changed(&self) {
        let _order = lock(&self.emit_lock);
        let cores = self.cores.view();
        let text = serde_json::to_string(&cores).unwrap_or_default();
        let changed = {
            let mut last = lock(&self.cores_emitted);
            let changed = last.as_deref() != Some(text.as_str());
            *last = Some(text);
            changed
        };
        if changed {
            crate::page::emit(&self.app, "cores-changed", cores);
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

    /// Asks the core for a login and shows it in the login view.
    async fn begin_login(self: &Arc<Self>) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        let server = self.server_url().map_err(|e| ApiError::new(e.code()))?;
        {
            let mut inner = lock(&self.inner);
            inner.notice = None;
            inner.login_error = None;
        }
        let me = Arc::downgrade(self);
        let on_end = Arc::new(move |outcome: Outcome| {
            let Some(me) = me.upgrade() else { return };
            lock(&me.inner).login_error = match outcome {
                Outcome::Completed(_) => None,
                Outcome::Cancelled => Some("cancelled"),
                Outcome::Failed(code) => {
                    eprintln!("[PartnerIT] the core did not complete the login: {code}");
                    Some(login_error_code(&code))
                }
            };
            me.emit_if_changed();
        });
        let begun = self.login.begin(&self.app, &self.link, &server, on_end).await;
        self.emit_if_changed();
        begun.map_err(api)
    }

    /// Closes the login view.
    fn cancel_login(&self) {
        if self.login.cancel() {
            lock(&self.inner).login_error = Some("cancelled");
        }
        self.emit_if_changed();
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
        self.login.cancel();
        // The local core of the old server writes the new one and stops; the window links it again. A remote core is
        // never reconfigured: linked again, it is used only when it works with the new server.
        if matches!(self.link.state(), LinkState::Linked { .. }) && self.link.is_local() {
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
        self.link_core(self.link.endpoint());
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
        // Only the local core takes the change; a remote core of the other mode is then not used.
        let linked = matches!(self.link.state(), LinkState::Linked { .. }) && self.link.is_local();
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

    /// Logs the linked core out (`auth.logout`: the server revokes its refresh token and the core ends everything it
    /// runs) and deletes the window's copy of that token.
    async fn logout(&self) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        self.login.cancel();
        let device = Self::auth_field(&lock(&self.inner).auth, "device_id").and_then(Value::as_str).map(str::to_string);
        self.link.call_json("auth.logout", Value::Null).await.map_err(api)?;
        if let Some(device) = device {
            self.copies.forget(&device);
        }
        {
            let mut inner = lock(&self.inner);
            inner.notice = Some("logout");
            inner.login_error = None;
        }
        self.emit_if_changed();
        Ok(())
    }
}

// ---- commands of the page

#[tauri::command]
pub fn app_state(controller: State<'_, Arc<Controller>>) -> AppState {
    controller.snapshot()
}

/// Opens the login of the server mode in the window's login view (async: a window is made, which a synchronous command
/// must not do on Windows).
#[tauri::command]
pub async fn login_start(controller: State<'_, Arc<Controller>>) -> Result<(), ApiErrorOut> {
    controller.inner().clone().begin_login().await
}

/// Ends a login in progress: the login view closes.
#[tauri::command]
pub fn login_cancel(controller: State<'_, Arc<Controller>>) {
    controller.cancel_login()
}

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
    fn the_core_s_login_errors_have_the_page_s_codes() {
        assert_eq!(login_error_code("network"), "unreachable");
        assert_eq!(login_error_code("login_timeout"), "timeout");
        assert_eq!(login_error_code("rejected"), "refused");
        assert_eq!(login_error_code("device_refused"), "device_refused");
        assert_eq!(login_error_code("issuer_mismatch"), "protocol");
        assert_eq!(login_error_code("owner_mismatch"), "owner_mismatch");
        assert_eq!(login_error_code("certificate"), "certificate");
        assert_eq!(login_error_code("something_new"), "unavailable");
    }

    #[test]
    fn the_core_s_end_of_the_login_gives_the_login_screen_s_notice() {
        let status = |ended: Value| Some(json!({ "state": "logged_out", "ended": ended }));
        assert_eq!(Controller::ended_notice(&status(json!("revoked"))), Some("revoked"));
        assert_eq!(Controller::ended_notice(&status(json!("logout"))), Some("logout"));
        assert_eq!(Controller::ended_notice(&status(Value::Null)), None);
        assert_eq!(Controller::ended_notice(&status(json!("something_new"))), None);
        assert_eq!(Controller::ended_notice(&None), None);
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
        assert_eq!(serde_json::to_value(Screen::CoreSetup).unwrap(), "core_setup");
        assert_eq!(serde_json::to_value(Source::Core).unwrap(), "core");
        let failed = serde_json::to_value(LinkState::failed("core_not_started", "x")).unwrap();
        assert_eq!(failed, json!({ "state": "failed", "code": "core_not_started", "detail": "x" }));
    }
}
