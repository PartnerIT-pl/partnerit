//! What the page shows and the window's settings of the work mode and the server.
//!
//! The window chooses the work mode and the server (its settings file and the `PARTNERIT_WORK_MODE` and
//! `PARTNERIT_SERVER_URL` overrides, `settings.rs`) and has its local core work in them ([`CoreLink::connect`]); the
//! login, the ticket and the work are the cores'. The window links the cores of its list of cores (`cores.rs`, all
//! links open at once, `links.rs`): the local core found at the start, and registered remote cores, each used only
//! when it works in the window's work mode and with its server. The active core is the one whose workspace the page
//! shows. The state the page reads (`app_state`, the event `app-state`) is made from the window's settings, the active
//! core's link and its login status (`auth.status` and the core's `auth` event,
//! `partnerit-app/crates/link/PROTOCOL.md` section 5.6); the list of cores carries every core's link and login.
//!
//! Screens: the choice of the work mode while none is chosen (no core is started before it); the registration of a
//! core while the list of cores is empty (no local core was found and none is registered); in the server mode the
//! login screen while the active core is not logged in or no server address is known (no core is started without
//! one), the workspace once its ticket is valid; in the standalone mode the workspace once the active core is linked;
//! the start-up screen while it is being linked (and while it cannot be, with the reason in `core`).
//!
//! A change of the work mode or of the server goes to the local core (never to a remote one), which records
//! `work_mode_changed`, writes the setting and stops; a change of the mode then restarts the window, a change of the
//! server links every core again. A setting the core's system file locks (or its command line sets) is read-only here
//! (`source` `core`).
//!
//! The login: `login_start` asks the active core for the authorization request and shows it in the login view
//! (`login_view.rs`), whose redirect goes to that core; `login_cancel` closes the view; `logout` logs every linked core
//! of the server mode out (`auth.logout`: each core ends everything it runs). The window keeps a copy of the refresh
//! token of each core that keeps its own in memory (`token_copy.rs`).
//!
//! Single sign-on (`sso.rs`): when a linked core of the server mode is not signed in, or refused the window's copy of
//! its refresh token, the window signs it in by delegation from another linked core that is signed in with the same
//! server and user, each in turn over the window's own links (the local core first), and tries again whenever another
//! core becomes signed in. Every core's attempt is the `delegation` of its row of the list of cores, and its result the `login`
//! of its row. Only when no core could sign it in does the person sign in interactively on the login screen.

use crate::log_file::window_log;
use crate::core_link::{Change, CoreLink, CoreMode, Endpoint, LinkMark, LinkState, PageError, Wanted};
use crate::cores::{self, Cores};
use crate::links::Links;
use crate::sso;
use crate::error::ApiError;
use crate::login_view::{LoginView, Outcome};
use crate::logins::{DeviceOf, Hold, Logins};
use crate::token_copy::{Place, TokenCopies};
use crate::mode::{self, Isolation};
use crate::settings::{self, Resolved, ResolvedWorkMode, SettingsFile, Source, UrlError, WorkMode};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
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
    /// The whole user id: what the records of the knowledge base name their author by (`created_by`).
    pub user_id: String,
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
    /// The short code of the login that waits; the server's login page shows the same one, so the person sees that the
    /// page belongs to this window. `None` when no login waits, or the core is older than the code.
    pub login_code: Option<String>,
    /// The last login ended in this error (`login.error.<code>`).
    pub login_error: Option<&'static str>,
    pub server: ServerState,
    /// False when the core keeps its refresh token in memory only.
    pub persistent_store: bool,
    /// The link to the active core (every core's link is on its row of the list of cores).
    pub core: LinkState,
    /// The id of the active core on the list of cores (`cores_list`); `None` while there is none.
    pub active_core: Option<String>,
}

/// The single sign-on of a core, as the page shows it.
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

/// The window's single sign-on attempts on one core.
#[derive(Default)]
struct SsoState {
    /// The link and the reason (the copy of the refresh token was refused) of the last attempt: one attempt per link
    /// and reason, until another core becomes signed in or the core's login is ended on purpose.
    tried: Option<(LinkMark, bool)>,
    /// The number of the attempt whose result counts: an attempt that was forgotten while it ran has an older one.
    attempt: u64,
    /// The link on which the window answered the core's question for its copy of the refresh token.
    copy_answered: Option<LinkMark>,
    shown: Option<Delegation>,
}

impl SsoState {
    /// The core's login was ended on purpose: an attempt from before it says nothing now, and it does not stand in the
    /// way of the one after the next login, which may come on the same link.
    fn forget_attempt(&mut self) {
        self.tried = None;
        self.shown = None;
        self.attempt += 1;
    }

    /// Shows `d` of the attempt `attempt`; false when that attempt no longer counts.
    fn show(&mut self, attempt: u64, d: Delegation) -> bool {
        let counts = self.attempt == attempt;
        if counts {
            self.shown = Some(d);
        }
        counts
    }
}

/// The single sign-on of each core, by core id.
type SsoStates = Mutex<BTreeMap<String, SsoState>>;

/// Keeps what a login status of `core` tells: its device, and the end of its login.
fn note_status(logins: &Logins, sso: &SsoStates, core: &str, status: &Value) {
    logins.on_status(core, status);
    if logins.hold(core).is_some() {
        if let Some(s) = lock(sso).get_mut(core) {
            s.forget_attempt();
        }
    }
}

/// Whether the local core (linked, its work mode known) may still name the server the window works with: a core whose
/// configuration binds the server says so only on its link. Until then the address of the window's settings can be another one,
/// and the records of the logins stay with the server they were for. A linked core that says no mode names no server.
fn mode_awaited(local: Option<(bool, bool)>) -> bool {
    matches!(local, Some((false, false)))
}

/// The person logs out in this window: every core waits for a login.
fn note_logout(logins: &Logins, sso: &SsoStates) {
    logins.logged_out();
    lock(sso).values_mut().for_each(SsoState::forget_attempt);
}

/// Begins a single sign-on of `core` on the link `mark` when its status says it needs one: its number. `None` when it
/// needs none, its login was ended on purpose, or it was tried on this link for this reason.
fn begin_attempt(logins: &Logins, sso: &SsoStates, core: &str, status: &Value, mark: LinkMark) -> Option<u64> {
    let mut all = lock(sso);
    if logins.hold(core).is_some() {
        return None;
    }
    let copy_refused = all.get(core).and_then(|s| s.copy_answered) == Some(mark);
    if !sso::needs_sign_in(status, copy_refused) {
        return None;
    }
    let s = all.entry(core.to_string()).or_default();
    if s.tried == Some((mark, copy_refused)) {
        return None;
    }
    s.tried = Some((mark, copy_refused));
    s.attempt += 1;
    s.shown = Some(Delegation { state: "signing_in", through: None, code: None });
    Some(s.attempt)
}

/// The notice of a logout that did not reach every core.
const LOGOUT_INCOMPLETE: &str = "logout_incomplete";

/// The cores that have a login by the last thing known of them: what they reported, and the logouts they answered. A core
/// that is not linked, or is being linked again, keeps its place here although its status is gone from [`Inner::auth`]:
/// not knowing a login is not a logout.
#[derive(Clone, Default)]
struct HeldLogins(BTreeSet<String>);

impl HeldLogins {
    /// A login that waits for the server (`login_required` without an end) goes on without a password, so it counts.
    fn on_status(&mut self, core: &str, status: &Value) {
        let held = status["mode"] == "server" && status["ended"].is_null() && matches!(status["state"].as_str(), Some("valid" | "expired_renewing" | "login_required"));
        if held {
            self.0.insert(core.to_string());
        } else {
            self.0.remove(core);
        }
    }

    fn logged_out(&mut self, core: &str) {
        self.0.remove(core);
    }

    fn has(&self, core: &str) -> bool {
        self.0.contains(core)
    }
}

struct Inner {
    file: SettingsFile,
    server: Resolved,
    /// The login status of each linked core (`auth.status`, the `auth` event), by core id.
    auth: BTreeMap<String, Value>,
    held: HeldLogins,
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
    links: Arc<Links>,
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
    /// Which core has which device, and which core waits for the person's login (`logins.rs`).
    logins: Logins,
    cores: Arc<Cores>,
    /// The last list of cores sent to the page (`cores-changed`).
    cores_emitted: Mutex<Option<String>>,
    /// The single sign-on of each core, by core id.
    sso: SsoStates,
}

/// The core's code for a server address it does not talk to (`partnerit_auth::AuthError::InsecureServer`).
const CORE_SERVER_INSECURE: &str = "server_url_insecure";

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

/// The error of a login of a device another core of the list has (`errors.<code>`): the page names that core.
fn device_of_another(other: DeviceOf, name: impl Fn(&str) -> Option<String>) -> PageError {
    if other.0 == cores::LOCAL {
        return PageError::new("login_device_of_local_core");
    }
    let core = name(&other.0).unwrap_or(other.0);
    PageError { code: "login_device_of_another_core".into(), data: json!({ "core": core }) }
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

/// A core's login as a row of the list of cores shows it (`cores.rs`): from its status and the window's single sign-on
/// of it. `None` outside the server mode or before the core reported a status. A core whose device was revoked waits for
/// the person's login (`hold`). `revoked_copy` is the core's own word that a revoked window may still hold a copy of its login; the page warns of it.
fn row_login(status: Option<&Value>, delegation: Option<&Delegation>, hold: Option<Hold>) -> Option<Value> {
    let status = status.filter(|s| s["mode"] == "server")?;
    if sso::signed_in(status) {
        let account = &status["account"];
        let name = account["name"].as_str().map(str::to_string).or_else(|| account["user_id"].as_str().map(|u| u.chars().take(8).collect()));
        let through = delegation.filter(|d| d.state == "signed_in").and_then(|d| d.through.clone());
        return Some(json!({ "state": "signed_in", "name": name, "through": through, "revoked_copy": status["revoked_copy"] }));
    }
    let needs = match hold {
        Some(Hold::Revoked) => true,
        Some(Hold::Logout) => false,
        None => delegation.is_some_and(|d| d.state == "failed"),
    };
    Some(json!({ "state": if needs { "needs_login" } else { "signed_out" }, "revoked_copy": status["revoked_copy"] }))
}

impl Controller {
    pub fn new(app: AppHandle, links: Arc<Links>, config_dir: PathBuf, work: ResolvedWorkMode, key_store: bool) -> Arc<Controller> {
        let file = settings::load(&config_dir);
        let env_url = std::env::var(settings::ENV_VAR).ok();
        let server = settings::resolve(env_url.as_deref(), &file);
        let cores = Cores::new(&config_dir);
        for (id, on) in cores.web_local_choices() {
            links.shared().set_web_local(&id, on);
        }
        let copies = TokenCopies::new(copies_place(key_store), cores.recorded_devices());
        let logins = Logins::load(&config_dir, cores.recorded_devices());
        let this = Arc::new(Controller {
            app,
            links: links.clone(),
            cores,
            cores_emitted: Mutex::new(None),
            config_dir,
            env_url,
            work,
            dev_no_login: cfg!(feature = "dev-no-login"),
            key_store,
            emit_lock: Mutex::new(()),
            inner: Mutex::new(Inner { file, server, auth: BTreeMap::new(), held: HeldLogins::default(), last_emitted: None, changing: None, notice: None, login_error: None }),
            login: LoginView::new(),
            copies,
            logins,
            sso: Mutex::default(),
        });
        let weak = Arc::downgrade(&this);
        links.shared().on_change(Arc::new(move |core, change| {
            let Some(me) = weak.upgrade() else { return };
            me.on_link_change(core, change);
        }));
        this
    }

    /// A change on the link of `core`.
    fn on_link_change(self: &Arc<Self>, core: &str, change: Change) {
        let link = self.links.get(core);
        match change {
            Change::Auth(status) => {
                if let Some(link) = &link {
                    self.copies.on_status(link, &status);
                }
                self.note_login(core, &status);
                let before = {
                    let mut inner = lock(&self.inner);
                    inner.held.on_status(core, &status);
                    inner.auth.insert(core.to_string(), status.clone())
                };
                let became_signed_in = sso::signed_in(&status) && !before.as_ref().is_some_and(sso::signed_in);
                self.consider_sign_in(core, &status);
                if became_signed_in {
                    // A new source of delegations: the cores no linked core could sign in before are tried again.
                    self.reconsider_others(core);
                }
            }
            Change::Link => match link.as_ref().map(|l| l.state()) {
                Some(LinkState::Linked { .. }) => {}
                Some(state) => {
                    self.copies.link_changed(core);
                    if state == LinkState::None {
                        // The link was ended or is being made again: the next link reads the login anew.
                        lock(&self.inner).auth.remove(core);
                        lock(&self.sso).remove(core);
                    }
                }
                None => {
                    self.copies.link_changed(core);
                    lock(&self.inner).auth.remove(core);
                    lock(&self.sso).remove(core);
                }
            },
            Change::RefreshTokenAsked { id, payload } => {
                let Some(link) = link else { return };
                // A copy handed back signs the core in: not one whose login was ended on purpose.
                let provided = if self.held(core).is_some() {
                    let _ = link.answer_question_with(&id, "none", None);
                    false
                } else {
                    self.copies.on_question(&link, &id, &payload)
                };
                lock(&self.sso).entry(core.to_string()).or_default().copy_answered = Some(link.current_mark());
                // A copy handed back is judged by the core's next status; without one the core stays as it is.
                let status = lock(&self.inner).auth.get(core).cloned();
                if let (false, Some(status)) = (provided, status) {
                    self.consider_sign_in(core, &status);
                }
                return;
            }
        }
        self.emit_if_changed();
    }

    /// The records of the logins (`logins.rs`) for the server the window works with now.
    fn logins(&self) -> &Logins {
        let local = self.local_link().map(|l| (l.is_linked(), l.core_mode().is_some()));
        if let (Ok(server), false) = (self.server_url(), mode_awaited(local)) {
            self.logins.use_server(&server);
        }
        &self.logins
    }

    /// Why the window does not sign `core` in by itself, if it does not.
    fn held(&self, core: &str) -> Option<Hold> {
        self.logins().hold(core)
    }

    /// Keeps what a login status of `core` tells: its device, and the end of its login.
    fn note_login(&self, core: &str, status: &Value) {
        note_status(self.logins(), &self.sso, core, status);
    }

    /// The device each linked and signed-in core names now, by core.
    fn devices_now(&self) -> BTreeMap<String, String> {
        devices_in_use(&lock(&self.inner).auth, |core| self.links.get(core).is_some_and(|l| l.is_linked()))
    }

    /// Signs the core `core` in by delegation when its status says it needs it (`sso::needs_sign_in`): once per link
    /// and reason, never while the login view is open, and never when its login was ended on purpose (`logins.rs`).
    fn consider_sign_in(self: &Arc<Self>, core: &str, status: &Value) {
        if self.mode() != Some(WorkMode::Server) || self.login.is_open() {
            return;
        }
        let Some(link) = self.links.get(core) else { return };
        let mark = link.current_mark();
        let Some(attempt) = begin_attempt(self.logins(), &self.sso, core, status, mark) else { return };
        let (me, core) = (self.clone(), core.to_string());
        tauri::async_runtime::spawn(async move {
            let outcome = me.sign_in_by_delegation(&link, mark, attempt).await;
            if me.held(&core).is_some() {
                // The person logged out, or the device was revoked, while the core was being signed in: that stands.
                if outcome.is_ok() {
                    me.log_out_core(&link).await;
                }
                me.emit_if_changed();
                return;
            }
            if link.current_mark() != mark {
                return; // another link of the core: its own attempt decides
            }
            let shown = match outcome {
                Ok(through) => {
                    window_log!("the core {core} was signed in by delegation through the core {through}");
                    Delegation { state: "signed_in", through: Some(through), code: None }
                }
                Err((through, e)) => {
                    window_log!("the core {core} could not be signed in by delegation: {}", e.code);
                    Delegation { state: "failed", through, code: Some(e.code) }
                }
            };
            lock(&me.sso).entry(core).or_default().show(attempt, shown);
            me.emit_if_changed();
        });
    }

    /// Tries the single sign-on again on every core but `signed` that needs it: `signed` has just become signed in
    /// and can be the source no core was before.
    fn reconsider_others(self: &Arc<Self>, signed: &str) {
        let waiting: Vec<(String, Value)> = lock(&self.inner).auth.iter().filter(|(c, _)| c.as_str() != signed).map(|(c, s)| (c.clone(), s.clone())).collect();
        for (core, status) in waiting {
            let failed = lock(&self.sso).get(&core).is_some_and(|s| s.shown.as_ref().is_some_and(|d| d.state == "failed"));
            if failed {
                if let Some(s) = lock(&self.sso).get_mut(&core) {
                    s.tried = None;
                }
            }
            self.consider_sign_in(&core, &status);
        }
    }

    /// The linked cores that may sign `target` in: those whose last status is signed in, the local core first. The
    /// window uses its own links to them and opens no other.
    fn delegation_sources(&self, target: &str) -> Vec<Arc<CoreLink>> {
        let auth = lock(&self.inner).auth.clone();
        let mut sources: Vec<Arc<CoreLink>> = self
            .links
            .all()
            .into_iter()
            .filter(|l| l.core_id() != target && l.is_linked() && auth.get(l.core_id()).is_some_and(sso::signed_in))
            .collect();
        sources.sort_by_key(|l| l.core_id() != cores::LOCAL);
        sources
    }

    /// One single sign-on of the core of `target`: each signed-in linked core in turn, until one signs it in. The id
    /// of the core that did; else the last core tried and the reason.
    async fn sign_in_by_delegation(&self, target: &Arc<CoreLink>, mark: LinkMark, attempt: u64) -> Result<String, (Option<String>, PageError)> {
        let target_end = target.link_end().map_err(|e| (None, e))?;
        let now = self.devices_now();
        let mut last = (None, PageError::new("sso_no_signed_in_core"));
        for source in self.delegation_sources(target.core_id()) {
            let id = source.core_id().to_string();
            let asking = Delegation { state: "signing_in", through: Some(id.clone()), code: None };
            if target.current_mark() != mark
                || self.login.is_open()
                || self.held(target.core_id()).is_some()
                || !lock(&self.sso).entry(target.core_id().to_string()).or_default().show(attempt, asking)
            {
                return Err((None, PageError::new("sso_cancelled")));
            }
            self.emit_if_changed();
            let source_end = match source.link_end() {
                Ok(end) => end,
                Err(e) => {
                    window_log!("the core {id} is not linked for a delegation: {}", e.code);
                    continue;
                }
            };
            // The delegating core renews its ticket first; its new refresh token comes as its own `auth` event, and the
            // window copies it from there (`token_copy.rs`).
            let known = sso::Known {
                device: &|device| self.logins().delegation_allowed(target.core_id(), device, &now),
                user: &|owner| self.logins().user_for(target.core_id(), &id, owner),
            };
            match sso::sign_in(&target_end, &source_end, self.links.shared().key(), &known).await {
                Ok(_) => return Ok(id),
                // The window's key is not accepted for delegations: no other core can help.
                Err(e) if sso::KEY_REFUSALS.contains(&e.code.as_str()) => return Err((Some(id), e)),
                Err(e) if e.code == "sso_source_not_signed_in" => {}
                Err(e) => last = (Some(id), e),
            }
        }
        Err(last)
    }

    /// Looks for the local core, chooses the active core and links the cores the window uses at its start, when the
    /// work mode and the server are known; otherwise the page shows the choice, the registration of a core or the
    /// login screen with the address field, and no core is started.
    pub fn start(self: &Arc<Self>) {
        let active = self.cores.found(self.links.shared().detect_local());
        self.links.set_active(active);
        for id in self.cores.to_open() {
            self.open_core(&id);
        }
        self.emit_if_changed();
    }

    /// The display name of a registered core (the local core has none: the page names it).
    pub fn core_name(&self, id: &str) -> Option<String> {
        self.cores.entry(id).map(|e| e.name)
    }

    /// The window's public key in its text form.
    pub async fn window_key(&self) -> Result<String, ApiErrorOut> {
        self.links.shared().ready().await.map_err(api)?;
        Ok(self.links.shared().window_key_text())
    }

    /// The list of cores as the page reads it: every row with the state of its link and its login.
    pub fn cores_view(&self) -> cores::View {
        let mut view = self.cores.view();
        let server_mode = self.mode() == Some(WorkMode::Server);
        let (auth, left) = {
            let inner = lock(&self.inner);
            (inner.auth.clone(), if inner.notice == Some(LOGOUT_INCOMPLETE) { inner.held.clone() } else { HeldLogins::default() })
        };
        let sso = lock(&self.sso);
        for row in &mut view.cores {
            row.link = self.links.get(&row.id).map(|l| l.state());
            let delegation = if server_mode { sso.get(&row.id).and_then(|s| s.shown.clone()) } else { None };
            row.login = if server_mode { row_login(auth.get(&row.id), delegation.as_ref(), self.logins.hold(&row.id)) } else { None };
            row.delegation = delegation;
            row.logout_left = server_mode && left.has(&row.id);
        }
        view
    }

    /// Opens the link of the core `id` of the list, unless the window holds it already; it is linked when the work
    /// mode allows a link.
    fn open_core(self: &Arc<Self>, id: &str) {
        let Some(endpoint) = self.cores.endpoint(id) else { return };
        let link = self.links.ensure(id, endpoint);
        if link.state() == LinkState::None {
            self.connect(link);
        }
    }

    /// Links `link` when the work mode allows a link (and leaves it unlinked otherwise).
    fn connect(self: &Arc<Self>, link: Arc<CoreLink>) {
        if let Some(wanted) = self.wanted() {
            tauri::async_runtime::spawn(async move { link.connect(wanted).await });
        }
    }

    /// Ends the current link of `link` and links its core again from the start, its login read anew.
    fn relink(self: &Arc<Self>, link: Arc<CoreLink>) {
        if Some(link.core_id()) == self.links.active_id().as_deref() {
            // The login view talks to the server over the active core's link.
            self.login.cancel();
        }
        link.reset();
        self.connect(link);
    }

    /// Looks for the local core again; links it when it is new, and chooses an active core when the window had none.
    pub(crate) fn detect_cores(self: &Arc<Self>) -> cores::View {
        let local = self.links.shared().detect_local();
        if self.cores.active().is_some() {
            // The active core stays.
            self.cores.note_local(local);
        } else {
            let active = self.cores.found(local);
            self.links.set_active(active.clone());
            if let Some(id) = active {
                self.open_core(&id);
            }
        }
        if local.found() {
            self.open_core(cores::LOCAL);
        }
        self.emit_if_changed();
        self.cores_view()
    }

    /// Makes a core of the list the active one and links it when the window holds no link to it; the other links stay.
    pub(crate) async fn activate_core(self: &Arc<Self>, id: &str) -> Result<cores::View, ApiErrorOut> {
        self.cores.activate(id).map_err(api)?;
        if self.links.active_id().as_deref() != Some(id) {
            // The login view belongs to the core that was active.
            self.login.cancel();
        }
        self.links.set_active(Some(id.to_string()));
        self.open_core(id);
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Links a core again (`id`, else the active core), as it is on the list; the list and the settings file stay as
    /// they are.
    pub(crate) fn retry_link(self: &Arc<Self>, id: Option<&str>) -> Result<cores::View, ApiErrorOut> {
        let id = self.links.core_or_active(id).ok_or_else(|| api(PageError::new("core_not_found")))?;
        match self.links.get(&id) {
            // While the window links a broken link again, "Try again" only ends the pause: the login and the window
            // session stay.
            Some(link) if link.reconnect_now() => {}
            Some(link) => self.relink(link),
            None if self.cores.endpoint(&id).is_some() => self.open_core(&id),
            None => return Err(api(PageError::new("core_not_found"))),
        }
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Pairs with a WSS core with the typed code and puts it on the list (see `cores.rs`); it becomes active when the
    /// page asks so or no core is active. A new pairing of a core the window holds a link to ends that link first (the
    /// pairing would take the core over from it) and links the core again with the new authority.
    pub(crate) async fn register_wss(self: &Arc<Self>, request: cores::WssRequest, code: String) -> Result<cores::View, ApiErrorOut> {
        let (target, name) = cores::wss_target(&request).map_err(api)?;
        let code = partnerit_link::PairingCode::parse(&code).ok_or_else(|| api(PageError::new("pairing_code_invalid")))?;
        let id = cores::wss_id(&target);
        let was_linked = self.links.get(&id).is_some();
        if was_linked {
            self.links.end(&id);
        }
        let shared = self.links.shared();
        shared.ready().await.map_err(api)?;
        let paired = cores::pair_wss(shared.dialer(), &target, &code, &shared.remote_hello()).await.map_err(|e| api(cores::handshake_error(&e)))?;
        let entry = cores::wss_entry(&target, name, paired, request.connect_at_start);
        self.cores.put_pairing(entry, request.name.as_deref().is_some_and(|n| !n.trim().is_empty())).map_err(api)?;
        if request.activate || self.cores.active().is_none() || self.cores.active().as_deref() == Some(id.as_str()) {
            return self.activate_core(&id).await;
        }
        if was_linked || request.connect_at_start {
            self.open_core(&id);
        }
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Puts an SSH core on the list; an entry of the same destination is replaced, and its link made again.
    pub(crate) async fn register_ssh(self: &Arc<Self>, request: cores::SshRequest) -> Result<cores::View, ApiErrorOut> {
        let entry = cores::ssh_entry(&request).map_err(api)?;
        let id = entry.id.clone();
        let was_linked = self.links.get(&id).is_some();
        if was_linked {
            self.links.end(&id);
        }
        self.cores.put(entry).map_err(api)?;
        if request.activate || self.cores.active().is_none() || self.cores.active().as_deref() == Some(id.as_str()) {
            return self.activate_core(&id).await;
        }
        if was_linked || request.connect_at_start {
            self.open_core(&id);
        }
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Puts an RDP core on the list (`core_register_rdp`), as an SSH core is put there: its first link pairs inside the
    /// RDP connection.
    pub(crate) async fn register_rdp(self: &Arc<Self>, request: cores::RdpRequest) -> Result<cores::View, ApiErrorOut> {
        let entry = cores::rdp_entry(&request).map_err(api)?;
        let id = entry.id.clone();
        let was_linked = self.links.get(&id).is_some();
        if was_linked {
            self.links.end(&id);
        }
        self.cores.put(entry).map_err(api)?;
        if request.activate || self.cores.active().is_none() || self.cores.active().as_deref() == Some(id.as_str()) {
            return self.activate_core(&id).await;
        }
        if was_linked || request.connect_at_start {
            self.open_core(&id);
        }
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Changes the forwarding of a registered SSH core and keeps it (`core_set_forwarding`). The link that is up goes on
    /// with what it was made with; the next link of the core, also the window's reconnect after a break, uses the new
    /// settings.
    pub(crate) fn set_forwarding(&self, id: &str, change: &cores::ForwardingChange) -> Result<cores::ForwardingResult, ApiErrorOut> {
        let entry = self.cores.set_forwarding(id, change).map_err(api)?;
        let link = self.links.get(id);
        if let (Some(link), Some(endpoint)) = (&link, entry.endpoint()) {
            link.set_endpoint(endpoint);
        }
        self.emit_if_changed();
        Ok(cores::ForwardingResult { applies: "next_link", linked: link.is_some_and(|l| l.is_linked()), view: self.cores_view() })
    }

    /// The core the person last connected to host `host_id` through (`connect_core_get`), a window setting.
    pub(crate) fn connect_core(&self, host_id: &str) -> Option<String> {
        lock(&self.inner).file.connect_cores.get(host_id).cloned()
    }

    /// Remembers the core the person connected to host `host_id` through (`connect_core_set`): written to the window's
    /// settings file, under the lock so two choices never lose each other.
    pub(crate) fn set_connect_core(&self, host_id: &str, core_id: &str) -> Result<(), ApiErrorOut> {
        let mut inner = lock(&self.inner);
        let mut file = inner.file.clone();
        if settings::remember_connect_core(&mut file, host_id, core_id).map_err(|()| ApiError::new("settings_invalid"))? {
            settings::save(&self.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
            inner.file = file;
        }
        Ok(())
    }

    /// The agent the person last started on core `core_id` (`agent_choice_get`), a window setting.
    pub(crate) fn agent_choice(&self, core_id: &str) -> Option<settings::AgentChoice> {
        lock(&self.inner).file.agent_choices.get(core_id).cloned()
    }

    /// Remembers the agent the person started on core `core_id` (`agent_choice_set`).
    pub(crate) fn set_agent_choice(&self, core_id: &str, choice: settings::AgentChoice) -> Result<(), ApiErrorOut> {
        let mut inner = lock(&self.inner);
        let mut file = inner.file.clone();
        if settings::remember_agent_choice(&mut file, core_id, choice).map_err(|()| ApiError::new("settings_invalid"))? {
            settings::save(&self.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
            inner.file = file;
        }
        Ok(())
    }

    /// Whether the operating system tells the person that a command waits for approval (`approval_notifications_get`).
    pub(crate) fn approval_notifications(&self) -> settings::Switch {
        lock(&self.inner).file.approval_notifications()
    }

    /// Keeps that choice in the window's settings file (`approval_notifications_set`).
    pub(crate) fn set_approval_notifications(&self, value: settings::Switch) -> Result<(), ApiErrorOut> {
        let mut inner = lock(&self.inner);
        let mut file = inner.file.clone();
        file.set_approval_notifications(value);
        settings::save(&self.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
        inner.file = file;
        Ok(())
    }

    /// A core that left the list: its remembered agent goes with it. A file that cannot be written keeps a stale entry,
    /// which names a directory of a core that is not there and is never read.
    fn forget_agent_choice(&self, core_id: &str) {
        let mut inner = lock(&self.inner);
        if inner.file.agent_choices.remove(core_id).is_some() {
            let _ = settings::save(&self.config_dir, &inner.file);
        }
    }

    /// Keeps whether the registered core `id` is linked at the window's start (`core_set_connect_at_start`).
    pub(crate) fn set_connect_at_start(&self, id: &str, connect: bool) -> Result<cores::View, ApiErrorOut> {
        self.cores.set_connect_at_start(id, connect).map_err(api)?;
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Keeps whether the registered core `id` runs its web sessions' browsers on this computer (`core_set_web_local`)
    /// and tells the core at once when it is linked; a core not linked yet is told when it is.
    pub(crate) fn set_web_local(&self, id: &str, on: bool) -> Result<cores::View, ApiErrorOut> {
        self.cores.set_web_local(id, on).map_err(api)?;
        self.links.shared().set_web_local(id, on);
        if let Some(link) = self.links.get(id) {
            link.web_local_changed();
        }
        self.emit_if_changed();
        Ok(self.cores_view())
    }

    /// Revokes the window's key on a registered core (`core_window_unpair`) over the window's link to it, or over a
    /// link made for this when the window holds none; then ends the link and removes the core from the list with the
    /// window's copy of its refresh token. A core that cannot be reached is removed only with `force`, which makes no
    /// link for the revocation; its key then stays accepted there. The local core is found at every start and is not removed.
    pub(crate) async fn unregister_core(self: &Arc<Self>, id: &str, force: bool) -> Result<Value, ApiErrorOut> {
        if id == cores::LOCAL {
            return Err(api(PageError::new("core_local_not_removable")));
        }
        let entry = self.cores.entry(id).ok_or_else(|| api(PageError::new("core_not_found")))?;
        let shared = self.links.shared().clone();
        if !force {
            // "Remove anyway" opens no link, so it does not wait for the key store either.
            shared.ready().await.map_err(api)?;
        }
        let revoked = match (self.links.get(id).filter(|l| l.is_linked()), entry.endpoint()) {
            (Some(link), _) => link.call_json(cores::UNPAIR, Value::Null).await.map(|v| v["revoked"].as_bool().unwrap_or(false)),
            // "Remove anyway" follows an attempt that has just failed: another one would only sign in and wait again.
            (None, Some(_)) if force => Err(PageError::new("core_not_linked")),
            // Not linked now: a link for the revocation alone (no window of this one is attached there to take over).
            (None, Some(Endpoint::Wss { target, authority })) => match cores::link_wss(shared.dialer(), &target, &authority, &shared.remote_hello()).await {
                Ok((_, end, _questions)) => cores::unpair(&end).await,
                Err(e) => Err(cores::handshake_error(&e)),
            },
            (None, Some(Endpoint::Ssh { destination, options, forward_agent, x11 })) => match shared.link_ssh(id, &partnerit_link::process::Ssh { destination, options, forward_agent, x11 }, None, true).await {
                Ok((_, end, _questions)) => cores::unpair(&end).await,
                Err(e) => Err(cores::handshake_error(&e)),
            },
            // A removal starts neither the PowerShell worker nor the core: a core that does not run is `core_not_running`.
            (None, Some(Endpoint::Rdp { target })) => match shared.link_rdp(id, &target, None, crate::rdp_link::LinkAs::AttachOnly).await {
                Ok((_, end, _questions)) => cores::unpair(&end).await,
                Err(e) => Err(cores::handshake_error(&e)),
            },
            (None, Some(Endpoint::Local) | None) => Err(PageError::new("core_not_found")),
        };
        let revoked = match revoked {
            Ok(r) => r,
            Err(e) if !force => return Err(api(PageError { code: "core_not_unpaired".into(), data: json!({ "reason": e.code, "detail": e.data }) })),
            Err(e) => {
                window_log!("the core {id} is removed without revoking the window's key: {}", e.code);
                false
            }
        };
        self.copies.forget(id, None);
        self.links.end(id);
        self.logins.forget(id);
        let was_active = self.links.active_id().as_deref() == Some(id);
        let next = self.cores.remove(id).map_err(api)?;
        self.forget_agent_choice(id);
        if was_active {
            self.login.cancel();
            self.links.set_active(next.clone());
            if let Some(next) = next {
                self.open_core(&next);
            }
        }
        self.emit_if_changed();
        Ok(json!({ "revoked": revoked }))
    }

    /// The window's link to the local core, when it holds one.
    fn local_link(&self) -> Option<Arc<CoreLink>> {
        self.links.get(cores::LOCAL)
    }

    /// The mode in force: the local core's when its configuration binds it, else the window's.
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
        self.local_link().and_then(|l| l.core_mode()).filter(|m| !m.changeable)
    }

    /// The server address in force.
    fn server_url(&self) -> Result<String, UrlError> {
        if let Some(server) = self.core_pins().and_then(|c| c.server) {
            return Ok(server);
        }
        lock(&self.inner).server.url.clone()
    }

    /// The mode the cores are to work in; `None` while there is nothing to link (no choice, no address).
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

    /// The status bar's quiet line from the core's status (`renewal_failed`, PROTOCOL.md 5.6): why the last renewal
    /// failed while the core retries it (`login.status.<code>`); a code the page has no text for reads as `failed`.
    fn renewal_status(auth: &Option<Value>) -> Option<&'static str> {
        match Self::auth_field(auth, "renewal_failed").and_then(Value::as_str)? {
            "network" => Some("network"),
            "server_status" => Some("server_status"),
            "storage" => Some("storage"),
            CORE_SERVER_INSECURE => Some(CORE_SERVER_INSECURE),
            _ => Some("failed"),
        }
    }

    fn auth_field<'a>(auth: &'a Option<Value>, key: &str) -> Option<&'a Value> {
        auth.as_ref().and_then(|a| a.get(key))
    }

    pub fn snapshot(&self) -> AppState {
        let active = self.links.active_id();
        // A core whose device was revoked says why only until it restarts; the window keeps the reason.
        let revoked = active.as_deref().and_then(|a| self.logins.hold(a)).filter(|h| *h == Hold::Revoked).map(|_| "revoked");
        let core = self.links.active().map(|l| l.state()).unwrap_or(LinkState::None);
        let mode = self.mode();
        let pinned = self.core_pins();
        let inner = lock(&self.inner);
        let auth = active.as_ref().and_then(|a| inner.auth.get(a)).cloned();
        // A link that broke and is being linked again keeps the workspace: the terminals keep their last picture.
        let linked = core.keeps_workspace();
        let logged_in = matches!(Self::auth_field(&auth, "state").and_then(Value::as_str), Some("valid" | "expired_renewing"));
        let no_core = active.is_none();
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
        let account = Self::auth_field(&auth, "account").filter(|_| on_workspace && server_mode).and_then(|a| {
            let user_id = a.get("user_id")?.as_str()?;
            Some(Account {
                id: user_id.chars().take(8).collect(),
                user_id: user_id.to_string(),
                name: a.get("name").and_then(Value::as_str).map(str::to_string),
                roles: a.get("roles").and_then(Value::as_array).map(|r| r.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),
            })
        });
        let refusal = Self::auth_field(&auth, "refusal").is_some_and(|r| !r.is_null());
        AppState {
            screen,
            dev_no_login: self.dev_no_login,
            work_mode: self.work_mode_state(pinned.as_ref()),
            account,
            notice: if screen == Screen::Login { inner.notice.or_else(|| Self::ended_notice(&auth)).or(revoked) } else { None },
            status: if on_workspace && server_mode { Self::renewal_status(&auth) } else { None },
            work_paused: on_workspace && server_mode && refusal,
            login_waiting: server_mode && self.login.is_open(),
            login_code: if server_mode && self.login.is_open() { Self::auth_field(&auth, "login_code").and_then(Value::as_str).map(str::to_string) } else { None },
            login_error: if screen == Screen::Login { inner.login_error } else { None },
            server: Self::with_core_refusal(self.server_state(&inner, pinned.as_ref()), &auth),
            persistent_store: !server_mode || Self::auth_field(&auth, "refresh_token").and_then(|t| t.get("place")).and_then(Value::as_str) != Some("window"),
            core,
            active_core: active,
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

    /// The core itself does not talk to its server because of its address: the login screen says so and what to do.
    fn with_core_refusal(mut server: ServerState, auth: &Option<Value>) -> ServerState {
        if server.error.is_none() && Self::renewal_status(auth) == Some(CORE_SERVER_INSECURE) {
            server.error = Some("core_server_url_insecure");
        }
        server
    }

    /// Sends the state and the list of cores to the page when they differ from the last ones sent.
    pub fn emit_if_changed(&self) {
        let _order = lock(&self.emit_lock);
        let cores = self.cores_view();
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
        let left = state.screen != Screen::Workspace;
        crate::page::emit(&self.app, "app-state", state);
        // The main window's page closes its tabs then; the tabs in windows of their own go the same way.
        if left {
            crate::tab_windows::leave_workspace(&self.app, &self.links);
        }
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
        let link = self.links.route(None).map_err(api)?;
        let me = Arc::downgrade(self);
        let core = link.core_id().to_string();
        let on_end = Arc::new(move |outcome: Outcome| {
            let Some(me) = me.upgrade() else { return };
            let login_error = match outcome {
                Outcome::Completed { status, device } => {
                    me.logins().logged_in(&core, &device, &status);
                    // One login signs every core of the window in, also those that waited for it.
                    me.reconsider_others(&core);
                    None
                }
                Outcome::Cancelled => Some("cancelled"),
                Outcome::Failed(code) => {
                    window_log!("the core did not complete the login: {code}");
                    Some(login_error_code(&code))
                }
            };
            lock(&me.inner).login_error = login_error;
            me.emit_if_changed();
        });
        let now = self.devices_now();
        let core = link.core_id();
        let allowed = |device: &str| self.logins().login_allowed(core, device, &now).map_err(|other| device_of_another(other, |id| self.core_name(id)));
        let begun = self.login.begin(&self.app, &link, &server, &allowed, on_end).await;
        self.emit_if_changed();
        // The window's own address passed its check; this is the address in the core's configuration.
        begun.map_err(|e| if e.code == CORE_SERVER_INSECURE { ApiError::new("core_server_url_insecure").into() } else { api(e) })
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
        if let Some(local) = self.local_link().filter(|l| l.is_linked()) {
            local.call_json(CORE_WORK_MODE_SET, mode_change(Some(&url), self.key_store)).await.map_err(api)?;
            local.close_and_wait_stopped().await.map_err(|e| ApiError::with("core_not_stopped", json!({ "detail": e })))?;
        }
        let file = SettingsFile { server_url: Some(url.clone()), ..lock(&self.inner).file.clone() };
        settings::save(&self.config_dir, &file).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
        {
            let mut inner = lock(&self.inner);
            inner.file = file;
            inner.server = Resolved { url: Ok(url), source: Source::File };
            inner.auth.clear();
        }
        lock(&self.sso).clear();
        for link in self.links.all() {
            self.relink(link);
        }
        self.emit_if_changed();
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
        let local = self.local_link().filter(|l| l.is_linked());
        let linked = local.is_some();
        if let Some(local) = &local {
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
            if let Err(e) = local.call_json(CORE_WORK_MODE_SET, change).await {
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
        if let Some(local) = &local {
            if let Err(e) = local.close_and_wait_stopped().await {
                window_log!("the core did not stop after the change of the work mode: {e}");
            }
        }
        if let Err(e) = saved {
            // The core has changed and stopped already: the restart links it again in the mode it now has.
            window_log!("the window's setting of the work mode was not saved: {e}");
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

    /// Logs the core of `link` out (`auth.logout`) and deletes the window's copy of its refresh token.
    async fn log_out_core(&self, link: &CoreLink) -> bool {
        let core = link.core_id().to_string();
        let device = lock(&self.inner).auth.get(&core).and_then(|s| s["device_id"].as_str()).map(str::to_string);
        match link.call_json("auth.logout", Value::Null).await {
            Ok(_) => {
                self.copies.forget(&core, device.as_deref());
                true
            }
            Err(e) => {
                window_log!("the core {core} was not logged out: {}", e.code);
                false
            }
        }
    }

    /// Logs every linked core of the server mode out (`auth.logout`: the server revokes its refresh token and the core
    /// ends everything it runs) and deletes the window's copies of those tokens. From the first of them on the window
    /// signs no core in by itself, until the person logs in again (`logins.rs`). The active core's refusal is the
    /// command's; when another core of the list keeps its login, the login screen says so (`logout_incomplete`) and the
    /// list marks it (`logout_left`), also a core whose link is gone and whose status the window therefore does not have.
    async fn logout(&self) -> Result<(), ApiErrorOut> {
        if self.mode() != Some(WorkMode::Server) {
            return Err(ApiError::new("login_unavailable").into());
        }
        self.login.cancel();
        let active = self.links.route(None).map_err(api)?;
        note_logout(self.logins(), &self.sso);
        let (auth, held) = {
            let inner = lock(&self.inner);
            (inner.auth.clone(), inner.held.clone())
        };
        let mut refused = None;
        for link in self.links.all() {
            let core = link.core_id().to_string();
            let is_active = core == active.core_id();
            let status = auth.get(&core);
            if !is_active && !held.has(&core) && !status.is_some_and(|s| s["mode"] == "server") {
                continue;
            }
            if !is_active {
                if self.log_out_core(&link).await {
                    lock(&self.inner).held.logged_out(&core);
                }
                continue;
            }
            let device = status.and_then(|s| s.get("device_id")).and_then(Value::as_str).map(str::to_string);
            match link.call_json("auth.logout", Value::Null).await {
                Ok(_) => {
                    self.copies.forget(&core, device.as_deref());
                    lock(&self.inner).held.logged_out(&core);
                }
                Err(e) => refused = Some(e),
            }
        }
        if let Some(e) = refused {
            return Err(api(e));
        }
        let listed: Vec<String> = self.cores.view().cores.into_iter().map(|c| c.id).collect();
        {
            let mut inner = lock(&self.inner);
            let incomplete = listed.iter().any(|c| inner.held.has(c));
            inner.notice = Some(if incomplete { LOGOUT_INCOMPLETE } else { "logout" });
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

/// The core the person last connected to a registry host through, or none (a window setting; job-w646.14).
#[tauri::command]
pub fn connect_core_get(controller: State<'_, Arc<Controller>>, host_id: String) -> Option<String> {
    controller.connect_core(&host_id)
}

/// Remembers the core the person connected to a registry host through.
#[tauri::command]
pub fn connect_core_set(controller: State<'_, Arc<Controller>>, host_id: String, core_id: String) -> Result<(), ApiErrorOut> {
    controller.set_connect_core(&host_id, &core_id)
}

/// Whether the operating system tells the person that a command waits for approval: `on` (the default) or `off`.
#[tauri::command]
pub fn approval_notifications_get(controller: State<'_, Arc<Controller>>) -> settings::Switch {
    controller.approval_notifications()
}

/// Switches those notifications `on` or `off`, at once: a shown one is withdrawn with `off`.
#[tauri::command]
pub fn approval_notifications_set(controller: State<'_, Arc<Controller>>, notifier: State<'_, crate::approval_notice::Notifier>, value: settings::Switch) -> Result<(), ApiErrorOut> {
    controller.set_approval_notifications(value)?;
    notifier.look();
    Ok(())
}

/// The agent the person last started on a core, or none (a window setting).
#[tauri::command]
pub fn agent_choice_get(controller: State<'_, Arc<Controller>>, on_core: String) -> Option<settings::AgentChoice> {
    controller.agent_choice(&on_core)
}

/// Remembers the agent the person started on a core: its CLI and its directory.
#[tauri::command]
pub fn agent_choice_set(controller: State<'_, Arc<Controller>>, on_core: String, cli: String, directory: String) -> Result<(), ApiErrorOut> {
    controller.set_agent_choice(&on_core, settings::AgentChoice { cli, directory })
}

/// Stores a new server address (only while logged out and when neither `PARTNERIT_SERVER_URL` nor the core's
/// configuration sets it) and links the core with it.
#[tauri::command]
pub async fn server_url_set(controller: State<'_, Arc<Controller>>, url: String) -> Result<(), ApiErrorOut> {
    controller.inner().clone().set_server_url(&url).await
}

/// The devices of the signed-in cores by their last login status, by core. Only of cores that are linked: nothing renews
/// the status of another one (`logins.rs` keeps the device of every core of the list).
fn devices_in_use(auth: &BTreeMap<String, Value>, linked: impl Fn(&str) -> bool) -> BTreeMap<String, String> {
    auth.iter()
        .filter(|(core, status)| sso::signed_in(status) && linked(core))
        .filter_map(|(core, status)| status["device_id"].as_str().map(|d| (core.clone(), d.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_core_that_is_no_longer_linked_keeps_no_device_from_another() {
        let status = |device: &str| json!({ "mode": "server", "state": "valid", "owner": "u-1", "device_id": device });
        let auth: BTreeMap<String, Value> = [("a", "dev-a"), ("b", "dev-b"), ("old", "dev-old")].map(|(c, d)| (c.to_string(), status(d))).into();
        assert!(auth.values().all(sso::signed_in), "the statuses of this test");
        assert_eq!(devices_in_use(&auth, |core| core != "old"), BTreeMap::from([("a", "dev-a"), ("b", "dev-b")].map(|(c, d)| (c.to_string(), d.to_string()))));
    }

    #[test]
    fn a_core_keeps_its_login_until_it_says_otherwise_or_answers_a_logout() {
        let status = |state: &str, ended: Value| json!({ "mode": "server", "state": state, "ended": ended });
        let mut held = HeldLogins::default();
        for state in ["valid", "expired_renewing", "login_required"] {
            held.on_status("b", &status(state, Value::Null));
            assert!(held.has("b"), "{state}");
            held.logged_out("b");
            assert!(!held.has("b"), "a logout the core answered");
        }
        for gone in [status("logged_out", json!("logout")), status("login_required", json!("revoked")), json!({ "mode": "standalone" })] {
            held.on_status("b", &status("valid", Value::Null));
            held.on_status("b", &gone);
            assert!(!held.has("b"), "{gone}");
        }
    }

    #[test]
    fn a_core_whose_device_was_revoked_shows_that_it_needs_a_login() {
        let out = json!({ "mode": "server", "state": "login_required" });
        let shown = |hold| row_login(Some(&out), None, hold).unwrap()["state"].as_str().unwrap().to_string();
        assert_eq!((shown(Some(Hold::Revoked)).as_str(), shown(Some(Hold::Logout)).as_str(), shown(None).as_str()), ("needs_login", "signed_out", "signed_out"));
        let failed = Delegation { state: "failed", through: None, code: None };
        assert_eq!(row_login(Some(&out), Some(&failed), Some(Hold::Logout)).unwrap()["state"], "signed_out", "the person logged out: nothing failed");
        assert_eq!(row_login(Some(&out), Some(&failed), None).unwrap()["state"], "needs_login");
    }

    /// The page warns from this value, and the list is sent again when its text differs from the last one sent.
    #[test]
    fn the_row_of_a_core_says_that_a_revoked_window_may_hold_a_copy_of_its_login() {
        for state in ["valid", "login_required"] {
            let row = |why: Value| row_login(Some(&json!({ "mode": "server", "state": state, "owner": "u-1", "device_id": "dev-a", "account": { "name": "ops" }, "revoked_copy": why })), None, None).unwrap();
            assert_eq!(row(json!("network"))["revoked_copy"], "network", "{state}");
            assert_eq!(row(json!("needs_login"))["revoked_copy"], "needs_login", "{state}");
            assert_ne!(row(json!("network")).to_string(), row(Value::Null).to_string(), "{state}: this value alone makes the list a new one");
            let without = row_login(Some(&json!({ "mode": "server", "state": state, "owner": "u-1", "device_id": "dev-a" })), None, None).unwrap();
            assert_eq!(without["state"] == "signed_in", state == "valid", "both forms of the row");
            assert!(without["revoked_copy"].is_null(), "{state}: a core that says nothing of it");
        }
    }

    #[test]
    fn after_a_logout_the_next_login_signs_a_core_in_again_on_the_same_link() {
        let dir = tempfile::tempdir().unwrap();
        let (logins, sso) = (Logins::load(dir.path(), BTreeMap::new()), SsoStates::default());
        logins.use_server("https://s.example");
        let (a, b) = (cores::LOCAL, "ssh:op@b.example");
        let valid = |device: &str| json!({ "mode": "server", "state": "valid", "owner": "u-1", "device_id": device, "ended": null });
        let out = |ended: Value| json!({ "mode": "server", "state": "logged_out", "owner": null, "device_id": null, "ended": ended });
        let mark = LinkMark::of_test(1, 1);
        let begin = |status: &Value| begin_attempt(&logins, &sso, b, status, mark);
        note_status(&logins, &sso, a, &valid("dev-a"));
        for state in ["signed_in", "failed"] {
            let first = begin(&out(Value::Null)).expect("the first sign-on of the link");
            assert!(begin(&out(Value::Null)).is_none(), "once per link and reason");
            assert!(lock(&sso).get_mut(b).unwrap().show(first, Delegation { state, through: Some(a.into()), code: None }));
            if state == "signed_in" {
                note_status(&logins, &sso, b, &valid("dev-b"));
            }
            note_logout(&logins, &sso);
            note_status(&logins, &sso, b, &out(json!("logout")));
            assert!(begin(&out(json!("logout"))).is_none(), "{state}: not before a login");
            logins.logged_in(a, "dev-a", &valid("dev-a"));
            let second = begin(&out(json!("logout"))).unwrap_or_else(|| panic!("{state}: one login signs every core in"));
            // An attempt from before the logout that ends only now says nothing about this one.
            assert!(!lock(&sso).get_mut(b).unwrap().show(first, Delegation { state: "failed", through: None, code: None }));
            assert_eq!(lock(&sso)[b].shown.as_ref().map(|d| d.state), Some("signing_in"));
            assert!(lock(&sso).get_mut(b).unwrap().show(second, Delegation { state: "signed_in", through: Some(a.into()), code: None }));
            // The next round begins with an attempt that a new source allows.
            lock(&sso).get_mut(b).unwrap().tried = None;
        }
    }

    #[test]
    fn a_login_of_another_core_s_device_names_that_core() {
        let name = |id: &str| (id == "ssh:x").then(|| "Files".to_string());
        assert_eq!(device_of_another(DeviceOf(cores::LOCAL.into()), name).code, "login_device_of_local_core");
        let e = device_of_another(DeviceOf("ssh:x".into()), name);
        assert_eq!((e.code.as_str(), &e.data["core"]), ("login_device_of_another_core", &json!("Files")));
    }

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
    fn the_core_s_failed_renewal_gives_the_status_bar_s_line() {
        let status = |code: Value| Some(json!({ "state": "valid", "renewal_failed": code }));
        assert_eq!(Controller::renewal_status(&status(json!("network"))), Some("network"));
        assert_eq!(Controller::renewal_status(&status(json!("server_status"))), Some("server_status"));
        assert_eq!(Controller::renewal_status(&status(json!("storage"))), Some("storage"));
        assert_eq!(Controller::renewal_status(&status(json!("certificate"))), Some("failed"));
        assert_eq!(Controller::renewal_status(&status(json!("server_url_insecure"))), Some("server_url_insecure"));
        let shown = |renewal: Value, error| Controller::with_core_refusal(ServerState { url: None, source: Source::Core, error, editable: false }, &status(renewal)).error;
        assert_eq!(shown(json!("server_url_insecure"), None), Some("core_server_url_insecure"));
        assert_eq!(shown(json!("server_url_insecure"), Some("server_url_empty")), Some("server_url_empty"), "the window's own address first");
        assert_eq!(shown(json!("network"), None), None);
        assert_eq!(Controller::renewal_status(&status(Value::Null)), None);
        assert_eq!(Controller::renewal_status(&None), None);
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

    /// While the local core is linked again its configuration's server is not known, and the settings may name another one.
    #[test]
    fn the_records_stay_with_their_server_until_the_local_core_says_its_mode() {
        assert!(mode_awaited(Some((false, false))));
        for known in [None, Some((true, true)), Some((false, true)), Some((true, false))] {
            assert!(!mode_awaited(known), "{known:?}");
        }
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
