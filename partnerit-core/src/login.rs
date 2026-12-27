//! The login of a core in the server mode: the core is the OAuth public client of its device (`partnerit_auth`).
//!
//! - **Commands** (`ui.call` on the link, handled by [`call`] in `requests.rs` before the services' commands, so neither
//!   the services' command table nor an agent's MCP call can reach them):
//!   - `auth.status` answers [`Status`];
//!   - `auth.begin` registers the device at its first login (named `<host> (<account>)`, with the host and the account
//!     as labels) and answers `{url}`, the authorization request with PKCE; the window shows it in its login view;
//!   - `auth.complete {callback}` takes the address the login view was redirected to, checks it and exchanges the code;
//!     a login by another user than the device's owner is refused (`owner_mismatch`);
//!   - single sign-on by delegation (another core of the same user signed in without typing):
//!     `auth.challenge` (the target core) registers the device when it has none, keeps a fresh PKCE verifier and
//!     answers `{device_id, code_challenge}`; `auth.delegate {client_id, code_challenge, window_key, signed_at,
//!     signature}` (a signed-in core) renews its own ticket and passes the window's signed request on to the server,
//!     answering `{code, expires_in}`; `auth.complete_delegated {code, user?}` (the target) redeems the code with its
//!     verifier and answers the status; a code for another person than `user` is refused. The window signs every delegation with its window key; this core has none and cannot
//!     sign one;
//!   - `auth.logout` ends everything the core runs and revokes its refresh token; answers `{server_revoked}`. With a valid
//!     ticket the work ends first, so that the logout record is uploaded while the server still takes it ([`Login::logout`]);
//!   - `auth.refresh_token` answers `{device_id, rotation, refresh_token}` to the window that keeps the copy (only when
//!     the core keeps its refresh token in memory, see below).
//!
//!   In the standalone mode every `auth.*` command answers `standalone`.
//! - **The ticket** is cached in the data directory and renewed by a thread of its own, also with no window attached.
//! - **The login gate** is the services' [`Gate`]: every tool call and every new terminal needs a valid ticket. An
//!   expired ticket that cannot be renewed refuses new work and ends nothing; a revoked device or a disabled user (the
//!   server refuses the renewal) and the logout end everything: the services' sessions and agents, and the terminals.
//! - **The refresh token's place** ([`RefreshTokenPlace`]): the workstation's key store, or memory with a copy in the
//!   window. In memory, every rotation raises `rotation` and is announced by the event `auth` (the status, no token);
//!   the window then fetches the token with `auth.refresh_token`. After a restart the core asks the attached window for
//!   its copy with the link question `refresh_token` (choices `provide`, with the token as the answer's secret value,
//!   and `none`), and takes it only while it holds none.
//! - **A revoked window's copy**: after a window key was revoked, the login thread closes that window's link and makes every
//!   copy useless, on the server too (`AuthManager::retire_copies`): the core goes on with a new token, which the attached
//!   window fetches as after a renewal. Without the server it tries again until it succeeds, also after a restart. A core
//!   without a refresh token and a valid ticket cannot ask the server for it: it says so in its log and in `revoked_copy`, and
//!   does it after the next login. A copy may be from a time when the core kept its token in the window, so a core with a key
//!   store does the same.
//!   A core that has just restarted waits a while for the attached window's copy ([`COPY_WAIT`]), so that the login
//!   can go on; without one its ticket stays valid until it runs out, and then a login is needed.
//!
//! **A server address that starts with http** on another computer (`partnerit_auth::server_address_allowed`) is one a core was
//! configured with before the rule: the core starts, keeps its data and what runs, and starts new work while its ticket is valid. It
//! sends nothing to the server (no login, no renewal, no relay, no synchronisation), and says why in its log and in
//! `renewal_failed` (`server_url_insecure`).
//!
//! Every change of the login state is the event `auth` with the [`Status`].

use crate::key_changes::KeyChanges;
use crate::link_ui::LinkUi;
use partnerit_auth::{AuthConfig, AuthEvent, AuthManager, DelegationRequest, EndReason, EventSink, FlowError, KeyringTokenStore, MemoryTokenStore, Secret, SessionState, SystemClock, TokenStore};
use partnerit_services::error::ApiError;
use partnerit_services::gate::Gate;
use partnerit_services::rt;
use partnerit_services::services::Services;
use partnerit_services::ui::UiPort;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

/// The event of every change of the login state; its payload is the [`Status`].
pub const EVENT: &str = "auth";
/// The link question that asks the window for its copy of the refresh token.
pub const REFRESH_TOKEN_QUESTION: &str = "refresh_token";
/// The key store's service name of the core's refresh token (the account part names the server).
const KEYRING_SERVICE: &str = "partnerit-core";
/// How often the ticket is looked at by default (`AuthManager::tick` asks for "every few seconds").
pub const TICK: Duration = Duration::from_secs(5);
/// How many ticks a core that holds no refresh token waits for a window's copy before it retires the copies without one.
/// Two minutes and not the rest of the ticket (up to a day): until then the revoked window's copy still works on the server.
const COPY_WAIT: u32 = 24;
/// [`Status::revoked_copy`]: the core is not signed in, so it cannot ask the server to make the copy useless.
pub const NEEDS_LOGIN: &str = "needs_login";
/// How many ticks pass between two attempts to retire the copies.
const RETIRE_RETRY: u32 = 6;

/// Where a core keeps its refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshTokenPlace {
    /// The workstation's key store: the core on the person's own computer. When the key store cannot be used, the
    /// core keeps the token as [`RefreshTokenPlace::Window`] does.
    KeyStore,
    /// Memory only, with the copy in the attached window: a core on another computer (a jumphost), so that no refresh
    /// token is stored there.
    Window,
}

impl RefreshTokenPlace {
    /// The value of `--refresh-token`.
    pub fn parse(text: &str) -> Option<RefreshTokenPlace> {
        match text {
            "key-store" => Some(RefreshTokenPlace::KeyStore),
            "window" => Some(RefreshTokenPlace::Window),
            _ => None,
        }
    }
}

/// What a core in the server mode is started with.
pub struct LoginSettings {
    /// The server's address (`https://…`), also the issuer of the tickets.
    pub server: String,
    pub refresh_token: RefreshTokenPlace,
    /// How often the ticket is looked at ([`TICK`]).
    pub tick: Duration,
    /// The memory the refresh token is kept in when the window holds the copy (tests pass their own to look into it).
    pub memory: Arc<MemoryTokenStore>,
    /// Adjusts the login's configuration (tests shorten its intervals).
    pub adjust: Option<Arc<dyn Fn(&mut AuthConfig) + Send + Sync>>,
}

impl LoginSettings {
    pub fn new(server: impl Into<String>, refresh_token: RefreshTokenPlace) -> LoginSettings {
        LoginSettings { server: server.into(), refresh_token, tick: TICK, memory: Arc::new(MemoryTokenStore::new()), adjust: None }
    }
}

/// The login state as the window sees it (`auth.status`, the event `auth`). Holds no token.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Status {
    /// `server` (the standalone mode has no login and answers `standalone` instead).
    pub mode: &'static str,
    pub server: String,
    /// `logged_out`, `valid`, `expired_renewing` or `login_required`.
    pub state: &'static str,
    /// Null when new work may start, else the login gate's refusal (`ticket_expired`, `login_required`,
    /// `not_logged_in`).
    pub refusal: Option<&'static str>,
    pub device_id: Option<String>,
    /// The user the device is bound to (its first login's).
    pub owner: Option<String>,
    pub account: Option<Account>,
    /// A login begun with `auth.begin` and not completed yet.
    pub login_waiting: bool,
    /// The short code of the login that waits, which the server's login page shows too, so that the person can match the
    /// page to their window ([`partnerit_auth::login_code`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_code: Option<String>,
    /// Why the last login ended everything on the core (`revoked`: the server refused the device or the user;
    /// `logout`), until the next `auth.begin` or login; null otherwise. The window's login screen says why from it.
    pub ended: Option<&'static str>,
    /// Why the last renewal of the ticket failed (`network`, `server_status`, `storage`, or another code of
    /// `partnerit_auth`), while it is retried; `server_url_insecure` for as long as the core runs with such an address; null once a renewal or a login succeeds and after a logout or a revocation. The window's
    /// status bar says it quietly: the work goes on.
    pub renewal_failed: Option<&'static str>,
    /// Set while the copy of this core's login that a revoked window may hold can still be valid on the server, and why:
    /// [`NEEDS_LOGIN`], or the code of the last attempt's error (`network`, …), which is made again. A new login of the core
    /// ends it, or an administrator who revokes the core's device on the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_copy: Option<&'static str>,
    pub refresh_token: TokenStatus,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Account {
    pub user_id: String,
    pub name: Option<String>,
    pub roles: Vec<String>,
    /// Seconds since the epoch.
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TokenStatus {
    /// Where the token is kept in fact: `key_store`, or `window` (also when the key store could not be used).
    pub place: RefreshTokenPlace,
    /// Whether the core holds a refresh token now.
    pub held: bool,
    /// Grows with every token the server issues to this core; the window fetches the token when it differs from the
    /// rotation of its copy. Counted from the core's start.
    pub rotation: u64,
}

/// The login of one core.
pub struct Login {
    auth: Arc<AuthManager>,
    server: String,
    place: RefreshTokenPlace,
    rotation: AtomicU64,
    login_waiting: AtomicBool,
    /// [`Status::login_code`], kept from the last `auth.begin`.
    login_code: Mutex<Option<String>>,
    /// The person's logout is ending the work of this core: nothing starts the services again meanwhile.
    logging_out: AtomicBool,
    gate: Weak<Gate>,
    /// A delegated login is being completed: its `LoggedIn` is not an interactive login.
    delegated_login: AtomicBool,
    /// [`Status::ended`].
    ended: Mutex<Option<&'static str>>,
    /// [`Status::renewal_failed`].
    renewal_failed: Mutex<Option<&'static str>>,
    /// [`Status::revoked_copy`].
    revoked_copy: Mutex<Option<&'static str>>,
    /// A hand-back question is open on the current link.
    asking: AtomicBool,
    stop: Arc<AtomicBool>,
    renewal: Mutex<Option<std::thread::JoinHandle<()>>>,
    ui: Arc<LinkUi>,
    /// The journal of the window keys, and what closes the links of revoked ones ([`Login::watch_keys`]).
    keys: Mutex<Option<Arc<WatchedKeys>>>,
    me: OnceLock<Weak<Login>>,
}

impl Login {
    /// Opens the login from the data directory's caches (no network), wires it to the login gate and the end of
    /// everything, and starts the renewal thread. Blocks on the key store; call it from a blocking thread.
    pub fn start(settings: LoginSettings, data_dir: &std::path::Path, host: &str, account: &str, gate: &Arc<Gate>, services: &Arc<Services>, ui: &Arc<LinkUi>) -> Result<Arc<Login>, String> {
        let LoginSettings { server, refresh_token, tick, memory, adjust } = settings;
        let server = server.trim_end_matches('/').to_string();
        let (store, place): (Arc<dyn TokenStore>, RefreshTokenPlace) = match refresh_token {
            RefreshTokenPlace::KeyStore => {
                let store = KeyringTokenStore::new(KEYRING_SERVICE, format!("refresh-token {server}"));
                // Without a Secret Service (Linux) or with a locked store `load` fails: memory, with the copy in the window.
                match store.load() {
                    Ok(_) => (Arc::new(store), RefreshTokenPlace::KeyStore),
                    Err(e) => {
                        eprintln!("[PartnerIT] the key store is not usable ({e}); the refresh token is kept in memory with a copy in the window");
                        (memory, RefreshTokenPlace::Window)
                    }
                }
            }
            RefreshTokenPlace::Window => (memory, RefreshTokenPlace::Window),
        };
        let mut config = AuthConfig::new(server.clone(), data_dir);
        config.device_name = format!("{host} ({account})");
        config.device_host = Some(host.to_string());
        config.device_account = Some(account.to_string());
        if let Some(adjust) = &adjust {
            adjust(&mut config);
        }
        let slot: Arc<OnceLock<Weak<Login>>> = Arc::new(OnceLock::new());
        let sink: EventSink = {
            let (slot, gate, services) = (slot.clone(), Arc::downgrade(gate), Arc::downgrade(services));
            Arc::new(move |event| {
                let login = slot.get().and_then(Weak::upgrade);
                on_event(login.as_ref(), &gate, &services, event);
            })
        };
        let auth = Arc::new(AuthManager::new(config, Arc::new(SystemClock), store, sink).map_err(|e| format!("the login could not be opened: {e}"))?);
        if partnerit_auth::server_address_allowed(&server) {
            gate.set_server_url(Some(server.clone()));
        } else {
            // Without an address the services start no synchronisation.
            eprintln!("[PartnerIT] {server}: {}", crate::config::INSECURE_SERVER);
        }
        gate.set_auth(Some(auth.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let login = Arc::new(Login {
            auth: auth.clone(),
            server,
            place,
            rotation: AtomicU64::new(0),
            login_waiting: AtomicBool::new(false),
            login_code: Mutex::new(None),
            logging_out: AtomicBool::new(false),
            gate: Arc::downgrade(gate),
            delegated_login: AtomicBool::new(false),
            ended: Mutex::new(None),
            renewal_failed: Mutex::new(None),
            revoked_copy: Mutex::new(None),
            asking: AtomicBool::new(false),
            stop: stop.clone(),
            renewal: Mutex::new(None),
            ui: ui.clone(),
            keys: Mutex::new(None),
            me: OnceLock::new(),
        });
        let _ = login.me.set(Arc::downgrade(&login));
        let _ = slot.set(Arc::downgrade(&login));
        let of = Arc::downgrade(&login);
        let renewal = std::thread::Builder::new()
            .name("partnerit-login".into())
            .spawn(move || {
                let mut copies = Copies::default();
                while !stop.load(Ordering::SeqCst) {
                    auth.tick();
                    if let Some(login) = of.upgrade() {
                        login.retire_copies(&mut copies);
                    }
                    std::thread::park_timeout(tick);
                }
            })
            .map_err(|e| format!("the renewal thread could not start: {e}"))?;
        *login.renewal.lock().unwrap_or_else(|p| p.into_inner()) = Some(renewal);
        Ok(login)
    }

    /// From now on the login retires the copies of the refresh token when `changes` holds a revocation. `close_revoked`
    /// closes the links of revoked keys: it runs first, so a revoked window is not told the new token.
    pub(crate) fn watch_keys(&self, changes: KeyChanges, close_revoked: impl Fn() + Send + Sync + 'static) {
        *self.keys.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(WatchedKeys { changes, close_revoked: Box::new(close_revoked) }));
    }

    /// One look at the mark of [`KeyChanges::copies_to_retire`], on the login thread.
    fn retire_copies(&self, copies: &mut Copies) {
        let Some(keys) = self.keys.lock().unwrap_or_else(|p| p.into_inner()).clone() else { return };
        let WatchedKeys { changes, close_revoked } = &*keys;
        let Some(mark) = changes.copies_to_retire() else {
            *copies = Copies::default();
            self.set_revoked_copy(None);
            return;
        };
        copies.ticks += 1;
        if copies.ticks < copies.next {
            return;
        }
        // A key store that does not answer now is an error of the attempt below, not a core without a token.
        let held = self.auth.refresh_token().map_or(true, |t| t.is_some());
        let retired = match retire_step(self.place, self.auth.device_id().is_some(), held, self.auth.may_start_work().is_ok(), copies.ticks) {
            RetireStep::NoCopy => Ok(true),
            RetireStep::Wait => return,
            RetireStep::NeedsLogin => {
                if copies.said != Some(NEEDS_LOGIN) {
                    copies.said = Some(NEEDS_LOGIN);
                    eprintln!("[PartnerIT] a window key was revoked, and the copy of this core's login that the window may hold can still be valid on the server: this core is not signed in, so it cannot make the copy useless. It does so after the next login of this core; an administrator can revoke the core's device on the server before that.");
                }
                self.set_revoked_copy(Some(NEEDS_LOGIN));
                return;
            }
            RetireStep::Retire => {
                close_revoked();
                self.auth.retire_copies()
            }
        };
        match retired {
            Ok(kept) => {
                if let Err(e) = changes.copies_retired(&mark) {
                    eprintln!("[PartnerIT] the mark of the revoked window keys could not be removed: {e}");
                }
                self.set_revoked_copy(None);
                if !kept {
                    eprintln!("[PartnerIT] a window key was revoked while this core held no refresh token: every copy of it is useless now, and the core needs a login when its ticket runs out");
                }
            }
            Err(e) => {
                copies.next = copies.ticks + RETIRE_RETRY;
                if copies.said != Some(e.code()) {
                    copies.said = Some(e.code());
                    eprintln!("[PartnerIT] a window key was revoked, but the copy of this core's refresh token that the window may hold is still good ({}); trying again. An administrator can revoke the core on the server.", e.code());
                }
                self.set_revoked_copy(Some(e.code()));
            }
        }
    }

    pub fn auth(&self) -> &Arc<AuthManager> {
        &self.auth
    }

    /// Where the refresh token is kept in fact.
    pub fn place(&self) -> RefreshTokenPlace {
        self.place
    }

    /// The core does not talk to its server (see the module).
    fn insecure(&self) -> bool {
        !partnerit_auth::server_address_allowed(&self.server)
    }

    /// The server's host and port, the only destination of `relay.open`; `None` when the address has no host, or the
    /// core does not talk to it.
    pub fn server_address(&self) -> Option<(String, u16)> {
        if self.insecure() {
            return None;
        }
        let url = url::Url::parse(&self.server).ok()?;
        let host = match url.host()? {
            url::Host::Domain(d) => d.to_string(),
            url::Host::Ipv4(a) => a.to_string(),
            url::Host::Ipv6(a) => a.to_string(),
        };
        Some((host, url.port_or_known_default()?))
    }

    /// Stops the renewal thread and waits for it (the core is stopping): no renewal runs after the core stopped. Call
    /// it from a thread that may block.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let renewal = self.renewal.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(renewal) = renewal {
            renewal.thread().unpark();
            let _ = renewal.join();
        }
        // What closes the links holds the services; a stopped login keeps nothing of them.
        *self.keys.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    fn set_ended(&self, ended: Option<&'static str>) {
        *self.ended.lock().unwrap_or_else(|e| e.into_inner()) = ended;
    }

    fn set_renewal_failed(&self, code: Option<&'static str>) {
        *self.renewal_failed.lock().unwrap_or_else(|e| e.into_inner()) = code;
    }

    /// Told to the windows when it changes.
    fn set_revoked_copy(&self, why: Option<&'static str>) {
        if std::mem::replace(&mut *self.revoked_copy.lock().unwrap_or_else(|e| e.into_inner()), why) != why {
            self.announce();
        }
    }

    pub fn status(&self) -> Status {
        let auth = &self.auth;
        let state = match auth.state() {
            SessionState::LoggedOut => "logged_out",
            SessionState::Valid => "valid",
            SessionState::ExpiredRenewing => "expired_renewing",
            SessionState::LoginRequired => "login_required",
        };
        let account = auth.ticket().map(|t| Account { user_id: t.user_id, name: t.name, roles: t.roles, expires_at: t.expires_at });
        Status {
            mode: "server",
            server: self.server.clone(),
            state,
            refusal: auth.may_start_work().err().map(|r| r.code()),
            device_id: auth.device_id(),
            owner: auth.owner(),
            account,
            login_waiting: self.login_waiting.load(Ordering::SeqCst),
            login_code: self.login_waiting.load(Ordering::SeqCst).then(|| self.login_code.lock().unwrap_or_else(|e| e.into_inner()).clone()).flatten(),
            ended: *self.ended.lock().unwrap_or_else(|e| e.into_inner()),
            renewal_failed: if self.insecure() { Some(partnerit_auth::AuthError::InsecureServer.code()) } else { *self.renewal_failed.lock().unwrap_or_else(|e| e.into_inner()) },
            revoked_copy: *self.revoked_copy.lock().unwrap_or_else(|e| e.into_inner()),
            refresh_token: TokenStatus { place: self.place, held: auth.refresh_token().ok().flatten().is_some(), rotation: self.rotation.load(Ordering::SeqCst) },
        }
    }

    /// The person's logout (job-sdw). The services write the logout record and upload what waits before they stop, for
    /// a short time and only while the server answers (`partnerit_services::sync`), and they need the ticket for it: so
    /// they end first, and then the tokens are revoked and dropped. Before, the record waited for the next login. An end
    /// of the login that is not the person's (access revoked) comes as an event with the tokens already gone, and a ticket
    /// that is no longer valid uploads nothing: there the order stays. The work ends within the same limits either way.
    fn logout(&self) -> Result<partnerit_auth::LogoutOutcome, partnerit_auth::AuthError> {
        if self.auth.may_start_work().is_ok() {
            if let Some(gate) = self.gate.upgrade() {
                self.logging_out.store(true, Ordering::SeqCst);
                self.set_ended(Some("logout"));
                gate.end_all(EndReason::Logout);
            }
        }
        let outcome = self.auth.logout();
        self.logging_out.store(false, Ordering::SeqCst);
        outcome
    }

    fn announce(&self) {
        partnerit_services::ui::emit(&*self.ui as &dyn UiPort, EVENT, self.status());
    }

    /// A window's link was attached: a core that keeps its refresh token in memory and has none (it restarted) asks the
    /// window for its copy.
    pub fn on_attach(&self) {
        if self.insecure() || self.place != RefreshTokenPlace::Window || self.auth.device_id().is_none() || self.auth.owner().is_none() {
            return;
        }
        if self.auth.refresh_token().ok().flatten().is_some() || self.asking.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(me) = self.me.get().and_then(Weak::upgrade) else { return };
        rt::spawn(async move {
            let payload = serde_json::value::to_raw_value(&json!({ "server": me.server, "device_id": me.auth.device_id() })).expect("serialises");
            let answer = me.ui.ask_window(REFRESH_TOKEN_QUESTION, &payload).await;
            me.asking.store(false, Ordering::SeqCst);
            let Some(answer) = answer else { return };
            let Some(token) = answer.value.filter(|_| answer.choice == "provide") else { return };
            let auth = me.auth.clone();
            let outcome = rt::spawn_blocking(move || auth.adopt_refresh_token(token)).await;
            match outcome {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => eprintln!("[PartnerIT] the window's copy of the refresh token was not taken: {}", e.code()),
                Err(_) => eprintln!("[PartnerIT] taking the window's copy of the refresh token failed"),
            }
            me.announce();
        });
    }
}

/// See [`Login::watch_keys`].
struct WatchedKeys {
    changes: KeyChanges,
    close_revoked: Box<dyn Fn() + Send + Sync>,
}

/// What one look at the mark of a revocation does ([`Login::retire_copies`]).
#[derive(Debug, PartialEq, Eq)]
enum RetireStep {
    /// The core was never signed in.
    NoCopy,
    /// An attached window may still hand its copy back.
    Wait,
    NeedsLogin,
    Retire,
}

/// `place` is where the token is now. It does not say that no window has a copy: the core may have kept its token in the window
/// before it was started again.
fn retire_step(place: RefreshTokenPlace, registered: bool, held: bool, ticket: bool, ticks: u32) -> RetireStep {
    match () {
        _ if !registered => RetireStep::NoCopy,
        _ if held => RetireStep::Retire,
        _ if place == RefreshTokenPlace::Window && ticks < COPY_WAIT => RetireStep::Wait,
        _ if ticket => RetireStep::Retire,
        _ => RetireStep::NeedsLogin,
    }
}

/// What the login thread remembers while copies are to be retired.
#[derive(Default)]
struct Copies {
    ticks: u32,
    /// The tick of the next attempt.
    next: u32,
    /// The error that was logged.
    said: Option<&'static str>,
}

/// The login's events: the services start with a valid ticket, a revocation or the logout ends everything, and the
/// window hears of every change.
fn on_event(login: Option<&Arc<Login>>, gate: &Weak<Gate>, services: &Weak<Services>, event: AuthEvent) {
    match &event {
        AuthEvent::LoggedIn { .. } | AuthEvent::Renewed { .. } => {
            // A renewal in the middle of the logout starts nothing.
            if let Some(services) = services.upgrade().filter(|_| !login.is_some_and(|l| l.logging_out.load(Ordering::SeqCst))) {
                // The services' login record says how the login came about: typed, delegated or restored.
                let delegated = login.is_some_and(|l| l.delegated_login.load(Ordering::SeqCst));
                if matches!(event, AuthEvent::LoggedIn { .. }) {
                    if delegated {
                        services.note_delegated_login();
                    } else {
                        services.note_interactive_login();
                    }
                }
                services.want();
                rt::spawn(async move { services.start().await });
            }
            if let Some(login) = login {
                login.rotation.fetch_add(1, Ordering::SeqCst);
                login.set_ended(None);
                login.set_renewal_failed(None);
            }
        }
        AuthEvent::RenewalFailed { code, .. } => {
            if let Some(login) = login {
                login.set_renewal_failed(Some(code));
            }
        }
        AuthEvent::RefreshTokenReplaced => {
            if let Some(login) = login {
                login.rotation.fetch_add(1, Ordering::SeqCst);
            }
        }
        // An expired ticket ends nothing; `partnerit_auth` emits only these two, the filter keeps it that way.
        AuthEvent::EndAllSessions { reason: reason @ (EndReason::Revoked | EndReason::Logout) } => {
            if let Some(login) = login {
                login.set_ended(Some(if *reason == EndReason::Revoked { "revoked" } else { "logout" }));
                login.set_renewal_failed(None);
            }
            if let Some(gate) = gate.upgrade() {
                gate.end_all(*reason);
            }
        }
        _ => {}
    }
    if let Some(login) = login {
        login.announce();
    }
}

fn invalid(e: serde_json::Error) -> ApiError {
    ApiError::with("invalid_arguments", json!({ "detail": e.to_string() }))
}

fn flow(e: FlowError) -> ApiError {
    ApiError::new(e.code())
}

fn raw<T: Serialize>(value: &T) -> Box<RawValue> {
    serde_json::value::to_raw_value(value).expect("serialises")
}

/// Runs a command of the login on a blocking thread (`partnerit_auth` blocks on HTTP; the end of everything blocks on
/// the services).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    rt::spawn_blocking(f).await.map_err(|_| ApiError::new("core_error"))
}

/// The `auth.*` commands [`call`] serves, for the core's capabilities (`crate::requests::capabilities`).
pub const COMMANDS: &[&str] = &["auth.status", "auth.begin", "auth.complete", "auth.challenge", "auth.delegate", "auth.complete_delegated", "auth.logout", "auth.refresh_token"];

/// An `auth.*` command of the window. `None` when `login` is the standalone mode's.
pub async fn call(login: Option<&Arc<Login>>, command: &str, args: &RawValue) -> Result<Box<RawValue>, ApiError> {
    let Some(login) = login.cloned() else {
        return Err(ApiError::with("standalone", json!({ "detail": "this core works in the standalone mode: it has no server and no login" })));
    };
    match command {
        "auth.status" => Ok(raw(&login.status())),
        "auth.begin" => {
            let auth = login.auth.clone();
            let begun = blocking(move || {
                let url = auth.begin()?;
                let code = url::Url::parse(&url).ok().and_then(|u| partnerit_auth::login_code(&u));
                Ok::<_, FlowError>((url, code))
            });
            let (url, code) = begun.await?.map_err(flow)?;
            *login.login_code.lock().unwrap_or_else(|e| e.into_inner()) = code;
            login.login_waiting.store(true, Ordering::SeqCst);
            login.set_ended(None);
            login.announce();
            Ok(raw(&json!({ "url": url })))
        }
        "auth.complete" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                callback: String,
            }
            let a: A = serde_json::from_str(args.get()).map_err(invalid)?;
            let auth = login.auth.clone();
            let outcome = blocking(move || auth.complete(&a.callback)).await?;
            // A callback of another login leaves this one open; every other outcome ends it.
            if !matches!(outcome, Err(FlowError::NotThisLogin)) {
                login.login_waiting.store(false, Ordering::SeqCst);
                login.announce();
            }
            outcome.map_err(flow)?;
            Ok(raw(&login.status()))
        }
        "auth.challenge" => {
            let auth = login.auth.clone();
            let challenge = blocking(move || auth.challenge()).await?.map_err(flow)?;
            Ok(raw(&challenge))
        }
        "auth.delegate" => {
            // The window's signed request, passed on unchanged: this core has no window key and cannot sign one.
            let request: DelegationRequest = serde_json::from_str(args.get()).map_err(invalid)?;
            let auth = login.auth.clone();
            let delegated = blocking(move || auth.delegate(&request)).await?.map_err(flow)?;
            // The code is bound to the target's challenge, which only the target's verifier redeems; neither end logs
            // a command's result.
            Ok(raw(&json!({ "code": delegated.code.expose(), "expires_in": delegated.expires_in })))
        }
        "auth.complete_delegated" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                code: String,
                /// The person the window signs in, when this core has no owner yet.
                #[serde(default)]
                user: Option<String>,
            }
            let a: A = serde_json::from_str(args.get()).map_err(invalid)?;
            let auth = login.auth.clone();
            login.delegated_login.store(true, Ordering::SeqCst);
            let outcome = blocking(move || auth.complete_delegated(&Secret::new(a.code), a.user.as_deref())).await?;
            login.delegated_login.store(false, Ordering::SeqCst);
            outcome.map_err(flow)?;
            Ok(raw(&login.status()))
        }
        "auth.logout" => {
            let outcome = blocking(move || login.logout()).await?.map_err(|e| ApiError::new(e.code()))?;
            Ok(raw(&json!({ "server_revoked": outcome.server_revoked })))
        }
        "auth.refresh_token" => {
            if login.place != RefreshTokenPlace::Window {
                return Err(ApiError::with("refresh_token_in_key_store", json!({ "detail": "this core keeps its refresh token in the workstation's key store" })));
            }
            let auth = login.auth.clone();
            let token = blocking(move || auth.refresh_token()).await?.map_err(|e| ApiError::new(e.code()))?;
            let Some(token) = token else { return Err(ApiError::new("not_logged_in")) };
            // The only answer that carries a refresh token; neither end logs a command's result.
            Ok(raw(&json!({ "device_id": login.auth.device_id(), "rotation": login.rotation.load(Ordering::SeqCst), "refresh_token": token.expose() })))
        }
        _ => Err(ApiError::new("unknown_command")),
    }
}

/// Whether a command of the link is one of the login's.
pub fn is_login_command(command: &str) -> bool {
    command.starts_with("auth.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server retires the copies wherever the core keeps its token now, and a core that cannot ask it says so.
    #[test]
    fn a_mark_of_a_revocation_is_done_in_every_place_of_the_token() {
        use RefreshTokenPlace::{KeyStore, Window};
        for place in [KeyStore, Window] {
            assert_eq!(retire_step(place, true, true, false, 1), RetireStep::Retire, "{place:?}");
            assert_eq!(retire_step(place, true, false, true, COPY_WAIT), RetireStep::Retire, "{place:?}");
            assert_eq!(retire_step(place, true, false, false, COPY_WAIT), RetireStep::NeedsLogin, "{place:?}");
            assert_eq!(retire_step(place, false, false, false, 1), RetireStep::NoCopy, "{place:?}");
        }
        assert_eq!(retire_step(Window, true, false, false, 1), RetireStep::Wait);
        assert_eq!(retire_step(KeyStore, true, false, false, 1), RetireStep::NeedsLogin, "no window hands a copy to a key store");
    }
}
