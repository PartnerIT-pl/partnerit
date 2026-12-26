//! The session: login, offline use of the ticket, background renewal and logout, as a state machine driven by the
//! injected clock and by explicit calls (`tick`, `renew_now`, `begin`, `complete`, `adopt_refresh_token`, `logout`).
//! Nothing here sleeps or starts a thread; the caller calls `tick` every few seconds (from a worker thread: the HTTP
//! calls block).
//!
//! | state             | event                                               | next state        | emitted                                         |
//! |-------------------|-----------------------------------------------------|-------------------|-------------------------------------------------|
//! | any               | `complete` (or `login`) succeeds                    | `Valid`           | `LoggedIn`                                      |
//! | any               | `adopt_refresh_token` renews with the copy          | `Valid`           | `Renewed`                                       |
//! | `Valid`           | renewal due and succeeds                            | `Valid`           | `Renewed`                                       |
//! | `Valid`           | renewal due, network/server error                   | `Valid`           | `RenewalFailed{will_retry: true}`               |
//! | `Valid`           | ticket expired (seen by `tick`)                     | `ExpiredRenewing` | -                                               |
//! | `ExpiredRenewing` | renewal succeeds                                    | `Valid`           | `Renewed`                                       |
//! | `ExpiredRenewing` | renewal fails, less than the grace time since expiry| `ExpiredRenewing` | `RenewalFailed{will_retry: true}`               |
//! | `ExpiredRenewing` | renewal fails, grace time (10 min) used up          | `LoginRequired`   | `RenewalFailed{false}`, `LoginRequired`         |
//! | `Valid`/`ExpiredRenewing` | expired and no refresh token                | `LoginRequired`   | `LoginRequired`                                 |
//! | any               | server answers `invalid_grant` or `invalid_client`  | `LoginRequired`   | `EndAllSessions{Revoked}`, `LoginRequired` (tokens cleared) |
//! | any               | a copy taken by `adopt_refresh_token` is refused    | unchanged         | - (the copy is dropped)                         |
//! | `LoggedOut`       | `adopt_refresh_token` cannot reach the server       | `ExpiredRenewing` | `RenewalFailed{will_retry: true}` (copy kept)   |
//! | `LoginRequired`   | silent renewal succeeds (tokens were kept)          | `Valid`           | `Renewed`                                       |
//! | any               | `logout`                                            | `LoggedOut`       | `EndAllSessions{Logout}`, `LoggedOut`           |
//!
//! An expired ticket that cannot be renewed ends no session: the login gate refuses new work
//! ([`AuthManager::may_start_work`]) and what runs goes on. Only a revocation (of the device, the user or the refresh
//! family) and the logout end everything. Network errors, 5xx and 429 never clear anything. After the grace time the
//! tokens are kept and `tick` goes on trying at the renewal interval, so a user whose server comes back is not asked
//! for the password again.
//!
//! **The owner.** The first user who logs in on this device is its owner (kept in `device.json`). A later login by
//! another user is refused by [`AuthManager::complete`]: nothing is stored and the tokens issued for it are revoked.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::api::{Api, TokenResponse, RESOURCE};
use crate::clock::Clock;
use crate::error::{AuthError, FlowError};
use crate::device_key::{DeviceKey, Proof, Purpose};
use crate::files::{DataDir, DEVICE_FILE, DEVICE_KEY_FILE, KEYS_FILE, TICKET_FILE};
use crate::jwt::{verify_ticket, Expect, KeySet, Ticket, VerifyError};
use crate::login::{code_challenge, random_refresh_token, random_urlsafe};
use partnerit_credentials::Secret;
use crate::store::TokenStore;

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Base address of the server, also the expected `iss` of the ticket (for example `https://login.example.org`).
    pub server_url: String,
    /// Directory for the device identity and the cached ticket and keys. Created with mode 0700.
    pub data_dir: PathBuf,
    /// Name shown for this installation in the administrator's device list.
    pub device_name: String,
    /// The host and the account the device reports at its registration (a core names where it runs; the server shows
    /// them as "reported by the device"). Clipped to the server's limits before they are sent.
    pub device_host: Option<String>,
    pub device_account: Option<String>,
    /// Renew at least this often while the server is reachable (the plan: "every dozen or so minutes").
    pub renew_interval_secs: i64,
    /// Wait between attempts after a failure.
    pub retry_interval_secs: i64,
    /// How long renewal is retried after the ticket expired before all sessions are ended (the plan: ten minutes).
    pub offline_grace_secs: i64,
    /// Seconds a ticket is still accepted after its `exp` (clock skew).
    pub leeway_secs: i64,
    /// How long a begun login waits for the window's login view to hand back the redirect.
    pub login_timeout: Duration,
    pub http_timeout: Duration,
}

impl AuthConfig {
    pub fn new(server_url: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        AuthConfig {
            server_url: server_url.into().trim_end_matches('/').to_string(),
            data_dir: data_dir.into(),
            device_name: "partnerit-app".to_string(),
            device_host: None,
            device_account: None,
            renew_interval_secs: 600,
            retry_interval_secs: 30,
            offline_grace_secs: 600,
            leeway_secs: 30,
            login_timeout: Duration::from_secs(300),
            http_timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    LoggedOut,
    Valid,
    ExpiredRenewing,
    LoginRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    Logout,
    /// The server refused the refresh token or the device: revoked, banned or deleted.
    Revoked,
    /// Not emitted by [`AuthManager`]: an expired ticket that cannot be renewed ends no session. Named by the window's
    /// login screen (`src-tauri/src/screen.rs`) until the window stops holding a login of its own.
    OfflineGrace,
    /// Not emitted by [`AuthManager`], like [`EndReason::OfflineGrace`].
    ExpiredNoRefresh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {
    LoggedIn { ticket: Ticket },
    Renewed { ticket: Ticket },
    RenewalFailed { will_retry: bool, code: &'static str },
    LoginRequired,
    /// The refresh token was replaced without a renewal ([`AuthManager::retire_copies`]); the copies made of it are useless.
    RefreshTokenReplaced,
    /// The caller must end every session (SSH, RDP, VNC) and stop the agents.
    EndAllSessions { reason: EndReason },
    LoggedOut,
}

/// Why `may_start_work` says no. Show `partnerit_i18n::t(locale, refusal.i18n_key())`; agents get the same text in English.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotLoggedIn,
    /// The ticket expired and renewal is being retried; a running command may finish.
    TicketExpired,
    LoginRequired,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::NotLoggedIn => "not_logged_in",
            Refusal::TicketExpired => "ticket_expired",
            Refusal::LoginRequired => "login_required",
        }
    }

    /// All refusals read "Login required" to the user.
    pub fn i18n_key(self) -> &'static str {
        "login.required"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoutOutcome {
    /// False when the server has no revocation endpoint or could not be reached: the refresh token then stays valid on
    /// the server until it expires or an administrator revokes it.
    pub server_revoked: bool,
}

pub type EventSink = Arc<dyn Fn(AuthEvent) + Send + Sync>;

struct Inner {
    state: SessionState,
    ticket: Option<Ticket>,
    device_id: Option<String>,
    keys: KeySet,
    next_due: i64,
    expired_since: Option<i64>,
    /// A rotated refresh token that the key store refused; used and saved again at the next renewal.
    unsaved_refresh: Option<Secret>,
    /// The user this device is bound to (the first login's), from `device.json`.
    owner: Option<String>,
    /// The login begun by [`AuthManager::begin`], waiting for its callback.
    pending: Option<Pending>,
    /// The delegated login begun by [`AuthManager::challenge`], waiting for its code.
    delegated: Option<DelegatedPending>,
    /// The ticket in force as the server issued it: the bearer of a delegation request.
    access: Option<Secret>,
    /// The stored refresh token is a copy handed back by the window that the server has not taken yet: a refusal then
    /// means the copy was out of date, not that access was revoked.
    unverified_copy: bool,
    /// The token held and its replacement of a [`AuthManager::retire_copies`] whose answer did not arrive: one of the two is
    /// the live one.
    replacing: Option<(Secret, Secret)>,
}

/// What the core keeps of a login between `begin` and `complete`. The verifier never leaves this process.
#[derive(Clone)]
struct Pending {
    state: String,
    verifier: Secret,
    redirect_uri: String,
    device_id: String,
    /// Seconds since the epoch after which the callback is refused.
    until: i64,
}

/// What the target core keeps of a delegated login between `challenge` and `complete_delegated`. The verifier never
/// leaves this process.
#[derive(Clone)]
struct DelegatedPending {
    verifier: Secret,
    device_id: String,
    /// Seconds since the epoch after which the code is refused.
    until: i64,
}

/// The target core's half of a delegation ([`AuthManager::challenge`]): its device and its PKCE challenge (S256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Challenge {
    pub device_id: String,
    pub code_challenge: String,
}

/// The body of `POST /api/auth/device/delegate`, built and signed by the window
/// (`partnerit_link::WindowKeyPair::sign_delegation`); the delegating core passes it on unchanged and cannot make the
/// signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRequest {
    /// The target core's device.
    pub client_id: String,
    pub code_challenge: String,
    pub window_key: String,
    pub signed_at: i64,
    pub signature: String,
}

/// The server's answer to a delegation: the one-time code for the target core (valid `expires_in` seconds). Never log
/// or format the code.
#[derive(Debug, Clone)]
pub struct Delegated {
    pub code: Secret,
    pub expires_in: u64,
}

#[derive(Serialize, Deserialize)]
struct DeviceRecord {
    device_id: String,
    server: String,
    /// The user id of the first login; absent until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
}

/// The server's limits of the registration's labels (`partnerit-server/server/lib/device-labels.ts`, the `name` field
/// of `/device/register`).
const NAME_MAX: usize = 80;
const HOST_MAX: usize = 253;
const ACCOUNT_MAX: usize = 128;

/// A label as the server takes it: control characters dropped, trimmed, at most `max` characters.
fn label(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect()
}

/// The redirect of a login through a core: a loopback address that nothing serves. The window's login view catches the
/// navigation to it and hands the address to the core (`complete`); the view never loads it. The port is random so
/// that a stray load is unlikely to reach a local server; the code is of no use without the verifier anyway (PKCE).
fn loopback_redirect() -> Result<String, AuthError> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| AuthError::Storage("the system random generator failed".into()))?;
    let port = 49152 + (u16::from_le_bytes(b) % 16384);
    Ok(format!("http://127.0.0.1:{port}/callback"))
}

#[derive(Serialize, Deserialize)]
struct TicketRecord {
    access_token: String,
}

pub struct AuthManager {
    config: AuthConfig,
    clock: Arc<dyn Clock>,
    store: Arc<dyn TokenStore>,
    sink: EventSink,
    api: Api,
    dir: DataDir,
    inner: Mutex<Inner>,
    /// Held during a renewal, a login's token exchange and a logout, so that only one of them talks to the server.
    renew_lock: Mutex<()>,
    generation: AtomicU64,
    last_result: Mutex<Option<Result<Ticket, AuthError>>>,
}

fn relock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl AuthManager {
    /// Opens the data directory and restores the session from the caches without any network access: a ticket that
    /// verifies with the saved keys and has not expired gives `Valid`.
    pub fn new(config: AuthConfig, clock: Arc<dyn Clock>, store: Arc<dyn TokenStore>, sink: EventSink) -> Result<Self, AuthError> {
        let dir = DataDir::create(&config.data_dir)?;
        let api = Api::new(&config.server_url, config.http_timeout)?;
        let manager = AuthManager {
            config,
            clock,
            store,
            sink,
            api,
            dir,
            inner: Mutex::new(Inner {
                state: SessionState::LoggedOut,
                ticket: None,
                device_id: None,
                keys: KeySet::default(),
                next_due: 0,
                expired_since: None,
                unsaved_refresh: None,
                owner: None,
                pending: None,
                delegated: None,
                access: None,
                unverified_copy: false,
                replacing: None,
            }),
            renew_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            last_result: Mutex::new(None),
        };
        manager.restore()?;
        Ok(manager)
    }

    fn restore(&self) -> Result<(), AuthError> {
        let now = self.clock.now();
        let (device_id, owner) = match self.read_device()? {
            Some(record) => (Some(record.device_id), record.owner),
            None => (None, None),
        };
        let keys = match self.dir.read(KEYS_FILE)? {
            Some(text) => KeySet::from_jwks(&text).unwrap_or_default(),
            None => KeySet::default(),
        };
        let has_refresh = self.store.load()?.is_some();
        let mut ticket = None;
        let mut access = None;
        if let (Some(device_id), Some(text)) = (&device_id, self.dir.read(TICKET_FILE)?) {
            let token = serde_json::from_str::<TicketRecord>(&text).ok().map(|r| r.access_token);
            match token.as_ref().map(|token| verify_ticket(token, &keys, &self.expect(device_id, now))) {
                // A cached ticket of another user than the owner is not used.
                Some(Ok(t)) if owner.as_ref().is_none_or(|o| *o == t.user_id) => {
                    ticket = Some(t);
                    access = token.map(Secret::new);
                }
                Some(Err(VerifyError::Expired { .. })) => {} // expired but authentic: renewed by the first tick
                _ => {
                    let _ = self.dir.remove(TICKET_FILE);
                }
            }
        }
        let mut inner = relock(&self.inner);
        inner.device_id = device_id;
        inner.owner = owner;
        inner.keys = keys;
        inner.state = match (ticket.is_some(), has_refresh) {
            // A valid ticket is renewed at the first tick (also the way a crash during rotation is recovered).
            (true, _) => SessionState::Valid,
            (false, true) => SessionState::ExpiredRenewing,
            (false, false) => SessionState::LoggedOut,
        };
        if inner.state == SessionState::ExpiredRenewing {
            // The grace time starts now: a start after the expiry gets the same ten minutes as a running application.
            inner.expired_since = Some(now);
        }
        inner.ticket = ticket;
        inner.access = access;
        inner.next_due = now;
        Ok(())
    }

    fn read_device(&self) -> Result<Option<DeviceRecord>, AuthError> {
        let record = self.dir.read(DEVICE_FILE)?.and_then(|text| serde_json::from_str::<DeviceRecord>(&text).ok());
        Ok(record.filter(|r| r.server == self.config.server_url && !r.device_id.is_empty()))
    }

    fn write_device(&self, device_id: &str, owner: Option<&str>) -> Result<(), AuthError> {
        let record = DeviceRecord { device_id: device_id.to_string(), server: self.config.server_url.clone(), owner: owner.map(str::to_string) };
        self.dir.write(DEVICE_FILE, &serde_json::to_string(&record).map_err(|_| AuthError::Storage("device record".into()))?)
    }

    fn expect<'a>(&'a self, device_id: &'a str, now: i64) -> Expect<'a> {
        Expect { issuer: &self.config.server_url, audience: RESOURCE, device_id, now, leeway: self.config.leeway_secs }
    }

    fn emit(&self, events: Vec<AuthEvent>) {
        for event in events {
            (self.sink)(event);
        }
    }

    pub fn state(&self) -> SessionState {
        relock(&self.inner).state
    }

    pub fn ticket(&self) -> Option<Ticket> {
        relock(&self.inner).ticket.clone()
    }

    pub fn device_id(&self) -> Option<String> {
        relock(&self.inner).device_id.clone()
    }

    /// The user this device is bound to: the user of its first login.
    pub fn owner(&self) -> Option<String> {
        relock(&self.inner).owner.clone()
    }

    /// The refresh token in force, for a core whose window keeps a copy of it. Never log or format it.
    pub fn refresh_token(&self) -> Result<Option<Secret>, AuthError> {
        self.current_refresh()
    }

    /// The cheap check that tools call before they start work. Uses the clock, not the last `tick`.
    pub fn may_start_work(&self) -> Result<Ticket, Refusal> {
        let now = self.clock.now();
        let inner = relock(&self.inner);
        match (inner.state, &inner.ticket) {
            (SessionState::Valid, Some(ticket)) if now < ticket.expires_at.saturating_add(self.config.leeway_secs) => Ok(ticket.clone()),
            (SessionState::Valid, _) | (SessionState::ExpiredRenewing, _) => Err(Refusal::TicketExpired),
            (SessionState::LoginRequired, _) => Err(Refusal::LoginRequired),
            (SessionState::LoggedOut, _) => Err(Refusal::NotLoggedIn),
        }
    }

    // ---- device ----

    fn ensure_device(&self) -> Result<String, AuthError> {
        if let Some(id) = relock(&self.inner).device_id.clone() {
            return Ok(id);
        }
        let host = self.config.device_host.as_deref().map(|h| label(h, HOST_MAX)).filter(|h| !h.is_empty());
        let account = self.config.device_account.as_deref().map(|a| label(a, ACCOUNT_MAX)).filter(|a| !a.is_empty());
        let id = self.api.register_device(&label(&self.config.device_name, NAME_MAX), host.as_deref(), account.as_deref())?;
        self.write_device(&id, None)?;
        let mut inner = relock(&self.inner);
        inner.device_id = Some(id.clone());
        inner.owner = None;
        Ok(id)
    }

    /// The server no longer knows the device: the next login registers a new one, whose first user becomes its owner.
    fn forget_device(&self) {
        let _ = self.dir.remove(DEVICE_FILE);
        let _ = self.dir.remove(DEVICE_KEY_FILE);
        let mut inner = relock(&self.inner);
        inner.device_id = None;
        inner.owner = None;
    }

    /// The proof that this installation holds the device, for one token request (`device_key.rs`).
    fn prove(&self, device_id: &str, purpose: Purpose, spent: &Secret) -> Result<Proof, AuthError> {
        Ok(DeviceKey::load_or_create(&self.dir, device_id)?.prove(purpose, &self.config.server_url, spent))
    }

    /// One renewal request. The proof registers the key of a device from before devices had keys; a key that cannot be
    /// read or stored does not stop a renewal.
    fn refresh_with(&self, device_id: &str, token: &Secret) -> Result<TokenResponse, AuthError> {
        let proof = self.prove(device_id, Purpose::Renewal, token).ok();
        self.api.refresh(device_id, token.expose(), proof.as_ref())
    }

    /// The server refused the device while a login was being finished. The device is forgotten, and an earlier login of it
    /// that still stands ends like at a refused renewal: its ticket is the refused device's too. Without one there is
    /// nothing to end.
    fn device_refused(&self) {
        let stands = !matches!(self.state(), SessionState::LoggedOut | SessionState::LoginRequired) || self.current_refresh().ok().flatten().is_some();
        self.forget_device();
        if stands {
            self.terminate(EndReason::Revoked);
        }
    }

    // ---- tickets and tokens ----

    /// Verifies a token; on an unknown `kid` the keys are fetched once and the check is repeated.
    fn verify_token(&self, token: &Secret, device_id: &str) -> Result<Ticket, AuthError> {
        let keys = relock(&self.inner).keys.clone();
        let now = self.clock.now();
        match verify_ticket(token.expose(), &keys, &self.expect(device_id, now)) {
            Err(VerifyError::UnknownKey) => {
                let (text, fresh) = self.api.fetch_keys()?;
                let _ = self.dir.write(KEYS_FILE, &text);
                relock(&self.inner).keys = fresh.clone();
                verify_ticket(token.expose(), &fresh, &self.expect(device_id, now)).map_err(AuthError::from)
            }
            other => other.map_err(AuthError::from),
        }
    }

    /// Stores what the server issued: first the new refresh token (the key store replaces the old value in one
    /// step), then the ticket cache. A refusal of the key store is not an error here: the token is kept in memory and
    /// saved again at the next renewal.
    fn accept(&self, tokens: TokenResponse, device_id: &str) -> Result<Ticket, AuthError> {
        if let Some(refresh) = &tokens.refresh_token {
            self.save_refresh(refresh, false)?;
        }
        let ticket = self.verify_token(&tokens.access_token, device_id)?;
        Ok(self.install(&tokens.access_token, ticket))
    }

    /// Stores a refresh token the server issued (`persist_required`: a refusal of the key store is an error, as in a login that cannot be saved; otherwise the
    /// token is kept in memory).
    fn save_refresh(&self, refresh: &Secret, persist_required: bool) -> Result<(), AuthError> {
        let saved = self.store.save(refresh);
        let mut inner = relock(&self.inner);
        inner.unverified_copy = false;
        inner.replacing = None;
        match saved {
            Ok(()) => inner.unsaved_refresh = None,
            Err(error) if persist_required => return Err(error),
            Err(_) => inner.unsaved_refresh = Some(refresh.clone()),
        }
        Ok(())
    }

    /// Caches a verified ticket and makes it the one in force.
    fn install(&self, access_token: &Secret, ticket: Ticket) -> Ticket {
        if let Ok(text) = serde_json::to_string(&TicketRecord { access_token: access_token.expose().to_string() }) {
            let _ = self.dir.write(TICKET_FILE, &text); // a cache: failing to write it only costs the offline start
        }
        let now = self.clock.now();
        let mut inner = relock(&self.inner);
        inner.next_due = self.next_due_after_success(&ticket, now);
        inner.ticket = Some(ticket.clone());
        inner.access = Some(access_token.clone());
        inner.state = SessionState::Valid;
        inner.expired_since = None;
        ticket
    }

    /// Renew every `renew_interval`, and early enough for short tickets: after two thirds of their lifetime.
    fn next_due_after_success(&self, ticket: &Ticket, now: i64) -> i64 {
        let issued = ticket.issued_at.unwrap_or(now);
        let by_lifetime = issued + (ticket.expires_at - issued) * 2 / 3;
        (now + self.config.renew_interval_secs).min(by_lifetime).max(now + 5)
    }

    fn current_refresh(&self) -> Result<Option<Secret>, AuthError> {
        if let Some(token) = relock(&self.inner).unsaved_refresh.clone() {
            return Ok(Some(token));
        }
        self.store.load()
    }

    /// The authorization request of the authorization code flow with PKCE (S256), naming the protected resource.
    fn authorize_url(&self, device_id: &str, redirect_uri: &str, state: &str, verifier: &str) -> Result<url::Url, AuthError> {
        let mut url = url::Url::parse(&self.api.url("/api/auth/oauth2/authorize")).map_err(|_| AuthError::Protocol("the server address is not a URL"))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", device_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid offline_access")
            .append_pair("state", state)
            .append_pair("code_challenge", &code_challenge(verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", RESOURCE);
        Ok(url)
    }

    // ---- login ----

    /// Begins a login: registers the device when it has no registration yet, and answers with the authorization URL
    /// (PKCE, a fresh `state`, a loopback redirect). The verifier stays in this process. A login begun earlier and not
    /// completed is replaced. The person completes the server's page in the window's login view, which catches the
    /// redirect and hands it to [`AuthManager::complete`] within `login_timeout`.
    pub fn begin(&self) -> Result<String, FlowError> {
        self.api.check_address()?;
        let device_id = self.ensure_device()?;
        let verifier = random_urlsafe(32)?;
        let state = random_urlsafe(16)?;
        let redirect_uri = loopback_redirect()?;
        let url = self.authorize_url(&device_id, &redirect_uri, &state, &verifier)?;
        let until = self.clock.now() + self.config.login_timeout.as_secs() as i64;
        relock(&self.inner).pending = Some(Pending { state, verifier: Secret::new(verifier), redirect_uri, device_id, until });
        Ok(url.into())
    }

    /// Completes the login begun by [`AuthManager::begin`] with the address the login view was redirected to: checks
    /// that it is that login's redirect with its `state` (another address or `state` is refused and the login stays
    /// open), then the `error` and `iss` parameters (RFC 9207), exchanges the code with the verifier, verifies the
    /// ticket, and checks the owner before anything is stored. Blocks; call it from a worker thread.
    pub fn complete(&self, callback: &str) -> Result<Ticket, FlowError> {
        let now = self.clock.now();
        let pending = {
            let mut inner = relock(&self.inner);
            let Some(pending) = inner.pending.clone() else { return Err(FlowError::NoLoginInProgress) };
            if now > pending.until {
                inner.pending = None;
                return Err(AuthError::LoginTimeout.into());
            }
            let url = url::Url::parse(callback).map_err(|_| FlowError::NotThisLogin)?;
            let expected = url::Url::parse(&pending.redirect_uri).map_err(|_| FlowError::NotThisLogin)?;
            let same_address = url.scheme() == expected.scheme() && url.host_str() == expected.host_str() && url.port_or_known_default() == expected.port_or_known_default() && url.path() == expected.path();
            let state = url.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.into_owned());
            if !same_address || state.as_deref() != Some(pending.state.as_str()) {
                return Err(FlowError::NotThisLogin);
            }
            // From here on the callback is this login's: it is used once.
            inner.pending = None;
            (pending, url)
        };
        let (pending, url) = pending;
        let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        if let Some(error) = param("error") {
            let safe: String = error.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(64).collect();
            return Err(AuthError::AuthorizationDenied(safe).into());
        }
        if let Some(iss) = param("iss") {
            if iss.trim_end_matches('/') != self.config.server_url.trim_end_matches('/') {
                return Err(AuthError::IssuerMismatch.into());
            }
        }
        let Some(code) = param("code").filter(|c| !c.is_empty()) else { return Err(AuthError::Protocol("the callback has no authorization code").into()) };

        let _renew = relock(&self.renew_lock);
        let device_id = pending.device_id;
        let proof = self.prove(&device_id, Purpose::Login, &Secret::new(code.clone()))?;
        let tokens = match self.api.exchange_code(&device_id, &code, &pending.redirect_uri, pending.verifier.expose(), &proof) {
            Ok(tokens) => tokens,
            Err(error) => {
                if error.is_device_refusal() {
                    self.device_refused(); // revoked or deleted on the server: the next login registers again
                }
                return Err(error.into());
            }
        };
        self.finish_login(&device_id, tokens, None)
    }

    /// The end of a login, interactive or delegated, once the server issued the tokens: verifies the ticket, checks the
    /// owner before anything is stored, stores the refresh token and the ticket, and announces `LoggedIn`. Call it
    /// holding `renew_lock`.
    ///
    /// `user`: the person the login must be of, when the caller knows it. Another person's tokens are refused like those
    /// of another owner; a device that had no owner is forgotten then, because the server has just bound it to that
    /// person, and the next login registers a new one.
    fn finish_login(&self, device_id: &str, tokens: TokenResponse, user: Option<&str>) -> Result<Ticket, FlowError> {
        let device_id = device_id.to_string();
        let Some(refresh) = tokens.refresh_token.clone() else { return Err(AuthError::Protocol("the server issued no refresh token").into()) };
        let ticket = self.verify_token(&tokens.access_token, &device_id)?;
        let owner = relock(&self.inner).owner.clone();
        if user.is_some_and(|u| u != ticket.user_id) {
            self.revoke_quietly(&device_id, &refresh);
            if owner.is_none() {
                self.forget_device();
            }
            return Err(FlowError::OwnerMismatch);
        }
        match owner {
            Some(owner) if owner != ticket.user_id => {
                // The server keeps the device's first user too; the tokens it issued for this login are of no use.
                self.revoke_quietly(&device_id, &refresh);
                return Err(FlowError::OwnerMismatch);
            }
            Some(_) => {}
            None => {
                self.write_device(&device_id, Some(&ticket.user_id))?;
                relock(&self.inner).owner = Some(ticket.user_id.clone());
            }
        }
        self.save_refresh(&refresh, true)?;
        let ticket = self.install(&tokens.access_token, ticket);
        self.emit(vec![AuthEvent::LoggedIn { ticket: ticket.clone() }]);
        Ok(ticket)
    }

    // ---- single sign-on by delegation (docs/PLAN.md, "Login and single sign-on", step 4)

    /// The target core's first step: registers the device when it has none, makes a PKCE pair and answers the device
    /// and the challenge. The verifier stays in this process until [`AuthManager::complete_delegated`] uses it (within
    /// `login_timeout`); a later `challenge` replaces it. Blocks on the registration; call it from a worker thread.
    pub fn challenge(&self) -> Result<Challenge, FlowError> {
        self.api.check_address()?;
        let device_id = self.ensure_device()?;
        let verifier = random_urlsafe(32)?;
        let challenge = Challenge { device_id: device_id.clone(), code_challenge: code_challenge(&verifier) };
        let until = self.clock.now() + self.config.login_timeout.as_secs() as i64;
        relock(&self.inner).delegated = Some(DelegatedPending { verifier: Secret::new(verifier), device_id, until });
        Ok(challenge)
    }

    /// The delegating core's step: renews its own ticket first (the server takes only a ticket issued in the last two
    /// minutes, which needs this core's refresh token), then asks the server for a one-time code for the target with
    /// the window's signed request. The code is bound to the target's device and challenge; no token of the target
    /// passes through here. Blocks; call it from a worker thread.
    pub fn delegate(&self, request: &DelegationRequest) -> Result<Delegated, FlowError> {
        if self.device_id().is_none() || self.owner().is_none() {
            return Err(AuthError::NotLoggedIn.into());
        }
        self.renew_now()?;
        let _guard = relock(&self.renew_lock);
        let Some(access) = relock(&self.inner).access.clone() else { return Err(AuthError::NotLoggedIn.into()) };
        let (code, expires_in) = self.api.delegate(access.expose(), request).map_err(FlowError::delegation)?;
        Ok(Delegated { code, expires_in })
    }

    /// The target core's last step: redeems the code the delegating core obtained, with the verifier of
    /// [`AuthManager::challenge`], at the standard token endpoint (no `redirect_uri`), and finishes the login as
    /// [`AuthManager::complete`] does, with the same owner rule. `user`: the person the window signs in; a code for
    /// another person gives [`FlowError::OwnerMismatch`] before anything is stored. Blocks; call it from a worker thread.
    pub fn complete_delegated(&self, code: &Secret, user: Option<&str>) -> Result<Ticket, FlowError> {
        let pending = {
            let mut inner = relock(&self.inner);
            let Some(pending) = inner.delegated.take() else { return Err(FlowError::NoLoginInProgress) };
            if self.clock.now() > pending.until {
                return Err(AuthError::LoginTimeout.into());
            }
            pending
        };
        let _renew = relock(&self.renew_lock);
        let proof = self.prove(&pending.device_id, Purpose::Delegation, code)?;
        let tokens = match self.api.exchange_delegated(&pending.device_id, code.expose(), pending.verifier.expose(), &proof) {
            Ok(tokens) => tokens,
            Err(error) => {
                if error.is_device_refusal() {
                    self.device_refused();
                }
                return Err(error.into());
            }
        };
        self.finish_login(&pending.device_id, tokens, user)
    }

    /// Takes a copy of the refresh token back from the window (a core that keeps its refresh token in memory, after a
    /// restart) and renews with it at once. Only when no refresh token is held: a copy never replaces a live token. A
    /// copy the server refuses as out of date ([`FlowError::StaleRefreshToken`]) changes nothing and ends no session; a
    /// refused device ends everything like any renewal. When the server cannot be reached the copy is kept and the
    /// renewal retried; a later refusal of it is still read as an out-of-date copy.
    pub fn adopt_refresh_token(&self, token: Secret) -> Result<Ticket, FlowError> {
        let _guard = relock(&self.renew_lock);
        if self.current_refresh()?.is_some() {
            return Err(FlowError::RefreshTokenHeld);
        }
        let Some(device_id) = self.device_id() else { return Err(AuthError::NotLoggedIn.into()) };
        match self.refresh_with(&device_id, &token) {
            Ok(tokens) => {
                let ticket = self.accept(tokens, &device_id)?;
                self.emit(vec![AuthEvent::Renewed { ticket: ticket.clone() }]);
                Ok(ticket)
            }
            Err(error) if matches!(&error, AuthError::Rejected { error, .. } if error == "invalid_client") => {
                self.forget_device();
                self.terminate(EndReason::Revoked);
                Err(error.into())
            }
            Err(error) if error.is_revocation() => Err(FlowError::StaleRefreshToken),
            Err(error) => {
                // Nothing is known of the copy yet: keep it, and let the renewal try again.
                self.store.save(&token)?;
                {
                    let mut inner = relock(&self.inner);
                    inner.unverified_copy = true;
                    // A core that restarted with its ticket past its term and its refresh token in memory came up
                    // logged out (`restore` found no refresh token). With the copy it is where a core that kept its
                    // token comes up: the ticket is renewed from now on, and the grace time starts now. Logged out,
                    // `tick` and `note_failure` would never try again.
                    if inner.state == SessionState::LoggedOut {
                        inner.state = SessionState::ExpiredRenewing;
                        inner.expired_since = Some(self.clock.now());
                    }
                }
                self.note_failure(&error);
                Err(error.into())
            }
        }
    }

    /// Revokes a refresh token at the server, when it names a revocation endpoint; failures are ignored.
    fn revoke_quietly(&self, device_id: &str, refresh: &Secret) {
        if let Ok(Some(endpoint)) = self.api.revocation_endpoint() {
            let _ = self.api.revoke(&endpoint, device_id, refresh.expose());
        }
    }

    // ---- renewal ----

    /// Drives the clock-based rules: marks the ticket expired, renews when due, gives up after the grace time. Cheap
    /// when nothing is due. Call it every few seconds from a worker thread.
    pub fn tick(&self) {
        let now = self.clock.now();
        {
            let mut inner = relock(&self.inner);
            match inner.state {
                SessionState::LoggedOut => return,
                SessionState::Valid => {
                    let expired = inner.ticket.as_ref().is_none_or(|t| now >= t.expires_at.saturating_add(self.config.leeway_secs));
                    if expired {
                        inner.state = SessionState::ExpiredRenewing;
                        inner.expired_since = Some(now);
                        inner.next_due = now;
                    }
                }
                _ => {}
            }
            if now < inner.next_due {
                return;
            }
        }
        match self.current_refresh() {
            // A refresh token without a device id (the device was forgotten or never registered here) cannot be
            // used either: the server would not know which client it belongs to.
            Ok(Some(_)) if self.device_id().is_some() => {
                let _ = self.renew_now();
            }
            Ok(_) => self.no_refresh_token(now),
            Err(error) => self.note_failure(&error),
        }
    }

    fn no_refresh_token(&self, now: i64) {
        let mut inner = relock(&self.inner);
        if inner.state == SessionState::Valid {
            inner.next_due = now + self.config.renew_interval_secs; // the ticket is still good; nothing to renew with
            return;
        }
        inner.next_due = now + self.config.renew_interval_secs;
        if inner.state != SessionState::LoginRequired {
            inner.state = SessionState::LoginRequired;
            drop(inner);
            // Nothing ends: the login gate refuses new work, and what runs goes on.
            self.emit(vec![AuthEvent::LoginRequired]);
        }
    }

    /// Renews the ticket now with the refresh token. Calls that arrive while a renewal is running wait for it and
    /// share its result, so one request goes to the server. Do not call it from the event sink.
    pub fn renew_now(&self) -> Result<Ticket, AuthError> {
        let generation = self.generation.load(Ordering::SeqCst);
        let _guard = relock(&self.renew_lock);
        if self.generation.load(Ordering::SeqCst) != generation {
            if let Some(result) = relock(&self.last_result).clone() {
                return result;
            }
        }
        let result = self.renew_locked();
        *relock(&self.last_result) = Some(result.clone());
        self.generation.fetch_add(1, Ordering::SeqCst);
        result
    }

    fn renew_locked(&self) -> Result<Ticket, AuthError> {
        let Some(device_id) = self.device_id() else { return Err(AuthError::NotLoggedIn) };
        let refresh = match self.current_refresh() {
            Ok(Some(token)) => token,
            Ok(None) => return Err(AuthError::NotLoggedIn),
            Err(error) => {
                self.note_failure(&error);
                return Err(error);
            }
        };
        let replacement = relock(&self.inner).replacing.as_ref().filter(|(held, _)| held.expose() == refresh.expose()).map(|(_, new)| new.clone());
        let mut answer = match &replacement {
            Some(new) => self.refresh_with(&device_id, new),
            None => self.refresh_with(&device_id, &refresh),
        };
        // The replacement never took its place: an unknown token is refused and changes nothing on the server.
        if replacement.is_some() && matches!(&answer, Err(AuthError::Rejected { error, .. }) if error == "invalid_grant") {
            relock(&self.inner).replacing = None;
            answer = self.refresh_with(&device_id, &refresh);
        }
        let outcome = answer.and_then(|tokens| self.accept(tokens, &device_id));
        match outcome {
            Ok(ticket) => {
                self.emit(vec![AuthEvent::Renewed { ticket: ticket.clone() }]);
                Ok(ticket)
            }
            Err(error) if error.is_revocation() => {
                let device_refused = matches!(&error, AuthError::Rejected { error, .. } if error == "invalid_client");
                if device_refused {
                    self.forget_device();
                } else if relock(&self.inner).unverified_copy {
                    // A copy handed back by the window that was out of date: it goes, nothing else changes.
                    self.drop_copy();
                    return Err(error);
                }
                self.terminate(EndReason::Revoked);
                Err(error)
            }
            Err(error) => {
                self.note_failure(&error);
                Err(error)
            }
        }
    }

    /// A renewal failed for a reason that says nothing about the account (network, server, key store, bad ticket).
    fn note_failure(&self, error: &AuthError) {
        let now = self.clock.now();
        let mut inner = relock(&self.inner);
        let mut events = Vec::new();
        match inner.state {
            SessionState::LoggedOut => return,
            SessionState::Valid => {
                inner.next_due = now + self.config.retry_interval_secs;
                events.push(AuthEvent::RenewalFailed { will_retry: true, code: error.code() });
            }
            SessionState::ExpiredRenewing => {
                let since = inner.expired_since.unwrap_or(now);
                if now - since >= self.config.offline_grace_secs {
                    inner.state = SessionState::LoginRequired;
                    inner.next_due = now + self.config.renew_interval_secs;
                    // Nothing ends: the login gate refuses new work, and what runs goes on.
                    events.push(AuthEvent::RenewalFailed { will_retry: false, code: error.code() });
                    events.push(AuthEvent::LoginRequired);
                } else {
                    // never step over the end of the grace time: the last attempt is made exactly at its end
                    inner.next_due = (now + self.config.retry_interval_secs).min(since + self.config.offline_grace_secs);
                    events.push(AuthEvent::RenewalFailed { will_retry: true, code: error.code() });
                }
            }
            SessionState::LoginRequired => {
                inner.next_due = now + self.config.renew_interval_secs;
                events.push(AuthEvent::RenewalFailed { will_retry: true, code: error.code() });
            }
        }
        drop(inner);
        self.emit(events);
    }

    /// Makes every copy of the refresh token that left this process useless, on the server too, while this login goes on: the
    /// server moves the grant to a new token that only this process knows and deletes the device's other ones. Call it
    /// when a window that was given a copy is not trusted any more. An expired ticket is renewed first. `Ok(true)`: the
    /// login has its new token; `Ok(false)`: this process held no live token, so the server only deleted, and a new
    /// login is needed when the ticket runs out. After an error nothing is lost and the call can be made again. Blocks;
    /// call it from a worker thread.
    pub fn retire_copies(&self) -> Result<bool, AuthError> {
        let _guard = relock(&self.renew_lock);
        if self.may_start_work().is_err() {
            self.renew_locked()?;
        }
        let Some(access) = relock(&self.inner).access.clone() else { return Err(AuthError::NotLoggedIn) };
        let tokens = match self.current_refresh()? {
            None => None,
            Some(held) => {
                let earlier = relock(&self.inner).replacing.clone().filter(|(old, _)| old.expose() == held.expose());
                Some(match earlier {
                    Some(pair) => pair,
                    None => (held, random_refresh_token()?),
                })
            }
        };
        // Before the request: when its answer is lost, the next renewal knows both.
        relock(&self.inner).replacing = tokens.clone();
        let kept = self.api.retire(access.expose(), tokens.as_ref().map(|(held, new)| (held, new)))?;
        match tokens {
            Some((_, new)) if kept => self.save_refresh(&new, false)?,
            _ => {
                let _ = self.store.delete();
                let mut inner = relock(&self.inner);
                inner.unsaved_refresh = None;
                inner.unverified_copy = false;
                inner.replacing = None;
            }
        }
        self.emit(vec![AuthEvent::RefreshTokenReplaced]);
        Ok(kept)
    }

    /// Forgets a refused copy of the refresh token; the ticket in force stays until it runs out.
    fn drop_copy(&self) {
        let _ = self.store.delete();
        let now = self.clock.now();
        let mut inner = relock(&self.inner);
        inner.unsaved_refresh = None;
        inner.unverified_copy = false;
        inner.next_due = now + self.config.renew_interval_secs;
    }

    /// The server refused the refresh token or the device: the stored tokens are useless and must go.
    fn terminate(&self, reason: EndReason) {
        let _ = self.store.delete();
        let _ = self.dir.remove(TICKET_FILE);
        {
            let mut inner = relock(&self.inner);
            inner.ticket = None;
            inner.access = None;
            inner.unsaved_refresh = None;
            inner.replacing = None;
            inner.state = SessionState::LoginRequired;
            inner.expired_since = None;
            inner.next_due = self.clock.now() + self.config.renew_interval_secs;
        }
        self.emit(vec![AuthEvent::EndAllSessions { reason }, AuthEvent::LoginRequired]);
    }

    // ---- logout ----

    /// Revokes the refresh token at the server when the server's metadata names a revocation endpoint, then deletes
    /// the stored tokens and the cached ticket whatever the server said. Idempotent.
    pub fn logout(&self) -> Result<LogoutOutcome, AuthError> {
        let _guard = relock(&self.renew_lock);
        let device_id = self.device_id();
        let refresh = self.current_refresh().ok().flatten();
        let mut server_revoked = false;
        if let (Some(device_id), Some(refresh)) = (&device_id, &refresh) {
            if let Ok(Some(endpoint)) = self.api.revocation_endpoint() {
                server_revoked = self.api.revoke(&endpoint, device_id, refresh.expose()).is_ok();
            }
        }
        let deleted = self.store.delete();
        let _ = self.dir.remove(TICKET_FILE);
        {
            let mut inner = relock(&self.inner);
            inner.ticket = None;
            inner.access = None;
            inner.unsaved_refresh = None;
            inner.replacing = None;
            inner.state = SessionState::LoggedOut;
            inner.expired_since = None;
        }
        self.emit(vec![AuthEvent::EndAllSessions { reason: EndReason::Logout }, AuthEvent::LoggedOut]);
        deleted.map(|()| LogoutOutcome { server_revoked })
    }
}

impl std::fmt::Debug for AuthManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthManager").field("server", &self.config.server_url).field("state", &self.state()).finish_non_exhaustive()
    }
}
