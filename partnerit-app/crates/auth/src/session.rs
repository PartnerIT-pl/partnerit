//! The session: login, offline use of the ticket, background renewal and logout, as a state machine driven by the
//! injected clock and by explicit calls (`tick`, `renew_now`, `login`, `logout`). Nothing here sleeps or starts a
//! thread; the caller calls `tick` every few seconds (from a worker thread: the HTTP calls block).
//!
//! | state             | event                                               | next state        | emitted                                         |
//! |-------------------|-----------------------------------------------------|-------------------|-------------------------------------------------|
//! | any               | `login` succeeds                                    | `Valid`           | `LoggedIn`                                      |
//! | `Valid`           | renewal due and succeeds                            | `Valid`           | `Renewed`                                       |
//! | `Valid`           | renewal due, network/server error                   | `Valid`           | `RenewalFailed{will_retry: true}`               |
//! | `Valid`           | ticket expired (seen by `tick`)                     | `ExpiredRenewing` | -                                               |
//! | `ExpiredRenewing` | renewal succeeds                                    | `Valid`           | `Renewed`                                       |
//! | `ExpiredRenewing` | renewal fails, less than the grace time since expiry| `ExpiredRenewing` | `RenewalFailed{will_retry: true}`               |
//! | `ExpiredRenewing` | renewal fails, grace time (10 min) used up          | `LoginRequired`   | `RenewalFailed{false}`, `EndAllSessions{OfflineGrace}`, `LoginRequired` |
//! | `Valid`/`ExpiredRenewing` | expired and no refresh token                | `LoginRequired`   | `EndAllSessions{ExpiredNoRefresh}`, `LoginRequired` |
//! | any               | server answers `invalid_grant` or `invalid_client`  | `LoginRequired`   | `EndAllSessions{Revoked}`, `LoginRequired` (tokens cleared) |
//! | `LoginRequired`   | silent renewal succeeds (tokens were kept)          | `Valid`           | `Renewed`                                       |
//! | any               | `logout`                                            | `LoggedOut`       | `EndAllSessions{Logout}`, `LoggedOut`           |
//!
//! Network errors, 5xx and 429 never clear anything. After the grace time the tokens are kept and `tick` goes on trying
//! at the renewal interval, so a user whose server comes back is not asked for the password again.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use partnerit_i18n::Locale;
use serde::{Deserialize, Serialize};

use crate::api::{Api, TokenResponse, RESOURCE};
use crate::clock::Clock;
use crate::error::AuthError;
use crate::files::{DataDir, DEVICE_FILE, KEYS_FILE, TICKET_FILE};
use crate::jwt::{verify_ticket, Expect, KeySet, Ticket, VerifyError};
use crate::login::{bind_loopback, code_challenge, random_urlsafe, BrowserOpener, CancelToken};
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
    /// Language of the page shown in the browser after the login.
    pub locale: Locale,
    /// Renew at least this often while the server is reachable (the plan: "every dozen or so minutes").
    pub renew_interval_secs: i64,
    /// Wait between attempts after a failure.
    pub retry_interval_secs: i64,
    /// How long renewal is retried after the ticket expired before all sessions are ended (the plan: ten minutes).
    pub offline_grace_secs: i64,
    /// Seconds a ticket is still accepted after its `exp` (clock skew).
    pub leeway_secs: i64,
    /// How long the login waits for the browser.
    pub login_timeout: Duration,
    pub http_timeout: Duration,
}

impl AuthConfig {
    pub fn new(server_url: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        AuthConfig {
            server_url: server_url.into().trim_end_matches('/').to_string(),
            data_dir: data_dir.into(),
            device_name: "partnerit-app".to_string(),
            locale: Locale::En,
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
    /// The ticket expired and the server stayed unreachable for the whole grace time.
    OfflineGrace,
    /// The ticket expired and there is no refresh token to renew it with.
    ExpiredNoRefresh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {
    LoggedIn { ticket: Ticket },
    Renewed { ticket: Ticket },
    RenewalFailed { will_retry: bool, code: &'static str },
    LoginRequired,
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
}

#[derive(Serialize, Deserialize)]
struct DeviceRecord {
    device_id: String,
    server: String,
}

#[derive(Serialize, Deserialize)]
struct TicketRecord {
    access_token: String,
}

struct LoginGuard<'a>(&'a AtomicBool);

impl Drop for LoginGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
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
    login_active: AtomicBool,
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
            inner: Mutex::new(Inner { state: SessionState::LoggedOut, ticket: None, device_id: None, keys: KeySet::default(), next_due: 0, expired_since: None, unsaved_refresh: None }),
            renew_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            last_result: Mutex::new(None),
            login_active: AtomicBool::new(false),
        };
        manager.restore()?;
        Ok(manager)
    }

    fn restore(&self) -> Result<(), AuthError> {
        let now = self.clock.now();
        let device_id = self.read_device()?;
        let keys = match self.dir.read(KEYS_FILE)? {
            Some(text) => KeySet::from_jwks(&text).unwrap_or_default(),
            None => KeySet::default(),
        };
        let has_refresh = self.store.load()?.is_some();
        let mut ticket = None;
        if let (Some(device_id), Some(text)) = (&device_id, self.dir.read(TICKET_FILE)?) {
            let token = serde_json::from_str::<TicketRecord>(&text).ok().map(|r| r.access_token);
            match token.map(|token| verify_ticket(&token, &keys, &self.expect(device_id, now))) {
                Some(Ok(t)) => ticket = Some(t),
                Some(Err(VerifyError::Expired { .. })) => {} // expired but authentic: renewed by the first tick
                _ => {
                    let _ = self.dir.remove(TICKET_FILE);
                }
            }
        }
        let mut inner = relock(&self.inner);
        inner.device_id = device_id;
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
        inner.next_due = now;
        Ok(())
    }

    fn read_device(&self) -> Result<Option<String>, AuthError> {
        let record = self.dir.read(DEVICE_FILE)?.and_then(|text| serde_json::from_str::<DeviceRecord>(&text).ok());
        Ok(record.filter(|r| r.server == self.config.server_url && !r.device_id.is_empty()).map(|r| r.device_id))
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
        let id = self.api.register_device(&self.config.device_name)?;
        let record = DeviceRecord { device_id: id.clone(), server: self.config.server_url.clone() };
        self.dir.write(DEVICE_FILE, &serde_json::to_string(&record).map_err(|_| AuthError::Storage("device record".into()))?)?;
        relock(&self.inner).device_id = Some(id.clone());
        Ok(id)
    }

    fn forget_device(&self) {
        let _ = self.dir.remove(DEVICE_FILE);
        relock(&self.inner).device_id = None;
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
    /// step), then the ticket cache. With `persist_required` a refusal of the key store is an error (a login that
    /// cannot be saved is reported); otherwise the token is kept in memory and saved again at the next renewal.
    fn accept(&self, tokens: TokenResponse, device_id: &str, persist_required: bool) -> Result<Ticket, AuthError> {
        if let Some(refresh) = &tokens.refresh_token {
            match self.store.save(refresh) {
                Ok(()) => relock(&self.inner).unsaved_refresh = None,
                Err(error) if persist_required => return Err(error),
                Err(_) => relock(&self.inner).unsaved_refresh = Some(refresh.clone()),
            }
        }
        let ticket = self.verify_token(&tokens.access_token, device_id)?;
        if let Ok(text) = serde_json::to_string(&TicketRecord { access_token: tokens.access_token.expose().to_string() }) {
            let _ = self.dir.write(TICKET_FILE, &text); // a cache: failing to write it only costs the offline start
        }
        let now = self.clock.now();
        let mut inner = relock(&self.inner);
        inner.next_due = self.next_due_after_success(&ticket, now);
        inner.ticket = Some(ticket.clone());
        inner.state = SessionState::Valid;
        inner.expired_since = None;
        Ok(ticket)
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

    // ---- login ----

    /// The interactive login in the system browser. Returns when the callback arrived and the tokens are stored, or
    /// on error, time limit or cancellation. Blocks; call it from a worker thread.
    pub fn login(&self, opener: &dyn BrowserOpener, cancel: &CancelToken) -> Result<Ticket, AuthError> {
        if self.login_active.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Err(AuthError::LoginInProgress);
        }
        let _guard = LoginGuard(&self.login_active);
        let device_id = self.ensure_device()?;
        let listener = bind_loopback()?;
        let verifier = random_urlsafe(32)?;
        let state = random_urlsafe(16)?;
        let mut url = url::Url::parse(&self.api.url("/api/auth/oauth2/authorize")).map_err(|_| AuthError::Protocol("the server address is not a URL"))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &device_id)
            .append_pair("redirect_uri", &listener.redirect_uri)
            .append_pair("scope", "openid offline_access")
            .append_pair("state", &state)
            .append_pair("code_challenge", &code_challenge(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", RESOURCE);
        opener.open(url.as_str()).map_err(AuthError::BrowserOpen)?;
        let callback = listener.wait(&state, &self.config.server_url, self.config.login_timeout, cancel, self.config.locale)?;
        drop(listener); // no further callbacks are accepted

        let _renew = relock(&self.renew_lock);
        let outcome = self
            .api
            .exchange_code(&device_id, &callback.code, &listener_redirect(&url), &verifier)
            .and_then(|tokens| if tokens.refresh_token.is_none() { Err(AuthError::Protocol("the server issued no refresh token")) } else { Ok(tokens) })
            .and_then(|tokens| self.accept(tokens, &device_id, true));
        callback.respond(outcome.is_ok());
        match outcome {
            Ok(ticket) => {
                self.emit(vec![AuthEvent::LoggedIn { ticket: ticket.clone() }]);
                Ok(ticket)
            }
            Err(error) => {
                if matches!(&error, AuthError::Rejected { error, .. } if error == "invalid_client") {
                    self.forget_device(); // revoked or deleted on the server: the next login registers again
                }
                Err(error)
            }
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
            self.emit(vec![AuthEvent::EndAllSessions { reason: EndReason::ExpiredNoRefresh }, AuthEvent::LoginRequired]);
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
        let outcome = self.api.refresh(&device_id, refresh.expose()).and_then(|tokens| self.accept(tokens, &device_id, false));
        match outcome {
            Ok(ticket) => {
                self.emit(vec![AuthEvent::Renewed { ticket: ticket.clone() }]);
                Ok(ticket)
            }
            Err(error) if error.is_revocation() => {
                if matches!(&error, AuthError::Rejected { error, .. } if error == "invalid_client") {
                    self.forget_device();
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
                    events.push(AuthEvent::RenewalFailed { will_retry: false, code: error.code() });
                    events.push(AuthEvent::EndAllSessions { reason: EndReason::OfflineGrace });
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

    /// The server refused the refresh token or the device: the stored tokens are useless and must go.
    fn terminate(&self, reason: EndReason) {
        let _ = self.store.delete();
        let _ = self.dir.remove(TICKET_FILE);
        {
            let mut inner = relock(&self.inner);
            inner.ticket = None;
            inner.unsaved_refresh = None;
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
            inner.unsaved_refresh = None;
            inner.state = SessionState::LoggedOut;
            inner.expired_since = None;
        }
        self.emit(vec![AuthEvent::EndAllSessions { reason: EndReason::Logout }, AuthEvent::LoggedOut]);
        deleted.map(|()| LogoutOutcome { server_revoked })
    }
}

fn listener_redirect(url: &url::Url) -> String {
    url.query_pairs().find(|(k, _)| k == "redirect_uri").map(|(_, v)| v.into_owned()).unwrap_or_default()
}

impl std::fmt::Debug for AuthManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthManager").field("server", &self.config.server_url).field("state", &self.state()).finish_non_exhaustive()
    }
}
