//! Errors with stable codes. The texts below are for logs and developers; texts for people are chosen by the caller
//! from the `code()` through `partnerit-i18n`. No variant carries a response body, a token, an authorization code or a
//! verifier: a malformed answer of the server may contain tokens.

use crate::jwt::VerifyError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The server could not be reached (connection, timeout). Never clears stored tokens.
    #[error("the server could not be reached: {0}")]
    Network(String),
    /// The server's TLS certificate was not accepted (an unknown issuer, an expired or a wrong-name certificate). Only
    /// the kind is kept: the texts of the chain may name the host. Never clears stored tokens.
    #[error("the TLS certificate of the server was not accepted")]
    Certificate,
    /// The server answered with a status that is not an OAuth error (5xx, 429, ...). Transient.
    #[error("the server answered with HTTP {0}")]
    ServerStatus(u16),
    /// An OAuth error answer. `error` is the sanitised `error` member (`invalid_grant`, `invalid_client`, ...).
    #[error("the server refused the request: {error} (HTTP {status})")]
    Rejected { error: String, status: u16 },
    /// An answer that does not have the expected shape. The reason is a fixed text, never a part of the answer.
    #[error("unexpected answer from the server: {0}")]
    Protocol(&'static str),
    #[error("the ticket was not accepted: {0}")]
    Ticket(#[from] VerifyError),
    #[error("a login is already in progress")]
    LoginInProgress,
    #[error("the login did not finish in time")]
    LoginTimeout,
    #[error("the login was cancelled")]
    LoginCancelled,
    /// The browser callback carried an OAuth `error` (the user denied the request, the server refused it, ...).
    #[error("the authorization was refused: {0}")]
    AuthorizationDenied(String),
    /// The callback named another authorization server than ours (RFC 9207 mix-up protection).
    #[error("the callback came from another issuer")]
    IssuerMismatch,
    #[error("the browser could not be opened: {0}")]
    BrowserOpen(String),
    #[error("the loopback listener could not be started: {0}")]
    Listener(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("not logged in")]
    NotLoggedIn,
}

impl AuthError {
    /// A stable identifier for logs, tests and the translation layer.
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::Network(_) => "network",
            AuthError::Certificate => "certificate",
            AuthError::ServerStatus(_) => "server_status",
            AuthError::Rejected { .. } => "rejected",
            AuthError::Protocol(_) => "protocol",
            AuthError::Ticket(_) => "ticket_invalid",
            AuthError::LoginInProgress => "login_in_progress",
            AuthError::LoginTimeout => "login_timeout",
            AuthError::LoginCancelled => "login_cancelled",
            AuthError::AuthorizationDenied(_) => "authorization_denied",
            AuthError::IssuerMismatch => "issuer_mismatch",
            AuthError::BrowserOpen(_) => "browser_open",
            AuthError::Listener(_) => "listener",
            AuthError::Storage(_) => "storage",
            AuthError::NotLoggedIn => "not_logged_in",
        }
    }

    /// True when the server refused the refresh token or the device for good: the user, the device or the token was
    /// revoked, banned or deleted. Only these two answers end the session; everything else is retried.
    pub fn is_revocation(&self) -> bool {
        matches!(self, AuthError::Rejected { error, .. } if error == "invalid_grant" || error == "invalid_client")
    }
}

/// Errors of the login a core runs for a window ([`crate::AuthManager::begin`], [`crate::AuthManager::complete`],
/// [`crate::AuthManager::adopt_refresh_token`]): the errors of [`AuthError`] and the refusals only this flow has. Like
/// [`AuthError`], no variant carries a code, a token or a part of the callback.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlowError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// `complete` without a login begun (or after it was completed or ran out).
    #[error("no login is in progress")]
    NoLoginInProgress,
    /// The callback is not the redirect of the login in progress: another address, or another `state`. The login in
    /// progress stays open.
    #[error("the callback does not belong to the login in progress")]
    NotThisLogin,
    /// The login was made by another user than the one this device is bound to. Nothing was stored, and the tokens the
    /// server issued for it were revoked.
    #[error("this device belongs to another user")]
    OwnerMismatch,
    /// The refresh token handed back is not the current one of its family (the core rotated it after the copy was
    /// made). Nothing changed: no session ends, the ticket runs out by itself.
    #[error("the refresh token handed back is out of date")]
    StaleRefreshToken,
    /// A refresh token is held already: a copy is taken only when the core has none, so it never replaces a live one.
    #[error("a refresh token is held already")]
    RefreshTokenHeld,
}

impl FlowError {
    /// A stable identifier for the link's error code and the translation layer.
    pub fn code(&self) -> &'static str {
        match self {
            FlowError::Auth(e) => e.code(),
            FlowError::NoLoginInProgress => "no_login_in_progress",
            FlowError::NotThisLogin => "not_this_login",
            FlowError::OwnerMismatch => "owner_mismatch",
            FlowError::StaleRefreshToken => "stale_refresh_token",
            FlowError::RefreshTokenHeld => "refresh_token_held",
        }
    }
}
