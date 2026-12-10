//! Errors with stable codes. The texts below are for logs and developers; texts for people are chosen by the caller
//! from the `code()` through `partnerit-i18n`. No variant carries a response body, a token, an authorization code or a
//! verifier: a malformed answer of the server may contain tokens.

use crate::jwt::VerifyError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The server could not be reached (connection, timeout, TLS). Never clears stored tokens.
    #[error("the server could not be reached: {0}")]
    Network(String),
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
