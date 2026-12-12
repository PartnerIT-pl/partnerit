//! `partnerit-auth`: login, the offline ticket and its renewal for the desktop application.
//!
//! The user logs in in the system browser on the server's page; the password and the TOTP code never pass through the
//! application. The application receives an OAuth 2.0 authorization code on a loopback address, exchanges it (PKCE) for
//! an access token (the "ticket", an EdDSA JWT) and a rotating refresh token, verifies the ticket offline with the
//! server's public keys, and renews it in the background while the server is reachable. See [`AuthManager`] for the
//! state machine and the module `session` for its table.
//!
//! The crate has no window code and no logging. Callers translate `AuthError::code()` and `Refusal::i18n_key()`
//! through `partnerit-i18n`; the only text shown by this crate is the small page in the browser after the redirect.
//! The HTTP calls are blocking: call the manager from a worker thread, not from an async task.

mod api;
mod clock;
mod error;
mod files;
mod jwt;
mod login;
mod session;
mod store;

pub use api::RESOURCE;
pub use clock::{Clock, ManualClock, SystemClock};
pub use error::AuthError;
pub use jwt::{verify_ticket, Expect, KeySet, Ticket, VerifyError};
pub use login::{code_challenge, BrowserOpener, CancelToken};
pub use partnerit_credentials::Secret;
pub use session::{AuthConfig, AuthEvent, AuthManager, EndReason, EventSink, LogoutOutcome, Refusal, SessionState};
pub use store::{KeyringTokenStore, MemoryTokenStore, TokenStore, WindowKeyEntry, WINDOW_KEY_ACCOUNT};
