//! `partnerit-auth`: the login, the offline ticket and its renewal.
//!
//! A partnerit-core is the OAuth 2.0 public client of its device: [`AuthManager::begin`] registers the device (with the
//! host and the account the core runs on) and answers the authorization URL (PKCE, `state`, a loopback redirect);
//! the person types the password and the TOTP code on the server's own page in the window's login view, which never
//! hands them to the core; [`AuthManager::complete`] takes the redirect the view caught and exchanges the code for an
//! access token (the "ticket", an EdDSA JWT) and a rotating refresh token. The ticket is verified offline with the
//! server's public keys and renewed in the background while the server is reachable. The first user who logs in owns
//! the device. See [`AuthManager`] for the state machine and the module `session` for its table.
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
pub use error::{AuthError, FlowError};
pub use jwt::{verify_ticket, Expect, KeySet, Ticket, VerifyError};
pub use login::{code_challenge, BrowserOpener, CancelToken};
pub use partnerit_credentials::Secret;
pub use session::{AuthConfig, AuthEvent, AuthManager, EndReason, EventSink, LogoutOutcome, Refusal, SessionState};
pub use store::{KeyringTokenStore, MemoryTokenStore, TokenStore, WindowKeyEntry, WINDOW_KEY_ACCOUNT};
