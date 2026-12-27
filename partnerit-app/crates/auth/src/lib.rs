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
//! Single sign-on by delegation: another core of the same user is signed in without typing. The target core answers
//! its device and a PKCE challenge ([`AuthManager::challenge`]); the window signs the request with its window key; a
//! signed-in core renews its ticket and asks the server for a one-time code bound to that challenge
//! ([`AuthManager::delegate`]); the target redeems it with its verifier ([`AuthManager::complete_delegated`]) and gets
//! its own tokens and refresh family.
//!
//! The crate has no window code and no logging. Callers translate `AuthError::code()` and `Refusal::i18n_key()`
//! through `partnerit-i18n`; this crate shows no text of its own.
//! The HTTP calls are blocking: call the manager from a worker thread, not from an async task.

mod api;
mod device_key;
mod clock;
mod error;
mod files;
mod jwt;
mod login;
mod login_code;
mod server_address;
mod session;
mod store;

pub use api::RESOURCE;
pub use clock::{Clock, ManualClock, SystemClock};
pub use error::{AuthError, FlowError, DELEGATION_REFUSALS};
pub use jwt::{verify_ticket, Expect, KeySet, Ticket, VerifyError};
pub use login::code_challenge;
pub use login_code::login_code;
pub use partnerit_credentials::Secret;
pub use server_address::server_address_allowed;
pub use session::{AuthConfig, AuthEvent, AuthManager, Challenge, Delegated, DelegationRequest, EndReason, EventSink, LogoutOutcome, Refusal, SessionState};
pub use store::{KeyringTokenStore, MemoryTokenStore, TokenStore, WindowKeyEntry, WINDOW_KEY_ACCOUNT};
