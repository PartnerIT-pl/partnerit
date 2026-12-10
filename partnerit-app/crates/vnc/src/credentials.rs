//! Where the password (and, for an Apple server, the account name) comes from: the caller's [`CredentialSource`] (the
//! application's window, or a test script), asked at the moment the connection needs it. Never from a tool argument,
//! never logged.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use crate::secret::Secret;
use crate::target::Target;

/// What the server is going to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// Classic VNC authentication: a password only, of which the server uses the first 8 bytes. A user name is ignored.
    Password,
    /// The server announced itself as an Apple Remote Desktop server (protocol version string `003.889`): it may
    /// accept a macOS account name and password (security type 30), or fall back to a plain VNC password.
    AppleAccount,
}

/// What the connection asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    pub target: Target,
    pub kind: CredentialKind,
}

/// A password, with the account name where the server takes one.
pub struct Credentials {
    /// Used only for [`CredentialKind::AppleAccount`] servers; `None` or empty means "password only".
    pub username: Option<String>,
    pub password: Secret,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("username", &self.username).field("password", &self.password).finish()
    }
}

/// The human's answer.
#[derive(Debug)]
pub enum CredentialAnswer {
    Provided(Credentials),
    /// The window was closed: the connection attempt ends with [`crate::ConnectError::Cancelled`].
    Cancel,
}

pub type CredentialFuture = Pin<Box<dyn Future<Output = CredentialAnswer> + Send>>;

/// Shaped like `partnerit_rdp::CredentialSource`: asked at most once per [`crate::connect`] call, dropped when the attempt
/// ends first.
pub trait CredentialSource: Send + Sync {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture;
}
