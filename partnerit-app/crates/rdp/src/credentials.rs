//! Where the user name, domain and password come from: the caller's [`CredentialSource`] (the application's window, or
//! a test script), asked at the moment the connection needs them: after the server's certificate is trusted and before
//! authentication. Never from a tool argument, never logged.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use crate::secret::Secret;
use crate::target::Target;
use crate::tls::Fingerprint;

/// An account and its password.
pub struct Credentials {
    pub username: String,
    /// The Windows domain; `None` for a local account. `DOMAIN\user` in `username` is split by the library.
    pub domain: Option<String>,
    pub password: Secret,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &self.password)
            .finish()
    }
}

impl Credentials {
    /// `DOMAIN\user` becomes user and domain; control characters are refused.
    pub(crate) fn normalized(self) -> Result<Credentials, String> {
        let Credentials { username, domain, password } = self;
        if username.is_empty() {
            return Err("empty user name".into());
        }
        if username.chars().chain(domain.iter().flat_map(|d| d.chars())).any(char::is_control) {
            return Err("control character in the user name or domain".into());
        }
        let (username, domain) = match (username.split_once('\\'), domain) {
            (Some((d, u)), None) if !d.is_empty() && !u.is_empty() => (u.to_owned(), Some(d.to_owned())),
            (_, domain) => (username, domain),
        };
        Ok(Credentials { username, domain, password })
    }
}

/// What the connection asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    pub target: Target,
    /// The trusted certificate of the server the credentials will go to.
    pub fingerprint: Fingerprint,
    /// The certificate's subject common name, for display.
    pub server_name: Option<String>,
}

/// The human's answer.
#[derive(Debug)]
pub enum CredentialAnswer {
    Provided(Credentials),
    /// The window was closed: the connection attempt ends with [`crate::ConnectError::Cancelled`].
    Cancel,
}

pub type CredentialFuture = Pin<Box<dyn Future<Output = CredentialAnswer> + Send>>;

/// Shaped like `partnerit_ssh::PromptResponder`: asked once per [`crate::connect`] call (an automatic retry reuses the
/// answer), dropped when the attempt ends first.
pub trait CredentialSource: Send + Sync {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_split_and_debug() {
        let c = Credentials { username: r"LAB\tester".into(), domain: None, password: Secret::new("visibly-fake") }
            .normalized()
            .unwrap();
        assert_eq!((c.username.as_str(), c.domain.as_deref()), ("tester", Some("LAB")));
        let d = format!("{c:?}");
        assert!(!d.contains("visibly-fake") && d.contains("Secret(hidden)"), "{d}");
        let bad = Credentials { username: "a\nb".into(), domain: None, password: Secret::new("x") };
        assert!(bad.normalized().is_err());
    }
}
