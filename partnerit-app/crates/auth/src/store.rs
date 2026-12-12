//! Where the refresh token and the window key live: the operating system's key store in the product, memory in tests.

use std::sync::Mutex;

use crate::error::AuthError;
use partnerit_credentials::Secret;

/// Storage of the one refresh token of this installation. All methods are idempotent: deleting a missing token is
/// not an error and loading a missing token gives `None`.
pub trait TokenStore: Send + Sync {
    fn load(&self) -> Result<Option<Secret>, AuthError>;
    /// Replaces the stored token. Implementations must not delete the old value before the new one is written.
    fn save(&self, token: &Secret) -> Result<(), AuthError>;
    fn delete(&self) -> Result<(), AuthError>;
}

#[derive(Debug, Default)]
pub struct MemoryTokenStore(Mutex<Option<Secret>>);

impl MemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl TokenStore for MemoryTokenStore {
    fn load(&self) -> Result<Option<Secret>, AuthError> {
        Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    fn save(&self, token: &Secret) -> Result<(), AuthError> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), AuthError> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }
}

/// The operating system's key store: Secret Service (Linux), Credential Manager (Windows), Keychain (macOS), through
/// the `keyring` crate. There is no `Default` and no implicit constructor on purpose: tests must not reach the owner's
/// key store by accident.
#[derive(Debug, Clone)]
pub struct KeyringTokenStore {
    service: String,
    account: String,
}

impl KeyringTokenStore {
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        KeyringTokenStore { service: service.into(), account: account.into() }
    }

    fn entry(&self) -> Result<keyring::Entry, AuthError> {
        keyring::Entry::new(&self.service, &self.account).map_err(map_keyring_error)
    }
}

/// Only the kind of failure is kept: some variants of the key-store error carry the stored bytes.
fn map_keyring_error(error: keyring::Error) -> AuthError {
    let kind = match error {
        keyring::Error::NoStorageAccess(_) => "the key store is not accessible (locked or not running)",
        keyring::Error::PlatformFailure(_) => "the key store failed",
        keyring::Error::BadEncoding(_) | keyring::Error::BadDataFormat(..) => "the stored value is unreadable",
        keyring::Error::NoDefaultStore => "no key store is available on this system",
        _ => "the key store refused the request",
    };
    AuthError::Storage(kind.to_string())
}

impl TokenStore for KeyringTokenStore {
    fn load(&self) -> Result<Option<Secret>, AuthError> {
        match self.entry()?.get_password() {
            Ok(value) => Ok(Some(Secret::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(map_keyring_error(error)),
        }
    }

    fn save(&self, token: &Secret) -> Result<(), AuthError> {
        self.entry()?.set_password(token.expose()).map_err(map_keyring_error)
    }

    fn delete(&self) -> Result<(), AuthError> {
        match self.entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(map_keyring_error(error)),
        }
    }
}

/// The account name of the window key's entry in the key store, next to the refresh token's entry of the same service.
pub const WINDOW_KEY_ACCOUNT: &str = "window-key";

/// The window key's entry: the secret half of the window's Ed25519 key ([`partnerit_link::WindowKeyPair`]) in a
/// [`TokenStore`]. The product gives it `KeyringTokenStore::new(<service>, WINDOW_KEY_ACCOUNT)`, the tests a
/// [`MemoryTokenStore`]. The key never leaves the workstation: it is not synchronised and not sent anywhere; the window
/// sends only its public half (to the cores it pairs with, and to the server at an interactive login).
pub struct WindowKeyEntry<S: TokenStore>(pub S);

impl<S: TokenStore> partnerit_link::WindowKeyStore for WindowKeyEntry<S> {
    fn load(&self) -> std::io::Result<Option<Secret>> {
        self.0.load().map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn save(&self, secret: &Secret) -> std::io::Result<()> {
        self.0.save(secret).map_err(|e| std::io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_link::WindowKeyPair;

    #[test]
    fn the_window_key_entry_keeps_one_key() {
        let entry = WindowKeyEntry(MemoryTokenStore::new());
        let first = WindowKeyPair::load_or_create(&entry).unwrap();
        assert!(entry.0.load().unwrap().is_some());
        assert_eq!(WindowKeyPair::load_or_create(&entry).unwrap().public(), first.public());
    }
}
