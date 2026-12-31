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
    /// Makes sure that the store is open, so that `None` from [`TokenStore::load`] means that there is no entry; it may
    /// ask the person. A store that cannot be locked has nothing to do.
    fn unlock(&self) -> Result<(), AuthError> {
        Ok(())
    }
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

const NOT_ACCESSIBLE: &str = "the key store is not accessible (locked or not running)";
const FAILED: &str = "the key store failed";
/// The entry was read; what it holds is no text.
const VALUE_UNREADABLE: &str = "the stored value is unreadable";
const NO_STORE: &str = "no key store is available on this system";

/// Only the kind of failure is kept: some variants of the key-store error carry the stored bytes.
fn map_keyring_error(error: keyring::Error) -> AuthError {
    let kind = match error {
        keyring::Error::NoStorageAccess(_) => NOT_ACCESSIBLE,
        keyring::Error::PlatformFailure(_) => FAILED,
        keyring::Error::BadEncoding(_) | keyring::Error::BadDataFormat(..) => VALUE_UNREADABLE,
        keyring::Error::NoDefaultStore => NO_STORE,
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

    /// `keyring` writes a new entry into the default collection of the Secret Service, so that one is unlocked here, the
    /// way `keyring` does it before it writes. Windows and macOS answer a locked store with an error of the read.
    #[cfg(target_os = "linux")]
    fn unlock(&self) -> Result<(), AuthError> {
        use secret_service::{blocking::SecretService, EncryptionType, Error};
        let failed = |e: Error| {
            let kind = match e {
                Error::Locked | Error::Prompt | Error::PromptDisconnected => NOT_ACCESSIBLE,
                Error::Unavailable => NO_STORE,
                _ => FAILED,
            };
            AuthError::Storage(kind.to_string())
        };
        // No secret goes over this connection.
        let service = SecretService::connect(EncryptionType::Plain).map_err(failed)?;
        let collection = match service.get_default_collection() {
            Ok(c) => c,
            // No collection that could hide an entry.
            Err(Error::NoResult) => return Ok(()),
            Err(e) => return Err(failed(e)),
        };
        if collection.is_locked().map_err(failed)? {
            collection.unlock().map_err(failed)?;
        }
        collection.ensure_unlocked().map_err(failed)
    }
}

/// The account name of the window key's entry in the key store, next to the refresh token's entry of the same service.
pub const WINDOW_KEY_ACCOUNT: &str = "window-key";

/// The window key's entry: the secret half of the window's Ed25519 key ([`partnerit_link::WindowKeyPair`]) in a
/// [`TokenStore`]. The product gives it `KeyringTokenStore::new(<service>, WINDOW_KEY_ACCOUNT)`, the tests a
/// [`MemoryTokenStore`]. The key never leaves the workstation: it is not synchronised and not sent anywhere; the window
/// sends only its public half (to the cores it pairs with, and to the server at an interactive login).
pub struct WindowKeyEntry<S: TokenStore>(pub S);

/// The kinds [`partnerit_link::WindowKeyStore`] names.
fn window_key_error(e: AuthError) -> std::io::Error {
    use std::io::ErrorKind;
    let kind = match &e {
        AuthError::Storage(kind) if kind == VALUE_UNREADABLE => ErrorKind::InvalidData,
        AuthError::Storage(kind) if kind == NO_STORE => ErrorKind::Unsupported,
        _ => ErrorKind::Other,
    };
    std::io::Error::new(kind, e.to_string())
}

impl<S: TokenStore> partnerit_link::WindowKeyStore for WindowKeyEntry<S> {
    /// `None` leads to a new key ([`partnerit_link::WindowKeyPair::load_or_create`]), so it is given only for an open
    /// store: a locked one may answer "no entry" while it holds the key, and a key written after the person unlocked it
    /// for the write would replace that one (job-6khl).
    fn load(&self) -> std::io::Result<Option<Secret>> {
        if let Some(found) = self.0.load().map_err(window_key_error)? {
            return Ok(Some(found));
        }
        self.0.unlock().map_err(window_key_error)?;
        self.0.load().map_err(window_key_error)
    }

    fn save(&self, secret: &Secret) -> std::io::Result<()> {
        self.0.save(secret).map_err(window_key_error)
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

    /// A key store by script: what it holds, whether it is locked and says so, and what the person does when asked.
    #[derive(Default)]
    struct Scripted {
        held: MemoryTokenStore,
        /// The error of every read, in place of an answer.
        read_fails: Option<fn() -> keyring::Error>,
        /// Locked, and a read answers "no entry" instead of an error.
        hides: Mutex<bool>,
        person_unlocks: bool,
        writes: Mutex<usize>,
    }

    impl TokenStore for Scripted {
        fn load(&self) -> Result<Option<Secret>, AuthError> {
            match self.read_fails {
                Some(error) => Err(map_keyring_error(error())),
                None if *self.hides.lock().unwrap() => Ok(None),
                None => self.held.load(),
            }
        }
        // The write asks to unlock as well, and replaces what is there: what the real store does.
        fn save(&self, token: &Secret) -> Result<(), AuthError> {
            self.unlock()?;
            *self.writes.lock().unwrap() += 1;
            self.held.save(token)
        }
        fn delete(&self) -> Result<(), AuthError> {
            panic!("the window key is never deleted")
        }
        fn unlock(&self) -> Result<(), AuthError> {
            let mut hides = self.hides.lock().unwrap();
            if *hides && !self.person_unlocks {
                return Err(map_keyring_error(locked()));
            }
            *hides = false;
            Ok(())
        }
    }

    fn locked() -> keyring::Error {
        keyring::Error::NoStorageAccess("scripted".into())
    }

    fn holding(value: &str) -> MemoryTokenStore {
        MemoryTokenStore(Mutex::new(Some(Secret::new(value.to_string()))))
    }

    /// The stored form of a visibly fake key.
    fn fake_key() -> (String, WindowKeyPair) {
        use base64::Engine as _;
        (base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 32]), WindowKeyPair::from_secret_bytes(&[7; 32]))
    }

    fn outcome(store: Scripted) -> (Result<WindowKeyPair, std::io::ErrorKind>, usize, Option<String>) {
        let entry = WindowKeyEntry(store);
        let key = WindowKeyPair::load_or_create(&entry).map_err(|e| e.kind());
        let writes = *entry.0.writes.lock().unwrap();
        (key, writes, entry.0.held.load().unwrap().map(|s| s.expose().to_string()))
    }

    #[test]
    fn a_window_key_that_cannot_be_read_is_never_replaced() {
        use std::io::ErrorKind;
        let (text, pair) = fake_key();
        let errors: [(fn() -> keyring::Error, ErrorKind); 5] = [
            (locked, ErrorKind::Other),
            (|| keyring::Error::PlatformFailure("scripted".into()), ErrorKind::Other),
            (|| keyring::Error::Ambiguous(Vec::new()), ErrorKind::Other),
            (|| keyring::Error::NoDefaultStore, ErrorKind::Unsupported),
            (|| keyring::Error::BadEncoding(vec![0xff]), ErrorKind::InvalidData),
        ];
        for (error, kind) in errors {
            let (key, writes, held) = outcome(Scripted { held: holding(&text), read_fails: Some(error), ..Default::default() });
            assert_eq!((key.err(), writes, held), (Some(kind), 0, Some(text.clone())), "{}", error());
        }
        // Locked, and the read says "no entry".
        let (key, writes, held) = outcome(Scripted { held: holding(&text), hides: Mutex::new(true), ..Default::default() });
        assert_eq!((key.err(), writes, held), (Some(ErrorKind::Other), 0, Some(text.clone())), "the person leaves it locked");
        let (key, writes, held) = outcome(Scripted { held: holding(&text), hides: Mutex::new(true), person_unlocks: true, ..Default::default() });
        assert_eq!((key.unwrap().public(), writes, held), (pair.public(), 0, Some(text)), "the person unlocks it: the key it holds");
    }

    #[test]
    fn a_window_key_is_made_only_where_there_is_no_entry() {
        let (text, pair) = fake_key();
        let (key, writes, held) = outcome(Scripted { held: holding(&text), ..Default::default() });
        assert_eq!((key.unwrap().public(), writes, held), (pair.public(), 0, Some(text)), "a good key");
        let (key, writes, held) = outcome(Scripted { held: holding("not-a-key"), ..Default::default() });
        assert_eq!((key.err(), writes, held.as_deref()), (Some(std::io::ErrorKind::InvalidData), 0, Some("not-a-key")), "an entry that is not a key");
        for hides in [false, true] {
            let (key, writes, held) = outcome(Scripted { hides: Mutex::new(hides), person_unlocks: true, ..Default::default() });
            assert!(key.is_ok() && held.is_some() && writes == 1, "no entry");
        }
    }
}
