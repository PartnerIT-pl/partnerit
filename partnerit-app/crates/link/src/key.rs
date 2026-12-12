//! The window key: one Ed25519 key pair per window installation. The window keeps the pair ([`WindowKeyPair`]); a core
//! keeps the public halves it accepts ([`WindowKey`]).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use partnerit_credentials::Secret;
use std::fmt;
use std::io;
use zeroize::{Zeroize, Zeroizing};

/// The public half of a window key. Its text form (`to_text`) is the 32 bytes in URL-safe base64 without padding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WindowKey {
    bytes: [u8; 32],
}

impl WindowKey {
    /// A public key from its 32 bytes; `None` when they are not a valid Ed25519 point or are a weak (small-order) key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<WindowKey> {
        let key = VerifyingKey::from_bytes(bytes).ok()?;
        if key.is_weak() {
            return None;
        }
        Some(WindowKey { bytes: *bytes })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }

    pub fn from_text(text: &str) -> Option<WindowKey> {
        let raw = URL_SAFE_NO_PAD.decode(text).ok()?;
        WindowKey::from_bytes(&raw.try_into().ok()?)
    }

    /// Checks a signature by this key over `message` (strict verification: no malleable or non-canonical signatures).
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.bytes) else { return false };
        key.verify_strict(message, &Signature::from_bytes(signature)).is_ok()
    }
}

impl fmt::Debug for WindowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WindowKey({})", self.to_text())
    }
}

impl fmt::Display for WindowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

/// A window's key pair. The secret half never appears in `Debug` output and is zeroed when the pair is dropped.
pub struct WindowKeyPair {
    signing: SigningKey,
}

impl WindowKeyPair {
    /// A new key pair from the system's random generator.
    pub fn generate() -> Result<WindowKeyPair, getrandom::Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut())?;
        Ok(WindowKeyPair::from_secret_bytes(&seed))
    }

    /// The pair from the 32 bytes of its secret half (as the workstation's key store keeps them).
    pub fn from_secret_bytes(secret: &[u8; 32]) -> WindowKeyPair {
        WindowKeyPair { signing: SigningKey::from_bytes(secret) }
    }

    /// The 32 bytes of the secret half, for the workstation's key store; zeroed when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn public(&self) -> WindowKey {
        WindowKey { bytes: self.signing.verifying_key().to_bytes() }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Where a window keeps the secret half of its key: the workstation's key store in the product
/// (`partnerit_auth::WindowKeyEntry`), memory in tests. The value is the 32 secret bytes in URL-safe base64 without
/// padding.
pub trait WindowKeyStore: Send + Sync {
    fn load(&self) -> io::Result<Option<Secret>>;
    /// Replaces the stored value.
    fn save(&self, secret: &Secret) -> io::Result<()>;
}

impl WindowKeyPair {
    /// The window's key pair from its store, made and stored at first use. A stored value that is not a key is an
    /// error, never silently replaced: a new key would have to be paired again with every core.
    pub fn load_or_create(store: &dyn WindowKeyStore) -> io::Result<WindowKeyPair> {
        if let Some(stored) = store.load()? {
            let secret: Zeroizing<[u8; 32]> = Zeroizing::new(decode(stored.expose()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the stored window key is not a key"))?);
            return Ok(WindowKeyPair::from_secret_bytes(&secret));
        }
        let pair = WindowKeyPair::generate().map_err(|_| io::Error::other("the system random generator failed"))?;
        store.save(&Secret::new(encode(pair.secret_bytes().as_slice())))?;
        Ok(pair)
    }
}

impl fmt::Debug for WindowKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WindowKeyPair(public {}, secret hidden)", self.public().to_text())
    }
}

/// A 32-byte random value.
pub(crate) fn random32() -> Result<[u8; 32], getrandom::Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(b)
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut raw = URL_SAFE_NO_PAD.decode(text).ok()?;
    let out = raw.as_slice().try_into().ok();
    raw.zeroize();
    out
}

/// Bytes of any length that are not secret (a certificate).
pub(crate) fn decode_vec(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}
