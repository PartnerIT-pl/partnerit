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

/// The first line of the message a window signs for a delegation (single sign-on; `docs/PLAN.md`, "Login and single
/// sign-on", step 4). The server checks the same text (`partnerit-server/server/lib/window-keys.ts`,
/// `delegationMessage`).
pub const DELEGATION_V1: &str = "partnerit-delegation-v1";

/// The message of a delegation: five lines joined by `\n`, no trailing newline: [`DELEGATION_V1`], the delegating
/// core's device, the target core's device, the target's PKCE challenge, and the signing time in seconds since the epoch.
pub fn delegation_message(caller_device: &str, target_device: &str, code_challenge: &str, signed_at: i64) -> String {
    format!("{DELEGATION_V1}\n{caller_device}\n{target_device}\n{code_challenge}\n{signed_at}")
}

/// The window's signature of one delegation, which the delegating core passes on to the server unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationSignature {
    /// The window's public key, base64url without padding (43 characters).
    pub window_key: String,
    pub signed_at: i64,
    /// The Ed25519 signature over [`delegation_message`], base64url without padding (86 characters).
    pub signature: String,
}

impl WindowKeyPair {
    /// Signs one delegation. This signer makes nothing but the delegation message, whose first line no link proof
    /// starts with, so a delegation signature cannot serve as a link proof or the other way round.
    pub fn sign_delegation(&self, caller_device: &str, target_device: &str, code_challenge: &str, signed_at: i64) -> DelegationSignature {
        let message = delegation_message(caller_device, target_device, code_challenge, signed_at);
        DelegationSignature { window_key: self.public().to_text(), signed_at, signature: encode(&self.sign(message.as_bytes())) }
    }
}

/// Where a window keeps the secret half of its key: the workstation's key store in the product
/// (`partnerit_auth::WindowKeyEntry`), memory in tests. The value is the 32 secret bytes in URL-safe base64 without
/// padding.
///
/// The kinds of a store's errors: `InvalidData` for an entry that was read and cannot be a key, `Unsupported` where there
/// is no key store at all, any other for a store that could not be read or written (locked, refused).
pub trait WindowKeyStore: Send + Sync {
    /// `None` only when it is certain that there is no entry: the caller then writes one.
    fn load(&self) -> io::Result<Option<Secret>>;
    /// Replaces the stored value.
    fn save(&self, secret: &Secret) -> io::Result<()>;
}

impl WindowKeyPair {
    /// The window's key pair from its store, made and stored at first use. A stored value that is not a key is an
    /// error (`InvalidData`), never silently replaced: a new key would have to be paired again with every core. A store
    /// that cannot be read is its own error, passed on; nothing is written then.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delegation_is_signed_over_the_five_lines_the_server_checks() {
        let pair = WindowKeyPair::from_secret_bytes(&[7; 32]);
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(delegation_message("dev-a", "dev-b", challenge, 1_800_000_000), format!("partnerit-delegation-v1\ndev-a\ndev-b\n{challenge}\n1800000000"));
        let signed = pair.sign_delegation("dev-a", "dev-b", challenge, 1_800_000_000);
        assert_eq!(signed.window_key, pair.public().to_text());
        assert_eq!((signed.window_key.len(), signed.signature.len(), signed.signed_at), (43, 86, 1_800_000_000));
        // Computed independently with Node's `crypto.sign(null, message, key)`, as the server verifies it.
        assert_eq!(signed.signature, "YXcoLrPd5WbbmemF9N85gWfvQdwAimHjnJyEWFiLDId-Hfl1xA_PcrqVgqRMrwUY2ACY-c6lqCe5awrkBkCAAA");
        let raw: [u8; 64] = decode(&signed.signature).unwrap();
        assert!(pair.public().verify(delegation_message("dev-a", "dev-b", challenge, 1_800_000_000).as_bytes(), &raw));
        assert!(!pair.public().verify(delegation_message("dev-a", "dev-c", challenge, 1_800_000_000).as_bytes(), &raw), "another target is another message");
    }
}
