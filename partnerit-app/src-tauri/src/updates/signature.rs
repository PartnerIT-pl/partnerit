//! The OpenPGP signature over a release's checksum file (job-s3lf; owner's decision, 2026-12-21).
//!
//! Every `SHA256SUMS-<system>` of a release has a detached, ASCII-armoured signature `SHA256SUMS-<system>.asc`, made
//! in the release workflow with the project's key (the key that signs the rpm files and the package repositories;
//! `scripts/sign-sums.sh`). The public half, `packaging/partnerit.gpg.asc`, is compiled into the window, so the
//! trust in an update no longer rests on the HTTPS download alone: a file swapped in the release itself would need the
//! project's private key as well. The window checks the signature over the exact bytes it downloaded before it reads
//! a single line of the checksum file.
//!
//! Accepted: a binary-document signature (type 0x00, what `gpg --detach-sign` makes; a text signature would hash the
//! lines with normalised line ends, not the bytes the window reads), hashed with SHA-256, SHA-384 or SHA-512, by the
//! embedded primary key or one of its subkeys whose binding verifies. The key's expiry date is not checked: the key
//! is trusted because it is compiled in, and a new key reaches the window with a new build anyway. An old signed
//! checksum file cannot stand in for a new one either: every file name in it carries its version.

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::SignatureType;
use pgp::types::KeyDetails;
use std::sync::{Arc, OnceLock};

/// The project's public key, as committed (`packaging/partnerit.gpg.asc`).
const PROJECT_KEY: &str = include_str!("../../../../packaging/partnerit.gpg.asc");
/// Its fingerprint: a test checks that the compiled-in key is this one (the README and the repositories name it).
pub const PROJECT_FINGERPRINT: &str = "BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3";
/// The largest signature file the window reads (an RSA-4096 signature is under 1 KiB armoured).
pub const SIG_MAX: usize = 16 * 1024;

/// The compiled-in key, parsed once.
pub fn project_key() -> Arc<SignedPublicKey> {
    static KEY: OnceLock<Arc<SignedPublicKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(parse_key(PROJECT_KEY).expect("packaging/partnerit.gpg.asc is a valid public key"))).clone()
}

/// Reads an armoured public key.
pub fn parse_key(armoured: &str) -> Result<SignedPublicKey, String> {
    SignedPublicKey::from_armor_single(armoured.as_bytes()).map(|(k, _)| k).map_err(|e| format!("not a public key: {e}"))
}

/// The upper-case hex fingerprint of a key's primary key.
pub fn fingerprint(key: &SignedPublicKey) -> String {
    format!("{:X}", key.primary_key.fingerprint())
}

/// Checks the detached armoured signature `sig` over `data` with `key`. The error says why it does not verify.
pub fn verify(key: &SignedPublicKey, data: &[u8], sig: &[u8]) -> Result<(), String> {
    let (sig, _) = DetachedSignature::from_armor_single(sig).map_err(|e| format!("not an OpenPGP signature: {e}"))?;
    let s = &sig.signature;
    if s.typ() != Some(SignatureType::Binary) {
        return Err(format!("a signature of type {:?}, not over a binary document", s.typ()));
    }
    match s.hash_alg() {
        Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512) => {}
        other => return Err(format!("the hash algorithm {other:?} is not accepted")),
    }
    let mut last = match sig.verify(&key.primary_key, data) {
        Ok(()) => return Ok(()),
        Err(e) => e.to_string(),
    };
    // A signing subkey counts only when the primary key bound it.
    for sub in key.public_subkeys.iter().filter(|sub| sub.verify_bindings(&key.primary_key).is_ok()) {
        match sig.verify(&sub.key, data) {
            Ok(()) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("the signature does not verify with the key {}: {last}", fingerprint(key)))
}
