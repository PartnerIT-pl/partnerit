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

use crate::core_install::plan::sq;
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::SignatureType;
use pgp::types::KeyDetails;
use std::sync::{Arc, OnceLock};

/// The project's public key, as committed (`packaging/partnerit.gpg.asc`).
const PROJECT_KEY: &str = include_str!("../../../../packaging/partnerit.gpg.asc");
/// Its fingerprint: a test checks that the compiled-in key is this one (the README and the repositories name it).
pub const PROJECT_FINGERPRINT: &str = "BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3";
/// Where a shell command fetches the project's public key; only the fingerprint compiled into the window is trusted, so
/// the place does not matter (the package repositories' GitHub Pages publish it).
pub const KEY_URL: &str = "https://partnerit-pl.github.io/partnerit/partnerit.gpg.asc";
/// The file [`shell_check`] reads the key from, in the current folder.
pub const KEY_FILE: &str = "partnerit.gpg.asc";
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

/// The shell command that writes the compiled-in public key, armoured, to [`KEY_FILE`] in the current folder: for the
/// programs that take a key as it is and would trust any key a server gave them (`apt`, `rpmkeys`).
pub fn write_key() -> String {
    format!("printf '%s\\n' {} >{KEY_FILE}", sq(PROJECT_KEY.trim_end()))
}

/// Why a checksum file is not trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// It has no signature.
    Missing,
    /// Its signature does not verify with the key: why.
    Invalid(String),
}

/// The text of the checksum file `data`, given only when the signature `sig` over its exact bytes verifies with `key`.
/// The updater and the core installer read a checksum file through this alone.
pub fn signed_text(key: &SignedPublicKey, data: &[u8], sig: Option<&[u8]>) -> Result<String, Untrusted> {
    verify(key, data, sig.ok_or(Untrusted::Missing)?).map_err(Untrusted::Invalid)?;
    Ok(String::from_utf8_lossy(data).into_owned())
}

/// The shell line that checks the signature of the checksum file `sums` (downloaded with its `.asc` into the current
/// folder) before `sha256sum -c` trusts it: a part of a core's update command, and of an installation whose computer
/// downloads the release while the window cannot. `get_key`: the command that writes the project's public key to
/// [`KEY_FILE`].
///
/// Decision (job-s3lf): `gpgv` checks it against the fingerprint compiled into the window, with the key as a keyring
/// file in the temporary folder (the person's keyrings are not touched, no agent starts); where the key is fetched from
/// does not matter. `gpgv` rather than `gpg`: apt depends on it, so every Debian and Ubuntu has it, and Fedora's
/// gnupg2 carries it. It reads only binary keyrings, so the armour is stripped with `grep` and `base64 -d`. Without
/// `gpgv` the command stops and says so. Relying on the package's own signature was rejected: the .deb files are not
/// signed, and `dnf install ./file.rpm` does not check the signature of a local file by default.
pub fn shell_check(sums: &str, get_key: &str) -> String {
    let fpr = PROJECT_FINGERPRINT;
    let sig = format!("{sums}.asc");
    format!(
        "{{ command -v gpgv >/dev/null || {{ echo 'gpgv (gnupg) is needed to check the signature of the download' >&2; false; }}; }} && {get_key} && grep -v -e '^-----' -e '^=' -e ': ' -e '^$' partnerit.gpg.asc | base64 -d >partnerit.gpg && {{ gpgv --status-fd 1 --keyring ./partnerit.gpg {} {} 2>/dev/null | grep -Eq '^\\[GNUPG:\\] VALIDSIG .* {fpr}$' || {{ echo {} >&2; false; }}; }}",
        sq(&sig),
        sq(sums),
        sq(&format!("{sig} does not verify with the PartnerIT key {fpr}")),
    )
}
