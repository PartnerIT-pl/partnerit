//! The early proof (`PROTOCOL.md`, section 2, "The early proof"): a window that links over WSS shows in its TLS
//! ClientHello that it holds a window key, before anything is counted against the address it comes from. The jumphost's
//! front listener and the account's core read it without answering anything, and keep a share of their places for the
//! windows it names, which nobody else at the same address can use up.
//!
//! It opens nothing: the link's handshake follows as for every other window. It is an entry of the ClientHello's list of
//! application protocols (ALPN), the one field of the hello a client may fill freely; a core or a front that does not
//! know it ignores it. The key itself is not in it (the hello travels in the clear), only a hash that says nothing to
//! somebody who does not hold the public key already.

use crate::key::{decode_vec, encode, WindowKey, WindowKeyPair};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// What the entry starts with; the proof follows in URL-safe base64 without padding.
const PREFIX: &[u8] = b"partnerit-early/1/";
const SIGNED: &[u8] = b"PartnerIT link: early proof of a window key\0";
const NAMED: &[u8] = b"PartnerIT link: the key of an early proof\0";
const NONCE: usize = 16;
const NAME: usize = 16;
/// Time (u64 LE, seconds), nonce, the key's hash, the signature.
const LEN: usize = 8 + NONCE + NAME + 64;

/// How far the clocks of the window and the jumphost may be apart, in seconds. A window whose clock is further off links as
/// one without a proof.
pub const CLOCK_DIFFERENCE: u64 = 600;

/// The most proofs of one key remembered as used. A window makes one for each connection.
const USED_PER_KEY: usize = 1024;

/// Seconds since the epoch.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn signed(name: &str, time: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut m = SIGNED.to_vec();
    m.extend(time);
    m.extend(nonce);
    m.extend(name.to_ascii_lowercase().as_bytes());
    m
}

/// The hash that names `key` in one proof: another one in every proof, so two connections of a window look unrelated.
fn named(key: &WindowKey, time: &[u8], nonce: &[u8]) -> [u8; NAME] {
    let hash = Sha256::new().chain_update(NAMED).chain_update(key.as_bytes()).chain_update(time).chain_update(nonce).finalize();
    hash[..NAME].try_into().expect("a SHA-256 is longer")
}

fn proof_at(pair: &WindowKeyPair, server_name: &str, at: u64) -> Result<Vec<u8>, getrandom::Error> {
    let time = at.to_le_bytes();
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut nonce)?;
    let mut raw = Vec::with_capacity(LEN);
    raw.extend(time);
    raw.extend(nonce);
    raw.extend(named(&pair.public(), &time, &nonce));
    raw.extend(pair.sign(&signed(server_name, &time, &nonce)));
    let mut entry = PREFIX.to_vec();
    entry.extend(encode(&raw).as_bytes());
    Ok(entry)
}

/// The entry a window adds to the ClientHello of one connection to `server_name`.
pub fn proof(pair: &WindowKeyPair, server_name: &str) -> Result<Vec<u8>, getrandom::Error> {
    proof_at(pair, server_name, now())
}

/// Whether an entry of a ClientHello's list of application protocols is an early proof (not whether it is right).
pub fn is_proof(entry: &[u8]) -> bool {
    entry.starts_with(PREFIX)
}

/// The reader of early proofs, with the ones it has seen: each counts once, so one copied from the network is worth
/// nothing.
#[derive(Default)]
pub struct Reader {
    used: Mutex<HashMap<WindowKey, HashMap<[u8; NONCE], u64>>>,
}

impl Reader {
    /// The key among `keys` whose holder made `entry` for a connection to `server_name` just now; the proof is used up.
    ///
    /// One signature is checked whether or not the proof names one of `keys`, so the time it takes does not tell a
    /// stranger which keys are known.
    pub fn check<'k>(&self, entry: &[u8], server_name: &str, keys: impl IntoIterator<Item = &'k WindowKey>) -> Option<WindowKey> {
        self.check_at(entry, server_name, keys, now())
    }

    fn check_at<'k>(&self, entry: &[u8], server_name: &str, keys: impl IntoIterator<Item = &'k WindowKey>, now: u64) -> Option<WindowKey> {
        let raw = decode_vec(std::str::from_utf8(entry.strip_prefix(PREFIX)?).ok()?)?;
        let raw: [u8; LEN] = raw.try_into().ok()?;
        let (time, rest) = raw.split_at(8);
        let (nonce, rest) = rest.split_at(NONCE);
        let (name, signature) = rest.split_at(NAME);
        let at = u64::from_le_bytes(time.try_into().ok()?);
        if at.abs_diff(now) > CLOCK_DIFFERENCE {
            return None;
        }
        let mut found = None;
        for key in keys {
            if named(key, time, nonce) == name {
                found = Some(key);
            }
        }
        let right = found.unwrap_or(nobody()).verify(&signed(server_name, time, nonce), signature.try_into().ok()?);
        let key = found.filter(|_| right)?;
        let mut used = self.used.lock().unwrap_or_else(|p| p.into_inner());
        used.retain(|_, of| {
            of.retain(|_, at| *at + CLOCK_DIFFERENCE >= now);
            !of.is_empty()
        });
        let of = used.entry(key.clone()).or_default();
        if of.len() >= USED_PER_KEY || of.insert(nonce.try_into().ok()?, at).is_some() {
            return None;
        }
        Some(key.clone())
    }
}

/// A key nobody holds the secret half of, for the check of a proof that names no known key.
fn nobody() -> &'static WindowKey {
    static NOBODY: OnceLock<WindowKey> = OnceLock::new();
    NOBODY.get_or_init(|| WindowKeyPair::generate().map(|p| p.public()).unwrap_or_else(|_| WindowKeyPair::from_secret_bytes(&[1; 32]).public()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "operator.jump.example";
    const AT: u64 = 1_800_000_000;

    #[test]
    fn a_proof_names_its_key_once_for_its_server_and_its_time() {
        let (ours, other) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
        let keys = [other.public(), ours.public()];
        let reader = Reader::default();
        let entry = proof_at(&ours, "Operator.Jump.Example", AT).unwrap();
        assert!(is_proof(&entry) && entry.len() <= 255, "an ALPN entry has at most 255 bytes: {}", entry.len());
        assert_eq!(reader.check_at(&entry, "second.jump.example", &keys, AT), None, "made for another account");
        assert_eq!(reader.check_at(&entry, HOST, &keys, AT + CLOCK_DIFFERENCE + 1), None, "too old");
        assert_eq!(reader.check_at(&entry, HOST, &keys, AT - CLOCK_DIFFERENCE - 1), None, "from the future");
        assert_eq!(reader.check_at(&entry, HOST, &keys[..1], AT), None, "a key that is not accepted");
        assert_eq!(reader.check_at(&entry, HOST, &keys, AT + 5), Some(ours.public()), "what did not count did not use it up");
        assert_eq!(reader.check_at(&entry, HOST, &keys, AT + 5), None, "used");
        // The used ones are forgotten only once they are too old to count again.
        let later = proof_at(&ours, HOST, AT + 2 * CLOCK_DIFFERENCE).unwrap();
        assert!(reader.check_at(&later, HOST, &keys, AT + 2 * CLOCK_DIFFERENCE).is_some());
        assert_eq!(reader.used.lock().unwrap()[&ours.public()].len(), 1);
    }

    #[test]
    fn a_proof_made_without_the_secret_half_does_not_count() {
        let (ours, stranger) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
        let reader = Reader::default();
        // Somebody who knows the public key can name it, not sign for it.
        let mut raw = decode_vec(std::str::from_utf8(&proof_at(&stranger, HOST, AT).unwrap()[PREFIX.len()..]).unwrap()).unwrap();
        let name = named(&ours.public(), &raw[..8], &raw[8..8 + NONCE]);
        raw[8 + NONCE..8 + NONCE + NAME].copy_from_slice(&name);
        let mut entry = PREFIX.to_vec();
        entry.extend(encode(&raw).as_bytes());
        assert_eq!(reader.check_at(&entry, HOST, &[ours.public()], AT), None);
        assert!(reader.used.lock().unwrap().is_empty(), "nothing is remembered of it");
        for wrong in [&b""[..], b"h2", PREFIX, b"partnerit-early/1/AAAA", b"partnerit-early/1/\xff\xff"] {
            assert_eq!(reader.check_at(wrong, HOST, &[ours.public()], AT), None);
        }
    }
}
