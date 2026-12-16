//! The checksum of an 84-character Azure key (Microsoft's "common annotated security key", short legacy form), for the
//! one catalog rule that asks for it: without it any 84 characters after the key name would count. `format.rs` uses it too.
//!
//! Ported from `microsoft_cask.rs` of Kingfisher (Apache-2.0), which follows Microsoft Security Utilities (MIT).

use crate::validate::base64url_decode;

const BODY: usize = 80;
/// Length of a key with a checksum.
pub(crate) const AZURE_KEY: usize = BODY + 4;
const DECODED_BODY: usize = 60;

pub(crate) fn azure(value: &[u8]) -> bool {
    // The rule also takes the older 32-digit keys, which have no checksum.
    if value.len() == 32 {
        return true;
    }
    if value.len() != AZURE_KEY {
        return false;
    }
    let (body, seen) = value.split_at(BODY);
    let standard = |b: &[u8]| b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'));
    let Some(decoded) = base64url_decode(body).filter(|d| d.len() == DECODED_BODY && standard(body)) else { return false };
    let digest = marvin32(&decoded).to_le_bytes();
    // Written in base 62, zeros in front and cut to four characters, or as the first four characters of base 64.
    let zeros = digest.iter().take_while(|b| **b == 0).count().min(digest.len() - 1);
    let (padding, digits) = seen.split_at(zeros);
    if padding.iter().all(|c| *c == b'0') && base62(u32::from_be_bytes(digest)).starts_with(digits) {
        return true;
    }
    standard(seen) && base64url_decode(seen).is_some_and(|d| d == digest[..3])
}

/// Marvin32 with the seed Microsoft derives from `Default0`.
fn marvin32(body: &[u8]) -> u32 {
    let seed = u64::from_be_bytes(*b"Default0");
    let (mut low, mut high) = (seed as u32, (seed >> 32) as u32);
    for word in body.chunks_exact(4) {
        (low, high) = mix(low.wrapping_add(u32::from_le_bytes([word[0], word[1], word[2], word[3]])), high);
    }
    // The body ends at a word boundary, so the end marker stands alone.
    (low, high) = mix(low.wrapping_add(0x80), high);
    (low, high) = mix(low, high);
    low ^ high
}

fn mix(low: u32, high: u32) -> (u32, u32) {
    let high = high ^ low;
    let low = low.rotate_left(20).wrapping_add(high);
    let high = high.rotate_left(9) ^ low;
    let low = low.rotate_left(27).wrapping_add(high);
    (low, high.rotate_left(19))
}

/// In base 62 with the digits 0-9, A-Z, a-z, without zeros in front.
pub(crate) fn base62(mut n: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        out.push(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[(n % 62) as usize]);
        n /= 62;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A key with a valid checksum, made here: the source must not hold a string that looks like a live key.
    pub(crate) fn key_with_checksum(fill: u8) -> String {
        let body: String = (0..BODY).map(|i| char::from(b'a' + ((i as u8).wrapping_mul(7).wrapping_add(fill)) % 26)).collect();
        let digest = marvin32(&base64url_decode(body.as_bytes()).unwrap()).to_le_bytes();
        let digits = base62(u32::from_be_bytes(digest));
        format!("{body}{}", String::from_utf8(digits[..4].to_vec()).unwrap())
    }

    /// The reference values of Kingfisher's own tests are keys in full, so they were checked once outside the repository
    /// (2026-12-16: all four accepted). Here: a made key passes, every changed one fails.
    #[test]
    fn accepts_its_own_checksum_and_no_change() {
        for fill in 0..20 {
            let key = key_with_checksum(fill);
            assert!(azure(key.as_bytes()));
            for at in [0, 41, 79, 80, 83] {
                let mut other = key.clone().into_bytes();
                other[at] = if other[at] == b'Q' { b'R' } else { b'Q' };
                assert!(!azure(&other), "fill {fill}, changed at {at}");
            }
            assert!(!azure(&key.as_bytes()[1..]));
        }
        assert!(azure(&[b'0'; 32]));
    }
}
