//! Line framing and hashing. This is the part another implementation (the server) has to repeat, byte for byte.
//!
//! A stored line is `<body>,"hash":"<64 lowercase hex>"}` followed by `\n`. The hashed bytes are the line without its
//! newline and without the final [`SUFFIX_LEN`] bytes, that is exactly `<body>`. See the crate documentation.

use sha2::{Digest, Sha256};

/// Format version written into every record (`"v":1`).
pub const FORMAT_VERSION: u32 = 1;
/// Length of the lowercase hexadecimal SHA-256 digest.
pub const HASH_HEX_LEN: usize = 64;
const SUFFIX_OPEN: &[u8] = b",\"hash\":\"";
const SUFFIX_CLOSE: &[u8] = b"\"}";
/// Length of the fixed suffix `,"hash":"<64 hex>"}` (9 + 64 + 2 bytes).
pub const SUFFIX_LEN: usize = 9 + HASH_HEX_LEN + 2;
const GENESIS_PREFIX: &str = "partnerit-audit-genesis-v1:";

/// Lowercase hexadecimal SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(HASH_HEX_LEN);
    for b in digest.iter() {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// The `prev` value of the first record of a device: SHA-256 of the ASCII text `partnerit-audit-genesis-v1:` followed by the
/// UTF-8 device id.
pub fn genesis_hash(device_id: &str) -> String {
    sha256_hex(format!("{GENESIS_PREFIX}{device_id}").as_bytes())
}

/// Closes a record body (everything up to, not including, the closing brace) into a complete line without the newline.
/// Returns the line and its hash.
pub fn seal(body: &str) -> (String, String) {
    let hash = sha256_hex(body.as_bytes());
    let mut line = String::with_capacity(body.len() + SUFFIX_LEN);
    line.push_str(body);
    line.push_str(",\"hash\":\"");
    line.push_str(&hash);
    line.push_str("\"}");
    (line, hash)
}

/// Why a line failed the framing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The line does not end with `,"hash":"<64 hex>"}`.
    NotFramed,
    /// The framing is fine but the stored hash is not the hash of the preceding bytes.
    HashMismatch,
}

/// Checks the framing and the hash of one line (without its newline). Returns the hash on success. No JSON parsing.
pub fn check_line(line: &[u8]) -> Result<&str, FrameError> {
    if line.len() < SUFFIX_LEN + 2 {
        return Err(FrameError::NotFramed);
    }
    let (body, suffix) = line.split_at(line.len() - SUFFIX_LEN);
    let hex = &suffix[SUFFIX_OPEN.len()..SUFFIX_OPEN.len() + HASH_HEX_LEN];
    let framed = suffix.starts_with(SUFFIX_OPEN)
        && suffix.ends_with(SUFFIX_CLOSE)
        && hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !framed {
        return Err(FrameError::NotFramed);
    }
    let hex = std::str::from_utf8(hex).map_err(|_| FrameError::NotFramed)?;
    if sha256_hex(body) == hex {
        Ok(hex)
    } else {
        Err(FrameError::HashMismatch)
    }
}
