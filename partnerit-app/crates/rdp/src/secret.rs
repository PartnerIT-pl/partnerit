//! A credential typed by the human.
//!
//! The same type as `partnerit_ssh::Secret` (`crates/ssh/src/askpass.rs`). It is repeated here because `partnerit-ssh` is Unix-only
//! (its askpass endpoint is a Unix socket) and pulls in the MCP and gate crates, while this library must build on
//! Windows and macOS too. It belongs in a small shared crate; until then the two copies must keep the same behaviour.

use std::fmt;

/// A credential typed by the human. Not `Display`, its `Debug` hides the content, and the memory is overwritten when it
/// is dropped (best effort: copies made elsewhere are not; see the crate documentation for IronRDP's copies).
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }

    /// The content, for the one place that hands it to the RDP connector.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zero_string(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

/// Overwrites the bytes of `s` with zeros and empties it.
pub(crate) fn zero_string(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8, and the length does not change before `clear`.
    unsafe { s.as_mut_vec() }.fill(0);
    s.clear();
}

/// Overwrites a byte buffer with zeros.
pub(crate) fn zero_bytes(b: &mut [u8]) {
    b.fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_content() {
        let s = Secret::new("visibly-fake-secret");
        assert_eq!(format!("{s:?}"), "Secret(hidden)");
        assert_eq!(s.expose(), "visibly-fake-secret");
    }

    #[test]
    fn zero_string_overwrites() {
        let mut s = String::from("abc");
        let ptr = s.as_ptr();
        let cap = s.capacity();
        zero_string(&mut s);
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap);
        // SAFETY: the allocation is still owned by `s` (clear keeps the capacity), 3 bytes were initialised.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, 3) };
        assert_eq!(bytes, &[0, 0, 0]);
    }
}
