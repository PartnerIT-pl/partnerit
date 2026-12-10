//! A credential typed by the human.
//!
//! The same type as `partnerit_rdp::Secret` and `partnerit_ssh::Secret`. It is repeated here because `partnerit-rdp` pulls in the whole RDP
//! stack and `partnerit-ssh` is Unix-only, while this library must build on Windows and macOS too. It belongs in a small
//! shared crate; until then the copies must keep the same behaviour.

use std::fmt;

/// A credential typed by the human. Not `Display`, its `Debug` hides the content, and the memory is overwritten when it
/// is dropped (best effort: copies made elsewhere are not; see the crate documentation for `vnc-rs`'s copies).
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }

    /// The content, for the one place that hands it to the VNC connector.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8, and the length does not change before `clear`.
        unsafe { self.0.as_mut_vec() }.fill(0);
        self.0.clear();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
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
}
