//! A credential typed by the human.

use std::fmt;

use zeroize::Zeroize;

/// A credential typed by the human. Not `Display`, its `Debug` hides the content, and the memory is overwritten when it
/// is dropped, as is every clone (best effort: copies made elsewhere, by a socket layer or a protocol library, are not).
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }

    /// The content, for the one place that hands it to `ssh`, the terminal or a protocol connector.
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

/// Overwrites the whole allocation of `s` with zeros (a write the optimiser may not drop) and empties it.
pub fn zero_string(s: &mut String) {
    s.zeroize();
}

/// Overwrites a byte buffer with zeros.
pub fn zero_bytes(b: &mut [u8]) {
    b.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_content() {
        let s = Secret::new("visibly-fake-secret");
        assert_eq!(format!("{s:?}"), "Secret(hidden)");
        assert_eq!(format!("{s:#?}"), "Secret(hidden)");
        assert_eq!(s.expose(), "visibly-fake-secret");
    }

    #[test]
    fn a_clone_has_the_same_content_and_hides_it_too() {
        let s = Secret::new("visibly-fake-secret");
        let c = s.clone();
        drop(s);
        assert_eq!(c.expose(), "visibly-fake-secret");
        assert_eq!(format!("{c:?}"), "Secret(hidden)");
    }

    #[test]
    fn debug_of_a_struct_holding_a_secret_hides_it() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Holder {
            password: Secret,
        }
        let text = format!("{:?}", Holder { password: Secret::new("visibly-fake-secret") });
        assert!(!text.contains("visibly-fake-secret") && text.contains("Secret(hidden)"), "{text}");
    }

    #[test]
    fn zero_string_overwrites_the_allocation_and_empties() {
        let mut s = String::with_capacity(16);
        s.push_str("abc");
        let ptr = s.as_ptr();
        let cap = s.capacity();
        zero_string(&mut s);
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap);
        // SAFETY: the allocation is still owned by `s` (the capacity is unchanged) and its bytes are initialised.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, 3) };
        assert_eq!(bytes, &[0, 0, 0]);
    }

    #[test]
    fn zero_bytes_overwrites() {
        let mut b = [1u8, 2, 3];
        zero_bytes(&mut b);
        assert_eq!(b, [0, 0, 0]);
    }
}
