//! PKCE and the random values of a login: the verifier, the `state` and the S256 challenge.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::AuthError;

pub(crate) fn random_urlsafe(bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| AuthError::Storage("the system random generator failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

/// PKCE S256 (RFC 7636): BASE64URL(SHA-256(verifier)).
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_the_rfc_7636_example() {
        assert_eq!(code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn random_values_differ_and_are_long_enough() {
        let (a, b) = (random_urlsafe(32).unwrap(), random_urlsafe(32).unwrap());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
    }
}
