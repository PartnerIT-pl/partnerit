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

/// A refresh token of the form the server's library makes: 32 random letters.
pub(crate) fn random_refresh_token() -> Result<partnerit_credentials::Secret, AuthError> {
    let mut token = String::with_capacity(32);
    let mut buffer = [0u8; 64];
    while token.len() < 32 {
        getrandom::fill(&mut buffer).map_err(|_| AuthError::Storage("the system random generator failed".into()))?;
        // 208 = 4 * 52: every letter is as likely as the others.
        token.extend(buffer.iter().filter(|b| **b < 208).map(|b| (if b % 52 < 26 { b'A' + b % 52 } else { b'a' + b % 52 - 26 }) as char).take(32 - token.len()));
    }
    Ok(partnerit_credentials::Secret::new(token))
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
