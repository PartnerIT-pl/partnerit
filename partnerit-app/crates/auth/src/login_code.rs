//! The short code of a login, which the window shows beside its login view and the server's login page shows too, so that
//! the person matches the page to their own window (job-8vg.32): the name of a device is chosen by the client, the code
//! is not. The specification is `partnerit-server/server/lib/login-code.ts`; both ends compute the code from what the
//! authorization request carries, and nothing new is sent.
//!
//! The derivation is slow on purpose (100,000 rounds, tens of milliseconds): call it from a thread that may block.

const SALT: &[u8] = b"partnerit-login-code-v1";
const ROUNDS: u32 = 100_000;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The code (`XXXX-XXXX`) of the authorization request `url`; `None` when it names no client, challenge or redirect
/// address, or a value holds a line break (the message separates the values with one).
pub fn login_code(url: &url::Url) -> Option<String> {
    let value = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap_or_default();
    let [client, challenge, state, redirect] = ["client_id", "code_challenge", "state", "redirect_uri"].map(value);
    if client.is_empty() || challenge.is_empty() || redirect.is_empty() {
        return None;
    }
    let values = [client, challenge, state, redirect];
    if values.iter().any(|v| v.contains('\n')) {
        return None;
    }
    let bytes: [u8; 5] = pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 5>(values.join("\n").as_bytes(), SALT, ROUNDS);
    let bits = bytes.iter().fold(0u64, |bits, b| bits << 8 | u64::from(*b));
    let code: String = (0..8).map(|i| ALPHABET[(bits >> (35 - 5 * i) & 31) as usize] as char).collect();
    Some(format!("{}-{}", &code[..4], &code[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_of(client: &str, challenge: &str, state: &str) -> Option<String> {
        let mut url = url::Url::parse("https://server.example/api/auth/oauth2/authorize").unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client)
            .append_pair("redirect_uri", "http://127.0.0.1:49152/callback")
            .append_pair("state", state)
            .append_pair("code_challenge", challenge);
        login_code(&url)
    }

    /// The vector of the server's test (`partnerit-server/tests/device-labels-unit.ts`).
    #[test]
    fn the_code_is_the_one_the_server_computes() {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(code_of("client-1", challenge, "state-1").as_deref(), Some("HD6M-EW82"));
        assert_ne!(code_of("client-1", challenge, "state-2").as_deref(), Some("HD6M-EW82"));
        assert_eq!(code_of("client-1", "", "state-1"), None);
        assert_eq!(code_of("client-1", challenge, "state-1\nhttp"), None);
    }
}
