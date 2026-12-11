//! Offline verification of the ticket: an EdDSA (Ed25519) JWT.
//!
//! Order of checks: the header is read only to learn `alg` and `kid`; the signature is verified before the payload is
//! parsed (a changed payload need not even be valid JSON); then issuer, audience, device and, last, the expiry, so that
//! "expired" always means "expired and authentic".

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::error::AuthError;

/// A token longer than this is refused without parsing (a real ticket is a few hundred bytes).
const MAX_TOKEN_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("the token is not a well-formed JWT")]
    Malformed,
    #[error("the signature algorithm is not EdDSA")]
    Algorithm,
    #[error("the signing key is not known")]
    UnknownKey,
    #[error("the signature is invalid")]
    BadSignature,
    #[error("the issuer is not this server")]
    WrongIssuer,
    #[error("the audience is not this application's API")]
    WrongAudience,
    #[error("the token belongs to another device")]
    WrongDevice,
    #[error("a required claim is missing or has the wrong type")]
    MissingClaim,
    #[error("the ticket has expired")]
    Expired { expires_at: i64 },
}

impl VerifyError {
    pub fn code(&self) -> &'static str {
        match self {
            VerifyError::Malformed => "malformed",
            VerifyError::Algorithm => "algorithm",
            VerifyError::UnknownKey => "unknown_key",
            VerifyError::BadSignature => "bad_signature",
            VerifyError::WrongIssuer => "wrong_issuer",
            VerifyError::WrongAudience => "wrong_audience",
            VerifyError::WrongDevice => "wrong_device",
            VerifyError::MissingClaim => "missing_claim",
            VerifyError::Expired { .. } => "expired",
        }
    }
}

/// What a verified ticket says. It does not hold the token text, and `Debug` leaves the name out (personal data), so
/// printing it is safe.
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    pub user_id: String,
    /// The `name` claim: the account's display name. `None` when the claim is absent or empty (a ticket from an older
    /// server), so the caller falls back to the user id.
    pub name: Option<String>,
    pub roles: Vec<String>,
    pub device_id: String,
    pub issued_at: Option<i64>,
    /// The `exp` claim, seconds since the Unix epoch. The ticket is accepted until `expires_at + leeway`.
    pub expires_at: i64,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("user_id", &self.user_id)
            .field("name", &self.name.as_ref().map(|_| "<hidden>"))
            .field("roles", &self.roles)
            .field("device_id", &self.device_id)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The public keys of the server, by `kid`.
#[derive(Debug, Clone, Default)]
pub struct KeySet {
    keys: BTreeMap<String, VerifyingKey>,
}

impl KeySet {
    /// Parses a JWKS document. Only Ed25519 keys (`kty` OKP, `crv` Ed25519) with a `kid` are taken; others are skipped.
    pub fn from_jwks(text: &str) -> Result<KeySet, AuthError> {
        let document: Value = serde_json::from_str(text).map_err(|_| AuthError::Protocol("the key set is not JSON"))?;
        let entries = document.get("keys").and_then(Value::as_array).ok_or(AuthError::Protocol("the key set has no keys member"))?;
        let mut keys = BTreeMap::new();
        for entry in entries {
            let field = |name: &str| entry.get(name).and_then(Value::as_str);
            if field("kty") != Some("OKP") || field("crv") != Some("Ed25519") {
                continue;
            }
            let (Some(kid), Some(x)) = (field("kid"), field("x")) else { continue };
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(x) else { continue };
            let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice()) else { continue };
            if let Ok(key) = VerifyingKey::from_bytes(&bytes) {
                keys.insert(kid.to_string(), key);
            }
        }
        Ok(KeySet { keys })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn contains(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }
}

/// What the ticket must satisfy.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub device_id: &'a str,
    /// Now, seconds since the Unix epoch (from the injected clock).
    pub now: i64,
    /// Seconds a token is still accepted after its `exp`.
    pub leeway: i64,
}

fn decode(part: &str) -> Result<Vec<u8>, VerifyError> {
    URL_SAFE_NO_PAD.decode(part).map_err(|_| VerifyError::Malformed)
}

pub fn verify_ticket(token: &str, keys: &KeySet, expect: &Expect<'_>) -> Result<Ticket, VerifyError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(VerifyError::Malformed);
    };
    let header: Value = serde_json::from_slice(&decode(header_b64)?).map_err(|_| VerifyError::Malformed)?;
    // `none`, HS256 and everything else that is not EdDSA ends here.
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        return Err(VerifyError::Algorithm);
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or(VerifyError::UnknownKey)?;
    let key = keys.keys.get(kid).ok_or(VerifyError::UnknownKey)?;
    let signature_bytes: [u8; 64] = decode(signature_b64)?.try_into().map_err(|_| VerifyError::BadSignature)?;
    let signed = &token[..header_b64.len() + 1 + payload_b64.len()];
    key.verify_strict(signed.as_bytes(), &Signature::from_bytes(&signature_bytes)).map_err(|_| VerifyError::BadSignature)?;

    let claims: Value = serde_json::from_slice(&decode(payload_b64)?).map_err(|_| VerifyError::Malformed)?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss").map(|iss| iss.trim_end_matches('/')) != Some(expect.issuer.trim_end_matches('/')) {
        return Err(VerifyError::WrongIssuer);
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == expect.audience,
        Some(Value::Array(list)) => list.iter().any(|aud| aud.as_str() == Some(expect.audience)),
        _ => false,
    };
    if !audience_ok {
        return Err(VerifyError::WrongAudience);
    }
    let device_id = text("device_id").ok_or(VerifyError::MissingClaim)?;
    if device_id != expect.device_id {
        return Err(VerifyError::WrongDevice);
    }
    let user_id = text("sub").filter(|sub| !sub.is_empty()).ok_or(VerifyError::MissingClaim)?;
    let roles = claims
        .get("roles")
        .and_then(Value::as_array)
        .and_then(|list| list.iter().map(|role| role.as_str().map(str::to_string)).collect::<Option<Vec<_>>>())
        .ok_or(VerifyError::MissingClaim)?;
    let number = |name: &str| claims.get(name).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.floor() as i64)));
    let expires_at = number("exp").ok_or(VerifyError::MissingClaim)?;
    if expect.now >= expires_at.saturating_add(expect.leeway) {
        return Err(VerifyError::Expired { expires_at });
    }
    let name = text("name").map(str::trim).filter(|name| !name.is_empty()).map(str::to_string);
    Ok(Ticket { user_id: user_id.to_string(), name, roles, device_id: device_id.to_string(), issued_at: number("iat"), expires_at })
}
