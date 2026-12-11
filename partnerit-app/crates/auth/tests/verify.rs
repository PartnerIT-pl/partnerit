//! Offline verification of the ticket: every way a token can be wrong, and the boundary of the expiry.
mod common;

use common::{jwks_json, signing_key, Mint, START};
use partnerit_auth::{verify_ticket, Expect, KeySet, VerifyError, RESOURCE};

const ISSUER: &str = "http://127.0.0.1:38418";
const DEVICE: &str = "partnerit_dev_test-device";
const LEEWAY: i64 = 30;

fn keys() -> KeySet {
    KeySet::from_jwks(&jwks_json(&[("k1".into(), signing_key(1))])).unwrap()
}

fn expect(now: i64) -> Expect<'static> {
    Expect { issuer: ISSUER, audience: RESOURCE, device_id: DEVICE, now, leeway: LEEWAY }
}

fn good() -> Mint {
    Mint::good(ISSUER, DEVICE, START)
}

fn check(token: &str, now: i64) -> Result<partnerit_auth::Ticket, VerifyError> {
    verify_ticket(token, &keys(), &expect(now))
}

#[test]
fn a_good_token_gives_user_roles_device_and_expiry() {
    let ticket = check(&good().token(), START).unwrap();
    assert_eq!(ticket.user_id, "user-1");
    assert_eq!(ticket.roles, ["manager", "operator"]);
    assert_eq!(ticket.device_id, DEVICE);
    assert_eq!(ticket.expires_at, START + 3600);
    assert_eq!(ticket.issued_at, Some(START));
}

#[test]
fn the_name_claim_is_carried_and_a_missing_or_blank_one_is_none() {
    assert_eq!(check(&good().token(), START).unwrap().name.as_deref(), Some("Visibly Fake"));
    assert_eq!(check(&Mint { name: Some("  Padded  ".into()), ..good() }.token(), START).unwrap().name.as_deref(), Some("Padded"));
    assert_eq!(check(&Mint { name: None, ..good() }.token(), START).unwrap().name, None, "a ticket from an older server");
    assert_eq!(check(&Mint { name: Some("   ".into()), ..good() }.token(), START).unwrap().name, None);
}

#[test]
fn alg_none_and_other_algorithms_are_refused() {
    for alg in ["none", "HS256", "RS256", "ES256", "eddsa", ""] {
        let token = Mint { alg: alg.into(), ..good() }.token();
        assert_eq!(check(&token, START), Err(VerifyError::Algorithm), "alg {alg:?}");
    }
}

#[test]
fn a_changed_payload_character_breaks_the_signature() {
    let token = good().token();
    let parts: Vec<&str> = token.split('.').collect();
    let mid = parts[1].len() / 2;
    let mut payload = parts[1].to_string();
    let replacement = if payload.as_bytes()[mid] == b'A' { "B" } else { "A" };
    payload.replace_range(mid..=mid, replacement);
    let tampered = format!("{}.{}.{}", parts[0], payload, parts[2]);
    assert_eq!(check(&tampered, START), Err(VerifyError::BadSignature));
}

#[test]
fn a_token_signed_by_another_key_with_a_known_kid_is_refused() {
    let token = Mint { key: signing_key(2), ..good() }.token();
    assert_eq!(check(&token, START), Err(VerifyError::BadSignature));
}

#[test]
fn an_unknown_kid_is_reported_as_such() {
    let token = Mint { kid: "k-other".into(), ..good() }.token();
    assert_eq!(check(&token, START), Err(VerifyError::UnknownKey));
}

#[test]
fn wrong_issuer_audience_and_device_are_refused() {
    let wrong_issuer = Mint { iss: "http://127.0.0.1:1".into(), ..good() }.token();
    assert_eq!(check(&wrong_issuer, START), Err(VerifyError::WrongIssuer));
    let wrong_audience = Mint { aud: serde_json::json!(["urn:other"]), ..good() }.token();
    assert_eq!(check(&wrong_audience, START), Err(VerifyError::WrongAudience));
    let other_device = Mint { device: "partnerit_dev_somebody-else".into(), ..good() }.token();
    assert_eq!(check(&other_device, START), Err(VerifyError::WrongDevice));
}

#[test]
fn the_audience_may_be_a_single_string() {
    let token = Mint { aud: serde_json::json!(RESOURCE), ..good() }.token();
    assert!(check(&token, START).is_ok());
}

#[test]
fn a_trailing_slash_on_the_issuer_does_not_matter() {
    let token = Mint { iss: format!("{ISSUER}/"), ..good() }.token();
    assert!(check(&token, START).is_ok());
}

#[test]
fn expiry_at_the_leeway_boundary() {
    let token = good().token();
    let exp = START + 3600;
    assert!(check(&token, exp - 1).is_ok());
    assert!(check(&token, exp).is_ok(), "inside the leeway the ticket still counts");
    assert!(check(&token, exp + LEEWAY - 1).is_ok(), "the last second of the leeway");
    assert_eq!(check(&token, exp + LEEWAY), Err(VerifyError::Expired { expires_at: exp }), "the first second after the leeway");
}

#[test]
fn malformed_tokens_are_refused_without_panicking() {
    for token in ["", "a", "a.b", "a.b.c.d", "!!.!!.!!", &"x".repeat(20_000)] {
        assert!(check(token, START).is_err(), "{token:.20}");
    }
    // a valid header and signature part but a payload that is not JSON: the signature fails first
    let token = good().token();
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(check(&format!("{}.e30.{}", parts[0], parts[2]), START), Err(VerifyError::BadSignature));
}

#[test]
fn a_signed_token_without_roles_or_device_is_refused() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::Signer;
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1"}"#);
    let sign = |claims: serde_json::Value| {
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signed = format!("{header}.{payload}");
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signing_key(1).sign(signed.as_bytes()).to_bytes()))
    };
    let base = serde_json::json!({"iss": ISSUER, "aud": RESOURCE, "sub": "u", "exp": START + 100, "device_id": DEVICE, "roles": ["operator"]});
    assert!(check(&sign(base.clone()), START).is_ok());
    for member in ["roles", "device_id", "sub", "exp"] {
        let mut claims = base.clone();
        claims.as_object_mut().unwrap().remove(member);
        assert_eq!(check(&sign(claims), START), Err(VerifyError::MissingClaim), "without {member}");
    }
}

#[test]
fn key_sets_skip_what_is_not_ed25519() {
    let document = r#"{"keys":[{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB"},{"kty":"OKP","crv":"Ed25519","kid":"short","x":"AAAA"},{"kty":"OKP","crv":"Ed25519","x":"AAAA"}]}"#;
    assert!(KeySet::from_jwks(document).unwrap().is_empty());
    assert!(KeySet::from_jwks("not json").is_err());
}

#[test]
fn debug_output_of_a_ticket_has_no_token_text() {
    let token = good().token();
    let ticket = check(&token, START).unwrap();
    assert!(!format!("{ticket:?}").contains(token.split('.').nth(2).unwrap()));
}

#[test]
fn debug_output_of_a_ticket_leaves_the_name_out() {
    let ticket = check(&good().token(), START).unwrap();
    let printed = format!("{ticket:?}");
    assert!(!printed.contains("Visibly Fake") && printed.contains("user-1"), "{printed}");
}
