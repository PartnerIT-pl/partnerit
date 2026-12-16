//! Whether a found value can be a real token of its type, judged by its format alone ([`SecretFormat`]). A hint for the person
//! who reviews the incident: it removes no hit, changes nothing of the redaction, and asks nobody (no network). Nothing of
//! the value is kept, only the verdict.
//!
//! | Format | Check | Confirmed by |
//! |---|---|---|
//! | GitHub `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` with 36 characters | the last 6 are the CRC-32 of the others, without the prefix, in base 62 | GitHub, "Behind GitHub's new authentication token formats" (2021-04-05); that the prefix is left out and the order of the digits: two published tokens, checked on 2026-12-16 |
//! | the same prefixes, longer | `valid` when that checksum agrees, else `unknown`: GitHub documents no checksum for them | as above |
//! | GitHub `ghs_<app id>_<JWT>` | as a JWT | GitHub changelog, 2026-04-24 |
//! | npm `npm_` | as GitHub's | GitHub, "Announcing npm's new access token format" (2021-09-23) |
//! | JWT | header and payload are JSON objects, the header names `alg`; `exp` | RFC 7515, RFC 7519 |
//! | PyPI `pypi-` | a whole macaroon of version 2 | docs.pypi.org/api/secrets, Warehouse `macaroons/services.py`, libmacaroons `doc/format.txt` |
//! | AWS `AKIA`, `ASIA` | `invalid` with a digit that base 32 does not have (0, 1, 8, 9), else `unknown`: an alphabet can only contradict | not documented by AWS; published analyses of the ids agree on the alphabet, so this is the weakest check here |
//! | Azure keys of 84 characters | Microsoft's checksum: `valid`, else `unknown`, because other things have 84 characters too | `catalog/checksum.rs` |
//!
//! `unknown` on purpose: GitHub's fine-grained `github_pat_` (GitHub does not describe its checksum, and published tokens do
//! not fit the one above), Anthropic and OpenAI keys (their markers are known from scanners only), and everything else.
//!
//! A value that the text cuts short is `unknown`, never `invalid`: a terminal wraps long lines.

use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

pub use partnerit_audit::SecretFormat;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::catalog::checksum;
use crate::validate::base64url_decode;

/// Prefixes that a rule may leave readable in front of the value it hides.
const PREFIXES: [&[u8]; 7] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"npm_", b"pypi-"];

/// The format of the value at `range` of `text`, now.
pub(crate) fn check(text: &[u8], range: &Range<usize>) -> SecretFormat {
    // A clock before 1970 makes no token expired.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    check_at(text, range, now)
}

fn check_at(text: &[u8], range: &Range<usize>, now: f64) -> SecretFormat {
    // The token goes on behind the hit, so what was found is not all of it.
    if text.get(range.end).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return SecretFormat::Unknown;
    }
    let before = &text[..range.start];
    let prefix = PREFIXES.iter().find(|p| before.ends_with(p)).map_or(0, |p| p.len());
    let token = &text[range.start - prefix..range.end];
    let split = PREFIXES.iter().find_map(|p| Some((*p, token.strip_prefix(*p)?)));
    match split {
        Some((b"pypi-", body)) => pypi(body),
        Some((b"ghs_", body)) if app_jwt(body).is_some() => jwt(app_jwt(body).unwrap_or_default(), text, range.end, now),
        Some((_, body)) => crc(body),
        None if token.starts_with(b"eyJ") => jwt(token, text, range.end, now),
        None if token.len() == 20 && (token.starts_with(b"AKIA") || token.starts_with(b"ASIA")) => aws(&token[4..]),
        None if token.len() == checksum::AZURE_KEY && checksum::azure(token) => SecretFormat::Valid,
        None => SecretFormat::Unknown,
    }
}

/// Of two verdicts about one hit, found in the text and in a decoded copy of it, the one that says more. What fits a
/// checksum fits it by no accident, while a value can look broken because it is still escaped.
pub(crate) fn stronger(a: SecretFormat, b: SecretFormat) -> SecretFormat {
    let rank = |f| match f {
        SecretFormat::Unknown => 0,
        SecretFormat::Invalid => 1,
        SecretFormat::Expired => 2,
        SecretFormat::Valid => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// GitHub's and npm's checksum.
fn crc(body: &[u8]) -> SecretFormat {
    if body.len() < 36 || !body.iter().all(u8::is_ascii_alphanumeric) {
        return SecretFormat::Unknown;
    }
    let (random, seen) = body.split_at(body.len() - 6);
    let digits = checksum::base62(crc32(random));
    let (zeros, rest) = seen.split_at(6 - digits.len());
    if zeros.iter().all(|c| *c == b'0') && rest == digits {
        SecretFormat::Valid
    } else if body.len() == 36 {
        SecretFormat::Invalid
    } else {
        SecretFormat::Unknown
    }
}

/// CRC-32 of IEEE 802.3, as zlib computes it. Without a table: it runs over a few dozen bytes of a found token.
fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, b| (0..8).fold(crc ^ u32::from(*b), |c, _| (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())))
}

/// The JWT of a GitHub App installation token in the format of 2026, `<app id>_<JWT>`.
fn app_jwt(body: &[u8]) -> Option<&[u8]> {
    let at = body.iter().position(|c| *c == b'_')?;
    (at > 0 && body[..at].iter().all(u8::is_ascii_digit) && body[at + 1..].starts_with(b"eyJ")).then(|| &body[at + 1..])
}

#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    /// Encrypted, compressed or not base64 (RFC 7516, RFC 7797): the payload says nothing here.
    #[serde(default)]
    enc: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    zip: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    b64: Option<serde::de::IgnoredAny>,
}

/// The one claim that is read. The others are skipped by the parser and never stored.
#[derive(Deserialize)]
struct Claims {
    #[serde(default)]
    exp: Option<serde_json::Number>,
}

fn jwt(token: &[u8], text: &[u8], end: usize, now: f64) -> SecretFormat {
    let mut parts = token.split(|c| *c == b'.');
    let (Some(header), Some(payload), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return SecretFormat::Unknown;
    };
    // More parts follow: an encrypted token (JWE) has five.
    if text.get(end) == Some(&b'.') && text.get(end + 1).is_some_and(u8::is_ascii_alphanumeric) {
        return SecretFormat::Unknown;
    }
    let Some(header) = object::<Header>(header) else { return SecretFormat::Invalid };
    if header.enc.is_some() || header.zip.is_some() || header.b64.is_some() {
        return SecretFormat::Unknown;
    }
    let Some(alg) = header.alg else { return SecretFormat::Invalid };
    let Some(claims) = object::<Claims>(payload) else {
        // Another kind of signed content may hold anything.
        let jwt = header.typ.is_none_or(|t| t.to_ascii_lowercase().ends_with("jwt"));
        return if jwt { SecretFormat::Invalid } else { SecretFormat::Unknown };
    };
    if signature.is_empty() && !alg.eq_ignore_ascii_case("none") {
        return SecretFormat::Unknown;
    }
    match claims.exp.and_then(|e| e.as_f64()) {
        Some(exp) if exp <= now => SecretFormat::Expired,
        _ => SecretFormat::Valid,
    }
}

/// A JSON object in base64url. The decoded bytes are erased.
fn object<T: for<'a> Deserialize<'a>>(part: &[u8]) -> Option<T> {
    let json = Zeroizing::new(base64url_decode(part)?);
    // Serde would also fill a structure from an array.
    let is_object = json.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{');
    is_object.then(|| serde_json::from_slice(&json).ok()).flatten()
}

/// The 16 characters behind `AKIA` or `ASIA`. The number of the account is encoded in them; it is not decoded here.
fn aws(id: &[u8]) -> SecretFormat {
    let shape = id.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    if shape && id.iter().any(|c| matches!(c, b'0' | b'1' | b'8' | b'9')) { SecretFormat::Invalid } else { SecretFormat::Unknown }
}

fn pypi(body: &[u8]) -> SecretFormat {
    // PyPI's own pattern; anything else is only a name that starts like a token.
    if body.len() < 85 || !body.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
        return SecretFormat::Unknown;
    }
    let Some(bytes) = base64url_decode(body).map(Zeroizing::new) else { return SecretFormat::Unknown };
    match macaroon(&bytes) {
        Ok(()) => SecretFormat::Valid,
        Err(Broken::Cut) => SecretFormat::Unknown,
        Err(Broken::Wrong) => SecretFormat::Invalid,
    }
}

enum Broken {
    /// It ends too early: perhaps the text was cut.
    Cut,
    Wrong,
}

/// A macaroon of version 2: the version, a section with location and identifier, a section for each caveat, an empty
/// section, the signature. A section is a run of packets with rising types, closed by a zero.
fn macaroon(bytes: &[u8]) -> Result<(), Broken> {
    const LOCATION: usize = 1;
    const IDENTIFIER: usize = 2;
    const SIGNATURE: usize = 6;
    let Some((2, mut rest)) = bytes.split_first() else { return Err(Broken::Wrong) };
    if section(&mut rest)? != [LOCATION, IDENTIFIER] {
        return Err(Broken::Wrong);
    }
    loop {
        let types = section(&mut rest)?;
        if types.is_empty() {
            break;
        }
        if !types.contains(&IDENTIFIER) {
            return Err(Broken::Wrong);
        }
    }
    match packet(&mut rest)? {
        Some((SIGNATURE, 32)) if rest.is_empty() => Ok(()),
        _ => Err(Broken::Wrong),
    }
}

/// The types of the packets of one section.
fn section(rest: &mut &[u8]) -> Result<Vec<usize>, Broken> {
    let mut types = Vec::new();
    while let Some((kind, _)) = packet(rest)? {
        // Also keeps the list short: the format has types up to 6.
        if kind > 6 || types.last().is_some_and(|last| *last >= kind) {
            return Err(Broken::Wrong);
        }
        types.push(kind);
    }
    Ok(types)
}

/// Type and length of the next packet, `None` for the end of a section.
fn packet(rest: &mut &[u8]) -> Result<Option<(usize, usize)>, Broken> {
    let kind = number(rest)?;
    if kind == 0 {
        return Ok(None);
    }
    let len = number(rest)?;
    *rest = rest.get(len..).ok_or(Broken::Cut)?;
    Ok(Some((kind, len)))
}

/// A number in LEB128. Warehouse reads three bytes at most too.
fn number(rest: &mut &[u8]) -> Result<usize, Broken> {
    let mut n = 0;
    for shift in [0, 7, 14] {
        let (b, tail) = rest.split_first().ok_or(Broken::Cut)?;
        *rest = tail;
        n |= usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(n);
        }
    }
    Err(Broken::Wrong)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_800_000_000.0;

    fn of(text: &str) -> SecretFormat {
        check_at(text.as_bytes(), &(0..text.len()), NOW)
    }

    fn b64(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            out.extend((0..=c.len()).map(|i| char::from(A[(n >> (18 - 6 * i)) as usize & 63])));
        }
        out
    }

    /// A body with its checksum, made here: the source must not hold a string that looks like a live token.
    fn signed(random: &str) -> String {
        let digits = String::from_utf8(checksum::base62(crc32(random.as_bytes()))).unwrap();
        format!("{random}{digits:0>6}")
    }

    #[test]
    fn crc32_is_the_standard_one() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Outside the repository, on 2026-12-16: two tokens published as examples agree with this checksum.
    }

    #[test]
    fn github_and_npm_checksums() {
        let random = "FaKe0ExAmPlE1q7W9z2X".repeat(2)[..30].to_string();
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_"] {
            let good = format!("{prefix}{}", signed(&random));
            assert_eq!(of(&good), SecretFormat::Valid, "{prefix}");
            for at in [4, 20, 33, 34, 39] {
                let mut bad = good.clone().into_bytes();
                bad[at] = if bad[at] == b'Q' { b'R' } else { b'Q' };
                assert_eq!(of(std::str::from_utf8(&bad).unwrap()), SecretFormat::Invalid, "{prefix}, changed at {at}");
            }
            // The prefix stays readable: the hit is the part behind it.
            assert_eq!(check_at(good.as_bytes(), &(4..good.len()), NOW), SecretFormat::Valid);
            // Without any prefix nobody knows what it is, and cut short it is not judged.
            assert_eq!(of(&good[4..]), SecretFormat::Unknown);
            assert_eq!(check_at(good.as_bytes(), &(0..good.len() - 1), NOW), SecretFormat::Unknown);
            assert_eq!(of(&good[..39]), SecretFormat::Unknown);
        }
        let long = "FaKe0ExAmPlE1q7W9z2X".repeat(4)[..70].to_string();
        assert_eq!(of(&format!("ghr_{}", signed(&long))), SecretFormat::Valid);
        assert_eq!(of(&format!("ghr_{long}Qwerty")), SecretFormat::Unknown);
        assert_eq!(of(&format!("github_pat_{}", signed(&long))), SecretFormat::Unknown);
    }

    /// The checksum has fewer than six digits for about one body in 60; zeros fill it.
    #[test]
    fn a_short_checksum_is_padded() {
        let random = (0..10_000).map(|i| format!("FaKeExAmPlE{i:0>19}")).find(|r| checksum::base62(crc32(r.as_bytes())).len() < 6).unwrap();
        assert_eq!(of(&format!("ghp_{}", signed(&random))), SecretFormat::Valid);
        assert_eq!(of(&format!("ghp_{}", signed(&random).replace("FaKe", "FaKf"))), SecretFormat::Invalid);
    }

    #[test]
    fn jwt_structure_and_expiry() {
        let jwt = |header: &str, payload: &str| format!("{}.{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()), "FaKe".repeat(8));
        let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
        for (header, payload, expected) in [
            (hs, r#"{"sub":"fake"}"#, SecretFormat::Valid),
            (hs, r#"{"sub":"fake","exp":1800000001}"#, SecretFormat::Valid),
            (hs, r#"{"sub":"fake","exp":1800000000}"#, SecretFormat::Expired),
            (hs, r#"{"sub":"fake","exp":1500000000.5}"#, SecretFormat::Expired),
            (hs, r#"{"exp":null}"#, SecretFormat::Valid),
            (hs, r#"{"exp":"tomorrow"}"#, SecretFormat::Invalid),
            (hs, "[]", SecretFormat::Invalid),
            (hs, r#"{"sub":"fake""#, SecretFormat::Invalid),
            (hs, "not json", SecretFormat::Invalid),
            (r#"{"typ":"JWT"}"#, "{}", SecretFormat::Invalid),
            (r#"{"alg":"HS256"}"#, "not json", SecretFormat::Invalid),
            (r#"{"alg":"HS256","typ":"other"}"#, "not json", SecretFormat::Unknown),
            (r#"{"alg":"dir","enc":"A256GCM"}"#, "not json", SecretFormat::Unknown),
            (r#"{"alg":"ES256","zip":"DEF"}"#, "not json", SecretFormat::Unknown),
        ] {
            assert_eq!(of(&jwt(header, payload)), expected, "{header} {payload}");
        }
        let good = jwt(hs, r#"{"exp":1}"#);
        assert_eq!(of(&format!("ghs_12345_{good}")), SecretFormat::Expired);
        let end = good.len();
        assert_eq!(check_at(format!("{good}.FaKe.FaKe").as_bytes(), &(0..end), NOW), SecretFormat::Unknown, "five parts");
        assert_eq!(check_at(format!("{good}. A sentence").as_bytes(), &(0..end), NOW), SecretFormat::Expired);
        let unsigned = &good[..good.rfind('.').unwrap() + 1];
        assert_eq!(of(unsigned), SecretFormat::Unknown, "the signature may stand on the next line");
        assert_eq!(of(unsigned.trim_end_matches('.')), SecretFormat::Unknown);
    }

    #[test]
    fn aws_ids_have_the_alphabet_of_base_32() {
        assert_eq!(of(&format!("AKIA{}", "FAKE234567FAKEQZ")), SecretFormat::Unknown);
        for wrong in ["0", "1", "8", "9"] {
            assert_eq!(of(&format!("ASIA{wrong}{}", "FAKE234567FAKEQ")), SecretFormat::Invalid);
        }
        assert_eq!(of(&format!("AKIA{}", "fake018967FAKEQZ")), SecretFormat::Unknown);
    }

    #[test]
    fn pypi_tokens_are_macaroons() {
        let packet = |kind: u8, data: &[u8]| [&[kind, data.len() as u8][..], data].concat();
        let head = [&[2][..], &packet(1, b"pypi.org"), &packet(2, b"00000000-fake-fake-fake-000000000000"), &[0]].concat();
        let caveat = [&packet(2, b"[0, 1, 2]")[..], &[0]].concat();
        let whole = |parts: &[&[u8]]| format!("pypi-{}", b64(&parts.concat()));
        let signature = packet(6, &[7; 32]);
        let good = whole(&[&head, &caveat, &caveat, &[0], &signature]);
        assert_eq!(of(&good), SecretFormat::Valid);
        assert_eq!(of(&whole(&[&head, &[0], &signature])), SecretFormat::Valid);
        assert_eq!(check_at(good.as_bytes(), &(5..good.len()), NOW), SecretFormat::Valid);
        assert_eq!(of(&good[..good.len() - 8]), SecretFormat::Unknown, "cut short");
        assert_eq!(of(&whole(&[&head, &caveat, &[0], &signature, &[0, 0, 0]])), SecretFormat::Invalid, "more behind the signature");
        assert_eq!(of(&whole(&[&head, &caveat, &[0], &packet(6, &[7; 20])])), SecretFormat::Invalid, "a short signature");
        assert_eq!(of(&format!("pypi-{}", "FaKe0ExAmPlE1q7W9z2X".repeat(6))), SecretFormat::Invalid);
        assert_eq!(of("pypi-mirror-2026"), SecretFormat::Unknown);
    }

    #[test]
    fn azure_keys_can_only_be_confirmed() {
        let key = checksum::tests::key_with_checksum(3);
        assert_eq!(of(&key), SecretFormat::Valid);
        assert_eq!(of(&key.replace(&key[..1], "Q")), SecretFormat::Unknown);
        assert_eq!(of(&"f4ce0e1a".repeat(4)), SecretFormat::Unknown, "the older keys have no checksum");
    }

    #[test]
    fn other_values_are_unknown_and_no_input_panics() {
        for v in ["", "x", "ghp_", "npm_x", "pypi-", "eyJ", "eyJ..", "AKIA", "hunter2", "ghs__eyJ", "ghs_1_eyJ.."] {
            assert!(matches!(of(v), SecretFormat::Unknown | SecretFormat::Invalid), "{v}");
        }
        assert_eq!(check_at("ghp_ż".as_bytes(), &(4..6), NOW), SecretFormat::Unknown);
    }
}
