//! The offline format check of found secrets, from the text to the incident and its audit event. Every token is made here,
//! at run time: no file may hold one that looks real.

use partnerit_audit::{Event, Reach, Reached, SecretFormat};
use partnerit_secrets::{command_secret, redact, CommandShell, Incident, Occurrence, Origin, Redaction, Route, State, Where, Who};
use time::OffsetDateTime;

/// CRC-32 and base 62 written again, apart from the code under test.
fn checksum(body: &str) -> String {
    let mut crc = u32::MAX;
    for b in body.bytes() {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { crc >> 1 ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    let (mut n, mut out) = (!crc, String::new());
    for _ in 0..6 {
        let digit = (n % 62) as u8;
        out.insert(0, char::from(match digit { 0..=9 => b'0' + digit, 10..=35 => b'A' + digit - 10, _ => b'a' + digit - 36 }));
        n /= 62;
    }
    out
}

fn github(right: bool) -> String {
    let body = &"FaKe0ExAmPlE1q7W9z2X".repeat(2)[..30];
    let sum = checksum(if right { body } else { "another body" });
    format!("gh{}{body}{sum}", "p_")
}

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - c.len()));
        out.extend((0..4).map(|i| if i <= c.len() { char::from(A[(n >> (18 - 6 * i)) as usize & 63]) } else { '=' }));
    }
    out
}

fn jwt(exp: i64) -> String {
    let part = |json: &str| base64(json.as_bytes()).trim_end_matches('=').replace('+', "-").replace('/', "_");
    format!("{}.{}.{}", part(r#"{"alg":"HS256","typ":"JWT"}"#), part(&format!(r#"{{"sub":"fake-subject","exp":{exp}}}"#)), "FaKe".repeat(8))
}

fn only(text: &str) -> (Redaction, SecretFormat) {
    let r = redact(text);
    assert_eq!(r.hits.len(), 1, "{}", r.text);
    let format = r.hits[0].format;
    (r, format)
}

fn occurrence() -> Occurrence {
    Occurrence {
        id: "inc-1".into(),
        who: Who::default(),
        where_: Where::default(),
        at: OffsetDateTime::UNIX_EPOCH,
        route: Route::ToolResult,
        origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "call-1".into() },
        field: None,
        reached: Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No },
    }
}

#[test]
fn the_check_sees_through_readable_prefixes_and_every_decoded_form() {
    for (right, expected) in [(true, SecretFormat::Valid), (false, SecretFormat::Invalid)] {
        let token = github(right);
        let (r, format) = only(&format!("cloned with {token}\n"));
        assert!(r.text.contains("ghp_[REDACTED:"), "the prefix stays readable: {}", r.text);
        assert_eq!(format, expected);
        for text in [
            format!("GITHUB_TOKEN={token}\n"),
            format!("Authorization: Bearer {token}\n"),
            format!("https://fake-user:{token}@github.com/fake/fake.git\n"),
            // One letter of the token written as an escape, in JSON.
            format!("{{\"note\": \"{}\"}}\n", token.replacen('F', "\\u0046", 1)),
            format!("echo {} | base64 -d\n", base64(format!("GITHUB_TOKEN={token}\n").as_bytes())),
        ] {
            assert_eq!(only(&text).1, expected, "{}", redact(&text).text);
        }
        let wide: Vec<u8> = format!("GITHUB_TOKEN={token}\r\n").encode_utf16().flat_map(u16::to_le_bytes).collect();
        let hits = partnerit_secrets::scan_bytes(&wide);
        assert_eq!((hits.len(), hits[0].format(&wide)), (1, expected), "UTF-16");
    }
    assert_eq!(only(&format!("id_token: {}\n", jwt(1_000_000_000))).1, SecretFormat::Expired);
    assert_eq!(only(&format!("id_token: {}\n", jwt(99_000_000_000))).1, SecretFormat::Valid);
    assert_eq!(only("db_password=Fk9Q-7zW3-fake\n").1, SecretFormat::Unknown);
}

#[test]
fn the_verdict_changes_neither_the_redaction_nor_the_state() {
    let (good, _) = only(&format!("cloned with {}\n", github(true)));
    let (bad, _) = only(&format!("cloned with {}\n", github(false)));
    assert_eq!(good.text, bad.text);
    assert_eq!((good.hits[0].rule, &good.hits[0].original), (bad.hits[0].rule, &bad.hits[0].original));
    let incident = Incident::from_hit(&bad.hits[0], occurrence());
    assert_eq!((incident.format, &incident.state), (SecretFormat::Invalid, &State::Open));
}

#[test]
fn the_incident_and_its_audit_event_say_the_format_and_nothing_of_the_token() {
    let token = jwt(1_000_000_000);
    let (r, _) = only(&format!("id_token: {token}\n"));
    let incident = Incident::from_hit(&r.hits[0], occurrence());
    let json = serde_json::to_value(&incident).unwrap();
    assert_eq!(json["format"], "expired");
    let event = incident.audit_event();
    assert!(matches!(event, Event::SecretDetected { format: Some(SecretFormat::Expired), .. }));
    for text in [json.to_string(), serde_json::to_string(&event).unwrap()] {
        assert!(!text.contains("fake-subject") && !text.contains("1000000000") && !text.contains(&token[..12]), "{text}");
    }
    // A record of a version without the check.
    let mut old = json;
    old.as_object_mut().unwrap().remove("format");
    assert_eq!(serde_json::from_value::<Incident>(old).unwrap().format, SecretFormat::Unknown);
}

#[test]
fn a_refused_command_has_a_format_when_a_text_rule_found_the_value() {
    let c = command_secret(&format!("git clone {}", github(true)), CommandShell::Posix).unwrap();
    assert!(c.range.is_some());
    assert_eq!(Incident::from_command(&c, None, occurrence()).format, SecretFormat::Valid);
}

/// GitHub's installation tokens since 2026 are `ghs_<app id>_<JWT>`.
#[test]
fn a_stateless_installation_token_is_read_as_its_jwt() {
    assert_eq!(only(&format!("GITHUB_TOKEN=ghs_123456_{}\n", jwt(1_000_000_000))).1, SecretFormat::Expired);
    let hits = redact(&format!("cloned with ghs_123456_{}\n", jwt(1_000_000_000))).hits.len();
    eprintln!("bare ghs_<app id>_<JWT>: {hits} hit(s)");
}
