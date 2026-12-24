//! The Kingfisher catalog: the same findings as the original engine, and how they meet our own rules, placeholders,
//! markers, commands and text that is not ASCII. Values that look like credentials are assembled here at test time.

mod common;
#[path = "common/sample.rs"]
mod sample;

use std::collections::{BTreeMap, BTreeSet};

use partnerit_secrets::{command_secret, redact, scan, scan_bytes, scan_catalog_raw, scan_own_rules, CommandShell, Rule};

/// A value without words or repetitions: `n` letters and digits from a fixed sequence.
fn random(n: usize, alphabet: &[u8]) -> String {
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        alphabet[(x >> 20) as usize % alphabet.len()] as char
    };
    (0..n).map(|_| next()).collect()
}

fn alnum(n: usize) -> String {
    random(n, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
}

fn hex(n: usize) -> String {
    random(n, b"0123456789abcdef")
}

/// One value for a rule of each source: (rule, kind in the marker, value).
fn by_source() -> Vec<(&'static str, &'static str, String)> {
    vec![
        ("text.secret.catalog.betterleaks.digitalocean-access-token", "token", format!("do{}_v1_{}", "o", hex(64))),
        ("text.secret.catalog.kingfisher.railway-api-token.prefixed", "token", format!("rl{}_acct_{}", "wy", alnum(43))),
        ("text.secret.catalog.veles.secrets.circleciproject", "token", format!("CCI{}_{}_{}", "PRJ", alnum(22), hex(40))),
    ]
}

/// The fixture: rule to fingerprint and reported rules.
fn parity() -> BTreeMap<&'static str, (u64, BTreeSet<&'static str>)> {
    let lines = include_str!("fixtures/catalog-parity.tsv").lines().filter(|l| !l.starts_with('#'));
    lines
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f[0], (u64::from_str_radix(f[1], 16).unwrap(), f[2].split(',').filter(|r| *r != "-").collect()))
        })
        .collect()
}

/// The texts of `sample` through this engine and through Kingfisher's: the same rules. Two known differences:
/// - Kingfisher drops the whole scan when a filter fails on a value (a Mapbox token whose middle part is not text); here
///   only that value is dropped, as one that does not have the expected content.
/// - Kingfisher leaves out rules of low confidence, here that is `generic-api-key` (on our exclusion list anyway).
#[test]
fn reports_the_rules_the_original_engine_reports() {
    let expected = parity();
    let mut compared = 0;
    let mut wrong = Vec::new();
    for d in sample::definitions() {
        let (Some(text), Some((fingerprint, rules))) = (sample::text(&d), expected.get(d.id.as_str())) else { continue };
        if sample::fingerprint(&text) != *fingerprint {
            continue;
        }
        compared += 1;
        let mut found: BTreeSet<&str> = scan_catalog_raw(text.as_bytes()).into_iter().map(|(id, _)| id).collect();
        found.remove("betterleaks.generic-api-key");
        if rules.contains("!scan-error") {
            assert!(d.id.starts_with("betterleaks.mapbox-"), "{}", d.id);
            continue;
        }
        if found != *rules {
            wrong.push(format!("{}: {found:?} instead of {rules:?}", d.id));
        }
    }
    assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
    assert!(compared >= 600, "only {compared} texts are those the fixture was made for: write it again for this catalog");
}

/// Every rule that runs is seen to work in the product's own scan, wherever the original engine finds it too.
#[test]
fn every_running_rule_leads_to_a_hit() {
    let expected = parity();
    let running: BTreeSet<&str> = Rule::catalog().map(|r| r.id()).collect();
    let mut seen = 0;
    for d in sample::definitions() {
        let (Some(text), Some((_, reported))) = (sample::text(&d), expected.get(d.id.as_str())) else { continue };
        if !running.contains(format!("text.secret.catalog.{}", d.id.replace('/', ".")).as_str()) || !reported.contains(d.id.as_str()) {
            continue;
        }
        let hits = scan(&text);
        for (id, range) in scan_catalog_raw(text.as_bytes()).into_iter().filter(|(id, _)| *id == d.id) {
            assert!(hits.iter().any(|h| h.range().start < range.end && range.start < h.range().end), "{id} leads to no hit");
            seen += 1;
        }
    }
    assert!(seen >= 400, "{seen}");
}

/// The file that goes into the packages holds the notices of this catalog, word for word.
#[test]
fn the_packaged_notices_are_those_of_the_catalog() {
    let packaged = include_str!("../../../../THIRD_PARTY_NOTICES");
    for (name, text) in [
        ("NOTICE", include_str!("../vendor/kingfisher/NOTICE")),
        ("LICENSE", include_str!("../vendor/kingfisher/LICENSE")),
        ("NOTICES.txt", include_str!("../vendor/kingfisher/NOTICES.txt")),
    ] {
        assert!(packaged.contains(text), "{name} differs: run scripts/kingfisher-rules.sh");
    }
}

#[test]
fn rules_have_stable_identifiers_and_kinds() {
    let own: BTreeSet<&str> = Rule::all().iter().map(|r| r.id()).collect();
    let mut seen = BTreeSet::new();
    for r in Rule::catalog() {
        assert!(r.id().starts_with("text.secret.catalog."), "{}", r.id());
        assert!(r.id().bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')), "{}", r.id());
        // The server cuts the rule of an incident at 120 characters and its type at 64.
        assert!(r.id().len() <= 120 && r.kind().len() <= 64);
        assert!(r.kind().bytes().all(|c| c.is_ascii_lowercase() || c == b'-'), "type {}", r.kind());
        assert!(!own.contains(r.id()) && seen.insert(r.id()), "duplicate {}", r.id());
        assert_eq!(Rule::by_id(r.id()), Some(r));
        assert!(r.description().contains("Kingfisher"));
    }
    // README.md names both numbers.
    assert_eq!((own.len(), seen.len()), (64, 505));
    assert!(Rule::by_id("text.secret.catalog.betterleaks.generic-api-key").is_none(), "an excluded rule");
    for source in ["betterleaks", "kingfisher", "veles"] {
        assert!(seen.iter().any(|id| id.starts_with(&format!("text.secret.catalog.{source}."))), "{source}");
    }
}

#[test]
fn the_marker_covers_the_value_and_names_its_kind() {
    for (rule, kind, value) in by_source() {
        let text = format!("remote login with {value} from host a\n");
        let r = redact(&text);
        assert_eq!(r.text, format!("remote login with [REDACTED:{kind}:1] from host a\n"), "{rule}");
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].rule.id(), rule);
        assert_eq!(r.hits[0].rule.kind(), kind);
    }
}

#[test]
fn our_rule_wins_an_overlap() {
    for (_, _, value) in by_source() {
        let hits = scan(&format!("password={value}\n"));
        assert_eq!(hits.iter().map(|h| h.rule().id()).collect::<Vec<_>>(), ["text.secret.config.password"]);
    }
    // Both know the form: ours names it, and the readable prefix stays.
    let token = format!("gh{}_{}", "p", alnum(36));
    let r = redact(&format!("{token}\n"));
    assert_eq!(r.hits.iter().map(|h| h.rule.id()).collect::<Vec<_>>(), ["text.secret.github.token"]);
    assert!(r.text.starts_with("ghp_[REDACTED:"));
}

/// Our rules reach at least as far as a catalog finding that overlaps them. A whole text is safe without it (the hit becomes as
/// long as the finding), but a stream runs our rules alone, and there the end of the secret would stay readable (as the checksum
/// of GitLab's routable tokens did). Checked on every rule's own text and with its value where
/// administrators see tokens. What our hit leaves out in front is the readable prefix of a vendor.
#[test]
fn no_catalog_finding_reaches_past_our_overlapping_hit() {
    /// Findings that hold more than the secret, with what stands behind it.
    const WIDER: &[(&str, &str)] = &[
        ("betterleaks.azure-servicebus-connection-string", "the whole connection string: EntityPath, the name of a queue"),
        ("betterleaks.gcp-application-default-credentials", "the whole JSON object"),
        ("betterleaks.gcp-service-account", "the JSON object up to its closing brace"),
        ("betterleaks.upstash-developer-api-key.1", "an address, then the key: in prose the part before the `@` alone looks random"),
        ("kingfisher.connection-string.password.single-quoted", "a password with `>` or `]`, which neither a URL nor a token has"),
    ];
    const CARRIERS: &[(&str, &str)] = &[
        ("login with ", " from host a\n"),
        ("the token ", " is used\n"),
        ("curl -H \"Authorization: Bearer ", "\" https://api.example.test/\n"),
        ("API_TOKEN=", "\n"),
        ("  password: ", "\n"),
        ("{\"secret\": \"", "\"}\n"),
        ("GET /x?token=", "&v=1 HTTP/1.1\n"),
        ("agent --token ", " run\n"),
        ("https://bot:", "@git.example.test/a.git\n"),
    ];
    let running: BTreeSet<&str> = Rule::catalog().map(|r| r.id()).collect();
    let (mut compared, mut short) = (0, BTreeSet::new());
    let mut check = |text: &str| {
        let own = scan_own_rules(text.as_bytes());
        for (id, found) in scan_catalog_raw(text.as_bytes()) {
            if !running.contains(format!("text.secret.catalog.{}", id.replace('/', ".")).as_str()) || WIDER.iter().any(|w| w.0 == id) {
                continue;
            }
            let over = own.iter().filter(|h| h.range().start < found.end && found.start < h.range().end);
            let Some(last) = over.max_by_key(|h| h.range().end) else { continue };
            compared += 1;
            if last.range().end < found.end {
                short.insert(format!("{} is {} bytes shorter than {id}", last.rule().id(), found.end - last.range().end));
            }
        }
    };
    for d in sample::definitions() {
        let Some(text) = sample::text(&d) else { continue };
        check(&text);
        for (id, range) in scan_catalog_raw(text.as_bytes()) {
            let value = &text[range];
            if id == d.id && !value.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'')) {
                CARRIERS.iter().for_each(|(before, after)| check(&format!("{before}{value}{after}")));
            }
        }
    }
    assert!(short.is_empty(), "{short:#?}");
    assert!(compared >= 1500, "{compared}");
}

#[test]
fn catalog_findings_next_to_ours_are_sorted_and_apart() {
    let values = by_source();
    let text = format!("{}\npassword=x9Q7-own\n{} {}\n", values[0].2, values[1].2, values[2].2);
    let hits = scan(&text);
    assert_eq!(hits.iter().map(|h| h.rule().id()).collect::<Vec<_>>(), [values[0].0, "text.secret.config.password", values[1].0, values[2].0]);
    assert!(hits.windows(2).all(|w| w[0].range().end <= w[1].range().start));
}

#[test]
fn placeholders_are_no_secrets_for_the_catalog_either() {
    for value in ["%DB_PASSWORD%", "{{ vault.password }}", "${DB_PASSWORD}", "************", "<your password>"] {
        let text = format!("jdbc:sqlserver://db.example.test;user=sa;Pwd=\"{value}\";Server=db.example.test;Database=main\n");
        assert_eq!(scan(&text).iter().map(|h| h.rule().id()).collect::<Vec<_>>(), [""; 0], "{value}");
    }
    // A key that starts with `$` is not a variable.
    let key = format!("$aa{}_prod_{}", "ct", alnum(60));
    assert_eq!(scan(&format!("send {key}\n")).len(), 1);
    assert_eq!(scan("send $aact_prod_key and ${AACT}\n").len(), 0);
}

#[test]
fn ordinary_output_stays_clean() {
    let (digest, uuid) = (hex(64), "3f2a9c1b-7d4e-4c55-9a61-0b8e2f7c1d90");
    for line in [
        format!("sha256:{digest}  discord-bot.tar.gz"),
        format!("INFO req={uuid} trace_id={} span={} linear issue closed", hex(32), hex(16)),
        format!("\"integrity\": \"sha512-{}==\",", alnum(86)),
        format!("commit {} (tag: v1.2.3, origin/main) railway: new project", hex(40)),
        format!("docker.io/library/postgres@sha256:{digest}"),
        format!("exa: {{ id: {uuid}, region: us }}"),
        "modal: client_id=web, redirect=https://example.test/callback?code=1".to_string(),
        "kubectl get secret -n discord -o name | xargs -n1 echo token".to_string(),
        "CLOUDFLARE_API_TOKEN=${CLOUDFLARE_API_TOKEN}".to_string(),
        "export DIGITALOCEAN_ACCESS_TOKEN=\"$(pass show do)\"".to_string(),
    ] {
        assert_eq!(scan(&line).iter().map(|h| h.rule().id()).collect::<Vec<_>>(), [""; 0], "{line}");
    }
}

#[test]
fn commands_are_checked_with_the_catalog() {
    for (rule, kind, value) in by_source() {
        for shell in [CommandShell::Posix, CommandShell::PowerShell] {
            let command = format!("deploy --to staging {value}");
            let found = command_secret(&command, shell).expect(rule);
            assert_eq!((found.rule.as_str(), found.kind.as_str()), (rule, kind));
            assert_eq!(&command[found.range.unwrap()], value);
        }
    }
    assert_eq!(command_secret("doctl auth init --access-token $DO_TOKEN && railway up", CommandShell::Posix), None);
}

/// Ranges are right and on character boundaries in CRLF text, between letters of two to four bytes, and in bytes that are
/// not UTF-8.
#[test]
fn ranges_are_right_in_any_text() {
    for (rule, kind, value) in by_source() {
        let text = format!("zażółć 😀\r\nklucz „ {value} ” ąę\r\n\u{a0}\"{value}\"\u{a0}\r\n");
        let hits = scan(&text);
        assert_eq!(hits.iter().map(|h| &text[h.range()]).collect::<Vec<_>>(), [value.as_str(); 2], "{rule}");
        let redacted = redact(&text).text;
        assert_eq!(redacted, text.replace(&value, &format!("[REDACTED:{kind}:1]")));

        let mut bytes = b"\xff\xfe\x80 ".to_vec();
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(b" \xc3\x28\xf0\x9f\r\n");
        let hits = scan_bytes(&bytes);
        assert_eq!(hits.iter().map(|h| &bytes[h.range()]).collect::<Vec<_>>(), [value.as_bytes()], "{rule}");
    }
    // Expressions with `.` or a negated class can stop inside a character; every hit must be cut on boundaries.
    for d in sample::definitions() {
        let Some(text) = sample::text(&d) else { continue };
        let text = format!("ż{}ż", text.replace(['"', '\''], "ł").trim_end());
        for h in scan(&text) {
            assert!(text.is_char_boundary(h.range().start) && text.is_char_boundary(h.range().end), "{}", h.rule().id());
        }
    }
}

#[test]
fn redacting_twice_changes_nothing() {
    let mut all = String::new();
    for d in sample::definitions() {
        let Some(text) = sample::text(&d) else { continue };
        let once = redact(&text);
        assert_eq!(redact(&once.text).text, once.text, "{}", d.id);
        all.push_str(&text);
    }
    let once = redact(&all);
    assert!(once.hits.len() > 300);
    assert_eq!(redact(&once.text).text, once.text);
}
