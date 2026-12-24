//! The corpora: every positive is found with the expected rule and range, the negatives stay clean, the trigger
//! prefilter loses nothing, redaction is idempotent, and the stream redactor equals the whole-text redaction.

mod common;

use std::collections::BTreeSet;

use partnerit_secrets::{redact, scan, scan_bytes, scan_own_rules, scan_without_prefilter, RedactionContext, Rule, StreamRedactor};

fn describe(text: &str, hits: &[partnerit_secrets::Hit]) -> String {
    hits.iter()
        .map(|h| format!("{} @{:?} {:?}", h.rule().id(), h.range(), &text[h.range()]))
        .collect::<Vec<_>>()
        .join("\n  ")
}

#[test]
fn every_positive_is_found_with_its_rule() {
    let mut failures = Vec::new();
    for p in common::positives() {
        let hits = scan(&p.text);
        let got: Vec<(String, std::ops::Range<usize>)> = hits.iter().map(|h| (h.rule().id().to_string(), h.range())).collect();
        if got != p.expected {
            failures.push(format!(
                "entry {}\n expected:\n  {}\n got:\n  {}",
                p.name,
                p.expected.iter().map(|(r, x)| format!("{r} @{x:?} {:?}", &p.text[x.clone()])).collect::<Vec<_>>().join("\n  "),
                describe(&p.text, &hits)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn negatives_stay_clean() {
    let mut failures = Vec::new();
    for n in common::negatives() {
        let hits = scan(&n.text);
        if !hits.is_empty() {
            failures.push(format!("entry {}:\n  {}", n.name, describe(&n.text, &hits)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// One in 64 random base64 values starts with `/`. Every such secret and token is found, whole.
#[test]
fn random_base64_behind_a_slash_is_found() {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as usize
    };
    for n in 0..3000 {
        let len = [32, 40, 43, 64, 86][n % 5];
        let value: String = std::iter::once('/').chain((1..len).map(|_| char::from(alphabet[next() % 64]))).collect();
        for key in ["client_secret=", "api_key: ", "the secret "] {
            if key == "the secret " && !value.bytes().any(|c| c.is_ascii_digit()) {
                continue; // That rule demands a digit.
            }
            let text = format!("{key}{value}\n");
            let hits = scan_own_rules(text.as_bytes());
            assert!(hits.len() == 1 && hits[0].range() == (key.len()..key.len() + len), "{text} {}", describe(&text, &hits));
        }
    }
}

/// Quoted literals count whatever their shape, and a bare word that could be a weak password does too, although source code
/// has both. Not in the corpus: its values may not share four letters with the fields of an incident (`tests/incident.rs`).
#[test]
fn literals_with_the_shape_of_code_and_weak_words_are_found() {
    for marked in [
        r#"password = "⟦Option<String>⟧""#,
        r#"password: "⟦Foo::bar(x)⟧""#,
        r#"password = '⟦options.apiKey⟧'"#,
        r#"password = ⟦parser⟧"#,
        r#"password: ⟦Summer⟧"#,
        r#"password: ⟦MyPassword⟧"#,
        r#"password=⟦CHANGE_ME_NOW⟧"#,
        r#"password=⟦!password⟧"#,
        r#"password=⟦Pass!word(1)⟧"#,
        r#"password=⟦Summer![2024]⟧"#,
        r#"password=⟦&Summer⟧"#,
        r#"token = "⟦Token![=]⟧""#,
        r#""api_key": "⟦this.apiToken⟧""#,
        r#"api_key: ⟦MyKey⟧"#,
        r#"client_secret = "⟦TokenStream⟧""#,
        r#"secret: ⟦SuperSecret⟧"#,
        r#"signing_key: ⟦MasterKey⟧"#,
        r#"secret = ⟦Summer2024⟧;"#,
        r#"password = ⟦parser⟧;"#,
        r#"const PASSWORD: &str = "⟦password⟧""#,
        r#"const PASSWORD: &[u8] = b"⟦hunter2⟧""#,
        r#"password: Summer = "⟦Summer⟧""#,
        r#"password: str = "⟦correct horse battery staple⟧""#,
        r#"static const char kPassword[] = "⟦pleaseletmein⟧""#,
        r#"const char *token = "⟦parser⟧""#,
        r#"pass := []byte("⟦mypassword⟧")"#,
        r#"const token: string = "⟦this.apiToken⟧""#,
        r#"password = "⟦2.5.4.35⟧""#,
        r#"Server=db;Password=⟦Summer![2024]⟧;Encrypt=yes"#,
        "const password = `⟦correct horse battery staple⟧`;",
        "password: string = `⟦correct horse battery staple⟧`",
        "password=`⟦hunter2⟧`",
        "token = `⟦Bearer Fk9Q-EXAMPLE-Z4⟧`;",
        "token = `⟦Token fk9q-example-z3⟧`",
        "password=⟦`summer⟧",
        "let password: Password = ⟦12345⟧;",
        "Token = ⟦parser⟧",
        "login: Password = ⟦Summer⟧",
    ] {
        let start = marked.find('⟦').unwrap();
        let text = marked.replace(['⟦', '⟧'], "");
        let end = marked.find('⟧').unwrap() - '⟦'.len_utf8();
        let hits = scan(&text);
        assert!(hits.len() == 1 && hits[0].range() == (start..end), "{text}\n  {}", describe(&text, &hits));
    }
}

#[test]
fn every_rule_has_a_positive() {
    let covered: BTreeSet<String> = common::positives().into_iter().flat_map(|p| p.expected.into_iter().map(|(r, _)| r)).collect();
    let missing: Vec<&str> = Rule::all().iter().map(|r| r.id()).filter(|id| !covered.contains(*id)).collect();
    assert!(missing.is_empty(), "rules without a positive: {missing:?}");
}

#[test]
fn rule_identifiers_are_stable_and_unique() {
    let mut seen = BTreeSet::new();
    for r in Rule::all() {
        assert!(r.id().starts_with("text.secret."), "{}", r.id());
        assert_eq!(r.id().split('.').count(), 4, "text.secret.<kind>.<variant>: {}", r.id());
        assert!(seen.insert(r.id()), "duplicate {}", r.id());
        assert!(!r.kind().is_empty() && !r.description().is_empty());
        assert!(r.kind().bytes().all(|c| c.is_ascii_lowercase() || c == b'-'), "type {}", r.kind());
    }
}

#[test]
fn prefilter_finds_what_a_full_scan_finds() {
    for (name, text) in common::all_texts() {
        assert_eq!(scan_own_rules(text.as_bytes()), scan_without_prefilter(text.as_bytes()), "entry {name}");
    }
}

#[test]
fn whole_text_hits_never_cross_a_line_unless_the_rule_spans_lines() {
    let multi = ["text.secret.private-key.pem", "text.secret.private-key.putty", "text.secret.windows.unattend", "text.secret.config.netrc"];
    for (name, text) in common::all_texts() {
        for h in scan(&text) {
            if !multi.contains(&h.rule().id()) {
                assert!(!text[h.range()].contains('\n'), "entry {name}: {} spans a newline", h.rule().id());
            }
        }
    }
}

#[test]
fn redaction_replaces_values_and_is_idempotent() {
    for (name, text) in common::all_texts() {
        let r = redact(&text);
        let again = redact(&r.text);
        assert_eq!(again.text, r.text, "entry {name}: redacting twice changed the text");
        assert!(again.hits.is_empty(), "entry {name}: hits in redacted text");
        for h in &r.hits {
            assert_eq!(&r.text[h.redacted.clone()], h.marker(), "entry {name}");
            assert!(h.marker().starts_with("[REDACTED:"));
            // The line number counts the newlines before the marker in the redacted text.
            let line = r.text[..h.redacted.start].matches('\n').count() as u64 + 1;
            assert_eq!(h.line, line, "entry {name}");
        }
    }
}

#[test]
fn same_secret_same_number_different_secret_different_number() {
    let text = "password=Fk9Q-EXAMPLE-A\npassword=Zx8-EXAMPLE-B\nDB_PASS=Fk9Q-EXAMPLE-A\n";
    let r = redact(text);
    assert_eq!(r.text, "password=[REDACTED:password:1]\npassword=[REDACTED:password:2]\nDB_PASS=[REDACTED:password:1]\n");
    assert_eq!(r.hits[0].correlation, r.hits[2].correlation);
    assert_ne!(r.hits[0].correlation, r.hits[1].correlation);
}

/// Streams `text` in the given chunks with a fixed key and returns (bytes, hits).
fn stream(text: &[u8], cuts: &[usize]) -> (Vec<u8>, Vec<partnerit_secrets::RedactedHit>) {
    let mut s = StreamRedactor::new(RedactionContext::with_key([9; 32]));
    let mut bytes = Vec::new();
    let mut hits = Vec::new();
    let mut prev = 0;
    for &c in cuts.iter().chain(std::iter::once(&text.len())) {
        let o = s.push(&text[prev..c]);
        bytes.extend(o.bytes);
        hits.extend(o.hits);
        prev = c;
    }
    let o = s.finish();
    bytes.extend(o.bytes);
    hits.extend(o.hits);
    (bytes, hits)
}

/// The whole text with our own rules only: a stream does not run the Kingfisher catalog.
fn whole(text: &str) -> (Vec<u8>, Vec<partnerit_secrets::RedactedHit>) {
    let r = RedactionContext::with_key([9; 32]).without_excerpts().redact_own_rules(text);
    (r.text.into_bytes(), r.hits)
}

#[test]
fn stream_equals_whole_text_at_every_split() {
    for (name, text) in common::all_texts() {
        let expected = whole(&text);
        let n = text.len();
        let step = if n <= 4096 { 1 } else { 7 };
        for cut in (0..=n).step_by(step) {
            let got = stream(text.as_bytes(), &[cut]);
            assert!(got == expected, "entry {name}: split at {cut} differs\n got: {}\n expected: {}", String::from_utf8_lossy(&got.0), String::from_utf8_lossy(&expected.0));
        }
    }
}

#[test]
fn stream_equals_whole_text_with_one_byte_and_random_chunks() {
    let mut rng: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |m: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng % m as u64) as usize
    };
    let mut texts = common::all_texts();
    // All entries at once, as one long session.
    texts.push(("whole corpus".into(), texts.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n")));
    for (name, text) in texts {
        let expected = whole(&text);
        let n = text.len();
        let ones: Vec<usize> = (1..n).collect();
        let got = stream(text.as_bytes(), &ones);
        let at = got.0.iter().zip(&expected.0).position(|(a, b)| a != b).unwrap_or(0);
        let near = |b: &[u8]| String::from_utf8_lossy(&b[at.saturating_sub(120)..b.len().min(at + 120)]).into_owned();
        assert!(got == expected, "entry {name}: one-byte chunks differ:\n{}\n--\n{}", near(&got.0), near(&expected.0));
        for _ in 0..20 {
            let mut cuts = Vec::new();
            let mut at = 0;
            loop {
                at += 1 + next(300);
                if at >= n {
                    break;
                }
                cuts.push(at);
            }
            assert!(stream(text.as_bytes(), &cuts) == expected, "entry {name}: random chunks {cuts:?} differ");
        }
    }
}

#[test]
fn stream_holds_an_open_private_key_and_emits_finished_lines() {
    let pos = common::positives();
    let pem = &pos[0].text;
    let begin = pem.find("-----").unwrap();
    let body_end = pem.find("-----END").unwrap();
    let mut s = StreamRedactor::new(RedactionContext::with_key([1; 32]));
    let first = s.push(&pem.as_bytes()[..body_end]);
    // The line before the key is out, nothing of the key is.
    assert_eq!(String::from_utf8(first.bytes).unwrap(), pem[..begin]);
    let rest = s.push(&pem.as_bytes()[body_end..]);
    let rest_text = String::from_utf8(rest.bytes).unwrap();
    assert!(rest_text.starts_with("[REDACTED:private-key:1]"), "{rest_text}");
}

#[test]
fn flush_idle_emits_a_prompt_without_newline() {
    let mut s = StreamRedactor::new(RedactionContext::new());
    assert!(s.push(b"[sudo] password for fake: ").bytes.is_empty());
    assert_eq!(s.flush_idle().bytes, b"[sudo] password for fake: ");
    // A partial PEM armour line stays held.
    assert!(s.push(b"-----BEG").bytes.is_empty());
    assert!(s.flush_idle().bytes.is_empty());
}

#[test]
fn bytes_api_handles_invalid_utf8() {
    let mut t = b"\xff\xfe password=Fk9Q-EXAMPLE-BIN \xc3\n".to_vec();
    t.extend_from_slice(b"ok\n");
    let hits = scan_bytes(&t);
    assert_eq!(hits.len(), 1);
    assert_eq!(&t[hits[0].range()], b"Fk9Q-EXAMPLE-BIN");
}
