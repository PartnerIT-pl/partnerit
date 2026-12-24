//! Ordinary output of the tools the application is used with stays as it is: hashes, digests, identifiers, public keys,
//! certificates, placeholders and settings without a value (`fixtures/ordinary.txt`, written by hand with made-up values).
//! And what reading it costs, printed in a release build beside the cost of one long line without a break.

mod common;

use std::time::Instant;

use partnerit_secrets::RedactionContext;

/// Lines of the corpus in which a rule reports a value on purpose: a weak or default password where a password stands
/// (`placeholder.rs` says why these words are no placeholders), and two words behind a key that looks like one for a value.
const REPORTED: &[&str] = &[
    "# password = changeme",
    "curl -u user:password https://example.test",
    "postgres://user:password@localhost/db",
    "redis://:password@localhost:6379",
    "  - secretKey: password",
    "Dec 14 08:03:19 web01 app[3001]: login failed: password: incorrect",
];

#[test]
fn ordinary_output_stays_readable() {
    let mut changed = Vec::new();
    for entry in common::ordinary() {
        let r = RedactionContext::new().redact(&entry.text);
        for h in &r.hits {
            let line = entry.text[..h.original.start].rfind('\n').map_or(0, |i| i + 1);
            let end = entry.text[h.original.end..].find('\n').map_or(entry.text.len(), |i| h.original.end + i);
            if REPORTED.contains(&&entry.text[line..end]) {
                continue;
            }
            changed.push(format!("{}: {} in {:?}", entry.name, h.rule.id(), &entry.text[line..end]));
        }
    }
    assert!(changed.is_empty(), "{} redactions in ordinary output:\n{}", changed.len(), changed.join("\n"));
}

/// 10 MB of the corpus, and 10 MB on one line made of what starts many rules and finishes none.
#[test]
fn what_reading_costs() {
    let size = if cfg!(debug_assertions) { 1 << 18 } else { 10 << 20 };
    let corpus: String = common::ordinary().iter().map(|e| e.text.as_str()).collect();
    let hostile = "password=\"a authorization: basic redis://: a= <<<x frombase64string aws_secret pwd=[a.b(c secret:{\"data\":\"} -----BEGIN x curl -u echo '$( | \\u00";
    for (name, unit) in [("ordinary output", corpus.as_str()), ("one hostile line", hostile)] {
        let text: String = unit.chars().cycle().take(size).collect();
        let start = Instant::now();
        let hits = RedactionContext::new().redact(&text).hits.len();
        let took = start.elapsed();
        println!("{name}: {:.1} MB in {took:.2?}, {:.1} MB/s, {hits} hits", text.len() as f64 / 1e6, text.len() as f64 / 1e6 / took.as_secs_f64());
        assert!(took.as_secs() < 60, "{name}: {took:?}");
    }
}
