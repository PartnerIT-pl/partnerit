//! Redaction of secrets in texts that go to an agent, a log or an incident.
//!
//! - The search for trigger words, which decides what the rules look at, loses no match.
//! - Every hit stands where it says, its marker takes its place, and nothing else of the text changes.
//! - However an output is cut into chunks, the stream redactor gives the same bytes and hits as the redaction of the whole
//!   text with the same rules. Texts with a Kubernetes `Secret` are compared by the crate's own tests only.
#![no_main]

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::{chunks, Input};
use partnerit_secrets::{redact, scan_own_rules, scan_without_prefilter, RedactionContext, StreamRedactor, MAX_HOLD};

/// Without a random key, so that an input always gives the same result.
const KEY: [u8; 32] = [7; 32];

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let seed = input.u16();
    // Beyond the bound the stream redactor has to cut without waiting, and its promise ends.
    let Ok(text) = std::str::from_utf8(&input.0[..input.0.len().min(MAX_HOLD)]) else { return };

    assert_eq!(scan_own_rules(text.as_bytes()), scan_without_prefilter(text.as_bytes()), "the prefilter lost a match");

    // All rules, with the catalog.
    let all = redact(text);
    let (mut original, mut redacted) = (0, 0);
    for hit in &all.hits {
        assert_eq!(text[original..hit.original.start], all.text[redacted..hit.redacted.start], "text beside a secret changed");
        assert!(all.text[hit.redacted.clone()].starts_with("[REDACTED:"));
        (original, redacted) = (hit.original.end, hit.redacted.end);
    }
    assert_eq!(text[original..], all.text[redacted..], "text beside a secret changed");

    if text.contains("Secret") {
        return;
    }
    let whole = RedactionContext::with_key(KEY).without_excerpts().redact_own_rules(text);
    let mut stream = StreamRedactor::new(RedactionContext::with_key(KEY).without_excerpts());
    let (mut bytes, mut hits) = (Vec::new(), Vec::new());
    for chunk in chunks(text.as_bytes(), seed, 64) {
        let out = stream.push(chunk);
        bytes.extend(out.bytes);
        hits.extend(out.hits);
    }
    let out = stream.finish();
    bytes.extend(out.bytes);
    hits.extend(out.hits);
    assert_eq!(String::from_utf8_lossy(&bytes), whole.text, "the stream and the whole text are redacted differently");
    assert_eq!(hits, whole.hits);
    assert_eq!(stream.held(), 0);
});
