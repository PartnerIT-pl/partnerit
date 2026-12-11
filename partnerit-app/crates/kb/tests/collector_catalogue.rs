//! Every collector has its texts in both catalogues of the window's interface.
//!
//! `kb_settings_get` sends each collector's purpose as the application's English text, and the Systems view shows it
//! in the user's language through the catalogue keys `kb.purpose.<id>` and `kb.topic.<topic>` (the identifier with
//! every character other than a letter or a digit replaced by `_`, as `ui/src/kb-text.ts` builds the key). A collector
//! without its keys would show English in the Polish interface (job-xo7), so a new collector fails here until its
//! English and Polish entries are written. A key that no collector uses any more fails too, so the catalogues do not
//! keep texts for collectors that are gone.

use std::collections::BTreeSet;
use std::path::PathBuf;

use partnerit_kb::collectors;
use serde_json::Value;

/// The same key as `keyOf` in `ui/src/kb-text.ts`: a run of other characters becomes one `_`.
fn key_of(id: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for ch in id.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            in_run = false;
        } else if !in_run {
            out.push('_');
            in_run = true;
        }
    }
    out
}

/// The topic of a collector: the part of its identifier after the first dot (`linux.listening` is `listening`).
fn topic_of(id: &str) -> &str {
    id.split_once('.').map_or(id, |(_, topic)| topic)
}

fn catalogue(lang: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../ui/src/locales/{lang}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

/// The keys of one group of the catalogue (`kb.purpose`), each with a non-empty text.
fn group(cat: &Value, lang: &str, name: &str) -> BTreeSet<String> {
    let obj = cat["kb"][name].as_object().unwrap_or_else(|| panic!("{lang}.json has no group kb.{name}"));
    for (key, text) in obj {
        assert!(text.as_str().is_some_and(|t| !t.trim().is_empty()), "{lang}.json: kb.{name}.{key} is empty or not a text");
    }
    obj.keys().cloned().collect()
}

#[test]
fn key_of_matches_the_page() {
    assert_eq!(key_of("linux.firewall_rules"), "linux_firewall_rules");
    assert_eq!(key_of("windows.a-b..c"), "windows_a_b_c");
}

#[test]
fn every_collector_has_its_purpose_and_topic_in_both_catalogues() {
    let purposes: BTreeSet<String> = collectors().iter().map(|c| key_of(c.id)).collect();
    let topics: BTreeSet<String> = collectors().iter().map(|c| key_of(topic_of(c.id))).collect();
    assert!(!purposes.is_empty(), "the collector table is empty");

    let mut problems = Vec::new();
    for lang in ["en", "pl"] {
        let cat = catalogue(lang);
        for (name, wanted) in [("purpose", &purposes), ("topic", &topics)] {
            let have = group(&cat, lang, name);
            for missing in wanted.difference(&have) {
                problems.push(format!("{lang}.json: kb.{name}.{missing} is missing"));
            }
            for stale in have.difference(wanted) {
                problems.push(format!("{lang}.json: kb.{name}.{stale} belongs to no collector"));
            }
        }
    }
    assert!(problems.is_empty(), "the catalogues and the collector table differ:\n{}", problems.join("\n"));
}
