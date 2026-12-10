//! The browser corpus of work package 8.5 (`tests/fixtures/browser-corpus.json`): each command line with the answer
//! `detect_with(line, browser_launch)` must give. The rules are the port's own (the harness had no browser), so the
//! expected answers are written by hand, not taken from the original.

use partnerit_classify::{browser_launch, detect_with, Detection};
use serde_json::Value;

#[test]
fn every_corpus_line_gets_its_expected_answer() {
    let corpus: Value = serde_json::from_str(include_str!("fixtures/browser-corpus.json")).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(cases.len() > 80, "the corpus is complete");
    let mut problems = Vec::new();
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let got = detect_with(text, &browser_launch);
        let ok = if let Some(labels) = case.get("deny") {
            let want: Vec<String> = labels.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
            !want.is_empty() && got == Detection::Runs(want)
        } else if case.get("allow").is_some() {
            got == Detection::No
        } else if case.get("cannot_tell").is_some() {
            matches!(got, Detection::CannotTell(_))
        } else {
            false
        };
        if !ok {
            problems.push(format!("{text:?}: expected {case}, got {got:?}"));
        }
    }
    assert!(problems.is_empty(), "{} of {} lines differ:\n{}", problems.len(), cases.len(), problems.join("\n"));
}
