//! Recorded conformance layer: the crate against the answers real GNU grep gave with the original
//! expressions (`tests/fixtures/expected.json`, produced by `scripts/oracle.mjs`). Runs anywhere.

mod common;

use common::*;
use partnerit_patterns::upstream::{self, PatternSet};
use partnerit_patterns::{posix, powershell};

#[test]
fn expected_answers_belong_to_the_recorded_expressions() {
    let expected = fixture("expected.json");
    assert_eq!(expected["patterns_commit"].as_str(), Some(upstream::harness_commit()), "expected.json was generated from other expressions; re-run scripts/oracle.mjs");
    let exprs: Vec<(String, String)> = expected["expressions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().unwrap().to_string(), p[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(exprs, recorded_expressions(), "expected.json lists other expressions than data/upstream-patterns.tsv");
    let texts: Vec<String> = expected["rows"].as_array().unwrap().iter().map(|r| r["text"].as_str().unwrap().to_string()).collect();
    assert_eq!(texts, all_texts(), "expected.json was generated from another corpus; re-run scripts/oracle.mjs");
}

#[test]
fn every_expression_and_every_set_answers_like_grep() {
    let expected = fixture("expected.json");
    let rows = expected["rows"].as_array().unwrap();
    let names: Vec<String> = recorded_expressions().into_iter().map(|(s, e)| format!("{s} /{e}/")).collect();
    let known = known_differences();
    let mut used = vec![false; known.len()];
    let mut failures = Vec::new();
    for row in rows {
        let text = row["text"].as_str().unwrap();
        // Every imported expression answers exactly like grep; the known differences are not
        // allowed here (the port's additions are not in this list of expressions).
        let want_bits = row["bits"].as_str().unwrap();
        let got_bits = expression_bits(text);
        for (i, (w, g)) in want_bits.chars().zip(got_bits.chars()).enumerate() {
            if w != g {
                failures.push(format!("{text:?}: {} grep {w}, crate {g}", names[i]));
            }
        }
        // The guard answers: equal to the drivers' except for the listed deliberate differences.
        failures.extend(set_problems(text, row["sets"].as_str().unwrap(), &set_bits(text), &known, &mut used));
        // The reported rule is the first matching expression, as in the drivers' loops; where the
        // driver passes a text the port refuses, the rule is one of the port's additions.
        let tmux_destructive = SET_NAMES.iter().position(|s| *s == "tmux_destructive").unwrap();
        let upstream_rule = first_rule_from_bits(PatternSet::TmuxDestructive, want_bits);
        if known.iter().any(|k| k.text == text && k.set == tmux_destructive && k.port == '0') {
            assert_eq!(posix::destructive_rule(text), None, "{text:?}: listed as released by the port");
        } else if known.iter().any(|k| k.text == text && k.set == tmux_destructive) {
            assert_eq!(upstream_rule, None, "{text:?}");
            let rule = posix::destructive_rule(text).unwrap_or_else(|| panic!("{text:?}: listed as refused by the port"));
            assert!(partnerit_patterns::addition_rules(PatternSet::TmuxDestructive).contains(&rule), "{text:?}: {rule}");
        } else if posix::destructive_rule(text) != upstream_rule {
            failures.push(format!("{text:?}: tmux destructive rule grep {upstream_rule:?}, crate {:?}", posix::destructive_rule(text)));
        }
        assert_eq!(posix::secret_hit(text), first_rule_from_bits(PatternSet::TmuxSecret, want_bits), "{text:?}");
        assert_eq!(powershell::secret_hit(text), first_rule_from_bits(PatternSet::RdpSecret, want_bits), "{text:?}");
        assert_eq!(powershell::destructive_pattern(text).map(|(id, _)| id), first_rule_from_bits(PatternSet::RdpDestructive, want_bits), "{text:?}");
    }
    failures.extend(stale_differences(&known, &used));
    assert!(failures.is_empty(), "{} differences from grep:\n{}", failures.len(), failures.join("\n"));
    eprintln!("recorded conformance: {} texts x {} expressions agree with grep, {} listed deliberate differences", rows.len(), names.len(), known.len());
}

#[test]
fn every_port_addition_is_exercised_by_a_listed_difference() {
    // A port's expression that no corpus text needs would be an unreviewed widening.
    let tmux_destructive = SET_NAMES.iter().position(|s| *s == "tmux_destructive").unwrap();
    let hit: std::collections::HashSet<_> =
        known_differences().iter().filter(|k| k.set == tmux_destructive).filter_map(|k| posix::destructive_rule(&k.text)).collect();
    for rule in partnerit_patterns::addition_rules(PatternSet::TmuxDestructive) {
        assert!(hit.contains(&rule), "the port's rule {rule} changes no listed corpus text");
    }
    let rdp_destructive = SET_NAMES.iter().position(|s| *s == "rdp_destructive").unwrap();
    let hit: std::collections::HashSet<_> =
        known_differences().iter().filter(|k| k.set == rdp_destructive).filter_map(|k| powershell::destructive_hit(&k.text)).collect();
    for rule in partnerit_patterns::addition_rules(PatternSet::RdpDestructive).into_iter().chain(partnerit_patterns::addition_rules(PatternSet::RdpRemoveFlag)) {
        assert!(hit.contains(&rule), "the port's rule {rule} changes no listed corpus text");
    }
}

#[test]
fn measurement_scripts_are_not_blocked_by_the_guards() {
    // As the harness test checks: the gate's read-only measurement must reach the server.
    let o = original();
    assert_eq!(o.measure_rdp.len(), 15);
    for (i, script) in o.measure_rdp.iter().enumerate() {
        assert!(powershell::secret_hit(script).is_none() && !powershell::is_destructive(script), "rdp measurement script {i} would be blocked");
    }
    let t = &o.measure_tmux;
    assert!(posix::secret_hit(t).is_none() && !posix::is_destructive(t) && !posix::is_login_shell_exit(t), "tmux measurement line would be blocked");
}

#[test]
fn corpus_has_no_duplicate_texts_within_a_file() {
    let o = original();
    let mut seen = std::collections::HashSet::new();
    for t in extended() {
        assert!(seen.insert(t.clone()), "duplicate in corpus-extended.json: {t:?}");
    }
    assert!(o.corpus.len() >= 120);
}
