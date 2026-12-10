//! Live conformance layer: when the harness checkout is present (`PARTNERIT_HARNESS_DIR`, default
//! `~/Projekty/GIT/harness`), extract the expressions from the current `tmux.sh` and `rdp.sh`
//! (as the harness test `zgodnosc-wzorcow.sh` does), fail if they differ from the recorded ones,
//! then run real GNU grep with them over the corpus and compare with the crate.
//! Needs bash, node, GNU grep and the `C.UTF-8` locale; without them the test reports itself as
//! SKIPPED on stderr (or fails, with `PARTNERIT_REQUIRE_LIVE=1`).

mod common;

use std::process::Command;

use common::*;

const LAYER: &str = "live pattern conformance";

fn tool_problem() -> Option<String> {
    let node = Command::new("node").arg("--version").output();
    if !node.map(|o| o.status.success()).unwrap_or(false) {
        return Some("node is not available".into());
    }
    let grep = Command::new("bash").args(["-c", "g=$(type -P grep) && \"$g\" --version | head -1"]).output();
    match grep {
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("GNU grep") => {}
        _ => return Some("GNU grep is not the grep in PATH".into()),
    }
    let locale = Command::new("bash").args(["-c", "printf 'USUŃ\\n' | LC_ALL=C.UTF-8 \"$(type -P grep)\" -Eqi '^usuń$'"]).status();
    if !locale.map(|s| s.success()).unwrap_or(false) {
        return Some("the C.UTF-8 locale is not available".into());
    }
    None
}

#[test]
fn live_harness_expressions_and_grep_answers() {
    let harness = harness_dir();
    if !harness.join("skills/tmux/tmux.sh").is_file() || !harness.join("skills/win-rdp/rdp.sh").is_file() {
        skip(LAYER, &format!("no harness drivers under {}", harness.display()));
        return;
    }
    if let Some(reason) = tool_problem() {
        skip(LAYER, &reason);
        return;
    }
    let scripts = crate_dir().join("scripts");

    // 1. Drift: the expressions in the harness now against the recorded ones.
    let out = Command::new("bash").arg(scripts.join("extract-patterns.sh")).arg(&harness).output().expect("run extract-patterns.sh");
    assert!(out.status.success(), "extract-patterns.sh failed: {}", String::from_utf8_lossy(&out.stderr));
    let live_tsv = String::from_utf8(out.stdout).expect("utf-8");
    let live: Vec<(String, String)> = partnerit_patterns::upstream::parse(&live_tsv).into_iter().map(|(s, e)| (s.to_string(), e.to_string())).collect();
    let recorded = recorded_expressions();
    let mut changed: Vec<String> = Vec::new();
    for set in partnerit_patterns::upstream::PatternSet::ALL {
        let a: Vec<_> = live.iter().filter(|(s, _)| s == set.name()).map(|(_, e)| e).collect();
        let b: Vec<_> = recorded.iter().filter(|(s, _)| s == set.name()).map(|(_, e)| e).collect();
        if a != b {
            changed.push(set.name().to_string());
        }
    }
    assert!(
        changed.is_empty(),
        "the harness expressions changed in: {} (harness at {}). Re-run scripts/extract-patterns.sh into data/upstream-patterns.tsv, review the rule identifiers, then regenerate tests/fixtures/expected.json with scripts/oracle.mjs.",
        changed.join(", "),
        harness.display()
    );

    // 2. Real grep with the harness's current expressions over the corpus.
    let dir = std::env::temp_dir().join(format!("partnerit-patterns-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tsv_path = dir.join("patterns.tsv");
    std::fs::write(&tsv_path, &live_tsv).unwrap();
    let fixtures = crate_dir().join("tests").join("fixtures");
    let out = Command::new("node")
        .arg(scripts.join("oracle.mjs"))
        .arg("--patterns")
        .arg(&tsv_path)
        .arg("--corpus")
        .arg(fixtures.join("corpus-original.json"))
        .arg(fixtures.join("corpus-extended.json"))
        .output()
        .expect("run oracle.mjs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "oracle.mjs failed: {}", String::from_utf8_lossy(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("oracle JSON");
    let rows = doc["rows"].as_array().unwrap();
    let known = known_differences();
    let mut used = vec![false; known.len()];
    let mut failures = Vec::new();
    for row in rows {
        let text = row["text"].as_str().unwrap();
        if row["bits"].as_str().unwrap() != expression_bits(text) {
            failures.push(format!("{text:?}: expressions grep {}, crate {}", row["bits"].as_str().unwrap(), expression_bits(text)));
        }
        // Equal to the drivers' answers except for the listed deliberate differences.
        failures.extend(set_problems(text, row["sets"].as_str().unwrap(), &set_bits(text), &known, &mut used));
    }
    failures.extend(stale_differences(&known, &used));
    assert!(failures.is_empty(), "{} differences from live grep:\n{}", failures.len(), failures.join("\n"));
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "\n    RAN {LAYER}: {} texts, harness {}, {}\n", rows.len(), harness.display(), doc["grep"].as_str().unwrap_or("?"));
}
