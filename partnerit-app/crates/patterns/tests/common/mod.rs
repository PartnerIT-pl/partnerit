//! Shared by the conformance tests: corpus loading and the crate's answers in the oracle's format.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use partnerit_patterns::upstream::PatternSet;
use partnerit_patterns::{expression_matches, gui, posix, powershell, rules, upstream, RuleId};
use serde_json::Value;

pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn fixture(name: &str) -> Value {
    let path = crate_dir().join("tests").join("fixtures").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().expect("array").iter().map(|x| x.as_str().expect("string").to_string()).collect()
}

/// The original corpus: texts, then the rdp measurement scripts, then the tmux measurement line.
pub struct Original {
    pub corpus: Vec<String>,
    pub measure_rdp: Vec<String>,
    pub measure_tmux: String,
}

pub fn original() -> Original {
    let v = fixture("corpus-original.json");
    Original { corpus: strings(&v["corpus"]), measure_rdp: strings(&v["measure_rdp"]), measure_tmux: v["measure_tmux"].as_str().unwrap().to_string() }
}

pub fn extended() -> Vec<String> {
    let v = fixture("corpus-extended.json");
    v["groups"].as_object().expect("groups").values().flat_map(strings).collect()
}

/// All corpus texts in the order the oracle reads them.
pub fn all_texts() -> Vec<String> {
    let o = original();
    let mut all = o.corpus;
    all.extend(o.measure_rdp);
    all.push(o.measure_tmux);
    all.extend(extended());
    all
}

/// The recorded expressions in file order, as `(set name, expression)`.
pub fn recorded_expressions() -> Vec<(String, String)> {
    upstream::parse(upstream::DATA).into_iter().map(|(s, e)| (s.to_string(), e.to_string())).collect()
}

/// One bit per expression, in the data file's order (the oracle's `bits`).
pub fn expression_bits(text: &str) -> String {
    let mut out = String::new();
    let mut seen: Vec<PatternSet> = Vec::new();
    for (set, _) in upstream::parse(upstream::DATA) {
        let set = PatternSet::from_name(set).expect("known set");
        if seen.contains(&set) {
            continue;
        }
        seen.push(set);
        for b in expression_matches(set, text) {
            out.push(if b { '1' } else { '0' });
        }
    }
    out
}

/// The seven guard answers through the public API (the oracle's `sets`).
pub fn set_bits(text: &str) -> String {
    [
        posix::secret_hit(text).is_some(),
        posix::is_destructive(text),
        posix::is_login_shell_exit(text),
        powershell::secret_hit(text).is_some(),
        powershell::is_destructive(text),
        gui::label_is_destructive(text),
        gui::keys_are_dangerous(text),
    ]
    .iter()
    .map(|&b| if b { '1' } else { '0' })
    .collect()
}

/// The names of the seven guard answers of [`set_bits`], in order (the oracle's `set_bits`).
pub const SET_NAMES: [&str; 7] = ["tmux_secret", "tmux_destructive", "login_shell", "rdp_secret", "rdp_destructive", "label", "keys"];

/// A guard answer where the port deliberately differs from the driver
/// (`tests/fixtures/known-differences.json`).
pub struct KnownDifference {
    pub text: String,
    /// Index into [`SET_NAMES`].
    pub set: usize,
    /// The driver's answer (grep) and the port's answer, `'0'` or `'1'`.
    pub original: char,
    pub port: char,
}

/// The listed differences. Every entry must name a guard answer, give both verdicts and a reason. It tightens the guard: the
/// driver lets the text through, the port refuses it. The other way round only with `decided`: the date of the owner's decision
/// that lets such texts pass.
pub fn known_differences() -> Vec<KnownDifference> {
    let v = fixture("known-differences.json");
    v["differences"]
        .as_array()
        .expect("differences")
        .iter()
        .map(|d| {
            let text = d["text"].as_str().expect("text").to_string();
            let name = d["set"].as_str().expect("set");
            let set = SET_NAMES.iter().position(|s| *s == name).unwrap_or_else(|| panic!("unknown set {name:?} in known-differences.json"));
            let verdict = |k: &str| match d[k].as_str() {
                Some("pass") => '0',
                Some("refuse") => '1',
                other => panic!("{text:?}: {k} must be \"pass\" or \"refuse\", not {other:?}"),
            };
            let (original, port) = (verdict("original"), verdict("port"));
            assert!(d["reason"].as_str().is_some_and(|r| r.len() > 20), "every known difference needs a reason: {d}");
            let decided = d["decided"].as_str().is_some_and(|d| d == "2026-12-27");
            assert!(original != port && (port == '1') != decided, "{text:?} {name}: a deliberate difference tightens the guard (original pass, port refuse), or loosens it by a dated decision of the owner");
            KnownDifference { text, set, original, port }
        })
        .collect()
}

/// Compares the seven guard answers of the driver (`want`) and the crate (`got`) for one text,
/// allowing exactly the listed differences. Marks the entries it uses in `used`.
pub fn set_problems(text: &str, want: &str, got: &str, known: &[KnownDifference], used: &mut [bool]) -> Vec<String> {
    let mut problems = Vec::new();
    for (i, (w, g)) in want.chars().zip(got.chars()).enumerate() {
        let k = known.iter().position(|k| k.text == text && k.set == i);
        match (w == g, k) {
            (true, _) => {}
            (false, Some(k)) if known[k].original == w && known[k].port == g => used[k] = true,
            (false, Some(k)) => problems.push(format!("{text:?}: {} grep {w}, crate {g}, listed as original {} port {}", SET_NAMES[i], known[k].original, known[k].port)),
            (false, None) => problems.push(format!("{text:?}: {} grep {w}, crate {g} (not a listed known difference)", SET_NAMES[i])),
        }
    }
    problems
}

/// Listed differences that no longer differ (or whose text left the corpus).
pub fn stale_differences(known: &[KnownDifference], used: &[bool]) -> Vec<String> {
    known.iter().zip(used).filter(|(_, u)| !**u).map(|(k, _)| format!("stale known difference (the crate now agrees with grep, or the text is not in the corpus): {:?} {}", k.text, SET_NAMES[k.set])).collect()
}

/// The rule the API reports for a set must be the first expression whose bit is set.
pub fn first_rule_from_bits(set: PatternSet, bits: &str) -> Option<RuleId> {
    let names: Vec<&str> = upstream::parse(upstream::DATA).into_iter().map(|(s, _)| s).collect();
    let ids = rules(set);
    let mut k = 0;
    for (i, name) in names.iter().enumerate() {
        if *name == set.name() {
            if bits.as_bytes()[i] == b'1' {
                return Some(ids[k]);
            }
            k += 1;
        }
    }
    None
}

pub fn harness_dir() -> PathBuf {
    match std::env::var_os("PARTNERIT_HARNESS_DIR") {
        Some(d) => PathBuf::from(d),
        None => Path::new(&std::env::var_os("HOME").unwrap_or_default()).join("Projekty").join("GIT").join("harness"),
    }
}

/// Reports a skipped live layer on the test's stderr past the output capture, so the skip is
/// visible in `cargo test` output; with `PARTNERIT_REQUIRE_LIVE=1` a skip is a failure instead.
pub fn skip(layer: &str, reason: &str) {
    if std::env::var("PARTNERIT_REQUIRE_LIVE").as_deref() == Ok("1") {
        panic!("{layer}: required (PARTNERIT_REQUIRE_LIVE=1) but cannot run: {reason}");
    }
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "\n    SKIPPED {layer}: {reason}\n");
}
