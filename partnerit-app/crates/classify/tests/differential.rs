//! Differential test against the JavaScript original (blast-radius `_test` exports).
//!
//! Recorded layer: `tests/fixtures/differential.json`, produced by `scripts/differential.mjs`,
//! runs anywhere. Live layer: when the harness checkout (`PARTNERIT_HARNESS_DIR`, default
//! `~/Projekty/GIT/harness`) and `node` are present, the script runs again; its output must equal
//! the recorded one (otherwise the original changed) and the crate is compared with it too.
//! Cases where the port deliberately differs are listed with the reason in
//! `tests/fixtures/known-differences.json` (for the guard verdicts also with both values); a listed
//! case that no longer differs fails as stale, one that differs in another way fails too.

use std::path::PathBuf;
use std::process::Command;

use partnerit_classify::detect::{detect_programs, Detection};
use partnerit_classify::guard::{rdp_destructive, rdp_driver_blocks, tmux_driver_blocks};
use partnerit_classify::posix::{classify, classify_segments, PosixRisk};
use partnerit_classify::powershell::{ps_args, ps_classify, ps_statements, PsArgs, PsRisk, PsToken, PsWord};
use partnerit_classify::shell::{segments, shell_scan, Token};
use serde_json::{json, Value};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

/// The corpus in the order of `scripts/differential.mjs`.
fn corpus() -> Vec<String> {
    let patterns = crate_dir().join("..").join("patterns").join("tests").join("fixtures");
    let original = read_json(patterns.join("corpus-original.json"));
    let extended = read_json(patterns.join("corpus-extended.json"));
    let diff = read_json(crate_dir().join("tests").join("fixtures").join("diff-corpus.json"));
    let mut all = strings(&original["corpus"]);
    all.extend(strings(&original["measure_rdp"]));
    all.push(original["measure_tmux"].as_str().unwrap().to_string());
    for g in extended["groups"].as_object().unwrap().values().chain(diff["groups"].as_object().unwrap().values()) {
        all.extend(strings(g));
    }
    all
}

// ---- the crate's results in the original's JSON shape -----------------------------------------

fn scan_json(tokens: &[Token]) -> Value {
    Value::Array(
        tokens
            .iter()
            .map(|t| match t {
                Token::Word(w) => json!({"w": w.w, "q": w.q}),
                Token::Sep(s) => json!({"sep": s.as_str()}),
            })
            .collect(),
    )
}

fn segs_json(segs: &[partnerit_classify::shell::Segment]) -> Value {
    Value::Array(
        segs.iter()
            .map(|s| json!({"words": s.words.iter().map(|w| json!({"w": w.w, "q": w.q})).collect::<Vec<_>>(), "sep": s.sep.map(|x| x.as_str()).unwrap_or("")}))
            .collect(),
    )
}

fn risk_json(r: &PosixRisk) -> Value {
    let dir = r.dir().map(Value::from).unwrap_or(Value::Null);
    match r {
        PosixRisk::Remove { targets, .. } => json!({"kind": "rm", "label": r.label(), "targets": targets, "dir": dir}),
        PosixRisk::GitResetHard { args, .. } | PosixRisk::GitClean { args, .. } | PosixRisk::GitPushForce { args, .. } | PosixRisk::GitCheckoutAll { args, .. } => {
            json!({"kind": r.kind(), "label": r.label(), "args": args, "dir": dir})
        }
        PosixRisk::Migrate { tool, .. } => json!({"kind": "migrate", "tool": tool.name(), "label": r.label(), "dir": dir}),
        // Added by `guard`, never by the ported classifier this test compares.
        PosixRisk::Cloud(_) | PosixRisk::PowerShell(_) | PosixRisk::Unread | PosixRisk::FindDelete { .. } => unreachable!("the ported classifier knows no such command"),
        // Deliberate difference (job-r6n0): the original passes a push that deletes. No line of the corpus has one.
        PosixRisk::GitPushDelete { .. } => json!({"kind": r.kind()}),
    }
}

fn risks_json(rs: &[PosixRisk]) -> Value {
    Value::Array(rs.iter().map(risk_json).collect())
}

fn ps_word_json(w: &PsWord) -> Value {
    json!({"w": w.w, "q": w.q.as_str()})
}

fn ps_stage_json(stage: &[PsToken]) -> Value {
    Value::Array(
        stage
            .iter()
            .map(|t| match t {
                PsToken::Word(w) => ps_word_json(w),
                PsToken::Comma => json!({"comma": true}),
                PsToken::Sep(s) => json!({"sep": s.as_str()}),
            })
            .collect(),
    )
}

fn ps_args_json(a: &PsArgs) -> Value {
    let mut params = serde_json::Map::new();
    for (k, v) in &a.params {
        params.insert(k.clone(), Value::Array(v.iter().map(ps_word_json).collect()));
    }
    let positional: Vec<Value> = a.positional.iter().map(|vals| Value::Array(vals.iter().map(ps_word_json).collect())).collect();
    json!({"params": params, "positional": positional})
}

fn ps_risk_json(r: &PsRisk) -> Value {
    json!({"kind": r.kind(), "label": r.label(), "stage": ps_stage_json(r.stage()), "left": r.left().map(ps_stage_json).unwrap_or(Value::Null)})
}

fn bits(b: &[bool]) -> Value {
    Value::from(b.iter().map(|&x| if x { '1' } else { '0' }).collect::<String>())
}

/// The fields of one row as the crate computes them.
fn ours(text: &str) -> Vec<(&'static str, Value)> {
    let statements = ps_statements(text);
    vec![
        ("scan", scan_json(&shell_scan(text, true))),
        ("scan_code", scan_json(&shell_scan(text, false))),
        ("segs", segs_json(&segments(&shell_scan(text, true)))),
        ("risks", risks_json(&classify_segments(&segments(&shell_scan(text, true))))),
        ("risks_code", risks_json(&classify_segments(&segments(&shell_scan(text, false))))),
        ("classify", classify(text).as_ref().map(risk_json).unwrap_or(Value::Null)),
        (
            "tmux_blocks",
            bits(&[tmux_driver_blocks("run", text, false), tmux_driver_blocks("run", text, true), tmux_driver_blocks("start", text, false), tmux_driver_blocks("start", text, true)]),
        ),
        ("ps_statements", Value::Array(statements.iter().map(|st| Value::Array(st.iter().map(|s| ps_stage_json(s)).collect())).collect())),
        ("ps_args", Value::Array(statements.iter().map(|st| Value::Array(st.iter().map(|s| ps_args_json(&ps_args(s))).collect())).collect())),
        ("ps_risks", Value::Array(ps_classify(text).iter().map(ps_risk_json).collect())),
        ("rdp", bits(&[rdp_driver_blocks(text, false), rdp_driver_blocks(text, true), rdp_destructive(text)])),
    ]
}

struct Known {
    text: String,
    field: String,
    /// The original's and the crate's value of the field; required for the guard verdicts
    /// (`tmux_blocks`, `rdp`), so a listed difference that changes into another one fails.
    original: Option<Value>,
    port: Option<Value>,
}

/// The fields that are guard verdicts.
const VERDICT_FIELDS: [&str; 2] = ["tmux_blocks", "rdp"];

fn known_differences() -> Vec<Known> {
    let v = read_json(crate_dir().join("tests").join("fixtures").join("known-differences.json"));
    v["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert!(d["reason"].as_str().is_some_and(|r| r.len() > 20), "every known difference needs a reason: {d}");
            let field = d["field"].as_str().unwrap().to_string();
            let (original, port) = (d.get("original").cloned(), d.get("port").cloned());
            if VERDICT_FIELDS.contains(&field.as_str()) {
                assert!(original.is_some() && port.is_some(), "a known difference of a guard verdict needs \"original\" and \"port\": {d}");
            }
            Known { text: d["text"].as_str().unwrap().to_string(), field, original, port }
        })
        .collect()
}

/// Compares the crate with a document of the original's results; returns the problems.
fn compare(doc: &Value) -> (usize, Vec<String>) {
    let rows = doc["rows"].as_array().unwrap();
    let known = known_differences();
    let mut used = vec![false; known.len()];
    let mut problems = Vec::new();
    for row in rows {
        let text = row["text"].as_str().unwrap();
        for (field, value) in ours(text) {
            let theirs = &row[field];
            let k = known.iter().position(|k| k.text == text && k.field == field);
            if &value != theirs {
                match k {
                    Some(k) if known[k].original.as_ref().is_none_or(|o| o == theirs) && known[k].port.as_ref().is_none_or(|p| *p == value) => used[k] = true,
                    Some(_) => problems.push(format!("{text:?} {field}: a listed difference with other values:\n    original {theirs}\n    crate    {value}")),
                    None => problems.push(format!("{text:?} {field}:\n    original {theirs}\n    crate    {value}")),
                }
            }
        }
        // Wherever the original's parseLine sees a driver call, program detection must not say "no".
        if !row["driver_calls"].as_array().unwrap().is_empty() && detect_programs(text, &["tmux.sh", "rdp.sh"]) == Detection::No {
            problems.push(format!("{text:?}: the original finds a driver call, detect_programs says No"));
        }
    }
    for (k, u) in known.iter().zip(used) {
        if !u {
            problems.push(format!("stale known difference (the crate now agrees): {:?} {}", k.text, k.field));
        }
    }
    (rows.len(), problems)
}

#[test]
fn recorded_original_results() {
    let doc = read_json(crate_dir().join("tests").join("fixtures").join("differential.json"));
    let texts: Vec<String> = doc["rows"].as_array().unwrap().iter().map(|r| r["text"].as_str().unwrap().to_string()).collect();
    assert_eq!(texts, corpus(), "differential.json was generated from another corpus; re-run scripts/differential.mjs");
    let (n, problems) = compare(&doc);
    assert!(problems.is_empty(), "{} differences from the original:\n{}", problems.len(), problems.join("\n"));
    eprintln!("differential (recorded): {n} texts agree with the original, {} known differences", known_differences().len());
}

/// The guard path (`partnerit_patterns::powershell::statements`, raw text) and the classifier
/// (`ps_statements`, words) must cut a text into the same statements; a guard that split less would
/// let an allow-list match release a neighbouring statement.
#[test]
fn guard_statements_agree_with_the_classifier() {
    let mut extra = vec![
        "Remove-Item C:\\x -Recurse; Get-Item y -WhatIf".to_string(),
        "a 'b;c' \"d`\";e\" # f; g\nh".to_string(),
        "x,# y\nz".to_string(),
        "a#b;c".to_string(),
        "'unterminated; x".to_string(),
        "\"unterminated `\" ; x".to_string(),
        "a\u{2028}b;\u{A0}c".to_string(),
    ];
    extra.extend(corpus());
    for text in extra {
        let raw = partnerit_patterns::powershell::statements(&text);
        let words = ps_statements(&text);
        assert_eq!(raw.len(), words.len(), "{text:?}: guard {raw:?}");
        for (r, w) in raw.iter().zip(&words) {
            assert_eq!(&ps_statements(r), &vec![w.clone()], "{text:?}: guard statement {r:?}");
        }
    }
}

fn skip(reason: &str) {
    if std::env::var("PARTNERIT_REQUIRE_LIVE").as_deref() == Ok("1") {
        panic!("live differential test required (PARTNERIT_REQUIRE_LIVE=1) but cannot run: {reason}");
    }
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "\n    SKIPPED live differential test: {reason}\n");
}

#[test]
fn live_original_results() {
    let harness = match std::env::var_os("PARTNERIT_HARNESS_DIR") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Projekty/GIT/harness"),
    };
    if !harness.join("mods/claude/blast-radius/hooks/blast-radius.mjs").is_file() {
        skip(&format!("no blast-radius under {}", harness.display()));
        return;
    }
    if !Command::new("node").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        skip("node is not available");
        return;
    }
    let out = Command::new("node").arg(crate_dir().join("scripts/differential.mjs")).arg("--harness").arg(&harness).output().expect("run differential.mjs");
    assert!(out.status.success(), "differential.mjs failed: {}", String::from_utf8_lossy(&out.stderr));
    let live: Value = serde_json::from_slice(&out.stdout).expect("JSON");
    let recorded = read_json(crate_dir().join("tests").join("fixtures").join("differential.json"));
    let changed: Vec<String> = live["rows"]
        .as_array()
        .unwrap()
        .iter()
        .zip(recorded["rows"].as_array().unwrap())
        .filter(|(a, b)| a != b)
        .map(|(a, _)| format!("{:?}", a["text"].as_str().unwrap_or("")))
        .collect();
    assert!(changed.is_empty(), "the original now answers differently on {} texts (re-run scripts/differential.mjs and review): {}", changed.len(), changed.join(", "));
    let (n, problems) = compare(&live);
    assert!(problems.is_empty(), "{} differences from the live original:\n{}", problems.len(), problems.join("\n"));
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "\n    RAN live differential test: {n} texts, harness {}\n", harness.display());
}
