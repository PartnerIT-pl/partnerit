//! The history of `facts.jsonl`: the repair of facts whose changes a crash kept from being written, and compaction.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use partnerit_kb::{Change, ChangeEvent, Kb, Record, COMPACT_MIN_RECORDS};

fn facts_path(dir: &Path, host: &str) -> PathBuf {
    dir.join("hosts").join(host).join("facts.jsonl")
}

fn changes_path(dir: &Path) -> PathBuf {
    dir.join("changes.jsonl")
}

fn records(dir: &Path, host: &str) -> Vec<Record> {
    std::fs::read_to_string(facts_path(dir, host)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Cuts `changes.jsonl` back to its first `keep` lines: the changes a crash after the facts were written never wrote.
fn crash_before_changes(dir: &Path, keep: usize) {
    let text = std::fs::read_to_string(changes_path(dir)).unwrap();
    let kept: String = text.lines().take(keep).map(|l| format!("{l}\n")).collect();
    std::fs::write(changes_path(dir), kept).unwrap();
}

fn kinds(changes: &[Change]) -> Vec<&'static str> {
    changes.iter().map(Change::kind).collect()
}

#[test]
fn facts_whose_changes_a_crash_lost_get_their_changes_when_the_root_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let listening = fixture("linux-handwritten", "linux.listening");
    let packages = fixture("linux-handwritten", "linux.packages");
    kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
    kb.record_run(HOST_A, &run("linux.packages", &packages), None).unwrap();
    let synced = kb.changes_since(0).unwrap().len();

    // The next run supersedes a fact and marks two keys gone; its facts reach the disk, its changes do not.
    let without_80: String = listening.lines().filter(|l| !l.contains(":0050 ")).map(|l| format!("{l}\n")).collect();
    kb.record_run(HOST_A, &run("linux.listening", &without_80), None).unwrap();
    kb.record_run(HOST_A, &run("linux.packages", &packages.replace("count\t612", "count\t613")), None).unwrap();
    let all = kb.changes_since(0).unwrap();
    let lost: Vec<Change> = all[synced..].to_vec();
    assert_eq!(kinds(&lost).iter().filter(|k| **k == "fact_gone").count(), 2);
    assert_eq!(kinds(&lost).iter().filter(|k| **k == "fact_superseded").count(), 1);
    let facts_before = std::fs::read(facts_path(dir.path(), HOST_A)).unwrap();
    drop(kb);
    crash_before_changes(dir.path(), synced);

    // Opening repairs it: the same changes come back (with new numbers and the time of the repair), once.
    clock.set("2026-12-09T09:00:00Z");
    let kb = open(dir.path(), &clock);
    let repaired = kb.changes_since(synced as u64).unwrap();
    assert_eq!(repaired.len(), lost.len());
    for (r, l) in repaired.iter().zip(&lost) {
        assert_eq!(r.system_id, l.system_id);
        assert!(r.at.starts_with("2026-12-09"));
        match (&r.event, &l.event) {
            (ChangeEvent::FactSuperseded { fact_id: a, supersedes: sa, fact: fa, .. }, ChangeEvent::FactSuperseded { fact_id: b, supersedes: sb, fact: fb, .. }) => {
                assert_eq!((a, sa, fa), (b, sb, fb));
            }
            (ChangeEvent::FactGone { fact_id: a, key: ka, .. }, ChangeEvent::FactGone { fact_id: b, key: kb_, .. }) => assert_eq!((a, ka), (b, kb_)),
            (a, b) => panic!("{a:?} vs {b:?}"),
        }
    }
    let seqs: Vec<u64> = kb.changes_since(0).unwrap().iter().map(|c| c.seq).collect();
    assert_eq!(seqs, (1..=(synced + lost.len()) as u64).collect::<Vec<_>>(), "no gaps, no repeats");
    assert_eq!(kb.last_change(), (synced + lost.len()) as u64);
    assert_eq!(std::fs::read(facts_path(dir.path(), HOST_A)).unwrap(), facts_before, "the facts are not touched");
    drop(kb);

    // A second open has nothing to repair.
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.last_change(), (synced + lost.len()) as u64);
}

#[test]
fn a_fully_synchronised_root_gets_no_repair_and_imported_facts_get_none() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", partnerit_kb::Platform::Linux, "2026-12-08T10:00:00Z");
    let n = kb.last_change();
    assert!(n > 0);
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.last_change(), n);
    drop(kb);

    // An imported fact (it came from the server) never has a change here.
    let path = facts_path(dir.path(), HOST_A);
    let first = std::fs::read_to_string(&path).unwrap().lines().find(|l| l.contains("\"record\":\"fact\"")).unwrap().to_string();
    let mut fact: serde_json::Value = serde_json::from_str(&first).unwrap();
    fact["id"] = "99999999-9999-4999-8999-999999999999".into();
    fact["key"] = "imported.example".into();
    fact["origin"] = serde_json::json!({"from": "server", "imported_at": "2026-12-08T10:00:00.000Z"});
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&format!("{fact}\n"));
    std::fs::write(&path, text).unwrap();
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.last_change(), n);
    assert!(kb.facts(HOST_A).iter().any(|f| f.key == "imported.example"));
}

/// `count` runs of the packages collector, each with a new package count: one new fact and one run line each.
fn churn(kb: &Kb, count: usize) {
    let packages = fixture("linux-handwritten", "linux.packages");
    for i in 0..count {
        kb.record_run(HOST_A, &run("linux.packages", &packages.replace("count\t612", &format!("count\t{}", 1000 + i))), None).unwrap();
    }
}

#[test]
fn compaction_keeps_the_latest_fact_per_key_the_gone_marks_and_the_latest_runs() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let listening = fixture("linux-handwritten", "linux.listening");
    kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
    let without_80: String = listening.lines().filter(|l| !l.contains(":0050 ")).map(|l| format!("{l}\n")).collect();
    kb.record_run(HOST_A, &run("linux.listening", &without_80), None).unwrap();
    churn(&kb, 6);
    let facts = kb.facts(HOST_A);
    let runs = kb.runs(HOST_A);
    let changes = kb.changes_since(0).unwrap();
    let before = records(dir.path(), HOST_A).len();

    let report = kb.compact_history().unwrap();
    assert_eq!(report.hosts_compacted, 1);
    let after = records(dir.path(), HOST_A);
    assert_eq!(report.records_removed, before - after.len());
    assert!(after.len() < before);
    // One fact per key (the packages count was rewritten six times), the gone marks of the closed port, one run per collector.
    let mut keys = std::collections::BTreeSet::new();
    for r in &after {
        if let Record::Fact(f) = r {
            assert!(keys.insert(f.key.clone()), "two facts of {}", f.key);
        }
    }
    assert_eq!(after.iter().filter(|r| matches!(r, Record::Run(_))).count(), 2);
    assert_eq!(after.iter().filter(|r| matches!(r, Record::Gone(g) if g.key.starts_with("net.listen[tcp/80]"))).count(), 2);
    assert!(!dir.path().join("hosts").join(HOST_A).join("facts.jsonl.tmp").exists());

    // The state is the same now and after a reopen; the changes (what the synchronisation reads) are untouched, and
    // nothing is repaired on the way.
    assert_eq!(kb.facts(HOST_A), facts);
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.facts(HOST_A), facts);
    assert_eq!(kb.runs(HOST_A), runs);
    assert_eq!(kb.changes_since(0).unwrap(), changes);
    // A second pass finds nothing to do.
    assert_eq!(kb.compact_history().unwrap().hosts_compacted, 0);
    // A closed port that comes back is still a new fact.
    let r = kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
    assert_eq!(r.added, 2);
}

#[test]
fn a_crash_before_the_rename_keeps_the_old_facts_file() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    churn(&kb, 4);
    let old = std::fs::read(facts_path(dir.path(), HOST_A)).unwrap();
    let facts = kb.facts(HOST_A);
    // The crash leaves a half-written temporary file next to the real one.
    std::fs::write(dir.path().join("hosts").join(HOST_A).join("facts.jsonl.tmp"), b"{\"half").unwrap();
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(std::fs::read(facts_path(dir.path(), HOST_A)).unwrap(), old);
    assert_eq!(kb.facts(HOST_A), facts);
    // The next compaction replaces the stale temporary file.
    assert_eq!(kb.compact_history().unwrap().hosts_compacted, 1);
    assert!(!dir.path().join("hosts").join(HOST_A).join("facts.jsonl.tmp").exists());
    assert_eq!(kb.facts(HOST_A), facts);
}

#[test]
fn a_file_over_the_limit_is_compacted_after_a_run_and_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // Each run is two lines (a new fact and the run): just under the limit nothing is compacted.
    churn(&kb, COMPACT_MIN_RECORDS / 2 - 20);
    let under = records(dir.path(), HOST_A).len();
    assert!(under > COMPACT_MIN_RECORDS - 100 && under <= COMPACT_MIN_RECORDS, "{under}");
    // A run that passes the limit compacts the file; only the runs after it are appended to the compacted file.
    churn(&kb, 40);
    let over = records(dir.path(), HOST_A).len();
    assert!(over < 100, "{over}");
    let facts = kb.facts(HOST_A);
    drop(kb);

    // A big file (here a compacted one repeated, as an older build could have left) is compacted when the root is opened.
    let path = facts_path(dir.path(), HOST_A);
    let one = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, one.repeat(COMPACT_MIN_RECORDS)).unwrap();
    let kb = open(dir.path(), &clock);
    assert_eq!(records(dir.path(), HOST_A).len(), facts.len() + 1, "the latest fact of each key and the one run");
    assert_eq!(kb.facts(HOST_A), facts);
}
