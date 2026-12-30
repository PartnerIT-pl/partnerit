//! The generated document: golden files, idempotent regeneration, notes kept, "to be confirmed".
//! `PARTNERIT_KB_BLESS=1` rewrites the golden files (then read the diff before committing it).

mod common;

use common::*;
use partnerit_kb::{Catalog, NoteInput, NoteKind, Platform, Target, NOTES_MARKER};

/// The ids of notes are random: each is written as `<note>` in the golden files.
fn without_note_ids(text: &str) -> String {
    text.split(" Note `").enumerate().map(|(i, part)| if i == 0 { part.to_string() } else { format!(" Note `<note>{}", &part[36..]) }).collect()
}

fn golden(name: &str, actual: &str) {
    let actual = without_note_ids(actual);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    if std::env::var("PARTNERIT_KB_BLESS").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("no golden file {}; run with PARTNERIT_KB_BLESS=1", path.display()));
    assert!(expected == actual, "the document differs from {}:\n{actual}", path.display());
}

fn note(kind: NoteKind, text: &str, basis: &str, refs: &[&str]) -> NoteInput {
    NoteInput { kind, text: text.into(), basis: basis.into(), author: "claude:conv-example".into(), refs: refs.iter().map(|r| r.to_string()).collect() }
}

/// The fixture host: the hand-written Linux outputs (fake data), two notes.
fn fixture_host(dir: &std::path::Path, clock: &TestClock) -> partnerit_kb::Kb {
    let kb = open(dir, clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    clock.set("2026-12-08T11:00:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &note(NoteKind::Observation, "The shop's checkout answers on port 443 behind nginx.", "opened the checkout page from the office network", &["net.listen[tcp/443].process"])).unwrap();
    clock.set("2026-12-08T11:05:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &note(NoteKind::Conclusion, "PostgreSQL serves only this host.", "it listens on 127.0.0.1 only", &["net.listen[tcp/5432].addresses"])).unwrap();
    kb
}

#[test]
fn golden_host_document() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = fixture_host(dir.path(), &clock);
    let doc = kb.render(&Target::host(HOST_A).unwrap(), &catalog()).unwrap();
    golden("host.md", &doc);
    assert!(doc.starts_with("# web-example-1\n"));
    assert!(doc.contains("**State as of 2026-12-08.**"));
    assert!(doc.contains("| Pending updates | 4 (to be confirmed) | S"));
    assert!(doc.contains("## To be confirmed"));
    assert!(doc.contains("| tcp/443 | 0.0.0.0 | nginx | S"));
    assert!(doc.contains("| nginx | 1.22.1-9+deb12u1 | S"), "exact versions");
    let (facts, notes) = doc.split_once(NOTES_MARKER).unwrap();
    assert!(!facts.contains("checkout"), "notes are kept apart from the facts");
    assert!(notes.contains("observation · `claude:conv-example` — The shop's checkout"));
    assert!(notes.contains("Rests on: it listens on 127.0.0.1 only"));
}

#[test]
fn golden_system_document_with_two_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = fixture_host(dir.path(), &clock);
    record_dir(&kb, HOST_B, "linux-rocky", Platform::Linux, "2026-12-07T09:00:00Z");
    clock.set("2026-12-08T12:00:00Z");
    kb.add_note(&Target::system(SYSTEM).unwrap(), None, &note(NoteKind::Observation, "Both hosts are backed up nightly.", "the backup tool's job list", &[])).unwrap();
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &catalog()).unwrap();
    golden("system.md", &doc);
    assert!(doc.starts_with("# Example shop\n"));
    assert!(doc.contains("- **Role:** Web shop of the example company"));
    assert!(doc.contains("## Nodes"));
    assert!(doc.contains("### db-example-1") && doc.contains("### web-example-1"));
    assert!(doc.contains("between 2026-12-07 and 2026-12-08"));
    assert!(doc.contains("### Notes on web-example-1"));
}

#[test]
fn regeneration_is_idempotent_and_keeps_the_notes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = fixture_host(dir.path(), &clock);
    let target = Target::host(HOST_A).unwrap();
    let first = kb.write_document(&target, &catalog()).unwrap();
    assert!(first.changed);
    clock.set("2026-12-20T10:00:00Z");
    let second = kb.write_document(&target, &catalog()).unwrap();
    assert!(!second.changed, "same facts, same bytes, nothing written");
    assert_eq!(first.sha256, second.sha256);
    let regenerated = kb.changes_since(0).unwrap().into_iter().filter(|c| c.kind() == "document_regenerated").count();
    assert_eq!(regenerated, 1);
    assert_eq!(std::fs::read_to_string(&first.path).unwrap(), kb.render(&target, &catalog()).unwrap());
    assert!(first.path.ends_with(format!("hosts/{HOST_A}/ARCHITECTURE.md")) && !first.path.to_string_lossy().contains("systems/"), "a host's document is the host's own");

    // New facts: the facts part changes, the notes stay.
    let changed = fixture("linux-handwritten", "linux.packages").replace("1.22.1-9+deb12u1", "1.22.1-9+deb12u2");
    kb.record_run(HOST_A, &run("linux.packages", &changed), Some(t("2026-12-20T10:00:00Z"))).unwrap();
    let third = kb.write_document(&target, &catalog()).unwrap();
    assert!(third.changed);
    let doc = std::fs::read_to_string(&third.path).unwrap();
    assert!(doc.contains("1.22.1-9+deb12u2") && !doc.contains("1.22.1-9+deb12u1"));
    assert!(doc.contains("**State as of 2026-12-20.**"));
    let notes = doc.split_once(NOTES_MARKER).unwrap().1;
    assert!(notes.contains("The shop's checkout answers on port 443") && notes.contains("PostgreSQL serves only this host."));
}

#[test]
fn nothing_known_yet() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &Catalog::default()).unwrap();
    assert!(doc.contains("**State as of: nothing collected yet.**"));
    assert!(doc.contains("No notes yet."));
    let doc = kb.render(&Target::area("web").unwrap(), &catalog()).unwrap();
    assert!(doc.contains("- Example shop (`33333333-3333-4333-8333-333333333333`): Web shop of the example company"));
}

#[test]
fn a_system_in_several_groups_is_listed_under_each_and_names_them_all() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let mut cat = catalog();
    cat.systems[0].areas = vec!["web".into(), "retail".into()];
    for group in ["web", "retail"] {
        let doc = kb.render(&Target::area(group).unwrap(), &cat).unwrap();
        assert!(doc.contains("- Example shop (`33333333-3333-4333-8333-333333333333`)"), "{group}: {doc}");
    }
    assert!(kb.render(&Target::area("other").unwrap(), &cat).unwrap().contains("No system of this area is known."));
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(doc.contains("- **Areas:** web, retail"), "{doc}");
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &catalog()).unwrap();
    assert!(doc.contains("- **Area:** web"), "one group reads as before: {doc}");
}

#[test]
fn the_stored_document_is_read_with_its_hash_and_time() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = fixture_host(dir.path(), &clock);
    let target = Target::host(HOST_A).unwrap();
    assert!(kb.read_document(&target).unwrap().is_none(), "nothing was written yet");
    let written = kb.write_document(&target, &catalog()).unwrap();
    let stored = kb.read_document(&target).unwrap().unwrap();
    assert_eq!(stored.path, written.path);
    assert_eq!(stored.sha256, written.sha256);
    assert_eq!(stored.text, kb.render(&target, &catalog()).unwrap());
    // The file's own time, in the knowledge base's format.
    assert!(stored.generated_at.len() == 24 && stored.generated_at.ends_with('Z') && stored.generated_at.as_bytes()[10] == b'T', "{}", stored.generated_at);
}
