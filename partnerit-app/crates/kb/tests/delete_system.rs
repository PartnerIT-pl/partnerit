//! Deleting a system's knowledge (`Kb::delete_system`): its directory, notes, agents' facts of its placements and the
//! content of its changes go; the hosts' facts, the host's own notes and the other systems stay. All values are fake.

mod common;

use std::path::Path;

use common::*;
use partnerit_kb::{AgentFactInput, Catalog, ChangeEvent, Kb, NoteInput, NoteKind, Platform, Subject, Target};

fn note(text: &str) -> NoteInput {
    NoteInput { kind: NoteKind::Conclusion, text: text.into(), basis: "read in the configuration".into(), author: "claude:conv-example".into(), refs: vec![] }
}

fn agent_fact() -> AgentFactInput {
    AgentFactInput {
        subject: Subject::Config,
        name: Some("example-key".into()),
        key: None,
        value: "an example value".into(),
        basis: "read from the panel".into(),
        protocol: "rdp".into(),
        session: Some("ai-win-example".into()),
        author: "claude:conv-example".into(),
    }
}

fn prepared(dir: &Path, clock: &TestClock) -> Kb {
    let kb = open(dir, clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    let a = Target::host(HOST_A).unwrap();
    kb.add_note(&Target::system(SYSTEM).unwrap(), None, &note("The shop runs behind one proxy.")).unwrap();
    kb.add_note(&a, Some(SYSTEM), &note("nginx terminates TLS for the shop.")).unwrap();
    kb.add_note(&a, Some(SYSTEM_2), &note("Postfix relays for the office.")).unwrap();
    kb.add_note(&a, None, &note("The machine sits in rack 4.")).unwrap();
    kb.add_agent_fact(HOST_A, Some(SYSTEM), &agent_fact()).unwrap();
    kb.add_agent_fact(HOST_A, Some(SYSTEM_2), &agent_fact()).unwrap();
    kb.write_document(&Target::system(SYSTEM).unwrap(), &Catalog::default()).unwrap();
    kb.write_document(&Target::system(SYSTEM_2).unwrap(), &Catalog::default()).unwrap();
    kb
}

#[test]
fn a_deleted_system_leaves_nothing_of_its_own_and_everything_else_stays() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = prepared(dir.path(), &clock);
    let a = Target::host(HOST_A).unwrap();
    let last = kb.last_change();
    let facts = kb.facts(HOST_A).len();
    assert!(dir.path().join("systems").join(SYSTEM).is_dir());
    assert!(facts > 0);

    assert!(kb.delete_system(SYSTEM).unwrap());
    assert!(!dir.path().join("systems").join(SYSTEM).exists(), "the document, the notes and the placements' files are gone");
    assert!(kb.notes_in(&Target::system(SYSTEM).unwrap(), None).is_empty());
    assert!(kb.notes_in(&a, Some(SYSTEM)).is_empty());
    assert!(kb.agent_facts(HOST_A, &[SYSTEM.to_string()]).iter().all(|f| f.system_id.as_deref() != Some(SYSTEM)));
    // What stays: the host's facts, its own notes, the other system's notes, agents' facts, directory and document.
    assert_eq!(kb.facts(HOST_A).len(), facts);
    assert_eq!(kb.notes_in(&a, None).len(), 1);
    assert_eq!(kb.notes_in(&a, Some(SYSTEM_2)).len(), 1);
    assert_eq!(kb.agent_facts(HOST_A, &[SYSTEM_2.to_string()]).len(), 1);
    assert!(dir.path().join("systems").join(SYSTEM_2).join("ARCHITECTURE.md").is_file());

    // The change list: same numbers, the system's content replaced by a purge marker, nothing of the text left.
    let changes = kb.changes_since(0).unwrap();
    assert_eq!(changes.len() as u64, last);
    assert!(changes.iter().enumerate().all(|(i, c)| c.seq == i as u64 + 1), "no gaps");
    let of_system: Vec<_> = changes.iter().filter(|c| c.system_id == SYSTEM).collect();
    assert!(!of_system.is_empty());
    assert!(of_system.iter().all(|c| matches!(&c.event, ChangeEvent::SystemPurged { document_id } if document_id == &format!("system:{SYSTEM}"))), "{of_system:?}");
    let text = std::fs::read_to_string(dir.path().join("changes.jsonl")).unwrap();
    assert!(!text.contains("nginx terminates TLS") && !text.contains("one proxy"));
    assert!(text.contains("Postfix relays"), "the other system's changes stay");
    assert!(changes.iter().any(|c| c.system_id != SYSTEM && matches!(c.event, ChangeEvent::NoteAdded { .. })));

    // Repeating does nothing; a reopen reads the same state.
    assert!(!kb.delete_system(SYSTEM).unwrap());
    assert_eq!(kb.last_change(), last);
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert!(kb.notes_in(&a, Some(SYSTEM)).is_empty());
    assert_eq!(kb.notes_in(&a, Some(SYSTEM_2)).len(), 1);
    assert_eq!(kb.last_change(), last);
    // New changes continue the numbering.
    kb.add_note(&a, Some(SYSTEM_2), &note("Another note.")).unwrap();
    assert_eq!(kb.last_change(), last + 1);
}

#[test]
fn a_system_the_knowledge_base_never_saw_is_nothing_to_delete_and_a_bad_identifier_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    assert!(!kb.delete_system(SYSTEM).unwrap());
    assert!(kb.delete_system("../../etc").is_err());
    assert!(kb.delete_system("").is_err());
}
