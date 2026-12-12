//! Joining the knowledge of two host records that are one machine (`Kb::merge_host`, job-4lj.75), and the Windows
//! collector whose output makes the two records recognisable. All values are fake.

mod common;

use common::*;
use partnerit_kb::{
    parse, AgentFactInput, ChangeEvent, Confidence, NoteInput, NoteKind, Subject, Target, Value, SSH_HOST_KEYS_COLLECTOR, SSH_HOST_KEYS_KEY, UNASSIGNED_SYSTEM_ID,
};

fn keys_output(fingerprint: &str) -> String {
    format!(r#"{{"keys":[{{"type":"ssh-ed25519","fingerprint":"SHA256:{fingerprint}"}}]}}"#)
}

fn agent(value: &str) -> AgentFactInput {
    AgentFactInput {
        subject: Subject::Role,
        name: None,
        key: None,
        value: value.into(),
        basis: "the person said so".into(),
        protocol: "rdp".into(),
        session: None,
        author: "claude:conv-example".into(),
    }
}

fn note(text: &str) -> NoteInput {
    NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }
}

#[test]
fn the_ssh_host_keys_collector_reads_the_fingerprints_as_ssh_prints_them() {
    let out = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/windows/windows.ssh_host_keys.out")).unwrap();
    let r = parse(SSH_HOST_KEYS_COLLECTOR, &out, Some(0));
    assert!(r.complete && r.secrets.is_empty(), "{r:?}");
    let f = r.facts.iter().find(|f| f.key == SSH_HOST_KEYS_KEY).expect("the fact");
    assert_eq!(f.confidence, Confidence::Read);
    match &f.value {
        Value::List(l) => {
            assert_eq!(l.len(), 2);
            assert!(l.iter().any(|k| k.ends_with(" (ED25519)")) && l.iter().any(|k| k.ends_with(" (RSA)")), "{l:?}");
            assert!(l.iter().all(|k| k.starts_with("SHA256:")));
        }
        v => panic!("{v:?}"),
    }
    // No OpenSSH server: an empty list is a complete answer and a fact that is not recorded.
    let none = parse(SSH_HOST_KEYS_COLLECTOR, r#"{"keys":[]}"#, Some(0));
    assert!(none.complete && none.facts.is_empty());
    // Not a fingerprint: dropped.
    let junk = parse(SSH_HOST_KEYS_COLLECTOR, r#"{"keys":[{"type":"ssh-ed25519","fingerprint":"MD5:aa:bb"}]}"#, Some(0));
    assert!(junk.facts.is_empty());
}

#[test]
fn merging_moves_facts_agent_facts_and_notes_and_leaves_one_host() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // The kept host (the SSH record) and the absorbed one (the RDP record) know different things.
    kb.record_run(HOST_A, &run("windows.accounts", r#"{"enabled_users":2,"administrators":3}"#), Some(t("2026-12-12T09:00:00Z"))).unwrap();
    kb.record_run(HOST_A, &run(SSH_HOST_KEYS_COLLECTOR, &keys_output("QUFBQQ")), Some(t("2026-12-12T09:00:00Z"))).unwrap();
    kb.record_run(HOST_B, &run(SSH_HOST_KEYS_COLLECTOR, &keys_output("QkJCQg")), Some(t("2026-12-12T09:30:00Z"))).unwrap();
    kb.record_run(HOST_B, &run("windows.firewall", r#"{"profiles":[{"name":"Domain","enabled":"True"}]}"#), Some(t("2026-12-12T09:30:00Z"))).unwrap();
    kb.add_agent_fact(HOST_B, None, &agent("File server")).unwrap();
    kb.add_agent_fact(HOST_B, Some(SYSTEM), &agent("Reports server")).unwrap();
    kb.add_note(&Target::host(HOST_B).unwrap(), Some(SYSTEM), &note("Backups run at night.")).unwrap();
    kb.add_note(&Target::host(HOST_B).unwrap(), None, &note("Seen before it had a system.")).unwrap();
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &note("Its own note.")).unwrap();
    let before = kb.last_change();

    let moved = kb.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!((moved.facts, moved.agent_facts, moved.notes), (2, 2, 2));

    // Facts: the firewall fact is new; the host keys of the later (absorbed) run win, superseding the kept one's.
    let facts = kb.facts(HOST_A);
    assert!(facts.iter().any(|f| f.collector == "windows.firewall" && f.host_id == HOST_A));
    let keys = facts.iter().find(|f| f.key == SSH_HOST_KEYS_KEY).unwrap();
    assert!(matches!(&keys.value, Value::List(l) if l[0].starts_with("SHA256:QkJCQg")), "the newer value is current: {keys:?}");
    assert!(keys.supersedes.is_some());
    assert!(kb.facts(HOST_B).is_empty());
    assert!(kb.runs(HOST_A).iter().any(|r| r.collector == "windows.firewall" && r.host_id == HOST_A));
    // Agents' facts: in the same place of the kept host.
    let af = kb.agent_facts(HOST_A, &[SYSTEM.to_string()]);
    assert_eq!(af.len(), 2);
    assert!(af.iter().any(|f| f.system_id.is_none() && f.value.display() == "File server"));
    assert!(af.iter().any(|f| f.system_id.as_deref() == Some(SYSTEM) && f.value.display() == "Reports server"));
    assert!(kb.agent_facts(HOST_B, &[SYSTEM.to_string()]).is_empty());
    // Notes: the placement's note in the placement, the unplaced one unplaced; the kept host's own stays.
    let placed: Vec<String> = kb.notes_in(&Target::host(HOST_A).unwrap(), Some(SYSTEM)).into_iter().map(|n| n.text).collect();
    assert_eq!(placed.len(), 2);
    assert!(placed.contains(&"Backups run at night.".to_string()) && placed.contains(&"Its own note.".to_string()));
    assert_eq!(kb.notes_in(&Target::host(HOST_A).unwrap(), None).len(), 1);
    assert!(kb.notes(&Target::host(HOST_B).unwrap()).is_empty());
    assert_eq!(kb.hosts(), vec![HOST_A.to_string()], "the absorbed host is gone");
    assert!(!dir.path().join("hosts").join(HOST_B).exists());

    // The synchronisation sees ordinary changes of the kept host, with new identifiers.
    let changes = kb.changes_since(before).unwrap();
    assert!(!changes.is_empty());
    for c in &changes {
        match &c.event {
            ChangeEvent::FactAdded { host_id, .. } | ChangeEvent::FactSuperseded { host_id, .. } | ChangeEvent::AgentFactAdded { host_id, .. } => assert_eq!(host_id, HOST_A),
            ChangeEvent::NoteAdded { document_id, .. } => assert_eq!(document_id, &format!("host:{HOST_A}")),
            other => panic!("{other:?}"),
        }
    }
    assert!(changes.iter().any(|c| c.system_id == SYSTEM) && changes.iter().any(|c| c.system_id == UNASSIGNED_SYSTEM_ID));

    // A second call finds nothing left to do, and the result survives a reopen.
    assert_eq!(kb.merge_host(HOST_A, HOST_B).unwrap(), Default::default());
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.hosts(), vec![HOST_A.to_string()]);
    assert_eq!(kb.notes_in(&Target::host(HOST_A).unwrap(), Some(SYSTEM)).len(), 2);
    assert_eq!(kb.agent_facts(HOST_A, &[SYSTEM.to_string()]).len(), 2);
}

#[test]
fn the_kept_hosts_newer_fact_stays_and_a_repeated_merge_copies_nothing_twice() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    kb.record_run(HOST_A, &run(SSH_HOST_KEYS_COLLECTOR, &keys_output("QUFBQQ")), Some(t("2026-12-12T09:30:00Z"))).unwrap();
    kb.record_run(HOST_B, &run(SSH_HOST_KEYS_COLLECTOR, &keys_output("QkJCQg")), Some(t("2026-12-12T09:00:00Z"))).unwrap();
    kb.add_note(&Target::host(HOST_B).unwrap(), None, &note("One note.")).unwrap();
    let moved = kb.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!((moved.facts, moved.notes), (0, 1), "the kept host's newer fact wins; the note is copied");
    let keys = kb.facts(HOST_A).into_iter().find(|f| f.key == SSH_HOST_KEYS_KEY).unwrap();
    assert!(matches!(&keys.value, Value::List(l) if l[0].starts_with("SHA256:QUFBQQ")));
    // A host without anything to absorb, or merged with itself, is not an error.
    assert_eq!(kb.merge_host(HOST_A, HOST_A).unwrap(), Default::default());
    assert_eq!(kb.merge_host(HOST_A, HOST_B).unwrap(), Default::default());
}
