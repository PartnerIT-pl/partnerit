//! Deleting what is known about a host (`Kb::delete_host`). All values are fake.

mod common;

use common::*;
use partnerit_kb::{AgentFactInput, Catalog, ChangeEvent, HostHoldings, NoteInput, NoteKind, Platform, Subject, Target};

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

#[test]
fn a_deleted_host_leaves_nothing_of_its_own_and_the_system_and_the_other_host_stay() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let (a, b, s) = (Target::host(HOST_A).unwrap(), Target::host(HOST_B).unwrap(), Target::system(SYSTEM).unwrap());
    for host in [HOST_A, HOST_B] {
        record_dir(&kb, host, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    }
    kb.add_note(&s, None, &note("The shop runs behind one proxy.")).unwrap();
    kb.add_note(&a, Some(SYSTEM), &note("nginx terminates TLS for the shop.")).unwrap();
    kb.add_note(&a, Some(SYSTEM_2), &note("Postfix relays for the office.")).unwrap();
    kb.add_note(&a, None, &note("The machine sits in rack 4.")).unwrap();
    kb.add_note(&b, Some(SYSTEM), &note("The database listens here.")).unwrap();
    kb.add_agent_fact(HOST_A, None, &agent_fact()).unwrap();
    kb.add_agent_fact(HOST_A, Some(SYSTEM), &agent_fact()).unwrap();
    kb.add_agent_fact(HOST_B, Some(SYSTEM), &agent_fact()).unwrap();
    kb.write_document(&a, &Catalog::default()).unwrap();
    kb.write_document(&s, &Catalog::default()).unwrap();
    let (last, facts) = (kb.last_change(), kb.facts(HOST_A).len());
    let (other, system_doc) = (kb.host_holdings(HOST_B), dir.path().join("systems").join(SYSTEM).join("ARCHITECTURE.md"));
    assert_eq!(kb.host_holdings(HOST_A), HostHoldings { facts: facts + 2, notes: 3 });

    assert_eq!(kb.delete_host(HOST_A).unwrap(), HostHoldings { facts: facts + 2, notes: 3 });
    let gone = |kb: &partnerit_kb::Kb| {
        assert!(!dir.path().join("hosts").join(HOST_A).exists());
        for system in [SYSTEM, SYSTEM_2] {
            assert!(!dir.path().join("systems").join(system).join("hosts").join(HOST_A).exists());
        }
        assert_eq!(kb.host_holdings(HOST_A), HostHoldings::default());
        assert!(kb.facts(HOST_A).is_empty() && kb.notes_in(&a, Some(SYSTEM)).is_empty() && kb.agent_facts(HOST_A, &[SYSTEM.to_string()]).is_empty());
        assert_eq!((kb.host_holdings(HOST_B), kb.notes(&s).len(), system_doc.is_file()), (other, 1, true), "the other host and the system stay");
        assert_eq!(kb.last_change(), last, "no change is made up, also by opening again");
    };
    gone(&kb);
    let changes = kb.changes_since(0).unwrap();
    assert!(changes.iter().enumerate().all(|(i, c)| c.seq == i as u64 + 1), "no gaps");
    let purged = changes.iter().filter(|c| matches!(&c.event, ChangeEvent::HostPurged { document_id } if *document_id == format!("host:{HOST_A}"))).count();
    assert!(purged > facts);
    let text = std::fs::read_to_string(dir.path().join("changes.jsonl")).unwrap();
    assert!(!text.contains("nginx terminates TLS") && !text.contains("rack 4") && !text.contains("Postfix"));
    assert!(text.contains("one proxy") && text.contains("The database listens here"));

    // Again nothing; a reopen reads the same; numbering goes on.
    assert_eq!(kb.delete_host(HOST_A).unwrap(), HostHoldings::default());
    drop(kb);
    let kb = open(dir.path(), &clock);
    gone(&kb);
    kb.add_note(&b, None, &note("Another note.")).unwrap();
    assert_eq!(kb.last_change(), last + 1);
    assert!(kb.delete_host("../../etc").is_err());
}
