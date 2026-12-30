//! Taking back what an agent recorded by mistake (job-7frg): a retracted fact or note is gone from everything a reader sees and
//! from every count, its history stays, and nothing that is older brings it back: not a reopen, not an import in either order,
//! not the merge of two records. What a person or a collector recorded is not touched. All values are fake.

mod common;

use common::*;
use partnerit_kb::{
    AgentFact, AgentFactInput, Catalog, ChangeEvent, Error, HostInfo, ImportSet, ImportedAgentFact, ImportedNote, Kb, NoteDocument, NoteInput, NoteKind, PersonFactInput, PersonNoteInput, Platform, Scope, Subject, SystemInfo,
    Target, Value, UNASSIGNED_SYSTEM_ID,
};

const WRONG: &str = "access.web[https-443].url";
const BY: &str = "claude:conv-later";
const WHY: &str = "the page is another host's";

fn record(kb: &Kb, host: &str, system: Option<&str>, key: &str, value: &str) -> AgentFact {
    let input = AgentFactInput {
        subject: Subject::Network,
        name: None,
        key: Some(key.into()),
        value: value.into(),
        basis: "read in the configuration".into(),
        protocol: "ssh".into(),
        session: Some("ai-web-example".into()),
        author: "claude:conv-example".into(),
    };
    kb.add_agent_fact(host, system, &input).unwrap().fact
}

fn take_back(kb: &Kb, host: &str, ids: &[&AgentFact]) -> usize {
    kb.retract_agent_facts(host, &ids.iter().map(|f| f.id.clone()).collect::<Vec<_>>(), BY, WHY).unwrap().len()
}

fn cat() -> Catalog {
    Catalog {
        systems: vec![SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: None, areas: vec![] }],
        hosts: [HOST_A, HOST_B].map(|h| HostInfo { id: h.into(), name: Some("web-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() }).to_vec(),
    }
}

fn sent(id: u32, key: &str, value: &str, at: &str, retracted: bool) -> ImportedAgentFact {
    ImportedAgentFact {
        id: format!("00000000-0000-4000-8000-{id:012}"),
        key: key.into(),
        value: Value::text(value),
        subject: Some("network".into()),
        basis: if retracted { String::new() } else { "read elsewhere".into() },
        protocol: "ssh".into(),
        session: None,
        author: "codex:conv-elsewhere".into(),
        recorded_at: at.into(),
        placement: false,
        device: Some("device-example".into()),
        remote_host: None,
        own: false,
        retracted,
    }
}

fn import(kb: &Kb, facts: Vec<ImportedAgentFact>) -> partnerit_kb::ImportReport {
    kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), agent_facts: facts, ..ImportSet::default() }).unwrap()
}

/// The keys of the agents' facts of host A, which every reader must agree on.
fn keys(kb: &Kb) -> Vec<String> {
    let k: Vec<String> = kb.agent_facts(HOST_A, &[SYSTEM.into()]).into_iter().map(|f| f.key).collect();
    let seen: Vec<String> = kb.facts_seen(&cat(), HOST_A).1.into_iter().map(|f| f.key).collect();
    assert_eq!(k, seen);
    k
}

#[test]
fn a_retracted_fact_is_gone_from_every_reader_and_its_history_stays() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let url = record(&kb, HOST_A, None, WRONG, "https://wrong.example.test/");
    let label = record(&kb, HOST_A, None, "access.web[https-443].label", "wrong panel");
    let role = record(&kb, HOST_A, Some(SYSTEM), "role", "wrongly placed");
    assert_eq!(kb.host_holdings(HOST_A).facts, 3);
    let seq = kb.last_change();
    let file = dir.path().join("hosts").join(HOST_A).join("agent-facts.jsonl");
    let before = std::fs::read_to_string(&file).unwrap();

    // The clock has not moved since the facts were written: the retraction is the later statement all the same.
    assert_eq!(take_back(&kb, HOST_A, &[&url, &label, &role]), 3);
    let check = |kb: &Kb| {
        assert!(keys(kb).is_empty() && kb.access_entries(HOST_A, &[SYSTEM.into()], true).is_empty());
        assert_eq!(kb.host_holdings(HOST_A).facts, 0);
        assert!(kb.facts_in_system(&cat(), HOST_A, SYSTEM).unwrap().1.is_empty());
        assert_eq!(kb.search("wrong", &Scope::All, &cat(), 10).1, 0);
        assert_eq!(kb.search(WHY, &Scope::Host(HOST_A.into()), &cat(), 10).0.iter().filter(|h| h.key.is_some()).count(), 0);
        for t in [Target::host(HOST_A).unwrap(), Target::system(SYSTEM).unwrap()] {
            let text = format!("{}{}", kb.render(&t, &cat()).unwrap(), kb.system_digest(&t, &cat(), 10_000).unwrap());
            assert!(!text.contains("https-443") && !text.contains("wrong") && !text.contains(WHY), "{text}");
        }
    };
    check(&kb);
    // Nothing was rewritten: the old lines are the beginning of the file.
    let after = std::fs::read_to_string(&file).unwrap();
    assert!(after.starts_with(&before) && after.lines().count() == 4, "{after}");
    assert!(!before.contains("retracted"), "an ordinary fact is written as before");

    let changes = kb.changes_since(seq).unwrap();
    assert_eq!(changes.iter().map(|c| (c.kind(), c.system_id.as_str())).collect::<Vec<_>>(), [("agent_fact_added", UNASSIGNED_SYSTEM_ID), ("agent_fact_added", UNASSIGNED_SYSTEM_ID), ("agent_fact_added", SYSTEM)]);
    let ChangeEvent::AgentFactAdded { fact, .. } = changes.iter().map(|c| &c.event).find(|e| matches!(e, ChangeEvent::AgentFactAdded { fact, .. } if fact.key == WRONG)).unwrap() else { unreachable!() };
    assert!(fact.retracted && fact.value == Value::text("") && fact.supersedes.as_deref() == Some(url.id.as_str()) && fact.author == BY && fact.basis == WHY && fact.recorded_at > url.recorded_at, "{fact:?}");

    kb.compact_history().unwrap();
    drop(kb);
    let kb = open(dir.path(), &clock);
    check(&kb);
    // The key comes back with a new statement, also when the clock still has not moved, and stays after a reopen.
    let again = record(&kb, HOST_A, None, WRONG, "https://wrong.example.test/");
    assert!(again.recorded_at > fact.recorded_at && again.supersedes.as_deref() == Some(fact.id.as_str()), "{again:?}");
    drop(kb);
    assert_eq!(keys(&open(dir.path(), &clock)), [WRONG]);
}

#[test]
fn of_a_mixed_entry_only_the_agents_fields_go_and_a_persons_fact_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    let agents = record(&kb, HOST_A, None, WRONG, "https://wrong.example.test/");
    let person = PersonFactInput { key: "access.web[https-443].label".into(), value: Value::text("Panel"), basis: "entered in the Systems view".into(), label: "alice.example".into() };
    let person = kb.add_person_fact(HOST_A, &person).unwrap().fact;
    let seq = kb.last_change();
    let both = [agents.id.clone(), person.id.clone()];
    assert!(matches!(kb.retract_agent_facts(HOST_A, &both, BY, WHY), Err(Error::NotAnAgents(k)) if k == person.key));
    assert_eq!((kb.last_change(), keys(&kb).len()), (seq, 2), "refused as a whole");
    assert_eq!(take_back(&kb, HOST_A, &[&agents]), 1);
    let entries = kb.access_entries(HOST_A, &[], false);
    assert_eq!((entries.len(), entries[0].url.clone(), entries[0].label.as_deref()), (1, None, Some("Panel")));
    // An id of another host, or one that is taken back already, changes nothing.
    assert_eq!((take_back(&kb, HOST_B, &[&agents]), take_back(&kb, HOST_A, &[&agents])), (0, 0));
    // The reason is checked like every other text, and only an agent retracts.
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let role = record(&kb, HOST_A, None, "role", "web");
    for (by, why) in [(BY, token.as_str()), (BY, ""), (BY, "two\nlines"), ("user:alice.example", WHY)] {
        assert!(kb.retract_agent_facts(HOST_A, std::slice::from_ref(&role.id), by, why).is_err(), "{why}");
    }
    assert!(keys(&kb).contains(&"role".to_string()));
}

#[test]
fn an_import_does_not_revive_a_retracted_fact_and_takes_a_newer_retraction_over() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // Another core's fact, taken back here; its core's clock is ahead.
    import(&kb, vec![sent(1, WRONG, "https://wrong.example.test/", "2026-12-30T10:05:00Z", false)]);
    let theirs = kb.agent_facts(HOST_A, &[]).remove(0);
    assert_eq!(take_back(&kb, HOST_A, &[&theirs]), 1);
    let r = import(&kb, vec![sent(1, WRONG, "https://wrong.example.test/", "2026-12-30T10:05:00Z", false), sent(2, WRONG, "https://older.example.test/", "2026-12-30T10:04:00Z", false)]);
    assert_eq!((r.agent_facts_known, r.agent_facts_older, r.agent_facts_added), (1, 1, 0), "{r:?}");
    assert!(r.is_empty() && keys(&kb).is_empty());

    // Fact first, retraction later; and the retraction first, then the older value; and both in one download, in any order.
    record(&kb, HOST_A, None, "role", "wrong role");
    let r = import(&kb, vec![sent(3, "role", "", "2026-12-30T11:00:00Z", true)]);
    assert_eq!((r.agent_facts_retracted, r.agent_facts_added, r.is_empty()), (1, 0, false), "{r:?}");
    let r = import(&kb, vec![sent(4, "os", "", "2026-12-30T11:00:00Z", true)]);
    assert_eq!(r.agent_facts_retracted, 1, "remembered, though there was nothing to take away");
    import(&kb, vec![sent(6, "service[a]", "", "2026-12-30T11:00:00Z", true), sent(5, "service[a]", "wrong", "2026-12-30T10:00:00Z", false)]);
    drop(kb);
    let kb = open(dir.path(), &clock);
    let r = import(&kb, vec![sent(7, "os", "wrong", "2026-12-30T10:59:00Z", false), sent(3, "role", "", "2026-12-30T11:00:00Z", true)]);
    assert_eq!((r.agent_facts_older, r.agent_facts_known), (1, 1), "{r:?}");
    assert!(keys(&kb).is_empty(), "{:?}", keys(&kb));

    // A retraction that is older than what was recorded here takes nothing away; a newer value brings a key back.
    clock.set("2026-12-30T12:00:00Z");
    record(&kb, HOST_A, None, "service[b]", "kept");
    let r = import(&kb, vec![sent(8, "service[b]", "", "2026-12-30T11:00:00Z", true), sent(9, "os", "Example OS 9", "2026-12-30T11:30:00Z", false)]);
    assert_eq!((r.agent_facts_older, r.agent_facts_added), (1, 1), "{r:?}");
    assert_eq!(keys(&kb), ["os", "service[b]"]);

    // A person's fact is not another core's to take back.
    let person = PersonFactInput { key: "access.ssh[22].label".into(), value: Value::text("Main"), basis: "entered in the Systems view".into(), label: "alice.example".into() };
    kb.add_person_fact(HOST_A, &person).unwrap();
    let mut forged = sent(10, "access.ssh[22].label", "", "2026-12-30T13:00:00Z", true);
    forged.author = "user:alice.example".into();
    assert_eq!(import(&kb, vec![forged, sent(11, "access.ssh[22].label", "", "2026-12-30T13:00:00Z", true)]).agent_facts_rejected.len(), 1);
    assert_eq!(kb.access_entries(HOST_A, &[], false)[0].label.as_deref(), Some("Main"));
}

#[test]
fn a_merge_keeps_the_newer_retraction_of_either_record() {
    for kept_retracts in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = open(dir.path(), &clock);
        let (a, b) = (record(&kb, HOST_A, None, WRONG, "https://wrong.example.test/"), record(&kb, HOST_B, None, WRONG, "https://wrong.example.test/"));
        // A key only the absorbed record knew and took back, and one whose value is newer than the other's retraction.
        let only = record(&kb, HOST_B, None, "role", "wrong");
        let newer = record(&kb, HOST_A, None, "os", "Example OS 8");
        clock.set("2026-12-30T11:00:00Z");
        take_back(&kb, if kept_retracts { HOST_A } else { HOST_B }, &[if kept_retracts { &a } else { &b }]);
        take_back(&kb, HOST_B, &[&only]);
        take_back(&kb, HOST_A, &[&newer]);
        clock.set("2026-12-30T12:00:00Z");
        record(&kb, HOST_B, None, "os", "Example OS 9");
        let moved = kb.merge_host(HOST_A, HOST_B).unwrap();
        assert_eq!(moved.agent_facts, 1, "only the live fact counts as carried over");
        assert_eq!(keys(&kb), ["os"], "kept_retracts {kept_retracts}");
        drop(kb);
        let kb = open(dir.path(), &clock);
        assert_eq!(keys(&kb), ["os"], "kept_retracts {kept_retracts}, reopened");
        assert_eq!(import(&kb, vec![sent(1, "role", "wrong", "2026-12-30T10:30:00Z", false)]).agent_facts_older, 1, "the carried retraction holds");
        assert!(kb.agent_facts(HOST_B, &[]).is_empty() && !kb.hosts().contains(&HOST_B.to_string()));
    }
}

#[test]
fn an_agents_note_is_taken_back_and_a_persons_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let host = Target::host(HOST_A).unwrap();
    let input = NoteInput { kind: NoteKind::Conclusion, text: "The shop runs on Example DB.".into(), basis: "a guess".into(), author: "claude:conv-example".into(), refs: vec![] };
    let note = kb.add_note(&host, Some(SYSTEM), &input).unwrap();
    let person = kb.add_person_note(&host, Some(SYSTEM), &PersonNoteInput { kind: NoteKind::Observation, text: "Backups run at night.".into(), basis: None, refs: vec![], label: "alice.example".into() }).unwrap();
    // The id by which it is named is in the document, the digest and the search.
    assert!(kb.render(&host, &cat()).unwrap().contains(&note.id) && kb.system_digest(&host, &cat(), 10_000).unwrap().contains(&note.id));
    assert_eq!(kb.search("Example DB", &Scope::All, &cat(), 10).0[0].note_id.as_deref(), Some(note.id.as_str()));

    assert!(matches!(kb.retract_note(&person.id, BY, WHY), Err(Error::NotAnAgents(_))));
    let seq = kb.last_change();
    assert_eq!(kb.retract_note(&note.id, BY, WHY).unwrap(), note);
    assert!(matches!(kb.retract_note(&note.id, BY, WHY), Err(Error::UnknownNote(_))));
    let changes = kb.changes_since(seq).unwrap();
    assert_eq!((changes.len(), changes[0].kind(), changes[0].system_id.as_str()), (1, "note_deleted", SYSTEM));
    assert!(matches!(&changes[0].event, ChangeEvent::NoteDeleted { note, .. } if note.text.is_empty() && note.author == "claude:conv-example" && note.deleted_by.as_deref() == Some(BY) && note.deleted_why.as_deref() == Some(WHY)));

    // The same note from the server (the retraction has not reached it, or it is another person's there) does not come back:
    // not after a reopen, and not on the record the host is merged into.
    let back = ImportedNote {
        id: note.id.clone(), document: NoteDocument::Host, kind: note.kind, text: note.text.clone(), basis: note.basis.clone(), author: note.author.clone(), created_at: note.created_at.clone(), refs: vec![], revision: 0, edited_at: None,
        deleted_at: None, device: None, account: None, own: false,
    };
    let set = ImportSet { from: "server".into(), notes: vec![back.clone()], ..ImportSet::default() };
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.import(HOST_A, SYSTEM, &set).unwrap().notes_known, 1);
    kb.merge_host(HOST_B, HOST_A).unwrap();
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.import(HOST_B, SYSTEM, &set).unwrap().notes_known, 1);
    let left = kb.host_notes(HOST_B, &[SYSTEM.into()]);
    assert_eq!(left.iter().map(|n| n.text.as_str()).collect::<Vec<_>>(), ["Backups run at night."]);

    // On another core that holds the note, the deletion from the server takes it away.
    let other = tempfile::tempdir().unwrap();
    let kb = open(other.path(), &clock);
    assert_eq!(kb.import(HOST_A, SYSTEM, &set).unwrap().notes_added, 1);
    let gone = ImportedNote { text: String::new(), basis: String::new(), deleted_at: Some("2026-12-30T11:00:00Z".into()), ..back };
    assert_eq!(kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), notes: vec![gone], ..ImportSet::default() }).unwrap().notes_updated, 1);
    assert!(kb.host_notes(HOST_A, &[SYSTEM.into()]).is_empty());
}

#[test]
fn deleting_a_host_or_a_system_forgets_the_retractions_too() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-30T09:00:00Z");
    let own = record(&kb, HOST_A, None, "role", "wrong");
    let placed = record(&kb, HOST_B, Some(SYSTEM), "role", "wrong");
    take_back(&kb, HOST_A, &[&own]);
    take_back(&kb, HOST_B, &[&placed]);
    kb.delete_host(HOST_A).unwrap();
    kb.delete_system(SYSTEM).unwrap();
    // An older value is a new one for a record that starts from nothing.
    assert_eq!(import(&kb, vec![sent(1, "role", "web", "2026-12-30T09:00:00Z", false)]).agent_facts_added, 1);
    let r = kb.import(HOST_B, SYSTEM, &ImportSet { from: "server".into(), agent_facts: vec![ImportedAgentFact { placement: true, ..sent(2, "role", "web", "2026-12-30T09:00:00Z", false) }], ..ImportSet::default() }).unwrap();
    assert_eq!(r.agent_facts_added, 1);
}
