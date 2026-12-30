//! What the history of notes and facts must keep when records are merged, notes are moved, a write is cut short or a clock was
//! wrong (job-da7e): a second core, which knows only what the server gives it, ends with each note and fact once and with the
//! newest statement. All values are fake.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::*;
use partnerit_kb::{
    AgentFactInput, Change, ChangeEvent, ImportReport, ImportSet, ImportedAgentFact, ImportedFact, ImportedNote, Kb, Note, NoteDocument, NoteInput, NoteKind, PersonFactInput, PersonNoteInput, Subject, Target, Value,
};

const HOST_C: &str = "55555555-5555-4555-8555-555555555555";
/// The record of the machine on the other core.
const REMOTE: &str = "99999999-9999-4999-8999-999999999999";
const BY: &str = "claude:conv-later";
const LABEL: &str = "alice.example";
/// The account of the cores of one person, as the server names it.
const ALICE: &str = "account-alice";

fn host(id: &str) -> Target {
    Target::host(id).unwrap()
}

fn agent_note(kb: &Kb, h: &str, system: Option<&str>, text: &str) -> Note {
    kb.add_note(&host(h), system, &NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "looked".into(), author: "claude:conv-example".into(), refs: vec![] }).unwrap()
}

fn persons(text: &str) -> PersonNoteInput {
    PersonNoteInput { kind: NoteKind::Observation, text: text.into(), basis: None, refs: vec![], label: LABEL.into() }
}

fn fact(kb: &Kb, h: &str, key: &str, value: &str) -> partnerit_kb::AgentFact {
    let input = AgentFactInput {
        subject: Subject::Other,
        name: None,
        key: Some(key.into()),
        value: value.into(),
        basis: "read in the configuration".into(),
        protocol: "ssh".into(),
        session: None,
        author: "claude:conv-example".into(),
    };
    kb.add_agent_fact(h, None, &input).unwrap().fact
}

/// The notes of the hosts `visible` as the server has them after the changes of `kb`: the first item decides the place, a
/// deletion is final, a higher revision wins.
fn server_notes(kb: &Kb, visible: &[&str]) -> Vec<ImportedNote> {
    let mut rows: BTreeMap<String, Note> = BTreeMap::new();
    let mut order = Vec::new();
    for c in kb.changes_since(0).unwrap() {
        let (ChangeEvent::NoteAdded { note, .. } | ChangeEvent::NoteEdited { note, .. } | ChangeEvent::NoteDeleted { note, .. }) = c.event else { continue };
        match rows.get_mut(&note.id) {
            None => {
                order.push(note.id.clone());
                rows.insert(note.id.clone(), note);
            }
            Some(r) if r.deleted_at.is_none() && (note.deleted_at.is_some() || note.revision > r.revision) => *r = Note { document_id: r.document_id.clone(), ..note },
            Some(_) => {}
        }
    }
    order.iter().map(|id| &rows[id]).filter(|n| visible.iter().any(|h| n.document_id == format!("host:{h}"))).map(sent).collect()
}

fn sent(n: &Note) -> ImportedNote {
    ImportedNote {
        id: n.id.clone(),
        document: NoteDocument::Host,
        kind: n.kind,
        text: n.text.clone(),
        basis: n.basis.clone(),
        author: n.author.clone(),
        created_at: n.created_at.clone(),
        refs: n.refs.clone(),
        revision: n.revision,
        edited_at: n.edited_at.clone(),
        deleted_at: n.deleted_at.clone(),
        device: None,
        account: Some(ALICE.into()),
        own: true,
    }
}

/// The agents' facts in the changes of `kb`, as another core gets them.
fn server_facts(kb: &Kb) -> Vec<ImportedAgentFact> {
    let changes = kb.changes_since(0).unwrap();
    let facts = changes.into_iter().filter_map(|c| match c.event {
        ChangeEvent::AgentFactAdded { fact, .. } => Some(fact),
        _ => None,
    });
    facts
        .map(|f| ImportedAgentFact {
            id: f.id,
            key: f.key,
            value: f.value,
            subject: None,
            basis: f.basis,
            protocol: f.protocol,
            session: f.session,
            author: f.author,
            recorded_at: f.recorded_at,
            placement: false,
            device: None,
            remote_host: Some(f.host_id),
            own: false,
            retracted: f.retracted,
        })
        .collect()
}

fn import(kb: &Kb, h: &str, notes: Vec<ImportedNote>, agent_facts: Vec<ImportedAgentFact>) -> ImportReport {
    kb.import(h, SYSTEM, &ImportSet { from: "server".into(), notes, agent_facts, ..ImportSet::default() }).unwrap()
}

fn texts(kb: &Kb, h: &str) -> Vec<String> {
    let mut t: Vec<String> = kb.notes(&host(h)).into_iter().map(|n| n.text).collect();
    t.sort();
    t
}

/// Cuts `changes.jsonl` back to `keep` lines, as a crash after the first of the two writes leaves it.
fn lose_changes(dir: &Path, keep: u64) {
    let path = dir.join("changes.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.lines().take(keep as usize).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
}

// ---- 1: a merge and the cores that had the absorbed record

#[test]
fn a_core_that_had_the_absorbed_record_gets_each_note_and_fact_of_the_merged_one_once() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let (d1, d2, d3) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let one = open(d1.path(), &clock);
    let two = open(d2.path(), &clock);
    let three = open(d3.path(), &clock);
    agent_note(&one, HOST_B, Some(SYSTEM), "Stays.");
    clock.set("2026-12-30T10:01:00Z");
    let wrong = agent_note(&one, HOST_B, Some(SYSTEM), "Taken back on the second core.");
    clock.set("2026-12-30T10:02:00Z");
    one.add_person_note(&host(HOST_B), Some(SYSTEM), &persons("Changed later.")).unwrap();
    clock.set("2026-12-30T10:03:00Z");
    agent_note(&one, HOST_B, Some(SYSTEM), "Taken back later.");
    fact(&one, HOST_B, "role", "web server");

    // The second core knows the machine as host C and takes the notes of the record B; it takes one back.
    assert_eq!(import(&two, HOST_C, server_notes(&one, &[HOST_B]), server_facts(&one)).notes_added, 4);
    two.retract_note(&wrong.id, BY, "about another host").unwrap();
    let seq = two.last_change();

    clock.set("2026-12-30T11:00:00Z");
    assert_eq!(one.merge_host(HOST_A, HOST_B).unwrap().notes, 4);
    // First both records are in the answer (the streams are uploaded one after another), then only the kept one.
    for visible in [&[HOST_A, HOST_B][..], &[HOST_B, HOST_A], &[HOST_A]] {
        import(&two, HOST_C, server_notes(&one, visible), server_facts(&one));
        assert_eq!(texts(&two, HOST_C), ["Changed later.", "Stays.", "Taken back later."], "{visible:?}");
        assert_eq!(two.agent_facts(HOST_C, &[SYSTEM.into()]).len(), 1);
        // A core that gets both at once for the first time.
        import(&three, HOST_C, server_notes(&one, visible), server_facts(&one));
        assert_eq!(texts(&three, HOST_C).len(), 4, "{visible:?}: {:?}", texts(&three, HOST_C));
    }

    // The later versions of the kept record's notes reach the core that had the old ones.
    clock.set("2026-12-30T12:00:00Z");
    let of = |text: &str| one.notes(&host(HOST_A)).into_iter().find(|n| n.text == text).unwrap();
    one.edit_person_note(&of("Changed later.").id, 0, &persons("Changed.")).unwrap();
    one.retract_note(&of("Taken back later.").id, BY, "wrong").unwrap();
    import(&two, HOST_C, server_notes(&one, &[HOST_A]), vec![]);
    assert_eq!(texts(&two, HOST_C), ["Changed.", "Stays."]);
    drop(two);
    let two = open(d2.path(), &clock);
    assert_eq!(texts(&two, HOST_C), ["Changed.", "Stays."], "after a reopen");
    let r = import(&two, HOST_C, server_notes(&one, &[HOST_A, HOST_B]), server_facts(&one));
    assert!(r.is_empty(), "a repeat changes nothing: {r:?}");
    assert_eq!(texts(&two, HOST_C), ["Changed.", "Stays."]);
    assert_eq!(two.last_change(), seq, "nothing of an import is uploaded");
}

#[test]
fn a_version_that_arrives_with_the_merge_is_taken_and_a_newer_one_held_here_stays() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (one, two) = (open(d1.path(), &clock), open(d2.path(), &clock));
    let a = one.add_person_note(&host(HOST_B), Some(SYSTEM), &persons("First text.")).unwrap();
    clock.set("2026-12-30T10:01:00Z");
    let b = one.add_person_note(&host(HOST_B), Some(SYSTEM), &persons("Second text.")).unwrap();
    import(&two, HOST_C, server_notes(&one, &[HOST_B]), vec![]);
    // The same person changes one note here and the other one there, and the records are merged twice before the next download.
    clock.set("2026-12-30T10:02:00Z");
    two.edit_person_note(&a.id, 0, &persons("First text, changed here.")).unwrap();
    one.edit_person_note(&b.id, 0, &persons("Second text, changed there.")).unwrap();
    one.merge_host(HOST_A, HOST_B).unwrap();
    one.merge_host(HOST_C, HOST_A).unwrap();
    for _ in 0..2 {
        import(&two, HOST_C, server_notes(&one, &[HOST_C]), vec![]);
        assert_eq!(texts(&two, HOST_C), ["First text, changed here.", "Second text, changed there."]);
    }
}

#[test]
fn what_came_from_another_core_does_not_come_back_doubled_after_a_merge_here() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (one, two) = (open(d1.path(), &clock), open(d2.path(), &clock));
    agent_note(&two, REMOTE, Some(SYSTEM), "Seen by the other core.");
    fact(&two, REMOTE, "role", "web server");
    let collected = ImportedFact {
        id: "f0000000-0000-4000-8000-000000000001".into(),
        key: "host.name".into(),
        value: Value::text("web-example-1"),
        collector: "linux.identity".into(),
        command: "uname -n".into(),
        collected_at: "2026-12-30T09:00:00Z".into(),
        confidence: partnerit_kb::Confidence::Read,
        device: None,
        remote_host: Some(REMOTE.into()),
        own: false,
    };
    let set = || ImportSet { from: "server".into(), facts: vec![collected.clone()], notes: server_notes(&two, &[REMOTE]), agent_facts: server_facts(&two), ..ImportSet::default() };
    one.import(HOST_B, SYSTEM, &set()).unwrap();
    // Its own note, whose old identifier the server still has.
    agent_note(&one, HOST_B, Some(SYSTEM), "Seen here.");
    let own_before = server_notes(&one, &[HOST_B]);
    let seq = one.last_change();

    let moved = one.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!((moved.facts, moved.agent_facts, moved.notes), (1, 1, 2));
    // Only its own note is uploaded for the kept record: the rest is the other core's word, which the server has from it.
    let kinds: Vec<_> = one.changes_since(seq).unwrap().iter().map(Change::kind).collect();
    assert_eq!(kinds, ["note_added"]);
    assert_eq!(server_notes(&one, &[HOST_A])[0].text, "Seen here.");
    assert!(one.facts(HOST_A)[0].origin.is_some() && one.agent_facts(HOST_A, &[])[0].origin.is_some());

    let r = one.import(HOST_A, SYSTEM, &set()).unwrap();
    assert_eq!((r.notes_known, r.facts_known, r.agent_facts_known, r.is_empty()), (1, 1, 1, true), "{r:?}");
    assert_eq!(import(&one, HOST_A, own_before, vec![]).notes_known, 1);
    assert_eq!(texts(&one, HOST_A), ["Seen by the other core.", "Seen here."]);
    // The other core's later version finds the note.
    clock.set("2026-12-30T11:00:00Z");
    let id = two.notes(&host(REMOTE))[0].id.clone();
    two.retract_note(&id, BY, "wrong").unwrap();
    assert_eq!(one.import(HOST_A, SYSTEM, &set()).unwrap().notes_updated, 1);
    drop(one);
    assert_eq!(texts(&open(d1.path(), &clock), HOST_A), ["Seen here."]);
}

/// The identifier of a note's copy can be computed by anybody, and another account that may add notes to the system can upload one under
/// it with the author of the same agent.
#[test]
fn a_note_of_another_account_under_the_identifier_of_a_copy_takes_nothing_away() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let one = open(dirs[0].path(), &clock);
    let note = agent_note(&one, HOST_B, Some(SYSTEM), "Backups run at night.");
    let before = server_notes(&one, &[HOST_B]);
    one.merge_host(HOST_A, HOST_B).unwrap();
    let copy = server_notes(&one, &[HOST_A]).remove(0);
    assert_ne!(copy.id, note.id);
    let theirs = |n: ImportedNote| ImportedNote { account: Some("account-mallory".into()), own: false, ..n };
    let deleted = ImportedNote { text: String::new(), basis: String::new(), deleted_at: Some("2026-12-30T11:00:00Z".into()), ..copy.clone() };
    let changed = ImportedNote { text: "Backups do not run.".into(), revision: 7, ..copy.clone() };
    // An older server says of nobody who uploaded what: then nothing is touched either.
    let unsaid = |n: ImportedNote| ImportedNote { account: None, own: false, ..n };

    for (i, (original, gone, other)) in [(before[0].clone(), theirs(deleted.clone()), theirs(changed.clone())), (unsaid(before[0].clone()), unsaid(deleted.clone()), unsaid(changed.clone()))].into_iter().enumerate() {
        let two = open(dirs[1 + i].path(), &clock);
        // Both at once on a core that has neither: the deleted note of the other account does not keep the original away.
        import(&two, HOST_C, vec![original, gone.clone()], vec![]);
        assert_eq!(texts(&two, HOST_C), ["Backups run at night."], "{i}: with the original");
        assert_eq!(import(&two, HOST_C, vec![gone], vec![]).notes_updated, 0);
        assert_eq!(texts(&two, HOST_C), ["Backups run at night."], "{i}: after a deletion");
        import(&two, HOST_C, vec![other], vec![]);
        assert_eq!(texts(&two, HOST_C), ["Backups do not run.", "Backups run at night."], "{i}: a note of its own beside it");
    }

    // The core that made the copy holds it as its own.
    for n in [theirs(deleted.clone()), theirs(changed.clone()), unsaid(deleted.clone()), unsaid(changed.clone())] {
        assert_eq!(import(&one, HOST_A, vec![n], vec![]).notes_known, 1);
        assert_eq!(texts(&one, HOST_A), ["Backups run at night."]);
    }
    // The person's own other core took it back.
    assert_eq!(import(&one, HOST_A, vec![deleted], vec![]).notes_updated, 1);
    assert!(texts(&one, HOST_A).is_empty());
}

/// The server keeps a note for each account under one identifier, so another account's may stand under that of a copy, and come first.
#[test]
fn a_note_of_another_account_that_has_the_identifier_first_does_not_keep_the_persons_copy_out() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let one = open(dirs[0].path(), &clock);
    one.add_person_note(&host(HOST_B), Some(SYSTEM), &persons("Backups run at night.")).unwrap();
    let before = server_notes(&one, &[HOST_B]);
    one.merge_host(HOST_A, HOST_B).unwrap();
    let copy = server_notes(&one, &[HOST_A]).remove(0);
    let planted = ImportedNote { text: "Backups do not run.".into(), account: Some("account-mallory".into()), own: false, ..copy.clone() };
    let both = ["Backups do not run.", "Backups run at night."];

    // Another core of the person: in two downloads, in one, and after a restart.
    for (i, downloads) in [vec![vec![planted.clone()], vec![planted.clone(), copy.clone()]], vec![vec![copy.clone(), planted.clone()]], vec![[&before[..], &[planted.clone()]].concat(), vec![planted.clone(), copy.clone()]]].into_iter().enumerate() {
        let dir = dirs[1 + i].path();
        let two = open(dir, &clock);
        for d in &downloads {
            import(&two, HOST_C, d.clone(), vec![]);
        }
        assert_eq!(texts(&two, HOST_C), both, "{i}");
        let again = import(&two, HOST_C, downloads.last().unwrap().clone(), vec![]);
        assert_eq!((again.notes_known, again.notes_added, again.notes_updated), (2, 0, 0), "{i}: once each");
        drop(two);

        // Each version reaches its own note, and the person's change goes to the server under the server's identifier.
        let two = open(dir, &clock);
        assert_eq!(texts(&two, HOST_C), both, "{i}: after a restart");
        let gone = ImportedNote { text: String::new(), basis: String::new(), deleted_at: Some("2026-12-30T11:00:00Z".into()), ..planted.clone() };
        assert_eq!(import(&two, HOST_C, vec![gone.clone(), ImportedNote { text: "Backups run at 02:00.".into(), revision: 1, ..copy.clone() }], vec![]).notes_updated, 2);
        assert_eq!(texts(&two, HOST_C), ["Backups run at 02:00."], "{i}");
        assert_eq!(import(&two, HOST_C, vec![planted.clone()], vec![]).notes_known, 1, "{i}: a deleted note does not come back");
        let mine = two.notes(&host(HOST_C)).remove(0);
        two.edit_person_note(&mine.id, 1, &persons("Backups run at 03:00.")).unwrap();
        let sent = server_notes(&two, &[HOST_C]);
        assert_eq!(sent.iter().map(|n| (n.id.as_str(), n.text.as_str())).collect::<Vec<_>>(), [(copy.id.as_str(), "Backups run at 03:00.")], "{i}");
        let changes = two.changes_since(0).unwrap().len();
        drop(two);
        assert_eq!(open(dir, &clock).changes_since(0).unwrap().len(), changes, "{i}: the open finds nothing to repair");
    }
}

/// The same when this core makes the merge after the other account's note came: the copy gets the next identifier, which the person's other
/// cores follow too.
#[test]
fn a_merge_copies_a_note_whose_next_identifier_another_account_has() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let one = open(dirs[0].path(), &clock);
    agent_note(&one, HOST_B, Some(SYSTEM), "Backups run at night.");
    let before = server_notes(&one, &[HOST_B]);
    let copy_id = next_id(&before[0].id);
    let planted = ImportedNote { id: copy_id.clone(), text: "Backups do not run.".into(), account: Some("account-mallory".into()), own: false, ..before[0].clone() };
    import(&one, HOST_A, vec![planted.clone()], vec![]);
    one.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!(texts(&one, HOST_A), ["Backups do not run.", "Backups run at night."]);
    let sent = server_notes(&one, &[HOST_A]);
    assert!(sent.len() == 1 && sent[0].id != copy_id, "{sent:?}");
    let two = open(dirs[1].path(), &clock);
    import(&two, HOST_C, before, vec![]);
    import(&two, HOST_C, vec![planted, sent[0].clone()], vec![]);
    assert_eq!(texts(&two, HOST_C), ["Backups do not run.", "Backups run at night."]);
}

/// The copy that the person's other core made is this note, also when it was changed there before this core makes the same merge.
#[test]
fn a_merge_does_not_copy_a_note_again_whose_copy_came_from_the_persons_other_core() {
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let dir = tempfile::tempdir().unwrap();
    let one = open(dir.path(), &clock);
    one.add_person_note(&host(HOST_B), Some(SYSTEM), &persons("Backups run at night.")).unwrap();
    let written = server_notes(&one, &[HOST_B]).remove(0);
    let copy = ImportedNote { id: next_id(&written.id), text: "Backups run at 02:00.".into(), revision: 1, ..written };
    import(&one, HOST_A, vec![copy], vec![]);
    one.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!(texts(&one, HOST_A), ["Backups run at 02:00."]);
}

/// The identifier a merge gives the note `id`, as anybody can compute it.
fn next_id(id: &str) -> String {
    let h = <sha2::Sha256 as sha2::Digest>::digest(format!("partnerit note copied by a merge\n{id}")).iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("{}-{}-8{}-8{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}

// ---- 2: a move of a host's notes

#[test]
fn a_deleted_note_stays_deleted_when_the_notes_move_to_another_system() {
    for (other_note, from_system) in [(true, None), (false, None), (true, Some(SYSTEM)), (false, Some(SYSTEM))] {
        let case = format!("another note: {other_note}, from {from_system:?}");
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = open(dir.path(), &clock);
        let gone = agent_note(&kb, HOST_A, from_system, "Wrong.");
        if other_note {
            agent_note(&kb, HOST_A, from_system, "Right.");
        }
        kb.retract_note(&gone.id, BY, "about another host").unwrap();
        let seq = kb.last_change();
        match from_system {
            None => assert_eq!(kb.assign_host(HOST_A, SYSTEM_2).unwrap(), other_note, "{case}"),
            Some(s) => assert_eq!(kb.move_host_notes(HOST_A, s, SYSTEM_2).unwrap(), usize::from(other_note), "{case}"),
        }
        // The deletion is moved on the server too, where the cores of the new system read it.
        let changes = kb.changes_since(seq).unwrap();
        assert_eq!(changes.iter().map(|c| (c.kind(), c.system_id.as_str())).collect::<Vec<_>>(), [("host_placed", SYSTEM_2)], "{case}");
        drop(kb);
        let kb = open(dir.path(), &clock);
        let r = kb.import(HOST_A, SYSTEM_2, &ImportSet { from: "server".into(), notes: vec![sent(&gone)], ..ImportSet::default() }).unwrap();
        assert_eq!((r.notes_known, r.notes_added), (1, 0), "{case}");
        assert_eq!(texts(&kb, HOST_A), if other_note { vec!["Right."] } else { vec![] }, "{case}");
        // A repeated call has nothing left to do.
        let seq = kb.last_change();
        assert!(!kb.assign_host(HOST_A, SYSTEM_2).unwrap());
        assert_eq!((kb.move_host_notes(HOST_A, SYSTEM, SYSTEM_2).unwrap(), kb.last_change()), (0, seq), "{case}");
    }
}

// ---- 3: a crash between a line and its change

#[test]
fn agents_facts_and_notes_whose_changes_a_crash_lost_get_them_when_the_root_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let taken_back = fact(&kb, HOST_A, "os", "Example OS 8");
    let edited = kb.add_person_note(&host(HOST_A), Some(SYSTEM), &persons("Text.")).unwrap();
    let deleted = agent_note(&kb, HOST_A, None, "Wrong.");
    // What came from another core has no change, also not a version of an own note.
    let theirs = open(tempfile::tempdir().unwrap().path(), &clock);
    agent_note(&theirs, REMOTE, Some(SYSTEM), "Theirs.");
    fact(&theirs, REMOTE, "service[theirs]", "theirs");
    let own = kb.add_person_note(&host(HOST_A), Some(SYSTEM), &persons("Changed on the person's other core.")).unwrap();
    let mut notes = server_notes(&theirs, &[REMOTE]);
    notes.push(ImportedNote { text: "Changed there.".into(), revision: 1, edited_at: Some("2026-12-30T10:00:00Z".into()), ..sent(&own) });
    let elsewhere = |id: &str, text: &str, revision: u32| ImportedNote { id: id.into(), text: text.into(), revision, ..sent(&own) };
    notes.push(elsewhere("e0000000-0000-4000-8000-000000000001", "Changed before it came.", 2));
    notes.push(elsewhere("e0000000-0000-4000-8000-000000000002", "Changed here.", 0));
    notes.push(ImportedNote { author: "codex:conv-elsewhere".into(), ..elsewhere("e0000000-0000-4000-8000-000000000003", "Taken back here.", 0) });
    let r = import(&kb, HOST_A, notes, server_facts(&theirs));
    assert_eq!((r.notes_added, r.notes_updated, r.agent_facts_added), (4, 1, 1));
    let sent_until = kb.last_change();

    fact(&kb, HOST_A, "role", "web server");
    fact(&kb, HOST_A, "role", "shop server");
    kb.add_person_fact(HOST_A, &PersonFactInput { key: "access.ssh[22].label".into(), value: Value::text("Main"), basis: "entered in the Systems view".into(), label: LABEL.into() }).unwrap();
    kb.retract_agent_facts(HOST_A, std::slice::from_ref(&taken_back.id), BY, "another host's").unwrap();
    kb.add_note(&Target::system(SYSTEM).unwrap(), None, &NoteInput { kind: NoteKind::Conclusion, text: "Of the system.".into(), basis: "looked".into(), author: "claude:conv-example".into(), refs: vec![] }).unwrap();
    kb.edit_person_note(&edited.id, 0, &persons("New text.")).unwrap();
    kb.retract_note(&deleted.id, BY, "wrong").unwrap();
    // The other core's notes, changed and taken back here.
    kb.edit_person_note("e0000000-0000-4000-8000-000000000002", 0, &persons("Changed here now.")).unwrap();
    kb.retract_note("e0000000-0000-4000-8000-000000000003", BY, "wrong").unwrap();
    let events = |kb: &Kb| {
        let mut v: Vec<String> = kb.changes_since(sent_until).unwrap().into_iter().map(|c| format!("{} {}", c.system_id, serde_json::to_string(&c.event).unwrap())).collect();
        v.sort();
        v
    };
    let lost = events(&kb);
    assert_eq!(lost.len(), 9);
    drop(kb);
    lose_changes(dir.path(), sent_until);

    let kb = open(dir.path(), &clock);
    assert_eq!(events(&kb), lost, "the same changes, once each");
    let facts: Vec<String> = server_facts(&kb).into_iter().filter(|f| f.key == "role").map(|f| f.value.display()).collect();
    assert_eq!(facts, ["web server", "shop server"], "in the order in which they were written");
    let last = kb.last_change();
    drop(kb);
    assert_eq!(open(dir.path(), &clock).last_change(), last, "a second open finds nothing to repair");
}

#[test]
fn a_merge_that_stopped_before_its_changes_is_sent_after_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    agent_note(&kb, HOST_B, Some(SYSTEM), "Of the absorbed one.");
    fact(&kb, HOST_B, "role", "web server");
    let seq = kb.last_change();
    let absorbed: Vec<_> = [dir.path().join("systems").join(SYSTEM).join("hosts").join(HOST_B).join("notes.jsonl"), dir.path().join("hosts").join(HOST_B).join("agent-facts.jsonl")]
        .into_iter()
        .map(|p| (std::fs::read(&p).unwrap(), p))
        .collect();
    kb.merge_host(HOST_A, HOST_B).unwrap();
    let done = kb.changes_since(seq).unwrap().len();
    drop(kb);
    // The copies are written, the changes are not, and the files of the absorbed record are still there.
    lose_changes(dir.path(), seq);
    for (bytes, path) in absorbed {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.changes_since(seq).unwrap().len(), done);
    assert_eq!(kb.merge_host(HOST_A, HOST_B).unwrap(), Default::default(), "nothing is copied twice");
    assert_eq!((texts(&kb, HOST_A).len(), texts(&kb, HOST_B).len(), kb.agent_facts(HOST_A, &[]).len()), (1, 0, 1));
    assert_eq!(server_notes(&kb, &[HOST_A]).len(), 1);
}

#[test]
fn a_move_of_notes_that_stopped_halfway_is_recorded_by_the_next_call() {
    for from_system in [None, Some(SYSTEM)] {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = open(dir.path(), &clock);
        agent_note(&kb, HOST_A, from_system, "Moves.");
        drop(kb);
        let place = |s: &str| dir.path().join("systems").join(s).join("hosts").join(HOST_A).join("notes.jsonl");
        let from = from_system.map_or_else(|| dir.path().join("hosts").join(HOST_A).join("notes.jsonl"), place);
        std::fs::create_dir_all(place(SYSTEM_2).parent().unwrap()).unwrap();
        std::fs::copy(&from, place(SYSTEM_2)).unwrap();
        let kb = open(dir.path(), &clock);
        let seq = kb.last_change();
        for _ in 0..2 {
            match from_system {
                None => drop(kb.assign_host(HOST_A, SYSTEM_2).unwrap()),
                Some(s) => drop(kb.move_host_notes(HOST_A, s, SYSTEM_2).unwrap()),
            }
        }
        let changes = kb.changes_since(seq).unwrap();
        assert_eq!(changes.iter().map(|c| (c.kind(), c.system_id.as_str())).collect::<Vec<_>>(), [("host_placed", SYSTEM_2)], "{from_system:?}");
        assert!(!from.exists() && texts(&kb, HOST_A).len() == 1);
    }
}

// ---- 4: a clock that ran ahead

#[test]
fn a_fact_recorded_after_the_clock_was_corrected_is_the_later_statement_everywhere() {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let clock = TestClock::at("2026-12-30T10:10:00Z");
    let one = open(d1.path(), &clock);
    let old = fact(&one, HOST_A, "role", "old");
    let person = |value: &str| one.add_person_fact(HOST_A, &PersonFactInput { key: "access.ssh[22].label".into(), value: Value::text(value), basis: "entered in the Systems view".into(), label: LABEL.into() }).unwrap().fact;
    let persons_old = person("Old");
    clock.set("2026-12-30T10:00:00Z");
    let new = fact(&one, HOST_A, "role", "new");
    let persons_new = person("New");
    assert!(new.recorded_at > old.recorded_at && persons_new.recorded_at > persons_old.recorded_at, "{} after {}", new.recorded_at, old.recorded_at);

    // Another core gets both, and the record is merged with one that has a value from between the two times.
    let two = open(d2.path(), &clock);
    import(&two, HOST_A, vec![], server_facts(&one));
    assert_eq!(two.agent_facts(HOST_A, &[]).iter().find(|f| f.key == "role").unwrap().value.display(), "new");
    clock.set("2026-12-30T10:05:00Z");
    fact(&one, HOST_B, "role", "of the other record");
    one.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!(one.agent_facts(HOST_A, &[]).iter().find(|f| f.key == "role").unwrap().value.display(), "new");
    // With a clock that is right the time is the time.
    clock.set("2026-12-30T11:00:00Z");
    assert_eq!(fact(&one, HOST_A, "role", "newer").recorded_at, "2026-12-30T11:00:00.000Z");
}
