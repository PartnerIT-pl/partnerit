//! The person's notes: versions, deletion, and the same result on two devices in every order of arrival.

mod common;
use common::*;
use partnerit_kb::{ChangeEvent, Error, ImportSet, ImportedNote, Kb, Note, NoteDocument, NoteInput, NoteKind, PersonNoteInput, Target};

const LABEL: &str = "alice.example";

fn input(text: &str) -> PersonNoteInput {
    PersonNoteInput { kind: NoteKind::Observation, text: text.into(), basis: None, refs: vec![], label: LABEL.into() }
}

fn system() -> Target {
    Target::system(SYSTEM).unwrap()
}

/// The note as the server hands it to another device.
fn sent(n: &Note) -> ImportedNote {
    ImportedNote {
        id: n.id.clone(),
        document: NoteDocument::System,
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
        account: Some("account-alice".into()),
        own: true,
    }
}

fn import(kb: &Kb, n: &Note) -> partnerit_kb::ImportReport {
    kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), notes: vec![sent(n)], ..ImportSet::default() }).unwrap()
}

/// The versions of the notes in the change list, oldest first.
fn versions(kb: &Kb) -> Vec<Note> {
    kb.changes_since(0)
        .unwrap()
        .into_iter()
        .filter_map(|c| match c.event {
            ChangeEvent::NoteAdded { note, .. } | ChangeEvent::NoteEdited { note, .. } | ChangeEvent::NoteDeleted { note, .. } => Some(note),
            _ => None,
        })
        .collect()
}

#[test]
fn a_note_keeps_its_current_version_over_a_restart_and_a_deleted_one_stays_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let kb = Kb::open(dir.path()).unwrap();
    let a = kb.add_person_note(&system(), None, &input("First.")).unwrap();
    let b = kb.add_person_note(&system(), None, &input("Second.")).unwrap();
    assert_eq!(a.author, "user:alice.example");
    kb.edit_person_note(&a.id, 0, &input("First, corrected.")).unwrap();
    kb.delete_person_note(&b.id, 0, LABEL).unwrap();
    let kinds: Vec<_> = kb.changes_since(0).unwrap().iter().map(|c| (c.kind(), c.system_id.clone())).collect();
    assert_eq!(kinds, ["note_added", "note_added", "note_edited", "note_deleted"].map(|k| (k, SYSTEM.to_string())));
    assert!(versions(&kb).last().unwrap().text.is_empty(), "a deletion carries no text");
    let held = kb.notes(&system());
    drop(kb);

    let kb = Kb::open(dir.path()).unwrap();
    let again = kb.notes(&system());
    assert_eq!(again, held);
    assert_eq!((again.len(), again[0].text.as_str(), again[0].revision), (1, "First, corrected.", 1));
    assert!(matches!(kb.edit_person_note(&b.id, 0, &input("Back.")), Err(Error::UnknownNote(_))));
    // The server still has the first version (the deletion was not uploaded yet): it does not come back.
    assert_eq!(import(&kb, &b).notes_known, 1);
    assert_eq!(kb.notes(&system()).len(), 1);
}

#[test]
fn two_devices_come_to_the_same_version_in_every_order() {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (one, two) = (Kb::open(d1.path()).unwrap(), Kb::open(d2.path()).unwrap());
    let first = one.add_person_note(&system(), None, &input("Base.")).unwrap();
    assert_eq!(import(&two, &first).notes_added, 1);
    // Both change the version they have before they hear of each other; the second device changes it twice.
    let a = one.edit_person_note(&first.id, 0, &input("From one.")).unwrap();
    two.edit_person_note(&first.id, 0, &input("From two.")).unwrap();
    let b = two.edit_person_note(&first.id, 1, &input("From two, again.")).unwrap();
    assert_eq!(import(&one, &b).notes_updated, 1);
    assert_eq!(import(&two, &a).notes_known, 1);
    for kb in [&one, &two] {
        assert_eq!(kb.notes(&system())[0].text, "From two, again.", "the higher revision counts on both");
    }
    assert!(versions(&two).iter().all(|n| n.revision > 0), "an import is not uploaded again");
    // A deletion wins over a change made meanwhile, on both.
    one.delete_person_note(&first.id, 2, LABEL).unwrap();
    let gone = versions(&one).pop().unwrap();
    two.edit_person_note(&first.id, 2, &input("Late.")).unwrap();
    assert_eq!(import(&two, &gone).notes_updated, 1);
    assert_eq!(import(&one, &versions(&two).pop().unwrap()).notes_known, 1);
    assert!(one.notes(&system()).is_empty() && two.notes(&system()).is_empty());
    drop(two);
    assert!(Kb::open(d2.path()).unwrap().notes(&system()).is_empty());
}

#[test]
fn equal_revisions_are_decided_by_the_versions_alone() {
    let base = tempfile::tempdir().unwrap();
    let kb = Kb::open(base.path()).unwrap();
    let first = kb.add_person_note(&system(), None, &input("Base.")).unwrap();
    let edit = |text: &str, at: &str| Note { text: text.into(), revision: 1, edited_at: Some(at.into()), ..first.clone() };
    let (early, late, tie) = (edit("Early.", "2026-12-15T10:00:00.000Z"), edit("Late A.", "2026-12-15T11:00:00.000Z"), edit("Late B.", "2026-12-15T11:00:00.000Z"));
    for order in [[&early, &late, &tie], [&tie, &late, &early], [&late, &tie, &early], [&tie, &early, &late]] {
        let dir = tempfile::tempdir().unwrap();
        let kb = Kb::open(dir.path()).unwrap();
        import(&kb, &first);
        for n in order {
            import(&kb, n);
        }
        assert_eq!(kb.notes(&system())[0].text, "Late B.");
    }
}

#[test]
fn a_version_under_another_author_is_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    let kb = Kb::open(dir.path()).unwrap();
    let agent = kb.add_note(&system(), None, &NoteInput { kind: NoteKind::Conclusion, text: "Seen.".into(), basis: "read".into(), author: "claude:conv".into(), refs: vec![] }).unwrap();
    let forged = Note { author: "user:alice.example".into(), text: "Changed.".into(), revision: 5, ..agent.clone() };
    assert_eq!(import(&kb, &forged).notes_known, 1);
    assert_eq!(import(&kb, &Note { deleted_at: Some("2026-12-15T11:00:00.000Z".into()), ..forged }).notes_known, 1);
    assert_eq!(kb.notes(&system()), [agent]);
}
