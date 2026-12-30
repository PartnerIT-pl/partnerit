//! The person's own notes: written, changed and deleted in the window (owner's decision of 2026-12-15, point 13).
//!
//! They are notes like the agents', in the same files, documents and change list, with the author `user:<label>`
//! ([`PERSON_AUTHOR_PREFIX`]). Only the author of a note changes or deletes it, so another person's stays as it is. An
//! agent's note is never changed; an agent takes it back with the same deletion version ([`Kb::retract_note`]).
//!
//! # Versions
//!
//! `notes.jsonl` only grows. A change appends the whole new version, a deletion a line with `deleted_at` and no text,
//! each with the id of the note. The earlier lines stay in the file and in the change list, as every other history of
//! the knowledge base does; nothing shows them.
//!
//! # Two devices
//!
//! A person may have the same note on two devices and change it on both before they synchronise. Which version counts
//! depends only on the versions, so every device and the server come to the same one in whatever order they arrive:
//!
//! 1. a deletion wins over every change, for good (a note that was deleted does not come back);
//! 2. the higher `revision` wins: a change made after seeing another one always has the higher number, whatever the
//!    clocks of the devices say;
//! 3. with equal revisions (both changed the same version) the later `edited_at` wins, then the greater text and basis
//!    by bytes.
//!
//! The server folds by the same rule (`applyKb` in `partnerit-server/server/lib/models/apply.ts`).
//!
//! # A merge of two host records
//!
//! The server keeps a note in the document of its first item, so a note this core wrote gets a new identifier when its record is
//! merged into another ([`Kb::merge_host`]). That identifier follows from the old one ([`copies_of`]). A core that holds the
//! note under the old one so knows the copy as the same note, without a word more from the server: the copy takes its place
//! there, with its later changes and its deletion, and a note deleted there does not come back as its copy.
//!
//! Anybody can compute that identifier, and everybody who may add notes to the system can upload one under it, with the author of
//! the agent. So a copy counts as the note only when the server says that one account uploaded both (`Origin::account`,
//! `ImportedNote::own`). A server that does not say it leaves both notes standing.
//!
//! So the identifier alone names no note that came from the server; the identifier and the account do. When two accounts have a note
//! under one identifier, the one that came first keeps it here and the other gets one of its own ([`local_id`]), with the server's in
//! `Origin::note_id`. What goes to the server carries the server's ([`as_sent`]).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::changes::{ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::{invalid, Error, Result};
use crate::kb::{clean_key, line, notes_dir, sha256_hex, short_text, Inner, Kb, NoteInput};
use crate::model::{check_uuid, json_bytes, Note, NoteKind, Target, NOTE_ITEM_BYTES, PERSON_AUTHOR_PREFIX};
use crate::store::{self, NOTES};

/// The basis of a person's note that gives none: the document says where every note comes from.
pub const PERSON_NOTE_BASIS: &str = "written by the person";

/// What the person writes; the label is the account's, never an argument of the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonNoteInput {
    pub kind: NoteKind,
    pub text: String,
    /// `None` or empty: [`PERSON_NOTE_BASIS`].
    pub basis: Option<String>,
    pub refs: Vec<String>,
    pub label: String,
}

/// The author of the notes the person with the account label `label` writes.
pub fn person_author(label: &str) -> Result<String> {
    Ok(format!("{PERSON_AUTHOR_PREFIX}{}", short_text("person label", label, 90)?))
}

pub(crate) struct Checked {
    pub text: String,
    pub basis: String,
    pub author: String,
    pub refs: Vec<String>,
}

/// The rules of every note. Refused, with nothing stored, when a part matches a secret rule.
pub(crate) fn check(input: &NoteInput) -> Result<Checked> {
    let (text, basis, author) = (input.text.trim(), input.basis.trim(), input.author.trim());
    // The secret check comes first: the other errors quote the beginning of what they refuse.
    let refs: Vec<String> = input.refs.iter().map(|r| clean_key(r)).filter(|r| !r.is_empty()).collect();
    for part in [text, basis, author].into_iter().chain(refs.iter().map(String::as_str)) {
        if let Some(hit) = partnerit_secrets::scan(part).first() {
            return Err(Error::SecretInNote { rule: hit.rule().id().to_string() });
        }
    }
    if text.is_empty() {
        return Err(invalid("note text", text, "must not be empty"));
    }
    if basis.is_empty() {
        return Err(invalid("note basis", basis, "must say how it was seen or what it rests on"));
    }
    if author.is_empty() || author.chars().count() > 100 || author.chars().any(char::is_control) {
        return Err(invalid("note author", author, "must be 1 to 100 characters without control characters"));
    }
    let size = note_bytes(text, basis, &refs);
    if size > NOTE_ITEM_BYTES {
        return Err(too_big("note", size));
    }
    Ok(Checked { text: text.to_string(), basis: basis.to_string(), author: author.to_string(), refs })
}

/// The size a note takes in the form that is stored and sent: see [`NOTE_ITEM_BYTES`].
pub(crate) fn note_bytes(text: &str, basis: &str, refs: &[String]) -> usize {
    json_bytes(text).saturating_add(json_bytes(basis)).saturating_add(refs.iter().map(|r| json_bytes(r)).sum())
}

/// The refusal of what takes more than [`NOTE_ITEM_BYTES`].
pub(crate) fn too_big(what: &'static str, size: usize) -> Error {
    Error::TooBig { what, size, most: NOTE_ITEM_BYTES }
}

/// What two versions of a note that is not deleted are compared by (see the module).
pub(crate) fn version<'a>(revision: u32, edited_at: Option<&'a str>, text: &'a str, basis: &'a str) -> (u32, &'a str, &'a str, &'a str) {
    (revision, edited_at.unwrap_or(""), text, basis)
}

pub(crate) fn version_of(n: &Note) -> (u32, &str, &str, &str) {
    version(n.revision, n.edited_at.as_deref(), &n.text, &n.basis)
}

/// How many merges in a row a core that saw none of them can follow a note through.
const COPIES: usize = 8;

/// The identifiers the note `id` gets when its record is merged into another, that one into a third, and so on.
pub(crate) fn copies_of(id: &str) -> impl Iterator<Item = String> {
    let next = |id: &String| Some(hashed_id(&format!("partnerit note copied by a merge\n{id}")));
    std::iter::successors(Some(id.to_string()), next).skip(1).take(COPIES)
}

/// The identifier of the note on the server.
pub(crate) fn server_id(n: &Note) -> &str {
    n.origin.as_ref().and_then(|o| o.note_id.as_deref()).unwrap_or(&n.id)
}

/// The note as a change carries it to the server.
pub(crate) fn as_sent(n: &Note) -> Note {
    Note { id: server_id(n).to_string(), ..n.clone() }
}

/// The identifier here of the note that `account` has on the server under `id`: `id` itself, or when another note has it (`taken`)
/// one that follows from both.
pub(crate) fn local_id(id: &str, account: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut local = id.to_string();
    while taken(&local) {
        local = hashed_id(&format!("partnerit note of another account\n{account}\n{local}"));
    }
    local
}

/// A UUID of version 8 (RFC 9562: the content is the application's own) from the hash of `text`.
fn hashed_id(text: &str) -> String {
    let h = sha256_hex(text.as_bytes());
    format!("{}-{}-8{}-8{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}

/// What tells one version of a note from another: the id, the revision and whether it is the deletion.
pub(crate) type VersionKey = (String, u32, bool);

pub(crate) fn version_key(n: &Note) -> VersionKey {
    (n.id.clone(), n.revision, n.deleted_at.is_some())
}

/// A line of `notes.jsonl`.
#[derive(Serialize, Deserialize)]
pub(crate) struct NoteLine {
    #[serde(flatten)]
    pub note: Note,
    /// This later version (a change, a deletion) was not made here but came with an import, or only says that the note goes on
    /// under another identifier: the repair of an open (see `history`) does not send it. An earlier build ignores the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imported_version: bool,
}

/// The line that deletes `n`.
pub(crate) fn deleted(n: &Note, at: String) -> Note {
    Note { text: String::new(), basis: String::new(), refs: Vec::new(), deleted_at: Some(at), ..n.clone() }
}

/// The version of each note that counts, in the order the notes were first written.
pub(crate) fn current(lines: Vec<Note>) -> Vec<Note> {
    let mut out: Vec<Note> = Vec::with_capacity(lines.len());
    let mut at: HashMap<String, usize> = HashMap::new();
    for n in lines {
        match at.get(&n.id) {
            None => {
                at.insert(n.id.clone(), out.len());
                out.push(n);
            }
            Some(&i) => {
                let old = &out[i];
                if old.deleted_at.is_none() && (n.deleted_at.is_some() || version_of(&n) > version_of(old)) {
                    out[i] = n;
                }
            }
        }
    }
    out
}

impl Kb {
    /// Adds a note of the person to a system's or a host's document; the place as for [`Kb::add_note`].
    pub fn add_person_note(&self, target: &Target, system: Option<&str>, input: &PersonNoteInput) -> Result<Note> {
        self.add_note(target, system, &person_input(input)?)
    }

    /// The person changes a note of theirs. `revision` is the version the person saw: when another one is stored by now
    /// (the other device's arrived), nothing is changed ([`Error::NoteChanged`]). A text equal to the stored one is no
    /// change.
    pub fn edit_person_note(&self, id: &str, revision: u32, input: &PersonNoteInput) -> Result<Note> {
        let input = person_input(input)?;
        let Checked { text, basis, author, refs } = check(&input)?;
        let mut inner = self.lock();
        let old = own_note(&inner, id, &author, revision)?;
        if old.kind == input.kind && old.text == text && old.basis == basis && old.refs == refs {
            return Ok(old);
        }
        let now = self.now();
        let note = Note { kind: input.kind, text, basis, refs, revision: old.revision + 1, edited_at: Some(now.clone()), ..old };
        self.store_version(&mut inner, note.clone())?;
        let ev = ChangeEvent::NoteEdited { document_id: note.document_id.clone(), note_id: server_id(&note).to_string(), note: as_sent(&note) };
        self.push_changes(&mut inner, &now, vec![(place(&note), ev)])?;
        Ok(note)
    }

    /// A stored note that is not deleted, by its id.
    pub fn note(&self, id: &str) -> Option<Note> {
        let id = id.trim().to_ascii_lowercase();
        self.lock().notes.values().flatten().find(|n| n.id == id).cloned()
    }

    /// The person deletes a note of theirs; `revision` as for [`Kb::edit_person_note`]. Returns the note as it was.
    pub fn delete_person_note(&self, id: &str, revision: u32, label: &str) -> Result<Note> {
        let author = person_author(label)?;
        let mut inner = self.lock();
        let old = own_note(&inner, id, &author, revision)?;
        let now = self.now();
        self.delete_version(&mut inner, &old, deleted(&old, now.clone()), &now)?;
        Ok(old)
    }

    /// Stores the deletion version `gone` of `old` and its change.
    pub(crate) fn delete_version(&self, inner: &mut Inner, old: &Note, gone: Note, now: &str) -> Result<()> {
        self.store_version(inner, gone.clone())?;
        let ev = ChangeEvent::NoteDeleted { document_id: old.document_id.clone(), note_id: server_id(old).to_string(), note: as_sent(&gone) };
        self.push_changes(inner, now, vec![(place(old), ev)])
    }

    /// Moves the notes of `host` from the system `from` (`None`: the unplaced ones) into `to`, with the same identifiers, and
    /// records it as `host_placed`. Returns how many live notes moved. The deletions go along: without them a deleted note
    /// would come back from the server after the next open.
    ///
    /// The order is: the notes the placement does not have yet are appended to its file in one write, the change is written,
    /// the source file is removed. A crash in between leaves both copies and the next call does the rest; the change may then
    /// be there twice, which says the same. With nothing to move it does nothing.
    pub(crate) fn move_notes(&self, inner: &mut Inner, host: &str, from: Option<&str>, to: &str) -> Result<usize> {
        let target = Target::Host(host.to_string());
        let document_id = target.document_id();
        let src = notes_dir(self.root(), &target, from).join(NOTES);
        let key_from = (document_id.clone(), from.map(str::to_string));
        let key_to = (document_id.clone(), Some(to.to_string()));
        let live = inner.notes.get(&key_from).cloned().unwrap_or_default();
        let gone: Vec<Note> = inner.deleted_notes.values().filter(|n| n.document_id == document_id && n.system_id.as_deref() == from).cloned().collect();
        if live.is_empty() && gone.is_empty() && !src.exists() {
            return Ok(0);
        }
        let have: HashSet<String> = inner.notes.get(&key_to).into_iter().flatten().map(|n| n.id.clone()).collect();
        let placed = |n: Note| Note { system_id: Some(to.to_string()), ..n };
        let moved: Vec<Note> = live.into_iter().filter(|n| !have.contains(&n.id)).map(placed).collect();
        let gone: Vec<Note> = gone.into_iter().map(placed).collect();
        let lines: Vec<String> = moved.iter().chain(&gone).map(|n| inner.note_line(n)).collect();
        store::append_lines(&notes_dir(self.root(), &target, Some(to)).join(NOTES), &lines)?;
        let ev = ChangeEvent::HostPlaced { document_id, host_id: host.to_string(), from_system_id: from.unwrap_or(UNASSIGNED_SYSTEM_ID).to_string() };
        self.push_changes(inner, &self.now(), vec![(to.to_string(), ev)])?;
        store::remove_file(&src)?;
        inner.notes.remove(&key_from);
        let count = moved.len();
        if count > 0 {
            inner.notes.entry(key_to).or_default().extend(moved);
        }
        inner.deleted_notes.extend(gone.into_iter().map(|n| (n.id.clone(), n)));
        Ok(count)
    }

    /// Appends a version of a note that is held, in the file it is in, and makes it the current one.
    pub(crate) fn store_version(&self, inner: &mut Inner, note: Note) -> Result<()> {
        let target = match note.document_id.split_once(':') {
            Some(("host", h)) => Target::Host(h.to_string()),
            Some(("system", s)) => Target::System(s.to_string()),
            Some(("area", a)) => Target::Area(a.to_string()),
            _ => return Err(invalid("note document", &note.document_id, "is not a document")),
        };
        store::append_lines(&notes_dir(self.root(), &target, note.system_id.as_deref()).join(NOTES), &[inner.note_line(&note)])?;
        inner.hold_version(note);
        Ok(())
    }
}

impl Inner {
    /// The line that stores `n`, with the mark of an imported version.
    pub(crate) fn note_line(&self, n: &Note) -> String {
        line(&NoteLine { note: n.clone(), imported_version: self.imported_versions.contains(&version_key(n)) })
    }

    /// Makes a stored version of a held note the current one.
    pub(crate) fn hold_version(&mut self, note: Note) {
        let key = (note.document_id.clone(), note.system_id.clone());
        let list = self.notes.entry(key.clone()).or_default();
        if note.deleted_at.is_some() {
            list.retain(|n| n.id != note.id);
            if list.is_empty() {
                self.notes.remove(&key);
            }
            self.deleted_notes.insert(note.id.clone(), note);
        } else if let Some(n) = list.iter_mut().find(|n| n.id == note.id) {
            *n = note;
        }
    }
}

fn person_input(input: &PersonNoteInput) -> Result<NoteInput> {
    let basis = input.basis.as_deref().map(str::trim).filter(|b| !b.is_empty()).unwrap_or(PERSON_NOTE_BASIS);
    Ok(NoteInput { kind: input.kind, text: input.text.clone(), basis: basis.to_string(), author: person_author(&input.label)?, refs: input.refs.clone() })
}

/// The system a change of the note carries.
pub(crate) fn place(n: &Note) -> String {
    n.system_id.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string())
}

fn own_note(inner: &Inner, id: &str, author: &str, revision: u32) -> Result<Note> {
    let id = check_uuid("note identifier", id)?;
    let note = inner.notes.values().flatten().find(|n| n.id == id).ok_or_else(|| Error::UnknownNote(id.clone()))?;
    if note.author != author {
        return Err(Error::NotYourNote(id));
    }
    if note.revision != revision {
        return Err(Error::NoteChanged { note: id, revision: note.revision });
    }
    Ok(note.clone())
}
