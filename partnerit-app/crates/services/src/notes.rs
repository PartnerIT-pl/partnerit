//! The person's own notes on a system or a host (owner's decision of 2026-12-15, point 13): the window's commands.
//!
//! They are stored, synchronised and shown in the documents like the agents' notes, with the author `user:<account>`.
//! The person changes and deletes only their own: an agent's note and another person's stay as they are, as before.
//! The rule for a note changed on two devices is in `partnerit_kb::notes`.
//!
//! - `kb_note_add {kind:"system"|"host", id, system?, text, noteKind?:"observation"|"conclusion", basis?, refs?}` → `Note`
//!   (see [`crate::kb_view`]). `noteKind` is an observation when absent; `basis` says how it was seen or what it rests on
//!   and may be absent. The place of a host's note is the one an agent's `kb_note` has: the host's only system, unplaced
//!   while it has none, and `system` when it has several.
//! - `kb_note_edit {noteId, revision, text?, noteKind?, basis?, refs?}` → `Note`; what is absent stays. `revision` is the
//!   note's as the page showed it.
//! - `kb_note_delete {noteId, revision}` → `{note_id, document_id}`.
//!
//! Errors: `kb_note_secret` (`data.rule`; a text a secret rule recognises is refused, never stored or repeated),
//! `kb_note_system_required` (`data.systems`: the ids to choose from), `kb_note_not_in_system`, `kb_note_unknown`,
//! `kb_note_not_yours`, `kb_note_changed` (`data.revision`: changed on another device or in another view since),
//! `kb_unknown_system`, `kb_unknown_host`, `kb_invalid` (`data.detail`), `kb_error`, `kb_unavailable`, `login_required`.
//!
//! Audit records: `kb_person_note_added`, `kb_person_note_edited` and `kb_person_note_deleted`, for the user with the
//! host or the system in the context and `{note_id, document_id, revision}`; never the text.

use std::sync::Arc;

use partnerit_audit::{Context, Event};
use partnerit_feed::partnerit_kb::{Error as KbError, Kb, Note, NoteKind, PersonNoteInput, Target};
use partnerit_feed::partnerit_systems::Registry;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::{blocking, host_of, refresh_documents};
use crate::error::ApiError;
use crate::kb_view::{context, detail, kb_error, note_view, NoteView};
use crate::services::Services;

pub const ADDED: &str = "kb_person_note_added";
pub const EDITED: &str = "kb_person_note_edited";
pub const DELETED: &str = "kb_person_note_deleted";

/// What the person writes; `None` leaves the stored value (an edit) or takes the default (a new note).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fields {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub note_kind: Option<NoteKind>,
    #[serde(default)]
    pub basis: Option<String>,
    #[serde(default)]
    pub refs: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Deleted {
    pub note_id: String,
    pub document_id: String,
}

fn map_kb(e: KbError) -> ApiError {
    match e {
        KbError::SecretInNote { rule } => ApiError::with("kb_note_secret", json!({ "rule": rule })),
        KbError::UnknownNote(_) => ApiError::new("kb_note_unknown"),
        KbError::NotYourNote(_) => ApiError::new("kb_note_not_yours"),
        KbError::NoteChanged { revision, .. } => ApiError::with("kb_note_changed", json!({ "revision": revision })),
        // The reason without the refused text: it is the person's own, and the page still has it.
        KbError::Invalid { what, reason, .. } => detail("kb_invalid", format!("{what}: {reason}")),
        // The size is the person's own to shorten; the message names it and the most.
        e @ KbError::TooBig { .. } => detail("kb_invalid", e),
        e => kb_error(e),
    }
}

/// The documents that show the note are written again; a failure is not the command's.
fn rewrite(registry: &Registry, kb: &Kb, note: &Note) {
    if let Some(host) = note.document_id.strip_prefix("host:").and_then(|h| registry.host(h)) {
        refresh_documents(registry, kb, &host);
    } else if let Some(t) = note.document_id.strip_prefix("system:").and_then(|s| Target::system(s).ok()) {
        let _ = kb.write_document(&t, &partnerit_feed::catalog_of(registry));
    }
}

/// `kb_note_add` on an open knowledge base (see the module).
pub fn add(registry: &Registry, kb: &Kb, label: &str, kind: &str, id: &str, system: Option<&str>, fields: &Fields) -> Result<Note, ApiError> {
    let id = id.trim().to_ascii_lowercase();
    let system = system.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let (target, place) = match kind {
        "system" => {
            registry.system(&id).ok_or_else(|| ApiError::new("kb_unknown_system"))?;
            (Target::system(&id).map_err(map_kb)?, system)
        }
        "host" => {
            let host = host_of(registry, &id)?;
            let place = match (system, host.systems.as_slice()) {
                (Some(s), all) if all.contains(&s) => Some(s),
                (Some(_), _) => return Err(ApiError::new("kb_note_not_in_system")),
                (None, []) => None,
                (None, [only]) => Some(only.clone()),
                (None, many) => return Err(ApiError::with("kb_note_system_required", json!({ "systems": many }))),
            };
            (Target::host(&host.id).map_err(map_kb)?, place)
        }
        _ => return Err(detail("kb_invalid", "kind must be system or host")),
    };
    let input = PersonNoteInput {
        kind: fields.note_kind.unwrap_or(NoteKind::Observation),
        text: fields.text.clone().unwrap_or_default(),
        basis: fields.basis.clone(),
        refs: fields.refs.clone().unwrap_or_default(),
        label: label.to_string(),
    };
    let note = kb.add_person_note(&target, place.as_deref(), &input).map_err(map_kb)?;
    rewrite(registry, kb, &note);
    Ok(note)
}

/// `kb_note_edit` on an open knowledge base. The second value says whether anything changed.
pub fn edit(registry: &Registry, kb: &Kb, label: &str, note_id: &str, revision: u32, fields: &Fields) -> Result<(Note, bool), ApiError> {
    let old = kb.note(note_id).ok_or_else(|| ApiError::new("kb_note_unknown"))?;
    let input = PersonNoteInput {
        kind: fields.note_kind.unwrap_or(old.kind),
        text: fields.text.clone().unwrap_or_else(|| old.text.clone()),
        basis: Some(fields.basis.clone().unwrap_or_else(|| old.basis.clone())),
        refs: fields.refs.clone().unwrap_or_else(|| old.refs.clone()),
        label: label.to_string(),
    };
    let note = kb.edit_person_note(&old.id, revision, &input).map_err(map_kb)?;
    let changed = note.revision != revision;
    if changed {
        rewrite(registry, kb, &note);
    }
    Ok((note, changed))
}

/// `kb_note_delete` on an open knowledge base; the note as it was.
pub fn delete(registry: &Registry, kb: &Kb, label: &str, note_id: &str, revision: u32) -> Result<Note, ApiError> {
    let note = kb.delete_person_note(note_id, revision, label).map_err(map_kb)?;
    rewrite(registry, kb, &note);
    Ok(note)
}

fn write_record(services: &Services, kind: &'static str, note: &Note) {
    let Ok(running) = services.require_login() else { return };
    let ctx = Context {
        user_id: Some(services.user_label()),
        host_id: note.document_id.strip_prefix("host:").map(str::to_string),
        system_id: note.system_id.clone(),
        ..Context::default()
    };
    let data = json!({ "note_id": note.id, "document_id": note.document_id, "revision": note.revision });
    // The change is already stored; a log that cannot be written must not turn it into an error for the user.
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data }) {
        eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
    }
}

pub async fn kb_note_add(services: &Arc<Services>, kind: String, id: String, system: Option<String>, fields: Fields) -> Result<NoteView, ApiError> {
    let s = services.clone();
    blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let label = s.user_label();
        let note = add(&registry, &kb, &label, &kind, &id, system.as_deref(), &fields)?;
        write_record(&s, ADDED, &note);
        Ok(note_view(&note, &label))
    })
    .await
}

pub async fn kb_note_edit(services: &Arc<Services>, note_id: String, revision: u32, fields: Fields) -> Result<NoteView, ApiError> {
    let s = services.clone();
    blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let label = s.user_label();
        let (note, changed) = edit(&registry, &kb, &label, &note_id, revision, &fields)?;
        if changed {
            write_record(&s, EDITED, &note);
        }
        Ok(note_view(&note, &label))
    })
    .await
}

pub async fn kb_note_delete(services: &Arc<Services>, note_id: String, revision: u32) -> Result<Deleted, ApiError> {
    let s = services.clone();
    blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let note = delete(&registry, &kb, &s.user_label(), &note_id, revision)?;
        write_record(&s, DELETED, &note);
        Ok(Deleted { note_id: note.id, document_id: note.document_id })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_kb::NoteInput;

    const ME: &str = "alice.example";

    fn text(t: &str) -> Fields {
        Fields { text: Some(t.into()), ..Fields::default() }
    }

    fn open() -> (tempfile::TempDir, Registry, Kb) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        (dir, registry, kb)
    }

    #[test]
    fn a_person_adds_changes_and_deletes_their_own_note_and_the_document_follows() {
        let (_dir, registry, kb) = open();
        let shop = registry.create_system("Shop", "shop", None, ME).unwrap();
        let n = add(&registry, &kb, ME, "system", &shop.id, None, &text("Orders are kept for 30 days.")).unwrap();
        let target = Target::system(&shop.id).unwrap();
        let doc = || std::fs::read_to_string(kb.document_path(&target).unwrap()).unwrap();
        assert!(doc().contains("Orders are kept for 30 days."), "{}", doc());
        let view = note_view(&n, ME);
        assert!(view.own && view.revision == 0 && view.author == "user:alice.example" && view.kind == "observation");
        assert!(!note_view(&n, "bob.example").own);

        let (n2, changed) = edit(&registry, &kb, ME, &n.id, 0, &text("Orders are kept for 60 days.")).unwrap();
        assert!(changed && n2.revision == 1 && n2.edited_at.is_some() && n2.basis == n.basis);
        assert!(doc().contains("60 days") && !doc().contains("30 days"));
        assert!(!edit(&registry, &kb, ME, &n.id, 1, &text("Orders are kept for 60 days.")).unwrap().1, "the same text is no change");
        // A view that still shows the first version neither overwrites nor deletes the second.
        let e = edit(&registry, &kb, ME, &n.id, 0, &text("Stale.")).unwrap_err();
        assert_eq!((e.code, e.data["revision"].as_u64()), ("kb_note_changed", Some(1)));
        assert_eq!(delete(&registry, &kb, ME, &n.id, 0).unwrap_err().code, "kb_note_changed");

        delete(&registry, &kb, ME, &n.id, 1).unwrap();
        assert!(!doc().contains("60 days"));
        assert_eq!(edit(&registry, &kb, ME, &n.id, 1, &text("Back.")).unwrap_err().code, "kb_note_unknown");
    }

    #[test]
    fn a_note_of_an_agent_or_of_another_person_is_not_theirs_to_change() {
        let (_dir, registry, kb) = open();
        let shop = registry.create_system("Shop", "shop", None, ME).unwrap();
        let target = Target::system(&shop.id).unwrap();
        let agent = kb
            .add_note(&target, None, &NoteInput { kind: NoteKind::Observation, text: "Seen.".into(), basis: "read".into(), author: "claude:conv-example".into(), refs: vec![] })
            .unwrap();
        let bob = add(&registry, &kb, "bob.example", "system", &shop.id, None, &text("Bob's.")).unwrap();
        for id in [&agent.id, &bob.id] {
            assert_eq!(edit(&registry, &kb, ME, id, 0, &text("Mine now.")).unwrap_err().code, "kb_note_not_yours");
            assert_eq!(delete(&registry, &kb, ME, id, 0).unwrap_err().code, "kb_note_not_yours");
        }
        assert_eq!(kb.notes(&target).len(), 2);
    }

    #[test]
    fn a_secret_is_refused_without_being_repeated() {
        let (_dir, registry, kb) = open();
        let shop = registry.create_system("Shop", "shop", None, ME).unwrap();
        // Visibly fake, put together here so that no scanner takes this file for a leak.
        let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
        let n = add(&registry, &kb, ME, "system", &shop.id, None, &text("Fine.")).unwrap();
        for e in [
            add(&registry, &kb, ME, "system", &shop.id, None, &text(&format!("the token is {token}"))).unwrap_err(),
            edit(&registry, &kb, ME, &n.id, 0, &text(&format!("the token is {token}"))).unwrap_err(),
            edit(&registry, &kb, ME, &n.id, 0, &Fields { basis: Some(token.clone()), ..Fields::default() }).unwrap_err(),
        ] {
            assert_eq!(e.code, "kb_note_secret");
            assert!(!serde_json::to_string(&e).unwrap().contains(&token));
        }
        assert_eq!(kb.notes(&Target::system(&shop.id).unwrap())[0].text, "Fine.");
    }

    #[test]
    fn the_place_of_a_hosts_note_follows_its_systems() {
        let (_dir, registry, kb) = open();
        let a = registry.create_system("Shop", "shop", None, ME).unwrap();
        let b = registry.create_system("Billing", "bil", None, ME).unwrap();
        let host = registry.add_host_by_person("web01.example.test", 22, None, None, None, ME, false).unwrap();
        let hid = match host {
            partnerit_feed::partnerit_systems::PersonHostAddition::Created(h) => h.id,
            other => panic!("{other:?}"),
        };
        assert_eq!(add(&registry, &kb, ME, "host", &hid, None, &text("Unplaced.")).unwrap().system_id, None);
        registry.assign(&hid, &a.id).unwrap();
        assert_eq!(add(&registry, &kb, ME, "host", &hid, None, &text("In the shop.")).unwrap().system_id.as_deref(), Some(a.id.as_str()));
        assert_eq!(add(&registry, &kb, ME, "host", &hid, Some(&b.id), &text("No.")).unwrap_err().code, "kb_note_not_in_system");
        registry.assign(&hid, &b.id).unwrap();
        assert_eq!(add(&registry, &kb, ME, "host", &hid, None, &text("Which?")).unwrap_err().code, "kb_note_system_required");
        assert_eq!(add(&registry, &kb, ME, "host", &hid, Some(&b.id), &text("Billing.")).unwrap().system_id.as_deref(), Some(b.id.as_str()));
        assert_eq!(add(&registry, &kb, ME, "host", &hid, Some(&b.id), &text("  ")).unwrap_err().code, "kb_invalid");
    }
}
