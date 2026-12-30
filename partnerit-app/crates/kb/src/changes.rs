//! The change list for the later synchronisation (`<root>/changes.jsonl`, append-only).
//!
//! Every change satisfies the server's `kb` stream (`indexOf` in `partnerit-server/server/lib/sync.ts`): it
//! has `kind`, `system_id` (a UUID), and `fact_id` or `document_id` (a UUID or `system:`/`host:`/`area:` with an
//! identifier; all at most 200 characters). What belongs to no one system uses [`UNASSIGNED_SYSTEM_ID`]: a fact (facts
//! belong to the host, which may be in several systems), a host's document, an unplaced note and everything of an
//! area. A note of a system or of a placement carries that system.
//!
//! A fact change carries the whole fact (redacted value, command, date). `document_regenerated` carries only the
//! SHA-256 and the length of the new `ARCHITECTURE.md`: the document is generated from the facts and the notes, which
//! the other changes already carry, so its text is not sent a second time. The value limits keep every change far
//! below the server's limit of 256 KiB per item (the largest is a fact with a 1 KiB value and its command).

use serde::{Deserialize, Serialize};

use crate::model::{AgentFact, Fact, Note};

/// The `system_id` of changes that belong to no one system (see the module): the nil UUID.
pub const UNASSIGNED_SYSTEM_ID: &str = "00000000-0000-0000-0000-000000000000";

/// One change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// 1, 2, 3, … without gaps.
    pub seq: u64,
    pub at: String,
    /// The system the change belongs to, or [`UNASSIGNED_SYSTEM_ID`].
    pub system_id: String,
    #[serde(flatten)]
    pub event: ChangeEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChangeEvent {
    /// A key seen for the first time (or again after it was gone).
    FactAdded { fact_id: String, host_id: String, fact: Fact },
    /// A new value of a key; `supersedes` is the previous fact.
    FactSuperseded { fact_id: String, host_id: String, supersedes: String, fact: Fact },
    /// A complete run of the key's collector no longer reported it; `fact_id` is the fact that is gone.
    FactGone { fact_id: String, host_id: String, key: String, collector: String, gone_at: String },
    NoteAdded { document_id: String, note_id: String, note: Note },
    /// The person changed the text of a note of theirs; `note` is the whole new version, with its `revision`.
    NoteEdited { document_id: String, note_id: String, note: Note },
    /// The person deleted a note of theirs, or an agent took an agent's note back ([`crate::Kb::retract_note`]); `note` has its `deleted_at` and no text.
    NoteDeleted { document_id: String, note_id: String, note: Note },
    /// An agent recorded a fact ([`crate::Kb::add_agent_fact`]). The change carries the placement's system for a fact of
    /// a placement, the nil UUID for a fact of the host. With [`AgentFact::retracted`] an agent took the fact back
    /// ([`crate::Kb::retract_agent_facts`]).
    AgentFactAdded { fact_id: String, host_id: String, fact: AgentFact },
    /// The document's text changed; see the module for why the text is not included.
    DocumentRegenerated { document_id: String, sha256: String, bytes: usize },
    /// The host's unplaced notes moved into the system the change carries, when the host got its first system
    /// ([`crate::Kb::assign_host`]); `document_id` is `host:<uuid>`. `from_system_id` is always the nil UUID (earlier
    /// builds moved a host's whole directory between systems and wrote the system it left).
    HostPlaced { document_id: String, host_id: String, from_system_id: String },
    /// Replaces a change of a deleted system that carried its content (a note, an agent's fact of a placement, a
    /// document's hash, a host's placement), with the same `seq`, `at` and `system_id` ([`crate::Kb::delete_system`]):
    /// the numbering has no gaps and nothing the system held stays in the list. `document_id` is `system:<uuid>`.
    SystemPurged { document_id: String },
    /// Replaces a change about a deleted host in the same way ([`crate::Kb::delete_host`]); `document_id` is
    /// `host:<uuid>`. An older build cannot read the kind, but it refuses the registry's file anyway once a host was
    /// deleted (format version 5 of `partnerit-systems`).
    HostPurged { document_id: String },
    /// The person deleted a way into the host completely ([`crate::Kb::delete_access_entry`]), `entry` being the id of
    /// `access.<protocol>[<id>]`: statements about it that are not later than `deleted_at` do not count any more, wherever they
    /// are held. `document_id` is `host:<uuid>`, for the index of the server; one that does not know the kind stores it and does
    /// what it says when it is updated.
    AccessEntryDeleted { document_id: String, host_id: String, protocol: String, entry: String, deleted_at: String },
    /// Replaces a change that carried a fact of a deleted way in, as [`ChangeEvent::HostPurged`] does for a host.
    AccessEntryPurged { document_id: String },
}

impl ChangeEvent {
    /// The host the change is about: a fact's, or the one whose document or notes it changes.
    pub fn host(&self) -> Option<&str> {
        match self {
            ChangeEvent::FactAdded { host_id, .. }
            | ChangeEvent::FactSuperseded { host_id, .. }
            | ChangeEvent::FactGone { host_id, .. }
            | ChangeEvent::AgentFactAdded { host_id, .. }
            | ChangeEvent::HostPlaced { host_id, .. }
            | ChangeEvent::AccessEntryDeleted { host_id, .. } => Some(host_id),
            ChangeEvent::NoteAdded { document_id, .. }
            | ChangeEvent::NoteEdited { document_id, .. }
            | ChangeEvent::NoteDeleted { document_id, .. }
            | ChangeEvent::DocumentRegenerated { document_id, .. } | ChangeEvent::SystemPurged { document_id } | ChangeEvent::HostPurged { document_id } | ChangeEvent::AccessEntryPurged { document_id } => {
                document_id.strip_prefix("host:")
            }
        }
    }
}

impl Change {
    pub fn kind(&self) -> &'static str {
        match self.event {
            ChangeEvent::FactAdded { .. } => "fact_added",
            ChangeEvent::FactSuperseded { .. } => "fact_superseded",
            ChangeEvent::FactGone { .. } => "fact_gone",
            ChangeEvent::NoteAdded { .. } => "note_added",
            ChangeEvent::NoteEdited { .. } => "note_edited",
            ChangeEvent::NoteDeleted { .. } => "note_deleted",
            ChangeEvent::AgentFactAdded { .. } => "agent_fact_added",
            ChangeEvent::DocumentRegenerated { .. } => "document_regenerated",
            ChangeEvent::HostPlaced { .. } => "host_placed",
            ChangeEvent::SystemPurged { .. } => "system_purged",
            ChangeEvent::HostPurged { .. } => "host_purged",
            ChangeEvent::AccessEntryDeleted { .. } => "access_entry_deleted",
            ChangeEvent::AccessEntryPurged { .. } => "access_entry_purged",
        }
    }
}
