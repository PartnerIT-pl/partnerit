//! Knowledge base about the systems an administrator works on: area → system → host.
//!
//! - [`collect`]: read-only collectors as data for Linux, FreeBSD and Windows ([`collectors`], [`plan`]) and the
//!   parsers from raw output to facts ([`parse`]). The library runs nothing: the caller sends each command through
//!   the application's guarded channel and hands the output back.
//! - [`Kb`]: the store under a data root given by the caller. Facts per host in `facts.jsonl` (append-only; the
//!   current state is the newest fact per key, and a key a later complete run of the same collector no longer
//!   reports is marked gone), notes per document and system in `notes.jsonl`, the generated `ARCHITECTURE.md`, and
//!   the change list `changes.jsonl` for the synchronisation ([`Change`]). A host may belong to several systems: its
//!   facts belong to the host, its notes to the host within one system. Layout and its migration: see [`Kb`].
//! - Secrets: every output passes `partnerit-secrets` before parsing, and every key and value again before it is written;
//!   a hit is stored as the `[REDACTED:<type>:<n>]` marker and returned to the caller by rule and key, never with
//!   its text. A note or an agent's fact with a secret is refused. Nothing unredacted is written by this library.
//! - Agents' facts ([`Kb::add_agent_fact`], `kb_fact`): what an agent learned about a host while it worked over any
//!   protocol, kept beside the collectors' facts with its source (`agent`), date, conversation, basis and the session
//!   and protocol it came from, in `agent-facts.jsonl` of the host or of a placement. A collector's fact of the same
//!   key wins for display, and the document and the digest show the difference as a conflict. An agent takes back what
//!   agents recorded by mistake with [`Kb::retract_agent_facts`] and [`Kb::retract_note`] (`kb_retract`).
//! - [`Kb::render`] / [`Kb::write_document`]: the document, in the shape of the owner's knowledge base (header with
//!   name, role, "State as of" and sources; sections with exact values and a source reference per value; "to be
//!   confirmed"; sources with the exact commands), then the notes below [`NOTES_MARKER`].
//! - [`Kb::search`], [`Kb::system_digest`] and the three tool functions in [`tools`] (`kb_search`, `kb_system`,
//!   `kb_note`).
//!
//! Limits: a text value is at most [`MAX_TEXT_BYTES`] bytes, a list [`MAX_LIST_ITEMS`] items of
//! [`MAX_LIST_ITEM_BYTES`] bytes, a key [`MAX_KEY_BYTES`] bytes (longer ones are cut and the cut is reported); a host
//! keeps at most [`MAX_CURRENT_FACTS_PER_HOST`] current facts; a note is at most [`NOTE_ITEM_BYTES`] bytes with its basis and references (the size of one synchronisation item). The
//! history in `facts.jsonl` is not compacted: it grows by the facts that change.
//!
//! Names and roles of systems and hosts, and the systems each host is placed in, are not owned here: the caller passes
//! a [`Catalog`] built from its registry (`partnerit-systems`).

mod access;
mod access_deletion;
mod access_store;
mod changes;
pub mod collect;
mod deletion;
mod error;
mod history;
mod import;
mod kb;
mod layout;
mod merge;
mod model;
pub mod notes;
mod render;
mod retract;
pub mod scope;
mod search;
mod store;
pub mod tools;

pub use changes::{Change, ChangeEvent, UNASSIGNED_SYSTEM_ID};
pub use collect::{SSH_HOST_KEYS_COLLECTOR, SSH_HOST_KEYS_KEY, collector, collectors, parse, plan, Collector, CollectorCommand, ParseResult, ParsedFact, PlanOptions, Platform, SecretHit, Shell, Unparsed, WINDOWS_ADMIN_PROBE};
pub use collect::aws::{self, account_collectors, AccountCollector, AwsProfile};
pub use collect::azure::{self, AzureSubscription};
pub use collect::gcp::{self, GcpProject};
pub use collect::account_collector;
pub use collect::kubernetes::{self, cluster_collector, cluster_collectors, ClusterCollector, KubeContext, Versions};
pub use error::{Error, Result};
pub use history::{Compaction, COMPACT_MIN_RECORDS};
pub use import::{ImportReport, ImportSet, ImportedAccessDeletion, ImportedAgentFact, ImportedFact, ImportedNote, NoteDocument, Rejected, MAX_IMPORTED_COMMAND_BYTES, MAX_IMPORT_ITEMS};
pub use merge::HostMerge;
pub use access::{clearable as access_clearable, is_cleared as is_cleared_access, reduce_url as reduce_access_url, check_person_fact, default_id as default_access_id, is_access_key, parse_access_key, valid_account, valid_address, valid_id as valid_access_id, AccessDiffers, AccessEntry, AccessKey, AccessOutdated, AccessSource, SourceKind, ACCESS_FIELDS, ACCESS_PREFIX, ACCESS_PROTOCOLS, MAX_ACCESS_ID, access_fields, binding_id, is_binding_protocol, valid_aws_instance_id, valid_aws_remote_host, valid_aws_ssm_forward, valid_azure_bastion_forward, valid_gcp_iap_forward, valid_gcp_instance_name, valid_kubernetes_forward, valid_kubernetes_name, valid_kubernetes_namespace, valid_serial_line, valid_serial_port, serial_id, AccessBinding, BINDING_PROTOCOLS};
pub use access_deletion::AccessDeletion;
pub use access_store::BindingInput;
pub use partnerit_systems::{PlacementScope, RecordKind};
pub use scope::{key_fits_kind, rights_in_scope, rights_in_scopes, Limits, Sight};
pub use notes::{person_author, PersonNoteInput};
pub use kb::{named_value, AgentFactInput, AgentFactOutcome, CollectorRun, ConnectionInput, ConnectionOutcome, DocumentWrite, HostHoldings, Kb, NoteInput, PersonFactInput, RunOutcome, StoredDocument};
pub use model::{
    short_id, AgentFact, Catalog, Confidence, Fact, Gone, HostInfo, Note, NoteKind, Origin, Record, Run, Subject, SystemInfo, Target, Value, is_channel_name, AGENT_SOURCE, CONNECTION_COLLECTOR_PREFIX, KNOWN_CHANNELS, PERSON_AUTHOR_PREFIX, is_connection_collector,
    MAX_CURRENT_FACTS_PER_HOST, MAX_KEY_BYTES, MAX_LIST_ITEMS, MAX_LIST_ITEM_BYTES, NOTE_ITEM_BYTES, MAX_TEXT_BYTES, json_bytes, TRUNCATED_MARK,
};
pub use render::NOTES_MARKER;
pub use retract::{RetractedFact, MAX_RETRACT_WHY};
pub use search::{HitKind, Scope, SearchHit, SystemRef, DEFAULT_SEARCH_LIMIT, EXCERPT_CHARS, MAX_SEARCH_LIMIT};
pub use tools::{kb_note, kb_search, kb_system, KbNoteArgs, KbNoteResult, KbSearchArgs, KbSearchResult, KbSystemArgs, KbSystemResult};
