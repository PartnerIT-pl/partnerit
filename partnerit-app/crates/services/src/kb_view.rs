//! The knowledge base as the window's view shows it (stage 4): what is described, the generated documents, the notes
//! and the settings of the collection, with one event when any of it changes. The view itself is a separate interface
//! package; this module is its contract. Nothing here asks the user anything, runs a collector or talks to the server.
//!
//! All commands need the login (`login_required` / `services_stopped`) and work in the standalone work mode. They
//! answer `kb_unavailable` (`data.detail` says what is missing) when the registry, the knowledge base or the
//! knowledge layer is not open. A target is `{kind:"system"|"host", id:<uuid>}`; a bad kind or id is `kb_invalid`
//! (`data.detail`), an id the registry does not know is `kb_unknown_system` / `kb_unknown_host`, anything else
//! (a file that cannot be read or written) is `kb_error` (`data.detail`).
//!
//! # What the page receives instead of a detected secret
//!
//! The knowledge base stores only redacted text, and everything below passes `partnerit_secrets::scan` once more, as the
//! text of the agents' tools does (names go through the same check there). A secret that is found is replaced by its
//! marker `[REDACTED:<type>:<n>]` (the numbers count within one text) and the answer says how many were replaced:
//! `redacted` in a document or a note. The marker never carries any part of the value. The hash and the time of a
//! document are those of the file as stored, so the hash does not change when text is replaced here. Names of systems
//! and hosts are shown the same way, without a count.
//!
//! # Commands
//!
//! - `kb_overview` → `{systems:[SystemEntry], unassigned_hosts:[HostEntry]}`: the systems and hosts that have a
//!   description (a host or system the registry knows but nothing was collected or noted about is not listed).
//!   Systems by name; hosts by name inside a system. A host may be in several systems: it is listed under each system
//!   in which it has a current fact (the facts belong to the host, so it has them in every one) or a note, and
//!   `unassigned_hosts` holds the hosts that have no system.
//!   `SystemEntry = {id, name, prefix, areas:[string], notes, document:DocInfo|null, switches:Switches, hosts:[HostEntry]}`
//!   (`hosts`: the described ones). `HostEntry = {host_id, short_id, machine_name|null, given_name|null, address|null,
//!   system_ids:[uuid], facts, notes, last_collected|null, document:DocInfo|null, switches:Switches}`: `system_ids`
//!   are all the systems of the host in placement order, the same in every entry of it; `facts` are the host's;
//!   `notes` are its notes in the system the entry is under (in `unassigned_hosts`: its unplaced notes);
//!   `last_collected` is the newest complete collector run; `switches` are the effective switches of the host (its own
//!   and those of every system it is in, together), always present.
//!   `DocInfo = {path, sha256, generated_at}`; `Switches = {collection_disabled, disabled_count}`.
//! - `kb_document {kind, id}` → `{kind, id, document_id, name, exists, text|null, redacted, path, sha256|null,
//!   generated_at|null, bytes}`: the generated document (`ARCHITECTURE.md`: the facts with their sources, then the
//!   notes below the marker) as text. `path` is where the file is or will be; when the file was never written
//!   `exists` is false and `text`, `sha256` and `generated_at` are `null`. `sha256` is the digest of the stored file
//!   (the one a `document_regenerated` change carries), `generated_at` the time the file was last written (UTC,
//!   `YYYY-MM-DDTHH:MM:SS.mmmZ`; the file is rewritten only when its content changes), `bytes` its size.
//! - `kb_facts {kind, id}` → `{kind, id, name, hosts:[HostFacts]}`: the facts as data, for a host (one entry) or for a
//!   system (each of its hosts, by name). `HostFacts = {host_id, short_id, machine_name|null, given_name|null, collected:[Collected],
//!   agent:[AgentFact]}`. `Collected = {id, key, value, collector, command, collected_at, confidence:"read"|
//!   "to_confirm", origin|null, redacted}`: the source is the collector, the basis the exact command, the date the first
//!   read of this value. `AgentFact = {id, key, subject, value, basis, protocol, session|null, author, recorded_at,
//!   system_id|null, origin|null, conflict, collected_fact_id|null, redacted}`: the source is the channel (`protocol`),
//!   the session and the author. `conflict` is true when a collector's current fact of the same key has another value
//!   (the one rule the document and the digest use, `AgentFact::conflicts_with`); `collected_fact_id` names that
//!   collected fact (also when the values agree). `value` is a boolean, an integer, a string or a list of strings;
//!   every text passes the secret filter (`redacted` counts the replacements). A host's own agent facts come with
//!   those of each of its systems; for a system, with those of that system's placement. Errors as `kb_document`.
//! - `kb_notes {kind, id, system?}` → `{document_id, notes:[Note]}`, oldest first. `Note = {id, kind:"observation"|
//!   "conclusion", text, basis, author, created_at, refs:[string], origin|null, system_id|null, own, revision, edited_at|null, redacted}`; `author` is
//!   `user:<account>` or `<cli>:<conversation>`; `own` marks the notes of the person who is signed in, which
//!   `kb_note_edit` and `kb_note_delete` take with their `revision` ([`crate::notes`]); `origin` (`{from, device|null, remote_host|null, imported_at}`) is set for a
//!   note imported from the server; `system_id` is the system the note belongs to (`null` for a note written while
//!   the host had no system). For a host without `system`: every note of its current systems and its unplaced notes.
//!   With `system` (a uuid): only its notes in that system; an empty list when the host is not in that system now
//!   (the notes it left there stay stored and show again when it returns); `kb_unknown_system` for a system the
//!   registry does not know. For a system, `system` may be absent or the system itself (anything else is
//!   `kb_invalid`).
//! - `kb_settings_get {kind, id}` → `SettingsView = {kind, id, name, applies_to:[{kind, id}], editable, switches,
//!   effective, by_system:[{id, name, disabled, collection_disabled}], collectors:[{id, platform, purpose,
//!   privileged}]}` with `switches` and `effective` as `{disabled:[collector id], collection_disabled}`.
//!   Owner's decision of 2026-12-10: a host's own switches keep applying after it gets systems. `switches` are the
//!   target's own, the ones `kb_settings_set` writes and the page edits; `effective` are the ones a collection uses,
//!   the union of the host's own and those of every system it is in (for a system, and for a host in no system, the
//!   same as `switches`). `applies_to` lists the targets whose switches make `effective`: a system itself, a host
//!   and then each of its systems in placement order. `by_system` is, for a host, what each of its systems has set
//!   (empty `disabled` and false `collection_disabled`: nothing), in the same order, for the read-only part of the
//!   view that says who switched what off; for a system it is `[]`. `editable` is always true now (kept so a page
//!   that tests it keeps working). `collectors` is the table of every collector the application has, for the page to
//!   list; `disabled` may name an id this build does not know (kept, ignored by the plan).
//! - `kb_settings_set {kind, id, disabled, collectionDisabled}` → the new `SettingsView`. `disabled` is the whole list
//!   of switched-off collector ids (at most 200, each 1 to 100 characters), `collectionDisabled` turns off the
//!   whole collection of the target. On a host it sets the host's own switches, also when the host is in systems.
//!   Takes effect at the next collection (it is read every time). The error `kb_settings_host_in_system` no longer
//!   exists. A change of the switches is written to the audit log as `kb_settings_changed` (`data`: `target_kind`, `target_id`,
//!   `target_name`, `from` and `to`, each `{collection_disabled, disabled}`; the user in the record, the host or system in
//!   its own field); a call that changes nothing writes nothing.
//!
//! # Event
//!
//! `kb_changed`, sent when the knowledge base changes (its change list moved: a collection, a note of an agent or of an
//! import, a regenerated document, a host moved into or out of a system) and after `kb_settings_set`:
//!
//! ```text
//! {"revision":<n>,"kb_seq":<n>,"documents":["system:<uuid>","host:<uuid>",…],"notes":["host:<uuid>",…],
//!  "facts":true|false,"settings":true|false}
//! ```
//!
//! `documents` and `notes` are the document ids whose document was regenerated or that got a note, `facts` says that
//! facts or the placement of a host changed (the counts and `last_collected` of the overview), `settings` that
//! switches changed. `revision` grows with every event, so the page can tell a missed one. The event carries no text;
//! the page asks again for what it shows. The list of changes is polled twice a second; several changes in that time
//! make one event. Nothing is sent for the changes that exist when the services start.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use partnerit_audit::{Context, Event};
use partnerit_feed::partnerit_kb::{collectors, person_author, AgentFact, Catalog, Change, ChangeEvent, Fact, Kb, Note, NoteKind, Run, Target};
use partnerit_feed::partnerit_systems::{Host, RecordKind, Registry, System};
use partnerit_kb_tools::{Settings, SettingsTarget, Switches};
use serde::{Deserialize, Serialize};
use serde_json::json;
use crate::rt;
use crate::ui::{self, UiPort};

use crate::error::ApiError;
use crate::registry::shown;
use crate::workspaces::Places;
use crate::services::Services;

pub const EVENT: &str = "kb_changed";
const POLL: Duration = Duration::from_millis(500);
/// Most collector ids in one `kb_settings_set`, and the longest id.
const MAX_DISABLED: usize = 200;
const MAX_ID_CHARS: usize = 100;

static REVISION: AtomicU64 = AtomicU64::new(0);

pub(crate) fn detail(code: &'static str, text: impl ToString) -> ApiError {
    ApiError::with(code, json!({ "detail": text.to_string() }))
}

// ---- text for the page

/// `text` with every detected secret replaced by its marker, and how many were replaced.
fn passed(text: &str) -> (String, usize) {
    let hits = partnerit_secrets::scan(text).len();
    if hits == 0 {
        (text.to_string(), 0)
    } else {
        (partnerit_secrets::redact(text).text, hits)
    }
}

// ---- the target

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    System,
    Host,
}

impl Kind {
    fn parse(s: &str) -> Result<Kind, ApiError> {
        match s {
            "system" => Ok(Kind::System),
            "host" => Ok(Kind::Host),
            _ => Err(detail("kb_invalid", "kind must be \"system\" or \"host\"")),
        }
    }
}

/// What a command was asked about, found in the registry.
enum Subject {
    System(System),
    Host(Host),
}

impl Subject {
    fn target(&self) -> Result<Target, ApiError> {
        match self {
            Subject::System(s) => Target::system(&s.id),
            Subject::Host(h) => Target::host(&h.id),
        }
        .map_err(|e| detail("kb_invalid", e))
    }

    fn name(&self) -> String {
        match self {
            Subject::System(s) => shown(&s.name),
            Subject::Host(h) => h.shown_name().map_or_else(|| h.short_id(), shown),
        }
    }
}

fn subject(registry: &Registry, kind: &str, id: &str) -> Result<Subject, ApiError> {
    let id = id.trim().to_ascii_lowercase();
    match Kind::parse(kind)? {
        Kind::System => registry.system(&id).map(Subject::System).ok_or_else(|| ApiError::new("kb_unknown_system")),
        Kind::Host => registry.host(&id).map(Subject::Host).ok_or_else(|| ApiError::new("kb_unknown_host")),
    }
}

pub(crate) fn kb_error(e: impl ToString) -> ApiError {
    detail("kb_error", e)
}

// ---- overview

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocInfo {
    pub path: String,
    pub sha256: String,
    pub generated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwitchSummary {
    pub collection_disabled: bool,
    pub disabled_count: usize,
}

impl From<&Switches> for SwitchSummary {
    fn from(s: &Switches) -> Self {
        SwitchSummary { collection_disabled: s.collection_disabled, disabled_count: s.disabled.len() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostEntry {
    pub host_id: String,
    pub short_id: String,
    /// `cluster` or `cloud_account`; absent for a host.
    #[serde(skip_serializing_if = "RecordKind::is_host")]
    pub kind: RecordKind,
    pub machine_name: Option<String>,
    /// The name a person gave the host, shown instead of `machine_name`.
    pub given_name: Option<String>,
    pub address: Option<String>,
    /// Every system of the host, in placement order.
    pub system_ids: Vec<String>,
    /// The workspaces the host is in (those of its systems, or its own while it is in no system), as they are read now.
    pub workspaces: Vec<String>,
    /// The host's own workspace, which counts only while it is in no system.
    pub own_workspace: Option<String>,
    pub facts: usize,
    /// The host's notes in the system the entry is under; its unplaced notes in `unassigned_hosts`.
    pub notes: usize,
    pub last_collected: Option<String>,
    pub document: Option<DocInfo>,
    /// The effective switches of the host: its own and those of every system it is in.
    pub switches: SwitchSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemEntry {
    pub id: String,
    pub name: String,
    pub prefix: String,
    /// The system groups, in the registry's order.
    pub areas: Vec<String>,
    /// The workspace of the system as it is read now; `None` is "No workspace".
    pub workspace: Option<String>,
    pub notes: usize,
    pub document: Option<DocInfo>,
    pub switches: SwitchSummary,
    pub hosts: Vec<HostEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Overview {
    pub systems: Vec<SystemEntry>,
    pub unassigned_hosts: Vec<HostEntry>,
}

fn doc_info(kb: &Kb, target: &Target) -> Result<Option<DocInfo>, ApiError> {
    Ok(kb
        .read_document(target)
        .map_err(kb_error)?
        .map(|d| DocInfo { path: d.path.display().to_string(), sha256: d.sha256, generated_at: d.generated_at }))
}

/// The entry of a host under `system` (`None`: under the hosts that have no system). The facts are the host's, so they
/// count in every system (of a cluster or an account: those of its scope there); the notes are those of the placement,
/// or the unplaced ones.
fn host_entry(kb: &Kb, settings: &Settings, catalog: &Catalog, places: &Places, h: &Host, system: Option<&str>) -> Result<Option<HostEntry>, ApiError> {
    let target = Target::host(&h.id).map_err(kb_error)?;
    let facts = match system {
        Some(s) => kb.facts_in_system(catalog, &h.id, s).map_err(kb_error)?.0.len(),
        None => kb.facts(&h.id).len(),
    };
    let notes = match system {
        Some(s) => kb.notes_in(&target, Some(s)).len(),
        None => kb.host_notes(&h.id, &[]).len(),
    };
    if facts == 0 && notes == 0 {
        return Ok(None);
    }
    let row = crate::registry::host_row(h, &Default::default(), &Default::default()); // only the identity fields are used below: no clones needed
    Ok(Some(HostEntry {
        host_id: row.host_id,
        short_id: row.short_id,
        kind: row.kind,
        machine_name: row.machine_name,
        given_name: row.given_name,
        address: row.address,
        system_ids: row.system_ids,
        workspaces: places.host(&h.id),
        own_workspace: places.own(&h.id),
        facts,
        notes,
        last_collected: kb.runs(&h.id).into_iter().filter(|r| r.complete).map(|r| r.collected_at).max(),
        document: doc_info(kb, &target)?,
        switches: SwitchSummary::from(&settings.effective(&h.id, &h.systems).switches),
    }))
}

/// The systems and hosts that have a description.
pub fn overview(registry: &Registry, kb: &Kb, settings: &Settings) -> Result<Overview, ApiError> {
    let hosts = registry.hosts();
    let catalog = partnerit_feed::catalog_of(registry);
    let places = Places::of(registry);
    let mut systems = Vec::new();
    for s in registry.systems() {
        let target = Target::system(&s.id).map_err(kb_error)?;
        let notes = kb.notes(&target).len();
        let mut mine = Vec::new();
        for h in hosts.iter().filter(|h| h.systems.contains(&s.id)) {
            mine.extend(host_entry(kb, settings, &catalog, &places, h, Some(&s.id))?);
        }
        if notes == 0 && mine.is_empty() {
            continue;
        }
        mine.sort_by_key(|h| (h.given_name.as_deref().or(h.machine_name.as_deref()).unwrap_or("").to_lowercase(), h.host_id.clone()));
        systems.push(SystemEntry {
            name: shown(&s.name),
            prefix: s.prefix.clone(),
            areas: s.areas.clone(),
            workspace: places.system(&s.id),
            notes,
            document: doc_info(kb, &target)?,
            switches: SwitchSummary::from(&settings.switches("", Some(&s.id))),
            hosts: mine,
            id: s.id,
        });
    }
    systems.sort_by_key(|s| (s.name.to_lowercase(), s.id.clone()));
    let mut unassigned_hosts = Vec::new();
    for h in hosts.iter().filter(|h| h.systems.is_empty()) {
        unassigned_hosts.extend(host_entry(kb, settings, &catalog, &places, h, None)?);
    }
    unassigned_hosts.sort_by_key(|h| (h.given_name.as_deref().or(h.machine_name.as_deref()).unwrap_or("").to_lowercase(), h.host_id.clone()));
    Ok(Overview { systems, unassigned_hosts })
}

// ---- document and notes

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentView {
    pub kind: Kind,
    pub id: String,
    pub document_id: String,
    pub name: String,
    pub exists: bool,
    pub text: Option<String>,
    pub redacted: usize,
    pub path: String,
    pub sha256: Option<String>,
    pub generated_at: Option<String>,
    pub bytes: usize,
}

pub fn document(registry: &Registry, kb: &Kb, kind: &str, id: &str) -> Result<DocumentView, ApiError> {
    let subject = subject(registry, kind, id)?;
    let target = subject.target()?;
    let (kind, id) = match &subject {
        Subject::System(s) => (Kind::System, s.id.clone()),
        Subject::Host(h) => (Kind::Host, h.id.clone()),
    };
    let stored = kb.read_document(&target).map_err(kb_error)?;
    let path = kb.document_path(&target).map_err(kb_error)?.display().to_string();
    Ok(match stored {
        Some(d) => {
            let bytes = d.text.len();
            let (text, redacted) = passed(&d.text);
            DocumentView {
                kind,
                id,
                document_id: target.document_id(),
                name: subject.name(),
                exists: true,
                text: Some(text),
                redacted,
                path,
                sha256: Some(d.sha256),
                generated_at: Some(d.generated_at),
                bytes,
            }
        }
        None => DocumentView {
            kind,
            id,
            document_id: target.document_id(),
            name: subject.name(),
            exists: false,
            text: None,
            redacted: 0,
            path,
            sha256: None,
            generated_at: None,
            bytes: 0,
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OriginView {
    pub from: String,
    pub device: Option<String>,
    pub remote_host: Option<String>,
    pub imported_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteView {
    pub id: String,
    pub kind: &'static str,
    pub text: String,
    pub basis: String,
    pub author: String,
    pub created_at: String,
    pub refs: Vec<String>,
    pub origin: Option<OriginView>,
    /// The system the note belongs to; `None` for a note written while the host had no system.
    pub system_id: Option<String>,
    /// Written by the person who is signed in: only these can be changed and deleted (`kb_note_edit`,
    /// `kb_note_delete`, see [`crate::notes`]).
    pub own: bool,
    /// The version the page saw; `kb_note_edit` and `kb_note_delete` take it back.
    pub revision: u32,
    pub edited_at: Option<String>,
    pub redacted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotesView {
    pub document_id: String,
    pub notes: Vec<NoteView>,
}

pub(crate) fn note_view(n: &Note, label: &str) -> NoteView {
    let (text, a) = passed(&n.text);
    let (basis, b) = passed(&n.basis);
    let (author, c) = passed(&n.author);
    let mut redacted = a + b + c;
    let refs = n
        .refs
        .iter()
        .map(|r| {
            let (r, k) = passed(r);
            redacted += k;
            r
        })
        .collect();
    NoteView {
        id: n.id.clone(),
        kind: match n.kind {
            NoteKind::Observation => "observation",
            NoteKind::Conclusion => "conclusion",
        },
        text,
        basis,
        author,
        created_at: n.created_at.clone(),
        refs,
        origin: n.origin.as_ref().map(|o| OriginView {
            from: shown(&o.from),
            device: o.device.clone(),
            remote_host: o.remote_host.clone(),
            imported_at: o.imported_at.clone(),
        }),
        system_id: n.system_id.clone(),
        own: person_author(label).is_ok_and(|me| me == n.author),
        revision: n.revision,
        edited_at: n.edited_at.clone(),
        redacted,
    }
}

/// The notes of a system, or of a host: all that its document shows, or (`system`) those in one system.
pub fn notes(registry: &Registry, kb: &Kb, label: &str, kind: &str, id: &str, system: Option<&str>) -> Result<NotesView, ApiError> {
    let subject = subject(registry, kind, id)?;
    let target = subject.target()?;
    let system = system.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let notes = match (&subject, system.as_deref()) {
        // A host: the notes its document shows (its current systems and unplaced), not those of a system it left.
        (Subject::Host(h), None) => kb.host_notes(&h.id, &h.systems),
        (Subject::Host(h), Some(s)) => {
            registry.system(s).ok_or_else(|| ApiError::new("kb_unknown_system"))?;
            // The notes of a system the host has left stay stored, hidden; they show again when it returns.
            if h.systems.iter().any(|x| x == s) {
                kb.notes_in(&target, Some(s))
            } else {
                Vec::new()
            }
        }
        (Subject::System(_), None) => kb.notes(&target),
        (Subject::System(sys), Some(s)) if sys.id == s => kb.notes(&target),
        (Subject::System(_), Some(_)) => return Err(detail("kb_invalid", "system names a system of a host, not another system")),
    };
    Ok(NotesView { document_id: target.document_id(), notes: notes.iter().map(|n| note_view(n, label)).collect() })
}


// ---- facts

/// A fact a collector read. Its source is the collector, its date the first read of this value, its basis the exact
/// command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectedFactView {
    pub id: String,
    pub key: String,
    /// The value as the collector stored it: a boolean, an integer, a string or a list of strings.
    pub value: serde_json::Value,
    pub collector: String,
    pub command: String,
    pub collected_at: String,
    /// `read`, or `to_confirm` for a value whose meaning could not be checked.
    pub confidence: &'static str,
    pub origin: Option<OriginView>,
    pub redacted: usize,
}

/// A fact an agent recorded (`kb_fact`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentFactView {
    pub id: String,
    pub key: String,
    /// What the fact is about (`os`, `service`, `port`, ...).
    pub subject: &'static str,
    pub value: serde_json::Value,
    /// How the agent learned it.
    pub basis: String,
    /// The channel it came over (`ssh`, `rdp`, `web`, ...).
    pub protocol: String,
    pub session: Option<String>,
    /// `<cli>:<conversation>`.
    pub author: String,
    pub recorded_at: String,
    /// The system of a placement's fact; `None` for a fact of the host itself.
    pub system_id: Option<String>,
    pub origin: Option<OriginView>,
    /// A collector's current fact of the same key has another value (the collected one wins for display).
    pub conflict: bool,
    /// The collector's current fact of the same key, when there is one: find it in the host's `collected`.
    pub collected_fact_id: Option<String>,
    pub redacted: usize,
}

/// The last run of a collector on the host: what the document lists under "Sources".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectorRunView {
    pub collector: String,
    pub command: String,
    pub collected_at: String,
    /// False: the output was cut or not understood, so the run marks no key as gone.
    pub complete: bool,
    pub redacted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostFacts {
    pub host_id: String,
    pub short_id: String,
    pub machine_name: Option<String>,
    /// The name a person gave the host, shown instead of `machine_name`.
    pub given_name: Option<String>,
    pub collected: Vec<CollectedFactView>,
    pub agent: Vec<AgentFactView>,
    /// By collector; also those that found nothing.
    pub runs: Vec<CollectorRunView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FactsView {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    /// One host for a host; every host of the system, with the agents' facts of that system's placement, for a system.
    pub hosts: Vec<HostFacts>,
}

/// A value for the page with every detected secret replaced by its marker, and how many were replaced.
fn passed_value(v: &partnerit_feed::partnerit_kb::Value) -> (serde_json::Value, usize) {
    use partnerit_feed::partnerit_kb::Value;
    match v {
        Value::Bool(b) => (json!(b), 0),
        Value::Int(n) => (json!(n), 0),
        Value::Text(t) => {
            let (t, k) = passed(t);
            (json!(t), k)
        }
        Value::List(l) => {
            let mut k = 0;
            let items: Vec<String> = l
                .iter()
                .map(|i| {
                    let (i, n) = passed(i);
                    k += n;
                    i
                })
                .collect();
            (json!(items), k)
        }
    }
}

fn origin_view(o: &partnerit_feed::partnerit_kb::Origin) -> OriginView {
    OriginView { from: shown(&o.from), device: o.device.clone(), remote_host: o.remote_host.clone(), imported_at: o.imported_at.clone() }
}

fn host_facts(h: &Host, collected: &[Fact], agent: &[AgentFact], runs: Vec<Run>) -> HostFacts {
    use partnerit_feed::partnerit_kb::Confidence;
    let agent = agent
        .iter()
        .map(|f| {
            let same = collected.iter().find(|c| c.key == f.key);
            let (value, a) = passed_value(&f.value);
            let (basis, b) = passed(&f.basis);
            let (author, c) = passed(&f.author);
            AgentFactView {
                id: f.id.clone(),
                key: f.key.clone(),
                subject: f.subject.as_str(),
                value,
                basis,
                protocol: f.protocol.clone(),
                session: f.session.clone(),
                author,
                recorded_at: f.recorded_at.clone(),
                system_id: f.system_id.clone(),
                origin: f.origin.as_ref().map(origin_view),
                // The one rule of the knowledge base, the same as the document's and the digest's.
                conflict: same.is_some_and(|c| f.conflicts_with(c)),
                collected_fact_id: same.map(|c| c.id.clone()),
                redacted: a + b + c,
            }
        })
        .collect();
    let collected = collected
        .iter()
        .map(|f| {
            let (value, a) = passed_value(&f.value);
            let (command, b) = passed(&f.command);
            CollectedFactView {
                id: f.id.clone(),
                key: f.key.clone(),
                value,
                collector: f.collector.clone(),
                command,
                collected_at: f.collected_at.clone(),
                confidence: if f.confidence == Confidence::ToConfirm { "to_confirm" } else { "read" },
                origin: f.origin.as_ref().map(origin_view),
                redacted: a + b,
            }
        })
        .collect();
    let runs = runs
        .into_iter()
        .map(|r| {
            let (command, redacted) = passed(&r.command);
            CollectorRunView { collector: r.collector, command, collected_at: r.collected_at, complete: r.complete, redacted }
        })
        .collect();
    let row = crate::registry::host_row(h, &Default::default(), &Default::default());
    HostFacts { host_id: row.host_id, short_id: row.short_id, machine_name: row.machine_name, given_name: row.given_name, collected, agent, runs }
}

/// The facts of a host, or of every host of a system, as data: those the collectors read and those agents recorded,
/// each with its source, date and basis, and the conflict mark where an agent's fact disagrees with the collected one.
pub fn facts(registry: &Registry, kb: &Kb, kind: &str, id: &str) -> Result<FactsView, ApiError> {
    let subject = subject(registry, kind, id)?;
    let name = subject.name();
    Ok(match &subject {
        Subject::Host(h) => FactsView { kind: Kind::Host, id: h.id.clone(), name, hosts: vec![host_facts(h, &kb.facts(&h.id), &kb.agent_facts(&h.id, &h.systems), kb.runs(&h.id))] },
        Subject::System(s) => {
            let mut hosts: Vec<Host> = registry.hosts().into_iter().filter(|h| h.systems.contains(&s.id)).collect();
            hosts.sort_by_key(|h| (h.shown_name().unwrap_or("").to_lowercase(), h.id.clone()));
            // Like the system's document: the agents' facts of this system's placement and the hosts' own, and of a
            // cluster or an account only what belongs to this system's scope.
            let catalog = partnerit_feed::catalog_of(registry);
            let hosts = hosts.iter().map(|h| kb.facts_in_system(&catalog, &h.id, &s.id).map(|(c, a)| host_facts(h, &c, &a, kb.runs(&h.id))).map_err(kb_error)).collect::<Result<_, _>>()?;
            FactsView { kind: Kind::System, id: s.id.clone(), name, hosts }
        }
    })
}

// ---- settings

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ref {
    pub kind: Kind,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwitchesView {
    pub disabled: Vec<String>,
    pub collection_disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectorView {
    pub id: &'static str,
    pub platform: &'static str,
    pub purpose: &'static str,
    pub privileged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettingsView {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    /// The targets whose switches make `effective`: the system itself, or the host and then each of its systems.
    pub applies_to: Vec<Ref>,
    /// Always true: the switches of a system and of a host (also one in systems) can be set.
    pub editable: bool,
    /// The target's own switches: what `kb_settings_set` writes.
    pub switches: SwitchesView,
    /// What a collection uses: the union of the host's own switches and those of every system it is in.
    pub effective: SwitchesView,
    /// For a host: what each of its systems has set, in placement order (not set: empty and false). Empty for a system.
    pub by_system: Vec<SystemSwitches>,
    pub collectors: Vec<CollectorView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemSwitches {
    pub id: String,
    pub name: String,
    pub disabled: Vec<String>,
    pub collection_disabled: bool,
}

impl From<Switches> for SwitchesView {
    fn from(s: Switches) -> Self {
        SwitchesView { disabled: s.disabled, collection_disabled: s.collection_disabled }
    }
}

/// Where a subject's own switches live: a system's, or a host's (whether or not it is in systems).
fn settings_target(s: &Subject) -> SettingsTarget {
    match s {
        Subject::System(sys) => SettingsTarget::System(sys.id.clone()),
        Subject::Host(h) => SettingsTarget::Host(h.id.clone()),
    }
}

fn settings_view(registry: &Registry, s: &Subject, settings: &Settings) -> SettingsView {
    let (kind, id, own, effective, applies_to, by_system) = match s {
        Subject::System(sys) => {
            let own = settings.switches("", Some(&sys.id));
            (Kind::System, sys.id.clone(), own.clone(), own, vec![Ref { kind: Kind::System, id: sys.id.clone() }], Vec::new())
        }
        Subject::Host(h) => {
            let own = settings.switches(&h.id, None);
            let effective = settings.effective(&h.id, &h.systems).switches;
            let applies_to = std::iter::once(Ref { kind: Kind::Host, id: h.id.clone() })
                .chain(h.systems.iter().map(|s| Ref { kind: Kind::System, id: s.clone() }))
                .collect();
            let by_system = h
                .systems
                .iter()
                .map(|sid| {
                    let sw = settings.switches("", Some(sid));
                    let name = registry.system(sid).map_or_else(|| sid.chars().take(8).collect(), |s| shown(&s.name));
                    SystemSwitches { id: sid.clone(), name, disabled: sw.disabled, collection_disabled: sw.collection_disabled }
                })
                .collect();
            (Kind::Host, h.id.clone(), own, effective, applies_to, by_system)
        }
    };
    SettingsView {
        kind,
        id,
        name: s.name(),
        applies_to,
        editable: true,
        switches: own.into(),
        effective: effective.into(),
        by_system,
        collectors: collectors().iter().map(|c| CollectorView { id: c.id, platform: c.platform.as_str(), purpose: c.purpose, privileged: c.privileged }).collect(),
    }
}

pub fn settings_get(registry: &Registry, settings: &Settings, kind: &str, id: &str) -> Result<SettingsView, ApiError> {
    Ok(settings_view(registry, &subject(registry, kind, id)?, settings))
}

pub fn settings_set(
    registry: &Registry,
    settings: &Settings,
    kind: &str,
    id: &str,
    disabled: Vec<String>,
    collection_disabled: bool,
) -> Result<SettingsView, ApiError> {
    let subject = subject(registry, kind, id)?;
    if disabled.len() > MAX_DISABLED || disabled.iter().any(|d| d.is_empty() || d.chars().count() > MAX_ID_CHARS || d.chars().any(char::is_control)) {
        return Err(detail("kb_invalid", format!("disabled is a list of at most {MAX_DISABLED} collector ids of 1 to {MAX_ID_CHARS} characters")));
    }
    settings.set(&settings_target(&subject), Switches { disabled, collection_disabled }).map_err(kb_error)?;
    Ok(settings_view(registry, &subject, settings))
}

/// The audit record kind of a change of the collection switches of a system or a host. Its `data` holds `target_kind`,
/// `target_id`, `target_name` and `from` / `to`, each `{collection_disabled, disabled}` (collector identifiers only).
pub const SETTINGS_CHANGED: &str = "kb_settings_changed";

/// The `data` of the audit record for a change of a target's own switches, or `None` when nothing changed.
pub fn settings_change(before: &SettingsView, after: &SettingsView) -> Option<serde_json::Value> {
    if before.switches == after.switches {
        return None;
    }
    let switches = |s: &SwitchesView| json!({ "collection_disabled": s.collection_disabled, "disabled": s.disabled });
    Some(json!({
        "target_kind": after.kind,
        "target_id": after.id,
        "target_name": after.name,
        "from": switches(&before.switches),
        "to": switches(&after.switches),
    }))
}

// ---- the event

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Changed {
    pub revision: u64,
    pub kb_seq: u64,
    pub documents: Vec<String>,
    pub notes: Vec<String>,
    pub facts: bool,
    pub settings: bool,
}

/// What the changes after `from` touched; `kb_seq` is the last change's number. The revision is set when it is sent.
pub fn summarise(changes: &[Change]) -> Changed {
    let mut out = Changed { kb_seq: changes.last().map_or(0, |c| c.seq), ..Changed::default() };
    for c in changes {
        match &c.event {
            ChangeEvent::DocumentRegenerated { document_id, .. } => out.documents.push(document_id.clone()),
            ChangeEvent::NoteAdded { document_id, .. } | ChangeEvent::NoteEdited { document_id, .. } | ChangeEvent::NoteDeleted { document_id, .. } => out.notes.push(document_id.clone()),
            ChangeEvent::FactAdded { .. } | ChangeEvent::FactSuperseded { .. } | ChangeEvent::FactGone { .. } | ChangeEvent::AgentFactAdded { .. } | ChangeEvent::HostPlaced { .. } | ChangeEvent::SystemPurged { .. } | ChangeEvent::HostPurged { .. } | ChangeEvent::AccessEntryDeleted { .. } | ChangeEvent::AccessEntryPurged { .. } => {
                out.facts = true
            }
        }
    }
    out.documents.sort();
    out.documents.dedup();
    out.notes.sort();
    out.notes.dedup();
    out
}

pub(crate) fn send(ui: &dyn UiPort, mut event: Changed) {
    event.revision = REVISION.fetch_add(1, Ordering::SeqCst) + 1;
    ui::emit(ui, EVENT, event);
}

/// Sends [`EVENT`] whenever the knowledge base's change list grows, until the task is aborted or the knowledge base is
/// gone. Changes that exist when it starts are not announced.
pub fn watch(ui: Arc<dyn UiPort>, kb: &Arc<Kb>) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(kb);
    let mut seen = kb.last_change();
    rt::spawn(async move {
        let mut tick = tokio::time::interval(POLL);
        loop {
            tick.tick().await;
            let Some(kb) = weak.upgrade() else { return };
            let now = kb.last_change();
            if now == seen {
                continue;
            }
            let from = std::mem::replace(&mut seen, now);
            let changes = rt::spawn_blocking(move || kb.changes_since(from)).await;
            match changes {
                Ok(Ok(changes)) => send(&*ui, summarise(&changes)),
                // The list could not be read: tell the page that something changed.
                _ => send(&*ui, Changed { kb_seq: now, facts: true, ..Changed::default() }),
            }
        }
    })
}

// ---- commands

/// The registry, the knowledge base and the knowledge layer of the open login.
type KbContext = (Arc<Registry>, Arc<Kb>, Arc<partnerit_kb_tools::KnowledgeLayer>);

pub(crate) fn context(services: &Services) -> Result<KbContext, ApiError> {
    let running = services.require_login()?;
    let missing = |what: &str| detail("kb_unavailable", format!("{what} is not open"));
    let registry = running.systems.clone().ok_or_else(|| missing("the registry of hosts and systems"))?;
    let kb = running.kb.clone().ok_or_else(|| missing("the knowledge base"))?;
    let layer = running.knowledge.clone().ok_or_else(|| missing("the knowledge layer"))?;
    Ok((registry, kb, layer))
}

/// The systems and hosts that have a description.
pub async fn kb_overview(services: &Arc<Services>) -> Result<Overview, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb, layer) = context(&services)?;
        overview(&registry, &kb, layer.settings())
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The generated document of a system or a host.
pub async fn kb_document(services: &Arc<Services>, kind: String, id: String) -> Result<DocumentView, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb, _) = context(&services)?;
        document(&registry, &kb, &kind, &id)
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The facts of a system or a host as data (see [`facts`]).
pub async fn kb_facts(services: &Arc<Services>, kind: String, id: String) -> Result<FactsView, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb, _) = context(&services)?;
        facts(&registry, &kb, &kind, &id)
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The notes of a system or a host; for a host, optionally only those in one system.
pub async fn kb_notes(services: &Arc<Services>, kind: String, id: String, system: Option<String>) -> Result<NotesView, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb, _) = context(&services)?;
        notes(&registry, &kb, &services.user_label(), &kind, &id, system.as_deref())
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The switches of the collection of a system or a host.
pub fn kb_settings_get(services: &Arc<Services>, kind: String, id: String) -> Result<SettingsView, ApiError> {
    let (registry, _, layer) = context(&services)?;
    settings_get(&registry, layer.settings(), &kind, &id)
}

/// Sets the own switches of the collection of a system or a host.
pub fn kb_settings_set(services: &Arc<Services>, kind: String, id: String, disabled: Vec<String>, collection_disabled: bool) -> Result<SettingsView, ApiError> {
    let (registry, kb, layer) = context(&services)?;
    let before = settings_get(&registry, layer.settings(), &kind, &id)?;
    let view = settings_set(&registry, layer.settings(), &kind, &id, disabled, collection_disabled)?;
    // The change is already stored; a log that cannot be written must not turn it into an error for the user.
    if let Some(data) = settings_change(&before, &view) {
        let user_id = Some(services.user_label());
        let ctx = match view.kind {
            Kind::System => Context { user_id, system_id: Some(view.id.clone()), ..Context::default() },
            Kind::Host => Context { user_id, host_id: Some(view.id.clone()), ..Context::default() },
        };
        let audit = services.require_login()?.audit().clone();
        if let Err(e) = audit.append(&ctx, Event::Unknown { kind: SETTINGS_CHANGED.into(), data }) {
            eprintln!("[PartnerIT] the change of the collection switches could not be written to the audit log: {e}");
        }
    }
    send(&**services.ui(), Changed { kb_seq: kb.last_change(), settings: true, ..Changed::default() });
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_kb::{CollectorRun, NoteInput};
    use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};
    use partnerit_kb_tools::SETTINGS_FILE;

    const BY: &str = "alice.example";

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        settings: Settings,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let settings = Settings::new(kb.root().join(SETTINGS_FILE));
        Fixture { _dir: dir, registry, kb, settings }
    }

    fn host(registry: &Registry, n: u8, name: &str) -> Host {
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeFingerprint{n}")).unwrap();
        match registry.observe(&Evidence::new(&format!("{name}.example.test"), 22, Some(name), vec![fp])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        }
    }

    fn note(text: &str) -> NoteInput {
        NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "read from the console".into(), author: "claude:conv-example".into(), refs: vec![] }
    }

    fn fake_token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
    }

    /// Facts for a host from the knowledge base's own parser: the identity of a fake Linux machine.
    fn collect(kb: &Kb, host: &Host) {
        let output = include_str!("../../kb/tests/fixtures/linux-handwritten/linux.identity.out");
        let run = CollectorRun { collector: "linux.identity".into(), output: output.to_string(), exit_code: Some(0) };
        kb.record_run(&host.id, &run, None).unwrap();
    }

    #[test]
    fn a_system_lists_only_the_facts_of_its_part_of_a_cluster() {
        use partnerit_feed::partnerit_kb::{AgentFactInput, Subject};
        let f = fixture();
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        let mail = f.registry.create_system("Mail", "mail", &[], BY).unwrap();
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
        let c = f.registry.create_cluster(&seen, "shared", None).unwrap();
        for (s, ns) in [(&shop, "shop-ns"), (&mail, "mail-ns")] {
            f.registry.place(&c.id, &s.id, &partnerit_feed::partnerit_systems::PlacementScope::namespaces([ns])).unwrap();
            let fact = AgentFactInput { subject: Subject::Network, name: None, key: Some(format!("ns[{ns}].purpose")), value: "example".into(), basis: "read with kubectl".into(), protocol: "local".into(), session: None, author: "claude:conv-example".into() };
            f.kb.add_agent_fact(&c.id, None, &fact).unwrap();
        }
        let keys = |kind: &str, id: &str| facts(&f.registry, &f.kb, kind, id).unwrap().hosts[0].agent.iter().map(|a| a.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys("system", &shop.id), ["ns[shop-ns].purpose"]);
        assert_eq!(keys("system", &mail.id), ["ns[mail-ns].purpose"]);
        assert_eq!(keys("host", &c.id).len(), 2, "the record itself shows everything");
    }

    #[test]
    fn only_what_is_described_is_listed() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "db01");
        let c = host(&f.registry, 3, "empty01");
        let shop = f.registry.create_system("Shop", "shop", &["retail".to_string()], BY).unwrap();
        let unused = f.registry.create_system("Unused", "unused", &[], BY).unwrap();
        f.registry.assign(&a.id, &shop.id).unwrap();
        f.registry.assign(&c.id, &shop.id).unwrap();
        f.kb.assign_host(&a.id, &shop.id).unwrap();
        collect(&f.kb, &f.registry.host(&a.id).unwrap());
        collect(&f.kb, &b);
        f.kb.add_note(&Target::host(&b.id).unwrap(), None, &note("The backup runs at night.")).unwrap();

        let o = overview(&f.registry, &f.kb, &f.settings).unwrap();
        assert_eq!(o.systems.len(), 1, "a system without data is not listed: {:?}", o.systems.iter().map(|s| &s.name).collect::<Vec<_>>());
        let s = &o.systems[0];
        assert_eq!((s.id.as_str(), s.prefix.as_str(), s.areas.as_slice()), (shop.id.as_str(), "shop", ["retail".to_string()].as_slice()));
        assert_eq!(s.hosts.len(), 1, "a host without data is not listed");
        assert_eq!(s.hosts[0].host_id, a.id);
        assert!(s.hosts[0].facts > 0 && s.hosts[0].last_collected.is_some());
        assert_eq!(s.hosts[0].system_ids, [shop.id.clone()]);
        assert_eq!(s.hosts[0].switches, SwitchSummary { collection_disabled: false, disabled_count: 0 });
        assert_eq!(o.unassigned_hosts.len(), 1);
        assert_eq!((o.unassigned_hosts[0].host_id.as_str(), o.unassigned_hosts[0].notes), (b.id.as_str(), 1));
        assert_eq!(o.unassigned_hosts[0].switches, SwitchSummary { collection_disabled: false, disabled_count: 0 });
        assert!(o.unassigned_hosts[0].system_ids.is_empty());
        assert!(!o.systems.iter().any(|s| s.id == unused.id));
    }

    #[test]
    fn the_facts_come_as_data_with_the_conflict_the_document_shows() {
        use partnerit_feed::partnerit_kb::{AgentFactInput, Subject};
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        f.registry.assign(&a.id, &shop.id).unwrap();
        f.kb.assign_host(&a.id, &shop.id).unwrap();
        collect(&f.kb, &f.registry.host(&a.id).unwrap());
        let collected = f.kb.facts(&a.id);
        let c = collected.iter().find(|c| c.key == "os.release.pretty_name").expect("the fixture reads the operating system");
        let input = |key: &str, value: &str| AgentFactInput {
            subject: Subject::Os,
            name: None,
            key: Some(key.into()),
            value: value.into(),
            basis: "read from the console".into(),
            protocol: "ssh".into(),
            session: Some("ai-web01".into()),
            author: "claude:conv-example".into(),
        };
        f.kb.add_agent_fact(&a.id, Some(&shop.id), &input("os.release.pretty_name", "Other Linux 1")).unwrap();
        f.kb.add_agent_fact(&a.id, None, &input("os.release.pretty_name", &c.value.display())).unwrap();
        f.kb.add_agent_fact(&a.id, None, &input("custom.note", "only the agent knows")).unwrap();

        let v = facts(&f.registry, &f.kb, "host", &a.id.to_ascii_uppercase()).unwrap();
        assert_eq!((v.kind, v.id.as_str(), v.name.as_str()), (Kind::Host, a.id.as_str(), "web01"));
        let h = &v.hosts[0];
        assert_eq!(h.collected.len(), collected.len());
        // The runs behind them, as the document's sources list them.
        assert_eq!(h.runs.iter().map(|r| (r.collector.clone(), r.command.clone(), r.collected_at.clone(), r.complete)).collect::<Vec<_>>(), f.kb.runs(&a.id).into_iter().map(|r| (r.collector, r.command, r.collected_at, r.complete)).collect::<Vec<_>>());
        assert!(!h.runs.is_empty());
        let cv = h.collected.iter().find(|x| x.key == c.key).unwrap();
        assert_eq!((cv.collector.as_str(), cv.confidence), (c.collector.as_str(), "read"));
        assert!(!cv.command.is_empty() && cv.collected_at.ends_with('Z'));
        assert_eq!(h.agent.len(), 3);
        let in_system = h.agent.iter().find(|x| x.system_id.as_deref() == Some(shop.id.as_str())).unwrap();
        assert!(in_system.conflict && in_system.collected_fact_id.as_deref() == Some(c.id.as_str()));
        assert_eq!((in_system.protocol.as_str(), in_system.session.as_deref()), ("ssh", Some("ai-web01")));
        let agreeing = h.agent.iter().find(|x| x.key == c.key && x.system_id.is_none()).unwrap();
        assert!(!agreeing.conflict && agreeing.collected_fact_id.is_some(), "the same value is not a conflict");
        let alone = h.agent.iter().find(|x| x.key == "custom.note").unwrap();
        assert!(!alone.conflict && alone.collected_fact_id.is_none());
        // The document marks the same fact.
        let doc = f.kb.render(&Target::host(&a.id).unwrap(), &partnerit_feed::catalog_of(&f.registry)).unwrap();
        assert!(doc.contains("**conflict:**"));

        // A system gives its hosts, with the agents' facts of its own placement.
        let sv = facts(&f.registry, &f.kb, "system", &shop.id).unwrap();
        assert_eq!((sv.kind, sv.hosts.len()), (Kind::System, 1));
        assert_eq!(sv.hosts[0].agent.len(), 3);
        assert_eq!(facts(&f.registry, &f.kb, "host", "nope").unwrap_err().code, "kb_unknown_host");
        assert_eq!(facts(&f.registry, &f.kb, "area", &a.id).unwrap_err().code, "kb_invalid");
    }

    #[test]
    fn a_document_comes_with_its_path_hash_and_time() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        collect(&f.kb, &a);
        let missing = document(&f.registry, &f.kb, "host", &a.id).unwrap();
        assert!(!missing.exists && missing.text.is_none() && missing.sha256.is_none() && missing.generated_at.is_none());
        assert!(missing.path.ends_with("ARCHITECTURE.md"), "{}", missing.path);

        let written = f.kb.write_document(&Target::host(&a.id).unwrap(), &partnerit_feed::catalog_of(&f.registry)).unwrap();
        let d = document(&f.registry, &f.kb, "host", &a.id.to_ascii_uppercase()).unwrap();
        assert!(d.exists && d.redacted == 0);
        assert_eq!(d.sha256.as_deref(), Some(written.sha256.as_str()));
        assert_eq!(d.path, written.path.display().to_string());
        assert_eq!(d.document_id, format!("host:{}", a.id));
        assert_eq!(d.name, "web01");
        assert_eq!(d.bytes, d.text.as_ref().unwrap().len());
        assert!(d.text.unwrap().starts_with("# web01"));
        assert!(d.generated_at.unwrap().ends_with('Z'));
    }

    #[test]
    fn a_secret_that_reached_a_document_or_a_note_is_replaced_by_its_marker() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        collect(&f.kb, &a);
        let token = fake_token();
        // Planted past the library's own checks, as a defect or an edited file would.
        let target = Target::host(&a.id).unwrap();
        f.kb.write_document(&target, &partnerit_feed::catalog_of(&f.registry)).unwrap();
        let path = f.kb.document_path(&target).unwrap();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&format!("\nToken in a file: {token}\n"));
        std::fs::write(&path, &text).unwrap();
        let d = document(&f.registry, &f.kb, "host", &a.id).unwrap();
        let shown_text = d.text.unwrap();
        assert!(!shown_text.contains(&token) && shown_text.contains("[REDACTED:"), "{shown_text}");
        assert_eq!(d.redacted, 1);
        assert_ne!(d.sha256.unwrap(), "", "the hash is of the stored file");

        let n = note_view(&Note {
            id: "n1".into(),
            document_id: format!("host:{}", a.id),
            kind: NoteKind::Conclusion,
            text: format!("the key is {token}"),
            basis: "it was in the file".into(),
            author: "claude:conv-example".into(),
            created_at: "2026-12-10T10:00:00.000Z".into(),
            refs: vec![],
            origin: None,
            revision: 0,
            edited_at: None,
            deleted_at: None,
            deleted_by: None,
            deleted_why: None,
            system_id: None,
        }, BY);
        assert!(!n.text.contains(&token) && n.text.contains("[REDACTED:") && n.redacted == 1 && n.kind == "conclusion");
    }

    #[test]
    fn the_notes_are_listed_oldest_first_with_their_author() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        f.kb.add_note(&Target::host(&a.id).unwrap(), None, &note("First.")).unwrap();
        f.kb.add_note(&Target::host(&a.id).unwrap(), None, &note("Second.")).unwrap();
        f.kb.add_note(&Target::system(&shop.id).unwrap(), None, &note("About the system.")).unwrap();
        let n = notes(&f.registry, &f.kb, BY, "host", &a.id, None).unwrap();
        assert_eq!(n.document_id, format!("host:{}", a.id));
        assert_eq!(n.notes.iter().map(|n| n.text.as_str()).collect::<Vec<_>>(), ["First.", "Second."]);
        assert_eq!(n.notes[0].author, "claude:conv-example");
        assert!(n.notes.iter().all(|n| n.system_id.is_none()), "written while the host had no system");
        let s = notes(&f.registry, &f.kb, BY, "system", &shop.id, None).unwrap();
        assert_eq!(s.notes.len(), 1);
        assert_eq!(s.notes[0].system_id.as_deref(), Some(shop.id.as_str()));
        assert_eq!(notes(&f.registry, &f.kb, BY, "system", &shop.id, Some(&shop.id.to_ascii_uppercase())).unwrap().notes.len(), 1);
        assert_eq!(notes(&f.registry, &f.kb, BY, "system", &shop.id, Some(&a.id)).unwrap_err().code, "kb_invalid");
    }

    #[test]
    fn the_notes_of_a_host_in_two_systems_come_with_or_without_a_system() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        let billing = f.registry.create_system("Billing", "billing", &[], BY).unwrap();
        let left = f.registry.create_system("Left", "left", &[], BY).unwrap();
        let t = Target::host(&a.id).unwrap();
        f.kb.add_note(&t, None, &note("Unplaced.")).unwrap();
        for s in [&shop, &billing, &left] {
            f.registry.assign(&a.id, &s.id).unwrap();
        }
        f.kb.assign_host(&a.id, &shop.id).unwrap();
        f.kb.add_note(&t, Some(&shop.id), &note("In the shop.")).unwrap();
        f.kb.add_note(&t, Some(&billing.id), &note("In billing.")).unwrap();
        f.kb.add_note(&t, Some(&left.id), &note("In the system it leaves.")).unwrap();

        // Sorted: notes written within one millisecond have no fixed order between systems.
        let texts = |v: &NotesView| {
            let mut t = v.notes.iter().map(|n| n.text.clone()).collect::<Vec<_>>();
            t.sort();
            t
        };
        let sys_of = |v: &NotesView| v.notes.iter().map(|n| n.system_id.clone()).collect::<Vec<_>>();
        // Without a system: every note of its current systems.
        let all = notes(&f.registry, &f.kb, BY, "host", &a.id, None).unwrap();
        assert_eq!(texts(&all), ["In billing.", "In the shop.", "In the system it leaves.", "Unplaced."]);
        // The unplaced note moved into the first system with the first placement.
        let moved = all.notes.iter().find(|n| n.text == "Unplaced.").unwrap();
        assert_eq!(moved.system_id.as_deref(), Some(shop.id.as_str()));
        // With a system: only that system's.
        let one = notes(&f.registry, &f.kb, BY, "host", &a.id, Some(&billing.id)).unwrap();
        assert_eq!((texts(&one), sys_of(&one)), (vec!["In billing.".to_string()], vec![Some(billing.id.clone())]));
        assert_eq!(texts(&notes(&f.registry, &f.kb, BY, "host", &a.id, Some(&shop.id)).unwrap()), ["In the shop.", "Unplaced."]);

        // It leaves a system: that system's notes are hidden, in both forms, and stay stored.
        f.registry.unassign(&a.id, &left.id).unwrap();
        assert_eq!(texts(&notes(&f.registry, &f.kb, BY, "host", &a.id, None).unwrap()), ["In billing.", "In the shop.", "Unplaced."]);
        assert!(notes(&f.registry, &f.kb, BY, "host", &a.id, Some(&left.id)).unwrap().notes.is_empty());
        assert_eq!(f.kb.notes_in(&t, Some(&left.id)).len(), 1);
        // It returns: they show again.
        f.registry.assign(&a.id, &left.id).unwrap();
        assert_eq!(texts(&notes(&f.registry, &f.kb, BY, "host", &a.id, Some(&left.id)).unwrap()), ["In the system it leaves."]);
        // A system the registry does not know is told apart from one the host is not in.
        let e = notes(&f.registry, &f.kb, BY, "host", &a.id, Some("0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21")).unwrap_err();
        assert_eq!(e.code, "kb_unknown_system");
    }

    #[test]
    fn a_host_in_two_systems_is_listed_under_each_with_its_notes_there() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        let billing = f.registry.create_system("Billing", "billing", &[], BY).unwrap();
        let empty = f.registry.create_system("Empty", "empty", &[], BY).unwrap();
        f.registry.assign(&a.id, &shop.id).unwrap();
        f.registry.assign(&a.id, &billing.id).unwrap();
        f.registry.assign(&a.id, &empty.id).unwrap();
        let t = Target::host(&a.id).unwrap();
        f.kb.add_note(&t, Some(&shop.id), &note("One.")).unwrap();
        f.kb.add_note(&t, Some(&shop.id), &note("Two.")).unwrap();
        f.kb.add_note(&t, Some(&billing.id), &note("Three.")).unwrap();
        // Without facts the host is listed only where it has notes.
        let o = overview(&f.registry, &f.kb, &f.settings).unwrap();
        assert!(o.unassigned_hosts.is_empty());
        let by_name = |n: &str| o.systems.iter().find(|s| s.name == n).unwrap();
        assert_eq!((by_name("Shop").hosts[0].notes, by_name("Billing").hosts[0].notes), (2, 1));
        assert!(o.systems.iter().all(|s| s.name != "Empty"), "no facts and no notes there");
        assert_eq!(by_name("Shop").hosts[0].system_ids, [shop.id.clone(), billing.id.clone(), empty.id.clone()]);

        // With facts the host has them in every system it is in, the empty one included.
        collect(&f.kb, &f.registry.host(&a.id).unwrap());
        let o = overview(&f.registry, &f.kb, &f.settings).unwrap();
        assert_eq!(o.systems.len(), 3);
        for s in &o.systems {
            assert_eq!(s.hosts.len(), 1);
            assert!(s.hosts[0].facts > 0, "the facts belong to the host: {}", s.name);
        }
        let notes_in = |n: &str| o.systems.iter().find(|s| s.name == n).unwrap().hosts[0].notes;
        assert_eq!((notes_in("Shop"), notes_in("Billing"), notes_in("Empty")), (2, 1, 0));
        // Leaving a system hides the host's entry there (the notes stay stored).
        f.registry.unassign(&a.id, &shop.id).unwrap();
        let o = overview(&f.registry, &f.kb, &f.settings).unwrap();
        assert!(o.systems.iter().all(|s| s.name != "Shop" || s.hosts.is_empty()));
    }

    #[test]
    fn a_change_of_the_switches_is_described_for_the_audit_log_and_a_repeat_is_not() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let before = settings_get(&f.registry, &f.settings, "host", &a.id).unwrap();
        let after = settings_set(&f.registry, &f.settings, "host", &a.id, vec!["linux.ports".into()], true).unwrap();
        let data = settings_change(&before, &after).expect("a change");
        assert_eq!(
            data,
            json!({
                "target_kind": "host",
                "target_id": a.id,
                "target_name": "web01",
                "from": { "collection_disabled": false, "disabled": [] },
                "to": { "collection_disabled": true, "disabled": ["linux.ports"] },
            })
        );
        let again = settings_set(&f.registry, &f.settings, "host", &a.id, vec!["linux.ports".into()], true).unwrap();
        assert_eq!(settings_change(&after, &again), None);
    }

    #[test]
    fn wrong_kinds_and_unknown_ids_are_told_apart() {
        let f = fixture();
        let e = document(&f.registry, &f.kb, "area", "x").unwrap_err();
        assert_eq!(e.code, "kb_invalid");
        assert_eq!(document(&f.registry, &f.kb, "system", "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21").unwrap_err().code, "kb_unknown_system");
        assert_eq!(notes(&f.registry, &f.kb, BY, "host", "nope", None).unwrap_err().code, "kb_unknown_host");
        assert_eq!(settings_get(&f.registry, &f.settings, "host", "nope").unwrap_err().code, "kb_unknown_host");
    }

    #[test]
    fn switches_are_read_and_changed_for_a_system_and_an_unassigned_host() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "db01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        f.registry.assign(&a.id, &shop.id).unwrap();

        let v = settings_get(&f.registry, &f.settings, "system", &shop.id).unwrap();
        assert!(v.editable && v.switches.disabled.is_empty() && !v.switches.collection_disabled);
        assert!(v.collectors.iter().any(|c| c.id == "linux.packages" && c.platform == "linux"));
        assert_eq!(v.applies_to, [Ref { kind: Kind::System, id: shop.id.clone() }]);
        assert!(v.by_system.is_empty() && v.effective == v.switches);

        let v = settings_set(&f.registry, &f.settings, "system", &shop.id, vec!["linux.packages".into(), "linux.packages".into()], false).unwrap();
        assert_eq!(v.switches.disabled, ["linux.packages"], "the library keeps a list without repeats");
        assert_eq!(v.effective, v.switches);
        // What the agents' layer reads is the same file.
        assert_eq!(f.settings.switches(&a.id, Some(&shop.id)).disabled, ["linux.packages"]);

        // A host in a system shows its own switches (none), the effective ones (the system's) and who set what.
        let v = settings_get(&f.registry, &f.settings, "host", &a.id).unwrap();
        assert!(v.editable && v.switches.disabled.is_empty() && !v.switches.collection_disabled);
        assert_eq!(v.effective.disabled, ["linux.packages"]);
        assert_eq!(v.applies_to, [Ref { kind: Kind::Host, id: a.id.clone() }, Ref { kind: Kind::System, id: shop.id.clone() }]);
        assert_eq!(v.by_system, [SystemSwitches { id: shop.id.clone(), name: "Shop".into(), disabled: vec!["linux.packages".into()], collection_disabled: false }]);

        // An unassigned host has its own, and the effective ones are the same.
        let v = settings_set(&f.registry, &f.settings, "host", &b.id, vec![], true).unwrap();
        assert!(v.editable && v.switches.collection_disabled && v.effective == v.switches);
        assert_eq!(v.applies_to, [Ref { kind: Kind::Host, id: b.id.clone() }]);
        assert!(v.by_system.is_empty());
        assert!(f.settings.switches(&b.id, None).collection_disabled);
        assert!(!f.settings.effective(&a.id, &[shop.id.clone()]).switches.collection_disabled);
    }

    #[test]
    fn the_switches_of_a_host_in_two_systems_are_the_union_with_their_sources() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        let billing = f.registry.create_system("Billing", "billing", &[], BY).unwrap();
        let quiet = f.registry.create_system("Quiet", "quiet", &[], BY).unwrap();
        for s in [&shop, &billing, &quiet] {
            f.registry.assign(&a.id, &s.id).unwrap();
        }
        settings_set(&f.registry, &f.settings, "system", &shop.id, vec!["linux.packages".into()], false).unwrap();
        settings_set(&f.registry, &f.settings, "system", &billing.id, vec!["linux.ports".into()], false).unwrap();
        // The host's own switches keep applying and are editable although the host is in systems (owner, 2026-12-10).
        let v = settings_set(&f.registry, &f.settings, "host", &a.id, vec!["linux.services".into()], false).unwrap();
        assert!(v.editable);
        assert_eq!(v.switches.disabled, ["linux.services"], "the host's own");
        assert_eq!(v.effective.disabled, ["linux.packages", "linux.ports", "linux.services"], "the union, sorted");
        assert!(!v.effective.collection_disabled);
        assert_eq!(
            v.applies_to.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            [a.id.as_str(), shop.id.as_str(), billing.id.as_str(), quiet.id.as_str()]
        );
        let by: Vec<(&str, &[String], bool)> = v.by_system.iter().map(|s| (s.name.as_str(), s.disabled.as_slice(), s.collection_disabled)).collect();
        assert_eq!(by, [("Shop", &["linux.packages".to_string()][..], false), ("Billing", &["linux.ports".to_string()][..], false), ("Quiet", &[][..], false)]);
        // What the agents' layer computes is the same union.
        assert_eq!(f.settings.effective(&a.id, &[shop.id.clone(), billing.id.clone(), quiet.id.clone()]).switches, Switches { disabled: v.effective.disabled.clone(), collection_disabled: false });

        // One system turns the whole collection off: the host's effective switches say so, its overview entry too.
        settings_set(&f.registry, &f.settings, "system", &quiet.id, vec![], true).unwrap();
        assert!(settings_get(&f.registry, &f.settings, "host", &a.id).unwrap().effective.collection_disabled);
        let t = Target::host(&a.id).unwrap();
        f.kb.add_note(&t, Some(&shop.id), &note("One.")).unwrap();
        let o = overview(&f.registry, &f.kb, &f.settings).unwrap();
        assert_eq!(o.systems[0].hosts[0].switches, SwitchSummary { collection_disabled: true, disabled_count: 3 });
        // The host's own switches stay what the host set.
        assert_eq!(settings_get(&f.registry, &f.settings, "host", &a.id).unwrap().switches.disabled, ["linux.services"]);
    }

    #[test]
    fn a_bad_list_of_collectors_is_refused_and_nothing_is_written() {
        let f = fixture();
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        for bad in [vec![String::new()], vec!["x".repeat(101)], (0..201).map(|i| format!("c{i}")).collect(), vec!["a\nb".into()]] {
            assert_eq!(settings_set(&f.registry, &f.settings, "system", &shop.id, bad, true).unwrap_err().code, "kb_invalid");
        }
        assert!(!f.settings.switches("", Some(&shop.id)).collection_disabled);
        assert!(!f.settings.path().exists());
    }

    #[test]
    fn the_changes_of_the_list_become_one_event() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = f.registry.create_system("Shop", "shop", &[], BY).unwrap();
        f.registry.assign(&a.id, &shop.id).unwrap();
        let before = f.kb.last_change();
        f.kb.assign_host(&a.id, &shop.id).unwrap();
        collect(&f.kb, &f.registry.host(&a.id).unwrap());
        f.kb.add_note(&Target::host(&a.id).unwrap(), Some(&shop.id), &note("One.")).unwrap();
        f.kb.add_note(&Target::host(&a.id).unwrap(), Some(&shop.id), &note("Two.")).unwrap();
        f.kb.write_document(&Target::host(&a.id).unwrap(), &partnerit_feed::catalog_of(&f.registry)).unwrap();
        let changes = f.kb.changes_since(before).unwrap();
        let c = summarise(&changes);
        assert_eq!(c.kb_seq, f.kb.last_change());
        assert!(c.facts && !c.settings);
        assert_eq!(c.notes, [format!("host:{}", a.id)], "two notes of one document are one entry");
        assert_eq!(c.documents, [format!("host:{}", a.id)]);
        assert_eq!(summarise(&[]), Changed::default());
    }
}
