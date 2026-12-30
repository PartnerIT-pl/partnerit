//! The registry of the organisation's systems on the server, as the window uses it (work package 4, job-q45.5): the
//! upload of the local registry (the `registry` source of the feeder, wired in `sync.rs`), and the download side for
//! the dialog "name a new system / attach to an existing one". The dialog itself is a separate interface package; this
//! module gives it the commands and the event below. Nothing here asks the user anything.
//!
//! # Event
//!
//! `registry_host_observed`, sent after a connect recorded a host the registry did not know (a new host record):
//!
//! ```text
//! {"host_id":"<uuid>","machine_name":"web01"|null,"address":"web01.example.test:22",
//!  "lookup":{"state":"known","systems":[Candidate…]} | {"state":"unknown"} | {"state":"not_known_now","reason":"…"}}
//! ```
//!
//! A `Candidate` is `{system_id, name, prefix, areas:[string], collision, local, hosts:[{host_id, machine_name,
//! same_machine_name, last_seen_at, last_seen_by_user, last_seen_by_device}]}` (`partnerit_feed::Candidate`): the systems of
//! the organisation that hold a host with one of this host's fingerprints, with what makes a choice possible.
//! `collision` means the prefix is used by another system (the same machine in another system is information, not a
//! collision; job-1tm.2 adds `placed` to the candidate, true when this host already has that system); `local` means this workstation has the system already. Offline the lookup is `not_known_now` and nothing waits.
//!
//! The payload also has `connected` (false while nobody has connected to the host), `added_by_agent` (an `AddedRow`, see
//! below, or `null`), `added_by_person`, `given_name` and `system_ids`. An agent adds a host without a connection with `kb_add_host` (job-68v7): the event
//! is sent when the host is added (`connected` false), and again at its first connection, when the server can be asked
//! about its fingerprints.
//!
//! `registry_system_added`, sent after an agent created a system (`kb_add_system`): the `SystemHead` of the system.
//!
//! # Commands
//!
//! - `registry_lookup_host {hostId}` → `{host_id, lookup}` as in the event (asks the server again; for a host
//!   recorded earlier, or after `not_known_now`).
//! - `registry_attach_host {hostId, systemId}` → the attach report (`partnerit_feed::AttachReport`): `{system:{id, name,
//!   prefix, areas, created_at, created_by}, created, differs:["name"|"prefix"|"areas"], matched_hosts, unreadable_values,
//!   import:{facts_added, facts_known, facts_older, facts_rejected:[{id, reason}], notes_added, notes_known,
//!   notes_rejected, secrets:[{rule, kind, key}], truncated_values}, system_document:{path, sha256, changed},
//!   host_document:{…}}`. The system is created locally with the server's UUID, name, prefix and areas, the host is
//!   assigned to it, the facts and notes of the matching remote host are imported (marked with their origin) and the
//!   documents are regenerated. Attaching twice changes nothing.
//!
//!   Errors (`ApiError.code`, `data.detail` holds the English reason): `login_required` / `services_stopped` (the
//!   usual ones), `registry_unavailable` (no registry or knowledge base open, or no server address),
//!   `registry_offline` (the server cannot be asked now; nothing changed), `registry_unknown_system`,
//!   `registry_unknown_host`, `registry_invalid` (the server's description failed a check, a secret in the name
//!   included; nothing changed), `registry_prefix_taken` (a local system uses the prefix; `data.prefix`),
//!   `registry_error` (anything else). A host that is in another system is not an error: the attach adds a placement
//!   (a host may be in several systems, epic job-1tm).
//!
//! In the standalone work mode both commands answer `registry_unavailable` and nothing is sent; the event then carries
//! `not_known_now` (the dialog can still name a new system locally).
//!
//! # Local commands (no server needed)
//!
//! Naming a new system and assigning a host to a system of this workstation need no server. They work in the
//! standalone work mode too, and offline. They need the login (the usual `login_required` / `services_stopped`) and
//! the registry (`registry_unavailable` when it is not open). The rules (name, prefix, area) are those of `partnerit-systems`; a
//! host may be in several systems at once (a placement is a pair host and system; nothing is refused because of another
//! placement); the window adds nothing but the secret check of a name. Text of the registry that goes to
//! the page (names, machine names) is shown with a detected secret replaced by its marker `[REDACTED:<type>:<n>]`.
//!
//! - `registry_systems_list` → `[SystemRow]`, the local systems by name, each with its hosts:
//!   `SystemRow = {id, name, prefix, areas:[string], created_at, created_by, hosts:[HostRow]}` and
//!   `HostRow = {host_id, short_id, machine_name|null, address|null, addresses:[string], first_seen, last_seen,
//!   system_ids:[uuid]}` (`address` is the one seen last; the times are `YYYY-MM-DDTHH:MM:SS.mmmZ`; hosts by `last_seen`,
//!   newest first; `system_ids` are all the systems of the host in the order they were added, `[]` for none). A host
//!   in several systems is listed in `hosts` of each of them, as the same `HostRow`. `reachable_from` of a `HostRow` is
//!   `[{instance, host, account, last_connected}]`, the cores the host is reached from, newest connection first
//!   (`host` and `account` are those of the core's computer and account; the core of the payload is this core).
//!   `connected` of a `HostRow` is false while nobody has connected to the host: an agent wrote its address down.
//!   `awaits_identity` is true while no key is known for it: only then its address and machine name can be edited.
//!   `given_name` is the name a person gave the host, to show instead of `machine_name`; `added_by_person` is `{user, at}|null`.
//!   `added_by_agent` of a `HostRow` and a `SystemRow` is `{agent, at, why}|null`: the agent (`<cli>:<conversation id>`)
//!   that added the record, when, and the reason it gave (the agent's text, shown as data).
//! - `registry_systems_observed` → `[SystemHead]`, the latest systems agents created in this login (32 at most, oldest
//!   first), for a page that missed `registry_system_added`.
//! - `registry_hosts_observed` → `[LookupView]`, the latest hosts a connect recorded in this login (32 at most, oldest
//!   first, each once, as the event carried them): the page reads them after a gap in its link, because the event is
//!   sent once.
//! - `registry_hosts_unassigned` → `[HostRow]`, the hosts that have no system (the dialog's candidates), newest first.
//! - `registry_system_create {hostId, name, prefix, areas?}` → `{system:{id, name, prefix, areas, created_at,
//!   created_by}, host:HostRow, documents}`: creates a system (new UUID) and assigns the host to it in one step. The
//!   host is checked first, so a refused host leaves no system behind. `areas` is a list of system groups, `[]` or absent for none. The host
//!   may already be in other systems: the new system is added to them.
//! - `registry_host_assign {hostId, systemId}` → `{system:{…}, host:HostRow, documents}`: adds the system to the
//!   host's systems, whatever other systems it has (a system it already has changes nothing).
//! - `registry_host_unassign {hostId, systemId}` → `{system:{…}|null, host:HostRow, documents}`: takes the host out of
//!   that one system and leaves its other placements; `systemId` is required. `system` is the system the host left
//!   (`null` when the registry does not know it any more). A system the host is not in changes nothing. Issues already
//!   filed in the system's database stay there. The host's notes in that system stay in it, hidden while the host is
//!   out, and show again when it returns; they are never moved or deleted.
//!
//!   `documents` is `{system:{path, sha256, changed}|null, host:{path, sha256, changed}|null, error:string|null}`: the
//!   knowledge base's documents of the affected system (the one the host entered or left) and of the host are
//!   regenerated. The host's facts belong to the host and stay where they are; its unplaced notes (written while it had
//!   no system) move into the system only when that is its first one. A failure there does not undo the assignment:
//!   `error` says why and the documents are regenerated at the next connect or collection. Without a knowledge base
//!   `documents` is `{system:null, host:null, error:null}`.
//!
//!   Errors (`data.detail` holds the English reason where there is one): `registry_unavailable`,
//!   `registry_invalid` (`data.field` names the value: `system name`, `prefix`, `area identifier` (one
//!   wrong group), `areas` (more than 16), `user identifier`; a name that looks like a secret is refused too, nothing stored), `registry_prefix_taken`
//!   (`data.prefix`), `registry_prefix_reserved` (no system has it: it belongs to the issues without a system or to a system
//!   group; `data.prefix`), `registry_unknown_host`, `registry_unknown_system`, `registry_error` (anything else, for example a file
//!   that cannot be written). The error `registry_host_in_other_system` no longer exists.
//!
//! - `registry_system_rename {system, name}` -> `SystemHead`: renames a local system (the name rule of `partnerit-systems`;
//!   a name that looks like a secret is refused). The system's generated document is written again with the new name
//!   when the knowledge base is open (a failure there does not undo the rename). Errors: `system_not_found`,
//!   `registry_invalid` (`data.field` = `system name`), `registry_unavailable`, `registry_error`.
//! - `registry_system_delete {system, confirmName}` -> `{system, unassignedHosts:[hostId], removed:{knowledge, issues}}`:
//!   deletes a system for good (owner's decision, 2026-12-15), whatever it holds. `confirmName` must be the system's
//!   current name exactly (the window has the person type it): otherwise `system_name_mismatch`, and nothing changes.
//!   In this order: the system's issue database is removed (`system_busy` when a `bd` command of this core is running on
//!   it: nothing changed yet); every host is taken out of the system (the hosts stay, in "hosts without a system"); the
//!   registry entry is removed and a tombstone kept, so that no later attach, adoption or upload brings it back; the
//!   system's knowledge (generated document, notes, agents' facts of its placements, the content of its changes) and
//!   its collection settings are removed; the documents of the hosts that left are written again. The registry's change
//!   list carries `host_unassigned` for each host and `system_deleted`, which the synchronisation uploads: the server
//!   then removes what it holds of the system (registry, knowledge, issues) and refuses later items about it.
//!   `removed.knowledge` is true when the knowledge base or the settings held anything of the system, `removed.issues`
//!   when an issue database existed. The audit log gets `system_deleted` (`system_id`, `data.name`, `data.hosts`; no
//!   content). When a step after the registry's fails, the system is deleted all the same: the record has `data.problems` and
//!   `data.failures` as well, and the command answers `registry_error`. Other cores that still hold the system keep their
//!   copy: it is not deleted from a distance, they mark it
//!   ([`crate::server_deleted`]) and their person removes it with this command or keeps it with the next one. Errors:
//!   `system_not_found`, `system_name_mismatch`, `system_busy`, `registry_unavailable`, `registry_error` (`data.detail`).
//! - `registry_system_keep_local {system}` -> `SystemHead`: keeps the copy of a system that was deleted on the server
//!   (`SystemHead.deleted_on_server`) as a local one; a repeat changes nothing. The audit log gets `system_kept_local`. Errors:
//!   `system_not_found`, `system_not_deleted_on_server` (it has no mark, or the server has it again), `registry_unavailable`,
//!   `registry_error`. Windows read their lists again after `kb_changed` with `settings`, as after every change of the registry.
//!
//! What a person adds, edits and deletes by hand is in [`crate::registry_person`].
//!
//! The registry keeps its own change list (`system_created`, `host_assigned`, `host_unassigned`) and the knowledge base
//! records `host_placed` and `document_regenerated`. The audit log gets a record of each change with the person who made it, in
//! the form of [`crate::registry_person`]: `system_added` for a named system, `host_changed` with the systems before and
//! after for a host that joins or leaves one (`target_unplaced` for a cluster or an account), `system_changed` for a new
//! name. Attaching a host to a system of the organisation leaves the same records, the first with `data.adopted`. It is written right after the change is stored, before anything that can still fail, and not when nothing changed.

use std::sync::Arc;

use partnerit_audit::{Context, Event};
use partnerit_feed::partnerit_kb::{DocumentWrite, Kb, Target};
use partnerit_feed::partnerit_systems::{Host, RecordKind, Registry, System};
use partnerit_feed::{AttachError, Lookup};
use partnerit_sync::RegistryClient;
use serde::Serialize;
use serde_json::json;
use crate::rt;
use crate::ui;
use std::sync::Weak;

use crate::error::ApiError;
use crate::registry_person::{announce, host_edits, record_change, system_edits, HOST_CHANGED, SYSTEM_ADDED, SYSTEM_CHANGED};
use crate::services::Services;
use crate::sync::TicketFileTokens;
use crate::workspaces::Places;

pub const OBSERVED_EVENT: &str = "registry_host_observed";
pub const SYSTEM_ADDED_EVENT: &str = "registry_system_added";

/// How many observed hosts the core keeps for `registry_hosts_observed`.
const OBSERVED_KEPT: usize = 32;

/// Remembers an observed host: the latest [`OBSERVED_KEPT`], oldest first, each host once (a newer view replaces it).
pub(crate) fn keep_observed(kept: &mut Vec<LookupView>, view: LookupView) {
    kept.retain(|v| v.host_id != view.host_id);
    kept.push(view);
    let over = kept.len().saturating_sub(OBSERVED_KEPT);
    kept.drain(..over);
}

/// Remembers a system an agent created, as [`keep_observed`] a host.
pub(crate) fn keep_system(kept: &mut Vec<SystemHead>, head: SystemHead) {
    kept.retain(|v| v.id != head.id);
    kept.push(head);
    let over = kept.len().saturating_sub(OBSERVED_KEPT);
    kept.drain(..over);
}

#[derive(Debug, Clone, Serialize)]
pub struct LookupView {
    pub host_id: String,
    /// `cluster` or `cloud_account`; absent for a host. The page asks for the system of a host only: a cluster or an account
    /// is placed with a scope.
    #[serde(skip_serializing_if = "RecordKind::is_host")]
    pub kind: RecordKind,
    pub machine_name: Option<String>,
    pub address: Option<String>,
    pub connected: bool,
    pub added_by_agent: Option<AddedRow>,
    pub added_by_person: Option<PersonRow>,
    pub given_name: Option<String>,
    pub system_ids: Vec<String>,
    pub lookup: Lookup,
}

fn detail(code: &'static str, text: impl ToString) -> ApiError {
    ApiError::with(code, json!({ "detail": text.to_string() }))
}

/// The client and the token source of the login, or why there are none. The standalone work mode has no server: it
/// never builds a client, so nothing is sent.
fn remote(services: &Services) -> Result<(RegistryClient, TicketFileTokens), ApiError> {
    if services.is_standalone() {
        return Err(detail("registry_unavailable", "the standalone work mode does not use a server"));
    }
    let url = services.server_url().ok_or_else(|| detail("registry_unavailable", "the server address is not known"))?;
    let client = RegistryClient::new(&url, partnerit_feed::REMOTE_TIMEOUT).map_err(|e| detail("registry_unavailable", e))?;
    Ok((client, TicketFileTokens::new(services.data_dir())))
}

fn view_of(host: &Host, lookup: Lookup) -> LookupView {
    LookupView {
        host_id: host.id.clone(),
        kind: host.kind,
        machine_name: host.machine_name.clone(),
        address: host.known_addresses().last().map(|a| a.address.clone()),
        // Nobody connects to a cluster: the check that links it is not a connection. `false` makes the page show that an
        // agent added it.
        connected: host.is_host() && !host.not_connected_yet(),
        added_by_agent: host.added_by_agent.as_ref().map(added_row),
        added_by_person: person_row(host),
        given_name: host.given_name.as_deref().map(shown),
        system_ids: host.systems.clone(),
        lookup,
    }
}

fn lookup_blocking(services: &Services, host_id: &str) -> Result<LookupView, ApiError> {
    let running = services.require_login()?;
    // The standalone work mode answers like a missing registry: the lookup is a question to the server.
    if services.is_standalone() {
        return Err(detail("registry_unavailable", "the standalone work mode does not use a server"));
    }
    let systems = running.systems.clone().ok_or_else(|| detail("registry_unavailable", "the registry of hosts and systems is not open"))?;
    let host = systems.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    let lookup = match remote(services) {
        Ok((client, tokens)) => partnerit_feed::lookup_host(&client, &tokens, &systems, &host),
        Err(e) => Lookup::NotKnownNow { reason: e.data["detail"].as_str().unwrap_or("unavailable").to_string() },
    };
    Ok(view_of(&host, lookup))
}

/// Refuses a cluster or a cloud account where a host is needed: nothing opens a session to it or reads its ports.
pub(crate) fn host_only(record: &Host) -> Result<(), String> {
    if record.is_host() {
        Ok(())
    } else {
        Err(format!("{} is a {}, not a host", record.short_id(), record.kind.label()))
    }
}

/// What the server knows about a host of the local registry.
pub async fn registry_lookup_host(services: &Arc<Services>, host_id: String) -> Result<LookupView, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || lookup_blocking(&services, &host_id)).await.map_err(|_| ApiError::new("unknown"))?
}

/// Attaches a host of the local registry to a system of the organisation (see the module documentation).
pub async fn registry_attach_host(services: &Arc<Services>, host_id: String, system_id: String) -> Result<partnerit_feed::AttachReport, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        if services.is_standalone() {
            return Err(detail("registry_unavailable", "the standalone work mode does not use a server"));
        }
        let (Some(systems), Some(kb)) = (running.systems.clone(), running.kb.clone()) else {
            return Err(detail("registry_unavailable", "the registry of hosts and systems or the knowledge base is not open"));
        };
        let (client, tokens) = remote(&services)?;
        let by = services.user_label();
        let attached = noted(&services, None, |note| Ok(attach(&systems, &host_id, &system_id, note, || partnerit_feed::attach_host(&client, &tokens, &systems, &kb, &host_id, &system_id, &by))))?;
        // The system is in the local registry now, so the workspace the organisation gave it can be taken over at once. The
        // attach does not fail for it: the refresh pass asks again.
        if attached.is_ok() && matches!(partnerit_feed::refresh_workspaces(&client, &tokens, &systems), Ok(true)) {
            crate::workspaces::changed(&services);
        }
        // A copy this core has already (a further host is attached to it) gets the mark at once.
        if let Err(AttachError::DeletedOnServer { system, deleted_at }) = &attached {
            services.server_deletions(systems.clone(), running.audit().clone()).deleted(&[(system.clone(), deleted_at.clone())]);
        }
        attached.map_err(|e| match e {
            AttachError::NotKnownNow(r) => detail("registry_offline", r),
            AttachError::UnknownSystem(_) => ApiError::new("registry_unknown_system"),
            AttachError::DeletedOnServer { deleted_at, .. } => ApiError::with("registry_system_deleted_on_server", json!({ "deleted_at": shown(&deleted_at) })),
            AttachError::UnknownHost(_) => ApiError::new("registry_unknown_host"),
            AttachError::Invalid(r) => detail("registry_invalid", r),
            AttachError::Registry(e @ partnerit_feed::partnerit_systems::Error::WrongKind { .. }) => detail("registry_invalid", e),
            AttachError::Registry(partnerit_feed::partnerit_systems::Error::DuplicatePrefix(p)) => ApiError::with("registry_prefix_taken", json!({ "prefix": p })),
            other => detail("registry_error", other),
        })
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// Runs the attaching and notes what it changed in the registry. The changes are read from the registry and not from the
/// result, because the system and the placement are stored before the import, which can still fail.
fn attach<T>(registry: &Registry, host_id: &str, system_id: &str, note: Note<'_>, run: impl FnOnce() -> T) -> T {
    let system_id = system_id.trim().to_ascii_lowercase();
    let (known, host) = (registry.system(&system_id).is_some(), registry.host(host_id));
    let done = run();
    if let Some(s) = registry.system(&system_id).filter(|_| !known) {
        note(SYSTEM_ADDED, Some(&s.id), None, json!({ "name": shown(&s.name), "prefix": s.prefix, "areas": s.areas, "adopted": true }));
    }
    let inside = |h: &Host| h.systems.contains(&system_id);
    if let Some(before) = host.filter(|h| !inside(h) && registry.host(host_id).is_some_and(|now| inside(&now))) {
        note_systems(note, &before, &system_id, |h| h.systems.push(system_id.clone()));
    }
    done
}

/// After a connect recorded a new host: asks the server in the background and sends [`OBSERVED_EVENT`]. Never blocks
/// the connect; offline the event says `not_known_now`.
pub fn announce_new_host(services: &Weak<Services>, host: Host) {
    let services = services.clone();
    rt::spawn(async move {
        let Some(services) = services.upgrade() else { return };
        let ui = services.ui().clone();
        let id = host.id.clone();
        let for_lookup = services.clone();
        let view = rt::spawn_blocking(move || lookup_blocking(&for_lookup, &id)).await;
        let view = match view {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => view_of(&host, Lookup::NotKnownNow { reason: e.code.to_string() }),
            Err(_) => view_of(&host, Lookup::NotKnownNow { reason: "the lookup was interrupted".into() }),
        };
        if let Some(running) = services.running() {
            running.note_observed(view.clone());
        }
        ui::emit(&*ui, OBSERVED_EVENT, view);
    });
}

/// Tells the page about a system an agent created, and keeps it for a page that is away.
pub fn announce_new_system(services: &Weak<Services>, system: &System) {
    let Some(services) = services.upgrade() else { return };
    let places = services.running().and_then(|r| r.systems.as_deref().map(Places::of)).unwrap_or_default();
    let head = head_of(system, &places);
    if let Some(running) = services.running() {
        running.note_system(head.clone());
    }
    ui::emit(&**services.ui(), SYSTEM_ADDED_EVENT, head);
}

// ---- local commands

/// A name of the registry as the page shows it: a detected secret is replaced by its marker.
pub fn shown(s: &str) -> String {
    if partnerit_secrets::scan(s).is_empty() {
        s.to_string()
    } else {
        partnerit_secrets::redact(s).text
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostRow {
    pub host_id: String,
    pub short_id: String,
    /// `cluster` or `cloud_account`; absent for a host.
    #[serde(skip_serializing_if = "RecordKind::is_host")]
    pub kind: RecordKind,
    pub machine_name: Option<String>,
    /// The address seen last.
    pub address: Option<String>,
    pub addresses: Vec<String>,
    /// The ones of `addresses` that only an agent's merge brought: they do nothing until the person decides
    /// ([`crate::host_addresses`]). `address` is none of them.
    pub waiting_addresses: Vec<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// The systems the host is in, in the order they were added.
    pub system_ids: Vec<String>,
    /// The other hosts that share a fingerprint with this one under a different machine name (clones, job-7t6); empty
    /// when there are none.
    pub duplicate_of: Vec<DuplicateRow>,
    /// The cores the host is reached from, the newest connection first (this core's own entry and the ones the server's
    /// shared registry gave); empty while no core has connected to it.
    pub reachable_from: Vec<ReachRow>,
    /// False while nobody has connected to the host (an agent or a person added it by its address).
    pub connected: bool,
    /// No key of the host is known, so its address and machine name can still be edited.
    pub awaits_identity: bool,
    pub added_by_agent: Option<AddedRow>,
    pub added_by_person: Option<PersonRow>,
    /// The name a person gave the host, shown instead of `machine_name`.
    pub given_name: Option<String>,
    /// The workspaces the host is in, as they are read now: those of its systems (each once), or its own while it is in no
    /// system. Empty is "No workspace".
    pub workspaces: Vec<String>,
    /// The host's own workspace, as it is read now; it counts only while the host is in no system.
    pub own_workspace: Option<String>,
}

/// The person who added a host by its address, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersonRow {
    pub user: String,
    pub at: String,
}

fn person_row(h: &Host) -> Option<PersonRow> {
    h.added_by_person.as_ref().map(|p| PersonRow { user: shown(&p.user), at: p.at.clone() })
}

/// Which agent added a record, when, and the reason it gave (its own text: data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddedRow {
    pub agent: String,
    pub at: String,
    pub why: String,
}

fn added_row(a: &partnerit_feed::partnerit_systems::AddedByAgent) -> AddedRow {
    AddedRow { agent: shown(&a.agent), at: a.at.clone(), why: shown(&a.why) }
}

/// One core a host is reached from: the core's instance, the computer and the account it runs under, and the time of
/// its last connection to the host (`YYYY-MM-DDTHH:MM:SS.mmmZ`). The core's own instance is the one in the payload's `core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReachRow {
    pub instance: String,
    pub host: String,
    pub account: String,
    pub last_connected: String,
}

/// One clone of a host: where its keys are duplicated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicateRow {
    pub host_id: String,
    pub machine_name: Option<String>,
    /// The shared fingerprint kinds: `ssh-host-key`, `rdp-certificate`.
    pub kinds: Vec<partnerit_feed::partnerit_systems::FingerprintKind>,
}

/// The clones of every host, computed once (see `Registry::clones`).
pub type Clones = std::collections::HashMap<String, Vec<partnerit_feed::partnerit_systems::CloneOf>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemHead {
    pub id: String,
    pub name: String,
    pub prefix: String,
    /// The system groups, in the order the person gave them (`[]`: none).
    pub areas: Vec<String>,
    pub created_at: String,
    pub created_by: String,
    pub added_by_agent: Option<AddedRow>,
    /// The system came from the server: another person made it, and `created_by` is who attached it here. Absent when the
    /// registry does not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adopted: Option<bool>,
    /// The workspace of the system as it is read now (a deleted one is replaced by the first live one above it); `None` is
    /// "No workspace".
    pub workspace: Option<String>,
    /// The system was deleted on the server and this is the copy of this core: `{deleted_at, kept}`; `kept`: the person decided
    /// to keep it as a local one, without `kept` the decision is open. Absent for every other system.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_on_server: Option<ServerMark>,
}

/// See [`SystemHead::deleted_on_server`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerMark {
    pub deleted_at: String,
    pub kept: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemRow {
    #[serde(flatten)]
    pub system: SystemHead,
    pub hosts: Vec<HostRow>,
}

/// The documents regenerated by an assignment (see the module documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Documents {
    pub system: Option<DocumentWrite>,
    pub host: Option<DocumentWrite>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placement {
    pub system: Option<SystemHead>,
    pub host: HostRow,
    pub documents: Documents,
}

pub fn head_of(s: &System, places: &Places) -> SystemHead {
    SystemHead {
        id: s.id.clone(),
        name: shown(&s.name),
        prefix: s.prefix.clone(),
        areas: s.areas.clone(),
        created_at: s.created_at.clone(),
        created_by: shown(&s.created_by),
        added_by_agent: s.added_by_agent.as_ref().map(added_row),
        adopted: places.adopted(&s.id),
        workspace: places.system(&s.id),
        deleted_on_server: s.deleted_on_server.as_ref().map(|d| ServerMark { deleted_at: d.deleted_at.clone(), kept: d.kept }),
    }
}

pub(crate) fn waiting_addresses(h: &Host) -> Vec<String> {
    h.addresses.iter().filter(|a| a.claimed).map(|a| a.address.clone()).collect()
}

/// `places` says the workspaces; `Places::default()` where the row's workspaces are not used.
pub fn host_row(h: &Host, clones: &Clones, places: &Places) -> HostRow {
    let newest = h.newest_address();
    HostRow {
        host_id: h.id.clone(),
        short_id: h.short_id(),
        kind: h.kind,
        machine_name: h.machine_name.as_deref().map(shown),
        address: newest.map(|a| a.address.clone()),
        addresses: h.addresses.iter().map(|a| a.address.clone()).collect(),
        waiting_addresses: waiting_addresses(h),
        first_seen: h.addresses.iter().map(|a| a.first_seen.clone()).min(),
        last_seen: newest.map(|a| a.last_seen.clone()),
        system_ids: h.systems.clone(),
        duplicate_of: clones
            .get(&h.id)
            .map(|list| list.iter().map(|c| DuplicateRow { host_id: c.host_id.clone(), machine_name: c.machine_name.as_deref().map(shown), kinds: c.kinds.clone() }).collect())
            .unwrap_or_default(),
        reachable_from: {
            let mut list: Vec<ReachRow> =
                h.reachable_from.iter().map(|r| ReachRow { instance: r.instance.clone(), host: shown(&r.host), account: shown(&r.account), last_connected: r.last_connected.clone() }).collect();
            list.sort_by(|a, b| b.last_connected.cmp(&a.last_connected).then_with(|| a.instance.cmp(&b.instance)));
            list
        },
        connected: !h.not_connected_yet(),
        awaits_identity: h.is_host() && h.awaits_identity(),
        added_by_agent: h.added_by_agent.as_ref().map(added_row),
        added_by_person: person_row(h),
        given_name: h.given_name.as_deref().map(shown),
        workspaces: places.host(&h.id),
        own_workspace: places.own(&h.id),
    }
}

fn newest_first(rows: &mut [HostRow]) {
    rows.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.host_id.cmp(&b.host_id)));
}

/// The local systems with their hosts.
pub fn systems_list(registry: &Registry) -> Vec<SystemRow> {
    let hosts = registry.hosts();
    let clones = registry.clones();
    let places = Places::of(registry);
    let mut rows: Vec<SystemRow> = registry
        .systems()
        .iter()
        .map(|s| {
            let mut mine: Vec<HostRow> = hosts.iter().filter(|h| h.systems.contains(&s.id)).map(|h| host_row(h, &clones, &places)).collect();
            newest_first(&mut mine);
            SystemRow { system: head_of(s, &places), hosts: mine }
        })
        .collect();
    rows.sort_by(|a, b| a.system.name.to_lowercase().cmp(&b.system.name.to_lowercase()).then_with(|| a.system.id.cmp(&b.system.id)));
    rows
}

/// The hosts that have no system.
pub fn hosts_unassigned(registry: &Registry) -> Vec<HostRow> {
    let mut rows: Vec<HostRow> = {
        let (clones, places) = (registry.clones(), Places::of(registry));
        registry.hosts().iter().filter(|h| h.systems.is_empty()).map(|h| host_row(h, &clones, &places)).collect()
    };
    newest_first(&mut rows);
    rows
}

/// The page's error for a failure of the registry.
pub fn registry_error(e: partnerit_feed::partnerit_systems::Error) -> ApiError {
    use partnerit_feed::partnerit_systems::Error as E;
    match e {
        E::Invalid { what, reason, .. } => ApiError::with("registry_invalid", json!({ "detail": format!("{what} is not valid: {reason}"), "field": what })),
        E::ReservedPrefix(p) => ApiError::with("registry_prefix_reserved", json!({ "prefix": p })),
        E::DuplicatePrefix(p) => ApiError::with("registry_prefix_taken", json!({ "prefix": p })),
        E::PrefixUsed { prefix, system, name } => ApiError::with("registry_prefix_taken", json!({ "prefix": prefix, "held_by": { "id": system, "name": name } })),
        E::UnknownHost(_) => ApiError::new("registry_unknown_host"),
        e @ E::WrongKind { .. } => detail("registry_invalid", e),
        E::UnknownSystem(_) | E::DeletedSystem(_) => ApiError::new("registry_unknown_system"),
        other => detail("registry_error", other),
    }
}

/// Moves the host's unplaced notes in the knowledge base (when `move_unplaced`; only the first placement does) and
/// regenerates the documents of the host and of `system`.
fn regenerate(registry: &Registry, kb: &Kb, host: &str, system: &str, move_unplaced: bool) -> Documents {
    let run = || -> partnerit_feed::partnerit_kb::Result<Documents> {
        if move_unplaced {
            kb.assign_host(host, system)?;
        }
        let catalog = partnerit_feed::catalog_of(registry);
        let system_doc = kb.write_document(&Target::system(system)?, &catalog)?;
        let host_doc = kb.write_document(&Target::host(host)?, &catalog)?;
        Ok(Documents { system: Some(system_doc), host: Some(host_doc), error: None })
    };
    run().unwrap_or_else(|e| Documents { error: Some(e.to_string()), ..Documents::default() })
}

/// Writes the audit record of a change that is stored: its kind, the system, the host and the data.
pub type Note<'a> = &'a dyn Fn(&str, Option<&str>, Option<&str>, serde_json::Value);

/// The record of a host whose systems changed. The new list is made from the old one: the host may be gone since the change.
fn note_systems(note: Note<'_>, before: &Host, system_id: &str, change: impl FnOnce(&mut Host)) {
    let mut after = before.clone();
    change(&mut after);
    if let Some(data) = host_edits(before, &after) {
        note(HOST_CHANGED, Some(system_id), Some(&before.id), data);
    }
}

/// Adds a placement: the host joins an existing local system, whatever other systems it is in.
pub fn host_assign(registry: &Registry, kb: Option<&Kb>, host_id: &str, system_id: &str, note: Note<'_>) -> Result<Placement, ApiError> {
    let record = registry.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    needs_no_scope(&record)?;
    let first = record.systems.is_empty();
    registry.assign(host_id, system_id).map_err(registry_error)?;
    if !record.systems.iter().any(|s| s == system_id) {
        note_systems(note, &record, system_id, |h| h.systems.push(system_id.to_string()));
    }
    let system = registry.system(system_id).ok_or_else(|| ApiError::new("registry_unknown_system"))?;
    let host = registry.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    let documents = kb.map(|kb| regenerate(registry, kb, host_id, system_id, first)).unwrap_or_default();
    let places = Places::of(registry);
    Ok(Placement { system: Some(head_of(&system, &places)), host: host_row(&host, &registry.clones(), &places), documents })
}

/// An empty scope means the whole cluster or account: that is said (`registry_target_place`), never an omission.
fn needs_no_scope(record: &Host) -> Result<(), ApiError> {
    if record.is_host() {
        return Ok(());
    }
    Err(ApiError::with("registry_scope_required", json!({ "detail": format!("{} is a {}: place it with a scope", record.short_id(), record.kind.label()) })))
}

/// Names a new system and assigns the host to it. The host is checked before anything is created: a cluster or an account
/// would leave a system without it behind.
#[allow(clippy::too_many_arguments)]
pub fn system_create(
    registry: &Registry,
    kb: Option<&Kb>,
    host_id: &str,
    name: &str,
    prefix: &str,
    areas: &[String],
    by: &str,
    note: Note<'_>,
) -> Result<Placement, ApiError> {
    needs_no_scope(&registry.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?)?;
    let system = registry.create_system(name, prefix, areas, by).map_err(registry_error)?;
    note(SYSTEM_ADDED, Some(&system.id), None, json!({ "name": shown(&system.name), "prefix": system.prefix, "areas": system.areas }));
    host_assign(registry, kb, host_id, &system.id, note)
}

/// Takes a host out of one system; its other placements stay.
pub fn host_unassign(registry: &Registry, kb: Option<&Kb>, host_id: &str, system_id: &str, note: Note<'_>) -> Result<Placement, ApiError> {
    let record = registry.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    registry.unassign(host_id, system_id).map_err(registry_error)?;
    if record.systems.iter().any(|s| s == system_id) {
        if record.is_host() {
            note_systems(note, &record, system_id, |h| h.systems.retain(|s| s != system_id));
        } else {
            // The same record as when it is taken out on its own page (`registry_target_unplace`).
            let name = record.given_name.as_deref().or(record.machine_name.as_deref()).map_or_else(|| record.short_id(), shown);
            note(partnerit_kb_tools::person::UNPLACED_KIND, Some(system_id), Some(&record.id), json!({ "name": name }));
        }
    }
    let host = registry.host(host_id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    let system = registry.system(system_id);
    // Nothing moves in the knowledge base: the host's notes in the system it left stay there, unshown, and show again
    // when it returns; its facts belong to the host. Both documents are regenerated without them.
    let documents = match (kb, &system) {
        (Some(kb), Some(_)) => regenerate(registry, kb, host_id, system_id, false),
        _ => Documents::default(),
    };
    let places = Places::of(registry);
    Ok(Placement { system: system.as_ref().map(|s| head_of(s, &places)), host: host_row(&host, &registry.clones(), &places), documents })
}

/// What [`system_delete`] removed (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemDeletion {
    pub system: String,
    pub unassigned_hosts: Vec<String>,
    pub removed: Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Removed {
    pub knowledge: bool,
    pub issues: bool,
}

/// What the audit record of a deleted system needs, and what failed after the registry had deleted it.
pub struct DeletedInfo {
    pub name: String,
    pub failed: Vec<ApiError>,
}

fn io_detail(what: &str, e: impl std::fmt::Display) -> ApiError {
    detail("registry_error", format!("{what}: {e}"))
}

/// Deletes a system (see the module documentation). An error means that it was not deleted; what failed afterwards is in
/// [`DeletedInfo::failed`], for the caller to record and to report. Every store is optional: a store that is not open has nothing to remove.
pub fn system_delete(
    registry: &Registry,
    kb: Option<&Kb>,
    settings: Option<&partnerit_kb_tools::Settings>,
    beads: Option<&partnerit_beads::Beads>,
    system_id: &str,
    confirm_name: &str,
    by: &str,
) -> Result<(SystemDeletion, DeletedInfo), ApiError> {
    let system = registry.system(system_id).ok_or_else(|| ApiError::new("system_not_found"))?;
    if confirm_name.trim() != system.name {
        return Err(ApiError::new("system_name_mismatch"));
    }
    // The issue database first: a command running on it refuses the whole deletion while nothing has changed. The
    // registry's write is the commit point; a failure of it (the disk) after this step leaves the system without its issues.
    let issues = match beads {
        Some(b) => b.remove_system_database(&system.id).map_err(|e| match e {
            partnerit_beads::Error::Busy(_) => ApiError::new("system_busy"),
            other => io_detail("the issue database could not be removed", other),
        })?,
        None => false,
    };
    let deletion = registry.delete_system(&system.id, by).map_err(registry_error)?;
    // Past the commit point an error of one store does not keep the rest from being done.
    let mut failed = Vec::new();
    let mut done = |r: Result<bool, ApiError>| r.unwrap_or_else(|e| {
        failed.push(e);
        false
    });
    let mut knowledge = done(kb.map_or(Ok(false), |kb| kb.delete_system(&system.id).map_err(|e| io_detail("the knowledge of the system could not be removed", e))));
    knowledge |= done(settings.map_or(Ok(false), |s| {
        s.remove(&partnerit_kb_tools::SettingsTarget::System(system.id.clone())).map_err(|e| io_detail("the collection settings could not be removed", e))
    }));
    // The documents of the hosts that left no longer list the system. A failure does not undo the deletion.
    if let Some(kb) = kb {
        let catalog = partnerit_feed::catalog_of(registry);
        for host in &deletion.unassigned_hosts {
            if let Ok(target) = Target::host(host) {
                if let Err(e) = kb.write_document(&target, &catalog) {
                    eprintln!("[PartnerIT] the document of a host that left a deleted system could not be written again: {e}");
                }
            }
        }
    }
    Ok((SystemDeletion { system: system.id, unassigned_hosts: deletion.unassigned_hosts, removed: Removed { knowledge, issues } }, DeletedInfo { name: system.name, failed }))
}

/// Renames a system and writes its document again (a failure of that is only logged).
pub fn system_rename(registry: &Registry, kb: Option<&Kb>, system_id: &str, name: &str, note: Note<'_>) -> Result<SystemHead, ApiError> {
    let before = registry.system(system_id).ok_or_else(|| ApiError::new("system_not_found"))?;
    registry.rename_system(system_id, name).map_err(registry_error)?;
    let system = registry.system(system_id).ok_or_else(|| ApiError::new("system_not_found"))?;
    if let Some(data) = system_edits(&before, &system) {
        note(SYSTEM_CHANGED, Some(system_id), None, data);
    }
    if let (Some(kb), Ok(target)) = (kb, Target::system(system_id)) {
        if let Err(e) = kb.write_document(&target, &partnerit_feed::catalog_of(registry)) {
            eprintln!("[PartnerIT] the document of a renamed system could not be written again: {e}");
        }
    }
    Ok(head_of(&system, &Places::of(registry)))
}

fn local(services: &Services) -> Result<(Arc<Registry>, Option<Arc<Kb>>), ApiError> {
    let running = services.require_login()?;
    let systems = running.systems.clone().ok_or_else(|| detail("registry_unavailable", "the registry of hosts and systems is not open"))?;
    Ok((systems, running.kb.clone()))
}

/// The local systems with their hosts.
pub fn registry_systems_list(services: &Arc<Services>) -> Result<Vec<SystemRow>, ApiError> {
    Ok(systems_list(&local(&services)?.0))
}

/// The latest hosts a connect recorded in this login (what `registry_host_observed` said), oldest first. A window
/// reads them after a gap in its link (`core-events-missed`), because the event is sent once and not replayed.
pub fn registry_hosts_observed(services: &Arc<Services>) -> Result<Vec<LookupView>, ApiError> {
    Ok(services.require_login()?.observed())
}

/// The latest systems agents created in this login, oldest first (as [`registry_hosts_observed`]).
pub fn registry_systems_observed(services: &Arc<Services>) -> Result<Vec<SystemHead>, ApiError> {
    Ok(services.require_login()?.added_systems())
}

/// The hosts no system has yet.
pub fn registry_hosts_unassigned(services: &Arc<Services>) -> Result<Vec<HostRow>, ApiError> {
    Ok(hosts_unassigned(&local(&services)?.0))
}

/// Runs `f` with what writes its audit records. Then, also when `f` failed after a change, the windows are told to read their
/// lists again.
fn noted<T>(services: &Services, kb: Option<&Kb>, f: impl FnOnce(Note<'_>) -> Result<T, ApiError>) -> Result<T, ApiError> {
    let running = services.require_login()?;
    let changed = std::cell::Cell::new(false);
    let done = f(&|kind, system, host, data| {
        changed.set(true);
        record_change(services, &running, kind, system, host, data);
    });
    if changed.get() {
        announce(services, kb);
    }
    done
}

/// Names a new system and assigns the observed host to it (see the module documentation).
pub async fn registry_system_create(services: &Arc<Services>, host_id: String, name: String, prefix: String, areas: Vec<String>) -> Result<Placement, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        noted(&services, kb.as_deref(), |note| system_create(&registry, kb.as_deref(), &host_id, &name, &prefix, &areas, &services.user_label(), note))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// Assigns a host to an existing local system.
pub async fn registry_host_assign(services: &Arc<Services>, host_id: String, system_id: String) -> Result<Placement, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        noted(&services, kb.as_deref(), |note| host_assign(&registry, kb.as_deref(), &host_id, &system_id, note))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// Takes a host out of one system.
pub async fn registry_host_unassign(services: &Arc<Services>, host_id: String, system_id: String) -> Result<Placement, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        noted(&services, kb.as_deref(), |note| host_unassign(&registry, kb.as_deref(), &host_id, &system_id, note))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// Renames a local system.
pub async fn registry_system_rename(services: &Arc<Services>, system: String, name: String) -> Result<SystemHead, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        noted(&services, kb.as_deref(), |note| system_rename(&registry, kb.as_deref(), &system, &name, note))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// Keeps the copy of a system that was deleted on the server as a local one (see the module documentation).
pub fn system_keep_local(registry: &Registry, system: &str, note: Note<'_>) -> Result<SystemHead, ApiError> {
    let before = registry.system(system).ok_or_else(|| ApiError::new("system_not_found"))?;
    if before.deleted_on_server.is_none() {
        return Err(ApiError::new("system_not_deleted_on_server"));
    }
    if registry.keep_local(&before.id).map_err(registry_error)? {
        note(crate::server_deleted::KEPT, Some(&before.id), None, json!({ "name": shown(&before.name) }));
    }
    let system = registry.system(&before.id).ok_or_else(|| ApiError::new("system_not_found"))?;
    Ok(head_of(&system, &Places::of(registry)))
}

/// [`system_keep_local`] for the window.
pub async fn registry_system_keep_local(services: &Arc<Services>, system: String) -> Result<SystemHead, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        noted(&services, kb.as_deref(), |note| system_keep_local(&registry, &system, note))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The audit record of a deleted system: `system_id` of the context, `data.name`, `data.hosts` (the number of hosts that left).
/// When a step after the registry's failed also `data.problems` (how many) and `data.failures` (what, one text each).
pub const SYSTEM_DELETED: &str = "system_deleted";

/// Deletes a system for good (see the module documentation).
pub async fn registry_system_delete(services: &Arc<Services>, system: String, confirm_name: String) -> Result<SystemDeletion, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let (registry, kb) = local(&services)?;
        let running = services.require_login()?;
        let settings = running.knowledge.as_ref().map(|k| k.settings());
        let by = services.user_label();
        let (done, info) = system_delete(&registry, kb.as_deref(), settings, running.beads.as_ref(), &system, &confirm_name, &by)?;
        // The deletion is stored; a log that cannot be written must not turn it into an error for the user.
        let ctx = Context { user_id: Some(by), system_id: Some(done.system.clone()), ..Context::default() };
        let mut data = json!({ "name": info.name, "hosts": done.unassigned_hosts.len() });
        if !info.failed.is_empty() {
            data["problems"] = json!(info.failed.len());
            data["failures"] = info.failed.iter().map(|e| e.data["detail"].clone()).collect();
        }
        if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: SYSTEM_DELETED.into(), data }) {
            eprintln!("[PartnerIT] the record {SYSTEM_DELETED} could not be written to the audit log: {e}");
        }
        if let Some(kb) = &kb {
            crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { kb_seq: kb.last_change(), settings: true, ..Default::default() });
        }
        match info.failed.into_iter().next() {
            Some(e) => Err(e),
            None => Ok(done),
        }
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};

    const BY: &str = "alice.example";

    fn host(registry: &Registry, n: u8, name: &str) -> Host {
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeFingerprint{n}")).unwrap();
        match registry.observe(&Evidence::new(&format!("{name}.example.test"), 22, Some(name), vec![fp])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        Fixture { _dir: dir, registry, kb }
    }

    #[test]
    fn observed_hosts_are_kept_once_each_and_the_latest_are_kept() {
        let view = |id: &str| LookupView { host_id: id.into(), kind: RecordKind::Host, machine_name: None, address: None, connected: true, added_by_agent: None, added_by_person: None, given_name: None, system_ids: vec![], lookup: Lookup::Unknown };
        let mut kept = Vec::new();
        for n in 0..OBSERVED_KEPT + 5 {
            keep_observed(&mut kept, view(&format!("h{n}")));
        }
        assert_eq!(kept.len(), OBSERVED_KEPT);
        assert_eq!(kept[0].host_id, "h5", "the oldest leave first");
        keep_observed(&mut kept, view("h10"));
        assert_eq!(kept.len(), OBSERVED_KEPT, "a host seen again is kept once");
        assert_eq!(kept.last().unwrap().host_id, "h10", "and as the newest");
    }

    #[test]
    fn a_cluster_is_told_from_a_host() {
        let f = fixture();
        let h = host(&f.registry, 1, "web01");
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://web01.example.test:22", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
        let c = f.registry.create_cluster(&seen, "shop", None).unwrap();
        assert!(host_only(&h).is_ok());
        assert!(host_only(&c).unwrap_err().ends_with("is a cluster, not a host"));
        // The page learns the kind; a host's row is what it was.
        let row = |h: &Host| serde_json::to_value(host_row(h, &Default::default(), &Default::default())).unwrap();
        assert_eq!(row(&c)["kind"], json!("cluster"));
        assert!(row(&h).get("kind").is_none());
        // Also in the event of a new record: the page asks for the system of a host, never for a cluster's.
        let observed = |h: &Host| serde_json::to_value(view_of(h, Lookup::Unknown)).unwrap();
        assert_eq!(observed(&c)["kind"], json!("cluster"));
        assert_eq!(observed(&c)["connected"], json!(false));
        assert!(observed(&h).get("kind").is_none());
        // The two are never one machine, and the page gets a code it knows.
        assert_eq!(registry_error(f.registry.merge_hosts(&h.id, &c.id).unwrap_err()).code, "registry_invalid");
        assert_eq!(f.registry.hosts().len(), 2);
    }

    /// The four commands without a log; the records have their own test.
    #[allow(clippy::too_many_arguments)]
    fn system_create(r: &Registry, kb: Option<&Kb>, host: &str, name: &str, prefix: &str, areas: &[String], by: &str) -> Result<Placement, ApiError> {
        super::system_create(r, kb, host, name, prefix, areas, by, &|_, _, _, _| {})
    }
    fn host_assign(r: &Registry, kb: Option<&Kb>, host: &str, system: &str) -> Result<Placement, ApiError> {
        super::host_assign(r, kb, host, system, &|_, _, _, _| {})
    }
    fn host_unassign(r: &Registry, kb: Option<&Kb>, host: &str, system: &str) -> Result<Placement, ApiError> {
        super::host_unassign(r, kb, host, system, &|_, _, _, _| {})
    }
    fn system_rename(r: &Registry, kb: Option<&Kb>, system: &str, name: &str) -> Result<SystemHead, ApiError> {
        super::system_rename(r, kb, system, name, &|_, _, _, _| {})
    }

    /// Attaching a host to a system of the organisation is on record as well, also when the import after it fails, and the page
    /// learns which systems came from the server.
    #[test]
    fn attaching_is_noted_and_the_system_is_known_as_adopted() {
        const SYS: &str = "5e5e5e5e-0000-4000-8000-000000000001";
        let f = fixture();
        let notes = std::cell::RefCell::new(Vec::new());
        let note = |kind: &str, system: Option<&str>, host: Option<&str>, data: serde_json::Value| notes.borrow_mut().push((kind.to_string(), system.map(str::to_string), host.map(str::to_string), data));
        let h = host(&f.registry, 1, "web01");
        let run = || -> Result<(), &str> {
            f.registry.adopt_system(SYS, "Shop", "shop", &["retail".into()], BY).unwrap();
            f.registry.assign(&h.id, SYS).unwrap();
            Err("the import failed")
        };
        assert!(attach(&f.registry, &h.id, &SYS.to_uppercase(), &note, run).is_err());
        assert_eq!(notes.take(), [
            ("system_added".to_string(), Some(SYS.to_string()), None, json!({"name": "Shop", "prefix": "shop", "areas": ["retail"], "adopted": true})),
            ("host_changed".to_string(), Some(SYS.to_string()), Some(h.id.clone()), json!({"changed": ["systems"], "before": {"systems": []}, "systems": [SYS]})),
        ]);
        let _ = attach(&f.registry, &h.id, SYS, &note, run);
        assert!(notes.take().is_empty(), "nothing changed");

        let own = system_create(&f.registry, None, &h.id, "Billing", "bill", &[], BY).unwrap().system.unwrap();
        assert_eq!(own.adopted, Some(false));
        let places = Places::of(&f.registry);
        assert_eq!(head_of(&f.registry.system(SYS).unwrap(), &places).adopted, Some(true));
        assert!(serde_json::to_value(head_of(&f.registry.system(SYS).unwrap(), &Places::default())).unwrap().get("adopted").is_none(), "not known is not said");
    }

    /// Each change is noted once, before what can still fail, and nothing is noted when nothing changed (job-d4r7).
    #[test]
    fn every_change_is_noted_also_when_the_rest_fails() {
        type Record = (String, Option<String>, Option<String>, serde_json::Value);
        let f = fixture();
        let notes = std::cell::RefCell::new(Vec::<Record>::new());
        let note = |kind: &str, system: Option<&str>, host: Option<&str>, data: serde_json::Value| notes.borrow_mut().push((kind.into(), system.map(Into::into), host.map(Into::into), data));
        let taken = || std::mem::take(&mut *notes.borrow_mut());
        let h = host(&f.registry, 1, "web01");

        let shop = super::system_create(&f.registry, None, &h.id, " Shop ", "shop", &["retail".into()], BY, &note).unwrap().system.unwrap();
        let (s, id) = (Some(shop.id.clone()), Some(h.id.clone()));
        assert_eq!(taken(), [
            ("system_added".into(), s.clone(), None, json!({"name": "Shop", "prefix": "shop", "areas": ["retail"]})),
            ("host_changed".into(), s.clone(), id.clone(), json!({"changed": ["systems"], "before": {"systems": []}, "systems": [shop.id]})),
        ]);
        super::host_assign(&f.registry, None, &h.id, &shop.id, &note).unwrap();
        assert!(taken().is_empty(), "it was there already");
        super::host_unassign(&f.registry, None, &h.id, &shop.id, &note).unwrap();
        assert_eq!(taken(), [("host_changed".into(), s.clone(), id, json!({"changed": ["systems"], "before": {"systems": [shop.id]}, "systems": []}))]);
        super::host_unassign(&f.registry, None, &h.id, &shop.id, &note).unwrap();
        super::system_rename(&f.registry, None, &shop.id, "Shop", &note).unwrap();
        assert!(taken().is_empty(), "nothing changed");
        super::system_rename(&f.registry, None, &shop.id, "Web shop", &note).unwrap();
        assert_eq!(taken(), [("system_changed".into(), s.clone(), None, json!({"changed": ["name"], "before": {"name": "Shop"}, "name": "Web shop"}))]);

        // Halfway: the system is there and the host is gone before it could join. The system is on record.
        let gone = |kind: &str, system: Option<&str>, h2: Option<&str>, data: serde_json::Value| {
            note(kind, system, h2, data);
            f.registry.delete_host(&h.id, BY).unwrap();
        };
        assert_eq!(super::system_create(&f.registry, None, &h.id, "Billing", "bill", &[], BY, &gone).unwrap_err().code, "registry_unknown_host");
        assert_eq!(taken().iter().map(|r| (r.0.as_str(), r.3["prefix"].as_str())).collect::<Vec<_>>(), [("system_added", Some("bill"))]);

        // Refused before anything is made: a cluster needs a scope, and the prefix of the general issues is no system's.
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e2"), None).unwrap();
        let c = f.registry.create_cluster(&seen, "shop-cluster", None).unwrap();
        assert_eq!(super::system_create(&f.registry, None, &c.id, "New", "new1", &[], BY, &note).unwrap_err().code, "registry_scope_required");
        let other = host(&f.registry, 2, "db01");
        let (code, data) = code(super::system_create(&f.registry, None, &other.id, "General", "general", &[], BY, &note));
        assert_eq!((code, &data["prefix"]), ("registry_prefix_reserved", &json!("general")));
        assert!(taken().is_empty() && f.registry.systems().len() == 2, "no system was left behind");
    }

    fn code(r: Result<Placement, ApiError>) -> (&'static str, serde_json::Value) {
        let e = r.expect_err("an error was expected");
        (e.code, e.data)
    }

    #[test]
    fn a_new_system_is_named_and_the_host_goes_into_it() {
        let f = fixture();
        let h = host(&f.registry, 1, "web01");
        assert_eq!(hosts_unassigned(&f.registry).len(), 1);
        let p = system_create(&f.registry, Some(&f.kb), &h.id, " Example shop ", "shop", &["retail".to_string()], BY).unwrap();
        let system = p.system.unwrap();
        assert_eq!((system.name.as_str(), system.prefix.as_str(), system.areas.as_slice()), ("Example shop", "shop", ["retail".to_string()].as_slice()));
        assert_eq!(p.host.system_ids, [system.id.clone()]);
        assert_eq!(p.documents.error, None);
        assert!(p.documents.system.is_some() && p.documents.host.is_some());
        assert!(hosts_unassigned(&f.registry).is_empty());
        let list = systems_list(&f.registry);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].hosts.len(), 1);
        assert_eq!(list[0].hosts[0].machine_name.as_deref(), Some("web01"));
        assert_eq!(list[0].hosts[0].address.as_deref(), Some("web01.example.test:22"));
        // The host's document is the host's own, whatever systems it is in (layout 2 of the knowledge base).
        assert!(p.documents.host.unwrap().path.starts_with(f.kb.root().join("hosts").join(&h.id)));
        assert!(p.documents.system.unwrap().path.starts_with(f.kb.root().join("systems").join(&system.id)));
    }

    #[test]
    fn a_refused_creation_leaves_no_system_behind() {
        let f = fixture();
        let h = host(&f.registry, 1, "web01");
        let (c, d) = code(system_create(&f.registry, None, &h.id, "Shop", "Bad Prefix", &[], BY));
        assert_eq!(c, "registry_invalid");
        assert_eq!(d["field"], "prefix");
        assert!(d["detail"].as_str().unwrap().contains("prefix"));
        let (c, _) = code(system_create(&f.registry, None, &h.id, "  ", "shop", &[], BY));
        assert_eq!(c, "registry_invalid");
        let (c, d) = code(system_create(&f.registry, None, &h.id, "Shop", "shop", &["Not An Area".to_string()], BY));
        assert_eq!((c, d["field"].as_str()), ("registry_invalid", Some("area identifier")));
        let (c, _) = code(system_create(&f.registry, None, "no-such-host", "Shop", "shop", &[], BY));
        assert_eq!(c, "registry_unknown_host");
        assert!(f.registry.systems().is_empty(), "nothing was created");
        assert_eq!(hosts_unassigned(&f.registry).len(), 1);
    }

    #[test]
    fn a_secret_in_a_name_is_refused_and_not_stored() {
        let f = fixture();
        let h = host(&f.registry, 1, "web01");
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let (c, d) = code(system_create(&f.registry, None, &h.id, &format!("shop {token}"), "shop", &[], BY));
        assert_eq!(c, "registry_invalid");
        assert!(!d.to_string().contains(&token));
        assert!(f.registry.systems().is_empty());
    }

    #[test]
    fn the_prefix_of_another_system_is_taken() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "web02");
        system_create(&f.registry, None, &a.id, "Shop", "shop", &[], BY).unwrap();
        let (c, d) = code(system_create(&f.registry, None, &b.id, "Other", "shop", &[], BY));
        assert_eq!((c, d["prefix"].as_str()), ("registry_prefix_taken", Some("shop")));
        assert_eq!(f.registry.systems().len(), 1);
    }

    #[test]
    fn a_host_is_assigned_to_an_existing_system_and_unassigned_from_it() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "db01");
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        let p = host_assign(&f.registry, Some(&f.kb), &b.id, &shop.id).unwrap();
        assert_eq!(p.host.system_ids, [shop.id.clone()]);
        assert_eq!(systems_list(&f.registry)[0].hosts.len(), 2);
        // Again: no change, no error.
        host_assign(&f.registry, Some(&f.kb), &b.id, &shop.id).unwrap();

        let p = host_unassign(&f.registry, Some(&f.kb), &b.id, &shop.id).unwrap();
        assert_eq!(p.system.unwrap().id, shop.id);
        assert!(p.host.system_ids.is_empty());
        assert_eq!(p.documents.error, None);
        assert_eq!(systems_list(&f.registry).iter().find(|s| s.system.id == shop.id).unwrap().hosts.len(), 1);
        assert_eq!(hosts_unassigned(&f.registry)[0].host_id, b.id);
        // Leaving a system the host is not in changes nothing and is not an error.
        host_unassign(&f.registry, Some(&f.kb), &b.id, &shop.id).unwrap();
        host_unassign(&f.registry, Some(&f.kb), &host(&f.registry, 3, "app01").id, &shop.id).unwrap();
    }

    #[test]
    fn a_host_in_two_systems_keeps_the_other_when_it_leaves_one() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "db01");
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        let other = f.registry.create_system("Other", "other", &[], BY).unwrap();
        // A second system for a host that has one: no refusal; the placements are in the order they were added.
        let p = host_assign(&f.registry, Some(&f.kb), &a.id, &other.id).unwrap();
        assert_eq!(p.host.system_ids, [shop.id.clone(), other.id.clone()]);
        assert_eq!(p.documents.error, None);
        assert!(p.documents.system.unwrap().path.starts_with(f.kb.root().join("systems").join(&other.id)));
        for s in &systems_list(&f.registry) {
            assert_eq!(s.hosts.len(), 1, "the host is under each of its systems: {}", s.system.name);
            assert_eq!(s.hosts[0].host_id, a.id);
            assert_eq!(s.hosts[0].system_ids, [shop.id.clone(), other.id.clone()]);
        }
        assert_eq!(hosts_unassigned(&f.registry).iter().map(|h| h.host_id.clone()).collect::<Vec<_>>(), [b.id.clone()]);

        let p = host_unassign(&f.registry, Some(&f.kb), &a.id, &shop.id).unwrap();
        assert_eq!(p.host.system_ids, [other.id.clone()]);
        let list = systems_list(&f.registry);
        assert!(list.iter().find(|s| s.system.id == shop.id).unwrap().hosts.is_empty());
        assert_eq!(list.iter().find(|s| s.system.id == other.id).unwrap().hosts.len(), 1);
        // And back: the placement returns at the end of the list.
        let p = host_assign(&f.registry, Some(&f.kb), &a.id, &shop.id).unwrap();
        assert_eq!(p.host.system_ids, [other.id.clone(), shop.id.clone()]);
    }

    #[test]
    fn a_new_system_can_be_named_for_a_host_that_already_has_one() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        let p = system_create(&f.registry, Some(&f.kb), &a.id, "Billing", "billing", &[], BY).unwrap();
        let billing = p.system.unwrap();
        assert_eq!(p.host.system_ids, [shop.id.clone(), billing.id.clone()]);
        assert_eq!(p.documents.error, None);
        assert_eq!(f.registry.systems().len(), 2);
    }

    #[test]
    fn unplaced_notes_move_into_the_first_system_only() {
        use partnerit_feed::partnerit_kb::{NoteInput, NoteKind};
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let input = NoteInput { kind: NoteKind::Observation, text: "Seen at night.".into(), basis: "console".into(), author: "claude:conv-example".into(), refs: vec![] };
        let t = Target::host(&a.id).unwrap();
        f.kb.add_note(&t, None, &input).unwrap();
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        let other = f.registry.create_system("Other", "other", &[], BY).unwrap();
        host_assign(&f.registry, Some(&f.kb), &a.id, &other.id).unwrap();
        assert_eq!(f.kb.notes_in(&t, Some(&shop.id)).len(), 1);
        assert!(f.kb.notes_in(&t, Some(&other.id)).is_empty());
        assert!(f.kb.notes_in(&t, None).is_empty());
        // The note stays with the system the host leaves, hidden, and is shown again when it returns.
        host_unassign(&f.registry, Some(&f.kb), &a.id, &shop.id).unwrap();
        assert_eq!(f.kb.notes_in(&t, Some(&shop.id)).len(), 1);
        assert!(f.kb.host_notes(&a.id, &[other.id.clone()]).is_empty());
        host_assign(&f.registry, Some(&f.kb), &a.id, &shop.id).unwrap();
        assert_eq!(f.kb.host_notes(&a.id, &[other.id.clone(), shop.id.clone()]).len(), 1);
    }

    #[test]
    fn unknown_ids_and_a_missing_knowledge_base() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let (c, _) = code(host_assign(&f.registry, None, &a.id, "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21"));
        assert_eq!(c, "registry_unknown_system");
        let (c, _) = code(host_assign(&f.registry, None, "nope", "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21"));
        assert_eq!(c, "registry_unknown_host");
        let (c, _) = code(host_unassign(&f.registry, None, "nope", "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21"));
        assert_eq!(c, "registry_unknown_host");
        let p = system_create(&f.registry, None, &a.id, "Shop", "shop", &[], BY).unwrap();
        assert_eq!(p.documents, Documents::default());
    }

    #[test]
    fn clones_are_marked_in_the_lists_with_the_names_and_kinds_of_the_others() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        // A second host with the same key under another name, as the human's "it is another machine" creates it.
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap();
        let b = f.registry.create_host(&Evidence::new("web02.example.test", 22, Some("web02"), vec![fp])).unwrap();
        let lone = host(&f.registry, 2, "db01");
        let rows = hosts_unassigned(&f.registry);
        let of = |id: &str| rows.iter().find(|r| r.host_id == id).unwrap().duplicate_of.clone();
        assert_eq!(of(&a.id), vec![DuplicateRow { host_id: b.id.clone(), machine_name: Some("web02".into()), kinds: vec![FingerprintKind::SshHostKey] }]);
        assert_eq!(of(&b.id)[0].host_id, a.id, "each lists the other");
        assert!(of(&lone.id).is_empty());
        let json = serde_json::to_value(&rows.iter().find(|r| r.host_id == a.id).unwrap()).unwrap();
        assert_eq!(json["duplicate_of"][0]["kinds"], serde_json::json!(["ssh-host-key"]));
        // The same rows come with the systems list.
        let p = system_create(&f.registry, None, &a.id, "Shop", "shop", &[], BY).unwrap();
        assert_eq!(p.host.duplicate_of.len(), 1);
        assert_eq!(systems_list(&f.registry)[0].hosts[0].duplicate_of[0].host_id, b.id);
    }

    #[test]
    fn a_system_is_deleted_with_its_knowledge_after_its_name_is_typed() {
        use partnerit_feed::partnerit_kb::{NoteInput, NoteKind};
        use partnerit_kb_tools::{Settings, SettingsTarget, Switches, SETTINGS_FILE};
        let f = fixture();
        let settings = Settings::new(f.kb.root().join(SETTINGS_FILE));
        let a = host(&f.registry, 1, "web01");
        let b = host(&f.registry, 2, "db01");
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        host_assign(&f.registry, Some(&f.kb), &b.id, &shop.id).unwrap();
        let other = f.registry.create_system("Other", "other", &[], BY).unwrap();
        host_assign(&f.registry, Some(&f.kb), &a.id, &other.id).unwrap();
        let input = NoteInput { kind: NoteKind::Conclusion, text: "nginx terminates TLS.".into(), basis: "config".into(), author: "claude:conv-example".into(), refs: vec![] };
        f.kb.add_note(&Target::host(&a.id).unwrap(), Some(&shop.id), &input).unwrap();
        settings.set(&SettingsTarget::System(shop.id.clone()), Switches { disabled: vec!["linux.packages".into()], collection_disabled: false }).unwrap();
        let system_dir = f.kb.root().join("systems").join(&shop.id);
        assert!(system_dir.is_dir());

        // Not the name, not the system: refused with nothing changed.
        let e = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, &shop.id, "shop", BY).err().unwrap();
        assert_eq!(e.code, "system_name_mismatch");
        let e = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, &shop.id, "", BY).err().unwrap();
        assert_eq!(e.code, "system_name_mismatch");
        let e = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21", "Shop", BY).err().unwrap();
        assert_eq!(e.code, "system_not_found");
        assert_eq!(f.registry.systems().len(), 2);
        assert!(system_dir.is_dir());
        assert!(!f.registry.is_deleted(&shop.id));

        let (done, info) = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, &shop.id, " Shop ", BY).unwrap();
        assert_eq!(done.system, shop.id);
        assert_eq!(done.unassigned_hosts, [a.id.clone(), b.id.clone()]);
        assert_eq!(done.removed, Removed { knowledge: true, issues: false });
        assert_eq!(info.name, "Shop");
        let json = serde_json::to_value(&done).unwrap();
        assert_eq!(json["unassignedHosts"].as_array().unwrap().len(), 2);
        assert_eq!(json["removed"], serde_json::json!({"knowledge": true, "issues": false}));
        assert!(!system_dir.exists());
        assert_eq!(settings.switches(&a.id, Some(&shop.id)), Switches::default());
        // The registry: the system is gone, its hosts stay, the host in another system keeps that.
        assert_eq!(systems_list(&f.registry).iter().map(|s| s.system.id.clone()).collect::<Vec<_>>(), [other.id.clone()]);
        assert_eq!(f.registry.host(&a.id).unwrap().systems, [other.id.clone()]);
        assert_eq!(hosts_unassigned(&f.registry).iter().map(|h| h.host_id.clone()).collect::<Vec<_>>(), [b.id.clone()]);
        // Again: gone.
        let e = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, &shop.id, "Shop", BY).err().unwrap();
        assert_eq!(e.code, "system_not_found");
        // The host's document no longer names the system.
        let doc = f.kb.read_document(&Target::host(&b.id).unwrap()).unwrap();
        if let Some(doc) = doc {
            assert!(!doc.text.contains("Shop"), "{}", doc.text);
        }
        // An error of the knowledge base is reported, and the settings go all the same.
        let next = system_create(&f.registry, Some(&f.kb), &b.id, "CRM", "crm", &[], BY).unwrap().system.unwrap();
        f.kb.add_note(&Target::host(&b.id).unwrap(), Some(&next.id), &input).unwrap();
        settings.set(&SettingsTarget::System(next.id.clone()), Switches { disabled: vec!["linux.packages".into()], collection_disabled: false }).unwrap();
        let obstacle = f.kb.root().join("changes.jsonl.tmp");
        std::fs::create_dir(&obstacle).unwrap();
        let e = system_delete(&f.registry, Some(&f.kb), Some(&settings), None, &next.id, "CRM", BY).unwrap().1.failed.remove(0);
        assert!(e.code == "registry_error" && serde_json::to_string(&e).unwrap().contains("the knowledge of the system"), "{e:?}");
        assert_eq!(settings.switches(&b.id, Some(&next.id)), Switches::default());
        std::fs::remove_dir(&obstacle).unwrap();
        // A new system may reuse the prefix.
        system_create(&f.registry, Some(&f.kb), &b.id, "Shop again", "shop", &[], BY).unwrap();
    }

    #[test]
    fn a_system_without_stores_is_deleted_and_a_rename_changes_the_name_and_the_document() {
        let f = fixture();
        let a = host(&f.registry, 1, "web01");
        let shop = system_create(&f.registry, Some(&f.kb), &a.id, "Shop", "shop", &[], BY).unwrap().system.unwrap();
        let head = system_rename(&f.registry, Some(&f.kb), &shop.id, " Example shop ").unwrap();
        assert_eq!((head.id.as_str(), head.name.as_str()), (shop.id.as_str(), "Example shop"));
        assert_eq!(f.registry.system(&shop.id).unwrap().name, "Example shop");
        let doc = f.kb.read_document(&Target::system(&shop.id).unwrap()).unwrap().unwrap();
        assert!(doc.text.contains("Example shop"), "{}", doc.text);
        assert_eq!(system_rename(&f.registry, None, "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21", "X").err().unwrap().code, "system_not_found");
        assert_eq!(system_rename(&f.registry, None, &shop.id, "  ").err().unwrap().code, "registry_invalid");
        // The old name no longer confirms; the new one does. No stores: nothing to remove, the registry still changes.
        assert_eq!(system_delete(&f.registry, None, None, None, &shop.id, "Shop", BY).err().unwrap().code, "system_name_mismatch");
        let (done, _) = system_delete(&f.registry, None, None, None, &shop.id, "Example shop", BY).unwrap();
        assert_eq!(done.removed, Removed { knowledge: false, issues: false });
        assert!(f.registry.systems().is_empty());
    }

    #[test]
    fn the_cores_a_host_is_reached_from_come_with_its_row_newest_first() {
        let f = fixture();
        let h = host(&f.registry, 1, "web01");
        let entry = |i: &str, at: &str| partnerit_feed::partnerit_systems::Reach { instance: i.into(), host: format!("pc-{i}"), account: "account-fake".into(), last_connected: at.into() };
        f.registry.merge_reach(&h.id, &[entry("core-old", "2026-12-01T10:00:00.000Z"), entry("core-new", "2026-12-02T10:00:00.000Z")]).unwrap();
        let rows = hosts_unassigned(&f.registry);
        let row = rows.iter().find(|r| r.host_id == h.id).unwrap();
        assert_eq!(row.reachable_from.iter().map(|r| r.instance.as_str()).collect::<Vec<_>>(), ["core-new", "core-old"]);
        let json = serde_json::to_value(row).unwrap();
        assert_eq!(json["reachable_from"][0], serde_json::json!({"instance": "core-new", "host": "pc-core-new", "account": "account-fake", "last_connected": "2026-12-02T10:00:00.000Z"}));
    }

    #[test]
    fn what_an_agent_added_is_marked_until_the_first_connection() {
        use partnerit_feed::partnerit_systems::{HostAddition, SystemAddition};
        let f = fixture();
        let agent = "claude:conv-example";
        let SystemAddition::Created(s) = f.registry.create_system_by_agent("Shop", "shop", &[], agent, "The user's shop.", false).unwrap() else { panic!() };
        let HostAddition::Created(h) = f.registry.add_host_by_agent("web01.example.test", 22, Some("web01"), agent, "From the inventory.", false).unwrap() else { panic!() };
        f.registry.assign(&h.id, &s.id).unwrap();
        let row = &systems_list(&f.registry)[0];
        assert_eq!(row.system.created_by, agent);
        let json = serde_json::to_value(row).unwrap();
        assert_eq!(json["added_by_agent"]["why"], "The user's shop.");
        assert_eq!((&json["hosts"][0]["connected"], &json["hosts"][0]["added_by_agent"]["agent"]), (&json!(false), &json!(agent)));
        let view = serde_json::to_value(view_of(&f.registry.host(&h.id).unwrap(), Lookup::Unknown)).unwrap();
        assert_eq!((&view["connected"], &view["system_ids"]), (&json!(false), &json!([s.id])));
        // The first connection: connected, and still the agent's record.
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint7").unwrap();
        f.registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap();
        let row = host_row(&f.registry.host(&h.id).unwrap(), &f.registry.clones(), &Places::of(&f.registry));
        assert!(row.connected && row.added_by_agent.is_some());
        // A cluster that an agent linked is announced too, although the check that linked it recorded this core's reach.
        let mut cluster = f.registry.host(&h.id).unwrap();
        cluster.kind = partnerit_feed::partnerit_systems::RecordKind::Cluster;
        assert!(!cluster.not_connected_yet() && !view_of(&cluster, Lookup::Unknown).connected);
        // A person's system has no such mark.
        f.registry.create_system("Other", "other", &[], BY).unwrap();
        assert!(systems_list(&f.registry).iter().find(|r| r.system.prefix == "other").unwrap().system.added_by_agent.is_none());
    }

    #[test]
    fn a_secret_in_a_machine_name_is_shown_as_its_marker() {
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        // The registry no longer accepts such a name, so the test plays an old file that holds one.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("systems");
        let id = {
            let registry = Registry::open(&path).unwrap();
            host(&registry, 1, "web01").id
        };
        let file = path.join(partnerit_feed::partnerit_systems::FILE_NAME);
        let text = std::fs::read_to_string(&file).unwrap().replace("\"web01\"", &format!("\"web {token}\""));
        std::fs::write(&file, text).unwrap();
        let registry = Registry::open(&path).unwrap();
        let row = host_row(&registry.host(&id).unwrap(), &registry.clones(), &Places::of(&registry));
        let name = row.machine_name.unwrap();
        assert!(!name.contains(&token) && name.contains("[REDACTED:"), "{name}");
    }
}
