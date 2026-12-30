//! What a person adds, edits and deletes in the registry from the window (job-7qhx.27): a system without a host, a host
//! without a connection, the edits of both, and the deletion of a host. The rules are in `partnerit_systems`
//! (`person.rs` there: what can change when, and how a deletion meets another core that was offline); this module adds
//! the knowledge base, the issue databases, the open sessions and the audit log. An agent has no tool that calls it.
//!
//! # Commands
//!
//! All work without a server and offline, and need the login (`login_required`, `services_stopped`) and the registry
//! (`registry_unavailable`). `HostRow` and `SystemHead` are those of [`crate::registry`]. A field that is absent or `null`
//! in an update stays as it is; an empty string takes the value away where that is possible.
//!
//! - `registry_system_add {name, prefix, areas?, another?}` (`areas`: a list of system groups, `[]` or absent for none) → `{state:"added", system:SystemHead, document_error}` or
//!   `{state:"similar", systems:[SystemHead]}`: systems with the same or a similar name exist and nothing was created; the
//!   same call with `another: true` goes on. The system has no host. (`registry_system_create` names a system for a host.)
//!   Errors: `registry_invalid` (`data.field`: `system name`, `prefix`, `area identifier` for one wrong group, `areas` for
//!   more than 16), `registry_prefix_taken`
//!   (`data.prefix`; `another` does not help), `registry_prefix_reserved` (`data.prefix`: no system has it, it belongs to the
//!   issues without a system or to a system group).
//! - `registry_host_add {address, port, machineName?, name?, systemId?, another?}` → `{state:"added", host:HostRow,
//!   document_error}` or `{state:"similar", reason, hosts:[HostRow], can_go_on}`. Nobody connects: the host is `connected:
//!   false` until the first connection to the same address and port, which completes the same record. `machineName` is the
//!   name the machine is expected to report (that connection compares it), `name` is the one to show. `reason` is
//!   `address` (these hosts have exactly this address) or `similar` (the same host at another port, or the same machine
//!   name). With `can_go_on` the same call with `another: true` adds a second record; without it the person first has to
//!   give a `machineName` that differs from the names of `hosts`, because the first connection could not tell the records
//!   apart. Errors: `registry_invalid` (`data.field`: `address`, `machine name`, `host name`), `registry_unknown_system`.
//! - `registry_system_edit_info {system}` → `{system:SystemHead, prefix_editable, prefix_reason, issues_prefix, issues_follow}`:
//!   whether the prefix can change, before the form is shown. It can also when the system has issues: they get the new
//!   prefix (`issues_follow: true`, `issues_prefix` is the prefix of the database now) and the old identifiers stay findable
//!   (an agent that uses one is told the new one). `prefix_reason` is `null` (it can) or `unknown` (the issue databases are
//!   not available in this core now, so nobody can tell).
//! - `registry_system_update {system, name?, prefix?, areas?}` → `{system:SystemHead, document_error, issues_renamed}`
//!   (`issues_renamed`: how many issues got a new identifier). `areas` is the whole new list of system groups (trimmed,
//!   repeats dropped, at most 16); `areas: []` takes the system out of every group (its issues stay in its own database;
//!   each group's database stays with the group). Errors:
//!   `system_not_found`, `registry_invalid`, `registry_prefix_taken` (also `data.held_by` for a system of the workspace), `registry_prefix_reserved`,
//!   `system_prefix_fixed` (`data.reason`: `unknown`), `system_prefix_rename_failed` (`data.detail`; nothing changed).
//!   `registry_system_rename` stays and changes the name only.
//! - `registry_host_update {hostId, name?, machineName?, address?, port?, systemIds?, another?}` → `{state:"changed",
//!   host:HostRow, document_error}` or `{state:"similar", …}` as above. `name` is the name shown (`""`: the machine's own
//!   again); `systemIds` is the whole list (`[]`: no system). `address` (with `port`) and `machineName` can change only
//!   while the host `awaits_identity`: errors `registry_host_identified` (`data.field`: `address` or `machine name`). Every
//!   value is checked first; nothing is half done. For a cluster or a cloud account only `name` works, which is its label:
//!   anything else is `registry_not_a_host`. Other errors: `registry_unknown_host`, `registry_unknown_system`, `registry_invalid`.
//! - `registry_host_delete_info {hostId}` → `{host:HostRow, confirm_name, systems:[SystemHead], notes, facts, ways_in,
//!   issues, sessions:[{kind, name}]}`: what [`registry_host_delete`] would remove. `issues` is the number of issues tied to the
//!   host (they stay and lose the tie), `null` when an issue database could not be read. With `sessions` the deletion is refused.
//! - `registry_host_delete {hostId, confirmName}` → `{host, short_id, systems:[uuid], removed:{facts, notes}, issues_untied,
//!   issues_failed, problems:[string]}`. `confirmName` is `confirm_name` as the person typed it. Errors: `host_name_mismatch`,
//!   `host_session_open` (`data.sessions`), `registry_unknown_host`, `registry_not_a_host` (a cluster or an account),
//!   `registry_error`; nothing was deleted then.
//!
//! # Deleting a host
//!
//! In this order: the open sessions are checked (those of this core: another core's sessions are not known here); the
//! registry removes the record, its placements, addresses, fingerprints and cores (the commit point); then the knowledge
//! (facts, ways in, notes, document, the content of its changes), its collection settings, what this core remembers of
//! checks of its ports; the documents of its systems are written again; the label `host:<short id>` is taken off the issues
//! in every issue database of this core. A step that fails after the commit point is in `problems` and does not undo the deletion.
//!
//! Stay: the systems and their notes, the issues, audit records, incidents, `known_hosts` and every stored trust in a key. The
//! synchronisation sends `host_unassigned` and `host_deleted`; the server removes what it holds of the record and refuses
//! later items about it. Another core's own record of the same machine stays there.
//!
//! # Audit
//!
//! `system_added`, `system_changed`, `host_added`, `host_changed`, `host_deleted`, with the person in `user_id`. They are not the
//! agents' `kb_system_added` and `kb_host_added`, because those kinds say that an agent did it. `data` holds the values
//! written (`changed` names the fields of an edit, `before` their old values), never the content of notes or facts.

use std::sync::Arc;

use partnerit_audit::{Context, Event};
use partnerit_beads::{Beads, Filter, IssueUpdate, Target as BeadsTarget};
use partnerit_feed::partnerit_kb::{Kb, Target};
use partnerit_feed::partnerit_systems::{Error, GENERAL_PREFIX, Host, HostConflict, HostEdit, HostEdited, PersonHostAddition, Registry, System, SystemAddition, SystemEdit};
use partnerit_kb_tools::{sources::host_part, FarEnd, Settings, SettingsTarget};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::access_probe::ProbeState;
use crate::error::ApiError;
use crate::registry::{head_of, host_row, registry_error, HostRow, SystemHead};
use crate::rt;
use crate::services::{Running, Services};
use crate::workspaces::Places;

pub const SYSTEM_ADDED: &str = "system_added";
pub const SYSTEM_CHANGED: &str = "system_changed";
pub const HOST_ADDED: &str = "host_added";
pub const HOST_CHANGED: &str = "host_changed";
pub const HOST_DELETED: &str = "host_deleted";

/// What the commands work with. A store that is not open has nothing to write or remove.
pub struct Stores<'a> {
    pub registry: &'a Registry,
    pub kb: Option<&'a Kb>,
    pub settings: Option<&'a Settings>,
    pub beads: Option<&'a Beads>,
    pub probes: Option<&'a ProbeState>,
}

fn error(e: Error) -> ApiError {
    match e {
        e @ Error::WrongKind { .. } => ApiError::with("registry_not_a_host", json!({ "detail": e.to_string() })),
        Error::Identified { what, .. } => ApiError::with("registry_host_identified", json!({ "field": what })),
        e => registry_error(e),
    }
}

/// `None` and `Some("")` apart: the first leaves the value, the second takes it away.
fn cleared(v: Option<String>) -> Option<Option<String>> {
    v.map(|s| Some(s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn given(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

/// Writes the documents of `host` and `systems` again; the first problem, if any. The change itself stands.
pub(crate) fn documents(s: &Stores<'_>, host: Option<&str>, systems: &[String]) -> Option<String> {
    let kb = s.kb?;
    let catalog = partnerit_feed::catalog_of(s.registry);
    let targets = host.map(Target::host).into_iter().chain(systems.iter().map(|id| Target::system(id)));
    targets.filter_map(|t| t.and_then(|t| kb.write_document(&t, &catalog)).err()).map(|e| e.to_string()).next()
}

// ---- adding

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum SystemAdded {
    Added { system: SystemHead, document_error: Option<String> },
    Similar { systems: Vec<SystemHead> },
}

/// The answer of adding and of editing a host.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum HostSaved {
    Added { host: HostRow, document_error: Option<String> },
    Changed { host: HostRow, document_error: Option<String> },
    Similar { reason: &'static str, hosts: Vec<HostRow>, can_go_on: bool },
}

pub fn system_add(s: &Stores<'_>, name: &str, prefix: &str, areas: &[String], another: bool, by: &str) -> Result<SystemAdded, ApiError> {
    match s.registry.create_system_by_person(name, prefix.trim(), areas, by, another).map_err(error)? {
        SystemAddition::Created(system) => Ok(SystemAdded::Added { document_error: documents(s, None, std::slice::from_ref(&system.id)), system: head_of(&system, &Places::of(s.registry)) }),
        SystemAddition::Similar(list) => {
            let places = Places::of(s.registry);
            Ok(SystemAdded::Similar { systems: list.iter().map(|x| head_of(x, &places)).collect() })
        }
    }
}

fn similar(registry: &Registry, c: HostConflict) -> HostSaved {
    let (clones, places) = (registry.clones(), Places::of(registry));
    let rows = |hosts: &[Host]| hosts.iter().map(|h| host_row(h, &clones, &places)).collect();
    match &c {
        HostConflict::SameAddress { hosts, another_possible } => HostSaved::Similar { reason: "address", hosts: rows(hosts), can_go_on: *another_possible },
        HostConflict::Similar(hosts) => HostSaved::Similar { reason: "similar", hosts: rows(hosts), can_go_on: true },
    }
}

/// A host to add, as the person wrote it.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewHost {
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub machine_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub system_id: Option<String>,
    #[serde(default)]
    pub another: bool,
}

pub fn host_add(s: &Stores<'_>, n: &NewHost, by: &str) -> Result<HostSaved, ApiError> {
    let added = s.registry.add_host_by_person(n.address.trim(), n.port, given(n.machine_name.as_deref()), given(n.name.as_deref()), given(n.system_id.as_deref()), by, n.another).map_err(error)?;
    Ok(match added {
        PersonHostAddition::Created(h) => HostSaved::Added { document_error: documents(s, Some(&h.id), &h.systems), host: host_row(&h, &s.registry.clones(), &Places::of(s.registry)) },
        PersonHostAddition::Conflict(c) => similar(s.registry, c),
    })
}

// ---- editing a system

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SystemEditInfo {
    pub system: SystemHead,
    pub prefix_editable: bool,
    pub prefix_reason: Option<&'static str>,
    pub issues_prefix: Option<String>,
    /// There is an issue database, whose issues get the new prefix.
    pub issues_follow: bool,
}

fn system_of(registry: &Registry, id: &str) -> Result<System, ApiError> {
    registry.system(id).ok_or_else(|| ApiError::new("system_not_found"))
}

pub fn system_edit_info(s: &Stores<'_>, system: &str) -> Result<SystemEditInfo, ApiError> {
    let system = system_of(s.registry, system)?;
    let existing = s.beads.map(|b| BeadsTarget::system(&system.id).and_then(|t| b.existing(t)));
    let (prefix_reason, issues_prefix) = match existing {
        Some(Ok(None)) => (None, None),
        Some(Ok(Some(db))) => (None, Some(db.prefix().to_string())),
        Some(Err(_)) | None => (Some("unknown"), None),
    };
    let issues_follow = issues_prefix.is_some();
    Ok(SystemEditInfo { system: head_of(&system, &Places::of(s.registry)), prefix_editable: prefix_reason.is_none(), prefix_reason, issues_prefix, issues_follow })
}

/// The system before the edit, the answer, a problem with the documents and how many issues got a new identifier.
pub fn system_update(s: &Stores<'_>, system: &str, name: Option<String>, prefix: Option<String>, areas: Option<Vec<String>>) -> Result<(System, System, Option<String>, usize), ApiError> {
    let before = system_of(s.registry, system)?;
    let prefix = prefix.map(|p| p.trim().to_string()).filter(|p| *p != before.prefix);
    if let Some(p) = &prefix {
        // As for a new system, also while the general issue database does not exist yet. Not in the registry's own edit: that
        // also puts a prefix back when the issues could not follow.
        if *p == GENERAL_PREFIX {
            return Err(registry_error(Error::ReservedPrefix(p.clone())));
        }
        let info = system_edit_info(s, system)?;
        if !info.prefix_editable {
            return Err(ApiError::with("system_prefix_fixed", json!({ "reason": info.prefix_reason, "issues_prefix": info.issues_prefix })));
        }
        // The prefix may belong to another issue database (the general one, an area's): the system could then never get
        // its own. This creates nothing.
        if let (Some(b), Ok(t)) = (s.beads, BeadsTarget::system(&before.id)) {
            match b.prefix_available(&t, p) {
                Ok(()) | Err(partnerit_beads::Error::InvalidPrefix { .. }) => {}
                Err(_) => return Err(ApiError::with("registry_prefix_reserved", json!({ "prefix": p }))),
            }
        }
    }
    let (before, after) = s.registry.edit_system(&before.id, &SystemEdit { name, prefix: prefix.clone(), areas }).map_err(error)?;
    // The issues follow the prefix. When they cannot, the registry goes back: the two never differ.
    let mut renamed = 0;
    if let (Some(p), Some(b), Ok(t)) = (&prefix, s.beads, BeadsTarget::system(&after.id)) {
        if let Ok(Some(db)) = b.existing(t) {
            match db.rename_prefix(p) {
                Ok(pairs) => renamed = pairs.len(),
                Err(e) => {
                    let _ = s.registry.edit_system(&before.id, &SystemEdit { name: Some(before.name.clone()), prefix: Some(before.prefix.clone()), areas: Some(before.areas.clone()) });
                    return Err(ApiError::with("system_prefix_rename_failed", json!({ "detail": e.to_string() })));
                }
            }
        }
    }
    // The hosts' documents name their systems too.
    let problem = if after == before { None } else { documents(s, None, std::slice::from_ref(&after.id)).or_else(|| hosts_documents(s, &after.id)) };
    Ok((before, after, problem, renamed))
}

fn hosts_documents(s: &Stores<'_>, system: &str) -> Option<String> {
    s.registry.hosts_of(system).ok()?.iter().filter_map(|h| documents(s, Some(&h.id), &[])).next()
}

// ---- editing a host

/// The new values of a host, as the window sends them.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostChange {
    pub host_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub machine_name: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub system_ids: Option<Vec<String>>,
    #[serde(default)]
    pub another: bool,
}

/// The answer, and for a change the host before and after it.
pub fn host_update(s: &Stores<'_>, c: HostChange) -> Result<(HostSaved, Option<(Host, Host)>), ApiError> {
    let address = match (c.address, c.port) {
        (None, None) => None,
        (Some(a), Some(p)) => Some((a.trim().to_string(), p)),
        _ => return Err(ApiError::with("registry_invalid", json!({ "detail": "an address needs its port, and a port its address", "field": "address" }))),
    };
    let edit = HostEdit { name: cleared(c.name), machine_name: cleared(c.machine_name), address, systems: c.system_ids };
    let (before, after) = match s.registry.edit_host(&c.host_id, &edit, c.another).map_err(error)? {
        HostEdited::Conflict(c) => return Ok((similar(s.registry, c), None)),
        HostEdited::Changed { before, after } => (before, after),
    };
    let mut document_error = None;
    if after != before {
        // The first placement takes the notes written while the host had no system, as `registry_host_assign`.
        if let (Some(kb), true, Some(first)) = (s.kb, before.systems.is_empty(), after.systems.first()) {
            document_error = kb.assign_host(&after.id, first).err().map(|e| e.to_string());
        }
        // What this core remembers of checks was about the old address.
        if before.addresses != after.addresses {
            document_error = document_error.or_else(|| s.probes.and_then(|p| p.forget(&after.id).err()).map(|e| e.to_string()));
        }
        let mut systems = before.systems.clone();
        systems.extend(after.systems.iter().filter(|x| !before.systems.contains(x)).cloned());
        document_error = document_error.or_else(|| documents(s, Some(&after.id), &systems));
    }
    Ok((HostSaved::Changed { host: host_row(&after, &s.registry.clones(), &Places::of(s.registry)), document_error }, Some((before, after))))
}

// ---- deleting a host

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenSession {
    pub kind: &'static str,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostDeleteInfo {
    pub host: HostRow,
    pub confirm_name: String,
    pub systems: Vec<SystemHead>,
    pub notes: usize,
    pub facts: usize,
    pub ways_in: usize,
    pub issues: Option<usize>,
    pub sessions: Vec<OpenSession>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostDeleted {
    pub host: String,
    pub short_id: String,
    pub systems: Vec<String>,
    pub removed: partnerit_feed::partnerit_kb::HostHoldings,
    pub issues_untied: usize,
    pub issues_failed: usize,
    pub problems: Vec<String>,
}

pub(crate) fn host_of(registry: &Registry, id: &str) -> Result<Host, ApiError> {
    let host = registry.host(id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    if !host.is_host() {
        return Err(ApiError::with("registry_not_a_host", json!({ "detail": format!("{} is a {}, not a host", host.short_id(), host.kind.label()) })));
    }
    Ok(host)
}

/// The name the person types to confirm: the one shown, else the address, else the short identifier.
fn confirm_name(row: &HostRow) -> String {
    row.given_name.clone().or_else(|| row.machine_name.clone()).or_else(|| row.address.clone()).unwrap_or_else(|| row.short_id.clone())
}

/// The issues tied to the host in every issue database of this core: the general one, those of the systems (also of the
/// ones the host has left) and of the areas. The second number counts databases that could not be read.
pub(crate) fn tied_issues(s: &Stores<'_>, host: &Host) -> (Vec<(partnerit_beads::Database, partnerit_beads::Issue)>, usize) {
    let filter = Filter { labels: vec![format!("host:{}", host.short_id())], all: true, ..Filter::default() };
    let (mut found, mut unread) = (Vec::new(), 0);
    for db in s.beads.map(Beads::databases).unwrap_or_default() {
        match db.list(&filter) {
            Ok(list) => found.extend(list.into_iter().map(|i| (db.clone(), i))),
            Err(_) => unread += 1,
        }
    }
    (found, unread)
}

pub fn host_delete_info(s: &Stores<'_>, host: &str, sessions: Vec<OpenSession>) -> Result<HostDeleteInfo, ApiError> {
    let host = host_of(s.registry, host)?;
    let held = s.kb.map(|kb| kb.host_holdings(&host.id)).unwrap_or_default();
    let (issues, unread) = tied_issues(s, &host);
    let places = Places::of(s.registry);
    let row = host_row(&host, &s.registry.clones(), &places);
    Ok(HostDeleteInfo {
        confirm_name: confirm_name(&row),
        systems: host.systems.iter().filter_map(|id| s.registry.system(id)).map(|x| head_of(&x, &places)).collect(),
        notes: held.notes,
        facts: held.facts,
        ways_in: s.kb.map_or(0, |kb| kb.access_entries(&host.id, &host.systems, false).len()),
        issues: (s.beads.is_some() && unread == 0).then_some(issues.len()),
        sessions,
        host: row,
    })
}

/// Deletes a host (see the module documentation). The second value is the name it was confirmed with.
pub fn host_delete(s: &Stores<'_>, host: &str, confirm: &str, sessions: Vec<OpenSession>, by: &str) -> Result<(HostDeleted, String), ApiError> {
    let host = host_of(s.registry, host)?;
    let name = confirm_name(&host_row(&host, &Default::default(), &Default::default()));
    if confirm.trim() != name {
        return Err(ApiError::new("host_name_mismatch"));
    }
    if !sessions.is_empty() {
        return Err(ApiError::with("host_session_open", json!({ "sessions": sessions })));
    }
    let gone = s.registry.delete_host(&host.id, by).map_err(error)?.host;
    let mut problems = Vec::new();
    let mut removed = Default::default();
    if let Some(kb) = s.kb {
        match kb.delete_host(&gone.id) {
            Ok(held) => removed = held,
            Err(e) => problems.push(format!("the knowledge of the host could not be removed: {e}")),
        }
    }
    if let Some(Err(e)) = s.settings.map(|x| x.remove(&SettingsTarget::Host(gone.id.clone()))) {
        problems.push(format!("the collection settings of the host could not be removed: {e}"));
    }
    if let Some(Err(e)) = s.probes.map(|p| p.forget(&gone.id)) {
        problems.push(format!("the results of the checks of the host could not be removed: {e}"));
    }
    problems.extend(documents(s, None, &gone.systems).map(|e| format!("the document of a system could not be written again: {e}")));
    let (issues, unread) = tied_issues(s, &gone);
    if unread > 0 {
        problems.push(format!("{unread} issue database(s) could not be read; issues there may keep the label of the host"));
    }
    let label = format!("host:{}", gone.short_id());
    let (mut issues_untied, mut issues_failed) = (0, 0);
    for (db, issue) in &issues {
        match db.update(&issue.id, &IssueUpdate { remove_labels: vec![label.clone()], ..IssueUpdate::default() }) {
            Ok(_) => issues_untied += 1,
            Err(_) => issues_failed += 1,
        }
    }
    Ok((HostDeleted { short_id: gone.short_id(), host: gone.id, systems: gone.systems, removed, issues_untied, issues_failed, problems }, name))
}

/// Whether a session with this far end, or (while the far end is not known) with this target, is a session to the host.
fn reaches(host: &Host, target: &str, far: Option<&FarEnd>) -> bool {
    match far {
        Some(FarEnd::Evidence { evidence, .. }) => host.may_be(evidence),
        Some(FarEnd::Address { host: at, .. }) => host.addresses.iter().any(|a| host_part(&a.address).as_deref() == Some(at)),
        // A web session forwarded into a cluster (job-kps7) reaches the cluster's record.
        Some(FarEnd::Record { record, .. }) => host.id == *record,
        Some(FarEnd::Unknown { .. }) | None => {
            let at = target.rsplit_once('@').map_or(target, |(_, h)| h);
            host.addresses.iter().any(|a| a.address.eq_ignore_ascii_case(at))
        }
    }
}

/// The open sessions of this core to the host: agents' and the person's, of every protocol, and tunnels through it.
pub(crate) fn sessions_to(running: &Running, host: &Host) -> Vec<OpenSession> {
    crate::sessions::rows_of(running)
        .into_iter()
        .filter(|r| r.phase != "closed")
        .filter(|r| {
            let far = match r.kind {
                "ssh" => running.ssh.host_evidence(&r.name).map(|evidence| FarEnd::Evidence { evidence, what: String::new() }),
                kind => running.knowledge.as_ref().and_then(|k| k.far_end(kind, &r.name)),
            };
            // The record of a session may have been merged into another one since it opened, also on an agent's word: the person is
            // told of one session too many rather than too few.
            let far = match (far, &running.systems) {
                (Some(FarEnd::Record { record, what }), Some(registry)) => Some(FarEnd::Record { record: registry.current_id(&record), what }),
                (far, _) => far,
            };
            r.person.as_ref().and_then(|p| p.host_id.as_deref()) == Some(host.id.as_str()) || reaches(host, &r.target, far.as_ref())
        })
        .map(|r| OpenSession { kind: r.kind, name: r.name })
        .collect()
}

// ---- the commands

/// Runs `f` with the stores of the login on a blocking thread.
pub(crate) async fn with<T: Send + 'static>(services: &Arc<Services>, f: impl FnOnce(&Services, &Running, &Stores<'_>, &str) -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        let registry = running.systems.clone().ok_or_else(|| ApiError::with("registry_unavailable", json!({ "detail": "the registry of hosts and systems is not open" })))?;
        let probes = ProbeState::new(services.data_dir());
        let stores = Stores { registry: &registry, kb: running.kb.as_deref(), settings: running.knowledge.as_ref().map(|k| k.settings()), beads: running.beads.as_ref(), probes: Some(&probes) };
        f(&services, &running, &stores, &services.user_label())
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// The change is stored: a log that cannot be written must not turn it into an error for the person. Then the windows
/// are told to read their lists again.
pub(crate) fn note_change(services: &Services, running: &Running, s: &Stores<'_>, kind: &str, system: Option<&str>, host: Option<&str>, data: Value) {
    record_change(services, running, kind, system, host, data);
    announce(services, s.kb);
}

/// The audit record of a change the person made.
pub(crate) fn record_change(services: &Services, running: &Running, kind: &str, system: Option<&str>, host: Option<&str>, data: Value) {
    let ctx = Context { user_id: Some(services.user_label()), system_id: system.map(str::to_string), host_id: host.map(str::to_string), ..Context::default() };
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data }) {
        eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
    }
}

/// Tells the windows to read their lists again.
pub(crate) fn announce(services: &Services, kb: Option<&Kb>) {
    crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { kb_seq: kb.map_or(0, Kb::last_change), facts: true, settings: true, ..Default::default() });
}

/// `{changed:[field], before:{…}, …new values}` of the pairs that differ.
fn edits(pairs: &[(&str, Value, Value)]) -> Option<Value> {
    let mut out = Map::new();
    let mut before = Map::new();
    for (field, old, new) in pairs.iter().filter(|(_, a, b)| a != b) {
        before.insert(field.to_string(), old.clone());
        out.insert(field.to_string(), new.clone());
    }
    if out.is_empty() {
        return None;
    }
    out.insert("changed".into(), json!(before.keys().collect::<Vec<_>>()));
    out.insert("before".into(), Value::Object(before));
    Some(Value::Object(out))
}

pub(crate) fn system_edits(a: &System, b: &System) -> Option<Value> {
    edits(&[("name", json!(a.name), json!(b.name)), ("prefix", json!(a.prefix), json!(b.prefix)), ("areas", json!(a.areas), json!(b.areas))])
}

pub(crate) fn host_edits(a: &Host, b: &Host) -> Option<Value> {
    let address = |h: &Host| json!(h.addresses.first().map(|x| &x.address));
    edits(&[
        ("name", json!(a.given_name), json!(b.given_name)),
        ("machine_name", json!(a.machine_name), json!(b.machine_name)),
        ("address", address(a), address(b)),
        ("systems", json!(a.systems), json!(b.systems)),
    ])
}

/// Adds a system without a host.
pub async fn registry_system_add(services: &Arc<Services>, name: String, prefix: String, areas: Vec<String>, another: bool) -> Result<SystemAdded, ApiError> {
    with(services, move |services, running, s, by| {
        let answer = system_add(s, &name, &prefix, &areas, another, by)?;
        if let SystemAdded::Added { system, .. } = &answer {
            note_change(services, running, s, SYSTEM_ADDED, Some(&system.id), None, json!({ "name": system.name, "prefix": system.prefix, "areas": system.areas }));
        }
        Ok(answer)
    })
    .await
}

/// Adds a host without a connection.
pub async fn registry_host_add(services: &Arc<Services>, new: NewHost) -> Result<HostSaved, ApiError> {
    with(services, move |services, running, s, by| {
        let answer = host_add(s, &new, by)?;
        if let HostSaved::Added { host, .. } = &answer {
            let system = host.system_ids.first().map(String::as_str);
            note_change(services, running, s, HOST_ADDED, system, Some(&host.host_id), json!({ "address": host.address, "name": host.given_name, "machine_name": host.machine_name }));
        }
        Ok(answer)
    })
    .await
}

/// Whether the prefix of a system can change.
pub async fn registry_system_edit_info(services: &Arc<Services>, system: String) -> Result<SystemEditInfo, ApiError> {
    with(services, move |_, _, s, _| system_edit_info(s, &system)).await
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SystemUpdated {
    pub system: SystemHead,
    pub document_error: Option<String>,
    pub issues_renamed: usize,
}

/// Edits the name, the prefix and the system groups of a system.
pub async fn registry_system_update(services: &Arc<Services>, system: String, name: Option<String>, prefix: Option<String>, areas: Option<Vec<String>>) -> Result<SystemUpdated, ApiError> {
    with(services, move |services, running, s, _| {
        let (before, after, document_error, issues_renamed) = system_update(s, &system, name, prefix, areas)?;
        if let Some(data) = system_edits(&before, &after) {
            note_change(services, running, s, SYSTEM_CHANGED, Some(&after.id), None, data);
        }
        Ok(SystemUpdated { system: head_of(&after, &Places::of(s.registry)), document_error, issues_renamed })
    })
    .await
}

/// Edits a host.
pub async fn registry_host_update(services: &Arc<Services>, change: HostChange) -> Result<HostSaved, ApiError> {
    with(services, move |services, running, s, _| {
        let (answer, change) = host_update(s, change)?;
        if let Some((before, after)) = change {
            if let Some(data) = host_edits(&before, &after) {
                note_change(services, running, s, HOST_CHANGED, None, Some(&after.id), data);
            }
        }
        Ok(answer)
    })
    .await
}

/// What the deletion of a host would remove.
pub async fn registry_host_delete_info(services: &Arc<Services>, host_id: String) -> Result<HostDeleteInfo, ApiError> {
    with(services, move |_, running, s, _| {
        let host = host_of(s.registry, &host_id)?;
        host_delete_info(s, &host_id, sessions_to(running, &host))
    })
    .await
}

/// Deletes a host for good (see the module documentation).
pub async fn registry_host_delete(services: &Arc<Services>, host_id: String, confirm_name: String) -> Result<HostDeleted, ApiError> {
    with(services, move |services, running, s, by| {
        let host = host_of(s.registry, &host_id)?;
        let (done, name) = host_delete(s, &host_id, &confirm_name, sessions_to(running, &host), by)?;
        for p in &done.problems {
            eprintln!("[PartnerIT] host {} was deleted, but {p}", done.short_id);
        }
        running.forget_observed(&done.host);
        let data = json!({
            "name": name, "systems": done.systems.len(), "facts": done.removed.facts, "notes": done.removed.notes,
            "issues_untied": done.issues_untied, "issues_failed": done.issues_failed, "problems": done.problems.len(),
        });
        note_change(services, running, s, HOST_DELETED, None, Some(&done.host), data);
        Ok(done)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_kb::{NoteInput, NoteKind};
    use partnerit_feed::partnerit_systems::{ClusterEvidence, Evidence, Fingerprint, FingerprintKind};
    use partnerit_kb_tools::{Switches, SETTINGS_FILE};

    const BY: &str = "alice.example";

    struct Fixture {
        dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        settings: Settings,
        probes: ProbeState,
        beads: Option<Beads>,
    }

    impl Fixture {
        fn stores(&self) -> Stores<'_> {
            Stores { registry: &self.registry, kb: Some(&self.kb), settings: Some(&self.settings), beads: self.beads.as_ref(), probes: Some(&self.probes) }
        }

        fn doc(&self, t: Result<Target, partnerit_feed::partnerit_kb::Error>) -> String {
            self.kb.read_document(&t.unwrap()).unwrap().unwrap().text
        }
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let settings = Settings::new(kb.root().join(SETTINGS_FILE));
        let probes = ProbeState::new(&dir.path().join("data"));
        Fixture { registry, kb, settings, probes, beads: None, dir }
    }

    /// With issue databases in the temporary directory, on the bundled `bd`.
    fn fixture_with_issues() -> Fixture {
        let mut f = fixture();
        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin");
        let bd = partnerit_beads::VerifiedBd::locate(Some(&bin)).expect("the bundled bd (sidecars/fetch.sh)");
        f.beads = Some(Beads::new(partnerit_beads::Config::new(f.dir.path().join("beads"), "alice.example"), bd).unwrap());
        f
    }

    fn system(f: &Fixture, name: &str, prefix: &str, areas: &[&str]) -> SystemHead {
        let areas: Vec<String> = areas.iter().map(|a| a.to_string()).collect();
        match system_add(&f.stores(), name, prefix, &areas, false, BY).unwrap() {
            SystemAdded::Added { system, document_error: None } => system,
            other => panic!("{other:?}"),
        }
    }

    fn new(address: &str, machine_name: Option<&str>, system: Option<&str>) -> NewHost {
        NewHost { address: address.into(), port: 22, machine_name: machine_name.map(Into::into), system_id: system.map(Into::into), ..NewHost::default() }
    }

    fn host(f: &Fixture, n: &NewHost) -> HostRow {
        match host_add(&f.stores(), n, BY).unwrap() {
            HostSaved::Added { host, document_error: None } => host,
            other => panic!("{other:?}"),
        }
    }

    fn evidence(address: &str, name: Option<&str>, n: u32) -> Evidence {
        Evidence::new(address, 22, name, vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fakeKey{n}")).unwrap()])
    }

    fn code<T: std::fmt::Debug>(r: Result<T, ApiError>) -> (&'static str, Value) {
        let e = r.expect_err("an error was expected");
        (e.code, e.data)
    }

    fn note(f: &Fixture, host: &str, system: Option<&str>, text: &str) {
        let input = NoteInput { kind: NoteKind::Conclusion, text: text.into(), basis: "config".into(), author: "claude:conv-example".into(), refs: vec![] };
        f.kb.add_note(&Target::host(host).unwrap(), system, &input).unwrap();
    }

    #[test]
    fn a_system_without_a_host_and_a_host_without_a_connection_are_added() {
        let f = fixture();
        let shop = system(&f, "Web shop", " shop ", &[" "]);
        assert_eq!((shop.prefix.as_str(), shop.areas.is_empty(), shop.created_by.as_str(), shop.added_by_agent.is_none()), ("shop", true, BY, true));
        assert!(f.doc(Target::system(&shop.id)).contains("Web shop"));
        let again = serde_json::to_value(system_add(&f.stores(), "web-shop", "shop2", &[], false, BY).unwrap()).unwrap();
        assert_eq!((again["state"].as_str(), again["systems"][0]["id"].as_str()), (Some("similar"), Some(shop.id.as_str())));
        assert_eq!(code(system_add(&f.stores(), "Other", "shop", &[], true, BY)).0, "registry_prefix_taken");

        let h = host(&f, &new("web01.example.test", Some("web01"), Some(&shop.id)));
        assert_eq!((h.connected, h.awaits_identity, h.added_by_agent.is_none(), h.added_by_person.as_ref().map(|p| p.user.as_str())), (false, true, true, Some(BY)));
        assert_eq!(h.system_ids, [shop.id.clone()]);
        assert!(f.doc(Target::system(&shop.id)).contains("web01"));
        let v = serde_json::to_value(host_add(&f.stores(), &new("web01.example.test", None, None), BY).unwrap()).unwrap();
        assert_eq!((v["state"].as_str(), v["reason"].as_str(), v["can_go_on"].as_bool(), v["hosts"][0]["host_id"].as_str()), (Some("similar"), Some("address"), Some(false), Some(h.host_id.as_str())));
        assert_eq!(code(host_add(&f.stores(), &new("db 01", None, None), BY)).1["field"], "address");
        assert_eq!(code(host_add(&f.stores(), &new("db01", None, Some("no-such")), BY)).0, "registry_unknown_system");

        // The first connection completes the same record.
        let seen = f.registry.observe(&evidence("web01.example.test", Some("web01"), 1)).unwrap();
        assert_eq!(seen.first_connection().unwrap().id, h.host_id);
        let row = host_row(&f.registry.host(&h.host_id).unwrap(), &Default::default(), &Default::default());
        assert!(!row.awaits_identity && row.added_by_person.is_some());
    }

    #[test]
    fn a_prefix_changes_also_when_there_are_issues_and_they_follow_it() {
        let f = fixture_with_issues();
        let shop = system(&f, "Shop", "shop", &["retail", "eu"]);
        let update = |prefix: &str| system_update(&f.stores(), &shop.id, None, Some(prefix.into()), None);
        assert!(system_edit_info(&f.stores(), &shop.id).unwrap().prefix_editable);
        update("web").unwrap();
        // Another database has the prefix: the system could never get its own. Also before that database exists.
        assert_eq!(code(update("general")).0, "registry_prefix_reserved");
        assert_eq!(code(system_add(&f.stores(), "General", "general", &[], true, BY)).0, "registry_prefix_reserved");
        f.beads.as_ref().unwrap().database(BeadsTarget::General, "general").unwrap().ensure_created().unwrap();
        assert_eq!(code(update("general")).0, "registry_prefix_reserved");

        let beads = f.beads.as_ref().unwrap();
        let db = beads.database(BeadsTarget::system(&shop.id).unwrap(), "web").unwrap();
        let issue = db.create(&partnerit_beads::NewIssue { title: "first".into(), ..Default::default() }).unwrap();
        let info = system_edit_info(&f.stores(), &shop.id).unwrap();
        assert_eq!((info.prefix_editable, info.prefix_reason, info.issues_prefix.as_deref(), info.issues_follow), (true, None, Some("web"), true));
        let (_, after, _, renamed) = update("shop").unwrap();
        assert_eq!((after.prefix.as_str(), renamed), ("shop", 1));
        let target = BeadsTarget::system(&shop.id).unwrap();
        let now = beads.existing(target.clone()).unwrap().unwrap();
        let moved = format!("shop-{}", issue.id.strip_prefix("web-").unwrap());
        assert_eq!((now.prefix(), now.show(&moved).unwrap().title.as_str()), ("shop", "first"));
        assert_eq!(beads.resolve_id(&target, &issue.id).id, moved);
        // The other fields stay editable, and a form that sends the prefix back unchanged is no change of it.
        let (before, after, problem, renamed) = system_update(&f.stores(), &shop.id, Some("Shop front".into()), Some("shop".into()), Some(vec![])).unwrap();
        assert_eq!((after.name.as_str(), after.prefix.as_str(), after.areas.is_empty(), problem, renamed), ("Shop front", "shop", true, None, 0));
        let data = system_edits(&before, &after).unwrap();
        // `changed` lists the keys in the order of the map: alphabetical, or the order of insertion when a crate of the same build
        // turns on serde_json's `preserve_order` (job-81j5). Which fields changed is what counts.
        let mut changed: Vec<&str> = data["changed"].as_array().unwrap().iter().map(|k| k.as_str().unwrap()).collect();
        changed.sort_unstable();
        assert_eq!((changed, &data["before"], &data["areas"]), (vec!["areas", "name"], &json!({"areas": ["retail", "eu"], "name": "Shop"}), &json!([])));
        // The whole list is the new value; an absent list leaves it.
        let (_, after, _, _) = system_update(&f.stores(), &shop.id, None, None, Some(vec!["eu".into(), " retail ".into(), "eu".into()])).unwrap();
        assert_eq!(after.areas, ["eu", "retail"]);
        let (_, after, _, _) = system_update(&f.stores(), &shop.id, Some("Shop".into()), None, None).unwrap();
        assert_eq!(after.areas, ["eu", "retail"]);
        let (c, d) = code(system_update(&f.stores(), &shop.id, None, None, Some((0..17).map(|i| format!("g{i}")).collect())));
        assert_eq!((c, d["field"].as_str()), ("registry_invalid", Some("areas")));
        assert_eq!(system_edits(&after, &after), None);

        // Without the issue databases nobody can tell, so the prefix stays.
        let blind = Stores { beads: None, ..f.stores() };
        assert_eq!(code(system_update(&blind, &shop.id, None, Some("x1".into()), None)).1["reason"], "unknown");
        assert_eq!(code(system_update(&f.stores(), "no-such", None, None, None)).0, "system_not_found");
    }

    #[test]
    fn a_host_is_edited_and_its_documents_follow() {
        let f = fixture();
        let [a, b] = [("Shop", "shop"), ("Billing", "bil")].map(|(n, p)| system(&f, n, p, &[]).id);
        let h = host(&f, &new("web01.example.test", None, None));
        note(&f, &h.host_id, None, "Written before the host had a system.");
        f.probes.remember_probe(&h.host_id);
        let change = |c: HostChange| host_update(&f.stores(), HostChange { host_id: h.host_id.clone(), ..c });

        let (saved, _) = change(HostChange { name: Some("Front".into()), address: Some("10.0.0.7".into()), port: Some(2222), system_ids: Some(vec![a.clone(), b.clone()]), ..Default::default() }).unwrap();
        let HostSaved::Changed { host: row, document_error: None } = saved else { panic!("{saved:?}") };
        assert_eq!((row.given_name.as_deref(), row.address.as_deref(), row.addresses.len()), (Some("Front"), Some("10.0.0.7:2222"), 1));
        assert_eq!(f.probes.probed_at(&h.host_id), None, "a check of the old address says nothing about the new one");
        assert!(f.doc(Target::system(&a)).contains("Front") && f.doc(Target::system(&b)).contains("Front"));
        assert_eq!(f.kb.notes_in(&Target::host(&h.host_id).unwrap(), Some(&a)).len(), 1, "the unplaced notes go to the first system");
        change(HostChange { system_ids: Some(vec![b.clone()]), ..Default::default() }).unwrap();
        assert!(!f.doc(Target::system(&a)).contains("Front"));

        assert_eq!(code(change(HostChange { address: Some("10.0.0.8".into()), ..Default::default() })).1["field"], "address");
        f.registry.observe(&Evidence::new("10.0.0.7", 2222, Some("web01"), evidence("x", None, 1).fingerprints)).unwrap();
        let (c, d) = code(change(HostChange { address: Some("10.0.0.8".into()), port: Some(22), ..Default::default() }));
        assert_eq!((c, d["field"].as_str()), ("registry_host_identified", Some("address")));
        let (saved, pair) = change(HostChange { name: Some(" ".into()), ..Default::default() }).unwrap();
        assert!(matches!(saved, HostSaved::Changed { host, .. } if host.given_name.is_none() && host.machine_name.as_deref() == Some("web01")));
        let (before, after) = pair.unwrap();
        assert_eq!(host_edits(&before, &after).unwrap(), json!({"changed": ["name"], "before": {"name": "Front"}, "name": null}));

        // A cluster: its label only.
        let seen = ClusterEvidence::new("https://api.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
        let c = f.registry.create_cluster(&seen, "shop", None).unwrap();
        host_update(&f.stores(), HostChange { host_id: c.id.clone(), name: Some("billing".into()), ..Default::default() }).unwrap();
        assert_eq!(f.registry.host(&c.id).unwrap().machine_name.as_deref(), Some("billing"));
        assert_eq!(code(host_update(&f.stores(), HostChange { host_id: c.id.clone(), system_ids: Some(vec![]), ..Default::default() })).0, "registry_not_a_host");
        assert_eq!(code(host_delete(&f.stores(), &c.id, "billing", vec![], BY)).0, "registry_not_a_host");
    }

    #[test]
    fn a_host_is_deleted_with_what_is_about_it_and_its_issues_lose_the_tie() {
        use partnerit_beads::NewIssue;
        let f = fixture_with_issues();
        let [a, b] = [("Shop", "shop"), ("Billing", "bil")].map(|(n, p)| system(&f, n, p, &[]).id);
        let h = host(&f, &new("web01.example.test", Some("web01"), Some(&a)));
        let other = host(&f, &new("db01.example.test", Some("db01"), Some(&a)));
        note(&f, &h.host_id, Some(&a), "nginx terminates TLS.");
        note(&f, &other.host_id, Some(&a), "The database.");
        f.settings.set(&SettingsTarget::Host(h.host_id.clone()), Switches { disabled: vec!["linux.packages".into()], collection_disabled: false }).unwrap();
        f.probes.remember_probe(&h.host_id);
        f.probes.remember_probe(&other.host_id);
        // Tied issues: in the host's system, in a system it is not in (any more), in the general database, in an area no system is in, a closed one.
        let beads = f.beads.clone().unwrap();
        let label = format!("host:{}", h.short_id);
        let mut ids = Vec::new();
        for (target, prefix) in [(BeadsTarget::system(&a).unwrap(), "shop"), (BeadsTarget::system(&b).unwrap(), "bil"), (BeadsTarget::General, "general"), (BeadsTarget::area("retail").unwrap(), "areax")] {
            let db = beads.database(target, prefix).unwrap();
            let i = db.create(&NewIssue { title: "Replace the disk".into(), labels: vec![label.clone(), "disk".into()], ..NewIssue::default() }).unwrap();
            db.create(&NewIssue { title: "Not about the host".into(), labels: vec![format!("host:{}", other.short_id)], ..NewIssue::default() }).unwrap();
            ids.push((db, i.id));
        }
        ids[0].0.close(&ids[0].1, "done").unwrap();

        let info = host_delete_info(&f.stores(), &h.host_id, vec![]).unwrap();
        assert_eq!((info.confirm_name.as_str(), info.systems.len(), info.notes, info.issues), ("web01", 1, 1, Some(4)));
        assert_eq!(host_delete_info(&Stores { beads: None, ..f.stores() }, &h.host_id, vec![]).unwrap().issues, None);
        // Refused: another name, an open session, an unknown host. Nothing changed.
        let before = f.registry.last_change();
        assert_eq!(code(host_delete(&f.stores(), &h.host_id, "WEB01", vec![], BY)).0, "host_name_mismatch");
        let (c, d) = code(host_delete(&f.stores(), &h.host_id, "web01", vec![OpenSession { kind: "ssh", name: "ai-web01".into() }], BY));
        assert_eq!((c, &d["sessions"]), ("host_session_open", &json!([{"kind": "ssh", "name": "ai-web01"}])));
        assert_eq!(code(host_delete(&f.stores(), "no-such", "web01", vec![], BY)).0, "registry_unknown_host");
        assert_eq!((f.registry.last_change(), f.kb.host_holdings(&h.host_id).notes), (before, 1));

        let (done, name) = host_delete(&f.stores(), &h.host_id, " web01 ", vec![], BY).unwrap();
        assert_eq!((name.as_str(), done.systems.as_slice(), done.removed.notes, done.issues_untied, done.issues_failed, done.problems.len()), ("web01", &[a.clone()][..], 1, 4, 0, 0));
        assert!(f.registry.host(&h.host_id).is_none());
        assert_eq!(f.kb.host_holdings(&h.host_id), Default::default());
        assert_eq!(f.settings.switches(&h.host_id, None), Switches::default());
        assert_eq!((f.probes.probed_at(&h.host_id), f.probes.probed_at(&other.host_id).is_some()), (None, true));
        let doc = f.doc(Target::system(&a));
        assert!(!doc.contains("web01") && doc.contains("db01"), "{doc}");
        for (db, id) in &ids {
            assert_eq!(db.show(id).unwrap().labels, ["disk"], "the issue stays without the tie");
            assert_eq!(db.list(&Filter { labels: vec![format!("host:{}", other.short_id)], ..Filter::default() }).unwrap().len(), 1);
        }
        assert_eq!(f.kb.host_holdings(&other.host_id).notes, 1);
        assert_eq!(code(host_delete(&f.stores(), &h.host_id, "web01", vec![], BY)).0, "registry_unknown_host");
    }

    #[test]
    fn a_session_to_the_host_is_recognised_by_its_far_end() {
        let f = fixture();
        f.registry.observe(&evidence("web01.example.test", Some("web01"), 1)).unwrap();
        let h = f.registry.hosts().remove(0);
        let ev = |e: Evidence| FarEnd::Evidence { evidence: e, what: String::new() };
        assert!(reaches(&h, "root@10.0.0.9:22", Some(&ev(evidence("10.0.0.9", None, 1)))));
        assert!(!reaches(&h, "root@web01.example.test:22", Some(&ev(evidence("web01.example.test", None, 2)))), "another machine answers at the address now");
        let page = |at: &str| FarEnd::Address { host: at.into(), what: String::new() };
        assert!(reaches(&h, "https://web01.example.test:8443", Some(&page("web01.example.test"))));
        assert!(!reaches(&h, "https://example.test", Some(&page("example.test"))));
        // Still connecting: the target alone.
        assert!(reaches(&h, "root@WEB01.example.test:22", None) && !reaches(&h, "root@web01.example.test:2222", None));
        assert!(reaches(&h, "web01.example.test:22", Some(&FarEnd::Unknown { reason: "connecting".into() })));
    }
}
