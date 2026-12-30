//! Identity of hosts and systems.
//!
//! A *host* is a machine, recognised by the fingerprint of its SSH host key or of its RDP certificate together
//! with the machine's own name. A *system* is a named group of hosts with a permanent identifier (UUID), a short
//! prefix for its issues and the system groups (areas) it is in, none or several; the structure is area, system, host. The [`Registry`] keeps both in
//! one JSON file (`systems.json`) in a directory the caller gives.
//!
//! Matching ([`Registry::observe`]), in this order:
//! 1. a known fingerprint is the known host, also at a new address (the address is added) and with new
//!    fingerprints (added). A different machine name is reported, never written silently, and while it is
//!    unanswered nothing else of the observation is recorded either (see [`Registry::set_machine_name`]). The id of a
//!    Microsoft Entra device ([`Fingerprint::is_entra_device`]) proves nothing by itself, since any server can show it: it is
//!    the known host only at an address the host was reached at;
//! 2. no known fingerprint, but an address and a machine name that match a host: [`Observation::KeyChanged`]. Never
//!    merged automatically; the caller asks the human;
//! 3. no known fingerprint, but a record without any fingerprint was added for exactly this address
//!    ([`Registry::add_host_by_agent`], [`Registry::add_host_by_person`]): this is its first connection, and the record takes the fingerprints (and the
//!    machine name when it has none). The record's name must be the reported one. When one of the two names is missing,
//!    the address decides alone, and only while no identified host was reached at it. Another name is another machine
//!    (an address in use by something else than the agent thought): rule 4, and the added record keeps waiting;
//! 4. otherwise a new host record;
//! 5. evidence without any fingerprint is [`Observation::Unidentified`] and creates nothing.
//!
//! Rules 1 and 2 come before rule 3, so an added record never hides a known machine, a clone or a changed key: a
//! fingerprint that belongs to a host under another name stays a question, also when the added record has that name. A
//! known host that turns up at an added record's address is the machine the record was about; the caller joins the two
//! ([`Registry::added_duplicates`], [`Registry::merge_hosts`]). The address is compared as `host:port`, not by the host
//! part: behind one address two ports can be two machines, and an RDP certificate and an SSH key are told to be one
//! machine's by [`Registry::identify`], which also needs the key in the machine's own report.
//!
//! All of this is identity in the registry and never trust: the registry holds no known-hosts data, and whether `ssh` or
//! the RDP client accepts a key is asked and decided elsewhere, before anything is observed here.
//!
//! Cloned machines (two hosts sharing a fingerprint, made with [`Registry::create_host`] after the human said "a
//! different machine") are told apart by the machine name. When a fingerprint matches several hosts: the hosts whose
//! name equals the reported one are kept (when any); of those, the ones already reached at the reported address
//! (when any). When several hosts still remain after both the name and the address matched, the result is
//! [`Observation::Ambiguous`] and nothing is recorded. Otherwise the oldest record wins, which is deterministic, and a
//! reported name that matches no clone is returned with `name_changed` so the caller can ask. A short name and a
//! qualified one (`web01`, `web01.example.com`) count as the same name.
//!
//! [`Registry::lookup`] asks the same question as `observe` and answers [`Lookup`] without recording anything: a caller
//! that shows which record a live connection is (the sessions panel) says what a record says only for
//! [`Lookup::Known`]. A short key-sharing name difference, an ambiguity, a changed key and an unknown machine are open
//! questions. Two clones that also report one machine name (the hostname was never changed) and share the key are one
//! record reached at two addresses: name and key are all the registry has to tell them apart.
//!
//! A host has zero or more *placements*: the systems it belongs to, in the order they were added
//! ([`Registry::assign`], [`Registry::unassign`]). A host may belong to several systems at once (part of a machine's
//! services serve one system, part another). Each placement is one `host_assigned` / `host_unassigned` change.
//!
//! A host also names the cores it is reached from ([`Host::reachable_from`], one [`Reach`] per core instance): the core
//! whose terminals or tools connected to it, with the time of the last connection. A core writes its own entry
//! ([`Registry::record_reach`], at most one change per core per [`REACH_REFRESH`]); the entries of the other cores of
//! the organisation come from the server's shared registry ([`Registry::sync_reach`]: a core the server no longer lists
//! for the host is dropped). A core in the standalone mode knows only itself.
//!
//! Issues of a host without a system go to the general database with the label `host:<short id>` (the first 8 hex
//! digits of the host UUID, see [`Host::short_id`]); they are never moved, so issue identifiers do not change.
//! `partnerit-systems` does not depend on `partnerit-beads`: [`IssueHome`] is mapped by the caller.
//!
//! A system can be deleted ([`Registry::delete_system`]): its hosts are taken out of it (they stay, now without a
//! system), the system is removed and a tombstone (identifier, time, user) is kept for good. The tombstone is what
//! [`Registry::adopt_system`] checks, so a system another station still describes is not brought back; a new system
//! that uses the deleted one's prefix is a different system (new UUID) and works. The deletion is recorded as
//! `host_unassigned` for each host and one `system_deleted` change, which the synchronisation carries. What the system
//! held outside the registry (its knowledge base and issue database) is removed by the caller.
//!
//! What a person adds, edits and deletes by hand, and how a deleted host stays deleted, is in [`person`](mod@crate::person).
//!
//! A record can also be a Kubernetes *cluster* or a *cloud account* ([`RecordKind`]): the same record with placements,
//! notes and issues, but with its own identity, matching and scopes, described in [`cluster`](mod@crate::cluster).
//! Everything above about matching is about machines: the functions for machines neither see nor change the other
//! kinds, and refuse them with [`Error::WrongKind`] where one is named.
//!
//! The registry can be divided into [`workspace`](mod@crate::workspace)s. An agent started in one reads it only through a
//! [`View`] ([`AgentRegistry`]).
//!
//! The file is written atomically (temporary file in the same directory, flush, rename; mode 0600 on Unix). A lock
//! file (`systems.lock`, an operating-system file lock held while the [`Registry`] exists) refuses a second process
//! with [`Error::Locked`]. A corrupt file or one with a newer format version gives an error naming the file, and is
//! never overwritten.
//!
//! The prefix and area rules are copies of `partnerit-beads`' (that crate pulls in the bundled-`bd` machinery); a test
//! compares them with `partnerit-beads` so they cannot drift.

mod cluster;
mod error;
mod merged;
mod model;
mod person;
mod store;
mod view;
pub mod workspace;

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use time::{OffsetDateTime, UtcOffset};

pub use cluster::{
    azure_group_name, cluster_address, same_azure_group, AccountAddition, AccountEvidence, Adder, AmbiguityReason, ClusterAddition, ClusterEvidence, ClusterObservation, PlacementScope, MAX_RESOURCE_GROUPS, ProductionMark, Provider, ScopeChange,
};
pub use error::{Error, Result};
pub use merged::{Claim, MergedHost};
pub use model::{
    format_address, validate_area, validate_areas, validate_machine_name, ListRule, AREAS, MAX_AREAS, validate_prefix, validate_system_name, validate_text, AddedByAgent, AddedByPerson, Adoption, AddressRecord, Change, ChangeKind, CloneOf, CoreRef, DeletedOnServer, DeletedSystem, Deletion, Evidence, Fingerprint, FingerprintKind,
    Host, HostAddition, Identification, IssueHome, Lookup, NameChange, Observation, Reach, RecordKind, System, SystemAddition,
};
pub use person::{HostConflict, HostDeletion, HostEdit, HostEdited, HostsMoved, MoveTarget, PersonHostAddition, SystemEdit};
pub use store::{FILE_NAME, FORMAT_VERSION};
pub use view::{host_part, unconfirmed_key, AgentRegistry, Catalog, Recognised, Standing, View};
pub use workspace::{
    resolve, validate_workspace_name, DeletedWorkspace, SystemWorkspace, Tree, Workspace, WorkspaceContent, WorkspaceDeletion, WorkspaceDownload, MAX_WORKSPACES, MAX_WORKSPACE_DEPTH,
};

use error::invalid;
use model::{address_host, looks_like_secret, short_id, validate_why};
use store::{State, Store};

type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// The registry of hosts and systems. Safe to share between threads; one instance per directory per machine.
pub struct Registry {
    inner: Mutex<Inner>,
    clock: Clock,
    /// The core instances that recorded a connection through this registry in this run ([`Registry::record_reach`]).
    own_instances: Mutex<std::collections::BTreeSet<String>>,
}

struct Inner {
    store: Store,
    state: State,
}

fn rfc3339(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// A connection of the same core within this time of the recorded one writes no new `host_reached` change.
pub const REACH_REFRESH: time::Duration = time::Duration::minutes(10);

/// Parses the registry's own timestamps (`YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC, exactly as [`rfc3339`] writes them).
fn parse_time(s: &str) -> Option<OffsetDateTime> {
    let b = s.as_bytes();
    if b.len() != 24 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'.' || b[23] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<u32>().ok());
    let month = time::Month::try_from(n(5..7)? as u8).ok()?;
    let date = time::Date::from_calendar_date(n(0..4)? as i32, month, n(8..10)? as u8).ok()?;
    let t = time::Time::from_hms_milli(n(11..13)? as u8, n(14..16)? as u8, n(17..19)? as u8, n(20..23)? as u16).ok()?;
    Some(time::PrimitiveDateTime::new(date, t).assume_utc())
}

/// A core's instance id: a short token of letters, digits and `-`.
fn check_instance(id: &str) -> Result<String> {
    let id = id.trim();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(invalid("core instance", id, "must be 1 to 64 letters, digits or '-'"));
    }
    Ok(id.to_string())
}

/// The name of a core's computer or account: [`validate_text`], and not what looks like a secret.
fn validate_core_label(what: &'static str, s: &str) -> Result<String> {
    let t = validate_text(what, s)?;
    if !partnerit_secrets::scan(&t).is_empty() {
        return Err(invalid(what, "", "must not contain what looks like a secret"));
    }
    Ok(t)
}

pub(crate) fn new_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the system random generator");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// A UUID in the 8-4-4-4-12 form, in lower case.
fn check_uuid(id: &str) -> Result<String> {
    let id = id.trim().to_ascii_lowercase();
    let groups: Vec<&str> = id.split('-').collect();
    let ok = groups.len() == 5 && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(id)
    } else {
        Err(invalid("system identifier", &id, "must be a UUID (8-4-4-4-12 hexadecimal digits)"))
    }
}

/// Names are equal ignoring case and surrounding spaces. A short name and a fully qualified one are the same name
/// when the short one is the first label of the other (`uname -n` prints `web01` on one machine and `web01.example.com`
/// on another, or in a changed configuration of the same one); two qualified names that differ in a later label are
/// different.
fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim().to_ascii_lowercase(), b.trim().to_ascii_lowercase());
    if a == b {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    !short.is_empty() && !short.contains('.') && long.strip_prefix(short.as_str()).is_some_and(|rest| rest.starts_with('.'))
}

/// [`same_name`] for callers outside the crate (the synchronisation compares the names of the server's records).
pub fn same_machine_name(a: &str, b: &str) -> bool {
    same_name(a, b)
}

/// The machine reports another name than the record's (both are known): a clone of the machine or a renamed one.
pub(crate) fn name_differs(host: &Host, evidence: &Evidence) -> bool {
    matches!((&evidence.machine_name, &host.machine_name), (Some(reported), Some(stored)) if !same_name(stored, reported))
}

fn push_change(st: &mut State, at: &str, kind: ChangeKind) {
    let seq = st.changes.last().map_or(1, |c| c.seq + 1);
    st.changes.push(Change { seq, at: at.to_string(), kind });
}

fn host_index(st: &State, id: &str) -> Result<usize> {
    st.hosts.iter().position(|h| h.id == id).ok_or_else(|| Error::UnknownHost(id.to_string()))
}

/// The index of a record that must be of `kind`.
fn index_of_kind(st: &State, id: &str, kind: RecordKind) -> Result<usize> {
    let i = host_index(st, id)?;
    if st.hosts[i].kind != kind {
        return Err(Error::WrongKind { host: id.to_string(), found: st.hosts[i].kind, needed: kind });
    }
    Ok(i)
}

/// The fingerprints of a machine's evidence: an SSH host key or an RDP certificate, nothing else.
fn check_machine_fingerprints(list: &[Fingerprint]) -> Result<()> {
    match list.iter().find(|f| !f.kind.record_kind().is_host()) {
        Some(f) => Err(invalid("fingerprint", &f.value, "is the identity of a cluster or a cloud account, not of a machine")),
        None => Ok(()),
    }
}

fn check_evidence(ev: &Evidence) -> Result<()> {
    check_address(&ev.address)?;
    check_machine_fingerprints(&ev.fingerprints)
}

fn system_index(st: &State, id: &str) -> Result<usize> {
    st.systems.iter().position(|s| s.id == id).ok_or_else(|| Error::UnknownSystem(id.to_string()))
}

fn unique_fingerprints(list: &[Fingerprint]) -> Vec<Fingerprint> {
    let mut out: Vec<Fingerprint> = Vec::new();
    for f in list {
        if !out.iter().any(|o| o.same(f)) {
            out.push(f.clone());
        }
    }
    out
}

fn check_address(address: &str) -> Result<()> {
    if address.is_empty() || address.len() > 300 || address.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid("address", address, "must be host:port without spaces"));
    }
    Ok(())
}

/// Appends `fingerprints` the host does not have yet; returns them.
fn merge_fingerprints(host: &mut Host, fingerprints: &[Fingerprint]) -> Vec<Fingerprint> {
    let mut added = Vec::new();
    for f in unique_fingerprints(fingerprints) {
        if !host.fingerprints.iter().any(|o| o.same(&f)) {
            host.fingerprints.push(f.clone());
            added.push(f);
        }
    }
    added
}

/// Marks `address` seen now; true when it is new for the host.
fn touch_address(host: &mut Host, address: &str, now: &str) -> bool {
    match host.addresses.iter_mut().find(|a| a.address == address) {
        Some(a) => {
            a.last_seen = now.to_string();
            // Its own key was seen there, or the person said it.
            a.claimed = false;
            false
        }
        None => {
            host.addresses.push(AddressRecord::seen(address, now));
            true
        }
    }
}

fn clones_in(hosts: &[Host]) -> std::collections::HashMap<String, Vec<CloneOf>> {
    let mut out: std::collections::HashMap<String, Vec<CloneOf>> = std::collections::HashMap::new();
    // Machines only: the name of a cluster or an account is a label, so it cannot tell two of them apart.
    for h in hosts.iter().filter(|h| h.is_host()) {
        let Some(name) = h.machine_name.as_deref() else { continue };
        for other in hosts.iter().filter(|o| o.id != h.id && o.is_host()) {
            let Some(other_name) = other.machine_name.as_deref() else { continue };
            if same_name(name, other_name) {
                continue;
            }
            let mut kinds: Vec<FingerprintKind> = Vec::new();
            for kind in [FingerprintKind::SshHostKey, FingerprintKind::RdpCertificate] {
                if h.fingerprints.iter().any(|f| f.kind == kind && other.fingerprints.iter().any(|o| o.same(f))) {
                    kinds.push(kind);
                }
            }
            if !kinds.is_empty() {
                out.entry(h.id.clone()).or_default().push(CloneOf { host_id: other.id.clone(), machine_name: other.machine_name.clone(), kinds });
            }
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.machine_name.cmp(&b.machine_name).then_with(|| a.host_id.cmp(&b.host_id)));
    }
    out
}

/// The record without a fingerprint whose first connection `ev` is (crate documentation, rule 3).
fn added_record_for(st: &State, ev: &Evidence, sees: &dyn Fn(&Host) -> bool) -> Option<usize> {
    let waiting: Vec<usize> = (0..st.hosts.len()).filter(|&i| st.hosts[i].is_host() && sees(&st.hosts[i]) && st.hosts[i].awaits_identity() && st.hosts[i].known_at(&ev.address)).collect();
    let only = |list: Vec<usize>| if let [one] = list.as_slice() { Some(*one) } else { None };
    if let Some(n) = &ev.machine_name {
        let named: Vec<usize> = waiting.iter().copied().filter(|&i| st.hosts[i].machine_name.as_deref().is_some_and(|m| same_name(m, n))).collect();
        if !named.is_empty() {
            return only(named);
        }
    }
    // The address alone decides: not when an identified host was reached there too.
    if st.hosts.iter().any(|h| h.is_host() && !h.awaits_identity() && h.known_at(&ev.address) && sees(h)) {
        return None;
    }
    only(waiting.into_iter().filter(|&i| ev.machine_name.is_none() || st.hosts[i].machine_name.is_none()).collect())
}

/// The first connection of an added record: it takes the fingerprints, and the name when it has none.
fn identify_added(st: &mut State, i: usize, ev: &Evidence, now: &str) -> Observation {
    let id = st.hosts[i].id.clone();
    let added = merge_fingerprints(&mut st.hosts[i], &ev.fingerprints);
    let fingerprints_added = added.len();
    push_change(st, now, ChangeKind::HostFingerprintsAdded { host: id.clone(), fingerprints: added });
    if let (Some(reported), None) = (&ev.machine_name, &st.hosts[i].machine_name) {
        st.hosts[i].machine_name = Some(reported.clone());
        push_change(st, now, ChangeKind::HostNameSet { host: id, machine_name: Some(reported.clone()) });
    }
    // Until now the times said when the address was written down; from now on they say when it was reached.
    if let Some(a) = st.hosts[i].addresses.iter_mut().find(|a| a.address == ev.address) {
        (a.first_seen, a.last_seen) = (now.to_string(), now.to_string());
    }
    Observation::Known { host: st.hosts[i].clone(), name_changed: None, address_added: false, fingerprints_added }
}

/// Whether two system names may mean one system: equal without case, spaces and punctuation, one contained in the other
/// (from 4 characters), or one typing mistake apart (from 5 characters). It only makes an agent look at the candidates,
/// so it may be wide.
fn similar_system_name(a: &str, b: &str) -> bool {
    let plain = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect::<Vec<char>>();
    let (a, b) = (plain(a), plain(b));
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if short == long {
        return true;
    }
    (short.len() >= 4 && long.windows(short.len()).any(|w| w == short)) || (short.len() >= 5 && one_edit_apart(&short, &long))
}

/// One character replaced, or one left out (`short` is not the longer one).
fn one_edit_apart(short: &[char], long: &[char]) -> bool {
    let same = short.iter().zip(long).take_while(|(x, y)| x == y).count();
    match long.len() - short.len() {
        0 => short[same + 1..] == long[same + 1..],
        1 => short[same..] == long[same + 1..],
        _ => false,
    }
}

/// The prefix of the issue database for what belongs to no system (`partnerit_beads::general_prefix`, which a test compares):
/// a system with it could never get its own issue database, whether or not that one exists yet.
pub const GENERAL_PREFIX: &str = "general";

/// The system that uses `prefix` in `workspace` (`None`: no workspace), other than `except`. A prefix is unique within one
/// workspace, not in the whole registry: the issue databases are in directories named by the system's identifier, and an
/// agent that names a prefix is refused when its scope holds it twice. A workspace that was deleted counts as the first
/// live one above it, as everywhere.
pub(crate) fn prefix_holder<'a>(st: &'a State, prefix: &str, workspace: Option<&str>, except: Option<&str>) -> Option<&'a System> {
    let tree = st.tree();
    let here = workspace.and_then(|w| tree.effective(w));
    st.systems.iter().find(|s| s.prefix == prefix && Some(s.id.as_str()) != except && s.workspace.as_deref().and_then(|w| tree.effective(w)) == here)
}

#[allow(clippy::too_many_arguments)]
fn create_system_in(st: &mut State, now: &str, name: String, prefix: &str, areas: Vec<String>, by: String, added_by_agent: Option<AddedByAgent>, workspace: Option<&str>) -> Result<System> {
    create_system_with(st, now, new_uuid(), name, prefix, areas, by, added_by_agent, workspace)
}

#[allow(clippy::too_many_arguments)]
fn create_system_with(st: &mut State, now: &str, id: String, name: String, prefix: &str, areas: Vec<String>, by: String, added_by_agent: Option<AddedByAgent>, workspace: Option<&str>) -> Result<System> {
    // Every new system comes through here: a person's, an agent's and the target of a move. A system of the organisation that
    // has the prefix already is still taken over (`adopt_system`): refusing it would only hide it on this core.
    if prefix == GENERAL_PREFIX {
        return Err(Error::ReservedPrefix(prefix.to_string()));
    }
    if prefix_holder(st, prefix, workspace, None).is_some() {
        return Err(Error::DuplicatePrefix(prefix.to_string()));
    }
    let s = System { id, name, prefix: prefix.to_string(), areas, created_at: now.to_string(), created_by: by, added_by_agent, workspace: None, workspace_at: None, deleted_on_server: None };
    push_change(
        st,
        now,
        ChangeKind::SystemCreated {
            system: s.id.clone(),
            name: s.name.clone(),
            prefix: s.prefix.clone(),
            areas: s.areas.clone(),
            created_by: s.created_by.clone(),
            adopted: false,
        },
    );
    st.systems.push(s);
    let i = st.systems.len() - 1;
    workspace::put_system(st, i, workspace.map(str::to_string), now);
    Ok(st.systems[i].clone())
}

/// The indices of two different records of one kind.
fn mergeable(st: &State, keep: &str, absorb: &str) -> Result<(usize, usize)> {
    if keep == absorb {
        return Err(invalid("host", absorb, "cannot be merged with itself"));
    }
    let k = host_index(st, keep)?;
    Ok((k, index_of_kind(st, absorb, st.hosts[k].kind)?))
}

fn create_host_in(st: &mut State, ev: &Evidence, now: &str, added_by_agent: Option<AddedByAgent>, workspace: Option<&str>) -> Host {
    let host = Host {
        id: new_uuid(),
        fingerprints: unique_fingerprints(&ev.fingerprints),
        machine_name: ev.machine_name.clone(),
        addresses: vec![AddressRecord::seen(&ev.address, now)],
        added_by_agent,
        ..Host::default()
    };
    push_record(st, now, &host);
    let i = st.hosts.len() - 1;
    workspace::put_host(st, i, workspace.map(str::to_string), now);
    st.hosts[i].clone()
}

/// The evidence of a host that is added without a connection: a checked address, a checked machine name, no fingerprint.
fn written_down(host: &str, port: u16, machine_name: Option<&str>) -> Result<Evidence> {
    let machine_name = machine_name.map(validate_machine_name).transpose()?;
    if looks_like_secret(host) {
        return Err(invalid("address", "", "must not contain what looks like a secret"));
    }
    let evidence = Evidence::new(host, port, machine_name.as_deref(), Vec::new());
    let h = address_host(&evidence.address);
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    let well_formed = !bare.is_empty() && bare.len() <= 253 && bare.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b) || (h.starts_with('[') && b":%".contains(&b)));
    if port == 0 || !well_formed {
        return Err(invalid("address", host, "must be a host name or an IP address, with a port from 1 to 65535 given apart"));
    }
    Ok(evidence)
}

/// A host an agent adds without a connection, with its arguments checked.
pub(crate) struct NewHost {
    evidence: Evidence,
    agent: String,
    why: String,
    another: bool,
}

impl NewHost {
    pub(crate) fn checked(host: &str, port: u16, machine_name: Option<&str>, agent: &str, why: &str, another: bool) -> Result<NewHost> {
        Ok(NewHost { evidence: written_down(host, port, machine_name)?, agent: validate_text("agent", agent)?, why: validate_why(why)?, another })
    }
}

/// [`Registry::add_host_by_agent`] on the state. Only the hosts the caller `sees` are compared and returned.
pub(crate) fn add_host_in(st: &mut State, now: &str, new: NewHost, sees: &dyn Fn(&Host) -> bool, workspace: Option<&str>) -> HostAddition {
    let NewHost { evidence, agent, why, another } = new;
    let there: Vec<&Host> = st.hosts.iter().filter(|h| h.is_host() && h.has_address(&evidence.address) && sees(h)).collect();
    let name_is = |h: &Host| match (&h.machine_name, &evidence.machine_name) {
        (Some(a), Some(b)) => Some(same_name(a, b)),
        _ => None,
    };
    match there.as_slice() {
        [] => {}
        [one] if name_is(one) == Some(false) => return HostAddition::NameDiffers((*one).clone()),
        [one] => return HostAddition::Known((*one).clone()),
        many => return HostAddition::SameAddress(many.iter().map(|h| (*h).clone()).collect()),
    }
    if !another {
        let part = address_host(&evidence.address);
        let similar: Vec<Host> = st.hosts.iter().filter(|h| h.is_host() && (name_is(h) == Some(true) || h.addresses.iter().any(|a| address_host(&a.address) == part)) && sees(h)).cloned().collect();
        if !similar.is_empty() {
            return HostAddition::Similar(similar);
        }
    }
    HostAddition::Created(create_host_in(st, &evidence, now, Some(AddedByAgent { agent, at: now.to_string(), why }), workspace))
}

/// A system an agent creates, with its arguments checked.
pub(crate) struct NewSystem<'a> {
    name: String,
    prefix: &'a str,
    areas: Vec<String>,
    agent: String,
    why: String,
    another: bool,
}

impl<'a> NewSystem<'a> {
    pub(crate) fn checked(name: &str, prefix: &'a str, areas: &[String], agent: &str, why: &str, another: bool) -> Result<NewSystem<'a>> {
        let name = validate_system_name(name)?;
        validate_prefix(prefix)?;
        let areas = validate_areas(areas)?;
        Ok(NewSystem { name, prefix, areas, agent: validate_text("agent", agent)?, why: validate_why(why)?, another })
    }
}

/// [`Registry::create_system_by_agent`] on the state. Only the systems the caller `sees` are compared and returned; the
/// prefix is free in the whole registry or it is taken.
pub(crate) fn add_system_in(st: &mut State, now: &str, new: NewSystem<'_>, sees: &dyn Fn(&System) -> bool, workspace: Option<&str>) -> Result<SystemAddition> {
    if !new.another {
        let similar: Vec<System> = st.systems.iter().filter(|s| similar_system_name(&s.name, &new.name) && sees(s)).cloned().collect();
        if !similar.is_empty() {
            return Ok(SystemAddition::Similar(similar));
        }
    }
    let added = AddedByAgent { agent: new.agent.clone(), at: now.to_string(), why: new.why };
    create_system_in(st, now, new.name, new.prefix, new.areas, new.agent, Some(added), workspace).map(SystemAddition::Created)
}

/// Adds a new record of any kind with its `host_created` change.
fn push_record(st: &mut State, now: &str, host: &Host) {
    push_change(
        st,
        now,
        ChangeKind::HostCreated {
            host: host.id.clone(),
            machine_name: host.machine_name.clone(),
            address: host.addresses.first().map(|a| a.address.clone()),
            fingerprints: host.fingerprints.clone(),
            kind: host.kind,
            provider: host.provider,
        },
    );
    st.hosts.push(host.clone());
}

/// What the evidence of a connect says about the known machines (crate documentation, "Matching"). Read-only, so that the
/// question whether a machine is in an agent's workspace is answered by the same rules that record it.
pub(crate) enum MachineMatch {
    /// Rule 1: the hosts with one of the fingerprints that name and address leave; the first is the oldest. `ambiguous`:
    /// name and address matched all of them, so none can be chosen. `settled`: the choice is not a blind guess (one host
    /// had the fingerprint, or the reported name or the address told the hosts apart); when it is false, several hosts
    /// share the key and nothing says which one this is, and the first is only what `observe` would write to.
    Fingerprint { hosts: Vec<usize>, ambiguous: bool, settled: bool },
    /// Rule 2.
    KeyChanged(usize),
    /// Rule 3.
    Added(usize),
    Nothing,
}

/// `sees` limits the rules that go by the address and the name to the hosts the caller may see: two networks may use one
/// private address. A fingerprint is the machine itself and is compared with every host.
pub(crate) fn match_machine(st: &State, evidence: &Evidence, sees: &dyn Fn(&Host) -> bool) -> MachineMatch {
    let reached = |h: &Host| h.known_at(&evidence.address);
    let known_by = |h: &Host, f: &Fingerprint| h.fingerprints.iter().any(|o| o.same(f)) && (!f.is_entra_device() || reached(h));
    let mut cands: Vec<usize> = st.hosts.iter().enumerate().filter(|(_, h)| evidence.fingerprints.iter().any(|f| known_by(h, f))).map(|(i, _)| i).collect();
    if !cands.is_empty() {
        let shared = cands.len() > 1;
        let (mut name_matched, mut address_matched) = (false, false);
        if cands.len() > 1 {
            if let Some(n) = &evidence.machine_name {
                let by_name: Vec<usize> = cands.iter().copied().filter(|&i| st.hosts[i].machine_name.as_deref().is_some_and(|m| same_name(m, n))).collect();
                if !by_name.is_empty() {
                    cands = by_name;
                    name_matched = true;
                }
            }
        }
        if cands.len() > 1 {
            let by_address: Vec<usize> = cands.iter().copied().filter(|&i| reached(&st.hosts[i])).collect();
            if !by_address.is_empty() {
                cands = by_address;
                address_matched = true;
            }
        }
        // Several hosts still match by fingerprint, by the reported name and by the reported address: they
        // cannot be told apart, and "the oldest wins" would write this machine's observations onto a
        // record that may be its twin's. Nothing is recorded; the caller asks the human. (When the name or
        // the address matched none of them, the oldest wins as before: that case reports the name mismatch
        // and the caller asks anyway.)
        let ambiguous = cands.len() > 1 && name_matched && address_matched;
        return MachineMatch::Fingerprint { hosts: cands, ambiguous, settled: !shared || name_matched || address_matched };
    }
    if let Some(n) = &evidence.machine_name {
        let moved = (0..st.hosts.len())
            // A record without a fingerprint has no key that could have changed (rule 3).
            .filter(|&i| st.hosts[i].is_host() && !st.hosts[i].awaits_identity() && st.hosts[i].machine_name.as_deref().is_some_and(|m| same_name(m, n)) && sees(&st.hosts[i]))
            .filter_map(|i| st.hosts[i].known_addresses().find(|a| a.address == evidence.address).map(|a| (a.last_seen.as_str(), i)))
            .max_by(|a, b| a.0.cmp(b.0));
        if let Some((_, i)) = moved {
            return MachineMatch::KeyChanged(i);
        }
    }
    added_record_for(st, evidence, sees).map_or(MachineMatch::Nothing, MachineMatch::Added)
}

/// [`Registry::lookup`] on the state: the same matching as [`observe_in`], answered without recording anything.
pub(crate) fn lookup_in(st: &State, evidence: &Evidence, sees: &dyn Fn(&Host) -> bool) -> Lookup {
    if evidence.fingerprints.is_empty() {
        return Lookup::Unidentified;
    }
    match match_machine(st, evidence, sees) {
        MachineMatch::Fingerprint { hosts, ambiguous: true, .. } => Lookup::Ambiguous { hosts: hosts.into_iter().map(|i| st.hosts[i].clone()).collect() },
        MachineMatch::Fingerprint { hosts, settled, .. } => {
            let host = &st.hosts[hosts[0]];
            if name_differs(host, evidence) {
                let (reported, stored) = (evidence.machine_name.clone().unwrap_or_default(), host.machine_name.clone().unwrap_or_default());
                return Lookup::NameDiffers { host: host.clone(), change: NameChange { stored, reported } };
            }
            if settled {
                Lookup::Known { host: host.clone() }
            } else {
                Lookup::Ambiguous { hosts: hosts.into_iter().map(|i| st.hosts[i].clone()).collect() }
            }
        }
        MachineMatch::KeyChanged(i) => Lookup::KeyChanged { host: st.hosts[i].clone() },
        // The first connection of a record that was added by its address: `observe` gives it its fingerprints.
        MachineMatch::Added(i) => Lookup::Known { host: st.hosts[i].clone() },
        MachineMatch::Nothing => Lookup::Unknown,
    }
}

/// [`Registry::observe`] on the state; a new host starts in `workspace`.
pub(crate) fn observe_in(st: &mut State, now: &str, evidence: &Evidence, sees: &dyn Fn(&Host) -> bool, workspace: Option<&str>) -> Observation {
    let i = match match_machine(st, evidence, sees) {
        MachineMatch::Fingerprint { hosts, ambiguous: true, .. } => return Observation::Ambiguous { hosts: hosts.into_iter().map(|i| st.hosts[i].clone()).collect() },
        MachineMatch::Fingerprint { hosts, .. } => hosts[0],
        MachineMatch::KeyChanged(i) => return Observation::KeyChanged { host: st.hosts[i].clone() },
        MachineMatch::Added(i) => return identify_added(st, i, evidence, now),
        MachineMatch::Nothing => return Observation::New { host: create_host_in(st, evidence, now, None, workspace) },
    };
    let id = st.hosts[i].id.clone();
    // A name that differs from the stored one is a question for the caller: until it is answered
    // nothing about this observation is recorded (not the address, not the fingerprints), so a clone
    // that reports another name does not leave its address on the original's record.
    if let (Some(reported), Some(stored)) = (&evidence.machine_name, &st.hosts[i].machine_name) {
        if !same_name(stored, reported) {
            let name_changed = Some(NameChange { stored: stored.clone(), reported: reported.clone() });
            return Observation::Known { host: st.hosts[i].clone(), name_changed, address_added: false, fingerprints_added: 0 };
        }
    }
    let address_added = touch_address(&mut st.hosts[i], &evidence.address, now);
    if address_added {
        push_change(st, now, ChangeKind::HostAddressAdded { host: id.clone(), address: evidence.address.clone() });
    }
    let added = merge_fingerprints(&mut st.hosts[i], &evidence.fingerprints);
    let fingerprints_added = added.len();
    if !added.is_empty() {
        push_change(st, now, ChangeKind::HostFingerprintsAdded { host: id.clone(), fingerprints: added });
    }
    if let (Some(reported), None) = (&evidence.machine_name, &st.hosts[i].machine_name) {
        st.hosts[i].machine_name = Some(reported.clone());
        push_change(st, now, ChangeKind::HostNameSet { host: id, machine_name: Some(reported.clone()) });
    }
    Observation::Known { host: st.hosts[i].clone(), name_changed: None, address_added, fingerprints_added }
}

pub(crate) fn assign_in(st: &mut State, now: &str, host: &str, system: &str) -> Result<()> {
    let h = host_index(st, host)?;
    system_index(st, system)?;
    if st.hosts[h].systems.iter().any(|s| s == system) {
        return Ok(());
    }
    st.hosts[h].systems.push(system.to_string());
    push_change(st, now, ChangeKind::HostAssigned { host: host.to_string(), system: system.to_string() });
    Ok(())
}

/// The longest time between the two connections of [`at_one_address`]: an address changes its owner over time.
const ONE_ADDRESS_WITHIN: time::Duration = time::Duration::days(1);

/// Whether SSH reached `ssh` where RDP reached `rdp`, both within [`ONE_ADDRESS_WITHIN`]: one host name or address, each at
/// the standard port of its protocol. A loopback address is another machine's end of a tunnel.
fn at_one_address(rdp: &Host, ssh: &Host) -> bool {
    let places = |h: &Host, port: &str| {
        let own = h.known_addresses().filter(|a| !cluster::is_loopback(&a.address));
        own.filter_map(|a| a.address.strip_suffix(port).and_then(host_part).zip(parse_time(&a.last_seen))).collect::<Vec<_>>()
    };
    let known = places(ssh, ":22");
    places(rdp, ":3389").iter().any(|(place, at)| known.iter().any(|(p, t)| p == place && (*at - *t).abs() <= ONE_ADDRESS_WITHIN))
}

/// For the calls that are not limited to a workspace.
pub(crate) fn everything(_: &Host) -> bool {
    true
}

impl Registry {
    /// Opens (creating the directory when needed) the registry in `dir`, taking the process lock.
    pub fn open(dir: &Path) -> Result<Registry> {
        Self::open_with_clock(dir, Arc::new(OffsetDateTime::now_utc))
    }

    /// As [`Registry::open`] with an injected clock (tests).
    pub fn open_with_clock(dir: &Path, clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync>) -> Result<Registry> {
        let (store, state) = Store::open(dir)?;
        Ok(Registry { inner: Mutex::new(Inner { store, state }), clock, own_instances: Mutex::new(Default::default()) })
    }

    /// Runs `f` on a copy of the state; when it succeeds and changed something, the copy is written and replaces the
    /// state. A failed write leaves the state as it was.
    fn mutate<R>(&self, f: impl FnOnce(&mut State, &str) -> Result<R>) -> Result<R> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = rfc3339((self.clock)());
        let mut next = inner.state.clone();
        let r = f(&mut next, &now)?;
        if next != inner.state {
            next.version = next.version_needed();
            inner.store.save(&next)?;
            inner.state = next;
        }
        Ok(r)
    }

    fn read<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.inner.lock().unwrap_or_else(PoisonError::into_inner).state)
    }

    // ---- matching

    /// Matches what a connect learned against the registry; see the crate documentation for the rules.
    pub fn observe(&self, evidence: &Evidence) -> Result<Observation> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        if evidence.fingerprints.is_empty() {
            return Ok(Observation::Unidentified);
        }
        self.mutate(|st, now| Ok(observe_in(st, now, evidence, &everything, None)))
    }

    /// What [`Registry::observe`] would answer for `evidence`, read-only: nothing is recorded (no address, no
    /// fingerprint, no name, no change), and the evidence's secret-looking name is dropped as `observe` drops it. For a
    /// caller that only needs to know which record a live connection is (the sessions panel), every second. It matches
    /// against every host (the panel is not an agent's view); an agent's view asks [`View::recognise`].
    pub fn lookup(&self, evidence: &Evidence) -> Lookup {
        let evidence = &evidence.without_secret_name();
        self.read(|st| lookup_in(st, evidence, &everything))
    }

    /// The person says that the machine `evidence` is `host`, one of several records that share its key and that the
    /// matching cannot tell apart (an unnamed machine, or the same name and address on several records). The record gets
    /// the address (and the machine name when it has none), so the next connection finds it by the address; the
    /// address is taken off the other records that share the key, because the person said they are not at it. A record
    /// that would be left without any address is refused: it is a duplicate for the person to delete. Returns the record.
    pub fn settle_here(&self, host: &str, evidence: &Evidence) -> Result<Host> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        self.mutate(|st, now| {
            let i = index_of_kind(st, host, RecordKind::Host)?;
            if !st.hosts[i].fingerprints.iter().any(|f| evidence.fingerprints.iter().any(|e| e.same(f))) {
                return Err(invalid("host", host, "does not share the key of the machine"));
            }
            let others: Vec<usize> = (0..st.hosts.len())
                .filter(|&j| j != i && st.hosts[j].is_host() && st.hosts[j].has_address(&evidence.address) && st.hosts[j].fingerprints.iter().any(|f| evidence.fingerprints.iter().any(|e| e.same(f))))
                .collect();
            if others.iter().any(|&j| st.hosts[j].addresses.len() < 2) {
                return Err(invalid("host", host, "another record with this key and address has no other address: delete the duplicate"));
            }
            for j in others {
                let other = st.hosts[j].id.clone();
                st.hosts[j].addresses.retain(|a| a.address != evidence.address);
                push_change(st, now, ChangeKind::HostAddressRemoved { host: other, address: evidence.address.clone() });
            }
            if touch_address(&mut st.hosts[i], &evidence.address, now) {
                push_change(st, now, ChangeKind::HostAddressAdded { host: host.to_string(), address: evidence.address.clone() });
            }
            if let (Some(name), None) = (&evidence.machine_name, &st.hosts[i].machine_name) {
                st.hosts[i].machine_name = Some(name.clone());
                push_change(st, now, ChangeKind::HostNameSet { host: host.to_string(), machine_name: Some(name.clone()) });
            }
            Ok(st.hosts[i].clone())
        })
    }

    /// The person says that `address`, which `host` was reached at, is another machine: it has the same key and the
    /// same name (a clone whose hostname was never changed, which the matching joined as one machine reached at two
    /// addresses). The address moves to a new record that has the machine name and the fingerprints of `host`. A host
    /// with only this address is refused. Returns the new record.
    pub fn split_address(&self, host: &str, address: &str) -> Result<Host> {
        self.mutate(|st, now| {
            let i = index_of_kind(st, host, RecordKind::Host)?;
            if !st.hosts[i].has_address(address) {
                return Err(invalid("address", address, "is not an address of the host"));
            }
            if st.hosts[i].addresses.len() < 2 {
                return Err(invalid("address", address, "is the only address of the host"));
            }
            let ev = Evidence { address: address.to_string(), machine_name: st.hosts[i].machine_name.clone(), fingerprints: st.hosts[i].fingerprints.clone() };
            st.hosts[i].addresses.retain(|a| a.address != address);
            push_change(st, now, ChangeKind::HostAddressRemoved { host: host.to_string(), address: address.to_string() });
            Ok(create_host_in(st, &ev, now, None, None))
        })
    }

    /// Only rule 3 of the matching: gives an added record its fingerprints when `evidence` is its first connection and
    /// no host has one of the fingerprints yet. Nothing else is recorded. For a connection whose machine name is not
    /// known, where [`Registry::observe`] is not asked (the person's own SSH session before a hand-over).
    pub fn observe_added(&self, evidence: &Evidence) -> Result<Option<Host>> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        self.mutate(|st, now| {
            if evidence.fingerprints.is_empty() || st.hosts.iter().any(|h| evidence.fingerprints.iter().any(|f| h.fingerprints.iter().any(|o| o.same(f)))) {
                return Ok(None);
            }
            Ok(added_record_for(st, evidence, &everything).map(|i| {
                identify_added(st, i, evidence, now);
                st.hosts[i].clone()
            }))
        })
    }

    /// The records without a fingerprint that were added for `address` although the machine there is `host`, which was
    /// known already under another address: the name agrees or is missing. Asked right after `host` was observed at
    /// `address`; the caller joins them with [`Registry::merge_hosts`] (`host` stays).
    pub fn added_duplicates(&self, host: &str, address: &str) -> Vec<Host> {
        self.read(|st| {
            let Some(known) = st.hosts.iter().find(|h| h.id == host && h.is_host() && !h.awaits_identity() && h.has_address(address)) else { return Vec::new() };
            let agrees = |h: &Host| match (&h.machine_name, &known.machine_name) {
                (Some(a), Some(b)) => same_name(a, b),
                _ => true,
            };
            st.hosts.iter().filter(|h| h.id != host && h.is_host() && h.awaits_identity() && h.known_at(address) && agrees(h)).cloned().collect()
        })
    }

    /// Creates a host record from `evidence` without matching: the human said it is a different machine (after
    /// [`Observation::KeyChanged`], or after a name change of a cloned machine). Requires an address; fingerprints
    /// may be shared with other hosts.
    pub fn create_host(&self, evidence: &Evidence) -> Result<Host> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        self.mutate(|st, now| Ok(create_host_in(st, evidence, now, None, None)))
    }

    /// An agent adds a host it found without connecting to it: a record with the address, the machine name when known,
    /// who added it and why, and no fingerprint. Nothing is guessed: an address a host has already gives that host, and
    /// what could be the same machine (the same host at another port, the same machine name) is returned unless
    /// `another` says it is another machine. Only machines are compared: an API server at `10.0.0.5:6443` says nothing
    /// about the host at `10.0.0.5:22`. `agent` is `<cli>:<conversation id>`. An agent may add any number of hosts: only the questions about similar records
    /// guard it. All in one step, so two calls at once make one
    /// record.
    pub fn add_host_by_agent(&self, host: &str, port: u16, machine_name: Option<&str>, agent: &str, why: &str, another: bool) -> Result<HostAddition> {
        let new = NewHost::checked(host, port, machine_name, agent, why, another)?;
        self.mutate(|st, now| Ok(add_host_in(st, now, new, &everything, None)))
    }

    /// The human said the machine was reinstalled: its new fingerprints belong to `host`. Returns how many were new.
    /// For a machine only; a cluster's counterpart is [`Registry::confirm_cluster`].
    pub fn add_fingerprints(&self, host: &str, fingerprints: &[Fingerprint]) -> Result<usize> {
        check_machine_fingerprints(fingerprints)?;
        self.mutate(|st, now| {
            let i = index_of_kind(st, host, RecordKind::Host)?;
            let added = merge_fingerprints(&mut st.hosts[i], fingerprints);
            let n = added.len();
            if n > 0 {
                push_change(st, now, ChangeKind::HostFingerprintsAdded { host: host.to_string(), fingerprints: added });
            }
            Ok(n)
        })
    }

    /// The human accepted the machine's new name (after `name_changed`), or gave a cluster or an account another label.
    /// A label can suggest the mark "production" (see [`cluster`](mod@crate::cluster)).
    pub fn set_machine_name(&self, host: &str, name: &str) -> Result<()> {
        let name = validate_machine_name(name)?;
        self.mutate(|st, now| {
            let i = host_index(st, host)?;
            if st.hosts[i].machine_name.as_deref() != Some(name.as_str()) {
                st.hosts[i].machine_name = Some(name.clone());
                push_change(st, now, ChangeKind::HostNameSet { host: host.to_string(), machine_name: Some(name.clone()) });
                cluster::suggest_for_record(st, i, &name, now);
            }
            Ok(())
        })
    }

    // ---- one machine over several channels

    /// What the registry makes of `fingerprints` that `host` reported over its own channel (not matched at a connect).
    /// A public key is known to everybody who connects to its machine, so a report is no proof by itself. Another record that
    /// holds the key is the same machine when a connection has also seen the key where this host is reached: at the same
    /// address, each service at its standard port (behind forwarded ports one address can be several machines), within a day
    /// (an address changes its owner), and when both records have the same machine name. Different names are a clone of the
    /// image (see [`Registry::clones`]); a record without a name leaves it unproven. A gateway that forwards both standard
    /// ports to two machines, one of which reports the other's key and name, still looks like one machine here. A machine
    /// is never joined by its name and address alone. Changes nothing.
    pub fn identify(&self, host: &str, fingerprints: &[Fingerprint]) -> Result<Identification> {
        self.read(|st| {
            let i = index_of_kind(st, host, RecordKind::Host)?;
            let mine = &st.hosts[i];
            let others: Vec<usize> = (0..st.hosts.len()).filter(|&j| j != i && st.hosts[j].is_host() && st.hosts[j].fingerprints.iter().any(|o| fingerprints.iter().any(|f| o.same(f)))).collect();
            if others.is_empty() {
                return Ok(Identification::Unclaimed);
            }
            let named = |j: usize| mine.machine_name.is_some() && st.hosts[j].machine_name.is_some();
            let is_clone = |j: usize| matches!((&mine.machine_name, &st.hosts[j].machine_name), (Some(a), Some(b)) if !same_name(a, b));
            let (clones, same): (Vec<usize>, Vec<usize>) = others.into_iter().partition(|&j| is_clone(j));
            Ok(match same.as_slice() {
                [] => Identification::Clones { hosts: clones.into_iter().map(|j| st.hosts[j].clone()).collect() },
                [j] if !named(*j) || !at_one_address(mine, &st.hosts[*j]) => Identification::Unproven { host: st.hosts[*j].clone() },
                [j] => {
                    // Hosts are kept in the order they were created: the older record keeps its identifier.
                    let (keep, absorb) = if *j < i { (*j, i) } else { (i, *j) };
                    Identification::SameMachine { keep: st.hosts[keep].id.clone(), absorb: st.hosts[absorb].id.clone() }
                }
                many => Identification::Ambiguous { hosts: many.iter().map(|&j| st.hosts[j].clone()).collect() },
            })
        })
    }

    /// Joins two records of one machine (the answer of [`Registry::identify`]): `absorb` disappears and `keep` has what
    /// both knew.
    /// - fingerprints and addresses: the union (an address both had keeps the earlier first and the later last time);
    /// - the machine name: `keep`'s, or `absorb`'s when `keep` has none;
    /// - the name a person gave: likewise;
    /// - the own workspace: likewise;
    /// - placements: `keep`'s, then the ones only `absorb` had, in its order;
    /// - `reachable_from`: per core instance the newest connection, as [`Registry::merge_reach`].
    ///
    /// The change list stays what the server already folds, with no new kind: the additions are recorded for `keep`
    /// (`host_fingerprints_added`, `host_address_added`, `host_name_set`, `host_assigned`), and `host_unassigned` takes
    /// each placement away from `absorb`, so the server stops showing the facts and notes it still has under that
    /// identifier. The cores' own connections reach the server again with the next `host_reached` of `keep`.
    /// Two clusters or two accounts can be joined the same way (their hints, scopes and marks too); records of different
    /// kinds are refused with [`Error::WrongKind`], which [`Registry::check_merge`] tells before anything is merged.
    ///
    /// The registry remembers which record went where ([`Registry::current_id`], [`Registry::merged_into`]).
    ///
    /// Returns the merged host. The caller merges the knowledge base first (its `merge_host` can be repeated), so a
    /// crash between the two leaves two records that the next call joins.
    pub fn merge_hosts(&self, keep: &str, absorb: &str) -> Result<Host> {
        self.merge(keep, absorb, false)
    }

    /// [`Registry::merge_hosts`] on an agent's word alone, after [`Registry::judge_claim`]: the merge is remembered as such
    /// ([`MergedHost::claimed`]), and what the absorbed record says of how the machine is reached is not taken as known: its
    /// addresses wait for the person ([`AddressRecord::claimed`]), and its `reachable_from` stays behind.
    pub fn merge_claimed_hosts(&self, keep: &str, absorb: &str) -> Result<Host> {
        self.merge(keep, absorb, true)
    }

    fn merge(&self, keep: &str, absorb: &str, claimed: bool) -> Result<Host> {
        self.mutate(|st, now| {
            let (k, a) = mergeable(st, keep, absorb)?;
            let gone = st.hosts[a].clone();
            let placed_before = st.hosts[k].systems.clone();
            let added = merge_fingerprints(&mut st.hosts[k], &gone.fingerprints);
            if !added.is_empty() {
                push_change(st, now, ChangeKind::HostFingerprintsAdded { host: keep.to_string(), fingerprints: added });
            }
            for addr in &gone.addresses {
                let known = st.hosts[k].addresses.iter_mut().find(|r| r.address == addr.address);
                let known = known.map(|r| {
                    r.confirmed |= addr.confirmed;
                    r.claimed &= claimed || addr.claimed;
                    r
                });
                match known {
                    // The times of an added record say when the address was written down, not when it was reached.
                    Some(_) if gone.awaits_identity() => {}
                    Some(r) => {
                        r.first_seen = r.first_seen.clone().min(addr.first_seen.clone());
                        r.last_seen = r.last_seen.clone().max(addr.last_seen.clone());
                    }
                    None => {
                        st.hosts[k].addresses.push(AddressRecord { claimed: claimed || addr.claimed, ..addr.clone() });
                        push_change(st, now, ChangeKind::HostAddressAdded { host: keep.to_string(), address: addr.address.clone() });
                    }
                }
            }
            if let (None, Some(name)) = (&st.hosts[k].machine_name, &gone.machine_name) {
                st.hosts[k].machine_name = Some(name.clone());
                push_change(st, now, ChangeKind::HostNameSet { host: keep.to_string(), machine_name: Some(name.clone()) });
            }
            if let (None, Some(name)) = (&st.hosts[k].given_name, &gone.given_name) {
                st.hosts[k].given_name = Some(name.clone());
                push_change(st, now, ChangeKind::HostGivenNameSet { host: keep.to_string(), given_name: Some(name.clone()) });
            }
            for s in &gone.systems {
                if !st.hosts[k].systems.contains(s) {
                    st.hosts[k].systems.push(s.clone());
                    push_change(st, now, ChangeKind::HostAssigned { host: keep.to_string(), system: s.clone() });
                }
            }
            if st.hosts[k].workspace.is_none() && gone.workspace.is_some() {
                workspace::put_host(st, k, gone.workspace.clone(), now);
            }
            cluster::merge_into(st, k, &gone, &placed_before, now);
            for r in gone.reachable_from.iter().filter(|_| !claimed) {
                match st.hosts[k].reachable_from.iter_mut().find(|o| o.instance == r.instance) {
                    Some(o) if o.last_connected >= r.last_connected => {}
                    Some(o) => *o = r.clone(),
                    None => st.hosts[k].reachable_from.push(r.clone()),
                }
            }
            for s in &gone.systems {
                push_change(st, now, ChangeKind::HostUnassigned { host: absorb.to_string(), system: s.clone() });
            }
            st.hosts.remove(a);
            st.note_merge(keep, absorb, claimed, now);
            let k = host_index(st, keep)?;
            Ok(st.hosts[k].clone())
        })
    }

    /// The person says that `host` is at the address `part` (its host part, any port): it counts from now on although only an
    /// agent's merge had brought it ([`AddressRecord::claimed`]). Returns whether something changed.
    pub fn vouch_address(&self, host: &str, part: &str) -> Result<bool> {
        let Some(part) = host_part(part) else { return Ok(false) };
        self.mutate(|st, _| {
            let i = host_index(st, host)?;
            let mut changed = false;
            for a in st.hosts[i].addresses.iter_mut().filter(|a| a.claimed && host_part(&a.address).as_deref() == Some(part.as_str())) {
                (a.claimed, changed) = (false, true);
            }
            Ok(changed)
        })
    }

    /// The person says that `host` is at `address`, one that waits for them ([`AddressRecord::claimed`]): this one alone, written as
    /// in the record. [`Registry::vouch_address`] is what follows from a way in, whatever its port.
    pub fn accept_address(&self, host: &str, address: &str) -> Result<Host> {
        self.mutate(|st, _| {
            let i = host_index(st, host)?;
            let waiting = st.hosts[i].addresses.iter_mut().find(|a| a.claimed && a.address == address);
            waiting.ok_or_else(|| Error::AddressNotWaiting(host.to_string()))?.claimed = false;
            Ok(st.hosts[i].clone())
        })
    }

    /// The person says that `host` is not at `address`, one that waits for them. An address that counts is not taken away here:
    /// it came from the machine's connections or from the person. The last address of a host stays.
    pub fn remove_claimed_address(&self, host: &str, address: &str) -> Result<Host> {
        self.mutate(|st, now| {
            let i = host_index(st, host)?;
            if !st.hosts[i].addresses.iter().any(|a| a.claimed && a.address == address) {
                return Err(Error::AddressNotWaiting(host.to_string()));
            }
            if st.hosts[i].addresses.len() < 2 {
                return Err(Error::OnlyAddress(host.to_string()));
            }
            st.hosts[i].addresses.retain(|a| a.address != address);
            push_change(st, now, ChangeKind::HostAddressRemoved { host: host.to_string(), address: address.to_string() });
            Ok(st.hosts[i].clone())
        })
    }

    /// Whether [`Registry::merge_hosts`] would accept the two records. The caller asks before it merges the knowledge
    /// base, whose merge comes first and does not know the kinds.
    pub fn check_merge(&self, keep: &str, absorb: &str) -> Result<()> {
        self.read(|st| mergeable(st, keep, absorb).map(|_| ()))
    }

    // ---- reachability

    /// Says which core instance this registry belongs to. The server's list never speaks for it ([`Registry::sync_reach`]),
    /// also before the first connection of a run.
    pub fn set_own_instance(&self, instance: &str) -> Result<()> {
        let instance = check_instance(instance)?;
        self.own_instances.lock().unwrap_or_else(PoisonError::into_inner).insert(instance);
        Ok(())
    }

    /// A terminal or tool of `core` connected to `host` now. The entry of the core's instance gets the time; a first
    /// connection, a change of the core's computer or account, and a connection more than [`REACH_REFRESH`] after
    /// the recorded one write a `host_reached` change, so the change list does not grow with every tool call. Returns
    /// whether something was written.
    pub fn record_reach(&self, host: &str, core: &CoreRef) -> Result<bool> {
        let core = CoreRef { instance: check_instance(&core.instance)?, host: validate_core_label("core host", &core.host)?, account: validate_core_label("core account", &core.account)? };
        self.own_instances.lock().unwrap_or_else(PoisonError::into_inner).insert(core.instance.clone());
        self.mutate(|st, now| {
            let i = host_index(st, host)?;
            let at = parse_time(now);
            let h = &mut st.hosts[i];
            let write = match h.reachable_from.iter_mut().find(|r| r.instance == core.instance) {
                Some(r) => {
                    let stale = match (parse_time(&r.last_connected), at) {
                        (Some(old), Some(new)) => new - old >= REACH_REFRESH,
                        _ => true,
                    };
                    if stale || r.host != core.host || r.account != core.account {
                        r.host = core.host.clone();
                        r.account = core.account.clone();
                        r.last_connected = now.to_string();
                        true
                    } else {
                        false
                    }
                }
                None => {
                    h.reachable_from.push(Reach { instance: core.instance.clone(), host: core.host.clone(), account: core.account.clone(), last_connected: now.to_string() });
                    true
                }
            };
            if write {
                push_change(st, now, ChangeKind::HostReached { host: host.to_string(), instance: core.instance, core_host: core.host, account: core.account });
            }
            Ok(write)
        })
    }

    /// Takes the entries other cores reported (the server's shared registry) into the host's list: per core instance the
    /// newest connection wins. Entries that fail the checks are skipped, and entries of this core: only
    /// [`Registry::record_reach`] knows what it connected to. Nothing is added to the change list: these
    /// connections were already uploaded by the cores that made them. Returns how many entries were added or advanced.
    pub fn merge_reach(&self, host: &str, entries: &[Reach]) -> Result<usize> {
        self.sync_reach(host, entries, false)
    }

    /// [`Registry::merge_reach`], and with `prune` the entries of other cores that the server's list (`entries`, the
    /// whole list the server holds for this machine) no longer has are dropped: a core that stopped reaching the host,
    /// or left the organisation, does not stay in `reachable_from` for ever. The entry of this core is never dropped
    /// (the server may not have its change yet): see [`Registry::set_own_instance`]. Returns how
    /// many entries were added, advanced or dropped.
    pub fn sync_reach(&self, host: &str, entries: &[Reach], prune: bool) -> Result<usize> {
        // Before it is known which entry is this core's (`set_own_instance`, `record_reach`) nothing is dropped.
        let own = self.own_instances.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let prune = prune && !own.is_empty();
        self.mutate(|st, _| {
            let i = host_index(st, host)?;
            let mut changed = 0;
            for e in entries {
                let (Ok(instance), Ok(core_host), Ok(account)) = (check_instance(&e.instance), validate_core_label("core host", &e.host), validate_core_label("core account", &e.account)) else { continue };
                if own.contains(&instance) || parse_time(&e.last_connected).is_none() {
                    continue;
                }
                let list = &mut st.hosts[i].reachable_from;
                match list.iter_mut().find(|r| r.instance == instance) {
                    Some(r) if r.last_connected >= e.last_connected => {}
                    Some(r) => {
                        *r = Reach { instance, host: core_host, account, last_connected: e.last_connected.clone() };
                        changed += 1;
                    }
                    None => {
                        list.push(Reach { instance, host: core_host, account, last_connected: e.last_connected.clone() });
                        changed += 1;
                    }
                }
            }
            if prune {
                let listed = |instance: &str| entries.iter().any(|e| e.instance == instance);
                let list = &mut st.hosts[i].reachable_from;
                let before = list.len();
                list.retain(|r| listed(&r.instance) || own.contains(&r.instance));
                changed += before - list.len();
            }
            Ok(changed)
        })
    }

    // ---- systems

    /// Creates a system with a new UUID. The prefix must follow the `partnerit-beads` rule and be unused by every other
    /// system; `areas` follow [`AREAS`] (trimmed, repeats dropped); `by` is the user identifier given by the caller.
    pub fn create_system(&self, name: &str, prefix: &str, areas: &[String], by: &str) -> Result<System> {
        let name = validate_system_name(name)?;
        validate_prefix(prefix)?;
        let areas = validate_areas(areas)?;
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| create_system_in(st, now, name, prefix, areas, by, None, None))
    }

    /// An agent creates a system: the checks of [`Registry::create_system`], and the systems with the same or a similar
    /// name are returned instead unless `another` says it is another one. `agent` (`<cli>:<conversation id>`) is recorded
    /// as the creator with `why`.
    pub fn create_system_by_agent(&self, name: &str, prefix: &str, areas: &[String], agent: &str, why: &str, another: bool) -> Result<SystemAddition> {
        let new = NewSystem::checked(name, prefix, areas, agent, why, another)?;
        self.mutate(|st, now| add_system_in(st, now, new, &|_| true, None))
    }

    /// Adds a system another station made, with the identifier, name, prefix and areas the server's registry gives
    /// (attaching a host to an existing system of the organisation). Outcomes:
    /// - a local system with this identifier exists: it is kept unchanged and returned as [`Adoption::Existing`],
    ///   with the fields that differ (so adopting twice changes nothing);
    /// - another local system without a workspace uses the prefix: [`Error::DuplicatePrefix`], nothing is added (a prefix is
    ///   unique within a workspace; the caller tells the user);
    /// - otherwise the system is added ([`Adoption::Created`]) and recorded as `system_created` with `adopted`.
    ///
    /// Every value passes the same checks as [`Registry::create_system`]; the identifier must be a UUID.
    pub fn adopt_system(&self, id: &str, name: &str, prefix: &str, areas: &[String], by: &str) -> Result<Adoption> {
        let id = check_uuid(id)?;
        let name = validate_system_name(name)?;
        validate_prefix(prefix)?;
        let areas = validate_areas(areas)?;
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            if st.deleted_systems.iter().any(|d| d.id == id) {
                return Err(Error::DeletedSystem(id.clone()));
            }
            if let Some(s) = st.systems.iter().find(|s| s.id == id) {
                let mut differs = Vec::new();
                if s.name != name {
                    differs.push("name");
                }
                if s.prefix != prefix {
                    differs.push("prefix");
                }
                if s.areas != areas {
                    differs.push("areas");
                }
                return Ok(Adoption::Existing { system: s.clone(), differs });
            }
            // An adopted system has no workspace yet; the synchronisation of workspaces may put it into one later, where an
            // equal prefix is a collision that both systems keep.
            if prefix_holder(st, prefix, None, None).is_some() {
                return Err(Error::DuplicatePrefix(prefix.to_string()));
            }
            let s = System { id: id.clone(), name, prefix: prefix.to_string(), areas: areas.clone(), created_at: now.to_string(), created_by: by, added_by_agent: None, workspace: None, workspace_at: None, deleted_on_server: None };
            push_change(
                st,
                now,
                ChangeKind::SystemCreated {
                    system: s.id.clone(),
                    name: s.name.clone(),
                    prefix: s.prefix.clone(),
                    areas: s.areas.clone(),
                    created_by: s.created_by.clone(),
                    adopted: true,
                },
            );
            st.systems.push(s.clone());
            Ok(Adoption::Created(s))
        })
    }

    pub fn rename_system(&self, system: &str, name: &str) -> Result<()> {
        let name = validate_system_name(name)?;
        self.mutate(|st, now| {
            let i = system_index(st, system)?;
            if st.systems[i].name != name {
                st.systems[i].name = name.clone();
                push_change(st, now, ChangeKind::SystemRenamed { system: system.to_string(), name });
            }
            Ok(())
        })
    }

    /// Deletes a system: every host placed in it is taken out (`host_unassigned`, the hosts stay in the registry),
    /// the system is removed, a tombstone is kept and one `system_deleted` change is recorded, all in one write. `by` is
    /// the user identifier given by the caller. An unknown system is [`Error::UnknownSystem`], also one that was deleted
    /// before. The knowledge base, the settings and the issue database of the system are the caller's to remove.
    pub fn delete_system(&self, system: &str, by: &str) -> Result<Deletion> {
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            let i = system_index(st, system)?;
            let gone = st.systems.remove(i);
            let mut unassigned_hosts = Vec::new();
            for h in 0..st.hosts.len() {
                if let Some(p) = st.hosts[h].systems.iter().position(|s| s == system) {
                    st.hosts[h].systems.remove(p);
                    cluster::leave(&mut st.hosts[h], system);
                    let host = st.hosts[h].id.clone();
                    push_change(st, now, ChangeKind::HostUnassigned { host: host.clone(), system: system.to_string() });
                    workspace::host_left(st, h, gone.workspace.clone(), now);
                    unassigned_hosts.push(host);
                }
            }
            push_change(st, now, ChangeKind::SystemDeleted { system: system.to_string(), deleted_by: by.clone() });
            st.deleted_systems.push(DeletedSystem { id: system.to_string(), deleted_at: now.to_string(), deleted_by: by });
            Ok(Deletion { system: gone, unassigned_hosts })
        })
    }

    /// The server answered that these systems were deleted there (`(system, deleted_at)`). The local copies stay as they are
    /// and get the mark [`System::deleted_on_server`]; while a system has it, the synchronisation keeps back what is about it.
    /// Returns the systems that got the mark now: one this core does not hold, or that has the mark already, is not among them.
    pub fn mark_deleted_on_server(&self, deleted: &[(String, String)]) -> Result<Vec<System>> {
        self.mutate(|st, now| {
            let mut marked = Vec::new();
            for (id, at) in deleted {
                let Some(s) = st.systems.iter_mut().find(|s| s.id.eq_ignore_ascii_case(id) && s.deleted_on_server.is_none()) else { continue };
                let deleted_at = if parse_time(at).is_some() { at.clone() } else { now.to_string() };
                s.deleted_on_server = Some(DeletedOnServer { deleted_at, kept: false });
                marked.push(s.clone());
            }
            Ok(marked)
        })
    }

    /// The server has the system (again): takes the mark off, also from a copy the person kept. Returns the system when it had
    /// the mark.
    pub fn back_on_server(&self, system: &str) -> Result<Option<System>> {
        self.mutate(|st, _| Ok(st.systems.iter_mut().find(|s| s.id.eq_ignore_ascii_case(system)).and_then(|s| s.deleted_on_server.take().map(|_| s.clone()))))
    }

    /// The person keeps the copy of a system that was deleted on the server as a local one. `Ok(false)`: the system has no
    /// mark, or was kept before; nothing changed.
    pub fn keep_local(&self, system: &str) -> Result<bool> {
        self.mutate(|st, _| {
            let i = system_index(st, system)?;
            Ok(match &mut st.systems[i].deleted_on_server {
                Some(m) if !m.kept => {
                    m.kept = true;
                    true
                }
                _ => false,
            })
        })
    }

    /// The local copies of systems that were deleted on the server, kept ones too: nothing about them is uploaded.
    pub fn deleted_on_server(&self) -> std::collections::HashSet<String> {
        self.read(|st| st.systems.iter().filter(|s| s.deleted_on_server.is_some()).map(|s| s.id.clone()).collect())
    }

    /// The system that uses `prefix` in `workspace` (`None`: in no workspace), if any: the prefix of a system is unique
    /// within its workspace.
    pub fn system_with_prefix_in(&self, prefix: &str, workspace: Option<&str>) -> Option<System> {
        self.read(|st| prefix_holder(st, prefix, workspace, None).cloned())
    }

    /// Whether `id` is the identifier of a system that was deleted.
    pub fn is_deleted(&self, id: &str) -> bool {
        self.read(|st| st.deleted_systems.iter().any(|d| d.id == id))
    }

    /// Places a host in a system (adds the pair to its placements). A host may be in several systems: a placement it
    /// already has changes nothing, and nothing is refused because of another placement. Issues are not moved.
    pub fn assign(&self, host: &str, system: &str) -> Result<()> {
        self.mutate(|st, now| assign_in(st, now, host, system))
    }

    /// Takes a host out of one system (removes that pair only). Out of its last one, it stays in that system's workspace. A pair the host does not have changes nothing; the
    /// system need not exist any more.
    pub fn unassign(&self, host: &str, system: &str) -> Result<()> {
        self.mutate(|st, now| {
            let h = host_index(st, host)?;
            if let Some(i) = st.hosts[h].systems.iter().position(|s| s == system) {
                let s = st.hosts[h].systems.remove(i);
                cluster::leave(&mut st.hosts[h], system);
                push_change(st, now, ChangeKind::HostUnassigned { host: host.to_string(), system: s });
                if let Ok(s) = system_index(st, system) {
                    workspace::host_left(st, h, st.systems[s].workspace.clone(), now);
                }
            }
            Ok(())
        })
    }

    // ---- reading

    pub fn systems(&self) -> Vec<System> {
        self.read(|st| st.systems.clone())
    }

    /// Every record, of every kind: a caller that means machines asks [`Host::is_host`].
    pub fn hosts(&self) -> Vec<Host> {
        self.read(|st| st.hosts.clone())
    }

    /// For each host that has clones, the other hosts that share at least one fingerprint with it under a different
    /// machine name (job-7t6, owner's decision 2026-12-11: a clone stays a separate host, but is marked). Hosts without a
    /// clone are absent from the map. Decisions:
    /// - "different name" means both hosts have a name and [`same_name`] says they differ. A host without a name is not
    ///   reported as a clone (it may simply not have been named yet), and `web1` / `web1.example` are one machine;
    /// - the window has no revoked or expired evidence: a fingerprint on a host record stays until the record is
    ///   changed (a reinstalled machine's new key is *added* by the human, see [`Registry::add_fingerprints`]), so
    ///   every fingerprint on a record counts;
    /// - the list of a host is sorted by the other host's name and id, so the answer is stable.
    pub fn clones(&self) -> std::collections::HashMap<String, Vec<CloneOf>> {
        self.read(|st| clones_in(&st.hosts))
    }

    pub fn host(&self, id: &str) -> Option<Host> {
        self.read(|st| st.hosts.iter().find(|h| h.id == id).cloned())
    }

    pub fn system(&self, id: &str) -> Option<System> {
        self.read(|st| st.systems.iter().find(|s| s.id == id).cloned())
    }

    /// The systems a host is placed in, in placement order. `Err` for an unknown host, empty for a host in no system.
    pub fn systems_of(&self, host: &str) -> Result<Vec<System>> {
        self.read(|st| {
            let h = host_index(st, host)?;
            Ok(st.hosts[h].systems.iter().filter_map(|s| st.systems.iter().find(|x| &x.id == s).cloned()).collect())
        })
    }

    /// The hosts placed in `system`.
    pub fn hosts_of(&self, system: &str) -> Result<Vec<Host>> {
        self.read(|st| {
            system_index(st, system)?;
            Ok(st.hosts.iter().filter(|h| h.systems.iter().any(|s| s == system)).cloned().collect())
        })
    }

    /// Where the issues of `host` go: one home per system it is placed in (in placement order), or, for a host in no
    /// system, the general database with the label `host:<short id>`.
    pub fn issue_homes(&self, host: &str) -> Result<Vec<IssueHome>> {
        self.read(|st| {
            let h = &st.hosts[host_index(st, host)?];
            Ok(if h.systems.is_empty() {
                vec![IssueHome::General { label: format!("host:{}", short_id(&h.id)) }]
            } else {
                h.systems.iter().map(|s| IssueHome::System(s.clone())).collect()
            })
        })
    }

    // ---- changes

    /// Every system with whether it was taken from the server's registry ([`Registry::adopt_system`]) instead of made here, as
    /// the change list says it. A system without its change is left out: nothing is known about it.
    pub fn adopted_systems(&self) -> std::collections::HashMap<String, bool> {
        self.read(|st| {
            let made = st.changes.iter().filter_map(|c| match &c.kind {
                ChangeKind::SystemCreated { system, adopted, .. } => Some((system.clone(), *adopted)),
                _ => None,
            });
            made.collect()
        })
    }

    /// Changes with a sequence number above `seq` (0 gives all), oldest first.
    pub fn changes_since(&self, seq: u64) -> Vec<Change> {
        self.read(|st| st.changes.iter().filter(|c| c.seq > seq).cloned().collect())
    }

    /// The number of the last change, 0 when there is none.
    pub fn last_change(&self) -> u64 {
        self.read(|st| st.changes.last().map_or(0, |c| c.seq))
    }
}
