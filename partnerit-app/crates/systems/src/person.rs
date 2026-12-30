//! What a person does with the registry by hand (job-7qhx.27): adds a system without a host and a host without a
//! connection, edits both, and deletes a host. An agent has the first two only ([`Registry::create_system_by_agent`],
//! [`Registry::add_host_by_agent`]); editing and deleting are the person's.
//!
//! # Adding
//!
//! The checks are the agent's. What may exist already is returned, and the person goes on with
//! `another`. One thing `another` cannot do: add a second host at an address a host already has, unless the machine names
//! tell the two apart. Without them the first connection could not choose a record (rule 3 of the crate documentation),
//! and the new one would wait for ever. A host a person added is completed by its first connection exactly like an agent's,
//! and like it says nothing about trust in a host key.
//!
//! # Editing
//!
//! The address and the machine name of a host are what its first connection is matched by, so they can be corrected while
//! the record awaits its identity and not afterwards: then they come from the connections. The name shown
//! ([`Host::given_name`]) and the systems can change at any time. A cluster or an account has only its label to edit here.
//!
//! # Deleting a host, and cores that were offline
//!
//! The identifier of a host is made by the core that records it and never taken from another core or from the server: two
//! cores that reach one machine have two records with two identifiers, related by their fingerprints only. So:
//! - a deletion removes *this core's record*. Nothing brings the identifier back here, because nothing creates a host with
//!   a given identifier; a later connection to the machine makes a new record with a new one. That is why a deleted host,
//!   unlike a deleted system, needs no tombstone in this file: the `host_deleted` change is enough;
//! - on the server the deletion of an identifier wins over every other change of it, earlier or later by the clock and in
//!   whatever order they arrive (an item that waited in the queue of an offline device included). It is not "the latest
//!   wins": a late change of a deleted record must not bring back a half of it;
//! - another core's own record of the same machine is another record. It stays on that core and on the server with
//!   everything changed while the core was offline: that core still reaches the machine, and its person did not delete
//!   anything. Only the entry of the deleting core disappears from its `reachable_from`.

use crate::error::{invalid, Error, Result};
use crate::model::{
    address_host, looks_like_secret, validate_areas, validate_machine_name, validate_prefix, validate_system_name, validate_text, AddedByPerson, AddressRecord, ChangeKind, Evidence, Host, RecordKind, System, SystemAddition,
};
use crate::store::State;
use crate::{cluster, create_host_in, create_system_in, create_system_with, host_index, index_of_kind, push_change, same_name, similar_system_name, system_index, workspace, written_down, Registry};

/// Hosts that may be the one a person writes down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostConflict {
    /// These hosts have exactly this address. `another_possible`: the machine names tell them apart, so the person may go
    /// on; otherwise a machine name that differs from theirs is needed first (all of them need one).
    SameAddress { hosts: Vec<Host>, another_possible: bool },
    /// These have the same host at another port, or the same machine name. The person may go on.
    Similar(Vec<Host>),
}

/// The result of [`Registry::add_host_by_person`]. Only `Created` changes the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonHostAddition {
    Created(Host),
    Conflict(HostConflict),
}

/// New values for a system; `None` leaves the field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemEdit {
    pub name: Option<String>,
    pub prefix: Option<String>,
    /// The whole new list of system groups; `Some(vec![])`: in no group.
    pub areas: Option<Vec<String>>,
}

/// New values for a host; `None` leaves the field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostEdit {
    /// The name shown; `Some(None)` goes back to the machine's own. For a cluster or an account its label, which cannot be
    /// taken away.
    pub name: Option<Option<String>>,
    /// Only while the host awaits its identity.
    pub machine_name: Option<Option<String>>,
    /// Host and port. Only while the host awaits its identity.
    pub address: Option<(String, u16)>,
    /// All the systems of the host. The ones it keeps stay in their order, new ones follow.
    pub systems: Option<Vec<String>>,
}

/// The result of [`Registry::edit_host`]. Only `Changed` changes the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum HostEdited {
    Changed { before: Host, after: Host },
    Conflict(HostConflict),
}

/// What [`Registry::delete_host`] removed: the host as it was, with the systems it was in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDeletion {
    pub host: Host,
}

/// The hosts other than `except` that may be the one `ev` describes; `None` when there are none, or the person said it is
/// another one and that can be told.
fn conflict(st: &State, except: Option<&str>, ev: &Evidence, another: bool) -> Option<HostConflict> {
    let others = || st.hosts.iter().filter(|h| h.is_host() && Some(h.id.as_str()) != except);
    let same = |h: &Host| matches!((&h.machine_name, &ev.machine_name), (Some(a), Some(b)) if same_name(a, b));
    let there: Vec<Host> = others().filter(|h| h.has_address(&ev.address)).cloned().collect();
    if !there.is_empty() {
        let another_possible = ev.machine_name.is_some() && there.iter().all(|h| h.machine_name.is_some() && !same(h));
        return (!another || !another_possible).then_some(HostConflict::SameAddress { hosts: there, another_possible });
    }
    if another {
        return None;
    }
    let part = address_host(&ev.address);
    let similar: Vec<Host> = others().filter(|h| same(h) || h.addresses.iter().any(|a| address_host(&a.address) == part)).cloned().collect();
    (!similar.is_empty()).then_some(HostConflict::Similar(similar))
}

/// The rule for the name a person gives a host: [`validate_text`], and nothing that looks like a secret.
fn validate_given_name(s: &str) -> Result<String> {
    let name = validate_text("host name", s)?;
    if looks_like_secret(&name) {
        return Err(invalid("host name", "", "must not contain what looks like a secret"));
    }
    Ok(name)
}

fn set_systems(st: &mut State, i: usize, wanted: &[String], now: &str) -> Result<()> {
    for s in wanted {
        system_index(st, s)?;
    }
    let host = st.hosts[i].id.clone();
    let mut left = None;
    for s in st.hosts[i].systems.clone() {
        if !wanted.contains(&s) {
            st.hosts[i].systems.retain(|x| *x != s);
            cluster::leave(&mut st.hosts[i], &s);
            left = system_index(st, &s).ok();
            push_change(st, now, ChangeKind::HostUnassigned { host: host.clone(), system: s });
        }
    }
    for s in wanted {
        if !st.hosts[i].systems.contains(s) {
            st.hosts[i].systems.push(s.clone());
            push_change(st, now, ChangeKind::HostAssigned { host: host.clone(), system: s.clone() });
        }
    }
    if let Some(s) = left {
        workspace::host_left(st, i, st.systems[s].workspace.clone(), now);
    }
    Ok(())
}

impl Registry {
    /// A person adds a system; no host is needed. The checks of [`Registry::create_system`]; the systems with the same or
    /// a similar name are returned instead unless `another`. The system has no
    /// [`System::added_by_agent`], and `by` is its `created_by`, as for every system a person made.
    pub fn create_system_by_person(&self, name: &str, prefix: &str, areas: &[String], by: &str, another: bool) -> Result<SystemAddition> {
        let name = validate_system_name(name)?;
        validate_prefix(prefix)?;
        let areas = validate_areas(areas)?;
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            if !another {
                let similar: Vec<System> = st.systems.iter().filter(|s| similar_system_name(&s.name, &name)).cloned().collect();
                if !similar.is_empty() {
                    return Ok(SystemAddition::Similar(similar));
                }
            }
            create_system_in(st, now, name, prefix, areas, by, None, None).map(SystemAddition::Created)
        })
    }

    /// A person adds a host without connecting to it, in no system or in `system`: all in one write, so an unknown system
    /// leaves no host behind. See the module for `another`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_host_by_person(&self, host: &str, port: u16, machine_name: Option<&str>, name: Option<&str>, system: Option<&str>, by: &str, another: bool) -> Result<PersonHostAddition> {
        let evidence = written_down(host, port, machine_name)?;
        let name = name.map(validate_given_name).transpose()?;
        let user = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            if let Some(s) = system {
                system_index(st, s)?;
            }
            if let Some(c) = conflict(st, None, &evidence, another) {
                return Ok(PersonHostAddition::Conflict(c));
            }
            let id = create_host_in(st, &evidence, now, None, None).id;
            let i = host_index(st, &id)?;
            st.hosts[i].added_by_person = Some(AddedByPerson { user, at: now.to_string() });
            if name.is_some() {
                st.hosts[i].given_name = name.clone();
                push_change(st, now, ChangeKind::HostGivenNameSet { host: id, given_name: name });
            }
            if let Some(s) = system {
                set_systems(st, i, &[s.to_string()], now)?;
            }
            Ok(PersonHostAddition::Created(st.hosts[i].clone()))
        })
    }

    /// A person edits a system; every value is checked before anything changes. Returns the system before and after.
    /// Whether the prefix may change is the caller's question: the identifiers of the issues in the system's database
    /// start with it, and this crate does not see the database.
    pub fn edit_system(&self, system: &str, edit: &SystemEdit) -> Result<(System, System)> {
        let name = edit.name.as_deref().map(validate_system_name).transpose()?;
        edit.prefix.as_deref().map(validate_prefix).transpose()?;
        let areas = edit.areas.as_deref().map(validate_areas).transpose()?;
        self.mutate(|st, now| {
            let i = system_index(st, system)?;
            let before = st.systems[i].clone();
            if let Some(name) = name.filter(|n| *n != before.name) {
                st.systems[i].name = name.clone();
                push_change(st, now, ChangeKind::SystemRenamed { system: system.to_string(), name });
            }
            if let Some(prefix) = edit.prefix.clone().filter(|p| *p != before.prefix) {
                if crate::prefix_holder(st, &prefix, before.workspace.as_deref(), Some(system)).is_some() {
                    return Err(Error::DuplicatePrefix(prefix));
                }
                st.systems[i].prefix = prefix.clone();
                push_change(st, now, ChangeKind::SystemPrefixSet { system: system.to_string(), prefix });
            }
            if let Some(areas) = areas.filter(|a| *a != before.areas) {
                st.systems[i].areas = areas.clone();
                push_change(st, now, ChangeKind::SystemAreaSet { system: system.to_string(), areas });
            }
            Ok((before, st.systems[i].clone()))
        })
    }

    /// A person edits a host (see the module for what can change when). Everything is written at once or nothing is.
    /// [`Error::Identified`]: the address or the machine name of a host that is known by its key. A cluster or an account
    /// takes a new label only; anything else is [`Error::WrongKind`].
    pub fn edit_host(&self, host: &str, edit: &HostEdit, another: bool) -> Result<HostEdited> {
        self.mutate(|st, now| {
            let i = host_index(st, host)?;
            let before = st.hosts[i].clone();
            if !before.is_host() {
                if edit.machine_name.is_some() || edit.address.is_some() || edit.systems.is_some() {
                    return Err(Error::WrongKind { host: host.to_string(), found: before.kind, needed: RecordKind::Host });
                }
                if let Some(label) = &edit.name {
                    let label = validate_machine_name(label.as_deref().unwrap_or(""))?;
                    if before.machine_name.as_deref() != Some(label.as_str()) {
                        st.hosts[i].machine_name = Some(label.clone());
                        push_change(st, now, ChangeKind::HostNameSet { host: host.to_string(), machine_name: Some(label.clone()) });
                        cluster::suggest_for_record(st, i, &label, now);
                    }
                }
                return Ok(HostEdited::Changed { before, after: st.hosts[i].clone() });
            }

            let machine_name = match &edit.machine_name {
                Some(n) => n.as_deref().map(validate_machine_name).transpose()?,
                None => before.machine_name.clone(),
            };
            let address = match &edit.address {
                Some((h, p)) => Some(written_down(h, *p, None)?.address),
                None => None,
            };
            // Equal to one it has: nothing to correct, also for an identified host (a form sends every field back).
            let address = address.filter(|a| !before.has_address(a));
            if machine_name != before.machine_name || address.is_some() {
                if !before.awaits_identity() {
                    return Err(Error::Identified { host: host.to_string(), what: if address.is_some() { "address" } else { "machine name" } });
                }
                let ev = Evidence { address: address.clone().or_else(|| before.addresses.first().map(|a| a.address.clone())).unwrap_or_default(), machine_name: machine_name.clone(), fingerprints: Vec::new() };
                if let Some(c) = conflict(st, Some(host), &ev, another) {
                    return Ok(HostEdited::Conflict(c));
                }
            }
            if let Some(address) = address {
                for a in std::mem::take(&mut st.hosts[i].addresses) {
                    push_change(st, now, ChangeKind::HostAddressRemoved { host: host.to_string(), address: a.address });
                }
                st.hosts[i].addresses.push(AddressRecord::seen(&address, now));
                push_change(st, now, ChangeKind::HostAddressAdded { host: host.to_string(), address });
            }
            if machine_name != before.machine_name {
                st.hosts[i].machine_name = machine_name.clone();
                push_change(st, now, ChangeKind::HostNameSet { host: host.to_string(), machine_name });
            }
            if let Some(name) = &edit.name {
                let name = name.as_deref().map(validate_given_name).transpose()?;
                if name != before.given_name {
                    st.hosts[i].given_name = name.clone();
                    push_change(st, now, ChangeKind::HostGivenNameSet { host: host.to_string(), given_name: name });
                }
            }
            if let Some(wanted) = &edit.systems {
                set_systems(st, i, wanted, now)?;
            }
            Ok(HostEdited::Changed { before, after: st.hosts[i].clone() })
        })
    }

    /// A person deletes a host for good: it is taken out of its systems (`host_unassigned`), the record goes, and one
    /// `host_deleted` change is written, all at once. See the module for what that means for other cores. The knowledge,
    /// the settings and the labels of issues are the caller's to remove, and so is the question whether a session to the
    /// host is open. Only a machine: a cluster or an account is [`Error::WrongKind`].
    pub fn delete_host(&self, host: &str, by: &str) -> Result<HostDeletion> {
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            let i = index_of_kind(st, host, RecordKind::Host)?;
            let gone = st.hosts.remove(i);
            st.merged_hosts.retain(|m| m.kept != gone.id);
            for s in &gone.systems {
                push_change(st, now, ChangeKind::HostUnassigned { host: gone.id.clone(), system: s.clone() });
            }
            push_change(st, now, ChangeKind::HostDeleted { host: gone.id.clone(), deleted_by: by });
            Ok(HostDeletion { host: gone })
        })
    }

    /// A person deletes a cluster or a cloud account (job-iwj4.13): as [`Registry::delete_host`], with the same changes
    /// (`host_unassigned` for each placement, then `host_deleted`; the server's deletion is kind-independent). The scopes and
    /// the marks of its placements go with the record. A context or profile that reached it stays in its file and in this
    /// core's memory until the knowledge of the record is removed; it never brings the record back by itself, because
    /// only a link made by a person or an agent creates a record. A machine is [`Error::WrongKind`].
    pub fn delete_target(&self, record: &str, by: &str) -> Result<HostDeletion> {
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            let i = host_index(st, record)?;
            if st.hosts[i].is_host() {
                return Err(Error::WrongKind { host: record.to_string(), found: RecordKind::Host, needed: RecordKind::Cluster });
            }
            let gone = st.hosts.remove(i);
            st.merged_hosts.retain(|m| m.kept != gone.id);
            for s in &gone.systems {
                push_change(st, now, ChangeKind::HostUnassigned { host: gone.id.clone(), system: s.clone() });
            }
            push_change(st, now, ChangeKind::HostDeleted { host: gone.id.clone(), deleted_by: by });
            Ok(HostDeletion { host: gone })
        })
    }
}

/// Where [`Registry::move_hosts`] puts the hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveTarget {
    /// A system that exists.
    Existing(String),
    /// A system made in the same write; `id` comes from [`Registry::new_system_id`], so the caller can name the system
    /// before it exists (the issue database of the move is made first).
    New { id: String, name: String, prefix: String, areas: Vec<String>, workspace: Option<String> },
}

/// What [`Registry::move_hosts`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsMoved {
    pub from: System,
    pub to: System,
    /// The system `to` was made by the move.
    pub created: bool,
    /// The hosts after the move.
    pub hosts: Vec<Host>,
}

impl Registry {
    /// An identifier for a system that [`MoveTarget::New`] is going to make.
    pub fn new_system_id(&self) -> String {
        crate::new_uuid()
    }

    /// A person moves machines from system `from` to another system, which may be made in the same write: the hosts leave
    /// `from` and join the target, every other placement of theirs stays. All at once or nothing: a host that is not a
    /// machine of `from`, an unknown system, a prefix the target's workspace uses, or a name or prefix that is not valid
    /// changes nothing. A host that is in the target already only leaves `from`. Returns the systems and the hosts after
    /// the move. The knowledge, the issues and the documents are the caller's.
    pub fn move_hosts(&self, hosts: &[String], from: &str, to: &MoveTarget, by: &str) -> Result<HostsMoved> {
        let by = validate_text("user identifier", by)?;
        let made = match to {
            MoveTarget::New { id, name, prefix, areas, .. } => {
                crate::check_uuid(id).map_err(|_| invalid("system", id, "is not an identifier"))?;
                validate_prefix(prefix)?;
                Some((validate_system_name(name)?, validate_areas(areas)?))
            }
            MoveTarget::Existing(_) => None,
        };
        self.mutate(|st, now| {
            let from_i = system_index(st, from)?;
            let from_workspace = st.systems[from_i].workspace.clone();
            let (to_id, created) = match to {
                MoveTarget::Existing(id) => {
                    system_index(st, id)?;
                    (id.clone(), false)
                }
                MoveTarget::New { id, prefix, workspace, .. } => {
                    if let Some(w) = workspace {
                        let tree = st.tree();
                        workspace::target(&tree, Some(w))?;
                    }
                    let (name, areas) = made.clone().expect("a name");
                    create_system_with(st, now, id.clone(), name, prefix, areas, by.clone(), None, workspace.as_deref())?;
                    (id.clone(), true)
                }
            };
            if to_id == from {
                return Err(invalid("system", from, "is the system the hosts are in"));
            }
            let mut moved = Vec::new();
            for host in hosts {
                let i = index_of_kind(st, host, RecordKind::Host)?;
                if !st.hosts[i].systems.iter().any(|s| s == from) {
                    return Err(invalid("host", host, "is not in the system it is to move from"));
                }
                let id = st.hosts[i].id.clone();
                st.hosts[i].systems.retain(|s| s != from);
                cluster::leave(&mut st.hosts[i], from);
                push_change(st, now, ChangeKind::HostUnassigned { host: id.clone(), system: from.to_string() });
                if !st.hosts[i].systems.contains(&to_id) {
                    st.hosts[i].systems.push(to_id.clone());
                    push_change(st, now, ChangeKind::HostAssigned { host: id, system: to_id.clone() });
                }
                workspace::host_left(st, i, from_workspace.clone(), now);
                moved.push(i);
            }
            let to_i = system_index(st, &to_id)?;
            Ok(HostsMoved { from: st.systems[from_i].clone(), to: st.systems[to_i].clone(), created, hosts: moved.into_iter().map(|i| st.hosts[i].clone()).collect() })
        })
    }
}
