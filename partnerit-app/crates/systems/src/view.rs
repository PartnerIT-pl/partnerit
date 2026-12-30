//! The registry as an agent may see it.
//!
//! The code of the agents' tools holds an [`AgentRegistry`] and not a [`Registry`]. What it reads for an agent it reads
//! through [`AgentRegistry::view`], which is made from the scope of the launch: its workspace and the hosts the person
//! allowed it to connect to. The source is filtered, not the text of an answer, so counts, suggestions and refusals are
//! right too. [`AgentRegistry::person`] is the whole registry: for the window, for the application's own work (documents,
//! reachability, merges), and nothing of it goes to an agent.
//!
//! The scope is read again at each call: when a person moves a system out, the agent loses it with its next call.
//!
//! - Without a workspace a view is the whole registry, exactly as before there were workspaces.
//! - A system is in view when its workspace is the scope's or below it. One in no workspace is not.
//! - A host is in view when one of its systems is, or, while it is in no system, when its own workspace is.
//! - A host the person allowed ([`Standing::Granted`]) is in view as a machine only: without its systems, scopes and marks
//!   in them, and without who added it. It looks like a host in no system, so ask [`View::standing`] before saying so.
//! - A host that is in view shows only those of its systems that are in view too.
//! - What is added through a view starts in its workspace, and an outside record is neither returned nor changed: it does
//!   not exist for the caller ([`Error::UnknownHost`], [`Error::UnknownSystem`]), except where silence would mislead
//!   ([`Error::OutsideWorkspace`]).

use std::collections::HashSet;
use std::sync::Arc;

use crate::cluster::{account_index, add_account_in, add_cluster_in, clusters_matching, extend_scope_in, place_in, NewRecord};
use crate::cluster::{AccountAddition, AccountEvidence, Adder, ClusterAddition, ClusterEvidence, ClusterObservation, PlacementScope, Provider, ScopeChange};
use crate::error::{Error, Result};
use crate::model::{Evidence, Host, HostAddition, Observation, System, SystemAddition};
use crate::store::State;
use crate::workspace::{stored_of_host, Tree};
use crate::{name_differs, add_host_in, add_system_in, assign_in, check_evidence, host_index, match_machine, observe_in, MachineMatch, NewHost, NewSystem, Registry};

/// The registry for the code that answers agents; see the module.
#[derive(Clone)]
pub struct AgentRegistry {
    registry: Arc<Registry>,
}

impl AgentRegistry {
    pub fn new(registry: Arc<Registry>) -> AgentRegistry {
        AgentRegistry { registry }
    }

    /// The whole registry. Never for what an agent reads or names.
    pub fn person(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// The registry as a launch sees it: `workspace` is the launch's workspace (`None`: it sees everything), `granted` the
    /// hosts the person allowed it.
    pub fn view(&self, workspace: Option<&str>, granted: &[String]) -> View {
        // A permission for a record that was merged holds for the machine, which is the kept record now; not when only an agent
        // said that the two are one.
        let followed = |id: &String| self.registry.proven_id(id);
        View { registry: self.registry.clone(), workspace: workspace.map(str::to_string), granted: granted.iter().map(followed).collect() }
    }
}

/// Why a host is in a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It is in the workspace, or the view has no workspace.
    InScope,
    /// The person allowed the agent to connect to it; it is in another workspace or in none.
    Granted,
}

/// The systems and the hosts of a view, read at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    pub systems: Vec<System>,
    pub hosts: Vec<Host>,
}

/// Which records some evidence is about, without changing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recognised {
    /// The evidence has no fingerprint: the machine is not known to be any record.
    Unidentified,
    /// No record matches: adding it makes a new one, in the view's workspace.
    Unknown,
    /// The records it may be are all in view; the first is the one the registry would take.
    Visible(Vec<Host>),
    /// It is, or may be, one of these records outside the view. Whole records, for the question to the person: nothing of
    /// them goes to the agent.
    Outside(Vec<Host>),
}

/// The registry as one launch sees it; see the module.
#[derive(Clone)]
pub struct View {
    registry: Arc<Registry>,
    workspace: Option<String>,
    granted: HashSet<String>,
}

/// A view at one state of the registry.
struct Sight<'a> {
    view: &'a View,
    tree: Tree,
}

impl Sight<'_> {
    fn holds(&self, stored: Option<&str>) -> bool {
        match (&self.view.workspace, stored) {
            (None, _) => true,
            (Some(scope), Some(id)) => self.tree.within(id, scope),
            (Some(_), None) => false,
        }
    }

    fn system(&self, s: &System) -> bool {
        self.holds(s.workspace.as_deref())
    }

    fn standing(&self, st: &State, h: &Host) -> Option<Standing> {
        if self.view.workspace.is_none() || stored_of_host(st, h).into_iter().any(|w| self.holds(w)) {
            Some(Standing::InScope)
        } else {
            self.view.granted.contains(&h.id).then_some(Standing::Granted)
        }
    }

    /// The host as the view shows it; `None` when it is not in view.
    fn show(&self, st: &State, h: &Host) -> Option<Host> {
        let standing = self.standing(st, h)?;
        let mut shown = h.clone();
        if self.view.workspace.is_none() {
            return Some(shown);
        }
        let seen: HashSet<&str> = st.systems.iter().filter(|s| self.system(s)).map(|s| s.id.as_str()).collect();
        shown.systems.retain(|s| seen.contains(s.as_str()));
        shown.scopes.retain(|s, _| seen.contains(s.as_str()));
        shown.production_in.retain(|s, _| seen.contains(s.as_str()));
        if !self.holds(h.workspace.as_deref()) {
            (shown.workspace, shown.workspace_at) = (None, None);
        }
        if standing == Standing::Granted {
            // The words of another agent, which say what the host belongs to.
            shown.added_by_agent = None;
        }
        Some(shown)
    }

    fn show_all(&self, st: &State, list: Vec<Host>) -> Vec<Host> {
        list.iter().filter_map(|h| self.show(st, h)).collect()
    }

    fn recognised(&self, st: &State, matched: Vec<usize>) -> Recognised {
        if matched.is_empty() {
            return Recognised::Unknown;
        }
        let outside: Vec<Host> = matched.iter().map(|&i| &st.hosts[i]).filter(|h| self.standing(st, h).is_none()).cloned().collect();
        if outside.is_empty() {
            Recognised::Visible(matched.iter().filter_map(|&i| self.show(st, &st.hosts[i])).collect())
        } else {
            Recognised::Outside(outside)
        }
    }

    fn machine(&self, st: &State, evidence: &Evidence) -> Recognised {
        if evidence.fingerprints.is_empty() {
            return Recognised::Unidentified;
        }
        let matched = match match_machine(st, evidence, &|h| self.standing(st, h).is_some()) {
            // A machine with a known key that the registry cannot be sure is the record (it reports another name, or
            // several records share the key and nothing tells them apart) is outside every workspace until the person
            // answers or allows exactly this machine: it is not the oldest record, and a permission for a record is not
            // one for it. A view of everything (no workspace) is not asked.
            MachineMatch::Fingerprint { hosts, ambiguous, settled } if self.view.workspace.is_some() && (ambiguous || !settled || name_differs(&st.hosts[hosts[0]], evidence)) => {
                let key = unconfirmed_key(evidence);
                return if self.view.granted.contains(&key) { Recognised::Visible(Vec::new()) } else { Recognised::Outside(vec![unconfirmed_host(&key, evidence)]) };
            }
            MachineMatch::Fingerprint { hosts, .. } => hosts,
            MachineMatch::KeyChanged(i) | MachineMatch::Added(i) => vec![i],
            MachineMatch::Nothing => Vec::new(),
        };
        self.recognised(st, matched)
    }

    fn system_named(&self, st: &State, id: &str) -> Result<()> {
        st.systems.iter().find(|s| s.id == id && self.system(s)).map(|_| ()).ok_or_else(|| Error::UnknownSystem(id.to_string()))
    }

    /// A host and a system that an agent may join: both in the workspace. A host of another workspace would be in two
    /// afterwards, which only the person decides.
    fn may_place(&self, st: &State, host: &str, system: &str) -> Result<()> {
        match self.standing(st, &st.hosts[host_index(st, host)?]) {
            None => return Err(Error::UnknownHost(host.to_string())),
            Some(Standing::Granted) => return Err(Error::OutsideWorkspace),
            Some(Standing::InScope) => {}
        }
        self.system_named(st, system)
    }
}

impl View {
    /// The workspace of the launch; `None`: the view is the whole registry.
    pub fn workspace(&self) -> Option<&str> {
        self.workspace.as_deref()
    }

    pub(crate) fn registry(&self) -> &Registry {
        &self.registry
    }

    fn read<R>(&self, f: impl FnOnce(&State, &Sight<'_>) -> R) -> R {
        self.registry.read(|st| f(st, &Sight { view: self, tree: st.tree() }))
    }

    /// A change by the agent. `f` gets the view as it is before the change, with a copy of the state it is about.
    fn change<R>(&self, f: impl FnOnce(&mut State, &str, &State, &Sight<'_>) -> Result<R>) -> Result<R> {
        self.registry.mutate(|st, now| {
            let before = st.clone();
            f(st, now, &before, &Sight { view: self, tree: before.tree() })
        })
    }

    // ---- reading

    pub fn systems(&self) -> Vec<System> {
        self.read(|st, sight| st.systems.iter().filter(|s| sight.system(s)).cloned().collect())
    }

    pub fn system(&self, id: &str) -> Option<System> {
        self.read(|st, sight| st.systems.iter().find(|s| s.id == id && sight.system(s)).cloned())
    }

    /// The systems in view that an agent's name means: the one with this identifier, else every one with this prefix (a
    /// prefix is unique within a workspace only, so a scope that holds two workspaces can hold it twice), in any letter case.
    pub fn find_systems(&self, name: &str) -> Vec<System> {
        self.read(|st, sight| {
            let mut seen: Vec<System> = st.systems.iter().filter(|s| s.id.eq_ignore_ascii_case(name) && sight.system(s)).cloned().collect();
            if seen.is_empty() {
                seen = st.systems.iter().filter(|s| s.prefix.eq_ignore_ascii_case(name) && sight.system(s)).cloned().collect();
            }
            seen
        })
    }

    /// The system an agent names by its prefix or its identifier, in any letter case. `None` also when the prefix is used by
    /// more than one system in view: the caller refuses with the list ([`View::find_systems`]), never takes the first.
    pub fn find_system(&self, name: &str) -> Option<System> {
        let mut found = self.find_systems(name);
        (found.len() == 1).then(|| found.remove(0))
    }

    /// The name of the workspace a system is in now; `None` for a system in no workspace.
    pub fn workspace_name_of(&self, system: &System) -> Option<String> {
        self.read(|st, _| {
            let tree = st.tree();
            system.workspace.as_deref().and_then(|w| tree.effective(w)).and_then(|w| tree.name(w)).map(str::to_string)
        })
    }


    /// Every record in view, of every kind.
    pub fn hosts(&self) -> Vec<Host> {
        self.read(|st, sight| st.hosts.iter().filter_map(|h| sight.show(st, h)).collect())
    }

    /// The record of an identifier that the application holds (of a session, a permission); one that was merged leads to the
    /// record that was kept, but not when only an agent said that the two are one: whoever reached the absorbed record did not
    /// reach this one. What an agent wrote is looked up with [`View::find_host`], which does not follow it.
    pub fn host(&self, id: &str) -> Option<Host> {
        self.read(|st, sight| st.proven(id).and_then(|h| sight.show(st, h)))
    }

    /// The record an agent names by its identifier or its short one, in any letter case.
    pub fn find_host(&self, id: &str) -> Option<Host> {
        self.read(|st, sight| st.hosts.iter().filter(|h| h.id.eq_ignore_ascii_case(id) || h.short_id().eq_ignore_ascii_case(id)).find_map(|h| sight.show(st, h)))
    }

    /// The machines in view with this name, the one a person gave or their own, in any letter case. A name is not unique: a
    /// caller that needs one host refuses several.
    pub fn hosts_named(&self, name: &str) -> Vec<Host> {
        let name = name.trim().to_lowercase();
        let has = |n: &Option<String>| n.as_deref().is_some_and(|n| n.to_lowercase() == name);
        self.read(|st, sight| st.hosts.iter().filter(|h| h.is_host() && (has(&h.given_name) || has(&h.machine_name))).filter_map(|h| sight.show(st, h)).collect())
    }

    /// Why the host is in view; `None` when it is not, or there is no such host. A merged record is followed, as in [`View::host`].
    pub fn standing(&self, host: &str) -> Option<Standing> {
        self.read(|st, sight| st.proven(host).and_then(|h| sight.standing(st, h)))
    }

    /// The systems in view that the host is placed in, in placement order.
    pub fn systems_of(&self, host: &str) -> Result<Vec<System>> {
        self.read(|st, sight| {
            let h = st.hosts.iter().find(|h| h.id == host).and_then(|h| sight.show(st, h)).ok_or_else(|| Error::UnknownHost(host.to_string()))?;
            Ok(h.systems.iter().filter_map(|id| st.systems.iter().find(|s| s.id == *id).cloned()).collect())
        })
    }

    pub fn hosts_of(&self, system: &str) -> Result<Vec<Host>> {
        self.read(|st, sight| {
            sight.system_named(st, system)?;
            Ok(st.hosts.iter().filter(|h| h.systems.iter().any(|s| s == system)).filter_map(|h| sight.show(st, h)).collect())
        })
    }

    pub fn catalog(&self) -> Catalog {
        self.read(|st, sight| Catalog { systems: st.systems.iter().filter(|s| sight.system(s)).cloned().collect(), hosts: st.hosts.iter().filter_map(|h| sight.show(st, h)).collect() })
    }

    /// Whether the agent may use what the systems of a group (`area`) share: every system that has it among its areas is in view. A group without a
    /// system is nobody's, so only a view of everything has it.
    pub fn has_area(&self, area: &str) -> bool {
        self.read(|st, sight| {
            let mut members = st.systems.iter().filter(|s| s.areas.iter().any(|a| a == area)).peekable();
            self.workspace.is_none() || (members.peek().is_some() && members.all(|s| sight.system(s)))
        })
    }

    // ---- the questions of the connect gate

    /// The machines outside the view that were reached at `address` (`host:port`, a bare host or an origin; the port does not
    /// count). Empty when nothing has to be asked: a machine in view has the address, or none has it. A record that an agent
    /// added and that no connection has confirmed says only what the agent thinks is there, so it answers nothing for the
    /// machine that was reached at the address. Whole records, for the person.
    pub fn outside(&self, address: &str) -> Vec<Host> {
        let Some(wanted) = host_part(address) else { return Vec::new() };
        self.read(|st, sight| {
            // A cluster is never the far end of a session: its record has the address of its API server.
            let there: Vec<&Host> = st.hosts.iter().filter(|h| h.is_host() && h.known_addresses().any(|a| host_part(&a.address).as_deref() == Some(wanted.as_str()))).collect();
            let (seen, outside): (Vec<&Host>, Vec<&Host>) = there.into_iter().partition(|h| sight.standing(st, h).is_some());
            if seen.iter().any(|h| h.added_by_agent.is_none() || !h.awaits_identity()) {
                return Vec::new();
            }
            outside.into_iter().cloned().collect()
        })
    }

    /// The record outside the workspace that the person allowed and that is known at `address` (the port does not count); `None`
    /// when a confirmed machine of the workspace has the address, by which [`View::outside`] asks nothing. A machine reached there
    /// that no record matches is what the person allowed, not a new machine of the workspace.
    pub fn allowed_at(&self, address: &str) -> Option<String> {
        let wanted = host_part(address)?;
        self.read(|st, sight| {
            let there = || st.hosts.iter().filter(|h| h.is_host() && h.known_addresses().any(|a| host_part(&a.address).as_deref() == Some(wanted.as_str())));
            if there().any(|h| sight.standing(st, h) == Some(Standing::InScope) && (h.added_by_agent.is_none() || !h.awaits_identity())) {
                return None;
            }
            there().find(|h| sight.standing(st, h) == Some(Standing::Granted)).map(|h| h.id.clone())
        })
    }

    /// Which record a session's evidence is about, by the rules of [`Registry::observe`] and without its changes. With several
    /// candidates one outside is enough for [`Recognised::Outside`].
    pub fn recognise(&self, evidence: &Evidence) -> Result<Recognised> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        Ok(self.read(|st, sight| sight.machine(st, evidence)))
    }

    /// As [`View::recognise`], for a cluster.
    pub fn recognise_cluster(&self, evidence: &ClusterEvidence) -> Recognised {
        self.read(|st, sight| sight.recognised(st, clusters_matching(st, evidence)))
    }

    /// As [`View::recognise`], for a cloud account.
    pub fn recognise_account(&self, evidence: &AccountEvidence) -> Recognised {
        self.read(|st, sight| sight.recognised(st, account_index(st, evidence).into_iter().collect()))
    }

    // ---- what an agent adds

    /// [`Registry::observe`] for a session of the agent: a new host starts in the workspace. A machine that is a record
    /// outside is [`Error::OutsideWorkspace`], and nothing is recorded. When the person allowed exactly this machine and the
    /// registry cannot tell which record it is, the records in view that it may be are [`Observation::Ambiguous`]: the
    /// permission is for the machine, not for a record.
    pub fn observe(&self, evidence: &Evidence) -> Result<Observation> {
        let evidence = &evidence.without_secret_name();
        check_evidence(evidence)?;
        self.change(|st, now, before, sight| {
            match sight.machine(before, evidence) {
                Recognised::Unidentified => return Ok(Observation::Unidentified),
                Recognised::Outside(_) => return Err(Error::OutsideWorkspace),
                // The machine itself was allowed (see `Sight::machine`), and which record it is stays open.
                Recognised::Visible(records) if records.is_empty() => {
                    if let MachineMatch::Fingerprint { hosts, settled: false, .. } = match_machine(before, evidence, &|h| sight.standing(before, h).is_some()) {
                        let hosts = sight.show_all(before, hosts.into_iter().map(|i| before.hosts[i].clone()).collect());
                        return if hosts.is_empty() { Err(Error::OutsideWorkspace) } else { Ok(Observation::Ambiguous { hosts }) };
                    }
                }
                Recognised::Unknown | Recognised::Visible(_) => {}
            }
            let observed = observe_in(st, now, evidence, &|h| sight.standing(before, h).is_some(), self.workspace());
            // An error leaves the registry as it was.
            let show = |h: Host| sight.show(st, &h).ok_or(Error::OutsideWorkspace);
            Ok(match observed {
                Observation::Known { host, name_changed, address_added, fingerprints_added } => Observation::Known { host: show(host)?, name_changed, address_added, fingerprints_added },
                Observation::KeyChanged { host } => Observation::KeyChanged { host: show(host)? },
                Observation::Ambiguous { hosts } => Observation::Ambiguous { hosts: sight.show_all(st, hosts) },
                other => other,
            })
        })
    }

    /// [`Registry::create_system_by_agent`]: the new system starts in the workspace, and only systems in view count as
    /// similar. [`Error::DuplicatePrefix`] also for a prefix used outside, without saying by which system.
    pub fn create_system(&self, name: &str, prefix: &str, areas: &[String], agent: &str, why: &str, another: bool) -> Result<SystemAddition> {
        let new = NewSystem::checked(name, prefix, areas, agent, why, another)?;
        self.change(|st, now, _, sight| add_system_in(st, now, new, &|s| sight.system(s), self.workspace()))
    }

    /// [`Registry::add_host_by_agent`]: the new host starts in the workspace, and only hosts in view are compared. An address
    /// that only an outside host has makes a new record: two networks may use one private address, and the first connection
    /// tells whether it is the same machine.
    pub fn add_host(&self, host: &str, port: u16, machine_name: Option<&str>, agent: &str, why: &str, another: bool) -> Result<HostAddition> {
        let new = NewHost::checked(host, port, machine_name, agent, why, another)?;
        self.change(|st, now, before, sight| {
            let show = |h: Host| sight.show(before, &h).unwrap_or(h);
            Ok(match add_host_in(st, now, new, &|h| sight.standing(before, h).is_some(), self.workspace()) {
                HostAddition::Known(h) => HostAddition::Known(show(h)),
                HostAddition::NameDiffers(h) => HostAddition::NameDiffers(show(h)),
                HostAddition::SameAddress(list) => HostAddition::SameAddress(sight.show_all(before, list)),
                HostAddition::Similar(list) => HostAddition::Similar(sight.show_all(before, list)),
                other => other,
            })
        })
    }

    /// [`Registry::add_cluster`]: a new record starts in the workspace. One that is, or may be, a cluster outside is
    /// [`Error::OutsideWorkspace`]; the caller asks the person first ([`View::recognise_cluster`]).
    pub fn add_cluster(&self, evidence: &ClusterEvidence, name: &str, provider: Option<Provider>, by: Option<Adder<'_>>) -> Result<ClusterAddition> {
        let new = NewRecord::checked(name, by)?;
        self.change(|st, now, before, sight| {
            if let Recognised::Outside(_) = sight.recognised(before, clusters_matching(before, evidence)) {
                return Err(Error::OutsideWorkspace);
            }
            let show = |h: Host| sight.show(before, &h).unwrap_or(h);
            Ok(match add_cluster_in(st, now, evidence, provider, new, self.workspace()) {
                ClusterAddition::Found(found) => ClusterAddition::Found(match found {
                    ClusterObservation::Known { host, identified, address_added } => ClusterObservation::Known { host: show(host), identified, address_added },
                    ClusterObservation::Unconfirmed { host } => ClusterObservation::Unconfirmed { host: show(host) },
                    ClusterObservation::Rebuilt { hosts } => ClusterObservation::Rebuilt { hosts: sight.show_all(before, hosts) },
                    ClusterObservation::Ambiguous { hosts, reason } => ClusterObservation::Ambiguous { hosts: sight.show_all(before, hosts), reason },
                    ClusterObservation::Unknown => ClusterObservation::Unknown,
                }),
                other => other,
            })
        })
    }

    /// [`Registry::add_account`], as [`View::add_cluster`].
    pub fn add_account(&self, evidence: &AccountEvidence, name: &str, by: Option<Adder<'_>>) -> Result<AccountAddition> {
        let new = NewRecord::checked(name, by)?;
        self.change(|st, now, before, sight| {
            if let Recognised::Outside(_) = sight.recognised(before, account_index(before, evidence).into_iter().collect()) {
                return Err(Error::OutsideWorkspace);
            }
            Ok(match add_account_in(st, now, evidence, new, self.workspace()) {
                AccountAddition::Known(h) => AccountAddition::Known(sight.show(before, &h).unwrap_or(h)),
                other => other,
            })
        })
    }

    /// [`Registry::assign`] between a host and a system of the workspace. A host that is only allowed
    /// ([`Standing::Granted`]) is [`Error::OutsideWorkspace`]: the person places it, in the window.
    pub fn assign(&self, host: &str, system: &str) -> Result<()> {
        self.change(|st, now, before, sight| {
            sight.may_place(before, host, system)?;
            assign_in(st, now, host, system)
        })
    }

    /// [`Registry::place`], with the rule of [`View::assign`].
    pub fn place(&self, host: &str, system: &str, scope: &PlacementScope) -> Result<bool> {
        self.change(|st, now, before, sight| {
            sight.may_place(before, host, system)?;
            place_in(st, now, host, system, scope)
        })
    }

    /// [`Registry::extend_scope`], with the rule of [`View::assign`].
    pub fn extend_scope(&self, host: &str, system: &str, add: &PlacementScope) -> Result<ScopeChange> {
        self.change(|st, now, before, sight| {
            sight.may_place(before, host, system)?;
            extend_scope_in(st, now, host, system, add)
        })
    }
}

/// The host part of `host:port`, `[v6]:port`, a bare host or an origin (`https://host:8443`), in lower case and without
/// brackets; `None` when nothing is left.
pub fn host_part(address: &str) -> Option<String> {
    let a = address.trim();
    let a = a.split_once("://").map_or(a, |(_, rest)| rest);
    let a = a.split(['/', '?', '#']).next().unwrap_or("");
    let a = a.rsplit_once('@').map_or(a, |(_, h)| h);
    let host = if let Some(rest) = a.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else if a.matches(':').count() == 1 {
        a.split_once(':').map_or(a, |(h, _)| h)
    } else {
        a
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The identifier of a machine that the registry cannot tell from a record: its key, the name it reports and the address it
/// was reached at together. A permission for it (`granted`) covers this machine and no record, and no other clone.
pub fn unconfirmed_key(evidence: &Evidence) -> String {
    use sha2::{Digest, Sha256};
    let mut keys: Vec<String> = evidence.fingerprints.iter().map(|f| format!("{:?}:{}", f.kind, f.value)).collect();
    keys.sort();
    let mut hash = Sha256::new();
    for part in keys.iter().map(String::as_str).chain([evidence.machine_name.as_deref().unwrap_or("").to_ascii_lowercase().as_str(), evidence.address.as_str()]) {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    format!("unconfirmed:{}", digest.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>())
}

/// A stand-in record for the question to the person: the machine as it reported itself, with the key it showed.
fn unconfirmed_host(key: &str, evidence: &Evidence) -> Host {
    Host {
        id: key.to_string(),
        fingerprints: evidence.fingerprints.clone(),
        machine_name: evidence.machine_name.clone(),
        addresses: vec![crate::AddressRecord::seen(&evidence.address, "")],
        ..Host::default()
    }
}
