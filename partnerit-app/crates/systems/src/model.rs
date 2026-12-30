//! The data of the registry: fingerprints, hosts, systems, evidence and the change list. All of it is public
//! information (a host-key fingerprint is public); nothing here holds a secret.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::cluster::{PlacementScope, ProductionMark, Provider};
use crate::error::{invalid, Result};

/// Where a fingerprint comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FingerprintKind {
    /// The host key `ssh` accepted.
    SshHostKey,
    /// The certificate an RDP server presented.
    RdpCertificate,
    /// The UID of a Kubernetes cluster's `kube-system` namespace, hashed ([`Fingerprint::cluster`]).
    K8sCluster,
    /// A cloud account's id with its provider and partition, hashed ([`Fingerprint::cloud_account`]).
    CloudAccount,
}

impl FingerprintKind {
    /// The kind of record that has fingerprints of this kind.
    pub fn record_kind(self) -> RecordKind {
        match self {
            FingerprintKind::SshHostKey | FingerprintKind::RdpCertificate => RecordKind::Host,
            FingerprintKind::K8sCluster => RecordKind::Cluster,
            FingerprintKind::CloudAccount => RecordKind::CloudAccount,
        }
    }
}

/// What a record of the registry is. The code, the file and the wire keep the names `host` and `host_id` for every
/// kind (renaming them would touch about a hundred files and change nothing); texts for people and agents use
/// [`RecordKind::label`]. A record without a kind is a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// A machine.
    #[default]
    Host,
    /// A Kubernetes cluster.
    Cluster,
    /// An account of a cloud provider.
    CloudAccount,
}

impl RecordKind {
    /// `host`, `cluster` or `cloud account`.
    pub fn label(self) -> &'static str {
        match self {
            RecordKind::Host => "host",
            RecordKind::Cluster => "cluster",
            RecordKind::CloudAccount => "cloud account",
        }
    }

    pub fn is_host(&self) -> bool {
        *self == RecordKind::Host
    }
}

/// A SHA-256 fingerprint in the usual printed form (`SHA256:<base64>` for SSH, as `ssh-keygen -l` prints it).
/// Two fingerprints are the same when kind and value are equal; the algorithm label (`ED25519`, `RSA`, ...) is for
/// people.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    pub kind: FingerprintKind,
    pub algorithm: String,
    pub value: String,
}

impl Fingerprint {
    pub fn new(kind: FingerprintKind, algorithm: &str, value: &str) -> Result<Self> {
        let token = |s: &str| !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic());
        if !token(algorithm) {
            return Err(invalid("fingerprint algorithm", algorithm, "must be a short printable token"));
        }
        if !token(value) || !value.starts_with("SHA256:") || value.len() == "SHA256:".len() {
            return Err(invalid("fingerprint", value, "must be SHA256:<printed digest>"));
        }
        Ok(Self { kind, algorithm: algorithm.to_string(), value: value.to_string() })
    }

    /// The algorithm label of a Microsoft Entra device's id, kept in place of its RDP certificate, which is a new one each day.
    pub const ENTRA_DEVICE: &'static str = "entra-device";

    /// The id of an Entra device: any server can show it, so it is no proof of a machine as a key is (crate documentation, rule 1).
    pub fn is_entra_device(&self) -> bool {
        self.algorithm == Self::ENTRA_DEVICE
    }

    pub(crate) fn same(&self, other: &Fingerprint) -> bool {
        self.kind == other.kind && self.value == other.value
    }
}

impl std::fmt::Display for Fingerprint {
    /// `SHA256:<digest> (ED25519)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.value, self.algorithm)
    }
}

/// `host:port`, host in lower case, an IPv6 literal in brackets (`[::1]:22`).
pub fn format_address(host: &str, port: u16) -> String {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// One address a host was reached at, with the times (UTC, RFC 3339).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord {
    pub address: String,
    pub first_seen: String,
    pub last_seen: String,
    /// The person said that the cluster at this address is this one ([`crate::Registry::confirm_cluster`]). It counts for a
    /// loopback address, which is no evidence when it was only observed. Absent from the file when false; an older build drops
    /// it and asks again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
    /// Only an agent's word says that this machine is at the address: it came with a record that an agent merged into this one
    /// ([`crate::Registry::merge_claimed_hosts`]). Until the person vouches for it ([`crate::Registry::vouch_address`]) or the
    /// machine's own key is seen there, it is shown and nothing more: no session is taken for this host by it, and it is
    /// nobody's default to connect to. Absent when false; an older build drops it at its next write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claimed: bool,
}

impl AddressRecord {
    pub(crate) fn seen(address: &str, at: &str) -> AddressRecord {
        AddressRecord { address: address.to_string(), first_seen: at.to_string(), last_seen: at.to_string(), confirmed: false, claimed: false }
    }
}

/// A record of the registry: a machine, a Kubernetes cluster or a cloud account ([`Host::kind`]). The fields that only
/// a cluster or an account has are absent from the file when empty, so the record of a machine is written as before.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// UUID, permanent.
    pub id: String,
    #[serde(default, skip_serializing_if = "RecordKind::is_host")]
    pub kind: RecordKind,
    /// Who runs the cluster or the account; `None` for a machine and for a cluster of one's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    pub fingerprints: Vec<Fingerprint>,
    /// The machine's own name as it reports it (`uname -n`, the shell prompt, the RDP computer name). For a cluster or an
    /// account a label a person or an agent chose: it never proves or disproves the identity.
    pub machine_name: Option<String>,
    /// A cluster's are the addresses of its API server ([`crate::cluster_address`]); an account has none.
    pub addresses: Vec<AddressRecord>,
    /// The systems the host is placed in (its *placements*), in the order they were added; empty for a host in no
    /// system. A host may belong to several systems at once (owner's decision, 2026-12-10).
    pub systems: Vec<String>,
    /// The cores this host is reached from, one entry per core instance (see [`Reach`]); empty while no core has
    /// connected to it. Absent from the file when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reachable_from: Vec<Reach>,
    /// Set when an agent added the record without a connection ([`crate::Registry::add_host_by_agent`]); it stays after
    /// the first connection. Absent from the file when none, so an older build reads the file (and drops the mark at its
    /// next write).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by_agent: Option<AddedByAgent>,
    /// Set when a person added the record without a connection ([`crate::Registry::add_host_by_person`]); it stays after
    /// the first connection. Absent when none, with the same consequence for an older build as `added_by_agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by_person: Option<AddedByPerson>,
    /// The name a person gave the machine, shown instead of `machine_name` ([`Host::shown_name`]). Kept apart because
    /// `machine_name` is evidence: if the person's text replaced it, the next connection would report another name and
    /// nothing would be recorded until somebody answered. Never compared with anything. Only a machine has it; the
    /// `machine_name` of a cluster or an account is a label already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    /// The fingerprints (`SHA256:...`) of the certificate authorities a cluster's API server was seen with. A hint of the
    /// identity, never the identity, so they are kept apart from `fingerprints`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<String>,
    /// The part of the record that belongs to a system, by the system's id. A placement without an entry is the whole
    /// record.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<String, PlacementScope>,
    /// The mark "production" of the whole record. Ask [`Host::is_production`]: a suggestion does not count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub production: Option<ProductionMark>,
    /// The mark of a placement, by the system's id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub production_in: BTreeMap<String, ProductionMark>,
    /// The host's own workspace, as it was set ([`crate::Tree::effective`] says which one that is now). It counts only
    /// while the host is in no system: one in systems is in the workspaces of its systems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// When `workspace` was last set, also when it was set to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_at: Option<String>,
}

/// Which agent added a record, when and why. `why` is the agent's own text: shown as data, never as an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedByAgent {
    /// `<cli>:<conversation id>`, as a note's author.
    pub agent: String,
    pub at: String,
    pub why: String,
}

/// Which person added a host without a connection, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedByPerson {
    /// The user identifier, as a system's `created_by`.
    pub user: String,
    pub at: String,
}

/// A core as a host's record names it: the same three values the core's audit records carry in `data.context.core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreRef {
    /// The core's instance id (`core-` and 32 hex digits).
    pub instance: String,
    /// The name of the computer the core runs on.
    pub host: String,
    /// The account the core runs under.
    pub account: String,
}

/// One core a host is reached from: the core whose terminal or tool connected to the host, and when it did last.
/// Kept per core instance; the entries of other cores come from the server's shared registry
/// ([`crate::Registry::merge_reach`]), the entry of this core from its own connections ([`crate::Registry::record_reach`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reach {
    pub instance: String,
    /// The name of the computer the core runs on.
    pub host: String,
    pub account: String,
    /// The last connection (UTC, RFC 3339 with milliseconds).
    pub last_connected: String,
}

impl Host {
    /// The stable short form of the identifier: the first 8 hex digits of the UUID. It is what the issue label
    /// `host:<short>` carries.
    pub fn short_id(&self) -> String {
        short_id(&self.id)
    }

    /// No connection has identified the machine yet: the record was added by its address only and has no fingerprint.
    /// Its first connection gives it its fingerprints (see the crate documentation, rule 3).
    pub fn awaits_identity(&self) -> bool {
        self.fingerprints.is_empty()
    }

    /// Nobody has connected to the host yet. A VNC or web session reaches a host by its address alone, so it can be
    /// connected and still await its identity.
    pub fn not_connected_yet(&self) -> bool {
        self.fingerprints.is_empty() && self.reachable_from.is_empty()
    }

    pub fn is_host(&self) -> bool {
        self.kind.is_host()
    }

    /// The name to show: the one a person gave, else the machine's own (a cluster's or an account's label).
    pub fn shown_name(&self) -> Option<&str> {
        self.given_name.as_deref().or(self.machine_name.as_deref())
    }

    /// Whether a connection with this evidence may be a connection to this machine: a shared fingerprint, or, when the
    /// two have no fingerprints of one kind to compare, the same address; and the names do not differ. It changes
    /// nothing and is wider than [`crate::Registry::observe`]: it answers "is this host in use now".
    pub fn may_be(&self, ev: &Evidence) -> bool {
        if !self.is_host() || matches!((&self.machine_name, &ev.machine_name), (Some(a), Some(b)) if !crate::same_name(a, b)) {
            return false;
        }
        if self.fingerprints.iter().any(|f| ev.fingerprints.iter().any(|e| e.same(f))) {
            return true;
        }
        // Another key of the same kind at a known address is another machine now.
        let comparable = self.fingerprints.iter().any(|f| ev.fingerprints.iter().any(|e| e.kind == f.kind));
        !comparable && self.known_at(&ev.address)
    }

    /// The scope of the placement in `system`; empty (the whole record) when none was set.
    pub fn scope(&self, system: &str) -> PlacementScope {
        self.scopes.get(system).cloned().unwrap_or_default()
    }

    /// Whether the person marked the record as production, or with `system` the record or this placement. Only a
    /// confirmed mark counts.
    pub fn is_production(&self, system: Option<&str>) -> bool {
        let confirmed = |m: Option<&ProductionMark>| m == Some(&ProductionMark::Confirmed);
        confirmed(self.production.as_ref()) || system.is_some_and(|s| confirmed(self.production_in.get(s)))
    }

    pub fn has_address(&self, address: &str) -> bool {
        self.addresses.iter().any(|a| a.address == address)
    }

    /// The addresses by which the host is recognised and reached: without those that rest on an agent's word alone
    /// ([`AddressRecord::claimed`]).
    pub fn known_addresses(&self) -> impl Iterator<Item = &AddressRecord> {
        self.addresses.iter().filter(|a| !a.claimed)
    }

    /// Whether `address` is one of [`Host::known_addresses`].
    pub fn known_at(&self, address: &str) -> bool {
        self.known_addresses().any(|a| a.address == address)
    }

    /// The known address that was seen last: the default to connect to.
    pub fn newest_address(&self) -> Option<&AddressRecord> {
        self.known_addresses().max_by(|a, b| a.last_seen.cmp(&b.last_seen))
    }
}

/// The host part of a registry address (`host:port`, `[v6]:port`).
pub(crate) fn address_host(address: &str) -> &str {
    address.rsplit_once(':').map_or(address, |(h, _)| h)
}

/// The result of [`crate::Registry::create_system_by_agent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemAddition {
    Created(System),
    /// Systems with the same or a similar name exist; nothing was created.
    Similar(Vec<System>),
}

/// The result of [`crate::Registry::add_host_by_agent`]. Only `Created` changes the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAddition {
    Created(Host),
    /// The one host that has the address already.
    Known(Host),
    /// The one host that has the address is recorded under another machine name than the given one.
    NameDiffers(Host),
    /// Several hosts have the address.
    SameAddress(Vec<Host>),
    /// No host has the address, but these have the same host at another port, or the same machine name.
    Similar(Vec<Host>),
}

pub(crate) fn short_id(uuid: &str) -> String {
    uuid.chars().filter(|c| *c != '-').take(8).collect()
}

/// Another host record that shares a fingerprint with a host under a different machine name: the two look like clones
/// of one image (job-7t6). See [`crate::Registry::clones`] for the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneOf {
    pub host_id: String,
    pub machine_name: Option<String>,
    /// Which kinds of fingerprint the two hosts share, in a fixed order (SSH host key first).
    pub kinds: Vec<FingerprintKind>,
}

/// A named group of hosts with its own issue database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct System {
    /// UUID, permanent; the name and the prefix can be chosen freely, the identifier never changes.
    pub id: String,
    pub name: String,
    /// Prefix of the system's issue identifiers (the `partnerit-beads` rule).
    pub prefix: String,
    /// The system groups (areas) the system is in, in the order they were given, without repeats ([`AREAS`]). Read from
    /// `area` (one identifier or `null`) in files written before format version 7.
    #[serde(default, alias = "area", deserialize_with = "areas_from_file", skip_serializing_if = "Vec::is_empty")]
    pub areas: Vec<String>,
    pub created_at: String,
    /// The user, or for a system an agent created the agent (`<cli>:<conversation id>`).
    pub created_by: String,
    /// Set when an agent created the system ([`crate::Registry::create_system_by_agent`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by_agent: Option<AddedByAgent>,
    /// The system's workspace, as it was set ([`crate::Tree::effective`] says which one that is now); `None`: in none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// When `workspace` was last set, also when it was set to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_at: Option<String>,
    /// The server says the system was deleted there, and this core still holds its copy ([`crate::Registry::mark_deleted_on_server`]).
    /// Not in the change list and without a format version of its own: a build that does not know the field drops it at its next
    /// write, and the next contact with the server sets it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_on_server: Option<DeletedOnServer>,
}

/// The mark of a local copy whose system was deleted on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedOnServer {
    /// When it was deleted there, as the server says; when it says nothing readable, when this core learned of it.
    pub deleted_at: String,
    /// The person decided to keep the copy as a local one ([`crate::Registry::keep_local`]). `false`: not decided yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kept: bool,
}

/// What a connect learned about the machine at the other end.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Evidence {
    /// The address reached, `host:port` (see [`format_address`]).
    pub address: String,
    /// The machine name as the machine reports it, when known.
    pub machine_name: Option<String>,
    /// Empty when no fingerprint could be read.
    pub fingerprints: Vec<Fingerprint>,
}

impl Evidence {
    /// The evidence with a machine name that looks like a secret removed. Decision (job-yw6): a name that arrives from
    /// observation (a collected hostname, the name of an SSH target) is not a person's input, and refusing the
    /// observation would lose the rest of it (address, fingerprints), which is what identifies the machine. So the
    /// host is recorded or matched without a name, as if the machine had not reported one; the secret is never stored,
    /// never compared, and never echoed in [`NameChange`] or a change record. The same goes for a name that a person could not
    /// give a machine either (longer than 100 characters, or with line breaks or other control characters).
    pub fn without_secret_name(&self) -> Evidence {
        let mut ev = self.clone();
        if ev.machine_name.as_deref().is_some_and(|n| looks_like_secret(n) || validate_text("machine name", n).is_err()) {
            ev.machine_name = None;
        }
        ev
    }

    pub fn new(host: &str, port: u16, machine_name: Option<&str>, fingerprints: Vec<Fingerprint>) -> Self {
        let machine_name = machine_name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_string);
        Self { address: format_address(host, port), machine_name, fingerprints }
    }
}

/// The stored machine name and the one the machine reports now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameChange {
    pub stored: String,
    pub reported: String,
}

/// What [`crate::Registry::observe`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// A known fingerprint: this host. A new address and new fingerprints of the same host were added. A different
    /// machine name is reported in `name_changed` and the stored name is left as it was. Also the first connection of a
    /// record that awaited its identity (see [`Observation::first_connection`]).
    Known { host: Host, name_changed: Option<NameChange>, address_added: bool, fingerprints_added: usize },
    /// No known fingerprint, but an address and a machine name that belong to `host`, whose fingerprints all
    /// differ. Never merged automatically: the human decides between a reinstalled server (add the fingerprints
    /// with [`crate::Registry::add_fingerprints`]) and a different machine (create a host with
    /// [`crate::Registry::create_host`]).
    KeyChanged { host: Host },
    /// Several hosts (clones that share a fingerprint, name and address) match equally well. Nothing is recorded;
    /// the human says which one it is.
    Ambiguous { hosts: Vec<Host> },
    /// Nothing known: a host record was created.
    New { host: Host },
    /// The evidence has no fingerprint: matched by nothing, nothing recorded.
    Unidentified,
}

impl Observation {
    /// The host, when this observation gave a record without a fingerprint its first ones: the first connection to a
    /// host that was added by its address.
    pub fn first_connection(&self) -> Option<&Host> {
        match self {
            // All the fingerprints it has were added now.
            Observation::Known { host, fingerprints_added, .. } if *fingerprints_added > 0 && *fingerprints_added == host.fingerprints.len() => Some(host),
            _ => None,
        }
    }
}

/// What [`crate::Registry::lookup`] found: the answer [`crate::Registry::observe`] would give, without recording
/// anything. Only [`Lookup::Known`] says that the connection is to the record; every other answer is a question that a
/// person has not answered, and a caller must not claim anything the record says (its names, systems or workspaces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// This record: the fingerprint is known, the name is the same or one side has none, and when several records share
    /// the fingerprint, the name or the address told them apart.
    Known { host: Host },
    /// The fingerprint is known but the machine reports another name than the record's: a clone of the machine or a
    /// renamed one. `observe` would record nothing and ask.
    NameDiffers { host: Host, change: NameChange },
    /// Several records share the fingerprint and nothing (name, address) tells which one this is.
    Ambiguous { hosts: Vec<Host> },
    /// No known fingerprint, but a record with this name was reached at this address: a reinstalled machine or another one.
    KeyChanged { host: Host },
    /// Nothing matches: `observe` would create a record.
    Unknown,
    /// The evidence has no fingerprint, so nothing can be told.
    Unidentified,
}

impl Lookup {
    /// The record, when the answer is certain.
    pub fn known(self) -> Option<Host> {
        match self {
            Lookup::Known { host } => Some(host),
            _ => None,
        }
    }
}

/// What [`crate::Registry::identify`] found for fingerprints that a host reported about itself (for example the SSH host
/// keys of a Windows machine, read through its RDP session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identification {
    /// No other host has them. They are not added to the host: a key becomes a host's when a connection has seen it.
    Unclaimed,
    /// Exactly one other record holds them, and nothing but the report says that it is this machine: the two were not
    /// reached at one address within a day, or one of them has no machine name. They stay two records.
    Unproven { host: Host },
    /// Exactly one other record of the same machine name holds them, and a recent connection saw the key at the address this host is
    /// reached at: the two records are one machine. `keep` is the older
    /// record (its identifier stays), `absorb` is the other one; merge them with [`crate::Registry::merge_hosts`].
    SameMachine { keep: String, absorb: String },
    /// Other hosts hold them but under another machine name: clones of one image, which stay separate hosts.
    Clones { hosts: Vec<Host> },
    /// Several records of the same machine hold them: the registry cannot tell which one is meant, nothing changes.
    Ambiguous { hosts: Vec<Host> },
}

/// A change of the registry for the later synchronisation. One JSON object per change, public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// 1, 2, 3, ... without gaps.
    pub seq: u64,
    pub at: String,
    #[serde(flatten)]
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChangeKind {
    /// `kind` and `provider` are absent for a machine; `address` is `null` only for a cloud account.
    HostCreated {
        host: String,
        machine_name: Option<String>,
        address: Option<String>,
        fingerprints: Vec<Fingerprint>,
        #[serde(default, skip_serializing_if = "RecordKind::is_host")]
        kind: RecordKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<Provider>,
    },
    HostAddressAdded { host: String, address: String },
    HostFingerprintsAdded { host: String, fingerprints: Vec<Fingerprint> },
    /// `machine_name` is `null` when a person took back the name written down for a host that awaits its identity.
    HostNameSet { host: String, machine_name: Option<String> },
    /// A person corrected the address of a host that awaits its identity; the new one is a `host_address_added`.
    HostAddressRemoved { host: String, address: String },
    /// The name a person gave the machine ([`Host::given_name`]); `null` when it was taken back.
    HostGivenNameSet { host: String, given_name: Option<String> },
    /// `adopted`: the system was not made here but taken from the server's registry with its identifier, name, prefix
    /// and areas ([`crate::Registry::adopt_system`]); `created_by` is then the local user who attached it. Absent in
    /// the file (and false) for a system made here, so older builds read the file unchanged.
    SystemCreated {
        system: String,
        name: String,
        prefix: String,
        /// Older files have `area` (one identifier or `null`).
        #[serde(default, alias = "area", deserialize_with = "areas_from_file", skip_serializing_if = "Vec::is_empty")]
        areas: Vec<String>,
        created_by: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        adopted: bool,
    },
    SystemRenamed { system: String, name: String },
    /// The whole list of the system's groups after the edit; empty: in no group. Older files have `area`.
    SystemAreaSet {
        system: String,
        #[serde(default, alias = "area", deserialize_with = "areas_from_file")]
        areas: Vec<String>,
    },
    SystemPrefixSet { system: String, prefix: String },
    HostAssigned { host: String, system: String },
    HostUnassigned { host: String, system: String },
    /// The system was deleted ([`crate::Registry::delete_system`]). Its hosts' `host_unassigned` changes come first.
    /// The change carries no name and no content: the synchronisation propagates the deletion by the identifier.
    SystemDeleted { system: String, deleted_by: String },
    /// The host was deleted ([`crate::Registry::delete_host`]). Its `host_unassigned` changes come first. As with a system,
    /// the change carries the identifier only.
    HostDeleted { host: String, deleted_by: String },
    /// A terminal or tool of the core connected to the host; the change's time is the connection. `core_host` is the
    /// name of the core's computer (`host` is the host record).
    HostReached { host: String, instance: String, core_host: String, account: String },
    /// A cluster's API server was seen with this certificate authority (`SHA256:...`).
    ClusterAuthorityAdded { host: String, authority: String },
    /// The scope of a placement as a whole; an empty one is the whole record. `host_unassigned` ends the scope and the
    /// mark of its placement without a change of their own.
    PlacementScopeSet { host: String, system: String, scope: PlacementScope },
    /// The mark "production" of the record (`system` absent) or of a placement; `mark` is `null` when it was removed.
    ProductionMarkSet {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system: Option<String>,
        mark: Option<ProductionMark>,
    },
    /// A person created a workspace (see [`workspace`](mod@crate::workspace)). It sets the name and the parent.
    WorkspaceCreated { workspace: String, name: String, parent: Option<String>, created_by: String },
    WorkspaceRenamed { workspace: String, name: String },
    /// `parent` is `null` at the top level.
    WorkspaceMoved { workspace: String, parent: Option<String> },
    /// One change for the whole deletion: what was in the workspace is read in `moved_to` (`null`: in no workspace).
    WorkspaceDeleted { workspace: String, moved_to: Option<String>, deleted_by: String },
    /// `workspace` is `null` when the system was taken out of every workspace.
    SystemWorkspaceSet { system: String, workspace: Option<String> },
    /// The own workspace of a host in no system.
    HostWorkspaceSet { host: String, workspace: Option<String> },
}

impl ChangeKind {
    /// The record the change is about; `None` for a change of a system or a workspace alone.
    pub fn host(&self) -> Option<&str> {
        match self {
            ChangeKind::HostCreated { host, .. }
            | ChangeKind::HostAddressAdded { host, .. }
            | ChangeKind::HostFingerprintsAdded { host, .. }
            | ChangeKind::HostNameSet { host, .. }
            | ChangeKind::HostAddressRemoved { host, .. }
            | ChangeKind::HostGivenNameSet { host, .. }
            | ChangeKind::HostDeleted { host, .. }
            | ChangeKind::HostAssigned { host, .. }
            | ChangeKind::HostUnassigned { host, .. }
            | ChangeKind::HostReached { host, .. }
            | ChangeKind::ClusterAuthorityAdded { host, .. }
            | ChangeKind::PlacementScopeSet { host, .. }
            | ChangeKind::HostWorkspaceSet { host, .. }
            | ChangeKind::ProductionMarkSet { host, .. } => Some(host),
            ChangeKind::SystemCreated { .. } | ChangeKind::SystemRenamed { .. } | ChangeKind::SystemAreaSet { .. } | ChangeKind::SystemPrefixSet { .. } | ChangeKind::SystemDeleted { .. } => None,
            ChangeKind::WorkspaceCreated { .. } | ChangeKind::WorkspaceRenamed { .. } | ChangeKind::WorkspaceMoved { .. } | ChangeKind::WorkspaceDeleted { .. } | ChangeKind::SystemWorkspaceSet { .. } => None,
        }
    }

    /// The system the change is about; `None` for a change of a host or a workspace alone.
    pub fn system(&self) -> Option<&str> {
        match self {
            ChangeKind::SystemCreated { system, .. }
            | ChangeKind::SystemRenamed { system, .. }
            | ChangeKind::SystemAreaSet { system, .. }
            | ChangeKind::SystemPrefixSet { system, .. }
            | ChangeKind::SystemDeleted { system, .. }
            | ChangeKind::SystemWorkspaceSet { system, .. }
            | ChangeKind::HostAssigned { system, .. }
            | ChangeKind::HostUnassigned { system, .. }
            | ChangeKind::PlacementScopeSet { system, .. } => Some(system),
            ChangeKind::ProductionMarkSet { system, .. } => system.as_deref(),
            ChangeKind::HostCreated { .. }
            | ChangeKind::HostAddressAdded { .. }
            | ChangeKind::HostFingerprintsAdded { .. }
            | ChangeKind::HostNameSet { .. }
            | ChangeKind::HostAddressRemoved { .. }
            | ChangeKind::HostGivenNameSet { .. }
            | ChangeKind::HostDeleted { .. }
            | ChangeKind::HostReached { .. }
            | ChangeKind::ClusterAuthorityAdded { .. }
            | ChangeKind::HostWorkspaceSet { .. } => None,
            ChangeKind::WorkspaceCreated { .. } | ChangeKind::WorkspaceRenamed { .. } | ChangeKind::WorkspaceMoved { .. } | ChangeKind::WorkspaceDeleted { .. } => None,
        }
    }

    /// A change of a workspace, or of what is in one: an older build does not know the kind.
    pub(crate) fn about_workspaces(&self) -> bool {
        matches!(
            self,
            ChangeKind::WorkspaceCreated { .. }
                | ChangeKind::WorkspaceRenamed { .. }
                | ChangeKind::WorkspaceMoved { .. }
                | ChangeKind::WorkspaceDeleted { .. }
                | ChangeKind::SystemWorkspaceSet { .. }
                | ChangeKind::HostWorkspaceSet { .. }
        )
    }
}

/// The tombstone of a deleted system: its identifier, when it was deleted and by whom. The name, prefix and areas are
/// not kept (the deletion removes what the system held). Kept for good: an identifier is a UUID, so a new system with
/// the same prefix has another identifier and is not affected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedSystem {
    pub id: String,
    pub deleted_at: String,
    pub deleted_by: String,
}

/// What [`crate::Registry::delete_system`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    /// The system as it was.
    pub system: System,
    /// The hosts that were taken out of it, in the order of the registry's host list (the hosts stay in the registry).
    pub unassigned_hosts: Vec<String>,
}

/// What [`crate::Registry::adopt_system`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adoption {
    /// The system was added with the server's identifier, name, prefix and areas.
    Created(System),
    /// A local system with that identifier exists already; it is kept as it is. `differs` lists the fields
    /// (`name`, `prefix`, `areas`) whose local value is not the offered one: nothing is renamed silently.
    Existing { system: System, differs: Vec<&'static str> },
}

/// Where the issues of a host go ([`crate::Registry::issue_homes`]: one per system of the host, or the general
/// database while it has none). `partnerit-systems` does not depend on `partnerit-beads`: the caller maps this to
/// `partnerit_beads::Target` (`System(uuid)` to `Target::system(&uuid)`, `General` to `Target::General`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueHome {
    /// The database of the host's system.
    System(String),
    /// The general database of the workstation; the issue gets `label` (`host:<short id>`). Issues created there
    /// stay there when the host is placed in a system later.
    General { label: String },
}

/// The prefix rule of `partnerit-beads` (`validate_prefix`): 2 to 12 characters, lower-case letters and digits, starting
/// with a letter.
pub fn validate_prefix(prefix: &str) -> Result<()> {
    let bad = |reason| Err(invalid("prefix", prefix, reason));
    if prefix.len() < 2 || prefix.len() > 12 {
        return bad("must be 2 to 12 characters long");
    }
    if !prefix.as_bytes()[0].is_ascii_lowercase() {
        return bad("must start with a lower-case letter");
    }
    if !prefix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return bad("may contain only lower-case letters a-z and digits");
    }
    Ok(())
}

/// The area rule of `partnerit-beads` (`Target::area`): 1 to 63 characters of a-z, 0-9, `-` and `_`, starting with a
/// letter or a digit.
pub fn validate_area(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 63
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(invalid("area identifier", id, "must be 1-63 characters of a-z, 0-9, '-' and '_', starting with a letter or a digit"))
    }
}

/// The rule for a list of identifiers that a record names several of (the system groups of a system; later the cloud
/// resource groups of a system's scope, job-b3i6). [`ListRule::check`] gives the list as it is stored.
#[derive(Debug, Clone, Copy)]
pub struct ListRule {
    /// What the error names when the list is too long.
    pub what: &'static str,
    pub max: usize,
    /// The reason given when the list is too long (it has to be a constant string).
    pub too_many: &'static str,
    /// The rule of one item; its error is returned as it is.
    pub item: fn(&str) -> Result<()>,
}

impl ListRule {
    /// Trims every item, drops empty ones and repeats (the first one stays, so the order is the caller's), checks every
    /// item and the length. Nothing is returned when one item is wrong.
    pub fn check<S: AsRef<str>>(&self, items: &[S]) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for raw in items {
            let item = raw.as_ref().trim();
            if item.is_empty() || out.iter().any(|o| o == item) {
                continue;
            }
            (self.item)(item)?;
            out.push(item.to_string());
        }
        if out.len() > self.max {
            return Err(invalid(self.what, "", self.too_many));
        }
        Ok(out)
    }
}

/// The most system groups a system may be in.
pub const MAX_AREAS: usize = 16;

/// The system groups (areas) of a system: each follows [`validate_area`], at most [`MAX_AREAS`].
pub const AREAS: ListRule = ListRule { what: "areas", max: MAX_AREAS, too_many: "a system may be in at most 16 system groups", item: validate_area };

/// [`AREAS`]`.check`: the list of a system's groups as it is stored.
pub fn validate_areas<S: AsRef<str>>(items: &[S]) -> Result<Vec<String>> {
    AREAS.check(items)
}

/// Reads a list of groups from the registry file: a list (`areas`), or, in files written before format version 7, one
/// identifier or `null` (`area`). What is read is not checked again: the file was written by this crate.
pub(crate) fn areas_from_file<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<String>),
        One(Option<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(v) => v,
        OneOrMany::One(o) => o.into_iter().collect(),
    })
}

/// The rule for a system name: [`validate_text`], and the name must not look like a secret (it is stored, shown to
/// agents and sent to the server). The error does not carry the value, because the value is what looks like a secret.
pub fn validate_system_name(s: &str) -> Result<String> {
    let name = validate_text("system name", s)?;
    if looks_like_secret(&name) {
        return Err(invalid("system name", "", "must not contain what looks like a secret"));
    }
    Ok(name)
}

/// The rule for a machine (host) name a person gives (accepting a changed name): [`validate_text`], and the name must
/// not look like a secret. Same reasons and same empty-value error as [`validate_system_name`]. A name that arrives
/// from observation is not refused but dropped, see [`Evidence::without_secret_name`].
pub fn validate_machine_name(s: &str) -> Result<String> {
    let name = validate_text("machine name", s)?;
    if looks_like_secret(&name) {
        return Err(invalid("machine name", "", "must not contain what looks like a secret"));
    }
    Ok(name)
}

/// The rule for the reason an agent gives for a record: 1 to 500 characters without control characters, and nothing
/// that looks like a secret.
pub(crate) fn validate_why(s: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 500 || t.chars().any(char::is_control) {
        return Err(invalid("reason", "", "must be 1 to 500 characters without control characters"));
    }
    if looks_like_secret(t) {
        return Err(invalid("reason", "", "must not contain what looks like a secret"));
    }
    Ok(t.to_string())
}

pub(crate) fn looks_like_secret(name: &str) -> bool {
    !partnerit_secrets::scan(name).is_empty()
}

/// The rule for names (system name, machine name, user identifier): 1 to 100 characters without control characters,
/// after trimming; returns the trimmed text.
pub fn validate_text(what: &'static str, s: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 100 || t.chars().any(char::is_control) {
        return Err(invalid(what, s, "must be 1 to 100 characters without control characters"));
    }
    Ok(t.to_string())
}
