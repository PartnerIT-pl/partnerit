//! Kubernetes clusters and cloud accounts: records of the registry beside the machines (job-iwj4). This module holds what
//! only they have: their evidence and matching, the scope of a placement, and the mark "production".
//!
//! # Identity of a cluster
//!
//! A cluster is the UID of its `kube-system` namespace, which is made once and stays through renamed contexts, new
//! addresses, rotated certificates and upgrades. The address of the API server and its certificate authority are hints.
//! The label ([`Host::machine_name`]) and the name of a context are never evidence. [`Registry::observe_cluster`]:
//! 1. a known UID at a recorded address, or with a recorded authority, is the known cluster; a new address and a new
//!    authority are added to it;
//! 2. an unknown UID at the address of a known cluster: [`ClusterObservation::Rebuilt`] (or the address belongs to another
//!    cluster now). Nothing is recorded; the person decides;
//! 3. a known UID at a new address whose authority is another one, was not read, or is not known of the record: perhaps a
//!    copy restored from a backup of the cluster's database, perhaps a server that only says so.
//!    [`ClusterObservation::Ambiguous`], nothing is recorded, the person decides;
//! 4. a UID that the account may not read: the cluster is matched only by address and authority together
//!    ([`ClusterObservation::Unconfirmed`]), and a new record has no fingerprint ([`Host::awaits_identity`]). The first check
//!    that reads the UID, with the same address and authority, completes it. The address without the authority decides
//!    nothing: `Ambiguous`.
//!
//! A loopback address (`127.0.0.1:6443`: a tunnel, a cluster on the workstation) means another cluster on every machine,
//! and over time also on one. It is recorded, but alone it is no evidence: it never makes a cluster look rebuilt, and in
//! rule 3 it counts as a new address. What the person said about it holds: at a loopback address they confirmed for a
//! cluster, its UID is enough as long as no other authority was read.
//!
//! What the person decided is written with [`Registry::confirm_cluster`] (it is this cluster) or
//! [`Registry::create_cluster`] (it is another one). Two records may then share a UID; the address, then the authority,
//! tells them apart.
//!
//! # Identity of a cloud account
//!
//! The account's id with its provider and partition, nothing else.
//!
//! # Scope of a placement
//!
//! One cluster or account often serves several systems, so a placement carries the part that belongs to the system
//! ([`PlacementScope`]): namespaces of a cluster, regions and tags of an account. An empty scope is the whole record. So
//! adding a first namespace to a placement without a scope would take everything else away from the system; an agent
//! may only add, and [`Registry::extend_scope`] answers [`ScopeChange::WholeRecord`] instead.
//!
//! # The mark "production"
//!
//! Per record and per placement ([`Host::production`], [`Host::production_in`]), of clusters and accounts only (owner's
//! decision, 2026-12-16). A label, a namespace or the value of a tag can suggest it; only the person confirms or removes it
//! ([`Registry::set_production`]), and only a confirmed one counts ([`Host::is_production`]). A suggestion is made from a
//! name at the moment the name is given, so a mark that the person removed does not come back by itself.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{invalid, Error, Result};
use crate::model::{address_host, format_address, looks_like_secret, validate_machine_name, validate_text, validate_why, AddedByAgent, AddressRecord, ChangeKind, Fingerprint, FingerprintKind, Host, RecordKind};
use crate::store::State;
use crate::workspace::put_host;
use crate::{check_uuid, host_index, index_of_kind, merge_fingerprints, new_uuid, push_change, push_record, system_index, touch_address, Registry};

/// A cloud provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Aws,
    Azure,
    Gcp,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Azure => "azure",
            Provider::Gcp => "gcp",
        }
    }
}

/// The mark "production" of a record or a placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductionMark {
    /// PartnerIT found a name that says so. It has no effect until the person confirms it.
    Suggested,
    /// The person set or confirmed it.
    Confirmed,
}

// ---- scope

/// The part of a cluster or an account that belongs to one system; empty for the whole record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementScope {
    /// Of a cluster.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    /// Of an account.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<String>,
    /// Of an account: a resource belongs to the system when it has every one of them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    /// Of an Azure subscription: a resource belongs to the system when it is in any of these groups and has every tag.
    /// Empty means every group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_groups: Vec<String>,
}

/// The most resource groups one scope may name.
pub const MAX_RESOURCE_GROUPS: usize = 16;

/// The one definition of what the name of an Azure resource group may be, for a placement and for what a collection reads
/// (`partnerit_kb::azure::group_name` is this function): 1 to 90 letters and digits of any script and `_`, `-`, `.`, `(`, `)`,
/// not ending in `.`, as Azure allows it. A name may begin with a dash: who writes it into a command makes sure that it is
/// not read as an option.
pub fn azure_group_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 90 && !s.ends_with('.') && s.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '(' | ')'))
}

/// Whether two names mean one resource group: Azure compares them without regard to case, in every script.
pub fn same_azure_group(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

impl PlacementScope {
    pub fn namespaces<S: Into<String>>(list: impl IntoIterator<Item = S>) -> Self {
        Self { namespaces: list.into_iter().map(Into::into).collect(), ..Self::default() }
    }

    /// The whole record.
    pub fn is_empty(&self) -> bool {
        self.namespaces.is_empty() && self.regions.is_empty() && self.tags.is_empty() && self.resource_groups.is_empty()
    }

    /// The scope in its stored form (sorted, without repetitions), or why a record of `kind` cannot have it. An error
    /// never repeats a value, which may be what looks like a secret.
    pub fn checked(&self, kind: RecordKind) -> Result<PlacementScope> {
        self.checked_in(kind, None)
    }

    /// [`checked`](Self::checked) for a record whose provider is known: resource groups exist only on Azure.
    pub fn checked_in(&self, kind: RecordKind, provider: Option<Provider>) -> Result<PlacementScope> {
        let bad = |what: &'static str, reason: &'static str| Err(invalid(what, "", reason));
        let word = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-');
        match kind {
            RecordKind::Host if !self.is_empty() => return bad("scope", "a host belongs to a system as a whole and has no scope"),
            RecordKind::Cluster if !self.regions.is_empty() || !self.tags.is_empty() || !self.resource_groups.is_empty() => return bad("scope", "a cluster is divided by namespaces, not by regions, tags or resource groups"),
            RecordKind::CloudAccount if !self.namespaces.is_empty() => return bad("scope", "a cloud account is divided by regions and tags, not by namespaces"),
            _ => {}
        }
        if !self.resource_groups.is_empty() && provider.is_some_and(|p| p != Provider::Azure) {
            return bad("resource_groups", "only an Azure subscription is divided by resource groups");
        }
        let list = |l: &[String]| {
            let mut v: Vec<String> = l.iter().map(|s| s.trim().to_string()).collect();
            v.sort();
            v.dedup();
            v
        };
        let out = PlacementScope {
            namespaces: list(&self.namespaces),
            regions: list(&self.regions),
            tags: self.tags.iter().map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect(),
            resource_groups: {
                // Azure compares the names without regard to case: the first spelling stays.
                let mut seen = std::collections::BTreeSet::new();
                let mut v: Vec<String> = self.resource_groups.iter().map(|s| s.trim().to_string()).filter(|s| seen.insert(s.to_lowercase())).collect();
                v.sort();
                v
            },
        };
        if out.resource_groups.iter().any(|g| !azure_group_name(g)) {
            return bad("resource_groups", "must be 1 to 90 letters, digits and '_', '-', '.', '(', ')', not ending in '.', as Azure names a resource group");
        }
        if out.resource_groups.len() > MAX_RESOURCE_GROUPS {
            return bad("resource_groups", "a system may name at most 16 resource groups of a subscription");
        }
        if out.namespaces.iter().any(|n| !word(n, 63)) {
            return bad("namespace", "must be 1 to 63 lower-case letters, digits and '-', as Kubernetes names it");
        }
        if out.regions.iter().any(|r| !word(r, 40)) {
            return bad("region", "must be 1 to 40 lower-case letters, digits and '-', as the provider names it");
        }
        let text = |s: &str, max: usize| s.chars().count() <= max && !s.chars().any(char::is_control);
        if out.tags.iter().any(|(k, v)| k.is_empty() || !text(k, 128) || !text(v, 256)) {
            return bad("tag", "must be a key of 1 to 128 and a value of at most 256 characters, without control characters");
        }
        let texts = out.namespaces.iter().chain(&out.regions).chain(&out.resource_groups).cloned().chain(out.tags.iter().flat_map(|(k, v)| [v.clone(), format!("{k}={v}")]));
        if texts.into_iter().any(|t| looks_like_secret(&t)) {
            return bad("scope", "must not contain what looks like a secret");
        }
        Ok(out)
    }

    /// Both together.
    fn union(&self, other: &PlacementScope) -> PlacementScope {
        let mut out = self.clone();
        out.namespaces.extend(other.namespaces.iter().cloned());
        out.regions.extend(other.regions.iter().cloned());
        out.resource_groups.extend(other.resource_groups.iter().cloned());
        for (k, v) in &other.tags {
            out.tags.entry(k.clone()).or_insert_with(|| v.clone());
        }
        out
    }

    fn suggests_production(&self) -> bool {
        self.namespaces.iter().chain(self.tags.values()).any(|n| suggests_production(n))
    }
}

/// What [`Registry::extend_scope`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeChange {
    /// The scope as it is now.
    Extended(PlacementScope),
    /// Everything was in the scope already.
    Unchanged,
    /// The placement has no scope, so the system has the whole record already. A scope would take the rest away, which
    /// only the person does ([`Registry::set_scope`]). Nothing changed.
    WholeRecord,
    /// The system has another value of this tag. Nothing changed.
    OtherTagValue(String),
}

/// Whether a name says "production": one of its words is `prod`, `prd`, `production` or `produkcja` (digits at the end are ignored,
/// `prod2`), and none says the opposite (`non-prod`, `pre-prod`).
fn suggests_production(name: &str) -> bool {
    let words: Vec<String> = name.to_lowercase().split(|c: char| !c.is_alphanumeric()).map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()).filter(|w| !w.is_empty()).collect();
    words.iter().any(|w| matches!(w.as_str(), "prod" | "prd" | "production" | "produkcja")) && !words.iter().any(|w| matches!(w.as_str(), "non" | "not" | "no" | "pre"))
}

// ---- evidence

/// The address of an API server as a record keeps it, from the `server` of a kubeconfig: `host:port`, and the path when
/// there is one (`rancher.example.test:443/k8s/clusters/c-1`: a proxy serves several clusters at one address, and
/// only the path tells them apart). User information, query and fragment are dropped; what still looks like a secret is
/// refused, and an error does not repeat the text.
pub fn cluster_address(server: &str) -> Result<String> {
    let bad = |reason| invalid("server address", "", reason);
    let s = server.trim();
    let (scheme, rest) = s.split_once("://").unwrap_or(("https", s));
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443,
        "http" => 80,
        _ => return Err(bad("must be an https or http address")),
    };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = match authority.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((h, "")) => (h, None),
        Some((h, tail)) => (h, Some(tail.strip_prefix(':').ok_or_else(|| bad("must be host:port"))?)),
        None => match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let port = match port {
        None => default_port,
        Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| bad("the port must be a number from 1 to 65535"))?,
    };
    let v6 = authority.starts_with('[');
    if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b) || (v6 && b":%".contains(&b))) {
        return Err(bad("the host must be a name or an IP address"));
    }
    let path = path.trim_matches('/');
    if path.len() > 200 || !path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._~+%-".contains(&b)) {
        return Err(bad("the path must be at most 200 letters, digits and / . _ ~ + % -"));
    }
    let mut out = format_address(host, port);
    if !path.is_empty() {
        out.push('/');
        out.push_str(path);
    }
    if looks_like_secret(&out) {
        return Err(bad("must not contain what looks like a secret"));
    }
    Ok(out)
}

pub(crate) fn is_loopback(address: &str) -> bool {
    let host = address_host(address).trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || host.ends_with(".localhost") || host == "::1" || host == "0.0.0.0" || (host.starts_with("127.") && host.parse::<std::net::Ipv4Addr>().is_ok())
}

/// `SHA256:<hex>` of a text. The hash keeps the form every fingerprint of the registry has; it does not hide the text.
fn hashed(text: &str) -> String {
    let hex: String = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    format!("SHA256:{hex}")
}

impl Fingerprint {
    /// The identity of a cluster, from the UID of its `kube-system` namespace.
    pub fn cluster(uid: &str) -> Result<Fingerprint> {
        let uid = check_uuid(uid).map_err(|_| invalid("cluster UID", "", "must be the UID of the namespace kube-system (a UUID)"))?;
        Fingerprint::new(FingerprintKind::K8sCluster, "UID", &hashed(&format!("k8s-cluster:{uid}")))
    }

    /// The identity of a cloud account: `aws/aws/123456789012`, a subscription of Azure, a project number of Google
    /// Cloud.
    pub fn cloud_account(provider: Provider, partition: &str, id: &str) -> Result<Fingerprint> {
        let partition = partition.trim().to_ascii_lowercase();
        if partition.is_empty() || partition.len() > 32 || !partition.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(invalid("partition", "", "must be 1 to 32 letters, digits and '-'"));
        }
        let id = id.trim().to_ascii_lowercase();
        let digits = |n: std::ops::RangeInclusive<usize>| n.contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit());
        let ok = match provider {
            Provider::Aws => digits(12..=12),
            Provider::Azure => check_uuid(&id).is_ok(),
            Provider::Gcp => digits(1..=20),
        };
        if !ok {
            return Err(invalid("account id", "", "must be the 12 digits of an AWS account, the UUID of an Azure subscription or the number of a Google Cloud project"));
        }
        Fingerprint::new(FingerprintKind::CloudAccount, "ID", &hashed(&format!("cloud-account:{}/{partition}/{id}", provider.as_str())))
    }
}

/// What a check of a context learned about the cluster behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterEvidence {
    address: String,
    identity: Option<Fingerprint>,
    authority: Option<String>,
}

impl ClusterEvidence {
    /// `server` as in the kubeconfig (reduced by [`cluster_address`]); `uid` of the namespace `kube-system`, `None` when the
    /// account may not read it; `authority` the SHA-256 fingerprint of the certificate authority (`SHA256:...`, always in
    /// the same spelling), `None` when it could not be read.
    pub fn new(server: &str, uid: Option<&str>, authority: Option<&str>) -> Result<Self> {
        let authority = match authority {
            None => None,
            // The rule of a fingerprint's value; the kind does not matter for the check.
            Some(a) => Some(Fingerprint::new(FingerprintKind::K8sCluster, "CA", a.trim()).map_err(|_| invalid("certificate authority", "", "must be SHA256:<printed digest>"))?.value),
        };
        Ok(Self { address: cluster_address(server)?, identity: uid.map(Fingerprint::cluster).transpose()?, authority })
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// Whether the check read the cluster's UID.
    pub fn identified(&self) -> bool {
        self.identity.is_some()
    }

    /// Whether the check read the fingerprint of the certificate authority.
    pub fn has_authority(&self) -> bool {
        self.authority.is_some()
    }
}

/// The identity of a cloud account, as the provider answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEvidence {
    provider: Provider,
    identity: Fingerprint,
}

impl AccountEvidence {
    pub fn new(provider: Provider, partition: &str, id: &str) -> Result<Self> {
        Ok(Self { provider, identity: Fingerprint::cloud_account(provider, partition, id)? })
    }
}

// ---- results

/// Why a cluster cannot be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbiguityReason {
    /// The UID of a known cluster at a new address whose certificate authority is not confirmed there: perhaps a restored copy.
    PossibleCopy,
    /// Only the address agrees: the UID or the certificate authority that would decide was not read or differs.
    AddressOnly,
    /// Several records match equally well.
    SeveralRecords,
}

/// What [`Registry::observe_cluster`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterObservation {
    /// The UID was read and is this cluster's. `identified`: the record had waited for its identity and has it now.
    Known { host: Host, identified: bool, address_added: bool },
    /// Identity not confirmed: this check could not read the UID, and address and certificate authority are this
    /// record's. The record itself may be confirmed, by another account or another core ([`Host::awaits_identity`]).
    Unconfirmed { host: Host },
    /// Another UID at the address of these clusters. Nothing was recorded; the person decides.
    Rebuilt { hosts: Vec<Host> },
    /// Nothing was recorded; the person decides.
    Ambiguous { hosts: Vec<Host>, reason: AmbiguityReason },
    /// No record matches. Nothing was recorded.
    Unknown,
}

/// What [`Registry::add_cluster`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterAddition {
    /// A new record; without a fingerprint ([`Host::awaits_identity`]) its identity is not confirmed.
    Created(Host),
    /// The cluster matched something (never [`ClusterObservation::Unknown`]); no record was created.
    Found(ClusterObservation),
}

/// What [`Registry::add_account`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountAddition {
    Created(Host),
    Known(Host),
}

/// The agent that adds a record: `<cli>:<conversation id>` and its reason.
#[derive(Debug, Clone, Copy)]
pub struct Adder<'a> {
    pub agent: &'a str,
    pub why: &'a str,
}

impl Adder<'_> {
    fn checked(&self) -> Result<(String, String)> {
        Ok((validate_text("agent", self.agent)?, validate_why(self.why)?))
    }
}

// ---- matching

enum Match {
    Identity(usize),
    /// A record that waits for its identity, by address and authority, and the UID was read.
    Completes(usize),
    AddressAndAuthority(usize),
    Rebuilt(Vec<usize>),
    Ambiguous(Vec<usize>, AmbiguityReason),
    Nothing,
}

/// The rules of the module documentation.
fn match_cluster(st: &State, ev: &ClusterEvidence) -> Match {
    let clusters: Vec<usize> = (0..st.hosts.len()).filter(|&i| st.hosts[i].kind == RecordKind::Cluster).collect();
    let has_authority = |i: usize| ev.authority.as_ref().is_some_and(|a| st.hosts[i].authorities.contains(a));
    let at_address: Vec<usize> = clusters.iter().copied().filter(|&i| st.hosts[i].has_address(&ev.address)).collect();
    let loopback = is_loopback(&ev.address);

    if let Some(identity) = &ev.identity {
        let mut same: Vec<usize> = clusters.iter().copied().filter(|&i| st.hosts[i].fingerprints.iter().any(|f| f.same(identity))).collect();
        if same.len() > 1 {
            // The person said that two clusters have one UID (a restored copy).
            for narrower in [same.iter().copied().filter(|&i| !loopback && at_address.contains(&i)).collect::<Vec<_>>(), same.iter().copied().filter(|&i| has_authority(i)).collect()] {
                if !narrower.is_empty() && same.len() > 1 {
                    let both: Vec<usize> = same.iter().copied().filter(|i| narrower.contains(i)).collect();
                    if !both.is_empty() {
                        same = both;
                    }
                }
            }
            if same.len() > 1 {
                return Match::Ambiguous(same, AmbiguityReason::SeveralRecords);
            }
        }
        if let [i] = same[..] {
            // The UID is what the asked server says, and it is no secret. At an address that is not the record's own, only
            // the record's authority confirms it; one that was not read confirms nothing. At a loopback address that is
            // recorded there is nothing to compare when the record has no authority either: that was decided before. So was
            // one that the person confirmed, unless another authority was read there now.
            let settled = st.hosts[i].addresses.iter().find(|a| a.address == ev.address).is_some_and(|a| !loopback || st.hosts[i].authorities.is_empty() || (a.confirmed && ev.authority.is_none()));
            return if settled || has_authority(i) { Match::Identity(i) } else { Match::Ambiguous(vec![i], AmbiguityReason::PossibleCopy) };
        }
        let waiting: Vec<usize> = at_address.iter().copied().filter(|&i| st.hosts[i].awaits_identity()).collect();
        let completes: Vec<usize> = waiting.iter().copied().filter(|&i| has_authority(i)).collect();
        return match completes[..] {
            [i] => Match::Completes(i),
            [_, _, ..] => Match::Ambiguous(completes, AmbiguityReason::SeveralRecords),
            [] if loopback => Match::Nothing,
            [] => {
                let others: Vec<usize> = at_address.iter().copied().filter(|&i| !st.hosts[i].awaits_identity()).collect();
                if !others.is_empty() {
                    Match::Rebuilt(others)
                } else if !waiting.is_empty() {
                    Match::Ambiguous(waiting, AmbiguityReason::AddressOnly)
                } else {
                    Match::Nothing
                }
            }
        };
    }

    let agree: Vec<usize> = at_address.iter().copied().filter(|&i| has_authority(i)).collect();
    match agree[..] {
        [i] => Match::AddressAndAuthority(i),
        [_, _, ..] => Match::Ambiguous(agree, AmbiguityReason::SeveralRecords),
        [] => {
            // At a loopback address another authority is another cluster. Elsewhere, or when an authority is not known,
            // the address alone leaves the question open.
            let open: Vec<usize> = at_address.into_iter().filter(|&i| !loopback || ev.authority.is_none() || st.hosts[i].authorities.is_empty()).collect();
            if open.is_empty() {
                Match::Nothing
            } else {
                Match::Ambiguous(open, AmbiguityReason::AddressOnly)
            }
        }
    }
}

/// Writes what the evidence says onto the record it is about; true when the address is new.
fn absorb_evidence(st: &mut State, i: usize, ev: &ClusterEvidence, now: &str) -> bool {
    let id = st.hosts[i].id.clone();
    let address_added = touch_address(&mut st.hosts[i], &ev.address, now);
    if address_added {
        push_change(st, now, ChangeKind::HostAddressAdded { host: id.clone(), address: ev.address.clone() });
    }
    let added = merge_fingerprints(&mut st.hosts[i], ev.identity.as_slice());
    if !added.is_empty() {
        push_change(st, now, ChangeKind::HostFingerprintsAdded { host: id, fingerprints: added });
    }
    if let Some(a) = &ev.authority {
        add_authority(st, i, a, now);
    }
    address_added
}

fn add_authority(st: &mut State, i: usize, authority: &str, now: &str) {
    if !st.hosts[i].authorities.iter().any(|a| a == authority) {
        st.hosts[i].authorities.push(authority.to_string());
        let host = st.hosts[i].id.clone();
        push_change(st, now, ChangeKind::ClusterAuthorityAdded { host, authority: authority.to_string() });
    }
}

fn observe_in(st: &mut State, ev: &ClusterEvidence, now: &str) -> ClusterObservation {
    let hosts = |st: &State, list: Vec<usize>| list.into_iter().map(|i| st.hosts[i].clone()).collect();
    match match_cluster(st, ev) {
        Match::Nothing => ClusterObservation::Unknown,
        Match::Rebuilt(list) => ClusterObservation::Rebuilt { hosts: hosts(st, list) },
        Match::Ambiguous(list, reason) => ClusterObservation::Ambiguous { hosts: hosts(st, list), reason },
        Match::AddressAndAuthority(i) => {
            absorb_evidence(st, i, ev, now);
            ClusterObservation::Unconfirmed { host: st.hosts[i].clone() }
        }
        m @ (Match::Identity(i) | Match::Completes(i)) => {
            let address_added = absorb_evidence(st, i, ev, now);
            ClusterObservation::Known { host: st.hosts[i].clone(), identified: matches!(m, Match::Completes(_)), address_added }
        }
    }
}

fn create_in(st: &mut State, now: &str, host: Host, workspace: Option<&str>) -> Host {
    let i = st.hosts.len();
    push_record(st, now, &host);
    put_host(st, i, workspace.map(str::to_string), now);
    suggest_for_record(st, i, &host.machine_name.clone().unwrap_or_default(), now);
    st.hosts[i].clone()
}

fn create_cluster_in(st: &mut State, now: &str, ev: &ClusterEvidence, name: &str, provider: Option<Provider>, added_by_agent: Option<AddedByAgent>, workspace: Option<&str>) -> Host {
    create_in(
        st,
        now,
        Host {
            id: new_uuid(),
            kind: RecordKind::Cluster,
            provider,
            fingerprints: ev.identity.clone().into_iter().collect(),
            machine_name: Some(name.to_string()),
            addresses: vec![AddressRecord::seen(&ev.address, now)],
            added_by_agent,
            ..Host::default()
        },
        workspace,
    );
    let i = st.hosts.len() - 1;
    if let Some(a) = &ev.authority {
        add_authority(st, i, a, now);
    }
    st.hosts[i].clone()
}

/// The label of a record somebody adds, and who adds it.
pub(crate) struct NewRecord {
    name: String,
    by: Option<(String, String)>,
}

impl NewRecord {
    pub(crate) fn checked(name: &str, by: Option<Adder<'_>>) -> Result<NewRecord> {
        Ok(NewRecord { name: validate_machine_name(name)?, by: by.as_ref().map(Adder::checked).transpose()? })
    }

    fn mark(self, now: &str) -> (String, Option<AddedByAgent>) {
        (self.name, self.by.map(|(agent, why)| AddedByAgent { agent, at: now.to_string(), why }))
    }
}

/// [`Registry::add_cluster`] on the state; a new record starts in `workspace`.
pub(crate) fn add_cluster_in(st: &mut State, now: &str, evidence: &ClusterEvidence, provider: Option<Provider>, new: NewRecord, workspace: Option<&str>) -> ClusterAddition {
    match observe_in(st, evidence, now) {
        ClusterObservation::Unknown => {}
        found => return ClusterAddition::Found(found),
    }
    let (name, added) = new.mark(now);
    ClusterAddition::Created(create_cluster_in(st, now, evidence, &name, provider, added, workspace))
}

pub(crate) fn account_index(st: &State, evidence: &AccountEvidence) -> Option<usize> {
    st.hosts.iter().position(|h| h.kind == RecordKind::CloudAccount && h.fingerprints.iter().any(|f| f.same(&evidence.identity)))
}

/// [`Registry::add_account`] on the state; a new record starts in `workspace`.
pub(crate) fn add_account_in(st: &mut State, now: &str, evidence: &AccountEvidence, new: NewRecord, workspace: Option<&str>) -> AccountAddition {
    if let Some(i) = account_index(st, evidence) {
        return AccountAddition::Known(st.hosts[i].clone());
    }
    let (name, added_by_agent) = new.mark(now);
    let host = Host {
        id: new_uuid(),
        kind: RecordKind::CloudAccount,
        provider: Some(evidence.provider),
        fingerprints: vec![evidence.identity.clone()],
        machine_name: Some(name),
        added_by_agent,
        ..Host::default()
    };
    AccountAddition::Created(create_in(st, now, host, workspace))
}

/// The records the evidence of a cluster may be about. Changes nothing.
pub(crate) fn clusters_matching(st: &State, evidence: &ClusterEvidence) -> Vec<usize> {
    match match_cluster(st, evidence) {
        Match::Identity(i) | Match::Completes(i) | Match::AddressAndAuthority(i) => vec![i],
        Match::Rebuilt(list) | Match::Ambiguous(list, _) => list,
        Match::Nothing => Vec::new(),
    }
}

// ---- marks and placements, for the rest of the registry

fn set_mark(st: &mut State, i: usize, system: Option<&str>, mark: Option<ProductionMark>, now: &str) {
    let h = &mut st.hosts[i];
    let before = match system {
        None => std::mem::replace(&mut h.production, mark),
        Some(s) => match mark {
            Some(m) => h.production_in.insert(s.to_string(), m),
            None => h.production_in.remove(s),
        },
    };
    if before != mark {
        let host = h.id.clone();
        push_change(st, now, ChangeKind::ProductionMarkSet { host, system: system.map(str::to_string), mark });
    }
}

/// A suggestion follows the name it was made from; a mark of the person stays.
fn suggest(st: &mut State, i: usize, system: Option<&str>, says_so: bool, now: &str) {
    let h = &st.hosts[i];
    let current = match system {
        None => h.production,
        Some(s) => h.production_in.get(s).copied(),
    };
    if !h.is_host() && current != Some(ProductionMark::Confirmed) {
        set_mark(st, i, system, says_so.then_some(ProductionMark::Suggested), now);
    }
}

/// The record got the label `name`.
pub(crate) fn suggest_for_record(st: &mut State, i: usize, name: &str, now: &str) {
    suggest(st, i, None, suggests_production(name), now);
}

/// The record left `system`: the scope and the mark of the placement end with it.
pub(crate) fn leave(host: &mut Host, system: &str) {
    host.scopes.remove(system);
    host.production_in.remove(system);
}

fn write_scope(st: &mut State, i: usize, system: &str, scope: PlacementScope, now: &str) {
    if st.hosts[i].scope(system) == scope {
        return;
    }
    if scope.is_empty() {
        st.hosts[i].scopes.remove(system);
    } else {
        st.hosts[i].scopes.insert(system.to_string(), scope.clone());
    }
    let host = st.hosts[i].id.clone();
    push_change(st, now, ChangeKind::PlacementScopeSet { host, system: system.to_string(), scope });
}

/// What [`Registry::merge_hosts`] carries over of a cluster or an account, after the placements: the authorities, the
/// provider, per system the two scopes together (the whole record when one of them was), and the stronger mark.
/// `placed_before` are the systems the kept record was in before the merge.
pub(crate) fn merge_into(st: &mut State, k: usize, gone: &Host, placed_before: &[String], now: &str) {
    for a in &gone.authorities {
        add_authority(st, k, a, now);
    }
    st.hosts[k].provider = st.hosts[k].provider.or(gone.provider);
    let stronger = |a: Option<ProductionMark>, b: Option<ProductionMark>| if b == Some(ProductionMark::Confirmed) { b } else { a.or(b) };
    let mark = stronger(st.hosts[k].production, gone.production);
    set_mark(st, k, None, mark, now);
    for s in &gone.systems {
        let (mine, theirs) = (st.hosts[k].scope(s), gone.scope(s));
        let scope = if !placed_before.contains(s) {
            // Only the absorbed record was in this system.
            theirs
        } else if mine.is_empty() || theirs.is_empty() {
            PlacementScope::default()
        } else {
            mine.union(&theirs).checked_in(gone.kind, gone.provider).unwrap_or(mine)
        };
        write_scope(st, k, s, scope, now);
        let mark = stronger(st.hosts[k].production_in.get(s).copied(), gone.production_in.get(s).copied());
        set_mark(st, k, Some(s), mark, now);
    }
}

fn placed(st: &State, i: usize, system: &str) -> Result<()> {
    system_index(st, system)?;
    if st.hosts[i].systems.iter().any(|s| s == system) {
        Ok(())
    } else {
        Err(invalid("placement", system, "the record is not in this system"))
    }
}

/// A record that can have a scope and a mark.
fn divisible(st: &State, host: &str) -> Result<usize> {
    let i = host_index(st, host)?;
    if st.hosts[i].is_host() {
        return Err(Error::WrongKind { host: host.to_string(), found: RecordKind::Host, needed: RecordKind::Cluster });
    }
    Ok(i)
}

pub(crate) fn place_in(st: &mut State, now: &str, host: &str, system: &str, scope: &PlacementScope) -> Result<bool> {
    let i = divisible(st, host)?;
    system_index(st, system)?;
    let scope = scope.checked_in(st.hosts[i].kind, st.hosts[i].provider)?;
    if st.hosts[i].systems.iter().any(|s| s == system) {
        return Ok(false);
    }
    st.hosts[i].systems.push(system.to_string());
    push_change(st, now, ChangeKind::HostAssigned { host: host.to_string(), system: system.to_string() });
    let says_so = scope.suggests_production();
    write_scope(st, i, system, scope, now);
    suggest(st, i, Some(system), says_so, now);
    Ok(true)
}

pub(crate) fn extend_scope_in(st: &mut State, now: &str, host: &str, system: &str, add: &PlacementScope) -> Result<ScopeChange> {
    let i = divisible(st, host)?;
    placed(st, i, system)?;
    let add = add.checked_in(st.hosts[i].kind, st.hosts[i].provider)?;
    let current = st.hosts[i].scope(system);
    if current.is_empty() {
        return Ok(ScopeChange::WholeRecord);
    }
    if let Some(k) = add.tags.iter().find(|(k, v)| current.tags.get(*k).is_some_and(|c| c != *v)).map(|(k, _)| k.clone()) {
        return Ok(ScopeChange::OtherTagValue(k));
    }
    // Another region, resource group or tag next to an account's empty half would narrow the scope as well: no region means
    // every region, and each further tag excludes resources.
    if (current.regions.is_empty() && !add.regions.is_empty()) || (current.resource_groups.is_empty() && !add.resource_groups.is_empty()) || add.tags.keys().any(|k| !current.tags.contains_key(k)) {
        return Ok(ScopeChange::WholeRecord);
    }
    let scope = current.union(&add).checked_in(st.hosts[i].kind, st.hosts[i].provider)?;
    if scope == current {
        return Ok(ScopeChange::Unchanged);
    }
    // Only what is new can suggest the mark: one that the person removed does not return for an old name.
    let new = PlacementScope { namespaces: scope.namespaces.iter().filter(|n| !current.namespaces.contains(n)).cloned().collect(), ..PlacementScope::default() };
    write_scope(st, i, system, scope.clone(), now);
    if new.suggests_production() {
        suggest(st, i, Some(system), true, now);
    }
    Ok(ScopeChange::Extended(scope))
}

impl Registry {
    // ---- clusters and cloud accounts

    /// Matches a check of a context against the known clusters (see the module documentation) and records on a match what is
    /// new. Creates nothing: a check runs on its own, a record is added by someone ([`Registry::add_cluster`]).
    pub fn observe_cluster(&self, evidence: &ClusterEvidence) -> Result<ClusterObservation> {
        self.mutate(|st, now| Ok(observe_in(st, evidence, now)))
    }

    /// Adds the cluster unless it matches something known, in one step, so two calls at once make one record. `name` is the
    /// label; `by` is the agent that adds it, `None` for the person.
    pub fn add_cluster(&self, evidence: &ClusterEvidence, name: &str, provider: Option<Provider>, by: Option<Adder<'_>>) -> Result<ClusterAddition> {
        let new = NewRecord::checked(name, by)?;
        self.mutate(|st, now| Ok(add_cluster_in(st, now, evidence, provider, new, None)))
    }

    /// The person said, after [`ClusterObservation::Rebuilt`] or [`ClusterObservation::Ambiguous`], that it is another
    /// cluster than the known ones: a record without matching.
    pub fn create_cluster(&self, evidence: &ClusterEvidence, name: &str, provider: Option<Provider>) -> Result<Host> {
        let name = validate_machine_name(name)?;
        self.mutate(|st, now| Ok(create_cluster_in(st, now, evidence, &name, provider, None, None)))
    }

    /// The person said that the evidence is about the cluster `host` (rebuilt, moved or restored): its identity, address and
    /// authority are added to the record, and the address is kept as confirmed ([`AddressRecord::confirmed`]). The earlier ones
    /// stay, as the earlier keys of a reinstalled machine do.
    pub fn confirm_cluster(&self, host: &str, evidence: &ClusterEvidence) -> Result<Host> {
        self.mutate(|st, now| {
            let i = index_of_kind(st, host, RecordKind::Cluster)?;
            let elsewhere = evidence.identity.as_ref().is_some_and(|f| !st.hosts[i].fingerprints.iter().any(|o| o.same(f)) && st.hosts.iter().any(|h| h.fingerprints.iter().any(|o| o.same(f))));
            if elsewhere {
                return Err(invalid("cluster", host, "another record has this cluster's identity already"));
            }
            absorb_evidence(st, i, evidence, now);
            if let Some(a) = st.hosts[i].addresses.iter_mut().find(|a| a.address == evidence.address) {
                a.confirmed = true;
            }
            Ok(st.hosts[i].clone())
        })
    }

    /// The record of the account, when there is one.
    pub fn find_account(&self, evidence: &AccountEvidence) -> Option<Host> {
        self.read(|st| account_index(st, evidence).map(|i| st.hosts[i].clone()))
    }

    /// Adds the account unless it is known; `name` and `by` as in [`Registry::add_cluster`].
    pub fn add_account(&self, evidence: &AccountEvidence, name: &str, by: Option<Adder<'_>>) -> Result<AccountAddition> {
        let new = NewRecord::checked(name, by)?;
        self.mutate(|st, now| Ok(add_account_in(st, now, evidence, new, None)))
    }

    /// Every record that is or was in the registry and is not a machine, with its kind. Also the records that were merged
    /// into another: changes about them may still wait for the synchronisation.
    pub fn other_kinds(&self) -> HashMap<String, RecordKind> {
        self.read(|st| {
            st.changes
                .iter()
                .filter_map(|c| match &c.kind {
                    ChangeKind::HostCreated { host, kind, .. } if !kind.is_host() => Some((host.clone(), *kind)),
                    _ => None,
                })
                .collect()
        })
    }

    // ---- scope and mark

    /// Places a cluster or an account in a system with a scope, in one step, so the system never has the whole record in
    /// between. False, with nothing changed, when it is in the system already (then [`Registry::extend_scope`]).
    pub fn place(&self, host: &str, system: &str, scope: &PlacementScope) -> Result<bool> {
        self.mutate(|st, now| place_in(st, now, host, system, scope))
    }

    /// The person sets the scope of a placement; an empty one is the whole record.
    pub fn set_scope(&self, host: &str, system: &str, scope: &PlacementScope) -> Result<()> {
        self.mutate(|st, now| {
            let i = divisible(st, host)?;
            placed(st, i, system)?;
            let scope = scope.checked_in(st.hosts[i].kind, st.hosts[i].provider)?;
            if st.hosts[i].scope(system) != scope {
                let says_so = scope.suggests_production();
                write_scope(st, i, system, scope, now);
                suggest(st, i, Some(system), says_so, now);
            }
            Ok(())
        })
    }

    /// Adds to the scope of a placement and takes nothing away: what an agent may do.
    pub fn extend_scope(&self, host: &str, system: &str, add: &PlacementScope) -> Result<ScopeChange> {
        self.mutate(|st, now| extend_scope_in(st, now, host, system, add))
    }

    /// The person marks the record (`system` `None`) or one placement as production, or removes the mark or the suggestion.
    /// Never called for an agent.
    pub fn set_production(&self, host: &str, system: Option<&str>, production: bool) -> Result<()> {
        self.mutate(|st, now| {
            let i = divisible(st, host)?;
            if let Some(s) = system {
                placed(st, i, s)?;
            }
            set_mark(st, i, system, production.then_some(ProductionMark::Confirmed), now);
            Ok(())
        })
    }
}
