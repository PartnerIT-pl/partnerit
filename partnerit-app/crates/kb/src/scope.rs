//! What a system sees of a record that it shares with other systems.
//!
//! A cluster or a cloud account is usually placed in several systems, each with its own part ([`PlacementScope`]). The
//! facts belong to the record and are stored once; everything that is about *one system* (its document, its digest, a
//! search in it) shows only the facts of the scope. Without this filter a reader of one system would learn the namespaces
//! of another.
//!
//! - `ns[<namespace>]...`: only a namespace of the scope;
//! - `region[<region>]...`: only a region of the scope, when the scope names regions. When it names tags,
//!   `region[<region>].resource[<name>]...` also needs all of them: they are in the list fact
//!   `region[<region>].resource[<name>].tags` (`key=value`, only the tags that some scope names), which the collector
//!   writes beside the resource. A resource without that fact is not shown, so a missing list hides too much, never too
//!   little. When it names resource groups (Azure), the resource must also be in one of them: its own fact holds the id,
//!   and an AKS cluster's `.group` fact names the group;
//! - `access.k8s[<id>].rights`: only the parts about namespaces of the scope and the whole cluster;
//! - an access entry whose route (`kubernetes`, `aws_ssm`, `gcp_iap`, `azure_bastion`) leads outside the scope: none of its
//!   facts, because an entry without its route would mislead ([`route_covered`]);
//! - every other fact is about the whole record and belongs to every system of it.
//!
//! The record's own document shows everything. A fact an agent recorded for a placement belongs to that system and is
//! not filtered.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use partnerit_systems::{PlacementScope, RecordKind};

use crate::access::{parse_access_key, AccessKey};
use crate::kb::{HostState, Inner};
use crate::model::{AgentFact, Catalog, Fact, Target, Value};

/// What an agent in a workspace may not see of the records in its catalogue. The catalogue itself holds only the systems
/// and records that it may see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    /// Records that are not wholly the agent's: also placed in a system it may not see, or only permitted for this
    /// conversation. Of a cluster or an account they show the whole record and the parts of the visible systems; and no
    /// note that names no system, because it may be about the other ones.
    pub partial: BTreeSet<String>,
    /// Those of them that the person only permitted: nothing of their systems, notes and issues is the agent's.
    pub granted: BTreeSet<String>,
    /// The groups of systems whose own notes the agent may see.
    pub areas: BTreeSet<String>,
}

/// A catalogue with the limits of the one who reads. `&Catalog` becomes one without limits: the person, and an agent without
/// a workspace.
#[derive(Debug, Clone, Copy)]
pub struct Sight<'a> {
    pub catalog: &'a Catalog,
    pub limits: Option<&'a Limits>,
}

impl<'a> From<&'a Catalog> for Sight<'a> {
    fn from(catalog: &'a Catalog) -> Self {
        Sight { catalog, limits: None }
    }
}

impl std::ops::Deref for Sight<'_> {
    type Target = Catalog;
    fn deref(&self) -> &Catalog {
        self.catalog
    }
}

impl Sight<'_> {
    pub(crate) fn shows(&self, host: &str) -> bool {
        self.limits.is_none() || self.catalog.host(host).is_some()
    }

    pub(crate) fn shows_system(&self, system: &str) -> bool {
        self.limits.is_none() || self.catalog.system(system).is_some()
    }

    pub(crate) fn shows_area(&self, area: &str) -> bool {
        self.limits.is_none_or(|l| l.areas.contains(area))
    }

    pub(crate) fn is_granted(&self, host: &str) -> bool {
        self.limits.is_some_and(|l| l.granted.contains(host))
    }

    pub(crate) fn shows_unplaced_notes(&self, host: &str) -> bool {
        self.limits.is_none_or(|l| self.catalog.host(host).is_some() && !l.partial.contains(host))
    }
}

/// `ns[<index>].<rest>` → (`ns`, index, rest); `None` outside the two families that a scope divides.
pub(crate) fn divided(key: &str) -> Option<(&'static str, &str, &str)> {
    ["ns", "region"].into_iter().find_map(|base| {
        let (index, rest) = key.strip_prefix(base)?.strip_prefix('[')?.split_once(']')?;
        Some((base, index, rest.strip_prefix('.').unwrap_or(rest)))
    })
}

/// The key prefix of a resource and whether the key is its list of tags.
fn resource(key: &str) -> Option<(&str, bool)> {
    let (base, _, rest) = divided(key)?;
    if base != "region" {
        return None;
    }
    let end = rest.strip_prefix("resource[")?.find(']')?;
    let field = &rest["resource[".len() + end + 1..];
    Some((&key[..key.len() - field.len()], field == ".tags"))
}

/// The Azure resource group of the resource `prefix` (`region[<location>].resource[<name>]`): from the id the resource's own
/// fact holds, or, for an AKS cluster, from its `.group` fact.
fn resource_group_of<'a>(prefix: &str, value_of: &dyn Fn(&str) -> Option<&'a Value>) -> Option<String> {
    if let Some(Value::Text(id)) = value_of(prefix) {
        if let Some(g) = crate::collect::azure::group_of_fact(id) {
            return Some(g);
        }
    }
    match value_of(&format!("{prefix}.group")) {
        Some(Value::Text(g)) => Some(g.clone()),
        _ => None,
    }
}

/// Whether a fact of the record belongs to the scope; `tags_of` gives the value of another key of the record.
pub fn covers<'a>(scope: &PlacementScope, key: &str, value_of: &dyn Fn(&str) -> Option<&'a Value>) -> bool {
    if scope.is_empty() {
        return true;
    }
    match divided(key) {
        None => !key.starts_with("ns[") && !key.starts_with("region["),
        Some(("ns", n, _)) => scope.namespaces.iter().any(|s| s == n),
        Some((_, r, _)) => {
            if !scope.regions.is_empty() && !scope.regions.iter().any(|s| s == r) {
                return false;
            }
            let Some((prefix, _)) = resource(key) else { return true };
            // Resource groups are alternatives, tags are all needed. A resource whose group is not known is not shown.
            if !scope.resource_groups.is_empty() && !resource_group_of(prefix, value_of).is_some_and(|g| scope.resource_groups.iter().any(|s| partnerit_systems::same_azure_group(s, &g))) {
                return false;
            }
            if scope.tags.is_empty() {
                return true;
            }
            match value_of(&format!("{prefix}.tags")) {
                Some(Value::List(has)) => scope.tags.iter().all(|(k, v)| has.iter().any(|h| *h == format!("{k}={v}"))),
                _ => false,
            }
        }
    }
}

/// The fields of an access entry that say what its route leads to.
const ROUTE_FIELDS: [&str; 4] = ["kubernetes", "aws_ssm", "gcp_iap", "azure_bastion"];

/// Whether the target of a route belongs to the scope; `facts` are the collected facts of the record. What cannot be told does
/// not belong: a missing fact hides too much, never too little.
/// - `kubernetes` (`<namespace>/service|pod/<name>:<port>`): the namespace;
/// - `gcp_iap` (`<zone>/<instance>:<port>`): the region of the zone, and the labels of the instance when the scope names tags;
/// - `aws_ssm` (`<instance>[/<host>]:<port>`): the text names no region, so the instance must be among the resources of the
///   account that the scope covers. With a scope of regions alone an instance without tags is not among them;
/// - `azure_bastion` (`<group>/<bastion>/<VM group>/<VM>:<port>`): the VM's resource group, and its location and tags when the
///   scope names them. The bastion may stand in a group of its own: it is the way, not what is reached.
fn route_covered<'a>(scope: &PlacementScope, field: &str, route: &str, facts: &'a BTreeMap<String, Fact>) -> bool {
    if scope.is_empty() {
        return true;
    }
    let value_of: &dyn Fn(&str) -> Option<&'a Value> = &|k| facts.get(k).map(|f| &f.value);
    let path: Vec<&str> = route.rsplit_once(':').map_or(route, |(path, _)| path).split('/').collect();
    let named = |name: String| {
        let end = format!(".resource[{name}]").to_ascii_lowercase();
        facts.keys().filter(move |k| k.to_ascii_lowercase().ends_with(&end))
    };
    match (field, path.as_slice()) {
        ("kubernetes", [namespace, ..]) => scope.namespaces.iter().any(|s| s == namespace),
        ("gcp_iap", [zone, instance]) => zone.rsplit_once('-').is_some_and(|(region, _)| covers(scope, &format!("region[{region}].resource[compute:instances/{zone}/{instance}]"), value_of)),
        ("aws_ssm", [instance, ..]) => named(format!("ec2:instance/{instance}")).chain(named(format!("ssm:managed-instance/{instance}"))).any(|k| covers(scope, k, value_of)),
        ("azure_bastion", [_, _, group, vm]) => {
            let same = |other: &str| partnerit_systems::same_azure_group(other, group);
            let known: Vec<&String> = named(format!("compute:virtualMachines/{vm}")).filter(|k| resource_group_of(k, value_of).is_some_and(|g| same(&g))).collect();
            if known.is_empty() {
                // A VM that no collection listed: its group is in the text, its location and tags are not known.
                scope.regions.is_empty() && scope.tags.is_empty() && scope.resource_groups.iter().any(|g| same(g))
            } else {
                known.iter().any(|k| covers(scope, k, value_of))
            }
        }
        _ => false,
    }
}

/// The access entries of `host` (protocol and id) with a route that leads outside every one of the scopes. A route recorded
/// for one placement is not looked at, as no fact of a placement is filtered.
fn entries_outside(inner: &Inner, host: &str, scopes: &[PlacementScope]) -> BTreeSet<(String, String)> {
    let none = BTreeMap::new();
    let collected = inner.hosts.get(host).map_or(&none, |h| &h.current);
    let recorded = inner.agent_facts_of(host, &[]);
    collected
        .iter()
        .map(|(k, f)| (k, &f.value))
        .chain(recorded.iter().map(|f| (&f.key, &f.value)))
        .filter_map(|(key, value)| match (parse_access_key(key), value) {
            (Ok(Some(AccessKey { protocol, id, field })), Value::Text(route)) if ROUTE_FIELDS.contains(&field.as_str()) && !scopes.iter().any(|s| route_covered(s, &field, route, collected)) => Some((protocol, id)),
            _ => None,
        })
        .collect()
}

/// Whether the key is a fact of one of `entries`.
fn of_entry(entries: &BTreeSet<(String, String)>, key: &str) -> bool {
    !entries.is_empty() && parse_access_key(key).ok().flatten().is_some_and(|k| entries.contains(&(k.protocol, k.id)))
}

/// The rights of a binding (`shop: edit; mail: view; cluster: none`) without the namespaces outside the scope.
pub fn rights_in_scope(rights: &str, scope: &PlacementScope) -> String {
    rights_in_scopes(rights, std::slice::from_ref(scope))
}

/// [`rights_in_scope`] for several scopes: what any of them has. Without a scope only the rights on the whole cluster.
pub fn rights_in_scopes(rights: &str, scopes: &[PlacementScope]) -> String {
    if scopes.iter().any(PlacementScope::is_empty) {
        return rights.to_string();
    }
    rights
        .split(';')
        .map(str::trim)
        .filter(|p| p.split_once(':').is_none_or(|(n, _)| n == "cluster" || scopes.iter().any(|scope| scope.namespaces.iter().any(|s| s == n))))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The scopes that limit what `target` shows of `host`, a fact of any of them being shown: the placement's for a system;
/// none (`None`) for the record's own document, except for a reader who may see only some of the record's systems.
fn limit(catalog: Sight<'_>, target: &Target, host: &str) -> Option<Vec<PlacementScope>> {
    let scopes = match target {
        Target::System(s) => vec![catalog.host(host).and_then(|h| h.scopes.get(s)).cloned().unwrap_or_default()],
        _ if catalog.limits.is_some_and(|l| l.partial.contains(host)) => catalog.host(host).map(|h| h.systems.iter().map(|s| h.scopes.get(s).cloned().unwrap_or_default()).collect()).unwrap_or_default(),
        _ => return None,
    };
    (!scopes.iter().any(PlacementScope::is_empty)).then_some(scopes)
}

/// Whether a fact says which account a cluster belongs to, and that account is none the reader may see.
fn names_hidden_account(catalog: Sight<'_>, key: &str, account: Option<&Value>) -> bool {
    catalog.limits.is_some() && key.starts_with("k8s.cloud.") && !matches!(account, Some(Value::Text(id)) if catalog.host(id).is_some())
}

/// The collected facts and the runs of `host` as `target` shows them.
pub(crate) fn state_in<'a>(inner: &'a Inner, catalog: Sight<'_>, target: &Target, host: &str) -> Cow<'a, HostState> {
    let Some(all) = inner.hosts.get(host).filter(|_| catalog.shows(host)) else { return Cow::Owned(HostState::default()) };
    let scopes = limit(catalog, target, host);
    if scopes.is_none() && catalog.limits.is_none() {
        return Cow::Borrowed(all);
    }
    let value_of = |k: &str| all.current.get(k).map(|f| &f.value);
    let outside = scopes.as_ref().map(|scopes| entries_outside(inner, host, scopes)).unwrap_or_default();
    let mut out = HostState { runs: all.runs.clone(), ..HostState::default() };
    for (k, f) in &all.current {
        if names_hidden_account(catalog, k, value_of("k8s.cloud.record")) || of_entry(&outside, k) {
            continue;
        }
        match &scopes {
            None => {
                out.current.insert(k.clone(), f.clone());
            }
            Some(scopes) if covered(scopes, k, &value_of) => {
                out.current.insert(k.clone(), within(f, scopes, catalog.limits.is_some()));
            }
            Some(_) => {}
        }
    }
    Cow::Owned(out)
}

/// Whether the record's own document would show a fact with this key to the reader.
pub(crate) fn shows_key(inner: &Inner, catalog: Sight<'_>, host: &str, key: &str) -> bool {
    let collected = inner.hosts.get(host);
    let value_of = |k: &str| collected.and_then(|h| h.current.get(k)).map(|f| &f.value);
    catalog.shows(host)
        && !names_hidden_account(catalog, key, value_of("k8s.cloud.record"))
        && limit(catalog, &Target::Host(host.to_string()), host).is_none_or(|scopes| covered(&scopes, key, &value_of) && !of_entry(&entries_outside(inner, host, &scopes), key))
}

/// Whether a fact belongs to one of the scopes; one about the whole record always does.
fn covered<'a>(scopes: &[PlacementScope], key: &str, value_of: &dyn Fn(&str) -> Option<&'a Value>) -> bool {
    divided(key).is_none() && !key.starts_with("ns[") && !key.starts_with("region[") || scopes.iter().any(|s| covers(s, key, value_of))
}

/// The fact with a value about several namespaces, or (for a reader with limits) the tags of several systems, reduced to the
/// scopes.
fn within(f: &Fact, scopes: &[PlacementScope], limited: bool) -> Fact {
    let mut f = f.clone();
    if let (Value::Text(t), Ok(Some(k))) = (&f.value, parse_access_key(&f.key)) {
        if k.protocol == "k8s" && k.field == "rights" {
            f.value = Value::Text(rights_in_scopes(t, scopes));
        }
    }
    if let (true, Some((_, true)), Value::List(tags)) = (limited, resource(&f.key), &mut f.value) {
        tags.retain(|t| scopes.iter().any(|s| s.tags.iter().any(|(k, v)| *t == format!("{k}={v}"))));
    }
    f
}

/// The agents' and the person's facts of `host` that `target` shows; `systems` as for [`Inner::agent_facts_of`].
pub(crate) fn agent_facts_in<'a>(inner: &'a Inner, catalog: Sight<'_>, target: &Target, host: &str, systems: &[String]) -> Vec<&'a AgentFact> {
    let mut facts = inner.agent_facts_of(host, systems);
    if !catalog.shows(host) {
        facts.clear();
    }
    let collected = inner.hosts.get(host);
    let account = collected.and_then(|h| h.current.get("k8s.cloud.record")).map(|f| &f.value);
    facts.retain(|f| !names_hidden_account(catalog, &f.key, account));
    if let Some(scopes) = limit(catalog, target, host) {
        let outside = entries_outside(inner, host, &scopes);
        facts.retain(|f| !of_entry(&outside, &f.key));
        facts.retain(|f| f.system_id.is_some() || covered(&scopes, &f.key, &|k| collected.and_then(|h| h.current.get(k)).map(|f| &f.value)));
    }
    facts
}

/// The systems of `host` that a fact of the record belongs to, in placement order.
pub(crate) fn systems_with(inner: &Inner, catalog: Sight<'_>, host: &str, key: &str) -> Vec<String> {
    let Some(h) = catalog.host(host) else { return Vec::new() };
    let collected = inner.hosts.get(host);
    let value_of = |k: &str| collected.and_then(|h| h.current.get(k)).map(|f| &f.value);
    h.systems.iter().filter(|s| h.scopes.get(*s).is_none_or(|scope| covers(scope, key, &value_of))).cloned().collect()
}

/// Whether a record of `kind` can have a fact with this key; the reason when it cannot. The knowledge base does not know
/// the kinds of its records, so the caller that names a record (a tool, a window command) asks. Only the keys that
/// would be read as something else are refused: what an agent writes freely about a record stays free.
pub fn key_fits_kind(key: &str, kind: RecordKind) -> std::result::Result<(), &'static str> {
    let key = key.trim();
    let access = key.strip_prefix(crate::access::ACCESS_PREFIX).map(|r| r.split('[').next().unwrap_or(""));
    let begins = |list: &[&str]| list.iter().any(|p| key.starts_with(p));
    match kind {
        RecordKind::Host if matches!(access, Some("k8s" | "cloud")) => Err("a context of a cluster or a cloud account is not a way into a host"),
        RecordKind::Host if begins(&["ns[", "region["]) => Err("namespaces belong to a cluster and regions to a cloud account, not to a host"),
        RecordKind::Cluster if access.is_some_and(|p| p != "k8s") => Err("a cluster is reached through a context (access.k8s), not by SSH, RDP, VNC or a web page"),
        RecordKind::Cluster if begins(&["cloud.", "region["]) => Err("accounts and regions belong to a cloud account, not to a cluster"),
        RecordKind::CloudAccount if access.is_some_and(|p| p != "cloud") => Err("a cloud account is reached through a profile (access.cloud), not by SSH, RDP, VNC or a web page"),
        RecordKind::CloudAccount if begins(&["k8s.", "ns["]) => Err("namespaces and versions of Kubernetes belong to a cluster, not to a cloud account"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_keep_the_scope_and_the_whole_cluster() {
        let scope = PlacementScope::namespaces(["shop"]);
        assert_eq!(rights_in_scope("shop: edit; mail: view; cluster: none", &scope), "shop: edit; cluster: none");
        assert_eq!(rights_in_scope("cluster-admin", &scope), "cluster-admin");
        assert_eq!(rights_in_scope("shop: edit; mail: view", &PlacementScope::default()), "shop: edit; mail: view");
    }

    #[test]
    fn keys_that_belong_to_another_kind_are_refused() {
        use RecordKind::*;
        for (key, kind, ok) in [
            ("access.ssh[22].port", Host, true),
            ("access.k8s[a].context", Host, false),
            ("ns[shop].purpose", Host, false),
            ("access.ssh[22].port", Cluster, false),
            ("access.k8s[a].context", Cluster, true),
            ("ns[shop].purpose", Cluster, true),
            ("service[web]", Cluster, true),
            ("region[eu-west-1].purpose", Cluster, false),
            ("access.web[https-443].url", CloudAccount, false),
            ("access.cloud[a].profile", CloudAccount, true),
            ("ns[shop].purpose", CloudAccount, false),
        ] {
            assert_eq!(key_fits_kind(key, kind).is_ok(), ok, "{key} on a {}", kind.label());
        }
    }
}
