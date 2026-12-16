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
//!   little;
//! - `access.k8s[<id>].rights`: only the parts about namespaces of the scope and the whole cluster;
//! - every other fact is about the whole record and belongs to every system of it.
//!
//! The record's own document shows everything. A fact an agent recorded for a placement belongs to that system and is
//! not filtered.

use std::borrow::Cow;

use partnerit_systems::{PlacementScope, RecordKind};

use crate::access::parse_access_key;
use crate::kb::{HostState, Inner};
use crate::model::{AgentFact, Catalog, Fact, Target, Value};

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

/// Whether a fact of the record belongs to the scope; `tags_of` gives the value of another key of the record.
pub(crate) fn covers<'a>(scope: &PlacementScope, key: &str, value_of: &dyn Fn(&str) -> Option<&'a Value>) -> bool {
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
            match resource(key) {
                Some((prefix, _)) if !scope.tags.is_empty() => match value_of(&format!("{prefix}.tags")) {
                    Some(Value::List(has)) => scope.tags.iter().all(|(k, v)| has.iter().any(|h| *h == format!("{k}={v}"))),
                    _ => false,
                },
                _ => true,
            }
        }
    }
}

/// The rights of a binding (`shop: edit; mail: view; cluster: none`) without the namespaces outside the scope.
pub fn rights_in_scope(rights: &str, scope: &PlacementScope) -> String {
    if scope.is_empty() {
        return rights.to_string();
    }
    rights
        .split(';')
        .map(str::trim)
        .filter(|p| p.split_once(':').is_none_or(|(n, _)| n == "cluster" || scope.namespaces.iter().any(|s| s == n)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The scope that limits what `target` shows of `host`: the placement's for a system, none for the record's own document.
fn limit(catalog: &Catalog, target: &Target, host: &str) -> Option<PlacementScope> {
    let Target::System(s) = target else { return None };
    catalog.host(host).and_then(|h| h.scopes.get(s)).filter(|s| !s.is_empty()).cloned()
}

/// The collected facts and the runs of `host` as `target` shows them.
pub(crate) fn state_in<'a>(inner: &'a Inner, catalog: &Catalog, target: &Target, host: &str) -> Cow<'a, HostState> {
    let Some(all) = inner.hosts.get(host) else { return Cow::Owned(HostState::default()) };
    let Some(scope) = limit(catalog, target, host) else { return Cow::Borrowed(all) };
    let value_of = |k: &str| all.current.get(k).map(|f| &f.value);
    let mut out = HostState { runs: all.runs.clone(), ..HostState::default() };
    for (k, f) in &all.current {
        if covers(&scope, k, &value_of) {
            out.current.insert(k.clone(), within(f, &scope));
        }
    }
    Cow::Owned(out)
}

/// The fact with a value about several namespaces reduced to the scope.
fn within(f: &Fact, scope: &PlacementScope) -> Fact {
    let mut f = f.clone();
    if let (Value::Text(t), Ok(Some(k))) = (&f.value, parse_access_key(&f.key)) {
        if k.protocol == "k8s" && k.field == "rights" {
            f.value = Value::Text(rights_in_scope(t, scope));
        }
    }
    f
}

/// The agents' and the person's facts of `host` that `target` shows; `systems` as for [`Inner::agent_facts_of`].
pub(crate) fn agent_facts_in<'a>(inner: &'a Inner, catalog: &Catalog, target: &Target, host: &str, systems: &[String]) -> Vec<&'a AgentFact> {
    let mut facts = inner.agent_facts_of(host, systems);
    if let Some(scope) = limit(catalog, target, host) {
        let collected = inner.hosts.get(host);
        facts.retain(|f| f.system_id.is_some() || covers(&scope, &f.key, &|k| collected.and_then(|h| h.current.get(k)).map(|f| &f.value)));
    }
    facts
}

/// The systems of `host` that a fact of the record belongs to, in placement order.
pub(crate) fn systems_with(inner: &Inner, catalog: &Catalog, host: &str, key: &str) -> Vec<String> {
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
