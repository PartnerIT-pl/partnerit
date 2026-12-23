//! What is read of an Azure subscription, as data (job-n7uc): the exact arguments of every `az` command, the parsers from
//! its output to facts, and the reader of the subscriptions in the Azure CLI's own profile file. The library runs nothing;
//! `partnerit-kb-tools` starts the commands on the core's own machine, without a shell. The counterpart of
//! [`super::aws`]: the same rules, the same shape of facts, so the filters of a system's scope and the pages that show an
//! account work for both.
//!
//! Rules of every command (`tests/azure.rs` checks them against the classifier of the approval gate):
//! - only operations that read, all of them free of charge (the subscription, the resource groups, the AKS clusters and
//!   the resources that carry given tags);
//! - `--subscription` is always the subscription's id, so the person's default subscription never decides, and
//!   `--output json --only-show-errors`, no prompt, so nothing waits for a person;
//! - only named fields are printed (`--query`): never a whole object of a service;
//! - never `az account get-access-token`, `az login`, `az account list --refresh` (it rewrites the profile file) or `az rest`.
//!
//! # What the files give
//!
//! [`parse_profile`] reads `azureProfile.json` of the Azure CLI (`~/.azure`, or `AZURE_CONFIG_DIR`) in the program, without
//! the `az` command and without contact with Azure. Of it only the keys of [`FIELDS`] are looked at: the id, the name, the
//! state, the tenant, the cloud and the default mark of each subscription, and the kind of the login (`user.type`, never
//! the name of the user). Every other key is dropped as it is read. The files that hold tokens (`msal_token_cache.*`,
//! `accessTokens.json`, `service_principal_entries.*`) are never opened.
//!
//! # What `az account show` does not prove
//!
//! `az account show` prints what the profile file says; it does not contact Azure, so it cannot tell whether the login
//! still works. The check of a subscription therefore asks Azure one thing more ([`Reach::probe`], `az group list` with
//! a projection that counts): an expired login or a refused token shows there.
//!
//! Every name in an output is outside input: a name is kept only when it has the form Azure gives it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::aws::{AccountCollector, RegionRead};
use super::{Out, ParseResult, SecretHit};
use crate::model::{Value, MAX_KEY_BYTES};

/// Set for every `az`: no colour, no telemetry, no extension installed on the fly, no new login experience, no warnings.
pub const AZURE_ENV: [(&str, &str); 5] = [
    ("AZURE_CORE_NO_COLOR", "true"),
    ("AZURE_CORE_COLLECT_TELEMETRY", "false"),
    ("AZURE_CORE_ONLY_SHOW_ERRORS", "true"),
    ("AZURE_EXTENSION_USE_DYNAMIC_INSTALL", "no"),
    ("AZURE_CORE_LOGIN_EXPERIENCE_V2", "off"),
];
/// Most subscriptions taken from the file.
pub const MAX_SUBSCRIPTIONS: usize = 2000;
/// Most AKS clusters kept of one subscription.
pub const MAX_AKS: usize = 50;
/// Most resource groups or resources kept of one request (the command asks for one more: that one is "incomplete").
pub const MAX_ITEMS: usize = 100;
pub const AZURE_CONFIG: &str = "azure.config";
pub const AZURE_IDENTITY: &str = "azure.identity";
pub const AZURE_GROUPS: &str = "azure.groups";
pub const AZURE_AKS: &str = "azure.aks";
pub const AZURE_RESOURCES: &str = "azure.resources";

const COLLECTORS: [AccountCollector; 5] = [
    AccountCollector {
        id: AZURE_CONFIG,
        purpose: "Names of the subscriptions and a few fields of each (id, tenant, state, cloud) in the Azure CLI's profile file; no credential and no contact with Azure",
        command: "reads ~/.azure/azureProfile.json (subscription id, name, state, tenant id, cloud, default mark, kind of login); no command",
        timeout_secs: 5,
        max_output_bytes: 1024 * 1024,
    },
    AccountCollector {
        id: AZURE_IDENTITY,
        purpose: "The subscription's id, its name and tenant as the profile says them, and that Azure answers for it",
        command: "az account show; az group list --query length(@) --subscription <subscription>",
        timeout_secs: 30,
        max_output_bytes: 8 * 1024,
    },
    AccountCollector {
        id: AZURE_GROUPS,
        purpose: "The resource groups of the subscription that belong to the systems: their names and locations",
        command: "az group list --query <names and locations> --subscription <subscription>",
        timeout_secs: 30,
        max_output_bytes: 32 * 1024,
    },
    AccountCollector {
        id: AZURE_AKS,
        purpose: "The AKS clusters of the subscription: version, resource group and API address, which link a cluster of the registry to its subscription",
        command: "az aks list --query <name, group, location, version, address> --subscription <subscription>",
        timeout_secs: 40,
        max_output_bytes: 32 * 1024,
    },
    AccountCollector {
        id: AZURE_RESOURCES,
        purpose: "Names of the resources that carry the tags of a system (or lie in its resource groups)",
        command: "az resource list --query <resources with the tags of the system> --subscription <subscription>",
        timeout_secs: 40,
        max_output_bytes: 64 * 1024,
    },
];

/// The collectors of an Azure subscription, in the order they run.
pub fn account_collectors() -> &'static [AccountCollector] {
    &COLLECTORS
}

pub fn account_collector(id: &str) -> Option<&'static AccountCollector> {
    COLLECTORS.iter().find(|c| c.id == id)
}

// ---- names

fn word(s: &str, also: &[u8], max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

/// The id of a subscription or a tenant: a UUID, in lower case.
pub fn uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5 && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// A location as Azure names it: `westeurope`, `uksouth`, `eastus2`.
pub fn location_name(s: &str) -> bool {
    s.len() >= 3 && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) && s.starts_with(|c: char| c.is_ascii_lowercase())
}

/// A tag key or value that can be written into a JMESPath string of `--query` without a quote, a space or a comma changing
/// its meaning.
pub fn filter_word(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:/+-@".contains(&b))
}

/// The name of a resource group: the rule of a system's scope, so that whatever can be placed can be collected. A name is one
/// argument of `az` and a quoted JMESPath string, and none of its characters is syntax there; a leading dash is kept from being
/// an option by [`Reach::resources`].
pub use partnerit_systems::azure_group_name as group_name;

/// The name of a resource group as it may stand in a Bastion tunnel's arguments and in a web entry's `azure_bastion`
/// (job-jh8v): ASCII letters, digits and `. _ - ( )`, at most 90, never beginning with a dash (an option) and never ending
/// in a period. Narrower than [`group_name`], which is what a group may be called: here Unicode letters are refused.
pub fn resource_group_name(s: &str) -> bool {
    (1..=90).contains(&s.len()) && !s.starts_with('-') && !s.ends_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-()".contains(&b))
}

/// The name of a Bastion host as Azure allows it: letters, digits, `_ . -`, at most 80, beginning with a letter or a digit
/// and ending with a letter, a digit or `_` (job-jh8v).
pub fn bastion_name(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// The name of a virtual machine: letters, digits, `. _ -`, at most 64 (Azure's limit for Linux; Windows allows 15),
/// beginning with a letter or a digit and not ending in a period or a dash (job-jh8v).
pub fn vm_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !s.ends_with(['.', '-'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The parts of a virtual machine's resource id
/// (`/subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Compute/virtualMachines/<name>`): the subscription in
/// lower case, the group and the name. The fixed words are matched without regard to case, as Azure does; `None` for
/// anything else (another kind of resource, a child resource, a name [`resource_group_name`] or [`vm_name`] refuses).
pub fn vm_resource_id(s: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = s.split('/').collect();
    let [empty, subs, sub, groups, group, providers, namespace, kind, name] = parts.as_slice() else { return None };
    let is = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let sub = sub.to_ascii_lowercase();
    (empty.is_empty() && is(subs, "subscriptions") && uuid(&sub) && is(groups, "resourceGroups") && resource_group_name(group) && is(providers, "providers") && is(namespace, "Microsoft.Compute") && is(kind, "virtualMachines") && vm_name(name))
        .then(|| (sub, group.to_string(), name.to_string()))
}

/// The resource id of a virtual machine, as [`vm_resource_id`] reads it.
pub fn vm_id_of(subscription: &str, group: &str, name: &str) -> String {
    format!("/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Compute/virtualMachines/{name}")
}

/// A name that is shown as a label (the name of a subscription): letters, digits, space and `. _ - ( )`, at most 64, and nothing that looks like a secret.
pub fn label_name(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-()".contains(&b)) && partnerit_secrets::scan(s).is_empty()
}

/// The cloud an Azure subscription is in, as the part of its fingerprint: `azure`, `azure-cn`, `azure-us-gov`.
pub fn partition_of(cloud: &str) -> &'static str {
    match cloud {
        "AzureChinaCloud" => "azure-cn",
        "AzureUSGovernment" => "azure-us-gov",
        _ => "azure",
    }
}

// ---- arguments

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The subscription of every command that contacts Azure.
#[derive(Debug, Clone, Copy)]
pub struct Reach<'a> {
    pub subscription: &'a str,
}

impl Reach<'_> {
    /// The command, then the options that every command has: the subscription by id (so the default one never decides), JSON,
    /// and no warning lines.
    fn run(&self, command: &[&str], rest: &[&str]) -> Vec<String> {
        let mut v = args(command);
        v.extend(args(rest));
        v.extend(args(&["--subscription", self.subscription, "--output", "json", "--only-show-errors"]));
        v
    }

    /// What the profile file says of the subscription. Does not contact Azure.
    pub fn account(&self) -> Vec<String> {
        self.run(&["account", "show"], &["--query", "{id: id, name: name, tenant: tenantId, state: state, cloud: environmentName, login: user.type}"])
    }

    /// The one command that asks Azure: how many resource groups the subscription has. An expired login or a refused
    /// token shows here; a login without a right to list them is `AuthorizationFailed`, which is no failed login.
    pub fn probe(&self) -> Vec<String> {
        self.run(&["group", "list"], &["--query", "length(@)"])
    }

    /// The resource groups, all of them or those of a scope: the name of one group and the tags of a system (each a JMESPath
    /// condition). `None` when a name cannot be written safely.
    pub fn groups(&self, group: Option<&str>, tags: &[(String, String)]) -> Option<Vec<String>> {
        let conditions = conditions(group.map(|g| ("name", g)), tags)?;
        Some(self.run(&["group", "list"], &["--query", &projected(&conditions, "{name: name, location: location}")]))
    }

    pub fn aks_clusters(&self) -> Vec<String> {
        self.run(&["aks", "list"], &["--query", "[0:51].{name: name, group: resourceGroup, location: location, version: kubernetesVersion, fqdn: fqdn, private: privateFqdn, created: systemData.createdAt}"])
    }

    /// The resources of the tags of one system (a resource has all of them) and, when given, of one resource group (a system that
    /// names several groups asks once for each). `None`
    /// when nothing narrows the request (without a filter the call lists every resource of the subscription) or a name
    /// cannot be written safely.
    pub fn resources(&self, group: Option<&str>, tags: &[(String, String)]) -> Option<Vec<String>> {
        if group.is_none() && tags.is_empty() {
            return None;
        }
        let conditions = conditions(None, tags)?;
        let in_group;
        let mut rest: Vec<&str> = Vec::new();
        if let Some(g) = group {
            if !group_name(g) {
                return None;
            }
            // One word: a name that begins with a dash would else be read as an option.
            in_group = format!("--resource-group={g}");
            if g.starts_with('-') { rest.push(&in_group) } else { rest.extend(["--resource-group", g]) }
        }
        let query = projected(&conditions, "{id: id, location: location}");
        rest.extend(["--query", &query]);
        Some(self.run(&["resource", "list"], &rest))
    }
}

/// `tags."k"=='v'` for each tag, and `name=='x'` for the given group.
fn conditions(group: Option<(&str, &str)>, tags: &[(String, String)]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    if let Some((field, g)) = group {
        if !group_name(g) {
            return None;
        }
        out.push(format!("{field}=='{g}'"));
    }
    for (k, v) in tags {
        if !filter_word(k) || !filter_word(v) {
            return None;
        }
        out.push(format!("tags.\"{k}\"=='{v}'"));
    }
    Some(out)
}

/// The most that is kept is one more than asked for, so that "more" can be seen.
fn projected(conditions: &[String], fields: &str) -> String {
    if conditions.is_empty() {
        format!("[0:{}].{fields}", MAX_ITEMS + 1)
    } else {
        format!("[?{}] | [0:{}].{fields}", conditions.join(" && "), MAX_ITEMS + 1)
    }
}

// ---- A0

/// How the CLI is logged in, by the profile file alone.
pub const LOGINS: [&str; 3] = ["user", "service_principal", "unknown"];

/// A subscription of the profile file, with the few fields that are kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureSubscription {
    /// The id (a UUID); the name that every command uses.
    pub id: String,
    /// The name people gave it, when it has a form that can be shown.
    pub label: Option<String>,
    pub tenant: Option<String>,
    pub default: bool,
    /// `Enabled`, `Disabled`, `Warned`, `PastDue`, `Expired`.
    pub state: Option<String>,
    /// The partition of its fingerprint (see [`partition_of`]).
    pub partition: &'static str,
    /// `user`, `service_principal` or `unknown`.
    pub login: &'static str,
}

impl AzureSubscription {
    /// Whether the file says that nothing can be done with it now. `Warned` and `PastDue` still work, and a file that does not
    /// say its state says nothing against it.
    pub fn disabled(&self) -> bool {
        self.state.as_deref().is_some_and(|s| ["Disabled", "Deleted", "Expired"].iter().any(|d| s.eq_ignore_ascii_case(d)))
    }
}

/// The keys of the profile file that are looked at.
pub const FIELDS: [&str; 7] = ["id", "name", "state", "tenantId", "isDefault", "environmentName", "user"];

/// The subscriptions of `azureProfile.json`, and how many were left out because their id has no usable form. A leading
/// byte order mark is skipped (the CLI writes one). Only the keys of [`FIELDS`] are read; a value that does not have the form
/// of its field is dropped. `None` when the text is no such file.
pub fn parse_profile(text: &str) -> Option<(Vec<AzureSubscription>, usize)> {
    let v: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let list = v.get("subscriptions")?.as_array()?;
    let mut left_out = 0;
    let mut out: Vec<AzureSubscription> = Vec::new();
    for s in list {
        let Some(id) = s["id"].as_str().map(str::to_ascii_lowercase).filter(|i| uuid(i)) else {
            left_out += 1;
            continue;
        };
        if out.iter().any(|o| o.id == id) {
            continue;
        }
        let login = match s["user"]["type"].as_str() {
            Some("user") => "user",
            Some("servicePrincipal") => "service_principal",
            _ => "unknown",
        };
        out.push(AzureSubscription {
            id,
            label: s["name"].as_str().filter(|n| label_name(n)).map(|n| n.trim().to_string()),
            tenant: s["tenantId"].as_str().map(str::to_ascii_lowercase).filter(|t| uuid(t)),
            default: s["isDefault"].as_bool().unwrap_or(false),
            state: s["state"].as_str().filter(|t| word(t, b"", 20)).map(str::to_string),
            partition: partition_of(s["environmentName"].as_str().unwrap_or("")),
            login,
        });
    }
    out.sort_by_key(|s| (!s.default, s.state.as_deref() != Some("Enabled")));
    // Over the limit, the default one stays and the enabled ones come before the others.
    out.truncate(MAX_SUBSCRIPTIONS);
    Some((out, left_out))
}

// ---- A1

/// Who the CLI says the subscription is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subscription: String,
    pub tenant: String,
    pub partition: &'static str,
    pub label: Option<String>,
    pub state: Option<String>,
    /// `user`, `service_principal` or `unknown`. Never the name of the user.
    pub login: &'static str,
}

/// The output of [`Reach::account`] for the subscription `expected`: `None` when it is another one, or no such output.
pub fn parse_identity(output: &str, expected: &str) -> Option<Identity> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let subscription = v["id"].as_str().map(str::to_ascii_lowercase).filter(|i| uuid(i) && i == expected)?;
    let tenant = v["tenant"].as_str().map(str::to_ascii_lowercase).filter(|t| uuid(t))?;
    Some(Identity {
        subscription,
        tenant,
        partition: partition_of(v["cloud"].as_str().unwrap_or("")),
        label: v["name"].as_str().filter(|n| label_name(n)).map(|n| n.trim().to_string()),
        state: v["state"].as_str().filter(|t| word(t, b"", 20)).map(str::to_string),
        login: match v["login"].as_str() {
            Some("user") => "user",
            Some("servicePrincipal") => "service_principal",
            _ => "unknown",
        },
    })
}

/// How many resource groups the subscription has, from the output of [`Reach::probe`]; `None` when it is no number.
pub fn parse_count(output: &str) -> Option<u64> {
    output.trim().parse().ok()
}

/// The facts of a subscription: `cloud.account` (its id), `cloud.partition`, `cloud.tenant` and `cloud.alias` (its name).
pub fn identity_facts(identity: &Identity) -> ParseResult {
    let mut out = Out::default();
    out.read("cloud.account", Value::text(&identity.subscription));
    out.read("cloud.partition", Value::text(identity.partition));
    out.read("cloud.tenant", Value::text(&identity.tenant));
    if let Some(a) = &identity.label {
        out.read("cloud.alias", Value::text(a));
    }
    finish(AZURE_IDENTITY, out, Vec::new())
}

// ---- A2

/// An AKS cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AksCluster {
    pub name: String,
    pub group: String,
    pub location: String,
    pub version: Option<String>,
    /// The public address of the API server in the form of the registry (`host:port`).
    pub endpoint: Option<String>,
    /// The private address, for a cluster whose API server has none public.
    pub private_endpoint: Option<String>,
    /// The day it was created.
    pub created: Option<String>,
}

impl AksCluster {
    /// The addresses the kubeconfig of this cluster can have.
    pub fn addresses(&self) -> impl Iterator<Item = &str> {
        self.endpoint.iter().chain(&self.private_endpoint).map(String::as_str)
    }
}

/// The clusters of the output of [`Reach::aks_clusters`], and whether there were more than were asked for. `None` when it is
/// no such output. A cluster whose name has another form is left out.
pub fn parse_aks(output: &str) -> Option<(Vec<AksCluster>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let list = v.as_array()?;
    let address = |e: &serde_json::Value| e.as_str().filter(|e| !e.is_empty()).and_then(|e| partnerit_systems::cluster_address(e).ok()).filter(|e| e.len() <= 200);
    let clusters: Vec<AksCluster> = list
        .iter()
        .take(MAX_AKS)
        .filter_map(|c| {
            let name = c["name"].as_str().filter(|n| word(n, b"_-", 63))?;
            let group = c["group"].as_str().filter(|g| group_name(g))?;
            let location = c["location"].as_str().filter(|l| location_name(l))?;
            Some(AksCluster {
                name: name.to_string(),
                group: group.to_string(),
                location: location.to_string(),
                version: c["version"].as_str().filter(|s| word(s, b".", 20)).map(str::to_string),
                endpoint: address(&c["fqdn"]),
                private_endpoint: address(&c["private"]),
                created: c["created"].as_str().map(|c| c.chars().take(10).collect::<String>()).filter(|c| c.len() == 10 && c.bytes().all(|b| b.is_ascii_digit() || b == b'-')),
            })
        })
        .collect();
    Some((clusters, list.len() > MAX_AKS))
}

/// `region[<location>].resource[aks:cluster/<name>].group|version|endpoint|created`, in the family that the tags of a scope
/// divide: a system that names tags sees a cluster only when a read of its resources found it with them.
pub fn aks_facts(clusters: &[AksCluster], complete: bool) -> ParseResult {
    let mut out = Out::default();
    for c in clusters {
        let base = format!("region[{}].resource[aks:cluster/{}]", c.location, c.name);
        if base.len() + ".endpoint".len() > MAX_KEY_BYTES {
            out.unparsed("aks", "a name is too long; it was left out");
            continue;
        }
        out.read(format!("{base}.group"), Value::text(&c.group));
        let endpoint = c.endpoint.clone().or_else(|| c.private_endpoint.clone());
        for (field, v) in [("version", &c.version), ("endpoint", &endpoint), ("created", &c.created)] {
            if let Some(v) = v {
                out.read(format!("{base}.{field}"), Value::text(v));
            }
        }
    }
    if !complete {
        out.incomplete("not every cluster was read");
    }
    finish(AZURE_AKS, out, Vec::new())
}

/// What a cluster of the registry learns when a subscription lists an AKS cluster at its address: which subscription, and the
/// name and location in it (`k8s.cloud.account`, `.record`, `.cluster`, `.region`, and `.service` = `aks`).
pub fn aks_link_facts(subscription: &str, record: &str, location: &str, cluster: &str) -> ParseResult {
    let mut out = Out::default();
    out.read("k8s.cloud.account", Value::text(subscription));
    out.read("k8s.cloud.record", Value::text(record));
    out.read("k8s.cloud.cluster", Value::text(cluster));
    out.read("k8s.cloud.region", Value::text(location));
    out.read("k8s.cloud.service", Value::text("aks"));
    finish(AZURE_AKS, out, Vec::new())
}

// ---- A3

/// One resource or resource group of an output: its id and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub location: String,
}

/// The items of the output of [`Reach::resources`] or [`Reach::groups`], and whether there were more than were asked for.
/// `None` when it is no such output. For a group, the output has `name` instead of `id`; `subscription` makes its id.
pub fn parse_items(output: &str, subscription: &str) -> Option<(Vec<Item>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let list = v.as_array()?;
    let items = list
        .iter()
        .take(MAX_ITEMS)
        .filter_map(|i| {
            let id = match (i["id"].as_str(), i["name"].as_str()) {
                (Some(id), _) => id.to_string(),
                (None, Some(name)) if group_name(name) => format!("/subscriptions/{subscription}/resourceGroups/{name}"),
                _ => return None,
            };
            let location = i["location"].as_str().filter(|l| location_name(l)).unwrap_or("global").to_string();
            Some(Item { id, location })
        })
        .collect();
    Some((items, list.len() > MAX_ITEMS))
}

/// `(resource group, what follows the provider)` of an id without its subscription; `None` for what is no such id.
fn split_id(id: &str) -> Option<(String, Option<String>)> {
    let rest = id.strip_prefix("/subscriptions/")?.split_once('/')?.1;
    let (kind, rest) = rest.split_once('/')?;
    if !kind.eq_ignore_ascii_case("resourceGroups") {
        return None;
    }
    let (group, after) = match rest.split_once('/') {
        Some((g, a)) => (g, Some(a)),
        None => (rest, None),
    };
    if !group_name(group) {
        return None;
    }
    let provider = after.and_then(|a| a.strip_prefix("providers/").or_else(|| a.strip_prefix("Providers/")));
    Some((group.to_string(), provider.map(str::to_string)))
}

/// The id without the subscription: `/resourceGroups/rg-shop/providers/Microsoft.Sql/servers/db1`.
pub fn without_subscription(id: &str) -> Option<String> {
    let (group, _) = split_id(id)?;
    let rest = id.strip_prefix("/subscriptions/")?.split_once('/')?.1;
    // The group has its own rule ([`group_name`], checked by `split_id`): letters of any script.
    let (kind, after) = rest.split_once('/')?;
    let after = after.strip_prefix(group.as_str())?;
    (after.is_empty() || word(after, b"._:/@+=,()-", 300)).then(|| format!("/{kind}/{group}{after}"))
}

/// The name of a resource in a key: `compute:virtualMachines/web-01` for a machine, `aks:cluster/prod-aks` for an AKS
/// cluster, `group:rg-shop` for a resource group, `sql:servers/db1/databases/main`. The provider's `Microsoft.` is left
/// out; the case of the type is kept.
pub fn resource_name(id: &str) -> Option<String> {
    let (group, provider) = split_id(id)?;
    let Some(provider) = provider else { return Some(format!("group:{group}")) };
    let (namespace, rest) = provider.split_once('/')?;
    let short = namespace.strip_prefix("Microsoft.").or_else(|| namespace.strip_prefix("microsoft.")).unwrap_or(namespace).to_ascii_lowercase();
    if rest.is_empty() || !word(&short, b".-", 40) || !word(rest, b"._-/", 200) {
        return None;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 2 && short == "containerservice" && parts[0].eq_ignore_ascii_case("managedClusters") {
        return Some(format!("aks:cluster/{}", parts[1]));
    }
    Some(format!("{short}:{rest}"))
}

/// The resource group of an id.
pub fn group_of(id: &str) -> Option<String> {
    split_id(id).map(|(g, _)| g)
}

/// The resource group of a stored resource fact (`/resourceGroups/rg-shop/providers/...`, the id without its subscription).
pub fn group_of_fact(short: &str) -> Option<String> {
    group_of(&format!("/subscriptions/x{short}"))
}

/// `region[<location>].resource[<name>]` (the id without the subscription) and its `.tags`, for each location that was read.
/// Values of tags other than those that were asked for are never read. The reads are [`RegionRead`]s with the locations in
/// place of regions and ids of resources in place of ARNs.
pub fn resource_facts(reads: &[RegionRead], secrets: Vec<SecretHit>) -> ParseResult {
    let mut out = Out::default();
    for r in reads {
        let mut kept = 0;
        for (id, tags) in &r.resources {
            let (Some(short), Some(name)) = (without_subscription(id), resource_name(id)) else {
                out.unparsed("resource", "an id has a form that is not expected; it was left out");
                continue;
            };
            let key = format!("region[{}].resource[{name}]", r.region);
            if key.len() + ".tags".len() > MAX_KEY_BYTES || name.contains(']') {
                out.unparsed("resource", "a name is too long; it was left out");
                continue;
            }
            if kept >= MAX_ITEMS {
                out.incomplete(format!("only {MAX_ITEMS} resources of a location are kept"));
                break;
            }
            kept += 1;
            out.read(key.clone(), Value::text(short));
            out.read(format!("{key}.tags"), Value::List(tags.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect()));
        }
        if !r.complete {
            out.incomplete(format!("the resources of {} were not read completely", r.region));
        }
    }
    finish(AZURE_RESOURCES, out, secrets)
}

/// The resource groups as facts: `region[<location>].resource[group:<name>]` and its `.tags` (the tags of the scope that found
/// it, when it was asked with some). The same shape as a resource, so the filter of a scope treats a group as one.
pub fn group_facts(reads: &[RegionRead]) -> ParseResult {
    let mut out = Out::default();
    for r in reads {
        let mut kept = 0;
        for (id, tags) in &r.resources {
            let Some(name) = group_of(id).filter(|_| split_id(id).is_some_and(|(_, p)| p.is_none())) else {
                out.unparsed("group", "an id has a form that is not expected; it was left out");
                continue;
            };
            let key = format!("region[{}].resource[group:{name}]", r.region);
            if key.len() + ".tags".len() > MAX_KEY_BYTES {
                out.unparsed("group", "a name is too long; it was left out");
                continue;
            }
            if kept >= MAX_ITEMS {
                out.incomplete(format!("only {MAX_ITEMS} resource groups of a location are kept"));
                break;
            }
            kept += 1;
            out.read(key.clone(), Value::text(format!("/resourceGroups/{name}")));
            if !tags.is_empty() {
                out.read(format!("{key}.tags"), Value::List(tags.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect()));
            }
        }
        if !r.complete {
            out.incomplete(format!("the resource groups of {} were not read completely", r.region));
        }
    }
    finish(AZURE_GROUPS, out, Vec::new())
}

/// Adds the items of one command to the reads of their locations; each has the tags of the filter it was found with.
pub fn add_items(reads: &mut BTreeMap<String, RegionRead>, items: &[Item], tags: &[(String, String)], complete: bool) {
    for i in items {
        let r = reads.entry(i.location.clone()).or_insert_with(|| RegionRead { region: i.location.clone(), complete: true, resources: BTreeMap::new() });
        r.add(std::slice::from_ref(&i.id), tags);
        r.complete &= complete;
    }
}

fn finish(id: &str, out: Out, secrets: Vec<SecretHit>) -> ParseResult {
    ParseResult { collector: id.to_string(), complete: out.incomplete.is_none(), facts: out.facts, unparsed: out.unparsed, secrets }
}
