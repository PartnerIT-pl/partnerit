//! What is read of a Google Cloud project, as data (job-ip5j): the exact arguments of every `gcloud` command, the parsers from
//! its output to facts, and the reader of the configurations of the Google Cloud CLI. The library runs nothing;
//! `partnerit-kb-tools` starts the commands on the core's own machine, without a shell. The counterpart of [`super::aws`] and
//! [`super::azure`]: the same rules, the same shape of facts, so the filters of a system's scope and the pages that show an
//! account work for all three.
//!
//! Rules of every command (`tests/gcp.rs` checks them against the classifier of the approval gate):
//! - only operations that read (`describe` and `list`), all of them free of charge (the project, the GKE clusters and the
//!   Compute Engine instances that carry given labels);
//! - the project is always named (`--project <id>`, for `describe` the argument), so the default project of the active
//!   configuration never decides, and `--quiet`, no prompt, so nothing waits for a person;
//! - only named fields are printed (`--format=json(<fields>)`): never a whole object of a service. A whole cluster object
//!   holds the credentials of the legacy basic authentication and the certificate of the cluster;
//! - never `gcloud auth ...` (login, tokens, print-access-token), `--impersonate-service-account`, `config set` or
//!   `components`.
//!
//! # What the files give
//!
//! [`parse_configuration`] reads one file of `<config dir>/configurations/` (`config_<name>`, an INI file) in the program,
//! without the `gcloud` command and without contact with Google. Of it only the four keys of [`FIELDS`] are looked at: the
//! project, the default region and zone, and, of the account, only whether it is a service account or a person (the name of
//! the account is dropped as it is read). `active_config` names the active configuration. The files that hold credentials
//! (`credentials.db`, `access_tokens.db`, `legacy_credentials/`, `application_default_credentials.json`) are never opened.
//!
//! # What the configuration does not prove
//!
//! A configuration names a project, not a login that works. The check of a project therefore asks Google
//! ([`Reach::describe`], `gcloud projects describe`): an expired login or a refused token shows there, and the answer gives
//! the project's number, which is what identifies the account in the registry (the id of a project can be reused by nobody,
//! but the number never changes and is what the clusters report).
//!
//! Every name in an output is outside input: a name is kept only when it has the form Google gives it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::aws::AccountCollector;
use super::{Out, ParseResult};
use crate::model::{Value, MAX_KEY_BYTES};

/// Set for every `gcloud`: no prompt, no usage reporting, no update check, no colour, and only errors on standard error.
pub const GCLOUD_ENV: [(&str, &str); 5] = [
    ("CLOUDSDK_CORE_DISABLE_PROMPTS", "1"),
    ("CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", "true"),
    ("CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK", "1"),
    ("CLOUDSDK_CORE_DISABLE_COLOR", "true"),
    ("CLOUDSDK_CORE_VERBOSITY", "error"),
];
/// Most configurations taken from the directory.
pub const MAX_CONFIGURATIONS: usize = 2000;
/// Most GKE clusters kept of one project.
pub const MAX_GKE: usize = 50;
/// Most instances kept of one request (the command asks for one more: that one is "incomplete").
pub const MAX_ITEMS: usize = 100;

pub const GCP_CONFIG: &str = "gcp.config";
pub const GCP_IDENTITY: &str = "gcp.identity";
pub const GCP_GKE: &str = "gcp.gke";
pub const GCP_INSTANCES: &str = "gcp.instances";

const COLLECTORS: [AccountCollector; 4] = [
    AccountCollector {
        id: GCP_CONFIG,
        purpose: "Names of the configurations of the Google Cloud CLI and their project, default region and zone; no credential and no contact with Google",
        command: "reads ~/.config/gcloud/active_config and configurations/config_* (project, compute/region, compute/zone, kind of the account); no command",
        timeout_secs: 5,
        max_output_bytes: 1024 * 1024,
    },
    AccountCollector {
        id: GCP_IDENTITY,
        purpose: "The project's id, its number and name, and that Google answers for it",
        command: "gcloud projects describe <project>",
        timeout_secs: 30,
        max_output_bytes: 8 * 1024,
    },
    AccountCollector {
        id: GCP_GKE,
        purpose: "The GKE clusters of the project: version, location and API address, which link a cluster of the registry to its project",
        command: "gcloud container clusters list --project <project> --format=json(<name, location, version, address, labels>)",
        timeout_secs: 40,
        max_output_bytes: 64 * 1024,
    },
    AccountCollector {
        id: GCP_INSTANCES,
        purpose: "The Compute Engine instances that carry the labels of a system: name, zone and network tags (the targets of a web session's IAP tunnel)",
        command: "gcloud compute instances list --project <project> --filter <labels of the system> --format=json(<name, zone, network tags, labels>)",
        timeout_secs: 40,
        max_output_bytes: 64 * 1024,
    },
];

/// The collectors of a Google Cloud project, in the order they run.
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

/// The id of a project: a lower-case letter, then lower-case letters, digits and dashes (and, for a project of a domain,
/// `.` and `:`), not ending in a separator. It never begins with a dash, so it cannot be taken for an option.
pub fn project_id(s: &str) -> bool {
    (6..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b))
        && s.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// The number of a project: digits.
pub fn project_number(s: &str) -> bool {
    (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// The name of a configuration of the CLI: it stands in the name of a file.
pub fn configuration_name(s: &str) -> bool {
    s.len() <= 63 && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

/// A region as Google names it: `europe-west1`, `us-central1`, `northamerica-northeast2`.
pub fn region_name(s: &str) -> bool {
    s.len() >= 5
        && s.len() <= 40
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.ends_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.split('-').count() >= 2
        && s.split('-').all(|p| !p.is_empty())
}

/// A zone: its region and one letter, `europe-west1-b`.
pub fn zone_name(s: &str) -> bool {
    s.rsplit_once('-').is_some_and(|(region, z)| region_name(region) && z.len() == 1 && z.bytes().all(|b| b.is_ascii_lowercase()))
}

/// The region of a zone, or the region itself; `None` for anything else (`global`, a name of another form).
pub fn region_of(location: &str) -> Option<String> {
    if region_name(location) {
        Some(location.to_string())
    } else if zone_name(location) {
        location.rsplit_once('-').map(|(r, _)| r.to_string())
    } else {
        None
    }
}

/// A label key or value that can be written into a `--filter` expression without a space, a quote or an operator changing
/// its meaning. The labels of Google keep to these characters (international letters are not read).
pub fn filter_word(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

/// A name shown as a label (the display name of a project): letters, digits, space and `. _ - ( )`, at most 64, and nothing
/// that looks like a secret.
pub fn label_name(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-()".contains(&b)) && partnerit_secrets::scan(s).is_empty()
}

// ---- arguments

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The project of every command that contacts Google.
#[derive(Debug, Clone, Copy)]
pub struct Reach<'a> {
    pub project: &'a str,
}

impl Reach<'_> {
    /// The command, then the options that every command has: the project by id (so the default one never decides), the
    /// fields that are printed, and no prompt.
    fn run(&self, command: &[&str], rest: &[&str], format: &str) -> Vec<String> {
        let mut v = args(command);
        v.extend(args(rest));
        v.extend(args(&["--project", self.project, "--format", format, "--quiet"]));
        v
    }

    /// The one command that asks Google, for the identity and the login: the project's id, number, name and state. An
    /// expired login or a refused token shows here.
    pub fn describe(&self) -> Vec<String> {
        // The project is the argument, as the command wants it; `--project` is not needed for it.
        let mut v = args(&["projects", "describe", self.project]);
        v.extend(args(&["--format", "json(projectId,projectNumber,name,lifecycleState)", "--quiet"]));
        v
    }

    /// The GKE clusters of the project, one more than are kept so that "more" can be seen.
    pub fn clusters(&self) -> Vec<String> {
        let limit = (MAX_GKE + 1).to_string();
        self.run(
            &["container", "clusters", "list"],
            &["--limit", &limit],
            "json(name,location,currentMasterVersion,endpoint,createTime,privateClusterConfig.privateEndpoint,masterAuth.clusterCaCertificate,resourceLabels)",
        )
    }

    /// The Compute Engine instances that have all the labels of one system. `None` when nothing narrows the request (without a
    /// filter the call lists every instance of the project) or a label cannot be written safely.
    pub fn instances(&self, labels: &[(String, String)]) -> Option<Vec<String>> {
        if labels.is_empty() || labels.iter().any(|(k, v)| !filter_word(k) || !filter_word(v)) {
            return None;
        }
        let filter = labels.iter().map(|(k, v)| format!("labels.{k}={v}")).collect::<Vec<_>>().join(" AND ");
        let limit = (MAX_ITEMS + 1).to_string();
        Some(self.run(&["compute", "instances", "list"], &["--filter", &filter, "--limit", &limit], "json(name,zone,tags.items,labels)"))
    }
}

// ---- A0

/// How the CLI is logged in, by the configuration alone.
pub const LOGINS: [&str; 3] = ["user", "service_principal", "unknown"];

/// What one configuration of the CLI says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Configuration {
    pub project: Option<String>,
    pub region: Option<String>,
    pub zone: Option<String>,
    /// `user`, `service_principal` or `unknown`. Never the name of the account.
    pub login: &'static str,
}

/// The sections and keys of a configuration file that are looked at.
pub const FIELDS: [(&str, &str); 4] = [("core", "account"), ("core", "project"), ("compute", "region"), ("compute", "zone")];

/// One configuration file. Only the keys of [`FIELDS`] are read; a value that does not have the form of its key is dropped.
pub fn parse_configuration(text: &str) -> Configuration {
    let mut c = Configuration { login: "unknown", ..Configuration::default() };
    let mut section = String::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim(), value.trim());
        if !FIELDS.iter().any(|(s, k)| *s == section && *k == key) {
            continue;
        }
        match (section.as_str(), key) {
            // Only the kind of the account is kept: a service account has the form `<name>@<project>.iam.gserviceaccount.com`.
            ("core", "account") => {
                c.login = if value.is_empty() {
                    "unknown"
                } else if value.ends_with(".gserviceaccount.com") {
                    "service_principal"
                } else {
                    "user"
                }
            }
            ("core", "project") => c.project = Some(value.to_string()).filter(|p| project_id(p)),
            ("compute", "region") => c.region = Some(value.to_string()).filter(|r| region_name(r)),
            ("compute", "zone") => c.zone = Some(value.to_string()).filter(|z| zone_name(z)),
            _ => {}
        }
    }
    c
}

/// A project that a configuration names, with what the configurations say of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpProject {
    /// The id; the name that every command uses.
    pub id: String,
    /// The configurations that name it, the active one first.
    pub configurations: Vec<String>,
    /// The project of the active configuration: what a command without `--project` uses.
    pub default: bool,
    pub region: Option<String>,
    pub zone: Option<String>,
    /// `user`, `service_principal` or `unknown`.
    pub login: &'static str,
}

/// The projects named by the configurations `(name, file text)`, and how many configurations were left out because their name
/// has no usable form. A project that several configurations name is one (the first configuration, the active one before the
/// others, gives its region and login). A configuration without a project names none.
pub fn projects_of(files: &[(String, String)], active: &str) -> (Vec<GcpProject>, usize) {
    let mut left_out = 0;
    let mut parsed: Vec<(String, Configuration)> = Vec::new();
    for (name, text) in files.iter().take(MAX_CONFIGURATIONS) {
        if !configuration_name(name) {
            left_out += 1;
            continue;
        }
        parsed.push((name.clone(), parse_configuration(text)));
    }
    // The active configuration first, then by name.
    parsed.sort_by(|a, b| ((a.0 != active), &a.0).cmp(&((b.0 != active), &b.0)));
    let mut out: Vec<GcpProject> = Vec::new();
    for (name, c) in parsed {
        let Some(id) = c.project else { continue };
        let is_active = name == active;
        match out.iter_mut().find(|p| p.id == id) {
            Some(p) => p.configurations.push(name),
            None => out.push(GcpProject { id, configurations: vec![name], default: is_active, region: c.region.or_else(|| c.zone.as_deref().and_then(region_of)), zone: c.zone, login: c.login }),
        }
    }
    (out, left_out)
}

// ---- A1

/// Who Google says the project is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub project: String,
    pub number: String,
    pub partition: &'static str,
    pub label: Option<String>,
    pub state: Option<String>,
}

/// The output of [`Reach::describe`] for the project `expected`: `None` when it is another one, or no such output.
pub fn parse_identity(output: &str, expected: &str) -> Option<Identity> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let project = v["projectId"].as_str().filter(|i| project_id(i) && *i == expected)?.to_string();
    let number = v["projectNumber"].as_str().map(str::to_string).or_else(|| v["projectNumber"].as_u64().map(|n| n.to_string())).filter(|n| project_number(n))?;
    Some(Identity {
        project,
        number,
        partition: "gcp",
        label: v["name"].as_str().filter(|n| label_name(n)).map(|n| n.trim().to_string()),
        state: v["lifecycleState"].as_str().filter(|t| word(t, b"_", 30)).map(str::to_string),
    })
}

/// The facts of a project: `cloud.account` (its number), `cloud.partition`, and `cloud.alias` (its id).
pub fn identity_facts(identity: &Identity) -> ParseResult {
    let mut out = Out::default();
    out.read("cloud.account", Value::text(&identity.number));
    out.read("cloud.partition", Value::text(identity.partition));
    out.read("cloud.alias", Value::text(&identity.project));
    finish(GCP_IDENTITY, out)
}

// ---- A2

/// A GKE cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GkeCluster {
    pub name: String,
    /// The region or the zone it was made in.
    pub location: String,
    pub version: Option<String>,
    /// The public address of the API server in the form of the registry (`host:port`).
    pub endpoint: Option<String>,
    /// The private address, for a cluster whose API server has none public.
    pub private_endpoint: Option<String>,
    /// The fingerprint of its public certificate authority.
    pub authority: Option<String>,
    /// The day it was created.
    pub created: Option<String>,
    /// The labels of the cluster, as `key=value`; kept only for those some system asks for ([`gke_facts`]).
    pub labels: BTreeSet<String>,
}

impl GkeCluster {
    /// The region its facts are filed under (the place of a system's scope names regions).
    pub fn region(&self) -> Option<String> {
        region_of(&self.location)
    }

    /// Whether a cluster of the registry is this one: it has the public address, or the private address and the certificate
    /// authority. Networks of different projects use the same private addresses.
    pub fn is(&self, cluster: &partnerit_systems::Host) -> bool {
        let has = |a: &Option<String>| a.as_deref().is_some_and(|a| cluster.has_address(a));
        has(&self.endpoint) || has(&self.private_endpoint) && self.authority.as_ref().is_some_and(|a| cluster.authorities.contains(a))
    }
}

/// The value of a key that the projection may have written nested (`{"a": {"b": 1}}`) or flat (`{"a.b": 1}`).
fn at<'a>(v: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    if let Some(flat) = v.get(path) {
        return Some(flat);
    }
    path.split('.').try_fold(v, |v, key| v.get(key))
}

/// The clusters of the output of [`Reach::clusters`], and whether there were more than were asked for. `None` when it is no
/// such output. A cluster whose name or location has another form is left out. The address of a cluster is a number for a
/// public one (`34.0.0.1`), which the registry keeps as `34.0.0.1:443`.
pub fn parse_gke(output: &str) -> Option<(Vec<GkeCluster>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let list = v.as_array()?;
    let address = |e: Option<&serde_json::Value>| e.and_then(|e| e.as_str()).filter(|e| !e.is_empty() && word(e, b".:-", 100)).and_then(|e| partnerit_systems::cluster_address(e).ok()).filter(|e| e.len() <= 200);
    let clusters: Vec<GkeCluster> = list
        .iter()
        .take(MAX_GKE)
        .filter_map(|c| {
            let name = c["name"].as_str().filter(|n| word(n, b"-", 40))?;
            let location = c["location"].as_str().filter(|l| region_of(l).is_some())?;
            let labels = c["resourceLabels"].as_object().map(|m| m.iter().filter_map(|(k, v)| v.as_str().filter(|v| filter_word(k) && filter_word(v)).map(|v| format!("{k}={v}"))).collect()).unwrap_or_default();
            Some(GkeCluster {
                name: name.to_string(),
                location: location.to_string(),
                version: c["currentMasterVersion"].as_str().filter(|s| word(s, b".-_", 40)).map(str::to_string),
                endpoint: address(c.get("endpoint")),
                private_endpoint: address(at(c, "privateClusterConfig.privateEndpoint")),
                authority: at(c, "masterAuth.clusterCaCertificate").and_then(|a| a.as_str()).and_then(super::kubernetes::bundle_authority),
                created: c["createTime"].as_str().map(|c| c.chars().take(10).collect::<String>()).filter(|c| c.len() == 10 && c.bytes().all(|b| b.is_ascii_digit() || b == b'-')),
                labels,
            })
        })
        .collect();
    Some((clusters, list.len() > MAX_GKE))
}

/// `region[<region>].resource[gke:cluster/<name>].location|version|endpoint|created`, and `.tags` for the labels that a system
/// asks for (`wanted`: the labels of each system's scope, `key=value`; a cluster belongs to a scope when it has all of them).
/// A system that names labels sees a cluster only when it has `.tags`. Values of labels that no system asks for are never kept.
pub fn gke_facts(clusters: &[GkeCluster], wanted: &[BTreeSet<String>], complete: bool) -> ParseResult {
    let mut out = Out::default();
    for c in clusters {
        let Some(region) = c.region() else { continue };
        let base = format!("region[{region}].resource[gke:cluster/{}]", c.name);
        if base.len() + ".endpoint".len() > MAX_KEY_BYTES {
            out.unparsed("gke", "a name is too long; it was left out");
            continue;
        }
        out.read(format!("{base}.location"), Value::text(&c.location));
        let endpoint = c.endpoint.clone().or_else(|| c.private_endpoint.clone());
        for (field, v) in [("version", &c.version), ("endpoint", &endpoint), ("created", &c.created)] {
            if let Some(v) = v {
                out.read(format!("{base}.{field}"), Value::text(v));
            }
        }
        let matched: BTreeSet<String> = wanted.iter().filter(|w| !w.is_empty() && w.iter().all(|l| c.labels.contains(l))).flatten().cloned().collect();
        if !matched.is_empty() {
            out.read(format!("{base}.tags"), Value::List(matched.into_iter().collect()));
        }
    }
    if !complete {
        out.incomplete("not every cluster was read");
    }
    finish(GCP_GKE, out)
}

/// What a cluster of the registry learns when a project lists a GKE cluster at its address: which project (its number), and
/// the name and location in it (`k8s.cloud.account`, `.record`, `.cluster`, `.region`, and `.service` = `gke`).
pub fn gke_link_facts(number: &str, record: &str, location: &str, cluster: &str) -> ParseResult {
    let mut out = Out::default();
    out.read("k8s.cloud.account", Value::text(number));
    out.read("k8s.cloud.record", Value::text(record));
    out.read("k8s.cloud.cluster", Value::text(cluster));
    out.read("k8s.cloud.region", Value::text(location));
    out.read("k8s.cloud.service", Value::text("gke"));
    finish(GCP_GKE, out)
}

// ---- A3

/// A Compute Engine instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub name: String,
    pub zone: String,
    /// The network tags of the instance (they name it in firewall rules and routes).
    pub network_tags: BTreeSet<String>,
}

/// The instances of the output of [`Reach::instances`], and whether there were more than were asked for. `None` when it is no
/// such output. Of the labels nothing is kept: the filter that found an instance says which labels it has.
pub fn parse_instances(output: &str) -> Option<(Vec<Instance>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let list = v.as_array()?;
    let items = list
        .iter()
        .take(MAX_ITEMS)
        .filter_map(|i| {
            let name = i["name"].as_str().filter(|n| word(n, b"-", 63))?;
            // The zone is printed as the address of the zone: its last part is the name.
            let zone = i["zone"].as_str().and_then(|z| z.rsplit('/').next()).filter(|z| zone_name(z))?;
            let network_tags = at(i, "tags.items").and_then(|t| t.as_array()).map(|t| t.iter().filter_map(|t| t.as_str()).filter(|t| word(t, b"-_", 63)).take(64).map(str::to_string).collect()).unwrap_or_default();
            Some(Instance { name: name.to_string(), zone: zone.to_string(), network_tags })
        })
        .collect();
    Some((items, list.len() > MAX_ITEMS))
}

/// What was read of one region: the instances, each with the labels that were asked for (`key=value`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstanceRead {
    pub region: String,
    pub complete: bool,
    pub instances: BTreeMap<(String, String), (BTreeSet<String>, BTreeSet<String>)>,
}

/// Adds the instances of one command to the reads of their regions; each has the labels of the filter it was found with.
pub fn add_instances(reads: &mut BTreeMap<String, InstanceRead>, items: &[Instance], labels: &[(String, String)], complete: bool) {
    for i in items {
        let Some(region) = region_of(&i.zone) else { continue };
        let r = reads.entry(region.clone()).or_insert_with(|| InstanceRead { region, complete: true, instances: BTreeMap::new() });
        let (found_with, tags) = r.instances.entry((i.zone.clone(), i.name.clone())).or_default();
        found_with.extend(labels.iter().map(|(k, v)| format!("{k}={v}")));
        tags.extend(i.network_tags.iter().cloned());
        r.complete &= complete;
    }
}

/// `region[<region>].resource[compute:instances/<zone>/<name>]` (the path of the instance, `zones/<zone>/instances/<name>`),
/// its `.tags` (the labels that were asked for) and its `.network_tags`, for each region that was read.
pub fn instance_facts(reads: &[InstanceRead]) -> ParseResult {
    let mut out = Out::default();
    for r in reads {
        let mut kept = 0;
        for ((zone, name), (labels, tags)) in &r.instances {
            let key = format!("region[{}].resource[compute:instances/{zone}/{name}]", r.region);
            if key.len() + ".network_tags".len() > MAX_KEY_BYTES {
                out.unparsed("instance", "a name is too long; it was left out");
                continue;
            }
            if kept >= MAX_ITEMS {
                out.incomplete(format!("only {MAX_ITEMS} instances of a region are kept"));
                break;
            }
            kept += 1;
            out.read(key.clone(), Value::text(format!("zones/{zone}/instances/{name}")));
            out.read(format!("{key}.tags"), Value::List(labels.iter().cloned().collect()));
            if !tags.is_empty() {
                out.read(format!("{key}.network_tags"), Value::List(tags.iter().cloned().collect()));
            }
        }
        if !r.complete {
            out.incomplete(format!("the instances of {} were not read completely", r.region));
        }
    }
    finish(GCP_INSTANCES, out)
}

fn finish(id: &str, out: Out) -> ParseResult {
    ParseResult { collector: id.to_string(), complete: out.incomplete.is_none(), facts: out.facts, unparsed: out.unparsed, secrets: Vec::new() }
}
