//! What is read of an AWS account, as data (job-iwj4.10): the exact arguments of every `aws` command, the parsers from its
//! output to facts, and the reader of the profile names in the AWS files. The library runs nothing; `partnerit-kb-tools`
//! starts the commands on the core's own machine, without a shell.
//!
//! Rules of every command (`tests/aws.rs` checks them against the classifier of the approval gate):
//! - only operations that read: `get-`, `list-` and `describe-`, all of them free of charge (the identity of the caller,
//!   the alias of the account, the EKS clusters and the tagged resources);
//! - `--profile` and `--region` are always named, so the environment and the person's default profile never decide, and
//!   `--output json`, no pager and no prompt, so nothing waits for a person;
//! - only named fields are printed (`--query`): never a whole object of a service.
//!
//! # What the files give
//!
//! [`parse_config`] and [`credential_sections`] read the AWS configuration file and the names of the sections of the
//! credentials file, in the program, without the `aws` command and without contact with AWS. Of the configuration file only
//! the keys of [`FIELDS`] are looked at: their values (a region, an account number, a role name) are checked and kept, and
//! the presence of `credential_process` and of an access key is noted, never their text. Every other line, and every other
//! section, is dropped as it is read. Of the credentials file only the names of the sections are kept.
//!
//! Every name in an output is outside input: a name is kept only when it has the form AWS gives it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Out, ParseResult, SecretHit};
use crate::model::{Value, MAX_KEY_BYTES};

/// Set for every `aws`: no pager, no prompt, and few retries, so a failing call ends within the time limit.
pub const AWS_ENV: [(&str, &str); 3] = [("AWS_MAX_ATTEMPTS", "2"), ("AWS_PAGER", ""), ("AWS_CLI_AUTO_PROMPT", "off")];
/// Most profiles taken from the files.
pub const MAX_PROFILES: usize = 2000;
/// Most EKS clusters described in one region.
pub const MAX_EKS: usize = 10;
/// Most resources kept of one region (the command asks for as many; more is "incomplete").
pub const MAX_RESOURCES: usize = 100;
/// Most tag filters of one `get-resources` request: the tagging API refuses more than 50 keys in `TagFilters`
/// (API reference of GetResources). A scope with more tags is read in several requests of at most this many tags each
/// ([`tag_chunks`]); a resource belongs to the scope only when every request found it, because the filters of one request
/// all have to match.
pub const MAX_TAG_FILTERS: usize = 50;

/// The tags of one scope in the groups that each fit one request ([`MAX_TAG_FILTERS`]).
pub fn tag_chunks(tags: &[(String, String)]) -> impl Iterator<Item = &[(String, String)]> {
    tags.chunks(MAX_TAG_FILTERS)
}

/// One collector of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountCollector {
    pub id: &'static str,
    /// One English sentence for the user: what the collector reads.
    pub purpose: &'static str,
    /// The commands with `<profile>` and `<region>` in place of the names.
    pub command: &'static str,
    /// Time limit of one command, and the most bytes of its output that are kept.
    pub timeout_secs: u32,
    pub max_output_bytes: usize,
}

pub const AWS_CONFIG: &str = "aws.config";
pub const AWS_IDENTITY: &str = "aws.identity";
pub const AWS_EKS: &str = "aws.eks";
pub const AWS_RESOURCES: &str = "aws.resources";

const ACCOUNT: [AccountCollector; 4] = [
    AccountCollector {
        id: AWS_CONFIG,
        purpose: "Names of the profiles and a few fields of each (region, account, role) in the AWS configuration files; no credential and no contact with AWS",
        command: "reads ~/.aws/config (profile names, region, sso_account_id, sso_role_name, role_arn) and the section names of ~/.aws/credentials; no command",
        timeout_secs: 5,
        max_output_bytes: 1024 * 1024,
    },
    AccountCollector {
        id: AWS_IDENTITY,
        purpose: "The account number, the partition and the identity behind a profile, and the alias of the account",
        command: "aws sts get-caller-identity; aws iam list-account-aliases --profile <profile> --region <region>",
        timeout_secs: 20,
        max_output_bytes: 8 * 1024,
    },
    AccountCollector {
        id: AWS_EKS,
        purpose: "The EKS clusters of the account in the regions of the systems: version and endpoint, which link a cluster of the registry to its account",
        command: "aws eks list-clusters; aws eks describe-cluster --name <cluster> --profile <profile> --region <region>",
        timeout_secs: 20,
        max_output_bytes: 10 * 1024,
    },
    AccountCollector {
        id: AWS_RESOURCES,
        purpose: "Names of the resources that carry the tags of a system, in the regions of the system",
        command: "aws resourcegroupstaggingapi get-resources --tag-filters <tags of the system> --profile <profile> --region <region>",
        timeout_secs: 30,
        max_output_bytes: 64 * 1024,
    },
];

/// The collectors of an account, in the order they run.
pub fn account_collectors() -> &'static [AccountCollector] {
    &ACCOUNT
}

pub fn account_collector(id: &str) -> Option<&'static AccountCollector> {
    ACCOUNT.iter().find(|c| c.id == id)
}

// ---- arguments

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// A tag key or value that can be written into the argument of `--tag-filters` (`Key=<k>,Values=<v>`) without a comma, a
/// space or a quote changing its meaning.
pub fn filter_word(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:/+-@".contains(&b))
}

/// The profile and the region of every command that contacts AWS.
#[derive(Debug, Clone, Copy)]
pub struct Reach<'a> {
    pub profile: &'a str,
    pub region: &'a str,
}

impl Reach<'_> {
    /// The command, then the options that every command has: the profile and the region by name (so the environment never
    /// decides), JSON, no pager, no prompt, and short time limits of the connection and of the answer.
    fn run(&self, command: &[&str], rest: &[&str]) -> Vec<String> {
        let mut v = args(command);
        v.extend(args(rest));
        v.extend(args(&["--profile", self.profile, "--region", self.region, "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt", "--cli-connect-timeout", "5", "--cli-read-timeout", "15"]));
        v
    }

    /// A1. Needs no permission.
    pub fn identity(&self) -> Vec<String> {
        self.run(&["sts", "get-caller-identity"], &[])
    }

    pub fn aliases(&self) -> Vec<String> {
        self.run(&["iam", "list-account-aliases"], &[])
    }

    /// A2. The names, and `next` when there are more than were asked for (`--max-items` leaves the token in the output; a
    /// projection would drop it).
    pub fn eks_clusters(&self) -> Vec<String> {
        self.run(&["eks", "list-clusters"], &["--max-items", "50", "--query", "{names: clusters, next: NextToken}"])
    }

    pub fn eks_cluster(&self, name: &str) -> Vec<String> {
        self.run(&["eks", "describe-cluster"], &["--name", name, "--query", "cluster.{arn: arn, version: version, endpoint: endpoint, created: createdAt}"])
    }

    /// A3, for tags of one system (at most [`MAX_TAG_FILTERS`]; see [`tag_chunks`]): a resource has all of them. `None` when a tag
    /// cannot be written safely into the argument, when there are more than the API takes, or when there is none (without a filter the call returns every resource that has or had a tag).
    pub fn resources(&self, tags: &[(String, String)]) -> Option<Vec<String>> {
        if tags.is_empty() || tags.len() > MAX_TAG_FILTERS || tags.iter().any(|(k, v)| !filter_word(k) || !filter_word(v)) {
            return None;
        }
        let filters: Vec<String> = tags.iter().map(|(k, v)| format!("Key={k},Values={v}")).collect();
        let mut rest: Vec<&str> = vec!["--tag-filters"];
        rest.extend(filters.iter().map(String::as_str));
        rest.extend(["--page-size", "100", "--max-items", "100", "--query", "{arns: ResourceTagMappingList[].ResourceARN, next: NextToken}"]);
        Some(self.run(&["resourcegroupstaggingapi", "get-resources"], &rest))
    }
}

// ---- names

fn word(s: &str, also: &[u8], max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

/// A region as AWS names it: `eu-central-1`, `us-gov-west-1`.
pub fn region_name(s: &str) -> bool {
    s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && s.starts_with(|c: char| c.is_ascii_lowercase()) && s.ends_with(|c: char| c.is_ascii_digit()) && s.contains('-')
}

fn account_number(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// A profile name that can be passed as `--profile <name>` and shown: no leading dash (it would be an option), no space,
/// and nothing that is not a letter, a digit or `. _ @ : + = , / -`.
pub fn profile_name(s: &str) -> bool {
    !s.starts_with('-') && word(s, b"._@:+=,/-", 100) && partnerit_secrets::scan(s).is_empty()
}

fn partition_name(s: &str) -> bool {
    matches!(s, "aws" | "aws-cn" | "aws-us-gov" | "aws-iso" | "aws-iso-b")
}

// ---- A0

/// How the AWS CLI gets the credentials of a profile, by the files alone.
pub const LOGINS: [&str; 6] = ["sso", "role", "instance", "static", "process", "unknown"];

/// A profile of the AWS files, with the few fields that are kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsProfile {
    pub name: String,
    pub region: Option<String>,
    /// `sso`, `role`, `instance`, `static`, `process` or `unknown`.
    pub login: &'static str,
    /// The account the profile says it reaches (`sso_account_id`, or the account of `role_arn`).
    pub account: Option<String>,
    /// `sso_role_name`, or the role of `role_arn`.
    pub role: Option<String>,
}

/// The keys of the configuration file that are looked at.
pub const FIELDS: [&str; 11] = ["region", "sso_account_id", "sso_role_name", "sso_session", "sso_start_url", "role_arn", "credential_source", "credential_process", "web_identity_token_file", "aws_access_key_id", "source_profile"];

#[derive(Default)]
struct Raw {
    region: Option<String>,
    sso_account: Option<String>,
    sso_role: Option<String>,
    sso: bool,
    role_arn: Option<String>,
    credential_source: bool,
    process: bool,
    web_identity: bool,
    access_key: bool,
}

/// The profiles of the configuration file (`[default]` and `[profile <name>]`), and how many were left out because their name
/// cannot be used, with the profiles of `credentials` (the names of its sections) that the configuration file does not
/// have. Only the keys of [`FIELDS`] are read; a value that does not have the form of its field is dropped.
pub fn parse_config(config: &str, credentials: &[String]) -> (Vec<AwsProfile>, usize) {
    let mut raw: BTreeMap<String, Raw> = BTreeMap::new();
    let mut left_out = 0;
    let mut current: Option<&mut Raw> = None;
    for line in config.lines() {
        // A continuation of a nested value (`s3 =` and its indented lines) is no key of a profile.
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('[') {
            let section = rest.split(']').next().unwrap_or("").trim();
            let name = match section.strip_prefix("profile") {
                Some(n) if n.starts_with([' ', '\t']) => Some(n.trim()),
                _ if section == "default" => Some("default"),
                _ => None,
            };
            current = match name {
                Some(n) if profile_name(n) => Some(raw.entry(n.to_string()).or_default()),
                Some(_) => {
                    left_out += 1;
                    None
                }
                None => None,
            };
            continue;
        }
        let (Some(p), Some((key, value))) = (current.as_deref_mut(), line.split_once('=')) else { continue };
        let value = value.trim();
        match key.trim() {
            "region" if region_name(value) => p.region = Some(value.to_string()),
            "sso_account_id" if account_number(value) => p.sso_account = Some(value.to_string()),
            "sso_role_name" if word(value, b"+=,.@_-", 64) => p.sso_role = Some(value.to_string()),
            "sso_session" | "sso_start_url" if !value.is_empty() => p.sso = true,
            "role_arn" => p.role_arn = Some(value.to_string()),
            "credential_source" if !value.is_empty() => p.credential_source = true,
            // Only that it is there: its text is a command and may hold anything.
            "credential_process" if !value.is_empty() => p.process = true,
            "web_identity_token_file" if !value.is_empty() => p.web_identity = true,
            "aws_access_key_id" if !value.is_empty() => p.access_key = true,
            _ => {}
        }
    }
    let in_credentials = |n: &str| credentials.iter().any(|c| c == n);
    for n in credentials {
        if profile_name(n) {
            raw.entry(n.clone()).or_default();
        } else {
            left_out += 1;
        }
    }
    let profiles = raw
        .into_iter()
        .take(MAX_PROFILES)
        .map(|(name, r)| {
            // `arn:<partition>:iam::<account>:role/<path>/<name>`
            let arn = r.role_arn.as_deref().and_then(|a| {
                let f: Vec<&str> = a.splitn(6, ':').collect();
                let [_, partition, "iam", "", account, resource] = f[..] else { return None };
                let role = resource.strip_prefix("role/")?.rsplit('/').next()?;
                (partition_name(partition) && account_number(account) && word(role, b"+=,.@_-", 64)).then(|| (account.to_string(), role.to_string()))
            });
            let login = if r.process {
                "process"
            } else if r.sso || r.sso_account.is_some() {
                "sso"
            } else if r.role_arn.is_some() || r.web_identity {
                "role"
            } else if r.credential_source {
                "instance"
            } else if r.access_key || in_credentials(&name) {
                "static"
            } else {
                "unknown"
            };
            let (account, role) = match (r.sso_account, r.sso_role, arn) {
                (Some(a), role, _) => (Some(a), role),
                (None, role, Some((a, arn_role))) => (Some(a), role.or(Some(arn_role))),
                (None, role, None) => (None, role),
            };
            AwsProfile { name, region: r.region, login, account, role }
        })
        .collect();
    (profiles, left_out)
}

/// The names of the sections of a credentials file. Nothing else of the file is kept.
pub fn credential_sections(line: &str) -> Option<String> {
    let name = line.trim().strip_prefix('[')?.split(']').next()?.trim();
    Some(name.to_string()).filter(|n| !n.is_empty())
}

// ---- A1

/// Who the credentials of a profile are, as AWS says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The 12 digits of the account.
    pub account: String,
    pub partition: String,
    /// `assumed-role/ShopReadOnly` (without the name of the session), `user/alice` or `root`. Never the user's id.
    pub identity: String,
}

pub fn parse_identity(output: &str) -> Option<Identity> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let account = v["Account"].as_str().filter(|a| account_number(a))?;
    let arn = v["Arn"].as_str()?;
    let f: Vec<&str> = arn.splitn(6, ':').collect();
    let [_, partition, _, _, arn_account, resource] = f[..] else { return None };
    if !partition_name(partition) || arn_account != account {
        return None;
    }
    // The session name of a role is a person's or a job's and changes with every login.
    let identity = match resource.split('/').collect::<Vec<_>>()[..] {
        ["assumed-role", role, ..] => format!("assumed-role/{role}"),
        ["root"] | ["root", ..] => "root".to_string(),
        ["user", .., name] => format!("user/{name}"),
        [kind, ..] if kind == "federated-user" => "federated-user".to_string(),
        _ => return None,
    };
    word(&identity, b"+=,.@_-/", 130).then(|| Identity { account: account.to_string(), partition: partition.to_string(), identity })
}

/// The first alias of the account, when the output has one in the form AWS gives it.
pub fn parse_alias(output: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let alias = v["AccountAliases"].as_array()?.first()?.as_str()?;
    (alias.len() >= 3 && word(alias, b"-", 63) && alias.bytes().all(|b| !b.is_ascii_uppercase())).then(|| alias.to_string())
}

/// The facts of an account: `cloud.account`, `cloud.partition`, `cloud.alias`.
pub fn identity_facts(identity: &Identity, alias: Option<&str>) -> ParseResult {
    let mut out = Out::default();
    out.read("cloud.account", Value::text(&identity.account));
    out.read("cloud.partition", Value::text(&identity.partition));
    if let Some(a) = alias {
        out.read("cloud.alias", Value::text(a));
    }
    finish(AWS_IDENTITY, out, Vec::new())
}

// ---- A2

/// The names of the clusters, and whether there were more than were asked for.
pub fn parse_eks_names(output: &str) -> Option<(Vec<String>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let names = v["names"].as_array()?.iter().filter_map(|n| n.as_str()).filter(|n| word(n, b"_-", 100)).map(str::to_string).collect();
    Some((names, v["next"].as_str().is_some_and(|t| !t.is_empty())))
}

/// An EKS cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EksCluster {
    pub name: String,
    /// The ARN without the account: `arn:aws:eks:eu-central-1::cluster/prod-eu`.
    pub arn: String,
    pub version: Option<String>,
    /// The address of the API server in the form of the registry (`host:port`).
    pub endpoint: Option<String>,
    /// The day it was created.
    pub created: Option<String>,
}

pub fn parse_eks_cluster(name: &str, output: &str) -> Option<EksCluster> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let arn = v["arn"].as_str().and_then(|a| without_account(a).map(|(_, arn)| arn))?;
    let version = v["version"].as_str().filter(|s| word(s, b".", 10)).map(str::to_string);
    let endpoint = v["endpoint"].as_str().and_then(|e| partnerit_systems::cluster_address(e).ok()).filter(|e| e.len() <= 200);
    let created = v["created"].as_str().map(|c| c.chars().take(10).collect::<String>()).filter(|c| c.len() == 10 && c.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    Some(EksCluster { name: name.to_string(), arn, version, endpoint, created })
}

/// `region[<region>].resource[eks:cluster/<name>].version|endpoint|created|arn`, in the family that the tags of a scope
/// divide: a system that names tags sees a cluster only when a read of its resources found it with them.
pub fn eks_facts(region: &str, clusters: &[EksCluster], complete: bool) -> ParseResult {
    let mut out = Out::default();
    for c in clusters {
        let base = format!("region[{region}].resource[eks:cluster/{}]", c.name);
        if base.len() + ".endpoint".len() > MAX_KEY_BYTES {
            out.unparsed("eks", "a name is too long; it was left out");
            continue;
        }
        out.read(format!("{base}.arn"), Value::text(&c.arn));
        for (field, v) in [("version", &c.version), ("endpoint", &c.endpoint), ("created", &c.created)] {
            if let Some(v) = v {
                out.read(format!("{base}.{field}"), Value::text(v));
            }
        }
    }
    if !complete {
        out.incomplete("not every cluster was read");
    }
    finish(AWS_EKS, out, Vec::new())
}

/// What a cluster of the registry learns when an account lists an EKS cluster at its address: which account, and the name and
/// region in it (`k8s.cloud.account`, `.record`, `.cluster`, `.region`).
pub fn eks_link_facts(account: &str, record: &str, region: &str, cluster: &str) -> ParseResult {
    let mut out = Out::default();
    out.read("k8s.cloud.account", Value::text(account));
    out.read("k8s.cloud.record", Value::text(record));
    out.read("k8s.cloud.cluster", Value::text(cluster));
    out.read("k8s.cloud.region", Value::text(region));
    finish(AWS_EKS, out, Vec::new())
}

// ---- A3

/// `(account, arn without the account)`; `None` when it is no ARN of the form that is kept.
pub fn without_account(arn: &str) -> Option<(String, String)> {
    let f: Vec<&str> = arn.splitn(6, ':').collect();
    let [prefix, partition, service, region, account, resource] = f[..] else { return None };
    let shown = |s: &str| word(s, b"._:/@+=,-", 200);
    let ok = prefix == "arn" && partition_name(partition) && word(service, b"-", 40) && (region.is_empty() || region_name(region)) && (account.is_empty() || account_number(account)) && shown(resource);
    ok.then(|| (account.to_string(), format!("arn:{partition}:{service}:{region}::{resource}")))
}

/// The name of a resource in a key: `rds:db/shop-main` for `arn:aws:rds:eu-central-1:111122223333:db:shop-main`,
/// `s3:shop-assets-example`, `ec2:instance/i-0abc`.
pub fn resource_name(arn: &str) -> Option<String> {
    let f: Vec<&str> = arn.splitn(6, ':').collect();
    let [_, _, service, _, _, resource] = f[..] else { return None };
    // The type is separated from the name by `/` or by `:`; one separator is enough in a key.
    let resource = match (resource.find(':'), resource.find('/')) {
        (Some(c), Some(s)) if s < c => resource.to_string(),
        (Some(c), _) => format!("{}/{}", &resource[..c], &resource[c + 1..]),
        _ => resource.to_string(),
    };
    Some(format!("{service}:{resource}"))
}

/// The ARNs of the output of [`Reach::resources`], and whether there were more than were asked for. `None` when it is no such
/// output.
pub fn parse_arns(output: &str) -> Option<(Vec<String>, bool)> {
    let v: serde_json::Value = serde_json::from_str(output).ok()?;
    let arns = v["arns"].as_array()?.iter().filter_map(|a| a.as_str()).map(str::to_string).collect();
    Some((arns, v["next"].as_str().is_some_and(|t| !t.is_empty())))
}

/// What was read of one region: the resources that carry the tags of some system, each with the tags that were asked for
/// (`key=value`), which the filter of the scope needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegionRead {
    pub region: String,
    pub complete: bool,
    pub resources: BTreeMap<String, BTreeSet<String>>,
}

impl RegionRead {
    /// Adds the resources of one command: each has the tags of the filter it was found with.
    pub fn add(&mut self, arns: &[String], tags: &[(String, String)]) {
        for arn in arns {
            self.resources.entry(arn.clone()).or_default().extend(tags.iter().map(|(k, v)| format!("{k}={v}")));
        }
    }
}

/// `region[<region>].resource[<name>]` (the ARN without the account) and its `.tags`, for each region that was read. Values of
/// tags other than those that were asked for are never read.
pub fn resource_facts(reads: &[RegionRead], secrets: Vec<SecretHit>) -> ParseResult {
    let mut out = Out::default();
    for r in reads {
        let mut kept = 0;
        for (arn, tags) in &r.resources {
            let (Some((_, short)), Some(name)) = (without_account(arn), resource_name(arn)) else {
                out.unparsed("resource", "an ARN has a form that is not expected; it was left out");
                continue;
            };
            let key = format!("region[{}].resource[{name}]", r.region);
            if key.len() + ".tags".len() > MAX_KEY_BYTES || name.contains(']') {
                out.unparsed("resource", "a name is too long; it was left out");
                continue;
            }
            if kept >= MAX_RESOURCES {
                out.incomplete(format!("only {MAX_RESOURCES} resources of a region are kept"));
                break;
            }
            kept += 1;
            out.read(key.clone(), Value::text(short));
            out.read(format!("{key}.tags"), Value::List(tags.iter().cloned().collect()));
        }
        if !r.complete {
            out.incomplete(format!("the resources of {} were not read completely", r.region));
        }
    }
    finish(AWS_RESOURCES, out, secrets)
}

fn finish(id: &str, out: Out, secrets: Vec<SecretHit>) -> ParseResult {
    ParseResult { collector: id.to_string(), complete: out.incomplete.is_none(), facts: out.facts, unparsed: out.unparsed, secrets }
}
