//! What is read of a Kubernetes cluster, as data (job-iwj4.4): the collectors, the exact arguments of every `kubectl`
//! command, and the parsers from its output to facts. The library runs nothing; `partnerit-kb-tools` starts the commands on
//! the core's own machine, without a shell, and hands the output over.
//!
//! These collectors are not in [`super::collectors`]: that table holds one command line per collector for a session of
//! a host, and the window lists it as the switches of a host. A cluster's collector is several commands, some of them
//! once per namespace. [`cluster_collectors`] lists them with a template of the command. The template, not the real
//! command, stands in the stored facts and runs: those show in the documents of every system of the cluster, and one system
//! must not learn the namespaces of another. The exact command is in the audit log.
//!
//! Rules of every command (`tests/kubernetes.rs` checks them against the classifier of the approval gate):
//! - the verbs `get`, `version`, `api-resources`, `auth whoami`, `auth can-i` and `config view`, nothing else;
//! - the configuration file and the context are named, so the person's current context never decides;
//! - only named fields are printed: never `-o yaml` or `-o json` of an object, never `.users` of a kubeconfig, never a
//!   Secret, a ConfigMap (but the public certificate in `kube-root-ca.crt`), an environment variable or an argument.
//!
//! Every name in an output is outside input. A name is kept only when it has the form Kubernetes gives it (or, for a
//! name people choose, after control characters are refused), so it can hold no line break and no instruction.

use std::collections::BTreeSet;

use base64::Engine;
use serde::{Deserialize, Serialize};

use super::{util, Out, ParseResult, SecretHit};
use crate::kb::sha256_hex;
use crate::model::{Value, MAX_KEY_BYTES, MAX_LIST_ITEM_BYTES};

/// Set for every `kubectl`: a person's `kuberc` file can change default options of the commands.
pub const KUBECTL_ENV: [(&str, &str); 1] = [("KUBERC", "off")];
/// Most workloads read of one namespace.
pub const MAX_WORKLOADS: usize = 200;
/// Most contexts taken from one configuration file.
const MAX_CONTEXTS: usize = 500;

/// One collector of a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCollector {
    pub id: &'static str,
    /// One English sentence for the user: what the collector reads.
    pub purpose: &'static str,
    /// The commands with `<context>` and `<namespace>` in place of the names.
    pub command: &'static str,
    /// Time limit of one command, and the most bytes of its output that are kept.
    pub timeout_secs: u32,
    pub max_output_bytes: usize,
}

pub const K8S_CONFIG: &str = "k8s.config";
pub const K8S_IDENTITY: &str = "k8s.identity";
pub const K8S_RIGHTS: &str = "k8s.rights";
pub const K8S_API: &str = "k8s.api";
pub const K8S_NAMESPACES: &str = "k8s.namespaces";
pub const K8S_WORKLOADS: &str = "k8s.workloads";

const CLUSTER: [ClusterCollector; 6] = [
    ClusterCollector {
        id: K8S_CONFIG,
        purpose: "Names and server addresses of the contexts in the kubeconfig files; no credential and no contact with a cluster",
        command: "kubectl config view --kubeconfig <file> -o jsonpath=<names and servers>",
        timeout_secs: 5,
        max_output_bytes: 64 * 1024,
    },
    ClusterCollector {
        id: K8S_IDENTITY,
        purpose: "Identity of the cluster (the UID of kube-system), its version and its public certificate authority",
        command: "kubectl --context <context> version -o json; get namespace kube-system -o jsonpath={.metadata.uid}; get configmap kube-root-ca.crt",
        // Longer than the request's own limit, so a process that is still there waits for something else than the network.
        timeout_secs: 10,
        max_output_bytes: 16 * 1024,
    },
    ClusterCollector {
        id: K8S_RIGHTS,
        purpose: "The Kubernetes user of the context and a short summary of its rights",
        command: "kubectl --context <context> auth whoami; auth can-i --list -n <namespace>",
        timeout_secs: 10,
        max_output_bytes: 64 * 1024,
    },
    ClusterCollector {
        id: K8S_API,
        purpose: "Additional kinds of resources the cluster offers (operators and custom resources)",
        command: "kubectl --context <context> api-resources --verbs=list --no-headers",
        timeout_secs: 20,
        max_output_bytes: 128 * 1024,
    },
    ClusterCollector {
        id: K8S_NAMESPACES,
        purpose: "The number of namespaces, and whether the namespaces of the systems exist",
        command: "kubectl --context <context> get namespaces -o name",
        timeout_secs: 10,
        max_output_bytes: 1024 * 1024,
    },
    ClusterCollector {
        id: K8S_WORKLOADS,
        purpose: "Workloads in the namespaces of the systems: names, containers, images and what manages them (Argo CD, Flux, Helm)",
        command: "kubectl --context <context> get deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch -n <namespace> -o go-template=<names, images, owners>",
        timeout_secs: 15,
        max_output_bytes: 128 * 1024,
    },
];

/// The collectors of a cluster, in the order they run.
pub fn cluster_collectors() -> &'static [ClusterCollector] {
    &CLUSTER
}

pub fn cluster_collector(id: &str) -> Option<&'static ClusterCollector> {
    CLUSTER.iter().find(|c| c.id == id)
}

// ---- arguments

/// `.users` is never named, so neither a credential nor the arguments of an exec plugin (which `config view` does not
/// hide) are printed.
const CONFIG_FIELDS: &str = r#"jsonpath={range .contexts[*]}{"c\t"}{.name}{"\t"}{.context.cluster}{"\t"}{.context.namespace}{"\n"}{end}{range .clusters[*]}{"s\t"}{.name}{"\t"}{.cluster.server}{"\n"}{end}{"u\t"}{.current-context}{"\n"}"#;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// K0: the contexts of one file. Reads the file only.
pub fn config_args(config: &str) -> Vec<String> {
    args(&["config", "view", "--kubeconfig", config, "-o", CONFIG_FIELDS])
}

/// The configuration file and context of every command that contacts a cluster.
#[derive(Debug, Clone, Copy)]
pub struct Reach<'a> {
    /// The absolute path of the file.
    pub config: &'a str,
    pub context: &'a str,
}

impl Reach<'_> {
    fn with(&self, request_timeout: &str, rest: &[&str]) -> Vec<String> {
        let mut v = args(&["--kubeconfig", self.config, "--context", self.context, request_timeout]);
        v.extend(args(rest));
        v
    }

    fn get(&self, rest: &[&str]) -> Vec<String> {
        self.with("--request-timeout=10s", rest)
    }

    /// The first command of every check. One request without API discovery, whose own limit is half of the process's: a
    /// process that is still running at the end of its time waits for a person, not for the network.
    pub fn version(&self) -> Vec<String> {
        self.with("--request-timeout=5s", &["version", "-o", "json"])
    }

    pub fn uid(&self) -> Vec<String> {
        self.with("--request-timeout=5s", &["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"])
    }

    /// The cluster's public certificate authority, which the controller manager puts into every namespace.
    pub fn authority(&self, namespace: &str) -> Vec<String> {
        self.with("--request-timeout=5s", &["get", "configmap", "kube-root-ca.crt", "-n", namespace, "-o", r"jsonpath={.data.ca\.crt}"])
    }

    pub fn whoami(&self) -> Vec<String> {
        self.with("--request-timeout=5s", &["auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"])
    }

    pub fn rights(&self, namespace: &str) -> Vec<String> {
        self.get(&["auth", "can-i", "--list", "-n", namespace, "--no-headers"])
    }

    /// Two questions about the whole cluster (`yes` or `no`, with exit code 1 for `no`). Not in the design: the list of
    /// [`Reach::rights`] is always about one namespace and looks the same for an administrator of the namespace and of the
    /// cluster. `--all-namespaces` belongs to the question; nothing is listed.
    pub fn may_everything(&self) -> Vec<String> {
        self.get(&["auth", "can-i", "*", "*", "--all-namespaces"])
    }

    pub fn may_read_everywhere(&self) -> Vec<String> {
        self.get(&["auth", "can-i", "list", "deployments.apps", "--all-namespaces"])
    }

    pub fn api_resources(&self) -> Vec<String> {
        self.get(&["api-resources", "--verbs=list", "--no-headers"])
    }

    pub fn namespaces(&self) -> Vec<String> {
        self.get(&["get", "namespaces", "-o", "name"])
    }

    /// K6. A Go template instead of the design's `custom-columns` (deliberately): columns are separated by spaces and
    /// rows by line breaks, so an annotation with a line break forges a row (seen on k3s 1.37). `%q` prints every value
    /// quoted on one line, the count after `end` proves that nothing was cut, and a CronJob fits the same command.
    pub fn workloads(&self, namespace: &str) -> Vec<String> {
        self.get(&["get", "deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch", "-n", namespace, "--chunk-size=100", "-o", &format!("go-template={}", workload_template())])
    }
}

/// The marks of ownership the workload template prints, in the order of its columns: annotation or label, and the name.
const MARKS: [(&str, &str); 7] = [
    ("annotations", "argocd.argoproj.io/tracking-id"),
    ("labels", "app.kubernetes.io/instance"),
    ("labels", "kustomize.toolkit.fluxcd.io/name"),
    ("labels", "kustomize.toolkit.fluxcd.io/namespace"),
    ("labels", "helm.toolkit.fluxcd.io/name"),
    ("labels", "helm.toolkit.fluxcd.io/namespace"),
    ("annotations", "meta.helm.sh/release-name"),
];

fn workload_template() -> String {
    let mut t = format!(r#"{{{{range $i, $o := .items}}}}{{{{if lt $i {MAX_WORKLOADS}}}}}{{{{$s := .spec.template}}}}{{{{with .spec.jobTemplate}}}}{{{{$s = .spec.template}}}}{{{{end}}}}{{{{printf "%q\t%q\t" .kind .metadata.name}}}}"#);
    for field in ["name", "image"] {
        t.push_str(&format!(r#"{{{{range $s.spec.containers}}}}{{{{printf "%q," .{field}}}}}{{{{end}}}}"#));
        if field == "name" {
            t.push_str(r#"{{"\t"}}"#);
        }
    }
    for (map, name) in MARKS {
        t.push_str(&format!(r#"{{{{"\t"}}}}{{{{with .metadata.{map}}}}}{{{{with index . "{name}"}}}}{{{{printf "%q" .}}}}{{{{end}}}}{{{{end}}}}"#));
    }
    t.push_str(r#"{{"\n"}}{{end}}{{end}}end {{len .items}}{{"\n"}}"#);
    t
}

// ---- names

/// A DNS name of at most 253 characters, as Kubernetes names objects.
fn object_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
}

fn word(s: &str, also: &[u8], max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

/// A value printed with `%q`: its text, or `None` when it needed an escape (a control character, a quote, a backslash
/// or a character that cannot be shown), which no name that is kept has.
fn unquoted(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"').filter(|t| !t.contains(['\\', '"']))
}

// ---- K0

/// One context of a configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeContext {
    pub name: String,
    /// The namespace the context sets.
    pub namespace: Option<String>,
    /// The API server: scheme, host, port and path, without user information. `None` when the file does not say it (the
    /// cluster is defined in another file of `KUBECONFIG`) or when it is no address.
    pub server: Option<String>,
    /// Whether it is the file's current context. Only shown: no command relies on it.
    pub current: bool,
}

/// The contexts in the output of [`config_args`], and how many were left out because their name cannot be shown or
/// looks like a secret.
pub fn parse_contexts(output: &str) -> (Vec<KubeContext>, usize) {
    let mut found: Vec<(&str, &str, &str)> = Vec::new();
    let mut servers: Vec<(&str, &str)> = Vec::new();
    let mut current = "";
    for line in output.lines() {
        match line.split('\t').collect::<Vec<_>>()[..] {
            ["c", name, cluster, ns] => found.push((name, cluster, ns)),
            ["s", name, server] => servers.push((name, server)),
            ["u", name] => current = name,
            _ => {}
        }
    }
    let shown = |s: &str| !s.trim().is_empty() && s.len() <= 200 && !s.chars().any(char::is_control) && partnerit_secrets::scan(s).is_empty();
    let total = found.len();
    let out: Vec<KubeContext> = found
        .into_iter()
        .filter(|(name, ..)| shown(name) && name.trim() == *name)
        .take(MAX_CONTEXTS)
        .map(|(name, cluster, ns)| KubeContext {
            name: name.to_string(),
            namespace: Some(ns).filter(|n| object_name(n) && n.len() <= 63).map(str::to_string),
            server: servers.iter().find(|(n, _)| *n == cluster).filter(|(_, s)| shown(s)).and_then(|(_, s)| crate::access::reduce_url(s).ok()),
            current: name == current,
        })
        .collect();
    let left = total - out.len();
    (out, left)
}

// ---- K1

/// What `kubectl version -o json` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Versions {
    /// `kubectl 1.37.3`.
    pub client: Option<String>,
    /// `1.37.3+k3s1`; `None` when the server did not answer.
    pub server: Option<String>,
    /// `k3s`, `eks`, ... when the version says it.
    pub distribution: Option<&'static str>,
}

pub fn parse_versions(output: &str) -> Versions {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(output) else { return Versions::default() };
    let get = |k: &str| v[k]["gitVersion"].as_str().map(|s| s.trim_start_matches('v')).filter(|s| word(s, b".+-_", 50) && s.starts_with(|c: char| c.is_ascii_digit())).map(str::to_string);
    let server = get("serverVersion");
    const MARKS: [(&str, &str); 5] = [("+k3s", "k3s"), ("+rke2", "rke2"), ("+k0s", "k0s"), ("-eks-", "eks"), ("-gke.", "gke")];
    let distribution = server.as_deref().and_then(|s| MARKS.iter().find(|(m, _)| s.contains(m)).map(|(_, d)| *d));
    Versions { client: get("clientVersion").map(|c| format!("kubectl {c}")), server, distribution }
}

/// How many minor versions `kubectl` (`kubectl 1.34.1`) is older than the server (`1.37.3+k3s1`); negative when it is
/// newer. Kubernetes supports a difference of one.
pub fn minor_versions_behind(client: &str, server: &str) -> Option<i64> {
    let minor = |s: &str| {
        let mut p = s.trim_start_matches("kubectl ").split(|c: char| !c.is_ascii_digit());
        Some((p.next()?.parse::<i64>().ok()?, p.next()?.parse::<i64>().ok()?))
    };
    let ((cm, c), (sm, s)) = (minor(client)?, minor(server)?);
    (cm == sm).then_some(s - c)
}

/// The UID in an output that is nothing but a UID.
pub fn parse_uid(output: &str) -> Option<String> {
    crate::model::check_uuid("uid", output.trim()).ok()
}

/// `SHA256:<hex>` of the first certificate in a PEM text, over its bytes, so the spelling of the text does not matter.
pub fn authority_fingerprint(pem: &str) -> Option<String> {
    let body = pem.split_once("-----BEGIN CERTIFICATE-----")?.1.split_once("-----END CERTIFICATE-----")?.0;
    let text: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(text).ok().filter(|d| !d.is_empty())?;
    Some(format!("SHA256:{}", sha256_hex(&der)))
}

/// The facts of [`K8S_IDENTITY`]. Complete only when the cluster said both its UID and its version.
pub fn identity_facts(versions: &Versions, uid: Option<&str>) -> ParseResult {
    let mut out = Out::default();
    if let Some(u) = uid {
        out.read("k8s.uid", Value::text(u));
    }
    if let Some(v) = &versions.server {
        out.read("k8s.version", Value::text(v));
    }
    if let Some(d) = versions.distribution {
        out.read("k8s.distribution", Value::text(d));
    }
    if uid.is_none() || versions.server.is_none() {
        out.incomplete("the UID of kube-system or the version could not be read");
    }
    finish(K8S_IDENTITY, out, Vec::new())
}

// ---- K2

/// The user name in the output of [`Reach::whoami`], when it can be shown.
pub fn parse_user(output: &str) -> Option<String> {
    let s = output.trim();
    (!s.is_empty() && s.len() <= 300 && !s.chars().any(char::is_control) && partnerit_secrets::scan(s).is_empty()).then(|| s.to_string())
}

/// The rights in one namespace in a few words, from the list of `auth can-i --list`: `admin` (may also give rights),
/// `edit`, `view`, `limited` (something else than its own questions) or `none`; `exec` and `no secrets` where they
/// differ from what the word suggests. `incomplete`: the cluster said that the list may lack something.
pub fn summarize_rights(output: &str, incomplete: bool) -> String {
    let mut rules: Vec<(&str, Vec<&str>, bool)> = Vec::new();
    for line in output.lines() {
        // `<resource> [<other URLs>] [<names>] [<verbs>]`
        let Some((resource, rest)) = line.split_once('[') else { continue };
        let groups: Vec<&str> = rest.split('[').map(|g| g.split(']').next().unwrap_or("")).collect();
        let [_, names, verbs] = groups[..] else { continue };
        let resource = resource.trim();
        if !resource.is_empty() {
            rules.push((resource, verbs.split_whitespace().collect(), !names.trim().is_empty()));
        }
    }
    let can = |verb: &str, resource: &str| {
        let group = resource.split_once('.').map(|(_, g)| format!("*.{g}")).unwrap_or_else(|| "*".into());
        rules.iter().any(|(r, verbs, named)| !named && (*r == resource || *r == "*.*" || *r == group) && verbs.iter().any(|v| *v == verb || *v == "*"))
    };
    // What every account may do: ask about itself and read the cluster's public trust bundles.
    const OWN: [&str; 4] = ["selfsubjectreviews.", "selfsubjectaccessreviews.", "selfsubjectrulesreviews.", "clustertrustbundles."];
    let edits = can("update", "deployments.apps") || can("patch", "deployments.apps");
    let mut s = if edits && can("create", "rolebindings.rbac.authorization.k8s.io") {
        "admin"
    } else if edits {
        "edit"
    } else if can("list", "pods") {
        "view"
    } else if rules.iter().any(|(r, ..)| !OWN.iter().any(|o| r.starts_with(o))) {
        "limited"
    } else {
        "none"
    }
    .to_string();
    if !edits && can("create", "pods/exec") {
        s.push_str(", exec");
    }
    if edits && !can("get", "secrets") {
        s.push_str(", no secrets");
    }
    if incomplete {
        s.push_str(", list incomplete");
    }
    s
}

// ---- K3

/// The API groups that belong to Kubernetes itself. By name: operators also publish groups that end with `k8s.io`.
const BUILT_IN: [&str; 24] = [
    "admissionregistration.k8s.io",
    "apiextensions.k8s.io",
    "apiregistration.k8s.io",
    "apps",
    "authentication.k8s.io",
    "authorization.k8s.io",
    "autoscaling",
    "batch",
    "certificates.k8s.io",
    "coordination.k8s.io",
    "discovery.k8s.io",
    "events.k8s.io",
    "extensions",
    "flowcontrol.apiserver.k8s.io",
    "internal.apiserver.k8s.io",
    "networking.k8s.io",
    "node.k8s.io",
    "policy",
    "rbac.authorization.k8s.io",
    "resource.k8s.io",
    "scheduling.k8s.io",
    "storage.k8s.io",
    "storagemigration.k8s.io",
    "",
];

/// `k8s.api[<group>].kinds`: the names of the resources (`certificates`) of each additional group.
pub fn parse_api(output: &str, exit_code: Option<i32>) -> ParseResult {
    let (text, secrets) = redacted(output);
    let mut out = start(K8S_API, output, exit_code);
    let mut groups: std::collections::BTreeMap<&str, BTreeSet<&str>> = Default::default();
    let mut rows = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        // `<name> [<short names>] <group>/<version> <namespaced> <kind>`
        let w: Vec<&str> = line.split_whitespace().collect();
        let [name, .., version, namespaced, _kind] = w[..] else {
            out.unparsed("api-resources", "a line has another form");
            continue;
        };
        let group = version.split_once('/').map_or("", |(g, _)| g);
        if !matches!(namespaced, "true" | "false") || !object_name(name) || !(group.is_empty() || object_name(group)) {
            out.unparsed("api-resources", "a line has another form");
            continue;
        }
        rows += 1;
        if !BUILT_IN.contains(&group) {
            groups.entry(group).or_default().insert(name);
        }
    }
    if rows == 0 {
        out.incomplete("the list of resources is empty");
    }
    for (group, names) in groups {
        out.read(format!("k8s.api[{group}].kinds"), Value::List(names.into_iter().map(str::to_string).collect()));
    }
    finish(K8S_API, out, secrets)
}

// ---- K5

/// `k8s.ns.count`, and `ns[<name>].exists` of the namespaces in `scope`. The other names are not kept.
pub fn parse_namespaces(output: &str, exit_code: Option<i32>, scope: &[String]) -> ParseResult {
    let mut out = start(K8S_NAMESPACES, output, exit_code);
    let names: BTreeSet<&str> = output.lines().filter_map(|l| l.trim().strip_prefix("namespace/")).collect();
    if names.is_empty() {
        out.incomplete("the list of namespaces is empty");
    }
    // Half a list has neither a count nor an absence.
    if out.incomplete.is_none() {
        out.read("k8s.ns.count", Value::Int(names.len() as i64));
        for n in scope {
            out.read(format!("ns[{n}].exists"), Value::Bool(names.contains(n.as_str())));
        }
    }
    finish(K8S_NAMESPACES, out, Vec::new())
}

// ---- K6

/// The facts of one namespace: `ns[<ns>].workload[<kind>/<name>]` (images without digests), `.containers`, `.owner`, and
/// `ns[<ns>].workload_count`. `argocd`: the cluster has Argo CD, so the label `app.kubernetes.io/instance` alone may be
/// its mark; other tools write it too, so that owner is to be confirmed.
pub fn parse_workloads(output: &str, exit_code: Option<i32>, namespace: &str, argocd: bool) -> ParseResult {
    let (text, secrets) = redacted(output);
    let mut out = start(K8S_WORKLOADS, output, exit_code);
    let mut total = None;
    let mut rows = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(n) = line.strip_prefix("end ") {
            total = n.trim().parse::<usize>().ok();
            continue;
        }
        rows += 1;
        if !workload(line, namespace, argocd, &mut out) {
            out.unparsed("workload", "a workload has a name or a form that is not expected; it was left out");
        }
    }
    match total {
        None => out.incomplete("the end of the list is missing"),
        Some(n) if n > rows => out.incomplete(format!("only the first {rows} of {n} workloads were read")),
        Some(_) => {}
    }
    // Without the right to list a kind `kubectl` leaves it out, prints the end mark and ends with 1: no count then.
    if let Some(n) = total.filter(|_| exit_code == Some(0)) {
        out.read(format!("ns[{namespace}].workload_count"), Value::Int(n as i64));
    }
    finish(K8S_WORKLOADS, out, secrets)
}

fn workload(line: &str, namespace: &str, argocd: bool, out: &mut Out) -> bool {
    let cells: Vec<&str> = line.split('\t').collect();
    let [kind, name, containers, images, marks @ ..] = &cells[..] else { return false };
    let short = match unquoted(kind) {
        Some("Deployment") => "deploy",
        Some("StatefulSet") => "sts",
        Some("DaemonSet") => "ds",
        Some("CronJob") => "cronjob",
        _ => return false,
    };
    let Some(name) = unquoted(name).filter(|n| object_name(n)) else { return false };
    let key = format!("ns[{namespace}].workload[{short}/{name}]");
    if marks.len() != MARKS.len() || key.len() + ".containers".len() > MAX_KEY_BYTES {
        return false;
    }
    let list = |cell: &str, keep: &dyn Fn(&str) -> Option<String>| cell.split_terminator(',').filter_map(unquoted).filter_map(keep).collect::<Vec<_>>();
    let mut images = list(images, &|i| {
        let i = i.split('@').next().unwrap_or("");
        word(i, b"._/:-", MAX_LIST_ITEM_BYTES).then(|| i.to_string())
    });
    images.dedup();
    // The count says that the workload exists even when its image has no form that can be kept.
    out.read(key.clone(), if images.is_empty() { Value::text("unknown image") } else { Value::List(images) });
    out.read(format!("{key}.containers"), Value::List(list(containers, &|c| object_name(c).then(|| c.to_string()))));

    let mark = |i: usize| unquoted(marks[i]).filter(|m| word(m, b"-._", 253));
    let pair = |name: usize, ns: usize| mark(name).map(|n| format!("{}/{n}", mark(ns).unwrap_or(namespace)));
    // `<application>:<group>/<kind>:<namespace>/<name>`; a copy of the object keeps the mark of the original, so it counts
    // only for the object it names.
    let tracked = unquoted(marks[0]).and_then(|t| {
        let (app, rest) = t.split_once(':')?;
        (word(app, b"-._", 253) && rest.ends_with(&format!(":{namespace}/{name}"))).then_some(app)
    });
    let owner = format!("{key}.owner");
    if let Some(app) = tracked {
        out.read(owner, Value::text(format!("argocd:{app}")));
    } else if let Some(o) = pair(2, 3) {
        out.read(owner, Value::text(format!("flux:{o}")));
    } else if let Some(o) = pair(4, 5) {
        out.read(owner, Value::text(format!("flux-helm:{o}")));
    } else if let Some(release) = mark(6) {
        out.read(owner, Value::text(format!("helm:{release}")));
    } else if let Some(app) = mark(1).filter(|_| argocd) {
        out.unsure(owner, Value::text(format!("argocd:{app}")));
    }
    true
}

// ---- shared

fn redacted(output: &str) -> (String, Vec<SecretHit>) {
    let r = partnerit_secrets::RedactionContext::new().redact(output);
    let hits = r.hits.iter().map(|h| SecretHit { rule: h.rule.id().to_string(), kind: h.rule.kind().to_string(), key: None, format: h.format }).collect();
    (util::normalize(&r.text), hits)
}

fn start(id: &str, output: &str, exit_code: Option<i32>) -> Out {
    let mut out = Out::default();
    if cluster_collector(id).is_some_and(|c| output.len() >= c.max_output_bytes) {
        out.incomplete("the output reached its bound and was probably cut");
    }
    if let Some(code) = exit_code.filter(|c| *c != 0) {
        out.incomplete(format!("the command ended with exit code {code}"));
    }
    out
}

fn finish(id: &str, out: Out, secrets: Vec<SecretHit>) -> ParseResult {
    ParseResult { collector: id.to_string(), complete: out.incomplete.is_none(), facts: out.facts, unparsed: out.unparsed, secrets }
}
