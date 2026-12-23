//! Dangerous commands of the cluster and cloud command lines: `kubectl` (also `oc`, `k3s kubectl`, `microk8s kubectl`,
//! `minikube kubectl`), `helm`, `aws`, `eksctl`, and the plainly destructive ones of `az`, `gcloud` and `gsutil`.
//!
//! The port's own (owner's decision, 2026-12-16, job-iwj4.2). Deliberate difference from the harness: neither the
//! drivers' expressions (`tmux.sh`, `rdp.sh`) nor blast-radius know these tools, so there `kubectl delete namespace shop`
//! passes. The rules are judged by structure, not by an expression in `port-patterns.tsv`, because what decides is the
//! verb after any number of options (`kubectl -n shop --context prod delete …`), and because an expression would also
//! hold a text that only names the command (`echo`, `grep`, a commit message). The original classifiers
//! ([`crate::posix::classify_segments`], [`crate::powershell::ps_classify`]) stay as they were, so the differential tests
//! compare them unchanged; [`crate::guard`] adds the risks of this module.
//!
//! The command word is found by [`crate::detect`], the scanner of the local hook: it sees through `sudo`, `env X=Y`,
//! `xargs`, `timeout`, `sh -c '…'`, `find -exec`, substitutions, loops, lists, full paths, a variable assigned in the
//! same line, and on Windows through PowerShell and `cmd`.
//!
//! What is held, and what is deliberately not:
//! - a command that only shows what it would do (`--dry-run`, `--dry-run=client|server`, `--dryrun`, `--help`, `aws …
//!   --generate-cli-skeleton`) is never held; `--dry-run=none` and `--no-dry-run` are real runs;
//! - `kubectl`: see [`kubectl`]; every `delete` is held, also of one pod: the text does not tell whether a controller
//!   would create it again;
//! - `helm`: see [`helm`];
//! - `aws`: a rule by the verb of the operation ([`AWS_VERBS`]) with named exceptions ([`aws_verb_is_harmless`]), single
//!   operations ([`AWS_OPERATIONS`]), and options that stop, unprotect or open something to the world;
//! - not held: what another command puts back in full (`kubectl cordon`, `aws … detach-*`, `revoke-*`, `cancel-*`,
//!   `failover-*`), and changes of local configuration (`kubectl config delete-context`, `helm repo remove`).
//!
//! Limits: an alias other than `k`, a function or a variable that the line does not define, a script file, text that
//! another program than `echo` or `printf` pipes into a shell, a manifest or a policy in a file, an `aws` alias from its
//! configuration, a container image that carries the tool (`docker run bitnami/kubectl delete …`), and other clients of
//! the same interfaces (Terraform, k9s, an SDK).

mod contexts;
mod reveal;

use std::cell::RefCell;

use partnerit_patterns::posix::destructive_rule;

use crate::detect::{detect_risks, Dialect};
use crate::posix::{classify_segments, PosixRisk};
use crate::shell::{Segment, Word};

pub use contexts::{kube_commands, Choice, KubeCommand};
pub(crate) use reveal::{field_matches, reveals, Found, Form, Reveal};

/// The tool a command belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudTool {
    Kubectl,
    Helm,
    Aws,
    Eksctl,
    Az,
    Gcloud,
    Gsutil,
}

impl CloudTool {
    pub fn name(self) -> &'static str {
        match self {
            CloudTool::Kubectl => "kubectl",
            CloudTool::Helm => "helm",
            CloudTool::Aws => "aws",
            CloudTool::Eksctl => "eksctl",
            CloudTool::Az => "az",
            CloudTool::Gcloud => "gcloud",
            CloudTool::Gsutil => "gsutil",
        }
    }
}

/// What the command would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudEffect {
    /// Deletes objects.
    Delete,
    /// Stops or restarts something that runs (also scaling to zero).
    Stop,
    /// Ends the pods of a node.
    Evict,
    /// Deletes and creates again instead of changing in place.
    Replace,
    /// Puts an earlier version, or the default values, in place of the present state.
    Rollback,
    /// Turns off a protection, a backup or a log.
    Unprotect,
    /// Opens something to everyone on the internet.
    Public,
    /// Runs a command inside a container that the rules for shell commands would hold.
    RunInside,
}

impl CloudEffect {
    /// Stable name (the window translates by it).
    pub fn name(self) -> &'static str {
        match self {
            CloudEffect::Delete => "delete",
            CloudEffect::Stop => "stop",
            CloudEffect::Evict => "evict",
            CloudEffect::Replace => "replace",
            CloudEffect::Rollback => "rollback",
            CloudEffect::Unprotect => "unprotect",
            CloudEffect::Public => "public",
            CloudEffect::RunInside => "run_inside",
        }
    }

    /// The risk kind, for the audit log and the agent.
    pub fn kind(self) -> &'static str {
        match self {
            CloudEffect::Delete => "cloud-delete",
            CloudEffect::Stop => "cloud-stop",
            CloudEffect::Evict => "cloud-evict",
            CloudEffect::Replace => "cloud-replace",
            CloudEffect::Rollback => "cloud-rollback",
            CloudEffect::Unprotect => "cloud-unprotect",
            CloudEffect::Public => "cloud-public",
            CloudEffect::RunInside => "cloud-run-inside",
        }
    }
}

/// What a command acts in: the part of its target that decides "which cluster" and "which account".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Context,
    Cluster,
    Kubeconfig,
    Namespace,
    /// `-A`: every namespace (no value).
    AllNamespaces,
    /// No namespace on the command line, but a manifest (`-f`, `-k`) that may name one (no value).
    ManifestNamespace,
    Profile,
    Region,
    Subscription,
    ResourceGroup,
    Project,
}

impl Scope {
    /// Stable name (the window translates by it).
    pub fn name(self) -> &'static str {
        match self {
            Scope::Context => "context",
            Scope::Cluster => "cluster",
            Scope::Kubeconfig => "kubeconfig",
            Scope::Namespace => "namespace",
            Scope::AllNamespaces => "all_namespaces",
            Scope::ManifestNamespace => "manifest_namespace",
            Scope::Profile => "profile",
            Scope::Region => "region",
            Scope::Subscription => "subscription",
            Scope::ResourceGroup => "resource_group",
            Scope::Project => "project",
        }
    }
}

/// What a person should know about deleting this kind of object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Warning {
    /// A namespace goes with everything in it.
    Namespace,
    /// A custom resource definition goes with every object of its kind.
    CustomResourceDefinition,
    /// A volume or its claim may go with its data.
    Volume,
}

impl Warning {
    pub fn name(self) -> &'static str {
        match self {
            Warning::Namespace => "namespace",
            Warning::CustomResourceDefinition => "crd",
            Warning::Volume => "volume",
        }
    }
}

/// A command that waits for a person's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudRisk {
    pub tool: CloudTool,
    /// The operation as a person names it: `delete`, `ec2 terminate-instances`, `scale --replicas=0`.
    pub action: String,
    pub effect: CloudEffect,
    /// What the command line names: `namespace shop`, `-f app.yaml`, `s3://bucket/x`.
    pub objects: Vec<String>,
    /// Where it acts; `None` is "not named, so the current one".
    pub scopes: Vec<(Scope, Option<String>)>,
    pub warning: Option<Warning>,
    /// A command that shows the effect, or what is there now, and is not held; `None` when there is none.
    pub preview: Option<String>,
}

impl CloudRisk {
    /// What is shown to the person who decides: `kubectl delete`.
    pub fn label(&self) -> String {
        format!("{} {}", self.tool.name(), self.action)
    }
}

/// Programs of this module by the last component of the command word. `k` is the usual alias of `kubectl`: an alias is
/// not known in general, but no common program has this name, and the rules look at the verb anyway.
fn tool_of(base: &str) -> Option<CloudTool> {
    Some(match base {
        "kubectl" | "oc" | "k" => CloudTool::Kubectl,
        "helm" | "helm3" => CloudTool::Helm,
        "aws" => CloudTool::Aws,
        "eksctl" => CloudTool::Eksctl,
        "az" => CloudTool::Az,
        "gcloud" => CloudTool::Gcloud,
        "gsutil" => CloudTool::Gsutil,
        _ => return None,
    })
}

/// Whether a command word is one of these tools. The migration rule of [`crate::posix`] skips them.
pub(crate) fn is_cloud_tool(command: &str) -> bool {
    tool_of(basename(command)).is_some()
}

/// The dangerous commands of a command line, in order of appearance.
pub fn cloud_risks(line: &str, dialect: Dialect) -> Vec<CloudRisk> {
    risks_at(line, dialect, 0)
}

/// How many commands inside commands (`kubectl exec … -- kubectl exec …`) are followed; a deeper one is held unread.
const MAX_NESTING: usize = 4;
const MAX_OBJECTS: usize = 20;
const MAX_OBJECT_CHARS: usize = 200;

/// What earlier commands of the same line chose (`kubectl config use-context prod && kubectl delete …`).
#[derive(Default)]
struct Chosen {
    context: Option<String>,
    namespace: Option<String>,
}

fn risks_at(line: &str, dialect: Dialect, depth: usize) -> Vec<CloudRisk> {
    let found: RefCell<Vec<CloudRisk>> = RefCell::new(Vec::new());
    let chosen = RefCell::new(Chosen::default());
    detect_risks(line, dialect, &|words| {
        // A command that runs its arguments on another machine: the rules apply there too. `ssh` from inside an SSH
        // session is read here; the agent's own shell may not run `ssh` at all.
        if let Some(inner) = carried(words) {
            let inner = if depth < MAX_NESTING { risks_at(&inner, Dialect::Posix, depth + 1) } else { Vec::new() };
            let label = inner.first().map(CloudRisk::label)?;
            found.borrow_mut().extend(inner);
            return Some(label);
        }
        let risk = command(words, line, &mut chosen.borrow_mut(), depth)?;
        let label = risk.label();
        found.borrow_mut().push(risk);
        Some(label)
    });
    // A Windows line is read as a POSIX line and as PowerShell, which may split the words differently (`{ helm uninstall
    // $n }`, `-ArgumentList 'delete','ns'`). Commands that name the same things are one; the later reading, the
    // PowerShell one, stays.
    let named = |r: &CloudRisk| {
        let words = r.objects.iter().filter(|o| o.ends_with(|c: char| c.is_alphanumeric() || c == '$' || c == '*' || c == '/'));
        words.flat_map(|o| o.chars()).filter(|c| c.is_alphanumeric()).collect::<String>()
    };
    // The same object in another context or account is another command.
    let places = |r: &CloudRisk| r.scopes.iter().filter(|(_, v)| v.is_some()).cloned().collect::<Vec<_>>();
    let mut out: Vec<CloudRisk> = Vec::new();
    for r in found.into_inner().into_iter().map(trim_objects) {
        let twin = out.iter_mut().find(|o| {
            let same = o.objects == r.objects && o.scopes == r.scopes;
            let read_twice = || dialect == Dialect::Windows && named(o) == named(&r) && !named(&r).is_empty() && places(o) == places(&r);
            (o.tool, &o.action) == (r.tool, &r.action) && (same || read_twice())
        });
        match twin {
            Some(o) => *o = r,
            None => out.push(r),
        }
    }
    out
}

/// The risk with at most [`MAX_OBJECTS`] objects of a bounded length.
fn trim_objects(mut r: CloudRisk) -> CloudRisk {
    r.objects.truncate(MAX_OBJECTS);
    for o in &mut r.objects {
        if o.chars().count() > MAX_OBJECT_CHARS {
            *o = o.chars().take(MAX_OBJECT_CHARS).chain(['…']).collect();
        }
    }
    r
}

fn basename(w: &str) -> &str {
    w.rsplit('/').next().unwrap_or(w)
}

/// The command line that `ssh HOST …` or `docker exec CONTAINER …` passes on.
fn carried(words: &[&str]) -> Option<String> {
    let (skip, shorts, longs): (usize, &str, &[&str]) = match basename(words.first()?) {
        "ssh" => (1, "BbcDEeFIiJLlmOoPpQRSWw", &[]),
        "docker" | "podman" | "nerdctl" if words.get(1) == Some(&"exec") => (2, "euw", &["env", "env-file", "user", "workdir", "detach-keys"]),
        _ => return None,
    };
    let mut i = skip;
    while let Some(w) = words.get(i).filter(|w| w.starts_with('-') && w.len() > 1) {
        i += 1;
        let takes_next = match w.strip_prefix("--") {
            Some("") => break,
            Some(long) => longs.contains(&long),
            // The value is the next word when the letter is the last of its group.
            None => w[1..].char_indices().find(|(_, c)| shorts.contains(*c)).is_some_and(|(at, c)| at + c.len_utf8() == w.len() - 1),
        };
        i += usize::from(takes_next);
    }
    let rest = words.get(i + 1..).filter(|r| !r.is_empty())?;
    // ssh hands a text to the remote shell; docker runs the words as they are.
    Some(if skip == 1 { rest.join(" ") } else { quoted(rest) })
}

/// The words as a POSIX command line that splits into the same words.
fn quoted(words: &[&str]) -> String {
    words.iter().map(|w| format!("'{}'", w.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ")
}

/// What the rules for shell commands hold in a command that runs inside a container: the label of the risk, or the
/// rule. Like the command behind `ssh`, it is judged by the classifier, by the destructive expressions and by the rules
/// of this module.
fn held_inside(line: &str, depth: usize) -> Option<String> {
    if depth >= MAX_NESTING {
        return Some("a command nested too deep to read".into());
    }
    let label = RefCell::new(None);
    let unread = detect_risks(line, Dialect::Posix, &|words| {
        let segment = Segment { words: words.iter().map(|w| Word::plain(w)).collect(), sep: None };
        let risk = classify_segments(&[segment]).first().map(|r| r.label());
        let risk = risk.or_else(|| command(words, line, &mut Chosen::default(), depth + 1).map(|r| r.label()))?;
        label.borrow_mut().get_or_insert(risk.clone());
        Some(risk)
    });
    label.into_inner().or_else(|| destructive_rule(line).map(|r| format!("rule {r}"))).or_else(|| unread.then(|| PosixRisk::Unread.label()))
}

/// The tool that a simple command runs, and the tool's arguments.
fn tool_and_args<'a, 'w>(words: &'a [&'w str]) -> Option<(CloudTool, &'a [&'w str])> {
    let base = basename(words.first()?);
    let second = words.get(1).copied();
    // Distributions that carry the client as a subcommand.
    let carrier: Option<(CloudTool, usize)> = match (base, second) {
        ("k3s" | "microk8s" | "k0s" | "minikube", Some("kubectl")) => Some((CloudTool::Kubectl, 2)),
        ("microk8s", Some("helm" | "helm3")) => Some((CloudTool::Helm, 2)),
        ("microk8s.kubectl", _) => Some((CloudTool::Kubectl, 1)),
        ("microk8s.helm" | "microk8s.helm3", _) => Some((CloudTool::Helm, 1)),
        _ => None,
    };
    let (tool, skip) = carrier.or_else(|| tool_of(base).map(|t| (t, 1)))?;
    let mut args = &words[skip..];
    // `minikube kubectl -- delete pod x`
    if skip == 2 && args.first() == Some(&"--") {
        args = &args[1..];
    }
    Some((tool, args))
}

/// One simple command, from its command word on.
fn command(words: &[&str], line: &str, chosen: &mut Chosen, depth: usize) -> Option<CloudRisk> {
    match (basename(words.first()?), words.get(1)) {
        ("kubectx", Some(name)) if !name.starts_with('-') => {
            chosen.context = Some(name.to_string());
            return None;
        }
        ("kubens", Some(name)) if !name.starts_with('-') => {
            chosen.namespace = Some(name.to_string());
            return None;
        }
        _ => {}
    }
    let (tool, args) = tool_and_args(words)?;
    match tool {
        CloudTool::Kubectl => kubectl(args, line, chosen, depth),
        CloudTool::Helm => helm(args, line, chosen),
        CloudTool::Aws => aws(args, line, depth),
        CloudTool::Eksctl => eksctl(args, line),
        CloudTool::Az => az(args),
        CloudTool::Gcloud => gcloud(args, line),
        CloudTool::Gsutil => gsutil(args),
    }
}

// ---- options ------------------------------------------------------------------------------------

/// A command line in the style of Go's `pflag`: options anywhere, `--name value`, `--name=value`, `-n value`, `-nvalue`.
struct Parsed<'a> {
    /// The words that are not options, with their index.
    positional: Vec<(usize, &'a str)>,
    /// Long names (short options by their long name).
    options: Vec<(String, Option<&'a str>)>,
    /// What follows `--`.
    rest: Option<&'a [&'a str]>,
}

impl<'a> Parsed<'a> {
    /// `shorts`: letter, long name, whether it takes a value.
    fn new(words: &'a [&'a str], with_value: &[&str], shorts: &[(char, &str, bool)]) -> Parsed<'a> {
        let mut p = Parsed { positional: Vec::new(), options: Vec::new(), rest: None };
        let mut i = 0;
        while i < words.len() {
            let w = words[i];
            i += 1;
            if w == "--" {
                p.rest = Some(&words[i..]);
                break;
            }
            if let Some(long) = w.strip_prefix("--") {
                match long.split_once('=') {
                    Some((name, value)) => p.options.push((name.into(), Some(value))),
                    None if with_value.contains(&long) => {
                        p.options.push((long.into(), words.get(i).copied()));
                        i += 1;
                    }
                    None => p.options.push((long.into(), None)),
                }
            } else if w.len() > 1 && w.starts_with('-') {
                for (at, c) in w.char_indices().skip(1) {
                    let known = shorts.iter().find(|(s, ..)| *s == c);
                    let name = known.map_or_else(|| c.to_string(), |(_, long, _)| long.to_string());
                    if known.is_some_and(|(.., value)| *value) {
                        let attached = &w[at + c.len_utf8()..];
                        if attached.is_empty() {
                            p.options.push((name, words.get(i).copied()));
                            i += 1;
                        } else {
                            p.options.push((name, Some(attached.strip_prefix('=').unwrap_or(attached))));
                        }
                        break;
                    }
                    p.options.push((name, None));
                }
            } else {
                p.positional.push((i - 1, w));
            }
        }
        p
    }

    fn word(&self, n: usize) -> Option<&'a str> {
        self.positional.get(n).map(|(_, w)| *w)
    }

    /// The last one given counts, as in `pflag`.
    fn option(&self, name: &str) -> Option<Option<&'a str>> {
        self.options.iter().rev().find(|(n, _)| n == name).map(|(_, v)| *v)
    }

    fn value(&self, name: &str) -> Option<&'a str> {
        self.option(name).flatten()
    }

    /// A switch that is on (`--force`, `--force=true`, not `--force=false`).
    fn on(&self, name: &str) -> bool {
        self.option(name).is_some_and(|v| !matches!(v, Some("false" | "False" | "f" | "F" | "0")))
    }

    /// Whether the command changes nothing: `--help` or a dry run. Any other value (`none`, a variable) is a real run.
    fn harmless(&self) -> bool {
        self.on("help") || matches!(self.option("dry-run"), Some(None | Some("client" | "server" | "true")))
    }
}

/// A variable of the environment that the line itself sets: `KUBECONFIG=x kubectl …`, `env AWS_PROFILE=prod aws …`,
/// `$env:AWS_PROFILE = 'prod'; aws …`. Read from the text, so that it is found at any nesting; it only informs the person.
fn env_value(line: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(at) = line[from..].find(name).map(|p| p + from) {
        from = at + name.len();
        if line[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let Some(value) = line[from..].trim_start().strip_prefix('=') else { continue };
        let value = value.trim_start();
        let (value, end): (&str, &[char]) = match value.chars().next() {
            Some(q @ ('\'' | '"')) => (&value[1..], if q == '"' { &['"'] } else { &['\''] }),
            _ => (value, &[' ', '\t', '\n', ';', '&', '|', '\'', '"', ')']),
        };
        let value = &value[..value.find(end).unwrap_or(value.len())];
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

// ---- kubectl ------------------------------------------------------------------------------------

/// Options of kubectl that take the next word: the global ones and those of the verbs below (reference pages of
/// kubernetes.io, read 2026-12-16). `--cascade`, `--dry-run` and `--validate` take a value only after `=`.
const KUBECTL_VALUES: [&str; 53] = [
    "as", "as-group", "as-uid", "as-user-extra", "cache-dir", "certificate-authority", "client-certificate", "client-key", "cluster", "context",
    "kubeconfig", "kuberc", "log-backtrace-at", "log-dir", "log-file", "log-file-max-size", "namespace", "password", "profile", "profile-output",
    "request-timeout", "server", "stderrthreshold", "tls-server-name", "token", "user", "username", "v", "vmodule", "chunk-size", "container",
    "current-replicas", "field-manager", "field-selector", "filename", "grace-period", "kustomize", "output", "patch", "patch-file", "pod-selector",
    "raw", "replicas", "selector", "timeout", "to-revision", "type", "image", "copy-to", "target", "restart", "env", "overrides",
];

const KUBECTL_SHORTS: [(char, &str, bool); 12] = [
    ('n', "namespace", true),
    ('s', "server", true),
    ('v', "v", true),
    ('f', "filename", true),
    ('k', "kustomize", true),
    ('l', "selector", true),
    ('o', "output", true),
    ('p', "patch", true),
    ('c', "container", true),
    ('A', "all-namespaces", false),
    ('R', "recursive", false),
    ('h', "help", false),
];

/// Kinds without a namespace: for them the namespace of the command says nothing.
const CLUSTER_KINDS: [&str; 26] = [
    "namespace", "namespaces", "ns", "node", "nodes", "no", "persistentvolume", "persistentvolumes", "pv", "customresourcedefinition",
    "customresourcedefinitions", "crd", "crds", "clusterrole", "clusterroles", "clusterrolebinding", "clusterrolebindings", "storageclass",
    "storageclasses", "sc", "priorityclass", "priorityclasses", "ingressclass", "ingressclasses", "project", "projects",
];

/// `kubectl`, with the rules:
/// - `delete` (everything; a namespace, a custom resource definition and a volume get a warning);
/// - `drain`, and `taint … :NoExecute`, which ends the pods of the node;
/// - `scale --replicas=0`, also as a `patch` with `"replicas":0`;
/// - `replace --force`, `apply --force` and `debug --replace`, which delete first; `replace --raw …/finalize`;
/// - `apply --prune`, which deletes what the manifests no longer name;
/// - `rollout undo`;
/// - a `patch` that takes finalizers away;
/// - `exec`, `debug` and `run` (and `oc rsh`) when the command inside would be held in a shell.
///
/// Not held: `apply`, `create`, `edit`, `rollout restart`, `set`, `label`, `annotate`, `cordon`, `cp`, `port-forward`, and
/// `kubectl config …`, which changes a local file.
fn kubectl(words: &[&str], line: &str, chosen: &mut Chosen, depth: usize) -> Option<CloudRisk> {
    let p = Parsed::new(words, &KUBECTL_VALUES, &KUBECTL_SHORTS);
    // `oc adm drain`
    let at = usize::from(p.word(0) == Some("adm"));
    let verb = p.word(at)?;
    let sub = p.word(at + 1);
    if verb == "config" {
        match sub {
            Some("use-context") => chosen.context = p.word(at + 2).map(String::from),
            Some("set-context") if p.on("current") => chosen.namespace = p.value("namespace").map(String::from),
            _ => {}
        }
        return None;
    }
    if p.harmless() {
        return None;
    }
    let dry = |action: &str| Some(format!("kubectl {action} … --dry-run=server"));
    let mut names = at + 1;
    let (action, effect, preview): (String, CloudEffect, Option<String>) = match verb {
        "delete" => ("delete".into(), CloudEffect::Delete, dry("delete")),
        "drain" => ("drain".into(), CloudEffect::Evict, dry("drain")),
        // `key=value:NoExecute` adds the taint, `key:NoExecute-` removes it.
        "taint" if p.positional.iter().any(|(_, w)| w.ends_with(":NoExecute")) => ("taint … NoExecute".into(), CloudEffect::Evict, dry("taint")),
        "scale" if p.value("replicas") == Some("0") => ("scale --replicas=0".into(), CloudEffect::Stop, dry("scale")),
        "replace" if p.on("force") => ("replace --force".into(), CloudEffect::Replace, Some("kubectl diff …".into())),
        "replace" if p.value("raw").is_some_and(|r| r.trim_end_matches('/').ends_with("/finalize")) => {
            ("replace --raw …/finalize".into(), CloudEffect::Delete, Some("kubectl get … -o yaml".into()))
        }
        "apply" if p.on("prune") => ("apply --prune".into(), CloudEffect::Delete, Some("kubectl diff --prune …".into())),
        "apply" if p.on("force") => ("apply --force".into(), CloudEffect::Replace, Some("kubectl diff …".into())),
        "rollout" if sub == Some("undo") => {
            names += 1;
            ("rollout undo".into(), CloudEffect::Rollback, Some("kubectl rollout history …".into()))
        }
        "rollback" => ("rollback".into(), CloudEffect::Rollback, Some("oc rollout history …".into())),
        // `oc adm prune` only reports without `--confirm`.
        "prune" if at == 1 && p.on("confirm") => {
            names += 1;
            (format!("adm prune {}", sub.unwrap_or("…")), CloudEffect::Delete, Some("oc adm prune … (without --confirm)".into()))
        }
        "patch" => {
            let patch: String = p.value("patch")?.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '\\')).collect();
            if patch.contains("finalizers") && (patch.contains("op:remove") || patch.contains("finalizers:null") || patch.contains("[]")) {
                ("patch (removes finalizers)".into(), CloudEffect::Delete, Some("kubectl get … -o yaml".into()))
            } else if ["replicas:0", "/replicas,value:0"].iter().any(|z| patch.split(z).nth(1).is_some_and(|after| !after.starts_with(|c: char| c.is_ascii_digit()))) {
                ("patch replicas: 0".into(), CloudEffect::Stop, dry("patch"))
            } else {
                return None;
            }
        }
        "debug" if p.on("replace") && p.option("copy-to").is_some() => ("debug --replace".into(), CloudEffect::Replace, None),
        "exec" | "rsh" | "debug" | "run" => {
            // Without `--`, older versions and `oc` take the command after the pod.
            let legacy = || p.positional.get(at + 2).filter(|_| matches!(verb, "exec" | "rsh")).map(|(i, _)| &words[*i..]);
            let inner = p.rest.or_else(legacy)?;
            let what = held_inside(&quoted(inner), depth)?;
            (format!("{verb} … -- {what}"), CloudEffect::RunInside, None)
        }
        _ => return None,
    };

    // What the line names: `TYPE NAME…`, `TYPE/NAME…`, manifests, selectors.
    let mut objects = Vec::new();
    let inside = effect == CloudEffect::RunInside;
    let named: Vec<&str> = p.positional.iter().skip(names).map(|(_, w)| *w).take(if inside { 1 } else { usize::MAX }).collect();
    let node_verb = matches!(verb, "drain" | "taint");
    let mut kind = named.first().map(|w| w.split('/').next().unwrap_or(w)).filter(|_| !inside && !node_verb);
    match named.split_first() {
        Some((first, rest)) if !inside && !node_verb && !first.contains('/') => {
            if rest.is_empty() {
                objects.push(first.to_string());
            }
            objects.extend(rest.iter().map(|n| if n.contains('/') && !n.contains("$(") { n.to_string() } else { format!("{first} {n}") }));
        }
        _ => objects.extend(named.iter().map(|w| w.to_string())),
    }
    // The PowerShell reading ends a word at the parenthesis of `$(…)`.
    for o in &mut objects {
        if o.ends_with('$') {
            o.push_str("(…)");
        }
    }
    for (name, short) in [("filename", "-f"), ("kustomize", "-k"), ("selector", "-l"), ("field-selector", "--field-selector"), ("raw", "--raw")] {
        objects.extend(p.options.iter().filter(|(n, _)| n == name).filter_map(|(_, v)| v.map(|v| format!("{short} {v}"))));
    }
    if !inside {
        objects.extend(["all", "force", "delete-emptydir-data", "disable-eviction"].iter().filter(|o| p.on(o)).map(|o| format!("--{o}")));
    }

    let kinds: Vec<String> = kind.take().unwrap_or("").split(',').map(|k| k.split('.').next().unwrap_or(k).to_ascii_lowercase()).collect();
    let has = |list: &[&str]| kinds.iter().any(|k| list.contains(&k.as_str()));
    let warning = if effect != CloudEffect::Delete {
        None
    } else if has(&["namespace", "namespaces", "ns", "project", "projects"]) {
        Some(Warning::Namespace)
    } else if has(&["customresourcedefinition", "customresourcedefinitions", "crd", "crds"]) {
        Some(Warning::CustomResourceDefinition)
    } else if has(&["persistentvolume", "persistentvolumes", "pv", "persistentvolumeclaim", "persistentvolumeclaims", "pvc"]) {
        Some(Warning::Volume)
    } else {
        None
    };

    let mut scopes = vec![(Scope::Context, p.value("context").map(String::from).or(chosen.context.clone()))];
    scopes.extend(p.value("cluster").or(p.value("server")).map(|v| (Scope::Cluster, Some(v.to_string()))));
    scopes.extend(p.value("kubeconfig").map(String::from).or_else(|| env_value(line, "KUBECONFIG")).map(|v| (Scope::Kubeconfig, Some(v))));
    if p.on("all-namespaces") {
        scopes.push((Scope::AllNamespaces, None));
    } else if !(node_verb || (!kinds.is_empty() && kinds.iter().all(|k| CLUSTER_KINDS.contains(&k.as_str())))) {
        match p.value("namespace").map(String::from).or(chosen.namespace.clone()) {
            None if p.option("filename").or(p.option("kustomize")).is_some() => scopes.push((Scope::ManifestNamespace, None)),
            named => scopes.push((Scope::Namespace, named)),
        }
    }
    Some(CloudRisk { tool: CloudTool::Kubectl, action, effect, objects, scopes, warning, preview })
}

// ---- helm ---------------------------------------------------------------------------------------

/// Options of helm that take the next word: the global ones and those of the verbs below (helm.sh, Helm 4, read
/// 2026-12-16). `--dry-run` and `--wait` take a value only after `=`.
const HELM_VALUES: [&str; 38] = [
    "burst-limit", "color", "colour", "content-cache", "kube-apiserver", "kube-as-group", "kube-as-user", "kube-ca-file", "kube-context",
    "kube-tls-server-name", "kube-token", "kubeconfig", "namespace", "qps", "registry-config", "repository-cache", "repository-config", "ca-file",
    "cascade", "cert-file", "description", "history-max", "key-file", "keyring", "labels", "output", "password", "post-renderer",
    "post-renderer-args", "repo", "server-side", "set", "set-file", "set-json", "set-string", "timeout", "values", "version",
];

/// `helm`: `uninstall` (`delete`, `del`, `un`), `rollback`, and `upgrade` that replaces objects by deleting them
/// (`--force` up to Helm 3, `--force-replace` in Helm 4) or drops the release's values (`--reset-values` without
/// `--values`; with a values file the new values are all in the command, which is an ordinary upgrade).
///
/// Not held: `upgrade` and `install` otherwise, `--force-conflicts` (changes in place), `helm repo remove` and `helm
/// plugin uninstall` (local files).
fn helm(words: &[&str], line: &str, chosen: &Chosen) -> Option<CloudRisk> {
    let shorts = [('n', "namespace", true), ('f', "values", true), ('l', "labels", true), ('o', "output", true), ('i', "install", false), ('h', "help", false)];
    let p = Parsed::new(words, &HELM_VALUES, &shorts);
    if p.harmless() {
        return None;
    }
    let (action, effect, preview) = match p.word(0)? {
        "uninstall" | "delete" | "del" | "un" => ("uninstall", CloudEffect::Delete, "helm uninstall … --dry-run"),
        "rollback" => ("rollback", CloudEffect::Rollback, "helm history …"),
        "upgrade" if p.on("force") || p.on("force-replace") => ("upgrade --force", CloudEffect::Replace, "helm upgrade … --dry-run=server"),
        "upgrade" if p.on("reset-values") && p.option("values").is_none() => ("upgrade --reset-values", CloudEffect::Rollback, "helm get values …"),
        _ => return None,
    };
    let named = if action == "uninstall" { usize::MAX } else { 1 };
    let objects = p.positional.iter().skip(1).take(named).map(|(_, w)| format!("release {w}")).collect();
    let env = |n| env_value(line, n);
    let mut scopes = vec![(Scope::Context, p.value("kube-context").map(String::from).or_else(|| env("HELM_KUBECONTEXT")).or(chosen.context.clone()))];
    scopes.extend(p.value("kube-apiserver").map(|v| (Scope::Cluster, Some(v.to_string()))));
    scopes.extend(p.value("kubeconfig").map(String::from).or_else(|| env("KUBECONFIG")).map(|v| (Scope::Kubeconfig, Some(v))));
    scopes.push((Scope::Namespace, p.value("namespace").map(String::from).or_else(|| env("HELM_NAMESPACE")).or(chosen.namespace.clone())));
    Some(CloudRisk { tool: CloudTool::Helm, action: action.into(), effect, objects, scopes, warning: None, preview: Some(preview.into()) })
}

// ---- aws ----------------------------------------------------------------------------------------

/// Global options of the AWS CLI that take the next word (`awscli/data/cli.json`, version 2, read 2026-12-16).
const AWS_VALUES: [&str; 11] = [
    "endpoint-url", "output", "query", "profile", "region", "color", "ca-bundle", "cli-read-timeout", "cli-connect-timeout", "cli-binary-format",
    "cli-error-format",
];

/// Verbs (the first part of an operation's name, or the second after `batch-`) that destroy, stop or switch off. Checked
/// against the operations of all services in botocore 1.45.1.
const AWS_VERBS: [(&str, CloudEffect); 8] = [
    ("delete", CloudEffect::Delete),
    ("terminate", CloudEffect::Delete),
    ("deregister", CloudEffect::Delete),
    ("remove", CloudEffect::Delete),
    ("purge", CloudEffect::Delete),
    ("stop", CloudEffect::Stop),
    ("reboot", CloudEffect::Stop),
    ("disable", CloudEffect::Unprotect),
];

/// Operations whose verb alone does not tell that nothing brings the old state back.
const AWS_OPERATIONS: [(&str, CloudEffect); 13] = [
    ("schedule-key-deletion", CloudEffect::Delete),
    ("close-account", CloudEffect::Delete),
    ("leave-organization", CloudEffect::Delete),
    ("dispose-package-versions", CloudEffect::Delete),
    ("detach-and-delete-s3-access-point", CloudEffect::Delete),
    ("reset-graph", CloudEffect::Delete),
    ("release-address", CloudEffect::Delete),
    ("release-hosts", CloudEffect::Delete),
    ("release-static-ip", CloudEffect::Delete),
    ("release-phone-number", CloudEffect::Delete),
    ("shutdown-gateway", CloudEffect::Stop),
    ("rollback-stack", CloudEffect::Rollback),
    ("backtrack-db-cluster", CloudEffect::Rollback),
];

/// Operations with a verb of [`AWS_VERBS`] that are everyday work: labels (`delete-tags`, `remove-tags-from-resource`,
/// `delete-object-tagging`), taking a processed message off a queue (`sqs delete-message`), throwing away a plan
/// (`cloudformation delete-change-set`), and ending one's own query, search or shell session (`logs stop-query`, `ssm
/// terminate-session`).
fn aws_verb_is_harmless(service: &str, operation: &str) -> bool {
    let parts: Vec<&str> = operation.split('-').collect();
    let labels = parts.iter().any(|p| matches!(*p, "tags" | "tagging"));
    let own = matches!(parts[0], "stop" | "terminate") && (parts.contains(&"query") || parts.contains(&"search") || parts.last() == Some(&"session"));
    let game = service.starts_with("gamelift");
    labels
        || (own && !game)
        || (service == "sqs" && matches!(operation, "delete-message" | "delete-message-batch"))
        || (service == "cloudformation" && operation == "delete-change-set")
}

/// Switches that turn a protection off wherever they appear (not in `create-*` and `run-*`, where the default is spelled
/// out for something new).
const AWS_UNPROTECT: [&str; 7] = [
    "no-deletion-protection",
    "no-deletion-protection-enabled",
    "no-enable-termination-protection",
    "no-disable-api-termination",
    "no-disable-api-stop",
    "no-enable-log-file-validation",
    "no-is-multi-region-trail",
];

/// Services without a region.
const AWS_GLOBAL: [&str; 7] = ["iam", "s3", "s3api", "route53", "cloudfront", "organizations", "sts"];

/// `aws`. An option takes every word up to the next option, as in the AWS CLI.
fn aws(words: &[&str], line: &str, depth: usize) -> Option<CloudRisk> {
    // SERVICE and OPERATION are the first two words that belong to no global option.
    let mut options: Vec<(&str, Vec<&str>)> = Vec::new();
    let mut plain: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        i += 1;
        let Some(name) = w.strip_prefix("--").filter(|n| !n.is_empty()) else {
            match options.last_mut() {
                // Before the operation, only a global option takes a value.
                Some((_, values)) if plain.len() >= 2 => values.push(w),
                _ => plain.push(w),
            }
            continue;
        };
        match name.split_once('=') {
            Some((n, v)) => options.push((n, vec![v])),
            None if AWS_VALUES.contains(&name) => {
                options.push((name, words.get(i).copied().into_iter().collect()));
                i += 1;
            }
            None => options.push((name, Vec::new())),
        }
    }
    let (service, operation) = (*plain.first()?, *plain.get(1)?);
    let option = |n: &str| options.iter().rev().find(|(name, _)| *name == n).map(|(_, v)| v.as_slice());
    let first = |n: &str| option(n).and_then(|v| v.first().copied());
    let last = |a: &str, b: &str| options.iter().rev().find(|(n, _)| *n == a || *n == b).is_some_and(|(n, _)| *n == a);
    if plain.contains(&"help") || last("dry-run", "no-dry-run") || option("dryrun").is_some() || option("generate-cli-skeleton").is_some() {
        return None;
    }
    let compact: String = words.iter().flat_map(|w| w.chars().chain([' '])).filter(|c| !matches!(c, '"' | '\'' | '\\')).collect::<String>().to_ascii_lowercase();
    let dense: String = compact.chars().filter(|c| !c.is_whitespace()).collect();

    let verb = operation.strip_prefix("batch-").unwrap_or(operation).split('-').next().unwrap_or("");
    let new = matches!(verb, "create" | "run");
    let mut action = format!("{service} {operation}");
    let mut preview = format!("aws {service} describe-… | list-… | get-…");
    let found = |action: &mut String, what: &str, effect: CloudEffect| {
        action.push_str(what);
        Some(effect)
    };
    let effect = if service == "s3" {
        preview = "aws s3 ls …".into();
        match operation {
            "rb" => Some(CloudEffect::Delete),
            "rm" if option("recursive").is_some() => {
                preview = "aws s3 rm … --dryrun".into();
                found(&mut action, " --recursive", CloudEffect::Delete)
            }
            "sync" if option("delete").is_some() => {
                preview = "aws s3 sync … --dryrun".into();
                found(&mut action, " --delete", CloudEffect::Delete)
            }
            _ => None,
        }
    } else if matches!(operation, "execute-command") && service == "ecs" {
        // Like `kubectl exec`: judged by the command inside.
        let inner = option("command")?.join(" ");
        let what = held_inside(&inner, depth)?;
        found(&mut action, &format!(" … {what}"), CloudEffect::RunInside)
    } else if (service, operation) == ("ssm", "send-command") {
        // The commands are in a parameter in one of several notations, so only the destructive expressions are used.
        let rule = destructive_rule(&option("parameters")?.join(" "))?;
        found(&mut action, &format!(" … rule {rule}"), CloudEffect::RunInside)
    } else if let Some((_, e)) = AWS_OPERATIONS.iter().find(|(o, _)| *o == operation) {
        Some(*e)
    } else if let Some((_, e)) = AWS_VERBS.iter().find(|(v, _)| *v == verb) {
        (!aws_verb_is_harmless(service, operation)).then_some(*e)
    } else {
        None
    };
    let effect = effect.or_else(|| {
        // Open to everyone: an access list for all users, a policy for every principal (in the command line; a policy in
        // a file is not read), the public access block switched off, a rule for every address, a shared image or copy.
        let s3 = service.starts_with("s3");
        let acl = first("acl").is_some_and(|a| a.starts_with("public-read") || a == "authenticated-read") || compact.contains("groups/global/allusers");
        let policy = operation.ends_with("-policy") && dense.contains("effect:allow") && (dense.contains("principal:*") || dense.contains("principal:{aws:*") || dense.contains("principal:{aws:[*"));
        let block = operation == "put-public-access-block" && (dense.contains("=false") || dense.contains(":false"));
        if s3 && (acl || policy || block) {
            return found(&mut action, " (public access)", CloudEffect::Public);
        }
        let everywhere = compact.contains("0.0.0.0/0") || compact.contains("::/0");
        if everywhere && ((operation.ends_with("-ingress") && verb == "authorize") || operation == "modify-security-group-rules") {
            return found(&mut action, " (from any address)", CloudEffect::Public);
        }
        let shares = matches!(operation, "modify-image-attribute" | "modify-snapshot-attribute" | "modify-db-snapshot-attribute" | "modify-db-cluster-snapshot-attribute");
        let to_all = compact.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == "all");
        let takes_back = compact.contains("remove") && !compact.contains("add");
        if (shares && to_all && !takes_back) || (operation == "modify-db-instance" && option("publicly-accessible").is_some()) {
            return found(&mut action, " (public)", CloudEffect::Public);
        }
        if new {
            return None;
        }
        // A protection, a backup or a log switched off.
        if let Some(o) = AWS_UNPROTECT.iter().find(|o| option(o).is_some()) {
            return found(&mut action, &format!(" --{o}"), CloudEffect::Unprotect);
        }
        let off = first("backup-retention-period") == Some("0")
            || (operation == "update-detector" && option("no-enable").is_some())
            || (operation == "put-bucket-versioning" && (dense.contains("status=suspended") || dense.contains("status:suspended")))
            || (operation == "put-bucket-logging" && first("bucket-logging-status").is_some_and(|s| s.chars().filter(|c| !c.is_whitespace()).eq("{}".chars())))
            || (operation == "update-continuous-backups" && (dense.contains("enabled=false") || dense.contains("enabled:false")))
            || (operation == "modify-instance-attribute" && dense.contains("disable-api-termination") && dense.contains("false"))
            || (operation == "modify-load-balancer-attributes" && dense.contains("deletion_protection.enabled,value=false"));
        if off {
            return found(&mut action, " (protection off)", CloudEffect::Unprotect);
        }
        // Scaling to nothing, like `kubectl scale --replicas=0`.
        ["desired-count", "desired-capacity", "max-size", "reserved-concurrent-executions"]
            .iter()
            .find(|o| first(o) == Some("0"))
            .and_then(|o| found(&mut action, &format!(" --{o} 0"), CloudEffect::Stop))
    })?;

    // What the line names. Only options that identify something: another one may carry a password or a whole document.
    let identifies = |n: &str| {
        let end = n.rsplit('-').next().unwrap_or(n);
        !["secret", "password", "token"].iter().any(|s| n.contains(s)) && matches!(end, "id" | "ids" | "name" | "names" | "arn" | "arns" | "identifier" | "bucket" | "key" | "url" | "cluster" | "service" | "task" | "cidr")
    };
    let mut objects: Vec<String> = plain.iter().skip(2).chain(options.iter().filter(|_| service == "s3").flat_map(|(_, v)| v)).filter(|w| w.contains("s3://")).map(|w| w.to_string()).collect();
    objects.extend(options.iter().filter(|(n, v)| identifies(n) && !v.is_empty()).map(|(n, v)| format!("--{n} {}", v.join(" "))));

    let env = |a: &str, b: &str| env_value(line, a).or_else(|| env_value(line, b));
    let mut scopes = vec![(Scope::Profile, first("profile").map(String::from).or_else(|| env("AWS_PROFILE", "AWS_DEFAULT_PROFILE")))];
    let region = first("region").map(String::from).or_else(|| env("AWS_REGION", "AWS_DEFAULT_REGION"));
    if region.is_some() || !AWS_GLOBAL.contains(&service) {
        scopes.push((Scope::Region, region));
    }
    let preview = (effect != CloudEffect::RunInside).then_some(preview);
    Some(CloudRisk { tool: CloudTool::Aws, action, effect, objects, scopes, warning: None, preview })
}

// ---- eksctl, az, gcloud, gsutil -----------------------------------------------------------------

/// `eksctl delete …`, `eksctl drain nodegroup`, `eksctl scale nodegroup --nodes 0`.
fn eksctl(words: &[&str], line: &str) -> Option<CloudRisk> {
    let values = ["cluster", "name", "region", "profile", "config-file", "nodes", "nodes-min", "nodes-max", "timeout", "verbose", "color", "namespace"];
    let shorts = [('r', "region", true), ('p', "profile", true), ('f', "config-file", true), ('n', "name", true), ('N', "nodes", true), ('v', "verbose", true), ('C', "color", true), ('h', "help", false)];
    let p = Parsed::new(words, &values, &shorts);
    if p.harmless() {
        return None;
    }
    let what = p.word(1).unwrap_or("…");
    let (action, effect) = match p.word(0)? {
        "delete" => (format!("delete {what}"), CloudEffect::Delete),
        "drain" => (format!("drain {what}"), CloudEffect::Evict),
        "scale" if p.value("nodes") == Some("0") => (format!("scale {what} --nodes 0"), CloudEffect::Stop),
        _ => return None,
    };
    let mut objects: Vec<String> = p.positional.iter().skip(2).map(|(_, w)| w.to_string()).collect();
    for name in ["cluster", "name", "config-file"] {
        objects.extend(p.value(name).map(|v| format!("--{name} {v}")));
    }
    let profile = p.value("profile").map(String::from).or_else(|| env_value(line, "AWS_PROFILE"));
    let region = p.value("region").map(String::from).or_else(|| env_value(line, "AWS_REGION"));
    let scopes = vec![(Scope::Profile, profile), (Scope::Region, region)];
    Some(CloudRisk { tool: CloudTool::Eksctl, action, effect, objects, scopes, warning: None, preview: Some("eksctl get …".into()) })
}

/// `az`: `delete`, `delete-batch` and `purge` of anything, `stop` and `deallocate` of a machine or a cluster, `rest
/// --method delete`. Only these: the owner does not use Azure today (2026-12-16).
fn az(words: &[&str]) -> Option<CloudRisk> {
    let values = ["name", "resource-group", "subscription", "ids", "method", "url", "uri", "output", "query"];
    let shorts = [('n', "name", true), ('g', "resource-group", true), ('o', "output", true), ('h', "help", false), ('m', "method", true), ('u', "url", true)];
    let p = Parsed::new(words, &values, &shorts);
    if p.harmless() || p.option("dryrun").is_some() {
        return None;
    }
    // The command is the words before the first option that belongs to it: groups, then the verb.
    let path: Vec<&str> = p.positional.iter().map(|(_, w)| *w).collect();
    let group = *path.first()?;
    let at = path.iter().skip(1).position(|w| matches!(*w, "delete" | "delete-batch" | "purge" | "stop" | "deallocate")).map(|i| i + 1);
    let effect = match at.map(|i| path[i]) {
        Some("stop" | "deallocate") if matches!(group, "vm" | "vmss" | "aks") => CloudEffect::Stop,
        Some("delete" | "delete-batch" | "purge") if group != "tag" => CloudEffect::Delete,
        _ if group == "rest" && p.value("method").is_some_and(|m| m.eq_ignore_ascii_case("delete")) => CloudEffect::Delete,
        _ => return None,
    };
    let action = at.map_or_else(|| "rest --method delete".to_string(), |i| path[..=i].join(" "));
    let objects = ["name", "ids", "url", "uri"].iter().filter_map(|n| p.value(n).map(|v| format!("--{n} {v}"))).collect();
    let mut scopes = vec![(Scope::Subscription, p.value("subscription").map(String::from))];
    scopes.extend(p.value("resource-group").map(|v| (Scope::ResourceGroup, Some(v.to_string()))));
    Some(CloudRisk { tool: CloudTool::Az, action, effect, objects, scopes, warning: None, preview: Some("az … show | list".into()) })
}

/// `gcloud`: `delete` of anything in the cloud, `stop` and `suspend` of a machine, `storage rm --recursive`. Only these,
/// as for `az`.
fn gcloud(words: &[&str], line: &str) -> Option<CloudRisk> {
    let values = ["project", "account", "configuration", "format", "verbosity", "region", "zone", "billing-project", "impersonate-service-account", "filter", "location", "cluster"];
    let p = Parsed::new(words, &values, &[('h', "help", false), ('q', "quiet", false), ('r', "recursive", false), ('R', "recursive", false)]);
    if p.harmless() {
        return None;
    }
    let mut path: Vec<&str> = p.positional.iter().map(|(_, w)| *w).collect();
    if matches!(path.first(), Some(&"alpha" | &"beta" | &"preview")) {
        path.remove(0);
    }
    // Local settings of the CLI itself.
    if matches!(*path.first()?, "config" | "components" | "topic" | "help") {
        return None;
    }
    // Names follow the verb, so a `delete` after another verb is a name (`instances describe delete`).
    let verbs = ["list", "describe", "create", "update", "ssh", "scp", "cat", "cp", "ls", "add", "set", "get"];
    let at = path.iter().position(|w| matches!(*w, "delete" | "purge" | "stop" | "suspend" | "rm")).filter(|&i| i > 0)?;
    if path[..at].iter().any(|w| verbs.contains(w)) {
        return None;
    }
    let effect = match path[at] {
        "delete" | "purge" => CloudEffect::Delete,
        "rm" if path[0] == "storage" && p.on("recursive") => CloudEffect::Delete,
        "stop" | "suspend" if path[..at] == ["compute", "instances"] => CloudEffect::Stop,
        _ => return None,
    };
    let project = p.value("project").map(String::from).or_else(|| env_value(line, "CLOUDSDK_CORE_PROJECT"));
    Some(CloudRisk {
        tool: CloudTool::Gcloud,
        action: path[..=at].join(" "),
        effect,
        objects: path[at + 1..].iter().map(|w| w.to_string()).collect(),
        scopes: vec![(Scope::Project, project)],
        warning: None,
        preview: Some("gcloud … describe | list".into()),
    })
}

/// `gsutil rm -r` and `gsutil rb`, the older client of Google Cloud Storage.
fn gsutil(words: &[&str]) -> Option<CloudRisk> {
    let p = Parsed::new(words, &[], &[('o', "option", true), ('h', "header", true), ('u', "project", true), ('r', "recursive", false), ('R', "recursive", false)]);
    let action = match p.word(0)? {
        "rb" => "rb",
        "rm" if p.on("recursive") => "rm -r",
        _ => return None,
    };
    let objects = p.positional.iter().skip(1).map(|(_, w)| w.to_string()).collect();
    Some(CloudRisk { tool: CloudTool::Gsutil, action: action.into(), effect: CloudEffect::Delete, objects, scopes: Vec::new(), warning: None, preview: Some("gsutil ls …".into()) })
}
