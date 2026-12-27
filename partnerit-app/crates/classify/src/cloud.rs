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
mod dry_run;
mod reveal;
mod logins;
mod tunnels;

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::Range;

use partnerit_patterns::posix::destructive_rule;
use serde_json::Value;

use crate::detect::{read_risks, Dialect, Input, DECLARATIONS, SHELLS};
use crate::guard::{assess_powershell_exec, Assessment, Refusal};
use crate::posix::{classify_segments, PosixRisk};
use crate::reading::scan;
use crate::shell::{split_assignment, Segment, Word};

pub use contexts::{kube_commands, Choice, KubeCommand};
pub use dry_run::{kube_plan, KubePlan, KubeReading, KubeSkip};
pub use logins::{login_launch, LOGINS, PROXY};
pub use tunnels::{tunnel_launch, TUNNELS};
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
    /// Runs a command inside a container or on a machine that the rules for shell commands would hold.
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
    cloud_risks_read(line, dialect).0
}

/// [`cloud_risks`], and whether a command is nested too deep ([`MAX_NESTING`]) to be read.
pub(crate) fn cloud_risks_read(line: &str, dialect: Dialect) -> (Vec<CloudRisk>, bool) {
    risks_at(line, dialect, 0)
}

/// How many commands inside commands (`kubectl exec … -- kubectl exec …`) are followed; a deeper one is held unread.
const MAX_NESTING: usize = 4;
const MAX_OBJECTS: usize = 20;
const MAX_OBJECT_CHARS: usize = 200;

/// What earlier commands of the same line chose (`kubectl config use-context prod && kubectl delete …`), by the file that
/// `--kubeconfig` names (empty: the person's own): the choice in one file says nothing about a command that reads another.
#[derive(Default, Clone)]
struct Chosen(BTreeMap<String, Choices>);

#[derive(Default, Clone)]
struct Choices {
    context: Option<String>,
    namespace: Option<String>,
}

impl Chosen {
    fn of(&mut self, file: Option<&str>) -> &mut Choices {
        self.0.entry(file.unwrap_or_default().to_string()).or_default()
    }

    /// Another context: a namespace chosen before belongs to the old one.
    fn context(&mut self, file: Option<&str>, name: Option<&str>) {
        *self.of(file) = Choices { context: name.map(String::from), namespace: None };
    }
}

fn risks_at(line: &str, dialect: Dialect, depth: usize) -> (Vec<CloudRisk>, bool) {
    let found: RefCell<Vec<CloudRisk>> = RefCell::new(Vec::new());
    let chosen = RefCell::new(Chosen::default());
    let too_deep = Cell::new(false);
    let input: RefCell<Input> = RefCell::default();
    read_risks(line, dialect, &input, &|words| {
        let Input { text: input, again, .. } = input.borrow().clone();
        // A command that runs its arguments on another machine: the rules apply there too. `ssh` from inside an SSH
        // session is read here; the agent's own shell may not run `ssh` at all.
        if let Some(inner) = carried_or_shell(words) {
            if depth >= MAX_NESTING {
                too_deep.set(true);
                return None;
            }
            let (mut risks, unread) = risks_at(&inner, Dialect::Posix, depth + 1);
            too_deep.set(too_deep.get() || unread);
            if let Some(text) = input.filter(|_| reads_input(&inner, depth + 1)) {
                let (more, unread) = risks_at(&text, Dialect::Posix, depth + 1);
                risks.extend(more);
                too_deep.set(too_deep.get() || unread);
            }
            let label = risks.first().map(CloudRisk::label)?;
            found.borrow_mut().extend(risks);
            return Some(label);
        }
        // `echo prod | xargs kubectl config use-context`: the reading without `prod` does not take the choice back.
        let mut kept = again.then(|| chosen.borrow().clone());
        let risk = command(words, line, input.as_deref(), kept.as_mut().unwrap_or(&mut chosen.borrow_mut()), depth)?;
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
    (out, too_deep.get())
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

/// The index behind the options that start at `from`: `shorts` are the letters of those with a value, `longs` their names.
fn behind_options(words: &[&str], from: usize, shorts: &str, longs: &[&str]) -> usize {
    each_option(words, from, shorts, longs, |_| ())
}

/// [`behind_options`], with every option handed to `see`, and none of their values.
fn each_option(words: &[&str], from: usize, shorts: &str, longs: &[&str], mut see: impl FnMut(&str)) -> usize {
    let mut i = from;
    while let Some(w) = words.get(i).filter(|w| w.starts_with('-') && w.len() > 1) {
        i += 1;
        see(w);
        let takes_next = match w.strip_prefix("--") {
            Some("") => break,
            Some(long) => longs.contains(&long),
            // The value is the next word when the letter is the last of its group.
            None => w[1..].char_indices().find(|(_, c)| shorts.contains(*c)).is_some_and(|(at, c)| at + c.len_utf8() == w.len() - 1),
        };
        i += usize::from(takes_next);
    }
    i.min(words.len())
}

const SSH_VALUES: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// The command line that `ssh HOST …` or `docker exec CONTAINER …` passes on.
fn carried(words: &[&str]) -> Option<String> {
    carried_words(words).filter(|(rest, _)| !rest.is_empty()).map(|(rest, joined)| if joined { rest.join(" ") } else { quoted(rest) })
}

/// [`carried`], or a shell when `ssh HOST` has no command: it runs what it reads.
fn carried_or_shell(words: &[&str]) -> Option<String> {
    carried(words).or_else(|| carried_words(words).filter(|(_, joined)| *joined).map(|_| "sh".into()))
}

/// The words that go to the other machine, and whether a shell there gets them as one text (`ssh`; `docker` runs the words as
/// they are).
fn carried_words<'a, 'w>(words: &'a [&'w str]) -> Option<(&'a [&'w str], bool)> {
    let program = basename(words.first()?);
    if program == "ssh" {
        let host = behind_options(words, 1, SSH_VALUES, &[]);
        words.get(host)?;
        // Options may stand behind the host too: `ssh node-1 -t COMMAND`.
        return Some((&words[behind_options(words, host + 1, SSH_VALUES, &[])..], true));
    }
    let global: [&str; 14] =
        ["context", "host", "config", "log-level", "tlscacert", "tlscert", "tlskey", "connection", "url", "identity", "root", "namespace", "address", "cgroup-manager"];
    let compose = ["file", "project-name", "profile", "project-directory", "env-file", "ansi", "progress", "parallel"];
    let mut at = match program {
        "docker" => behind_options(words, 1, "cHl", &global),
        "podman" | "nerdctl" => behind_options(words, 1, "cnaH", &global),
        "docker-compose" | "podman-compose" => 0,
        _ => return None,
    };
    match words.get(at) {
        Some(&"container") => at += 1,
        Some(&"compose") | Some(_) if at == 0 || words.get(at) == Some(&"compose") => at = behind_options(words, at + 1, "fp", &compose),
        _ => {}
    }
    if words.get(at) != Some(&"exec") {
        return None;
    }
    // `podman exec --latest COMMAND` names no container.
    let mut latest = false;
    let container = each_option(words, at + 1, "euw", &["env", "env-file", "user", "workdir", "detach-keys", "index"], |w| {
        latest |= w == "--latest" || (!w.starts_with("--") && w.split(['e', 'u', 'w']).next().unwrap_or("").contains('l'));
    });
    words.get(container)?;
    let unnamed = program == "podman" && latest;
    Some((&words[container + usize::from(!unnamed)..], false))
}

/// Whether a shell in `line` takes its commands from the standard input.
fn reads_input(line: &str, depth: usize) -> bool {
    // Also behind another `ssh`.
    let further = Cell::new(false);
    let read = read_risks(line, Dialect::Posix, &RefCell::default(), &|words| {
        further.set(further.get() || (depth < MAX_NESTING && carried_or_shell(words).is_some_and(|inner| reads_input(&inner, depth + 1))));
        None
    });
    read.reads_input || further.get()
}

/// The words as a POSIX command line that splits into the same words.
fn quoted(words: &[&str]) -> String {
    words.iter().map(|w| format!("'{}'", w.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ")
}

/// What the rules for shell commands hold in a command that runs inside a container: the label of the risk, or the
/// rule. Like the command behind `ssh`, it is judged by the classifier, by the destructive expressions and by the rules
/// of this module. `input` is what the line writes to its standard input: a shell there runs it.
fn held_inside(line: &str, input: Option<&str>, depth: usize) -> Option<String> {
    if depth >= MAX_NESTING {
        return Some("a command nested too deep to read".into());
    }
    let label = RefCell::new(None);
    let own_input: RefCell<Input> = RefCell::default();
    let read = read_risks(line, Dialect::Posix, &own_input, &|words| {
        let own_input = own_input.borrow().text.clone();
        if let Some(inner) = carried_or_shell(words) {
            let risk = held_inside(&inner, own_input.as_deref().or(input), depth + 1)?;
            label.borrow_mut().get_or_insert(risk.clone());
            return Some(risk);
        }
        let segment = Segment { words: words.iter().map(|w| Word::plain(w)).collect(), sep: None };
        let risk = classify_segments(&[segment]).first().map(|r| r.label());
        let risk = risk.or_else(|| command(words, line, own_input.as_deref(), &mut Chosen::default(), depth + 1).map(|r| r.label()))?;
        label.borrow_mut().get_or_insert(risk.clone());
        Some(risk)
    });
    label
        .into_inner()
        .or_else(|| destructive_rule(line).map(|r| format!("rule {r}")))
        .or_else(|| input.filter(|_| read.reads_input).and_then(|text| held_inside(text, None, depth + 1)))
        .or_else(|| read.unread.then(|| PosixRisk::Unread.label()))
}

/// [`held_inside`] for the text of a script that a machine runs, on Windows by PowerShell.
fn held_on_machine(text: &str, powershell: bool, depth: usize) -> Option<String> {
    if !powershell {
        return held_inside(text, None, depth);
    }
    match assess_powershell_exec(text, false) {
        Assessment::Pass => None,
        Assessment::Hold { risks, .. } => Some(risks.first().map_or_else(|| PosixRisk::Unread.label(), |r| r.label())),
        Assessment::Refused(Refusal::Destructive(rule)) => Some(format!("rule {rule}")),
        Assessment::Refused(_) => Some(PosixRisk::Unread.label()),
    }
}

/// The commands in `--parameters` of the AWS Systems Manager: `{"commands":["a"]}`, `commands=["a","b"]`, `commands=a`, also behind
/// other parameters (`workingDirectory=["/srv"],commands=["a"]`). Every value counts, because the name of the parameter that a
/// document runs is not known.
fn ssm_commands(parameters: &str) -> Vec<String> {
    fn strings(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(s) => out.push(s.clone()),
            Value::Array(list) => list.iter().for_each(|v| strings(v, out)),
            Value::Object(fields) => fields.values().for_each(|v| strings(v, out)),
            _ => {}
        }
    }
    fn read(text: &str, out: &mut Vec<String>) {
        let mut values = serde_json::Deserializer::from_str(text).into_iter::<Value>();
        match values.next() {
            Some(Ok(value)) if text.starts_with(['[', '{', '"']) => {
                strings(&value, out);
                // Text behind the value belongs to no notation: it is read as a command.
                let rest = text[values.byte_offset()..].trim_start_matches([',', ' ']);
                if !rest.is_empty() {
                    out.push(rest.to_string());
                }
            }
            _ => {
                // Without the quotes that the shell took away: `commands=[a,b]`.
                let text = text.trim_start_matches('[').trim_end_matches(']');
                out.push(text.trim_matches(['"', '\'']).to_string());
                out.extend(text.split(',').map(|part| part.trim().trim_matches(['"', '\'']).to_string()));
            }
        }
    }
    let mut out = Vec::new();
    // Where each `NAME=` stands, outside brackets and quotes.
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let (mut depth, mut quoted, mut escaped, mut name) = (0_i32, false, false, Some(0));
    for (i, c) in parameters.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => (quoted, name) = (!quoted, None),
            _ if quoted => {}
            '[' | '{' => (depth, name) = (depth + 1, None),
            ']' | '}' => (depth, name) = ((depth - 1).max(0), Some(i + 1)),
            '=' if depth == 0 => {
                starts.extend(name.filter(|from| *from < i).map(|from| (from, i + 1)));
                name = None;
            }
            c if c == ',' || c.is_whitespace() => name = (depth == 0).then_some(i + 1),
            c if !c.is_ascii_alphanumeric() => name = None,
            _ => {}
        }
    }
    for (n, (_, from)) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map_or(parameters.len(), |(next, _)| *next);
        read(parameters[*from..end].trim().trim_end_matches(','), &mut out);
    }
    // What looks like the name of a parameter may be a part of a command (`commands=make A=1`), so the text also counts whole.
    let whole = starts.first().map_or(parameters, |(_, from)| &parameters[*from..]).trim();
    if starts.len() != 1 {
        read(whole, &mut out);
    }
    out
}

/// The tool that a simple command runs, and the tool's arguments.
fn tool_and_args<'a, 'w>(words: &'a [&'w str]) -> Option<(CloudTool, &'a [&'w str])> {
    let base = basename(words.first()?);
    // Distributions that carry the client as a subcommand, behind options of their own: `minikube -p staging kubectl`.
    let sub = match base {
        "minikube" => behind_options(words, 1, "pbv", &["profile", "bootstrapper", "v", "log_dir", "log_file", "log-dir", "log-file", "stderrthreshold", "user", "vmodule"]),
        "k3s" | "k0s" => behind_options(words, 1, "d", &["data-dir", "status-socket"]),
        _ => 1,
    };
    let carrier: Option<(CloudTool, usize)> = match (base, words.get(sub).copied()) {
        ("k3s" | "microk8s" | "k0s" | "minikube", Some("kubectl")) => Some((CloudTool::Kubectl, sub + 1)),
        ("microk8s", Some("helm" | "helm3")) => Some((CloudTool::Helm, 2)),
        ("microk8s.kubectl", _) => Some((CloudTool::Kubectl, 1)),
        ("microk8s.helm" | "microk8s.helm3", _) => Some((CloudTool::Helm, 1)),
        _ => None,
    };
    let (tool, skip) = carrier.or_else(|| tool_of(base).map(|t| (t, 1)))?;
    let mut args = &words[skip..];
    // `minikube kubectl -- delete pod x`, `minikube kubectl -p staging -- delete pod x`
    if skip >= 2 && args.first().is_some_and(|a| a.starts_with('-')) {
        if let Some(end) = args.iter().position(|a| *a == "--") {
            args = &args[end + 1..];
        }
    }
    Some((tool, args))
}

/// One simple command, from its command word on.
fn command(words: &[&str], line: &str, input: Option<&str>, chosen: &mut Chosen, depth: usize) -> Option<CloudRisk> {
    match (basename(words.first()?), words.get(1)) {
        ("kubectx", Some(name)) if !name.starts_with('-') => {
            chosen.context(None, Some(name));
            return None;
        }
        ("kubens", Some(name)) if !name.starts_with('-') => {
            chosen.of(None).namespace = Some(name.to_string());
            return None;
        }
        _ => {}
    }
    let (tool, given) = tool_and_args(words)?;
    let full = full_options(tool, given, false);
    let mut args: Vec<&str> = full.iter().map(|a| &**a).collect();
    let read = |args: &[&str], chosen: &mut Chosen| match tool {
        CloudTool::Kubectl => kubectl(args, line, input, chosen, depth),
        CloudTool::Helm => helm(args, line, chosen),
        CloudTool::Aws => aws(args, line, depth),
        CloudTool::Eksctl => eksctl(args, line),
        CloudTool::Az => az(args, depth),
        CloudTool::Gcloud => gcloud(args, line, input, depth),
        CloudTool::Gsutil => gsutil(args),
    };
    if let Some(risk) = read(&args, chosen) {
        return Some(risk);
    }
    let every = full_options(tool, given, true);
    if every != full {
        if let Some(risk) = read(&every.iter().map(|a| &**a).collect::<Vec<_>>(), chosen) {
            return Some(risk);
        }
    }
    // What stands in front of the command may be nothing (`kubectl $OPTS delete …` with a variable that is not known), or an option
    // with a value that no table here has: the command is judged without it too.
    let mut changed = false;
    let mut i = 0;
    while i < args.len().min(16) {
        let w = args[i];
        if w.starts_with('$') && !(i > 0 && args[i - 1].starts_with('-')) {
            args.remove(i);
            changed = true;
        } else if w.starts_with("--") && w.len() > 2 && !w.contains('=') && !known_option(tool, &w[2..]) && args.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
            args.drain(i..i + 2);
            changed = true;
        } else if w.starts_with('-') && w.len() > 1 {
            let next = |full: &[&str]| usize::from(full.contains(&w.trim_start_matches('-')));
            i += 1 + match tool {
                CloudTool::Kubectl => next(&KUBECTL_VALUES) + usize::from(w.len() == 2 && KUBECTL_SHORTS.iter().any(|(c, _, value)| *value && w.ends_with(*c))),
                CloudTool::Helm => next(&HELM_VALUES) + usize::from(w == "-n"),
                CloudTool::Aws => next(&AWS_VALUES),
                _ => 0,
            };
        } else {
            break;
        }
    }
    if changed { read(&args, chosen) } else { None }
}

/// Whether an option in front of the command is one that is known, with or without a value.
fn known_option(tool: CloudTool, name: &str) -> bool {
    match tool {
        CloudTool::Kubectl => KUBECTL_VALUES.contains(&name) || matches!(name, "insecure-skip-tls-verify" | "match-server-version" | "warnings-as-errors" | "disable-compression" | "all-namespaces" | "help" | "version" | "alsologtostderr" | "logtostderr" | "add-dir-header" | "skip-headers" | "skip-log-headers" | "one-output"),
        CloudTool::Aws => AWS_VALUES.contains(&name) || matches!(name, "debug" | "no-verify-ssl" | "no-paginate" | "no-sign-request" | "no-cli-pager" | "cli-auto-prompt" | "no-cli-auto-prompt" | "version" | "help" | "v2-debug"),
        // The other clients take their options behind the command, or their switches are too many to be listed.
        _ => true,
    }
}

/// The options of the clients that accept the beginning of a name (`aws`, `az`, `gcloud`: `--prof prod`), as far as a rule here asks
/// for them, and those that are the beginning of another one themselves.
const AWS_OPTIONS: [&str; 26] = [
    "endpoint-url", "output", "query", "profile", "region", "color", "ca-bundle", "cli-read-timeout", "cli-connect-timeout", "cli-binary-format", "cli-error-format", "command",
    "parameters", "document-name", "cli-input-json", "cli-input-yaml", "backup-retention-period", "bucket-logging-status", "desired-count", "desired-capacity", "max-size",
    "reserved-concurrent-executions", "publicly-accessible", "with-decryption", "include-value", "include-values",
];
const AZ_OPTIONS: [&str; 17] = [
    "name", "resource-group", "resource", "subscription", "ids", "method", "url", "uri", "output", "query", "scripts", "script", "command", "command-id", "exec-command", "file", "show-values",
];
const GCLOUD_OPTIONS: [&str; 24] = [
    "command", "container", "project", "account", "configuration", "format", "verbosity", "region", "zone", "billing-project", "impersonate-service-account", "filter", "location", "cluster",
    "recursive", "read-paths-from-stdin", "delete-unmatched-destination-objects", "ssh-flag", "ssh-key-file", "tunnel-through-iap-port", "flags-file", "access-token-file", "secret", "out-file",
];

/// Options that are complete and also the beginning of a listed one (`--tunnel-through-iap` would become `--tunnel-through-iap-port`
/// and take the next word). Which of the two one is depends on the operation, so a command with one of them is read both ways.
const COMPLETE_OPTIONS: [&str; 5] = ["tunnel-through-iap", "config", "include", "document", "no-enable"];

/// The arguments with the shortened names of options written out; [`COMPLETE_OPTIONS`] only with `every`.
fn full_options<'w>(tool: CloudTool, args: &[&'w str], every: bool) -> Vec<Cow<'w, str>> {
    let known: Vec<&str> = match tool {
        CloudTool::Aws => AWS_OPTIONS.iter().chain(&AWS_UNPROTECT).copied().collect(),
        CloudTool::Az => AZ_OPTIONS.to_vec(),
        CloudTool::Gcloud => GCLOUD_OPTIONS.to_vec(),
        _ => Vec::new(),
    };
    let own = args.iter().position(|a| *a == "--").unwrap_or(args.len());
    let full = |w: &'w str| {
        let (name, value) = w.strip_prefix("--")?.split_once('=').map_or((&w[2..], None), |(name, value)| (name, Some(value)));
        if name.len() < 3 || known.contains(&name) || (!every && COMPLETE_OPTIONS.contains(&name)) {
            return None;
        }
        let full = known.iter().find(|full| full.starts_with(name))?;
        Some(value.map_or_else(|| format!("--{full}"), |value| format!("--{full}={value}")))
    };
    args.iter().enumerate().map(|(i, w)| full(w).filter(|_| i < own).map_or(Cow::Borrowed(*w), Cow::Owned)).collect()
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
        self.option(name).is_some_and(|v| !matches!(v, Some("false" | "False" | "FALSE" | "f" | "F" | "0")))
    }

    /// `--help`, or with a value that Go reads as true (`--help=FALSE` runs the command).
    fn help(&self) -> bool {
        matches!(self.option("help"), Some(None | Some("true" | "True" | "TRUE" | "t" | "T" | "1")))
    }

    /// Whether the command changes nothing: `--help` or a dry run. Any other value (`none`, a variable) is a real run.
    ///
    /// A request to a path of the interface (`--raw`) is sent as it is, whatever `--dry-run` says.
    fn harmless(&self) -> bool {
        self.help() || self.option("raw").is_none() && matches!(self.option("dry-run"), Some(None | Some("client" | "server" | "true")))
    }
}

/// Zero in any way the clients read a number: `0`, `00`, `+0`, `0x0`.
fn is_zero(value: &str) -> bool {
    let digits = value.trim().trim_start_matches(['+', '-']);
    let digits = ["0x", "0X", "0o", "0O", "0b", "0B"].iter().find_map(|base| digits.strip_prefix(base)).unwrap_or(digits);
    digits.contains('0') && digits.chars().all(|c| matches!(c, '0' | '_'))
}

/// Whether `given` is the option `full` or the beginning of it, which `argparse` (`aws`, `az`) accepts. Only for the options
/// that make a command dangerous.
fn begins(given: &str, full: &str) -> bool {
    !given.is_empty() && full.starts_with(given)
}

/// A variable of the environment that the line itself sets: `KUBECONFIG=x kubectl …`, `env AWS_PROFILE=prod aws …`,
/// `$env:AWS_PROFILE = 'prod'; aws …`. Read from the text, so that it is found at any nesting; it only informs the person.
/// When the line sets it to different values, which one a command gets is not known here, so all of them are named: `dev | prod`.
///
/// In front of a command (`AWS_PROFILE=dev aws …`) it is that command's own: one of a command that does not run `tool` says nothing
/// here, and neither does a comment. Without a command behind it (`A=1 B=2; …`), or behind `export`, it holds for the line. When it is
/// not certain that a value is of no account (the command runs others, the text may be a string), it is named.
fn env_value(line: &str, name: &str, tool: Option<CloudTool>) -> Option<String> {
    // A line goes on behind a `\`. (Of the same length, so that places in both texts agree.)
    let joined = line.replace("\\\n", "  ");
    let (written, line) = (line, joined.as_str());
    let mut values: Vec<&str> = Vec::new();
    let mut commented: Option<Vec<Range<usize>>> = None;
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
        let stop = value.find(end).unwrap_or(value.len());
        let own = value[stop..].trim_start_matches(['\'', '"']).split([';', '\n', '&', '|']).next().unwrap_or_default();
        let runs_tool = |tool| own.contains(['$', '\'', '"']) || own.split_whitespace().any(|w| tool_of(basename(w)) == Some(tool));
        let command = command_word(own).filter(|w| !w.starts_with(['#', ')', '}']));
        let carries = || command.is_some_and(|w| SHELLS.contains(&basename(w)) || RUNNERS.contains(&basename(w)));
        let before = line[..at].rsplit([';', '\n', '&', '|']).next().unwrap_or_default();
        let declared = || before.split_whitespace().any(|w| DECLARATIONS.contains(&w.trim_start_matches(['\'', '"', '('])));
        let value = &value[..stop];
        if value.is_empty() || values.contains(&value) || tool.is_some_and(|tool| command.is_some() && !runs_tool(tool) && !carries() && !declared()) {
            continue;
        }
        let marked = written[..at].rsplit('\n').next().is_some_and(|line| line.contains('#'));
        if !marked || !commented.get_or_insert_with(|| comments(written)).iter().any(|c| c.contains(&at)) {
            values.push(value);
        }
    }
    (!values.is_empty()).then(|| values.join(" | "))
}

/// Programs that run other commands, besides the shells.
const RUNNERS: [&str; 20] = [
    "env", "sudo", "doas", "su", "runuser", "command", "exec", "nohup", "setsid", "time", "nice", "timeout", "xargs", "parallel", "watch", "find", "make", "eval", "source", ".",
];

/// The first word of a command that is neither an assignment nor a part of a redirection.
fn command_word(text: &str) -> Option<&str> {
    let mut words = text.split_whitespace();
    while let Some(w) = words.next() {
        let operator = w.trim_start_matches(|c: char| c.is_ascii_digit());
        if operator.starts_with(['<', '>']) {
            // `> FILE`
            if operator.ends_with(['<', '>']) {
                words.next();
            }
        } else if split_assignment(w).is_none() {
            return Some(w);
        }
    }
    None
}

/// Where the comments of a line certainly are, in bytes. Which shell reads it is not known here, so what stands in a string for one in
/// which a backslash does not protect a quote (PowerShell) is none, and neither is anything in a line with a string without its end.
fn comments(line: &str) -> Vec<Range<usize>> {
    if !line.contains('#') {
        return Vec::new();
    }
    let read = scan(line);
    if read.open.is_some() || read.unclosed {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut found = read.comments.into_iter().peekable();
    let mut quote = None;
    let mut inside: Option<(usize, usize)> = None;
    for (n, (at, c)) in line.char_indices().enumerate() {
        if let Some((_, start)) = inside.filter(|(end, _)| *end <= n) {
            out.push(start..at);
            inside = None;
        }
        if inside.is_none() {
            while found.next_if(|c| c.end <= n).is_some() {}
            inside = found.peek().filter(|c| c.start == n && quote.is_none()).map(|c| (c.end, at));
        }
        if inside.is_none() && matches!(c, '\'' | '"') {
            quote = match quote {
                None => Some(c),
                Some(open) if open == c => None,
                open => open,
            };
        }
    }
    out.extend(inside.map(|(_, start)| start..line.len()));
    out
}

// ---- kubectl ------------------------------------------------------------------------------------

/// Options of kubectl that take the next word: the global ones and those of the verbs below (reference pages of
/// kubernetes.io, read 2026-12-16). `--cascade`, `--dry-run` and `--validate` take a value only after `=`.
const KUBECTL_VALUES: [&str; 54] = [
    "as", "as-group", "as-uid", "as-user-extra", "cache-dir", "certificate-authority", "client-certificate", "client-key", "cluster", "context",
    "kubeconfig", "kuberc", "log-backtrace-at", "log-dir", "log-file", "log-file-max-size", "log-flush-frequency", "namespace", "password", "profile", "profile-output",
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
fn kubectl(words: &[&str], line: &str, input: Option<&str>, chosen: &mut Chosen, depth: usize) -> Option<CloudRisk> {
    let mut p = Parsed::new(words, &KUBECTL_VALUES, &KUBECTL_SHORTS);
    // `oc adm drain`
    let at = usize::from(p.word(0) == Some("adm"));
    let verb = p.word(at)?;
    let sub = p.word(at + 1);
    // Without `--`, older versions, `oc` and `run` take the command after the pod.
    let inner = p.rest.or_else(|| p.positional.get(at + 2).filter(|_| matches!(verb, "exec" | "rsh" | "run")).map(|(i, _)| &words[*i..]));
    if let Some((end, _)) = p.positional.get(at + 2).filter(|_| verb == "rsh" && p.rest.is_none()) {
        // `oc rsh` reads no options behind the pod: `--help` there belongs to the command.
        p = Parsed::new(&words[..*end], &KUBECTL_VALUES, &KUBECTL_SHORTS);
    }
    if verb == "config" {
        if p.help() {
            return None;
        }
        match sub {
            Some("use-context" | "use") => chosen.context(p.value("kubeconfig"), p.word(at + 2)),
            Some("set-context") if p.on("current") => chosen.of(p.value("kubeconfig")).namespace = p.value("namespace").map(String::from),
            _ => {}
        }
        return None;
    }
    if p.harmless() {
        return None;
    }
    let chosen = chosen.of(p.value("kubeconfig"));
    let dry = |action: &str| Some(format!("kubectl {action} … --dry-run=server"));
    let mut names = at + 1;
    let (action, effect, preview): (String, CloudEffect, Option<String>) = match verb {
        "delete" => ("delete".into(), CloudEffect::Delete, dry("delete")),
        "drain" => ("drain".into(), CloudEffect::Evict, dry("drain")),
        // `key=value:NoExecute` adds the taint, `key:NoExecute-` removes it.
        "taint" if p.positional.iter().any(|(_, w)| w.ends_with(":NoExecute")) => ("taint … NoExecute".into(), CloudEffect::Evict, dry("taint")),
        "scale" if p.value("replicas").is_some_and(is_zero) => ("scale --replicas=0".into(), CloudEffect::Stop, dry("scale")),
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
            let patch = Patch::read(p.value("patch")?);
            if patch.removes_finalizers {
                ("patch (removes finalizers)".into(), CloudEffect::Delete, Some("kubectl get … -o yaml".into()))
            } else if patch.stops {
                ("patch replicas: 0".into(), CloudEffect::Stop, dry("patch"))
            } else {
                return None;
            }
        }
        "debug" if p.on("replace") && p.option("copy-to").is_some() => ("debug --replace".into(), CloudEffect::Replace, None),
        "exec" | "rsh" | "debug" | "run" => {
            let what = held_inside(&quoted(inner?), input, depth)?;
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
    scopes.extend(p.value("kubeconfig").map(String::from).or_else(|| env_value(line, "KUBECONFIG", Some(CloudTool::Kubectl))).map(|v| (Scope::Kubeconfig, Some(v))));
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

/// What a `kubectl patch` does to the finalizers and to the number of replicas.
#[derive(Default)]
struct Patch {
    removes_finalizers: bool,
    stops: bool,
}

impl Patch {
    fn read(text: &str) -> Patch {
        let mut patch = Patch::default();
        match serde_json::from_str::<Value>(text) {
            Ok(Value::Array(operations)) if operations.iter().any(|o| o.get("op").is_some()) => operations.iter().for_each(|o| patch.operation(o)),
            Ok(value) => patch.merge(&value),
            // YAML, or JSON with a variable of the shell in it. Finalizers that cannot be read may be removed.
            Err(_) => {
                let dense: String = text.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '\\')).collect();
                patch.removes_finalizers = dense.contains("finalizers");
                patch.stops = ["replicas:", "/replicas,value:"].iter().any(|z| {
                    dense.split(z).skip(1).any(|after| is_zero(after.split([',', '}', ']']).next().unwrap_or_default().trim_end_matches(|c: char| c.is_ascii_alphabetic())))
                });
            }
        }
        patch
    }

    /// One operation of a JSON patch.
    fn operation(&mut self, operation: &Value) {
        let text = |name| operation.get(name).and_then(Value::as_str).unwrap_or_default();
        let path = text("path").trim_end_matches('/');
        let field = path.rsplit('/').next().unwrap_or_default();
        match text("op") {
            "remove" => self.removes_finalizers |= path.contains("finalizers"),
            "add" | "replace" => {
                let null = Value::Null;
                self.field(field, operation.get("value").unwrap_or(&null));
            }
            "move" => self.removes_finalizers |= text("from").contains("finalizers"),
            _ => {}
        }
    }

    fn field(&mut self, name: &str, value: &Value) {
        match name {
            "finalizers" => self.removes_finalizers |= value.is_null() || value.as_array().is_some_and(Vec::is_empty),
            "$deleteFromPrimitiveList/finalizers" => self.removes_finalizers = true,
            "replicas" => self.stops |= value.as_f64() == Some(0.0),
            _ => {}
        }
        self.merge(value);
    }

    /// A merge patch, or the value of an operation.
    fn merge(&mut self, value: &Value) {
        match value {
            Value::Object(fields) => fields.iter().for_each(|(name, value)| self.field(name, value)),
            Value::Array(list) => list.iter().for_each(|value| self.merge(value)),
            _ => {}
        }
    }
}

// ---- helm ---------------------------------------------------------------------------------------

/// Options of helm that take the next word: the global ones and those of the verbs below (helm.sh, Helm 4, read
/// 2026-12-16). `--dry-run` and `--wait` take a value only after `=`.
const HELM_VALUES: [&str; 40] = [
    "burst-limit", "color", "colour", "content-cache", "kube-apiserver", "kube-as-group", "kube-as-user", "kube-ca-file", "kube-context",
    "kube-tls-server-name", "kube-token", "kubeconfig", "namespace", "qps", "registry-config", "repository-cache", "repository-config", "ca-file",
    "cascade", "cert-file", "description", "history-max", "key-file", "keyring", "labels", "output", "password", "post-renderer",
    "post-renderer-args", "repo", "server-side", "set", "set-file", "set-json", "set-string", "timeout", "values", "version", "username", "set-literal",
];

/// `helm`: `uninstall` (`delete`, `del`, `un`), `rollback`, and `upgrade` that replaces objects by deleting them
/// (`--force` up to Helm 3, `--force-replace` in Helm 4) or drops the release's values (`--reset-values` without
/// `--values`; with a values file the new values are all in the command, which is an ordinary upgrade).
///
/// Not held: `upgrade` and `install` otherwise, `--force-conflicts` (changes in place), `helm repo remove` and `helm
/// plugin uninstall` (local files).
fn helm(words: &[&str], line: &str, chosen: &mut Chosen) -> Option<CloudRisk> {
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
    let env = |n| env_value(line, n, Some(CloudTool::Helm));
    let chosen = chosen.of(p.value("kubeconfig"));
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
                // Before the operation, only a global option takes a value, and that one has it already.
                Some((name, values)) if plain.len() >= 2 && !AWS_VALUES.contains(name) => values.push(w),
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
    let switch = |full: &str| options.iter().any(|(name, _)| name.len() > 2 && begins(name, full));
    let first = |n: &str| option(n).and_then(|v| v.first().copied());
    let last = |a: &str, b: &str| options.iter().rev().find(|(n, _)| *n == a || *n == b).is_some_and(|(n, _)| *n == a);
    // `help` is the service, the operation or its only argument; anywhere else it is a name (`aws s3 sync help s3://docs`).
    let global = options.iter().all(|(name, _)| AWS_VALUES.contains(name));
    if service == "help" || operation == "help" || (plain[2..] == ["help"] && global) || last("dry-run", "no-dry-run") || option("dryrun").is_some() || option("generate-cli-skeleton").is_some() {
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
            "rm" if switch("recursive") => {
                preview = "aws s3 rm … --dryrun".into();
                found(&mut action, " --recursive", CloudEffect::Delete)
            }
            "sync" if switch("delete") => {
                preview = "aws s3 sync … --dryrun".into();
                found(&mut action, " --delete", CloudEffect::Delete)
            }
            _ => None,
        }
    } else if matches!(operation, "execute-command") && service == "ecs" {
        // Like `kubectl exec`: judged by the command inside.
        let inner = option("command")?.join(" ");
        let what = held_inside(&inner, None, depth)?;
        found(&mut action, &format!(" … {what}"), CloudEffect::RunInside)
    } else if service == "ssm" && matches!(operation, "send-command" | "start-session") {
        // The commands are in a parameter in one of several notations, or in the whole request.
        let document = first("document-name").unwrap_or_default().to_ascii_lowercase();
        let request = option("cli-input-json").or_else(|| option("cli-input-yaml")).map(|v| v.join(" ")).unwrap_or_default();
        let powershell = document.contains("powershell") || request.to_ascii_lowercase().contains("powershell");
        let texts = [option("parameters").unwrap_or_default().join(" "), request];
        let what = texts.iter().flat_map(|t| ssm_commands(t)).find_map(|command| held_on_machine(&command, powershell, depth));
        let what = what.or_else(|| destructive_rule(&texts[0]).map(|rule| format!("rule {rule}")))?;
        found(&mut action, &format!(" … {what}"), CloudEffect::RunInside)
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
        let acl = first("acl").is_some_and(|a| a.starts_with("public-read") || a == "authenticated-read") || compact.contains("groups/global/allusers") || compact.contains("groups/global/authenticatedusers");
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
        let off = first("backup-retention-period").is_some_and(is_zero)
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
            .find(|o| first(o).is_some_and(is_zero))
            .and_then(|o| found(&mut action, &format!(" --{o} 0"), CloudEffect::Stop))
    })?;

    // What the line names. Only options that identify something: another one may carry a password or a whole document.
    let identifies = |n: &str| {
        let end = n.rsplit('-').next().unwrap_or(n);
        !["secret", "password", "token"].iter().any(|s| n.contains(s)) && matches!(end, "id" | "ids" | "name" | "names" | "arn" | "arns" | "identifier" | "bucket" | "key" | "url" | "cluster" | "service" | "task" | "cidr")
    };
    let mut objects: Vec<String> = plain.iter().skip(2).chain(options.iter().filter(|_| service == "s3").flat_map(|(_, v)| v)).filter(|w| w.contains("s3://")).map(|w| w.to_string()).collect();
    objects.extend(options.iter().filter(|(n, v)| identifies(n) && !v.is_empty()).map(|(n, v)| format!("--{n} {}", v.join(" "))));

    let env = |a: &str, b: &str| env_value(line, a, Some(CloudTool::Aws)).or_else(|| env_value(line, b, Some(CloudTool::Aws)));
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
        "scale" if p.value("nodes").is_some_and(is_zero) => (format!("scale {what} --nodes 0"), CloudEffect::Stop),
        _ => return None,
    };
    let mut objects: Vec<String> = p.positional.iter().skip(2).map(|(_, w)| w.to_string()).collect();
    for name in ["cluster", "name", "config-file"] {
        objects.extend(p.value(name).map(|v| format!("--{name} {v}")));
    }
    let profile = p.value("profile").map(String::from).or_else(|| env_value(line, "AWS_PROFILE", Some(CloudTool::Eksctl)));
    let region = p.value("region").map(String::from).or_else(|| env_value(line, "AWS_REGION", Some(CloudTool::Eksctl)));
    let scopes = vec![(Scope::Profile, profile), (Scope::Region, region)];
    Some(CloudRisk { tool: CloudTool::Eksctl, action, effect, objects, scopes, warning: None, preview: Some("eksctl get …".into()) })
}

/// `az`: `delete`, `delete-batch` and `purge` of anything, `stop` and `deallocate` of a machine or a cluster, `rest
/// --method delete`, and a command that it runs on a machine or in a container (`vm run-command invoke`, `aks command invoke`,
/// `container exec`) when that would be held in a shell.
fn az(words: &[&str], depth: usize) -> Option<CloudRisk> {
    let values = ["name", "resource-group", "subscription", "ids", "method", "url", "uri", "output", "query"];
    let shorts = [('n', "name", true), ('g', "resource-group", true), ('o', "output", true), ('h', "help", false), ('m', "method", true), ('u', "url", true)];
    let p = Parsed::new(words, &values, &shorts);
    if p.harmless() || p.option("dryrun").is_some() {
        return None;
    }
    // The command is the words before the first option that belongs to it: groups, then the verb.
    let path: Vec<&str> = p.positional.iter().map(|(_, w)| *w).collect();
    let group = *path.first()?;
    let at = path.iter().skip(1).position(|w| matches!(*w, "delete" | "delete-batch" | "delete-instances" | "purge" | "stop" | "deallocate")).map(|i| i + 1);
    let method = p.options.iter().rev().find(|(name, _)| begins(name, "method")).and_then(|(_, v)| *v);
    let runs = |words: &[&str]| ["command", "exec", "run-command", "run"].iter().any(|w| words.contains(w));
    if at.is_none() && runs(&path) {
        let powershell = words.iter().any(|w| w.contains("PowerShell"));
        let what = option_words(words, &["scripts", "script", "command", "exec-command", "cmd"]).iter().find_map(|text| held_on_machine(text, powershell, depth))?;
        // (The words of `--scripts` are among those that are not options.)
        let named = path.iter().take_while(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-')).take(4).copied().collect::<Vec<_>>().join(" ");
        return Some(az_risk(&p, format!("{named} … {what}"), CloudEffect::RunInside, None));
    }
    let effect = match at.map(|i| path[i]) {
        Some("stop" | "deallocate") if matches!(group, "vm" | "vmss" | "aks") => CloudEffect::Stop,
        Some("delete" | "delete-batch" | "delete-instances" | "purge") if group != "tag" => CloudEffect::Delete,
        _ if group == "rest" && method.is_some_and(|m| m.eq_ignore_ascii_case("delete")) => CloudEffect::Delete,
        _ => return None,
    };
    let action = at.map_or_else(|| "rest --method delete".to_string(), |i| path[..=i].join(" "));
    Some(az_risk(&p, action, effect, Some("az … show | list".into())))
}

/// The texts of the options `names`, each with all its words (`--scripts 'a' 'b'`): one by one and together.
fn option_words(words: &[&str], names: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, w) in words.iter().enumerate() {
        let Some(name) = w.strip_prefix("--") else { continue };
        let (name, first) = name.split_once('=').map_or((name, None), |(name, value)| (name, Some(value)));
        if names.contains(&name) {
            let texts: Vec<&str> = first.into_iter().chain(words[i + 1..].iter().copied().take_while(|w| !w.starts_with("--"))).collect();
            out.extend(texts.iter().map(|t| t.to_string()));
            out.push(texts.join("\n"));
        }
    }
    out
}

fn az_risk(p: &Parsed<'_>, action: String, effect: CloudEffect, preview: Option<String>) -> CloudRisk {
    let objects = ["name", "ids", "url", "uri"].iter().filter_map(|n| p.value(n).map(|v| format!("--{n} {v}"))).collect();
    let mut scopes = vec![(Scope::Subscription, p.value("subscription").map(String::from))];
    scopes.extend(p.value("resource-group").map(|v| (Scope::ResourceGroup, Some(v.to_string()))));
    CloudRisk { tool: CloudTool::Az, action, effect, objects, scopes, warning: None, preview }
}

/// Whether a Cloud Storage address stands for more than one object.
fn is_wildcard(url: &str) -> bool {
    url.contains(['*', '?', '['])
}

/// `gcloud`: `delete` of anything in the cloud, `stop` and `suspend` of a machine, `storage rm` of more than single objects,
/// `storage rsync` that deletes, and `compute ssh` with a command that would be held in a shell. Only these, as for `az`.
fn gcloud(words: &[&str], line: &str, input: Option<&str>, depth: usize) -> Option<CloudRisk> {
    let values = [
        "access-token-file", "flags-file", "trace-token", "flatten", "sort-by", "limit", "page-size", "command", "ssh-flag", "ssh-key-file", "container", "tunnel-through-iap-port",
        "project", "account", "configuration", "format", "verbosity", "region", "zone", "billing-project", "impersonate-service-account", "filter", "location", "cluster",
    ];
    let shorts = [('h', "help", false), ('q', "quiet", false), ('r', "recursive", false), ('R', "recursive", false), ('I', "read-paths-from-stdin", false)];
    let p = Parsed::new(words, &values, &shorts);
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
    let project = p.value("project").map(String::from).or_else(|| env_value(line, "CLOUDSDK_CORE_PROJECT", Some(CloudTool::Gcloud)));
    // `compute ssh VM --command=…`, `compute ssh VM -- COMMAND`; without a command the shell there reads the input.
    if let Some(at) = path.iter().position(|w| *w == "ssh").filter(|&i| i > 0) {
        let rest = p.rest.map(|rest| [&["ssh", "host"], rest].concat());
        let inner = p.value("command").map(String::from).or_else(|| rest.as_deref().and_then(carried)).unwrap_or_else(|| "sh".into());
        let what = held_inside(&inner, input, depth)?;
        return Some(CloudRisk {
            tool: CloudTool::Gcloud,
            action: format!("{} … {what}", path[..=at].join(" ")),
            effect: CloudEffect::RunInside,
            objects: path[at + 1..].iter().map(|w| w.to_string()).collect(),
            scopes: vec![(Scope::Project, project)],
            warning: None,
            preview: None,
        });
    }
    // Names follow the verb, so a `delete` after another verb is a name (`instances describe delete`).
    let verbs = ["list", "describe", "create", "update", "ssh", "scp", "cat", "cp", "ls", "add", "set", "get"];
    let at = path.iter().position(|w| matches!(*w, "delete" | "delete-instances" | "purge" | "stop" | "suspend" | "rm" | "rsync")).filter(|&i| i > 0)?;
    if path[..at].iter().any(|w| verbs.contains(w)) {
        return None;
    }
    let effect = match path[at] {
        "delete" | "delete-instances" | "purge" => CloudEffect::Delete,
        "rm" if path[0] == "storage" && (p.on("recursive") || p.on("read-paths-from-stdin") || path[at + 1..].iter().any(|url| is_wildcard(url))) => CloudEffect::Delete,
        "rsync" if path[0] == "storage" && p.on("delete-unmatched-destination-objects") => CloudEffect::Delete,
        "stop" | "suspend" if path[..at] == ["compute", "instances"] => CloudEffect::Stop,
        _ => return None,
    };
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

/// `gsutil rm` of more than single objects, `gsutil rb` and `gsutil rsync -d`, the older client of Google Cloud Storage.
fn gsutil(words: &[&str]) -> Option<CloudRisk> {
    // The options before the command are other ones than those behind it (`-i ACCOUNT`, `rsync -i`).
    let words = &words[behind_options(words, 0, "ohui", &[])..];
    let p = Parsed::new(words, &[], &[('r', "recursive", false), ('R', "recursive", false), ('x', "exclude", true), ('y', "exclude-dirs", true)]);
    let urls = || p.positional.iter().skip(1).map(|(_, w)| *w);
    let action = match p.word(0)? {
        "rb" => "rb",
        "rm" if p.on("recursive") => "rm -r",
        "rm" if p.on("I") || urls().any(is_wildcard) => "rm",
        "rsync" if p.on("d") && !p.on("n") => "rsync -d",
        _ => return None,
    };
    let objects = urls().map(String::from).collect();
    Some(CloudRisk { tool: CloudTool::Gsutil, action: action.into(), effect: CloudEffect::Delete, objects, scopes: Vec::new(), warning: None, preview: Some("gsutil ls …".into()) })
}
