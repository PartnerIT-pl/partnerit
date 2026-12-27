//! How the effect of a held `kubectl` (or `oc`) command can be read from the cluster without changing it (job-yi5c, owner's decision
//! 2026-12-27: the gate always measures one by itself, with the person's login). This module only plans: it turns the command into the
//! arguments of a server-side dry run or of a read, or says why there is none. `partnerit-gate` runs the plan.
//!
//! The arguments are built anew, never passed on: the verb, the words that name objects, and the options of a list. An option that is
//! not on it ends the plan, so no spelling of the held command can turn the dry run off. Everything that leaves a doubt about which
//! cluster the command would reach (a part of the line that changes the context, a variable, another user) ends the plan too,
//! because a wrong cluster's numbers are worse than none.

use std::cell::RefCell;

use super::contexts::{kube_commands, Choice, KubeCommand};
use super::{basename, is_zero, CloudRisk, CloudTool, Parsed, KUBECTL_SHORTS, KUBECTL_VALUES};
use crate::detect::{detect_in, Dialect, SHELLS};

/// Why a held command is not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KubeSkip {
    /// It runs on another machine, as another user or in a client that brings its own cluster.
    Elsewhere,
    /// The line does not tell which cluster it reaches.
    ClusterUnknown,
    /// An earlier part of the line may change the cluster, or the file that the command reads.
    EarlierPart,
    /// It reads what it acts on from its standard input.
    StandardInput,
    /// Only the shell knows what it names: a variable, a substitution, a pattern.
    ShellOnly,
    /// The manifests come from a web address, or from a kustomization, which may fetch others and run programs.
    RemoteManifest,
    /// An option that the measurement does not know.
    UnknownOption,
    /// Nothing that only reads shows its effect.
    NoDryRun,
    /// The directory that its files are read from is not known.
    DirectoryUnknown,
    /// It names the file of its program (`./kubectl`), which may be anybody's, also the project's own.
    OtherProgram,
}

/// What to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KubeReading {
    /// A dry run on the server that prints the names of the objects.
    DryRun(Vec<String>),
    /// A dry run of `apply --prune`; what it would delete stands in lines that say `pruned`.
    Pruned(Vec<String>),
    /// The objects of the manifests that exist now, for a command that deletes and creates them again: kubectl has no dry run for it.
    Existing(Vec<String>),
    /// The pods on these nodes; without a name, on those that `selector` chooses (without it, all).
    Pods { nodes: Vec<String>, selector: Option<String>, pod_selector: Option<String> },
}

/// The plan of one measurement. The arguments of each command are `reading` and `reach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubePlan {
    /// The command word as written: a name without a path.
    pub program: String,
    /// The directory that the line changes to before the command, when a relative path needs it.
    pub dir: Option<String>,
    /// The options that choose the cluster and the login: `--context=…`, `--kubeconfig=…`.
    pub reach: Vec<String>,
    pub reading: KubeReading,
    /// The namespaces that the command deletes: what is in them goes too.
    pub namespaces: Vec<String>,
}

/// Options of the verbs below that [`KUBECTL_VALUES`] does not have.
const MORE_VALUES: [&str; 6] = ["prune-allowlist", "prune-whitelist", "applyset", "resource-version", "subresource", "skip-wait-for-delete-timeout"];
/// Options that choose the cluster, the login or the namespace, on every command.
const REACH: [&str; 7] = ["context", "kubeconfig", "namespace", "user", "as", "as-group", "as-uid"];
/// Options that change nothing about which objects the command acts on, or that a dry run does not take. They are left out.
const LEFT_OUT: [&str; 31] = [
    "force", "grace-period", "now", "wait", "timeout", "cascade", "interactive", "i", "output", "o", "v", "request-timeout", "field-manager", "record", "overwrite", "server-side", "force-conflicts",
    "validate", "openapi-patch", "warnings-as-errors", "chunk-size", "ignore-daemonsets", "delete-emptydir-data", "delete-local-data", "disable-eviction", "skip-wait-for-delete-timeout", "show-managed-fields",
    "allow-missing-template-keys", "save-config", "match-server-version", "cache-dir",
];

/// Programs in front of a command that leave its cluster and its user as they are.
const CARRIERS: [&str; 10] = ["env", "nohup", "time", "timeout", "nice", "ionice", "command", "exec", "setsid", "stdbuf"];
/// Programs that give a command the names from what they read.
const FEEDERS: [&str; 3] = ["xargs", "parallel", "find"];
/// Commands that change neither the kubeconfig nor the environment of what follows them. A command without `--context` that follows
/// any other one is not measured (`aws eks update-kubeconfig …; kubectl delete …`).
const NEUTRAL: [&str; 60] = [
    "for", "while", "until", "if", "then", "else", "elif", "do", "done", "fi", "!", "case", "select",
    "cd", "pushd", "popd", "set-location", "push-location", "pop-location", "chdir", "sl", "echo", "printf", "true", "false", ":", "test", "[", "[[", "sleep", "date", "wait", "set", "pwd", "ls", "cat", "head", "tail", "grep", "egrep", "rg", "jq", "yq",
    "awk", "sed", "wc", "sort", "uniq", "cut", "tr", "tee", "mkdir", "diff", "git", "helm", "kustomize", "write-output", "write-host", "start-sleep", "get-content",
];
/// Variables that decide which cluster a client reaches or with which login.
const DECIDING_VARIABLES: [&str; 13] = ["HOME=", "USERPROFILE=", "PATH=", "KUBE_", "KUBECTL_", "KUBERC=", "AWS_", "GOOGLE_", "CLOUDSDK_", "AZURE_", "HTTPS_PROXY=", "HTTP_PROXY=", "ALL_PROXY="];

/// The plan for the command of `line` that `risk` stands for.
pub fn kube_plan(line: &str, dialect: Dialect, risk: &CloudRisk) -> Result<KubePlan, KubeSkip> {
    // The later reading of a Windows line is the one that the risk was kept from.
    let command = kube_commands(line, dialect).into_iter().rev().find(|c| c.risk.as_ref() == Some(risk)).ok_or(KubeSkip::Elsewhere)?;
    if risk.tool != CloudTool::Kubectl {
        return Err(KubeSkip::NoDryRun);
    }
    let name = basename(&command.program).rsplit('\\').next().unwrap_or_default().to_ascii_lowercase();
    let client = name.strip_suffix(".exe").unwrap_or(&name).to_string();
    // `k` is an alias, which only a shell knows.
    if !matches!(client.as_str(), "kubectl" | "oc") {
        return Err(KubeSkip::ShellOnly);
    }
    // The measurement runs before the person decides, so it starts only the program that PATH finds.
    // The reading of a Windows line keeps only the file's name, so there the line itself is asked.
    let lower = line.to_ascii_lowercase();
    let with_path = || lower.match_indices(client.as_str()).any(|(at, _)| lower[..at].ends_with(['/', '\\']));
    if command.program.contains(['/', '\\']) || (dialect == Dialect::Windows && with_path()) {
        return Err(KubeSkip::OtherProgram);
    }
    let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
    let values: Vec<&str> = KUBECTL_VALUES.iter().chain(&MORE_VALUES).copied().collect();
    let p = Parsed::new(&args, &values, &KUBECTL_SHORTS);
    let reach = reach(&p, line, &command)?;
    let around = surroundings(line, dialect, &command, p.option("context").is_some())?;
    let (reading, namespaces) = reading(&p, client == "oc")?;

    // Which directory relative paths start from.
    let files = p.options.iter().filter(|(n, _)| matches!(n.as_str(), "filename" | "patch-file")).filter_map(|(_, v)| *v).flat_map(|v| v.split(','));
    let absolute = |f: &str| f.starts_with(['/', '\\', '~']) || f.as_bytes().get(1) == Some(&b':');
    let relative = files.clone().chain(command.kubeconfig.as_deref()).any(|f| !absolute(f));
    if files.filter(|f| f.len() > 2).any(|f| line.matches(f).count() > 1) {
        return Err(KubeSkip::EarlierPart);
    }
    let dir = match around {
        Directory::Same => None,
        _ if !relative => None,
        Directory::Changed(dir) => Some(dir),
        Directory::Unknown => return Err(KubeSkip::DirectoryUnknown),
    };
    Ok(KubePlan { program: command.program.clone(), dir, reach, reading, namespaces })
}

impl KubePlan {
    /// The configuration files that the line itself names. kubectl starts the credential plugin that such a file names, so whoever
    /// runs the plan asks first whether the person knows them.
    pub fn kubeconfigs(&self) -> impl Iterator<Item = &str> {
        self.reach.iter().filter_map(|a| a.strip_prefix("--kubeconfig="))
    }
}

enum Directory {
    Same,
    Changed(String),
    Unknown,
}

/// What the rest of the line means for the command: refused when it runs as another user, gets its names from another command, or
/// follows one that may choose another cluster.
fn surroundings(line: &str, dialect: Dialect, command: &KubeCommand, own_context: bool) -> Result<Directory, KubeSkip> {
    let found: RefCell<Vec<Vec<String>>> = RefCell::default();
    detect_in(line, dialect, &|words| {
        found.borrow_mut().push(words.iter().map(|w| w.to_string()).collect());
        None
    });
    let found = found.into_inner();
    let words: Vec<String> = std::iter::once(command.program.clone()).chain(command.args.iter().cloned()).collect();
    let at = found.iter().rposition(|c| *c == words).ok_or(KubeSkip::Elsewhere)?;
    let name = |c: &[String]| basename(c.first().map(String::as_str).unwrap_or_default()).to_ascii_lowercase();
    // Longer readings of the same command: what stands in front of it.
    let carries = |c: &Vec<String>| c.len() > words.len() && c.ends_with(&words);
    for c in found.iter().filter(|c| carries(c)) {
        match name(c).as_str() {
            n if CARRIERS.contains(&n) => {}
            n if FEEDERS.contains(&n) => return Err(KubeSkip::StandardInput),
            _ => return Err(KubeSkip::Elsewhere),
        }
    }
    let shell = |c: &[String]| SHELLS.contains(&name(c).as_str()) && c.get(1).is_some_and(|o| o.starts_with('-') && o.contains('c'));
    let mut directory = Directory::Same;
    let mut switched = false;
    for c in found[..at].iter().filter(|c| !carries(c)) {
        let program = name(c);
        match program.as_str() {
            "source" | "." | "eval" | "iex" | "invoke-expression" | "alias" | "set-alias" => return Err(KubeSkip::EarlierPart),
            "cd" | "chdir" | "sl" | "set-location" | "pushd" | "push-location" | "popd" | "pop-location" => {
                directory = match directory {
                    Directory::Same => only_directory(line, c).map_or(Directory::Unknown, Directory::Changed),
                    _ => Directory::Unknown,
                };
            }
            "kubectl" | "oc" | "kubectl.exe" | "kubectx" | "kubens" => {
                let verb = c.iter().skip(1).find(|w| !w.starts_with('-')).map(String::as_str);
                switched |= !program.starts_with("kubectl") || matches!(verb, Some("config" | "ctx" | "ns")) && !c.iter().any(|w| matches!(w.as_str(), "view" | "current-context" | "get-contexts" | "get-clusters"));
            }
            _ if own_context || NEUTRAL.contains(&program.as_str()) || shell(c) || CARRIERS.contains(&program.as_str()) => {}
            _ => return Err(KubeSkip::EarlierPart),
        }
    }
    // A change of the context counts only when the line says to which.
    if switched && !own_context && command.context.is_none() && command.namespace.is_none() {
        return Err(KubeSkip::EarlierPart);
    }
    Ok(directory)
}

/// The directory of `cd DIR && …` at the beginning of the line, the one form in which it is certain.
fn only_directory(line: &str, cd: &[String]) -> Option<String> {
    let [_, dir] = cd else { return None };
    let head = line.trim_start();
    let end = head.find(['&', ';', '|', '\n'])?;
    let certain = head[..end].starts_with(cd[0].as_str()) && (head[end..].starts_with("&&") || head[end..].starts_with([';', '\n']));
    (certain && !dir.starts_with('-') && !shell_only(dir.strip_prefix("~/").unwrap_or(dir))).then(|| dir.clone())
}

/// The options that choose the cluster, the login and the namespace.
fn reach(p: &Parsed<'_>, line: &str, c: &KubeCommand) -> Result<Vec<String>, KubeSkip> {
    if c.other_server || c.choice == Choice::Switches {
        return Err(KubeSkip::ClusterUnknown);
    }
    // A function or an alias of the name; the other doubts of `Choice::Unclear` are looked at one by one here.
    if super::contexts::redefined(line) || DECIDING_VARIABLES.iter().any(|v| assigns(line, v)) {
        return Err(KubeSkip::ClusterUnknown);
    }
    let mut out = Vec::new();
    for (name, value) in p.options.iter().filter(|(n, _)| REACH.contains(&n.as_str())) {
        let value = value.filter(|v| !v.is_empty()).ok_or(KubeSkip::UnknownOption)?;
        if shell_only(value) && !(name == "kubeconfig" && value.starts_with("~/") && !shell_only(&value[1..])) {
            return Err(KubeSkip::ShellOnly);
        }
        out.push(format!("--{name}={value}"));
    }
    if p.option("kubeconfig").is_none() {
        match c.kubeconfig.as_deref() {
            // `KUBECONFIG=a:b` names several files, `a | b` is a line that sets it twice; `--kubeconfig` takes one.
            Some(f) if f.contains(" | ") || f.contains(';') || f.char_indices().any(|(i, c)| c == ':' && !(i == 1 && f[2..].starts_with('\\'))) => return Err(KubeSkip::ClusterUnknown),
            Some(f) if shell_only(f) && !(f.starts_with("~/") && !shell_only(&f[1..])) => return Err(KubeSkip::ClusterUnknown),
            Some(f) => out.push(format!("--kubeconfig={f}")),
            None if line.contains("KUBECONFIG") => return Err(KubeSkip::ClusterUnknown),
            None => {}
        }
    }
    // Chosen by an earlier command of the line, which has not run yet.
    for (name, chosen) in [("context", &c.context), ("namespace", &c.namespace)] {
        if let Some(value) = chosen.as_deref().filter(|_| p.option(name).is_none()) {
            if shell_only(value) || value.starts_with('-') {
                return Err(KubeSkip::ShellOnly);
            }
            out.push(format!("--{name}={value}"));
        }
    }
    Ok(out)
}

/// Whether the line sets a variable whose name (with `=`) or beginning is `name`.
fn assigns(line: &str, name: &str) -> bool {
    line.match_indices(name).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let rest = &line[at + name.trim_end_matches('=').len()..];
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_').trim_start();
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '{')) && rest.starts_with('=')
    })
}

/// Whether a word has something that the shell replaces, or a mark that is lost in the reading of the line.
fn shell_only(word: &str) -> bool {
    word.is_empty() || word.starts_with(['~', '@']) || word.contains(['$', '`', '*', '?', '[', ']', '{', '}', '<', '>', '(', ')', '"', '\'']) || word.contains(char::is_control)
}

/// A name, a kind or a taint: what kubectl takes as a word, and nothing that is an option.
fn plain(word: &str) -> Result<String, KubeSkip> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._:/,=+@%-".contains(c);
    if word.is_empty() || word.starts_with('-') || !word.chars().all(allowed) { Err(KubeSkip::ShellOnly) } else { Ok(word.to_string()) }
}

/// The objects of a command and how to read what would happen to them, and the namespaces that a `delete` names.
fn reading(p: &Parsed<'_>, oc: bool) -> Result<(KubeReading, Vec<String>), KubeSkip> {
    // The options of a verb by the list in which it stands; `--name=value` keeps every word one.
    let options = |allowed: &[&str]| -> Result<Vec<String>, KubeSkip> {
        let mut out = Vec::new();
        for (name, value) in &p.options {
            if name == "kustomize" {
                return Err(KubeSkip::RemoteManifest);
            }
            if REACH.contains(&name.as_str()) || LEFT_OUT.contains(&name.as_str()) {
                continue;
            }
            if !allowed.contains(&name.as_str()) {
                return Err(KubeSkip::UnknownOption);
            }
            match value {
                None => out.push(format!("--{name}")),
                Some(v) => {
                    check(name, v)?;
                    out.push(format!("--{name}={v}"));
                }
            }
        }
        Ok(out)
    };
    // What stands behind `--` is no option for kubectl, but it may look like one here.
    if p.rest.is_some() {
        return Err(KubeSkip::NoDryRun);
    }
    let at = usize::from(p.word(0) == Some("adm"));
    let verb = p.word(at).unwrap_or_default();
    let words = |from: usize| p.positional.iter().skip(from).map(|(_, w)| plain(w)).collect::<Result<Vec<_>, _>>();
    let dry_run = |verb: &[&str], names: Vec<String>, options: Vec<String>, output: &[&str]| {
        let out = verb.iter().map(|w| w.to_string()).chain(names).chain(options);
        out.chain(["--dry-run=server".to_string()]).chain(output.iter().map(|w| w.to_string())).collect::<Vec<_>>()
    };
    let name = ["--output=name"];
    let manifests = ["filename", "recursive"];
    let plan = match verb {
        "delete" => {
            let names = words(1)?;
            let options = options(&["all", "all-namespaces", "selector", "field-selector", "ignore-not-found", "filename", "recursive"])?;
            let kind = |w: &str| matches!(w.to_ascii_lowercase().as_str(), "namespace" | "namespaces" | "ns" | "project" | "projects");
            let spaces = match names.split_first() {
                Some((first, rest)) if kind(first) => rest.to_vec(),
                _ => names.iter().filter_map(|n| n.split_once('/')).filter(|(k, _)| kind(k)).map(|(_, n)| n.to_string()).collect(),
            };
            return Ok((KubeReading::DryRun(dry_run(&["delete"], names, options, &name)), spaces));
        }
        "scale" if p.value("replicas").is_some_and(is_zero) => {
            KubeReading::DryRun(dry_run(&["scale"], words(1)?, options(&["replicas", "current-replicas", "resource-version", "selector", "all", "filename", "recursive"])?, &name))
        }
        "patch" => KubeReading::DryRun(dry_run(&["patch"], words(1)?, options(&["patch", "type", "subresource", "filename", "recursive"])?, &name)),
        // The rollback of an OpenShift deployment configuration is `oc`'s own, and whether it knows a dry run is not certain.
        "rollout" if !oc && p.word(1) == Some("undo") => {
            KubeReading::DryRun(dry_run(&["rollout", "undo"], words(2)?, options(&["to-revision", "selector", "filename", "recursive"])?, &name))
        }
        "apply" if p.on("prune") => {
            KubeReading::Pruned(dry_run(&["apply"], words(1)?, options(&["prune", "prune-allowlist", "prune-whitelist", "all", "selector", "filename", "recursive"])?, &[]))
        }
        "apply" | "replace" if p.on("force") => {
            words(1)?.is_empty().then_some(()).ok_or(KubeSkip::NoDryRun)?;
            let files = options(&manifests)?;
            files.iter().any(|f| f.starts_with("--filename=")).then_some(()).ok_or(KubeSkip::NoDryRun)?;
            KubeReading::Existing(["get".to_string()].into_iter().chain(files).chain(["--ignore-not-found".to_string(), "--output=name".to_string()]).collect())
        }
        "drain" | "taint" => {
            let names = words(at + 1)?;
            options(&["selector", "pod-selector", "all"])?;
            let nodes: Vec<String> = names
                .iter()
                .enumerate()
                .filter(|(i, n)| verb == "drain" || !(*i == 0 && matches!(n.as_str(), "node" | "nodes" | "no")) && !n.contains([':', '=']) && !n.ends_with('-'))
                .map(|(_, n)| n.split_once('/').map_or(n.as_str(), |(_, n)| n).to_string())
                .collect();
            let selector = p.value("selector").map(String::from);
            if nodes.is_empty() && selector.is_none() && !p.on("all") || nodes.iter().any(|n| n.contains([',', '/', '='])) {
                return Err(KubeSkip::NoDryRun);
            }
            KubeReading::Pods { nodes, selector, pod_selector: p.value("pod-selector").filter(|_| verb == "drain").map(String::from) }
        }
        _ => return Err(KubeSkip::NoDryRun),
    };
    Ok((plan, Vec::new()))
}

/// Whether the value of an option is what kubectl will get.
fn check(name: &str, value: &str) -> Result<(), KubeSkip> {
    match name {
        // Quoted JSON has every mark but the two that a shell replaces inside double quotes.
        "patch" if value.contains(['$', '`']) => Err(KubeSkip::ShellOnly),
        "patch" => Ok(()),
        "filename" => value.split(',').try_for_each(|f| match f {
            "-" => Err(KubeSkip::StandardInput),
            f if ["/dev/", "/proc/"].iter().any(|d| f.starts_with(d)) => Err(KubeSkip::StandardInput),
            f if f.contains("://") => Err(KubeSkip::RemoteManifest),
            f if f.strip_prefix('~').is_some_and(|rest| rest.starts_with('/') && !shell_only(rest)) => Ok(()),
            f if shell_only(f) => Err(KubeSkip::ShellOnly),
            _ => Ok(()),
        }),
        "selector" | "field-selector" | "pod-selector" if !value.contains(['$', '`', '*']) => Ok(()),
        _ if shell_only(value) => Err(KubeSkip::ShellOnly),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::cloud_risks;

    fn plan_in(line: &str, dialect: Dialect) -> Result<KubePlan, KubeSkip> {
        let risks = cloud_risks(line, dialect);
        assert!(!risks.is_empty(), "not held: {line}");
        kube_plan(line, dialect, &risks[0])
    }

    fn plan(line: &str) -> Result<KubePlan, KubeSkip> {
        plan_in(line, Dialect::Posix)
    }

    /// The arguments of the reading with those of the reach, as one line.
    fn args(line: &str) -> String {
        let p = plan(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        let (mark, words) = match p.reading {
            KubeReading::DryRun(a) => ("", a),
            KubeReading::Pruned(a) => ("pruned: ", a),
            KubeReading::Existing(a) => ("existing: ", a),
            KubeReading::Pods { nodes, selector, pod_selector } => return format!("pods on {nodes:?} {selector:?} {pod_selector:?} {}", p.reach.join(" ")).trim_end().to_string(),
        };
        format!("{mark}{} {}", words.join(" "), p.reach.join(" ")).trim_end().to_string()
    }

    #[test]
    fn every_plan_is_a_dry_run_on_the_server_or_a_read() {
        for (line, expected) in [
            ("kubectl delete pod web-0", "delete pod web-0 --dry-run=server --output=name"),
            ("kubectl --context prod -n shop delete deploy/web svc/web --force --grace-period=0 --wait=false", "delete deploy/web svc/web --dry-run=server --output=name --context=prod --namespace=shop"),
            ("kubectl delete pods -l 'app in (a,b)' -A", "delete pods --selector=app in (a,b) --all-namespaces --dry-run=server --output=name"),
            ("kubectl delete pvc --all -n shop -o yaml", "delete pvc --all --dry-run=server --output=name --namespace=shop"),
            ("kubectl delete -f k8s/ -R", "delete --filename=k8s/ --recursive --dry-run=server --output=name"),
            ("kubectl scale deploy web --replicas=0", "scale deploy web --replicas=0 --dry-run=server --output=name"),
            ("kubectl patch deploy web -p '{\"spec\":{\"replicas\":0}}'", "patch deploy web --patch={\"spec\":{\"replicas\":0}} --dry-run=server --output=name"),
            ("kubectl rollout undo deploy/web --to-revision=3", "rollout undo deploy/web --to-revision=3 --dry-run=server --output=name"),
            ("kubectl apply --prune -l app=web -f app.yaml --force", "pruned: apply --prune --selector=app=web --filename=app.yaml --dry-run=server"),
            ("kubectl apply --force -f app.yaml", "existing: get --filename=app.yaml --ignore-not-found --output=name"),
            ("kubectl replace --force -f a.yaml -f b.yaml", "existing: get --filename=a.yaml --filename=b.yaml --ignore-not-found --output=name"),
            ("kubectl drain node-1 --ignore-daemonsets --delete-emptydir-data --force", "pods on [\"node-1\"] None None"),
            ("kubectl drain -l pool=old --pod-selector=app=web", "pods on [] Some(\"pool=old\") Some(\"app=web\")"),
            ("kubectl --context prod taint nodes n1 n2 dedicated=x:NoExecute other-", "pods on [\"n1\", \"n2\"] None None --context=prod"),
            ("oc adm drain node-1", "pods on [\"node-1\"] None None"),
            ("KUBECONFIG=/srv/own.yaml kubectl delete ns shop", "delete ns shop --dry-run=server --output=name --kubeconfig=/srv/own.yaml"),
            ("kubectl --kubeconfig ~/.kube/prod delete ns shop", "delete ns shop --dry-run=server --output=name --kubeconfig=~/.kube/prod"),
            ("kubectl config use-context prod && kubectl delete ns shop", "delete ns shop --dry-run=server --output=name --context=prod"),
            ("kubens shop; kubectl delete pod x", "delete pod x --dry-run=server --output=name --namespace=shop"),
            ("nohup timeout 60 kubectl delete ns shop &", "delete ns shop --dry-run=server --output=name"),
            ("bash -lc 'kubectl get pods; kubectl delete ns shop'", "delete ns shop --dry-run=server --output=name"),
            ("aws eks update-kubeconfig --name x; kubectl --context prod delete ns shop", "delete ns shop --dry-run=server --output=name --context=prod"),
        ] {
            assert_eq!(args(line), expected, "{line}");
        }
        assert_eq!(plan("kubectl delete ns shop cart").unwrap().namespaces, ["shop", "cart"]);
        assert_eq!(plan("kubectl delete namespace/shop pod/x").unwrap().namespaces, ["shop"]);
        assert!(plan("kubectl delete pod ns").unwrap().namespaces.is_empty());
    }

    #[test]
    fn a_doubt_ends_the_plan() {
        use KubeSkip::*;
        for (line, why) in [
            ("ssh host.example.test kubectl delete ns shop", Elsewhere),
            ("docker exec tools kubectl delete ns shop", Elsewhere),
            ("k3s kubectl delete ns shop", Elsewhere),
            ("sudo kubectl delete ns shop", Elsewhere),
            ("kubectl --server https://x.example.test delete ns shop", ClusterUnknown),
            ("kubectl --cluster x delete ns shop", ClusterUnknown),
            ("KUBECONFIG=a:b kubectl delete ns shop", ClusterUnknown),
            ("KUBECONFIG=$X kubectl delete ns shop", ClusterUnknown),
            ("HOME=/srv/x kubectl delete ns shop", ClusterUnknown),
            ("AWS_PROFILE=prod kubectl delete ns shop", ClusterUnknown),
            ("alias kubectl='kubectl --context prod'; kubectl delete ns shop", ClusterUnknown),
            ("kubectl() { command kubectl --context prod \"$@\"; }; kubectl delete ns shop", ClusterUnknown),
            ("aws eks update-kubeconfig --name prod && kubectl delete ns shop", EarlierPart),
            ("source env.sh; kubectl --context prod delete ns shop", EarlierPart),
            ("kubectx - && kubectl delete ns shop", EarlierPart),
            ("helm template x > app.yaml; kubectl delete -f app.yaml", EarlierPart),
            ("kubectl delete -f - <<EOF\nkind: Pod\nEOF", StandardInput),
            ("cat x.yaml | kubectl delete -f /dev/stdin", StandardInput),
            ("cat names | xargs kubectl delete pod", StandardInput),
            ("for p in a b; do kubectl delete pod \"$p\" --wait; done", ShellOnly),
            ("kubectl delete -f 'k8s/*.yaml'", ShellOnly),
            ("kubectl --context \"$CTX\" delete ns shop", ShellOnly),
            ("k delete ns shop", ShellOnly),
            ("./kubectl delete ns shop", OtherProgram),
            ("cd app && bin/kubectl delete -f app.yaml", OtherProgram),
            ("/srv/app/bin/oc delete ns shop", OtherProgram),
            ("env ./kubectl delete ns shop", OtherProgram),
            ("kubectl delete -f https://example.test/app.yaml", RemoteManifest),
            ("kubectl delete -k overlays/prod", RemoteManifest),
            ("kubectl delete pod x --dry-run=none", UnknownOption),
            ("kubectl delete pod x --token=not-a-real-token", UnknownOption),
            ("kubectl delete pod x --insecure-skip-tls-verify", UnknownOption),
            ("kubectl delete --raw /api/v1/namespaces/x", UnknownOption),
            ("kubectl exec web-0 -- rm -rf /data", NoDryRun),
            ("kubectl debug web-0 --copy-to=x --replace --image=busybox", NoDryRun),
            ("kubectl replace --raw /api/v1/namespaces/x/finalize -f x.json", NoDryRun),
            ("oc adm prune images --confirm", NoDryRun),
            ("oc rollout undo dc/web", NoDryRun),
            ("helm uninstall web", NoDryRun),
            ("cd a; cd b; kubectl delete -f app.yaml", DirectoryUnknown),
            ("cd $X && kubectl delete -f app.yaml", DirectoryUnknown),
            ("cd a || kubectl delete -f app.yaml", DirectoryUnknown),
        ] {
            assert_eq!(plan(line), Err(why), "{line}");
        }
    }

    #[test]
    fn the_directory_counts_only_for_relative_paths() {
        let dir = |line: &str| plan(line).unwrap().dir;
        assert_eq!(dir("cd /srv/app && kubectl delete -f k8s/").as_deref(), Some("/srv/app"));
        assert_eq!(dir("cd ~/app; kubectl delete -f app.yaml").as_deref(), Some("~/app"));
        assert_eq!(dir("cd /srv/app && kubectl delete -f /srv/x.yaml"), None);
        assert_eq!(dir("cd a; cd b; kubectl delete ns shop"), None);
        assert_eq!(dir("kubectl delete -f app.yaml"), None);
    }

    #[test]
    fn on_windows() {
        for line in ["kubectl delete ns shop", "kubectl.exe delete ns shop", "kubectl get ns; kubectl delete ns shop"] {
            let p = plan_in(line, Dialect::Windows).unwrap_or_else(|e| panic!("{line}: {e:?}"));
            assert_eq!(p.reading, KubeReading::DryRun(["delete", "ns", "shop", "--dry-run=server", "--output=name"].map(String::from).to_vec()), "{line}");
        }
        for line in [r".\kubectl.exe delete ns shop", r"& 'C:\srv\app\kubectl.exe' delete ns shop"] {
            assert_eq!(plan_in(line, Dialect::Windows), Err(KubeSkip::OtherProgram), "{line}");
        }
        assert_eq!(plan_in("$env:AWS_PROFILE = 'prod'; kubectl delete ns shop", Dialect::Windows), Err(KubeSkip::ClusterUnknown));
    }

    /// Nothing of the held command can take the dry run back, whatever stands in it.
    #[test]
    fn no_option_of_the_command_reaches_the_plan_unchecked() {
        for extra in ["--dry-run=none", "--dry-run", "--dry-run=server=false", "--raw=/x", "--kustomize=.", "--server=https://x", "--new-option", "-X", "-- --dry-run=none", "--profile=cpu"] {
            for line in [format!("kubectl delete pod x {extra}"), format!("kubectl {extra} delete pod x"), format!("kubectl scale deploy x --replicas=0 {extra}")] {
                let risks = cloud_risks(&line, Dialect::Posix);
                if let Some(Ok(p)) = risks.first().map(|r| kube_plan(&line, Dialect::Posix, r)) {
                    panic!("{line}: {p:?}");
                }
            }
        }
    }
}
