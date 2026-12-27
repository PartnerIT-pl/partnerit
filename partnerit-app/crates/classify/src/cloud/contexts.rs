//! Which cluster the `kubectl` (also `oc`) and `helm` commands of a line act on, as far as the line tells (job-iwj4.5):
//! for the correction of a command without a context, and for naming the cluster of a held command.
//!
//! Only commands of the machine whose shell reads the line: what `ssh` or `docker exec` carries elsewhere, and the
//! clients that bring their own cluster (`k3s kubectl`, `microk8s kubectl`, `minikube kubectl`), are left out, because the
//! contexts of this machine mean nothing for them.
//!
//! A refusal for a missing context is a help, not a guard, so every doubt is [`Choice::Unclear`] and nothing is refused: a
//! verb that is not one of kubectl's own (a plugin places its options differently), a substitution or a variable that may
//! carry the option, an alias or a function of the tool defined in the line, `KUBECONFIG` anywhere in it.

use std::cell::RefCell;

use super::{basename, carried, command, env_value, tool_and_args, trim_objects, Chosen, CloudRisk, CloudTool, Parsed, HELM_VALUES, KUBECTL_SHORTS, KUBECTL_VALUES};
use crate::detect::{detect_in, Dialect};

/// What a command does with the choice of the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// It names its cluster: a context, or a server or cluster entry on the command line.
    Named,
    /// It acts on the cluster of whatever context is current.
    Missing,
    /// It changes the current context (or its namespace) in the person's file.
    Switches,
    /// It contacts no cluster.
    Local,
    /// The line does not tell.
    Unclear,
}

/// One `kubectl`, `oc` or `helm` command of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeCommand {
    pub tool: CloudTool,
    /// The command word as written.
    pub program: String,
    pub args: Vec<String>,
    pub choice: Choice,
    /// From the option, from `HELM_KUBECONTEXT`, or from `kubectl config use-context` earlier in the line.
    pub context: Option<String>,
    /// From the option, or `KUBECONFIG` set in the line.
    pub kubeconfig: Option<String>,
    /// A server, a cluster entry or `--kube-apiserver`: the context does not say which cluster it is.
    pub other_server: bool,
    pub namespace: Option<String>,
    /// What the gate holds it for.
    pub risk: Option<CloudRisk>,
}

impl KubeCommand {
    /// The option that names the context.
    pub fn context_option(&self) -> &'static str {
        if self.tool == CloudTool::Helm { "--kube-context" } else { "--context" }
    }
}

/// kubectl's own verbs that contact the cluster (`kubectl --help`, 1.37, and those of `oc`). Any other verb is a plugin or
/// needs no cluster.
const KUBECTL_CLUSTER_VERBS: [&str; 48] = [
    "create", "expose", "run", "set", "explain", "get", "edit", "delete", "rollout", "scale", "autoscale", "certificate", "cluster-info", "top",
    "cordon", "uncordon", "drain", "taint", "describe", "logs", "attach", "exec", "port-forward", "proxy", "cp", "auth", "debug", "events", "diff",
    "apply", "patch", "replace", "wait", "label", "annotate", "api-resources", "api-versions", "version", "adm", "rsh", "status", "process", "rollback",
    "new-app", "start-build", "tag", "policy", "extract",
];
const HELM_CLUSTER_VERBS: [&str; 14] = ["install", "upgrade", "uninstall", "delete", "del", "un", "list", "ls", "get", "status", "history", "hist", "rollback", "test"];

/// The cluster commands of `line` that run on this machine, in order of appearance.
pub fn kube_commands(line: &str, dialect: Dialect) -> Vec<KubeCommand> {
    let found: RefCell<Vec<KubeCommand>> = RefCell::new(Vec::new());
    let chosen = RefCell::new(Chosen::default());
    let doubt = redefined(line);
    // The answer is never "found", so the scanner goes on through the whole line.
    detect_in(line, dialect, &|words| {
        if carried(words).is_none() {
            found.borrow_mut().extend(read(words, line, &mut chosen.borrow_mut(), doubt));
        }
        None
    });
    let mut out: Vec<KubeCommand> = Vec::new();
    for c in found.into_inner() {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    // A Windows line is read twice. A line that PowerShell continues with a backtick, or bash with a backslash, loses its
    // later options in the other reading: such a half is not a command of its own.
    if dialect == Dialect::Windows {
        let words = |c: &KubeCommand| c.args.iter().filter(|a| !matches!(a.as_str(), "\\" | "`")).cloned().collect::<Vec<_>>();
        let all: Vec<(Choice, Vec<String>)> = out.iter().map(|c| (c.choice, words(c))).collect();
        out = out
            .into_iter()
            .enumerate()
            .filter(|(i, c)| {
                let own = words(c);
                c.choice != Choice::Missing || !all.iter().enumerate().any(|(j, (choice, w))| j != *i && *choice != Choice::Missing && own.iter().all(|a| w.contains(a)))
            })
            .map(|(_, c)| c)
            .collect();
    }
    out
}

/// Whether the line gives one of the names another meaning.
pub(super) fn redefined(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    ["aliask", "aliasoc", "aliashelm", "functionkubectl", "functionhelm", "functionoc", "functionk", "kubectl()", "helm()", "oc()", "set-alias"].iter().any(|p| lower.contains(p))
}

/// Whether a word may stand for options the line does not show.
fn may_hide_options(word: &str, line: &str, first: bool) -> bool {
    // The scanner ends a word at the parenthesis of `$(…)`, so what follows it is lost.
    if word.ends_with('$') || word.contains('`') || word.starts_with("<(") || matches!(word, "<" | ">" | "@" | "(") {
        return true;
    }
    // A splatted variable of PowerShell.
    if word.strip_prefix('@').is_some_and(|n| n.starts_with(|c: char| c.is_ascii_alphabetic())) {
        return true;
    }
    let Some(name) = word.strip_prefix('$') else { return false };
    let name = name.trim_start_matches('{');
    if first || name.starts_with(['@', '*']) || name.contains("[@]") || name.contains("[*]") {
        return true;
    }
    let name: String = name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let lower = name.to_ascii_lowercase();
    ["arg", "opt", "flag", "ctx", "context", "kube", "extra"].iter().any(|p| lower.contains(p)) || env_value(line, &name, None).is_some_and(|v| v.contains("--"))
}

fn read(words: &[&str], line: &str, chosen: &mut Chosen, doubt: bool) -> Option<KubeCommand> {
    let program = words.first()?.to_string();
    let base = basename(&program);
    let plain = |choice, tool| KubeCommand {
        tool,
        program: program.clone(),
        args: words[1..].iter().map(|w| w.to_string()).collect(),
        choice,
        context: None,
        kubeconfig: None,
        other_server: false,
        namespace: None,
        risk: None,
    };
    if matches!(base, "kubectx" | "kubens") {
        let switches = words.get(1).is_some_and(|w| !w.starts_with('-') || *w == "-");
        command(words, line, None, chosen, 0);
        return switches.then(|| plain(if doubt { Choice::Unclear } else { Choice::Switches }, CloudTool::Kubectl));
    }
    let (tool, args) = tool_and_args(words).filter(|(t, _)| matches!(t, CloudTool::Kubectl | CloudTool::Helm))?;
    // `k3s kubectl`, `microk8s.helm`: another cluster than any context of this machine.
    if args.len() + 1 != words.len() || base.contains('.') && !base.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let helm = tool == CloudTool::Helm;
    let helm_shorts = [('n', "namespace", true), ('f', "values", true), ('l', "labels", true), ('o', "output", true), ('i', "install", false), ('h', "help", false)];
    let p = if helm { Parsed::new(args, &HELM_VALUES, &helm_shorts) } else { Parsed::new(args, &KUBECTL_VALUES, &KUBECTL_SHORTS) };
    let option = p.value(if helm { "kube-context" } else { "context" });
    // (The namespace that the command itself chooses counts, the context does not: it is what the command names.)
    let before = chosen.of(p.value("kubeconfig")).context.clone();
    let risk = command(words, line, None, chosen, 0).map(trim_objects);
    let chosen = chosen.of(p.value("kubeconfig"));
    let context = option.map(String::from).or_else(|| helm.then(|| env_value(line, "HELM_KUBECONTEXT", Some(tool))).flatten()).or(before);
    let kubeconfig = p.value("kubeconfig").map(String::from).or_else(|| env_value(line, "KUBECONFIG", Some(tool)));
    let other_server = ["cluster", "server", "kube-apiserver"].iter().any(|o| p.option(o).is_some());
    let verb = p.word(0);
    let choice = if p.on("help") || verb.is_none_or(|v| v == "help") {
        Choice::Local
    } else if let Some(c) = (!helm).then(|| switch(&p)).flatten() {
        c
    } else if !(if helm { &HELM_CLUSTER_VERBS[..] } else { &KUBECTL_CLUSTER_VERBS[..] }).contains(&verb.unwrap_or("")) {
        // A plugin, or a command of local files; a variable in the place of the verb is not known either.
        if verb.is_some_and(|v| v.contains('$')) { Choice::Unclear } else { Choice::Local }
    } else if no_cluster(&p, helm) {
        Choice::Local
    } else if context.is_some() || other_server {
        Choice::Named
    } else {
        // What follows `--` belongs to the command inside the container.
        let own = &args[..args.len() - p.rest.map_or(0, <[&str]>::len)];
        let first = p.positional.first().map(|(i, _)| *i);
        let hidden = own.iter().enumerate().any(|(i, w)| may_hide_options(w, line, first.is_some_and(|f| i <= f)));
        // The variable may be set by what the line runs (`source`, `read`), so its name alone is enough to doubt.
        if hidden || kubeconfig.is_some() || line.contains("KUBECONFIG") || line.contains("HELM_KUBECONTEXT") { Choice::Unclear } else { Choice::Missing }
    };
    let choice = if doubt { Choice::Unclear } else { choice };
    let namespace = p.value("namespace").map(String::from).or_else(|| helm.then(|| env_value(line, "HELM_NAMESPACE", Some(tool))).flatten()).or_else(|| chosen.namespace.clone());
    Some(KubeCommand { context, kubeconfig, other_server, namespace, risk, ..plain(choice, tool) })
}

/// `kubectl config …`, `oc project NAME`, and the plugins `ctx` and `ns`.
fn switch(p: &Parsed<'_>) -> Option<Choice> {
    let switches = match (p.word(0)?, p.word(1)) {
        // Another file than the person's (`--kubeconfig`) is the agent's own business.
        ("config", _) if p.option("kubeconfig").is_some() => false,
        ("config", Some("use-context" | "use")) => true,
        ("config", Some("set-context")) => p.on("current"),
        ("config", _) => false,
        ("project" | "ctx" | "ns", Some(_)) => true,
        _ => return None,
    };
    Some(if switches { Choice::Switches } else { Choice::Local })
}

/// Commands whose verb contacts a cluster, but not with these options.
fn no_cluster(p: &Parsed<'_>, helm: bool) -> bool {
    let dry = p.option("dry-run");
    // `helm install --dry-run` renders locally up to Helm 3; with kubectl the bare option is the client's, too.
    let client = matches!(dry, Some(None | Some("client" | "true")));
    client || (!helm && p.word(0) == Some("version") && p.on("client")) || (!helm && p.word(0) == Some("set") && p.on("local"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choices(line: &str, dialect: Dialect) -> Vec<(Choice, Option<String>)> {
        kube_commands(line, dialect).into_iter().map(|c| (c.choice, c.context)).collect()
    }

    #[test]
    fn a_command_without_a_context_is_found_where_the_scanner_finds_commands() {
        for line in [
            "kubectl get pods",
            "kubectl -n shop get pods -o name",
            "/usr/local/bin/kubectl get pods",
            "oc get pods",
            "helm list -A",
            "helm -n shop upgrade web ./chart",
            "kubectl get pods | grep web",
            "cd /srv && kubectl apply -f app.yaml",
            "sh -c 'kubectl get pods'",
            "bash -lc \"cd x; kubectl logs deploy/web\"",
            "echo web | xargs kubectl delete pod",
            "cat names | xargs -n1 -I{} kubectl delete pod {}",
            "sudo -u ops kubectl get nodes",
            "timeout 10 kubectl get pods",
            "K=kubectl; $K get pods",
            "for p in a b; do kubectl delete pod $p; done",
            "kubectl exec web-0 -- env --context x",
            "kubectl apply --dry-run=server -f app.yaml",
            "kubectl version",
            "kubectl apply -f - <<EOF\nkind: Pod\nEOF",
            "echo \"$(kubectl get pods -o name)\"",
        ] {
            assert_eq!(choices(line, Dialect::Posix), [(Choice::Missing, None)], "{line}");
        }
    }

    #[test]
    fn doubt_and_a_named_cluster_are_not_missing() {
        let named = |c: &str| vec![(Choice::Named, Some(c.to_string()))];
        assert_eq!(choices("kubectl --context prod get pods", Dialect::Posix), named("prod"));
        assert_eq!(choices("kubectl get pods --context=prod", Dialect::Posix), named("prod"));
        assert_eq!(choices("kubectl --context \"$CTX\" get pods", Dialect::Posix), named("$CTX"));
        assert_eq!(choices("helm --kube-context prod list", Dialect::Posix), named("prod"));
        assert_eq!(choices("HELM_KUBECONTEXT=prod helm list", Dialect::Posix), named("prod"));
        assert_eq!(choices("K='kubectl --context prod'; $K get pods", Dialect::Posix), named("prod"));
        for line in [
            "kubectl --server https://x.example.test get pods",
            "kubectl --cluster prod get pods",
            "kubectl config view",
            "kubectl config get-contexts",
            "kubectl --kubeconfig ./own.yaml config use-context x",
            "kubectl version --client",
            "kubectl completion bash",
            "kubectl kustomize ./overlay",
            "kubectl get --help",
            "kubectl help get",
            "kubectl",
            "kubectl create deployment web --image=x --dry-run=client -o yaml",
            "helm template web ./chart",
            "helm repo add x https://charts.example.test",
            "helm show values x/web",
            "KUBECONFIG=./own.yaml kubectl get pods",
            "export KUBECONFIG=./own.yaml; kubectl get pods",
            "source env.sh; echo $KUBECONFIG; kubectl get pods",
            "kubectl --kubeconfig ./own.yaml get pods",
            "kubectl $KARGS get pods",
            "kubectl $(flags) get pods",
            "kubectl delete pod $(cat names) --context prod",
            "kubectl delete pod `cat names` --context prod",
            "kubectl get pods \"$@\"",
            "kubectl get pods $EXTRA",
            "X='--context prod'; kubectl get pods $X",
            "alias kubectl='kubectl --context prod'; kubectl get pods",
            "kubectl() { command kubectl --context prod \"$@\"; }; kubectl get pods",
            "kubectl argo rollouts list",
            "k3s kubectl get pods",
            "minikube kubectl -- get pods",
            "ssh host.example.test kubectl get pods",
            "docker exec tools kubectl get pods",
            "echo kubectl get pods",
            "grep -r 'kubectl get pods' docs",
            "git commit -m 'kubectl get pods'",
        ] {
            let c = choices(line, Dialect::Posix);
            assert!(c.iter().all(|(c, _)| !matches!(c, Choice::Missing | Choice::Switches)), "{line}: {c:?}");
        }
    }

    #[test]
    fn a_change_of_the_current_context_is_seen_and_counts_for_the_rest_of_the_line() {
        for line in ["kubectl config use-context prod", "kubectl config set-context --current --namespace=shop", "kubectx prod", "kubens shop", "kubectl ctx prod", "oc project shop"] {
            assert_eq!(kube_commands(line, Dialect::Posix).iter().map(|c| c.choice).collect::<Vec<_>>(), [Choice::Switches], "{line}");
        }
        let c = kube_commands("kubectl config use-context prod && kubectl -n shop delete pod x", Dialect::Posix);
        assert_eq!((c[1].choice, c[1].context.as_deref(), c[1].namespace.as_deref()), (Choice::Named, Some("prod"), Some("shop")));
        assert_eq!(c[1].risk.as_ref().unwrap().label(), "kubectl delete");
    }

    #[test]
    fn windows_lines() {
        for line in [
            "kubectl get pods",
            "kubectl.exe get pods",
            "& 'C:\\Program Files\\k8s\\kubectl.exe' get pods",
            "kubectl get pods | Select-String web",
            "cmd /c kubectl get pods",
            "powershell -Command \"kubectl get pods\"",
            "if ($true) { kubectl get pods }",
            "kubectl get pods; kubectl --context prod get svc",
        ] {
            let c = choices(line, Dialect::Windows);
            assert!(c.iter().any(|(c, _)| *c == Choice::Missing), "{line}: {c:?}");
        }
        for line in [
            "kubectl --context prod get pods",
            "kubectl get pods `\n  --context prod",
            "kubectl get pods \\\n  --context prod",
            "$env:KUBECONFIG = 'C:\\own.yaml'; kubectl get pods",
            "kubectl @opts get pods",
            "kubectl config view",
            "wsl kubectl --context prod get pods",
        ] {
            let c = choices(line, Dialect::Windows);
            assert!(c.iter().all(|(c, _)| *c != Choice::Missing), "{line}: {c:?}");
        }
    }
}
