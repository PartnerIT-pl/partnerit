//! Measures a held `kubectl` command on the cluster itself (job-yi5c, owner's decision 2026-12-27: always, by itself, with the person's
//! login). It runs only what [`kube_plan`] builds: dry runs on the server (`--dry-run=server`) and reads (`get`), with the kubectl, the
//! context, the kubeconfig and the namespace of the held command. `stdin` is empty, there is no terminal, every request and every command
//! has a time limit, and `KUBERC=off` keeps the person's kubectl preferences from adding options.
//!
//! What it runs is not free of side effects outside the objects: kubectl writes its discovery cache, and a credential plugin of the
//! kubeconfig runs and may renew its token, as for every other kubectl command of the person. So that the plugin is the person's own, a
//! kubeconfig that the command names is used only when the person knows it ([`crate::Executors::knows_kubeconfig`]), and on a server,
//! where nobody can tell, never.
//!
//! The standard error of kubectl is never shown: a credential plugin may print an address or a code to sign in with there. It only
//! chooses one of the reasons of [`CloudSkip`].

use partnerit_classify::cloud::{kube_plan, CloudRisk, KubePlan, KubeReading};
use partnerit_classify::Dialect;

use crate::exec::{ExecError, ExecOutput, PosixCommand, PosixExecutor};
use crate::limits::KUBE_TIMEOUT;
use crate::report::{CloudBasis, CloudCount, CloudSkip, Note};

/// How long one request to the cluster may take; below [`KUBE_TIMEOUT`], so that kubectl says itself that it got no answer.
const REQUEST_TIMEOUT: &str = "--request-timeout=8s";
/// The nodes whose pods are listed; every node is a command of its own.
const MAX_NODES: usize = 3;
/// What `get` lists of a namespace that goes. Secrets are left out: `get -o name` would fetch their content.
const NAMESPACE_KINDS: &str = "all,persistentvolumeclaims,configmaps,ingresses.networking.k8s.io";
const POD_COLUMNS: &str = "custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,OWNER:.metadata.ownerReferences[0].kind";

/// What a measurement found: the count for the headline, the names, and the remarks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Measured {
    pub count: CloudCount,
    pub names: Vec<String>,
    pub notes: Vec<Note>,
}

/// Where the command runs.
pub(crate) enum Place {
    /// The agent's own shell, on this machine.
    Local,
    /// The visible session on a server.
    Session,
}

struct Reader<'a> {
    exec: &'a dyn PosixExecutor,
    place: Place,
    plan: KubePlan,
    /// Takes one more command from the budget of the hold.
    allowed: &'a mut (dyn FnMut() -> bool + Send),
}

/// Measures the command of `line` that `risk` stands for.
pub(crate) async fn measure_kubectl(line: &str, risk: &CloudRisk, exec: &dyn PosixExecutor, place: Place, known: &(dyn Fn(&str) -> bool + Sync), allowed: &mut (dyn FnMut() -> bool + Send)) -> Result<Measured, CloudSkip> {
    // The shell of this machine reads a line of the agent's own shell; the one of an SSH session is a POSIX shell.
    let dialect = if cfg!(windows) && matches!(place, Place::Local) { Dialect::Windows } else { Dialect::Posix };
    let plan = kube_plan(line, dialect, risk)?;
    let local = matches!(place, Place::Local);
    if !plan.kubeconfigs().all(|f| local && known(f)) || local && plan.kubeconfigs().next().is_none() && wanders(std::env::var_os("KUBECONFIG").as_deref()) {
        return Err(CloudSkip::OtherKubeconfig);
    }
    let reading = plan.reading.clone();
    let namespaces = plan.namespaces.clone();
    let mut r = Reader { exec, place, plan, allowed };
    match reading {
        KubeReading::DryRun(args) => {
            let (mut names, missing) = r.names(args, true, |l| Some(l.to_string())).await?;
            let mut notes = vec![Note::CloudBasis { basis: CloudBasis::DryRun }];
            if missing {
                notes.push(Note::CloudBasis { basis: CloudBasis::SomeMissing });
            }
            for ns in namespaces.iter().take(2) {
                let args = ["get", NAMESPACE_KINDS, "--ignore-not-found", "--output=name"].map(String::from).to_vec();
                match r.names_in(args, Some(ns)).await {
                    Ok(held) => {
                        names.extend(held);
                        notes.push(Note::CloudBasis { basis: CloudBasis::Namespace });
                    }
                    Err(_) => notes.push(Note::CloudBasis { basis: CloudBasis::NamespaceUnread }),
                }
            }
            if namespaces.len() > 2 {
                notes.push(Note::CloudBasis { basis: CloudBasis::NamespaceUnread });
            }
            notes.dedup();
            Ok(Measured { count: CloudCount::Objects { count: names.len() as u64 }, names, notes })
        }
        KubeReading::Pruned(args) => {
            let (names, _) = r.names(args, false, |l| l.strip_suffix(" pruned (server dry run)").map(String::from)).await?;
            Ok(Measured { count: CloudCount::Objects { count: names.len() as u64 }, names, notes: vec![Note::CloudBasis { basis: CloudBasis::Pruned }] })
        }
        KubeReading::Existing(args) => {
            let (names, _) = r.names(args, false, |l| Some(l.to_string())).await?;
            Ok(Measured { count: CloudCount::Objects { count: names.len() as u64 }, names, notes: vec![Note::CloudBasis { basis: CloudBasis::Existing }] })
        }
        KubeReading::Pods { mut nodes, selector, pod_selector } => {
            if nodes.is_empty() {
                let args = ["get", "nodes", "--output=name"].map(String::from).into_iter().chain(selector.map(|s| format!("--selector={s}")));
                let found = r.names(args.collect(), false, |l| Some(l.to_string())).await?.0;
                nodes = found.iter().filter_map(|n| n.strip_prefix("node/")).map(String::from).collect();
            }
            if nodes.len() > MAX_NODES {
                return Err(CloudSkip::TooMany);
            }
            let mut names = Vec::new();
            for node in &nodes {
                let args = ["get", "pods", "--all-namespaces", "--no-headers"].map(String::from).into_iter();
                let args = args.chain([format!("--field-selector=spec.nodeName={node}"), format!("--output={POD_COLUMNS}")]);
                let args = args.chain(pod_selector.iter().map(|s| format!("--selector={s}")));
                // The pods of a DaemonSet stay, and one of the node itself (a static pod) cannot be ended through the cluster.
                let pod = |l: &str| match l.split_whitespace().collect::<Vec<_>>()[..] {
                    [ns, name, owner] if !matches!(owner, "DaemonSet" | "Node") => Some(format!("{ns}/{name}")),
                    _ => None,
                };
                names.extend(r.names(args.collect(), false, pod).await?.0);
            }
            Ok(Measured { count: CloudCount::Pods { count: names.len() as u64 }, names, notes: vec![Note::CloudBasis { basis: CloudBasis::Pods }] })
        }
    }
}

impl Reader<'_> {
    /// Runs one command and reads a name from each line that `name` takes. With `missing_ok`, objects that the cluster does not have
    /// end nothing: the names of the others count, and `true` says that some are missing.
    async fn names(&mut self, args: Vec<String>, missing_ok: bool, name: impl Fn(&str) -> Option<String>) -> Result<(Vec<String>, bool), CloudSkip> {
        let out = self.run(args, None).await?;
        let missing = missing_ok && out.exit_code == 1 && only_missing(&out.stderr);
        if out.exit_code != 0 && !missing {
            return Err(why(&out));
        }
        Ok((out.stdout.lines().filter_map(|l| name(l.trim())).filter(|n| is_name(n)).collect(), missing))
    }

    async fn names_in(&mut self, args: Vec<String>, namespace: Option<&str>) -> Result<Vec<String>, CloudSkip> {
        let out = self.run(args, namespace).await?;
        if out.exit_code != 0 {
            return Err(why(&out));
        }
        Ok(out.stdout.lines().map(|l| l.trim().to_string()).filter(|n| is_name(n)).collect())
    }

    /// One command, never without a mark that it only reads. `namespace` takes the place of the command's own.
    async fn run(&mut self, args: Vec<String>, namespace: Option<&str>) -> Result<ExecOutput, CloudSkip> {
        // The plan is built from lists; this holds even if one of them is changed.
        if args.first().is_none_or(|verb| verb != "get") && !args.iter().any(|a| a == "--dry-run=server") {
            return Err(CloudSkip::NoDryRun);
        }
        if !(self.allowed)() {
            return Err(CloudSkip::TooMany);
        }
        // Reads across the cluster take no namespace.
        let everywhere = args.iter().any(|a| a == "--all-namespaces") || args.get(1).is_some_and(|a| a == "nodes");
        let reach = self.plan.reach.iter().filter(|a| !((namespace.is_some() || everywhere) && a.starts_with("--namespace=")));
        let mut argv: Vec<String> = Vec::new();
        if matches!(self.place, Place::Session) {
            // On this machine the executor sets them ([`crate::exec::LocalExecutor`]). No display: a plugin opens no sign-in page.
            argv.extend(["env", "KUBERC=off", "BROWSER=false", "DISPLAY=", "WAYLAND_DISPLAY="].map(String::from));
        }
        argv.push(self.plan.program.clone());
        argv.extend(args);
        argv.extend(reach.cloned());
        argv.extend(namespace.map(|n| format!("--namespace={n}")));
        argv.push(REQUEST_TIMEOUT.into());
        self.home(&mut argv)?;
        let cmd = PosixCommand { argv, dir: self.plan.dir.clone(), timeout: KUBE_TIMEOUT };
        let out = self.exec.run(&cmd).await.map_err(|e| match e {
            ExecError::Unavailable(_) => CloudSkip::SessionBusy,
            ExecError::Failed(_) if matches!(self.place, Place::Session) => CloudSkip::Failed,
            ExecError::Failed(_) => CloudSkip::CannotStart,
        })?;
        if out.no_dir {
            return Err(CloudSkip::DirectoryUnknown);
        }
        if out.timed_out_after_secs.is_some() {
            return Err(CloudSkip::NoAnswer);
        }
        Ok(out)
    }

    /// `~/` in front of a file, which the shell would have replaced. No shell runs here, so on a server it stays unknown.
    fn home(&self, argv: &mut [String]) -> Result<(), CloudSkip> {
        for word in argv {
            for option in ["--kubeconfig=~/", "--filename=~/"] {
                let Some(rest) = word.strip_prefix(option) else { continue };
                let home = std::env::var("HOME").ok().filter(|h| !h.is_empty() && matches!(self.place, Place::Local)).ok_or(CloudSkip::ShellOnly)?;
                *word = format!("{}{}/{rest}", &option[..option.len() - 2], home.trim_end_matches('/'));
            }
        }
        Ok(())
    }
}

/// Whether a `KUBECONFIG` of the core has a relative entry: it means another file in every directory, also one of the project.
fn wanders(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| std::env::split_paths(v).any(|p| !p.as_os_str().is_empty() && !p.is_absolute()))
}

/// `pod/web-0`, `deployment.apps/web`, `shop/web-0`: nothing else of the output is shown.
fn is_name(line: &str) -> bool {
    line.len() <= 400 && line.split_once('/').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty()) && line.chars().all(|c| c.is_ascii_alphanumeric() || "._:/-".contains(c))
}

/// Whether every error is about an object that is not there.
fn only_missing(stderr: &str) -> bool {
    let mut errors = stderr.lines().filter(|l| l.starts_with("Error") || l.starts_with("error")).peekable();
    errors.peek().is_some() && errors.all(|l| l.starts_with("Error from server (NotFound)"))
}

/// The reason in the error text of kubectl.
fn why(out: &ExecOutput) -> CloudSkip {
    let text = out.stderr.to_ascii_lowercase();
    let has = |list: &[&str]| list.iter().any(|t| text.contains(t));
    if matches!(out.exit_code, 126 | 127) {
        CloudSkip::CannotStart
    } else if out.exit_code == 124 || has(&["context deadline exceeded", "i/o timeout", "client.timeout", "timed out", "tls handshake timeout"]) {
        CloudSkip::NoAnswer
    } else if has(&["does not support dry run", "doesn't support dry-run", "does not support dry-run", "sideeffects"]) {
        CloudSkip::DryRunRefused
    } else if has(&["(forbidden)", "is forbidden"]) {
        CloudSkip::Forbidden
    } else if has(&["unauthorized", "must be logged in", "getting credentials", "asked for the client to provide credentials", "executable", "token has expired", "please login", "please log in"]) {
        CloudSkip::Login
    } else if has(&["connection refused", "no such host", "unable to connect", "no route to host", "network is unreachable", "was refused"]) {
        CloudSkip::Unreachable
    } else if has(&["context was not found", "no context exists", "does not exist in the kubeconfig", "invalid configuration", "current-context", "error loading config"]) || text.contains("context \"") && text.contains("does not exist") {
        CloudSkip::ClusterUnknown
    } else {
        CloudSkip::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_read_and_the_text_is_not_kept() {
        let of = |code: i32, stderr: &str| why(&ExecOutput { exit_code: code, stderr: stderr.into(), ..ExecOutput::default() });
        for (text, expected) in [
            ("Error from server (Forbidden): pods \"x\" is forbidden: User \"dev\" cannot delete resource", CloudSkip::Forbidden),
            ("error: You must be logged in to the server (Unauthorized)", CloudSkip::Login),
            ("Unable to connect to the server: getting credentials: exec: executable aws failed with exit code 255", CloudSkip::Login),
            ("Error from server (BadRequest): admission webhook \"x.example.test\" does not support dry run", CloudSkip::DryRunRefused),
            ("Unable to connect to the server: dial tcp: lookup k8s.example.test: no such host", CloudSkip::Unreachable),
            ("The connection to the server localhost:8080 was refused - did you specify the right host or port?", CloudSkip::Unreachable),
            ("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)", CloudSkip::NoAnswer),
            ("error: context \"prod\" does not exist", CloudSkip::ClusterUnknown),
            ("error: the path \"app.yaml\" does not exist", CloudSkip::Failed),
        ] {
            assert_eq!(of(1, text), expected, "{text}");
        }
        assert_eq!(of(127, ""), CloudSkip::CannotStart);
        assert!(only_missing("Error from server (NotFound): pods \"a\" not found\nError from server (NotFound): pods \"b\" not found"));
        assert!(!only_missing("Error from server (NotFound): x\nError from server (Forbidden): y") && !only_missing(""));
    }

    #[cfg(unix)]
    #[test]
    fn a_relative_file_of_the_core_is_another_one_in_the_project() {
        for (value, expected) in [("/home/x/.kube/a:/home/x/.kube/b", false), ("", false), (":/home/x/a", false), ("k.yaml", true), ("/home/x/a:./k.yaml", true)] {
            assert_eq!(wanders(Some(value.as_ref())), expected, "{value}");
        }
        assert!(!wanders(None));
    }

    #[test]
    fn only_names_are_kept() {
        for ok in ["pod/web-0", "deployment.apps/web", "clusterrole.rbac.authorization.k8s.io/system:x"] {
            assert!(is_name(ok), "{ok}");
        }
        for no in ["Visit https://example.test/device and enter ABCD", "pod", "/x", "a/b\u{1b}[2K", ""] {
            assert!(!is_name(no), "{no}");
        }
    }
}
