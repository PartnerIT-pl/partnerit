//! The measurement of a held `kubectl` command (job-yi5c) with a stand-in for kubectl that writes down its exact arguments: what runs, that
//! nothing that changes the cluster ever runs without the dry run, and what the person is told. No cluster and no kubeconfig are used.
#![cfg(unix)]

use partnerit_classify::guard::{assess_local, assess_posix, Assessment, Context};
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::{measure_all, CloudBasis, CloudCount, CloudSkip, ExecError, ExecOutput, Executors, HoldItem, Limits, LocalExecutor, Note, Outcome, PosixCommand, PosixExecutor, PowerShellExecutor, Section};
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

/// The stand-in: one line of its log for each call (arguments separated by `|`), then what the case says. It fails the test's assertions
/// through its log when it is asked to change something.
const KUBECTL: &str = r#"#!/bin/sh
d=$(dirname "$0")
printf 'kuberc=%s tty=%s in=%s dir=%s' "$KUBERC" "$([ -t 0 ] && echo yes || echo no)" "$(cat | wc -c | tr -d ' ')" "$(basename "$PWD")" >> "$d/env"; echo >> "$d/env"
for a in "$@"; do printf '%s|' "$a"; done >> "$d/log"; echo >> "$d/log"
. "$d/answer"
"#;

struct World {
    dir: tempfile::TempDir,
}

/// The executor and the kubeconfig that the person knows.
struct Local(LocalExecutor, &'static str);
impl Executors for Local {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
    fn knows_kubeconfig(&self, file: &str) -> bool {
        file == self.1
    }
}

impl World {
    /// `answer`: shell code that prints for the arguments in `$*`.
    fn new(answer: &str) -> World {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("bin")).unwrap();
        std::fs::create_dir_all(dir.path().join("work/app")).unwrap();
        let program = dir.path().join("bin/kubectl");
        std::fs::write(&program, KUBECTL).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("bin/answer"), answer).unwrap();
        World { dir }
    }

    fn read(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("bin").join(name)).unwrap_or_default().lines().map(String::from).collect()
    }

    async fn measure(&self, line: &str) -> Vec<Section> {
        let path = format!("{}:{}", self.dir.path().join("bin").display(), std::env::var("PATH").unwrap());
        // `HOME` too: nothing here may look at the person's own files.
        let exec = Local(LocalExecutor::new(self.dir.path().join("work")).env("PATH", path).env("HOME", self.dir.path()), "~/.kube/own");
        let risks = assess_local(line);
        assert!(!risks.is_empty(), "not held: {line}");
        let r = measure_all(&[HoldItem::Local { command: line.into(), risks }], &exec, &Limits::default()).await;
        for call in self.read("log") {
            assert!(call.starts_with("get|") || call.contains("|--dry-run=server|"), "{line} ran: {call}");
            assert!(call.ends_with("--request-timeout=8s|"), "{call}");
        }
        r.sections
    }
}

fn count(s: &Section) -> Option<CloudCount> {
    if let Outcome::Cloud { measured, .. } = &s.outcome { *measured } else { panic!("{s:?}") }
}

fn skip(s: &Section) -> Option<CloudSkip> {
    s.notes.iter().find_map(|n| if let Note::CloudUnmeasured { reason, .. } = n { *reason } else { None })
}

#[tokio::test]
async fn the_exact_arguments_and_the_answer() {
    let w = World::new("echo pod/web-0; echo pod/web-1; echo 'Visit https://example.test and enter FAKE-CODE'");
    let s = &w.measure("cd app && kubectl --context prod -n shop delete pods -l app=web --force --wait=false").await[0];
    assert_eq!(w.read("log"), ["delete|pods|--selector=app=web|--dry-run=server|--output=name|--context=prod|--namespace=shop|--request-timeout=8s|"]);
    assert_eq!(w.read("env"), ["kuberc=off tty=no in=0 dir=work"], "no file is named, so the directory does not matter");
    assert_eq!((count(s), &s.items[..], s.more), (Some(CloudCount::Objects { count: 2 }), &["pod/web-0".to_string(), "pod/web-1".to_string()][..], 0));
    assert_eq!(s.summary_en(), "kubectl delete: deletes what it names in the cluster or the cloud account; 2 objects");
    assert!(s.notes.contains(&Note::CloudBasis { basis: CloudBasis::DryRun }) && skip(s).is_none(), "{:?}", s.notes);
    assert!(!format!("{s:?}").contains("FAKE-CODE"), "only names of the output are kept");

    let w = World::new("echo service/web");
    w.measure("cd app && kubectl delete -f k8s.yaml").await;
    assert_eq!(w.read("env"), ["kuberc=off tty=no in=0 dir=app"]);
}

#[tokio::test]
async fn a_namespace_is_counted_with_what_is_in_it() {
    let w = World::new("case \"$*\" in delete*) echo namespace/shop;; get*) echo deployment.apps/web; echo persistentvolumeclaim/data;; esac");
    let s = &w.measure("kubectl -n other delete ns shop").await[0];
    assert_eq!(
        w.read("log"),
        [
            "delete|ns|shop|--dry-run=server|--output=name|--namespace=other|--request-timeout=8s|",
            "get|all,persistentvolumeclaims,configmaps,ingresses.networking.k8s.io|--ignore-not-found|--output=name|--namespace=shop|--request-timeout=8s|",
        ]
    );
    assert_eq!((count(s), s.items.len()), (Some(CloudCount::Objects { count: 3 }), 3));
    let w = World::new("case \"$*\" in delete*) echo namespace/shop;; get*) echo 'Error from server (Forbidden): x is forbidden' >&2; exit 1;; esac");
    let s = &w.measure("kubectl delete ns shop").await[0];
    assert_eq!(count(s), Some(CloudCount::Objects { count: 1 }));
    assert!(s.notes.contains(&Note::CloudBasis { basis: CloudBasis::NamespaceUnread }), "{:?}", s.notes);
}

#[tokio::test]
async fn the_pods_of_a_drained_node() {
    let w = World::new("printf 'shop   web-0   ReplicaSet\\nkube-system   proxy-x   DaemonSet\\nkube-system  etcd-n1  Node\\nshop  one  <none>\\n'");
    let s = &w.measure("kubectl --context prod -n shop drain node-1 --ignore-daemonsets --delete-emptydir-data").await[0];
    assert_eq!(
        w.read("log"),
        ["get|pods|--all-namespaces|--no-headers|--field-selector=spec.nodeName=node-1|--output=custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,OWNER:.metadata.ownerReferences[0].kind|--context=prod|--request-timeout=8s|"]
    );
    assert_eq!((count(s), &s.items[..]), (Some(CloudCount::Pods { count: 2 }), &["shop/web-0".to_string(), "shop/one".to_string()][..]));

    let w = World::new("case \"$*\" in 'get nodes'*) for n in a b c d; do echo node/$n; done;; esac");
    let s = &w.measure("kubectl drain -l pool=old").await[0];
    assert_eq!((count(s), skip(s)), (None, Some(CloudSkip::TooMany)));
    assert_eq!(w.read("log"), ["get|nodes|--output=name|--selector=pool=old|--request-timeout=8s|"]);
}

#[tokio::test]
async fn the_other_verbs() {
    for (line, answer, logged, n, basis) in [
        ("kubectl scale deploy/web --replicas=0", "echo deployment.apps/web", "scale|deploy/web|--replicas=0|--dry-run=server|--output=name|", 1, CloudBasis::DryRun),
        ("kubectl rollout undo deploy/web", "echo deployment.apps/web", "rollout|undo|deploy/web|--dry-run=server|--output=name|", 1, CloudBasis::DryRun),
        ("kubectl replace --force -f a.yaml", "echo service/a", "get|--filename=a.yaml|--ignore-not-found|--output=name|", 1, CloudBasis::Existing),
        (
            "kubectl apply --prune -l app=x -f a.yaml",
            "echo 'service/a unchanged (server dry run)'; echo 'configmap/old pruned (server dry run)'",
            "apply|--prune|--selector=app=x|--filename=a.yaml|--dry-run=server|",
            1,
            CloudBasis::Pruned,
        ),
    ] {
        let w = World::new(answer);
        let s = &w.measure(line).await[0];
        assert_eq!(w.read("log"), [format!("{logged}--request-timeout=8s|")], "{line}");
        assert_eq!(count(s), Some(CloudCount::Objects { count: n }), "{line}");
        assert!(s.notes.contains(&Note::CloudBasis { basis }), "{line}: {:?}", s.notes);
    }
}

#[tokio::test]
async fn a_refusal_of_the_cluster_is_a_reason_and_its_text_is_not_shown() {
    for (answer, why) in [
        ("echo 'Error from server (Forbidden): secret-looking FAKE-TEXT' >&2; exit 1", CloudSkip::Forbidden),
        ("echo 'admission webhook \"x\" does not support dry run FAKE-TEXT' >&2; exit 1", CloudSkip::DryRunRefused),
        ("echo 'error: You must be logged in to the server FAKE-TEXT' >&2; exit 1", CloudSkip::Login),
        ("echo FAKE-TEXT >&2; exit 3", CloudSkip::Failed),
    ] {
        let w = World::new(answer);
        let s = &w.measure("kubectl delete pod web-0").await[0];
        assert_eq!((count(s), skip(s)), (None, Some(why)), "{answer}");
        assert_eq!(s.items, ["pod web-0"], "what the command line names stays");
        assert!(!format!("{s:?}").contains("FAKE-TEXT"));
    }
    // What is not there: the rest still counts.
    let w = World::new("echo pod/a; echo 'Error from server (NotFound): pods \"b\" not found' >&2; exit 1");
    let s = &w.measure("kubectl delete pod a b").await[0];
    assert_eq!(count(s), Some(CloudCount::Objects { count: 1 }));
    assert!(s.notes.contains(&Note::CloudBasis { basis: CloudBasis::SomeMissing }));
}

#[tokio::test]
async fn nothing_runs_for_what_is_not_certain() {
    for (line, why) in [
        ("kubectl delete -f -", CloudSkip::StandardInput),
        ("kubectl exec web-0 -- rm -rf /data", CloudSkip::NoDryRun),
        ("aws eks update-kubeconfig --name x; kubectl delete ns shop", CloudSkip::EarlierPart),
        ("sudo kubectl delete ns shop", CloudSkip::Elsewhere),
        ("helm uninstall web", CloudSkip::OtherTool),
    ] {
        let w = World::new("echo pod/x");
        let s = &w.measure(line).await[0];
        assert_eq!(skip(s), Some(why), "{line}");
        assert!(w.read("log").is_empty(), "{line}: {:?}", w.read("log"));
    }
}

#[tokio::test]
async fn a_hanging_cluster_ends_at_the_limit_and_a_missing_program_is_said() {
    let w = World::new("sleep 60");
    let from = std::time::Instant::now();
    let s = &w.measure("kubectl delete pod web-0").await[0];
    assert_eq!(skip(s), Some(CloudSkip::NoAnswer));
    assert!(from.elapsed() < std::time::Duration::from_secs(20), "{:?}", from.elapsed());
    let s = &w.measure("oc delete pod web-0").await[0];
    assert_eq!(skip(s), Some(CloudSkip::CannotStart));
}

/// The measurement runs before the person decides, so nothing of the project may run in it: neither its own `kubectl` nor the
/// credential plugin of its kubeconfig.
#[tokio::test]
async fn no_program_and_no_kubeconfig_of_the_project_is_used() {
    for (line, why) in [
        ("./kubectl delete ns shop", CloudSkip::OtherProgram),
        ("cd app && ../kubectl delete ns shop", CloudSkip::OtherProgram),
        ("kubectl --kubeconfig ./k.yaml delete ns shop", CloudSkip::OtherKubeconfig),
        ("kubectl --kubeconfig=~/.kube/own --kubeconfig=k.yaml delete ns shop", CloudSkip::OtherKubeconfig),
        ("KUBECONFIG=./k.yaml kubectl delete ns shop", CloudSkip::OtherKubeconfig),
        ("export KUBECONFIG=/srv/k.yaml; kubectl delete ns shop", CloudSkip::OtherKubeconfig),
    ] {
        let w = World::new("echo namespace/shop");
        let own = w.dir.path().join("work/kubectl");
        std::fs::write(&own, "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\n").unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = &w.measure(line).await[0];
        assert_eq!(skip(s), Some(why), "{line}");
        assert!(!w.dir.path().join("work/ran").exists() && w.read("log").is_empty(), "{line}: {:?}", w.read("log"));
    }
    let w = World::new("echo pod/a");
    let s = &w.measure("kubectl --kubeconfig ~/.kube/own delete pod a").await[0];
    assert_eq!(count(s), Some(CloudCount::Objects { count: 1 }));
    assert!(w.read("log")[0].contains("/.kube/own|"), "{:?}", w.read("log"));
}

/// Over SSH the same commands go through the visible session, at most as many as the hold's budget.
#[tokio::test]
async fn in_an_ssh_session() {
    #[derive(Default)]
    struct Session(Mutex<Vec<PosixCommand>>);
    impl PosixExecutor for Session {
        fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
            self.0.lock().unwrap().push(cmd.clone());
            Box::pin(async { Ok(ExecOutput { stdout: "pod/a\n".into(), server: Some("web-01:/srv".into()), ..ExecOutput::default() }) })
        }
    }
    impl Executors for Session {
        fn local(&self) -> Option<&dyn PosixExecutor> {
            panic!("a command of a session is not measured on this machine")
        }
        fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
            Some(self)
        }
        fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
            None
        }
        fn knows_kubeconfig(&self, _: &str) -> bool {
            true
        }
    }
    let line = "for n in 1; do kubectl delete pod a; kubectl delete pod b; kubectl delete pod c; kubectl delete pod d; kubectl delete pod e; done";
    let Assessment::Hold { risks, forced } = assess_posix(line, Context::Interactive, false) else { panic!("not held") };
    let s = Session::default();
    let r = measure_all(&[HoldItem::RemotePosix { session: "ai-web".into(), origin: "ssh run".into(), command: line.into(), forced, risks }], &s, &Limits::default()).await;
    assert_eq!(r.sections.iter().map(skip).collect::<Vec<_>>(), [None, None, None, None, Some(CloudSkip::TooMany)]);
    let ran = s.0.lock().unwrap();
    assert_eq!(ran.len(), 4);
    assert_eq!(ran[0].argv.join(" "), "env KUBERC=off BROWSER=false DISPLAY= WAYLAND_DISPLAY= kubectl delete pod a --dry-run=server --output=name --request-timeout=8s");
    // The home directory of the server is not known here, and nobody can tell whose a kubeconfig there is.
    for (line, why) in [
        ("kubectl delete -f ~/x.yaml", CloudSkip::ShellOnly),
        ("kubectl --kubeconfig ~/x delete pod a", CloudSkip::OtherKubeconfig),
        ("KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl delete pod a", CloudSkip::OtherKubeconfig),
        ("/srv/app/kubectl delete pod a", CloudSkip::OtherProgram),
    ] {
        let Assessment::Hold { risks, forced } = assess_posix(line, Context::Interactive, false) else { panic!("not held") };
        let s = Session::default();
        let r = measure_all(&[HoldItem::RemotePosix { session: "ai-web".into(), origin: "ssh run".into(), command: line.into(), forced, risks }], &s, &Limits::default()).await;
        assert_eq!(skip(&r.sections[0]), Some(why), "{line}");
        assert!(s.0.lock().unwrap().is_empty(), "{line}");
    }
}
