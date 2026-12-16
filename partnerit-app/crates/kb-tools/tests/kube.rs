//! The Kubernetes contexts of a core: discovery, the link to a cluster record, the states of a binding and the
//! collection (job-iwj4.4), with a fake `kubectl` (a shell script that answers with recorded texts). The run against a
//! real API server is `tests/k3s.rs`. All names, addresses and identifiers are fake. Nothing here reads the files of the
//! account that runs the tests: the layer knows only the files it is given.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, Caller, ClusterRequest, Decision, KnowledgeLayer, KubeSetup, LinkRequest, Linked, LinkedContext, Options, Refusal, Settings, SettingsTarget, Status, Switches};
use partnerit_mcp::{Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{Adder, CoreRef, PlacementScope, Registry};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const UID_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const UID_B: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const A: &str = "https://a.example.test:6443";
const B: &str = "https://b.example.test:6443";

/// `clusters/<host>/uid|ca|...` is what a cluster answers; `contexts/<name>` is a failure of the context itself.
const KUBECTL: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/log"
[ "$KUBERC" = off ] || exit 9
[ "$1" = config ] && { grep -q '^broken' "$4" && { echo 'error: error loading config file: FAKE-CONTENT' >&2; exit 1; }; cat "$4"; exit 0; }
config=$2; context=$4; shift 5
cluster=$(awk -F'\t' -v c="$context" '$1=="c" && $2==c {print $3}' "$config")
server=$(awk -F'\t' -v c="$cluster" '$1=="s" && $2==c {print $3}' "$config" | sed 's|https://||; s|:.*||')
C="$F/clusters/$server"
forbidden() { echo "Error from server (Forbidden): User \"viewer\" cannot read it" >&2; exit 1; }
case $(cat "$F/contexts/$context" 2>/dev/null) in
  expired) echo '{"clientVersion":{"gitVersion":"v1.34.1"}}'; echo 'error: You must be logged in to the server (Unauthorized)' >&2; exit 1 ;;
  hang) echo 'open https://login.example.test and enter FAKE-CODE' >&2; sleep 60 ;;
esac
[ -d "$C" ] || { echo "The connection to the server $server:6443 was refused - did you specify the right host or port?" >&2; exit 1; }
case "$*" in
  version*) printf '{"clientVersion":{"gitVersion":"v1.34.1"},"serverVersion":{"gitVersion":"v1.37.3+k3s1"}}' ;;
  "get namespace kube-system"*) [ -f "$C/uid" ] && cat "$C/uid" || forbidden ;;
  "get configmap kube-root-ca.crt"*) [ -f "$C/ca" ] && printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(cat "$C/ca")" || forbidden ;;
  "auth whoami"*) printf 'ops@example.test' ;;
  "auth can-i --list"*) printf 'pods   []   []   [get list watch]\ndeployments.apps   []   []   [get list patch]\n' ;;
  "auth can-i"*) echo no; exit 1 ;;
  api-resources*) printf 'applications   app   argoproj.io/v1alpha1   true   Application\npods   po   v1   true   Pod\n' ;;
  "get namespaces"*) [ -f "$C/closed" ] && forbidden; printf 'namespace/shop\nnamespace/mail\nnamespace/private-other\n' ;;
  "get deployments.apps"*) ns=$4; n=0
    for w in $(cat "$C/$ns" 2>/dev/null); do printf '"Deployment"\t"%s"\t"c",\t"registry.example.test/%s:1",\t\t\t\t\t\t\t\n' "$w" "$w"; n=$((n+1)); done; echo "end $n" ;;
  *) echo "error: unknown command" >&2; exit 1 ;;
esac
"#;

#[derive(Default)]
struct Recorded(Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

struct World {
    fx: Fx,
    dir: tempfile::TempDir,
    kb: Arc<Kb>,
    systems: Arc<Registry>,
    _host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
    incidents: Arc<Recorded>,
}

async fn world() -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let dir = tempfile::tempdir().unwrap();
    for d in ["kb", "registry", "home/.kube", "clusters", "contexts"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), systems.clone(), None, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let program = dir.path().join("kubectl");
    std::fs::write(&program, KUBECTL.replace("@DIR@", &dir.path().display().to_string())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let w = World { fx, dir, kb, systems, _host: host, layer, incidents };
    w.cluster("a", Some(UID_A), Some("ZmFrZS1h"));
    w.cluster("b", Some(UID_B), Some("ZmFrZS1i"));
    w
}

impl World {
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    /// Gives the layer its `kubectl`; not part of [`world`], so a test can say what happens without it.
    fn start(&self) {
        self.start_with(self.path("kubectl"));
    }

    fn start_with(&self, program: PathBuf) {
        let home = self.path("home");
        let file = home.join(".kube/config");
        let env = partnerit_kb::kubernetes::KUBECTL_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        self.layer.set_kube(KubeSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, files: vec![file.clone()], home: Some(home), default_file: Some(file) });
    }

    fn cluster(&self, name: &str, uid: Option<&str>, ca: Option<&str>) {
        let d = self.path("clusters").join(format!("{name}.example.test"));
        std::fs::create_dir_all(&d).unwrap();
        for (file, text) in [("uid", uid), ("ca", ca)] {
            match text {
                Some(t) => std::fs::write(d.join(file), t).unwrap(),
                None => drop(std::fs::remove_file(d.join(file))),
            }
        }
    }

    /// The contexts of a file: (name, server).
    fn config(&self, file: &str, contexts: &[(&str, &str)]) {
        let mut t: String = contexts.iter().map(|(n, s)| format!("c\t{n}\tcl-{n}\t\ns\tcl-{n}\t{s}\n")).collect();
        t.push_str("u\tsomething\n");
        std::fs::write(self.path(file), t).unwrap();
    }

    fn fails(&self, context: &str, how: Option<&str>) {
        std::fs::write(self.path("contexts").join(context), how.unwrap_or("")).unwrap();
    }

    /// The `kubectl` commands since the last call.
    fn commands(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.path("log")).unwrap_or_default();
        let _ = std::fs::remove_file(self.path("log"));
        log.lines().map(|l| l.replace(&self.dir.path().display().to_string(), "")).collect()
    }

    async fn link(&self, context: &str) -> Result<Linked, Refusal> {
        self.layer.link_context(Asker::Person, &LinkRequest { context, ..LinkRequest::default() }).await
    }

    fn context(&self, name: &str) -> Option<LinkedContext> {
        self.layer.linked_contexts().into_iter().find(|l| l.context == name)
    }

    fn state(&self, name: &str) -> Option<String> {
        self.context(name).and_then(|l| l.state)
    }

    async fn check(&self, record: &str) -> Vec<(String, &'static str)> {
        let h = self.systems.host(record).unwrap();
        self.layer.ensure_checked(Asker::Agent(&caller()), &h).await.into_iter().map(|c| (c.context, c.state)).collect()
    }

    fn audit(&self, kind: &str) -> Vec<serde_json::Value> {
        self.fx.audit_records(kind)
    }
}

fn caller() -> Caller {
    Caller { conversation: conv(81), cli: "claude".into(), call_id: "call-1".into() }
}

const FILE: &str = "home/.kube/config";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_reads_files_and_contacts_nothing() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B)]);
    assert!(w.layer.discover_contexts(Asker::Core).await.contexts.is_empty() && w.commands().is_empty(), "without a setup nothing runs");
    w.start();
    let c = w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(c.contexts.iter().map(|c| (c.context.as_str(), c.config.as_str(), c.server.as_deref(), c.record.as_deref())).collect::<Vec<_>>(), [("prod", "~/.kube/config", Some(A), None), ("lab", "~/.kube/config", Some(B), None)]);
    let cmds = w.commands();
    assert!(cmds.len() == 1 && cmds[0].starts_with("config view --kubeconfig /home/.kube/config -o jsonpath="), "{cmds:?}");
    let a = &w.audit("kb_local_command")[0]["data"];
    assert_eq!((&a["outcome"], &a["by"], &a["label"], &a["exit_code"]), (&"ok".into(), &"core".into(), &"k8s.config".into(), &0.into()));
    w.layer.discover_contexts(Asker::Core).await;
    assert!(w.commands().is_empty(), "an unchanged file is not read again");
    // The file is broken, then gone.
    std::fs::write(w.path(FILE), "broken\n").unwrap();
    let c = w.layer.discover_contexts(Asker::Core).await;
    assert!(c.contexts.is_empty() && c.problems[0].state == "unreadable" && !format!("{c:?}").contains("FAKE-CONTENT"));
    std::fs::remove_file(w.path(FILE)).unwrap();
    assert_eq!(w.layer.discover_contexts(Asker::Core).await, Default::default());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_without_kubectl_says_so() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start_with(w.path("no-such-kubectl"));
    let c = w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(c.problems[0].state, "tool_missing");
    let r = w.link("prod").await.unwrap_err();
    assert_eq!(r.code, "tool_missing");
    assert!(w.audit("kb_local_command").is_empty(), "nothing ran");
    // Installed now: the next discovery finds it without a change of the file.
    std::fs::copy(w.path("kubectl"), w.path("no-such-kubectl")).unwrap();
    assert_eq!(w.layer.discover_contexts(Asker::Core).await.contexts.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_makes_one_record_for_one_cluster() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("prod-readonly", A), ("gone", "https://nowhere.example.test:6443")]);
    w.config("home/.kube/other.yaml", &[("prod", B)]);
    w.start();
    let c = caller();
    let adder = Adder { agent: "claude:81", why: "found in a test", limit: 1 };
    let first = w.layer.link_context(Asker::Agent(&c), &LinkRequest { context: "prod", name: Some("shop-prod"), adder: Some(adder), ..Default::default() }).await.unwrap();
    assert!(first.created && first.identified && first.record.added_by_agent.is_some());
    let l = first.context.unwrap();
    assert_eq!((l.command.as_str(), l.state.as_deref(), l.server.as_deref(), l.identity.as_deref(), l.client_version.as_deref()), ("kubectl --context prod", Some("ok"), Some(A), Some("ops@example.test"), Some("kubectl 1.34.1")));
    assert_eq!(w.systems.host(&first.record.id).unwrap().reachable_from.len(), 1);
    let facts: Vec<String> = w.kb.facts(&first.record.id).into_iter().map(|f| f.key).collect();
    assert!(["k8s.uid", "k8s.version", "k8s.distribution"].iter().all(|k| facts.iter().any(|f| f == k)), "{facts:?}");
    let a = &w.audit("kb_cluster_linked")[0];
    assert_eq!((&a["data"]["how"], &a["data"]["context"], &a["data"]["by"]), (&"created".into(), &"prod".into(), &"agent".into()));

    // The same cluster through another account; the same name in another file, another cluster.
    let second = w.link("prod-readonly").await.unwrap();
    assert!(!second.created && second.record.id == first.record.id);
    let other = w.layer.link_context(Asker::Person, &LinkRequest { context: "prod", config: Some("~/.kube/other.yaml"), ..Default::default() }).await.unwrap();
    assert!(other.created && other.record.id != first.record.id);
    assert_eq!(other.context.unwrap().command, "kubectl --kubeconfig '~/.kube/other.yaml' --context prod".replace('\'', ""));
    let three = w.layer.linked_contexts();
    assert_eq!(three.len(), 3);

    // Linked already: no command contacts the cluster again.
    w.commands();
    assert!(!w.link("prod-readonly").await.unwrap().created);
    assert!(w.commands().is_empty());
    assert_eq!(w.link("nope").await.unwrap_err().code, "unknown_context");
    assert_eq!(w.link("prod").await.unwrap_err().code, "context_ambiguous");
    assert_eq!(w.link("gone").await.unwrap_err().code, "unreachable");
    assert_eq!(w.systems.hosts().len(), 2, "a refusal records nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_that_points_elsewhere_is_moved_until_a_check() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    assert!(w.check(&a.id).await.is_empty(), "checked less than 24 hours ago");

    // Offline: the server in the file differs.
    w.commands();
    w.config(FILE, &[("prod", B)]);
    w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(w.state("prod").as_deref(), Some("moved"));
    assert!(w.commands().iter().all(|c| c.starts_with("config view")));
    assert_eq!(w.context("prod").unwrap().server.as_deref(), Some(A), "the checked server stays");
    // Back again: the checked one.
    w.config(FILE, &[("prod", A)]);
    w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(w.state("prod").as_deref(), Some("ok"));

    // The check says: a cluster nobody knows. Nothing is added by itself.
    w.config(FILE, &[("prod", B)]);
    assert_eq!(w.check(&a.id).await, [("prod".to_string(), "moved")]);
    assert_eq!((w.systems.hosts().len(), w.state("prod").as_deref()), (1, Some("moved")));
    // Once the person links it, the context belongs to the new record.
    let b = w.link("prod").await.unwrap();
    assert!(b.created && w.context("prod").unwrap().record == b.record.id);
    // It points at a known cluster again: the link follows.
    w.config(FILE, &[("prod", A)]);
    assert_eq!(w.check(&b.record.id).await, [("prod".to_string(), "ok")]);
    assert_eq!(w.context("prod").unwrap().record, a.id);
    assert_eq!(w.audit("kb_cluster_linked").last().unwrap()["data"]["how"], "followed");

    // The cluster got a new address.
    std::fs::rename(w.path("clusters/a.example.test"), w.path("clusters/new.example.test")).unwrap();
    w.config(FILE, &[("prod", "https://new.example.test:6443")]);
    assert_eq!(w.check(&a.id).await, [("prod".to_string(), "ok")]);
    assert_eq!(w.systems.host(&a.id).unwrap().addresses.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renamed_context_is_followed_and_a_removed_one_is_outdated() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    w.config(FILE, &[("prod-eu", A), ("lab", B)]);
    w.layer.discover_contexts(Asker::Core).await;
    assert!(w.layer.linked_contexts().is_empty(), "the old name is gone, the new one is not trusted yet");
    let entry = w.kb.access_entries(&a.id, &[], false).pop().unwrap();
    assert!(entry.outdated.is_some());
    assert_eq!(w.check(&a.id).await, [("prod-eu".to_string(), "ok")]);
    assert_eq!(w.context("prod-eu").unwrap().record, a.id);
    // Two unlinked contexts at the server: which one is not guessed.
    w.config(FILE, &[("x", A), ("y", A)]);
    w.commands();
    assert!(w.check(&a.id).await.is_empty());
    assert!(w.commands().iter().all(|c| c.starts_with("config view")));
    let r = w.layer.collect_cluster(Asker::Person, &a.id, &ClusterRequest::default()).await.unwrap_err();
    assert_eq!(r.code, "no_context");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_cluster_is_the_persons_decision() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    w.cluster("a", Some("cccccccc-0000-4000-8000-000000000003"), Some("ZmFrZS1j"));
    let r = w.layer.collect_cluster(Asker::Person, &a.id, &ClusterRequest::default()).await.unwrap();
    assert_eq!((r.outcome, r.check.unwrap().state, w.state("prod").as_deref()), ("not_collected", "ambiguous", Some("ambiguous")));
    assert_eq!(w.link("prod").await.unwrap_err().code, "cluster_rebuilt");
    // Looking at the file again does not clear it.
    w.config(FILE, &[("prod", A), ("more", B)]);
    w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(w.state("prod").as_deref(), Some("ambiguous"));
    let same = w.layer.link_context(Asker::Person, &LinkRequest { context: "prod", decision: Some(Decision::Same(&a.id)), ..Default::default() }).await.unwrap();
    assert_eq!((same.record.id.as_str(), same.created, w.state("prod").as_deref()), (a.id.as_str(), false, Some("ok")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logins_and_silence_are_states() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    let checked = w.context("prod").unwrap().verified_at;
    let collect = || async { w.layer.collect_cluster(Asker::Person, &a.id, &ClusterRequest::default()).await };

    w.fails("prod", Some("expired"));
    let r = collect().await.unwrap();
    assert_eq!((r.outcome, r.check.unwrap().state, r.commands.len()), ("not_collected", "login_expired", 1), "nothing more is tried");
    assert_eq!((w.state("prod").as_deref(), w.context("prod").unwrap().verified_at), (Some("login_expired"), checked), "the time is that of the last confirmation");
    w.commands();
    assert!(w.check(&a.id).await.is_empty() && w.commands().is_empty(), "not asked again at once");

    w.fails("prod", Some("hang"));
    let r = collect().await.unwrap();
    assert_eq!(r.check.unwrap().state, "needs_person");
    assert!(r.seconds < 20.0, "{}", r.seconds);
    let all = format!("{:?}{:?}", w.audit("kb_local_command"), w.kb.facts(&a.id));
    assert!(!all.contains("FAKE-CODE"), "what a plugin prints is kept nowhere");

    w.fails("prod", None);
    std::fs::rename(w.path("clusters/a.example.test"), w.path("clusters/off")).unwrap();
    assert_eq!(collect().await.unwrap().check.unwrap().state, "unreachable");
    std::fs::rename(w.path("clusters/off"), w.path("clusters/a.example.test")).unwrap();
    assert_eq!(collect().await.unwrap().check.unwrap().state, "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_that_may_read_little_is_not_an_error() {
    let w = world().await;
    w.cluster("a", None, None);
    std::fs::write(w.path("clusters/a.example.test/closed"), "").unwrap();
    w.config(FILE, &[("prod", A)]);
    w.start();
    let l = w.link("prod").await.unwrap();
    assert!(l.created && !l.identified && l.record.awaits_identity());
    let s = w.systems.create_system("Web shop", "shop", None, "person").unwrap();
    w.systems.place(&l.record.id, &s.id, &PlacementScope::namespaces(["shop"])).unwrap();
    std::fs::write(w.path("clusters/a.example.test/shop"), "web").unwrap();
    let r = w.layer.collect_cluster(Asker::Person, &l.record.id, &ClusterRequest::default()).await.unwrap();
    assert_eq!((r.outcome, r.check.as_ref().unwrap().state), ("partial", "ok"), "{r:?}");
    let ns = r.collectors.iter().find(|c| c.collector == "k8s.namespaces").unwrap();
    assert!(ns.status == Status::Failed && ns.reason.as_deref().unwrap().starts_with("not_readable"));
    assert!(w.kb.facts(&l.record.id).iter().any(|f| f.key == "ns[shop].workload[deploy/web]"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_reads_the_namespaces_of_the_systems() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    let c = caller();
    let collect = |system: Option<&str>, refresh| {
        let req = ClusterRequest { system: system.map(str::to_string), refresh, ..Default::default() };
        let (w, a, c) = (&w, &a, &c);
        async move { w.layer.collect_cluster(Asker::Agent(c), &a.id, &req).await.unwrap() }
    };
    let status = |r: &partnerit_kb_tools::ClusterReport, id: &str| r.collectors.iter().find(|c| c.collector == id).map(|c| c.status);
    let keys = || w.kb.facts(&a.id).into_iter().map(|f| f.key).filter(|k| k.starts_with("ns[") && !k.ends_with(".containers")).collect::<Vec<_>>();

    let r = collect(None, false).await;
    assert_eq!(status(&r, "k8s.workloads"), Some(Status::Skipped));
    assert!(r.message.contains("name the system's namespaces first"), "{}", r.message);

    let shop = w.systems.create_system("Web shop", "shop", None, "person").unwrap();
    let mail = w.systems.create_system("Mail", "mail", None, "person").unwrap();
    w.systems.place(&a.id, &shop.id, &PlacementScope::namespaces(["shop"])).unwrap();
    w.systems.place(&a.id, &mail.id, &PlacementScope::namespaces(["mail"])).unwrap();
    std::fs::write(w.path("clusters/a.example.test/shop"), "web api").unwrap();
    std::fs::write(w.path("clusters/a.example.test/mail"), "imap").unwrap();
    w.commands();
    let r = collect(Some(&shop.id), false).await;
    assert_eq!((r.outcome, status(&r, "k8s.api"), status(&r, "k8s.workloads")), ("collected", Some(Status::Fresh), Some(Status::Run)), "{r:?}");
    assert!(w.commands().iter().all(|c| !c.contains("-n mail") || c.contains("kube-root-ca.crt")));
    assert_eq!(w.context("prod").unwrap().rights.as_deref(), Some("shop: edit, no secrets; cluster: none"));

    let r = collect(None, false).await;
    assert_eq!(r.outcome, "collected");
    assert_eq!(w.context("prod").unwrap().rights.as_deref(), Some("mail: edit, no secrets; shop: edit, no secrets; cluster: none"));
    let mut k = keys();
    k.sort();
    assert_eq!(k, ["ns[mail].exists", "ns[mail].workload[deploy/imap]", "ns[mail].workload_count", "ns[shop].exists", "ns[shop].workload[deploy/api]", "ns[shop].workload[deploy/web]", "ns[shop].workload_count"]);
    let r = collect(None, false).await;
    assert!(r.outcome == "nothing_to_run" && r.commands.iter().all(|c| !c.command.contains(" list")), "{r:?}");

    // A workload left one namespace; the other one is not looked at and keeps its facts.
    std::fs::write(w.path("clusters/a.example.test/shop"), "web").unwrap();
    std::fs::write(w.path("clusters/a.example.test/mail"), "").unwrap();
    collect(Some(&shop.id), true).await;
    assert!(!keys().contains(&"ns[shop].workload[deploy/api]".into()) && keys().contains(&"ns[mail].workload[deploy/imap]".into()));
    // A namespace that left the scope leaves the knowledge base with the next collection.
    w.systems.set_scope(&a.id, &mail.id, &PlacementScope::namespaces(["shop"])).unwrap();
    collect(None, true).await;
    assert!(keys().iter().all(|k| k.starts_with("ns[shop]")), "{:?}", keys());
    let stored = format!("{:?}", w.kb.facts(&a.id));
    assert!(!stored.contains("private-other") && !stored.contains("-n shop") && w.incidents.0.lock().unwrap().is_empty());

    // Every command that ran has its record, with who asked and without the output.
    let records = w.audit("kb_local_command");
    let last = records.last().unwrap();
    assert!(last["data"]["command"].as_str().unwrap().starts_with("kubectl --kubeconfig /"), "{last}");
    assert!(last["data"]["by"] == "agent" && last["data"]["call_id"] == "call-1" && !last["conversation"].is_null(), "{last}");
    assert!(records.iter().all(|r| !r.to_string().contains("private-other") && !r.to_string().contains("ops@example.test")));
    let done = w.audit("kb_collected");
    assert_eq!((&done.last().unwrap()["data"]["protocol"], &done.last().unwrap()["data"]["context"]), (&"k8s".into(), &"prod".into()));

    // The person's switches.
    let off = |disabled: &[&str], all| Switches { disabled: disabled.iter().map(|s| s.to_string()).collect(), collection_disabled: all };
    w.layer.settings().set(&SettingsTarget::Host(a.id.clone()), off(&["k8s.api"], false)).unwrap();
    assert_eq!(status(&collect(None, true).await, "k8s.api"), Some(Status::Skipped));
    w.layer.settings().set(&SettingsTarget::Host(a.id.clone()), off(&[], true)).unwrap();
    w.commands();
    assert_eq!(collect(None, true).await.outcome, "disabled");
    assert!(w.check(&a.id).await.is_empty() && w.commands().is_empty());
}
