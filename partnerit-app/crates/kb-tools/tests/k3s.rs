//! The collection of a cluster against a real API server (job-iwj4.4): the control plane of k3s in a local container, with
//! three accounts: `collector` (cluster-admin), `viewer` (the role `view` in one namespace) and `nobody` (no role).
//!
//! It is `#[ignore]`d, because it needs Docker and starts a container of about 300 MiB for half a minute:
//! `cargo test -p partnerit-kb-tools --test k3s -- --ignored --nocapture`. It prints SKIPPED without Docker or without the image
//! (`docker pull rancher/k3s:v1.37.3-k3s1`; the test downloads nothing). The container runs unprivileged and without an agent, so no
//! pod ever runs, and publishes no port: `kubectl` is the container's own, through a wrapper in the test's directory. It is
//! removed at the end, also after a failure. All names, images and values are fake.
#![cfg(target_os = "linux")]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, ClusterRequest, Decision, KubeSetup, LinkRequest, Options, Settings, Status};
use partnerit_mcp::{Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{CoreRef, PlacementScope, Registry};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IMAGE: &str = "rancher/k3s:v1.37.3-k3s1";
const SERVER: &str = "https://k3s.example.test:6443";

struct NoIncidents;
impl IncidentSink for NoIncidents {
    fn record(&self, i: Incident) {
        panic!("a secret was found in an output: {}", i.rule);
    }
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-fv", &self.0]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

impl Container {
    /// `kubectl` as the cluster's own administrator, for the set-up.
    fn admin(&self, args: &[&str]) -> Result<String, String> {
        let o = Command::new("docker").args(["exec", &self.0, "kubectl"]).args(args).output().map_err(|e| e.to_string())?;
        if o.status.success() {
            Ok(String::from_utf8_lossy(&o.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).into_owned())
        }
    }
}

const OBJECTS: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: v1
kind: Namespace
metadata: {name: shop-jobs}
---
apiVersion: v1
kind: Secret
metadata: {name: web, namespace: shop}
stringData: {password: FAKE-SECRET-VALUE}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  annotations: {"argocd.argoproj.io/tracking-id": "shop:apps/Deployment:shop/web"}
spec:
  replicas: 0
  selector: {matchLabels: {a: web}}
  template:
    metadata: {labels: {a: web}}
    spec:
      containers:
        - name: web
          image: registry.example.test/web:1.2@sha256:0000000000000000000000000000000000000000000000000000000000000000
          args: [FAKE-ARGUMENT]
          env: [{name: DB_PASSWORD, value: FAKE-ENV-VALUE}]
        - {name: sidecar, image: registry.example.test/side}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: plain
  namespace: shop
  annotations: {"meta.helm.sh/release-name": "two words\nDeployment   evil   c   img"}
spec:
  replicas: 0
  selector: {matchLabels: {a: p}}
  template:
    metadata: {labels: {a: p}}
    spec: {containers: [{name: p, image: "p:1"}]}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: report, namespace: shop-jobs, labels: {kustomize.toolkit.fluxcd.io/name: shop, kustomize.toolkit.fluxcd.io/namespace: apps}}
spec:
  schedule: "0 0 1 1 *"
  jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: report, image: "r:1"}]}}}}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: applications.argoproj.io}
spec:
  group: argoproj.io
  names: {kind: Application, plural: applications, singular: application, shortNames: [app]}
  scope: Namespaced
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: v1
kind: Namespace
metadata: {name: argocd}
---
apiVersion: v1
kind: Namespace
metadata: {name: apps}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: kustomizations.kustomize.toolkit.fluxcd.io}
spec:
  group: kustomize.toolkit.fluxcd.io
  names: {kind: Kustomization, plural: kustomizations, singular: kustomization}
  scope: Namespaced
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gitrepositories.source.toolkit.fluxcd.io}
spec:
  group: source.toolkit.fluxcd.io
  names: {kind: GitRepository, plural: gitrepositories, singular: gitrepository}
  scope: Namespaced
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: httproutes.gateway.networking.k8s.io, annotations: {"api-approved.kubernetes.io": "unapproved, test only"}}
spec:
  group: gateway.networking.k8s.io
  names: {kind: HTTPRoute, plural: httproutes, singular: httproute}
  scope: Namespaced
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: fast
  annotations: {"storageclass.kubernetes.io/is-default-class": "true"}
provisioner: example.test/fast
allowVolumeExpansion: true
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: archive
  annotations: {"storageclass.kubernetes.io/is-default-class": "false\nStorageClass   evil   x   true"}
provisioner: kubernetes.io/no-provisioner
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: nginx
  annotations: {"ingressclass.kubernetes.io/is-default-class": "true"}
spec: {controller: k8s.io/ingress-nginx}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: shop}
spec:
  ingressClassName: nginx
  rules:
    - host: shop.example.test
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}, {path: /api, pathType: Prefix, backend: {service: {name: api, port: {number: 80}}}}]}
    - host: "*.shop.example.test"
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: legacy, namespace: shop, annotations: {"kubernetes.io/ingress.class": nginx}}
spec:
  rules:
    - host: old.example.test
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: collector, namespace: shop}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: viewer, namespace: shop}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nobody, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: collector}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: collector, namespace: shop}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: viewer, namespace: shop}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: viewer, namespace: shop}]
"#;

/// Objects of the kinds that the custom resource definitions above give, applied when those exist.
const LATER: &str = r#"
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: shop, namespace: argocd}
spec:
  source: {repoURL: "https://ci-user:FAKE-PASSWORD@git.example.test/shop/deploy.git?ref=main#frag", path: envs/prod, targetRevision: main}
  syncPolicy: {automated: {selfHeal: true, prune: true}}
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: {name: shop, namespace: apps}
spec: {path: ./apps/shop, sourceRef: {kind: GitRepository, name: infra}, suspend: true}
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: {name: infra, namespace: apps}
spec: {url: "ssh://git@git.example.test/infra/fleet.git"}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: r1, namespace: shop}
spec:
  parentRefs: [{name: gw}]
  hostnames: [api.shop.example.test]
  rules: [{backendRefs: [{name: api, port: 80}]}]
"#;

/// A container with the objects above, and `<dir>/kubectl`; `None` after a message.
fn start(dir: &Path) -> Option<Container> {
    let quiet = |args: &[&str]| Command::new("docker").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    if !quiet(&["info"]) {
        eprintln!("SKIPPED: Docker is not available");
        return None;
    }
    if !quiet(&["image", "inspect", IMAGE]) {
        eprintln!("SKIPPED: the image is missing: docker pull {IMAGE}");
        return None;
    }
    let d = dir.display();
    std::fs::write(dir.join("audit.yaml"), "apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [RequestReceived]\nrules: [{level: Metadata}]\n").unwrap();
    std::fs::write(dir.join("objects.yaml"), OBJECTS).unwrap();
    let name = format!("partnerit-k3s-{}", std::process::id());
    let c = Container(name.clone());
    let o = Command::new("docker")
        .args(["run", "-d", "--name", &name, "--memory", "1500m", "--memory-swap", "1500m", "--add-host", "k3s.example.test:127.0.0.1", "-v", &format!("{d}:{d}"), IMAGE])
        .args(["server", "--disable-agent", "--disable", "traefik,metrics-server,servicelb,local-storage,coredns", "--tls-san", "k3s.example.test"])
        .args([format!("--kube-apiserver-arg=audit-policy-file={d}/audit.yaml"), "--kube-apiserver-arg=audit-log-path=/tmp/audit.log".into()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let until = Instant::now() + Duration::from_secs(120);
    while let Err(e) = c.admin(&["get", "configmap", "kube-root-ca.crt", "-n", "default"]) {
        assert!(Instant::now() < until, "the API server did not start: {e}");
        std::thread::sleep(Duration::from_secs(1));
    }
    c.admin(&["apply", "-f", &format!("{d}/objects.yaml")]).unwrap();
    c.admin(&["wait", "--for=condition=established", "crd", "--all", "--timeout=60s"]).unwrap();
    std::fs::write(dir.join("later.yaml"), LATER).unwrap();
    c.admin(&["apply", "-f", &format!("{d}/later.yaml")]).unwrap();
    let wrapper = dir.join("kubectl");
    std::fs::write(&wrapper, format!("#!/bin/sh\nexec docker exec -e KUBERC=\"$KUBERC\" {name} kubectl \"$@\"\n")).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    Some(c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts a k3s container; run with --ignored"]
async fn a_cluster_is_linked_and_collected_without_changing_it() {
    let dir = tempfile::tempdir().unwrap();
    // The container's root writes nothing here, and its user must be able to read.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let Some(k3s) = start(dir.path()) else { return };
    let config = dir.path().join("config");
    let ca = k3s.admin(&["config", "view", "--raw", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"]).unwrap();
    let hang = dir.path().join("hang.sh");
    std::fs::write(&hang, "#!/bin/sh\necho 'open https://login.example.test and enter FAKE-CODE' >&2\nsleep 60\n").unwrap();
    std::fs::set_permissions(&hang, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut users = String::new();
    let mut tokens = Vec::new();
    for sa in ["collector", "viewer", "nobody"] {
        let t = k3s.admin(&["create", "token", sa, "-n", "shop"]).unwrap().trim().to_string();
        users.push_str(&format!("- {{name: {sa}, user: {{token: {t}}}}}\n"));
        tokens.push(t);
    }
    users.push_str("- {name: expired, user: {token: not-a-token}}\n");
    let exec = |cmd: &str| format!("{{exec: {{apiVersion: client.authentication.k8s.io/v1, interactiveMode: Never, command: {cmd}, args: [FAKE-PLUGIN-ARGUMENT]}}}}");
    users.push_str(&format!("- {{name: hang, user: {}}}\n- {{name: noplugin, user: {}}}\n", exec(&hang.display().to_string()), exec("no-such-plugin")));
    let mut contexts: String = ["collector", "viewer", "nobody", "expired", "hang", "noplugin"].iter().map(|u| format!("- {{name: demo-{u}, context: {{cluster: demo, user: {u}{}}}}}\n", if *u == "viewer" { ", namespace: shop" } else { "" })).collect();
    contexts.push_str("- {name: stopped, context: {cluster: stopped, user: nobody}}\n");
    std::fs::write(&config, format!("apiVersion: v1\nkind: Config\ncurrent-context: demo-nobody\nclusters:\n- {{name: demo, cluster: {{server: \"{SERVER}\", certificate-authority-data: {ca}}}}}\n- {{name: stopped, cluster: {{server: \"https://127.0.0.1:1\"}}}}\ncontexts:\n{contexts}users:\n{users}")).unwrap();

    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(NoIncidents), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let env = partnerit_kb::kubernetes::KUBECTL_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_kube(KubeSetup { program: LocalProgram { program: dir.path().join("kubectl").into(), env, directory: None }, files: vec![config.clone()], home: None, default_file: Some(config.clone()) });

    let found = layer.discover_contexts(Asker::Core).await;
    let says = || Command::new(dir.path().join("kubectl")).args(partnerit_kb::kubernetes::config_args(&config.display().to_string())).output().map(|o| String::from_utf8_lossy(&o.stderr).into_owned());
    assert_eq!(found.contexts.len(), 7, "{found:?} {:?}", says());
    assert!(found.contexts.iter().any(|c| c.context == "demo-viewer" && c.namespace.as_deref() == Some("shop") && c.server.as_deref() == Some(SERVER)));
    let link = |context: &'static str, decision| {
        let layer = layer.clone();
        async move { layer.link_context(Asker::Person, &LinkRequest { context, decision, ..Default::default() }).await }
    };
    let requests = || k3s_requests(&k3s);
    assert!(requests().is_empty(), "discovery contacts nothing");

    // The identity through three accounts.
    let a = link("demo-collector", None).await.unwrap();
    assert!(a.created && a.identified && a.record.authorities.len() == 1);
    let v = link("demo-viewer", None).await.unwrap();
    assert!(!v.created && !v.identified && v.record.id == a.record.id, "matched by the address and the certificate authority");
    assert_eq!(link("demo-nobody", None).await.unwrap_err().code, "cluster_ambiguous");
    let n = link("demo-nobody", Some(Decision::Same(&a.record.id))).await.unwrap();
    assert_eq!(n.context.unwrap().state.as_deref(), Some("ok"));
    for (context, code) in [("demo-expired", "login_expired"), ("stopped", "unreachable"), ("demo-noplugin", "failed"), ("demo-hang", "needs_person")] {
        let r = link(context, None).await.unwrap_err();
        assert_eq!(r.code, code, "{}", r.message);
        assert!(!r.message.contains("FAKE"), "{}", r.message);
    }

    // The facts, through the administrator and through the viewer.
    let shop = systems.create_system("Web shop", "shop", None, "person").unwrap();
    let jobs = systems.create_system("Reports", "jobs", None, "person").unwrap();
    systems.place(&a.record.id, &shop.id, &PlacementScope::namespaces(["shop"])).unwrap();
    systems.place(&a.record.id, &jobs.id, &PlacementScope::namespaces(["shop-jobs", "missing"])).unwrap();
    let collect = |context: &str| {
        let (layer, id, context) = (layer.clone(), a.record.id.clone(), Some(context.to_string()));
        async move { layer.collect_cluster(Asker::Person, &id, &ClusterRequest { context, refresh: true, ..Default::default() }).await.unwrap() }
    };
    let facts = || kb.facts(&a.record.id).into_iter().filter(|f| !f.key.starts_with("access.")).map(|f| (f.key, f.value.display())).collect::<BTreeSet<_>>();
    let rights = |name: &str| layer.linked_contexts().into_iter().find(|l| l.context == name).and_then(|l| l.rights);
    let r = collect("demo-collector").await;
    println!("{} commands in {} s: {}", r.commands.len(), r.seconds, r.message);
    assert_eq!(r.outcome, "collected", "{r:?}");
    let all = facts();
    for f in &all {
        println!("  {} = {}", f.0, f.1);
    }
    let has = |k: &str, v: &str| assert!(all.contains(&(k.to_string(), v.to_string())), "{k} = {v}");
    has("k8s.version", "1.37.3+k3s1");
    has("k8s.distribution", "k3s");
    has("k8s.api[argoproj.io].kinds", "applications");
    has("ns[shop].exists", "yes");
    has("ns[missing].exists", "no");
    has("ns[shop].workload[deploy/web]", "registry.example.test/web:1.2, registry.example.test/side");
    has("ns[shop].workload[deploy/web].owner", "argocd:shop");
    has("ns[shop].workload_count", "2");
    has("ns[shop-jobs].workload[cronjob/report].owner", "flux:apps/shop");
    // K4, K7 and K8. An annotation that tries to be another storage class is no default and no class of its own.
    has("k8s.storageclass[fast]", "example.test/fast, default, expandable");
    has("k8s.storageclass[archive]", "kubernetes.io/no-provisioner");
    has("k8s.ingressclass[nginx].controller", "k8s.io/ingress-nginx");
    has("k8s.ingressclass[nginx].default", "yes");
    has("ns[shop].gitops[argocd:shop]", "https://git.example.test/shop/deploy.git");
    has("ns[shop].gitops[argocd:shop].path", "envs/prod");
    has("ns[shop].gitops[argocd:shop].automated", "yes");
    has("ns[shop].gitops[argocd:shop].self_heal", "yes");
    has("ns[shop-jobs].gitops[flux:apps/shop]", "ssh://git.example.test/infra/fleet.git");
    has("ns[shop-jobs].gitops[flux:apps/shop].path", "./apps/shop");
    has("ns[shop-jobs].gitops[flux:apps/shop].suspended", "yes");
    has("ns[shop].host[shop.example.test]", "api, web");
    has("ns[shop].host[shop.example.test].via", "ingress/web");
    has("ns[shop].host[shop.example.test].class", "nginx");
    has("ns[shop].host[*.shop.example.test]", "web");
    has("ns[shop].host[old.example.test].class", "nginx");
    has("ns[shop].host[api.shop.example.test]", "api");
    has("ns[shop].host[api.shop.example.test].via", "httproute/r1");
    has("ns[shop].host[api.shop.example.test].class", "gw");
    has("ns[shop].host_count", "4");
    assert!(all.iter().all(|(k, _)| !k.contains("evil")), "{all:?}");
    assert_eq!(rights("demo-collector").as_deref(), Some("cluster-admin"));

    let r = collect("demo-viewer").await;
    assert_eq!((r.outcome, r.check.unwrap().state), ("partial", "ok"));
    assert!(r.collectors.iter().any(|c| c.collector == "k8s.namespaces" && c.status == Status::Failed));
    assert_eq!(facts(), all, "what the viewer may read is the same, and what it may not read stays");
    assert_eq!(rights("demo-viewer").as_deref(), Some("missing: none; shop-jobs: none; shop: view; cluster: none"));
    let r = collect("demo-nobody").await;
    assert_eq!((r.check.unwrap().state, facts()), ("ok", all));

    // Nothing of what must not be kept is anywhere in the knowledge base or the audit log.
    let mut kept = fx.audit_text();
    let mut dirs = vec![data.path().to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            } else {
                kept.push_str(&String::from_utf8_lossy(&std::fs::read(e.path()).unwrap()));
            }
        }
    }
    assert!(kept.contains("kb_local_command") && kept.contains("registry.example.test/web:1.2"));
    for never in ["FAKE-", "ci-user", "frag", "BEGIN CERTIFICATE", "sha256:0000", "kube-node-lease", "evil", &ca, &tokens[0], &tokens[1]] {
        assert!(!kept.contains(never), "{} is kept", &never[..never.len().min(30)]);
    }

    // The API server's own audit log: what the three accounts sent.
    let seen = requests();
    println!("requests: {seen:?}");
    assert!(seen.iter().any(|(v, r)| v == "list" && r == "deployments"));
    for (verb, resource) in &seen {
        let question = verb == "create" && resource.starts_with("selfsubject");
        assert!(question || ((verb == "get" || verb == "list") && resource != "secrets" && resource != "pods"), "{verb} {resource}");
    }
}

/// (verb, resource or path) of every request of the three accounts.
fn k3s_requests(c: &Container) -> BTreeSet<(String, String)> {
    let o = Command::new("docker").args(["exec", &c.0, "cat", "/tmp/audit.log"]).output().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["user"]["username"].as_str().is_some_and(|u| u.starts_with("system:serviceaccount:shop:")))
        .map(|r| (r["verb"].as_str().unwrap_or("").to_string(), r["objectRef"]["resource"].as_str().or(r["requestURI"].as_str().map(|u| u.split('?').next().unwrap_or(u))).unwrap_or("").to_string()))
        .collect()
}
