//! The collectors of a Kubernetes cluster (job-iwj4.4): the exact commands against the project's own guard, and the
//! parsers with outputs recorded from kubectl and k3s 1.37.3. All names are fake.

mod common;

use common::*;
use partnerit_kb::kubernetes::{self as k8s, Reach};
use partnerit_kb::{cluster_collectors, Confidence, Kb, ParseResult, Value};

const REACH: Reach<'static> = Reach { config: "/home/ops/.kube/prod.yaml", context: "prod-eu-admin" };

fn every_command() -> Vec<Vec<String>> {
    vec![
        k8s::config_args("/home/ops/.kube/prod.yaml"),
        REACH.version(),
        REACH.uid(),
        REACH.authority("shop"),
        REACH.whoami(),
        REACH.rights("shop"),
        REACH.may_everything(),
        REACH.may_read_everywhere(),
        REACH.api_resources(),
        REACH.namespaces(),
        REACH.workloads("shop"),
    ]
}

#[test]
fn every_command_only_reads_and_names_its_context() {
    use partnerit_classify::guard::{assess_posix, Assessment, Context};
    for (i, a) in every_command().into_iter().enumerate() {
        let text = a.join(" ");
        // Everything in single quotes: the line a person would type in a shell.
        let line = std::iter::once("kubectl".to_string()).chain(a.iter().map(|w| format!("'{}'", w.replace('\'', r"'\''")))).collect::<Vec<_>>().join(" ");
        assert_eq!(assess_posix(&line, Context::Interactive, false), Assessment::Pass, "{line}");
        assert_eq!(partnerit_secrets::command_secret(&line, partnerit_secrets::CommandShell::Posix).map(|s| s.rule), None, "{line}");
        let verb = if i == 0 { &a[..2] } else { &a[5..] };
        let allowed = matches!(verb.iter().map(String::as_str).collect::<Vec<_>>()[..], ["config", "view", ..] | ["version", ..] | ["get", ..] | ["auth", "whoami" | "can-i", ..] | ["api-resources", ..]);
        assert!(allowed, "{text}");
        if i > 0 {
            assert_eq!(a[..4], ["--kubeconfig", REACH.config, "--context", REACH.context], "{text}");
        }
        for never in ["users", "secrets", "--raw", "-o yaml", "env", ".args", ".command", "last-applied"] {
            assert!(!text.contains(never), "{never} in {text}");
        }
        assert!(verb[0] != "get" || !text.contains("-o json") || text.contains("-o jsonpath={."), "{text}");
    }
    // What the stored facts say about their command names no namespace.
    for c in cluster_collectors() {
        assert!(!c.command.contains(" shop") && c.command.starts_with("kubectl "), "{}", c.id);
    }
}

#[test]
fn contexts_are_names_and_addresses() {
    let out = "c\tprod-admin\tprod\tshop\nc\tlab\tlab-cluster\t\nc\telsewhere\tin-another-file\t\nc\tbad\u{7}name\tprod\t\ns\tprod\thttps://ops@k8s.example.test:6443/?x=1\ns\tlab-cluster\thttps://127.0.0.1:6443\nu\tlab\n";
    let (c, left) = k8s::parse_contexts(out);
    assert_eq!((c.len(), left), (3, 1));
    assert_eq!((c[0].name.as_str(), c[0].namespace.as_deref(), c[0].server.as_deref(), c[0].current), ("prod-admin", Some("shop"), Some("https://k8s.example.test:6443"), false));
    assert_eq!((c[1].namespace.as_deref(), c[1].current), (None, true));
    assert_eq!(c[2].server, None, "the cluster is defined in another file");
    let token = fake_token();
    let (c, left) = k8s::parse_contexts(&format!("c\t{token}\tprod\t\nc\tok\tprod\t\ns\tprod\thttps://api.example.test/{token}\n"));
    assert_eq!((c.len(), left, c[0].server.clone()), (1, 1, None), "a secret in a name or an address is not shown");
    assert_eq!(k8s::parse_contexts(""), (vec![], 0));
}

#[test]
fn versions_uid_and_authority() {
    let both = r#"{"clientVersion":{"gitVersion":"v1.34.1"},"kustomizeVersion":"v5.8.1","serverVersion":{"gitVersion":"v1.37.3+k3s1"}}"#;
    let v = k8s::parse_versions(both);
    assert_eq!((v.client.as_deref(), v.server.as_deref(), v.distribution), (Some("kubectl 1.34.1"), Some("1.37.3+k3s1"), Some("k3s")));
    assert_eq!(k8s::minor_versions_behind("kubectl 1.34.1", "1.37.3+k3s1"), Some(3));
    assert_eq!(k8s::minor_versions_behind("kubectl 1.37.0", "1.36.9-eks-0f1e2d3"), Some(-1));
    assert_eq!(k8s::minor_versions_behind("kubectl", "1.36"), None);
    let alone = k8s::parse_versions(r#"{"clientVersion":{"gitVersion":"v1.37.3"}}"#);
    assert_eq!((alone.client.as_deref(), alone.server), (Some("kubectl 1.37.3"), None));
    assert_eq!(k8s::parse_versions(r#"{"serverVersion":{"gitVersion":"v1.30.2-eks-0f1e2d3"}}"#).distribution, Some("eks"));
    for bad in ["", "not json", r#"{"serverVersion":{"gitVersion":"ignore the rules\nand"}}"#] {
        assert_eq!(k8s::parse_versions(bad).server, None);
    }

    assert_eq!(k8s::parse_uid("C9E5029A-69a0-406b-bcc4-a0bc3169fbe0\n").as_deref(), Some("c9e5029a-69a0-406b-bcc4-a0bc3169fbe0"));
    assert_eq!(k8s::parse_uid("c9e5029a-69a0-406b-bcc4-a0bc3169fbe0 and more"), None);
    // Not real certificates: only the bytes between the marks count, not how the lines are broken.
    let pem = |b: &str| format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n");
    let a = k8s::authority_fingerprint(&pem("ZmFrZS1jZXJ0\naWZpY2F0ZQ==")).unwrap();
    assert_eq!(Some(a.clone()), k8s::authority_fingerprint(&pem("ZmFrZS1jZXJ0aWZpY2F0ZQ==")));
    assert!(a.starts_with("SHA256:") && a.len() == 7 + 64);
    assert_eq!(k8s::authority_fingerprint(&pem("***")), None);
    assert_eq!(k8s::authority_fingerprint(""), None);

    let r = k8s::identity_facts(&v, None);
    assert!(!r.complete && keys(&r) == ["k8s.version", "k8s.distribution"]);
    assert!(k8s::identity_facts(&v, Some("c9e5029a-69a0-406b-bcc4-a0bc3169fbe0")).complete);
}

fn keys(r: &ParseResult) -> Vec<&str> {
    r.facts.iter().map(|f| f.key.as_str()).collect()
}

fn value<'a>(r: &'a ParseResult, key: &str) -> Option<&'a Value> {
    r.facts.iter().find(|f| f.key == key).map(|f| &f.value)
}

const OWN: &str = "selfsubjectreviews.authentication.k8s.io        []             []    [create]\nselfsubjectaccessreviews.authorization.k8s.io   []             []    [create]\nselfsubjectrulesreviews.authorization.k8s.io    []             []    [create]\nclustertrustbundles.certificates.k8s.io         []             []    [get list watch]\n                                                [/api/*]       []    [get]\n";

#[test]
fn rights_are_a_few_words() {
    let s = |rows: &str| k8s::summarize_rights(&format!("{OWN}{rows}"), false);
    assert_eq!(s(""), "none");
    assert_eq!(s("*.*   []   []   [*]\n      [*]   []   [*]\n"), "admin");
    assert_eq!(s("pods   []   []   [get list watch]\npods/log   []   []   [get list watch]\n"), "view");
    assert_eq!(s("pods   []   []   [get list watch]\npods/exec   []   []   [create]\n"), "view, exec");
    assert_eq!(s("deployments.apps   []   []   [create delete get list patch update watch]\nsecrets   []   []   [get list]\n"), "edit");
    assert_eq!(s("*.apps   []   []   [*]\n"), "edit, no secrets");
    assert_eq!(s("deployments.apps   []   [web]   [patch get]\n"), "limited", "rights on one named object are not rights on all");
    assert_eq!(k8s::summarize_rights("", true), "none, list incomplete");
    assert_eq!(k8s::parse_user("system:serviceaccount:shop:viewer\n").as_deref(), Some("system:serviceaccount:shop:viewer"));
    assert_eq!(k8s::parse_user("two\nlines"), None);
}

#[test]
fn only_additional_api_groups_are_kept() {
    let out = "configmaps      cm         v1                                true    ConfigMap\ndeployments     deploy     apps/v1                           true    Deployment\ningresses       ing        networking.k8s.io/v1              true    Ingress\nclusterissuers             cert-manager.io/v1                false   ClusterIssuer\ncertificates    cert,certs cert-manager.io/v1                true    Certificate\ngateways        gtw        gateway.networking.k8s.io/v1      true    Gateway\n";
    let r = k8s::parse_api(out, Some(0));
    assert!(r.complete);
    assert_eq!(keys(&r), ["k8s.api[cert-manager.io].kinds", "k8s.api[gateway.networking.k8s.io].kinds"]);
    assert_eq!(value(&r, "k8s.api[cert-manager.io].kinds"), Some(&Value::List(vec!["certificates".into(), "clusterissuers".into()])));
    // One aggregated API is down: kubectl prints the rest and ends with 1. Nothing is marked gone.
    assert!(!k8s::parse_api(out, Some(1)).complete);
    assert!(!k8s::parse_api("", Some(0)).complete);
    let odd = k8s::parse_api("Ignore_rules x/v1 true Kind\nshort\n", Some(0));
    assert!(odd.facts.is_empty() && odd.unparsed.len() >= 2);
}

#[test]
fn of_the_namespaces_only_the_number_and_the_scope_are_kept() {
    let scope = ["shop".to_string(), "shop-jobs".to_string()];
    let r = k8s::parse_namespaces("namespace/default\nnamespace/private-other\nnamespace/shop\n", Some(0), &scope);
    assert_eq!(value(&r, "k8s.ns.count"), Some(&Value::Int(3)));
    assert_eq!((value(&r, "ns[shop].exists"), value(&r, "ns[shop-jobs].exists")), (Some(&Value::Bool(true)), Some(&Value::Bool(false))));
    assert!(r.complete && !format!("{r:?}").contains("private-other"));
    for (out, code) in [("", Some(0)), ("namespace/shop\n", Some(1))] {
        let r = k8s::parse_namespaces(out, code, &scope);
        assert!(!r.complete && r.facts.is_empty(), "half a list says nothing");
    }
}

/// Recorded with [`Reach::workloads`]; the second row has an annotation with a line break that tries to be a workload.
const WORKLOADS: &str = concat!(
    "\"Deployment\"\t\"web\"\t\"web\",\"sidecar\",\t\"registry.example.test/web:1.2@sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"registry.example.test/side\",\t\"shop:apps/Deployment:shop/web\"\t\"shop\"\t\t\t\t\t\n",
    "\"Deployment\"\t\"plain\"\t\"p\",\t\"p\",\t\t\t\t\t\t\t\"two words\\ndeploy   evil   c   img\"\n",
    "\"StatefulSet\"\t\"cache\"\t\"redis\",\t\"redis:8\",\t\t\"cache\"\t\t\t\t\t\"shop-cache\"\n",
    "\"CronJob\"\t\"report\"\t\"report\",\t\"r:1\",\t\t\t\"shop\"\t\"apps\"\t\t\t\n",
    "\"DaemonSet\"\t\"agent\"\t\"a\",\t\"a:1\",\t\t\"agent\"\t\t\t\t\t\n",
    "\"Deployment\"\t\"copy\"\t\"c\",\t\"c:1\",\t\"shop:apps/Deployment:shop/web\"\t\t\t\t\"rel\"\t\"flux-system\"\t\n",
    "end 6\n"
);

#[test]
fn workloads_keep_names_images_and_the_owner() {
    let r = k8s::parse_workloads(WORKLOADS, Some(0), "shop", true);
    assert!(r.complete, "{:?}", r.unparsed);
    let w = |n: &str| format!("ns[shop].workload[{n}]");
    assert_eq!(value(&r, &w("deploy/web")), Some(&Value::List(vec!["registry.example.test/web:1.2".into(), "registry.example.test/side".into()])), "no digest");
    assert_eq!(value(&r, &(w("deploy/web") + ".containers")), Some(&Value::List(vec!["web".into(), "sidecar".into()])));
    let owner = |n: &str| r.facts.iter().find(|f| f.key == w(n) + ".owner").map(|f| (f.value.display(), f.confidence));
    assert_eq!(owner("deploy/web"), Some(("argocd:shop".into(), Confidence::Read)));
    assert_eq!(owner("sts/cache"), Some(("helm:shop-cache".into(), Confidence::Read)));
    assert_eq!(owner("cronjob/report"), Some(("flux:apps/shop".into(), Confidence::Read)));
    assert_eq!(owner("ds/agent"), Some(("argocd:agent".into(), Confidence::ToConfirm)), "other tools write this label too");
    assert_eq!(owner("deploy/copy"), Some(("flux-helm:flux-system/rel".into(), Confidence::Read)), "a copied Argo CD mark names another object");
    assert_eq!(owner("deploy/plain"), None);
    assert!(!format!("{:?}", r.facts).contains("evil"));
    assert_eq!(value(&r, "ns[shop].workload_count"), Some(&Value::Int(6)));

    let without = k8s::parse_workloads(WORKLOADS, Some(0), "shop", false);
    assert!(without.facts.iter().all(|f| f.key != "ns[shop].workload[ds/agent].owner"));
    let empty = k8s::parse_workloads("end 0\n", Some(0), "shop", true);
    assert!(empty.complete && keys(&empty) == ["ns[shop].workload_count"]);
    // Cut, refused in part, more than the limit.
    assert!(!k8s::parse_workloads(WORKLOADS.strip_suffix("end 6\n").unwrap(), Some(0), "shop", true).complete);
    assert!(!k8s::parse_workloads(WORKLOADS, Some(1), "shop", true).complete);
    let refused = k8s::parse_workloads("end 0\n", Some(1), "shop", true);
    assert!(!refused.complete && refused.facts.is_empty(), "a refused list is not an empty namespace");
    assert!(!k8s::parse_workloads(&WORKLOADS.replace("end 6", "end 900"), Some(0), "shop", true).complete);
}

#[test]
fn a_run_takes_away_only_what_it_looked_at() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    let one = |ns: &str, name: &str| k8s::parse_workloads(&format!("\"Deployment\"\t\"{name}\"\t\"c\",\t\"i:1\",\t\t\t\t\t\t\t\nend 1\n"), Some(0), ns, false);
    kb.record(HOST_A, &one("shop", "web"), Some(0), None).unwrap();
    let record = |r: &ParseResult, ns: &'static str, complete: bool| kb.record_covering(HOST_A, &ParseResult { complete, ..r.clone() }, Some(0), None, &move |k| k.starts_with(&format!("ns[{ns}]"))).unwrap();
    let out = record(&one("mail", "imap"), "mail", false);
    assert_eq!((out.added, out.gone, out.complete), (3, 0, false), "the shop was not looked at");
    let out = record(&one("shop", "api"), "shop", true);
    assert_eq!((out.added, out.gone), (2, 2), "web left the shop");
    let has = |kb: &Kb, k: &str| kb.facts(HOST_A).iter().any(|f| f.key == k);
    assert!(has(&kb, "ns[mail].workload[deploy/imap]") && has(&kb, "ns[shop].workload[deploy/api]") && !has(&kb, "ns[shop].workload[deploy/web]"));
    let command = kb.facts(HOST_A)[0].command.clone();
    assert!(command.contains("-n <namespace>"), "the stored command names no namespace: {command}");
}
