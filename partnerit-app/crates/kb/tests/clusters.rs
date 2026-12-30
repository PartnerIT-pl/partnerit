//! Clusters and cloud accounts in the knowledge base (job-iwj4.3): a system shows only the facts of its scope, and the
//! contexts and profiles (access protocols `k8s` and `cloud`) with what may never enter through them. All values are fake.

mod common;

use common::*;
use partnerit_kb::{
    binding_id, check_person_fact, parse_access_key, AgentFactInput, BindingInput, Catalog, Confidence, ConnectionInput, Error, HostInfo, ImportSet, ImportedFact, Kb, Limits, ParseResult, ParsedFact, PlacementScope, RecordKind,
    Scope, Sight, SourceKind, Subject, SystemInfo, Target, Value,
};

const CORE: &str = "ops@jump-01.example.test (core-0000000a000000000000000000000000)";
const CORE_2: &str = "ops@jump-02.example.test (core-0000000b000000000000000000000000)";

/// The collectors of package 4a do not exist yet, so the facts come in under a collector that does.
fn collected(kb: &Kb, record: &str, facts: &[(&str, Value)]) {
    let facts = facts.iter().map(|(k, v)| ParsedFact { key: k.to_string(), value: v.clone(), confidence: Confidence::Read }).collect();
    kb.record(record, &ParseResult { collector: "linux.identity".into(), facts, unparsed: vec![], complete: false, secrets: vec![] }, Some(0), None).unwrap();
}

fn system(id: &str, name: &str) -> SystemInfo {
    SystemInfo { id: id.into(), name: name.into(), role: None, areas: vec![] }
}

/// `HOST_A` as a record of `kind`, with one scope per system.
fn shared(kind: RecordKind, shop: PlacementScope, mail: PlacementScope) -> Catalog {
    Catalog {
        systems: vec![system(SYSTEM, "Example shop"), system(SYSTEM_2, "Example mail")],
        hosts: vec![HostInfo { id: HOST_A.into(), kind, name: Some("shared-example".into()), systems: vec![SYSTEM.into(), SYSTEM_2.into()], scopes: [(SYSTEM.to_string(), shop), (SYSTEM_2.to_string(), mail)].into() }],
    }
}

fn agent(key: &str, value: &str) -> AgentFactInput {
    AgentFactInput { subject: Subject::Network, name: None, key: Some(key.into()), value: value.into(), basis: "read with kubectl".into(), protocol: "local".into(), session: None, author: "claude:conv-example".into() }
}

fn k8s(core: &str, context: &str) -> BindingInput {
    BindingInput { protocol: "k8s".into(), core: core.into(), config: "~/.kube/prod.yaml".into(), name: context.into(), command: "kubectl auth can-i".into(), ..Default::default() }
}

#[test]
fn a_system_shows_only_the_namespaces_of_its_scope() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    collected(
        &kb,
        HOST_A,
        &[
            ("k8s.version", Value::text("1.37.1")),
            ("k8s.ns.count", Value::Int(412)),
            ("ns[shop-ns].workload[deploy/web]", Value::text("registry.example.test/web")),
            ("ns[shop-ns].workload[deploy/web].owner", Value::text("argocd:shop")),
            ("ns[mail-ns].workload[deploy/imap]", Value::text("registry.example.test/imap")),
            ("ns[third-ns].workload[deploy/secretive]", Value::text("registry.example.test/third")),
        ],
    );
    kb.add_agent_fact(HOST_A, None, &agent("ns[mail-ns].purpose", "agentmail")).unwrap();
    kb.add_agent_fact(HOST_A, Some(SYSTEM), &agent("ns[shop-ns].purpose", "agentshop")).unwrap();
    kb.record_binding(HOST_A, &BindingInput { rights: Some("shop-ns: edit; mail-ns: view; cluster: none".into()), ..k8s(CORE, "prod") }, None).unwrap();
    let cat = shared(RecordKind::Cluster, PlacementScope::namespaces(["shop-ns"]), PlacementScope::namespaces(["mail-ns"]));
    let (shop, mail) = (Target::system(SYSTEM).unwrap(), Target::system(SYSTEM_2).unwrap());

    let doc = kb.render(&shop, &cat).unwrap();
    for seen in ["1.37.1", "shop-ns / deploy/web", "argocd:shop", "agentshop", "shop-ns: edit; cluster: none", "0 host(s), 1 cluster(s)", "namespaces shop-ns", "## Namespaces"] {
        assert!(doc.contains(seen), "{seen} missing in:\n{doc}");
    }
    let digest = kb.system_digest(&shop, &cat, 4000).unwrap();
    assert!(digest.contains("cluster shared-example: namespaces shop-ns") && digest.contains("k8s.version = 1.37.1"), "{digest}");
    for text in [&doc, &digest] {
        for hidden in ["mail-ns", "third-ns", "agentmail", "imap", "secretive"] {
            assert!(!text.contains(hidden), "{hidden} of another system in:\n{text}");
        }
    }
    let doc = kb.render(&mail, &cat).unwrap();
    assert!(doc.contains("deploy/imap") && doc.contains("agentmail") && !doc.contains("shop-ns") && !doc.contains("agentshop"), "{doc}");

    // Search in a system, and the systems a hit is said to belong to.
    let find = |q: &str, s: Scope| kb.search(q, &s, &cat, 50).0;
    let in_shop = Scope::System(SYSTEM.into());
    for hidden in ["imap", "third-ns", "agentmail", "mail-ns"] {
        assert!(find(hidden, in_shop.clone()).is_empty(), "{hidden}");
    }
    assert_eq!(find("agentshop", in_shop.clone()).len(), 1);
    assert_eq!(find("1.37.1", in_shop).len(), 1);
    let systems = |q: &str| find(q, Scope::All)[0].systems.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
    assert_eq!(systems("imap"), [SYSTEM_2]);
    assert_eq!(systems("agentmail"), [SYSTEM_2]);
    assert!(systems("secretive").is_empty(), "in the scope of no system");
    assert_eq!(systems("1.37.1"), [SYSTEM, SYSTEM_2]);

    // The record's own document and a placement without a scope show everything.
    let own = kb.render(&Target::host(HOST_A).unwrap(), &cat).unwrap();
    assert!(own.contains("cluster `") && own.contains("third-ns") && own.contains("mail-ns: view"), "{own}");
    let whole = shared(RecordKind::Cluster, PlacementScope::default(), PlacementScope::default());
    let doc = kb.render(&shop, &whole).unwrap();
    assert!(doc.contains("third-ns") && doc.contains("the whole cluster"));
}

#[test]
fn a_system_shows_only_the_regions_and_tagged_resources_of_its_scope() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    let res = |r: &str, n: &str| format!("region[{r}].resource[{n}]");
    let list = |l: &[&str]| Value::List(l.iter().map(|s| s.to_string()).collect());
    let facts = [
        ("cloud.account".to_string(), Value::text("000000000001")),
        (res("eu-central-1", "rds:db/shop-main"), Value::text("rds")),
        (res("eu-central-1", "rds:db/shop-main") + ".tags", list(&["Project=shop", "Env=test"])),
        (res("eu-central-1", "rds:db/mail-main"), Value::text("rds")),
        (res("eu-central-1", "rds:db/mail-main") + ".tags", list(&["Project=mail"])),
        (res("eu-central-1", "s3:unmarked"), Value::text("s3")),
        (res("us-east-1", "s3:shop-far"), Value::text("s3")),
        (res("us-east-1", "s3:shop-far") + ".tags", list(&["Project=shop"])),
    ];
    collected(&kb, HOST_A, &facts.iter().map(|(k, v)| (k.as_str(), v.clone())).collect::<Vec<_>>());
    let tags = |v: &str| [("Project".to_string(), v.to_string())].into();
    let cat = shared(
        RecordKind::CloudAccount,
        PlacementScope { regions: vec!["eu-central-1".into()], tags: tags("shop"), ..Default::default() },
        PlacementScope { tags: tags("mail"), ..Default::default() },
    );
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(doc.contains("shop-main") && doc.contains("000000000001") && doc.contains("1 cloud account(s)"), "{doc}");
    for hidden in ["mail-main", "unmarked", "shop-far", "us-east-1"] {
        assert!(!doc.contains(hidden), "{hidden} in:\n{doc}");
    }
    let doc = kb.render(&Target::system(SYSTEM_2).unwrap(), &cat).unwrap();
    assert!(doc.contains("mail-main") && !doc.contains("shop-main") && !doc.contains("unmarked"), "{doc}");
}

#[test]
fn a_system_shows_the_resources_of_any_of_its_resource_groups_that_have_all_its_tags() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-23T10:00:00Z"));
    let res = |n: &str| format!("region[westeurope].resource[{n}]");
    let list = |l: &[&str]| Value::List(l.iter().map(|s| s.to_string()).collect());
    let id = |group: &str, n: &str| Value::text(format!("/resourceGroups/{group}/providers/Microsoft.Storage/storageAccounts/{n}"));
    let facts = [
        ("cloud.account".to_string(), Value::text("00000000-0000-0000-0000-000000000001")),
        (res("storage:storageAccounts/inprod"), id("rg-shop-prod", "inprod")),
        (res("storage:storageAccounts/inprod") + ".tags", list(&["Env=prod"])),
        (res("storage:storageAccounts/instage"), id("RG-ŁÓDŹ", "instage")),
        (res("storage:storageAccounts/instage") + ".tags", list(&["Env=prod"])),
        (res("storage:storageAccounts/untagged"), id("rg-shop-prod", "untagged")),
        (res("storage:storageAccounts/untagged") + ".tags", list(&[])),
        (res("storage:storageAccounts/elsewhere"), id("rg-mail", "elsewhere")),
        (res("storage:storageAccounts/elsewhere") + ".tags", list(&["Env=prod"])),
        (res("aks:cluster/shop-aks") + ".group", Value::text("rg-shop-prod")),
    ];
    collected(&kb, HOST_A, &facts.iter().map(|(k, v)| (k.as_str(), v.clone())).collect::<Vec<_>>());
    let groups: Vec<String> = vec!["rg-shop-prod".into(), "rg-łódź".into()];
    let cat = shared(
        RecordKind::CloudAccount,
        PlacementScope { resource_groups: groups.clone(), tags: [("Env".to_string(), "prod".to_string())].into(), ..Default::default() },
        PlacementScope { resource_groups: groups, ..Default::default() },
    );
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(doc.contains("inprod") && doc.contains("instage"), "groups are alternatives, the case of a group does not matter:\n{doc}");
    for hidden in ["untagged", "elsewhere", "shop-aks"] {
        assert!(!doc.contains(hidden), "{hidden} in:\n{doc}");
    }
    let doc = kb.render(&Target::system(SYSTEM_2).unwrap(), &cat).unwrap();
    assert!(doc.contains("untagged") && doc.contains("shop-aks") && !doc.contains("elsewhere"), "without tags every resource of the groups, an AKS cluster by its group fact:\n{doc}");
}

#[test]
fn a_binding_is_one_context_on_one_core() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    let full = BindingInput {
        server: Some("https://fake-user@api.example.test:6443/?x=1".into()),
        identity: Some("alice@example.test".into()),
        rights: Some("shop: edit; cluster: none".into()),
        client_version: Some("kubectl 1.37.1".into()),
        state: Some("ok".into()),
        verified_at: Some("2026-12-16T09:59:00Z".into()),
        ..k8s(CORE, "prod-eu-admin")
    };
    let first = kb.record_binding(HOST_A, &full, None).unwrap();
    assert!(first.refused.is_empty(), "{first:?}");
    assert_eq!(kb.record_binding(HOST_A, &full, None).unwrap().written, 0, "what is known is not written again");
    // The same context name on another core is another binding.
    let other = kb.record_binding(HOST_A, &k8s(CORE_2, "prod-eu-admin"), None).unwrap();
    assert_ne!(first.id, other.id);
    let entries = kb.access_entries(HOST_A, &[], false);
    assert_eq!(entries.len(), 2);
    let e = entries.iter().find(|e| e.id == first.id).unwrap();
    let b = e.binding.as_ref().unwrap();
    assert_eq!((b.core.as_deref(), b.context.as_deref(), b.server.as_deref()), (Some(CORE), Some("prod-eu-admin"), Some("https://api.example.test:6443")));
    assert_eq!((b.state.as_deref(), b.rights.as_deref()), (Some("ok"), Some("shop: edit; cluster: none")));
    assert!((e.winner, e.needs_confirmation, e.address.is_none()) == (Some(SourceKind::Connection), false, true));
    // A check that only finds the login expired keeps the rest.
    kb.record_binding(HOST_A, &BindingInput { state: Some("login_expired".into()), ..k8s(CORE, "prod-eu-admin") }, None).unwrap();
    let b = kb.access_entries(HOST_A, &[], false).into_iter().find(|e| e.id == first.id).unwrap().binding.unwrap();
    assert_eq!((b.state.as_deref(), b.rights.as_deref()), (Some("login_expired"), Some("shop: edit; cluster: none")));

    // A profile; the session name of an assumed role is not kept.
    let cloud = BindingInput {
        protocol: "cloud".into(),
        core: CORE.into(),
        config: "/home/ops/.aws/config".into(),
        name: "shop-readonly".into(),
        region: Some("eu-central-1".into()),
        login: Some("sso".into()),
        identity: Some("arn:aws:sts::000000000001:assumed-role/ShopReadOnly/alice-session".into()),
        command: "aws sts get-caller-identity".into(),
        ..Default::default()
    };
    kb.record_binding(HOST_B, &cloud, None).unwrap();
    let b = kb.access_entries(HOST_B, &[], false).remove(0).binding.unwrap();
    assert_eq!((b.identity.as_deref(), b.login.as_deref(), b.profile.as_deref()), (Some("assumed-role/ShopReadOnly"), Some("sso"), Some("shop-readonly")));

    // Ids fit the key family whatever the name is.
    for name in ["default", "arn:aws:eks:eu-central-1:000000000001:cluster/a-very-long-cluster-name-indeed", "???", "Żółw"] {
        let id = binding_id(CORE, "~/.kube/config", name);
        assert!(parse_access_key(&format!("access.k8s[{id}].context")).unwrap().is_some(), "{id}");
    }
    assert_ne!(binding_id(CORE, "a", "prod_eu"), binding_id(CORE, "a", "prod-eu"));
}

#[test]
fn nothing_secret_enters_through_the_fields_of_a_binding() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    let token = fake_token();
    // The content of a kubeconfig instead of its path, a secret as a name: the whole binding is refused.
    for bad in [
        BindingInput { config: "apiVersion: v1".into(), ..k8s(CORE, "prod") },
        BindingInput { config: format!("/tmp/{token}"), ..k8s(CORE, "prod") },
        k8s(CORE, &token),
        k8s(CORE, "two\nlines"),
    ] {
        let e = kb.record_binding(HOST_A, &bad, None).unwrap_err();
        assert!(!e.to_string().contains(&token));
    }
    // An optional field that does not fit is left out and named.
    let out = kb
        .record_binding(
            HOST_A,
            &BindingInput {
                server: Some(format!("https://api.example.test/{token}")),
                identity: Some(token.clone()),
                rights: Some("everything and more".into()),
                client_version: Some("kubectl; rm".into()),
                state: Some("fine".into()),
                verified_at: Some("yesterday".into()),
                login: Some("sso".into()),
                command: format!("kubectl --token {token}"),
                ..k8s(CORE, "prod")
            },
            None,
        )
        .unwrap();
    assert_eq!(out.refused, ["server", "identity", "login", "rights", "client_version", "state", "verified_at"], "a k8s entry has no login");
    let stored = std::fs::read_to_string(dir.path().join("hosts").join(HOST_A).join("facts.jsonl")).unwrap();
    assert!(!stored.contains(&token), "the command is redacted too");

    let password = BindingInput { server: Some("https://fake-user:fake-pass-9x@api.example.test:6443".into()), ..k8s(CORE, "prod") };
    assert_eq!(kb.record_binding(HOST_A, &password, None).unwrap().refused, ["server"], "a password in the address: refused, not reduced");

    // Who may write what.
    let key = |p: &str, f: &str| format!("access.{p}[x].{f}");
    assert!(kb.add_agent_fact(HOST_A, None, &agent(&key("k8s", "context"), "prod")).is_ok());
    for (p, field, value) in [("k8s", "server", "https://api.example.test"), ("k8s", "state", "ok"), ("k8s", "rights", "cluster-admin"), ("k8s", "retired", "true"), ("k8s", "port", "6443"), ("k8s", "profile", "x"), ("cloud", "context", "x"), ("ssh", "context", "x")] {
        assert!(matches!(kb.add_agent_fact(HOST_A, None, &agent(&key(p, field), value)), Err(Error::Invalid { .. })), "{p} {field}");
    }
    assert!(check_person_fact(&key("k8s", "retired"), &Value::Bool(true)).is_ok());
    assert!(check_person_fact(&key("k8s", "state"), &Value::text("ok")).is_err());
    assert_eq!(check_person_fact(&key("cloud", "label"), &Value::text("main account")).unwrap(), Value::text("main account"));
    // A login is no check.
    let login = ConnectionInput { protocol: "k8s".into(), id: None, address: Some("api.example.test".into()), port: Some(6443), display: None, url: None, account: None, domain: None, via: None, kubernetes: None, aws_ssm: None, gcp_iap: None, azure_bastion: None, serial_port: None, line: None, ready_lines: None, pages: vec![], systems: vec![], core: CORE.into(), command: "x".into() };
    assert!(kb.record_connection(HOST_A, &login, None).is_err());

    // The same form is asked of what another core's check sent.
    let fact = |id: &str, field: &str, value: &str| ImportedFact {
        id: id.into(),
        key: key("k8s", field),
        value: Value::text(value),
        collector: "connection.k8s".into(),
        command: "kubectl config view".into(),
        collected_at: "2026-12-16T09:00:00Z".into(),
        confidence: Confidence::Read,
        device: None,
        remote_host: None,
        own: false,
    };
    let set = ImportSet {
        from: "server".into(),
        facts: vec![fact("f0000000-0000-4000-8000-000000000001", "config", "kind: Config"), fact("f0000000-0000-4000-8000-000000000002", "server", "https://u:p@api.example.test:6443")],
        ..Default::default()
    };
    let r = kb.import(HOST_B, SYSTEM, &set).unwrap();
    assert_eq!((r.facts_added, r.facts_rejected.len()), (1, 1), "{r:?}");
    assert_eq!(kb.facts(HOST_B)[0].value, Value::text("https://api.example.test:6443"));
}

/// An agent in a workspace reads a record that also belongs to a system outside it: the facts of the whole record and of its own
/// part, also in the record's own document. Of a record that the person only permitted, the facts of the whole record.
#[test]
fn a_limited_reader_sees_only_its_part_of_a_shared_record() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-16T10:00:00Z"));
    collected(&kb, HOST_A, &[("k8s.version", Value::text("1.37.1")), ("ns[shop-ns].workload[deploy/web]", Value::text("web")), ("ns[mail-ns].workload[deploy/imap]", Value::text("imap"))]);
    kb.add_agent_fact(HOST_A, None, &agent("ns[mail-ns].purpose", "agentmail")).unwrap();
    kb.record_binding(HOST_A, &BindingInput { rights: Some("shop-ns: edit; mail-ns: view; cluster: none".into()), ..k8s(CORE, "prod") }, None).unwrap();
    let host = Target::host(HOST_A).unwrap();
    let whole = shared(RecordKind::Cluster, PlacementScope::namespaces(["shop-ns"]), PlacementScope::namespaces(["mail-ns"]));

    // What the view of the workspace leaves of the catalogue: one system and its scope.
    let mut catalog = whole.clone();
    catalog.systems.truncate(1);
    catalog.hosts[0].systems.truncate(1);
    catalog.hosts[0].scopes.remove(SYSTEM_2);
    let mut limits = Limits { partial: [HOST_A.to_string()].into(), ..Limits::default() };
    let sight = Sight { catalog: &catalog, limits: Some(&limits) };
    let doc = kb.render(&host, sight).unwrap();
    assert!(doc.contains("1.37.1") && doc.contains("deploy/web") && doc.contains("shop-ns: edit; cluster: none"), "{doc}");
    assert!(!doc.contains("Example mail"), "{doc}");
    for hidden in ["mail-ns", "imap", "agentmail"] {
        assert!(!doc.contains(hidden), "{hidden} in:\n{doc}");
        let (hits, total) = kb.search(hidden, &Scope::All, sight, 50);
        assert!(hits.is_empty() && total == 0, "{hidden}: {hits:?} of {total}");
    }
    assert!(kb.facts_seen(sight, HOST_A).0.iter().all(|f| !f.key.contains("mail-ns")));
    assert!(kb.shows_key(sight, HOST_A, "ns[shop-ns].purpose") && kb.shows_key(sight, HOST_A, "k8s.version") && !kb.shows_key(sight, HOST_A, "ns[mail-ns].purpose"));
    assert!(!kb.shows_key(sight, HOST_B, "k8s.version"), "a record outside the catalogue");

    // Which account the cluster belongs to is told only to who may see the account, whoever wrote it down.
    kb.add_agent_fact(HOST_A, None, &agent("k8s.cloud.account", "111122223333")).unwrap();
    let account = |sight: Sight| (kb.render(&host, sight).unwrap().contains("111122223333"), kb.search("111122223333", &Scope::All, sight, 50).1);
    assert_eq!(account(sight), (false, 0));
    assert_eq!(account(Sight::from(&whole)), (true, 1));

    // Permitted only: no system of it is in the catalogue.
    catalog.hosts[0].systems.clear();
    catalog.hosts[0].scopes.clear();
    limits.granted.insert(HOST_A.into());
    let doc = kb.render(&host, Sight { catalog: &catalog, limits: Some(&limits) }).unwrap();
    assert!(doc.contains("1.37.1") && doc.contains("not in your workspace"), "{doc}");
    for hidden in ["shop-ns", "mail-ns", "deploy/web", "Example"] {
        assert!(!doc.contains(hidden), "{hidden} in:\n{doc}");
    }

    // The person, and an agent without a workspace.
    let doc = kb.render(&host, &whole).unwrap();
    assert!(doc.contains("deploy/imap") && doc.contains("agentmail") && doc.contains("mail-ns: view"), "{doc}");
}

#[test]
fn an_access_entry_that_leads_outside_the_scope_is_left_out_whole() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-27T10:00:00Z"));
    collected(
        &kb,
        HOST_A,
        &[
            ("access.web[grafana].url", Value::text("http://grafana-shop:3000/")),
            ("access.web[grafana].kubernetes", Value::text("shop-ns/service/grafana:3000")),
            ("access.web[invoices].url", Value::text("http://invoices-mail:8080/")),
            ("access.web[invoices].kubernetes", Value::text("mail-ns/service/invoices:8080")),
        ],
    );
    let cat = shared(RecordKind::Cluster, PlacementScope::namespaces(["shop-ns"]), PlacementScope::namespaces(["mail-ns"]));
    let urls = |sight: Sight<'_>, target: &Target| {
        let doc = kb.render(target, sight).unwrap();
        (doc.contains("grafana-shop"), doc.contains("invoices-mail"))
    };
    let (shop, mail, record) = (Target::system(SYSTEM).unwrap(), Target::system(SYSTEM_2).unwrap(), Target::host(HOST_A).unwrap());
    assert_eq!(urls((&cat).into(), &shop), (true, false));
    assert_eq!(urls((&cat).into(), &mail), (false, true));
    assert_eq!(urls((&cat).into(), &record), (true, true), "the record's own document shows everything");
    // An agent that may see only the shop: the panel of the other namespace is not in the record either, nor in a search.
    let mut seen = cat.clone();
    seen.systems.retain(|s| s.id == SYSTEM);
    seen.hosts[0].systems.retain(|s| s == SYSTEM);
    let limits = Limits { partial: [HOST_A.to_string()].into(), ..Default::default() };
    let sight = Sight { catalog: &seen, limits: Some(&limits) };
    assert_eq!(urls(sight, &record), (true, false));
    assert!(kb.search("invoices", &Scope::All, sight, 50).0.is_empty() && !kb.search("grafana", &Scope::All, sight, 50).0.is_empty());
    assert!(!kb.shows_key(sight, HOST_A, "access.web[invoices].url") && kb.shows_key(sight, HOST_A, "access.web[grafana].url"));
    assert!(kb.facts_seen(sight, HOST_A).0.iter().all(|f| !f.key.starts_with("access.web[invoices]")));
}

#[test]
fn a_route_of_a_cloud_account_is_of_the_resource_it_reaches() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-27T10:00:00Z"));
    let ec2 = "region[eu-central-1].resource[ec2:instance/i-0123456789abcdef0]";
    let vm = "region[westeurope].resource[compute:virtualMachines/web-01]";
    let tags = Value::List(vec!["Project=shop".into()]);
    collected(
        &kb,
        HOST_A,
        &[
            (ec2, Value::text("ec2")),
            (&format!("{ec2}.tags"), tags.clone()),
            (vm, Value::text("/resourceGroups/rg-shop/providers/Microsoft.Compute/virtualMachines/web-01")),
            (&format!("{vm}.tags"), tags),
            ("access.web[ssm-in].aws_ssm", Value::text("i-0123456789abcdef0:80")),
            ("access.web[ssm-out].aws_ssm", Value::text("i-0fedcba9876543210:80")),
            ("access.web[iap-in].gcp_iap", Value::text("eu-central-1/nothing-here:80")),
            ("access.web[vm-in].azure_bastion", Value::text("rg-net/bastion/RG-Shop/web-01:22")),
            ("access.web[vm-out].azure_bastion", Value::text("rg-net/bastion/rg-mail/web-01:22")),
        ],
    );
    let tagged = PlacementScope { tags: [("Project".to_string(), "shop".to_string())].into(), ..Default::default() };
    let cat = shared(RecordKind::CloudAccount, tagged, PlacementScope { regions: vec!["us-east-1".into()], ..Default::default() });
    let keys = |system: &str| {
        let (facts, _) = kb.facts_in_system(&cat, HOST_A, system).unwrap();
        facts.into_iter().filter_map(|f| parse_access_key(&f.key).ok().flatten().map(|k| k.id)).collect::<Vec<_>>()
    };
    assert_eq!(keys(SYSTEM), ["ssm-in", "vm-in"]);
    assert!(keys(SYSTEM_2).is_empty());
}
