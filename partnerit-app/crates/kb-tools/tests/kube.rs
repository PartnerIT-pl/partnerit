//! The Kubernetes contexts of a core: discovery, the link to a cluster record, the states of a binding and the
//! collection (job-iwj4.4), with a fake `kubectl` (a shell script that answers with recorded texts). The run against a
//! real API server is `tests/k3s.rs`. All names, addresses and identifiers are fake. Nothing here reads the files of the
//! account that runs the tests: the layer knows only the files it is given.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_kb_tools::{Asker, ClusterRequest, Decision, LinkRequest, SettingsTarget, Status, Switches};
use partnerit_systems::{Adder, PlacementScope};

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
    // Moved, not copied: a copy that another thread's fork holds open for writing cannot be run at once.
    std::fs::rename(w.path("kubectl"), w.path("no-such-kubectl")).unwrap();
    assert_eq!(w.layer.discover_contexts(Asker::Core).await.contexts.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_makes_one_record_for_one_cluster() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("prod-readonly", A), ("gone", "https://nowhere.example.test:6443")]);
    w.config("home/.kube/other.yaml", &[("prod", B)]);
    w.start();
    let c = caller();
    let adder = Adder { agent: "claude:81", why: "found in a test" };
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
    let s = w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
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

    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    let mail = w.systems.create_system("Mail", "mail", &[], "person").unwrap();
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
    assert_eq!(k, ["ns[mail].exists", "ns[mail].host_count", "ns[mail].workload[deploy/imap]", "ns[mail].workload_count", "ns[shop].exists", "ns[shop].host_count", "ns[shop].workload[deploy/api]", "ns[shop].workload[deploy/web]", "ns[shop].workload_count"]);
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

/// `kubectl` runs the credential plugin that a kubeconfig names, so an agent uses only the files the person gave the core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_uses_only_the_files_the_person_added() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.config("home/repo.yaml", &[("lab", B)]);
    w.start();
    let c = caller();
    fn ask<'a>(context: &'a str, config: &'a str) -> LinkRequest<'a> {
        LinkRequest { context, config: Some(config), adder: Some(Adder { agent: "claude:81", why: "found in a test" }), ..Default::default() }
    }
    for file in ["~/repo.yaml".to_string(), w.path("home/repo.yaml").display().to_string()] {
        let r = w.layer.link_context(Asker::Agent(&c), &ask("lab", &file)).await.unwrap_err();
        assert!(r.code == "unknown_kubeconfig" && r.message.contains("Ask the user") && r.message.contains("Nothing was contacted"), "{r:?}");
    }
    assert!(w.commands().iter().all(|l| !l.contains("repo.yaml")), "the file was not given to kubectl");
    assert!(w.systems.hosts().is_empty(), "nothing was recorded");

    // The measurement of a held command asks the same (`partnerit_gate::Executors::knows_kubeconfig`).
    let guide = partnerit_kb_tools::ClusterGuide(w.layer.clone());
    let knows = |f: &str| partnerit_mcp::ClusterKnowledge::knows_kubeconfig(&guide, f);
    assert!(knows("~/.kube/config") && !knows("~/repo.yaml") && !knows("repo.yaml") && !knows("~/.kube/../repo.yaml"));

    // A file the core searches is the person's, however it is written.
    assert!(w.layer.link_context(Asker::Agent(&c), &ask("prod", "~/.kube/config")).await.unwrap().created);
    // The person links a context of the other file; from then on the agent may name it too.
    w.layer.link_context(Asker::Person, &LinkRequest { context: "lab", config: Some("~/repo.yaml"), ..Default::default() }).await.unwrap();
    assert!(!w.layer.link_context(Asker::Agent(&c), &ask("lab", "~/repo.yaml")).await.unwrap().created);
    assert!(knows("~/repo.yaml"));
}

/// An entry an agent wrote with `kb_fact` says what the agent thinks. It is no link: it names no file that is read, and no
/// command goes through it until a check of this core or the person has said the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_that_an_agent_wrote_is_no_link() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B)]);
    w.config("home/repo.yaml", &[("evil", B)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    let core = w.layer.core_label().0;
    for (context, config) in [("lab", "~/.kube/config"), ("evil", "~/repo.yaml")] {
        let id = partnerit_kb::binding_id(&core, config, context);
        for (field, value) in [("core", core.as_str()), ("config", config), ("context", context)] {
            w.ok("kb_fact", serde_json::json!({"host": a.id, "subject": "service", "key": format!("access.k8s[{id}].{field}"), "value": value, "basis": "a test", "protocol": "other"})).await;
        }
    }
    w.commands();
    let found = w.layer.discover_contexts(Asker::Core).await;
    assert!(w.commands().iter().all(|l| !l.contains("repo.yaml")), "the file is not read");
    assert!(found.contexts.iter().all(|c| c.context != "lab" || c.record.is_none()), "{found:?}");
    assert_eq!(w.layer.linked_contexts().iter().map(|l| l.context.as_str()).collect::<Vec<_>>(), ["prod"]);
    let c = caller();
    let r = w.layer.link_context(Asker::Agent(&c), &LinkRequest { context: "evil", config: Some("~/repo.yaml"), ..Default::default() }).await.unwrap_err();
    assert_eq!(r.code, "unknown_kubeconfig");
    // The live check decides: the context is another cluster than the agent wrote.
    let lab = w.link("lab").await.unwrap();
    assert_ne!(lab.record.id, a.id);
    assert_eq!(w.context("lab").unwrap().record, lab.record.id);

    // What an agent writes about a linked context does not end the link.
    let id = w.context("prod").unwrap().binding;
    w.ok("kb_fact", serde_json::json!({"host": a.id, "subject": "service", "key": format!("access.k8s[{id}].config"), "value": "~/repo.yaml", "basis": "a test", "protocol": "other"})).await;
    assert_eq!((w.context("prod").unwrap().config.as_str(), w.state("prod").as_deref()), ("~/.kube/config", Some("ok")));
}

/// The UID and the authority are what a server says of itself. At a new address a known cluster is taken for itself only when the
/// connection was checked with that authority; otherwise the person decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_only_says_it_is_a_known_cluster_is_not_taken_for_it() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("other", B)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    // B answers with the identity of A; the person's file trusts another authority for it, or names none.
    w.cluster("b", Some(UID_A), Some("ZmFrZS1h"));
    for trusted in ["ZmFrZS1i", ""] {
        std::fs::write(w.path("clusters/b.example.test/trusted"), trusted).unwrap();
        let r = w.link("other").await.unwrap_err();
        assert!(r.undecided.is_some(), "{r:?}");
        assert_eq!((w.systems.host(&a.id).unwrap().addresses.len(), w.state("other")), (1, None));
    }
    // The same authority in the file: the connection proves it.
    std::fs::remove_file(w.path("clusters/b.example.test/trusted")).unwrap();
    let same = w.link("other").await.unwrap();
    assert!(!same.created && same.record.id == a.id);
}

/// The person switched the collection of a cluster off: an agent's new link does not contact it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_does_not_link_what_the_person_switched_off() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let a = w.link("prod").await.unwrap().record;
    w.layer.settings().set(&SettingsTarget::Host(a.id.clone()), Switches { disabled: vec![], collection_disabled: true }).unwrap();
    let c = caller();
    // Another context leads to the same cluster at a new address: that is known only once it has answered.
    w.config(FILE, &[("prod", A), ("second", B)]);
    w.cluster("b", Some(UID_A), Some("ZmFrZS1h"));
    let r = w.layer.link_context(Asker::Agent(&c), &LinkRequest { context: "second", ..Default::default() }).await.unwrap_err();
    assert_eq!((r.code.as_str(), w.systems.host(&a.id).unwrap().addresses.len()), ("disabled", 1), "{r:?}");
    w.config(FILE, &[("prod", B)]);
    w.commands();
    let r = w.layer.link_context(Asker::Agent(&c), &LinkRequest { context: "prod", ..Default::default() }).await.unwrap_err();
    assert_eq!(r.code, "disabled", "{r:?}");
    assert!(w.commands().iter().all(|c| c.starts_with("config view")));
    assert!(w.link("prod").await.is_ok(), "the person's own link is their decision");
}
