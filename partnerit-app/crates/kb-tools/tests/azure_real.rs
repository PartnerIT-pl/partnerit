//! The flow of `tests/azure.rs` against a REAL `az` (job-n7uc). Opt-in: ignored by default, and it needs
//! `PARTNERIT_REAL_AZ_SUBSCRIPTION` (the id of the one subscription it may touch), `PARTNERIT_REAL_AZ_PROGRAM` (an `az`
//! program or wrapper script) and `PARTNERIT_REAL_AZ_CONFIG_DIR` (the directory of the `az` login, where `azureProfile.json`
//! is). It reads only that profile file and runs read-only commands that all carry the subscription's id. The system it
//! uses expects a resource group `partnerit-test-rg` and the tag `system=billing-test`. Nothing here prints an id or a name
//! from the account.
//!
//! `PARTNERIT_REAL_AZ_SUBSCRIPTION=<id> PARTNERIT_REAL_AZ_PROGRAM=<az> PARTNERIT_REAL_AZ_CONFIG_DIR=<dir> \
//!  cargo test -p partnerit-kb-tools --test azure_real -- --ignored --nocapture`
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{AccountRequest, Asker, AzureSetup};
use partnerit_systems::{ClusterAddition, ClusterEvidence, PlacementScope};
use serde_json::json;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// A core whose `az` is the real one.
async fn real_world() -> (World, String) {
    let (sub, program, dir) = (env("PARTNERIT_REAL_AZ_SUBSCRIPTION"), env("PARTNERIT_REAL_AZ_PROGRAM"), env("PARTNERIT_REAL_AZ_CONFIG_DIR"));
    let w = world().await;
    let env_vars = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_azure(AzureSetup { program: LocalProgram { program: program.into(), env: env_vars, directory: Some(w.path("home")) }, profile_file: Some(std::path::Path::new(&dir).join("azureProfile.json")), home: None });
    (w, sub)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real az login: see the top of the file"]
async fn the_real_az_flow_reads_one_subscription_and_only_that_one() {
    let (w, sub) = real_world().await;

    // Discovery reads the file only: no command, however many subscriptions the login sees.
    let started = std::time::Instant::now();
    let found = w.layer.discover_profiles(partnerit_kb_tools::Asker::Core).await;
    let azure: Vec<_> = found.profiles.iter().filter(|p| p.provider == "azure").collect();
    eprintln!("discovery: {} Azure subscriptions listed, {} problems, {:?}", azure.len(), found.problems.len(), started.elapsed());
    assert!(w.audit("kb_local_command").is_empty(), "discovery ran a command");
    assert!(azure.iter().any(|p| p.profile == sub), "the subscription is not among the listed ones");

    // Link it with a system's part of it, as an agent does.
    w.systems.create_system("Billing", "billing", None, "person").unwrap();
    let a = w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": sub, "system": "billing", "regions": ["polandcentral"], "resource_groups": ["partnerit-test-rg"], "tags": {"system": "billing-test"}, "how": "the real-az test"})).await;
    assert_eq!(a["profiles"][0]["state"], "ok", "{a}");
    let account = a["account"].as_str().unwrap().to_string();
    let linked = w.audit("kb_local_command");
    eprintln!("link: {} commands", linked.len());
    assert_eq!(linked.len(), 2, "account show and the live call: {linked:?}");

    // The collection reads groups, AKS clusters and the resources of the system.
    let r = w.layer.collect_account(Asker::Person, &account, &AccountRequest { refresh: true, ..Default::default() }).await.unwrap();
    eprintln!("collect: outcome {} {:?}", r.outcome, r.collectors.iter().map(|c| (c.collector.clone(), c.status)).collect::<Vec<_>>());
    assert_eq!(r.outcome, "collected", "{r:?}");
    let d = w.ok("kb_system", json!({"system": "billing"})).await;
    let digest = d["accounts"][0]["digest"].as_str().unwrap();
    assert!(digest.contains("Azure subscription") && digest.contains("partnerit-test-rg"), "{digest}");
    eprintln!("digest: {} bytes", digest.len());

    // Every command of the run names this subscription and nothing else, and only reads.
    let all = w.audit("kb_local_command");
    eprintln!("commands in all: {}", all.len());
    let program = std::path::Path::new(&env("PARTNERIT_REAL_AZ_PROGRAM")).file_name().unwrap().to_string_lossy().to_string();
    for c in &all {
        // The command text starts with the name of the program, whatever it is called.
        let text = c["data"]["command"].as_str().unwrap().strip_prefix(program.as_str()).unwrap().trim_start();
        assert!(c["data"]["program"] == program.as_str() && c["data"]["outcome"] == "ok", "{text}");
        assert!(text.contains(&format!("--subscription {sub} ")), "no subscription: {text}");
        assert!(["account show", "group list", "aks list", "resource list"].iter().any(|p| text.starts_with(p)), "{text}");
    }
    assert!(!w.audit("kb_collected").is_empty() && !w.audit("kb_account_linked").is_empty());
    let with_at: Vec<String> = w.kb.facts(&account).into_iter().filter(|f| !f.key.ends_with(".core") && format!("{:?}", f.value).contains('@')).map(|f| f.key).collect();
    assert!(with_at.is_empty(), "an e-mail address was recorded in: {with_at:?}");
}

/// With a real AKS cluster (`PARTNERIT_REAL_AZ_KUBECONFIG`: a kubeconfig of it, of which only the address of the API server is
/// read, never a credential; `PARTNERIT_REAL_AZ_AKS_NAME`, default `partnerit-test-aks`, and `PARTNERIT_REAL_AZ_RESOURCE_GROUP`,
/// default `partnerit-test-rg`; the cluster carries the tag `system=billing-test`). Only the subscription is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real az login and a real AKS cluster: see scripts in tests/azure_real_aks.sh"]
async fn the_real_aks_cluster_is_collected_scoped_and_linked_to_its_context() {
    let (w, sub) = real_world().await;
    let loc = env("PARTNERIT_REAL_AZ_LOCATION");
    let (name, group) = (std::env::var("PARTNERIT_REAL_AZ_AKS_NAME").unwrap_or("partnerit-test-aks".into()), std::env::var("PARTNERIT_REAL_AZ_RESOURCE_GROUP").unwrap_or("partnerit-test-rg".into()));
    // The address the kubeconfig names: the only line of it that is read.
    let kubeconfig = std::fs::read_to_string(env("PARTNERIT_REAL_AZ_KUBECONFIG")).unwrap();
    let server = kubeconfig.lines().find_map(|l| l.trim().strip_prefix("server:")).map(|s| s.trim().to_string()).expect("no server in the kubeconfig");
    drop(kubeconfig);
    assert!(server.starts_with("https://"));
    let ClusterAddition::Created(aks) = w.systems.add_cluster(&ClusterEvidence::new(&server, Some("00000000-0000-4000-8000-0000000fa4e3"), None).unwrap(), "aks", None, None).unwrap() else { panic!("not created") };

    w.layer.discover_profiles(partnerit_kb_tools::Asker::Core).await;
    w.systems.create_system("Billing", "billing", None, "person").unwrap();
    let a = w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": sub, "system": "billing", "regions": [loc], "resource_groups": [group], "tags": {"system": "billing-test"}, "how": "the real-az test"})).await;
    assert_eq!(a["profiles"][0]["state"], "ok", "{a}");
    let account = a["account"].as_str().unwrap().to_string();
    let r = w.layer.collect_account(Asker::Person, &account, &AccountRequest { refresh: true, ..Default::default() }).await.unwrap();
    let status: Vec<_> = r.collectors.iter().map(|c| (c.collector.as_str(), c.status)).collect();
    eprintln!("collect: {} {:?} clusters linked {}", r.outcome, status, r.clusters_linked);
    assert_eq!(r.outcome, "collected", "{r:?}");
    assert_eq!(r.clusters_linked, 1, "{r:?}");

    // The cluster's facts: its location, version and address, and the tags of the system on its resource.
    let facts: std::collections::BTreeMap<String, String> = w.kb.facts(&account).into_iter().map(|f| (f.key, f.value.display())).collect();
    let key = format!("region[{loc}].resource[aks:cluster/{name}]");
    // `created` is null in the real answer (systemData.createdAt), so it is no fact.
    for field in ["version", "endpoint"] {
        assert!(facts.contains_key(&format!("{key}.{field}")), "{field} of the cluster is missing; the keys are {:?}", facts.keys().map(|k| k.split('.').last().unwrap_or("")).collect::<Vec<_>>());
    }
    let tags = facts.get(&format!("{key}.tags")).expect("the cluster has no tags, though it carries the tag of the system");
    assert!(tags.contains("system=billing-test") && tags.contains("azure/resource-group="), "{tags}");
    eprintln!("aks facts: {}", facts.keys().filter(|k| k.starts_with(&key)).map(|k| k.rsplit('.').next().unwrap().to_string()).collect::<Vec<_>>().join(","));

    // The scope narrows what a system sees: another tag value has none of it.
    let other = w.systems.create_system("Other", "other", None, "person").unwrap();
    w.systems.place(&account, &other.id, &PlacementScope { regions: vec![loc.clone()], tags: [("system".to_string(), "no-such-system".to_string())].into(), ..Default::default() }).unwrap();
    let shown = w.ok("kb_system", json!({"system": "other"})).await.to_string();
    assert!(!shown.contains(&name), "a system with another tag sees the cluster");

    // The link to the registered cluster, both ways.
    let k: std::collections::BTreeMap<String, String> = w.kb.facts(&aks.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    for (key, want) in [("k8s.cloud.cluster", name.as_str()), ("k8s.cloud.region", loc.as_str()), ("k8s.cloud.service", "aks"), ("k8s.cloud.account", sub.as_str())] {
        assert_eq!(k.get(key).map(String::as_str), Some(want), "{key}");
    }
    let d = w.ok("kb_system", json!({"system": "billing"})).await;
    let digest = d["accounts"][0]["digest"].as_str().unwrap();
    assert!(digest.contains(&format!("AKS cluster {name} in {loc}")) && digest.contains("Registered as the cluster"), "{digest}");
    let c = w.ok("kb_system", json!({"host": aks.short_id()})).await;
    assert!(c.to_string().contains("It is the AKS cluster"), "the cluster does not name its subscription: {c}");

    let program = std::path::Path::new(&env("PARTNERIT_REAL_AZ_PROGRAM")).file_name().unwrap().to_string_lossy().to_string();
    for c in w.audit("kb_local_command") {
        let text = c["data"]["command"].as_str().unwrap().strip_prefix(program.as_str()).unwrap().trim_start().to_string();
        assert!(c["data"]["outcome"] == "ok" && text.contains(&format!("--subscription {sub} ")), "{text}");
        assert!(["account show", "group list", "aks list", "resource list"].iter().any(|p| text.starts_with(p)), "{text}");
    }
}
