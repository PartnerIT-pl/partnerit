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
use serde_json::json;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real az login: see the top of the file"]
async fn the_real_az_flow_reads_one_subscription_and_only_that_one() {
    let (sub, program, dir) = (env("PARTNERIT_REAL_AZ_SUBSCRIPTION"), env("PARTNERIT_REAL_AZ_PROGRAM"), env("PARTNERIT_REAL_AZ_CONFIG_DIR"));
    let w = world().await;
    let env_vars = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_azure(AzureSetup { program: LocalProgram { program: program.into(), env: env_vars, directory: Some(w.path("home")) }, profile_file: Some(std::path::Path::new(&dir).join("azureProfile.json")), home: None });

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
    for c in &all {
        let text = c["data"]["command"].as_str().unwrap();
        assert!(c["data"]["program"] == "az" && c["data"]["outcome"] == "ok", "{text}");
        assert!(text.contains(&format!("--subscription {sub} ")), "no subscription: {text}");
        assert!(["account show", "group list", "aks list", "resource list"].iter().any(|p| text.starts_with(&format!("az {p}"))) || text.starts_with("account show") || text.starts_with("group list") || text.starts_with("aks list") || text.starts_with("resource list"), "{text}");
    }
    assert!(!w.audit("kb_collected").is_empty() && !w.audit("kb_account_linked").is_empty());
    let with_at: Vec<String> = w.kb.facts(&account).into_iter().filter(|f| !f.key.ends_with(".core") && format!("{:?}", f.value).contains('@')).map(|f| f.key).collect();
    assert!(with_at.is_empty(), "an e-mail address was recorded in: {with_at:?}");
}
