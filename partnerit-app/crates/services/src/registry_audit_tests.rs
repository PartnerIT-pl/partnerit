//! What the window's commands about systems and hosts leave in the audit log (job-d4r7), through the command table.

use crate::audit_view::FacetCache;
use crate::dispatch::Commands;
use crate::gate::Gate;
use crate::services::{test_core, Services, ServicesConfig};
use crate::ui::UiPort;
use partnerit_feed::partnerit_systems::{ClusterEvidence, Evidence};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::sync::Arc;

struct Quiet;

impl UiPort for Quiet {
    fn emit(&self, _: &str, _: &RawValue) {}
}

#[test]
fn naming_assigning_and_renaming_are_each_one_record_of_the_person() {
    let dir = tempfile::tempdir().unwrap();
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
    crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
    let gate = Gate::new(true);
    let services = Services::new(ServicesConfig {
        ui: Arc::new(Quiet),
        gate: gate.clone(),
        manager: manager.clone(),
        data_dir: dir.path().join("data"),
        runtime_dir: dir.path().join("run"),
        resource_dir: None,
        program: dir.path().join("bin/partnerit-core"),
        core: test_core(),
        standalone: true,
        hooks: Default::default(),
        kube: None,
    });
    services.want();
    crate::rt::handle().block_on(services.start());
    let r = services.running().expect("the services run");
    let commands = Commands { services: services.clone(), manager, gate, facets: Arc::new(FacetCache::default()) };
    let call = |command: &str, args: Value| -> Result<Value, String> {
        let args = serde_json::value::to_raw_value(&args).unwrap();
        crate::rt::handle().block_on(commands.call_from(Some(1), command, &args)).map(|v| serde_json::from_str(v.get()).unwrap()).map_err(|e| e.code.to_string())
    };
    let records = || -> Vec<Value> {
        let text = std::fs::read_to_string(r.audit().path()).unwrap();
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|v| ["system_added", "system_changed", "host_changed", "target_unplaced"].contains(&v["kind"].as_str().unwrap())).collect()
    };
    let registry = r.systems.clone().unwrap();
    let host = registry.create_host(&Evidence::new("web01.example.test", 22, Some("web01"), vec![])).unwrap().id;

    let made = call("registry_system_create", json!({"hostId": host, "name": "Shop", "prefix": "shop", "areas": []})).unwrap();
    let shop = made["system"]["id"].as_str().unwrap().to_string();
    call("registry_system_rename", json!({"system": shop, "name": "Web shop"})).unwrap();
    call("registry_host_unassign", json!({"hostId": host, "systemId": shop})).unwrap();
    call("registry_host_assign", json!({"hostId": host, "systemId": shop})).unwrap();
    call("registry_host_assign", json!({"hostId": host, "systemId": shop})).unwrap();
    let all = records();
    assert_eq!(all.iter().map(|v| v["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["system_added", "host_changed", "system_changed", "host_changed", "host_changed"], "{all:#?}");
    assert!(all.iter().all(|v| v["system"] == json!(shop) && v["user"].as_str().is_some_and(|u| !u.is_empty())), "{all:#?}");
    assert_eq!((&all[1]["host"], &all[1]["data"]["systems"], &all[3]["data"]["systems"], &all[2]["data"]["before"]["name"]), (&json!(host), &json!([shop]), &json!([]), &json!("Shop")));

    // A cluster that is taken out this way leaves the record its own page leaves; the refusals leave none.
    let seen = ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e3"), None).unwrap();
    let cluster = registry.create_cluster(&seen, "prod-eu", None).unwrap().id;
    registry.place(&cluster, &shop, &Default::default()).unwrap();
    call("registry_host_unassign", json!({"hostId": cluster, "systemId": shop})).unwrap();
    assert_eq!(call("registry_system_create", json!({"hostId": host, "name": "General", "prefix": "general", "areas": []})).unwrap_err(), "registry_prefix_reserved");
    assert_eq!(call("registry_system_create", json!({"hostId": cluster, "name": "New", "prefix": "new1", "areas": []})).unwrap_err(), "registry_scope_required");
    let all = records();
    assert_eq!((all.len(), &all[5]["kind"], &all[5]["data"]["name"], registry.systems().len()), (6, &json!("target_unplaced"), &json!("prod-eu"), 1), "{all:#?}");

    // Deleted on the server: marked once, on record, the lists say so; the person keeps the copy or removes it.
    let of_server = || -> Vec<(String, String)> {
        let text = std::fs::read_to_string(r.audit().path()).unwrap();
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|v| v["system"] == json!(shop)).filter_map(|v| Some((v["kind"].as_str()?.to_string(), v["data"]["name"].as_str().unwrap_or("").to_string()))).filter(|(k, _)| k.contains("on_server") || k.contains("kept_local") || k == "system_deleted").collect()
    };
    let at = "2026-12-27T10:00:00.000Z";
    let deletions = services.server_deletions(registry.clone(), r.audit().clone());
    assert_eq!(call("registry_system_keep_local", json!({"system": shop})).unwrap_err(), "system_not_deleted_on_server");
    deletions.deleted(&[(shop.clone(), at.into())]);
    deletions.deleted(&[(shop.clone(), at.into())]);
    let marked = |list: Value| list[0]["deleted_on_server"].clone();
    assert_eq!(marked(call("registry_systems_list", json!({})).unwrap()), json!({"deleted_at": at, "kept": false}));
    assert_eq!(call("registry_system_keep_local", json!({"system": shop})).unwrap()["deleted_on_server"]["kept"], json!(true));
    call("registry_system_keep_local", json!({"system": shop})).unwrap();
    registry.back_on_server(&shop).unwrap();
    deletions.back(&shop);
    assert_eq!(marked(call("registry_systems_list", json!({})).unwrap()), Value::Null);
    deletions.deleted(&[(shop.clone(), at.into())]);
    call("registry_system_delete", json!({"system": shop, "confirmName": "Web shop"})).unwrap();
    assert!(registry.system(&shop).is_none());
    let kinds: Vec<(String, String)> = ["system_deleted_on_server", "system_kept_local", "system_back_on_server", "system_deleted_on_server", "system_deleted"].iter().map(|k| (k.to_string(), "Web shop".to_string())).collect();
    assert_eq!(of_server(), kinds);

    // The deletion is on record also when a step after the registry's fails, with what failed; the command reports it.
    let made = call("registry_system_create", json!({"hostId": host, "name": "CRM", "prefix": "crm", "areas": []})).unwrap();
    let crm = made["system"]["id"].as_str().unwrap().to_string();
    let obstacle = dir.path().join("data/kb/changes.jsonl.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    assert_eq!(call("registry_system_delete", json!({"system": crm, "confirmName": "CRM"})).unwrap_err(), "registry_error");
    std::fs::remove_dir(&obstacle).unwrap();
    assert!(registry.system(&crm).is_none());
    let text = std::fs::read_to_string(r.audit().path()).unwrap();
    let deleted: Vec<Value> = text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|v| v["kind"] == json!("system_deleted")).collect();
    assert_eq!(deleted.len(), 2, "{deleted:#?}");
    assert!(deleted[0]["data"].get("problems").is_none(), "nothing failed there");
    assert_eq!((&deleted[1]["system"], &deleted[1]["data"]["name"], &deleted[1]["data"]["hosts"], &deleted[1]["data"]["problems"]), (&json!(crm), &json!("CRM"), &json!(1), &json!(1)));
    assert!(deleted[1]["data"]["failures"][0].as_str().unwrap().starts_with("the knowledge of the system could not be removed: "), "{deleted:#?}");

    // The takeover of an SSH session is in the same table; the takeover itself is tested in the SSH crate.
    assert_eq!(call("session_takeover", json!({"name": "ai-none", "conversation": "fake"})).unwrap_err(), "session_failed");
    drop(r);
    services.stop_blocking(crate::services::Ending::CoreStopped);
}
