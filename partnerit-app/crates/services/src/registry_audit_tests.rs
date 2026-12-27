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
    drop(r);
    services.stop_blocking(crate::services::Ending::CoreStopped);
}
