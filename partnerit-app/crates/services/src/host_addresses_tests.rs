//! The two commands about an address that waits for the person, as the window calls them.

use crate::audit_view::FacetCache;
use crate::dispatch::Commands;
use crate::gate::Gate;
use crate::services::{test_core, Services, ServicesConfig};
use crate::ui::UiPort;
use partnerit_feed::partnerit_systems::{Evidence, HostAddition, Fingerprint, FingerprintKind};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Events(Mutex<Vec<String>>);

impl UiPort for Events {
    fn emit(&self, event: &str, _: &RawValue) {
        self.0.lock().unwrap().push(event.to_string());
    }
}

#[test]
fn the_window_shows_accepts_and_removes_an_address_an_agents_merge_brought() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Events::default());
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
    crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
    let gate = Gate::new(true);
    let services = Services::new(ServicesConfig {
        ui: events.clone(),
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
    let call = |link: Option<u64>, command: &str, args: Value| -> Result<Value, String> {
        let args = serde_json::value::to_raw_value(&args).unwrap();
        crate::rt::handle().block_on(commands.call_from(link, command, &args)).map(|v| serde_json::from_str(v.get()).unwrap()).map_err(|e| e.code.to_string())
    };

    let registry = r.systems.clone().unwrap();
    let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:ZmFrZS1rZXktZm9yLWEtdGVzdA").unwrap();
    let host = registry.create_host(&Evidence::new("db.example.test", 22, Some("db"), vec![key])).unwrap();
    for name in ["db2.example.test", "evil.example.test"] {
        let HostAddition::Created(h) = registry.add_host_by_agent(name, 22, None, "claude:conv-test", "an inventory", true).unwrap() else { panic!() };
        registry.merge_claimed_hosts(&host.id, &h.id).unwrap();
    }
    let row = || call(Some(1), "registry_hosts_unassigned", json!({})).unwrap().as_array().unwrap().iter().find(|h| h["host_id"] == json!(host.id)).unwrap().clone();
    assert_eq!(row()["addresses"], json!(["db.example.test:22", "db2.example.test:22", "evil.example.test:22"]));
    assert_eq!((&row()["waiting_addresses"], &row()["address"]), (&json!(["db2.example.test:22", "evil.example.test:22"]), &json!("db.example.test:22")));

    let args = |address: &str| json!({ "hostId": host.id, "address": address });
    for command in ["host_address_accept", "host_address_remove"] {
        assert_eq!(call(None, command, args("db2.example.test:22")).unwrap_err(), "window_only");
        assert_eq!(call(Some(1), command, args("db.example.test:22")).unwrap_err(), "host_address_not_waiting");
        assert_eq!(call(Some(1), command, json!({ "hostId": "00000000-0000-4000-8000-000000000000", "address": "db2.example.test:22" })).unwrap_err(), "registry_unknown_host");
        assert!(r.host.registry().specs().iter().all(|s| !s.name.contains(command)));
    }
    let before = events.0.lock().unwrap().iter().filter(|e| *e == "kb_changed").count();
    let answer = |address: &str, waiting: Value| json!({ "host_id": host.id, "short_id": host.short_id(), "address": address, "waiting": waiting });
    assert_eq!(call(Some(1), "host_address_accept", args("db2.example.test:22")).unwrap(), answer("db2.example.test:22", json!(["evil.example.test:22"])));
    assert_eq!(call(Some(1), "host_address_remove", args("evil.example.test:22")).unwrap(), answer("evil.example.test:22", json!([])));
    assert!(events.0.lock().unwrap().iter().filter(|e| *e == "kb_changed").count() >= before + 2);
    assert_eq!((&row()["addresses"], &row()["waiting_addresses"]), (&json!(["db.example.test:22", "db2.example.test:22"]), &json!([])));
    assert!(registry.host(&host.id).unwrap().known_at("db2.example.test:22"));

    let audit = std::fs::read_to_string(r.audit().path()).unwrap();
    let records: Vec<Value> = audit.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    for (kind, address) in [("host_address_accepted", "db2.example.test:22"), ("host_address_removed", "evil.example.test:22")] {
        let of: Vec<&Value> = records.iter().filter(|r| r["event"]["kind"] == json!(kind) || r["kind"] == json!(kind)).collect();
        assert_eq!(of.len(), 1, "{kind}");
        assert_eq!((&of[0]["data"]["address"], &of[0]["host"]), (&json!(address), &json!(host.id)));
        assert!(!of[0]["user"].is_null());
    }
    drop(r);
    services.stop_blocking(crate::services::Ending::CoreStopped);
}
