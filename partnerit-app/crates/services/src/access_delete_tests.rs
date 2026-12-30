//! `kb_access_delete` as the window calls it: who may, the record that stays and the event that follows.

use crate::audit_view::FacetCache;
use crate::dispatch::{Commands, COMMANDS};
use crate::gate::Gate;
use crate::services::{test_core, Services, ServicesConfig};
use crate::ui::UiPort;
use partnerit_feed::partnerit_kb::{PersonFactInput, Value as KbValue};
use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Events(Mutex<Vec<String>>);

impl UiPort for Events {
    fn emit(&self, event: &str, _: &RawValue) {
        self.0.lock().unwrap().push(event.to_string());
    }
}

#[test]
fn only_the_window_deletes_a_way_in_and_the_audit_log_keeps_the_trace() {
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
    let kb = r.kb.clone().unwrap();
    let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:ZmFrZS1rZXktZm9yLWEtdGVzdA").unwrap();
    let host = registry.create_host(&Evidence::new("web01.example.test", 22, Some("web01"), vec![key])).unwrap();
    for (field, value) in [("url", KbValue::text("https://panel.example.test")), ("label", KbValue::text("Panel example"))] {
        kb.add_person_fact(&host.id, &PersonFactInput { key: format!("access.web[panel].{field}"), value, basis: "entered in the Systems view".into(), label: "alice.example".into() }).unwrap();
    }
    let args = json!({ "hostId": host.id, "protocol": "web", "id": "panel" });
    assert_eq!(call(Some(1), "kb_access_delete", args.clone()).unwrap_err(), "kb_access_not_retired");
    call(Some(1), "kb_access_retire", args.clone()).unwrap();

    // An agent has no link, and no tool of the kind.
    assert_eq!(call(None, "kb_access_delete", args.clone()).unwrap_err(), "window_only");
    assert!(COMMANDS.contains(&"kb_access_delete") && r.host.registry().specs().iter().all(|s| !s.name.contains("access_delete")));

    let changed = || events.0.lock().unwrap().iter().filter(|e| *e == "kb_changed").count();
    // The events of what came before are sent first.
    std::thread::sleep(Duration::from_millis(1200));
    let before = changed();
    assert_eq!(call(Some(1), "kb_access_delete", args.clone()).unwrap(), json!({ "host_id": host.id, "protocol": "web", "id": "panel", "facts": 3 }));
    let end = Instant::now() + Duration::from_secs(10);
    while changed() == before {
        assert!(Instant::now() < end, "no kb_changed after the deletion");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(call(Some(1), "host_access", json!({ "hostId": host.id, "includeRetired": true })).unwrap()["entries"], json!([]));
    assert_eq!(call(Some(1), "kb_access_delete", args).unwrap_err(), "kb_access_unknown_entry");

    let audit = std::fs::read_to_string(r.audit().path()).unwrap();
    let records: Vec<Value> = audit.lines().filter(|l| l.contains("access_entry_deleted")).map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(records.len(), 1);
    let mut data = records[0]["data"].clone();
    // Which core it was, as in every record.
    data.as_object_mut().unwrap().remove("context");
    assert_eq!(data, json!({ "protocol": "web", "entry": "panel", "fields": ["label", "retired", "url"], "parts": [] }));
    assert_eq!(records[0]["host"], json!(host.id));
    assert!(!records[0]["user"].is_null() && !records[0].to_string().contains("panel.example.test"));
    drop(r);
    services.stop_blocking(crate::services::Ending::CoreStopped);
}
