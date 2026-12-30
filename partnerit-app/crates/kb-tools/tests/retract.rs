//! `kb_retract` as an agent calls it (job-7frg): the wrong way into a host is taken back by a later conversation and the right one
//! recorded, of a mixed entry only the agents' fields go, what a person or a collector recorded is refused with what to do, a typo
//! is answered with the keys there are, and a note is named by the id the other tools show. The workspace rules are in
//! `workspaces.rs`. Needs no container. All values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::{ConnectionInput, Kb, NoteKind, PersonFactInput, PersonNoteInput, Target, Value as KbValue};
use partnerit_kb_tools::{register_tools_with, Options, Settings};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Registry, System};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Recorded(Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

struct World {
    fx: Fx,
    data: tempfile::TempDir,
    kb: Arc<Kb>,
    host: Arc<Host>,
    incidents: Arc<Recorded>,
    shop: System,
    web: partnerit_systems::Host,
}

const HOW: &str = "Listed in the inventory of the test.";
const WHY: &str = "the panel belongs to another host";
const WRONG: &str = "https://wrong.example.test";

async fn world() -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    let shop = systems.create_system("Example shop", "shop", &[], "partnerit-test-user").unwrap();
    let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:fakeweb").unwrap();
    let web = systems.create_host(&Evidence::new("192.0.2.10", 22, Some("web-example"), vec![key])).unwrap();
    systems.assign(&web.id, &shop.id).unwrap();
    World { fx, data, kb, host, incidents, shop, web }
}

impl World {
    /// Conversation `n` calls a tool.
    async fn call(&self, n: u8, tool: &str, args: Value) -> (Value, bool) {
        let (text, e) = self.host.call_tool_direct(&conv(n.into()), CliKind::Claude, tool, args.as_object().cloned()).await;
        (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), e)
    }

    async fn ok(&self, n: u8, tool: &str, args: Value) -> Value {
        let (v, e) = self.call(n, tool, args.clone()).await;
        assert!(!e, "{tool} {args}: {v}");
        v
    }

    async fn refused(&self, args: Value, code: &str) -> String {
        let (v, e) = self.call(82, "kb_retract", args.clone()).await;
        let text = v.as_str().unwrap_or_default().to_string();
        assert!(e && text.starts_with(&format!("{code}: ")), "{args}: expected {code}, got {v}");
        text
    }

    async fn fact(&self, key: &str, value: &str) -> Value {
        self.ok(81, "kb_fact", json!({"host": self.web.id, "subject": "network", "key": key, "value": value, "basis": HOW, "protocol": "other"})).await
    }

    fn documents(&self) -> String {
        [Target::host(&self.web.id).unwrap(), Target::system(&self.shop.id).unwrap()].iter().map(|t| std::fs::read_to_string(self.kb.document_path(t).unwrap()).unwrap()).collect()
    }
}

/// The owner's case: an agent gave a host the web panel `https-443` by mistake, a later conversation corrects it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_way_in_is_taken_back_and_only_the_right_one_is_shown() {
    let w = world().await;
    w.fact("access.web[https-443].url", WRONG).await;
    w.fact("access.web[https-443].label", "Wrong panel").await;
    let before = w.ok(82, "kb_system", json!({"host": w.web.id})).await.to_string();
    assert!(before.contains("web[https-443]") && w.documents().contains(WRONG), "{before}");

    let v = w.ok(82, "kb_retract", json!({"host": w.web.id, "entry": "access.web[https-443]", "why": WHY})).await;
    let taken: Vec<(&str, &str)> = v["retracted"].as_array().unwrap().iter().map(|r| (r["key"].as_str().unwrap(), r["value"].as_str().unwrap())).collect();
    assert_eq!(taken, [("access.web[https-443].label", "Wrong panel"), ("access.web[https-443].url", WRONG)], "{v}");
    assert_eq!(v["retracted"][0]["author"], json!(format!("claude:{}", conv(81))), "it says whose record it was: {v}");
    assert_eq!(v["author"], json!(format!("claude:{}", conv(82))));
    assert!(v["retracted"][0]["recorded_at"].is_string() && v.get("remaining").is_none() && v["message"].as_str().unwrap().contains("kb_fact"), "{v}");

    w.fact("access.web[cockpit].url", "https://web.example.test:9090").await;
    let entries = w.kb.access_entries(&w.web.id, std::slice::from_ref(&w.shop.id), true);
    assert_eq!(entries.iter().map(|e| (e.protocol.as_str(), e.id.as_str(), e.url.as_deref())).collect::<Vec<_>>(), [("web", "cockpit", Some("https://web.example.test:9090"))]);
    for args in [json!({"host": w.web.id}), json!({"system": "shop"})] {
        let seen = w.ok(83, "kb_system", args).await.to_string();
        assert!(seen.contains("web[cockpit]") && !seen.contains("https-443") && !seen.contains("wrong.example"), "{seen}");
    }
    let found = w.ok(83, "kb_search", json!({"query": "wrong"})).await;
    assert!(!found.to_string().contains("https-443"), "{found}");
    let docs = w.documents();
    assert!(docs.contains("web.example.test:9090") && !docs.contains("wrong.example") && !docs.contains("https-443"), "the documents on disk are written again: {docs}");
    // The same after a restart: a copy of the files is opened, because the open knowledge base holds its lock.
    let copy = w.data.path().join("copy");
    assert!(std::process::Command::new("cp").arg("-r").arg(w.data.path().join("kb")).arg(&copy).status().unwrap().success());
    let again = Kb::open(&copy).unwrap();
    assert_eq!(again.access_entries(&w.web.id, std::slice::from_ref(&w.shop.id), true), entries);

    let records = w.fx.audit_records("kb_retracted");
    assert_eq!(records.len(), 1, "{records:?}");
    let text = records[0].to_string();
    assert!(text.contains("access.web[https-443].url") && text.contains(&w.web.id) && text.contains(&w.shop.id), "{text}");
    assert!(!w.fx.audit_text().contains(WHY), "the reason is recorded by its size only");
    assert!(!text.contains("wrong.example") && !text.contains("Wrong panel"), "{text}");
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_a_mixed_entry_the_agents_fields_go_and_the_rest_is_listed() {
    let w = world().await;
    let entry = json!({"host": w.web.id, "entry": "access.ssh[22]", "why": WHY});
    let person = |key: &str, value: &str| PersonFactInput { key: key.into(), value: KbValue::text(value), basis: "entered in the Systems view".into(), label: "alice.example".into() };
    w.kb.add_person_fact(&w.web.id, &person("access.ssh[22].label", "Main way")).unwrap();
    // Without anything of an agent: whose it is and what to do.
    let text = w.refused(entry.clone(), "written_by_person").await;
    assert!(text.contains("ask the user") && text.contains("Systems view"), "{text}");
    let login = ConnectionInput {
        protocol: "ssh".into(), id: Some("22".into()), address: Some("192.0.2.10".into()), port: Some(22), display: None, url: None, account: Some("deploy".into()), domain: None, via: None, kubernetes: None, aws_ssm: None, gcp_iap: None,
        azure_bastion: None, serial_port: None, line: None, ready_lines: None, pages: vec![], systems: vec![], core: "alice@jump-example (core-aaaa)".into(), command: "connected to 192.0.2.10:22".into(),
    };
    w.kb.record_connection(&w.web.id, &login, None).unwrap();
    assert!(w.refused(json!({"host": w.web.id, "key": "access.ssh[22].account", "why": WHY}), "collected_fact").await.contains("connection"));
    w.fact("access.ssh[22].account", "wrong-account").await;
    w.fact("access.ssh[22].product", "wrong product").await;

    let v = w.ok(82, "kb_retract", entry.clone()).await;
    assert_eq!(v["retracted"].as_array().unwrap().iter().map(|r| r["key"].as_str().unwrap()).collect::<Vec<_>>(), ["access.ssh[22].account", "access.ssh[22].product"], "{v}");
    let left = v["remaining"].as_array().unwrap();
    let of = |key: &str| left.iter().find(|l| l["key"] == json!(key)).unwrap_or_else(|| panic!("{key}: {v}")).clone();
    assert_eq!((&of("access.ssh[22].label")["source"], &of("access.ssh[22].label")["by"]), (&json!("person"), &json!("user:alice.example")));
    assert_eq!((&of("access.ssh[22].account")["source"], &of("access.ssh[22].account")["value"]), (&json!("connection"), &json!("deploy")));
    let e = w.kb.access_entries(&w.web.id, &[], false).remove(0);
    assert_eq!((e.account.as_deref(), e.label.as_deref(), e.product.as_deref()), (Some("deploy"), Some("Main way"), None));
    // Once more: nothing of an agent is left.
    w.refused(entry, "written_by_person").await;
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typo_a_wrong_place_and_a_wrong_call_change_nothing() {
    let w = world().await;
    w.fact("access.web[https-443].url", WRONG).await;
    w.ok(81, "kb_fact", json!({"host": w.web.id, "system": "shop", "subject": "role", "value": "front end", "basis": HOW, "protocol": "other"})).await;
    let changes = w.kb.last_change();
    let text = w.refused(json!({"host": w.web.id, "key": "access.web[http-443].url", "why": WHY}), "nothing_to_retract").await;
    let (near, far) = (text.rfind("access.web[https-443].url (the host)").unwrap(), text.rfind("role (system shop)").unwrap());
    assert!(near < far, "the most alike first: {text}");
    // What is recorded for the placement is named with its system, and the other way round.
    assert!(w.refused(json!({"host": w.web.id, "key": "role", "why": WHY}), "other_place").await.contains("for system shop"));
    w.refused(json!({"host": w.web.id, "system": "shop", "key": "access.web[https-443].url", "why": WHY}), "other_place").await;
    let host = json!({"host": w.web.id});
    let with = |more: Value| {
        let mut v = host.clone();
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    };
    for more in [
        json!({"why": WHY}),
        json!({"key": "role", "note": "x", "why": WHY}),
        json!({"key": "role", "why": "two\nlines"}),
        json!({"key": "role", "why": "x".repeat(501)}),
        json!({"entry": "access.web[https-443].url", "why": WHY}),
        json!({"entry": "role", "why": WHY}),
    ] {
        w.refused(with(more), "usage").await;
    }
    w.refused(json!({"system": "shop", "key": "role", "why": WHY}), "usage").await;
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let text = w.refused(with(json!({"key": "role", "why": format!("it was {token}")})), "secret_refused").await;
    assert!(!text.contains(&token) && !w.fx.audit_text().contains(&token));
    assert_eq!(w.incidents.0.lock().unwrap().len(), 1);
    assert_eq!(w.kb.last_change(), changes);
    assert!(w.fx.audit_records("kb_retracted").is_empty());

    let v = w.ok(82, "kb_retract", json!({"host": w.web.id, "system": "shop", "key": "role", "why": WHY})).await;
    assert_eq!((&v["system"]["prefix"], &v["retracted"][0]["value"]), (&json!("shop"), &json!("front end")), "{v}");
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_note_is_named_by_the_id_the_other_tools_show() {
    let w = world().await;
    let note = |target: Value, text: &str| {
        let mut v = json!({"kind": "conclusion", "text": text, "basis": HOW});
        v.as_object_mut().unwrap().extend(target.as_object().unwrap().clone());
        v
    };
    let of_host = w.ok(81, "kb_note", note(json!({"host": w.web.id}), "The host is a mail relay.")).await["note_id"].as_str().unwrap().to_string();
    let of_system = w.ok(81, "kb_note", note(json!({"system": "shop"}), "The shop closes at night.")).await["note_id"].as_str().unwrap().to_string();
    let person = PersonNoteInput { kind: NoteKind::Observation, text: "Ask before a restart.".into(), basis: None, refs: vec![], label: "alice.example".into() };
    let person = w.kb.add_person_note(&Target::system(&w.shop.id).unwrap(), None, &person).unwrap().id;
    // A later conversation finds the ids.
    let seen = w.ok(82, "kb_system", json!({"system": "shop"})).await.to_string();
    assert!(seen.contains(&of_host) && seen.contains(&of_system), "{seen}");
    let found = w.ok(82, "kb_search", json!({"query": "relay"})).await;
    assert!(found.to_string().contains(&format!("\"note_id\":\"{of_host}\"")), "{found}");

    let text = w.refused(json!({"system": "shop", "note": person, "why": WHY}), "written_by_person").await;
    assert!(text.contains("Systems view"), "{text}");
    let text = w.refused(json!({"host": w.web.id, "note": of_system, "why": WHY}), "unknown_note").await;
    assert!(text.contains(&of_host) && text.contains("mail relay"), "the notes there are: {text}");
    let v = w.ok(82, "kb_retract", json!({"host": w.web.id, "note": of_host, "why": WHY})).await;
    assert_eq!((&v["retracted"][0]["text"], &v["retracted"][0]["note_id"]), (&json!("The host is a mail relay."), &json!(of_host)), "{v}");
    // The note of a host can be named through its system too.
    w.ok(82, "kb_retract", json!({"system": "shop", "note": of_system, "why": WHY})).await;
    let seen = w.ok(83, "kb_system", json!({"system": "shop"})).await.to_string();
    assert!(!seen.contains("mail relay") && !seen.contains("closes at night") && seen.contains("Ask before a restart."), "{seen}");
    assert!(!w.documents().contains("mail relay"));
    let audit = w.fx.audit_records("kb_retracted");
    assert!(audit.len() == 2 && audit[0].to_string().contains(&of_host) && !audit[0].to_string().contains("mail relay"), "{audit:?}");
    w.fx.finish().await;
}
