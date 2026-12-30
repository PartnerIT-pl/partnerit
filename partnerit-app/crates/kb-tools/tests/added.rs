//! An agent adds a system and a host it found, through the tools as an MCP client calls them (job-68v7).
//!
//! - The acceptance test: one conversation creates the system, adds the host, writes a note, a fact and an issue about
//!   the host, without a connection or a restart; then the first connection to the address (the SSH test container, `tests/sshd`, at 127.0.0.1)
//!   joins the same record, keeps what was written, and still asks about the unknown host key.
//! - The refusals, the placement of a known host, the limit and the secrets. Needs no container.
//!
//! The issue goes to the bundled `bd` in a temporary directory. `PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` skips when it is missing.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_beads::{Beads, Config, VerifiedBd};
use partnerit_kb::{Kb, Target as KbTarget};
use partnerit_kb_tools::{register_tools_with, KnowledgeLayer, Options, Settings};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use partnerit_systems::{ClusterEvidence, Evidence, Fingerprint, FingerprintKind, Observation, PersonHostAddition, PlacementScope, Registry};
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
    _data: tempfile::TempDir,
    kb: Arc<Kb>,
    systems: Arc<Registry>,
    host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
    incidents: Arc<Recorded>,
    /// What was announced: `system <prefix>`, `host <id> connected|waiting`.
    told: Arc<Mutex<Vec<String>>>,
}

async fn world(script: Arc<Script>) -> World {
    world_with(script, None).await
}

/// With `bd`, the tool `bd` is registered too and the layer reads the open issues.
async fn world_with(script: Arc<Script>, bd: Option<VerifiedBd>) -> World {
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let beads = bd.map(|bd| Beads::new(Config::new(data.path().join("beads"), "app-test"), bd).unwrap());
    if let Some(b) = &beads {
        partnerit_beads::tool::register_tools(host.registry(), b.clone(), partnerit_systems::AgentRegistry::new(systems.clone()), fx.audit.clone(), Some("partnerit-test-user".into())).unwrap();
    }
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), beads, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    let told = Arc::new(Mutex::new(Vec::new()));
    let t = told.clone();
    layer.on_new_host(Arc::new(move |h| t.lock().unwrap().push(format!("host {} {}", h.id, if h.not_connected_yet() { "waiting" } else { "connected" }))));
    let t = told.clone();
    layer.on_new_system(Arc::new(move |s| t.lock().unwrap().push(format!("system {}", s.prefix))));
    World { fx, _data: data, kb, systems, host, layer, incidents, told }
}

impl World {
    async fn call(&self, tool: &str, args: Value) -> (Value, bool) {
        let (text, is_error) = self.host.call_tool_direct(&conv(81), CliKind::Claude, tool, args.as_object().cloned()).await;
        (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), is_error)
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        let (v, e) = self.call(tool, args).await;
        assert!(!e, "{tool}: {v}");
        v
    }

    /// The text of a refusal with this code.
    async fn refused(&self, tool: &str, args: Value, code: &str) -> String {
        let (v, e) = self.call(tool, args).await;
        let text = v.as_str().unwrap_or_default().to_string();
        assert!(e && text.starts_with(&format!("{code}: ")), "{tool}: expected {code}, got {v}");
        text
    }

    fn told(&self) -> Vec<String> {
        std::mem::take(&mut self.told.lock().unwrap())
    }
}

fn key(v: &str) -> Vec<Fingerprint> {
    vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{v}")).unwrap()]
}

const HOW: &str = "Listed in the inventory of the test.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_conversation_adds_a_system_and_the_first_connection_joins_its_host() {
    let name = "one_conversation_adds_a_system_and_the_first_connection_joins_its_host";
    let bd = match VerifiedBd::locate(None) {
        Ok(bd) => bd,
        Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => return eprintln!("SKIPPED: the bundled bd is not available ({e})"),
        Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh"),
    };
    let Some(sshd) = Sshd::start(name) else { return };
    let script = Script::new();
    let w = world_with(script.clone(), Some(bd)).await;

    // What is missing is said with the tool that adds it, by the kb tools and by bd.
    assert!(w.refused("kb_system", json!({"system": "shop"}), "unknown_system").await.contains("kb_add_system"));
    let (v, e) = w.call("bd", json!({"system": "shop", "args": ["list"]})).await;
    assert!(e && v.to_string().contains("kb_add_system"), "{v}");

    // The system, its host, a note, a fact and an issue: one conversation, nobody is asked and nothing connects.
    let s = w.ok("kb_add_system", json!({"name": "Web shop", "prefix": "shop", "areas": ["retail"], "why": HOW})).await;
    assert_eq!((&s["created"], &s["system"]["prefix"], &s["areas"]), (&json!(true), &json!("shop"), &json!(["retail"])), "{s}");
    let h = w.ok("kb_add_host", json!({"address": "127.0.0.1", "port": sshd.port, "machine_name": CONTAINER_HOSTNAME, "system": "shop", "how": HOW})).await;
    assert_eq!((&h["added"], &h["placed"], &h["connected"], &h["systems"][0]["prefix"]), (&json!(true), &json!(true), &json!(false), &json!("shop")), "{h}");
    assert!(h["next"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().starts_with("kb_note ")), "{h}");
    let id = h["host"].as_str().unwrap().to_string();
    w.ok("kb_note", json!({"host": id, "kind": "observation", "text": "The shop's front end runs here.", "basis": HOW})).await;
    w.ok("kb_fact", json!({"host": id, "subject": "role", "value": "web front end", "basis": HOW, "protocol": "other"})).await;
    let short = w.systems.host(&id).unwrap().short_id();
    w.ok("bd", json!({"system": "shop", "args": ["create", "--title=Describe the system", "--type=task", "--description=Found in the inventory."]})).await;
    w.ok("bd", json!({"system": "shop", "host": short, "args": ["create", "--title=Describe the front end", "--type=task", "--description=Found in the inventory."]})).await;
    assert!(script.kinds().is_empty(), "nobody was asked");
    assert_eq!(w.told(), ["system shop".to_string(), format!("host {id} waiting")]);

    let seen = w.ok("kb_system", json!({"system": "shop"})).await;
    // The issue about the host says so; the other one belongs to the whole system.
    let issues = seen["open_issues"]["first"].as_array().unwrap().clone();
    let titled = |t: &str| issues.iter().find(|i| i["title"] == json!(t)).unwrap().clone();
    assert_eq!((issues.len(), &titled("Describe the front end")["hosts"][0]["host"]), (2, &json!(short)), "{issues:?}");
    assert!(titled("Describe the system").get("hosts").is_none(), "{issues:?}");
    let row = &seen["hosts"][0];
    assert_eq!((&row["host"], &row["connected"], &row["added_by"]["how_found"]), (&json!(id), &json!(false), &json!(HOW)), "{seen}");
    assert!(row["connection_note"].as_str().unwrap().starts_with("not connected yet"), "{seen}");
    assert!(row["added_by"]["agent"].as_str().unwrap().starts_with("claude:"), "{seen}");

    // The first connection: the question about the unknown key is asked as for any host, and a No leaves the record as it was.
    let target = |h: &str| Target::parse(&format!("tester@{h}"), Some(sshd.port as i64)).unwrap();
    let m = w.fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::No);
    let refused = m.connect(&conv(81), target("127.0.0.1"), None, false, None).await;
    assert_eq!(script.kinds(), [PromptKind::HostKeyUnknown], "{refused:?}");
    assert!(w.systems.host(&id).unwrap().not_connected_yet() && w.systems.hosts().len() == 1);
    assert!(w.told().is_empty());

    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&conv(81), target("127.0.0.1"), None, false, None).await.unwrap();
    assert_eq!(script.kinds(), [PromptKind::HostKeyUnknown, PromptKind::HostKeyUnknown, PromptKind::Password], "adding a host trusts no key");
    let k = &v["knowledge"];
    assert_eq!((&k["host"], &k["systems"][0]["prefix"]), (&json!(id), &json!("shop")), "{k}");
    assert!(k["systems"][0]["digest"].as_str().unwrap().contains("web front end"), "{k}");
    let issue = &k["systems"][0]["open_issues"]["first"][0];
    assert_eq!((&issue["title"], &issue["hosts"][0]["this_host"]), (&json!("Describe the front end"), &json!(true)), "the host's own issue comes first: {k}");
    let host = w.systems.host(&id).unwrap();
    assert!(w.systems.hosts().len() == 1 && !host.fingerprints.is_empty() && !host.not_connected_yet() && host.added_by_agent.is_some());
    assert_eq!(w.kb.notes(&KbTarget::host(&id).unwrap()).len(), 1);
    assert_eq!(w.told(), [format!("host {id} connected")]);
    let seen = w.ok("kb_system", json!({"host": id})).await;
    assert_eq!(seen["connected"], json!(true), "{seen}");

    // The same machine under another address that was added too: the added record joins the known host, with its note.
    let other = w.ok("kb_add_host", json!({"address": "localhost", "port": sshd.port, "how": HOW})).await;
    let other = other["host"].as_str().unwrap().to_string();
    assert_ne!(other, id);
    w.ok("kb_note", json!({"host": other, "kind": "observation", "text": "Written for the other address.", "basis": HOW})).await;
    let gone = w.systems.host(&other).unwrap().short_id();
    w.ok("bd", json!({"system": "general", "host": gone, "args": ["create", "--title=About the other address"]})).await;
    w.ok("kb_add_host", json!({"host": gone, "system": "shop", "how": HOW})).await;
    w.ok("bd", json!({"system": "shop", "host": gone, "args": ["create", "--title=Tied to the record that goes"]})).await;
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&conv(82), target("localhost"), None, false, None).await.unwrap();
    assert_eq!(v["knowledge"]["host"], json!(id), "{v}");
    assert_eq!(w.systems.hosts().len(), 1);
    assert_eq!(w.kb.notes(&KbTarget::host(&id).unwrap()).len(), 2);
    assert_eq!(w.fx.audit_records("kb_host_merged").len(), 1);
    // The issues of the absorbed record are the known host's now (on a thread of their own: the connect does not wait for them).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !w.systems.merges_with_issues_pending().is_empty() {
        assert!(std::time::Instant::now() < deadline, "the issues were not moved");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let v = w.ok("bd", json!({"system": "general", "args": ["list", format!("--label=host:{short}")]})).await;
    assert!(v.to_string().contains("About the other address"), "{v}");
    // The list says when a host has left the system.
    let issues_of = |v: &Value, t: &str| v["open_issues"]["first"].as_array().unwrap().iter().find(|i| i["title"] == json!(t)).unwrap()["hosts"][0].clone();
    let seen = w.ok("kb_system", json!({"system": "shop"})).await;
    let h = issues_of(&seen, "Tied to the record that goes");
    assert!(h["host"] == json!(short) && h.get("note").is_none(), "{seen}");
    let shop = w.systems.systems().into_iter().find(|s| s.prefix == "shop").unwrap();
    w.systems.unassign(&id, &shop.id).unwrap();
    let seen = w.ok("kb_system", json!({"system": "shop"})).await;
    let h = issues_of(&seen, "Describe the front end");
    assert!(h["host"] == json!(short) && h["note"].as_str().unwrap().contains("not in this system any more"), "{seen}");

    let records = |kind: &str| w.fx.audit_records(kind);
    assert_eq!((records("kb_system_added").len(), records("kb_host_added").len(), records("kb_host_placed").len()), (1, 2, 2));
    let r = &records("kb_host_added")[0];
    assert!(r["data"]["how"] == json!(HOW) && r["data"]["agent"].as_str().unwrap().starts_with("claude:") && r.to_string().contains(conv(81).as_str()), "{r}");
    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_with_another_name_is_a_new_host_and_the_connect_says_so() {
    let Some(sshd) = Sshd::start("a_machine_with_another_name_is_a_new_host_and_the_connect_says_so") else { return };
    let script = Script::new();
    let w = world(script.clone()).await;
    let h = w.ok("kb_add_host", json!({"address": "127.0.0.1", "port": sshd.port, "machine_name": "db09", "how": HOW})).await;
    let id = h["host"].as_str().unwrap().to_string();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = w.fx.mgr().clone().connect(&conv(81), Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    assert_ne!(k["host"], json!(id), "{k}");
    assert!(k["not_joined"].as_str().unwrap().contains("db09"), "{k}");
    assert!(w.systems.host(&id).unwrap().not_connected_yet() && w.systems.hosts().len() == 2);
    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_name_the_candidates_and_leave_nothing_behind() {
    let w = world(Script::new()).await;
    w.ok("kb_add_system", json!({"name": "Web shop", "prefix": "shop", "why": HOW})).await;
    let text = w.refused("kb_add_system", json!({"name": "Web-Shop", "prefix": "webs", "why": HOW}), "similar_system").await;
    assert!(text.contains("shop") && text.contains("another_system"), "{text}");
    let text = w.refused("kb_add_system", json!({"name": "Billing", "prefix": "shop", "why": HOW}), "prefix_taken").await;
    assert!(text.contains("Web shop"), "{text}");
    let text = w.refused("kb_add_system", json!({"name": "General", "prefix": "general", "why": HOW}), "prefix_taken").await;
    assert!(text.contains("belong to no system") && text.contains("another prefix"), "{text}");
    w.refused("kb_add_system", json!({"name": "Billing", "prefix": "Bad prefix", "why": HOW}), "invalid_argument").await;
    w.ok("kb_add_system", json!({"name": "Web-Shop", "prefix": "webs", "why": HOW, "another_system": true})).await;

    // An unknown system leaves no host behind; a missing port and both ways of naming a host are usage errors.
    let text = w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 22, "system": "nosuch", "how": HOW}), "unknown_system").await;
    assert!(text.contains("kb_add_system"), "{text}");
    w.refused("kb_add_host", json!({"address": "web01.example.test", "how": HOW}), "usage").await;
    w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 70000, "how": HOW}), "usage").await;
    w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 22, "host": "x", "how": HOW}), "usage").await;
    assert!(w.systems.hosts().is_empty());

    // A host that a connection recorded: found by its address, placed, and its earlier note goes with it.
    let Observation::New { host: known } = w.systems.observe(&Evidence::new("web01.example.test", 22, Some("web01"), key("1"))).unwrap() else { panic!() };
    w.ok("kb_note", json!({"host": known.id, "kind": "observation", "text": "Written before.", "basis": HOW})).await;
    let v = w.ok("kb_add_host", json!({"address": "WEB01.example.test", "port": 22, "system": "shop", "how": HOW})).await;
    assert_eq!((&v["added"], &v["placed"], &v["host"], &v["connected"]), (&json!(false), &json!(true), &json!(known.id), &json!(true)), "{v}");
    let shop = w.systems.systems().into_iter().find(|s| s.prefix == "shop").unwrap();
    assert_eq!(w.kb.notes_in(&KbTarget::host(&known.id).unwrap(), Some(&shop.id)).len(), 1);
    let v = w.ok("kb_add_host", json!({"host": known.short_id(), "system": "shop", "how": HOW})).await;
    assert_eq!((&v["added"], &v["placed"]), (&json!(false), &json!(false)), "{v}");
    let v = w.ok("kb_add_host", json!({"host": known.short_id(), "system": "webs", "how": HOW})).await;
    assert_eq!(v["systems"].as_array().unwrap().len(), 2, "{v}");

    let text = w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 22, "machine_name": "db1", "how": HOW}), "address_in_use").await;
    assert!(text.contains(&known.id), "{text}");
    let text = w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 3389, "how": HOW}), "similar_host").await;
    assert!(text.contains(&known.id) && text.contains("another_host"), "{text}");
    w.systems.create_host(&Evidence::new("web01.example.test", 22, Some("copy"), key("2"))).unwrap();
    let text = w.refused("kb_add_host", json!({"address": "web01.example.test", "port": 22, "how": HOW}), "host_ambiguous").await;
    assert!(text.contains(&known.id) && text.contains("copy"), "{text}");
    assert_eq!(w.systems.hosts().len(), 2);

    // A secret in any text: refused, an incident recorded, and the value is nowhere.
    let secret = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let before = w.incidents.0.lock().unwrap().len();
    for (tool, args) in [
        ("kb_add_system", json!({"name": secret, "prefix": "sec", "why": HOW})),
        ("kb_add_system", json!({"name": "Sec", "prefix": "sec", "why": format!("token {secret}")})),
        ("kb_add_host", json!({"address": "h1.example.test", "port": 22, "how": format!("token {secret}")})),
        ("kb_add_host", json!({"address": secret, "port": 22, "how": HOW})),
        ("kb_add_system", json!({"name": "Sec", "prefix": "sec", "why": HOW, "areas": [secret]})),
    ] {
        let (v, e) = w.call(tool, args).await;
        assert!(e && !v.to_string().contains(&secret), "{v}");
    }
    assert_eq!(w.incidents.0.lock().unwrap().len(), before + 5);
    assert!(!std::fs::read_to_string(&w.fx.audit_path).unwrap().contains(&secret));
    assert_eq!((w.systems.systems().len(), w.systems.hosts().len()), (2, 2));

    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

/// No quantity limit (owner's decision, 2026-12-17): one conversation adds more than ten systems and fifty hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_conversation_adds_any_number_of_systems_and_hosts() {
    let w = world(Script::new()).await;
    let names = ["Orion", "Pegasus", "Quasar", "Nebula", "Vortex", "Zenith", "Harbor", "Meadow", "Granite", "Lantern", "Cobalt", "Tundra"];
    for (i, name) in names.iter().enumerate() {
        w.ok("kb_add_system", json!({"name": name, "prefix": format!("lim{i}"), "why": HOW})).await;
    }
    assert_eq!(w.systems.systems().len(), 12);
    for i in 0..55 {
        w.ok("kb_add_host", json!({"address": format!("bulk{i:02}.example.test"), "port": 22, "machine_name": format!("zq{i}-{}", "w".repeat(i)), "how": HOW})).await;
    }
    assert_eq!(w.systems.hosts().len(), 55);
    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

/// Every refusal of the adding tools says what was wrong, whether anything was recorded, and what to do instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_of_the_adding_tools_gives_its_reason() {
    let w = world(Script::new()).await;
    w.ok("kb_add_system", json!({"name": "Web shop", "prefix": "shop", "why": HOW})).await;
    w.ok("kb_add_host", json!({"address": "web01.example.test", "port": 22, "system": "shop", "how": HOW})).await;
    let cases = [
        ("kb_add_system", json!({"name": "Web shop", "prefix": "shop2", "why": HOW}), "similar_system"),
        ("kb_add_system", json!({"name": "Mail", "prefix": "shop", "why": HOW}), "prefix_taken"),
        ("kb_add_system", json!({"name": "Mail", "prefix": "Bad Prefix", "why": HOW}), "invalid_argument"),
        ("kb_add_system", json!({"name": "Mail", "prefix": "mail", "why": "x".repeat(600)}), "invalid_argument"),
        ("kb_add_host", json!({"address": "web01.example.test", "port": 2222, "system": "shop", "how": HOW}), "similar_host"),
        ("kb_add_host", json!({"address": "not a host", "port": 22, "how": HOW}), "invalid_argument"),
        ("kb_add_host", json!({"address": "db01.example.test", "port": 22, "system": "nothing", "how": HOW}), "unknown_system"),
        ("kb_note", json!({"host": "nothing", "kind": "observation", "text": "t", "basis": "b"}), "unknown_host"),
        ("kb_note", json!({"system": "shop", "kind": "observation", "text": "t".repeat(300_000), "basis": "b"}), "invalid_argument"),
    ];
    for (tool, args, code) in cases {
        let text = w.refused(tool, args, code).await;
        let lower = text.to_lowercase();
        assert!(text.len() > 70 && lower.contains("nothing was"), "{tool} {code}: {text}");
    }
    // A note too large names its size, the most, why, and that nothing was stored.
    let text = w.refused("kb_note", json!({"system": "shop", "kind": "observation", "text": "t".repeat(300_000), "basis": "b"}), "invalid_argument").await;
    assert!(text.contains("300") && text.contains("200000") && text.contains("256 KiB") && text.contains("Nothing was stored") && text.contains("split"), "{text}");
    // And the same note a little below the ceiling is stored, with more than the old 20 references.
    let refs: Vec<String> = (0..30).map(|i| format!("service[unit-{i}]")).collect();
    w.ok("kb_note", json!({"system": "shop", "kind": "observation", "text": "t".repeat(150_000), "basis": "b".repeat(20_000), "refs": refs})).await;
    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

/// A cluster beside the hosts (job-iwj4.3): it is named as one, only its own kind of facts can be written about it, no
/// host tool places it, and the system of one scope does not show the namespaces of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_a_person_added_is_known_to_the_agent_by_its_address_and_by_the_name_given_to_it() {
    let w = world(Script::new()).await;
    let PersonHostAddition::Created(h) = w.systems.add_host_by_person("web01.example.test", 22, Some("web01"), Some("Shop front"), None, "alice.example", false).unwrap() else { panic!() };
    w.ok("kb_add_system", json!({"name": "Web shop", "prefix": "shop", "why": HOW})).await;
    let v = w.ok("kb_add_host", json!({"address": "web01.example.test", "port": 22, "system": "shop", "how": HOW})).await;
    assert_eq!((&v["added"], &v["placed"], &v["host"], &v["connected"]), (&json!(false), &json!(true), &json!(h.id), &json!(false)), "{v}");
    assert_eq!(v["host_label"], json!(format!("Shop front (web01, {})", h.short_id())));
    let v = w.ok("kb_system", json!({"host": h.short_id()})).await;
    assert_eq!((&v["added_by"]["person"], v["added_by"].get("agent")), (&json!(true), None), "{v}");
    assert!(!v.to_string().contains("alice.example"), "the agent is told that a person added it, not who: {v}");
    // By either name, in any letter case, as long as only one host has it.
    for name in ["shop FRONT", "WEB01"] {
        assert_eq!(w.ok("kb_system", json!({"host": name})).await["document_id"], json!(format!("host:{}", h.id)), "{name}");
    }
    let PersonHostAddition::Created(twin) = w.systems.add_host_by_person("web01.example.net", 22, Some("web01"), None, None, "alice.example", true).unwrap() else { panic!() };
    let t = w.refused("kb_system", json!({"host": "web01"}), "ambiguous_host").await;
    assert!(t.contains(&h.id) && t.contains(&twin.id), "{t}");
    w.ok("kb_system", json!({"host": "Shop front"})).await;
    let World { fx, layer, .. } = w;
    drop(layer);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_is_never_taken_for_a_host() {
    let w = world(Script::new()).await;
    let shop = w.systems.create_system("Web shop", "shop", &[], "test").unwrap();
    let mail = w.systems.create_system("Mail", "mail", &[], "test").unwrap();
    let seen = ClusterEvidence::new("https://k8s.example.test:22", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
    let c = w.systems.create_cluster(&seen, "shop-prod", None).unwrap();
    w.systems.place(&c.id, &shop.id, &PlacementScope::namespaces(["shop-ns"])).unwrap();
    w.systems.place(&c.id, &mail.id, &PlacementScope::namespaces(["mail-ns"])).unwrap();
    let id = c.short_id();

    let all = w.refused("kb_system", json!({"host": "nothing"}), "unknown_host").await;
    assert!(all.contains("Hosts (name and short id, id): none.") && all.contains(&format!("[{}], a cluster", c.id)), "{all}");
    let t = w.refused("kb_add_host", json!({"host": id, "system": "shop", "how": HOW}), "not_a_host").await;
    assert!(t.contains("is a cluster"), "{t}");

    // The address of its API server is no host: a host found there is a new record of its own.
    let h = w.ok("kb_add_host", json!({"address": "k8s.example.test", "port": 22, "how": HOW})).await;
    assert_eq!(h["added"], json!(true), "{h}");
    assert_ne!(h["host"], json!(c.id));
    let h = h["host"].as_str().unwrap().to_string();

    let fact = |host: &str, key: &str, value: &str| json!({"host": host, "subject": "network", "key": key, "value": value, "basis": HOW, "protocol": "other"});
    w.refused("kb_fact", fact(&id, "access.ssh[22].port", "22"), "invalid_argument").await;
    w.refused("kb_fact", fact(&h, "ns[shop-ns].purpose", "shop"), "invalid_argument").await;
    w.refused("kb_fact", fact(&h, "access.k8s[x].context", "prod"), "invalid_argument").await;
    assert!(w.kb.agent_facts(&c.id, &[]).is_empty() && w.kb.agent_facts(&h, &[]).is_empty(), "nothing was stored");
    w.ok("kb_fact", fact(&id, "ns[shop-ns].purpose", "agentshop")).await;
    w.ok("kb_fact", fact(&id, "ns[mail-ns].purpose", "agentmail")).await;

    let s = w.ok("kb_system", json!({"system": "shop"})).await;
    let text = s.to_string();
    assert!(text.contains("agentshop") && !text.contains("agentmail") && !text.contains("mail-ns"), "{s}");
    assert_eq!((&s["hosts"][0]["kind"], &s["hosts"][0]["scope"]), (&json!("cluster"), &json!({"namespaces": ["shop-ns"]})), "{s}");
    let found = w.ok("kb_search", json!({"query": "agentmail", "system": "shop"})).await;
    assert_eq!(found["hits"], json!([]), "{found}");
    let found = w.ok("kb_search", json!({"query": "agentmail", "system": "mail"})).await;
    assert_eq!(found["hits"].as_array().unwrap().len(), 1, "{found}");
}
