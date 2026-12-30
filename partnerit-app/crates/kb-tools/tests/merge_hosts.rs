//! `kb_merge_hosts` (job-92xi): when an agent's word joins two records, when only the person may, and what follows a join:
//! knowledge, documents, switches, issues, the audit log and the identifiers an agent still has. Needs no container; the
//! issues go to the bundled `bd` in a temporary directory (`PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` skips when it is missing).

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_beads::{Beads, Config, Filter, VerifiedBd};
use partnerit_kb::{CollectorRun, Kb, Target};
use partnerit_kb_tools::merge_hosts::{move_issues, HostsJoined};
use partnerit_kb_tools::{register_tools_with, KnowledgeLayer, Options, Settings, SettingsTarget, Switches};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{AccountAddition, AccountEvidence, Evidence, Fingerprint, FingerprintKind, Provider, Registry};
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
    systems: Arc<Registry>,
    beads: Option<Beads>,
    host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
    incidents: Arc<Recorded>,
    joined: Arc<Mutex<Vec<HostsJoined>>>,
}

const HOW: &str = "Both are web01 in the inventory of the test.";

impl World {
    async fn new(bd: Option<VerifiedBd>) -> World {
        let fx = Fx::new(Script::new(), |_| {}).await;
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
        let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), beads.clone(), fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
        let joined = Arc::new(Mutex::new(Vec::new()));
        let j = joined.clone();
        layer.on_hosts_joined(Arc::new(move |h| j.lock().unwrap().push(h)));
        World { fx, data, kb, systems, beads, host, layer, incidents, joined }
    }

    async fn call(&self, tool: &str, args: Value) -> (Value, bool) {
        let (text, is_error) = self.host.call_tool_direct(&conv(83), CliKind::Claude, tool, args.as_object().cloned()).await;
        (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), is_error)
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        let (v, e) = self.call(tool, args).await;
        assert!(!e, "{tool}: {v}");
        v
    }

    async fn refused(&self, keep: &str, absorb: &str, code: &str) -> String {
        let before = (self.systems.last_change(), self.kb.last_change());
        let (v, e) = self.call("kb_merge_hosts", json!({"keep": keep, "absorb": absorb, "how": HOW})).await;
        let text = v.as_str().unwrap_or_default().to_string();
        assert!(e && text.starts_with(&format!("{code}: ")), "expected {code}, got {v}");
        assert_eq!((self.systems.last_change(), self.kb.last_change()), before, "a refusal changes nothing");
        assert!(self.joined.lock().unwrap().is_empty() && self.fx.audit_records("kb_host_merged").is_empty());
        text
    }

    async fn added(&self, address: &str, name: Option<&str>) -> String {
        let mut a = json!({"address": address, "port": 22, "how": HOW, "another_host": true});
        if let Some(n) = name {
            a["machine_name"] = json!(n);
        }
        self.ok("kb_add_host", a).await["host"].as_str().unwrap().to_string()
    }

    fn connected(&self, address: &str, port: u16, name: Option<&str>, key: Fingerprint) -> String {
        self.systems.create_host(&Evidence::new(address, port, name, vec![key])).unwrap().id
    }

    /// Every issue of every database, closed ones too.
    fn issues(&self) -> Vec<partnerit_beads::Issue> {
        self.beads.as_ref().unwrap().databases().iter().flat_map(|db| db.list(&Filter { all: true, ..Filter::default() }).unwrap()).collect()
    }

    async fn done(self) {
        let World { fx, layer, .. } = self;
        drop(layer);
        fx.finish().await;
    }
}

fn ssh_key(v: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{v}")).unwrap()
}

fn bundled_bd() -> Option<VerifiedBd> {
    match VerifiedBd::locate(None) {
        Ok(bd) => Some(bd),
        Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
            eprintln!("SKIPPED: the bundled bd is not available ({e})");
            None
        }
        Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_record_goes_into_the_connected_one_with_everything_whichever_is_named() {
    let Some(bd) = bundled_bd() else { return };
    let w = World::new(Some(bd)).await;
    for (name, prefix) in [("Shop", "shop"), ("Mail", "mail")] {
        w.ok("kb_add_system", json!({"name": name, "prefix": prefix, "why": HOW})).await;
    }
    let known = w.connected("web01.example.test", 22, Some("web01"), ssh_key("1"));
    w.ok("kb_add_host", json!({"host": known, "system": "shop", "how": HOW})).await;
    let second = w.added("192.0.2.10", None).await;
    let (known_short, second_short) = (w.systems.host(&known).unwrap().short_id(), w.systems.host(&second).unwrap().short_id());
    w.ok("kb_note", json!({"host": second, "kind": "observation", "text": "A note on the second record.", "basis": HOW})).await;
    w.ok("kb_fact", json!({"host": second, "subject": "role", "value": "relay", "basis": HOW, "protocol": "other"})).await;
    w.ok("bd", json!({"system": "general", "host": second_short, "args": ["create", "--title=Without a system"]})).await;
    w.ok("kb_add_host", json!({"host": second, "system": "mail", "how": HOW})).await;
    w.ok("bd", json!({"system": "mail", "host": second_short, "args": ["create", "--title=In mail"]})).await;
    w.ok("bd", json!({"system": "mail", "host": second_short, "args": ["create", "--title=Closed"]})).await;
    let closed = w.issues().into_iter().find(|i| i.title == "Closed").unwrap().id;
    w.ok("bd", json!({"system": "mail", "args": ["close", closed, "--reason=done"]})).await;
    w.layer.settings().set(&SettingsTarget::Host(second.clone()), Switches { disabled: vec!["linux.packages".into()], ..Switches::default() }).unwrap();
    // An open session was bound to the second record.
    partnerit_audit::server::bind_session("web-test-92xi", "https://192.0.2.10/");
    partnerit_audit::server::bind_host_id("web-test-92xi", &second);

    // The record asked to stay was never connected to: the other one stays.
    let v = w.ok("kb_merge_hosts", json!({"keep": second_short, "absorb": "web01", "how": HOW})).await;
    assert_eq!((&v["merged"], &v["host"], &v["absorbed"]["host"]), (&json!(true), &json!(known), &json!(second)), "{v}");
    assert_eq!(v["moved"], json!({"facts": 0, "agent_facts": 1, "notes": 1, "issues": 3}), "{v}");
    assert_eq!(v["systems"].as_array().unwrap().iter().map(|s| s["prefix"].as_str().unwrap()).collect::<Vec<_>>(), ["shop", "mail"]);
    assert!(v["message"].as_str().unwrap().contains("was kept instead") && v["message"].as_str().unwrap().contains("The user is notified"), "{v}");
    assert_eq!(v["addresses"], json!(["web01.example.test:22", "192.0.2.10:22"]));

    let mail = w.systems.systems().into_iter().find(|s| s.prefix == "mail").unwrap().id;
    let of_mail = w.kb.read_document(&Target::system(&mail).unwrap()).unwrap().unwrap().text;
    assert!(of_mail.contains("web01"), "the document of the system names the kept host: {of_mail}");
    let own = w.kb.read_document(&Target::host(&known).unwrap()).unwrap().unwrap().text;
    assert!(own.contains("A note on the second record.") && own.contains("relay"), "{own}");
    assert!(w.layer.settings().switches(&known, None).disabled.contains(&"linux.packages".to_string()), "what was switched off stays off");
    assert_eq!(partnerit_audit::server::server_of("web-test-92xi").unwrap().host_id.as_deref(), Some(known.as_str()));
    let issues = w.issues();
    assert!(issues.len() == 3 && issues.iter().all(|i| i.labels == [format!("host:{known_short}")]), "open and closed, in both databases: {issues:?}");
    assert!(w.systems.merges_with_issues_pending().is_empty());

    let records = w.fx.audit_records("kb_host_merged");
    let d = &records[0]["data"];
    assert_eq!((records.len(), &d["kept"], &d["absorbed"], &d["evidence"], &d["how"]), (1, &json!(known), &json!(second), &json!("agent-claim"), &json!(HOW)), "{records:?}");
    assert!(d["agent"].as_str().unwrap().starts_with("claude:") && records[0].to_string().contains(conv(83).as_str()));
    let told = w.joined.lock().unwrap().clone();
    assert_eq!((told.len(), told[0].kept.id.as_str(), told[0].by_agent.as_ref().unwrap().1.as_str()), (1, known.as_str(), HOW), "the person is told, with the reason");

    // The identifier the agent still has: it is told where the record went, by the kb tools and by bd.
    for (tool, args) in [("kb_system", json!({"host": second})), ("kb_note", json!({"host": second_short, "kind": "observation", "text": "t", "basis": HOW})), ("bd", json!({"system": "mail", "host": second_short, "args": ["create", "--title=x"]}))] {
        let (v, e) = w.call(tool, args).await;
        let text = v.as_str().unwrap_or_default();
        assert!(e && (tool == "bd" || text.starts_with("unknown_host: ")) && text.contains("was merged into") && text.contains(&known_short), "{tool}: {v}");
    }
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neither_was_connected_the_one_asked_for_stays() {
    let w = World::new(None).await;
    let (a, b) = (w.added("192.0.2.1", None).await, w.added("192.0.2.2", Some("db01")).await);
    let v = w.ok("kb_merge_hosts", json!({"keep": a, "absorb": b, "how": HOW})).await;
    assert_eq!((&v["host"], &v["connected"]), (&json!(a), &json!(false)), "{v}");
    assert_eq!(w.systems.host(&a).unwrap().machine_name.as_deref(), Some("db01"));
    // Without the issue databases the merge stands and says what is left.
    assert!(v["message"].as_str().unwrap().contains("Not every issue"), "{v}");
    assert_eq!(w.systems.merges_with_issues_pending().len(), 1);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_only_the_person_may_join_is_refused_and_changes_nothing() {
    let w = World::new(None).await;
    let a = w.connected("web01.example.test", 22, Some("web01"), ssh_key("1"));
    let b = w.connected("192.0.2.1", 3389, None, Fingerprint::new(FingerprintKind::RdpCertificate, "x509", "SHA256:fakecert").unwrap());
    let text = w.refused(&a, &b, "needs_person").await;
    assert!(text.contains("Nothing was changed") && text.contains("Systems view"), "{text}");
    let c = w.added("192.0.2.2", Some("db01")).await;
    assert!(w.refused(&a, &c, "machine_names_differ").await.contains("Systems view"));
    w.refused(&c, &a, "machine_names_differ").await;
    let AccountAddition::Created(account) = w.systems.add_account(&AccountEvidence::new(Provider::Aws, "aws", "000000000001").unwrap(), "shop-aws", None).unwrap() else { panic!() };
    w.refused(&c, &account.id, "not_a_host").await;
    w.refused(&a, "web01", "usage").await;
    w.refused(&a, "nothing", "unknown_host").await;
    for args in [json!({"keep": a, "absorb": c}), json!({"keep": a, "how": HOW})] {
        let (v, e) = w.call("kb_merge_hosts", args).await;
        assert!(e, "{v}");
    }
    // A secret in the reason: refused before anything is looked at, with an incident.
    let secret = format!("the password is ghp_{}", "a1B2".repeat(9));
    let (v, e) = w.call("kb_merge_hosts", json!({"keep": a, "absorb": c, "how": secret})).await;
    assert!(e && !v.to_string().contains("ghp_") && w.incidents.0.lock().unwrap().len() == 1, "{v}");
    assert_eq!(w.systems.hosts().len(), 4);
    w.done().await;
}

/// Two connected records are joined for an agent only on the evidence that joins them after a collection: the machine reported
/// the key, and SSH saw it at the same address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_connected_records_are_joined_when_the_machine_itself_proved_it() {
    let w = World::new(None).await;
    let key = "Zm9yLXRlc3RzLW9ubHktZmFrZS1maW5nZXJwcmludA";
    let ssh = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{key}")).unwrap();
    let certificate = |v: &str| Fingerprint::new(FingerprintKind::RdpCertificate, "x509", &format!("SHA256:{v}")).unwrap();
    let elsewhere = w.connected("192.0.2.50", 22, Some("win01"), ssh.clone());
    let rdp = w.connected("win01.example.test", 3389, Some("win01"), certificate("fakecert"));
    let output = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../kb/tests/fixtures/windows/windows.ssh_host_keys.out")).unwrap();
    let run = CollectorRun { collector: partnerit_kb::SSH_HOST_KEYS_COLLECTOR.into(), output, exit_code: Some(0) };
    w.kb.record_run(&rdp, &run, None).unwrap();
    assert!(w.kb.facts(&rdp).iter().any(|f| f.key == partnerit_kb::SSH_HOST_KEYS_KEY), "the fixture has the key");
    // The key was seen somewhere else: no proof.
    w.refused(&rdp, &elsewhere, "needs_person").await;
    w.systems.observe(&Evidence::new("win01.example.test", 22, Some("win01"), vec![ssh])).unwrap();
    let v = w.ok("kb_merge_hosts", json!({"keep": rdp, "absorb": elsewhere, "how": HOW})).await;
    assert_eq!(v["host"], json!(elsewhere), "the older record stays, as after a collection: {v}");
    assert_eq!(w.fx.audit_records("kb_host_merged")[0]["data"]["evidence"], json!("ssh-host-key"));
    w.done().await;
}

/// A database that cannot be read loses nothing: the merge stands, the old label is read as the kept host's, and the next try ends it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issues_that_cannot_be_moved_now_are_moved_later() {
    let Some(bd) = bundled_bd() else { return };
    let w = World::new(Some(bd)).await;
    w.ok("kb_add_system", json!({"name": "Shop", "prefix": "shop", "why": HOW})).await;
    let (a, b) = (w.added("192.0.2.1", None).await, w.added("192.0.2.2", None).await);
    let short = |id: &str| w.systems.host(id).unwrap().short_id();
    let (kept, gone) = (short(&a), short(&b));
    w.ok("bd", json!({"system": "general", "host": gone, "args": ["create", "--title=Of the second record"]})).await;
    let general = w.beads.as_ref().unwrap().databases().into_iter().next().unwrap();
    let store = general.dir().join(".beads");
    let away = w.data.path().join("away");
    std::fs::rename(&store, &away).unwrap();
    std::fs::create_dir(&store).unwrap();
    std::fs::copy(away.join("metadata.json"), store.join("metadata.json")).ok();
    let v = w.ok("kb_merge_hosts", json!({"keep": a, "absorb": b, "how": HOW})).await;
    assert!(v["message"].as_str().unwrap().contains("Not every issue"), "{v}");
    assert_eq!(w.systems.merges_with_issues_pending().len(), 1);
    std::fs::remove_dir_all(&store).unwrap();
    std::fs::rename(&away, &store).unwrap();
    // Meanwhile the old label is read as the kept host's.
    let seen = w.ok("kb_system", json!({"host": a})).await;
    assert_eq!((&seen["open_issues"]["open"], &seen["open_issues"]["first"][0]["hosts"][0]["host"]), (&json!(1), &json!(kept)), "{seen}");
    let r = move_issues(&w.systems, w.beads.as_ref());
    assert!(r.done && r.moved == 1, "{r:?}");
    assert_eq!(w.issues()[0].labels, [format!("host:{kept}")]);
    assert_eq!(move_issues(&w.systems, w.beads.as_ref()).moved, 0);
    w.done().await;
}
