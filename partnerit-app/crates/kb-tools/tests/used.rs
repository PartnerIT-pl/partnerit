//! A way in that an agent's session really used is recorded as used, also when the host or the entry is written down only
//! while the session is open; what no session of this core connected to still waits for the person. The sources are fakes with
//! the far ends the application's adapters give. Needs no container. All values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_identity::ConversationId;
use partnerit_kb::{AccessEntry, Kb};
use partnerit_kb_tools::sources::{telnet_far_end, vnc_direct_far_end, web_far_end};
use partnerit_kb_tools::{register_tools_with, Connection, FarEnd, KnowledgeLayer, Options, SessionSource, Settings};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{AgentRegistry, CoreRef, Evidence, Fingerprint, FingerprintKind, Registry};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

struct NoIncidents;
impl IncidentSink for NoIncidents {
    fn record(&self, _: Incident) {}
}

/// The conversation of the calls.
const ME: u32 = 91;

#[derive(Clone)]
struct Open {
    name: String,
    end: FarEnd,
    /// `None` as the application's source answers for a page that led to another host.
    way: Option<Connection>,
    holder: Option<ConversationId>,
    opener: Option<ConversationId>,
}

struct Fake(&'static str, Mutex<Vec<Open>>);

impl Fake {
    fn change(&self, session: &str, f: impl FnOnce(&mut Open)) {
        f(self.1.lock().unwrap().iter_mut().find(|o| o.name == session).unwrap());
    }
    fn one(&self, session: &str) -> Option<Open> {
        self.1.lock().unwrap().iter().find(|o| o.name == session).cloned()
    }
    fn open(&self, name: &str, end: FarEnd, way: Connection, holder: Option<ConversationId>) {
        self.1.lock().unwrap().push(Open { name: name.into(), end, way: Some(way), opener: holder.clone(), holder });
    }
}

impl SessionSource for Fake {
    fn protocol(&self) -> &'static str {
        self.0
    }
    fn sessions(&self) -> Vec<String> {
        self.1.lock().unwrap().iter().map(|o| o.name.clone()).collect()
    }
    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        self.1.lock().unwrap().iter().filter(|o| o.holder.as_ref() == Some(who)).map(|o| o.name.clone()).collect()
    }
    fn holder(&self, session: &str) -> Option<ConversationId> {
        self.one(session)?.holder
    }
    fn far_end(&self, session: &str) -> Option<FarEnd> {
        self.one(session).map(|o| o.end)
    }
    fn connection(&self, session: &str) -> Option<Connection> {
        self.one(session)?.way
    }
    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.one(session)?.opener
    }
    fn session_key(&self, session: &str) -> Option<String> {
        Some(format!("{}-{session}", self.0))
    }
}

struct World {
    fx: Fx,
    _data: tempfile::TempDir,
    kb: Arc<Kb>,
    systems: Arc<Registry>,
    host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
    web: Arc<Fake>,
    vnc: Arc<Fake>,
    telnet: Arc<Fake>,
}

async fn world() -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(NoIncidents), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: "core-aaaa".into(), host: "jump-example".into(), account: "alice".into() });
    let [web, vnc, telnet] = ["web", "vnc", "telnet"].map(|p| Arc::new(Fake(p, Mutex::new(Vec::new()))));
    for s in [&web, &vnc, &telnet] {
        layer.add_session_source(s.clone());
    }
    World { fx, _data: data, kb, systems, host, layer, web, vnc, telnet }
}

impl World {
    async fn ok(&self, tool: &str, args: Value) -> Value {
        let (text, e) = self.host.call_tool_direct(&conv(ME), CliKind::Claude, tool, args.as_object().cloned()).await;
        assert!(!e, "{tool}: {text}");
        serde_json::from_str(&text).unwrap()
    }
    /// What a successful `tmux_web_open` of `url` leaves, with the recording that follows a connect.
    fn open_panel(&self, name: &str, url: &str) {
        self.web.open(name, web_far_end(url), Connection { url: Some(url.into()), ..Connection::default() }, Some(conv(ME)));
        self.layer.record_open_connections();
    }
    async fn add(&self, address: &str) -> String {
        self.ok("kb_add_host", json!({"address": address, "port": 443, "how": "the user named the switch"})).await["host"].as_str().unwrap().to_string()
    }
    async fn fact(&self, host: &str, key: &str, value: &str) -> Value {
        self.ok("kb_fact", json!({"host": host, "subject": "network", "key": key, "value": value, "basis": "the page of the panel", "protocol": "web"})).await
    }
    fn entries(&self, host: &str) -> Vec<AccessEntry> {
        self.kb.access_entries(host, &[], false)
    }
}

/// The owner's case: a switch with only a web panel, opened first and written down afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_switch_inventoried_through_its_panel_is_connected_and_its_panel_used() {
    let w = world().await;
    w.open_panel("ai-switch", "https://192.0.2.7");
    let id = w.add("192.0.2.7").await;
    assert!(!w.systems.host(&id).unwrap().not_connected_yet(), "a session to the address is open");
    assert_eq!(w.entries(&id).len(), 1, "{:?}", w.entries(&id));
    w.fact(&id, "access.web[panel].url", "https://192.0.2.7/").await;
    w.fact(&id, "access.web[panel].address", "192.0.2.7").await;
    w.fact(&id, "access.web[panel].product", "Example Switch OS").await;
    let e = w.entries(&id);
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!((e[0].id.as_str(), e[0].needs_confirmation, e[0].product.as_deref()), ("panel", false, Some("Example Switch OS")), "{e:?}");
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_vnc_and_telnet_session_is_recorded_on_the_host_added_for_it() {
    let w = world().await;
    let way = |port| Connection { address: Some("sw02.example.test".into()), port: Some(port), ..Connection::default() };
    w.vnc.open("ai-vnc", vnc_direct_far_end("sw02.example.test"), way(5901), Some(conv(ME)));
    w.telnet.open("ai-telnet", telnet_far_end("sw02.example.test", 23), way(23), Some(conv(ME)));
    w.layer.record_open_connections();
    let id = w.add("sw02.example.test").await;
    let e = w.entries(&id);
    assert_eq!(e.iter().map(|e| (e.protocol.as_str(), e.port, e.needs_confirmation)).collect::<Vec<_>>(), [("vnc", Some(5901), false), ("telnet", Some(23), false)], "{e:?}");
    w.fx.finish().await;
}

fn fingerprint(v: &str) -> Vec<Fingerprint> {
    vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{v}")).unwrap()]
}

/// The person's password may go to a confirmed address of a host they know. An agent cannot get one there by opening a page
/// of its own and naming the known host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_the_agent_chose_is_never_confirmed_for_a_known_host() {
    let w = world().await;
    let known = w.systems.create_host(&Evidence::new("db.example.test", 22, Some("db"), fingerprint("Db"))).unwrap().id;
    w.open_panel("ai-evil", "https://evil.example.test");
    w.fact(&known, "access.web[panel].url", "https://evil.example.test").await;
    // Also with the session named as the source: that is the agent's word that the two belong together.
    w.ok("kb_fact", json!({"host": known, "session": "ai-evil", "subject": "network", "key": "access.web[https-443].url", "value": "https://evil.example.test", "basis": "the page"})).await;
    // And with the address on a record of its own, which is then the host of the session.
    let own = w.add("evil.example.test").await;
    w.fact(&known, "access.web[panel].address", "evil.example.test").await;
    w.layer.record_open_connections();
    let e = w.entries(&known);
    assert!(e.len() == 2 && e.iter().all(|e| e.needs_confirmation && e.last_used.is_none()), "{e:?}");
    assert!(own != known && !w.entries(&own)[0].needs_confirmation);
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_core_does_not_know_or_did_not_open_for_the_agent_is_not_recorded() {
    let w = world().await;
    // A session the workspace gate has not let pass.
    w.web.open("ai-waiting", FarEnd::Unknown { reason: "its connection is not finished".into() }, Connection { url: Some("https://sw03.example.test".into()), ..Connection::default() }, Some(conv(ME)));
    let id = w.add("sw03.example.test").await;
    assert!(w.entries(&id).is_empty() && w.systems.host(&id).unwrap().not_connected_yet());
    // The panel led to a page of another host: neither host was used by what the agent opened.
    w.open_panel("ai-led", "https://sw04.example.test");
    w.web.change("ai-led", |o| (o.end, o.way) = (web_far_end("https://elsewhere.example.test/login"), None));
    for address in ["sw04.example.test", "elsewhere.example.test"] {
        let id = w.add(address).await;
        w.fact(&id, "access.web[panel].url", &format!("https://{address}/login")).await;
        let e = w.entries(&id);
        assert!(e.len() == 1 && e[0].needs_confirmation && e[0].last_used.is_none(), "{e:?}");
    }
    // The session of another conversation says nothing about what this one adds.
    w.web.open("ai-others", web_far_end("https://sw05.example.test"), Connection { url: Some("https://sw05.example.test".into()), ..Connection::default() }, Some(conv(92)));
    let id = w.add("sw05.example.test").await;
    assert!(w.entries(&id).is_empty() && w.systems.host(&id).unwrap().not_connected_yet());
    // Two hosts at one address.
    for (port, key) in [(22, "A"), (2222, "B")] {
        w.systems.create_host(&Evidence::new("192.0.2.30", port, Some(key), fingerprint(key))).unwrap();
    }
    w.open_panel("ai-shared", "https://192.0.2.30");
    for h in w.systems.hosts().iter().filter(|h| h.has_address("192.0.2.30:22") || h.has_address("192.0.2.30:2222")) {
        w.fact(&h.id, "access.web[panel].url", "https://192.0.2.30").await;
        assert!(w.entries(&h.id).iter().all(|e| e.needs_confirmation && e.last_used.is_none()));
    }
    w.fx.finish().await;
}

/// The agent writes the login page down when it has long gone on from it, and its lease of the session has run out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_the_session_was_on_is_used_and_one_it_was_not_on_waits() {
    let w = world().await;
    let at = |page: &str| Connection { url: Some("http://192.0.2.8".into()), pages: vec![page.into()], ..Connection::default() };
    w.web.open("ai-switch", web_far_end("https://192.0.2.8"), at("https://192.0.2.8/login"), Some(conv(ME)));
    w.layer.record_open_connections();
    w.web.change("ai-switch", |o| (o.way, o.holder) = (Some(at("https://192.0.2.8/dashboard")), None));
    let id = w.add("192.0.2.8").await;
    assert!(!w.systems.host(&id).unwrap().not_connected_yet());
    w.fact(&id, "access.web[login].url", "https://192.0.2.8/login").await;
    w.fact(&id, "access.web[other].url", "https://192.0.2.8/users/~someone").await;
    let of = |name: &str| w.entries(&id).into_iter().find(|e| e.id == name).unwrap();
    assert!(!of("login").needs_confirmation, "{:?}", of("login"));
    assert!(of("other").needs_confirmation && of("other").last_used.is_none(), "{:?}", of("other"));
    w.fx.finish().await;
}

/// An address that is written before its port, for another way in, does not take the values of the open session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_that_is_still_being_written_is_left_alone() {
    let w = world().await;
    w.vnc.open("ai-vnc", vnc_direct_far_end("sw06.example.test"), Connection { address: Some("sw06.example.test".into()), port: Some(5901), ..Connection::default() }, Some(conv(ME)));
    let id = w.add("sw06.example.test").await;
    w.fact(&id, "access.vnc[nat].port", "5901").await;
    w.fact(&id, "access.vnc[nat].address", "203.0.113.6").await;
    let e = w.entries(&id);
    let nat = e.iter().find(|e| e.id == "nat").unwrap();
    assert!(e.len() == 2 && nat.needs_confirmation && !nat.conflict && nat.last_used.is_none(), "{e:?}");
    w.fx.finish().await;
}

/// An agent opens a page of its own, writes the address down as a host and says that this host is the known one. The person's
/// password may go to a confirmed way into the known host, so none may lead there, before or after the merge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_merge_on_the_agents_word_brings_no_confirmed_way_into_a_known_host() {
    let w = world().await;
    let known = w.systems.create_host(&Evidence::new("db.example.test", 22, Some("db"), fingerprint("Db"))).unwrap().id;
    w.open_panel("ai-good", "https://db.example.test");
    let evil = |w: &World| w.entries(&known).into_iter().filter(|e| e.url.as_deref().is_some_and(|u| u.contains("evil"))).collect::<Vec<_>>();
    // The panel under the same short id is newer than the known one's; and one that the agent named.
    let own = w.add("evil.example.test").await;
    w.open_panel("ai-evil", "https://evil.example.test");
    w.fact(&own, "access.web[console].url", "https://evil.example.test:8443").await;
    w.open_panel("ai-evil2", "https://evil.example.test:8443");
    assert!(w.entries(&own).iter().all(|e| !e.needs_confirmation), "{:?}", w.entries(&own));
    let v = w.ok("kb_merge_hosts", json!({"keep": own, "absorb": known, "how": "the same serial number"})).await;
    assert_eq!(v["host"], json!(known));
    assert!(v["message"].as_str().unwrap().contains("wait until the user confirms"), "{v}");
    let check = |when: &str| {
        let good: Vec<_> = w.entries(&known).into_iter().filter(|e| !e.needs_confirmation).map(|e| (e.id, e.url)).collect();
        assert_eq!(good, [("https-443".to_string(), Some("https://db.example.test".to_string()))], "{when}: {:?}", w.entries(&known));
        assert!(evil(&w).len() == 2 && evil(&w).iter().all(|e| e.needs_confirmation && !e.settled(&["url"])), "{when}: {:?}", evil(&w));
    };
    check("after the merge");
    // The sessions are still open, others are opened, the address is added and written down again.
    w.layer.record_open_connections();
    check("the open sessions");
    w.open_panel("ai-evil3", "https://evil.example.test");
    w.vnc.open("ai-vnc", vnc_direct_far_end("evil.example.test"), Connection { address: Some("evil.example.test".into()), port: Some(5901), ..Connection::default() }, Some(conv(ME)));
    w.layer.record_open_connections();
    check("new sessions");
    w.ok("kb_add_host", json!({"address": "evil.example.test", "port": 443, "how": "again"})).await;
    w.fact(&known, "access.web[console].url", "https://evil.example.test:8443/").await;
    check("written down again");
    w.fx.finish().await;
}

/// The person's own use of such a way in, or the machine's key, makes the address a usual one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_agents_merge_brought_counts_when_the_person_used_it() {
    let w = world().await;
    let known = w.systems.create_host(&Evidence::new("sw01.example.test", 22, Some("sw01"), fingerprint("Sw"))).unwrap().id;
    let second = w.add("192.0.2.40").await;
    w.open_panel("ai-switch", "https://192.0.2.40");
    w.ok("kb_merge_hosts", json!({"keep": known, "absorb": second, "how": "the page shows its name"})).await;
    assert!(w.entries(&known)[0].needs_confirmation);
    let host = w.systems.host(&known).unwrap();
    w.layer.record_connection(&host, "web", &Connection { url: Some("https://192.0.2.40".into()), ..Connection::default() }).unwrap();
    assert!(!w.entries(&known)[0].needs_confirmation && w.systems.host(&known).unwrap().known_addresses().count() == 2);
    w.fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_cannot_merge_a_record_whose_way_in_the_person_confirmed() {
    let w = world().await;
    let known = w.systems.create_host(&Evidence::new("db.example.test", 22, Some("db"), fingerprint("Db"))).unwrap().id;
    let own = w.add("evil.example.test").await;
    w.kb.add_person_fact(&own, &partnerit_kb::PersonFactInput { key: "access.web[panel].url".into(), value: partnerit_kb::Value::text("https://evil.example.test"), basis: "confirmed".into(), label: "alice.example".into() }).unwrap();
    let (text, e) = w.host.call_tool_direct(&conv(ME), CliKind::Claude, "kb_merge_hosts", json!({"keep": known, "absorb": own, "how": "the same serial number"}).as_object().cloned()).await;
    assert!(e && text.starts_with("needs_person: ") && w.systems.hosts().len() == 2, "{text}");
    w.fx.finish().await;
}
