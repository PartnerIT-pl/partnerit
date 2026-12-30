//! Knowledge from every protocol (job-4lj.73): the `kb_*` tools find the host of an RDP, VNC or web session through the
//! attached sources with the SSH rules (the person decides what is ambiguous), `kb_fact` records an agent's fact with its
//! source, and `kb_collect` runs the Windows collectors through an RDP session's PowerShell channel. The sources here are
//! fakes with the far ends the application's adapters give; the channel answers with the Windows fixtures of
//! `partnerit-kb`. Needs no container. All values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_identity::ConversationId;
use partnerit_kb::Kb;
use partnerit_kb_tools::sources::{rdp_far_end, vnc_direct_far_end, vnc_far_end, web_far_end, BoxFuture};
use partnerit_kb_tools::{register_tools_with, CollectRequest, Connection, FarEnd, Options, PsOutput, SessionSource, Settings, SourceFail, Status};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_tool_common::workspace::{Address, GateFuture, WorkspaceGate};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Recorded(Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

/// One protocol's sessions: name → far end. An RDP fake answers PowerShell with the fixtures and logs the labels.
struct Fake {
    protocol: &'static str,
    sessions: Mutex<Vec<(String, FarEnd)>>,
    admin: bool,
    labels: Mutex<Vec<String>>,
    connection: Mutex<Option<Connection>>,
    /// The sessions in the person's custody and the conversation each was handed to.
    person: Mutex<Vec<(String, Option<ConversationId>)>>,
    /// The host the person chose for a session: session name, host id.
    chosen: Mutex<Vec<(String, String)>>,
}

impl Fake {
    fn new(protocol: &'static str, sessions: Vec<(&str, FarEnd)>) -> Arc<Fake> {
        Arc::new(Fake { protocol, sessions: Mutex::new(sessions.into_iter().map(|(n, f)| (n.to_string(), f)).collect()), admin: false, labels: Mutex::new(Vec::new()), connection: Mutex::new(None), person: Mutex::new(Vec::new()), chosen: Mutex::new(Vec::new()) })
    }
}

fn fixture(collector: &str) -> Option<String> {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../kb/tests/fixtures/windows").join(format!("{collector}.out"))).ok()
}

impl SessionSource for Fake {
    fn protocol(&self) -> &'static str {
        self.protocol
    }
    fn sessions(&self) -> Vec<String> {
        self.sessions.lock().unwrap().iter().map(|(n, _)| n.clone()).collect()
    }
    fn held_by(&self, _who: &ConversationId) -> Vec<String> {
        Vec::new()
    }
    fn person_custody(&self, session: &str) -> Option<Option<ConversationId>> {
        self.person.lock().unwrap().iter().find(|(n, _)| n == session).map(|(_, d)| d.clone())
    }
    fn far_end(&self, session: &str) -> Option<FarEnd> {
        self.sessions.lock().unwrap().iter().find(|(n, _)| n == session).map(|(_, f)| f.clone())
    }
    fn chosen_host(&self, session: &str) -> Option<String> {
        self.chosen.lock().unwrap().iter().find(|(n, _)| n == session).map(|(_, h)| h.clone())
    }
    fn session_key(&self, session: &str) -> Option<String> {
        Some(format!("{}-{session}", self.protocol))
    }
    fn connection(&self, _session: &str) -> Option<Connection> {
        self.connection.lock().unwrap().clone()
    }
    fn runs_powershell(&self) -> bool {
        self.protocol == "rdp"
    }
    fn run_powershell<'a>(&'a self, _who: &'a ConversationId, _session: &'a str, command: &'a str, _timeout: Duration, tool: &'static str, label: &'a str) -> BoxFuture<'a, Result<PsOutput, SourceFail>> {
        Box::pin(async move {
            assert_eq!(tool, "kb_collect");
            self.labels.lock().unwrap().push(label.to_string());
            if label == "kb.admin" {
                assert_eq!(command, partnerit_kb::WINDOWS_ADMIN_PROBE);
                return Ok(PsOutput { output: if self.admin { "True\r\n" } else { "False\r\n" }.into(), exit_code: Some(0) });
            }
            assert_eq!(Some(command), partnerit_kb::collector(label).map(|c| c.command.as_str()), "the collector's own command is sent");
            match fixture(label) {
                Some(out) => Ok(PsOutput { output: out, exit_code: Some(0) }),
                None => Err(SourceFail { kind: "timeout".into(), message: "no answer in the test".into() }),
            }
        })
    }
}

fn ssh_fp(v: &str) -> partnerit_systems::Fingerprint {
    partnerit_systems::Fingerprint::new(partnerit_systems::FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{v}")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_of_every_protocol_name_their_host_and_agents_record_facts() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();

    // Two hosts the registry knows from SSH: a panel host, and the host of a VNC tunnel.
    let panel = systems.create_host(&partnerit_systems::Evidence::new("panel.example.test", 22, Some("panel"), vec![ssh_fp("cGFuZWxmYWtla2V5")])).unwrap();
    let tunnel_host = systems.create_host(&partnerit_systems::Evidence::new("vnc-host.example.test", 22, Some("vnc-host"), vec![ssh_fp("dm5jZmFrZWtleQ")])).unwrap();
    let shop = systems.create_system("Example shop", "shop", &[], "partnerit-test-user").unwrap();
    systems.assign(&panel.id, &shop.id).unwrap();

    let cert = "ab".repeat(32);
    let rdp = Fake::new("rdp", vec![("ai-win-example", rdp_far_end("win-example.example.test", 3389, Some("WIN-EXAMPLE"), &cert))]);
    let tunnel_fps = vec!["SHA256:dm5jZmFrZWtleQ (ED25519)".to_string()];
    let vnc = Fake::new(
        "vnc",
        vec![
            ("ai-vnc-tunnel", vnc_far_end(Some(("admin@vnc-host.example.test:22", "localhost:5901", &tunnel_fps)))),
            ("ai-vnc-local", vnc_far_end(None)),
        ],
    );
    let web = Fake::new("web", vec![("ai-panel", web_far_end("https://panel.example.test/dashboard")), ("ai-unknown-site", web_far_end("https://nowhere.example.test"))]);
    layer.add_session_source(rdp.clone());
    layer.add_session_source(vnc.clone());
    layer.add_session_source(web.clone());

    let call = |tool: &'static str, args: Value| {
        let host = host.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&conv(73), CliKind::Claude, tool, args.as_object().cloned()).await;
            (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), is_error)
        }
    };
    let code = |v: &Value| v.as_str().and_then(|t| t.split_once(':')).map(|(c, _)| c.to_string()).unwrap_or_default();

    // RDP: the certificate and the computer name record a new host, as an SSH connect does.
    let (res, err) = call("kb_fact", json!({"session": "ai-win-example", "subject": "service", "name": "W3SVC", "value": "IIS serves the intranet site", "basis": "Get-Service W3SVC printed Running"})).await;
    assert!(!err, "{res}");
    assert_eq!((res["protocol"].as_str(), res["key"].as_str(), res["stored"].as_bool()), (Some("rdp"), Some("service[W3SVC]"), Some(true)), "{res}");
    let win = systems.hosts().into_iter().find(|h| h.fingerprints.iter().any(|f| f.kind == partnerit_systems::FingerprintKind::RdpCertificate)).expect("the RDP host is recorded");
    assert_eq!(win.machine_name.as_deref(), Some("WIN-EXAMPLE"));
    assert_eq!(res["host"].as_str(), Some(win.id.as_str()));
    let facts = kb.agent_facts(&win.id, &[]);
    assert_eq!(facts.len(), 1);
    assert_eq!((facts[0].session.as_deref(), facts[0].protocol.as_str(), facts[0].author.as_str()), (Some("ai-win-example"), "rdp", format!("claude:{}", conv(73).as_str()).as_str()));
    let added = fx.audit_records("kb_fact_added");
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["data"]["key"], json!("service[W3SVC]"));
    assert_eq!(added[0]["data"]["protocol"], json!("rdp"));
    assert!(!added[0].to_string().contains("intranet site"), "the value is recorded by its length only");

    // Web: the origin's host is the panel host the registry reached at that name; its system shows the fact.
    let (res, err) = call("kb_fact", json!({"session": "ai-panel", "subject": "role", "value": "monitoring for the shop", "basis": "the dashboard title"})).await;
    assert!(!err, "{res}");
    assert_eq!(res["host"].as_str(), Some(panel.id.as_str()));
    let doc = std::fs::read_to_string(kb.document_path(&partnerit_kb::Target::system(&shop.id).unwrap()).unwrap()).unwrap();
    assert!(doc.contains("monitoring for the shop") && doc.contains("web session ai-panel"), "{doc}");
    // kb_system with the web session describes the panel host.
    let (res, err) = call("kb_system", json!({"session": "ai-panel"})).await;
    assert!(!err, "{res}");
    assert_eq!(res["session"]["protocol"], json!("web"));
    assert!(res["document"].as_str().unwrap().contains("monitoring for the shop"));
    // An origin no host was reached at is not identified; naming the host records the fact with the session as its source.
    let (res, err) = call("kb_fact", json!({"session": "ai-unknown-site", "subject": "dependency", "value": "x", "basis": "y"})).await;
    assert!(err && code(&res) == "host_not_identified", "{res}");
    let (res, err) = call("kb_fact", json!({"session": "ai-unknown-site", "host": panel.short_id(), "subject": "dependency", "name": "nowhere.example.test", "value": "sends alerts there", "basis": "the alert settings page"})).await;
    assert!(!err, "{res}");
    assert_eq!((res["host"].as_str(), res["session"].as_str(), res["protocol"].as_str()), (Some(panel.id.as_str()), Some("ai-unknown-site"), Some("web")));
    // Two hosts reached at the same name: the person decides.
    systems.create_host(&partnerit_systems::Evidence::new("panel.example.test", 2222, Some("panel-twin"), vec![ssh_fp("dHdpbmZha2VrZXk")])).unwrap();
    let (res, err) = call("kb_fact", json!({"session": "ai-panel", "subject": "role", "value": "x", "basis": "y"})).await;
    assert!(err && code(&res) == "host_ambiguous" && res.to_string().contains("panel-twin"), "{res}");

    // VNC: through a tunnel to the tunnel host's own display, the tunnel host's key; a direct session is this computer.
    let (res, err) = call("kb_fact", json!({"session": "ai-vnc-tunnel", "subject": "software", "name": "xfce", "value": "desktop of the operators", "basis": "the screenshot"})).await;
    assert!(!err, "{res}");
    assert_eq!(res["host"].as_str(), Some(tunnel_host.id.as_str()));
    let (res, err) = call("kb_system", json!({"session": "ai-vnc-local"})).await;
    assert!(err && code(&res) == "host_not_identified", "{res}");

    // Arguments: a secret, a system the host is not in, a fact without a host.
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let (res, err) = call("kb_fact", json!({"session": "ai-panel", "host": panel.id, "subject": "config", "value": format!("token {token}"), "basis": "y"})).await;
    assert!(err && code(&res) == "secret_refused" && !res.to_string().contains(&token), "{res}");
    assert_eq!(incidents.0.lock().unwrap().len(), 1);
    let other = systems.create_system("Example mail", "mail", &[], "partnerit-test-user").unwrap();
    let (res, err) = call("kb_fact", json!({"host": panel.id, "system": "mail", "protocol": "other", "subject": "role", "value": "x", "basis": "y"})).await;
    assert!(err && code(&res) == "not_in_system", "{res}");
    systems.assign(&panel.id, &other.id).unwrap();
    let (res, err) = call("kb_fact", json!({"host": panel.id, "system": "mail", "protocol": "other", "subject": "role", "value": "relay for alerts", "basis": "the user said so"})).await;
    assert!(!err && res["system"]["prefix"] == json!("mail"), "{res}");
    let (res, err) = call("kb_fact", json!({"host": panel.id, "subject": "role", "value": "x", "basis": "y"})).await;
    assert!(err && code(&res) == "usage", "a fact without a session needs the protocol: {res}");

    // kb_collect over RDP: the admin probe, then the Windows collectors through the channel; the privileged one is
    // skipped for an account without an administrator's rights.
    let caller = partnerit_kb_tools::Caller { conversation: conv(73), cli: "claude".into(), call_id: "call-73".into(), scope: Default::default() };
    let report = layer.collect(&caller, &CollectRequest { session: Some("ai-win-example".into()), ..CollectRequest::default() }).await.unwrap_or_else(|r| panic!("{}: {}", r.code, r.message));
    assert_eq!((report.protocol, report.platform, report.root), ("rdp", Some("windows"), false), "{report:?}");
    let labels = rdp.labels.lock().unwrap().clone();
    assert_eq!(labels.first().map(String::as_str), Some("kb.admin"));
    assert!(labels.iter().any(|l| l == "windows.identity") && !labels.iter().any(|l| l == "windows.features"), "{labels:?}");
    let st = |id: &str| report.collectors.iter().find(|c| c.collector == id).map(|c| c.status);
    assert_eq!(st("windows.identity"), Some(Status::Run));
    assert_eq!(st("windows.features"), Some(Status::Skipped));
    assert!(kb.facts(&win.id).iter().any(|f| f.collector == "windows.identity"), "the facts are recorded");
    let collected = fx.audit_records("kb_collected");
    assert_eq!(collected.last().unwrap()["data"]["protocol"], json!("rdp"));
    assert_eq!(collected.last().unwrap()["session"], json!("rdp-ai-win-example"));
    // VNC and web sessions run no collectors.
    let r = layer.collect(&caller, &CollectRequest { session: Some("ai-vnc-tunnel".into()), ..CollectRequest::default() }).await;
    assert!(matches!(&r, Err(e) if e.code == "unsupported_protocol"), "{:?}", r.err().map(|e| e.code));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_two_protocols_share_needs_the_protocol() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    layer.add_session_source(Fake::new("rdp", vec![("ai-twin", rdp_far_end("twin.example.test", 3389, Some("TWIN"), &"cd".repeat(32)))]));
    layer.add_session_source(Fake::new("vnc", vec![("ai-twin", vnc_far_end(None))]));
    let (text, err) = host.call_tool_direct(&conv(74), CliKind::Claude, "kb_system", json!({"session": "ai-twin"}).as_object().cloned()).await;
    assert!(err && text.starts_with("session_ambiguous: ") && text.contains("rdp") && text.contains("vnc"), "{text}");
    let (text, err) = host.call_tool_direct(&conv(74), CliKind::Claude, "kb_system", json!({"session": "ai-twin", "protocol": "rdp"}).as_object().cloned()).await;
    assert!(!err, "{text}");
    let (text, err) = host.call_tool_direct(&conv(74), CliKind::Claude, "kb_system", json!({"session": "ai-twin", "protocol": "telnet"}).as_object().cloned()).await;
    assert!(err, "an unknown protocol is refused: {text}");
    fx.finish().await;
}

/// Job-w646.16: the far end of a person's RDP or VNC session (certificate, computer name, tunnel host key) is not read
/// for an agent unless the person handed the session to that agent; nothing is recorded in the registry either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_session_is_read_only_after_the_hand_over() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    let rdp = Fake::new("rdp", vec![("user-win-example", rdp_far_end("win-example.example.test", 3389, Some("WIN-EXAMPLE"), &"ab".repeat(32)))]);
    let tunnel_fps = vec!["SHA256:dm5jZmFrZWtleQ (ED25519)".to_string()];
    let vnc = Fake::new("vnc", vec![("user-vnc-tunnel", vnc_far_end(Some(("admin@vnc-host.example.test:22", "localhost:5901", &tunnel_fps))))]);
    rdp.person.lock().unwrap().push(("user-win-example".into(), None));
    vnc.person.lock().unwrap().push(("user-vnc-tunnel".into(), None));
    layer.add_session_source(rdp.clone());
    layer.add_session_source(vnc.clone());
    let call = |who: u32, session: &'static str, protocol: &'static str| {
        let host = host.clone();
        async move { host.call_tool_direct(&conv(who), CliKind::Claude, "kb_system", json!({"session": session, "protocol": protocol}).as_object().cloned()).await }
    };

    // Without the hand-over: refused, nothing read, no host recorded.
    for (session, protocol) in [("user-win-example", "rdp"), ("user-vnc-tunnel", "vnc")] {
        let (text, err) = call(75, session, protocol).await;
        assert!(err && text.starts_with("person_session_open: ") && text.contains("session_request"), "{text}");
        assert!(!text.contains("WIN-EXAMPLE") && !text.contains("win-example.example.test") && !text.contains("vnc-host"), "the refusal names no far end: {text}");
    }
    assert!(systems.hosts().is_empty(), "a refused read records no host");

    // A fact about a named host is refused as well when it names the person's session, also with a protocol (job-n6dy).
    let known = systems.create_host(&partnerit_systems::Evidence::new("db.example.test", 22, Some("db"), vec![])).unwrap();
    let fact = |session: &'static str, protocol: &'static str| {
        let host = host.clone();
        let args = json!({"host": known.id, "subject": "role", "value": "the database", "basis": "the desktop", "session": session, "protocol": protocol});
        async move { host.call_tool_direct(&conv(75), CliKind::Claude, "kb_fact", args.as_object().cloned()).await }
    };
    for (session, protocol) in [("user-win-example", "rdp"), ("user-win-example", "other"), ("user-vnc-tunnel", "vnc")] {
        let (text, err) = fact(session, protocol).await;
        assert!(err && text.starts_with("person_session_open: ") && text.contains("session_request") && text.contains("not stored") && text.contains("without `session`"), "{text}");
    }
    assert!(kb.agent_facts(&known.id, &[]).is_empty() && fx.audit_records("kb_fact_added").is_empty(), "nothing was stored");
    // Also when the protocol is not that session's, or one without sessions here: the session is open, so it did not end.
    for (session, protocol) in [("user-vnc-tunnel", "ssh"), ("user-win-example", "web"), ("user-win-example", "telnet"), ("user-win-example", "vnc")] {
        let (text, err) = fact(session, protocol).await;
        assert!(err && text.starts_with("person_session_open: ") && text.contains("not stored"), "{session} {protocol}: {text}");
    }
    vnc.sessions.lock().unwrap().push(("ai-screen".into(), vnc_far_end(None)));
    let (text, err) = fact("ai-screen", "rdp").await;
    assert!(err && text.starts_with("unknown_session: ") && text.contains("protocol vnc") && text.contains("not stored"), "an open session under another protocol: {text}");
    assert!(kb.agent_facts(&known.id, &[]).is_empty(), "nothing was stored");
    let (text, err) = fact("ai-ended", "rdp").await;
    assert!(!err && text.contains("ai-ended"), "a session that ended still names the source: {text}");
    systems.delete_host(&known.id, "alice.example").unwrap();

    // Handed to conversation 76: it reads, the others (75, 77) are still refused.
    rdp.person.lock().unwrap()[0].1 = Some(conv(76));
    let (text, err) = call(76, "user-win-example", "rdp").await;
    assert!(!err, "the delegate reads its session: {text}");
    assert_eq!(systems.hosts().len(), 1, "the delegate's read identifies the host");
    let (text, err) = call(77, "user-win-example", "rdp").await;
    assert!(err && text.starts_with("person_session_open: ") && text.contains("handed to another"), "{text}");
    // The VNC session was not handed over: still refused for the RDP delegate.
    let (text, err) = call(76, "user-vnc-tunnel", "vnc").await;
    assert!(err && text.starts_with("person_session_open: "), "{text}");
    fx.finish().await;
}

/// A gate for which no session may be used.
struct NoSession;

impl WorkspaceGate for NoSession {
    fn before_connect(&self, _: &ConversationId, _: &[Address], _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }
    fn identified(&self, _: &ConversationId, _: &str, _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }
    fn usable(&self, _: &ConversationId, _: &str, _: &str) -> bool {
        false
    }
    fn records(&self, _: &ConversationId, _: &str, _: &[String]) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

/// An agent of a workspace names an open session that it may not use, with the right protocol: it did not end either (job-n6dy).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_outside_the_workspace_is_not_recorded_as_ended() {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    let ws = systems.create_workspace("Alpha", None, "alice.example").unwrap();
    let shop = systems.create_system("Example shop", "shop", &[], "alice.example").unwrap();
    systems.set_system_workspace(&shop.id, Some(&ws.id)).unwrap();
    let known = systems.create_host(&partnerit_systems::Evidence::new("db.example.test", 22, Some("db"), vec![])).unwrap();
    systems.assign(&known.id, &shop.id).unwrap();
    assert!(layer.set_workspace_gate(Arc::new(NoSession)));
    let launches = host.clone();
    assert!(layer.set_launch_scopes(Arc::new(move |who| launches.launches().scope(who))));
    host.register_launch_in(&conv(78), CliKind::Claude, Some(ws.id.clone())).unwrap();
    let vnc = Fake::new("vnc", vec![("user-screen", vnc_far_end(None)), ("ai-other", vnc_far_end(None))]);
    vnc.person.lock().unwrap().push(("user-screen".into(), None));
    layer.add_session_source(vnc);
    for (session, code) in [("user-screen", "person_session_open: "), ("ai-other", "unknown_session: ")] {
        let args = json!({"host": known.id, "subject": "role", "value": "the database", "basis": "the desktop", "session": session, "protocol": "vnc"});
        let (text, err) = host.call_tool_direct(&conv(78), CliKind::Claude, "kb_fact", args.as_object().cloned()).await;
        assert!(err && text.starts_with(code) && text.contains("not stored"), "{session}: {text}");
        assert!(session != "ai-other" || !text.contains("is open"), "the refusal does not tell of a session outside: {text}");
    }
    assert!(kb.agent_facts(&known.id, &[]).is_empty(), "nothing was stored");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_tell_which_cores_a_host_is_reached_from() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    layer.set_core(partnerit_systems::CoreRef { instance: "core-aaaa".into(), host: "ws1".into(), account: "account-fake".into() });
    let panel = systems.create_host(&partnerit_systems::Evidence::new("panel.example.test", 22, Some("panel"), vec![ssh_fp("cGFuZWxmYWtla2V5")])).unwrap();
    let db = systems.create_host(&partnerit_systems::Evidence::new("db.example.test", 22, Some("db"), vec![ssh_fp("ZGJmYWtla2V5")])).unwrap();
    let other = |instance: &str, host: &str| partnerit_systems::Reach { instance: instance.into(), host: host.into(), account: "account-fake".into(), last_connected: "2026-12-01T10:00:00.000Z".into() };
    systems.merge_reach(&panel.id, &[other("core-bbbb", "jump1")]).unwrap();
    systems.merge_reach(&db.id, &[other("core-bbbb", "jump1"), other("core-cccc", "jump2")]).unwrap();
    layer.add_session_source(Fake::new("web", vec![("ai-panel", web_far_end("https://panel.example.test/dashboard"))]));

    let call = |args: Value| {
        let host = host.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&conv(72), CliKind::Claude, "kb_system", args.as_object().cloned()).await;
            assert!(!is_error, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()
        }
    };
    let names = |v: &Value| v["reachable_from"].as_array().unwrap().iter().map(|e| (e["instance"].as_str().unwrap().to_string(), e["this_core"].as_bool().unwrap())).collect::<Vec<_>>();

    // A host this core never connected to: the other cores are listed, none is this one, and the advice says to name a core.
    let v = call(json!({"host": db.id})).await;
    assert_eq!(names(&v), [("core-bbbb".to_string(), false), ("core-cccc".to_string(), false)]);
    assert_eq!(v["reachable_from"][0]["name"], "account-fake@jump1");
    assert!(v["reachable_from_advice"].as_str().unwrap().contains("tell the person which of the listed cores to use"), "{v}");
    assert!(systems.host(&db.id).unwrap().reachable_from.iter().all(|r| r.instance != "core-aaaa"), "naming a host records no connection");

    // A session of this core that reaches the host records this core, which is then listed first.
    let v = call(json!({"session": "ai-panel"})).await;
    assert_eq!(names(&v), [("core-aaaa".to_string(), true), ("core-bbbb".to_string(), false)]);
    assert!(v["reachable_from_advice"].as_str().unwrap().contains("connect from this core"), "{v}");
    assert_eq!(systems.host(&panel.id).unwrap().reachable_from.len(), 2);

    // A system lists the cores per host; a search lists them for the hosts of its hits.
    let shop = systems.create_system("Example shop", "shop", &[], "partnerit-test-user").unwrap();
    systems.assign(&panel.id, &shop.id).unwrap();
    let v = call(json!({"system": "shop"})).await;
    assert_eq!(v["hosts_total"], 1);
    assert_eq!(v["hosts"][0]["reachable_from"][0]["this_core"], true);
    let (text, err) = host.call_tool_direct(&conv(72), CliKind::Claude, "kb_search", json!({"query": "panel"}).as_object().cloned()).await;
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["hosts_reachable_from"][&panel.id]["reachable_from"][0]["this_core"], true, "{v}");
    fx.finish().await;
}

/// job-4lj.75: a Windows machine reached over SSH and then over RDP is first two records (an SSH host key and an RDP
/// certificate are separate evidence). The Windows collectors read the machine's own SSH host keys through the RDP
/// session, and the registry joins the records: the older one stays with the knowledge of both. Another image of the
/// machine under another name holds the same key and stays a separate host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_reached_over_ssh_and_rdp_becomes_one_host() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    layer.add_session_source(Fake::new("rdp", vec![("ai-win-example", rdp_far_end("win-example.example.test", 3389, Some("WIN-EXAMPLE"), &"ab".repeat(32)))]));
    // The fixture of `windows.ssh_host_keys` carries two keys: the first is the one the SSH connection saw.
    let seen_over_ssh = ssh_fp("Zm9yLXRlc3RzLW9ubHktZmFrZS1maW5nZXJwcmludA");
    let by_ssh = systems.create_host(&partnerit_systems::Evidence::new("win-example.example.test", 22, Some("win-example"), vec![seen_over_ssh.clone()])).unwrap();
    let shop = systems.create_system("Example shop", "shop", &[], "partnerit-test-user").unwrap();
    systems.assign(&by_ssh.id, &shop.id).unwrap();
    let clone = systems.create_host(&partnerit_systems::Evidence::new("clone-example.example.test", 22, Some("clone-example"), vec![seen_over_ssh])).unwrap();
    let note = partnerit_kb::NoteInput { kind: partnerit_kb::NoteKind::Observation, text: "Runs the reports.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] };
    kb.add_note(&partnerit_kb::Target::host(&by_ssh.id).unwrap(), Some(&shop.id), &note).unwrap();

    let caller = partnerit_kb_tools::Caller { conversation: conv(75), cli: "claude".into(), call_id: "call-75".into(), scope: Default::default() };
    let report = layer.collect(&caller, &CollectRequest { session: Some("ai-win-example".into()), ..CollectRequest::default() }).await.unwrap_or_else(|r| panic!("{}: {}", r.code, r.message));
    let said = report.machine.clone().unwrap_or_default();
    assert!(said.contains("were one machine and are joined"), "{said}");
    assert_eq!(report.host, by_ssh.id, "the older record stays");
    let hosts = systems.hosts();
    assert_eq!(hosts.len(), 2, "the joined host and the clone: {hosts:?}");
    let joined = systems.host(&by_ssh.id).unwrap();
    assert!(joined.fingerprints.iter().any(|f| f.kind == partnerit_systems::FingerprintKind::RdpCertificate) && joined.fingerprints.iter().any(|f| f.kind == partnerit_systems::FingerprintKind::SshHostKey));
    assert_eq!(joined.systems, [shop.id.clone()]);
    assert!(systems.host(&clone.id).is_some_and(|c| c.fingerprints.len() == 1), "the clone is untouched");
    // The knowledge of both records is on the joined host.
    assert!(kb.facts(&by_ssh.id).iter().any(|f| f.collector == "windows.identity"), "the facts collected over RDP");
    assert_eq!(kb.notes_in(&partnerit_kb::Target::host(&by_ssh.id).unwrap(), Some(&shop.id)).len(), 1, "the note written over SSH");
    assert_eq!(kb.hosts(), vec![by_ssh.id.clone()], "the RDP record has no knowledge left");
    assert_eq!(fx.audit_records("kb_host_merged").len(), 1);
    // The next session over either channel is the joined host.
    let (text, err) = host.call_tool_direct(&conv(75), CliKind::Claude, "kb_fact", json!({"session": "ai-win-example", "subject": "role", "value": "report server", "basis": "the user said so"}).as_object().cloned()).await;
    assert!(!err, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["host"].as_str(), Some(by_ssh.id.as_str()));
    assert_eq!(systems.hosts().len(), 2);
    fx.finish().await;
}

/// The keys a machine reports are public: a report alone neither joins two records nor gives the machine the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reported_host_key_joins_and_adds_nothing_by_itself() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    layer.add_session_source(Fake::new("rdp", vec![("ai-win-example", rdp_far_end("win-example.example.test", 3389, Some("WIN-EXAMPLE"), &"ab".repeat(32)))]));
    // The fixture of `windows.ssh_host_keys` carries two keys: the first is the one the SSH connection saw.
    let seen_over_ssh = ssh_fp("Zm9yLXRlc3RzLW9ubHktZmFrZS1maW5nZXJwcmludA");
    let caller = partnerit_kb_tools::Caller { conversation: conv(75), cli: "claude".into(), call_id: "call-75".into(), scope: Default::default() };
    let collect = || async { layer.collect(&caller, &CollectRequest { session: Some("ai-win-example".into()), ..CollectRequest::default() }).await.unwrap_or_else(|r| panic!("{}: {}", r.code, r.message)) };
    // Nobody holds the reported keys: they do not become this host's either.
    let report = collect().await;
    assert_eq!(report.machine, None);
    let win = systems.host(&report.host).unwrap();
    assert!(win.fingerprints.iter().all(|f| f.kind == partnerit_systems::FingerprintKind::RdpCertificate), "{win:?}");
    assert!(kb.facts(&win.id).iter().any(|f| f.key == partnerit_kb::SSH_HOST_KEYS_KEY), "the report stays a fact");
    // Another server, reached over SSH somewhere else, has the key, and even the name agrees.
    let evidence = |host: &str| partnerit_systems::Evidence::new(host, 22, Some("win-example"), vec![seen_over_ssh.clone()]);
    let server = systems.create_host(&evidence("server.example.test")).unwrap();
    let report = collect().await;
    let said = report.machine.clone().unwrap_or_default();
    assert!(said.contains("nothing was joined") && said.contains("SSH connection"), "{said}");
    assert_eq!((report.host.as_str(), systems.hosts().len()), (win.id.as_str(), 2));
    assert!(fx.audit_records("kb_host_merged").is_empty());
    // SSH sees the key at the address of the RDP session: one machine, and the next collection joins the records.
    systems.observe(&evidence("win-example.example.test")).unwrap();
    let report = collect().await;
    assert!(report.machine.clone().unwrap_or_default().contains("were one machine and are joined"), "{report:?}");
    assert_eq!(systems.hosts().iter().map(|h| h.id.clone()).collect::<Vec<_>>(), [win.id.clone()]);
    assert!(systems.host(&server.id).is_none());
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_access_entry_is_checked_and_a_login_through_a_source_becomes_an_entry() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    layer.set_core(partnerit_systems::CoreRef { instance: "core-aaaa".into(), host: "jump-example".into(), account: "alice".into() });
    let cert = "ab".repeat(32);
    let rdp = Fake::new("rdp", vec![("ai-win-example", rdp_far_end("win-example.example.test", 33890, Some("WIN-EXAMPLE"), &cert))]);
    *rdp.connection.lock().unwrap() = Some(Connection { address: Some("win-example.example.test".into()), port: Some(33890), account: Some("svc.admin".into()), domain: Some("EXAMPLE".into()), ..Connection::default() });
    layer.add_session_source(rdp.clone());

    // A login through the source records the way in on the host the registry found for it.
    layer.record_open_connections();
    let win = systems.hosts().into_iter().next().expect("the RDP host is recorded");
    let entries = kb.access_entries(&win.id, &[], false);
    assert_eq!(entries.len(), 1, "{entries:?}");
    let e = &entries[0];
    assert_eq!((e.protocol.as_str(), e.id.as_str(), e.port, e.account.as_deref(), e.domain.as_deref()), ("rdp", "33890", Some(33890), Some("svc.admin"), Some("EXAMPLE")));
    assert_eq!(e.reached_from, vec!["alice@jump-example (core-aaaa)".to_string()]);
    let changes = kb.last_change();
    layer.record_open_connections();
    assert_eq!(kb.last_change(), changes, "the same login again writes nothing");

    // An agent records a panel with kb_fact: the key is checked, the URL is reduced, a secret is refused.
    let call = |args: Value| {
        let host = host.clone();
        async move { host.call_tool_direct(&conv(76), CliKind::Claude, "kb_fact", args.as_object().cloned()).await }
    };
    let (text, err) = call(json!({"session": "ai-win-example", "subject": "network", "key": "access.web[cockpit].url", "value": "https://user@win-example.example.test:9090/?q=1", "basis": "the runbook page lists it"})).await;
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["key"].as_str(), Some("access.web[cockpit].url"));
    assert_eq!(v["value"].as_str(), Some("https://win-example.example.test:9090"));
    let (text, err) = call(json!({"session": "ai-win-example", "subject": "network", "key": "access.web[cockpit].colour", "value": "red", "basis": "x"})).await;
    assert!(err && text.contains("access key"), "{text}");
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let (text, err) = call(json!({"session": "ai-win-example", "subject": "network", "key": "access.rdp[33890].account", "value": token, "basis": "x"})).await;
    assert!(err && !text.contains(&token), "{text}");
    let entries = kb.access_entries(&win.id, &[], false);
    assert_eq!(entries.len(), 2);
    let panel = entries.iter().find(|e| e.protocol == "web").unwrap();
    assert!(panel.needs_confirmation, "an agent's entry waits for the person");
    fx.finish().await;
}

/// Job-9joi: the person's direct VNC session to a known host, and the person's web session for a host they chose, record
/// their way in on that host. A direct VNC session was taken for one on the core's own computer, and a panel's origin is
/// no address the registry has seen the host at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_vnc_session_and_a_web_session_for_a_chosen_host_record_their_way_in() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    let db = systems.create_host(&partnerit_systems::Evidence::new("db.example.test", 22, Some("db"), vec![ssh_fp("ZGJmYWtla2V5")])).unwrap();
    let vnc = Fake::new("vnc", vec![("user-vnc-db", vnc_direct_far_end("db.example.test")), ("user-vnc-local", vnc_direct_far_end("127.0.0.1"))]);
    *vnc.connection.lock().unwrap() = Some(Connection { address: Some("db.example.test".into()), port: Some(5901), ..Connection::default() });
    vnc.person.lock().unwrap().extend([("user-vnc-db".to_string(), None), ("user-vnc-local".to_string(), None)]);
    let web = Fake::new("web", vec![("user-web-grafana", web_far_end("https://grafana.example.test"))]);
    *web.connection.lock().unwrap() = Some(Connection { url: Some("https://grafana.example.test:3000/".into()), ..Connection::default() });
    web.person.lock().unwrap().push(("user-web-grafana".into(), None));
    layer.add_session_source(vnc.clone());
    layer.add_session_source(web.clone());
    let of = |protocol: &str| kb.access_entries(&db.id, &[], false).into_iter().filter(|e| e.protocol == protocol).collect::<Vec<_>>();

    // A direct VNC session to the host's address: recorded on it. One on the core's own computer records nothing.
    layer.record_session_connection("vnc", "user-vnc-local");
    assert!(of("vnc").is_empty());
    layer.record_session_connection("vnc", "user-vnc-db");
    let e = of("vnc");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!((e[0].address.as_deref(), e[0].port), (Some("db.example.test"), Some(5901)));

    // The panel's origin alone names no host; the person's choice does.
    layer.record_session_connection("web", "user-web-grafana");
    assert!(of("web").is_empty(), "an origin the registry has not seen names no host");
    web.chosen.lock().unwrap().push(("user-web-grafana".into(), db.id.clone()));
    layer.record_session_connection("web", "user-web-grafana");
    let e = of("web");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].url.as_deref().is_some_and(|u| u.starts_with("https://grafana.example.test")), "{e:?}");
    assert!(!e[0].needs_confirmation, "{e:?}");

    // The same panel through an SSH host an agent chose: its session got in, and the way it took waits for the person.
    let tunnelled = Fake::new("vnc", vec![("ai-vnc-db", vnc_direct_far_end("db.example.test"))]);
    *tunnelled.connection.lock().unwrap() = Some(Connection { address: Some("db.example.test".into()), port: Some(5907), via: Some("admin@jump.example.test:22".into()), ..Connection::default() });
    layer.add_session_source(tunnelled.clone());
    layer.record_session_connection("vnc", "ai-vnc-db");
    let of_tunnel = || of("vnc").into_iter().find(|e| e.port == Some(5907)).expect("the entry of the tunnel");
    assert!(of_tunnel().needs_confirmation, "{:?}", of_tunnel());
    tunnelled.person.lock().unwrap().push(("ai-vnc-db".into(), None));
    layer.record_session_connection("vnc", "ai-vnc-db");
    assert!(!of_tunnel().needs_confirmation, "the person's own session: {:?}", of_tunnel());

    // The person's desktop with a certificate that names only an Entra device: the host they opened it from.
    let rdp = Fake::new("rdp", vec![("user-db", FarEnd::Record { record: db.id.clone(), what: "the host the person opened it from".into() })]);
    *rdp.connection.lock().unwrap() = Some(Connection { address: Some("db.example.test".into()), port: Some(3389), account: Some("tester@example.test".into()), ..Connection::default() });
    rdp.person.lock().unwrap().push(("user-db".into(), None));
    layer.add_session_source(rdp.clone());
    layer.record_session_connection("rdp", "user-db");
    let e = of("rdp");
    assert_eq!((e.len(), e[0].port), (1, Some(3389)), "{e:?}");
    assert!(systems.host(&db.id).unwrap().fingerprints.iter().all(|f| f.kind == partnerit_systems::FingerprintKind::SshHostKey), "a certificate that Windows renews is not kept");
    assert_eq!(systems.hosts().len(), 1, "no host was added");
    fx.finish().await;
}

/// The person has a session open to a record that an agent added, and the agent merges that record into a host the person knows, on
/// its word alone. The next connect of any agent records every open session again: the person's says nothing about the kept host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_session_to_a_record_an_agent_merged_proves_nothing_about_the_kept_host() {
    let script = Script::new();
    let fx = Fx::new(script, |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    let known = systems.create_host(&partnerit_systems::Evidence::new("db.example.test", 22, Some("db"), vec![ssh_fp("ZGJmYWtla2V5")])).unwrap();
    let partnerit_systems::HostAddition::Created(agents) = systems.add_host_by_agent("other.example.test", 22, None, "claude:conv-example", "seen in a list", false).unwrap() else { panic!("a new record") };

    let to = |port: u16| Connection { address: Some("other.example.test".into()), port: Some(port), ..Connection::default() };
    let web = Fake::new("web", vec![("user-web", web_far_end("https://other.example.test"))]);
    let vnc = Fake::new("vnc", vec![("user-vnc", vnc_direct_far_end("other.example.test"))]);
    let telnet = Fake::new("telnet", vec![("user-telnet", FarEnd::Address { host: "other.example.test".into(), what: "its address".into() })]);
    let rdp = Fake::new("rdp", vec![("user-rdp", FarEnd::Record { record: agents.id.clone(), what: "the host the person opened it from".into() })]);
    let ways = [(&web, Connection { url: Some("https://other.example.test/".into()), ..Connection::default() }), (&vnc, to(5901)), (&telnet, to(23)), (&rdp, to(3389))];
    for (source, way) in ways {
        let session = source.sessions()[0].clone();
        *source.connection.lock().unwrap() = Some(way);
        source.person.lock().unwrap().push((session.clone(), None));
        if source.protocol != "rdp" {
            source.chosen.lock().unwrap().push((session, agents.id.clone()));
        }
        layer.add_session_source(source.clone());
    }
    layer.record_open_connections();
    let entries = |id: &str| kb.access_entries(id, &[], false).into_iter().map(|e| (e.protocol, e.needs_confirmation)).collect::<Vec<_>>();
    assert_eq!(entries(&agents.id).len(), 4, "{:?}", entries(&agents.id));
    assert!(entries(&agents.id).iter().all(|(_, waits)| !waits), "the person opened them on the agent's record: {:?}", entries(&agents.id));

    kb.merge_claimed_host(&known.id, &agents.id).unwrap();
    systems.merge_claimed_hosts(&known.id, &agents.id).unwrap();
    let before = (entries(&known.id), kb.last_change());
    assert!(before.0.len() == 4 && before.0.iter().all(|(_, waits)| *waits), "{before:?}");
    layer.record_open_connections();
    let now = systems.host(&known.id).unwrap();
    assert!(!now.known_at("other.example.test:22") && now.newest_address().unwrap().address == "db.example.test:22", "{now:?}");
    assert_eq!((entries(&known.id), kb.last_change()), before, "nothing was recorded");
    assert!(now.reachable_from.is_empty());

    // The person's choice of the kept host itself still counts.
    web.chosen.lock().unwrap()[0].1 = known.id.clone();
    layer.record_open_connections();
    assert!(systems.host(&known.id).unwrap().known_at("other.example.test:22"));
    assert!(entries(&known.id).contains(&("web".into(), false)), "{:?}", entries(&known.id));
    fx.finish().await;
}
