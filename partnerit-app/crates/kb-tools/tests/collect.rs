//! The knowledge layer against the SSH test container (`tests/sshd`, bound to 127.0.0.1, named `partnerit-test-sshd-...`,
//! removed at the end), through the pseudo-terminals served in the test's own process, as `crates/ssh/tests` do: the collection describes the
//! container's real system, every command is recorded with its collector id, nothing of the collectors stays in the
//! session, the pause, the lease, the user's switches, the freshness window and the time budget hold, a fake secret
//! planted where a collector reads it is stored as a marker and becomes an incident, and a note with a fake secret is
//! refused. Skipped (loudly) without Docker.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::{Kb, Target as KbTarget};
use partnerit_kb_tools::{register_tools_with, Caller, CollectRequest, KnowledgeLayer, Options, Settings, SettingsTarget, Status, Switches};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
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

/// A visibly fake token, assembled at run time so the repository holds no secret-shaped literal.
fn fake_token() -> String {
    ["gh", "p_", "FaKe0KbCollect9z2XqW", "FaKe0KbCollect7Q"].concat()
}

fn caller(n: u32) -> Caller {
    Caller { conversation: conv(n), cli: "claude".into(), call_id: format!("call-{n}"), scope: Default::default() }
}

fn labelled_sends(fx: &Fx, label: &str) -> usize {
    fx.audit_records("ssh_command_sent").iter().filter(|r| r["data"]["label"] == json!(label) && r["data"]["tool"] == json!("kb_collect")).count()
}

fn status_of(r: &partnerit_kb_tools::CollectReport, id: &str) -> Option<Status> {
    r.collectors.iter().find(|c| c.collector == id).map(|c| c.status)
}

fn all_text(dir: &std::path::Path) -> String {
    let mut s = String::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            s.push_str(&all_text(&p));
        } else if let Ok(t) = std::fs::read_to_string(&p) {
            s.push_str(&t);
        }
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_collection_describes_the_container_through_the_guarded_session() {
    let Some(sshd) = Sshd::start("a_collection_describes_the_container") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let incidents = Arc::new(Recorded::default());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings_path = kb.root().join(partnerit_kb_tools::SETTINGS_FILE);
    let layer = register_tools_with(host.registry(), kb.clone(), &m, partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), Settings::new(&settings_path), Options::default()).unwrap();

    // A fake secret where `linux.identity` reads it (`cat /etc/timezone`).
    let token = fake_token();
    sshd.exec(&format!("printf 'Etc/UTC {token}\\n' > /etc/timezone"));
    let version_id = sshd.exec(". /etc/os-release; echo \"$VERSION_ID\"").trim().to_string();
    assert!(!version_id.is_empty());

    // ---- connect: the host is new, nothing is known, the agent is told to collect.
    let (c1, c2) = (caller(41), caller(42));
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let v = m.connect(&c1.conversation, target(), None, false, None).await.unwrap();
    let name = v["session"].as_str().unwrap().to_string();
    let k = &v["knowledge"];
    assert!(k["instruction"].as_str().unwrap().contains("kb_collect"), "{k}");
    assert!(k["digest"].as_str().unwrap().contains("Nothing is known yet"), "{k}");
    assert!(k["host_label"].as_str().unwrap().contains(CONTAINER_HOSTNAME), "{k}");
    assert!(k["assignment"].is_string() && k["facts_collected"] == json!("never"), "{k}");

    // ---- the user's pause refuses the collection before anything is typed.
    let sent_before = fx.audit_records("ssh_command_sent").len();
    assert!(m.pause(&name, "partnerit-test-user").unwrap());
    let e = layer.collect(&c1, &CollectRequest::default()).await.unwrap_err();
    assert_eq!(e.code, "paused_by_user", "{}", e.message);
    assert_eq!(fx.audit_records("ssh_command_sent").len(), sent_before, "nothing typed while paused");
    assert!(m.resume(&name, "partnerit-test-user").unwrap());

    // ---- another conversation is refused by the lease.
    let e = layer.collect(&c2, &CollectRequest::default()).await.unwrap_err();
    assert_eq!(e.code, "held_by_other_conversation", "{}", e.message);
    assert_eq!(fx.audit_records("ssh_command_sent").len(), sent_before, "nothing typed for the second conversation");

    // ---- the collection.
    let r = layer.collect(&c1, &CollectRequest::default()).await.unwrap();
    eprintln!("{}", serde_json::to_string_pretty(&r).unwrap());
    assert_eq!(r.platform, Some("linux"));
    assert!(!r.root);
    let ran: Vec<&str> = r.collectors.iter().filter(|c| c.status == Status::Run).map(|c| c.collector.as_str()).collect();
    assert!(ran.len() >= 7, "{ran:?}");
    assert!(r.collectors.iter().all(|c| c.status != Status::Failed && c.status != Status::NotRun), "{r:?}");
    assert_eq!(status_of(&r, "linux.lvm"), Some(Status::Skipped), "a privileged collector is skipped without root");
    for c in r.collectors.iter().filter(|c| c.status == Status::Run) {
        assert_eq!(c.complete, Some(true), "{}: {:?}", c.collector, c.reason);
    }
    for id in &ran {
        assert_eq!(labelled_sends(&fx, id), 1, "one audit record of {id}");
    }
    assert_eq!(labelled_sends(&fx, "kb.platform"), 1);
    let results: Vec<Value> = fx.audit_records("ssh_command_result").into_iter().filter(|x| x["data"]["label"] == json!("linux.identity")).collect();
    assert_eq!(results.len(), 1, "the result record carries the label too");
    assert_eq!(fx.audit_records("kb_collected").len(), 1);

    // The document: the container's real system version, with its sources and the date.
    let host_id = r.host.clone();
    let doc_path = kb.document_path(&KbTarget::host(&host_id).unwrap()).unwrap();
    let doc = std::fs::read_to_string(&doc_path).unwrap();
    assert!(doc.contains(&format!("| OS version | {version_id} | S")), "the document names the OS version {version_id}:\n{doc}");
    assert!(doc.contains("cat /etc/os-release"), "the sources hold the exact commands");
    let facts = kb.facts(&host_id);
    assert!(facts.iter().any(|f| f.key == "net.listen[tcp/22].addresses"), "sshd's port: {:?}", facts.iter().map(|f| &f.key).collect::<Vec<_>>());
    assert!(facts.iter().any(|f| f.key == "pkg.count"));
    // Tabs survived the terminal: the package list is parsed.
    assert!(facts.iter().any(|f| f.key == "pkg.version[openssh-server]"), "the package list is parsed");

    // The planted secret: stored as a marker, one incident by rule, absent everywhere.
    let tz = facts.iter().find(|f| f.key == "time.zone").expect("time.zone");
    assert!(tz.value.display().contains("[REDACTED:"), "{:?}", tz.value);
    let inc = incidents.0.lock().unwrap().clone();
    assert_eq!(inc.len(), 1, "{inc:?}");
    assert_eq!(inc[0].rule, "text.secret.github.token");
    assert_eq!(inc[0].location.field.as_deref(), Some("linux.identity:time.zone"));
    assert!(matches!(&inc[0].location.origin, partnerit_secrets::Origin::ToolCall { tool, .. } if tool == "kb_collect"));
    assert!(!all_text(kb.root()).contains(&token), "the token reached the knowledge base");
    assert!(!fx.audit_text().contains(&token), "the token reached the audit log");
    assert!(!serde_json::to_string(&inc).unwrap().contains(&token));
    assert!(!serde_json::to_string(&r).unwrap().contains(&token));

    // Nothing of the collectors is left in the session, and it is at a free prompt.
    let out = m.run(&c1.conversation, None, "echo \"${re-unset}|${t-unset}|${m-unset}\"", None, None).await.unwrap();
    assert_eq!(out["output"].as_str().unwrap().trim(), "unset|unset|unset");
    assert_eq!(m.status(&c1.conversation, None).await.unwrap()["state"], "READY");

    // ---- fresh: nothing runs again without `refresh`.
    let r2 = layer.collect(&c1, &CollectRequest::default()).await.unwrap();
    assert_eq!(r2.outcome, "nothing_to_run", "{r2:?}");
    assert!(r2.collectors.iter().all(|c| matches!(c.status, Status::Fresh | Status::Skipped)));
    for id in &ran {
        assert_eq!(labelled_sends(&fx, id), 1, "{id} ran again although fresh");
    }

    // ---- a collector switched off by the user is skipped, with `refresh`.
    layer.settings().set(&SettingsTarget::Host(host_id.clone()), Switches { disabled: vec!["linux.packages".into()], collection_disabled: false }).unwrap();
    let r3 = layer.collect(&c1, &CollectRequest { refresh: true, collectors: Some(vec!["linux.identity".into(), "linux.packages".into()]), ..Default::default() }).await.unwrap();
    assert_eq!(status_of(&r3, "linux.packages"), Some(Status::Skipped));
    assert_eq!(status_of(&r3, "linux.identity"), Some(Status::Run));
    assert_eq!(r3.disabled_by_user, vec!["linux.packages".to_string()]);
    assert_eq!(labelled_sends(&fx, "linux.packages"), 1, "the switched-off collector did not run");
    // The whole collection switched off: nothing typed.
    layer.settings().set(&SettingsTarget::Host(host_id.clone()), Switches { disabled: vec![], collection_disabled: true }).unwrap();
    let probes = labelled_sends(&fx, "kb.platform");
    let r4 = layer.collect(&c1, &CollectRequest::default()).await.unwrap();
    assert_eq!(r4.outcome, "disabled");
    assert_eq!(labelled_sends(&fx, "kb.platform"), probes);
    layer.settings().set(&SettingsTarget::Host(host_id.clone()), Switches::default()).unwrap();

    // ---- the time budget stops the collection cleanly.
    let other = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let tiny = Options { budget: Duration::from_millis(1), ..Options::default() };
    let small: Arc<KnowledgeLayer> = register_tools_with(other.registry(), kb.clone(), &m, partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), Settings::new(&settings_path), tiny).unwrap();
    let r5 = small.collect(&c1, &CollectRequest { refresh: true, ..Default::default() }).await.unwrap();
    assert!(r5.collectors.iter().any(|c| c.status == Status::NotRun), "{r5:?}");
    assert!(r5.message.contains("time budget"), "{}", r5.message);
    assert_eq!(m.status(&c1.conversation, None).await.unwrap()["state"], "READY");

    // ---- placed in a system: the facts stay with the host, the system's document is written.
    let sys = systems.create_system("Test system", "kbt1", None, "partnerit-test-user").unwrap();
    systems.assign(&host_id, &sys.id).unwrap();
    let r6 = layer.collect(&c1, &CollectRequest { refresh: true, collectors: Some(vec!["linux.identity".into()]), ..Default::default() }).await.unwrap();
    assert!(r6.documents_written.contains(&format!("system:{}", sys.id)), "{r6:?}");
    assert_eq!(kb.hosts(), vec![host_id.clone()]);
    let sysdoc = std::fs::read_to_string(kb.document_path(&KbTarget::system(&sys.id).unwrap()).unwrap()).unwrap();
    assert!(sysdoc.contains(&version_id));

    // ---- the tools through the host: a note with a secret is refused with an incident, a note is found.
    let call = |tool: &'static str, args: Value, n: u32| {
        let host = host.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&conv(n), CliKind::Claude, tool, args.as_object().cloned()).await;
            (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), is_error)
        }
    };
    let before = incidents.0.lock().unwrap().len();
    let (res, err) = call("kb_note", json!({"system": "kbt1", "kind": "observation", "text": format!("the deploy key is {token}"), "basis": "read it"}), 41).await;
    assert!(err, "{res}");
    assert!(res.to_string().contains("secret_refused") || res.to_string().contains("secret"), "{res}");
    assert!(!res.to_string().contains(&token));
    let inc = incidents.0.lock().unwrap().clone();
    assert_eq!(inc.len(), before + 1);
    assert_eq!(inc.last().unwrap().location.field.as_deref(), Some("text"));
    assert!(kb.notes(&KbTarget::system(&sys.id).unwrap()).is_empty(), "nothing stored");
    assert!(!fx.audit_text().contains(&token));

    let (res, err) = call("kb_note", json!({"system": "kbt1", "kind": "observation", "text": "The web cache is warmed by a timer at 04:00.", "basis": "systemctl list-timers showed it"}), 41).await;
    assert!(!err, "{res}");
    assert_eq!(res["author"], json!(format!("claude:{}", conv(41).as_str())));
    let (res, err) = call("kb_search", json!({"query": "web cache timer"}), 42).await;
    assert!(!err && res.to_string().contains("warmed by a timer"), "{res}");
    let (res, err) = call("kb_system", json!({"system": "kbt1"}), 42).await;
    assert!(!err, "{res}");
    assert!(res["document"].as_str().unwrap().contains(&version_id) && res["document"].as_str().unwrap().contains("warmed by a timer"), "{res}");
    assert!(res["facts_collected"].as_str().unwrap().contains("ago"));
    let (res, err) = call("kb_system", json!({"system": "nosuch"}), 42).await;
    assert!(err && res.to_string().contains("kbt1"), "an unknown system lists what exists: {res}");
    // The audit summary names the note's kind and length, never its text.
    let started: Vec<String> = fx.audit_records("tool_call_started").iter().map(|r| r.to_string()).filter(|s| s.contains("kb_note")).collect();
    assert!(!started.is_empty());
    assert!(started.iter().all(|s| !s.contains("warmed by a timer") && !s.contains(&token)), "{started:?}");

    // ---- connect again: the digest, the system, no instruction.
    let v = m.connect(&c1.conversation, target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    assert!(k.get("instruction").is_none(), "{k}");
    assert!(k["systems"][0]["digest"].as_str().unwrap().contains(CONTAINER_HOSTNAME), "{k}");
    assert_eq!(k["systems"][0]["prefix"], "kbt1");
    assert_eq!(k["systems"].as_array().unwrap().len(), 1, "{k}");
    assert!(!v.to_string().contains(&token));

    drop(layer);
    drop(small);
    fx.finish().await;
}

/// The window announces a new host from the layer's callback: the layer records the host while the connect builds its
/// `knowledge` field, so the observer that runs after the connect finds it known and would announce nothing itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_to_an_unknown_host_is_announced_once() {
    let Some(sshd) = Sshd::start("a_connect_to_an_unknown_host_is_announced_once") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings_path = kb.root().join(partnerit_kb_tools::SETTINGS_FILE);
    let layer = register_tools_with(host.registry(), kb, &m, partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Recorded::default()), Settings::new(&settings_path), Options::default()).unwrap();
    let announced: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = announced.clone();
    layer.on_new_host(Arc::new(move |h| sink.lock().unwrap().push(h.id)));

    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&caller(51).conversation, target(), None, false, None).await.unwrap();
    let host_id = v["knowledge"]["host"].as_str().expect("the connect result names the host").to_string();
    assert_eq!(*announced.lock().unwrap(), vec![host_id.clone()], "the first connect announces the new host once");

    // What the window's observer does after the connect: it finds the host known, so it announces nothing.
    let session = v["session"].as_str().unwrap().to_string();
    let evidence = m.host_evidence(&session).expect("evidence of the logged-in session");
    assert!(matches!(systems.observe(&evidence).unwrap(), partnerit_systems::Observation::Known { .. }));

    // A second connect to the same host (a twin session) announces nothing.
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v2 = m.connect(&caller(51).conversation, target(), None, true, None).await.unwrap();
    assert_eq!(v2["knowledge"]["host"].as_str(), Some(host_id.as_str()), "the same host");
    assert_eq!(announced.lock().unwrap().len(), 1, "a known host is not announced again");

    drop(layer);
    fx.finish().await;
}
