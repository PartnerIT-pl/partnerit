//! A host in several systems (epic job-1tm, work package 1tm.2).
//!
//! - `kb_note` follows the system rule: a host in several systems needs the system (`system_required`), a system the
//!   host is not in is refused (`not_in_system`), each of its systems stores the note in that placement. Needs only the
//!   bundled core (no container), skipped loudly without it.
//! - The connect's `knowledge` has one digest per system, and the switches of the host and of each of its systems
//!   apply together, against the SSH test container (`tests/sshd`, 127.0.0.1, removed at the end).

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::{Kb, Target as KbTarget};
use partnerit_kb_tools::{register_tools_with, CollectRequest, Options, Settings, SettingsTarget, Status, Switches};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Recorded(Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

fn labelled_sends(fx: &Fx, label: &str) -> usize {
    fx.audit_records("ssh_command_sent").iter().filter(|r| r["data"]["label"] == json!(label) && r["data"]["tool"] == json!("kb_collect")).count()
}

fn status_of(r: &partnerit_kb_tools::CollectReport, id: &str) -> Option<(Status, Option<String>)> {
    r.collectors.iter().find(|c| c.collector == id).map(|c| (c.status, c.reason.clone()))
}

fn evidence() -> partnerit_systems::Evidence {
    let fp = partnerit_systems::Fingerprint::new(partnerit_systems::FingerprintKind::SshHostKey, "ED25519", "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE").unwrap();
    partnerit_systems::Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kb_note_names_the_system_of_a_host_in_several() {
    let script = Script::new();
    let Some(fx) = Fx::new("kb_note_names_the_system_of_a_host_in_several", script, |_| {}).await else { return };
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), systems.clone(), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    drop(layer);

    let h = match systems.observe(&evidence()).unwrap() {
        partnerit_systems::Observation::New { host } => host,
        o => panic!("{o:?}"),
    };
    let (a, b, c) = (
        systems.create_system("System A", "sysa", None, "partnerit-test-user").unwrap(),
        systems.create_system("System B", "sysb", None, "partnerit-test-user").unwrap(),
        systems.create_system("System C", "sysc", None, "partnerit-test-user").unwrap(),
    );
    let call = |args: Value| {
        let host = host.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&conv(61), CliKind::Claude, "kb_note", args.as_object().cloned()).await;
            (serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)), is_error)
        }
    };
    let note = |host: &str, text: &str| json!({"host": host, "kind": "observation", "text": text, "basis": "seen in a test"});
    let with_system = |mut v: Value, s: &str| {
        v["system"] = json!(s);
        v
    };
    let host_target = KbTarget::host(&h.id).unwrap();

    // No system: an unplaced note.
    let (res, err) = call(note(&h.id, "Unplaced note about the machine.")).await;
    assert!(!err, "{res}");
    assert_eq!(kb.notes_in(&host_target, None).len(), 1);

    // The first placement: the unplaced note moves into it, and a note without a system goes there.
    systems.assign(&h.id, &a.id).unwrap();
    let (res, err) = call(note(&h.short_id(), "Note with the only system.")).await;
    assert!(!err, "{res}");
    assert_eq!(kb.notes_in(&host_target, None).len(), 0, "the unplaced note moved into the first system");
    assert_eq!(kb.notes_in(&host_target, Some(&a.id)).len(), 2);

    // Two systems: a note without a system is refused and lists them.
    systems.assign(&h.id, &b.id).unwrap();
    let (res, err) = call(note(&h.id, "Which system is this about?")).await;
    assert!(err && res.as_str().is_some_and(|t| t.starts_with("system_required: ")) && res.to_string().contains("sysa") && res.to_string().contains("sysb"), "{res}");
    assert!(!res.to_string().contains("sysc"));
    assert_eq!(kb.notes(&host_target).len(), 2, "nothing stored");

    // A system the host is not in, and one that does not exist.
    let (res, err) = call(with_system(note(&h.id, "About C."), "sysc")).await;
    assert!(err && res.as_str().is_some_and(|t| t.starts_with("not_in_system: ")) && res.to_string().contains("sysa") && res.to_string().contains("sysb"), "{res}");
    let (res, err) = call(with_system(note(&h.id, "About nothing."), "nosuch")).await;
    assert!(err && res.as_str().is_some_and(|t| t.starts_with("unknown_system: ") && t.contains("There is no system")), "{res}");
    assert_eq!(kb.notes(&host_target).len(), 2, "nothing stored");
    assert!(kb.notes(&KbTarget::system(&c.id).unwrap()).is_empty());

    // Each of its systems stores the note in that placement (by prefix and by id).
    let (res, err) = call(with_system(note(&h.id, "Billing runs here at night."), "sysa")).await;
    assert!(!err, "{res}");
    let (res, err) = call(with_system(note(&h.id, "The queue runs here."), &b.id)).await;
    assert!(!err, "{res}");
    let in_a: Vec<String> = kb.notes_in(&host_target, Some(&a.id)).into_iter().map(|n| n.text).collect();
    let in_b: Vec<String> = kb.notes_in(&host_target, Some(&b.id)).into_iter().map(|n| n.text).collect();
    assert!(in_a.contains(&"Billing runs here at night.".to_string()) && !in_a.contains(&"The queue runs here.".to_string()), "{in_a:?}");
    assert_eq!(in_b, vec!["The queue runs here.".to_string()]);
    assert!(kb.notes_in(&host_target, Some(&b.id)).iter().all(|n| n.system_id.as_deref() == Some(b.id.as_str())));

    // The documents: a system's description holds no conclusion about another system.
    let doc = |t: KbTarget| std::fs::read_to_string(kb.document_path(&t).unwrap()).unwrap();
    let (doc_a, doc_b, doc_host) = (doc(KbTarget::system(&a.id).unwrap()), doc(KbTarget::system(&b.id).unwrap()), doc(host_target.clone()));
    assert!(doc_a.contains("Billing runs here at night.") && !doc_a.contains("The queue runs here."), "{doc_a}");
    assert!(doc_b.contains("The queue runs here.") && !doc_b.contains("Billing runs here at night."), "{doc_b}");
    assert!(doc_host.contains("Billing runs here at night.") && doc_host.contains("The queue runs here."), "{doc_host}");

    // A system alone is a system's note; `system` with `session` of nothing connected names the missing session.
    let (res, err) = call(json!({"system": "sysb", "kind": "conclusion", "text": "System B is the queue.", "basis": "the notes above"})).await;
    assert!(!err, "{res}");
    assert_eq!(kb.notes(&KbTarget::system(&b.id).unwrap()).len(), 1);

    // The audit summary shows the arguments of the call, not the text.
    let started: Vec<String> = fx.audit_records("tool_call_started").iter().map(|r| r.to_string()).filter(|s| s.contains("kb_note")).collect();
    assert!(!started.is_empty() && started.iter().all(|s| !s.contains("Billing runs here")), "{started:?}");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_in_several_systems_gets_a_digest_per_system_and_its_own_switches_still_apply() {
    let name = "a_host_in_several_systems_gets_a_digest_per_system";
    let Some(sshd) = Sshd::start(name) else { return };
    let script = Script::new();
    let Some(fx) = Fx::new(name, script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    let data = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(partnerit_systems::Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), &m, systems.clone(), None, fx.audit.clone(), Arc::new(Recorded::default()), settings, Options::default()).unwrap();
    let caller = partnerit_kb_tools::Caller { conversation: conv(71), cli: "claude".into(), call_id: "call-71".into() };

    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let v = m.connect(&caller.conversation, target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    let host_id = k["host"].as_str().unwrap().to_string();
    // No system: the host's own digest and the assignment hint, an empty list of systems.
    assert_eq!(k["systems"], json!([]), "{k}");
    assert!(k["digest"].as_str().unwrap().contains("Nothing is known yet") && k["assignment"].is_string() && k.get("system").is_none(), "{k}");

    // Placed in two systems.
    let a = systems.create_system("System A", "sysa", None, "partnerit-test-user").unwrap();
    let b = systems.create_system("System B", "sysb", None, "partnerit-test-user").unwrap();
    systems.assign(&host_id, &a.id).unwrap();
    systems.assign(&host_id, &b.id).unwrap();

    // The collection: facts to the host, the documents of the host and of both systems, the systems in the report.
    let r = layer.collect(&caller, &CollectRequest::default()).await.unwrap();
    let prefixes: Vec<&str> = r.systems.iter().map(|s| s["prefix"].as_str().unwrap()).collect();
    assert_eq!(prefixes, vec!["sysa", "sysb"], "{r:?}");
    for d in [format!("host:{host_id}"), format!("system:{}", a.id), format!("system:{}", b.id)] {
        assert!(r.documents_written.contains(&d), "{d} in {:?}", r.documents_written);
    }
    assert_eq!(status_of(&r, "linux.packages").map(|s| s.0), Some(Status::Run));
    let packages_runs = labelled_sends(&fx, "linux.packages");
    assert_eq!(packages_runs, 1);
    let (res, is_err) = host.call_tool_direct(&conv(71), CliKind::Claude, "kb_collect", json!({"collectors": ["linux.identity"], "refresh": true}).as_object().cloned()).await;
    let res: Value = serde_json::from_str(&res).unwrap();
    assert!(!is_err, "{res}");
    assert_eq!(res["systems"].as_array().unwrap().len(), 2, "{res}");
    assert!(res["systems"].as_array().unwrap().iter().all(|s| s["digest"].as_str().is_some_and(|d| d.contains(CONTAINER_HOSTNAME))), "one digest per system: {res}");
    assert!(res.get("digest").is_none());

    // The host's own switch still applies after it has systems: the collector does not run, and the report names the host.
    layer.settings().set(&SettingsTarget::Host(host_id.clone()), Switches { disabled: vec!["linux.packages".into()], collection_disabled: false }).unwrap();
    let r = layer.collect(&caller, &CollectRequest { refresh: true, collectors: Some(vec!["linux.identity".into(), "linux.packages".into()]), ..Default::default() }).await.unwrap();
    let (st, why) = status_of(&r, "linux.packages").unwrap();
    assert_eq!(st, Status::Skipped);
    assert!(why.as_deref().unwrap().contains("the host"), "{why:?}");
    assert_eq!(status_of(&r, "linux.identity").map(|s| s.0), Some(Status::Run));
    assert_eq!(labelled_sends(&fx, "linux.packages"), packages_runs, "the switched-off collector did not run");
    assert_eq!(r.disabled_by_user, vec!["linux.packages".to_string()]);

    // A system's switch joins it, and the report names that system.
    layer.settings().set(&SettingsTarget::System(b.id.clone()), Switches { disabled: vec!["linux.identity".into()], collection_disabled: false }).unwrap();
    let r = layer.collect(&caller, &CollectRequest { refresh: true, collectors: Some(vec!["linux.identity".into(), "linux.packages".into()]), ..Default::default() }).await.unwrap();
    assert!(status_of(&r, "linux.identity").unwrap().1.unwrap().contains("system sysb"));
    assert_eq!(r.disabled_by_user, vec!["linux.identity".to_string(), "linux.packages".to_string()]);

    // One system turning the collection off stops it: nothing is typed.
    layer.settings().set(&SettingsTarget::System(a.id.clone()), Switches { disabled: vec![], collection_disabled: true }).unwrap();
    let probes = labelled_sends(&fx, "kb.platform");
    let r = layer.collect(&caller, &CollectRequest::default()).await.unwrap();
    assert_eq!(r.outcome, "disabled");
    assert!(r.message.contains("system sysa"), "{}", r.message);
    assert_eq!(labelled_sends(&fx, "kb.platform"), probes);
    let audit = fx.audit_records("kb_collected");
    assert!(audit.iter().all(|x| x["data"]["systems"].is_array()), "{audit:?}");

    // The connect: one digest and the open issues per system, and who turned the collection off.
    let v = m.connect(&caller.conversation, target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    let entries = k["systems"].as_array().unwrap();
    assert_eq!(entries.iter().map(|e| e["prefix"].as_str().unwrap()).collect::<Vec<_>>(), vec!["sysa", "sysb"], "{k}");
    for e in entries {
        assert!(e["digest"].as_str().unwrap().contains(CONTAINER_HOSTNAME), "{e}");
        assert!(e["open_issues"].is_object(), "{e}");
    }
    assert!(k.get("digest").is_none() && k.get("open_issues").is_none() && k.get("assignment").is_none() && k.get("system").is_none(), "{k}");
    assert!(k["collection"].as_str().unwrap().contains("system sysa") && k.get("instruction").is_none(), "{k}");

    // A fourth system: only the first three carry their digest; the others are listed with a pointer to kb_system.
    let c = systems.create_system("System C", "sysc", None, "partnerit-test-user").unwrap();
    let d = systems.create_system("System D", "sysd", None, "partnerit-test-user").unwrap();
    systems.assign(&host_id, &c.id).unwrap();
    systems.assign(&host_id, &d.id).unwrap();
    let v = m.connect(&caller.conversation, target(), None, false, None).await.unwrap();
    let entries = v["knowledge"]["systems"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 4);
    assert!(entries[..3].iter().all(|e| e["digest"].is_string()) && entries[3]["digest"].is_null() && entries[3]["see"].as_str().unwrap().contains("kb_system"), "{entries:?}");

    // kb_system through the host lists its systems with their issues; the digests are those of the host.
    let (res, is_err) = host.call_tool_direct(&conv(71), CliKind::Claude, "kb_system", json!({"host": host_id}).as_object().cloned()).await;
    let res: Value = serde_json::from_str(&res).unwrap();
    assert!(!is_err && res["systems"].as_array().unwrap().len() == 4 && res["open_issues"].is_null(), "{res}");

    drop(layer);
    fx.finish().await;
}
