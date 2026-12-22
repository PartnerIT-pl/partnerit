//! The registry source: the change list of `partnerit-systems`, mapped to the `registry` stream. All values are fake.

mod common;

use std::sync::Arc;

use common::*;
use partnerit_feed::{Config, Feeder, SecretAction, Sources, Warning};
use partnerit_sync::Stream;
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Registry};

/// A realistic fake ED25519 host-key fingerprint (43 base64 characters).
const FP: &str = "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE";
const FP2: &str = "SHA256:bm90IGEgcmVhbCBrZXkganVzdCBhIHRlc3QgdmFsdWUx";

fn registry_with_history(dir: &std::path::Path) -> Arc<Registry> {
    let r = Arc::new(Registry::open(&dir.join("systems")).unwrap());
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", FP).unwrap();
    let host = match r.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp.clone()])).unwrap() {
        partnerit_systems::Observation::New { host } => host,
        o => panic!("{o:?}"),
    };
    let s = r.create_system("Billing", "bil", &["finance".to_string()], "user-a").unwrap();
    r.assign(&host.id, &s.id).unwrap();
    r.observe(&Evidence::new("10.0.0.5", 22, Some("web01"), vec![fp])).unwrap();
    r.add_fingerprints(&host.id, &[Fingerprint::new(FingerprintKind::SshHostKey, "RSA", FP2).unwrap()]).unwrap();
    r.rename_system(&s.id, "Billing and invoices").unwrap();
    r.unassign(&host.id, &s.id).unwrap();
    r
}

fn feeder_for(dir: &std::path::Path, r: &Arc<Registry>, batch: usize) -> (Feeder, Arc<partnerit_sync::Queue>) {
    let queue = queue_in(&dir.join("queue"));
    let config = Config { registry_batch: batch, ..Config::default() };
    (Feeder::open_with(dir.join("feed"), queue.clone(), Sources { registry: Some(r.clone()), ..Sources::default() }, config).unwrap(), queue)
}

#[test]
fn changes_are_mapped_in_order_and_sent_once() {
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let changes = r.changes_since(0);
    let (feeder, queue) = feeder_for(dir.path(), &r, 3);
    let mut rounds = 0;
    loop {
        let rep = feeder.pump_registry().unwrap();
        assert!(rep.error.is_none() && rep.warnings.is_empty(), "{rep:?}");
        rounds += 1;
        if !rep.more {
            break;
        }
    }
    assert!(rounds >= 2, "the batch limit split the work");
    let sent = items(&queue, Stream::Registry);
    assert_eq!(sent.len(), changes.len());
    let kinds: Vec<&str> = sent.iter().map(|p| p["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["host_created", "system_created", "host_assigned", "host_address_added", "host_fingerprints_added", "system_renamed", "host_unassigned"]
    );
    for (i, p) in sent.iter().enumerate() {
        assert_eq!(p["seq"], (i + 1) as u64, "in the order of the change list");
        assert_eq!(p, &partnerit_feed::registry_item(&changes[i]));
    }
    assert_eq!(sent[0]["machine_name"], "web01");
    assert_eq!(sent[0]["address"], "web01.example.test:22");
    assert_eq!(sent[0]["fingerprints"][0], serde_json::json!({"kind": "ssh-host-key", "algorithm": "ED25519", "value": FP}), "a fingerprint is sent as it is: public, not a secret");
    assert_eq!((sent[1]["name"].as_str(), sent[1]["prefix"].as_str(), &sent[1]["areas"], sent[1]["created_by"].as_str()), (Some("Billing"), Some("bil"), &serde_json::json!(["finance"]), Some("user-a")));
    assert!(sent[2]["host_id"].is_string() && sent[2]["system_id"] == sent[1]["system_id"]);
    assert_server_accepts(&queue, DEVICE);
    assert_eq!(feeder.pump_registry().unwrap().enqueued, 0, "nothing twice");

    // A later change is picked up by the next pump, and only it.
    r.set_machine_name(sent[0]["host_id"].as_str().unwrap(), "web01-new").unwrap();
    assert_eq!(feeder.pump_registry().unwrap().enqueued, 1);
    assert_eq!(items(&queue, Stream::Registry).last().unwrap()["kind"], "host_name_set");
}

#[test]
fn the_deletion_of_a_system_is_sent_as_unassignments_and_one_system_deleted_without_a_name() {
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    feeder.pump_registry().unwrap();
    let host = r.hosts().remove(0);
    let system = r.systems().remove(0);
    r.assign(&host.id, &system.id).unwrap();
    r.delete_system(&system.id, "user-b").unwrap();
    assert_eq!(feeder.pump_registry().unwrap().enqueued, 3);
    let sent = items(&queue, Stream::Registry);
    let tail: Vec<&str> = sent[sent.len() - 3..].iter().map(|p| p["kind"].as_str().unwrap()).collect();
    assert_eq!(tail, ["host_assigned", "host_unassigned", "system_deleted"]);
    let last = sent.last().unwrap();
    assert_eq!((last["system_id"].as_str(), last["deleted_by"].as_str()), (Some(system.id.as_str()), Some("user-b")));
    assert!(last.get("name").is_none() && last.get("prefix").is_none());
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn what_a_person_edits_and_a_deleted_host_are_sent_and_the_server_takes_the_items() {
    use partnerit_systems::{HostEdit, PersonHostAddition, SystemEdit};
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    feeder.pump_registry().unwrap();
    let known = items(&queue, Stream::Registry).len();
    let system = r.systems().remove(0);
    r.edit_system(&system.id, &SystemEdit { prefix: Some("bill".into()), areas: Some(vec![]), ..Default::default() }).unwrap();
    let PersonHostAddition::Created(h) = r.add_host_by_person("db01.example.test", 22, Some("db"), None, Some(&system.id), "user-b", false).unwrap() else { panic!() };
    let edit = HostEdit { name: Some(Some("Orders".into())), machine_name: Some(None), address: Some(("db02.example.test".into(), 22)), systems: None };
    r.edit_host(&h.id, &edit, false).unwrap();
    r.delete_host(&h.id, "user-b").unwrap();
    assert!(feeder.pump_registry().unwrap().warnings.is_empty());
    let sent = items(&queue, Stream::Registry).split_off(known);
    let kinds: Vec<&str> = sent.iter().map(|p| p["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["system_prefix_set", "system_area_set", "host_created", "host_assigned", "host_address_removed", "host_address_added", "host_name_set", "host_given_name_set", "host_unassigned", "host_deleted"]
    );
    assert_eq!((sent[0]["prefix"].as_str(), sent[1]["areas"] == serde_json::json!([]), sent[6]["machine_name"].is_null(), sent[7]["given_name"].as_str()), (Some("bill"), true, true, Some("Orders")));
    assert_eq!((sent[9]["host_id"].as_str(), sent[9]["deleted_by"].as_str()), (Some(h.id.as_str()), Some("user-b")));
    assert_server_accepts(&queue, DEVICE);
}

/// Each `workspace_*` item carries the workspace's identifier in `system_id` too, so that a server from before the
/// workspaces, whose index rule the feeder's check copies, takes the batch.
#[test]
fn workspaces_are_sent_and_an_older_server_takes_the_items() {
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    feeder.pump_registry().unwrap();
    let known = items(&queue, Stream::Registry).len();
    let (system, host) = (r.systems().remove(0).id, r.hosts().remove(0).id);
    let a = r.create_workspace("Client X", None, "user-b").unwrap().id;
    let b = r.create_workspace("Production", Some(&a), "user-b").unwrap().id;
    r.rename_workspace(&b, "Live").unwrap();
    r.move_workspace(&b, None).unwrap();
    r.set_system_workspace(&system, Some(&b)).unwrap();
    r.set_system_workspace(&system, None).unwrap();
    r.set_host_workspace(&host, Some(&a)).unwrap();
    r.delete_workspace(&a, "user-b", None).unwrap();
    let rep = feeder.pump_registry().unwrap();
    assert!(rep.error.is_none() && rep.warnings.is_empty(), "{rep:?}");
    let mut sent = items(&queue, Stream::Registry).split_off(known);
    for p in &mut sent {
        let o = p.as_object_mut().unwrap();
        assert!(o.remove("seq").is_some() && o.remove("at").is_some());
    }
    use serde_json::json;
    assert_eq!(
        sent,
        [
            json!({"kind": "workspace_created", "workspace_id": a, "system_id": a, "name": "Client X", "parent_id": null, "created_by": "user-b"}),
            json!({"kind": "workspace_created", "workspace_id": b, "system_id": b, "name": "Production", "parent_id": a, "created_by": "user-b"}),
            json!({"kind": "workspace_renamed", "workspace_id": b, "system_id": b, "name": "Live"}),
            json!({"kind": "workspace_moved", "workspace_id": b, "system_id": b, "parent_id": null}),
            json!({"kind": "system_workspace_set", "system_id": system, "workspace_id": b}),
            json!({"kind": "system_workspace_set", "system_id": system, "workspace_id": null}),
            json!({"kind": "host_workspace_set", "host_id": host, "workspace_id": a}),
            json!({"kind": "workspace_deleted", "workspace_id": a, "system_id": a, "moved_to": null, "deleted_by": "user-b"}),
        ]
    );
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_connection_of_a_core_is_sent_as_host_reached() {
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    feeder.pump_registry().unwrap();
    let host = r.hosts().remove(0);
    r.record_reach(&host.id, &partnerit_systems::CoreRef { instance: "core-aaaa".into(), host: "ws1".into(), account: "account-fake".into() }).unwrap();
    assert_eq!(feeder.pump_registry().unwrap().enqueued, 1);
    let sent = items(&queue, Stream::Registry);
    let last = sent.last().unwrap();
    assert_eq!(
        (last["kind"].as_str(), last["host_id"].as_str(), last["instance"].as_str(), last["core_host"].as_str(), last["account"].as_str()),
        (Some("host_reached"), Some(host.id.as_str()), Some("core-aaaa"), Some("ws1"), Some("account-fake"))
    );
    assert!(last["at"].is_string(), "the change's time is the connection's");
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_restart_does_not_repeat_changes() {
    let dir = tempfile::tempdir().unwrap();
    let r = registry_with_history(dir.path());
    let total = r.last_change();
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    feeder.set_crash_hook(|_| true);
    assert_eq!(feeder.pump_registry().unwrap().error, Some(partnerit_feed::Error::Injected));
    drop(feeder);
    drop(queue);
    // The cursor file says nothing was sent; the queue holds everything. The restart folds the queue.
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    let rep = feeder.pump_registry().unwrap();
    assert_eq!(rep.enqueued, 0, "{rep:?}");
    assert!(rep.warnings.iter().any(|w| matches!(w, Warning::Recovered { stream: "registry", items } if *items == total)), "{rep:?}");
    assert_eq!(count(&queue, Stream::Registry), total);
    drop(feeder);
    drop(queue);
    // A cursor file of a build without this source (no "registry" field) is read as a fresh start of it.
    let path = dir.path().join("feed").join("feed-cursor.json");
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("registry");
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let (feeder, queue) = feeder_for(dir.path(), &r, 1000);
    assert_eq!(feeder.pump_registry().unwrap().enqueued, 0, "the fold of the queue covers it");
    assert_eq!(count(&queue, Stream::Registry), total);
}

#[test]
fn a_secret_in_a_name_is_sent_as_its_marker() {
    let dir = tempfile::tempdir().unwrap();
    let token = fake_token();
    // Since job-256 `create_system` refuses a secret in a name, so a registry written before that (or edited by hand)
    // is the only way one gets in: create the system with a plain name, then put the token into the stored file.
    let systems = dir.path().join("systems");
    Registry::open(&systems).unwrap().create_system("web placeholder", "web", &[], "user-a").unwrap();
    let file = systems.join(partnerit_systems::FILE_NAME);
    let stored = std::fs::read_to_string(&file).unwrap();
    assert!(stored.contains("web placeholder"));
    std::fs::write(&file, stored.replace("web placeholder", &format!("web {token}"))).unwrap();
    let r = Arc::new(Registry::open(&systems).unwrap());
    let (feeder, queue) = feeder_for(dir.path(), &r, 100);
    let rep = feeder.pump_registry().unwrap();
    assert_eq!(rep.enqueued, 1);
    assert!(rep.warnings.iter().any(|w| matches!(w, Warning::Secret { stream: "registry", action: SecretAction::Redacted, .. })), "{rep:?}");
    let sent = items(&queue, Stream::Registry);
    let text = sent[0].to_string();
    assert!(!text.contains(&token) && sent[0]["name"].as_str().unwrap().contains("[REDACTED:"), "{text}");
    assert_eq!(sent[0]["prefix"], "web");
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn the_index_rule_of_the_registry_stream() {
    use serde_json::json;
    assert!(partnerit_feed::check_index(Stream::Registry, &json!({"kind": "host_created", "host_id": "h"})).is_ok());
    assert!(partnerit_feed::check_index(Stream::Registry, &json!({"kind": "system_created", "system_id": "s"})).is_ok());
    assert!(partnerit_feed::check_index(Stream::Registry, &json!({"host_id": "h"})).is_err());
    assert!(partnerit_feed::check_index(Stream::Registry, &json!({"kind": "x"})).is_err());
}

/// A host an agent added without a connection (job-68v7) is sent without fingerprints; its first connection sends them for
/// the same host. Which agent added it and why stays on the core: the stream has no field for it.
#[test]
fn an_added_host_is_sent_without_fingerprints_and_gets_them_at_its_first_connection() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(Registry::open(&dir.path().join("systems")).unwrap());
    let agent = "claude:conv-example";
    let partnerit_systems::SystemAddition::Created(s) = r.create_system_by_agent("Shop", "shop", &[], agent, "A reason that stays here.", false).unwrap() else { panic!() };
    let partnerit_systems::HostAddition::Created(h) = r.add_host_by_agent("web01.example.test", 22, None, agent, "A reason that stays here.", false).unwrap() else { panic!() };
    r.assign(&h.id, &s.id).unwrap();
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", FP).unwrap();
    r.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap();
    let (feeder, queue) = feeder_for(dir.path(), &r, 50);
    let rep = feeder.pump_registry().unwrap();
    assert!(rep.error.is_none() && rep.warnings.is_empty(), "{rep:?}");
    let sent = items(&queue, Stream::Registry);
    let kinds: Vec<&str> = sent.iter().map(|p| p["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["system_created", "host_created", "host_assigned", "host_fingerprints_added", "host_name_set"], "{sent:?}");
    assert_eq!(sent[1]["fingerprints"], serde_json::json!([]), "{}", sent[1]);
    assert_eq!((&sent[3]["host_id"], sent[3]["fingerprints"].as_array().unwrap().len()), (&serde_json::json!(h.id), 1), "{}", sent[3]);
    assert!(!serde_json::to_string(&sent).unwrap().contains("A reason that stays here."));
}
