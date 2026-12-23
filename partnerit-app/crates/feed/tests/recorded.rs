//! The items the feeder really writes for clusters and cloud accounts, recorded as JSON for the server's tests
//! (`partnerit-server/tests/clusters-fold.ts` folds this file), so both sides agree on the names of the fields. All values are fake.
//!
//! The test runs a core that has a machine, two clusters (one whose UID was read, one whose UID was not), a cloud account, two
//! systems, scopes, marks, a binding, facts and a note; pumps a feeder with the default configuration (everything is sent); and
//! compares the registry and knowledge-base items with the recorded file. Identifiers and times are replaced by stable ones in the
//! order they first appear, so the file does not change from run to run. After a deliberate change of the wire run
//! `PARTNERIT_RECORD_ITEMS=1 cargo test -p partnerit-feed --test recorded` to write the file again, and commit it with the change.
//!
//! The same test makes sure that what an earlier build held back is sent by the next feeder that opens the cursor file with the
//! default configuration.

mod common;

use std::{collections::HashMap, path::PathBuf, sync::Arc};

use common::*;
use partnerit_feed::{Config, Feeder, Sources};
use partnerit_kb::{AgentFactInput, BindingInput, Kb, NoteInput, NoteKind, Subject, Target};
use partnerit_sync::Stream;
use partnerit_systems::{AccountAddition, AccountEvidence, ClusterAddition, ClusterEvidence, Evidence, Fingerprint, FingerprintKind, Observation, PlacementScope, Provider, Registry};
use serde_json::{json, Value};

const FIXTURE: &str = "../../../partnerit-server/tests/fixtures/cluster-items.json";

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURE)
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36 && s.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

fn is_time(s: &str) -> bool {
    s.len() >= 20 && s.as_bytes()[4] == b'-' && s.as_bytes()[10] == b'T' && s.ends_with('Z')
}

/// The same value with the keys of every object in alphabetical order. `serde_json` keeps an object in alphabetical order, unless
/// a crate of the same build (classify, gate, patterns) turns on its `preserve_order`: then it keeps the order of insertion, and
/// both the numbering of the ids in [`normalise`] and the text of the fixture would depend on which crates are built together
/// with this one (job-81j5).
fn sorted(value: Value) -> Value {
    match value {
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        Value::Object(o) => {
            let mut entries: Vec<_> = o.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        other => other,
    }
}

/// Every time of an item becomes the same stable time that depends on the item's `seq` alone: the real times differ from run to run
/// (they have the resolution of a second), and the order of the changes of a list is the order of their `seq`.
fn retime(value: &mut Value, at: &str) {
    match value {
        Value::String(s) if is_time(s) => *s = at.to_string(),
        Value::Array(a) => a.iter_mut().for_each(|v| retime(v, at)),
        Value::Object(o) => o.values_mut().for_each(|v| retime(v, at)),
        _ => {}
    }
}

/// Replaces every UUID (also behind `host:` and `system:`) by a stable one, in the order they first appear.
fn normalise(value: &mut Value, ids: &mut HashMap<String, String>) {
    match value {
        Value::String(s) => {
            let (prefix, bare) = ["host:", "system:"].iter().find_map(|p| s.strip_prefix(p).map(|r| (*p, r.to_string()))).unwrap_or(("", s.clone()));
            if is_uuid(&bare) && bare != "00000000-0000-0000-0000-000000000000" {
                let n = ids.len() + 1;
                *s = format!("{prefix}{}", ids.entry(bare).or_insert_with(|| format!("f01d0000-0000-4000-8000-{n:012}")));
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| normalise(v, ids)),
        Value::Object(o) => o.values_mut().for_each(|v| normalise(v, ids)),
        _ => {}
    }
}

fn fact(value: &str, key: &str) -> AgentFactInput {
    AgentFactInput { subject: Subject::Service, name: None, key: Some(key.into()), value: value.into(), basis: "looked".into(), protocol: "local".into(), session: None, author: "claude:conv-example".into() }
}

#[test]
fn the_items_of_clusters_and_accounts_are_what_the_server_folds() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(Registry::open(&dir.path().join("systems")).unwrap());
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let queue = queue_in(&dir.path().join("queue"));

    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE").unwrap();
    let Observation::New { host } = registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() else { panic!() };
    let uid = "aaaaaaaa-0000-4000-8000-000000000001";
    let ev = ClusterEvidence::new("https://api.prod-eu.example.test:6443", Some(uid), Some("SHA256:fake-authority-one")).unwrap();
    let ClusterAddition::Created(cluster) = registry.add_cluster(&ev, "prod-eu", Some(Provider::Aws), None).unwrap() else { panic!() };
    // The same cluster at a new address, with another certificate authority: a hint added to the record.
    let again = ClusterEvidence::new("https://api2.prod-eu.example.test:6443", Some(uid), Some("SHA256:fake-authority-two")).unwrap();
    registry.observe_cluster(&again).unwrap();
    // A cluster whose UID could not be read.
    let unread = ClusterEvidence::new("https://api.dev.example.test:6443", None, Some("SHA256:fake-authority-three")).unwrap();
    let ClusterAddition::Created(unconfirmed) = registry.add_cluster(&unread, "dev-cluster", None, None).unwrap() else { panic!() };
    let AccountAddition::Created(account) = registry.add_account(&AccountEvidence::new(Provider::Aws, "aws", "000000000001").unwrap(), "shop-aws", None).unwrap() else { panic!() };

    let shop = registry.create_system("Example shop", "shop", &[], "user-a").unwrap().id;
    let billing = registry.create_system("Example billing", "bil", &[], "user-a").unwrap().id;
    registry.assign(&host.id, &shop).unwrap();
    registry.place(&cluster.id, &shop, &PlacementScope::namespaces(["shop", "shop-jobs"])).unwrap();
    registry.place(&cluster.id, &billing, &PlacementScope::namespaces(["billing"])).unwrap();
    registry.place(&unconfirmed.id, &shop, &PlacementScope::default()).unwrap();
    registry.place(&account.id, &shop, &PlacementScope { regions: vec!["eu-central-1".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() }).unwrap();
    registry.set_production(&cluster.id, None, true).unwrap();
    registry.set_production(&account.id, Some(&shop), true).unwrap();
    // A placement that ended: its scope and its mark end with it.
    registry.place(&account.id, &billing, &PlacementScope { regions: vec!["eu-west-1".into()], ..Default::default() }).unwrap();
    registry.unassign(&account.id, &billing).unwrap();

    // Facts of the cluster, of its namespaces of both systems, a fact of a placement, a context (a binding) and a note.
    for (key, value) in [("k8s.version", "1.37"), ("ns[shop].purpose", "web"), ("ns[billing].purpose", "invoices"), ("ns[mail].purpose", "mail")] {
        kb.add_agent_fact(&cluster.id, None, &fact(value, key)).unwrap();
    }
    kb.add_agent_fact(&cluster.id, Some(&shop), &fact("owned by the shop team", "owner")).unwrap();
    kb.add_agent_fact(&account.id, None, &fact("123456789012", "cloud.account")).unwrap();
    let binding = BindingInput {
        protocol: "k8s".into(), core: "ops@ws (core-aaaa0000)".into(), config: "~/.kube/config".into(), name: "prod-eu-admin".into(), command: "kubectl config view".into(),
        server: Some("https://api.prod-eu.example.test:6443".into()), identity: Some("alice".into()), rights: Some("shop: edit; billing: view; mail: view; cluster: none".into()), state: Some("ok".into()),
        verified_at: Some("2026-12-16T09:00:00Z".into()), ..Default::default()
    };
    kb.record_binding(&cluster.id, &binding, None).unwrap();
    kb.add_note(&Target::host(&cluster.id).unwrap(), Some(&shop), &NoteInput { kind: NoteKind::Observation, text: "Deployed by Argo CD.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();

    // A core that held these items back before this build: the same cursor file, the default configuration now.
    {
        let sources = Sources { kb: Some(kb.clone()), registry: Some(registry.clone()), ..Sources::default() };
        let holding = Feeder::open_with(dir.path().join("feed"), queue.clone(), sources, Config { hold_other_kinds: true, ..Config::default() }).unwrap();
        loop {
            let r = holding.pump_all();
            assert!(r.errors().is_empty(), "{r:?}");
            if !r.more() {
                break;
            }
        }
        let held: Vec<Value> = items(&queue, Stream::Registry);
        assert!(held.iter().all(|p| p["host_id"] != cluster.id.as_str()), "nothing of the cluster is sent while holding");
    }
    let sources = Sources { kb: Some(kb.clone()), registry: Some(registry.clone()), ..Sources::default() };
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), sources).unwrap();
    loop {
        let r = feeder.pump_all();
        assert!(r.errors().is_empty(), "{r:?}");
        if !r.more() {
            break;
        }
    }
    assert_eq!(feeder.pump_all().enqueued(), 0, "nothing twice");
    assert_server_accepts(&queue, DEVICE);

    // The wire, as the server reads it.
    let registry_items = items(&queue, Stream::Registry);
    let kb_items: Vec<Value> = items(&queue, Stream::Kb).into_iter().filter(|p| p["kind"] != "document_regenerated").collect();
    let created = registry_items.iter().find(|p| p["kind"] == "host_created" && p["host_id"] == cluster.id.as_str()).unwrap();
    assert_eq!((created["record_kind"].as_str(), created["provider"].as_str()), (Some("cluster"), Some("aws")));
    assert!(created["fingerprints"][0]["kind"] == "k8s-cluster");
    let machine = registry_items.iter().find(|p| p["kind"] == "host_created" && p["host_id"] == host.id.as_str()).unwrap();
    assert!(machine.get("record_kind").is_none(), "the item of a machine is as it always was");
    let account_created = registry_items.iter().find(|p| p["kind"] == "host_created" && p["host_id"] == account.id.as_str()).unwrap();
    assert!(account_created["address"].is_null() && account_created["record_kind"] == "cloud_account");
    for kind in ["cluster_authority_added", "placement_scope_set", "production_mark_set", "host_unassigned"] {
        assert!(registry_items.iter().any(|p| p["kind"] == kind), "{kind} is sent");
    }
    assert!(registry_items.iter().any(|p| p["kind"] == "production_mark_set" && p["system_id"].is_null() && p["mark"] == "confirmed"), "the mark of the whole record has no system");
    assert!(kb_items.iter().any(|p| p["fact"]["key"].as_str().is_some_and(|k| k.starts_with("access.k8s["))), "the binding's facts are sent");

    let recorded = json!({
        "about": "Items the feeder writes for clusters and cloud accounts (partnerit-app/crates/feed/tests/recorded.rs); the server's tests fold them. Fake values.",
        "registry": registry_items,
        "kb": kb_items,
        "roles": {"machine": host.id, "cluster": cluster.id, "unconfirmed_cluster": unconfirmed.id, "account": account.id, "shop": shop, "billing": billing},
    });
    let mut recorded = sorted(recorded);
    for list in ["registry", "kb"] {
        for item in recorded[list].as_array_mut().unwrap() {
            let seq = item["seq"].as_u64().unwrap();
            retime(item, &format!("2026-12-16T10:{:02}:{:02}.000Z", seq / 60, seq % 60));
        }
    }
    normalise(&mut recorded, &mut HashMap::new());
    let text = format!("{}\n", serde_json::to_string_pretty(&recorded).unwrap());
    let path = fixture_path();
    if std::env::var_os("PARTNERIT_RECORD_ITEMS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let known = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}; run with PARTNERIT_RECORD_ITEMS=1 to write it", path.display()));
    assert_eq!(known, text, "the wire changed: run with PARTNERIT_RECORD_ITEMS=1, check the server's tests (clusters-fold.ts) and commit the file");
}
