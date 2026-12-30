//! What is about clusters and cloud accounts stays on this core until the server can store it (job-iwj4, package 3b), is
//! not marked as sent, and is sent later without anyone doing anything. All values are fake.

mod common;

use std::{path::Path, sync::Arc};

use common::*;
use partnerit_feed::{Config, Error, Feeder, Source, Sources};
use partnerit_kb::{AgentFactInput, BindingInput, Kb, NoteInput, NoteKind, Subject, Target};
use partnerit_sync::{Queue, Stream};
use partnerit_systems::{AccountAddition, AccountEvidence, ClusterAddition, ClusterEvidence, Evidence, Fingerprint, FingerprintKind, Observation, PlacementScope, Provider, Registry};
use serde_json::Value;

struct Core {
    registry: Arc<Registry>,
    kb: Arc<Kb>,
    queue: Arc<Queue>,
    web: String,
    cluster: String,
    account: String,
    system: String,
}

impl Core {
    /// A host, a cluster and an account in one system, with something in the knowledge base about each, interleaved.
    fn new(dir: &Path) -> Core {
        let registry = Arc::new(Registry::open(&dir.join("systems")).unwrap());
        let kb = Arc::new(Kb::open(&dir.join("kb")).unwrap());
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE").unwrap();
        let ev = ClusterEvidence::new("https://api.example.test:6443", Some("aaaaaaaa-0000-4000-8000-000000000001"), Some("SHA256:fake-authority")).unwrap();
        let ClusterAddition::Created(cluster) = registry.add_cluster(&ev, "shop-prod", None, None).unwrap() else { panic!() };
        let Observation::New { host } = registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() else { panic!() };
        let AccountAddition::Created(account) = registry.add_account(&AccountEvidence::new(Provider::Aws, "aws", "000000000001").unwrap(), "shop-aws", None).unwrap() else { panic!() };
        let system = registry.create_system("Example shop", "shop", &[], "user-a").unwrap().id;
        registry.place(&cluster.id, &system, &PlacementScope::namespaces(["shop-prod"])).unwrap();
        registry.assign(&host.id, &system).unwrap();
        registry.place(&account.id, &system, &PlacementScope { regions: vec!["eu-central-1".into()], ..Default::default() }).unwrap();
        let core = Core { registry, kb, queue: queue_in(&dir.join("queue")), web: host.id, cluster: cluster.id, account: account.id, system };
        for id in [&core.cluster, &core.web, &core.account] {
            core.fact(id, "first");
            core.kb.add_note(&Target::host(id).unwrap(), Some(&core.system), &NoteInput { kind: NoteKind::Observation, text: "Seen.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
        }
        let binding = BindingInput { protocol: "k8s".into(), core: "ops@ws (core-aaaa)".into(), config: "~/.kube/config".into(), name: "prod".into(), command: "kubectl config view".into(), ..Default::default() };
        core.kb.record_binding(&core.cluster, &binding, None).unwrap();
        core.kb.write_document(&Target::host(&core.cluster).unwrap(), &partnerit_feed::catalog_of(&core.registry)).unwrap();
        core.fact(&core.web, "second");
        core
    }

    fn fact(&self, id: &str, value: &str) {
        let f = AgentFactInput { subject: Subject::Service, name: Some("web".into()), key: None, value: value.into(), basis: "looked".into(), protocol: "local".into(), session: None, author: "claude:conv-example".into() };
        self.kb.add_agent_fact(id, None, &f).unwrap();
    }

    fn feeder(&self, dir: &Path, config: Config) -> Feeder {
        let sources = Sources { kb: Some(self.kb.clone()), registry: Some(self.registry.clone()), ..Sources::default() };
        Feeder::open_with(dir.join("feed"), self.queue.clone(), sources, config).unwrap()
    }

    fn sent(&self) -> Vec<Value> {
        [items(&self.queue, Stream::Registry), items(&self.queue, Stream::Kb)].concat()
    }

    fn mentions(&self, id: &str) -> usize {
        self.sent().iter().filter(|p| p.to_string().contains(id)).count()
    }

    /// Every change of both lists is in the queue exactly once.
    fn assert_all_sent_once(&self) {
        for (stream, n) in [(Stream::Registry, self.registry.last_change()), (Stream::Kb, self.kb.last_change())] {
            let mut seqs: Vec<u64> = items(&self.queue, stream).iter().map(|p| p["seq"].as_u64().unwrap()).collect();
            seqs.sort_unstable();
            assert_eq!(seqs, (1..=n).collect::<Vec<_>>(), "{stream}");
        }
    }
}

fn pump(f: &Feeder) {
    loop {
        let r = f.pump_all();
        assert!(r.errors().is_empty(), "{r:?}");
        if !r.more() {
            return;
        }
    }
}

fn cursor_file(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("feed/feed-cursor.json")).unwrap()).unwrap()
}

/// The holding feeder; the default sends everything since the server folds clusters and accounts (package 3b).
fn small() -> Config {
    Config { kb_batch: 2, registry_batch: 2, hold_other_kinds: true, ..Config::default() }
}

#[test]
fn clusters_and_accounts_wait_hosts_do_not_and_what_waited_is_sent_once() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    let feeder = core.feeder(dir.path(), small());
    pump(&feeder);
    assert_eq!((core.mentions(&core.cluster), core.mentions(&core.account)), (0, 0), "{:?}", core.sent());
    // Everything of the host is there, also what came after held changes, and the system.
    let kinds = |id: &str| core.sent().iter().filter(|p| p.to_string().contains(id)).map(|p| p["kind"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(kinds(&core.web), ["host_created", "host_assigned", "agent_fact_added", "note_added", "agent_fact_added"]);
    assert!(kinds(&core.system).contains(&"system_created".to_string()));
    let file = cursor_file(dir.path());
    assert_eq!(file["v"], 2, "an older build must not drop what is held");
    assert!(!file["kb"]["held"].as_array().unwrap().is_empty() && !file["registry"]["held"].as_array().unwrap().is_empty());
    // Nothing more to do, also after a restart.
    drop(feeder);
    let feeder = core.feeder(dir.path(), small());
    assert_eq!(feeder.pump_all().enqueued(), 0);
    // Later changes of both kinds.
    core.registry.set_production(&core.cluster, None, true).unwrap();
    core.registry.set_machine_name(&core.web, "web01-new").unwrap();
    pump(&feeder);
    assert_eq!((core.mentions(&core.cluster), core.mentions("web01-new")), (0, 1));
    drop(feeder);

    // The build that can: the same cursor file, another default.
    let feeder = core.feeder(dir.path(), Config { hold_other_kinds: false, ..small() });
    pump(&feeder);
    core.assert_all_sent_once();
    let of_cluster: Vec<Value> = items(&core.queue, Stream::Registry).into_iter().filter(|p| p["host_id"] == core.cluster.as_str()).collect();
    assert_eq!((of_cluster[0]["kind"].as_str(), of_cluster[0]["record_kind"].as_str()), (Some("host_created"), Some("cluster")), "in the order of the change list");
    assert!(of_cluster.iter().any(|p| p["kind"] == "placement_scope_set" && p["scope"]["namespaces"][0] == "shop-prod" && p["system_id"] == core.system.as_str()));
    assert!(of_cluster.iter().any(|p| p["kind"] == "production_mark_set" && p["mark"] == "confirmed" && p["system_id"].is_null()));
    assert!(of_cluster.iter().any(|p| p["kind"] == "cluster_authority_added"));
    assert_server_accepts(&core.queue, DEVICE);
    let file = cursor_file(dir.path());
    assert_eq!(file["v"], 1);
    assert!(file["kb"].get("held").is_none() && file["registry"].get("held").is_none());
    assert_eq!(feeder.pump_all().enqueued(), 0, "nothing twice");
}

#[test]
fn a_crash_before_the_cursor_write_neither_loses_nor_repeats_what_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    let crash = |config: Config| {
        let f = core.feeder(dir.path(), config);
        f.set_crash_hook(|s| matches!(s, Source::Kb | Source::Registry));
        let r = f.pump_all();
        assert!(r.errors().iter().all(|(_, e)| **e == Error::Injected) && !r.errors().is_empty(), "{r:?}");
    };
    // Crashes while holding: the numbers missing in the queue are the held ones.
    let holding = Config { hold_other_kinds: true, ..Config::default() };
    crash(holding);
    let feeder = core.feeder(dir.path(), holding);
    pump(&feeder);
    assert_eq!((core.mentions(&core.cluster), core.mentions(&core.account)), (0, 0));
    drop(feeder);
    // Crashes while sending what was held, twice, in small steps.
    let release = Config { hold_other_kinds: false, ..small() };
    crash(release);
    crash(release);
    pump(&core.feeder(dir.path(), release));
    core.assert_all_sent_once();
}

#[test]
fn a_record_joined_into_another_is_still_known_as_a_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    let ev = ClusterEvidence::new("https://new.example.test", Some("bbbbbbbb-0000-4000-8000-000000000002"), None).unwrap();
    let other = core.registry.create_cluster(&ev, "shop-new", None).unwrap();
    core.fact(&other.id, "of the joined one");
    core.registry.merge_hosts(&core.cluster, &other.id).unwrap();
    pump(&core.feeder(dir.path(), Config { hold_other_kinds: true, ..Config::default() }));
    assert_eq!(core.mentions(&other.id), 0);
}

/// The changes of a record that is merged before they were sent go out all the same, once, with the merge after them: the
/// server ends with the absorbed record in no system.
#[test]
fn unsent_changes_of_a_merged_host_do_not_stop_the_stream() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    let feeder = core.feeder(dir.path(), Config { hold_other_kinds: false, ..small() });
    pump(&feeder);
    let other = core.registry.create_host(&Evidence::new("192.0.2.9", 22, None, vec![])).unwrap();
    core.registry.assign(&other.id, &core.system).unwrap();
    core.fact(&other.id, "of the absorbed one");
    core.kb.add_note(&Target::host(&other.id).unwrap(), Some(&core.system), &NoteInput { kind: NoteKind::Observation, text: "Not sent yet.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    core.kb.merge_host(&core.web, &other.id).unwrap();
    core.registry.merge_claimed_hosts(&core.web, &other.id).unwrap();
    core.kb.write_document(&Target::host(&core.web).unwrap(), &partnerit_feed::catalog_of(&core.registry)).unwrap();
    pump(&feeder);
    core.assert_all_sent_once();
    let last = items(&core.queue, Stream::Registry).into_iter().rfind(|p| p["host_id"] == other.id.as_str()).unwrap();
    assert_eq!((last["kind"].as_str(), last["system_id"].as_str()), (Some("host_unassigned"), Some(core.system.as_str())));
    assert_server_accepts(&core.queue, DEVICE);
    assert_eq!(feeder.pump_all().enqueued(), 0);
}

#[test]
fn what_is_about_a_system_deleted_on_the_server_waits_until_the_server_has_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    let shop = core.registry.create_system("Copy", "copy", &[], "user-a").unwrap().id;
    let config = Config { kb_batch: 2, registry_batch: 2, ..Config::default() };
    let feeder = core.feeder(dir.path(), config);
    pump(&feeder);
    core.assert_all_sent_once();
    core.registry.mark_deleted_on_server(&[(shop.clone(), "2026-12-27T10:00:00.000Z".into())]).unwrap();
    let before = core.mentions(&shop);
    // More changes of it than a batch holds, and one of the host itself after them.
    for n in 0..5 {
        core.registry.rename_system(&shop, &format!("Shop {n}")).unwrap();
    }
    core.registry.assign(&core.web, &shop).unwrap();
    core.kb.add_note(&Target::system(&shop).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: "Of the copy.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    core.registry.set_machine_name(&core.web, "web01-new").unwrap();
    pump(&feeder);
    assert_eq!((core.mentions(&shop), core.mentions("web01-new")), (before, 1), "the copy waits, the host does not");
    // Also after a restart, and for a copy the person kept.
    core.registry.keep_local(&shop).unwrap();
    drop(feeder);
    let feeder = core.feeder(dir.path(), config);
    assert_eq!(feeder.pump_all().enqueued(), 0);
    // The server has it again: everything goes, once.
    core.registry.back_on_server(&shop).unwrap();
    pump(&feeder);
    core.assert_all_sent_once();
    // The person removes a copy: the deletion goes with what waited, and nothing blocks the stream.
    core.registry.mark_deleted_on_server(&[(shop.clone(), "2026-12-27T10:00:00.000Z".into())]).unwrap();
    core.registry.rename_system(&shop, "Shop again").unwrap();
    pump(&feeder);
    core.registry.delete_system(&shop, "user-a").unwrap();
    pump(&feeder);
    core.assert_all_sent_once();
    assert_eq!(items(&core.queue, Stream::Registry).last().unwrap()["kind"], "system_deleted");
}
