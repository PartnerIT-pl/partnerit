//! The Beads source against real databases made with the pinned `bd` in temporary directories. The project's own
//! `.beads` is never opened; each test compares it before and after (names, sizes and times of everything that is
//! not volatile, as `crates/beads/tests/bd.rs` does).
//!
//! When the executable has not been fetched (`partnerit-app/sidecars/fetch.sh`) the tests fail with a message
//! that says so; set `PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` to skip them.

mod common;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

use common::*;
use partnerit_beads::{Beads, Config, Database, NewIssue, Target, VerifiedBd};
use partnerit_feed::{Feeder, SecretAction, Sources, Warning};
use partnerit_sync::{Queue, Stream};

const SYSTEM_A: &str = "0a1b2c3d-0000-4000-8000-000000000001";
const SYSTEM_B: &str = "0a1b2c3d-0000-4000-8000-000000000002";

/// One `bd` at a time: each run of the embedded database needs a few hundred MiB.
static GATE: Mutex<()> = Mutex::new(());
type Snapshot = BTreeMap<String, (bool, u64, Option<SystemTime>)>;

fn project_beads() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.beads")
}

fn snapshot(dir: &Path, out: &mut Snapshot) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(e.path()) else { continue };
        let path = e.path().display().to_string();
        let volatile = path.contains("/noms/") && !path.ends_with("/LOCK")
            || path.ends_with("/last-touched")
            || path.ends_with("/embeddeddolt.gate.lock")
            || path.contains("/temptf");
        let stat = if meta.is_dir() || volatile { (meta.is_dir(), 0, None) } else { (false, meta.len(), meta.modified().ok()) };
        out.insert(path, stat);
        if meta.is_dir() {
            snapshot(&e.path(), out);
        }
    }
}

struct Fixture {
    _gate: MutexGuard<'static, ()>,
    root: tempfile::TempDir,
    beads: Beads,
    project_before: Snapshot,
}

impl Fixture {
    fn new() -> Option<Fixture> {
        let gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
        let bd = match VerifiedBd::locate(None) {
            Ok(bd) => bd,
            Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
                eprintln!("SKIPPED: the bundled bd is not available ({e})");
                return None;
            }
            Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh (or set PARTNERIT_BEADS_SKIP_WITHOUT_BD=1)"),
        };
        let mut project_before = Snapshot::new();
        snapshot(&project_beads(), &mut project_before);
        let root = tempfile::tempdir().unwrap();
        assert!(!root.path().starts_with(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")), "the root must be outside the repository");
        let beads = Beads::new(Config::new(root.path().join("data"), "tester"), bd).unwrap();
        Some(Fixture { _gate: gate, root, beads, project_before })
    }

    fn db(&self, target: Target, prefix: &str) -> Database {
        self.beads.database(target, prefix).unwrap()
    }

    fn feeder(&self, queue: &Arc<Queue>, limit: usize) -> Feeder {
        let config = partnerit_feed::Config { beads_batch: limit, ..partnerit_feed::Config::default() };
        Feeder::open_with(self.root.path().join("feed"), queue.clone(), Sources { beads: Some(self.beads.clone()), ..Sources::default() }, config).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let mut now = Snapshot::new();
            snapshot(&project_beads(), &mut now);
            assert_eq!(now, self.project_before, "the project's .beads changed during the test");
        }
    }
}

fn issue(title: &str) -> NewIssue {
    NewIssue { title: title.into(), ..Default::default() }
}

fn queue_of(fx: &Fixture) -> Arc<Queue> {
    queue_in(&fx.root.path().join("queue"))
}

fn kinds(queue: &Queue) -> Vec<String> {
    items(queue, Stream::Beads).iter().map(|p| p["kind"].as_str().unwrap().to_string()).collect()
}

#[test]
fn events_are_enqueued_in_order_once_with_the_identity_of_the_database() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(Target::system(SYSTEM_A).unwrap(), "fa");
    let a = db.create(&issue("one")).unwrap();
    db.claim(&a.id).unwrap();
    db.close(&a.id, "done").unwrap();
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    let report = feeder.pump_beads().unwrap();
    assert_eq!((report.enqueued, report.error.clone(), report.more), (3, None, false), "{report:?}");
    let all = items(&queue, Stream::Beads);
    assert_eq!(all.iter().map(|p| p["seq"].as_i64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(all.iter().map(|p| p["op"].as_str().unwrap()).collect::<Vec<_>>(), ["create", "update", "close"]);
    let first = &all[0];
    assert_eq!(first["kind"], "event");
    assert_eq!(first["database_id"], format!("system:{SYSTEM_A}").as_str());
    assert_eq!(first["scope"], "system");
    assert_eq!(first["scope_id"], SYSTEM_A);
    assert_eq!(first["prefix"], "fa");
    assert_eq!(first["issue_id"], a.id.as_str());
    assert_eq!(first["record"]["issue"]["title"], "one");
    assert!(first["project_id"].is_string());
    assert_server_accepts(&queue, DEVICE);
    // Nothing repeats; a later change is one new item.
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 0);
    db.create(&issue("two")).unwrap();
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 1);
    assert_eq!(kinds(&queue), ["event"; 4]);
}

#[test]
fn the_batch_limit_bounds_one_call_and_a_crash_between_enqueue_and_cursor_repeats_nothing() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(Target::system(SYSTEM_A).unwrap(), "fa");
    for n in 1..=5 {
        db.create(&issue(&format!("issue {n}"))).unwrap();
    }
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 2);
    let r = feeder.pump_beads().unwrap();
    assert_eq!((r.enqueued, r.more), (2, true));
    // The next pump enqueues two more, then the process "dies" before the cursor is written.
    feeder.set_crash_hook(|_| true);
    assert_eq!(feeder.pump_beads().unwrap().error, Some(partnerit_feed::Error::Injected));
    assert_eq!(count(&queue, Stream::Beads), 4);
    drop(feeder);
    let feeder = fx.feeder(&queue, 2);
    let r = feeder.pump_beads().unwrap();
    assert!(r.warnings.contains(&Warning::Recovered { stream: "beads", items: 2 }), "{:?}", r.warnings);
    assert_eq!((r.enqueued, r.more), (1, false), "only the fifth event is new");
    let seqs: Vec<i64> = items(&queue, Stream::Beads).iter().map(|p| p["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5]);
}

#[test]
fn a_replaced_database_gives_a_full_export_and_the_journal_goes_on_after_it() {
    let Some(fx) = Fixture::new() else { return };
    let target = Target::system(SYSTEM_A).unwrap();
    let db = fx.db(target.clone(), "fa");
    db.create(&issue("before 1")).unwrap();
    db.create(&issue("before 2")).unwrap();
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 2);
    // The database is deleted and made again under the same prefix (a restore, a reinstall): the journal is another.
    fs::remove_dir_all(db.dir().join(".beads")).unwrap();
    fs::remove_file(db.dir().join("partnerit-beads.json")).unwrap();
    let fresh = fx.db(target, "fa");
    fresh.create(&issue("after 1")).unwrap();
    fresh.create(&issue("after 2")).unwrap();
    fresh.create(&issue("after 3")).unwrap();
    let report = feeder.pump_beads().unwrap();
    assert_eq!(report.error, None, "{report:?}");
    assert!(report.warnings.iter().any(|w| matches!(w, Warning::JournalBreak { database_id, .. } if database_id == &format!("system:{SYSTEM_A}"))), "{:?}", report.warnings);
    assert_eq!(kinds(&queue)[2..], ["snapshot", "snapshot_end"]);
    let all = items(&queue, Stream::Beads);
    let (part, end) = (&all[2], &all[3]);
    assert_eq!(part["part"], 1);
    assert_eq!(part["issues"].as_array().unwrap().len(), 3);
    let titles: Vec<&str> = part["issues"].as_array().unwrap().iter().map(|i| i["title"].as_str().unwrap()).collect();
    assert!(titles.contains(&"after 1") && titles.contains(&"after 3") && !titles.iter().any(|t| t.starts_with("before")), "{titles:?}");
    assert_eq!(part["export_id"], end["export_id"]);
    assert_eq!((end["parts"].as_u64(), end["issue_count"].as_u64()), (Some(1), Some(3)));
    assert_eq!(end["resume"]["seq"], 3);
    assert_server_accepts(&queue, DEVICE);
    // After the export the journal is read from where the export stood.
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 0);
    fresh.create(&issue("after 4")).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!(r.enqueued, 1);
    let all = items(&queue, Stream::Beads);
    assert_eq!((all[4]["kind"].as_str(), all[4]["seq"].as_i64()), (Some("event"), Some(4)));
}

#[test]
fn a_finished_export_in_the_queue_is_recognised_after_a_crash_and_not_repeated() {
    let Some(fx) = Fixture::new() else { return };
    let target = Target::system(SYSTEM_A).unwrap();
    let db = fx.db(target.clone(), "fa");
    db.create(&issue("old")).unwrap();
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    feeder.pump_beads().unwrap();
    fs::remove_dir_all(db.dir().join(".beads")).unwrap();
    fs::remove_file(db.dir().join("partnerit-beads.json")).unwrap();
    let fresh = fx.db(target, "fa");
    fresh.create(&issue("new")).unwrap();
    // The export is enqueued, the process dies before the cursor is written.
    feeder.set_crash_hook(|_| true);
    assert_eq!(feeder.pump_beads().unwrap().error, Some(partnerit_feed::Error::Injected));
    assert_eq!(kinds(&queue)[1..], ["snapshot", "snapshot_end"]);
    drop(feeder);
    // After the restart the finished export (its end is in the queue) is recognised: nothing is exported again.
    let feeder = fx.feeder(&queue, 100);
    let r = feeder.pump_beads().unwrap();
    assert_eq!(r.enqueued, 0, "{r:?}");
    assert_eq!(kinds(&queue), ["event", "snapshot", "snapshot_end"]);
}

#[test]
fn databases_that_appear_later_are_picked_up_and_one_that_vanishes_is_reported() {
    let Some(fx) = Fixture::new() else { return };
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 0, "no database yet");
    let a = fx.db(Target::system(SYSTEM_A).unwrap(), "fa");
    a.create(&issue("a1")).unwrap();
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 1);
    let b = fx.db(Target::system(SYSTEM_B).unwrap(), "fb");
    b.create(&issue("b1")).unwrap();
    let area = fx.db(Target::area("web").unwrap(), "fw");
    area.create(&issue("w1")).unwrap();
    let general = fx.db(Target::General, "fg");
    general.create(&issue("g1")).unwrap();
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 3);
    let ids: Vec<String> = items(&queue, Stream::Beads).iter().map(|p| p["database_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids, [format!("system:{SYSTEM_A}"), "general".to_string(), format!("system:{SYSTEM_B}"), "area:web".to_string()], "databases are walked in a fixed order: general, systems, areas");
    assert_server_accepts(&queue, DEVICE);
    // A database whose directory vanished is skipped with a warning; the others go on.
    fs::remove_dir_all(b.dir()).unwrap();
    a.create(&issue("a2")).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!(r.enqueued, 1);
    assert_eq!(r.error, None);
    assert!(r.warnings.contains(&Warning::DatabaseGone { database_id: format!("system:{SYSTEM_B}") }), "{:?}", r.warnings);
}

#[test]
fn a_large_export_is_split_by_issue_and_closed_by_an_end_item() {
    let Some(fx) = Fixture::new() else { return };
    let target = Target::system(SYSTEM_A).unwrap();
    let db = fx.db(target.clone(), "fa");
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    db.create(&issue("seed")).unwrap();
    feeder.pump_beads().unwrap();
    fs::remove_dir_all(db.dir().join(".beads")).unwrap();
    fs::remove_file(db.dir().join("partnerit-beads.json")).unwrap();
    let fresh = fx.db(target, "fa");
    // Eight issues of 40 KB: 320 KB, more than one item of at most 240 KB.
    let text = "word ".repeat(8_000);
    for n in 0..8 {
        fresh.create(&NewIssue { title: format!("large {n}"), description: Some(text.clone()), ..Default::default() }).unwrap();
    }
    let r = feeder.pump_beads().unwrap();
    assert_eq!(r.error, None, "{r:?}");
    let all = items(&queue, Stream::Beads);
    let k = kinds(&queue);
    assert_eq!(k[1], "snapshot");
    assert!(k[2..k.len() - 1].iter().all(|k| k == "snapshot_part") && k.len() >= 4, "{k:?}");
    let end = all.last().unwrap();
    assert_eq!(end["kind"], "snapshot_end");
    let parts = end["parts"].as_u64().unwrap() as usize;
    assert_eq!(parts, k.len() - 2);
    let issues: usize = all[1..all.len() - 1].iter().map(|p| p["issues"].as_array().unwrap().len()).sum();
    assert_eq!((issues, end["issue_count"].as_u64()), (8, Some(8)));
    for (i, p) in all[1..all.len() - 1].iter().enumerate() {
        assert_eq!(p["part"].as_u64(), Some(i as u64 + 1), "each part is self-describing");
        assert_eq!(p["export_id"], end["export_id"]);
        assert_eq!(p["database_id"], end["database_id"]);
    }
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_secret_in_an_issue_is_replaced_by_its_marker_with_the_rule_named() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(Target::system(SYSTEM_A).unwrap(), "fa");
    let secret = fake_token();
    // The library itself does not scan the text it passes to `bd` (the tool does, before it calls it); the issue exists
    // with the secret in it, as one made by another route would.
    db.create(&NewIssue { title: "deploy".into(), description: Some(format!("the token is {secret} for now")), ..Default::default() }).unwrap();
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    let r = feeder.pump_beads().unwrap();
    assert_eq!((r.enqueued, r.error.clone()), (1, None), "{r:?}");
    let Some(Warning::Secret { stream: "beads", rule, action: SecretAction::Redacted, .. }) = r.warnings.iter().find(|w| matches!(w, Warning::Secret { .. })) else { panic!("{:?}", r.warnings) };
    assert!(rule.starts_with("text.secret."), "{rule}");
    let all = items(&queue, Stream::Beads);
    let text = serde_json::to_string(&all[0]).unwrap();
    assert!(!text.contains(&secret), "the secret is not in the payload");
    assert!(text.contains("[REDACTED:"), "the marker is");
    let listed = all[0]["redacted"].as_array().unwrap();
    assert!(listed.iter().any(|e| e["rule"] == rule.as_str() && e["path"].as_str().unwrap().starts_with("/record/")), "{listed:?}");
    assert!(!format!("{r:?}").contains(&secret));
    assert_server_accepts(&queue, DEVICE);

    // The same through a full export.
    let queue2 = queue_in(&fx.root.path().join("queue2"));
    let feeder2 = Feeder::open(fx.root.path().join("feed2"), queue2.clone(), Sources { beads: Some(fx.beads.clone()), ..Sources::default() }).unwrap();
    feeder2.pump_beads().unwrap();
    assert!(queue2.items_after(Stream::Beads, 0, 10).unwrap().iter().all(|i| !i.payload.contains(&secret)));
}

fn journal_seqs(db: &Database, after: Option<&partnerit_beads::Position>) -> Vec<i64> {
    match db.journal_read_from(after, None).unwrap() {
        partnerit_beads::JournalRead::Events { events, .. } => events.iter().map(|e| e.seq).collect(),
        partnerit_beads::JournalRead::Break(b) => panic!("unexpected break {b:?}"),
    }
}

fn pruned_records(rep: &partnerit_feed::SourceReport) -> Vec<u64> {
    rep.warnings.iter().filter_map(|w| if let Warning::JournalPruned { records, .. } = w { Some(*records) } else { None }).collect()
}

#[test]
fn acknowledged_journal_records_are_pruned_once_per_batch_and_nothing_unacknowledged_is() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(Target::system(SYSTEM_A).unwrap(), "fa");
    for n in 1..=5 {
        db.create(&issue(&format!("issue {n}"))).unwrap();
    }
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 5);
    // Uploaded but nothing acknowledged (a failed upload): the journal keeps everything.
    let r = feeder.pump_beads().unwrap();
    assert!(pruned_records(&r).is_empty() && r.error.is_none(), "{r:?}");
    assert_eq!(journal_seqs(&db, None), [1, 2, 3, 4, 5]);
    // The server acknowledges three items: records 1 and 2 go, 3 (the acknowledged one) and the rest stay.
    queue.ack_through(Stream::Beads, 3).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!((pruned_records(&r), r.error.clone()), (vec![2], None), "{r:?}");
    let all = items(&queue, Stream::Beads);
    let at = |seq: usize| partnerit_beads::Position {
        seq: all[seq - 1]["seq"].as_i64().unwrap(),
        ts: all[seq - 1]["ts"].as_str().unwrap().to_string(),
        issue_id: all[seq - 1]["issue_id"].as_str().unwrap().to_string(),
        project_id: all[seq - 1]["project_id"].as_str().map(str::to_string),
    };
    assert_eq!(journal_seqs(&db, Some(&at(3))), [4, 5], "the read starts right after the acknowledged record");
    assert!(matches!(db.journal_read_from(None, None).unwrap(), partnerit_beads::JournalRead::Break(partnerit_beads::JournalBreak::Truncated { floor: 3, .. })));
    // The same acknowledgement again does nothing; the feeder's own reading is not disturbed.
    let r = feeder.pump_beads().unwrap();
    assert!(r.warnings.is_empty() && r.enqueued == 0, "{r:?}");
    // A partial acknowledgement of a later upload: only up to the acknowledged item.
    db.create(&issue("issue 6")).unwrap();
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 1);
    queue.ack_through(Stream::Beads, 5).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!(pruned_records(&r), [2], "{r:?}");
    assert_eq!(journal_seqs(&db, Some(&at(5))), [6], "record 6 was enqueued but not acknowledged");
    // A restart after pruning resumes without a break and without repeating items.
    drop(feeder);
    let feeder = fx.feeder(&queue, 100);
    db.create(&issue("issue 7")).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!((r.enqueued, r.error.clone()), (1, None), "{r:?}");
    assert!(!r.warnings.iter().any(|w| matches!(w, Warning::JournalBreak { .. } | Warning::JournalPruneRefused { .. })), "{:?}", r.warnings);
    let seqs: Vec<i64> = items(&queue, Stream::Beads).iter().map(|p| p["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6, 7]);
    assert!(kinds(&queue).iter().all(|k| k == "event"));
}

#[test]
fn an_acknowledged_position_that_does_not_fit_the_journal_deletes_nothing_and_a_full_export_follows() {
    let Some(fx) = Fixture::new() else { return };
    let target = Target::system(SYSTEM_A).unwrap();
    let db = fx.db(target.clone(), "fa");
    db.create(&issue("before 1")).unwrap();
    db.create(&issue("before 2")).unwrap();
    let queue = queue_of(&fx);
    let feeder = fx.feeder(&queue, 100);
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 2);
    queue.ack_through(Stream::Beads, 2).unwrap();
    // The database is made again under the same prefix: the acknowledged position belongs to another journal.
    fs::remove_dir_all(db.dir().join(".beads")).unwrap();
    fs::remove_file(db.dir().join("partnerit-beads.json")).unwrap();
    let fresh = fx.db(target, "fa");
    for n in 1..=3 {
        fresh.create(&issue(&format!("after {n}"))).unwrap();
    }
    let r = feeder.pump_beads().unwrap();
    assert_eq!(r.error, None, "{r:?}");
    assert!(r.warnings.iter().any(|w| matches!(w, Warning::JournalPruneRefused { .. })), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| matches!(w, Warning::JournalBreak { .. })), "{:?}", r.warnings);
    assert_eq!(kinds(&queue)[2..], ["snapshot", "snapshot_end"]);
    assert_eq!(journal_seqs(&fresh, None), [1, 2, 3], "nothing was deleted");
}

#[test]
fn the_issues_of_a_system_deleted_on_the_server_are_not_read_for_it_and_go_when_it_is_back() {
    let Some(fx) = Fixture::new() else { return };
    let registry = Arc::new(partnerit_systems::Registry::open(&fx.root.path().join("systems")).unwrap());
    registry.adopt_system(SYSTEM_A, "Example", "fa", &[], "user-a").unwrap();
    fx.db(Target::system(SYSTEM_A).unwrap(), "fa").create(&issue("of the deleted one")).unwrap();
    fx.db(Target::system(SYSTEM_B).unwrap(), "fb").create(&issue("of another")).unwrap();
    registry.mark_deleted_on_server(&[(SYSTEM_A.into(), "2026-12-27T10:00:00.000Z".into())]).unwrap();
    let queue = queue_of(&fx);
    let feeder = Feeder::open(fx.root.path().join("feed"), queue.clone(), Sources { beads: Some(fx.beads.clone()), registry: Some(registry.clone()), ..Sources::default() }).unwrap();
    let r = feeder.pump_beads().unwrap();
    assert_eq!((r.enqueued, r.warnings.len()), (1, 0), "{r:?}");
    registry.back_on_server(SYSTEM_A).unwrap();
    assert_eq!(feeder.pump_beads().unwrap().enqueued, 1);
    assert_eq!(items(&queue, Stream::Beads).iter().map(|p| p["prefix"].as_str().unwrap()).collect::<Vec<_>>(), ["fb", "fa"]);
}
