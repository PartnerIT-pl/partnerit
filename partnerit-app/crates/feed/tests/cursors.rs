//! Cursors and the crash argument: whatever happens between an enqueue and the cursor write, nothing is enqueued twice
//! and nothing is lost.

mod common;

use std::sync::Arc;

use common::*;
use partnerit_feed::{AuditSource, Config, Error, Feeder, Source, Sources, Warning};
use partnerit_sync::Stream;

fn audit_sources(path: &std::path::Path) -> Sources {
    Sources { audit: Some(AuditSource { path: path.to_path_buf(), device_id: DEVICE.into() }), ..Sources::default() }
}

fn seqs(queue: &partnerit_sync::Queue) -> Vec<u64> {
    items(queue, Stream::Audit).iter().map(|p| p["seq"].as_u64().unwrap()).collect()
}

#[test]
fn a_crash_between_the_enqueue_and_the_cursor_write_enqueues_nothing_twice() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=5 {
        call(&w, n);
    }
    let queue = queue_in(&dir.path().join("queue"));
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    feeder.set_crash_hook(|source| source == Source::Audit);
    let report = feeder.pump_audit().unwrap();
    assert_eq!(report.error, Some(Error::Injected));
    assert_eq!(report.enqueued, 5);
    assert_eq!(seqs(&queue), [1, 2, 3, 4, 5], "the items are in the queue, the cursor file is not written");
    assert!(!dir.path().join("feed/feed-cursor.json").exists());
    drop(feeder);

    // The process restarts: the feeder finds the five items in the queue and moves over them.
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    call(&w, 6);
    let report = feeder.pump_audit().unwrap();
    assert_eq!(report.error, None);
    assert_eq!(report.enqueued, 1, "only the new record");
    assert!(report.warnings.contains(&Warning::Recovered { stream: "audit", items: 5 }), "{:?}", report.warnings);
    assert_eq!(seqs(&queue), [1, 2, 3, 4, 5, 6]);
    assert_server_accepts(&queue, DEVICE);

    // A second pump finds nothing.
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 0);
}

#[test]
fn the_cursor_is_never_ahead_of_the_queue_and_survives_a_restart() {
    // The cursor is built from the numbers `enqueue` returned, so the reverse crash (cursor written, item not
    // enqueued) cannot happen. Shown here: after every pump the numbers in the file equal the queue's.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=7 {
        call(&w, n);
    }
    let queue = queue_in(&dir.path().join("queue"));
    let config = Config { audit_batch: 3, ..Config::default() };
    let feeder = Feeder::open_with(dir.path().join("feed"), queue.clone(), audit_sources(&log), config).unwrap();
    for expected in [3, 6, 7] {
        let report = feeder.pump_audit().unwrap();
        assert_eq!(count(&queue, Stream::Audit), expected);
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.path().join("feed/feed-cursor.json")).unwrap()).unwrap();
        assert_eq!(file["audit"]["queued"], expected);
        assert_eq!(file["audit"]["seq"], expected);
        assert_eq!(report.more, expected < 7);
    }
    drop(feeder);
    let feeder = Feeder::open_with(dir.path().join("feed"), queue.clone(), audit_sources(&log), config).unwrap();
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 0, "nothing repeats after a clean restart");
    assert_eq!(seqs(&queue), [1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn the_cursor_file_is_private_and_a_broken_one_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    call(&audit_writer(&log, DEVICE), 1);
    let queue = queue_in(&dir.path().join("queue"));
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    feeder.pump_audit().unwrap();
    drop(feeder);
    let file = dir.path().join("feed/feed-cursor.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(std::fs::read_dir(dir.path().join("feed")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().contains(".tmp")));
    std::fs::write(&file, b"{not json").unwrap();
    let err = Feeder::open(dir.path().join("feed"), queue, audit_sources(&log)).err().expect("a broken cursor file is refused");
    assert!(matches!(err, Error::CursorFile { .. }), "{err}");
}

#[test]
fn a_replaced_queue_is_an_error_not_a_silent_restart() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    call(&w, 1);
    call(&w, 2);
    let queue = queue_in(&dir.path().join("queue"));
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 2);
    drop(feeder);
    drop(queue);
    std::fs::remove_dir_all(dir.path().join("queue")).unwrap();
    let queue = queue_in(&dir.path().join("queue"));
    let err = Feeder::open(dir.path().join("feed"), queue, audit_sources(&log)).err().expect("an error");
    assert_eq!(err, Error::QueueReplaced { stream: "audit", queued: 0, recorded: 2 });
}

#[test]
fn a_failing_source_does_not_stop_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    call(&audit_writer(&log, DEVICE), 1);
    let kb = Arc::new(partnerit_kb::Kb::open(&dir.path().join("kb")).unwrap());
    let queue = queue_in(&dir.path().join("queue"));
    // The audit source is for another device than the log: it fails; the knowledge base source still runs.
    let sources = Sources { audit: Some(AuditSource { path: log, device_id: "another-device".into() }), kb: Some(kb), ..Sources::default() };
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), sources).unwrap();
    let report = feeder.pump_all();
    assert!(matches!(report.audit.as_ref().unwrap().error, Some(Error::AuditLog(_))), "{:?}", report.audit);
    assert!(report.kb.as_ref().unwrap().error.is_none());
    assert!(report.beads.is_none());
    assert_eq!(report.errors().len(), 1);
    assert_eq!(count(&queue, Stream::Audit), 0, "nothing of the failing source was enqueued");
}

#[test]
fn items_pruned_before_the_fold_block_the_stream_instead_of_enqueuing_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=5 {
        call(&w, n);
    }
    let queue = queue_in(&dir.path().join("queue"));
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    feeder.set_crash_hook(|source| source == Source::Audit);
    assert_eq!(feeder.pump_audit().unwrap().error, Some(Error::Injected));
    drop(feeder);

    // After the crash the uploader got in first: the five items were acknowledged and pruned.
    queue.ack_through(Stream::Audit, 5).unwrap();
    assert_eq!(queue.prune(std::time::Duration::ZERO).unwrap(), 5);

    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), audit_sources(&log)).unwrap();
    call(&w, 6);
    let report = feeder.pump_audit().unwrap();
    assert_eq!(report.enqueued, 0, "nothing is enqueued for the stream");
    assert!(matches!(report.error, Some(Error::PrunedBeforeFold { stream: "audit", recorded: 0, .. })), "{:?}", report.error);
    assert_eq!(count(&queue, Stream::Audit), 5, "the queue got nothing new");
    assert!(!dir.path().join("feed/feed-cursor.json").exists(), "the cursor stays as it was");
    // Every pump says it again.
    assert!(feeder.pump_all().errors().iter().any(|(s, _)| *s == Source::Audit));
}
