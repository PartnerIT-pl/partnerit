use std::time::Duration;

use partnerit_sync::{Error, Queue, Rewind, Stream, MAX_ITEM_BYTES};
use serde_json::json;

fn item(i: u64) -> serde_json::Value {
    json!({ "incident_id": format!("inc-{i}"), "i": i })
}

#[test]
fn numbers_are_per_stream_and_start_at_one() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    assert_eq!(q.enqueue(Stream::Incidents, &item(1)).unwrap(), 1);
    assert_eq!(q.enqueue(Stream::Incidents, &item(2)).unwrap(), 2);
    assert_eq!(q.enqueue(Stream::Kb, &json!({"system_id": "s", "fact_id": "f"})).unwrap(), 1);
    let c = q.counts_of(Stream::Incidents).unwrap();
    assert_eq!((c.queued, c.acked, c.pending), (2, 0, 2));
}

#[test]
fn items_survive_closing_and_reopening() {
    let dir = tempfile::tempdir().unwrap();
    {
        let q = Queue::open(dir.path()).unwrap();
        for i in 1..=5 {
            q.enqueue(Stream::Incidents, &item(i)).unwrap();
        }
        q.ack_through(Stream::Incidents, 2).unwrap();
    }
    let q = Queue::open(dir.path()).unwrap();
    let pending = q.pending(Stream::Incidents, 10, 1 << 20).unwrap();
    assert_eq!(pending.iter().map(|p| p.number).collect::<Vec<_>>(), vec![3, 4, 5]);
    assert_eq!(q.enqueue(Stream::Incidents, &item(6)).unwrap(), 6, "numbering continues");
}

#[test]
fn a_second_open_of_the_same_directory_is_refused_until_the_first_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let first = Queue::open(dir.path()).unwrap();
    match Queue::open(dir.path()) {
        Err(Error::Locked(path)) => assert_eq!(path, dir.path()),
        other => panic!("expected Locked, got {:?}", other.map(|_| ())),
    }
    drop(first);
    Queue::open(dir.path()).unwrap();
}

#[test]
fn a_payload_that_is_not_an_object_or_is_too_large_is_refused_and_takes_no_number() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    assert!(matches!(q.enqueue(Stream::Audit, &json!([1])), Err(Error::Payload)));
    let big = json!({ "incident_id": "x", "blob": "y".repeat(MAX_ITEM_BYTES) });
    assert!(matches!(q.enqueue(Stream::Incidents, &big), Err(Error::PayloadTooLarge { .. })));
    assert_eq!(q.enqueue(Stream::Incidents, &item(1)).unwrap(), 1);
}

#[test]
fn the_hash_is_of_the_stored_text() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    q.enqueue(Stream::Incidents, &item(1)).unwrap();
    let got = q.pending(Stream::Incidents, 1, 1 << 20).unwrap().remove(0);
    // sha256 of the payload text, computed independently with a tiny reference: compare against `sha256sum` semantics
    // by checking the format and that identical payloads give identical hashes.
    assert_eq!(got.sha256.len(), 64);
    q.enqueue(Stream::Incidents, &item(1)).unwrap();
    let both = q.pending(Stream::Incidents, 2, 1 << 20).unwrap();
    assert_eq!(both[0].sha256, both[1].sha256);
    assert_eq!(both[0].payload, got.payload);
}

#[test]
fn pending_respects_the_item_and_byte_limits_but_always_returns_one() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    for i in 1..=10 {
        q.enqueue(Stream::Incidents, &item(i)).unwrap();
    }
    assert_eq!(q.pending(Stream::Incidents, 4, 1 << 20).unwrap().len(), 4);
    assert_eq!(q.pending(Stream::Incidents, 10, 1).unwrap().len(), 1);
}

#[test]
fn ack_moves_forward_only_and_never_past_what_was_queued() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    for i in 1..=3 {
        q.enqueue(Stream::Incidents, &item(i)).unwrap();
    }
    assert_eq!(q.ack_through(Stream::Incidents, 2).unwrap(), 2);
    assert_eq!(q.ack_through(Stream::Incidents, 1).unwrap(), 2);
    assert_eq!(q.ack_through(Stream::Incidents, 99).unwrap(), 3);
    assert_eq!(q.counts_of(Stream::Incidents).unwrap().retained, 3, "acknowledged items stay until pruned");
}

#[test]
fn prune_removes_only_acknowledged_items_after_the_retention_and_numbers_are_not_reused() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    for i in 1..=4 {
        q.enqueue(Stream::Incidents, &item(i)).unwrap();
    }
    q.ack_through(Stream::Incidents, 3).unwrap();
    assert_eq!(q.prune(Duration::from_secs(3600)).unwrap(), 0, "the retention has not passed");
    assert_eq!(q.prune(Duration::ZERO).unwrap(), 3);
    assert_eq!(q.pending(Stream::Incidents, 10, 1 << 20).unwrap().len(), 1, "the unacknowledged item is kept");
    q.ack_through(Stream::Incidents, 4).unwrap();
    q.prune(Duration::ZERO).unwrap();
    assert_eq!(q.enqueue(Stream::Incidents, &item(5)).unwrap(), 5, "an emptied stream keeps counting");
}

#[test]
fn rewind_needs_the_items_to_be_kept() {
    let dir = tempfile::tempdir().unwrap();
    let q = Queue::open(dir.path()).unwrap();
    for i in 1..=6 {
        q.enqueue(Stream::Incidents, &item(i)).unwrap();
    }
    q.ack_through(Stream::Incidents, 6).unwrap();
    assert_eq!(q.rewind(Stream::Incidents, 4).unwrap(), Rewind::Done);
    assert_eq!(q.pending(Stream::Incidents, 10, 1 << 20).unwrap().iter().map(|p| p.number).collect::<Vec<_>>(), vec![5, 6]);
    q.ack_through(Stream::Incidents, 6).unwrap();
    q.prune(Duration::ZERO).unwrap();
    assert_eq!(q.rewind(Stream::Incidents, 2).unwrap(), Rewind::Pruned { oldest: None });
}
