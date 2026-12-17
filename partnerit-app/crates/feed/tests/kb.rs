//! The knowledge-base source: the change list is passed through.

mod common;

use std::sync::Arc;

use common::*;
use partnerit_feed::{Config, Feeder, Sources};
use partnerit_kb::{Kb, NoteInput, NoteKind, Target};
use partnerit_sync::Stream;

fn feeder_for(dir: &std::path::Path, kb: &Arc<Kb>, batch: usize) -> (Feeder, Arc<partnerit_sync::Queue>) {
    let queue = queue_in(&dir.join("queue"));
    let config = Config { kb_batch: batch, ..Config::default() };
    (Feeder::open_with(dir.join("feed"), queue.clone(), Sources { kb: Some(kb.clone()), ..Sources::default() }, config).unwrap(), queue)
}

#[test]
fn changes_are_passed_through_unchanged_in_batches() {
    let dir = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    record_kb_fixture(&kb, HOST_A);
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: "Seen.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    let changes = kb.changes_since(0).unwrap();
    assert!(changes.len() > 5);
    let (feeder, queue) = feeder_for(dir.path(), &kb, 4);
    let mut rounds = 0;
    loop {
        let report = feeder.pump_kb().unwrap();
        assert!(report.error.is_none(), "{report:?}");
        rounds += 1;
        if !report.more {
            break;
        }
    }
    assert!(rounds >= 2, "the batch limit split the work");
    let sent = items(&queue, Stream::Kb);
    assert_eq!(sent.len(), changes.len());
    for (change, payload) in changes.iter().zip(&sent) {
        assert_eq!(payload, &serde_json::to_value(change).unwrap(), "change {} is passed through as it is", change.seq);
    }
    assert_server_accepts(&queue, DEVICE);
    assert_eq!(feeder.pump_kb().unwrap().enqueued, 0);

    // A later change is picked up by the next pump, and only it.
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &NoteInput { kind: NoteKind::Conclusion, text: "Concluded.".into(), basis: "facts".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    assert_eq!(feeder.pump_kb().unwrap().enqueued, 1);
    assert_eq!(count(&queue, Stream::Kb), changes.len() as u64 + 1);
}

#[test]
fn a_restart_does_not_repeat_changes() {
    let dir = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    record_kb_fixture(&kb, HOST_A);
    let total = kb.last_change();
    let (feeder, queue) = feeder_for(dir.path(), &kb, 1000);
    feeder.set_crash_hook(|_| true);
    assert_eq!(feeder.pump_kb().unwrap().error, Some(partnerit_feed::Error::Injected));
    drop(feeder);
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), Sources { kb: Some(kb.clone()), ..Sources::default() }).unwrap();
    let report = feeder.pump_kb().unwrap();
    assert_eq!(report.enqueued, 0);
    assert_eq!(count(&queue, Stream::Kb), total);
    let seqs: Vec<u64> = items(&queue, Stream::Kb).iter().map(|p| p["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, (1..=total).collect::<Vec<_>>());
}

#[test]
fn the_largest_note_travels_whole_and_a_larger_one_is_refused_with_its_size() {
    use partnerit_kb::{Error, NOTE_ITEM_BYTES};
    // The ceiling of a note is derived from the queue item: what the knowledge base accepts always fits what the feeder sends.
    assert!(NOTE_ITEM_BYTES + 16 * 1024 <= partnerit_feed::ITEM_LIMIT, "a note leaves room for the rest of its item");
    assert!(partnerit_feed::ITEM_LIMIT < partnerit_sync::MAX_ITEM_BYTES);

    let dir = tempfile::tempdir().unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let target = Target::host(HOST_A).unwrap();
    // Every second byte is a line break, which takes two bytes in a JSON line: the worst case of the size on the wire.
    let note = |k: usize| NoteInput { kind: NoteKind::Observation, text: format!("{}z", "a\n".repeat(k)), basis: "b".into(), author: "claude:conv-example".into(), refs: (0..30).map(|i| format!("service[unit-{i}]")).collect() };
    let refs_bytes: usize = note(0).refs.iter().map(|r| partnerit_kb::json_bytes(r)).sum();
    let k = (NOTE_ITEM_BYTES - refs_bytes - 6) / 3;
    let stored = kb.add_note(&target, None, &note(k)).unwrap();
    assert_eq!(stored.text.len(), 2 * k + 1, "the whole text is stored");
    assert_eq!(stored.refs.len(), 30, "with all its references");

    let Err(e) = kb.add_note(&target, None, &note(k + 1)) else { panic!("a note above the ceiling is refused") };
    let Error::TooBig { size, most, .. } = &e else { panic!("{e}") };
    assert!(*size > NOTE_ITEM_BYTES && *most == NOTE_ITEM_BYTES, "{e}");
    assert!(e.to_string().contains(&size.to_string()) && e.to_string().contains("Nothing was stored"), "{e}");
    assert_eq!(kb.last_change(), 1, "the refused note left no change");

    // The note goes through the feeder as it is, not as a stub that says it was withheld, and the server's intake accepts it.
    let (feeder, queue) = feeder_for(dir.path(), &kb, 1000);
    let report = feeder.pump_kb().unwrap();
    assert!(report.error.is_none() && report.warnings.is_empty(), "{report:?}");
    let sent = items(&queue, Stream::Kb);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].get("withheld").is_none());
    assert_eq!(sent[0]["note"]["text"].as_str().map(str::len), Some(2 * k + 1));
    assert_server_accepts(&queue, DEVICE);
}
