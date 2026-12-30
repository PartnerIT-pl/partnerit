//! The audit source against real logs written by `partnerit-audit`'s writer.

mod common;

use std::io::Write;

use common::*;
use partnerit_audit::{Context, Event};
use partnerit_feed::{AuditSource, Config, Error, Feeder, SecretAction, Sources, Warning};
use partnerit_sync::Stream;

fn feeder_for(dir: &std::path::Path, log: &std::path::Path, batch: usize) -> (Feeder, std::sync::Arc<partnerit_sync::Queue>) {
    let queue = queue_in(&dir.join("queue"));
    let sources = Sources { audit: Some(AuditSource { path: log.to_path_buf(), device_id: DEVICE.into() }), ..Sources::default() };
    let config = Config { audit_batch: batch, ..Config::default() };
    (Feeder::open_with(dir.join("feed"), queue.clone(), sources, config).unwrap(), queue)
}

#[test]
fn records_are_enqueued_in_order_with_the_chain_fields_and_a_second_pump_adds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=4 {
        call(&w, n);
    }
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    let report = feeder.pump_audit().unwrap();
    assert_eq!((report.enqueued, report.error.clone(), report.more), (4, None, false), "{report:?}");
    let all = items(&queue, Stream::Audit);
    assert_eq!(all.iter().map(|p| p["seq"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2, 3, 4]);
    // The record as the writer stored it: the chain fields are the writer's own.
    let first = &all[0];
    assert_eq!(first["prev"], partnerit_audit::chain::genesis_hash(DEVICE).as_str());
    assert_eq!(first["device"], DEVICE);
    assert_eq!(first["kind"], "tool_call_started");
    assert_eq!(first["data"]["tool"], "tmux_ssh_run");
    assert_eq!(all[1]["prev"], first["hash"]);
    assert_server_accepts(&queue, DEVICE);
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 0);
    assert_eq!(count(&queue, Stream::Audit), 4);
}

#[test]
fn the_batch_limit_bounds_one_call() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=7 {
        call(&w, n);
    }
    let (feeder, queue) = feeder_for(dir.path(), &log, 3);
    let r1 = feeder.pump_audit().unwrap();
    assert_eq!((r1.enqueued, r1.more), (3, true));
    let r2 = feeder.pump_audit().unwrap();
    assert_eq!((r2.enqueued, r2.more), (3, true));
    let r3 = feeder.pump_audit().unwrap();
    assert_eq!((r3.enqueued, r3.more), (1, false));
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_log_that_grows_is_followed_and_a_half_written_line_waits() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    call(&w, 1);
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 1);
    // A reader that meets a line the writer has not finished must stop before it: simulate the middle of an append
    // by writing half of the next record's line without its newline.
    call(&w, 2);
    let text = std::fs::read(&log).unwrap();
    let last_start = text[..text.len() - 1].iter().rposition(|b| *b == b'\n').unwrap() + 1;
    let (complete, tail) = text.split_at(text.len() - 1);
    assert_eq!(tail, b"\n");
    let cut = last_start + (complete.len() - last_start) / 2;
    let held = text[cut..].to_vec();
    let file = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
    file.set_len(cut as u64).unwrap();
    drop(file);
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 0, "the unfinished line is not read");
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(&held).unwrap();
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 1, "it is read when it is complete");
    call(&w, 3);
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 1);
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_cursor_that_no_longer_matches_the_file_is_an_error_and_nothing_more_is_enqueued() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    for n in 1..=3 {
        call(&w, n);
    }
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 3);
    drop(feeder);
    drop(w);
    // The log is replaced by another one of the same device: the records have other hashes.
    std::fs::remove_file(&log).unwrap();
    let w = audit_writer(&log, DEVICE);
    for n in 11..=16 {
        call(&w, n);
    }
    let sources = Sources { audit: Some(AuditSource { path: log.clone(), device_id: DEVICE.into() }), ..Sources::default() };
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), sources).unwrap();
    let report = feeder.pump_audit().unwrap();
    assert_eq!(report.enqueued, 0);
    assert!(matches!(report.error, Some(Error::AuditMismatch { seq: 3, .. })), "{:?}", report.error);
    assert_eq!(count(&queue, Stream::Audit), 3, "nothing was enqueued after the mismatch");
    // A file that ends before the cursor, and a file that is gone, are reported the same way.
    std::fs::write(&log, b"").unwrap();
    assert!(matches!(feeder.pump_audit().unwrap().error, Some(Error::AuditMismatch { .. })));
    std::fs::remove_file(&log).unwrap();
    assert!(matches!(feeder.pump_audit().unwrap().error, Some(Error::AuditMismatch { .. })));
}

#[test]
fn a_record_larger_than_an_item_becomes_a_stub_that_keeps_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    call(&w, 1);
    let big = "ls -l /tmp ".repeat(25_000);
    assert!(big.len() > partnerit_feed::ITEM_LIMIT);
    w.append(&Context::default(), Event::ApprovalRequested { approval_id: "ap-1".into(), command: big, impact_summary: "none".into(), menu: None }).unwrap();
    call(&w, 3);
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    let report = feeder.pump_audit().unwrap();
    assert_eq!((report.enqueued, report.error.clone()), (3, None));
    assert!(matches!(report.warnings.as_slice(), [Warning::Oversized { stream: "audit", id, bytes }] if id == "seq 2" && *bytes > partnerit_feed::ITEM_LIMIT), "{:?}", report.warnings);
    let all = items(&queue, Stream::Audit);
    assert_eq!(all[1]["seq"], 2);
    assert_eq!(all[1]["kind"], "approval_requested");
    assert_eq!(all[1]["data"], serde_json::json!({}));
    assert_eq!(all[1]["withheld"]["reason"], "oversized");
    // The server's chain rule sees no gap: the stub keeps prev and hash of the real record.
    assert_eq!(all[2]["prev"], all[1]["hash"]);
    assert_server_accepts(&queue, DEVICE);
    assert!(std::fs::read_to_string(&log).unwrap().contains("ls -l /tmp"), "the full record stays in the local file");
}

#[test]
fn a_secret_that_survives_the_writer_is_reported_by_rule_and_the_record_is_withheld() {
    // The writer redacts; to get a secret into the log the line is written by hand with a valid chain, the way a
    // defect in the writer or an older writer would have done.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let secret = fake_token();
    let mut prev = partnerit_audit::chain::genesis_hash(DEVICE);
    let mut out = String::new();
    for seq in 1..=2u64 {
        let summary = if seq == 2 { format!("curl -H token {secret}") } else { "uptime".to_string() };
        let body = format!(
            "{{\"v\":1,\"seq\":{seq},\"prev\":\"{prev}\",\"ts\":\"2026-12-08T10:00:00.000Z\",\"device\":\"{DEVICE}\",\"user\":null,\"conversation\":null,\"system\":null,\"host\":null,\"session\":null,\"kind\":\"tool_call_started\",\"data\":{{\"arguments_summary\":\"{summary}\",\"call_id\":\"c{seq}\",\"tool\":\"t\"}}"
        );
        let (line, hash) = partnerit_audit::chain::seal(&body);
        out.push_str(&line);
        out.push('\n');
        prev = hash;
    }
    std::fs::write(&log, out).unwrap();
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    let report = feeder.pump_audit().unwrap();
    assert_eq!((report.enqueued, report.error.clone()), (2, None));
    let secret_warnings: Vec<_> = report.warnings.iter().filter(|w| matches!(w, Warning::Secret { .. })).collect();
    assert_eq!(secret_warnings.len(), 1);
    let Warning::Secret { stream: "audit", id, rule, action: SecretAction::Withheld } = secret_warnings[0] else { panic!("{secret_warnings:?}") };
    assert_eq!(id, "seq 2");
    assert!(rule.starts_with("text.secret."), "{rule}");
    let stored = queue.items_after(Stream::Audit, 0, 10).unwrap();
    assert!(stored.iter().all(|i| !i.payload.contains(&secret)), "the secret is in no queued payload");
    assert!(!format!("{report:?}").contains(&secret), "nor in the report");
    let all = items(&queue, Stream::Audit);
    assert_eq!(all[1]["withheld"]["rule"], rule.as_str());
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn a_secret_in_a_free_text_field_never_reaches_the_queue_and_its_detection_record_does() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = audit_writer(&log, DEVICE);
    let secret = fake_token();
    w.append(&Context::default(), Event::ToolCallStarted { tool: "t".into(), call_id: "c1".into(), arguments_summary: format!("deploy with {secret}") }).unwrap();
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    let report = feeder.pump_audit().unwrap();
    // The record and its `secret_detected` companion: two items, and the clean writer output gives no warning.
    assert_eq!((report.enqueued, report.warnings.len()), (2, 0), "{:?}", report.warnings);
    let all = items(&queue, Stream::Audit);
    assert_eq!(all[1]["kind"], "secret_detected");
    assert!(queue.items_after(Stream::Audit, 0, 10).unwrap().iter().all(|i| !i.payload.contains(&secret)));
    assert_server_accepts(&queue, DEVICE);
}

#[test]
fn the_fragment_of_a_torn_line_is_passed_over() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    {
        let w = audit_writer(&log, DEVICE);
        call(&w, 1);
    }
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b"{\"v\":1,\"seq\":2,\"prev\":\"abc").unwrap();
    // The writer recovers the torn tail with a separator and a `log_recovered` record.
    let w = audit_writer(&log, DEVICE);
    call(&w, 3);
    let (feeder, queue) = feeder_for(dir.path(), &log, 100);
    let report = feeder.pump_audit().unwrap();
    assert_eq!(report.error, None);
    assert!(report.warnings.contains(&Warning::AuditSkippedLines { count: 1 }), "{:?}", report.warnings);
    let kinds: Vec<_> = items(&queue, Stream::Audit).iter().map(|p| p["kind"].as_str().unwrap().to_string()).collect();
    assert_eq!(kinds, ["tool_call_started", "log_recovered", "tool_call_started"]);
    assert_server_accepts(&queue, DEVICE);
}
