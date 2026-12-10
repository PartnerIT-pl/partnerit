//! Helpers of the integration tests. All identifiers and values are fake.
#![allow(dead_code)]

use std::{path::Path, sync::Arc};

use partnerit_audit::{Context, Event, SystemClock, Writer, WriterConfig};
use partnerit_secrets::AuditRedactor;
use partnerit_sync::{Queue, Stream};
use serde_json::Value;

pub const DEVICE: &str = "device-fake-1";

/// A token-shaped value that the secret detector reports, assembled at run time so that the repository holds no
/// secret-shaped literal.
pub fn fake_token() -> String {
    let mut s = String::from("gh");
    s.push_str("p_");
    for i in 0..36u8 {
        s.push(char::from(if i % 3 == 0 { b'A' + i % 26 } else if i % 3 == 1 { b'a' + (i * 7) % 26 } else { b'0' + i % 10 }));
    }
    s
}

pub fn queue_in(dir: &Path) -> Arc<Queue> {
    Arc::new(Queue::open(dir).expect("open the queue"))
}

pub fn audit_writer(path: &Path, device: &str) -> Writer {
    Writer::open(path, WriterConfig { device_id: device.to_string() }, Arc::new(AuditRedactor), Arc::new(SystemClock)).expect("open the audit writer")
}

pub fn call(w: &Writer, n: usize) {
    w.append(&Context::default(), Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: format!("call-{n}"), arguments_summary: format!("uptime {n}") }).unwrap();
}

/// Every item of a stream, parsed, oldest first.
pub fn items(queue: &Queue, stream: Stream) -> Vec<Value> {
    queue.items_after(stream, 0, 100_000).unwrap().into_iter().map(|i| serde_json::from_str(&i.payload).unwrap()).collect()
}

pub fn count(queue: &Queue, stream: Stream) -> u64 {
    queue.counts_of(stream).unwrap().queued
}

/// What the server's intake needs of every item of every stream (`indexOf` of `sync.ts`), checked on the items of the
/// queue; and the audit chain rule (`checkLink`): each item's `prev` is the hash of the one before (the genesis value
/// for the first) and its `device` is the device.
pub fn assert_server_accepts(queue: &Queue, device: &str) {
    for stream in Stream::ALL {
        let all = queue.items_after(stream, 0, 100_000).unwrap();
        let mut last_hash: Option<String> = None;
        for item in all {
            let payload: Value = serde_json::from_str(&item.payload).unwrap();
            partnerit_feed::check_index(stream, &payload).unwrap_or_else(|e| panic!("{stream} item {}: {e}", item.number));
            assert!(item.payload.len() <= partnerit_feed::ITEM_LIMIT, "{stream} item {} is {} bytes", item.number, item.payload.len());
            if stream == Stream::Audit {
                let expected = last_hash.clone().unwrap_or_else(|| partnerit_audit::chain::genesis_hash(device));
                assert_eq!(payload["prev"], expected.as_str(), "audit item {}: the chain", item.number);
                assert_eq!(payload["device"], device);
                last_hash = payload["hash"].as_str().map(str::to_string);
            }
        }
    }
}

pub const HOST_A: &str = "11111111-1111-4111-8111-111111111111";
pub const SYSTEM: &str = "33333333-3333-4333-8333-333333333333";

/// Records every collector fixture of the knowledge base's `linux-handwritten` directory for `host`.
pub fn record_kb_fixture(kb: &partnerit_kb::Kb, host: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kb/tests/fixtures/linux-handwritten");
    for c in partnerit_kb::collectors().iter().filter(|c| c.platform == partnerit_kb::Platform::Linux) {
        if let Ok(output) = std::fs::read_to_string(dir.join(format!("{}.out", c.id))) {
            kb.record_run(host, &partnerit_kb::CollectorRun { collector: c.id.to_string(), output, exit_code: Some(0) }, None).unwrap();
        }
    }
}
