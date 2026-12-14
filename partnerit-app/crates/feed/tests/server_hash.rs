//! The fixture the server's unit test (`partnerit-server/tests/sync-unit.ts`) recomputes record hashes from.
//!
//! Records made by the real audit writer (fixed clock, every context field set, odd strings in `data`) travel the real
//! path: the log file, the feeder (parse, enqueue), the queue. The fixture holds the queue's payload texts, one per
//! line, exactly the bytes the uploader sends. Run with `PARTNERIT_REGEN_FIXTURE=1` to rewrite it; otherwise the test
//! fails when the writer or the feeder produces anything else, so the fixture cannot go stale unnoticed.

mod common;

use std::{path::PathBuf, sync::Arc};

use common::*;
use partnerit_audit::{Clock, Context, ConversationId, Event, Writer, WriterConfig};
use partnerit_feed::{AuditSource, Feeder, Sources};
use partnerit_secrets::AuditRedactor;
use partnerit_sync::Stream;
use serde_json::json;
use time::OffsetDateTime;

struct Fixed(i64);

impl Clock for Fixed {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0).unwrap()
    }
}

#[test]
fn records_of_the_real_writer_as_the_queue_holds_them() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = Writer::open(&log, WriterConfig { device_id: DEVICE.into() }, Arc::new(AuditRedactor), Arc::new(Fixed(1_796_000_000))).unwrap();
    let ctx = Context {
        user_id: Some("user-fake".into()),
        conversation: Some(ConversationId::native("conv-fake").unwrap()),
        system_id: Some("system-fake".into()),
        host_id: Some("host-fake".into()),
        session_key: Some("sess-fake".into()),
    };
    w.append(&ctx, Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: "call-1".into(), arguments_summary: "uptime".into() }).unwrap();
    w.append(&Context::default(), Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: "call-2".into(), arguments_summary: "no context".into() }).unwrap();
    let odd = json!({
        "text": "echo \"zażółć\" \\ \t\n\r\u{1} \u{7f} \u{2028} 日本 😀 </script>",
        "zeta": [1, -2, 3.5, true, null, {"b": 1, "a": 2}],
        "Alpha": {"y": "é", "x": ""},
        "10": 1,
        "big": 9_007_199_254_740_991u64,
    });
    w.append(&ctx, Event::Unknown { kind: "web_probe".into(), data: odd }).unwrap();
    drop(w);

    let queue = queue_in(&dir.path().join("queue"));
    let sources = Sources { audit: Some(AuditSource { path: log, device_id: DEVICE.into() }), ..Sources::default() };
    let feeder = Feeder::open(dir.path().join("feed"), queue.clone(), sources).unwrap();
    assert_eq!(feeder.pump_audit().unwrap().enqueued, 3);
    let mut text = String::new();
    for item in queue.items_after(Stream::Audit, 0, 100).unwrap() {
        text.push_str(&item.payload);
        text.push('\n');
    }

    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../partnerit-server/tests/fixtures/audit-feed.jsonl");
    if std::env::var_os("PARTNERIT_REGEN_FIXTURE").is_some() {
        std::fs::write(&fixture, &text).unwrap();
    }
    // Compared as JSON values, line by line: the key order of a payload depends on the build (serde_json's
    // `preserve_order` is on when another crate of the same build enables it, as in the window), while the hash is
    // computed over the canonical form and the server parses the line, so only the values have to match.
    let parse = |t: &str| t.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).collect::<Vec<_>>();
    assert_eq!(parse(&text), parse(&std::fs::read_to_string(&fixture).unwrap()), "the fixture differs; regenerate it with PARTNERIT_REGEN_FIXTURE=1");
}
