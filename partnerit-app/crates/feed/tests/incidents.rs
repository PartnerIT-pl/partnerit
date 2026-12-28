//! The incidents source: `QueueSink`.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use partnerit_audit::{ConversationId, Reach, Reached};
use partnerit_feed::QueueSink;
use partnerit_secrets::{Incident, IncidentSink, Location, Origin, Route, SecretFormat, State, Where, Who};
use partnerit_sync::Stream;

#[derive(Default)]
struct Recording(Mutex<Vec<String>>);

impl IncidentSink for Recording {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident.id);
    }
}

fn incident(id: &str) -> Incident {
    Incident {
        id: id.to_string(),
        who: Who { user: Some("user-fake".into()), conversation: Some(ConversationId::native("conv-fake").unwrap()) },
        where_: Where { system: Some("system-fake".into()), host: Some("host-fake".into()), session: Some("sess-fake".into()) },
        detected_at: "2026-12-08T10:00:00.000Z".into(),
        route: Route::ToolResult,
        rule: "text.secret.github.token".into(),
        secret_type: "github-token".into(),
        marker: Some("[REDACTED:github-token:1]".into()),
        location: Location { origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "call-1".into() }, field: Some("output".into()), line: Some(3), offset: Some(10) },
        reached: Reached { model: Reach::No, host: Reach::Unknown, disk: Reach::No },
        state: State::Open,
        correlation: None,
        occurrences: 2,
        format: SecretFormat::Valid,
        agent_tool: None,
        subject: None,
        excerpt: None,
        excerpt_missing: None,
        command: None,
        sent_with_consent: None,
    }
}

/// One result with many secrets: one write of the store, an item of the queue and an audit record for each incident.
#[test]
fn the_incidents_of_one_result_go_on_together() {
    use partnerit_audit::{SystemClock, Writer, WriterConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let log = dir.path().join("audit.jsonl");
    let writer = Arc::new(Writer::open(&log, WriterConfig { device_id: "device-fake".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let store = Arc::new(partnerit_secrets::IncidentStore::open(dir.path().join("incidents.json"), Some(writer)).unwrap());
    // The listener is called once for each write.
    let writes = Arc::new(AtomicUsize::new(0));
    let w = writes.clone();
    store.set_listener(move || {
        w.fetch_add(1, Ordering::SeqCst);
    });
    let sink = QueueSink::new(queue.clone(), store.clone());
    sink.record_all((0..101).map(|n| incident(&format!("inc-fake-{n}")).into()).collect());
    assert_eq!((writes.load(Ordering::SeqCst), store.len()), (1, 101));
    let ids: Vec<String> = items(&queue, Stream::Incidents).iter().map(|i| i["incident_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids, (0..101).map(|n| format!("inc-fake-{n}")).collect::<Vec<_>>());
    let records = std::fs::read_to_string(&log).unwrap();
    assert_eq!(records.lines().filter(|l| l.contains("\"kind\":\"secret_detected\"")).count(), 101);
}

#[test]
fn an_incident_is_enqueued_and_then_forwarded() {
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let inner = Arc::new(Recording::default());
    let sink = QueueSink::new(queue.clone(), inner.clone());
    sink.record(incident("inc-fake-1"));
    sink.record(incident("inc-fake-2"));
    assert_eq!(*inner.0.lock().unwrap(), ["inc-fake-1", "inc-fake-2"]);
    let all = items(&queue, Stream::Incidents);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0]["format"], "valid");
    let first = &all[0];
    assert_eq!(first["kind"], "incident");
    assert_eq!(first["incident_id"], "inc-fake-1");
    assert_eq!(first["id"], "inc-fake-1");
    assert_eq!(first["rule"], "text.secret.github.token");
    assert_eq!(first["route"], "tool_result");
    assert_eq!(first["state"], serde_json::json!({"state": "open"}));
    assert_eq!(first["occurrences"], 2);
    assert_eq!(first["reached"]["host"], "unknown");
    assert_server_accepts(&queue, DEVICE);
    assert_eq!(sink.failure_count(), 0);
}

#[test]
fn a_state_change_is_a_new_item_that_names_the_incident() {
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let sink = QueueSink::new(queue.clone(), Arc::new(Recording::default()));
    sink.record(incident("inc-fake-1"));
    sink.record(incident("inc-fake-2"));
    let mut dismissed = incident("inc-fake-2");
    dismissed.dismiss("user-fake", time_fake()).unwrap();
    let number = sink.record_state("inc-fake-2", &dismissed.state).unwrap();
    assert_eq!(number, 3);
    let all = items(&queue, Stream::Incidents);
    assert_eq!(all[2]["kind"], "incident_state");
    assert_eq!(all[2]["incident_id"], "inc-fake-2");
    assert_eq!(all[2]["state"]["state"], "dismissed");
    assert_eq!(all[2]["state"]["by"], "user-fake");
    assert!(all[2]["state"]["at"].as_str().unwrap().starts_with("2026-12-08T"));
    assert_server_accepts(&queue, DEVICE);
    // The same decision twice gives byte-identical payloads.
    sink.record_state("inc-fake-2", &dismissed.state).unwrap();
    let raw = queue.items_after(Stream::Incidents, 3, 10).unwrap();
    assert_eq!(raw[0].sha256, queue.items_after(Stream::Incidents, 2, 1).unwrap()[0].sha256);
    // Taken back: the incident is open again, by a person.
    sink.record_reopened("inc-fake-2", "user-fake", "2026-12-08T10:01:00.000Z").unwrap();
    let last = items(&queue, Stream::Incidents).pop().unwrap();
    assert_eq!((&last["kind"], &last["state"]["state"], &last["state"]["by"]), (&"incident_state".into(), &"open".into(), &"user-fake".into()));
    assert_server_accepts(&queue, DEVICE);
}

/// An incident whose value was sent with consent goes to the server once more, whole.
#[test]
fn a_changed_incident_is_queued_again_with_the_consent() {
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let sink = QueueSink::new(queue.clone(), Arc::new(Recording::default()));
    let mut i = incident("inc-fake-1");
    sink.record(i.clone());
    assert!(i.send_with_consent("user-fake", time_fake()));
    sink.record_updated(&i).unwrap();
    let all = items(&queue, Stream::Incidents);
    assert!(all[0].get("sent_with_consent").is_none() && all[0]["reached"]["model"] == "no");
    assert_eq!((&all[1]["kind"], &all[1]["incident_id"], &all[1]["reached"]["model"]), (&"incident".into(), &"inc-fake-1".into(), &"yes".into()));
    assert_eq!(all[1]["sent_with_consent"], serde_json::json!({"by": "user-fake", "at": "2026-12-08T10:00:00.000Z"}));
    assert_server_accepts(&queue, DEVICE);
}

fn time_fake() -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(1_796_724_000).unwrap() // 2026-12-08T10:00:00Z
}

#[test]
fn a_queue_that_refuses_does_not_lose_the_incident_for_the_inner_sink() {
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let inner = Arc::new(Recording::default());
    let sink = QueueSink::new(queue.clone(), inner.clone());
    // An identifier that the server's intake would refuse (over 200 characters) is not enqueued; the incident still
    // reaches the inner sink, and the failure is kept.
    let long = "x".repeat(201);
    sink.record(incident(&long));
    assert_eq!(inner.0.lock().unwrap().len(), 1);
    assert_eq!(count(&queue, Stream::Incidents), 0);
    assert_eq!(sink.failure_count(), 1);
    let failures = sink.take_failures();
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("incident_id"), "{failures:?}");
    assert!(sink.take_failures().is_empty());
    // An item larger than the queue accepts fails the same way: reported, forwarded.
    let mut huge = incident("inc-fake-9");
    huge.rule = "r".repeat(300_000);
    sink.record(huge);
    assert_eq!(inner.0.lock().unwrap().last().unwrap(), "inc-fake-9");
    assert_eq!(sink.failure_count(), 2);
    assert_eq!(count(&queue, Stream::Incidents), 0);
    // A decision for an incident without a usable identifier is an error value, not a panic.
    assert!(sink.record_state("", &State::Open).is_err());
}

#[test]
fn the_redacted_text_is_queued_and_a_text_with_a_secret_is_not() {
    use partnerit_secrets::{Excerpt, Span, Subject, SubjectKind};
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let sink = QueueSink::new(queue.clone(), Arc::new(Recording::default()));
    let excerpt = |text: &str| Some(Excerpt { text: text.into(), marker: Span { start: 2, end: 27 }, first_line: 4, cut_start: false, cut_end: true });
    let mut i = incident("inc-fake-1");
    i.agent_tool = Some("Read".into());
    i.subject = Some(Subject { kind: SubjectKind::File, text: "/w/notes.txt".into() });
    i.excerpt = excerpt("T=[REDACTED:github-token:1]");
    sink.record(i.clone());
    // Only a defect in the redaction could make this one; the incident goes without its texts.
    i.id = "inc-fake-2".into();
    i.excerpt = excerpt(&format!("T={}", fake_token()));
    sink.record(i);
    let all = items(&queue, Stream::Incidents);
    assert_eq!(all[0]["excerpt"], serde_json::json!({"text": "T=[REDACTED:github-token:1]", "marker": {"start": 2, "end": 27}, "first_line": 4, "cut_start": false, "cut_end": true}));
    assert_eq!((&all[0]["agent_tool"], &all[0]["subject"]), (&"Read".into(), &serde_json::json!({"kind": "file", "text": "/w/notes.txt"})));
    assert!(all[0].get("excerpt_missing").is_none());
    assert!(all[1].get("excerpt").is_none() && all[1].get("subject") == all[0].get("subject"));
    assert_eq!((&all[1]["excerpt_missing"], &all[1]["rule"]), (&"unreliable".into(), &"text.secret.github.token".into()));
    assert!(!all[1].to_string().contains(&fake_token()[4..]));
    assert_server_accepts(&queue, DEVICE);
}

/// A tool chooses the keys of its result, so a key can hold a secret or be as long as the result.
#[test]
fn the_names_a_tool_chose_are_checked_and_cut() {
    let dir = tempfile::tempdir().unwrap();
    let queue = queue_in(dir.path());
    let sink = QueueSink::new(queue.clone(), Arc::new(Recording::default()));
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let mut secret = incident("inc-fake-1");
    secret.location.field = Some(format!("accounts.{token}"));
    secret.location.origin = Origin::ToolCall { tool: format!("mcp__{token}"), call_id: "call-1".into() };
    sink.record(secret);
    let mut long = incident("inc-fake-2");
    long.location.field = Some("k".repeat(2_000_000));
    sink.record(long);
    let mut wordy = incident("inc-fake-3");
    wordy.agent_tool = Some("Read ".repeat(100_000));
    sink.record(wordy);
    assert_eq!(sink.take_failures(), Vec::<String>::new());
    let all = items(&queue, Stream::Incidents);
    assert_eq!(all.len(), 3);
    assert!(!all[0].to_string().contains(&token));
    assert_eq!((&all[0]["location"]["field"], &all[0]["location"]["origin"]["tool"], &all[0]["location"]["origin"]["call_id"]), (&serde_json::Value::Null, &"unknown".into(), &"call-1".into()));
    assert_eq!(all[1]["location"]["field"].as_str().unwrap().len(), 200);
    assert!(all[2].get("agent_tool").is_none() && all[2]["location"]["field"] == "output");
    assert_server_accepts(&queue, DEVICE);
}
