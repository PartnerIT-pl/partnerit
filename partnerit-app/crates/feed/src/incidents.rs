//! The incidents source: [`QueueSink`], an [`IncidentSink`] that puts every incident into the `incidents` stream and
//! then hands it on to the sink it wraps (the audit record of work package 6.2 is still written).
//!
//! Items:
//!
//! - `kind: "incident"`: the incident record as it is (`id, who, where, detected_at, route, rule, secret_type, marker,
//!   location, reached, state, correlation, occurrences, format`, and where they are known `agent_tool, subject, excerpt,
//!   excerpt_missing, sent_with_consent`) with `v` and `incident_id` (the server's index needs that
//!   name; it is the same as `id`) added. The record never holds the secret, a part of it or its length; its `excerpt` and
//!   `subject` are redacted texts (`partnerit-secrets`, `evidence.rs`). The original text is held by the store alone.
//! - `kind: "incident_state"`: a person's decision, from [`QueueSink::record_state`]: `incident_id` and `state`
//!   (`{"state":"confirmed"|"dismissed","by":…,"at":…}`), or the decision taken back, from [`QueueSink::record_reopened`]
//!   (`{"state":"open","by":…,"at":…}`: who took it back and when). The newest of these items is the incident's state, also
//!   on a server of an earlier version.
//!
//! There is no cursor: each incident reaches the sink once, and a repeated state item says the same again. An incident whose
//! value was later sent to the model with the person's consent is sent a second time ([`QueueSink::record_updated`]), whole, with
//! `reached.model` `yes` and `sent_with_consent` `{by, at}`: the server takes the newer record in place of the older one and
//! keeps the decision, also a server that does not know the field (`server/lib/models/incidents.ts`).
//! An incident holds no detected secret by construction. Its free text (`agent_tool`, `subject`, `excerpt`) and the names that a
//! tool chose (`location.field`, `location.origin.tool`) are scanned all the
//! same: where something is found, that text is left out of the item, and the incident goes. The server's own check still looks
//! at every item. The names are cut at [`NAME_LIMIT`] characters, and the free text is left out of an item that would be too
//! large with it.
//!
//! If the queue refuses the item (disk full, an oversized record), the incident is **still handed on** and the failure
//! is kept for [`QueueSink::take_failures`]; nothing is lost silently on the application's side.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

use partnerit_secrets::{scan, Detected, Incident, IncidentSink, Missing, State};
use partnerit_sync::{Queue, Stream};
use serde_json::{json, Value};

use crate::{
    error::{Error, Result},
    guard::{admit, size_of, ITEM_LIMIT},
};

/// Characters kept of a name that a tool chose (the key of its result can be as long as the result).
const NAME_LIMIT: usize = 200;

/// Failures kept at most; the counter goes on.
const KEPT_FAILURES: usize = 100;

pub struct QueueSink {
    queue: Arc<Queue>,
    inner: Arc<dyn IncidentSink>,
    failed: AtomicU64,
    failures: Mutex<Vec<String>>,
}

impl QueueSink {
    pub fn new(queue: Arc<Queue>, inner: Arc<dyn IncidentSink>) -> QueueSink {
        QueueSink { queue, inner, failed: AtomicU64::new(0), failures: Mutex::new(Vec::new()) }
    }

    /// The payload of an incident item.
    pub fn incident_payload(incident: &Incident) -> Value {
        let mut payload = serde_json::to_value(incident).expect("an incident serialises");
        // The server refuses an item in which it finds a secret, the whole incident with it. The free text goes instead. Only
        // that text is looked at: the names and the keyed hash beside it can look like a secret to a rule.
        let has_secret = |t: Option<&str>| t.is_some_and(|t| !scan(t).is_empty());
        if let Some(m) = payload.as_object_mut() {
            if has_secret(incident.agent_tool.as_deref()) {
                m.remove("agent_tool");
            }
            if has_secret(incident.subject.as_ref().map(|s| s.text.as_str())) {
                m.remove("subject");
            }
            if has_secret(incident.excerpt.as_ref().map(|e| e.text.as_str())) {
                m.remove("excerpt");
                m.insert("excerpt_missing".into(), json!(Missing::Unreliable));
            }
        }
        // `null` is a field that is not known; the name of a tool has no such value.
        let name = |v: &mut Value, instead: Value| {
            if let Some(t) = v.as_str() {
                *v = if has_secret(Some(t)) { instead } else { json!(t.chars().take(NAME_LIMIT).collect::<String>()) };
            }
        };
        if let Some(field) = payload.pointer_mut("/location/field") {
            name(field, Value::Null);
        }
        if let Some(tool) = payload.pointer_mut("/location/origin/tool") {
            name(tool, json!("unknown"));
        }
        if let Some(m) = payload.as_object_mut().filter(|m| m.values().map(size_of).sum::<usize>() > ITEM_LIMIT) {
            if m.remove("excerpt").is_some() {
                m.insert("excerpt_missing".into(), json!(Missing::Unreliable));
            }
            m.remove("subject");
            m.remove("agent_tool");
        }
        if let Some(m) = payload.as_object_mut() {
            m.insert("v".into(), json!(1));
            m.insert("kind".into(), json!("incident"));
            m.insert("incident_id".into(), json!(incident.id));
        }
        payload
    }

    /// Enqueues the record of an incident that changed after it was sent (module documentation). Returns the item's number.
    pub fn record_updated(&self, incident: &Incident) -> Result<u64> {
        self.enqueue(&incident.id, &Self::incident_payload(incident))
    }

    /// Enqueues the decision of a person about an incident (what `Incident::confirm` and `Incident::dismiss` set).
    /// Returns the item's number. The incident panel calls this after it changed the state.
    pub fn record_state(&self, incident_id: &str, state: &State) -> Result<u64> {
        let payload = json!({"v": 1, "kind": "incident_state", "incident_id": incident_id, "state": state});
        self.enqueue(incident_id, &payload)
    }

    /// Enqueues that a person took the decision about an incident back, which is open again. Returns the item's number.
    pub fn record_reopened(&self, incident_id: &str, by: &str, at: &str) -> Result<u64> {
        let payload = json!({"v": 1, "kind": "incident_state", "incident_id": incident_id, "state": {"state": "open", "by": by, "at": at}});
        self.enqueue(incident_id, &payload)
    }

    /// How many items the queue refused so far.
    pub fn failure_count(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    /// The messages of the failures since the last call (the last [`KEPT_FAILURES`] of them).
    pub fn take_failures(&self) -> Vec<String> {
        std::mem::take(&mut *self.failures.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn enqueue(&self, id: &str, payload: &Value) -> Result<u64> {
        let result = (|| {
            admit(Stream::Incidents, id, payload)?;
            let bytes = size_of(payload);
            if bytes > ITEM_LIMIT {
                return Err(Error::Queue(format!("the incident item is {bytes} bytes, more than one queue item may hold")));
            }
            Ok(self.queue.enqueue(Stream::Incidents, payload)?)
        })();
        if let Err(e) = &result {
            self.failed.fetch_add(1, Ordering::Relaxed);
            let mut kept = self.failures.lock().unwrap_or_else(|p| p.into_inner());
            if kept.len() >= KEPT_FAILURES {
                kept.remove(0);
            }
            kept.push(format!("incident {id}: {e}"));
        }
        result
    }
}

impl IncidentSink for QueueSink {
    fn record(&self, incident: Incident) {
        self.record_detected(incident.into());
    }

    /// The original text goes to the wrapped sink (the store of this core) and never into the queue.
    fn record_detected(&self, detected: Detected) {
        let _ = self.enqueue(&detected.incident.id, &Self::incident_payload(&detected.incident));
        self.inner.record_detected(detected);
    }

    /// The incidents of one carrier: an item for each, and one call of the wrapped sink, which writes them together.
    fn record_all(&self, detected: Vec<Detected>) {
        for d in &detected {
            let _ = self.enqueue(&d.incident.id, &Self::incident_payload(&d.incident));
        }
        self.inner.record_all(detected);
    }
}
