//! The knowledge-base source: the change list of `partnerit-kb` (`Kb::changes_since`), one item of the `kb` stream each.
//!
//! A change is passed through as `serde_json::to_value(change)`: `seq, at, system_id, kind` and the fields of the
//! kind (`fact_id` or `document_id`, ...). It already satisfies the server's index rule (`partnerit-kb`'s `changes` module
//! says so and tests it). Only two things can change it:
//!
//! - the last check finds a secret in a string (the knowledge base redacts, so that is a defect): the string is
//!   replaced by its marker, the rule is reported, the item goes on (a fact that is in the base must reach the
//!   server; its value is the marker there too);
//! - the item is larger than [`ITEM_LIMIT`]: it becomes a stub with `seq, at, system_id, kind, fact_id,
//!   document_id, host_id` and `"withheld":{"reason":"oversized","bytes":N}`.

use std::sync::Arc;

use partnerit_kb::{ChangeEvent, Kb};
use partnerit_sync::{Queue, Stream};
use partnerit_systems::Registry;
use serde_json::{json, Map, Value};

use crate::{
    cursor::{KbCursor, ListCursor},
    error::{Error, SecretAction, Warning},
    feeder::SourceReport,
    guard::{admit, find_secret, redact, size_of, ITEM_LIMIT},
};

pub(crate) fn pump(queue: &Queue, kb: &Arc<Kb>, registry: Option<&Arc<Registry>>, cur: &mut KbCursor, limit: usize, hold: bool, rep: &mut SourceReport) {
    let after = cur.read_after(!hold);
    if kb.last_change() <= after {
        return;
    }
    let mut changes = match kb.changes_since(after) {
        Ok(c) => c,
        Err(e) => {
            rep.error = Some(Error::Kb(e.to_string()));
            return;
        }
    };
    changes.retain(|c| cur.waits(c.seq));
    // Read after the changes: a record is in the registry before anything is written about it here.
    let others = registry.filter(|_| hold).map(|r| r.other_kinds()).unwrap_or_default();
    rep.more = changes.len() > limit;
    for change in changes.into_iter().take(limit) {
        if record_of(&change.event).is_some_and(|h| others.contains_key(h)) {
            cur.hold(change.seq);
            continue;
        }
        let id = format!("seq {}", change.seq);
        let mut payload = match serde_json::to_value(&change) {
            Ok(v) => v,
            Err(e) => {
                rep.error = Some(Error::Kb(e.to_string()));
                return;
            }
        };
        let redacted = redact(&mut payload);
        if let Some(first) = redacted.first() {
            rep.warnings.push(Warning::Secret { stream: "kb", id: id.clone(), rule: first.rule.to_string(), action: SecretAction::Redacted });
        }
        if let Some(rule) = find_secret(&payload) {
            // Redaction left something the check still finds (a key and value that are in different strings).
            payload = stub(&payload, json!({"reason": "secret", "rule": rule}));
            rep.warnings.push(Warning::Secret { stream: "kb", id: id.clone(), rule: rule.to_string(), action: SecretAction::Withheld });
        }
        let bytes = size_of(&payload);
        if bytes > ITEM_LIMIT {
            payload = stub(&payload, json!({"reason": "oversized", "bytes": bytes}));
            rep.warnings.push(Warning::Oversized { stream: "kb", id: id.clone(), bytes });
        }
        if let Err(e) = admit(Stream::Kb, &id, &payload) {
            rep.error = Some(e);
            rep.more = false;
            return;
        }
        match queue.enqueue(Stream::Kb, &payload) {
            Ok(n) => {
                cur.sent(change.seq);
                cur.queued = n;
                rep.last_number = n;
                rep.enqueued += 1;
            }
            Err(e) => {
                rep.error = Some(e.into());
                rep.more = false;
                return;
            }
        }
    }
}

/// The record of the registry a change is about: a fact's, or the one whose document or notes it changes.
fn record_of(event: &ChangeEvent) -> Option<&str> {
    match event {
        ChangeEvent::FactAdded { host_id, .. }
        | ChangeEvent::FactSuperseded { host_id, .. }
        | ChangeEvent::FactGone { host_id, .. }
        | ChangeEvent::AgentFactAdded { host_id, .. }
        | ChangeEvent::HostPlaced { host_id, .. } => Some(host_id),
        ChangeEvent::NoteAdded { document_id, .. } | ChangeEvent::DocumentRegenerated { document_id, .. } | ChangeEvent::SystemPurged { document_id } => document_id.strip_prefix("host:"),
    }
}

fn stub(full: &Value, withheld: Value) -> Value {
    let mut out = Map::new();
    for key in ["seq", "at", "system_id", "kind", "fact_id", "document_id", "host_id"] {
        if let Some(v) = full.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    out.insert("withheld".into(), withheld);
    Value::Object(out)
}
