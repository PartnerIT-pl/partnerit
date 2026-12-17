//! The checks every payload passes before it is enqueued: the server's index rule, the size limit and the last check
//! for secrets.

use partnerit_secrets::{scan, RedactionContext};
use partnerit_sync::{Stream, MAX_ITEM_BYTES};
use serde_json::Value;

use crate::error::{Error, Result};

/// The largest payload the feeder enqueues, in bytes. The queue refuses more than [`MAX_ITEM_BYTES`]; the server
/// measures the payload again after parsing and serialising it itself, so a margin is left.
pub const ITEM_LIMIT: usize = MAX_ITEM_BYTES - 16 * 1024;

/// The server's `text()` of `server/lib/sync.ts`: a string of 1 to 200 characters (JavaScript counts UTF-16 units), or
/// a finite number, as text.
fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.is_empty() && s.encode_utf16().count() <= 200 => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A Rust copy of the server's `indexOf` (`partnerit-server/server/lib/sync.ts`), read from that file:
///
/// | stream | required | indexed |
/// |---|---|---|
/// | `audit` | nothing | `kind`, `seq` |
/// | `beads` | `database_id` | `kind` (default `event`), `database_id`, `seq` |
/// | `incidents` | `incident_id` | `kind`, `incident_id` |
/// | `kb` | `system_id`, and `fact_id` or `document_id` | `kind`, `system_id`, `fact_id` or `document_id` |
/// | `registry` | `kind`, and `host_id` or `system_id` | `kind`, `host_id` (else `system_id`), `system_id` of a host change |
///
/// A batch with one item that lacks a required field is refused as a whole with 400, and the uploader then blocks
/// the stream; so such an item must never be enqueued.
pub fn check_index(stream: Stream, payload: &Value) -> std::result::Result<(), String> {
    let get = |k: &str| text(payload.get(k));
    let need = |v: Option<String>, name: &str| v.map(|_| ()).ok_or_else(|| format!("\"{name}\" is missing, empty, longer than 200 characters or of the wrong type"));
    match stream {
        Stream::Audit => Ok(()),
        Stream::Beads => need(get("database_id"), "database_id"),
        Stream::Incidents => need(get("incident_id"), "incident_id"),
        Stream::Kb => {
            need(get("system_id"), "system_id")?;
            need(get("fact_id").or_else(|| get("document_id")), "fact_id or document_id")
        }
        Stream::Registry => {
            need(get("kind"), "kind")?;
            need(get("host_id").or_else(|| get("system_id")), "host_id or system_id")
        }
    }
}

/// Index check and size check, as the one gate before `Queue::enqueue`. `id` names the item in the error.
pub(crate) fn admit(stream: Stream, id: &str, payload: &Value) -> Result<()> {
    check_index(stream, payload).map_err(|reason| Error::Index { stream: stream.as_str(), id: id.to_string(), reason })?;
    Ok(())
}

pub(crate) fn size_of(payload: &Value) -> usize {
    serde_json::to_string(payload).map(|s| s.len()).unwrap_or(usize::MAX)
}

/// The identifier of the first rule that finds a secret in `payload`, or `None`. The serialised text is scanned (it
/// shows `"password": "…"` pairs of keys and values) and then every string on its own (it shows a multi-line value
/// without the JSON escapes).
pub(crate) fn find_secret(payload: &Value) -> Option<&'static str> {
    if let Ok(text) = serde_json::to_string(payload) {
        if let Some(hit) = scan(&text).first() {
            return Some(hit.rule().id());
        }
    }
    let mut found = None;
    walk(payload, &mut |s| {
        if found.is_none() {
            found = scan(s).first().map(|h| h.rule().id());
        }
    });
    found
}

fn walk(value: &Value, f: &mut dyn FnMut(&str)) {
    match value {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter().for_each(|v| walk(v, f)),
        Value::Object(map) => {
            for (k, v) in map {
                f(k);
                walk(v, f);
            }
        }
        _ => {}
    }
}

/// One string that was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Redacted {
    /// JSON pointer of the string in the payload.
    pub path: String,
    pub rule: &'static str,
}

/// Replaces every secret in the strings of `value` by its marker (`[REDACTED:<type>:<n>]`). One context for the whole
/// value, so the same secret has the same number in all of its fields; a context is made per item and the numbers
/// follow the order of appearance, so the same item always gives the same bytes.
pub(crate) fn redact(value: &mut Value) -> Vec<Redacted> {
    let mut ctx = RedactionContext::new().without_excerpts();
    let mut out = Vec::new();
    redact_in(value, &mut ctx, &mut String::new(), &mut out);
    out
}

fn redact_in(value: &mut Value, ctx: &mut RedactionContext, path: &mut String, out: &mut Vec<Redacted>) {
    match value {
        Value::String(s) => {
            let r = ctx.redact(s);
            if let Some(first) = r.hits.first() {
                out.push(Redacted { path: path.clone(), rule: first.rule.id() });
                *s = r.text;
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter_mut().enumerate() {
                let len = path.len();
                path.push_str(&format!("/{i}"));
                redact_in(v, ctx, path, out);
                path.truncate(len);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let len = path.len();
                path.push('/');
                path.push_str(&k.replace('~', "~0").replace('/', "~1"));
                redact_in(v, ctx, path, out);
                path.truncate(len);
            }
        }
        _ => {}
    }
}
