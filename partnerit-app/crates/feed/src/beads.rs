//! The Beads source: the event journals of the application's databases (one per system, one per area, the general
//! one), read with the pinned `bd` through `partnerit-beads`, as items of the `beads` stream.
//!
//! Items (all carry `database_id`, `scope`, `scope_id`, `prefix`, `project_id`, `seq`):
//!
//! - `kind: "event"`: one journal record: `ts, op, issue_id, actor, record` (the record is what `bd events tail`
//!   printed, with the issue as it was after the change);
//! - after a lost continuity (a [`partnerit_beads::JournalBreak`], or a database seen for the first time whose journal start
//!   was pruned) a full export of the database: `kind: "snapshot"` (part 1: *restart your copy of this database*),
//!   `kind: "snapshot_part"` (parts 2 and on), each with `export_id, part, issues: [...]` (whole issues, packed up to the
//!   size of an item), and last `kind: "snapshot_end"` with `export_id, parts, issue_count, resume` (the journal
//!   position the export was taken at). A reader replaces its view of the database by the issues of the parts of an
//!   export only when it has seen the `snapshot_end` of the same `export_id`; parts without an end (the application
//!   was stopped in the middle) are to be ignored, and the next pump makes a new export.
//!
//! `database_id` is `system:<uuid>`, `area:<id>` or `general`.
//!
//! Secrets: every string of an item goes through the redactor; a replaced text is listed in `redacted` with the JSON
//! pointer and the rule (never the text). When the last check still finds a secret, the body (`record` or the issue) is
//! left out and `withheld` says why. An item above the size limit loses its body the same way.

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

use partnerit_beads::{Beads, Database, JournalBreak, JournalEvent, JournalPrune, JournalRead, Position, Target};
use partnerit_sync::{Queue, Stream};
use serde_json::{json, Map, Value};

use crate::{
    cursor::{BeadsCursor, BeadsDatabaseCursor},
    error::{Error, Result, SecretAction, Warning},
    feeder::SourceReport,
    guard::{admit, find_secret, redact, size_of, Redacted, ITEM_LIMIT},
};

/// Room in a snapshot item for what is not issues.
const CHUNK_HEADER: usize = 4 * 1024;

struct Identity {
    database_id: String,
    scope: &'static str,
    scope_id: Option<String>,
    prefix: String,
}

fn identity(db: &Database) -> Identity {
    let (database_id, scope, scope_id) = match db.target() {
        Target::System(id) => (format!("system:{id}"), "system", Some(id.clone())),
        Target::Area(id) => (format!("area:{id}"), "area", Some(id.clone())),
        Target::General => ("general".to_string(), "general", None),
    };
    Identity { database_id, scope, scope_id, prefix: db.prefix().to_string() }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.path().is_dir()).filter_map(|e| e.file_name().into_string().ok()).collect();
    v.sort();
    v
}

/// The databases that exist now, in a fixed order, and what could not be read.
fn discover(beads: &Beads, known: &BeadsCursor, rep: &mut SourceReport) -> Vec<Database> {
    let root = beads.root();
    let mut targets = vec![Target::General];
    targets.extend(names(&root.join("systems")).iter().filter_map(|n| Target::system(n).ok()));
    targets.extend(names(&root.join("areas")).iter().filter_map(|n| Target::area(n).ok()));
    let mut found = Vec::new();
    let mut seen = Vec::new();
    for target in targets {
        match beads.existing(target.clone()) {
            Ok(Some(db)) => {
                seen.push(identity(&db).database_id);
                found.push(db);
            }
            Ok(None) => {}
            Err(e) => {
                let id = identity_of(&target);
                rep.warnings.push(Warning::DatabaseUnreadable { database_id: id.clone(), reason: e.to_string() });
                seen.push(id);
            }
        }
    }
    for id in known.databases.keys() {
        if !seen.contains(id) {
            rep.warnings.push(Warning::DatabaseGone { database_id: id.clone() });
        }
    }
    found
}

fn identity_of(target: &Target) -> String {
    match target {
        Target::System(id) => format!("system:{id}"),
        Target::Area(id) => format!("area:{id}"),
        Target::General => "general".to_string(),
    }
}

/// Items read from the queue at once when the acknowledged ones are folded into positions.
const ACKED_PAGE: usize = 500;

/// The journal position of the last acknowledged item of each database, among the items numbered above `after` and up
/// to `acked`. Items that the queue no longer holds (pruned after their retention) are passed over: a later item of
/// the same database then gives the position, and a database without one is pruned at a later acknowledgement.
fn acked_positions(queue: &Queue, after: u64, acked: u64) -> Result<BTreeMap<String, Position>> {
    let mut folded = BeadsCursor::default();
    let mut at = after;
    'pages: while at < acked {
        let page = queue.items_after(Stream::Beads, at, ACKED_PAGE)?;
        if page.is_empty() {
            break;
        }
        for item in page {
            if item.number > acked {
                break 'pages;
            }
            at = item.number;
            if let Ok(payload) = serde_json::from_str::<Value>(&item.payload) {
                fold(&mut folded, &payload);
            }
        }
    }
    Ok(folded.databases.into_iter().filter_map(|(id, d)| d.position.map(|p| (id, p))).collect())
}

/// Deletes the journal records that the server has acknowledged, once per acknowledged batch: `pruned_through` is the
/// queue number up to which that was done, and the work starts only when the queue's acknowledged number is above it.
/// Nothing at or above the last acknowledged position of a database is deleted (`Database::journal_prune` keeps the
/// record at the position itself), so what was not uploaded, or not acknowledged, stays in the journal.
///
/// A position that no longer fits the journal ([`JournalPrune::Break`]) deletes nothing and is reported; the
/// feeder's own read of the same database finds the same break and enqueues a full export, so no record is lost.
fn prune_acked(queue: &Queue, dbs: &[Database], pruned_through: &mut u64, rep: &mut SourceReport) -> Result<()> {
    let acked = queue.counts_of(Stream::Beads)?.acked;
    if acked <= *pruned_through {
        return Ok(());
    }
    let positions = acked_positions(queue, *pruned_through, acked)?;
    let mut complete = true;
    for db in dbs {
        let who = identity(db);
        let Some(position) = positions.get(&who.database_id) else { continue };
        match db.journal_prune(position) {
            Ok(JournalPrune::Pruned(0)) => {}
            Ok(JournalPrune::Pruned(records)) => rep.warnings.push(Warning::JournalPruned { database_id: who.database_id, records }),
            Ok(JournalPrune::Break(b)) => rep.warnings.push(Warning::JournalPruneRefused { database_id: who.database_id, reason: describe(&b) }),
            Err(e) => {
                // Possibly transient (the database is busy): the same range is tried again at the next pump.
                complete = false;
                rep.warnings.push(Warning::DatabaseUnreadable { database_id: who.database_id, reason: format!("the journal could not be pruned: {e}") });
            }
        }
    }
    if complete {
        *pruned_through = acked;
    }
    Ok(())
}

/// `gone`: the systems that were deleted on the server; their databases are not read for the server and keep their position.
pub(crate) fn pump(queue: &Queue, beads: &Beads, gone: &HashSet<String>, cur: &mut BeadsCursor, limit: usize, pruned_through: &mut u64, rep: &mut SourceReport) {
    let dbs = discover(beads, cur, rep);
    if let Err(e) = prune_acked(queue, &dbs, pruned_through, rep) {
        rep.error = Some(e);
        rep.more = false;
        return;
    }
    for db in dbs {
        let who = identity(&db);
        if matches!(db.target(), Target::System(id) if gone.contains(id)) {
            continue;
        }
        if let Err(e) = pump_database(queue, &db, &who, cur, limit, rep) {
            rep.error = Some(e);
            rep.more = false;
            return;
        }
    }
}

fn pump_database(queue: &Queue, db: &Database, who: &Identity, cur: &mut BeadsCursor, limit: usize, rep: &mut SourceReport) -> Result<()> {
    let stored = cur.databases.get(&who.database_id).and_then(|d| d.position.clone());
    let read = match db.journal_read_from(stored.as_ref(), Some(limit)) {
        Ok(r) => r,
        Err(e) => {
            rep.warnings.push(Warning::DatabaseUnreadable { database_id: who.database_id.clone(), reason: e.to_string() });
            return Ok(());
        }
    };
    match read {
        JournalRead::Events { events, next } => {
            let project_id = next.as_ref().and_then(|p| p.project_id.clone());
            let count = events.len();
            for event in events {
                let id = format!("{} seq {}", who.database_id, event.seq);
                let payload = event_payload(who, &event, &project_id, &id, rep);
                let number = enqueue(queue, &id, payload, rep)?;
                cur.queued = number;
                cur.databases.entry(who.database_id.clone()).or_default().position =
                    Some(Position { seq: event.seq, ts: event.ts, issue_id: event.issue_id, project_id: project_id.clone() });
            }
            if count >= limit {
                rep.more = true;
            }
            Ok(())
        }
        JournalRead::Break(b) => {
            rep.warnings.push(Warning::JournalBreak { database_id: who.database_id.clone(), reason: describe(&b) });
            export(queue, db, who, cur, rep)
        }
    }
}

fn describe(b: &JournalBreak) -> String {
    match b {
        JournalBreak::Truncated { since, floor, head } => format!("the journal was pruned: it holds {floor}..{head}, the cursor is at {since}"),
        JournalBreak::PositionMismatch { stored_seq, found } => format!("the record {stored_seq} is {}", found.map_or("missing".to_string(), |f| format!("another record ({f})"))),
        JournalBreak::DatabaseChanged => "the database is not the one the cursor belongs to".to_string(),
        JournalBreak::Gap { after, next } => format!("the numbers jump from {after} to {next}"),
    }
}

fn enqueue(queue: &Queue, id: &str, payload: Value, rep: &mut SourceReport) -> Result<u64> {
    admit(Stream::Beads, id, &payload)?;
    let n = queue.enqueue(Stream::Beads, &payload)?;
    rep.last_number = n;
    rep.enqueued += 1;
    Ok(n)
}

fn header(who: &Identity, kind: &str, project_id: &Option<String>, seq: i64) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("v".into(), json!(1));
    m.insert("kind".into(), json!(kind));
    m.insert("database_id".into(), json!(who.database_id));
    m.insert("scope".into(), json!(who.scope));
    m.insert("scope_id".into(), json!(who.scope_id));
    m.insert("prefix".into(), json!(who.prefix));
    m.insert("project_id".into(), json!(project_id));
    m.insert("seq".into(), json!(seq));
    m
}

fn redacted_list(list: &[Redacted], issue_id: Option<&str>) -> Vec<Value> {
    list.iter()
        .map(|r| match issue_id {
            Some(i) => json!({"issue_id": i, "path": r.path, "rule": r.rule}),
            None => json!({"path": r.path, "rule": r.rule}),
        })
        .collect()
}

fn event_payload(who: &Identity, e: &JournalEvent, project_id: &Option<String>, id: &str, rep: &mut SourceReport) -> Value {
    let mut m = header(who, "event", project_id, e.seq);
    m.insert("ts".into(), json!(e.ts));
    m.insert("op".into(), json!(e.op));
    m.insert("issue_id".into(), json!(e.issue_id));
    m.insert("actor".into(), json!(e.actor));
    m.insert("record".into(), e.record.clone());
    let mut payload = Value::Object(m);
    let redacted = redact(&mut payload);
    if let Some(first) = redacted.first() {
        rep.warnings.push(Warning::Secret { stream: "beads", id: id.to_string(), rule: first.rule.to_string(), action: SecretAction::Redacted });
        payload["redacted"] = Value::Array(redacted_list(&redacted, None));
    }
    if let Some(rule) = find_secret(&payload) {
        rep.warnings.push(Warning::Secret { stream: "beads", id: id.to_string(), rule: rule.to_string(), action: SecretAction::Withheld });
        return without_body(payload, "record", json!({"reason": "secret", "rule": rule}));
    }
    let bytes = size_of(&payload);
    if bytes > ITEM_LIMIT {
        rep.warnings.push(Warning::Oversized { stream: "beads", id: id.to_string(), bytes });
        return without_body(payload, "record", json!({"reason": "oversized", "bytes": bytes}));
    }
    payload
}

fn without_body(mut payload: Value, body: &str, withheld: Value) -> Value {
    if let Some(m) = payload.as_object_mut() {
        m.remove(body);
        m.remove("redacted");
        m.insert("withheld".into(), withheld);
    }
    payload
}

/// One issue of the export, made safe to send.
fn issue_of(line: &str, who: &Identity, rep: &mut SourceReport) -> (Value, Vec<Redacted>, Option<String>) {
    let id_of = |v: &Value| v.get("id").and_then(Value::as_str).map(str::to_string);
    let mut issue: Value = match serde_json::from_str(line) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            rep.warnings.push(Warning::DatabaseUnreadable { database_id: who.database_id.clone(), reason: "a line of the export is not an issue".into() });
            return (json!({"withheld": {"reason": "unparsable"}}), Vec::new(), None);
        }
    };
    let id = id_of(&issue);
    let label = format!("{} issue {}", who.database_id, id.as_deref().unwrap_or("?"));
    let redacted = redact(&mut issue);
    if let Some(first) = redacted.first() {
        rep.warnings.push(Warning::Secret { stream: "beads", id: label.clone(), rule: first.rule.to_string(), action: SecretAction::Redacted });
    }
    let stub = |withheld: Value| json!({"id": id, "withheld": withheld});
    if let Some(rule) = find_secret(&issue) {
        rep.warnings.push(Warning::Secret { stream: "beads", id: label, rule: rule.to_string(), action: SecretAction::Withheld });
        return (stub(json!({"reason": "secret", "rule": rule})), Vec::new(), id);
    }
    let bytes = size_of(&issue);
    if bytes > ITEM_LIMIT - CHUNK_HEADER - 1024 {
        rep.warnings.push(Warning::Oversized { stream: "beads", id: label, bytes });
        return (stub(json!({"reason": "oversized", "bytes": bytes})), Vec::new(), id);
    }
    (issue, redacted, id)
}

fn export(queue: &Queue, db: &Database, who: &Identity, cur: &mut BeadsCursor, rep: &mut SourceReport) -> Result<()> {
    let exported = db.full_export().map_err(|e| Error::Beads(format!("{}: {e}", who.database_id)))?;
    // The numbers of the queue are never reused, so the number the first part is going to get names the export.
    let export_id = format!("exp-{}", cur.queued + 1);
    let resume = exported.resume.clone();
    let project_id = resume.as_ref().and_then(|p| p.project_id.clone());
    let seq = resume.as_ref().map_or(0, |p| p.seq);

    let mut chunks: Vec<(Vec<Value>, Vec<Value>)> = vec![(Vec::new(), Vec::new())];
    let mut used = 0usize;
    let mut issue_count = 0usize;
    for line in &exported.lines {
        let (issue, redacted, id) = issue_of(line, who, rep);
        let size = size_of(&issue) + 1;
        if used + size > ITEM_LIMIT - CHUNK_HEADER && !chunks.last().is_some_and(|c| c.0.is_empty()) {
            chunks.push((Vec::new(), Vec::new()));
            used = 0;
        }
        let chunk = chunks.last_mut().expect("one chunk at least");
        chunk.1.extend(redacted_list(&redacted, id.as_deref()));
        chunk.0.push(issue);
        used += size;
        issue_count += 1;
    }
    let parts = chunks.len();
    for (i, (issues, redacted)) in chunks.into_iter().enumerate() {
        let part = i + 1;
        let mut m = header(who, if part == 1 { "snapshot" } else { "snapshot_part" }, &project_id, seq);
        m.insert("export_id".into(), json!(export_id));
        m.insert("part".into(), json!(part));
        m.insert("issues".into(), Value::Array(issues));
        if !redacted.is_empty() {
            m.insert("redacted".into(), Value::Array(redacted));
        }
        let id = format!("{} {export_id} part {part}", who.database_id);
        cur.queued = enqueue(queue, &id, Value::Object(m), rep)?;
    }
    let mut m = header(who, "snapshot_end", &project_id, seq);
    m.insert("export_id".into(), json!(export_id));
    m.insert("parts".into(), json!(parts));
    m.insert("issue_count".into(), json!(issue_count));
    m.insert("resume".into(), serde_json::to_value(&resume).expect("a position serialises"));
    cur.queued = enqueue(queue, &format!("{} {export_id} end", who.database_id), Value::Object(m), rep)?;
    cur.databases.insert(who.database_id.clone(), BeadsDatabaseCursor { position: resume });
    Ok(())
}

/// Moves `cur` over one item that an earlier run enqueued but could not record (see the crate documentation).
pub(crate) fn fold(cur: &mut BeadsCursor, payload: &Value) {
    let Some(id) = payload.get("database_id").and_then(Value::as_str) else { return };
    let position = match payload.get("kind").and_then(Value::as_str) {
        Some("event") => {
            let seq = payload.get("seq").and_then(Value::as_i64);
            let ts = payload.get("ts").and_then(Value::as_str);
            let issue_id = payload.get("issue_id").and_then(Value::as_str);
            let (Some(seq), Some(ts), Some(issue_id)) = (seq, ts, issue_id) else { return };
            Some(Position { seq, ts: ts.to_string(), issue_id: issue_id.to_string(), project_id: payload.get("project_id").and_then(Value::as_str).map(str::to_string) })
        }
        Some("snapshot_end") => payload.get("resume").and_then(|r| serde_json::from_value::<Option<Position>>(r.clone()).ok()).flatten(),
        _ => return,
    };
    cur.databases.entry(id.to_string()).or_default().position = position;
}
