//! The audit source: the records of `<data dir>/audit/<device id>.jsonl`, one item of the `audit` stream each.
//!
//! The item is the record as the writer stored it (`v, seq, prev, ts, device, user, conversation, system, host,
//! session, kind, data, hash`), parsed from its line and not changed. The server's chain check needs `prev`, `hash`
//! and `device` (`checkLink` in `server/lib/sync.ts`), its index needs `kind` and `seq`; the server does not
//! recompute the hash, so a record's body can be left out without breaking the chain.
//!
//! **A record is never skipped.** One that is larger than a queue item ([`ITEM_LIMIT`]), or in which the last check
//! finds a secret (the writer redacts, so that is a defect), is enqueued as a *stub*: the same `v, seq, prev, ts,
//! device, kind, hash` (and `user, conversation, system, host, session` when short), `"data":{}` and
//! `"withheld":{"reason":"oversized","bytes":N}` or `{"reason":"secret","rule":"<id>"}`. The chain on the server
//! stays unbroken, and the gap in content is visible there. The full record stays in the local file.

use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::PathBuf,
};

use partnerit_audit::{chain, MAX_LINE_LEN};
use partnerit_sync::{Queue, Stream};
use serde_json::{json, Map, Value};

use crate::{
    cursor::AuditCursor,
    error::{Error, Result, SecretAction, Warning},
    feeder::SourceReport,
    guard::{admit, find_secret, size_of, ITEM_LIMIT},
};

/// Where the audit log is, and whose it is.
#[derive(Debug, Clone)]
pub struct AuditSource {
    /// `<data dir>/audit/<device id>.jsonl`.
    pub path: PathBuf,
    /// The device id the log was written for; the server compares it with the device of the access token.
    pub device_id: String,
}

struct Raw {
    offset: u64,
    seq: u64,
    prev: String,
    hash: String,
    object: Map<String, Value>,
}

struct Batch {
    records: Vec<Raw>,
    skipped_lines: u64,
    /// More complete lines may follow (the limit stopped the reading).
    more: bool,
}

enum Line {
    Eof,
    /// A complete line (without its newline).
    Complete,
    /// The last line has no newline yet: the writer is in the middle of it.
    Incomplete,
}

fn read_line(r: &mut impl BufRead, buf: &mut Vec<u8>) -> Result<Line> {
    buf.clear();
    // One byte more than the limit: a line of exactly the limit (newline included) is still a line.
    r.by_ref().take(MAX_LINE_LEN as u64 + 1).read_until(b'\n', buf)?;
    match buf.last() {
        None => Ok(Line::Eof),
        Some(b'\n') => Ok(Line::Complete),
        Some(_) if buf.len() > MAX_LINE_LEN => Err(Error::AuditLog("holds a line longer than the limit of one record".into())),
        Some(_) => Ok(Line::Incomplete),
    }
}

fn read_batch(src: &AuditSource, cur: &AuditCursor, limit: usize) -> Result<Batch> {
    let mismatch = |reason: &str| Error::AuditMismatch { seq: cur.seq, reason: reason.to_string() };
    let file = match File::open(&src.path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && cur.seq == 0 => return Ok(Batch { records: Vec::new(), skipped_lines: 0, more: false }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(mismatch("the file is gone")),
        Err(e) => return Err(e.into()),
    };
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(cur.offset))?;
    let mut offset = cur.offset;
    let mut buf = Vec::new();
    let mut found = cur.seq == 0;
    let mut out = Batch { records: Vec::new(), skipped_lines: 0, more: false };
    loop {
        if out.records.len() >= limit {
            out.more = true;
            return Ok(out);
        }
        match read_line(&mut reader, &mut buf)? {
            Line::Eof | Line::Incomplete => break,
            Line::Complete => {}
        }
        let start = offset;
        offset += buf.len() as u64;
        let line = &buf[..buf.len() - 1];
        // Fragments (a torn line, kept in the file and described by a recovery record) are not records.
        let parsed = chain::check_line(line).ok().and_then(|hash| {
            let Value::Object(object) = serde_json::from_slice::<Value>(line).ok()? else { return None };
            let seq = object.get("seq")?.as_u64()?;
            let prev = object.get("prev")?.as_str()?.to_string();
            Some(Raw { offset: start, seq, prev, hash: hash.to_string(), object })
        });
        let Some(record) = parsed else {
            out.skipped_lines += 1;
            continue;
        };
        if !found {
            match record.seq.cmp(&cur.seq) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal if Some(&record.hash) == cur.hash.as_ref() => {
                    found = true;
                    continue;
                }
                std::cmp::Ordering::Equal => return Err(mismatch("the record at the cursor has another hash")),
                std::cmp::Ordering::Greater => return Err(mismatch("the record at the cursor is not in the file")),
            }
        }
        out.records.push(record);
    }
    if !found {
        return Err(mismatch("the file ends before the record at the cursor"));
    }
    Ok(out)
}

/// The record's header fields: what the server needs to follow the chain and to index.
fn stub(object: &Map<String, Value>, withheld: Value) -> Value {
    let mut out = Map::new();
    for key in ["v", "seq", "prev", "ts", "device", "kind", "hash"] {
        if let Some(v) = object.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    for key in ["user", "conversation", "system", "host", "session"] {
        if let Some(v) = object.get(key) {
            if v.is_null() || v.as_str().is_some_and(|s| s.len() <= 200) {
                out.insert(key.to_string(), v.clone());
            }
        }
    }
    out.insert("data".into(), json!({}));
    out.insert("withheld".into(), withheld);
    Value::Object(out)
}

/// Reads at most `limit` records after the cursor and enqueues them.
pub(crate) fn pump(queue: &Queue, src: &AuditSource, cur: &mut AuditCursor, limit: usize, rep: &mut SourceReport) {
    let batch = match read_batch(src, cur, limit) {
        Ok(b) => b,
        Err(e) => {
            rep.error = Some(e);
            return;
        }
    };
    if batch.skipped_lines > 0 {
        rep.warnings.push(Warning::AuditSkippedLines { count: batch.skipped_lines });
    }
    rep.more = batch.more;
    let mut expected_prev = cur.hash.clone().unwrap_or_else(|| chain::genesis_hash(&src.device_id));
    let mut last_seq = cur.seq;
    let mut anomalies = 0;
    for record in batch.records {
        if let Err(e) = enqueue_one(queue, src, &record, rep) {
            rep.error = Some(e);
            rep.more = false;
            return;
        }
        // The number the queue gave is the one `enqueue_one` stored in `rep.last_number`.
        if anomalies < 20 {
            let reason = if record.prev != expected_prev {
                Some("prev is not the hash of the record before")
            } else if record.seq != last_seq + 1 {
                Some("the sequence number does not follow the one before")
            } else {
                None
            };
            if let Some(reason) = reason {
                anomalies += 1;
                rep.warnings.push(Warning::AuditChain { seq: record.seq, reason });
            }
        }
        expected_prev = record.hash.clone();
        last_seq = record.seq;
        cur.seq = record.seq;
        cur.hash = Some(record.hash);
        cur.offset = record.offset;
        cur.queued = rep.last_number;
        rep.enqueued += 1;
    }
}

fn enqueue_one(queue: &Queue, src: &AuditSource, record: &Raw, rep: &mut SourceReport) -> Result<()> {
    let id = format!("seq {}", record.seq);
    if record.object.get("device").and_then(Value::as_str) != Some(src.device_id.as_str()) {
        return Err(Error::AuditLog(format!("record {} belongs to another device than {}", record.seq, src.device_id)));
    }
    let mut payload = Value::Object(record.object.clone());
    let bytes = size_of(&payload);
    if bytes > ITEM_LIMIT {
        payload = stub(&record.object, json!({"reason": "oversized", "bytes": bytes}));
        rep.warnings.push(Warning::Oversized { stream: "audit", id: id.clone(), bytes });
    } else if let Some(rule) = find_secret(&payload) {
        payload = stub(&record.object, json!({"reason": "secret", "rule": rule}));
        rep.warnings.push(Warning::Secret { stream: "audit", id: id.clone(), rule: rule.to_string(), action: SecretAction::Withheld });
    }
    admit(Stream::Audit, &id, &payload)?;
    rep.last_number = queue.enqueue(Stream::Audit, &payload)?;
    Ok(())
}
