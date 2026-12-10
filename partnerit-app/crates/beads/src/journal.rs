//! Reading the event journal of `bd` for the upload to the server.
//!
//! `bd` 1.3.4 keeps a durable journal of every committed change (`bd events tail`): a record with a gapless,
//! strictly increasing, never reused number `seq`. The caller reads the records after the position it stored,
//! uploads them and then stores the new position ([`Database::journal_commit`]).
//!
//! The journal describes only what this replica wrote, and it can disappear: it is bounded by retention
//! (7 days or 100 000 records by default), the database can be replaced or restored, and a number from another
//! journal means nothing. So the position is not just a number; it is the number plus the time, the issue and the
//! database identifier (`project_id` of `.beads/metadata.json`) of the last record that was handled, and a read
//! starts one record earlier to check that this record is still there and unchanged. When it is not, the library
//! reports a [`JournalBreak`] and the caller falls back to [`Database::full_export`] (all issues, `bd export`),
//! uploads that and commits the position it returns.
//!
//! The position is stored in `events-position.json` next to `.beads`, written atomically.

use std::fs;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    db::{atomic_write, ok_or_failed, Database},
    error::{io_err, Error, Result},
};

const POSITION_FILE: &str = "events-position.json";
const TRUNCATED: &str = "events_journal_truncated";

/// The last journal record that was handled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    pub seq: i64,
    pub ts: String,
    pub issue_id: String,
    /// Identifier of the database the journal belongs to; `None` when it could not be read.
    pub project_id: Option<String>,
}

/// One record of the journal, as `bd` printed it.
#[derive(Debug, Clone, PartialEq)]
pub struct JournalEvent {
    pub seq: i64,
    pub ts: String,
    /// `create`, `update`, `close`, `delete`, `dep_add`, `dep_remove` or `comment`.
    pub op: String,
    pub issue_id: String,
    pub actor: Option<String>,
    /// The whole record (with the issue state after the change), for the upload.
    pub record: Value,
}

/// Why the journal cannot be continued from the stored position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalBreak {
    /// The stored position is below the oldest record that is still kept (retention pruned it).
    Truncated { since: i64, floor: i64, head: i64 },
    /// The record at the stored position is missing or is a different record: the journal was replaced, emptied
    /// or restored.
    PositionMismatch { stored_seq: i64, found: Option<i64> },
    /// The database is not the one the position belongs to (or has gone).
    DatabaseChanged,
    /// A number is missing between two records, which `bd` promises never to happen.
    Gap { after: i64, next: i64 },
}

#[derive(Debug)]
pub enum JournalRead {
    /// New records in order (maybe none). Store `next` with [`Database::journal_commit`] after they are handled.
    Events { events: Vec<JournalEvent>, next: Option<Position> },
    /// Continuity is lost: do a [`Database::full_export`].
    Break(JournalBreak),
}

/// All issues, plus where the journal stands, for the fallback after a break.
#[derive(Debug)]
pub struct FullExport {
    /// The lines of `bd export` (JSON, one issue with its labels, dependencies and comments per line).
    pub lines: Vec<String>,
    /// Position to commit after the export is uploaded; `None` when the journal has no records.
    pub resume: Option<Position>,
}

impl Database {
    /// The stored position, if any.
    pub fn journal_position(&self) -> Result<Option<Position>> {
        let path = self.dir.join(POSITION_FILE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| Error::Parse { subcommand: "position file".into(), detail: e.to_string() }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(format!("cannot read {}", path.display()), e)),
        }
    }

    /// Stores the position (atomically).
    pub fn journal_commit(&self, position: &Position) -> Result<()> {
        self.check_location()?;
        atomic_write(&self.dir.join(POSITION_FILE), &serde_json::to_vec_pretty(position).expect("position"))
    }

    /// Reads the records after the stored position, at most `limit` of them (`None`: all).
    pub fn journal_read(&self, limit: Option<usize>) -> Result<JournalRead> {
        let stored = self.journal_position()?;
        self.journal_read_from(stored.as_ref(), limit)
    }

    /// As [`Database::journal_read`], but after a position the caller keeps itself (the feeder of `partnerit-feed` stores
    /// the positions of all databases next to its queue cursors) instead of `events-position.json`.
    pub fn journal_read_from(&self, stored: Option<&Position>, limit: Option<usize>) -> Result<JournalRead> {
        let stored = stored.cloned();
        if !self.exists() {
            return Ok(if stored.is_some() {
                JournalRead::Break(JournalBreak::DatabaseChanged)
            } else {
                JournalRead::Events { events: Vec::new(), next: None }
            });
        }
        let project = self.project_id();
        if let (Some(s), Some(p)) = (&stored, &project) {
            if s.project_id.as_ref().is_some_and(|sp| sp != p) {
                return Ok(JournalRead::Break(JournalBreak::DatabaseChanged));
            }
        }
        // Start one record early to prove that the record at the stored position is still the same.
        let since = stored.as_ref().map_or(0, |s| s.seq.saturating_sub(1));
        let mut args = vec!["events".to_string(), "tail".into(), format!("--since={since}")];
        if let Some(l) = limit {
            args.push(format!("--limit={}", l + usize::from(stored.is_some())));
        }
        let records = match self.tail(&args, false)? {
            Ok(r) => r,
            Err(b) => return Ok(JournalRead::Break(b)),
        };
        let mut events = records.into_iter();
        let mut previous = stored.as_ref().map(|s| s.seq);
        if let Some(s) = &stored {
            match events.next() {
                Some(first) if first.seq == s.seq && first.ts == s.ts && first.issue_id == s.issue_id => {}
                other => {
                    return Ok(JournalRead::Break(JournalBreak::PositionMismatch {
                        stored_seq: s.seq,
                        found: other.map(|e| e.seq),
                    }))
                }
            }
        }
        let mut out = Vec::new();
        for e in events {
            if let Some(prev) = previous {
                if e.seq != prev + 1 {
                    return Ok(JournalRead::Break(JournalBreak::Gap { after: prev, next: e.seq }));
                }
            }
            previous = Some(e.seq);
            out.push(e);
        }
        let next = out.last().map(|e| position_of(e, project.clone())).or(stored);
        Ok(JournalRead::Events { events: out, next })
    }

    /// The fallback after a [`JournalBreak`]: every issue, taken while no write is running, and the position of
    /// the journal at that moment. The caller uploads `lines`, then commits `resume`.
    pub fn full_export(&self) -> Result<FullExport> {
        use std::sync::PoisonError;
        let _turn = self.state_lock().write().unwrap_or_else(PoisonError::into_inner);
        if !self.exists() {
            return Ok(FullExport { lines: Vec::new(), resume: None });
        }
        let project = self.project_id();
        let resume = self.journal_head(project)?;
        let raw = ok_or_failed("export", self.exec(&["export".to_string()], true)?)?;
        let lines = raw.stdout.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
        Ok(FullExport { lines, resume })
    }

    fn journal_head(&self, project: Option<String>) -> Result<Option<Position>> {
        let all = ["events".to_string(), "tail".into(), "--since=0".into()];
        match self.tail(&all, true)? {
            Ok(records) => Ok(records.last().map(|e| position_of(e, project))),
            Err(JournalBreak::Truncated { head, .. }) if head > 0 => {
                let one = ["events".to_string(), "tail".into(), format!("--since={}", head - 1), "--limit=1".into()];
                Ok(self.tail(&one, true)?.ok().and_then(|r| r.into_iter().next()).map(|e| position_of(&e, project)))
            }
            Err(_) => Ok(None),
        }
    }

    /// Runs `bd events tail`; the inner `Err` is a truncation reported by `bd`.
    /// `locked`: the caller already holds the write lock of the database.
    fn tail(&self, args: &[String], locked: bool) -> Result<std::result::Result<Vec<JournalEvent>, JournalBreak>> {
        let mut full = args.to_vec();
        full.push("--json".into());
        let raw = if locked { self.exec(&full, true)? } else { self.read(&full)? };
        if raw.code != Some(0) {
            if let Some(b) = truncation(&raw.stdout) {
                return Ok(Err(b));
            }
            return ok_or_failed("events tail", raw).map(|_| Ok(Vec::new()));
        }
        let mut events = Vec::new();
        for value in serde_json::Deserializer::from_str(&raw.stdout).into_iter::<Value>() {
            let value = value.map_err(|e| Error::Parse { subcommand: "events tail".into(), detail: e.to_string() })?;
            events.push(event_from(value)?);
        }
        Ok(Ok(events))
    }

    fn project_id(&self) -> Option<String> {
        let bytes = fs::read(self.dir.join(".beads").join("metadata.json")).ok()?;
        serde_json::from_slice::<Value>(&bytes).ok()?.get("project_id")?.as_str().map(str::to_string)
    }
}

fn position_of(e: &JournalEvent, project_id: Option<String>) -> Position {
    Position { seq: e.seq, ts: e.ts.clone(), issue_id: e.issue_id.clone(), project_id }
}

fn event_from(record: Value) -> Result<JournalEvent> {
    let bad = |what: &str| Error::Parse { subcommand: "events tail".into(), detail: format!("a record has no {what}") };
    let text = |k: &str| record.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(JournalEvent {
        seq: record.get("seq").and_then(Value::as_i64).ok_or_else(|| bad("seq"))?,
        ts: text("ts").ok_or_else(|| bad("ts"))?,
        op: text("op").ok_or_else(|| bad("op"))?,
        issue_id: text("issue_id").ok_or_else(|| bad("issue_id"))?,
        actor: text("actor"),
        record,
    })
}

/// The failure `bd events tail` prints on stdout when the requested prefix of the journal was pruned.
pub(crate) fn truncation(stdout: &str) -> Option<JournalBreak> {
    let v: Value = serde_json::from_str(stdout).ok()?;
    if v.get("code")?.as_str()? != TRUNCATED {
        return None;
    }
    Some(JournalBreak::Truncated {
        since: v.get("since")?.as_i64()?,
        floor: v.get("floor")?.as_i64()?,
        head: v.get("head")?.as_i64()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_truncation_error_of_bd_is_recognised() {
        let out = r#"{
  "code": "events_journal_truncated",
  "error": "events journal truncated: checkpoint 1 is below the retained window [5..9]",
  "floor": 5,
  "head": 9,
  "since": 1
}"#;
        assert_eq!(truncation(out), Some(JournalBreak::Truncated { since: 1, floor: 5, head: 9 }));
        assert_eq!(truncation(r#"{"code":"other"}"#), None);
        assert_eq!(truncation("not json"), None);
    }

    #[test]
    fn a_record_without_a_number_is_an_error() {
        assert!(event_from(serde_json::json!({"ts":"t","op":"create","issue_id":"a-1"})).is_err());
        let e = event_from(serde_json::json!({"seq":3,"ts":"t","op":"create","issue_id":"a-1","actor":"me"})).unwrap();
        assert_eq!((e.seq, e.actor.as_deref()), (3, Some("me")));
    }
}
