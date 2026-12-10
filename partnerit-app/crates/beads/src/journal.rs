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
//!
//! # Retention and pruning
//!
//! `bd` prunes the journal by itself, by age and size (7 days or 100 000 records by default), whether the records
//! were uploaded or not; a replica that stays offline longer loses records and gets a break. So the library sets both
//! floors to 0 when it creates a database (and when [`Database::journal_prune`] meets an older one): `bd` then never
//! deletes a record on its own, and the records are removed only by [`Database::journal_prune`], up to the position
//! the server acknowledged. What is not acknowledged stays, however long the replica is offline.

use std::fs;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    db::{atomic_write, ok_or_failed, Database},
    error::{io_err, Error, Result},
};

const POSITION_FILE: &str = "events-position.json";
const TRUNCATED: &str = "events_journal_truncated";
/// The retention floors of `bd` (days, rows); 0 and 0 switch its own pruning off.
const RETENTION_KEYS: [&str; 2] = ["events-journal-retain-days", "events-journal-retain-rows"];
/// Records read at once to find the head of the journal.
const HEAD_PAGE: usize = 256;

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

/// The result of [`Database::journal_prune`].
#[derive(Debug, PartialEq, Eq)]
pub enum JournalPrune {
    /// This many records below the acknowledged position were deleted (0 when there was nothing to delete).
    Pruned(u64),
    /// The position is not valid for this journal: nothing was deleted.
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

    /// Deletes the journal records below `acked`, the position the server acknowledged. The record at `acked` itself
    /// stays, because a read starts one record early to check it. Nothing at or above `acked` is touched, so what
    /// was not uploaded yet is kept.
    ///
    /// The position is checked against the journal first (the record must exist and be the same one): a forged or
    /// stale position would otherwise delete records that were never uploaded. A position of another database
    /// (`project_id`) or of a pruned journal is reported as a [`JournalBreak`] and nothing is deleted.
    pub fn journal_prune(&self, acked: &Position) -> Result<JournalPrune> {
        use std::sync::PoisonError;
        let _turn = self.state_lock().write().unwrap_or_else(PoisonError::into_inner);
        self.check_location()?;
        if !self.exists() {
            return Ok(JournalPrune::Break(JournalBreak::DatabaseChanged));
        }
        if let (Some(a), Some(p)) = (&acked.project_id, self.project_id()) {
            if *a != p {
                return Ok(JournalPrune::Break(JournalBreak::DatabaseChanged));
            }
        }
        match self.record_at(acked.seq)? {
            Err(b) => return Ok(JournalPrune::Break(b)),
            Ok(Some(e)) if e.ts == acked.ts && e.issue_id == acked.issue_id => {}
            Ok(other) => {
                return Ok(JournalPrune::Break(JournalBreak::PositionMismatch {
                    stored_seq: acked.seq,
                    found: other.map(|e| e.seq),
                }))
            }
        }
        self.ensure_journal_retention()?;
        let args = ["events".to_string(), "prune".into(), format!("--before={}", acked.seq), "--json".into()];
        let raw = ok_or_failed("events prune", self.exec(&args, false)?)?;
        let pruned = serde_json::from_str::<Value>(&raw.stdout)
            .ok()
            .and_then(|v| v.get("pruned").and_then(Value::as_u64))
            .ok_or_else(|| Error::Parse { subcommand: "events prune".into(), detail: "no count of pruned records".into() })?;
        Ok(JournalPrune::Pruned(pruned))
    }

    /// Makes sure that `bd` does not prune the journal by itself (both floors 0), see the module documentation.
    /// The caller holds the write lock.
    pub(crate) fn ensure_journal_retention(&self) -> Result<()> {
        let saved = fs::read_to_string(self.dir.join(".beads").join("config.yaml")).unwrap_or_default();
        for key in RETENTION_KEYS {
            if !saved.lines().any(|l| l.trim() == format!("{key}: 0")) {
                let set = ["config".to_string(), "set".into(), key.into(), "0".into()];
                ok_or_failed("config set", self.exec(&set, false)?)?;
            }
        }
        Ok(())
    }

    /// The last record of the journal, without reading the records before it when the journal is long. The caller
    /// holds the write lock.
    fn journal_head(&self, project: Option<String>) -> Result<Option<Position>> {
        self.journal_head_paged(project, HEAD_PAGE)
    }

    fn journal_head_paged(&self, project: Option<String>, page_size: usize) -> Result<Option<Position>> {
        let first = ["events".to_string(), "tail".into(), "--since=0".into(), format!("--limit={page_size}")];
        let head = match self.tail(&first, true)? {
            // Pruned from the start: `bd` names the head in its error.
            Err(JournalBreak::Truncated { head, .. }) => head,
            Err(_) => return Ok(None),
            Ok(page) if page.len() < page_size => return Ok(page.last().map(|e| position_of(e, project))),
            Ok(page) => {
                // A long journal that starts at 1: look for the end by doubling and bisection, a few runs of `bd`
                // that return one record each, instead of reading every record.
                let mut known = page.last().map_or(0, |e| e.seq);
                let mut step = i64::try_from(page_size).unwrap_or(256);
                let mut missing = loop {
                    let probe = known + step;
                    if self.record_at(probe)?.ok().flatten().is_some() {
                        known = probe;
                        step *= 2;
                    } else {
                        break probe;
                    }
                };
                while missing - known > 1 {
                    let middle = known + (missing - known) / 2;
                    if self.record_at(middle)?.ok().flatten().is_some() {
                        known = middle;
                    } else {
                        missing = middle;
                    }
                }
                known
            }
        };
        if head <= 0 {
            return Ok(None);
        }
        Ok(self.record_at(head)?.ok().flatten().map(|e| position_of(&e, project)))
    }

    /// The record with the number `seq`, if the journal has it. The caller holds the write lock.
    fn record_at(&self, seq: i64) -> Result<std::result::Result<Option<JournalEvent>, JournalBreak>> {
        let one = ["events".to_string(), "tail".into(), format!("--since={}", seq.saturating_sub(1).max(0)), "--limit=1".into()];
        Ok(self.tail(&one, true)?.map(|r| r.into_iter().next().filter(|e| e.seq == seq)))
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
    use crate::{Beads, Config, NewIssue, Target, VerifiedBd};

    /// With the real `bd`: the head of a journal longer than one page is found by doubling and bisection, for
    /// lengths around the page boundary, and is the same as the head of the whole journal.
    #[test]
    fn the_head_of_a_long_journal_is_found_without_reading_it_all() {
        let bd = match VerifiedBd::locate(None) {
            Ok(bd) => bd,
            Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
                eprintln!("SKIPPED: the bundled bd is not available ({e})");
                return;
            }
            Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh"),
        };
        let root = tempfile::tempdir().unwrap();
        let beads = Beads::new(Config::new(root.path().join("data"), "tester"), bd).unwrap();
        let db = beads.database(Target::General, "hd").unwrap();
        let mut created = 0;
        for (page, count) in [(3usize, 3i64), (4, 4), (4, 5), (3, 10)] {
            while created < count {
                db.create(&NewIssue { title: format!("n{created}"), ..Default::default() }).unwrap();
                created += 1;
            }
            let head = db.journal_head_paged(None, page).unwrap().expect("a head");
            assert_eq!(head.seq, count, "page {page}, {count} records");
        }
        // A page larger than the journal reads it in one run.
        assert_eq!(db.journal_head_paged(None, 100).unwrap().unwrap().seq, 10);
        // An empty journal has no head.
        let empty = beads.database(Target::area("empty").unwrap(), "em").unwrap();
        empty.ensure_created().unwrap();
        assert_eq!(empty.journal_head_paged(None, 3).unwrap(), None);
    }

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
