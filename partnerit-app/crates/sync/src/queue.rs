//! The local queue: a SQLite file in a directory the caller names.
//!
//! Every item has a number that this queue assigns, per stream, from 1, one after another, and never reuses (not even
//! after pruning). `enqueue` returns only after the item is committed with `synchronous=FULL` in WAL mode, so an
//! item whose number the caller holds survives a crash of the process or of the machine. An item leaves the queue only
//! through [`Queue::prune`], and only when the server has acknowledged it and the retention has passed.
//!
//! One process may write: the directory carries a lock file (`queue.lock`, an advisory file lock that the system
//! releases when the process ends, however it ends). A second open gets [`Error::Locked`]. Inside a process the
//! queue is shared by reference (`Arc<Queue>`): the connection sits behind a mutex.

use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// The server's limit for one item (`SYNC_MAX_ITEM_BYTES`); a larger payload is refused at `enqueue` instead of
/// blocking its stream for ever.
pub const MAX_ITEM_BYTES: usize = 256 * 1024;

const SCHEMA_VERSION: i64 = 1;

/// The streams of the server's intake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stream {
    Audit,
    Beads,
    Incidents,
    Kb,
    /// The registry of hosts and systems (`partnerit-systems`' change list, fed by `partnerit-feed`).
    Registry,
}

impl Stream {
    /// The number of streams.
    pub const COUNT: usize = 5;
    pub const ALL: [Stream; Stream::COUNT] = [Stream::Audit, Stream::Beads, Stream::Incidents, Stream::Kb, Stream::Registry];

    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Audit => "audit",
            Stream::Beads => "beads",
            Stream::Incidents => "incidents",
            Stream::Kb => "kb",
            Stream::Registry => "registry",
        }
    }

    pub fn parse(name: &str) -> Option<Stream> {
        Stream::ALL.into_iter().find(|s| s.as_str() == name)
    }

    pub(crate) fn index(self) -> usize {
        self as usize
    }
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One item waiting for, or retained after, the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedItem {
    pub stream: Stream,
    pub number: u64,
    /// SHA-256 of `payload` (the exact text below), lowercase hex.
    pub sha256: String,
    /// The payload as serialised at `enqueue`; it is sent as it is.
    pub payload: String,
}

/// Counters of one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCounts {
    pub stream: Stream,
    /// Highest number assigned.
    pub queued: u64,
    /// Highest number the server acknowledged (contiguously from 1).
    pub acked: u64,
    /// `queued - acked`.
    pub pending: u64,
    /// Acknowledged items still kept (until pruned).
    pub retained: u64,
}

/// Result of [`Queue::rewind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewind {
    Done,
    /// The items after the wanted position are no longer all here; `oldest` is the lowest number still kept above it.
    Pruned { oldest: Option<u64> },
}

pub struct Queue {
    conn: Mutex<Connection>,
    dir: PathBuf,
    // Held for the lifetime of the queue; dropping it releases the lock.
    _lock: File,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Queue {
    /// Opens (creating it if needed) the queue in `dir`. Fails with [`Error::Locked`] when another process has it open.
    pub fn open(dir: impl AsRef<Path>) -> Result<Queue> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let lock = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join("queue.lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Locked(dir)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let conn = Connection::open(dir.join("queue.sqlite3"))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // FULL: a committed item is on disk before `enqueue` returns, also after a power loss.
        conn.pragma_update(None, "synchronous", "FULL")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(Error::Schema(version));
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS streams (
                stream TEXT PRIMARY KEY, last_number INTEGER NOT NULL, acked INTEGER NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS items (
                stream TEXT NOT NULL, number INTEGER NOT NULL, sha256 TEXT NOT NULL, payload TEXT NOT NULL,
                enqueued_at INTEGER NOT NULL, acked_at INTEGER, outcome TEXT,
                PRIMARY KEY (stream, number)
             ) WITHOUT ROWID;",
        )?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Queue { conn: Mutex::new(conn), dir, _lock: lock })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Assigns the next number of `stream` to `payload` (a JSON object) and stores it durably. Returns the number.
    pub fn enqueue(&self, stream: Stream, payload: &Value) -> Result<u64> {
        if !payload.is_object() {
            return Err(Error::Payload);
        }
        let text = serde_json::to_string(payload).map_err(|_| Error::Payload)?;
        if text.len() > MAX_ITEM_BYTES {
            return Err(Error::PayloadTooLarge { size: text.len(), limit: MAX_ITEM_BYTES });
        }
        let sha = sha256_hex(text.as_bytes());
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT OR IGNORE INTO streams (stream, last_number, acked) VALUES (?1, 0, 0)", [stream.as_str()])?;
        let number: i64 = tx.query_row(
            "UPDATE streams SET last_number = last_number + 1 WHERE stream = ?1 RETURNING last_number",
            [stream.as_str()],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO items (stream, number, sha256, payload, enqueued_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![stream.as_str(), number, sha, text, now_secs()],
        )?;
        tx.commit()?;
        Ok(number as u64)
    }

    /// The next items of `stream` that the server has not acknowledged, in order: at most `max_items`, and by size
    /// about `max_bytes` (at least one item is returned when any is waiting).
    pub fn pending(&self, stream: Stream, max_items: usize, max_bytes: usize) -> Result<Vec<QueuedItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT number, sha256, payload FROM items
             WHERE stream = ?1 AND number > (SELECT acked FROM streams WHERE stream = ?1)
             ORDER BY number LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![stream.as_str(), max_items as i64], |r| {
            Ok(QueuedItem { stream, number: r.get::<_, i64>(0)? as u64, sha256: r.get(1)?, payload: r.get(2)? })
        })?;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for row in rows {
            let item = row?;
            if !out.is_empty() && bytes + item.payload.len() > max_bytes {
                break;
            }
            bytes += item.payload.len();
            out.push(item);
        }
        Ok(out)
    }

    /// The items of `stream` with a number above `after`, acknowledged or not, in order, at most `limit` (the ones
    /// pruned since are not here). The producers use it after a crash to see what they enqueued before they could
    /// record it (see `partnerit-feed`).
    pub fn items_after(&self, stream: Stream, after: u64, limit: usize) -> Result<Vec<QueuedItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT number, sha256, payload FROM items WHERE stream = ?1 AND number > ?2 ORDER BY number LIMIT ?3")?;
        let rows = stmt.query_map(params![stream.as_str(), after as i64, limit as i64], |r| {
            Ok(QueuedItem { stream, number: r.get::<_, i64>(0)? as u64, sha256: r.get(1)?, payload: r.get(2)? })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Records that the server acknowledged everything up to and including `number`. The position never moves
    /// backwards here (see [`Queue::rewind`]) and never beyond what was queued. Returns the new position.
    pub fn ack_through(&self, stream: Stream, number: u64) -> Result<u64> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE streams SET acked = MAX(acked, MIN(?2, last_number)) WHERE stream = ?1",
            params![stream.as_str(), number as i64],
        )?;
        let acked: Option<i64> = tx.query_row("SELECT acked FROM streams WHERE stream = ?1", [stream.as_str()], |r| r.get(0)).optional()?;
        let acked = acked.unwrap_or(0);
        tx.execute(
            "UPDATE items SET acked_at = ?3 WHERE stream = ?1 AND number <= ?2 AND acked_at IS NULL",
            params![stream.as_str(), acked, now_secs()],
        )?;
        tx.commit()?;
        Ok(acked as u64)
    }

    /// Moves the acknowledged position back to `to`, because the server knows less than the queue believed (it was
    /// restored from a backup, say). Possible only while the items above `to` are still kept.
    pub fn rewind(&self, stream: Stream, to: u64) -> Result<Rewind> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let acked: i64 = tx.query_row("SELECT acked FROM streams WHERE stream = ?1", [stream.as_str()], |r| r.get(0)).optional()?.unwrap_or(0);
        if to as i64 >= acked {
            return Ok(Rewind::Done);
        }
        let oldest: Option<i64> = tx.query_row("SELECT MIN(number) FROM items WHERE stream = ?1 AND number > ?2", params![stream.as_str(), to as i64], |r| r.get(0))?;
        if oldest != Some(to as i64 + 1) {
            return Ok(Rewind::Pruned { oldest: oldest.map(|n| n as u64) });
        }
        tx.execute("UPDATE streams SET acked = ?2 WHERE stream = ?1", params![stream.as_str(), to as i64])?;
        tx.execute("UPDATE items SET acked_at = NULL, outcome = NULL WHERE stream = ?1 AND number > ?2", params![stream.as_str(), to as i64])?;
        tx.commit()?;
        Ok(Rewind::Done)
    }

    /// Notes what the server said about an item it acknowledged: `conflict`, or `rejected:<rule>`.
    pub fn set_outcome(&self, stream: Stream, number: u64, outcome: &str) -> Result<()> {
        self.conn().execute("UPDATE items SET outcome = ?3 WHERE stream = ?1 AND number = ?2", params![stream.as_str(), number as i64, outcome])?;
        Ok(())
    }

    /// The outcome noted for an item, if any.
    pub fn outcome(&self, stream: Stream, number: u64) -> Result<Option<String>> {
        let found: Option<Option<String>> = self
            .conn()
            .query_row("SELECT outcome FROM items WHERE stream = ?1 AND number = ?2", params![stream.as_str(), number as i64], |r| r.get(0))
            .optional()?;
        Ok(found.flatten())
    }

    /// Deletes acknowledged items that were acknowledged at least `retention` ago. Returns how many.
    pub fn prune(&self, retention: Duration) -> Result<usize> {
        self.prune_at(retention, now_secs())
    }

    pub(crate) fn prune_at(&self, retention: Duration, now: i64) -> Result<usize> {
        let cutoff = now - retention.as_secs() as i64;
        Ok(self.conn().execute("DELETE FROM items WHERE acked_at IS NOT NULL AND acked_at <= ?1", [cutoff])?)
    }

    /// Counters of every stream.
    pub fn counts(&self) -> Result<Vec<StreamCounts>> {
        let conn = self.conn();
        let mut out = Vec::new();
        for stream in Stream::ALL {
            let (queued, acked): (i64, i64) = conn
                .query_row("SELECT last_number, acked FROM streams WHERE stream = ?1", [stream.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .unwrap_or((0, 0));
            let retained: i64 = conn.query_row("SELECT COUNT(*) FROM items WHERE stream = ?1 AND acked_at IS NOT NULL", [stream.as_str()], |r| r.get(0))?;
            out.push(StreamCounts { stream, queued: queued as u64, acked: acked as u64, pending: (queued - acked) as u64, retained: retained as u64 });
        }
        Ok(out)
    }

    pub fn counts_of(&self, stream: Stream) -> Result<StreamCounts> {
        Ok(self.counts()?.into_iter().find(|c| c.stream == stream).expect("every stream has counters"))
    }
}
