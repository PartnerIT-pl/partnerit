//! Errors and warnings of the feeder. Neither ever holds the text of a secret.

use std::fmt;

/// What stops a source (or the feeder from opening). Plain strings, so the value can be cloned, compared and shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("file error: {0}")]
    Io(String),
    #[error("queue error: {0}")]
    Queue(String),
    #[error("the cursor file {path} cannot be used: {reason}")]
    CursorFile { path: String, reason: String },
    /// The audit log is not the file the cursor was made for. Nothing more is enqueued from the audit log until a
    /// person has looked at it.
    #[error("the audit log no longer matches the cursor at record {seq}: {reason}")]
    AuditMismatch { seq: u64, reason: String },
    #[error("the audit log {0}")]
    AuditLog(String),
    #[error("the queue holds fewer {stream} items ({queued}) than the cursor has seen ({recorded}): the queue file was replaced")]
    QueueReplaced { stream: &'static str, queued: u64, recorded: u64 },
    /// Items that the cursor has not seen were pruned from the queue (acknowledged, then kept past the retention)
    /// before the feeder opened, so their identity cannot be read back. Enqueuing the source's items again would store
    /// them twice on the server (and break the audit chain), so the stream is not fed until a person has looked at it.
    #[error("the {stream} queue items after number {recorded} were pruned before the feeder could fold them into its cursor (the oldest left is {oldest:?}); the stream is not fed, because it could enqueue the source's items a second time")]
    PrunedBeforeFold { stream: &'static str, recorded: u64, oldest: Option<u64> },
    #[error("Beads: {0}")]
    Beads(String),
    #[error("knowledge base: {0}")]
    Kb(String),
    /// An item that the server's intake would refuse as a whole batch (and so block its stream) is not enqueued.
    #[error("the {stream} item {id} lacks what the server's intake needs: {reason}")]
    Index { stream: &'static str, id: String, reason: String },
    /// Raised only by the crash hook of the tests.
    #[error("simulated crash before the cursor was written")]
    Injected,
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl From<partnerit_sync::Error> for Error {
    fn from(e: partnerit_sync::Error) -> Self {
        Error::Queue(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What was done about a secret in a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAction {
    /// The text was replaced by the `[REDACTED:<type>:<n>]` marker and the item went on.
    Redacted,
    /// The body of the item was left out; the item keeps its identity (and, for the audit log, its chain fields).
    Withheld,
}

/// Something the caller should see, but that did not stop the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A payload was larger than one queue item may be; its body was left out and replaced by a stub.
    Oversized { stream: &'static str, id: String, bytes: usize },
    /// The last check found a secret. `rule` is the rule's identifier, never the text.
    Secret { stream: &'static str, id: String, rule: String, action: SecretAction },
    /// An audit record does not continue the chain from the one before it (the server will flag it too).
    AuditChain { seq: u64, reason: &'static str },
    /// Lines of the audit log that are not records (the fragments a recovery record describes) were passed over.
    AuditSkippedLines { count: u64 },
    /// A Beads journal could not be continued; a full export was enqueued instead.
    JournalBreak { database_id: String, reason: String },
    /// The server acknowledged journal records and they were deleted from the journal of a Beads database.
    JournalPruned { database_id: String, records: u64 },
    /// The position the server acknowledged does not fit the journal (replaced, pruned, another database): nothing was
    /// deleted; the read of the journal finds the same break and enqueues a full export.
    JournalPruneRefused { database_id: String, reason: String },
    /// A database the cursor knows has no directory (or no database) any more; it is skipped.
    DatabaseGone { database_id: String },
    /// A database could not be read this time; the others went on.
    DatabaseUnreadable { database_id: String, reason: String },
    /// After a restart the queue held items that the cursor had not recorded; the cursor was moved over them
    /// instead of enqueuing them a second time.
    Recovered { stream: &'static str, items: u64 },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Warning::Oversized { stream, id, bytes } => write!(f, "{stream} item {id} is {bytes} bytes; its body was left out"),
            Warning::Secret { stream, id, rule, action } => write!(f, "{stream} item {id}: secret rule {rule}, {}", match action {
                SecretAction::Redacted => "redacted",
                SecretAction::Withheld => "body withheld",
            }),
            Warning::AuditChain { seq, reason } => write!(f, "audit record {seq}: {reason}"),
            Warning::AuditSkippedLines { count } => write!(f, "{count} lines of the audit log are not records"),
            Warning::JournalBreak { database_id, reason } => write!(f, "{database_id}: the journal cannot be continued ({reason}); a full export was enqueued"),
            Warning::JournalPruned { database_id, records } => write!(f, "{database_id}: {records} acknowledged journal records were deleted"),
            Warning::JournalPruneRefused { database_id, reason } => write!(f, "{database_id}: the acknowledged journal position does not fit the journal ({reason}); nothing was deleted"),
            Warning::DatabaseGone { database_id } => write!(f, "{database_id}: the database is gone; skipped"),
            Warning::DatabaseUnreadable { database_id, reason } => write!(f, "{database_id}: {reason}"),
            Warning::Recovered { stream, items } => write!(f, "{stream}: {items} items were already in the queue after a restart"),
        }
    }
}
