//! Error types.

use crate::verify::Problem;
use serde::Serialize;
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;

/// Why a log that was open cannot be written now. Safe to show: it holds the system's error text and no path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogFailure {
    /// For a program: `disk_full` (also a quota), `read_only`, `io_error` (any other error of the system) or
    /// `log_changed` (the file is not the one the writer wrote: replaced, shortened or damaged).
    pub code: &'static str,
    /// What failed last: `write`, `sync` or `check` (reading the file back before it is continued).
    pub operation: &'static str,
    /// The reason in English or, for an error of the system, in the system's words.
    pub reason: String,
    /// When the log failed first, UTC, RFC 3339.
    pub since: String,
    /// The writer tries again by itself. `false` for `log_changed`: such a file is never continued by itself.
    pub retrying: bool,
}

impl LogFailure {
    pub(crate) fn code_of(kind: ErrorKind) -> &'static str {
        match kind {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "disk_full",
            ErrorKind::ReadOnlyFilesystem => "read_only",
            _ => "io_error",
        }
    }
}

/// The reason and what happens next, for a sentence of a message to an agent (no full stop at the end).
impl fmt::Display for LogFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (since {}); ", self.reason, self.since)?;
        f.write_str(match self.retrying {
            true => "PartnerIT tries again by itself every few seconds and goes on as soon as the log can be written",
            false => "PartnerIT does not continue this file by itself: the user has to look at the audit log and restart the PartnerIT core",
        })
    }
}

/// Errors of the writer.
#[derive(Debug)]
pub enum AuditError {
    /// An I/O error.
    Io(std::io::Error),
    /// Another writer (this or another process) holds the lock on the file.
    Locked(PathBuf),
    /// The existing file is damaged somewhere other than its tail; it is left untouched.
    Corrupt(Problem),
    /// The file belongs to another device.
    DeviceMismatch {
        /// Device id found in the file.
        file: String,
        /// Device id the writer was configured with.
        configured: String,
    },
    /// The log cannot be written: the write or the sync of this call failed, or an earlier one did and the writer has not
    /// recovered yet. The writer tries again by itself (see the crate documentation, "After a failed write or sync").
    Failed(LogFailure),
    /// The record did not fit into one line of at most [`crate::MAX_LINE_LEN`] bytes: a shortened one was written in its
    /// place, with the length and the hash of its data (see the crate documentation, "Line limit").
    RecordTooLong {
        /// Length the line would have, with its newline.
        len: usize,
    },
    /// An event could not be encoded.
    Encode(serde_json::Error),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "audit log I/O error: {e}"),
            Self::Locked(p) => write!(f, "audit log {} is held by another writer", p.display()),
            Self::Corrupt(p) => write!(f, "audit log is damaged at line {} ({:?})", p.line, p.kind),
            Self::DeviceMismatch { file, configured } => {
                write!(f, "audit log belongs to device {file}, configured device is {configured}")
            }
            Self::Failed(e) => write!(f, "audit log cannot be written: {e}"),
            Self::RecordTooLong { len } => {
                write!(f, "audit record of {len} bytes exceeds the line limit of {} bytes; only a shortened record was written", crate::MAX_LINE_LEN)
            }
            Self::Encode(e) => write!(f, "audit event could not be encoded: {e}"),
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AuditError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
