//! Error types.

use crate::verify::Problem;
use std::fmt;
use std::path::PathBuf;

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
    /// An earlier write or sync failed; the writer must be reopened (which runs the recovery).
    Poisoned,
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
            Self::Poisoned => write!(f, "audit writer is poisoned by an earlier failed write or sync; reopen the log"),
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
