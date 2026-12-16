//! Errors of the registry. Messages name the file or the identifier involved and never hold a secret.

use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{what} {value:?} is not valid: {reason}")]
    Invalid { what: &'static str, value: String, reason: &'static str },
    #[error("the prefix {0:?} is already used by another system")]
    DuplicatePrefix(String),
    #[error("unknown host {0}")]
    UnknownHost(String),
    /// An operation for one kind of record was asked of another kind.
    #[error("the record {host} is a {}, not a {}", found.label(), needed.label())]
    WrongKind { host: String, found: crate::RecordKind, needed: crate::RecordKind },
    /// The address or the machine name of a host that is known by its key: they come from its connections.
    #[error("the host {host} is known by its key or certificate, so its {what} comes from its connections and is not edited")]
    Identified { host: String, what: &'static str },
    #[error("unknown system {0}")]
    UnknownSystem(String),
    #[error("the system {0} was deleted and is not taken back")]
    DeletedSystem(String),
    #[error("the registry file {} is corrupt: {reason}; the file was left untouched", path.display())]
    Corrupt { path: PathBuf, reason: String },
    #[error("the registry file {} has format version {found}, this build reads up to {supported}; the file was left untouched", path.display())]
    NewerVersion { path: PathBuf, found: u64, supported: u64 },
    #[error("the registry in {} is in use by another process (lock file {})", dir.display(), lock.display())]
    Locked { dir: PathBuf, lock: PathBuf },
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, #[source] source: std::io::Error },
}

pub(crate) fn invalid(what: &'static str, value: &str, reason: &'static str) -> Error {
    Error::Invalid { what, value: value.chars().take(80).collect(), reason }
}
