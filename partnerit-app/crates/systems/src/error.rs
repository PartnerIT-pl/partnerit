//! Errors of the registry. Messages name the file or the identifier involved and never hold a secret.

use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", invalid_text(what, value, reason))]
    Invalid { what: &'static str, value: String, reason: &'static str },
    /// A prefix is unique within one workspace ("no workspace" counts as one), not in the whole registry.
    #[error("the prefix {0:?} is already used by another system of the same workspace")]
    DuplicatePrefix(String),
    /// The prefix of the issues that belong to no system ([`crate::GENERAL_PREFIX`]).
    #[error("the prefix {0:?} is reserved for the issues that belong to no system")]
    ReservedPrefix(String),
    /// A system cannot go to a workspace (or a workspace's content one level up) where its prefix is used: the other system.
    #[error("the prefix {prefix:?} is already used by the system {name:?} ({system}) in the place the system would go to")]
    PrefixUsed { prefix: String, system: String, name: String },
    #[error("unknown host {0}")]
    UnknownHost(String),
    /// An operation for one kind of record was asked of another kind.
    #[error("the record {host} is a {}, not a {}", found.label(), needed.label())]
    WrongKind { host: String, found: crate::RecordKind, needed: crate::RecordKind },
    /// The address or the machine name of a host that is known by its key: they come from its connections.
    #[error("the host {host} is known by its key or certificate, so its {what} comes from its connections and is not edited")]
    Identified { host: String, what: &'static str },
    /// The person decides only about an address that waits for them ([`crate::AddressRecord::claimed`]).
    #[error("the host {0} has no such address that waits for the person")]
    AddressNotWaiting(String),
    #[error("the host {0} has no other address")]
    OnlyAddress(String),
    #[error("unknown system {0}")]
    UnknownSystem(String),
    #[error("the system {0} was deleted and is not taken back")]
    DeletedSystem(String),
    #[error("unknown workspace {0}")]
    UnknownWorkspace(String),
    #[error("there is already a workspace named {0:?} in the same place")]
    WorkspaceNameTaken(String),
    #[error("there can be at most {most} {what}")]
    WorkspaceLimit { what: &'static str, most: usize },
    #[error("the workspace {0} cannot be moved into itself or into a workspace below it")]
    WorkspaceCycle(String),
    /// Something came into the workspace or left it since the person looked.
    #[error("the content of the workspace {0} has changed")]
    WorkspaceChanged(String),
    /// The own workspace of a host counts only while it is in no system.
    #[error("the host {0} is in a system, so it is in the workspace of that system")]
    HostFollowsSystems(String),
    /// An agent's call reached a record outside its workspace. It carries no name and no identifier: the text may go to
    /// the agent.
    #[error("it belongs to another workspace")]
    OutsideWorkspace,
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

/// An empty value is one that is never repeated (it may be a secret), so the text leaves it out.
fn invalid_text(what: &str, value: &str, reason: &str) -> String {
    if value.is_empty() {
        format!("{what} is not valid: {reason}")
    } else {
        format!("{what} {value:?} is not valid: {reason}")
    }
}
