//! Errors of the knowledge base. Messages name the file, the identifier or the rule involved and never hold a
//! secret or the text that carried one.

use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", invalid_text(what, value, reason))]
    Invalid { what: &'static str, value: String, reason: &'static str },
    /// A note, or the basis of a fact, that does not fit one item of the synchronisation queue.
    #[error("the {what} takes {size} bytes as it is stored and sent, and the most is {most}: a note travels to the server in one piece of at most 256 KiB. Nothing was stored. Shorten it, or split it into several notes")]
    TooBig { what: &'static str, size: usize, most: usize },
    #[error("unknown collector {0:?}")]
    UnknownCollector(String),
    #[error("nothing is known about host {0}")]
    UnknownHost(String),
    /// A note whose text matched a secret rule. Only the rule is named.
    #[error("the note was refused: it looks like it contains a secret (rule {rule}). Nothing was stored; write the note without the value")]
    SecretInNote { rule: String },
    #[error("there is no note {0}; it may have been deleted")]
    UnknownNote(String),
    /// Only the person who wrote a note changes or deletes it.
    #[error("the note {0} was not written by this person")]
    NotYourNote(String),
    /// What a person, not an agent, recorded: no agent takes it back.
    #[error("{0} was not recorded by an agent, so no agent takes it back")]
    NotAnAgents(String),
    #[error("there is no way in {0} of this host")]
    UnknownAccessEntry(String),
    /// Only what the person retired is deleted.
    #[error("the way in {0} is not retired; retire it before it is deleted")]
    AccessEntryNotRetired(String),
    /// The caller saw an older version of the note than the one stored now.
    #[error("the note {note} was changed in the meantime (revision {revision}); nothing was stored")]
    NoteChanged { note: String, revision: u32 },
    /// An agent's fact whose subject, key, value, basis or session matched a secret rule. Only the rule is named.
    #[error("the fact was refused: it looks like it contains a secret (rule {rule}). Nothing was stored; record where the secret is kept, never its value")]
    SecretInFact { rule: String },
    #[error("the knowledge base file {} is corrupt at line {line}: {reason}; the file was left untouched", path.display())]
    Corrupt { path: PathBuf, line: usize, reason: String },
    /// The old layout's facts of a host and the new layout's facts of the same host both exist: the migration does
    /// not choose between them.
    #[error("the knowledge base cannot be moved to its new layout: both {} and {} hold facts of the same host; keep one of them (nothing was changed)", old.display(), new.display())]
    LayoutConflict { old: PathBuf, new: PathBuf },
    #[error("the knowledge base in {} has layout version {found}, this build reads up to {supported}; nothing was changed", root.display())]
    NewerLayout { root: PathBuf, found: u64, supported: u64 },
    #[error("the knowledge base in {} is in use by another process (lock file {})", dir.display(), lock.display())]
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
