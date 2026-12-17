//! Errors of the library.

use std::{fmt, io, path::PathBuf};

/// Text that `bd` wrote to its standard error.
///
/// It may echo the user's issue text, so it never reaches a log or a message by accident: `Display` and `Debug`
/// show only its size. The caller that wants to show it passes [`Captured::expose`] through the secret redaction
/// first.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Captured(String);

impl Captured {
    pub fn new(text: String) -> Self {
        Self(text)
    }

    /// The raw text. Redact it before it is shown, logged or stored.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Captured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} bytes of bd stderr withheld]", self.0.len())
    }
}

impl fmt::Debug for Captured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bundled bd: {0}")]
    Sidecar(#[from] partnerit_sidecar::Error),
    #[error("bd has no build for this platform")]
    UnsupportedPlatform,
    #[error("the bundled bd at {0} changed after it was verified; refusing to run it")]
    BdChanged(PathBuf),
    #[error("invalid issue prefix {prefix:?}: {reason}")]
    InvalidPrefix { prefix: String, reason: &'static str },
    #[error("issue prefix {prefix:?} is already used by {held_by}")]
    PrefixTaken { prefix: String, held_by: String },
    #[error("the database of {target} has the prefix {existing:?}, not {requested:?}")]
    PrefixMismatch { target: String, existing: String, requested: String },
    #[error("invalid {what} {value:?}: {reason}")]
    InvalidName { what: &'static str, value: String, reason: &'static str },
    #[error("{} is outside the data root {}", .path.display(), .root.display())]
    OutsideRoot { path: PathBuf, root: PathBuf },
    #[error("the data root {} is not usable: {reason}", .root.display())]
    BadRoot { root: PathBuf, reason: &'static str },
    #[error("the database of {0} is in use right now (a command of `bd` is running on it); try again when it has finished")]
    Busy(String),
    #[error("there is no database for {0} yet (it is created by the first write)")]
    NoDatabase(String),
    #[error("{0}")]
    NotAllowed(String),
    #[error("bd {subcommand} failed with exit code {}: {stderr}", .code.map_or("none (killed by a signal)".to_string(), |c| c.to_string()))]
    Failed { subcommand: String, code: Option<i32>, stderr: Captured },
    #[error("bd {subcommand} did not finish within {seconds} s and was stopped")]
    TimedOut { subcommand: String, seconds: u64 },
    #[error("cannot run bd: {0}")]
    Spawn(io::Error),
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("the move is switched but not finished ({0}); it is finished at the next start")]
    MoveUnfinished(String),
    #[error("cannot read the output of bd {subcommand}: {detail}")]
    Parse { subcommand: String, detail: String },
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io_err(context: impl Into<String>, source: io::Error) -> Error {
    Error::Io { context: context.into(), source }
}
