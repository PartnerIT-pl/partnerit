use std::path::PathBuf;

/// Errors of the local queue.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Another process (or another open queue in this one) holds the lock on the queue directory.
    #[error("the queue in {} is in use by another process; only one process may write to it", .0.display())]
    Locked(PathBuf),
    #[error("queue storage error: {0}")]
    Storage(String),
    #[error("queue file error: {0}")]
    Io(String),
    #[error("the payload is {size} bytes; the server accepts at most {limit} per item")]
    PayloadTooLarge { size: usize, limit: usize },
    #[error("the payload must be a JSON object")]
    Payload,
    #[error("the queue file was made by a newer version (schema {0})")]
    Schema(i64),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
