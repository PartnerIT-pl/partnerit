//! Reading records, for test assertions and the audit view.

use crate::lines::{read_line, LineRead};
use crate::model::{ConversationId, Record};
use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::Path;

/// Selects records. An unset field matches everything.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Only records of this conversation.
    pub conversation: Option<ConversationId>,
    /// Only records of this session key.
    pub session: Option<String>,
}

impl Filter {
    fn matches(&self, r: &Record) -> bool {
        self.conversation.as_ref().is_none_or(|c| r.conversation.as_ref() == Some(c))
            && self.session.as_ref().is_none_or(|s| r.session.as_ref() == Some(s))
    }
}

/// Why a line could not be returned as a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadErrorKind {
    /// A complete line that is not a record (for example a recovered fragment). Iteration continues.
    NotARecord,
    /// A line longer than [`crate::MAX_LINE_LEN`]. Iteration ends after this error.
    LineTooLong,
    /// The file could not be read. Iteration ends after this error.
    Io,
}

/// A line that is not returned as a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    /// What happened.
    pub kind: ReadErrorKind,
    /// 1-based line number.
    pub line: u64,
    /// Byte offset of the line.
    pub offset: u64,
}

/// Iterates over the records of a log. It does not verify hashes (use [`crate::verify`]) and takes no lock, so it can
/// run while a writer appends: an incomplete last line is not returned, and the iterator picks it up when it is
/// complete. At the end of the file `next` returns `None`; calling it again later returns the records appended since.
/// Use `by_ref()` when you need to keep the reader after a `for` loop or an adapter.
///
/// Complete lines that are not records are returned as `Err` (they are the fragments a recovery record describes).
pub struct RecordReader {
    r: BufReader<File>,
    pos: u64,
    line: u64,
    filter: Filter,
    done: bool,
}

impl RecordReader {
    /// Opens `path` for reading from the start.
    pub fn open(path: impl AsRef<Path>) -> io::Result<RecordReader> {
        Ok(RecordReader { r: BufReader::new(File::open(path)?), pos: 0, line: 0, filter: Filter::default(), done: false })
    }

    /// Sets the filter.
    pub fn filter(mut self, filter: Filter) -> RecordReader {
        self.filter = filter;
        self
    }

    /// Reads all matching records that are complete now.
    pub fn collect_records(path: impl AsRef<Path>, filter: Filter) -> io::Result<Vec<Record>> {
        Ok(Self::open(path)?.filter(filter).filter_map(Result::ok).collect())
    }
}

impl Iterator for RecordReader {
    type Item = Result<Record, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut bytes = Vec::new();
        loop {
            let err = |kind, this: &mut Self| {
                this.done = true;
                Some(Err(ReadError { kind, line: this.line + 1, offset: this.pos }))
            };
            match read_line(&mut self.r, &mut bytes) {
                Err(_) => return err(ReadErrorKind::Io, self),
                Ok(LineRead::Eof) => return None,
                Ok(LineRead::TooLong) => return err(ReadErrorKind::LineTooLong, self),
                Ok(LineRead::Line { terminated: false }) => {
                    // Being written right now. Go back to the start of the line and wait.
                    if self.r.seek(SeekFrom::Start(self.pos)).is_err() {
                        return err(ReadErrorKind::Io, self);
                    }
                    return None;
                }
                Ok(LineRead::Line { terminated: true }) => {}
            }
            let offset = self.pos;
            self.pos += bytes.len() as u64;
            self.line += 1;
            match serde_json::from_slice::<Record>(&bytes[..bytes.len() - 1]) {
                Ok(rec) if self.filter.matches(&rec) => return Some(Ok(rec)),
                Ok(_) => continue,
                Err(_) => {
                    return Some(Err(ReadError { kind: ReadErrorKind::NotARecord, line: self.line, offset }));
                }
            }
        }
    }
}
