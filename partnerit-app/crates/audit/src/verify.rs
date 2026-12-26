//! Walking and verifying a log.

use crate::chain::{self, FrameError};
use crate::lines::{read_line, LineRead, MAX_LINE_LEN};
use crate::model::{Event, Record};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

/// The state of a log after its last valid record. The server keeps the last one it saw, so that it can tell when
/// records were removed from the end.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// Number of valid records (equals `last_seq`, because sequence numbers start at 1 and have no gaps).
    pub count: u64,
    /// Sequence number of the last record, 0 for an empty log.
    pub last_seq: u64,
    /// Hash of the last record; empty for an empty log.
    pub last_hash: String,
}

/// What is wrong with a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemKind {
    /// The line is framed like a record but its hash does not match its bytes.
    BrokenHash,
    /// The record's `prev` is not the hash of the record before it.
    BrokenLink,
    /// A sequence number is missing (a record was removed).
    SequenceGap,
    /// A record is out of order (or repeated).
    Reordered,
    /// A complete line that is not a record, with no recovery record explaining it.
    Unparseable,
    /// The file ends in an incomplete line with no recovery record: a crash during a write, or garbage.
    TornTail,
    /// The record has a format version this implementation does not know.
    UnsupportedVersion,
    /// A line (or a damaged tail) is longer than [`MAX_LINE_LEN`]; reading stopped there.
    LineTooLong,
    /// The device id changed inside one file.
    DeviceChanged,
    /// A recovery record does not match the bytes it claims to describe.
    BadRecovery,
    /// The log is shorter than the expected head: records were removed from the end.
    Truncated,
    /// The log has the expected number of records but a different hash there.
    HeadMismatch,
}

/// The first problem found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// 1-based line number.
    pub line: u64,
    /// Byte offset of that line.
    pub offset: u64,
    /// What is wrong.
    pub kind: ProblemKind,
}

/// Failure of [`verify`].
#[derive(Debug)]
pub enum VerifyError {
    /// The file could not be read.
    Io(io::Error),
    /// The log is damaged.
    Problem(Problem),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read audit log: {e}"),
            Self::Problem(p) => write!(f, "audit log problem at line {} (offset {}): {:?}", p.line, p.offset, p.kind),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<io::Error> for VerifyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Verifies the whole file and returns its head.
pub fn verify(path: impl AsRef<Path>) -> Result<Head, VerifyError> {
    verify_against(path, None)
}

/// Verifies the whole file and, when `expected` is given, also that the log still contains the expected head: a log
/// shorter than it is [`ProblemKind::Truncated`], one with another hash at that sequence number is
/// [`ProblemKind::HeadMismatch`]. A log longer than the expected head is fine.
pub fn verify_against(path: impl AsRef<Path>, expected: Option<&Head>) -> Result<Head, VerifyError> {
    let walk = walk(path.as_ref(), expected)?;
    match walk.problem {
        Some(p) => Err(VerifyError::Problem(p)),
        None => Ok(walk.head),
    }
}

/// Bytes after the last valid record that are not part of the chain.
#[derive(Debug)]
pub(crate) struct Trailing {
    pub offset: u64,
    pub bytes: Vec<u8>,
}

/// Result of walking a file.
#[derive(Debug)]
pub(crate) struct Walk {
    pub head: Head,
    pub device: Option<String>,
    /// The first problem, if any.
    pub problem: Option<Problem>,
    /// Set when the problem is only that the file ends with bytes outside the chain.
    pub trailing: Option<Trailing>,
    /// Length of what was read, from the start of the file; meaningful when `problem` is absent or `trailing` is set.
    pub len: u64,
    /// The expected head is in the file (also said when the file ends with bytes outside the chain).
    pub expected_met: bool,
}

/// Where a walk begins: after a record that is known, or at the start of the file (the default).
#[derive(Debug, Clone, Default)]
pub(crate) struct Start {
    pub head: Head,
    pub offset: u64,
    pub device: Option<String>,
}

struct Line {
    offset: u64,
    no: u64,
    bytes: Vec<u8>,
    terminated: bool,
    too_long: bool,
}

struct Lines<R: BufRead> {
    r: R,
    offset: u64,
    no: u64,
    peeked: Option<Line>,
}

impl<R: BufRead> Lines<R> {
    fn read(&mut self) -> io::Result<Option<Line>> {
        let mut bytes = Vec::new();
        let (terminated, too_long) = match read_line(&mut self.r, &mut bytes)? {
            LineRead::Eof => return Ok(None),
            LineRead::Line { terminated } => (terminated, false),
            LineRead::TooLong => (false, true),
        };
        let n = bytes.len() as u64;
        let line = Line { offset: self.offset, no: self.no + 1, terminated, too_long, bytes };
        self.offset += n;
        self.no += 1;
        Ok(Some(line))
    }

    fn next(&mut self) -> io::Result<Option<Line>> {
        match self.peeked.take() {
            Some(l) => Ok(Some(l)),
            None => self.read(),
        }
    }

    fn peek(&mut self) -> io::Result<Option<&Line>> {
        if self.peeked.is_none() {
            self.peeked = self.read()?;
        }
        Ok(self.peeked.as_ref())
    }
}

/// Parses and hash-checks one line.
pub(crate) fn parse_line(line_bytes: &[u8], terminated: bool) -> Result<Record, ProblemKind> {
    if !terminated {
        return Err(ProblemKind::Unparseable);
    }
    let content = &line_bytes[..line_bytes.len() - 1];
    match chain::check_line(content) {
        Ok(_) => {}
        Err(FrameError::NotFramed) => return Err(ProblemKind::Unparseable),
        Err(FrameError::HashMismatch) => return Err(ProblemKind::BrokenHash),
    }
    let rec: Record = serde_json::from_slice(content).map_err(|_| ProblemKind::Unparseable)?;
    if rec.v != chain::FORMAT_VERSION {
        return Err(ProblemKind::UnsupportedVersion);
    }
    Ok(rec)
}

struct Pending {
    offset: u64,
    no: u64,
    kind: ProblemKind,
    bytes: Vec<u8>,
}

pub(crate) fn walk(path: &Path, expected: Option<&Head>) -> io::Result<Walk> {
    walk_from(File::open(path)?, Start::default(), expected)
}

/// [`walk`] over a file that is open already, from `start` on. Line numbers count from there.
pub(crate) fn walk_from(mut file: impl Read + Seek, start: Start, expected: Option<&Head>) -> io::Result<Walk> {
    file.seek(SeekFrom::Start(start.offset))?;
    let mut lines = Lines { r: BufReader::new(file), offset: start.offset, no: 0, peeked: None };
    let mut head = start.head;
    let mut device: Option<String> = start.device;
    let mut pending: Option<Pending> = None;
    let mut hash_at_expected: Option<String> = expected.filter(|e| e.last_seq == head.last_seq).map(|_| head.last_hash.clone());
    let mut ends_with_newline = true;
    let mut total_lines = 0u64;
    let mut total_len = start.offset;

    let fail = |head: Head, device: Option<String>, line: u64, offset: u64, kind: ProblemKind| Walk {
        head,
        device,
        problem: Some(Problem { line, offset, kind }),
        trailing: None,
        len: offset,
        expected_met: false,
    };

    while let Some(line) = lines.next()? {
        if line.too_long {
            return Ok(fail(head, device, line.no, line.offset, ProblemKind::LineTooLong));
        }
        total_lines = line.no;
        total_len = line.offset + line.bytes.len() as u64;
        ends_with_newline = line.terminated;
        let rec = match parse_line(&line.bytes, line.terminated) {
            Ok(r) => r,
            Err(kind) => {
                match pending.as_mut() {
                    Some(p) => {
                        p.bytes.extend_from_slice(&line.bytes);
                        // A torn fragment is at most one line, plus a partly written recovery record. More than that
                        // is not a crash, and keeping it all would make memory depend on the file.
                        if p.bytes.len() > 2 * MAX_LINE_LEN {
                            return Ok(fail(head, device, p.no, p.offset, ProblemKind::LineTooLong));
                        }
                    }
                    None => pending = Some(Pending { offset: line.offset, no: line.no, kind, bytes: line.bytes }),
                }
                continue;
            }
        };

        if let Some(p) = pending.take() {
            let explained = matches!(
                &rec.event,
                Event::LogRecovered { offset, length, sha256 }
                    if *offset == p.offset
                        && *length == p.bytes.len() as u64
                        && *sha256 == chain::sha256_hex(&p.bytes)
            );
            if !explained {
                let is_recovery = matches!(rec.event, Event::LogRecovered { .. });
                let (no, offset, kind) = if is_recovery {
                    (line.no, line.offset, ProblemKind::BadRecovery)
                } else {
                    (p.no, p.offset, p.kind)
                };
                return Ok(fail(head, device, no, offset, kind));
            }
        }

        match &device {
            None => device = Some(rec.device.clone()),
            Some(d) if *d != rec.device => {
                return Ok(fail(head, device, line.no, line.offset, ProblemKind::DeviceChanged));
            }
            _ => {}
        }

        let expected_seq = head.last_seq + 1;
        if rec.seq != expected_seq {
            let kind = if rec.seq < expected_seq {
                ProblemKind::Reordered
            } else {
                // A swap shows up as a jump forward followed by the missing number; a removal does not.
                let next_is_missing = lines
                    .peek()?
                    .and_then(|n| parse_line(&n.bytes, n.terminated).ok())
                    .is_some_and(|n| n.seq == expected_seq);
                if next_is_missing {
                    ProblemKind::Reordered
                } else {
                    ProblemKind::SequenceGap
                }
            };
            return Ok(fail(head, device, line.no, line.offset, kind));
        }
        let expected_prev =
            if head.last_seq == 0 { chain::genesis_hash(&rec.device) } else { head.last_hash.clone() };
        if rec.prev != expected_prev {
            return Ok(fail(head, device, line.no, line.offset, ProblemKind::BrokenLink));
        }

        head = Head { count: head.count + 1, last_seq: rec.seq, last_hash: rec.hash.clone() };
        if expected.is_some_and(|e| e.last_seq == rec.seq) {
            hash_at_expected = Some(rec.hash);
        }
    }

    let expected_met = expected.is_none_or(|e| hash_at_expected.as_deref() == Some(e.last_hash.as_str()));
    if let Some(p) = pending {
        let kind = if ends_with_newline { p.kind } else { ProblemKind::TornTail };
        // Everything from the first bad byte to the end of the file is outside the chain.
        return Ok(Walk {
            head,
            device,
            problem: Some(Problem { line: p.no, offset: p.offset, kind }),
            trailing: Some(Trailing { offset: p.offset, bytes: p.bytes }),
            len: total_len,
            expected_met,
        });
    }

    let mut problem = None;
    if let Some(e) = expected {
        let line = total_lines + 1;
        if head.last_seq < e.last_seq {
            problem = Some(Problem { line, offset: total_len, kind: ProblemKind::Truncated });
        } else if e.last_seq > 0 && !expected_met {
            problem = Some(Problem { line, offset: total_len, kind: ProblemKind::HeadMismatch });
        }
    }
    Ok(Walk { head, device, problem, trailing: None, len: total_len, expected_met })
}
