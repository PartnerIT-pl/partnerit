//! Bounded line reading shared by the verifier, the writer's start-up scan and the reader.

use std::io::{self, BufRead};

/// Maximum length of one stored line, including its newline: 1 MiB.
///
/// [`crate::Writer::append`] refuses a record whose line would exceed it ([`crate::AuditError::RecordTooLong`]) before
/// anything is written. Every reader stops at this limit, so reading memory is bounded by it whatever the file holds.
/// A longer "line" in a file is damage ([`crate::ProblemKind::LineTooLong`]).
pub const MAX_LINE_LEN: usize = 1024 * 1024;

pub(crate) enum LineRead {
    /// Nothing left.
    Eof,
    /// A line is in the buffer; `terminated` tells whether it ends with a newline (not at the end of the file: false).
    Line { terminated: bool },
    /// [`MAX_LINE_LEN`] bytes were read without a newline. The buffer holds those bytes; the rest is not read.
    TooLong,
}

/// Reads one line into `buf` (cleared first), at most [`MAX_LINE_LEN`] bytes.
pub(crate) fn read_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<LineRead> {
    buf.clear();
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(if buf.is_empty() { LineRead::Eof } else { LineRead::Line { terminated: false } });
        }
        let window = &avail[..avail.len().min(MAX_LINE_LEN - buf.len())];
        if let Some(i) = window.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(&window[..=i]);
            r.consume(i + 1);
            return Ok(LineRead::Line { terminated: true });
        }
        let n = window.len();
        buf.extend_from_slice(window);
        r.consume(n);
        if buf.len() >= MAX_LINE_LEN {
            return Ok(LineRead::TooLong);
        }
    }
}
