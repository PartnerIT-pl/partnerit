//! Flow control of the sending side of one byte stream or events channel (the CREDIT scheme of
//! `partnerit-core/src/flow.rs`, on the link's streams tier).
//!
//! A sender may have at most [`WINDOW`] bytes of DATA on a channel that the receiver has not returned as CREDIT. What
//! does not fit waits in the channel's backlog. A backlog over its limit is dropped and the channel is marked
//! overflowed: a terminal then sends a fresh paint once credit returns, an events channel sends `missed`.

use crate::frame;
use crate::sched::{Out, Outgoing};

/// Bytes of DATA a channel may have outstanding.
pub const WINDOW: i64 = 256 * 1024;
/// Largest DATA frame sent from a backlog.
const MAX_FRAME: usize = 64 * 1024;
/// Largest DATA frame of a paint, half of what a frame may carry ([`frame::MAX_PAYLOAD`]). A paint is far below it unless
/// the terminal is huge; the rest of one above it follows in further frames, which build the same screen.
const PAINT_FRAME: usize = frame::MAX_PAYLOAD / 2;

pub(crate) struct Flow {
    /// Its DATA may be compressed: a terminal's bytes. A relay's bytes are not (TLS of the login view, or a browser's
    /// requests, whose secrets compression next to other content could expose by their length).
    compress: bool,
    pub(crate) credit: i64,
    backlog: Vec<u8>,
    head: usize,
    pub(crate) overflowed: bool,
    pub(crate) closed: bool,
}

impl Default for Flow {
    fn default() -> Self {
        Flow { compress: false, credit: WINDOW, backlog: Vec::new(), head: 0, overflowed: false, closed: false }
    }
}

fn data(out: &Out, channel: u32, piece: &[u8], compress: bool) {
    let f = frame::encode(channel, frame::DATA, piece);
    out.stream(if compress { Outgoing::compressible(f) } else { Outgoing::plain(f) });
}

impl Flow {
    /// The flow of a terminal's bytes, which the writer may compress.
    pub(crate) fn compressed() -> Flow {
        Flow { compress: true, ..Flow::default() }
    }

    pub(crate) fn waiting(&self) -> usize {
        self.backlog.len() - self.head
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.waiting() == 0
    }

    /// Sends `bytes` within the credit and keeps the rest; over `limit` waiting bytes the backlog is dropped and the
    /// channel is marked overflowed (nothing more is queued until the owner clears the mark). False when it overflowed.
    pub(crate) fn push(&mut self, out: &Out, channel: u32, bytes: &[u8], limit: usize) -> bool {
        if self.closed || bytes.is_empty() {
            return true;
        }
        if self.overflowed {
            return false;
        }
        let mut bytes = bytes;
        if self.is_drained() && self.credit > 0 {
            let n = bytes.len().min(self.credit as usize);
            for piece in bytes[..n].chunks(MAX_FRAME) {
                data(out, channel, piece, self.compress);
            }
            self.credit -= n as i64;
            bytes = &bytes[n..];
        }
        if bytes.is_empty() {
            return true;
        }
        if self.waiting() + bytes.len() > limit {
            self.backlog.clear();
            self.head = 0;
            self.overflowed = true;
            return false;
        }
        self.backlog.extend_from_slice(bytes);
        true
    }

    /// Credit returned by the receiver: sends what waits, within the new credit.
    pub(crate) fn add_credit(&mut self, out: &Out, channel: u32, n: u32) {
        self.credit = (self.credit + i64::from(n)).min(WINDOW * 64);
        while self.credit > 0 && !self.is_drained() && !self.closed {
            let n = self.waiting().min(self.credit as usize).min(MAX_FRAME);
            data(out, channel, &self.backlog[self.head..self.head + n], self.compress);
            self.head += n;
            self.credit -= n as i64;
        }
        if self.is_drained() {
            self.backlog.clear();
            self.head = 0;
        } else if self.head > 1024 * 1024 && self.head * 2 > self.backlog.len() {
            self.backlog.drain(..self.head);
            self.head = 0;
        }
    }

    /// Sends `bytes` now as one frame, whatever the credit, and clears the overflow mark (a paint, which replaces
    /// everything that was dropped).
    pub(crate) fn send_unmetered(&mut self, out: &Out, channel: u32, bytes: &[u8]) {
        if self.closed {
            return;
        }
        self.backlog.clear();
        self.head = 0;
        self.overflowed = false;
        if bytes.is_empty() {
            return;
        }
        for piece in bytes.chunks(PAINT_FRAME) {
            data(out, channel, piece, self.compress);
        }
        self.credit -= bytes.len() as i64;
    }

    /// Sends everything that waits, whatever the credit, then CLOSE with `payload`. Nothing follows it.
    pub(crate) fn close(&mut self, out: &Out, channel: u32, payload: &[u8]) {
        if self.closed {
            return;
        }
        if !self.is_drained() {
            let rest = self.backlog[self.head..].to_vec();
            for piece in rest.chunks(MAX_FRAME) {
                data(out, channel, piece, self.compress);
            }
        }
        self.backlog = Vec::new();
        self.head = 0;
        out.stream(Outgoing::plain(frame::encode(channel, frame::CLOSE, payload)));
        self.closed = true;
    }
}

/// Flow control of an events channel: like [`Flow`], but by whole lines. A line goes out whole once any credit is
/// left (the credit may go below zero by one line), and an overflow drops whole lines only, so the receiver never holds
/// the start of a line whose end was dropped, and the `missed` line that follows parses on its own.
pub(crate) struct LineFlow {
    credit: i64,
    lines: std::collections::VecDeque<Vec<u8>>,
    waiting: usize,
    overflowed: bool,
}

impl Default for LineFlow {
    fn default() -> Self {
        LineFlow { credit: WINDOW, lines: Default::default(), waiting: 0, overflowed: false }
    }
}

impl LineFlow {
    fn send_ready(&mut self, out: &Out, channel: u32) {
        while self.credit > 0 {
            let Some(line) = self.lines.pop_front() else { break };
            self.waiting -= line.len();
            for piece in line.chunks(MAX_FRAME) {
                data(out, channel, piece, true);
            }
            self.credit -= line.len() as i64;
        }
    }

    /// Queues one line; false when it was dropped (the channel overflowed now or before). A line that is over the limit
    /// by itself goes as the `missed` line in its place: it can wait for no credit, because on a channel with nothing
    /// outstanding no CREDIT would come any more. An overflow by lines that wait always has bytes outstanding.
    pub(crate) fn push(&mut self, out: &Out, channel: u32, line: Vec<u8>, limit: usize, missed: impl FnOnce() -> Vec<u8>) -> bool {
        if self.overflowed {
            return false;
        }
        let line = if line.len() > limit { missed() } else { line };
        if self.waiting + line.len() > limit {
            self.lines.clear();
            self.waiting = 0;
            self.overflowed = true;
            return false;
        }
        self.waiting += line.len();
        self.lines.push_back(line);
        self.send_ready(out, channel);
        true
    }

    /// Credit returned. Once an overflowed channel has credit again, the `missed` line goes first.
    pub(crate) fn add_credit(&mut self, out: &Out, channel: u32, n: u32, missed: impl FnOnce() -> Option<Vec<u8>>) {
        self.credit = (self.credit + i64::from(n)).min(WINDOW * 64);
        if self.overflowed && self.credit > 0 {
            self.overflowed = false;
            if let Some(line) = missed() {
                self.waiting += line.len();
                self.lines.push_front(line);
            }
        }
        self.send_ready(out, channel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::{missed_line, EVENTS_BACKLOG};

    fn lines(out: &Out) -> Vec<String> {
        let mut all = Vec::new();
        for f in out.written() {
            all.extend_from_slice(&f.payload);
        }
        String::from_utf8(all).unwrap().lines().map(|l| l.chars().take(40).collect()).collect()
    }

    #[test]
    fn an_event_that_is_too_large_is_reported_at_once_and_the_later_ones_arrive() {
        let out = Out::new(false);
        let mut f = LineFlow::default();
        assert!(f.push(&out, 3, b"one\n".to_vec(), EVENTS_BACKLOG, || unreachable!()));
        let huge = [vec![b'x'; EVENTS_BACKLOG], b"\n".to_vec()].concat();
        assert!(f.push(&out, 3, huge.clone(), EVENTS_BACKLOG, || missed_line(2)));
        assert!(f.push(&out, 3, b"three\n".to_vec(), EVENTS_BACKLOG, || unreachable!()));
        // No CREDIT came: nothing is outstanding that would bring one.
        assert_eq!(lines(&out), ["one", "{\"type\":\"missed\",\"seq\":2}", "three"]);
    }

    #[test]
    fn an_event_that_is_too_large_keeps_its_place_among_the_ones_that_wait() {
        let out = Out::new(false);
        let mut f = LineFlow::default();
        let first = [vec![b'a'; WINDOW as usize], b"\n".to_vec()].concat();
        assert!(f.push(&out, 3, first.clone(), EVENTS_BACKLOG, || unreachable!()));
        assert!(f.push(&out, 3, b"two\n".to_vec(), EVENTS_BACKLOG, || unreachable!()));
        assert!(f.push(&out, 3, vec![b'x'; EVENTS_BACKLOG + 1], EVENTS_BACKLOG, || missed_line(3)));
        assert_eq!(lines(&out).len(), 1, "the rest waits for credit");
        f.add_credit(&out, 3, first.len() as u32, || None);
        assert_eq!(lines(&out), ["two", "{\"type\":\"missed\",\"seq\":3}"]);
    }
}
