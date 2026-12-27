//! Flow control of one stream channel, and the queue of frames of one connection.
//!
//! The core may have at most [`WINDOW`] bytes of DATA on a channel that the client has not returned as CREDIT. What
//! does not fit waits in the channel's backlog. A backlog over its limit is dropped and the channel is marked
//! overflowed: an attach then gets a fresh paint once credit returns (the bytes in between are replaced by it), an
//! events channel ([`LineFlow`]) gets `missed`. The program and the other channels never wait for a slow client.

use crate::frame;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;

/// Bytes of DATA a channel may have outstanding (the previous core's initial credit).
pub const WINDOW: i64 = 256 * 1024;
/// Largest DATA frame the core sends from a backlog.
const MAX_FRAME: usize = 64 * 1024;

/// The frames waiting to be written to one connection. Calls, paints and CLOSE frames go here at once; DATA of a
/// stream goes here only within its credit, so the queue stays small.
pub struct Outbox {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    queued: AtomicUsize,
}

impl Outbox {
    pub fn new() -> (Outbox, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Outbox { tx, queued: AtomicUsize::new(0) }, rx)
    }

    pub fn send(&self, frame: Vec<u8>) {
        self.queued.fetch_add(1, Ordering::SeqCst);
        if self.tx.send(frame).is_err() {
            self.queued.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The writer has written one frame.
    pub fn written(&self) {
        self.queued.fetch_sub(1, Ordering::SeqCst);
    }

    /// Frames not written yet (0 also when the connection is gone).
    pub fn queued(&self) -> usize {
        if self.tx.is_closed() {
            0
        } else {
            self.queued.load(Ordering::SeqCst)
        }
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

pub struct Flow {
    pub credit: i64,
    backlog: Vec<u8>,
    head: usize,
    pub overflowed: bool,
    pub closed: bool,
}

impl Default for Flow {
    fn default() -> Self {
        Flow { credit: WINDOW, backlog: Vec::new(), head: 0, overflowed: false, closed: false }
    }
}

impl Flow {
    fn waiting(&self) -> usize {
        self.backlog.len() - self.head
    }

    pub fn is_drained(&self) -> bool {
        self.waiting() == 0
    }

    /// Sends `data` within the credit and keeps the rest; over `limit` waiting bytes the backlog is dropped and the
    /// channel is marked overflowed (nothing more is queued until the owner clears the mark).
    pub fn push(&mut self, out: &Outbox, channel: u32, data: &[u8], limit: usize) {
        if self.closed || self.overflowed || data.is_empty() {
            return;
        }
        let mut data = data;
        if self.is_drained() && self.credit > 0 {
            let n = data.len().min(self.credit as usize);
            for piece in data[..n].chunks(MAX_FRAME) {
                out.send(frame::encode(channel, frame::DATA, piece));
            }
            self.credit -= n as i64;
            data = &data[n..];
        }
        if data.is_empty() {
            return;
        }
        if self.waiting() + data.len() > limit {
            self.backlog.clear();
            self.head = 0;
            self.overflowed = true;
            return;
        }
        self.backlog.extend_from_slice(data);
    }

    /// Credit returned by the client: sends what waits, within the new credit.
    pub fn add_credit(&mut self, out: &Outbox, channel: u32, n: u32) {
        self.credit = (self.credit + i64::from(n)).min(WINDOW * 64);
        while self.credit > 0 && !self.is_drained() && !self.closed {
            let n = self.waiting().min(self.credit as usize).min(MAX_FRAME);
            out.send(frame::encode(channel, frame::DATA, &self.backlog[self.head..self.head + n]));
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

    /// Sends `data` now, whatever the credit (a paint, which must be one frame, or the last bytes before CLOSE).
    pub fn send_unmetered(&mut self, out: &Outbox, channel: u32, data: &[u8]) {
        if self.closed || data.is_empty() {
            return;
        }
        out.send(frame::encode(channel, frame::DATA, data));
        self.credit -= data.len() as i64;
    }

    /// Sends everything that waits, whatever the credit, then CLOSE with `payload`. Nothing follows it.
    pub fn close(&mut self, out: &Outbox, channel: u32, payload: &[u8]) {
        if self.closed {
            return;
        }
        if !self.is_drained() {
            let rest = self.backlog[self.head..].to_vec();
            for piece in rest.chunks(MAX_FRAME) {
                out.send(frame::encode(channel, frame::DATA, piece));
            }
        }
        self.backlog = Vec::new();
        self.head = 0;
        out.send(frame::encode(channel, frame::CLOSE, payload));
        self.closed = true;
    }
}

/// The flow of an events channel: whole lines, in the scheme of [`Flow`]. A line is sent whole or dropped whole, so a
/// `missed` line never stands behind the first half of another (job-7h6; `crates/link` keeps its event lines the same
/// way). A line may take the credit below zero: the next one then waits until the client has returned it.
pub struct LineFlow {
    credit: i64,
    lines: std::collections::VecDeque<Vec<u8>>,
    waiting: usize,
    overflowed: bool,
    pub closed: bool,
}

impl Default for LineFlow {
    fn default() -> Self {
        LineFlow { credit: WINDOW, lines: Default::default(), waiting: 0, overflowed: false, closed: false }
    }
}

impl LineFlow {
    fn send_ready(&mut self, out: &Outbox, channel: u32) {
        while self.credit > 0 {
            let Some(line) = self.lines.pop_front() else { break };
            self.waiting -= line.len();
            self.credit -= line.len() as i64;
            for piece in line.chunks(MAX_FRAME) {
                out.send(frame::encode(channel, frame::DATA, piece));
            }
        }
    }

    /// Queues one line; false when it was dropped. Lines that wait beyond `limit` bytes are dropped and the channel is
    /// marked overflowed until credit returns. A line over the limit by itself on a channel where nothing waits is sent
    /// all the same: nothing outstanding would bring the credit that clears the mark.
    pub fn push(&mut self, out: &Outbox, channel: u32, line: &[u8], limit: usize) -> bool {
        if self.closed || self.overflowed {
            return false;
        }
        let at_once = self.lines.is_empty() && self.credit > 0;
        if !at_once && self.waiting + line.len() > limit {
            self.lines.clear();
            self.waiting = 0;
            self.overflowed = true;
            return false;
        }
        self.waiting += line.len();
        self.lines.push_back(line.to_vec());
        self.send_ready(out, channel);
        true
    }

    /// Credit returned by the client. An overflowed channel that has credit again sends `missed` first.
    pub fn add_credit(&mut self, out: &Outbox, channel: u32, n: u32, missed: impl FnOnce() -> Vec<u8>) {
        if self.closed {
            return;
        }
        self.credit = (self.credit + i64::from(n)).min(WINDOW * 64);
        if self.overflowed && self.credit > 0 {
            self.overflowed = false;
            let line = missed();
            self.waiting += line.len();
            self.lines.push_back(line);
        }
        self.send_ready(out, channel);
    }

    /// Sends the lines that wait, whatever the credit, then CLOSE with `payload`. Nothing follows it.
    pub fn close(&mut self, out: &Outbox, channel: u32, payload: &[u8]) {
        if self.closed {
            return;
        }
        self.credit = i64::MAX;
        self.send_ready(out, channel);
        out.send(frame::encode(channel, frame::CLOSE, payload));
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line that meets the end of the credit, then an overflow: the client reads whole lines, the first one and
    /// `missed`, and the events after it (job-7h6: the first line was cut and swallowed the `missed` that followed).
    #[test]
    fn a_line_at_the_end_of_the_credit_is_never_cut() {
        let (out, mut rx) = Outbox::new();
        let line = |c: char, n: usize| [vec![c as u8; n - 1], b"\n".to_vec()].concat();
        let read = |rx: &mut mpsc::UnboundedReceiver<Vec<u8>>| -> Vec<(char, usize)> {
            let bytes: Vec<u8> = drain(rx, &out).iter().flat_map(|f| f[frame::HEADER_LEN..].to_vec()).collect();
            assert!(bytes.is_empty() || bytes.ends_with(b"\n"), "only whole lines");
            bytes.split_inclusive(|b| *b == b'\n').map(|l| (l[0] as char, l.len())).collect()
        };
        let mut f = LineFlow::default();
        let window = WINDOW as usize;
        assert!(f.push(&out, 3, &line('a', window - 10), 100));
        assert!(f.push(&out, 3, &line('b', 50), 100), "goes whole, ten bytes of credit are enough");
        assert!(f.push(&out, 3, &line('c', 60), 100), "waits");
        assert!(!f.push(&out, 3, &line('d', 60), 100), "over the limit: dropped with what waited");
        assert_eq!(read(&mut rx), [('a', window - 10), ('b', 50)]);
        f.add_credit(&out, 3, 40, || unreachable!("no credit yet"));
        f.add_credit(&out, 3, window as u32, || line('m', 20));
        assert!(f.push(&out, 3, &line('e', 30), 100));
        assert_eq!(read(&mut rx), [('m', 20), ('e', 30)]);
        // A line over the limit where nothing waits is sent.
        assert!(f.push(&out, 3, &line('x', 500), 100));
        assert_eq!(read(&mut rx), [('x', 500)]);
        f.close(&out, 3, b"{}");
        assert_eq!(drain(&mut rx, &out).last().unwrap()[4], frame::CLOSE);
        assert!(!f.push(&out, 3, &line('y', 5), 100));
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>, out: &Outbox) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Ok(f) = rx.try_recv() {
            out.written();
            v.push(f);
        }
        v
    }

    #[test]
    fn data_beyond_the_window_waits_for_credit_and_overflow_drops_it() {
        let (out, mut rx) = Outbox::new();
        let mut f = Flow::default();
        f.push(&out, 3, &vec![1u8; WINDOW as usize + 10], 100);
        let sent: usize = drain(&mut rx, &out).iter().map(|fr| fr.len() - frame::HEADER_LEN).sum();
        assert_eq!(sent, WINDOW as usize);
        assert_eq!(f.credit, 0);
        f.add_credit(&out, 3, 4);
        let frames = drain(&mut rx, &out);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len() - frame::HEADER_LEN, 4);
        f.push(&out, 3, &[0u8; 200], 100);
        assert!(f.overflowed);
        assert!(drain(&mut rx, &out).is_empty());
        f.close(&out, 3, b"{}");
        let frames = drain(&mut rx, &out);
        assert_eq!(frames.last().unwrap()[4], frame::CLOSE);
        assert_eq!(out.queued(), 0);
    }
}
