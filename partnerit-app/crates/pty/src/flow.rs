//! Flow control of one stream channel, and the queue of frames of one connection.
//!
//! The core may have at most [`WINDOW`] bytes of DATA on a channel that the client has not returned as CREDIT. What
//! does not fit waits in the channel's backlog. A backlog over its limit is dropped and the channel is marked
//! overflowed: an attach then gets a fresh paint once credit returns (the bytes in between are replaced by it), an
//! events channel gets `missed`. The program and the other channels never wait for a slow client.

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

#[cfg(test)]
mod tests {
    use super::*;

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
