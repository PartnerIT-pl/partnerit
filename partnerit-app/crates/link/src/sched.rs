//! What one link writes, and in which order.
//!
//! Three tiers, each served only when the tiers above it have nothing ready:
//! 1. **control**: channel 0 (calls, replies, questions, answers, withdrawals) and the CREDIT and ACK frames of every
//!    channel;
//! 2. **streams**: terminal bytes, relay bytes, event lines, the window's input on a view, and the CLOSE of those
//!    channels (in order with their data);
//! 3. **frames**: the messages of desktop views, channel by channel in turn.
//!
//! A frame channel has at most [`VIEW_WINDOW`] binary messages unacknowledged; the rest wait in the channel. A binary
//! message that is a whole picture replaces every binary message of its channel that has not started to go out.
//! A binary message longer than [`PIECE`] goes out in pieces (`PART` frames, then a `DATA` frame), and the tiers
//! above are looked at again between two pieces, so a large picture on a slow transport delays a keystroke's echo or
//! an answer by one piece, not by the picture.

use crate::frame;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use zeroize::Zeroize;

/// Binary messages of a frame stream that may be unacknowledged (the window of `crates/services/src/desktop_view.rs`).
pub const VIEW_WINDOW: usize = 3;
/// The largest piece of a binary message written at once.
pub const PIECE: usize = 64 * 1024;

/// One encoded frame. A sensitive one (it carries a secret answer) is zeroed when it is written or dropped.
pub(crate) struct Outgoing {
    bytes: Vec<u8>,
    sensitive: bool,
}

impl Outgoing {
    pub(crate) fn plain(bytes: Vec<u8>) -> Outgoing {
        Outgoing { bytes, sensitive: false }
    }
    pub(crate) fn sensitive(bytes: Vec<u8>) -> Outgoing {
        Outgoing { bytes, sensitive: true }
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        if self.sensitive {
            self.bytes.zeroize();
        }
    }
}

/// One message waiting on a frame channel.
pub(crate) enum Queued {
    Text(String),
    Binary(Vec<u8>),
    Close(Vec<u8>),
}

/// What a frame channel reports to its sender: binary messages it no longer holds against the window, because the
/// window drew them (ACK) or because a whole picture replaced them before they went out.
pub(crate) type Released = mpsc::UnboundedSender<crate::msg::ViewEvent>;

struct ViewQueue {
    items: VecDeque<Queued>,
    /// Binary messages started on the wire and not acknowledged.
    inflight: usize,
    /// The rest of a binary message whose first pieces are written.
    current: Option<(Vec<u8>, usize)>,
    released: Released,
    closing: bool,
}

#[derive(Default)]
struct State {
    control: VecDeque<Outgoing>,
    streams: VecDeque<Outgoing>,
    views: BTreeMap<u32, ViewQueue>,
    /// The frame channel served last, so the channels take turns.
    turn: u32,
    /// No more frames are accepted; the writer ends once the tiers are empty.
    closing: bool,
    /// The transport is gone.
    dead: bool,
}

pub(crate) struct Out {
    state: Mutex<State>,
    wake: Notify,
}

/// Whether a binary message of `crates/services/src/desktop_view.rs` is a whole picture: one rectangle, the last of its
/// update, covering the whole desktop. Header: format u8, flags u8, x, y, width, height, desktop width, desktop height
/// (u16 LE each).
pub fn is_whole_picture(msg: &[u8]) -> bool {
    if msg.len() < 16 || msg[1] & 1 == 0 {
        return false;
    }
    let u = |i: usize| u16::from_le_bytes([msg[2 + i * 2], msg[3 + i * 2]]);
    u(0) == 0 && u(1) == 0 && u(2) == u(4) && u(3) == u(5) && u(2) > 0 && u(3) > 0
}

impl Out {
    pub(crate) fn new() -> Out {
        Out { state: Mutex::new(State::default()), wake: Notify::new() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn push(&self, f: impl FnOnce(&mut State)) -> bool {
        {
            let mut s = self.lock();
            if s.closing || s.dead {
                return false;
            }
            f(&mut s);
        }
        self.wake.notify_one();
        true
    }

    pub(crate) fn control(&self, o: Outgoing) -> bool {
        self.push(|s| s.control.push_back(o))
    }

    pub(crate) fn stream(&self, o: Outgoing) -> bool {
        self.push(|s| s.streams.push_back(o))
    }

    pub(crate) fn view_open(&self, channel: u32, released: Released) {
        self.push(|s| {
            s.views.insert(channel, ViewQueue { items: VecDeque::new(), inflight: 0, current: None, released, closing: false });
        });
    }

    /// Queues a message on a frame channel. False when the channel is closed or gone.
    pub(crate) fn view_push(&self, channel: u32, item: Queued) -> bool {
        let mut accepted = false;
        self.push(|s| {
            let Some(q) = s.views.get_mut(&channel) else { return };
            if q.closing {
                return;
            }
            accepted = true;
            if let Queued::Binary(m) = &item {
                if is_whole_picture(m) {
                    let before = q.items.len();
                    q.items.retain(|i| !matches!(i, Queued::Binary(_)));
                    let dropped = (before - q.items.len()) as u32;
                    if dropped > 0 {
                        let _ = q.released.send(crate::msg::ViewEvent::Released(dropped));
                    }
                }
            }
            if matches!(item, Queued::Close(_)) {
                q.closing = true;
            }
            q.items.push_back(item);
        });
        accepted
    }

    /// The window acknowledged `n` binary messages of a frame channel; never more than are unacknowledged.
    pub(crate) fn view_ack(&self, channel: u32, n: u32) {
        self.push(|s| {
            if let Some(q) = s.views.get_mut(&channel) {
                let n = (n as usize).min(q.inflight);
                q.inflight -= n;
                if n > 0 {
                    let _ = q.released.send(crate::msg::ViewEvent::Released(n as u32));
                }
            }
        });
    }

    /// The channel is gone (the window closed it): whatever waits on it is dropped.
    pub(crate) fn view_remove(&self, channel: u32) {
        self.lock().views.remove(&channel);
    }

    /// Writes what is queued, then ends.
    pub(crate) fn close(&self) {
        self.lock().closing = true;
        self.wake.notify_one();
    }

    /// The transport is gone: nothing more is written and what waits is dropped (sensitive frames are zeroed).
    pub(crate) fn kill(&self) {
        let (control, streams) = {
            let mut s = self.lock();
            s.dead = true;
            s.views.clear();
            (std::mem::take(&mut s.control), std::mem::take(&mut s.streams))
        };
        drop(control);
        drop(streams);
        self.wake.notify_one();
    }

    /// The next frame to write, by tier; `None` when nothing is ready.
    fn next(&self) -> Next {
        let mut s = self.lock();
        if s.dead {
            return Next::End;
        }
        if let Some(o) = s.control.pop_front() {
            return Next::Write(o);
        }
        if let Some(o) = s.streams.pop_front() {
            return Next::Write(o);
        }
        let turn = s.turn;
        let order: Vec<u32> = s.views.range(turn.wrapping_add(1)..).map(|(c, _)| *c).chain(s.views.range(..=turn).map(|(c, _)| *c)).collect();
        for ch in order {
            let q = s.views.get_mut(&ch).expect("listed channel");
            if let Some(o) = next_of_view(ch, q) {
                let finished = q.closing && q.items.is_empty() && q.current.is_none();
                s.turn = ch;
                if finished {
                    s.views.remove(&ch);
                }
                return Next::Write(o);
            }
        }
        if s.closing {
            return Next::End;
        }
        Next::Idle
    }
}

enum Next {
    Write(Outgoing),
    Idle,
    End,
}

fn next_of_view(ch: u32, q: &mut ViewQueue) -> Option<Outgoing> {
    if let Some((msg, at)) = &mut q.current {
        let end = (*at + PIECE).min(msg.len());
        let last = end == msg.len();
        let f = frame::encode(ch, if last { frame::DATA } else { frame::PART }, &msg[*at..end]);
        *at = end;
        if last {
            q.current = None;
        }
        return Some(Outgoing::plain(f));
    }
    match q.items.front()? {
        Queued::Binary(_) if q.inflight >= VIEW_WINDOW => None,
        _ => match q.items.pop_front()? {
            Queued::Text(t) => Some(Outgoing::plain(frame::encode(ch, frame::TEXT, t.as_bytes()))),
            Queued::Close(r) => Some(Outgoing::plain(frame::encode(ch, frame::CLOSE, &r))),
            Queued::Binary(m) => {
                q.inflight += 1;
                if m.len() <= PIECE {
                    Some(Outgoing::plain(frame::encode(ch, frame::DATA, &m)))
                } else {
                    q.current = Some((m, 0));
                    next_of_view(ch, q)
                }
            }
        },
    }
}

/// The writer task: writes frames by tier until the link closes or a write fails; flushes whenever nothing else is
/// ready. Returns when it has ended; the caller marks the link closed.
pub(crate) async fn run_writer<W: AsyncWrite + Unpin>(out: &Out, mut w: W) {
    loop {
        match out.next() {
            Next::Write(mut o) => {
                let r = w.write_all(&o.bytes).await;
                if o.sensitive {
                    o.bytes.zeroize();
                }
                if r.is_err() {
                    return;
                }
            }
            Next::Idle => {
                if w.flush().await.is_err() {
                    return;
                }
                // `notify_one` stores a permit when the writer is not waiting yet, so a frame queued between `next`
                // and here is not missed.
                if !out.next_ready() {
                    out.wake.notified().await;
                }
            }
            Next::End => {
                let _ = w.flush().await;
                let _ = w.shutdown().await;
                return;
            }
        }
    }
}

impl Out {
    /// Whether anything is ready, without taking it (the writer's check before it sleeps).
    fn next_ready(&self) -> bool {
        let s = self.lock();
        s.dead
            || s.closing
            || !s.control.is_empty()
            || !s.streams.is_empty()
            || s.views.values().any(|q| q.current.is_some() || matches!(q.items.front(), Some(Queued::Text(_) | Queued::Close(_))) || (matches!(q.items.front(), Some(Queued::Binary(_))) && q.inflight < VIEW_WINDOW))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn picture(x: u16, y: u16, w: u16, h: u16, dw: u16, dh: u16, last: bool, extra: usize) -> Vec<u8> {
        let mut m = vec![0u8; 16 + extra];
        m[0] = 2;
        m[1] = last as u8;
        for (i, v) in [x, y, w, h, dw, dh].into_iter().enumerate() {
            m[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
        }
        m
    }

    fn take(out: &Out) -> Vec<frame::Frame> {
        let mut v = Vec::new();
        while let Next::Write(o) = out.next() {
            let b = &o.bytes;
            v.push(frame::Frame { channel: u32::from_le_bytes(b[0..4].try_into().unwrap()), kind: b[4], payload: b[9..].to_vec() });
        }
        v
    }

    #[test]
    fn whole_picture_detection() {
        assert!(is_whole_picture(&picture(0, 0, 800, 600, 800, 600, true, 0)));
        assert!(!is_whole_picture(&picture(0, 0, 800, 600, 800, 600, false, 0)));
        assert!(!is_whole_picture(&picture(0, 0, 400, 600, 800, 600, true, 0)));
        assert!(!is_whole_picture(&picture(1, 0, 800, 600, 800, 600, true, 0)));
        assert!(!is_whole_picture(&[2, 1, 0]));
    }

    #[test]
    fn control_before_streams_before_frames() {
        let out = Out::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(9, tx);
        out.view_push(9, Queued::Binary(picture(0, 0, 4, 4, 8, 8, true, 0)));
        out.stream(Outgoing::plain(frame::encode(3, frame::DATA, b"term")));
        out.control(Outgoing::plain(frame::encode(0, frame::DATA, b"{}")));
        let got: Vec<u32> = take(&out).iter().map(|f| f.channel).collect();
        assert_eq!(got, vec![0, 3, 9]);
    }

    #[test]
    fn a_whole_picture_replaces_unsent_binary_messages_and_keeps_text() {
        let out = Out::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Text("{\"type\":\"size\"}".into()));
        out.view_push(5, Queued::Binary(picture(0, 0, 4, 4, 8, 8, true, 1)));
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 2)));
        out.view_push(5, Queued::Text("{\"type\":\"pointer\"}".into()));
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 3)));
        assert_eq!(rx.try_recv().unwrap(), crate::msg::ViewEvent::Released(1));
        assert_eq!(rx.try_recv().unwrap(), crate::msg::ViewEvent::Released(1));
        let got = take(&out);
        assert_eq!(got.iter().map(|f| f.kind).collect::<Vec<_>>(), vec![frame::TEXT, frame::TEXT, frame::DATA]);
        assert_eq!(got[2].payload.len(), 16 + 3, "the latest picture is the one that goes");
    }

    #[test]
    fn at_most_three_unacknowledged_and_an_ack_releases() {
        let out = Out::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        for i in 0..5 {
            out.view_push(5, Queued::Binary(picture(0, 0, 4, 4, 8, 8, true, i)));
        }
        assert_eq!(take(&out).len(), 3);
        out.view_ack(5, 10);
        assert_eq!(rx.try_recv().unwrap(), crate::msg::ViewEvent::Released(3), "an ACK never releases more than are unacknowledged");
        assert_eq!(take(&out).len(), 2);
    }

    #[test]
    fn a_large_message_goes_in_pieces_with_control_between() {
        let out = Out::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, PIECE * 2)));
        let Next::Write(first) = out.next() else { panic!() };
        assert_eq!(first.bytes[4], frame::PART);
        out.control(Outgoing::plain(frame::encode(0, frame::DATA, b"{}")));
        let rest = take(&out);
        assert_eq!(rest.iter().map(|f| (f.channel, f.kind)).collect::<Vec<_>>(), vec![(0, frame::DATA), (5, frame::PART), (5, frame::DATA)]);
        // A whole picture queued now cannot replace the message already started.
        out.view_ack(5, 1);
        assert_eq!(rest[1].payload.len() + rest[2].payload.len() + PIECE, 16 + PIECE * 2);
    }

    #[test]
    fn a_closed_view_is_removed_after_its_close_goes_out() {
        let out = Out::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Close(b"{}".to_vec()));
        assert!(!out.view_push(5, Queued::Text("x".into())));
        assert_eq!(take(&out).len(), 1);
        assert!(out.lock().views.is_empty());
    }
}
