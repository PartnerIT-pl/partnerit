//! What one link writes, and in which order.
//!
//! Three tiers, each served only when the tiers above it have nothing ready:
//! 1. **control**: channel 0 (calls, replies, questions, answers, withdrawals), PING and PONG, and the CREDIT and ACK
//!    frames of every channel;
//! 2. **streams**: terminal bytes, relay bytes, event lines, the window's input on a view, and the CLOSE of those
//!    channels (in order with their data);
//! 3. **frames**: the messages of desktop views, channel by channel in turn.
//!
//! A frame channel has at most [`VIEW_WINDOW`] updates unacknowledged (an update is the binary messages up to the one
//! flagged last; a VNC update is often five rectangles), and the link has at most its frame byte window of binary
//! message bytes unacknowledged (`pace.rs`; a channel with nothing in flight may always start one message). The rest
//! wait in the channel. A binary message that is a whole picture replaces every binary message of its channel that has
//! not started to go out, and of the texts that wait only the last pointer and the size of a picture that still goes stay,
//! so what waits is bounded whatever the desktop does. A binary message goes out in pieces of [`PIECE`] (`PART` frames, then a `DATA` frame), and
//! the tiers above are looked at again between two pieces, so a large picture delays a keystroke's echo or an answer
//! by one piece, not by the picture (spike 9.0c: with 64 KiB pieces the echo took 625 ms at 5 Mbit/s and 80 ms, with
//! 4 KiB pieces and a small unsent-data limit on the socket 107 ms).
//!
//! The writer compresses a frame with zstd when both ends offered it (`PROTOCOL.md`, section 3): channel 0, event lines
//! and terminal bytes of at least [`COMPRESS_MIN`] bytes, each frame on its own, never a desktop view's messages (pictures
//! are compressed already) and never a frame that carries a secret answer.

use crate::frame;
use crate::pace::{Adapt, HeldBytes, LinkQuality, Meter, SentMark, RATE_SAMPLE_MIN};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Instant;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use zeroize::Zeroize;

/// Updates of a frame stream that may be unacknowledged (the window of `crates/services/src/desktop_view.rs`).
pub const VIEW_WINDOW: usize = 3;
/// The largest piece of a binary message written at once.
pub const PIECE: usize = 4 * 1024;
/// The least payload the writer compresses.
pub const COMPRESS_MIN: usize = 256;
/// zstd's level: its fastest standard level; terminal output and JSON shrink well at it.
const COMPRESS_LEVEL: i32 = 1;

/// One encoded frame. A sensitive one (it carries a secret answer) is zeroed when it is written or dropped, and never
/// compressed; a compressible one may be compressed by the writer.
pub(crate) struct Outgoing {
    bytes: Vec<u8>,
    sensitive: bool,
    compressible: bool,
}

impl Outgoing {
    pub(crate) fn plain(bytes: Vec<u8>) -> Outgoing {
        Outgoing { bytes, sensitive: false, compressible: false }
    }
    /// Channel 0, event lines, terminal bytes.
    pub(crate) fn compressible(bytes: Vec<u8>) -> Outgoing {
        Outgoing { bytes, sensitive: false, compressible: true }
    }
    pub(crate) fn sensitive(bytes: Vec<u8>) -> Outgoing {
        Outgoing { bytes, sensitive: true, compressible: false }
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

/// What a frame channel reports to its sender: updates it no longer holds against the window, because the window drew
/// them (ACK) or because a whole picture replaced them before they went out.
pub(crate) type Released = mpsc::UnboundedSender<crate::msg::ViewEvent>;

/// A binary message that has started to go out and is not acknowledged.
struct InFlight {
    len: usize,
    /// It is the last message of its update (or the last one sent of an update whose rest a whole picture replaced).
    ends_update: bool,
    mark: SentMark,
    /// When the window had it at the latest: the PONG of its PING, or of a later message of the view (a PING goes behind every
    /// [`RATE_SAMPLE_MIN`] bytes of messages).
    arrived: Option<Instant>,
}

struct ViewQueue {
    items: VecDeque<Queued>,
    inflight: VecDeque<InFlight>,
    /// Bytes of `inflight`.
    inflight_bytes: usize,
    /// Updates started and not released.
    updates: usize,
    /// The last message started did not end its update: the next binary message belongs to the same update.
    open_update: bool,
    /// Bytes acknowledged of the update being acknowledged, and the level it was sent at.
    acked_bytes: usize,
    update_level: usize,
    /// The rest of a binary message whose first pieces are written.
    current: Option<(Vec<u8>, usize)>,
    released: Released,
    closing: bool,
    adapt: Option<Adapt>,
}

impl State {
    /// What the window has and holds.
    fn held(&self, now: Instant) -> HeldBytes {
        let mut held = HeldBytes::default();
        for m in self.views.values().flat_map(|q| &q.inflight) {
            held.add(now, m.len, m.arrived);
        }
        held
    }
}

impl ViewQueue {
    fn level(&self) -> usize {
        self.adapt.as_ref().map_or(0, Adapt::level)
    }
}

struct State {
    control: VecDeque<Outgoing>,
    streams: VecDeque<Outgoing>,
    views: BTreeMap<u32, ViewQueue>,
    /// The frame channel served last, so the channels take turns.
    turn: u32,
    /// Bytes of binary messages started and not acknowledged, all channels.
    frame_bytes: usize,
    meter: Meter,
    /// Bytes of the messages written since the last PING behind one.
    unasked: u64,
    /// The frames tier writes nothing before this time (pacing, `pace.rs`).
    paced_until: Option<Instant>,
    /// No more frames are accepted; the writer ends once the tiers are empty.
    closing: bool,
    /// The transport is gone.
    dead: bool,
}

pub(crate) struct Out {
    state: Mutex<State>,
    wake: Notify,
    /// Both ends offered zstd.
    compress: bool,
}

/// Whether a binary message of `crates/services/src/desktop_view.rs` is a whole picture: one rectangle, the last of its
/// update, covering the whole desktop. Header: format u8, flags u8, x, y, width, height, desktop width, desktop height
/// (u16 LE each).
pub fn is_whole_picture(msg: &[u8]) -> bool {
    if msg.len() < 16 || !ends_update(msg) {
        return false;
    }
    let u = |i: usize| u16::from_le_bytes([msg[2 + i * 2], msg[3 + i * 2]]);
    u(0) == 0 && u(1) == 0 && u(2) == u(4) && u(3) == u(5) && u(2) > 0 && u(3) > 0
}

/// Whether a binary message is flagged as the last of its update. A message too short to have the header ends one,
/// so a malformed message never holds a slot of the window.
fn ends_update(msg: &[u8]) -> bool {
    msg.len() < 16 || msg[1] & 1 == 1
}

impl Out {
    pub(crate) fn new(compress: bool) -> Out {
        let state = State {
            control: VecDeque::new(),
            streams: VecDeque::new(),
            views: BTreeMap::new(),
            turn: 0,
            frame_bytes: 0,
            meter: Meter::new(),
            unasked: 0,
            paced_until: None,
            closing: false,
            dead: false,
        };
        Out { state: Mutex::new(state), wake: Notify::new(), compress }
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
            let q = ViewQueue {
                items: VecDeque::new(),
                inflight: VecDeque::new(),
                inflight_bytes: 0,
                updates: 0,
                open_update: false,
                acked_bytes: 0,
                update_level: 0,
                current: None,
                released,
                closing: false,
                adapt: None,
            };
            s.views.insert(channel, q);
        });
    }

    /// The source of a view tells the relative sizes of its levels, the best first, and the level it starts at; from
    /// then on [`Out::view_level`] follows the link (`pace.rs`).
    pub(crate) fn view_adapt(&self, channel: u32, sizes: Vec<f64>, start: usize) {
        let mut s = self.lock();
        if let Some(q) = s.views.get_mut(&channel) {
            q.adapt = Some(Adapt::new(sizes, start, Instant::now()));
        }
    }

    /// New relative sizes of a view's levels (`FrameSender::level_sizes`).
    pub(crate) fn view_level_sizes(&self, channel: u32, sizes: Vec<f64>) {
        let mut s = self.lock();
        if let Some(a) = s.views.get_mut(&channel).and_then(|q| q.adapt.as_mut()) {
            a.set_sizes(sizes);
        }
    }

    /// The level a view's source should send at; `None` when the view is gone or its source never set levels.
    pub(crate) fn view_level(&self, channel: u32) -> Option<usize> {
        self.lock().views.get(&channel).and_then(|q| q.adapt.as_ref().map(Adapt::level))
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
            let mut whole = false;
            if let Queued::Binary(m) = &item {
                if is_whole_picture(m) {
                    replace_unsent(q);
                    whole = true;
                }
            }
            if matches!(item, Queued::Close(_)) {
                q.closing = true;
            }
            let text = matches!(item, Queued::Text(_));
            q.items.push_back(item);
            // Also after a whole picture: the pictures it replaced no longer stand between two sizes.
            if text || whole {
                drop_replaced_texts(q);
            }
        });
        accepted
    }

    /// The window acknowledged `n` binary messages of a frame channel; never more than are in flight.
    pub(crate) fn view_ack(&self, channel: u32, n: u32) {
        self.push(|s| {
            let now = Instant::now();
            let State { views, meter, frame_bytes, .. } = s;
            let Some(q) = views.get_mut(&channel) else { return };
            let mut released = 0u32;
            for _ in 0..n {
                let Some(m) = q.inflight.pop_front() else { break };
                q.inflight_bytes -= m.len;
                *frame_bytes -= m.len;
                meter.on_ack(now, m.len, m.mark, m.arrived, m.ends_update);
                q.acked_bytes += m.len;
                if m.ends_update {
                    released += 1;
                    q.updates -= 1;
                    let (bytes, level) = (std::mem::take(&mut q.acked_bytes), q.update_level);
                    let (rate, rtt) = (meter.rate(), meter.rtt());
                    if let Some(a) = q.adapt.as_mut() {
                        a.on_update(now, level, bytes, rate, rtt);
                    }
                }
            }
            if released > 0 {
                let _ = q.released.send(crate::msg::ViewEvent::Released(released));
            }
        });
    }

    /// The channel is gone (the window closed it): whatever waits on it is dropped, and its bytes in flight no longer
    /// count against the link.
    pub(crate) fn view_remove(&self, channel: u32) {
        let mut s = self.lock();
        if let Some(q) = s.views.remove(&channel) {
            s.frame_bytes -= q.inflight_bytes;
        }
        drop(s);
        self.wake.notify_one();
    }

    /// A round trip measured by PING and PONG.
    pub(crate) fn on_rtt(&self, rtt: std::time::Duration) {
        self.lock().meter.on_rtt(rtt);
    }

    /// The window has the binary message `no` (the answer to the PING behind it).
    pub(crate) fn on_arrived(&self, no: u64) {
        let mut s = self.lock();
        // Not found when its acknowledgement came first or its view is gone.
        for q in s.views.values_mut() {
            if let Some(at) = q.inflight.iter().position(|m| m.mark.no == no) {
                let now = Instant::now();
                q.inflight[at].arrived = Some(now);
                // The messages of a view arrive in order.
                for m in q.inflight.range_mut(..at) {
                    m.arrived.get_or_insert(now);
                }
                return;
            }
        }
    }

    pub(crate) fn quality(&self) -> LinkQuality {
        let s = self.lock();
        let mut q = s.meter.quality(Instant::now());
        for a in s.views.values().filter_map(|v| v.adapt.as_ref()) {
            q.picture_level = Some(q.picture_level.map_or(a.level(), |l| l.max(a.level())));
            q.coarse |= a.coarse();
        }
        q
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
            s.frame_bytes = 0;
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
        // The frames tier is paced (`pace.rs`): nothing of it goes before the time the last piece set.
        let now = Instant::now();
        if let Some(t) = s.paced_until.filter(|t| *t > now) {
            if s.views.values().any(|q| q.current.is_some() || !q.items.is_empty()) {
                return Next::Wait(t);
            }
        }
        let turn = s.turn;
        let order: Vec<u32> = s.views.range(turn.wrapping_add(1)..).map(|(c, _)| *c).chain(s.views.range(..=turn).map(|(c, _)| *c)).collect();
        let window = s.meter.frame_window();
        let held = s.held(now);
        for ch in order {
            let State { views, meter, frame_bytes, .. } = &mut *s;
            let q = views.get_mut(&ch).expect("listed channel");
            if let Some(o) = next_of_view(ch, q, meter, frame_bytes, window, held) {
                // Right behind the last piece of a message that can give a rate sample, alone or with those before it: when is
                // it there?
                let whole = (o.bytes[4] == frame::DATA).then(|| q.inflight.back()).flatten().map(|m| (m.len as u64, m.mark.no));
                let finished = q.closing && q.items.is_empty() && q.current.is_none();
                let ask = whole.and_then(|(len, no)| {
                    s.unasked += len;
                    (s.unasked >= RATE_SAMPLE_MIN).then(|| {
                        s.unasked = 0;
                        no
                    })
                });
                // Only beyond the byte window (a message that started on the one-message rule): within it the window
                // bounds the queue, and pacing there held the rate estimate down (measured at 20 Mbit/s and 80 ms).
                let beyond = s.frame_bytes.saturating_sub(held.bytes) > window;
                if let Some(d) = s.meter.pace(o.bytes.len()).filter(|_| beyond) {
                    s.paced_until = Some(crate::pace::next_piece_at(s.paced_until, now, d, crate::pace::PACE_SLACK));
                }
                s.turn = ch;
                if let Some(no) = ask {
                    s.control.push_back(Outgoing::plain(frame::encode(0, frame::PING, &frame::arrival_ping(no))));
                }
                if finished {
                    if let Some(q) = s.views.remove(&ch) {
                        s.frame_bytes -= q.inflight_bytes;
                    }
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

/// A whole picture is queued: every binary message that has not started goes. The updates that lose all their
/// messages are released at once; an update whose first messages are in flight ends with the last of them (it is
/// released when that one is acknowledged, or now when all of them already are).
fn replace_unsent(q: &mut ViewQueue) {
    let mut gone_updates = 0u32;
    let mut open = q.open_update;
    let mut dropped_any = false;
    q.items.retain(|i| match i {
        Queued::Binary(m) => {
            dropped_any = true;
            if ends_update(m) {
                if open {
                    // The rest of the update in flight: it ends with what was sent.
                    open = false;
                } else {
                    gone_updates += 1;
                }
            }
            false
        }
        _ => true,
    });
    if !dropped_any {
        return;
    }
    if q.open_update {
        q.open_update = false;
        match q.inflight.back_mut() {
            Some(last) if !last.ends_update => last.ends_update = true,
            // Every message sent of it is acknowledged already: it is done.
            _ => {
                gone_updates += 1;
                q.updates -= 1;
                q.acked_bytes = 0;
            }
        }
    }
    if gone_updates > 0 {
        let _ = q.released.send(crate::msg::ViewEvent::Released(gone_updates));
    }
}

/// What a view's text message says that a later one of the same type says anew.
#[derive(PartialEq)]
enum Said {
    Size,
    Pointer,
    Other,
}

fn said(text: &str) -> Said {
    #[derive(serde::Deserialize)]
    struct Kind<'a> {
        #[serde(rename = "type", borrow)]
        kind: std::borrow::Cow<'a, str>,
    }
    match serde_json::from_str::<Kind>(text) {
        Ok(k) if k.kind == "size" => Said::Size,
        Ok(k) if k.kind == "pointer" => Said::Pointer,
        _ => Said::Other,
    }
}

/// Of the texts that wait, only the ones that still tell something stay: the last pointer, and a size when a picture of
/// that size follows it before the next size. So a desktop that changes its size or moves its pointer for as long as
/// the link stands still leaves a bounded queue.
fn drop_replaced_texts(q: &mut ViewQueue) {
    let (mut newer_size, mut newer_pointer) = (false, false);
    let mut keep: Vec<bool> = Vec::with_capacity(q.items.len());
    for i in q.items.iter().rev() {
        keep.push(match i {
            Queued::Binary(_) => {
                newer_size = false;
                true
            }
            Queued::Text(t) => match said(t) {
                Said::Size => !std::mem::replace(&mut newer_size, true),
                Said::Pointer => !std::mem::replace(&mut newer_pointer, true),
                Said::Other => true,
            },
            Queued::Close(_) => true,
        });
    }
    let mut keep = keep.into_iter().rev();
    q.items.retain(|_| keep.next().unwrap_or(true));
}

enum Next {
    Write(Outgoing),
    /// Frames wait for the pacing until this time; anything queued in a higher tier goes at once.
    Wait(Instant),
    Idle,
    End,
}

/// Whether the front binary message of a view may start now.
fn may_start(q: &ViewQueue, frame_bytes: usize, window: usize) -> bool {
    let update_room = q.open_update || q.updates < VIEW_WINDOW;
    let byte_room = q.inflight_bytes == 0 || frame_bytes < window;
    update_room && byte_room
}

fn next_of_view(ch: u32, q: &mut ViewQueue, meter: &mut Meter, frame_bytes: &mut usize, window: usize, held: HeldBytes) -> Option<Outgoing> {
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
        Queued::Binary(_) if !may_start(q, frame_bytes.saturating_sub(held.bytes), window) => None,
        _ => match q.items.pop_front()? {
            Queued::Text(t) => Some(Outgoing::plain(frame::encode(ch, frame::TEXT, t.as_bytes()))),
            Queued::Close(r) => Some(Outgoing::plain(frame::encode(ch, frame::CLOSE, &r))),
            Queued::Binary(m) => {
                let ends = ends_update(&m);
                if !q.open_update {
                    q.updates += 1;
                    q.update_level = q.level();
                }
                q.open_update = !ends;
                let mark = meter.mark(Instant::now(), *frame_bytes, held);
                q.inflight.push_back(InFlight { len: m.len(), ends_update: ends, mark, arrived: None });
                q.inflight_bytes += m.len();
                *frame_bytes += m.len();
                if m.len() <= PIECE {
                    Some(Outgoing::plain(frame::encode(ch, frame::DATA, &m)))
                } else {
                    q.current = Some((m, 0));
                    next_of_view(ch, q, meter, frame_bytes, window, held)
                }
            }
        },
    }
}

/// A compressed form of a compressible frame, when it is shorter: `[channel][ZSTD][length][kind][zstd frame]`.
fn compressed(o: &Outgoing) -> Option<Vec<u8>> {
    if !o.compressible || o.sensitive || o.bytes.len() < frame::HEADER_LEN + COMPRESS_MIN {
        return None;
    }
    let payload = &o.bytes[frame::HEADER_LEN..];
    let z = zstd::bulk::compress(payload, COMPRESS_LEVEL).ok()?;
    if z.len() + 1 >= payload.len() {
        return None;
    }
    let mut f = Vec::with_capacity(frame::HEADER_LEN + 1 + z.len());
    f.extend_from_slice(&o.bytes[0..4]);
    f.push(frame::ZSTD);
    f.extend_from_slice(&((z.len() + 1) as u32).to_le_bytes());
    f.push(o.bytes[4]);
    f.extend_from_slice(&z);
    Some(f)
}

/// The writer task: writes frames by tier until the link closes or a write fails; flushes whenever nothing else is
/// ready. Returns when it has ended, with `true` when a write failed (the peer is gone) and `false` when the link was
/// closed on purpose; the caller marks the link closed.
pub(crate) async fn run_writer<W: AsyncWrite + Unpin>(out: &Out, mut w: W) -> bool {
    loop {
        match out.next() {
            Next::Write(mut o) => {
                let z = if out.compress { compressed(&o) } else { None };
                let r = w.write_all(z.as_deref().unwrap_or(&o.bytes)).await;
                if o.sensitive {
                    o.bytes.zeroize();
                }
                if r.is_err() {
                    return true;
                }
            }
            Next::Wait(until) => {
                if w.flush().await.is_err() {
                    return true;
                }
                tokio::select! {
                    _ = out.wake.notified() => {}
                    _ = tokio::time::sleep_until(until.into()) => {}
                }
            }
            Next::Idle => {
                if w.flush().await.is_err() {
                    return true;
                }
                // `notify_one` stores a permit when the writer is not waiting yet, so a frame queued between `next`
                // and here is not missed.
                if !out.next_ready() {
                    if out.pictures_wait() {
                        // Bytes the window holds stop counting after a while, which wakes nobody.
                        let _ = tokio::time::timeout(crate::pace::HELD, out.wake.notified()).await;
                    } else {
                        out.wake.notified().await;
                    }
                }
            }
            Next::End => {
                let _ = w.flush().await;
                let _ = w.shutdown().await;
                return false;
            }
        }
    }
}

impl Out {
    /// What the writer would write now, taken.
    #[cfg(test)]
    pub(crate) fn written(&self) -> Vec<frame::Frame> {
        let mut v = Vec::new();
        loop {
            match self.next() {
                Next::Write(o) => {
                    let b = &o.bytes;
                    v.push(frame::Frame { channel: u32::from_le_bytes(b[0..4].try_into().unwrap()), kind: b[4], payload: b[9..].to_vec() });
                }
                // The order is what these tests check, not the pacing.
                Next::Wait(_) => self.lock().paced_until = None,
                Next::Idle | Next::End => return v,
            }
        }
    }

    /// Whether a picture waits for room in the byte window, not only for its own view to draw.
    fn pictures_wait(&self) -> bool {
        self.lock().views.values().any(|q| matches!(q.items.front(), Some(Queued::Binary(_))) && (q.open_update || q.updates < VIEW_WINDOW))
    }

    /// Whether anything is ready, without taking it (the writer's check before it sleeps).
    fn next_ready(&self) -> bool {
        let s = self.lock();
        let counted = s.frame_bytes.saturating_sub(s.held(Instant::now()).bytes);
        let window = s.meter.frame_window();
        s.dead
            || s.closing
            || !s.control.is_empty()
            || !s.streams.is_empty()
            || s.views.values().any(|q| {
                q.current.is_some()
                    || matches!(q.items.front(), Some(Queued::Text(_) | Queued::Close(_)))
                    || (matches!(q.items.front(), Some(Queued::Binary(_))) && may_start(q, counted, window))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::ViewEvent;
    use std::time::Duration;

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

    fn rect(last: bool, extra: usize) -> Vec<u8> {
        picture(0, 0, 4, 4, 8, 8, last, extra)
    }

    fn take(out: &Out) -> Vec<frame::Frame> {
        out.written()
    }

    /// The binary messages written whole (DATA frames).
    fn messages(frames: &[frame::Frame]) -> usize {
        frames.iter().filter(|f| f.kind == frame::DATA).count()
    }

    fn released(rx: &mut mpsc::UnboundedReceiver<ViewEvent>) -> u32 {
        let mut n = 0;
        while let Ok(ViewEvent::Released(k)) = rx.try_recv() {
            n += k;
        }
        n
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
        let out = Out::new(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(9, tx);
        out.view_push(9, Queued::Binary(rect(true, 0)));
        out.stream(Outgoing::plain(frame::encode(3, frame::DATA, b"term")));
        out.control(Outgoing::plain(frame::encode(0, frame::DATA, b"{}")));
        let got: Vec<u32> = take(&out).iter().map(|f| f.channel).collect();
        assert_eq!(got, vec![0, 3, 9]);
    }

    #[test]
    fn a_whole_picture_replaces_unsent_binary_messages_and_keeps_text() {
        let out = Out::new(false);
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Text("{\"type\":\"size\"}".into()));
        out.view_push(5, Queued::Binary(rect(true, 1)));
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 2)));
        out.view_push(5, Queued::Text("{\"type\":\"pointer\"}".into()));
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 3)));
        assert_eq!(released(&mut rx), 2);
        let got = take(&out);
        assert_eq!(got.iter().map(|f| f.kind).collect::<Vec<_>>(), vec![frame::TEXT, frame::TEXT, frame::DATA]);
        assert_eq!(got[2].payload.len(), 16 + 3, "the latest picture is the one that goes");
    }

    #[test]
    fn a_desktop_that_keeps_changing_its_size_leaves_a_bounded_queue() {
        let out = Out::new(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        // Nothing is taken: the link stands still.
        for n in 0..500u16 {
            let side = 8 + n % 2;
            out.view_push(5, Queued::Text(format!("{{\"type\":\"size\",\"width\":{side},\"height\":{side}}}")));
            out.view_push(5, Queued::Binary(picture(0, 0, side, side, side, side, true, 0)));
            out.view_push(5, Queued::Text(format!("{{\"type\":\"pointer\",\"x\":{n},\"y\":0,\"visible\":true}}")));
        }
        let got = take(&out);
        assert_eq!(got.len(), 3, "the last size, its picture and the last pointer");
        assert!(got[0].payload.ends_with(b"\"width\":9,\"height\":9}"));
        assert!(got[2].payload.starts_with(b"{\"type\":\"pointer\",\"x\":499"));
    }

    #[test]
    fn a_size_stays_before_the_picture_that_was_drawn_at_it() {
        let out = Out::new(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Text("{\"type\":\"size\",\"width\":8}".into()));
        out.view_push(5, Queued::Binary(rect(true, 0)));
        out.view_push(5, Queued::Text("{\"type\":\"size\",\"width\":9}".into()));
        out.view_push(5, Queued::Text("{\"type\":\"closed\"}".into()));
        out.view_push(5, Queued::Text("{\"type\":\"closed\"}".into()));
        assert_eq!(take(&out).iter().map(|f| f.kind).collect::<Vec<_>>(), vec![frame::TEXT, frame::DATA, frame::TEXT, frame::TEXT, frame::TEXT]);
    }

    #[test]
    fn the_window_counts_updates_not_messages() {
        let out = Out::new(false);
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        // Four updates of five rectangles each (a VNC update).
        for _ in 0..4 {
            for k in 0..5 {
                out.view_push(5, Queued::Binary(rect(k == 4, 100)));
            }
        }
        assert_eq!(messages(&take(&out)), 15, "three updates of five messages go");
        out.view_ack(5, 4);
        assert_eq!(released(&mut rx), 0, "an update is released only once all its messages are acknowledged");
        assert_eq!(messages(&take(&out)), 0);
        out.view_ack(5, 1);
        assert_eq!(released(&mut rx), 1);
        assert_eq!(messages(&take(&out)), 5, "the fourth update goes");
        out.view_ack(5, 100);
        assert_eq!(released(&mut rx), 3, "an ACK never releases more than are in flight");
    }

    #[test]
    fn a_whole_picture_ends_an_update_whose_first_messages_are_in_flight() {
        let out = Out::new(false);
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        // A big first rectangle, then the byte window holds the other four of the update.
        out.view_push(5, Queued::Binary(rect(false, 200 * 1024)));
        for k in 1..5 {
            out.view_push(5, Queued::Binary(rect(k == 4, 100)));
        }
        let first = take(&out);
        assert_eq!(messages(&first), 1, "the byte window holds the rest");
        // A whole picture replaces the four unsent rectangles: the update ends with the one in flight.
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 0)));
        assert_eq!(released(&mut rx), 0, "the update in flight is not released before its ACK");
        out.view_ack(5, 1);
        assert_eq!(released(&mut rx), 1, "its one message sent ends it");
        assert_eq!(messages(&take(&out)), 1, "the picture goes");
        out.view_ack(5, 1);
        assert_eq!(released(&mut rx), 1);
    }

    #[test]
    fn a_whole_picture_ends_an_update_whose_sent_messages_are_all_acknowledged() {
        let out = Out::new(false);
        let (tx, mut rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(rect(false, 200 * 1024)));
        out.view_push(5, Queued::Binary(rect(false, 200 * 1024)));
        out.view_push(5, Queued::Binary(rect(true, 100)));
        assert_eq!(messages(&take(&out)), 1);
        out.view_ack(5, 1);
        assert_eq!(released(&mut rx), 0);
        // The second rectangle has not started (it is next); a picture replaces it and the last one.
        out.view_push(5, Queued::Binary(picture(0, 0, 8, 8, 8, 8, true, 0)));
        assert_eq!(released(&mut rx), 1, "nothing of the update is in flight: released at once");
        assert_eq!(messages(&take(&out)), 1);
        out.view_ack(5, 1);
        assert_eq!(released(&mut rx), 1);
        assert_eq!(out.lock().views[&5].updates, 0);
    }

    #[test]
    fn the_byte_window_holds_a_second_message_but_each_view_may_send_one() {
        let out = Out::new(false);
        let (a, _ra) = mpsc::unbounded_channel();
        let (b, _rb) = mpsc::unbounded_channel();
        out.view_open(5, a);
        out.view_open(6, b);
        for _ in 0..3 {
            out.view_push(5, Queued::Binary(rect(true, 100 * 1024)));
        }
        out.view_push(6, Queued::Binary(rect(true, 100 * 1024)));
        let got = take(&out);
        let per = |ch| got.iter().filter(|f| f.channel == ch && f.kind == frame::DATA).count();
        assert_eq!((per(5), per(6)), (1, 1), "over the window only a view with nothing in flight starts one");
        out.view_ack(5, 1);
        out.view_ack(6, 1);
        assert_eq!(messages(&take(&out)), 1, "then the next one");
        // A view the window left frees its bytes.
        out.view_remove(5);
        assert_eq!(out.lock().frame_bytes, 0);
    }

    #[test]
    fn pieces_are_paced_by_the_measured_rate_and_control_is_not() {
        let out = Out::new(false);
        // 40 KB a second. A message beyond the byte window (64 KiB): one 4 KiB piece is about 51 ms at the pacing gain.
        out.lock().meter.set_rate(40_000.0);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(rect(true, PIECE * 20)));
        let Next::Write(first) = out.next() else { panic!() };
        assert_eq!(first.bytes[4], frame::PART);
        let Next::Wait(until) = out.next() else { panic!("the next piece waits") };
        let wait = until.duration_since(Instant::now());
        assert!(wait > Duration::from_millis(40) && wait <= Duration::from_millis(55), "{wait:?}");
        out.control(Outgoing::plain(frame::encode(0, frame::DATA, b"{}")));
        let Next::Write(c) = out.next() else { panic!("control goes at once") };
        assert_eq!(c.bytes[4..5], [frame::DATA]);
        out.lock().paced_until = Some(Instant::now());
        let Next::Write(second) = out.next() else { panic!("the piece goes once the time has come") };
        assert_eq!(second.bytes[4], frame::PART);

        // Within the byte window nothing is paced.
        let out = Out::new(false);
        out.lock().meter.set_rate(40_000.0);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(rect(true, PIECE * 2)));
        let Next::Write(_) = out.next() else { panic!() };
        let Next::Write(_) = out.next() else { panic!("the next piece goes at once") };
    }

    /// A hidden view on a fast link (job-7yv9): its first updates of 40 KB are held; the rate stays the link's, and the key
    /// picture that follows is not paced over seconds.
    #[test]
    fn a_view_that_held_its_updates_does_not_slow_the_next_picture() {
        let out = Out::new(false);
        out.on_rtt(Duration::from_millis(1));
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        for _ in 0..3 {
            out.view_push(5, Queued::Binary(rect(true, 40_000)));
        }
        let frames = out.written();
        let asked: Vec<u64> = frames.iter().filter(|f| f.kind == frame::PING).map(|f| frame::arrived(&f.payload).expect("the ping of a message")).collect();
        let last_piece = frames.iter().position(|f| f.channel == 5 && f.kind == frame::DATA).unwrap();
        assert_eq!((asked.as_slice(), frames[last_piece + 1].kind), ([1, 2].as_slice(), frame::PING), "behind each message; the third waits for the byte window");
        for no in asked {
            out.on_arrived(no);
        }
        std::thread::sleep(crate::pace::HELD + Duration::from_millis(200));
        out.view_ack(5, 2);
        let rate = out.lock().meter.rate().unwrap();
        // 80 KB in the 700 ms of the holding would be 0.11 MB/s.
        assert!(rate > 1_000_000.0, "{rate}");
    }

    /// Answers the PINGs of the messages written.
    fn arrive(out: &Out, frames: &[frame::Frame]) {
        for f in frames.iter().filter(|f| f.kind == frame::PING) {
            out.on_arrived(frame::arrived(&f.payload).expect("the ping of a message"));
        }
    }

    /// job-2ulq: a hidden view that holds many small messages says nothing about the link either.
    #[test]
    fn small_messages_a_hidden_view_held_do_not_lower_the_rate() {
        for whole in [true, false] {
            let out = Out::new(false);
            out.on_rtt(Duration::from_millis(1));
            let (tx, _rx) = mpsc::unbounded_channel();
            out.view_open(5, tx);
            for i in 0..30 {
                out.view_push(5, Queued::Binary(rect(i % 10 == 9, 2000)));
            }
            let frames = out.written();
            assert_eq!(messages(&frames), 30);
            // With and without the answers to the PINGs.
            if whole {
                arrive(&out, &frames);
            }
            std::thread::sleep(crate::pace::HELD + Duration::from_millis(200));
            out.view_ack(5, 30);
            // 60 KB in the 700 ms of the holding would be 86 KB/s, and in minutes some hundred bytes a second.
            let rate = out.lock().meter.rate();
            assert!(rate.is_none_or(|r| r > 1_000_000.0), "{rate:?}");
        }
    }

    /// job-2ulq: what a hidden view holds is not on its way, so it neither paces nor stops the pictures of the other views.
    #[test]
    fn what_a_hidden_view_holds_does_not_slow_another_view() {
        let out = Out::new(false);
        out.on_rtt(Duration::from_millis(1));
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx.clone());
        out.view_open(6, tx);
        for i in 0..40 {
            out.view_push(5, Queued::Binary(rect(i % 20 == 19, 2000)));
        }
        let frames = out.written();
        arrive(&out, &frames);
        std::thread::sleep(crate::pace::HELD + Duration::from_millis(100));
        // However low the rate was measured.
        out.lock().meter.set_rate(1000.0);
        for i in 0..5 {
            out.view_push(6, Queued::Binary(rect(i == 4, 5000)));
        }
        let mut got = 0;
        while got < 5 {
            match out.next() {
                Next::Write(o) => got += usize::from(o.bytes[0] == 6 && o.bytes[4] == frame::DATA),
                Next::Wait(t) => panic!("message {got} waits {:?}", t.duration_since(Instant::now())),
                _ => panic!("message {got} does not start"),
            }
        }
    }

    /// job-2ulq: a rate measured too low must not hold a picture for minutes.
    #[test]
    fn a_piece_never_waits_long() {
        let out = Out::new(false);
        out.lock().meter.set_rate(50.0);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(rect(true, PIECE * 20)));
        let Next::Write(_) = out.next() else { panic!() };
        let Next::Wait(until) = out.next() else { panic!("the next piece waits") };
        assert!(until.duration_since(Instant::now()) <= crate::pace::MAX_PIECE_WAIT);
    }

    #[test]
    fn a_large_message_goes_in_pieces_with_control_between() {
        let out = Out::new(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Binary(rect(true, PIECE * 2)));
        let Next::Write(first) = out.next() else { panic!() };
        assert_eq!(first.bytes[4], frame::PART);
        out.control(Outgoing::plain(frame::encode(0, frame::DATA, b"{}")));
        let rest = take(&out);
        assert_eq!(rest.iter().map(|f| (f.channel, f.kind)).collect::<Vec<_>>(), vec![(0, frame::DATA), (5, frame::PART), (5, frame::DATA)]);
        assert_eq!(rest[1].payload.len() + rest[2].payload.len() + PIECE, 16 + PIECE * 2);
    }

    #[test]
    fn a_closed_view_is_removed_after_its_close_goes_out() {
        let out = Out::new(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        out.view_open(5, tx);
        out.view_push(5, Queued::Close(b"{}".to_vec()));
        assert!(!out.view_push(5, Queued::Text("x".into())));
        assert_eq!(take(&out).len(), 1);
        assert!(out.lock().views.is_empty());
    }

    #[test]
    fn only_compressible_frames_of_enough_bytes_are_compressed() {
        let text = vec![b'a'; 4096];
        let z = compressed(&Outgoing::compressible(frame::encode(7, frame::DATA, &text))).expect("compressed");
        assert_eq!((z[4], z[9]), (frame::ZSTD, frame::DATA));
        assert!(z.len() < 200);
        assert!(compressed(&Outgoing::plain(frame::encode(7, frame::DATA, &text))).is_none());
        assert!(compressed(&Outgoing::sensitive(frame::encode(0, frame::DATA, &text))).is_none());
        assert!(compressed(&Outgoing::compressible(frame::encode(7, frame::DATA, &text[..100]))).is_none());
    }
}
