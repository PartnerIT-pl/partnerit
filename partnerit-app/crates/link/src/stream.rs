//! The handles of open channels: byte streams (both ends), the window's events receiver, and the two ends of a frame
//! stream.

use crate::conn::{lock, ByteShared, Conn, EventsIn, TERMINAL_BACKLOG};
use crate::flow::WINDOW;
use crate::frame;
use crate::msg::{CloseReason, EventItem, Lost, StreamItem, ViewEvent, ViewItem, ViewMessage};
use crate::sched::{Outgoing, Queued};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Why bytes were not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// The channel or the link has ended.
    Closed,
    /// More than the backlog limit waited for credit: the backlog was dropped. The sender waits with
    /// [`ByteSender::wait_for_paint`] and then sends a paint; nothing else is queued until then.
    Overflowed,
}

/// The two halves of one byte stream.
pub struct ByteStream {
    pub sender: ByteSender,
    pub receiver: ByteReceiver,
}

impl ByteStream {
    pub(crate) fn new(conn: Arc<Conn>, channel: u32, shared: Arc<ByteShared>, rx: mpsc::UnboundedReceiver<StreamItem>) -> ByteStream {
        ByteStream {
            sender: ByteSender { conn: conn.clone(), shared, channel },
            receiver: ByteReceiver { conn, rx, channel, done: false },
        }
    }

    pub fn channel(&self) -> u32 {
        self.sender.channel
    }

    /// The stream's bytes as an in-memory duplex, for code that reads and writes `AsyncRead`/`AsyncWrite` (the
    /// local-browser mode's proxy carries an origin's bytes on a relay this way). A task copies both ways inside the
    /// current runtime; dropping the returned end closes the stream, and the stream's end closes it. Nothing is
    /// dropped: a slow side slows the other through CREDIT.
    pub fn into_io(self) -> tokio::io::DuplexStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let ByteStream { sender, mut receiver } = self;
        let (mut r, mut w) = tokio::io::split(ours);
        let up = sender.clone();
        tokio::spawn(async move {
            let upward = async {
                let mut buffer = vec![0u8; 16 * 1024];
                loop {
                    match r.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if up.write(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            };
            let downward = async {
                while let Some(item) = receiver.recv().await {
                    match item {
                        StreamItem::Data(b) => {
                            if w.write_all(&b).await.is_err() {
                                break;
                            }
                        }
                        StreamItem::Closed(_) => break,
                        _ => {}
                    }
                }
                let _ = w.shutdown().await;
            };
            // The link has no half-close: either side ending ends both.
            tokio::select! {
                _ = upward => {}
                _ = downward => {}
            }
            sender.close(None);
        });
        theirs
    }
}

/// The sending half of a byte stream, metered by the receiver's CREDIT (at most [`WINDOW`] bytes outstanding).
#[derive(Clone)]
pub struct ByteSender {
    conn: Arc<Conn>,
    shared: Arc<ByteShared>,
    channel: u32,
}

impl ByteSender {
    pub fn channel(&self) -> u32 {
        self.channel
    }

    /// Queues `bytes` without waiting (a terminal's output: the program is never held up). Beyond the credit they wait
    /// on the channel; over [`TERMINAL_BACKLOG`] waiting bytes everything waiting is dropped ([`PushError::Overflowed`]).
    pub fn push(&self, bytes: &[u8]) -> Result<(), PushError> {
        let mut flow = lock(&self.shared.flow);
        if flow.closed || self.conn.is_closed() {
            return Err(PushError::Closed);
        }
        if flow.push(&self.conn.out, self.channel, bytes, TERMINAL_BACKLOG) {
            Ok(())
        } else {
            Err(PushError::Overflowed)
        }
    }

    /// Queues `bytes`, first waiting until less than one window waits on the channel (relayed bytes: nothing is
    /// dropped, a slow receiver slows the sender).
    pub async fn write(&self, bytes: &[u8]) -> Result<(), Lost> {
        loop {
            let room = self.shared.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            {
                let mut flow = lock(&self.shared.flow);
                if flow.closed || self.conn.is_closed() {
                    return Err(Lost);
                }
                if (flow.waiting() as i64) < WINDOW {
                    flow.push(&self.conn.out, self.channel, bytes, usize::MAX);
                    return Ok(());
                }
            }
            room.await;
        }
    }

    /// Resolves once the channel overflowed and the receiver has returned credit, so a paint goes out at once. False
    /// when the channel or the link ended.
    pub async fn wait_for_paint(&self) -> bool {
        loop {
            let room = self.shared.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            {
                let flow = lock(&self.shared.flow);
                if flow.closed || self.conn.is_closed() {
                    return false;
                }
                if flow.overflowed && flow.credit > 0 {
                    return true;
                }
            }
            room.await;
        }
    }

    pub fn overflowed(&self) -> bool {
        lock(&self.shared.flow).overflowed
    }

    /// Sends `bytes` as one DATA frame now, whatever the credit, and clears the overflow mark: a terminal's paint,
    /// which replaces everything that was dropped. Only a paint above 8 MiB takes further frames.
    pub fn paint(&self, bytes: &[u8]) {
        lock(&self.shared.flow).send_unmetered(&self.conn.out, self.channel, bytes);
    }

    /// Input sent on the person's behalf (AUTOMATIC_INPUT): it goes now and counts against the credit.
    pub fn automatic_input(&self, bytes: &[u8]) -> Result<(), PushError> {
        let mut flow = lock(&self.shared.flow);
        if flow.closed || self.conn.is_closed() {
            return Err(PushError::Closed);
        }
        flow.credit -= bytes.len() as i64;
        self.conn.out.stream(Outgoing::plain(frame::encode(self.channel, frame::AUTOMATIC_INPUT, bytes)));
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PushError> {
        let mut p = [0u8; 4];
        p[..2].copy_from_slice(&cols.to_le_bytes());
        p[2..].copy_from_slice(&rows.to_le_bytes());
        self.control_kind(frame::RESIZE, &p)
    }

    pub fn focus(&self, focused: bool) -> Result<(), PushError> {
        self.control_kind(frame::FOCUS, &[focused as u8])
    }

    fn control_kind(&self, kind: u8, payload: &[u8]) -> Result<(), PushError> {
        let flow = lock(&self.shared.flow);
        if flow.closed || self.conn.is_closed() {
            return Err(PushError::Closed);
        }
        self.conn.out.stream(Outgoing::plain(frame::encode(self.channel, kind, payload)));
        Ok(())
    }

    /// Sends what waits, then CLOSE with `reason` (the core: a JSON reason; the window: none). Nothing follows it on
    /// the channel, in either direction.
    pub fn close(&self, reason: Option<&Value>) {
        let payload = reason.map(|r| serde_json::to_vec(r).expect("a value serialises")).unwrap_or_default();
        let open = {
            let mut flow = lock(&self.shared.flow);
            let open = !flow.closed;
            flow.close(&self.conn.out, self.channel, &payload);
            open
        };
        if open {
            self.conn.remove_route(self.channel);
            let _ = self.shared.tx.send(StreamItem::Closed(CloseReason::Closed(None)));
            self.shared.room.notify_waiters();
        }
    }
}

/// The receiving half of a byte stream. Bytes taken from it are returned to the sender as CREDIT.
pub struct ByteReceiver {
    conn: Arc<Conn>,
    rx: mpsc::UnboundedReceiver<StreamItem>,
    channel: u32,
    done: bool,
}

impl ByteReceiver {
    /// The next item; `None` after [`StreamItem::Closed`].
    pub async fn recv(&mut self) -> Option<StreamItem> {
        if self.done {
            return None;
        }
        let mut item = if self.conn.is_cut() { None } else { self.rx.recv().await };
        if self.conn.is_cut() {
            // The core ended the link: what the window sent before and nobody took is not given out any more.
            item = None;
        }
        let item = item.unwrap_or(StreamItem::Closed(CloseReason::Lost));
        match &item {
            StreamItem::Data(b) | StreamItem::AutomaticInput(b) => self.conn.send_credit(self.channel, b.len() as u32),
            StreamItem::Closed(_) => self.done = true,
            _ => {}
        }
        Some(item)
    }
}

/// The window's subscription to the core's events.
pub struct EventReceiver {
    conn: Arc<Conn>,
    rx: mpsc::UnboundedReceiver<(EventItem, u32)>,
    channel: u32,
    /// The sequence number of the last event before the subscription; the first line has `seq` above it.
    pub seq: u64,
    done: bool,
}

impl EventReceiver {
    pub(crate) fn new(conn: Arc<Conn>, rx: mpsc::UnboundedReceiver<(EventItem, u32)>, channel: u32, seq: u64) -> EventReceiver {
        EventReceiver { conn, rx, channel, seq, done: false }
    }

    pub(crate) fn route() -> (Arc<EventsIn>, mpsc::UnboundedReceiver<(EventItem, u32)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(EventsIn { tx, partial: Default::default() }), rx)
    }

    /// The next event; `None` after [`EventItem::Closed`].
    pub async fn recv(&mut self) -> Option<EventItem> {
        if self.done {
            return None;
        }
        let (item, len) = self.rx.recv().await.unwrap_or((EventItem::Closed(CloseReason::Lost), 0));
        self.conn.send_credit(self.channel, len);
        if matches!(item, EventItem::Closed(_)) {
            self.done = true;
        }
        Some(item)
    }

    /// Ends the subscription.
    pub fn close(&mut self) {
        if self.conn.remove_route(self.channel).is_some() {
            self.conn.out.stream(Outgoing::plain(frame::encode(self.channel, frame::CLOSE, b"")));
        }
    }
}

/// A subscription the window drops is ended, so the core stops sending it.
impl Drop for EventReceiver {
    fn drop(&mut self) {
        self.close();
    }
}

/// The core's end of a desktop view: the messages go out through [`FrameSender`], the window's input events and
/// acknowledgements come back through `events`.
pub struct CoreView {
    pub sender: FrameSender,
    pub events: ViewEvents,
}

/// What the window does with a desktop view, in order.
pub struct ViewEvents {
    conn: Arc<Conn>,
    rx: mpsc::UnboundedReceiver<ViewEvent>,
    done: bool,
}

impl ViewEvents {
    pub(crate) fn new(conn: Arc<Conn>, rx: mpsc::UnboundedReceiver<ViewEvent>) -> ViewEvents {
        ViewEvents { conn, rx, done: false }
    }

    /// The next event; `None` after [`ViewEvent::Closed`]. Once the core ended the link, the events the window sent
    /// before and nobody took are not given out any more.
    pub async fn recv(&mut self) -> Option<ViewEvent> {
        if self.done {
            return None;
        }
        let mut item = if self.conn.is_cut() { None } else { self.rx.recv().await };
        if self.conn.is_cut() {
            item = None;
        }
        let item = item.unwrap_or(ViewEvent::Closed(CloseReason::Lost));
        self.done = matches!(item, ViewEvent::Closed(_));
        Some(item)
    }
}

/// Sends the messages of one desktop view on the frames tier.
#[derive(Clone)]
pub struct FrameSender {
    pub(crate) conn: Arc<Conn>,
    pub(crate) channel: u32,
}

impl FrameSender {
    pub fn channel(&self) -> u32 {
        self.channel
    }

    /// The view's source has levels (for example JPEG qualities), the best first, with the relative size of an update
    /// at each (1.0 for the best); it starts at `start`. From then on [`FrameSender::level`] follows what the link
    /// carries (`PROTOCOL.md`, section 5.4).
    pub fn adapt(&self, sizes: Vec<f64>, start: usize) {
        self.conn.out.view_adapt(self.channel, sizes, start);
    }

    /// The relative sizes of the levels changed (the share of an update that the level changes moved: a desktop view
    /// codes user interfaces losslessly and only its JPEG part follows the level). The level and what was measured
    /// stay; a list of another length than the one given to [`FrameSender::adapt`] is ignored.
    pub fn level_sizes(&self, sizes: Vec<f64>) {
        self.conn.out.view_level_sizes(self.channel, sizes);
    }

    /// The level the source should send its next update at; `None` before [`FrameSender::adapt`] or once the view
    /// has ended.
    pub fn level(&self) -> Option<usize> {
        self.conn.out.view_level(self.channel)
    }

    /// Queues one message. A binary message waits while [`crate::VIEW_WINDOW`] updates are unacknowledged or the
    /// link's frame byte window is full; a whole picture replaces the binary messages that have not started to go out
    /// (the updates they end come back as [`ViewEvent::Released`]). Fails when the view or the link has ended.
    pub fn send(&self, msg: ViewMessage) -> Result<(), Lost> {
        if self.conn.is_closed() {
            return Err(Lost);
        }
        let item = match msg {
            ViewMessage::Text(t) => Queued::Text(t),
            ViewMessage::Binary(b) => Queued::Binary(b),
        };
        if self.conn.out.view_push(self.channel, item) {
            Ok(())
        } else {
            Err(Lost)
        }
    }

    /// Ends the view after the messages queued before it, with a JSON reason.
    pub fn close(&self, reason: &Value) {
        let payload = serde_json::to_vec(reason).expect("a value serialises");
        self.conn.remove_route(self.channel);
        self.conn.out.view_push(self.channel, Queued::Close(payload));
    }
}

/// The window's end of a desktop view.
pub struct WindowView {
    pub(crate) conn: Arc<Conn>,
    pub(crate) rx: mpsc::UnboundedReceiver<ViewItem>,
    pub(crate) channel: u32,
    pub(crate) done: bool,
}

impl WindowView {
    pub fn channel(&self) -> u32 {
        self.channel
    }

    /// The next message; `None` after [`ViewItem::Closed`].
    pub async fn recv(&mut self) -> Option<ViewItem> {
        if self.done {
            return None;
        }
        let item = self.rx.recv().await.unwrap_or(ViewItem::Closed(CloseReason::Lost));
        if matches!(item, ViewItem::Closed(_)) {
            self.done = true;
        }
        Some(item)
    }

    /// The page has drawn `n` binary messages.
    pub fn ack(&self, n: u32) {
        if n > 0 {
            self.conn.out.control(Outgoing::plain(frame::encode(self.channel, frame::ACK, &frame::u32_payload(n))));
        }
    }

    /// One input event of the page, as JSON.
    pub fn input(&self, json: &str) -> Result<(), Lost> {
        if self.conn.out.stream(Outgoing::plain(frame::encode(self.channel, frame::TEXT, json.as_bytes()))) {
            Ok(())
        } else {
            Err(Lost)
        }
    }

    /// Leaves the view.
    pub fn close(&mut self) {
        if self.conn.remove_route(self.channel).is_some() {
            self.conn.out.stream(Outgoing::plain(frame::encode(self.channel, frame::CLOSE, b"")));
        }
        self.done = true;
    }
}

/// A view the window drops is left, so the core stops sending it.
impl Drop for WindowView {
    fn drop(&mut self) {
        self.close();
    }
}
