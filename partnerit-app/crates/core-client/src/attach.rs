//! Shared attach: one `terminal.attach` per terminal, owned by this crate, fanned out to any number of subscribers.
//!
//! The application needs the same byte stream in two places (the window and the guard's screen model). A second
//! attach would fight over the terminal size (the last typist claims it, see the spike), so there is exactly one.
//!
//! What a subscriber receives:
//! * The first [`Subscription`] returned by [`crate::Client::attach`] starts with `Output::Repaint(first_paint)`
//!   and then every live byte, in order, with nothing missed in between.
//! * A subscriber that joins later with [`AttachedTerminal::subscribe_with_paint`] (the window's page, a second
//!   view of the same terminal) starts with its own `Output::Repaint` and then every byte after it, in order. It is
//!   served by a private `observe` channel of its own, see "Private channels" below; nobody else notices it.
//! * A subscriber that joins with [`AttachedTerminal::subscribe`] receives only the bytes that arrive after it
//!   joined; it has no screen state. If it needs one it calls [`Subscription::repaint`] (its own paint only).
//! * A subscriber whose queue holds more than its byte budget gets `Output::Lagged` once, then no data until the
//!   next `Repaint`, which it asks for with [`Subscription::repaint`]. The core and the other subscribers are never
//!   held up by it, and they receive nothing because of it.
//! * When the terminal's program ends (or the core stops, or the connection drops) every subscriber gets
//!   `Output::Closed(reason)` as the last item; a subscriber joining after that gets it at once.
//! * [`AttachedTerminal::repaint`] re-attaches the shared channel itself: every subscriber of the shared channel gets
//!   `Output::Repaint` and the bytes produced during the re-attach reach none of them. It is meant only for the case
//!   where the shared channel is in doubt; a screen model fed by it (the guard's) loses track of a running command.
//!
//! The "first paint" has no marker in the protocol: it is the first DATA frames after the attach reply. On the
//! shared channel this crate takes everything up to a short quiet period (`AttachOptions::paint_quiet`), and at most
//! `FIRST_PAINT_LIMIT` bytes, as the paint. A prompt or program output arriving within that window is part of it, which is harmless because the paint
//! is a stream of terminal bytes to feed to the screen model.
//!
//! # Private channels (job-8vg.52)
//!
//! A late or lagged subscriber used to call [`AttachedTerminal::repaint`], which re-attached the shared channel:
//! every other subscriber got a `Repaint` it did not ask for and lost the bytes produced in between, and the guard's
//! screen model failed a running command with a protocol error. Now such a subscriber leaves the shared channel and
//! gets its own `terminal.attach` with `observe: true`. Observed on the bundled core (2026-12-08):
//! * an `observe` attach does not change the terminal's size, whatever size it asks for, and its paint is drawn at
//!   the terminal's real size (see [`Subscription::paint_size`]);
//! * the shared channel receives nothing because of it, before, during or after;
//! * the bytes after its paint are the same bytes the shared channel carries, and a resize by the shared channel
//!   reaches both channels as the same bytes;
//! * the paint is one DATA frame, sent first, and live output follows in its own frames. Under continuous output
//!   the quiet-period rule of the shared channel would take seconds and swallow megabytes of output into the
//!   "paint", so a private channel takes exactly its first DATA frame as the paint. Should the core ever split a
//!   paint, the rest arrives as `Data` right after it, which still rebuilds the same screen.
//!
//! The order of the paint and the bytes after it is then the core's own order on one channel: no position in the
//! shared stream has to be found, so there is no gap and no duplicate. A private channel enforces the subscriber's
//! byte budget itself (CREDIT is returned on receipt, so the core never slows down for it); on lag the channel is
//! closed at once and a new one is opened by the next [`Subscription::repaint`].

use crate::conn::{ChannelMsg, Connection};
use crate::error::{Error, Result};
use crate::frame::Kind;
use crate::types::Terminal;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct AttachOptions {
    pub cols: u16,
    pub rows: u16,
    /// Scrollback lines the core puts before the screen in the first paint (main screen only).
    pub history: u32,
    /// Watch only: never type or resize.
    pub observe: bool,
    /// Quiet time that ends the first paint.
    pub paint_quiet: Duration,
    /// Longest wait for the first paint.
    pub paint_timeout: Duration,
    /// Bytes a subscriber may have queued before it is told it lagged.
    pub subscriber_budget: usize,
}

impl AttachOptions {
    pub fn new(cols: u16, rows: u16) -> Self {
        AttachOptions {
            cols,
            rows,
            history: 0,
            observe: false,
            paint_quiet: Duration::from_millis(40),
            paint_timeout: Duration::from_secs(5),
            subscriber_budget: 1024 * 1024,
        }
    }
}

/// Why an attached terminal's stream ended. `reason` is the core's word (`exited`, `killed`, `server_stop`, ...),
/// or `connection_lost` when the connection to the core dropped.
#[derive(Debug, Clone, PartialEq)]
pub struct CloseReason {
    pub reason: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub raw: Value,
}

impl CloseReason {
    fn from_payload(p: &[u8]) -> CloseReason {
        let raw: Value = serde_json::from_slice(p).unwrap_or(Value::Null);
        CloseReason {
            reason: raw.get("reason").and_then(Value::as_str).unwrap_or("unknown").to_string(),
            exit_code: raw.get("exit_code").and_then(Value::as_i64).map(|v| v as i32),
            signal: raw.get("signal").and_then(Value::as_i64).map(|v| v as i32),
            raw,
        }
    }
    fn connection_lost() -> CloseReason {
        CloseReason { reason: "connection_lost".into(), exit_code: None, signal: None, raw: Value::Null }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Output {
    /// Terminal bytes, in order.
    Data(Vec<u8>),
    /// A complete repaint: reset the screen model and feed these bytes. First item of the first subscription.
    Repaint(Vec<u8>),
    /// The subscriber fell behind its byte budget; data is withheld until the next `Repaint`. Ask for one.
    Lagged,
    /// Last item: the stream ended.
    Closed(CloseReason),
}

/// What a subscriber needs to open a private channel: the connection, the terminal and the shared channel's
/// options and current size.
struct Source {
    conn: Arc<Connection>,
    terminal: String,
    opts: AttachOptions,
    /// Size of the shared channel, `cols << 16 | rows`.
    size: AtomicU32,
    hub: std::sync::Weak<Hub>,
}

/// A private channel serving one subscriber.
struct Private {
    channel: u32,
    task: tokio::task::JoinHandle<()>,
}

struct SubShared {
    tx: mpsc::UnboundedSender<Output>,
    pending: AtomicUsize,
    lagged: AtomicBool,
    /// `Output::Closed` was sent: nothing may follow it.
    ended: AtomicBool,
    budget: usize,
    source: Arc<Source>,
    /// Size of the latest private paint, `cols << 16 | rows`, 0 before the first.
    paint_size: AtomicU32,
    /// Held for the whole of a repaint, so two repaints of one subscriber do not interleave.
    private: tokio::sync::Mutex<Option<Private>>,
}

impl SubShared {
    /// Queues `bytes` within the budget. Returns false when the subscriber is (now) lagged.
    fn deliver(&self, bytes: &[u8]) -> bool {
        if self.lagged.load(Ordering::Relaxed) || self.ended.load(Ordering::Relaxed) {
            return false;
        }
        let queued = self.pending.load(Ordering::Relaxed);
        if queued + bytes.len() > self.budget {
            self.lagged.store(true, Ordering::Relaxed);
            let _ = self.tx.send(Output::Lagged);
            false
        } else {
            self.pending.fetch_add(bytes.len(), Ordering::Relaxed);
            let _ = self.tx.send(Output::Data(bytes.to_vec()));
            true
        }
    }

    fn paint(&self, paint: Vec<u8>) {
        if self.ended.load(Ordering::Relaxed) {
            return;
        }
        self.lagged.store(false, Ordering::Relaxed);
        self.pending.fetch_add(paint.len(), Ordering::Relaxed);
        let _ = self.tx.send(Output::Repaint(paint));
    }

    fn close(&self, reason: CloseReason) {
        if !self.ended.swap(true, Ordering::Relaxed) {
            let _ = self.tx.send(Output::Closed(reason));
        }
    }
}

#[derive(Default)]
struct HubState {
    subs: Vec<Arc<SubShared>>,
    closed: Option<CloseReason>,
}

struct Hub {
    state: Mutex<HubState>,
    budget: usize,
}

impl Hub {
    fn publish_data(&self, bytes: Vec<u8>) {
        let mut st = self.state.lock().unwrap();
        st.subs.retain(|s| !s.tx.is_closed());
        for s in &st.subs {
            s.deliver(&bytes);
        }
    }

    fn publish_repaint(&self, paint: Vec<u8>) {
        let mut st = self.state.lock().unwrap();
        st.subs.retain(|s| !s.tx.is_closed());
        for s in &st.subs {
            s.paint(paint.clone());
        }
    }

    fn publish_close(&self, reason: CloseReason) {
        let mut st = self.state.lock().unwrap();
        if st.closed.is_some() {
            return;
        }
        for s in &st.subs {
            s.close(reason.clone());
        }
        st.closed = Some(reason);
    }

    fn closed(&self) -> Option<CloseReason> {
        self.state.lock().unwrap().closed.clone()
    }

    /// Takes `sub` off the shared channel: it receives nothing more from it.
    fn leave(&self, sub: &Arc<SubShared>) {
        self.state.lock().unwrap().subs.retain(|s| !Arc::ptr_eq(s, sub));
    }

    /// A subscriber of the shared channel (`join`) or one that is not on it yet (a private one to be).
    fn subscribe(&self, source: Arc<Source>, budget: usize, first: Option<Vec<u8>>, join: bool) -> Subscription {
        let (tx, rx) = mpsc::unbounded_channel();
        let sub = Arc::new(SubShared {
            tx,
            pending: AtomicUsize::new(0),
            lagged: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            budget,
            source,
            paint_size: AtomicU32::new(0),
            private: tokio::sync::Mutex::new(None),
        });
        let mut st = self.state.lock().unwrap();
        if let Some(p) = first {
            sub.paint(p);
        }
        if let Some(c) = &st.closed {
            sub.close(c.clone());
        } else if join {
            st.subs.push(sub.clone());
        }
        Subscription { rx, shared: sub }
    }
}

/// A receiver of one terminal's output. Drop it to unsubscribe.
pub struct Subscription {
    rx: mpsc::UnboundedReceiver<Output>,
    shared: Arc<SubShared>,
}

impl Subscription {
    pub async fn recv(&mut self) -> Option<Output> {
        let o = self.rx.recv().await;
        self.account(&o);
        o
    }

    pub fn try_recv(&mut self) -> Option<Output> {
        let o = self.rx.try_recv().ok();
        self.account(&o);
        o
    }

    fn account(&self, o: &Option<Output>) {
        if let Some(Output::Data(b) | Output::Repaint(b)) = o {
            self.shared.pending.fetch_sub(b.len(), Ordering::Relaxed);
        }
    }

    /// A fresh paint for this subscriber only: it leaves the shared channel (if it is still on it) and is served by
    /// a private `observe` channel from now on (an existing one is replaced). Its next items are `Output::Repaint`
    /// and then every byte after the paint. Other subscribers receive nothing because of it. Use it after
    /// `Output::Lagged` and for a subscriber that has no screen. On failure the subscriber gets `Output::Closed`.
    pub async fn repaint(&self) -> Result<()> {
        self.repainter().repaint().await
    }

    /// A handle that asks for [`Subscription::repaint`] from another task while this one keeps receiving.
    pub fn repainter(&self) -> Repainter {
        Repainter { shared: self.shared.clone() }
    }

    /// The terminal's size as the latest private paint was drawn (`cols`, `rows`); `None` while the subscriber is
    /// on the shared channel. The paint is drawn at the terminal's real size, not at a size the attach asked for.
    pub fn paint_size(&self) -> Option<(u16, u16)> {
        unpack(self.shared.paint_size.load(Ordering::Relaxed))
    }
}

/// See [`Subscription::repainter`]. Holding it does not keep the subscription alive: once the subscription is
/// dropped, `repaint` fails with [`Error::Disconnected`].
#[derive(Clone)]
pub struct Repainter {
    shared: Arc<SubShared>,
}

impl Repainter {
    /// See [`Subscription::repaint`].
    pub async fn repaint(&self) -> Result<()> {
        let sub = &self.shared;
        let mut private = sub.private.lock().await;
        if sub.tx.is_closed() {
            return Err(Error::Disconnected);
        }
        if sub.ended.load(Ordering::Relaxed) {
            return Err(Error::ClosedEarly("the stream has ended".into()));
        }
        let source = sub.source.clone();
        // Off the shared channel first: from here on only this subscriber's own channel feeds it.
        if let Some(hub) = source.hub.upgrade() {
            hub.leave(sub);
        }
        if let Some(old) = private.take() {
            // A pump that has finished released its channel itself (lag) or the core closed it.
            if !old.task.is_finished() {
                old.task.abort();
                let _ = old.task.await;
                let _ = source.conn.send_frame(old.channel, Kind::Close, b"");
                source.conn.unregister(old.channel);
            }
        }
        let (cols, rows) = unpack(source.size.load(Ordering::Relaxed)).unwrap_or((source.opts.cols, source.opts.rows));
        let mut opts = source.opts.clone();
        opts.observe = true;
        match open_private(&source.conn, &source.terminal, &opts, cols, rows).await {
            Ok((o, first)) => {
                let size = (u32::from(o.terminal.cols) << 16) | u32::from(o.terminal.rows);
                sub.paint_size.store(size, Ordering::Relaxed);
                sub.paint(first);
                let task = tokio::spawn(private_pump(sub.clone(), source.conn.clone(), o.channel, o.rx));
                *private = Some(Private { channel: o.channel, task });
                Ok(())
            }
            Err(e) => {
                let reason = match &e {
                    Error::ClosedEarly(r) => CloseReason { reason: r.clone(), exit_code: None, signal: None, raw: Value::Null },
                    Error::Disconnected => CloseReason::connection_lost(),
                    _ => source
                        .hub
                        .upgrade()
                        .and_then(|h| h.closed())
                        .unwrap_or(CloseReason { reason: "repaint_failed".into(), exit_code: None, signal: None, raw: Value::Null }),
                };
                sub.close(reason);
                Err(e)
            }
        }
    }
}

fn unpack(v: u32) -> Option<(u16, u16)> {
    (v != 0).then_some(((v >> 16) as u16, (v & 0xffff) as u16))
}

/// Streams one private channel into its subscriber until the subscriber goes, lags, or the channel ends.
async fn private_pump(sub: Arc<SubShared>, conn: Arc<Connection>, channel: u32, mut rx: mpsc::UnboundedReceiver<ChannelMsg>) {
    let release = |conn: &Connection| {
        let _ = conn.send_frame(channel, Kind::Close, b"");
        conn.unregister(channel);
    };
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(ChannelMsg::Data(b)) => {
                    if !sub.deliver(&b) {
                        // Lagged: the channel is of no use until the next repaint, which opens a new one.
                        release(&conn);
                        return;
                    }
                }
                Some(ChannelMsg::Close(p)) => {
                    conn.unregister(channel);
                    sub.close(CloseReason::from_payload(&p));
                    return;
                }
                Some(ChannelMsg::Lost) | None => {
                    sub.close(CloseReason::connection_lost());
                    return;
                }
            },
            _ = sub.tx.closed() => {
                release(&conn);
                return;
            }
        }
    }
}

enum Cmd {
    Repaint(tokio::sync::oneshot::Sender<Result<()>>),
}

struct Inner {
    conn: Arc<Connection>,
    channel: Arc<AtomicU32>,
    source: Arc<Source>,
    hub: Arc<Hub>,
    cmd: mpsc::UnboundedSender<Cmd>,
    terminal: String,
    first_paint: Mutex<Arc<Vec<u8>>>,
    record: Mutex<Terminal>,
    automatic_input: bool,
    observe: bool,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Last handle gone: release the channel so the terminal's size is no longer claimed.
        let ch = self.channel.load(Ordering::Relaxed);
        let _ = self.conn.send_frame(ch, Kind::Close, b"");
        self.conn.unregister(ch);
    }
}

/// Handle of the single attach of one terminal. Cloning is cheap; the attach ends when the last clone is dropped.
#[derive(Clone)]
pub struct AttachedTerminal {
    inner: Arc<Inner>,
}

impl AttachedTerminal {
    pub fn terminal(&self) -> &str {
        &self.inner.terminal
    }
    /// The terminal record as the attach reply gave it.
    pub fn record(&self) -> Terminal {
        self.inner.record.lock().unwrap().clone()
    }
    /// The first paint (replaced after each `repaint`).
    pub fn first_paint(&self) -> Arc<Vec<u8>> {
        self.inner.first_paint.lock().unwrap().clone()
    }
    /// A late subscriber of the shared channel: sees only the bytes arriving after this call, without a screen. See
    /// the module documentation. A subscriber that needs a screen uses [`AttachedTerminal::subscribe_with_paint`].
    pub fn subscribe(&self) -> Subscription {
        self.inner.hub.subscribe(self.inner.source.clone(), self.inner.hub.budget, None, true)
    }

    /// A late subscriber with a screen: its first item is `Output::Repaint(paint)`, followed by every byte after
    /// the paint, in order. It has a private `observe` channel (see the module documentation), so the shared channel
    /// and its other subscribers are not affected. The byte budget is the one of the shared channel. The private
    /// channel lives as long as the subscription, also after the last handle of the terminal is dropped.
    pub async fn subscribe_with_paint(&self) -> Result<Subscription> {
        self.subscribe_with_paint_budget(self.inner.hub.budget).await
    }

    /// [`AttachedTerminal::subscribe_with_paint`] with its own byte budget.
    pub async fn subscribe_with_paint_budget(&self, budget: usize) -> Result<Subscription> {
        let sub = self.inner.hub.subscribe(self.inner.source.clone(), budget, None, false);
        if let Some(c) = self.inner.hub.closed() {
            return Err(Error::ClosedEarly(c.reason));
        }
        sub.repaint().await?;
        Ok(sub)
    }

    /// The size of the shared channel (`cols`, `rows`): the size it attached with or was last resized to.
    pub fn size(&self) -> (u16, u16) {
        unpack(self.inner.source.size.load(Ordering::Relaxed)).unwrap_or((self.inner.source.opts.cols, self.inner.source.opts.rows))
    }

    fn ch(&self) -> u32 {
        self.inner.channel.load(Ordering::Relaxed)
    }

    /// Types into the terminal (DATA frame). Typing claims the terminal size, so only the party that owns the
    /// view should send input unless the attach is `observe`.
    pub fn send_input(&self, bytes: &[u8]) -> Result<()> {
        if self.inner.observe {
            return Err(Error::Unsupported("input on an observe-only attach"));
        }
        self.inner.conn.send_frame(self.ch(), Kind::Data, bytes)
    }

    /// AUTOMATIC_INPUT (kind 6): only when both the hello features and the attach reply offer it.
    pub fn send_automatic_input(&self, bytes: &[u8]) -> Result<()> {
        if !self.inner.automatic_input {
            return Err(Error::Unsupported("automatic input"));
        }
        self.inner.conn.send_frame(self.ch(), Kind::AutomaticInput, bytes)
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let mut p = [0u8; 4];
        p[..2].copy_from_slice(&cols.to_le_bytes());
        p[2..].copy_from_slice(&rows.to_le_bytes());
        self.inner.source.size.store(((cols as u32) << 16) | rows as u32, Ordering::Relaxed);
        self.inner.conn.send_frame(self.ch(), Kind::Resize, &p)
    }

    pub fn focus(&self, focused: bool) -> Result<()> {
        self.inner.conn.send_frame(self.ch(), Kind::Focus, &[focused as u8])
    }

    /// Re-attaches the shared channel at the current size. Every subscriber of the shared channel receives
    /// `Output::Repaint`, and bytes produced during the re-attach reach none of them, so a screen model fed by it
    /// loses track of a running command. Only for when the shared channel itself is in doubt; a single subscriber
    /// that needs a screen uses [`Subscription::repaint`] or [`AttachedTerminal::subscribe_with_paint`]. Private
    /// subscribers are not affected.
    pub async fn repaint(&self) -> Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner.cmd.send(Cmd::Repaint(tx)).map_err(|_| Error::Disconnected)?;
        rx.await.map_err(|_| Error::Disconnected)?
    }
}

/// The most bytes that count as the first paint of a shared channel, beyond its first DATA frame. Output that never
/// pauses would otherwise be collected for the whole of `paint_timeout`, and one paint travels to the window as one
/// message. What comes after it reaches the subscribers as `Data`, so nothing is lost.
const FIRST_PAINT_LIMIT: usize = 1024 * 1024;

/// Waits for the first paint: the first DATA frame, then everything until `quiet` passes without a frame, at most
/// [`FIRST_PAINT_LIMIT`].
async fn collect_paint(rx: &mut mpsc::UnboundedReceiver<ChannelMsg>, opts: &AttachOptions) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + opts.paint_timeout;
    let mut paint = Vec::new();
    let mut seen = false;
    loop {
        let wait = if seen { opts.paint_quiet } else { deadline.saturating_duration_since(tokio::time::Instant::now()) };
        match tokio::time::timeout(wait, rx.recv()).await {
            Ok(Some(ChannelMsg::Data(b))) => {
                paint.extend_from_slice(&b);
                seen = true;
                if paint.len() >= FIRST_PAINT_LIMIT || tokio::time::Instant::now() >= deadline {
                    break;
                }
            }
            Ok(Some(ChannelMsg::Close(p))) => return Err(Error::ClosedEarly(CloseReason::from_payload(&p).reason)),
            Ok(Some(ChannelMsg::Lost)) | Ok(None) => return Err(Error::Disconnected),
            Err(_) if seen => break,
            Err(_) => return Err(Error::Timeout("first paint")),
        }
    }
    Ok(paint)
}

/// A private channel's paint: exactly its first DATA frame (see the module documentation).
async fn first_frame(rx: &mut mpsc::UnboundedReceiver<ChannelMsg>, timeout: Duration) -> Result<Vec<u8>> {
    match tokio::time::timeout(timeout, rx.recv()).await {
        Ok(Some(ChannelMsg::Data(b))) => Ok(b),
        Ok(Some(ChannelMsg::Close(p))) => Err(Error::ClosedEarly(CloseReason::from_payload(&p).reason)),
        Ok(Some(ChannelMsg::Lost)) | Ok(None) => Err(Error::Disconnected),
        Err(_) => Err(Error::Timeout("first paint")),
    }
}

struct Opened {
    channel: u32,
    rx: mpsc::UnboundedReceiver<ChannelMsg>,
    terminal: Terminal,
    automatic_input: bool,
    paint: Vec<u8>,
}

struct Reply {
    channel: u32,
    rx: mpsc::UnboundedReceiver<ChannelMsg>,
    terminal: Terminal,
    automatic_input: bool,
}

async fn attach_call(conn: &Arc<Connection>, terminal: &str, opts: &AttachOptions, cols: u16, rows: u16) -> Result<Reply> {
    let (tx, rx) = mpsc::unbounded_channel();
    let params = json!({
        "terminal": terminal, "cols": cols, "rows": rows,
        "history": opts.history, "observe": opts.observe,
    });
    let res = conn
        .call_stream(
            "terminal.attach",
            params,
            Box::new(move |r: &Value| r.get("channel").and_then(Value::as_u64).map(|c| (c as u32, tx))),
        )
        .await?;
    let channel = res
        .get("channel")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Protocol("attach reply without a channel".into()))? as u32;
    let terminal_rec: Terminal = serde_json::from_value(res.get("terminal").cloned().unwrap_or(Value::Null))?;
    let automatic_input = res.get("automatic_input").and_then(Value::as_bool).unwrap_or(false)
        && conn.hello.features.iter().any(|f| f == "automatic_input");
    Ok(Reply { channel, rx, terminal: terminal_rec, automatic_input })
}

async fn open_channel(conn: &Arc<Connection>, terminal: &str, opts: &AttachOptions, cols: u16, rows: u16) -> Result<Opened> {
    let Reply { channel, mut rx, terminal, automatic_input } = attach_call(conn, terminal, opts, cols, rows).await?;
    match collect_paint(&mut rx, opts).await {
        Ok(paint) => Ok(Opened { channel, rx, terminal, automatic_input, paint }),
        Err(e) => {
            let _ = conn.send_frame(channel, Kind::Close, b"");
            conn.unregister(channel);
            Err(e)
        }
    }
}

/// Opens a private `observe` channel and takes its first frame as the paint.
async fn open_private(conn: &Arc<Connection>, terminal: &str, opts: &AttachOptions, cols: u16, rows: u16) -> Result<(Reply, Vec<u8>)> {
    let mut r = attach_call(conn, terminal, opts, cols, rows).await?;
    match first_frame(&mut r.rx, opts.paint_timeout).await {
        Ok(paint) => Ok((r, paint)),
        Err(e) => {
            let _ = conn.send_frame(r.channel, Kind::Close, b"");
            conn.unregister(r.channel);
            Err(e)
        }
    }
}

pub(crate) async fn attach(conn: Arc<Connection>, terminal: &str, opts: AttachOptions) -> Result<(AttachedTerminal, Subscription)> {
    let opened = open_channel(&conn, terminal, &opts, opts.cols, opts.rows).await?;
    let hub = Arc::new(Hub { state: Mutex::new(HubState::default()), budget: opts.subscriber_budget });
    let source = Arc::new(Source {
        conn: conn.clone(),
        terminal: terminal.to_string(),
        opts: opts.clone(),
        size: AtomicU32::new(((opts.cols as u32) << 16) | opts.rows as u32),
        hub: Arc::downgrade(&hub),
    });
    let sub = hub.subscribe(source.clone(), hub.budget, Some(opened.paint.clone()), true);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let inner = Arc::new(Inner {
        conn: conn.clone(),
        channel: Arc::new(AtomicU32::new(opened.channel)),
        source,
        hub: hub.clone(),
        cmd: cmd_tx,
        terminal: terminal.to_string(),
        first_paint: Mutex::new(Arc::new(opened.paint)),
        record: Mutex::new(opened.terminal),
        automatic_input: opened.automatic_input,
        observe: opts.observe,
    });
    // The pump must not keep `Inner` alive, or the last handle could never be dropped.
    let weak = Arc::downgrade(&inner);
    tokio::spawn(pump(conn, hub, opened.rx, cmd_rx, weak, opts, terminal.to_string()));
    Ok((AttachedTerminal { inner }, sub))
}

async fn pump(
    conn: Arc<Connection>,
    hub: Arc<Hub>,
    mut rx: mpsc::UnboundedReceiver<ChannelMsg>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    inner: std::sync::Weak<Inner>,
    opts: AttachOptions,
    terminal: String,
) {
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(ChannelMsg::Data(b)) => hub.publish_data(b),
                Some(ChannelMsg::Close(p)) => { hub.publish_close(CloseReason::from_payload(&p)); return; }
                Some(ChannelMsg::Lost) | None => { hub.publish_close(CloseReason::connection_lost()); return; }
            },
            c = cmd.recv() => match c {
                None => return,
                Some(Cmd::Repaint(done)) => {
                    let Some(inn) = inner.upgrade() else { return };
                    let old = inn.channel.load(Ordering::Relaxed);
                    let size = inn.source.size.load(Ordering::Relaxed);
                    // The new channel is opened before the old one is closed, so the terminal always has this
                    // attach's size claim. Closed first, the terminal had no claim for a moment and went to the core's
                    // default size and back: two resizes for the program, and the emulator's resize drops the
                    // "wrapped" mark of every row, so the paint split each wrapped line (found with partnerit-core,
                    // 2026-12-10; the core bundled before split every row anyway). What the old channel still
                    // carries is dropped with it, as before: the new paint covers it.
                    let r = open_channel(&conn, &terminal, &opts, (size >> 16) as u16, (size & 0xffff) as u16).await;
                    let _ = conn.send_frame(old, Kind::Close, b"");
                    conn.unregister(old);
                    match r {
                        Ok(o) => {
                            inn.channel.store(o.channel, Ordering::Relaxed);
                            *inn.first_paint.lock().unwrap() = Arc::new(o.paint.clone());
                            *inn.record.lock().unwrap() = o.terminal;
                            rx = o.rx;
                            hub.publish_repaint(o.paint);
                            let _ = done.send(Ok(()));
                        }
                        Err(Error::ClosedEarly(reason)) => {
                            let r = CloseReason { reason: reason.clone(), exit_code: None, signal: None, raw: Value::Null };
                            hub.publish_close(r);
                            let _ = done.send(Err(Error::ClosedEarly(reason)));
                            return;
                        }
                        Err(e) => {
                            // The old channel is released too, so there is nothing left to stream from.
                            let reason = if matches!(e, Error::Disconnected) { CloseReason::connection_lost() } else {
                                CloseReason { reason: "repaint_failed".into(), exit_code: None, signal: None, raw: Value::Null }
                            };
                            let _ = done.send(Err(e));
                            hub.publish_close(reason);
                            return;
                        }
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Output that never pauses does not grow the first paint without end: the paint ends at its limit, and what follows
    /// is still in the channel for the subscribers.
    #[tokio::test]
    async fn the_first_paint_of_a_shared_channel_has_a_limit() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let piece = 64 * 1024;
        let pieces = 4 * FIRST_PAINT_LIMIT / piece;
        for _ in 0..pieces {
            assert!(tx.send(ChannelMsg::Data(vec![b'x'; piece])).is_ok());
        }
        let paint = collect_paint(&mut rx, &AttachOptions::new(80, 24)).await.unwrap();
        assert_eq!(paint.len(), FIRST_PAINT_LIMIT);
        let mut rest = 0;
        while let Ok(ChannelMsg::Data(b)) = rx.try_recv() {
            rest += b.len();
        }
        assert_eq!(paint.len() + rest, pieces * piece, "nothing is lost");
        // A paint in one frame is taken whole, however long it is.
        assert!(tx.send(ChannelMsg::Data(vec![b'y'; 3 * FIRST_PAINT_LIMIT])).is_ok());
        assert_eq!(collect_paint(&mut rx, &AttachOptions::new(80, 24)).await.unwrap().len(), 3 * FIRST_PAINT_LIMIT);
    }
}
