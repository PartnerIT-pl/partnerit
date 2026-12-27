//! One link: the reader task that routes incoming frames, the writer task of the scheduler, and the state both ends
//! share (the channel table, and per end the pending calls or the open questions).

use crate::flow::{Flow, LineFlow};
use crate::frame::{self, Frame};
use crate::msg::{Answer, CallError, CloseReason, EventItem, QuestionEvent, StreamItem, ViewEvent, ViewItem, ViewMessage};
use crate::sched::{self, Out, Outgoing};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use zeroize::{Zeroize, Zeroizing};

/// Where the link writes its log lines. A line names channels, kinds, lengths, methods and question ids; it never holds
/// a payload, terminal content, an answer's value or the text of a parse error (which can quote the input).
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Settings of one end.
#[derive(Clone)]
pub struct Options {
    pub log: Option<Log>,
    /// Also log every frame (channel, kind, length; on channel 0 the method and id).
    pub verbose: bool,
    /// Offer zstd in the handshake (on by default): frames on channel 0, event lines and terminal bytes are compressed
    /// when both ends offer it (`PROTOCOL.md`, section 3).
    pub compression: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { log: None, verbose: false, compression: true }
    }
}

/// Bytes a terminal may have waiting beyond its credit before they are dropped for a fresh paint.
pub const TERMINAL_BACKLOG: usize = 4 * 1024 * 1024;
/// Bytes of event lines a subscriber may have waiting before it is told it missed events.
pub const EVENTS_BACKLOG: usize = 1024 * 1024;
/// The event with the link's [`crate::LinkQuality`], which the core's program emits on the link every
/// [`crate::PING_EVERY`] ([`crate::CoreEnd::quality`]).
pub const LINK_QUALITY_EVENT: &str = "link_quality";
/// The largest binary message of a frame stream the window assembles from its parts.
pub const MAX_VIEW_MESSAGE: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Side {
    Core,
    Window,
}

/// A byte stream, on either end: the sender's flow and the receiver's queue.
pub(crate) struct ByteShared {
    pub(crate) flow: Mutex<Flow>,
    pub(crate) room: Notify,
    pub(crate) tx: mpsc::UnboundedSender<StreamItem>,
}

/// An events channel on the core's end.
pub(crate) struct EventsOut {
    pub(crate) channel: u32,
    pub(crate) flow: Mutex<LineFlow>,
    pub(crate) missed_at: Mutex<Option<u64>>,
}

/// An events channel on the window's end. Each item carries the bytes it stands for, returned as CREDIT when the
/// program takes it.
pub(crate) struct EventsIn {
    pub(crate) tx: mpsc::UnboundedSender<(EventItem, u32)>,
    pub(crate) partial: Mutex<Vec<u8>>,
}

/// A frame stream on the window's end.
pub(crate) struct ViewIn {
    pub(crate) tx: mpsc::UnboundedSender<ViewItem>,
    pub(crate) partial: Mutex<Vec<u8>>,
}

#[derive(Clone)]
pub(crate) enum Route {
    Bytes(Arc<ByteShared>),
    EventsOut(Arc<EventsOut>),
    EventsIn(Arc<EventsIn>),
    /// A frame stream on the core's end: input events, acknowledgements and the window's CLOSE go to the program.
    ViewOut(mpsc::UnboundedSender<ViewEvent>),
    ViewIn(Arc<ViewIn>),
}

pub(crate) type CallResult = Result<Box<RawValue>, CallError>;

pub(crate) struct Pending {
    pub(crate) tx: oneshot::Sender<CallResult>,
    /// For a call that opens a channel: the route registered when the reply arrives, before the next frame is read,
    /// so the channel's first frames cannot be missed.
    pub(crate) route: Option<Route>,
}

/// The sequence numbers of the events of one window session (`PROTOCOL.md`, section 5.2). Every link of the session
/// numbers its events from it ([`crate::Welcome::events`]), and the core's program counts on it the events emitted while
/// no link is attached ([`EventSeq::skip`]), so a window that subscribes again with the last number it saw learns that
/// it missed some. A clone counts on the same sequence.
#[derive(Clone, Debug, Default)]
pub struct EventSeq(Arc<AtomicU64>);

impl EventSeq {
    pub fn new() -> EventSeq {
        EventSeq::default()
    }

    /// The number of the last event of the session.
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Counts one event that no link carried (no window was attached); its number.
    pub fn skip(&self) -> u64 {
        self.next()
    }

    pub(crate) fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
}

#[derive(Default)]
pub(crate) struct EventsHub {
    pub(crate) seq: EventSeq,
    pub(crate) subscribers: Vec<Arc<EventsOut>>,
}

pub(crate) struct Conn {
    pub(crate) side: Side,
    pub(crate) out: Out,
    /// Both ends offered zstd: ZSTD frames are read.
    compression: bool,
    /// The origin of the PING payloads (nanoseconds since it).
    epoch: Instant,
    log: Option<Log>,
    verbose: bool,
    pub(crate) routes: Mutex<HashMap<u32, Route>>,
    closed: watch::Sender<bool>,
    /// The core ended the link itself ([`Conn::close`] on its end): nothing that came on it and was not taken yet is
    /// given to the program any more.
    cut: AtomicBool,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    // The window's end.
    pub(crate) pending: Mutex<HashMap<u64, Pending>>,
    pub(crate) next_id: AtomicU64,
    pub(crate) questions: Mutex<Option<mpsc::UnboundedSender<QuestionEvent>>>,
    /// Why the core ended the link, when it said so before closing it.
    pub(crate) closing: Mutex<Option<crate::msg::Closing>>,
    // The core's end.
    pub(crate) requests: Mutex<Option<mpsc::UnboundedSender<crate::core::Request>>>,
    pub(crate) asked: Mutex<HashMap<String, oneshot::Sender<Answer>>>,
    pub(crate) next_channel: AtomicU32,
    pub(crate) next_question: AtomicU64,
    pub(crate) events: Mutex<EventsHub>,
}

/// How long a link the core ended may take to write what was queued, the reason of its end included. Then the stream is
/// dropped, whether the window has read it or not. Long enough for a window on a slow network to hear why.
pub const CLOSE_TIME_LIMIT: Duration = Duration::from_secs(5);

/// How long the stream of a link the core ended stays open after the last byte was written, while what the window still
/// sends is read and thrown away: a socket closed with unread bytes resets the connection, and the window could lose
/// the reason it was sent.
const DISCARD_TIME_LIMIT: Duration = Duration::from_millis(500);

/// How long the reader may go on after a write failed, so a frame already received is still handled.
const WRITE_FAILED_GRACE: Duration = Duration::from_secs(1);

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where what the other end asks of this one goes. It is given to [`Conn::new`], so it exists before the first frame is
/// read: a frame may arrive in the same moment the link opens.
pub(crate) enum Inbox {
    /// The core's end: the window's requests.
    Requests(mpsc::UnboundedSender<crate::core::Request>),
    /// The window's end: the core's questions.
    Questions(mpsc::UnboundedSender<QuestionEvent>),
}

impl Conn {
    /// A link whose stream is not read or written yet ([`Conn::run`]): what is sent on it waits, so the core's end can take
    /// its place before the window learns that it is linked ([`crate::Verified::open`]).
    /// `inbox` also says which end this is. `compression`: both ends offered zstd in the handshake. `events` numbers the events the core's end emits (the
    /// window session's sequence); the window's end passes a fresh one it does not use.
    pub(crate) fn new(inbox: Inbox, opts: Options, compression: bool, events: EventSeq) -> Arc<Conn> {
        let (closed, _) = watch::channel(false);
        let (side, requests, questions) = match inbox {
            Inbox::Requests(tx) => (Side::Core, Some(tx), None),
            Inbox::Questions(tx) => (Side::Window, None, Some(tx)),
        };
        Arc::new(Conn {
            side,
            out: Out::new(compression),
            compression,
            epoch: Instant::now(),
            log: opts.log,
            verbose: opts.verbose,
            routes: Mutex::new(HashMap::new()),
            closed,
            cut: AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            questions: Mutex::new(questions),
            closing: Mutex::new(None),
            requests: Mutex::new(requests),
            asked: Mutex::new(HashMap::new()),
            next_channel: AtomicU32::new(1),
            next_question: AtomicU64::new(1),
            events: Mutex::new(EventsHub { seq: events, subscribers: Vec::new() }),
        })
    }

    /// Reads and writes the link's frames on its stream from here on. Called once.
    pub(crate) fn run<R, W>(self: &Arc<Self>, read: R, write: W)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let conn = self;
        // Held until every task is listed: a link that ended before it ran ends in its writer at once, and that writer
        // aborts the tasks it finds here.
        let mut tasks = lock(&self.tasks);
        let wconn = conn.clone();
        let (reading, mut read_ended) = oneshot::channel::<()>();
        let mut wended = conn.closed.subscribe();
        let writer = tokio::spawn(async move {
            // The limit runs from the moment the core ended the link; dropping the writer drops its half of the stream.
            let late = async {
                let _ = wended.wait_for(|c| *c).await;
                tokio::time::sleep(CLOSE_TIME_LIMIT).await;
            };
            let failed = tokio::select! {
                failed = sched::run_writer(&wconn.out, write) => failed,
                _ = late => false,
            };
            if wconn.is_cut() {
                let _ = tokio::time::timeout(DISCARD_TIME_LIMIT, &mut read_ended).await;
            } else if failed {
                // The peer is gone, but what it sent before may still be unread (the `closing` notification of a
                // takeover): the reader gets a moment to end the link itself before it is aborted.
                let _ = tokio::time::timeout(WRITE_FAILED_GRACE, wconn.closed()).await;
            }
            wconn.fail_all();
        });
        let rconn = conn.clone();
        let mut rended = conn.closed.subscribe();
        let reader = tokio::spawn(async move {
            let _reading = reading;
            let mut read = read;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = rended.wait_for(|c| *c) => None,
                    f = frame::read_frame(&mut read) => Some(f),
                };
                let Some(next) = next else {
                    // The core ended the link: what still comes is not looked at. The writer ends the link.
                    let mut unread = Zeroizing::new(vec![0u8; 8 * 1024]);
                    while matches!(read.read(&mut unread).await, Ok(n) if n > 0) {}
                    return;
                };
                match next {
                    Ok(Some(f)) if f.kind == frame::ZSTD => {
                        if !rconn.compression {
                            // Not offered by this end: ignored, as a frame of an unknown kind.
                            rconn.log(&format!("compressed frame on channel {} without zstd offered; ignored", f.channel));
                            continue;
                        }
                        let mut z = f;
                        let plain = frame::decompress(&z);
                        z.payload.zeroize();
                        match plain {
                            Ok(f) => rconn.dispatch(f),
                            Err(e) => {
                                rconn.log(&format!("link read failed: {e}"));
                                break;
                            }
                        }
                    }
                    Ok(Some(f)) => rconn.dispatch(f),
                    Ok(None) => break,
                    Err(e) => {
                        rconn.log(&format!("link read failed: {e}"));
                        break;
                    }
                }
            }
            rconn.fail_all();
        });
        tasks.extend([writer.abort_handle(), reader.abort_handle()]);
        if self.side == Side::Core {
            // The core measures the round trip for the pacing of desktop views and for the link quality (`pace.rs`).
            let pconn = Arc::downgrade(conn);
            let pinger = tokio::spawn(async move {
                let mut tick = tokio::time::interval(crate::pace::PING_EVERY);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    let Some(c) = pconn.upgrade() else { return };
                    let at = c.epoch.elapsed().as_nanos() as u64;
                    if !c.out.control(Outgoing::plain(frame::encode(0, frame::PING, &at.to_le_bytes()))) {
                        return;
                    }
                }
            });
            tasks.push(pinger.abort_handle());
        }
    }

    pub(crate) fn log(&self, line: &str) {
        if let Some(l) = &self.log {
            l(line);
        }
    }

    /// With `verbose`, one line per message on channel 0: its method and, when it is a number, its id.
    pub(crate) fn log_verbose(&self, method: &str, id: Option<&RawValue>) {
        if self.verbose {
            let id = id.map(|i| i.get()).filter(|i| i.bytes().all(|b| b.is_ascii_digit())).unwrap_or("-");
            self.log(&format!("message in channel=0 method={method} id={id}"));
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    pub(crate) async fn closed(&self) {
        let mut rx = self.closed.subscribe();
        let _ = rx.wait_for(|c| *c).await;
    }

    /// Whether the core ended the link itself.
    pub(crate) fn is_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    /// Ends the link after what is queued has been written.
    ///
    /// On the core's end the link counts as ended at once, whatever the window does with what it is sent: from this call
    /// on nothing that comes on it is carried out, nothing new is sent, and what came before and waits in a channel or
    /// among the requests is dropped. Only the bytes already queued go out, within [`CLOSE_TIME_LIMIT`]; then the stream
    /// is closed.
    pub(crate) fn close(&self) {
        self.out.close();
        if self.side == Side::Core {
            self.cut.store(true, Ordering::SeqCst);
            self.settle();
        }
    }

    /// A JSON-RPC message on channel 0 (control tier).
    pub(crate) fn send_control(&self, msg: &[u8]) -> bool {
        if self.verbose {
            self.log(&format!("frame out channel=0 kind={} len={}", frame::DATA, msg.len()));
        }
        self.out.control(Outgoing::compressible(frame::encode(0, frame::DATA, msg)))
    }

    pub(crate) fn send_credit(&self, channel: u32, n: u32) {
        if n > 0 {
            self.out.control(Outgoing::plain(frame::encode(channel, frame::CREDIT, &frame::u32_payload(n))));
        }
    }

    pub(crate) fn remove_route(&self, channel: u32) -> Option<Route> {
        lock(&self.routes).remove(&channel)
    }

    /// The link ended: every waiting call, channel and question learns it, the receivers of requests and questions
    /// end, and nothing more is written.
    pub(crate) fn fail_all(&self) {
        self.settle();
        self.out.kill();
        for t in lock(&self.tasks).drain(..) {
            t.abort();
        }
    }

    /// Marks the link ended and tells everything that waits on it.
    fn settle(&self) {
        if self.closed.send_replace(true) {
            return;
        }
        for (_, p) in lock(&self.pending).drain() {
            let _ = p.tx.send(Err(CallError::Lost));
        }
        let routes: Vec<Route> = lock(&self.routes).drain().map(|(_, r)| r).collect();
        for r in routes {
            close_route(&r, CloseReason::Lost);
        }
        lock(&self.asked).clear();
        lock(&self.events).subscribers.clear();
        lock(&self.requests).take();
        lock(&self.questions).take();
    }

    /// Registers the route of a channel the core opens. A link that ended meanwhile ends the channel at once: a request
    /// taken before the end may still open one after it.
    pub(crate) fn add_route(&self, channel: u32, route: Route) {
        lock(&self.routes).insert(channel, route);
        if self.is_closed() {
            if let Some(r) = self.remove_route(channel) {
                close_route(&r, CloseReason::Lost);
            }
        }
    }

    fn dispatch(self: &Arc<Self>, mut f: Frame) {
        if self.verbose && f.channel != 0 {
            self.log(&format!("frame in channel={} kind={} len={}", f.channel, f.kind, f.payload.len()));
        }
        if f.channel == 0 {
            match f.kind {
                frame::PING => {
                    self.out.control(Outgoing::plain(frame::encode(0, frame::PONG, &f.payload)));
                    return;
                }
                frame::PONG => {
                    if let Some(no) = frame::arrived(&f.payload) {
                        self.out.on_arrived(no);
                    } else if let Some(at) = f.payload.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes) {
                        let now = self.epoch.elapsed().as_nanos() as u64;
                        if let Some(rtt) = now.checked_sub(at) {
                            self.out.on_rtt(Duration::from_nanos(rtt));
                        }
                    }
                    return;
                }
                _ => {}
            }
            if f.kind == frame::DATA {
                match self.side {
                    Side::Core => crate::core::on_message(self, &f.payload),
                    Side::Window => crate::window::on_message(self, &f.payload),
                }
            }
            // A message on channel 0 may carry a secret answer: its buffer is zeroed once it has been read.
            f.payload.zeroize();
            return;
        }
        let route = lock(&self.routes).get(&f.channel).cloned();
        // A frame for a channel this end does not know (closed a moment ago, or never opened) is ignored.
        let Some(route) = route else { return };
        let ch = f.channel;
        match route {
            Route::Bytes(s) => match f.kind {
                frame::DATA => {
                    let _ = s.tx.send(StreamItem::Data(f.payload));
                }
                frame::AUTOMATIC_INPUT => {
                    let _ = s.tx.send(StreamItem::AutomaticInput(f.payload));
                }
                frame::RESIZE if f.payload.len() >= 4 => {
                    let cols = u16::from_le_bytes([f.payload[0], f.payload[1]]);
                    let rows = u16::from_le_bytes([f.payload[2], f.payload[3]]);
                    let _ = s.tx.send(StreamItem::Resize { cols, rows });
                }
                frame::FOCUS if !f.payload.is_empty() => {
                    let _ = s.tx.send(StreamItem::Focus(f.payload[0] == 1));
                }
                frame::CREDIT => {
                    if let Some(n) = frame::read_u32(&f.payload) {
                        lock(&s.flow).add_credit(&self.out, ch, n);
                        s.room.notify_waiters();
                    }
                }
                frame::CLOSE => {
                    self.remove_route(ch);
                    lock(&s.flow).closed = true;
                    close_route(&Route::Bytes(s), CloseReason::Closed(close_payload(&f.payload)));
                }
                _ => {}
            },
            Route::EventsOut(e) => match f.kind {
                frame::CREDIT => {
                    let Some(n) = frame::read_u32(&f.payload) else { return };
                    lock(&e.flow).add_credit(&self.out, ch, n, || lock(&e.missed_at).take().map(missed_line));
                }
                frame::CLOSE => {
                    self.remove_route(ch);
                    lock(&self.events).subscribers.retain(|s| s.channel != ch);
                }
                _ => {}
            },
            Route::EventsIn(e) => match f.kind {
                frame::DATA => self.event_lines(ch, &e, &f.payload),
                frame::CLOSE => {
                    self.remove_route(ch);
                    close_route(&Route::EventsIn(e), CloseReason::Closed(close_payload(&f.payload)));
                }
                _ => {}
            },
            Route::ViewOut(tx) => match f.kind {
                frame::TEXT => {
                    let _ = tx.send(ViewEvent::Input(String::from_utf8_lossy(&f.payload).into_owned()));
                }
                frame::ACK => {
                    if let Some(n) = frame::read_u32(&f.payload) {
                        self.out.view_ack(ch, n);
                    }
                }
                frame::CLOSE => {
                    self.remove_route(ch);
                    self.out.view_remove(ch);
                    let _ = tx.send(ViewEvent::Closed(CloseReason::Closed(None)));
                }
                _ => {}
            },
            Route::ViewIn(v) => match f.kind {
                frame::PART | frame::DATA => {
                    let mut partial = lock(&v.partial);
                    if partial.len() + f.payload.len() > MAX_VIEW_MESSAGE {
                        partial.clear();
                        self.log(&format!("view message on channel {ch} exceeds {MAX_VIEW_MESSAGE} bytes; dropped"));
                        return;
                    }
                    if f.kind == frame::PART {
                        partial.extend_from_slice(&f.payload);
                        return;
                    }
                    let msg = if partial.is_empty() {
                        f.payload
                    } else {
                        partial.extend_from_slice(&f.payload);
                        std::mem::take(&mut *partial)
                    };
                    let _ = v.tx.send(ViewItem::Message(ViewMessage::Binary(msg)));
                }
                frame::TEXT => {
                    let _ = v.tx.send(ViewItem::Message(ViewMessage::Text(String::from_utf8_lossy(&f.payload).into_owned())));
                }
                frame::CLOSE => {
                    self.remove_route(ch);
                    close_route(&Route::ViewIn(v), CloseReason::Closed(close_payload(&f.payload)));
                }
                _ => {}
            },
        }
    }

    /// Event lines of one DATA frame. A line may be split across frames; a complete line goes to the program with
    /// its length, which the receiver returns as CREDIT when the program takes it.
    fn event_lines(&self, ch: u32, e: &EventsIn, data: &[u8]) {
        let mut partial = lock(&e.partial);
        partial.extend_from_slice(data);
        let mut start = 0;
        while let Some(nl) = partial[start..].iter().position(|b| *b == b'\n') {
            let line = &partial[start..start + nl];
            let len = (nl + 1) as u32;
            start += nl + 1;
            match parse_event_line(line) {
                Some(item) => {
                    let _ = e.tx.send((item, len));
                }
                None => {
                    self.log(&format!("malformed event line of {len} bytes on channel {ch}"));
                    self.send_credit(ch, len);
                }
            }
        }
        partial.drain(..start);
    }
}

fn close_route(r: &Route, why: CloseReason) {
    match r {
        Route::Bytes(s) => {
            lock(&s.flow).closed = true;
            let _ = s.tx.send(StreamItem::Closed(why));
            s.room.notify_waiters();
        }
        Route::EventsIn(e) => {
            let _ = e.tx.send((EventItem::Closed(why), 0));
        }
        Route::ViewOut(tx) => {
            let _ = tx.send(ViewEvent::Closed(why));
        }
        Route::ViewIn(v) => {
            let _ = v.tx.send(ViewItem::Closed(why));
        }
        Route::EventsOut(_) => {}
    }
}

fn close_payload(p: &[u8]) -> Option<Value> {
    if p.is_empty() {
        None
    } else {
        serde_json::from_slice(p).ok()
    }
}

#[derive(Deserialize)]
struct LineIn {
    #[serde(rename = "type")]
    kind: String,
    seq: u64,
    #[serde(default)]
    event: Option<String>,
    #[serde(default, deserialize_with = "written")]
    payload: Option<Box<RawValue>>,
}

/// A field that is written, whatever it holds. An event without content has the payload `null` (`workspaces-changed`), which an
/// `Option` alone reads as a missing field: the window then never got the event (job-8k2v).
fn written<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(d).map(Some)
}

fn parse_event_line(line: &[u8]) -> Option<EventItem> {
    let l: LineIn = serde_json::from_slice(line).ok()?;
    match l.kind.as_str() {
        "event" => Some(EventItem::Event { seq: l.seq, name: l.event?, payload: l.payload? }),
        "missed" => Some(EventItem::Missed { seq: l.seq }),
        _ => None,
    }
}

pub(crate) fn event_line(seq: u64, event: &str, payload: &RawValue) -> Vec<u8> {
    let name = serde_json::to_string(event).expect("a string serialises");
    // A line ends at its newline. In valid JSON a raw line break can only be whitespace between tokens, so a payload
    // written with line breaks (pretty-printed) is put on one line by turning them into spaces.
    let payload = payload.get().replace(['\n', '\r'], " ");
    let mut l = format!(r#"{{"type":"event","seq":{seq},"event":{name},"payload":{payload}}}"#).into_bytes();
    l.push(b'\n');
    l
}

pub(crate) fn missed_line(seq: u64) -> Vec<u8> {
    format!("{{\"type\":\"missed\",\"seq\":{seq}}}\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_without_content_arrives_and_a_line_without_a_payload_is_no_event() {
        for payload in ["null", "{\"a\":1}"] {
            let line = event_line(7, "workspaces-changed", &RawValue::from_string(payload.into()).unwrap());
            let Some(EventItem::Event { seq: 7, name, payload: read }) = parse_event_line(line.trim_ascii_end()) else { panic!("{payload}: no event") };
            assert_eq!((name.as_str(), read.get()), ("workspaces-changed", payload));
        }
        assert!(parse_event_line(br#"{"type":"event","seq":7,"event":"workspaces-changed"}"#).is_none());
    }
}
