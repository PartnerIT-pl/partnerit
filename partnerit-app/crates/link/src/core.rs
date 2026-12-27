//! The core's end of a link: it receives the window's commands and stream requests, sends events, and asks questions.

use crate::conn::{event_line, lock, missed_line, ByteShared, Conn, EventSeq, EventsOut, Inbox, Options, Route, EVENTS_BACKLOG};
use crate::msg::{Answer, AnswerIn, Lost, QuestionEnded};
use crate::stream::{ByteStream, CoreView, FrameSender, ViewEvents};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::fmt;
use std::sync::atomic::Ordering;
use crate::flow::Flow;
use crate::frame;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

/// What the window asks of the core. Every request holds a reply; one dropped without an answer is answered with the
/// error `core_error`.
pub enum Request {
    /// `ui.call {command, args}`: one command of the services.
    Call(Call),
    /// `terminal.attach`: a terminal as a byte stream, with its paint first.
    Attach(OpenStream),
    /// `relay.open`: a relayed connection as a byte stream.
    Relay(OpenStream),
    /// `view.open`: a desktop view as a frame stream.
    View(OpenView),
    /// `files.put`: a file of the window's computer comes to the core, as a byte stream (`files.rs`).
    Put(OpenStream),
    /// `files.get`: a file of the core goes to the window's computer, as a byte stream (`files.rs`).
    Get(OpenStream),
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Call(c) => c.fmt(f),
            Request::Attach(o) => write!(f, "Attach({} bytes of params)", o.params.get().len()),
            Request::Relay(o) => write!(f, "Relay({} bytes of params)", o.params.get().len()),
            Request::View(o) => write!(f, "View({} bytes of params)", o.params.get().len()),
            Request::Put(o) => write!(f, "Put({} bytes of params)", o.params.get().len()),
            Request::Get(o) => write!(f, "Get({} bytes of params)", o.params.get().len()),
        }
    }
}

/// The receiver of the window's requests; it ends when the link ends. What came before the window's end of the link is
/// still received; when the core ended the link itself, nothing more is.
pub struct Requests {
    conn: Arc<Conn>,
    rx: mpsc::UnboundedReceiver<Request>,
}

impl Requests {
    /// The next request; `None` once the link has ended.
    pub async fn recv(&mut self) -> Option<Request> {
        let next = if self.conn.is_cut() { None } else { self.rx.recv().await };
        next.filter(|_| !self.conn.is_cut())
    }
}

/// One command. `args` is the JSON the window sent, passed through.
pub struct Call {
    pub command: String,
    pub args: Box<RawValue>,
    pub reply: Reply,
}

impl fmt::Debug for Call {
    // The arguments are not shown: a command's arguments may hold what must not reach a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Call({}, {} bytes of args)", self.command, self.args.get().len())
    }
}

/// The answer to one request, sent once.
pub struct Reply {
    conn: Arc<Conn>,
    id: Box<RawValue>,
    sent: bool,
}

#[derive(Serialize)]
struct Response<'a> {
    jsonrpc: &'static str,
    id: &'a RawValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

impl Reply {
    fn new(conn: &Arc<Conn>, id: &RawValue) -> Reply {
        Reply { conn: conn.clone(), id: id.to_owned(), sent: false }
    }

    fn send(&mut self, result: Option<&RawValue>, error: Option<Value>) {
        if self.sent {
            return;
        }
        self.sent = true;
        let mut msg = serde_json::to_vec(&Response { jsonrpc: "2.0", id: &self.id, result, error }).expect("a response serialises");
        if msg.len() > frame::MAX_PAYLOAD {
            // The window ends a link that brings it a longer frame: the command fails instead.
            let error = Some(api_error("core_error", json!({"detail": format!("the answer of {} bytes is larger than the link carries", msg.len())})));
            msg = serde_json::to_vec(&Response { jsonrpc: "2.0", id: &self.id, result: None, error }).expect("a response serialises");
        }
        self.conn.send_control(&msg);
    }

    /// The command's result, as JSON.
    pub fn ok(mut self, result: &RawValue) {
        self.send(Some(result), None);
    }

    /// [`Reply::ok`] with a value that serialises.
    pub fn ok_json<T: Serialize>(self, result: &T) {
        let raw = serde_json::value::to_raw_value(result).expect("a result serialises");
        self.ok(&raw);
    }

    /// The command failed with the `ApiError` of `crates/services`: a stable code and its data.
    pub fn err(mut self, code: &str, data: Value) {
        self.send(None, Some(api_error(code, data)));
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.send(None, Some(api_error("core_error", json!({"detail": "the core dropped the request without an answer"}))));
    }
}

fn api_error(code: &str, data: Value) -> Value {
    json!({"code": -32000, "message": code, "data": {"kind": "api", "code": code, "data": data}})
}

fn link_error(code: i64, kind: &str, message: &str) -> Value {
    json!({"code": code, "message": message, "data": {"kind": kind}})
}

/// A request that opens a byte stream.
pub struct OpenStream {
    pub params: Box<RawValue>,
    reply: Reply,
    /// A terminal (its bytes may be compressed), not a relay.
    terminal: bool,
}

impl OpenStream {
    /// Opens the stream: the reply (with `result` and the channel) is queued before anything sent on the stream, so
    /// a paint sent first is the first DATA on the channel.
    pub fn accept(mut self, result: &RawValue) -> ByteStream {
        let conn = self.reply.conn.clone();
        let channel = conn.next_channel.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let flow = if self.terminal { Flow::compressed() } else { Flow::default() };
        let shared = Arc::new(ByteShared { flow: Mutex::new(flow), room: Default::default(), tx });
        conn.add_route(channel, Route::Bytes(shared.clone()));
        let opened = opened(channel, result);
        self.reply.send(Some(&opened), None);
        ByteStream::new(conn, channel, shared, rx)
    }

    pub fn refuse(self, code: &str, data: Value) {
        self.reply.err(code, data);
    }
}

/// A request that opens a desktop view.
pub struct OpenView {
    pub params: Box<RawValue>,
    reply: Reply,
}

impl OpenView {
    pub fn accept(mut self, result: &RawValue) -> CoreView {
        let conn = self.reply.conn.clone();
        let channel = conn.next_channel.fetch_add(1, Ordering::Relaxed);
        let (tx, events) = mpsc::unbounded_channel();
        conn.out.view_open(channel, tx.clone());
        conn.add_route(channel, Route::ViewOut(tx));
        let opened = opened(channel, result);
        self.reply.send(Some(&opened), None);
        CoreView { sender: FrameSender { conn: conn.clone(), channel }, events: ViewEvents::new(conn, events) }
    }

    pub fn refuse(self, code: &str, data: Value) {
        self.reply.err(code, data);
    }
}

fn opened(channel: u32, result: &RawValue) -> Box<RawValue> {
    #[derive(Serialize)]
    struct Opened<'a> {
        channel: u32,
        result: &'a RawValue,
    }
    serde_json::value::to_raw_value(&Opened { channel, result }).expect("serialises")
}

/// The core's end of one link.
#[derive(Clone)]
pub struct CoreEnd {
    inner: Arc<EndInner>,
}

struct EndInner {
    conn: Arc<Conn>,
}

impl Drop for EndInner {
    fn drop(&mut self) {
        self.conn.close();
    }
}

impl fmt::Debug for CoreEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreEnd").field("closed", &self.is_closed()).finish()
    }
}

impl CoreEnd {
    /// The core's end of a link whose window's key is proved: only [`crate::Verified::open`] makes one. Its stream is read
    /// and written once [`CoreEnd::run`] has it; what is sent before waits.
    pub(crate) fn new(opts: Options, compression: bool, events: EventSeq) -> (CoreEnd, Requests) {
        let (tx, rx) = mpsc::unbounded_channel();
        let conn = Conn::new(Inbox::Requests(tx), opts, compression, events);
        let requests = Requests { conn: conn.clone(), rx };
        (CoreEnd { inner: Arc::new(EndInner { conn }) }, requests)
    }

    pub(crate) fn run<R, W>(&self, read: R, write: W)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        self.conn().run(read, write);
    }

    /// The welcome could not be sent: the link has ended before it began.
    pub(crate) fn fail(&self) {
        self.conn().fail_all();
    }

    fn conn(&self) -> &Arc<Conn> {
        &self.inner.conn
    }

    /// What the link measured: the round trip, and the updates and bytes of desktop views acknowledged a second
    /// (`pace.rs`; the core sends it to the window as the event `link_quality`).
    pub fn quality(&self) -> crate::pace::LinkQuality {
        self.conn().out.quality()
    }

    /// One event of the services to every subscription of this link: its name and its JSON payload, passed through.
    pub fn emit(&self, event: &str, payload: &RawValue) {
        emit_on(self.conn(), event, payload);
    }
}

/// One event to every subscription of a link.
pub(crate) fn emit_on(conn: &Conn, event: &str, payload: &RawValue) {
    let hub = lock(&conn.events);
    let seq = hub.seq.next();
    if hub.subscribers.is_empty() {
        return;
    }
    let line = event_line(seq, event, payload);
    for s in &hub.subscribers {
        if !lock(&s.flow).push(&conn.out, s.channel, line.clone(), EVENTS_BACKLOG, || missed_line(seq)) {
            *lock(&s.missed_at) = Some(seq);
        }
    }
}

impl CoreEnd {
    /// Asks the window a question. The answer comes through [`Asked::answer`]; dropping the [`Asked`] withdraws it.
    pub fn ask(&self, kind: &str, core: Option<&str>, session: Option<&str>, payload: &RawValue) -> Result<Asked, Lost> {
        #[derive(Serialize)]
        struct Params<'a> {
            id: &'a str,
            kind: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            core: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            session: Option<&'a str>,
            payload: &'a RawValue,
        }
        #[derive(Serialize)]
        struct Note<'a> {
            jsonrpc: &'static str,
            method: &'static str,
            params: Params<'a>,
        }
        let conn = self.conn().clone();
        let id = format!("q{}", conn.next_question.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        lock(&conn.asked).insert(id.clone(), tx);
        let msg = serde_json::to_vec(&Note { jsonrpc: "2.0", method: "question", params: Params { id: &id, kind, core, session, payload } }).expect("serialises");
        // A question larger than a frame would end the link at the window's side; it counts as one that was never answered.
        if msg.len() > frame::MAX_PAYLOAD || conn.is_closed() || !conn.send_control(&msg) {
            lock(&conn.asked).remove(&id);
            return Err(Lost);
        }
        Ok(Asked { conn, id, rx: Some(rx) })
    }

    pub fn is_closed(&self) -> bool {
        self.conn().is_closed()
    }

    /// Resolves when the link has ended.
    pub async fn closed(&self) {
        self.conn().closed().await
    }

    /// Ends the link: from this call on it counts as ended ([`CoreEnd::is_closed`]), and nothing the window sends or
    /// sent is carried out any more. What is queued is written within [`crate::CLOSE_TIME_LIMIT`]; then the stream is
    /// closed, whether the window reads it or not.
    pub fn close(&self) {
        self.conn().close();
    }

    /// Tells the window why the core ends the link (the notification `closing {reason, data}`), then ends it as
    /// [`CoreEnd::close`] does. `reason` is a code the window acts on (`taken_over`: another window took the core
    /// over); `data` says more and is shown, never a secret.
    pub fn close_because(&self, reason: &str, data: &Value) {
        let msg = serde_json::to_vec(&json!({"jsonrpc": "2.0", "method": "closing", "params": {"reason": reason, "data": data}})).expect("serialises");
        self.conn().send_control(&msg);
        self.close();
    }
}

/// A question waiting for the window's answer.
pub struct Asked {
    conn: Arc<Conn>,
    id: String,
    rx: Option<oneshot::Receiver<Answer>>,
}

impl Asked {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The window's answer.
    pub async fn answer(&mut self) -> Result<Answer, QuestionEnded> {
        let Some(rx) = self.rx.as_mut() else { return Err(QuestionEnded::Withdrawn) };
        let r = rx.await;
        self.rx = None;
        r.map_err(|_| if self.conn.is_closed() { QuestionEnded::Lost } else { QuestionEnded::Withdrawn })
    }

    /// Tells the window the core no longer waits (the same as dropping it).
    pub fn withdraw(self) {}
}

impl Drop for Asked {
    fn drop(&mut self) {
        if lock(&self.conn.asked).remove(&self.id).is_some() && !self.conn.is_closed() {
            let msg = serde_json::to_vec(&json!({"jsonrpc": "2.0", "method": "withdrawn", "params": {"id": self.id}})).expect("serialises");
            self.conn.send_control(&msg);
        }
    }
}

#[derive(Deserialize)]
struct MessageIn<'a> {
    #[serde(borrow, default)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: Option<String>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct CallIn<'a> {
    command: String,
    #[serde(borrow, default)]
    args: Option<&'a RawValue>,
}

/// One JSON-RPC message from the window on channel 0. Parse errors are logged without their text, which can quote the
/// input.
pub(crate) fn on_message(conn: &Arc<Conn>, payload: &[u8]) {
    let Ok(m) = serde_json::from_slice::<MessageIn>(payload) else {
        conn.log(&format!("malformed message of {} bytes on channel 0", payload.len()));
        return;
    };
    let id = m.id.filter(|v| v.get() != "null");
    let method = m.method.unwrap_or_default();
    conn.log_verbose(&method, id);
    let no_params = RawValue::from_string("{}".into()).expect("valid");
    let params = m.params.unwrap_or(&no_params);
    if method == "answer" {
        answer(conn, params);
        return;
    }
    let Some(id) = id else {
        conn.log(&format!("call of {method} without an id ignored"));
        return;
    };
    let refuse = |kind: &str, code: i64, message: &str| {
        let msg = serde_json::to_vec(&Response { jsonrpc: "2.0", id, result: None, error: Some(link_error(code, kind, message)) }).expect("serialises");
        conn.send_control(&msg);
    };
    let request = match method.as_str() {
        "ui.call" => {
            let Ok(c) = serde_json::from_str::<CallIn>(params.get()) else {
                return refuse("invalid_params", -32602, "ui.call needs {command, args}");
            };
            let args = c.args.map(|a| a.to_owned()).unwrap_or_else(|| RawValue::from_string("null".into()).expect("valid"));
            Request::Call(Call { command: c.command, args, reply: Reply::new(conn, id) })
        }
        "ui.subscribe" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SubscribeIn {
                #[serde(default)]
                since: Option<u64>,
            }
            let Ok(p) = serde_json::from_str::<SubscribeIn>(params.get()) else {
                return refuse("invalid_params", -32602, "ui.subscribe takes {since?}");
            };
            return subscribe(conn, id, p.since);
        }
        "terminal.attach" => Request::Attach(OpenStream { params: params.to_owned(), reply: Reply::new(conn, id), terminal: true }),
        "relay.open" => Request::Relay(OpenStream { params: params.to_owned(), reply: Reply::new(conn, id), terminal: false }),
        "files.put" => Request::Put(OpenStream { params: params.to_owned(), reply: Reply::new(conn, id), terminal: false }),
        "files.get" => Request::Get(OpenStream { params: params.to_owned(), reply: Reply::new(conn, id), terminal: false }),
        "view.open" => Request::View(OpenView { params: params.to_owned(), reply: Reply::new(conn, id) }),
        _ => {
            conn.log(&format!("unknown method {method}"));
            return refuse("unknown_method", -32601, "no such method");
        }
    };
    // With no receiver the request is dropped, and its reply answers `core_error`.
    if let Some(tx) = lock(&conn.requests).as_ref() {
        let _ = tx.send(request);
    }
}

/// `since`: the number of the last event the window saw of this window session, on an earlier link. When the session
/// has emitted others since (or the number is not one of its own), the channel's first line is `missed` with the
/// session's last number.
fn subscribe(conn: &Arc<Conn>, id: &RawValue, since: Option<u64>) {
    let mut hub = lock(&conn.events);
    let channel = conn.next_channel.fetch_add(1, Ordering::Relaxed);
    let sub = Arc::new(EventsOut { channel, flow: Default::default(), missed_at: Default::default() });
    lock(&conn.routes).insert(channel, Route::EventsOut(sub.clone()));
    let seq = hub.seq.current();
    let result = serde_json::value::to_raw_value(&json!({"channel": channel, "seq": seq})).expect("serialises");
    // Queued under the events lock, so no line of this channel can be queued before it.
    let msg = serde_json::to_vec(&Response { jsonrpc: "2.0", id, result: Some(&result), error: None }).expect("serialises");
    conn.send_control(&msg);
    if since.is_some_and(|s| s != seq) {
        lock(&sub.flow).push(&conn.out, channel, missed_line(seq), EVENTS_BACKLOG, || missed_line(seq));
    }
    hub.subscribers.push(sub);
}

fn answer(conn: &Arc<Conn>, params: &RawValue) {
    let Ok(a) = serde_json::from_str::<AnswerIn>(params.get()) else {
        conn.log("malformed answer ignored");
        return;
    };
    let Some(tx) = lock(&conn.asked).remove(&a.id) else {
        conn.log(&format!("answer to question {} that is not open ignored", a.id));
        return;
    };
    // If the asker is gone the answer is dropped here, and its value zeroed.
    let _ = tx.send(Answer { choice: a.choice, value: a.value.map(|v| v.0) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::QuestionEvent;
    use crate::window::WindowEnd;
    use std::time::Duration;
    use tokio::time::timeout;

    /// Links opened by each test. What is tested happens in the first microseconds of a link, so one link proves little.
    const LINKS: usize = 3000;

    /// A frame that lies on the stream when the link opens is read at once by another thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_that_waits_when_the_link_opens_is_received() {
        let request = frame::encode(0, frame::DATA, br#"{"jsonrpc":"2.0","id":1,"method":"ui.call","params":{"command":"first","args":{}}}"#);
        for n in 0..LINKS {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let ((r, w), (_window_r, mut window_w)) = (tokio::io::split(ours), tokio::io::split(theirs));
            tokio::io::AsyncWriteExt::write_all(&mut window_w, &request).await.unwrap();
            let (core, mut requests) = CoreEnd::new(Options::default(), false, EventSeq::default());
            core.run(r, w);
            match timeout(Duration::from_secs(5), requests.recv()).await {
                Ok(Some(Request::Call(call))) => assert_eq!(call.command, "first"),
                other => panic!("link {n}: the first request was lost: {other:?}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_question_that_waits_when_the_link_opens_is_received() {
        let payload = RawValue::from_string("{}".into()).unwrap();
        for n in 0..LINKS {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let ((r, w), (window_r, window_w)) = (tokio::io::split(ours), tokio::io::split(theirs));
            let (core, _requests) = CoreEnd::new(Options::default(), false, EventSeq::default());
            core.run(r, w);
            let _asked = core.ask("approval", None, None, &payload).unwrap();
            let (_window, mut questions) = WindowEnd::from_parts(window_r, window_w, Options::default(), false);
            match timeout(Duration::from_secs(5), questions.recv()).await {
                Ok(Some(QuestionEvent::Asked(q))) => assert_eq!(q.kind, "approval"),
                other => panic!("link {n}: the first question was lost: {other:?}"),
            }
        }
    }
}
