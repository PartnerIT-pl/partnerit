//! The DevTools-protocol client of this crate, on the browser's `--remote-debugging-pipe` (the browser reads commands
//! on its descriptor 3 and writes answers and events on its descriptor 4, one JSON message per NUL-terminated record).
//! No TCP port and no WebSocket: nothing else on the machine can attach to the browser.
//!
//! - Calls carry an id; the answer is matched by it, with a timeout ([`Connection::call`]). [`Connection::post`] sends
//!   without waiting, for input events: the answer to a mouse release comes only after the page's click handler
//!   returns, and a script dialog opened there holds it (spike 8.0).
//! - Targets are multiplexed on the one pipe by `sessionId` (flattened attach).
//! - Events go to one consumer through a bounded queue. When the queue is full the reading thread waits, so the
//!   browser's writes wait too: a slow consumer slows the browser instead of growing memory. The consumer must
//!   therefore never wait for an answer while it holds an event (an answer cannot be read while the reader waits);
//!   the page session's event task follows that rule (it only changes state and starts tasks).
//! - A browser on the operator's computer (the opt-in local-browser mode) is reached through the window instead of a
//!   pipe ([`Connection::over_window`], [`crate::window_channel`]): the same records, and one more state, detached, in
//!   which calls fail at once with [`WebError::WindowDetached`] and the connection does not end.

use crate::error::{Result, WebError};
use crate::framing::{encode, Framer};
use crate::window_channel::{ChannelWriter, Inbound, WindowChannel, WindowRecords};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

/// Events the reader may have queued for the consumer before it waits.
pub const EVENT_QUEUE: usize = 1024;
/// The size of the events queued before the reader waits, in bytes of the browser's messages.
const EVENT_BYTES: usize = 64 * 1024 * 1024;

/// The size of the events that wait for the consumer.
#[derive(Debug, Default)]
struct Queued {
    bytes: Mutex<usize>,
    less: Condvar,
}

/// One event's part of [`Queued`], given back when the event is dropped.
#[derive(Debug)]
struct Share(Arc<Queued>, usize);

impl Queued {
    /// Waits until the queue has room; one event always has.
    fn share(self: &Arc<Queued>, bytes: usize) -> Share {
        let mut b = self.less.wait_while(lock(&self.bytes), |b| *b > 0 && *b + bytes > EVENT_BYTES).unwrap_or_else(|p| p.into_inner());
        *b += bytes;
        Share(self.clone(), bytes)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        *lock(&self.0.bytes) -= self.1;
        self.0.less.notify_one();
    }
}

/// An event from the browser.
#[derive(Debug, Clone)]
pub struct Event {
    pub method: String,
    pub params: Value,
    /// The target session it came from; `None` for the browser itself.
    pub session: Option<String>,
    _share: Arc<Share>,
}

type Reply = std::result::Result<Value, (String, i64)>;

/// The person's input the browser has not answered: the id, and the target session it was sent to.
pub(crate) type Unanswered = HashMap<u64, Option<String>>;

/// A call that waits for its answer.
struct Waiting {
    session: Option<String>,
    tx: oneshot::Sender<Reply>,
}

/// One protocol connection to one browser.
pub struct Connection {
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    next: AtomicU64,
    pending: Mutex<HashMap<u64, Waiting>>,
    input: watch::Sender<Unanswered>,
    ended: watch::Sender<bool>,
    default_timeout: Duration,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Connection {
    /// A connection on the two ends of the pipe: `to_browser` (the browser's descriptor 3) and `from_browser` (its
    /// descriptor 4). Starts the reading thread; the events come out of the returned queue.
    pub fn new(to_browser: File, from_browser: File, default_timeout: Duration) -> (Arc<Connection>, mpsc::Receiver<Event>) {
        Connection::start(Box::new(to_browser), Source::Pipe(from_browser), default_timeout)
    }

    /// A connection to a browser that runs on the operator's computer, through the window's channel.
    pub fn over_window(channel: Arc<WindowChannel>, records: WindowRecords, default_timeout: Duration) -> (Arc<Connection>, mpsc::Receiver<Event>) {
        Connection::start(Box::new(ChannelWriter(channel)), Source::Window(records), default_timeout)
    }

    fn start(writer: Box<dyn Write + Send>, source: Source, default_timeout: Duration) -> (Arc<Connection>, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let (ended, _) = watch::channel(false);
        let c = Arc::new(Connection {
            writer: Mutex::new(Some(writer)),
            next: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            input: watch::channel(Unanswered::new()).0,
            ended,
            default_timeout,
        });
        let weak = Arc::downgrade(&c);
        std::thread::Builder::new()
            .name("partnerit-web-pipe".into())
            .spawn(move || read_loop(source, weak, tx))
            .expect("the pipe's reading thread starts");
        (c, rx)
    }

    /// Whether the pipe has closed (the browser ended or [`Connection::close_pipe`] ran).
    pub fn is_ended(&self) -> bool {
        *self.ended.borrow()
    }

    /// Waits until the pipe has closed.
    pub async fn wait_ended(&self) {
        let mut rx = self.ended.subscribe();
        let _ = rx.wait_for(|e| *e).await;
    }

    /// Closes the commands' end of the pipe. The browser ends when it sees it closed (spike 8.0: within 0.2 s).
    pub fn close_pipe(&self) {
        lock(&self.writer).take();
    }

    fn write(&self, id: u64, method: &str, params: Value, session: Option<&str>) -> Result<()> {
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        let bytes = encode(&m);
        let mut w = lock(&self.writer);
        let Some(f) = w.as_mut() else { return Err(WebError::BrowserEnded) };
        f.write_all(&bytes).map_err(|e| if e.kind() == std::io::ErrorKind::NotConnected { WebError::WindowDetached } else { WebError::BrowserEnded })
    }

    /// The time a call waits for its answer unless it names another.
    pub(crate) fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// A call and its result, with the connection's default timeout.
    pub async fn call(&self, method: &str, params: Value, session: Option<&str>) -> Result<Value> {
        self.call_timeout(method, params, session, self.default_timeout).await
    }

    /// A call and its result. A protocol error becomes [`WebError::Protocol`], or [`WebError::TargetGone`] when the
    /// target session no longer exists.
    pub async fn call_timeout(&self, method: &str, params: Value, session: Option<&str>, timeout: Duration) -> Result<Value> {
        if self.is_ended() {
            return Err(WebError::BrowserEnded);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(id, Waiting { session: session.map(str::to_owned), tx });
        if let Err(e) = self.write(id, method, params, session) {
            lock(&self.pending).remove(&id);
            return Err(e);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err((msg, code)))) if code == DETACHED_CODE => {
                let _ = msg;
                Err(WebError::WindowDetached)
            }
            Ok(Ok(Err((msg, _code)))) => Err(protocol_error(method, &msg, session)),
            Ok(Err(_)) => Err(WebError::BrowserEnded),
            Err(_) => {
                lock(&self.pending).remove(&id);
                Err(WebError::ProtocolTimeout(method.to_owned()))
            }
        }
    }

    /// A call whose answer is not awaited (the answer is read and dropped).
    pub fn post(&self, method: &str, params: Value, session: Option<&str>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let _ = self.write(id, method, params, session);
    }

    /// The person's input: sent like [`Connection::post`], and counted in [`Connection::unanswered_input`] until the browser
    /// answers it, with an error too. Its id there.
    pub(crate) fn post_input(&self, method: &str, params: Value, session: Option<&str>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.input.send_modify(|i| {
            i.insert(id, session.map(str::to_owned));
        });
        if self.write(id, method, params, session).is_err() {
            self.answered_input(id);
        }
        id
    }

    /// The person's input the browser has not answered yet.
    pub(crate) fn unanswered_input(&self) -> watch::Receiver<Unanswered> {
        self.input.subscribe()
    }

    fn answered_input(&self, id: u64) {
        self.input.send_if_modified(|i| i.remove(&id).is_some());
    }

    fn deliver(&self, id: u64, reply: Reply) {
        self.answered_input(id);
        if let Some(w) = lock(&self.pending).remove(&id) {
            let _ = w.tx.send(reply);
        }
    }

    /// The window's stream ended: every waiting call fails with [`WebError::WindowDetached`] (its answer, if the
    /// window still sends one later, is dropped).
    fn detached(&self) {
        self.input.send_modify(Unanswered::clear);
        for (_, w) in lock(&self.pending).drain() {
            let _ = w.tx.send(Err((String::new(), DETACHED_CODE)));
        }
    }

    /// The browser detached the target session `session` (a tab that closed, a frame whose document went to another
    /// process): it answers none of the calls still open there, so they end now, as a later call to the session does. The
    /// person's input to it is not waited for either: a tab closed by a click would hold up the reading of every other tab.
    fn session_gone(&self, session: &str) {
        self.input.send_if_modified(|i| {
            let n = i.len();
            i.retain(|_, s| s.as_deref() != Some(session));
            i.len() < n
        });
        let gone: Vec<Waiting> = lock(&self.pending).extract_if(|_, w| w.session.as_deref() == Some(session)).map(|(_, w)| w).collect();
        for w in gone {
            let _ = w.tx.send(Err((SESSION_NOT_FOUND.into(), 0)));
        }
    }

    fn end(&self) {
        self.ended.send_replace(true);
        // Dropping the senders wakes every waiting call with `BrowserEnded`.
        lock(&self.pending).clear();
        self.input.send_modify(Unanswered::clear);
        lock(&self.writer).take();
    }
}

fn protocol_error(method: &str, message: &str, session: Option<&str>) -> WebError {
    if message.contains(SESSION_NOT_FOUND) || message.contains("No target with given id") {
        return WebError::TargetGone(session.unwrap_or_default().to_owned());
    }
    WebError::Protocol(method.to_owned(), message.to_owned())
}

/// What the browser answers a call to a target session that no longer exists.
const SESSION_NOT_FOUND: &str = "Session with given id not found";

/// A code no protocol error has: a waiting call failed because the window's stream ended.
const DETACHED_CODE: i64 = i64::MIN;

/// Where the records come from.
enum Source {
    /// The browser's descriptor 4.
    Pipe(File),
    /// The window's channel: whole records, and the moments its stream ends.
    Window(WindowRecords),
}

impl Source {
    /// The next records; `None` at the end. A detach of the window's stream is reported through `detached`.
    fn next(&mut self, framer: &mut Framer, chunk: &mut [u8], detached: &dyn Fn()) -> Option<Vec<Vec<u8>>> {
        match self {
            Source::Pipe(f) => {
                let n = match f.read(chunk) {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => n,
                };
                Some(framer.push(&chunk[..n]))
            }
            Source::Window(r) => match r.0.blocking_recv()? {
                Inbound::Record(rec) => Some(vec![rec]),
                Inbound::Detached => {
                    detached();
                    Some(Vec::new())
                }
            },
        }
    }
}

fn read_loop(mut source: Source, conn: std::sync::Weak<Connection>, events: mpsc::Sender<Event>) {
    let mut framer = Framer::default();
    let mut chunk = vec![0u8; 1 << 16];
    let queued = Arc::new(Queued::default());
    loop {
        let detached = || {
            if let Some(c) = conn.upgrade() {
                c.detached();
            }
        };
        let Some(records) = source.next(&mut framer, &mut chunk, &detached) else { break };
        for raw in records {
            let Some(c) = conn.upgrade() else { return };
            let Some(mut v) = crate::framing::parse(&raw) else {
                tracing::warn!(bytes = raw.len(), "the browser sent a record that cannot be read");
                if let Some(id) = crate::framing::answer_id(&raw) {
                    c.deliver(id, Err(("the answer cannot be read".into(), 0)));
                }
                continue;
            };
            if let Some(id) = v.get("id").and_then(Value::as_u64) {
                let reply = match v.get_mut("error") {
                    Some(e) => Err((
                        e.get("message").and_then(Value::as_str).unwrap_or("error").to_owned(),
                        e.get("code").and_then(Value::as_i64).unwrap_or(0),
                    )),
                    None => Ok(v.get_mut("result").map(Value::take).unwrap_or(Value::Null)),
                };
                c.deliver(id, reply);
                continue;
            }
            if v["method"] == "Target.detachedFromTarget" {
                // Here and not in the consumer of the events: a call the consumer's tasks wait for must not wait for the queue.
                if let Some(s) = v["params"]["sessionId"].as_str() {
                    c.session_gone(s);
                }
            }
            drop(c);
            let Some(method) = v.get("method").and_then(Value::as_str).map(str::to_owned) else { continue };
            let ev = Event {
                method,
                params: v.get_mut("params").map(Value::take).unwrap_or(Value::Null),
                session: v.get("sessionId").and_then(Value::as_str).map(str::to_owned),
                _share: Arc::new(queued.share(raw.len())),
            };
            // Backpressure: waits while the consumer's queue is full. A consumer that has gone away is fine.
            let _ = events.blocking_send(ev);
        }
    }
    if let Some(c) = conn.upgrade() {
        c.end();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    fn pipe() -> (File, File) {
        let (r, w) = std::io::pipe().unwrap();
        (File::from(std::os::fd::OwnedFd::from(r)), File::from(std::os::fd::OwnedFd::from(w)))
    }

    /// A fake browser on the other ends: answers every call with its method, sends one event per call, and an error
    /// for `Fail.me`.
    fn fake_browser(mut commands: File, mut out: File, slow: bool) {
        std::thread::spawn(move || {
            let mut framer = Framer::default();
            let mut buf = [0u8; 4096];
            loop {
                let n = match commands.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                for raw in framer.push(&buf[..n]) {
                    let v: Value = serde_json::from_slice(&raw).unwrap();
                    let id = v["id"].as_u64().unwrap();
                    let method = v["method"].as_str().unwrap().to_owned();
                    if method == "Hang.forever" {
                        continue;
                    }
                    if method == "Detach.session" {
                        let ev = json!({"method": "Target.detachedFromTarget", "params": v["params"]});
                        out.write_all(&encode(&ev)).unwrap();
                    }
                    let mut ev = json!({"method": "Test.event", "params": {"n": id}});
                    if let Some(s) = v.get("sessionId") {
                        ev["sessionId"] = s.clone();
                    }
                    if out.write_all(&encode(&ev)).is_err() {
                        return;
                    }
                    let reply = if method == "Fail.me" {
                        json!({"id": id, "error": {"code": -32000, "message": "No node found for given backend id"}})
                    } else if method == "Gone.session" {
                        json!({"id": id, "error": {"code": -32001, "message": "Session with given id not found."}})
                    } else {
                        json!({"id": id, "result": {"method": method}})
                    };
                    if slow {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    if out.write_all(&encode(&reply)).is_err() {
                        return;
                    }
                }
            }
        });
    }

    #[tokio::test]
    async fn calls_events_errors_and_end() {
        let (cmd_r, cmd_w) = pipe();
        let (ev_r, ev_w) = pipe();
        fake_browser(cmd_r, ev_w, false);
        let (c, mut events) = Connection::new(cmd_w, ev_r, Duration::from_millis(500));
        let r = c.call("Page.enable", json!({}), Some("S1")).await.unwrap();
        assert_eq!(r["method"], "Page.enable");
        let e = events.recv().await.unwrap();
        assert_eq!((e.method.as_str(), e.session.as_deref()), ("Test.event", Some("S1")));
        assert!(matches!(c.call("Fail.me", json!({}), None).await, Err(WebError::Protocol(m, _)) if m == "Fail.me"));
        assert!(matches!(c.call("Gone.session", json!({}), Some("S9")).await, Err(WebError::TargetGone(s)) if s == "S9"));
        assert!(matches!(c.call("Hang.forever", json!({}), None).await, Err(WebError::ProtocolTimeout(_))));
        // Closing the commands' end ends the fake browser, whose end of the event pipe then closes.
        c.close_pipe();
        tokio::time::timeout(Duration::from_secs(2), c.wait_ended()).await.unwrap();
        assert!(matches!(c.call("Page.enable", json!({}), None).await, Err(WebError::BrowserEnded)));
    }

    /// The browser never answers a call that was open when its session was detached; the caller hears it at once, and
    /// the calls of other sessions go on waiting.
    #[tokio::test]
    async fn open_calls_of_a_detached_session_end_at_once() {
        let (cmd_r, cmd_w) = pipe();
        let (ev_r, ev_w) = pipe();
        fake_browser(cmd_r, ev_w, false);
        let (c, mut events) = Connection::new(cmd_w, ev_r, Duration::from_secs(5));
        let hang = |s: Option<&'static str>, limit| {
            let c = c.clone();
            tokio::spawn(async move { c.call_timeout("Hang.forever", json!({}), s, limit).await })
        };
        let (gone, other, browser) = (hang(Some("S1"), Duration::from_secs(60)), hang(Some("S2"), Duration::from_secs(1)), hang(None, Duration::from_secs(1)));
        c.post_input("Hang.forever", json!({}), Some("S1"));
        let kept = c.post_input("Hang.forever", json!({}), Some("S2"));
        while lock(&c.pending).len() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        c.call("Detach.session", json!({"sessionId": "S1"}), None).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), gone).await.expect("the call ends at once").unwrap();
        assert!(matches!(r, Err(WebError::TargetGone(s)) if s == "S1"));
        assert_eq!(c.unanswered_input().borrow().keys().copied().collect::<Vec<_>>(), [kept], "input to the session is not waited for");
        assert_eq!(events.recv().await.unwrap().method, "Target.detachedFromTarget", "the consumer hears it too");
        for r in [other, browser] {
            assert!(matches!(r.await.unwrap(), Err(WebError::ProtocolTimeout(_))));
        }
        assert!(lock(&c.pending).is_empty());
    }

    #[tokio::test]
    async fn a_slow_consumer_bounds_the_queue() {
        let (cmd_r, cmd_w) = pipe();
        let (ev_r, ev_w) = pipe();
        fake_browser(cmd_r, ev_w, false);
        let (c, mut events) = Connection::new(cmd_w, ev_r, Duration::from_secs(5));
        // Many calls not awaited: each makes one event, nobody reads events yet. (Few enough that the rest fits the
        // pipe's buffer: more would block the fake browser's writes and then this test's own writes.)
        let posts = EVENT_QUEUE + 300;
        for _ in 0..posts {
            c.post("Page.enable", json!({}), None);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The reader waits on the full queue: at most EVENT_QUEUE events are held, and it stays so.
        assert_eq!(events.len(), EVENT_QUEUE);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(events.len(), EVENT_QUEUE);
        let n = 0;
        // Reading on lets everything through; the answers then flow again.
        let reader = tokio::spawn(async move {
            let mut m = 0;
            while tokio::time::timeout(Duration::from_millis(500), events.recv()).await.ok().flatten().is_some() {
                m += 1;
            }
            m
        });
        assert!(c.call("Page.enable", json!({}), None).await.is_ok());
        let rest = reader.await.unwrap();
        assert_eq!(n + rest, posts + 1);
    }
}
