//! The window's end of a link: it sends commands, subscribes to events, opens terminals, relays and desktop views, and
//! answers the core's questions. Any program may use it, not only the Tauri window (the headless test client does).

use crate::conn::{lock, ByteShared, CallResult, Conn, Options, Pending, Route, Side, ViewIn};
use crate::frame;
use crate::msg::{AnswerOut, CallError, Lost, Question, QuestionEvent};
use crate::sched::Outgoing;
use crate::stream::{ByteStream, EventReceiver, WindowView};
use partnerit_credentials::Secret;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

/// The receiver of the core's questions and withdrawals; it ends when the link ends.
pub type Questions = mpsc::UnboundedReceiver<QuestionEvent>;

/// The window's end of one link.
#[derive(Clone)]
pub struct WindowEnd {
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

#[derive(Deserialize)]
struct Opened {
    channel: u32,
    result: Box<RawValue>,
}

impl std::fmt::Debug for WindowEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowEnd").field("closed", &self.is_closed()).finish()
    }
}

impl WindowEnd {
    /// The window's end over a stream whose handshake is done; [`crate::connect`] opens one.
    pub(crate) fn from_parts<R, W>(read: R, write: W, opts: Options, compression: bool) -> (WindowEnd, Questions)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::unbounded_channel();
        let conn = Conn::start(Side::Window, read, write, opts, compression, Default::default());
        *lock(&conn.questions) = Some(tx);
        if conn.is_closed() {
            lock(&conn.questions).take();
        }
        (WindowEnd { inner: Arc::new(EndInner { conn }) }, rx)
    }

    fn conn(&self) -> &Arc<Conn> {
        &self.inner.conn
    }

    async fn request(&self, method: &str, params: &RawValue, route: Option<Route>) -> CallResult {
        #[derive(Serialize)]
        struct Req<'a> {
            jsonrpc: &'static str,
            id: u64,
            method: &'a str,
            params: &'a RawValue,
        }
        let conn = self.conn();
        let id = conn.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&conn.pending).insert(id, Pending { tx, route });
        let msg = serde_json::to_vec(&Req { jsonrpc: "2.0", id, method, params }).expect("a request serialises");
        if conn.is_closed() || !conn.send_control(&msg) {
            lock(&conn.pending).remove(&id);
            return Err(CallError::Lost);
        }
        rx.await.unwrap_or(Err(CallError::Lost))
    }

    /// One command of the services (`ui.call {command, args}`): its result, or its `ApiError` as
    /// [`CallError::Api`].
    pub async fn call(&self, command: &str, args: &RawValue) -> Result<Box<RawValue>, CallError> {
        #[derive(Serialize)]
        struct P<'a> {
            command: &'a str,
            args: &'a RawValue,
        }
        let params = serde_json::value::to_raw_value(&P { command, args }).expect("serialises");
        self.request("ui.call", &params, None).await
    }

    /// Subscribes to the core's events (`ui.subscribe`).
    pub async fn subscribe(&self) -> Result<EventReceiver, CallError> {
        self.subscribe_since(None).await
    }

    /// Subscribes to the core's events (`ui.subscribe {since}`). `since`: the number of the last event the window saw of
    /// the same window session on an earlier link; the channel then starts with a `missed` line when the session emitted
    /// events the window did not get.
    pub async fn subscribe_since(&self, since: Option<u64>) -> Result<EventReceiver, CallError> {
        let (shared, rx) = EventReceiver::route();
        let params = serde_json::value::to_raw_value(&match since {
            Some(s) => serde_json::json!({ "since": s }),
            None => serde_json::json!({}),
        })
        .expect("serialises");
        let raw = self.request("ui.subscribe", &params, Some(Route::EventsIn(shared))).await?;
        #[derive(Deserialize)]
        struct R {
            channel: u32,
            seq: u64,
        }
        let r: R = serde_json::from_str(raw.get()).map_err(|_| bad_reply())?;
        Ok(EventReceiver::new(self.conn().clone(), rx, r.channel, r.seq))
    }

    /// `terminal`: the bytes the window sends may be compressed (typed and pasted input); a relay's are not.
    async fn open_bytes(&self, method: &str, params: &RawValue, terminal: bool) -> Result<(Box<RawValue>, ByteStream), CallError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let flow = if terminal { crate::flow::Flow::compressed() } else { crate::flow::Flow::default() };
        let shared = Arc::new(ByteShared { flow: std::sync::Mutex::new(flow), room: Default::default(), tx });
        let raw = self.request(method, params, Some(Route::Bytes(shared.clone()))).await?;
        let o: Opened = serde_json::from_str(raw.get()).map_err(|_| bad_reply())?;
        Ok((o.result, ByteStream::new(self.conn().clone(), o.channel, shared, rx)))
    }

    /// Attaches a terminal (`terminal.attach`): the core's result, then a byte stream whose first DATA is the paint.
    pub async fn attach(&self, params: &RawValue) -> Result<(Box<RawValue>, ByteStream), CallError> {
        self.open_bytes("terminal.attach", params, true).await
    }

    /// Opens a relayed connection (`relay.open`).
    pub async fn relay(&self, params: &RawValue) -> Result<(Box<RawValue>, ByteStream), CallError> {
        self.open_bytes("relay.open", params, false).await
    }

    /// Opens a transfer of a file of this computer to the core (`files.put {session, name, size}`): the core's result,
    /// then a byte stream to send the file's bytes on (`files::send_file`). The core ends the stream with CLOSE and its
    /// verdict (`PROTOCOL.md` 5.8).
    pub async fn files_put(&self, params: &RawValue) -> Result<(Box<RawValue>, ByteStream), CallError> {
        self.open_bytes("files.put", params, false).await
    }

    /// Opens a transfer of a file of the core to this computer (`files.get {session, id}`): the core's result (the
    /// file's name and size), then the byte stream its bytes come on (`files::receive_file`).
    pub async fn files_get(&self, params: &RawValue) -> Result<(Box<RawValue>, ByteStream), CallError> {
        self.open_bytes("files.get", params, false).await
    }

    /// Opens a desktop view (`view.open`).
    pub async fn view(&self, params: &RawValue) -> Result<(Box<RawValue>, WindowView), CallError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(ViewIn { tx, partial: Default::default() });
        let raw = self.request("view.open", params, Some(Route::ViewIn(shared))).await?;
        let o: Opened = serde_json::from_str(raw.get()).map_err(|_| bad_reply())?;
        Ok((o.result, WindowView { conn: self.conn().clone(), rx, channel: o.channel, done: false }))
    }

    /// Answers a question. `value` (a password, a code) is written into the frame in place and the frame is zeroed
    /// once it has been written; it is never logged.
    pub fn answer(&self, id: &str, choice: &str, value: Option<&Secret>) -> Result<(), Lost> {
        #[derive(Serialize)]
        struct Note<'a> {
            jsonrpc: &'static str,
            method: &'static str,
            params: AnswerOut<'a>,
        }
        let conn = self.conn();
        if conn.is_closed() {
            return Err(Lost);
        }
        // Room for the worst case (every character escaped as `\u00XX`), so the buffer never grows: a grown buffer
        // would leave a copy of the value in the freed allocation.
        let room = 128 + 6 * (id.len() + choice.len() + value.map(|v| v.expose().len()).unwrap_or(0));
        let mut buf = frame::header_in_place(0, frame::DATA, room);
        let before = buf.capacity();
        serde_json::to_writer(&mut buf, &Note { jsonrpc: "2.0", method: "answer", params: AnswerOut { id, choice, value } }).expect("serialises");
        debug_assert_eq!(before, buf.capacity());
        frame::finish_in_place(&mut buf);
        if conn.out.control(Outgoing::sensitive(buf)) {
            Ok(())
        } else {
            Err(Lost)
        }
    }

    pub fn is_closed(&self) -> bool {
        self.conn().is_closed()
    }

    /// Resolves when the link has ended.
    pub async fn closed(&self) {
        self.conn().closed().await
    }

    /// Why the core ended the link, when it said so (`closing`) before closing it; `None` for a link that broke or
    /// that the window closed.
    pub fn closing(&self) -> Option<crate::msg::Closing> {
        lock(&self.conn().closing).clone()
    }

    /// Writes what is queued and ends the link.
    pub fn close(&self) {
        self.conn().close();
    }
}

fn bad_reply() -> CallError {
    CallError::Refused { kind: "parse_error".into(), message: "the core's reply has an unexpected shape".into() }
}

#[derive(Deserialize)]
struct MessageIn<'a> {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    method: Option<String>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
    #[serde(default)]
    error: Option<ErrorIn>,
}

#[derive(Deserialize)]
struct ErrorIn {
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: Option<ErrorData>,
}

#[derive(Deserialize)]
struct ErrorData {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    data: Value,
}

/// One JSON-RPC message from the core on channel 0.
pub(crate) fn on_message(conn: &Arc<Conn>, payload: &[u8]) {
    let Ok(m) = serde_json::from_slice::<MessageIn>(payload) else {
        conn.log(&format!("malformed message of {} bytes on channel 0", payload.len()));
        return;
    };
    if let Some(method) = m.method {
        conn.log_verbose(&method, None);
        let Some(params) = m.params else { return };
        let event = match method.as_str() {
            "question" => match serde_json::from_str::<Question>(params.get()) {
                Ok(q) => QuestionEvent::Asked(q),
                Err(_) => return conn.log("malformed question ignored"),
            },
            // Stored on the link before its end is seen, so whoever waits for the end reads the reason with it.
            "closing" => {
                match serde_json::from_str::<crate::msg::Closing>(params.get()) {
                    Ok(c) => *lock(&conn.closing) = Some(c),
                    Err(_) => conn.log("malformed closing notification ignored"),
                }
                return;
            }
            "withdrawn" => {
                #[derive(Deserialize)]
                struct W {
                    id: String,
                }
                match serde_json::from_str::<W>(params.get()) {
                    Ok(w) => QuestionEvent::Withdrawn { id: w.id },
                    Err(_) => return conn.log("malformed withdrawal ignored"),
                }
            }
            _ => return conn.log(&format!("unknown notification {method} ignored")),
        };
        if let Some(tx) = lock(&conn.questions).as_ref() {
            let _ = tx.send(event);
        }
        return;
    }
    let Some(id) = m.id else { return };
    let Some(p) = lock(&conn.pending).remove(&id) else { return };
    let res = match (m.result, m.error) {
        (_, Some(e)) => Err(match e.data {
            Some(d) if d.kind == "api" => CallError::Api { code: d.code.unwrap_or_default(), data: d.data },
            Some(d) => CallError::Refused { kind: d.kind, message: e.message },
            None => CallError::Refused { kind: "error".into(), message: e.message },
        }),
        (Some(r), None) => {
            if let Some(route) = p.route {
                #[derive(Deserialize)]
                struct Ch {
                    channel: u32,
                }
                if let Ok(c) = serde_json::from_str::<Ch>(r.get()) {
                    lock(&conn.routes).insert(c.channel, route);
                }
            }
            Ok(r.to_owned())
        }
        (None, None) => Ok(RawValue::from_string("null".into()).expect("valid")),
    };
    let _ = p.tx.send(res);
}
