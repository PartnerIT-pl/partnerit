//! One framed connection shared by calls (channel 0) and streams (attach channels, the events channel).
//!
//! Layout: a reader task takes frames off the socket, answers calls by id, routes stream frames to the sink that
//! registered the channel and returns CREDIT for every byte taken off the socket *at once*, so a slow consumer can
//! never stall the core. A writer task owns the write half; everything that writes goes through an unbounded queue
//! of encoded frames (calls, input, CREDIT), so the reader never waits on a write.

use crate::error::{Error, Result, RpcError};
use crate::frame::{self, Kind};
use crate::transport::{Duplex, Transport};
use crate::types::Hello;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};

/// What a stream channel receives from the reader task.
#[derive(Debug)]
pub(crate) enum ChannelMsg {
    Data(Vec<u8>),
    /// CLOSE frame payload (a JSON reason).
    Close(Vec<u8>),
    /// The connection is gone.
    Lost,
}

pub(crate) type Sink = mpsc::UnboundedSender<ChannelMsg>;
type Setup = Box<dyn FnOnce(&Value) -> Option<(u32, Sink)> + Send>;

struct Pending {
    tx: oneshot::Sender<Result<Value>>,
    setup: Option<Setup>,
}

struct Shared {
    pending: Mutex<HashMap<u64, Pending>>,
    streams: Mutex<HashMap<u32, Sink>>,
    closed: watch::Sender<bool>,
}

impl Shared {
    fn fail_all(&self) {
        // `send_replace`, not `send`: `send` stores nothing when no receiver exists at that moment (job-8vg.37). The
        // connection object holds a receiver today, so this is the same value either way; it must not start to
        // depend on that.
        self.closed.send_replace(true);
        for (_, p) in self.pending.lock().unwrap().drain() {
            let _ = p.tx.send(Err(Error::Disconnected));
        }
        for (_, s) in self.streams.lock().unwrap().drain() {
            let _ = s.send(ChannelMsg::Lost);
        }
    }
}

pub(crate) struct Connection {
    out: mpsc::UnboundedSender<Vec<u8>>,
    next_id: AtomicU64,
    shared: Arc<Shared>,
    pub(crate) hello: Hello,
    call_timeout: Duration,
    closed_rx: watch::Receiver<bool>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Connection {
    /// Connects, sends `hello {framed:true}` as a line and switches to frames on the same buffered reader.
    pub(crate) async fn open(transport: &dyn Transport, call_timeout: Duration) -> Result<Arc<Connection>> {
        let Duplex { read, mut write } = transport.connect().await?;
        let mut reader = BufReader::new(read);
        let req = json!({"jsonrpc":"2.0","id":1,"method":"hello","params":{"framed":true,"generation":1}});
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        write.write_all(&line).await?;
        write.flush().await?;
        let mut reply = String::new();
        let n = tokio::time::timeout(call_timeout, reader.read_line(&mut reply))
            .await
            .map_err(|_| Error::Timeout("hello"))??;
        if n == 0 {
            return Err(Error::Disconnected);
        }
        let v: Value = serde_json::from_str(&reply)?;
        if let Some(e) = v.get("error") {
            return Err(Error::Rpc(serde_json::from_value::<RpcError>(e.clone())?));
        }
        let hello: Hello = serde_json::from_value(v.get("result").cloned().unwrap_or(Value::Null))?;
        if !hello.framed {
            return Err(Error::Protocol("the core did not switch to framed mode".into()));
        }

        let (closed, closed_rx) = watch::channel(false);
        let shared = Arc::new(Shared { pending: Mutex::new(HashMap::new()), streams: Mutex::new(HashMap::new()), closed });
        let (out, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        let wshared = shared.clone();
        let writer = tokio::spawn(async move {
            while let Some(buf) = out_rx.recv().await {
                if write.write_all(&buf).await.is_err() || write.flush().await.is_err() {
                    wshared.fail_all();
                    return;
                }
            }
        });
        let rshared = shared.clone();
        let rout = out.clone();
        let reader_task = tokio::spawn(async move {
            // A clean end of stream and a read error both end the connection.
            while let Ok(Some(f)) = frame::read_frame(&mut reader).await {
                dispatch(&rshared, &rout, f);
            }
            rshared.fail_all();
        });

        Ok(Arc::new(Connection {
            out,
            next_id: AtomicU64::new(2),
            shared,
            hello,
            call_timeout,
            closed_rx,
            tasks: vec![writer.abort_handle(), reader_task.abort_handle()],
        }))
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.closed_rx.borrow()
    }

    /// Resolves when the connection has ended.
    pub(crate) async fn closed(&self) {
        let mut rx = self.closed_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub(crate) fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
        self.shared.fail_all();
    }

    pub(crate) fn send_frame(&self, channel: u32, kind: Kind, payload: &[u8]) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Disconnected);
        }
        self.out.send(frame::encode(channel, kind, payload)).map_err(|_| Error::Disconnected)
    }

    pub(crate) fn unregister(&self, channel: u32) {
        self.shared.streams.lock().unwrap().remove(&channel);
    }

    pub(crate) async fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_inner(method, params, None).await
    }

    /// A call whose successful result opens a stream channel. `setup` runs on the reader task when the result
    /// arrives, before the next frame is looked at, so the first frames of the stream cannot be missed.
    pub(crate) async fn call_stream(&self, method: &str, params: Value, setup: Setup) -> Result<Value> {
        self.call_inner(method, params, Some(setup)).await
    }

    async fn call_inner(&self, method: &str, params: Value, setup: Option<Setup>) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.shared.pending.lock().unwrap().insert(id, Pending { tx, setup });
        if self.is_closed() {
            self.shared.pending.lock().unwrap().remove(&id);
            return Err(Error::Disconnected);
        }
        let msg = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        if self.out.send(frame::encode(0, Kind::Data, &msg)).is_err() {
            self.shared.pending.lock().unwrap().remove(&id);
            return Err(Error::Disconnected);
        }
        match tokio::time::timeout(self.call_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(Error::Disconnected),
            Err(_) => {
                self.shared.pending.lock().unwrap().remove(&id);
                Err(Error::Timeout("rpc call"))
            }
        }
    }
}

fn dispatch(shared: &Shared, out: &mpsc::UnboundedSender<Vec<u8>>, f: frame::Frame) {
    if f.channel == 0 {
        if f.kind != Kind::Data {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&f.payload) else { return };
        let Some(id) = v.get("id").and_then(Value::as_u64) else { return };
        let Some(p) = shared.pending.lock().unwrap().remove(&id) else { return };
        let res = if let Some(e) = v.get("error") {
            match serde_json::from_value::<RpcError>(e.clone()) {
                Ok(e) => Err(Error::Rpc(e)),
                Err(e) => Err(Error::Json(e)),
            }
        } else {
            let r = v.get("result").cloned().unwrap_or(Value::Null);
            if let Some(setup) = p.setup {
                if let Some((ch, sink)) = setup(&r) {
                    shared.streams.lock().unwrap().insert(ch, sink);
                }
            }
            Ok(r)
        };
        let _ = p.tx.send(res);
        return;
    }
    let sink = shared.streams.lock().unwrap().get(&f.channel).cloned();
    match f.kind {
        Kind::Data => {
            // CREDIT for every byte taken off the socket, whether or not anyone still listens.
            if !f.payload.is_empty() {
                let _ = out.send(frame::encode(f.channel, Kind::Credit, &(f.payload.len() as u32).to_le_bytes()));
            }
            if let Some(s) = sink {
                let _ = s.send(ChannelMsg::Data(f.payload));
            }
        }
        Kind::Close => {
            shared.streams.lock().unwrap().remove(&f.channel);
            if let Some(s) = sink {
                let _ = s.send(ChannelMsg::Close(f.payload));
            }
        }
        // CREDIT from the core, RESIZE notifications, FACTS, AUTOMATIC_INPUT and unknown kinds: not used here.
        _ => {}
    }
}
