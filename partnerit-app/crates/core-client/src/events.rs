//! `events.subscribe` as a stream of typed events.
//!
//! In framed mode the core delivers events as JSON lines on a channel of the shared connection. The first item is
//! the snapshot. Heartbeats (every 15 s) are consumed here: they only reset the liveness timer. `seq` is tracked so
//! events at or below the snapshot's `seq` are dropped. The caller must act on:
//! * `Event::Missed`: the core says this subscriber fell behind (or this crate's own queue overflowed). Call
//!   [`EventStream::resync`] to take a new snapshot.
//! * `Event::Lost`: the connection dropped or the core went silent for longer than the liveness timeout. The stream
//!   ends. Reconnect (`Client::reconnect`; a core that died must be started again with `Launcher::start`) and subscribe again,
//!   which takes a new snapshot.

use crate::client::Client;
use crate::conn::ChannelMsg;
use crate::error::{Error, Result};
use crate::types::Terminal;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Only terminals carrying all of these labels.
    pub labels: BTreeMap<String, String>,
    /// Only this terminal.
    pub terminal: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LostReason {
    ConnectionClosed,
    /// No event or heartbeat within the liveness timeout.
    LivenessTimeout,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The matching terminals at subscription time; later events have a higher `seq`.
    Snapshot { seq: u64, terminals: Vec<Terminal> },
    /// A fact change: `kind` is the core's `type` (`created`, `finished`, `status`, `foreground`, `size`, `labels`,
    /// `removed`, `lost`, `restarted`, ...), `data` its payload.
    Change { seq: u64, terminal: String, kind: String, data: Value },
    /// Events were missed: take a new snapshot with [`EventStream::resync`].
    Missed,
    /// The stream has ended; see the module documentation.
    Lost(LostReason),
}

pub struct EventStream {
    rx: mpsc::Receiver<Event>,
    overflow: Arc<AtomicBool>,
    client: Client,
    filter: EventFilter,
    ended: bool,
}

pub(crate) const EVENT_QUEUE: usize = 1024;

impl EventStream {
    /// The next event. After `Lost` the stream is finished and this returns `None`.
    pub async fn recv(&mut self) -> Option<Event> {
        if self.ended {
            return None;
        }
        if self.overflow.swap(false, Ordering::Relaxed) {
            // Our own queue overflowed: what is queued is stale, so drop it and ask for a new snapshot.
            while self.rx.try_recv().is_ok() {}
            return Some(Event::Missed);
        }
        let e = self.rx.recv().await;
        if matches!(e, Some(Event::Lost(_)) | None) {
            self.ended = true;
        }
        e
    }

    /// Takes a new snapshot on the current connection; the next `recv` returns it.
    pub async fn resync(&mut self) -> Result<()> {
        let fresh = self.client.events(self.filter.clone()).await?;
        *self = fresh;
        Ok(())
    }
}

pub(crate) async fn subscribe(client: Client, filter: EventFilter, liveness: Duration) -> Result<EventStream> {
    let conn = client.connection()?;
    let mut params = json!({ "labels": filter.labels });
    if let Some(t) = &filter.terminal {
        params["terminal"] = json!(t);
    }
    let (sink, mut rx) = mpsc::unbounded_channel::<ChannelMsg>();
    let res = conn
        .call_stream(
            "events.subscribe",
            params,
            Box::new(move |r: &Value| r.get("channel").and_then(Value::as_u64).map(|c| (c as u32, sink))),
        )
        .await?;
    if res.get("channel").and_then(Value::as_u64).is_none() {
        return Err(Error::Protocol("events.subscribe reply without a channel".into()));
    }
    let seq = res.get("seq").and_then(Value::as_u64).unwrap_or(0);
    let terminals: Vec<Terminal> = serde_json::from_value(res.get("terminals").cloned().unwrap_or(json!([])))?;
    let (tx, out) = mpsc::channel(EVENT_QUEUE);
    let overflow = Arc::new(AtomicBool::new(false));
    let _ = tx.try_send(Event::Snapshot { seq, terminals });

    let ov = overflow.clone();
    tokio::spawn(async move {
        let _keep_conn = conn;
        let mut buf: Vec<u8> = Vec::new();
        let push = |e: Event| {
            if tx.try_send(e).is_err() {
                ov.store(true, Ordering::Relaxed);
            }
        };
        loop {
            match tokio::time::timeout(liveness, rx.recv()).await {
                Err(_) => {
                    let _ = tx.send(Event::Lost(LostReason::LivenessTimeout)).await;
                    return;
                }
                Ok(None) | Ok(Some(ChannelMsg::Lost)) | Ok(Some(ChannelMsg::Close(_))) => {
                    let _ = tx.send(Event::Lost(LostReason::ConnectionClosed)).await;
                    return;
                }
                Ok(Some(ChannelMsg::Data(b))) => {
                    buf.extend_from_slice(&b);
                    while let Some(pos) = buf.iter().position(|c| *c == b'\n') {
                        let line: Vec<u8> = buf.drain(..=pos).collect();
                        let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
                        match v.get("method").and_then(Value::as_str) {
                            // Heartbeats only prove liveness; receiving the frame already reset the timer.
                            Some("heartbeat") => {}
                            Some("event") => {
                                let p = &v["params"];
                                let ev_seq = p.get("seq").and_then(Value::as_u64).unwrap_or(0);
                                if ev_seq <= seq {
                                    continue;
                                }
                                push(Event::Change {
                                    seq: ev_seq,
                                    terminal: p.get("terminal").and_then(Value::as_str).unwrap_or("").to_string(),
                                    kind: p.get("type").and_then(Value::as_str).unwrap_or("").to_string(),
                                    data: p.get("data").cloned().unwrap_or(Value::Null),
                                });
                            }
                            Some("missed") => push(Event::Missed),
                            _ => {}
                        }
                    }
                }
            }
        }
    });
    Ok(EventStream { rx: out, overflow, client, filter, ended: false })
}
