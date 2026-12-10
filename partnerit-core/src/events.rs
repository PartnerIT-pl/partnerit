//! `events.subscribe`: changes of terminals as JSON lines on a stream channel.
//!
//! Every event has a sequence number from one counter; the subscription reply carries the counter's value at the
//! moment of subscribing, so a client can tell events that are already reflected in the reply's terminals. Each line
//! is `{"jsonrpc":"2.0","method":"event","params":{"seq","terminal","type","data"}}`; a `heartbeat` line comes every
//! [`HEARTBEAT`]; `missed` means the subscriber fell behind and events were dropped.

use crate::flow::{Flow, Outbox};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const HEARTBEAT: Duration = Duration::from_secs(15);
/// Event bytes a subscriber may have waiting before it is told it missed events.
const LIMIT: usize = 1024 * 1024;

pub struct EventSink {
    pub channel: u32,
    out: Arc<Outbox>,
    labels: BTreeMap<String, String>,
    terminal: Option<String>,
    flow: Mutex<Flow>,
    /// The sequence number of the last event sent or dropped, for the `missed` line.
    missed_at: Mutex<u64>,
}

fn line(v: Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(&v).expect("an event serialises");
    b.push(b'\n');
    b
}

impl EventSink {
    pub fn new(channel: u32, out: Arc<Outbox>, labels: BTreeMap<String, String>, terminal: Option<String>) -> EventSink {
        EventSink { channel, out, labels, terminal, flow: Mutex::new(Flow::default()), missed_at: Mutex::new(0) }
    }

    fn matches(&self, address: &str, labels: &[&BTreeMap<String, String>]) -> bool {
        if self.terminal.as_deref().is_some_and(|t| t != address) {
            return false;
        }
        labels.iter().any(|l| self.labels.iter().all(|(k, v)| l.get(k) == Some(v)))
    }

    fn push(&self, seq: u64, bytes: &[u8]) {
        let mut f = self.flow.lock().unwrap();
        f.push(&self.out, self.channel, bytes, LIMIT);
        if f.overflowed {
            *self.missed_at.lock().unwrap() = seq;
        }
    }

    /// Credit from the client; a subscriber that overflowed hears `missed` once it has room again.
    pub fn credit(&self, n: u32) {
        let mut f = self.flow.lock().unwrap();
        f.add_credit(&self.out, self.channel, n);
        if f.overflowed && f.is_drained() && f.credit > 0 {
            f.overflowed = false;
            let seq = *self.missed_at.lock().unwrap();
            f.push(&self.out, self.channel, &line(json!({"jsonrpc": "2.0", "method": "missed", "params": {"seq": seq}})), LIMIT);
        }
    }

    /// Ends the subscription from the core's side (CLOSE to the client).
    pub fn close(&self) {
        self.flow.lock().unwrap().close(&self.out, self.channel, b"{\"reason\":\"server_stop\"}");
    }

    /// The client closed the channel.
    pub fn forget(&self) {
        self.flow.lock().unwrap().closed = true;
    }

    fn gone(&self) -> bool {
        self.out.is_closed() || self.flow.lock().unwrap().closed
    }
}

#[derive(Default)]
pub struct EventHub {
    seq: u64,
    subs: Vec<Arc<EventSink>>,
}

impl EventHub {
    /// Registers a subscriber; returns the sequence number its snapshot reflects.
    pub fn subscribe(&mut self, sink: Arc<EventSink>) -> u64 {
        self.subs.retain(|s| !s.gone());
        self.subs.push(sink);
        self.seq
    }

    /// One event of terminal `address`. It reaches a subscriber whose label filter matches any of `labels` (the
    /// labels before and after a change).
    pub fn emit(&mut self, address: &str, kind: &str, labels: &[&BTreeMap<String, String>], data: Value) {
        self.seq += 1;
        self.subs.retain(|s| !s.gone());
        if self.subs.is_empty() {
            return;
        }
        let bytes = line(json!({"jsonrpc": "2.0", "method": "event", "params": {"seq": self.seq, "terminal": address, "type": kind, "data": data}}));
        for s in &self.subs {
            if s.matches(address, labels) {
                s.push(self.seq, &bytes);
            }
        }
    }

    pub fn heartbeat(&mut self) {
        self.subs.retain(|s| !s.gone());
        let bytes = line(json!({"jsonrpc": "2.0", "method": "heartbeat", "params": {"seq": self.seq}}));
        for s in &self.subs {
            s.push(self.seq, &bytes);
        }
    }

    pub fn close_all(&mut self) {
        for s in self.subs.drain(..) {
            s.close();
        }
    }
}
