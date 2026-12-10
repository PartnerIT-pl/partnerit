//! The typed API over one shared framed connection.

use crate::attach::{self, AttachOptions, AttachedTerminal, Subscription};
use crate::conn::Connection;
use crate::error::{Error, Result};
use crate::events::{self, EventFilter, EventStream};
use crate::transport::Transport;
use crate::types::{Hello, HistoryPolicy, ReadResult, RunSpec, ServerStatus, Terminal};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Label key under which every terminal made through a client carries the owner.
pub const OWNER_LABEL: &str = "owner";

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub call_timeout: Duration,
    /// An events stream with no event or heartbeat for this long is declared lost. The core sends a heartbeat
    /// every 15 s, so the default is three of them.
    pub events_liveness: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions { call_timeout: Duration::from_secs(30), events_liveness: Duration::from_secs(45) }
    }
}

struct ClientInner {
    transport: Arc<dyn Transport>,
    owner: String,
    opts: ClientOptions,
    conn: Mutex<Arc<Connection>>,
}

/// Cheap to clone; all clones share the connection.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    Ok(serde_json::from_value(v)?)
}

impl Client {
    /// Connects and says `hello {framed:true}`. `owner` is the value of the `owner` label put on every terminal
    /// this client creates; `list_owned` finds the application's terminals by it.
    pub async fn connect(transport: Arc<dyn Transport>, owner: impl Into<String>, opts: ClientOptions) -> Result<Client> {
        let owner = owner.into();
        if owner.is_empty() {
            return Err(Error::InvalidConfig("the owner label must not be empty".into()));
        }
        let conn = Connection::open(transport.as_ref(), opts.call_timeout).await?;
        Ok(Client { inner: Arc::new(ClientInner { transport, owner, opts, conn: Mutex::new(conn) }) })
    }

    pub(crate) fn connection(&self) -> Result<Arc<Connection>> {
        let c = self.inner.conn.lock().unwrap().clone();
        if c.is_closed() {
            return Err(Error::Disconnected);
        }
        Ok(c)
    }

    pub fn owner(&self) -> &str {
        &self.inner.owner
    }

    /// The core's answer to `hello`.
    pub fn hello(&self) -> Hello {
        self.inner.conn.lock().unwrap().hello.clone()
    }

    /// True while the connection is up.
    pub fn is_connected(&self) -> bool {
        !self.inner.conn.lock().unwrap().is_closed()
    }

    /// Resolves when the connection ends (core died, socket closed).
    pub async fn disconnected(&self) {
        let c = self.inner.conn.lock().unwrap().clone();
        c.closed().await
    }

    /// Opens a new connection. Streams of the old one (attaches, events) are already finished with
    /// `connection_lost` / `Lost`; take new ones, and a new events snapshot.
    pub async fn reconnect(&self) -> Result<()> {
        let conn = Connection::open(self.inner.transport.as_ref(), self.inner.opts.call_timeout).await?;
        let old = std::mem::replace(&mut *self.inner.conn.lock().unwrap(), conn);
        old.shutdown();
        Ok(())
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        decode(self.connection()?.call(method, params).await?)
    }

    // ---- server

    pub async fn server_status(&self) -> Result<ServerStatus> {
        self.call("server.status", json!({})).await
    }

    /// Stops the core and its programs. The connection ends right after the reply; both outcomes count as stopped.
    pub async fn server_stop(&self) -> Result<()> {
        match self.connection()?.call("server.stop", json!({})).await {
            Ok(_) | Err(Error::Disconnected) => Ok(()),
            Err(e) => Err(e),
        }
    }

    // ---- terminals

    /// `terminal.run`. The owner label is added (and wins over a caller's `owner` label). The terminal has no
    /// parent, so it neither depends on nor notifies whichever terminal this process may be running in.
    pub async fn run(&self, spec: RunSpec) -> Result<Terminal> {
        let mut labels = spec.labels;
        labels.insert(OWNER_LABEL.to_string(), self.inner.owner.clone());
        let mut p = json!({
            "argv": spec.argv, "env": spec.env, "labels": labels,
            "no_parent": true, "no_notify": true,
        });
        if let Some(c) = spec.cwd {
            p["cwd"] = json!(c);
        }
        if let Some((cols, rows)) = spec.size {
            p["size"] = json!({"cols": cols, "rows": rows});
        }
        if let Some(n) = spec.name {
            p["name"] = json!(n);
        }
        self.call("terminal.run", p).await
    }

    /// One terminal's facts, including the foreground process and the status field.
    pub async fn get(&self, terminal: &str) -> Result<Terminal> {
        self.call("terminal.get", json!({ "terminal": terminal })).await
    }

    /// `terminal.list`: live terminals, or all with `all`, carrying every given label.
    pub async fn list(&self, all: bool, labels: &BTreeMap<String, String>) -> Result<Vec<Terminal>> {
        #[derive(serde::Deserialize)]
        struct L {
            terminals: Vec<Terminal>,
        }
        let l: L = self.call("terminal.list", json!({ "all": all, "labels": labels })).await?;
        Ok(l.terminals)
    }

    /// The terminals this client's owner created.
    pub async fn list_owned(&self, all: bool) -> Result<Vec<Terminal>> {
        let mut labels = BTreeMap::new();
        labels.insert(OWNER_LABEL.to_string(), self.inner.owner.clone());
        self.list(all, &labels).await
    }

    /// Sets labels; an empty value removes the label. The owner label cannot be changed through this client.
    pub async fn label(&self, terminal: &str, labels: &BTreeMap<String, String>) -> Result<Terminal> {
        if labels.contains_key(OWNER_LABEL) {
            return Err(Error::InvalidConfig("the owner label cannot be changed".into()));
        }
        self.call("terminal.label", json!({ "terminal": terminal, "labels": labels })).await
    }

    /// Ends the program (hangup, terminate, kill) and returns the observed result.
    pub async fn kill(&self, terminal: &str) -> Result<Terminal> {
        self.call("terminal.kill", json!({ "terminal": terminal })).await
    }

    /// Removes a finished terminal (`data.kind` is `live` for a running one).
    pub async fn rm(&self, terminal: &str) -> Result<()> {
        self.connection()?.call("terminal.rm", json!({ "terminal": terminal })).await.map(|_| ())
    }

    /// `terminal.read`. `lines` is the history above the screen. With `lines > 0` the core may answer a
    /// full-screen program by scrolling it ("stitching", spike section 5d), so `lines > 0` fails with
    /// `HistoryReadRefused` unless `history` is `HistoryPolicy::Allow`, which the caller may pass only after
    /// checking that the main screen is active.
    pub async fn read(&self, terminal: &str, lines: u32, history: HistoryPolicy) -> Result<ReadResult> {
        if lines > 0 && history != HistoryPolicy::Allow {
            return Err(Error::HistoryReadRefused);
        }
        self.call("terminal.read", json!({ "terminal": terminal, "lines": lines })).await
    }

    // ---- streams

    /// The one attach of `terminal`: returns the shared handle and the first subscription. See [`crate::attach`].
    pub async fn attach(&self, terminal: &str, opts: AttachOptions) -> Result<(AttachedTerminal, Subscription)> {
        attach::attach(self.connection()?, terminal, opts).await
    }

    /// `events.subscribe` with the given filter. The first event is the snapshot.
    pub async fn events(&self, filter: EventFilter) -> Result<EventStream> {
        events::subscribe(self.clone(), filter, self.inner.opts.events_liveness).await
    }
}
