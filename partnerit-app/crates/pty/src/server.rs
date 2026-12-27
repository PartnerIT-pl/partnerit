//! The core: its terminals, its connections and the methods of the protocol (`PROTOCOL.md`).

use crate::events::{EventHub, EventSink, HEARTBEAT};
use crate::flow::Outbox;
use crate::frame::{self, Frame};
use crate::rpc::{self, RpcError};
use crate::screen;
use crate::terminal::{AttachSink, Spec, Term, ENDED_BY_KILL, ENDED_BY_STOP};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{watch, OnceCell};

pub use crate::terminal::Stream;

/// The version of PartnerIT: the release version stamped through `PARTNERIT_VERSION` (see `partnerit_link::VERSION`, the
/// same rule), else this crate's version.
pub const VERSION: &str = match option_env!("PARTNERIT_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};
pub const NAME: &str = "partnerit-core";

const METHODS: &[&str] = &[
    "hello",
    "server.status",
    "server.stop",
    "terminal.run",
    "terminal.list",
    "terminal.get",
    "terminal.label",
    "terminal.kill",
    "terminal.rm",
    "terminal.read",
    "terminal.attach",
    "events.subscribe",
];
const FEATURES: &[&str] = &["framed", "attach", "events", "automatic_input"];
/// Longest hello line accepted.
const HELLO_MAX: u64 = 64 * 1024;

pub struct Core {
    pub id: String,
    started: Instant,
    terms: Mutex<BTreeMap<u64, Arc<Term>>>,
    next_term: AtomicU64,
    next_key: AtomicU64,
    events: Arc<Mutex<EventHub>>,
    stopping: AtomicBool,
    shutdown: OnceCell<()>,
    exit: watch::Sender<Option<&'static str>>,
    conns: Mutex<Vec<Weak<Outbox>>>,
    /// The environment and directory programs start with, unless `terminal.run` says otherwise.
    env: Vec<(OsString, OsString)>,
    cwd: PathBuf,
    /// Where the record of the programs' sessions is kept ([`Core::record_sessions`]).
    #[cfg(target_os = "linux")]
    record: Mutex<Option<PathBuf>>,
}

/// A random identifier for this run of the core.
fn run_id() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut b);
    }
    if b == [0u8; 16] {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        b.copy_from_slice(&(t ^ u128::from(std::process::id())).to_le_bytes());
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A terminal's name: 1-32 of `a-z 0-9 - _ .`, starting with a letter or digit, and not shaped like an address.
fn valid_name(n: &str) -> bool {
    let first_ok = n.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let chars_ok = n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'));
    let address_like = n.len() > 1 && n.starts_with('t') && n[1..].chars().all(|c| c.is_ascii_digit());
    (1..=32).contains(&n.len()) && first_ok && chars_ok && !address_like
}

fn param<'a>(p: &'a Value, key: &str) -> Option<&'a Value> {
    p.get(key).filter(|v| !v.is_null())
}

fn string_map(p: &Value, key: &str) -> Result<BTreeMap<String, String>, RpcError> {
    match param(p, key) {
        None => Ok(BTreeMap::new()),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())).ok_or_else(|| RpcError::invalid_params(format!("{key}.{k} must be a string"))))
            .collect(),
        Some(_) => Err(RpcError::invalid_params(format!("{key} must be an object of strings"))),
    }
}

fn u16_param(p: &Value, key: &str, default: u16) -> Result<u16, RpcError> {
    match param(p, key) {
        None => Ok(default),
        Some(v) => v.as_u64().map(|n| n.min(u64::from(u16::MAX)) as u16).ok_or_else(|| RpcError::invalid_params(format!("{key} must be a number"))),
    }
}

fn terminal_param(p: &Value) -> Result<&str, RpcError> {
    param(p, "terminal").and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("terminal (an address or a name) is required"))
}

/// One client connection's channels.
enum Chan {
    Attach(Arc<Term>, Arc<AttachSink>),
    Events(Arc<EventSink>),
}

struct Conn {
    out: Arc<Outbox>,
    chans: Mutex<HashMap<u32, Chan>>,
    next_channel: AtomicU32,
}

impl Conn {
    fn reply(&self, id: &Value, r: Result<Value, RpcError>) {
        let body = match r {
            Ok(v) => rpc::ok(id, v),
            Err(e) => rpc::err(id, &e),
        };
        self.out.send(frame::encode(0, frame::DATA, &body));
    }

    fn drop_channels(&self) {
        let chans: Vec<Chan> = self.chans.lock().unwrap().drain().map(|(_, c)| c).collect();
        for c in chans {
            match c {
                Chan::Attach(t, s) => t.detach(&s),
                Chan::Events(s) => s.forget(),
            }
        }
    }
}

impl Core {
    pub fn new() -> Arc<Core> {
        let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        Core::with_environment(env, std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")))
    }

    /// A core whose programs start with `env` and in `cwd` unless `terminal.run` says otherwise: the program that holds
    /// the pseudo-terminals in its own process gives them an allow-listed environment, not its own. Needs a runtime.
    pub fn with_environment(mut env: Vec<(OsString, OsString)>, cwd: PathBuf) -> Arc<Core> {
        // Variables of the core's own are not passed on.
        env.retain(|(k, _)| !k.to_string_lossy().starts_with("PARTNERIT_"));
        let core = Arc::new(Core {
            id: run_id(),
            started: Instant::now(),
            terms: Mutex::new(BTreeMap::new()),
            next_term: AtomicU64::new(1),
            next_key: AtomicU64::new(1),
            events: Arc::new(Mutex::new(EventHub::default())),
            stopping: AtomicBool::new(false),
            shutdown: OnceCell::new(),
            exit: watch::Sender::new(None),
            conns: Mutex::new(Vec::new()),
            env,
            cwd,
            #[cfg(target_os = "linux")]
            record: Mutex::new(None),
        });
        let weak = Arc::downgrade(&core);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(HEARTBEAT).await;
                let Some(core) = weak.upgrade() else { return };
                core.events.lock().unwrap().heartbeat();
            }
        });
        core
    }

    /// Keeps the record of the programs' sessions at `path` (`crate::sessions`): written now, whenever a program starts
    /// and every [`crate::sessions::RECORD_PERIOD`], and removed once [`Core::shutdown`] has ended every program. The
    /// next core on the same directory sweeps what the record proves to be left ([`crate::sessions::sweep_recorded`]).
    /// Linux only; elsewhere nothing is recorded. Needs a runtime.
    pub fn record_sessions(self: &Arc<Self>, path: PathBuf) {
        #[cfg(target_os = "linux")]
        {
            *self.record.lock().unwrap() = Some(path);
            self.write_record();
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(crate::sessions::RECORD_PERIOD).await;
                    let Some(core) = weak.upgrade() else { return };
                    if core.shutdown.initialized() {
                        return;
                    }
                    core.write_record();
                }
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = path;
    }

    /// Rewrites the session record, if the core keeps one.
    fn write_record(&self) {
        #[cfg(target_os = "linux")]
        {
            // Held while writing, so shutdown's removal cannot come between the check and the write.
            let record = self.record.lock().unwrap();
            let Some(path) = record.as_ref() else { return };
            let terms: Vec<Arc<Term>> = self.terms.lock().unwrap().values().cloned().collect();
            let lines: Vec<String> = terms.iter().filter_map(|t| t.session_line()).collect();
            if let Err(e) = crate::sessions::write(path, &lines) {
                crate::log(&format!("the session record {} could not be written: {e}", path.display()));
            }
        }
    }

    /// Resolves with the reason once something asked the core to exit (`server.stop`).
    pub async fn exit_requested(&self) -> &'static str {
        let mut rx = self.exit.subscribe();
        loop {
            if let Some(r) = *rx.borrow_and_update() {
                return r;
            }
            if rx.changed().await.is_err() {
                return "unknown";
            }
        }
    }

    fn find(&self, key: &str) -> Option<Arc<Term>> {
        let terms = self.terms.lock().unwrap();
        if let Some(n) = key.strip_prefix('t').and_then(|n| n.parse::<u64>().ok()) {
            if key == format!("t{n}") {
                return terms.get(&n).cloned();
            }
        }
        let named: Vec<&Arc<Term>> = terms.values().filter(|t| t.name().as_deref() == Some(key)).collect();
        named.iter().find(|t| t.is_live()).or(named.last()).map(|t| (*t).clone())
    }

    fn term(&self, p: &Value) -> Result<Arc<Term>, RpcError> {
        let key = terminal_param(p)?;
        self.find(key).ok_or_else(|| RpcError::not_found(key))
    }

    /// Ends every live program (reason `server_stop`) and closes the event subscriptions. Runs once; later callers
    /// wait for the first one to finish.
    pub async fn shutdown(&self) {
        self.shutdown
            .get_or_init(|| async {
                self.stopping.store(true, Ordering::SeqCst);
                let live: Vec<Arc<Term>> = self.terms.lock().unwrap().values().filter(|t| t.is_live()).cloned().collect();
                let mut set = tokio::task::JoinSet::new();
                for t in live {
                    set.spawn(async move { t.kill(ENDED_BY_STOP).await });
                }
                while set.join_next().await.is_some() {}
                // A program's background jobs may sit in other process groups of its session and outlive the
                // hangup that ended its leader; nothing the core started may outlive the core. A session is swept
                // only while it is provably still the program's (`Term::sweep_session`), also for programs that
                // ended long ago.
                let all: Vec<Arc<Term>> = self.terms.lock().unwrap().values().cloned().collect();
                for t in all {
                    t.sweep_session();
                }
                // Nothing recorded is left to sweep at the next start.
                #[cfg(target_os = "linux")]
                if let Some(path) = self.record.lock().unwrap().take() {
                    let _ = std::fs::remove_file(path);
                }
                self.events.lock().unwrap().close_all();
            })
            .await;
    }

    /// Waits (at most `limit`) until every connection has written what is queued for it.
    pub async fn flush(&self, limit: Duration) {
        let end = Instant::now() + limit;
        loop {
            let busy = self.conns.lock().unwrap().iter().filter_map(Weak::upgrade).any(|o| o.queued() > 0);
            if !busy || Instant::now() >= end {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Serves one client over any pair of byte streams: the hello, then frames until either side ends.
    pub async fn serve_connection<R, W>(self: Arc<Self>, r: R, mut w: W)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mut reader = BufReader::new(r);
        // The hello: one JSON-RPC line; the reply is one line too, and frames follow on both sides.
        let mut line = Vec::new();
        match (&mut reader).take(HELLO_MAX).read_until(b'\n', &mut line).await {
            Ok(n) if n > 0 => {}
            _ => return,
        }
        let req: Value = serde_json::from_slice(&line).unwrap_or(Value::Null);
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let framed = req["params"]["framed"].as_bool() == Some(true);
        let reply = if req["method"] != "hello" {
            rpc::err(&id, &RpcError::invalid_params("the first message must be hello"))
        } else if !framed {
            rpc::err(&id, &RpcError::invalid_params("only the framed mode is offered: send hello with {\"framed\":true}"))
        } else {
            rpc::ok(&id, self.hello())
        };
        let mut reply = reply;
        reply.push(b'\n');
        if w.write_all(&reply).await.is_err() || !framed || req["method"] != "hello" {
            return;
        }
        crate::debug("a client connected");

        let (out, mut rx) = Outbox::new();
        let out = Arc::new(out);
        self.conns.lock().unwrap().push(Arc::downgrade(&out));
        let conn = Arc::new(Conn { out: out.clone(), chans: Mutex::new(HashMap::new()), next_channel: AtomicU32::new(1) });
        let wout = out.clone();
        let writer = tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                let ok = w.write_all(&f).await.is_ok();
                wout.written();
                if !ok {
                    return;
                }
            }
        });
        loop {
            tokio::select! {
                f = frame::read_frame(&mut reader) => match f {
                    Ok(Some(f)) => self.frame(&conn, f),
                    _ => break,
                },
                // A write error: the client is gone.
                _ = async { while !writer.is_finished() { tokio::time::sleep(Duration::from_millis(200)).await } } => break,
            }
        }
        conn.drop_channels();
        writer.abort();
        self.conns.lock().unwrap().retain(|w| w.strong_count() > 0 && !Weak::ptr_eq(w, &Arc::downgrade(&out)));
        crate::debug("a client disconnected");
    }

    fn hello(&self) -> Value {
        json!({
            "generation": 1,
            "version": VERSION,
            "core": {"id": self.id, "name": NAME},
            "framed": true,
            "methods": METHODS,
            "features": FEATURES,
        })
    }

    fn frame(self: &Arc<Self>, conn: &Arc<Conn>, f: Frame) {
        if f.channel == 0 {
            if f.kind == frame::DATA {
                let core = self.clone();
                let conn = conn.clone();
                tokio::spawn(async move { core.call(&conn, &f.payload).await });
            }
            return;
        }
        let chans = conn.chans.lock().unwrap();
        let Some(chan) = chans.get(&f.channel) else { return };
        match chan {
            Chan::Attach(t, s) => {
                let (t, s) = (t.clone(), s.clone());
                drop(chans);
                match f.kind {
                    frame::DATA => t.input(&s, f.payload, true),
                    frame::AUTOMATIC_INPUT => t.input(&s, f.payload, false),
                    frame::CREDIT if f.payload.len() == 4 => {
                        t.credit(&s, u32::from_le_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]))
                    }
                    frame::RESIZE if f.payload.len() == 4 => {
                        let cols = u16::from_le_bytes([f.payload[0], f.payload[1]]);
                        let rows = u16::from_le_bytes([f.payload[2], f.payload[3]]);
                        t.resize(&s, cols, rows);
                    }
                    frame::FOCUS if f.payload.len() == 1 => t.focus(&s, f.payload[0] != 0),
                    frame::CLOSE => {
                        conn.chans.lock().unwrap().remove(&f.channel);
                        t.detach(&s);
                    }
                    _ => {}
                }
            }
            Chan::Events(s) => {
                let s = s.clone();
                drop(chans);
                match f.kind {
                    frame::CREDIT if f.payload.len() == 4 => s.credit(u32::from_le_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]])),
                    frame::CLOSE => {
                        conn.chans.lock().unwrap().remove(&f.channel);
                        s.forget();
                    }
                    _ => {}
                }
            }
        }
    }

    async fn call(self: Arc<Self>, conn: &Arc<Conn>, payload: &[u8]) {
        let Ok(req) = serde_json::from_slice::<Value>(payload) else {
            conn.reply(&Value::Null, Err(RpcError { code: -32700, message: "the call is not JSON".into(), kind: "parse_error", hint: None }));
            return;
        };
        let Some(id) = req.get("id").cloned() else { return };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let p = req.get("params").cloned().unwrap_or(json!({}));
        let r = match method {
            "hello" => Ok(self.hello()),
            "server.status" => Ok(self.status()),
            "server.stop" => {
                self.shutdown().await;
                conn.reply(&id, Ok(json!({"stopped": true})));
                self.exit.send_replace(Some("server.stop"));
                return;
            }
            "terminal.run" => self.run(&p),
            "terminal.list" => self.list(&p),
            "terminal.get" => self.term(&p).map(|t| t.record(true)),
            "terminal.label" => self.term(&p).and_then(|t| Ok(t.set_labels(&string_map(&p, "labels")?))),
            "terminal.kill" => match self.term(&p) {
                Ok(t) => Ok(t.kill(ENDED_BY_KILL).await),
                Err(e) => Err(e),
            },
            "terminal.rm" => self.rm(&p),
            "terminal.read" => {
                let lines = u32::try_from(param(&p, "lines").and_then(Value::as_u64).unwrap_or(0)).unwrap_or(u32::MAX);
                self.term(&p).map(|t| t.read(lines))
            }
            "terminal.attach" => match self.attach(conn, &id, &p) {
                // The reply went out with the paint.
                Ok(()) => return,
                Err(e) => Err(e),
            },
            "events.subscribe" => self.subscribe(conn, &p),
            other => Err(RpcError::unknown_method(other)),
        };
        conn.reply(&id, r);
    }

    fn status(&self) -> Value {
        let terms = self.terms.lock().unwrap();
        let live = terms.values().filter(|t| t.is_live()).count();
        json!({
            "core": {"id": self.id, "name": NAME},
            "version": VERSION,
            "pid": std::process::id(),
            "uptime_ms": self.started.elapsed().as_millis() as u64,
            "holders": [],
            "live": live,
            "finished": terms.len() - live,
            "keeps_running_after_logout": null,
            "logout_linger_user": null,
        })
    }

    fn run(&self, p: &Value) -> Result<Value, RpcError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(RpcError::stopping());
        }
        let env = string_map(p, "env")?;
        let mut argv: Vec<String> = match param(p, "argv") {
            None => Vec::new(),
            Some(Value::Array(a)) => {
                a.iter().map(|v| v.as_str().map(str::to_string).ok_or_else(|| RpcError::invalid_params("argv must be strings"))).collect::<Result<_, _>>()?
            }
            Some(_) => return Err(RpcError::invalid_params("argv must be an array of strings")),
        };
        let cwd = match param(p, "cwd") {
            None => self.cwd.clone(),
            Some(Value::String(s)) => PathBuf::from(s),
            Some(_) => return Err(RpcError::invalid_params("cwd must be a string")),
        };
        let (cols, rows) = match param(p, "size") {
            None => (screen::DEFAULT_COLS, screen::DEFAULT_ROWS),
            Some(s) => (u16_param(s, "cols", screen::DEFAULT_COLS)?, u16_param(s, "rows", screen::DEFAULT_ROWS)?),
        };
        let labels = string_map(p, "labels")?;
        let name = match param(p, "name") {
            None => None,
            Some(Value::String(n)) if valid_name(n) => Some(n.clone()),
            Some(n) => {
                return Err(RpcError::invalid_params(format!(
                    "bad name {n}: use 1-32 of a-z 0-9 - _ . starting with a letter or digit, not shaped like an address (t7)"
                )))
            }
        };
        let mut full_env = self.env.clone();
        for (k, v) in &env {
            full_env.retain(|(ek, _)| ek.as_os_str() != k.as_str());
            full_env.push((k.into(), v.into()));
        }
        if !full_env.iter().any(|(k, _)| k == "TERM") {
            full_env.push(("TERM".into(), "xterm-256color".into()));
        }
        if argv.is_empty() {
            // No program means a shell (`pty::default_shell`): on Unix, as the previous core, the given SHELL, else the
            // core's, else /bin/sh; on Windows PowerShell, found on the program's PATH.
            #[cfg(unix)]
            let from: Vec<(OsString, OsString)> = env.iter().map(|(k, v)| (k.into(), v.into())).collect();
            #[cfg(windows)]
            let from = full_env.clone();
            argv.push(crate::pty::default_shell(&from));
        }
        let program = argv[0].clone();
        let spec = Spec { address: String::new(), argv, cwd, env: full_env, size: (cols, rows), labels, name };
        self.add(spec, |spec| Term::start(spec, self.events.clone()).map_err(|e| RpcError::spawn_failed(format!("cannot start {program:?}: {e}"))))
    }

    /// A terminal whose far end is a byte stream of this process instead of a program ([`Stream`]). Only for the program
    /// the library runs in: the protocol has no call for it. `labels` are the client's (the `owner` label included).
    /// `shown` is what the record has as the command line. The result is the terminal's address.
    pub fn run_stream(&self, shown: Vec<String>, labels: BTreeMap<String, String>, size: (u16, u16), stream: Stream) -> Result<String, String> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err("the core is stopping".into());
        }
        let spec = Spec { address: String::new(), argv: shown, cwd: PathBuf::new(), env: Vec::new(), size, labels, name: None };
        let record = self.add(spec, |spec| Ok(Term::start_stream(spec, stream, self.events.clone()))).map_err(|e| e.message)?;
        Ok(record["address"].as_str().unwrap_or_default().to_string())
    }

    /// Numbers and starts a terminal, and tells the event subscribers about it.
    fn add(&self, mut spec: Spec, start: impl FnOnce(Spec) -> Result<Arc<Term>, RpcError>) -> Result<Value, RpcError> {
        // Under the map's lock: the name check and the insert are one step.
        let mut terms = self.terms.lock().unwrap();
        if let Some(n) = &spec.name {
            if terms.values().any(|t| t.is_live() && t.name().as_deref() == Some(n.as_str())) {
                return Err(RpcError::name_taken(n));
            }
        }
        let num = self.next_term.fetch_add(1, Ordering::SeqCst);
        spec.address = format!("t{num}");
        let term = start(spec)?;
        terms.insert(num, term.clone());
        drop(terms);
        self.write_record();
        let record = term.record(false);
        self.events.lock().unwrap().emit(&term.address, "created", &[&term.labels()], record.clone());
        Ok(record)
    }

    fn list(&self, p: &Value) -> Result<Value, RpcError> {
        let all = param(p, "all").and_then(Value::as_bool).unwrap_or(false);
        let labels = string_map(p, "labels")?;
        let terms: Vec<Arc<Term>> = self.terms.lock().unwrap().values().cloned().collect();
        let list: Vec<Value> = terms.iter().filter(|t| (all || t.is_live()) && t.has_labels(&labels)).map(|t| t.record(true)).collect();
        Ok(json!({"terminals": list}))
    }

    fn rm(&self, p: &Value) -> Result<Value, RpcError> {
        let t = self.term(p)?;
        if t.is_live() {
            return Err(RpcError::live(&t.address));
        }
        let mut terms = self.terms.lock().unwrap();
        terms.retain(|_, x| !Arc::ptr_eq(x, &t));
        drop(terms);
        self.events.lock().unwrap().emit(&t.address, "removed", &[&t.labels()], json!({}));
        Ok(json!({}))
    }

    fn attach(&self, conn: &Arc<Conn>, id: &Value, p: &Value) -> Result<(), RpcError> {
        let t = self.term(p)?;
        let cols = u16_param(p, "cols", screen::DEFAULT_COLS)?;
        let rows = u16_param(p, "rows", screen::DEFAULT_ROWS)?;
        let history = u32::try_from(param(p, "history").and_then(Value::as_u64).unwrap_or(0)).unwrap_or(u32::MAX);
        let observe = param(p, "observe").and_then(Value::as_bool).unwrap_or(false);
        let channel = conn.next_channel.fetch_add(1, Ordering::SeqCst);
        let key = self.next_key.fetch_add(1, Ordering::SeqCst);
        let sink = Arc::new(AttachSink::new(key, channel, observe, conn.out.clone()));
        // Registered before the reply is queued: the client may send on the channel as soon as it has the reply.
        conn.chans.lock().unwrap().insert(channel, Chan::Attach(t.clone(), sink.clone()));
        let r = t.attach(&sink, cols, rows, history, |result| rpc::ok(id, result));
        if r.is_err() {
            conn.chans.lock().unwrap().remove(&channel);
        }
        r
    }

    fn subscribe(&self, conn: &Arc<Conn>, p: &Value) -> Result<Value, RpcError> {
        let labels = string_map(p, "labels")?;
        let terminal = param(p, "terminal").and_then(Value::as_str).map(str::to_string);
        let channel = conn.next_channel.fetch_add(1, Ordering::SeqCst);
        let sink = Arc::new(EventSink::new(channel, conn.out.clone(), labels.clone(), terminal.clone()));
        conn.chans.lock().unwrap().insert(channel, Chan::Events(sink.clone()));
        let terms: Vec<Arc<Term>> = self.terms.lock().unwrap().values().cloned().collect();
        let snapshot: Vec<Value> = terms
            .iter()
            .filter(|t| terminal.as_deref().is_none_or(|a| a == t.address) && t.has_labels(&labels))
            .map(|t| t.record(true))
            .collect();
        let seq = self.events.lock().unwrap().subscribe(sink);
        let mut m = Map::new();
        m.insert("channel".into(), json!(channel));
        m.insert("seq".into(), json!(seq));
        m.insert("terminals".into(), Value::Array(snapshot));
        Ok(Value::Object(m))
    }
}

#[cfg(test)]
mod tests {
    use super::valid_name;

    #[test]
    fn names() {
        for ok in ["a", "partnerit-ssh-1", "x.y_z", "9lives", "t", "tx1"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "Bad", "-a", "t7", "t12", "a b", &"a".repeat(33)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
