//! One terminal: its program, its screen model, its attached clients and who decides its size.
//!
//! Ordering: everything that changes what clients see happens under the terminal's lock (`state`): a read of the
//! program's output is given to the model and queued for every attached channel in one step, and an attach takes its
//! paint and joins the channels in one step. So a paint reflects exactly the bytes queued before it, and the bytes
//! queued after it are exactly those that follow it: no gap and no duplicate.
//!
//! Size: every attach that is not `observe` claims a size: the size it attached with, or the size it last sent in
//! RESIZE. The terminal has the size of the claim that was active last (attached, typed, or resized); when that
//! claim goes, the next most recently active one applies, and with none left the terminal returns to
//! 200x120. This is the previous core's behaviour, observed on 2026-12-09. An `observe` attach never changes the
//! size and its input is dropped.
//!
//! A terminal may also belong to a byte stream instead of a program ([`Stream`]): a device's console over Telnet or a
//! serial port. Everything above holds for it; it has no process, no signals and no exit code.
//!
//! Lock order: the core's terminal map, then a terminal's `state`, then a channel's flow, then the event hub.

use crate::events::EventHub;
use crate::flow::{Flow, Outbox};
use crate::frame;
use crate::pty::{self, Master, Stop};
use crate::rpc::RpcError;
use crate::screen::{self, Model};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Bytes an attach may have waiting for credit before its backlog is replaced by a repaint (the previous core's
/// threshold).
const ATTACH_LIMIT: usize = 4 * 1024 * 1024;

/// Answers to a program's queries that may wait until it reads its input. A program that asks and never reads gets no
/// answer to what it asks beyond this.
const REPLIES_WAITING: usize = 64 * 1024;

/// Input of the clients that may wait until the program reads it. Far more than anybody types or pastes; a client's
/// terminal also answers queries the program sends, so a program that asks and never reads could fill any queue. What
/// comes past the limit is dropped, and so is everything after it until the program has read what waits: input with a
/// piece missing in its middle would be another command than the one that was typed.
const INPUT_WAITING: usize = 8 * 1024 * 1024;

/// Why a program ended, when the core ended it.
pub const RUNNING: u8 = 0;
pub const ENDED_BY_KILL: u8 = 1;
pub const ENDED_BY_STOP: u8 = 2;

/// The waits between the signals of `terminal.kill`: hangup, then terminate, then kill.
const KILL_STEPS: [(Stop, Duration); 3] =
    [(Stop::Hangup, Duration::from_secs(1)), (Stop::Terminate, Duration::from_secs(1)), (Stop::Kill, Duration::from_secs(5))];

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

struct Finish {
    exit_code: Option<i32>,
    signal: Option<i32>,
    reason: &'static str,
    finished_ms: u64,
}

impl Finish {
    fn json(&self) -> Value {
        json!({"exit_code": self.exit_code, "finished_ms": self.finished_ms, "reason": self.reason, "signal": self.signal})
    }
}

/// One attach channel of one connection.
pub struct AttachSink {
    pub key: u64,
    pub channel: u32,
    pub observe: bool,
    out: Arc<Outbox>,
    flow: Mutex<Flow>,
}

impl AttachSink {
    pub fn new(key: u64, channel: u32, observe: bool, out: Arc<Outbox>) -> AttachSink {
        AttachSink { key, channel, observe, out, flow: Mutex::new(Flow::default()) }
    }
}

struct Claim {
    key: u64,
    size: (u16, u16),
    active: u64,
}

/// The input on its way to the program.
struct Input {
    tx: mpsc::UnboundedSender<(Vec<u8>, bool)>,
    /// Bytes of the core's own answers in the queue.
    replies: Arc<AtomicUsize>,
    /// Bytes of the clients' input in the queue.
    typed: Arc<AtomicUsize>,
    /// The clients' input went over [`INPUT_WAITING`]: it is dropped until none of it waits.
    full: AtomicBool,
}

/// The program's end of [`Input`].
struct InputQueue {
    rx: mpsc::UnboundedReceiver<(Vec<u8>, bool)>,
    replies: Arc<AtomicUsize>,
    typed: Arc<AtomicUsize>,
}

impl InputQueue {
    /// `bytes` of the queue have left it (`reply`: the core's own answer).
    fn taken(&self, bytes: usize, reply: bool) {
        if reply { &self.replies } else { &self.typed }.fetch_sub(bytes, Ordering::SeqCst);
    }
}

impl Input {
    fn queue() -> (Input, InputQueue) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (replies, typed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        (Input { tx, replies: replies.clone(), typed: typed.clone(), full: AtomicBool::new(false) }, InputQueue { rx, replies, typed })
    }

    fn send(&self, bytes: Vec<u8>) {
        let waiting = self.typed.load(Ordering::SeqCst);
        if waiting == 0 {
            self.full.store(false, Ordering::SeqCst);
        } else if waiting + bytes.len() > INPUT_WAITING {
            self.full.store(true, Ordering::SeqCst);
        }
        if self.full.load(Ordering::SeqCst) {
            return;
        }
        self.typed.fetch_add(bytes.len(), Ordering::SeqCst);
        let _ = self.tx.send((bytes, false));
    }

    /// The answers to one read of the program's output, whole or not at all.
    fn reply(&self, bytes: Vec<u8>) {
        if bytes.is_empty() || self.replies.load(Ordering::SeqCst) >= REPLIES_WAITING {
            return;
        }
        self.replies.fetch_add(bytes.len(), Ordering::SeqCst);
        let _ = self.tx.send((bytes, true));
    }
}

/// The far end of a terminal that is a byte stream (a device's console over Telnet or a serial port) instead of a program
/// on a pseudo-terminal. Whoever owns the stream serves the other ends of these channels.
pub struct Stream {
    /// What the far end sends. The terminal ends when the sender is dropped.
    pub output: mpsc::Receiver<Vec<u8>>,
    /// What is typed. A full channel holds the input back, as a program that does not read does.
    pub input: mpsc::Sender<Vec<u8>>,
    /// The terminal's size, at the start and after every change.
    pub size: watch::Sender<(u16, u16)>,
    /// Ends the stream; the owner then drops the sender of `output`.
    pub stop: Box<dyn Fn() + Send + Sync>,
    /// The owner's word for why the stream ended, asked when the terminal finishes: it becomes the close reason that every
    /// attached view gets, in place of `exited`, `killed` or `server_stop`. `None` leaves those.
    pub why: Box<dyn Fn() -> Option<&'static str> + Send + Sync>,
}

/// What a terminal's screen belongs to.
enum Far {
    Program(Arc<Master>),
    Stream { size: watch::Sender<(u16, u16)>, stop: Box<dyn Fn() + Send + Sync>, why: Box<dyn Fn() -> Option<&'static str> + Send + Sync> },
}

impl Far {
    fn resize(&self, cols: u16, rows: u16) {
        match self {
            Far::Program(m) => {
                let _ = m.resize(cols, rows);
            }
            Far::Stream { size, .. } => {
                size.send_replace((cols, rows));
            }
        }
    }

    fn master(&self) -> Option<&Arc<Master>> {
        match self {
            Far::Program(m) => Some(m),
            Far::Stream { .. } => None,
        }
    }
}

struct State {
    model: Model,
    labels: BTreeMap<String, String>,
    name: Option<String>,
    attaches: Vec<Arc<AttachSink>>,
    claims: Vec<Claim>,
    tick: u64,
    finish: Option<Finish>,
    far: Option<Far>,
    input: Option<Input>,
}

pub struct Term {
    pub address: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub created_ms: u64,
    pub pid: u32,
    state: Mutex<State>,
    ended_by: AtomicU8,
    /// Processes known to be in the program's session, for [`Term::sweep_session`]: the leader, from its start, and
    /// the members of its session when it ended (noted before the core reaps it).
    anchors: Mutex<Vec<pty::Ident>>,
    done: watch::Sender<bool>,
    events: Arc<Mutex<EventHub>>,
}

pub struct Spec {
    pub address: String,
    pub argv: Vec<String>,
    pub cwd: std::path::PathBuf,
    pub env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    pub size: (u16, u16),
    pub labels: BTreeMap<String, String>,
    pub name: Option<String>,
}

impl Term {
    /// Starts the program and the tasks that serve its terminal.
    pub fn start(spec: Spec, events: Arc<Mutex<EventHub>>) -> std::io::Result<Arc<Term>> {
        let (cols, rows) = screen::clamp_size(spec.size.0, spec.size.1);
        let spawned = pty::spawn(&spec.argv, &spec.cwd, &spec.env, cols, rows)?;
        let master = Arc::new(spawned.master);
        let (input, input_rx) = Input::queue();
        // The leader is this process's unreaped child here, so the process with its number is the leader.
        let anchors = pty::Ident::of(spawned.pid as i32).into_iter().collect();
        let term = Term::make(spec, (cols, rows), Far::Program(master.clone()), input, spawned.pid, anchors, events);
        tokio::spawn(write_input(master.clone(), input_rx));
        tokio::spawn(pump(term.clone(), master, spawned.child));
        Ok(term)
    }

    /// A terminal of a byte stream ([`Stream`]): no program, so its process number is 0 and it has no foreground process
    /// and no exit code. `argv` of the specification is only what the record shows.
    pub fn start_stream(spec: Spec, stream: Stream, events: Arc<Mutex<EventHub>>) -> Arc<Term> {
        let (cols, rows) = screen::clamp_size(spec.size.0, spec.size.1);
        let (input, input_rx) = Input::queue();
        let Stream { output, input: to_far, size, stop, why } = stream;
        size.send_replace((cols, rows));
        let term = Term::make(spec, (cols, rows), Far::Stream { size, stop, why }, input, 0, Vec::new(), events);
        tokio::spawn(write_stream(to_far, input_rx));
        tokio::spawn(pump_stream(term.clone(), output));
        term
    }

    fn make(spec: Spec, (cols, rows): (u16, u16), far: Far, input: Input, pid: u32, anchors: Vec<pty::Ident>, events: Arc<Mutex<EventHub>>) -> Arc<Term> {
        Arc::new(Term {
            address: spec.address,
            argv: spec.argv,
            cwd: spec.cwd.to_string_lossy().into_owned(),
            created_ms: now_ms(),
            pid,
            state: Mutex::new(State {
                model: Model::new(cols, rows),
                labels: spec.labels,
                name: spec.name,
                attaches: Vec::new(),
                claims: Vec::new(),
                tick: 0,
                finish: None,
                far: Some(far),
                input: Some(input),
            }),
            ended_by: AtomicU8::new(RUNNING),
            anchors: Mutex::new(anchors),
            done: watch::Sender::new(false),
            events,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_live(&self) -> bool {
        self.lock().finish.is_none()
    }

    pub fn name(&self) -> Option<String> {
        self.lock().name.clone()
    }

    pub fn labels(&self) -> BTreeMap<String, String> {
        self.lock().labels.clone()
    }

    pub fn has_labels(&self, want: &BTreeMap<String, String>) -> bool {
        let st = self.lock();
        want.iter().all(|(k, v)| st.labels.get(k) == Some(v))
    }

    /// The terminal's record (see `PROTOCOL.md`), with the foreground process when `foreground` is set.
    pub fn record(&self, foreground: bool) -> Value {
        let st = self.lock();
        self.record_locked(&st, foreground)
    }

    fn record_locked(&self, st: &State, foreground: bool) -> Value {
        let (cols, rows) = st.model.size();
        let f = st.finish.as_ref();
        let mut v = json!({
            "address": self.address,
            "argv": self.argv,
            "cols": cols,
            "rows": rows,
            "created_ms": self.created_ms,
            "cwd": self.cwd,
            "exit_code": f.and_then(|f| f.exit_code),
            "finished_ms": f.map(|f| f.finished_ms),
            "keep": false,
            "labels": st.labels,
            "name": st.name,
            "pid": self.pid,
            "reason": f.map(|f| f.reason),
            "screen": "exact",
            "signal": f.and_then(|f| f.signal),
            "state": if f.is_some() { "finished" } else { "live" },
            "status": null,
            "status_ms": null,
            "title": st.model.title(),
            "turn": 0,
        });
        if foreground && f.is_none() {
            if let Some(fg) = st.far.as_ref().and_then(Far::master).and_then(|m| m.foreground_group()).and_then(pty::foreground_info) {
                v["foreground"] = json!(fg);
            }
        }
        v
    }

    fn emit(&self, st: &State, kind: &str, data: Value) {
        self.events.lock().unwrap_or_else(|e| e.into_inner()).emit(&self.address, kind, &[&st.labels], data);
    }

    /// `terminal.label`: sets labels, removes those given an empty value.
    pub fn set_labels(&self, change: &BTreeMap<String, String>) -> Value {
        let mut st = self.lock();
        let before = st.labels.clone();
        for (k, v) in change {
            if v.is_empty() {
                st.labels.remove(k);
            } else {
                st.labels.insert(k.clone(), v.clone());
            }
        }
        if st.labels != before {
            self.events.lock().unwrap_or_else(|e| e.into_inner()).emit(
                &self.address,
                "labels",
                &[&before, &st.labels],
                json!({"labels": st.labels}),
            );
        }
        self.record_locked(&st, true)
    }

    /// `terminal.read`.
    pub fn read(&self, lines: u32) -> Value {
        let st = self.lock();
        let r = st.model.read(lines);
        let mut v = json!({"text": r.text, "complete": r.complete, "how": r.how});
        if let Some(why) = r.why {
            v["why"] = json!(why);
        }
        v
    }

    /// The size the claims ask for, applied to the terminal and the model.
    fn apply_size(&self, st: &mut State) {
        let want = st
            .claims
            .iter()
            .max_by_key(|c| c.active)
            .map(|c| c.size)
            .unwrap_or((screen::DEFAULT_COLS, screen::DEFAULT_ROWS));
        if want == st.model.size() || st.finish.is_some() {
            return;
        }
        if let Some(f) = &st.far {
            f.resize(want.0, want.1);
        }
        st.model.resize(want.0, want.1);
        self.emit(st, "size", json!({"cols": want.0, "rows": want.1}));
    }

    fn touch(&self, st: &mut State, key: u64, size: Option<(u16, u16)>) {
        st.tick += 1;
        let tick = st.tick;
        if let Some(c) = st.claims.iter_mut().find(|c| c.key == key) {
            c.active = tick;
            if let Some(s) = size {
                c.size = screen::clamp_size(s.0, s.1);
            }
        }
        self.apply_size(st);
    }

    /// `terminal.attach`: claims the size (unless `observe`), queues `reply` (the call's reply, made from the
    /// attach result) and the paint, and joins the channels, all in one step.
    pub fn attach(&self, sink: &Arc<AttachSink>, cols: u16, rows: u16, history: u32, reply: impl FnOnce(Value) -> Vec<u8>) -> Result<(), RpcError> {
        let mut st = self.lock();
        if st.finish.is_some() {
            return Err(RpcError::finished(&self.address));
        }
        if !sink.observe {
            st.tick += 1;
            let active = st.tick;
            st.claims.push(Claim { key: sink.key, size: screen::clamp_size(cols, rows), active });
            self.apply_size(&mut st);
        }
        let result = json!({
            "channel": sink.channel,
            "terminal": self.record_locked(&st, true),
            "automatic_input": true,
            "resize_notifications": false,
        });
        sink.out.send(frame::encode(0, frame::DATA, &reply(result)));
        let paint = st.model.paint(history);
        sink.flow.lock().unwrap().send_unmetered(&sink.out, sink.channel, &paint);
        st.attaches.push(sink.clone());
        Ok(())
    }

    /// The channel is gone (CLOSE from the client, or its connection ended).
    pub fn detach(&self, sink: &AttachSink) {
        let mut st = self.lock();
        sink.flow.lock().unwrap().closed = true;
        st.attaches.retain(|a| a.key != sink.key);
        let before = st.claims.len();
        st.claims.retain(|c| c.key != sink.key);
        if st.claims.len() != before {
            self.apply_size(&mut st);
        }
    }

    /// Input from a client. DATA claims the size; AUTOMATIC_INPUT (input a program sends on the user's behalf)
    /// reaches the program the same way but does not.
    pub fn input(&self, sink: &AttachSink, bytes: Vec<u8>, claims: bool) {
        if sink.observe || bytes.is_empty() {
            return;
        }
        let mut st = self.lock();
        if st.finish.is_some() {
            return;
        }
        if claims {
            self.touch(&mut st, sink.key, None);
        }
        if let Some(tx) = &st.input {
            tx.send(bytes);
        }
    }

    pub fn resize(&self, sink: &AttachSink, cols: u16, rows: u16) {
        if sink.observe {
            return;
        }
        let mut st = self.lock();
        if st.finish.is_none() {
            self.touch(&mut st, sink.key, Some((cols, rows)));
        }
    }

    /// FOCUS from a client: a focus report to the program, if it asked for them (`CSI ? 1004 h`).
    pub fn focus(&self, sink: &AttachSink, focused: bool) {
        if sink.observe {
            return;
        }
        let st = self.lock();
        if st.model.focus_reporting() {
            if let Some(tx) = &st.input {
                tx.send(if focused { b"\x1b[I".to_vec() } else { b"\x1b[O".to_vec() });
            }
        }
    }

    /// CREDIT from a client. A channel whose backlog was dropped gets a fresh paint once it has credit again.
    pub fn credit(&self, sink: &AttachSink, n: u32) {
        let repaint = {
            let mut f = sink.flow.lock().unwrap();
            f.add_credit(&sink.out, sink.channel, n);
            f.overflowed && f.is_drained() && f.credit > 0
        };
        if repaint {
            // The terminal's lock first (lock order); output that arrived meanwhile was dropped for this channel and
            // is in the paint.
            let st = self.lock();
            let mut f = sink.flow.lock().unwrap();
            if f.overflowed && !f.closed {
                f.overflowed = false;
                let paint = st.model.paint(0);
                f.send_unmetered(&sink.out, sink.channel, &paint);
            }
        }
    }

    /// In parts whose cost is bounded, with the terminal free for the others between them ([`crate::screen::Model::process_part`]).
    async fn on_output(&self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            {
                let mut st = self.lock();
                let (p, taken) = st.model.process_part(bytes);
                if let Some(tx) = &st.input {
                    tx.reply(p.replies);
                }
                broadcast(&st, &p.out);
                bytes = &bytes[taken..];
            }
            if !bytes.is_empty() {
                tokio::task::yield_now().await;
            }
        }
    }

    fn finish(&self, status: Option<std::process::ExitStatus>) {
        let mut st = self.lock();
        let tail = st.model.flush_pending();
        broadcast(&st, &tail);
        let (exit_code, signal) = status.as_ref().map(pty::exit_parts).unwrap_or((None, None));
        let told = match &st.far {
            Some(Far::Stream { why, .. }) => why(),
            _ => None,
        };
        let reason = told.unwrap_or_else(|| match self.ended_by.load(Ordering::SeqCst) {
            ENDED_BY_KILL => "killed",
            ENDED_BY_STOP => "server_stop",
            _ => "exited",
        });
        let f = Finish { exit_code, signal, reason, finished_ms: now_ms() };
        let payload = serde_json::to_vec(&f.json()).expect("a close reason serialises");
        let attaches = std::mem::take(&mut st.attaches);
        for a in &attaches {
            let mut fl = a.flow.lock().unwrap();
            if fl.overflowed {
                fl.overflowed = false;
                let paint = st.model.paint(0);
                fl.send_unmetered(&a.out, a.channel, &paint);
            }
            fl.close(&a.out, a.channel, &payload);
        }
        st.claims.clear();
        st.input = None;
        st.far = None;
        let data = f.json();
        st.finish = Some(f);
        self.emit(&st, "finished", data);
        drop(st);
        self.done.send_replace(true);
    }

    /// Windows has no process groups: the pseudo-console and the job of the program's terminal take their place
    /// (`pty/windows.rs`).
    #[cfg(windows)]
    fn signal(&self, stop: Stop) {
        if self.stop_stream() {
            return;
        }
        let master = self.lock().far.as_ref().and_then(Far::master).cloned();
        if let Some(m) = master {
            m.stop(stop);
        }
    }

    /// Ends the stream of a terminal without a program; false for a program, which gets the signals. A stream's terminal
    /// has no process number, and a signal to 0 would go to this process's own group.
    fn stop_stream(&self) -> bool {
        match &self.lock().far {
            Some(Far::Stream { stop, .. }) => {
                stop();
                true
            }
            Some(Far::Program(_)) => false,
            None => self.pid == 0,
        }
    }

    #[cfg(unix)]
    fn signal(&self, stop: Stop) {
        if self.stop_stream() {
            return;
        }
        let fg = self.lock().far.as_ref().and_then(Far::master).and_then(|m| m.foreground_group());
        let leader = self.pid as i32;
        pty::signal_group(leader, stop);
        if let Some(g) = fg.filter(|g| *g != leader) {
            pty::signal_group(g, stop);
        }
        if stop == Stop::Kill {
            self.sweep_session();
        }
    }

    /// The line of this program's session in the session record (`crate::sessions`): the session and those of its
    /// known processes that are still in it. A running program's current session members become anchors first, so the
    /// session stays provable after its leader has ended; anchors that left the session are dropped (a process cannot
    /// rejoin a session, so they prove nothing any more). `None` when nothing of the session is left.
    #[cfg(target_os = "linux")]
    pub fn session_line(&self) -> Option<String> {
        if self.pid == 0 {
            return None;
        }
        let sid = self.pid as i32;
        let live = self.is_live();
        let mut anchors = self.anchors.lock().unwrap_or_else(|e| e.into_inner());
        if live {
            for m in pty::session_members(sid) {
                if !anchors.contains(&m) {
                    anchors.push(m);
                }
            }
        }
        *anchors = pty::still_in_session(sid, &anchors);
        if anchors.is_empty() {
            return None;
        }
        Some(format!("{sid} {}", anchors.iter().map(pty::Ident::to_text).collect::<Vec<_>>().join(" ")))
    }

    /// Kills what is left in the program's session, as far as it is provably the program's (see
    /// [`pty::kill_session`]). The only way the core sweeps a session.
    pub fn sweep_session(&self) {
        // A stream has no session; number 0 would name this process's own.
        if self.pid == 0 {
            return;
        }
        let anchors = self.anchors.lock().unwrap_or_else(|e| e.into_inner()).clone();
        pty::kill_session(self.pid as i32, &anchors);
    }

    /// Ends the program: hangup, then terminate, then kill, each after a wait, until it has ended. `why` is
    /// [`ENDED_BY_KILL`] or [`ENDED_BY_STOP`]. Returns the finished record (at once for a finished terminal, as the
    /// previous core did).
    pub async fn kill(&self, why: u8) -> Value {
        let mut done = self.done.subscribe();
        if !*done.borrow() {
            let _ = self.ended_by.compare_exchange(RUNNING, why, Ordering::SeqCst, Ordering::SeqCst);
            for (stop, wait) in KILL_STEPS {
                self.signal(stop);
                if tokio::time::timeout(wait, done.wait_for(|d| *d)).await.is_ok() {
                    break;
                }
            }
        }
        self.record(false)
    }
}

fn broadcast(st: &State, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    for a in &st.attaches {
        a.flow.lock().unwrap().push(&a.out, a.channel, bytes, ATTACH_LIMIT);
    }
}

async fn write_input(master: Arc<Master>, mut input: InputQueue) {
    while let Some((bytes, reply)) = input.rx.recv().await {
        let written = master.write_all(&bytes).await;
        // An answer counts until it is on its way, the clients' input until the program has taken it.
        input.taken(bytes.len(), reply);
        if written.is_err() {
            return;
        }
    }
}

async fn write_stream(far: mpsc::Sender<Vec<u8>>, mut input: InputQueue) {
    while let Some((bytes, reply)) = input.rx.recv().await {
        let n = bytes.len();
        let sent = far.send(bytes).await;
        input.taken(n, reply);
        if sent.is_err() {
            return;
        }
    }
}

/// Shows what a stream sends until its owner drops the sender, then finishes the terminal.
async fn pump_stream(term: Arc<Term>, mut output: mpsc::Receiver<Vec<u8>>) {
    while let Some(bytes) = output.recv().await {
        term.on_output(&bytes).await;
    }
    term.finish(None);
}

/// Reads the program's output until it ends, then finishes the terminal.
async fn pump(term: Arc<Term>, master: Arc<Master>, mut child: pty::Child) {
    let mut buf = vec![0u8; 64 * 1024];
    // The program's exit is awaited without reaping it (`child.wait` would reap), so the members of its session can
    // be noted while its number is still in use; see `Term::sweep_session`.
    let exited = pty::exited(term.pid);
    tokio::pin!(exited);
    let drain = loop {
        tokio::select! {
            r = master.read(&mut buf) => match r {
                Ok(n) if n > 0 => term.on_output(&buf[..n]).await,
                // Nothing holds the terminal any more; the program has ended or is about to.
                _ => {
                    (&mut exited).await;
                    break false;
                }
            },
            _ = &mut exited => break true,
        }
    };
    let members = pty::session_members(term.pid as i32);
    term.anchors.lock().unwrap_or_else(|e| e.into_inner()).extend(members);
    let status = child.wait().await.ok();
    if drain {
        // The program has ended: take what it wrote before that. A process it left behind may still hold the
        // terminal, so this stops after a short quiet time.
        let deadline = tokio::time::Instant::now() + pty::DRAIN_LIMIT;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(pty::DRAIN_QUIET, master.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => term.on_output(&buf[..n]).await,
                _ => break,
            }
        }
        // Windows: the console host keeps the output open after the program; closing the pseudo-console makes it
        // write what it still has and close (`pty/windows.rs`). That last output is taken until end-of-file.
        #[cfg(windows)]
        {
            master.program_ended();
            let deadline = tokio::time::Instant::now() + pty::DRAIN_LIMIT;
            while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, master.read(&mut buf)).await {
                if n == 0 {
                    break;
                }
                term.on_output(&buf[..n]).await;
            }
        }
    }
    term.finish(status);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_nobody_reads_are_bounded_apart_from_typed_input() {
        let (input, mut queue) = Input::queue();
        let answers = vec![b'a'; 1000];
        for _ in 0..10_000 {
            input.reply(answers.clone());
            input.send(b"typed".to_vec());
        }
        let (mut replies, mut typed) = (0, 0);
        while let Ok((bytes, reply)) = queue.rx.try_recv() {
            if reply {
                replies += bytes.len();
                queue.taken(bytes.len(), true);
            } else {
                typed += 1;
            }
        }
        assert!((REPLIES_WAITING..REPLIES_WAITING + 1000).contains(&replies), "{replies}");
        assert_eq!(typed, 10_000);
        // The program reads again: it is answered again.
        input.reply(answers);
        assert_eq!(queue.rx.try_recv().map(|(b, r)| (b.len(), r)), Ok((1000, true)));
    }

    #[test]
    fn input_a_program_does_not_read_has_a_limit_and_never_loses_its_middle() {
        let (input, mut queue) = Input::queue();
        let piece = vec![b'x'; 64 * 1024];
        for _ in 0..(4 * INPUT_WAITING / piece.len()) {
            input.send(piece.clone());
        }
        // A key typed now would follow a piece that is missing: it is dropped as well.
        input.send(b"\r".to_vec());
        let mut waiting = Vec::new();
        while let Ok(item) = queue.rx.try_recv() {
            waiting.push(item);
        }
        assert_eq!(waiting.iter().map(|(b, _)| b.len()).sum::<usize>(), INPUT_WAITING, "what fits waits, whole");
        // While something still waits, nothing new joins it.
        let last = waiting.pop().unwrap();
        for (b, reply) in &waiting {
            queue.taken(b.len(), *reply);
        }
        input.send(b"\r".to_vec());
        assert!(queue.rx.try_recv().is_err(), "a piece still waits");
        // The program has read all of it: input goes on.
        queue.taken(last.0.len(), last.1);
        input.send(b"ls\r".to_vec());
        assert_eq!(queue.rx.try_recv(), Ok((b"ls\r".to_vec(), false)));
    }
}
