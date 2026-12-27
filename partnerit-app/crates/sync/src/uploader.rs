//! The uploader: takes the batches of each stream in order and sends them, and decides what every answer means.
//!
//! The rules it keeps:
//! * An item counts as uploaded only when the server's answer says so (`acked`); a network error, a timeout or a
//!   5xx never moves the position. Items are re-sent until acknowledged; the server stores each number once.
//! * Errors that may pass (network, 5xx, a missing ticket) are retried with a bounded, jittered, growing delay; 429
//!   waits for `Retry-After`.
//! * `401 device_revoked` and `401 user_disabled` stop the run at once with a typed event. Any other 401 asks the
//!   token source for a fresh token once and retries; a second 401 stops the run. The queue keeps every item.
//! * `413` halves the batch until one item is left; a single item the server refuses as too large blocks only its
//!   stream and is reported.
//! * `409 gap` and the state at the start tell where the server's copy really stands: when it holds more than the queue
//!   thought (an answer was lost), the position moves forward; when it holds less, the position moves back as far as
//!   the retained items allow, otherwise the stream is reported as unrepairable.
//! * Conflicts, rejected items and audit chain breaks are reported as events; the run goes on.
//!
//! The caller owns the thread: [`Uploader::run`] blocks until stopped, halted or (if configured) drained.
//! [`Control::stop`] returns at once and wakes a sleeping uploader; a request already in flight ends within the
//! transport's timeout.

use std::{
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant, SystemTime},
};

use crate::{
    error::Result,
    queue::{QueuedItem, Queue, Rewind, Stream},
    token::TokenSource,
    transport::{Answer, Transport, TransportError},
};

#[derive(Debug, Clone)]
pub struct Config {
    /// Items per batch at most (the server accepts 500).
    pub batch_items: usize,
    /// Payload bytes per batch, roughly (the server accepts 4 MiB per request).
    pub batch_bytes: usize,
    /// How long to sleep when nothing is waiting.
    pub poll_interval: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    /// Longest wait for a `Retry-After`.
    pub rate_limit_wait_max: Duration,
    /// Acknowledged items are kept this long, then pruned.
    pub retention: Duration,
    /// End the run with [`RunEnd::Drained`] when nothing is waiting (for tools and tests).
    pub stop_when_drained: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            batch_items: 100,
            batch_bytes: 1024 * 1024,
            poll_interval: Duration::from_secs(1),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            rate_limit_wait_max: Duration::from_secs(120),
            retention: Duration::from_secs(7 * 24 * 3600),
            stop_when_drained: false,
        }
    }
}

/// Why the run stopped by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    DeviceRevoked,
    UserDisabled,
    /// A 401 that a fresh token did not cure.
    Unauthorized { code: String },
}

/// Something the caller should know or show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server cannot be reached (first failure of a streak).
    Offline { error: String },
    /// The server answered again after `Offline`.
    Online,
    /// The token source had no token (first failure of a streak).
    TokenUnavailable { error: String },
    /// A repeat of the item differs from what the server stored under that number. The stored one is kept.
    Conflict { stream: Stream, number: u64, stored_sha256: String, offered_sha256: String },
    /// The server refused the payload's content (its secret check); the number is used up, the payload is not stored.
    ItemRejected { stream: Stream, number: u64, rule: String },
    /// Audit records that did not continue the hash chain; the server stored and flagged them.
    ChainBreak { numbers: Vec<u64> },
    /// Systems the sent items are about that were deleted on the server: `(system, deleted_at)`. The items themselves were taken.
    SystemsDeleted { systems: Vec<(String, String)> },
    /// The server's copy is behind and the items needed to repair it are gone, or the server holds numbers the queue
    /// never issued. The stream is blocked until the caller deals with it.
    Unrepairable { stream: Stream, server_acked: u64, oldest_available: Option<u64> },
    /// A single item is larger than the server accepts. The stream is blocked.
    ItemTooLarge { stream: Stream, number: u64 },
    /// The server refused a batch for a reason that retrying will not change. The stream is blocked.
    BatchRefused { stream: Stream, status: u16, code: String, message: String },
    /// The run ended by itself (also returned by [`Uploader::run`]).
    Halted(Halt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    Stopped,
    Drained,
    Halted(Halt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    NotStarted,
    Running,
    Offline,
    Halted(Halt),
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStatus {
    pub stream: Stream,
    /// Highest number assigned by the queue.
    pub queued: u64,
    /// Highest number the server acknowledged.
    pub acked: u64,
    pub pending: u64,
    pub last_success: Option<SystemTime>,
    pub last_error: Option<String>,
    /// The stream is blocked (see [`Event::Unrepairable`], [`Event::ItemTooLarge`], [`Event::BatchRefused`]).
    pub blocked: bool,
}

/// What the window can show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub streams: Vec<StreamStatus>,
}

/// Stops the uploader from another thread.
#[derive(Clone, Default)]
pub struct Control {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl Control {
    /// Asks the uploader to stop and wakes it. Returns at once.
    pub fn stop(&self) {
        *self.inner.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
        self.inner.1.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        *self.inner.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sleeps up to `d`; returns true when stopped.
    fn sleep(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let mut stopped = self.inner.0.lock().unwrap_or_else(|p| p.into_inner());
        while !*stopped {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            stopped = self.inner.1.wait_timeout(stopped, left).unwrap_or_else(|p| p.into_inner()).0;
        }
        *stopped
    }
}

/// `initial * 2^(attempt-1)`, capped at `max`, spread by ±25 % with `unit` in `[0, 1)`, and never above `max`.
pub fn backoff_delay(attempt: u32, initial: Duration, max: Duration, unit: f64) -> Duration {
    let exp = attempt.saturating_sub(1).min(20);
    let base = initial.saturating_mul(1u32 << exp).min(max);
    base.mul_f64(0.75 + 0.5 * unit.clamp(0.0, 1.0)).min(max)
}

fn random_unit() -> f64 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(bytes)) / (f64::from(u32::MAX) + 1.0)
}

#[derive(Default)]
struct Memory {
    state: Option<State>,
    last_success: [Option<SystemTime>; Stream::COUNT],
    last_error: [Option<String>; Stream::COUNT],
    blocked: [bool; Stream::COUNT],
}

enum Failure {
    Halt(Halt),
    Transport(TransportError),
    Token(String),
}

enum Step {
    /// Something changed; go round again at once.
    Again,
    Wait(Duration),
    Halt(Halt),
}

struct Ctx {
    attempt: u32,
    offline: bool,
    token_warned: bool,
    limit: [usize; Stream::COUNT],
    last_prune: Instant,
}

pub struct Uploader {
    queue: Arc<Queue>,
    transport: Arc<dyn Transport>,
    tokens: Arc<dyn TokenSource>,
    config: Config,
    on_event: Arc<dyn Fn(Event) + Send + Sync>,
    control: Control,
    memory: Mutex<Memory>,
}

fn terminal(code: &str) -> Option<Halt> {
    match code {
        "device_revoked" => Some(Halt::DeviceRevoked),
        "user_disabled" => Some(Halt::UserDisabled),
        _ => None,
    }
}

impl Uploader {
    pub fn new(
        queue: Arc<Queue>,
        transport: Arc<dyn Transport>,
        tokens: Arc<dyn TokenSource>,
        config: Config,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> Uploader {
        Uploader { queue, transport, tokens, config, on_event: Arc::new(on_event), control: Control::default(), memory: Mutex::new(Memory::default()) }
    }

    pub fn control(&self) -> Control {
        self.control.clone()
    }

    fn mem(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn emit(&self, event: Event) {
        (self.on_event)(event);
    }

    fn set_state(&self, state: State) {
        self.mem().state = Some(state);
    }

    /// Per stream: what is queued and acknowledged, the last success and the last error; and the state of the run.
    pub fn status(&self) -> Result<Status> {
        let counts = self.queue.counts()?;
        let mem = self.mem();
        Ok(Status {
            state: mem.state.clone().unwrap_or(State::NotStarted),
            streams: counts
                .into_iter()
                .map(|c| StreamStatus {
                    stream: c.stream,
                    queued: c.queued,
                    acked: c.acked,
                    pending: c.pending,
                    last_success: mem.last_success[c.stream.index()],
                    last_error: mem.last_error[c.stream.index()].clone(),
                    blocked: mem.blocked[c.stream.index()],
                })
                .collect(),
        })
    }

    fn note_error(&self, stream: Option<Stream>, message: &str) {
        let mut mem = self.mem();
        match stream {
            Some(s) => mem.last_error[s.index()] = Some(message.to_string()),
            None => mem.last_error.iter_mut().for_each(|e| *e = Some(message.to_string())),
        }
    }

    fn block(&self, stream: Stream, message: &str) {
        let mut mem = self.mem();
        mem.blocked[stream.index()] = true;
        mem.last_error[stream.index()] = Some(message.to_string());
    }

    fn online(&self, ctx: &mut Ctx) {
        if ctx.offline {
            ctx.offline = false;
            self.emit(Event::Online);
        }
        ctx.attempt = 0;
        ctx.token_warned = false;
        self.set_state(State::Running);
    }

    /// One request with the token. A plain 401 is retried once with a fresh token.
    fn call<T>(&self, f: impl Fn(&str) -> std::result::Result<T, TransportError>) -> std::result::Result<T, Failure> {
        let token = self.tokens.access_token(false).map_err(Failure::Token)?;
        match f(&token) {
            Err(TransportError::Unauthorized { code }) => {
                if let Some(halt) = terminal(&code) {
                    return Err(Failure::Halt(halt));
                }
                let fresh = self.tokens.access_token(true).map_err(Failure::Token)?;
                match f(&fresh) {
                    Err(TransportError::Unauthorized { code }) => Err(Failure::Halt(terminal(&code).unwrap_or(Halt::Unauthorized { code }))),
                    other => other.map_err(Failure::Transport),
                }
            }
            other => other.map_err(Failure::Transport),
        }
    }

    fn backoff(&self, ctx: &mut Ctx) -> Duration {
        ctx.attempt = ctx.attempt.saturating_add(1);
        backoff_delay(ctx.attempt, self.config.backoff_initial, self.config.backoff_max, random_unit())
    }

    fn offline(&self, ctx: &mut Ctx, stream: Option<Stream>, error: String) -> Step {
        self.note_error(stream, &error);
        if !ctx.offline {
            ctx.offline = true;
            self.emit(Event::Offline { error });
        }
        self.set_state(State::Offline);
        Step::Wait(self.backoff(ctx))
    }

    fn on_failure(&self, ctx: &mut Ctx, stream: Option<Stream>, failure: Failure, sent: &[QueuedItem]) -> Step {
        match failure {
            Failure::Halt(halt) => Step::Halt(halt),
            Failure::Token(error) => {
                self.note_error(stream, &error);
                if !ctx.token_warned {
                    ctx.token_warned = true;
                    self.emit(Event::TokenUnavailable { error });
                }
                Step::Wait(self.backoff(ctx))
            }
            Failure::Transport(e) => match e {
                TransportError::Network(m) => self.offline(ctx, stream, m),
                TransportError::Server { status } => self.offline(ctx, stream, format!("server error {status}")),
                TransportError::Malformed(m) => self.offline(ctx, stream, m),
                // Only the registry requests are answered so; a batch is taken and names the systems (`Event::SystemsDeleted`).
                e @ TransportError::SystemDeleted { .. } => self.offline(ctx, stream, e.to_string()),
                TransportError::RateLimited { retry_after } => {
                    self.note_error(stream, "the server asked to slow down");
                    Step::Wait(Duration::from_secs(retry_after.unwrap_or(5).max(1)).min(self.config.rate_limit_wait_max))
                }
                TransportError::TooLarge { .. } => match stream {
                    Some(s) if sent.len() > 1 => {
                        ctx.limit[s.index()] = (sent.len() / 2).max(1);
                        Step::Again
                    }
                    Some(s) => {
                        let number = sent.first().map(|i| i.number).unwrap_or(0);
                        self.block(s, "an item is larger than the server accepts");
                        self.emit(Event::ItemTooLarge { stream: s, number });
                        Step::Again
                    }
                    None => Step::Wait(self.backoff(ctx)),
                },
                TransportError::Gap { expected, .. } => match stream {
                    Some(s) => match self.reconcile(s, expected.saturating_sub(1)) {
                        Ok(true) => Step::Again,
                        Ok(false) => {
                            // The server and the queue agree on the position yet the server saw a gap: not repairable here.
                            self.block(s, "the server reports a gap that the queue cannot explain");
                            self.emit(Event::Unrepairable { stream: s, server_acked: expected.saturating_sub(1), oldest_available: None });
                            Step::Again
                        }
                        Err(e) => self.queue_failure(ctx, e),
                    },
                    None => Step::Wait(self.backoff(ctx)),
                },
                TransportError::Refused { status, code, message } => match stream {
                    Some(s) => {
                        self.block(s, &format!("refused ({status} {code})"));
                        self.emit(Event::BatchRefused { stream: s, status, code, message });
                        Step::Again
                    }
                    None => self.offline(ctx, None, format!("refused ({status} {code}): {message}")),
                },
                TransportError::Unauthorized { code } => Step::Halt(terminal(&code).unwrap_or(Halt::Unauthorized { code })),
            },
        }
    }

    fn queue_failure(&self, ctx: &mut Ctx, error: crate::error::Error) -> Step {
        self.note_error(None, &error.to_string());
        Step::Wait(self.backoff(ctx))
    }

    /// Brings the queue's position in line with where the server says it stands. Returns whether anything changed.
    fn reconcile(&self, stream: Stream, server_acked: u64) -> Result<bool> {
        let counts = self.queue.counts_of(stream)?;
        if server_acked == counts.acked {
            return Ok(false);
        }
        if server_acked > counts.queued {
            // The server holds numbers this queue never issued (a queue that was lost and started again, say). Treating
            // them as ours would mark unsent items as uploaded, so stop and report.
            self.block(stream, "the server holds more of this stream than the queue ever issued");
            self.emit(Event::Unrepairable { stream, server_acked, oldest_available: None });
            return Ok(true);
        }
        if server_acked > counts.acked {
            self.queue.ack_through(stream, server_acked)?;
            return Ok(true);
        }
        match self.queue.rewind(stream, server_acked)? {
            Rewind::Done => Ok(true),
            Rewind::Pruned { oldest } => {
                self.block(stream, "the server holds less than the queue acknowledged and the items are gone");
                self.emit(Event::Unrepairable { stream, server_acked, oldest_available: oldest });
                Ok(true)
            }
        }
    }

    fn resync(&self, ctx: &mut Ctx) -> Step {
        match self.call(|t| self.transport.state(t)) {
            Ok(state) => {
                self.online(ctx);
                for stream in Stream::ALL {
                    if let Err(e) = self.reconcile(stream, state.get(&stream).copied().unwrap_or(0)) {
                        return self.queue_failure(ctx, e);
                    }
                }
                Step::Again
            }
            Err(f) => self.on_failure(ctx, None, f, &[]),
        }
    }

    fn apply(&self, ctx: &mut Ctx, stream: Stream, sent: &[QueuedItem], answer: Answer) -> Result<()> {
        // Only the server's answer moves the position.
        self.queue.ack_through(stream, answer.acked)?;
        for item in &answer.results {
            if item.number > answer.acked || !sent.iter().any(|s| s.number == item.number) {
                continue;
            }
            match item.status.as_str() {
                "conflict" => {
                    self.queue.set_outcome(stream, item.number, "conflict")?;
                    self.emit(Event::Conflict {
                        stream,
                        number: item.number,
                        stored_sha256: item.stored_sha256.clone().unwrap_or_default(),
                        offered_sha256: item.offered_sha256.clone().unwrap_or_default(),
                    });
                }
                "rejected" => {
                    let rule = item.rule.clone().unwrap_or_default();
                    if self.queue.outcome(stream, item.number)?.is_none() {
                        self.queue.set_outcome(stream, item.number, &format!("rejected:{rule}"))?;
                        self.emit(Event::ItemRejected { stream, number: item.number, rule });
                    }
                }
                _ => {}
            }
        }
        if !answer.chain_breaks.is_empty() {
            self.emit(Event::ChainBreak { numbers: answer.chain_breaks });
        }
        if !answer.deleted_systems.is_empty() {
            self.emit(Event::SystemsDeleted { systems: answer.deleted_systems.into_iter().map(|d| (d.system_id, d.deleted_at)).collect() });
        }
        let mut mem = self.mem();
        mem.last_success[stream.index()] = Some(SystemTime::now());
        mem.last_error[stream.index()] = None;
        drop(mem);
        ctx.limit[stream.index()] = (ctx.limit[stream.index()].saturating_mul(2)).min(self.config.batch_items);
        Ok(())
    }

    fn cycle(&self, ctx: &mut Ctx) -> Step {
        let mut progress = false;
        for stream in Stream::ALL {
            if self.mem().blocked[stream.index()] {
                continue;
            }
            let items = match self.queue.pending(stream, ctx.limit[stream.index()], self.config.batch_bytes) {
                Ok(items) => items,
                Err(e) => return self.queue_failure(ctx, e),
            };
            if items.is_empty() {
                continue;
            }
            match self.call(|t| self.transport.post_batch(t, stream, &items)) {
                Ok(answer) => {
                    self.online(ctx);
                    if let Err(e) = self.apply(ctx, stream, &items, answer) {
                        return self.queue_failure(ctx, e);
                    }
                    progress = true;
                }
                Err(f) => match self.on_failure(ctx, Some(stream), f, &items) {
                    Step::Again => progress = true,
                    other => return other,
                },
            }
        }
        if progress {
            Step::Again
        } else {
            Step::Wait(self.config.poll_interval)
        }
    }

    fn drained(&self) -> bool {
        let blocked = self.mem().blocked;
        self.queue.counts().map(|c| c.iter().all(|c| c.pending == 0 || blocked[c.stream.index()])).unwrap_or(false)
    }

    /// Runs until stopped, halted, or (with `stop_when_drained`) nothing is left to send. Blocks the calling thread.
    pub fn run(&self) -> RunEnd {
        let mut ctx = Ctx {
            attempt: 0,
            offline: false,
            token_warned: false,
            limit: [self.config.batch_items.max(1); Stream::COUNT],
            last_prune: Instant::now(),
        };
        self.set_state(State::Running);
        let mut synced = false;
        let end = loop {
            if self.control.is_stopped() {
                break RunEnd::Stopped;
            }
            let step = if !synced {
                let step = self.resync(&mut ctx);
                synced = matches!(step, Step::Again);
                step
            } else {
                if self.config.stop_when_drained && self.drained() {
                    break RunEnd::Drained;
                }
                self.cycle(&mut ctx)
            };
            match step {
                Step::Again => {
                    if ctx.last_prune.elapsed() > Duration::from_secs(60) {
                        let _ = self.queue.prune(self.config.retention);
                        ctx.last_prune = Instant::now();
                    }
                }
                Step::Wait(d) => {
                    if self.control.sleep(d) {
                        break RunEnd::Stopped;
                    }
                }
                Step::Halt(halt) => {
                    self.set_state(State::Halted(halt.clone()));
                    self.emit(Event::Halted(halt.clone()));
                    return RunEnd::Halted(halt);
                }
            }
        };
        self.set_state(State::Stopped);
        end
    }
}
