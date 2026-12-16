//! Pending approvals: hold, decision, two-phase wait, single use. Port of the hold loop of
//! blast-radius' `register` (`blast-radius.mjs:64-138`).
//!
//! The original blocks the tool call until the person presses Proceed or Cancel, or until
//! `HOLD_LIMIT_MS` has passed. An MCP tool call has its own time limit, so here waiting has two
//! phases: [`Gate::hold`] registers the approval and returns its identifier at once (the tool
//! answers "held, approval <id>"), and [`Gate::wait`] returns the current state after at most
//! `max_wait`, so the agent polls without one long call.
//!
//! Deliberate differences from the original:
//! - several holds may be pending at once (one per session or conversation); the original allowed
//!   one hold at a time and queued the rest;
//! - an approval is redeemed by the tool that runs the command ([`Gate::redeem`]): once, for the
//!   exact command text, conversation and session it was given for, within the hold limit after the
//!   approval. The original ran the held call itself, so it had no identifier to misuse;
//! - "interrupted" and "error" are not states: a caller that stops waiting leaves the approval
//!   pending until it times out, and [`crate::agent_text`] has the original's texts for them;
//! - a hold may be registered before its measurement has finished ([`Gate::hold_measuring`]) and get
//!   its report later ([`Gate::set_report`]). The local pre-tool hook has a few seconds to answer,
//!   less than a measurement may take; the original measured inside the blocked call. The ten
//!   minutes then count from the registration, not from the end of the measurement.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::exec::BoxFuture;
use crate::limits::HOLD_LIMIT;
use crate::report::Report;

/// Time for the gate, injectable so tests do not sleep. Milliseconds from an arbitrary origin.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
    /// Resolves once `now_ms() >= deadline_ms`.
    fn sleep_until(&self, deadline_ms: u64) -> BoxFuture<'_, ()>;
}

/// The real clock (tokio timers).
#[derive(Debug, Clone)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        SystemClock { origin: Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep_until(&self, deadline_ms: u64) -> BoxFuture<'_, ()> {
        let at = self.origin + Duration::from_millis(deadline_ms);
        Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
    }
}

/// A clock that moves only when [`ManualClock::advance`] is called. Clones share the time.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<watch::Sender<u64>>,
}

impl ManualClock {
    pub fn new(start_ms: u64) -> Self {
        ManualClock { now: Arc::new(watch::Sender::new(start_ms)) }
    }

    pub fn advance(&self, by: Duration) {
        let by = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        self.now.send_modify(|t| *t = t.saturating_add(by));
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        *self.now.borrow()
    }

    fn sleep_until(&self, deadline_ms: u64) -> BoxFuture<'_, ()> {
        let mut rx = self.now.subscribe();
        Box::pin(async move {
            while *rx.borrow_and_update() < deadline_ms {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

/// The identifier of a pending approval, as the agent sees it (`ap-<n>-<random>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ApprovalId(String);

impl ApprovalId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ApprovalId {
    fn from(s: &str) -> Self {
        ApprovalId(s.to_string())
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `pending → approved | cancelled | timed_out`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Approved,
    Cancelled,
    TimedOut,
    /// Approved, never used, and ended by the caller because what the approval described no longer holds (the SSH
    /// session ran something else, or its working directory changed, after the hold was measured). Added in work
    /// package 1.7b: the original had no such state because its hook blocked the session until the decision.
    Withdrawn,
}

/// The person's choice in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Proceed,
    Cancel,
}

/// What is held. `command` is the display text, already redacted by the caller; it goes to the
/// window and the observer. The exact text the approval is bound to is passed separately to
/// [`Gate::hold`] and kept only as a keyed digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRequest {
    pub command: String,
    pub conversation: String,
    /// The session the command would run in; `None` for the agent's own shell.
    pub session: Option<String>,
    /// Held because the agent forced it (not only because of recognised risks).
    pub forced: bool,
    pub report: Report,
}

/// A snapshot of an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub id: ApprovalId,
    pub state: State,
    /// An approved command has been run (redeemed).
    pub used: bool,
    /// Approved, but not run within the hold limit after the approval: it can no longer be redeemed. (A hold nobody
    /// decided in time is [`State::TimedOut`].)
    pub expired: bool,
    pub command: String,
    pub conversation: String,
    pub session: Option<String>,
    pub forced: bool,
    pub report: Report,
    /// [`Report::summary_en`] of the report.
    pub summary: String,
    /// Time left before a pending approval is refused (zero once decided).
    pub remaining: Duration,
    /// The measurement has not finished yet: `report` is empty and `summary` says so.
    pub measuring: bool,
    /// The gate's hold limit (for the texts that name it).
    pub limit: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateEventKind {
    Requested,
    Approved,
    Cancelled,
    TimedOut,
    /// An approved command was redeemed for running.
    Used,
    /// The report of a hold registered while it was being measured arrived.
    Measured,
    /// An approved, unused approval was ended ([`Gate::withdraw`]).
    Withdrawn,
}

/// An event for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvent {
    pub kind: GateEventKind,
    pub id: ApprovalId,
    pub conversation: String,
    pub session: Option<String>,
    /// The display text (redacted by the caller).
    pub command: String,
    /// The one-line English summary of the measurement.
    pub summary: String,
}

/// Receives gate events in the order they happen. It is called while the gate's lock is held, so
/// it must be quick and must not call back into the gate.
pub trait Observer: Send + Sync {
    fn event(&self, event: &GateEvent);
}

/// An observer that drops everything.
pub struct NoObserver;

impl Observer for NoObserver {
    fn event(&self, _: &GateEvent) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideError {
    NotFound,
    /// Already approved, cancelled or timed out (a decision after the limit does not count).
    AlreadyDecided(State),
}

/// Which binding a redemption did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Command,
    Conversation,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedeemError {
    NotFound,
    /// Not approved (still pending, cancelled or timed out).
    NotApproved(State),
    /// The approval belongs to a different command, conversation or session. The approval stays
    /// valid for its own command.
    Mismatch(Binding),
    /// The approval was already used once.
    AlreadyUsed,
    /// Approved, but not redeemed within the hold limit after the approval.
    Expired,
}

struct Entry {
    req: HoldRequest,
    digest: u64,
    summary: String,
    measuring: bool,
    created_ms: u64,
    decided_ms: Option<u64>,
    state: State,
    used: bool,
}

struct Inner {
    next: u64,
    entries: HashMap<ApprovalId, Entry>,
}

/// The registry of approvals.
pub struct Gate<C: Clock = SystemClock> {
    clock: C,
    limit_ms: u64,
    observer: Arc<dyn Observer>,
    inner: Mutex<Inner>,
    changed: watch::Sender<u64>,
    /// The key of the command digests: random per gate, so a digest cannot be matched by a
    /// command chosen in advance.
    key: RandomState,
    nonce: u64,
}

impl<C: Clock> Gate<C> {
    /// A gate with the original's ten-minute limit.
    pub fn new(clock: C, observer: Arc<dyn Observer>) -> Self {
        let key = RandomState::new();
        let nonce = key.build_hasher().finish();
        Gate { clock, limit_ms: duration_ms(HOLD_LIMIT), observer, inner: Mutex::new(Inner { next: 1, entries: HashMap::new() }), changed: watch::Sender::new(0), key, nonce }
    }

    pub fn with_limit(mut self, limit: Duration) -> Self {
        self.limit_ms = duration_ms(limit);
        self
    }

    pub fn limit(&self) -> Duration {
        Duration::from_millis(self.limit_ms)
    }

    fn digest(&self, exact: &str) -> u64 {
        let mut h = self.key.build_hasher();
        h.write(exact.as_bytes());
        h.write_usize(exact.len());
        h.finish()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn emit(&self, kind: GateEventKind, id: &ApprovalId, e: &Entry) {
        self.observer.event(&GateEvent {
            kind,
            id: id.clone(),
            conversation: e.req.conversation.clone(),
            session: e.req.session.clone(),
            command: e.req.command.clone(),
            summary: e.summary.clone(),
        });
    }

    fn notify(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Times out the entry when the limit has passed: `now - created > limit`, strictly, as the
    /// original (`> HOLD_LIMIT_MS`). Returns whether it changed.
    fn expire(&self, id: &ApprovalId, e: &mut Entry, now: u64) -> bool {
        if e.state == State::Pending && now.saturating_sub(e.created_ms) > self.limit_ms {
            e.state = State::TimedOut;
            e.decided_ms = Some(now);
            self.emit(GateEventKind::TimedOut, id, e);
            return true;
        }
        false
    }

    /// The hold limit has passed since the approval.
    fn approval_expired(&self, e: &Entry, now: u64) -> bool {
        now.saturating_sub(e.decided_ms.unwrap_or(now)) > self.limit_ms
    }

    fn snapshot(&self, id: &ApprovalId, e: &Entry, now: u64) -> Status {
        let remaining = if e.state == State::Pending { (e.created_ms + self.limit_ms).saturating_sub(now) } else { 0 };
        Status {
            id: id.clone(),
            state: e.state,
            used: e.used,
            expired: e.state == State::Approved && !e.used && self.approval_expired(e, now),
            command: e.req.command.clone(),
            conversation: e.req.conversation.clone(),
            session: e.req.session.clone(),
            forced: e.req.forced,
            report: e.req.report.clone(),
            summary: e.summary.clone(),
            remaining: Duration::from_millis(remaining),
            measuring: e.measuring,
            limit: Duration::from_millis(self.limit_ms),
        }
    }

    /// Registers a hold (after the measurement, as the original starts its clock after
    /// `measureAll`) and returns its identifier. `exact_command` is the full command the approval
    /// is bound to; only its keyed digest is kept.
    pub fn hold(&self, req: HoldRequest, exact_command: &str) -> ApprovalId {
        self.insert(req, exact_command, None)
    }

    /// Registers a hold whose measurement is still running; `summary` stands for the report until
    /// [`Gate::set_report`] delivers it. The person can already see (and decide) the hold.
    pub fn hold_measuring(&self, req: HoldRequest, exact_command: &str, summary: &str) -> ApprovalId {
        self.insert(req, exact_command, Some(summary.to_string()))
    }

    fn insert(&self, req: HoldRequest, exact_command: &str, measuring: Option<String>) -> ApprovalId {
        let now = self.clock.now_ms();
        let digest = self.digest(exact_command);
        let mut inner = self.lock();
        let id = ApprovalId(format!("ap-{}-{:08x}", inner.next, (self.nonce ^ inner.next.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as u32));
        inner.next += 1;
        let (summary, measuring) = match measuring {
            Some(s) => (s, true),
            None => (req.report.summary_en(), false),
        };
        let entry = Entry { req, digest, summary, measuring, created_ms: now, decided_ms: None, state: State::Pending, used: false };
        self.emit(GateEventKind::Requested, &id, &entry);
        inner.entries.insert(id.clone(), entry);
        drop(inner);
        self.notify();
        id
    }

    /// Attaches the report of a hold registered with [`Gate::hold_measuring`] (in any state: a
    /// decision may come before the measurement ends). Returns `false` for an unknown id or a hold
    /// that already has its report.
    pub fn set_report(&self, id: &ApprovalId, report: Report) -> bool {
        let mut inner = self.lock();
        let Some(e) = inner.entries.get_mut(id) else { return false };
        if !e.measuring {
            return false;
        }
        e.summary = report.summary_en();
        e.req.report = report;
        e.measuring = false;
        self.emit(GateEventKind::Measured, id, e);
        drop(inner);
        self.notify();
        true
    }

    /// The approvals bound to exactly this command, conversation and session, newest first, in any
    /// state (a pending one past its limit is timed out first). For a caller that has no approval id:
    /// the local hook, which sees the agent repeat the same shell command, and a tool that answers a
    /// repeated call with the hold already waiting for it.
    pub fn matching(&self, exact_command: &str, conversation: &str, session: Option<&str>) -> Vec<Status> {
        self.expire_due();
        let now = self.clock.now_ms();
        let digest = self.digest(exact_command);
        let inner = self.lock();
        let mut v: Vec<(u64, Status)> = inner
            .entries
            .iter()
            .filter(|(_, e)| e.digest == digest && e.req.conversation == conversation && e.req.session.as_deref() == session)
            .map(|(id, e)| (e.created_ms, self.snapshot(id, e, now)))
            .collect();
        v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
        v.into_iter().map(|(_, s)| s).collect()
    }

    /// The person's decision. A decision after the limit is refused (the hold has timed out).
    pub fn decide(&self, id: &ApprovalId, decision: Decision) -> Result<State, DecideError> {
        let now = self.clock.now_ms();
        let mut inner = self.lock();
        let e = inner.entries.get_mut(id).ok_or(DecideError::NotFound)?;
        let expired = self.expire(id, e, now);
        let result = if e.state != State::Pending {
            Err(DecideError::AlreadyDecided(e.state))
        } else {
            let (state, kind) = match decision {
                Decision::Proceed => (State::Approved, GateEventKind::Approved),
                Decision::Cancel => (State::Cancelled, GateEventKind::Cancelled),
            };
            e.state = state;
            e.decided_ms = Some(now);
            self.emit(kind, id, e);
            Ok(state)
        };
        drop(inner);
        if expired || result.is_ok() {
            self.notify();
        }
        result
    }

    /// The current state (a pending approval past its limit becomes timed out here).
    pub fn status(&self, id: &ApprovalId) -> Option<Status> {
        let now = self.clock.now_ms();
        let mut inner = self.lock();
        let e = inner.entries.get_mut(id)?;
        let expired = self.expire(id, e, now);
        let s = self.snapshot(id, e, now);
        drop(inner);
        if expired {
            self.notify();
        }
        Some(s)
    }

    /// The second phase: waits until the approval is decided, its limit passes, or `max_wait` has
    /// passed, whichever comes first, and returns the state then (`None` for an unknown id).
    pub async fn wait(&self, id: &ApprovalId, max_wait: Duration) -> Option<Status> {
        let mut changes = self.changed.subscribe();
        let until = self.clock.now_ms().saturating_add(duration_ms(max_wait));
        loop {
            let status = self.status(id)?;
            if status.state != State::Pending {
                return Some(status);
            }
            let now = self.clock.now_ms();
            if now >= until {
                return Some(status);
            }
            // The first moment the hold counts as timed out is one millisecond after the limit.
            let timeout_at = now + duration_ms(status.remaining) + 1;
            let wake = until.min(timeout_at);
            tokio::select! {
                r = changes.changed() => {
                    if r.is_err() {
                        return self.status(id);
                    }
                }
                _ = self.clock.sleep_until(wake) => {}
            }
        }
    }

    /// Marks an approved command as run. Succeeds once, only for the exact command, conversation
    /// and session the approval was given for, and only within the hold limit after the approval.
    /// A mismatch does not use the approval up.
    pub fn redeem(&self, id: &ApprovalId, exact_command: &str, conversation: &str, session: Option<&str>) -> Result<(), RedeemError> {
        self.redeem_inner(id, exact_command, conversation, session, true)
    }

    /// What [`Gate::redeem`] would answer, without using the approval up and without an event. For a caller that
    /// has more to check before it runs the command (see [`Gate::withdraw`]).
    pub fn check_redeem(&self, id: &ApprovalId, exact_command: &str, conversation: &str, session: Option<&str>) -> Result<(), RedeemError> {
        self.redeem_inner(id, exact_command, conversation, session, false)
    }

    /// Ends an approved, unused approval without running it ([`State::Withdrawn`]); a later redemption is refused.
    /// Returns `false` for any other state.
    pub fn withdraw(&self, id: &ApprovalId) -> bool {
        let now = self.clock.now_ms();
        let mut inner = self.lock();
        let Some(e) = inner.entries.get_mut(id) else { return false };
        let done = e.state == State::Approved && !e.used;
        if done {
            e.state = State::Withdrawn;
            e.decided_ms = Some(now);
            self.emit(GateEventKind::Withdrawn, id, e);
        }
        drop(inner);
        if done {
            self.notify();
        }
        done
    }

    fn redeem_inner(&self, id: &ApprovalId, exact_command: &str, conversation: &str, session: Option<&str>, consume: bool) -> Result<(), RedeemError> {
        let now = self.clock.now_ms();
        let digest = self.digest(exact_command);
        let mut inner = self.lock();
        let e = inner.entries.get_mut(id).ok_or(RedeemError::NotFound)?;
        let expired = self.expire(id, e, now);
        let result = if e.state != State::Approved {
            Err(RedeemError::NotApproved(e.state))
        } else if e.used {
            Err(RedeemError::AlreadyUsed)
        } else if e.req.conversation != conversation {
            Err(RedeemError::Mismatch(Binding::Conversation))
        } else if e.req.session.as_deref() != session {
            Err(RedeemError::Mismatch(Binding::Session))
        } else if e.digest != digest {
            Err(RedeemError::Mismatch(Binding::Command))
        } else if self.approval_expired(e, now) {
            Err(RedeemError::Expired)
        } else if consume {
            e.used = true;
            self.emit(GateEventKind::Used, id, e);
            Ok(())
        } else {
            Ok(())
        };
        drop(inner);
        if expired || (consume && result.is_ok()) {
            self.notify();
        }
        result
    }

    /// Times out every pending approval past its limit (for the caller's timer, so the timed-out
    /// event is written even when nobody asks). Returns how many changed.
    pub fn expire_due(&self) -> usize {
        let now = self.clock.now_ms();
        let mut inner = self.lock();
        let mut n = 0;
        for (id, e) in inner.entries.iter_mut() {
            if self.expire(id, e, now) {
                n += 1;
            }
        }
        drop(inner);
        if n > 0 {
            self.notify();
        }
        n
    }

    /// Pending approvals (for the window), oldest first.
    pub fn pending(&self) -> Vec<Status> {
        self.expire_due();
        let now = self.clock.now_ms();
        let inner = self.lock();
        let mut v: Vec<(u64, Status)> = inner.entries.iter().filter(|(_, e)| e.state == State::Pending).map(|(id, e)| (e.created_ms, self.snapshot(id, e, now))).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
        v.into_iter().map(|(_, s)| s).collect()
    }

    /// The approvals that no longer wait (decided, timed out or withdrawn), the latest first, at most `max`.
    pub fn ended(&self, max: usize) -> Vec<Status> {
        self.expire_due();
        let now = self.clock.now_ms();
        let inner = self.lock();
        let mut v: Vec<(u64, u64, &ApprovalId, &Entry)> =
            inner.entries.iter().filter(|(_, e)| e.state != State::Pending).map(|(id, e)| (e.decided_ms.unwrap_or(now), e.created_ms, id, e)).collect();
        v.sort_by(|a, b| (b.0, b.1, b.2).cmp(&(a.0, a.1, a.2)));
        v.into_iter().take(max).map(|(_, _, id, e)| self.snapshot(id, e, now)).collect()
    }

    /// Forgets decided approvals older than `keep` (counted from the decision).
    pub fn prune(&self, keep: Duration) -> usize {
        let now = self.clock.now_ms();
        let keep = duration_ms(keep);
        let mut inner = self.lock();
        let before = inner.entries.len();
        inner.entries.retain(|_, e| e.state == State::Pending || now.saturating_sub(e.decided_ms.unwrap_or(now)) <= keep);
        before - inner.entries.len()
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}
