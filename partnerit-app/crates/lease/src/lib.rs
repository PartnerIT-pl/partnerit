//! Session leases: one conversation at a time on a session (terminal, RDP, VNC or web), and the person's custody of
//! the sessions the person opened.
//!
//! Port of the lease mechanism of `tmux.sh:404-538`, `1675-1701` and `rdp.sh:496-630`. Every operation on a
//! session's content acquires or renews the lease in the name of one conversation. While another conversation's
//! lease is active the request is refused with [`LeaseError::HeldByOther`] and nothing reaches the session. The
//! lease ends when its holder releases it, when it has been idle for the time-to-live (default 120 s), or when
//! the human approves a takeover.
//!
//! Deliberate differences from the original:
//! - State lives in memory behind a `Mutex`, not in a file under `flock`: one application process serves all
//!   conversations, and closing the application ends every session, so nothing needs to survive a restart. For
//!   the same reason the original's binding of a lease to one *instance* of a session (`#{session_created}`)
//!   is replaced by [`Leases::forget`], which the owner of the session calls when the session ends.
//! - Time comes from an injected [`Clock`], so expiry can be tested without sleeping.
//! - Errors are typed values, not exit codes and not text. The original's code 10 is kept as [`BUSY_CODE`]
//!   because the tools report it to agents. Message text lives in the catalogue (`session.held_by_other_agent`,
//!   `session.held_by_agent`), not here.
//! - The original's `lease_try` and `lease_acquire` differ only in what the caller does on refusal (return 1 or
//!   exit 10), so there is one [`Leases::acquire`] returning a `Result`.
//! - The takeover consent is an argument ([`Consent`]); the original's `takeover` command never asked, its
//!   caller was the agent told to ask. Asking the human is the caller's job.
//! - The baseline (a pane line number in `tmux.sh`, none in `rdp.sh`) is supplied by the caller as a number,
//!   since this crate cannot read a pane.
//! - The person's custody (design job-w646.1, section 6.1 (c); owner's decisions of 2026-12-15) has no counterpart in
//!   the original, whose leases belong only to conversations. A session the person opened from the window carries a
//!   person hold beside its lease: no conversation acts in it, also not to read it, until the person grants that
//!   conversation's request ([`Leases::request`], [`Leases::hand_over`]). The delegate's lease does not pass to another
//!   conversation after the idle time; the session returns to the person when the delegate releases it, its
//!   conversation ends, or the person takes it back ([`Leases::take_back`]).

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use partnerit_identity::{ConversationId, IdentityError};

/// Exit code of the original drivers for "the session is held by another conversation". Tools report it to
/// agents, so it stays a documented constant.
pub const BUSY_CODE: i32 = 10;

/// Default idle time after which a lease may be taken by another conversation (`SESJA_WYGASA_PO`, 120 s).
pub const DEFAULT_TTL: Duration = Duration::from_secs(120);

/// A point on a monotonic time line, measured from an arbitrary fixed origin.
pub type Timestamp = Duration;

/// Source of time. Injected so tests can move time without sleeping.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// The real clock: monotonic time since the clock was created.
#[derive(Debug)]
pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        self.0.elapsed()
    }
}

/// A clock that only moves when told to. Shared by clones, so a test keeps one handle and gives another to
/// [`Leases`].
#[derive(Debug, Clone, Default)]
pub struct ManualClock(std::sync::Arc<Mutex<Timestamp>>);

impl ManualClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn advance(&self, by: Duration) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The session may not be used by the requesting conversation. Nothing may be sent to the session, and nothing may be
/// read from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    HeldByOther {
        /// First 8 characters of the holder's identifier (what the original shows).
        holder: String,
        /// Seconds since the holder's last activity (0 while its command's reservation runs).
        idle_secs: u64,
        /// The requester held the session before and lost it to `holder` (the original's
        /// "this conversation LOST the session" message, catalogue key `session.held_by_agent`).
        requester_lost_it: bool,
    },
    /// The session is in the person's custody (a person session, design job-w646.1 6.1) and the requester is not the
    /// conversation the person handed it to. No idle time frees it and no takeover moves it to another conversation:
    /// only the person's hand-over after the requester asked ([`Leases::request`], [`Leases::hand_over`]).
    HeldByPerson {
        /// The person who holds the session (the window's signed-in user). For the audit log and the window; the
        /// tools do not show it to agents.
        by: String,
        /// Seconds since the custody last changed (opened, handed over, taken back, returned). The design calls this
        /// field `idle_secs`; the library does not see the person's typing, so it reports the age of the custody.
        held_secs: u64,
        /// First 8 characters of the conversation the person handed the session to, when it is handed over.
        delegated_to: Option<String>,
        /// The person took the session back from the requester (design 7.6, "the person took … back").
        requester_lost_it: bool,
    },
}

impl LeaseError {
    /// The original's exit code for this error.
    pub fn code(&self) -> i32 {
        BUSY_CODE
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeldByOther { holder, idle_secs, .. } => {
                write!(f, "session held by another conversation ({holder}, idle {idle_secs}s)")
            }
            Self::HeldByPerson { requester_lost_it: true, .. } => {
                f.write_str("the person took the session back from this conversation")
            }
            Self::HeldByPerson { delegated_to: Some(d), .. } => {
                write!(f, "the person's session, handed to another conversation ({d})")
            }
            Self::HeldByPerson { .. } => f.write_str("the person's session"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// A change of the person's custody that cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyError {
    /// The session has no person hold: an agent session, or a session that has ended.
    NoHold,
    /// [`Leases::hand_over`] for a conversation that has no open request: the owner's decision (2026-12-15) is that a
    /// hand-over always starts with the agent's request, never with the person.
    NotRequested,
    /// [`Leases::request`] from a conversation whose earlier request is still open.
    RequestOpen,
    /// The session is already handed to a conversation (`to`, its first 8 characters); `to_requester` when that is
    /// the caller itself. The person takes it back before handing it to another conversation.
    Delegated { to: String, to_requester: bool },
    /// [`Leases::take_back`] of a session that is not handed over.
    NotDelegated,
    /// [`Leases::hold_for_person`] on a session whose lease another conversation holds.
    Lease(LeaseError),
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHold => f.write_str("the session is not the person's"),
            Self::NotRequested => f.write_str("the conversation has not asked for the session"),
            Self::RequestOpen => f.write_str("the conversation's request for the session is still open"),
            Self::Delegated { to_requester: true, .. } => f.write_str("the session is already handed to this conversation"),
            Self::Delegated { to, .. } => write!(f, "the session is handed to another conversation ({to})"),
            Self::NotDelegated => f.write_str("the session is not handed over"),
            Self::Lease(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CustodyError {}

/// Whether the human has approved taking over an active lease. Asking is the caller's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    Granted,
    NotGranted,
}

/// Result of a successful [`Leases::acquire`], [`Leases::takeover`] or [`Leases::hand_over`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acquired {
    /// The other conversation that was recorded as the holder (it released, expired, or was taken from).
    /// `None` when the session was new to the lease table or already ours. The caller warns the new holder
    /// that the shell state may have been changed by that conversation.
    pub previous_holder: Option<ConversationId>,
    /// The lease was taken from a conversation whose lease was still active, with the human's consent.
    /// Only `takeover` can set it; the caller writes it to the audit log.
    pub forced: bool,
}

/// Outcome of [`Leases::release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseOutcome {
    Released,
    /// The caller was the conversation the person handed the session to: the session is back in the person's custody
    /// (design 6.1, `session_returned`).
    ReturnedToPerson,
    /// The caller is not the recorded holder; nothing changed.
    NotHolder { state: LeaseState },
}

/// The active holder of a session's lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderInfo {
    pub holder: ConversationId,
    pub idle_secs: u64,
}

/// A session's lease as seen by one conversation (`lease_describe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseState {
    Free,
    ThisConversation,
    OtherConversation { holder: String, idle_secs: u64 },
    /// The person's session, not handed to this conversation; `delegated_to` names the conversation it is handed to.
    Person { delegated_to: Option<String> },
    /// The person's session, handed to this conversation (also while this conversation's lease is idle: nobody
    /// else can take it).
    DelegatedToThis,
}

impl LeaseState {
    /// This conversation may act in the session: it holds the lease, or the person handed the session to it.
    pub fn is_this_conversation(&self) -> bool {
        matches!(self, Self::ThisConversation | Self::DelegatedToThis)
    }
}

/// The description for agents (tool results are English): `free`, `this conversation`,
/// `other conversation(<id8>, idle=Ns)`, `the person's session`, `the person's session, handed to another
/// conversation(<id8>)`, `this conversation (handed over by the person)`. The sessions panel uses the data and the
/// catalogue instead.
impl fmt::Display for LeaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Free => f.write_str("free"),
            Self::ThisConversation => f.write_str("this conversation"),
            Self::OtherConversation { holder, idle_secs } => {
                write!(f, "other conversation({holder}, idle={idle_secs}s)")
            }
            Self::Person { delegated_to: None } => f.write_str("the person's session"),
            Self::Person { delegated_to: Some(d) } => {
                write!(f, "the person's session, handed to another conversation({d})")
            }
            Self::DelegatedToThis => f.write_str("this conversation (handed over by the person)"),
        }
    }
}

/// The person's custody of one session, as [`Leases::person_hold`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonHold {
    /// The person who holds the session.
    pub by: String,
    /// Seconds since the custody last changed (opened, handed over, taken back, returned). The design's `since` is a
    /// moment; the library's clock is monotonic and not the wall clock, so it reports the age.
    pub held_secs: u64,
    /// The conversation the person handed the session to, if any.
    pub delegate: Option<ConversationId>,
    /// Conversations that asked for the session and have not been answered, oldest first.
    pub requests: Vec<ConversationId>,
}

/// Lease record of one session (the fields of the original's `.dzierzawa-<session>` file).
#[derive(Debug, Clone)]
struct Entry {
    owner: ConversationId,
    /// Active until this moment: the last activity plus the time-to-live, or the end of a reservation made
    /// for a running command. `ZERO` after a release.
    until: Timestamp,
    /// The conversation that held the session before `owner`.
    previous: Option<ConversationId>,
    /// Caller's value recorded when `owner` took the session (a pane line in the original).
    baseline: u64,
}

/// The person's hold of one session (design 6.1 (c)). While it exists, only `delegate` may act in the session; its
/// lease entry is the ordinary [`Entry`], created by [`Leases::hand_over`] and removed when the session returns to the
/// person, so a later hand-over never inherits an older baseline.
#[derive(Debug, Clone)]
struct Hold {
    by: String,
    /// The moment of the last custody change.
    since: Timestamp,
    delegate: Option<ConversationId>,
    requests: Vec<ConversationId>,
    /// The last delegate the person took the session back from: its next call learns that it lost the session.
    taken_from: Option<ConversationId>,
}

/// Leases and person holds under one lock, so a custody change and a lease change are one step.
struct Table<K> {
    leases: HashMap<K, Entry>,
    holds: HashMap<K, Hold>,
}

/// Leases of all sessions of one kind (or all kinds, when `K` distinguishes them).
pub struct Leases<K, C = SystemClock> {
    ttl: Duration,
    clock: C,
    table: Mutex<Table<K>>,
}

impl<K: Eq + Hash + Clone> Leases<K, SystemClock> {
    pub fn new() -> Self {
        Self::with_clock(DEFAULT_TTL, SystemClock::new())
    }
}

impl<K: Eq + Hash + Clone> Default for Leases<K, SystemClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash + Clone, C: Clock> Leases<K, C> {
    pub fn with_clock(ttl: Duration, clock: C) -> Self {
        Self { ttl, clock, table: Mutex::new(Table { leases: HashMap::new(), holds: HashMap::new() }) }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table<K>> {
        // Every operation leaves the table consistent, so a poisoned lock is safe to use.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seconds idle: now minus `until - ttl` (`lease_idle`); 0 while a longer reservation has more than the ttl left.
    fn idle_secs(&self, e: &Entry, now: Timestamp) -> u64 {
        now.saturating_sub(e.until.saturating_sub(self.ttl)).as_secs()
    }

    fn is_active(e: &Entry, now: Timestamp) -> bool {
        e.until > now
    }

    fn busy(&self, e: &Entry, who: &ConversationId, now: Timestamp) -> LeaseError {
        LeaseError::HeldByOther {
            holder: e.owner.id8().to_owned(),
            idle_secs: self.idle_secs(e, now),
            requester_lost_it: e.previous.as_ref() == Some(who),
        }
    }

    fn held_by_person(h: &Hold, who: &ConversationId, now: Timestamp) -> LeaseError {
        LeaseError::HeldByPerson {
            by: h.by.clone(),
            held_secs: now.saturating_sub(h.since).as_secs(),
            delegated_to: h.delegate.as_ref().map(|d| d.id8().to_owned()),
            requester_lost_it: h.taken_from.as_ref() == Some(who),
        }
    }

    /// The refusal when the session is held by the person and `who` is not its delegate.
    fn person_refusal(t: &Table<K>, key: &K, who: &ConversationId, now: Timestamp) -> Option<LeaseError> {
        t.holds.get(key).filter(|h| h.delegate.as_ref() != Some(who)).map(|h| Self::held_by_person(h, who, now))
    }

    /// Take or renew the lease for `who` (`lease_acquire`). `reservation` keeps the lease active for that
    /// long without further calls (a running command); it is raised to the time-to-live when shorter. Use
    /// `Duration::ZERO` for "just renew".
    ///
    /// Granted when the session has no recorded holder, when `who` is the holder, or when the holder's lease
    /// has expired or was released. Refused with [`LeaseError::HeldByOther`] while another conversation's lease
    /// is active, and with [`LeaseError::HeldByPerson`] while the person holds the session and has not handed it to
    /// `who`. `baseline` is recorded only when `who` becomes the holder; a renewal keeps the old one.
    pub fn acquire(
        &self,
        key: &K,
        who: &ConversationId,
        reservation: Duration,
        baseline: u64,
    ) -> Result<Acquired, LeaseError> {
        let mut t = self.lock();
        let now = self.clock.now();
        let until = now + reservation.max(self.ttl);
        self.take(&mut t, key, who, until, baseline, now, Consent::NotGranted)
    }

    /// Take the lease even from an active holder, when `consent` is [`Consent::Granted`] (`cmd_takeover`).
    /// The lease is then active for the time-to-live. Without consent this is exactly a refused or an ordinary
    /// `acquire`: an active holder keeps the session and the error is [`LeaseError::HeldByOther`].
    ///
    /// A session in the person's custody is refused with [`LeaseError::HeldByPerson`] even with consent: the owner's
    /// decision (2026-12-15) is that a person session passes to a conversation only by [`Leases::hand_over`] after
    /// that conversation asked, never by the person's takeover.
    pub fn takeover(
        &self,
        key: &K,
        who: &ConversationId,
        consent: Consent,
        baseline: u64,
    ) -> Result<Acquired, LeaseError> {
        let mut t = self.lock();
        let now = self.clock.now();
        self.take(&mut t, key, who, now + self.ttl, baseline, now, consent)
    }

    #[allow(clippy::too_many_arguments)]
    fn take(
        &self,
        t: &mut Table<K>,
        key: &K,
        who: &ConversationId,
        until: Timestamp,
        baseline: u64,
        now: Timestamp,
        consent: Consent,
    ) -> Result<Acquired, LeaseError> {
        if let Some(e) = Self::person_refusal(t, key, who, now) {
            return Err(e);
        }
        let mut forced = false;
        let mut previous_holder = None;
        match t.leases.get_mut(key) {
            Some(e) if e.owner == *who => {
                // Same holder (also after its own release or expiry): renew; since, previous and baseline stay.
                e.until = until;
            }
            Some(e) => {
                if Self::is_active(e, now) {
                    if consent != Consent::Granted {
                        return Err(self.busy(e, who, now));
                    }
                    forced = true;
                }
                previous_holder = Some(e.owner.clone());
                *e = Entry { owner: who.clone(), until, previous: previous_holder.clone(), baseline };
            }
            None => {
                t.leases.insert(key.clone(), Entry { owner: who.clone(), until, previous: None, baseline });
            }
        }
        Ok(Acquired { previous_holder, forced })
    }

    /// Refuse when another conversation's lease is active, or when the person holds the session and has not handed
    /// it to `who`, without taking or renewing anything (the check `status` makes before it touches the session).
    pub fn check(&self, key: &K, who: &ConversationId) -> Result<(), LeaseError> {
        let t = self.lock();
        let now = self.clock.now();
        if let Some(e) = Self::person_refusal(&t, key, who, now) {
            return Err(e);
        }
        match t.leases.get(key) {
            Some(e) if e.owner != *who && Self::is_active(e, now) => Err(self.busy(e, who, now)),
            _ => Ok(()),
        }
    }

    /// Give the session up (`cmd_release`): only the recorded holder can. The record stays, expired, so the
    /// next conversation learns it took over from this one. When `who` is the conversation the person handed the
    /// session to, the session returns to the person instead ([`ReleaseOutcome::ReturnedToPerson`]).
    pub fn release(&self, key: &K, who: &ConversationId) -> ReleaseOutcome {
        let mut t = self.lock();
        let now = self.clock.now();
        if let Some(h) = t.holds.get(key) {
            if h.delegate.as_ref() == Some(who) {
                Self::return_in(&mut t, key, now);
                return ReleaseOutcome::ReturnedToPerson;
            }
            return ReleaseOutcome::NotHolder { state: self.describe_in(&t, key, who, now) };
        }
        match t.leases.get_mut(key) {
            Some(e) if e.owner == *who => {
                e.until = Timestamp::ZERO;
                ReleaseOutcome::Released
            }
            _ => ReleaseOutcome::NotHolder { state: self.describe_in(&t, key, who, now) },
        }
    }

    /// One of `who`'s commands has ended while others still reserve the session: the lease lasts as long as they do. Only
    /// for a lease `who` still has: the end of a command never takes a session that was released, taken over or taken back
    /// in the meantime.
    pub fn shorten(&self, key: &K, who: &ConversationId, reservation: Duration) {
        let mut t = self.lock();
        let now = self.clock.now();
        if Self::person_refusal(&t, key, who, now).is_some() {
            return;
        }
        if let Some(e) = t.leases.get_mut(key).filter(|e| e.owner == *who && Self::is_active(e, now)) {
            e.until = now + reservation.max(self.ttl);
        }
    }

    /// The command that reserved the session has ended: idle time counts from now (`lease_on_exit`). Does
    /// nothing unless `who` is the recorded holder (and, for a person session, its delegate).
    pub fn end_reservation(&self, key: &K, who: &ConversationId) {
        let mut t = self.lock();
        let now = self.clock.now();
        if Self::person_refusal(&t, key, who, now).is_some() {
            return;
        }
        if let Some(e) = t.leases.get_mut(key).filter(|e| e.owner == *who) {
            e.until = now + self.ttl;
        }
    }

    /// The holder whose lease is still active (`lease_info`); `None` when the session is free. For a person session:
    /// its delegate while the delegate's lease is active (the person's custody is [`Leases::person_hold`]).
    pub fn holder(&self, key: &K) -> Option<HolderInfo> {
        let t = self.lock();
        let now = self.clock.now();
        let delegate = t.holds.get(key).map(|h| h.delegate.as_ref());
        t.leases
            .get(key)
            .filter(|e| Self::is_active(e, now))
            .filter(|e| delegate.is_none_or(|d| d == Some(&e.owner)))
            .map(|e| HolderInfo { holder: e.owner.clone(), idle_secs: self.idle_secs(e, now) })
    }

    fn describe_in(&self, t: &Table<K>, key: &K, who: &ConversationId, now: Timestamp) -> LeaseState {
        if let Some(h) = t.holds.get(key) {
            return match &h.delegate {
                Some(d) if d == who => LeaseState::DelegatedToThis,
                d => LeaseState::Person { delegated_to: d.as_ref().map(|d| d.id8().to_owned()) },
            };
        }
        match t.leases.get(key).filter(|e| Self::is_active(e, now)) {
            None => LeaseState::Free,
            Some(e) if e.owner == *who => LeaseState::ThisConversation,
            Some(e) => LeaseState::OtherConversation {
                holder: e.owner.id8().to_owned(),
                idle_secs: self.idle_secs(e, now),
            },
        }
    }

    /// The state of the lease from `who`'s point of view (`lease_describe`).
    pub fn describe(&self, key: &K, who: &ConversationId) -> LeaseState {
        let t = self.lock();
        let now = self.clock.now();
        self.describe_in(&t, key, who, now)
    }

    /// The baseline recorded when `who` took the session; `None` when `who` is not the recorded holder (the
    /// original shows a conversation nothing from before it took the session, and nothing to anyone else). For a
    /// person session, only its delegate has one: the baseline of the hand-over.
    pub fn baseline(&self, key: &K, who: &ConversationId) -> Option<u64> {
        let t = self.lock();
        if t.holds.get(key).is_some_and(|h| h.delegate.as_ref() != Some(who)) {
            return None;
        }
        t.leases.get(key).filter(|e| e.owner == *who).map(|e| e.baseline)
    }

    /// Drop the record of a session that no longer exists (its lease and its person hold).
    pub fn forget(&self, key: &K) {
        let mut t = self.lock();
        t.leases.remove(key);
        t.holds.remove(key);
    }

    // ---- the person's custody (design job-w646.1, 6.1 and 7; owner's decisions 2026-12-15)
    //
    // Deliberate difference from the original: the harness knows only conversations (`tmux.sh:404-538`), and a
    // person's own tmux session is never adopted. Here the person holds sessions in the lease table itself. A session
    // the person handed over does not pass to another conversation after the idle time (the owner's decision 10): it
    // stays with its delegate until the delegate releases it, its conversation ends, or the person takes it back.

    /// Put a new session in the person's custody (a person session is opened). `by` is the window's signed-in user.
    /// An existing hold is kept as it is. Refused with [`CustodyError::Lease`] while another conversation's lease of
    /// `key` is active; an expired or released lease record is dropped, so the person's session has no previous holder.
    pub fn hold_for_person(&self, key: &K, by: &str) -> Result<(), CustodyError> {
        let mut t = self.lock();
        let now = self.clock.now();
        if t.holds.contains_key(key) {
            return Ok(());
        }
        if let Some(e) = t.leases.get(key) {
            if Self::is_active(e, now) {
                return Err(CustodyError::Lease(LeaseError::HeldByOther {
                    holder: e.owner.id8().to_owned(),
                    idle_secs: self.idle_secs(e, now),
                    requester_lost_it: false,
                }));
            }
            t.leases.remove(key);
        }
        t.holds.insert(
            key.clone(),
            Hold { by: by.to_owned(), since: now, delegate: None, requests: Vec::new(), taken_from: None },
        );
        Ok(())
    }

    /// `who` asks for the person's session (the tool `session_request`): the request stays open until the person
    /// answers it ([`Leases::hand_over`]) or the caller withdraws it ([`Leases::withdraw_request`]: refused, timed out,
    /// not ready, the session or the conversation ended). Allowed while the session is handed to another
    /// conversation: the person decides.
    pub fn request(&self, key: &K, who: &ConversationId) -> Result<(), CustodyError> {
        let mut t = self.lock();
        let h = t.holds.get_mut(key).ok_or(CustodyError::NoHold)?;
        if h.delegate.as_ref() == Some(who) {
            return Err(CustodyError::Delegated { to: who.id8().to_owned(), to_requester: true });
        }
        if h.requests.contains(who) {
            return Err(CustodyError::RequestOpen);
        }
        h.requests.push(who.clone());
        Ok(())
    }

    /// Close `who`'s open request without a hand-over. Returns whether there was one.
    pub fn withdraw_request(&self, key: &K, who: &ConversationId) -> bool {
        let mut t = self.lock();
        let Some(h) = t.holds.get_mut(key) else { return false };
        let before = h.requests.len();
        h.requests.retain(|r| r != who);
        h.requests.len() != before
    }

    /// The person granted `who`'s open request: `who` becomes the session's delegate and gets a fresh lease with
    /// `baseline` (the cursor line after the readiness check, design 7.4), active for the time-to-live. The request is
    /// closed. Refused without an open request of `who` ([`CustodyError::NotRequested`]), and while the session is
    /// handed to a conversation ([`CustodyError::Delegated`]: the person takes it back first).
    ///
    /// Like `cmd_takeover`, the new holder starts at the given baseline; unlike it, the consent is the person's
    /// answer to the conversation's own request.
    pub fn hand_over(&self, key: &K, who: &ConversationId, baseline: u64) -> Result<Acquired, CustodyError> {
        let mut t = self.lock();
        let now = self.clock.now();
        let h = t.holds.get_mut(key).ok_or(CustodyError::NoHold)?;
        if let Some(d) = &h.delegate {
            return Err(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who });
        }
        if !h.requests.contains(who) {
            return Err(CustodyError::NotRequested);
        }
        h.requests.retain(|r| r != who);
        h.delegate = Some(who.clone());
        h.since = now;
        if h.taken_from.as_ref() == Some(who) {
            h.taken_from = None;
        }
        // Always a new record: a renewal would keep an older baseline (hand over, take back, the person types, hand
        // over again to the same conversation).
        t.leases.insert(key.clone(), Entry { owner: who.clone(), until: now + self.ttl, previous: None, baseline });
        Ok(Acquired { previous_holder: None, forced: false })
    }

    /// The person takes a handed-over session back (design 7.6): the delegate's lease ends, the session is in the
    /// person's custody again, and the former delegate's next call is refused with
    /// [`LeaseError::HeldByPerson`] and `requester_lost_it`. Returns the former delegate.
    pub fn take_back(&self, key: &K, by: &str) -> Result<ConversationId, CustodyError> {
        let mut t = self.lock();
        let now = self.clock.now();
        let h = t.holds.get_mut(key).ok_or(CustodyError::NoHold)?;
        let former = h.delegate.take().ok_or(CustodyError::NotDelegated)?;
        h.by = by.to_owned();
        h.since = now;
        h.taken_from = Some(former.clone());
        t.leases.remove(key);
        Ok(former)
    }

    /// Whether the person took session `key` back from `who` (and has not handed it over again since): `who`'s next
    /// call is told so by [`LeaseError::HeldByPerson`] with `requester_lost_it`, also a call that names no session.
    pub fn taken_back_from(&self, key: &K, who: &ConversationId) -> bool {
        let t = self.lock();
        t.holds.get(key).is_some_and(|h| h.delegate.is_none() && h.taken_from.as_ref() == Some(who))
    }

    fn return_in(t: &mut Table<K>, key: &K, now: Timestamp) {
        if let Some(h) = t.holds.get_mut(key) {
            h.delegate = None;
            h.since = now;
        }
        t.leases.remove(key);
    }

    /// The session returns to the person when `who` is its delegate (the delegate released it; also what
    /// [`Leases::release`] does for the delegate). Returns whether it did.
    pub fn return_to_person(&self, key: &K, who: &ConversationId) -> bool {
        let mut t = self.lock();
        let now = self.clock.now();
        if t.holds.get(key).is_some_and(|h| h.delegate.as_ref() == Some(who)) {
            Self::return_in(&mut t, key, now);
            true
        } else {
            false
        }
    }

    /// `who`'s conversation ended: every session handed to it returns to the person, and its open requests are
    /// closed. Returns the keys of the sessions that returned.
    pub fn return_all(&self, who: &ConversationId) -> Vec<K> {
        let mut t = self.lock();
        let now = self.clock.now();
        let mut returned = Vec::new();
        for (k, h) in t.holds.iter_mut() {
            h.requests.retain(|r| r != who);
            if h.delegate.as_ref() == Some(who) {
                h.delegate = None;
                h.since = now;
                returned.push(k.clone());
            }
        }
        for k in &returned {
            t.leases.remove(k);
        }
        returned
    }

    /// The person's custody of `key`; `None` for a session the person does not hold (an agent session).
    pub fn person_hold(&self, key: &K) -> Option<PersonHold> {
        let t = self.lock();
        let now = self.clock.now();
        t.holds.get(key).map(|h| PersonHold {
            by: h.by.clone(),
            held_secs: now.saturating_sub(h.since).as_secs(),
            delegate: h.delegate.clone(),
            requests: h.requests.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    /// Stand-in for the three session kinds; the crate itself knows none of them.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    enum Key {
        Terminal(&'static str),
        Rdp(&'static str),
    }

    fn id(s: &str) -> ConversationId {
        ConversationId::external(s).unwrap()
    }

    fn setup() -> (Leases<Key, ManualClock>, ManualClock) {
        let clock = ManualClock::new();
        (Leases::with_clock(DEFAULT_TTL, clock.clone()), clock)
    }

    const NONE: Duration = Duration::ZERO;

    fn busy_holder(r: Result<Acquired, LeaseError>) -> String {
        match r {
            Err(e @ LeaseError::HeldByOther { .. }) => {
                assert_eq!(e.code(), BUSY_CODE);
                let LeaseError::HeldByOther { holder, .. } = e else { unreachable!() };
                holder
            }
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    // Port of test_tmux_lease_separates_harnesses_and_claude / test_rdp_lease_and_logs_with_same_id_prefix.
    fn separates_conversations(key: Key) {
        let (leases, _) = setup();
        let a = id("sameprefix-agent-a");
        let b = id("sameprefix-agent-b");
        let c = ConversationId::native("claude-session").unwrap();
        assert!(leases.acquire(&key, &a, NONE, 0).is_ok());
        assert_eq!(busy_holder(leases.acquire(&key, &b, NONE, 0)), "samepref");
        assert_eq!(busy_holder(leases.acquire(&key, &c, NONE, 0)), "samepref");
        assert!(leases.check(&key, &b).is_err());
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::Released);
        assert!(leases.acquire(&key, &b, NONE, 0).is_ok());
        assert_eq!(busy_holder(leases.acquire(&key, &a, NONE, 0)), "samepref");
        // The third conversation is refused as well.
        assert!(leases.acquire(&key, &c, NONE, 0).is_err());
    }

    #[test]
    fn terminal_lease_separates_conversations() {
        separates_conversations(Key::Terminal("ai-test"));
    }

    #[test]
    fn rdp_lease_separates_conversations() {
        separates_conversations(Key::Rdp("ai-test"));
    }

    #[test]
    fn sessions_are_independent() {
        let (leases, _) = setup();
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&Key::Terminal("one"), &a, NONE, 0).unwrap();
        assert!(leases.acquire(&Key::Terminal("two"), &b, NONE, 0).is_ok());
        assert!(leases.acquire(&Key::Rdp("one"), &b, NONE, 0).is_ok());
    }

    #[test]
    fn the_end_of_a_command_takes_nothing() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        let long = Duration::from_secs(600);
        leases.acquire(&key, &a, long, 0).unwrap();
        leases.shorten(&key, &a, NONE);
        clock.advance(Duration::from_secs(121));
        assert_eq!(leases.describe(&key, &a), LeaseState::Free, "shorter than it was");
        leases.shorten(&key, &a, long);
        assert_eq!(leases.describe(&key, &a), LeaseState::Free, "expired");
        leases.acquire(&key, &a, NONE, 0).unwrap();
        leases.release(&key, &a);
        leases.shorten(&key, &a, long);
        assert_eq!(leases.describe(&key, &a), LeaseState::Free, "released");
        leases.takeover(&key, &b, Consent::Granted, 0).unwrap();
        clock.advance(Duration::from_secs(121));
        leases.shorten(&key, &a, long);
        assert_eq!(leases.describe(&key, &b), LeaseState::Free, "the other's lease ran out: the session is nobody's");
    }

    #[test]
    fn idle_lease_expires_and_is_taken_over_with_a_note() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, NONE, 0).unwrap();
        clock.advance(Duration::from_secs(119));
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
        // A renewal restarts the idle time.
        leases.acquire(&key, &a, NONE, 0).unwrap();
        clock.advance(Duration::from_secs(119));
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
        clock.advance(Duration::from_secs(1));
        let got = leases.acquire(&key, &b, NONE, 0).unwrap();
        assert_eq!(got, Acquired { previous_holder: Some(a.clone()), forced: false });
        // The old holder now learns that it lost the session, and to whom.
        let err = leases.acquire(&key, &a, NONE, 0).unwrap_err();
        assert_eq!(
            err,
            LeaseError::HeldByOther { holder: "conversa".into(), idle_secs: 0, requester_lost_it: true }
        );
    }

    #[test]
    fn idle_seconds_are_reported_and_reservation_extends_the_lease() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, Duration::from_secs(600), 0).unwrap();
        clock.advance(Duration::from_secs(100));
        // Running command: the holder is not idle while the reservation is longer than the ttl ...
        assert_eq!(leases.holder(&key).unwrap().idle_secs, 0);
        // ... and, as in the original formula, idle time counts from `until - ttl`.
        clock.advance(Duration::from_secs(400));
        assert_eq!(leases.holder(&key).unwrap().idle_secs, 20);
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
        clock.advance(Duration::from_secs(99));
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
        clock.advance(Duration::from_secs(1));
        assert!(leases.acquire(&key, &b, NONE, 0).is_ok());

        // The command ends early: idle time counts from that moment.
        let (leases, clock) = setup();
        leases.acquire(&key, &a, Duration::from_secs(600), 0).unwrap();
        clock.advance(Duration::from_secs(10));
        leases.end_reservation(&key, &a);
        clock.advance(Duration::from_secs(30));
        assert_eq!(leases.holder(&key).unwrap().idle_secs, 30);
        assert_eq!(
            leases.acquire(&key, &b, NONE, 0).unwrap_err(),
            LeaseError::HeldByOther { holder: "conversa".into(), idle_secs: 30, requester_lost_it: false }
        );
        clock.advance(Duration::from_secs(90));
        assert!(leases.acquire(&key, &b, NONE, 0).is_ok());
    }

    #[test]
    fn short_reservation_is_raised_to_the_ttl() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, Duration::from_secs(5), 0).unwrap();
        clock.advance(Duration::from_secs(100));
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
    }

    #[test]
    fn end_reservation_by_a_non_holder_changes_nothing() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, Duration::from_secs(600), 0).unwrap();
        leases.end_reservation(&key, &b);
        clock.advance(Duration::from_secs(300));
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
    }

    #[test]
    fn release_is_only_by_the_holder() {
        let (leases, _) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        assert_eq!(
            leases.release(&key, &b),
            ReleaseOutcome::NotHolder { state: LeaseState::Free }
        );
        leases.acquire(&key, &a, NONE, 0).unwrap();
        assert_eq!(
            leases.release(&key, &b),
            ReleaseOutcome::NotHolder {
                state: LeaseState::OtherConversation { holder: "conversa".into(), idle_secs: 0 }
            }
        );
        // The lease is untouched.
        assert!(leases.acquire(&key, &b, NONE, 0).is_err());
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::Released);
        assert_eq!(leases.describe(&key, &a), LeaseState::Free);
        // The successor is told whom it follows.
        let got = leases.acquire(&key, &b, NONE, 0).unwrap();
        assert_eq!(got.previous_holder, Some(a));
    }

    #[test]
    fn takeover_needs_consent_and_records_whom_it_took_from() {
        let (leases, clock) = setup();
        let key = Key::Rdp("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, NONE, 7).unwrap();
        clock.advance(Duration::from_secs(10));

        let refused = leases.takeover(&key, &b, Consent::NotGranted, 9).unwrap_err();
        assert_eq!(refused.code(), BUSY_CODE);
        assert_eq!(leases.describe(&key, &a), LeaseState::ThisConversation);
        assert_eq!(leases.baseline(&key, &a), Some(7));

        let got = leases.takeover(&key, &b, Consent::Granted, 9).unwrap();
        assert_eq!(got, Acquired { previous_holder: Some(a.clone()), forced: true });
        assert_eq!(leases.describe(&key, &b), LeaseState::ThisConversation);
        assert_eq!(leases.baseline(&key, &b), Some(9));
        assert_eq!(leases.baseline(&key, &a), None);
        assert!(matches!(
            leases.acquire(&key, &a, NONE, 0),
            Err(LeaseError::HeldByOther { requester_lost_it: true, .. })
        ));
    }

    #[test]
    fn takeover_of_a_free_or_own_lease_is_not_forced_and_needs_no_consent() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        let got = leases.takeover(&key, &a, Consent::NotGranted, 1).unwrap();
        assert_eq!(got, Acquired { previous_holder: None, forced: false });
        leases.takeover(&key, &a, Consent::NotGranted, 2).unwrap();
        assert_eq!(leases.baseline(&key, &a), Some(1));
        // Expired lease of another conversation: free to take, not forced.
        clock.advance(DEFAULT_TTL);
        let got = leases.takeover(&key, &b, Consent::NotGranted, 3).unwrap();
        assert_eq!(got, Acquired { previous_holder: Some(a), forced: false });
    }

    #[test]
    fn baseline_is_kept_on_renewal_and_replaced_on_a_new_holder() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, NONE, 40).unwrap();
        leases.acquire(&key, &a, NONE, 55).unwrap();
        assert_eq!(leases.baseline(&key, &a), Some(40));
        // The same holder after its own release keeps it too.
        leases.release(&key, &a);
        leases.acquire(&key, &a, NONE, 60).unwrap();
        assert_eq!(leases.baseline(&key, &a), Some(40));
        assert_eq!(leases.baseline(&key, &b), None);
        clock.advance(DEFAULT_TTL);
        leases.acquire(&key, &b, NONE, 80).unwrap();
        assert_eq!(leases.baseline(&key, &b), Some(80));
    }

    #[test]
    fn describe_and_holder_for_the_sessions_panel() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        assert_eq!(leases.describe(&key, &a).to_string(), "free");
        assert!(leases.holder(&key).is_none());
        leases.acquire(&key, &a, NONE, 0).unwrap();
        clock.advance(Duration::from_secs(42));
        assert_eq!(leases.describe(&key, &a).to_string(), "this conversation");
        assert_eq!(leases.describe(&key, &b).to_string(), "other conversation(conversa, idle=42s)");
        assert_eq!(leases.holder(&key), Some(HolderInfo { holder: a.clone(), idle_secs: 42 }));
        clock.advance(Duration::from_secs(78));
        assert_eq!(leases.describe(&key, &b), LeaseState::Free);
    }

    #[test]
    fn check_does_not_take_or_renew() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        assert!(leases.check(&key, &b).is_ok());
        assert_eq!(leases.describe(&key, &b), LeaseState::Free);
        leases.acquire(&key, &a, NONE, 0).unwrap();
        clock.advance(Duration::from_secs(100));
        assert!(leases.check(&key, &a).is_ok());
        assert_eq!(leases.holder(&key).unwrap().idle_secs, 100);
    }

    #[test]
    fn forget_drops_the_record() {
        let (leases, _) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        leases.acquire(&key, &a, NONE, 0).unwrap();
        leases.forget(&key);
        let got = leases.acquire(&key, &b, NONE, 0).unwrap();
        assert_eq!(got.previous_holder, None);
    }

    #[test]
    fn concurrent_acquisition_ends_with_exactly_one_holder() {
        const THREADS: usize = 32;
        let leases = Arc::new(Leases::<Key>::new());
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|i| {
                let (leases, barrier) = (leases.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let who = ConversationId::external(&format!("conversation-{i:03}")).unwrap();
                    barrier.wait();
                    let ok = leases.acquire(&Key::Terminal("s"), &who, NONE, 0).is_ok();
                    (who, ok)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(_, ok)| *ok).collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(leases.holder(&Key::Terminal("s")).unwrap().holder, winners[0].0);
    }

    // ---- the person's custody (design job-w646.1, 6.1 and 12)

    fn person_refusal(r: Result<Acquired, LeaseError>) -> LeaseError {
        match r {
            Err(e @ LeaseError::HeldByPerson { .. }) => {
                assert_eq!(e.code(), BUSY_CODE);
                e
            }
            other => panic!("expected the person's refusal, got {other:?}"),
        }
    }

    fn held(leases: &Leases<Key, ManualClock>, key: &Key) {
        leases.hold_for_person(key, "alice").unwrap();
    }

    fn handed(leases: &Leases<Key, ManualClock>, key: &Key, who: &ConversationId, baseline: u64) {
        leases.request(key, who).unwrap();
        leases.hand_over(key, who, baseline).unwrap();
    }

    #[test]
    fn a_held_session_refuses_every_conversation_also_to_read_and_with_consent() {
        let (leases, clock) = setup();
        let key = Key::Terminal("user-web01");
        let a = id("conversation-a");
        held(&leases, &key);
        let e = person_refusal(leases.acquire(&key, &a, NONE, 0));
        assert_eq!(e, LeaseError::HeldByPerson { by: "alice".into(), held_secs: 0, delegated_to: None, requester_lost_it: false });
        assert_eq!(e.to_string(), "the person's session");
        assert!(matches!(leases.check(&key, &a), Err(LeaseError::HeldByPerson { .. })));
        // The panel's takeover with the person's consent does not hand a person session over (owner's decision 3).
        person_refusal(leases.takeover(&key, &a, Consent::Granted, 0));
        // No idle time frees it.
        clock.advance(DEFAULT_TTL * 10);
        assert!(matches!(
            leases.acquire(&key, &a, NONE, 0),
            Err(LeaseError::HeldByPerson { held_secs: 1200, .. })
        ));
        assert_eq!(leases.describe(&key, &a), LeaseState::Person { delegated_to: None });
        assert_eq!(leases.describe(&key, &a).to_string(), "the person's session");
        assert!(leases.holder(&key).is_none());
        assert_eq!(leases.baseline(&key, &a), None);
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::NotHolder { state: LeaseState::Person { delegated_to: None } });
    }

    #[test]
    fn a_hand_over_needs_the_conversations_own_request() {
        let (leases, _) = setup();
        let key = Key::Terminal("user-web01");
        let (a, b) = (id("conversation-a"), id("conversation-b"));
        assert_eq!(leases.request(&key, &a), Err(CustodyError::NoHold));
        assert_eq!(leases.hand_over(&key, &a, 0), Err(CustodyError::NoHold));
        held(&leases, &key);
        // The person cannot push the session to a conversation that did not ask (owner's decision 3).
        assert_eq!(leases.hand_over(&key, &a, 0), Err(CustodyError::NotRequested));
        leases.request(&key, &a).unwrap();
        assert_eq!(leases.request(&key, &a), Err(CustodyError::RequestOpen));
        leases.request(&key, &b).unwrap();
        assert_eq!(leases.person_hold(&key).unwrap().requests, vec![a.clone(), b.clone()]);
        // A refused or timed-out request is withdrawn; it cannot be granted afterwards.
        assert!(leases.withdraw_request(&key, &b));
        assert!(!leases.withdraw_request(&key, &b));
        assert_eq!(leases.hand_over(&key, &b, 0), Err(CustodyError::NotRequested));
        assert_eq!(leases.hand_over(&key, &a, 12), Ok(Acquired { previous_holder: None, forced: false }));
        let hold = leases.person_hold(&key).unwrap();
        assert_eq!((hold.by.as_str(), hold.delegate.as_ref(), hold.requests.len()), ("alice", Some(&a), 0));
        // Handed over already: to the same conversation, or to another one before the person takes it back.
        assert_eq!(
            leases.request(&key, &a),
            Err(CustodyError::Delegated { to: "conversa".into(), to_requester: true })
        );
        leases.request(&key, &b).unwrap();
        assert_eq!(
            leases.hand_over(&key, &b, 0),
            Err(CustodyError::Delegated { to: "conversa".into(), to_requester: false })
        );
    }

    #[test]
    fn the_delegate_works_as_a_holder_and_keeps_the_session_after_idling() {
        let (leases, clock) = setup();
        let key = Key::Terminal("user-web01");
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        held(&leases, &key);
        handed(&leases, &key, &a, 40);
        assert_eq!(leases.describe(&key, &a), LeaseState::DelegatedToThis);
        assert!(leases.describe(&key, &a).is_this_conversation());
        assert_eq!(leases.describe(&key, &a).to_string(), "this conversation (handed over by the person)");
        assert_eq!(leases.baseline(&key, &a), Some(40));
        assert_eq!(leases.holder(&key).unwrap().holder, a);
        // Renewal keeps the hand-over's baseline.
        assert_eq!(leases.acquire(&key, &a, NONE, 99), Ok(Acquired { previous_holder: None, forced: false }));
        assert_eq!(leases.baseline(&key, &a), Some(40));
        assert!(leases.check(&key, &a).is_ok());
        // Another conversation is refused with the person's state, naming the delegate.
        let e = person_refusal(leases.acquire(&key, &b, NONE, 0));
        assert!(matches!(&e, LeaseError::HeldByPerson { delegated_to: Some(d), requester_lost_it: false, .. } if d == "conversa"));
        assert_eq!(e.to_string(), "the person's session, handed to another conversation (conversa)");
        assert_eq!(leases.describe(&key, &b).to_string(), "the person's session, handed to another conversation(conversa)");
        // After the delegate's expiry nobody else takes it (owner's decision 10), and the delegate comes back.
        clock.advance(DEFAULT_TTL * 3);
        person_refusal(leases.acquire(&key, &b, NONE, 0));
        person_refusal(leases.takeover(&key, &b, Consent::Granted, 0));
        assert!(leases.holder(&key).is_none(), "the delegate's lease is idle");
        assert_eq!(leases.describe(&key, &a), LeaseState::DelegatedToThis);
        assert!(leases.acquire(&key, &a, NONE, 0).is_ok());
        assert_eq!(leases.baseline(&key, &a), Some(40));
        // The delegate's reservations work as for any holder.
        leases.acquire(&key, &a, Duration::from_secs(600), 0).unwrap();
        clock.advance(Duration::from_secs(300));
        assert_eq!(leases.holder(&key).unwrap().idle_secs, 0);
        leases.end_reservation(&key, &a);
        leases.end_reservation(&key, &b);
        assert_eq!(leases.holder(&key).unwrap().holder, a);
    }

    #[test]
    fn release_returns_the_session_to_the_person() {
        let (leases, clock) = setup();
        let key = Key::Rdp("user-win01");
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        held(&leases, &key);
        handed(&leases, &key, &a, 5);
        clock.advance(Duration::from_secs(30));
        assert_eq!(leases.person_hold(&key).unwrap().held_secs, 30);
        assert_eq!(
            leases.release(&key, &b),
            ReleaseOutcome::NotHolder { state: LeaseState::Person { delegated_to: Some("conversa".into()) } }
        );
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::ReturnedToPerson);
        let hold = leases.person_hold(&key).unwrap();
        assert_eq!((hold.delegate, hold.held_secs), (None, 0));
        // The former delegate is refused like anyone else; it released, so it did not "lose" the session.
        assert!(matches!(
            leases.acquire(&key, &a, NONE, 0),
            Err(LeaseError::HeldByPerson { requester_lost_it: false, delegated_to: None, .. })
        ));
        assert_eq!(leases.baseline(&key, &a), None);
        assert!(leases.holder(&key).is_none());
        // Releasing again changes nothing.
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::NotHolder { state: LeaseState::Person { delegated_to: None } });
        assert!(!leases.return_to_person(&key, &a));
    }

    #[test]
    fn take_back_tells_the_former_delegate_it_lost_the_session() {
        let (leases, _) = setup();
        let key = Key::Terminal("user-web01");
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        held(&leases, &key);
        assert_eq!(leases.take_back(&key, "alice"), Err(CustodyError::NotDelegated));
        assert_eq!(leases.take_back(&Key::Terminal("ai-x"), "alice"), Err(CustodyError::NoHold));
        handed(&leases, &key, &a, 5);
        assert_eq!(leases.take_back(&key, "alice"), Ok(a.clone()));
        let e = person_refusal(leases.acquire(&key, &a, NONE, 0));
        assert!(matches!(e, LeaseError::HeldByPerson { requester_lost_it: true, delegated_to: None, .. }));
        assert_eq!(e.to_string(), "the person took the session back from this conversation");
        assert!(matches!(leases.check(&key, &b), Err(LeaseError::HeldByPerson { requester_lost_it: false, .. })));
        assert_eq!(leases.describe(&key, &a), LeaseState::Person { delegated_to: None });
    }

    #[test]
    fn the_former_delegate_is_known_to_have_lost_the_session_until_it_is_handed_over_again() {
        let (leases, _) = setup();
        let key = Key::Terminal("user-web01");
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        held(&leases, &key);
        assert!(!leases.taken_back_from(&key, &a));
        handed(&leases, &key, &a, 5);
        assert!(!leases.taken_back_from(&key, &a), "handed over, not taken back");
        leases.take_back(&key, "alice").unwrap();
        assert!(leases.taken_back_from(&key, &a));
        assert!(!leases.taken_back_from(&key, &b));
        handed(&leases, &key, &a, 9);
        assert!(!leases.taken_back_from(&key, &a), "handed over again");
    }

    #[test]
    fn a_second_hand_over_starts_at_its_own_baseline() {
        let (leases, _) = setup();
        let key = Key::Terminal("user-web01");
        let a = id("conversation-a");
        held(&leases, &key);
        handed(&leases, &key, &a, 10);
        leases.take_back(&key, "alice").unwrap();
        // The person typed in between; the second hand-over to the same conversation must not inherit line 10.
        handed(&leases, &key, &a, 70);
        assert_eq!(leases.baseline(&key, &a), Some(70));
        // A hand-over clears the "took it back" mark of the conversation it goes to.
        assert_eq!(leases.release(&key, &a), ReleaseOutcome::ReturnedToPerson);
        assert!(matches!(leases.check(&key, &a), Err(LeaseError::HeldByPerson { requester_lost_it: false, .. })));
        handed(&leases, &key, &a, 90);
        assert_eq!(leases.baseline(&key, &a), Some(90));
    }

    #[test]
    fn operations_still_running_after_a_take_back_do_not_revive_the_lease() {
        let (leases, clock) = setup();
        let key = Key::Terminal("user-web01");
        let a = id("conversation-a");
        held(&leases, &key);
        handed(&leases, &key, &a, 1);
        leases.acquire(&key, &a, Duration::from_secs(600), 0).unwrap();
        leases.take_back(&key, "alice").unwrap();
        // What `LeaseBook::finish_op` does when a ticket is dropped: renew with the rest, or end the reservation.
        assert!(leases.acquire(&key, &a, Duration::from_secs(300), 0).is_err());
        leases.end_reservation(&key, &a);
        clock.advance(Duration::from_secs(5));
        assert_eq!(leases.describe(&key, &a), LeaseState::Person { delegated_to: None });
        assert!(leases.holder(&key).is_none());
        assert!(matches!(leases.check(&key, &a), Err(LeaseError::HeldByPerson { requester_lost_it: true, .. })));
    }

    #[test]
    fn the_end_of_a_conversation_returns_its_sessions_and_closes_its_requests() {
        let (leases, _) = setup();
        let (one, two, three) = (Key::Terminal("user-a"), Key::Rdp("user-b"), Key::Terminal("user-c"));
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        for k in [&one, &two, &three] {
            held(&leases, k);
        }
        handed(&leases, &one, &a, 0);
        handed(&leases, &two, &a, 0);
        handed(&leases, &three, &b, 0);
        leases.request(&three, &a).unwrap();
        let mut returned = leases.return_all(&a);
        returned.sort_by_key(|k| format!("{k:?}"));
        assert_eq!(returned, vec![two.clone(), one.clone()]);
        assert!(leases.person_hold(&one).unwrap().delegate.is_none());
        assert!(leases.person_hold(&three).unwrap().requests.is_empty());
        assert_eq!(leases.person_hold(&three).unwrap().delegate, Some(b.clone()));
        assert!(matches!(leases.check(&one, &a), Err(LeaseError::HeldByPerson { requester_lost_it: false, .. })));
        assert!(leases.return_all(&a).is_empty());
    }

    #[test]
    fn holding_a_new_session_and_forgetting_it() {
        let (leases, clock) = setup();
        let key = Key::Terminal("s");
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        leases.acquire(&key, &a, NONE, 0).unwrap();
        assert_eq!(
            leases.hold_for_person(&key, "alice"),
            Err(CustodyError::Lease(LeaseError::HeldByOther { holder: "conversa".into(), idle_secs: 0, requester_lost_it: false }))
        );
        assert!(leases.person_hold(&key).is_none());
        // An expired record is dropped: the person's session has no previous holder.
        clock.advance(DEFAULT_TTL);
        held(&leases, &key);
        // A second hold changes nothing.
        handed(&leases, &key, &b, 3);
        leases.hold_for_person(&key, "bob").unwrap();
        assert_eq!(leases.person_hold(&key).unwrap().delegate, Some(b.clone()));
        // The session ends: its hold goes with its lease.
        leases.forget(&key);
        assert!(leases.person_hold(&key).is_none());
        assert_eq!(leases.acquire(&key, &a, NONE, 0), Ok(Acquired { previous_holder: None, forced: false }));
    }

    #[test]
    fn agent_sessions_beside_a_person_session_are_unchanged() {
        let (leases, _) = setup();
        let (person, agent) = (Key::Terminal("user-web01"), Key::Terminal("ai-web01"));
        let (a, b) = (id("conversation-a"), id("other-conv-b"));
        held(&leases, &person);
        leases.acquire(&agent, &a, NONE, 0).unwrap();
        assert_eq!(leases.describe(&agent, &a), LeaseState::ThisConversation);
        assert!(matches!(leases.acquire(&agent, &b, NONE, 0), Err(LeaseError::HeldByOther { .. })));
        assert_eq!(leases.request(&agent, &b), Err(CustodyError::NoHold));
        assert!(leases.return_all(&a).is_empty());
        assert_eq!(leases.release(&agent, &a), ReleaseOutcome::Released);
    }
}
