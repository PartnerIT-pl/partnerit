//! Session leases: one conversation at a time on a session (terminal, RDP or VNC).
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

/// The session is held by another conversation. Nothing may be sent to the session.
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
        }
    }
}

impl std::error::Error for LeaseError {}

/// Whether the human has approved taking over an active lease. Asking is the caller's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    Granted,
    NotGranted,
}

/// Result of a successful [`Leases::acquire`] or [`Leases::takeover`].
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
}

/// The description for agents (tool results are English): `free`, `this conversation`,
/// `other conversation(<id8>, idle=Ns)`. The sessions panel uses the data and the catalogue instead.
impl fmt::Display for LeaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Free => f.write_str("free"),
            Self::ThisConversation => f.write_str("this conversation"),
            Self::OtherConversation { holder, idle_secs } => {
                write!(f, "other conversation({holder}, idle={idle_secs}s)")
            }
        }
    }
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

/// Leases of all sessions of one kind (or all kinds, when `K` distinguishes them).
pub struct Leases<K, C = SystemClock> {
    ttl: Duration,
    clock: C,
    entries: Mutex<HashMap<K, Entry>>,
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
        Self { ttl, clock, entries: Mutex::new(HashMap::new()) }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<K, Entry>> {
        // Every operation leaves the table consistent, so a poisoned lock is safe to use.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Take or renew the lease for `who` (`lease_acquire`). `reservation` keeps the lease active for that
    /// long without further calls (a running command); it is raised to the time-to-live when shorter. Use
    /// `Duration::ZERO` for "just renew".
    ///
    /// Granted when the session has no recorded holder, when `who` is the holder, or when the holder's lease
    /// has expired or was released. Refused with [`LeaseError::HeldByOther`] while another conversation's lease
    /// is active. `baseline` is recorded only when `who` becomes the holder; a renewal keeps the old one.
    pub fn acquire(
        &self,
        key: &K,
        who: &ConversationId,
        reservation: Duration,
        baseline: u64,
    ) -> Result<Acquired, LeaseError> {
        let mut entries = self.lock();
        let now = self.clock.now();
        let until = now + reservation.max(self.ttl);
        self.take(&mut entries, key, who, until, baseline, now, Consent::NotGranted)
    }

    /// Take the lease even from an active holder, when `consent` is [`Consent::Granted`] (`cmd_takeover`).
    /// The lease is then active for the time-to-live. Without consent this is exactly a refused or an ordinary
    /// `acquire`: an active holder keeps the session and the error is [`LeaseError::HeldByOther`].
    pub fn takeover(
        &self,
        key: &K,
        who: &ConversationId,
        consent: Consent,
        baseline: u64,
    ) -> Result<Acquired, LeaseError> {
        let mut entries = self.lock();
        let now = self.clock.now();
        self.take(&mut entries, key, who, now + self.ttl, baseline, now, consent)
    }

    #[allow(clippy::too_many_arguments)]
    fn take(
        &self,
        entries: &mut HashMap<K, Entry>,
        key: &K,
        who: &ConversationId,
        until: Timestamp,
        baseline: u64,
        now: Timestamp,
        consent: Consent,
    ) -> Result<Acquired, LeaseError> {
        let mut forced = false;
        let mut previous_holder = None;
        match entries.get_mut(key) {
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
                entries.insert(key.clone(), Entry { owner: who.clone(), until, previous: None, baseline });
            }
        }
        Ok(Acquired { previous_holder, forced })
    }

    /// Refuse when another conversation's lease is active, without taking or renewing anything (the check
    /// `status` makes before it touches the session).
    pub fn check(&self, key: &K, who: &ConversationId) -> Result<(), LeaseError> {
        let entries = self.lock();
        let now = self.clock.now();
        match entries.get(key) {
            Some(e) if e.owner != *who && Self::is_active(e, now) => Err(self.busy(e, who, now)),
            _ => Ok(()),
        }
    }

    /// Give the session up (`cmd_release`): only the recorded holder can. The record stays, expired, so the
    /// next conversation learns it took over from this one.
    pub fn release(&self, key: &K, who: &ConversationId) -> ReleaseOutcome {
        let mut entries = self.lock();
        match entries.get_mut(key) {
            Some(e) if e.owner == *who => {
                e.until = Timestamp::ZERO;
                ReleaseOutcome::Released
            }
            _ => {
                let now = self.clock.now();
                ReleaseOutcome::NotHolder { state: self.describe_in(&entries, key, who, now) }
            }
        }
    }

    /// The command that reserved the session has ended: idle time counts from now (`lease_on_exit`). Does
    /// nothing unless `who` is the recorded holder.
    pub fn end_reservation(&self, key: &K, who: &ConversationId) {
        let mut entries = self.lock();
        let now = self.clock.now();
        if let Some(e) = entries.get_mut(key).filter(|e| e.owner == *who) {
            e.until = now + self.ttl;
        }
    }

    /// The holder whose lease is still active (`lease_info`); `None` when the session is free.
    pub fn holder(&self, key: &K) -> Option<HolderInfo> {
        let entries = self.lock();
        let now = self.clock.now();
        entries
            .get(key)
            .filter(|e| Self::is_active(e, now))
            .map(|e| HolderInfo { holder: e.owner.clone(), idle_secs: self.idle_secs(e, now) })
    }

    fn describe_in(
        &self,
        entries: &HashMap<K, Entry>,
        key: &K,
        who: &ConversationId,
        now: Timestamp,
    ) -> LeaseState {
        match entries.get(key).filter(|e| Self::is_active(e, now)) {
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
        let entries = self.lock();
        let now = self.clock.now();
        self.describe_in(&entries, key, who, now)
    }

    /// The baseline recorded when `who` took the session; `None` when `who` is not the recorded holder (the
    /// original shows a conversation nothing from before it took the session, and nothing to anyone else).
    pub fn baseline(&self, key: &K, who: &ConversationId) -> Option<u64> {
        self.lock().get(key).filter(|e| e.owner == *who).map(|e| e.baseline)
    }

    /// Drop the record of a session that no longer exists.
    pub fn forget(&self, key: &K) {
        self.lock().remove(key);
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
                let LeaseError::HeldByOther { holder, .. } = e;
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
}
