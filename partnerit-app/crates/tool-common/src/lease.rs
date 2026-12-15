//! The lease bookkeeping of tool sessions: port of `lease_acquire` with the SSH layer's handling of concurrent calls of
//! one conversation (decision for the job-8vg.7 note). One conversation may run several tool calls at once (agents
//! issue parallel tool calls); the lease library sets `until = now + max(reservation, ttl)` on every renewal, so a short
//! call would shorten the reservation of a long one still in progress and the lease could expire under it. So this
//! keeps the conversation's operations in flight and always renews with the longest remaining reservation; when an
//! operation ends, the reservation becomes the longest of the remaining ones, or ends (`end_reservation`) when none is
//! left.
//!
//! Merged from the copies in `partnerit-ssh`'s manager, `partnerit-desktop-tools` and `partnerit-web-tools` (job-yd4.9 (2),
//! job-jmb). The texts for the agent (who holds the session, what a takeover means for the family) stay with the
//! family: [`LeaseBook::acquire`] returns the library's [`LeaseError`] and takes the takeover note as a closure.

use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use partnerit_lease::{Acquired, CustodyError, LeaseError, Leases, SystemClock};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What a session gives the lease bookkeeping.
pub trait LeaseCtx {
    /// The session's fixed id, the key of its lease.
    fn lease_id(&self) -> u64;
    /// The conversation now acting in the session (its audit records name it).
    fn set_actor(&self, who: &ConversationId);
    /// The audit context of the session's records.
    fn audit_context(&self) -> Context;
}

type Inflight = HashMap<(u64, ConversationId), Vec<(u64, Instant)>>;

/// The leases of one manager's sessions (keyed by the session's fixed id) and the operations in flight.
pub struct LeaseBook {
    leases: Leases<u64, SystemClock>,
    inflight: Mutex<Inflight>,
    next_op: AtomicU64,
    ttl: Duration,
}

/// A lease held for one operation: when it is dropped the reservation ends (`lease_on_exit`), or is shortened to the
/// longest one of this conversation's other operations still running.
pub struct Ticket<'a> {
    book: &'a LeaseBook,
    id: u64,
    who: ConversationId,
    op: u64,
    /// Remarks for the agent (a takeover of an idle session).
    pub notes: Vec<String>,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.book.finish_op(self.id, &self.who, self.op);
    }
}

impl LeaseBook {
    pub fn new(ttl: Duration) -> LeaseBook {
        LeaseBook { leases: Leases::with_clock(ttl, SystemClock::new()), inflight: Mutex::new(HashMap::new()), next_op: AtomicU64::new(1), ttl }
    }

    /// The lease library, for the calls that need no bookkeeping (`check`, `describe`, `holder`, `release`,
    /// `takeover`, `forget`).
    pub fn leases(&self) -> &Leases<u64, SystemClock> {
        &self.leases
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Takes or renews the lease of session `ctx` for `who` with `reservation`; `baseline` is recorded when `who`
    /// becomes the holder (the SSH tools: the terminal's position; the others: the session's input count). Writes
    /// `lease_acquired` when the conversation did not hold it, and `lease_taken_over` (with `takeover_note(previous
    /// holder)` for the agent) when another conversation held it before.
    pub fn acquire<'a, C: LeaseCtx + ?Sized>(
        &'a self,
        audit: &Writer,
        ctx: &C,
        who: &ConversationId,
        reservation: Duration,
        baseline: u64,
        takeover_note: impl FnOnce(&ConversationId) -> String,
    ) -> Result<Ticket<'a>, LeaseError> {
        let id = ctx.lease_id();
        let now = Instant::now();
        let mut inflight = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let ops = inflight.entry((id, who.clone())).or_default();
        let longest = ops.iter().map(|(_, d)| d.saturating_duration_since(now)).max().unwrap_or_default();
        let before = self.leases.describe(&id, who);
        match self.leases.acquire(&id, who, reservation.max(longest), baseline) {
            Err(e) => {
                // A refused first call leaves no empty entry behind (the web tools' copy did this; the others kept
                // an empty list until the conversation's next granted call).
                if ops.is_empty() {
                    inflight.remove(&(id, who.clone()));
                }
                Err(e)
            }
            Ok(acq) => {
                let op = self.next_op.fetch_add(1, Ordering::Relaxed);
                ops.push((op, now + reservation));
                drop(inflight);
                ctx.set_actor(who);
                let mut notes = Vec::new();
                // A delegate of a person session counts as the holder also while its lease is idle (nobody else can
                // take it), so its renewals are not recorded as new acquisitions.
                if !before.is_this_conversation() {
                    let _ = audit.append(&ctx.audit_context(), Event::LeaseAcquired {});
                    if let Some(prev) = &acq.previous_holder {
                        if prev != who {
                            let _ = audit.append(&ctx.audit_context(), Event::LeaseTakenOver { from: Some(prev.clone()) });
                            notes.push(takeover_note(prev));
                        }
                    }
                }
                Ok(Ticket { book: self, id, who: who.clone(), op, notes })
            }
        }
    }

    /// The person granted `who`'s request for the person session `ctx` (design job-w646.1, 7.3): the lease library's
    /// [`Leases::hand_over`] with `baseline` (the caller's position after its readiness check), then `who` becomes the
    /// session's actor. The family writes the audit record of the hand-over. A refused or still running operation of
    /// a former delegate cannot revive its lease: the library refuses it while the person holds the session.
    pub fn hand_over<C: LeaseCtx + ?Sized>(&self, ctx: &C, who: &ConversationId, baseline: u64) -> Result<Acquired, CustodyError> {
        let acq = self.leases.hand_over(&ctx.lease_id(), who, baseline)?;
        ctx.set_actor(who);
        Ok(acq)
    }

    fn finish_op(&self, id: u64, who: &ConversationId, op: u64) {
        let now = Instant::now();
        let mut inflight = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let key = (id, who.clone());
        let longest = match inflight.get_mut(&key) {
            Some(ops) => {
                ops.retain(|(o, _)| *o != op);
                ops.iter().map(|(_, d)| d.saturating_duration_since(now)).max()
            }
            None => None,
        };
        match longest {
            Some(rest) => {
                let _ = self.leases.acquire(&id, who, rest, 0);
            }
            None => {
                inflight.remove(&key);
                self.leases.end_reservation(&id, who);
            }
        }
    }

    /// The number of (session, conversation) pairs with bookkeeping, for tests.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inflight.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct Ctx {
        actor: StdMutex<Option<ConversationId>>,
    }

    impl LeaseCtx for Ctx {
        fn lease_id(&self) -> u64 {
            7
        }
        fn set_actor(&self, who: &ConversationId) {
            *self.actor.lock().unwrap() = Some(who.clone());
        }
        fn audit_context(&self) -> Context {
            Context::default()
        }
    }

    fn conv(s: &str) -> ConversationId {
        ConversationId::native(s).unwrap()
    }

    #[test]
    fn concurrent_calls_keep_the_longest_reservation_and_a_refusal_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Writer::open(
            dir.path().join("audit.jsonl"),
            partnerit_audit::WriterConfig { device_id: "device-test".into() },
            std::sync::Arc::new(partnerit_secrets::AuditRedactor),
            std::sync::Arc::new(partnerit_audit::SystemClock),
        )
        .unwrap();
        let book = LeaseBook::new(Duration::from_secs(1));
        let ctx = Ctx { actor: StdMutex::new(None) };
        let (a, b) = (conv("aaaaaaaa-0000-4000-8000-000000000001"), conv("bbbbbbbb-0000-4000-8000-000000000002"));
        let long = book.acquire(&audit, &ctx, &a, Duration::from_secs(600), 5, |_| String::new()).unwrap();
        assert_eq!(ctx.actor.lock().unwrap().as_ref(), Some(&a));
        assert_eq!(book.leases().baseline(&7, &a), Some(5));
        // A short call of the same conversation ends: the long reservation still holds the lease.
        drop(book.acquire(&audit, &ctx, &a, Duration::ZERO, 0, |_| String::new()).unwrap());
        let refused = book.acquire(&audit, &ctx, &b, Duration::ZERO, 0, |_| String::new());
        assert!(matches!(refused, Err(LeaseError::HeldByOther { .. })));
        assert_eq!(book.tracked(), 1, "the refused conversation left no bookkeeping");
        drop(long);
        assert_eq!(book.tracked(), 0);
    }

    #[test]
    fn a_person_session_passes_only_to_its_delegate_and_a_ticket_after_a_take_back_revives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Writer::open(
            &path,
            partnerit_audit::WriterConfig { device_id: "device-test".into() },
            std::sync::Arc::new(partnerit_secrets::AuditRedactor),
            std::sync::Arc::new(partnerit_audit::SystemClock),
        )
        .unwrap();
        let book = LeaseBook::new(Duration::from_secs(120));
        let ctx = Ctx { actor: StdMutex::new(None) };
        let (a, b) = (conv("aaaaaaaa-0000-4000-8000-000000000001"), conv("bbbbbbbb-0000-4000-8000-000000000002"));
        book.leases().hold_for_person(&7, "user-fake").unwrap();
        let refused = book.acquire(&audit, &ctx, &a, Duration::ZERO, 0, |_| String::new());
        assert!(matches!(refused, Err(LeaseError::HeldByPerson { .. })));
        assert_eq!(book.tracked(), 0);
        assert_eq!(book.hand_over(&ctx, &a, 3), Err(CustodyError::NotRequested));
        assert!(ctx.actor.lock().unwrap().is_none());
        book.leases().request(&7, &a).unwrap();
        book.hand_over(&ctx, &a, 3).unwrap();
        assert_eq!(ctx.actor.lock().unwrap().as_ref(), Some(&a));
        // The delegate's calls are recorded as one acquisition, not one per call.
        drop(book.acquire(&audit, &ctx, &a, Duration::ZERO, 9, |_| String::new()).unwrap());
        drop(book.acquire(&audit, &ctx, &a, Duration::ZERO, 9, |_| String::new()).unwrap());
        assert_eq!(book.leases().baseline(&7, &a), Some(3));
        let log = std::fs::read_to_string(&path).unwrap();
        assert_eq!(log.matches("\"kind\":\"lease_acquired\"").count(), 0, "the hand-over itself is the family's record");
        assert!(matches!(
            book.acquire(&audit, &ctx, &b, Duration::ZERO, 0, |_| String::new()),
            Err(LeaseError::HeldByPerson { .. })
        ));
        // A long operation of the delegate is still running when the person takes the session back.
        let long = book.acquire(&audit, &ctx, &a, Duration::from_secs(600), 0, |_| String::new()).unwrap();
        let short = book.acquire(&audit, &ctx, &a, Duration::ZERO, 0, |_| String::new()).unwrap();
        assert_eq!(book.leases().take_back(&7, "user-fake"), Ok(a.clone()));
        drop(short);
        drop(long);
        assert_eq!(book.tracked(), 0);
        assert!(book.leases().holder(&7).is_none());
        assert!(matches!(book.leases().check(&7, &a), Err(LeaseError::HeldByPerson { requester_lost_it: true, .. })));
    }
}
