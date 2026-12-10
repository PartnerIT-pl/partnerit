//! The lease bookkeeping of desktop sessions, moved from `partnerit-rdp-tools`' manager: port of `lease_acquire` with the
//! SSH layer's handling of concurrent calls of one conversation (see `partnerit-ssh`'s `SshManager::lease`). One conversation
//! may run several tool calls at once; the lease library sets `until = now + max(reservation, ttl)` on every renewal,
//! so this keeps the conversation's operations in flight and always renews with the longest remaining reservation.
//!
//! The texts for the agent (who holds the session, what a takeover means for this transport) stay with the tool
//! family: [`LeaseBook::acquire`] returns the library's [`LeaseError`] and takes the takeover note as a closure.

use crate::ctx::{event, DesktopCtx};
use partnerit_audit::{Event, Writer};
use partnerit_identity::ConversationId;
use partnerit_lease::{LeaseError, LeaseState, Leases, SystemClock};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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

    /// Takes or renews the lease of session `ctx` for `who` with `reservation`. Writes `lease_acquired` when the
    /// conversation did not hold it, and `lease_taken_over` (with `takeover_note(previous holder)` for the agent) when
    /// another conversation held it before.
    pub fn acquire<'a>(&'a self, audit: &Writer, ctx: &DesktopCtx, who: &ConversationId, reservation: Duration, takeover_note: impl FnOnce(&ConversationId) -> String) -> Result<Ticket<'a>, LeaseError> {
        let now = Instant::now();
        let mut inflight = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let ops = inflight.entry((ctx.id, who.clone())).or_default();
        let longest = ops.iter().map(|(_, d)| d.saturating_duration_since(now)).max().unwrap_or_default();
        let before = self.leases.describe(&ctx.id, who);
        match self.leases.acquire(&ctx.id, who, reservation.max(longest), 0) {
            Err(e) => {
                drop(inflight);
                Err(e)
            }
            Ok(acq) => {
                let op = self.next_op.fetch_add(1, Ordering::Relaxed);
                ops.push((op, now + reservation));
                drop(inflight);
                ctx.set_actor(who);
                let mut notes = Vec::new();
                if before != LeaseState::ThisConversation {
                    event(audit, ctx, Event::LeaseAcquired {});
                    if let Some(prev) = &acq.previous_holder {
                        if prev != who {
                            event(audit, ctx, Event::LeaseTakenOver { from: Some(partnerit_audit::ConversationId::new(prev.as_str())) });
                            notes.push(takeover_note(prev));
                        }
                    }
                }
                Ok(Ticket { book: self, id: ctx.id, who: who.clone(), op, notes })
            }
        }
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
}
