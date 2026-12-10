//! The lease bookkeeping of web sessions: `partnerit_desktop_tools::lease::LeaseBook` for a [`WebCtx`] (that one takes the
//! desktop families' context; this is the same code, see `ctx.rs` for why it is a copy). One conversation may run
//! several tool calls at once; every renewal keeps the longest reservation of the conversation's operations in flight.
//!
//! The lease's baseline is the session's input count when the conversation took it (the SSH tools record the
//! terminal's position there; a web page has no output stream, and the input count is what an approval is bound to).

use crate::ctx::{event, WebCtx};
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
}

/// A lease held for one operation: when it is dropped the reservation ends, or is shortened to the longest one of this
/// conversation's other operations still running.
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
        LeaseBook { leases: Leases::with_clock(ttl, SystemClock::new()), inflight: Mutex::new(HashMap::new()), next_op: AtomicU64::new(1) }
    }

    pub fn leases(&self) -> &Leases<u64, SystemClock> {
        &self.leases
    }

    /// Takes or renews the lease of session `ctx` for `who` with `reservation`. Writes `lease_acquired` when the
    /// conversation did not hold it, and `lease_taken_over` (with `takeover_note(previous holder)` for the agent) when
    /// another conversation held it before.
    pub fn acquire<'a>(&'a self, audit: &Writer, ctx: &WebCtx, who: &ConversationId, reservation: Duration, takeover_note: impl FnOnce(&ConversationId) -> String) -> Result<Ticket<'a>, LeaseError> {
        let now = Instant::now();
        let mut inflight = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let ops = inflight.entry((ctx.id, who.clone())).or_default();
        let longest = ops.iter().map(|(_, d)| d.saturating_duration_since(now)).max().unwrap_or_default();
        let before = self.leases.describe(&ctx.id, who);
        match self.leases.acquire(&ctx.id, who, reservation.max(longest), ctx.sends()) {
            Err(e) => {
                if ops.is_empty() {
                    inflight.remove(&(ctx.id, who.clone()));
                }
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
