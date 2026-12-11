//! The lease bookkeeping of desktop and web sessions: [`partnerit_tool_common::lease::LeaseBook`] for a [`DesktopCtx`]
//! (shared with the SSH tools since job-yd4.9 (2) and job-jmb). The lease's baseline is the session's input count when
//! the conversation took it; only the web tools read it back (the RDP and VNC tools passed 0 before, and never read
//! it).

use crate::ctx::DesktopCtx;
use partnerit_audit::{Context, Writer};
use partnerit_identity::ConversationId;
use partnerit_lease::LeaseError;
use std::time::Duration;

pub use partnerit_tool_common::lease::{LeaseCtx, Ticket};

/// The leases of one manager's sessions and the operations in flight.
pub struct LeaseBook(partnerit_tool_common::lease::LeaseBook);

impl LeaseBook {
    pub fn new(ttl: Duration) -> LeaseBook {
        LeaseBook(partnerit_tool_common::lease::LeaseBook::new(ttl))
    }

    /// The lease library, for the calls that need no bookkeeping (`check`, `describe`, `holder`, `release`,
    /// `takeover`, `forget`).
    pub fn leases(&self) -> &partnerit_lease::Leases<u64, partnerit_lease::SystemClock> {
        self.0.leases()
    }

    pub fn ttl(&self) -> Duration {
        self.0.ttl()
    }

    /// Takes or renews the lease of session `ctx` for `who` with `reservation` (see
    /// [`partnerit_tool_common::lease::LeaseBook::acquire`]); the baseline is the session's input count.
    pub fn acquire<'a>(&'a self, audit: &Writer, ctx: &DesktopCtx, who: &ConversationId, reservation: Duration, takeover_note: impl FnOnce(&ConversationId) -> String) -> Result<Ticket<'a>, LeaseError> {
        self.0.acquire(audit, ctx, who, reservation, ctx.sends(), takeover_note)
    }
}

impl LeaseCtx for DesktopCtx {
    fn lease_id(&self) -> u64 {
        self.id
    }

    fn set_actor(&self, who: &ConversationId) {
        DesktopCtx::set_actor(self, who)
    }

    fn audit_context(&self) -> Context {
        DesktopCtx::audit_context(self)
    }
}
