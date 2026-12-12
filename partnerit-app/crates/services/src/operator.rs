//! The services' side of the operator window (`partnerit_approvals::operator`): each question queue holds an
//! [`OperatorSlot`]. Without an attached window a queue does not queue a question: it records the refused step and
//! gives the question's safe answer at once, and its responder's `operator_attached` tells the tools why. When the
//! window detaches, the questions still open are refused the same way ([`crate::services::Services::operator_detached`]).
//!
//! A queue whose slot was never set (the queues' own tests) behaves as attached.

use partnerit_approvals::Operator;
use std::sync::{Arc, OnceLock};

pub use partnerit_approvals::operator::{RefusedStep, NO_OPERATOR_TEXT, NO_OPERATOR_WINDOW};

#[derive(Default)]
pub struct OperatorSlot(OnceLock<Arc<Operator>>);

impl OperatorSlot {
    /// Sets the operator once; later calls are ignored (one operator per process).
    pub fn set(&self, operator: Arc<Operator>) {
        let _ = self.0.set(operator);
    }

    pub fn attached(&self) -> bool {
        self.0.get().is_none_or(|o| o.attached())
    }

    /// Records a refused question. `summary` is public text only: what the question shows the person.
    pub fn refuse(&self, kind: &str, session: &str, conversation: Option<&str>, summary: &str) {
        if let Some(o) = self.0.get() {
            o.refuse(kind, Some(session).filter(|s| !s.is_empty()), conversation, summary);
        }
    }
}

/// An operator whose window the test attaches and detaches.
#[cfg(test)]
pub(crate) fn switchable() -> (Arc<Operator>, Arc<std::sync::atomic::AtomicBool>) {
    let here = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let h = here.clone();
    (Operator::new(Arc::new(move || h.load(std::sync::atomic::Ordering::SeqCst)), Arc::new(partnerit_secrets::AuditRedactor)), here)
}
