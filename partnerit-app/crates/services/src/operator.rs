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

    /// Records a refusal of a call (not of a question), only while no window is attached: with one the requester has
    /// the error and nobody needs the list. `reason` is a fixed word; `summary` is public text only.
    pub fn refuse_unattended(&self, kind: &str, session: Option<&str>, conversation: Option<&str>, reason: Option<&str>, summary: &str) {
        if let Some(o) = self.0.get().filter(|o| !o.attached()) {
            o.refuse_because(kind, session.filter(|s| !s.is_empty()), conversation, reason, summary);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// The refusals of a local session's calls (`web_window_detached`, `web_files_local`, `relay_refused`) are listed
    /// only while no window is attached, and `reason` comes back from the list.
    #[test]
    fn a_refused_call_is_listed_only_without_a_window_and_keeps_its_reason() {
        let (operator, here) = switchable();
        let slot = OperatorSlot::default();
        slot.set(operator.clone());
        let record = |slot: &OperatorSlot| {
            slot.refuse_unattended("web_window_detached", Some("ai-web-1"), Some("conv-1"), None, "read the test pages: no window is connected");
            slot.refuse_unattended("web_files_local", Some("ai-web-1"), None, None, "read the test pages: its files stay there");
            slot.refuse_unattended("relay_refused", Some("ai-web-1"), None, Some("not_public"), "read the test pages: a connection was refused");
        };

        here.store(true, Ordering::SeqCst);
        record(&slot);
        assert!(operator.refused_steps().is_empty(), "with a window the requester has the error and nothing is listed");

        here.store(false, Ordering::SeqCst);
        record(&slot);
        let steps = operator.refused_steps();
        assert_eq!(steps.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(), ["web_window_detached", "web_files_local", "relay_refused"]);
        assert_eq!(steps[0].conversation.as_deref(), Some("conv-1"));
        assert!(steps.iter().all(|s| s.session.as_deref() == Some("ai-web-1")));
        let listed: Vec<serde_json::Value> = steps.iter().map(RefusedStep::to_json).collect();
        assert!(listed[0].get("reason").is_none() && listed[1].get("reason").is_none());
        assert_eq!(listed[2]["reason"], "not_public");
    }
}
