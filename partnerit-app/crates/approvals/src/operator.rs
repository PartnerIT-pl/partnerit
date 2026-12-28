//! The operator window: whether a window is attached to this core, and the steps refused because none is.
//!
//! A core with no window attached is in its normal state: agents and sessions go on. A step that needs the person (a
//! credential, an SSH host key or an RDP certificate, a web question, `tmux_web_ask_user`, a call the approval gate
//! would hold) is not asked and does not wait: it is refused at once with [`NO_OPERATOR_WINDOW`] and the text
//! [`NO_OPERATOR_TEXT`]. Every refusal is an audit record ([`REFUSED_RECORD`]) and an entry of the list of refused
//! steps, which the window that attaches next shows.
//!
//! [`Operator`] is shared by the approvals service (a hold is refused, not registered, with its impact summary) and by
//! the services' question queues (a question is answered at once with the queue's safe answer, the tools tell the
//! agent why). Whether a window is attached is asked live, through the closure the services give
//! ([`Operator::new`]).
//!
//! The list never holds a secret: an entry has the kind of the step, the session, the conversation, the time and a
//! summary made of public text only (the question as shown to the person, or the command's redacted display text with
//! its impact summary), and the summary goes through the redactor once more before it is kept or recorded.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};

use partnerit_audit::{Context, Event, Redacted, Redactor, Writer};
use serde_json::{json, Value};

/// The code of a refusal because no window is attached.
pub const NO_OPERATOR_WINDOW: &str = "no_operator_window";
/// The text of that refusal.
pub const NO_OPERATOR_TEXT: &str = "no operator window is connected; this step needs the person";
/// The audit record of one refused step.
pub const REFUSED_RECORD: &str = "operator_step_refused";
/// The field every result for an agent that the plan names carries (`attached` or `none`).
pub const FIELD: &str = "operator_window";
/// Entries kept in the list; the oldest leave first.
pub const MAX_REFUSED: usize = 200;
/// The longest summary kept, in characters.
const MAX_SUMMARY: usize = 400;

/// What an agent is told to do about a refused step: the same in every refusal and in the generated instructions.
pub const AGENT_ADVICE: &str = "Finish the work that needs no person; record what is left (a Beads issue or a note) so the person can do it when they are back; do not retry this step in a loop.";

/// The state a result reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorWindow {
    Attached,
    None,
}

impl OperatorWindow {
    pub fn as_str(self) -> &'static str {
        match self {
            OperatorWindow::Attached => "attached",
            OperatorWindow::None => "none",
        }
    }
}

/// One refused step, as the window lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedStep {
    /// `ssh_password`, `su_password`, `host_key`, `rdp_certificate`, `rdp_password`, `rdp_entra`, `vnc_password`, `console_password`, `web_<kind>`,
    /// `approval`.
    pub kind: String,
    pub session: Option<String>,
    pub conversation: Option<String>,
    /// Milliseconds since the epoch.
    pub at_ms: u64,
    /// Public text only (see the module documentation), redacted.
    pub summary: String,
    /// Why, for the kinds that carry a reason (`relay_refused`: the relay rule's `not_public`, `not_resolved`, ...). A
    /// fixed word, never user text.
    pub reason: Option<String>,
}

impl RefusedStep {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "kind": self.kind, "session": self.session, "conversation": self.conversation, "at_ms": self.at_ms, "summary": self.summary });
        if let Some(reason) = &self.reason {
            v["reason"] = json!(reason);
        }
        v
    }
}

/// Whether a window is attached now.
pub type Presence = Arc<dyn Fn() -> bool + Send + Sync>;

/// See the module documentation. One per core, for the life of the process.
pub struct Operator {
    presence: Presence,
    redactor: Arc<dyn Redactor>,
    /// The audit log and the user of the records, while the services run.
    audit: RwLock<Option<(Arc<Writer>, Option<String>)>>,
    refused: Mutex<VecDeque<RefusedStep>>,
}

/// Passes text through: for [`Operator::always_attached`], which never refuses.
struct Unchanged;

impl Redactor for Unchanged {
    fn redact(&self, text: &str) -> Redacted {
        Redacted { text: text.to_string(), hits: Vec::new() }
    }
}

impl Operator {
    pub fn new(presence: Presence, redactor: Arc<dyn Redactor>) -> Arc<Operator> {
        Arc::new(Operator { presence, redactor, audit: RwLock::new(None), refused: Mutex::new(VecDeque::new()) })
    }

    /// An operator that is always there: a program with its window in the same process, and tests.
    pub fn always_attached() -> Arc<Operator> {
        Operator::new(Arc::new(|| true), Arc::new(Unchanged))
    }

    /// Whether a window is attached now.
    pub fn attached(&self) -> bool {
        (self.presence)()
    }

    pub fn window(&self) -> OperatorWindow {
        if self.attached() {
            OperatorWindow::Attached
        } else {
            OperatorWindow::None
        }
    }

    /// The audit log the refusals are recorded in (set when the services start, cleared when they stop).
    pub fn set_audit(&self, audit: Option<(Arc<Writer>, Option<String>)>) {
        *self.audit.write().unwrap_or_else(|p| p.into_inner()) = audit;
    }

    /// Records a refused step: an audit record and an entry of the list. `summary` must be public text (see the module
    /// documentation); it is redacted again and cut.
    pub fn refuse(&self, kind: &str, session: Option<&str>, conversation: Option<&str>, summary: &str) -> RefusedStep {
        self.refuse_because(kind, session, conversation, None, summary)
    }

    /// [`Operator::refuse`] with a `reason`: a fixed word that says why (see [`RefusedStep::reason`]).
    pub fn refuse_because(&self, kind: &str, session: Option<&str>, conversation: Option<&str>, reason: Option<&str>, summary: &str) -> RefusedStep {
        let mut summary = self.redactor.redact(summary).text;
        if summary.chars().count() > MAX_SUMMARY {
            summary = summary.chars().take(MAX_SUMMARY - 3).collect::<String>() + "...";
        }
        let step = RefusedStep {
            kind: kind.to_string(),
            session: session.map(str::to_string),
            conversation: conversation.map(str::to_string),
            at_ms: now_ms(),
            summary,
            reason: reason.map(str::to_string),
        };
        if let Some((writer, user)) = self.audit.read().unwrap_or_else(|p| p.into_inner()).clone() {
            let ctx = Context {
                user_id: user,
                conversation: conversation.and_then(|c| partnerit_audit::ConversationId::native(c).ok()),
                session_key: session.map(str::to_string),
                ..Context::default()
            };
            let mut data = json!({ "kind": step.kind, "session": step.session, "summary": step.summary, FIELD: OperatorWindow::None.as_str() });
            if let Some(reason) = &step.reason {
                data["reason"] = json!(reason);
            }
            if let Err(e) = writer.append(&ctx, Event::Unknown { kind: REFUSED_RECORD.into(), data }) {
                eprintln!("[PartnerIT] the record of a refused step could not be written: {e}");
            }
        }
        let mut list = self.refused.lock().unwrap_or_else(|p| p.into_inner());
        list.push_back(step.clone());
        while list.len() > MAX_REFUSED {
            list.pop_front();
        }
        step
    }

    /// The refused steps, oldest first.
    pub fn refused_steps(&self) -> Vec<RefusedStep> {
        self.refused.lock().unwrap_or_else(|p| p.into_inner()).iter().cloned().collect()
    }

    /// Empties the list (the person has seen it).
    pub fn clear_refused(&self) -> usize {
        let mut list = self.refused.lock().unwrap_or_else(|p| p.into_inner());
        let n = list.len();
        list.clear();
        n
    }
}

/// The text for an agent of a refused step; `what` says which step (one sentence, ending with a full stop).
pub fn refusal_text(what: &str) -> String {
    format!("REFUSED: {NO_OPERATOR_TEXT}. {what} Nothing waited for an answer. {AGENT_ADVICE}")
}

/// The text for an agent of a call the approval gate would have held.
pub fn held_refusal_text(summary: &str) -> String {
    refusal_text(&format!(
        "The call needs the user's approval, so it was refused instead of held, and NOTHING ran. Its effect would have been: {summary}. Report what you wanted to do and why."
    ))
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Masks;
    impl Redactor for Masks {
        fn redact(&self, text: &str) -> Redacted {
            Redacted { text: text.replace("fake-secret-0001", "[REDACTED:test:1]"), hits: Vec::new() }
        }
    }

    #[test]
    fn presence_is_asked_live_and_the_list_keeps_no_secret() {
        let here = Arc::new(AtomicBool::new(true));
        let h = here.clone();
        let op = Operator::new(Arc::new(move || h.load(Ordering::SeqCst)), Arc::new(Masks));
        assert_eq!(op.window(), OperatorWindow::Attached);
        here.store(false, Ordering::SeqCst);
        assert_eq!(op.window().as_str(), "none");
        let step = op.refuse("approval", Some("ssh-1"), Some("conv-1"), "rm -rf /srv/x --token fake-secret-0001: 3 files");
        assert!(!step.summary.contains("fake-secret-0001"), "{}", step.summary);
        let listed = serde_json::to_string(&op.refused_steps().iter().map(RefusedStep::to_json).collect::<Vec<_>>()).unwrap();
        assert!(listed.contains("ssh-1") && listed.contains("\"approval\"") && !listed.contains("fake-secret-0001"));
        for _ in 0..MAX_REFUSED + 5 {
            op.refuse("ssh_password", None, None, &"x".repeat(1000));
        }
        let all = op.refused_steps();
        assert_eq!(all.len(), MAX_REFUSED);
        assert!(all.iter().all(|s| s.summary.chars().count() <= MAX_SUMMARY));
        assert_eq!(op.clear_refused(), MAX_REFUSED);
        assert!(op.refused_steps().is_empty());
    }

    #[test]
    fn the_reason_is_listed_only_when_there_is_one() {
        let op = Operator::always_attached();
        op.refuse("approval", None, None, "x");
        op.refuse_because("relay_refused", Some("web-1"), None, Some("not_public"), "y");
        let steps = op.refused_steps();
        assert!(steps[0].to_json().get("reason").is_none());
        assert_eq!(steps[1].to_json()["reason"], "not_public");
        assert_eq!(steps[1].reason.as_deref(), Some("not_public"));
    }

    #[test]
    fn the_texts_name_the_code_and_the_advice() {
        let t = held_refusal_text("removes 3 files");
        assert!(t.contains(NO_OPERATOR_TEXT) && t.contains("removes 3 files") && t.contains("Beads issue") && t.contains("loop"));
        assert!(!t.contains("approval_wait"), "a refused call has nothing to wait for");
    }
}
