//! What the hand-over tool asks of each tool family (design job-w646.1, 7.2): the tool `session_request` lives in the
//! services' composition, which knows the four managers (`ssh`, `rdp`, `vnc`, `web`); each manager implements
//! [`PersonSessions`] over its own sessions and the person holds of its [`crate::lease::LeaseBook`].
//!
//! The custody rules themselves are in the lease library (`partnerit_lease::Leases::hold_for_person`, `request`,
//! `hand_over`, `take_back`, `return_all`): a hand-over always answers the conversation's own request (owner's decision
//! of 2026-12-15, no hand-over started by the person), and a handed-over session returns to the person when the
//! conversation releases it, its conversation ends, or the person takes it back, never after an idle time.

use partnerit_identity::ConversationId;
use partnerit_lease::CustodyError;
use std::future::Future;
use std::pin::Pin;

/// A future the hand-over returns (boxed, so the trait can be used as `dyn PersonSessions`).
pub type HandOverFuture<'a> = Pin<Box<dyn Future<Output = Result<HandedOver, HandOverError>> + Send + 'a>>;

/// One person session as the hand-over question shows it. Nothing of the session's content: no screen, no last line,
/// no identity after `su` (design 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSession {
    /// The session's name (`user-<host>`).
    pub name: String,
    /// The target as the family labels it (`account@host:port`, a desktop's address, a page's origin).
    pub target: String,
    /// The registry host the session was opened from, when it was.
    pub host_id: Option<String>,
    /// The conversation the person handed the session to, if any.
    pub delegate: Option<ConversationId>,
    /// Conversations whose requests are open, oldest first.
    pub requests: Vec<ConversationId>,
}

/// A successful hand-over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOver {
    /// The baseline recorded for the conversation (the SSH tools: the terminal line; the others: the input count).
    pub baseline: u64,
    /// Remarks for the conversation's next result ("the person handed you this session; the shell state is theirs").
    pub notes: Vec<String>,
}

/// Why a hand-over did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandOverError {
    /// The custody does not allow it (no open request, already handed over, not a person session).
    Custody(CustodyError),
    /// The readiness check failed (design 7.4): the session stays with the person. The text says why, in English,
    /// for the question and the agent ("a program is running", "text on the command line", "the shell is fish").
    NotReady(String),
    /// The session has ended.
    Ended,
}

impl From<CustodyError> for HandOverError {
    fn from(e: CustodyError) -> Self {
        Self::Custody(e)
    }
}

/// The person sessions of one tool family, for the hand-over tool and the window's commands.
pub trait PersonSessions: Send + Sync {
    /// The family as `session_request` names it: `ssh`, `rdp`, `vnc` or `web`.
    fn protocol(&self) -> &'static str;

    /// The session `name` when it is in the person's custody (handed over or not); `None` for an agent session or
    /// when there is no such session.
    fn person_session(&self, name: &str) -> Option<PersonSession>;

    /// Records `who`'s request for session `name` (`partnerit_lease::Leases::request`).
    fn request(&self, name: &str, who: &ConversationId) -> Result<(), CustodyError>;

    /// Closes `who`'s open request without a hand-over (refused, timed out, not ready, the window gone).
    fn withdraw_request(&self, name: &str, who: &ConversationId);

    /// The person granted `who`'s open request: stop the person's input, run the family's readiness check, then move
    /// the custody and the lease with the baseline (for SSH `share_lines` lines above the cursor when the person chose
    /// to share them, else none), and set the session's actor. On a failed check the session stays with the person and
    /// `who`'s request is closed.
    fn hand_over<'a>(&'a self, name: &'a str, who: &'a ConversationId, share_lines: u32) -> HandOverFuture<'a>;

    /// The person takes session `name` back; returns the former delegate.
    fn take_back(&self, name: &str, by: &str) -> Result<ConversationId, CustodyError>;

    /// `who`'s conversation ended: every session handed to it returns to the person and its open requests are closed.
    /// Returns the names of the sessions that returned (the composition records `session_returned` for each).
    fn release_to_person(&self, who: &ConversationId) -> Vec<String>;
}
