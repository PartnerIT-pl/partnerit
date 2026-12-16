//! The question that comes before an agent of a workspace works on a host of another one.
//!
//! Every tool that opens a connection asks a [`WorkspaceGate`] at three points: before the first packet, by the addresses
//! ([`WorkspaceGate::before_connect`]); after the login, by what the machine is ([`WorkspaceGate::identified`]); and whenever
//! it resolves or lists a session ([`WorkspaceGate::usable`]). The one implementation asks the person in the window
//! (`partnerit-services`, `workspace_gate`); the families only call the trait. It helps against mistakes: an agent with its
//! own shell can connect without any of this.
//!
//! An agent that runs in no workspace is let through without a question, and the caller does not have to know which kind it
//! is. A refusal carries the text for the agent, which never names what is outside.

use std::future::Future;
use std::pin::Pin;

use partnerit_identity::ConversationId;

/// One far end a connect is about to reach. A call has several when one goes through another (a VNC screen behind an SSH
/// host); they are asked about in one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// As the connection uses it: a host, `host:port` or a URL. The gate compares the host part.
    pub target: String,
    /// The account of the login, when there is one, for the question.
    pub account: Option<String>,
}

impl Address {
    pub fn new(target: impl Into<String>, account: Option<&str>) -> Address {
        Address { target: target.into(), account: account.map(str::to_string) }
    }
}

/// How a question ended: the `outcome` of its audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    Allowed,
    /// The person said no.
    Refused,
    /// The person did not answer in time.
    TimedOut,
    /// Nobody could be asked.
    NoOperatorWindow,
    /// The agent ended while the question waited.
    ConversationEnded,
    /// The person handed a session with the host over, which says yes without a question.
    HandedOver,
}

impl GateOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            GateOutcome::Allowed => "allowed",
            GateOutcome::Refused => "refused",
            GateOutcome::TimedOut => "timed_out",
            GateOutcome::NoOperatorWindow => "no_operator_window",
            GateOutcome::ConversationEnded => "conversation_ended",
            GateOutcome::HandedOver => "handed_over",
        }
    }
}

/// Why the call may not go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRefusal {
    pub outcome: GateOutcome,
    /// For the agent, in English: what happened and what to do, without a name from outside its workspace.
    pub message: String,
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GateRefusal {}

/// `Ok`: go on.
pub type GateFuture<'a> = Pin<Box<dyn Future<Output = Result<(), GateRefusal>> + Send + 'a>>;

pub trait WorkspaceGate: Send + Sync {
    /// Before anything is sent, and before the manager's connect lock: it may wait for the person, for minutes.
    fn before_connect(&self, who: &ConversationId, to: &[Address], protocol: &str) -> GateFuture<'_>;

    /// After the login, before the result is given to the agent. May wait for the person. After a refusal the caller
    /// disconnects the session.
    fn identified(&self, who: &ConversationId, protocol: &str, session: &str) -> GateFuture<'_>;

    /// Whether the conversation may work in the session, for `resolve` and the lists. Never waits.
    fn usable(&self, who: &ConversationId, protocol: &str, session: &str) -> bool;

    /// Before the conversation uses records that were recognised without a session: the cluster or the account behind a
    /// context, a profile or an address of the core (`partnerit_systems::View::recognise_cluster`). `records` are their
    /// identifiers; the ones it may use already are not asked about. May wait for the person. Added to the design: these
    /// tools have no session for [`WorkspaceGate::identified`], and an account has no address either.
    fn records(&self, who: &ConversationId, protocol: &str, records: &[String]) -> GateFuture<'_>;
}

/// A gate that lets everything through, for tests and for parts that run before the real one is there.
pub struct OpenGate;

impl WorkspaceGate for OpenGate {
    fn before_connect(&self, _: &ConversationId, _: &[Address], _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn identified(&self, _: &ConversationId, _: &str, _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn usable(&self, _: &ConversationId, _: &str, _: &str) -> bool {
        true
    }

    fn records(&self, _: &ConversationId, _: &str, _: &[String]) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn the_open_gate_is_a_gate_object_that_lets_everything_through() {
        let gate: Arc<dyn WorkspaceGate> = Arc::new(OpenGate);
        let who = ConversationId::native("conv-test-gate").unwrap();
        // The futures go into tasks of their own in the managers.
        let g = gate.clone();
        let w = who.clone();
        tokio::spawn(async move { g.before_connect(&w, &[Address::new("192.0.2.1:22", Some("admin"))], "ssh").await }).await.unwrap().unwrap();
        gate.identified(&who, "ssh", "ai-web").await.unwrap();
        gate.records(&who, "kubernetes", &["r1".into()]).await.unwrap();
        assert!(gate.usable(&who, "ssh", "ai-web"));
    }

    #[test]
    fn every_outcome_has_its_word_in_the_audit_log() {
        use GateOutcome::*;
        assert_eq!([Allowed, Refused, TimedOut, NoOperatorWindow, ConversationEnded, HandedOver].map(GateOutcome::as_str), ["allowed", "refused", "timed_out", "no_operator_window", "conversation_ended", "handed_over"]);
    }
}
