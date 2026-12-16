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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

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

impl GateRefusal {
    /// The `error` of the tool's answer.
    pub fn kind(&self) -> &'static str {
        match self.outcome {
            GateOutcome::NoOperatorWindow => "no_operator_window",
            GateOutcome::TimedOut => "timed_out",
            _ => "outside_workspace",
        }
    }

    /// The exit code of the SSH tools for it: blocked, timeout, or not the caller's.
    pub fn exit_code(&self) -> i32 {
        match self.outcome {
            GateOutcome::NoOperatorWindow => 6,
            GateOutcome::TimedOut => 5,
            _ => 10,
        }
    }
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GateRefusal {}

/// `Ok`: go on.
pub type GateFuture<'a> = Pin<Box<dyn Future<Output = Result<(), GateRefusal>> + Send + 'a>>;

/// How long one question waits for the person. A connect may ask twice: by the address and by the machine.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(300);

pub trait WorkspaceGate: Send + Sync {
    /// Whether the conversation runs in a workspace, so that the three points below mean something for it. A manager takes
    /// its old way for every other conversation.
    fn scoped(&self, _who: &ConversationId) -> bool {
        false
    }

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

/// The gate a session manager was given (once); without one nothing is asked.
#[derive(Default)]
pub struct GateSlot(OnceLock<Arc<dyn WorkspaceGate>>);

impl GateSlot {
    /// False when there is one already.
    pub fn set(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.0.set(gate).is_ok()
    }

    /// The gate, when it has something to say about this conversation: it runs in a workspace.
    pub fn of(&self, who: &ConversationId) -> Option<Arc<dyn WorkspaceGate>> {
        self.0.get().filter(|g| g.scoped(who)).cloned()
    }

    /// [`WorkspaceGate::usable`]. It asks the manager about the session, so no lock on the sessions may be held.
    pub fn usable(&self, who: &ConversationId, protocol: &str, session: &str) -> bool {
        self.of(who).is_none_or(|g| g.usable(who, protocol, session))
    }
}

/// What a session knows about its own way through the gate. While an agent's session has not passed, nothing of it goes to
/// an agent and nobody records its host.
#[derive(Debug)]
pub struct Passage {
    opener: Option<ConversationId>,
    passed: AtomicBool,
}

impl Passage {
    /// A session that the conversation opens. It has passed at once when the gate has nothing to say about the conversation.
    pub fn opened_by(who: &ConversationId, gate: &GateSlot) -> Passage {
        Passage { opener: Some(who.clone()), passed: AtomicBool::new(gate.of(who).is_none()) }
    }

    /// The person's own session: nobody is asked about it before a hand-over.
    pub fn of_person() -> Passage {
        Passage { opener: None, passed: AtomicBool::new(true) }
    }

    pub fn opener(&self) -> Option<&ConversationId> {
        self.opener.as_ref()
    }

    pub fn passed(&self) -> bool {
        self.passed.load(Ordering::SeqCst)
    }

    /// The gate said yes ([`WorkspaceGate::identified`]).
    pub fn pass(&self) {
        self.passed.store(true, Ordering::SeqCst);
    }
}

/// Runs `undo` unless the person answered: a call that ends while it waits (the agent stopped, its connection closed) must
/// not leave a session behind that nobody decided about.
pub struct Unanswered(Option<Box<dyn FnOnce() + Send>>);

impl Unanswered {
    pub fn new(undo: impl FnOnce() + Send + 'static) -> Unanswered {
        Unanswered(Some(Box::new(undo)))
    }

    pub fn answered(mut self) {
        self.0 = None;
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(undo) = self.0.take() {
            undo();
        }
    }
}

/// Who a session belongs to and how far it got, as its manager tells the gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStanding {
    /// The conversation that opened it; `None` for the person's own session.
    pub opener: Option<ConversationId>,
    /// The conversation the person handed it to.
    pub delegate: Option<ConversationId>,
    pub passed: bool,
    /// Where it was connected to: `host:port`, or the origin of a web session.
    pub address: String,
    pub account: Option<String>,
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

    /// A gate that knows one conversation and lets it into nothing.
    struct Closed(ConversationId);

    impl WorkspaceGate for Closed {
        fn scoped(&self, who: &ConversationId) -> bool {
            *who == self.0
        }
        fn before_connect(&self, _: &ConversationId, _: &[Address], _: &str) -> GateFuture<'_> {
            Box::pin(async { Err(GateRefusal { outcome: GateOutcome::Refused, message: "no".into() }) })
        }
        fn identified(&self, _: &ConversationId, _: &str, _: &str) -> GateFuture<'_> {
            Box::pin(async { Err(GateRefusal { outcome: GateOutcome::Refused, message: "no".into() }) })
        }
        fn usable(&self, _: &ConversationId, _: &str, _: &str) -> bool {
            false
        }
        fn records(&self, _: &ConversationId, _: &str, _: &[String]) -> GateFuture<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn a_slot_speaks_only_for_a_conversation_in_a_workspace_and_its_session_has_to_pass() {
        let (inside, free) = (ConversationId::native("conv-test-inside").unwrap(), ConversationId::native("conv-test-free").unwrap());
        let slot = GateSlot::default();
        assert!(slot.usable(&inside, "ssh", "ai-web") && Passage::opened_by(&inside, &slot).passed(), "no gate yet");
        assert!(slot.set(Arc::new(Closed(inside.clone()))));
        assert!(!slot.set(Arc::new(OpenGate)), "set once");
        assert!(slot.of(&free).is_none() && slot.usable(&free, "ssh", "ai-web") && Passage::opened_by(&free, &slot).passed());
        assert!(slot.of(&inside).is_some() && !slot.usable(&inside, "ssh", "ai-web"));
        let p = Passage::opened_by(&inside, &slot);
        assert!(!p.passed() && p.opener() == Some(&inside));
        p.pass();
        assert!(p.passed() && Passage::of_person().passed());
    }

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
