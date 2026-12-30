//! A workspace gate for the tests of the session managers, which include this file with `#[path]`: it knows one agent (or more, all
//! alike), whose two questions the test answers.

use partnerit_identity::ConversationId;
use partnerit_tool_common::workspace::{Address, GateFuture, GateOutcome, GateRefusal, WorkspaceGate};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Whether a session has passed (`standing(name).passed` of the manager under test).
type Passed = Box<dyn Fn(&str) -> bool + Send + Sync>;

pub struct ScriptedGate {
    who: Mutex<Vec<ConversationId>>,
    passed: Passed,
    /// What was asked: `connect <protocol> <addresses>` and `identified <protocol> <session>`.
    calls: Mutex<Vec<String>>,
    address: watch::Sender<Option<bool>>,
    identity: watch::Sender<Option<bool>>,
}

impl ScriptedGate {
    pub fn new(who: &ConversationId, passed: impl Fn(&str) -> bool + Send + Sync + 'static) -> Arc<ScriptedGate> {
        Arc::new(ScriptedGate { who: Mutex::new(vec![who.clone()]), passed: Box::new(passed), calls: Mutex::default(), address: watch::channel(None).0, identity: watch::channel(None).0 })
    }

    #[allow(dead_code)] // Not every manager's tests have two agents.
    pub fn knows_also(&self, who: &ConversationId) {
        self.who.lock().unwrap().push(who.clone());
    }

    /// The answers from now on; `None`: the question waits.
    pub fn answers(&self, address: Option<bool>, identity: Option<bool>) {
        self.address.send_replace(address);
        self.identity.send_replace(identity);
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Waits until `n` questions were asked in all.
    pub async fn asked(&self, n: usize) {
        let until = Instant::now() + Duration::from_secs(60);
        while self.calls().len() < n {
            assert!(Instant::now() < until, "{n} questions expected: {:?}", self.calls());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn answer(&self, of: &watch::Sender<Option<bool>>) -> Result<(), GateRefusal> {
        let yes = of.subscribe().wait_for(Option::is_some).await.unwrap().unwrap();
        if yes { Ok(()) } else { Err(GateRefusal { outcome: GateOutcome::Refused, message: "The test refused.".into() }) }
    }
}

impl WorkspaceGate for ScriptedGate {
    fn scoped(&self, who: &ConversationId) -> bool {
        self.who.lock().unwrap().contains(who)
    }

    fn before_connect(&self, who: &ConversationId, to: &[Address], protocol: &str) -> GateFuture<'_> {
        assert!(self.scoped(who), "a manager asks only for an agent in a workspace");
        let to: Vec<&str> = to.iter().map(|a| a.target.as_str()).collect();
        self.calls.lock().unwrap().push(format!("connect {protocol} {}", to.join(" ")));
        Box::pin(self.answer(&self.address))
    }

    fn identified(&self, who: &ConversationId, protocol: &str, session: &str) -> GateFuture<'_> {
        assert!(self.scoped(who), "a manager asks only for an agent in a workspace");
        self.calls.lock().unwrap().push(format!("identified {protocol} {session}"));
        Box::pin(self.answer(&self.identity))
    }

    fn usable(&self, _: &ConversationId, _: &str, session: &str) -> bool {
        (self.passed)(session)
    }

    fn records(&self, _: &ConversationId, _: &str, _: &[String]) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}
