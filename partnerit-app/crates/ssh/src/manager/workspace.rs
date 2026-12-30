//! An agent that runs in a workspace and the sessions of this manager (`partnerit_tool_common::workspace`).
//!
//! Such an agent connects in two steps that may both wait for the person: before anything is sent, by the address, and after
//! the login, by what the machine is. Between the login and the second answer the session is not the agent's yet
//! ([`Passage`](partnerit_tool_common::workspace::Passage)): no tool resolves it, no list shows it, and its evidence is
//! given to nobody who records hosts. A refusal, or a call that ends before the answer, disconnects it.
//!
//! A login that ends in a menu tells no machine's name. Such a session is judged by its address and its key, for each conversation
//! that gets it, and again with the name: [`SshManager::judge_at_prompt`] looks for a shell's prompt before and after every call that
//! types or reads, so an agent that goes from the menu to the shell with keys alone meets the question before it sees the shell.
//!
//! An agent without a workspace never comes here.

use super::{code, Fail, ModelStatus, Phase, SshManager, SshSession, Target};
use partnerit_identity::ConversationId;
use partnerit_tool_common::workspace::{Address, GateRefusal, SessionStanding, WorkspaceGate, ANSWER_LIMIT};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

pub(super) const PROTOCOL: &str = "ssh";
const LOOK_EVERY: Duration = Duration::from_millis(300);

/// `host:port` of a target.
fn host_port(t: &Target) -> String {
    if t.host.contains(':') {
        format!("[{}]:{}", t.host, t.port)
    } else {
        format!("{}:{}", t.host, t.port)
    }
}

pub(super) fn address_of(t: &Target) -> Address {
    Address::new(host_port(t), Some(&t.user))
}

pub(super) fn refused(r: GateRefusal) -> Fail {
    let f = Fail::new(r.exit_code(), r.kind(), r.message.clone()).with("outcome", json!(r.outcome.as_str()));
    if r.kind() == partnerit_approvals::operator::NO_OPERATOR_WINDOW {
        return f.with(partnerit_approvals::operator::FIELD, json!("none"));
    }
    f
}

/// The person has a session to the same address that the agent may not see: no name, no target.
pub(super) fn person_is_there() -> Fail {
    Fail::new(
        code::NOT_OWNER,
        "person_session_open",
        "The person has a session of their own open to this address. NOTHING was connected. Do not look for another way into this host. Tell the person what you need; connect a separate session of your own (tmux_ssh_connect with twin true) only when the person says so.",
    )
}

/// Counts a connect call that waits for the person. When the last one ends without an answer the session is disconnected.
struct Asking {
    manager: Weak<SshManager>,
    session: Arc<SshSession>,
    answered: bool,
}

impl Drop for Asking {
    fn drop(&mut self) {
        let last = self.session.asking.fetch_sub(1, Ordering::SeqCst) == 1;
        if self.answered || !last || self.session.passage.passed() {
            return;
        }
        let (manager, session) = (self.manager.clone(), self.session.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if let Some(m) = manager.upgrade() {
                    m.close_session(&session, "the call ended before the person answered").await;
                }
            });
        }
    }
}

impl SshSession {
    pub(super) fn is_judged_unnamed(&self, who: &ConversationId) -> bool {
        self.judged_unnamed.lock().unwrap_or_else(|p| p.into_inner()).contains(who)
    }

    fn set_judged_unnamed(&self, who: &ConversationId, yes: bool) {
        let mut l = self.judged_unnamed.lock().unwrap_or_else(|p| p.into_inner());
        l.retain(|w| w != who);
        if yes {
            l.push(who.clone());
        }
    }
}

impl SshManager {
    /// Sets the gate (once). Sessions opened before it count as passed.
    pub fn set_workspace_gate(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.gate.set(gate)
    }

    /// Who a session belongs to, for the gate.
    pub fn standing(&self, session: &str) -> Option<SessionStanding> {
        let s = self.by_name(session)?;
        Some(SessionStanding {
            opener: s.passage.opener().cloned(),
            delegate: self.person_info(&s).and_then(|p| p.delegate),
            passed: s.passage.passed(),
            address: host_port(&s.target),
            account: Some(s.target.user.clone()),
        })
    }

    /// The evidence of a session that may not have passed the gate yet: for the gate only, which decides that
    /// ([`SshManager::host_evidence`] is for everybody else).
    pub fn evidence_for_gate(&self, session: &str) -> Option<partnerit_systems::Evidence> {
        self.by_name(session).and_then(|s| s.host_evidence())
    }

    /// A session that was judged without the machine's name stays there until the question with the name is answered: its next call
    /// asks it.
    pub(super) fn usable(&self, who: &ConversationId) -> Vec<Arc<SshSession>> {
        self.all().into_iter().filter(|s| self.gate.usable(who, PROTOCOL, &s.name()) || s.is_judged_unnamed(who)).collect()
    }

    /// The refusal for a session that this conversation opened and that has not passed the gate.
    pub(super) fn unfinished(&self, who: &ConversationId, name: Option<&str>) -> Option<Fail> {
        let s = self.all().into_iter().find(|s| s.passage.opener() == Some(who) && !s.passage.passed() && name.is_none_or(|n| s.name() == n))?;
        Some(self.not_passed(&s))
    }

    fn not_passed(&self, s: &SshSession) -> Fail {
        Fail::new(
            code::NOT_READY,
            "connecting",
            format!(
                "Your connection to {} is not finished: the user may be answering a question about it. Nothing can be done in it yet. Call tmux_ssh_connect again with the same arguments; it joins this connection and does not open a second one.",
                s.target.label()
            ),
        )
        .with("state", json!("CONNECTING"))
        // Waiting for the user, not a failure (job-mltw).
        .pending(format!("NOT READY YET — your connection to {} is not finished; nothing was done in it.", s.target.label()), None)
    }

    pub(super) fn still_waiting(&self, s: &SshSession, wait: Duration) -> Fail {
        Fail::new(
            code::TIMEOUT,
            "waiting_for_user",
            format!(
                "TIMEOUT ({} s): the connection to {} is not ready yet; most likely it is waiting for the user in the password window. Call tmux_ssh_connect again with the same arguments; it joins this connection and does not open a second one. Until then no other tool can use it.",
                wait.as_secs(),
                s.target.label()
            ),
        )
        .with("state", json!("CONNECTING"))
        // The user is still authenticating: not done yet, not a failure (job-mltw).
        .pending(format!("WAITING FOR THE USER — the connection to {} is not ready yet; it goes on.", s.target.label()), None)
    }

    /// The session a connect of this conversation goes on with: its own unfinished one first (also with `twin`: the repeated
    /// call means that one), then, without `twin`, one to the same target.
    pub(super) fn to_join(&self, who: &ConversationId, target: &Target, name: Option<&str>, twin: bool) -> Option<Arc<SshSession>> {
        let there: Vec<Arc<SshSession>> = self
            .all()
            .into_iter()
            .filter(|s| s.target == *target && name.is_none_or(|n| n == s.name()) && (s.person.is_none() || self.book.leases().describe(&s.id(), who).is_this_conversation()))
            .collect();
        let own = |s: &&Arc<SshSession>| s.passage.opener() == Some(who);
        let unfinished = there.iter().find(|s| own(s) && !s.passage.passed());
        let found = if twin { unfinished } else { unfinished.or_else(|| there.iter().find(own)).or_else(|| there.iter().find(|s| s.passage.passed())).or_else(|| there.first()) };
        found.cloned()
    }

    /// Finishes the login of a session this conversation opened, unless another of its calls did ([`SshManager::finish_connecting`]).
    async fn finish_once(&self, s: &Arc<SshSession>) -> Result<Option<Value>, Fail> {
        // The question comes after it.
        self.finish_login_of(s).await.map_err(|f| {
            // Whatever else went wrong would quote the screen of a machine that is not judged yet.
            let says_nothing = matches!(f.kind, "connecting" | "connect_failed" | "no_operator_window" | "no_shell");
            if !s.passage.passed() && f.kind == "no_shell" {
                // For the callers here only, which ask the gate and then show the state.
                return Fail::new(code::NOT_READY, "no_shell", "");
            }
            if s.passage.passed() || says_nothing {
                return f;
            }
            Fail::new(code::NOT_READY, "not_ready", "The login finished, but the host could not be identified yet. Call tmux_ssh_connect again with the same arguments; when it keeps failing, tell the user.").with("state", json!("CONNECTING"))
        })
    }

    /// The login of a new session is done: the second question, then the result.
    pub(super) async fn finish_gated(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<SshSession>, who: &ConversationId, notes: Vec<String>) -> Result<Value, Fail> {
        let done = match self.finish_once(s).await {
            Err(f) if f.kind == "no_shell" => {
                self.login_without_shell(s).await;
                None
            }
            r => r?,
        };
        self.identify(gate, s, who).await?;
        // `None`: another connect of this conversation finished the login.
        let mut v = done.unwrap_or_else(|| self.joined(s));
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
        Ok(v)
    }

    fn joined(&self, s: &SshSession) -> Value {
        if s.without_shell() {
            return self.no_shell_state(s);
        }
        json!({
            "session": s.name(), "state": s.phase().as_str(), "target": s.target.label(),
            "message": "the connection already exists; not connecting a second time",
        })
    }

    /// A connect that meets a session to the same target.
    pub(super) async fn join_gated(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<SshSession>, who: &ConversationId, wait: Duration) -> Result<Value, Fail> {
        let own = s.passage.opener() == Some(who);
        if own {
            let t = self.lease(s, who, wait + Duration::from_secs(30))?;
            let until = Instant::now() + wait;
            loop {
                match self.finish_once(s).await {
                    Ok(_) => break,
                    Err(f) if f.kind == "no_shell" => {
                        self.login_without_shell(s).await;
                        break;
                    }
                    Err(f) if f.kind == "connecting" && Instant::now() < until => tokio::time::sleep(LOOK_EVERY).await,
                    Err(f) if f.kind == "connecting" => return Err(self.still_waiting(s, wait)),
                    Err(f) => return Err(f),
                }
            }
            drop(t);
        } else if !s.passage.passed() || (s.phase() != Phase::Ready && !s.without_shell()) {
            // Another conversation's: its name and its holder are not for this one before the host is judged.
            return Err(Fail::new(
                code::NOT_READY,
                "connecting",
                "Another conversation is connecting to this address. Try again later, or ask the user whether you may open a separate session (tmux_ssh_connect with twin true).",
            ));
        }
        self.identify(gate, s, who).await?;
        self.refuse_if_paused(s, who, "tmux_ssh_connect")?;
        let t = self.lease(s, who, Duration::ZERO)?;
        let mut v = self.joined(s);
        if !t.notes.is_empty() {
            v["notes"] = json!(t.notes);
        }
        Ok(v)
    }

    /// The second question. The opener's session passes or is disconnected; another conversation's stays as it is.
    pub(super) async fn identify(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<SshSession>, who: &ConversationId) -> Result<(), Fail> {
        let unnamed = s.without_shell();
        if s.passage.opener() != Some(who) {
            let r = gate.identified(who, PROTOCOL, &s.name()).await;
            s.set_judged_unnamed(who, unnamed && r.is_ok());
            return r.map_err(refused);
        }
        // Nobody takes the session over while the person reads the question.
        let held = self.lease(s, who, ANSWER_LIMIT + Duration::from_secs(30))?;
        s.asking.fetch_add(1, Ordering::SeqCst);
        let mut asking = Asking { manager: self.me.clone(), session: s.clone(), answered: false };
        let r = gate.identified(who, PROTOCOL, &s.name()).await;
        asking.answered = true;
        if r.is_ok() {
            s.passage.pass();
        }
        s.set_judged_unnamed(who, unnamed && r.is_ok());
        drop(asking);
        drop(held);
        if let Err(r) = r {
            self.close_session(s, "the person did not allow the host").await;
            return Err(refused(r));
        }
        if s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
            return Err(self.gone(s).await);
        }
        Ok(())
    }

    /// Asks the gate again about a session that it judged for this conversation without the machine's name, once a shell has told it.
    pub(super) async fn judge_again(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<(), Fail> {
        if s.phase() != Phase::Ready || !s.is_judged_unnamed(who) {
            return Ok(());
        }
        match self.gate.of(who) {
            Some(gate) => self.identify(&gate, s, who).await,
            None => Ok(()),
        }
    }

    /// The same for a call that needs no shell: when one shows its prompt now, the login is finished first.
    pub(super) async fn judge_at_prompt(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<(), Fail> {
        if !s.is_judged_unnamed(who) {
            return Ok(());
        }
        if s.phase() == Phase::Connecting {
            // Nothing is typed for it while the person has the keyboard, nor into the shell of the person's own session.
            if s.person.is_some() || s.paused().is_some() || !s.term.with_model(|m| s.term.is_free_now(m)) {
                return Ok(());
            }
            match self.finish_connecting(s).await {
                Ok(_) => {}
                Err(f) if f.kind == super::TURN_OVER || s.phase() == Phase::Closed => return Err(f),
                // The shell does not tell its name (it is not supported, the terminal is dirty): keys still have to work.
                Err(_) => return Ok(()),
            }
        }
        self.judge_again(s, who).await
    }

    /// [`SshManager::judge_at_prompt`] for what a call has just brought to the screen, before `v` tells it.
    pub(super) async fn judge_shown(&self, s: &Arc<SshSession>, who: &ConversationId, v: &mut Value) -> Result<(), Fail> {
        let before = s.name();
        self.judge_at_prompt(s, who).await?;
        let name = s.name();
        if name != before {
            v["session"] = json!(name);
            v["notes"] = json!([format!("NOTE: the shell has told the host's name; the session is now called '{name}'.")]);
        }
        Ok(())
    }
}
