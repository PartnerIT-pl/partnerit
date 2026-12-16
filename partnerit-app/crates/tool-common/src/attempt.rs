//! One attempt of the person to connect (SSH, RDP, VNC or web): what the window needs to show it and to stop it
//! (owner's decision of 2026-12-16, point 6; job-lt3t).
//!
//! The services make an [`Attempt`] for every `user_*_open` and give it to the manager that connects. The manager
//! names the session ([`Attempt::named`]) before it asks anything, stops when the person cancels
//! ([`Attempt::cancelled`]) and says how it ended ([`Attempt::settle`]). Whether a cancel or a success came first is
//! decided once, under one lock: after [`Attempt::cancel`] won, `settle(true)` is refused, and the manager ends what it
//! has just opened. So a cancelled attempt never leaves a session, and a success is never reported as a cancel.
//!
//! The default attempt belongs to nobody and is never cancelled: an agent's connect uses it.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    Running,
    /// The person stopped it.
    Cancelled,
    /// The login succeeded (for a web page: it was loaded, its certificate accepted).
    Succeeded,
    Failed,
}

struct Inner {
    /// Changed only under the `session` lock of the same value.
    state: watch::Sender<AttemptState>,
    session: Mutex<Option<String>>,
    on_named: Box<dyn Fn(&str) + Send + Sync>,
    started: Instant,
}

#[derive(Clone, Default)]
pub struct Attempt(Option<Arc<Inner>>);

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Attempt({:?}, {:?})", self.state(), self.session())
    }
}

impl Attempt {
    /// `on_named` is told the session's name once, before the attempt asks its first question.
    pub fn new(on_named: impl Fn(&str) + Send + Sync + 'static) -> Attempt {
        Attempt(Some(Arc::new(Inner { state: watch::channel(AttemptState::Running).0, session: Mutex::new(None), on_named: Box::new(on_named), started: Instant::now() })))
    }

    pub fn state(&self) -> AttemptState {
        self.0.as_ref().map_or(AttemptState::Running, |i| *i.state.borrow())
    }

    /// The name of the session the attempt opens, once it is chosen.
    pub fn session(&self) -> Option<String> {
        self.0.as_ref()?.session.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn started(&self) -> Option<Instant> {
        self.0.as_ref().map(|i| i.started)
    }

    pub fn named(&self, session: &str) {
        let Some(i) = &self.0 else { return };
        *i.session.lock().unwrap_or_else(|p| p.into_inner()) = Some(session.to_string());
        (i.on_named)(session);
    }

    /// Moves a running attempt to `to`; returns the state it has then.
    fn decide(&self, to: AttemptState) -> AttemptState {
        let Some(i) = &self.0 else { return to };
        let _one = i.session.lock().unwrap_or_else(|p| p.into_inner());
        if *i.state.borrow() == AttemptState::Running {
            i.state.send_replace(to);
        }
        let now = *i.state.borrow();
        now
    }

    /// The person stops the attempt. False when it had ended before.
    pub fn cancel(&self) -> bool {
        self.decide(AttemptState::Cancelled) == AttemptState::Cancelled
    }

    /// How the attempt ended. False when the person had stopped it: what was opened has to be ended again.
    pub fn settle(&self, success: bool) -> bool {
        self.decide(if success { AttemptState::Succeeded } else { AttemptState::Failed }) != AttemptState::Cancelled
    }

    pub fn is_cancelled(&self) -> bool {
        self.state() == AttemptState::Cancelled
    }

    /// Ready when the person stopped the attempt; never otherwise.
    pub async fn cancelled(&self) {
        if let Some(i) = &self.0 {
            if i.state.subscribe().wait_for(|s| *s == AttemptState::Cancelled).await.is_ok() {
                return;
            }
        }
        std::future::pending().await
    }

    /// Ready when the attempt has ended, with how; never for the default attempt.
    pub async fn ended(&self) -> AttemptState {
        if let Some(i) = &self.0 {
            if let Ok(s) = i.state.subscribe().wait_for(|s| *s != AttemptState::Running).await {
                return *s;
            }
        }
        std::future::pending().await
    }
}

/// Settles its attempt as failed when it is dropped, unless it is settled by then: for a task that may be aborted or end
/// early, so nobody waits for an end that never comes.
#[derive(Debug)]
pub struct FailOnDrop(pub Attempt);

impl Drop for FailOnDrop {
    fn drop(&mut self) {
        self.0.settle(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_cancel_and_a_success_exclude_each_other() {
        let a = Attempt::new(|_| {});
        assert!(a.cancel() && a.cancel(), "a second cancel says the same");
        assert!(!a.settle(true), "what was opened meanwhile has to go");
        a.cancelled().await;
        assert_eq!(a.ended().await, AttemptState::Cancelled);

        let b = Attempt::new(|_| {});
        assert!(b.settle(true) && !b.cancel());
        assert_eq!((b.state(), b.is_cancelled()), (AttemptState::Succeeded, false));
        let c = Attempt::new(|_| {});
        c.settle(false);
        assert!(!c.cancel() && c.state() == AttemptState::Failed);
    }

    #[tokio::test]
    async fn the_name_is_told_and_the_default_attempt_is_never_cancelled() {
        let told = Arc::new(Mutex::new(Vec::new()));
        let t = told.clone();
        let a = Attempt::new(move |n| t.lock().unwrap().push(n.to_string()));
        assert_eq!(a.session(), None);
        a.named("user-web01");
        assert_eq!((a.session().as_deref(), told.lock().unwrap().as_slice()), (Some("user-web01"), ["user-web01".to_string()].as_slice()));
        let none = Attempt::default();
        none.named("user-web01");
        assert!(none.settle(true) && !none.is_cancelled() && none.session().is_none());
        assert!(tokio::time::timeout(Duration::from_millis(20), none.cancelled()).await.is_err());
    }
}
