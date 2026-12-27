//! The order of an agent's input calls (job-rrg.3).
//!
//! An agent may send a click, a text and a key as parallel calls. `rmcp` runs each request in a task of its own, and the
//! tasks of a multi-threaded runtime start in no fixed order, so the key could reach the session before the text. The
//! lock of the session keeps the actions apart, but it is given in the order in which the tasks ask for it.
//!
//! The order is still known where the connection is read, one message after another: [`Ordered`] gives each input call
//! a [`Turn`] there, and the call waits for the earlier ones of its session before it starts. Calls for sessions with
//! different names do not wait for each other; a call without a name is about "the only session" and may mean any.
//!
//! What this does not do: a program that sends its calls in another order than its model wrote them, or that sends
//! one only after its hook has answered, still decides the order itself. So the descriptions of the tools keep telling agents to
//! send the next input after the result of the last one, which is also the only way to notice that an earlier one was held.

use std::{future::Future, sync::Arc, time::Duration};

use rmcp::{
    model::{ClientRequest, JsonRpcMessage},
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::Transport,
    RoleServer,
};
use serde_json::{Map, Value};
use tokio::sync::watch;

/// The tools that put input into a session on screen, without their prefix. A screenshot is not one of them: it may be what shows why an
/// input does not end.
const INPUT: [&str; 6] = ["click", "move", "scroll", "key", "type", "select"];
const PREFIXES: [&str; 4] = ["tmux_vnc_", "tmux_rdp_", "tmux_web_", "tmux_display_"];

/// How long a call waits for the earlier ones. Then it goes on to the lock of the session, which decides as it did before.
const LONGEST: Duration = Duration::from_secs(60);

/// What an input call is about: the kind of session, and its name when the call gives one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    prefix: &'static str,
    session: Option<String>,
}

impl Place {
    fn of(tool: &str, args: Option<&Map<String, Value>>) -> Option<Place> {
        let prefix = PREFIXES.into_iter().find(|p| tool.strip_prefix(p).is_some_and(|t| INPUT.contains(&t)))?;
        let session = args.and_then(|a| a.get("session")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        Some(Place { prefix, session })
    }

    fn may_be(&self, other: &Place) -> bool {
        self.prefix == other.prefix && (self.session.is_none() || other.session.is_none() || self.session == other.session)
    }
}

/// The place of one call in the order. The call has ended when its last handle is dropped, also when it was cancelled.
#[derive(Debug)]
pub(crate) struct Turn {
    earlier: Vec<watch::Receiver<()>>,
    _ends: watch::Sender<()>,
}

impl Turn {
    /// Waits until the earlier calls have ended, at most [`LONGEST`].
    pub(crate) async fn come(&self) {
        let all = async {
            for e in &self.earlier {
                // Nothing is ever sent: this ends when the sender is dropped.
                let _ = e.clone().changed().await;
            }
        };
        let _ = tokio::time::timeout(LONGEST, all).await;
    }
}

/// The input calls of a connection that have not ended.
#[derive(Default)]
struct Waiting(Vec<(Place, watch::Receiver<()>)>);

impl Waiting {
    fn turn(&mut self, tool: &str, args: Option<&Map<String, Value>>) -> Option<Arc<Turn>> {
        let place = Place::of(tool, args)?;
        self.0.retain(|(_, r)| r.has_changed().is_ok());
        let earlier = self.0.iter().filter(|(p, _)| p.may_be(&place)).map(|(_, r)| r.clone()).collect();
        let (ends, end) = watch::channel(());
        self.0.push((place, end));
        Some(Arc::new(Turn { earlier, _ends: ends }))
    }
}

/// A transport that gives the input calls their turns as it reads them (`Arc<Turn>` in the extensions of the request).
pub(crate) struct Ordered<T> {
    inner: T,
    waiting: Waiting,
}

impl<T> Ordered<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self { inner, waiting: Waiting::default() }
    }
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for Ordered<T> {
    type Error = T::Error;

    fn send(&mut self, item: TxJsonRpcMessage<RoleServer>) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        let mut message = self.inner.receive().await?;
        if let JsonRpcMessage::Request(r) = &mut message {
            if let ClientRequest::CallToolRequest(call) = &mut r.request {
                if let Some(turn) = self.waiting.turn(&call.params.name, call.params.arguments.as_ref()) {
                    call.extensions.insert(turn);
                }
            }
        }
        Some(message)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn place(tool: &str, args: Value) -> Option<Place> {
        Place::of(tool, args.as_object())
    }

    #[test]
    fn only_input_calls_that_may_be_about_one_session_wait_for_each_other() {
        let web = |s: Value| place("tmux_web_click", s).unwrap();
        assert!(web(json!({"session": "a"})).may_be(&place("tmux_web_type", json!({"session": "a", "text": "x"})).unwrap()));
        assert!(web(json!({"session": "a"})).may_be(&web(json!({}))), "the only session may be `a`");
        assert!(!web(json!({"session": "a"})).may_be(&web(json!({"session": "b"}))));
        assert!(!web(json!({})).may_be(&place("tmux_rdp_click", json!({})).unwrap()));
        for other in ["tmux_web_screenshot", "tmux_web_dialog", "tmux_rdp_exec", "tmux_ssh_run", "bd", "click"] {
            assert_eq!(place(other, json!({})), None, "{other}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_waits_for_the_earlier_ones_and_not_for_ever() {
        let mut w = Waiting::default();
        let turn = |w: &mut Waiting, s: &str| w.turn("tmux_vnc_type", json!({"session": s}).as_object()).unwrap();
        let (first, second, other) = (turn(&mut w, "a"), turn(&mut w, "a"), turn(&mut w, "b"));
        first.come().await;
        other.come().await;
        assert!(tokio::time::timeout(Duration::from_secs(5), second.come()).await.is_err(), "the first call still runs");
        drop(first);
        tokio::time::timeout(Duration::from_secs(5), second.come()).await.expect("the first call has ended");
        drop(other);
        let third = turn(&mut w, "a");
        assert_eq!((third.earlier.len(), w.0.len()), (1, 2), "ended calls are forgotten");
        let start = tokio::time::Instant::now();
        third.come().await;
        assert_eq!(start.elapsed(), LONGEST);
    }
}
