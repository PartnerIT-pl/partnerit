//! The question of the device consoles in the window: the window's [`ConsoleResponder`] for a password a device asks for over
//! Telnet or a serial port. The counterpart of `vnc_prompts.rs` with the same pattern (a queue the page follows, answers by
//! id, a question leaves the queue when what asked it ends) and a queue of its own, for the same reason: other fields.
//!
//! # Contract with the page
//!
//! - Event `console-prompts`, payload [`ConsolePromptsView`] `{questions: [ConsoleQuestionView]}`: the whole queue, oldest
//!   first, after every change.
//! - Command `console_prompts_pending()` -> [`ConsolePromptsView`]: the queue now (read once, then follow the event).
//! - Command `console_prompt_answer({id, choice, value?})`: `choice` `text` with `value` (the password; an empty one is
//!   valid: many consoles take Enter) or `cancel`. After a cancel the device still waits: the agent is told to leave the
//!   question or to ask the person to take control.
//!
//!   Errors (`ApiError` codes): `prompt_not_found`, `prompt_answer_kind`, `services_not_running`.
//!
//! [`ConsoleQuestionView`] fields: `id`; `kind` (`password`); `session`; `opened_by` (`agent`; absent when it is not one);
//! `interface` (`telnet` or `serial`); `target` (`host:port`, or the serial port's name); `account` (the account the agent
//! named, absent when it named none: the device may have asked for one before); `prompt`: the device's own words
//! (`Password:`), from an untrusted device, so the page shows them as a quotation; `unencrypted`: true for Telnet, where the
//! password travels readable over the network, and the page says so BEFORE the person types it; `answerWithinMs`.
//!
//! The person's own consoles ask nothing here: the person types into the terminal.
//!
//! # Where the password goes
//!
//! Page -> the `console_prompt_answer` command -> [`Password`] (a `partnerit_credentials::Secret` from the moment it is
//! deserialised, zeroed on drop) -> the waiting question's channel -> `partnerit-console` -> the wire. It is not in an event,
//! a log line, the audit log or a tool result; the record `console_password_prompt` says only how the question ended. The
//! agent never sees it, and what a device echoes of it is taken off the screen's history before the agent reads on.
//!
//! # Lifetime of a question
//!
//! Until the page answers it, [`ASK_TIMEOUT`] passes, the session ends or the person takes it (`withdraw`), the window
//! detaches, or the login ends ([`WindowConsolePrompts::cancel_all`]).

use partnerit_console::{ConsoleResponder, PasswordAnswer, PasswordFuture, PasswordRequest};
use partnerit_credentials::Secret;
use serde::{Deserialize, Deserializer, Serialize};
use crate::operator::OperatorSlot;
use partnerit_approvals::Operator;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

/// The event that carries the queue to the page.
pub const EVENT: &str = "console-prompts";
/// Longest wait for the user on one question (the same as for the other questions); then it is cancelled.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// One question as the page shows it. Public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsoleQuestionView {
    pub id: u64,
    /// `password`.
    pub kind: &'static str,
    pub session: String,
    /// `agent`; absent for any other session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_by: Option<&'static str>,
    /// `telnet` or `serial`.
    pub interface: &'static str,
    /// `host:port`, or the name of the serial port.
    pub target: String,
    pub account: Option<String>,
    /// The device's own words.
    pub prompt: String,
    /// The password travels readable over a network.
    pub unencrypted: bool,
    /// Milliseconds left before the question is cancelled ([`ASK_TIMEOUT`]) when this was sent; the window counts down
    /// from its receipt.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConsolePromptsView {
    pub questions: Vec<ConsoleQuestionView>,
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleChoice {
    /// The password in the `value` argument.
    Text,
    Cancel,
}

/// The typed password of `console_prompt_answer`: a [`Secret`] from the moment it is deserialised. Not `Debug`, not
/// `Serialize`.
pub struct Password(Secret);

impl Password {
    /// The value of an answer that arrived over the link, already a [`Secret`]: moved in, never copied.
    pub fn from_secret(secret: Secret) -> Password {
        Password(secret)
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Password, D::Error> {
        // As in `rdp_prompts::Password`: the string is moved into the Secret. Copies made before this point (the IPC
        // request body, the JSON value Tauri parses it into) are outside this code and are not zeroed.
        String::deserialize(d).map(|s| Password(Secret::new(s)))
    }
}

/// Why an answer was not taken (the same codes as `rdp_prompts::AnswerError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    NotFound,
    WrongKind,
}

impl AnswerError {
    pub fn code(self) -> &'static str {
        match self {
            AnswerError::NotFound => "prompt_not_found",
            AnswerError::WrongKind => "prompt_answer_kind",
        }
    }
}

struct Waiting {
    view: ConsoleQuestionView,
    reply: oneshot::Sender<PasswordAnswer>,
    deadline: std::time::Instant,
}

#[derive(Default)]
struct Inner {
    waiting: Vec<Waiting>,
    next_id: u64,
    /// Set by [`WindowConsolePrompts::cancel_all`]: every later question is cancelled at once.
    closed: bool,
}

/// The window's console responder. One per login; [`WindowConsolePrompts::cancel_all`] ends it.
pub struct WindowConsolePrompts {
    me: Weak<WindowConsolePrompts>,
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(ConsolePromptsView) + Send + Sync>,
    timeout: Duration,
    operator: OperatorSlot,
}

/// Removes its question from the queue when the connection attempt drops the future before an answer.
struct Asked {
    id: u64,
    owner: Weak<WindowConsolePrompts>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.drop_question(self.id);
        }
    }
}

impl WindowConsolePrompts {
    /// `notify` gets the queue after every change (the window sends it to the page as `console-prompts`).
    pub fn new(notify: impl Fn(ConsolePromptsView) + Send + Sync + 'static) -> Arc<WindowConsolePrompts> {
        WindowConsolePrompts::with_timeout(ASK_TIMEOUT, notify)
    }

    pub fn with_timeout(timeout: Duration, notify: impl Fn(ConsolePromptsView) + Send + Sync + 'static) -> Arc<WindowConsolePrompts> {
        Arc::new_cyclic(|me| WindowConsolePrompts {
            me: me.clone(),
            inner: Mutex::new(Inner { next_id: 1, ..Inner::default() }),
            notify: Box::new(notify),
            timeout,
            operator: OperatorSlot::default(),
        })
    }

    /// The operator window: without an attached window a question is refused at once ([`crate::operator`]).
    pub fn set_operator(&self, operator: Arc<Operator>) {
        self.operator.set(operator);
    }

    fn refuse(&self, view: &ConsoleQuestionView) {
        self.operator.refuse("console_password", &view.session, None, &format!("{} console {}", view.interface, view.target));
    }

    /// The window detached: every open question is refused (recorded) and answered with a cancel. Later questions are
    /// refused at once while no window is attached.
    pub fn refuse_open(&self) {
        let open: Vec<Waiting> = self.lock().waiting.drain(..).collect();
        if open.is_empty() {
            return;
        }
        for w in open {
            self.refuse(&w.view);
            drop(w.reply.send(PasswordAnswer::Cancel));
        }
        self.changed();
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn view(&self) -> ConsolePromptsView {
        ConsolePromptsView { questions: self.lock().waiting.iter().map(|w| ConsoleQuestionView { answer_within_ms: Some(crate::answer::left_ms(w.deadline)), ..w.view.clone() }).collect() }
    }

    fn changed(&self) {
        (self.notify)(self.view());
    }

    /// Queues a question; `None` after the end of the login.
    fn push(&self, mut view: ConsoleQuestionView, reply: oneshot::Sender<PasswordAnswer>) -> Option<Asked> {
        if !self.operator.attached() {
            self.refuse(&view);
            return None;
        }
        let id = {
            let mut inner = self.lock();
            if inner.closed {
                return None;
            }
            view.id = inner.next_id;
            inner.next_id += 1;
            let id = view.id;
            inner.waiting.push(Waiting { view, reply, deadline: crate::answer::deadline_in(self.timeout) });
            id
        };
        self.changed();
        Some(Asked { id, owner: self.me.clone() })
    }

    fn drop_question(&self, id: u64) {
        let removed = {
            let mut inner = self.lock();
            let before = inner.waiting.len();
            inner.waiting.retain(|w| w.view.id != id);
            before != inner.waiting.len()
        };
        if removed {
            self.changed();
        }
    }

    /// The user's answer to question `id`.
    pub fn answer(&self, id: u64, choice: ConsoleChoice, value: Option<Password>) -> Result<(), AnswerError> {
        {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            if !matches!((choice, &value), (ConsoleChoice::Text, Some(_)) | (ConsoleChoice::Cancel, None)) {
                return Err(AnswerError::WrongKind);
            }
            // The receiver is gone when the attempt ended at the same moment; nothing to do then.
            let _ = inner.waiting.remove(i).reply.send(match value {
                Some(Password(secret)) => PasswordAnswer::Password(secret),
                None => PasswordAnswer::Cancel,
            });
        }
        self.changed();
        Ok(())
    }

    /// The login ended: every open question is answered with a cancel, and every later question is cancelled at once.
    pub fn cancel_all(&self) {
        self.cancel(true);
    }

    /// Cancels every open question and keeps the queue open ("end all": the sessions end, the services stay).
    pub fn cancel_open(&self) {
        self.cancel(false);
    }

    fn cancel(&self, close: bool) {
        {
            let mut inner = self.lock();
            inner.closed |= close;
            for w in inner.waiting.drain(..) {
                drop(w.reply.send(PasswordAnswer::Cancel));
            }
        }
        self.changed();
    }
}

impl ConsoleResponder for WindowConsolePrompts {
    fn operator_attached(&self) -> bool {
        self.operator.attached()
    }

    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        let view = ConsoleQuestionView {
            id: 0,
            kind: "password",
            opened_by: partnerit_desktop_tools::opened_by(&req.session),
            unencrypted: req.interface.over_network(),
            interface: req.interface.as_str(),
            session: req.session,
            target: req.target,
            account: req.account,
            prompt: req.prompt,
            answer_within_ms: None,
        };
        let (tx, rx) = oneshot::channel();
        let Some(asked) = self.push(view, tx) else { return Box::pin(async { PasswordAnswer::Cancel }) };
        let timeout = self.timeout;
        Box::pin(async move {
            let _asked = asked;
            match tokio::time::timeout(timeout, rx).await {
                Ok(answer) => answer.unwrap_or(PasswordAnswer::Cancel),
                Err(_) => PasswordAnswer::Cancel,
            }
        })
    }

    fn withdraw(&self, session: &str) {
        let gone: Vec<Waiting> = {
            let mut inner = self.lock();
            let (gone, stay) = std::mem::take(&mut inner.waiting).into_iter().partition(|w| w.view.session == session);
            inner.waiting = stay;
            gone
        };
        if gone.is_empty() {
            return;
        }
        for w in gone {
            drop(w.reply.send(PasswordAnswer::Cancel));
        }
        self.changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_console::Interface;

    fn request(session: &str, interface: Interface) -> PasswordRequest {
        PasswordRequest { session: session.into(), interface, target: "sw01.example.test:23".into(), account: None, prompt: "Password:".into() }
    }

    fn typed(s: &str) -> Option<Password> {
        Some(serde_json::from_value(serde_json::json!(s)).unwrap())
    }

    #[tokio::test]
    async fn the_password_goes_to_the_page_and_the_answer_comes_back() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let p = WindowConsolePrompts::new(move |v| s.lock().unwrap().push(serde_json::to_string(&v).unwrap()));
        let pw = p.password(request("ai-sw01-telnet", Interface::Telnet));
        let v = serde_json::to_value(p.view()).unwrap();
        let q = &v["questions"][0];
        assert_eq!((&q["kind"], &q["interface"], &q["prompt"], &q["unencrypted"], &q["opened_by"]), (&"password".into(), &"telnet".into(), &"Password:".into(), &true.into(), &"agent".into()));
        assert!(q["answerWithinMs"].as_u64().is_some_and(|ms| ms > 100_000));
        let id = q["id"].as_u64().unwrap();
        assert_eq!(p.answer(id, ConsoleChoice::Text, None).unwrap_err(), AnswerError::WrongKind);
        p.answer(id, ConsoleChoice::Text, typed("fake-console-password")).unwrap();
        assert!(matches!(pw.await, PasswordAnswer::Password(s) if s.expose() == "fake-console-password"));
        assert_eq!(p.answer(id, ConsoleChoice::Cancel, None).unwrap_err(), AnswerError::NotFound);
        assert!(!seen.lock().unwrap().join("").contains("fake-console-password"), "no answer is in what the page is told");
        assert!(!p.view().questions.iter().any(|_| true));
    }

    #[tokio::test]
    async fn a_question_ends_with_its_session_its_time_the_window_and_the_login() {
        let p = WindowConsolePrompts::with_timeout(Duration::from_millis(200), |_| {});
        let (a, b) = (p.password(request("ai-a-serial", Interface::Serial)), p.password(request("ai-b-telnet", Interface::Telnet)));
        assert!(!p.view().questions[0].unencrypted, "a cable is no network");
        p.withdraw("ai-a-serial");
        assert!(matches!(a.await, PasswordAnswer::Cancel));
        assert_eq!(p.view().questions.iter().map(|q| q.session.as_str()).collect::<Vec<_>>(), ["ai-b-telnet"]);
        assert!(matches!(b.await, PasswordAnswer::Cancel), "nobody answered in time");
        assert!(p.view().questions.is_empty());
        let (operator, here) = crate::operator::switchable();
        p.set_operator(operator.clone());
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!p.operator_attached() && matches!(p.password(request("ai-b-telnet", Interface::Telnet)).await, PasswordAnswer::Cancel));
        assert!(operator.refused_steps().iter().all(|s| s.kind == "console_password"));
        here.store(true, std::sync::atomic::Ordering::SeqCst);
        let open = p.password(request("ai-b-telnet", Interface::Telnet));
        p.cancel_all();
        assert!(matches!(open.await, PasswordAnswer::Cancel) && matches!(p.password(request("ai-b-telnet", Interface::Telnet)).await, PasswordAnswer::Cancel));
    }
}
