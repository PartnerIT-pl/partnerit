//! The password window: the window's [`PromptResponder`] for the questions of `ssh` and `su` (password, verification
//! code, passphrase, host key, security-key touch).
//!
//! A question waits in a queue until the page answers it ([`WindowPrompts::answer`]); the page shows one at a time. The
//! page is told about the queue with the `ssh-prompts` event, which carries only public text: the question as `ssh`
//! gave it, the session, what the launch is for and the host key's fingerprint. Never an answer.
//!
//! The typed answer goes page → the `prompt_answer` command → [`Typed`] (the library's [`Secret`] from the moment it
//! is deserialised) → the waiting question's channel → the askpass endpoint → the core in askpass mode → `ssh`. It is not in an
//! event, a log line, the audit log or a tool result. A host-key or confirmation question takes only yes or no; a typed
//! answer to it is refused here (the library would also turn it into `no`).

use partnerit_ssh::askpass::{PromptAnswer, PromptFuture, PromptRequest, PromptResponder, Secret};
use serde::{Deserialize, Deserializer, Serialize};
use crate::operator::OperatorSlot;
use partnerit_approvals::Operator;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;

/// The event that carries the queue to the page.
pub const EVENT: &str = "ssh-prompts";
/// Notices (a security-key touch) kept at most; older ones are dropped.
const MAX_NOTICES: usize = 5;

/// One question as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuestionView {
    pub id: u64,
    /// `PromptKind::as_str`: `host_key_unknown`, `password`, `su_password`, ...
    pub kind: &'static str,
    /// The question as `ssh` (or `su`) put it, untranslated.
    pub text: String,
    pub session: String,
    /// What the launch is for, for example `ssh tester@127.0.0.1 port 22`.
    pub purpose: String,
    /// The conversation whose call made `ssh` or `su` ask, when known (an identifier, as in the audit records and the
    /// agent launches' `conversation`): with `session` it tells the window where the question belongs (owner's decision
    /// 1 of `credential-handoff.md`).
    pub conversation: Option<String>,
    pub fingerprint: Option<String>,
    /// Answered with buttons (accept / refuse), not with a text field.
    pub yes_no: bool,
    pub host_key: bool,
    /// Milliseconds left before the question is cancelled when this was sent; the window counts down from its receipt.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// Information only: "touch your security key".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoticeView {
    pub id: u64,
    pub text: String,
    pub session: String,
    pub purpose: String,
    /// As in [`QuestionView::conversation`].
    pub conversation: Option<String>,
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PromptsView {
    pub questions: Vec<QuestionView>,
    pub notices: Vec<NoticeView>,
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// The typed value in the `value` argument.
    Text,
    Yes,
    No,
    Cancel,
}

/// The typed value of `prompt_answer`: a [`Secret`] from the moment it is deserialised. Not `Debug`, not `Serialize`.
pub struct Typed(Secret);

impl Typed {
    /// The value of an answer that arrived over the link, already a [`Secret`]: moved in, never copied.
    pub fn from_secret(secret: Secret) -> Typed {
        Typed(secret)
    }
}

impl<'de> Deserialize<'de> for Typed {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Typed, D::Error> {
        // The string is moved into the Secret, not copied. Copies made before this point (the IPC request body, the
        // JSON value Tauri parses it into) are outside this code and are not zeroed.
        String::deserialize(d).map(|s| Typed(Secret::new(s)))
    }
}

/// Why an answer was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    /// No such question is waiting (answered, timed out, its `ssh` ended).
    NotFound,
    /// A text for a yes/no question, yes/no for a text question, or a text without a value.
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
    view: QuestionView,
    reply: oneshot::Sender<PromptAnswer>,
    deadline: Option<std::time::Instant>,
}

#[derive(Default)]
struct Inner {
    waiting: Vec<Waiting>,
    notices: Vec<NoticeView>,
    /// Set by [`WindowPrompts::cancel_all`]: every later question is cancelled at once.
    closed: bool,
}

/// The window's responder. One per login; [`WindowPrompts::cancel_all`] ends it.
pub struct WindowPrompts {
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(PromptsView) + Send + Sync>,
    operator: OperatorSlot,
}

impl WindowPrompts {
    /// `notify` gets the queue after every change (the window sends it to the page).
    pub fn new(notify: impl Fn(PromptsView) + Send + Sync + 'static) -> WindowPrompts {
        WindowPrompts { inner: Mutex::new(Inner::default()), notify: Box::new(notify), operator: OperatorSlot::default() }
    }

    /// The operator window: without an attached window a question is refused at once ([`crate::operator`]).
    pub fn set_operator(&self, operator: Arc<Operator>) {
        self.operator.set(operator);
    }

    /// Records a refused question: its kind and the question as `ssh` (or `su`) put it, which never holds an answer.
    fn refuse(&self, view: &QuestionView) {
        let kind = if view.host_key {
            "host_key"
        } else if view.kind.starts_with("su") {
            "su_password"
        } else {
            "ssh_password"
        };
        self.operator.refuse(kind, &view.session, None, &format!("{}: {}", view.purpose, view.text.trim()));
    }

    /// The window detached: every open question is refused (recorded) and answered with a cancel. Later questions are
    /// refused at once while no window is attached; notices stay (they wait for nothing).
    pub fn refuse_open(&self) {
        let open: Vec<Waiting> = self.lock().waiting.drain(..).collect();
        if open.is_empty() {
            return;
        }
        for w in open {
            self.refuse(&w.view);
            let _ = w.reply.send(PromptAnswer::Cancel);
        }
        self.changed();
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The queue as the page sees it.
    pub fn view(&self) -> PromptsView {
        let inner = self.lock();
        PromptsView {
            questions: inner.waiting.iter().map(|w| QuestionView { answer_within_ms: w.deadline.map(crate::answer::left_ms), ..w.view.clone() }).collect(),
            notices: inner.notices.clone(),
        }
    }

    fn changed(&self) {
        (self.notify)(self.view());
    }

    /// The user's answer to question `id`.
    pub fn answer(&self, id: u64, choice: Choice, value: Option<Typed>) -> Result<(), AnswerError> {
        let answer = {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            let yes_no = inner.waiting[i].view.yes_no;
            let answer = match (choice, value, yes_no) {
                (Choice::Cancel, _, _) => PromptAnswer::Cancel,
                (Choice::Yes, None, true) => PromptAnswer::Yes,
                (Choice::No, None, true) => PromptAnswer::No,
                (Choice::Text, Some(Typed(secret)), false) => PromptAnswer::Text(secret),
                _ => return Err(AnswerError::WrongKind),
            };
            let w = inner.waiting.remove(i);
            // The receiver is gone when the question was dropped at the same moment; nothing to do then.
            let _ = w.reply.send(answer);
            Ok(())
        };
        self.changed();
        answer
    }

    /// The user closed a notice.
    pub fn dismiss_notice(&self, id: u64) {
        self.lock().notices.retain(|n| n.id != id);
        self.changed();
    }

    /// The login ended: every open question is answered with a cancel, notices are cleared, and every later question
    /// is cancelled at once.
    pub fn cancel_all(&self) {
        {
            let mut inner = self.lock();
            inner.closed = true;
            for w in inner.waiting.drain(..) {
                let _ = w.reply.send(PromptAnswer::Cancel);
            }
            inner.notices.clear();
        }
        self.changed();
    }
}

fn view_of(req: &PromptRequest) -> QuestionView {
    QuestionView {
        id: req.id,
        kind: req.kind.as_str(),
        text: req.text.clone(),
        session: req.session.clone(),
        purpose: req.purpose.clone(),
        conversation: req.conversation.clone(),
        fingerprint: req.fingerprint.clone(),
        yes_no: req.kind.is_yes_no(),
        host_key: req.kind.is_host_key(),
        answer_within_ms: req.deadline.map(crate::answer::left_ms),
    }
}

impl PromptResponder for WindowPrompts {
    fn operator_attached(&self) -> bool {
        self.operator.attached()
    }

    fn ask(&self, req: PromptRequest) -> PromptFuture {
        if !self.operator.attached() {
            self.refuse(&view_of(&req));
            return Box::pin(async { PromptAnswer::Cancel });
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.lock();
            if inner.closed {
                return Box::pin(async { PromptAnswer::Cancel });
            }
            inner.waiting.push(Waiting { view: view_of(&req), reply: tx, deadline: req.deadline });
        }
        self.changed();
        Box::pin(async move { rx.await.unwrap_or(PromptAnswer::Cancel) })
    }

    fn dismissed(&self, id: u64) {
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

    fn notice(&self, req: &PromptRequest) {
        {
            let mut inner = self.lock();
            if inner.closed {
                return;
            }
            inner.notices.push(NoticeView { id: req.id, text: req.text.clone(), session: req.session.clone(), purpose: req.purpose.clone(), conversation: req.conversation.clone() });
            let extra = inner.notices.len().saturating_sub(MAX_NOTICES);
            inner.notices.drain(..extra);
        }
        self.changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_ssh::askpass::PromptKind;
    use std::sync::Arc;

    fn req(id: u64, kind: PromptKind, text: &str) -> PromptRequest {
        PromptRequest {
            id,
            launch: 1,
            session: "ai-127-0-0-1".into(),
            purpose: "ssh tester@127.0.0.1 port 2222".into(),
            kind,
            text: text.into(),
            fingerprint: if kind.is_host_key() { Some("SHA256:fake".into()) } else { None },
            conversation: Some("conv-prompts-test".into()),
            deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(120)),
        }
    }

    fn typed(s: &str) -> Option<Typed> {
        Some(serde_json::from_value(serde_json::json!(s)).unwrap())
    }

    fn prompts() -> (Arc<WindowPrompts>, Arc<Mutex<Vec<PromptsView>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (Arc::new(WindowPrompts::new(move |v| s.lock().unwrap().push(v))), seen)
    }

    #[tokio::test]
    async fn a_question_carries_the_time_left_to_answer() {
        let (p, seen) = prompts();
        let _q = p.ask(req(1, PromptKind::Password, "tester@127.0.0.1's password: "));
        let left = p.view().questions[0].answer_within_ms.expect("a limit");
        assert!(left <= 120_000 && left > 110_000, "{left}");
        let sent = serde_json::to_value(seen.lock().unwrap().last().unwrap()).unwrap();
        assert!(sent["questions"][0]["answerWithinMs"].as_u64().is_some(), "{sent}");
        // A question made without a limit has none.
        let mut r = req(2, PromptKind::Password, "again: ");
        r.deadline = None;
        let _n = p.ask(r);
        assert_eq!(p.view().questions[1].answer_within_ms, None);
    }

    #[tokio::test]
    async fn questions_queue_and_each_gets_its_own_answer() {
        let (p, seen) = prompts();
        let host_key = p.ask(req(1, PromptKind::HostKeyUnknown, "The authenticity of host ... (yes/no/[fingerprint])? "));
        let password = p.ask(req(2, PromptKind::Password, "tester@127.0.0.1's password: "));
        let v = p.view();
        assert_eq!(v.questions.iter().map(|q| q.id).collect::<Vec<_>>(), [1, 2], "oldest first");
        assert!(v.questions[0].yes_no && v.questions[0].host_key && v.questions[0].fingerprint.is_some());
        assert!(!v.questions[1].yes_no);

        assert_eq!(p.answer(1, Choice::Text, typed("fake-text")).unwrap_err(), AnswerError::WrongKind, "the host key takes buttons only");
        assert_eq!(p.answer(2, Choice::Yes, None).unwrap_err(), AnswerError::WrongKind);
        assert_eq!(p.answer(2, Choice::Text, None).unwrap_err(), AnswerError::WrongKind, "a text answer needs a value");
        p.answer(1, Choice::Yes, None).unwrap();
        assert!(matches!(host_key.await, PromptAnswer::Yes));
        p.answer(2, Choice::Text, typed("fake-ssh-password-0001")).unwrap();
        match password.await {
            PromptAnswer::Text(s) => assert_eq!(s.expose(), "fake-ssh-password-0001"),
            other => panic!("{other:?}"),
        }
        assert_eq!(p.answer(2, Choice::Cancel, None).unwrap_err(), AnswerError::NotFound, "answered once");
        assert!(p.view().questions.is_empty());
        let events = serde_json::to_string(&*seen.lock().unwrap()).unwrap();
        assert!(!events.contains("fake-ssh-password-0001") && !events.contains("fake-text"), "no answer is in what the page is told");
    }

    #[tokio::test]
    async fn cancel_dismissal_and_the_end_of_the_login() {
        let (p, _) = prompts();
        let a = p.ask(req(1, PromptKind::Password, "a"));
        p.answer(1, Choice::Cancel, None).unwrap();
        assert!(matches!(a.await, PromptAnswer::Cancel));

        let gone = p.ask(req(2, PromptKind::Password, "b"));
        p.dismissed(2);
        assert!(p.view().questions.is_empty(), "a question whose ssh ended leaves the queue");
        drop(gone);

        p.notice(&req(3, PromptKind::Notice, "Confirm user presence for key ED25519-SK SHA256:fake"));
        assert_eq!(p.view().notices.len(), 1);
        let open = p.ask(req(4, PromptKind::SuPassword, "Password of account root on server x"));
        p.cancel_all();
        assert!(matches!(open.await, PromptAnswer::Cancel), "an open question is answered with a cancel");
        let v = p.view();
        assert!(v.questions.is_empty() && v.notices.is_empty());
        assert!(matches!(p.ask(req(5, PromptKind::Password, "c")).await, PromptAnswer::Cancel), "nothing is asked after the end");
        assert!(p.view().questions.is_empty());
    }

    /// Resolves within a moment: nothing waited for a person.
    async fn at_once<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_millis(200), f).await.expect("answered at once")
    }

    #[tokio::test]
    async fn without_a_window_every_question_is_refused_at_once_and_listed_and_with_one_it_is_asked() {
        let (p, _) = prompts();
        let (operator, here) = crate::operator::switchable();
        p.set_operator(operator.clone());

        // A window: asked, and the typed answer goes through.
        let asked = p.ask(req(1, PromptKind::Password, "tester@127.0.0.1's password: "));
        assert_eq!(p.view().questions.len(), 1, "asked with a window");
        assert!(p.operator_attached());
        p.answer(1, Choice::Text, typed("fake-ssh-password-0001")).unwrap();
        assert!(matches!(asked.await, PromptAnswer::Text(_)));

        // No window: the password, the su password and the host key are refused at once, nothing is queued.
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!p.operator_attached());
        for (id, kind, text) in [
            (2, PromptKind::Password, "tester@127.0.0.1's password: "),
            (3, PromptKind::SuPassword, "Password of account root on server x"),
            (4, PromptKind::HostKeyUnknown, "The authenticity of host ... (yes/no/[fingerprint])? "),
        ] {
            assert!(matches!(at_once(p.ask(req(id, kind, text))).await, PromptAnswer::Cancel));
        }
        assert!(p.view().questions.is_empty(), "nothing waits for a person");

        // A question open when the window detaches is refused then.
        here.store(true, std::sync::atomic::Ordering::SeqCst);
        let open = p.ask(req(5, PromptKind::Password, "tester@127.0.0.1's password: "));
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        p.refuse_open();
        assert!(matches!(at_once(open).await, PromptAnswer::Cancel));
        assert!(p.view().questions.is_empty());

        let steps = operator.refused_steps();
        assert_eq!(steps.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(), ["ssh_password", "su_password", "host_key", "ssh_password"]);
        assert!(steps.iter().all(|s| s.session.as_deref() == Some("ai-127-0-0-1") && s.summary.starts_with("ssh tester@127.0.0.1 port 2222: ")));
        let listed = serde_json::to_string(&steps.iter().map(|s| s.to_json()).collect::<Vec<_>>()).unwrap();
        assert!(!listed.contains("fake-ssh-password-0001"), "no answer is in the list");
    }
}
