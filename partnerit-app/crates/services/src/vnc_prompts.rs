//! The VNC question of the window: the window's [`VncResponder`] for the password of `tmux_vnc_connect` (work package
//! 3.3). The counterpart of `rdp_prompts.rs`; the pattern (a queue the page follows, answers by id, a question leaves
//! the queue when its attempt ends) is the same.
//!
//! Decision: a queue of its own, not one shared with RDP. A VNC question has another shape (no certificate, no
//! fingerprint, the tunnel's SSH end as `via`, an Apple Remote Desktop variant), the RDP page is being built on the RDP
//! queue's contract right now, and a shared queue would change it. The page can show both with one dialog: the fields
//! they have in common (`id`, `kind`, `session`, `purpose`, `target`, `account`) mean the same.
//!
//! # Contract with the page
//!
//! - Event `vnc-prompts`, payload [`VncPromptsView`] `{questions: [VncQuestionView]}`: the whole queue, oldest first,
//!   sent after every change (a question added, answered, dropped because its connection attempt ended, the login
//!   ended). The page shows one question at a time (the first) and keeps the rest waiting.
//! - Command `vnc_prompts_pending()` → [`VncPromptsView`]: the queue now (read once, then follow the event).
//! - Command `vnc_prompt_answer({id, choice, value?})`, `choice` one of:
//!   - `text` with `value` (a string): the password. An empty string is a valid password (a server may set one).
//!   - `cancel`: the connection attempt ends ("cancelled", the agent is told the user closed the window).
//!
//!   Errors (`ApiError` codes): `prompt_not_found` (already answered, or the attempt ended), `prompt_answer_kind`
//!   (`text` without `value`, or `cancel` with one), `services_not_running`.
//!
//! [`VncQuestionView`] fields:
//! - `id`; `kind`: `password` (classic VNC authentication: only the first 8 characters of the password count, the page
//!   should say so) or `apple_account` (the server announced itself as an Apple Remote Desktop server: it may take a
//!   macOS account and password, or fall back to a plain VNC password);
//! - `session` (`ai-...`), `purpose` (for example `VNC 127.0.0.1:5901`, or `VNC localhost:5901 through tester@host:22`),
//!   `target` (`host:port` of the VNC server as the agent named it);
//! - `account`: the account the agent named for an Apple server (absent otherwise). As with RDP the user types only the
//!   password: the account is not editable;
//! - `via`: `account@host:port` of the SSH end when the session runs through a tunnel (absent for a direct connection to
//!   a loopback address). The tunnel's own SSH questions (password, host key) are `ssh-prompts`, not these.
//!
//! # Where the password goes
//!
//! Page → the `vnc_prompt_answer` command → [`Password`] (a `partnerit_vnc::Secret` from the moment it is deserialised,
//! zeroed on drop) → the waiting question's channel → `partnerit-vnc-tools` → the VNC client (`partnerit-vnc`). It is
//! not in an event, a log line, the audit log or a tool result; the audit records only that a password was provided or
//! cancelled. The agent never sees it.
//!
//! # Lifetime of a question
//!
//! A question waits until the page answers it, [`ASK_TIMEOUT`] passes (the client's own time limits do not count the
//! time in the question, so the window applies this one; the attempt is then cancelled), its connection attempt ends
//! first (the future is dropped and the question leaves the queue), or the login ends ([`WindowVncPrompts::cancel_all`]:
//! every open question is answered with a cancel and every later one is cancelled at once).

use partnerit_vnc::{CredentialKind, Secret};
use partnerit_vnc_tools::{PasswordAnswer, PasswordFuture, PasswordRequest, VncResponder};
use serde::{Deserialize, Deserializer, Serialize};
use crate::operator::OperatorSlot;
use partnerit_approvals::Operator;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

/// The event that carries the queue to the page.
pub const EVENT: &str = "vnc-prompts";
/// Longest wait for the user on one question (the same as for the questions of `ssh` and RDP); then the attempt is
/// cancelled.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// One question as the page shows it. Public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VncQuestionView {
    pub id: u64,
    /// `password` or `apple_account`.
    pub kind: &'static str,
    pub session: String,
    /// Who connects: `user` (the person, a direct connection) or `agent`; absent when neither is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_by: Option<&'static str>,
    pub purpose: String,
    /// `host:port`.
    pub target: String,
    pub account: Option<String>,
    pub via: Option<String>,
    /// Milliseconds left before the question is cancelled ([`ASK_TIMEOUT`]) when this was sent; the window counts down
    /// from its receipt.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VncPromptsView {
    pub questions: Vec<VncQuestionView>,
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VncChoice {
    /// The password in the `value` argument.
    Text,
    Cancel,
}

/// The typed password of `vnc_prompt_answer`: a [`Secret`] from the moment it is deserialised. Not `Debug`, not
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
    view: VncQuestionView,
    reply: oneshot::Sender<PasswordAnswer>,
    deadline: std::time::Instant,
}

#[derive(Default)]
struct Inner {
    waiting: Vec<Waiting>,
    next_id: u64,
    /// Set by [`WindowVncPrompts::cancel_all`]: every later question is cancelled at once.
    closed: bool,
}

/// The window's VNC responder. One per login; [`WindowVncPrompts::cancel_all`] ends it.
pub struct WindowVncPrompts {
    me: Weak<WindowVncPrompts>,
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(VncPromptsView) + Send + Sync>,
    timeout: Duration,
    operator: OperatorSlot,
}

/// Removes its question from the queue when the connection attempt drops the future before an answer.
struct Asked {
    id: u64,
    owner: Weak<WindowVncPrompts>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.drop_question(self.id);
        }
    }
}

impl WindowVncPrompts {
    /// `notify` gets the queue after every change (the window sends it to the page as `vnc-prompts`).
    pub fn new(notify: impl Fn(VncPromptsView) + Send + Sync + 'static) -> Arc<WindowVncPrompts> {
        WindowVncPrompts::with_timeout(ASK_TIMEOUT, notify)
    }

    pub fn with_timeout(timeout: Duration, notify: impl Fn(VncPromptsView) + Send + Sync + 'static) -> Arc<WindowVncPrompts> {
        Arc::new_cyclic(|me| WindowVncPrompts {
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

    fn refuse(&self, view: &VncQuestionView) {
        self.operator.refuse("vnc_password", &view.session, None, &format!("{} ({})", view.purpose, view.kind));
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

    pub fn view(&self) -> VncPromptsView {
        VncPromptsView { questions: self.lock().waiting.iter().map(|w| VncQuestionView { answer_within_ms: Some(crate::answer::left_ms(w.deadline)), ..w.view.clone() }).collect() }
    }

    fn changed(&self) {
        (self.notify)(self.view());
    }

    /// Queues a question; `None` after the end of the login.
    fn push(&self, mut view: VncQuestionView, reply: oneshot::Sender<PasswordAnswer>) -> Option<Asked> {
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
    pub fn answer(&self, id: u64, choice: VncChoice, value: Option<Password>) -> Result<(), AnswerError> {
        {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            if !matches!((choice, &value), (VncChoice::Text, Some(_)) | (VncChoice::Cancel, None)) {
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

impl VncResponder for WindowVncPrompts {
    fn operator_attached(&self) -> bool {
        self.operator.attached()
    }

    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        let view = VncQuestionView {
            id: 0,
            kind: if req.kind == CredentialKind::AppleAccount { "apple_account" } else { "password" },
            opened_by: partnerit_desktop_tools::opened_by(&req.session),
            session: req.session,
            purpose: req.purpose,
            target: req.target,
            account: req.account,
            via: req.via,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page side: everything the page was told.
    fn prompts() -> (Arc<WindowVncPrompts>, Arc<Mutex<Vec<VncPromptsView>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (WindowVncPrompts::new(move |v| s.lock().unwrap().push(v)), seen)
    }

    fn request(kind: CredentialKind) -> PasswordRequest {
        PasswordRequest {
            session: "ai-127-0-0-1-vnc-5901".into(),
            purpose: "VNC 127.0.0.1:5901".into(),
            target: "127.0.0.1:5901".into(),
            kind,
            account: if kind == CredentialKind::AppleAccount { Some("tester".into()) } else { None },
            via: None,
        }
    }

    fn typed(s: &str) -> Option<Password> {
        Some(serde_json::from_value(serde_json::json!(s)).unwrap())
    }

    #[tokio::test]
    async fn the_password_goes_to_the_page_and_the_answer_comes_back() {
        let (p, seen) = prompts();
        let pw = p.password(request(CredentialKind::Password));
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.target.as_str(), q.account.as_deref(), q.via.as_deref()), ("password", "127.0.0.1:5901", None, None));
        assert_eq!(p.answer(q.id, VncChoice::Text, None).unwrap_err(), AnswerError::WrongKind, "text needs a value");
        assert_eq!(p.answer(q.id, VncChoice::Cancel, typed("x")).unwrap_err(), AnswerError::WrongKind, "cancel takes no value");
        p.answer(q.id, VncChoice::Text, typed("fake-vnc-password-0001")).unwrap();
        match pw.await {
            PasswordAnswer::Password(s) => assert_eq!(s.expose(), "fake-vnc-password-0001"),
            PasswordAnswer::Cancel => panic!("cancelled"),
        }
        assert_eq!(p.answer(q.id, VncChoice::Cancel, None).unwrap_err(), AnswerError::NotFound, "answered once");
        assert!(p.view().questions.is_empty());
        let events = serde_json::to_string(&*seen.lock().unwrap()).unwrap();
        assert!(!events.contains("fake-vnc-password-0001"), "no answer is in what the page is told");
        assert!(events.contains("\"password\""));
    }

    /// C03: the question says who connects, from the session's name.
    #[tokio::test]
    async fn the_question_says_whether_the_person_or_an_agent_connects() {
        let (p, seen) = prompts();
        for (session, by) in [("ai-127-0-0-1-vnc-5901", Some("agent")), ("user-lab01-vnc-5901", Some("user")), ("link-core", None)] {
            let mut req = request(CredentialKind::Password);
            req.session = session.into();
            let pw = p.password(req);
            let q = p.view().questions[0].clone();
            assert_eq!(q.opened_by, by, "{session}");
            p.answer(q.id, VncChoice::Cancel, None).unwrap();
            assert!(matches!(pw.await, PasswordAnswer::Cancel));
        }
        let events = seen.lock().unwrap().iter().map(|v| serde_json::to_value(v).unwrap()).collect::<Vec<_>>();
        assert!(events.iter().any(|e| e["questions"][0]["opened_by"] == "user"));
        assert!(events.iter().all(|e| e["questions"].as_array().is_none_or(|q| q.iter().all(|q| q["session"] != "link-core" || q.get("opened_by").is_none()))), "absent, not null, when neither is true");
    }

    #[tokio::test]
    async fn an_apple_server_names_the_account_and_a_tunnel_names_its_ssh_end() {
        let (p, _) = prompts();
        let mut req = request(CredentialKind::AppleAccount);
        req.via = Some("tester@gate.example.test:22".into());
        let pw = p.password(req);
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.account.as_deref(), q.via.as_deref()), ("apple_account", Some("tester"), Some("tester@gate.example.test:22")));
        p.answer(q.id, VncChoice::Cancel, None).unwrap();
        assert!(matches!(pw.await, PasswordAnswer::Cancel));
    }

    #[tokio::test]
    async fn an_ended_attempt_leaves_the_queue_and_the_end_of_the_login_cancels_everything() {
        let (p, _) = prompts();
        let gone = p.password(request(CredentialKind::Password));
        assert_eq!(p.view().questions.len(), 1);
        drop(gone);
        assert!(p.view().questions.is_empty(), "the question of an attempt that ended leaves the queue");

        let a = p.password(request(CredentialKind::Password));
        let b = p.password(request(CredentialKind::AppleAccount));
        assert_eq!(p.view().questions.iter().map(|q| q.kind).collect::<Vec<_>>(), ["password", "apple_account"], "oldest first");
        p.cancel_all();
        assert!(matches!(a.await, PasswordAnswer::Cancel));
        assert!(matches!(b.await, PasswordAnswer::Cancel));
        assert!(p.view().questions.is_empty());
        assert!(matches!(p.password(request(CredentialKind::Password)).await, PasswordAnswer::Cancel), "nothing is asked after the end");
        assert!(p.view().questions.is_empty());
    }

    #[tokio::test]
    async fn a_question_nobody_answers_is_cancelled_after_the_time_limit() {
        let p = WindowVncPrompts::with_timeout(Duration::from_millis(100), |_| {});
        let pw = p.password(request(CredentialKind::Password));
        assert_eq!(p.view().questions.len(), 1);
        assert!(matches!(pw.await, PasswordAnswer::Cancel));
        assert!(p.view().questions.is_empty(), "the timed-out question left the queue");
    }

    #[tokio::test]
    async fn without_a_window_the_password_is_refused_at_once_and_with_one_it_is_asked() {
        let (p, _) = prompts();
        let (operator, here) = crate::operator::switchable();
        p.set_operator(operator.clone());
        let quick = std::time::Duration::from_millis(200);

        let pw = p.password(request(CredentialKind::Password));
        assert_eq!(p.view().questions.len(), 1, "asked with a window");
        let id = p.view().questions[0].id;
        p.answer(id, VncChoice::Text, typed("fake-vnc-password-0001")).unwrap();
        assert!(matches!(pw.await, PasswordAnswer::Password(_)));

        here.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!p.operator_attached());
        for kind in [CredentialKind::Password, CredentialKind::AppleAccount] {
            assert!(matches!(tokio::time::timeout(quick, p.password(request(kind))).await.unwrap(), PasswordAnswer::Cancel));
        }
        assert!(p.view().questions.is_empty(), "nothing waits for a person");

        here.store(true, std::sync::atomic::Ordering::SeqCst);
        let open = p.password(request(CredentialKind::Password));
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        p.refuse_open();
        assert!(matches!(tokio::time::timeout(quick, open).await.unwrap(), PasswordAnswer::Cancel));

        let steps = operator.refused_steps();
        assert_eq!(steps.len(), 3);
        assert!(steps.iter().all(|s| s.kind == "vnc_password" && s.session.as_deref() == Some("ai-127-0-0-1-vnc-5901")));
        assert!(!serde_json::to_string(&steps.iter().map(|s| s.to_json()).collect::<Vec<_>>()).unwrap().contains("fake-vnc-password-0001"));
    }
}
