//! The questions of web sessions in the window: the window's [`WebResponder`] (work package 8.3). The counterpart of
//! `rdp_prompts.rs` for the browser: a new site, an untrusted certificate, a password or one-time code, HTTP
//! authentication and the agent's request to the user.
//!
//! # Contract with the page
//!
//! - Event `web-prompts`, payload [`WebPromptsView`] `{questions: [WebQuestionView]}`: the whole queue, oldest first,
//!   sent after every change (a question added, answered, dropped because its time ran out, the login ended). The page
//!   shows one question at a time (the first) and keeps the rest waiting. Several questions of one session may be open
//!   (a page loads a frame from another site while a certificate is asked); the user answers them in order.
//! - Command `web_prompts_pending()` -> [`WebPromptsView`]: the queue now (the page reads it once, then follows the
//!   event).
//! - Command `web_prompt_answer({id, choice, value?, account?})`, `choice` one of:
//!   - `allow` / `refuse`: an `origin` question. `allow` lets this session reach the site from now on (until the
//!     session ends); `refuse` blocks it for the session and the request that asked fails. The same for a `host`
//!     question: a local-browser session's connection to the host is opened (from now on) or refused.
//!   - `accept` / `reject`: a `certificate` question. `accept` trusts the certificate for this origin from now on (its
//!     fingerprint is written to `<data directory>/web/known_certificates`; a changed certificate replaces the one
//!     known); `reject` blocks. The page makes `reject` the default of a changed certificate (`known_fingerprint` is
//!     set) and says plainly that it changed.
//!   - `text` with `value`: a `secret` question (the password or one-time code the user types; an empty string is a
//!     valid value) or an `auth` question (`value` is the password and `account` the account name, which the user
//!     types as well: the server's challenge names none).
//!   - `done` / `declined`: an `ask_user` question. `done`: the user did what the agent asked (the page hands control
//!     back first, `web_session_resume`, when the user had taken it); `declined`: the user will not.
//!   - `cancel`: any kind: the safe answer (`refuse`, `reject`, no value, `declined`).
//!
//!   Errors (`ApiError` codes): `prompt_not_found` (already answered, or the question's time ran out first),
//!   `prompt_answer_kind` (a choice that does not belong to the kind, `text` without `value` or for `auth` without
//!   `account`, a `value` with another choice), `services_not_running`.
//!
//! [`WebQuestionView`] fields (absent fields are not sent):
//! - always: `id`; `kind`: `origin`, `host`, `certificate`, `secret`, `auth` or `ask_user`; `session` (`ai-web-...`); `purpose`
//!   (what the agent opened the session for; empty for `ask_user`'s own text, which is `message`); `origin` (the
//!   site the question is about; for `ask_user` the current page's);
//! - `origin`: `url` (origin and path, never a query), `cause` (`api` for an agent's tool, `redirect`, or the browser's
//!   reason such as `anchorClick` or `scriptInitiated`), `top_level` (the tab's own document, not a frame), `redirect`,
//!   `frame` (the frame's identifier), `before_opening` (an agent's tunnel that ends elsewhere than the address says: `allow`
//!   counts for the address and the tunnel's end until the core ends, `refuse` for nothing further), `outside` (`{agent_workspace, hosts}` as in `workspace_gate.rs`: the site belongs to
//!   a host outside the workspace of the agent; `allow` still allows only the site in this session). The page says who caused it: the agent's tool, a link, a redirect or a script;
//! - `host` (a local-browser session, its browser on the window's computer: a connection its page wants to a public
//!   host that is neither an approved site's nor of the same site; `partnerit-web-tools`' `relay_rule.rs`): `host`
//!   (the name or address the page asked for), `port`; `origin` is the tab's current site;
//! - `certificate`: `url`, `error` (the browser's error name such as `ERR_CERT_AUTHORITY_INVALID`), `fingerprint`
//!   (SHA-256 the server presented, `AA:BB:..`), `known_fingerprint` (the one accepted before for this origin: the
//!   certificate changed), `known_unread` (what was accepted before could not be read);
//! - `secret`: `secret_kind` (`password` or `one-time-code`), `field_role`, `field_name` (the field's accessible role
//!   and name; the page's own text), `reference`;
//! - `auth`: `url`, `realm`, `scheme` (`basic`, `digest`, `ntlm`, `negotiate`), `proxy` (the challenge came from a
//!   proxy);
//! - `ask_user`: `message` (the agent's words, already checked for secrets), `conversation` (the asking conversation's
//!   identifier).
//!
//! `file_chooser` (`multiple`) and `download` (`url`, `suggested_name`) are questions too. They are answered by their
//! own commands (`web_files_answer`, `web_download_answer`, `files.rs`), not by `web_prompt_answer`, which only refuses
//! them (`refuse` or `cancel`). A file chooser is answered with files the window has sent over the link (`files.put`);
//! a kept download is fetched to the workstation by the window (`files.get`).
//!
//! # Where the secrets go
//!
//! Page -> the `web_prompt_answer` command -> [`Password`] (a `partnerit_web_tools::Secret` from the moment it is
//! deserialised, zeroed on drop) -> the waiting question's channel -> `partnerit-web-tools` -> the browser (the field,
//! or the HTTP authentication). It is not in an event, a log line, the audit log or a tool result. The account name of
//! an `auth` answer is not a secret and is kept only as far as it reaches the browser (the audit records that an
//! answer was given, not its content).
//!
//! # Lifetime of a question
//!
//! A question waits until the page answers it, the manager's time limit for it passes (120 s: the future is dropped and
//! the question leaves the queue; the manager answers the safe way and records `timeout`), or the login ends
//! ([`WindowWebPrompts::cancel_all`]: every open question gets the safe answer and every later one gets it at once).

use partnerit_web::SecretKind;
use partnerit_web_tools::{
    Answer, AuthAnswer, AuthQuestion, CertificateAnswer, CertificateQuestion, DownloadAnswer, DownloadQuestion, FileAnswer, FileQuestion, HostQuestion, OriginAnswer,
    OriginQuestion, ReachedThrough, Secret, SecretAnswer, SecretQuestion, UserAnswer, UserRequest, WebResponder,
};
use std::path::PathBuf;
use serde::{Deserialize, Deserializer, Serialize};
use crate::operator::OperatorSlot;
use partnerit_approvals::Operator;
use crate::workspace_gate::OutsideView;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

/// The event that carries the queue to the page.
pub const EVENT: &str = "web-prompts";
/// Longest wait for the user on one question (the same as for `ssh` and RDP).
pub const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// One question as the page shows it. Public data only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WebQuestionView {
    pub id: u64,
    pub kind: &'static str,
    pub session: String,
    pub purpose: String,
    pub origin: String,
    /// `secret`, `file_chooser`: the field is in a frame of `origin` inside a page of this origin. `auth`: a page of this origin
    /// loads something from `origin`, which asks for the login.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_origin: Option<String>,
    /// `secret`, `file_chooser`: the frame, or without `page_origin` the page itself, is sandboxed; `origin` only says where
    /// its document was loaded from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandboxed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_level: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_fingerprint: Option<String>,
    /// `certificate`: the certificates accepted before could not be read, so a changed one cannot be told from a new one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_unread: Option<bool>,
    /// `origin`, `certificate`, `secret`, `auth`, `file_chooser`: the tunnel `origin` is reached through, and where it ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelEndView>,
    /// `origin`: asked before the session opens, about where its `tunnel` ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_opening: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    /// `host`: the host a local-browser session's page wants to reach, and the port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `file_chooser`: the page accepts several files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multiple: Option<bool>,
    /// `download`: the file's name as the site suggests it (the page's own text).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_name: Option<String>,
    /// `origin`: the agent's workspace and the host the site belongs to, when that host is outside it. The yes is for the
    /// site in this session, not for the host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside: Option<OutsideView>,
    /// Milliseconds left before the manager gives up on the question when this was sent ([`ASK_TIMEOUT`]; for `ask_user`
    /// the call's own wait); the window counts down from its receipt.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// The tunnel a site is reached through, in the shape of a session row's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelEndView {
    pub kind: &'static str,
    pub through: String,
    pub remote: String,
}

impl From<ReachedThrough> for TunnelEndView {
    fn from(t: ReachedThrough) -> TunnelEndView {
        TunnelEndView { kind: t.kind, through: t.through, remote: t.remote }
    }
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WebPromptsView {
    pub questions: Vec<WebQuestionView>,
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebChoice {
    Allow,
    Refuse,
    Accept,
    Reject,
    /// The password or code in `value` (and the account in `account` for HTTP authentication).
    Text,
    Done,
    Declined,
    Cancel,
}

/// The typed password of `web_prompt_answer`: a [`Secret`] from the moment it is deserialised. Not `Debug`, not
/// `Serialize`.
pub struct Password(Secret);

impl Password {
    /// The value of an answer that arrived over the link. The web layer has a secret type of its own: the value is
    /// copied into it once and the link's secret is zeroed when it drops here.
    pub fn from_secret(secret: partnerit_ssh::askpass::Secret) -> Password {
        Password(Secret::new(secret.expose()))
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

enum Reply {
    Origin(oneshot::Sender<OriginAnswer>),
    Certificate(oneshot::Sender<CertificateAnswer>),
    Secret(oneshot::Sender<SecretAnswer>),
    Auth(oneshot::Sender<AuthAnswer>),
    User(oneshot::Sender<UserAnswer>),
    Files(oneshot::Sender<FileAnswer>),
    Download(oneshot::Sender<DownloadAnswer>),
}

impl Reply {
    /// The safe answer, for the end of the login.
    fn cancel(self) {
        match self {
            Reply::Origin(tx) => drop(tx.send(OriginAnswer::Refuse)),
            Reply::Certificate(tx) => drop(tx.send(CertificateAnswer::Refuse)),
            Reply::Secret(tx) => drop(tx.send(SecretAnswer::Cancel)),
            Reply::Auth(tx) => drop(tx.send(AuthAnswer::Cancel)),
            Reply::User(tx) => drop(tx.send(UserAnswer::Declined)),
            Reply::Files(tx) => drop(tx.send(FileAnswer::Refuse)),
            Reply::Download(tx) => drop(tx.send(DownloadAnswer::Refuse)),
        }
    }
}

struct Waiting {
    view: WebQuestionView,
    reply: Reply,
    deadline: std::time::Instant,
}

#[derive(Default)]
struct Inner {
    waiting: Vec<Waiting>,
    next_id: u64,
    /// Set by [`WindowWebPrompts::cancel_all`]: every later question gets the safe answer at once.
    closed: bool,
}

/// The window's web responder. One per login; [`WindowWebPrompts::cancel_all`] ends it.
pub struct WindowWebPrompts {
    me: Weak<WindowWebPrompts>,
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(WebPromptsView) + Send + Sync>,
    operator: OperatorSlot,
    outside: OnceLock<OutsideOf>,
}

/// What [`crate::workspace_gate::WindowGate::outside_of_origin`] says of an origin.
pub type OutsideOf = Box<dyn Fn(&partnerit_identity::ConversationId, &str) -> Option<OutsideView> + Send + Sync>;

/// Removes its question from the queue when the manager drops the future before an answer (its time ran out).
struct Asked {
    id: u64,
    owner: Weak<WindowWebPrompts>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.drop_question(self.id);
        }
    }
}

impl WindowWebPrompts {
    /// `notify` gets the queue after every change (the window sends it to the page as `web-prompts`).
    pub fn new(notify: impl Fn(WebPromptsView) + Send + Sync + 'static) -> Arc<WindowWebPrompts> {
        Arc::new_cyclic(|me| WindowWebPrompts { me: me.clone(), inner: Mutex::new(Inner { next_id: 1, ..Inner::default() }), notify: Box::new(notify), operator: OperatorSlot::default(), outside: OnceLock::new() })
    }

    /// The operator window: without an attached window a question is refused at once ([`crate::operator`]).
    pub fn set_operator(&self, operator: Arc<Operator>) {
        self.operator.set(operator);
    }

    /// Who tells whether a site belongs to a host outside the agent's workspace (once).
    pub fn set_outside(&self, outside: OutsideOf) {
        let _ = self.outside.set(outside);
    }

    /// Records a refused question: its kind, the session's purpose and the site; for `ask_user` also the agent's words
    /// (already checked for secrets before they reach the queue).
    fn refuse(&self, view: &WebQuestionView) {
        let mut summary = format!("{} ({})", view.purpose, view.origin);
        if let Some(m) = &view.message {
            summary = format!("{summary}: {m}");
        }
        self.operator.refuse(&format!("web_{}", view.kind), &view.session, view.conversation.as_deref(), &summary);
    }

    /// Records the refusal of a call of a local session while no window is attached (see [`OperatorSlot::refuse_unattended`]).
    pub fn record_step(&self, kind: &str, session: Option<&str>, conversation: Option<&str>, reason: Option<&str>, summary: &str) {
        self.operator.refuse_unattended(kind, session, conversation, reason, summary);
    }

    /// The window detached: every open question is refused (recorded) and gets the safe answer. Later questions are
    /// refused at once while no window is attached.
    pub fn refuse_open(&self) {
        let open: Vec<Waiting> = self.lock().waiting.drain(..).collect();
        if open.is_empty() {
            return;
        }
        for w in open {
            self.refuse(&w.view);
            w.reply.cancel();
        }
        self.changed();
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn view(&self) -> WebPromptsView {
        WebPromptsView { questions: self.lock().waiting.iter().map(|w| WebQuestionView { answer_within_ms: Some(crate::answer::left_ms(w.deadline)), ..w.view.clone() }).collect() }
    }

    fn changed(&self) {
        (self.notify)(self.view());
    }

    /// Queues a question; `None` after the end of the login.
    fn push(&self, mut view: WebQuestionView, reply: Reply, limit: Duration) -> Option<Asked> {
        if !self.operator.attached() {
            self.refuse(&view);
            return None;
        }
        let mut inner = self.lock();
        if inner.closed {
            return None;
        }
        view.id = inner.next_id;
        inner.next_id += 1;
        let id = view.id;
        inner.waiting.push(Waiting { view, reply, deadline: crate::answer::deadline_in(limit) });
        drop(inner);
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
    pub fn answer(&self, id: u64, choice: WebChoice, value: Option<Password>, account: Option<String>) -> Result<(), AnswerError> {
        {
            use WebChoice as C;
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            let ok = matches!(
                (&inner.waiting[i].reply, choice, value.is_some(), account.is_some()),
                (Reply::Origin(_), C::Allow | C::Refuse | C::Cancel, false, false)
                    | (Reply::Certificate(_), C::Accept | C::Reject | C::Cancel, false, false)
                    | (Reply::Secret(_), C::Cancel, false, false)
                    | (Reply::Secret(_), C::Text, true, false)
                    | (Reply::Auth(_), C::Cancel, false, false)
                    | (Reply::Auth(_), C::Text, true, true)
                    | (Reply::User(_), C::Done | C::Declined | C::Cancel, false, false)
                    // The files and the download are answered by `answer_files` and `answer_download`; the plain
                    // answer only refuses them.
                    | (Reply::Files(_) | Reply::Download(_), C::Refuse | C::Cancel, false, false)
            );
            if !ok {
                return Err(AnswerError::WrongKind);
            }
            // The receiver is gone when the question's time ran out at the same moment; nothing to do then.
            match inner.waiting.remove(i).reply {
                Reply::Origin(tx) => drop(tx.send(if choice == C::Allow { OriginAnswer::Allow } else { OriginAnswer::Refuse })),
                Reply::Certificate(tx) => drop(tx.send(if choice == C::Accept { CertificateAnswer::Accept } else { CertificateAnswer::Refuse })),
                Reply::Secret(tx) => drop(tx.send(match value {
                    Some(Password(s)) => SecretAnswer::Provide(s),
                    None => SecretAnswer::Cancel,
                })),
                Reply::Auth(tx) => drop(tx.send(match (value, account) {
                    (Some(Password(password)), Some(username)) => AuthAnswer::Provide { username, password },
                    _ => AuthAnswer::Cancel,
                })),
                Reply::User(tx) => drop(tx.send(if choice == C::Done { UserAnswer::Done } else { UserAnswer::Declined })),
                Reply::Files(tx) => drop(tx.send(FileAnswer::Refuse)),
                Reply::Download(tx) => drop(tx.send(DownloadAnswer::Refuse)),
            }
        }
        self.changed();
        Ok(())
    }

    /// The session and the number of files a file chooser question accepts (`None` for another kind of question or
    /// one that is gone).
    pub fn file_question(&self, id: u64) -> Option<(String, bool)> {
        let inner = self.lock();
        inner.waiting.iter().find(|w| w.view.id == id && matches!(w.reply, Reply::Files(_))).map(|w| (w.view.session.clone(), w.view.multiple.unwrap_or(false)))
    }

    /// The user chose files for a file chooser: `paths` are files of the core that the window sent (`files.rs`).
    pub fn answer_files(&self, id: u64, paths: Vec<PathBuf>) -> Result<(), AnswerError> {
        {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            if !matches!(inner.waiting[i].reply, Reply::Files(_)) {
                return Err(AnswerError::WrongKind);
            }
            let Reply::Files(tx) = inner.waiting.remove(i).reply else { unreachable!("checked above") };
            drop(tx.send(FileAnswer::Files(paths)));
        }
        self.changed();
        Ok(())
    }

    /// The user's answer to a download's question: keep it or not.
    pub fn answer_download(&self, id: u64, keep: bool) -> Result<(), AnswerError> {
        {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            if !matches!(inner.waiting[i].reply, Reply::Download(_)) {
                return Err(AnswerError::WrongKind);
            }
            let Reply::Download(tx) = inner.waiting.remove(i).reply else { unreachable!("checked above") };
            drop(tx.send(if keep { DownloadAnswer::Keep } else { DownloadAnswer::Refuse }));
        }
        self.changed();
        Ok(())
    }

    /// The login ended: every open question gets the safe answer, and every later question gets it at once.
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
                w.reply.cancel();
            }
        }
        self.changed();
    }

    /// Queues the question and returns the future of its answer, or the safe answer at once after the end.
    fn ask<T: Send + 'static>(&self, view: WebQuestionView, wrap: impl FnOnce(oneshot::Sender<T>) -> Reply, safe: T) -> Answer<T> {
        self.ask_within(view, wrap, safe, ASK_TIMEOUT)
    }

    /// [`Self::ask`] with the limit the manager enforces on this question.
    fn ask_within<T: Send + 'static>(&self, view: WebQuestionView, wrap: impl FnOnce(oneshot::Sender<T>) -> Reply, safe: T, limit: Duration) -> Answer<T> {
        let (tx, rx) = oneshot::channel();
        let Some(asked) = self.push(view, wrap(tx), limit) else { return Box::pin(async move { safe }) };
        Box::pin(async move {
            let _asked = asked;
            rx.await.unwrap_or(safe)
        })
    }
}

impl WebResponder for WindowWebPrompts {
    fn operator_attached(&self) -> bool {
        self.operator.attached()
    }

    fn record_refused(&self, kind: &str, session: &str, conversation: Option<&str>, summary: &str) {
        self.record_step(kind, Some(session), conversation, None, summary);
    }

    fn host(&self, q: HostQuestion) -> Answer<OriginAnswer> {
        let view = WebQuestionView { kind: "host", session: q.session, purpose: q.purpose, origin: q.origin, host: Some(q.host), port: Some(q.port), ..WebQuestionView::default() };
        self.ask(view, Reply::Origin, OriginAnswer::Refuse)
    }

    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer> {
        let outside = q.conversation.as_ref().zip(self.outside.get()).and_then(|(who, of)| of(who, &q.origin));
        let view = WebQuestionView {
            kind: "origin",
            outside,
            session: q.session,
            purpose: q.purpose,
            origin: q.origin,
            url: Some(q.url),
            cause: q.cause,
            top_level: Some(q.top_level),
            redirect: Some(q.redirect),
            frame: Some(q.frame),
            tunnel: q.tunnel.map(Into::into),
            before_opening: q.before_opening.then_some(true),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Origin, OriginAnswer::Refuse)
    }

    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer> {
        let view = WebQuestionView {
            kind: "certificate",
            session: q.session,
            purpose: q.purpose,
            origin: q.origin,
            url: Some(q.url),
            error: Some(q.error),
            fingerprint: Some(q.fingerprint),
            known_fingerprint: q.known,
            known_unread: q.unread.then_some(true),
            tunnel: q.tunnel.map(Into::into),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Certificate, CertificateAnswer::Refuse)
    }

    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        let view = WebQuestionView {
            kind: "secret",
            session: q.session,
            purpose: q.purpose,
            origin: q.origin,
            page_origin: q.page_origin,
            sandboxed: q.sandboxed.then_some(true),
            secret_kind: Some(match q.kind {
                SecretKind::Password => "password",
                SecretKind::OneTimeCode => "one-time-code",
            }),
            field_role: Some(q.role),
            field_name: Some(q.name),
            reference: Some(q.reference),
            tunnel: q.tunnel.map(Into::into),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Secret, SecretAnswer::Cancel)
    }

    fn auth(&self, q: AuthQuestion) -> Answer<AuthAnswer> {
        let view = WebQuestionView {
            kind: "auth",
            session: q.session,
            purpose: q.purpose,
            origin: q.origin,
            url: Some(q.url),
            realm: Some(q.realm),
            scheme: Some(q.scheme),
            proxy: Some(q.proxy),
            page_origin: q.page_origin,
            tunnel: q.tunnel.map(Into::into),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Auth, AuthAnswer::Cancel)
    }

    fn ask_user(&self, q: UserRequest) -> Answer<UserAnswer> {
        let view = WebQuestionView {
            kind: "ask_user",
            session: q.session,
            purpose: q.purpose,
            origin: q.origin,
            message: Some(q.message),
            conversation: Some(q.conversation),
            ..WebQuestionView::default()
        };
        self.ask_within(view, Reply::User, UserAnswer::Declined, q.wait)
    }

    fn file_chooser(&self, q: FileQuestion) -> Answer<FileAnswer> {
        let view = WebQuestionView {
            kind: "file_chooser",
            session: q.session,
            origin: q.origin,
            page_origin: q.page_origin,
            sandboxed: q.sandboxed.then_some(true),
            multiple: Some(q.multiple),
            tunnel: q.tunnel.map(Into::into),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Files, FileAnswer::Refuse)
    }

    fn download(&self, q: DownloadQuestion) -> Answer<DownloadAnswer> {
        let view = WebQuestionView {
            kind: "download",
            session: q.session,
            origin: q.origin,
            url: Some(q.url),
            suggested_name: Some(q.suggested_name),
            ..WebQuestionView::default()
        };
        self.ask(view, Reply::Download, DownloadAnswer::Refuse)
    }
}

/// A web layer for a test whose window allows an address that does not say where its tunnel ends, refuses every other
/// question, and keeps the ends it was asked about.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn allowing_tunnel_ends(audit: Arc<partnerit_audit::Writer>, settings: partnerit_web_tools::WebSettings) -> (Arc<crate::web::WebLayer>, Arc<Mutex<Vec<String>>>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WebPromptsView>();
    let layer = Arc::new(crate::web::WebLayer::new(audit, settings, move |v| drop(tx.send(v))).unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (window, ends) = (Arc::downgrade(&layer), asked.clone());
    tokio::spawn(async move {
        let mut answered = Vec::new();
        while let Some(v) = rx.recv().await {
            for q in v.questions {
                let Some(layer) = window.upgrade().filter(|_| !answered.contains(&q.id)) else { continue };
                answered.push(q.id);
                let choice = match q.tunnel.filter(|_| q.kind == "origin") {
                    Some(t) => {
                        ends.lock().unwrap().push(t.remote);
                        WebChoice::Allow
                    }
                    None => WebChoice::Refuse,
                };
                let _ = layer.prompts.answer(q.id, choice, None, None);
            }
        }
    });
    (layer, asked)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page side: everything the page was told.
    fn prompts() -> (Arc<WindowWebPrompts>, Arc<Mutex<Vec<WebPromptsView>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (WindowWebPrompts::new(move |v| s.lock().unwrap().push(v)), seen)
    }

    fn typed(s: &str) -> Option<Password> {
        Some(serde_json::from_value(serde_json::json!(s)).unwrap())
    }

    fn origin() -> OriginQuestion {
        OriginQuestion {
            session: "ai-web-panel".into(),
            conversation: None,
            purpose: "check the backups".into(),
            url: "https://other.example.test/login".into(),
            origin: "https://other.example.test".into(),
            top_level: true,
            frame: "F1".into(),
            cause: Some("anchorClick".into()),
            redirect: false,
            tunnel: None,
            before_opening: false,
        }
    }

    fn tunnel() -> Option<ReachedThrough> {
        Some(ReachedThrough { kind: "ssh", through: "tester@bastion.example.test:22".into(), remote: "localhost:8443".into() })
    }

    fn secret() -> SecretQuestion {
        SecretQuestion {
            session: "ai-web-panel".into(),
            purpose: "check the backups".into(),
            origin: "https://panel.example.test".into(),
            page_origin: None,
            sandboxed: false,
            kind: SecretKind::Password,
            role: "textbox".into(),
            name: "Password".into(),
            reference: "e7".into(),
            tunnel: tunnel(),
        }
    }

    fn auth() -> AuthQuestion {
        AuthQuestion {
            session: "ai-web-panel".into(),
            purpose: "check the backups".into(),
            origin: "https://panel.example.test".into(),
            url: "https://panel.example.test/basic".into(),
            realm: "partnerit-test".into(),
            scheme: "basic".into(),
            proxy: false,
            page_origin: None,
            tunnel: None,
        }
    }

    #[tokio::test]
    async fn a_site_of_a_host_outside_the_workspace_says_so() {
        let (p, _) = prompts();
        let who = partnerit_identity::ConversationId::native("conv-web-outside-000000000000").unwrap();
        let w = who.clone();
        p.set_outside(Box::new(move |c, o| {
            (*c == w && o == "https://other.example.test").then(|| OutsideView {
                agent_workspace: crate::workspace_gate::WorkspaceRef { id: "w1".into(), name: "Alpha".into(), path: vec!["Alpha".into()] },
                hosts: vec![],
            })
        }));
        let _plain = p.origin(origin());
        let _outside = p.origin(OriginQuestion { conversation: Some(who), ..origin() });
        let v = serde_json::to_value(p.view()).unwrap();
        assert!(v["questions"][0].get("outside").is_none());
        assert_eq!(v["questions"][1]["outside"]["agent_workspace"]["name"], "Alpha");
        assert!(v["questions"][1].get("conversation").is_none());
    }

    /// The page says how long the answer counts, which a tunnel alone does not tell.
    #[tokio::test]
    async fn a_question_about_the_end_of_a_tunnel_says_that_no_session_is_open_yet() {
        let (p, _) = prompts();
        let _in_session = p.origin(OriginQuestion { tunnel: tunnel(), ..origin() });
        let _before = p.origin(OriginQuestion { tunnel: tunnel(), before_opening: true, ..origin() });
        let v = serde_json::to_value(p.view()).unwrap();
        assert!(v["questions"][0].get("before_opening").is_none() && v["questions"][0]["tunnel"].is_object(), "{v}");
        assert_eq!(v["questions"][1]["before_opening"], true);
    }

    /// The page learns where the value goes when that is not the page in the tab; an older page ignores the fields.
    #[tokio::test]
    async fn a_field_in_a_frame_says_which_page_the_frame_is_in() {
        let (p, _) = prompts();
        let _a = p.secret(secret());
        let _b = p.secret(SecretQuestion { origin: "https://login.example.test".into(), page_origin: Some("https://panel.example.test".into()), sandboxed: true, ..secret() });
        let v = serde_json::to_value(p.view()).unwrap();
        assert!(v["questions"][0].get("page_origin").is_none() && v["questions"][0].get("sandboxed").is_none(), "{v}");
        let _c = p.file_chooser(FileQuestion { session: "ai-web-panel".into(), origin: "https://login.example.test".into(), page_origin: Some("https://panel.example.test".into()), sandboxed: true, multiple: false, tunnel: None });
        let v2 = serde_json::to_value(p.view()).unwrap();
        assert_eq!((v2["questions"][2]["page_origin"].as_str(), v2["questions"][2]["sandboxed"].as_bool()), (Some("https://panel.example.test"), Some(true)));
        let _d = p.auth(AuthQuestion { page_origin: Some("https://portal.example.test".into()), ..auth() });
        assert_eq!(serde_json::to_value(p.view()).unwrap()["questions"][3]["page_origin"], "https://portal.example.test");
        let q = &v["questions"][1];
        assert_eq!((q["origin"].as_str(), q["page_origin"].as_str(), q["sandboxed"].as_bool()), (Some("https://login.example.test"), Some("https://panel.example.test"), Some(true)));
    }

    #[tokio::test]
    async fn every_question_carries_the_time_left_and_ask_user_its_own_wait() {
        let (p, seen) = prompts();
        let _s = p.secret(secret());
        let _u = p.ask_user(UserRequest { session: "ai-web-panel".into(), purpose: "p".into(), origin: "o".into(), conversation: "conv-1".into(), message: "Log in".into(), wait: Duration::from_secs(600) });
        let left: Vec<u64> = p.view().questions.iter().map(|q| q.answer_within_ms.expect("a limit")).collect();
        assert!(left[0] <= 120_000 && left[0] > 110_000, "{left:?}");
        assert!(left[1] <= 600_000 && left[1] > 590_000, "{left:?}");
        let sent = serde_json::to_value(seen.lock().unwrap().last().unwrap()).unwrap();
        assert!(sent["questions"][1]["answerWithinMs"].as_u64().is_some_and(|ms| ms > 590_000), "{sent}");
    }

    #[tokio::test]
    async fn every_kind_goes_to_the_page_and_the_answers_come_back_and_no_secret_is_in_an_event() {
        let (p, seen) = prompts();

        let o = p.origin(origin());
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.origin.as_str(), q.cause.as_deref(), q.top_level, q.frame.as_deref()), ("origin", "https://other.example.test", Some("anchorClick"), Some(true), Some("F1")));
        assert_eq!(p.answer(q.id, WebChoice::Accept, None, None).unwrap_err(), AnswerError::WrongKind, "an origin takes allow and refuse");
        assert_eq!(p.answer(q.id, WebChoice::Allow, typed("x"), None).unwrap_err(), AnswerError::WrongKind, "no value for an origin");
        p.answer(q.id, WebChoice::Allow, None, None).unwrap();
        assert_eq!(o.await, OriginAnswer::Allow);

        let c = p.certificate(CertificateQuestion {
            session: "ai-web-panel".into(),
            purpose: "p".into(),
            origin: "https://panel.example.test".into(),
            url: "https://panel.example.test/".into(),
            error: "ERR_CERT_AUTHORITY_INVALID".into(),
            fingerprint: "AA:BB".into(),
            known: Some("CC:DD".into()),
            unread: false,
            tunnel: tunnel(),
        });
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.fingerprint.as_deref(), q.known_fingerprint.as_deref(), q.error.as_deref()), ("certificate", Some("AA:BB"), Some("CC:DD"), Some("ERR_CERT_AUTHORITY_INVALID")));
        assert_eq!((q.known_unread, q.tunnel), (None, tunnel().map(Into::into)));
        p.answer(q.id, WebChoice::Reject, None, None).unwrap();
        assert_eq!(c.await, CertificateAnswer::Refuse);

        let s = p.secret(secret());
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.secret_kind, q.field_name.as_deref(), q.reference.as_deref()), ("secret", Some("password"), Some("Password"), Some("e7")));
        assert_eq!(serde_json::to_value(&q).unwrap()["tunnel"], serde_json::json!({"kind": "ssh", "through": "tester@bastion.example.test:22", "remote": "localhost:8443"}));
        assert_eq!(p.answer(q.id, WebChoice::Text, None, None).unwrap_err(), AnswerError::WrongKind, "text needs a value");
        assert_eq!(p.answer(q.id, WebChoice::Text, typed("x"), Some("admin".into())).unwrap_err(), AnswerError::WrongKind, "a secret has no account");
        p.answer(q.id, WebChoice::Text, typed("fake-web-password-0001"), None).unwrap();
        match s.await {
            SecretAnswer::Provide(v) => assert_eq!(v.expose(), "fake-web-password-0001"),
            SecretAnswer::Cancel => panic!("cancelled"),
        }

        let a = p.auth(auth());
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.realm.as_deref(), q.scheme.as_deref(), q.proxy), ("auth", Some("partnerit-test"), Some("basic"), Some(false)));
        assert_eq!(p.answer(q.id, WebChoice::Text, typed("x"), None).unwrap_err(), AnswerError::WrongKind, "HTTP authentication needs the account");
        p.answer(q.id, WebChoice::Text, typed("fake-web-password-0002"), Some("admin".into())).unwrap();
        match a.await {
            AuthAnswer::Provide { username, password } => assert_eq!((username.as_str(), password.expose()), ("admin", "fake-web-password-0002")),
            AuthAnswer::Cancel => panic!("cancelled"),
        }

        let u = p.ask_user(UserRequest { session: "ai-web-panel".into(), purpose: "p".into(), origin: "https://panel.example.test".into(), conversation: "conv-1".into(), message: "Log in, please".into(), wait: ASK_TIMEOUT });
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.message.as_deref(), q.conversation.as_deref()), ("ask_user", Some("Log in, please"), Some("conv-1")));
        p.answer(q.id, WebChoice::Done, None, None).unwrap();
        assert_eq!(u.await, UserAnswer::Done);
        assert_eq!(p.answer(q.id, WebChoice::Done, None, None).unwrap_err(), AnswerError::NotFound, "answered once");
        assert!(p.view().questions.is_empty());

        let events = serde_json::to_string(&*seen.lock().unwrap()).unwrap();
        for secret in ["fake-web-password-0001", "fake-web-password-0002"] {
            assert!(!events.contains(secret), "no answer is in what the page is told");
        }
        for kind in ["\"origin\"", "\"certificate\"", "\"secret\"", "\"auth\"", "\"ask_user\""] {
            assert!(events.contains(kind), "{kind}");
        }
    }

    #[tokio::test]
    async fn cancel_and_a_timeout_give_the_safe_answer_and_the_end_of_the_login_cancels_everything() {
        let (p, _) = prompts();
        let o = p.origin(origin());
        let id = p.view().questions[0].id;
        p.answer(id, WebChoice::Cancel, None, None).unwrap();
        assert_eq!(o.await, OriginAnswer::Refuse);

        let gone = p.secret(secret());
        assert_eq!(p.view().questions.len(), 1);
        drop(gone);
        assert!(p.view().questions.is_empty(), "the question the manager gave up on leaves the queue");

        let a = p.origin(origin());
        let b = p.auth(auth());
        let c = p.ask_user(UserRequest { session: "s".into(), purpose: "p".into(), origin: "o".into(), conversation: "c".into(), message: "m".into(), wait: ASK_TIMEOUT });
        assert_eq!(p.view().questions.iter().map(|q| q.kind).collect::<Vec<_>>(), ["origin", "auth", "ask_user"], "oldest first");
        p.cancel_all();
        assert_eq!(a.await, OriginAnswer::Refuse);
        assert!(matches!(b.await, AuthAnswer::Cancel));
        assert_eq!(c.await, UserAnswer::Declined);
        assert!(p.view().questions.is_empty());
        assert!(matches!(p.secret(secret()).await, SecretAnswer::Cancel), "nothing is asked after the end");
        assert!(p.view().questions.is_empty());
    }

    #[tokio::test]
    async fn a_file_chooser_and_a_download_are_questions_with_their_own_answers() {
        let (p, _) = prompts();
        let f = p.file_chooser(FileQuestion { session: "ai-web-panel".into(), origin: "https://panel.example.test".into(), page_origin: None, sandboxed: false, multiple: true, tunnel: None });
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.session.as_str(), q.multiple), ("file_chooser", "ai-web-panel", Some(true)));
        assert_eq!(p.file_question(q.id), Some(("ai-web-panel".to_string(), true)));
        assert_eq!(p.answer(q.id, WebChoice::Allow, None, None).unwrap_err(), AnswerError::WrongKind, "files are not allowed by a plain answer");
        assert_eq!(p.answer_download(q.id, true).unwrap_err(), AnswerError::WrongKind, "a download answer does not answer a chooser");
        p.answer_files(q.id, vec![PathBuf::from("/run/uploads/u1/report.txt")]).unwrap();
        assert_eq!(f.await, FileAnswer::Files(vec![PathBuf::from("/run/uploads/u1/report.txt")]));
        assert_eq!(p.file_question(q.id), None, "answered once");

        let f = p.file_chooser(FileQuestion { session: "ai-web-panel".into(), origin: "https://panel.example.test".into(), page_origin: None, sandboxed: false, multiple: false, tunnel: None });
        let id = p.view().questions[0].id;
        p.answer(id, WebChoice::Refuse, None, None).unwrap();
        assert_eq!(f.await, FileAnswer::Refuse);

        let d = p.download(DownloadQuestion { session: "ai-web-panel".into(), origin: "https://panel.example.test".into(), url: "https://panel.example.test/export".into(), suggested_name: "export.csv".into() });
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.url.as_deref(), q.suggested_name.as_deref()), ("download", Some("https://panel.example.test/export"), Some("export.csv")));
        assert_eq!(p.answer_files(q.id, Vec::new()).unwrap_err(), AnswerError::WrongKind);
        p.answer_download(q.id, true).unwrap();
        assert_eq!(d.await, DownloadAnswer::Keep);

        let d = p.download(DownloadQuestion { session: "ai-web-panel".into(), origin: "o".into(), url: "u".into(), suggested_name: "n".into() });
        p.cancel_all();
        assert_eq!(d.await, DownloadAnswer::Refuse, "the end of the login refuses it");
        assert_eq!(p.answer_download(99, true).unwrap_err(), AnswerError::NotFound);
    }

    #[tokio::test]
    async fn a_host_question_of_a_local_session_carries_its_host_and_port_and_takes_allow_and_refuse() {
        let (p, _) = prompts();
        let host = || HostQuestion { session: "ai-web-panel".into(), purpose: "check the backups".into(), host: "cdn.example.test".into(), port: 443, origin: "https://panel.example.test".into() };
        let a = p.host(host());
        let v = serde_json::to_value(p.view()).unwrap();
        let q = &v["questions"][0];
        assert_eq!(q["kind"], "host");
        assert_eq!((q["host"].as_str(), q["port"].as_u64(), q["origin"].as_str(), q["session"].as_str()), (Some("cdn.example.test"), Some(443), Some("https://panel.example.test"), Some("ai-web-panel")));
        assert!(q.get("url").is_none() && q.get("fingerprint").is_none(), "only its own fields");
        let id = p.view().questions[0].id;
        assert_eq!(p.answer(id, WebChoice::Text, typed("x"), None).unwrap_err(), AnswerError::WrongKind);
        p.answer(id, WebChoice::Allow, None, None).unwrap();
        assert_eq!(a.await, OriginAnswer::Allow);
        let r = p.host(host());
        let id = p.view().questions[0].id;
        p.answer(id, WebChoice::Refuse, None, None).unwrap();
        assert_eq!(r.await, OriginAnswer::Refuse);
    }

    #[test]
    fn a_question_serialises_only_its_own_fields() {
        let (p, _) = prompts();
        let _keep = p.origin(origin());
        let v = serde_json::to_value(p.view()).unwrap();
        let q = &v["questions"][0];
        assert_eq!(q["kind"], "origin");
        assert!(q.get("fingerprint").is_none() && q.get("message").is_none() && q.get("realm").is_none());
        assert!(!q.to_string().contains("secret_kind"));
    }

    #[tokio::test]
    async fn without_a_window_every_kind_is_refused_at_once_and_listed_and_with_one_it_is_asked() {
        let (p, _) = prompts();
        let (operator, here) = crate::operator::switchable();
        p.set_operator(operator.clone());
        let quick = std::time::Duration::from_millis(200);
        let user = || UserRequest { session: "ai-web-panel".into(), purpose: "check the backups".into(), origin: "https://panel.example.test".into(), conversation: "conv-1".into(), message: "Log in with your security key".into(), wait: Duration::from_secs(300) };
        let cert = || CertificateQuestion {
            session: "ai-web-panel".into(),
            purpose: "check the backups".into(),
            origin: "https://panel.example.test".into(),
            url: "https://panel.example.test/".into(),
            error: "ERR_CERT_AUTHORITY_INVALID".into(),
            fingerprint: "AA:BB".into(),
            known: None,
            unread: true,
            tunnel: None,
        };

        let o = p.origin(origin());
        assert_eq!(p.view().questions.len(), 1, "asked with a window");
        let id = p.view().questions[0].id;
        p.answer(id, WebChoice::Allow, None, None).unwrap();
        assert_eq!(o.await, OriginAnswer::Allow);

        here.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!p.operator_attached());
        assert_eq!(tokio::time::timeout(quick, p.origin(origin())).await.unwrap(), OriginAnswer::Refuse);
        assert_eq!(tokio::time::timeout(quick, p.certificate(cert())).await.unwrap(), CertificateAnswer::Refuse);
        assert!(matches!(tokio::time::timeout(quick, p.secret(secret())).await.unwrap(), SecretAnswer::Cancel));
        assert!(matches!(tokio::time::timeout(quick, p.auth(auth())).await.unwrap(), AuthAnswer::Cancel));
        assert!(matches!(tokio::time::timeout(quick, p.ask_user(user())).await.unwrap(), UserAnswer::Declined));
        assert!(p.view().questions.is_empty(), "nothing waits for a person");

        here.store(true, std::sync::atomic::Ordering::SeqCst);
        let open = p.ask_user(user());
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        p.refuse_open();
        assert!(matches!(tokio::time::timeout(quick, open).await.unwrap(), UserAnswer::Declined));

        let steps = operator.refused_steps();
        assert_eq!(
            steps.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(),
            ["web_origin", "web_certificate", "web_secret", "web_auth", "web_ask_user", "web_ask_user"]
        );
        assert_eq!(steps[4].conversation.as_deref(), Some("conv-1"));
        assert!(steps[4].summary.contains("Log in with your security key"));
        assert!(steps.iter().all(|s| s.session.as_deref() == Some("ai-web-panel")));
    }
}
