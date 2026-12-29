//! The RDP questions of the window: the window's [`RdpResponder`] for the server certificate and the account's password
//! of `tmux_rdp_connect` (work package 2.3). The counterpart of `prompts.rs` (the questions of `ssh` and `su`) for RDP.
//!
//! # Contract with the page
//!
//! - Event `rdp-prompts`, payload [`RdpPromptsView`] `{questions: [RdpQuestionView]}`: the whole queue, oldest first,
//!   sent after every change (a question added, answered, dropped because its connection attempt ended, the login
//!   ended). The page shows one question at a time (the first) and keeps the rest waiting.
//! - Command `rdp_prompts_pending()` → [`RdpPromptsView`]: the queue now (the page reads it once, then follows the
//!   event).
//! - Command `rdp_prompt_answer({id, choice, value?})`, `choice` one of:
//!   - `accept` / `reject`: a certificate question (`certificate_unknown` or `certificate_changed`). `accept` trusts
//!     the certificate for this host and port from now on (the fingerprint is written to the known-certificates
//!     file); for a changed certificate it replaces the one that was known. The page should make `reject` the default
//!     of a changed certificate and say plainly that it changed.
//!   - `text` with `value` (a string): the password of a `password` question. An empty string is a valid password.
//!   - `text` with `value`: the result of an `entra` question, the string of
//!     `partnerit_rdp::entra::EntraAnswer::to_value`: the access token, or the code of a failure. The window's Rust side
//!     sends it, never the page's script: the page only shows the question. Any other value is `prompt_answer_kind` and the
//!     question stays open.
//!   - `cancel`: every kind; the connection attempt ends ("cancelled", the agent is told the user closed the window).
//!
//!   Errors (`ApiError` codes): `prompt_not_found` (already answered, or the attempt ended), `prompt_answer_kind`
//!   (`accept`/`reject` for a password, `text` for a certificate, `text` without `value`), `services_not_running`.
//!
//! [`RdpQuestionView`] fields:
//! - `id`; `kind`: `certificate_unknown` (the host is not known), `certificate_changed` (the host is known with another
//!   certificate: possibly another machine, or an attack), `password`, `entra` (sign in to Microsoft for this computer: the window makes a
//!   `partnerit_rdp::entra::authority::SignIn` from `device_name`, `account` and `req_cnf` and opens its page);
//! - `session` (`ai-...`, or `user-...` for the person's own connection), `opened_by` (`user` or `agent`: who connects,
//!   from the session's name; absent for a session of the window's own, and in cores older than this field), `purpose` (for example `RDP tester@127.0.0.1:3389`), `target` (`host:port`);
//! - `fingerprint`: for a certificate question the certificate the server presented, for a password question the
//!   trusted certificate the password will go to (`SHA256:<hex>`);
//! - `known_fingerprint`: the certificate known before (only `certificate_changed`);
//! - `server_name`: the certificate's subject (Windows puts the computer name there), may be absent;
//! - `entra_device`: the server showed the certificate of its Entra device (its id), which Windows renews each day;
//! - `known_entra`: with `entra_device` in a `certificate_changed`: the known certificate was another Entra device's (`true`), or the
//!   computer's own, beside which the device's will be kept (`false`);
//! - `chain_valid`: only `certificate_changed` can have `true`: a public authority vouches for the new certificate,
//!   but another one was trusted for this host before (job-yd4.5 (5)); `false` for every other question;
//! - `account`, `domain`: the account the agent named (only `password`; `domain` absent for a local account). The page
//!   shows the account but the user types only the password: the account is not editable, as in the original
//!   `rdp.sh connect`, where the agent names the account and the human types the password in the askpass window. An `entra` question has `account` too: it fills in Microsoft's
//!   page, where the person may still choose another account;
//! - `device_name`, `req_cnf` (only `entra`): the computer's name or device id in Microsoft Entra, and the thumbprint of the
//!   RDP client's key the token is bound to. The view has to show `device_name`: the token opens that computer. The
//!   fingerprint is that of the trusted certificate, as for a password.
//!
//! # Where the password goes
//!
//! Page → the `rdp_prompt_answer` command → [`Password`] (a `partnerit_rdp::Secret` from the moment it is deserialised,
//! zeroed on drop) → the waiting question's channel → `partnerit-rdp-tools` → the RDP client (`partnerit-rdp`, CredSSP or
//! the Client Info PDU). It is not in an event, a log line, the audit log or a tool result; the audit records only
//! that a password was provided or cancelled. The agent never sees it.
//!
//! # Lifetime of a question
//!
//! A question waits until the page answers it, its connection attempt ends first (the client's question time limit,
//! [`ASK_TIMEOUT`], for `entra` [`SIGN_IN_TIMEOUT`], or a failure: the future is dropped and the question leaves the queue), or the login ends
//! ([`WindowRdpPrompts::cancel_all`]: every open question is answered with a cancel and every later one is cancelled
//! at once).

use partnerit_rdp::entra::{EntraAnswer, EntraFuture, SIGN_IN_TIMEOUT};
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::{CertificateRequest, EntraSignInRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpResponder};
use serde::{Deserialize, Deserializer, Serialize};
use crate::operator::OperatorSlot;
use partnerit_approvals::Operator;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

/// The event that carries the queue to the page.
pub const EVENT: &str = "rdp-prompts";
/// Longest wait for the user on one question (the same as for the questions of `ssh`); then the attempt is cancelled.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// One question as the page shows it. Public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RdpQuestionView {
    pub id: u64,
    /// `certificate_unknown`, `certificate_changed`, `password` or `entra`.
    pub kind: &'static str,
    pub session: String,
    /// Who connects: `user` (the person, a direct connection) or `agent`; absent when neither is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_by: Option<&'static str>,
    pub purpose: String,
    /// `host:port`.
    pub target: String,
    pub fingerprint: String,
    pub known_fingerprint: Option<String>,
    pub server_name: Option<String>,
    /// Only the two certificate questions, for the certificate of an Entra device: the device id. Windows gets such a certificate anew
    /// each day, so `certificate_unknown` comes again and says nothing bad.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entra_device: Option<String>,
    /// Only `certificate_changed` with `entra_device`: the certificate known so far was another Entra device's, else the computer's own.
    #[serde(default)]
    pub known_entra: bool,
    /// A changed certificate that a public authority vouches for (see the module).
    pub chain_valid: bool,
    pub account: Option<String>,
    pub domain: Option<String>,
    /// Only `entra`: the computer in Microsoft Entra (its name, or its device id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Only `entra`: the `req_cnf` of the token request (public: a key's thumbprint).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_cnf: Option<String>,
    /// Milliseconds left before the connection attempt gives up on the question ([`ASK_TIMEOUT`], [`SIGN_IN_TIMEOUT`]) when this was sent;
    /// the window counts down from its receipt.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RdpPromptsView {
    pub questions: Vec<RdpQuestionView>,
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpChoice {
    Accept,
    Reject,
    /// The password, or the result of an Entra sign-in, in the `value` argument.
    Text,
    Cancel,
}

/// The typed password of `rdp_prompt_answer`: a [`Secret`] from the moment it is deserialised. Not `Debug`, not
/// `Serialize`.
pub struct Password(Secret);

impl Password {
    /// The value of an answer that arrived over the link, already a [`Secret`]: moved in, never copied.
    pub fn from_secret(secret: Secret) -> Password {
        Password(secret)
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Password, D::Error> {
        // As in `prompts::Typed`: the string is moved into the Secret. Copies made before this point (the IPC request
        // body, the JSON value Tauri parses it into) are outside this code and are not zeroed.
        String::deserialize(d).map(|s| Password(Secret::new(s)))
    }
}

/// Why an answer was not taken (the same codes as `prompts::AnswerError`).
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
    Certificate(oneshot::Sender<TrustAnswer>),
    Password(oneshot::Sender<PasswordAnswer>),
    Entra(oneshot::Sender<EntraAnswer>),
}

impl Reply {
    /// The receiver is gone when the attempt ended at the same moment; nothing to do then.
    fn cancel(self) {
        match self {
            Reply::Certificate(tx) => drop(tx.send(TrustAnswer::Cancel)),
            Reply::Password(tx) => drop(tx.send(PasswordAnswer::Cancel)),
            Reply::Entra(tx) => drop(tx.send(EntraAnswer::Cancel)),
        }
    }

    /// The client's own time limit for the question.
    fn time_limit(&self) -> Duration {
        match self {
            Reply::Entra(_) => SIGN_IN_TIMEOUT,
            _ => ASK_TIMEOUT,
        }
    }
}

struct Waiting {
    view: RdpQuestionView,
    reply: Reply,
    /// The client's time limit for the question, from when it was asked.
    deadline: std::time::Instant,
}

#[derive(Default)]
struct Inner {
    waiting: Vec<Waiting>,
    next_id: u64,
    /// Set by [`WindowRdpPrompts::cancel_all`]: every later question is cancelled at once.
    closed: bool,
}

/// The window's RDP responder. One per login; [`WindowRdpPrompts::cancel_all`] ends it.
pub struct WindowRdpPrompts {
    me: Weak<WindowRdpPrompts>,
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(RdpPromptsView) + Send + Sync>,
    operator: OperatorSlot,
}

/// Removes its question from the queue when the connection attempt drops the future before an answer.
struct Asked {
    id: u64,
    owner: Weak<WindowRdpPrompts>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.drop_question(self.id);
        }
    }
}

impl WindowRdpPrompts {
    /// `notify` gets the queue after every change (the window sends it to the page as `rdp-prompts`).
    pub fn new(notify: impl Fn(RdpPromptsView) + Send + Sync + 'static) -> Arc<WindowRdpPrompts> {
        Arc::new_cyclic(|me| WindowRdpPrompts { me: me.clone(), inner: Mutex::new(Inner { next_id: 1, ..Inner::default() }), notify: Box::new(notify), operator: OperatorSlot::default() })
    }

    /// The operator window: without an attached window a question is refused at once ([`crate::operator`]).
    pub fn set_operator(&self, operator: Arc<Operator>) {
        self.operator.set(operator);
    }

    fn refuse(&self, view: &RdpQuestionView) {
        let kind = match view.kind {
            "password" => "rdp_password",
            "entra" => "rdp_entra",
            _ => "rdp_certificate",
        };
        self.operator.refuse(kind, &view.session, None, &format!("{} ({})", view.purpose, view.kind));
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
            w.reply.cancel();
        }
        self.changed();
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn view(&self) -> RdpPromptsView {
        RdpPromptsView { questions: self.lock().waiting.iter().map(|w| RdpQuestionView { answer_within_ms: Some(crate::answer::left_ms(w.deadline)), ..w.view.clone() }).collect() }
    }

    fn changed(&self) {
        (self.notify)(self.view());
    }

    /// Queues a question; `None` after the end of the login.
    fn push(&self, mut view: RdpQuestionView, reply: Reply) -> Option<Asked> {
        if !self.operator.attached() {
            self.refuse(&view);
            return None;
        }
        {
            let mut inner = self.lock();
            if inner.closed {
                return None;
            }
            view.id = inner.next_id;
            inner.next_id += 1;
            let id = view.id;
            let deadline = crate::answer::deadline_in(reply.time_limit());
            inner.waiting.push(Waiting { view, reply, deadline });
            drop(inner);
            self.changed();
            Some(Asked { id, owner: self.me.clone() })
        }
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
    pub fn answer(&self, id: u64, choice: RdpChoice, value: Option<Password>) -> Result<(), AnswerError> {
        {
            let mut inner = self.lock();
            let i = inner.waiting.iter().position(|w| w.view.id == id).ok_or(AnswerError::NotFound)?;
            let ok = matches!(
                (&inner.waiting[i].reply, choice, &value),
                (Reply::Certificate(_), RdpChoice::Accept | RdpChoice::Reject | RdpChoice::Cancel, None)
                    | (Reply::Password(_) | Reply::Entra(_), RdpChoice::Cancel, None)
                    | (Reply::Password(_) | Reply::Entra(_), RdpChoice::Text, Some(_))
            );
            if !ok {
                return Err(AnswerError::WrongKind);
            }
            // Read before the question leaves the queue: something else than a sign-in's result does not end it.
            let signed_in = match (&inner.waiting[i].reply, &value) {
                (Reply::Entra(_), Some(v)) => Some(EntraAnswer::from_value(v.secret()).ok_or(AnswerError::WrongKind)?),
                _ => None,
            };
            // The receiver is gone when the attempt ended at the same moment; nothing to do then.
            match inner.waiting.remove(i).reply {
                Reply::Certificate(tx) => {
                    let _ = tx.send(match choice {
                        RdpChoice::Accept => TrustAnswer::Accept,
                        RdpChoice::Reject => TrustAnswer::Reject,
                        _ => TrustAnswer::Cancel,
                    });
                }
                Reply::Password(tx) => {
                    let _ = tx.send(match value {
                        Some(Password(secret)) => PasswordAnswer::Password(secret),
                        None => PasswordAnswer::Cancel,
                    });
                }
                Reply::Entra(tx) => {
                    let _ = tx.send(signed_in.unwrap_or(EntraAnswer::Cancel));
                }
            }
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
                w.reply.cancel();
            }
        }
        self.changed();
    }
}

impl RdpResponder for WindowRdpPrompts {
    fn operator_attached(&self) -> bool {
        self.operator.attached()
    }

    fn certificate(&self, req: CertificateRequest) -> TrustFuture {
        let q = &req.question;
        let view = RdpQuestionView {
            id: 0,
            kind: if q.known.is_some() { "certificate_changed" } else { "certificate_unknown" },
            session: req.session.clone(),
            opened_by: partnerit_desktop_tools::opened_by(&req.session),
            purpose: req.purpose.clone(),
            target: q.target.label(),
            fingerprint: q.presented.hex(),
            known_fingerprint: q.known.map(|k| k.hex()),
            server_name: q.device.as_ref().and_then(|d| d.name.clone()).or_else(|| q.subject.clone()),
            entra_device: q.device.as_ref().map(|d| d.id.clone()),
            known_entra: q.known.is_some() && q.known_device,
            chain_valid: q.chain_valid,
            account: None,
            domain: None,
            device_name: None,
            req_cnf: None,
            answer_within_ms: None,
        };
        let (tx, rx) = oneshot::channel();
        let Some(asked) = self.push(view, Reply::Certificate(tx)) else { return Box::pin(async { TrustAnswer::Cancel }) };
        Box::pin(async move {
            let _asked = asked;
            rx.await.unwrap_or(TrustAnswer::Cancel)
        })
    }

    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        let view = RdpQuestionView {
            id: 0,
            kind: "password",
            target: purpose_target(&req.purpose),
            opened_by: partnerit_desktop_tools::opened_by(&req.session),
            session: req.session,
            purpose: req.purpose,
            fingerprint: req.fingerprint.hex(),
            known_fingerprint: None,
            entra_device: None,
            known_entra: false,
            server_name: req.server_name,
            chain_valid: false,
            account: Some(req.account),
            domain: req.domain,
            device_name: None,
            req_cnf: None,
            answer_within_ms: None,
        };
        let (tx, rx) = oneshot::channel();
        let Some(asked) = self.push(view, Reply::Password(tx)) else { return Box::pin(async { PasswordAnswer::Cancel }) };
        Box::pin(async move {
            let _asked = asked;
            rx.await.unwrap_or(PasswordAnswer::Cancel)
        })
    }

    fn entra(&self, req: EntraSignInRequest) -> EntraFuture {
        let r = req.request;
        let view = RdpQuestionView {
            id: 0,
            kind: "entra",
            opened_by: partnerit_desktop_tools::opened_by(&req.session),
            session: req.session,
            purpose: req.purpose,
            target: r.target.label(),
            fingerprint: r.fingerprint.hex(),
            known_fingerprint: None,
            entra_device: None,
            known_entra: false,
            server_name: r.server_name,
            chain_valid: false,
            account: Some(r.account),
            domain: None,
            device_name: Some(r.device.as_str().to_string()),
            req_cnf: Some(r.key_id),
            answer_within_ms: None,
        };
        let (tx, rx) = oneshot::channel();
        let Some(asked) = self.push(view, Reply::Entra(tx)) else { return Box::pin(async { EntraAnswer::Cancel }) };
        Box::pin(async move {
            let _asked = asked;
            rx.await.unwrap_or(EntraAnswer::Cancel)
        })
    }
}

/// The `host:port` of a purpose `RDP <account>@<host:port>` (the password request carries no target of its own).
fn purpose_target(purpose: &str) -> String {
    purpose.rsplit_once('@').map(|(_, t)| t.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_rdp::{Fingerprint, Target, TrustQuestion};

    /// The page side: everything the page was told.
    fn prompts() -> (Arc<WindowRdpPrompts>, Arc<Mutex<Vec<RdpPromptsView>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (WindowRdpPrompts::new(move |v| s.lock().unwrap().push(v)), seen)
    }

    fn fp(b: u8) -> Fingerprint {
        Fingerprint::of_der(&[b; 32])
    }

    fn certificate(known: Option<Fingerprint>) -> CertificateRequest {
        CertificateRequest {
            session: "ai-127-0-0-1-33890".into(),
            purpose: "RDP tester@127.0.0.1:33890".into(),
            question: TrustQuestion { target: Target::new("127.0.0.1", 33890).unwrap(), presented: fp(1), known, known_device: false, subject: Some("partnerit-rdp-xrdp".into()), chain_valid: false, device: None },
        }
    }

    fn password() -> PasswordRequest {
        PasswordRequest {
            session: "ai-127-0-0-1-33890".into(),
            purpose: "RDP tester@127.0.0.1:33890".into(),
            account: "tester".into(),
            domain: Some("LAB".into()),
            fingerprint: fp(1),
            server_name: Some("partnerit-rdp-xrdp".into()),
        }
    }

    fn typed(s: &str) -> Option<Password> {
        Some(serde_json::from_value(serde_json::json!(s)).unwrap())
    }

    #[tokio::test]
    async fn the_certificate_and_the_password_go_to_the_page_and_the_answers_come_back() {
        let (p, seen) = prompts();
        let cert = p.certificate(certificate(None));
        let v = p.view();
        assert_eq!(v.questions.len(), 1);
        let q = &v.questions[0];
        assert_eq!((q.kind, q.target.as_str(), q.server_name.as_deref()), ("certificate_unknown", "127.0.0.1:33890", Some("partnerit-rdp-xrdp")));
        assert_eq!(q.fingerprint, fp(1).hex());
        assert_eq!(p.answer(q.id, RdpChoice::Text, typed("x")).unwrap_err(), AnswerError::WrongKind, "a certificate takes buttons only");
        p.answer(q.id, RdpChoice::Accept, None).unwrap();
        assert_eq!(cert.await, TrustAnswer::Accept);

        let pw = p.password(password());
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.account.as_deref(), q.domain.as_deref(), q.target.as_str()), ("password", Some("tester"), Some("LAB"), "127.0.0.1:33890"));
        assert_eq!(p.answer(q.id, RdpChoice::Accept, None).unwrap_err(), AnswerError::WrongKind);
        assert_eq!(p.answer(q.id, RdpChoice::Text, None).unwrap_err(), AnswerError::WrongKind, "text needs a value");
        p.answer(q.id, RdpChoice::Text, typed("fake-rdp-password-0001")).unwrap();
        match pw.await {
            PasswordAnswer::Password(s) => assert_eq!(s.expose(), "fake-rdp-password-0001"),
            PasswordAnswer::Cancel => panic!("cancelled"),
        }
        assert_eq!(p.answer(q.id, RdpChoice::Cancel, None).unwrap_err(), AnswerError::NotFound, "answered once");
        assert!(p.view().questions.is_empty());

        let events = serde_json::to_string(&*seen.lock().unwrap()).unwrap();
        assert!(!events.contains("fake-rdp-password-0001"), "no answer is in what the page is told");
        assert!(events.contains("certificate_unknown") && events.contains("\"password\""));
    }

    #[tokio::test]
    async fn another_entra_device_is_a_changed_certificate_and_says_what_was_known() {
        let (p, _) = prompts();
        let device = partnerit_rdp::EntraDevice { id: "00000000-aaaa-bbbb-cccc-000000000001".into(), tenant: "00000000-aaaa-bbbb-cccc-000000000002".into(), name: None };
        for (known, known_device, kind, known_entra) in
            [(None, true, "certificate_unknown", false), (Some(fp(2)), false, "certificate_changed", false), (Some(fp(2)), true, "certificate_changed", true)]
        {
            let mut req = certificate(known);
            (req.question.known_device, req.question.device) = (known_device, Some(device.clone()));
            let asked = p.certificate(req);
            let q = p.view().questions[0].clone();
            assert_eq!((q.kind, q.known_entra, q.entra_device.as_deref()), (kind, known_entra, Some(device.id.as_str())));
            p.answer(q.id, RdpChoice::Cancel, None).unwrap();
            assert_eq!(asked.await, TrustAnswer::Cancel);
        }
    }

    #[tokio::test]
    async fn the_entra_sign_in_is_asked_with_public_data_and_only_its_result_answers_it() {
        use partnerit_rdp::entra::{Device, EntraError, EntraRequest};
        let (p, seen) = prompts();
        let ask = || {
            p.entra(EntraSignInRequest {
                session: "ai-srv01".into(),
                purpose: "RDP tester@example.test@127.0.0.1:33890".into(),
                request: EntraRequest {
                    target: Target::new("127.0.0.1", 33890).unwrap(),
                    device: Device::parse("srv01").unwrap(),
                    account: "tester@example.test".into(),
                    key_id: "FAKE-KEY-ID".into(),
                    fingerprint: fp(1),
                    server_name: None,
                },
            })
        };
        let signing = ask();
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.target.as_str(), q.account.as_deref(), q.device_name.as_deref(), q.req_cnf.as_deref()), ("entra", "127.0.0.1:33890", Some("tester@example.test"), Some("srv01"), Some("FAKE-KEY-ID")));
        assert!(q.answer_within_ms.unwrap() > ASK_TIMEOUT.as_millis() as u64, "a sign-in has more time than a password");
        assert_eq!(p.answer(q.id, RdpChoice::Accept, None).unwrap_err(), AnswerError::WrongKind);
        assert_eq!(p.answer(q.id, RdpChoice::Text, typed("fake-rdp-password-0001")).unwrap_err(), AnswerError::WrongKind, "a password is not a sign-in");
        assert_eq!(p.view().questions.len(), 1, "and the question stays");
        p.answer(q.id, RdpChoice::Text, typed(r#"{"access_token":"FAKE-ACCESS-TOKEN","aad_nonce":"FAKE-AAD-NONCE","expires_in":60}"#)).unwrap();
        assert!(matches!(signing.await, EntraAnswer::SignedIn(_)));

        let failing = ask();
        p.answer(p.view().questions[0].id, RdpChoice::Text, typed(r#"{"error":"entra_conditional_access","aadsts":53003}"#)).unwrap();
        assert!(matches!(failing.await, EntraAnswer::Failed(EntraError::ConditionalAccess { aadsts: Some(53003) })));
        let closed = ask();
        p.answer(p.view().questions[0].id, RdpChoice::Cancel, None).unwrap();
        assert!(matches!(closed.await, EntraAnswer::Cancel));
        let ended = ask();
        p.cancel_all();
        assert!(matches!(ended.await, EntraAnswer::Cancel));
        assert!(!serde_json::to_string(&*seen.lock().unwrap()).unwrap().contains("FAKE-ACCESS-TOKEN"));
    }

    /// C03: both kinds of question say who connects, from the session's name.
    #[tokio::test]
    async fn the_questions_say_whether_the_person_or_an_agent_connects() {
        let (p, _) = prompts();
        let mut cert = certificate(None);
        cert.session = "user-win11".into();
        let _c = p.certificate(cert);
        let mut pw = password();
        pw.session = "user-win11".into();
        let _p = p.password(pw);
        let _a = p.password(password());
        let by: Vec<_> = p.view().questions.iter().map(|q| q.opened_by).collect();
        assert_eq!(by, [Some("user"), Some("user"), Some("agent")]);
        assert_eq!(serde_json::to_value(&p.view().questions[2]).unwrap()["opened_by"], "agent");
    }

    #[tokio::test]
    async fn a_changed_certificate_says_so_and_rejection_and_cancel_reach_the_client() {
        let (p, _) = prompts();
        let cert = p.certificate(certificate(Some(fp(2))));
        let q = p.view().questions[0].clone();
        assert_eq!((q.kind, q.known_fingerprint.clone()), ("certificate_changed", Some(fp(2).hex())));
        p.answer(q.id, RdpChoice::Reject, None).unwrap();
        assert_eq!(cert.await, TrustAnswer::Reject);

        let pw = p.password(password());
        let id = p.view().questions[0].id;
        p.answer(id, RdpChoice::Cancel, None).unwrap();
        assert!(matches!(pw.await, PasswordAnswer::Cancel));
    }

    #[tokio::test]
    async fn an_ended_attempt_leaves_the_queue_and_the_end_of_the_login_cancels_everything() {
        let (p, _) = prompts();
        let gone = p.certificate(certificate(None));
        assert_eq!(p.view().questions.len(), 1);
        drop(gone);
        assert!(p.view().questions.is_empty(), "the question of an attempt that ended leaves the queue");

        let a = p.certificate(certificate(None));
        let b = p.password(password());
        assert_eq!(p.view().questions.iter().map(|q| q.kind).collect::<Vec<_>>(), ["certificate_unknown", "password"], "oldest first");
        p.cancel_all();
        assert_eq!(a.await, TrustAnswer::Cancel);
        assert!(matches!(b.await, PasswordAnswer::Cancel));
        assert!(p.view().questions.is_empty());
        assert!(matches!(p.password(password()).await, PasswordAnswer::Cancel), "nothing is asked after the end");
        assert!(p.view().questions.is_empty());
    }

    #[tokio::test]
    async fn without_a_window_the_certificate_and_the_password_are_refused_at_once_and_with_one_they_are_asked() {
        let (p, _) = prompts();
        let (operator, here) = crate::operator::switchable();
        p.set_operator(operator.clone());
        let quick = std::time::Duration::from_millis(200);

        let cert = p.certificate(certificate(None));
        assert_eq!(p.view().questions.len(), 1, "asked with a window");
        let id = p.view().questions[0].id;
        p.answer(id, RdpChoice::Accept, None).unwrap();
        assert_eq!(cert.await, TrustAnswer::Accept);

        here.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!p.operator_attached());
        assert_eq!(tokio::time::timeout(quick, p.certificate(certificate(Some(fp(2))))).await.unwrap(), TrustAnswer::Cancel);
        assert!(matches!(tokio::time::timeout(quick, p.password(password())).await.unwrap(), PasswordAnswer::Cancel));
        assert!(p.view().questions.is_empty(), "nothing waits for a person");

        here.store(true, std::sync::atomic::Ordering::SeqCst);
        let open = p.password(password());
        here.store(false, std::sync::atomic::Ordering::SeqCst);
        p.refuse_open();
        assert!(matches!(tokio::time::timeout(quick, open).await.unwrap(), PasswordAnswer::Cancel));

        let kinds: Vec<String> = operator.refused_steps().into_iter().map(|s| s.kind).collect();
        assert_eq!(kinds, ["rdp_certificate", "rdp_password", "rdp_password"]);
        assert!(operator.refused_steps().iter().all(|s| s.session.as_deref() == Some("ai-127-0-0-1-33890") && s.summary.starts_with("RDP tester@127.0.0.1:33890")));
    }
}
