//! The questions about blocked prompts: a prompt with a suspected secret does not reach the model (`partnerit_mcp::secret_hooks`),
//! and the person who wrote it can knowingly allow the value here and send the prompt again. The shape is that of
//! `console_prompts.rs` (a queue that the page follows, answers by id) with one difference: nothing waits for the answer. The hook has
//! answered long ago, so a question has no time limit, stays open while no window is attached, and is no question of the link
//! (`ui::QuestionQueue`), whose answers can carry a typed secret.
//!
//! # Contract with the page
//!
//! - Event `secret-prompts`, payload [`SecretPromptsView`] `{questions: [SecretQuestionView]}`: the whole queue, oldest first, after
//!   every change.
//! - Command `secret_prompts_pending()` -> [`SecretPromptsView`]: the queue now (read once, then follow the event).
//! - Command `secret_prompt_answer({id, choice})`: `choice` `allow` or `keep_blocked`. `allow` lets the values of the question pass in the
//!   prompts of that conversation until it ends; the prompt is not sent by it, the person sends it again.
//!
//!   Errors (`ApiError` codes): `prompt_not_found` (answered already, replaced by a newer question, or the conversation ended),
//!   `prompt_not_recorded` (the audit log could not be written, so nothing was allowed; the question stays), `services_not_running`,
//!   `window_only` (not a window's call).
//!
//! [`SecretQuestionView`] fields: `id`; `conversation` (the `conversation` of the agent in the event `agents`); `cli`; `asked_at` (UTC,
//! RFC 3339); `secrets`, one for each incident of the prompt: `incident_id`, `rule`, `secret_type`, and `more_secrets` for the one that sums
//! up the secrets behind the hundredth, with their number. The text around a value is not here, because an event must not carry it: the
//! page asks for it with `incident_evidence({id: incident_id})`, as the Incidents view does. It is `unavailable` after a decision on the
//! incident.
//!
//! # What an answer does
//!
//! `allow` is recorded as `prompt_secret_allowed` before it takes effect, `keep_blocked` as `prompt_secret_not_allowed`; neither decides the
//! incidents. "Not a leak" on an incident of a blocked prompt allows its values as well ([`WindowSecretPrompts::dismissed`]) and takes them
//! out of the questions; "Real secret" changes nothing here. Taking "Not a leak" back ends what it allowed.
//! When a prompt with allowed values goes to the model, the incidents about them say so (`sent_with_consent`, `reached.model`).
//!
//! # Lifetime of a question
//!
//! Until it is answered, a newer blocked prompt of the conversation has one of its values, the conversation ends, the login ends
//! ([`WindowSecretPrompts::cancel_all`]), or [`MAX_OPEN`] newer ones are open.

use crate::error::ApiError;
use partnerit_audit::{Context, Event, Writer};
use partnerit_feed::QueueSink;
use partnerit_identity::ConversationId;
use partnerit_mcp::secret_hooks::{AllowedBy, BlockedPrompt};
use partnerit_mcp::{Host, PromptQuestions};
use partnerit_secrets::{Incident, IncidentStore, Route};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use time::OffsetDateTime;

/// The event that carries the queue to the page.
pub const EVENT: &str = "secret-prompts";
/// Questions open at once; the oldest goes first. Its prompt stays blocked, and sent again it asks again.
pub const MAX_OPEN: usize = 50;

/// One question as the page shows it. Nothing of the prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretQuestionView {
    pub id: u64,
    pub conversation: ConversationId,
    pub cli: &'static str,
    pub asked_at: String,
    pub secrets: Vec<AskedSecretView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AskedSecretView {
    pub incident_id: String,
    pub rule: String,
    pub secret_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_secrets: Option<u32>,
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SecretPromptsView {
    pub questions: Vec<SecretQuestionView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretChoice {
    Allow,
    KeepBlocked,
}

#[derive(Default)]
struct Inner {
    open: Vec<SecretQuestionView>,
    last_id: u64,
    /// Set by [`WindowSecretPrompts::cancel_all`]: no later question is asked.
    closed: bool,
}

/// The questions of one login.
pub struct WindowSecretPrompts {
    host: Weak<Host>,
    store: Arc<IncidentStore>,
    audit: Arc<Writer>,
    /// The synchronisation, once it runs: it gets the incidents that change.
    sink: OnceLock<Arc<QueueSink>>,
    inner: Mutex<Inner>,
    notify: Box<dyn Fn(SecretPromptsView) + Send + Sync>,
}

fn not_found() -> ApiError {
    ApiError::new("prompt_not_found")
}

impl WindowSecretPrompts {
    /// The questions about the blocked prompts of `host`. `notify` gets the queue after every change.
    pub fn attach(host: &Arc<Host>, store: Arc<IncidentStore>, audit: Arc<Writer>, notify: impl Fn(SecretPromptsView) + Send + Sync + 'static) -> Arc<WindowSecretPrompts> {
        let p = Arc::new(WindowSecretPrompts { host: Arc::downgrade(host), store, audit, sink: OnceLock::new(), inner: Mutex::default(), notify: Box::new(notify) });
        host.set_prompt_questions(p.clone());
        p
    }

    pub fn set_sink(&self, sink: Arc<QueueSink>) {
        let _ = self.sink.set(sink);
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn view(&self) -> SecretPromptsView {
        SecretPromptsView { questions: self.lock().open.clone() }
    }

    /// Changes the queue and tells the page when that changed something.
    fn change(&self, f: impl FnOnce(&mut Inner)) {
        let changed = {
            let mut inner = self.lock();
            let before = inner.open.clone();
            f(&mut inner);
            inner.open != before
        };
        if changed {
            (self.notify)(self.view());
        }
    }

    /// Takes these incidents out of the questions; one without any left is answered.
    fn settle(&self, incidents: &[String]) {
        self.change(|inner| {
            for q in &mut inner.open {
                q.secrets.retain(|s| !incidents.contains(&s.incident_id));
            }
            inner.open.retain(|q| !q.secrets.is_empty());
        });
    }

    /// The record of a person's answer: who, in which conversation, and the rule and the identifier of each incident.
    fn record(&self, kind: &str, conversation: &ConversationId, by: &str, how: AllowedBy, secrets: &[(&str, &str)]) -> bool {
        let ctx = Context { user_id: Some(by.to_string()), conversation: Some(conversation.clone()), ..Context::default() };
        let secrets: Vec<_> = secrets.iter().map(|(id, rule)| json!({ "incident_id": id, "rule": rule })).collect();
        let written = self.audit.append(&ctx, Event::Unknown { kind: kind.into(), data: json!({ "by": by, "via": how.as_str(), "secrets": secrets }) });
        if let Err(e) = &written {
            eprintln!("[PartnerIT] the {kind} record could not be written: {e}");
        }
        written.is_ok()
    }

    /// The answer of the person `by` to question `id`.
    pub fn answer(&self, id: u64, choice: SecretChoice, by: &str) -> Result<(), ApiError> {
        // Taken out first: of two windows that answer at once, one does.
        let mut taken = None;
        {
            let mut inner = self.lock();
            if let Some(i) = inner.open.iter().position(|q| q.id == id) {
                taken = Some(inner.open.remove(i));
            }
        }
        let q = taken.ok_or_else(not_found)?;
        let secrets: Vec<(&str, &str)> = q.secrets.iter().map(|s| (s.incident_id.as_str(), s.rule.as_str())).collect();
        let done = match choice {
            // Nothing changes by it, so it stands without its record too.
            SecretChoice::KeepBlocked => {
                self.record("prompt_secret_not_allowed", &q.conversation, by, AllowedBy::Question, &secrets);
                Ok(())
            }
            SecretChoice::Allow => self.allow(&q.conversation, by, AllowedBy::Question, &secrets),
        };
        if done.as_ref().is_err_and(|e| e.code == "prompt_not_recorded") {
            let mut inner = self.lock();
            if !inner.closed {
                let at = inner.open.partition_point(|o| o.id < q.id);
                inner.open.insert(at, q);
            }
        }
        (self.notify)(self.view());
        done
    }

    fn allow(&self, conversation: &ConversationId, by: &str, how: AllowedBy, secrets: &[(&str, &str)]) -> Result<(), ApiError> {
        let host = self.host.upgrade().ok_or_else(not_found)?;
        let known: Vec<(&str, &str)> = secrets.iter().filter(|(id, _)| host.prompt_secret_allowed(conversation, id).is_some()).copied().collect();
        if known.is_empty() {
            return Err(not_found());
        }
        if !self.record("prompt_secret_allowed", conversation, by, how, &known) {
            return Err(ApiError::new("prompt_not_recorded"));
        }
        let ids: Vec<String> = known.iter().map(|(id, _)| id.to_string()).collect();
        let allowed = host.allow_prompt_secrets(conversation, &ids, how, by).ok_or_else(not_found)?;
        self.settle(&allowed);
        Ok(())
    }

    /// The person `by` said "Not a leak" about an incident. When it is one of a blocked prompt whose conversation goes on, its values are
    /// allowed there. A record that cannot be written leaves them blocked; the decision on the incident stands.
    pub fn dismissed(&self, incident: &Incident, by: &str) {
        let (Route::UserPrompt, Some(conversation)) = (incident.route, &incident.who.conversation) else { return };
        let _ = self.allow(conversation, by, AllowedBy::Incident, &[(incident.id.as_str(), incident.rule.as_str())]);
    }

    /// The person took a decision about an incident back. Says whether that ended an allowance.
    pub fn reopened(&self, incident: &Incident) -> bool {
        let (Some(host), Some(conversation)) = (self.host.upgrade(), &incident.who.conversation) else { return false };
        host.withdraw_prompt_allowance(conversation, &incident.id)
    }

    /// The login ended: no question stays, and none is asked any more.
    pub fn cancel_all(&self) {
        self.change(|inner| {
            inner.closed = true;
            inner.open.clear();
        });
    }
}

impl PromptQuestions for WindowSecretPrompts {
    fn blocked(&self, prompt: BlockedPrompt) {
        self.change(|inner| {
            if inner.closed {
                return;
            }
            inner.open.retain(|q| q.conversation != prompt.conversation || !q.secrets.iter().any(|s| prompt.again.contains(&s.incident_id)));
            inner.last_id += 1;
            let secrets = prompt.secrets.into_iter().map(|s| AskedSecretView { incident_id: s.incident, rule: s.rule, secret_type: s.secret_type, more_secrets: s.more_secrets });
            inner.open.push(SecretQuestionView {
                id: inner.last_id,
                conversation: prompt.conversation,
                cli: prompt.cli.as_str(),
                asked_at: partnerit_audit::format_rfc3339_millis(OffsetDateTime::now_utc()),
                secrets: secrets.collect(),
            });
            let over = inner.open.len().saturating_sub(MAX_OPEN);
            inner.open.drain(..over);
        });
    }

    fn sent(&self, incidents: Vec<(String, String)>) {
        for i in self.store.sent_with_consent(&incidents, OffsetDateTime::now_utc()) {
            if let Some(sink) = self.sink.get() {
                // A failure is counted by the sink and shown in the synchronisation status.
                let _ = sink.record_updated(&i);
            }
        }
    }

    fn ended(&self, conversation: &ConversationId) {
        self.change(|inner| inner.open.retain(|q| q.conversation != *conversation));
    }
}
