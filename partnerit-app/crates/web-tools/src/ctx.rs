//! The audit context of one web session and its custom audit records.
//!
//! The counterpart of `partnerit_desktop_tools::DesktopCtx` (the RDP and VNC tools' context), which names its session key
//! after a closed `Transport` enum of the desktop families (`rdp-<uid>`, `vnc-<uid>`). A web session is not a remote
//! desktop and its key is `web-<uid>`; this package may not change the shared crate, so the context is this crate's
//! own, with the same fields and methods (deliberate copy; see the report of work package 8.2).
//!
//! # Audit records
//!
//! Custom kinds go as `Event::Unknown` (the writer redacts every string in them), as the RDP tools' do. A URL is
//! always recorded as origin and path ([`partnerit_web::origin_and_path`]): the query and the fragment carry tokens.
//! Every record carries the acting conversation (when an agent acted), the session key `web-<uid>` and the session's
//! name in `data.session`.
//!
//! | kind | when | data |
//! |---|---|---|
//! | `web_opened` + `session_opened` | `tmux_web_open` started the browser | url, origin, purpose, browser, version |
//! | `web_navigated` | a top-level document was requested (agent or page) | url, cause, redirect, by |
//! | `web_origin_allowed` / `web_origin_refused` | the starting origin, or the user's answer about a new one | origin, by (`agent`, `user`, `timeout`), cause, top_level |
//! | `web_click`, `web_key` | an agent's click or key | tab, origin, role, name (key: the key) |
//! | `web_text` | an agent typed into a field | role, name, length (never the text) |
//! | `web_select` | an agent chose an option | role, name, option |
//! | `web_dialog` | a script dialog opened, or the agent answered it | kind, outcome, by, text_length |
//! | `web_certificate` | a certificate question was answered | origin, fingerprint, changed, outcome, by |
//! | `web_secret_provided` / `web_secret_cancelled` | the user's answer to a password, one-time-code or HTTP authentication question | kind, origin, role, name, outcome (never the value) |
//! | `web_file_chooser`, `web_download` | the answer to a file chooser or a download | outcome, origin |
//! | `web_tab` | a tab was opened, switched to or closed | action, by |
//! | `web_paused`, `web_resumed` | the user took control, or gave it back | by, user, edited_fields |
//! | `web_user_asked` | `tmux_web_ask_user` | message, outcome |
//! | `web_input_blocked` | the guard refused an input (secret, or the gate not available) | tool, category, rule |
//! | `web_lease_refused` | another conversation holds the session | holder, idle_secs |
//! | `web_disconnect` | the agent or the user ended the session | by, user |
//! | `web_ended` + `session_closed` | the session ended | code (`client_disconnected`, `browser_ended`), reason |
//! | `lease_acquired`, `lease_released`, `lease_taken_over` | (typed events) | |
//! | `approval_*` | the approval gate's records (`partnerit-approvals`) | |
//!
//! What the user does while in control is not recorded, only the pause and the number of fields edited.

use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// What audit records and incidents of one web session need.
pub struct WebCtx {
    pub id: u64,
    /// The unique part of the session key ([`partnerit_audit::new_session_uid`]), drawn once when the session is made.
    uid: String,
    name: String,
    actor: Mutex<Option<ConversationId>>,
    user_id: Option<String>,
    /// The origin of the session's current page (where a secret came from).
    origin: Mutex<String>,
    /// Counts the input to the session that is not the application's own read (the agents' actions and the user's
    /// input and answers): the approval of a held call is valid only while this is unchanged (see `partnerit-ssh`'s
    /// `uncounted` for the same idea; here the application's reads simply never count).
    sends: AtomicU64,
    /// Numbers the secrets redacted from this session's tool results.
    redaction: Mutex<partnerit_secrets::RedactionContext>,
}

impl WebCtx {
    pub fn new(id: u64, name: &str, user_id: Option<String>, origin: &str) -> WebCtx {
        WebCtx {
            id,
            uid: partnerit_audit::new_session_uid(),
            name: name.to_string(),
            actor: Mutex::new(None),
            user_id,
            origin: Mutex::new(origin.to_string()),
            sends: AtomicU64::new(0),
            redaction: Mutex::new(partnerit_secrets::RedactionContext::new()),
        }
    }

    pub fn redact(&self, text: &str) -> partnerit_secrets::Redaction {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).redact(text)
    }

    pub fn correlation_of(&self, text: &str, range: std::ops::Range<usize>) -> Option<partnerit_secrets::CorrelationKey> {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).correlation_of(text, range)
    }

    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub fn origin(&self) -> String {
        self.origin.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_origin(&self, origin: &str) {
        *self.origin.lock().unwrap_or_else(|p| p.into_inner()) = origin.to_string();
    }

    pub fn user_id(&self) -> Option<String> {
        self.user_id.clone()
    }

    pub fn set_actor(&self, who: &ConversationId) {
        *self.actor.lock().unwrap_or_else(|p| p.into_inner()) = Some(who.clone());
    }

    pub fn note_send(&self) {
        self.sends.fetch_add(1, Ordering::SeqCst);
    }

    pub fn sends(&self) -> u64 {
        self.sends.load(Ordering::SeqCst)
    }

    /// `web-<uid>`: unique for the session and fixed for its life (job-8vg.51).
    pub fn session_key(&self) -> String {
        format!("web-{}", self.uid)
    }

    /// Who and where, for an incident of this session: the web path is the session key `web-<uid>` and the page's
    /// origin as the host (the system, while a web page has no system of its own).
    pub fn incident_parties(&self, who: Option<&ConversationId>) -> (partnerit_secrets::Who, partnerit_secrets::Where) {
        let conversation = match who {
            Some(c) => Some(c.clone()),
            None => self.audit_context().conversation,
        };
        let origin = self.origin();
        (
            partnerit_secrets::Who { user: self.user_id.clone(), conversation },
            partnerit_secrets::Where { system: Some(origin.clone()), host: Some(origin), session: Some(self.session_key()) },
        )
    }

    pub fn audit_context(&self) -> Context {
        Context {
            user_id: self.user_id.clone(),
            conversation: self.actor.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|c| c.clone()),
            session_key: Some(self.session_key()),
            ..Context::default()
        }
    }

    /// The context with `who` as the actor, without changing the session's actor.
    pub fn context_for(&self, who: &ConversationId) -> Context {
        Context { conversation: Some(who.clone()), ..self.audit_context() }
    }

    /// The context of the user's own action (no conversation).
    pub fn user_context(&self) -> Context {
        Context { conversation: None, ..self.audit_context() }
    }
}

/// Writes one custom record for a session with the session's actor; `data` gets the session's name.
pub fn record(audit: &Writer, ctx: &WebCtx, kind: &str, data: Value) {
    record_with(audit, &ctx.audit_context(), &ctx.name(), kind, data)
}

pub fn record_with(audit: &Writer, context: &Context, session: &str, kind: &str, mut data: Value) {
    if let Value::Object(m) = &mut data {
        m.insert("session".into(), json!(session));
    }
    let _ = audit.append(context, Event::Unknown { kind: kind.into(), data });
}

pub fn event(audit: &Writer, ctx: &WebCtx, e: Event) {
    let _ = audit.append(&ctx.audit_context(), e);
}
