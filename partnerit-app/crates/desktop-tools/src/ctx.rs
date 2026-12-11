//! The audit context of one desktop session and the custom audit records (moved from `partnerit-rdp-tools`' `audit`
//! module, where it was `RdpCtx`; the session key's prefix is now the transport's).

use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The tool family a session belongs to. It names the records (`rdp_…`, `vnc_…`), the session key (`rdp-<uid>`,
/// `vnc-<uid>`), the tools (`tmux_rdp_…`, `tmux_vnc_…`) and the texts for the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Rdp,
    Vnc,
}

impl Transport {
    /// `rdp` or `vnc`: the prefix of the audit record kinds and of the session key.
    pub fn prefix(self) -> &'static str {
        match self {
            Transport::Rdp => "rdp",
            Transport::Vnc => "vnc",
        }
    }

    /// `RDP` or `VNC`, for texts.
    pub fn label(self) -> &'static str {
        match self {
            Transport::Rdp => "RDP",
            Transport::Vnc => "VNC",
        }
    }

    /// The full name of one of the family's tools: `tmux_rdp_type`.
    pub fn tool(self, short: &str) -> String {
        format!("tmux_{}_{short}", self.prefix())
    }
}

/// What audit records and incidents of one session need.
pub struct DesktopCtx {
    pub id: u64,
    pub transport: Transport,
    /// The unique part of the session key ([`partnerit_audit::new_session_uid`]), drawn once when the session is made.
    uid: String,
    name: Mutex<String>,
    actor: Mutex<Option<ConversationId>>,
    user_id: Option<String>,
    host: String,
    /// Counts the input and the jobs sent to the session that are not the application's own (the approval of a held
    /// call is valid only while this is unchanged).
    sends: AtomicU64,
    /// Numbers the secrets redacted from this session's tool results.
    redaction: Mutex<partnerit_secrets::RedactionContext>,
}

impl DesktopCtx {
    pub fn new(transport: Transport, id: u64, name: &str, user_id: Option<String>, host: &str) -> DesktopCtx {
        DesktopCtx {
            id,
            transport,
            uid: partnerit_audit::new_session_uid(),
            name: Mutex::new(name.to_string()),
            actor: Mutex::new(None),
            user_id,
            host: host.to_string(),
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

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn name(&self) -> String {
        self.name.lock().unwrap_or_else(|p| p.into_inner()).clone()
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

    /// `rdp-<uid>` or `vnc-<uid>`: unique for the session and fixed for its life (job-8vg.51).
    pub fn session_key(&self) -> String {
        format!("{}-{}", self.transport.prefix(), self.uid)
    }

    /// Who and where, for an incident of this session.
    pub fn incident_parties(&self, who: Option<&ConversationId>) -> (partnerit_secrets::Who, partnerit_secrets::Where) {
        let conversation = match who {
            Some(c) => Some(c.clone()),
            None => self.audit_context().conversation,
        };
        (
            partnerit_secrets::Who { user: self.user_id.clone(), conversation },
            partnerit_secrets::Where { system: Some(self.host.clone()), host: Some(self.host.clone()), session: Some(self.session_key()) },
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

    /// The context with `who` as the actor, without changing the session's actor (for a refusal).
    pub fn context_for(&self, who: &ConversationId) -> Context {
        Context { conversation: Some(who.clone()), ..self.audit_context() }
    }
}

/// Writes one custom record for a session; `data` gets the session's name.
pub fn record(audit: &Writer, ctx: &DesktopCtx, kind: &str, data: Value) {
    record_with(audit, &ctx.audit_context(), &ctx.name(), kind, data)
}

pub fn record_with(audit: &Writer, context: &Context, session: &str, kind: &str, mut data: Value) {
    if let Value::Object(m) = &mut data {
        m.insert("session".into(), json!(session));
    }
    let _ = audit.append(context, Event::Unknown { kind: kind.into(), data });
}

pub fn event(audit: &Writer, ctx: &DesktopCtx, e: Event) {
    let _ = audit.append(&ctx.audit_context(), e);
}
