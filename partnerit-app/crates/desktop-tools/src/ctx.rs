//! The audit context of one desktop or web session and the custom audit records (moved from `partnerit-rdp-tools`'
//! `audit` module, where it was `RdpCtx`; the session key's prefix is now the transport's). The web tools use it too
//! since job-jmb (their `WebCtx` was a copy): for a web session the host is the current page's origin, which changes
//! with a navigation ([`DesktopCtx::set_host`]).

use crate::line::DesktopLine;
use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The tool family a session belongs to. It names the records (`rdp_…`, `vnc_…`, `display_…`, `web_…`), the session key
/// (`rdp-<uid>`, `vnc-<uid>`, `display-<uid>`, `web-<uid>`), the tools (`tmux_rdp_…`, `tmux_vnc_…`, `tmux_display_…`,
/// `tmux_web_…`) and the texts for the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Rdp,
    Vnc,
    /// A display session of the core (`partnerit-display-tools`): a desktop the core owns for programs with a graphical
    /// interface, read by the core's own VNC client.
    Display,
    /// A web session of the web tools (`partnerit-web-tools`): not a remote desktop, but the same session context,
    /// leases and redaction (job-jmb).
    Web,
    /// A device's console over Telnet or a serial port (`partnerit-console`): a terminal, with the context, the leases and
    /// the approval gate of the desktops, because it has no shell to measure anything with.
    Console,
}

impl Transport {
    /// `rdp`, `vnc`, `display` or `web`: the prefix of the audit record kinds and of the session key.
    pub fn prefix(self) -> &'static str {
        match self {
            Transport::Rdp => "rdp",
            Transport::Vnc => "vnc",
            Transport::Display => "display",
            Transport::Web => "web",
            Transport::Console => "console",
        }
    }

    /// `RDP`, `VNC`, `display` or `web`, for texts.
    pub fn label(self) -> &'static str {
        match self {
            Transport::Rdp => "RDP",
            Transport::Vnc => "VNC",
            Transport::Display => "display",
            Transport::Web => "web",
            Transport::Console => "console",
        }
    }

    /// The full name of one of the family's tools: `tmux_rdp_type`.
    pub fn tool(self, short: &str) -> String {
        format!("tmux_{}_{short}", self.prefix())
    }
}

/// How many records of its own events a server may cause at once, and how often one more. A record is written to the disk before
/// the next one, in the one log of the core, so a server that changes its desktop without end must not set the pace. Honest
/// sessions stay below: a person who drags the window's edge resizes the desktop some tens of times.
const SERVER_RECORDS: u32 = 100;
const SERVER_RECORD_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The room for such records ([`record_from_server`]).
#[derive(Debug)]
struct ServerRecords {
    left: u32,
    refilled: std::time::Instant,
    left_out: u64,
}

impl Default for ServerRecords {
    fn default() -> Self {
        ServerRecords { left: SERVER_RECORDS, refilled: std::time::Instant::now(), left_out: 0 }
    }
}

impl ServerRecords {
    /// Whether one more is written now, and how many were left out before it.
    fn next(&mut self, now: std::time::Instant) -> Option<u64> {
        let more = u32::try_from(now.saturating_duration_since(self.refilled).as_secs() / SERVER_RECORD_EVERY.as_secs()).unwrap_or(u32::MAX);
        if more > 0 {
            self.left = self.left.saturating_add(more).min(SERVER_RECORDS);
            self.refilled = now;
        }
        if self.left == 0 {
            self.left_out += 1;
            return None;
        }
        self.left -= 1;
        Some(std::mem::take(&mut self.left_out))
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
    /// The host of a desktop session (fixed), or the origin of a web session's current page.
    host: Mutex<String>,
    /// Counts the input and the jobs sent to the session that are not the application's own (the approval of a held
    /// call is valid only while this is unchanged).
    sends: AtomicU64,
    /// What was typed since the last Return ([`crate::line`]).
    line: Mutex<DesktopLine>,
    server_records: Mutex<ServerRecords>,
    /// Numbers the secrets redacted from this session's tool results.
    redaction: Mutex<partnerit_secrets::RedactionContext>,
    /// The commands with a secret that this session reported.
    pub(crate) commands: partnerit_tool_common::command::CommandLog,
}

impl DesktopCtx {
    pub fn new(transport: Transport, id: u64, name: &str, user_id: Option<String>, host: &str) -> DesktopCtx {
        let ctx = DesktopCtx::build(transport, id, name, user_id, host);
        ctx.bind_server();
        ctx
    }

    fn build(transport: Transport, id: u64, name: &str, user_id: Option<String>, host: &str) -> DesktopCtx {
        DesktopCtx {
            id,
            transport,
            uid: partnerit_audit::new_session_uid(),
            name: Mutex::new(name.to_string()),
            actor: Mutex::new(None),
            user_id,
            host: Mutex::new(host.to_string()),
            sends: AtomicU64::new(0),
            line: Mutex::default(),
            server_records: Mutex::default(),
            redaction: Mutex::new(partnerit_secrets::RedactionContext::new()),
            commands: Default::default(),
        }
    }

    pub(crate) fn line(&self) -> std::sync::MutexGuard<'_, DesktopLine> {
        self.line.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn redact(&self, text: &str) -> partnerit_secrets::Redaction {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).redact(text)
    }

    pub fn correlation_of(&self, text: &str, range: std::ops::Range<usize>) -> Option<partnerit_secrets::CorrelationKey> {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).correlation_of(text, range)
    }

    pub fn host(&self) -> String {
        self.host.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// A web session's page moved to another origin (a desktop session's host never changes).
    pub fn set_host(&self, host: &str) {
        *self.host.lock().unwrap_or_else(|p| p.into_inner()) = host.to_string();
        self.bind_server();
    }

    /// Binds the session's key to its server, so every record of the session, by any crate, carries it
    /// (`partnerit_audit::server`): the host of an RDP or VNC session, the site's host (and a port that is not the
    /// scheme's) of a web session, which moves with the page. A display session is a desktop of the core itself and
    /// belongs to no server.
    fn bind_server(&self) {
        if self.transport != Transport::Display {
            partnerit_audit::server::bind_session(&self.session_key(), &self.host());
        }
    }

    /// Names the registry's host of the session's server, when the registry knows it.
    pub fn set_host_id(&self, host_id: &str) {
        partnerit_audit::server::bind_host_id(&self.session_key(), host_id);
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

    /// Input of the person: as [`DesktopCtx::note_send`], and what the agent left on the line is not known any more.
    pub fn note_person_input(&self) {
        self.line().person_acted();
        self.note_send();
    }

    pub fn sends(&self) -> u64 {
        self.sends.load(Ordering::SeqCst)
    }

    /// `rdp-<uid>`, `vnc-<uid>`, `display-<uid>` or `web-<uid>`: unique for the session and fixed for its life (job-8vg.51).
    pub fn session_key(&self) -> String {
        format!("{}-{}", self.transport.prefix(), self.uid)
    }

    /// Who and where, for an incident of this session. A web session's place is its key and the page's origin as the
    /// host (the system too, while a web page has no system of its own).
    pub fn incident_parties(&self, who: Option<&ConversationId>) -> (partnerit_secrets::Who, partnerit_secrets::Where) {
        let conversation = match who {
            Some(c) => Some(c.clone()),
            None => self.audit_context().conversation,
        };
        (
            partnerit_secrets::Who { user: self.user_id.clone(), conversation },
            partnerit_secrets::Where { system: Some(self.host()), host: Some(self.host()), session: Some(self.session_key()) },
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

    /// The context of the user's own action (no conversation).
    pub fn user_context(&self) -> Context {
        Context { conversation: None, ..self.audit_context() }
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

/// [`record`] for what the server does by itself (a new desktop size, an answer about the drive): at most [`SERVER_RECORDS`] at
/// once and one each [`SERVER_RECORD_EVERY`] after that. The next record says how many were left out.
pub fn record_from_server(audit: &Writer, ctx: &DesktopCtx, kind: &str, mut data: Value) {
    let next = ctx.server_records.lock().unwrap_or_else(|p| p.into_inner()).next(std::time::Instant::now());
    let Some(left_out) = next else { return };
    if left_out > 0 {
        data["left_out"] = left_out.into();
    }
    record(audit, ctx, kind, data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_audit::server::server_of;

    #[test]
    fn a_session_is_bound_to_its_server_when_it_is_made_and_when_a_web_page_moves() {
        let rdp = DesktopCtx::new(Transport::Rdp, 1, "ai-win", None, "win-01.example.test");
        assert_eq!(server_of(&rdp.session_key()).map(|s| s.label).as_deref(), Some("win-01.example.test"));
        rdp.set_host_id("host-fake-1");
        assert_eq!(server_of(&rdp.session_key()).and_then(|s| s.host_id).as_deref(), Some("host-fake-1"));

        let web = DesktopCtx::new(Transport::Web, 2, "ai-web", None, "https://admin:fake-pass@shop.example.test/login?token=fake");
        assert_eq!(server_of(&web.session_key()).map(|s| s.label).as_deref(), Some("shop.example.test"), "no user information, path or query");
        web.set_host("https://panel.example.test:8443");
        assert_eq!(server_of(&web.session_key()).map(|s| s.label).as_deref(), Some("panel.example.test:8443"));

        let display = DesktopCtx::new(Transport::Display, 3, "ai-display", None, "display");
        assert_eq!(server_of(&display.session_key()), None, "a display session of the core belongs to no server");
    }

    #[test]
    fn a_server_does_not_set_the_pace_of_the_audit_log() {
        let start = std::time::Instant::now();
        let mut r = ServerRecords { refilled: start, ..ServerRecords::default() };
        let written = (0..10_000).filter(|_| r.next(start).is_some()).count();
        assert_eq!(written, SERVER_RECORDS as usize);
        assert_eq!(r.next(start + SERVER_RECORD_EVERY), Some(10_000 - u64::from(SERVER_RECORDS)), "the next one says what is missing");
        assert_eq!(r.next(start + SERVER_RECORD_EVERY), None);
    }
}
