//! The person's own RDP sessions (design job-w646.1, sections 6 and 7; job-w646.5): a desktop the person opens from the
//! window, held in the person's custody (`partnerit_lease::Leases::hold_for_person`), not by a conversation.
//!
//! - [`RdpManager::open_person`] connects as `tmux_rdp_connect` does (the certificate question and the password in the
//!   window, the same drive), named `user-<host>` (the owner's decision 11), with a person hold and no lease, and
//!   **without starting the PowerShell worker** (design 6.2: Win+R would type into the person's desktop). After a
//!   hand-over the agent starts it with `tmux_rdp_worker` when it needs `tmux_rdp_exec`, while the person watches. The
//!   person can start it from the window ([`RdpManager::user_powershell_start`]).
//! - The window's mouse, keyboard and clipboard ([`RdpManager::user_input`], [`RdpManager::user_clipboard_set`]) pass
//!   while the person holds the session or has paused the agent it was handed to; the check and the send are one step
//!   under the lock the hand-over's first step takes.
//! - Agents: every tool that takes the lease (also status, screenshots, `read` and `log`) is refused with
//!   `person_session_open`; the listing shows the session as the person's and how to ask for it; a connect to the same
//!   server is refused (no second logon beside the person's, the owner's decision 2); an agent's pause or resume of it
//!   is refused; the delegate's disconnect is refused.
//! - [`PersonSessions`] for the hand-over tool. A desktop has no prompt to check: the readiness check is that the
//!   connection is live and that the keys the client holds are released (as the pause does). `share_lines` means
//!   nothing for a desktop (always 0). The baseline is the session's input count.
//!
//! Deliberate difference from the original (`rdp.sh`), whose sessions are all held by conversations: the person holds
//! these sessions in the lease library from the start; the worker is not started at login.

use super::*;
use partnerit_desktop_tools::same_host;
use partnerit_lease::CustodyError;
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::person::{HandOverError, HandOverFuture, HandedOver, PersonSession, PersonSessions};

/// What [`RdpManager::open_person`] needs. No password: it is asked in the window, as for an agent's connect.
#[derive(Debug, Clone, Default)]
pub struct PersonOpen {
    pub host: String,
    pub port: Option<i64>,
    pub account: String,
    pub domain: Option<String>,
    /// Sign in with a Microsoft Entra account in the window instead of a password.
    pub entra: bool,
    /// With `entra`: the computer's name in Microsoft Entra; without it the host is.
    pub device_name: Option<String>,
    /// The window's signed-in user: the person who holds the session.
    pub by: String,
    /// The registry host the session was opened from, when it was.
    pub host_id: Option<String>,
    /// The name part of `user-<host>`: the registry's machine name when the window knows it; else the host.
    pub label: Option<String>,
    /// The certificate fingerprints the server is expected to have (`SHA256:<lower-case hex>`, the registry's form). A
    /// login with another certificate is a warning for the person, never a refusal.
    pub expect: Vec<String>,
    /// The same for the Entra device a sign-in with Entra shows in place of a certificate that stays
    /// ([`partnerit_rdp::EntraDevice::fingerprint`]).
    pub expect_devices: Vec<String>,
    /// Learns the session's name before anything is asked; the person's cancel of it stops the connection wherever it
    /// is, and nothing is left then.
    pub attempt: Attempt,
}

/// A person session that is connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonOpened {
    pub session: String,
    pub id: u64,
    /// `host:port`.
    pub target: String,
    pub server_name: Option<String>,
    pub desktop: (u16, u16),
    /// The server certificate's SHA-256 in hexadecimal.
    pub certificate_fingerprint: String,
    /// The certificate is not among the expected fingerprints ("this is not the host you chose"). Never with the
    /// certificate of an Entra device, which cannot tell.
    pub host_differs: bool,
    /// Remarks for the person (the desktop did not report ready, Windows holds the logon).
    pub notes: Vec<String>,
}

/// The custody of a person session, as the sessions panel shows it (design 6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonInfo {
    pub by: String,
    pub host_id: Option<String>,
    /// The conversation the person handed the session to.
    pub delegate: Option<ConversationId>,
    /// Conversations that asked for the session and have no answer yet, oldest first.
    pub requests: Vec<ConversationId>,
    pub host_differs: bool,
}

/// The person's part of an [`RdpSession`].
pub(crate) struct PersonState {
    pub(super) by: String,
    pub(super) host_id: Option<String>,
    pub(super) host_differs: bool,
    /// Held while the person's input is checked and sent, and by the hand-over's first step.
    input: tokio::sync::Mutex<()>,
    /// A hand-over is being checked: the person's input stops.
    handing_over: AtomicBool,
}

/// `user-<label's first DNS part>` or `user-` and the agents' name of the target without `ai-`.
fn name_base(target: &Target, label: Option<&str>) -> String {
    let from_label = label.map(|l| {
        let first = l.split('.').next().unwrap_or(l);
        first.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect::<String>()
    });
    match from_label.filter(|l| !l.trim_matches('-').is_empty()) {
        Some(l) => format!("user-{l}"),
        None => format!("user-{}", default_name(target).trim_start_matches("ai-")),
    }
}

/// The registry's form of a certificate fingerprint (`partnerit_kb_tools::sources::rdp_certificate_fingerprint`).
fn registry_fingerprint(hex: &str) -> String {
    format!("SHA256:{}", hex.to_ascii_lowercase())
}

/// Something is expected, and this is not it.
fn differs(expect: &[String], hex: &str) -> bool {
    !expect.is_empty() && !expect.iter().any(|e| e.eq_ignore_ascii_case(&registry_fingerprint(hex)))
}

/// The person stopped the attempt before it connected or while the desktop was being drawn.
fn cancelled(target: &Target) -> Fail {
    Fail::new(code::BUSY, "cancelled", format!("The connection to {} was cancelled.", target.label()))
}

impl RdpManager {
    /// Opens the person's own RDP session (see the module). Returns when the connection is up (the person answers the
    /// certificate question and the password in the window meanwhile) and the desktop reported ready or the wait ran
    /// out. Refused like an agent's connect when the connection fails (`connect_failed`, `cancelled`,
    /// `no_operator_window`, ...); nothing is left then.
    pub async fn open_person(&self, o: PersonOpen) -> Result<PersonOpened, Fail> {
        let target = Self::checked_target(&o.host, o.port, &o.account, o.domain.as_deref())?;
        let entra = if o.entra { Some(entra_target(&target, &o.account, o.domain.as_deref(), o.device_name.as_deref())?) } else { None };
        let _one = tokio::select! {
            biased;
            _ = o.attempt.cancelled() => return Err(cancelled(&target)),
            one = self.connect_lock.lock() => one,
        };
        let base = name_base(&target, o.label.as_deref());
        let mut name = base.clone();
        let mut i = 2;
        while self.by_name(&name).is_some() {
            name = format!("{base}-{i}");
            i += 1;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // No actor: the records of the open name the person, no conversation (design 6.3).
        let ctx = Arc::new(RdpCtx::new(Transport::Rdp, id, &name, self.settings.user_id.clone(), &target.host));
        if let Some(h) = &o.host_id {
            ctx.set_host_id(h);
        }
        let mut opened = json!({"target": target.label(), "account": o.account, "domain": o.domain, "opened_by": "user", "by": o.by});
        if let Some(h) = &o.host_id {
            opened["host_id"] = json!(h);
        }
        name_entra(&mut opened, entra.as_ref());
        record(&self.audit, &ctx, "rdp_connect", opened);
        o.attempt.named(&name);
        let (session, dir) = self.client_connect(&ctx, &target, &o.account, o.domain.as_deref(), entra.as_ref(), &o.attempt).await?;
        let info = session.info();
        let hex = info.fingerprint.hex();
        // The certificate of an Entra device is another one than the computer's own, and Windows renews it each day: it is the device that is
        // compared. A record without one has nothing to compare; the person was asked about the certificate, and signed in to the
        // computer by its name.
        let host_differs = match &info.entra_device {
            Some(d) => differs(&o.expect_devices, &d.fingerprint().hex()),
            None => differs(&o.expect, &hex),
        };
        let person = PersonState { by: o.by.clone(), host_id: o.host_id.clone(), host_differs, input: tokio::sync::Mutex::new(()), handing_over: AtomicBool::new(false) };
        // Before the session is in the list, where an agent could take its lease first. A new key: the hold cannot be refused.
        let _ = self.book.leases().hold_for_person(&ctx.id, &o.by);
        let s = self.add_session(ctx, &target, &o.account, o.domain.as_deref(), session.clone(), dir, Some(person), Passage::of_person());
        drop(_one);
        let mut notes = Vec::new();
        let ready = tokio::select! {
            biased;
            _ = o.attempt.cancelled() => Ok(None),
            r = session.wait_ready(self.settings.ready_wait) => r.map(Some),
        };
        if !o.attempt.settle(true) {
            self.disconnect_by_user(&s.name(), &o.by).await;
            return Err(cancelled(&target));
        }
        if let Err(e) = ready {
            notes.push(format!("The desktop did not report ready within {} s ({}).", self.settings.ready_wait.as_secs(), e.message()));
        }
        if let Some(n) = session.logon_notice() {
            notes.push(n.message().to_string());
        }
        Ok(PersonOpened { session: s.name(), id: s.id(), target: target.label(), server_name: info.server_name, desktop: session.size(), certificate_fingerprint: hex, host_differs, notes })
    }

    /// The custody of `s` for the session lists; `None` for an agent's session.
    pub(crate) fn person_info(&self, s: &RdpSession) -> Option<PersonInfo> {
        let p = s.person.as_ref()?;
        let hold = self.book.leases().person_hold(&s.id());
        Some(PersonInfo {
            by: hold.as_ref().map(|h| h.by.clone()).unwrap_or_else(|| p.by.clone()),
            host_id: p.host_id.clone(),
            delegate: hold.as_ref().and_then(|h| h.delegate.clone()),
            requests: hold.map(|h| h.requests).unwrap_or_default(),
            host_differs: p.host_differs,
        })
    }

    /// Whether the person controls session `name` in the window's view now: an agent's session the person paused, or a
    /// person session the person holds (not handed over) or whose delegate the person paused.
    pub fn user_has_control(&self, name: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        s.paused() || (s.person.is_some() && self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()))
    }

    /// As [`RdpManager::user_has_control`], and no hand-over is being checked. Without waiting, for a check under
    /// another lock ([`RdpManager::user_may_act`] waits for the input being sent).
    pub(super) fn person_controls(&self, s: &RdpSession) -> bool {
        s.paused()
            || s.person.as_ref().is_some_and(|p| !p.handing_over.load(Ordering::SeqCst) && self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()))
    }

    /// Whether `who` may pick `s` without naming it: an agent's session, or a person session handed to `who`.
    pub(crate) fn visible_to(&self, s: &RdpSession, who: &ConversationId) -> bool {
        s.person.is_none() || self.book.leases().describe(&s.id(), who).is_this_conversation()
    }

    /// A person session to the same server (host and port, any account) that is not handed to `who`.
    pub(crate) fn person_session_to(&self, target: &Target, who: &ConversationId) -> Option<Arc<RdpSession>> {
        self.all().into_iter().find(|s| s.person.is_some() && same_host(&s.target.host, &target.host) && s.target.port == target.port && !self.visible_to(s, who))
    }

    /// An agent's call met the person's session (a connect to its server, a pause): nothing was done.
    pub(crate) fn person_session_open(&self, s: &RdpSession, who: &ConversationId, tool: &str) -> Fail {
        let delegated = self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_some());
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_person_refused", json!({"tool": tool, "taken_back": false, "delegated": delegated}));
        let n = s.name();
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\nThe person has RDP session '{n}' open to this server. NOTHING was done. Do not connect to this server yourself (a second logon with any account would take over or block the person's Windows session) and do not look for another way into it. If you need that desktop, ask the person once with session_request (protocol \"rdp\", session \"{n}\", and your purpose) and accept a refusal."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// An agent's pause or resume of a person session not handed to it is refused (they take no lease).
    pub(crate) fn refuse_foreign_person(&self, s: &RdpSession, who: &ConversationId, tool: &str) -> Result<(), Fail> {
        if s.person.is_some() && !self.visible_to(s, who) {
            return Err(self.person_session_open(s, who, tool));
        }
        Ok(())
    }

    /// The window's input check: an agent's session only while the person has paused it; a person session while the
    /// person holds it and no hand-over is being checked, or while the person has paused the agent it was handed to.
    /// For a person session the returned guard is held through the send.
    pub(crate) async fn user_may_act<'a>(&self, s: &'a RdpSession, what: &str) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
        let Some(p) = &s.person else {
            if !s.paused() {
                return Err(Fail::new(code::BUSY, "not_paused", format!("The agents control this session: take control (pause) before sending {what}.")).with("session", json!(s.name())));
            }
            return Ok(None);
        };
        let g = p.input.lock().await;
        if s.paused() {
            return Ok(Some(g));
        }
        if p.handing_over.load(Ordering::SeqCst) {
            return Err(Fail::new(code::BUSY, "session_handing_over", "The person is handing this session to an agent right now.").with("session", json!(s.name())));
        }
        match self.book.leases().person_hold(&s.id()) {
            None => Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("RDP session '{}' has ended.", s.name())).with("session", json!(s.name()))),
            Some(h) if h.delegate.is_some() => Err(Fail::new(
                code::BUSY,
                "session_handed_over",
                "You handed this session to an agent: take it back, or take control (pause), to use it.",
            )
            .with("session", json!(s.name()))),
            Some(_) => Ok(Some(g)),
        }
    }

    /// The session came back to the person (take back, release, the conversation's end): a pause of the delegate ends,
    /// what is still being typed for it stops, and the count of inputs moves (an approval measured for the delegate is withdrawn).
    pub(crate) fn back_with_person(&self, s: &RdpSession) {
        s.rdp.end_turn();
        if s.paused.swap(false, Ordering::SeqCst) {
            s.rdp.resume_input();
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
        s.ps.sweep(Side::Agents, None);
        s.ctx.note_send();
    }

    async fn hand_over_person(&self, name: &str, who: &ConversationId) -> Result<HandedOver, HandOverError> {
        let s = self.by_name(name).ok_or(HandOverError::Ended)?;
        let p = s.person.as_ref().ok_or(HandOverError::Custody(CustodyError::NoHold))?;
        let hold = self.book.leases().person_hold(&s.id()).ok_or(HandOverError::Ended)?;
        if let Some(d) = &hold.delegate {
            return Err(HandOverError::Custody(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who }));
        }
        if !hold.requests.contains(who) {
            return Err(HandOverError::Custody(CustodyError::NotRequested));
        }
        let r = self.hand_over_checked(&s, p, who).await;
        if r.is_err() {
            // The session stays with the person and the request is closed (the trait's contract).
            self.book.leases().withdraw_request(&s.id(), who);
        }
        r
    }

    async fn hand_over_checked(&self, s: &Arc<RdpSession>, p: &PersonState, who: &ConversationId) -> Result<HandedOver, HandOverError> {
        if s.ended() {
            return Err(HandOverError::Ended);
        }
        let _action = self.action(s).await.map_err(|_| HandOverError::NotReady("another action on the session is still running".into()))?;
        // 1. The person's input stops: a frame already being sent finishes first (it was sent before the answer).
        {
            let _g = p.input.lock().await;
            p.handing_over.store(true, Ordering::SeqCst);
        }
        struct Reopen<'a>(&'a PersonState);
        impl Drop for Reopen<'_> {
            fn drop(&mut self) {
                self.0.handing_over.store(false, Ordering::SeqCst);
            }
        }
        let _reopen = Reopen(p);
        // 2. A desktop has no prompt to check (design 7.4): the connection must be live, and the keys and buttons the
        //    client holds are released, as the pause does, so no modifier the person held reaches the agent's input.
        if s.paused() {
            return Err(HandOverError::NotReady("the session is paused".into()));
        }
        match s.rdp.release_all().await {
            Ok(()) => {}
            Err(SessionError::Ended(_)) => return Err(HandOverError::Ended),
            Err(e) => return Err(HandOverError::NotReady(format!("the keys held on the desktop could not be released ({})", e.message()))),
        }
        if s.ended() {
            return Err(HandOverError::Ended);
        }
        // 3. The custody and the lease move; the baseline is the session's input count.
        let baseline = s.ctx.sends();
        self.book.leases().hand_over(&s.id(), who, baseline).map_err(HandOverError::Custody)?;
        s.ctx.set_actor(who);
        self.powershell_to_agents(s);
        // An approval measured before the hand-over no longer matches the desktop.
        s.ctx.note_send();
        // 4. The record (the actor is now `who`).
        record(&self.audit, &s.ctx, "session_handed_over", json!({"to": who.as_str(), "how": "request", "share_lines": 0, "baseline": baseline}));
        let worker = if self.settings.worker == WorkerStart::Disabled {
            String::new()
        } else if matches!(s.ps.status().state, powershell::State::Idle | powershell::State::Busy) {
            // The person started it from the window (job-0mrf).
            " The PowerShell worker is running (tmux_rdp_exec); the person used it, so its current directory, variables and modules may have changed.".to_string()
        } else {
            " The PowerShell worker is not running: start it with tmux_rdp_worker (action start) when you need tmux_rdp_exec; the person sees it start.".to_string()
        };
        Ok(HandedOver {
            baseline,
            notes: vec![format!(
                "The person handed you RDP session '{}' ({}). The desktop is as the person left it: take a screenshot first.{worker} Give it back with tmux_rdp_release when you are done; an agent never disconnects it.",
                s.name(),
                s.target.label()
            )],
        })
    }
}

impl PersonSessions for RdpManager {
    fn protocol(&self) -> &'static str {
        "rdp"
    }

    fn person_session(&self, name: &str) -> Option<PersonSession> {
        let s = self.by_name(name)?;
        let info = self.person_info(&s)?;
        Some(PersonSession { name: s.name(), target: s.target.label(), host_id: info.host_id, delegate: info.delegate, requests: info.requests })
    }

    fn request(&self, name: &str, who: &ConversationId) -> Result<(), CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        self.book.leases().request(&s.id(), who)
    }

    fn withdraw_request(&self, name: &str, who: &ConversationId) {
        if let Some(s) = self.by_name(name) {
            self.book.leases().withdraw_request(&s.id(), who);
        }
    }

    fn hand_over<'a>(&'a self, name: &'a str, who: &'a ConversationId, _share_lines: u32) -> HandOverFuture<'a> {
        // `share_lines` is for a terminal's earlier output; a desktop shows what is on it (design 7.2).
        Box::pin(self.hand_over_person(name, who))
    }

    fn take_back(&self, name: &str, by: &str) -> Result<ConversationId, CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        let former = self.book.leases().take_back(&s.id(), by)?;
        self.back_with_person(&s);
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "session_taken_back", json!({"from": former.as_str(), "by": by}));
        Ok(former)
    }

    fn release_to_person(&self, who: &ConversationId) -> Vec<String> {
        let ids = self.book.leases().return_all(who);
        let mut names = Vec::new();
        for id in ids {
            let Some(s) = self.all().into_iter().find(|s| s.id() == id) else { continue };
            self.back_with_person(&s);
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "conversation_ended", "from": who.as_str()}));
            names.push(s.name());
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn person_sessions_are_named_user_and_the_host() {
        let t = |h: &str, p: u16| Target::new(h, p).unwrap();
        assert_eq!(name_base(&t("win01.example.test", 3389), None), "user-win01");
        assert_eq!(name_base(&t("win01.example.test", 3390), None), "user-win01-3390");
        assert_eq!(name_base(&t("10.0.5.7", 3389), None), "user-10-0-5-7");
        assert_eq!(name_base(&t("10.0.5.7", 3389), Some("dc01.example.test")), "user-dc01");
        assert_eq!(name_base(&t("10.0.5.7", 3389), Some("...")), "user-10-0-5-7");
        assert_eq!(registry_fingerprint("AB12"), "SHA256:ab12");
        let known = ["SHA256:ab12".to_string()];
        assert_eq!((differs(&known, "AB12"), differs(&known, "cd34"), differs(&[], "cd34")), (false, true, false));
    }
}
