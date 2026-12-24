//! The person's own VNC sessions (design job-w646.1, sections 6 and 7; job-w646.5): a desktop the person opens from the
//! window, held in the person's custody (`partnerit_lease::Leases::hold_for_person`), not by a conversation.
//!
//! - [`VncManager::open_person`] connects as `tmux_vnc_connect` does (the password question in the window), named
//!   `user-<host>-vnc-<port>` (the owner's decision 11), with a person hold and no lease. The route is the agents':
//!   directly to any address (the owner's decision 5 of 2026-12-15: always opened by this core, never by the window,
//!   and not encrypted unless it is loopback), or through an SSH tunnel (`via`) opened in the person's name (no
//!   conversation in its records and its password window).
//! - The window's mouse, keyboard and clipboard pass while the person holds the session or has paused the agent it was
//!   handed to; the check and the send are one step under the lock the hand-over's first step takes.
//! - Agents: every tool that takes the lease (also status and screenshots) is refused with `person_session_open`; the
//!   listing shows the session as the person's and how to ask for it; a connect to the same desktop is refused (a
//!   second, non-shared connection can disconnect the person's view; the owner's decision 2); an agent's pause or
//!   resume of it is refused; the delegate's disconnect is refused.
//! - [`PersonSessions`] for the hand-over tool. A desktop has no prompt to check: the readiness check is that the
//!   connection is live and that the keys the client holds are released (as the pause does). `share_lines` means
//!   nothing for a desktop (always 0). The baseline is the session's input count.
//!
//! There is no VNC driver in the original; the custody follows the SSH and RDP person sessions.

use super::*;
use partnerit_desktop_tools::same_host;
use partnerit_lease::CustodyError;
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::person::{HandOverError, HandOverFuture, HandedOver, PersonSession, PersonSessions};

/// What [`VncManager::open_person`] needs. No password: it is asked in the window, as for an agent's connect.
#[derive(Debug, Clone, Default)]
pub struct PersonOpen {
    /// The VNC server (as the SSH host sees it with `via`; default `localhost` then).
    pub host: Option<String>,
    pub port: Option<i64>,
    pub display: Option<i64>,
    /// The SSH end of a tunnel.
    pub via: Option<Via>,
    /// The account of an Apple Remote Desktop server, when the person named one.
    pub account: Option<String>,
    /// The window's signed-in user: the person who holds the session.
    pub by: String,
    /// The registry host the session was opened from, when it was.
    pub host_id: Option<String>,
    /// The name part of `user-<label>-vnc-<port>`: the registry's machine name when the window knows it; else the host.
    pub label: Option<String>,
    /// Learns the session's name before anything is asked; the person's cancel of it stops the connection wherever it
    /// is, and nothing is left then.
    pub attempt: Attempt,
}

/// A person session that is connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonOpened {
    pub session: String,
    pub id: u64,
    /// `host:port` as named (as the SSH host sees it with a tunnel).
    pub target: String,
    /// `direct (loopback)`, `direct (not encrypted)` or `ssh tunnel through …`.
    pub route: String,
    pub encrypted: bool,
    pub server_name: String,
    pub desktop: (u16, u16),
    /// `None`, `VNC authentication` or `Apple Remote Desktop`.
    pub security: &'static str,
    /// Remarks for the person (no password asked, the 8-character limit, a direct unencrypted route).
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
}

/// The person's part of a [`VncSession`].
pub(crate) struct PersonState {
    by: String,
    host_id: Option<String>,
    /// The SSH host of the tunnel, lower case (the same desktop is the same server through the same SSH host).
    via_host: Option<String>,
    /// Held while the person's input is checked and sent, and by the hand-over's first step.
    input: tokio::sync::Mutex<()>,
    /// A hand-over is being checked: the person's input stops.
    handing_over: AtomicBool,
}

/// `user-<label's first DNS part>-vnc-<port>` or the agents' name with `user-` for `ai-`.
fn name_for(base_host: &str, port: u16, label: Option<&str>) -> String {
    let from_label = label.map(|l| {
        let first = l.split('.').next().unwrap_or(l);
        first.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect::<String>()
    });
    match from_label.filter(|l| !l.trim_matches('-').is_empty()) {
        Some(l) => format!("user-{l}-vnc-{port}"),
        None => format!("user-{}", default_name(base_host, port).trim_start_matches("ai-")),
    }
}

fn via_host(via: Option<&Via>) -> Option<String> {
    via.map(|v| {
        let host = v.target.rsplit('@').next().unwrap_or(&v.target);
        format!("{}:{}", host.to_ascii_lowercase(), v.port.unwrap_or(22))
    })
}

/// Whether two routes lead to one desktop: the server and the port are the same, and so is the SSH host, or one of them needs none.
/// A loopback address is another machine behind every SSH host. Behind two SSH hosts a name can also be two servers
/// (private addresses repeat), so those count as two.
fn same_desktop((a, a_via): (&Target, Option<&str>), (b, b_via): (&Target, Option<&str>)) -> bool {
    let local = |t: &Target| t.is_loopback() || same_host(&t.host, "localhost");
    a.port == b.port && same_host(&a.host, &b.host) && (a_via == b_via || (!local(a) && (a_via.is_none() || b_via.is_none())))
}

/// The person stopped the attempt before it connected or while the desktop was being drawn.
fn cancelled(target: &Target) -> Fail {
    Fail::new(code::BUSY, "cancelled", format!("The connection to {} was cancelled.", target.label()))
}

impl VncManager {
    /// Opens the person's own VNC session (see the module). Returns when the connection is up (the person answers the
    /// tunnel's SSH questions and the VNC password in the window meanwhile) and the desktop was painted or the wait
    /// ran out. Refused like an agent's connect when the connection fails; nothing is left then.
    pub async fn open_person(&self, o: PersonOpen) -> Result<PersonOpened, Fail> {
        let target = Self::checked_target(o.host.as_deref(), o.port, o.display, o.via.as_ref(), o.account.as_deref())?;
        let base_host = Self::base_host(&target, o.via.as_ref());
        let _one = tokio::select! {
            biased;
            _ = o.attempt.cancelled() => return Err(cancelled(&target)),
            one = self.connect_lock.lock() => one,
        };
        let base = name_for(&base_host, target.port, o.label.as_deref());
        let mut name = base.clone();
        let mut i = 2;
        while self.by_name(&name).is_some() {
            name = format!("{base}-{i}");
            i += 1;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // No actor: the records of the open name the person, no conversation (design 6.3).
        let ctx = Arc::new(DesktopCtx::new(transport(), id, &name, self.settings.user_id.clone(), &base_host));
        if let Some(h) = &o.host_id {
            ctx.set_host_id(h);
        }
        let mut extra = json!({"opened_by": "user", "by": o.by});
        if let Some(h) = &o.host_id {
            extra["host_id"] = json!(h);
        }
        o.attempt.named(&name);
        let c = self.client_connect(&ctx, &target, o.via.as_ref(), o.account.as_deref(), None, &o.attempt, extra.clone()).await?;
        let person = PersonState { by: o.by.clone(), host_id: o.host_id.clone(), via_host: via_host(o.via.as_ref()), input: tokio::sync::Mutex::new(()), handing_over: AtomicBool::new(false) };
        let session = c.session.clone();
        // Before the session is in the list, where an agent could take its lease first. A new key: the hold cannot be refused.
        let _ = self.book.leases().hold_for_person(&ctx.id, &o.by);
        let s = self.add_session(ctx, &target, c.session, c.tunnel.clone(), Some(person), Passage::of_person());
        drop(_one);
        self.record_connected(&s, &c.connect_to, extra);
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
            notes.push(format!("The desktop was not painted whole within {} s ({}).", self.settings.ready_wait.as_secs(), e.message()));
        }
        let info = session.info();
        let mut facts = json!({});
        connect_facts(&mut facts, &info, c.tunnel.as_deref(), &target);
        notes.extend(facts["facts"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(str::to_string)));
        Ok(PersonOpened {
            session: s.name(),
            id: s.id(),
            target: target.label(),
            route: s.route(),
            encrypted: c.tunnel.is_some(),
            server_name: info.server_name.clone(),
            desktop: session.size(),
            security: info.security.as_str(),
            notes,
        })
    }

    /// The custody of `s` for the session lists; `None` for an agent's session.
    pub(crate) fn person_info(&self, s: &VncSession) -> Option<PersonInfo> {
        let p = s.person.as_ref()?;
        let hold = self.book.leases().person_hold(&s.id());
        Some(PersonInfo {
            by: hold.as_ref().map(|h| h.by.clone()).unwrap_or_else(|| p.by.clone()),
            host_id: p.host_id.clone(),
            delegate: hold.as_ref().and_then(|h| h.delegate.clone()),
            requests: hold.map(|h| h.requests).unwrap_or_default(),
        })
    }

    /// Whether the person controls session `name` in the window's view now: an agent's session the person paused, or a
    /// person session the person holds (not handed over) or whose delegate the person paused.
    pub fn user_has_control(&self, name: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        s.paused() || (s.person.is_some() && self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()))
    }

    /// Whether `who` may pick `s` without naming it: an agent's session, or a person session handed to `who`.
    pub(crate) fn visible_to(&self, s: &VncSession, who: &ConversationId) -> bool {
        s.person.is_none() || self.book.leases().describe(&s.id(), who).is_this_conversation()
    }

    /// A person session to the same desktop that is not handed to `who` ([`same_desktop`]), or one named the same way (the SSH host, or the direct host, and the
    /// port: what the sessions' names are made of).
    pub(crate) fn person_session_to(&self, target: &Target, via: Option<&Via>, who: &ConversationId) -> Option<Arc<VncSession>> {
        let (vh, base) = (via_host(via), Self::base_host(target, via).to_ascii_lowercase());
        self.all().into_iter().find(|s| {
            let Some(p) = &s.person else { return false };
            if self.visible_to(s, who) || s.target.port != target.port {
                return false;
            }
            same_desktop((&s.target, p.via_host.as_deref()), (target, vh.as_deref())) || same_host(&s.ctx.host(), &base)
        })
    }

    /// An agent's call met the person's session (a connect to its desktop, a pause): nothing was done.
    pub(crate) fn person_session_open(&self, s: &VncSession, who: &ConversationId, tool: &str) -> Fail {
        let delegated = self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_some());
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "vnc_person_refused", json!({"tool": tool, "taken_back": false, "delegated": delegated}));
        let n = s.name();
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\nThe person has VNC session '{n}' open to this desktop. NOTHING was done. Do not connect to this desktop yourself (a second VNC connection can disconnect the person's view) and do not look for another way into it. If you need that desktop, ask the person once with session_request (protocol \"vnc\", session \"{n}\", and your purpose) and accept a refusal."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// An agent's pause or resume of a person session not handed to it is refused (they take no lease).
    pub(crate) fn refuse_foreign_person(&self, s: &VncSession, who: &ConversationId, tool: &str) -> Result<(), Fail> {
        if s.person.is_some() && !self.visible_to(s, who) {
            return Err(self.person_session_open(s, who, tool));
        }
        Ok(())
    }

    /// The window's input check (see the RDP manager's counterpart): an agent's session only while the person has
    /// paused it; a person session while the person holds it and no hand-over is being checked, or while the person
    /// has paused the agent it was handed to. For a person session the returned guard is held through the send.
    pub(crate) async fn user_may_act<'a>(&self, s: &'a VncSession, what: &str) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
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
            None => Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("VNC session '{}' has ended.", s.name())).with("session", json!(s.name()))),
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
    pub(crate) fn back_with_person(&self, s: &VncSession) {
        s.vnc.end_turn();
        if s.paused.swap(false, Ordering::SeqCst) {
            s.vnc.resume_input();
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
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

    async fn hand_over_checked(&self, s: &Arc<VncSession>, p: &PersonState, who: &ConversationId) -> Result<HandedOver, HandOverError> {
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
        //    client holds are released, as the pause does.
        if s.paused() {
            return Err(HandOverError::NotReady("the session is paused".into()));
        }
        match s.vnc.release_all().await {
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
        // An approval measured before the hand-over no longer matches the desktop.
        s.ctx.note_send();
        // 4. The record (the actor is now `who`).
        record(&self.audit, &s.ctx, "session_handed_over", json!({"to": who.as_str(), "how": "request", "share_lines": 0, "baseline": baseline}));
        let route = if s.tunnel.is_none() && !s.target.is_loopback() { " The connection is direct and NOT encrypted: do not type secrets." } else { "" };
        Ok(HandedOver {
            baseline,
            notes: vec![format!(
                "The person handed you VNC session '{}' ({}). The desktop is as the person left it: take a screenshot first.{route} Give it back with tmux_vnc_release when you are done; an agent never disconnects it.",
                s.name(),
                s.target.label()
            )],
        })
    }
}

impl PersonSessions for VncManager {
    fn protocol(&self) -> &'static str {
        "vnc"
    }

    fn person_session(&self, name: &str) -> Option<PersonSession> {
        let s = self.by_name(name)?;
        let info = self.person_info(&s)?;
        let target = match &s.tunnel {
            Some(t) => format!("{} through {}", s.target.label(), t.ssh_target()),
            None => s.target.label(),
        };
        Some(PersonSession { name: s.name(), target, host_id: info.host_id, delegate: info.delegate, requests: info.requests })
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
    fn one_desktop_by_two_routes() {
        let t = |host: &str, port| Target::new(host, port).unwrap();
        let same = |a: (&str, Option<&str>), b: (&str, Option<&str>)| same_desktop((&t(a.0, 5900), a.1), (&t(b.0, 5900), b.1));
        assert!(same(("srv.example.test", None), ("srv.example.test", Some("jump:22"))));
        assert!(same(("srv.example.test", Some("jump:22")), ("SRV.example.test.", None)));
        assert!(same(("localhost", Some("jump:22")), ("localhost", Some("jump:22"))));
        assert!(!same(("localhost", None), ("localhost", Some("jump:22"))) && !same(("127.0.0.1", Some("a:22")), ("127.0.0.1", Some("b:22"))));
        assert!(!same(("192.0.2.5", Some("a:22")), ("192.0.2.5", Some("b:22"))));
        assert!(!same_desktop((&t("srv", 5900), None), (&t("srv", 5901), None)));
    }

    #[test]
    fn person_sessions_are_named_user_and_the_host_and_port() {
        assert_eq!(name_for("lab01.example.test", 5901, None), "user-lab01-vnc-5901");
        assert_eq!(name_for("10.0.5.7", 5900, None), "user-10-0-5-7-vnc-5900");
        assert_eq!(name_for("10.0.5.7", 5900, Some("mac01.example.test")), "user-mac01-vnc-5900");
        assert_eq!(via_host(Some(&Via { target: "tester@Jump.example.test".into(), port: None })).as_deref(), Some("jump.example.test:22"));
        assert_eq!(via_host(None), None);
    }
}
