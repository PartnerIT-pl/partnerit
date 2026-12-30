//! The person's own consoles (design job-w646.1, as the other families): opened from the window, held in the person's
//! custody and not by a conversation. The person types into the tab, a password too, so nothing is asked in a window.

use super::*;
use partnerit_lease::CustodyError;
use partnerit_tool_common::person::{HandOverError, HandOverFuture, HandedOver, PersonSession, PersonSessions};

/// What [`ConsoleManager::open_person`] needs.
#[derive(Debug, Clone)]
pub struct PersonOpen {
    pub to: Destination,
    /// The account the person will log in with, when the window knows it: for the records. The person types it.
    pub account: Option<String>,
    /// The window's signed-in user.
    pub by: String,
    /// The registry host the console was opened from, when it was.
    pub host_id: Option<String>,
    /// The name part of `user-<label>-telnet`: the registry's machine name when the window knows it.
    pub label: Option<String>,
    /// Columns and rows of the tab.
    pub size: (u16, u16),
    pub attempt: Attempt,
}

/// A person's console that is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonOpened {
    pub session: String,
    pub id: u64,
    /// The terminal the tab attaches to.
    pub address: String,
    pub interface: &'static str,
    pub target: String,
    pub line: Option<String>,
    pub encrypted: bool,
}

/// The custody of a person's console, as the sessions panel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonInfo {
    pub by: String,
    pub host_id: Option<String>,
    pub delegate: Option<ConversationId>,
    pub requests: Vec<ConversationId>,
}

/// Why the window's input did not go to a console. The codes are the SSH sessions' (`partnerit_ssh`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    NoSession,
    /// An agent's console the person has not paused.
    NotPaused,
    HandingOver,
    HandedOver,
    Ended(String),
}

impl InputError {
    pub fn code(&self) -> &'static str {
        match self {
            InputError::NoSession => "no_session",
            InputError::NotPaused => "session_not_paused",
            InputError::HandingOver => "session_handing_over",
            InputError::HandedOver => "session_handed_over",
            InputError::Ended(_) => "session_ended",
        }
    }
}

#[derive(Default)]
struct Input {
    /// Something was typed since the last line end.
    typed: bool,
    handing_over: bool,
}

/// The person's part of a [`ConsoleSession`].
pub(crate) struct PersonState {
    by: String,
    pub(super) host_id: Option<String>,
    /// Held while the person's input is checked and sent, and by the hand-over's first step.
    input: Mutex<Input>,
}

impl ConsoleManager {
    /// Opens the person's own console. Returns when the connection or the port is open; the login is the person's, in the tab.
    pub async fn open_person(&self, o: PersonOpen) -> Result<PersonOpened, Fail> {
        let account = Self::checked_account(o.account.as_deref())?;
        let _one = tokio::select! {
            biased;
            _ = o.attempt.cancelled() => return Err(cancelled(&o.to)),
            one = self.connect_lock.lock() => one,
        };
        // A serial port has room for one. The person's Telnet beside an agent's is the device's decision.
        if let (Destination::Serial { .. }, Some(s)) = (&o.to, self.all().into_iter().find(|s| s.end().is_none() && s.to.same(&o.to))) {
            return Err(Fail::new(code::BUSY, "already_connected", format!("{} is open already as console '{}'.", o.to.label(), s.name())).with("session", json!(s.name())));
        }
        let base = format!("user-{}", o.to.base_name(o.label.as_deref()));
        let name = std::iter::once(base.clone()).chain((2..).map(|i| format!("{base}-{i}"))).find(|n| self.by_name(n).is_none()).expect("a free name");
        o.attempt.named(&name);
        let mut extra = json!({"opened_by": "user", "by": o.by});
        if let Some(h) = &o.host_id {
            extra["host_id"] = json!(h);
        }
        let state = PersonState { by: o.by.clone(), host_id: o.host_id.clone(), input: Mutex::default() };
        let s = self.open(&o.to, account, &name, None, Some((state, o.size)), &o.attempt, extra, Passage::of_person()).await?;
        if !o.attempt.settle(true) {
            self.disconnect_by_user(&s.name(), &o.by).await;
            return Err(cancelled(&o.to));
        }
        Ok(PersonOpened {
            session: s.name(),
            id: s.id(),
            address: s.address.clone(),
            interface: s.interface().as_str(),
            target: s.to.label(),
            line: match &s.to {
                Destination::Serial { line, .. } => Some(line.to_string()),
                Destination::Telnet { .. } => None,
            },
            encrypted: !s.interface().over_network(),
        })
    }

    pub(crate) fn person_info(&self, s: &ConsoleSession) -> Option<PersonInfo> {
        let p = s.person.as_ref()?;
        let hold = self.book.leases().person_hold(&s.id());
        Some(PersonInfo {
            by: hold.as_ref().map(|h| h.by.clone()).unwrap_or_else(|| p.by.clone()),
            host_id: p.host_id.clone(),
            delegate: hold.as_ref().and_then(|h| h.delegate.clone()),
            requests: hold.map(|h| h.requests).unwrap_or_default(),
        })
    }

    /// Takes a session of the person into their custody, before anybody can find it.
    pub(super) fn hold_for_person(&self, id: u64, p: &PersonState) {
        let _ = self.book.leases().hold_for_person(&id, &p.by);
    }

    pub(crate) fn visible_to(&self, s: &ConsoleSession, who: &ConversationId) -> bool {
        s.person.is_none() || self.book.leases().describe(&s.id(), who).is_this_conversation()
    }

    /// The person's console to the same device that is not handed to `who`.
    pub(crate) fn person_session_to(&self, to: &Destination, who: &ConversationId) -> Option<Arc<ConsoleSession>> {
        self.all().into_iter().find(|s| s.person.is_some() && s.end().is_none() && !self.visible_to(s, who) && s.to.same(to))
    }

    pub(crate) fn person_session_open(&self, s: &ConsoleSession, who: &ConversationId, tool: &str) -> Fail {
        let delegated = self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_some());
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "console_person_refused", json!({"tool": tool, "taken_back": false, "delegated": delegated}));
        let n = s.name();
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!("session={n} state=HELD_BY_PERSON\nThe person has console '{n}' open to this device. NOTHING was done. Do not look for another way into it. If you need it, ask the person once with session_request (protocol \"console\", session \"{n}\", and your purpose) and accept a refusal."),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    pub(super) fn person_refused(&self, s: &ConsoleSession, who: &ConversationId, delegated_to: Option<String>, taken_back: bool) -> Fail {
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "console_person_refused", json!({"taken_back": taken_back, "delegated": delegated_to.is_some()}));
        let n = s.name();
        let first = match (&delegated_to, taken_back) {
            (_, true) => format!("The person took console '{n}' back from this conversation. NOTHING was sent and nothing was read."),
            (Some(d), false) => format!("Console '{n}' is the person's own session; the person handed it to another agent conversation ({d}). NOTHING was sent and nothing was read."),
            (None, false) => format!("Console '{n}' is the person's own session, opened in the application's window. NOTHING was sent and nothing was read."),
        };
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!("session={n} state=HELD_BY_PERSON\n{first}\nDo not look for another way into the device. If you need this session, ask the person once with session_request (protocol \"console\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop."),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    // ---- the window's input

    /// Whether the window's typed input may reach console `id` now: an agent's only while the person has paused it; the
    /// person's own while they hold it and no hand-over is being checked, or while they have paused the agent they gave it to.
    pub fn window_input_allowed(&self, id: u64) -> Result<(), InputError> {
        let s = self.by_id(id).ok_or(InputError::NoSession)?;
        match &s.person {
            None if s.paused() => Ok(()),
            None => Err(InputError::NotPaused),
            Some(p) => self.person_may_type(&s, &lock(&p.input)),
        }
    }

    fn person_may_type(&self, s: &ConsoleSession, i: &Input) -> Result<(), InputError> {
        if s.paused() {
            return Ok(());
        }
        if i.handing_over {
            return Err(InputError::HandingOver);
        }
        match self.book.leases().person_hold(&s.id()) {
            None => Err(InputError::Ended("the session has ended".into())),
            Some(h) if h.delegate.is_some() => Err(InputError::HandedOver),
            Some(_) => Ok(()),
        }
    }

    /// The window's typed input for console `id`, in frames of at most `frame` bytes. The check, the send and the mark are one
    /// step under the lock the hand-over's first step takes.
    pub fn window_input(&self, id: u64, data: &[u8], frame: usize) -> Result<(), InputError> {
        let s = self.by_id(id).ok_or(InputError::NoSession)?;
        let send = || -> Result<(), InputError> {
            // Whatever an agent left on the line, it is not known any more what Enter would run.
            s.term.line_changed_by_person();
            s.judge.end_approval();
            s.ctx.note_person_input();
            for piece in data.chunks(frame.max(1)) {
                s.term.attached().send_input(piece).map_err(|e| InputError::Ended(e.to_string()))?;
            }
            Ok(())
        };
        match &s.person {
            None if s.paused() => send(),
            None => Err(InputError::NotPaused),
            Some(p) => {
                let mut g = lock(&p.input);
                self.person_may_type(&s, &g)?;
                send()?;
                if let Some(b) = data.last() {
                    g.typed = !matches!(b, b'\r' | b'\n' | 0x03 | 0x15);
                }
                Ok(())
            }
        }
    }

    /// The tab's size for console `id`: the person's own console follows it (Telnet tells the device), an agent's keeps its
    /// size; `Ok(false)` changes nothing.
    pub fn window_resize(&self, id: u64, cols: u16, rows: u16) -> Result<bool, InputError> {
        let s = self.by_id(id).ok_or(InputError::NoSession)?;
        let Some(p) = &s.person else { return Ok(false) };
        let g = lock(&p.input);
        if g.handing_over || self.book.leases().person_hold(&s.id()).is_none_or(|h| h.delegate.is_some()) {
            return Ok(false);
        }
        s.term.resize(cols, rows).map_err(|e| InputError::Ended(e.to_string()))?;
        Ok(true)
    }

    // ---- custody

    /// The console came back to the person: what is still being typed for the agent stops, a pause ends, and an approval
    /// measured for the agent is withdrawn.
    pub(crate) fn back_with_person(&self, s: &ConsoleSession) {
        s.term.end_turn();
        s.judge.end_approval();
        s.paused.store(false, Ordering::SeqCst);
        *lock(&s.paused_by) = None;
        *lock(&s.reader) = None;
        self.responder.withdraw(&s.name());
        s.ctx.note_send();
    }

    async fn hand_over_person(&self, name: &str, who: &ConversationId, share_lines: u32) -> Result<HandedOver, HandOverError> {
        let s = self.by_name(name).ok_or(HandOverError::Ended)?;
        let p = s.person.as_ref().ok_or(HandOverError::Custody(CustodyError::NoHold))?;
        let hold = self.book.leases().person_hold(&s.id()).ok_or(HandOverError::Ended)?;
        if let Some(d) = &hold.delegate {
            return Err(HandOverError::Custody(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who }));
        }
        if !hold.requests.contains(who) {
            return Err(HandOverError::Custody(CustodyError::NotRequested));
        }
        let r = self.hand_over_checked(&s, p, who, share_lines).await;
        if r.is_err() {
            // The session stays with the person and the request is closed (the trait's contract).
            self.book.leases().withdraw_request(&s.id(), who);
        }
        r
    }

    async fn hand_over_checked(&self, s: &Arc<ConsoleSession>, p: &PersonState, who: &ConversationId, share_lines: u32) -> Result<HandedOver, HandOverError> {
        if s.end().is_some() {
            return Err(HandOverError::Ended);
        }
        let _action = self.action(s).await.map_err(|_| HandOverError::NotReady("another call on the console is still running".into()))?;
        let typed = {
            let mut g = lock(&p.input);
            g.handing_over = true;
            g.typed
        };
        struct Reopen<'a>(&'a PersonState);
        impl Drop for Reopen<'_> {
            fn drop(&mut self) {
                lock(&self.0.input).handing_over = false;
            }
        }
        let _reopen = Reopen(p);
        if s.paused() {
            return Err(HandOverError::NotReady("the session is paused".into()));
        }
        if typed {
            return Err(HandOverError::NotReady("text on the command line (typed since the last Enter): clear it or finish the command, then grant again".into()));
        }
        // No probe: a device has no command that is harmless everywhere. A console may also be silent, so an unknown line is no
        // reason to refuse; a password question is one, because the person was about to answer it.
        let waits = s.waits();
        if waits == Waits::Password {
            return Err(HandOverError::NotReady("the device waits for a password: answer it or leave the question, then grant again".into()));
        }
        s.note_prompt(&waits);
        let now = s.term.baseline();
        let since = s.term.forget_before(Baseline { line: now.line.saturating_sub(u64::from(share_lines)), ..now });
        let from = since.line;
        self.book.leases().hand_over(&s.id(), who, s.ctx.sends()).map_err(HandOverError::Custody)?;
        s.ctx.set_actor(who);
        s.ctx.note_send();
        s.judge.end_approval();
        *lock(&s.reader) = Some(Reader::since(who, since));
        record(&self.audit, &s.ctx, "session_handed_over", json!({"to": who.as_str(), "how": "request", "share_lines": share_lines, "baseline_line": from}));
        let mut notes = vec![format!(
            "The person handed you console '{}' ({}). The device is as the person left it, maybe logged in with their rights or in a configuration mode: read the console first. Give it back with tmux_console_release when you are done; an agent never disconnects it.",
            s.name(),
            s.to.label()
        )];
        if s.interface().over_network() {
            notes.push("Telnet is NOT encrypted.".into());
        }
        if share_lines > 0 {
            notes.push(format!("The person let you see up to {share_lines} lines from before the hand-over: tmux_console_read shows them."));
        }
        Ok(HandedOver { baseline: from, notes })
    }
}

impl PersonSessions for ConsoleManager {
    fn protocol(&self) -> &'static str {
        PROTOCOL
    }

    fn person_session(&self, name: &str) -> Option<PersonSession> {
        let s = self.by_name(name)?;
        let info = self.person_info(&s)?;
        Some(PersonSession { name: s.name(), target: s.to.label(), host_id: info.host_id, delegate: info.delegate, requests: info.requests })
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

    fn hand_over<'a>(&'a self, name: &'a str, who: &'a ConversationId, share_lines: u32) -> HandOverFuture<'a> {
        Box::pin(self.hand_over_person(name, who, share_lines))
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
            let Some(s) = self.by_id(id) else { continue };
            self.back_with_person(&s);
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "conversation_ended", "from": who.as_str()}));
            names.push(s.name());
        }
        names
    }
}
