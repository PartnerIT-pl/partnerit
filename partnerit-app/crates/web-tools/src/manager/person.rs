//! The person's own web sessions (design job-w646.1, sections 4, 6 and 7; job-w646.6): a web panel the person opens
//! from the window, held in the person's custody (`partnerit_lease::Leases::hold_for_person`), not by a conversation.
//!
//! - [`WebManager::open_person`] starts a browser as `tmux_web_open` does (a fresh profile, the core's placement
//!   setting `web_local`), named `user-web-<host>` (the owner's decision 11; agents' sessions keep `ai-web-<host>`),
//!   with a person hold and no lease. The panel's origin is allowed as an address the person typed (design 4.2): no
//!   question for it; a redirect to another new origin is asked as for every session. The person has control from the
//!   start: the session is in the pause of work package 8.3 (`paused`, `paused_by` the person), so the window's input,
//!   address bar and tab strip work as after "Take control", and what the person types (a password into the page's
//!   own login form) stays in the page and is recorded nowhere.
//! - The agents' tools refuse the session (`HeldByPerson` from the lease library, `person_session_open`, the record
//!   `web_person_refused`), also the reading ones. `tmux_web_sessions` lists it with the owner and the way to ask for
//!   it only, and `resolve` without a name skips it. An agent may open its own session to the same panel (the owner's
//!   decision 2: separate browsers do not interfere); the result names the person's session.
//! - [`PersonSessions`] for the hand-over tool: the readiness check is "the page has loaded and nothing is pending"
//!   (no question about the page open, no script dialog, `document.readyState` complete, no action running). Then the
//!   custody and the lease move (the baseline is the session's input count), the pause ends (the person's view becomes
//!   view-only, design 7.3) and the fields the person edited are reported to the agent without their values, as after
//!   a resume. The agent must take its own snapshot first. Take back, the delegate's release and the conversation's end
//!   return the session to the person, who has control again.
//! - The delegate's `tmux_web_close` is refused: the session belongs to the person, who ends it with Disconnect.
//!
//! Deliberate differences from the original: there is no web driver in `~/Projekty/GIT/harness`, and its sessions
//! are all held by conversations; this follows the SSH person sessions (`partnerit-ssh`'s `manager/person.rs`).

use super::*;
use partnerit_lease::CustodyError;
use partnerit_tool_common::attempt::{Attempt, FailOnDrop};
use partnerit_tool_common::person::{HandOverError, HandOverFuture, HandedOver, PersonSession, PersonSessions};

/// How long the readiness check waits for the page to finish loading, or for an action on the session to end.
const READY_WAIT: Duration = Duration::from_secs(3);

/// What [`WebManager::open_person`] needs.
#[derive(Debug, Clone, Default)]
pub struct PersonOpen {
    /// The panel's address (http or https), from an access entry or typed by the person.
    pub url: String,
    /// The window's signed-in user: the person who holds the session.
    pub by: String,
    /// The registry host the panel belongs to, when the person opened it from one.
    pub host_id: Option<String>,
    /// The id of the host's `web` access entry the URL came from.
    pub entry: Option<String>,
    /// The name part of `user-web-<label>`; default: the URL's host.
    pub label: Option<String>,
    /// Learns the session's name before anything is asked, and how the first load ended. The session exists while the
    /// page loads, so a cancel is carried out by the caller, who ends it ([`WebManager::disconnect_by_user`]).
    pub attempt: Attempt,
    /// The SSH host the panel is reached through (job-vygv): the tunnel is opened in the person's name first (its
    /// questions go to the window; the person's cancel of `attempt` ends it), and ends with the session.
    pub via: Option<crate::tunnel::WebVia>,
    /// A service or a pod inside a cluster (job-kps7): the core's `kubectl port-forward` is opened in the person's name
    /// first and ends with the session. Not together with `via`.
    pub kubernetes: Option<crate::tunnel::WebKube>,
    /// A private AWS host (job-m9st): the core's Session Manager port forward is opened in the person's name first and
    /// ends with the session. Not together with `via` or `kubernetes`.
    pub aws_ssm: Option<crate::tunnel::WebSsm>,
    /// A private Compute Engine instance (job-3ie8): the core's IAP TCP forward is opened in the person's name first and
    /// ends with the session. Not together with another way.
    pub gcp_iap: Option<crate::tunnel::WebIap>,
    /// A private Azure VM (job-jh8v): the core's Azure Bastion tunnel is opened in the person's name first and ends with
    /// the session. Not together with another way.
    pub azure_bastion: Option<crate::tunnel::WebBastion>,
}

/// A person session that was started (the page loads on; the person answers its questions in the window).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonOpened {
    pub session: String,
    /// The page as origin and path (never a query or a fragment).
    pub url: String,
    /// Where the browser runs: `core` or `local`.
    pub placement: &'static str,
}

/// The custody of a person session, as the sessions panel shows it (design 6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonInfo {
    /// The person who holds the session.
    pub by: String,
    pub host_id: Option<String>,
    pub entry: Option<String>,
    /// The conversation the person handed the session to.
    pub delegate: Option<ConversationId>,
    /// Conversations that asked for the session and have no answer yet, oldest first.
    pub requests: Vec<ConversationId>,
    /// The first page finished loading.
    pub loaded: bool,
}

/// The person's part of a [`Session`].
pub(crate) struct PersonState {
    by: String,
    host_id: Option<String>,
    entry: Option<String>,
    loaded: AtomicBool,
    /// Set by a hand-over: the delegate's next call says whose page it is.
    handed_notice: AtomicBool,
}

impl PersonState {
    pub(crate) fn new(o: &PersonOpen) -> PersonState {
        PersonState { by: o.by.clone(), host_id: o.host_id.clone(), entry: o.entry.clone(), loaded: AtomicBool::new(false), handed_notice: AtomicBool::new(false) }
    }
}

/// Counts a question about the page while it is open (a hand-over waits for none).
pub(crate) struct QuestionOpen(Arc<Session>);

impl QuestionOpen {
    pub(crate) fn new(s: &Arc<Session>) -> QuestionOpen {
        s.questions_open.fetch_add(1, Ordering::SeqCst);
        QuestionOpen(s.clone())
    }
}

impl Drop for QuestionOpen {
    fn drop(&mut self) {
        self.0.questions_open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `user-web-<label>`: the label's first DNS part, else the URL's host as the agents' names have it (`ai-web-<host>`
/// with `user-` in front, the owner's decision 11).
pub(crate) fn person_name_base(url: &str, label: Option<&str>) -> String {
    let from_label = label.map(|l| {
        let first = l.trim().split('.').next().unwrap_or(l);
        first.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).take(40).collect::<String>()
    });
    match from_label.filter(|l| !l.trim_matches('-').is_empty()) {
        Some(l) => format!("user-web-{l}"),
        None => format!("user-{}", default_name(url).trim_start_matches("ai-")),
    }
}

impl WebManager {
    /// Opens the person's own web session (see the module). The result names the session at once; the page loads on
    /// in the background (the window shows it with `web_view_open`). Refused for an address that is not http or https,
    /// one with a secret in it, and when the browser cannot start.
    pub async fn open_person(&self, o: PersonOpen) -> Result<PersonOpened, Fail> {
        let origin = Self::check_url(&o.url)?;
        if let Some(found) = guard::text_secret(&o.url) {
            return Err(Fail::new(code::BLOCKED, "blocked_secret", format!("BLOCKED (secret in the address, rule {}): nothing was opened.", found.rule)));
        }
        let placement = crate::local::placement(None, self.web_local()).unwrap_or(Placement::Core);
        let base = person_name_base(&o.url, o.label.as_deref());
        let free_name = || {
            let mut name = base.clone();
            let mut i = 2;
            while self.by_name(&name).is_some_and(|s| !s.ended()) {
                name = format!("{base}-{i}");
                i += 1;
            }
            name
        };
        // Through a tunnel (job-vygv): the tunnel first, named after the session, outside the open lock (its SSH questions
        // must not hold up other opens, job-0nd). The name is chosen under the lock and checked again after.
        let through = match (&o.via, &o.kubernetes, &o.aws_ssm, &o.gcp_iap, &o.azure_bastion) {
            (Some(v), None, None, None, None) => Some(crate::tunnel::WebThrough::Ssh(v.clone())),
            (None, Some(k), None, None, None) => Some(crate::tunnel::WebThrough::Kubernetes(k.clone())),
            (None, None, Some(s), None, None) => Some(crate::tunnel::WebThrough::AwsSsm(s.clone())),
            (None, None, None, Some(i), None) => Some(crate::tunnel::WebThrough::GcpIap(i.clone())),
            (None, None, None, None, Some(b)) => Some(crate::tunnel::WebThrough::AzureBastion(b.clone())),
            (None, None, None, None, None) => None,
            _ => return Err(Fail::usage("A panel is reached through one way only: an SSH host, a Kubernetes cluster, AWS Session Manager, Google Cloud IAP or Azure Bastion. Nothing was opened.")),
        };
        let mut opening = None;
        let tunnel = match &through {
            Some(v) => {
                let name = {
                    let _one = self.open_lock.lock().await;
                    free_name()
                };
                o.attempt.named(&name);
                opening = Some(self.opening(&name, v));
                Some((name.clone(), self.open_tunnel(&Opener::Person(&o), &o.url, &name, v, opening.as_ref()).await.map_err(tunnelled::without_code)?))
            }
            None => None,
        };
        let _one = self.open_lock.lock().await;
        let name = match &tunnel {
            Some((name, t)) => {
                if self.by_name(name).is_some_and(|s| !s.ended()) {
                    t.close("the session name was taken meanwhile").await;
                    return Err(Fail::new(code::BUSY, "name_taken", format!("Another session named '{name}' was opened meanwhile. Nothing was opened; open the panel again.")));
                }
                name.clone()
            }
            None => {
                let name = free_name();
                o.attempt.named(&name);
                name
            }
        };
        let purpose = "the person's own session";
        let tunnel = tunnel.map(|(_, t)| t);
        let s = match self.start_session(&name, &o.url, &origin, purpose, placement, Opener::Person(&o), tunnel.clone()).await {
            Ok(s) => s,
            Err(f) => {
                if let Some(t) = &tunnel {
                    t.close("the browser of the web session could not be started").await;
                }
                return Err(f);
            }
        };
        self.unless_stopped(opening, &s, &Opener::Person(&o)).await?;
        drop(_one);
        let (me, s2, url, attempt) = (self.me.clone(), s.clone(), o.url.clone(), FailOnDrop(o.attempt.clone()));
        let wait = self.settings.question_timeout + self.settings.load_wait;
        s.spawn(async move {
            // Ending the session aborts this task; the attempt has failed then.
            let attempt = attempt;
            let Some(m) = me.upgrade() else { return };
            // Under the session's action lock: a hand-over waits for the first load.
            let Ok(_g) = m.action(&s2).await else { return };
            let tab = s2.current_tab();
            s2.ctx.note_send();
            let mut opened = false;
            if let Ok(n) = s2.web.navigate(&tab, &url, wait).await {
                s2.ctx.set_host(&s2.origin_of_tab(&n.tab));
                // The server answered with a page, and its certificate is good or the person accepted it.
                opened = n.loaded && n.error.is_none();
            }
            // The fields' state is hashed in the page, so the person's edits can be told at a hand-over. Only when the person
            // has done nothing on the page yet that can change a field (moving the pointer does not); otherwise everything
            // with content counts as theirs.
            let turn = s2.turn.lock().await;
            s2.web.read_opened(&tab).await;
            drop(turn);
            if let Some(p) = &s2.person {
                p.loaded.store(true, Ordering::SeqCst);
            }
            attempt.0.settle(opened);
            m.bump();
        });
        Ok(PersonOpened { session: name, url: origin_and_path(&o.url), placement: placement.as_str() })
    }

    /// The custody of `s` for the session lists; `None` for an agent's session.
    pub(crate) fn person_info(&self, s: &Session) -> Option<PersonInfo> {
        let p = s.person.as_ref()?;
        let hold = self.book.leases().person_hold(&s.id());
        Some(PersonInfo {
            by: hold.as_ref().map(|h| h.by.clone()).unwrap_or_else(|| p.by.clone()),
            host_id: p.host_id.clone(),
            entry: p.entry.clone(),
            delegate: hold.as_ref().and_then(|h| h.delegate.clone()),
            requests: hold.map(|h| h.requests).unwrap_or_default(),
            loaded: p.loaded.load(Ordering::SeqCst),
        })
    }

    /// A person session `who` may not act in (not handed to it).
    pub(crate) fn person_not_for(&self, s: &Session, who: &ConversationId) -> bool {
        s.person.is_some() && !self.book.leases().describe(&s.id(), who).is_this_conversation()
    }

    /// The row of `tmux_web_sessions` for a person session `who` may not act in (design 7.1): the owner, the target
    /// and the way to ask, nothing of the page (no title, no path, no tabs).
    pub(crate) fn person_row(&self, i: &SessionInfo, who: &ConversationId) -> Option<Value> {
        let p = i.person.as_ref()?;
        if p.delegate.as_ref() == Some(who) {
            return None;
        }
        let host = i.origin.split_once("://").map(|(_, h)| h).unwrap_or(&i.origin);
        Some(json!({"session": i.name, "owner": "person", "target": i.origin, "host": host, "state": "HELD_BY_PERSON", "request": "session_request"}))
    }

    /// The note of an agent's own session opened to an origin where the person has a session (the owner's decision 2).
    pub(crate) fn person_session_note(&self, origin: &str, who: &ConversationId) -> Option<String> {
        let theirs = self.all().into_iter().find(|s| self.person_not_for(s, who) && !s.ended() && s.origin_of_tab(&s.current_tab()) == origin)?;
        if !self.workspace_gate.usable(who, PROTOCOL, &theirs.name()) {
            return None;
        }
        Some(format!(
            "NOTE: the person has their own web session '{}' open to {origin}. Your session is a separate browser and does not disturb it. Do not act in the person's session; if you need it, ask once with session_request (protocol \"web\").",
            theirs.name()
        ))
    }

    /// The note a delegate's next call carries after a hand-over (design 7.3), once.
    pub(crate) fn handed_note(&self, s: &Session) -> Option<String> {
        let p = s.person.as_ref()?;
        p.handed_notice.swap(false, Ordering::SeqCst).then(|| {
            format!(
                "NOTE: the person handed you web session '{}': the page as it is now, logged in. Take a snapshot first (references from before are not yours). Give it back with tmux_web_release when you are done; an agent never closes it.",
                s.name()
            )
        })
    }

    /// The delegate's `tmux_web_close`: the session is the person's; nothing was closed.
    pub(crate) fn person_close_refused(&self, s: &Session, who: &ConversationId) -> Fail {
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_person_refused", json!({"tool": "tmux_web_close", "taken_back": false, "delegated": true}));
        let n = s.name();
        Fail::new(
            code::NOT_OWNER,
            "person_session",
            format!("session={n} state=HANDED_OVER\nWeb session '{n}' belongs to the person, who handed it to you. NOTHING was closed. Release it with tmux_web_release instead; the person ends it."),
        )
        .with("session", json!(n))
    }

    /// The audit context of a record the session itself causes (a dialog, a download, its end): the person's own (no
    /// conversation) while the person holds the session and has not handed it over, else the session's actor.
    pub(crate) fn context_now(&self, s: &Session) -> partnerit_audit::Context {
        if s.person.is_some() && self.book.leases().person_hold(&s.id()).is_none_or(|h| h.delegate.is_none()) {
            s.ctx.user_context()
        } else {
            s.ctx.audit_context()
        }
    }

    /// The session came back to the person (take back, release, the conversation's end): the delegate's references
    /// and notice end, the count of inputs moves (an approval measured for the delegate is withdrawn), and the person
    /// has control again.
    pub(crate) fn back_with_person(&self, s: &Arc<Session>) {
        let Some(p) = &s.person else { return };
        *s.baseline.lock().unwrap_or_else(|x| x.into_inner()) = None;
        p.handed_notice.store(false, Ordering::SeqCst);
        s.ctx.note_send();
        if !s.paused.swap(true, Ordering::SeqCst) {
            let by = self.book.leases().person_hold(&s.id()).map(|h| h.by).unwrap_or_else(|| p.by.clone());
            *s.paused_by.lock().unwrap_or_else(|x| x.into_inner()) = Some((by, now_ms()));
            let s2 = s.clone();
            s.spawn(async move {
                s2.user_takes().await;
            });
        }
        self.bump();
    }

    /// The hand-over (design 7.4), see [`PersonSessions::hand_over`].
    async fn hand_over_person(&self, name: &str, who: &ConversationId) -> Result<HandedOver, HandOverError> {
        let s = self.by_name(name).filter(|s| !s.ended()).ok_or(HandOverError::Ended)?;
        if s.person.is_none() {
            return Err(HandOverError::Custody(CustodyError::NoHold));
        }
        let hold = self.book.leases().person_hold(&s.id()).ok_or(HandOverError::Ended)?;
        if let Some(d) = &hold.delegate {
            return Err(HandOverError::Custody(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who }));
        }
        if !hold.requests.contains(who) {
            return Err(HandOverError::Custody(CustodyError::NotRequested));
        }
        let r = self.hand_over_checked(&s, who).await;
        if r.is_err() {
            // The session stays with the person and the request is closed (the trait's contract).
            self.book.leases().withdraw_request(&s.id(), who);
        }
        r
    }

    async fn hand_over_checked(&self, s: &Arc<Session>, who: &ConversationId) -> Result<HandedOver, HandOverError> {
        if s.placement == Placement::Local && !s.window_attached() {
            return Err(HandOverError::NotReady("the session's browser runs on the window's computer, and no window is connected".into()));
        }
        // 1. No action on the page meanwhile: the person's navigations from the window take the same lock.
        let Ok(_g) = tokio::time::timeout(READY_WAIT, s.action.lock()).await else {
            return Err(HandOverError::NotReady("the page is still loading or another action on it is running".into()));
        };
        // 2. The page: loaded, nothing pending. Never the page's own text in the reason.
        if s.questions_open.load(Ordering::SeqCst) > 0 {
            return Err(HandOverError::NotReady("a question about the page is open in the window (a new site, a certificate or a login): answer it, then grant again".into()));
        }
        let tab = s.current_tab();
        if s.web.dialog(&tab).is_some() {
            return Err(HandOverError::NotReady("a dialog of the page waits for an answer".into()));
        }
        match s.web.wait_for_load(&tab, READY_WAIT).await {
            Ok(true) => {}
            Ok(false) => return Err(HandOverError::NotReady("the page is still loading".into())),
            Err(_) if s.ended() => return Err(HandOverError::Ended),
            Err(_) => return Err(HandOverError::NotReady("the page could not be checked".into())),
        }
        // 3. The custody and the lease move, with the session's input count as the baseline; the actor is `who`.
        let baseline = s.ctx.sends();
        // What `partnerit_tool_common::lease::LeaseBook::hand_over` does; the desktop tools' wrapper does not offer it,
        // and that crate is shared with the RDP and VNC tools.
        self.book.leases().hand_over(&s.id(), who, baseline).map_err(HandOverError::Custody)?;
        s.ctx.set_actor(who);
        // The person's control ends: their edits are remembered without values and reported to the agent, as after a
        // resume (work package 8.3); the person's view of the page becomes view-only.
        let _turn = s.turn.lock().await;
        s.open_input(false);
        let edits = s.web.end_user_control().await;
        let edited = edits.len();
        {
            let mut u = s.user_edits.lock().unwrap_or_else(|p| p.into_inner());
            u.retain(|x| !edits.iter().any(|e| e.reference == x.reference));
            u.extend(edits);
        }
        *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
        s.paused.store(false, Ordering::SeqCst);
        // An approval measured before the hand-over no longer matches the session.
        s.ctx.note_send();
        if let Some(p) = &s.person {
            p.handed_notice.store(true, Ordering::SeqCst);
        }
        // 4. The record (the actor is now `who`).
        record(&self.audit, &s.ctx, "session_handed_over", json!({"to": who.as_str(), "how": "request", "share_lines": 0, "baseline_sends": baseline, "edited_fields": edited}));
        self.bump();
        let notes = vec![format!(
            "The person handed you web session '{}': the page as it is now, logged in{}. Take a snapshot first (tmux_web_snapshot). Give it back with tmux_web_release when you are done; an agent never closes it.",
            s.name(),
            if edited > 0 { format!(", with {edited} field(s) the person edited (their values are not shown to you)") } else { String::new() }
        )];
        Ok(HandedOver { baseline, notes })
    }
}

impl PersonSessions for WebManager {
    fn protocol(&self) -> &'static str {
        "web"
    }

    fn person_session(&self, name: &str) -> Option<PersonSession> {
        let s = self.by_name(name).filter(|s| !s.ended())?;
        let info = self.person_info(&s)?;
        Some(PersonSession { name: s.name(), target: s.origin_of_tab(&s.current_tab()), host_id: info.host_id, delegate: info.delegate, requests: info.requests })
    }

    fn request(&self, name: &str, who: &ConversationId) -> Result<(), CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        let r = self.book.leases().request(&s.id(), who);
        self.bump();
        r
    }

    fn withdraw_request(&self, name: &str, who: &ConversationId) {
        if let Some(s) = self.by_name(name) {
            self.book.leases().withdraw_request(&s.id(), who);
            self.bump();
        }
    }

    fn hand_over<'a>(&'a self, name: &'a str, who: &'a ConversationId, _share_lines: u32) -> HandOverFuture<'a> {
        // Earlier lines are a terminal's notion: a page is handed over as it is (`share_lines` is SSH's only).
        Box::pin(self.hand_over_person(name, who))
    }

    fn take_back(&self, name: &str, by: &str) -> Result<ConversationId, CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        let former = self.book.leases().take_back(&s.id(), by)?;
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "session_taken_back", json!({"from": former.as_str(), "by": by}));
        self.back_with_person(&s);
        Ok(former)
    }

    fn release_to_person(&self, who: &ConversationId) -> Vec<String> {
        let ids = self.book.leases().return_all(who);
        let mut names = Vec::new();
        for id in ids {
            let Some(s) = self.all().into_iter().find(|s| s.id() == id) else { continue };
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "conversation_ended", "from": who.as_str()}));
            self.back_with_person(&s);
            names.push(s.name());
        }
        self.bump();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_tool_common::attempt::AttemptState;
    use partnerit_audit::{SystemClock, WriterConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PAGE: &str = "<!doctype html><html><head><title>Fake panel</title></head><body><p>fake panel</p><input id=\"u\" aria-label=\"User\"></body></html>";

    struct Allow;

    impl WebResponder for Allow {
        fn origin(&self, _q: OriginQuestion) -> Answer<OriginAnswer> {
            Box::pin(async { OriginAnswer::Allow })
        }
        fn certificate(&self, _q: CertificateQuestion) -> Answer<CertificateAnswer> {
            Box::pin(async { CertificateAnswer::Refuse })
        }
        fn secret(&self, _q: SecretQuestion) -> Answer<SecretAnswer> {
            Box::pin(async { SecretAnswer::Cancel })
        }
        fn auth(&self, _q: AuthQuestion) -> Answer<AuthAnswer> {
            Box::pin(async { AuthAnswer::Cancel })
        }
        fn ask_user(&self, _q: UserRequest) -> Answer<UserAnswer> {
            Box::pin(async { UserAnswer::Declined })
        }
    }

    async fn page_server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let body = if req.starts_with(b"GET / ") { PAGE } else { "" };
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(body.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    /// The audit records as `(kind, data, conversation)`.
    fn records(dir: &std::path::Path) -> Vec<(String, Value, Option<String>)> {
        std::fs::read_to_string(dir.join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .map(|r| (r["kind"].as_str().unwrap_or("").to_string(), r["data"].clone(), r["conversation"].as_str().map(str::to_string)))
            .collect()
    }

    fn info(m: &WebManager, name: &str) -> SessionInfo {
        m.list().into_iter().find(|i| i.name == name).expect("the session is listed")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_person_web_session_is_refused_to_agents_handed_over_on_request_and_comes_back() {
        if let Err(e) = partnerit_web::find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return;
        }
        let url = page_server().await;
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let mut settings = WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates"));
        settings.user_id = Some("user-test".into());
        let m = WebManager::new(audit, Arc::new(Allow), settings);
        let (a, b) = (ConversationId::external("conversation-person-web-a").unwrap(), ConversationId::external("conversation-person-web-b").unwrap());

        // 0. Cancelled while the page loads: ending the session ends the browser and the attempt; no session is left.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let attempt = Attempt::new(|_| {});
        let never = format!("http://127.0.0.1:{}/", silent.local_addr().unwrap().port());
        let o = m.open_person(PersonOpen { url: never, by: "user-test".into(), attempt: attempt.clone(), ..Default::default() }).await.unwrap();
        assert_eq!((attempt.session().as_deref(), attempt.state()), (Some(o.session.as_str()), AttemptState::Running));
        assert!(attempt.cancel() && m.disconnect_by_user(&o.session, "user-test").await);
        assert!(m.list().iter().all(|i| i.state == "ENDED"));
        // The same without a cancel (the person ended the session from the list): the attempt has failed, nobody waits.
        let attempt = Attempt::new(|_| {});
        let never = format!("http://127.0.0.1:{}/", silent.local_addr().unwrap().port());
        let o = m.open_person(PersonOpen { url: never, by: "user-test".into(), attempt: attempt.clone(), ..Default::default() }).await.unwrap();
        assert!(m.disconnect_by_user(&o.session, "user-test").await);
        assert_eq!(tokio::time::timeout(Duration::from_secs(10), attempt.ended()).await.unwrap(), AttemptState::Failed);

        // 1. The person opens the panel: the person's records, no conversation; the person has control.
        let attempt = Attempt::new(|_| {});
        let o = m
            .open_person(PersonOpen { url: url.clone(), by: "user-test".into(), host_id: Some("fakehost".into()), attempt: attempt.clone(), ..Default::default() })
            .await
            .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
        let name = o.session.clone();
        assert!(name.starts_with("user-web-127-0-0-1-"), "{name}");
        assert_eq!(o.placement, "core");
        let until = Instant::now() + Duration::from_secs(30);
        while !info(&m, &name).person.unwrap().loaded {
            assert!(Instant::now() < until, "the panel did not load");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(attempt.ended().await, AttemptState::Succeeded);
        let rec = records(dir.path());
        let opened = rec.iter().rfind(|r| r.0 == "web_opened").unwrap();
        assert_eq!((opened.1["opened_by"].as_str(), opened.1["host_id"].as_str(), opened.2.as_deref()), (Some("user"), Some("fakehost"), None));
        assert!(rec.iter().any(|r| r.0 == "web_origin_allowed" && r.1["by"] == "user" && r.2.is_none()));
        let i = info(&m, &name);
        assert_eq!((i.state, i.paused_by.as_deref()), ("PAUSED", Some("user-test")), "the person has control");
        assert_eq!(m.resume_by_user(&name).await, None, "only a hand-over ends the person's control");
        m.user_input(&name, &[]).expect("the person's input passes");

        // 2. Agents are refused, also reading; without a name the person's session is not chosen.
        let f = m.status(&a, Some(&name)).await.unwrap_err();
        assert_eq!((f.kind, f.code), ("person_session_open", code::NOT_OWNER));
        assert!(!f.message.contains("Fake panel") && !f.message.contains("fake panel"), "{}", f.message);
        assert_eq!(m.snapshot(&a, Some(&name)).await.unwrap_err().kind, "person_session_open");
        assert_eq!(m.status(&a, None).await.unwrap_err().kind, "no_session");
        assert!(records(dir.path()).iter().any(|r| r.0 == "web_person_refused" && r.2.as_deref() == Some(a.as_str())));
        let listed = m.sessions(&a);
        assert_eq!(
            listed["sessions"][0],
            json!({"session": name, "owner": "person", "target": i.origin, "host": i.origin.trim_start_matches("http://"), "state": "HELD_BY_PERSON", "request": "session_request"})
        );

        // 3. An agent's own session to the same panel is allowed, with a note naming the person's session.
        let v = m.open(&a, &url, "read the panel", Some("ai-web-own")).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
        assert!(v.to_string().contains(&name), "{v}");
        m.close(&a, Some("ai-web-own")).await.unwrap();

        // 4. A hand-over only answers a request.
        assert!(matches!(m.hand_over(&name, &a, 0).await, Err(HandOverError::Custody(CustodyError::NotRequested))));
        PersonSessions::request(&*m, &name, &a).unwrap();
        assert_eq!(info(&m, &name).person.unwrap().requests, vec![a.clone()]);
        let h = m.hand_over(&name, &a, 0).await.unwrap_or_else(|e| panic!("hand_over: {e:?}"));
        assert!(h.notes[0].contains("handed you web session"), "{:?}", h.notes);
        let i = info(&m, &name);
        assert_eq!((i.state, i.person.as_ref().unwrap().delegate.as_ref()), ("READY", Some(&a)));
        assert!(records(dir.path()).iter().any(|r| r.0 == "session_handed_over" && r.2.as_deref() == Some(a.as_str()) && r.1["to"] == a.as_str()));
        let v = m.snapshot(&a, Some(&name)).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message));
        assert!(v.to_string().contains("handed you web session"), "the first call carries the note: {v}");
        assert!(v.to_string().contains("fake panel"), "{v}");
        assert_eq!(m.status(&b, Some(&name)).await.unwrap_err().kind, "person_session_open", "another conversation is refused");
        assert_eq!(m.close(&a, Some(&name)).await.unwrap_err().kind, "person_session", "the delegate never closes it");

        // 5. The person takes it back: the delegate's next call learns it, the person has control again.
        assert_eq!(PersonSessions::take_back(&*m, &name, "user-test").unwrap(), a);
        let f = m.status(&a, Some(&name)).await.unwrap_err();
        assert!(f.message.contains("took web session"), "{}", f.message);
        assert_eq!(info(&m, &name).state, "PAUSED");
        assert!(records(dir.path()).iter().any(|r| r.0 == "session_taken_back" && r.2.is_none() && r.1["from"] == a.as_str()));

        // 6. Handed over again, then released: back with the person.
        PersonSessions::request(&*m, &name, &a).unwrap();
        m.hand_over(&name, &a, 0).await.unwrap();
        let v = m.release(&a, Some(&name)).unwrap();
        assert!(v["lease"].as_str().unwrap().contains("back with the person"), "{v}");
        assert_eq!(info(&m, &name).state, "PAUSED");
        assert!(records(dir.path()).iter().any(|r| r.0 == "session_returned" && r.1["reason"] == "released"));

        // 7. The conversation's end returns it too.
        PersonSessions::request(&*m, &name, &a).unwrap();
        m.hand_over(&name, &a, 0).await.unwrap();
        assert_eq!(m.release_to_person(&a), vec![name.clone()]);
        assert!(info(&m, &name).person.unwrap().delegate.is_none());

        // 8. The person ends it: the end is the person's record.
        assert!(m.disconnect_by_user(&name, "user-test").await);
        let rec = records(dir.path());
        let ended = rec.iter().rev().find(|r| r.0 == "web_ended").unwrap();
        assert_eq!((ended.1["opened_by"].as_str(), ended.2.as_deref()), (Some("user"), None));
        assert_eq!((ended.1["code"].as_str(), ended.1["reason"].as_str()), (Some("client_disconnected"), Some("closed by the user")));
        assert!(PersonSessions::person_session(&*m, &name).is_none());
    }


    /// The pointer that moves over the view while the person's panel loads edits nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn moving_the_pointer_while_the_panel_loads_edits_nothing() {
        if let Err(e) = partnerit_web::find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = s.read(&mut [0u8; 4096]).await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let page = "<!doctype html><title>Slow</title><input aria-label=MTU value=1500><select aria-label=State><option>on</select>";
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
                });
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let m = WebManager::new(audit, Arc::new(Allow), WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates")));
        let a = ConversationId::external("conversation-person-web-a").unwrap();
        let name = m.open_person(PersonOpen { url, by: "user-test".into(), ..Default::default() }).await.unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message)).session;
        let mut x = 0.0;
        while !info(&m, &name).person.unwrap().loaded {
            x += 1.0;
            m.user_input(&name, &[partnerit_web::UserInput::Move { x, y: 20.0 }, partnerit_web::UserInput::Wheel { vertical: true, units: 1.0 }]).unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        PersonSessions::request(&*m, &name, &a).unwrap();
        let h = m.hand_over(&name, &a, 0).await.unwrap_or_else(|e| panic!("hand_over: {e:?}"));
        assert!(!h.notes[0].contains("edited"), "{:?}", h.notes);
        let v = m.snapshot(&a, Some(&name)).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message));
        assert!(v.to_string().contains("1500") && !v.to_string().contains("edited-by-user"), "{v}");
        m.end_all("ended_all", "test finished").await;
    }

    #[test]
    fn person_web_sessions_are_named_user_web_and_the_host() {
        assert_eq!(person_name_base("https://pve.example.test:8006/", None), "user-web-pve-8006");
        assert_eq!(person_name_base("https://router.example.test/", None), "user-web-router");
        assert_eq!(person_name_base("http://10.0.5.7/", None), "user-web-10-0-5-7");
        assert_eq!(person_name_base("https://10.0.5.7/", Some("bmc01.example.test")), "user-web-bmc01");
        assert_eq!(person_name_base("https://10.0.5.7/", Some("Out of band")), "user-web-Out-of-band");
        assert_eq!(person_name_base("https://10.0.5.7/", Some("...")), "user-web-10-0-5-7", "a label without a usable part falls back to the URL");
    }
}
