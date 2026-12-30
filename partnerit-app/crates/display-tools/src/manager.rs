//! The display tools' sessions: one display session per conversation (a desktop the core owns for programs with a
//! graphical interface, plan: "Programs with a graphical interface"), operated through the core's own VNC client on it.
//! The manager follows `partnerit-vnc-tools` (the VNC tools) with the pieces both share in `partnerit-desktop-tools`;
//! each difference is noted where it happens:
//!
//! - The session belongs to the conversation that calls: no tool takes a `session`, no tool names another
//!   conversation's display, and the person's own display session is never reachable (agents never get it). The lease
//!   is kept all the same, so the audit, the calls in flight of one conversation and the sessions panel see one
//!   holder; it can only ever be the conversation itself.
//! - The display session is started and ended by the core ([`crate::DisplayBackend`]): by `tmux_display_open`, by the
//!   first program of the conversation's agent launch, and by the end of the conversation (its launch, "end all",
//!   the core). The tools follow: a session that ends is reported once (`display_closed`) and the next call says why.
//! - No pause: the person types into a display session at any time through the window's view (a password of a
//!   program reaches it as input events and is recorded nowhere); the agent's calls are one at a time.
//! - `tmux_display_run` starts a program from a command line in a terminal of the core that the person sees; the command
//!   is checked like typed text (a destructive command or a risk is held for the approval, a secret is an incident) and
//!   its text is in the audit record unless it holds a secret.
//! - Exit codes are those of the RDP and VNC tools (`partnerit_desktop_tools::code`).

use crate::backend::{Desktop, DisplayBackend, Refusal};
use partnerit_approvals::Approvals;
use partnerit_audit::{Event, Writer};
use partnerit_desktop_tools::ctx::{event, record};
use partnerit_desktop_tools::gate::{Gate, GateCall, SecretCall};
use partnerit_desktop_tools::grid::{self, Region};
use partnerit_desktop_tools::guard::{self, Block, ANY_SHELL};
use partnerit_desktop_tools::lease::{LeaseBook, Ticket};
use partnerit_desktop_tools::line::{Intent, Judged};
use partnerit_desktop_tools::shield::{Shield, SinkSlot};
use partnerit_desktop_tools::{code, now_ms, DesktopCtx, Fail, Transport};
use partnerit_identity::ConversationId;
use partnerit_lease::LeaseError;
use partnerit_secrets::IncidentSink;
use partnerit_vnc::{MouseButton, SessionError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub use partnerit_desktop_tools::code as exit_code;

/// Longest wait for another action of the same conversation on its display.
pub const LOCK_WAIT: Duration = Duration::from_secs(180);

fn transport() -> Transport {
    Transport::Display
}

/// Settings of the display tools. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct DisplaySettings {
    /// Idle time after which another conversation could take a session (120 s); display sessions are never offered to
    /// another conversation, the lease only keeps the bookkeeping of the other families.
    pub lease_ttl: Duration,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
}

impl Default for DisplaySettings {
    fn default() -> DisplaySettings {
        DisplaySettings { lease_ttl: partnerit_lease::DEFAULT_TTL, user_id: None }
    }
}

/// The longest a second caller of the session's end waits for the first to finish.
const CLEANUP_WAIT: Duration = Duration::from_secs(10);

/// One conversation's display session as the tools keep it.
struct ToolSession {
    ctx: Arc<DesktopCtx>,
    desktop: Desktop,
    owner: ConversationId,
    action: tokio::sync::Mutex<()>,
    created_ms: u64,
    last_screenshot: Mutex<Option<Instant>>,
    /// How many programs `tmux_display_run` started.
    programs: AtomicUsize,
    /// The count of the person's inputs that the session's own count already covers.
    person_inputs: AtomicU64,
    /// Where the pointer was when a call was held, by the approval's id, with the session's input count of then.
    held_at: Mutex<HashMap<String, (u64, u16, u16)>>,
    /// The conversation's agent has ended: the display may go on for the person, the tools do not reach it.
    released: AtomicBool,
    /// The reason the tools give before they end the session themselves (`tmux_display_close`).
    end_note: Mutex<Option<String>>,
    /// Whether the end (the records, the lease) is being done or is done by `cleanup`: a second caller waits for it.
    cleanup: tokio::sync::watch::Sender<Cleanup>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cleanup {
    Idle,
    Running,
    Done,
}

impl ToolSession {
    fn name(&self) -> String {
        self.ctx.name()
    }

    fn ended(&self) -> bool {
        self.desktop.vnc.end_reason().is_some()
    }
}

/// A conversation's display session as listed for the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub name: String,
    pub id: u64,
    /// The fixed audit key (`display-<uid>`): what a held call's `session` carries.
    pub key: String,
    pub conversation: ConversationId,
    /// The display as programs name it (`:5`).
    pub display: String,
    pub desktop: (u16, u16),
    pub created_ms: u64,
}

/// The display tools of all conversations.
pub struct DisplayManager {
    me: Weak<DisplayManager>,
    audit: Arc<Writer>,
    backend: Arc<dyn DisplayBackend>,
    settings: DisplaySettings,
    book: LeaseBook,
    /// The tools' session of each conversation.
    sessions: Mutex<HashMap<ConversationId, Arc<ToolSession>>>,
    /// Why the last session of a conversation ended, for its next call.
    ended: Mutex<HashMap<ConversationId, String>>,
    next_id: AtomicU64,
    gate: Gate,
    incidents: Arc<SinkSlot>,
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl DisplayManager {
    pub fn new(audit: Arc<Writer>, backend: Arc<dyn DisplayBackend>, settings: DisplaySettings) -> Arc<DisplayManager> {
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        Arc::new_cyclic(|me| DisplayManager {
            me: me.clone(),
            audit,
            backend,
            book: LeaseBook::new(settings.lease_ttl),
            settings,
            sessions: Mutex::new(HashMap::new()),
            ended: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            gate: Gate::new(),
            incidents,
            watchers: Mutex::new(Vec::new()),
        })
    }

    /// Connects the approval gate. Without it a call that needs the user's approval is refused, fail closed.
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.gate.set(approvals)
    }

    /// Replaces where the incidents of the display routes go (default: the audit log).
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    /// The person's text for the clipboard of the display session `name` (the window's clipboard command): secret
    /// detection like every text that reaches a session. A secret refuses it (`Err` with the rule); an incident with the
    /// rule but without the text goes to the incident sink (as it does for the other desktop families) and the audit
    /// record `clipboard_blocked` is written. Otherwise `clipboard_set` is recorded; the caller sends the text. The
    /// records hold the length only.
    pub fn check_user_clipboard(&self, name: &str, text: &str) -> Result<(), String> {
        let ctx = DesktopCtx::new(transport(), 0, name, self.settings.user_id.clone(), "display");
        partnerit_desktop_tools::clipboard::check_to_session(&self.audit, &self.incidents, &ctx, text, ANY_SHELL)
    }

    pub fn settings(&self) -> &DisplaySettings {
        &self.settings
    }

    fn all(&self) -> Vec<Arc<ToolSession>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).values().cloned().collect()
    }

    /// The sessions the tools have bound, for the sessions panel.
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all()
            .into_iter()
            .filter(|s| !s.ended())
            .map(|s| SessionInfo {
                name: s.name(),
                id: s.ctx.id,
                key: s.ctx.session_key(),
                conversation: s.owner.clone(),
                display: s.desktop.label.clone(),
                desktop: s.desktop.vnc.size(),
                created_ms: s.created_ms,
            })
            .collect()
    }

    fn shield(&self, s: &ToolSession, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    /// A shield for a call that has no session yet (`tmux_display_open`, a call without a session).
    fn bare_shield(&self, who: &ConversationId, tool: &'static str) -> Shield {
        Shield::new(
            None,
            partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
            partnerit_secrets::Where { system: Some("display".into()), host: Some("display".into()), session: None },
            tool,
        )
    }

    /// A call that failed before it had a session: the error as the shield leaves it.
    fn refuse_bare(&self, who: &ConversationId, tool: &'static str, f: Fail) -> Fail {
        match self.done(self.bare_shield(who, tool), Err(f)) {
            Err(f) => f,
            Ok(_) => unreachable!("an error stays an error"),
        }
    }

    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- the backend's refusals

    /// A refusal of the backend as the tool's error. The text says nothing was done.
    fn refused(&self, r: Refusal) -> Fail {
        let advice = match r.code {
            "display_session_disconnected" => "The person's desktop of this display session is not connected or is locked. Nothing was sent. Tell the user how to bring it back: unlock the session at the computer; or, when the core is linked over WSS, open the Windows session from the window's Remote Desktop connection; or, when the core is linked over RDP, reconnect that link. The display comes back by itself once the session is unlocked.",
            "display_window_here" => "Nothing was sent. That window shows the approvals, which only the person answers, so an agent does not get the desktop it is on; unlocking or reconnecting the session does not change that. Tell the user: the display comes back by itself when the PartnerIT window on that desktop is closed (they can use PartnerIT from another computer meanwhile). Do not close the window yourself and do not look for another route to the desktop.",
            "display_program_not_ready" => "Nothing was typed: it would have gone to whatever had the keyboard before. Take a screenshot. If the program's window is there, or you want to type into another one, click it and call again; if the program is still loading, wait and call again.",
            _ => "Nothing was started. Tell the user; do not look for another route to a graphical program.",
        };
        Fail::new(code::NOT_AVAILABLE, r.code, format!("{}. {advice}", r.detail.trim_end_matches('.')))
    }

    // ---- leases

    fn lease(&self, s: &ToolSession, who: &ConversationId, reservation: Duration) -> Result<Ticket<'_>, Fail> {
        let ttl = self.settings.lease_ttl.as_secs();
        self.book
            .acquire(&self.audit, &s.ctx, who, reservation, |prev| {
                format!("NOTE: took over display session '{}' from another conversation ({}): it was idle for more than {ttl} s. The screen may show ITS results. Start with a screenshot.", s.name(), prev.id8())
            })
            .map_err(|e| match e {
                LeaseError::HeldByOther { holder, idle_secs, .. } => Fail::new(
                    code::NOT_OWNER,
                    "held_by_other_conversation",
                    format!("Display session '{}' is held by another conversation ({holder}, idle {idle_secs} s): a session serves one conversation at a time, so that two agents do not type into the same desktop. NOTHING was sent. Do not look for another way to the desktop; ask the user what to do.", s.name()),
                )
                .with("session", json!(s.name())),
                // Display sessions are a conversation's own and never get a person hold; mapped so the match stays
                // complete if that changes.
                LeaseError::HeldByPerson { .. } => Fail::new(
                    code::NOT_OWNER,
                    "person_session_open",
                    format!("Display session '{}' is the person's own session, and an agent does not act in it unless the person hands it over. NOTHING was sent. Do not look for another way in; ask the person.", s.name()),
                )
                .with("session", json!(s.name()))
                .with("state", json!("HELD_BY_PERSON")),
            })
    }

    // ---- the conversation's session

    /// Binds the conversation's running display `d`: the tools' session with its audit context, and the watcher that
    /// ends it when the display ends. A session already bound to the same display is returned unchanged.
    fn bind(&self, who: &ConversationId, d: Desktop, started_by: &str) -> (Arc<ToolSession>, bool) {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = map.get(who) {
            if !s.ended() && s.desktop.vnc.id() == d.vnc.id() {
                return (s.clone(), false);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ctx = Arc::new(DesktopCtx::new(transport(), id, &d.name, self.settings.user_id.clone(), "display"));
        ctx.set_actor(who);
        let (w, h) = d.vnc.size();
        let s = Arc::new(ToolSession {
            ctx: ctx.clone(),
            desktop: d.clone(),
            owner: who.clone(),
            action: tokio::sync::Mutex::new(()),
            created_ms: now_ms(),
            last_screenshot: Mutex::new(None),
            programs: AtomicUsize::new(0),
            person_inputs: AtomicU64::new(d.vnc.person_inputs()),
            held_at: Mutex::default(),
            released: AtomicBool::new(false),
            end_note: Mutex::new(None),
            cleanup: tokio::sync::watch::channel(Cleanup::Idle).0,
        });
        map.insert(who.clone(), s.clone());
        drop(map);
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(who);
        event(&self.audit, &ctx, Event::SessionOpened { transport: "display".into() });
        record(&self.audit, &ctx, "display_opened", json!({"display": d.label, "desktop": format!("{w}x{h}"), "started_by": started_by}));
        self.watch_end(&s);
        (s, true)
    }

    /// The conversation's session: the one the tools hold, or the running display of the conversation (started by its
    /// agent launch), or an error that says what to do.
    fn session_of(&self, who: &ConversationId) -> Result<Arc<ToolSession>, Fail> {
        let held = self.sessions.lock().unwrap_or_else(|p| p.into_inner()).get(who).cloned();
        if let Some(s) = held.filter(|s| !s.ended()) {
            return Ok(s);
        }
        if let Some(d) = self.backend.current(who) {
            return Ok(self.bind(who, d, "launch").0);
        }
        let why = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(who).cloned();
        let message = match why {
            Some(w) => format!("This conversation's display session has ended ({w}). Nothing was sent. Call tmux_display_open to start a new one, then start your programs with tmux_display_run."),
            None => "This conversation has no display session. Call tmux_display_open, then start your programs with tmux_display_run.".to_string(),
        };
        Err(Fail::new(code::NOT_AVAILABLE, "no_session", message))
    }

    fn connected(&self, s: &ToolSession) -> Result<(), Fail> {
        if s.released.load(Ordering::SeqCst) {
            return Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Display session '{}' is no longer this conversation's: its agent has ended. Nothing was sent.", s.name())));
        }
        if let Some(r) = s.desktop.vnc.end_reason() {
            return Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Display session '{}' has ended ({}). Nothing was sent. Call tmux_display_open.", s.name(), r.message())));
        }
        self.backend.shown(&s.desktop).map_err(|r| self.refused(r).with("session", json!(s.name())))
    }

    /// What a call checked before it waited for the lock, once more. The person types into the same display without a pause
    /// (the view of the window), so their input counts like any other: an approval given before it does not cover the
    /// desktop after it, and what the agent left on the line is not known any more.
    fn still(&self, s: &ToolSession, who: &ConversationId) -> Result<(), Fail> {
        drop(self.lease(s, who, Duration::ZERO)?);
        let now = s.desktop.vnc.person_inputs();
        if s.person_inputs.swap(now, Ordering::SeqCst) != now {
            s.ctx.note_person_input();
        }
        self.connected(s)
    }

    async fn action<'a>(&self, s: &'a ToolSession) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        match tokio::time::timeout(LOCK_WAIT, s.action.lock()).await {
            Ok(g) => Ok(g),
            Err(_) => Err(Fail::new(code::BUSY, "locked", format!(
                    "Another action on display session '{}' held the session's action lock for more than {} s, and only one action at a time may use a display session. Nothing was done. Wait, take a screenshot or snapshot to see what that action did, then call again.",
                    s.name(),
                    LOCK_WAIT.as_secs()
                ))),
        }
    }

    fn input_fail(&self, s: &ToolSession, e: SessionError) -> Fail {
        match e {
            SessionError::Ended(r) => Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Display session '{}' has ended ({}). Nothing was sent. Open a new one with tmux_display_open.", s.name(), r.message())),
            other => Fail::new(code::BUSY, "input_failed", format!("The input could not be sent: {}. It is not known how much of it reached the desktop; take a screenshot before sending it again.", other.message())),
        }
    }

    // ---- the end of a session

    /// When the display ends (the tool, the end of the conversation, "end all", the core), the session leaves the list,
    /// the lease is forgotten and `display_closed` is written once. Its programs are ended by the owner of the display
    /// sessions, before the display.
    fn watch_end(&self, s: &Arc<ToolSession>) {
        let weak = self.me.clone();
        let s2 = s.clone();
        let h = tokio::spawn(async move {
            let reason = s2.desktop.vnc.wait_ended().await.message();
            let reason = s2.end_note.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or(reason);
            if let Some(m) = weak.upgrade() {
                m.cleanup(&s2, &reason).await;
            }
        });
        let mut w = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
        w.retain(|h| !h.is_finished());
        w.push(h);
    }

    async fn cleanup(&self, s: &Arc<ToolSession>, reason: &str) {
        if self.cleanup_now(s, reason) {
            return;
        }
        // Another caller (the watcher of the display's end, or the tool) is ending this session: wait for its records.
        let mut state = s.cleanup.subscribe();
        if *state.borrow() == Cleanup::Running {
            let _ = tokio::time::timeout(CLEANUP_WAIT, state.wait_for(|c| *c == Cleanup::Done)).await;
        }
    }

    /// The end of `s` for the tools; false when another caller is doing it or has done it.
    fn cleanup_now(&self, s: &Arc<ToolSession>, reason: &str) -> bool {
        {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            if !map.get(&s.owner).is_some_and(|x| Arc::ptr_eq(x, s)) {
                return false;
            }
            // Marked under the lock, so a caller that finds the session gone also finds its end running.
            s.cleanup.send_replace(Cleanup::Running);
            map.remove(&s.owner);
        }
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).insert(s.owner.clone(), reason.to_string());
        event(&self.audit, &s.ctx, Event::SessionClosed { reason: reason.to_string() });
        record(&self.audit, &s.ctx, "display_closed", json!({"reason": reason, "programs": s.programs.load(Ordering::Relaxed), "after_s": now_ms().saturating_sub(s.created_ms) / 1000}));
        self.book.leases().forget(&s.ctx.id);
        s.cleanup.send_replace(Cleanup::Done);
        true
    }

    /// The agent of `who` has ended: the tools' session ends (its records, its lease), whatever becomes of the display.
    pub fn release(&self, who: &ConversationId, reason: &str) {
        let held = self.sessions.lock().unwrap_or_else(|p| p.into_inner()).get(who).cloned();
        if let Some(s) = held {
            s.released.store(true, Ordering::SeqCst);
            self.cleanup_now(&s, reason);
        }
    }

    /// Waits until the watchers of the sessions that ended have written their records (the end of the login).
    pub async fn settle(&self) {
        let watchers: Vec<_> = std::mem::take(&mut *self.watchers.lock().unwrap_or_else(|p| p.into_inner()));
        for h in watchers {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
    }

    // ---- open, close

    /// `tmux_display_open`: the conversation's display session, started when it is not running, with the lease.
    pub async fn open(&self, who: &ConversationId) -> Result<Value, Fail> {
        let r = async {
            let d = self.backend.open(who).await.map_err(|r| self.refused(r))?;
            let (s, fresh) = self.bind(who, d, "tool");
            let t = self.lease(&s, who, Duration::from_secs(60))?;
            let (w, h) = s.desktop.vnc.size();
            let mut v = json!({
                "session": s.name(), "state": "READY", "display": s.desktop.label, "desktop": format!("{w}x{h}"), "already_open": !fresh,
                "how_to": "Start a program with tmux_display_run: it appears in this display session and the user sees its terminal. Take a screenshot with tmux_display_screenshot before and after every action. Start every program you want to operate with tmux_display_run, not from your own shell.",
            });
            if !t.notes.is_empty() {
                v["notes"] = json!(t.notes);
            }
            Ok((s, v))
        }
        .await;
        match r {
            Ok((s, v)) => {
                let sh = self.shield(&s, who, "tmux_display_open");
                self.done(sh, Ok(v))
            }
            Err(f) => {
                let sh = self.bare_shield(who, "tmux_display_open");
                self.done(sh, Err(f))
            }
        }
    }

    /// `tmux_display_close`: ends the conversation's display session and its programs.
    pub async fn close(&self, who: &ConversationId) -> Result<Value, Fail> {
        let s = match self.session_of(who) {
            Ok(s) => s,
            // Job-mltw: this conversation's display session has already ended: the purpose of the call is met, so it is a
            // success. Without one ever opened it stays an error.
            Err(f) if f.kind == "no_session" => {
                let Some(why) = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(who).cloned() else {
                    return self.done(self.bare_shield(who, "tmux_display_close"), Err(f));
                };
                return Ok(json!({
                    "state": "CLOSED", "already_closed": true,
                    "message": format!("This conversation's display session was already closed ({why}); nothing more to do. Call tmux_display_open to start a new one."),
                }));
            }
            Err(f) => return self.done(self.bare_shield(who, "tmux_display_close"), Err(f)),
        };
        let sh = self.shield(&s, who, "tmux_display_close");
        let r = async {
            {
                let _t = self.lease(&s, who, Duration::ZERO)?;
            }
            let name = s.name();
            *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some("closed by the agent".into());
            record(&self.audit, &s.ctx, "display_close", json!({"by": "agent"}));
            let programs = self.backend.close(who).await.unwrap_or(0);
            self.cleanup(&s, "closed by the agent").await;
            Ok(json!({"session": name, "state": "CLOSED", "programs_ended": programs, "message": "The display session is closed: its programs ended with it. Call tmux_display_open to start a new one."}))
        }
        .await;
        self.done(sh, r)
    }

    /// The end of the login or of the window: the tools' sessions end with the displays (the backend ends those); this
    /// waits for the records.
    pub async fn end_all(&self, reason: &str) -> usize {
        let all = self.all();
        for s in &all {
            *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some(reason.to_string());
        }
        for s in &all {
            self.cleanup(s, reason).await;
        }
        self.settle().await;
        all.len()
    }

    // ---- screen

    /// The desktop with the coordinate grid as a PNG (returned beside the text, never written to disk), optionally cut
    /// to `region` at full resolution.
    pub async fn screenshot(&self, who: &ConversationId, region: Option<Region>, grid: bool) -> Result<(Value, partnerit_mcp::ToolImage), Fail> {
        let s = match self.session_of(who) {
            Ok(s) => s,
            Err(f) => return Err(self.refuse_bare(who, "tmux_display_screenshot", f)),
        };
        let sh = self.shield(&s, who, "tmux_display_screenshot");
        let mut image = None;
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.connected(&s)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let f = s.desktop.vnc.frame();
            let (w, h) = (u32::from(f.width), u32::from(f.height));
            let (bytes, r) = grid::screenshot(w, h, f.rgba, region, grid).map_err(Fail::usage)?;
            let fmt = bytes.format.clone();
            image = Some(partnerit_mcp::ToolImage { data: bytes.data, mime_type: bytes.mime_type.into() });
            *s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            let mut v = json!({
                "session": s.name(), "desktop": format!("{w}x{h}"), "image": format!("{}x{} {fmt}", r.width, r.height),
                "region": if region.is_some() { json!(r.to_string()) } else { Value::Null },
                "grid_step": if grid { json!(grid::GRID_STEP) } else { Value::Null },
                "how_to_read": if grid { "Red lines every 100 px, labelled with their desktop coordinate (x at the top, y at the left; in a cut region they keep the desktop's coordinates). Click coordinates are desktop pixels. The mouse pointer is not drawn." } else { "No grid. The mouse pointer is not drawn." },
            });
            if !t.notes.is_empty() {
                v["notes"] = json!(t.notes);
            }
            Ok(v)
        }
        .await;
        let r = self.done(sh, r)?;
        Ok((r, image.unwrap_or_else(|| partnerit_mcp::ToolImage::png(Vec::new()))))
    }

    fn check_xy(s: &ToolSession, x: i64, y: i64) -> Result<(u16, u16), Fail> {
        let (w, h) = s.desktop.vnc.size();
        if x < 0 || y < 0 || x >= i64::from(w) || y >= i64::from(h) {
            return Err(partnerit_desktop_tools::tool::outside_desktop(w, h, x, y));
        }
        Ok((x as u16, y as u16))
    }

    /// The common path of every input tool: the conversation's session, the lease, the desktop shown, the guard and the
    /// approval gate, one action at a time, then the input. Counts the input for the approvals' marker.
    #[allow(clippy::too_many_arguments)]
    async fn input<F, Fut>(&self, who: &ConversationId, tool: &'static str, field: &str, intent: Intent, approval: Option<&str>, what: &str, send: F) -> Result<Value, Fail>
    where
        F: FnOnce(Arc<ToolSession>) -> Fut,
        Fut: Future<Output = Result<Value, Fail>>,
    {
        let s = match self.session_of(who) {
            Ok(s) => s,
            Err(f) => return self.done(self.bare_shield(who, tool_name(tool)), Err(f)),
        };
        let mut sh = self.shield(&s, who, tool_name(tool));
        let watch = || partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, &format!("tmux_display_{tool}"), field, &intent.secret_text(&s.ctx), approval, ANY_SHELL);
        let mut secret = watch();
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            // Also for a call that is only held: the approval's marker covers what the person did before it.
            self.still(&s, who)?;
            let mut judged = intent.judge(&s.ctx);
            let holds = |j: &Judged| approval.is_none() && matches!(j.block, Some(Block::NeedsApproval { .. }));
            // The lock before the gate, so that its check and the input are one step (the VNC tools' `action_for_gate`); a
            // call that is only held needs none.
            let mut lock = None;
            if !holds(&judged) {
                lock = Some(self.action(&s).await?);
                self.still(&s, who)?;
                // Under the lock, so a program that a call before this one started counts.
                if matches!(tool, "type" | "key") {
                    self.backend.focus(&s.desktop).await.map_err(|r| self.refused(r).with("session", json!(s.name())))?;
                }
                // The call before this one may have left a line this one completes, also a line with a secret.
                judged = intent.judge(&s.ctx);
                if secret.is_none() {
                    secret = watch();
                }
                if holds(&judged) {
                    lock = None;
                }
            }
            let Judged { block, text } = judged;
            let call = GateCall { transport: transport(), ctx: &s.ctx, who, tool, field, text: &text, sent: Some(intent.sent()), approval, what, shells: ANY_SHELL, secret: secret.as_ref(), menu: None };
            let age = s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()).map(|t| t.elapsed().as_secs());
            let server = format!("display session {} ({})", s.name(), s.desktop.label);
            let person = s.person_inputs.load(Ordering::SeqCst);
            if let Err(f) = self.gate.gui(&self.audit, &call, block, || false, Some(server), age, &mut sh).await {
                if let Some(id) = f.data.get("approval").and_then(Value::as_str) {
                    // A call that comes again after other input is about the desktop as it is now (`Gate::existing`), the pointer
                    // included. Without other input the pointer only went to the approvals.
                    let (at, sends) = (s.desktop.vnc.pointer(), s.ctx.sends());
                    let mut held_at = s.held_at.lock().unwrap_or_else(|p| p.into_inner());
                    if held_at.get(id).is_none_or(|h| h.0 != sends) {
                        held_at.insert(id.to_string(), (sends, at.x, at.y));
                    }
                }
                return Err(f);
            }
            let _g = match lock {
                Some(g) => g,
                None => self.action(&s).await?,
            };
            self.still(&s, who)?;
            // The approval was for the desktop before the person's input that came while the gate looked at it.
            if approval.is_some() && s.person_inputs.load(Ordering::SeqCst) != person {
                return Err(Fail::new(code::BLOCKED, "session_changed", format!("The person used display session '{}' at the moment this input was to be sent, so the approval does not cover the desktop as it is now. Nothing was sent. Take a screenshot, then call again without `approval`.", s.name())).with("session", json!(s.name())));
            }
            let sending = intent.sending_all(&s.ctx, approval.map(|_| text.as_str()));
            s.ctx.note_send();
            if let Some(w) = &secret {
                w.ran();
            }
            let held_at = approval.and_then(|id| s.held_at.lock().unwrap_or_else(|p| p.into_inner()).remove(id));
            if let (Some((_, x, y)), "type" | "key") = (held_at, tool) {
                // A display has no window manager, so the keys go to the window under the pointer. The person's moves do not
                // withdraw an approval (the pointer crosses the display on its way to the approvals), so they are undone.
                let at = s.desktop.vnc.pointer();
                if (at.x, at.y) != (x, y) {
                    let (w, h) = s.desktop.vnc.size();
                    s.desktop.vnc.mouse_move(x.min(w.saturating_sub(1)), y.min(h.saturating_sub(1))).await.map_err(|e| self.input_fail(&s, e))?;
                }
            }
            let mut v = send(s.clone()).await?;
            sending.done();
            v["session"] = json!(s.name());
            if let Some(id) = approval {
                v["approval"] = json!(id);
            }
            if !t.notes.is_empty() {
                v["notes"] = json!(t.notes);
            }
            Ok(v)
        }
        .await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    /// `tmux_display_run`: starts `command` in a terminal of the core, with this conversation's display, so that the
    /// program appears in it. Checked as typed text on a desktop of unknown system: a destructive command or a risk
    /// is held for the user's approval; a secret is recorded as an incident. The result never holds the program's output.
    pub async fn run(&self, who: &ConversationId, command: &str, approval: Option<&str>) -> Result<Value, Fail> {
        if command.trim().is_empty() {
            return Err(Fail::usage(partnerit_desktop_tools::limits::missing("command", "the command line of the program to start in the display session", "Give the program and its arguments, and call again.")));
        }
        if let Some(c) = command.chars().find(|c| c.is_control() && !matches!(c, '\n' | '\t')) {
            return Err(Fail::usage(format!(
                "`command` holds a control character (U+{:04X}): only a plain command line (newline and tab are allowed) can be started, because a control character would be read by the terminal as a key press. Nothing was started. Remove the character, or put the commands in a script file.",
                c as u32
            )));
        }
        // The first program of a conversation opens its display session.
        if self.session_of(who).is_err() {
            match self.backend.open(who).await {
                Ok(d) => {
                    self.bind(who, d, "tool");
                }
                Err(r) => return Err(self.refuse_bare(who, "tmux_display_run", self.refused(r))),
            }
        }
        let block = guard::decide_typed_any(command);
        let owned = command.to_string();
        self.input(who, "run", "command", Intent::plain(command, block), approval, "started", move |s| async move {
            let program = self.backend.run(&s.desktop, &owned).await.map_err(|r| self.refused(r).with("session", json!(s.name())))?;
            s.programs.fetch_add(1, Ordering::Relaxed);
            record(
                &self.audit,
                &s.ctx,
                "display_program_started",
                json!({"command": guard::written(&owned, ANY_SHELL), "terminal": program.terminal, "exit_code": program.exit_code, "approved": approval.is_some()}),
            );
            let mut v = json!({
                "started": true, "terminal": program.terminal,
                "message": "The program was started in a terminal of the application that the user sees; what it prints is there, not here. Take a screenshot to see its window.",
            });
            if !program.focused {
                v["note"] = json!("No window of the program has appeared yet, so it does not have the keyboard. Take a screenshot. tmux_display_type and tmux_display_key are refused until its window is there or you click the window you want to type into.");
            }
            if let Some(c) = program.exit_code {
                v["exit_code"] = json!(c);
                v["warning"] = json!("The terminal's program ended at once. A program that opens a window and keeps running does not end; a command that failed to start does (for example a program that is not installed: exit code 127). Take a screenshot to see whether a window appeared.");
            }
            Ok(v)
        })
        .await
    }

    /// Move, 150 ms, click (left, right, middle or double). A `label` is checked by the guard.
    pub async fn click(&self, who: &ConversationId, x: i64, y: i64, button: &str, label: Option<&str>, approval: Option<&str>) -> Result<Value, Fail> {
        let (btn, double) = match button {
            "l" | "left" | "" => (MouseButton::Left, false),
            "r" | "right" => (MouseButton::Right, false),
            "m" | "middle" => (MouseButton::Middle, false),
            "double" => (MouseButton::Left, true),
            other => return Err(partnerit_desktop_tools::tool::bad_button(other)),
        };
        let label = label.unwrap_or_default().to_string();
        let block = guard::decide_label(&label);
        let text = format!("{x} {y} {button} {label}");
        let button = button.to_string();
        self.input(who, "click", "label", Intent::click(&text, block), approval, "typed or clicked", move |s| async move {
            let (x, y) = Self::check_xy(&s, x, y)?;
            let fail = |e| self.input_fail(&s, e);
            s.desktop.vnc.mouse_move(x, y).await.map_err(fail)?;
            tokio::time::sleep(Duration::from_millis(150)).await;
            s.desktop.vnc.click(btn, x, y).await.map_err(fail)?;
            if double {
                s.desktop.vnc.click(btn, x, y).await.map_err(fail)?;
            }
            Ok(json!({"clicked": [x, y], "button": if double { "double" } else { button.as_str() }}))
        })
        .await
    }

    /// Types text by keysym (independent of the keyboard layout for Latin-1 and Unicode characters). Checked as a POSIX
    /// and a PowerShell command line; only its length is recorded.
    pub async fn type_text(&self, who: &ConversationId, text: &str, approval: Option<&str>) -> Result<Value, Fail> {
        if text.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_text());
        }
        // Before the gate, so an approved text cannot fail afterwards.
        if let Some(c) = text.chars().find(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r')) {
            return Err(Fail::usage(format!(
                "`text` holds a control character (U+{:04X}) that cannot be typed as text: it would be sent as a key press and not as a character. Nothing was typed. Type the text without it and press keys with tmux_display_key.",
                c as u32
            )));
        }
        let owned = text.to_string();
        let n = text.chars().count();
        self.input(who, "type", "text", Intent::text(text, ANY_SHELL, guard::decide_typed_any), approval, "typed or clicked", move |s| async move {
            s.desktop.vnc.type_text(&owned).await.map_err(|e| self.input_fail(&s, e))?;
            Ok(json!({"typed_characters": n}))
        })
        .await
    }

    /// Key names from the closed list, pressed in order; `alt+F4`, `ctrl+alt+Delete` and `super+l` need the user's
    /// approval.
    pub async fn key(&self, who: &ConversationId, names: &[String], approval: Option<&str>) -> Result<Value, Fail> {
        if names.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_keys(&partnerit_desktop_tools::keys::accepted()));
        }
        let combos = names.iter().map(|k| partnerit_vnc_tools::keys::parse(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?;
        let intent = Intent::keys(names, &names.iter().map(|k| partnerit_vnc_tools::keys::read(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?, ANY_SHELL, guard::decide_typed_any);
        let list = names.to_vec();
        self.input(who, "key", "keys", intent, approval, "typed or clicked", move |s| async move {
            for c in &combos {
                s.desktop.vnc.key_combo(c).await.map_err(|e| self.input_fail(&s, e))?;
            }
            Ok(json!({"keys": list}))
        })
        .await
    }
}

/// The full name of an input tool, as a static text for the shield.
fn tool_name(tool: &str) -> &'static str {
    match tool {
        "run" => "tmux_display_run",
        "click" => "tmux_display_click",
        "type" => "tmux_display_type",
        _ => "tmux_display_key",
    }
}
