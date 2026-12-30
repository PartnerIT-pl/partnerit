//! VNC sessions of agents on the application's own VNC client (`partnerit-vnc`), built the same way as the RDP tools
//! (`partnerit-rdp-tools`), with the pieces both share in `partnerit-desktop-tools`. There is no VNC driver in the original
//! (`~/Projekty/GIT/harness`): the behaviour follows the port of `rdp.sh` where VNC has the notion, and each difference
//! from the RDP tools is noted where it happens:
//!
//! - No PowerShell worker, no drive, no `exec`, `put`, `read` or `log`: VNC has no channel for them. Commands are
//!   typed into a terminal on the desktop and their result read off a screenshot; an SSH session to the same host is the
//!   better way to run commands when one exists.
//! - No certificate: VNC has none. The password question goes to [`VncResponder`]; a server without authentication is
//!   reported as such in the result.
//! - VNC is not encrypted. A remote server is best reached with `via`, through an SSH tunnel the application opens
//!   ([`crate::tunnel`]). A direct connection to any address is allowed too (the owner's decision 5 of 2026-12-15,
//!   which replaced the earlier "loopback or tunnel only" rule), always opened by the core: the library's
//!   `allow_unencrypted` is set only for such a direct connection, and the result says that it is not encrypted.
//! - Typed text is checked as a command line of both a POSIX shell and PowerShell (VNC does not tell which system the
//!   desktop runs; `partnerit_desktop_tools::guard::decide_typed_any`).
//! - No clipboard tools: the RDP tools have none either, and the brief follows them.
//! - Exit codes are the RDP tools' (`partnerit_desktop_tools::code`): 2 no session, 3 usage, 4 busy or paused, 5 time limit,
//!   6 blocked, 10 held by another conversation.

use partnerit_tool_common::attempt::Attempt;
use crate::keys;
use crate::tunnel::{Tunnel, TunnelEnd, Tunnels};
use partnerit_approvals::operator::{self, refusal_text, NO_OPERATOR_WINDOW};
use partnerit_approvals::Approvals;
use partnerit_audit::{Event, Writer};
use partnerit_desktop_tools::ctx::{event, record, record_from_server, record_with};
use partnerit_desktop_tools::gate::{Gate, GateCall, SecretCall};
use partnerit_desktop_tools::grid::{self, Region};
use partnerit_desktop_tools::guard::{self, Block, ANY_SHELL};
use partnerit_desktop_tools::lease::{LeaseBook, Ticket};
use partnerit_desktop_tools::line::{Intent, Judged};
use partnerit_desktop_tools::shield::{Shield, SinkSlot};
use partnerit_desktop_tools::{code, now_ms, shown, valid_session_name, DesktopCtx, Fail, Transport};
use partnerit_identity::ConversationId;
use partnerit_lease::{Consent, LeaseError, ReleaseOutcome};
use partnerit_secrets::IncidentSink;
use partnerit_vnc::{
    ConnectError, ConnectInfo, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialKind, CredentialRequest, CredentialSource, Credentials, MouseButton, Part, Secret,
    Security, Session, SessionError, Target,
};
use serde_json::{json, Value};
use partnerit_tool_common::workspace::{Address, GateSlot, Passage, SessionStanding, Unanswered, WorkspaceGate, ANSWER_LIMIT};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub use partnerit_desktop_tools::code as exit_code;

mod person;
pub use person::{PersonInfo, PersonOpen, PersonOpened};

/// Longest wait for another action on the same session (the RDP tools' 180 s).
pub const LOCK_WAIT: Duration = Duration::from_secs(180);
/// The first display's port.
pub const VNC_PORT: u16 = partnerit_vnc::DEFAULT_PORT;
/// How long the end of a session waits for its tunnel's end, to name the tunnel as the reason.
const TUNNEL_END_WAIT: Duration = Duration::from_secs(3);

fn transport() -> Transport {
    Transport::Vnc
}

/// The session name: `ai-<first label of the host, or the address with dashes>-vnc-<port>`. With a tunnel, the host is
/// the SSH host's.
pub fn default_name(host: &str, port: u16) -> String {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let base = if h.contains(':') || h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        h.replace(['.', ':'], "-")
    } else {
        h.split('.').next().unwrap_or(h).to_string()
    };
    let base: String = base.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    format!("ai-{base}-vnc-{port}")
}

// ---------------------------------------------------------------------------------------------------------------
// The human's answers

/// The password question for the window.
#[derive(Debug, Clone)]
pub struct PasswordRequest {
    pub session: String,
    /// What the connection is for, for example `VNC 127.0.0.1:5901` or `VNC localhost:5901 through tester@host:22`.
    pub purpose: String,
    /// The VNC server as the agent named it.
    pub target: String,
    /// A classic VNC password, or an Apple Remote Desktop server that may take a macOS account.
    pub kind: CredentialKind,
    /// The account the agent named for an Apple Remote Desktop server.
    pub account: Option<String>,
    /// The SSH end of the tunnel, when there is one.
    pub via: Option<String>,
}

/// The human's answer (`partnerit_desktop_tools::PasswordAnswer`, shared with the RDP tools).
pub type PasswordAnswer = partnerit_desktop_tools::PasswordAnswer<Secret>;
pub type PasswordFuture = partnerit_desktop_tools::PasswordFuture<Secret>;

/// Whoever answers the connection's password question: the application's window, or the test driver's script.
pub trait VncResponder: Send + Sync {
    fn password(&self, req: PasswordRequest) -> PasswordFuture;
    /// Whether an operator window is attached. Without one the responder answers the question at once with a cancel
    /// and records the refused step; the connect then fails with `no_operator_window`, not as the human's cancel.
    fn operator_attached(&self) -> bool {
        true
    }
}

/// Settings of the VNC layer. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct VncSettings {
    /// Idle time after which another conversation may take a session (120 s).
    pub lease_ttl: Duration,
    /// Connection options. `allow_unencrypted` is ignored: the tools never set it.
    pub connect: ConnectOptions,
    /// Longest wait for the first whole picture of the desktop after the connect.
    pub ready_wait: Duration,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
}

impl Default for VncSettings {
    fn default() -> VncSettings {
        VncSettings { lease_ttl: partnerit_lease::DEFAULT_TTL, connect: ConnectOptions::default(), ready_wait: Duration::from_secs(15), user_id: None }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions

/// One VNC session of the agents.
pub struct VncSession {
    pub(crate) ctx: Arc<DesktopCtx>,
    /// The VNC server as the agent named it (`127.0.0.1:5901`, or `localhost:5901` as the SSH host sees it).
    pub target: Target,
    vnc: Arc<Session>,
    tunnel: Option<Arc<dyn Tunnel>>,
    paused: AtomicBool,
    /// Who paused the agents (`agent` or the user's label) and when (ms since the epoch); for the sessions panel.
    paused_by: Mutex<Option<(String, u64)>>,
    action: tokio::sync::Mutex<()>,
    created_ms: u64,
    last_screenshot: Mutex<Option<Instant>>,
    /// The reason the application gives before it ends the session itself (disconnect, end of all), so the end
    /// watcher records it instead of the client's generic one.
    end_note: Mutex<Option<String>>,
    /// Set by the end watcher of a session with a tunnel: why the tunnel ended, when it ended the session.
    tunnel_end: tokio::sync::SetOnce<Option<String>>,
    /// The person's part of a session the person opened from the window (job-w646.5); `None` for an agent's session.
    pub(crate) person: Option<person::PersonState>,
    /// Who opened it, and whether the workspace gate let its opener have it.
    passage: Passage,
}

/// What [`VncManager::client_connect`] connected.
struct Connected {
    session: Arc<Session>,
    tunnel: Option<Arc<dyn Tunnel>>,
    /// Where the VNC client connected: the server, or the tunnel's local end on Windows.
    connect_to: Target,
}

impl VncSession {
    pub fn name(&self) -> String {
        self.ctx.name()
    }

    pub fn id(&self) -> u64 {
        self.ctx.id
    }

    /// The `partnerit-vnc` session (for the window's view: `frame()`, `damage()`, `pointer()`; a later package).
    pub fn vnc(&self) -> &Arc<Session> {
        &self.vnc
    }

    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// `direct (loopback)`, `direct (not encrypted)` or `ssh tunnel through account@host:port`.
    pub fn route(&self) -> String {
        match &self.tunnel {
            None if self.target.is_loopback() => "direct (loopback)".into(),
            None => "direct (not encrypted)".into(),
            Some(t) => format!("ssh tunnel through {}", t.ssh_target()),
        }
    }

    /// The ends of the session's SSH tunnel, for the knowledge base (which host the VNC server is on); `None` for a
    /// direct session.
    pub fn tunnel_view(&self) -> Option<crate::tunnel::TunnelView> {
        self.tunnel.as_ref().map(|t| crate::tunnel::TunnelView { ssh_target: t.ssh_target(), remote: t.remote(), host_fingerprints: t.host_fingerprints() })
    }

    fn server(&self) -> String {
        let n = self.vnc.info().server_name;
        format!("{} ({})", if n.is_empty() { self.target.host.clone() } else { n }, self.name())
    }

    fn ended(&self) -> bool {
        self.vnc.end_reason().is_some()
    }

    /// Whether an ended session ended with its SSH tunnel, and why the tunnel did. The VNC client sees only a closed
    /// stream, and `ssh` may exit a moment later, so this waits until the session's watcher has told the two apart
    /// (a few seconds at most). `None` for a session without a tunnel, and when something else ended it.
    pub async fn ended_with_tunnel(&self) -> Option<String> {
        self.tunnel.as_ref()?;
        tokio::time::timeout(TUNNEL_END_WAIT + Duration::from_secs(1), self.tunnel_end.wait()).await.ok().cloned().flatten()
    }

    /// Why the session ended: the tunnel's end when it ended, else the VNC client's reason.
    fn end_text(&self) -> Option<String> {
        let vnc = self.vnc.end_reason()?;
        Some(self.tunnel.as_ref().and_then(|t| t.ended()).unwrap_or_else(|| vnc.message()))
    }
}

/// A session as listed for an agent or the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub name: String,
    pub id: u64,
    /// The fixed audit key (`<transport>-<uid>`): what a held call's `session` carries.
    pub key: String,
    pub target: String,
    /// `direct (loopback)`, `direct (not encrypted)` or `ssh tunnel through …`.
    pub route: String,
    /// `READY`, `PAUSED`, `ENDED`.
    pub state: &'static str,
    pub holder: Option<ConversationId>,
    pub idle_secs: u64,
    pub server_name: String,
    pub security: &'static str,
    pub created_ms: u64,
    /// Who paused the agents (`agent` or the user's label) and since when (ms since the epoch); `None` when not paused.
    pub paused_by: Option<String>,
    pub paused_since_ms: Option<u64>,
    /// The desktop size (width, height).
    pub desktop: (u16, u16),
    /// `account@host:port` of the SSH end when the session runs through a tunnel.
    pub via: Option<String>,
    /// The custody of the person's own session (job-w646.5); `None` for an agent's session.
    pub person: Option<PersonInfo>,
}

/// The tunnel of `connect`: the SSH destination and port.
#[derive(Debug, Clone)]
pub struct Via {
    pub target: String,
    pub port: Option<i64>,
}

/// All VNC sessions of the agents.
pub struct VncManager {
    me: Weak<VncManager>,
    vnc: partnerit_vnc::Manager,
    observer: Arc<Observer>,
    audit: Arc<Writer>,
    responder: Arc<dyn VncResponder>,
    settings: VncSettings,
    book: LeaseBook,
    sessions: Mutex<Vec<Arc<VncSession>>>,
    /// Why a session ended, and who had opened it, by name.
    ended: Mutex<HashMap<String, (String, Option<ConversationId>)>>,
    /// Asks the person before an agent of a workspace works on a host of another one (`partnerit_tool_common::workspace`).
    workspace_gate: GateSlot,
    next_id: AtomicU64,
    connect_lock: tokio::sync::Mutex<()>,
    gate: Gate,
    incidents: Arc<SinkSlot>,
    tunnels: OnceLock<Arc<dyn Tunnels>>,
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// The longest side of a picture given to an agent: the providers refuse a longer one, and with it every later message of the
/// conversation that holds it.
const LONGEST_PICTURE_SIDE: u32 = 8000;

/// What an agent is told about the picture of `r`: nothing up to the size of a 4K screen, a hint above it (a model shrinks a
/// large picture before it looks at it, so small text is lost although the picture itself is not scaled), and a refusal of a
/// picture that no provider takes.
fn large_picture(r: Region) -> Result<Option<String>, String> {
    if r.width.max(r.height) > LONGEST_PICTURE_SIDE {
        return Err(format!(
            "The picture would be {}x{} pixels, and agents can be given at most {LONGEST_PICTURE_SIDE} on a side. No screenshot was taken. Give `region` (\"x,y,width,height\") for a part of the desktop, for example one monitor; the grid keeps the desktop's coordinates.",
            r.width, r.height
        ));
    }
    Ok((u64::from(r.width) * u64::from(r.height) > 3840 * 2160).then(|| "The picture is larger than a 4K screen and may be shrunk before you see it: small text and the grid's labels can be unreadable. Take `region` for the part you work with; its grid keeps the desktop's coordinates, so a click on what the labels say lands there.".to_string()))
}

/// The part of a `w` x `h` desktop that a screenshot of `region` shows, with the hint of [`large_picture`].
fn shown_part(region: Option<Region>, w: u16, h: u16) -> Result<(Region, Option<String>), String> {
    let (w, h) = (u32::from(w), u32::from(h));
    let r = region.map_or(Ok(Region { x: 0, y: 0, width: w, height: h }), |r| r.within(w, h))?;
    Ok((r, large_picture(r)?))
}

impl VncManager {
    pub fn new(audit: Arc<Writer>, responder: Arc<dyn VncResponder>, settings: VncSettings) -> Arc<VncManager> {
        let observer = Arc::new(Observer { audit: audit.clone(), bound: Mutex::new(HashMap::new()) });
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        Arc::new_cyclic(|me| VncManager {
            me: me.clone(),
            vnc: partnerit_vnc::Manager::new(observer.clone()),
            observer,
            audit,
            responder,
            book: LeaseBook::new(settings.lease_ttl),
            settings,
            sessions: Mutex::new(Vec::new()),
            ended: Mutex::new(HashMap::new()),
            workspace_gate: GateSlot::default(),
            next_id: AtomicU64::new(1),
            connect_lock: tokio::sync::Mutex::new(()),
            gate: Gate::new(),
            incidents,
            tunnels: OnceLock::new(),
            watchers: Mutex::new(Vec::new()),
        })
    }

    /// Connects the approval gate. Without it a call that needs the user's approval is refused, fail closed.
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.gate.set(approvals)
    }

    /// Replaces where the incidents of the VNC routes go (default: the audit log).
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    /// Connects the SSH layer that opens the tunnels of `via` (the application passes its `SshManager`). Without it
    /// `via` is refused.
    pub fn set_tunnels(&self, tunnels: Arc<dyn Tunnels>) -> bool {
        self.tunnels.set(tunnels).is_ok()
    }

    pub fn settings(&self) -> &VncSettings {
        &self.settings
    }

    fn all(&self) -> Vec<Arc<VncSession>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn by_name(&self, name: &str) -> Option<Arc<VncSession>> {
        self.all().into_iter().find(|s| s.name() == name)
    }

    /// The named session, for the window.
    pub fn session(&self, name: &str) -> Option<Arc<VncSession>> {
        self.by_name(name)
    }

    fn shield(&self, s: &VncSession, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- leases

    fn lease(&self, s: &VncSession, who: &ConversationId, reservation: Duration) -> Result<Ticket<'_>, Fail> {
        let ttl = self.settings.lease_ttl.as_secs();
        self.book
            .acquire(&self.audit, &s.ctx, who, reservation, |prev| {
                format!(
                    "NOTE: took over VNC session '{}' from another conversation ({}): it released the session or was idle for more than {} s. The screen may show ITS results; do not take them for yours. Start with a screenshot and find out the state.",
                    s.name(), prev.id8(), ttl
                )
            })
            .map_err(|e| self.busy(s, who, e))
    }

    /// Held by another conversation, nothing was sent. Also the person's custody: see `person_refused`.
    fn busy(&self, s: &VncSession, who: &ConversationId, e: LeaseError) -> Fail {
        let (holder, idle_secs, requester_lost_it) = match e {
            LeaseError::HeldByOther { holder, idle_secs, requester_lost_it } => (holder, idle_secs, requester_lost_it),
            LeaseError::HeldByPerson { delegated_to, requester_lost_it, .. } => {
                return self.person_refused(s, who, delegated_to, requester_lost_it);
            }
        };
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "vnc_lease_refused", json!({"holder": holder, "idle_secs": idle_secs}));
        let ttl = self.settings.lease_ttl.as_secs();
        let first = if requester_lost_it {
            format!(
                "This conversation LOST VNC session '{}' to another agent conversation ({holder}), after {ttl} s of idle time of this conversation or by the user's takeover. NOTHING was sent.",
                s.name()
            )
        } else {
            format!("VNC session '{}' is held by another agent conversation ({holder}). NOTHING was sent to the screen.", s.name())
        };
        Fail::new(
            code::NOT_OWNER,
            "held_by_other_conversation",
            format!(
                "session={} state=HELD_BY_AGENT owner={holder} idle={idle_secs}s\n{first}\nDo not fight for the session; ask the user what to do next:\n  - wait: the session becomes free after {ttl} s of idle time of the other conversation (or when it releases it)\n  - take over: only the user can do that, in the application's sessions panel (the other conversation then loses the session)\nDo not open a second connection to the same desktop: both would type into the same screen.",
                s.name()
            ),
        )
        .with("session", json!(s.name()))
        .with("state", json!("HELD_BY_AGENT"))
        .with("holder", json!(holder))
        .with("idle_secs", json!(idle_secs))
    }

    /// The session is the person's (design job-w646.1, 7.1): nothing was sent and nothing was read, also by the reading
    /// tools (status, screenshots, snapshots). The text offers neither waiting (a person session does not pass on idle)
    /// nor the panel's takeover (the owner's decisions of 2026-12-15: a hand-over only answers the agent's request).
    fn person_refused(&self, s: &VncSession, who: &ConversationId, delegated_to: Option<String>, taken_back: bool) -> Fail {
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "vnc_person_refused", json!({"taken_back": taken_back, "delegated": delegated_to.is_some()}));
        let n = s.name();
        let first = match (&delegated_to, taken_back) {
            (_, true) => format!("The person took VNC session '{n}' back from this conversation. NOTHING was sent and nothing was read."),
            (Some(d), false) => format!("VNC session '{n}' is the person's own session; the person handed it to another agent conversation ({d}). NOTHING was sent and nothing was read."),
            (None, false) => format!("VNC session '{n}' is the person's own session, opened in the application's window. NOTHING was sent and nothing was read."),
        };
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\n{first}\nDo not look for another way into the desktop. If you need this session, ask the person once with session_request (protocol \"vnc\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop. Do not open your own connection to this desktop: a second VNC connection can disconnect the person's view."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// The user's takeover from the sessions panel. Not a tool. Returns the previous holder.
    pub fn takeover(&self, name: &str, who: &ConversationId, consent: Consent) -> Result<Option<ConversationId>, LeaseError> {
        let Some(s) = self.by_name(name) else { return Ok(None) };
        let acq = self.book.leases().takeover(&s.id(), who, consent, 0)?;
        s.vnc.end_turn();
        s.ctx.set_actor(who);
        if acq.forced || acq.previous_holder.is_some() {
            event(&self.audit, &s.ctx, Event::LeaseTakenOver { from: acq.previous_holder.clone() });
        }
        Ok(acq.previous_holder)
    }

    // ---- choosing a session

    fn setup_instructions() -> &'static str {
        "Ask the user for the VNC server: the host and the port or display number (display N is port 5900+N), and for a server that is not on this machine the SSH account and host to tunnel through (`via`). NEVER ask for the password. Then call tmux_vnc_connect. The user types the VNC password (and the SSH password of the tunnel) in the application's window; you do not see them."
    }

    fn resolve(&self, who: &ConversationId, name: Option<&str>) -> Result<Arc<VncSession>, Fail> {
        // An agent in a workspace: a session it may not use is not there, with the words of a name that does not exist.
        let gated = self.workspace_gate.of(who).is_some();
        let all: Vec<_> = if gated { self.all().into_iter().filter(|s| self.workspace_gate.usable(who, PROTOCOL, &s.name())).collect() } else { self.all() };
        if let Some(n) = name {
            if let Some(s) = all.iter().find(|s| s.name() == n) {
                return Ok(s.clone());
            }
            let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| !gated || opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
            let msg = match ended {
                Some(why) => format!("VNC session '{}' has ended: {why}. {}", shown(n), Self::setup_instructions()),
                None => format!(
                    "There is no VNC session '{}'. Sessions: {}. {}",
                    shown(n),
                    if all.is_empty() { "none".into() } else { all.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ") },
                    Self::setup_instructions()
                ),
            };
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", msg));
        }
        let mine: Vec<_> = all.iter().filter(|s| self.book.leases().describe(&s.id(), who).is_this_conversation()).cloned().collect();
        if mine.len() == 1 {
            return Ok(mine[0].clone());
        }
        // Design job-w646.1, 7.1: without a name, the person's sessions are not "the only session there is" (unless
        // handed to this conversation, which `mine` found).
        // Job-w646.17 (design 7.6): a session the person took back from this conversation is still the one it means
        // when there is no other to pick; its lease check says so, instead of `no_session`.
        let lost = all.iter().find(|s| s.person.is_some() && self.book.leases().taken_back_from(&s.id(), who)).cloned();
        let all: Vec<_> = all.into_iter().filter(|s| self.visible_to(s, who)).collect();
        match all.len() {
            0 => match lost {
                Some(s) => Ok(s),
                None => Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no VNC session. {}", Self::setup_instructions()))),
            },
            1 => Ok(all[0].clone()),
            _ => Err(Fail::new(
                code::BUSY,
                "several_sessions",
                format!(
                    "Several VNC sessions are running; name one in the `session` parameter (do not take one held by another conversation): {}",
                    all.iter().map(|s| format!("{} [{}]", s.name(), self.book.leases().describe(&s.id(), who))).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }

    fn connected(&self, s: &VncSession) -> Result<(), Fail> {
        match s.end_text() {
            None => Ok(()),
            Some(r) => Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("VNC session '{}' has ended ({r}). Nothing was sent. {}", s.name(), Self::setup_instructions()))),
        }
    }

    fn not_paused(&self, s: &VncSession) -> Result<(), Fail> {
        if s.paused() {
            return Err(Fail::new(
                code::BUSY,
                "paused",
                "The agent is paused: the user has control of the desktop. Nothing was sent. Wait; the user hands control back in the application.",
            )
            .with("session", json!(s.name()))
            // Waiting for the user, not a failure (job-mltw): a normal result whose first line says nothing was done.
            .pending(format!("NOT DONE — the user has control of session '{}'.", s.name()), None));
        }
        Ok(())
    }

    /// What a call checked before it waited (for the lock, for a job), once more: the desktop may have gone to another
    /// conversation or to the person meanwhile. Before anything is sent and before anything read is returned.
    fn still(&self, s: &VncSession, who: &ConversationId) -> Result<(), Fail> {
        self.book.leases().check(&s.id(), who).map_err(|e| self.busy(s, who, e))?;
        self.connected(s)
    }

    async fn action<'a>(&self, s: &'a VncSession) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        match tokio::time::timeout(LOCK_WAIT, s.action.lock()).await {
            Ok(g) => Ok(g),
            Err(_) => Err(Fail::new(code::BUSY, "locked", format!(
                    "Another action on session '{}' held the session's action lock for more than {} s, and only one action at a time may use a session. Nothing was done. Wait, take a screenshot or snapshot to see what that action did, then call again.",
                    s.name(),
                    LOCK_WAIT.as_secs()
                ))),
        }
    }

    /// The action lock for a call that the approval gate may let through, taken BEFORE the gate (job-jxay); `None` for
    /// a call the gate will hold.
    ///
    /// The gate's redemption checks that nothing was sent to the session since the hold (the send count of the
    /// session's context), which only means something when no other send can come between that check and the approved
    /// input. The lock used to be taken after the gate, so another call of the same conversation already waiting for
    /// it sent its input between them. Held from before the gate to after the input, the check and the input are one
    /// step (the design of `partnerit-ssh`'s `SshManager::operation`, job-4lj.137; see the RDP tools'
    /// `action_for_gate`). Not taken for a call the gate will hold: GUI input is not measured, nothing is sent, and
    /// the hold needs no lock. The redemption is immediate, so the lock is held no longer than before but for that
    /// check. Bounded by [`LOCK_WAIT`].
    async fn action_for_gate<'a>(&self, s: &'a VncSession, block: &Option<Block>, approval: Option<&str>) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
        if approval.is_none() && matches!(block, Some(Block::NeedsApproval { .. })) {
            return Ok(None);
        }
        self.action(s).await.map(Some)
    }

    fn input_fail(&self, s: &VncSession, e: SessionError) -> Fail {
        match e {
            SessionError::InputPaused => Fail::new(code::BUSY, "paused", "The user took control (pause) while the input was being sent; the rest was not sent. Wait for the user."),
            SessionError::Ended(r) => {
                let why = s.tunnel.as_ref().and_then(|t| t.ended()).unwrap_or_else(|| r.message());
                Fail::new(code::NOT_AVAILABLE, "session_ended", format!("VNC session '{}' has ended ({why}).", s.name()))
            }
            other => Fail::new(code::BUSY, "input_failed", format!("The input could not be sent: {}. It is not known how much of it reached the desktop; take a screenshot before sending it again.", other.message())),
        }
    }

    // ---- connect

    /// Connects with the application's VNC client, directly (any address, not encrypted unless it is loopback) or
    /// through an SSH tunnel (`via`).
    /// The human answers the password question (and the tunnel's SSH questions) in the window; the agent never sees
    /// them.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(&self, who: &ConversationId, host: Option<&str>, port: Option<i64>, display: Option<i64>, via: Option<Via>, account: Option<&str>, name: Option<&str>) -> Result<Value, Fail> {
        let shown_host = host.unwrap_or("localhost").to_string();
        let r = self.connect_raw(who, host, port, display, via, account, name).await;
        let named = match &r {
            Ok(v) => v["session"].as_str().map(str::to_string),
            Err(f) => f.data["session"].as_str().map(str::to_string),
        };
        let sh = match named.and_then(|n| self.by_name(&n)) {
            Some(s) => self.shield(&s, who, "tmux_vnc_connect"),
            None => Shield::new(
                None,
                partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
                partnerit_secrets::Where { system: Some(shown_host.clone()), host: Some(shown_host), session: None },
                "tmux_vnc_connect",
            ),
        };
        self.done(sh, r)
    }

    /// The VNC server and its port of a connect, checked (the agent's `tmux_vnc_connect` and the person's
    /// `open_person`).
    fn checked_target(host: Option<&str>, port: Option<i64>, display: Option<i64>, via: Option<&Via>, account: Option<&str>) -> Result<Target, Fail> {
        let port = match (port, display) {
            (Some(_), Some(_)) => return Err(Fail::usage("`port` and `display` were both given, but they name the same thing: `display` N means port 5900+N, so the two could disagree and the application cannot tell which you mean. Nothing was done. Give one of them.")),
            (None, None) => VNC_PORT,
            (Some(p), None) if (1..=65535).contains(&p) => p as u16,
            (Some(p), None) => return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                "port",
                p,
                1,
                65535,
                "",
                "a TCP port number has to fit in 16 bits and 0 is not a port to connect to",
                "Ask the user for the port, give `display` instead (the display number of the VNC server), or leave both out for the default 5900.",
            ))),
            (None, Some(d)) if (0..=99).contains(&d) => VNC_PORT + d as u16,
            (None, Some(d)) => return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                "display",
                d,
                0,
                99,
                "",
                "display N is port 5900+N and displays beyond 99 are not used by VNC servers",
                "Ask the user for the display number, or give `port` instead.",
            ))),
        };
        let host = match (host, via) {
            (Some(h), _) => h,
            (None, Some(_)) => "localhost",
            (None, None) => return Err(Fail::usage(partnerit_tool_common::limits::missing("host", "the VNC server to connect to, unless `via` names the SSH host to tunnel through", "Give `host` (or `via`) and call again."))),
        };
        let target = Target::new(host, port).map_err(|e| Fail::usage(format!(
                "{}: the host is the server to connect to and has to be a DNS name or an IP address. Nothing was done. Ask the user for the host.",
                ConnectError::from(e).message()
            )))?;
        if let Some(a) = account {
            if a.is_empty() || a.len() > 104 || a.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(Fail::usage(format!(
                    "The account name '{}' is not accepted: it must not be empty, longer than 104 characters, or hold spaces or control characters. Nothing was done. Ask the user for the account name; never for the password.",
                    shown(a)
                )));
            }
        }
        Ok(target)
    }

    /// The host part of a session's name and records: the SSH host's with a tunnel, else the VNC server's.
    fn base_host(target: &Target, via: Option<&Via>) -> String {
        match via {
            Some(v) => v.target.rsplit('@').next().unwrap_or(&v.target).to_string(),
            None => target.host.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_raw(&self, who: &ConversationId, host: Option<&str>, port: Option<i64>, display: Option<i64>, via: Option<Via>, account: Option<&str>, name: Option<&str>) -> Result<Value, Fail> {
        let target = Self::checked_target(host, port, display, via.as_ref(), account)?;
        let base_host = Self::base_host(&target, via.as_ref());
        let name = match name {
            Some(n) if valid_session_name(n) => n.to_string(),
            Some(n) => return Err(Fail::usage(format!(
                "The session name '{}' is not accepted: it must be `ai-` followed by letters, digits, '-' or '_' (for example ai-web01), so that every session of the agents is recognisable. Nothing was done. Give another name, or leave `name` out to get one made from the host.",
                shown(n)
            ))),
            None => default_name(&base_host, target.port),
        };
        let gated = self.workspace_gate.of(who);
        if let Some(gate) = &gated {
            gate.before_connect(who, &far_ends(&target, via.as_ref(), account), PROTOCOL).await?;
        }
        let one = self.connect_lock.lock().await;
        // Design job-w646.1, 7.1 and the owner's decision 2 of 2026-12-15: no connection of an agent to the desktop the
        // person has open (a second, non-shared VNC connection can disconnect the person's view).
        if let Some(p) = self.person_session_to(&target, via.as_ref(), who) {
            if !self.workspace_gate.usable(who, PROTOCOL, &p.name()) {
                return Err(Fail::new(code::NOT_OWNER, "person_session_open", "The person has this desktop open themselves. NOTHING was done. Do not connect to it yourself (a second VNC connection can disconnect the person's view) and do not look for another way into it. Tell the person what you need."));
            }
            return Err(self.person_session_open(&p, who, "tmux_vnc_connect"));
        }
        if let Some(s) = self.by_name(&name) {
            if !s.ended() {
                if self.workspace_gate.of(who).is_some() && !self.workspace_gate.usable(who, PROTOCOL, &name) {
                    return Err(taken(&s, &name, who));
                }
                return Err(Fail::new(
                    code::BUSY,
                    "already_connected",
                    format!("VNC session '{name}' to {} is already connected; use it (tmux_vnc_status). To connect to another desktop of the same host, give another `name`.", s.target.label()),
                )
                .with("session", json!(name)));
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ctx = Arc::new(DesktopCtx::new(transport(), id, &name, self.settings.user_id.clone(), &base_host));
        ctx.set_actor(who);
        let c = self.client_connect(&ctx, &target, via.as_ref(), account, Some(who), &Attempt::default(), json!({})).await?;
        let session = c.session.clone();
        let s = self.add_session(ctx, &target, c.session, c.tunnel.clone(), None, Passage::opened_by(who, &self.workspace_gate));
        self.record_connected(&s, &c.connect_to, json!({}));
        if let Some(gate) = &gated {
            // No lock is held while the person decides.
            drop(one);
            self.identify(gate, &s, who).await?;
        }
        let t = self.lease(&s, who, Duration::from_secs(60))?;
        let mut notes = t.notes.clone();
        if let Err(e) = session.wait_ready(self.settings.ready_wait).await {
            notes.push(format!("NOTE: the desktop was not painted whole within {} s ({}); take a screenshot.", self.settings.ready_wait.as_secs(), e.message()));
        }
        drop(t);
        let info = session.info();
        let (w, h) = session.size();
        let mut v = json!({
            "session": s.name(), "state": "READY", "target": target.label(), "server_name": info.server_name, "desktop": format!("{w}x{h}"),
            "rfb_version": info.rfb_version, "security": info.security.as_str(), "route": s.route(), "connected_to": c.connect_to.label(),
            "encrypted": c.tunnel.is_some(),
        });
        connect_facts(&mut v, &info, c.tunnel.as_deref(), &target);
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
        Ok(v)
    }

    /// Sets the workspace gate (once). Sessions opened before it count as passed.
    pub fn set_workspace_gate(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.workspace_gate.set(gate)
    }

    /// The second question of an agent in a workspace: what the machine is. Until the answer the session is not the agent's;
    /// after a refusal, or when the call ends before the answer, it is disconnected.
    async fn identify(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<VncSession>, who: &ConversationId) -> Result<(), Fail> {
        // Nobody takes the session over while the person reads the question.
        let held = self.lease(s, who, ANSWER_LIMIT + Duration::from_secs(30))?;
        let unanswered = {
            let (me, s) = (self.me.clone(), s.clone());
            Unanswered::new(move || {
                if let (Some(m), Ok(rt)) = (me.upgrade(), tokio::runtime::Handle::try_current()) {
                    rt.spawn(async move { m.end_unjudged(&s, "the call ended before the person answered").await });
                }
            })
        };
        let r = gate.identified(who, PROTOCOL, &s.name()).await;
        unanswered.answered();
        drop(held);
        match r {
            Ok(()) => {
                s.passage.pass();
                Ok(())
            }
            Err(r) => {
                self.end_unjudged(s, "the person did not allow the host").await;
                Err(r.into())
            }
        }
    }

    async fn end_unjudged(&self, s: &Arc<VncSession>, why: &str) {
        record(&self.audit, &s.ctx, "vnc_disconnect", json!({"by": "application", "reason": why}));
        *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some(why.into());
        let _ = s.vnc.end_by_application("host_refused", why).await;
        self.cleanup(s, why).await;
    }

    /// Who a session belongs to, for the gate.
    pub fn standing(&self, name: &str) -> Option<SessionStanding> {
        let s = self.by_name(name)?;
        Some(SessionStanding {
            opener: s.passage.opener().cloned(),
            delegate: self.person_info(&s).and_then(|p| p.delegate),
            passed: s.passage.passed(),
            address: s.tunnel_view().map_or_else(|| s.target.label(), |t| t.ssh_target),
            account: None,
        })
    }

    /// The connection itself, for the agent's connect (`who`) and the person's (`None`): the tunnel of `via` (opened in
    /// that name), then the VNC client with the password question in the window. Records `vnc_connect` (with `extra`)
    /// and, on failure or when the person cancels `attempt`, `vnc_connect_failed`; nothing is left then.
    ///
    /// The owner's decision 5 of 2026-12-15 replaces the earlier "loopback or SSH tunnel only" rule: a direct connection
    /// to any address is allowed, always opened by this core (the window never connects to VNC itself), for agents and
    /// the person alike. VNC is not encrypted, and the result's facts, the record and the tool's description say so.
    async fn client_connect(&self, ctx: &Arc<DesktopCtx>, target: &Target, via: Option<&Via>, account: Option<&str>, who: Option<&ConversationId>, attempt: &Attempt, extra: Value) -> Result<Connected, Fail> {
        let tunnels = match via {
            None => None,
            Some(_) => match self.tunnels.get() {
                Some(t) => Some(t.clone()),
                None => return Err(Fail::new(code::NOT_AVAILABLE, "no_tunnel", "SSH tunnels are not available in this application, so `via` cannot be used. Tell the user; do not look for another route to the server.")),
            },
        };
        let name = ctx.name();
        let via_label = via.map(|v| format!("{}{}", v.target, v.port.map(|p| format!(":{p}")).unwrap_or_default()));
        let unencrypted = via.is_none() && !target.is_loopback();
        let mut data = json!({"target": target.label(), "via": via_label});
        if unencrypted {
            data["direct_unencrypted"] = json!(true);
        }
        if let (Value::Object(d), Value::Object(e)) = (&mut data, extra) {
            d.extend(e);
        }
        record(&self.audit, ctx, "vnc_connect", data);
        let tunnel: Option<Arc<dyn Tunnel>> = match (via, tunnels) {
            (Some(v), Some(t)) => {
                let opened = match who {
                    Some(who) => t.open(who, &v.target, v.port, &target.host, target.port, &name).await,
                    None => t.open_for_person(&v.target, v.port, &target.host, target.port, &name, attempt).await,
                };
                match opened {
                    Ok(t) => Some(Arc::from(t)),
                    Err(f) => {
                        record(&self.audit, ctx, "vnc_connect_failed", json!({"target": target.label(), "via": via_label, "reason": format!("ssh tunnel: {}", f.kind)}));
                        let msg = format!("The VNC connection to {} was not attempted: the SSH tunnel failed.\n{}", target.label(), f.message);
                        return Err(Fail { message: msg, ..f }.with("target", json!(target.label())));
                    }
                }
            }
            _ => None,
        };
        // Through a tunnel the VNC client connects to its local end: a Unix socket in the application's private
        // directory (Unix, job-rrg.3) or a port on 127.0.0.1 (Windows).
        let tunnel_end = tunnel.as_ref().map(|t| t.local_end());
        let connect_to = match &tunnel_end {
            Some(TunnelEnd::Tcp(port)) => Target::new("127.0.0.1", *port).map_err(|e| Fail::usage(ConnectError::from(e).message()))?,
            _ => target.clone(),
        };
        let mut options = self.settings.connect.clone();
        // Never from the settings: only a direct connection the core opens itself to an address that is not loopback
        // (the owner's decision 5); a tunnel's local end is loopback anyway.
        options.allow_unencrypted = unencrypted;
        let purpose = match &tunnel {
            Some(t) => format!("VNC {} through {}", target.label(), t.ssh_target()),
            None => format!("VNC {}", target.label()),
        };
        // Set when the password question was refused because no operator window is attached.
        let no_operator = Arc::new(AtomicBool::new(false));
        let creds = Creds {
            no_operator: no_operator.clone(),
            responder: self.responder.clone(),
            audit: self.audit.clone(),
            ctx: ctx.clone(),
            purpose,
            target: target.label(),
            account: account.map(str::to_string),
            via: tunnel.as_ref().map(|t| t.ssh_target()),
        };
        // The connection is a part of this future: dropping it closes the socket and its open question.
        let connecting = async {
            match &tunnel_end {
                #[cfg(unix)]
                Some(TunnelEnd::Unix(socket)) => self.vnc.connect_unix(socket, &connect_to, &options, &creds).await,
                #[cfg(not(unix))]
                Some(TunnelEnd::Unix(_)) => Err(ConnectError::Unreachable("a Unix socket tunnel on a system without Unix sockets".into())),
                _ => self.vnc.connect(&connect_to, &options, &creds).await,
            }
        };
        let connected = tokio::select! {
            biased;
            _ = attempt.cancelled() => Err(ConnectError::Cancelled),
            r = connecting => r,
        };
        match connected {
            Ok(session) => Ok(Connected { session, tunnel, connect_to }),
            Err(e) => {
                if let Some(t) = &tunnel {
                    t.close("the VNC connection through the tunnel failed").await;
                }
                if matches!(e, ConnectError::Cancelled) && no_operator.load(Ordering::SeqCst) {
                    record(&self.audit, ctx, "vnc_connect_failed", json!({"target": target.label(), "via": via_label, "reason": NO_OPERATOR_WINDOW}));
                    return Err(Fail::new(
                        code::BUSY,
                        NO_OPERATOR_WINDOW,
                        format!(
                            "VNC connection to {} failed. {}",
                            target.label(),
                            refusal_text("The server asks for a password, which only the person types, so the question was refused and the connection ended.")
                        ),
                    )
                    .with("target", json!(target.label()))
                    .with(operator::FIELD, json!("none")));
                }
                record(&self.audit, ctx, "vnc_connect_failed", json!({"target": target.label(), "via": via_label, "reason": e.message()}));
                let (c, kind) = match &e {
                    ConnectError::Cancelled => (code::BUSY, "cancelled"),
                    ConnectError::TimedOut { .. } => (code::TIMEOUT, "connect_timed_out"),
                    ConnectError::InvalidTarget(_) | ConnectError::InvalidOptions(_) => (code::USAGE, "usage"),
                    ConnectError::AuthenticationFailed { .. } | ConnectError::TooManyAttempts(_) => (code::BUSY, "authentication_failed"),
                    _ => (code::BUSY, "connect_failed"),
                };
                let advice = match &e {
                    ConnectError::Cancelled => "The user cancelled the window; do not connect again unless they ask.".to_string(),
                    ConnectError::AuthenticationFailed { .. } => "The server refused the password. Ask the user to check it and try again; never ask for the password.".to_string(),
                    ConnectError::TooManyAttempts(_) => "The server refuses further attempts for a while. Tell the user.".to_string(),
                    ConnectError::NoSupportedSecurity { .. } => "This server needs a security type the application's VNC client does not implement (for example VeNCrypt or TLS). Tell the user.".to_string(),
                    ConnectError::ForeignListener { .. } => "Tell the user which account it is and ask which VNC server they mean; do not try other ports. If they mean that one, it is reached with `via`: an SSH connection to this computer signed in as that account.".to_string(),
                    _ if tunnel.is_some() => format!("The tunnel worked, but the VNC server did not answer at {} as the SSH host sees it: check the host and the port or display with the user.", target.label()),
                    _ => "Tell the user what failed.".to_string(),
                };
                Err(Fail::new(c, kind, format!("VNC connection to {} failed: {}. {advice}", target.label(), e.message())).with("target", json!(target.label())))
            }
        }
    }

    /// A connected session joins the list (its end is watched from here on).
    fn add_session(&self, ctx: Arc<DesktopCtx>, target: &Target, session: Arc<Session>, tunnel: Option<Arc<dyn Tunnel>>, person: Option<person::PersonState>, passage: Passage) -> Arc<VncSession> {
        debug_assert!(person.is_none() || self.book.leases().person_hold(&ctx.id).is_some(), "the person's session is held before anybody can find it");
        self.observer.bind(session.id(), ctx.clone());
        let name = ctx.name();
        let s = Arc::new(VncSession {
            ctx,
            target: target.clone(),
            vnc: session,
            tunnel,
            paused: AtomicBool::new(false),
            paused_by: Mutex::new(None),
            action: tokio::sync::Mutex::new(()),
            created_ms: now_ms(),
            last_screenshot: Mutex::new(None),
            end_note: Mutex::new(None),
            tunnel_end: tokio::sync::SetOnce::new(),
            person,
            passage,
        });
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).push(s.clone());
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(&name);
        self.watch_end(&s);
        s
    }

    /// `session_opened` and `vnc_connected` (with `extra`) for a session that connected.
    fn record_connected(&self, s: &VncSession, connect_to: &Target, extra: Value) {
        let info = s.vnc.info();
        event(&self.audit, &s.ctx, Event::SessionOpened { transport: "vnc".into() });
        let mut data = json!({
            "target": s.target.label(), "connected_to": connect_to.label(), "security": info.security.as_str(), "password_truncated": info.password_truncated,
            "tunnelled": s.tunnel.is_some(), "via": s.tunnel.as_ref().map(|t| t.ssh_target()), "desktop": format!("{}x{}", info.width, info.height),
            "server_name": info.server_name, "rfb_version": info.rfb_version, "shared": info.shared,
        });
        if let (Value::Object(d), Value::Object(e)) = (&mut data, extra) {
            d.extend(e);
        }
        record(&self.audit, &s.ctx, "vnc_connected", data);
    }

    /// When the session ends (server, network, tunnel, disconnect, end of all), its tunnel and lease go.
    fn watch_end(&self, s: &Arc<VncSession>) {
        let weak = self.me.clone();
        let s2 = s.clone();
        let h = tokio::spawn(async move {
            let reason = match s2.tunnel.clone() {
                None => {
                    let r = s2.vnc.wait_ended().await.message();
                    s2.end_note.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or(r)
                }
                Some(t) => {
                    let tunnel_first = tokio::select! {
                        r = s2.vnc.wait_ended() => Err(r),
                        r = t.wait_ended() => Ok(r),
                    };
                    match tunnel_first {
                        // The tunnel ended first: the VNC connection through it is gone too.
                        Ok(why) => {
                            let _ = s2.tunnel_end.set(Some(why.clone()));
                            let _ = s2.vnc.disconnect().await;
                            why
                        }
                        // The VNC connection ended: when the tunnel ends with it (ssh exited), the tunnel is the reason.
                        Err(r) if s2.end_note.lock().unwrap_or_else(|p| p.into_inner()).is_some() => {
                            let note = s2.end_note.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_else(|| r.message());
                            let _ = s2.tunnel_end.set(None);
                            t.close(&note).await;
                            note
                        }
                        Err(r) => match tokio::time::timeout(TUNNEL_END_WAIT, t.wait_ended()).await {
                            Ok(why) => {
                                let _ = s2.tunnel_end.set(Some(why.clone()));
                                why
                            }
                            Err(_) => {
                                let _ = s2.tunnel_end.set(None);
                                t.close("the VNC session through the tunnel ended").await;
                                r.message()
                            }
                        },
                    }
                }
            };
            if let Some(m) = weak.upgrade() {
                m.cleanup(&s2, &reason).await;
            }
        });
        let mut w = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
        w.retain(|h| !h.is_finished());
        w.push(h);
    }

    /// The session leaves the list, its tunnel is closed, the lease forgotten; `vnc_ended` once, with the reason.
    async fn cleanup(&self, s: &Arc<VncSession>, reason: &str) {
        let removed = {
            let mut all = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let before = all.len();
            all.retain(|x| !Arc::ptr_eq(x, s));
            before != all.len()
        };
        if let Some(t) = &s.tunnel {
            t.close(reason).await;
        }
        if removed {
            self.ended.lock().unwrap_or_else(|p| p.into_inner()).insert(s.name(), (reason.to_string(), s.passage.opener().cloned()));
            event(&self.audit, &s.ctx, Event::SessionClosed { reason: reason.to_string() });
            record(&self.audit, &s.ctx, "vnc_ended", json!({"reason": reason, "tunnelled": s.tunnel.is_some(), "after_s": now_ms().saturating_sub(s.created_ms) / 1000}));
        }
        self.book.leases().forget(&s.id());
        self.observer.unbind(s.vnc.id());
    }

    // ---- status, sessions, release, disconnect

    /// Never takes the lease; refuses (code 10) when another conversation holds it.
    pub async fn status(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_vnc_status");
        let r = (|| {
            if let Err(e) = self.book.leases().check(&s.id(), who) {
                return Err(self.busy(&s, who, e));
            }
            let info = s.vnc.info();
            let (w, h) = s.vnc.size();
            let paused = s.paused();
            let mut v = json!({
                "session": s.name(), "state": if s.ended() { "ENDED" } else if paused { "PAUSED" } else { "READY" },
                "target": s.target.label(), "route": s.route(), "server_name": info.server_name, "desktop": format!("{w}x{h}"),
                "security": info.security.as_str(), "encrypted": s.tunnel.is_some(), "paused": paused, "control": if paused { "user" } else { "agent" },
                "lease": self.book.leases().describe(&s.id(), who).to_string(),
            });
            if let Some(r) = s.end_text() {
                v["ended"] = json!(r);
            }
            Ok(v)
        })();
        self.done(sh, r)
    }

    pub fn sessions(&self, who: &ConversationId) -> Value {
        let list: Vec<Value> = self
            .list()
            .into_iter()
            .filter(|i| self.workspace_gate.usable(who, PROTOCOL, &i.name))
            .map(|i| {
                // Design job-w646.1, 7.1: the person's session as a name, its target and how to ask, nothing else; in
                // full only for the conversation it is handed to.
                if let Some(p) = &i.person {
                    if p.delegate.as_ref() != Some(who) {
                        let host = i.target.rsplit_once(':').map(|(h, _)| h).unwrap_or(&i.target).trim_matches(['[', ']']).to_string();
                        return json!({"session": i.name, "owner": "person", "target": i.target, "host": host, "state": "HELD_BY_PERSON", "request": "session_request"});
                    }
                    return json!({"session": i.name, "owner": "person", "state": i.state, "target": i.target, "route": i.route, "server_name": i.server_name, "lease": "this conversation (handed over by the person)"});
                }
                let lease = match &i.holder {
                    None => "free".to_string(),
                    Some(h) if h == who => "this conversation".to_string(),
                    Some(h) => format!("HELD: other conversation {}, idle {}s", h.id8(), i.idle_secs),
                };
                json!({"session": i.name, "state": i.state, "target": i.target, "route": i.route, "server_name": i.server_name, "lease": lease})
            })
            .collect();
        json!({
            "sessions": list,
            "note": "Name the session in the `session` parameter when there are several. Do not use a session held by another conversation: ask the user (wait, or a takeover by the user). A session with owner \"person\" and state HELD_BY_PERSON is the person's own desktop: ask for it once with session_request and accept a refusal; never connect to its desktop yourself.",
        })
    }

    /// Every session with owner and state, for the sessions panel.
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all()
            .into_iter()
            .map(|s| {
                let holder = self.book.leases().holder(&s.id());
                let info = s.vnc.info();
                let paused_by = if s.paused() { s.paused_by.lock().unwrap_or_else(|p| p.into_inner()).clone() } else { None };
                SessionInfo {
                    name: s.name(),
                    id: s.id(),
                    key: s.ctx.session_key(),
                    target: s.target.label(),
                    route: s.route(),
                    state: if s.ended() { "ENDED" } else if s.paused() { "PAUSED" } else { "READY" },
                    idle_secs: holder.as_ref().map(|h| h.idle_secs).unwrap_or(0),
                    holder: holder.map(|h| h.holder),
                    server_name: info.server_name,
                    security: info.security.as_str(),
                    created_ms: s.created_ms,
                    paused_by: paused_by.clone().map(|p| p.0),
                    paused_since_ms: paused_by.map(|p| p.1),
                    desktop: s.vnc.size(),
                    via: s.tunnel.as_ref().map(|t| t.ssh_target()),
                    person: self.person_info(&s),
                }
            })
            .collect()
    }

    pub fn release(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        match self.book.leases().release(&s.id(), who) {
            ReleaseOutcome::Released => {
                s.ctx.set_actor(who);
                event(&self.audit, &s.ctx, Event::LeaseReleased {});
                Ok(json!({"session": s.name(), "lease": "released"}))
            }
            ReleaseOutcome::ReturnedToPerson => {
                s.ctx.set_actor(who);
                self.back_with_person(&s);
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "released", "from": who.as_str()}));
                Ok(json!({"session": s.name(), "lease": "released; the session is back with the person"}))
            }
            ReleaseOutcome::NotHolder { state } => Ok(json!({"session": s.name(), "lease": format!("not held by this conversation ({state})")})),
        }
    }

    /// Ends the session (keys released, the connection closed, the tunnel ended). Refused while another conversation
    /// holds it.
    pub async fn disconnect(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = match self.resolve(who, name) {
            Ok(s) => s,
            // Job-mltw: the session this conversation opened has already ended: the purpose of the call is met, so it is a
            // success. A name never known stays an error.
            Err(f) if f.kind == "no_session" => {
                let Some(n) = name else { return Err(f) };
                let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
                let Some(why) = ended else { return Err(f) };
                return Ok(json!({
                    "session": n, "state": "DISCONNECTED", "already_closed": true,
                    "message": format!("VNC session '{n}' was already closed ({why}); nothing more to do."),
                }));
            }
            Err(f) => return Err(f),
        };
        {
            let _t = self.lease(&s, who, Duration::ZERO)?;
        }
        // Design job-w646.1, 6.1: an agent never ends the person's connection, not even the conversation the person
        // handed it to (the others met the person's custody in the lease above).
        if s.person.is_some() {
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "vnc_person_refused", json!({"tool": "tmux_vnc_disconnect", "taken_back": false, "delegated": true}));
            return Err(Fail::new(
                code::NOT_OWNER,
                "person_session",
                format!(
                    "VNC session '{}' belongs to the person, who handed it to this conversation: an agent does not end it. NOTHING was done. When you are done, give it back with tmux_vnc_release; the person ends it.",
                    s.name()
                ),
            )
            .with("session", json!(s.name())));
        }
        let n = s.name();
        record(&self.audit, &s.ctx, "vnc_disconnect", json!({"by": "agent"}));
        *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some("disconnected by the agent".into());
        let _ = s.vnc.disconnect_by_agent().await;
        self.cleanup(&s, "disconnected by the agent").await;
        let tunnel = if s.tunnel.is_some() { " The SSH tunnel is closed too." } else { "" };
        Ok(json!({"session": n, "state": "DISCONNECTED", "message": format!("The VNC connection is closed.{tunnel} The desktop itself keeps running on the server.")}))
    }

    /// Ends every session (the end of the login, the core's stop, "end all"; `code` is the view's, `reason` its text): keys released, connections and tunnels closed. Returns how many
    /// were running.
    pub async fn end_all(&self, code: &'static str, reason: &str) -> usize {
        let all = self.all();
        for s in &all {
            *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some(reason.to_string());
        }
        let n = self.vnc.end_all(code, reason).await;
        for s in &all {
            self.cleanup(s, reason).await;
        }
        let watchers: Vec<_> = std::mem::take(&mut *self.watchers.lock().unwrap_or_else(|p| p.into_inner()));
        for h in watchers {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
        n
    }

    // ---- screen

    /// The desktop with the coordinate grid as a PNG (returned beside the text, never written to disk), optionally
    /// cut to `region` at full resolution.
    pub async fn screenshot(&self, who: &ConversationId, name: Option<&str>, region: Option<Region>, grid: bool) -> Result<(Value, partnerit_mcp::ToolImage), Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_vnc_screenshot");
        let mut image = None;
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.connected(&s)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let mut chosen = None;
            let f = s
                .vnc
                .frame_of(|w, h| {
                    let (r, large) = shown_part(region, w, h)?;
                    chosen = Some((u32::from(w), u32::from(h), r, large));
                    // Inside the desktop, so every number fits.
                    Ok::<Part, String>(Part { x: r.x as u16, y: r.y as u16, width: r.width as u16, height: r.height as u16 })
                })
                .map_err(Fail::usage)?;
            let (w, h, r, large) = chosen.expect("a part was chosen");
            let bytes = grid::screenshot_of_part(w, h, r, f.rgba, grid).map_err(Fail::usage)?;
            let fmt = bytes.format.clone();
            image = Some(partnerit_mcp::ToolImage { data: bytes.data, mime_type: bytes.mime_type.into() });
            *s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            let mut v = json!({
                "session": s.name(), "desktop": format!("{w}x{h}"), "image": format!("{}x{} {fmt}", r.width, r.height),
                "region": if region.is_some() { json!(r.to_string()) } else { Value::Null },
                "grid_step": if grid { json!(grid::GRID_STEP) } else { Value::Null },
                "control": if s.paused() { "user (paused)" } else { "agent" },
                "how_to_read": if grid { "Red lines every 100 px, labelled with their desktop coordinate (x at the top, y at the left; in a cut region they keep the desktop's coordinates). Click coordinates are desktop pixels. The mouse pointer is not drawn." } else { "No grid. The mouse pointer is not drawn." },
            });
            if let Some(l) = large {
                v["large_picture"] = json!(l);
            }
            if !t.notes.is_empty() {
                v["notes"] = json!(t.notes);
            }
            Ok(v)
        }
        .await;
        let r = self.done(sh, r)?;
        Ok((r, image.unwrap_or_else(|| partnerit_mcp::ToolImage::png(Vec::new()))))
    }

    fn check_xy(s: &VncSession, x: i64, y: i64) -> Result<(u16, u16), Fail> {
        let (w, h) = s.vnc.size();
        if x < 0 || y < 0 || x >= i64::from(w) || y >= i64::from(h) {
            return Err(partnerit_desktop_tools::tool::outside_desktop(w, h, x, y));
        }
        Ok((x as u16, y as u16))
    }

    /// The common path of every input tool: lease, connected, not paused, the guard and the approval gate, one action
    /// at a time, then the input. Counts the input for the approvals' marker.
    #[allow(clippy::too_many_arguments)]
    async fn input<F, Fut>(&self, who: &ConversationId, name: Option<&str>, tool: &'static str, field: &str, intent: Intent, approval: Option<&str>, send: F) -> Result<Value, Fail>
    where
        F: FnOnce(Arc<VncSession>, u64) -> Fut,
        Fut: Future<Output = Result<Value, SessionError>>,
    {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, match tool {
            "move" => "tmux_vnc_move",
            "click" => "tmux_vnc_click",
            "scroll" => "tmux_vnc_scroll",
            "type" => "tmux_vnc_type",
            _ => "tmux_vnc_key",
        });
        let watch = || partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, &format!("tmux_vnc_{tool}"), field, &intent.secret_text(&s.ctx), approval, ANY_SHELL);
        let mut secret = watch();
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.connected(&s)?;
            self.not_paused(&s)?;
            // The lock before the gate, so that its check and the input are one step (job-jxay).
            let mut judged = intent.judge(&s.ctx);
            let mut g = self.action_for_gate(&s, &judged.block, approval).await?;
            // The human or another conversation may have the desktop now, and the call before this one may have left a line
            // this one completes.
            self.still(&s, who)?;
            self.not_paused(&s)?;
            if g.is_some() {
                judged = intent.judge(&s.ctx);
                if secret.is_none() {
                    secret = watch();
                }
                if approval.is_none() && matches!(judged.block, Some(Block::NeedsApproval { .. })) {
                    g = None;
                }
            }
            let turn = s.vnc.turn();
            let Judged { block, text } = judged;
            let call = GateCall { transport: transport(), ctx: &s.ctx, who, tool, field, text: &text, sent: Some(intent.sent()), approval, what: "typed or clicked", shells: ANY_SHELL, secret: secret.as_ref(), menu: None };
            let age = s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()).map(|t| t.elapsed().as_secs());
            self.gate.gui(&self.audit, &call, block, || s.paused(), Some(s.server()), age, &mut sh).await?;
            // Only reached without a lock when the gate let a call through that `action_for_gate` expected it to hold,
            // which it does not do; taken here then, as before.
            let _g = match g {
                Some(g) => g,
                None => self.action(&s).await?,
            };
            let sending = intent.sending_all(&s.ctx, approval.map(|_| text.as_str()));
            s.ctx.note_send();
            if let Some(w) = &secret {
                w.ran();
            }
            let mut v = send(s.clone(), turn).await.map_err(|e| self.input_fail(&s, e))?;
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

    pub async fn move_to(&self, who: &ConversationId, name: Option<&str>, x: i64, y: i64) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let (x, y) = Self::check_xy(&s, x, y)?;
        self.input(who, Some(&s.name()), "move", "coordinates", Intent::plain("", None), None, move |s, turn| async move {
            let hand = s.vnc.hand(turn);
            hand.mouse_move(x, y).await?;
            Ok(json!({"moved_to": [x, y]}))
        })
        .await
    }

    /// Move, 150 ms, click (left, right, middle or double). A `label` is checked by the guard.
    #[allow(clippy::too_many_arguments)]
    pub async fn click(&self, who: &ConversationId, name: Option<&str>, x: i64, y: i64, button: &str, label: Option<&str>, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let (x, y) = Self::check_xy(&s, x, y)?;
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
        self.input(who, Some(&s.name()), "click", "label", Intent::click(&text, block), approval, move |s, turn| async move {
            let hand = s.vnc.hand(turn);
            hand.mouse_move(x, y).await?;
            tokio::time::sleep(Duration::from_millis(150)).await;
            hand.click(btn, x, y).await?;
            if double {
                hand.click(btn, x, y).await?;
            }
            Ok(json!({"clicked": [x, y], "button": if double { "double" } else { button }}))
        })
        .await
    }

    /// Move, jiggle by one pixel, then `clicks` wheel notches 60 ms apart (as the RDP tools).
    pub async fn scroll(&self, who: &ConversationId, name: Option<&str>, x: i64, y: i64, up: bool, clicks: i64) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let (x, y) = Self::check_xy(&s, x, y)?;
        if !(1..=99).contains(&clicks) {
            return Err(partnerit_desktop_tools::tool::bad_clicks(clicks));
        }
        let (w, h) = s.vnc.size();
        self.input(who, Some(&s.name()), "scroll", "coordinates", Intent::plain("", None), None, move |s, turn| async move {
            let hand = s.vnc.hand(turn);
            hand.mouse_move(x, y).await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            hand.mouse_move((x + 1).min(w - 1), (y + 1).min(h - 1)).await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            hand.mouse_move(x, y).await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            for i in 0..clicks {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
                hand.wheel(if up { 120 } else { -120 }).await?;
            }
            Ok(json!({"scrolled": if up { "up" } else { "down" }, "at": [x, y], "clicks": clicks}))
        })
        .await
    }

    /// Types text by keysym (independent of the desktop's keyboard layout for Latin-1 and Unicode characters). Checked
    /// as a POSIX and a PowerShell command line; only its length is recorded.
    pub async fn type_text(&self, who: &ConversationId, name: Option<&str>, text: &str, approval: Option<&str>) -> Result<Value, Fail> {
        if text.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_text());
        }
        // Before the gate, so an approved text cannot fail afterwards.
        if let Some(c) = text.chars().find(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r')) {
            return Err(Fail::usage(format!(
                "`text` holds a control character (U+{:04X}) that cannot be typed as text: it would be sent as a key press and not as a character. Nothing was typed. Type the text without it and press keys with tmux_vnc_key.",
                c as u32
            )));
        }
        let owned = text.to_string();
        let n = text.chars().count();
        self.input(who, name, "type", "text", Intent::text(text, ANY_SHELL, guard::decide_typed_any), approval, move |s, turn| async move {
            s.vnc.hand(turn).type_text(&owned).await?;
            Ok(json!({"typed_characters": n}))
        })
        .await
    }

    /// Key names from the closed list, pressed in order; `alt+F4`, `ctrl+alt+Delete` and `super+l` need the user's
    /// approval.
    pub async fn key(&self, who: &ConversationId, name: Option<&str>, names: &[String], approval: Option<&str>) -> Result<Value, Fail> {
        if names.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_keys(&partnerit_desktop_tools::keys::accepted()));
        }
        let combos = names.iter().map(|k| keys::parse(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?;
        let intent = Intent::keys(names, &names.iter().map(|k| keys::read(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?, ANY_SHELL, guard::decide_typed_any);
        let list = names.to_vec();
        self.input(who, name, "key", "keys", intent, approval, move |s, turn| async move {
            let hand = s.vnc.hand(turn);
            for c in &combos {
                hand.key_combo(c).await?;
            }
            Ok(json!({"keys": list}))
        })
        .await
    }

    // ---- pause

    /// The user takes over: every key is released, input tools refuse until the user resumes. Needs no lease.
    pub async fn pause(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_foreign_person(&s, who, "tmux_vnc_pause")?;
        if !s.paused.swap(true, Ordering::SeqCst) {
            *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some(("agent".to_string(), now_ms()));
        }
        let released = s.vnc.pause_input().await;
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "vnc_paused", json!({"by": "agent"}));
        let mut v = json!({
            "session": s.name(), "state": "PAUSED", "control": "user",
            "message": "The agent is paused: the user controls the desktop in the application's view. Input tools refuse until the user hands control back; only the user can resume.",
        });
        if let Err(e) = released {
            v["note"] = json!(format!("Releasing the keys failed: {}", e.message()));
        }
        Ok(v)
    }

    /// The agent cannot take control back from the user.
    pub fn resume(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_foreign_person(&s, who, "tmux_vnc_resume")?;
        if s.paused() {
            return Err(Fail::new(
                code::BUSY,
                "paused_by_user",
                "The user has control (the agent was paused): nothing changed. Wait until the user hands control back in the application; do not resume for them.",
            )
            .with("session", json!(s.name()))
            // Waiting for the user, not a failure (job-mltw).
            .pending(format!("NOT RESUMED — the user still has control of session '{}'.", s.name()), None));
        }
        Ok(json!({"session": s.name(), "state": "READY", "control": "agent", "message": "The session is not paused; nothing to resume."}))
    }

    /// The user hands control back (the window's button; the test driver plays the user).
    pub fn resume_by_user(&self, name: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if !s.paused.swap(false, Ordering::SeqCst) {
            return false;
        }
        s.vnc.resume_input();
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "vnc_resumed", json!({"by": "user"}));
        true
    }

    /// The user takes the desktop in the window (the counterpart of the RDP manager's `pause_by_user`): the agents'
    /// input is refused until [`VncManager::resume_by_user`], keys the client holds are released. `by` is the user's
    /// label, kept for the sessions panel. False when there is no such session or it was already paused (then nothing
    /// changes, also not who paused it).
    pub async fn pause_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if s.paused.swap(true, Ordering::SeqCst) {
            return false;
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some((by.to_string(), now_ms()));
        let released = s.vnc.pause_input().await;
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "vnc_paused", json!({"by": "user", "user": by, "keys_released": released.is_ok()}));
        true
    }

    /// The user's mouse and keyboard from the window's view. Only while the agents are paused; otherwise refused with
    /// `not_paused` and nothing is sent. Counts as input sent to the session, so an approval held before it can no
    /// longer be redeemed. Not recorded in the audit log: what the user types may be a password.
    pub async fn user_input(&self, name: &str, events: &[partnerit_vnc::InputEvent]) -> Result<(), Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no VNC session '{}'.", shown(name))));
        };
        // The person's own session: while the person holds it (or has paused the agent it was handed to), under the
        // lock the hand-over's first step takes (job-w646.5).
        let _person = self.user_may_act(&s, "input").await?;
        if events.is_empty() {
            return Ok(());
        }
        // A pointer that only passes over the desktop changes no line.
        if events.iter().all(|e| matches!(e, partnerit_vnc::InputEvent::MouseMove { .. })) {
            s.ctx.note_send();
        } else {
            s.ctx.note_person_input();
        }
        s.vnc.input_from_user(events).await.map_err(|e| self.input_fail(&s, e))
    }

    /// The person's clipboard text for the session, from the window. Only while the agents are paused, like input
    /// (`not_paused`); the text passes secret detection first (`clipboard_secret`, an incident and an audit record
    /// with the rule). The cut text of RFB is Latin-1: characters above ASCII go as `?` (their count is returned).
    /// The audit record carries the length, never the text.
    pub async fn user_clipboard_set(&self, name: &str, text: &str) -> Result<usize, Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no VNC session '{}'.", shown(name))));
        };
        let _person = self.user_may_act(&s, "the clipboard").await?;
        if let Err(rule) = partnerit_desktop_tools::clipboard::check_to_session(&self.audit, &self.incidents, &s.ctx, text, guard::ANY_SHELL) {
            return Err(Fail::new(code::BLOCKED, "clipboard_secret", format!("The clipboard text holds a secret (rule {rule}); nothing was sent.")).with("rule", json!(rule)));
        }
        s.ctx.note_send();
        s.vnc.set_clipboard_text(text).await.map(|sent| sent.replaced).map_err(clipboard_fail)
    }

    /// The text the session last copied, for the person's window; `None` when it has not copied text. Recorded by its
    /// length.
    pub fn user_clipboard_get(&self, name: &str) -> Result<Option<String>, Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no VNC session '{}'.", shown(name))));
        };
        let text = s.vnc.clipboard_text().map_err(clipboard_fail)?.map(|c| c.text);
        partnerit_desktop_tools::clipboard::record_from_session(&self.audit, &s.ctx, text.as_ref().map(|t| t.chars().count()).unwrap_or(0));
        Ok(text)
    }

    /// The user ends the session from the window, whoever holds it (the page asks for confirmation first): keys
    /// released, the connection closed, the tunnel ended, the lease forgotten. False when there is no such session.
    pub async fn disconnect_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        match &s.person {
            // The person's own session: the record names the person, not the conversation it was last handed to.
            Some(_) => record_with(&self.audit, &s.ctx.user_context(), &s.name(), "vnc_disconnect", json!({"by": "user", "user": by, "opened_by": "user"})),
            None => record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "vnc_disconnect", json!({"by": "user", "user": by})),
        }
        *s.end_note.lock().unwrap_or_else(|p| p.into_inner()) = Some("disconnected by the user".into());
        let _ = s.vnc.disconnect().await;
        self.cleanup(&s, "disconnected by the user").await;
        true
    }
}

/// This manager's protocol, as the workspace gate names it.
const PROTOCOL: &str = "vnc";

/// The machines a connect reaches, for one question: the VNC server, and the SSH host of the tunnel before it. Behind a
/// tunnel `localhost` is the SSH host itself.
fn far_ends(target: &Target, via: Option<&Via>, account: Option<&str>) -> Vec<Address> {
    let server = Address::new(target.label(), account);
    let Some(v) = via else { return vec![server] };
    let (user, host) = v.target.rsplit_once('@').map_or((None, v.target.as_str()), |(u, h)| (Some(u), h));
    let ssh = Address::new(host, user);
    if target.is_loopback() {
        vec![ssh]
    } else {
        vec![ssh, server]
    }
}

/// The name of a session that an agent in a workspace may not use.
fn taken(s: &VncSession, name: &str, who: &ConversationId) -> Fail {
    let text = if s.passage.opener() == Some(who) {
        "You are already connecting to this desktop in another call, which waits for the person. Wait for its result.".to_string()
    } else {
        format!("The session name '{name}' is taken. Give another `name`.")
    };
    Fail::new(code::BUSY, "name_taken", text)
}

/// What the connection told, as facts for the agent: no authentication, the 8-character limit of VNC passwords, the
/// encryption of the route.
fn connect_facts(v: &mut Value, info: &ConnectInfo, tunnel: Option<&dyn Tunnel>, target: &Target) {
    let mut facts = Vec::new();
    match info.security {
        Security::None => facts.push("The server asked for no password: anyone who can reach its port has this desktop.".to_string()),
        Security::VncAuth => {
            v["password_truncated"] = json!(info.password_truncated);
            if info.password_truncated {
                facts.push("The password the user typed is longer than 8 characters; classic VNC authentication uses only its first 8. That is how VNC works, not an error.".to_string());
            }
        }
        Security::AppleArd => {}
    }
    match tunnel {
        None if target.is_loopback() => facts.push("Direct connection on this machine's loopback; VNC itself is not encrypted.".to_string()),
        None => facts.push(format!(
            "Direct connection from this machine to {}: VNC is NOT encrypted, so the desktop and every key typed cross the network readable, and its password check is weak. Do not type secrets; prefer an SSH tunnel (`via`) when the host has SSH.",
            target.label()
        )),
        Some(t) => {
            v["tunnel"] = json!({"ssh": t.ssh_target(), "remote": t.remote(), "local": t.local_end().to_string(), "host_fingerprints": t.host_fingerprints()});
            facts.push(format!("The connection runs through an SSH tunnel to {} (encrypted between this machine and the SSH host; from there to {} it is plain VNC).", t.ssh_target(), t.remote()));
        }
    }
    v["facts"] = json!(facts);
}

/// The credential source of one connect: the password from the responder.
struct Creds {
    no_operator: Arc<AtomicBool>,
    responder: Arc<dyn VncResponder>,
    audit: Arc<Writer>,
    ctx: Arc<DesktopCtx>,
    purpose: String,
    target: String,
    account: Option<String>,
    via: Option<String>,
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for Creds {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture {
        let kind = request.kind;
        let fut = self.responder.password(PasswordRequest {
            session: self.ctx.name(),
            purpose: self.purpose.clone(),
            target: self.target.clone(),
            kind,
            account: self.account.clone(),
            via: self.via.clone(),
        });
        let audit = self.audit.clone();
        let ctx = self.ctx.clone();
        let username = if kind == CredentialKind::AppleAccount { self.account.clone() } else { None };
        let kind_name = if kind == CredentialKind::AppleAccount { "apple_account" } else { "password" };
        let responder = self.responder.clone();
        let no_operator = self.no_operator.clone();
        Box::pin(async move {
            match fut.await {
                PasswordAnswer::Password(password) => {
                    record(&audit, &ctx, "vnc_password_prompt", json!({"kind": kind_name, "outcome": "provided"}));
                    CredentialAnswer::Provided(Credentials { username, password })
                }
                PasswordAnswer::Cancel => {
                    // Without a window the cancel is the responder's refusal, not the human's choice.
                    let outcome = if responder.operator_attached() {
                        "cancelled"
                    } else {
                        no_operator.store(true, Ordering::SeqCst);
                        NO_OPERATOR_WINDOW
                    };
                    record(&audit, &ctx, "vnc_password_prompt", json!({"kind": kind_name, "outcome": outcome}));
                    CredentialAnswer::Cancel
                }
            }
        })
    }
}

/// The session observer: a desktop size change as `vnc_resized`. The connect and the end are written by the manager,
/// which knows the tunnel and the reason.
struct Observer {
    audit: Arc<Writer>,
    bound: Mutex<HashMap<u64, Arc<DesktopCtx>>>,
}

impl Observer {
    fn bind(&self, id: u64, ctx: Arc<DesktopCtx>) {
        self.bound.lock().unwrap_or_else(|p| p.into_inner()).insert(id, ctx);
    }

    fn unbind(&self, id: u64) {
        self.bound.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
    }
}

impl partnerit_vnc::SessionObserver for Observer {
    fn event(&self, session: u64, e: &partnerit_vnc::Event) {
        if let partnerit_vnc::Event::Resized { width, height } = e {
            let ctx = self.bound.lock().unwrap_or_else(|p| p.into_inner()).get(&session).cloned();
            if let Some(c) = ctx {
                record_from_server(&self.audit, &c, "vnc_resized", json!({"desktop": format!("{width}x{height}")}));
            }
        }
    }
}

/// A clipboard operation of the session that failed: its own message, never the text.
fn clipboard_fail(e: partnerit_vnc::SessionError) -> Fail {
    match e {
        partnerit_vnc::SessionError::TooLarge { limit } => Fail::new(code::USAGE, "too_large", format!("The clipboard text is larger than the limit of {limit} bytes: a larger text would not fit the clipboard channel of the session. Nothing was copied. Send a shorter text, or type it in parts with tmux_vnc_type.")).with("limit", json!(limit)),
        other => Fail::new(code::BUSY, "clipboard_failed", format!("The clipboard could not be used: {}. Nothing was copied. Take a screenshot to see the state of the desktop before you try again.", other.message())),
    }
}

#[cfg(test)]
mod gate_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_target_names_the_argument_the_limit_and_the_reason() {
        let m = VncManager::checked_target(Some("srv.example.test"), Some(70000), None, None, None).unwrap_err().message;
        assert!(m.contains("`port` is 70000") && m.contains("1 to 65535") && m.contains("16 bits") && m.contains("Nothing was done"), "{m}");
        let m = VncManager::checked_target(Some("srv.example.test"), None, Some(120), None, None).unwrap_err().message;
        assert!(m.contains("`display` is 120") && m.contains("0 to 99") && m.contains("5900+N"), "{m}");
        let m = VncManager::checked_target(Some("srv.example.test"), Some(5901), Some(1), None, None).unwrap_err().message;
        assert!(m.contains("both given") && m.contains("could disagree") && m.contains("Give one of them"), "{m}");
        let m = VncManager::checked_target(None, None, None, None, None).unwrap_err().message;
        assert!(m.contains("`host` is required") && m.contains("Nothing was done"), "{m}");
    }

    #[test]
    fn names() {
        assert_eq!(default_name("127.0.0.1", 5901), "ai-127-0-0-1-vnc-5901");
        assert_eq!(default_name("srv.example.com", 5900), "ai-srv-vnc-5900");
        assert_eq!(default_name("::1", 5902), "ai---1-vnc-5902");
        assert!(valid_session_name(&default_name("127.0.0.1", 5901)));
    }
}

#[cfg(test)]
mod large_picture_tests {
    use super::{grid, large_picture, shown_part, Region};

    #[test]
    fn the_part_that_is_shown_is_chosen_by_its_own_size() {
        assert!(shown_part(None, 8192, 8192).unwrap_err().contains("8192x8192"));
        let part = Region { x: 8100, y: 0, width: 200, height: 100 };
        assert_eq!(shown_part(Some(part), 8192, 8192), Ok((Region { width: 92, ..part }, None)));
        assert!(shown_part(Some(part), 1024, 768).unwrap_err().contains("outside"));
        assert_eq!(shown_part(None, 1024, 768).unwrap().0, Region { x: 0, y: 0, width: 1024, height: 768 });
    }

    #[test]
    fn a_large_desktop_is_shown_with_a_hint_and_its_regions_keep_the_desktop_s_coordinates() {
        let r = |width, height| Region { x: 0, y: 0, width, height };
        assert_eq!(large_picture(r(3840, 2160)), Ok(None));
        for (w, h) in [(5120, 2880), (7680, 2160), (8000, 8000)] {
            assert!(large_picture(r(w, h)).unwrap().unwrap().contains("region"), "{w}x{h}");
        }
        assert!(large_picture(r(8192, 4320)).unwrap_err().contains("8192x4320"));
        assert_eq!(large_picture(Region { x: 8000, y: 100, width: 192, height: 200 }), Ok(None));
        // A 5K desktop as a whole and its last corner: not scaled, and within the limit of a tool's result.
        let rgba = vec![200u8; 5120 * 2880 * 4];
        let (_, all) = grid::screenshot(5120, 2880, rgba.clone(), None, true).unwrap();
        assert_eq!((all.width, all.height), (5120, 2880));
        let corner = Region { x: 4900, y: 2700, width: 400, height: 400 };
        let (_, cut) = grid::screenshot(5120, 2880, rgba, Some(corner), true).unwrap();
        assert_eq!((cut.x, cut.y, cut.width, cut.height), (4900, 2700, 220, 180));
    }
}
