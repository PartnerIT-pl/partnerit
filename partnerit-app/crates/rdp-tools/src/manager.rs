//! RDP sessions of agents: port of `rdp.sh` (`cmd_connect`, `cmd_status`, `cmd_sessions`, `cmd_release`,
//! `cmd_takeover`, `cmd_screenshot`, `cmd_move`, `cmd_scroll`, `cmd_click`, `cmd_type`, `cmd_key`, `cmd_exec`,
//! `cmd_agent`, `cmd_read`, `cmd_put`, `cmd_log`, `cmd_pause`, `cmd_resume`, `display_teardown`, the lease functions)
//! on the application's own RDP client (`partnerit-rdp`).
//!
//! Deliberate differences from the original, each also noted where it happens:
//! - No Xvnc screen, no `xfreerdp`, no `xdotool`: the client is in the application, the screen is its frame buffer,
//!   and input goes as RDP input events. There is no screen-guard process: the session's end is reported by `partnerit-rdp`
//!   and handled at once (directory removed, lease forgotten).
//! - The human answers the certificate question and the password in the application's window ([`RdpResponder`]);
//!   the password goes from there to the RDP client only. `connect` has no password parameter.
//! - The drive is a private directory per session (mode 0700) that the application creates at connect and removes
//!   with everything in it when the session ends, the PowerShell log included (the original kept the share's
//!   directory and the log).
//! - A takeover of another conversation's active lease is the user's action in the application
//!   ([`RdpManager::takeover`]); no tool does it, as in the SSH tools. Likewise only the user lifts a pause
//!   ([`RdpManager::resume_by_user`]; the original's `resume --czlowiek`). The user's own pause, mouse and keyboard
//!   and disconnect come from the window's view and sessions panel ([`RdpManager::pause_by_user`],
//!   [`RdpManager::user_input`], [`RdpManager::disconnect_by_user`]); the original's viewer (`vncviewer` on the Xvnc
//!   screen) was view-only until `pause`, and so is the window's view.
//! - No `--force`: the user's approval through the approval gate replaces it (`approval`), as in the SSH tools.
//! - `exec --okno` (typing a launcher into the active console) is not ported: the worker is the only way; `view`,
//!   `display`, `targets`, `defaults` and `stop` belong to the window.
//! - The session name is `ai-<first label of the host>` (plus `-<port>` when it is not 3389) or the caller's name; the
//!   original renamed the screen to the computer name after login. The computer name is in the result instead.
//! - Concurrent calls of one conversation keep the longest lease reservation (as the SSH tools); one action at a time
//!   per session (the original's `flock` on `.lock-rdp-N`, [`LOCK_WAIT`]).
//! - Exit codes are the original's: 2 no session or no worker, 3 usage, 4 busy or paused, 5 time limit, 6 blocked,
//!   10 held by another conversation ([`code`]).

use partnerit_tool_common::attempt::Attempt;
use crate::audit::{event, record, record_with, AuditObserver, RdpCtx};
use crate::grid::{self, Region};
use crate::guard::{self, Block};
use crate::keys;
use crate::powershell::{self, By, Job, Kind, Lost, PowerShell, Side};
use crate::worker::{self, Share, StartStep, WorkerStart, WorkerState};
use partnerit_approvals::operator::{self, refusal_text, NO_OPERATOR_WINDOW};
use partnerit_approvals::Approvals;
use partnerit_audit::{Event, Writer};
use partnerit_desktop_tools::gate::{Gate, GateCall, SecretCall};
use partnerit_desktop_tools::guard::POWERSHELL;
use partnerit_desktop_tools::lease::{LeaseBook, Ticket};
use partnerit_desktop_tools::line::{Intent, Judged};
use partnerit_desktop_tools::shield::{cut_redacted, Shield, SinkSlot};
use partnerit_desktop_tools::{shown, valid_session_name, Transport};
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::{DesktopState, ExecError, ExecOutput, Executors, HoldItem, PosixExecutor, PowerShellExecutor};
use partnerit_identity::ConversationId;
use partnerit_lease::{Consent, LeaseError, ReleaseOutcome};
use partnerit_rdp::entra::authority::is_user_name;
use partnerit_rdp::entra::{Device, EntraAnswer, EntraError, EntraRequest, EntraTarget};
use partnerit_rdp::{
    AuthEvidence, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials, DriveOptions,
    DriveStatus, Fingerprint, KnownDevice, KnownHostsFile, MouseButton, Secret, Session, SessionError, Target, TextMode, TrustAnswer, TrustDecision, TrustFuture,
    TrustQuestion,
};
use partnerit_secrets::IncidentSink;
use serde_json::{json, Value};
use partnerit_tool_common::workspace::{Address, GateSlot, Passage, SessionStanding, Unanswered, WorkspaceGate, ANSWER_LIMIT};
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

mod person;
mod powershell_window;
pub use person::{PersonInfo, PersonOpen, PersonOpened};

/// The exit codes and the error of the tools, in `partnerit-desktop-tools` since work package 3.2 (shared with the VNC tools).
pub use partnerit_desktop_tools::{code, Fail};

/// Longest wait for another action on the same session (`AI_RDP_LOCK_WAIT`, 180 s).
pub const LOCK_WAIT: Duration = Duration::from_secs(180);
/// Longest output of `exec` and `read` returned to the agent.
pub const MAX_OUTPUT_BYTES: usize = 200_000;
/// Largest file `put` writes and `read` reads.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Longest `exec` time limit, seconds.
pub const MAX_EXEC_SECS: u64 = 3600;
/// Default RDP port.
pub const RDP_PORT: u16 = partnerit_rdp::DEFAULT_PORT;

fn valid_account(a: &str) -> bool {
    !a.is_empty() && a.len() <= 104 && a.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 255 && d.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && d.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

/// The session name from the target (`ai-<first label>` or the address with dashes, plus the port when not 3389).
pub fn default_name(target: &Target) -> String {
    let h = &target.host;
    let base = if h.contains(':') || h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        h.replace(['.', ':', '[', ']'], "-")
    } else {
        h.split('.').next().unwrap_or(h).to_string()
    };
    let base: String = base.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if target.port == RDP_PORT {
        format!("ai-{base}")
    } else {
        format!("ai-{base}-{}", target.port)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The human's answers

/// The certificate question for the window.
#[derive(Debug, Clone)]
pub struct CertificateRequest {
    pub session: String,
    /// What the connection is for, for example `RDP tester@127.0.0.1:3389`.
    pub purpose: String,
    pub question: TrustQuestion,
}

/// The password question for the window. The account is the one the agent named; the window may show it but the
/// answer is only the password.
#[derive(Debug, Clone)]
pub struct PasswordRequest {
    pub session: String,
    pub purpose: String,
    pub account: String,
    pub domain: Option<String>,
    /// The certificate of the server the password will go to.
    pub fingerprint: Fingerprint,
    pub server_name: Option<String>,
}

/// The human's answer to the password question (`partnerit_desktop_tools::PasswordAnswer`, shared with the VNC tools).
pub type PasswordAnswer = partnerit_desktop_tools::PasswordAnswer<Secret>;

pub type PasswordFuture = partnerit_desktop_tools::PasswordFuture<Secret>;

/// The question to sign in with a Microsoft Entra account, for the window (`partnerit_rdp::entra`): instead of the
/// password question, and like it only for the person. Neither the agent nor a tool can answer it or see the answer.
#[derive(Debug, Clone)]
pub struct EntraSignInRequest {
    pub session: String,
    pub purpose: String,
    pub request: EntraRequest,
}

pub type EntraFuture = partnerit_rdp::entra::EntraFuture;

/// Whoever answers the connection's questions: the application's window, or the test driver's script. Shaped like
/// `partnerit-ssh`'s `PromptResponder`.
pub trait RdpResponder: Send + Sync {
    /// An unknown or changed certificate. Dropped when the connection attempt ends first.
    fn certificate(&self, req: CertificateRequest) -> TrustFuture;
    /// The account's password.
    fn password(&self, req: PasswordRequest) -> PasswordFuture;
    /// The sign-in with a Microsoft Entra account. A responder that cannot show Microsoft's page cancels it.
    fn entra(&self, _req: EntraSignInRequest) -> EntraFuture {
        Box::pin(async { EntraAnswer::Cancel })
    }
    /// Whether an operator window is attached. Without one the responder answers every question at once with a cancel
    /// and records the refused step; the connect then fails with `no_operator_window`, not as the human's cancel.
    fn operator_attached(&self) -> bool {
        true
    }
}

/// Settings of the RDP layer. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct RdpSettings {
    /// Idle time after which another conversation may take a session (`SESJA_WYGASA_PO`, 120 s).
    pub lease_ttl: Duration,
    /// Connection options; the drive is set per session.
    pub connect: ConnectOptions,
    /// The parent of the per-session drive directories (created with mode 0700).
    pub drive_root: PathBuf,
    /// The known certificates (host:port and fingerprint).
    pub known_hosts: PathBuf,
    /// How the worker is started after a connect and by `tmux_rdp_worker start`.
    pub worker: WorkerStart,
    /// After the desktop is ready, before the worker's start keys (the original's `sleep 6`: a new session ignores
    /// typing for a few seconds, spike pitfall 5).
    pub worker_settle: Duration,
    /// Longest wait for the first heartbeat after the start keys (`worker_start 20`; `agent start` waits 25).
    pub worker_wait: Duration,
    /// Longest wait for a usable session after the connect (logged on, drive answered).
    pub ready_wait: Duration,
    /// Default `exec` time limit (`AI_RDP_TIMEOUT`, 60 s).
    pub exec_timeout: Duration,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
}

impl RdpSettings {
    pub fn new(drive_root: impl Into<PathBuf>, known_hosts: impl Into<PathBuf>) -> RdpSettings {
        RdpSettings {
            lease_ttl: partnerit_lease::DEFAULT_TTL,
            connect: ConnectOptions::default(),
            drive_root: drive_root.into(),
            known_hosts: known_hosts.into(),
            worker: WorkerStart::WindowsRun,
            worker_settle: Duration::from_secs(6),
            worker_wait: Duration::from_secs(20),
            ready_wait: Duration::from_secs(30),
            exec_timeout: Duration::from_secs(60),
            user_id: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions

/// One RDP session of the agents.
pub struct RdpSession {
    pub(crate) ctx: Arc<RdpCtx>,
    pub target: Target,
    pub account: String,
    pub domain: Option<String>,
    pub(crate) rdp: Arc<Session>,
    pub(crate) share: Share,
    /// The worker as the window sees it, and every job for it (`crate::powershell`).
    pub(crate) ps: PowerShell,
    paused: AtomicBool,
    /// Who paused the agents (`agent`, or the user's label from the window) and when (ms since the epoch).
    paused_by: Mutex<Option<(String, u64)>>,
    action: tokio::sync::Mutex<()>,
    created_ms: u64,
    ps_log: String,
    last_screenshot: Mutex<Option<Instant>>,
    /// The person's part of a session the person opened from the window (job-w646.5); `None` for an agent's session.
    pub(crate) person: Option<person::PersonState>,
    /// Who opened it, and whether the workspace gate let its opener have it.
    passage: Passage,
}

impl RdpSession {
    pub fn name(&self) -> String {
        self.ctx.name()
    }

    pub fn id(&self) -> u64 {
        self.ctx.id
    }

    /// The `partnerit-rdp` session (for the window's view, a later package).
    pub fn rdp(&self) -> &Arc<Session> {
        &self.rdp
    }

    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// The per-session drive directory.
    pub fn drive_dir(&self) -> &std::path::Path {
        &self.share.dir
    }

    pub fn ps_log_name(&self) -> &str {
        &self.ps_log
    }

    /// The registry host the person opened the session from, when the server's certificate is not the computer's own but the
    /// one of its Entra device. Not when that host's record holds another device.
    pub fn host_by_choice(&self) -> Option<&str> {
        let person = self.person.as_ref().filter(|p| !p.host_differs)?;
        self.rdp.info().entra_device.and(person.host_id.as_deref())
    }

    fn server(&self) -> String {
        let info = self.rdp.info();
        format!("{} ({})", info.server_name.unwrap_or_else(|| self.target.host.clone()), self.name())
    }

    fn ended(&self) -> bool {
        self.rdp.end_reason().is_some()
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
    pub account: String,
    /// The Windows domain the agent named; `None` for a local account.
    pub domain: Option<String>,
    /// `READY`, `PAUSED`, `ENDED`.
    pub state: &'static str,
    pub holder: Option<ConversationId>,
    pub idle_secs: u64,
    pub server_name: Option<String>,
    pub created_ms: u64,
    /// Who paused the agents (`agent` or the user's label) and since when (ms since the epoch); `None` when not paused.
    pub paused_by: Option<String>,
    pub paused_since_ms: Option<u64>,
    /// The desktop size (width, height).
    pub desktop: (u16, u16),
    /// The custody of the person's own session (job-w646.5); `None` for an agent's session.
    pub person: Option<PersonInfo>,
    /// The PowerShell worker's state (job-0mrf).
    pub powershell: powershell::Status,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn now_text() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// How long the shell of a session may take to answer and to show its Run box, before the worker counts as not started.
const RUN_BOX_WAIT: Duration = Duration::from_secs(30);

/// A lease held for one operation (see `partnerit-ssh`'s `LeaseTicket`; `partnerit_desktop_tools::lease::Ticket`).
pub(crate) type LeaseTicket<'a> = Ticket<'a>;

/// All RDP sessions of the agents.
pub struct RdpManager {
    me: Weak<RdpManager>,
    rdp: partnerit_rdp::Manager,
    observer: Arc<AuditObserver>,
    audit: Arc<Writer>,
    responder: Arc<dyn RdpResponder>,
    settings: RdpSettings,
    /// The leases and the operations in flight (`partnerit_desktop_tools::lease`).
    book: LeaseBook,
    sessions: Mutex<Vec<Arc<RdpSession>>>,
    /// Why a session ended, and who had opened it, by name.
    ended: Mutex<HashMap<String, (String, Option<ConversationId>)>>,
    /// Asks the person before an agent of a workspace works on a host of another one (`partnerit_tool_common::workspace`).
    workspace_gate: GateSlot,
    next_id: AtomicU64,
    connect_lock: tokio::sync::Mutex<()>,
    /// The approval gate and the session's input count of each hold (`partnerit_desktop_tools::gate`).
    gate: Gate,
    incidents: Arc<SinkSlot>,
    /// Watchers of session ends, so `end_all` can wait for them.
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Counts the changes in every session's list of PowerShell commands.
    ps_changes: Arc<tokio::sync::watch::Sender<u64>>,
}

/// This manager's protocol, as the workspace gate names it.
const PROTOCOL: &str = "rdp";

/// How long the measurement of a held `exec` may keep the session (the gate's PowerShell limit plus the ledger).
const MEASURE_RESERVATION: Duration = Duration::from_secs(partnerit_gate::limits::POWERSHELL_TIMEOUT.as_secs() + 30);

impl RdpManager {
    pub fn new(audit: Arc<Writer>, responder: Arc<dyn RdpResponder>, settings: RdpSettings) -> Arc<RdpManager> {
        let observer = AuditObserver::new(audit.clone());
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        Arc::new_cyclic(|me| RdpManager {
            me: me.clone(),
            rdp: partnerit_rdp::Manager::new(observer.clone()),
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
            watchers: Mutex::new(Vec::new()),
            ps_changes: Arc::new(tokio::sync::watch::Sender::new(0)),
        })
    }

    /// Connects the approval gate (see `partnerit-ssh`'s `set_approvals`). Without it a call that needs the user's approval
    /// is refused, fail closed.
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.gate.set(approvals)
    }

    /// Replaces where the incidents of the RDP routes go (default: the audit log).
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    pub fn settings(&self) -> &RdpSettings {
        &self.settings
    }

    fn all(&self) -> Vec<Arc<RdpSession>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn by_name(&self, name: &str) -> Option<Arc<RdpSession>> {
        self.all().into_iter().find(|s| s.name() == name)
    }

    /// The named session, for the window.
    pub fn session(&self, name: &str) -> Option<Arc<RdpSession>> {
        self.by_name(name)
    }

    fn shield(&self, s: &RdpSession, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- leases

    /// Port of `lease_acquire` (with the SSH layer's handling of concurrent calls of one conversation).
    pub(crate) fn lease(&self, s: &RdpSession, who: &ConversationId, reservation: Duration) -> Result<LeaseTicket<'_>, Fail> {
        let ttl = self.settings.lease_ttl.as_secs();
        self.book
            .acquire(&self.audit, &s.ctx, who, reservation, |prev| {
                format!(
                    "NOTE: took over RDP session '{}' from another conversation ({}): it released the session or was idle for more than {} s. The screen (open windows, the PowerShell worker) may show ITS results; do not take them for yours. Start with a screenshot and find out the state.",
                    s.name(), prev.id8(), ttl
                )
            })
            .map_err(|e| self.busy(s, who, e))
    }

    /// Port of `lease_busy_exit`: held by another conversation, nothing was sent. RDP has no twin session. Also the person's custody: see `person_refused`.
    fn busy(&self, s: &RdpSession, who: &ConversationId, e: LeaseError) -> Fail {
        let (holder, idle_secs, requester_lost_it) = match e {
            LeaseError::HeldByOther { holder, idle_secs, requester_lost_it } => (holder, idle_secs, requester_lost_it),
            LeaseError::HeldByPerson { delegated_to, requester_lost_it, .. } => {
                return self.person_refused(s, who, delegated_to, requester_lost_it);
            }
        };
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_lease_refused", json!({"holder": holder, "idle_secs": idle_secs}));
        let ttl = self.settings.lease_ttl.as_secs();
        let first = if requester_lost_it {
            format!(
                "This conversation LOST RDP session '{}' to another agent conversation ({holder}), after {ttl} s of idle time of this conversation or by the user's takeover. NOTHING was sent.",
                s.name()
            )
        } else {
            format!("RDP session '{}' is held by another agent conversation ({holder}). NOTHING was sent to the screen.", s.name())
        };
        Fail::new(
            code::NOT_OWNER,
            "held_by_other_conversation",
            format!(
                "session={} state=HELD_BY_AGENT owner={holder} idle={idle_secs}s\n{first}\nDo not fight for the session; ask the user what to do next:\n  - wait: the session becomes free after {ttl} s of idle time of the other conversation (or when it releases it)\n  - take over: only the user can do that, in the application's sessions panel (the other conversation then loses the session)\nThere is no twin session in RDP: a second connection with the same account would take over the other conversation's Windows session.",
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
    fn person_refused(&self, s: &RdpSession, who: &ConversationId, delegated_to: Option<String>, taken_back: bool) -> Fail {
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_person_refused", json!({"taken_back": taken_back, "delegated": delegated_to.is_some()}));
        let n = s.name();
        let first = match (&delegated_to, taken_back) {
            (_, true) => format!("The person took RDP session '{n}' back from this conversation. NOTHING was sent and nothing was read."),
            (Some(d), false) => format!("RDP session '{n}' is the person's own session; the person handed it to another agent conversation ({d}). NOTHING was sent and nothing was read."),
            (None, false) => format!("RDP session '{n}' is the person's own session, opened in the application's window. NOTHING was sent and nothing was read."),
        };
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\n{first}\nDo not look for another way into the desktop. If you need this session, ask the person once with session_request (protocol \"rdp\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop. Do not open your own RDP connection to this host: a second logon with any account would take over or block the person's Windows session."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// The user's takeover from the sessions panel (`cmd_takeover`, with the human's consent). Not a tool. Returns
    /// the previous holder.
    pub fn takeover(&self, name: &str, who: &ConversationId, consent: Consent) -> Result<Option<ConversationId>, LeaseError> {
        let Some(s) = self.by_name(name) else { return Ok(None) };
        let acq = self.book.leases().takeover(&s.id(), who, consent, 0)?;
        s.rdp.end_turn();
        s.ps.sweep(Side::Agents, Some(who));
        s.ctx.set_actor(who);
        if acq.forced || acq.previous_holder.is_some() {
            event(&self.audit, &s.ctx, Event::LeaseTakenOver { from: acq.previous_holder.clone() });
        }
        Ok(acq.previous_holder)
    }

    // ---- choosing a session

    fn setup_instructions() -> &'static str {
        "Ask the user for the target: the host (DNS name or IP), the RDP port (3389 by default), the account name and, for a domain account, the domain; whether they sign in with a password or with a Microsoft Entra account. NEVER ask for the password. Then call tmux_rdp_connect. The user answers the certificate question and types the password in the application's window; you do not see them."
    }

    /// Port of `pick_existing`: the named session; without a name, the one this conversation holds, or the only one.
    pub(crate) fn resolve(&self, who: &ConversationId, name: Option<&str>) -> Result<Arc<RdpSession>, Fail> {
        // An agent in a workspace: a session it may not use is not there, with the words of a name that does not exist.
        let gated = self.workspace_gate.of(who).is_some();
        let all: Vec<_> = if gated { self.all().into_iter().filter(|s| self.workspace_gate.usable(who, PROTOCOL, &s.name())).collect() } else { self.all() };
        if let Some(n) = name {
            if let Some(s) = all.iter().find(|s| s.name() == n) {
                return Ok(s.clone());
            }
            let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| !gated || opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
            let msg = match ended {
                Some(why) => format!("RDP session '{}' has ended: {why}. {}", shown(n), Self::setup_instructions()),
                None => format!(
                    "There is no RDP session '{}'. Sessions: {}. {}",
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
                None => Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no RDP session. {}", Self::setup_instructions()))),
            },
            1 => Ok(all[0].clone()),
            _ => Err(Fail::new(
                code::BUSY,
                "several_sessions",
                format!(
                    "Several RDP sessions are running; name one in the `session` parameter (do not take one held by another conversation): {}",
                    all.iter().map(|s| format!("{} [{}]", s.name(), self.book.leases().describe(&s.id(), who))).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }

    /// `require_connected`.
    fn connected(&self, s: &RdpSession) -> Result<(), Fail> {
        match s.rdp.end_reason() {
            None => Ok(()),
            Some(r) => Err(Fail::new(
                code::NOT_AVAILABLE,
                "session_ended",
                format!("RDP session '{}' has ended ({}). Nothing was sent. {}", s.name(), r.message(), Self::setup_instructions()),
            )),
        }
    }

    /// `require_not_human` (also `require_not_paused`: there is no "uncertain screen" mark without `exec --okno`).
    fn not_paused(&self, s: &RdpSession) -> Result<(), Fail> {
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
    fn still(&self, s: &RdpSession, who: &ConversationId) -> Result<(), Fail> {
        self.book.leases().check(&s.id(), who).map_err(|e| self.busy(s, who, e))?;
        self.connected(s)
    }

    /// One action at a time per session (the original's `flock` with `LOCK_WAIT`).
    async fn action<'a>(&self, s: &'a RdpSession) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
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
    /// The gate's redemption checks that nothing was sent to the session since the hold (`Gate::redeem`, the send
    /// count of [`RdpCtx`]), which only means something when no other send can come between that check and the
    /// approved input. The lock used to be taken after the gate, so another call of the same conversation (an agent may
    /// send two tool calls at once; the lease lets both in) that was already waiting for the lock sent its input
    /// between them. Held from before the gate to after the input, the check and the input are one step. The same
    /// design as `partnerit-ssh`'s `SshManager::operation` (job-4lj.137), and closer to the original, whose
    /// `lease_acquire` took the `flock` before the guard and kept it to the end of the command.
    ///
    /// Deliberate difference: not taken for a call the gate will hold (no approval given, and the guard asks for one):
    /// the gate then returns `held_for_approval` and nothing of the agent's is sent. Its measurement (`exec`, a read-only job of the worker
    /// through [`RdpManager::run_job`], which does not take the lock) records its jobs as internal itself and does not
    /// move the send count, so it needs no lock, and screenshots do not wait behind it. (SSH holds its lock through
    /// the measurement because its "internal" mark is one flag of the session; here it is per job.) The redemption
    /// itself is immediate (no wait for the user's decision), so the lock is held no longer than before by more than
    /// that check. Bounded by [`LOCK_WAIT`], as every other wait for the lock.
    async fn action_for_gate<'a>(&self, s: &'a RdpSession, block: &Option<Block>, approval: Option<&str>) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
        if approval.is_none() && matches!(block, Some(Block::NeedsApproval { .. })) {
            return Ok(None);
        }
        self.action(s).await.map(Some)
    }

    fn input_fail(&self, s: &RdpSession, e: SessionError) -> Fail {
        match e {
            SessionError::InputPaused => Fail::new(code::BUSY, "paused", "The user took control (pause) while the input was being sent; the rest was not sent. Wait for the user."),
            SessionError::Ended(r) => Fail::new(code::NOT_AVAILABLE, "session_ended", format!("RDP session '{}' has ended ({}).", s.name(), r.message())),
            other => Fail::new(code::BUSY, "input_failed", format!("The input could not be sent: {}. It is not known how much of it reached the desktop; take a screenshot before sending it again.", other.message())),
        }
    }

    // ---- connect

    /// Port of `cmd_connect`: connects with the application's RDP client. The human answers the certificate question
    /// and the password in the window; the agent never sees them. Then waits for a usable session and starts the
    /// PowerShell worker (the original: `sleep 6`, `worker_start 20`, once more after 6 s).
    pub async fn connect(&self, who: &ConversationId, host: &str, port: Option<i64>, account: &str, domain: Option<&str>, name: Option<&str>) -> Result<Value, Fail> {
        self.connect_as(who, host, port, account, SignIn::Password { domain }, name).await
    }

    /// As [`RdpManager::connect`], and the human signs in with a Microsoft Entra account in the window instead of typing a
    /// password. `device` is the computer's name in Entra; without it the host is.
    pub async fn connect_entra(&self, who: &ConversationId, host: &str, port: Option<i64>, account: &str, device: Option<&str>, name: Option<&str>) -> Result<Value, Fail> {
        self.connect_as(who, host, port, account, SignIn::Entra { device }, name).await
    }

    async fn connect_as(&self, who: &ConversationId, host: &str, port: Option<i64>, account: &str, sign_in: SignIn<'_>, name: Option<&str>) -> Result<Value, Fail> {
        let r = self.connect_raw(who, host, port, account, sign_in, name).await;
        let named = match &r {
            Ok(v) => v["session"].as_str().map(str::to_string),
            Err(f) => f.data["session"].as_str().map(str::to_string),
        };
        let sh = match named.and_then(|n| self.by_name(&n)) {
            Some(s) => self.shield(&s, who, "tmux_rdp_connect"),
            None => Shield::new(
                None,
                partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
                partnerit_secrets::Where { system: Some(host.to_string()), host: Some(host.to_string()), session: None },
                "tmux_rdp_connect",
            ),
        };
        self.done(sh, r)
    }

    /// The target, the account and the domain of a connect, checked (the agent's `tmux_rdp_connect` and the person's
    /// `open_person`).
    fn checked_target(host: &str, port: Option<i64>, account: &str, domain: Option<&str>) -> Result<Target, Fail> {
        let port = match port {
            None => RDP_PORT,
            Some(p) if (1..=65535).contains(&p) => p as u16,
            Some(p) => return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                "port",
                p,
                1,
                65535,
                "",
                "a TCP port number has to fit in 16 bits and 0 is not a port to connect to",
                "Ask the user for the port, or leave `port` out for the default.",
            ))),
        };
        let target = Target::new(host, port).map_err(|e| Fail::usage(format!(
                "{}: the host is the server to connect to and has to be a DNS name or an IP address. Nothing was done. Ask the user for the host.",
                ConnectError::from(e).message()
            )))?;
        if !valid_account(account) {
            return Err(Fail::usage(format!(
                "The account name '{}' is not accepted: it may hold only letters, digits, '.', '_', '@' and '-' (at most 104 characters) and must not start with a symbol, so that it cannot be taken for an option. Nothing was done. Ask the user for the account name (for a domain account give the domain separately); never for the password.",
                shown(account)
            )));
        }
        if let Some(d) = domain {
            if !valid_domain(d) {
                return Err(Fail::usage(format!(
                    "The domain '{}' is not accepted: it may hold only letters, digits, '.' and '-' (at most 255 characters) and must start with a letter or a digit. Nothing was done. Ask the user for the domain name, or leave `domain` out for a local account.",
                    shown(d)
                )));
            }
        }
        Ok(target)
    }

    async fn connect_raw(&self, who: &ConversationId, host: &str, port: Option<i64>, account: &str, sign_in: SignIn<'_>, name: Option<&str>) -> Result<Value, Fail> {
        let domain = match sign_in {
            SignIn::Password { domain } => domain,
            SignIn::Entra { .. } => None,
        };
        let target = Self::checked_target(host, port, account, domain)?;
        let entra = match sign_in {
            SignIn::Password { .. } => None,
            SignIn::Entra { device } => Some(entra_target(&target, account, None, device)?),
        };
        let name = match name {
            Some(n) if valid_session_name(n) => n.to_string(),
            Some(n) => return Err(Fail::usage(format!(
                "The session name '{}' is not accepted: it must be `ai-` followed by letters, digits, '-' or '_' (for example ai-web01), so that every session of the agents is recognisable. Nothing was done. Give another name, or leave `name` out to get one made from the host.",
                shown(n)
            ))),
            None => default_name(&target),
        };
        let gated = self.workspace_gate.of(who);
        if let Some(gate) = &gated {
            gate.before_connect(who, &[Address::new(target.label(), Some(account))], PROTOCOL).await?;
        }
        let one = self.connect_lock.lock().await;
        // Design job-w646.1, 7.1 and the owner's decision 2 of 2026-12-15: no session of an agent beside the person's
        // own desktop on the same server, whatever the account (a second logon takes over or blocks the person's
        // Windows session), and no twin.
        if let Some(p) = self.person_session_to(&target, who) {
            if !self.workspace_gate.usable(who, PROTOCOL, &p.name()) {
                return Err(Fail::new(code::NOT_OWNER, "person_session_open", "The person has a desktop of their own open on this server. NOTHING was done. Do not connect to it yourself (a second logon would take over or block the person's Windows session) and do not look for another way into it. Tell the person what you need."));
            }
            return Err(self.person_session_open(&p, who, "tmux_rdp_connect"));
        }
        if let Some(s) = self.by_name(&name) {
            if !s.ended() {
                if self.workspace_gate.of(who).is_some() && !self.workspace_gate.usable(who, PROTOCOL, &name) {
                    return Err(self.taken(&s, &name, &target, who));
                }
                return Err(Fail::new(
                    code::BUSY,
                    "already_connected",
                    format!(
                        "RDP session '{name}' to {} is already connected; use it (tmux_rdp_status). There is no twin session in RDP: a second connection with the same account would take over the first one's Windows session. To connect to the same server with another account, give another `name`.",
                        s.target.label()
                    ),
                )
                .with("session", json!(name)));
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ctx = Arc::new(RdpCtx::new(Transport::Rdp, id, &name, self.settings.user_id.clone(), &target.host));
        ctx.set_actor(who);
        let mut data = json!({"target": target.label(), "account": account, "domain": domain});
        name_entra(&mut data, entra.as_ref());
        record(&self.audit, &ctx, "rdp_connect", data);
        let (session, dir) = self.client_connect(&ctx, &target, account, domain, entra.as_ref(), &Attempt::default()).await?;
        let s = self.add_session(ctx, &target, account, domain, session.clone(), dir, None, Passage::opened_by(who, &self.workspace_gate));
        if let Some(gate) = &gated {
            // No lock is held while the person decides.
            drop(one);
            self.identify(gate, &s, who).await?;
        }
        let t = self.lease(&s, who, Duration::from_secs(60))?;
        let mut notes = t.notes.clone();
        let ready = session.wait_ready(self.settings.ready_wait).await;
        let drive = match &ready {
            Ok(r) => r.drive.clone(),
            Err(e) => {
                notes.push(format!("NOTE: the session did not report ready within {} s ({}); take a screenshot.", self.settings.ready_wait.as_secs(), e.message()));
                session.drive_status()
            }
        };
        // Windows holds the logon with one of its dialogs (job-4lj.129): the agent learns why, here and in the status.
        let held = session.logon_notice();
        if let Some(n) = held {
            notes.push(logon_held_note(n));
        }
        let worker_state = if matches!(drive, DriveStatus::Accepted) && self.settings.worker != WorkerStart::Disabled {
            // The worker right after login (the desktop needs a moment before Win+R works).
            tokio::time::sleep(self.settings.worker_settle).await;
            let mut st = self.start_worker(&s, who, self.settings.worker_wait).await;
            // Not when the line was not entered: that already tried for as long as it is worth.
            if !st.running() && !s.ended() && !matches!(st, WorkerState::NotEntered(_)) {
                tokio::time::sleep(self.settings.worker_settle).await;
                st = self.start_worker(&s, who, self.settings.worker_wait).await;
            }
            if !st.running() {
                notes.push(match &st {
                    WorkerState::NotEntered(why) => format!("The PowerShell worker did not start: {why}. Take a screenshot; when the desktop is ready: tmux_rdp_worker with action start."),
                    _ => "The PowerShell worker did not start. When the desktop is ready: tmux_rdp_worker with action start (take a screenshot first).".into(),
                });
            }
            st
        } else {
            if !matches!(drive, DriveStatus::Accepted) {
                notes.push(format!("The server did not accept the drive ({drive:?}): tmux_rdp_exec, tmux_rdp_put and tmux_rdp_read are not available in this session."));
            }
            s.share.alive().await
        };
        drop(t);
        let info = session.info();
        let (w, h) = session.size();
        let mut v = json!({
            "session": s.name(), "state": "READY", "target": target.label(), "account": account, "domain": domain,
            "server_name": info.server_name, "desktop": format!("{w}x{h}"), "certificate_fingerprint": info.fingerprint.hex(),
            "nla": info.nla, "drive": format!("{drive:?}"), "share": worker::SHARE,
            "worker": worker_state.running(), "worker_state": worker_state.describe(),
        });
        name_entra(&mut v, entra.as_ref());
        if let Some(n) = held {
            v["logon_notice"] = json!(n.message());
        }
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
    async fn identify(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<RdpSession>, who: &ConversationId) -> Result<(), Fail> {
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

    async fn end_unjudged(&self, s: &Arc<RdpSession>, why: &str) {
        record(&self.audit, &s.ctx, "rdp_disconnect", json!({"by": "application", "reason": why}));
        let _ = s.rdp.end_by_application("host_refused", why).await;
        self.cleanup(s, why);
    }

    /// The name of a session that an agent in a workspace may not use. Nothing of the session is said beyond what the
    /// agent named itself.
    fn taken(&self, s: &RdpSession, name: &str, target: &Target, who: &ConversationId) -> Fail {
        let text = if s.passage.opener() == Some(who) {
            "You are already connecting to this server in another call, which waits for the person. Wait for its result.".to_string()
        } else if s.target == *target {
            "Another conversation has a desktop open on this server, and a second connection could take it over. NOTHING was connected. Try again later, or tell the user what you need.".to_string()
        } else {
            format!("The session name '{name}' is taken. Give another `name`.")
        };
        Fail::new(code::BUSY, "name_taken", text)
    }

    /// Who a session belongs to, for the gate.
    pub fn standing(&self, name: &str) -> Option<SessionStanding> {
        let s = self.by_name(name)?;
        Some(SessionStanding {
            opener: s.passage.opener().cloned(),
            delegate: self.person_info(&s).and_then(|p| p.delegate),
            passed: s.passage.passed(),
            address: s.target.label(),
            account: Some(s.account.clone()),
        })
    }

    /// The connection itself (the drive directory, the certificate question and the password in the window), for the
    /// agent's connect and the person's: the records name `ctx`'s actor (none for the person). On failure the drive
    /// directory is removed and `rdp_connect_failed` recorded, as when the person cancels `attempt`.
    async fn client_connect(&self, ctx: &Arc<RdpCtx>, target: &Target, account: &str, domain: Option<&str>, entra: Option<&EntraTarget>, attempt: &Attempt) -> Result<(Arc<Session>, PathBuf), Fail> {
        let dir = self.make_drive_dir(ctx.id).map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The drive directory could not be created: {e}")))?;
        let mut options = self.settings.connect.clone();
        options.drive = Some(DriveOptions::new(dir.clone()));
        let purpose = format!("RDP {}{}@{}", domain.map(|d| format!("{d}\\")).unwrap_or_default(), account, target.label());
        // Set when a question of this connect was refused because no operator window is attached.
        let no_operator = Arc::new(AtomicBool::new(false));
        let creds = Creds {
            no_operator: no_operator.clone(),
            responder: self.responder.clone(),
            audit: self.audit.clone(),
            ctx: ctx.clone(),
            purpose: purpose.clone(),
            account: account.to_string(),
            domain: domain.map(str::to_string),
        };
        let entra_source = EntraSource { no_operator: no_operator.clone(), responder: self.responder.clone(), audit: self.audit.clone(), ctx: ctx.clone(), purpose: purpose.clone() };
        let trust = Trust { store: KnownHostsFile::new(&self.settings.known_hosts), responder: self.responder.clone(), audit: self.audit.clone(), ctx: ctx.clone(), purpose, no_operator: no_operator.clone() };
        // The connection is a part of this future: dropping it closes the socket and its open question.
        let connected = tokio::select! {
            biased;
            _ = attempt.cancelled() => Err(ConnectError::Cancelled),
            r = async {
                match entra {
                    None => self.rdp.connect(target, &options, &creds, &trust).await,
                    Some(e) => self.rdp.connect_entra(target, &options, e, &entra_source, &trust).await,
                }
            } => r,
        };
        match connected {
            Ok(s) => Ok((s, dir)),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                if matches!(e, ConnectError::Cancelled) && no_operator.load(Ordering::SeqCst) {
                    record(&self.audit, ctx, "rdp_connect_failed", json!({"target": target.label(), "reason": NO_OPERATOR_WINDOW}));
                    return Err(Fail::new(
                        code::BUSY,
                        NO_OPERATOR_WINDOW,
                        format!(
                            "RDP connection to {} failed. {}",
                            target.label(),
                            refusal_text("The connection needs the person (the account's password or its sign-in, or a decision about the server's certificate), so the question was refused and the connection ended.")
                        ),
                    )
                    .with("target", json!(target.label()))
                    .with(operator::FIELD, json!("none")));
                }
                record(&self.audit, ctx, "rdp_connect_failed", json!({"target": target.label(), "reason": e.message()}));
                let (c, kind) = match &e {
                    ConnectError::Cancelled => (code::BUSY, "cancelled"),
                    ConnectError::TimedOut { .. } => (code::TIMEOUT, "connect_timed_out"),
                    ConnectError::InvalidTarget(_) | ConnectError::InvalidOptions(_) => (code::USAGE, "usage"),
                    ConnectError::AuthenticationFailed { evidence: AuthEvidence::Entra(e) } => (code::BUSY, e.code()),
                    e if e.is_entra_required() => (code::BUSY, "entra_required"),
                    _ => (code::BUSY, "connect_failed"),
                };
                let advice = match &e {
                    ConnectError::Cancelled => "The user cancelled the window; do not connect again unless they ask.",
                    ConnectError::AuthenticationFailed { evidence: AuthEvidence::Entra(_) } => "Tell the user what failed; never ask for a password, a code or an address of the sign-in page.",
                    e if e.is_entra_required() => "Ask the user whether to sign in with a Microsoft Entra account; then call tmux_rdp_connect with sign_in \"entra\".",
                    ConnectError::AuthenticationFailed { .. } => "Ask the user to check the account name and try again; never ask for the password.",
                    ConnectError::CertificateChanged { .. } => "The server's certificate changed. Tell the user; only they can accept the change.",
                    ConnectError::LogonHeld { .. } => "Tell the user; connect again only when they say the other account has signed out or may be signed out.",
                    _ => "Tell the user what failed.",
                };
                Err(Fail::new(c, kind, format!("RDP connection to {} failed: {}. {advice}", target.label(), e.message())).with("target", json!(target.label())))
            }
        }
    }

    /// A connected session joins the list (its end is watched from here on).
    #[allow(clippy::too_many_arguments)]
    fn add_session(&self, ctx: Arc<RdpCtx>, target: &Target, account: &str, domain: Option<&str>, session: Arc<Session>, dir: PathBuf, person: Option<person::PersonState>, passage: Passage) -> Arc<RdpSession> {
        debug_assert!(person.is_none() || self.book.leases().person_hold(&ctx.id).is_some(), "the person's session is held before anybody can find it");
        // The person's own session: its `rdp_connected` record says who opened it (design job-w646.1, 6.3).
        let extra = person.as_ref().map_or(Value::Null, |p| json!({"opened_by": "user", "by": p.by, "host_id": p.host_id, "host_differs": p.host_differs}));
        self.observer.bind_with(session.id(), ctx.clone(), extra);
        let created = time::OffsetDateTime::now_utc();
        let name = ctx.name();
        let s = Arc::new(RdpSession {
            ctx,
            target: target.clone(),
            account: account.to_string(),
            domain: domain.map(str::to_string),
            rdp: session,
            ps: PowerShell::new(Share::new(&dir), self.settings.worker != WorkerStart::Disabled, self.ps_changes.clone()),
            share: Share::new(dir),
            paused: AtomicBool::new(false),
            paused_by: Mutex::new(None),
            action: tokio::sync::Mutex::new(()),
            created_ms: now_ms(),
            ps_log: worker::ps_log_name(created),
            last_screenshot: Mutex::new(None),
            person,
            passage,
        });
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).push(s.clone());
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(&name);
        self.watch_end(&s);
        s
    }

    fn make_drive_dir(&self, id: u64) -> std::io::Result<PathBuf> {
        let root = &self.settings.drive_root;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root)?;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        }
        // Windows has no mode bits: the directory keeps the access it inherits from the user's profile (job-8vg.26).
        #[cfg(not(unix))]
        std::fs::create_dir_all(root)?;
        let mut b = [0u8; 6];
        getrandom::fill(&mut b).map_err(|e| std::io::Error::other(e.to_string()))?;
        let suffix: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let dir = root.join(format!("rdp-{id}-{suffix}"));
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&dir)?;
        #[cfg(not(unix))]
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }

    /// When the session ends (server, network, disconnect, end of all), its directory and lease go.
    fn watch_end(&self, s: &Arc<RdpSession>) {
        let weak = self.me.clone();
        let s2 = s.clone();
        let h = tokio::spawn(async move {
            let reason = s2.rdp.wait_ended().await;
            if let Some(m) = weak.upgrade() {
                m.cleanup(&s2, &reason.message());
            }
        });
        let mut w = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
        w.retain(|h| !h.is_finished());
        w.push(h);
    }

    /// `display_teardown`: the session leaves the list, its directory is removed with everything in it, the lease is
    /// forgotten.
    fn cleanup(&self, s: &Arc<RdpSession>, reason: &str) {
        let removed = {
            let mut all = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let before = all.len();
            all.retain(|x| !Arc::ptr_eq(x, s));
            before != all.len()
        };
        if removed {
            self.ended.lock().unwrap_or_else(|p| p.into_inner()).insert(s.name(), (reason.to_string(), s.passage.opener().cloned()));
        }
        let _ = std::fs::remove_dir_all(&s.share.dir);
        self.book.leases().forget(&s.id());
        self.observer.unbind(s.rdp.id());
    }

    // ---- the worker

    /// `worker_start`: the script on the share, a new generation, the start steps under the action lock, then up to
    /// `wait` for the first heartbeat.
    ///
    /// Deliberate difference: the lock and the checks come before the new generation is written (the original wrote it
    /// first), so a start that may not type does not end a worker that runs.
    async fn start_worker(&self, s: &RdpSession, who: &ConversationId, wait: Duration) -> WorkerState {
        let typed = {
            let Ok(_g) = self.action(s).await else { return WorkerState::NotRunning };
            if s.paused() || self.still(s, who).is_err() {
                return WorkerState::NotRunning;
            }
            self.type_start(s, None).await
        };
        match typed {
            Ok(start) => self.wait_started(s, None, start, wait).await,
            Err(st) => st,
        }
    }

    fn record_worker(&self, s: &RdpSession, person: Option<&str>, mut data: Value) {
        let ctx = match person {
            Some(by) => {
                data["by"] = json!("user");
                data["user"] = json!(by);
                s.ctx.user_context()
            }
            None => s.ctx.audit_context(),
        };
        record_with(&self.audit, &ctx, &s.name(), "rdp_worker", data);
    }

    /// The files of a new worker and the steps that start it. The caller has the action lock and checked who may send
    /// input: an agent, or the person of the window (`person`).
    async fn type_start<'a>(&self, s: &'a RdpSession, person: Option<&str>) -> Result<Starting<'a>, WorkerState> {
        let Some((script_name, script)) = self.settings.worker.script() else { return Err(WorkerState::NotStarted) };
        let hand = if person.is_some() { s.rdp.hand_of_user() } else { s.rdp.hand(s.rdp.turn()) };
        let gen = match s.ps.begin_start(script_name, script) {
            Ok(g) => g,
            Err(e) => {
                self.record_worker(s, person, json!({"what": "start failed", "reason": e.to_string()}));
                return Err(WorkerState::NotStarted);
            }
        };
        let starting = Starting { s, gen };
        s.ps.note_person(person.is_some());
        self.record_worker(s, person, json!({"what": "start", "generation": starting.gen, "how": self.settings.worker.label()}));
        // Keys typed into the session like any other input: an approval measured before them no longer matches
        // it (job-75pj).
        if person.is_some() {
            s.ctx.note_person_input();
        } else {
            s.ctx.note_send();
        }
        for step in self.settings.worker.steps() {
            let r = match step {
                StartStep::Keys(k) => match keys::parse(&k) {
                    Ok(c) => hand.key_combo(&c).await,
                    Err(_) => Ok(()),
                },
                StartStep::Text(t) => hand.type_text(&t, TextMode::Unicode).await,
                StartStep::RunBox(line) => match partnerit_rdp::type_into_run_box(&hand, &line, RUN_BOX_WAIT).await {
                    Ok(()) => Ok(()),
                    Err(partnerit_rdp::RunBoxError::Session(e)) => Err(e),
                    Err(e) => {
                        self.record_worker(s, person, json!({"what": "not entered", "generation": starting.gen, "reason": e.message()}));
                        s.ps.not_entered(&starting.gen);
                        return Err(WorkerState::NotEntered(e.message()));
                    }
                },
                StartStep::Click(x, y) => hand.click(MouseButton::Left, x, y).await,
                StartStep::Wait(d) => {
                    tokio::time::sleep(d).await;
                    Ok(())
                }
            };
            if r.is_err() {
                return Err(WorkerState::NotRunning);
            }
        }
        Ok(starting)
    }

    async fn wait_started(&self, s: &RdpSession, person: Option<&str>, starting: Starting<'_>, wait: Duration) -> WorkerState {
        let start = Instant::now();
        loop {
            let st = s.share.alive().await;
            if st.running() {
                self.record_worker(s, person, json!({"what": "running", "generation": starting.gen}));
                return st;
            }
            if start.elapsed() >= wait || s.ended() {
                self.record_worker(s, person, json!({"what": "no heartbeat", "generation": starting.gen, "after_s": wait.as_secs()}));
                return st;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// `cmd_agent start|status|stop`.
    pub async fn worker(&self, who: &ConversationId, name: Option<&str>, action: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_rdp_worker");
        let r = self.worker_on(&s, who, action).await;
        self.done(sh, r)
    }

    async fn worker_on(&self, s: &Arc<RdpSession>, who: &ConversationId, action: &str) -> Result<Value, Fail> {
        match action {
            "start" => {
                let t = self.lease(s, who, Duration::from_secs(60))?;
                self.connected(s)?;
                self.not_paused(s)?;
                if self.settings.worker == WorkerStart::Disabled {
                    return Err(Fail::new(code::NOT_AVAILABLE, "no_worker", "The PowerShell worker is disabled in this application."));
                }
                let st = self.start_worker(s, who, self.settings.worker_wait.max(Duration::from_secs(25))).await;
                if st.running() {
                    let mut v = json!({"session": s.name(), "worker": st.describe(), "message": "The PowerShell worker is running: tmux_rdp_exec is ready, without a console window."});
                    if !t.notes.is_empty() {
                        v["notes"] = json!(t.notes);
                    }
                    Ok(v)
                } else {
                    let text = match &st {
                        WorkerState::NotEntered(why) => format!("The PowerShell worker was not started: {why}. Take a screenshot to see what the desktop shows."),
                        _ => "The PowerShell worker did not report within 25 s, although its line was entered. Take a screenshot: a policy may block 'powershell -File' from \\\\tsclient.".to_string(),
                    };
                    Err(Fail::new(code::NOT_AVAILABLE, st.start_failure(), text)
                    .with("worker", json!(st.describe())))
                }
            }
            "status" => {
                if let Err(e) = self.book.leases().check(&s.id(), who) {
                    return Err(self.busy(s, who, e));
                }
                let st = s.share.alive().await;
                let queued = s.share.waiting_jobs().len();
                Ok(json!({"session": s.name(), "worker": st.describe(), "running": st.running(), "queued": queued}))
            }
            "stop" => {
                let _t = self.lease(s, who, Duration::from_secs(30))?;
                // Not in the original: there the person at the paused session did not use the worker; now it may be the
                // person's own command line (job-0mrf).
                self.not_paused(s)?;
                let stopped = s.ps.stop().map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The session's shared folder could not be used ({e}): the file operation failed on the application's side, not in the Windows session. Nothing was changed on the server. A repeat is unlikely to help; tell the user.")))?;
                if !stopped {
                    return Ok(json!({"session": s.name(), "message": "The worker was not started."}));
                }
                record(&self.audit, &s.ctx, "rdp_worker", json!({"what": "stop"}));
                Ok(json!({"session": s.name(), "message": "The worker ends after its current job (its window closes by itself). Start again: tmux_rdp_worker with action start."}))
            }
            other => Err(Fail::usage(partnerit_tool_common::limits::not_one_of("action", shown(other), "start, status, stop", "the worker can only be started, asked about or stopped"))),
        }
    }

    // ---- the approval gate

    /// The guard and the approval gate for one call, after the lease and before anything is sent (see `partnerit-ssh`'s
    /// `approval_gate`). Typed text that is nothing but a secret is refused whatever the approval says. With `approval`, it is redeemed for exactly
    /// this tool, text, conversation and session, and only while nothing else was sent to the session and it was not
    /// paused since the hold (the original blocked the session until the decision; here it stays free meanwhile, and
    /// typed text would land wherever the focus moved). Without it, a call that needs approval is held, measured
    /// (`exec` read-only through the worker; GUI input is not measurable) and returned as `held_for_approval`.
    /// `secret`: the incident of a secret in the text.
    #[allow(clippy::too_many_arguments)]
    async fn gate(
        &self,
        s: &Arc<RdpSession>,
        who: &ConversationId,
        tool: &'static str,
        field: &str,
        text: &str,
        sent: Option<&str>,
        block: Option<Block>,
        approval: Option<&str>,
        secret: Option<&SecretCall>,
        sh: &mut Shield,
    ) -> Result<(), Fail> {
        // The parts are `partnerit_desktop_tools::gate` since work package 3.2; the order and the texts are unchanged. RDP
        // keeps its own measurement (the worker for `exec`), so it does not use the shared `Gate::gui`.
        let what = if tool == "exec" { "sent" } else { "typed or clicked" };
        let call = GateCall { transport: Transport::Rdp, ctx: &s.ctx, who, tool, field, text, sent, approval, what, shells: partnerit_desktop_tools::guard::POWERSHELL, secret, menu: None };
        if let Some(Block::Secret(rule)) = &block {
            return Err(self.gate.refuse_secret(&self.audit, &call, rule));
        }
        if let Some(id) = approval {
            return self.gate.redeem(&call, id, || s.paused()).await;
        }
        let Some(Block::NeedsApproval { rule, risks }) = block else { return Ok(()) };
        let Some(a) = self.gate.get() else {
            return Err(self.gate.refuse_without_gate(&self.audit, &call, rule, risks));
        };
        if let Some(f) = self.gate.existing(&call) {
            return Err(f);
        }
        let display = guard::written(text);
        let server = Some(s.server());
        let (item, forced) = match tool {
            "exec" => {
                let (forced, ps_risks) = guard::powershell_risks(text);
                (HoldItem::RemotePowerShell { session: s.name(), origin: call.origin(), command: text.to_string(), forced, risks: ps_risks }, forced || rule.is_some())
            }
            _ => {
                let age = s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()).map(|t| t.elapsed().as_secs());
                (Gate::gui_item(&call, &display, server.clone(), risks.clone(), age), rule.is_some())
            }
        };
        let sends = s.ctx.sends();
        let report = {
            let _t = self.lease(s, who, MEASURE_RESERVATION)?;
            let exec = WorkerExecutor { mgr: self, s: s.clone(), who: who.clone() };
            partnerit_gate::measure_all(std::slice::from_ref(&item), &RdpExecutors(&exec), a.limits()).await
        };
        let mut risk_kinds = risks;
        if risk_kinds.is_empty() {
            if let HoldItem::RemotePowerShell { risks, .. } = &item {
                risk_kinds = risks.iter().map(|r| r.kind()).collect();
            }
        }
        Err(self.gate.finish_hold(a, &call, sh, report, display, forced, rule, risk_kinds, sends))
    }

    // ---- status, sessions, release, disconnect

    /// Port of `cmd_status`: never takes the lease; refuses (code 10) when another conversation holds it.
    pub async fn status(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_rdp_status");
        let r = self.status_on(&s, who).await;
        self.done(sh, r)
    }

    async fn status_on(&self, s: &Arc<RdpSession>, who: &ConversationId) -> Result<Value, Fail> {
        if let Err(e) = self.book.leases().check(&s.id(), who) {
            return Err(self.busy(s, who, e));
        }
        let info = s.rdp.info();
        let (w, h) = s.rdp.size();
        let paused = s.paused();
        let mut v = json!({
            "session": s.name(), "state": if s.ended() { "ENDED" } else if paused { "PAUSED" } else { "READY" },
            "target": s.target.label(), "account": s.account, "domain": s.domain, "server_name": info.server_name,
            "desktop": format!("{w}x{h}"), "certificate_fingerprint": info.fingerprint.hex(),
            "worker": s.share.alive().await.describe(), "paused": paused, "control": if paused { "user" } else { "agent" },
            "drive": format!("{:?}", s.rdp.drive_status()), "share": worker::SHARE, "ps_log": s.ps_log,
            "lease": self.book.leases().describe(&s.id(), who).to_string(),
        });
        // An addition to the original's status (job-4lj.129): why Windows still holds the logon, while it does.
        if let Some(n) = s.rdp.logon_notice() {
            v["logon_notice"] = json!(n.message());
            v["notes"] = json!([logon_held_note(n)]);
        }
        Ok(v)
    }

    /// Port of `cmd_sessions`.
    pub fn sessions(&self, who: &ConversationId) -> Value {
        let list: Vec<Value> = self
            .list()
            .into_iter()
            .filter(|i| self.workspace_gate.usable(who, PROTOCOL, &i.name))
            .map(|i| {
                // Design job-w646.1, 7.1: the person's session as a name, its target and how to ask, nothing else (no
                // server name, no account); in full only for the conversation it is handed to.
                if let Some(p) = &i.person {
                    if p.delegate.as_ref() != Some(who) {
                        let host = i.target.rsplit_once(':').map(|(h, _)| h).unwrap_or(&i.target).trim_matches(['[', ']']).to_string();
                        return json!({"session": i.name, "owner": "person", "target": i.target, "host": host, "state": "HELD_BY_PERSON", "request": "session_request"});
                    }
                    return json!({"session": i.name, "owner": "person", "state": i.state, "target": i.target, "account": i.account, "server_name": i.server_name, "lease": "this conversation (handed over by the person)"});
                }
                let lease = match &i.holder {
                    None => "free".to_string(),
                    Some(h) if h == who => "this conversation".to_string(),
                    Some(h) => format!("HELD: other conversation {}, idle {}s", h.id8(), i.idle_secs),
                };
                json!({"session": i.name, "state": i.state, "target": i.target, "account": i.account, "server_name": i.server_name, "lease": lease})
            })
            .collect();
        json!({
            "sessions": list,
            "note": "Name the session in the `session` parameter when there are several. Do not use a session held by another conversation: ask the user (wait, or a takeover by the user). A session with owner \"person\" and state HELD_BY_PERSON is the person's own desktop: ask for it once with session_request and accept a refusal; never connect to its server yourself.",
        })
    }

    /// Every session with owner and state, for the sessions panel.
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all()
            .into_iter()
            .map(|s| {
                let holder = self.book.leases().holder(&s.id());
                let paused = if s.paused() { s.paused_by.lock().unwrap_or_else(|p| p.into_inner()).clone() } else { None };
                SessionInfo {
                    name: s.name(),
                    id: s.id(),
                    key: s.ctx.session_key(),
                    target: s.target.label(),
                    account: s.account.clone(),
                    domain: s.domain.clone(),
                    state: if s.ended() { "ENDED" } else if s.paused() { "PAUSED" } else { "READY" },
                    idle_secs: holder.as_ref().map(|h| h.idle_secs).unwrap_or(0),
                    holder: holder.map(|h| h.holder),
                    server_name: s.rdp.info().server_name,
                    created_ms: s.created_ms,
                    paused_by: paused.as_ref().map(|p| p.0.clone()),
                    paused_since_ms: paused.map(|p| p.1),
                    desktop: s.rdp.size(),
                    person: self.person_info(&s),
                    powershell: self.powershell_status(&s),
                }
            })
            .collect()
    }

    /// Port of `cmd_release`.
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

    /// Ends the session (keys released, the connection closed, the directory removed). Refused while another
    /// conversation holds it.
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
                    "message": format!("RDP session '{n}' was already closed ({why}); nothing more to do."),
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
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_person_refused", json!({"tool": "tmux_rdp_disconnect", "taken_back": false, "delegated": true}));
            return Err(Fail::new(
                code::NOT_OWNER,
                "person_session",
                format!(
                    "RDP session '{}' belongs to the person, who handed it to this conversation: an agent does not end it. NOTHING was done. When you are done, give it back with tmux_rdp_release; the person ends it.",
                    s.name()
                ),
            )
            .with("session", json!(s.name())));
        }
        let n = s.name();
        record(&self.audit, &s.ctx, "rdp_disconnect", json!({"by": "agent"}));
        let reason = s.rdp.disconnect_by_agent().await;
        self.cleanup(&s, &reason.message());
        Ok(json!({"session": n, "state": "DISCONNECTED", "message": "The RDP connection is closed and the session's share directory removed. The Windows session itself stays signed in on the server."}))
    }

    /// Ends every session (the end of the login, the core's stop, "end all"; `code` is the view's, `reason` its text): keys released, connections closed, directories removed. Returns how
    /// many were running.
    pub async fn end_all(&self, code: &'static str, reason: &str) -> usize {
        let all = self.all();
        let n = self.rdp.end_all(code, reason).await;
        for s in &all {
            self.cleanup(s, reason);
        }
        let watchers: Vec<_> = std::mem::take(&mut *self.watchers.lock().unwrap_or_else(|p| p.into_inner()));
        for h in watchers {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
        n
    }

    // ---- screen

    /// Port of `cmd_screenshot`: the desktop with the coordinate grid as a PNG (returned beside the text, never
    /// written to disk), optionally cut to `region` at full resolution.
    pub async fn screenshot(&self, who: &ConversationId, name: Option<&str>, region: Option<Region>, grid: bool) -> Result<(Value, partnerit_mcp::ToolImage), Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_rdp_screenshot");
        let mut image = None;
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.connected(&s)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let f = s.rdp.frame();
            let (w, h) = (u32::from(f.width), u32::from(f.height));
            let (bytes, r) = grid::screenshot(w, h, f.rgba, region, grid).map_err(Fail::usage)?;
            let fmt = bytes.format.clone();
            image = Some(partnerit_mcp::ToolImage { data: bytes.data, mime_type: bytes.mime_type.into() });
            *s.last_screenshot.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            let mut v = json!({
                "session": s.name(), "desktop": format!("{w}x{h}"), "image": format!("{}x{} {fmt}", r.width, r.height),
                "region": if region.is_some() { json!(r.to_string()) } else { Value::Null },
                "grid_step": if grid { json!(grid::GRID_STEP) } else { Value::Null },
                "control": if s.paused() { "user (paused)" } else { "agent" },
                "how_to_read": if grid { "Red lines every 100 px, labelled with their desktop coordinate (x at the top, y at the left; in a cut region they keep the desktop's coordinates). Click coordinates are desktop pixels." } else { "No grid." },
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

    fn check_xy(s: &RdpSession, x: i64, y: i64) -> Result<(u16, u16), Fail> {
        let (w, h) = s.rdp.size();
        // Deliberate difference: the original allowed x == width (xdotool clamps); a pixel coordinate is below it.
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
        F: FnOnce(Arc<RdpSession>, u64) -> Fut,
        Fut: Future<Output = Result<Value, SessionError>>,
    {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, match tool {
            "move" => "tmux_rdp_move",
            "click" => "tmux_rdp_click",
            "scroll" => "tmux_rdp_scroll",
            "type" => "tmux_rdp_type",
            _ => "tmux_rdp_key",
        });
        let watch = || partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, &format!("tmux_rdp_{tool}"), field, &intent.secret_text(&s.ctx), approval, partnerit_desktop_tools::guard::POWERSHELL);
        let mut secret = watch();
        let r = async {
            // Typed text goes one character at a time (`partnerit_rdp::TYPE_DELAY`, job-yd4.3): the reservation covers it.
            let typing = if tool == "type" { partnerit_rdp::TYPE_DELAY.checked_mul(u32::try_from(intent.sent().chars().count()).unwrap_or(u32::MAX)).unwrap_or(Duration::MAX) } else { Duration::ZERO };
            let t = self.lease(&s, who, Duration::from_secs(30).saturating_add(typing))?;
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
            let turn = s.rdp.turn();
            let Judged { block, text } = judged;
            self.gate(&s, who, tool, field, &text, Some(intent.sent()), block, approval, secret.as_ref(), &mut sh).await?;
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

    /// `cmd_move`.
    pub async fn move_to(&self, who: &ConversationId, name: Option<&str>, x: i64, y: i64) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let (x, y) = Self::check_xy(&s, x, y)?;
        self.input(who, Some(&s.name()), "move", "coordinates", Intent::plain("", None), None, move |s, turn| async move {
            let hand = s.rdp.hand(turn);
            hand.mouse_move(x, y).await?;
            Ok(json!({"moved_to": [x, y]}))
        })
        .await
    }

    /// `cmd_click`: move, 150 ms, click (left, right, middle or double). A `label` is checked by the guard.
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
            let hand = s.rdp.hand(turn);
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

    /// `cmd_scroll`: move, jiggle by one pixel (a browser in the session loses the wheel when the pointer has just
    /// arrived), then `clicks` wheel notches 60 ms apart.
    pub async fn scroll(&self, who: &ConversationId, name: Option<&str>, x: i64, y: i64, up: bool, clicks: i64) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let (x, y) = Self::check_xy(&s, x, y)?;
        if !(1..=99).contains(&clicks) {
            return Err(partnerit_desktop_tools::tool::bad_clicks(clicks));
        }
        let (w, h) = s.rdp.size();
        self.input(who, Some(&s.name()), "scroll", "coordinates", Intent::plain("", None), None, move |s, turn| async move {
            let hand = s.rdp.hand(turn);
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

    /// `cmd_type`: the PowerShell guard (as the original), then the text as Unicode key events (independent of the
    /// session's keyboard layout; spike pitfall 18). Only its length is recorded.
    pub async fn type_text(&self, who: &ConversationId, name: Option<&str>, text: &str, approval: Option<&str>) -> Result<Value, Fail> {
        if text.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_text());
        }
        let owned = text.to_string();
        let n = text.chars().count();
        self.input(who, name, "type", "text", Intent::text(text, POWERSHELL, guard::decide_powershell), approval, move |s, turn| async move {
            s.rdp.hand(turn).type_text(&owned, TextMode::Unicode).await?;
            Ok(json!({"typed_characters": n}))
        })
        .await
    }

    /// `cmd_key`: key names from the closed list, pressed in order; `alt+F4`, `ctrl+alt+Delete` and `super+l` need
    /// the user's approval.
    pub async fn key(&self, who: &ConversationId, name: Option<&str>, names: &[String], approval: Option<&str>) -> Result<Value, Fail> {
        if names.is_empty() {
            return Err(partnerit_desktop_tools::tool::missing_keys(&keys::accepted()));
        }
        let combos = names.iter().map(|k| keys::parse(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?;
        let intent = Intent::keys(names, &names.iter().map(|k| keys::read(k)).collect::<Result<Vec<_>, _>>().map_err(Fail::usage)?, POWERSHELL, guard::decide_powershell);
        let list = names.to_vec();
        self.input(who, name, "key", "keys", intent, approval, move |s, turn| async move {
            let hand = s.rdp.hand(turn);
            for c in &combos {
                hand.key_combo(c).await?;
            }
            Ok(json!({"keys": list}))
        })
        .await
    }

    // ---- pause

    /// Port of `cmd_pause`: the user takes over. Every key is released, input tools and `exec` refuse until the user
    /// resumes. Needs no lease (as the original): handing the desktop to the human is always allowed.
    pub async fn pause(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_foreign_person(&s, who, "tmux_rdp_pause")?;
        if !s.paused.swap(true, Ordering::SeqCst) {
            *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some(("agent".into(), now_ms()));
        }
        s.ps.sweep(Side::Agents, None);
        let released = s.rdp.pause_input().await;
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_paused", json!({"by": "agent"}));
        let mut v = json!({
            "session": s.name(), "state": "PAUSED", "control": "user",
            "message": "The agent is paused: the user controls the desktop in the application's view. Input tools and tmux_rdp_exec refuse until the user hands control back; only the user can resume.",
        });
        if let Err(e) = released {
            v["note"] = json!(format!("Releasing the keys failed: {}", e.message()));
        }
        Ok(v)
    }

    /// Port of `cmd_resume` without `--czlowiek`: the agent cannot take control back from the user.
    pub fn resume(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_foreign_person(&s, who, "tmux_rdp_resume")?;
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

    /// `resume --czlowiek`: the user hands control back (the window's button; the test driver plays the user).
    pub fn resume_by_user(&self, name: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if !s.paused.swap(false, Ordering::SeqCst) {
            return false;
        }
        s.rdp.resume_input();
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.powershell_to_agents(&s);
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "rdp_resumed", json!({"by": "user"}));
        true
    }

    /// The user takes the desktop in the window (the original `rdp.sh pause` run by the human, the viewer's
    /// "take control"): the agents' input and `exec` are refused until [`RdpManager::resume_by_user`], keys the
    /// client holds are released. `by` is the user's label, kept for the sessions panel. False when there is no such
    /// session or it was already paused (then nothing changes, also not who paused it).
    pub async fn pause_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if s.paused.swap(true, Ordering::SeqCst) {
            return false;
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some((by.to_string(), now_ms()));
        s.ps.sweep(Side::Agents, None);
        let released = s.rdp.pause_input().await;
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "rdp_paused", json!({"by": "user", "user": by, "keys_released": released.is_ok()}));
        true
    }

    /// The user's mouse and keyboard from the window's view. Only while the agents are paused (the original: the
    /// viewer is view-only until `pause`); otherwise refused with `not_paused`. Counts as input sent to the session, so
    /// an approval held before it can no longer be redeemed. Not recorded in the audit log: what the user types may
    /// be a password.
    pub async fn user_input(&self, name: &str, events: &[partnerit_rdp::InputEvent]) -> Result<(), Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no RDP session '{}'.", shown(name))));
        };
        // The person's own session: while the person holds it (or has paused the agent it was handed to), under the
        // lock the hand-over's first step takes (job-w646.5).
        let _person = self.user_may_act(&s, "input").await?;
        if events.is_empty() {
            return Ok(());
        }
        // A pointer that only passes over the desktop changes no line.
        if events.iter().all(|e| matches!(e, partnerit_rdp::InputEvent::MouseMove { .. })) {
            s.ctx.note_send();
        } else {
            s.ctx.note_person_input();
        }
        s.rdp.input_from_user(events).await.map_err(|e| Fail::new(code::NOT_AVAILABLE, "input_failed", e.message()).with("session", json!(s.name())))
    }

    /// The person's clipboard text for the session, from the window. Only while the agents are paused, like input
    /// (`not_paused`); the text passes secret detection first (`clipboard_secret`, an incident and an audit record
    /// with the rule), then it becomes the session's next paste. The audit record carries the length, never the text.
    pub async fn user_clipboard_set(&self, name: &str, text: &str) -> Result<(), Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no RDP session '{}'.", shown(name))));
        };
        let _person = self.user_may_act(&s, "the clipboard").await?;
        if let Err(rule) = partnerit_desktop_tools::clipboard::check_to_session(&self.audit, &self.incidents, &s.ctx, text, partnerit_desktop_tools::guard::POWERSHELL) {
            return Err(Fail::new(code::BLOCKED, "clipboard_secret", format!("The clipboard text holds a secret (rule {rule}); nothing was sent.")).with("rule", json!(rule)));
        }
        s.ctx.note_send();
        s.rdp.set_clipboard_text(text).await.map_err(clipboard_fail)
    }

    /// The text the session last copied, for the person's window (it may wait a moment for a fetch in flight); `None`
    /// when the session has not copied text. Recorded by its length.
    pub async fn user_clipboard_get(&self, name: &str) -> Result<Option<String>, Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no RDP session '{}'.", shown(name))));
        };
        let text = s.rdp.clipboard_text(Duration::from_secs(2)).await.map_err(clipboard_fail)?;
        partnerit_desktop_tools::clipboard::record_from_session(&self.audit, &s.ctx, text.as_ref().map(|t| t.chars().count()).unwrap_or(0));
        Ok(text)
    }

    /// The user ends the session from the window, whoever holds it (the page asks for confirmation first): keys
    /// released, the connection closed, the directory removed, the lease forgotten. False when there is no such
    /// session.
    pub async fn disconnect_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        match &s.person {
            // The person's own session: the record names the person, not the conversation it was last handed to.
            Some(_) => record_with(&self.audit, &s.ctx.user_context(), &s.name(), "rdp_disconnect", json!({"by": "user", "user": by, "opened_by": "user"})),
            None => record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "rdp_disconnect", json!({"by": "user", "user": by})),
        }
        let reason = s.rdp.disconnect().await;
        self.cleanup(&s, &reason.message());
        true
    }

    // ---- exec

    /// Port of `cmd_exec` (worker mode): the guard and the approval gate, then the job through the worker; the output
    /// is redacted, cut and appended to the session's PowerShell log.
    pub async fn exec(&self, who: &ConversationId, name: Option<&str>, command: &str, timeout: Option<Duration>, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_rdp_exec");
        let (tool, field, text) = ("exec", "command", command);
        let secret = partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, &format!("tmux_rdp_{tool}"), field, text, approval, partnerit_desktop_tools::guard::POWERSHELL);
        let r = self.exec_on(&s, who, command, timeout, approval, secret.as_ref(), &mut sh).await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_on(
        &self,
        s: &Arc<RdpSession>,
        who: &ConversationId,
        command: &str,
        timeout: Option<Duration>,
        approval: Option<&str>,
        secret: Option<&SecretCall>,
        sh: &mut Shield,
    ) -> Result<Value, Fail> {
        if command.trim().is_empty() {
            return Err(Fail::usage("parameter `command` is required"));
        }
        let tmo = timeout.unwrap_or(self.settings.exec_timeout);
        let t = self.lease(s, who, tmo + Duration::from_secs(30))?;
        self.connected(s)?;
        self.not_paused(s)?;
        let block = guard::decide_exec(command);
        // The lock before the gate (job-jxay, see `action_for_gate`); the worker's state is then read under it, which
        // is a read of its heartbeat file.
        let g = self.action_for_gate(s, &block, approval).await?;
        self.still(s, who)?;
        self.not_paused(s)?;
        let mut notes = t.notes.clone();
        // Before the gate: its measurement is the first thing of this call that runs in PowerShell.
        notes.extend(self.without_passwords(s, who, g.is_some()).await?);
        self.gate(s, who, "exec", "command", command, None, block, approval, secret, sh).await?;
        let st = s.share.alive().await;
        let WorkerState::Running(beat) = st else {
            return Err(Fail::new(
                code::NOT_AVAILABLE,
                "no_worker",
                format!("The PowerShell worker is not running ({}): nothing was sent. Start it: tmux_rdp_worker with action start.", st.describe()),
            )
            .with("session", json!(s.name())));
        };
        let _g = match g {
            Some(g) => g,
            None => self.action(s).await?,
        };
        self.still(s, who)?;
        self.not_paused(s)?;
        if let Some(b) = beat.busy_with() {
            let whose = if s.ps.is_person_job(b) { "the person's command, job" } else { "job" };
            notes.push(format!("The worker is busy with {whose} {b}: this job waits in the queue and runs after it (the time limit of {} s counts from now).", tmo.as_secs()));
        }
        if s.ps.take_person_used() {
            notes.push("NOTE: the person used this PowerShell since your last command, or started it anew: its current directory, variables and modules may have changed. Check what your command depends on.".into());
        }
        s.ctx.note_send();
        if let Some(w) = secret {
            w.ran();
        }
        let id = worker::new_job_id();
        let run = match self.run_job(s, who, &id, command, tmo, false, None).await {
            Ok(r) => r,
            Err(f) if !notes.is_empty() => return Err(f.with("notes", json!(notes))),
            Err(f) => return Err(f),
        };
        let had_output = run.output.is_some();
        let (out, cut_from) = match run.output {
            Some(o) => (o.text, o.cut_from),
            None => {
                notes.push("WARNING: the worker wrote no output file for this job, so the output above is empty for lack of data and not necessarily because the command printed nothing; the result is uncertain. Check the effect another way (a screenshot, or a read-only command) before you repeat the command.".into());
                (String::new(), None)
            }
        };
        let red = sh.text("output", &out);
        s.ps.finished(&id, Some(run.exit_code), had_output.then_some((red.as_str(), cut_from)));
        let logged = match cut_from {
            Some(size) => format!("{red}[the output is cut here: it had {size} bytes, of which the first {} were read]\n", worker::OUTPUT_READ_MAX),
            None => red.clone(),
        };
        let entry = worker::ps_log_entry(&now_text(), who.id8(), &id, &run.exit_code.to_string(), &guard::written(command), &logged);
        self.append_ps_log(s, &entry);
        let total = cut_from.map_or(red.len(), |size| size as usize);
        let (output, cut) = cut_redacted(red, MAX_OUTPUT_BYTES);
        if cut || cut_from.is_some() {
            notes.push(partnerit_tool_common::limits::cut(
                "output",
                output.len(),
                Some(total),
                "bytes",
                "the first",
                "one tool result is limited to 200000 bytes; the end of the output was dropped, the command itself ran to its end",
                "Write the output to a file on the server (then read it in parts with tmux_rdp_read), or filter it in the command (Select-Object -First, Select-String).",
            ));
        }
        let mut v = json!({"session": s.name(), "job": id, "exit_code": run.exit_code, "output": output});
        if let Some(a) = approval {
            v["approval"] = json!(a);
        }
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
        Ok(v)
    }

    /// Runs one read-only PowerShell command through the worker for another layer of the application on an agent's
    /// behalf (the knowledge base's Windows collectors), with the checks of `exec` in the same order: the lease of
    /// `who`, a connected session, the user's pause, the guard, a running worker, one action at a time. The job's
    /// `rdp_exec_sent` and `rdp_exec_result` records also carry `tool` and `label`.
    ///
    /// Differences from `exec`, as `SshManager::run_labelled` differs from `tmux_ssh_run`: there is no approval gate (a
    /// command the guard would hold or refuse is refused, fail closed: these commands are read-only), and the output
    /// is returned as the worker wrote it, NOT redacted, so the caller's own secret check sees it and raises the
    /// incidents. The caller must not hand it to a model or write it anywhere before redacting it. The session's
    /// PowerShell log gets the redacted output.
    #[allow(clippy::too_many_arguments)]
    pub async fn exec_labelled(&self, who: &ConversationId, name: &str, command: &str, timeout: Duration, tool: &'static str, label: &str) -> Result<LabelledExec, Fail> {
        let s = self.resolve(who, Some(name))?;
        let _t = self.lease(&s, who, timeout + Duration::from_secs(30))?;
        self.connected(&s)?;
        self.not_paused(&s)?;
        // These commands are the application's own: one with a secret is a defect, not an agent's choice.
        if let Some(block) = guard::secret_in(command).map(|c| Block::Secret(c.rule)).or_else(|| guard::decide_exec(command)) {
            let why = match &block {
                Block::Secret(rule) => format!("it looks like it holds a secret (rule {rule})"),
                Block::NeedsApproval { rule: Some(rule), .. } => format!("the guard would hold it for approval (rule {rule})"),
                Block::NeedsApproval { risks, .. } => format!("the guard would hold it for approval ({})", risks.join(", ")),
            };
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_refused", json!({"tool": tool, "label": label, "reason": why}));
            return Err(Fail::new(code::BLOCKED, "blocked", format!("The {label} command of {tool} was not sent: {why}. Commands of other layers are read-only and pass no approval.")).with("session", json!(s.name())));
        }
        let st = s.share.alive().await;
        let WorkerState::Running(_) = st else {
            return Err(Fail::new(
                code::NOT_AVAILABLE,
                "no_worker",
                format!("The PowerShell worker is not running ({}): nothing was sent. Start it: tmux_rdp_worker with action start.", st.describe()),
            )
            .with("session", json!(s.name())));
        };
        let _g = self.action(&s).await?;
        self.still(&s, who)?;
        self.not_paused(&s)?;
        self.without_passwords(&s, who, true).await?;
        s.ctx.note_send();
        let id = worker::new_job_id();
        let run = self.run_job(&s, who, &id, command, timeout, false, Some((tool, label))).await?;
        {
            let out = run.output.as_ref();
            let red = partnerit_secrets::redact(out.map_or("", |o| o.text.as_str())).text;
            s.ps.finished(&id, Some(run.exit_code), out.map(|o| (red.as_str(), o.cut_from)));
        }
        // What is left would look like the whole answer to the caller, so there is none.
        if let Some(size) = run.output.as_ref().and_then(|o| o.cut_from) {
            return Err(Fail::new(code::NOT_AVAILABLE, "output_too_large", format!("The {label} command of {tool} printed {size} bytes; at most {} are read, so its output was not used.", worker::OUTPUT_READ_MAX)).with("session", json!(s.name())));
        }
        let output = run.output.map(|o| o.text);
        let red = partnerit_secrets::redact(output.as_deref().unwrap_or("")).text;
        self.append_ps_log(&s, &worker::ps_log_entry(&now_text(), who.id8(), &id, &run.exit_code.to_string(), &guard::written(command), &red));
        Ok(LabelledExec { exit_code: run.exit_code, output })
    }

    fn append_ps_log(&self, s: &RdpSession, entry: &str) {
        use std::io::Write as _;
        let p = s.share.path(&s.ps_log);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = f.write_all(entry.as_bytes());
        }
    }

    /// Submits a job and waits for its end (the polling of `cmd_exec`). `internal`: the gate's measurement. `label`: the
    /// tool and label of another layer's command ([`RdpManager::exec_labelled`]), added to the job's records.
    #[allow(clippy::too_many_arguments)]
    async fn run_job(&self, s: &RdpSession, who: &ConversationId, id: &str, command: &str, tmo: Duration, internal: bool, label: Option<(&str, &str)>) -> Result<JobResult, Fail> {
        let shown_cmd = if internal { "(impact measurement of the approval gate, read-only)".to_string() } else { guard::written(command) };
        let by = By::Agent(who.clone());
        let job = Job { id, by, side: Side::Agents, label, kind: Kind::Command, shown: &shown_cmd, listed: !internal };
        s.ps.submit(job, who.as_str(), command, &|| self.agents_turn(s, who))?;
        // The call may be dropped at any wait below.
        let watched = Watched { s, id };
        let labelled = |mut v: Value| {
            if let Some((tool, l)) = label {
                v["tool"] = json!(tool);
                v["label"] = json!(l);
            }
            v
        };
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_sent", labelled(json!({"job": id, "command": shown_cmd, "internal": internal})));
        let start = Instant::now();
        loop {
            // The session went to somebody else: a job that still waits must not run in their hands, and what a running one
            // prints is not for this conversation any more. A job already taken ends by itself.
            if let Err(gone) = self.book.leases().check(&s.id(), who) {
                let ran = !s.ps.withdraw(id);
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_abandoned", labelled(json!({"job": id, "ran": ran, "internal": internal})));
                let what = if ran { "The command had been started and may have run to its end; its result is not returned." } else { "The command was still waiting and was removed from the queue; it will not run." };
                return Err(self.busy(s, who, gone).with("job", json!(id)).with("note", json!(what)));
            }
            // The pause takes the waiting jobs out itself (`PowerShell::sweep`).
            if s.ps.not_run(id) || (s.paused() && s.ps.withdraw(id)) {
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_abandoned", labelled(json!({"job": id, "ran": false, "internal": internal})));
                return Err(Fail::new(code::BUSY, "paused", "The user took control while the command waited for the worker. The command was removed from the queue; it did not run. Wait for the user.")
                    .with("session", json!(s.name()))
                    .pending(format!("NOT DONE — the user has control of session '{}'.", s.name()), None));
            }
            // Read before the look for the end file: a worker that ended by itself wrote that first.
            let lost = s.ps.lost(id);
            if s.share.done_exists(id) {
                // On Windows the file exists before its content (spike pitfall 14).
                let seen = Instant::now();
                let done = || {
                    s.share.done(id).map(Option::unwrap_or_default).map_err(|e| {
                        s.share.finish(id);
                        Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The end file of job {id} is not one the worker writes ({e}), so the result of the command is unknown: it may have run. Check its effect another way (a screenshot, or a read-only command) before you repeat it."))
                            .with("session", json!(s.name()))
                            .with("job", json!(id))
                    })
                };
                let mut text = done()?;
                while worker::strip_bom(&text).trim().is_empty() && seen.elapsed() < worker::DONE_CONTENT_WAIT {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    text = done()?;
                }
                s.share.finish(id);
                let exit_code = worker::parse_done(&text);
                let output = s.share.output(id);
                if internal {
                    s.ps.finished(id, Some(exit_code), None);
                }
                record_with(
                    &self.audit,
                    &s.ctx.context_for(who),
                    &s.name(),
                    "rdp_exec_result",
                    labelled(json!({"job": id, "exit_code": exit_code, "output_bytes": output.as_ref().map(|o| o.cut_from.unwrap_or(o.text.len() as u64)), "internal": internal})),
                );
                // The caller notes the end, with the output as the log has it.
                std::mem::forget(watched);
                return Ok(JobResult { exit_code, output });
            }
            // Waiting on would keep the action lock from everybody, also from the person who starts a new PowerShell.
            if let Some(how) = lost {
                s.share.finish(id);
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_abandoned", labelled(json!({"job": id, "ran": true, "internal": internal})));
                let what = if how == Lost::Ended {
                    "PowerShell ended while the command ran".to_string()
                } else {
                    format!("PowerShell was replaced by a new one while the command ran; the old one may still finish it and then write {id}.out (tmux_rdp_read)")
                };
                return Err(Fail::new(code::NOT_AVAILABLE, "worker_ended", format!("{what}. The result of the command is unknown: it may have run in part or whole. Check its effect before you repeat it."))
                    .with("session", json!(s.name()))
                    .with("job", json!(id)));
            }
            if start.elapsed() >= tmo {
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_timeout", json!({"job": id, "after_s": tmo.as_secs(), "internal": internal}));
                let msg = if s.ps.timed_out(id) {
                    // A job not taken disappears from the queue: it will not run later, unexpectedly.
                    format!("TIME LIMIT ({} s): no end file. The worker did not take the job (busy with an earlier command, or gone: tmux_rdp_worker with action status). The job was removed from the queue; it will not run.", tmo.as_secs())
                } else {
                    format!("TIME LIMIT ({} s): no end file. The command is still running in the worker. Wait, then read {id}.out with tmux_rdp_read; if it hangs, start a new worker (tmux_rdp_worker with action start: the old one finishes its command and exits).", tmo.as_secs())
                };
                return Err(Fail::new(code::TIMEOUT, "timeout", msg).with("session", json!(s.name())).with("job", json!(id)));
            }
            if s.ended() {
                // Not the words of `connected`: this command was sent, and it may be what ended the session (`logoff`, a restart).
                let ran = !s.ps.withdraw(id);
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_exec_abandoned", labelled(json!({"job": id, "ran": ran, "internal": internal})));
                let why = s.rdp.end_reason().map(|r| r.message()).unwrap_or_default();
                let what = if ran {
                    "The command had been sent and may have run in part or whole; its result is unknown. A command that logs off, restarts or shuts down the computer ends the session itself. Connect again and check its effect before you repeat it."
                } else {
                    "The command was still waiting and did not run."
                };
                return Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("RDP session '{}' ended ({why}) before the command gave a result. {what} {}", s.name(), Self::setup_instructions()))
                    .with("session", json!(s.name()))
                    .with("job", json!(id)));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// `cmd_log` on the PowerShell log: this conversation's entries only, the last `lines` lines.
    pub async fn log(&self, who: &ConversationId, name: Option<&str>, lines: usize) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_rdp_log");
        let r = async {
            let _t = self.lease(&s, who, Duration::from_secs(30))?;
            // The session can write the log too, so only its end is read.
            let (raw, more) = worker::read_end(&s.share.path(&s.ps_log), 4 * MAX_FILE_BYTES).unwrap_or_default();
            let raw = String::from_utf8_lossy(&raw).into_owned();
            let mine = worker::ps_log_of(&raw, who.id8());
            if mine.is_empty() {
                let note = if more {
                    format!("No entries of this conversation in the last {} bytes of the PowerShell log; what is before them was not read.", 4 * MAX_FILE_BYTES)
                } else {
                    "No entries of this conversation in the PowerShell log.".to_string()
                };
                return Ok(json!({"session": s.name(), "log": s.ps_log, "entries": "", "note": note}));
            }
            let red = sh.text("log", &mine);
            let window = worker::last_lines(&red, lines);
            let total = window.len();
            let (text, cut) = cut_redacted(window, MAX_OUTPUT_BYTES);
            let mut v = json!({"session": s.name(), "log": s.ps_log, "entries": text});
            if cut {
                v["note"] = json!(partnerit_tool_common::limits::cut(
                    "log",
                    text.len(),
                    Some(total),
                    "bytes",
                    "the first",
                    "one tool result is limited to 200000 bytes; the end of the requested lines was dropped",
                    "Ask for fewer `lines`, or read the log file in parts with tmux_rdp_read.",
                ));
            } else if more && red.lines().count() < lines {
                v["note"] = json!(format!("Only the last {} bytes of the PowerShell log were read: there may be older entries of this conversation.", 4 * MAX_FILE_BYTES));
            }
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    // ---- files

    fn share_name(name: &str) -> Result<(), Fail> {
        if name.is_empty() || name.len() > 128 || name.contains(['/', '\\']) || name.starts_with('.') || name.chars().any(char::is_control) {
            return Err(Fail::usage(format!("give a plain file name of the share, without a path: '{}'", shown(name))));
        }
        Ok(())
    }

    /// Port of `cmd_put`, with the content as text instead of a workstation path (see the tool): writes `name` to
    /// the share, where the session reads it as `\\tsclient\ai\<name>`.
    pub async fn put(&self, who: &ConversationId, name: Option<&str>, file: &str, content: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_rdp_put");
        let r = async {
            Self::share_name(file)?;
            if file == worker::AGENT_FILE || file == worker::GEN_FILE || file == worker::ALIVE_FILE || file == worker::LEDGER_FILE || file == worker::QUEUE_DIR || file == s.ps_log || worker::job_of_file(file).is_some() || self.settings.worker.script().is_some_and(|(n, _)| n == file) {
                return Err(Fail::usage(format!("'{}' is a file of the worker's protocol; choose another name", shown(file))));
            }
            if content.len() > MAX_FILE_BYTES {
                return Err(Fail::usage(format!("the content is larger than {MAX_FILE_BYTES} bytes")));
            }
            let _t = self.lease(&s, who, Duration::from_secs(30))?;
            self.connected(&s)?;
            if let Some(secret) = guard::secret_in(content) {
                let call = partnerit_tool_common::command::Sent { tool: "tmux_rdp_put", field: "content", text: content, who: Some(who), approved: false };
                partnerit_tool_common::command::refused(&*s.ctx, &self.incidents, call, &secret);
                let rule = secret.rule;
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_input_blocked", json!({"tool": "put", "category": "secret", "rule": rule}));
                return Err(Fail::new(code::BLOCKED, "blocked_secret", format!("BLOCKED (secret in the content, rule {rule}): nothing was written. Credentials go to the server only through the user.")));
            }
            // A file on the share is counted as input, so it is written under the action lock (job-jxay): otherwise it
            // could land between the gate's check of an approved `exec` and that job, which may run the file. As the
            // original, whose `lease_acquire` took the `flock` for every command, `cmd_put` included.
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let p = s.share.path(file);
            if p.symlink_metadata().is_ok_and(|m| !m.is_file()) {
                return Err(Fail::usage(format!("'{}' exists on the share and is not a file", shown(file))));
            }
            std::fs::write(&p, content).map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The session's shared folder could not be used ({e}): the file operation failed on the application's side, not in the Windows session. Nothing was changed on the server. A repeat is unlikely to help; tell the user.")))?;
            if !worker::inside(&s.share.dir, &p) {
                let _ = std::fs::remove_file(&p);
                return Err(Fail::usage("the file name leads outside the share"));
            }
            s.ctx.note_send();
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "rdp_put", json!({"file": file, "bytes": content.len()}));
            Ok(json!({"session": s.name(), "file": file, "bytes": content.len(), "in_session": format!("{}\\{file}", worker::SHARE)}))
        }
        .await;
        self.done(sh, r)
    }

    /// Port of `cmd_read`: a file of the share. Another conversation's job files are refused (code 10); the
    /// PowerShell log shows this conversation's entries; the text is redacted before it is returned.
    pub async fn read(&self, who: &ConversationId, name: Option<&str>, file: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_rdp_read");
        let r = async {
            Self::share_name(file)?;
            let _t = self.lease(&s, who, Duration::from_secs(30))?;
            let p = s.share.path(file);
            if !p.is_file() {
                return Err(Fail::new(code::NOT_AVAILABLE, "no_file", format!("There is no file '{}' on the session's share, so nothing was read. A command writes its output to <job>.out only when it ran through tmux_rdp_exec; check the name, or write the file first with tmux_rdp_put.", shown(file))));
            }
            if !worker::inside(&s.share.dir, &p) {
                return Err(Fail::usage("the file name leads outside the share"));
            }
            if let Some(job) = worker::job_of_file(file) {
                if s.share.owner_of(job).as_deref() != Some(who.as_str()) {
                    return Err(Fail::new(code::NOT_OWNER, "not_owner", format!("File {} belongs to a command of another conversation (or its owner is unknown): outputs of other conversations are not shown to this one, so nothing was read. Read the output of your own commands, or ask the user.", shown(file))));
                }
            }
            let size = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
            let bytes = {
                use std::io::Read as _;
                let mut f = std::fs::File::open(&p).map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The session's shared folder could not be used ({e}): the file operation failed on the application's side, not in the Windows session. Nothing was changed on the server. A repeat is unlikely to help; tell the user.")))?;
                let mut b = Vec::new();
                f.by_ref().take(MAX_FILE_BYTES as u64).read_to_end(&mut b).map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The session's shared folder could not be used ({e}): the file operation failed on the application's side, not in the Windows session. Nothing was changed on the server. A repeat is unlikely to help; tell the user.")))?;
                b
            };
            let text = String::from_utf8_lossy(&bytes);
            let text = if file == s.ps_log { worker::ps_log_of(&text, who.id8()) } else { worker::strip_bom(&text).to_string() };
            let red = sh.text("content", &text);
            let (content, cut) = cut_redacted(red, MAX_OUTPUT_BYTES);
            let content_len = content.len();
            let mut v = json!({"session": s.name(), "file": file, "bytes": size, "content": content});
            if cut || size > MAX_FILE_BYTES {
                v["note"] = json!(partnerit_tool_common::limits::cut(
                    "file",
                    content_len,
                    Some(size),
                    "bytes",
                    "the first",
                    "one tool result is limited to 200000 bytes and at most 1 MiB of a file is read; the rest of the file stays on the share",
                    "Have a command write the part you need (for example the last lines) to a smaller file, then read that file.",
                ));
            }
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }
}

/// A worker's start until it reports: [`crate::powershell::State::Starting`] ends with it, however the wait ends.
struct Starting<'a> {
    s: &'a RdpSession,
    gen: String,
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        self.s.ps.start_ended(&self.gen);
    }
}

/// A job whose end a call waits for. A job that ended keeps what was noted of it.
struct Watched<'a> {
    s: &'a RdpSession,
    id: &'a str,
}

impl Drop for Watched<'_> {
    fn drop(&mut self) {
        self.s.ps.abandoned(self.id);
    }
}

struct JobResult {
    exit_code: i32,
    output: Option<worker::Output>,
}

/// The result of [`RdpManager::exec_labelled`].
#[derive(Debug, Clone)]
pub struct LabelledExec {
    pub exit_code: i32,
    /// The job's output as the worker wrote it, NOT redacted; `None` when there was no output file.
    pub output: Option<String>,
}

/// The gate's PowerShell measurement through the session's worker (the original ran it as `rdp.sh exec -t 25`). The
/// script is the gate's own read-only one; it goes as an internal job (recorded, not in the PowerShell log, not
/// counted as input).
struct WorkerExecutor<'a> {
    mgr: &'a RdpManager,
    s: Arc<RdpSession>,
    who: ConversationId,
}

impl PowerShellExecutor for WorkerExecutor<'_> {
    fn state(&self) -> BoxFuture<'_, Result<DesktopState, partnerit_gate::report::Unavailable>> {
        Box::pin(async move {
            if self.s.ended() {
                return Err(partnerit_gate::report::Unavailable::NoSession);
            }
            Ok(DesktopState { server: Some(self.s.server()), paused: self.s.paused(), worker: self.s.share.alive().await.running() })
        })
    }

    fn run<'a>(&'a self, script: &'a str, timeout: Duration) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        Box::pin(async move {
            let id = worker::new_job_id();
            match self.mgr.run_job(&self.s, &self.who, &id, script, timeout, true, None).await {
                Ok(JobResult { output: Some(worker::Output { cut_from: Some(size), .. }), .. }) => Err(ExecError::Failed(format!("the measurement printed {size} bytes, more than are read"))),
                Ok(r) => Ok(ExecOutput { exit_code: r.exit_code, stdout: r.output.map(|o| o.text).unwrap_or_default(), server: Some(self.s.server()), ..ExecOutput::default() }),
                Err(f) if f.code == code::TIMEOUT => Ok(ExecOutput { exit_code: 124, server: Some(self.s.server()), timed_out_after_secs: Some(timeout.as_secs()), ..ExecOutput::default() }),
                Err(f) => Err(ExecError::Failed(f.message)),
            }
        })
    }
}

struct RdpExecutors<'a, 'b>(&'a WorkerExecutor<'b>);

impl Executors for RdpExecutors<'_, '_> {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_posix(&self, _session: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _session: &str) -> Option<&dyn PowerShellExecutor> {
        Some(self.0)
    }
}

/// The credential source of one connect: the password from the responder, the account the agent named.
struct Creds {
    no_operator: Arc<AtomicBool>,
    responder: Arc<dyn RdpResponder>,
    audit: Arc<Writer>,
    ctx: Arc<RdpCtx>,
    purpose: String,
    account: String,
    domain: Option<String>,
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for Creds {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture {
        let fut = self.responder.password(PasswordRequest {
            session: self.ctx.name(),
            purpose: self.purpose.clone(),
            account: self.account.clone(),
            domain: self.domain.clone(),
            fingerprint: request.fingerprint,
            server_name: request.server_name.clone(),
        });
        let audit = self.audit.clone();
        let ctx = self.ctx.clone();
        let username = self.account.clone();
        let domain = self.domain.clone();
        let responder = self.responder.clone();
        let no_operator = self.no_operator.clone();
        Box::pin(async move {
            match fut.await {
                PasswordAnswer::Password(password) => {
                    record(&audit, &ctx, "rdp_password_prompt", json!({"fingerprint": request.fingerprint.hex(), "outcome": "provided"}));
                    CredentialAnswer::Provided(Credentials { username, domain, password })
                }
                PasswordAnswer::Cancel => {
                    // Without a window the cancel is the responder's refusal, not the human's choice.
                    let outcome = if responder.operator_attached() {
                        "cancelled"
                    } else {
                        no_operator.store(true, Ordering::SeqCst);
                        NO_OPERATOR_WINDOW
                    };
                    record(&audit, &ctx, "rdp_password_prompt", json!({"fingerprint": request.fingerprint.hex(), "outcome": outcome}));
                    CredentialAnswer::Cancel
                }
            }
        })
    }
}

/// How a connect of an agent signs in.
#[derive(Clone, Copy)]
enum SignIn<'a> {
    Password { domain: Option<&'a str> },
    Entra { device: Option<&'a str> },
}

/// The Entra side of a connect: the device name given, or else the host. Checked before anything is connected.
fn entra_target(target: &Target, account: &str, domain: Option<&str>, device: Option<&str>) -> Result<EntraTarget, Fail> {
    let refused = |e: EntraError| Fail::new(code::USAGE, e.code(), format!("{}. Nothing was done.", e.message()));
    if !is_user_name(account) || domain.is_some() {
        return Err(refused(EntraError::AccountNeeded));
    }
    let device = Device::parse(device.unwrap_or(&target.host)).map_err(refused)?;
    Ok(EntraTarget { device, account: account.to_string() })
}

/// The fields of a record or a result that say a connect signs in with Entra. A password connection has none.
fn name_entra(data: &mut Value, entra: Option<&EntraTarget>) {
    if let Some(e) = entra {
        data["sign_in"] = json!("entra");
        data["device_name"] = json!(e.device.as_str());
    }
}

/// The source of the Entra sign-in of one connect: the responder's.
struct EntraSource {
    no_operator: Arc<AtomicBool>,
    responder: Arc<dyn RdpResponder>,
    audit: Arc<Writer>,
    ctx: Arc<RdpCtx>,
    purpose: String,
}

impl CredentialSource<EntraRequest, EntraAnswer> for EntraSource {
    fn credentials(&self, request: EntraRequest) -> EntraFuture {
        let mut data = json!({"fingerprint": request.fingerprint.hex(), "device_name": request.device.as_str()});
        let fut = self.responder.entra(EntraSignInRequest { session: self.ctx.name(), purpose: self.purpose.clone(), request });
        let (audit, ctx, responder, no_operator) = (self.audit.clone(), self.ctx.clone(), self.responder.clone(), self.no_operator.clone());
        Box::pin(async move {
            let answer = fut.await;
            data["outcome"] = json!(match &answer {
                EntraAnswer::SignedIn(_) => "signed_in",
                EntraAnswer::Failed(e) => {
                    data["error"] = json!(e.code());
                    data["aadsts"] = json!(e.aadsts());
                    "failed"
                }
                // Without a window the cancel is the responder's refusal, not the human's choice.
                EntraAnswer::Cancel if !responder.operator_attached() => {
                    no_operator.store(true, Ordering::SeqCst);
                    NO_OPERATOR_WINDOW
                }
                EntraAnswer::Cancel => "cancelled",
            });
            record(&audit, &ctx, "rdp_entra_prompt", data);
            answer
        })
    }
}

/// The trust decision of one connect: the known-certificates file, and the responder for a new or changed one.
struct Trust {
    store: KnownHostsFile,
    responder: Arc<dyn RdpResponder>,
    audit: Arc<Writer>,
    ctx: Arc<RdpCtx>,
    purpose: String,
    no_operator: Arc<AtomicBool>,
}

impl TrustDecision for Trust {
    fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String> {
        self.store.known(target)
    }

    fn known_device(&self, target: &Target) -> Result<Option<KnownDevice>, String> {
        self.store.known_device(target)
    }

    fn remember_device(&self, target: &Target, device: &KnownDevice) {
        let _ = self.store.set_device(target, device);
    }

    fn ask(&self, question: TrustQuestion) -> TrustFuture {
        let presented = question.presented.hex();
        let changed = question.known.is_some();
        let chain_valid = question.chain_valid;
        let device = question.device.as_ref().map(|d| d.id.clone());
        let fut = self.responder.certificate(CertificateRequest { session: self.ctx.name(), purpose: self.purpose.clone(), question });
        let audit = self.audit.clone();
        let ctx = self.ctx.clone();
        let responder = self.responder.clone();
        let no_operator = self.no_operator.clone();
        Box::pin(async move {
            let a = fut.await;
            // Without a window the cancel is the responder's refusal, not the human's choice.
            let outcome = if a == TrustAnswer::Cancel && !responder.operator_attached() {
                no_operator.store(true, Ordering::SeqCst);
                NO_OPERATOR_WINDOW.to_string()
            } else {
                format!("{a:?}")
            };
            let mut data = json!({"fingerprint": presented, "changed": changed, "chain_valid": chain_valid, "outcome": outcome});
            if let Some(d) = device {
                data["entra_device"] = json!(d);
            }
            record(&audit, &ctx, "rdp_certificate_prompt", data);
            a
        })
    }

    fn remember(&self, target: &Target, fingerprint: &Fingerprint) {
        let _ = self.store.set(target, fingerprint);
    }
}

/// A clipboard operation of the session that failed: its own message, never the text.
fn clipboard_fail(e: partnerit_rdp::SessionError) -> Fail {
    match e {
        partnerit_rdp::SessionError::TooLarge { limit } => Fail::new(code::USAGE, "too_large", format!("The clipboard text is larger than the limit of {limit} bytes: a larger text would not fit the clipboard channel of the session. Nothing was copied. Send a shorter text, or write it to a file with tmux_rdp_put.")).with("limit", json!(limit)),
        other => Fail::new(code::BUSY, "clipboard_failed", format!("The clipboard could not be used: {}. Nothing was copied. Take a screenshot to see the state of the desktop before you try again.", other.message())),
    }
}

/// The agent's note on a logon Windows holds with one of its dialogs (job-4lj.129). Answering the dialog can sign
/// another person's account out of the computer, so the agent asks the user first.
fn logon_held_note(n: partnerit_rdp::LogonNotice) -> String {
    format!(
        "NOTE: Windows has not finished the logon: {}. The dialog is in the session's picture: take a screenshot. Answering \
         it can sign another person's account out of the computer; ask the user before you do.",
        n.message()
    )
}

#[cfg(test)]
mod entra_tests;
#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod powershell_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_target_names_the_argument_the_limit_and_the_reason() {
        let m = RdpManager::checked_target("srv.example.test", Some(70000), "admin", None).unwrap_err().message;
        assert!(m.contains("`port` is 70000") && m.contains("1 to 65535") && m.contains("16 bits") && m.contains("Nothing was done"), "{m}");
        let m = RdpManager::checked_target("srv.example.test", None, "-x", None).unwrap_err().message;
        assert!(m.contains("account name '-x' is not accepted") && m.contains("must not start with a symbol") && m.contains("never for the password"), "{m}");
        let m = RdpManager::checked_target("srv.example.test", None, "admin", Some("bad domain")).unwrap_err().message;
        assert!(m.contains("domain 'bad domain' is not accepted") && m.contains("Nothing was done"), "{m}");
    }

    #[test]
    fn a_held_logon_names_the_other_account() {
        let note = logon_held_note(partnerit_rdp::LogonNotice::SessionContention);
        assert!(note.contains("another account is signed in") && note.contains("ask the user"), "{note}");
    }

    #[test]
    fn names_and_accounts() {
        assert_eq!(default_name(&Target::new("win01.example.com", 3389).unwrap()), "ai-win01");
        assert_eq!(default_name(&Target::new("127.0.0.1", 33890).unwrap()), "ai-127-0-0-1-33890");
        assert!(valid_account("Administrator"));
        assert!(valid_account("svc.backup@corp.example"));
        assert!(!valid_account("-oProxy"));
        assert!(!valid_account("a b"));
        assert!(valid_domain("CORP"));
        assert!(!valid_domain("CORP\\x"));
        assert!(valid_session_name("ai-win01"));
        assert!(!valid_session_name("default"));
    }
}
