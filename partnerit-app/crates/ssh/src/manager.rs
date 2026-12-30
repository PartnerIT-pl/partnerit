//! SSH sessions of the application: port of `cmd_connect` (`tmux.sh:1343-1465`) with `connect_parse`,
//! `connect_pick_name`, `connect_finish` and `rename_session`; `cmd_su` (1754-1918); `cmd_status`, `cmd_sessions`,
//! `cmd_release`; the lease functions (404-538, 1675-1701); and the session operations on top of `partnerit-term-proto`.
//!
//! Deliberate differences from the original, each also noted where it happens:
//! - The terminal is a terminal of the application's core and `ssh` is its program (argv), not a command typed into
//!   a local shell: when `ssh` ends, the terminal ends, so a command can never fall through to the local machine (the
//!   original refused that case with `require_ready`'s "not in SSH" check). The askpass variables go in the terminal's
//!   environment (`RunSpec`), not on the typed command line.
//! - The human answers `ssh`'s questions in the application's window through the askpass mode ([`crate::askpass`]), never
//!   in the terminal; with no window the original fell back to the terminal (`tmux attach`).
//! - Sessions live in memory and are keyed by a fixed id; the name (`ai-<host>`) is what agents use and changes once,
//!   after login, as in the original.
//! - A takeover of another conversation's active lease is the user's action in the application ([`SshManager::takeover`]);
//!   no tool does it. The agent is told to ask the user.
//! - Leases: concurrent tool calls of one conversation keep the longest running reservation (see [`SshManager::lease`];
//!   decision for the job-8vg.7 note).
//! - No `--force` and no KeePassXC integration; `targets` and `defaults` are not ported (the application keeps its own
//!   list of systems, a later package).
//! - The approval gate (blast-radius' hold of `tmux.sh run|start --force` and of risky `send-raw`/`keys` text,
//!   `assessTmux`) is part of the tools: a call that needs the user's approval is held, measured read-only in the same
//!   session and returned at once with an approval id; the agent waits with `approval_wait` and repeats the call with
//!   `approval` ([`SshManager::set_approvals`], `approval_gate` below). Without the approvals service such a call is
//!   refused, fail closed.
//! - Secrets (work package 6.2): every result and error of the tools is redacted with the session's numbering
//!   before it is returned ([`crate::shield`]); each distinct secret is an incident through the manager's incident
//!   sink ([`SshManager::set_incident_sink`], by default the audit log). The original returned output as it was.

use crate::askpass::{AskpassLaunch, AskpassService, PromptAnswer, PromptKind};
use crate::audit::{event, record, record_by_user, summary, AuditObserver, LastCommand, SessionCtx};
use crate::guard::{kind_name, Block, SshGuard};
use crate::shield::{Shield, SinkSlot};
use partnerit_secrets::IncidentSink;
use partnerit_approvals::{Approvals, HoldSpec, State as ApprovalState, Status as ApprovalStatus};
use partnerit_classify::guard::{assess_posix, Assessment, Context as GuardContext, Refusal};
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::report::{Note, UnmeasuredAction};
use partnerit_gate::{Executors, HoldItem, PosixExecutor, PowerShellExecutor, RemotePosixExecutor, SessionLineRunner};
use partnerit_term_proto::SendKind;
use partnerit_audit::{Event, Writer};
use partnerit_core_client::{AttachOptions, Client, HistoryPolicy, RunSpec};
use partnerit_identity::ConversationId;
use partnerit_lease::{Consent, LeaseError, ReleaseOutcome};
use partnerit_tool_common::command::{SecretCommand, Sent};
use partnerit_tool_common::lease::LeaseBook;
use partnerit_tool_common::workspace::{GateSlot, Passage};
use partnerit_term_proto::{Baseline, ModelStatus, PaneState, RunOptions, SessionConfig, TermError, TermSession, TypedInput};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod forward;
mod person;
pub(crate) mod screen;
mod workspace;
pub use forward::{Forward, ForwardInfo, LocalEnd};
pub use person::{HostKey, PersonHook, PersonInfo, PersonOpen, PersonOpened, WindowInputError};

/// Exit codes of the original (`tmux.sh:83-93`), as reported to agents.
pub use partnerit_term_proto::exit_code as code;

/// Longest command output returned to the agent; the rest is cut with a note (the original warned at 1900 lines,
/// tmux's history limit; the port keeps every line, so the limit is the size of a tool result).
pub const MAX_OUTPUT_BYTES: usize = 200_000;

/// Where to connect: account, host and port. Names, not secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub user: String,
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Port of `connect_parse`'s checks: nothing that `ssh` could take for an option or a shell for syntax.
    pub fn parse(target: &str, port: Option<i64>) -> Result<Target, Fail> {
        let Some((user, host)) = target.split_once('@') else {
            return Err(Fail::usage(format!(
                "`target` is '{}', but ACCOUNT@HOST is expected: ssh needs both the account and the host to connect. Nothing was done. Ask the user for the account name and the host; never for the password.",
                shown(target)
            )));
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$").unwrap().is_match(user) {
            return Err(Fail::usage(format!(
                "The account name '{}' in `target` is not accepted: it may hold only letters, digits, '.', '_' and '-' and must not start with '-' or '.', so that ssh cannot take it for an option. Nothing was done. Ask the user for the exact account name.",
                shown(user)
            )));
        }
        if !partnerit_credentials::valid_host(host) {
            return Err(Fail::usage(format!(
                "The host '{}' in `target` is not accepted: it must be a DNS name or an IP address, so that ssh cannot take it for an option or shell syntax. Nothing was done. Ask the user for the host name or address.",
                shown(host)
            )));
        }
        let port = port.unwrap_or(22);
        if !(1..=65535).contains(&port) {
            return Err(Fail::usage(partnerit_tool_common::limits::out_of_range(
                "port",
                port,
                1,
                65535,
                "",
                "a TCP port number has to fit in 16 bits and 0 is not a port to connect to",
                "Ask the user for the SSH port of the host (usually 22).",
            )));
        }
        Ok(Target { user: user.into(), host: host.into(), port: port as u16 })
    }

    /// `user@host:port` (the original's `@ai_cel`).
    pub fn label(&self) -> String {
        format!("{}@{}:{}", self.user, self.host, self.port)
    }

    fn destination(&self) -> String {
        format!("{}@{}", self.user, self.host)
    }

    /// The temporary name before login: `ai-<first label of the host>` or the address with dashes, plus the port when
    /// it is not 22 (`connect_parse`).
    pub fn temporary_name(&self) -> String {
        let h = &self.host;
        let base = if h.contains(':') || h.chars().all(|c| c.is_ascii_digit() || c == '.') {
            h.replace(['.', ':'], "-")
        } else {
            h.split('.').next().unwrap_or(h).to_string()
        };
        if self.port == 22 {
            format!("ai-{base}")
        } else {
            format!("ai-{base}-{}", self.port)
        }
    }
}

use partnerit_credentials::shown;

fn valid_session_name(n: &str) -> bool {
    Regex::new(r"^ai-[A-Za-z0-9_-]+$").unwrap().is_match(n)
}

/// A refused or failed operation, for the tool layer: the original's exit code, a short kind and the message for the
/// agent (English; never text the human typed).
#[derive(Debug, Clone)]
pub struct Fail {
    pub code: i32,
    pub kind: &'static str,
    pub message: String,
    /// Extra fields for the agent (session, state, last line, ...).
    pub data: Value,
    /// Set for a state that is not done yet and not a failure (held for approval, still running, waiting for the
    /// user, paused by the user): the tool layer returns it as a normal result with this headline instead of an error
    /// (job-mltw; see `partnerit_mcp::pending` for why this differs from the original's exit codes). Library callers
    /// still get it as an `Err` with its kind.
    pub pending: Option<partnerit_mcp::pending::Note>,
}

/// A call that began before the person took the terminal, and typed nothing ([`SshManager::in_turn`]).
const TURN_OVER: &str = "user_took_over";

impl Fail {
    pub fn new(code: i32, kind: &'static str, message: impl Into<String>) -> Fail {
        Fail { code, kind, message: message.into(), data: json!({}), pending: None }
    }

    pub fn usage(message: impl Into<String>) -> Fail {
        Fail::new(code::USAGE, "usage", message)
    }

    fn with(mut self, key: &str, v: Value) -> Fail {
        self.data[key] = v;
        self
    }

    fn from_term(e: &TermError) -> Fail {
        let kind = match e {
            TermError::TerminalGone { .. } => "session_ended",
            TermError::PromptNotProven { .. } => "prompt_not_proven",
            TermError::NotReady { .. } | TermError::ScreenUnknown | TermError::UnsupportedShell => "not_ready",
            TermError::Dirty { .. } => "terminal_blocked",
            TermError::Timeout { .. } => "timeout",
            TermError::Blocked { .. } => "blocked",
            TermError::Usage(_) => "usage",
            TermError::Protocol { .. } => "protocol_error",
            TermError::Locked { .. } => "locked",
            TermError::InputHeld => "password_question_open",
            TermError::TurnOver => TURN_OVER,
            TermError::LineUnknown { .. } => "line_not_seen",
            TermError::NotOwner { .. } => "not_owner",
            TermError::JobStartFailed { .. } => "job_start_failed",
        };
        let f = Fail::new(e.exit_code(), kind, e.to_string());
        match e {
            // Waiting for the user, not a failure (job-mltw): a normal result whose first line says nothing was sent.
            TermError::InputHeld => f.pending("NOT SENT — the user is answering a password question in this terminal.", None),
            // The agent's next step is known and nothing went wrong.
            TermError::LineUnknown { .. } => f.pending("NOT SENT — Enter would run a line the application has not seen yet.", None),
            _ => f,
        }
    }

    /// Marks the failure as a pending state (see [`Fail::pending`]).
    pub fn pending(mut self, headline: impl Into<String>, next: Option<String>) -> Fail {
        self.pending = Some(partnerit_mcp::pending::Note::new(headline, next));
        self
    }

    /// The message as the tool returns it: a JSON object.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"error": self.kind, "exit_code": self.code, "message": self.message});
        if let Value::Object(m) = &self.data {
            for (k, x) in m {
                v[k] = x.clone();
            }
        }
        v
    }
}

/// Settings of the SSH layer. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct SshSettings {
    /// The `ssh` program.
    pub program: PathBuf,
    /// Options put before `--` on every `ssh` command line, after the original's own (`-p`, `ServerAliveInterval`).
    /// Empty in the application: the user's `~/.ssh/config` applies. Tests set `-F`, `UserKnownHostsFile` and friends
    /// here, because `ssh` reads the configuration of the account's home directory whatever `$HOME` says.
    pub extra_args: Vec<String>,
    /// The environment of `ssh` (it inherits the core's, not the application's): `HOME`, `USER`, `PATH`, `LANG`,
    /// `SSH_AUTH_SOCK`, ... The askpass variables are added per launch.
    pub env: BTreeMap<String, String>,
    /// Longest wait for the remote prompt in `connect` (`-t`, 90 s).
    pub connect_wait: Duration,
    /// Longest wait for `su`'s password prompt (`-t`, 20 s).
    pub su_wait: Duration,
    /// After the password was typed: longest wait for `su`'s result (20 s in the original: 40 x 0.5 s).
    pub su_result_wait: Duration,
    /// Idle time after which another conversation may take a session (`SESJA_WYGASA_PO`, 120 s).
    pub lease_ttl: Duration,
    /// Terminal size (`tmux new-session -x 220 -y 50`).
    pub cols: u16,
    pub rows: u16,
    /// Base settings of every session's terminal protocol (timeouts); the guard and the observer are set per session.
    pub term: SessionConfig,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
}

impl SshSettings {
    /// The application's defaults: the system `ssh`, the environment variables `ssh` needs taken from the
    /// application's own environment.
    pub fn from_environment() -> SshSettings {
        let mut env = BTreeMap::new();
        for k in ["HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR"] {
            if let Ok(v) = std::env::var(k) {
                env.insert(k.to_string(), v);
            }
        }
        // Windows: also the variables of a logon, the same that the terminal gives `ssh`. Without `ProgramData` (and `SystemRoot`)
        // the OpenSSH of Windows ends at once with 255, so `ssh -G` and `ssh-keygen` of `evidence.rs` read no host key and no
        // SSH host was identified.
        #[cfg(windows)]
        env.extend(partnerit_core_client::EnvPolicy::user().vars().clone());
        env.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        SshSettings {
            program: PathBuf::from("ssh"),
            extra_args: Vec::new(),
            env,
            connect_wait: Duration::from_secs(90),
            su_wait: Duration::from_secs(20),
            su_result_wait: Duration::from_secs(20),
            lease_ttl: partnerit_lease::DEFAULT_TTL,
            cols: 220,
            rows: 50,
            term: SessionConfig::default(),
            user_id: None,
        }
    }
}

/// Where a session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// `ssh` runs, the remote prompt has not appeared yet (the human may be answering the password window).
    Connecting,
    Ready,
    Closed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Connecting => "CONNECTING",
            Phase::Ready => "READY",
            Phase::Closed => "CLOSED",
        }
    }
}

/// One SSH session.
pub struct SshSession {
    pub(crate) ctx: Arc<SessionCtx>,
    pub target: Target,
    pub(crate) term: TermSession,
    address: String,
    launch: Mutex<Option<AskpassLaunch>>,
    /// `ssh`'s questions shown to the human during the login ([`AskpassLaunch::questions`]); readable after the launch
    /// was dropped.
    questions: Arc<AtomicU64>,
    phase: Mutex<Phase>,
    auto_name: bool,
    /// `uid:user@host` from the remote shell after login.
    identity: Mutex<Option<String>>,
    /// What the connect learned about the host, for the system registry (set once, at login).
    evidence: Mutex<Option<partnerit_systems::Evidence>>,
    /// The baseline of the conversation that holds the lease (the original's `linia_bazowa`).
    baseline: Mutex<Option<(ConversationId, Baseline)>>,
    created_ms: u64,
    /// The user's pause (work package 1.9): while set, no tool sends anything to the session.
    paused: Mutex<Option<Paused>>,
    /// Set by `resume`: the next successful sending call tells the agent that the user had the session and that the
    /// prompt check ran.
    resumed_notice: AtomicBool,
    /// Counts the inputs of the window ([`SshManager::window_input`]), and what the count was at the last pause: what the
    /// person types and what the terminal answers is not for the agents.
    person_inputs: AtomicU64,
    inputs_at_pause: AtomicU64,
    /// Serialises the operations that type a `run`-kind line into the terminal or depend on the session's per-send
    /// state (job-4lj.137); taken through [`SshManager::operation`]. See there.
    ops: tokio::sync::Mutex<()>,
    /// Set for a session the person opened from the window (design job-w646.1, 6.2; [`SshManager::open_person`]);
    /// `None` for an agent's session.
    person: Option<person::PersonState>,
    /// Who opened it, and whether the workspace gate let its opener have it (`workspace.rs`).
    passage: Passage,
    /// Finishing a login is one call's work: the connect that waits for it, or the first call that finds it done, while others
    /// wait ([`SshManager::finish_connecting`], job-g04a). Never held while the person is asked.
    finishing: tokio::sync::Mutex<()>,
    /// The login ended in a program instead of a shell (`screen.rs`), while the phase is [`Phase::Connecting`].
    no_shell: AtomicBool,
    /// Its opening was recorded then.
    told_opened: AtomicBool,
    /// The conversations for which the workspace gate judged the host without the machine's name (`workspace.rs`).
    judged_unnamed: Mutex<Vec<ConversationId>>,
    /// The connect calls that wait for the person's word on this session.
    asking: std::sync::atomic::AtomicUsize,
}

/// The user's pause of a session: the agents may read it but not type into it; the user has the keyboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paused {
    /// Who paused it (the logged-in user of the window).
    pub by: String,
    pub since_ms: u64,
}

impl SshSession {
    pub fn id(&self) -> u64 {
        self.ctx.id
    }

    pub fn name(&self) -> String {
        self.ctx.name()
    }

    /// Host and port, the same for every session on the server.
    pub(crate) fn server(&self) -> String {
        format!("{}:{}", self.target.host, self.target.port)
    }

    /// Whether the person has typed into the terminal since they paused the agents.
    fn typed_in_pause(&self) -> bool {
        self.paused().is_some() && self.person_inputs.load(Ordering::SeqCst) != self.inputs_at_pause.load(Ordering::SeqCst)
    }

    pub fn phase(&self) -> Phase {
        *self.phase.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set_phase(&self, p: Phase) {
        *self.phase.lock().unwrap_or_else(|x| x.into_inner()) = p;
    }

    /// Marks a finished login; `false` when the session was closed meanwhile, which it stays.
    fn opened(&self) -> bool {
        let mut phase = self.phase.lock().unwrap_or_else(|x| x.into_inner());
        if *phase != Phase::Closed {
            *phase = Phase::Ready;
        }
        *phase == Phase::Ready
    }

    pub fn identity(&self) -> Option<String> {
        self.identity.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The identity the remote shell reported with a command's end marker. Added for job-8vg.36: the identity was set
    /// only at login, so after `su` (and after leaving su's shell) `tmux_ssh_status`, `tmux_ssh_sessions` and the
    /// sessions panel showed the login account; now every marker-read identity updates it.
    fn note_identity(&self, identity: &str) {
        if !identity.is_empty() {
            *self.identity.lock().unwrap_or_else(|p| p.into_inner()) = Some(identity.to_string());
        }
    }

    /// The evidence for the system registry, once the login finished: the address of the target, the machine name
    /// the remote shell reported and the fingerprints of the host key `ssh` accepted (empty when they could not be
    /// read from the workstation's known-hosts files, see the `evidence` module). Public data, not a secret.
    pub fn host_evidence(&self) -> Option<partnerit_systems::Evidence> {
        self.evidence.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The terminal's address on the core (for the window's terminal panel).
    pub fn terminal_address(&self) -> &str {
        &self.address
    }

    /// The user's pause, if the session is paused.
    pub fn paused(&self) -> Option<Paused> {
        self.paused.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn baseline_for(&self, who: &ConversationId) -> Option<Baseline> {
        match &*self.baseline.lock().unwrap_or_else(|p| p.into_inner()) {
            Some((c, b)) if c == who => Some(*b),
            _ => None,
        }
    }

    /// The screen's last non-blank line, raw: for the prompt checks only. What is shown or recorded is
    /// [`SshSession::shown_last_line`].
    fn last_line(&self) -> String {
        self.term.with_model(|m| m.last_nonblank_line())
    }

    /// The last non-blank lines of the terminal (also after it ended), at most `n`, raw: for the reason of a failure
    /// only. What is shown or recorded is [`SshSession::shown_tail`].
    fn tail(&self, n: usize) -> Vec<String> {
        self.term.with_model(|m| model_tail(m, n))
            .into_iter()
            .filter(|l| !screen::is_transfer_line(l))
            .collect()
    }

    /// The last non-blank lines of the terminal, at most `n`, as an agent or the audit log gets them: cut from the
    /// terminal's text after it was redacted as a whole ([`crate::shield::cut_tail`], job-5d5.6). The original quoted
    /// the pane's lines as they were.
    fn shown_tail(&self, sink: &SinkSlot, field: &str, n: usize) -> Vec<String> {
        let lines = self.screen_lines();
        crate::shield::cut_tail(&self.ctx, sink, field, &lines, n)
    }

    /// The terminal's text the shown cuts are taken from: the screen and the history above it ([`lead_lines`]). For a
    /// session the person opened, only the lines after the baseline of the conversation the person handed it to, and
    /// nothing without one (design job-w646.1, 7.5: `status`'s last line, the failure texts and the `gone` lines are
    /// cut from the baseline there). No counterpart in the original, which quoted the pane as it was.
    fn screen_lines(&self) -> Vec<String> {
        // Also of an agent's session in which the person typed during a pause.
        if self.person.is_some() || self.term.is_person_origin() {
            return self.person_lines();
        }
        // `ssh`'s own summary at the end of a connection hides what the server said last.
        let mut lines = self.term.with_model(lead_lines);
        if self.term.with_model(|m| !m.is_live()) {
            lines.retain(|l| !screen::is_transfer_line(l));
        }
        lines
    }

    /// The screen's last non-blank line as an agent or the audit log gets it (see [`SshSession::shown_tail`]); empty
    /// when the screen shows nothing.
    fn shown_last_line(&self, sink: &SinkSlot, field: &str) -> String {
        if self.last_line().trim().is_empty() {
            return String::new();
        }
        self.shown_tail(sink, field, 1).pop().unwrap_or_default()
    }
}

/// For [`crate::audit::ScreenSource::page`], asked later.
fn page_lines(s: &Arc<SshSession>) -> Box<dyn Fn() -> Option<usize> + Send + Sync> {
    let s = Arc::downgrade(s);
    Box::new(move || {
        s.upgrade()?.term.with_model(|m| {
            let shown = || m.lines_from(m.log_total()).0.iter().rposition(|l| !l.trim().is_empty()).map_or(0, |i| i + 1);
            m.full_screen().then(shown)
        })
    })
}

/// For [`crate::audit::ScreenSource::menu`], asked later.
fn menu_source(s: &Arc<SshSession>) -> Box<dyn Fn() -> Option<partnerit_tool_common::menu::Screen> + Send + Sync> {
    let s = Arc::downgrade(s);
    Box::new(move || s.upgrade()?.menu_screen())
}

/// The text a cut of the last lines is taken from: the screen and [`crate::shield::SCREEN_LEAD_LINES`] lines of the
/// history above it.
fn lead_lines(m: &partnerit_term_proto::ScreenModel) -> Vec<String> {
    m.lines_from(m.log_total().saturating_sub(crate::shield::SCREEN_LEAD_LINES as u64)).0
}

/// The last non-blank lines of a terminal's model, at most `n`.
fn model_tail(m: &partnerit_term_proto::ScreenModel, n: usize) -> Vec<String> {
    // Not the whole history: this is asked after every change of the screen while a login is watched.
    let (lines, _) = m.lines_from(m.log_total().saturating_sub(10 * n as u64));
    let lines: Vec<String> = lines.into_iter().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

/// A session as listed for an agent or the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub name: String,
    pub id: u64,
    /// The fixed audit key (`<transport>-<uid>`): what a held call's `session` carries.
    pub key: String,
    pub target: String,
    pub phase: Phase,
    /// `READY`, `BLOCKED` (dirty), `BUSY` (not at a free prompt; also a login that ended in a program, whose `phase` is then
    /// [`Phase::Ready`]), `CONNECTING`, `CLOSED`.
    pub state: &'static str,
    /// The login ended in a menu or another program of the server, and no shell has been found yet: the tools' state `NO_SHELL`.
    /// `state` is `BUSY` then (or `BLOCKED`), and `phase` [`Phase::Ready`].
    pub no_shell: bool,
    /// With `no_shell`: what is on the screen now (`screen::no_shell_shows`): `program`, `prompt` or `unclear`. `None` otherwise.
    pub no_shell_shows: Option<&'static str>,
    /// The conversation holding the lease, in full (the panel); `None` when free.
    pub holder: Option<ConversationId>,
    pub idle_secs: u64,
    pub identity: Option<String>,
    pub terminal: String,
    pub created_ms: u64,
    /// The user has paused the agents on this session (work package 1.9).
    pub paused: Option<Paused>,
    /// The last command an agent typed (redacted summary), with its time and result.
    pub last_command: Option<LastCommand>,
    /// A session the person opened from the window: its custody (design job-w646.1, 6.4). `None` for an agent's
    /// session.
    pub person: Option<PersonInfo>,
}

/// A background job started through the tools (plan, assumption 4: the jobs outlive the session; after a reconnect the
/// same user sees them as "to take over"). Kept in memory for the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    pub job: String,
    pub session: String,
    pub target: String,
    pub conversation: ConversationId,
    pub started_ms: u64,
    /// The command, redacted and cut to a summary (the panel shows no more than the audit record holds).
    pub command: String,
    /// The last state a tool result reported (`RUNNING pid=..`, `FINISHED rc=0 time=3s`, ...); `RUNNING` at the start.
    /// The window cannot read it from the server by itself (that would type into the terminal): it follows what
    /// `tmux_ssh_jobs`, `_log`, `_wait` and `_stop` saw.
    pub state: String,
    /// The job is known to have ended.
    pub ended: bool,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A lease held for one operation: when it is dropped the reservation ends (`lease_on_exit`), or is shortened to the
/// longest one of this conversation's other operations still running (`partnerit-tool-common`, shared with the RDP, VNC
/// and web tools since job-yd4.9 (2)).
pub(crate) type LeaseTicket<'a> = partnerit_tool_common::lease::Ticket<'a>;

/// All SSH sessions of the application.
pub struct SshManager {
    client: Client,
    askpass: Arc<AskpassService>,
    audit: Arc<Writer>,
    settings: SshSettings,
    /// The leases and the operations in flight (see [`SshManager::lease`]).
    book: LeaseBook,
    sessions: Mutex<Vec<Arc<SshSession>>>,
    /// Sessions that ended, by name, with the reason (so a later call is told what happened) and who had opened it.
    ended: Mutex<HashMap<String, (String, Option<ConversationId>)>>,
    /// Asks the person before an agent of a workspace works on a host of another one (`workspace.rs`).
    gate: GateSlot,
    next_id: AtomicU64,
    connect_lock: tokio::sync::Mutex<()>,
    jobs: Mutex<Vec<JobRecord>>,
    /// Which of them print a secret (job-cdhm).
    job_outputs: Arc<crate::audit::JobOutputs>,
    /// The approval gate's agent-side handle (no decisions), once the application sets it.
    approvals: std::sync::OnceLock<Arc<Approvals>>,
    /// The session state each SSH hold was measured in, by approval id (see `approval_gate`). An entry ends when its
    /// approval is used or withdrawn; one of a cancelled or timed-out hold stays (a few bytes each, for the life of
    /// the manager).
    markers: Mutex<HashMap<String, Marker>>,
    /// Where the incidents of the SSH routes go (tool results, refused commands).
    incidents: Arc<SinkSlot>,
    /// Added in work package 4.2: what is known about the host, added to a successful connect's result
    /// ([`SshManager::set_connect_hook`]).
    connect_hook: std::sync::OnceLock<Arc<dyn ConnectHook>>,
    /// Added in work package 3.2: the SSH tunnels of other layers ([`SshManager::open_forward`]). Not sessions: no tool
    /// of this crate lists or uses them.
    forwards: Mutex<Vec<Arc<forward::ForwardInner>>>,
    /// The system `ssh` passed [`SshManager::ensure_ssh_client`].
    ssh_client_ok: AtomicBool,
    /// Added in job-w646.3: the manager itself, for the tasks that follow a person session (its login and its end).
    me: std::sync::Weak<SshManager>,
    /// Added in job-w646.3: what the application records when a person session logs in or is handed over
    /// ([`SshManager::set_person_hook`]).
    person_hook: std::sync::OnceLock<Arc<dyn PersonHook>>,
}

/// The future a [`ConnectHook`] returns.
pub type HookFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Option<Value>> + Send + 'a>>;

/// Added in work package 4.2: a layer that adds to the result of a successful `tmux_ssh_connect` what it knows about
/// the host (the knowledge base's digest), under the key `knowledge`. Called after the login (or for an existing
/// connection) with the session name; it must not type into the session. `None` adds nothing.
pub trait ConnectHook: Send + Sync {
    fn after_connect<'a>(&'a self, who: &'a ConversationId, session: &'a str) -> HookFuture<'a>;
}

/// Longest wait for the [`ConnectHook`]: after it the connect returns without the `knowledge` field.
pub const CONNECT_HOOK_WAIT: Duration = Duration::from_secs(15);

/// The output of [`SshManager::run_labelled`]: the command's own output, NOT redacted (see there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelledOutput {
    pub output: String,
    pub lines: usize,
    pub exit_code: i32,
    /// `<uid>:<user>@<host>` read in the shell right after the command.
    pub identity: String,
}

/// The state of a session when a hold was measured.
#[derive(Debug, Clone)]
struct Marker {
    /// [`crate::audit::SessionCtx`]'s count of non-internal sends.
    sends: u64,
    /// `pwd -P`; `None` when it could not be read (then only the count is compared, and the re-read must fail too).
    dir: Option<String>,
}

/// The session's working directory (`pwd -P`), read with one internal line.
async fn session_dir(s: &SshSession) -> Option<String> {
    s.ctx.set_internal(true);
    let r = s.term.run("pwd -P", RunOptions { timeout: Some(Duration::from_secs(15)), force: false }).await;
    s.ctx.set_internal(false);
    r.ok().filter(|o| o.exit_code == 0).map(|o| o.output.trim().to_string()).filter(|d| !d.is_empty())
}

/// Longest wait for the previous shell's prompt after `su` gave up (see `su_on`).
const SU_PROMPT_BACK: Duration = Duration::from_secs(5);

fn su_prompt(line: &str) -> bool {
    Regex::new(r"(?i)(hasło|password)[^:]*:\s*$").unwrap().is_match(line)
}

/// What the screen shows and the row the cursor is in. Not the cursor's column: the blank after `Password:` may arrive
/// after the prompt was recognised.
fn prompt_place(s: &SshSession) -> (Vec<String>, u16) {
    s.term.with_model(|m| (m.visible_lines().iter().map(|l| l.trim_end().to_string()).collect(), m.cursor().0))
}

fn su_failed(line: &str) -> bool {
    Regex::new(r"(?i)(^su: |Błąd uwierzytelniania|Authentication failure|incorrect password|niepoprawne hasło)").unwrap().is_match(line)
}

/// How many of the terminal's last lines are read for the reason of a failed connect. `ssh`'s warning about a changed
/// host key is 15 lines long and its first line is the one that names it (found with job-8vg.36: with the last 6 lines
/// only, a changed key was reported as a refused one).
const REASON_LINES: usize = 40;

/// `ssh`'s own messages that tell why a connection failed (`ssh_err` of `cmd_connect`, plus the changed host key).
fn ssh_error_reason(lines: &[String]) -> &'static str {
    let all = lines.join("\n");
    if all.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || all.contains("has changed and you have requested strict checking") {
        "host_key_changed"
    } else if all.contains("Host key verification failed") {
        "host_key_not_accepted"
    } else if all.contains("Permission denied") || all.contains("Too many authentication failures") {
        "authentication_failed"
    } else if all.contains("Connection refused") {
        "connection_refused"
    } else if all.contains("timed out") {
        "connection_timed_out"
    } else if all.contains("Could not resolve") || all.contains("No route to host") {
        "host_unreachable"
    } else if all.contains("Connection closed") {
        "connection_closed"
    } else {
        "ssh_ended"
    }
}

/// The server's forced password change after a login with an expired password: `passwd` runs in the terminal
/// ("WARNING: Your password has expired." / "You must change your password now and log in again!" / "Changing password
/// for <account>." / "Current password: "), before any shell. Added for job-8vg.36; see `connect_raw`. Both are
/// required: one of the change texts among the lines, and a password question as the last line (a login banner that
/// only mentions a password policy must not end a good login). English texts only, like `ssh_error_reason`.
fn password_change_screen(lines: &[String]) -> bool {
    let re = Regex::new(r"(?i)(password has expired|must change your password|required to change your password|password change required|^changing password for )").unwrap();
    let asks = Regex::new(r"(?i)password[^:]*:\s*$").unwrap();
    lines.last().is_some_and(|l| asks.is_match(l)) && lines.iter().any(|l| re.is_match(l.trim()))
}

/// The reason of a connect whose question was refused because no operator window is attached.
const NO_OPERATOR_REASON: &str = partnerit_approvals::operator::NO_OPERATOR_WINDOW;

/// A failed connect: kind `connect_failed`, or `no_operator_window` (with `operator_window: none`) when nobody could
/// answer its question.
fn connect_fail(reason: &str, message: String) -> Fail {
    if reason == NO_OPERATOR_REASON {
        Fail::new(code::NOT_READY, NO_OPERATOR_REASON, message).with(partnerit_approvals::operator::FIELD, json!("none"))
    } else {
        Fail::new(code::NOT_READY, "connect_failed", message)
    }
}

/// What a failed connect's message says about `reason`, the same on every path that reports one.
fn failure_text(reason: &str) -> String {
    match reason {
        NO_OPERATOR_REASON => format!(
            "{}; ssh asked a question only the person can answer (a password, a code or a host key), so the question was refused at once and ssh was ended. {}",
            partnerit_approvals::operator::NO_OPERATOR_TEXT,
            partnerit_approvals::operator::AGENT_ADVICE.trim_end_matches('.')
        ),
        "cancelled_by_user" => "the user cancelled the password window; ssh was ended".to_string(),
        "host_key_changed" => "the server's host key CHANGED since the last connection (possible man-in-the-middle, or a reinstalled server). Tell the user; only they can decide and fix known_hosts. Do not connect again until they have".to_string(),
        "host_key_not_accepted" => "the host key was not accepted".to_string(),
        "authentication_failed" => "authentication failed (wrong password, code or key)".to_string(),
        "password_change_required" => "the account's password has expired and the server asks for a new one in the terminal before any shell starts. The application does not type into that dialogue and ended ssh. Tell the user they must change the password themselves (for example by logging in once in their own terminal), then connect again".to_string(),
        r => r.replace('_', " "),
    }
}

impl SshManager {
    /// `client` is a connection to the application's private core session; `askpass` its password endpoint.
    pub fn new(client: Client, askpass: Arc<AskpassService>, audit: Arc<Writer>, settings: SshSettings) -> Arc<SshManager> {
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        Arc::new_cyclic(|me| SshManager {
            me: me.clone(),
            person_hook: std::sync::OnceLock::new(),
            incidents,
            client,
            askpass,
            audit,
            book: LeaseBook::new(settings.lease_ttl),
            settings,
            sessions: Mutex::new(Vec::new()),
            ended: Mutex::new(HashMap::new()),
            gate: GateSlot::default(),
            next_id: AtomicU64::new(1),
            connect_lock: tokio::sync::Mutex::new(()),
            jobs: Mutex::new(Vec::new()),
            job_outputs: Arc::default(),
            approvals: std::sync::OnceLock::new(),
            markers: Mutex::new(HashMap::new()),
            connect_hook: std::sync::OnceLock::new(),
            forwards: Mutex::new(Vec::new()),
            ssh_client_ok: AtomicBool::new(false),
        })
    }

    /// Refuses when the system `ssh` is missing or not an OpenSSH client 8.4 or later ([`crate::client`]; codes
    /// `ssh_client_missing`, `ssh_client_unsupported`). A success is remembered for the life of the manager; a failure
    /// is checked again on the next call, so installing OpenSSH needs no restart.
    pub(crate) async fn ensure_ssh_client(&self) -> Result<(), Fail> {
        if self.ssh_client_ok.load(Ordering::Relaxed) {
            return Ok(());
        }
        let (program, env) = (self.settings.program.clone(), self.settings.env.clone());
        let checked = tokio::task::spawn_blocking(move || crate::client::check(&program, &env))
            .await
            .unwrap_or_else(|e| Err(crate::client::ClientError::Unsupported { found: format!("the check of ssh -V failed: {e}") }));
        match checked {
            Ok(_) => {
                self.ssh_client_ok.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                eprintln!("[PartnerIT] {}: {}", e.code(), e.message());
                Err(Fail::new(code::USAGE, e.code(), e.message()))
            }
        }
    }

    /// Attaches the layer whose [`ConnectHook`] adds `knowledge` to a successful connect's result (work package 4.2).
    /// Returns `false` when one was already set (it is not replaced). Without one the result is as before.
    pub fn set_connect_hook(&self, hook: Arc<dyn ConnectHook>) -> bool {
        self.connect_hook.set(hook).is_ok()
    }

    /// Connects the approval gate: from now on a command that needs the user's approval is held instead of refused.
    /// Returns `false` when one was already set (it is not replaced).
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.approvals.set(approvals).is_ok()
    }

    /// Replaces where the incidents of the SSH routes go (default: their `secret_detected` record in the audit log,
    /// [`partnerit_secrets::AuditSink`]). Takes effect at once, also for the guards of open sessions. Added in work package
    /// 6.2: the window passes the sink that also feeds the incident panel and the synchronisation queue.
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    /// The shield of one tool result of session `s`, acting conversation `who`.
    fn shield(&self, s: &SshSession, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    /// Redacts a result or an error and records its incidents.
    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    /// Follows a call that sends a secret, for its one incident; `None` for a text without one. Made before the call's
    /// first check: the model has the value whatever becomes of the call.
    fn watch(&self, s: &SshSession, who: &ConversationId, kind: SendKind, text: &str, approval: Option<&str>) -> Option<Watch> {
        self.watch_as(s, who, kind, text, text, approval)
    }

    /// [`SshManager::watch`] for `keys` and `send_raw`: also a secret that this call completes on the line.
    fn watch_typed(&self, s: &SshSession, who: &ConversationId, kind: SendKind, typed: &TypedInput, approval: Option<&str>) -> Option<Watch> {
        self.watch_as(s, who, kind, &crate::guard::secret_text(typed), typed.shown(), approval)
    }

    /// The rule of the secret that the arguments of `keys` or `send_raw` complete on the line which earlier calls began, when
    /// the input alone has none: for the record of the call's arguments, which is written before the call runs. Without a
    /// session name every session is looked at, because the record does not say whose call it is: to withhold too much
    /// costs nothing.
    pub(crate) fn completed_secret(&self, args: &serde_json::Map<String, Value>) -> Option<String> {
        let named = args.get("session").and_then(Value::as_str);
        let keys: Vec<&str> = args.get("keys").and_then(Value::as_array).map(|k| k.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        if keys.len() > partnerit_term_proto::typed::MAX_KEYS {
            return None; // refused before anything is typed
        }
        let text = args.get("text").and_then(Value::as_str);
        self.all().iter().filter(|s| named.is_none_or(|n| s.name() == n)).find_map(|s| {
            let typed = match text {
                Some(text) => s.term.typed_raw(text),
                None => s.term.typed_keys(&keys),
            };
            let line = typed.continued().filter(|_| crate::guard::secret_in(typed.shown()).is_none())?;
            crate::guard::secret_in(&line).map(|found| found.rule.to_string())
        })
    }

    /// `sent`: the text the session's observer will see leave.
    fn watch_as(&self, s: &SshSession, who: &ConversationId, kind: SendKind, text: &str, sent: &str, approval: Option<&str>) -> Option<Watch> {
        let field = match kind {
            SendKind::Run | SendKind::Start => "command",
            SendKind::Keys => "keys",
            SendKind::Raw => "text",
        };
        let call = Sent { tool: &format!("tmux_ssh_{}", kind_name(kind)), field, text, who: Some(who), approved: approval.is_some() };
        let w = SecretCommand::watch(&s.ctx, &self.incidents, call, crate::guard::secret_in(text))?;
        s.ctx.await_send(kind, sent, w.sent_flag());
        if kind == SendKind::Start {
            w.also_as(&partnerit_term_proto::jobs::payload(text));
        }
        Some(w)
    }

    /// `keys` and `send_raw` answer whatever waits in the terminal. A password that a program asks for comes from the
    /// person's window only, so a text with a secret is not typed there (the port's own rule; `run` needs a free prompt).
    fn refuse_at_password_prompt(&self, s: &SshSession, kind: SendKind, watch: &Option<Watch>) -> Result<(), Fail> {
        let Some(w) = watch else { return Ok(()) };
        if !partnerit_tool_common::command::asks_for_password(&s.term.pane_state().last_line) {
            return Ok(());
        }
        let b = Block::Secret(w.rule().to_string());
        SshGuard::record(&self.audit, &s.ctx.audit_context(), &s.name(), kind, "", &b, None);
        Err(Fail::new(code::BLOCKED, "blocked", b.message()).with("session", json!(s.name())))
    }

    /// The options `ssh` is started with, before `--` (the original's `-p` and `ServerAliveInterval`, then the
    /// settings' extra arguments). `ssh -G` for the host-key evidence gets the same ones.
    fn ssh_options(&self, target: &Target) -> Vec<String> {
        let mut options = vec!["-p".to_string(), target.port.to_string(), "-o".into(), "ServerAliveInterval=30".into()];
        options.extend(self.settings.extra_args.iter().cloned());
        options
    }

    pub fn settings(&self) -> &SshSettings {
        &self.settings
    }

    /// The host `ssh` would connect to for `name`: an alias of the ssh configuration gives its `HostName` (`ssh -G`, the
    /// same options as a connect). `None` when the configuration maps the name to itself or `ssh -G` fails. Blocking.
    pub fn resolve_hostname(&self, name: &str) -> Option<String> {
        crate::evidence::effective_hostname(&self.settings.program, &self.settings.extra_args, &self.settings.env, name)
    }

    fn all(&self) -> Vec<Arc<SshSession>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The evidence of the named session for the system registry (see [`SshSession::host_evidence`]); `None` for an
    /// unknown session or one whose login has not finished. Also `None` while the workspace gate has not let the session
    /// pass: whoever records the hosts of the open sessions must not be ahead of the person's answer.
    pub fn host_evidence(&self, session: &str) -> Option<partnerit_systems::Evidence> {
        self.by_name(session).filter(|s| s.passage.passed()).and_then(|s| s.host_evidence())
    }

    fn by_name(&self, name: &str) -> Option<Arc<SshSession>> {
        self.all().into_iter().find(|s| s.name() == name)
    }

    // ---- leases

    /// Port of `lease_acquire`: takes or renews the lease of `s` for `who`, or refuses with code 10 and the original's
    /// guidance. `reservation` keeps the lease active while the operation runs.
    ///
    /// Decision for the job-8vg.7 note: one conversation may run several tool calls at once (agents issue parallel tool
    /// calls). The lease library sets `until = now + max(reservation, ttl)` on every renewal, so a short call would
    /// shorten the reservation of a long `run` still in progress, and the lease could expire under it. So this layer
    /// keeps the conversation's operations in flight and always renews with the longest remaining reservation; when an
    /// operation ends, the reservation becomes the longest of the remaining ones, or ends (`end_reservation`) when none
    /// is left.
    pub(crate) fn lease(&self, s: &SshSession, who: &ConversationId, reservation: Duration) -> Result<LeaseTicket<'_>, Fail> {
        let base = s.term.baseline();
        let ttl = self.settings.lease_ttl.as_secs();
        let ticket = self
            .book
            .acquire(&self.audit, &*s.ctx, who, reservation, base.line, |prev| {
                format!(
                    "NOTE: took over session '{}' from another conversation ({}): it released the session or was idle for more than {ttl} s. The shell state (directory, variables) may have been changed by it; check it before you start.",
                    s.name(),
                    prev.id8()
                )
            })
            .map_err(|e| self.busy(s, who, e))?;
        let mut b = s.baseline.lock().unwrap_or_else(|p| p.into_inner());
        if b.as_ref().map(|(c, _)| c) != Some(who) {
            *b = Some((who.clone(), base));
        }
        Ok(ticket)
    }

    /// One operation on the session at a time (job-4lj.137).
    ///
    /// The lease lets several calls of one conversation use a session at once (an agent may send two tool calls
    /// together), and the terminal's own lock in `partnerit-term-proto` serialises only single exchanges. What lives
    /// between exchanges was shared by those calls: the "internal" and "uncounted" marks the audit observer reads at
    /// each `Sent` event ([`SessionCtx`](crate::audit::SessionCtx)), the guard's one-shot permit, the label of
    /// `run_labelled`, and the approval gate's check that the session is unchanged, which is only meaningful when no
    /// other send can come between the check and the approved command. Seen in e2e-gate: an approved `rm -rf` sent
    /// while another call measured its own hold was recorded internal (so not counted for the markers of other holds),
    /// and a measurement line was recorded as an agent's send.
    ///
    /// So every operation that types a `run`-kind line (`run`, `start`, `stop`, `run_labelled`, `su`, the login's
    /// probes) or passes through the approval gate holds this lock from before the gate to after its send. The
    /// marks are then only ever set by the holder, and the gate's check and the approved send are one step for every
    /// such operation. The lock is taken after `ensure_ready` (which may finish a login, which takes it itself) and
    /// is never taken again inside: the gate's measurement and directory reads only use the terminal's lock.
    ///
    /// Not taken by plain `keys` and `send_raw` (no approval involved; `su` holds those back by itself while the user
    /// answers its password question, `TermSession::hold_input`): they are the rescue tools of a hung command,
    /// which the original also ran without the pane's lock, and they must not wait for the very `run` they interrupt.
    /// Their records are never internal ([`crate::audit::AuditObserver`]); they are always counted. A plain one typed
    /// between the gate's check and the approved send is not caught (a known gap, accepted to keep the rescue tools
    /// free); one typed during a measurement is (it moves the count the hold's marker took). The original ran one command per pane at a time under `flock`
    /// (`pane_exec`, `cmd_su`); the wait is bounded the same way as the terminal's lock (`lock_wait`).
    pub(crate) async fn operation<'a>(&self, s: &'a SshSession) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        let wait = self.settings.term.lock_wait;
        tokio::time::timeout(wait, s.ops.lock()).await.map_err(|_| Fail::from_term(&TermError::Locked { secs: wait.as_secs() }).with("session", json!(s.name())))
    }

    /// [`SshManager::operation`] for `keys` and `send_raw`, only when the approval gate acts on the call (an approval
    /// id is given, or the guard would hold the text: then the gate reads the session and measures or checks it);
    /// `None` for a plain rescue send, which must not wait (see there).
    async fn gate_operation<'a>(&self, s: &'a SshSession, kind: SendKind, typed: &TypedInput, approval: Option<&str>) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
        let gated = approval.is_some() || matches!(crate::guard::judge(&s.ctx, kind, typed).block, Some(Block::NeedsApproval { .. }));
        if gated {
            self.operation(s).await.map(Some)
        } else {
            Ok(None)
        }
    }

    /// Port of `lease_busy_exit`: the session is held by another conversation, or by the person; nothing was sent.
    fn busy(&self, s: &SshSession, who: &ConversationId, e: LeaseError) -> Fail {
        let (holder, idle_secs, requester_lost_it) = match e {
            LeaseError::HeldByOther { holder, idle_secs, requester_lost_it } => (holder, idle_secs, requester_lost_it),
            LeaseError::HeldByPerson { delegated_to, requester_lost_it, .. } => {
                return self.person_refused(s, who, delegated_to, requester_lost_it);
            }
        };
        record(&self.audit, &s.ctx_for(who), "ssh_lease_refused", json!({"holder": holder, "idle_secs": idle_secs}));
        let ttl = self.settings.lease_ttl.as_secs();
        let first = if requester_lost_it {
            format!(
                "This conversation LOST session '{}' to another agent conversation ({holder}), after {ttl} s of idle time of this conversation or by the user's takeover. NOTHING was sent.",
                s.name()
            )
        } else {
            format!("Session '{}' is held by another agent conversation ({holder}). NOTHING was sent.", s.name())
        };
        Fail::new(
            code::NOT_OWNER,
            "held_by_other_conversation",
            format!(
                "session={} state=HELD_BY_AGENT owner={holder} idle={idle_secs}s\n{first}\nDo not fight for the session; ask the user what to do next:\n  - twin session (recommended): a separate session to the same target: tmux_ssh_connect with target \"{}\", port {}, twin true\n  - wait: the session becomes free after {ttl} s of idle time of the other conversation (or when it releases it)\n  - take over: only the user can do that, in the application's sessions panel (the other conversation then loses the session)",
                s.name(),
                s.target.destination(),
                s.target.port
            ),
        )
        .with("session", json!(s.name()))
        .with("state", json!("HELD_BY_AGENT"))
        .with("holder", json!(holder))
        .with("idle_secs", json!(idle_secs))
    }

    /// The session is the person's (design job-w646.1, 7.1): nothing was sent and nothing was read, also by the reading
    /// tools. No counterpart in the original, whose sessions are all held by conversations. The text offers neither
    /// waiting (a person session does not pass on idle) nor the panel's takeover (the owner's decisions of 2026-12-15:
    /// a hand-over only answers the agent's request), and a twin session only when the person agrees.
    fn person_refused(&self, s: &SshSession, who: &ConversationId, delegated_to: Option<String>, taken_back: bool) -> Fail {
        record(&self.audit, &s.ctx_for(who), "ssh_person_refused", json!({"taken_back": taken_back, "delegated": delegated_to.is_some()}));
        let n = s.name();
        let first = match (&delegated_to, taken_back) {
            (_, true) => format!("The person took session '{n}' back from this conversation. NOTHING was sent and nothing was read."),
            (Some(d), false) => format!("Session '{n}' is the person's own session; the person handed it to another agent conversation ({d}). NOTHING was sent and nothing was read."),
            (None, false) => format!("Session '{n}' is the person's own session, opened in the application's window. NOTHING was sent and nothing was read."),
        };
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\n{first}\nDo not look for another way into this host. If you need this session, ask the person once with session_request (protocol \"ssh\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop. Connect a separate session of your own (tmux_ssh_connect with twin true) only when the person says so."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// The user's takeover from the sessions panel (`cmd_takeover`), with the human's consent. Not a tool.
    pub fn takeover(&self, name: &str, who: &ConversationId, consent: Consent) -> Result<Option<ConversationId>, LeaseError> {
        let Some(s) = self.by_name(name) else { return Ok(None) };
        let acq = self.book.leases().takeover(&s.id(), who, consent, s.term.baseline().line)?;
        *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) = Some((who.clone(), s.term.baseline()));
        s.ctx.set_actor(who);
        s.term.end_turn();
        if acq.forced || acq.previous_holder.is_some() {
            event(&self.audit, &s.ctx, Event::LeaseTakenOver { from: acq.previous_holder.clone() });
        }
        Ok(acq.previous_holder)
    }

    // ---- the user's pause (work package 1.9: the counterpart of `ai-sesje`'s "pause / resume")

    /// The user takes the keyboard: from now on every tool that would send something to the session is refused with
    /// `paused_by_user` before anything is sent, until [`SshManager::resume`]; a call that is already waiting types nothing
    /// more ([`SshManager::in_turn`]). Read-only tools keep working and show the pause; the screen only until the person
    /// types, because the terminal shows what they type. The lease is not changed. `by` is the logged-in user of the window; the record names no conversation.
    /// Returns `false` when the session was already paused (nothing changes, nothing is recorded).
    pub fn pause(&self, name: &str, by: &str) -> Result<bool, Fail> {
        let s = self.named(name)?;
        // Added in job-w646.3: a person session the person has not handed over has no agent to pause (and a pause would
        // let the window's input through after a hand-over).
        if s.person.is_some() && self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()) {
            return Err(Fail::new(code::USAGE, "person_session_yours", format!("Session '{}' is the person's own and no agent has it: there is nothing to pause.", s.name())));
        }
        {
            let mut p = s.paused.lock().unwrap_or_else(|p| p.into_inner());
            if p.is_some() {
                return Ok(false);
            }
            s.inputs_at_pause.store(s.person_inputs.load(Ordering::SeqCst), Ordering::SeqCst);
            *p = Some(Paused { by: by.to_string(), since_ms: now_ms() });
        }
        s.term.end_turn();
        // An approval measured before the pause no longer matches the session (see `resume`).
        s.ctx.note_send();
        record_by_user(&self.audit, &s.ctx, "ssh_session_paused", json!({"by": by}));
        Ok(true)
    }

    /// The user hands the session back. Nothing the user typed is seen by the agent, so the session is treated as
    /// changed behind its back: the shell is detected again on the next command; the next `run`, `start`, ... runs the
    /// usual checks (the terminal is not marked dirty, it is at a free prompt) and its result carries a note that the
    /// user had the session; and the count of sends the approval gate compares moves, so an approval that was
    /// measured before the pause is withdrawn (`session_changed`) instead of being redeemed in a state nobody
    /// measured. Returns `false` when the session was not paused.
    pub fn resume(&self, name: &str, by: &str) -> Result<bool, Fail> {
        let s = self.named(name)?;
        if s.paused().is_none() {
            return Ok(false);
        }
        if s.typed_in_pause() {
            // What the person typed, and what the terminal answered, stays theirs also after the pause.
            s.term.mark_person_origin();
            let after = s.term.forget_before(s.term.baseline_after_person());
            if let Some((_, b)) = &mut *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) {
                *b = after;
            }
        }
        if s.paused.lock().unwrap_or_else(|p| p.into_inner()).take().is_none() {
            return Ok(false);
        }
        s.ctx.note_send();
        s.term.forget_shell();
        // The user may have left text on the line: the agent's next Enter would run it.
        s.term.line_changed_by_person();
        s.resumed_notice.store(true, Ordering::SeqCst);
        record_by_user(&self.audit, &s.ctx, "ssh_session_resumed", json!({"by": by}));
        Ok(true)
    }

    /// Runs one call of `who`, for which the pause and the lease are checked inside `call`, and checks at its end that the
    /// person did not take the session over meanwhile. A call can wait for minutes: for another call, for a login, for its
    /// own command, for a job. What it would type after that is refused where it is typed ([`TermSession::in_turn`]); what it
    /// read may hold what the person typed, so it is not returned.
    async fn in_turn<T>(&self, s: &Arc<SshSession>, who: &ConversationId, tool: &'static str, call: impl Future<Output = Result<T, Fail>>) -> Result<T, Fail> {
        // Before the checks inside `call`: a pause that comes between them and this is seen.
        let (turn, inputs) = (s.term.turn(), s.person_inputs.load(Ordering::SeqCst));
        let r = s.term.in_turn(turn, call).await;
        // These quote nothing of the terminal, and say themselves that nothing was sent.
        const OWN: [&str; 8] = ["paused_by_user", "person_session_open", "held_by_other_conversation", "held_for_approval", "approval_not_valid", "session_changed", "blocked", "usage"];
        if matches!(&r, Err(f) if OWN.contains(&f.kind)) {
            return r;
        }
        let unsent = matches!(&r, Err(f) if f.kind == TURN_OVER);
        let typed = s.person_inputs.load(Ordering::SeqCst) != inputs;
        let lost = s.term.turn() != turn && self.book.leases().check(&s.id(), who).is_err();
        if unsent {
            self.refuse_if_paused(s, who, tool)?;
            self.book.leases().check(&s.id(), who).map_err(|e| self.busy(s, who, e))?;
            return r;
        }
        if !typed && !lost {
            return r;
        }
        record(&self.audit, &s.ctx_for(who), "ssh_result_withheld", json!({"tool": tool, "paused": s.paused().is_some(), "lost": lost}));
        Err(Fail::new(
            code::NOT_OWNER,
            TURN_OVER,
            format!(
                "The user took session '{}' over while this call was at work. What the call had typed before that may have run to its end; its output is not shown, because the terminal also shows what the user typed. Do not repeat it before you know its effect: {}.",
                s.name(),
                if lost { "the session is not yours any more, so ask the user" } else { "check it when the user has handed the session back" }
            ),
        )
        .with("session", json!(s.name())))
    }

    fn named(&self, name: &str) -> Result<Arc<SshSession>, Fail> {
        self.by_name(name).ok_or_else(|| Fail::new(code::NO_TERMINAL, "no_session", format!("There is no session '{}'.", shown(name))))
    }

    /// Refuses a call that would send something to a paused session; nothing was sent, nothing leased.
    fn refuse_if_paused(&self, s: &SshSession, who: &ConversationId, tool: &'static str) -> Result<(), Fail> {
        let Some(p) = s.paused() else { return Ok(()) };
        record(&self.audit, &s.ctx_for(who), "ssh_paused_refused", json!({"tool": tool, "by": p.by}));
        Err(Fail::new(
            code::NOT_OWNER,
            "paused_by_user",
            format!(
                "session={} state=PAUSED_BY_USER\nThe user has taken over session '{}' and has the keyboard: NOTHING was sent. Do not look for another route to this host (no twin session, no other tool, no shell of your own) and do not try to take the session back. Wait and try again later; the tools that only read (status, sessions, and capture until the user types) still work; the job tools (jobs, log, wait) type into the terminal and are refused too. If you need the session now, tell the user.",
                s.name(),
                s.name()
            ),
        )
        .with("session", json!(s.name()))
        .with("state", json!("PAUSED_BY_USER"))
        // Waiting for the user, not a failure (job-mltw): a normal result whose first line says nothing was sent.
        .pending(format!("NOT SENT — the user has paused session '{}' and has the keyboard.", s.name()), None))
    }

    /// The result of a call that sent something: after a resume it says that the user had the session.
    fn after_send(&self, s: &SshSession, mut v: Value) -> Value {
        // Job-w646.3: the first sending call after the person's hand-over says whose shell state it is (design 7.3).
        if let Some(note) = self.handed_note(s) {
            match v.get_mut("notes").and_then(Value::as_array_mut) {
                Some(n) => n.push(json!(note)),
                None => v["notes"] = json!([note]),
            }
        }
        if s.resumed_notice.swap(false, Ordering::SeqCst) {
            let note = "NOTE: the user had this session while it was paused and handed it back. The terminal was checked (no dirty mark, a free prompt) before this was sent, but the directory, the variables or the shell may have been changed by the user: check them if they matter.";
            match v.get_mut("notes").and_then(Value::as_array_mut) {
                Some(n) => n.push(json!(note)),
                None => v["notes"] = json!([note]),
            }
        }
        v
    }

    /// A read-only result of a paused session says so.
    fn show_paused(&self, s: &SshSession, mut v: Value) -> Value {
        if s.paused().is_some() {
            v["paused_by_user"] = json!(true);
            v["paused_note"] = json!(format!("The user has paused the agents on session '{}': status works, and capture until the user types; nothing can be sent until the user hands it back.", s.name()));
        }
        v
    }

    /// A job's state as a result reported it.
    fn note_job(&self, job: &str, state: &str, ended: bool) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(j) = jobs.iter_mut().find(|j| j.job == job) {
            j.state = state.to_string();
            j.ended = ended;
        }
    }

    // ---- choosing a session

    fn setup_instructions() -> &'static str {
        "Ask the user for the target: the host (DNS name or IP), the SSH port (22 by default) and the account name. NEVER ask for the password. Then call tmux_ssh_connect with target \"<account>@<host>\" and port. The user answers the password, MFA code, host-key question and security-key touch in the application's password window; you do not see them."
    }

    /// Port of `resolve_session`: the named session; without a name, the one session this conversation holds, or the
    /// only session there is.
    pub(crate) fn resolve(&self, who: &ConversationId, name: Option<&str>) -> Result<Arc<SshSession>, Fail> {
        // An agent in a workspace: a session it may not use is not there, with the words of a name that does not exist.
        let gated = self.gate.of(who).is_some();
        let all = if gated { self.usable(who) } else { self.all() };
        if let Some(n) = name {
            if let Some(s) = all.iter().find(|s| s.name() == n) {
                return Ok(s.clone());
            }
            if let Some(f) = self.unfinished(who, Some(n)).filter(|_| gated) {
                return Err(f);
            }
            let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| !gated || opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
            let msg = match ended {
                Some(why) => format!("Session '{}' has ended: {why}. {}", shown(n), Self::setup_instructions()),
                None => format!(
                    "There is no session '{}'. Sessions: {}. {}",
                    shown(n),
                    if all.is_empty() { "none".into() } else { all.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ") },
                    Self::setup_instructions()
                ),
            };
            return Err(Fail::new(code::NO_TERMINAL, "no_session", msg));
        }
        let mine: Vec<_> = all.iter().filter(|s| self.book.leases().describe(&s.id(), who).is_this_conversation()).cloned().collect();
        if mine.len() == 1 {
            return Ok(mine[0].clone());
        }
        if let Some(f) = self.unfinished(who, None).filter(|_| gated && mine.is_empty()) {
            return Err(f);
        }
        // Design job-w646.1, 7.1: without a name, the person's sessions are never picked (unless handed to `who`, which
        // `mine` covers); they are only named, so the agent can ask for one.
        let (persons, all): (Vec<_>, Vec<_>) = all.into_iter().partition(|s| s.person.is_some() && !self.book.leases().describe(&s.id(), who).is_this_conversation());
        let persons_note = if persons.is_empty() {
            String::new()
        } else {
            format!(
                " The person has their own session(s) open: {}; ask for one with session_request if you need it.",
                persons.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ")
            )
        };
        match all.len() {
            // Job-w646.17 (design 7.6): the person took a session back from this conversation and there is no other
            // to pick; the call goes on with it, and its lease check says "the person took the session back" (the
            // same words as a call that names the session) instead of `no_session`.
            0 => match persons.iter().find(|s| self.book.leases().taken_back_from(&s.id(), who)) {
                Some(lost) => Ok(lost.clone()),
                None => Err(Fail::new(code::NO_TERMINAL, "no_session", format!("There is no SSH session of the agents.{persons_note} {}", Self::setup_instructions()))),
            },
            1 => Ok(all[0].clone()),
            _ => Err(Fail::new(
                code::NOT_READY,
                "several_sessions",
                format!(
                    "There are several sessions; name one in the `session` parameter (do not take one held by another conversation): {}.{persons_note}",
                    all.iter().map(|s| format!("{} [{}]", s.name(), self.book.leases().describe(&s.id(), who))).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }

    // ---- connect

    /// Port of `cmd_connect`: starts `ssh` in a new terminal and waits for the remote prompt; the human answers the
    /// password window meanwhile. `name` is the original's `-n`; `twin` its `--blizniacza`.
    pub async fn connect(&self, who: &ConversationId, target: Target, name: Option<String>, twin: bool, wait: Option<Duration>) -> Result<Value, Fail> {
        let host = target.host.clone();
        let mut r = self.connect_raw(who, target, name, twin, wait).await;
        // Work package 4.2: what is known about the host, for both successful returns (a new login and an existing
        // connection). Bounded in time; a hook that fails or is slow adds nothing and never fails the connect.
        if let Ok(v) = &mut r {
            self.add_knowledge(who, v).await;
        }
        // The session the result names, if it still exists; a failed connect removed it, and its texts (ssh's last
        // lines) are redacted with a context of their own.
        let named = match &r {
            Ok(v) => v["session"].as_str().map(str::to_string),
            Err(f) => f.data["session"].as_str().map(str::to_string),
        };
        let sh = match named.and_then(|n| self.by_name(&n)) {
            Some(s) => self.shield(&s, who, "tmux_ssh_connect"),
            None => Shield::new(
                None,
                partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
                partnerit_secrets::Where { system: Some(host.clone()), host: Some(host), session: None },
                "tmux_ssh_connect",
            ),
        };
        self.done(sh, r)
    }

    /// Adds what is known about the host of the session that `v` names, once a shell has told the machine's name.
    async fn add_knowledge(&self, who: &ConversationId, v: &mut Value) {
        let Some(hook) = self.connect_hook.get() else { return };
        let session = v["session"].as_str().map(str::to_string);
        if let Some(n) = session.filter(|n| self.by_name(n).is_some_and(|s| s.phase() == Phase::Ready)) {
            if let Ok(Some(k)) = tokio::time::timeout(CONNECT_HOOK_WAIT, hook.after_connect(who, &n)).await {
                v["knowledge"] = k;
            }
        }
    }

    async fn connect_raw(&self, who: &ConversationId, target: Target, name: Option<String>, twin: bool, wait: Option<Duration>) -> Result<Value, Fail> {
        if let Some(n) = &name {
            if !valid_session_name(n) {
                return Err(Fail::usage(format!(
                    "The session name '{}' is not accepted: it must be `ai-` followed by letters, digits, '-' or '_' (for example ai-web01), so that every session of the agents is recognisable. Nothing was done. Give another name, or leave `name` out to get one made from the host.",
                    shown(n)
                )));
            }
        }
        // Work package 1.6c checked here that the password helper existed. The askpass mode is this program itself, so
        // the check is now that the system `ssh` can use it (OpenSSH 8.4 or later), before anything starts.
        self.ensure_ssh_client().await?;
        let wait = wait.unwrap_or(self.settings.connect_wait);
        let gated = self.gate.of(who);
        if let Some(gate) = &gated {
            // Nothing is sent to the address, and no lock is held, while the person decides.
            gate.before_connect(who, &[workspace::address_of(&target)], workspace::PROTOCOL).await.map_err(workspace::refused)?;
        }
        let guard = self.connect_lock.lock().await;
        if let Some(gate) = &gated {
            if let Some(s) = self.to_join(who, &target, name.as_deref(), twin) {
                if s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
                    self.close_session(&s, "the SSH connection had ended").await;
                } else {
                    drop(guard);
                    return self.join_gated(gate, &s, who, wait).await;
                }
            }
        }
        // The target already has a session: find it by target, not by name (`@ai_cel`).
        if !twin {
            // Job-w646.3: the join skips the person's sessions, unless the person handed that one to `who`; a person
            // session to the same host refuses the connect (design job-w646.1, 7.1; the owner's decision 2).
            let existing = self.all().into_iter().find(|s| {
                s.target == target && name.as_ref().is_none_or(|n| *n == s.name()) && (s.person.is_none() || self.book.leases().describe(&s.id(), who).is_this_conversation())
            });
            if existing.is_none() {
                if let Some(p) = self.person_session_to(&target, who) {
                    drop(guard);
                    if !self.gate.usable(who, workspace::PROTOCOL, &p.name()) {
                        return Err(workspace::person_is_there());
                    }
                    return Err(self.person_session_open(&p, who));
                }
            }
            if let Some(s) = existing {
                if s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
                    self.close_session(&s, "the SSH connection had ended").await;
                } else {
                    drop(guard);
                    self.refuse_if_paused(&s, who, "tmux_ssh_connect")?;
                    let t = self.lease(&s, who, Duration::ZERO)?;
                    let mut v = if s.without_shell() {
                        self.no_shell_state(&s)
                    } else {
                        json!({
                            "session": s.name(), "state": s.phase().as_str(), "target": target.label(),
                            "message": "the connection already exists; not connecting a second time",
                        })
                    };
                    if !t.notes.is_empty() {
                        v["notes"] = json!(t.notes);
                    }
                    return Ok(v);
                }
            }
        }
        if let Some(n) = &name {
            if let Some(s) = self.by_name(n) {
                if !self.gate.usable(who, workspace::PROTOCOL, n) {
                    return Err(Fail::new(code::NOT_READY, "name_taken", format!("The session name '{n}' is taken. Give another name.")));
                }
                return Err(Fail::new(
                    code::NOT_READY,
                    "name_taken",
                    format!("Session '{n}' is connected to another target ({}). Give another name or disconnect that session.", s.target.label()),
                ));
            }
        }
        let auto_name = name.is_none();
        // `connect_pick_name`: a free name; a twin session always gets one.
        let name = name.unwrap_or_else(|| {
            let base = target.temporary_name();
            let mut n = base.clone();
            let mut i = 2;
            while self.by_name(&n).is_some() {
                n = format!("{base}-{i}");
                i += 1;
            }
            n
        });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ctx = Arc::new(SessionCtx::new(id, &name, self.settings.user_id.clone(), &target.host, target.port));
        ctx.set_actor(who);
        let launch = self.askpass.register(&name, &format!("ssh {} port {}", target.destination(), target.port));
        launch.set_conversation(who.as_str());
        let (term, address, launch) = self.launch_ssh(&ctx, &target, &name, id, "ssh", &screen::VERBOSE.map(String::from), launch, "ssh_connect", "ssh_connect_failed").await?;
        let cancelled = launch.watch_cancelled();
        // Read after ssh exited, when the session no longer holds the launch.
        let no_operator = launch.no_operator_flag();
        let questions = launch.questions();
        let s = Arc::new(SshSession {
            ctx,
            target: target.clone(),
            term,
            address,
            launch: Mutex::new(Some(launch)),
            questions,
            phase: Mutex::new(Phase::Connecting),
            auto_name,
            identity: Mutex::new(None),
            evidence: Mutex::new(None),
            baseline: Mutex::new(None),
            created_ms: now_ms(),
            paused: Mutex::new(None),
            resumed_notice: AtomicBool::new(false),
            person_inputs: AtomicU64::new(0),
            inputs_at_pause: AtomicU64::new(0),
            ops: tokio::sync::Mutex::new(()),
            no_shell: AtomicBool::new(false),
            told_opened: AtomicBool::new(false),
            judged_unnamed: Mutex::default(),
            person: None,
            passage: Passage::opened_by(who, &self.gate),
            finishing: tokio::sync::Mutex::new(()),
            asking: Default::default(),
        });
        // The observer's records that quote the terminal read it through this (job-5d5.6).
        let weak = Arc::downgrade(&s);
        s.ctx.set_screen(crate::audit::ScreenSource {
            read: Box::new(move || weak.upgrade().map(|s| s.screen_lines())),
            sink: self.incidents.clone(),
            page: page_lines(&s),
            menu: menu_source(&s),
            jobs: self.job_outputs.clone(),
            server: s.server(),
        });
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).push(s.clone());
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(&name);
        drop(guard);
        self.watch_end(&s);
        let ticket = self.lease(&s, who, wait + Duration::from_secs(30))?;

        enum Out {
            Ready,
            /// The login is over, and a program waits instead of a shell.
            Program,
            Closed,
            Cancelled,
            PasswordChange,
            Timeout,
        }
        let mut cancelled = cancelled;
        let out = tokio::select! {
            r = s.term.wait_screen(wait, |m| match m.status() {
                ModelStatus::Closed(_) => Some(Out::Closed),
                ModelStatus::Live if s.term.is_free_now(m) => Some(Out::Ready),
                // Added for job-8vg.36: the forced change of an expired password runs `passwd` in the terminal. The
                // original waited for a shell prompt until its limit and reported "waiting for the human"; the human
                // could answer in the tmux pane. Here nobody types into the terminal during a login, so the wait
                // would end in a misleading time-out: the dialogue is recognised and reported at once instead.
                ModelStatus::Live if password_change_screen(&model_tail(m, 8)) => Some(Out::PasswordChange),
                _ => None,
            }) => r.unwrap_or(Out::Timeout),
            // Fixed for job-8vg.36: the channel also ends when the launch is dropped (`watch_end`, after ssh exited),
            // and an ended channel is not a cancel. Before, a dead ssh could be reported as the user's cancel when
            // the channel ended before the screen showed the closed terminal (seen under load with ssh killed, and
            // with the server closing the connection).
            _ = async {
                if cancelled.wait_for(|c| *c).await.is_err() {
                    std::future::pending::<()>().await;
                }
            } => Out::Cancelled,
            _ = s.program_waits() => Out::Program,
        };
        // The time is over and so is the login: nobody is waiting for the user.
        let out = if matches!(out, Out::Timeout) && s.logged_in() { Out::Program } else { out };
        match out {
            Out::Program => {
                self.login_without_shell(&s).await;
                let notes = ticket.notes.clone();
                if let Some(gate) = &gated {
                    drop(ticket);
                    return self.finish_gated(gate, &s, who, notes).await;
                }
                let mut v = self.no_shell_state(&s);
                if !notes.is_empty() {
                    v["notes"] = json!(notes);
                }
                Ok(v)
            }
            Out::Ready => {
                if let Some(gate) = &gated {
                    let notes = ticket.notes.clone();
                    drop(ticket);
                    return self.finish_gated(gate, &s, who, notes).await;
                }
                // `None`: another call of this conversation found the login done first.
                let mut v = match self.finish_connecting(&s).await? {
                    Some(v) => v,
                    None => self.connected(&s),
                };
                if !ticket.notes.is_empty() {
                    v["notes"] = json!(ticket.notes);
                }
                Ok(v)
            }
            Out::Timeout => {
                record(&self.audit, &s.ctx, "ssh_connect_waiting", json!({"target": target.destination(), "port": target.port, "waited_s": wait.as_secs()}));
                if gated.is_some() {
                    return Err(self.still_waiting(&s, wait));
                }
                Err(Fail::new(
                    code::TIMEOUT,
                    "waiting_for_user",
                    format!(
                        "TIMEOUT ({} s): ssh has not finished the login yet; most likely it is waiting for the user in the password window. Check the state with tmux_ssh_status (session '{}'); do not connect again.",
                        wait.as_secs(),
                        s.name()
                    ),
                )
                .with("session", json!(s.name()))
                .with("state", json!("CONNECTING"))
                // The user is still authenticating: not done yet, not a failure (job-mltw).
                .pending(
                    format!("WAITING FOR THE USER — the login of session '{}' is not finished yet; the connection goes on.", s.name()),
                    Some(format!("Next: check the state with tmux_ssh_status (session '{}'); do not connect again.", s.name())),
                ))
            }
            Out::Closed | Out::Cancelled | Out::PasswordChange => {
                // A cancel can end ssh before this wait sees the cancel itself (ssh may give up on its own, for example
                // after an empty passphrase): the remembered cancel decides the reason either way (job-8vg.36).
                let was_cancel = matches!(out, Out::Cancelled) || *cancelled.borrow();
                let changing = matches!(out, Out::PasswordChange);
                if was_cancel || changing {
                    // The cancel does not stop ssh by itself (job-8vg.12): end it. The password change dialogue is
                    // never answered by the application: end it too.
                    let _ = self.client.kill(&s.address).await;
                    s.term.wait_screen(Duration::from_secs(5), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
                }
                let no_operator = no_operator.load(Ordering::SeqCst);
                let reason = if changing {
                    "password_change_required"
                } else if was_cancel && no_operator {
                    NO_OPERATOR_REASON
                } else if was_cancel {
                    "cancelled_by_user"
                } else {
                    ssh_error_reason(&s.tail(REASON_LINES))
                };
                drop(ticket);
                Err(self.connect_failure(&s, reason).await)
            }
        }
    }

    /// Records and reports a failed login of `s` and removes the session: the reason's text for the agent, `ssh`'s
    /// last lines, and how many questions the human was shown.
    async fn connect_failure(&self, s: &Arc<SshSession>, reason: &str) -> Fail {
        // One cut for the record and the message (job-5d5.6).
        let lines = s.shown_tail(&self.incidents, "last_lines", 6);
        let questions = s.questions.load(Ordering::Relaxed);
        record(
            &self.audit,
            &s.ctx,
            "ssh_connect_failed",
            json!({"target": s.target.destination(), "port": s.target.port, "reason": reason, "questions": questions, "last_line": lines.last()}),
        );
        self.close_session(s, &format!("connect failed: {reason}")).await;
        // The lines of a connection that ended after the login show the machine, which the gate has not judged.
        let hidden = !s.passage.passed() && matches!(reason, "ssh_ended" | "connection_closed" | "password_change_required");
        let lines = if hidden { vec!["(not shown: the host was not identified yet)".to_string()] } else { lines };
        connect_fail(
            reason,
            format!(
                "Connection failed ({}, port {}): {}. The terminal was closed.\nLast lines of ssh:\n{}",
                s.target.destination(),
                s.target.port,
                failure_text(reason),
                lines.join("\n")
            ),
        )
        .with("reason", json!(reason))
        .with("questions", json!(questions))
    }

    /// Starts `ssh` in a new terminal of the private core and opens the terminal protocol on it: the path of
    /// `tmux_ssh_connect`, shared with the tunnels of [`SshManager::open_forward`] (added in work package 3.2, without a
    /// change of order or texts). The argv is `ssh <pre> <ssh_options> -- <destination>`; `kind` is the terminal's
    /// `partnerit.kind` label; `started` is the record written before the start, `failed` the record of an early failure.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn launch_ssh(
        &self,
        ctx: &Arc<SessionCtx>,
        target: &Target,
        name: &str,
        id: u64,
        kind: &str,
        pre: &[String],
        launch: AskpassLaunch,
        started: &str,
        failed: &str,
    ) -> Result<(TermSession, String, AskpassLaunch), Fail> {
        self.launch_ssh_sized(ctx, target, name, id, kind, pre, launch, started, failed, (self.settings.cols, self.settings.rows), json!({})).await
    }

    /// [`SshManager::launch_ssh`] with the terminal's size and more fields for the record written before the start
    /// (added in job-w646.3: a person session has the size of the window's tab and `opened_by: "user"`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn launch_ssh_sized(
        &self,
        ctx: &Arc<SessionCtx>,
        target: &Target,
        name: &str,
        id: u64,
        kind: &str,
        pre: &[String],
        launch: AskpassLaunch,
        started: &str,
        failed: &str,
        (cols, rows): (u16, u16),
        extra: Value,
    ) -> Result<(TermSession, String, AskpassLaunch), Fail> {
        let mut argv = vec![self.settings.program.to_string_lossy().into_owned()];
        argv.extend(pre.iter().cloned());
        argv.extend(self.ssh_options(target));
        argv.push("--".into());
        argv.push(target.destination());
        let mut env = self.settings.env.clone();
        env.extend(launch.env());
        let mut labels = BTreeMap::new();
        labels.insert("partnerit.kind".into(), kind.into());
        labels.insert("partnerit.session".into(), name.to_string());
        let spec = RunSpec { argv, cwd: env.get("HOME").cloned(), env, labels, size: Some((cols, rows)), name: Some(format!("partnerit-{kind}-{id}")) };
        // The core's terminal name is fixed and unique (the core has no rename); the session's name, which changes
        // after login, is the `partnerit.session` label.
        let mut data = json!({"target": target.destination(), "port": target.port, "askpass": true});
        if !pre.is_empty() {
            data["options"] = json!(pre);
        }
        if let Value::Object(m) = extra {
            for (k, v) in m {
                data[k] = v;
            }
        }
        record(&self.audit, ctx, started, data);
        let t = self.client.run(spec).await.map_err(|e| Fail::new(code::USAGE, "terminal_failed", format!("ssh could not be started in a terminal ({e}): the application's terminal layer refused it, so no connection was tried. Nothing was sent. A repeat is unlikely to help; tell the user.")))?;
        let address = t.address.clone();
        let (att, sub) = match self.client.attach(&address, AttachOptions::new(cols, rows)).await {
            Ok(x) => x,
            // `ssh` may end before the attach (a refused port, a refused host key answered at once).
            Err(e) => return Err(self.early_failure(ctx, target, &address, launch, &e.to_string(), failed).await),
        };
        let mut cfg = self.settings.term.clone();
        cfg.pre_send = Arc::new(SshGuard { audit: self.audit.clone(), ctx: ctx.clone() });
        cfg.observer = Arc::new(AuditObserver { audit: self.audit.clone(), ctx: ctx.clone() });
        if pre.iter().any(|o| o == screen::VERBOSE[1]) {
            cfg.login_line = Some(screen::login_line());
        }
        let term = match TermSession::open(self.client.clone(), att, sub, cols, rows, cfg).await {
            Ok(t) => t,
            Err(e) => return Err(self.early_failure(ctx, target, &address, launch, &e.to_string(), failed).await),
        };
        Ok((term, address, launch))
    }

    /// `ssh` ended before the session could be opened on its terminal: the reason from the terminal's last text, then
    /// the terminal is removed. `failed` is the record's kind (`ssh_connect_failed`).
    async fn early_failure(&self, ctx: &SessionCtx, target: &Target, address: &str, launch: AskpassLaunch, err: &str, failed: &str) -> Fail {
        let cancelled = launch.cancelled();
        let no_operator = launch.no_operator();
        let launch_questions = launch.questions();
        drop(launch);
        let text = self.client.read(address, 200, HistoryPolicy::Allow).await.map(|r| r.text).unwrap_or_default();
        let _ = self.client.kill(address).await;
        let _ = self.client.rm(address).await;
        let all: Vec<String> = text.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
        // Shown and recorded: cut from the redacted text (job-5d5.6); the reason is read from the raw lines.
        let read: Vec<String> = text.lines().map(str::to_string).collect();
        let lines = crate::shield::cut_tail(ctx, &self.incidents, "last_lines", &read, 6);
        let reason = if no_operator {
            NO_OPERATOR_REASON
        } else if cancelled {
            "cancelled_by_user"
        } else {
            ssh_error_reason(&all[all.len().saturating_sub(REASON_LINES)..])
        };
        let questions = launch_questions.load(Ordering::Relaxed);
        record(&self.audit, ctx, failed, json!({"target": target.destination(), "port": target.port, "reason": reason, "questions": questions, "last_line": lines.last()}));
        // The reason's full text, as on the other failure paths (job-8vg.36: a changed host key that made ssh exit
        // before the attach was reported here without the instruction to stop and tell the user).
        connect_fail(
            reason,
            format!(
                "Connection failed ({}, port {}): {}. The terminal was closed.\nLast lines of ssh:\n{}",
                target.destination(),
                target.port,
                failure_text(reason),
                if lines.is_empty() { format!("(none: {err})") } else { lines.join("\n") }
            ),
        )
        .with("reason", json!(reason))
        .with("questions", json!(questions))
    }

    /// [`SshManager::finish_login`] by one call only (job-g04a): several may find the prompt at the same time (the waiting
    /// connect and a status call, or two calls after a connect that gave up waiting), and each would type the login's probes and
    /// record a session opened. The others wait and get `None`; when the first one failed, the next one tries.
    async fn finish_connecting(&self, s: &Arc<SshSession>) -> Result<Option<Value>, Fail> {
        let _one = s.finishing.lock().await;
        match s.phase() {
            Phase::Connecting => self.finish_login(s).await.map(Some),
            Phase::Ready => Ok(None),
            Phase::Closed => Err(self.ended_fail(s)),
        }
    }

    /// The result of a connect whose login another call finished.
    fn connected(&self, s: &SshSession) -> Value {
        let ident = s.identity().unwrap_or_default();
        let host = ident.split_once('@').map(|(_, h)| h).unwrap_or_default();
        let shown: Vec<String> = s.host_evidence().map(|e| e.fingerprints.iter().map(|f| f.to_string()).collect()).unwrap_or_default();
        json!({
            "session": s.name(), "state": s.phase().as_str(), "target": s.target.label(), "host": host, "identity": ident,
            "host_fingerprints": shown, "last_line": s.shown_last_line(&self.incidents, "last_line"),
        })
    }

    fn ended_fail(&self, s: &SshSession) -> Fail {
        Fail::new(
            code::NO_TERMINAL,
            "session_ended",
            format!("Session '{}' has ended: its SSH connection is closed, so there is no terminal to use. Nothing was sent. {}", s.name(), Self::setup_instructions()),
        )
    }

    /// Reads the host key's fingerprints and keeps them as the session's evidence, with the machine's name when a shell told it.
    async fn read_evidence(&self, s: &Arc<SshSession>, machine: Option<&str>) -> Vec<String> {
        let fingerprints = {
            let (program, options, env) = (self.settings.program.clone(), self.ssh_options(&s.target), self.settings.env.clone());
            let (destination, host_name, port) = (s.target.destination(), s.target.host.clone(), s.target.port);
            tokio::task::spawn_blocking(move || crate::evidence::read_fingerprints(&program, &options, &env, &destination, &host_name, port)).await.unwrap_or_default()
        };
        let shown: Vec<String> = fingerprints.iter().map(|f| f.to_string()).collect();
        *s.evidence.lock().unwrap_or_else(|p| p.into_inner()) = Some(partnerit_systems::Evidence::new(&s.target.host, s.target.port, machine, fingerprints));
        shown
    }

    /// Port of `connect_finish`: shell detection (which silences the history), the real host name from the remote
    /// shell, and the final name `ai-<host>` for an automatically named session.
    async fn finish_login(&self, s: &Arc<SshSession>) -> Result<Value, Fail> {
        let op = self.operation(s).await?;
        s.ctx.set_internal(true);
        let r = async {
            let shell = s.term.shell().await?;
            let o = s.term.run(":", RunOptions::default()).await?;
            Ok::<_, TermError>((shell, o))
        }
        .await;
        s.ctx.set_internal(false);
        drop(op);
        let (shell, o) = r.map_err(|e| self.term_error(s, e))?;
        let ident = o.identity.clone();
        let host = ident.split_once('@').map(|(_, h)| h.to_string()).unwrap_or_default();
        *s.identity.lock().unwrap_or_else(|p| p.into_inner()) = Some(ident.clone());
        let shown = self.read_evidence(s, Some(&host)).await;
        if s.auto_name && !host.is_empty() {
            let _g = self.connect_lock.lock().await;
            let label: String = host.split('.').next().unwrap_or(&host).chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect();
            let mut new = format!("ai-{label}");
            let cur = s.name();
            if cur.starts_with(&format!("{new}-")) {
                new = cur.clone(); // ai-web-2 already says "web": it stays
            }
            if new != cur {
                if let Some(other) = self.by_name(&new) {
                    if other.target == s.target {
                        let mut n = 2;
                        while self.by_name(&format!("{new}-{n}")).is_some() {
                            n += 1;
                        }
                        new = format!("{new}-{n}");
                    } else {
                        let suffix = cur.trim_start_matches("ai-");
                        let mut alt = format!("{new}-{suffix}");
                        let mut n = 2;
                        while self.by_name(&alt).is_some() {
                            alt = format!("{new}-{suffix}-{n}");
                            n += 1;
                        }
                        new = alt;
                    }
                }
                record(&self.audit, &s.ctx, "ssh_session_renamed", json!({"from": cur, "to": new}));
                s.ctx.rename(&new);
                if let Some(l) = s.launch.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
                    l.rename(&new);
                }
                let mut l = BTreeMap::new();
                l.insert("partnerit.session".to_string(), new.clone());
                let _ = self.client.label(&s.address, &l).await;
            }
        }
        if !s.opened() {
            // Disconnected while the login was finished: it is not recorded as opened after it was closed.
            return Err(self.ended_fail(s));
        }
        if !s.told_opened.swap(true, Ordering::SeqCst) {
            event(&self.audit, &s.ctx, Event::SessionOpened { transport: "ssh".into() });
        }
        record(&self.audit, &s.ctx, "ssh_connected", json!({"target": s.target.destination(), "port": s.target.port, "identity": ident}));
        let mut v = json!({
            "session": s.name(), "state": "READY", "target": s.target.label(), "host": host, "identity": ident,
            "host_fingerprints": shown, "shell": shell.label(), "last_line": s.shown_last_line(&self.incidents, "last_line"),
        });
        if let Some(note) = s.term.inner_shell() {
            v["notes"] = json!([note]);
        }
        Ok(v)
    }

    /// Ends `s` when its terminal ends (ssh exited): the password window's pending question is dropped at once.
    fn watch_end(&self, s: &Arc<SshSession>) {
        let s2 = s.clone();
        let audit = self.audit.clone();
        let incidents = self.incidents.clone();
        tokio::spawn(async move {
            s2.term.wait_screen(Duration::from_secs(365 * 86_400), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
            // Dropping the launch dismisses its pending questions (the window closes).
            let had = s2.launch.lock().unwrap_or_else(|p| p.into_inner()).take().is_some();
            // A person session's end is recorded by the task that follows it, without the screen's last line
            // (design job-w646.1, 6.3; `person::watch`).
            if had && s2.phase() == Phase::Ready && s2.person.is_none() {
                record(&audit, &s2.ctx, "ssh_connection_ended", json!({"last_line": s2.shown_last_line(&incidents, "last_line")}));
            }
        });
    }

    /// Removes a session: kills and removes its terminal, drops its askpass launch and lease. Idempotent.
    async fn close_session(&self, s: &Arc<SshSession>, reason: &str) {
        let removed = {
            let mut all = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let before = all.len();
            all.retain(|x| !Arc::ptr_eq(x, s));
            before != all.len()
        };
        s.launch.lock().unwrap_or_else(|p| p.into_inner()).take();
        let _ = self.client.kill(&s.address).await;
        let _ = self.client.rm(&s.address).await;
        self.book.leases().forget(&s.id());
        s.set_phase(Phase::Closed);
        if removed {
            self.ended.lock().unwrap_or_else(|p| p.into_inner()).insert(s.name(), (reason.to_string(), s.passage.opener().cloned()));
            event(&self.audit, &s.ctx, Event::SessionClosed { reason: reason.to_string() });
        }
    }

    /// A session operation needs a logged-in shell: finishes a login that completed after `connect` gave up waiting,
    /// and reports an ended connection. The workspace question that needs the machine's name comes with it.
    async fn ensure_ready(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<Option<Value>, Fail> {
        let v = self.finish_login_of(s).await?;
        self.judge_again(s, who).await?;
        Ok(v)
    }

    async fn finish_login_of(&self, s: &Arc<SshSession>) -> Result<Option<Value>, Fail> {
        match s.phase() {
            Phase::Ready => {
                if s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
                    return Err(self.gone(s).await);
                }
                Ok(None)
            }
            Phase::Closed => Err(self.ended_fail(s)),
            Phase::Connecting => {
                let (closed, free, changing) = s.term.with_model(|m| {
                    (matches!(m.status(), ModelStatus::Closed(_)), m.is_live() && s.term.is_free_now(m), m.is_live() && password_change_screen(&model_tail(m, 8)))
                });
                if closed {
                    // The shared failure report (job-8vg.36): the same reason text, the longer tail for the reason, the
                    // number of questions; the message names the port like the other paths.
                    let reason = ssh_error_reason(&s.tail(REASON_LINES));
                    return Err(self.connect_failure(s, reason).await);
                }
                if free {
                    return self.finish_connecting(s).await;
                }
                if changing {
                    // As in `connect_raw`: the forced password change is not typed into; ssh is ended.
                    let _ = self.client.kill(&s.address).await;
                    return Err(self.connect_failure(s, "password_change_required").await);
                }
                if s.finds_program().await {
                    return Err(self.no_shell(s));
                }
                Err(self.connecting(s))
            }
        }
    }

    fn connecting(&self, s: &SshSession) -> Fail {
        let why = if s.logged_in() { "ssh has logged in, and the server has not shown a prompt yet" } else { "the user may be answering the password window" };
        Fail::new(code::NOT_READY, "connecting", format!("Session '{}' is still logging in: {why}. Check again with tmux_ssh_status.", s.name()))
            .with("state", json!("CONNECTING"))
            // Not ready yet, not a failure (job-mltw).
            .pending(format!("NOT READY YET — session '{}' is still logging in; nothing was done in it.", s.name()), None)
    }

    /// [`SshManager::ensure_ready`] for a call that answers whatever waits: a login that ended in a program will do.
    async fn ensure_answerable(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<(), Fail> {
        // The shell that the menu of a person's session has started is theirs: it is probed for a command, not for an answer.
        if s.person.is_some() && s.without_shell() && s.term.with_model(|m| m.is_live()) {
            return Ok(());
        }
        match self.ensure_ready(s, who).await {
            Err(f) if f.kind == "no_shell" => {
                self.login_without_shell(s).await;
                Ok(())
            }
            r => r.map(|_| ()),
        }
    }

    /// The terminal of a ready session ended (ssh exited): the session is removed, the agent is told.
    async fn gone(&self, s: &Arc<SshSession>) -> Fail {
        let last = s.shown_tail(&self.incidents, "message", 3);
        self.close_session(s, "the SSH connection ended").await;
        Fail::new(
            code::NO_TERMINAL,
            "session_ended",
            format!("The SSH connection of session '{}' has ended. Last lines:\n{}\n{}", s.name(), last.join("\n"), Self::setup_instructions()),
        )
    }

    async fn term_fail(&self, s: &Arc<SshSession>, e: TermError) -> Fail {
        if matches!(e, TermError::TerminalGone { .. }) {
            return self.gone(s).await;
        }
        self.term_error(s, e).with("session", json!(s.name()))
    }

    /// A terminal error as a failure. The refusal on a busy terminal quotes the screen's last line: it is cut from
    /// the redacted screen instead (job-5d5.6).
    fn term_error(&self, s: &SshSession, e: TermError) -> Fail {
        match e {
            TermError::NotReady { mut report } if !report.last_line.trim().is_empty() => {
                report.last_line = s.shown_last_line(&self.incidents, "message");
                Fail::from_term(&TermError::NotReady { report })
            }
            e => Fail::from_term(&e),
        }
    }

    // ---- operations

    /// Port of `cmd_run`. `approval`: the id of the user's approval for exactly this command (see `approval_gate`).
    pub async fn run(&self, who: &ConversationId, name: Option<&str>, command: &str, timeout: Option<Duration>, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_ssh_run");
        let watch = self.watch(&s, who, SendKind::Run, command, approval);
        // Before the gate: nobody is asked about a command that is not going to be typed.
        partnerit_term_proto::refuse_control_characters(command).map_err(|e| self.term_error(&s, e).with("session", json!(s.name())))?;
        let r = self.in_turn(&s, who, "tmux_ssh_run", self.run_on(&s, who, command, timeout, approval, &mut sh, &watch)).await;
        let r = SecretCommand::answer(watch, r);
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_on(
        &self,
        s: &Arc<SshSession>,
        who: &ConversationId,
        command: &str,
        timeout: Option<Duration>,
        approval: Option<&str>,
        sh: &mut Shield,
        watch: &Option<Watch>,
    ) -> Result<Value, Fail> {
        let s = s.clone();
        let timeout = timeout.unwrap_or(self.settings.term.default_timeout);
        self.refuse_if_paused(&s, who, "tmux_ssh_run")?;
        let t = self.lease(&s, who, timeout)?;
        // The login may end here, in a shell that the application starts inside the session's own.
        let first = self.ensure_ready(&s, who).await?;
        let login_notes = first.and_then(|v| v["notes"].as_array().cloned()).unwrap_or_default();
        let op = self.operation(&s).await?;
        self.approval_gate(&s, who, SendKind::Run, Proposed::Command(command), approval, sh, watch).await?;
        let r = s.term.run(command, RunOptions { timeout: Some(timeout), force: false }).await;
        s.ctx.set_permit(None);
        drop(op);
        match r {
            Ok(o) => {
                s.note_identity(&o.identity);
                let mut notes = t.notes.clone();
                notes.extend(login_notes.iter().filter_map(Value::as_str).map(str::to_string));
                notes.extend(o.notes);
                // Redacted as a whole before the cut, so the cut cannot leave half a secret (crate::shield).
                let whole = sh.redacted("output", s.ctx.redact_output(command, &o.output));
                let total = whole.len();
                let (output, cut) = crate::shield::cut_redacted(whole, MAX_OUTPUT_BYTES);
                if cut {
                    notes.push(partnerit_tool_common::limits::cut(
                        "output",
                        output.len(),
                        Some(total),
                        "bytes",
                        "the first",
                        "one tool result is limited to 200000 bytes; the end of the output was dropped, the command itself ran to its end",
                        "Redirect the output to a file on the server and read it in parts (for example with head, tail or sed -n), or filter it with grep.",
                    ));
                }
                let mut v = json!({"session": s.name(), "exit_code": o.exit_code, "lines": o.lines, "output": output, "identity": o.identity});
                if let Some(id) = approval {
                    v["approval"] = json!(id);
                }
                if !notes.is_empty() {
                    v["notes"] = json!(notes);
                }
                Ok(v)
            }
            // Job-mltw: an approved reboot or shutdown takes the connection down with it, so the command's result never
            // arrives. When the connection has ended, that is the expected end, not a protocol error: the session is
            // closed cleanly and the agent is told to reconnect later. The original (`tmux.sh`) reported exit code 8
            // there; the port differs because the agent then retried or reported a failure of a command that worked.
            Err(e) if approval.is_some() && ends_host(command) && matches!(e, TermError::Protocol { .. } | TermError::TerminalGone { .. } | TermError::Timeout { .. }) => {
                if !self.connection_ends(&s, HOST_END_WAIT).await {
                    return Err(self.term_fail(&s, e).await);
                }
                let n = s.name();
                self.close_session(&s, "the connection ended after an approved reboot or shutdown").await;
                Ok(json!({
                    "session": n, "state": "DISCONNECTED", "connection_ended": true, "approval": approval,
                    "message": "The command was sent and the connection ended, as expected after the reboot or shutdown. The session is closed. Reconnect with tmux_ssh_connect when the host is back.",
                }))
            }
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Whether the session's connection has ended, or ends within `wait`.
    async fn connection_ends(&self, s: &SshSession, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            if s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    // ---- commands of other layers (work package 4.2)

    /// The session a tool call means, as the tools resolve it (the named one; without a name the one this
    /// conversation holds, or the only one). Takes nothing.
    pub fn session_name(&self, who: &ConversationId, name: Option<&str>) -> Result<String, Fail> {
        self.resolve(who, name).map(|s| s.name())
    }

    /// The fixed audit key of a session (`ssh-<uid>`), for the records and incidents of other layers.
    pub fn session_key(&self, name: &str) -> Option<String> {
        self.by_name(name).map(|s| s.ctx.session_key())
    }

    /// Runs one command for another layer of the application on an agent's behalf (the knowledge base's collectors,
    /// work package 4.2), with the checks of `tmux_ssh_run` in the same order: the user's pause, the lease of `who`, a
    /// logged-in shell, then the session's guard, the free prompt and the marker protocol of `partnerit-term-proto`. The
    /// command is visible in the terminal and recorded like any command, its `ssh_command_sent` and
    /// `ssh_command_result` records also carrying `tool` and `label`.
    ///
    /// Differences from `run`: there is no approval gate (a command the guard would hold is refused, fail closed: these
    /// commands are read-only), and the output is returned as the shell printed it, NOT redacted, so the caller's own
    /// secret check sees it. The caller must not hand it to a model or write it anywhere before redacting it. Errors
    /// are redacted and their incidents recorded under `tool`, as for the tools.
    pub async fn run_labelled(&self, who: &ConversationId, name: &str, command: &str, timeout: Duration, tool: &'static str, label: &str) -> Result<LabelledOutput, Fail> {
        let s = self.resolve(who, Some(name))?;
        let r = self.in_turn(&s, who, tool, async {
            // These commands are the application's own: one with a secret is a defect, not an agent's choice.
            if let Some(found) = crate::guard::secret_in(command) {
                let b = Block::Secret(found.rule.clone());
                let call = Sent { tool, field: "command", text: command, who: Some(who), approved: false };
                partnerit_tool_common::command::refused(&*s.ctx, &self.incidents, call, &found);
                SshGuard::record(&self.audit, &s.ctx_for(who).audit_context(), &s.name(), SendKind::Run, "", &b, None);
                return Err(Fail::new(code::BLOCKED, "blocked", b.message()).with("session", json!(s.name())));
            }
            self.refuse_if_paused(&s, who, tool)?;
            let _t = self.lease(&s, who, timeout)?;
            self.ensure_ready(&s, who).await?;
            let op = self.operation(&s).await?;
            s.ctx.set_label(Some((command.to_string(), crate::audit::CommandLabel { tool: tool.to_string(), label: label.to_string() })));
            // Job-hge: the caller is the application's own collector, not the agent: its commands are fixed, read-only
            // and pass the guard as harmless, so they cannot change what a held command would act on. They are
            // recorded as ordinary sends but not counted, or a collection would withdraw an approval held before it
            // (`session_changed`). What the agent sends, the user's pause and `su` still move the counter; a changed
            // working directory is still caught by the re-read in the gate. The session's operation lock is held
            // (job-4lj.137; the lease alone let another call of the same conversation overlap this one), so no other
            // `run`-kind send takes the "uncounted" mark or the label.
            s.ctx.set_uncounted(true);
            let r = s.term.run(command, RunOptions { timeout: Some(timeout), force: false }).await;
            s.ctx.set_uncounted(false);
            s.ctx.set_label(None);
            drop(op);
            match r {
                Ok(o) => {
                    s.note_identity(&o.identity);
                    Ok(LabelledOutput { output: o.output, lines: o.lines, exit_code: o.exit_code, identity: o.identity })
                }
                Err(e) => Err(self.term_fail(&s, e).await),
            }
        })
        .await;
        match r {
            Ok(o) => Ok(o),
            Err(f) => {
                let sh = self.shield(&s, who, tool);
                Err(self.done(sh, Err(f)).err().unwrap_or_else(|| Fail::new(code::USAGE, "internal", "The command failed for a reason the application could not name, and no details were kept. Check the session with tmux_ssh_status before sending it again: it may have run.")))
            }
        }
    }

    // ---- the approval gate

    /// The approval gate for one call, after the lease and before anything is sent.
    ///
    /// - With `approval`: the approval is redeemed for exactly this send kind, text, conversation and session (single
    ///   use, recorded), and a one-shot permit lets the guard pass exactly this text; anything else is refused with
    ///   `approval_not_valid` and nothing is sent. Redeemed even for a command that needs no approval, so a stray id
    ///   is reported, not ignored.
    /// - Without it, for a command the guard would refuse as destructive or risky: if a hold for exactly this call
    ///   already exists and covers the session as it is now ([`Self::covers`]), its id is returned again; otherwise the command is measured read-only in this session (as
    ///   internal commands, visible in the terminal and the audit log) and held. The result is the error
    ///   `held_for_approval` with the approval id. Nothing of the command is sent.
    /// - Everything else (no risk, the login-shell exit) goes on to the guard, which refuses what it must.
    ///
    /// The approval is also bound to the state of the session the measurement saw. In the original the hook blocked
    /// the session until the decision, so nothing could change in between; here the session is free while the agent
    /// waits, and a `cd`, a changed variable or another command would make the same text (`rm -rf build`,
    /// `rm -rf $DIR`) affect something else than the user approved. So the hold records a marker: the session's count
    /// of non-internal sends ([`SessionCtx`](crate::audit::SessionCtx), every `run`, `start`, `stop`, `keys`,
    /// `send_raw` and `su` by anyone) and the working directory (`pwd -P`, one internal line, also shown in the report
    /// as `<host>:<dir>`). Before the approval is used, the count must be unchanged and the directory, read again with
    /// one internal line, the same (this catches what the user typed in the visible terminal, which is not counted).
    /// Otherwise the approval is withdrawn (`session_changed`, recorded, nothing sent, not retryable) and the agent is
    /// told to ask again. The application's own internal lines (measurement, the job tools' reads, status probes) and
    /// `approval_wait` do not move the count.
    ///
    /// `watch`: the incident of a secret in the text. A hold is its incident; the hold names it, so the person who
    /// decides can see the value the command shows as a marker.
    #[allow(clippy::too_many_arguments)]
    async fn approval_gate(
        &self,
        s: &Arc<SshSession>,
        who: &ConversationId,
        kind: SendKind,
        proposed: Proposed<'_>,
        approval: Option<&str>,
        sh: &mut Shield,
        watch: &Option<Watch>,
    ) -> Result<(), Fail> {
        let (block, text, permit, menu) = match proposed {
            Proposed::Command(c) => (crate::guard::decide(kind, c), c.to_string(), c.to_string(), None),
            Proposed::Typed(t) => {
                // What the person reads is the whole line; what the approval holds for is every byte of it.
                let j = crate::guard::judge(&s.ctx, kind, t);
                (j.block, j.text, j.exact, j.menu)
            }
        };
        let text = text.as_str();
        let key = s.ctx.session_key();
        let exact = format!("ssh {}\n{permit}", kind_name(kind));
        if let Some(id) = approval {
            let Some(a) = self.approvals.get() else {
                return Err(Fail::new(code::BLOCKED, "approval_not_valid", "The application's approval gate is not available, so no approval is valid. Nothing was sent."));
            };
            let marker = self.markers.lock().unwrap_or_else(|p| p.into_inner()).get(id).cloned();
            let still_same = || async {
                // A valid approval of this session always has a marker; without one, fail closed.
                let Some(m) = &marker else { return false };
                m.sends == s.ctx.sends() && session_dir(s).await == m.dir
            };
            let r = a.redeem_checked(id, &exact, who.as_str(), Some(&key), still_same).await;
            if let Err(msg) = r {
                let withdrawn = a.status(who.as_str(), id).is_some_and(|st| st.state == ApprovalState::Withdrawn);
                if withdrawn {
                    self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
                }
                let kind = if withdrawn { "session_changed" } else { "approval_not_valid" };
                return Err(Fail::new(code::BLOCKED, kind, msg).with("session", json!(s.name())));
            }
            self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
            s.ctx.set_permit(Some((kind, permit)));
            return Ok(());
        }
        let Some(Block::NeedsApproval { rule, risks }) = block else { return Ok(()) };
        let Some(a) = self.approvals.get() else { return Ok(()) };
        if let Some(st) = a.existing(&exact, who.as_str(), Some(&key)) {
            if self.covers(a, s, who, kind, &st).await? {
                if let Some(w) = watch {
                    w.held(true);
                }
                return Err(held(s, &st));
            }
        }
        let display = crate::guard::written(text);
        let origin = format!("ssh {}", kind_name(kind));
        let (item, forced) = match kind {
            SendKind::Run | SendKind::Start => {
                let ctx = if kind == SendKind::Run { GuardContext::Interactive } else { GuardContext::Job };
                let assessed = match assess_posix(text, ctx, false) {
                    // A destructive pattern: the original held it only with `--force`; its risks come from the forced
                    // assessment.
                    Assessment::Refused(Refusal::Destructive(_)) => assess_posix(text, ctx, true),
                    other => other,
                };
                let Assessment::Hold { forced, risks } = assessed else { return Ok(()) };
                // Measured on the real text (what runs after the approval); the service shows the redacted one.
                (HoldItem::RemotePosix { session: s.name(), origin: origin.clone(), command: text.to_string(), forced, risks }, forced)
            }
            // `send-raw` and `keys` type text without the driver's guard and without looking at the screen: not
            // measured (`assessTmux`).
            SendKind::Keys | SendKind::Raw => (
                HoldItem::Unmeasured {
                    session: Some(s.name()),
                    server: s.identity().and_then(|i| i.split_once('@').map(|(_, h)| h.to_string())),
                    title: origin.clone(),
                    command: display.clone(),
                    action: UnmeasuredAction::TypeIntoTerminal,
                    labels: risks.clone(),
                    notes: vec![Note::TypedWithoutGuard],
                },
                rule.is_some(),
            ),
        };
        let sends = s.ctx.sends();
        let (mut report, dir) = {
            // The measurement keeps the session: at most the gate's four fragments of one line each, and the
            // directory.
            let _t = self.lease(s, who, MEASURE_RESERVATION)?;
            let report = partnerit_gate::measure_all(std::slice::from_ref(&item), &SessionExecutors(RemotePosixExecutor::new(SessionRunner(s.clone()))), a.limits()).await;
            (report, session_dir(s).await)
        };
        // What the measurement read on the host (paths, commits, migrations) is shown to the user: redacted with the
        // session's numbering (work package 6.2). `command` stays: it is the already redacted display text.
        for sec in &mut report.sections {
            for item in &mut sec.items {
                *item = sh.text("approval_report", item);
            }
        }
        // Where the command would run, as the user sees it (redacted like the rest of the report).
        let host = s.identity().and_then(|i| i.split_once('@').map(|(_, h)| h.to_string())).unwrap_or_default();
        if let Some(d) = &dir {
            let place = a.redact(&format!("{host}:{d}"));
            for sec in &mut report.sections {
                sec.server = Some(place.clone());
            }
        }
        let spec = HoldSpec { display, exact, conversation: who.as_str().to_string(), session: Some(key), origin, forced, rule, risks, incident: watch.as_ref().and_then(|w| w.incident_id()), menu };
        match a.hold(&spec, report) {
            Ok(st) => {
                if let Some(w) = watch {
                    w.held(false);
                }
                self.markers.lock().unwrap_or_else(|p| p.into_inner()).insert(st.id.as_str().to_string(), Marker { sends, dir });
                Err(held(s, &st))
            }
            Err(e) => Err(e.fields().into_iter().fold(Fail::new(code::BLOCKED, e.code(), e.agent_text()), |f, (k, v)| f.with(k, v))),
        }
    }

    /// Whether an approval of the open hold `st` lets the same call through, that is, whether [`Self::approval_gate`] will find the
    /// state that it asks for. After another command or a `cd` it would withdraw the approval at its first use, so the call that
    /// comes again asks for the session as it is now (job-hg7x, as `partnerit_desktop_tools::gate::Gate::existing`):
    /// - nobody has decided about the hold yet and it is typed text, which is not measured: the hold takes the session's count.
    ///   Not when the directory changed, because the report names it;
    /// - a command was measured in the earlier state, and an approval given already was for it: the call is held anew,
    ///   which ends the earlier hold ([`Approvals::hold`]), so the person has one question.
    async fn covers(&self, a: &Approvals, s: &Arc<SshSession>, who: &ConversationId, kind: SendKind, st: &ApprovalStatus) -> Result<bool, Fail> {
        let id = st.id.as_str();
        let known = self.markers.lock().unwrap_or_else(|p| p.into_inner()).get(id).cloned();
        let Some(marker) = known else { return Ok(false) };
        let sends = s.ctx.sends();
        let typed = matches!(kind, SendKind::Keys | SendKind::Raw);
        if marker.sends != sends && !(typed && st.state == ApprovalState::Pending) {
            return Ok(false);
        }
        let dir = {
            let _t = self.lease(s, who, MEASURE_RESERVATION)?;
            session_dir(s).await
        };
        if dir != marker.dir {
            return Ok(false);
        }
        if marker.sends == sends {
            return Ok(true);
        }
        let mut markers = self.markers.lock().unwrap_or_else(|p| p.into_inner());
        markers.insert(id.to_string(), Marker { sends, dir });
        // Decided in the meantime: that was about the earlier state, and no count is its own.
        let pending = a.status(who.as_str(), id).is_some_and(|s| s.state == ApprovalState::Pending);
        if !pending {
            markers.remove(id);
        }
        Ok(pending)
    }

    /// Port of `cmd_status`: never takes the lease; refuses (code 10) when another conversation holds it.
    pub async fn status(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_ssh_status");
        let r = self.status_on(&s, who).await;
        self.done(sh, r).map(|mut v| {
            if s.typed_in_pause() {
                if let Some(m) = v.as_object_mut() {
                    m.remove("last_line");
                }
            }
            self.show_paused(&s, v)
        })
    }

    async fn status_on(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<Value, Fail> {
        let s = s.clone();
        if let Err(e) = self.book.leases().check(&s.id(), who) {
            return Err(self.busy(&s, who, e));
        }
        match self.ensure_ready(&s, who).await {
            Err(f) if f.kind == "no_shell" => {
                self.login_without_shell(&s).await;
                return Ok(self.no_shell_state(&s));
            }
            r => r?,
        };
        if let Some(reason) = s.term.dirty() {
            let mut v = json!({
                "session": s.name(), "state": "BLOCKED", "reason": reason, "last_line": s.shown_last_line(&self.incidents, "last_line"),
                "message": "The terminal is marked dirty after an earlier failure: run refuses. Check it with tmux_ssh_capture, then tmux_ssh_keys C-c or q, or ask the user.",
            });
            if s.term.pane_state().state != PaneState::Free {
                self.showing(&s, &mut v);
            }
            return Ok(v);
        }
        let p = s.term.pane_state();
        if p.state != PaneState::Free {
            let mut v = json!({
                "session": s.name(), "state": "BUSY", "last_line": if p.last_line.trim().is_empty() { p.last_line } else { s.shown_last_line(&self.incidents, "last_line") },
                "message": "The terminal is not at a shell prompt that the application knows: run refuses. `showing` says what is on the screen.",
            });
            self.showing(&s, &mut v);
            return Ok(v);
        }
        // Detecting the shell types a probe into the terminal: while the user has the keyboard only the cached answer
        // is used.
        let shell = if s.paused().is_some() {
            s.term.cached_shell().map(|sh| sh.label()).unwrap_or_else(|| "unknown (not probed while the user has the session)".into())
        } else if let Some(name) = s.term.at_csh_prompt() {
            // Asking it would start the shell inside it: that is for a call that needs one.
            format!("{name} (the next tmux_ssh_run starts /bin/sh inside it)")
        } else {
            match s.term.shell().await {
                Ok(sh) => sh.label(),
                Err(e) => return Err(self.term_fail(&s, e).await),
            }
        };
        let mut v = json!({
            "session": s.name(), "state": "READY", "target": s.target.label(), "identity": s.identity(), "shell": shell,
            "lease": self.book.leases().describe(&s.id(), who).to_string(), "last_line": s.shown_last_line(&self.incidents, "last_line"),
        });
        if let Some(note) = s.term.inner_shell() {
            v["notes"] = json!([note]);
        }
        Ok(v)
    }

    /// Port of `cmd_sessions`: every session with its state and lease.
    pub fn sessions(&self, who: &ConversationId) -> Value {
        let list: Vec<Value> = self
            .list()
            .into_iter()
            .filter(|i| self.gate.usable(who, workspace::PROTOCOL, &i.name))
            .map(|i| {
                // Design job-w646.1, 7.1: the person's session as a name, its target and how to ask, nothing else (no
                // screen, no last line or command, no identity); in full only for the conversation it is handed to.
                if let Some(p) = &i.person {
                    if p.delegate.as_ref() != Some(who) {
                        let (_, host) = i.target.split_once('@').unwrap_or(("", &i.target));
                        let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
                        return json!({"session": i.name, "owner": "person", "target": i.target, "host": host, "state": "HELD_BY_PERSON", "request": "session_request"});
                    }
                    let mut v = json!({"session": i.name, "owner": "person", "state": i.state, "target": i.target, "identity": i.identity, "lease": "this conversation (handed over by the person)"});
                    if i.paused.is_some() {
                        v["paused_by_user"] = json!(true);
                    }
                    return v;
                }
                let lease = match &i.holder {
                    None => "free".to_string(),
                    Some(h) if h == who => "this conversation".to_string(),
                    Some(h) => format!("HELD: other conversation {}, idle {}s", h.id8(), i.idle_secs),
                };
                let mut v = json!({"session": i.name, "state": i.state, "target": i.target, "identity": i.identity, "lease": lease});
                if i.paused.is_some() {
                    v["paused_by_user"] = json!(true);
                }
                v
            })
            .collect();
        json!({
            "sessions": list,
            "note": "Name the session in the `session` parameter when there are several. Do not use a session held by another conversation: ask the user (twin session / wait / takeover by the user). A session with owner \"person\" and state HELD_BY_PERSON is the person's own: ask for it once with session_request and accept a refusal; never look for another way into its host.",
        })
    }

    /// Every session with owner and state, for the sessions panel (the holder in full).
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all()
            .into_iter()
            .map(|s| {
                let holder = self.book.leases().holder(&s.id());
                let phase = if s.without_shell() { Phase::Ready } else { s.phase() };
                let closed = s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_)));
                let state = if closed {
                    "CLOSED"
                } else if phase == Phase::Connecting {
                    "CONNECTING"
                } else if s.term.dirty().is_some() {
                    "BLOCKED"
                } else if s.term.pane_state().state != PaneState::Free {
                    "BUSY"
                } else {
                    "READY"
                };
                SessionInfo {
                    name: s.name(),
                    id: s.id(),
                    key: s.ctx.session_key(),
                    target: s.target.label(),
                    phase,
                    state,
                    no_shell: !closed && s.without_shell(),
                    no_shell_shows: s.no_shell_shows().filter(|_| !closed),
                    idle_secs: holder.as_ref().map(|h| h.idle_secs).unwrap_or(0),
                    holder: holder.map(|h| h.holder),
                    identity: s.identity(),
                    terminal: s.address.clone(),
                    created_ms: s.created_ms,
                    paused: s.paused(),
                    last_command: s.ctx.last_command(),
                    person: self.person_info(&s),
                }
            })
            .collect()
    }

    /// [`SshManager::look`] for the last `lines` lines, at once.
    pub async fn capture(&self, who: &ConversationId, name: Option<&str>, lines: usize) -> Result<Value, Fail> {
        self.look(who, name, lines, false, Duration::ZERO).await
    }

    /// Port of `cmd_capture`: the last `lines` lines, nothing from before this conversation took the session.
    ///
    /// Added for job-yz55: `as_shown`, and always while a full-screen program runs, the screen as a person sees it (`picture`): the
    /// rows, the cursor and the highlighted parts. The original gave the pane's text only, in which a menu's selected entry cannot be
    /// told from the others. The same tool and not a new one: it answers the same question under the same rules (the pause, the lease,
    /// the baseline, the secrets), and an agent need not know beforehand which program it will meet. `wait`: first until the
    /// screen has been still for a moment, at most that long.
    pub async fn look(&self, who: &ConversationId, name: Option<&str>, lines: usize, as_shown: bool, wait: Duration) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_ssh_capture");
        let r = async {
            let _t = self.lease(&s, who, Duration::from_secs(10) + wait)?;
            let still = if wait.is_zero() { None } else { Some(s.term.still(Duration::from_millis(500), wait.min(screen::MAX_STILL_WAIT)).await) };
            // The lease may have gone to somebody else during the wait.
            self.book.leases().check(&s.id(), who).map_err(|e| self.busy(&s, who, e))?;
            self.in_turn(&s, who, "tmux_ssh_capture", self.judge_at_prompt(&s, who)).await?;
            if as_shown || s.term.with_model(|m| m.full_screen()) {
                let v = self.picture(&s, who, &mut sh);
                if s.typed_in_pause() {
                    self.refuse_if_paused(&s, who, "tmux_ssh_capture")?;
                }
                return match v {
                    Ok(mut v) => {
                        if let Some(still) = still {
                            v["still"] = json!(still);
                        }
                        Ok(v)
                    }
                    Err(e) => Err(self.term_fail(&s, e).await),
                };
            }
            let raw = s.term.capture(lines + crate::shield::SCREEN_LEAD_LINES, s.baseline_for(who));
            // After the read: what the person types is on the screen only after it was counted.
            if s.typed_in_pause() {
                self.refuse_if_paused(&s, who, "tmux_ssh_capture")?;
            }
            // Read with a lead-in and redacted as a whole, so a key block cut by the window's top is still seen.
            match raw {
                Ok(raw) => {
                    let screen = crate::shield::screen(&mut sh, "screen", &raw, lines);
                    let mut v = json!({"session": s.name(), "screen": screen, "alternate_screen": s.term.with_model(|m| m.alternate_screen()), "full_screen": false});
                    if let Some(still) = still {
                        v["still"] = json!(still);
                    }
                    Ok(v)
                }
                Err(e) => Err(self.term_fail(&s, e).await),
            }
        }
        .await;
        self.done(sh, r).map(|v| self.show_paused(&s, v))
    }

    /// The screen after `keys` / `send_raw`: the same window `partnerit-term-proto` returned (`n` lines), read again with a
    /// lead-in and redacted as a whole; the protocol's own text when the screen cannot be read again.
    fn input_screen(&self, s: &SshSession, who: &ConversationId, sh: &mut Shield, own: &str, n: usize) -> String {
        match s.term.capture(n + crate::shield::SCREEN_LEAD_LINES, s.baseline_for(who)) {
            Ok(raw) => crate::shield::screen(sh, "screen", &raw, n),
            Err(_) => sh.text("screen", own),
        }
    }

    /// Port of `cmd_keys`: the rescue tool (no prompt check), lifts the dirty mark once the shell is back.
    pub async fn keys(&self, who: &ConversationId, name: Option<&str>, keys: &[String], approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_ssh_keys");
        // The line these keys continue, once the terminal has shown all of it.
        s.term.settle_line().await;
        let typed = s.term.typed_keys(keys);
        let watch = self.watch_typed(&s, who, SendKind::Keys, &typed, approval);
        let r = self.in_turn(&s, who, "tmux_ssh_keys", async {
            self.refuse_if_paused(&s, who, "tmux_ssh_keys")?;
            // At once, before the approval gate could wait for the operation that asks for the password.
            s.term.refuse_if_held().map_err(|e| self.term_error(&s, e).with("session", json!(s.name())))?;
            let _t = self.lease(&s, who, Duration::from_secs(30))?;
            s.refuse_early_keys(keys)?;
            self.judge_at_prompt(&s, who).await?;
            s.term.refuse_unknown(&typed).map_err(|e| self.term_error(&s, e).with("session", json!(s.name())))?;
            let op = self.gate_operation(&s, SendKind::Keys, &typed, approval).await?;
            self.refuse_at_password_prompt(&s, SendKind::Keys, &watch)?;
            // Read again: another call may have typed while this one waited. The guard reads it a last time as it is typed.
            self.approval_gate(&s, who, SendKind::Keys, Proposed::Typed(&s.term.typed_keys(keys)), approval, &mut sh, &watch).await?;
            // The user may have paused the session meanwhile. A redeemed approval ends with this call, sent or not.
            self.refuse_if_paused(&s, who, "tmux_ssh_keys").inspect_err(|_| s.ctx.set_permit(None))?;
            let was_full = s.term.with_model(|m| m.full_screen());
            let r = s.term.keys(keys, s.baseline_for(who)).await;
            s.ctx.set_permit(None);
            drop(op);
            match r {
                // 15 lines: the window `partnerit-term-proto` returns after keys.
                Ok(o) => {
                    let mut v = self.after_typing(&s, who, &mut sh, was_full, &o.screen, 15).await;
                    self.judge_shown(&s, who, &mut v).await?;
                    v["dirty"] = json!(o.dirty.message());
                    Ok(v)
                }
                Err(e) => Err(self.term_fail(&s, e).await),
            }
        })
        .await;
        let r = SecretCommand::answer(watch, r);
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    /// Port of `cmd_send_raw`: text and Enter, deliberately without the free-prompt check (it answers prompts).
    pub async fn send_raw(&self, who: &ConversationId, name: Option<&str>, text: &str, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_ssh_send_raw");
        s.term.settle_line().await;
        let typed = s.term.typed_raw(text);
        let watch = self.watch_typed(&s, who, SendKind::Raw, &typed, approval);
        let r = self.in_turn(&s, who, "tmux_ssh_send_raw", async {
            self.refuse_if_paused(&s, who, "tmux_ssh_send_raw")?;
            // At once, before the approval gate could wait for the operation that asks for the password.
            s.term.refuse_if_held().map_err(|e| self.term_error(&s, e).with("session", json!(s.name())))?;
            let _t = self.lease(&s, who, Duration::from_secs(30))?;
            self.ensure_answerable(&s, who).await?;
            s.term.refuse_unknown(&typed).map_err(|e| self.term_error(&s, e).with("session", json!(s.name())))?;
            let op = self.gate_operation(&s, SendKind::Raw, &typed, approval).await?;
            self.refuse_at_password_prompt(&s, SendKind::Raw, &watch)?;
            self.approval_gate(&s, who, SendKind::Raw, Proposed::Typed(&s.term.typed_raw(text)), approval, &mut sh, &watch).await?;
            // The user may have paused the session meanwhile. A redeemed approval ends with this call, sent or not.
            self.refuse_if_paused(&s, who, "tmux_ssh_send_raw").inspect_err(|_| s.ctx.set_permit(None))?;
            let was_full = s.term.with_model(|m| m.full_screen());
            let r = s.term.send_raw(text, s.baseline_for(who)).await;
            s.ctx.set_permit(None);
            drop(op);
            match r {
                // 20 lines: the window `partnerit-term-proto` returns after send_raw.
                Ok(o) => {
                    let mut v = self.after_typing(&s, who, &mut sh, was_full, &o.screen, 20).await;
                    self.judge_shown(&s, who, &mut v).await?;
                    v["dirty"] = json!(o.dirty.message());
                    Ok(v)
                }
                Err(e) => Err(self.term_fail(&s, e).await),
            }
        })
        .await;
        let r = SecretCommand::answer(watch, r);
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    /// Port of `cmd_start`.
    pub async fn start(&self, who: &ConversationId, name: Option<&str>, command: &str, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_ssh_start");
        let watch = self.watch(&s, who, SendKind::Start, command, approval);
        let r = self.in_turn(&s, who, "tmux_ssh_start", self.start_on(&s, who, command, approval, &mut sh, &watch)).await;
        let r = SecretCommand::answer(watch, r);
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    async fn start_on(&self, s: &Arc<SshSession>, who: &ConversationId, command: &str, approval: Option<&str>, sh: &mut Shield, watch: &Option<Watch>) -> Result<Value, Fail> {
        let s = s.clone();
        self.refuse_if_paused(&s, who, "tmux_ssh_start")?;
        let _t = self.lease(&s, who, self.settings.term.job_timeout)?;
        self.ensure_ready(&s, who).await?;
        let op = self.operation(&s).await?;
        self.approval_gate(&s, who, SendKind::Start, Proposed::Command(command), approval, sh, watch).await?;
        // Before the job runs: a start that ends with an error may have started it, and its log is then read by its id.
        let job = partnerit_term_proto::new_job_id();
        self.job_outputs.add(&job, &s.server(), command);
        let r = s.term.job_start_as(who, &job, command, false).await;
        s.ctx.set_permit(None);
        drop(op);
        match r {
            Ok(()) => {
                self.jobs.lock().unwrap_or_else(|p| p.into_inner()).push(JobRecord {
                    job: job.clone(),
                    session: s.name(),
                    target: s.target.label(),
                    conversation: who.clone(),
                    started_ms: now_ms(),
                    command: summary(&crate::guard::written(command)),
                    state: "RUNNING".into(),
                    ended: false,
                });
                Ok(json!({
                    "session": s.name(), "job": job, "log": format!("{}/{job}.log", self.settings.term.jobs_dir),
                    "message": "The job runs in the background on the server and outlives the session. Read it with tmux_ssh_log, wait with tmux_ssh_wait.",
                }))
            }
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Port of `cmd_jobs`: this conversation's jobs; others' only counted.
    pub async fn jobs(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        // The job commands are typed into the terminal like any other command, so they would mix with what the user
        // types: refused while paused, like the sending tools.
        self.refuse_if_paused(&s, who, "tmux_ssh_jobs")?;
        let sh = self.shield(&s, who, "tmux_ssh_jobs");
        let r = self.in_turn(&s, who, "tmux_ssh_jobs", self.jobs_on(&s, who)).await;
        self.done(sh, r)
    }

    async fn jobs_on(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<Value, Fail> {
        let s = s.clone();
        let _t = self.lease(&s, who, self.settings.term.job_timeout)?;
        self.ensure_ready(&s, who).await?;
        match s.term.jobs(who).await {
            Ok(l) => {
                for e in &l.entries {
                    self.note_job(&e.id, &e.state.text(), e.state.is_final());
                }
                Ok(json!({
                "session": s.name(),
                "jobs": l.entries.iter().map(|e| json!({"job": e.id, "state": e.state.text(), "log_modified": e.log_modified, "log_lines": e.log_lines})).collect::<Vec<_>>(),
                "other_conversations_jobs": l.others, "jobs_directory_missing": l.no_directory,
                }))
            }
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Port of `cmd_log`.
    ///
    /// Difference (work package 6.2): the log is read with [`crate::shield::LOG_LEAD_LINES`] more lines than asked and
    /// redacted as a whole, and an unfinished last line of a running job is withheld (see [`crate::shield`]).
    pub async fn log(&self, who: &ConversationId, name: Option<&str>, job: &str, lines: usize) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_if_paused(&s, who, "tmux_ssh_log")?;
        let mut sh = self.shield(&s, who, "tmux_ssh_log");
        let r = self.in_turn(&s, who, "tmux_ssh_log", async {
            let _t = self.lease(&s, who, self.settings.term.job_timeout)?;
            self.ensure_ready(&s, who).await?;
            match s.term.job_log(who, job, lines + crate::shield::LOG_LEAD_LINES).await {
                Ok(l) => {
                    let finished = l.state.as_ref().is_some_and(|x| x.is_final());
                    if let Some(st) = &l.state {
                        self.note_job(job, &st.text(), finished);
                    }
                    let text = crate::shield::job_log(&mut sh, self.job_outputs.of(job).as_ref(), &l.text, lines, finished);
                    let total = text.len();
                    let (text, cut) = crate::shield::cut_redacted(text, MAX_OUTPUT_BYTES);
                    let shown_bytes = text.len();
                    let mut v = json!({"session": s.name(), "job": job, "log": text, "state": l.state.map(|x| x.text())});
                    if cut {
                        v["note"] = json!(partnerit_tool_common::limits::cut(
                            "log",
                            shown_bytes,
                            Some(total),
                            "bytes",
                            "the first",
                            "one tool result is limited to 200000 bytes; the end of the window was dropped, the job's own log on the server is whole",
                            "Ask for fewer `lines`, or read the log file of the job in parts on the server.",
                        ));
                    }
                    Ok(v)
                }
                Err(e) => Err(self.term_fail(&s, e).await),
            }
        })
        .await;
        self.done(sh, r).map(|v| self.show_paused(&s, v))
    }

    /// Port of `cmd_wait`: the job's exit code when it ends; code 5 while it still runs after `timeout`.
    pub async fn wait(&self, who: &ConversationId, name: Option<&str>, job: &str, timeout: Option<Duration>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        self.refuse_if_paused(&s, who, "tmux_ssh_wait")?;
        let sh = self.shield(&s, who, "tmux_ssh_wait");
        let r = self.in_turn(&s, who, "tmux_ssh_wait", self.wait_on(&s, who, job, timeout)).await;
        self.done(sh, r)
    }

    async fn wait_on(&self, s: &Arc<SshSession>, who: &ConversationId, job: &str, timeout: Option<Duration>) -> Result<Value, Fail> {
        let s = s.clone();
        let timeout = timeout.unwrap_or(self.settings.term.default_timeout);
        let _t = self.lease(&s, who, timeout + self.settings.term.poll + self.settings.term.job_timeout)?;
        self.ensure_ready(&s, who).await?;
        match s.term.job_wait(who, job, Some(timeout)).await {
            Ok(st) => {
                record(&self.audit, &s.ctx, "ssh_job_result", json!({"job": job, "state": st.text(), "exit_code": st.exit_code()}));
                self.note_job(job, &st.text(), st.is_final());
                Ok(json!({"session": s.name(), "job": job, "state": st.text(), "exit_code": st.exit_code()}))
            }
            // The job outlived the wait: it still runs, which is not a failure (job-mltw). The original's exit code 5 and
            // the kind `timeout` stay in the JSON; the result is a normal one. Nothing was cut off: `job_wait` only reads.
            Err(e @ TermError::Timeout { blocked: false, .. }) => Err(self.term_fail(&s, e).await.pending(
                format!("STILL RUNNING — job {job} has not finished after {} s; it goes on in the background.", timeout.as_secs()),
                Some(format!(
                    "Next: call tmux_ssh_wait again (job \"{job}\") to keep waiting, or read its output so far with tmux_ssh_log. Stop it with tmux_ssh_stop only if it should not finish."
                )),
            )),
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Port of `cmd_stop`.
    pub async fn stop(&self, who: &ConversationId, name: Option<&str>, job: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_ssh_stop");
        let r = self.in_turn(&s, who, "tmux_ssh_stop", self.stop_on(&s, who, job)).await;
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    async fn stop_on(&self, s: &Arc<SshSession>, who: &ConversationId, job: &str) -> Result<Value, Fail> {
        let s = s.clone();
        self.refuse_if_paused(&s, who, "tmux_ssh_stop")?;
        let _t = self.lease(&s, who, self.settings.term.job_timeout)?;
        self.ensure_ready(&s, who).await?;
        // `stop` is counted like an agent's send; under the operation lock so that it is not counted inside another
        // call's gate check and approved send (job-4lj.137).
        let op = self.operation(&s).await?;
        let r = s.term.job_stop(who, job).await;
        drop(op);
        match r {
            Ok(o) => {
                self.note_job(job, "STOPPED", true);
                Ok(json!({"session": s.name(), "job": job, "output": o}))
            }
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Port of `cmd_clean`.
    pub async fn clean(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_ssh_clean");
        let r = self.in_turn(&s, who, "tmux_ssh_clean", self.clean_on(&s, who)).await;
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    async fn clean_on(&self, s: &Arc<SshSession>, who: &ConversationId) -> Result<Value, Fail> {
        let s = s.clone();
        self.refuse_if_paused(&s, who, "tmux_ssh_clean")?;
        let _t = self.lease(&s, who, self.settings.term.job_timeout)?;
        self.ensure_ready(&s, who).await?;
        match s.term.jobs_clean(who).await {
            Ok(o) => Ok(json!({"session": s.name(), "output": o})),
            Err(e) => Err(self.term_fail(&s, e).await),
        }
    }

    /// Port of `cmd_release`: the record stays, expired, so the next conversation learns whom it follows.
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
                record(&self.audit, &s.ctx, "session_returned", json!({"reason": "released", "from": who.as_str()}));
                Ok(json!({"session": s.name(), "lease": "released; the session is back with the person"}))
            }
            ReleaseOutcome::NotHolder { state } => {
                Ok(json!({"session": s.name(), "lease": format!("not held by this conversation ({state})")}))
            }
        }
    }

    /// Closes the session (`ssh` is ended, the terminal removed). Refused while another conversation holds it.
    pub async fn disconnect(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = match self.resolve(who, name) {
            Ok(s) => s,
            // Job-mltw: the session this conversation opened has already ended (its connection dropped, the user closed
            // it): the disconnect's purpose is met, so it is a success. A name never known stays an error.
            Err(f) if f.kind == "no_session" => {
                let Some(n) = name else { return Err(f) };
                let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
                let Some(why) = ended else { return Err(f) };
                return Ok(json!({
                    "session": n, "state": "DISCONNECTED", "already_closed": true,
                    "message": format!("Session '{n}' was already closed ({why}); nothing more to do."),
                }));
            }
            Err(f) => return Err(f),
        };
        // Design job-w646.1, 6.1: an agent never ends the person's connection, not even the conversation the person
        // handed it to; the others meet the person's custody in the lease below.
        if s.person.is_some() && self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.as_ref() == Some(who)) {
            return Err(Fail::new(
                code::NOT_OWNER,
                "person_session",
                format!(
                    "Session '{}' belongs to the person, who handed it to this conversation: an agent does not end it. NOTHING was done. When you are done, give it back with tmux_ssh_release; the person ends it.",
                    s.name()
                ),
            )
            .with("session", json!(s.name())));
        }
        {
            let _t = self.lease(&s, who, Duration::ZERO)?;
        }
        let n = s.name();
        self.close_session(&s, "disconnected by the agent").await;
        Ok(json!({"session": n, "state": "DISCONNECTED"}))
    }

    /// The user closes a session from the sessions panel, whoever holds its lease (the agent's `disconnect` is refused
    /// while another conversation holds it). Works on a paused session. The record names the user, no conversation.
    pub async fn disconnect_by_user(&self, name: &str, by: &str) -> Result<(), Fail> {
        let s = self.named(name)?;
        record_by_user(&self.audit, &s.ctx, "ssh_session_disconnected_by_user", json!({"by": by}));
        self.close_session(&s, "disconnected by the user").await;
        Ok(())
    }

    /// A handle to the session's terminal for the window's view of it (a second subscriber on the same attach, no
    /// second attach). The window keeps input from the page off it unless the session is paused.
    pub fn terminal_handle(&self, name: &str) -> Option<partnerit_core_client::AttachedTerminal> {
        self.by_name(name).map(|s| s.term.attached().clone())
    }

    /// Ends every session (logout, window close; plan: "closing the window and logging out end all sessions").
    pub async fn end_all(&self, reason: &str) {
        for s in self.all() {
            self.close_session(&s, reason).await;
        }
        // Added in work package 3.2: the tunnels end too.
        self.close_forwards(reason).await;
    }

    /// Background jobs started through the tools (for the "to take over" list of the sessions panel).
    pub fn job_records(&self) -> Vec<JobRecord> {
        self.jobs.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    // ---- su

    /// Port of `cmd_su`: `su - <account>` in the session; the password goes from the human's window into the terminal,
    /// never through the agent. Checked twice that `su`'s password prompt is on the screen: before asking and right
    /// before typing. History of the new shell is silenced.
    ///
    /// Differences: the password is typed by the application into the terminal (the original pasted it through a
    /// one-time tmux buffer); the program is a checked, fixed path instead of whatever the shell calls `su`
    /// ([`crate::su`], job-5duc); the question goes through the same prompt interface as `ssh`'s questions
    /// ([`PromptKind::SuPassword`]) instead of a separate askpass program; a local session does not exist here.
    pub async fn su(&self, who: &ConversationId, name: Option<&str>, account: &str, purpose: Option<&str>, wait: Option<Duration>) -> Result<Value, Fail> {
        if !Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$").unwrap().is_match(account) {
            return Err(Fail::usage(format!(
                "The account name '{}' is not accepted: it may hold only letters, digits, '.', '_' and '-' and must not start with '-', so that `su` cannot take it for an option. Nothing was done. Ask the user for the exact account name.",
                shown(account)
            )));
        }
        let s = self.resolve(who, name)?;
        // The purpose is shown in the password window and recorded: it must not carry a secret (work package 6.2).
        if let Some(p) = purpose {
            if let Some(found) = crate::guard::secret_in(p) {
                let call = Sent { tool: "tmux_ssh_su", field: "purpose", text: p, who: Some(who), approved: false };
                partnerit_tool_common::command::refused(&*s.ctx, &self.incidents, call, &found);
                let rule = &found.rule;
                return Err(Fail::new(
                    code::BLOCKED,
                    "blocked",
                    format!("{}the purpose contains what looks like a secret (rule {rule}). Nothing was sent and no password window was opened. Describe the purpose without the value.", crate::guard::GUARD_PREFIX),
                )
                .with("session", json!(s.name())));
            }
        }
        self.refuse_if_paused(&s, who, "tmux_ssh_su")?;
        let sh = self.shield(&s, who, "tmux_ssh_su");
        let r = self.in_turn(&s, who, "tmux_ssh_su", self.su_on(&s, who, account, purpose, wait)).await;
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    async fn su_on(&self, s: &Arc<SshSession>, who: &ConversationId, account: &str, purpose: Option<&str>, wait: Option<Duration>) -> Result<Value, Fail> {
        let s = s.clone();
        let wait = wait.unwrap_or(self.settings.su_wait);
        let _t = self.lease(&s, who, wait + self.settings.su_result_wait + Duration::from_secs(360))?;
        self.ensure_ready(&s, who).await?;
        // The whole exchange, from the identity probe to the new shell's probe, is one operation (job-4lj.137): its
        // probes are marked internal, and `su` moves the count of sends.
        let _op = self.operation(&s).await?;
        // Until this call returns no `keys` and no `send_raw` reach the terminal (job-hhrb): the person's password goes to
        // whatever reads there, so nobody else may end `su` or put another prompt in its place. Taken before the first
        // probe: what was typed earlier arrives before the probe, so once the probe's markers are back nothing of it is
        // left. The person can still cancel in the password window, or pause the session and use the keyboard.
        //
        // This covers input through the application only. A program the session's account left running on the server can
        // still write to the terminal or end `su`; `asked` below notices a prompt that was replaced, not one that a
        // program with the account's rights imitates from the start.
        let _hold = s.term.hold_input();
        // Who and where, from the remote shell itself, and which `su` it has (job-5duc). Part of this operation, so no
        // other call changes the shell between the answer and the line typed below.
        s.ctx.set_internal(true);
        let probe = s.term.run(&crate::su::probe(), RunOptions::default()).await;
        s.ctx.set_internal(false);
        let (id, shell, probed) = match probe {
            Ok(o) => (o.identity, o.shell, o.output),
            Err(e) => return Err(self.term_fail(&s, e).await),
        };
        s.note_identity(&id);
        let host = id.split_once('@').map(|(_, h)| h.to_string()).unwrap_or_default();
        if id.starts_with("0:") && account == "root" {
            return Ok(json!({"session": s.name(), "su": "ALREADY", "identity": id, "message": "the session already runs as root"}));
        }
        // Asked before the probe's own effects: the person types the password into a shell that ran other commands before.
        let used = s.ctx.sends() > 0;
        let ex = match s.term.exclusive().await {
            Ok(x) => x,
            Err(e) => return Err(self.term_fail(&s, e).await),
        };
        if let Some(reason) = s.term.dirty() {
            return Err(Fail::from_term(&TermError::Dirty { reason }));
        }
        let p = s.term.pane_state();
        if p.state != PaneState::Free {
            return Err(self.term_error(&s, TermError::NotReady { report: p }));
        }
        let program = crate::su::choose(&probed, id.starts_with("0:"));
        let su_record = |outcome: &str| {
            record(&self.audit, &s.ctx, "ssh_su", json!({"account": account, "host": host, "purpose": purpose, "program": program.as_ref().ok(), "outcome": outcome}));
        };
        let program = match &program {
            Ok(p) => *p,
            Err(why) => {
                su_record("su_not_trusted");
                return Err(Fail::new(
                    code::BLOCKED,
                    "su_not_trusted",
                    format!(
                        "REFUSED: su was not started and no password was asked for: {} Tell the user. A new connection with tmux_ssh_connect, directly as {account} or from a clean login, avoids this session's shell.",
                        why.message()
                    ),
                )
                .with("session", json!(s.name())));
            }
        };
        su_record("started");
        let send = |b: &[u8]| ex.send(b).map_err(|e| Fail::new(code::NO_TERMINAL, "session_ended", format!("The terminal ended while the password was being typed ({e}); the password was not delivered. Connect again.")));
        let base = s.term.with_model(|m| m.line_now());
        let since = |m: &partnerit_term_proto::ScreenModel| m.lines_from(base).0;
        // `su` types without a `Sent` event: counted here (it changes the session's account and directory).
        s.ctx.note_send();
        s.term.refuse_after_turn().map_err(|e| self.term_error(&s, e))?;
        send(b"\x15")?;
        send(format!("{}\r", crate::su::line(&shell, program, account)).as_bytes())?;

        // The line judged below is `prompt_line`, not the original's last line of the pane: on a shell with a right-hand
        // prompt (zsh `RPROMPT`) the last line never ends like a prompt, and every wait here would run to its limit
        // (job-8vg.53). A password question has no right-hand part, so it is read the same.
        // Added for job-8vg.36: after su gives up (C-c, a refused password, no such account) the previous shell prints its prompt a moment
        // later. The original returned at once, so a status call right after it saw su's line and reported the session
        // busy; this waits, bounded, for the shell prompt, and marks the terminal dirty when it does not come.
        let back_at_prompt = |what: &str| {
            let what = what.to_string();
            let s = s.clone();
            async move {
                let started = Instant::now();
                while started.elapsed() < SU_PROMPT_BACK {
                    let (last, prompt) = s.term.with_model(|m| (m.prompt_line(), s.term.shows_prompt(m)));
                    if prompt && !su_prompt(&last) && !crate::su::is_line(&last, account) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                s.term.mark_dirty(&format!("su: no shell prompt after {what}"));
            }
        };
        // 1) The password prompt. Back at a shell prompt without asking = su refused (no such account).
        let started = Instant::now();
        loop {
            let (last, prompt, fail) = s.term.with_model(|m| (m.prompt_line(), s.term.shows_prompt(m), since(m).iter().any(|l| su_failed(l))));
            if su_prompt(&last) {
                break;
            }
            if fail || (started.elapsed() > Duration::from_secs(1) && prompt && !crate::su::is_line(&last, account)) {
                back_at_prompt("su's refusal").await;
                su_record("no_password_prompt");
                drop(ex);
                return Err(Fail::new(code::NOT_READY, "su_failed", format!("su did not ask for a password; nothing was typed. Last lines:\n{}", s.shown_tail(&self.incidents, "message", 3).join("\n"))));
            }
            if started.elapsed() >= wait {
                let _ = send(b"\x03");
                s.term.mark_dirty(&format!("su: no password prompt in {} s", wait.as_secs()));
                su_record("timeout");
                return Err(Fail::new(code::TIMEOUT, "timeout", format!("TIMEOUT ({} s): su showed no password prompt within the time given; C-c was sent to stop it and nothing was typed. Look at the terminal with tmux_ssh_capture; a retry with a longer `timeout_s` helps when the host answers slowly.", wait.as_secs())));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let asked = prompt_place(&s);
        // Ends `su` while it still asks. A person who paused the session to use the keyboard may have ended it already and run
        // something of their own, which the C-c would interrupt: then nothing is sent, and what the terminal shows is theirs.
        let interrupt = || async {
            if s.term.refuse_after_turn().is_err() && prompt_place(&s) != asked {
                return "su was not asking any more and the user had taken the terminal, so nothing was sent to it";
            }
            let _ = send(b"\x03");
            back_at_prompt("C-c").await;
            "su was interrupted with C-c"
        };

        // 2) The window. A cancel (or no window) interrupts su.
        let text = format!(
            "Password of account {account} on server {host} (su - in session {}){}{}",
            s.name(),
            // What `su.rs` cannot rule out is the person's to judge. The original did not say it.
            if used { ". Commands already ran in this session, and a program they left there could read what you type: for certainty cancel, and let the agent connect again and ask first" } else { "" },
            purpose.map(|p| format!(" - {p}")).unwrap_or_default()
        );
        // The launch stays registered while the terminal lives; `watch_end` drops it when the terminal closes, which
        // dismisses this question too.
        let ask = s.launch.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|l| {
            l.set_conversation(who.as_str());
            l.ask_detached(PromptKind::SuPassword, &text)
        });
        let answer = match ask {
            Some(fut) => fut.await,
            None => PromptAnswer::Cancel,
        };
        let no_operator = s.launch.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(AskpassLaunch::no_operator);
        let pw = match answer {
            PromptAnswer::Text(pw) if !pw.expose().is_empty() => pw,
            _ if no_operator => {
                let how = interrupt().await;
                su_record(NO_OPERATOR_REASON);
                return Err(Fail::new(
                    code::NOT_READY,
                    NO_OPERATOR_REASON,
                    partnerit_approvals::operator::refusal_text(&format!("su needs the account's password, which only the person types; {how}. No password was typed.")),
                )
                .with(partnerit_approvals::operator::FIELD, json!("none")));
            }
            _ => {
                let how = interrupt().await;
                su_record("cancelled");
                return Err(Fail::new(code::NOT_READY, "su_cancelled", format!("The password window was closed without a password: {how}. No password was typed.")));
            }
        };
        // The same prompt, not only a prompt: anything written since the question was asked means that another program
        // may be the one that reads now (job-hhrb; the original looked at the last line only).
        if !s.term.with_model(|m| su_prompt(&m.last_nonblank_line())) || prompt_place(&s) != asked {
            drop(pw);
            let how = interrupt().await;
            su_record("prompt_gone");
            return Err(Fail::new(
                code::NOT_READY,
                "su_failed",
                format!("The password prompt disappeared or something else was written to the terminal before the password was typed (su timed out?); NOTHING was typed: {how}. Last line: {}", s.shown_last_line(&self.incidents, "message")),
            ));
        }
        // 3) Typed straight into the terminal: not through the agent, the observer, the audit log or a tool result;
        // su does not echo it.
        let mut bytes = pw.expose().as_bytes().to_vec();
        drop(pw);
        bytes.push(b'\r');
        let sent = send(&bytes);
        bytes.fill(0);
        sent?;

        // 4) The result: a shell prompt without an error message = logged in.
        let started = Instant::now();
        loop {
            let (last, prompt, fail) = s.term.with_model(|m| (m.prompt_line(), s.term.shows_prompt(m), since(m).iter().any(|l| su_failed(l))));
            if fail {
                back_at_prompt("the refused password").await;
                su_record("authentication_failed");
                return Err(Fail::new(
                    code::NOT_READY,
                    "su_failed",
                    "su: authentication failed: the account refused the password the person typed (it may be wrong). Nothing else changed: the terminal is back at the previous account. tmux_ssh_su can be repeated, and the person types the password again.",
                ));
            }
            if prompt && !su_prompt(&last) {
                break;
            }
            if started.elapsed() >= self.settings.su_result_wait {
                s.term.mark_dirty("su: no shell prompt after the password was typed");
                su_record("timeout");
                return Err(Fail::new(code::TIMEOUT, "timeout", format!("TIMEOUT ({} s): the password was typed, but the terminal did not return to a shell prompt, so it is not known whether su worked. The terminal is blocked until it is checked: look at it with tmux_ssh_capture and do not repeat su before you know the state. When the new account's shell waits there with an unusual prompt, call tmux_ssh_prompt with that line.", self.settings.su_result_wait.as_secs())));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(ex);

        // 5) A new shell in the same ssh: detect it again, which silences its history.
        s.term.forget_shell();
        s.ctx.set_internal(true);
        let r = async {
            s.term.shell().await?;
            s.term.run(":", RunOptions::default()).await
        }
        .await;
        s.ctx.set_internal(false);
        let o = match r {
            Ok(o) => o,
            // The person paused while the question was open and typed the password after that, as they may (see `_hold`): su
            // ran. `user_took_over` would tell the agent that nothing was sent.
            Err(TermError::TurnOver) => {
                su_record("user_took_over");
                return Err(Fail::new(
                    code::NOT_OWNER,
                    "su_not_checked",
                    format!(
                        "The person typed the password of {account}, and su returned to a shell prompt; then the session was not yours any more (the person paused it or took it over), so the account of the shell was not checked. Expect the shell to be {account}'s. Do not repeat su: when the person has handed the session back, read the account with tmux_ssh_run and `id`."
                    ),
                )
                .with("session", json!(s.name())));
            }
            Err(e) => return Err(self.term_fail(&s, e).await),
        };
        s.note_identity(&o.identity);
        // Added for job-8vg.36: a shell prompt after the password is not proof that su switched. An account whose shell
        // is `nologin` (or one su refuses after the password, without a "su: " line) prints its own message and the
        // previous shell's prompt comes back; the original reported `su=OK` with the old identity. The identity read
        // from the shell decides.
        // Only an unchanged identity counts as a failure: accounts that share a uid report the first name of it (a
        // working `su` to a uid-0 alias reports `root`).
        let user = o.identity.split_once(':').map(|(_, r)| r).unwrap_or("").split_once('@').map(|(u, _)| u).unwrap_or("");
        if user != account && o.identity == id {
            su_record("no_shell");
            return Err(Fail::new(
                code::NOT_READY,
                "su_failed",
                format!(
                    "su - {account} did not start a shell of {account} (its login shell may be nologin, or the account is not allowed to log in); the session is still {}. Last lines:\n{}",
                    o.identity,
                    s.shown_tail(&self.incidents, "message", 3).join("\n")
                ),
            )
            .with("identity", json!(o.identity)));
        }
        su_record("ok");
        Ok(json!({"session": s.name(), "su": "OK", "identity": o.identity}))
    }
}

/// How long the measurement of a hold may keep the session: the gate's four measured fragments, one remote line each.
/// How long a reboot's connection may take to end after its command broke the exchange (job-mltw).
const HOST_END_WAIT: Duration = Duration::from_secs(15);

/// A command that reboots or shuts the host down: the original's pattern `(shutdown|reboot|halt|poweroff|init 0|init 6)\b`
/// (`tmux.destructive`), as a whole word. Only used to read an ended connection after such a command as expected.
fn ends_host(command: &str) -> bool {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"(?:^|[\s;&|(`])(?:shutdown|reboot|halt|poweroff|(?:tel)?init\s+[06])\b").unwrap());
    RE.is_match(command)
}

const MEASURE_RESERVATION: Duration = Duration::from_secs(4 * partnerit_gate::limits::REMOTE_LINE_TIMEOUT.as_secs() + 10);

/// The result of a held call: a pending (normal) result for the agent with the approval id, the measured impact and what to do
/// next.
fn held(s: &SshSession, st: &ApprovalStatus) -> Fail {
    let message = match st.state {
        ApprovalState::Pending => partnerit_gate::agent_text::held_status(st),
        _ => Approvals::agent_text(st),
    };
    // A normal result whose first line says that nothing ran (job-mltw): the original blocked until the decision, and an
    // error result here showed every hold as a failed tool call in Claude Code. The kind, the exit code and the fields
    // stay as agents read them.
    let state = serde_json::to_value(st.state).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let note = partnerit_mcp::pending::held_note(st.id.as_str(), &state);
    Fail::new(code::BLOCKED, partnerit_mcp::pending::HELD_FOR_APPROVAL, message)
        .with("session", json!(s.name()))
        .with("approval", json!(st.id.as_str()))
        .with("state", json!(st.state))
        .with("impact", json!(st.summary))
        .pending(note.headline, note.next)
}

/// What a call wants to send, for [`SshManager::approval_gate`].
enum Proposed<'a> {
    /// `run`, `start`.
    Command(&'a str),
    /// `keys`, `send_raw`.
    Typed(&'a TypedInput),
}

/// The call that sends a secret ([`SshManager::watch`]).
type Watch = SecretCommand<SessionCtx>;

/// Types the gate's measurement lines into the session as the application's own internal commands: through the same
/// guard as every command (a measurement line must pass it as harmless), recorded in the audit log as internal.
struct SessionRunner(Arc<SshSession>);

impl SessionLineRunner for SessionRunner {
    fn run_line<'a>(&'a self, line: &'a str, timeout: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let s = &self.0;
            s.ctx.set_internal(true);
            let r = s.term.run(line, RunOptions { timeout: Some(timeout), force: false }).await;
            s.ctx.set_internal(false);
            match r {
                Ok(o) if o.output.contains("__BRHOST__") => Ok(o.output),
                // The runner never started (no `bash` or `base64` on the server, ...): its own words say why.
                Ok(o) => {
                    let why: Vec<&str> = o.output.lines().filter(|l| !l.trim().is_empty()).take(3).collect();
                    Err(if why.is_empty() { format!("the measurement line ended with exit code {} and printed nothing", o.exit_code) } else { why.join(" ") })
                }
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

struct SessionExecutors(RemotePosixExecutor<SessionRunner>);

impl Executors for SessionExecutors {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_posix(&self, _session: &str) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_powershell(&self, _session: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
}


impl SshSession {
    /// The session's audit context with `who` as the actor, for a refusal (the actor is not changed).
    fn ctx_for(&self, who: &ConversationId) -> SessionCtx {
        let c = SessionCtx::with_uid(self.ctx.id, self.ctx.uid().to_string(), &self.ctx.name(), self.ctx.audit_context().user_id, self.ctx.host());
        c.set_actor(who);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_checked_like_connect_parse() {
        let t = Target::parse("tester@127.0.0.1", Some(2222)).unwrap();
        assert_eq!(t.temporary_name(), "ai-127-0-0-1-2222");
        assert_eq!(t.label(), "tester@127.0.0.1:2222");
        assert_eq!(Target::parse("root@web.example.com", None).unwrap().temporary_name(), "ai-web");
        assert_eq!(Target::parse("u@[::1]", None).unwrap().temporary_name(), "ai---1");
        for bad in ["host-only", "-oProxyCommand=x@h", "u@-h", "u@h;rm", "u@h h"] {
            assert!(Target::parse(bad, None).is_err(), "{bad}");
        }
        assert!(Target::parse("u@h", Some(0)).is_err());
        assert!(Target::parse("u@h", Some(70000)).is_err());
        assert!(valid_session_name("ai-web-2") && !valid_session_name("web") && !valid_session_name("ai-a b"));
    }

    #[test]
    fn su_texts() {
        assert!(su_prompt("Password: "));
        assert!(su_prompt("Hasło: "));
        assert!(!su_prompt("tester@h:~$ su - root"));
        assert!(su_failed("su: Authentication failure"));
        assert!(!su_failed("tester@h:~$ su - root"));
    }

    #[test]
    fn reboots_and_shutdowns_are_recognised_as_whole_words() {
        for c in ["reboot", "sudo reboot", "systemctl reboot", "sudo systemctl poweroff", "shutdown -r now", "sudo shutdown -h +5", "init 6", "sync; halt -p", "telinit 0"] {
            assert!(ends_host(c), "{c}");
        }
        for c in ["echo rebooted", "cat /var/log/reboot.log", "systemctl status", "./prereboot.sh", "init 3", "ls"] {
            assert!(!ends_host(c), "{c}");
        }
    }

    #[test]
    fn ssh_errors_are_named() {
        let l = |s: &str| vec![s.to_string()];
        assert_eq!(ssh_error_reason(&l("tester@127.0.0.1: Permission denied (password).")), "authentication_failed");
        assert_eq!(ssh_error_reason(&l("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @")), "host_key_changed");
        assert_eq!(ssh_error_reason(&l("Host key verification failed.")), "host_key_not_accepted");
        assert_eq!(ssh_error_reason(&l("ssh: connect to host 127.0.0.1 port 1: Connection refused")), "connection_refused");
        // job-8vg.36: OpenSSH 10.6's changed-key warning against the test container; the banner is 14 lines above the
        // last one, so the reason is read from more lines than the message shows.
        let changed: Vec<String> = "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nIT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\nSomeone could be eavesdropping on you right now (man-in-the-middle attack)!\nIt is also possible that a host key has just been changed.\nThe fingerprint for the ED25519 key sent by the remote host is\nSHA256:3/bEiY0bm+KJh18irMY0bcuQVsaXdbb23vY8KHuN9pU.\nPlease contact your system administrator.\nAdd correct host key in /tmp/x/known_hosts to get rid of this message.\nOffending ED25519 key in /tmp/x/known_hosts:1\nHost key for [127.0.0.1]:32991 has changed and you have requested strict checking.\nHost key verification failed."
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(ssh_error_reason(&changed), "host_key_changed");
        assert_eq!(ssh_error_reason(&changed[changed.len() - 6..]), "host_key_changed", "the last lines alone name it too");
        assert!(failure_text("host_key_changed").contains("Tell the user"));
    }

    #[test]
    fn the_forced_password_change_is_recognised() {
        let l = |s: &str| s.lines().map(str::to_string).collect::<Vec<_>>();
        // Debian's sshd with PasswordAuthentication and an expired password (`chage -d 0`).
        assert!(password_change_screen(&l("WARNING: Your password has expired.\nYou must change your password now and log in again!\nChanging password for expired.\nCurrent password: ")));
        // The keyboard-interactive form of the same request.
        assert!(password_change_screen(&l("You are required to change your password immediately (administrator enforced).\n(current) UNIX password: ")));
        // A banner about the password policy before a good login, and the change text without a question yet.
        assert!(!password_change_screen(&l("NOTICE: you must change your password every 90 days.\ntester@web:~$ ")));
        assert!(!password_change_screen(&l("WARNING: Your password has expired.")));
        assert!(!password_change_screen(&l("Warning: your password will expire in 5 days.\ntester@web:~$ ")));
        assert!(!password_change_screen(&l("Last login: Tue Dec  8 18:20:25 2026 from 172.17.0.1")));
    }

    #[test]
    fn long_output_is_cut_on_a_char_boundary() {
        let (s, cut) = crate::shield::cut_redacted("ż".repeat(MAX_OUTPUT_BYTES), MAX_OUTPUT_BYTES);
        assert!(cut && s.len() <= MAX_OUTPUT_BYTES && s.is_char_boundary(s.len()));
        assert_eq!(crate::shield::cut_redacted("abc".into(), MAX_OUTPUT_BYTES), ("abc".into(), false));
    }
}
