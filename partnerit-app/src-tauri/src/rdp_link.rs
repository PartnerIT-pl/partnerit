//! The window's side of the RDP transport (plan, "Windows"; work package 9.12b; spike 9.0f, `docs/spikes/rdp-link.md`).
//!
//! A core on a Windows computer is linked from this window over RDP, with nothing installed there beyond the core:
//!
//! - **The logon.** The window logs on to the account's Windows session with `partnerit-rdp` (NLA required). The
//!   server certificate and the account's password are asked in the window's existing RDP questions (the event
//!   `rdp-prompts`, answered with `rdp_prompt_answer`, the contract of `partnerit_services::rdp_prompts`), under the
//!   core's id: the page shows them as it shows a core's RDP questions. The password goes only from the page's answer
//!   into the RDP client ([`RdpPrompts::answer`]); the window keeps no copy. An accepted certificate is kept in the
//!   window's own known-certificates file. The connection shows no picture: it offers the graphics pipeline and sends
//!   Suppress Output (`ConnectOptions::suppress_graphics`), and liveness is the link's own ping. The picture is on in two
//!   cases, because Windows can drop every key and click of the session without it: while the worker is started (the start
//!   also reads it), and while the core has a display session ([`picture_while_displayed`]).
//! - **The channel.** The connection registers the link channel `PartnerIT::Link`; the account's core opens its server
//!   end in its own session (`partnerit-core/src/rdp.rs`), and the link runs over it with the transport stated by the
//!   core (`rdp`).
//! - **The worker.** When the core does not open the channel (it does not run), or does not accept this window's key
//!   yet, the window starts the PowerShell worker as the RDP tools start it (Win+R and the worker's line, on the
//!   connection's redirected drive `\\tsclient\ai`, the window's private directory for this connection; typed only into
//!   a Run box the picture shows, `partnerit_rdp::type_into_run_box`) and has it run
//!   `partnerit-core pair --for <window key>` (a first link: it starts the core when needed and gives the pairing code,
//!   so the window pairs inside this RDP connection and the person types no code) or `partnerit-core start` (a link
//!   after a break, which never pairs). The worker is told to stop after its job; the job's result, which can hold the
//!   pairing code, is read and removed at once, and the directory goes with the connection.
//! - **The end.** When the link ends, the window disconnects the RDP connection: the Windows session stays
//!   (disconnected, not logged off), and the core, its terminals and its agents keep running with no operator window.
//!   The next link resumes the window session. Every connection needs the password again (NLA: the auto-reconnect
//!   cookie cannot replace CredSSP), so a link after a break asks for it.
//! - **Kept connections.** The core wizard (`core_install`) keeps its live connection between its check, its run and
//!   the new core's first link ([`RdpLinks::keep`], job-ds8r), so the person signs in once; a kept connection is closed
//!   when nobody takes it in time or the wizard ends. The connection is kept, never the password.
//! - **No signal before the takeover.** A client edition of Windows gives the account one interactive session, so the
//!   logon takes the session from a person signed in at the computer's console (their screen shows the lock screen).
//!   The window does not ask before it, because it has nothing reliable to ask from (job-4lj.117, probed on the win11 VM
//!   with `crates/rdp/tests/windows_console.rs`): with the account signed in and active at the console, the logon
//!   succeeded silently, the server sent no logon notification (no `LogonErrorsInfo` of any type, no redirection, no
//!   arbitration), and it reported the same session id as for the session when it was only disconnected. Only the
//!   connect time differed (0.6 s against 0.16 s), which is no signal. Everything the server says arrives after the
//!   session was moved anyway. Nothing else can tell the window before the logon either: the core's channel runs over
//!   this connection, so no linked core of the account can report its session's state first. Only the
//!   page's static notice in the registration form warns of it.
//!
//!   A logon while another account is signed in at the computer is held by a server-drawn Winlogon dialog, which
//!   Windows announces with a logon notification (`LOGON_MSG_BUMP_OPTIONS`, `LOGON_MSG_SESSION_BUSY_OPTIONS`, ...;
//!   `partnerit_rdp::LogonNotice`). This connection shows no picture, so nobody sees the dialog; the wait for the
//!   session's drive therefore names the dialog when it runs out, as `rdp_logon_held`, and stops at once when the
//!   signed-in account refused to let its session go (job-4lj.129). Untested against a real second account: the VM
//!   has one test account.
//!
//! The worker's file protocol is a trimmed copy of `partnerit-rdp-tools`' (`crates/rdp-tools/src/worker.rs`, the same
//! `agent.ps1`): the window does not link `partnerit-rdp-tools`, which brings the core's services with it.

use crate::core_link::PageError;
use partnerit_link::pairing::PAIRING_TIME_LIMIT;
use partnerit_link::{HandshakeError, Meant, Options, PairingCode, Questions, Secret, Transport, Welcomed, WindowEnd, WindowHello, WINDOW_TIME_LIMIT};
use partnerit_rdp::{
    ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials, DriveOptions, DriveStatus, EndReason, FileTrust,
    KnownHostsFile, LogonNotice, RunBoxError, Security, Session, SessionError, Target, TrustAnswer, TrustQuestion,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// How long a question waits for the person before the logon is given up (the RDP questions' own limit).
const ASK_TIME_LIMIT: Duration = Duration::from_secs(120);
/// The desktop the session gets: the size display sessions are captured at on a Windows core (9.18).
const DESKTOP: (u16, u16) = (1280, 800);
/// How long the window waits for a core that already runs to open the channel (spike: 70-170 ms after the connection).
const CHANNEL_WAIT: Duration = Duration::from_secs(5);
/// How long the window waits for the channel after the worker started the core.
const STARTED_CHANNEL_WAIT: Duration = Duration::from_secs(30);
/// How long the window waits for the connection's drive (the session's logon announces it).
const DRIVE_WAIT: Duration = Duration::from_secs(60);
/// How long the Windows shell may take to answer and to show its Run box. A new session ignores typing for several
/// seconds after the logon (spike 0.5, pitfall 5), the first one after the computer started for about 20 s; the start
/// looks for the shell instead of waiting a fixed time as the original does.
const RUN_BOX_WAIT: Duration = Duration::from_secs(45);
/// The worker's heartbeat after its line was entered in the Run box. The original waits 20 s and types once more; here
/// the line is known to have arrived, so typing it again changes nothing.
const WORKER_WAIT: Duration = Duration::from_secs(25);
/// The worker's job: the core's start and the pairing code.
const JOB_WAIT: Duration = Duration::from_secs(60);
/// The first id of the window's own RDP questions: far above the ids of a core's question queue. A core's question
/// with an id from here on is not kept ([`RdpPrompts::keep_core_questions`]), so the range is the window's alone.
const FIRST_PROMPT_ID: u64 = 1 << 40;
/// The page's event of a core's RDP questions (`partnerit_services::rdp_prompts::EVENT`; the window does not link the
/// services).
pub const PROMPTS_EVENT: &str = "rdp-prompts";
/// The window's known-certificates file of RDP links, in its configuration directory.
pub const KNOWN_CERTIFICATES: &str = "rdp-link-known-certificates.json";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where the questions go: the page's events, or a test's list.
pub type Emit = crate::ssh_link::Emit;

/// A Windows core reached over RDP: the computer's RDP host and port and the account whose session runs the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdpTarget {
    pub host: String,
    pub port: u16,
    /// The Windows account, `user` or `DOMAIN\user`.
    pub account: String,
}

impl RdpTarget {
    fn target(&self) -> Result<Target, HandshakeError> {
        Target::new(&self.host, self.port).map_err(|e| refused("rdp_invalid_target", e.0))
    }

    fn label(&self) -> String {
        format!("{}@{}", self.account, Target::new(&self.host, self.port).map(|t| t.label()).unwrap_or_else(|_| self.host.clone()))
    }

    /// What the RDP question says the connection is for: the link of a Windows core.
    fn purpose(&self) -> String {
        format!("PartnerIT link {}", self.label())
    }

    /// What the RDP question says the connection is for when it only opens the account's Windows session beside a link
    /// over WSS (`windows_session.rs`).
    fn session_purpose(&self) -> String {
        format!("PartnerIT Windows session {}", self.label())
    }

    /// The account as the credentials name it: `DOMAIN\user` is split.
    fn account_parts(&self) -> (String, Option<String>) {
        match self.account.split_once('\\') {
            Some((domain, user)) => (user.to_string(), Some(domain.to_string())),
            None => (self.account.clone(), None),
        }
    }
}

fn refused(code: &str, message: impl Into<String>) -> HandshakeError {
    HandshakeError::Refused { code: code.into(), message: message.into() }
}

/// The error of a failed RDP connection, as the link state names it. Only `rdp_unreachable` and `rdp_timed_out` are
/// worth another try without the person (`core_link::RETRYABLE`).
fn connect_error(e: &ConnectError) -> HandshakeError {
    let code = match e {
        ConnectError::InvalidTarget(_) | ConnectError::InvalidOptions(_) => "rdp_invalid_target",
        ConnectError::Unreachable(_) | ConnectError::Refused => "rdp_unreachable",
        ConnectError::TimedOut { .. } => "rdp_timed_out",
        ConnectError::CertificateNotTrusted { .. } => "rdp_certificate_refused",
        ConnectError::CertificateChanged { .. } => "rdp_certificate_changed",
        ConnectError::AuthenticationFailed { .. } => "rdp_auth_failed",
        ConnectError::AccountRestricted(_) => "rdp_account_restricted",
        ConnectError::LogonHeld { .. } => "rdp_logon_held",
        ConnectError::Cancelled => "rdp_cancelled",
        ConnectError::NlaNotOffered { .. } | ConnectError::NlaRequired(_) => "rdp_nla_unavailable",
        ConnectError::ServerEnded(r) if r.is_logon_ended() => return logon_ended(),
        ConnectError::Tls(_) | ConnectError::TlsRecordError | ConnectError::ServerEnded(_) | ConnectError::Protocol(_) => "rdp_failed",
    };
    refused(code, e.message())
}

/// Windows ended the new session right after the sign-in (`EndReason::UserLogoff` while the logon or the worker start
/// was going on). No automatic retry: another one needs the password again, so the person decides.
fn logon_ended() -> HandshakeError {
    refused("rdp_logon_ended", EndReason::logon_ended_message())
}

/// The error for a session that ended while the logon or the worker start was still going on.
fn ended_during_logon(e: &EndReason) -> HandshakeError {
    if e.is_logon_ended() {
        logon_ended()
    } else {
        refused("rdp_failed", e.message())
    }
}

/// A logon Windows holds with one of its dialogs: the code the page names it by, and the dialog in the detail.
fn logon_held(n: LogonNotice) -> HandshakeError {
    refused("rdp_logon_held", format!("the Windows session did not finish its logon: {}", n.message()))
}

fn session_error(e: SessionError) -> HandshakeError {
    refused("rdp_failed", e.message())
}

/// The error of a worker start that stopped before Enter: what the session's picture did not show.
fn run_box_error(e: RunBoxError) -> HandshakeError {
    let code = match &e {
        RunBoxError::NoPicture(_) => "rdp_no_picture",
        RunBoxError::ShellNotAnswering => "rdp_shell_not_answering",
        RunBoxError::RunBoxMissing(_) => "rdp_run_box_missing",
        RunBoxError::TextNotSeen => "rdp_input_not_seen",
        RunBoxError::Session(SessionError::Ended(end)) => return ended_during_logon(end),
        RunBoxError::Session(_) => "rdp_failed",
    };
    refused(code, e.message())
}

// ---- the questions

/// The person's answer to one of the window's RDP questions.
enum Answer {
    Accept,
    Reject,
    Text(Secret),
    Cancel,
}

struct Open {
    core: String,
    /// The question as the page sees it (`RdpQuestionView`).
    view: Value,
    answer: oneshot::Sender<Answer>,
    /// When the logon gives up on the question ([`ASK_TIME_LIMIT`]).
    deadline: Instant,
}

/// The window's own RDP questions: the server certificate and the password of an RDP link's logon.
///
/// The page keeps one list of RDP questions per core (`rdp-prompts` `{core, payload}` replaces the list of that core).
/// Two askers share a core's id: the core's own RDP tools (its agents' `tmux_rdp_*` sessions, the core's
/// `rdp-prompts` event) and the window's logon of an RDP link or of the Windows session beside a WSS link. So the
/// window keeps the core's latest list too ([`RdpPrompts::core_event`]) and sends every list of a core as both
/// together, the core's first. The ids tell the askers apart: the window's start at [`FIRST_PROMPT_ID`] and no core has
/// one of them, so an answer to one of them stays in the window and every other id goes to the core
/// ([`window_command`]). An answer counts only for a question of the core it names.
pub struct RdpPrompts {
    emit: Emit,
    open: Mutex<BTreeMap<u64, Open>>,
    /// The core's own open RDP questions per core, as its latest `rdp-prompts` event or `rdp_prompts_pending` gave them.
    from_cores: Mutex<BTreeMap<String, (Instant, Vec<Value>)>>,
    /// How many times the list of a core changed other than by an answer to `rdp_prompts_pending`: see [`RdpPrompts::asking`].
    told: Mutex<BTreeMap<String, u64>>,
    next: AtomicU64,
    /// See [`RdpPrompts::on_core_questions`].
    changed: std::sync::OnceLock<Box<dyn Fn(Option<&str>) + Send + Sync>>,
}

/// A question asked: dropped when its connection attempt ends, which takes it away from the page.
struct Asked {
    prompts: Arc<RdpPrompts>,
    id: u64,
    core: String,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if lock(&self.prompts.open).remove(&self.id).is_some() {
            self.prompts.publish(&self.core);
        }
    }
}

impl RdpPrompts {
    pub fn new(emit: Emit) -> Arc<RdpPrompts> {
        Arc::new(RdpPrompts { emit, open: Mutex::new(BTreeMap::new()), from_cores: Mutex::new(BTreeMap::new()), told: Mutex::new(BTreeMap::new()), next: AtomicU64::new(FIRST_PROMPT_ID), changed: std::sync::OnceLock::new() })
    }

    /// `f` runs after every change of the cores' own questions, and with a core's id when the link to that core broke
    /// (`entra_view.rs`; the first caller only).
    pub fn on_core_questions(&self, f: impl Fn(Option<&str>) + Send + Sync + 'static) {
        let _ = self.changed.set(Box::new(f));
    }

    fn core_questions_changed(&self, lost: Option<&str>) {
        if let Some(f) = self.changed.get() {
            f(lost);
        }
    }

    /// The link of the core `core` broke. Its questions stay on the list: when the link is resumed without a missed event,
    /// nothing would bring them back.
    pub fn link_lost(&self, core: &str) {
        self.core_questions_changed(Some(core));
    }

    /// The core's own open question `id`, as it was kept.
    pub fn core_question(&self, core: &str, id: u64) -> Option<Value> {
        lock(&self.from_cores).get(core)?.1.iter().find(|q| q["id"] == id).cloned()
    }

    /// The open RDP questions of the core `core` as the page gets them: the core's own, then the window's.
    pub fn view(&self, core: &str) -> Value {
        let mut questions = self.core_questions(core);
        questions.extend(self.window_questions(core));
        json!({ "questions": questions })
    }

    /// The core's own questions as they were kept, with the time left to answer (`answerWithinMs`) lowered by the time
    /// since they arrived: the page counts from the moment it receives a list, so a list that is sent again must not
    /// give a question its whole time again.
    fn core_questions(&self, core: &str) -> Vec<Value> {
        let kept = lock(&self.from_cores).get(core).cloned();
        let Some((at, mut questions)) = kept else { return Vec::new() };
        for q in &mut questions {
            partnerit_link::answer::age(q, at.elapsed());
        }
        questions
    }

    /// The window's own open questions of the core `core`, with the time left to answer (`answerWithinMs`).
    fn window_questions(&self, core: &str) -> Vec<Value> {
        lock(&self.open)
            .values()
            .filter(|o| o.core == core)
            .map(|o| {
                let mut v = o.view.clone();
                v["answerWithinMs"] = json!(partnerit_link::answer::left_ms(o.deadline));
                v
            })
            .collect()
    }

    /// Whether the core `core` has open questions of the window.
    pub fn has(&self, core: &str) -> bool {
        lock(&self.open).values().any(|o| o.core == core)
    }

    fn publish(&self, core: &str) {
        (self.emit)(PROMPTS_EVENT, json!({ "core": core, "payload": self.view(core) }));
    }

    /// The mark to take before the core `core` is asked for its questions, for [`RdpPrompts::pending`]. The answer to a call and
    /// the events come by two ways (`partnerit_link`: a call's answer goes out before waiting event lines, and each has its own
    /// task here), so the event of a later question can arrive before an answer made without it.
    pub fn asking(&self, core: &str) -> u64 {
        lock(&self.told).get(core).copied().unwrap_or_default()
    }

    /// Keeps the core's own list of a core's `rdp-prompts` event (`asked`: `None`) or `rdp_prompts_pending` answer (`{questions}`)
    /// to a call made at the mark `asked`. An answer that an event overtook is dropped: the event's list is a later one, and
    /// a change after that has an event of its own.
    fn keep_core_questions(&self, core: &str, payload: &Value, asked: Option<u64>) {
        let mut told = lock(&self.told);
        match asked {
            Some(mark) if mark != told.get(core).copied().unwrap_or_default() => return,
            Some(_) => {}
            None => *told.entry(core.to_string()).or_default() += 1,
        }
        let mut questions = payload.get("questions").and_then(Value::as_array).cloned().unwrap_or_default();
        // The numbers of the window's questions are the window's.
        questions.retain(|q| q["id"].as_u64().is_some_and(|id| id < FIRST_PROMPT_ID));
        #[cfg(feature = "ui-selftest")]
        questions.extend(crate::selftest_tools::entra_question(core));
        let mut from_cores = lock(&self.from_cores);
        if questions.is_empty() {
            from_cores.remove(core);
        } else {
            from_cores.insert(core.to_string(), (Instant::now(), questions));
        }
        drop(from_cores);
        drop(told);
        self.core_questions_changed(None);
    }

    /// The core `core` sent its `rdp-prompts` event (the queue of its own RDP tools): the page gets it together with
    /// the window's questions of that core.
    pub fn core_event(&self, core: &str, payload: &Value) {
        self.keep_core_questions(core, payload, None);
        self.publish(core);
    }

    /// The link of the core `core` ended: its questions cannot be answered over it, so they leave the page. The core
    /// still has them; the next link reads them again (`core-events-missed`, then `rdp_prompts_pending`).
    pub fn forget_core(&self, core: &str) {
        // An answer that is still on its way is of the link that ended.
        *lock(&self.told).entry(core.to_string()).or_default() += 1;
        let had = lock(&self.from_cores).remove(core).is_some();
        if had {
            self.publish(core);
            self.core_questions_changed(None);
        }
    }

    /// The page's `rdp_prompts_pending` for the core `core`: the core's answer `from_core` (`{questions}`) to a call made at the
    /// mark `asked` ([`RdpPrompts::asking`]), or the later list of an event, with the window's questions added. A core that cannot answer (it is not linked yet, during the logon of its RDP link)
    /// gives the window's questions alone, when there are any.
    pub fn pending(&self, core: &str, asked: u64, from_core: Result<Value, PageError>) -> Result<Value, PageError> {
        match from_core {
            Ok(mut v) => {
                self.keep_core_questions(core, &v, Some(asked));
                let mut questions = self.core_questions(core);
                questions.extend(self.window_questions(core));
                v["questions"] = Value::Array(questions);
                Ok(v)
            }
            Err(_) if self.has(core) => Ok(json!({ "questions": self.window_questions(core) })),
            Err(e) => Err(e),
        }
    }

    /// Asks the page; the answer arrives through [`RdpPrompts::answer`].
    fn ask(self: &Arc<Self>, core: &str, mut view: Value) -> (Asked, oneshot::Receiver<Answer>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        view["id"] = json!(id);
        let (answer, wait) = oneshot::channel();
        lock(&self.open).insert(id, Open { core: core.to_string(), view, answer, deadline: Instant::now() + ASK_TIME_LIMIT });
        self.publish(core);
        (Asked { prompts: self.clone(), id, core: core.to_string() }, wait)
    }

    /// The person's answer to question `id` of the core `core` (`accept` or `reject` for a certificate, `text` with the
    /// password for the password, `cancel` for either). The errors are those of a core's RDP questions; a question of
    /// another core is `prompt_not_found`.
    pub fn answer(&self, core: &str, id: u64, choice: &str, value: Option<Secret>) -> Result<(), PageError> {
        let mut open = lock(&self.open);
        let kind = open.get(&id).filter(|o| o.core == core).ok_or_else(|| PageError::new("prompt_not_found"))?.view["kind"].as_str().unwrap_or_default().to_string();
        let password = kind == "password";
        let answer = match (choice, value) {
            ("accept", _) if !password => Answer::Accept,
            ("reject", _) if !password => Answer::Reject,
            ("text", Some(v)) if password => Answer::Text(v),
            ("cancel", _) => Answer::Cancel,
            ("accept" | "reject" | "text", _) => return Err(PageError::new("prompt_answer_kind")),
            _ => return Err(PageError::new("invalid_arguments")),
        };
        let o = open.remove(&id).ok_or_else(|| PageError::new("prompt_not_found"))?;
        drop(open);
        let _ = o.answer.send(answer);
        self.publish(&o.core);
        Ok(())
    }

    /// The certificate question of a link's logon.
    fn certificate(self: &Arc<Self>, core: &str, purpose: &str, q: &TrustQuestion) -> impl std::future::Future<Output = TrustAnswer> + Send + 'static {
        let view = json!({
            "kind": if q.known.is_some() { "certificate_changed" } else { "certificate_unknown" },
            "session": core,
            "purpose": purpose,
            "target": q.target.label(),
            "fingerprint": q.presented.to_string(),
            "known_fingerprint": q.known.map(|k| k.to_string()),
            "server_name": q.subject,
            "chain_valid": q.chain_valid,
            "account": Value::Null,
            "domain": Value::Null,
        });
        let (asked, wait) = self.ask(core, view);
        async move {
            let a = tokio::time::timeout(ASK_TIME_LIMIT, wait).await;
            drop(asked);
            match a {
                Ok(Ok(Answer::Accept)) => TrustAnswer::Accept,
                Ok(Ok(Answer::Reject)) => TrustAnswer::Reject,
                _ => TrustAnswer::Cancel,
            }
        }
    }
}

/// The password of a link's logon, asked in the page for the account the core's entry names.
struct AskPassword {
    prompts: Arc<RdpPrompts>,
    core: String,
    target: RdpTarget,
    /// What the question says the logon is for ([`RdpTarget::purpose`], [`RdpTarget::session_purpose`]).
    purpose: String,
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for AskPassword {
    fn credentials(&self, req: CredentialRequest) -> CredentialFuture {
        let (username, domain) = self.target.account_parts();
        let view = json!({
            "kind": "password",
            "session": self.core,
            "purpose": self.purpose,
            "target": req.target.label(),
            "fingerprint": req.fingerprint.to_string(),
            "known_fingerprint": Value::Null,
            "server_name": req.server_name,
            "chain_valid": false,
            "account": username,
            "domain": domain,
        });
        let (asked, wait) = self.prompts.ask(&self.core, view);
        Box::pin(async move {
            let a = tokio::time::timeout(ASK_TIME_LIMIT, wait).await;
            drop(asked);
            match a {
                Ok(Ok(Answer::Text(password))) => CredentialAnswer::Provided(Credentials { username, domain, password }),
                _ => CredentialAnswer::Cancel,
            }
        })
    }
}

// ---- the worker's files

/// The worker's file protocol on the connection's drive: a trimmed copy of `crates/rdp-tools/src/worker.rs` (same
/// names, the same `agent.ps1`), without the audit and the leases. The session writes these files, that is the server
/// does, so none is read whole on trust.
mod share {
    use std::fs;
    use std::io::{self, Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub const AGENT_PS1: &str = include_str!("../../crates/rdp-tools/resources/agent.ps1");
    const AGENT_FILE: &str = "agent.ps1";
    const GEN_FILE: &str = "agent.gen";
    const ALIVE_FILE: &str = "agent.alive";
    const QUEUE_DIR: &str = "queue";
    const LEDGER_FILE: &str = "queue.txt";
    /// The line the RDP tools type into Win+R.
    pub const WINDOWS_RUN_LINE: &str = r"powershell -ExecutionPolicy Bypass -WindowStyle Minimized -File \\tsclient\ai\agent.ps1";
    const WORKER_STALE: Duration = Duration::from_secs(5);
    const BOM: &str = "\u{feff}";
    const JOB_PREAMBLE: [&str; 2] = ["$ErrorActionPreference = \"Continue\"", "$ProgressPreference = \"SilentlyContinue\""];
    const JOB_EPILOGUE: &str = "$global:__airc = if ($?) { 0 } elseif (Get-Variable -Name LASTEXITCODE -ErrorAction Ignore | Where-Object Value) { $LASTEXITCODE } else { 1 }";

    /// The largest generation, heartbeat or end file that is read (as in `rdp-tools`); the real ones are one short line.
    const SMALL_FILE_MAX: u64 = 4096;
    /// The most a job of the window may print. Its jobs print a few lines; those of an installation some tens.
    pub const OUTPUT_MAX: u64 = 1024 * 1024;

    /// The file `path` when it has at most `max` bytes; `FileTooLarge` otherwise.
    fn read_within(path: &Path, max: u64) -> io::Result<Vec<u8>> {
        let mut b = Vec::new();
        io::Read::take(fs::File::open(path)?, max + 1).read_to_end(&mut b)?;
        if b.len() as u64 > max {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, format!("larger than {max} bytes")));
        }
        Ok(b)
    }

    fn read_small(path: &Path) -> io::Result<String> {
        String::from_utf8(read_within(path, SMALL_FILE_MAX)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

    fn epoch_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    pub struct Share {
        dir: PathBuf,
    }

    impl Share {
        pub fn new(dir: &Path) -> Share {
            Share { dir: dir.to_path_buf() }
        }

        fn path(&self, n: &str) -> PathBuf {
            self.dir.join(n)
        }

        /// A fresh heartbeat of the current generation.
        pub fn alive(&self) -> bool {
            let Ok(gen) = read_small(&self.path(GEN_FILE)) else { return false };
            let Ok(beat) = read_small(&self.path(ALIVE_FILE)) else { return false };
            let mut it = beat.split_whitespace();
            let epoch: u64 = it.next().and_then(|e| e.parse().ok()).unwrap_or(0);
            let fresh = fs::metadata(self.path(ALIVE_FILE))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_some_and(|a| a <= WORKER_STALE);
            epoch != 0 && it.next() == Some(gen.trim()) && fresh
        }

        /// The files of a worker start: the queue, the ledger, the script and a new generation.
        pub fn prepare_start(&self) -> io::Result<()> {
            fs::create_dir_all(self.path(QUEUE_DIR))?;
            if !self.path(LEDGER_FILE).exists() {
                fs::write(self.path(LEDGER_FILE), b"")?;
            }
            fs::write(self.path(AGENT_FILE), AGENT_PS1.as_bytes())?;
            let gen = format!("{:010}-{:08x}", epoch_secs(), (std::process::id() as u64).wrapping_mul(2654435761).wrapping_add(epoch_secs()) as u32);
            fs::write(self.path(GEN_FILE), format!("{gen}\n"))?;
            if self.path(ALIVE_FILE).exists() {
                fs::write(self.path(ALIVE_FILE), format!("0000000000 {gen} 0 exit\n"))?;
            }
            Ok(())
        }

        /// The worker ends after its current job.
        pub fn stop(&self) -> io::Result<()> {
            fs::write(self.path(GEN_FILE), "stop\n")
        }

        /// The text of a job's script: the preamble, the command and the epilogue, CRLF line ends.
        pub fn job_script(command: &str) -> String {
            let mut s = String::from(BOM);
            for l in JOB_PREAMBLE.iter().copied().chain([command, JOB_EPILOGUE]) {
                s.push_str(l);
                s.push_str("\r\n");
            }
            s
        }

        /// A job is addressed to one worker: its file and its line in the ledger carry the generation of the last start.
        pub fn submit(&self, command: &str) -> io::Result<String> {
            let gen = read_small(&self.path(GEN_FILE))?.trim().to_string();
            let id = format!("x{}{:04}", epoch_secs(), NEXT_JOB.fetch_add(1, Ordering::Relaxed) % 10_000);
            let tmp = self.path(&format!("{id}.tmp"));
            fs::write(&tmp, Share::job_script(command))?;
            fs::create_dir_all(self.path(QUEUE_DIR))?;
            fs::rename(&tmp, self.path(QUEUE_DIR).join(format!("{id}.{gen}.job")))?;
            let mut ledger = fs::OpenOptions::new().create(true).append(true).open(self.path(LEDGER_FILE))?;
            ledger.write_all(format!("{id} {gen}\n").as_bytes())?;
            Ok(id)
        }

        /// The job's exit code and output once `<id>.done` has content (on Windows the file exists before its
        /// content); its files are removed as they are read. An end or an output that is too large is an error.
        pub fn take_result(&self, id: &str) -> io::Result<Option<(i32, String)>> {
            let done = match read_small(&self.path(&format!("{id}.done"))) {
                Ok(done) => done,
                Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(e),
                Err(_) => return Ok(None),
            };
            let digits: String = done.trim_start_matches(BOM).chars().filter(|c| c.is_ascii_digit() || *c == '-').collect();
            if digits.is_empty() {
                return Ok(None);
            }
            let out = read_within(&self.path(&format!("{id}.out")), OUTPUT_MAX);
            for f in [format!("{id}.out"), format!("{id}.done")] {
                let _ = fs::remove_file(self.path(&f));
            }
            let _ = fs::remove_file(self.path(QUEUE_DIR).join(format!("{id}.ps1")));
            let out = match out {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(e),
                Err(_) => String::new(),
            };
            Ok(Some((digits.parse().unwrap_or(1), out.trim_start_matches(BOM).replace("\r\n", "\n"))))
        }
    }
}

/// What the worker's job is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    /// The first link: attach or start the core, and its pairing code for this window's key.
    PairFor,
    /// A link after a break, and the end of an installation ([`WorkerSession::start_core`]): attach or start the core.
    Start,
}

/// The marker of the job's own lines in its output.
const MARK: &str = "partnerit-link: ";

/// The worker's job: finds `partnerit-core.exe` at the installation's places, per user and for the whole computer
/// (`core_install::plan::windows_find_core`: the newest one the window can link with), then on `PATH` (spike 9.0f,
/// recommendation 4), and runs it. Every line it prints is marked, so the window reads
/// nothing else of the output. The key is the window's public key, URL-safe base64 (checked); [`Job::Start`] uses none.
fn job_command(job: Job, key: &str) -> Option<String> {
    let run = match job {
        Job::PairFor if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') => return None,
        Job::PairFor => format!("& $__pitCore pair --for '{key}'"),
        Job::Start => "& $__pitCore start".to_string(),
    };
    let mut lines = crate::core_install::plan::windows_find_core();
    lines.extend([
        "if (-not $__pitCore) { $__pitCore = Get-Command partnerit-core.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source }".to_string(),
        format!("if (-not $__pitCore) {{ '{MARK}core_missing' }} else {{ {run} 2>&1 | ForEach-Object {{ '{MARK}' + $_ }} }}"),
    ]);
    Some(lines.join("\r\n"))
}

/// What the job's output says.
#[derive(Debug)]
enum Outcome {
    /// The core accepts the key already, or (after a break) it runs.
    Ready,
    Code(PairingCode),
    Failed { code: &'static str, detail: String },
}

/// Reads the job's marked lines. The detail of a failure never holds a line with the code.
fn job_outcome(job: Job, rc: i32, output: &Secret) -> Outcome {
    let lines: Vec<&str> = output.expose().lines().filter_map(|l| l.trim_end().strip_prefix(MARK)).collect();
    if lines.contains(&"core_missing") {
        return Outcome::Failed { code: "remote_core_missing", detail: "partnerit-core.exe was not found for this Windows account (per-user installation, Program Files, PATH)".into() };
    }
    let said = |lines: &[&str]| lines.iter().filter(|l| !l.starts_with("code ")).copied().collect::<Vec<_>>().join("; ");
    match job {
        Job::PairFor => {
            for l in &lines {
                if *l == "accepted" {
                    return Outcome::Ready;
                }
                if let Some(code) = l.strip_prefix("code ").and_then(PairingCode::parse) {
                    return Outcome::Code(code);
                }
                if *l == "unavailable" {
                    return Outcome::Failed { code: "pairing_unavailable", detail: "the core could not issue a pairing code".into() };
                }
            }
            Outcome::Failed { code: "core_not_started", detail: format!("partnerit-core pair ended with {rc}: {}", said(&lines)) }
        }
        Job::Start if rc == 0 && lines.iter().any(|l| *l == "started" || *l == "running") => Outcome::Ready,
        Job::Start => Outcome::Failed { code: "core_not_started", detail: format!("partnerit-core start ended with {rc}: {}", said(&lines)) },
    }
}

// ---- one connection

/// How many times a worker was started through the Run box, for the win11 checks of links that must type nothing.
#[cfg(test)]
pub(crate) static RUN_BOX_STARTS: AtomicU64 = AtomicU64::new(0);

/// A private directory of this process for one connection's drive. It goes when this value is dropped, so also when the
/// person cancels the logon or the worker's start, which drops the future that owns it.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> std::io::Result<PrivateDir> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!("pit-rdp-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        // Only Unix sets a mode, so the builder is changed only there (job-rg92).
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        Ok(PrivateDir(dir))
    }
}

impl std::ops::Deref for PrivateDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for PrivateDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
            return;
        }
        // A session dropped without a disconnect ends a moment later (`Session`'s drop, at most `DISCONNECT_WAIT`), and the worker in
        // it may still write its heartbeat, or a file may still be open (Windows).
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let dir = std::mem::take(&mut self.0);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                let _ = std::fs::remove_dir_all(dir);
            });
        }
    }
}

/// How far a link may go to reach the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkAs {
    /// The first link: the worker starts the core when needed and gets a pairing code.
    First,
    /// A link after a break: the worker starts the core when needed; it never pairs.
    Again,
    /// Only to a core that already opens the link channel in the session: no input, no worker, no start of the core.
    /// For a link nobody works over (the removal of a core, which only revokes the window's key).
    AttachOnly,
}

impl LinkAs {
    /// The worker's job when no core answers in the session; `None`: the link ends there.
    fn job(self) -> Option<Job> {
        match self {
            LinkAs::First => Some(Job::PairFor),
            LinkAs::Again => Some(Job::Start),
            LinkAs::AttachOnly => None,
        }
    }
}

/// [`LinkAs::AttachOnly`] found no core.
fn core_not_running() -> HandshakeError {
    refused("core_not_running", "the core does not run in this account's Windows session; it was not started")
}

/// What the window signs for on this link: the channel of an RDP session, so that the signature opens no link of another kind.
/// (Up to v0.3.1 the window left it unsaid. Every core with the statement accepts both; one before v0.3.0 is not told.)
const MEANT: Meant<'static> = Meant::Over(Transport::Rdp);

struct Connection {
    // Dropped in this order: the session disconnects, then its directory goes.
    session: Arc<Session>,
    share: share::Share,
    dir: PrivateDir,
}

impl Connection {
    async fn open(links: &RdpLinks, core: &str, target: &RdpTarget) -> Result<Connection, HandshakeError> {
        target.target()?;
        let dir = PrivateDir::new().map_err(|e| refused("rdp_failed", format!("the connection's directory could not be made: {e}")))?;
        let options = ConnectOptions { drive: Some(DriveOptions::new(&*dir)), link_channel: true, ..logon_options() };
        let session = links.logon(core, target, &options, target.purpose()).await.map_err(|e| connect_error(&e))?;
        Ok(Connection { session: Arc::new(session), share: share::Share::new(&dir), dir })
    }

    /// Disconnects (the Windows session stays) and removes the drive's directory.
    async fn close(self) {
        self.session.disconnect().await;
    }

    async fn link(&self, hello: &WindowHello<'_>, opts: Options, how: LinkAs) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
        // A core that runs in the session opens the channel within moments of the logon.
        match self.session.link_stream(CHANNEL_WAIT).await {
            Ok(stream) => {
                match partnerit_link::connect_stream(stream, hello, MEANT, &[], WINDOW_TIME_LIMIT, opts.clone()).await {
                    Ok(linked) => return Ok(linked),
                    // A first link of a window the core does not know yet: the worker gets the code.
                    Err(e) if how == LinkAs::First && e.code() == "window_key_not_accepted" => {}
                    Err(e) => return Err(e),
                }
            }
            Err(SessionError::NotAvailable(_)) => {}
            Err(e) => return Err(session_error(e)),
        }
        let job = how.job().ok_or_else(core_not_running)?;
        let outcome = self.run_job(job, &hello.key.public().to_text()).await?;
        let stream = match self.session.link_stream(STARTED_CHANNEL_WAIT).await {
            Ok(s) => s,
            Err(SessionError::NotAvailable(_)) => return Err(refused("core_not_started", "the core runs, but it did not open the RDP link channel in this session")),
            Err(e) => return Err(session_error(e)),
        };
        match outcome {
            Outcome::Code(code) => partnerit_link::pair_stream(stream, hello, &code, MEANT, &[], PAIRING_TIME_LIMIT, opts).await,
            Outcome::Ready => partnerit_link::connect_stream(stream, hello, MEANT, &[], WINDOW_TIME_LIMIT, opts).await,
            Outcome::Failed { code, detail } => Err(refused(code, detail)),
        }
    }

    /// The connection's drive, once the session's logon announced it.
    async fn wait_drive(&self) -> Result<(), HandshakeError> {
        let deadline = Instant::now() + DRIVE_WAIT;
        loop {
            match self.session.drive_status() {
                DriveStatus::Accepted => return Ok(()),
                DriveStatus::Refused(c) => return Err(refused("rdp_worker_unavailable", format!("the session refused the window's drive ({c})"))),
                _ => {}
            }
            if let Some(e) = self.session.end_reason() {
                return Err(ended_during_logon(&e));
            }
            // Windows holds the logon with one of its dialogs, which this connection does not show (job-4lj.129): the
            // wait names it, and a refusal by the account signed in at the computer ends it at once.
            let notice = self.session.logon_notice();
            if let Some(n) = notice.filter(|n| n.is_final()) {
                return Err(logon_held(n));
            }
            if Instant::now() >= deadline {
                return Err(match notice {
                    Some(n) => logon_held(n),
                    None => refused("rdp_worker_unavailable", "the session did not take the window's drive in time"),
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Starts the worker and runs one job; the worker is told to stop after it.
    async fn run_job(&self, job: Job, key: &str) -> Result<Outcome, HandshakeError> {
        self.start_worker().await?;
        let outcome = self.core_job(job, key).await;
        let _ = self.share.stop();
        outcome
    }

    /// Runs one job that attaches to the core or starts it, on the started worker.
    async fn core_job(&self, job: Job, key: &str) -> Result<Outcome, HandshakeError> {
        let command = job_command(job, key).ok_or_else(|| refused("rdp_failed", "the window key cannot be passed to the worker"))?;
        let (rc, output) = self.job(&command, JOB_WAIT).await?;
        Ok(job_outcome(job, rc, &output))
    }

    /// Starts the worker in the session, unless the worker of a kept connection ([`RdpLinks::keep`]) still runs there.
    ///
    /// Deliberate difference from the original, which types blind: the line goes only into a Run box the session's
    /// picture shows, and Enter follows only when the text stands in it (`partnerit_rdp::type_into_run_box`, job-28ir).
    /// Until v0.3.0 this connection typed without a picture, and Windows dropped the keys in some reconnected sessions,
    /// or another program got them. The whole start is bounded: the drive ([`DRIVE_WAIT`], usually within a second or
    /// two), the shell ([`RUN_BOX_WAIT`]) and the heartbeat ([`WORKER_WAIT`]).
    async fn start_worker(&self) -> Result<(), HandshakeError> {
        if self.share.alive() {
            return Ok(());
        }
        self.wait_drive().await?;
        let io = |e: std::io::Error| refused("rdp_worker_unavailable", format!("the worker's files could not be written: {e}"));
        self.share.prepare_start().map_err(io)?;
        let hand = self.session.hand(self.session.turn());
        #[cfg(test)]
        RUN_BOX_STARTS.fetch_add(1, Ordering::SeqCst);
        partnerit_rdp::type_into_run_box(&hand, share::WINDOWS_RUN_LINE, RUN_BOX_WAIT).await.map_err(run_box_error)?;
        let t = Instant::now();
        while !self.share.alive() {
            if let Some(e) = self.session.end_reason() {
                return Err(ended_during_logon(&e));
            }
            if t.elapsed() >= WORKER_WAIT {
                return Err(refused("rdp_worker_unavailable", "the PowerShell worker did not start in the session, although its line was entered in the Run box"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(())
    }

    /// Runs one job on the started worker and returns its exit code and output once it ended, within `wait`.
    async fn job(&self, command: &str, wait: Duration) -> Result<(i32, Secret), HandshakeError> {
        let io = |e: std::io::Error| refused("rdp_worker_unavailable", format!("the worker's files could not be written: {e}"));
        let id = self.share.submit(command).map_err(io)?;
        let deadline = Instant::now() + wait;
        loop {
            let result = self.share.take_result(&id).map_err(|e| refused("output_too_large", format!("the Windows session answered with a file that is too large: {e}")))?;
            if let Some((rc, output)) = result {
                return Ok((rc, Secret::new(output)));
            }
            if Instant::now() >= deadline {
                return Err(refused("core_not_started", "the worker's job did not end in time"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// A logon with the worker started in the session, for the core's installation (`core_install`): the connection's
/// drive is the window's private directory (`\\tsclient\ai` in the session), so a file put there reaches the session,
/// and jobs run one after another. The output of a job arrives when the job ends (the worker writes it then).
pub(crate) struct WorkerSession {
    connection: Connection,
}

impl WorkerSession {
    /// The window's side of the session's `\\tsclient\ai`.
    pub(crate) fn drive(&self) -> &std::path::Path {
        &self.connection.dir
    }

    /// Runs one PowerShell job (its lines joined with CRLF) and returns its exit code and output.
    pub(crate) async fn run(&self, command: &str, wait: Duration) -> Result<(i32, Secret), HandshakeError> {
        self.connection.job(command, wait).await
    }

    /// Starts the core in this session, or attaches to the one that runs: the job of a link after a break
    /// ([`Job::Start`]), so there is one way to start a core. The worker runs with the rights of the account's desktop, so
    /// the core does too, also right after an installation that Windows raised through UAC (only that installation's own
    /// process is elevated). The core outlives the worker and this connection, and ends with the Windows session.
    pub(crate) async fn start_core(&self) -> Result<(), HandshakeError> {
        match self.connection.core_job(Job::Start, "").await? {
            Outcome::Failed { code, detail } => Err(refused(code, detail)),
            _ => Ok(()),
        }
    }

    /// The RDP connection itself, so the session can be shown to the person (`core_install`'s view of the UAC prompt).
    pub(crate) fn session(&self) -> &Arc<Session> {
        &self.connection.session
    }

    /// Tells the worker to stop, disconnects (the Windows session stays) and removes the drive's directory.
    pub(crate) async fn close(self) {
        let _ = self.connection.share.stop();
        self.connection.close().await;
    }

    /// The connection ended by itself (the server, the network): it cannot serve another job.
    fn ended(&self) -> bool {
        self.connection.session.end_reason().is_some()
    }
}

/// Whether a `display_sessions` list of the core (its answer or its event) names a display session.
fn has_displays(list: &serde_json::value::RawValue) -> bool {
    serde_json::from_str::<Vec<serde::de::IgnoredAny>>(list.get()).is_ok_and(|l| !l.is_empty())
}

/// Tells `set` whether the core of the link `end` has a display session, now and at every change, until the link ends.
///
/// The link then asks for the picture nobody here looks at (job-grms). Without it Windows can treat the session as that
/// of a minimised Remote Desktop client: no window gets to the front and all input is lost, also what the core sends with
/// `SendInput` inside the session. Seen on the win11 VM: in some reconnected sessions the clicks and the typing of a
/// display session reached nothing while the core's tools reported success, and arrived as soon as the picture was on.
/// Turning it on once and off again does not help (job-28ir). The cost is a second picture of the desktop on this
/// connection, so it is asked for only while a display session is there. When the core cannot tell, the picture is on.
async fn picture_while_displayed<F: std::future::Future<Output = ()>>(end: WindowEnd, set: impl Fn(bool) -> F) {
    // The window's page has its own subscription (`core_link.rs`); a link may have several (`PROTOCOL.md`, 5.2).
    let mut events = match end.subscribe().await {
        Ok(events) => events,
        Err(_) => return set(true).await,
    };
    let read = || async {
        match end.call("display_sessions", &serde_json::value::RawValue::from_string("{}".into()).expect("valid")).await {
            Ok(list) => has_displays(&list),
            Err(_) => true,
        }
    };
    let mut on = read().await;
    set(on).await;
    while let Some(item) = events.recv().await {
        let now = match item {
            partnerit_link::EventItem::Event { name, payload, .. } if name == "display_sessions" => has_displays(&payload),
            partnerit_link::EventItem::Event { .. } => continue,
            partnerit_link::EventItem::Missed { .. } => read().await,
            partnerit_link::EventItem::Closed(_) => return,
        };
        if now != on {
            on = now;
            set(on).await;
        }
    }
}

/// How a kept connection is found again: the host as the list of cores writes it (`cores::rdp_entry`: trimmed, no
/// trailing dot, lower case), the port, and the account without case (Windows accounts ignore it).
fn kept_key(t: &RdpTarget) -> (String, u16, String) {
    (t.host.trim().trim_end_matches('.').to_ascii_lowercase(), t.port, t.account.trim().to_ascii_lowercase())
}

/// A worker session kept between the steps of one core installation wizard (job-ds8r), so its person signs in once.
struct Kept {
    id: u64,
    /// Who kept it (the wizard's probe), so the wizard can close what it kept.
    owner: String,
    key: (String, u16, String),
    ws: WorkerSession,
}

/// The options of every logon of the window to an account's Windows session: NLA, the desktop display sessions are
/// captured at, and no picture (the graphics pipeline with Suppress Output: the session needs a connected client, not
/// one that draws). A link adds its drive and the link channel.
fn logon_options() -> ConnectOptions {
    ConnectOptions {
        security: Security::NlaRequired,
        desktop: DESKTOP,
        remotefx: false,
        graphics_pipeline: true,
        clipboard: false,
        drive: None,
        client_name: "PartnerIT".into(),
        prompt_timeout: ASK_TIME_LIMIT,
        liveness: None,
        link_channel: false,
        suppress_graphics: true,
        ..ConnectOptions::default()
    }
}

/// The window's RDP links: their questions and the known-certificates file.
pub struct RdpLinks {
    prompts: Arc<RdpPrompts>,
    known_certificates: PathBuf,
    /// The live connections kept for a next step of the same person on the same account ([`RdpLinks::keep`]).
    kept: Mutex<Vec<Kept>>,
    next_kept: AtomicU64,
    /// The RDP connection of the latest link, so a test can end the connection itself (a dropped connection).
    #[cfg(test)]
    last_session: Mutex<Option<std::sync::Weak<Session>>>,
}

impl RdpLinks {
    /// `known_certificates`: the window's file of accepted RDP certificates ([`KNOWN_CERTIFICATES`]).
    pub fn new(emit: Emit, known_certificates: PathBuf) -> Arc<RdpLinks> {
        Arc::new(RdpLinks {
            prompts: RdpPrompts::new(emit),
            known_certificates,
            kept: Mutex::default(),
            next_kept: AtomicU64::new(1),
            #[cfg(test)]
            last_session: Mutex::new(None),
        })
    }

    pub fn prompts(&self) -> &Arc<RdpPrompts> {
        &self.prompts
    }

    /// Logs on to the Windows session of `target` with `options`: the certificate and the password are asked in the
    /// page under the core `core`, and the password goes only into the RDP client.
    async fn logon(&self, core: &str, target: &RdpTarget, options: &ConnectOptions, purpose: String) -> Result<Session, ConnectError> {
        let t = Target::new(&target.host, target.port)?;
        let credentials = AskPassword { prompts: self.prompts.clone(), core: core.to_string(), target: target.clone(), purpose: purpose.clone() };
        let trust = {
            let (prompts, core) = (self.prompts.clone(), core.to_string());
            FileTrust::new(KnownHostsFile::new(&self.known_certificates), move |q| Box::pin(prompts.certificate(&core, &purpose, &q)))
        };
        partnerit_rdp::connect(&t, options, &credentials, &trust).await
    }

    /// Opens the account's Windows session of `target` for the core `core` that is linked another way (WSS): an RDP
    /// connection without a drive or the link channel, which only keeps the session connected and unlocked
    /// (`windows_session.rs`). It is there only while the core has display sessions, so it asks for the picture although
    /// nobody sees it ([`picture_while_displayed`] says why). The errors are those of a link's logon; an unreachable port is `rdp_unreachable`.
    pub async fn open_session(&self, core: &str, target: &RdpTarget) -> Result<Session, HandshakeError> {
        let options = ConnectOptions { suppress_graphics: false, ..logon_options() };
        self.logon(core, target, &options, target.session_purpose()).await.map_err(|e| connect_error(&e))
    }

    /// A logon to the Windows session of `target` with the worker started, for installing the core there
    /// (`core_install`). The certificate and the password are asked under `session` as for a link.
    pub(crate) async fn worker_session(&self, session: &str, target: &RdpTarget) -> Result<WorkerSession, HandshakeError> {
        let connection = Connection::open(self, session, target).await?;
        match connection.start_worker().await {
            Ok(()) => Ok(WorkerSession { connection }),
            Err(e) => {
                connection.close().await;
                Err(e)
            }
        }
    }

    /// The connection kept for `target` ([`RdpLinks::keep`]) with its worker running, or else a new logon
    /// ([`RdpLinks::worker_session`]). The flag says whether the kept one served.
    pub(crate) async fn kept_or_worker_session(&self, session: &str, target: &RdpTarget) -> Result<(WorkerSession, bool), HandshakeError> {
        if let Some(ws) = self.kept_worker_session(target).await {
            return Ok((ws, true));
        }
        Ok((self.worker_session(session, target).await?, false))
    }

    /// The connection kept for `target` ([`RdpLinks::keep`]) with its worker running, or `None`: never a new logon.
    pub(crate) async fn kept_worker_session(&self, target: &RdpTarget) -> Option<WorkerSession> {
        let ws = self.take_kept(target)?;
        // Its worker normally still runs; one that stopped is started again in the same connection (no password).
        match ws.connection.start_worker().await {
            Ok(()) => Some(ws),
            Err(e) => {
                crate::log_file::window_log!("rdp: the kept connection's worker is gone ({e})");
                ws.close().await;
                None
            }
        }
    }

    /// Keeps the live connection `ws` to `target` for the next step of the same person on the same account (job-ds8r:
    /// the core wizard's check, its run and the new core's first link sign in once): the next
    /// [`RdpLinks::kept_or_worker_session`] or [`RdpLinks::link`] to that target takes it instead of logging on, so the
    /// person is not asked for the password again. What is kept is the connection, never the password: NLA asks for
    /// it at every logon and the window keeps it nowhere. `limit` bounds the wait: a connection nobody took by then
    /// is closed (the Windows session stays, disconnected). A connection already kept for `target` is closed.
    /// `owner` is the wizard's probe, which [`RdpLinks::close_kept`] closes when the wizard ends.
    pub(crate) fn keep(self: &Arc<Self>, owner: &str, target: &RdpTarget, ws: WorkerSession, limit: Duration) {
        let id = self.next_kept.fetch_add(1, Ordering::Relaxed);
        let key = kept_key(target);
        let replaced: Vec<Kept> = {
            let mut kept = lock(&self.kept);
            let (old, rest): (Vec<Kept>, Vec<Kept>) = std::mem::take(&mut *kept).into_iter().partition(|k| k.key == key);
            *kept = rest;
            kept.push(Kept { id, owner: owner.to_string(), key, ws });
            old
        };
        let links = Arc::downgrade(self);
        tokio::spawn(async move {
            for k in replaced {
                k.ws.close().await;
            }
            tokio::time::sleep(limit).await;
            let Some(links) = links.upgrade() else { return };
            let expired = {
                let mut kept = lock(&links.kept);
                kept.iter().position(|k| k.id == id).map(|i| kept.remove(i))
            };
            if let Some(k) = expired {
                k.ws.close().await;
            }
        });
    }

    /// Takes the connection kept for `target`, when there is one and it is still up.
    fn take_kept(&self, target: &RdpTarget) -> Option<WorkerSession> {
        let key = kept_key(target);
        let k = {
            let mut kept = lock(&self.kept);
            let i = kept.iter().position(|k| k.key == key)?;
            kept.remove(i)
        };
        if k.ws.ended() {
            tokio::spawn(k.ws.close());
            return None;
        }
        Some(k.ws)
    }

    /// Closes the connections `owner` kept (the wizard was closed or cancelled). Returns how many.
    pub(crate) async fn close_kept(&self, owner: &str) -> usize {
        let closed: Vec<Kept> = {
            let mut kept = lock(&self.kept);
            let (mine, rest): (Vec<Kept>, Vec<Kept>) = std::mem::take(&mut *kept).into_iter().partition(|k| k.owner == owner);
            *kept = rest;
            mine
        };
        let n = closed.len();
        for k in closed {
            k.ws.close().await;
        }
        n
    }

    /// Closes the connection kept for `target`, unless it is the one that serves `next` (the same account).
    pub(crate) async fn close_kept_to_other(&self, target: &RdpTarget, next: &RdpTarget) {
        if kept_key(target) == kept_key(next) {
            return;
        }
        if let Some(ws) = self.take_kept(target) {
            ws.close().await;
        }
    }

    /// Whether a connection is kept for `target` now.
    #[cfg(test)]
    pub(crate) fn has_kept(&self, target: &RdpTarget) -> bool {
        let key = kept_key(target);
        lock(&self.kept).iter().any(|k| k.key == key)
    }

    /// The link to the core `core` (its id on the list of cores) in the Windows session of `target`: one RDP connection
    /// for the life of the link, disconnected when the link ends. `how`: how far it may go to reach the core.
    ///
    /// A connection kept for `target` ([`RdpLinks::keep`]: the core wizard's, which installed the core in this session
    /// moments ago) serves the link instead of a new logon, so the person is not asked for the password again. Its
    /// security is the link's own: the same account on the same host and port, logged on with NLA by the person's
    /// password, the server's certificate checked against the same known-certificates file, and the same options (the
    /// window's private drive, the link channel). Its worker, still running, does the link's job.
    pub async fn link(&self, core: &str, target: &RdpTarget, hello: &WindowHello<'_>, opts: Options, how: LinkAs) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
        let connection = match self.take_kept(target) {
            Some(ws) => ws.connection,
            None => Connection::open(self, core, target).await?,
        };
        #[cfg(test)]
        {
            *lock(&self.last_session) = Some(Arc::downgrade(&connection.session));
        }
        match connection.link(hello, opts, how).await {
            Ok((welcomed, end, questions)) => {
                // A link nobody works over (`AttachOnly`) shows nothing.
                if how != LinkAs::AttachOnly {
                    let session = Arc::downgrade(&connection.session);
                    tokio::spawn(picture_while_displayed(end.clone(), move |on| {
                        let session = session.upgrade();
                        async move {
                            if let Some(s) = session {
                                // It fails only when the connection has ended.
                                let _ = s.suppress(!on).await;
                            }
                        }
                    }));
                }
                let watched = end.clone();
                tokio::spawn(async move {
                    watched.closed().await;
                    // The link ended: the RDP connection ends too, and the Windows session stays with the core.
                    connection.close().await;
                });
                Ok((welcomed, end, questions))
            }
            Err(e) => {
                connection.close().await;
                Err(e)
            }
        }
    }
}

/// The window's answer to a page's `rdp_prompt_answer` that concerns one of its own RDP questions (`forward.rs`):
/// `None` when the command is a core's. `core`: the core the page names (or the active one), whose question it must be.
/// An answer to one of the window's numbers never goes to a core, also when its question is gone: it may hold a password.
/// (`rdp_prompts_pending` goes to the core, and [`RdpPrompts::pending`] adds the window's questions to its answer.)
pub fn window_command(prompts: &RdpPrompts, core: Option<&str>, command: &str, args: &mut Value) -> Option<Result<Value, PageError>> {
    match command {
        "rdp_prompt_answer" => {
            let id = args.get("id").and_then(Value::as_u64).filter(|id| *id >= FIRST_PROMPT_ID)?;
            let choice = args.get("choice").and_then(Value::as_str).unwrap_or_default().to_string();
            // The typed value leaves the page's arguments before anything else sees them.
            let value = args.as_object_mut().and_then(|a| a.remove("value")).and_then(|v| match v {
                Value::String(s) => Some(Secret::new(s)),
                _ => None,
            });
            Some(prompts.answer(core.unwrap_or_default(), id, &choice, value).map(|_| Value::Null))
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The core answers `rdp_prompts_pending`, then asks a question whose event comes first (job-isuz).
    #[test]
    fn an_answer_that_an_event_overtook_does_not_take_the_new_question_away() {
        let prompts = RdpPrompts::new(Arc::new(|_: &str, _: Value| {}));
        let list = |ids: &[u64]| json!({ "questions": ids.iter().map(|id| json!({ "id": id, "kind": "password" })).collect::<Vec<_>>() });
        let shown = |v: Value| v["questions"].as_array().unwrap().iter().map(|q| q["id"].as_u64().unwrap()).collect::<Vec<_>>();
        let mark = prompts.asking("a");
        prompts.core_event("a", &list(&[1]));
        assert_eq!(shown(prompts.pending("a", mark, Ok(list(&[]))).unwrap()), [1], "the page gets the later list too");
        assert!(prompts.core_question("a", 1).is_some());
        // The next answer counts, and another core's event does not matter to it.
        let mark = prompts.asking("a");
        prompts.core_event("b", &list(&[7]));
        assert_eq!(shown(prompts.pending("a", mark, Ok(list(&[2]))).unwrap()), [2]);
        // An answer of a link that ended meanwhile.
        let mark = prompts.asking("a");
        prompts.forget_core("a");
        assert!(shown(prompts.pending("a", mark, Ok(list(&[2]))).unwrap()).is_empty());
    }

    #[test]
    fn user_logoff_during_logon_is_rdp_logon_ended() {
        let e = ended_during_logon(&EndReason::UserLogoff);
        assert_eq!(e.code(), "rdp_logon_ended");
        assert!(e.to_string().contains("sign out the other account first"));
        assert_eq!(connect_error(&ConnectError::ServerEnded(EndReason::UserLogoff)).code(), "rdp_logon_ended");
        // Everything else stays `rdp_failed`, an administrator's logoff included.
        for r in [EndReason::AdminLogoff, EndReason::ServerDisconnect, EndReason::ConnectionLost("x".into())] {
            assert_eq!(ended_during_logon(&r).code(), "rdp_failed");
            assert_eq!(connect_error(&ConnectError::ServerEnded(r)).code(), "rdp_failed");
        }
    }

    type Sink = Arc<Mutex<Vec<(String, Value)>>>;

    fn prompts() -> (Arc<RdpPrompts>, Sink) {
        let sink: Sink = Arc::default();
        let s = sink.clone();
        (RdpPrompts::new(Arc::new(move |e, p| lock(&s).push((e.to_string(), p)))), sink)
    }

    fn target() -> RdpTarget {
        RdpTarget { host: "192.0.2.10".into(), port: 3389, account: "LAB\\tester".into() }
    }

    fn request() -> CredentialRequest {
        CredentialRequest { target: Target::new("192.0.2.10", 3389).unwrap(), fingerprint: partnerit_rdp::Fingerprint::of_der(b"fake certificate"), server_name: Some("WIN11".into()) }
    }

    /// The password question of a link's logon to the core `core`, as the window asks it (for the tests of other modules).
    pub(crate) fn ask_password(prompts: &Arc<RdpPrompts>, core: &str) -> CredentialFuture {
        AskPassword { prompts: prompts.clone(), core: core.into(), target: target(), purpose: target().purpose() }.credentials(request())
    }

    /// The core's list and the window's list of one core reach the page together, and neither replaces the other.
    #[tokio::test]
    async fn the_core_s_questions_and_the_window_s_of_one_core_are_one_list() {
        let (prompts, sink) = prompts();
        let last = || lock(&sink).iter().rev().find(|(_, p)| p["core"] == "rdp:c").map(|(_, p)| p["payload"]["questions"].clone()).unwrap();
        let ids = |v: Value| v.as_array().unwrap().iter().map(|q| q["id"].as_u64().unwrap()).collect::<Vec<_>>();
        prompts.core_event("rdp:c", &json!({ "questions": [{ "id": 1, "kind": "certificate_unknown" }] }));
        let window = ask_password(&prompts, "rdp:c");
        let w = prompts.view("rdp:c")["questions"][1]["id"].as_u64().unwrap();
        assert_eq!(ids(last()), vec![1, w], "the window's question did not replace the core's");
        prompts.core_event("rdp:c", &json!({ "questions": [{ "id": 1, "kind": "certificate_unknown" }, { "id": 2, "kind": "password" }] }));
        assert_eq!(ids(last()), vec![1, 2, w], "the core's new list did not replace the window's");
        prompts.core_event("rdp:other", &json!({ "questions": [{ "id": 9, "kind": "password" }] }));
        assert_eq!(ids(prompts.view("rdp:c")["questions"].clone()), vec![1, 2, w], "another core's list is its own");
        assert_eq!(ids(prompts.pending("rdp:c", prompts.asking("rdp:c"), Ok(json!({ "questions": [{ "id": 2, "kind": "password" }] }))).unwrap()["questions"].clone()), vec![2, w]);
        prompts.forget_core("rdp:c");
        assert_eq!(ids(last()), vec![w], "a link that ended takes the core's questions away, not the window's");
        drop(window);
        assert_eq!(last(), json!([]));
    }

    /// The window's own question has the time left of its limit, and the core's list is told what is left of it when the
    /// list is sent again, not its whole time again.
    #[tokio::test]
    async fn the_questions_carry_the_time_left_to_answer() {
        let (prompts, _sink) = prompts();
        let _window = ask_password(&prompts, "rdp:c");
        let left = |q: &Value| q["answerWithinMs"].as_u64().unwrap();
        let w = prompts.view("rdp:c")["questions"][0].clone();
        assert!((110_000..=120_000).contains(&left(&w)), "{w}");
        prompts.core_event("rdp:other", &json!({ "questions": [{ "id": 9, "kind": "password", "answerWithinMs": 100_000 }] }));
        lock(&prompts.from_cores).get_mut("rdp:other").unwrap().0 = Instant::now() - Duration::from_secs(40);
        let core = prompts.view("rdp:other")["questions"][0].clone();
        assert!((59_000..=60_000).contains(&left(&core)), "{core}");
    }

    #[tokio::test]
    async fn the_password_is_asked_under_the_core_and_goes_only_into_the_credentials() {
        let (prompts, sink) = prompts();
        let ask = AskPassword { prompts: prompts.clone(), core: "rdp:LAB\\tester@192.0.2.10:3389".into(), target: target(), purpose: target().purpose() };
        let answer = ask.credentials(request());
        let shown = lock(&sink).last().cloned().expect("an event");
        assert_eq!(shown.0, "rdp-prompts");
        assert_eq!(shown.1["core"], "rdp:LAB\\tester@192.0.2.10:3389");
        let q = &shown.1["payload"]["questions"][0];
        assert_eq!((q["kind"].as_str(), q["account"].as_str(), q["domain"].as_str(), q["target"].as_str()), (Some("password"), Some("tester"), Some("LAB"), Some("192.0.2.10:3389")));
        let id = q["id"].as_u64().unwrap();
        assert!(id >= FIRST_PROMPT_ID);
        assert_eq!(prompts.answer("rdp:LAB\\tester@192.0.2.10:3389", id, "accept", None).unwrap_err().code, "prompt_answer_kind");
        prompts.answer("rdp:LAB\\tester@192.0.2.10:3389", id, "text", Some(Secret::new("fake-rdp-password-0001"))).unwrap();
        match answer.await {
            CredentialAnswer::Provided(c) => assert_eq!((c.username.as_str(), c.domain.as_deref(), c.password.expose()), ("tester", Some("LAB"), "fake-rdp-password-0001")),
            CredentialAnswer::Cancel => panic!("provided"),
        }
        let events = lock(&sink).clone();
        assert!(events.iter().all(|(_, p)| !p.to_string().contains("fake-rdp-password")), "the password is in no event");
        assert_eq!(events.last().unwrap().1["payload"]["questions"], json!([]), "the answered question leaves the page");
        assert_eq!(prompts.answer("rdp:LAB\\tester@192.0.2.10:3389", id, "cancel", None).unwrap_err().code, "prompt_not_found");
    }

    #[tokio::test]
    async fn a_question_whose_attempt_ended_is_taken_away() {
        let (prompts, sink) = prompts();
        let ask = AskPassword { prompts: prompts.clone(), core: "rdp:c".into(), target: target(), purpose: target().purpose() };
        let answer = ask.credentials(request());
        assert!(prompts.has("rdp:c"));
        drop(answer);
        assert!(!prompts.has("rdp:c"));
        assert_eq!(lock(&sink).last().unwrap().1["payload"]["questions"], json!([]));
    }

    #[tokio::test]
    async fn certificate_questions_take_accept_or_reject() {
        let (prompts, sink) = prompts();
        let q = TrustQuestion {
            target: Target::new("192.0.2.10", 3389).unwrap(),
            presented: partnerit_rdp::Fingerprint::of_der(b"new"),
            known: Some(partnerit_rdp::Fingerprint::of_der(b"old")),
            known_device: false,
            subject: Some("WIN11".into()),
            chain_valid: false,
            device: None,
        };
        let answer = prompts.certificate("rdp:c", "PartnerIT link u@h:3389", &q);
        let shown = lock(&sink).last().unwrap().1["payload"]["questions"][0].clone();
        assert_eq!(shown["kind"], "certificate_changed");
        assert!(shown["known_fingerprint"].as_str().unwrap().starts_with("SHA256:"));
        let id = shown["id"].as_u64().unwrap();
        assert_eq!(prompts.answer("rdp:c", id, "text", Some(Secret::new("x"))).unwrap_err().code, "prompt_answer_kind");
        prompts.answer("rdp:c", id, "reject", None).unwrap();
        assert_eq!(answer.await, TrustAnswer::Reject);
    }

    #[test]
    fn the_question_of_a_windows_session_names_the_session_not_a_link() {
        let (link, session) = (target().purpose(), target().session_purpose());
        assert!(link.starts_with("PartnerIT link "), "{link}");
        assert!(session.starts_with("PartnerIT Windows session ") && !session.contains("link"), "{session}");
        assert!(session.ends_with(link.trim_start_matches("PartnerIT link ")), "the same account and address: {session}");
    }

    #[test]
    fn the_page_s_answer_to_a_window_question_stays_in_the_window() {
        let (prompts, _sink) = prompts();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let ask = AskPassword { prompts: prompts.clone(), core: "rdp:c".into(), target: target(), purpose: target().purpose() };
            let answer = ask.credentials(request());
            let id = prompts.view("rdp:c")["questions"][0]["id"].as_u64().unwrap();
            assert!(window_command(&prompts, Some("rdp:c"), "rdp_prompt_answer", &mut json!({ "id": 7, "choice": "cancel" })).is_none(), "a core's question id goes to the core");
            assert!(window_command(&prompts, Some("rdp:c"), "rdp_prompts_pending", &mut json!({})).is_none(), "the pending list goes to the core");
            assert_eq!(prompts.pending("rdp:c", prompts.asking("rdp:c"), Err(PageError::new("core_not_linked"))).unwrap()["questions"][0]["id"], id, "a core not linked yet: the window's alone");
            assert_eq!(prompts.pending("ssh:x", prompts.asking("ssh:x"), Err(PageError::new("core_not_linked"))).unwrap_err().code, "core_not_linked");
            let mut args = json!({ "id": id, "choice": "text", "value": "fake-rdp-password-0002" });
            window_command(&prompts, Some("rdp:c"), "rdp_prompt_answer", &mut args).unwrap().unwrap();
            assert!(args.get("value").is_none(), "the value left the arguments");
            assert!(matches!(answer.await, CredentialAnswer::Provided(_)));
            let mut args = json!({ "id": id, "choice": "text", "value": "fake-rdp-password-0003" });
            let late = window_command(&prompts, Some("rdp:c"), "rdp_prompt_answer", &mut args).expect("a late answer stays in the window too");
            assert_eq!(late.unwrap_err().code, "prompt_not_found");
            assert!(args.get("value").is_none());
        });
    }

    /// An answer counts for a question of the core it was given for, and a core cannot list a question under one of the
    /// window's numbers.
    #[tokio::test]
    async fn a_core_s_question_cannot_take_the_number_of_a_window_s() {
        let (prompts, _sink) = prompts();
        let answer = ask_password(&prompts, "rdp:c");
        let id = prompts.view("rdp:c")["questions"][0]["id"].as_u64().unwrap();
        let list = json!({ "questions": [{ "id": id, "kind": "certificate_unknown" }, { "id": 3, "kind": "password" }, { "kind": "password" }] });
        prompts.core_event("rdp:other", &list);
        let shown: Vec<_> = prompts.view("rdp:other")["questions"].as_array().unwrap().iter().map(|q| q["id"].clone()).collect();
        assert_eq!(shown, [json!(3)], "the event's list");
        let shown: Vec<_> = prompts.pending("rdp:other", prompts.asking("rdp:other"), Ok(list)).unwrap()["questions"].as_array().unwrap().iter().map(|q| q["id"].clone()).collect();
        assert_eq!(shown, [json!(3)], "the answer's list");
        for other in [Some("rdp:other"), None] {
            let mut args = json!({ "id": id, "choice": "text", "value": "fake-rdp-password-0004" });
            assert_eq!(window_command(&prompts, other, "rdp_prompt_answer", &mut args).unwrap().unwrap_err().code, "prompt_not_found");
        }
        assert!(prompts.has("rdp:c"), "the question still waits for its own core's answer");
        drop(answer);
    }

    /// The picture follows the core's display sessions: read at the start, then with every `display_sessions` event.
    #[test]
    fn the_picture_is_on_while_the_core_has_a_display_session() {
        use partnerit_services::{rt, ui};
        let core = crate::cores::tests::with_a_core::TestCore::start_with(None, None);
        let shared = crate::core_link::Shared::for_test(Arc::new(|_, _| {}), partnerit_link::WindowKeyPair::generate().unwrap(), core.dialer());
        let target = partnerit_link::wss::Target::new("a.test", "operator");
        let set: Arc<Mutex<Vec<bool>>> = Arc::default();
        let seen = set.clone();
        let ui = core.services().ui().clone();
        rt::block_on(async {
            let paired = crate::cores::pair_wss(shared.dialer(), &target, &core.code(), &shared.remote_hello()).await.expect("paired");
            let (_, end, _questions) = crate::cores::link_wss(shared.dialer(), &target, &paired.authority, &shared.remote_hello()).await.expect("linked");
            let follows = rt::spawn(picture_while_displayed(end.clone(), move |on| {
                lock(&seen).push(on);
                async {}
            }));
            let until = |want: &'static [bool]| {
                let set = set.clone();
                async move { crate::links::tests::until("the picture", || *lock(&set) == want).await }
            };
            until(&[false]).await;
            ui::emit(&*ui, "display_sessions", json!([{ "name": "display-1" }]));
            ui::emit(&*ui, "display_sessions", json!([{ "name": "display-1" }, { "name": "display-2" }]));
            ui::emit(&*ui, "agent_ended", json!({}));
            until(&[false, true]).await;
            ui::emit(&*ui, "display_sessions", json!([]));
            until(&[false, true, false]).await;
            end.close();
            tokio::time::timeout(Duration::from_secs(10), follows).await.expect("it ends with the link").unwrap();
        });
    }

    #[test]
    fn the_job_finds_the_core_and_marks_its_lines() {
        let key = "AbC-d_0123456789";
        let pair = job_command(Job::PairFor, key).unwrap();
        assert!(pair.contains("Programs\\PartnerIT") && pair.contains("$env:ProgramFiles 'PartnerIT'") && pair.contains("'partnerit-core.exe'") && pair.contains("Get-Command partnerit-core.exe"));
        assert!(pair.contains(&format!("pair --for '{key}'")));
        assert!(!pair.contains("exit"), "a job is dot-sourced in the worker: exit would end the worker");
        assert!(job_command(Job::Start, "").unwrap().contains("& $__pitCore start"), "the start uses no key");
        assert!(job_command(Job::PairFor, "").is_none());
        assert!(job_command(Job::PairFor, "a'b").is_none(), "only a key's characters reach the script");
        let script = share::Share::job_script(&pair);
        assert!(script.starts_with('\u{feff}') && script.contains("\r\n$global:__airc"));
    }

    #[test]
    fn the_job_s_output_gives_the_code_and_hides_it_from_errors() {
        let out = |s: &str| Secret::new(s.to_string());
        assert!(matches!(job_outcome(Job::PairFor, 0, &out("noise\npartnerit-link: accepted\n")), Outcome::Ready));
        match job_outcome(Job::PairFor, 0, &out("partnerit-link: code ABCD-EFGH-JKMN-PQRS\n")) {
            Outcome::Code(c) => assert_eq!(c.as_str(), "ABCDEFGHJKMNPQRS"),
            o => panic!("{o:?}"),
        }
        assert!(matches!(job_outcome(Job::PairFor, 0, &out("partnerit-link: unavailable")), Outcome::Failed { code: "pairing_unavailable", .. }));
        assert!(matches!(job_outcome(Job::PairFor, 0, &out("partnerit-link: core_missing")), Outcome::Failed { code: "remote_core_missing", .. }));
        match job_outcome(Job::PairFor, 2, &out("partnerit-link: the core could not be started: x\npartnerit-link: code ZZZZ\n")) {
            Outcome::Failed { code, detail } => assert!(code == "core_not_started" && detail.contains("could not be started") && !detail.contains("ZZZZ")),
            o => panic!("{o:?}"),
        }
        assert!(matches!(job_outcome(Job::Start, 0, &out("partnerit-link: pid 7\npartnerit-link: socket \\\\.\\pipe\\x\npartnerit-link: running\n")), Outcome::Ready));
        assert!(matches!(job_outcome(Job::Start, 1, &out("partnerit-link: error")), Outcome::Failed { code: "core_not_started", .. }));
    }

    #[test]
    fn the_worker_files_are_written_read_once_and_removed() {
        let dir = PrivateDir::new().unwrap();
        let share = share::Share::new(&dir);
        share.prepare_start().unwrap();
        assert!(dir.join("agent.ps1").exists() && !share.alive());
        let id = share.submit("'hello'").unwrap();
        let gen = std::fs::read_to_string(dir.join("agent.gen")).unwrap().trim().to_string();
        assert!(dir.join("queue").join(format!("{id}.{gen}.job")).exists());
        assert_eq!(std::fs::read_to_string(dir.join("queue.txt")).unwrap(), format!("{id} {gen}\n"));
        // The other side of the two lines above: the worker is shared with rdp-tools, and this copy has to follow it.
        for reads in [r#""$__aiId.$__aiGen.job""#, "$__aiL.Length -eq 2 -and $__aiL[1] -eq $__aiGen"] {
            assert!(share::AGENT_PS1.contains(reads), "the worker reads its jobs in another way now: {reads}");
        }
        std::fs::write(dir.join(format!("{id}.out")), "\u{feff}partnerit-link: accepted\r\n").unwrap();
        std::fs::write(dir.join(format!("{id}.done")), "\u{feff}").unwrap();
        assert!(share.take_result(&id).unwrap().is_none(), "a .done without its code is not finished");
        std::fs::write(dir.join(format!("{id}.done")), "\u{feff}0\r\n").unwrap();
        assert_eq!(share.take_result(&id).unwrap(), Some((0, "partnerit-link: accepted\n".to_string())));
        assert!(!dir.join(format!("{id}.out")).exists(), "the output is removed once read");
        share.stop().unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("agent.gen")).unwrap(), "stop\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The session writes the worker's files: one that is larger than the worker's is refused, not read whole.
    #[test]
    fn a_worker_file_that_is_too_large_ends_the_job() {
        let dir = PrivateDir::new().unwrap();
        let share = share::Share::new(&dir);
        share.prepare_start().unwrap();
        let gen = std::fs::read_to_string(dir.join("agent.gen")).unwrap();
        let beat = format!("1 {} 7 idle\n", gen.trim());
        std::fs::write(dir.join("agent.alive"), &beat).unwrap();
        assert!(share.alive(), "a heartbeat of the worker");
        std::fs::write(dir.join("agent.alive"), format!("{beat}{}", " ".repeat(5000))).unwrap();
        assert!(!share.alive(), "not a heartbeat of the worker");
        let id = share.submit("'x'").unwrap();
        // Sparse files: their size is what counts.
        let sized = |name: String, size: u64| std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(name)).unwrap().set_len(size).unwrap();
        std::fs::write(dir.join(format!("{id}.done")), "0\r\n").unwrap();
        sized(format!("{id}.out"), share::OUTPUT_MAX + 1);
        assert_eq!(share.take_result(&id).unwrap_err().kind(), std::io::ErrorKind::FileTooLarge);
        assert!(!dir.join(format!("{id}.out")).exists(), "the file is removed");
        let id = share.submit("'y'").unwrap();
        std::fs::write(dir.join(format!("{id}.done")), "0").unwrap();
        sized(format!("{id}.done"), if cfg!(windows) { 1 << 28 } else { 1 << 33 }); // Windows takes the whole size from the disk
        assert_eq!(share.take_result(&id).unwrap_err().kind(), std::io::ErrorKind::FileTooLarge);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn connection_failures_name_what_the_person_can_do() {
        assert_eq!(connect_error(&ConnectError::Refused).code(), "rdp_unreachable");
        assert_eq!(connect_error(&ConnectError::Cancelled).code(), "rdp_cancelled");
        assert!(crate::core_link::retryable("rdp_unreachable") && !crate::core_link::retryable("rdp_cancelled") && !crate::core_link::retryable("rdp_auth_failed"));
        // A logon held by another account at the computer is named, and not retried without the person: a new logon
        // would ask that account again (job-4lj.129).
        let held = ConnectError::LogonHeld { notice: LogonNotice::SessionContention, after: Duration::from_secs(60) };
        assert_eq!(connect_error(&held).code(), "rdp_logon_held");
        let e = logon_held(LogonNotice::SessionBusy);
        assert_eq!(e.code(), "rdp_logon_held");
        assert!(e.to_string().contains("another account is signed in"), "{e}");
        assert!(!crate::core_link::retryable("rdp_logon_held"));
    }

    #[test]
    fn a_kept_connection_is_found_by_the_target_as_the_list_of_cores_writes_it() {
        let t = |host: &str, port: u16, account: &str| kept_key(&RdpTarget { host: host.into(), port, account: account.into() });
        assert_eq!(t(" Win11.Example. ", 3389, "User"), t("win11.example", 3389, "user"));
        assert_eq!(t("h", 3389, "LAB\\Tester"), t("h", 3389, "lab\\tester"));
        assert_ne!(t("h", 3389, "User"), t("h", 3390, "User"), "another port is another connection");
        assert_ne!(t("h", 3389, "User"), t("h", 3389, "pitstd"), "another account is another sign-in");
    }

    #[tokio::test]
    async fn nothing_kept_means_a_new_logon_and_nothing_to_close() {
        let (links, dir) = win11_links();
        let target = RdpTarget { host: "h".into(), port: 3389, account: "User".into() };
        assert!(!links.has_kept(&target));
        assert!(links.take_kept(&target).is_none());
        assert_eq!(links.close_kept("p1").await, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The core side of the channel (`partnerit-core/src/rdp.rs`) takes what the window signs for an RDP link,
    /// and what a window up to v0.3.1 signed; a link of another kind does not take it. (An earlier core, which
    /// asks for no statement: `partnerit-link`, `a_window_signs_the_earlier_message_for_an_earlier_core`.)
    #[tokio::test]
    async fn the_link_says_that_it_is_over_rdp() {
        use partnerit_link::{Acceptor, Attempts, CoreConfig, Incoming, Stated};
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let link = async |stated: Transport, meant: Meant<'static>| {
            let accepted = key.public();
            let acceptor = Acceptor::new(CoreConfig::new("core-test", "lab.test", "tester"), Arc::new(move |k: &partnerit_link::WindowKey| *k == accepted), Attempts::default());
            let (core, window) = tokio::io::duplex(64 * 1024);
            let incoming = Incoming { stated: Stated::ByCore(stated), binding: Vec::new(), source: "rdp".into(), authority: None };
            let hello = WindowHello { id: "window-test", key: &key, resume: None, desktop: None };
            let window = partnerit_link::connect_stream(window, &hello, meant, &[], Duration::from_secs(10), Options::default());
            let core = async {
                match acceptor.accept_stream(core, incoming).await {
                    Ok(verified) => {
                        let welcome = partnerit_link::Welcome { window_session: "ws-1".into(), resume_token: Secret::new("visibly-fake-token"), generation: 1, key_changes: Vec::new(), events: Default::default() };
                        Some(verified.welcome(welcome, Options::default()).await.unwrap())
                    }
                    Err(_) => None,
                }
            };
            let (window, _core) = tokio::join!(window, core);
            window.map(|(w, ..)| w.transport).map_err(|e| e.code().to_string())
        };
        assert_eq!(MEANT, Meant::Over(Transport::Rdp));
        assert_eq!(link(Transport::Rdp, MEANT).await, Ok(Transport::Rdp));
        assert_eq!(link(Transport::Rdp, Meant::Unstated).await, Ok(Transport::Rdp), "a window up to v0.3.1");
        for other in [Transport::Ssh, Transport::Local, Transport::Wss] {
            assert_eq!(link(other, MEANT).await, Err("bad_signature".into()), "{other:?}");
        }
    }

    /// A cancelled check drops the future of its logon or of the worker's start.
    #[tokio::test]
    async fn the_drives_directory_goes_when_its_owner_is_dropped() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let logon = tokio::spawn(async move {
            let dir = PrivateDir::new().unwrap();
            std::fs::create_dir(dir.join("queue")).unwrap();
            std::fs::write(dir.join("queue/job.ps1"), "a job").unwrap();
            tx.send(dir.to_path_buf()).unwrap();
            std::future::pending::<()>().await;
        });
        let dir = rx.await.unwrap();
        assert!(dir.join("queue/job.ps1").exists());
        logon.abort();
        assert!(logon.await.unwrap_err().is_cancelled());
        assert!(!dir.exists());
    }

    #[test]
    fn a_link_that_only_attaches_has_no_job_for_the_worker() {
        assert_eq!((LinkAs::First.job(), LinkAs::Again.job(), LinkAs::AttachOnly.job()), (Some(Job::PairFor), Some(Job::Start), None));
        assert_eq!(core_not_running().code(), "core_not_running");
    }

    #[test]
    fn a_start_that_stopped_before_enter_says_what_was_missing() {
        for (e, code) in [
            (RunBoxError::NoPicture("x".into()), "rdp_no_picture"),
            (RunBoxError::ShellNotAnswering, "rdp_shell_not_answering"),
            (RunBoxError::RunBoxMissing("nothing"), "rdp_run_box_missing"),
            (RunBoxError::TextNotSeen, "rdp_input_not_seen"),
            (RunBoxError::Session(SessionError::Ended(EndReason::UserLogoff)), "rdp_logon_ended"),
            (RunBoxError::Session(SessionError::InputPaused), "rdp_failed"),
        ] {
            assert_eq!(run_box_error(e).code(), code);
        }
    }

    // ---- the check on the win11 VM

    /// The win11 VM, job-28ir: sign-ins to the same account, each into the session the one before left disconnected.
    /// Every one must start the worker. Before the fix one in about ten failed after 91 s.
    /// `PIT_ROUNDS` (12), `PIT_PAUSE` seconds between them (3), `PIT_ACCOUNT` (`User`),
    /// `PIT_COMMAND`: what the worker runs at each (`whoami`).
    ///
    /// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app rdp_link::tests::win11_every -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the win11 VM"]
    async fn win11_every_sign_in_to_the_same_account_starts_the_worker() {
        let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
        let target = RdpTarget { host: std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST"), port: 3389, account: var("PIT_ACCOUNT", "User") };
        let (rounds, pause): (usize, u64) = (var("PIT_ROUNDS", "12").parse().unwrap(), var("PIT_PAUSE", "3").parse().unwrap());
        let (links, dir) = win11_links();
        let mut failed = Vec::new();
        for n in 1..=rounds {
            let t = Instant::now();
            match links.worker_session("win11", &target).await {
                Ok(ws) => {
                    let took = t.elapsed().as_millis();
                    let r = ws.run(&var("PIT_COMMAND", "whoami"), Duration::from_secs(60)).await;
                    println!("PIT-28IR sign-in {n}: worker in {took} ms, {:?}", r.as_ref().map(|r| r.1.expose().trim().to_string()).map_err(|e| e.to_string()));
                    assert!(r.is_ok());
                    ws.close().await;
                }
                Err(e) => {
                    println!("PIT-28IR sign-in {n} FAILED after {} ms: {} {e}", t.elapsed().as_millis(), e.code());
                    failed.push((n, e.code().to_string()));
                }
            }
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
        let _ = std::fs::remove_dir_all(dir);
        println!("PIT-28IR {} of {rounds} sign-ins started the worker", rounds - failed.len());
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// job-8k2v: with Polish as the display language of the account the window takes the Polish texts. What is Windows' own in this is
    /// `partnerit_i18n::detect`; the texts and the page are those of Linux, where the self-test's case `login` runs in Polish. The
    /// test sets the language of the test account alone, signs the account out so that it holds, runs the example `detect` in the
    /// new session and puts the language back. `PIT_DETECT` is the path of that program on the VM (build it there or for it with
    /// `cargo build -p partnerit-i18n --example detect`). Windows may ignore a language whose pack is not installed; the
    /// test then fails and prints what Windows says.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<address> PIT_DETECT='C:\...\detect.exe' cargo test -p partnerit-app win11_a_polish -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the win11 VM"]
    async fn win11_a_polish_account_gets_the_polish_texts() {
        let target = RdpTarget { host: std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST"), port: 3389, account: "User".into() };
        let detect = std::env::var("PIT_DETECT").expect("PIT_DETECT");
        const KEY: &str = "$k = 'HKCU:\\Control Panel\\Desktop'; $n = 'PreferredUILanguages'; ";
        let (links, dir) = win11_links();
        /// One command in a session of its own; with `sign_out` the account is signed out after it.
        async fn run(links: &Arc<RdpLinks>, target: &RdpTarget, command: &str, sign_out: bool) -> Result<String, String> {
            let ws = links.worker_session("win11", target).await.map_err(|e| format!("{} {e}", e.code()))?;
            let out = ws.run(command, Duration::from_secs(60)).await.map(|r| r.1.expose().trim().to_string()).map_err(|e| e.to_string());
            if sign_out {
                // The session ends under the worker, so no answer comes.
                let _ = ws.run("logoff", Duration::from_secs(10)).await;
            }
            ws.close().await;
            tokio::time::sleep(Duration::from_secs(if sign_out { 15 } else { 3 })).await;
            out
        }
        let ask = format!("& '{detect}'; (Get-UICulture).Name");
        let before = run(&links, &target, &format!("{KEY}((Get-ItemProperty $k -Name $n -ErrorAction SilentlyContinue).$n) -join ','"), false).await.unwrap();
        let first = run(&links, &target, &ask, false).await.unwrap();
        let set = run(&links, &target, &format!("{KEY}Set-ItemProperty $k -Name $n -Type MultiString -Value 'pl-PL'"), true).await;
        let polish = run(&links, &target, &ask, false).await;
        let back = if before.is_empty() {
            format!("{KEY}Remove-ItemProperty $k -Name $n")
        } else {
            format!("{KEY}Set-ItemProperty $k -Name $n -Type MultiString -Value @({})", before.split(',').map(|l| format!("'{l}'")).collect::<Vec<_>>().join(","))
        };
        // The language goes back whatever came of the check.
        let restored = run(&links, &target, &back, true).await;
        let _ = std::fs::remove_dir_all(dir);
        println!("[win11] the languages were {before:?}; detect and Windows said {first:?} before, {polish:?} with Polish; set {set:?}, put back {restored:?}");
        restored.unwrap();
        assert_eq!(polish.unwrap().lines().next().map(str::trim), Some("pl"));
    }

    /// A maximised text window for the win11 VM that keeps what it received in `%TEMP%\pit-window.txt`: `keys` with every
    /// key, `<code>` for every character. Two minutes after explorer ended (ten minutes at most) it closes and starts explorer
    /// again. Not on the drive: a program that uses `\\tsclient` across a reconnect hangs.
    const WIN11_TEXT_WINDOW: &str = r#"Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.Form; $f.Text = 'PartnerIT text window'; $f.WindowState = 'Maximized'
$b = New-Object System.Windows.Forms.TextBox; $b.Multiline = $true; $b.Dock = 'Fill'; $f.Controls.Add($b)
$script:keys = ''; $script:n = 0; $script:gone = 0
$b.Add_KeyDown({ $script:keys += "$($_.KeyCode) " }); $b.Add_KeyPress({ $script:keys += "<$([int]$_.KeyChar)> " })
$t = New-Object System.Windows.Forms.Timer; $t.Interval = 500
$t.Add_Tick({ $script:n++; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { $script:gone++ }
  [IO.File]::WriteAllText("$env:TEMP\pit-window.txt", "text=[$($b.Text)] focused=$($b.Focused) without_explorer=$($script:gone -gt 0) keys=[$script:keys]")
  if ($script:gone -gt 240 -or $script:n -gt 1200) { $f.Close() } })
$t.Start(); $f.Add_Shown({ $f.Activate(); $b.Focus() }); [void]$f.ShowDialog()
if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }"#;

    /// The win11 VM, job-28ir: the owner's case. A program with a text field is in front and explorer does not run, so
    /// Win+R opens nothing. The sign-in must end with its own code and the program must get not one character. A link
    /// that only attaches (the removal of a core) prepares and sends nothing, with explorer and without.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app rdp_link::tests::win11_without -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the win11 VM"]
    async fn win11_without_a_shell_the_program_in_front_gets_no_character() {
        let target = RdpTarget { host: std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST"), port: 3389, account: "User".into() };
        let (links, dir) = win11_links();
        const READ: &str = "[IO.File]::ReadAllText(\"$env:TEMP\\pit-window.txt\")";

        async fn attach_only(links: &Arc<RdpLinks>, target: &RdpTarget) -> Connection {
            let key = partnerit_link::WindowKeyPair::generate().unwrap();
            let hello = WindowHello { id: "w-win11-attach", key: &key, resume: None, desktop: None };
            let c = Connection::open(links, "win11", target).await.unwrap_or_else(|e| panic!("{} {e}", e.code()));
            let t = Instant::now();
            let r = c.link(&hello, Options::default(), LinkAs::AttachOnly).await.map(drop);
            println!("PIT-28IR attach only: {:?} after {} ms", r.as_ref().map_err(|e| e.code().to_string()), t.elapsed().as_millis());
            assert_eq!(r.unwrap_err().code(), "core_not_running");
            assert!(t.elapsed() < Duration::from_secs(10));
            // `agent.alive` can be there: the worker of the sign-in before still runs in the Windows session and writes to
            // the drive of whoever is connected.
            for name in ["agent.ps1", "agent.gen", "queue"] {
                assert!(!c.dir.join(name).exists(), "no worker and no job was prepared: {name}");
            }
            c
        }
        let read = |out: &Secret| out.expose().trim().replace(['\r', '\n'], " ");

        let first = links.worker_session("win11", &target).await.unwrap_or_else(|e| panic!("{} {e}", e.code()));
        // The script travels as an encoded command, so nothing of it stays on C:.
        let encoded: Vec<u8> = WIN11_TEXT_WINDOW.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let window = format!(
            "$i = New-Object Diagnostics.ProcessStartInfo 'powershell.exe', '-NoProfile -EncodedCommand {}'; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; [void][Diagnostics.Process]::Start($i); Start-Sleep 6; {READ}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, encoded)
        );
        let (_, out) = first.run(&window, Duration::from_secs(60)).await.unwrap();
        println!("PIT-28IR the window opened: {}", read(&out));
        first.close().await;
        tokio::time::sleep(Duration::from_secs(3)).await;

        // With explorer the worker starts although the window is in front, and the window gets no character.
        let c = attach_only(&links, &target).await;
        c.start_worker().await.unwrap_or_else(|e| panic!("{} {e}", e.code()));
        let (_, out) = c.job(&format!("Start-Sleep 1; {READ}"), Duration::from_secs(30)).await.unwrap();
        println!("PIT-28IR after a good start: {}", read(&out));
        assert!(read(&out).starts_with("text=[]") && !read(&out).contains('<'));
        let (_, out) = c.job("taskkill /f /im explorer.exe; Start-Sleep 3; 'explorer runs: ' + [bool](Get-Process explorer -ErrorAction SilentlyContinue)", Duration::from_secs(30)).await.unwrap();
        println!("PIT-28IR {}", read(&out));
        assert!(out.expose().contains("explorer runs: False"));
        let _ = c.share.stop();
        tokio::time::sleep(Duration::from_secs(5)).await;
        c.close().await;
        tokio::time::sleep(Duration::from_secs(3)).await;

        let c = attach_only(&links, &target).await;
        let t = Instant::now();
        let r = c.start_worker().await;
        let took = t.elapsed();
        println!("PIT-28IR without explorer: {:?} after {} ms", r.as_ref().map_err(|e| (e.code().to_string(), e.to_string())), took.as_millis());
        // The window closes, explorer runs again, and the same connection starts the worker.
        let mut again = Err(refused("rdp_failed", "not tried"));
        for _ in 0..4 {
            again = c.start_worker().await;
            println!("PIT-28IR again: {:?}", again.as_ref().map_err(|e| e.code().to_string()));
            if again.is_ok() {
                break;
            }
        }
        again.unwrap();
        let (_, out) = c.job(&format!("{READ}; Remove-Item \"$env:TEMP\\pit-window.txt\""), Duration::from_secs(30)).await.unwrap();
        let got = read(&out);
        println!("PIT-28IR what the window received in all: {got}");
        let _ = c.share.stop();
        c.close().await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(r.unwrap_err().code(), "rdp_shell_not_answering");
        assert!(took < Duration::from_secs(90));
        assert!(got.starts_with("text=[] focused=True without_explorer=True"), "{got}");
        assert!(!got.contains('<'), "no character, not even the r of Win+R: {got}");
    }

    pub(crate) fn win11_raw(v: &Value) -> Box<serde_json::value::RawValue> {
        serde_json::value::to_raw_value(v).unwrap()
    }

    pub(crate) async fn win11_call(end: &WindowEnd, command: &str, args: Value) -> Result<Value, String> {
        match end.call(command, &win11_raw(&args)).await {
            Ok(r) => Ok(serde_json::from_str(r.get()).unwrap_or(Value::Null)),
            Err(e) => Err(format!("{e:?}")),
        }
    }

    pub(crate) async fn win11_tool(end: &WindowEnd, tool: &str, args: Value) -> Value {
        let r = win11_call(end, "test_tool_call", json!({ "tool": tool, "args": args })).await.unwrap_or_else(|e| panic!("{tool}: {e}"));
        println!("[win11] {tool}: is_error={} text={}", r["is_error"], r["text"].as_str().unwrap_or_default().replace('\n', " | "));
        r
    }

    /// The window's RDP links of a win11 check, in a private directory of their own: the certificate is accepted and the
    /// password question gets the win11 test password (the owner's test value for that VM).
    pub(crate) fn win11_links() -> (Arc<RdpLinks>, PathBuf) {
        let (links, dir, _) = win11_links_counted();
        (links, dir)
    }

    /// [`win11_links`] with the number of password questions asked so far.
    pub(crate) fn win11_links_counted() -> (Arc<RdpLinks>, PathBuf, Arc<AtomicU64>) {
        let asked = Arc::new(AtomicU64::new(0));
        let counted = asked.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
        // The test that asked for the links removes it.
        let dir = std::mem::take(&mut PrivateDir::new().unwrap().0);
        let links = RdpLinks::new(Arc::new(move |e, p| drop(tx.send((e.to_string(), p)))), dir.join(KNOWN_CERTIFICATES));
        let prompts = links.prompts().clone();
        tokio::spawn(async move {
            let mut answered = std::collections::BTreeSet::new();
            while let Some((event, payload)) = rx.recv().await {
                assert_eq!(event, "rdp-prompts");
                let core = payload["core"].as_str().unwrap().to_string();
                for q in payload["payload"]["questions"].as_array().cloned().unwrap_or_default() {
                    let id = q["id"].as_u64().unwrap();
                    if !answered.insert(id) {
                        continue;
                    }
                    let kind = q["kind"].as_str().unwrap_or_default().to_string();
                    let r = match kind.as_str() {
                        "certificate_unknown" => prompts.answer(&core, id, "accept", None),
                        "password" => {
                            counted.fetch_add(1, Ordering::SeqCst);
                            prompts.answer(&core, id, "text", Some(Secret::new("testtest")))
                        }
                        _ => prompts.answer(&core, id, "cancel", None),
                    };
                    println!("[win11] window question {kind} ({}) answered: {:?}", q["fingerprint"], r.map_err(|e| e.code));
                }
            }
        });
        (links, dir, asked)
    }

    /// The link questions of the SSH login the core makes: the test container's host key and its visibly fake password.
    fn win11_answer_ssh(end: WindowEnd, mut questions: Questions) {
        tokio::spawn(async move {
            while let Some(event) = questions.recv().await {
                if let partnerit_link::QuestionEvent::Asked(q) = event {
                    let answered = match q.kind.as_str() {
                        "host_key" => end.answer(&q.id, "yes", None).is_ok(),
                        "ssh_password" => end.answer(&q.id, "text", Some(&Secret::new("fake-ssh-password-0001"))).is_ok(),
                        _ => false,
                    };
                    println!("[win11] link question {} answered={answered}", q.kind);
                }
            }
        });
    }

    /// The issue's check (job-4lj.33) on the win11 VM, over its RDP port only: the first link logs on, starts the core
    /// through the worker and pairs in the same connection; a command reaches the sshd test container; the RDP
    /// connection ends while a job runs and the core keeps working; a new RDP link resumes the window session, and the
    /// core's audit shows the gap. The core built with `test-driver` must be installed per user on the VM
    /// (`%LOCALAPPDATA%\Programs\PartnerIT\partnerit-core.exe`). The win11 test password is the owner's test value.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<VM address> PARTNERIT_RDP_WIN_SSHD=<address:port of the sshd container, seen from the VM>
    /// cargo test -p partnerit-app win11_rdp_link -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_rdp_link_pairs_outlives_the_connection_and_resumes() {
        let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
        let sshd = std::env::var("PARTNERIT_RDP_WIN_SSHD").expect("PARTNERIT_RDP_WIN_SSHD");
        let (sshd_host, sshd_port) = sshd.rsplit_once(':').expect("address:port");
        let (links, dir) = win11_links();
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let core = format!("rdp:User@{host}:3389");
        let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
        let hello = WindowHello { id: "w-win11-check", key: &key, resume: None, desktop: None };

        let t = Instant::now();
        let (welcomed, end, questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::First).await.unwrap_or_else(|e| panic!("first link: {} {e}", e.code()));
        println!(
            "[win11] first link after {} ms: transport={} paired={} instance={} host={} account={} session={} generation={}",
            t.elapsed().as_millis(),
            welcomed.transport,
            welcomed.paired,
            welcomed.core.instance,
            welcomed.core.host,
            welcomed.core.account,
            welcomed.window_session,
            welcomed.generation
        );
        assert_eq!(welcomed.transport, partnerit_link::Transport::Rdp);
        assert!(welcomed.paired, "the first link paired inside the RDP connection");
        win11_answer_ssh(end.clone(), questions);
        let connect = win11_tool(&end, "tmux_ssh_connect", json!({ "target": format!("tester@{sshd_host}"), "port": sshd_port.parse::<u16>().unwrap(), "timeout_s": 120 })).await;
        assert_eq!(connect["is_error"], false, "{connect}");
        let run = win11_tool(&end, "tmux_ssh_run", json!({ "command": "echo RUN_OK $(hostname)" })).await;
        assert!(run["text"].as_str().unwrap_or_default().contains("RUN_OK"), "{run}");
        let started = win11_tool(&end, "tmux_ssh_start", json!({ "command": "sleep 20; echo JOB_DONE" })).await;
        let text = started["text"].as_str().unwrap_or_default().to_string();
        let job = serde_json::from_str::<Value>(&text).ok().and_then(|v| v["job"].as_str().map(str::to_string)).unwrap_or_else(|| panic!("a job id in {text}"));
        println!("[win11] job from {text:?}: {job:?}");

        // The RDP connection ends (as a dropped connection does): the link breaks, the core goes on.
        let session = lock(&links.last_session).as_ref().and_then(|w| w.upgrade()).expect("the connection");
        let ended = session.disconnect().await;
        drop(session);
        println!("[win11] the RDP connection ended: {}", ended.message());
        tokio::time::timeout(Duration::from_secs(30), end.closed()).await.expect("the link ends with the connection");
        tokio::time::sleep(Duration::from_secs(10)).await;

        let resume = partnerit_link::Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token };
        let hello = WindowHello { id: "w-win11-check", key: &key, resume: Some(&resume), desktop: None };
        let t = Instant::now();
        let (again, end, questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::Again).await.unwrap_or_else(|e| panic!("second link: {} {e}", e.code()));
        println!(
            "[win11] second link after {} ms: transport={} paired={} instance={} session={} generation={}",
            t.elapsed().as_millis(),
            again.transport,
            again.paired,
            again.core.instance,
            again.window_session,
            again.generation
        );
        assert_eq!(again.core.instance, welcomed.core.instance, "the same core");
        assert_eq!(again.window_session, welcomed.window_session, "the window session resumed");
        assert!(again.generation > welcomed.generation);
        win11_answer_ssh(end.clone(), questions);
        let still = win11_tool(&end, "tmux_ssh_run", json!({ "command": "echo STILL_CONNECTED" })).await;
        assert!(still["text"].as_str().unwrap_or_default().contains("STILL_CONNECTED"), "the core's SSH session outlived the RDP connection: {still}");
        // The job started before the gap, read through the same SSH session after it.
        let waited = win11_tool(&end, "tmux_ssh_wait", json!({ "job": job, "timeout_s": 60 })).await;
        let state = serde_json::from_str::<Value>(waited["text"].as_str().unwrap_or_default()).unwrap_or_default();
        assert!(waited["is_error"] == false && state["exit_code"] == 0, "the job outlived the gap: {waited}");
        let audit = win11_call(&end, "audit_page", json!({ "limit": 200 })).await.expect("audit_page");
        let text = audit.to_string();
        let records: Vec<Value> = audit["records"].as_array().or_else(|| audit["items"].as_array()).cloned().unwrap_or_default();
        for r in records.iter().filter(|r| r.to_string().contains("core_link_") || r.to_string().contains("tmux_ssh")) {
            println!("[win11] audit: {}", r.to_string().chars().take(400).collect::<String>());
        }
        assert!(text.contains("core_link_closed") && text.contains("core_link_resumed"), "the core's audit shows the gap");
        let _ = win11_tool(&end, "tmux_ssh_disconnect", json!({})).await;
        end.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// job-8k2v: with a core on Windows an agent that works in a workspace connects to a host of another workspace only after the
    /// person allowed it; Refuse connects nothing. The core built with `test-driver` must be installed per user on the VM (as for
    /// `win11_rdp_link_pairs_…`) and not be logged in. The workspaces and the host of the test are deleted at its end.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<VM address> PARTNERIT_RDP_WIN_SSHD=<address:port of the sshd container, seen from the VM>
    /// cargo test -p partnerit-app win11_an_agent_in -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the win11 VM"]
    async fn win11_an_agent_in_a_workspace_asks_before_it_connects_outside() {
        let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
        let sshd = std::env::var("PARTNERIT_RDP_WIN_SSHD").expect("PARTNERIT_RDP_WIN_SSHD");
        let (sshd_host, sshd_port) = sshd.rsplit_once(':').expect("address:port");
        let sshd_port: u16 = sshd_port.parse().unwrap();
        let (links, dir) = win11_links();
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
        let hello = WindowHello { id: "w-win11-workspace", key: &key, resume: None, desktop: None };
        let core = format!("rdp:User@{host}:3389");
        let (_, end, questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::First).await.unwrap_or_else(|e| panic!("link: {} {e}", e.code()));
        win11_answer_ssh(end.clone(), questions);

        // Names of their own: the VM's core keeps its registry.
        let mut workspaces = Vec::new();
        for name in ["refused", "allowed", "outside"] {
            let row = win11_call(&end, "workspace_create", json!({ "name": format!("{name} {}", std::process::id()) })).await.expect("workspace_create");
            workspaces.push(row["id"].as_str().expect("the workspace's id").to_string());
        }
        let added = win11_call(&end, "registry_host_add", json!({ "address": sshd_host, "port": sshd_port })).await.expect("registry_host_add (is the container's address known to the core already?)");
        let machine = added["host"]["host_id"].as_str().unwrap_or_else(|| panic!("{added}")).to_string();
        win11_call(&end, "registry_host_workspace_set", json!({ "host": machine, "workspace": workspaces[2] })).await.expect("registry_host_workspace_set");

        let mut seen = Vec::new();
        for (choice, workspace) in [("refuse", workspaces[0].clone()), ("allow", workspaces[1].clone())] {
            let pending = {
                let (end, target) = (end.clone(), format!("tester@{sshd_host}"));
                let args = json!({ "tool": "tmux_ssh_connect", "args": { "target": target, "port": sshd_port, "timeout_s": 120 }, "workspace": workspace });
                tokio::spawn(async move { win11_call(&end, "test_tool_call", args).await })
            };
            let mut question = Value::Null;
            for _ in 0..100 {
                let list = win11_call(&end, "sessions_prompts_pending", json!({})).await.expect("sessions_prompts_pending");
                if let Some(q) = list.as_array().or_else(|| list["questions"].as_array()).and_then(|l| l.iter().find(|q| q["kind"] == "workspace_connect")) {
                    question = q.clone();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let state = win11_call(&end, "test_ssh_state", json!({})).await.expect("test_ssh_state");
            println!("[win11] {choice}: the question {question}; before the answer {state}");
            let answered = win11_call(&end, "sessions_prompt_answer", json!({ "id": question["id"], "choice": choice })).await;
            let result = pending.await.unwrap();
            println!("[win11] {choice}: {answered:?}; the connect: {result:?}");
            seen.push((question, state, result));
            if choice == "allow" {
                let run = win11_call(&end, "test_tool_call", json!({ "tool": "tmux_ssh_run", "args": { "command": "echo WS_$((6*7))" }, "workspace": workspace })).await;
                println!("[win11] the command: {run:?}");
                let _ = win11_call(&end, "test_tool_call", json!({ "tool": "tmux_ssh_disconnect", "args": {}, "workspace": workspace })).await;
            }
        }

        // What the test made goes before the checks, so that a failed one leaves nothing either.
        let info = win11_call(&end, "registry_host_delete_info", json!({ "hostId": machine })).await;
        if let Ok(info) = &info {
            println!("[win11] the host deleted: {:?}", win11_call(&end, "registry_host_delete", json!({ "hostId": machine, "confirmName": info["confirm_name"] })).await.map(drop));
        }
        for id in &workspaces {
            println!("[win11] a workspace deleted: {:?}", win11_call(&end, "workspace_delete", json!({ "id": id, "expected": { "systems": [], "hosts": [], "children": [] } })).await.map(drop));
        }
        end.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(dir);

        for ((question, state, result), refused) in seen.iter().zip([true, false]) {
            assert_eq!((question["stage"].as_str(), question["protocol"].as_str()), (Some("address"), Some("ssh")), "{question}");
            assert_eq!(state["ssh_processes"], 0, "ssh runs before the answer");
            let result = result.as_ref().unwrap();
            assert_eq!((result["is_error"] == true, result["text"].as_str().unwrap_or_default().contains("outside_workspace")), (refused, refused), "{result}");
            assert!(refused || !result["text"].as_str().unwrap_or_default().contains("host_not_identified"), "the core reads the key of the host: {result}");
        }
    }

    /// A Windows Forms window at a fixed place whose whole area is one button; a click puts `clicked:` and the text the
    /// clipboard held on the clipboard, so the check sees the click and the clipboard both ways without reading pixels.
    pub(crate) const WIN11_FORM: &str = "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form; $f.Text = 'PartnerIT display check'; \
        $f.StartPosition = 'Manual'; $f.Left = 100; $f.Top = 100; $f.Width = 400; $f.Height = 300; $f.TopMost = $true; \
        $b = New-Object System.Windows.Forms.Button; $b.Text = 'Press'; $b.Dock = 'Fill'; \
        $b.Add_Click({ Set-Clipboard -Value ('clicked:' + (Get-Clipboard -Raw)) }); $f.Controls.Add($b); [void]$f.ShowDialog()";
    /// A point inside the form's button, in desktop pixels.
    pub(crate) const WIN11_BUTTON: (u16, u16) = (300, 250);

    pub(crate) fn win11_json(r: &Value) -> Value {
        serde_json::from_str(r["text"].as_str().unwrap_or_default()).unwrap_or(Value::Null)
    }

    /// The display session's clipboard as the window reads it, until it is `want` (at most 15 s).
    async fn win11_clipboard_becomes(end: &WindowEnd, name: &str, want: &str) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(15) {
            if let Ok(c) = win11_call(end, "display_clipboard_get", json!({ "name": name })).await {
                if c["text"].as_str() == Some(want) {
                    println!("[win11] clipboard of {name}: {want:?} after {} ms", t.elapsed().as_millis());
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        false
    }

    /// The person's text on the display's clipboard, a screenshot, a click on the form's button, and the clipboard
    /// that the click changed.
    pub(crate) async fn win11_click_through(end: &WindowEnd, name: &str, text: &str) {
        let set = win11_call(end, "display_clipboard_set", json!({ "name": name, "text": text })).await;
        assert!(set.is_ok(), "the window's clipboard text reaches the display: {set:?}");
        let shot = win11_tool(end, "tmux_display_screenshot", json!({})).await;
        assert_eq!(shot["is_error"], false, "{shot}");
        let (x, y) = WIN11_BUTTON;
        let click = win11_tool(end, "tmux_display_click", json!({ "x": x, "y": y, "label": "Press" })).await;
        assert_eq!(click["is_error"], false, "{click}");
        assert!(win11_clipboard_becomes(end, name, &format!("clicked:{text}")).await, "the click reached the program and its clipboard text came back");
    }

    /// The program of the check below: a text field over a button, always on top. A click puts on the clipboard what the
    /// clipboard held, what was typed since the last click and whether any window (`front`) and the program itself (`mine`)
    /// was in front half a second before, and
    /// gives the field the focus back. `before`: whether a window was in front when the program started.
    const WIN11_INPUT_FORM: &str = "Add-Type -AssemblyName System.Windows.Forms; Add-Type -Namespace Pit -Name Fg -MemberDefinition '[System.Runtime.InteropServices.DllImport(\"user32.dll\")] public static extern System.IntPtr GetForegroundWindow();'; \
        $f = New-Object System.Windows.Forms.Form; $f.Text = 'PartnerIT input check'; $f.StartPosition = 'Manual'; $f.Left = 100; $f.Top = 100; $f.Width = 400; $f.Height = 300; $f.TopMost = $true; \
        $script:before = [Pit.Fg]::GetForegroundWindow() -ne [IntPtr]::Zero; $script:front = $true; $script:mine = $true; $t = New-Object System.Windows.Forms.Timer; $t.Interval = 500; $t.Add_Tick({ $script:front = [Pit.Fg]::GetForegroundWindow() -ne [IntPtr]::Zero; $script:mine = [Pit.Fg]::GetForegroundWindow() -eq $f.Handle }); $t.Start(); \
        $x = New-Object System.Windows.Forms.TextBox; $x.Dock = 'Top'; $b = New-Object System.Windows.Forms.Button; $b.Text = 'Press'; $b.Dock = 'Fill'; \
        $b.Add_Click({ Set-Clipboard -Value ((Get-Clipboard -Raw) + '|typed=' + $x.Text + '|before=' + $script:before + '|front=' + $script:front + '|mine=' + $script:mine); $x.Text = ''; [void]$x.Focus() }); \
        $f.Controls.Add($b); $f.Controls.Add($x); $f.Add_Shown({ $f.Activate(); [void]$x.Focus() }); [void]$f.ShowDialog()";

    /// The win11 VM, job-grms: a core's display session gets its input over the window's link, in every reconnected
    /// session. Each round links again, types into a program of the display session through the tools and clicks it.
    /// `PIT_SUPPRESS=1` takes the picture away as before the fix: then some rounds lose everything, and a lost round
    /// turns the picture on and tries once more, which shows the cause.
    /// `PIT_ROUNDS` (30). `PIT_FRESH=1`: nothing is open while the link is away, and each round starts the program anew, so
    /// that the session can be left without a window in front, the state in which input is lost. `PIT_OTHER=1`: `pitstd` signs in and out between the rounds, the case of job-28ir. Needs the core
    /// built with `test-driver` installed per user on the VM.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<VM address> cargo test -p partnerit-app win11_display_takes -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the win11 VM"]
    async fn win11_display_takes_input_in_every_reconnected_session() {
        let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
        let rounds: usize = std::env::var("PIT_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(30);
        let (links, dir) = win11_links();
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let core = format!("rdp:User@{host}:3389");
        let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
        let other = RdpTarget { account: "pitstd".into(), ..target.clone() };
        let hello = WindowHello { id: "w-win11-input", key: &key, resume: None, desktop: None };
        let (welcomed, mut end, _questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::First).await.unwrap_or_else(|e| panic!("first link: {} {e}", e.code()));
        let mut resume = partnerit_link::Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token };
        /// Opens the display session with the program and returns the session's name.
        async fn show(end: &WindowEnd) -> String {
            let open = win11_tool(end, "tmux_display_open", json!({})).await;
            assert_eq!(open["is_error"], false, "{open}");
            let run = win11_tool(end, "tmux_display_run", json!({ "command": WIN11_INPUT_FORM })).await;
            assert_eq!(run["is_error"], false, "{run}");
            tokio::time::sleep(Duration::from_secs(8)).await;
            // Windows does not let a program that the core starts take the keyboard from the window in front (measured:
            // `mine=False` and the keys went to the taskbar), so the text field is clicked first, as an agent does.
            let click = win11_tool(end, "tmux_display_click", json!({ "x": 300, "y": 141, "label": "the text field" })).await;
            assert_eq!(click["is_error"], false, "{click}");
            win11_json(&open)["session"].as_str().expect("the session's name").to_string()
        }
        let fresh = std::env::var("PIT_FRESH").is_ok();
        let mut name = if fresh { String::new() } else { show(&end).await };

        /// Types `text`, clicks the button and returns what the click put on the clipboard (`None`: no click arrived).
        async fn act(end: &WindowEnd, name: &str, text: &str) -> Option<String> {
            win11_call(end, "display_clipboard_set", json!({ "name": name, "text": text })).await.expect("the clipboard is set");
            let typed = win11_tool(end, "tmux_display_type", json!({ "text": text })).await;
            assert_eq!(typed["is_error"], false, "{typed}");
            let shot = win11_tool(end, "tmux_display_screenshot", json!({})).await;
            assert_eq!(shot["is_error"], false, "{shot}");
            let (x, y) = WIN11_BUTTON;
            let click = win11_tool(end, "tmux_display_click", json!({ "x": x, "y": y, "label": "Press" })).await;
            assert_eq!(click["is_error"], false, "{click}");
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(8) {
                if let Ok(c) = win11_call(end, "display_clipboard_get", json!({ "name": name })).await {
                    let c = c["text"].as_str().unwrap_or_default().to_string();
                    if c.starts_with(&format!("{text}|typed=")) {
                        return Some(c);
                    }
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            None
        }
        let (mut lost_keys, mut lost_clicks, mut no_front) = (0, 0, 0);
        for n in 1..=rounds {
            end.close();
            tokio::time::timeout(Duration::from_secs(30), end.closed()).await.expect("the link ends");
            tokio::time::sleep(Duration::from_secs(3)).await;
            if std::env::var("PIT_OTHER").is_ok() {
                match links.open_session("win11-other", &other).await {
                    Ok(s) => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        s.disconnect().await;
                    }
                    Err(e) => println!("PIT-GRMS round {n}: pitstd did not sign in: {} {e}", e.code()),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let hello = WindowHello { id: "w-win11-input", key: &key, resume: Some(&resume), desktop: None };
            let mut tries = 0;
            let (welcomed, again, _questions) = loop {
                tries += 1;
                match links.link(&core, &target, &hello, Options::default(), LinkAs::Again).await {
                    Ok(l) => break l,
                    // Windows ends a sign-in now and then (job-28ir); a person tries again too.
                    Err(e) if tries < 3 => println!("PIT-GRMS round {n}: link try {tries}: {} {e}", e.code()),
                    Err(e) => panic!("round {n}: {} {e}", e.code()),
                }
            };
            resume = partnerit_link::Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token };
            end = again;
            let session = lock(&links.last_session).as_ref().and_then(|w| w.upgrade()).expect("the connection");
            let t = Instant::now();
            if fresh {
                tokio::time::sleep(Duration::from_secs(3)).await;
                name = show(&end).await;
            }
            while win11_tool(&end, "tmux_display_screenshot", json!({})).await["is_error"] != false {
                assert!(t.elapsed() < Duration::from_secs(40), "round {n}: the display came back after the reconnect");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let suppressed = std::env::var("PIT_SUPPRESS").is_ok();
            assert!(!session.suppressed(), "the link asks for the picture while a display session is open");
            if suppressed {
                session.suppress(true).await.unwrap();
            }
            let text = format!("r{n}x");
            let got = act(&end, &name, &text).await;
            let keys = got.as_deref().is_some_and(|g| g.contains(&format!("|typed={text}|")));
            println!("PIT-GRMS round {n}: suppressed {suppressed}, click {} keys {} ({got:?})", got.is_some(), keys);
            no_front += usize::from(got.as_deref().is_some_and(|g| g.contains("before=False") || g.contains("front=False")));
            lost_clicks += usize::from(got.is_none());
            lost_keys += usize::from(!keys);
            if !keys {
                session.suppress(false).await.unwrap();
                tokio::time::sleep(Duration::from_secs(4)).await;
                let again = act(&end, &name, &format!("p{n}x")).await;
                println!("PIT-GRMS round {n}: with the picture on: {again:?}");
            }
            if fresh {
                let _ = win11_tool(&end, "tmux_display_close", json!({})).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(session.suppressed(), "no picture without a display session");
            }
        }
        println!("PIT-GRMS {rounds} rounds: clicks lost {lost_clicks}, keys lost {lost_keys}, rounds without a window in front {no_front}");
        let _ = win11_tool(&end, "tmux_display_close", json!({})).await;
        end.close();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!((lost_clicks, lost_keys), (0, 0));
    }

    /// job-4e9f on the win11 VM, through a core: `tmux_display_run` starts a program that does not take the front by itself,
    /// `tmux_display_type` follows at once without a click, and the text is in the program, three starts in a row. A
    /// `display_program_not_ready` is repeated, as its text tells the agent. Needs the core built with `test-driver`
    /// installed per user on the VM.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<VM address> cargo test -p partnerit-app win11_display_run_takes -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_display_run_takes_the_text_typed_right_after_it() {
        // The field's text goes to the clipboard as it changes.
        const FORM: &str = "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form; $f.Text = 'PartnerIT typing check'; \
            $x = New-Object System.Windows.Forms.TextBox; $x.Dock = 'Top'; $x.Add_TextChanged({ Set-Clipboard -Value ('typed:' + $x.Text) }); $f.Controls.Add($x); [void]$f.ShowDialog()";
        let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
        let (links, dir) = win11_links();
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
        let hello = WindowHello { id: "w-win11-typing", key: &key, resume: None, desktop: None };
        let (_, end, _questions) = links.link(&format!("rdp:User@{host}:3389"), &target, &hello, Options::default(), LinkAs::First).await.unwrap_or_else(|e| panic!("link: {} {e}", e.code()));
        let open = win11_tool(&end, "tmux_display_open", json!({})).await;
        assert_eq!(open["is_error"], false, "{open}");
        let name = win11_json(&open)["session"].as_str().expect("the session's name").to_string();
        let mut got = Vec::new();
        for n in 0..3 {
            let run = win11_tool(&end, "tmux_display_run", json!({ "command": FORM })).await;
            println!("[win11] run {n}: {}", run["text"].as_str().unwrap_or_default().replace('\n', " "));
            assert_eq!(run["is_error"], false, "{run}");
            let text = format!("start{n}");
            let mut refused = 0;
            let typed = loop {
                let r = win11_tool(&end, "tmux_display_type", json!({ "text": text })).await;
                if refused < 10 && r["text"].as_str().unwrap_or_default().contains("display_program_not_ready") {
                    refused += 1;
                    continue;
                }
                break r;
            };
            println!("[win11] type {n} after {refused} refusals: {typed}");
            got.push(typed["is_error"] == false && win11_clipboard_becomes(&end, &name, &format!("typed:{text}")).await);
        }
        let _ = win11_tool(&end, "tmux_display_close", json!({})).await;
        end.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(got, [true; 3], "each program got the text typed after its start");
    }

    /// The check of job-4lj.28 on the win11 VM over an RDP link: `tmux_display_run` starts a program on the account's
    /// desktop, the window lists the display session and its view gets pictures, and the program is clicked through
    /// the tools (with the clipboard both ways); while the RDP connection is ended the tools answer
    /// `display_session_disconnected` (calls the core makes by itself during the gap, `test_tool_call` with
    /// `after_ms`); after a new link the display works again; the core's audit has the records. Needs the core built
    /// with `test-driver` installed per user on the VM, like the RDP link check above.
    ///
    /// PARTNERIT_RDP_WIN_HOST=<VM address> cargo test -p partnerit-app --features ui-selftest win11_rdp_display -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_rdp_display_shows_and_operates_a_program_pauses_while_disconnected_and_resumes() {
        let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
        let (links, dir) = win11_links();
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let core = format!("rdp:User@{host}:3389");
        let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
        let hello = WindowHello { id: "w-win11-display", key: &key, resume: None, desktop: None };
        let (welcomed, end, _questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::First).await.unwrap_or_else(|e| panic!("first link: {} {e}", e.code()));
        println!("[win11] linked: transport={} paired={} instance={}", welcomed.transport, welcomed.paired, welcomed.core.instance);

        // The display session and the program.
        let open = win11_tool(&end, "tmux_display_open", json!({})).await;
        assert_eq!(open["is_error"], false, "{open}");
        let name = win11_json(&open)["session"].as_str().expect("the session's name").to_string();
        let run = win11_tool(&end, "tmux_display_run", json!({ "command": WIN11_FORM })).await;
        assert_eq!(run["is_error"], false, "{run}");
        assert!(win11_json(&run).get("exit_code").is_none(), "the program keeps running: {run}");

        // The window: the list names the session and its program, and its view gets pictures.
        let list = win11_call(&end, "display_sessions", json!({})).await.expect("display_sessions");
        println!("[win11] display_sessions: {list}");
        let listed = list.as_array().and_then(|l| l.iter().find(|s| s["name"] == name.as_str()).cloned()).expect("the display session is listed");
        assert_eq!(listed["state"], "active");
        assert!(listed["programs"].as_array().is_some_and(|p| !p.is_empty()), "its program is listed: {listed}");
        let (opened, mut view) = end.view(&win11_raw(&json!({ "session": name, "kind": "display" }))).await.expect("the window opens the display's view");
        let first = tokio::time::timeout(Duration::from_secs(15), view.recv()).await.expect("a picture within 15 s");
        println!("[win11] view opened: {} first item: {}", opened.get(), first.is_some());
        assert!(first.is_some(), "the view's stream carries the display");
        view.close();

        // The program's window appears within 2-3 s; it is clicked through the tools.
        tokio::time::sleep(Duration::from_secs(4)).await;
        win11_click_through(&end, &name, "from-window-123").await;

        // Calls the core makes by itself while the RDP connection is ended.
        let (x, y) = WIN11_BUTTON;
        let deferred = [
            ("gap-shot", "tmux_display_screenshot", json!({}), 8_000),
            ("gap-click", "tmux_display_click", json!({ "x": x, "y": y, "label": "Press" }), 10_000),
        ];
        for (label, tool, args, after) in &deferred {
            let r = win11_call(&end, "test_tool_call", json!({ "tool": tool, "args": args, "after_ms": after, "label": label })).await.expect("test_tool_call");
            assert_eq!(r["deferred"], *label, "{r}");
        }
        let session = lock(&links.last_session).as_ref().and_then(|w| w.upgrade()).expect("the connection");
        let ended = session.disconnect().await;
        drop(session);
        println!("[win11] the RDP connection ended: {}", ended.message());
        tokio::time::timeout(Duration::from_secs(30), end.closed()).await.expect("the link ends with the connection");
        tokio::time::sleep(Duration::from_secs(15)).await;

        let resume = partnerit_link::Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token };
        let hello = WindowHello { id: "w-win11-display", key: &key, resume: Some(&resume), desktop: None };
        let (again, end, _questions) = links.link(&core, &target, &hello, Options::default(), LinkAs::Again).await.unwrap_or_else(|e| panic!("second link: {} {e}", e.code()));
        assert_eq!(again.core.instance, welcomed.core.instance, "the same core");
        for (label, tool, _, _) in &deferred {
            let r = win11_call(&end, "test_tool_call", json!({ "collect": label })).await.expect("collect");
            println!("[win11] {tool} during the gap: is_error={} text={}", r["is_error"], r["text"].as_str().unwrap_or_default().replace('\n', " | "));
            assert_eq!(r["is_error"], true, "{tool} is refused while the session is disconnected: {r}");
            assert!(r["text"].as_str().unwrap_or_default().contains("display_session_disconnected"), "{tool} answers display_session_disconnected: {r}");
        }

        // It resumes: the capture is back within moments of the logon.
        let t = Instant::now();
        loop {
            let shot = win11_tool(&end, "tmux_display_screenshot", json!({})).await;
            if shot["is_error"] == false {
                println!("[win11] the display works again {} ms after the second link", t.elapsed().as_millis());
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(30), "the display came back after the reconnect: {shot}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let list = win11_call(&end, "display_sessions", json!({})).await.expect("display_sessions");
        assert!(list.to_string().contains("\"state\":\"active\""), "the list says active again: {list}");
        win11_click_through(&end, &name, "after-reconnect-456").await;

        // The core's audit.
        let audit = win11_call(&end, "audit_page", json!({ "limit": 300 })).await.expect("audit_page");
        let records: Vec<Value> = audit["records"].as_array().or_else(|| audit["items"].as_array()).cloned().unwrap_or_default();
        for r in records.iter().filter(|r| r.to_string().contains("display")) {
            println!("[win11] audit: {}", r.to_string().chars().take(300).collect::<String>());
        }
        let text = audit.to_string();
        for want in ["display_program_started", "tmux_display_click", "display_session_disconnected", "clipboard_set", "core_link_resumed"] {
            assert!(text.contains(want), "the core's audit has {want}");
        }

        let close = win11_tool(&end, "tmux_display_close", json!({})).await;
        assert_eq!(close["is_error"], false, "{close}");
        end.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
