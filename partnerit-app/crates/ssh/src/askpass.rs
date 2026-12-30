//! The application side of the password window: the socket the askpass mode ([`crate::askpass_mode`]) talks to, the
//! classification of `ssh`'s
//! questions, the memory of a cancel per `ssh` launch, and the interface to whoever answers ([`PromptResponder`]: the
//! window, or a scripted answer in the test driver).
//!
//! Port of the findings of the password-window spike (`docs/spikes/askpass.md`) and of job-8vg.12:
//! - questions are classified by their text: the host-key question arrives with an empty `SSH_ASKPASS_PROMPT`, like a
//!   password ([`classify_prompt`]);
//! - a cancel does not stop `ssh` (it asks again up to `NumberOfPasswordPrompts` times), so a cancel is remembered per
//!   `ssh` launch: later questions of that launch are cancelled at once without asking the human, and the owner of the
//!   launch is told ([`AskpassLaunch::cancelled`]) so it can end `ssh`;
//! - the host key is answered with exactly `yes` or `no` (a wrong answer makes `ssh` ask forever);
//! - a question still waiting for the human is dropped when its `ssh` launch ends or its askpass process goes away
//!   ([`PromptResponder::dismissed`]).
//!
//! Transport: on Linux and macOS a Unix socket in a directory the application creates with mode 0700, the socket 0600;
//! a peer must have the same user id (`SO_PEERCRED`). On Windows a named pipe with a random name that only this user
//! can open, whose clients must run as this user (`partnerit_pipe`). Either way the peer presents the token of a
//! registered launch, and the protocol is the same. Added with the askpass mode (design `credential-handoff.md`): the
//! peer must also run [`AskpassConfig::program`], the executable `ssh` is told to run, which a program serving the
//! endpoint sets to its own ([`crate::askpass_mode::own_exe`]); the check is the MCP server's
//! ([`partnerit_mcp::runs_executable`]). None of this protects against a hostile program of the same user (plan,
//! "Protection limits").
//!
//! The answer exists only in memory ([`Secret`]), on the socket and in the program in askpass mode. It is never logged, never in an
//! event, never in a tool result.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::askpass_mode;
pub use partnerit_credentials::Secret;

/// What `ssh` (or `su`) asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PromptKind {
    /// "The authenticity of host … can't be established … continue connecting (yes/no/[fingerprint])?"
    HostKeyUnknown,
    /// "Please type 'yes', 'no' or the fingerprint:" (after an invalid answer).
    HostKeyRetry,
    /// "user@host's password:"
    Password,
    /// "Enter passphrase for key '…':"
    Passphrase,
    /// Keyboard-interactive, text set by the server: "(user@host) Password:", "(user@host) Verification code:".
    /// Not for a password manager: it may be a one-time code.
    KeyboardInteractive,
    /// `SSH_ASKPASS_PROMPT=confirm` (an `ssh-agent` key-use confirmation): yes or no.
    Confirm,
    /// `SSH_ASKPASS_PROMPT=none`: information only, for example "Confirm user presence for key …" (a FIDO touch).
    Notice,
    /// The password of `su - <account>` in a remote shell (asked by the application itself, not by `ssh`).
    SuPassword,
    /// A secret question of another form.
    Other,
}

impl PromptKind {
    /// Stable name for the audit log and the window.
    pub fn as_str(self) -> &'static str {
        match self {
            PromptKind::HostKeyUnknown => "host_key_unknown",
            PromptKind::HostKeyRetry => "host_key_retry",
            PromptKind::Password => "password",
            PromptKind::Passphrase => "passphrase",
            PromptKind::KeyboardInteractive => "keyboard_interactive",
            PromptKind::Confirm => "confirm",
            PromptKind::Notice => "notice",
            PromptKind::SuPassword => "su_password",
            PromptKind::Other => "other",
        }
    }

    /// The window offers exactly Yes and No.
    pub fn is_yes_no(self) -> bool {
        matches!(self, PromptKind::HostKeyUnknown | PromptKind::HostKeyRetry | PromptKind::Confirm)
    }

    /// The host-key question.
    pub fn is_host_key(self) -> bool {
        matches!(self, PromptKind::HostKeyUnknown | PromptKind::HostKeyRetry)
    }
}

/// Classifies a question by its text, with the requester's hint (`secret`, `confirm`, `none`) as the second source. The
/// texts are OpenSSH's English ones (not localised in the tested builds); a question that matches nothing is
/// [`PromptKind::Other`], which the window treats as a secret.
pub fn classify_prompt(hint: &str, text: &str) -> PromptKind {
    match hint {
        "confirm" => return PromptKind::Confirm,
        "none" => return PromptKind::Notice,
        _ => {}
    }
    // First: `ssh` puts `(user@host) ` before every text of the server, and what follows can say anything.
    if text.starts_with('(') && text.find(") ").is_some_and(|i| text[..i].contains('@')) {
        return PromptKind::KeyboardInteractive;
    }
    // `ssh`'s own questions are known by how they begin.
    let t = text.trim_start().to_ascii_lowercase();
    if t.starts_with("the authenticity of host") || t.starts_with("are you sure you want to continue connecting") {
        PromptKind::HostKeyUnknown
    } else if t.starts_with("please type 'yes', 'no' or the fingerprint") {
        PromptKind::HostKeyRetry
    } else if t.starts_with("enter passphrase for") {
        PromptKind::Passphrase
    } else if t.contains("'s password:") {
        PromptKind::Password
    } else {
        PromptKind::Other
    }
}

/// The SHA-256 fingerprint quoted in a host-key question, if any (public data, shown in the window).
pub fn fingerprint(text: &str) -> Option<String> {
    let i = text.find("SHA256:")?;
    let fp: String = text[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '+' | '/' | '=')).collect();
    (fp.len() > "SHA256:".len()).then_some(fp)
}

/// The host a host-key question is about, as `ssh` names it: `The authenticity of host 'web (192.0.2.1)' can't be ...`.
fn asked_host(text: &str) -> Option<&str> {
    let named = text.trim_start().strip_prefix("The authenticity of host '")?.split_once('\'')?.0;
    Some(named.split_once(" (").map_or(named, |(host, _)| host))
}

/// One question for the human.
#[derive(Debug, Clone)]
pub struct PromptRequest {
    /// Identifier of this question (for [`PromptResponder::dismissed`]).
    pub id: u64,
    /// The `ssh` launch it belongs to.
    pub launch: u64,
    /// Name of the session, for the window's title.
    pub session: String,
    /// What the launch is for (for example `ssh tester@127.0.0.1 port 22`), for the window.
    pub purpose: String,
    pub kind: PromptKind,
    /// The question as `ssh` (or the application) put it. Public text: no answer is ever in it.
    pub text: String,
    /// The host key's fingerprint, for host-key questions.
    pub fingerprint: Option<String>,
    /// The conversation whose call made `ssh` or `su` ask ([`AskpassLaunch::set_conversation`]), when known: with the
    /// session it names who caused the question, so the window can show it where that conversation works (owner's
    /// decision 1 of `credential-handoff.md`). An identifier, never user text.
    pub conversation: Option<String>,
    /// When the service gives up on this question ([`AskpassConfig::ask_timeout`] after it was made), so the window can
    /// show the time left (`answerWithinMs`); `None` for a question made without a limit (tests).
    pub deadline: Option<std::time::Instant>,
}

/// The human's answer.
#[derive(Debug)]
pub enum PromptAnswer {
    /// Typed text (password, passphrase, code).
    Text(Secret),
    /// Yes (host key, confirmation).
    Yes,
    /// No (host key, confirmation).
    No,
    /// The window was closed or cancelled.
    Cancel,
}

pub type PromptFuture = Pin<Box<dyn Future<Output = PromptAnswer> + Send>>;

/// Whoever answers questions: the application's window, or the test driver's script.
pub trait PromptResponder: Send + Sync {
    /// Asks the human. The future is dropped when the question goes away first (then [`PromptResponder::dismissed`]
    /// is called).
    fn ask(&self, req: PromptRequest) -> PromptFuture;
    /// The question `id` went away before it was answered (its `ssh` ended, its askpass process gave up): close the window.
    fn dismissed(&self, _id: u64) {}
    /// Information only (`SSH_ASKPASS_PROMPT=none`, for example "touch your security key"): show it without blocking.
    fn notice(&self, _req: &PromptRequest) {}
    /// Whether an operator window is attached. Without one the responder answers every question at once with a cancel
    /// and records the refused step; the endpoint then reports the cancel as `no_operator_window`, not as the human's.
    fn operator_attached(&self) -> bool {
        true
    }
}

/// Answers every question with a cancel (no window available).
pub struct CancelAll;

impl PromptResponder for CancelAll {
    fn ask(&self, _req: PromptRequest) -> PromptFuture {
        Box::pin(async { PromptAnswer::Cancel })
    }
}

/// What happened to a question, for the audit log. Never carries an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskpassEvent {
    pub launch: u64,
    pub session: String,
    pub kind: Option<PromptKind>,
    /// The conversation whose call led to the question, when the caller named it (job-8vg.35: the password endpoint
    /// knows only the launch, so the records of questions named a session but nobody who acted).
    pub conversation: Option<String>,
    /// `answered`, `yes`, `no`, `cancelled`, `no_operator_window` (refused at once: no window is attached),
    /// `cancelled_remembered` (a cancel earlier in the same launch),
    /// `dismissed` (the question went away), `timed_out`, `notice`, `rejected` (unknown token, other user, bad message).
    pub outcome: &'static str,
    /// Host key fingerprint, for host-key questions.
    pub fingerprint: Option<String>,
    /// Only for `rejected`: why the requester was refused, one of [`REJECT_OTHER_USER`], [`REJECT_UNKNOWN_PEER`],
    /// [`REJECT_OTHER_EXECUTABLE`], [`REJECT_MALFORMED`], [`REJECT_BAD_TOKEN`]. A fixed word, never the token, the
    /// prompt or any text of the requester.
    pub reason: Option<&'static str>,
}

/// The requester runs as another user.
pub const REJECT_OTHER_USER: &str = "other_user";
/// The operating system gave no credentials of the requester, so its user could not be checked.
pub const REJECT_UNKNOWN_PEER: &str = "unknown_peer";
/// The requester runs another executable than the endpoint's own program.
pub const REJECT_OTHER_EXECUTABLE: &str = "other_executable";
/// No request, a request that did not arrive in time or one that is not version 1 JSON.
pub const REJECT_MALFORMED: &str = "malformed";
/// The request names a token no launch holds (unknown, wrong or of a launch that ended).
pub const REJECT_BAD_TOKEN: &str = "bad_token";

/// Receives [`AskpassEvent`]s.
pub trait AskpassObserver: Send + Sync {
    fn event(&self, ev: &AskpassEvent);
}

/// Ignores events.
pub struct NoAskpassObserver;

impl AskpassObserver for NoAskpassObserver {
    fn event(&self, _ev: &AskpassEvent) {}
}

/// Settings of the service.
#[derive(Clone)]
pub struct AskpassConfig {
    /// Directory for the socket; created with mode 0700 if missing. Keep the path short (Unix socket paths are limited
    /// to about 100 bytes). On Windows the pipe is no file; the directory is still the service's private directory.
    pub dir: PathBuf,
    /// The executable `ssh` runs as `SSH_ASKPASS`, in askpass mode ([`crate::askpass_mode`]); the endpoint answers only
    /// requesters that run this executable. A program serving the endpoint passes its own
    /// ([`crate::askpass_mode::own_exe`]); a test passes a program that calls
    /// [`crate::askpass_mode::run_if_selected`] first.
    pub program: PathBuf,
    /// Longest wait for the human on one question.
    pub ask_timeout: Duration,
}

struct LaunchState {
    id: u64,
    /// Changes when the session is renamed after its login ([`AskpassLaunch::rename`]).
    session: Mutex<String>,
    purpose: String,
    /// The host keys the human accepted in this launch, oldest first: the host as the question named it, and the fingerprint.
    /// The `ssh` of a jump host (ProxyJump) asks in the same launch.
    accepted_keys: Mutex<Vec<(String, String)>>,
    /// The human cancelled a question of this launch.
    cancelled: watch::Sender<bool>,
    /// The last question of this launch was refused because no operator window is attached (it counts as a cancel,
    /// and its reason is `no_operator_window`).
    no_operator: Arc<AtomicBool>,
    /// The launch ended: pending questions are dropped.
    closed: watch::Sender<bool>,
    /// Questions of `ssh` shown to the human (added for job-8vg.36: a failed login tells how many were asked).
    asked: Arc<AtomicU64>,
    /// Questions that wait for the human's answer now.
    open: AtomicU64,
    /// The conversation whose call made `ssh` or `su` ask ([`AskpassLaunch::set_conversation`]).
    conversation: Mutex<Option<String>>,
}

impl LaunchState {
    fn session(&self) -> String {
        self.session.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn conversation(&self) -> Option<String> {
        self.conversation.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

struct Inner {
    by_token: HashMap<String, Arc<LaunchState>>,
}

/// The application's askpass endpoint. Create one per application (per logged-in user) with [`AskpassService::start`].
pub struct AskpassService {
    cfg: AskpassConfig,
    socket: PathBuf,
    inner: Mutex<Inner>,
    responder: Arc<dyn PromptResponder>,
    observer: Arc<dyn AskpassObserver>,
    next: AtomicU64,
    accept: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for AskpassService {
    fn drop(&mut self) {
        if let Some(h) = self.accept.lock().unwrap_or_else(|p| p.into_inner()).take() {
            h.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Registration of one `ssh` launch. Dropping it ends the launch: its token stops working and its pending questions are
/// dismissed.
pub struct AskpassLaunch {
    service: Weak<AskpassService>,
    token: String,
    state: Arc<LaunchState>,
}

impl fmt::Debug for AskpassLaunch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskpassLaunch").field("id", &self.state.id).field("session", &self.state.session()).finish()
    }
}

impl Drop for AskpassLaunch {
    fn drop(&mut self) {
        self.state.closed.send_replace(true);
        if let Some(s) = self.service.upgrade() {
            s.inner.lock().unwrap_or_else(|p| p.into_inner()).by_token.remove(&self.token);
        }
    }
}

impl AskpassLaunch {
    pub fn id(&self) -> u64 {
        self.state.id
    }

    /// The variables `ssh` needs, passed explicitly in its `RunSpec` (programs inherit the core's environment, not the
    /// application's).
    pub fn env(&self) -> BTreeMap<String, String> {
        let Some(s) = self.service.upgrade() else { return BTreeMap::new() };
        let mut e = BTreeMap::new();
        e.insert("SSH_ASKPASS".into(), s.cfg.program.to_string_lossy().into_owned());
        e.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
        // The program `SSH_ASKPASS` names runs in askpass mode because of this variable, never because of its argument.
        e.insert(askpass_mode::SELECTOR.into(), "1".into());
        e.insert(askpass_mode::SOCK_VAR.into(), s.socket.to_string_lossy().into_owned());
        e.insert(askpass_mode::TOKEN_VAR.into(), self.token.clone());
        // The askpass mode waits a little longer than the endpoint, so the endpoint's own limit decides.
        e.insert(askpass_mode::TIMEOUT_VAR.into(), (s.cfg.ask_timeout.as_secs() + 15).to_string());
        e
    }

    /// The human cancelled a question of this launch.
    pub fn cancelled(&self) -> bool {
        *self.state.cancelled.borrow()
    }

    /// The last question of this launch was refused because no operator window is attached.
    pub fn no_operator(&self) -> bool {
        self.state.no_operator.load(Ordering::SeqCst)
    }

    /// [`AskpassLaunch::no_operator`] as a handle that stays readable after the launch is dropped (the session drops
    /// it as soon as `ssh` exits, before the connect reports why).
    pub fn no_operator_flag(&self) -> Arc<AtomicBool> {
        self.state.no_operator.clone()
    }

    /// Whether a question of this launch waits for the human's answer.
    pub fn question_open(&self) -> bool {
        self.state.open.load(Ordering::SeqCst) > 0
    }

    /// The number of `ssh`'s questions shown to the human so far; the handle stays valid after the launch ends.
    pub fn questions(&self) -> Arc<AtomicU64> {
        self.state.asked.clone()
    }

    /// Changes to `true` when the human cancels a question of this launch.
    pub fn watch_cancelled(&self) -> watch::Receiver<bool> {
        self.state.cancelled.subscribe()
    }

    /// The session has a new name: its later questions name it, and not another session that took the old name.
    pub fn rename(&self, session: &str) {
        *self.state.session.lock().unwrap_or_else(|p| p.into_inner()) = session.to_string();
    }

    /// The fingerprint of the key the human accepted in this launch for the host with one of these `names` (`host`,
    /// `[host]:port` or the alias), when `ssh` asked. A key accepted for another host, such as a jump host, is none.
    pub fn accepted_key(&self, names: &[String]) -> Option<String> {
        let accepted = self.state.accepted_keys.lock().unwrap_or_else(|p| p.into_inner());
        accepted.iter().rev().find(|(host, _)| names.iter().any(|n| n.eq_ignore_ascii_case(host))).map(|(_, key)| key.clone())
    }

    /// Asks a question that belongs to this launch but does not come from `ssh` (the `su` password). Dropped like the
    /// others when the launch ends. A cancel here is not remembered for `ssh`'s own questions.
    /// Names the conversation whose call makes this launch ask: the one that connects, and later the one that calls
    /// `su` (it may be another conversation, after a takeover). The audit records of the questions carry it.
    pub fn set_conversation(&self, conversation: &str) {
        *self.state.conversation.lock().unwrap_or_else(|p| p.into_inner()) = Some(conversation.to_string());
    }

    pub async fn ask(&self, kind: PromptKind, text: &str) -> PromptAnswer {
        self.ask_detached(kind, text).await
    }

    /// [`AskpassLaunch::ask`] as a future that does not borrow the launch (the launch may sit behind a lock).
    pub fn ask_detached(&self, kind: PromptKind, text: &str) -> impl Future<Output = PromptAnswer> + Send + 'static {
        let service = self.service.clone();
        let state = self.state.clone();
        let text = text.to_string();
        async move {
            let Some(s) = service.upgrade() else { return PromptAnswer::Cancel };
            let req = s.request(&state, kind, &text);
            let (answer, outcome) = s.ask_bounded(&state, req, None::<std::future::Pending<()>>).await;
            s.observer.event(&AskpassEvent { launch: state.id, session: state.session(), conversation: state.conversation(), kind: Some(kind), outcome, fingerprint: None, reason: None });
            answer
        }
    }
}

fn new_token() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Windows: the directory inherits the access list of the application's per-user data, which only this user can
/// open; it must be a real directory, not a link.
#[cfg(windows)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{} is not a directory", dir.display())));
    }
    Ok(())
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{} is not a directory", dir.display())));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Longest request line accepted from a requester.
const MAX_REQUEST: u64 = 64 * 1024;

impl AskpassService {
    /// Windows: creates the named pipe (a new random name, this user only) and starts accepting. Needs a Tokio
    /// runtime.
    #[cfg(windows)]
    pub fn start(cfg: AskpassConfig, responder: Arc<dyn PromptResponder>, observer: Arc<dyn AskpassObserver>) -> std::io::Result<Arc<AskpassService>> {
        private_dir(&cfg.dir)?;
        let name = partnerit_pipe::random_name("partnerit-askpass");
        let mut listener = partnerit_pipe::Listener::bind(&name)?;
        let svc = Arc::new(AskpassService {
            cfg,
            socket: PathBuf::from(name),
            inner: Mutex::new(Inner { by_token: HashMap::new() }),
            responder,
            observer,
            next: AtomicU64::new(1),
            accept: Mutex::new(None),
        });
        let weak = Arc::downgrade(&svc);
        let h = tokio::spawn(async move {
            loop {
                // The listener admits only clients that run as this user (the counterpart of `SO_PEERCRED`).
                let Ok((pipe, pid)) = listener.accept().await else { continue };
                let Some(svc) = weak.upgrade() else { return };
                if !svc.runs_program(i32::try_from(pid).ok()) {
                    continue;
                }
                let (rd, wr) = tokio::io::split(pipe);
                tokio::spawn(async move { svc.serve(rd, wr).await });
            }
        });
        *svc.accept.lock().unwrap() = Some(h);
        Ok(svc)
    }

    /// Binds the socket and starts accepting. Needs a Tokio runtime.
    #[cfg(unix)]
    pub fn start(cfg: AskpassConfig, responder: Arc<dyn PromptResponder>, observer: Arc<dyn AskpassObserver>) -> std::io::Result<Arc<AskpassService>> {
        private_dir(&cfg.dir)?;
        let socket = cfg.dir.join("askpass.sock");
        match std::fs::remove_file(&socket) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        let svc = Arc::new(AskpassService {
            cfg,
            socket,
            inner: Mutex::new(Inner { by_token: HashMap::new() }),
            responder,
            observer,
            next: AtomicU64::new(1),
            accept: Mutex::new(None),
        });
        let weak = Arc::downgrade(&svc);
        let h = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                let Some(svc) = weak.upgrade() else { return };
                tokio::spawn(async move { svc.serve_unix(stream).await });
            }
        });
        *svc.accept.lock().unwrap() = Some(h);
        Ok(svc)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// The service's private directory (mode 0700, owned by this user), which also holds the Unix sockets of the SSH
    /// tunnels (job-rrg.3). Checked again on each call: an error means it is missing or no longer private. Windows:
    /// a real directory under the application's per-user data (see `private_dir`).
    #[cfg(windows)]
    pub fn private_dir(&self) -> std::io::Result<&Path> {
        private_dir(&self.cfg.dir)?;
        Ok(&self.cfg.dir)
    }

    /// See the Unix variant above; Unix permissions are what makes the directory private.
    #[cfg(unix)]
    pub fn private_dir(&self) -> std::io::Result<&Path> {
        use std::os::unix::fs::MetadataExt;
        private_dir(&self.cfg.dir)?;
        let m = std::fs::metadata(&self.cfg.dir)?;
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{} is not private to this user", self.cfg.dir.display())));
        }
        Ok(&self.cfg.dir)
    }

    /// The executable `ssh` is given as `SSH_ASKPASS` ([`AskpassConfig::program`]).
    pub fn program_path(&self) -> &Path {
        &self.cfg.program
    }

    /// Registers one `ssh` launch; pass [`AskpassLaunch::env`] to it.
    pub fn register(self: &Arc<Self>, session: &str, purpose: &str) -> AskpassLaunch {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let token = new_token();
        let state = Arc::new(LaunchState {
            id,
            session: Mutex::new(session.to_string()),
            accepted_keys: Mutex::default(),
            purpose: purpose.to_string(),
            cancelled: watch::channel(false).0,
            no_operator: Arc::new(AtomicBool::new(false)),
            closed: watch::channel(false).0,
            asked: Arc::new(AtomicU64::new(0)),
            open: AtomicU64::new(0),
            conversation: Mutex::new(None),
        });
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).by_token.insert(token.clone(), state.clone());
        AskpassLaunch { service: Arc::downgrade(self), token, state }
    }

    /// Number of registered launches (for tests and the clean-up check).
    pub fn launches(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).by_token.len()
    }

    fn request(&self, st: &LaunchState, kind: PromptKind, text: &str) -> PromptRequest {
        PromptRequest {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            launch: st.id,
            session: st.session(),
            purpose: st.purpose.clone(),
            kind,
            text: text.to_string(),
            fingerprint: if kind.is_host_key() { fingerprint(text) } else { None },
            conversation: st.conversation(),
            deadline: Some(std::time::Instant::now() + self.cfg.ask_timeout),
        }
    }

    /// Asks the responder, bounded by the timeout, the end of the launch and `gone` (the requester went away).
    async fn ask_bounded<G: Future<Output = ()>>(&self, st: &LaunchState, req: PromptRequest, gone: Option<G>) -> (PromptAnswer, &'static str) {
        let id = req.id;
        let mut closed = st.closed.subscribe();
        let ended = async move {
            while !*closed.borrow_and_update() {
                if closed.changed().await.is_err() {
                    return;
                }
            }
        };
        let gone = async move {
            match gone {
                Some(g) => g.await,
                None => std::future::pending().await,
            }
        };
        struct Open<'a>(&'a AtomicU64);
        impl Drop for Open<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        st.open.fetch_add(1, Ordering::SeqCst);
        let _open = Open(&st.open);
        let ask = self.responder.ask(req);
        st.no_operator.store(false, Ordering::SeqCst);
        tokio::select! {
            a = ask => {
                let outcome = match &a {
                    PromptAnswer::Text(_) => "answered",
                    PromptAnswer::Yes => "yes",
                    PromptAnswer::No => "no",
                    // A cancel while no window is attached is the responder's refusal, not the human's choice.
                    PromptAnswer::Cancel if !self.responder.operator_attached() => {
                        st.no_operator.store(true, Ordering::SeqCst);
                        "no_operator_window"
                    }
                    PromptAnswer::Cancel => "cancelled",
                };
                (a, outcome)
            }
            _ = tokio::time::sleep(self.cfg.ask_timeout) => { self.responder.dismissed(id); (PromptAnswer::Cancel, "timed_out") }
            _ = ended => { self.responder.dismissed(id); (PromptAnswer::Cancel, "dismissed") }
            _ = gone => { self.responder.dismissed(id); (PromptAnswer::Cancel, "dismissed") }
        }
    }

    /// A connection closed without an answer: another user, another program, no or a malformed request, an unknown
    /// token. The askpass mode then exits with code 1 and `ssh` treats it as a cancel.
    fn reject(&self, reason: &'static str) {
        self.observer.event(&AskpassEvent { launch: 0, session: String::new(), conversation: None, kind: None, outcome: "rejected", fingerprint: None, reason: Some(reason) });
    }

    /// Whether the peer process `pid` runs [`AskpassConfig::program`]; a peer that does not is rejected (closed without
    /// an answer) and the reason goes to the log, without the question. Added with the askpass mode: the requester
    /// must be the endpoint's own program, as the MCP server checks its bridges.
    fn runs_program(&self, pid: Option<i32>) -> bool {
        let Some(actual) = partnerit_mcp::peer_executable(pid) else {
            // The requester ended between its connect and this check (ssh ends its askpass children when the attempt
            // is cancelled): it cannot be told apart from a foreign program, but it is not one, and nobody is left
            // to answer. Its own word keeps the audit record from naming a program that was never seen.
            self.reject(REJECT_UNKNOWN_PEER);
            return false;
        };
        if partnerit_mcp::same_executable(&self.cfg.program, &actual) {
            return true;
        }
        eprintln!("[PartnerIT] askpass: a requester was refused: it does not run {}", self.cfg.program.display());
        self.reject(REJECT_OTHER_EXECUTABLE);
        false
    }

    #[cfg(unix)]
    async fn serve_unix(self: Arc<Self>, stream: UnixStream) {
        // Same user only.
        let uid = unsafe { libc::getuid() };
        let pid = match stream.peer_cred() {
            Ok(c) if c.uid() == uid => c.pid(),
            Ok(_) => return self.reject(REJECT_OTHER_USER),
            Err(_) => return self.reject(REJECT_UNKNOWN_PEER),
        };
        // And the endpoint's own program only.
        if !self.runs_program(pid) {
            return;
        }
        let (rd, wr) = stream.into_split();
        self.serve(rd, wr).await
    }

    /// One question of a requester whose user and program were checked.
    async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(self: Arc<Self>, rd: R, mut wr: W) {
        let mut rd = BufReader::new(rd.take(MAX_REQUEST));
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(5), rd.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return self.reject(REJECT_MALFORMED),
        }
        let req: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap_or(serde_json::Value::Null);
        if req["v"] != 1 {
            return self.reject(REJECT_MALFORMED);
        }
        let token = req["token"].as_str().unwrap_or("");
        let state = self.inner.lock().unwrap_or_else(|p| p.into_inner()).by_token.get(token).cloned();
        let Some(st) = state else { return self.reject(REJECT_BAD_TOKEN) };
        let kind = classify_prompt(req["kind"].as_str().unwrap_or(""), req["prompt"].as_str().unwrap_or(""));
        let text = req["prompt"].as_str().unwrap_or("").to_string();
        let request = self.request(&st, kind, &text);
        let fp = request.fingerprint.clone();
        let event = |outcome: &'static str| AskpassEvent { launch: st.id, session: st.session(), conversation: st.conversation(), kind: Some(kind), outcome, fingerprint: fp.clone(), reason: None };

        let reply = |ok: bool, answer: Option<&str>| {
            let mut v = serde_json::json!({"v": 1, "ok": ok});
            if let Some(a) = answer {
                v["answer"] = serde_json::Value::String(a.to_string());
            }
            let mut s = v.to_string();
            s.push('\n');
            s
        };

        if kind == PromptKind::Notice {
            self.responder.notice(&request);
            self.observer.event(&event("notice"));
            let _ = wr.write_all(reply(true, None).as_bytes()).await;
            return;
        }
        if *st.cancelled.borrow() || *st.closed.borrow() {
            // job-8vg.12: a cancel earlier in this launch answers every later question of it without a window.
            self.observer.event(&event("cancelled_remembered"));
            let _ = wr.write_all(reply(false, None).as_bytes()).await;
            return;
        }
        // The requester closing its end (its ssh was killed) drops the question.
        let gone = async move {
            let mut b = [0u8; 1];
            loop {
                match rd.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        };
        st.asked.fetch_add(1, Ordering::Relaxed);
        let (answer, outcome) = self.ask_bounded(&st, request, Some(gone)).await;
        self.observer.event(&event(outcome));
        let mut text_reply = match (kind, answer) {
            // The host key: exactly yes or no. Typed text is not a valid host-key answer: refuse.
            (k, PromptAnswer::Yes) if k.is_host_key() => {
                if let (Some(host), Some(key)) = (asked_host(&text), &fp) {
                    st.accepted_keys.lock().unwrap_or_else(|p| p.into_inner()).push((host.to_string(), key.clone()));
                }
                reply(true, Some("yes"))
            }
            (k, PromptAnswer::No | PromptAnswer::Text(_)) if k.is_host_key() => reply(true, Some("no")),
            (PromptKind::Confirm, PromptAnswer::Yes) => reply(true, Some("yes")),
            (PromptKind::Confirm, _) => reply(false, None),
            (_, PromptAnswer::Text(s)) => reply(true, Some(s.expose())),
            (_, PromptAnswer::Cancel) => {
                // A cancel, or no answer in time, ends the launch's questions; a question dismissed because the
                // launch or the requester went away does not need remembering.
                if matches!(outcome, "cancelled" | "timed_out" | "no_operator_window") {
                    st.cancelled.send_replace(true);
                }
                reply(false, None)
            }
            (_, PromptAnswer::Yes | PromptAnswer::No) => reply(false, None),
        };
        let _ = wr.write_all(text_reply.as_bytes()).await;
        let _ = wr.flush().await;
        // SAFETY: zero bytes are valid UTF-8.
        unsafe { text_reply.as_mut_vec() }.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_classified_by_text() {
        let hk = "The authenticity of host '[127.0.0.1]:22731 ([127.0.0.1]:22731)' can't be established.\nED25519 key fingerprint is: SHA256:AbC+/12=\nThis key is not known by any other names.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";
        assert_eq!(classify_prompt("secret", hk), PromptKind::HostKeyUnknown);
        assert_eq!(fingerprint(hk).as_deref(), Some("SHA256:AbC+/12="));
        assert_eq!(classify_prompt("", "Please type 'yes', 'no' or the fingerprint: "), PromptKind::HostKeyRetry);
        assert_eq!(classify_prompt("secret", "tester@127.0.0.1's password: "), PromptKind::Password);
        assert_eq!(classify_prompt("secret", "Enter passphrase for key '/x/key': "), PromptKind::Passphrase);
        assert_eq!(classify_prompt("secret", "(tester@127.0.0.1) Password: "), PromptKind::KeyboardInteractive);
        assert_eq!(classify_prompt("secret", "(tester@127.0.0.1) Verification code: "), PromptKind::KeyboardInteractive);
        assert_eq!(classify_prompt("confirm", "Allow use of key x?\nKey fingerprint SHA256:abc"), PromptKind::Confirm);
        assert_eq!(classify_prompt("none", "Confirm user presence for key ED25519-SK SHA256:abc"), PromptKind::Notice);
        assert_eq!(classify_prompt("secret", "Something else: "), PromptKind::Other);
        // The server's words stay the server's, whatever they say.
        for words in ["Enter passphrase for key '/home/op/.ssh/id_ed25519': ", hk, "Please type 'yes', 'no' or the fingerprint: ", "op@other's password: "] {
            assert_eq!(classify_prompt("secret", &format!("(tester@127.0.0.1) {words}")), PromptKind::KeyboardInteractive, "{words}");
        }
        assert_eq!(classify_prompt("secret", "Token, then Enter passphrase for key '/x/key': "), PromptKind::Other);
        assert!(PromptKind::HostKeyUnknown.is_yes_no() && !PromptKind::Password.is_yes_no());
        assert_eq!(fingerprint("no key here"), None);
        assert_eq!(asked_host(hk), Some("[127.0.0.1]:22731"));
        assert_eq!(asked_host("The authenticity of host 'db01 (<no hostip for proxy command>)' can't be established.\n"), Some("db01"));
        assert_eq!(asked_host("Please type 'yes', 'no' or the fingerprint: "), None);
    }

    #[test]
    fn secret_debug_hides_content() {
        let s = Secret::new("fake-password-0001");
        assert_eq!(format!("{s:?}"), "Secret(hidden)");
        assert_eq!(s.expose(), "fake-password-0001");
        let a = PromptAnswer::Text(Secret::new("fake-password-0001"));
        assert!(!format!("{a:?}").contains("fake-password"));
    }
}
