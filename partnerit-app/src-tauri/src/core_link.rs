//! The window's link to one core: the window is only the interface, and everything it shows of a core comes from
//! that core over its link (`partnerit-app/crates/link/PROTOCOL.md`). The window holds one link per core of its list
//! of cores (`cores.rs`), all open at once ([`crate::links::Links`]); the parts every link shares (the window key, the
//! places of the local core, the WSS dialer, the SSH links, the page's events) are in [`Shared`].
//!
//! - **The core id.** A link is named by its core's id on the list (`local`, `wss:…`, `ssh:…`). Every event of a
//!   link reaches the page as `{core, payload}` with that id ([`CoreLink::emit`]), so the page routes terminals, views
//!   and questions per core; the page names the core of a command by `coreId` (`forward.rs`).
//! - **The window key.** One Ed25519 pair per window installation, made at first use; its secret half is in the
//!   workstation's key store (`partnerit_auth::WindowKeyEntry`), which is read beside the window's start: a link waits for it
//!   and says so ([`WaitingFor::KeyStore`]), the window is there meanwhile. Development builds and the self-test keep it in
//!   memory, so every run of theirs pairs anew with its own core. The window's id is derived from the public key.
//! - **A remote core** ([`Endpoint::Wss`]) is linked over TLS to the jumphost's front with the authority the window
//!   pinned when it paired (`partnerit_link::wss`); a certificate of any other authority ends the link with
//!   `untrusted_certificate`, and the person pairs again. The window never changes a remote core's work mode: a
//!   remote core of another work mode or server than the window's is not used, and the link state names the reason
//!   (`core_other_mode`).
//! - **A core over RDP** ([`Endpoint::Rdp`]) on a Windows computer is linked over a dynamic virtual channel of an RDP
//!   connection to the account's session (`rdp_link.rs`); the PowerShell worker started in that connection starts the
//!   core when needed and gives the first link the pairing code. The window disconnects the connection when the link
//!   ends, and the Windows session stays with the core. The work-mode rule is the WSS one.
//! - **A core over SSH** ([`Endpoint::Ssh`]) is linked through the system `ssh` to the jumphost, where `partnerit-core
//!   stdio` attaches to the account's core or starts it (`ssh_link.rs`). The SSH login is the proof for the first
//!   pairing: the first link's `partnerit-core stdio --pair-for` sends the core's pairing code in the same login and the
//!   window pairs by itself, so the person answers `ssh`'s questions once; a link after a break never pairs. The work-mode rule is the WSS one. The questions of `ssh` go to the page as `ssh-link-prompt`.
//! - **Attach or start.** [`CoreLink::connect`] of the local core attaches to the account's core or starts
//!   `partnerit-core serve` detached (`partnerit_link::attach_or_start`), and links it over its socket, pairing by
//!   itself when the core does not know the key yet (`partnerit_link::link_local`). The hello carries the person's
//!   desktop (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, the session bus), so the programs of a local core open on it.
//! - **Places.** The installed window uses the account's core. A development build and the self-test start a core of
//!   their own with explicit directories under their private directory ([`TestCore`]), configured by files there, so a
//!   run never meets, reconfigures or stops the account's core.
//! - **The work mode.** At every link to the local core the window compares the core's work mode with its own ([`Wanted`]): when they
//!   differ and the core's setting is the user file's to change, the window sends the change (`core_work_mode_set`),
//!   the core writes it and stops, and the window starts it again in the new mode. A setting the core's system file
//!   locks (or its command line sets) wins, and the window shows it read-only.
//! - **Events** of the core (`ui.subscribe`) go to the page under their names; the core's `auth` event goes to the
//!   window's state instead ([`Change::Auth`]).
//! - **Questions** of the core are kept by their kind and payload: the page answers them with the commands it always
//!   used (`prompt_answer`, `approval_decide`, …) and the core's id, and [`CoreLink::answer_queue`] turns such a command
//!   into the answer of the link question it belongs to, so a typed value travels only in the link's zeroed answer
//!   frame. A question of another kind (`pairing`) goes to the page as the event `core-question` and is answered with
//!   `core_question_answer`; its withdrawal is `core-question-withdrawn`. The question `refresh_token` is the window's
//!   own ([`Change::RefreshTokenAsked`], answered from its copy in `token_copy.rs`).
//!
//! - **The window session.** Every welcome names the window session the link is attached to and gives a fresh resume
//!   token, which the window keeps in memory for this core and presents in its next hello. A link that breaks
//!   (not one the window or the core ended on purpose) is linked again after 1, 2, 4, 8, 16 and then every 30 s
//!   ([`LinkState::Failed`] with `reconnect`); meanwhile the page keeps the core's terminals and views with their last
//!   picture, the other cores' links go on, and a command of the page to this core waits a few seconds for the link.
//!   A local core is linked again without pairing, so a revoked key stays revoked. Failures that another try cannot fix
//!   (the key, incompatible link protocols, the certificate, the work mode) end the retries. When the link is back:
//!   - with the session resumed, the events go on from the last one the window saw, and a `missed` line (the page's
//!     `core-events-missed`) says when the core emitted events meanwhile;
//!   - with a new session of the same core (the token was used up), the page is told it missed events;
//!   - terminals and desktop views of the page are attached again in place, each terminal with a fresh paint that
//!     carries its history ([`TERMINAL_HISTORY`]), each view with a whole picture;
//!   - the steps the core refused while no window was attached go to the page (`core-refused-steps`), as at every link;
//!   - another core instance (the core was started again) has none of the old terminals or views: they end.
//! - **One window per core.** When another window takes the core over, the core tells this one (`closing` with the
//!   reason `taken_over`) and ends the link: the window forgets its token, shows `core_link_taken_over` and does not
//!   link again by itself; "Try again" takes the core back.
//! - **A core that stops.** A stopping core tells every window (`closing` with the reason `core_stopping`) and ends the
//!   link. The window shows `core_link_stopped` (the core stopped, by a person's "end all and stop", a stop signal or a
//!   change of its work mode), forgets its token and does not link again by itself; "Try again" links the core when
//!   it runs again.
//! - **A core that its package's upgrade restarts** (job-0uie) says so in that message (`restart: "upgrade"`): for the
//!   window the link broke, on another computer as on this one, and it links the core again. Without that field (a person's
//!   stop, a core of an older version) the core stays stopped, and so does one this window asked to stop.
//! - **A local core that an upgrade replaced** (job-0ryh). An upgrade of `partnerit-core` stops the running core once the
//!   package manager has ended (the package's `restart-cores`). The core says `core_stopping` as always, and the window
//!   used to take it for a person's stop: the workspace gave way to the screen "The PartnerIT core stopped" in the middle
//!   of the update, and nothing linked the new core until somebody pressed "Try again". So a stop of the local core whose
//!   program on disk is no longer the one it runs ([`CoreLink::program_replaced`]) is a link that broke: the window waits
//!   until the old core has ended and links again, which starts the new program. A stop the person asked for in this
//!   window ("end all and stop") stays a stop. While the window itself runs the package manager ([`Shared::hold_local`]),
//!   it starts no local core, so the old program does not come up again beside its own replacement.

use crate::log_file::window_log;
use crate::error::ApiError;
use crate::mode::Isolation;
use crate::cores::{self, Dialer};
use crate::ssh_link::SshLinks;
use partnerit_link::start::{probe, Holder, START_TIME_LIMIT};
use partnerit_link::wss::Target;
use partnerit_link::{CallError, Options, Places, Question, QuestionEvent, Resume, Secret, WindowEnd, WindowHello, WindowKeyPair};
use serde::Serialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// The service name of the window key's entry in the workstation's key store.
/// The core's own command that takes the window's switch for the local-browser mode (`PROTOCOL.md` section 5.9).
pub const WEB_LOCAL_SET: &str = "core_web_local_set";
const KEYRING_SERVICE: &str = "partnerit";
/// How long the window waits for a core that was asked to stop.
const STOP_TIME_LIMIT: Duration = Duration::from_secs(60);
/// How long an answer waits for the link question it belongs to (the page may see the queue's event first).
const QUESTION_WAIT: Duration = Duration::from_secs(3);
/// How long a command of the page waits for the link while the window is still connecting: the core's start, a change
/// of its work mode (it stops and starts again) and the second start ([`CoreLink::connect`]).
const CONNECTING_WAIT: Duration = Duration::from_secs(2 * START_TIME_LIMIT.as_secs() + STOP_TIME_LIMIT.as_secs());
/// How long a command of the page waits for a link that broke and is being linked again: long enough to ride out a
/// short interruption, short enough that the page answers while the core cannot be reached.
const RECONNECTING_WAIT: Duration = Duration::from_secs(5);
/// The longest pause between two tries to link a core again.
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// The rows of history a terminal's paint carries: the page's scrollback (`terminal-session.ts`), which the page resets
/// before every paint.
pub const TERMINAL_HISTORY: u32 = 10_000;
/// The failures of a link that another try can fix: the link or the core's start broke, or the core was busy.
const RETRYABLE: &[&str] = &["link_lost", "handshake_timeout", "too_many_attempts", "core_not_started", "core_not_stopped", "ssh_unreachable", "rdp_unreachable", "rdp_timed_out"];

/// The error of a forwarded command, as the page receives it (`{code, data}`, the shape of `ApiError`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PageError {
    pub code: String,
    pub data: Value,
}

impl PageError {
    pub fn new(code: &str) -> PageError {
        PageError { code: code.to_string(), data: Value::Null }
    }
}

impl From<CallError> for PageError {
    fn from(e: CallError) -> PageError {
        match e {
            CallError::Api { code, data } => PageError { code, data },
            CallError::Lost => PageError::new("core_not_linked"),
            CallError::Refused { kind, message } => PageError { code: kind, data: json!({ "detail": message }) },
        }
    }
}

impl From<ApiError> for PageError {
    fn from(e: ApiError) -> PageError {
        PageError { code: e.code.to_string(), data: e.data }
    }
}

/// The work mode the window wants its core in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// `None`: the standalone mode.
    pub server: Option<String>,
    /// The core keeps its refresh token in the workstation's key store (the installed window's own core).
    pub key_store: bool,
}

/// The core's work mode as it reports it (`core_work_mode`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, Serialize)]
pub struct CoreMode {
    pub mode: String,
    pub server: Option<String>,
    pub source: String,
    pub changeable: bool,
}

impl CoreMode {
    fn matches(&self, wanted: &Wanted) -> bool {
        self.server.as_deref().map(|s| s.trim_end_matches('/')) == wanted.server.as_deref().map(|s| s.trim_end_matches('/'))
    }
}

/// Where the link stands, as the window's state shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LinkState {
    /// Nothing is linked yet (no work mode, or the server mode without an address).
    None,
    Connecting {
        /// What the window waits for before it can link: a person may have to act on it.
        #[serde(skip_serializing_if = "Option::is_none")]
        waiting_for: Option<WaitingFor>,
    },
    Linked {
        instance: String,
        host: String,
        account: String,
        /// Whether the core outlives the account's logout.
        outlives_logout: bool,
        /// Whether this link paired the window's key.
        paired: bool,
        /// The pairings and revocations on the core no window had seen yet.
        key_changes: usize,
        /// Whether this link resumed the window session of the link before it.
        resumed: bool,
        /// X11 forwarding of an SSH link whose entry forwards it: `forwarded` (the jumphost's core has a display for
        /// the person's terminals of this link) or `no_display` (forwarding was asked for and brought none: for the
        /// untrusted setting the person's X server lacks the SECURITY extension). Absent when the entry forwards no X11.
        #[serde(skip_serializing_if = "Option::is_none")]
        x11: Option<X11State>,
        /// The core's version of PartnerIT, which may differ from the window's (job-q38c: a window links a core whose
        /// protocol is compatible).
        version: String,
        /// The core's current link protocol and the oldest it accepts (`partnerit_link::Protocols`).
        protocol: u32,
        min_protocol: u32,
        /// What the core can do: the commands, requests and streams it serves (`partnerit_link::CoreInfo::capabilities`).
        /// The page's `coreSupports` reads it to mark a feature an older core lacks.
        capabilities: Vec<String>,
        /// The core is another build of the window's version (`partnerit_link::CoreInfo::other_build`), so a command can
        /// be missing although the versions agree. Absent when not.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        other_build: bool,
    },
    /// The core could not be started or linked (`code`, `detail`), or the link ended (`core_link_lost`), or another
    /// window took the core over (`core_link_taken_over`), or the core stopped (`core_link_stopped`). With `reconnect` the window links the core again by itself
    /// and keeps the workspace meanwhile.
    Failed {
        code: String,
        detail: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reconnect: Option<Reconnect>,
        /// Which window took the core over, for `core_link_taken_over`: the page names it in its own language.
        #[serde(skip_serializing_if = "Option::is_none")]
        taken_over: Option<TakenOver>,
        /// For `version_mismatch`: the end whose link protocol is too old (`core` or `window`), for the page to say
        /// which one to update.
        #[serde(skip_serializing_if = "Option::is_none")]
        update: Option<partnerit_link::Side>,
    },
}

/// What a link waits for before it can be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingFor {
    /// The workstation's key store has not given the window's key yet: it may be asking the person to unlock it.
    KeyStore,
}

/// What came of the X11 forwarding an SSH link asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum X11State {
    Forwarded,
    NoDisplay,
}

/// The other window that took the core over, as the core's `closing` message names it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TakenOver {
    /// The other window's name (`?` when the core did not say).
    pub window: String,
    /// How it is linked (`ssh`, `tls`, `local`...; `?` when the core did not say).
    pub transport: String,
}

/// The window links its core again after the link broke.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reconnect {
    /// The number of this try, from 1.
    pub attempt: u32,
    /// The pause before this try, in seconds.
    pub retry_in_s: u64,
}

impl LinkState {
    pub fn connecting() -> LinkState {
        LinkState::Connecting { waiting_for: None }
    }

    pub fn failed(code: impl Into<String>, detail: impl Into<String>) -> LinkState {
        let (code, detail) = (code.into(), detail.into());
        let update = if code == "version_mismatch" { partnerit_link::mismatch_update(&detail) } else { None };
        LinkState::Failed { code, detail, reconnect: None, taken_over: None, update }
    }

    /// Another window took the core over; `data` is the `data` of the core's `closing {reason: "taken_over"}`.
    pub fn taken_over(data: &Value) -> LinkState {
        let by = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or("?").to_string();
        let other = TakenOver { window: by("window"), transport: by("transport") };
        LinkState::Failed {
            code: "core_link_taken_over".into(),
            detail: format!("another window ({}, over {}) took this core over", other.window, other.transport),
            reconnect: None,
            taken_over: Some(other),
            update: None,
        }
    }

    /// Whether the window links the core again by itself.
    pub fn reconnecting(&self) -> bool {
        matches!(self, LinkState::Failed { reconnect: Some(_), .. })
    }

    /// Whether the page keeps its workspace: the core is linked, or its link broke and is being linked again.
    pub fn keeps_workspace(&self) -> bool {
        matches!(self, LinkState::Linked { .. }) || self.reconnecting()
    }
}

/// The core of a development build or of the self-test: explicit directories and configuration files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCore {
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub user_config: PathBuf,
    pub system_config: PathBuf,
}

impl TestCore {
    /// The core under `base` (its state directory short, for the socket's path); `data_dir` holds its data.
    pub fn under(base: &Path, data_dir: PathBuf) -> TestCore {
        TestCore { state_dir: base.join("s"), data_dir, user_config: base.join("core.toml"), system_config: base.join("system.toml") }
    }

    pub fn places(&self) -> Places {
        Places::Dirs { state_dir: self.state_dir.clone(), data_dir: self.data_dir.clone() }
    }

    fn serve_args(&self) -> Vec<OsString> {
        #[allow(unused_mut)]
        let mut args: Vec<OsString> = vec!["--user-config".into(), self.user_config.clone().into(), "--system-config".into(), self.system_config.clone().into()];
        // The self-test's core: the options of its test build that the run asks for.
        #[cfg(feature = "ui-selftest")]
        args.extend(crate::selftest_tools::core_test_args());
        args
    }
}

/// The core the link goes to: the entry of the list of cores that is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// The core of this account on this computer (or the test core of a development build or the self-test).
    Local,
    /// A remote core over WSS, with the authority (DER) the window pinned when it paired.
    Wss { target: Target, authority: Vec<u8> },
    /// A remote core over SSH: `ssh [options] <destination> partnerit-core stdio`, with the entry's agent and X11
    /// forwarding.
    Ssh { destination: String, options: Vec<String>, forward_agent: bool, x11: partnerit_link::process::X11Mode },
    /// A core on a Windows computer over RDP: the session of `target`'s account.
    Rdp { target: crate::rdp_link::RdpTarget },
}

/// What the window found of a local core at its start: its program, and a core of these places that already runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LocalCore {
    pub installed: bool,
    pub running: bool,
}

impl LocalCore {
    /// Whether the list of cores has the local core: its program is installed, or a core of these places runs.
    pub fn found(&self) -> bool {
        self.installed || self.running
    }
}

/// A question of the core the page answers.
struct Open {
    question: Question,
    /// When the question arrived: its payload's `answerWithinMs` counts from then.
    at: std::time::Instant,
    /// The `id` of the payload: the item of the services' queue (a number) or the approval (text).
    item: Option<Value>,
}

#[derive(Default)]
struct Inner {
    end: Option<WindowEnd>,
    state: Option<LinkState>,
    mode: Option<CoreMode>,
    /// The open questions of the current link, by their link id.
    questions: BTreeMap<String, Open>,
    /// Counts the links of this core and the window's own ends of them, so a task of an older link changes nothing.
    generation: u64,
    /// The work mode of the last connect, for linking again.
    wanted: Option<Wanted>,
    /// The window session of this core and its last token (memory only).
    resume: Option<Resume>,
    /// The core instance of the last link.
    instance: Option<String>,
    /// The number of the last event of the window session the window saw.
    events_seq: Option<u64>,
    /// Counts the instances of the core whose terminals and views the page has: another instance, or the window giving
    /// the core up ([`CoreLink::end`]), ends the waits of [`CoreLink::relinked`].
    epoch: u64,
    /// The local core's program at the last link.
    program: Option<Program>,
    /// The person asked in this window that the core stops (`core_end_all_and_stop`): it is not started again.
    stop_asked: bool,
}

/// The program file a local core was linked with, to tell later whether an upgrade has replaced it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Program {
    path: PathBuf,
    id: Option<FileId>,
    /// The core already ran when the window linked it, and it is older than the file: it runs the replaced program.
    older: bool,
}

impl Program {
    fn replaced(&self) -> bool {
        // A file that is missing is being replaced now.
        self.older || self.id.is_some() && file_id(&self.path) != self.id
    }
}

/// What tells a program file from the one an upgrade puts in its place: a package manager writes a new file and renames
/// it over the old one.
pub(crate) type FileId = (u64, u64, u64, Option<std::time::SystemTime>);

/// The identity of the file at `path`; `None` when there is none.
pub(crate) fn file_id(path: &Path) -> Option<FileId> {
    let m = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt as _;
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0, 0);
    Some((dev, ino, m.len(), m.modified().ok()))
}

/// Whether the process `pid` started before the file at `path` was put there, by the time of the file's last change of
/// name or attributes. Its `/proc/<pid>/exe` would say it outright, but the core is not dumpable, so no other process of
/// the account may read that link. A few seconds are left for the clock's corrections. False when it cannot be told.
#[cfg(target_os = "linux")]
fn started_before(pid: u32, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let started = || -> Option<i64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The 22nd field; the name in parentheses may hold spaces, so the fields are counted after it.
        let ticks: i64 = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()?;
        let boot: i64 = std::fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
        // SAFETY: sysconf takes a plain integer and has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        (hz > 0).then(|| boot + ticks / hz)
    };
    match (started(), std::fs::metadata(path)) {
        (Some(s), Ok(m)) => s + 3 < m.ctime(),
        _ => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn started_before(_pid: u32, _path: &Path) -> bool {
    false
}

/// Holds the start of the local core back while the window's own update replaces its program ([`Shared::hold_local`]).
pub struct LocalHold(Arc<Shared>);

impl Drop for LocalHold {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Which link a terminal or a view was opened on ([`CoreLink::relinked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMark {
    epoch: u64,
    generation: u64,
}

#[cfg(test)]
impl LinkMark {
    pub fn of_test(epoch: u64, generation: u64) -> LinkMark {
        LinkMark { epoch, generation }
    }
}

/// What a link's open gave: the welcome, the window's end, its questions and the core's work mode.
type Opened = (partnerit_link::Welcomed, WindowEnd, partnerit_link::Questions, Option<CoreMode>);

/// The pause before try `attempt` (from 1) to link a core again: 1, 2, 4, 8, 16, then 30 s.
pub fn reconnect_pause(attempt: u32) -> Duration {
    Duration::from_secs(1u64 << attempt.saturating_sub(1).min(5)).min(RECONNECT_MAX)
}

/// Whether another try can fix a failed link's `code`.
pub fn retryable(code: &str) -> bool {
    RETRYABLE.contains(&code)
}

/// Where the window's events go: the page (`crate::page::emit`), or a test's list.
pub type Emit = crate::ssh_link::Emit;

/// Called whenever a link's state, its core's work mode or its login changes, with the core's id.
pub type OnChange = Arc<dyn Fn(&str, Change) + Send + Sync>;

/// See [`Shared::on_waiting`].
pub type OnWaiting = Arc<dyn Fn() + Send + Sync>;

/// The window's key pair and the id made from it, or why there is none.
type Identity = tokio::sync::SetOnce<Result<(WindowKeyPair, String), NoKey>>;

/// Why the window has no key: the code of the links that fail for it, and the error in English.
struct NoKey {
    code: &'static str,
    detail: String,
}

/// How long the key store may take before the window says that it waits for it.
const KEY_STORE_PATIENCE: Duration = Duration::from_secs(1);
/// The code of a link that cannot be made because the window key's entry was read and is no key. Its text advises deleting
/// the entry, so nothing else may get this code.
pub const WINDOW_KEY_UNREADABLE: &str = "window_key_unreadable";
/// The code of a link that cannot be made because the key store is locked, refused or did not work: the key in it, if
/// any, is as good as it was.
pub const WINDOW_KEY_STORE_UNUSABLE: &str = "window_key_store_unusable";

/// What every link of the window shares.
pub struct Shared {
    emit: Emit,
    /// The window's key, set once the key store gave it ([`Shared::ready`]).
    identity: Arc<Identity>,
    places: Places,
    serve_args: Vec<OsString>,
    test_core: Option<TestCore>,
    /// How a WSS link reaches the jumphost's front (TCP; a test hands the connection to its own core).
    dialer: Dialer,
    /// The SSH links: the window's endpoint for `ssh`'s questions.
    ssh: Arc<SshLinks>,
    /// The RDP links: their questions and the window's known RDP certificates.
    rdp: Arc<crate::rdp_link::RdpLinks>,
    on_change: Mutex<Option<OnChange>>,
    /// Called when the commands that wait for approval on a link may have changed ([`CoreLink::waiting_approvals`]).
    on_waiting: Mutex<Option<OnWaiting>>,
    /// The person's switch for the local-browser mode, by registered core (`core_set_web_local`). The link tells its
    /// core on every link (`core_web_local_set`); the local core is told nothing.
    web_local: Mutex<std::collections::HashMap<String, bool>>,
    /// How many updates of this window replace the local core's program now ([`Shared::hold_local`]).
    held: std::sync::atomic::AtomicUsize,
}

/// What changed on a link.
pub enum Change {
    Link,
    /// The payload of the core's `auth` event (its login status).
    Auth(Value),
    /// The core asks for the window's copy of its refresh token (the link question `refresh_token`).
    RefreshTokenAsked { id: String, payload: Value },
}

impl Inner {
    /// Forgets the open questions; the ids of those the page was shown (`core-question`), which it must be told are
    /// withdrawn.
    fn forget_questions(&mut self) -> Vec<String> {
        std::mem::take(&mut self.questions).into_iter().filter(|(_, o)| for_page(&o.question.kind)).map(|(id, _)| id).collect()
    }

    /// The open questions the page is shown, in the form of the event `core-question`.
    fn page_questions(&self) -> Vec<Value> {
        self.questions
            .values()
            .filter(|o| for_page(&o.question.kind))
            .map(|o| {
                // The page counts the time left from the moment it receives a question: a list read again later says what is left now.
                let mut q = shown_question(&o.question);
                partnerit_link::answer::age(&mut q["payload"], o.at.elapsed());
                q
            })
            .collect()
    }
}

/// The events of a core that the window passes to the page as they are. Every other name is refused: the page also
/// listens for events the window makes itself (a question of a link, a core that is not linked, an update, an
/// installation), and those come from the window only. The core's `auth` and `rdp-prompts` events are read by the window
/// (`CoreLink::run`), which tells the page what they mean. The names are the `EVENT` constants of `crates/services` and
/// `partnerit-core`; tests compare them with those constants and with what the page listens for.
pub(crate) const CORE_EVENTS: &[&str] = &[
    "agent_ended",
    "agents",
    "approvals",
    "approvals-ended",
    "console-prompts",
    "display_sessions",
    "incidents",
    "issues_changed",
    "kb_changed",
    partnerit_link::LINK_QUALITY_EVENT,
    "rdp-powershell",
    "registry_host_observed",
    "registry_hosts_merged",
    "registry_system_added",
    "secret-prompts",
    "session-handover-outcome",
    "sessions",
    "sessions-prompts",
    "ssh-prompts",
    "sync",
    "tools-status",
    "user-open-attempt",
    "vnc-prompts",
    "web-download",
    "web-prompts",
    "workspaces-changed",
];

/// The core's command that ends everything it runs and stops it (`partnerit-core/src/requests.rs`).
pub(crate) const END_ALL_AND_STOP: &str = "core_end_all_and_stop";

/// The link question the window answers itself from its copy of the core's refresh token.
const REFRESH_TOKEN_QUESTION: &str = "refresh_token";

/// The link question of a held command (`partnerit-core/src/link_ui.rs`); its payload is the hold as the panel shows it.
const APPROVAL_QUESTION: &str = "approval";

/// The link question of a Microsoft sign-in (`partnerit-core/src/link_ui.rs`).
const ENTRA_QUESTION: &str = "rdp_entra";

/// A question as the page sees it (inside the event's `{core, payload}`).
fn shown_question(q: &Question) -> Value {
    json!({ "id": q.id, "kind": q.kind, "instance": q.core, "session": q.session, "payload": q.payload })
}

/// Whether a question of `kind` is shown to the page as `core-question`.
fn for_page(kind: &str) -> bool {
    queue_of(kind).is_none() && kind != REFRESH_TOKEN_QUESTION
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The directory of the socket of the window's endpoint for `ssh`'s questions: short (a Unix socket's path is limited)
/// and private to the process.
fn ssh_askpass_dir() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("pit-ssh-{}", std::process::id()))
}

/// The directory of one link's local web sessions (profiles, downloads, staged files): a fresh, unpredictable name in
/// the temporary directory, made with mode 0700 and checked for its owner when the first local browser starts
/// (`partnerit_web::local::private_root`, job-qir9). It used to be `partnerit-web-local-<pid>/<core>` in the shared
/// `/tmp`, which another local account could make first. Not `XDG_RUNTIME_DIR` (where `ssh_askpass_dir` puts a
/// socket): a browser profile and its downloads can be large, and that directory is a small memory file system that
/// the desktop session's own sockets need. On Windows the temporary directory is already the user's own.
fn web_local_root() -> PathBuf {
    let base = std::env::temp_dir();
    partnerit_web::local::root_in(&base).unwrap_or_else(|e| {
        // No random source, so no name that another account cannot make first: the empty path, which no directory
        // can be made at, and the local mode refuses to start (`io_error`).
        window_log!("no random name for the local web sessions' directory: {e}");
        PathBuf::new()
    })
}

/// The person's desktop, for the programs of a local core.
fn desktop() -> Option<Box<RawValue>> {
    let mut d = serde_json::Map::new();
    for k in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Some(v) = std::env::var(k).ok().filter(|v| !v.is_empty()) {
            d.insert(k.to_string(), Value::String(v));
        }
    }
    (!d.is_empty()).then(|| serde_json::value::to_raw_value(&Value::Object(d)).expect("serialises"))
}

/// The window's key pair: the workstation's key store for the installed window, memory otherwise. It blocks for as long
/// as the key store does: a Secret Service that asks the person to unlock it answers when they did, and one that hangs
/// never (job-84xe).
fn window_key(iso: Isolation) -> std::io::Result<WindowKeyPair> {
    use partnerit_auth::{KeyringTokenStore, MemoryTokenStore, WindowKeyEntry, WINDOW_KEY_ACCOUNT};
    if iso == Isolation::User {
        return stored_key(&WindowKeyEntry(KeyringTokenStore::new(KEYRING_SERVICE, WINDOW_KEY_ACCOUNT)));
    }
    WindowKeyPair::load_or_create(&WindowKeyEntry(MemoryTokenStore::new()))
}

/// The key of `store`. A desktop without any key store gets a key in memory, which its remote cores must pair with at
/// every start: the window could not be used there otherwise. A store that is there and cannot be read (locked, refused)
/// is an error and no reason for another key (job-6khl): with one, every paired core would refuse the window.
fn stored_key(store: &dyn partnerit_link::WindowKeyStore) -> std::io::Result<WindowKeyPair> {
    match WindowKeyPair::load_or_create(store) {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            window_log!("there is no system key store ({e}); the window key is kept in memory and paired again at the next start");
            WindowKeyPair::load_or_create(&partnerit_auth::WindowKeyEntry(partnerit_auth::MemoryTokenStore::new()))
        }
        key => key,
    }
}

fn identity(key: std::io::Result<WindowKeyPair>) -> Result<(WindowKeyPair, String), NoKey> {
    let key = key.map_err(|e| {
        window_log!("the window key could not be read or made: {e}");
        let code = if e.kind() == std::io::ErrorKind::InvalidData { WINDOW_KEY_UNREADABLE } else { WINDOW_KEY_STORE_UNUSABLE };
        NoKey { code, detail: e.to_string() }
    })?;
    let id = format!("w-{}", &key.public().to_text()[..12]);
    Ok((key, id))
}

impl Shared {
    /// `config_dir`: the window's configuration directory, where it keeps the RDP certificates it accepted. The window
    /// key is read beside the window's start, which used to wait for the key store without a window to be seen; the links
    /// wait for it instead ([`Shared::ready`]).
    pub fn new(emit: Emit, iso: Isolation, test_core: Option<TestCore>, config_dir: &std::path::Path) -> std::io::Result<Arc<Shared>> {
        let key = Arc::new(Identity::new());
        let loaded = key.clone();
        std::thread::Builder::new().name("window-key".into()).spawn(move || {
            let _ = loaded.set(identity(window_key(iso)));
        })?;
        let (places, serve_args) = match &test_core {
            Some(t) => (t.places(), t.serve_args()),
            None => (Places::Account, Vec::new()),
        };
        let ssh = SshLinks::new(emit.clone(), ssh_askpass_dir(), SshLinks::askpass_program());
        let rdp = crate::rdp_link::RdpLinks::new(emit.clone(), config_dir.join(crate::rdp_link::KNOWN_CERTIFICATES));
        Ok(Shared::with(emit, key, places, serve_args, test_core, cores::tcp_dialer(), ssh, rdp))
    }

    #[allow(clippy::too_many_arguments)]
    fn with(emit: Emit, identity: Arc<Identity>, places: Places, serve_args: Vec<OsString>, test_core: Option<TestCore>, dialer: Dialer, ssh: Arc<SshLinks>, rdp: Arc<crate::rdp_link::RdpLinks>) -> Arc<Shared> {
        Arc::new(Shared { emit, identity, places, serve_args, test_core, dialer, ssh, rdp, on_change: Mutex::new(None), on_waiting: Mutex::new(None), web_local: Mutex::default(), held: Default::default() })
    }

    /// The links of a test: its own key and events, WSS cores reached through `dialer`, no local core.
    #[cfg(test)]
    pub fn for_test(emit: Emit, key: WindowKeyPair, dialer: Dialer) -> Arc<Shared> {
        Shared::for_test_waiting(emit, Arc::new(Identity::new_with(Some(identity(Ok(key))))), dialer)
    }

    /// [`Shared::for_test`] with a key that the test's key store gives when it likes.
    #[cfg(test)]
    fn for_test_waiting(emit: Emit, key: Arc<Identity>, dialer: Dialer) -> Arc<Shared> {
        let dir = std::env::temp_dir().join(format!("pit-test-{}", std::process::id()));
        let ssh = SshLinks::new(emit.clone(), dir.join("ssh"), None);
        let rdp = crate::rdp_link::RdpLinks::new(emit.clone(), dir.join(crate::rdp_link::KNOWN_CERTIFICATES));
        Shared::with(emit, key, Places::Dirs { state_dir: dir.join("s"), data_dir: dir.join("d") }, Vec::new(), None, dialer, ssh, rdp)
    }

    /// Keeps the person's switch for the core `core`; the next link tells the core (see [`CoreLink::tell_web_local`]).
    pub fn set_web_local(&self, core: &str, on: bool) {
        lock(&self.web_local).insert(core.to_string(), on);
    }

    /// The person's switch for the core `core` (off until set); `None` for the local core, which has none.
    pub fn web_local(&self, core: &str) -> Option<bool> {
        (core != cores::LOCAL).then(|| lock(&self.web_local).get(core).copied().unwrap_or(false))
    }

    /// `f` is called whenever the commands that wait for approval on a link may have changed.
    pub fn on_waiting(&self, f: OnWaiting) {
        *lock(&self.on_waiting) = Some(f);
    }

    fn waiting_changed(&self) {
        let f = lock(&self.on_waiting).clone();
        if let Some(f) = f {
            f();
        }
    }

    /// Sends an event to the page.
    pub fn emit(&self, event: &str, payload: Value) {
        (self.emit)(event, payload)
    }

    /// Looks for the local core: its program (installed with the window, or the development build's) and a core that
    /// already runs in this window's places (its lock).
    pub fn detect_local(&self) -> LocalCore {
        let installed = crate::sidecar::locate().is_ok();
        let running = self.places.lock_dir().ok().is_some_and(|dir| matches!(probe(&dir), Ok(Holder::Ready { .. } | Holder::Starting { .. })));
        LocalCore { installed, running }
    }

    /// Stops this window's local core gracefully, as `partnerit-core stop` does (its terminals and agents end);
    /// nothing when none runs. Before the Windows installer replaces the core's program (job-q59c, `updates.rs`).
    pub fn stop_local_core(&self) -> Result<(), String> {
        stop_core(&self.places)
    }

    /// Until the returned value is dropped, no local core is started by this window (one that runs is linked as always):
    /// the window's own update replaces the program meanwhile (`updates.rs`).
    pub fn hold_local(self: &Arc<Self>) -> LocalHold {
        self.held.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        LocalHold(self.clone())
    }

    fn is_held(&self) -> bool {
        self.held.load(std::sync::atomic::Ordering::SeqCst) > 0
    }

    /// Waits while a local core would have to be started and the window's update holds that back.
    async fn local_start_allowed(&self) {
        while self.is_held() && self.places.lock_dir().ok().is_some_and(|d| matches!(probe(&d), Ok(Holder::None))) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Waits until the window key is there; its reason ([`WINDOW_KEY_UNREADABLE`], [`WINDOW_KEY_STORE_UNUSABLE`]) when there
    /// is none. Everything that opens a link waits here first; what runs on an open link has the key.
    pub async fn ready(&self) -> Result<(), PageError> {
        match self.identity.wait().await {
            Ok(_) => Ok(()),
            Err(NoKey { code, detail }) => Err(PageError { code: (*code).into(), data: json!({ "detail": detail }) }),
        }
    }

    fn own(&self) -> &(WindowKeyPair, String) {
        self.identity.get().and_then(|i| i.as_ref().ok()).expect("a link is opened after `Shared::ready`")
    }

    /// The window's hello to a remote core: no desktop (a remote core gives its programs display sessions), no session
    /// to resume (pairing).
    pub fn remote_hello(&self) -> WindowHello<'_> {
        self.remote_hello_resuming(None)
    }

    fn remote_hello_resuming<'a>(&'a self, resume: Option<&'a Resume>) -> WindowHello<'a> {
        let (key, id) = self.own();
        WindowHello { id, key, resume, desktop: None }
    }

    /// How a WSS link reaches the jumphost.
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// The SSH links: the questions of `ssh` the page answers.
    pub fn ssh(&self) -> &Arc<SshLinks> {
        &self.ssh
    }

    /// One link to the core `core` over SSH, as the window makes it: `again` after a break (it never pairs).
    pub async fn link_ssh(&self, core: &str, ssh: &partnerit_link::process::Ssh, resume: Option<&Resume>, again: bool) -> Result<(partnerit_link::Welcomed, WindowEnd, partnerit_link::Questions), partnerit_link::HandshakeError> {
        self.ssh.link(core, ssh, &self.remote_hello_resuming(resume), Options::default(), again).await
    }

    /// The RDP links: the window's own RDP questions the page answers.
    pub fn rdp(&self) -> &Arc<crate::rdp_link::RdpLinks> {
        &self.rdp
    }

    /// One link to the core `core` over RDP; `how` says whether it may start the core and pair.
    pub async fn link_rdp(&self, core: &str, target: &crate::rdp_link::RdpTarget, resume: Option<&Resume>, how: crate::rdp_link::LinkAs) -> Result<(partnerit_link::Welcomed, WindowEnd, partnerit_link::Questions), partnerit_link::HandshakeError> {
        self.rdp.link(core, target, &self.remote_hello_resuming(resume), Options::default(), how).await
    }

    /// The core of a development build or of the self-test, when this window has one.
    pub fn test_core(&self) -> Option<&TestCore> {
        self.test_core.as_ref()
    }

    /// The window's key pair: the single sign-on signs every delegation with it (`sso.rs`).
    pub fn key(&self) -> &WindowKeyPair {
        &self.own().0
    }

    /// The window's public key as the authorization request carries it (`window_key`: the 32 bytes in URL-safe base64
    /// without padding).
    pub fn window_key_text(&self) -> String {
        self.key().public().to_text()
    }

    pub fn on_change(&self, f: OnChange) {
        *lock(&self.on_change) = Some(f);
    }

    fn changed(&self, core: &str, c: Change) {
        let f = lock(&self.on_change).clone();
        if let Some(f) = f {
            f(core, c);
        }
    }

    /// Waits until no core holds the lock of this window's places.
    async fn wait_stopped(&self) -> Result<(), String> {
        let dir = self.places.lock_dir().map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + STOP_TIME_LIMIT;
        loop {
            match probe(&dir) {
                Ok(Holder::None) => return Ok(()),
                Ok(_) if tokio::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
                Ok(_) => return Err(format!("the core did not stop within {STOP_TIME_LIMIT:?}")),
                Err(e) => return Err(e.to_string()),
            }
        }
    }
}

/// The window's link to one core of its list.
pub struct CoreLink {
    /// The core's id on the list of cores.
    core: String,
    /// Where the next link goes. A change of the entry's forwarding settings replaces it ([`CoreLink::set_endpoint`]);
    /// the link that is up keeps what it was made with.
    endpoint: Mutex<Endpoint>,
    shared: Arc<Shared>,
    inner: Mutex<Inner>,
    /// Woken at every change of the link's state (the page's commands that wait for the link, [`CoreLink::call`]).
    state_changed: tokio::sync::Notify,
    /// Ends the pause of a reconnect ("Try again" while the window is linking again).
    retry_now: tokio::sync::Notify,
    /// The browsers of this core's local web sessions, which run on this computer (`partnerit_web::local`): the core
    /// asks with the window's own question `web_browser`, never shown to the page.
    web: Arc<partnerit_web::local::host::WindowHost>,
}

impl Drop for CoreLink {
    fn drop(&mut self) {
        self.web.close_all();
    }
}

impl CoreLink {
    /// The link to the core `core` of the list, reached at `endpoint`; nothing is linked before [`CoreLink::connect`].
    pub fn new(core: &str, endpoint: Endpoint, shared: Arc<Shared>) -> Arc<CoreLink> {
        let root = web_local_root();
        let web = partnerit_web::local::host::WindowHost::new(partnerit_web::local::LocalOptions::new(root));
        Arc::new(CoreLink { core: core.to_string(), endpoint: Mutex::new(endpoint), shared, inner: Mutex::default(), state_changed: tokio::sync::Notify::new(), retry_now: tokio::sync::Notify::new(), web })
    }

    /// The browsers of this core's local web sessions.
    pub fn web_host(&self) -> &Arc<partnerit_web::local::host::WindowHost> {
        &self.web
    }

    /// The core's id on the list of cores.
    pub fn core_id(&self) -> &str {
        &self.core
    }

    pub fn endpoint(&self) -> Endpoint {
        lock(&self.endpoint).clone()
    }

    /// Where the next link of this core goes: for a change of the entry's settings that does not end the link that is
    /// up (`core_set_forwarding`). The reconnect after a break uses it too.
    pub fn set_endpoint(&self, endpoint: Endpoint) {
        *lock(&self.endpoint) = endpoint;
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Sends an event of this core to the page: `{core, payload}`.
    pub fn emit(&self, event: &str, payload: Value) {
        self.shared.emit(event, json!({ "core": self.core, "payload": payload }));
    }

    fn changed(&self, c: Change) {
        self.shared.changed(&self.core, c);
    }

    /// Ends the current link (the core goes on) and forgets its questions; the window session, the instance and the
    /// page's terminals and views stay for the next [`CoreLink::connect`] (the person's "Try again", a new server).
    pub fn reset(&self) {
        self.close_link(false);
    }

    /// Gives the core up: ends the link for good (the core goes on). Terminals and views of the page on it end.
    pub fn end(&self) {
        self.close_link(true);
    }

    fn close_link(&self, for_good: bool) {
        let (end, withdrawn) = {
            let mut inner = lock(&self.inner);
            // A task of the ended link changes nothing from now on (see `linked`).
            inner.generation += 1;
            let withdrawn = inner.forget_questions();
            inner.mode = None;
            inner.state = Some(LinkState::None);
            if for_good {
                inner.epoch += 1;
                inner.resume = None;
                inner.instance = None;
                inner.events_seq = None;
                inner.wanted = None;
            }
            (inner.end.take(), withdrawn)
        };
        if let Some(end) = end {
            end.close();
        }
        self.withdraw(withdrawn);
        self.shared.rdp().prompts().forget_core(&self.core);
        // The page's commands waiting for a link (`end_when_linked`) see the new state now, not at their deadline.
        self.state_changed.notify_waiters();
        self.retry_now.notify_waiters();
        self.changed(Change::Link);
    }

    /// The commands that wait for approval on this core's link, without their text (`approval_notice`).
    pub fn waiting_approvals(&self) -> Vec<crate::approval_notice::decide::Waiting> {
        let inner = lock(&self.inner);
        // The questions of a link the window ended are forgotten only with the next one.
        if inner.end.is_none() {
            return Vec::new();
        }
        let holds = inner.questions.values().map(|o| &o.question).filter(|q| q.kind == APPROVAL_QUESTION);
        holds.filter_map(|q| crate::approval_notice::decide::Waiting::read(&self.core, inner.instance.as_deref().unwrap_or_default(), &serde_json::from_str(q.payload.get()).ok()?)).collect()
    }

    /// Tells the page that questions it was shown are gone with their link, and the notifications that its held commands
    /// are.
    fn withdraw(&self, ids: Vec<String>) {
        self.shared.waiting_changed();
        for id in ids {
            self.emit("core-question-withdrawn", json!({ "id": id }));
        }
    }

    /// The open questions of the link that the page is shown, in the form of `core-question`'s payload.
    pub fn open_questions(&self) -> Vec<Value> {
        lock(&self.inner).page_questions()
    }

    pub fn state(&self) -> LinkState {
        lock(&self.inner).state.clone().unwrap_or(LinkState::None)
    }

    /// Whether the link is up.
    pub fn is_linked(&self) -> bool {
        matches!(self.state(), LinkState::Linked { .. })
    }

    /// The core's work mode as it reported it at the last link.
    pub fn core_mode(&self) -> Option<CoreMode> {
        lock(&self.inner).mode.clone()
    }

    fn set_state(&self, state: LinkState) {
        if let LinkState::Failed { code, detail, reconnect, .. } = &state {
            match reconnect {
                // The tries after the first are logged by the loop that makes them (`reconnect`).
                Some(r) if r.attempt == 1 => window_log!("no link to the core {}: {code} ({detail}); linking again in {} s", self.core, r.retry_in_s),
                Some(_) => {}
                None => window_log!("no link to the core {}: {code} ({detail})", self.core),
            }
        }
        lock(&self.inner).state = Some(state);
        self.state_changed.notify_waiters();
        self.changed(Change::Link);
    }

    /// The window's end of the current link (the login view's proxy opens its relays on it; the single sign-on calls
    /// the delegating and the target core over their links).
    pub fn link_end(&self) -> Result<WindowEnd, PageError> {
        self.end_now()
    }

    /// Breaks the link as a transport failure would (the self-test's gap): the window links the core again by itself.
    #[cfg(feature = "ui-selftest")]
    pub fn break_link(&self) {
        if let Ok(end) = self.end_now() {
            end.close();
        }
    }

    fn end_now(&self) -> Result<WindowEnd, PageError> {
        lock(&self.inner).end.clone().filter(|e| !e.is_closed()).ok_or_else(|| PageError::new("core_not_linked"))
    }

    /// One command of the core (`ui.call`). While the window is still connecting it waits for the link
    /// ([`Self::end_when_linked`]).
    pub async fn call(&self, command: &str, args: &RawValue) -> Result<Box<RawValue>, PageError> {
        let end = self.end_when_linked().await?;
        let stops = command == END_ALL_AND_STOP;
        if stops {
            // Before the call: the core's `core_stopping` can come before its answer is read.
            lock(&self.inner).stop_asked = true;
        }
        let answer = end.call(command, args).await;
        if stops && answer.is_err() {
            lock(&self.inner).stop_asked = false;
        }
        Ok(answer?)
    }

    /// Whether the local core runs a program that is no longer the one on disk: an upgrade replaced it, and the core
    /// stops soon to make room for the new one (see the module). Always false for a core on another computer.
    pub fn program_replaced(&self) -> bool {
        self.endpoint() == Endpoint::Local && lock(&self.inner).program.clone().is_some_and(|p| p.replaced())
    }

    /// The link's end, waiting (at most [`CONNECTING_WAIT`]) while the window is connecting. The page reads its first
    /// state from the core as soon as it loads (`App.vue`), which can come before the link is up, above all when the
    /// core first changes its work mode and starts again; a refusal then left the page on its error screen for good
    /// (job-4lj.84). `core_not_linked` at once when nothing is connecting (no work mode or no address, or the connect
    /// failed or the link ended).
    /// While a broken link is being linked again it waits at most [`RECONNECTING_WAIT`].
    async fn end_when_linked(&self) -> Result<WindowEnd, PageError> {
        let mut start = tokio::time::Instant::now();
        loop {
            // Registered before the state is read, so a change in between still wakes this wait.
            let changed = self.state_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Ok(end) = self.end_now() {
                return Ok(end);
            }
            let deadline = match self.state() {
                LinkState::Connecting { waiting_for: Some(_) } => {
                    // A person has to act first, for as long as that takes; the time for connecting starts after it.
                    changed.await;
                    start = tokio::time::Instant::now();
                    continue;
                }
                LinkState::Connecting { waiting_for: None } => start + CONNECTING_WAIT,
                s if s.reconnecting() => start + RECONNECTING_WAIT,
                _ => return self.end_now(),
            };
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return self.end_now();
            }
        }
    }

    /// The mark of the current link: a terminal or a view opened on it, or a task begun on it (single sign-on), which
    /// changes nothing once the mark has changed.
    pub fn current_mark(&self) -> LinkMark {
        let inner = lock(&self.inner);
        LinkMark { epoch: inner.epoch, generation: inner.generation }
    }

    /// Waits for a link to the same core instance newer than `mark`'s, after `mark`'s link broke: its mark, or `None`
    /// when the window gave the core up (another instance of it, a failure no retry fixes, the core taken over by
    /// another window, or the core ended or removed from the list).
    pub async fn relinked(&self, mark: LinkMark) -> Option<LinkMark> {
        loop {
            let changed = self.state_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let inner = lock(&self.inner);
                if inner.epoch != mark.epoch {
                    return None;
                }
                match inner.state.as_ref().unwrap_or(&LinkState::None) {
                    LinkState::Linked { .. } if inner.generation > mark.generation && inner.end.as_ref().is_some_and(|e| !e.is_closed()) => {
                        return Some(LinkMark { epoch: inner.epoch, generation: inner.generation });
                    }
                    LinkState::Linked { .. } | LinkState::Connecting { .. } => {}
                    s if s.reconnecting() => {}
                    _ => return None,
                }
            }
            changed.await;
        }
    }

    /// Links the core again now, when the window is waiting to; whether it was.
    pub fn reconnect_now(&self) -> bool {
        if !self.state().reconnecting() {
            return false;
        }
        self.retry_now.notify_waiters();
        true
    }

    /// One command of the core with JSON arguments, its result as JSON.
    pub async fn call_json(&self, command: &str, args: Value) -> Result<Value, PageError> {
        let raw = self.call(command, &serde_json::value::to_raw_value(&args).expect("serialises")).await?;
        serde_json::from_str(raw.get()).map_err(|_| PageError::new("parse_error"))
    }

    /// Attaches a terminal of the core (`terminal.attach`), its paint with [`TERMINAL_HISTORY`] rows of history: the
    /// mark of the link and the stream.
    pub async fn attach(&self, terminal: &str) -> Result<(LinkMark, partnerit_link::ByteStream), PageError> {
        let params = serde_json::value::to_raw_value(&json!({ "terminal": terminal, "history": TERMINAL_HISTORY })).expect("serialises");
        let mark = self.current_mark();
        let end = self.end_now()?;
        Ok((mark, end.attach(&params).await?.1))
    }

    /// Opens a desktop view of the core (`view.open {session, kind}`): the mark of the link, the core's result and the
    /// view's frame stream.
    pub async fn view(&self, session: &str, kind: &str) -> Result<(LinkMark, Box<RawValue>, partnerit_link::WindowView), PageError> {
        let params = serde_json::value::to_raw_value(&json!({ "session": session, "kind": kind })).expect("serialises");
        let mark = self.current_mark();
        let end = self.end_now()?;
        let (result, view) = end.view(&params).await?;
        Ok((mark, result, view))
    }

    /// Links the core in the mode the window wants: attaches to it or starts it, links it (pairing by itself), puts the
    /// local core in that mode when its setting is the user file's to change, and starts passing its events and
    /// questions.
    pub async fn connect(self: &Arc<Self>, wanted: Wanted) {
        let generation = {
            let mut inner = lock(&self.inner);
            inner.wanted = Some(wanted.clone());
            inner.generation
        };
        self.set_state(LinkState::connecting());
        if tokio::time::timeout(KEY_STORE_PATIENCE, self.shared.identity.wait()).await.is_err() {
            window_log!("the core {}: waiting for the system key store, which has not given the window key yet", self.core);
            self.set_state_of(generation, LinkState::Connecting { waiting_for: Some(WaitingFor::KeyStore) });
            self.shared.identity.wait().await;
            if !self.set_state_of(generation, LinkState::connecting()) {
                return;
            }
        }
        if let Err(e) = self.shared.ready().await {
            self.set_state_of(generation, LinkState::failed(e.code, e.data["detail"].as_str().unwrap_or_default()));
            return;
        }
        match self.open(&wanted, false).await {
            Ok(opened) => self.take(generation, opened).await,
            Err((code, detail)) => {
                self.set_state_of(generation, LinkState::failed(code, detail));
            }
        }
    }

    /// Opens a link to the core. `again`: the window links a core it was linked to before, after the link broke:
    /// it does not pair, and it does not change the core's work mode.
    async fn open(self: &Arc<Self>, wanted: &Wanted, again: bool) -> Result<Opened, (String, String)> {
        match self.endpoint() {
            Endpoint::Local => self.open_local(wanted, again).await,
            Endpoint::Wss { target, authority } => self.open_wss(wanted, &target, &authority).await,
            Endpoint::Ssh { destination, options, forward_agent, x11 } => self.open_ssh(wanted, &partnerit_link::process::Ssh { destination, options, forward_agent, x11 }, again).await,
            Endpoint::Rdp { target } => self.open_rdp(wanted, &target, again).await,
        }
    }

    /// Takes an opened link unless the window ended the link (or linked again) since `generation`.
    async fn take(self: &Arc<Self>, generation: u64, (welcomed, end, questions, mode): Opened) {
        if lock(&self.inner).generation != generation {
            end.close();
            return;
        }
        self.linked(welcomed, end, questions, mode).await;
    }

    /// Links a remote core over WSS with the pinned authority, and uses it only when its work mode is the window's.
    async fn open_wss(self: &Arc<Self>, wanted: &Wanted, target: &Target, authority: &[u8]) -> Result<Opened, (String, String)> {
        let resume = lock(&self.inner).resume.clone();
        let linked = cores::link_wss(&self.shared.dialer, target, authority, &self.shared.remote_hello_resuming(resume.as_ref())).await.map_err(|e| (e.code().to_string(), e.to_string()))?;
        self.remote_opened(wanted, linked).await
    }

    /// Links a remote core over SSH (pairing over the login the first time), and uses it only when its work mode is
    /// the window's. `again`: the link after a break, which never pairs.
    async fn open_ssh(self: &Arc<Self>, wanted: &Wanted, ssh: &partnerit_link::process::Ssh, again: bool) -> Result<Opened, (String, String)> {
        let resume = lock(&self.inner).resume.clone();
        let linked = self.shared.link_ssh(&self.core, ssh, resume.as_ref(), again).await.map_err(|e| (e.code().to_string(), e.to_string()))?;
        self.remote_opened(wanted, linked).await
    }

    /// Links a core on a Windows computer over RDP (pairing inside the RDP connection the first time), and uses it only
    /// when its work mode is the window's. `again`: the link after a break, which never pairs.
    async fn open_rdp(self: &Arc<Self>, wanted: &Wanted, target: &crate::rdp_link::RdpTarget, again: bool) -> Result<Opened, (String, String)> {
        let resume = lock(&self.inner).resume.clone();
        let linked = self.shared.link_rdp(&self.core, target, resume.as_ref(), if again { crate::rdp_link::LinkAs::Again } else { crate::rdp_link::LinkAs::First }).await.map_err(|e| (e.code().to_string(), e.to_string()))?;
        self.remote_opened(wanted, linked).await
    }

    /// A remote core's link, kept when the core's work mode is the window's.
    async fn remote_opened(&self, wanted: &Wanted, (welcomed, end, questions): (partnerit_link::Welcomed, WindowEnd, partnerit_link::Questions)) -> Result<Opened, (String, String)> {
        let mode = match end.call(crate::app_state::CORE_WORK_MODE, &RawValue::from_string("null".into()).expect("valid")).await {
            Ok(raw) => serde_json::from_str::<CoreMode>(raw.get()).ok(),
            Err(_) => None,
        };
        if let Err((code, detail)) = remote_mode_allowed(mode.as_ref(), wanted) {
            end.close();
            return Err((code.into(), detail));
        }
        Ok((welcomed, end, questions, mode))
    }

    /// Sets the state unless the window ended the link since `generation`; whether it did.
    fn set_state_of(&self, generation: u64, state: LinkState) -> bool {
        if lock(&self.inner).generation == generation {
            self.set_state(state);
            return true;
        }
        false
    }

    /// Links the local core (attach or start), in the work mode the window wants.
    async fn open_local(self: &Arc<Self>, wanted: &Wanted, again: bool) -> Result<Opened, (String, String)> {
        let failed = |code: &str, detail: String| (code.to_string(), detail);
        let shared = &self.shared;
        let program = crate::sidecar::locate().map_err(|e| failed("core_missing", e.code.to_string()))?;
        // Twice at most: a core in the other mode is changed and stops, and the second start is in the wanted mode.
        for attempt in 0..2 {
            shared.local_start_allowed().await;
            // Read before the start: a file replaced in between is then seen as replaced, never the other way round.
            let id = file_id(&program);
            let attached = partnerit_link::attach_or_start(&program, &shared.places, &shared.serve_args, START_TIME_LIMIT).await.map_err(|e| failed("core_not_started", e.to_string()))?;
            let desktop = desktop();
            let resume = lock(&self.inner).resume.clone();
            let hello = WindowHello { desktop: desktop.as_deref(), ..shared.remote_hello_resuming(resume.as_ref()) };
            let linked = if again {
                // A key revoked while the link was down stays revoked: linking again never pairs.
                partnerit_link::link_local_paired_only(&attached.socket, &hello, Options::default()).await
            } else {
                partnerit_link::link_local(&attached.socket, &attached.pairing_dir, &hello, Options::default()).await
            };
            let (welcomed, end, questions) = linked.map_err(|e| failed(e.code(), e.to_string()))?;
            let mode = match end.call(crate::app_state::CORE_WORK_MODE, &RawValue::from_string("null".into()).expect("valid")).await {
                Ok(raw) => serde_json::from_str::<CoreMode>(raw.get()).ok(),
                Err(e) => {
                    window_log!("the core did not report its work mode: {}", PageError::from(e).code);
                    None
                }
            };
            if let Some(m) = &mode {
                if !m.matches(wanted) && again {
                    // Linking again changes nothing of the core; the person's "Try again" links it from the start.
                    end.close();
                    return Err(failed("core_other_mode", "the core works in another work mode than the window".into()));
                }
                if !m.matches(wanted) && m.changeable && attempt == 0 {
                    let change = crate::app_state::mode_change(wanted.server.as_deref(), wanted.key_store);
                    match end.call(crate::app_state::CORE_WORK_MODE_SET, &serde_json::value::to_raw_value(&change).expect("serialises")).await {
                        Ok(_) => {
                            window_log!("the core (pid {}) takes the work mode the window wants; it stops and starts again", attached.pid);
                            end.close();
                            shared.wait_stopped().await.map_err(|e| failed("core_not_stopped", e))?;
                            // The core that stopped took its window session with it.
                            lock(&self.inner).resume = None;
                            continue;
                        }
                        Err(e) => window_log!("the core did not take the work mode: {}", PageError::from(e).code),
                    }
                }
            }
            lock(&self.inner).program = Some(Program { older: !attached.started && started_before(attached.pid, &program), path: program, id });
            return Ok((welcomed, end, questions, mode));
        }
        Err(failed("core_not_started", "the core did not start in the wanted work mode".into()))
    }

    /// Takes a new link: its session, its events, its questions, its end.
    async fn linked(self: &Arc<Self>, welcomed: partnerit_link::Welcomed, end: WindowEnd, mut questions: partnerit_link::Questions, mode: Option<CoreMode>) {
        let core = welcomed.core.clone();
        let (generation, withdrawn, resumed, relinked, since) = {
            let mut inner = lock(&self.inner);
            inner.generation += 1;
            inner.stop_asked = false;
            inner.end = Some(end.clone());
            inner.mode = mode.clone();
            // The local web sessions' browsers keep running across a break: their DevTools streams open again.
            self.web.link_up(end.clone());
            let resumed = inner.resume.as_ref().is_some_and(|r| r.session == welcomed.window_session);
            let relinked = inner.instance.is_some();
            if relinked && inner.instance.as_deref() != Some(core.instance.as_str()) {
                // Another instance of the core (it was started again): the page's terminals and views are not there.
                inner.epoch += 1;
            }
            inner.instance = Some(core.instance.clone());
            inner.resume = Some(Resume { session: welcomed.window_session.clone(), token: welcomed.resume_token.clone() });
            let since = if resumed { inner.events_seq } else { None };
            inner.events_seq = None;
            (inner.generation, inner.forget_questions(), resumed, relinked, since)
        };
        self.withdraw(withdrawn);
        // The login status of a core in the server mode, before the page is told about the link.
        if mode.as_ref().is_some_and(|m| m.mode == "server") {
            match self.call_json("auth.status", Value::Null).await {
                Ok(status) => self.changed(Change::Auth(status)),
                Err(e) => window_log!("the login status of the core {} could not be read: {}", self.core, e.code),
            }
        }
        match end.subscribe_since(since).await {
            Ok(mut events) => {
                self.saw_event(generation, events.seq);
                let me = Arc::downgrade(self);
                tauri::async_runtime::spawn(async move {
                    let mut unknown = std::collections::BTreeSet::new();
                    while let Some(item) = events.recv().await {
                        let Some(me) = me.upgrade() else { return };
                        match item {
                            partnerit_link::EventItem::Event { seq, name, payload } => {
                                me.saw_event(generation, seq);
                                let payload = serde_json::from_str(payload.get()).unwrap_or(Value::Null);
                                if name == crate::app_state::AUTH_EVENT {
                                    me.changed(Change::Auth(payload));
                                } else if name == crate::rdp_link::PROMPTS_EVENT {
                                    // The page keeps one RDP question list per core: the window's own questions of
                                    // this core go with the core's (`rdp_link::RdpPrompts`).
                                    me.shared.rdp().prompts().core_event(&me.core, &payload);
                                } else if CORE_EVENTS.contains(&name.as_str()) {
                                    me.emit(&name, payload);
                                } else {
                                    // One line per name and link: the core decides how many it sends.
                                    if unknown.len() < 16 && unknown.insert(name.clone()) {
                                        window_log!("an event of the core {} is not passed to the page: {:?}", me.core, name.chars().take(64).collect::<String>());
                                    }
                                }
                            }
                            // The window read too slowly, or the core emitted events while the link was down: the page
                            // loads this core's state again.
                            partnerit_link::EventItem::Missed { seq } => {
                                me.saw_event(generation, seq);
                                me.emit("core-events-missed", json!({ "seq": seq }));
                            }
                            partnerit_link::EventItem::Closed(_) => return,
                        }
                    }
                });
            }
            Err(e) => window_log!("the events of the core {} could not be subscribed: {}", self.core, PageError::from(e).code),
        }
        if relinked && !resumed {
            // A new window session: the events of the old one are gone, so the page loads this core's state again.
            self.emit("core-events-missed", json!({ "seq": null }));
        }
        self.tell_web_local(&end).await;
        // What the core refused while no window was attached, for the page to show.
        match end.call("core_refused_steps", &RawValue::from_string("null".into()).expect("valid")).await {
            Ok(raw) => {
                let steps = serde_json::from_str::<Value>(raw.get()).unwrap_or(Value::Null);
                if steps.get("steps").and_then(Value::as_array).is_some_and(|s| !s.is_empty()) {
                    self.emit("core-refused-steps", steps);
                }
            }
            Err(e) => window_log!("the refused steps of the core {} could not be read: {}", self.core, PageError::from(e).code),
        }
        let me = Arc::downgrade(self);
        tauri::async_runtime::spawn(async move {
            while let Some(event) = questions.recv().await {
                let Some(me) = me.upgrade() else { return };
                me.on_question(generation, event);
            }
        });
        let me = Arc::downgrade(self);
        let watched = end.clone();
        tauri::async_runtime::spawn(async move {
            watched.closed().await;
            let Some(me) = me.upgrade() else { return };
            me.on_link_end(generation, &watched);
        });
        // The link was asked to forward X11 (the entry's setting): did a display arrive?
        let x11 = match self.endpoint() {
            Endpoint::Ssh { x11, .. } if x11.forwards() => Some(if welcomed.x11 { X11State::Forwarded } else { X11State::NoDisplay }),
            _ => None,
        };
        if x11 == Some(X11State::NoDisplay) {
            // `trust`: `untrusted` needs the SECURITY extension in the person's X server, `trusted` does not. The page
            // shows its own text (`cores.x11.noDisplay`).
            let trust = match self.endpoint() {
                Endpoint::Ssh { x11: partnerit_link::process::X11Mode::Trusted, .. } => "trusted",
                _ => "untrusted",
            };
            self.emit("core-x11-notice", json!({ "kind": "no_display", "trust": trust }));
        }
        let other_build = core.other_build();
        if other_build {
            window_log!("the core {} is another build of version {}: core {}, window {}", self.core, core.version, core.build.as_deref().unwrap_or("-"), partnerit_link::BUILD.unwrap_or("not stamped"));
        }
        self.set_state(LinkState::Linked {
            instance: core.instance,
            host: core.host,
            account: core.account,
            outlives_logout: welcomed.outlives_logout,
            paired: welcomed.paired,
            key_changes: welcomed.key_changes.len(),
            resumed,
            x11,
            version: core.version,
            protocol: core.protocol,
            min_protocol: core.min_protocol,
            capabilities: core.capabilities,
            other_build,
        });
    }

    /// Tells the core the person's switch for the local-browser mode of this core (`core_web_local_set`): on every
    /// link, and at once when the switch changes while linked (`PROTOCOL.md` section 5.9). A core the window holds no
    /// choice for (the local core) is told nothing, so its own `web_local` setting stays.
    async fn tell_web_local(&self, end: &WindowEnd) {
        let Some(on) = self.shared.web_local(&self.core) else { return };
        let args = serde_json::value::to_raw_value(&json!({ "core": self.core, "web_local": on })).expect("serialises");
        if let Err(e) = end.call(WEB_LOCAL_SET, &args).await {
            window_log!("the core {} could not be told the local-browser switch: {}", self.core, PageError::from(e).code);
        }
    }

    /// The switch changed: tells the core when the link is up (a link that is not up tells it when it comes up).
    pub fn web_local_changed(self: &Arc<Self>) {
        let Ok(end) = self.link_end() else { return };
        let me = self.clone();
        tauri::async_runtime::spawn(async move { me.tell_web_local(&end).await });
    }

    /// Notes the number of the last event of the link of `generation` the window saw.
    fn saw_event(&self, generation: u64, seq: u64) {
        let mut inner = lock(&self.inner);
        if inner.generation == generation {
            inner.events_seq = Some(seq);
        }
    }

    /// The link of `generation` ended. When it was the current one: taken over by another window, the window stops
    /// there; a revoked key too; otherwise the link broke and the window links the core again.
    fn on_link_end(self: &Arc<Self>, generation: u64, end: &WindowEnd) {
        let closing = end.closing();
        let replaced = self.program_replaced() || (self.endpoint() == Endpoint::Local && self.shared.is_held());
        let upgraded = closing.as_ref().is_some_and(|c| c.reason == "core_stopping" && c.data["restart"] == "upgrade");
        let (current, stop_asked, withdrawn) = {
            let mut inner = lock(&self.inner);
            let current = inner.generation == generation;
            let mut withdrawn = Vec::new();
            if current {
                inner.end = None;
                withdrawn = inner.forget_questions();
                if closing.as_ref().is_some_and(|c| matches!(c.reason.as_str(), "taken_over" | "core_stopping")) {
                    // This window gave the core up: a later link opens a new session and takes the core back.
                    inner.resume = None;
                }
            }
            (current, inner.stop_asked, withdrawn)
        };
        self.withdraw(withdrawn);
        if !current {
            return;
        }
        self.shared.rdp().prompts().link_lost(&self.core);
        match closing {
            Some(c) if c.reason == "taken_over" => {
                self.set_state(LinkState::taken_over(&c.data));
            }
            Some(c) if c.reason == "core_stopping" && (replaced || upgraded) && !stop_asked => {
                let me = self.clone();
                let local = self.endpoint() == Endpoint::Local;
                tauri::async_runtime::spawn(async move { me.reconnect(generation, local).await });
            }
            Some(c) if c.reason == "core_stopping" => {
                self.set_state(LinkState::failed("core_link_stopped", "the core stopped"));
            }
            Some(c) if c.reason == "window_key_revoked" => {
                self.set_state(LinkState::failed("window_key_not_accepted", "this window's key was revoked on the core; pair the window again"));
            }
            _ => {
                let me = self.clone();
                tauri::async_runtime::spawn(async move { me.reconnect(generation, false).await });
            }
        }
    }

    /// Links the core again after the link of `generation` broke: after 1, 2, 4 … 30 s, until it is linked, a failure
    /// no retry fixes, or the window ended the link (or linked it itself). `stopping`: the local core is on its way out
    /// after an upgrade; the first try waits until it has ended, so it meets the new core and not the old one.
    async fn reconnect(self: Arc<Self>, generation: u64, stopping: bool) {
        let wanted = lock(&self.inner).wanted.clone();
        let Some(wanted) = wanted else {
            self.set_state_of(generation, LinkState::failed("core_link_lost", "the link to the core ended"));
            return;
        };
        let mut detail = "the link to the core ended".to_string();
        for attempt in 1u32.. {
            let pause = reconnect_pause(attempt);
            let state = LinkState::Failed { code: "core_link_lost".into(), detail: detail.clone(), reconnect: Some(Reconnect { attempt, retry_in_s: pause.as_secs() }), taken_over: None, update: None };
            if !self.set_state_of(generation, state) {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(pause) => {}
                _ = self.retry_now.notified() => {}
            }
            // The self-test holds the next link for a time to make a gap (`selftest_link_gap`).
            #[cfg(feature = "ui-selftest")]
            crate::selftest_tools::hold_reconnect().await;
            if stopping && attempt == 1 {
                // A core that does not end in time is met by the tries that follow.
                let _ = self.shared.wait_stopped().await;
            }
            if lock(&self.inner).generation != generation {
                return;
            }
            match self.open(&wanted, true).await {
                Ok(opened) => return self.take(generation, opened).await,
                Err((code, d)) if !retryable(&code) => {
                    self.set_state_of(generation, LinkState::failed(code, d));
                    return;
                }
                Err((code, d)) => {
                    // A computer that stays away is tried every 30 s: after the first tries, every 20th is kept.
                    if attempt <= 5 || attempt % 20 == 0 {
                        window_log!("no link to the core {} at try {attempt}: {code} ({d})", self.core);
                    }
                    detail = d;
                }
            }
        }
    }

    fn on_question(&self, generation: u64, event: QuestionEvent) {
        let mut inner = lock(&self.inner);
        if inner.generation != generation {
            return;
        }
        match event {
            QuestionEvent::Asked(q) => {
                if let Some(end) = inner.end.clone() {
                    if self.web.on_question(&end, &q) {
                        return;
                    }
                }
                let item = serde_json::from_str::<Value>(q.payload.get()).ok().and_then(|p| p.get("id").cloned());
                let shown = for_page(&q.kind).then(|| shown_question(&q));
                let approval = q.kind == APPROVAL_QUESTION;
                let token_asked = (q.kind == REFRESH_TOKEN_QUESTION).then(|| Change::RefreshTokenAsked { id: q.id.clone(), payload: serde_json::from_str(q.payload.get()).unwrap_or(Value::Null) });
                inner.questions.insert(q.id.clone(), Open { question: q, item, at: std::time::Instant::now() });
                drop(inner);
                if approval {
                    self.shared.waiting_changed();
                }
                if let Some(shown) = shown {
                    self.emit("core-question", shown);
                }
                if let Some(asked) = token_asked {
                    self.changed(asked);
                }
            }
            QuestionEvent::Withdrawn { id } => {
                let gone = inner.questions.remove(&id);
                drop(inner);
                if gone.as_ref().is_some_and(|o| o.question.kind == APPROVAL_QUESTION) {
                    self.shared.waiting_changed();
                }
                if gone.is_some_and(|o| for_page(&o.question.kind)) {
                    self.emit("core-question-withdrawn", json!({ "id": id }));
                }
            }
        }
    }

    /// The link question of `queue` whose payload has the id `item`, waiting a moment for it to arrive.
    async fn find(&self, queue: &str, item: &Value) -> Option<String> {
        let deadline = tokio::time::Instant::now() + QUESTION_WAIT;
        loop {
            let found = lock(&self.inner)
                .questions
                .iter()
                .find(|(_, o)| queue_of(&o.question.kind) == Some(queue) && o.item.as_ref() == Some(item))
                .map(|(id, _)| id.clone());
            if found.is_some() || tokio::time::Instant::now() >= deadline {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Answers the link question a page command belongs to (see the module): `queue` names the services' queue,
    /// `item` the queue's id, `value` the typed answer. `Ok(false)` when no such question is open and the command
    /// carries no value (the caller then sends the command itself); a typed value never goes anywhere but a question's
    /// answer.
    ///
    /// These are the page's answers. The result of a Microsoft sign-in is not one: it holds an access token, which the page
    /// never has ([`CoreLink::answer_entra`]).
    pub async fn answer_queue(&self, queue: &str, item: &Value, choice: &str, value: Option<Secret>) -> Result<bool, PageError> {
        self.answer_item(queue, item, choice, value, false).await
    }

    /// The window's own answer to a core's RDP question of the kind `entra` (`entra_view.rs`).
    pub async fn answer_entra(&self, item: u64, value: Secret) -> Result<(), PageError> {
        self.answer_item("rdp", &json!(item), "text", Some(value), true).await.map(|_| ())
    }

    async fn answer_item(&self, queue: &str, item: &Value, choice: &str, value: Option<Secret>, entra: bool) -> Result<bool, PageError> {
        let end = self.end_now()?;
        match self.find(queue, item).await {
            Some(id) => {
                let asked = lock(&self.inner).questions.get(&id).is_some_and(|o| o.question.kind == ENTRA_QUESTION);
                if choice == "text" && asked != entra {
                    return Err(PageError::new("prompt_answer_kind"));
                }
                end.answer(&id, choice, value.as_ref()).map_err(|_| PageError::new("core_not_linked"))?;
                lock(&self.inner).questions.remove(&id);
                self.shared.waiting_changed();
                Ok(true)
            }
            None if value.is_some() => Err(PageError::new("question_not_found")),
            None => Ok(false),
        }
    }

    /// Answers a question the page was shown as `core-question`.
    pub fn answer_question(&self, id: &str, choice: &str) -> Result<(), PageError> {
        self.answer_question_with(id, choice, None)
    }

    /// Answers an open question of the core, with a secret `value` when it asks for one (written only into the link's
    /// zeroed answer frame).
    pub fn answer_question_with(&self, id: &str, choice: &str, value: Option<&Secret>) -> Result<(), PageError> {
        let end = self.end_now()?;
        let known = lock(&self.inner).questions.remove(id).is_some();
        if !known {
            return Err(PageError::new("question_not_found"));
        }
        end.answer(id, choice, value).map_err(|_| PageError::new("core_not_linked"))
    }

    /// Ends the link and waits until the local core it was linked to has stopped (after a change of its work mode). The
    /// end is the window's own: the link is not linked again by itself, and the stopped core's window session is gone.
    pub async fn close_and_wait_stopped(&self) -> Result<(), String> {
        let end = {
            let mut inner = lock(&self.inner);
            inner.generation += 1;
            inner.resume = None;
            inner.end.take()
        };
        if let Some(end) = end {
            end.close();
        }
        self.set_state(LinkState::failed("core_link_lost", "the window ended the link: the core stops to take its new work mode"));
        self.shared.wait_stopped().await
    }
}

/// The work-mode rule for a remote core: a window in the server mode uses only cores of its server, a window in the
/// standalone mode only standalone cores. `Err` is the code and the reason the link state shows.
pub fn remote_mode_allowed(core: Option<&CoreMode>, wanted: &Wanted) -> Result<(), (&'static str, String)> {
    let Some(core) = core else { return Err(("core_mode_unknown", "the core did not report its work mode".into())) };
    if core.matches(wanted) {
        return Ok(());
    }
    let detail = match (&core.server, &wanted.server) {
        (Some(theirs), Some(ours)) => format!("the core works with the server {theirs}, the window with {ours}"),
        (Some(theirs), None) => format!("the core works in the server mode with {theirs}, the window in the standalone mode"),
        (None, _) => "the core works in the standalone mode, the window in the server mode".to_string(),
    };
    Err(("core_other_mode", detail))
}

/// The services' queue a link question of `kind` belongs to; `None` for a question the page is shown directly.
pub fn queue_of(kind: &str) -> Option<&'static str> {
    match kind {
        "ssh_password" | "su_password" | "host_key" => Some("ssh"),
        "ssh_notice" => Some("ssh_notice"),
        "rdp_certificate" | "rdp_password" | ENTRA_QUESTION => Some("rdp"),
        "vnc_password" => Some("vnc"),
        "console_password" => Some("console"),
        APPROVAL_QUESTION => Some("approvals"),
        "session_handover" | "workspace_connect" => Some("sessions"),
        k if k.starts_with("web_") => Some("web"),
        _ => None,
    }
}

#[cfg(unix)]
fn ask_to_stop(_dir: &Path, pid: u32) -> Result<(), String> {
    // SAFETY: kill takes plain integers; the lock in this window's own private directory names its own core.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    Ok(())
}

/// Windows: the stop event named after the core's pipe (`partnerit-core stop` does the same); a core that has not named
/// its pipe yet is waited for.
#[cfg(windows)]
fn ask_to_stop(dir: &Path, pid: u32) -> Result<(), String> {
    let deadline = std::time::Instant::now() + STOP_TIME_LIMIT;
    loop {
        match probe(dir).map_err(|e| e.to_string())? {
            Holder::None => return Ok(()),
            Holder::Ready { socket, .. } => {
                return partnerit_pipe::Event::set(&partnerit_link::start::stop_event_name(&socket)).map_err(|e| format!("the core (pid {pid}) could not be asked to stop: {e}"));
            }
            Holder::Starting { .. } if std::time::Instant::now() >= deadline => return Err(format!("the core (pid {pid}) did not name its pipe within {STOP_TIME_LIMIT:?}")),
            Holder::Starting { .. } => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// What is left of a core of these places: (processes, socket present). A running core is one process.
pub fn leftovers(places: &Places) -> (usize, bool) {
    let Ok(dir) = places.lock_dir() else { return (0, false) };
    match probe(&dir) {
        Ok(Holder::Ready { socket, .. }) => (1, socket.exists()),
        Ok(Holder::Starting { .. }) => (1, false),
        _ => (0, false),
    }
}

/// Stops the core of these places (SIGTERM to the process that holds its lock; on Windows the core's stop event) and
/// waits until it has ended. The tests and the self-test stop their own cores this way; the installed window never
/// stops the account's core.
pub fn stop_core(places: &Places) -> Result<(), String> {
    let dir = places.lock_dir().map_err(|e| e.to_string())?;
    let pid = match probe(&dir).map_err(|e| e.to_string())? {
        Holder::None => return Ok(()),
        h => h.pid().ok_or("the core's process cannot be seen from here")?,
    };
    ask_to_stop(&dir, pid)?;
    let deadline = std::time::Instant::now() + STOP_TIME_LIMIT;
    while !matches!(probe(&dir), Ok(Holder::None)) {
        if std::time::Instant::now() >= deadline {
            return Err(format!("the core (pid {pid}) did not stop within {STOP_TIME_LIMIT:?}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list of a core's events is the services' and the core's own, whole: a new one that is not listed would not
    /// reach the page.
    #[test]
    fn the_events_of_a_core_are_the_ones_its_code_names() {
        let mut named = std::collections::BTreeSet::new();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (path, text) in sources(vec![root.join("crates/services/src"), root.join("../partnerit-core/src")], &["rs"]) {
            for line in text.lines() {
                let Some((name, value)) = line.trim().strip_prefix("pub const ").and_then(|l| l.split_once(": &str = \"")) else { continue };
                if name.ends_with("EVENT") {
                    named.insert(value.split('"').next().unwrap().to_string());
                }
            }
            // An event sent under a bare text would have no constant, so the comparison would not see it.
            for call in text.split("ui::emit(").skip(1) {
                let event = call.split(',').nth(1).unwrap_or_default().trim();
                assert!(!event.starts_with('"'), "{}: the event {event} needs a constant", path.display());
            }
        }
        named.insert(partnerit_link::LINK_QUALITY_EVENT.into());
        let mut passed: std::collections::BTreeSet<String> = CORE_EVENTS.iter().map(|e| e.to_string()).collect();
        passed.extend([crate::app_state::AUTH_EVENT.to_string(), crate::rdp_link::PROMPTS_EVENT.to_string()]);
        assert_eq!(passed, named);
    }

    /// The files below `dirs` with one of these extensions, and their text.
    fn sources(mut dirs: Vec<PathBuf>, extensions: &[&str]) -> Vec<(PathBuf, String)> {
        let mut found = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().and_then(|e| e.to_str()).is_some_and(|e| extensions.contains(&e)) {
                    let text = std::fs::read_to_string(&path).unwrap();
                    found.push((path, text));
                }
            }
        }
        found
    }

    /// job-b2am: the page listens for every event that is passed to it, and for no event of a core that is not: a name added on one
    /// side only would be lost without a word.
    #[test]
    fn the_page_listens_for_the_events_of_a_core_that_are_passed() {
        let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui/src");
        let own = |p: &Path| {
            let name = p.file_name().unwrap().to_string_lossy();
            !name.starts_with("selftest") && !p.starts_with(page.join("preview"))
        };
        let files: Vec<_> = sources(vec![page.clone()], &["ts", "vue"]).into_iter().filter(|(p, _)| own(p)).collect();
        let constants: std::collections::BTreeMap<&str, &str> =
            files.iter().flat_map(|(_, t)| t.lines()).filter_map(|l| l.trim().strip_prefix("export const ")?.split_once(" = '")).map(|(n, v)| (n, v.split('\'').next().unwrap())).collect();
        let mut heard = std::collections::BTreeSet::new();
        for (path, text) in &files {
            for call in ["listenCore", "listenShown", "listenList"].iter().flat_map(|f| text.split(f).skip(1)) {
                // `<type>(name, …)` or `(name, …)`; anything else is an import.
                let args = if call.starts_with('<') { call.split_once(">(").map(|(_, a)| a) } else { call.strip_prefix('(') };
                let Some(name) = args.map(|a| a.split([',', ':', ')']).next().unwrap().trim()) else { continue };
                // The three functions themselves have the parameter `event`.
                if name == "event" {
                    continue;
                }
                let event = name.strip_prefix('\'').and_then(|n| n.strip_suffix('\'')).or_else(|| constants.get(name).copied());
                heard.insert(event.unwrap_or_else(|| panic!("{}: which event is {name}?", path.display())));
            }
        }
        let mut told: std::collections::BTreeSet<&str> = CORE_EVENTS.iter().copied().collect();
        // What the window itself tells the page about a core.
        told.extend([crate::rdp_link::PROMPTS_EVENT, crate::files::EVENT, crate::windows_session::EVENT]);
        told.extend(["core-events-missed", "core-question", "core-question-withdrawn", "core-refused-steps", "core-x11-notice"]);
        assert_eq!(heard, told);
    }

    #[test]
    fn a_local_core_s_program_is_replaced_by_another_file_at_its_path() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("partnerit-core");
        std::fs::write(&path, "old").unwrap();
        let p = Program { id: file_id(&path), path: path.clone(), older: false };
        assert!(p.id.is_some() && !p.replaced());
        // As a package manager does: a new file, renamed over the old one.
        std::fs::write(d.path().join("new"), "newer").unwrap();
        std::fs::rename(d.path().join("new"), &path).unwrap();
        assert!(p.replaced());
        std::fs::remove_file(&path).unwrap();
        assert!(p.replaced(), "between the two files");
        // A core that ran before its file came: replaced whatever the file is now.
        std::fs::write(&path, "x").unwrap();
        assert!(Program { id: file_id(&path), path, older: true }.replaced());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_older_than_a_file_is_told() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("f");
        std::fs::write(&path, "").unwrap();
        assert!(!started_before(std::process::id(), &path), "within the seconds left for the clock");
        assert!(started_before(1, &path));
        assert!(!started_before(1, &d.path().join("none")));
    }

    #[test]
    fn link_questions_belong_to_the_queues_the_page_answers() {
        for (kind, queue) in [("ssh_password", Some("ssh")), ("host_key", Some("ssh")), ("su_password", Some("ssh")), ("ssh_notice", Some("ssh_notice")), ("rdp_certificate", Some("rdp")), ("rdp_entra", Some("rdp")), ("vnc_password", Some("vnc")), ("console_password", Some("console")), ("web_sign_in", Some("web")), ("approval", Some("approvals")), ("session_handover", Some("sessions")), ("workspace_connect", Some("sessions")), ("pairing", None), ("refresh_token", None)] {
            assert_eq!(queue_of(kind), queue, "{kind}");
        }
    }

    /// job-qir9: the local web sessions' directory is not predictable and becomes this user's private directory.
    #[test]
    fn the_local_web_root_is_unpredictable_and_private() {
        let (a, b) = (web_local_root(), web_local_root());
        assert_ne!(a, b);
        assert_eq!(a.parent(), Some(std::env::temp_dir().as_path()));
        assert!(a.file_name().unwrap().to_string_lossy().starts_with(&format!("partnerit-web-local-{}-", std::process::id())));
        partnerit_web::local::private_root(&a).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir(&a).unwrap();
    }

    fn open(id: &str, kind: &str) -> Open {
        let question: Question = serde_json::from_value(json!({ "id": id, "kind": kind, "payload": { "id": 7 } })).unwrap();
        Open { item: Some(json!(7)), question, at: std::time::Instant::now() }
    }

    #[test]
    fn a_question_listed_again_has_the_time_left_by_then() {
        let mut inner = Inner::default();
        let question: Question = serde_json::from_value(json!({ "id": "q1", "kind": "pairing", "payload": { "id": 7, "answerWithinMs": 120000 } })).unwrap();
        inner.questions.insert("q1".into(), Open { item: Some(json!(7)), question, at: std::time::Instant::now() - Duration::from_secs(30) });
        let left = inner.page_questions()[0]["payload"]["answerWithinMs"].as_u64().unwrap();
        assert!((89_000..=90_000).contains(&left), "{left}");
    }

    #[test]
    fn the_page_lists_only_the_questions_it_is_shown() {
        let mut inner = Inner::default();
        for (id, kind) in [("q1", "pairing"), ("q2", "refresh_token"), ("q3", "ssh_password"), ("q4", "pairing")] {
            inner.questions.insert(id.into(), open(id, kind));
        }
        let listed: Vec<String> = inner.page_questions().iter().map(|q| q["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(listed, ["q1", "q4"]);
        assert_eq!(inner.page_questions()[0]["kind"], "pairing");
        assert_eq!(inner.page_questions()[0]["payload"], json!({ "id": 7 }));
    }

    #[test]
    fn a_dropped_link_withdraws_the_questions_the_page_was_shown() {
        let mut inner = Inner::default();
        for (id, kind) in [("q1", "pairing"), ("q2", "refresh_token"), ("q3", "approval")] {
            inner.questions.insert(id.into(), open(id, kind));
        }
        assert_eq!(inner.forget_questions(), ["q1"]);
        assert!(inner.questions.is_empty());
        assert!(inner.page_questions().is_empty());
        assert!(inner.forget_questions().is_empty());
    }

    #[test]
    fn a_core_matches_the_wanted_mode_by_its_server() {
        let core = |server: Option<&str>| CoreMode { mode: if server.is_some() { "server" } else { "standalone" }.into(), server: server.map(str::to_string), source: "user_file".into(), changeable: true };
        assert!(core(None).matches(&Wanted { server: None, key_store: false }));
        assert!(core(Some("https://a.example/")).matches(&Wanted { server: Some("https://a.example".into()), key_store: false }));
        assert!(!core(Some("https://a.example")).matches(&Wanted { server: None, key_store: false }));
        assert!(!core(None).matches(&Wanted { server: Some("https://a.example".into()), key_store: false }));
    }

    #[test]
    fn a_remote_core_of_the_other_work_mode_or_server_is_refused_with_the_reason() {
        let core = |server: Option<&str>| CoreMode { mode: if server.is_some() { "server" } else { "standalone" }.into(), server: server.map(str::to_string), source: "user_file".into(), changeable: true };
        let standalone = Wanted { server: None, key_store: false };
        let server = Wanted { server: Some("https://a.example".into()), key_store: false };
        assert!(remote_mode_allowed(Some(&core(None)), &standalone).is_ok());
        assert!(remote_mode_allowed(Some(&core(Some("https://a.example/"))), &server).is_ok());
        let (code, detail) = remote_mode_allowed(Some(&core(Some("https://a.example"))), &standalone).unwrap_err();
        assert_eq!((code, detail.as_str()), ("core_other_mode", "the core works in the server mode with https://a.example, the window in the standalone mode"));
        let (code, detail) = remote_mode_allowed(Some(&core(Some("https://b.example"))), &server).unwrap_err();
        assert_eq!((code, detail.as_str()), ("core_other_mode", "the core works with the server https://b.example, the window with https://a.example"));
        assert_eq!(remote_mode_allowed(Some(&core(None)), &server).unwrap_err().0, "core_other_mode");
        assert_eq!(remote_mode_allowed(None, &server).unwrap_err().0, "core_mode_unknown");
    }

    #[test]
    fn a_test_core_has_its_directories_and_files_under_its_base() {
        let t = TestCore::under(Path::new("/run1/core"), PathBuf::from("/run1/data"));
        assert_eq!(t.places(), Places::Dirs { state_dir: "/run1/core/s".into(), data_dir: "/run1/data".into() });
        assert_eq!(t.serve_args(), ["--user-config".into(), Path::new("/run1/core").join("core.toml").into(), "--system-config".into(), Path::new("/run1/core").join("system.toml").into_os_string()].to_vec());
        assert_eq!(leftovers(&t.places()), (0, false), "no core runs there");
    }

    /// The key store that has not answered yet (it asks the person to unlock it, or hangs): the link says what it waits
    /// for, a command of the page waits with it, and the link goes on once the key is there (job-84xe).
    #[test]
    fn a_link_says_that_it_waits_for_the_key_store_and_goes_on_when_the_key_is_there() {
        let key = Arc::new(Identity::new());
        let dialled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = dialled.clone();
        let dialer: Dialer = Arc::new(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) })
        });
        let shared = Shared::for_test_waiting(Arc::new(|_, _| {}), key.clone(), dialer);
        let target = cores::wss_target(&serde_json::from_value(json!({ "host": "a.test", "port": 7443, "account": "op" })).unwrap()).unwrap().0;
        let link = CoreLink::new("wss:a", Endpoint::Wss { target, authority: Vec::new() }, shared);
        tauri::async_runtime::block_on(async {
            let going = tokio::spawn({
                let link = link.clone();
                async move { link.connect(Wanted { server: None, key_store: false }).await }
            });
            let waiting = LinkState::Connecting { waiting_for: Some(WaitingFor::KeyStore) };
            tokio::time::timeout(Duration::from_secs(20), async {
                while link.state() != waiting {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the link says what it waits for");
            assert_eq!(serde_json::to_value(link.state()).unwrap(), json!({ "state": "connecting", "waiting_for": "key_store" }));
            assert!(tokio::time::timeout(Duration::from_millis(200), link.end_when_linked()).await.is_err(), "a command of the page waits too");
            assert_eq!(dialled.load(std::sync::atomic::Ordering::SeqCst), 0, "no link without the key");
            assert!(key.set(identity(Ok(WindowKeyPair::generate().unwrap()))).is_ok());
            going.await.unwrap();
            assert!(matches!(link.state(), LinkState::Failed { .. }) || link.state().reconnecting(), "{:?}", link.state());
        });
        assert_eq!(dialled.load(std::sync::atomic::Ordering::SeqCst), 1, "the link was tried once the key was there");
    }

    /// A window without a key stops the links with the reason, not the whole window: only an entry that was read and is no
    /// key gets the code whose text advises deleting it, and only a desktop without a key store gets a key in memory.
    #[test]
    fn a_link_without_the_window_key_says_whether_the_entry_or_the_store_is_at_fault() {
        use std::io::{Error, ErrorKind};
        struct Script(fn() -> std::io::Result<Option<partnerit_link::Secret>>);
        impl partnerit_link::WindowKeyStore for Script {
            fn load(&self) -> std::io::Result<Option<partnerit_link::Secret>> {
                (self.0)()
            }
            fn save(&self, _: &partnerit_link::Secret) -> std::io::Result<()> {
                panic!("nothing is written to a store that gave no \"no entry\"")
            }
        }
        let ready = |load| {
            let key = Arc::new(Identity::new_with(Some(identity(stored_key(&Script(load))))));
            let shared = Shared::for_test_waiting(Arc::new(|_, _| {}), key, cores::tcp_dialer());
            tauri::async_runtime::block_on(shared.ready()).map_err(|e| (e.code, e.data["detail"].as_str().unwrap().to_string()))
        };
        let failed = |code: &str, detail: &str| Err((code.to_string(), detail.to_string()));
        assert_eq!(ready(|| Ok(Some(partnerit_link::Secret::new("not-a-key".to_string())))), failed(WINDOW_KEY_UNREADABLE, "the stored window key is not a key"));
        assert_eq!(ready(|| Err(Error::other("locked"))), failed(WINDOW_KEY_STORE_UNUSABLE, "locked"));
        assert_eq!(ready(|| Err(Error::new(ErrorKind::Unsupported, "no key store"))), Ok(()));
        assert!(!retryable(WINDOW_KEY_UNREADABLE) && !retryable(WINDOW_KEY_STORE_UNUSABLE));
    }

    #[test]
    fn a_broken_link_is_tried_again_after_1_2_4_up_to_30_seconds() {
        let pauses: Vec<u64> = (1..=8).map(|a| reconnect_pause(a).as_secs()).collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(reconnect_pause(u32::MAX).as_secs(), 30);
    }

    #[test]
    fn only_failures_another_try_can_fix_are_tried_again() {
        for code in ["link_lost", "handshake_timeout", "too_many_attempts", "core_not_started"] {
            assert!(retryable(code), "{code}");
        }
        for code in ["window_key_not_accepted", "version_mismatch", "untrusted_certificate", "core_other_mode", "foreign_core", "core_missing", "bad_signature"] {
            assert!(!retryable(code), "{code}");
        }
    }

    #[test]
    fn a_link_being_linked_again_is_the_lost_state_with_its_try_and_keeps_the_workspace() {
        let lost = LinkState::Failed { code: "core_link_lost".into(), detail: "d".into(), reconnect: Some(Reconnect { attempt: 3, retry_in_s: 4 }), taken_over: None, update: None };
        assert_eq!(serde_json::to_value(&lost).unwrap(), json!({ "state": "failed", "code": "core_link_lost", "detail": "d", "reconnect": { "attempt": 3, "retry_in_s": 4 } }));
        assert!(lost.reconnecting() && lost.keeps_workspace());
        let taken = LinkState::failed("core_link_taken_over", "d");
        assert_eq!(serde_json::to_value(&taken).unwrap(), json!({ "state": "failed", "code": "core_link_taken_over", "detail": "d" }));
        assert!(!taken.reconnecting() && !taken.keeps_workspace());
        let by_other = LinkState::taken_over(&json!({ "window": "laptop", "transport": "ssh" }));
        assert_eq!(
            serde_json::to_value(&by_other).unwrap(),
            json!({ "state": "failed", "code": "core_link_taken_over", "detail": "another window (laptop, over ssh) took this core over", "taken_over": { "window": "laptop", "transport": "ssh" } })
        );
        assert!(!by_other.keeps_workspace());
        assert_eq!(serde_json::to_value(LinkState::taken_over(&json!({}))).unwrap()["taken_over"], json!({ "window": "?", "transport": "?" }));
        assert!(!LinkState::connecting().keeps_workspace());
    }

    /// A refusal for incompatible protocols tells the page which end to update; a linked core's state carries its own
    /// version, protocols and capabilities (job-q38c).
    #[test]
    fn a_protocol_refusal_names_the_end_to_update_and_a_link_names_the_core_s_version() {
        let e = partnerit_link::HandshakeError::VersionMismatch { core: "0.2.9".into(), window: "0.2.10".into(), core_protocol: 0, window_protocol: 1, update: partnerit_link::Side::Core };
        let v = serde_json::to_value(LinkState::failed(e.code(), e.to_string())).unwrap();
        assert_eq!((v["code"].as_str(), v["update"].as_str()), (Some("version_mismatch"), Some("core")));
        assert!(serde_json::to_value(LinkState::failed("bad_signature", "d")).unwrap().get("update").is_none());
        let linked = LinkState::Linked {
            instance: "i".into(),
            host: "h".into(),
            account: "a".into(),
            outlives_logout: true,
            paired: false,
            key_changes: 0,
            resumed: false,
            x11: None,
            version: "0.2.11".into(),
            protocol: 1,
            min_protocol: 1,
            capabilities: vec!["issues_list".into()],
            other_build: false,
        };
        let v = serde_json::to_value(&linked).unwrap();
        assert!(v.get("other_build").is_none(), "said only when it is so");
        assert_eq!((v["version"].as_str(), v["protocol"].as_u64(), v["min_protocol"].as_u64(), v["capabilities"].clone()), (Some("0.2.11"), Some(1), Some(1), json!(["issues_list"])));
    }

    #[test]
    fn forwarded_errors_keep_the_core_s_code_and_data() {
        assert_eq!(PageError::from(CallError::Api { code: "work_mode_locked".into(), data: json!({"source": "system_file_locked"}) }), PageError { code: "work_mode_locked".into(), data: json!({"source": "system_file_locked"}) });
        assert_eq!(PageError::from(CallError::Lost).code, "core_not_linked");
    }

    #[test]
    fn the_local_browser_mode_s_refusals_reach_the_page_unchanged() {
        for (code, data) in [
            ("web_window_detached", json!({"session": "ai-web-panel"})),
            ("web_files_local", json!({"detail": "the session's browser runs on the window's computer; its files stay there"})),
            ("relay_refused", json!({"reason": "private_address"})),
        ] {
            assert_eq!(PageError::from(CallError::Api { code: code.into(), data: data.clone() }), PageError { code: code.into(), data }, "{code}");
        }
    }

    #[test]
    fn the_local_core_is_told_no_local_browser_switch_and_a_registered_one_is_told_off_until_set() {
        let shared = Shared::for_test(Arc::new(|_, _| {}), WindowKeyPair::generate().unwrap(), cores::tcp_dialer());
        assert_eq!(shared.web_local(cores::LOCAL), None);
        assert_eq!(shared.web_local("wss:op@jump.example:7443"), Some(false));
        shared.set_web_local("wss:op@jump.example:7443", true);
        assert_eq!(shared.web_local("wss:op@jump.example:7443"), Some(true));
        assert_eq!(shared.web_local("ssh:op@db1"), Some(false), "per core");
    }
}
