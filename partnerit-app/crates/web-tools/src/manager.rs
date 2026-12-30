//! Web sessions of agents on the application's own browser session (`partnerit-web`), built the way the RDP tools are
//! (`partnerit-rdp-tools`' `RdpManager`). There is no web driver in the original (`~/Projekty/GIT/harness`); the behaviour
//! follows the port of `rdp.sh` where a web page has the notion, and the plan's "Web interface". Differences from the
//! RDP tools, each also noted where it happens:
//!
//! - Elements are addressed by the references of the last snapshot of the page as text, not by coordinates. A
//!   reference is usable only after this conversation took a snapshot of the session (the web baseline: references
//!   another conversation saw are not this one's).
//! - Every origin new to a session is a question to the user ([`WebResponder::origin`]), once for the session, whoever
//!   caused the navigation; the agent's starting origin is allowed when it opens the session, and recorded as such.
//! - A password or one-time-code field is never typed into by a tool: the call is refused (`refused_field`) and the
//!   user is asked ([`WebResponder::secret`]); the value goes from the answer to the field only.
//! - Reading the page (snapshot, screenshot, wait) is refused while the user has control: the user's typing is marked
//!   as theirs only when control comes back, so a read in between could show it.
//! - No pause tool: `tmux_web_ask_user` is the agent's way to hand the page to the user, and only the user takes and
//!   gives back control in the window ([`WebManager::pause_by_user`], [`WebManager::resume_by_user`]).
//! - Exit codes are the RDP tools' (`partnerit_desktop_tools::code`): 2 no session, 3 usage, 4 busy or paused, 5 time
//!   limit, 6 blocked or held, 10 held by another conversation.

use crate::certs::KnownCertificates;
use crate::local::{LocalBrowsers, Placement};
use crate::ctx::{event, record, record_with, WebCtx};
use crate::guard::{self, Block};
use partnerit_desktop_tools::lease::{LeaseBook, Ticket};
use crate::responder::*;
use partnerit_desktop_tools::shield::{Shield, PAGE_REACH};
use partnerit_approvals::operator::{self, refusal_text, NO_OPERATOR_WINDOW};
use partnerit_approvals::{Approvals, HoldSpec, State as ApprovalState, Status as ApprovalStatus};
use partnerit_audit::{Event, Writer};
use partnerit_desktop_tools::shield::{cut_redacted, SinkSlot};
use partnerit_desktop_tools::{code, now_ms, shown, valid_session_name, Fail};
use partnerit_gate::report::{Note, Outcome, Report, Section, UnmeasuredAction};
use partnerit_identity::ConversationId;
use partnerit_lease::{Consent, LeaseError, ReleaseOutcome};
use partnerit_desktop_tools::gate::SecretCall;
use partnerit_desktop_tools::guard::{written, ANY_SHELL};
use partnerit_secrets::IncidentSink;
use partnerit_tool_common::command::{asks_for_password, refused, Sent};
use partnerit_web::{
    origin_and_path, origin_of, Activation, ElementInfo, EndReason, KeyPress, LaunchOptions, Navigated, OptionChoice, SessionEvent, SessionOptions, SweepReport, UserInput,
    WebError, WebSession,
};
use serde_json::{json, Value};
use partnerit_tool_common::workspace::{Address, GateSlot, Passage, SessionStanding, Unanswered, WorkspaceGate, ANSWER_LIMIT};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Longest wait for another action on the same session (the RDP tools' 180 s).
pub const LOCK_WAIT: Duration = Duration::from_secs(180);
/// Longest page text returned by a snapshot (an administration page of 50 hosts is about 26 KiB).
pub const MAX_TEXT_BYTES: usize = 200_000;
/// Longest `tmux_web_wait`.
pub const MAX_WAIT: Duration = Duration::from_secs(120);
/// Longest `tmux_web_ask_user`.
pub const MAX_ASK: Duration = Duration::from_secs(900);

/// The details of `WebError::WrongElement` that a different view of the page fixes (`partnerit-web`'s `activation.rs`): the
/// click's answer then says what to do instead of repeating it (job-mltw).
const COVERED: &str = "another element covers it";
const NOT_DISPLAYED: &str = "the element is not displayed";

/// What the agent does after a click on a covered or hidden element, or `None` for another detail.
fn wrong_element_next(detail: &str) -> Option<&'static str> {
    match detail {
        COVERED => Some(
            "Next: take a new snapshot (tmux_web_snapshot) to see the page as it is now. A dialog, banner, cookie notice or overlay is probably over the element: close or accept it first (its button, or Escape with tmux_web_key), or scroll the page (tmux_web_key PageDown or PageUp) so that nothing covers the element. Then act on the reference of the new snapshot. If you cannot tell what is in the way, ask the user with tmux_web_ask_user.",
        ),
        NOT_DISPLAYED => Some(
            "Next: take a new snapshot (tmux_web_snapshot) to see the page as it is now. The element is probably hidden: inside a collapsed menu or section, on another part of the page, or not rendered yet. Open what contains it first, or wait for the page with tmux_web_wait. Then act on the reference of the new snapshot. If you cannot tell why it is hidden, ask the user with tmux_web_ask_user.",
        ),
        _ => None,
    }
}

/// Settings of the web layer. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct WebSettings {
    /// Idle time after which another conversation may take a session (the RDP tools' 120 s).
    pub lease_ttl: Duration,
    /// The application's runtime directory: session profiles under `profiles/` (swept when the manager starts),
    /// downloads under `downloads/<session>`; both made with mode 0700 and removed with their session.
    pub runtime_dir: PathBuf,
    /// The known certificates of web pages (origin and fingerprint).
    pub known_certificates: PathBuf,
    /// A configured browser; `None` finds an installed Chromium-family one.
    pub browser: Option<PathBuf>,
    /// The window's device scale (fixed for a browser's life).
    pub device_scale: f64,
    /// A tab's CSS size until the window's view sets its own.
    pub viewport: (u32, u32),
    /// How long a question to the user may wait (120 s, as the SSH password window).
    pub question_timeout: Duration,
    /// How long `open`, `navigate` and `back` wait for a page to load (after the origin's question, if any).
    pub load_wait: Duration,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
    /// The core's setting `web_local` (`PARTNERIT_CORE_WEB_LOCAL`): new sessions run their browser on the operator's
    /// computer unless `tmux_web_open` asks for `core` (`local.rs`).
    pub web_local: bool,
}

impl WebSettings {
    pub fn new(runtime_dir: impl Into<PathBuf>, known_certificates: impl Into<PathBuf>) -> WebSettings {
        WebSettings {
            lease_ttl: partnerit_lease::DEFAULT_TTL,
            runtime_dir: runtime_dir.into(),
            known_certificates: known_certificates.into(),
            browser: None,
            device_scale: 1.0,
            viewport: (1280, 800),
            question_timeout: Duration::from_secs(120),
            load_wait: Duration::from_secs(20),
            user_id: None,
            web_local: false,
        }
    }

    pub fn profile_root(&self) -> PathBuf {
        self.runtime_dir.join("profiles")
    }

    pub fn download_root(&self) -> PathBuf {
        self.runtime_dir.join("downloads")
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions

/// A download the user chose to keep: finished, in the session's download directory, until the session ends. The window
/// fetches it to the workstation (`files.get`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptDownload {
    /// The browser's identifier of the download, unique within the session.
    pub id: String,
    /// The file's name (no path).
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
}

/// Told, with the session's name, when a kept download has finished.
pub type DownloadListener = Arc<dyn Fn(&str, &KeptDownload) + Send + Sync>;

/// Records a page causes by itself (a navigation, a download), in one [`PAGE_RECORDS_PER`]: the first ones are written, the
/// others counted in one record. A page can navigate as often as it likes, and each record is a write to the disk.
const PAGE_RECORDS: usize = 60;
const PAGE_RECORDS_PER: Duration = Duration::from_secs(60);
/// The questions a page may have open at once besides those about new sites and certificates, which the library limits.
const MAX_PAGE_QUESTIONS: usize = 20;
/// The hosts one session may ask the person about in the local-browser mode.
const MAX_ASKED_HOSTS: usize = 100;

/// One of the questions a page has open.
struct OpenQuestion(Arc<Session>);

impl OpenQuestion {
    /// `None` when the page has as many open as it may.
    fn of(s: &Arc<Session>) -> Option<OpenQuestion> {
        let open = s.page_questions.fetch_add(1, Ordering::SeqCst);
        let q = OpenQuestion(s.clone());
        if open < MAX_PAGE_QUESTIONS {
            return Some(q);
        }
        eprintln!("[PartnerIT] a page asks more questions than may be open: declined");
        None
    }
}

impl Drop for OpenQuestion {
    fn drop(&mut self) {
        self.0.page_questions.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The longest address in a record.
const MAX_RECORDED_ADDRESS: usize = 1000;

/// An address for a record: origin and path, cut when it is long (a record above the audit log's limit is not written).
fn recorded_address(s: &Session, url: &str) -> String {
    crate::ctx::cut_text(shown_address(s, url), MAX_RECORDED_ADDRESS)
}

/// An address of a page as origin and path, without a secret the person gave: a page can put it into the path (job-qa9t).
fn shown_address(s: &Session, url: &str) -> String {
    s.web.without_secrets(&origin_and_path(url))
}

/// A page's address and title for an agent's result. The address has no query and no fragment: a form or a login that the
/// person sent puts what they typed, or a one-time code, there. That there was one is said.
/// A secret the person gave is taken out of the rest of the address and out of the title.
fn page_json(s: &Session, url: &str, title: &str) -> Value {
    let mut v = json!({"url": shown_address(s, url), "title": s.web.without_secrets(title)});
    if url.contains(['?', '#']) {
        v["url_shortened"] = json!("the address goes on with a query or a fragment, which is not shown");
    }
    v
}

/// The records a page caused lately.
struct PageRecords {
    since: Instant,
    written: usize,
    left_out: usize,
}

/// The most edited fields a snapshot describes that were not described before.
const MAX_EDITS_DESCRIBED: usize = 50;

/// One web session of the agents.
pub struct Session {
    pub(crate) ctx: Arc<WebCtx>,
    web: WebSession,
    purpose: String,
    /// The tab the agents act on (a tab the page opens from it becomes the current one, as in a browser).
    tab: Mutex<String>,
    paused: AtomicBool,
    /// Whether the user's input is let through. Closed while the control changes hands: the state of the page's fields is
    /// read then, and a key in the middle of it would belong to neither side. Held while input is sent.
    input_open: Mutex<bool>,
    /// One change of control at a time.
    turn: tokio::sync::Mutex<()>,
    /// Who paused the agents (the user's label) and when (ms since the epoch).
    paused_by: Mutex<Option<(String, u64)>>,
    action: tokio::sync::Mutex<()>,
    created_ms: u64,
    /// The conversation whose snapshot gave the current references (see the module's notes).
    baseline: Mutex<Option<ConversationId>>,
    /// The fields the user edited, as `end_user_control` reported them at the last resume (no values).
    user_edits: Mutex<Vec<ElementInfo>>,
    downloads: PathBuf,
    refused_downloads: Mutex<HashSet<String>>,
    kept_downloads: Mutex<Vec<KeptDownload>>,
    /// The user's answer to each download's question (`true`: keep), by the browser's id.
    download_decisions: Mutex<HashMap<String, bool>>,
    /// Downloads that finished before the user answered, by id: kept or removed when the answer comes.
    finished_downloads: Mutex<HashMap<String, PathBuf>>,
    cleaned: AtomicBool,
    /// The application ends the session: an end of its tunnel is then a consequence, not the reason.
    ending: AtomicBool,
    /// Set when the session ends because its tunnel ended on its own (`tunnelled.rs`).
    tunnel_end: OnceLock<crate::tunnel::TunnelEnd>,
    /// The URL and title of the page it was on then: the browser's tabs are gone before the row is kept.
    last_page: OnceLock<(String, String)>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Where the browser runs; for `Local` the token that names its streams on the link (`local.rs`).
    placement: Placement,
    local_token: Option<String>,
    /// The person's answers about hosts of the relay rule (local placement), and the questions open now.
    relay_hosts: Mutex<HashMap<String, bool>>,
    /// The hosts nobody decided on, with [`WebSession::navigations_asked`] at that time: refused until the next navigation asked for.
    relay_undecided: Mutex<HashMap<String, u64>>,
    /// What each host reached when the session's browser connected to it first (the relay rule).
    relay_first: Mutex<HashMap<String, Vec<crate::relay_rule::Reach>>>,
    relay_asks: Mutex<HashMap<String, watch::Receiver<Option<bool>>>>,
    /// The suggested name of each download, for a kept download of a local session (its file is the window's).
    download_names: Mutex<HashMap<String, (String, u64)>>,
    /// The person's own session (`person.rs`, job-w646.6); `None` for an agent's session.
    person: Option<person::PersonState>,
    /// Who opened it, and whether the workspace gate let its opener have it.
    passage: Passage,
    /// The origin it was opened with: what the gate judges. The person answers for every other one.
    opened_origin: String,
    page_records: Mutex<PageRecords>,
    /// What the agent typed into each element since its last Enter there (`lines.rs`).
    lines: Mutex<lines::Lines>,
    /// Downloads, HTTP logins and file questions of the page open now.
    page_questions: AtomicUsize,
    /// Why the last certificate of an origin was not accepted, by origin (`certificate_text`, [`Session::certificate_notice`]).
    /// The session can refuse the same certificate again without a question, so the reason is kept.
    certificates_refused: Mutex<HashMap<String, CertificateRefused>>,
    /// Questions about the page open now (a new origin, a certificate, an HTTP login): a hand-over waits for none.
    questions_open: AtomicUsize,
    /// The SSH tunnel the panel is reached through (`via`, job-vygv, `tunnelled.rs`); `None` for a direct session.
    tunnel: Option<Arc<tunnelled::SessionTunnel>>,
}

/// Why a certificate was not accepted: `user`, `timeout`, [`NO_OPERATOR_WINDOW`] or [`CERTIFICATE_UNREADABLE`], and the
/// browser's error.
#[derive(Debug, Clone)]
struct CertificateRefused {
    why: &'static str,
    error: String,
}

const CERTIFICATE_UNREADABLE: &str = "certificate_unreadable";

/// The page the current tab did not get because of its certificate, for the person ([`Session::certificate_notice`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateNotice {
    pub origin: String,
    /// Origin and path of the page.
    pub url: String,
    /// The browser's error name, or [`partnerit_web::CERT_DIFFERS_FROM_CHECK`].
    pub error: String,
    /// `unreadable`, `timeout`, `refused`, `no_window` or `differs`.
    pub reason: &'static str,
}

/// What an agent reads when a load ended because the certificate of `origin` was not accepted, instead of the browser's
/// `net::ERR_ABORTED`: why, and what to do next. `blocked` as [`WebSession::certificate_blocked`].
fn certificate_text(origin: &str, refused: Option<&CertificateRefused>, blocked: bool) -> String {
    let error = refused.map(|r| format!(" ({})", r.error)).unwrap_or_default();
    match refused.map(|r| r.why) {
        // Nobody decided, but the origin is blocked (job-ppmv): no request waits for the question, so unlike the two cases
        // after it the page needs one more call after the answer.
        Some("timeout" | NO_OPERATOR_WINDOW) if blocked => format!(
            "The page was not loaded: {origin} came with another certificate than the one that was checked{error}, and nobody answered the question about it, so nothing was accepted. Do not try to reach the site another way. Tell the user; when they are at the window, call tmux_web_navigate again, which asks them again, and after they accept the certificate call it once more."
        ),
        Some(NO_OPERATOR_WINDOW) => refusal_text(&format!(
            "The browser does not trust the certificate of {origin}{error}, so only the user can accept it. The page was not loaded, and nothing was decided about the certificate: when the user is at the window, call tmux_web_navigate again, and they are asked."
        )),
        Some(CERTIFICATE_UNREADABLE) => format!(
            "The page was not loaded: the browser does not trust the certificate of {origin}{error}, and the application could not read that certificate to show it to the user. A certificate that nobody has seen is never accepted. The server may have been too slow: call tmux_web_navigate once more. If the result is the same, stop, and tell the user that the server's TLS configuration or its certificate has to be renewed."
        ),
        Some("timeout") => format!(
            "The page was not loaded: the browser does not trust the certificate of {origin}{error}, and nobody answered the question about it in time, so nothing was decided. Tell the user; when they are at the window, call tmux_web_navigate again, and they are asked again."
        ),
        Some(_) => format!(
            "The page was not loaded: the user refused the certificate of {origin}{error}. It stays refused until the session ends. Do not try to reach the site another way; tell the user what you need."
        ),
        None if blocked => format!(
            "The page was not loaded: {origin} came with another certificate than the one that was checked, and the user has not accepted it. Do not try to reach the site another way; tell the user, who is asked about it in the application's window."
        ),
        None => format!("The page was not loaded: the certificate of {origin} was not accepted in this session. Tell the user what you need."),
    }
}

impl Session {
    /// Where the session's browser runs.
    pub fn placement(&self) -> Placement {
        self.placement
    }

    /// Whether the browser runs on the operator's computer and that computer's window is linked now.
    pub fn window_attached(&self) -> bool {
        self.web.browser().window_channel().is_some_and(|c| c.is_attached())
    }

    pub fn name(&self) -> String {
        self.ctx.name()
    }

    /// The downloads the user kept that have finished, oldest first.
    pub fn kept_downloads(&self) -> Vec<KeptDownload> {
        self.kept_downloads.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// One kept download by its id.
    pub fn kept_download(&self, id: &str) -> Option<KeptDownload> {
        self.kept_downloads.lock().unwrap_or_else(|p| p.into_inner()).iter().find(|d| d.id == id).cloned()
    }

    pub fn id(&self) -> u64 {
        self.ctx.id
    }

    /// The browser session, for the window's view (`view`, `input_from_user` go through [`WebManager::user_input`]).
    pub fn web(&self) -> &WebSession {
        &self.web
    }

    /// Keeps why a certificate was not accepted, for the agent's answer; `None`: it was.
    fn certificate_refused(&self, c: &partnerit_web::CertificateQuestion, why: Option<&'static str>) {
        let mut refused = self.certificates_refused.lock().unwrap_or_else(|p| p.into_inner());
        match why {
            Some(why) => drop(refused.insert(c.origin.clone(), CertificateRefused { why, error: c.error.clone() })),
            None => drop(refused.remove(&c.origin)),
        }
    }

    /// The page the current tab did not get because its certificate was not accepted, and why. `None` when it shows a page,
    /// another one was asked for since, or the certificate has been accepted meanwhile.
    pub fn certificate_notice(&self) -> Option<CertificateNotice> {
        let url = self.web.page_without_certificate(&self.current_tab())?;
        let origin = origin_of(&url)?;
        let (reason, error) = if self.web.certificate_blocked(&origin) {
            ("differs", partnerit_web::CERT_DIFFERS_FROM_CHECK.to_string())
        } else {
            let refused = self.certificates_refused.lock().unwrap_or_else(|p| p.into_inner()).get(&origin).cloned()?;
            let reason = match refused.why {
                "timeout" => "timeout",
                NO_OPERATOR_WINDOW => "no_window",
                CERTIFICATE_UNREADABLE => "unreadable",
                _ => "refused",
            };
            (reason, refused.error)
        };
        Some(CertificateNotice { origin, url, error, reason })
    }

    /// The tab the agents act on.
    pub fn current_tab(&self) -> String {
        let cur = self.tab.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let tabs = self.web.tabs();
        if tabs.iter().any(|t| t.tab == cur) {
            return cur;
        }
        let first = tabs.first().map(|t| t.tab.clone()).unwrap_or(cur);
        *self.tab.lock().unwrap_or_else(|p| p.into_inner()) = first.clone();
        first
    }

    fn set_tab(&self, tab: &str) {
        *self.tab.lock().unwrap_or_else(|p| p.into_inner()) = tab.to_string();
    }

    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    fn ended(&self) -> bool {
        self.web.end_reason().is_some() || self.cleaned.load(Ordering::SeqCst)
    }

    /// The URL and title of a tab.
    fn page(&self, tab: &str) -> (String, String) {
        self.web.tabs().into_iter().find(|t| t.tab == tab).map(|t| (t.url, t.title)).unwrap_or_default()
    }

    fn origin_of_tab(&self, tab: &str) -> String {
        origin_of(&self.page(tab).0).unwrap_or_else(|| self.ctx.host())
    }

    fn spawn(&self, f: impl std::future::Future<Output = ()> + Send + 'static) {
        let h = tokio::spawn(f);
        let mut t = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        t.retain(|h| !h.is_finished());
        t.push(h);
    }

    fn open_input(&self, open: bool) {
        *self.input_open.lock().unwrap_or_else(|p| p.into_inner()) = open;
    }

    /// The user takes the page: its fields are read, then the input is let through. Returns the tabs read.
    async fn user_takes(&self) -> usize {
        let _turn = self.turn.lock().await;
        let n = self.web.begin_user_control().await;
        self.open_input(true);
        n
    }

    /// The user's edits still in the current documents of a tab. Edits recognised only now (a dialog was open when the user
    /// gave control back, a page of the history came back) are described first.
    async fn edits_in(&self, tab: &str) -> Vec<ElementInfo> {
        let live: HashSet<String> = self.web.edited_fields(tab).into_iter().collect();
        let known: HashSet<String> = self.user_edits.lock().unwrap_or_else(|p| p.into_inner()).iter().map(|e| e.reference.clone()).collect();
        for r in live.iter().filter(|r| !known.contains(*r)).take(MAX_EDITS_DESCRIBED) {
            if let Ok(e) = self.web.describe(r).await {
                self.user_edits.lock().unwrap_or_else(|p| p.into_inner()).push(e);
            }
        }
        self.user_edits.lock().unwrap_or_else(|p| p.into_inner()).iter().filter(|e| e.tab == tab && live.contains(&e.reference)).cloned().collect()
    }
}

/// A session as listed for an agent or the sessions panel. Title and URL are redacted.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub name: String,
    pub id: u64,
    /// The fixed audit key (`<transport>-<uid>`): what a held call's `session` carries.
    pub key: String,
    pub purpose: String,
    /// The current page's origin.
    pub origin: String,
    /// The current page as origin and path.
    pub url: String,
    pub title: String,
    pub tabs: usize,
    /// `READY`, `PAUSED`, `ENDED`.
    pub state: &'static str,
    pub holder: Option<ConversationId>,
    pub idle_secs: u64,
    pub created_ms: u64,
    pub paused_by: Option<String>,
    pub paused_since_ms: Option<u64>,
    /// The size of the picture in the window's view (frame pixels: the viewport times the device scale).
    pub view: (u32, u32),
    /// Where the browser runs: `core` or `local`.
    pub placement: &'static str,
    /// The person's own session: the custody (`person.rs`); `None` for an agent's session.
    pub person: Option<person::PersonInfo>,
    /// The SSH tunnel the panel is reached through (`via`); `None` for a direct session.
    pub tunnel: Option<tunnelled::TunnelInfo>,
}

/// What a gated call read from the page before the action lock, to be read again under it (job-4edi,
/// [`WebManager::gated`]).
#[derive(Default)]
struct Recheck<'a> {
    /// The element by its reference, as described.
    element: Option<(&'a str, &'a ElementInfo)>,
    /// What a click on the element of a reference activates.
    click: Option<(&'a str, &'a Activation)>,
    /// What a key does in a tab: the element of a reference or the focused one, and what the key activates.
    key: Option<(&'a str, Option<&'a str>, &'a KeyPress, &'a Activation)>,
    /// The option of the element's list, by its index and label.
    option: Option<(usize, &'a str)>,
    /// The open dialog of a tab: its kind and message.
    dialog: Option<(&'a str, &'a str, &'a str)>,
    /// The unfinished line an input continues, in the element of a reference.
    line: Option<(&'a str, &'a lines::LineInput)>,
    /// Whether an element that became a password or one-time-code field counts as the same (`type` asks the user then).
    secret_may_change: bool,
}

/// A held call through the gate.
struct GateCall<'a> {
    tool: &'static str,
    /// The argument the checked text came from, for an incident.
    field: &'static str,
    /// Text the agent sent (checked for a secret); empty for none.
    text: &'a str,
    exact: String,
    display: String,
    /// The element whose picture the approval panel shows.
    picture: Option<String>,
    action: UnmeasuredAction,
    /// The label that made the call risky (an element's name, an option, a dialog's message, a key).
    label: String,
    origin: String,
    tab: String,
    element: Option<(String, String)>,
    /// The secret in `text`.
    secret: Option<&'a SecretCall>,
}

/// What `tmux_web_wait` waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitFor {
    Load,
    Text(String),
    Element { role: Option<String>, name: Option<String> },
}

/// This manager's protocol, as the workspace gate names it.
const PROTOCOL: &str = "web";

/// Who opens a session.
pub(crate) enum Opener<'a> {
    Agent(&'a ConversationId),
    Person(&'a person::PersonOpen),
}

/// All web sessions of the agents.
pub struct WebManager {
    me: Weak<WebManager>,
    audit: Arc<Writer>,
    responder: Arc<dyn WebResponder>,
    settings: WebSettings,
    /// Whether new sessions run their browser on the operator's computer unless asked otherwise: the setting
    /// [`WebSettings::web_local`] at the start, then whatever the window's switch says ([`WebManager::set_web_local`]).
    web_local: AtomicBool,
    book: LeaseBook,
    sessions: Mutex<Vec<Arc<Session>>>,
    /// Why a session ended, and who had opened it, by name.
    ended: Mutex<HashMap<String, (String, Option<ConversationId>)>>,
    /// Asks the person before an agent of a workspace works on a host of another one (`partnerit_tool_common::workspace`).
    workspace_gate: GateSlot,
    next_id: AtomicU64,
    /// Keeps two opens of one session name apart until the session is listed (not through its first load, job-0nd).
    open_lock: tokio::sync::Mutex<()>,
    approvals: OnceLock<Arc<Approvals>>,
    /// The session's input count when each hold was made, by approval id.
    markers: Mutex<HashMap<String, u64>>,
    /// The picture of each held element (PNG), by approval id, with the session's id.
    pictures: Mutex<HashMap<String, (u64, Vec<u8>)>>,
    incidents: Arc<SinkSlot>,
    known: KnownCertificates,
    changes: watch::Sender<u64>,
    sweep: SweepReport,
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    download_listener: Mutex<Option<DownloadListener>>,
    local: Arc<LocalBrowsers>,
    /// Opens the SSH tunnels of `via` (`tunnelled.rs`); unset: `via` is refused.
    tunnels: OnceLock<Arc<dyn crate::tunnel::Tunnels>>,
    /// Opens the `kubectl port-forward`s of `kubernetes` (`tunnelled.rs`, job-kps7); unset: `kubernetes` is refused.
    kube_tunnels: OnceLock<Arc<dyn crate::tunnel::KubeTunnels>>,
    /// Opens the Session Manager port forwards of `aws_ssm` (`tunnelled.rs`, job-m9st); unset: `aws_ssm` is refused.
    ssm_tunnels: OnceLock<Arc<dyn crate::tunnel::SsmTunnels>>,
    /// Opens the IAP TCP forwards of `gcp_iap` (`tunnelled.rs`, job-3ie8); unset: `gcp_iap` is refused.
    iap_tunnels: OnceLock<Arc<dyn crate::tunnel::IapTunnels>>,
    /// Opens the Azure Bastion tunnels of `azure_bastion` (`tunnelled.rs`, job-jh8v); unset: `azure_bastion` is refused.
    bastion_tunnels: OnceLock<Arc<dyn crate::tunnel::BastionTunnels>>,
    /// The core's own forwards that are being opened for sessions that are not listed yet (job-r56o).
    openings: Mutex<Vec<Arc<tunnelled::Opening>>>,
    /// The addresses the person let an agent open through a tunnel that ends elsewhere ([`crate::certs::key`]).
    confirmed_ends: Mutex<HashSet<String>>,
    /// The sessions whose tunnel failed or ended on its own, for [`tunnelled::LOST_KEPT`] (job-kti1).
    lost: Mutex<Vec<(std::time::Instant, SessionInfo)>>,
}

fn make_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The session name from a URL: `ai-web-<first label of the host, or the address with dashes>`.
pub fn default_name(url: &str) -> String {
    let origin = origin_of(url).unwrap_or_default();
    let host = origin.split_once("//").map(|(_, h)| h).unwrap_or(&origin);
    let (host, port) = match host.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        Some((h, p)) if h.ends_with(']') => (h, Some(p)),
        _ => (host, None),
    };
    let base = if host.starts_with('[') || host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        host.replace(['.', ':', '[', ']'], "-")
    } else {
        host.split('.').next().unwrap_or(host).to_string()
    };
    let base: String = base.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(40).collect();
    let base = base.trim_matches('-');
    match port {
        Some(p) => format!("ai-web-{base}-{p}"),
        None => format!("ai-web-{base}"),
    }
}

/// The exact text an approval is bound to: tool, origin, element and what is done.
fn exact(tool: &str, origin: &str, element: Option<&ElementInfo>, detail: &str) -> String {
    let (r, role, name) = element.map(|e| (e.reference.as_str(), e.role.as_str(), e.name.as_str())).unwrap_or_default();
    format!("web {tool}\n{origin}\n{r}\n{role}\n{name}\n{detail}")
}

fn describe_el(e: &ElementInfo) -> String {
    // An element that has no role is known to the person by its tag, if at all.
    format!("{} {}", if matches!(e.role.as_str(), "" | "generic" | "none") { &e.tag } else { &e.role }, serde_json::to_string(&e.name).unwrap_or_default())
}

fn element_json(e: &ElementInfo) -> Value {
    let mut v = json!({"reference": e.reference, "role": e.role, "name": e.name});
    if e.edited_by_user {
        v["edited_by_user"] = json!(true);
    }
    v
}

/// The dialog for a result, without the secrets the user gave.
fn dialog_json(s: &Session, d: &partnerit_web::DialogInfo) -> Value {
    json!({"kind": d.kind, "message": s.web.without_secrets(&d.message), "default_prompt": s.web.without_secrets(&d.default_prompt), "answer_with": "tmux_web_dialog"})
}

/// Where an element's document comes from ([`WebManager::destination`]): its origin, the page's origin when the document
/// is a frame of another one, and whether it is sandboxed.
type Destination = (String, Option<String>, bool);

/// The tab's page for the text of an approval, with the frame's own origin when the element is in a frame of another one, and
/// the end of the tunnel the input goes to.
fn shown_place(s: &Session, tab: &str, (origin, of_page, sandboxed): &Destination) -> String {
    let page = shown_address(s, &s.page(tab).0);
    let place = match (of_page, sandboxed) {
        (Some(_), true) => format!("{page}, inside a sandboxed frame of {origin}"),
        (Some(_), false) => format!("{page}, inside a frame of {origin}"),
        (None, _) => page,
    };
    match s.reached_through(origin) {
        Some(t) => format!("{place} (reached through {})", t.label()),
        None => place,
    }
}

/// The origin an approval is bound to: the element's own, and the page around it when it is another one.
fn bound_origin((origin, of_page, sandboxed): &Destination) -> String {
    let mut s = origin.clone();
    if *sandboxed {
        s.push_str(" sandboxed");
    }
    if let Some(p) = of_page {
        s.push_str(&format!(" in {p}"));
    }
    s
}

/// What an input activates besides its element, for the text an approval is bound to.
fn also_text(a: &Activation) -> String {
    a.also.iter().map(|e| format!("activates {} {}", e.reference, describe_el(e))).collect::<Vec<_>>().join("\n")
}

/// `detail` with the elements an input activates besides its own.
fn with_also(mut detail: Value, a: &Activation) -> Value {
    if !a.also.is_empty() {
        detail["activates"] = json!(a.also.iter().map(|e| json!({"role": e.role, "name": e.name})).collect::<Vec<_>>());
    }
    detail
}

fn same_element(a: &ElementInfo, b: &ElementInfo) -> bool {
    a.tab == b.tab && a.role == b.role && a.judged_name() == b.judged_name() && a.tag == b.tag
}

/// `detail` of an audit record with where a value or file went ([`WebManager::destination`]).
fn with_destination(mut detail: Value, (origin, page, sandboxed): &Destination) -> Value {
    detail["origin"] = json!(origin);
    if let Some(page) = page {
        detail["page_origin"] = json!(page);
    }
    if page.is_some() || *sandboxed {
        detail["sandboxed"] = json!(sandboxed);
    }
    detail
}

/// A copy or a paste above the clipboard's limit: nothing was moved.
fn clipboard_too_large() -> Fail {
    let limit = partnerit_web::MAX_CLIPBOARD_BYTES;
    Fail::new(code::USAGE, "too_large", format!("The clipboard text is larger than the limit of {limit} bytes. Nothing was copied.")).with("limit", json!(limit))
}

impl WebManager {
    /// The manager; sweeps the browser profiles left by earlier runs of the application (a killed window leaves its
    /// profile, spike 8.0) before the first session.
    pub fn new(audit: Arc<Writer>, responder: Arc<dyn WebResponder>, settings: WebSettings) -> Arc<WebManager> {
        let _ = make_private_dir(&settings.runtime_dir);
        let _ = make_private_dir(&settings.profile_root());
        let sweep = partnerit_web::sweep(&settings.profile_root());
        // Download directories of earlier runs: their sessions are gone.
        if let Ok(d) = std::fs::read_dir(settings.download_root()) {
            for e in d.flatten() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        let known = KnownCertificates::new(&settings.known_certificates);
        Arc::new_cyclic(|me| WebManager {
            me: me.clone(),
            audit,
            responder,
            book: LeaseBook::new(settings.lease_ttl),
            web_local: AtomicBool::new(settings.web_local),
            settings,
            sessions: Mutex::new(Vec::new()),
            ended: Mutex::new(HashMap::new()),
            workspace_gate: GateSlot::default(),
            next_id: AtomicU64::new(1),
            open_lock: tokio::sync::Mutex::new(()),
            approvals: OnceLock::new(),
            markers: Mutex::new(HashMap::new()),
            pictures: Mutex::new(HashMap::new()),
            incidents,
            known,
            changes: watch::channel(0).0,
            sweep,
            watchers: Mutex::new(Vec::new()),
            download_listener: Mutex::new(None),
            local: Arc::new(LocalBrowsers::default()),
            tunnels: OnceLock::new(),
            kube_tunnels: OnceLock::new(),
            ssm_tunnels: OnceLock::new(),
            iap_tunnels: OnceLock::new(),
            bastion_tunnels: OnceLock::new(),
            openings: Mutex::new(Vec::new()),
            confirmed_ends: Mutex::default(),
            lost: Mutex::new(Vec::new()),
        })
    }

    /// The browsers of the local sessions (the core program connects the window link and the DevTools streams).
    pub fn local_browsers(&self) -> &Arc<LocalBrowsers> {
        &self.local
    }

    /// Connects the approval gate. Without it a call that needs the user's approval is refused, fail closed.
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.approvals.set(approvals).is_ok()
    }

    /// Replaces where the incidents of the web routes go (default: the audit log).
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    /// Changes where new sessions run their browser when `tmux_web_open` names no placement; sessions that are open
    /// stay where they are.
    pub fn set_web_local(&self, on: bool) {
        self.web_local.store(on, Ordering::SeqCst);
    }

    /// Whether new sessions run their browser on the operator's computer unless asked otherwise.
    pub fn web_local(&self) -> bool {
        self.web_local.load(Ordering::SeqCst)
    }

    pub fn settings(&self) -> &WebSettings {
        &self.settings
    }

    /// The audit log the manager writes to.
    pub fn audit(&self) -> Arc<Writer> {
        self.audit.clone()
    }

    /// What the sweep at the start removed and kept.
    pub fn sweep_report(&self) -> &SweepReport {
        &self.sweep
    }

    /// A counter that changes whenever a session starts, ends, changes its page, title or tabs, or is paused or
    /// resumed: the sessions panel re-reads [`WebManager::list`] on a change.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn bump(&self) {
        self.changes.send_modify(|v| *v += 1);
    }

    /// The picture (PNG) of the element a held call is about, for the approval panel.
    pub fn held_picture(&self, approval: &str) -> Option<Vec<u8>> {
        self.pictures.lock().unwrap_or_else(|p| p.into_inner()).get(approval).map(|p| p.1.clone())
    }

    fn all(&self) -> Vec<Arc<Session>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn by_name(&self, name: &str) -> Option<Arc<Session>> {
        self.all().into_iter().find(|s| s.name() == name)
    }

    /// Records a file that crossed the link (`file_transfer`: direction, name, size, outcome; never the content). A
    /// session that is gone is recorded without its key.
    pub fn record_file_transfer(&self, session: &str, data: Value) {
        match self.by_name(session) {
            Some(s) => record_with(&self.audit, &s.ctx.user_context(), &s.name(), "file_transfer", data),
            None => record_with(&self.audit, &partnerit_audit::Context::default(), session, "file_transfer", data),
        }
    }

    /// Sets who is told when a kept download has finished (the window shows it and fetches it).
    pub fn set_download_listener(&self, listener: DownloadListener) {
        *self.download_listener.lock().unwrap_or_else(|p| p.into_inner()) = Some(listener);
    }

    /// The named session, for the window.
    pub fn session(&self, name: &str) -> Option<Arc<Session>> {
        self.by_name(name)
    }

    fn shield(&self, s: &Session, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- leases

    fn lease(&self, s: &Session, who: &ConversationId, reservation: Duration) -> Result<Ticket<'_>, Fail> {
        let ttl = self.settings.lease_ttl.as_secs();
        self.book
            .acquire(&self.audit, &s.ctx, who, reservation, |prev| {
                format!(
                    "NOTE: took over web session '{}' from another conversation ({}): it released the session or was idle for more than {} s. The page may show ITS results; do not take them for yours. Take a snapshot first: references from before are not yours.",
                    s.name(), prev.id8(), ttl
                )
            })
            .map_err(|e| self.busy(s, who, e))
            .map(|mut t| {
                t.notes.extend(self.handed_note(s));
                t
            })
    }

    /// Held by another conversation: nothing was done. Also the person's custody: see `person_refused`.
    fn busy(&self, s: &Session, who: &ConversationId, e: LeaseError) -> Fail {
        let (holder, idle_secs, requester_lost_it) = match e {
            LeaseError::HeldByOther { holder, idle_secs, requester_lost_it } => (holder, idle_secs, requester_lost_it),
            LeaseError::HeldByPerson { delegated_to, requester_lost_it, .. } => {
                return self.person_refused(s, who, delegated_to, requester_lost_it);
            }
        };
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_lease_refused", json!({"holder": holder, "idle_secs": idle_secs}));
        let ttl = self.settings.lease_ttl.as_secs();
        let first = if requester_lost_it {
            format!("This conversation LOST web session '{}' to another agent conversation ({holder}), after {ttl} s of idle time of this conversation or by the user's takeover. NOTHING was done.", s.name())
        } else {
            format!("Web session '{}' is held by another agent conversation ({holder}). NOTHING was done on the page.", s.name())
        };
        Fail::new(
            code::NOT_OWNER,
            "held_by_other_conversation",
            format!(
                "session={} state=HELD_BY_AGENT owner={holder} idle={idle_secs}s\n{first}\nDo not fight for the session; ask the user what to do next:\n  - wait: the session becomes free after {ttl} s of idle time of the other conversation (or when it releases it)\n  - take over: only the user can do that, in the application's sessions panel (the other conversation then loses the session)\n  - open another session with tmux_web_open and another `name`.",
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
    fn person_refused(&self, s: &Session, who: &ConversationId, delegated_to: Option<String>, taken_back: bool) -> Fail {
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_person_refused", json!({"taken_back": taken_back, "delegated": delegated_to.is_some()}));
        let n = s.name();
        let first = match (&delegated_to, taken_back) {
            (_, true) => format!("The person took web session '{n}' back from this conversation. NOTHING was sent and nothing was read."),
            (Some(d), false) => format!("Web session '{n}' is the person's own session; the person handed it to another agent conversation ({d}). NOTHING was sent and nothing was read."),
            (None, false) => format!("Web session '{n}' is the person's own session, opened in the application's window. NOTHING was sent and nothing was read."),
        };
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\n{first}\nDo not try to act in this session another way. If you need it, ask the person once with session_request (protocol \"web\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop. You may open a separate session of your own with tmux_web_open: a separate browser does not disturb the person."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// The user's takeover from the sessions panel, with the human's consent. Not a tool. Returns the previous holder.
    pub fn takeover(&self, name: &str, who: &ConversationId, consent: Consent) -> Result<Option<ConversationId>, LeaseError> {
        let Some(s) = self.by_name(name) else { return Ok(None) };
        let acq = self.book.leases().takeover(&s.id(), who, consent, s.ctx.sends())?;
        s.ctx.set_actor(who);
        if acq.forced || acq.previous_holder.is_some() {
            event(&self.audit, &s.ctx, Event::LeaseTakenOver { from: acq.previous_holder.clone() });
        }
        self.bump();
        Ok(acq.previous_holder)
    }

    // ---- choosing a session

    fn setup_instructions() -> &'static str {
        "Open a web session with tmux_web_open: the address of the system's web panel and what you need it for, and `via` (the SSH account and host) when the panel is reachable only through an SSH host, or `kubernetes` (context, namespace, service, port) when it is reachable only inside a Kubernetes cluster, or `aws_ssm` (profile, instance id, port) when it is on a private AWS host reachable only through Session Manager, or `gcp_iap` (project, zone, instance, port) when it is on a private Google Cloud instance reachable only through IAP, or `azure_bastion` (subscription, bastion, resource_group, target, port) when it is on a private Azure VM reachable only through Azure Bastion. The user answers the questions about new sites and certificates and enters passwords (also the SSH password of a tunnel) in the application's window; you do not see them."
    }

    /// The named session; without a name, the one this conversation holds, or the only one.
    fn resolve(&self, who: &ConversationId, name: Option<&str>) -> Result<Arc<Session>, Fail> {
        // An agent in a workspace: a session it may not use is not there, with the words of a name that does not exist.
        let gated = self.workspace_gate.of(who).is_some();
        let all: Vec<_> = if gated { self.all().into_iter().filter(|s| self.workspace_gate.usable(who, PROTOCOL, &s.name())).collect() } else { self.all() };
        if let Some(n) = name {
            if let Some(s) = all.iter().find(|s| s.name() == n) {
                return Ok(s.clone());
            }
            let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| !gated || opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
            let msg = match ended {
                Some(why) => format!("Web session '{}' has ended: {why}. {}", shown(n), Self::setup_instructions()),
                None => format!(
                    "There is no web session '{}'. Sessions: {}. {}",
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
        // Without a name, the person's own sessions are skipped unless handed to the caller (design 7.1): they are named
        // only on purpose, and then refused with the way to ask for them.
        // Job-w646.17 (design 7.6): a session the person took back from this conversation is still the one it means
        // when there is no other to pick; its lease check says so, instead of `no_session`.
        let lost = all.iter().find(|s| s.person.is_some() && self.book.leases().taken_back_from(&s.id(), who)).cloned();
        let all: Vec<_> = all.into_iter().filter(|s| !self.person_not_for(s, who)).collect();
        match all.len() {
            0 => match lost {
                Some(s) => Ok(s),
                None => Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no web session. {}", Self::setup_instructions()))),
            },
            1 => Ok(all[0].clone()),
            _ => Err(Fail::new(
                code::BUSY,
                "several_sessions",
                format!(
                    "Several web sessions are open; name one in the `session` parameter (do not take one held by another conversation): {}",
                    all.iter().map(|s| format!("{} [{}]", s.name(), self.book.leases().describe(&s.id(), who))).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }

    fn alive(&self, s: &Session, who: Option<&ConversationId>) -> Result<(), Fail> {
        if s.ended() {
            let why = s.web.end_reason().map(|r| r.message()).unwrap_or_else(|| "the session was closed".into());
            return Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Web session '{}' has ended ({why}). Nothing was done. {}", s.name(), Self::setup_instructions())));
        }
        if s.placement == Placement::Local && !s.window_attached() {
            // The summary is the session's purpose and a fixed sentence: no host, no URL.
            self.responder.record_refused(
                "web_window_detached",
                &s.name(),
                who.map(|w| w.as_str()),
                &format!("{}: the session's browser runs on the window's computer, and no window is connected", s.purpose),
            );
            return Err(Self::detached().with("session", json!(s.name())));
        }
        Ok(())
    }

    /// A local session's call while its window is not linked: refused at once, never moved to the core's computer.
    fn detached() -> Fail {
        Fail::new(
            code::NOT_AVAILABLE,
            "web_window_detached",
            "The operator's window is not connected; this session's browser runs on that window's computer. Nothing was done. Try again when the window is back, or tell the user; for unattended work open the session with placement `core`.",
        )
    }

    fn not_paused(&self, s: &Session) -> Result<(), Fail> {
        if s.paused() {
            return Err(Self::users_control(s));
        }
        Ok(())
    }

    /// The session is still this conversation's to use: the person did not take control, and no other conversation took it
    /// over, while the call waited (for the action lock, for an approval) or read the page.
    fn still(&self, s: &Session, who: &ConversationId) -> Result<(), Fail> {
        self.not_paused(s)?;
        self.book.leases().check(&s.id(), who).map_err(|e| self.busy(s, who, e))
    }

    fn users_control(s: &Session) -> Fail {
        Fail::new(
            code::BUSY,
            "paused",
            "The user has control of the page: nothing was done, and the page is not read meanwhile (what the user types is theirs). Wait; the user hands control back in the application.",
        )
        .with("session", json!(s.name()))
        // Waiting for the user, not a failure (job-mltw): a normal result whose first line says nothing was done.
        .pending(format!("NOT DONE — the user has control of session '{}'.", s.name()), None)
    }

    /// A reference is this conversation's only after its own snapshot of the session.
    fn baseline(&self, s: &Session, who: &ConversationId) -> Result<(), Fail> {
        if s.baseline.lock().unwrap_or_else(|p| p.into_inner()).as_ref() != Some(who) {
            return Err(Fail::new(
                code::USAGE,
                "no_snapshot",
                "Take a snapshot first (tmux_web_snapshot): elements are addressed by the references of this conversation's last snapshot of the session. Nothing was done.",
            )
            .with("session", json!(s.name())));
        }
        Ok(())
    }

    /// One action at a time per session.
    async fn action<'a>(&self, s: &'a Session) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        match tokio::time::timeout(LOCK_WAIT, s.action.lock()).await {
            Ok(g) => Ok(g),
            Err(_) => Err(Fail::new(code::BUSY, "locked", format!(
                    "Another action on session '{}' held the session's action lock for more than {} s, and only one action at a time may use a session. Nothing was done. Wait, take a snapshot to see what that action did, then call again.",
                    s.name(),
                    LOCK_WAIT.as_secs()
                ))),
        }
    }

    /// The action lock for a call that the approval gate may let through, taken BEFORE the gate (job-jxay); `None` for
    /// a call the gate will hold.
    ///
    /// The gate's redemption checks that nothing was done in the session since the hold (`still_same` in
    /// [`WebManager::gate`], the send count of the session's context), which only means something when no other action
    /// can come between that check and the approved one. The lock used to be taken after the gate, so another call of
    /// the same conversation already waiting for it acted between them. Held from before the gate to after the action,
    /// the check and the action are one step (the design of `partnerit-ssh`'s `SshManager::operation`, job-4lj.137;
    /// see the RDP tools' `action_for_gate`). Taken after the element is described and, for `type`, after a password
    /// field was handed to the user (that waits for the user and must not hold the session). Not taken for a call the
    /// gate will hold: nothing is done, and the hold's picture of the element is the application's own read. The
    /// redemption is immediate, so the lock is held no longer than before but for that check. Bounded by
    /// [`LOCK_WAIT`].
    async fn action_for_gate<'a>(&self, s: &'a Session, block: &Option<Block>, approval: Option<&str>) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Fail> {
        if approval.is_none() && matches!(block, Some(Block::NeedsApproval { .. })) {
            return Ok(None);
        }
        self.action(s).await.map(Some)
    }

    /// The gate of an action under the lock of [`WebManager::action_for_gate`]: the lock, the user's pause checked again
    /// after the wait, the gate, and the lock to hold through the action.
    ///
    /// What the call read from the page before the lock (the element, the option, the focused element, the dialog) is
    /// read again under it and must be the same (`recheck`, job-4edi): another action, or the page itself, may have
    /// changed it while this call waited, and then the gate's decision and the recorded description would be about
    /// another element than the one acted on. The element is not described under the lock in the first place because
    /// the gate's decision depends on it: a call the gate holds takes no lock, and a password field is handed to the
    /// user without holding the session (see `action_for_gate`).
    async fn gated<'a>(&self, s: &'a Arc<Session>, who: &ConversationId, call: &GateCall<'_>, block: Option<Block>, approval: Option<&str>, recheck: &Recheck<'_>) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        let g = self.action_for_gate(s, &block, approval).await?;
        // The human or another conversation may have taken the session while this call waited.
        self.still(s, who)?;
        if g.is_some() {
            // Before the gate, so an approval is not used up by a call that then does nothing.
            self.recheck(s, recheck).await?;
        }
        self.gate(s, who, call, block, approval).await?;
        // Only reached without a lock when the gate let a call through that `action_for_gate` expected it to hold,
        // which it does not do; taken here then, as before.
        match g {
            Some(g) => Ok(g),
            None => {
                let g = self.action(s).await?;
                self.still(s, who)?;
                self.recheck(s, recheck).await?;
                Ok(g)
            }
        }
    }

    /// Reads again under the action lock what a gated call read before it (job-4edi); see [`WebManager::gated`].
    async fn recheck(&self, s: &Session, r: &Recheck<'_>) -> Result<(), Fail> {
        let changed = |what: String| Self::changed(s, &what);
        if let Some((reference, input)) = r.line {
            if !s.same_line(reference, input) {
                return Err(changed(format!("another call typed into the element {reference}")));
            }
        }
        let same = |a: &ElementInfo, b: &ElementInfo| same_element(a, b) && (r.secret_may_change || a.secret == b.secret);
        if let Some((reference, seen)) = r.element {
            let now = s.web.describe(reference).await.map_err(|e| self.fail(s, e))?;
            if !same(seen, &now) {
                return Err(changed(format!("the element {reference} was {} and is now {}", describe_el(seen), describe_el(&now))));
            }
        }
        if let Some((reference, seen)) = r.click {
            let now = s.web.click_activation(reference).await.map_err(|e| self.fail(s, e))?;
            Self::same_activation(s, seen, &now)?;
        }
        if let Some((tab, reference, key, seen)) = r.key {
            let now = self.key_activation(s, tab, reference, key).await?;
            Self::same_activation(s, seen, &now)?;
            if seen.element.as_ref().map(|e| e.secret) != now.element.as_ref().map(|e| e.secret) {
                return Err(changed("the field is of another kind now".into()));
            }
        }
        if let (Some((reference, _)), Some((index, label))) = (r.element, r.option) {
            let info = s.web.select_options(reference).await.map_err(|e| self.fail(s, e))?;
            if info.options.get(index).map(|o| o.label.as_str()) != Some(label) {
                return Err(changed(format!("the list no longer has the option {} in its place", serde_json::to_string(&s.web.without_secrets(label)).unwrap_or_default())));
            }
        }
        if let Some((tab, kind, message)) = r.dialog {
            match s.web.dialog(tab) {
                Some(d) if d.kind == kind && d.message == message => {}
                Some(_) => return Err(changed("another dialog of the page is open".into())),
                None => return Err(self.fail(s, WebError::NoDialog)),
            }
        }
        Ok(())
    }

    fn changed(s: &Session, what: &str) -> Fail {
        Fail::new(code::BUSY, "element_changed", format!(
            "The page changed while this call waited for the session: {what}. Nothing was done, because the check of the call was about what the page showed before. Take a snapshot and call again."
        ))
        .with("session", json!(s.name()))
    }

    /// Refuses an input that would act on other elements than the ones the gate judged.
    fn same_activation(s: &Session, seen: &Activation, now: &Activation) -> Result<(), Fail> {
        if seen.same_as(now) {
            return Ok(());
        }
        let list = |a: &Activation| match a.all().map(describe_el).collect::<Vec<_>>().join(" and ") {
            t if t.is_empty() => "no element".to_string(),
            t => t,
        };
        Err(Self::changed(s, &match seen.element.as_ref().map(|e| &e.reference) == now.element.as_ref().map(|e| &e.reference) {
            true => format!("the input would have acted on {} and would now act on {}", list(seen), list(now)),
            false => "another element has the focus".into(),
        }))
    }

    /// What a key does, without a reference to the focused element ([`WebSession::key_activation`]). When it cannot be told
    /// where the focus is, a key that neither activates nor types goes through (scrolling, Escape).
    async fn key_activation(&self, s: &Session, tab: &str, reference: Option<&str>, key: &KeyPress) -> Result<Activation, Fail> {
        match s.web.key_activation(tab, reference, key).await {
            Err(WebError::Undetermined(_)) if reference.is_none() && !key.activates() && !guard::types_character(key) => Ok(Activation::default()),
            r => r.map_err(|e| self.fail(s, e)),
        }
    }

    /// Where the element's own document comes from: an element in a frame of another site is not the page's.
    async fn place(&self, s: &Session, el: &ElementInfo) -> Result<Destination, Fail> {
        let field = s.web.field_state(&el.reference).await.map_err(|e| self.fail(s, e))?;
        Ok(Self::destination(s, &el.tab, &field))
    }

    /// The tool's error for a library error.
    fn fail(&self, s: &Session, e: WebError) -> Fail {
        let name = s.name();
        let f = match &e {
            WebError::UnknownReference(_) | WebError::StaleReference(_) => {
                Fail::new(code::USAGE, e.code(), format!("{e}. Nothing was done; take a new snapshot (tmux_web_snapshot) and use its references."))
            }
            WebError::NavigationRefused(_) => Fail::new(
                code::BLOCKED,
                "origin_refused",
                "The user refused this site; it stays refused until the session ends. Do not try it again and do not try to reach it another way; tell the user what you need.",
            ),
            WebError::NavigationUnanswered(_) if self.no_operator() => Fail::new(
                code::BLOCKED,
                NO_OPERATOR_WINDOW,
                refusal_text("A new site needs the user's permission. The page was not loaded, and nothing was decided about the site: when the user is at the window, call tmux_web_navigate again, and they are asked."),
            )
            .with(operator::FIELD, json!("none")),
            WebError::NavigationUnanswered(url) => Fail::new(
                code::TIMEOUT,
                "origin_unanswered",
                format!("The page was not loaded: {} is new to this session and nobody answered the question about it, so nothing was decided. Tell the user; when they are at the window, call tmux_web_navigate again, and they are asked again.", origin_of(url).unwrap_or_else(|| "the site".into())),
            ),
            // Waiting for the user's answer, not a failure (job-mltw).
            WebError::NavigationPending(_) => Fail::new(code::TIMEOUT, "origin_pending", "The navigation still waits for the server, or for the user's answer about the new site or its certificate. Wait, then take a snapshot.")
                .pending("WAITING — the navigation still waits for the server or for the user's answer.", None),
            WebError::DialogOpen => {
                let mut f = Fail::new(code::BUSY, "dialog_open", "A dialog of the page is open and must be answered first (tmux_web_dialog). Nothing was done.");
                if let Some(d) = s.web.dialog(&s.current_tab()) {
                    f = f.with("dialog", dialog_json(s, &d));
                }
                f
            }
            WebError::NoDialog => Fail::new(code::USAGE, "no_dialog", "No dialog of the page is open, so there is nothing to accept or dismiss. Nothing was done. Take a snapshot to see what the page shows."),
            WebError::NotSelected(_) => Fail::new(code::BUSY, e.code(), format!("{e}. The key press reached the page, but the page does not show this option. Take a snapshot to see its state.")),
            WebError::NoHistory => Fail::new(code::USAGE, "no_history", "There is no earlier page in this tab, so going back has nowhere to go. Nothing was done. Open an address with tmux_web_navigate instead."),
            // Job-mltw: agents repeated a click on a covered element several times in a row; the answer now says that
            // the same reference fails again and what to do instead.
            WebError::WrongElement(d) if wrong_element_next(d).is_some() => Fail::new(
                code::USAGE,
                e.code(),
                format!("{e}. Nothing was done. Repeating this call with the same reference will fail again. {}", wrong_element_next(d).unwrap_or_default()),
            ),
            WebError::WrongElement(_) | WebError::NoSuchOption(_) | WebError::InvalidUrl(_) | WebError::NoSuchTab(_) => Fail::new(code::USAGE, e.code(), format!("{e}. Nothing was done.")),
            WebError::Undetermined(_) => Fail::new(code::BLOCKED, e.code(), format!("{e}. Nothing was done, because the user could not be asked about the right element. Take a snapshot and act on an element by its reference, or ask the user to do it (tmux_web_ask_user).")),
            WebError::Changed(_) => Fail::new(code::BUSY, e.code(), format!("{e}. Nothing was pressed. Take a snapshot and call again.")),
            WebError::UserInControl => return Self::users_control(s),
            WebError::RefusedField(k) => Fail::new(code::BLOCKED, "refused_field", format!("Not typed: a {} field is entered only by the user, because credentials must not pass through the agent. Nothing was typed. Ask the user to fill it in (tmux_web_ask_user), then take a snapshot.", k.as_str())),
            WebError::WindowDetached => Self::detached(),
            WebError::BrowserEnded => Fail::new(code::NOT_AVAILABLE, e.code(), format!("{e}. {}", Self::setup_instructions())),
            WebError::ProtocolTimeout(_) => Fail::new(code::TIMEOUT, e.code(), format!("{e}; the page may be busy. Take a snapshot to see its state.")),
            _ => Fail::new(code::BUSY, e.code(), format!("{e}. It is not known how far the action went; take a snapshot to see the page before you repeat it.")),
        };
        f.with("session", json!(name))
    }

    /// Fields of the result every action shares: the page after it, the dialog it opened, the approval it used, the
    /// lease notes, the fields the user edited (without values). While the person has control nothing of the page is in it.
    async fn after(&self, s: &Session, v: &mut Value, dialog: Option<partnerit_web::DialogInfo>, approval: Option<&str>, notes: &[String]) {
        let tab = s.current_tab();
        let turn = s.web.persons_turn();
        // The browser's current title (the listed one can lag behind a loaded page).
        let (url, title) = match s.web.page_info(&tab).await {
            Ok(t) => (t.url, t.title),
            Err(_) => s.page(&tab),
        };
        v["session"] = json!(s.name());
        // Asked after the page was read, and with the turn from before it: a person who had control at any moment of the reading
        // may be in what was read, also one who has given it back since.
        let persons = s.paused() || turn.is_none() || s.web.persons_turn() != turn;
        if persons {
            v["page"] = json!({"not_read": "The user has control of the page: its address, title and dialogs are not read meanwhile."});
        } else {
            v["page"] = page_json(s, &url, &title);
            if let Some(t) = origin_of(&url).and_then(|o| s.reached_through(&o)) {
                v["page"]["reached_through"] = json!(t.label());
            }
        }
        let tabs = s.web.tabs().len();
        if tabs > 1 {
            v["tabs"] = json!(tabs);
        }
        if let Some(d) = dialog.or_else(|| s.web.dialog(&tab)).filter(|_| !persons) {
            v["dialog"] = dialog_json(s, &d);
        }
        if let Some(a) = approval {
            v["approval"] = json!(a);
        }
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
    }

    // ---- open

    /// `tmux_web_open`: a new browser with a fresh profile, the starting origin allowed (the agent named it), the page
    /// loaded. The user is asked about every other origin, about certificates, and for passwords.
    pub async fn open(&self, who: &ConversationId, url: &str, purpose: &str, name: Option<&str>) -> Result<Value, Fail> {
        self.open_placed(who, url, purpose, name, None).await
    }

    /// `tmux_web_open` with its `placement` (`core` or `local`; without it the core's setting `web_local` decides).
    pub async fn open_placed(&self, who: &ConversationId, url: &str, purpose: &str, name: Option<&str>, placement: Option<&str>) -> Result<Value, Fail> {
        self.open_via(who, url, purpose, name, placement, None).await
    }

    /// `tmux_web_open` with its `placement` and its `via`: the SSH host the panel is reached through (job-vygv,
    /// `tunnelled.rs`).
    pub async fn open_via(&self, who: &ConversationId, url: &str, purpose: &str, name: Option<&str>, placement: Option<&str>, via: Option<crate::tunnel::WebVia>) -> Result<Value, Fail> {
        self.open_through(who, url, purpose, name, placement, via.map(crate::tunnel::WebThrough::Ssh)).await
    }

    /// `tmux_web_open` with its `placement` and the way to the panel when it is not direct: an SSH host (`via`, job-vygv) or a
    /// `kubectl port-forward` the core runs (`kubernetes`, job-kps7), both in `tunnelled.rs`.
    pub async fn open_through(&self, who: &ConversationId, url: &str, purpose: &str, name: Option<&str>, placement: Option<&str>, through: Option<crate::tunnel::WebThrough>) -> Result<Value, Fail> {
        let r = self.open_raw(who, url, purpose, name, placement, through).await;
        let named = match &r {
            Ok(v) => v["session"].as_str().map(str::to_string),
            Err(f) => f.data["session"].as_str().map(str::to_string),
        };
        let sh = match named.and_then(|n| self.by_name(&n)) {
            Some(s) => self.shield(&s, who, "tmux_web_open"),
            None => Shield::new(
                None,
                partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
                partnerit_secrets::Where { system: origin_of(url), host: origin_of(url), session: None },
                "tmux_web_open",
            )
            .with_reach(PAGE_REACH),
        };
        self.done(sh, r)
    }

    fn check_url(url: &str) -> Result<String, Fail> {
        let origin = origin_of(url).ok_or_else(|| Fail::usage(format!(
            "`url` is '{}', which is not a web address: a page cannot be opened without a scheme and a host. Nothing was opened. Give the full address, for example https://panel.example.org/.",
            shown(&origin_and_path(url))
        )))?;
        if !(origin.starts_with("http://") || origin.starts_with("https://")) {
            return Err(Fail::usage(format!(
                "`url` has the scheme of {origin}, but only http and https addresses are opened: the browser is for web pages, and other schemes (file, ftp, javascript) would reach local files or run code. Nothing was opened. Give an http or https address."
            )));
        }
        Ok(origin)
    }

    async fn open_raw(&self, who: &ConversationId, url: &str, purpose: &str, name: Option<&str>, placement: Option<&str>, through: Option<crate::tunnel::WebThrough>) -> Result<Value, Fail> {
        let origin = Self::check_url(url)?;
        let placement = crate::local::placement(placement, self.web_local())
            .map_err(|p| Fail::usage(partnerit_desktop_tools::limits::not_one_of("placement", shown(&p), "`core` (the browser on the core's computer, the default) and `local` (on the operator's computer)", "the page is opened by one of these two browsers")))?;
        if purpose.trim().is_empty() {
            return Err(Fail::usage(partnerit_desktop_tools::limits::missing("purpose", "say what you need the page for; the user sees it in the question that asks whether the page may be opened", "Give a short purpose and call again.")));
        }
        if let Some(s) = guard::text_secret(purpose) {
            return Err(Fail::new(code::BLOCKED, "blocked_secret", format!("BLOCKED (secret in the purpose, rule {}): nothing was opened.", s.rule)));
        }
        let name = match name {
            Some(n) if valid_session_name(n) => n.to_string(),
            Some(n) => return Err(Fail::usage(format!(
                "The session name '{}' is not accepted: it must be `ai-` followed by letters, digits, '-' or '_' (for example ai-panel), so that every session of the agents is recognisable. Nothing was done. Give another name, or leave `name` out to get one made from the address.",
                shown(n)
            ))),
            None => default_name(url),
        };
        let gated = self.workspace_gate.of(who);
        if let Some(gate) = &gated {
            // Through a tunnel the SSH host is reached too (job-vygv): one question names both, as for VNC's `via`. The cluster
            // of a `kubectl port-forward` (job-kps7) is asked about by its opener, by the record its context reaches, and so
            // is the account of a Session Manager forward (job-m9st), the project of an IAP forward (job-3ie8) and the
            // subscription of a Bastion tunnel (job-jh8v).
            let ends = tunnelled::addresses(origin.as_str(), through.as_ref());
            gate.before_connect(who, &ends, PROTOCOL).await?;
        }
        // The tunnel first, before the open lock: its SSH questions may take the person a while, and a lock held through
        // them would hold up every other open (job-0nd). A name already in use is refused before any question.
        let mut opening = None;
        let tunnel = match &through {
            Some(t) => {
                if let Some(f) = self.by_name(&name).filter(|s| !s.ended()).map(|_| self.name_in_use(who, &name)) {
                    return Err(f);
                }
                opening = Some(self.opening(&name, t));
                let open = self.open_tunnel(&Opener::Agent(who), url, &name, t, opening.as_ref()).await.map_err(|f| self.tunnel_failed(&name, url, purpose, placement, t, f))?;
                // Once the tunnel is there, so that nobody is asked about one that cannot be opened. Nothing goes through it yet.
                if let Err(f) = self.confirm_end(who, url, &origin, &name, purpose, t, opening.as_ref()).await {
                    open.close("the address was not allowed for this tunnel").await;
                    return Err(f);
                }
                Some(open)
            }
            None => None,
        };
        let one = self.open_lock.lock().await;
        if self.by_name(&name).is_some_and(|s| !s.ended()) {
            if let Some(t) = &tunnel {
                t.close("the session name was taken meanwhile").await;
            }
            return Err(self.name_in_use(who, &name));
        }
        let s = match self.start_session(&name, url, &origin, purpose, placement, Opener::Agent(who), tunnel.clone()).await {
            Ok(s) => s,
            Err(f) => {
                if let Some(t) = &tunnel {
                    t.close("the browser of the web session could not be started").await;
                }
                return Err(f);
            }
        };
        self.unless_stopped(opening, &s, &Opener::Agent(who)).await?;
        // The lock keeps two opens of one name apart; from here the listed session does (`already_open`). Held through the
        // first load before job-0nd, so a question about one session's certificate or origin (up to the question limit)
        // held up every other open; the person's open (`person.rs`) already let go at this point.
        drop(one);
        if let Some(gate) = &gated {
            // A web page shows no identity the registry knows (it has no fingerprint of a web server's certificate), so for
            // the page this is the address again, for a host recorded meanwhile. The SSH host of a tunnel (`via`) is known by
            // its host key now (job-qmik). Nothing was sent to the page yet.
            self.identify(gate, &s, who).await?;
        }
        let (web, tab) = (s.web.clone(), s.current_tab());
        let t = self.lease(&s, who, self.settings.question_timeout + self.settings.load_wait + Duration::from_secs(30))?;
        s.ctx.note_send();
        // The time the person takes for a certificate, a redirect to another site or a sign-in is not the page's: with one
        // limit for both, an answer after it gave the agent an empty tab as the opened page (job-xbb4).
        let nav = web.navigate_asking(&tab, url, self.settings.load_wait, self.settings.question_timeout).await;
        let mut v = json!({"session": s.name(), "state": "READY", "purpose": purpose, "placement": placement.as_str()});
        let mut readable = true;
        match nav {
            Ok(n) => {
                readable = n.refused_certificate.is_none();
                self.navigated_json(&s, &mut v, &n);
            }
            Err(e) => {
                v["load_error"] = json!(self.fail(&s, e).message);
            }
        }
        let mut notes = t.notes.clone();
        notes.extend(self.person_session_note(&origin, who));
        if let Some(tun) = &s.tunnel {
            v["tunnel"] = tun.json();
            notes.push(format!(
                "The page keeps its own name ({origin}); its connections go through {}, every other site's directly from the core. The tunnel closes with the session.",
                tun.end().label()
            ));
        }
        self.after(&s, &mut v, None, None, &notes).await;
        // Without a page because of its certificate, `load_error` says what to do.
        if readable {
            v["next"] = json!("Take a snapshot (tmux_web_snapshot) to read the page and get the references of its elements.");
        }
        Ok(v)
    }

    /// The refusal of an open whose session name is in use.
    fn name_in_use(&self, who: &ConversationId, name: &str) -> Fail {
        if !self.workspace_gate.usable(who, PROTOCOL, name) {
            return Fail::new(code::BUSY, "name_taken", format!("The session name '{name}' is taken. Give another `name`."));
        }
        Fail::new(code::BUSY, "already_open", format!("Web session '{name}' is already open; use it (tmux_web_navigate, tmux_web_snapshot), or give another `name` for a second one."))
            .with("session", json!(name))
    }

    /// Sets the workspace gate (once). Sessions opened before it count as passed.
    pub fn set_workspace_gate(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.workspace_gate.set(gate)
    }

    /// The second question of an agent in a workspace: what the machine is. Until the answer the session is not the agent's;
    /// after a refusal, or when the call ends before the answer, it is disconnected.
    async fn identify(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<Session>, who: &ConversationId) -> Result<(), Fail> {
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

    async fn end_unjudged(&self, s: &Arc<Session>, why: &str) {
        self.end_session(s, EndReason::Application { code: "host_refused", text: why.to_string() }).await;
    }

    /// Who a session belongs to, for the gate: `address` is the origin it was opened with.
    pub fn standing(&self, name: &str) -> Option<SessionStanding> {
        let s = self.by_name(name)?;
        Some(SessionStanding {
            opener: s.passage.opener().cloned(),
            delegate: self.person_info(&s).and_then(|p| p.delegate),
            passed: s.passage.passed(),
            address: s.opened_origin.clone(),
            account: None,
        })
    }

    /// Starts the browser of a new session `name` and lists the session (no navigation yet): the agent's open, or the
    /// person's own session (`person.rs`), which the person holds from the start.
    async fn start_session(&self, name: &str, url: &str, origin: &str, purpose: &str, placement: Placement, opener: Opener<'_>, tunnel: Option<Arc<tunnelled::SessionTunnel>>) -> Result<Arc<Session>, Fail> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let downloads = self.settings.download_root().join(format!("web-{id}"));
        make_private_dir(&self.settings.download_root()).and_then(|_| make_private_dir(&downloads)).map_err(|e| Fail::new(code::NOT_AVAILABLE, "io_error", format!("The session's download directory could not be made: {e}")))?;
        let mut launch = LaunchOptions::new(self.settings.profile_root());
        launch.executable = self.settings.browser.clone();
        launch.device_scale = self.settings.device_scale;
        let call_timeout = launch.call_timeout;
        // A tunnelled session's browser on the core reaches its panel through the core's session proxy; a local one
        // through the relay, which routes it ([`WebManager::relay_decide`]). Both keep the panel's own name.
        if let (Placement::Core, Some(t)) = (placement, &tunnel) {
            match self.core_proxy(t).await {
                Ok((switches, check)) => {
                    launch.extra_switches = switches;
                    launch.proxied = Some(check);
                }
                Err(f) => {
                    let _ = std::fs::remove_dir_all(&downloads);
                    return Err(f);
                }
            }
        }
        let routes = tunnel.as_ref().map(|t| t.routes.clone()).unwrap_or_default();
        let opts = SessionOptions { launch, download_dir: downloads.clone(), viewport: self.settings.viewport, routes };
        let launched = match placement {
            Placement::Core => WebSession::launch(opts).await.map(|(w, rx)| (w, rx, None)),
            Placement::Local => match self.local.launch(name, call_timeout).await {
                Ok((browser, events, token)) => match WebSession::start(browser, events, opts).await {
                    Ok((w, rx)) => Ok((w, rx, Some(token))),
                    Err(e) => {
                        self.local.forget(&token);
                        Err(e)
                    }
                },
                Err(e) => Err(e),
            },
        };
        let (web, rx, local_token) = match launched {
            Ok(x) => x,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&downloads);
                if matches!(e, WebError::WindowDetached) {
                    return Err(Self::detached());
                }
                let (c, kind, advice) = match &e {
                    WebError::NoBrowser(_) => (code::NOT_AVAILABLE, "no_browser", "A Chromium-family browser (Chrome, Chromium or Edge) must be installed on this computer; tell the user."),
                    WebError::UnsupportedPlatform => (code::NOT_AVAILABLE, "unsupported_platform", "The web interface does not work on this system yet; tell the user."),
                    WebError::ProxyBypassed(_) => (code::NOT_AVAILABLE, "proxy_bypassed", "Do not try again; tell the user."),
                    _ => (code::BUSY, "launch_failed", "Tell the user what failed."),
                };
                return Err(Fail::new(c, kind, format!("The browser could not be started: {e}. {advice}")));
            }
        };
        let ctx = Arc::new(crate::ctx::new_ctx(id, name, self.settings.user_id.clone(), origin));
        match &opener {
            Opener::Agent(who) => ctx.set_actor(who),
            Opener::Person(p) => {
                if let Some(h) = &p.host_id {
                    ctx.set_host_id(h);
                }
            }
        }
        let tab = web.first_tab().unwrap_or_default();
        let s = Arc::new(Session {
            ctx: ctx.clone(),
            web: web.clone(),
            purpose: purpose.to_string(),
            tab: Mutex::new(tab.clone()),
            paused: AtomicBool::new(false),
            input_open: Mutex::new(false),
            turn: tokio::sync::Mutex::new(()),
            paused_by: Mutex::new(None),
            action: tokio::sync::Mutex::new(()),
            created_ms: now_ms(),
            baseline: Mutex::new(None),
            user_edits: Mutex::new(Vec::new()),
            downloads,
            refused_downloads: Mutex::new(HashSet::new()),
            kept_downloads: Mutex::new(Vec::new()),
            download_decisions: Mutex::new(HashMap::new()),
            finished_downloads: Mutex::new(HashMap::new()),
            cleaned: AtomicBool::new(false),
            ending: AtomicBool::new(false),
            tunnel_end: OnceLock::new(),
            last_page: OnceLock::new(),
            tasks: Mutex::new(Vec::new()),
            placement,
            local_token,
            relay_hosts: Mutex::new(HashMap::new()),
            relay_undecided: Mutex::new(HashMap::new()),
            relay_first: Mutex::new(HashMap::new()),
            relay_asks: Mutex::new(HashMap::new()),
            download_names: Mutex::new(HashMap::new()),
            person: match &opener {
                Opener::Agent(_) => None,
                Opener::Person(p) => Some(person::PersonState::new(p)),
            },
            passage: match &opener {
                Opener::Agent(who) => Passage::opened_by(who, &self.workspace_gate),
                Opener::Person(_) => Passage::of_person(),
            },
            opened_origin: origin.to_string(),
            lines: Mutex::default(),
            page_records: Mutex::new(PageRecords { since: Instant::now(), written: 0, left_out: 0 }),
            page_questions: AtomicUsize::new(0),
            certificates_refused: Mutex::default(),
            questions_open: AtomicUsize::new(0),
            tunnel,
        });
        let exe = web.browser().executable().clone();
        event(&self.audit, &ctx, Event::SessionOpened { transport: "web".into() });
        let mut opened = json!({"url": origin_and_path(url), "origin": origin, "purpose": purpose, "browser": format!("{:?}", exe.kind).to_lowercase(), "version": web.browser().version(), "placement": placement.as_str()});
        if let Some(t) = &s.tunnel {
            opened["tunnel"] = json!(t.tunnel.kind());
            if t.tunnel.kind() == "kubernetes" {
                // job-kps7: the context and what it forwards to; the `kube_forward_*` records have the command.
                opened["context"] = json!(t.tunnel.through());
                opened["forward"] = json!(t.tunnel.remote());
            } else if t.tunnel.kind() == "aws_ssm" {
                // job-m9st: the profile and what it forwards to; the `ssm_forward_*` records have the command.
                opened["profile"] = json!(t.tunnel.through());
                opened["forward"] = json!(t.tunnel.remote());
            } else if t.tunnel.kind() == "gcp_iap" {
                // job-3ie8: the project and what it forwards to; the `iap_forward_*` records have the command.
                opened["project"] = json!(t.tunnel.through());
                opened["forward"] = json!(t.tunnel.remote());
            } else if t.tunnel.kind() == "azure_bastion" {
                // job-jh8v: the subscription and what it forwards to; the `bastion_forward_*` records have the command.
                opened["subscription"] = json!(t.tunnel.through());
                opened["forward"] = json!(t.tunnel.remote());
            } else {
                opened["via"] = json!(t.tunnel.through());
                opened["remote"] = json!(t.tunnel.remote());
            }
        }
        if let Opener::Person(p) = &opener {
            // The person's own session (design 6.3): `opened_by: "user"` and no conversation.
            opened["opened_by"] = json!("user");
            opened["by"] = json!(p.by);
            if let Some(h) = &p.host_id {
                opened["host_id"] = json!(h);
            }
        }
        record_with(&self.audit, &ctx.audit_context(), name, "web_opened", opened);
        // The application's known certificates, decided ahead (a changed one is asked again).
        match self.known.all() {
            Ok(known) => {
                for (k, fp) in &known {
                    let of = crate::certs::origin_of_key(k);
                    if s.certificate_key(of) == *k {
                        web.decide_certificate(of, fp, true);
                    }
                }
            }
            Err(e) => eprintln!("[PartnerIT] the known certificates of web pages could not be read, so each is asked about: {e}"),
        }
        if let Some(t) = &s.tunnel {
            t.set_session(&s);
        }
        // The starting origin: the agent named it, or the person chose the panel (the chosen panel counts as an address
        // the person typed, design 4.2).
        web.decide_origin(origin, true);
        let by = if matches!(opener, Opener::Person(_)) { "user" } else { "agent" };
        record_with(&self.audit, &ctx.audit_context(), name, "web_origin_allowed", json!({"origin": origin, "by": by, "cause": "open", "top_level": true}));
        if let Opener::Person(p) = &opener {
            // A new key: no lease exists for it, so the hold cannot be refused. The person has control from the start
            // (the pause of work package 8.3, which lets the window's input, address bar and tabs through).
            let _ = self.book.leases().hold_for_person(&s.id(), &p.by);
            s.paused.store(true, Ordering::SeqCst);
            *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some((p.by.clone(), now_ms()));
            s.user_takes().await;
        }
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).push(s.clone());
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(name);
        self.forget_lost(name);
        self.spawn_events(&s, rx);
        self.watch_end(&s);
        self.bump();
        Ok(s)
    }

    fn navigated_json(&self, s: &Session, v: &mut Value, n: &Navigated) {
        s.ctx.set_host(&s.origin_of_tab(&n.tab));
        v["loaded"] = json!(n.loaded);
        if let Some(origin) = &n.refused_certificate {
            let refused = s.certificates_refused.lock().unwrap_or_else(|p| p.into_inner()).get(origin).cloned();
            v["load_error"] = json!(certificate_text(&s.web.without_secrets(origin), refused.as_ref(), s.web.certificate_blocked(origin)));
            if refused.is_some_and(|r| r.why == NO_OPERATOR_WINDOW) {
                v[operator::FIELD] = json!("none");
            }
        } else if let Some(e) = &n.error {
            v["load_error"] = json!(e);
        }
    }

    /// The session's event task: the questions to the user, the records, the panel's change counter.
    fn spawn_events(&self, s: &Arc<Session>, mut rx: mpsc::Receiver<SessionEvent>) {
        let weak_m = self.me.clone();
        let weak_s = Arc::downgrade(s);
        s.spawn(async move {
            while let Some(e) = rx.recv().await {
                let (Some(m), Some(s)) = (weak_m.upgrade(), weak_s.upgrade()) else { return };
                let last = matches!(e, SessionEvent::BrowserEnded { .. });
                m.on_event(&s, e);
                if last {
                    return;
                }
            }
        });
    }

    /// Who causes the API-driven changes of a session now: the user while the user has control (the agents' calls are
    /// refused then), otherwise the agent.
    fn actor_label(&self, s: &Session) -> &'static str {
        if s.paused() {
            "user"
        } else {
            "agent"
        }
    }

    /// A record of the session with the actor of [`WebManager::actor_label`]: the user's own context (no conversation)
    /// while the user has control.
    fn record_actor(&self, s: &Session, kind: &str, data: Value) {
        let ctx = if s.paused() { s.ctx.user_context() } else { s.ctx.audit_context() };
        record_with(&self.audit, &ctx, &s.name(), kind, data);
    }

    /// A record the page caused by itself, at most [`PAGE_RECORDS`] in a [`PAGE_RECORDS_PER`].
    fn record_of_page(&self, s: &Session, ctx: &partnerit_audit::Context, kind: &str, data: Value) {
        let mut r = s.page_records.lock().unwrap_or_else(|p| p.into_inner());
        if r.since.elapsed() >= PAGE_RECORDS_PER {
            self.left_out_records(s, &mut r);
            (r.since, r.written) = (Instant::now(), 0);
        }
        if r.written >= PAGE_RECORDS {
            r.left_out += 1;
            return;
        }
        r.written += 1;
        drop(r);
        record_with(&self.audit, ctx, &s.name(), kind, data);
    }

    /// The count of the records left out, in their place.
    fn left_out_records(&self, s: &Session, r: &mut PageRecords) {
        let n = std::mem::take(&mut r.left_out);
        if n > 0 {
            self.record_actor(s, "web_navigated", json!({"by": "page", "left_out": n, "within_s": r.since.elapsed().as_secs()}));
        }
    }

    /// Runs one of the page's own questions, or `decline` when too many are open.
    fn page_question<Q, D>(&self, s: &Arc<Session>, ask: impl FnOnce(Arc<WebManager>, Arc<Session>) -> Q, decline: impl FnOnce(Arc<Session>) -> D)
    where
        Q: std::future::Future<Output = ()> + Send + 'static,
        D: std::future::Future<Output = ()> + Send + 'static,
    {
        let Some(m) = self.me.upgrade() else { return };
        let Some(guard) = OpenQuestion::of(s) else {
            s.spawn(decline(s.clone()));
            return;
        };
        let q = ask(m, s.clone());
        s.spawn(async move {
            let _open = guard;
            q.await;
        });
    }

    fn on_event(&self, s: &Arc<Session>, e: SessionEvent) {
        match e {
            SessionEvent::TabOpened { tab, opener, .. } => {
                let by_page = opener.is_some();
                if opener.is_some_and(|o| o == s.current_tab()) {
                    s.set_tab(&tab);
                }
                self.record_actor(s, "web_tab", json!({"action": "opened", "by": if by_page { "page" } else { self.actor_label(s) }}));
                self.bump();
            }
            SessionEvent::TabClosed { .. } => {
                let _ = s.current_tab();
                self.record_actor(s, "web_tab", json!({"action": "closed"}));
                self.bump();
            }
            SessionEvent::TabChanged { tab, url, .. } => {
                if tab == s.current_tab() {
                    if let Some(o) = origin_of(&url) {
                        s.ctx.set_host(&o);
                    }
                }
                self.bump();
            }
            SessionEvent::Navigation(n) => {
                if n.question {
                    let (m, s2) = (self.me.upgrade(), s.clone());
                    if let Some(m) = m {
                        s.spawn(async move { m.ask_origin(&s2, n).await });
                    }
                } else if n.top_level {
                    let api = n.cause.as_deref() == Some("api");
                    let ctx = if s.paused() { s.ctx.user_context() } else { s.ctx.audit_context() };
                    if n.refused || n.unanswered {
                        // The user's earlier refusal, or a question nobody answered, decided it: nothing was opened (job-96pk).
                        let by = if n.refused { "remembered" } else { "unanswered" };
                        let data = json!({"origin": n.origin, "by": by, "cause": n.cause, "top_level": true, "url": recorded_address(s, &n.url)});
                        if api {
                            self.record_actor(s, "web_origin_refused", data);
                        } else {
                            self.record_of_page(s, &ctx, "web_origin_refused", data);
                        }
                    } else {
                        let data = json!({"url": recorded_address(s, &n.url), "cause": n.cause, "redirect": n.redirect, "by": if api { self.actor_label(s) } else { "page" }});
                        if api {
                            self.record_actor(s, "web_navigated", data);
                        } else {
                            self.record_of_page(s, &ctx, "web_navigated", data);
                        }
                    }
                }
            }
            SessionEvent::Dialog(d) => {
                record_with(&self.audit, &self.context_now(s), &s.name(), "web_dialog", json!({"kind": d.kind, "outcome": "opened", "by": "page"}));
                self.bump();
            }
            SessionEvent::DialogClosed { .. } => self.bump(),
            SessionEvent::Auth(a) => {
                let id = a.id;
                self.page_question(s, |m, s| async move { m.ask_auth(&s, a).await }, |s| async move {
                    let _ = s.web.answer_auth(id, partnerit_web::AuthAnswer::Cancel);
                });
            }
            SessionEvent::FileChooser(f) => {
                let id = f.id;
                self.page_question(s, |m, s| async move { m.ask_file(&s, f).await }, |s| async move {
                    let _ = s.web.answer_file_chooser(id, &[]).await;
                });
            }
            SessionEvent::DownloadStarted { id, url, suggested_name, .. } => {
                s.download_names.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), (suggested_name.clone(), 0));
                let declined = id.clone();
                self.page_question(s, |m, s| async move { m.ask_download(&s, id, url, suggested_name).await }, |s| async move {
                    s.download_names.lock().unwrap_or_else(|p| p.into_inner()).remove(&declined);
                    s.refused_downloads.lock().unwrap_or_else(|p| p.into_inner()).insert(declined.clone());
                    let _ = s.web.cancel_download(&declined).await;
                });
            }
            SessionEvent::DownloadFinished { id, completed, path, size } => {
                let refused = s.refused_downloads.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                if refused {
                    if let Some(p) = &path {
                        let _ = std::fs::remove_file(p);
                    }
                    if s.placement == Placement::Local {
                        s.web.window_request(json!({"remove_download": id}));
                    }
                }
                // A local session's file is the window's (`<id>` in its download directory): the core keeps its name
                // and size only, and stands for the file with an empty path.
                let path = if s.placement == Placement::Local && completed && !refused {
                    if let Some(e) = s.download_names.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&id) {
                        e.1 = size;
                    }
                    Some(PathBuf::new())
                } else {
                    path
                };
                self.record_of_page(s, &self.context_now(s), "web_download", json!({"outcome": if refused { "removed" } else if completed { "completed" } else { "failed" }}));
                if let (false, true, Some(p)) = (refused, completed, path) {
                    // A small download can finish before the user has answered: it waits for the answer.
                    let decided = s.download_decisions.lock().unwrap_or_else(|p| p.into_inner()).get(&id).copied();
                    match decided {
                        Some(true) => self.keep_download(s, id, p),
                        _ => {
                            s.finished_downloads.lock().unwrap_or_else(|p| p.into_inner()).insert(id, p);
                        }
                    }
                }
            }
            SessionEvent::Certificate(c) => {
                if let Some(m) = self.me.upgrade() {
                    let s2 = s.clone();
                    s.spawn(async move { m.ask_certificate(&s2, c).await });
                }
            }
            SessionEvent::Crashed { .. } => {
                record_with(&self.audit, &self.context_now(s), &s.name(), "web_crashed", json!({}));
                self.bump();
            }
            SessionEvent::BrowserEnded { .. } => {}
        }
    }

    /// No operator window is attached: the responder refused its question at once (it records the refused step).
    fn no_operator(&self) -> bool {
        !self.responder.operator_attached()
    }

    async fn ask<T>(&self, fut: Answer<T>) -> Option<T> {
        tokio::time::timeout(self.settings.question_timeout, fut).await.ok()
    }

    async fn ask_origin(&self, s: &Arc<Session>, n: partnerit_web::NavigationRequest) {
        let _open = person::QuestionOpen::new(s);
        let q = OriginQuestion {
            session: s.name(),
            conversation: self.book.leases().holder(&s.id()).map(|h| h.holder).or_else(|| s.passage.opener().cloned()),
            purpose: s.purpose.clone(),
            url: shown_address(s, &n.url),
            origin: n.origin.clone(),
            top_level: n.top_level,
            frame: n.frame_id.clone(),
            cause: n.cause.clone(),
            redirect: n.redirect,
            tunnel: s.reached_through(&n.origin),
            before_opening: false,
        };
        let (allow, by) = match self.ask(self.responder.origin(q)).await {
            Some(OriginAnswer::Allow) => (true, "user"),
            Some(OriginAnswer::Refuse) if self.no_operator() => (false, NO_OPERATOR_WINDOW),
            Some(OriginAnswer::Refuse) => (false, "user"),
            None => (false, "timeout"),
        };
        // No answer in time, or no window to ask in, is no decision: the next navigation asks again (job-2fww).
        let _ = if allow || by == "user" { s.web.answer_navigation(n.id, allow) } else { s.web.leave_navigation(n.id) };
        let kind = if allow { "web_origin_allowed" } else { "web_origin_refused" };
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), kind, json!({"origin": n.origin, "by": by, "cause": n.cause, "top_level": n.top_level, "url": recorded_address(s, &n.url)}));
        if allow && n.top_level {
            let by = if n.cause.as_deref() == Some("api") { self.actor_label(s) } else { "page" };
            self.record_actor(s, "web_navigated", json!({"url": recorded_address(s, &n.url), "cause": n.cause, "redirect": n.redirect, "by": by}));
        }
    }

    async fn ask_certificate(&self, s: &Arc<Session>, c: partnerit_web::CertificateQuestion) {
        let _open = person::QuestionOpen::new(s);
        let Some(fp) = c.fingerprint.clone() else {
            // The application's own connection could not read the certificate: nothing to show the user or to
            // remember, so it is refused (deliberate: accepting an unseen certificate would be a blind exception).
            s.certificate_refused(&c, Some(CERTIFICATE_UNREADABLE));
            let _ = s.web.answer_certificate(c.id, false);
            self.bump();
            record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_certificate", json!({"origin": c.origin, "error": c.error, "outcome": "refused", "by": "application", "reason": "no_fingerprint"}));
            return;
        };
        let key = s.certificate_key(&c.origin);
        let (known, unread) = match self.known.get(&key) {
            Ok(k) => (k, false),
            // Said in the question: it cannot say that the certificate changed.
            Err(_) => (None, true),
        };
        // Without the proof of its key a known certificate may be a copy: the person is asked, in this session once (`partnerit-web`).
        if c.proved && known.as_deref() == Some(fp.as_str()) {
            s.certificate_refused(&c, None);
            let _ = s.web.answer_certificate(c.id, true);
            record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_certificate", json!({"origin": c.origin, "fingerprint": fp, "changed": false, "outcome": "accepted", "by": "known_certificates"}));
            return;
        }
        // The same certificate has not changed.
        let known = known.filter(|k| *k != fp);
        let q = CertificateQuestion { session: s.name(), purpose: s.purpose.clone(), origin: c.origin.clone(), url: c.url.clone(), error: c.error.clone(), fingerprint: fp.clone(), known: known.clone(), unread, tunnel: s.reached_through(&c.origin) };
        let (accept, by) = match self.ask(self.responder.certificate(q)).await {
            Some(CertificateAnswer::Accept) => (true, "user"),
            Some(CertificateAnswer::Refuse) if self.no_operator() => (false, NO_OPERATOR_WINDOW),
            Some(CertificateAnswer::Refuse) => (false, "user"),
            None => (false, "timeout"),
        };
        // Before the answer: it ends the load the reason is for.
        s.certificate_refused(&c, (!accept).then_some(by));
        // No answer in time, or no window to ask in, is no decision: the next navigation asks again (job-lvkq).
        let _ = if accept || by == "user" { s.web.answer_certificate(c.id, accept) } else { s.web.leave_certificate(c.id) };
        self.bump();
        let mut remembered = false;
        if accept {
            remembered = self.known.set(&key, &fp).is_ok();
            // The certificate it replaces is no longer accepted in the other sessions either, where the same end answers.
            for other in self.all().into_iter().filter(|x| !Arc::ptr_eq(x, s) && x.certificate_key(&c.origin) == key) {
                other.web.withdraw_certificates(&c.origin, &fp);
            }
        }
        record_with(
            &self.audit,
            &s.ctx.user_context(),
            &s.name(),
            "web_certificate",
            json!({"origin": c.origin, "fingerprint": fp, "changed": known.is_some(), "error": c.error, "outcome": if accept { "accepted" } else { "refused" }, "by": by, "remembered": remembered, "key_proved": c.proved}),
        );
    }

    async fn ask_auth(&self, s: &Arc<Session>, a: partnerit_web::AuthRequest) {
        // The challenge of the tunnelled session's own proxy: answered with its credential, no question (`tunnelled.rs`).
        if self.answer_proxy(s, &a) {
            return;
        }
        let _open = person::QuestionOpen::new(s);
        let q = AuthQuestion { session: s.name(), purpose: s.purpose.clone(), origin: a.origin.clone(), url: a.url.clone(), realm: a.realm.clone(), scheme: a.scheme.clone(), proxy: a.proxy, page_origin: Some(s.origin_of_tab(&a.tab)).filter(|p| !a.proxy && !a.document && *p != a.origin), tunnel: if a.proxy { None } else { s.reached_through(&a.origin) } };
        let outcome = match self.ask(self.responder.auth(q)).await {
            Some(AuthAnswer::Provide { username, password }) => {
                s.ctx.note_send();
                let r = s.web.answer_auth(a.id, partnerit_web::AuthAnswer::Provide { username, password: password.expose().to_string() });
                drop(password);
                if r.is_ok() { "provided" } else { "failed" }
            }
            Some(AuthAnswer::Cancel) => {
                let _ = s.web.answer_auth(a.id, partnerit_web::AuthAnswer::Cancel);
                if self.no_operator() {
                    NO_OPERATOR_WINDOW
                } else {
                    "cancelled"
                }
            }
            None => {
                let _ = s.web.answer_auth(a.id, partnerit_web::AuthAnswer::Cancel);
                "timed_out"
            }
        };
        let kind = if outcome == "provided" { "web_secret_provided" } else { "web_secret_cancelled" };
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), kind, json!({"kind": "http_auth", "origin": a.origin, "realm": a.realm, "scheme": a.scheme, "outcome": outcome}));
    }

    async fn ask_file(&self, s: &Arc<Session>, f: partnerit_web::FileChooserRequest) {
        // The files go to the document the file input is in, as a password does.
        let field = match &f.reference {
            Some(r) => s.web.field_state(r).await.ok(),
            None => None,
        };
        let to = field.map(|x| Self::destination(s, &f.tab, &x)).unwrap_or_else(|| (s.origin_of_tab(&f.tab), None, false));
        let (origin, page_origin, sandboxed) = to.clone();
        let tunnel = s.document_through(&origin, page_origin.as_deref());
        let q = FileQuestion { session: s.name(), origin, page_origin, sandboxed, multiple: f.multiple, tunnel };
        let (files, outcome) = match self.ask(self.responder.file_chooser(q)).await {
            Some(FileAnswer::Files(v)) if !v.is_empty() => (v, "allowed"),
            Some(_) => (Vec::new(), "refused"),
            None => (Vec::new(), "timed_out"),
        };
        if !files.is_empty() {
            s.ctx.note_send();
        }
        let _ = s.web.answer_file_chooser(f.id, &files).await;
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_file_chooser", with_destination(json!({"outcome": outcome, "files": files.len()}), &to));
    }

    /// A finished download the user kept: listed for the window, which is told.
    fn keep_download(&self, s: &Arc<Session>, id: String, path: PathBuf) {
        let kept = if path.as_os_str().is_empty() {
            // A local session: the file stays on the operator's computer, in the window's download directory.
            let (name, size) = s.download_names.lock().unwrap_or_else(|p| p.into_inner()).get(&id).cloned().unwrap_or_default();
            let name: String = name.chars().map(|c| if c == '/' || c == '\\' || c.is_control() { '_' } else { c }).collect();
            KeptDownload { name: if name.trim().is_empty() { "download".into() } else { name }, size, path, id }
        } else {
            KeptDownload {
                id,
                name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                size: std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
                path,
            }
        };
        s.kept_downloads.lock().unwrap_or_else(|p| p.into_inner()).push(kept.clone());
        let listener = self.download_listener.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(listener) = listener {
            listener(&s.name(), &kept);
        }
    }

    async fn ask_download(&self, s: &Arc<Session>, id: String, url: String, suggested_name: String) {
        let origin = origin_of(&url).unwrap_or_default();
        let q = DownloadQuestion { session: s.name(), origin: origin.clone(), url: url.clone(), suggested_name };
        let (keep, outcome) = match self.ask(self.responder.download(q)).await {
            Some(DownloadAnswer::Keep) => (true, "kept"),
            Some(DownloadAnswer::Refuse) => (false, "refused"),
            None => (false, "timed_out"),
        };
        s.download_decisions.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), keep);
        s.web.download_answered(&id);
        let finished = s.finished_downloads.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
        if keep {
            if let Some(path) = finished {
                self.keep_download(s, id.clone(), path);
            }
        } else {
            match finished {
                // It finished before the answer: the file goes now.
                Some(path) if path.as_os_str().is_empty() => s.web.window_request(json!({"remove_download": id})),
                Some(path) => {
                    let _ = std::fs::remove_file(path);
                }
                None => {
                    s.refused_downloads.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone());
                    let _ = s.web.cancel_download(&id).await;
                }
            }
        }
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_download", json!({"origin": origin, "url": recorded_address(s, &url), "outcome": outcome}));
    }

    /// Where a value given to a field goes, for the question to the user and the audit: the origin of the field's own
    /// document, which may be a frame of another site than the tab's (consoles sign in that way, so it is said, not
    /// refused), the page's origin when the document is a frame of
    /// another one or a sandboxed frame, and whether the document is sandboxed (a page can be, by its server's header).
    fn destination(s: &Session, tab: &str, field: &partnerit_web::FieldState) -> Destination {
        let sandboxed = field.origin == "null";
        let origin = if sandboxed { field.site.clone() } else { field.origin.clone() };
        let page = s.origin_of_tab(tab);
        let in_frame = !field.top && (sandboxed || page != origin);
        (origin, in_frame.then_some(page), sandboxed)
    }

    /// A password or one-time-code field: the user is asked, and the answer goes into the field and nowhere else.
    /// Returns `provided`, `cancelled`, `timed_out` or `failed`.
    ///
    /// The question does not hold the session (the agent's other calls go on), so the page may be another one when the
    /// answer comes. The answer goes in under the action lock, as every input: an approved
    /// action must not find the page changed between its check and itself. The library compares the field with the state
    /// read here, refuses a changed one, and inserts in the same step, so the value cannot land in another field. An answer given while the user has
    /// control is still put in: it is the user's own input.
    ///
    /// The caller must not hold the action lock. Returns the outcome and whether the user was asked (not when the field
    /// was gone before the question, job-txin).
    async fn ask_secret(&self, s: &Arc<Session>, el: &ElementInfo) -> (&'static str, bool) {
        let kind = el.secret.unwrap_or(partnerit_web::SecretKind::Password);
        let field = s.web.field_state(&el.reference).await;
        let to = field.as_ref().ok().map(|f| Self::destination(s, &el.tab, f));
        let asked = field.is_ok();
        let question = |(origin, page_origin, sandboxed): Destination| SecretQuestion { session: s.name(), purpose: s.purpose.clone(), tunnel: s.document_through(&origin, page_origin.as_deref()), origin, page_origin, sandboxed, kind, role: el.role.clone(), name: el.name.clone(), reference: el.reference.clone() };
        let outcome = match field {
            // The field is gone already: nothing to ask for.
            Err(_) => "failed",
            Ok(field) => match self.ask(self.responder.secret(question(to.clone().expect("the field was read")))).await {
                Some(SecretAnswer::Provide(secret)) => match self.action(s).await {
                    Ok(_g) => {
                        s.ctx.note_send();
                        let r = s.web.fill_secret(&el.reference, secret.expose(), &field).await;
                        drop(secret);
                        if r.is_ok() { "provided" } else { "failed" }
                    }
                    Err(_) => "failed",
                },
                Some(SecretAnswer::Cancel) if self.no_operator() => NO_OPERATOR_WINDOW,
                Some(SecretAnswer::Cancel) => "cancelled",
                None => "timed_out",
            },
        };
        let rec = if outcome == "provided" { "web_secret_provided" } else { "web_secret_cancelled" };
        // No origin when the field was gone: nobody was asked about any.
        let mut detail = json!({"kind": kind.as_str(), "origin": null, "role": el.role, "name": el.name, "outcome": outcome});
        if let Some(to) = &to {
            detail = with_destination(detail, to);
        }
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), rec, detail);
        (outcome, asked)
    }

    /// The refusal to type into a password or one-time-code field, turned into the question to the user.
    async fn secret_field(&self, s: &Arc<Session>, who: &ConversationId, el: &ElementInfo, tool: &str) -> Fail {
        let kind = el.secret.unwrap_or(partnerit_web::SecretKind::Password);
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_input_blocked", json!({"tool": tool, "category": "secret_field", "kind": kind.as_str(), "role": el.role, "name": el.name}));
        let (outcome, asked) = self.ask_secret(s, el).await;
        let field = format!("'{}' is a {} field", el.name, kind.as_str());
        let msg = match outcome {
            "provided" => format!("Not typed: {field}, and only the user enters its value. The user was asked in the application and entered it; the field now holds the user's value, which you do not see. Continue (for example submit the form)."),
            "cancelled" => format!("Not typed: {field}, and only the user enters its value. The user was asked and declined. Do not try again; tell the user what you need."),
            NO_OPERATOR_WINDOW => {
                return Fail::new(code::BLOCKED, NO_OPERATOR_WINDOW, refusal_text(&format!("Not typed: {field}, and only the user enters its value.")))
                    .with("session", json!(s.name()))
                    .with("field", json!({"reference": el.reference, "role": el.role, "name": el.name, "kind": kind.as_str()}))
                    .with(operator::FIELD, json!("none"));
            }
            "timed_out" => format!("Not typed: {field}, and only the user enters its value. The user was asked but did not answer within {} s. Ask the user (tmux_web_ask_user) when they are there.", self.settings.question_timeout.as_secs()),
            _ if !asked => format!("Not typed: {field}, and only the user enters its value. The field was gone before the user could be asked, so nobody was asked; take a new snapshot."),
            _ => format!("Not typed: {field}, and only the user enters its value. The value could not be put into the field (the page or the field changed); take a new snapshot."),
        };
        Fail::new(code::BLOCKED, "refused_field", msg)
            .with("session", json!(s.name()))
            .with("field", json!({"reference": el.reference, "role": el.role, "name": el.name, "kind": kind.as_str()}))
            .with("asked_user", json!(asked))
            .with("user_answer", json!(outcome))
    }

    /// When the session ends (the agent, the user, the browser, end of all): its directory and lease go.
    fn watch_end(&self, s: &Arc<Session>) {
        let weak = self.me.clone();
        let s2 = s.clone();
        let h = tokio::spawn(async move {
            // A tunnel that ends on its own ends the session (`tunnelled.rs`).
            let reason = WebManager::wait_session_end(&s2).await;
            // The profile is removed by the library's close; it is safe to call twice.
            let _ = s2.web.close().await;
            let why = reason.message();
            WebManager::close_tunnel(&s2, &why).await;
            if let Some(m) = weak.upgrade() {
                m.cleanup(&s2, reason.code(), &why);
            }
        });
        let mut w = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
        w.retain(|h| !h.is_finished());
        w.push(h);
    }

    /// The session leaves the list, its downloads directory is removed, the lease is forgotten, `web_ended` is
    /// written once.
    fn cleanup(&self, s: &Arc<Session>, code: &str, reason: &str) {
        if s.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        if s.tunnel_end.get().is_some() && !self.name_reused(s) {
            let mut info = self.info(s);
            if info.origin.is_empty() {
                info.origin = s.opened_origin.clone();
            }
            self.keep_lost(info);
        }
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).retain(|x| !Arc::ptr_eq(x, s));
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).insert(s.name(), (reason.to_string(), s.passage.opener().cloned()));
        self.book.leases().forget(&s.id());
        if let Some(t) = &s.local_token {
            self.local.forget(t);
        }
        self.left_out_records(s, &mut s.page_records.lock().unwrap_or_else(|p| p.into_inner()));
        let mut ended = json!({"code": code, "reason": reason});
        if s.tunnel.is_some() {
            ended["tunnelled"] = json!(true);
        }
        if s.person.is_some() {
            ended["opened_by"] = json!("user");
        }
        record_with(&self.audit, &self.context_now(s), &s.name(), "web_ended", ended);
        event(&self.audit, &s.ctx, Event::SessionClosed { reason: reason.to_string() });
        let _ = std::fs::remove_dir_all(&s.downloads);
        for h in std::mem::take(&mut *s.tasks.lock().unwrap_or_else(|p| p.into_inner())) {
            h.abort();
        }
        let id = s.id();
        self.pictures.lock().unwrap_or_else(|p| p.into_inner()).retain(|_, (sid, _)| *sid != id);
        self.bump();
    }

    /// Ends a session: the browser closed and its profile removed, then the cleanup.
    async fn end_session(&self, s: &Arc<Session>, reason: EndReason) {
        s.ending.store(true, Ordering::SeqCst);
        let _ = s.web.close_as(reason.clone()).await;
        // Another end may have come first; the records name that one.
        let reason = s.web.end_reason().unwrap_or(reason);
        // The tunnel goes before the session is reported gone, so a caller that ends every session finds none left.
        Self::close_tunnel(s, &reason.message()).await;
        self.cleanup(s, reason.code(), &reason.message());
    }

    // ---- the approval gate

    fn refuse_secret(&self, s: &Session, who: &ConversationId, call: &GateCall<'_>, rule: &str) -> Fail {
        // With `call.secret` the call's own incident says it was refused.
        if let (None, Some(secret)) = (call.secret, guard::text_secret(call.text)) {
            refused(&*s.ctx, &self.incidents, Sent { tool: &format!("tmux_web_{}", call.tool), field: call.field, text: call.text, who: Some(who), approved: false }, &secret);
        }
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_input_blocked", json!({"tool": call.tool, "category": "secret", "rule": rule}));
        Fail::new(
            code::BLOCKED,
            "blocked_secret",
            format!(
                "BLOCKED (secret, rule {rule}): nothing was typed. Credentials are entered only by the user: type into the password field (the application then asks the user), or ask the user with tmux_web_ask_user."
            ),
        )
        .with("session", json!(s.name()))
        .with("rule", json!(rule))
    }

    fn held_fail(&self, s: &Session, call: &GateCall<'_>, st: &ApprovalStatus) -> Fail {
        let mut f = partnerit_desktop_tools::gate::held(&s.name(), st).with("origin", json!(call.origin));
        if let Some((role, name)) = &call.element {
            f = f.with("element", json!({"role": role, "name": name}));
        }
        f
    }

    /// Whether an approval of the open hold `st` lets the same call through: [`Self::gate`] withdraws one when something was done in
    /// the session after the hold (job-hg7x, as `partnerit_desktop_tools::gate::Gate::existing`). While nobody has decided, the
    /// decision will be about the session as it is now, and nothing was measured, so the hold takes the session's count. An
    /// approval given already was for the earlier state: the call is held anew, which ends the earlier one ([`Approvals::hold`]).
    fn covers(&self, a: &Approvals, s: &Session, who: &ConversationId, st: &ApprovalStatus) -> bool {
        let (id, now) = (st.id.as_str(), s.ctx.sends());
        let mut markers = self.markers.lock().unwrap_or_else(|p| p.into_inner());
        if markers.get(id) == Some(&now) {
            return true;
        }
        if st.state != ApprovalState::Pending {
            return false;
        }
        markers.insert(id.to_string(), now);
        // Decided in the meantime: that was about the earlier state, and no count is its own.
        let pending = a.status(who.as_str(), id).is_some_and(|s| s.state == ApprovalState::Pending);
        if !pending {
            markers.remove(id);
        }
        pending
    }

    /// The guard and the approval gate for one call, after the lease and before anything is done (as the RDP tools'
    /// gate). A secret where none may go is refused whatever the approval says. With `approval`, it is redeemed for exactly this call
    /// (tool, origin, element, what is done), conversation and session, and only while nothing else was done in the
    /// session (by an agent or the user) and it is not paused. Without it, a call that needs approval is held with a
    /// picture of the element, and returned as `held_for_approval`.
    async fn gate(&self, s: &Arc<Session>, who: &ConversationId, call: &GateCall<'_>, block: Option<Block>, approval: Option<&str>) -> Result<(), Fail> {
        if let Some(Block::Secret(rule)) = &block {
            return Err(self.refuse_secret(s, who, call, rule));
        }
        let key = s.ctx.session_key();
        if let Some(id) = approval {
            let Some(a) = self.approvals.get() else {
                return Err(Fail::new(code::BLOCKED, "approval_not_valid", "The application's approval gate is not available, so no approval is valid. Nothing was done."));
            };
            let marker = self.markers.lock().unwrap_or_else(|p| p.into_inner()).get(id).copied();
            let ctx = s.ctx.clone();
            let s2 = s.clone();
            let still_same = || async move { marker.is_some_and(|m| m == ctx.sends()) && !s2.paused() };
            if let Err(msg) = a.redeem_checked(id, &call.exact, who.as_str(), Some(&key), still_same).await {
                let withdrawn = a.status(who.as_str(), id).is_some_and(|st| st.state == ApprovalState::Withdrawn);
                if withdrawn {
                    self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
                }
                let kind = if withdrawn { "session_changed" } else { "approval_not_valid" };
                return Err(Fail::new(code::BLOCKED, kind, msg).with("session", json!(s.name())));
            }
            self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
            return Ok(());
        }
        let Some(Block::NeedsApproval { rule, risks }) = block else { return Ok(()) };
        let Some(a) = self.approvals.get() else {
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "web_input_blocked", json!({"tool": call.tool, "category": "needs_approval", "rule": rule, "text": call.display}));
            return Err(Fail::new(code::BLOCKED, "blocked", format!(
                "BLOCKED: the guard assesses this as irreversible ({}). It needs the user's approval in the application, and the approval gate is not available, so nothing was done. Do not retry it in another form; tell the user what you wanted to do and why.",
                rule.clone().unwrap_or_else(|| risks.join(", "))
            )).with("session", json!(s.name())));
        };
        if let Some(st) = a.existing(&call.exact, who.as_str(), Some(&key)).filter(|st| self.covers(a, s, who, st)) {
            if let Some(w) = call.secret {
                w.held(true);
            }
            return Err(self.held_fail(s, call, &st));
        }
        // The text the agent types stands in it with its secrets replaced already (`type_text`).
        let display = a.redact(&call.display);
        let label = a.redact(&call.label);
        let report = Report {
            sections: vec![Section {
                title: format!("web {}", call.tool),
                server: Some(call.origin.clone()),
                command: display.clone(),
                outcome: Outcome::Unmeasured { action: call.action, labels: vec![label.clone()] },
                items: Vec::new(),
                more: 0,
                notes: vec![Note::GuiLabel { label }, Note::WebUnmeasured],
            }],
        };
        let sends = s.ctx.sends();
        let spec = HoldSpec { display, exact: call.exact.clone(), conversation: who.as_str().to_string(), session: Some(key), origin: format!("web {}", call.tool), forced: rule.is_some(), rule, risks, incident: call.secret.and_then(|w| w.incident_id()), menu: None };
        // The picture is taken before the hold is announced, so the approval panel finds it at once (job-1re). The
        // application's own read: not counted as input.
        let picture = match &call.picture {
            Some(r) => s.web.screenshot(&call.tab, Some(r)).await.ok(),
            None => None,
        };
        let mut pictures = self.pictures.lock().unwrap_or_else(|p| p.into_inner());
        match a.hold(&spec, report) {
            Ok(st) => {
                if let Some(w) = call.secret {
                    w.held(false);
                }
                let id = st.id.as_str().to_string();
                self.markers.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), sends);
                if let Some(png) = picture {
                    pictures.insert(id, (s.id(), png));
                }
                drop(pictures);
                Err(self.held_fail(s, call, &st))
            }
            Err(e) => Err(e.fields().into_iter().fold(Fail::new(code::BLOCKED, e.code(), e.agent_text()), |f, (k, v)| f.with(k, v)).with("session", json!(s.name()))),
        }
    }

    // ---- reading the page

    /// `tmux_web_snapshot`: the page as text, an element per line with its reference. Values of password fields and of
    /// fields the user edited are not in it; secrets are redacted with an incident.
    pub async fn snapshot(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_web_snapshot");
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            let snap = s.web.snapshot(&tab).await.map_err(|e| self.fail(&s, e))?;
            self.still(&s, who)?;
            *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) = Some(who.clone());
            s.ctx.set_host(&origin_of(&snap.url).unwrap_or_else(|| s.ctx.host()));
            let red = sh.text("snapshot", &snap.text);
            let (text, cut) = cut_redacted(red, MAX_TEXT_BYTES);
            let text_bytes = text.len();
            let mut v = json!({
                "tab": tab, "elements": snap.elements, "secret_fields": snap.secret_fields, "edited_fields": snap.edited_fields,
                "text": text,
                "how_to_read": "One line per element: - <role> \"<name>\" [ref=<reference>]. Act on an element by its reference (tmux_web_click, tmux_web_type, tmux_web_select, tmux_web_key). Values of password fields and of fields the user edited are never shown.",
            });
            if cut {
                v["note"] = json!(partnerit_tool_common::limits::cut(
                    "page text",
                    text_bytes,
                    None,
                    "bytes",
                    "the first",
                    "one tool result is limited to that size; the rest of the page was dropped",
                    "Scroll down (tmux_web_key with PageDown) and take a new snapshot, or use tmux_web_wait for the element you need.",
                ));
            }
            let edits = s.edits_in(&tab).await;
            if !edits.is_empty() {
                v["edited_by_user"] = json!(edits.iter().map(element_json).collect::<Vec<_>>());
            }
            self.after(&s, &mut v, None, None, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_screenshot`: a PNG of the tab's viewport, or of one element. Refused when the page's text holds a
    /// secret (a picture cannot be redacted; the snapshot can). Fields the user edited are masked.
    pub async fn screenshot(&self, who: &ConversationId, name: Option<&str>, reference: Option<&str>) -> Result<(Value, Vec<u8>), Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_web_screenshot");
        let mut png = Vec::new();
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            if reference.is_some() {
                self.baseline(&s, who)?;
            }
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            // The application's own read of the page's text, for the detector.
            let snap = s.web.snapshot(&tab).await.map_err(|e| self.fail(&s, e))?;
            self.still(&s, who)?;
            let scanned = format!("{}\n{}\n{}", snap.title, snap.url, snap.text);
            if !partnerit_secrets::scan(&scanned).is_empty() {
                let _ = sh.text("page_text", &scanned);
                return Err(Fail::new(
                    code::BLOCKED,
                    "secret_on_page",
                    "The page shows a secret, and a picture cannot be redacted, so no screenshot is returned. Use tmux_web_snapshot: the secret is replaced by a marker there.",
                )
                .with("session", json!(s.name())));
            }
            // Covered where the picture shows them: the fields the user edited, every password and one-time-code field (a page
            // shows a one-time code the user entered in plain text), and a secret the user gave that the page shows
            // elsewhere. No picture when it is not known where they are.
            let (raw, rects) = s.web.screenshot_with_boxes(&tab, reference).await.map_err(|e| self.fail(&s, e))?;
            self.still(&s, who)?;
            png = if rects.is_empty() { raw } else { crate::mask::mask(&raw, &rects).map_err(|e| Fail::new(code::BUSY, "screenshot_failed", format!("The picture could not be prepared: {e}")))? };
            partnerit_mcp::check_image_size(png.len(), "Take the screenshot of one element (ref) instead of the whole viewport, or use tmux_web_snapshot.")
                .map_err(|e| Fail::new(code::BUSY, "screenshot_too_large", e))?;
            let mut v = json!({"tab": tab, "image": "PNG", "masked_fields": rects.len()});
            if !rects.is_empty() {
                v["note"] = json!("Password and one-time-code fields and fields the user edited are covered in the picture.");
            }
            self.after(&s, &mut v, None, None, &t.notes).await;
            Ok(v)
        }
        .await;
        let r = self.done(sh, r)?;
        Ok((r, png))
    }

    /// `tmux_web_wait`: for the page to load, for a text in the page, or for an element (role and/or name), at most
    /// `timeout`. Gives the element's reference when it appears.
    pub async fn wait(&self, who: &ConversationId, name: Option<&str>, what: WaitFor, timeout: Duration) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_web_wait");
        let r = async {
            let timeout = timeout.min(MAX_WAIT);
            let t = self.lease(&s, who, timeout + Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            let start = Instant::now();
            let mut v = match &what {
                WaitFor::Load => {
                    let loaded = s.web.wait_for_load(&tab, timeout).await.map_err(|e| self.fail(&s, e))?;
                    self.still(&s, who)?;
                    json!({"waited_for": "load", "found": loaded})
                }
                WaitFor::Text(text) => loop {
                    self.still(&s, who)?;
                    let snap = s.web.snapshot(&tab).await.map_err(|e| self.fail(&s, e))?;
                    self.still(&s, who)?;
                    // Matched against the redacted text: a wait cannot confirm a guessed secret.
                    if partnerit_secrets::redact(&snap.text).text.contains(text.as_str()) {
                        break json!({"waited_for": "text", "found": true});
                    }
                    if start.elapsed() >= timeout {
                        break json!({"waited_for": "text", "found": false});
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                },
                WaitFor::Element { role, name } => loop {
                    self.still(&s, who)?;
                    let snap = s.web.snapshot(&tab).await.map_err(|e| self.fail(&s, e))?;
                    self.still(&s, who)?;
                    *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) = Some(who.clone());
                    // Redacted as for a text.
                    if let Some((r, ro, n)) = find_element(&partnerit_secrets::redact(&snap.text).text, role.as_deref(), name.as_deref()) {
                        break json!({"waited_for": "element", "found": true, "element": {"reference": r, "role": ro, "name": n}});
                    }
                    if start.elapsed() >= timeout {
                        break json!({"waited_for": "element", "found": false});
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                },
            };
            v["after_ms"] = json!(start.elapsed().as_millis() as u64);
            self.after(&s, &mut v, None, None, &t.notes).await;
            Ok(v)
        }
        .await;
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- navigation

    /// `tmux_web_navigate`: opens a URL in the current tab. An origin new to the session is asked of the user first.
    pub async fn navigate(&self, who: &ConversationId, name: Option<&str>, url: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_navigate");
        let r = async {
            let origin = Self::check_url(url)?;
            let t = self.lease(&s, who, self.settings.question_timeout + self.settings.load_wait + Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            if s.web.origin_decision(&origin) == Some(false) {
                return Err(self.fail(&s, WebError::NavigationRefused(origin)));
            }
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            s.ctx.note_send();
            let n = s.web.navigate_asking(&tab, url, self.settings.load_wait, self.settings.question_timeout).await.map_err(|e| self.fail(&s, e))?;
            let mut v = json!({});
            self.navigated_json(&s, &mut v, &n);
            self.after(&s, &mut v, n.dialog, None, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_back`: one page back in the current tab.
    pub async fn back(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_back");
        let r = async {
            let wait = self.settings.question_timeout + self.settings.load_wait;
            let t = self.lease(&s, who, wait + Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            s.ctx.note_send();
            let n = s.web.back(&tab, wait).await.map_err(|e| self.fail(&s, e))?;
            let mut v = json!({});
            self.navigated_json(&s, &mut v, &n);
            self.after(&s, &mut v, n.dialog, None, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    // ---- input

    /// Describes a reference for an action: the session's baseline first.
    async fn element(&self, s: &Session, who: &ConversationId, reference: &str) -> Result<ElementInfo, Fail> {
        self.baseline(s, who)?;
        s.web.describe(reference).await.map_err(|e| self.fail(s, e))
    }

    /// `tmux_web_click`: a click on the element (its centre, after scrolling it into view). A destructive name is held
    /// for the user's approval.
    pub async fn click(&self, who: &ConversationId, name: Option<&str>, reference: &str, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_click");
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(60))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let el = self.element(&s, who, reference).await?;
            // Looked at under the action lock: it scrolls the element into view, which must not happen between the check
            // and the press of another action.
            let act = {
                let _look = self.action(&s).await?;
                self.still(&s, who)?;
                s.web.click_activation(reference).await.map_err(|e| self.fail(&s, e))?
            };
            if let Some(now) = act.element.as_ref().filter(|now| !same_element(&el, now)) {
                return Err(Self::changed(&s, &format!("the element {reference} was {} and is now {}", describe_el(&el), describe_el(now))));
            }
            let to = self.place(&s, &el).await?;
            let page = shown_place(&s, &el.tab, &to);
            let risky = guard::decide_activation(&act).map(|(_, e)| e.clone());
            let about = risky.unwrap_or_else(|| act.also.first().unwrap_or(&el).clone());
            let call = GateCall {
                tool: "click",
                field: "reference",
                text: "",
                exact: exact("click", &bound_origin(&to), Some(&el), &also_text(&act)),
                display: match about.reference == el.reference && about.name == el.name {
                    true => format!("click {} on {page}", describe_el(&el)),
                    false => format!("click {} (acts on {}) on {page}", describe_el(&el), describe_el(&about)),
                },
                picture: Some(about.reference.clone()),
                action: UnmeasuredAction::ClickWebElement,
                label: about.name.clone(),
                origin: to.0.clone(),
                tab: el.tab.clone(),
                element: Some((about.role.clone(), about.name.clone())),
                secret: None,
            };
            let recheck = Recheck { click: Some((reference, &act)), ..Recheck::default() };
            let _g = self.gated(&s, who, &call, guard::decide_activation(&act).map(|(b, _)| b), approval, &recheck).await?;
            self.still(&s, who)?;
            s.ctx.note_send();
            s.line_clicked(reference);
            let out = s.web.click_expecting(reference, &act).await.map_err(|e| self.fail(&s, e))?;
            record(&self.audit, &s.ctx, "web_click", with_also(with_destination(json!({"role": el.role, "name": el.name}), &to), &act));
            let mut v = with_also(json!({"clicked": element_json(&el)}), &act);
            self.after(&s, &mut v, out.dialog, approval, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_type`: text into a field (`clear` replaces what is there). A password or one-time-code field is refused
    /// and the user is asked instead; a secret in the text is an incident; text a shell would run destructively is held.
    pub async fn type_text(&self, who: &ConversationId, name: Option<&str>, reference: &str, text: &str, clear: bool, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_type");
        let secret = partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, "tmux_web_type", "text", text, approval, ANY_SHELL);
        let r = async {
            let t = self.lease(&s, who, self.settings.question_timeout + Duration::from_secs(60))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let el = self.element(&s, who, reference).await?;
            if el.secret.is_some() {
                return Err(self.secret_field(&s, who, &el, "type").await);
            }
            let to = self.place(&s, &el).await?;
            let page = shown_place(&s, &el.tab, &to);
            let n = text.chars().count();
            let input = s.typing(&el, text, clear);
            let block = self.judge_line(&s, &el, &input).await.0;
            let after = input.after();
            let call = GateCall {
                tool: "type",
                field: "text",
                text,
                exact: exact("type", &bound_origin(&to), Some(&el), &format!("{clear}{after}\n{text}")),
                display: format!("type {}{after}{} into {} on {page}", serde_json::to_string(&written(text, ANY_SHELL)).unwrap_or_default(), lines::not_known(&block), describe_el(&el)),
                picture: Some(reference.to_string()),
                action: UnmeasuredAction::TypeIntoWebPage,
                label: el.name.clone(),
                origin: to.0.clone(),
                tab: el.tab.clone(),
                element: Some((el.role.clone(), el.name.clone())),
                secret: secret.as_ref(),
            };
            // A field that became a password field meanwhile is not a change here: the library refuses to type into it, and
            // the user is asked below.
            let recheck = Recheck { element: Some((reference, &el)), line: Some((reference, &input)), secret_may_change: true, ..Recheck::default() };
            let _g = self.gated(&s, who, &call, block, approval, &recheck).await?;
            self.still(&s, who)?;
            s.ctx.note_send();
            // Before it is sent: a call that is given up on the way may have typed it.
            s.line_sent(&el, &input, approval.is_some());
            let typed = s.web.type_text(reference, text, clear).await;
            if let Err(e) = &typed {
                s.line_failed(&el, input, lines::nothing_sent(e));
            }
            if let (Some(w), false) = (&secret, matches!(typed, Err(WebError::RefusedField(_)))) {
                w.ran();
            }
            let out = match typed {
                Err(WebError::RefusedField(_)) => {
                    // It became a password field while this call waited. The question must not hold the session.
                    drop(_g);
                    return Err(self.secret_field(&s, who, &el, "type").await);
                }
                r => r.map_err(|e| self.fail(&s, e))?,
            };
            record(&self.audit, &s.ctx, "web_text", with_destination(json!({"role": el.role, "name": el.name, "length": n, "clear": clear}), &to));
            let mut v = json!({"typed_characters": n, "into": element_json(&el)});
            self.after(&s, &mut v, out.dialog, approval, &t.notes).await;
            Ok(v)
        }
        .await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    /// `tmux_web_select`: an option of a `<select>` by its label, value or index. A destructive option label is held.
    pub async fn select(&self, who: &ConversationId, name: Option<&str>, reference: &str, choice: OptionChoice, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_select");
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(60))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let el = self.element(&s, who, reference).await?;
            let info = s.web.select_options(reference).await.map_err(|e| self.fail(&s, e))?;
            let chosen = match &choice {
                OptionChoice::Index(i) => info.options.get(*i).map(|o| (*i, o)),
                OptionChoice::Value(v) => info.options.iter().enumerate().find(|(_, o)| &o.value == v),
                OptionChoice::Label(l) => info.options.iter().enumerate().find(|(_, o)| &o.label == l).or_else(|| {
                    let w = l.trim().to_lowercase();
                    info.options.iter().enumerate().find(|(_, o)| o.label.trim().to_lowercase() == w)
                }),
            };
            let Some((index, opt)) = chosen.map(|(i, o)| (i, o.clone())) else {
                let labels: Vec<String> = info.options.iter().map(|o| s.web.without_secrets(&o.label)).collect();
                return Err(Fail::new(code::USAGE, "no_such_option", format!("The list has no such option, so nothing was selected. The options are: {}. Call again with one of them.", serde_json::to_string(&labels).unwrap_or_default())).with("session", json!(s.name())));
            };
            let to = self.place(&s, &el).await?;
            let page = shown_place(&s, &el.tab, &to);
            let label = s.web.without_secrets(&opt.label);
            let call = GateCall {
                tool: "select",
                field: "option",
                text: "",
                exact: exact("select", &bound_origin(&to), Some(&el), &opt.label),
                display: format!("choose {} in {} on {page}", serde_json::to_string(&label).unwrap_or_default(), describe_el(&el)),
                picture: Some(reference.to_string()),
                action: UnmeasuredAction::ClickWebElement,
                label: label.clone(),
                origin: to.0.clone(),
                tab: el.tab.clone(),
                element: Some((el.role.clone(), el.name.clone())),
                secret: None,
            };
            let recheck = Recheck { element: Some((reference, &el)), option: Some((index, &opt.label)), ..Recheck::default() };
            let _g = self.gated(&s, who, &call, guard::decide_label(&opt.label), approval, &recheck).await?;
            self.still(&s, who)?;
            s.ctx.note_send();
            // By the index of the option the gate showed: two options may share a value (the library chooses by
            // value the first of them).
            let out = s.web.select_option(reference, &OptionChoice::Index(index)).await.map_err(|e| self.fail(&s, e))?;
            record(&self.audit, &s.ctx, "web_select", with_destination(json!({"role": el.role, "name": el.name, "option": label}), &to));
            let mut v = json!({"selected": label, "in": element_json(&el)});
            self.after(&s, &mut v, out.dialog, approval, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_key`: a key with modifiers, to the element (focused first) or to the focused element. Held: a dangerous
    /// combination, Enter or Space on an element with a destructive name, Enter in a field whose form is submitted
    /// through a button with a destructive name. A character typed into a password field is refused like `type`.
    pub async fn key(&self, who: &ConversationId, name: Option<&str>, key: &str, reference: Option<&str>, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_key");
        let r = async {
            let kp = KeyPress::parse(key).ok_or_else(|| {
                Fail::usage(format!(
                    "`key` is '{}', which is not a key the browser tool knows. Nothing was pressed. Give Mod+Mod+Key with modifiers Control, Shift, Alt, Meta and a DOM key name (Enter, Escape, Tab, Backspace, Delete, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, PageUp, PageDown, Home, End, F1-F12, Space) or one character",
                    shown(key)
                ))
            })?;
            let t = self.lease(&s, who, self.settings.question_timeout + Duration::from_secs(60))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let tab = match reference {
                Some(_) => None,
                None => Some(s.current_tab()),
            };
            if reference.is_some() {
                self.baseline(&s, who)?;
            }
            let act = self.key_activation(&s, tab.as_deref().unwrap_or_default(), reference, &kp).await?;
            let target = act.element.clone();
            let tab = target.as_ref().map(|e| e.tab.clone()).or(tab).unwrap_or_else(|| s.current_tab());
            if let Some(el) = &target {
                if el.secret.is_some() && guard::types_character(&kp) {
                    return Err(self.secret_field(&s, who, el, "key").await);
                }
            }
            let to = match &target {
                Some(el) => self.place(&s, el).await?,
                // Only a document has the focus: a frame's, when the person or the page last went into one.
                None => match &act.document {
                    Some(d) => Self::destination(&s, &tab, &s.web.field_state(d).await.map_err(|e| self.fail(&s, e))?),
                    None => (s.origin_of_tab(&tab), None, false),
                },
            };
            let page = shown_place(&s, &tab, &to);
            let name_of_key = guard::key_name(&kp);
            // A control character is shown as the key it is.
            let key = if key.chars().any(char::is_control) { name_of_key.as_str() } else { key };
            let mut block = guard::decide_key(&kp);
            let mut picture = None;
            let mut label = name_of_key.clone();
            let mut display = format!("press {key} on {page}");
            let mut action = UnmeasuredAction::SendWebKeys;
            if let (None, true, Some(el)) = (&block, kp.activates(), &target) {
                if let Some((b, risky)) = guard::decide_activation(&act) {
                    block = Some(b);
                    picture = Some(risky.reference.clone());
                    label = risky.name.clone();
                    display = match risky.reference == el.reference {
                        true => format!("press {key} on {} (acts like a click) on {page}", describe_el(el)),
                        false => format!("press {key} in {}: acts like a click on {} on {page}", describe_el(el), describe_el(risky)),
                    };
                    action = UnmeasuredAction::ClickWebElement;
                }
            }
            let input = target.as_ref().map(|el| s.pressing(el, &kp));
            let before = input.as_ref().map(lines::LineInput::after).unwrap_or_default();
            let mut ends = before.clone();
            if let (Some(el), Some(input)) = (&target, &input) {
                let (line, value) = self.judge_line(&s, el, input).await;
                let unknown = match value {
                    Some(v) if line.is_some() => format!(" with the text {}", serde_json::to_string(&written(&v, ANY_SHELL)).unwrap_or_default()),
                    _ => lines::not_known(&line).to_string(),
                };
                ends = format!("{before}{unknown}");
                block = match (block, line) {
                    (None, Some(b)) => {
                        display = format!("press {key}{before}{unknown} in {} on {page}", describe_el(el));
                        Some(b)
                    }
                    // The person decides about both at once, so both are said.
                    (Some(b), Some(_)) => {
                        display = format!("{display}, and ends a line{before}{unknown}");
                        Some(b)
                    }
                    (b, None) => b,
                };
            }
            let call = GateCall {
                tool: "key",
                field: "key",
                text: "",
                exact: exact("key", &bound_origin(&to), target.as_ref(), &format!("{name_of_key}\n{}\n{ends}", also_text(&act))),
                display,
                picture,
                action,
                label,
                origin: to.0.clone(),
                tab: tab.clone(),
                element: target.as_ref().map(|e| (e.role.clone(), e.name.clone())),
                secret: None,
            };
            let line = target.as_ref().zip(input.as_ref()).map(|(el, i)| (el.reference.as_str(), i));
            let recheck = Recheck { key: Some((tab.as_str(), reference, &kp, &act)), line, ..Recheck::default() };
            let _g = self.gated(&s, who, &call, block, approval, &recheck).await?;
            self.still(&s, who)?;
            s.ctx.note_send();
            if let Some(r) = reference {
                s.web.focus(r).await.map_err(|e| self.fail(&s, e))?;
                // The key goes to whatever has the focus now: the page may have moved it on.
                let now = self.key_activation(&s, &tab, None, &kp).await?;
                Self::same_activation(&s, &act, &now)?;
            }
            if let (Some(el), Some(input)) = (&target, &input) {
                s.line_sent(el, input, approval.is_some());
            }
            let pressed = s.web.key(&tab, &kp).await;
            if let (Err(e), Some(el), Some(input)) = (&pressed, &target, input) {
                s.line_failed(el, input, lines::nothing_sent(e));
            }
            let out = pressed.map_err(|e| self.fail(&s, e))?;
            let (role, ename) = target.as_ref().map(|e| (e.role.clone(), e.name.clone())).unwrap_or_default();
            record(&self.audit, &s.ctx, "web_key", with_also(with_destination(json!({"key": name_of_key, "role": role, "name": ename}), &to), &act));
            let mut v = with_also(json!({"pressed": key}), &act);
            if let Some(el) = &target {
                v["to"] = element_json(el);
            }
            self.after(&s, &mut v, out.dialog, approval, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_dialog`: answers the page's script dialog. Accepting a `confirm` (or leaving a page) whose message
    /// looks destructive is held; the text of a `prompt` goes through the typed-text check.
    pub async fn dialog(&self, who: &ConversationId, name: Option<&str>, accept: bool, text: Option<&str>, approval: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_dialog");
        let secret = text.filter(|_| accept).and_then(|text| partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, "tmux_web_dialog", "prompt_text", text, approval, ANY_SHELL));
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(60))?;
            self.alive(&s, Some(who))?;
            self.still(&s, who)?;
            let tab = s.current_tab();
            let d = s.web.dialog(&tab).ok_or_else(|| self.fail(&s, WebError::NoDialog))?;
            // The document that opened the dialog may be a frame of another site.
            let of_page = s.origin_of_tab(&tab);
            let origin = origin_of(&d.url).unwrap_or_else(|| of_page.clone());
            let to: Destination = (origin.clone(), (origin != of_page).then_some(of_page), false);
            let page = shown_place(&s, &tab, &to);
            let text = if d.kind == "prompt" && accept { text } else { None };
            let mut block = None;
            if accept {
                if let Some(t) = text {
                    // A script dialog has no password field to recognise; its question says what it wants.
                    block = match &secret {
                        Some(w) if asks_for_password(&d.message) => Some(Block::Secret(w.rule().to_string())),
                        _ => guard::decide_text(t),
                    };
                }
                if block.is_none() && matches!(d.kind.as_str(), "confirm" | "prompt" | "beforeunload") {
                    block = guard::decide_label(&d.message);
                }
            }
            let answer = if accept { "accept" } else { "dismiss" };
            // What is shown, recorded or returned; the approval is bound to the message itself (only a digest of it is kept).
            let message = s.web.without_secrets(&d.message);
            let call = GateCall {
                tool: "dialog",
                field: "prompt_text",
                text: text.unwrap_or_default(),
                exact: exact("dialog", &bound_origin(&to), None, &format!("{}\n{}\n{answer}\n{}", d.kind, d.message, text.unwrap_or_default())),
                // The text the agent enters is part of what the person approves.
                display: match text {
                    Some(t) => format!("{answer} the {} dialog {} on {page} with the text {}", d.kind, serde_json::to_string(&message).unwrap_or_default(), serde_json::to_string(&written(t, ANY_SHELL)).unwrap_or_default()),
                    None => format!("{answer} the {} dialog {} on {page}", d.kind, serde_json::to_string(&message).unwrap_or_default()),
                },
                picture: None,
                action: UnmeasuredAction::AnswerWebDialog,
                label: message,
                origin: origin.clone(),
                tab: tab.clone(),
                element: None,
                secret: secret.as_ref(),
            };
            let recheck = Recheck { dialog: Some((tab.as_str(), d.kind.as_str(), d.message.as_str())), ..Recheck::default() };
            let _g = self.gated(&s, who, &call, block, approval, &recheck).await?;
            self.still(&s, who)?;
            s.ctx.note_send();
            if let (Some(w), Some(_)) = (&secret, text) {
                w.ran();
            }
            s.web.answer_dialog(&tab, accept, text).map_err(|e| self.fail(&s, e))?;
            record(&self.audit, &s.ctx, "web_dialog", json!({"kind": d.kind, "outcome": if accept { "accepted" } else { "dismissed" }, "by": "agent", "text_length": text.map(|t| t.chars().count())}));
            let mut v = json!({"dialog": d.kind, "answer": answer});
            self.after(&s, &mut v, None, approval, &t.notes).await;
            Ok(v)
        }
        .await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    /// `tmux_web_tabs`: `list`, `switch` to a tab, or `close` one (by its id or its number in the list).
    pub async fn tabs(&self, who: &ConversationId, name: Option<&str>, action: &str, tab: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_tabs");
        let r = async {
            let t = self.lease(&s, who, Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            let list = s.web.tabs();
            let pick = |want: Option<&str>| -> Result<String, Fail> {
                let want = want.ok_or_else(|| Fail::usage(partnerit_desktop_tools::limits::missing("tab", "a tab's id or its number from the list (the action needs to know which tab)", "List the tabs with action list, then give one.")))?;
                if let Ok(n) = want.parse::<usize>() {
                    return list.get(n.wrapping_sub(1)).map(|t| t.tab.clone()).ok_or_else(|| Fail::usage(format!("`tab` is the number {n}, but the session has {} tab(s), numbered from 1. Nothing was done. Take a number from the list (action list).", list.len())));
                }
                list.iter().find(|t| t.tab == want).map(|t| t.tab.clone()).ok_or_else(|| Fail::usage(format!("`tab` is '{}', which is no tab of this session: a tab is named by its id or its number from the list, and it may have been closed. Nothing was done. List the tabs (action list) and give one.", shown(want))))
            };
            let mut v = match action {
                "list" => {
                    self.still(&s, who)?;
                    json!({})
                }
                "switch" => {
                    self.still(&s, who)?;
                    let id = pick(tab)?;
                    // Counted as an action, so under the lock (job-jxay): it must not fall between the gate's check of
                    // an approved action and that action.
                    let _g = self.action(&s).await?;
                    self.still(&s, who)?;
                    s.ctx.note_send();
                    s.set_tab(&id);
                    s.ctx.set_host(&s.origin_of_tab(&id));
                    record(&self.audit, &s.ctx, "web_tab", json!({"action": "switch", "by": "agent"}));
                    self.bump();
                    json!({"switched_to": id, "next": "Take a snapshot of this tab before acting on it."})
                }
                "close" => {
                    self.still(&s, who)?;
                    let id = pick(tab)?;
                    if list.len() <= 1 {
                        return Err(Fail::usage("This is the session's only tab: closing it would leave the browser without a page, which the application does not allow. Nothing was closed. End the session with tmux_web_close instead."));
                    }
                    let _g = self.action(&s).await?;
                    self.still(&s, who)?;
                    s.ctx.note_send();
                    s.web.close_tab(&id).await.map_err(|e| self.fail(&s, e))?;
                    record(&self.audit, &s.ctx, "web_tab", json!({"action": "close", "by": "agent"}));
                    json!({"closed": id})
                }
                other => return Err(Fail::usage(partnerit_desktop_tools::limits::not_one_of("action", shown(other), "list, switch, close", "these are the only things the tool can do with tabs"))),
            };
            let cur = s.current_tab();
            // Read again when the person had control in between: the titles may be of what they typed (job-qa9t).
            let listed = loop {
                let turn = s.web.persons_turn();
                for t in s.web.tabs() {
                    let _ = s.web.page_info(&t.tab).await;
                }
                let listed = s.web.tabs();
                // The action is done; a person who took control meanwhile keeps their pages to themselves.
                if s.paused() && action != "list" {
                    self.after(&s, &mut v, None, None, &t.notes).await;
                    return Ok(v);
                }
                self.still(&s, who)?;
                if turn.is_some() && s.web.persons_turn() == turn {
                    break listed;
                }
                self.alive(&s, Some(who))?;
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            v["tabs"] = json!(listed
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let mut row = page_json(&s, &t.url, &t.title);
                    row["number"] = json!(i + 1);
                    row["tab"] = json!(t.tab);
                    row["current"] = json!(t.tab == cur);
                    row["opened_by_page"] = json!(t.opener.is_some());
                    row
                })
                .collect::<Vec<_>>());
            if !t.notes.is_empty() {
                v["notes"] = json!(t.notes);
            }
            v["session"] = json!(s.name());
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    /// `tmux_web_ask_user`: the agent's request to the user (log in, confirm something). Returns when the user is done
    /// (and gave control back) or declines, or the time runs out: the outcome and what changed, never what the user
    /// typed.
    pub async fn ask_user(&self, who: &ConversationId, name: Option<&str>, message: &str, timeout: Option<Duration>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_web_ask_user");
        let r = async {
            if message.trim().is_empty() {
                return Err(Fail::usage(partnerit_desktop_tools::limits::missing("message", "say what the user should do on the page; the user sees it in the question", "Give a short instruction and call again.")));
            }
            let wait = timeout.unwrap_or(self.settings.question_timeout).min(MAX_ASK);
            let t = self.lease(&s, who, wait + Duration::from_secs(30))?;
            self.alive(&s, Some(who))?;
            if let Some(secret) = guard::text_secret(message) {
                let call = GateCall {
                    tool: "ask_user",
                    field: "message",
                    text: message,
                    exact: String::new(),
                    display: String::new(),
                    picture: None,
                    action: UnmeasuredAction::Other,
                    label: String::new(),
                    origin: s.ctx.host(),
                    tab: s.current_tab(),
                    element: None,
                    secret: None,
                };
                return Err(self.refuse_secret(&s, who, &call, &secret.rule));
            }
            let tab = s.current_tab();
            let q = UserRequest { session: s.name(), purpose: s.purpose.clone(), origin: s.origin_of_tab(&tab), conversation: who.as_str().to_string(), message: message.to_string(), wait };
            let started = Instant::now();
            let outcome = match tokio::time::timeout(wait, self.responder.ask_user(q)).await {
                Ok(UserAnswer::Done) => "done",
                Ok(UserAnswer::Declined) if self.no_operator() => NO_OPERATOR_WINDOW,
                Ok(UserAnswer::Declined) => "declined",
                Err(_) => "timed_out",
            };
            record(&self.audit, &s.ctx, "web_user_asked", json!({"message": message, "outcome": outcome, "after_s": started.elapsed().as_secs()}));
            if outcome == NO_OPERATOR_WINDOW {
                return Err(Fail::new(code::BLOCKED, NO_OPERATOR_WINDOW, refusal_text("Your request to the user was not shown.")).with("session", json!(s.name())).with(operator::FIELD, json!("none")));
            }
            let tab = s.current_tab();
            let edits = s.edits_in(&tab).await;
            let mut v = json!({
                "outcome": outcome, "paused": s.paused(),
                "edited_by_user": edits.iter().map(element_json).collect::<Vec<_>>(),
            });
            v["message"] = json!(match outcome {
                "done" => "The user is done and gave control back. Take a snapshot to see the page now; fields the user edited show no values.",
                "declined" => "The user declined. Do not ask again for the same thing; continue without it or tell the user what you need.",
                _ => "The user did not answer in time.",
            });
            if s.paused() {
                v["note"] = json!("The user still has control of the page; wait until they give it back.");
            }
            self.after(&s, &mut v, None, None, &t.notes).await;
            Ok(v)
        }
        .await;
        self.done(sh, r)
    }

    // ---- status, sessions, release, close

    /// `tmux_web_status`: never takes the lease; refused when another conversation holds it.
    pub async fn status(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_web_status");
        let r = async {
            if let Err(e) = self.book.leases().check(&s.id(), who) {
                return Err(self.busy(&s, who, e));
            }
            let tab = s.current_tab();
            let paused = s.paused();
            let mut v = json!({
                "state": if s.ended() { "ENDED" } else if paused { "PAUSED" } else { "READY" },
                "control": if paused { "user" } else { "agent" }, "purpose": s.purpose,
                "lease": self.book.leases().describe(&s.id(), who).to_string(),
                "edited_by_user": s.edits_in(&tab).await.iter().map(element_json).collect::<Vec<_>>(),
            });
            if let Some(t) = &s.tunnel {
                v["tunnel"] = t.json();
            }
            self.after(&s, &mut v, None, None, &[]).await;
            Ok(v)
        }
        .await;
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    /// `tmux_web_sessions`.
    pub fn sessions(&self, who: &ConversationId) -> Value {
        let list: Vec<Value> = self
            .list()
            .into_iter()
            .filter(|i| self.workspace_gate.usable(who, PROTOCOL, &i.name))
            .map(|i| {
                if let Some(row) = self.person_row(&i, who) {
                    return row;
                }
                let lease = match &i.holder {
                    None => "free".to_string(),
                    Some(h) if h == who => "this conversation".to_string(),
                    Some(h) => format!("HELD: other conversation {}, idle {}s", h.id8(), i.idle_secs),
                };
                let mut row = json!({"session": i.name, "state": i.state, "purpose": i.purpose, "tabs": i.tabs, "lease": lease});
                // What page the person is on while they have control is theirs.
                if i.state != "PAUSED" {
                    row["url"] = json!(i.url);
                    row["title"] = json!(i.title);
                }
                if let Some(t) = &i.tunnel {
                    match t.kind {
                        "kubernetes" => row["kubernetes"] = json!(t.via),
                        // job-m9st: the profile and what the Session Manager forward reaches.
                        "aws_ssm" => row["aws_ssm"] = json!({"profile": t.via, "forward": t.remote}),
                        // job-3ie8: the project and what the IAP forward reaches.
                        "gcp_iap" => row["gcp_iap"] = json!({"project": t.via, "forward": t.remote}),
                        // job-jh8v: the subscription and what the Bastion tunnel reaches.
                        "azure_bastion" => row["azure_bastion"] = json!({"subscription": t.via, "forward": t.remote}),
                        _ => row["via"] = json!(t.via),
                    }
                }
                row
            })
            .collect();
        json!({
            "sessions": list,
            "note": "Name the session in the `session` parameter when there are several. Do not use a session held by another conversation: ask the user (wait, or a takeover by the user).",
        })
    }

    /// Every session with owner and state, for the sessions panel. Title and URL are redacted (no incident: the
    /// panel shows the same text again on every refresh); the URL is origin and path.
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all().iter().map(|s| self.info(s)).collect()
    }

    fn info(&self, s: &Arc<Session>) -> SessionInfo {
        let holder = self.book.leases().holder(&s.id());
        // Before the page is read: a person who gives control back meanwhile may still be in its title (job-qa9t).
        let had_control = s.paused();
        let paused = if had_control { s.paused_by.lock().unwrap_or_else(|p| p.into_inner()).clone() } else { None };
        let tab = s.current_tab();
        let mut page = s.page(&tab);
        if page.0.is_empty() {
            page = s.last_page.get().cloned().unwrap_or_default();
        }
        let (url, title) = page;
        let (w, h) = self.settings.viewport;
        let d = s.web.device_scale();
        SessionInfo {
            name: s.name(),
            id: s.id(),
            key: s.ctx.session_key(),
            purpose: partnerit_secrets::redact(&s.purpose).text,
            origin: origin_of(&url).unwrap_or_default(),
            url: partnerit_secrets::redact(&shown_address(s, &url)).text,
            title: partnerit_secrets::redact(&s.web.without_secrets(&title)).text,
            tabs: s.web.tabs().len(),
            state: if s.ended() { "ENDED" } else if had_control || s.paused() { "PAUSED" } else { "READY" },
            idle_secs: holder.as_ref().map(|h| h.idle_secs).unwrap_or(0),
            holder: holder.map(|h| h.holder),
            created_ms: s.created_ms,
            paused_by: paused.as_ref().map(|p| p.0.clone()),
            paused_since_ms: paused.map(|p| p.1),
            view: ((f64::from(w) * d).round() as u32, (f64::from(h) * d).round() as u32),
            placement: s.placement.as_str(),
            person: self.person_info(s),
            tunnel: s.tunnel_info(),
        }
    }

    /// `tmux_web_release`.
    pub fn release(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        match self.book.leases().release(&s.id(), who) {
            ReleaseOutcome::Released => {
                s.ctx.set_actor(who);
                event(&self.audit, &s.ctx, Event::LeaseReleased {});
                self.bump();
                Ok(json!({"session": s.name(), "lease": "released"}))
            }
            ReleaseOutcome::ReturnedToPerson => {
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "released", "from": who.as_str()}));
                self.back_with_person(&s);
                self.bump();
                Ok(json!({"session": s.name(), "lease": "released; the session is back with the person"}))
            }
            ReleaseOutcome::NotHolder { state } => Ok(json!({"session": s.name(), "lease": format!("not held by this conversation ({state})")})),
        }
    }

    /// `tmux_web_close`: the browser ends and its profile (cookies, the login) is removed. Refused while another
    /// conversation holds the session.
    pub async fn close(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = match self.resolve(who, name) {
            Ok(s) => s,
            // Job-mltw: the session this conversation opened has already ended: the purpose of the call is met, so it is a
            // success. A name never known stays an error.
            Err(f) if f.kind == "no_session" => {
                let Some(n) = name else { return Err(f) };
                let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner()).get(n).filter(|(_, opener)| opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
                let Some(why) = ended else { return Err(f) };
                return Ok(json!({
                    "session": n, "state": "CLOSED", "already_closed": true,
                    "message": format!("web session '{n}' was already closed ({why}); nothing more to do."),
                }));
            }
            Err(f) => return Err(f),
        };
        {
            let _t = self.lease(&s, who, Duration::ZERO)?;
        }
        if s.person.is_some() {
            return Err(self.person_close_refused(&s, who));
        }
        let n = s.name();
        record_with(&self.audit, &s.ctx.context_for(who), &n, "web_disconnect", json!({"by": "agent"}));
        self.end_session(&s, EndReason::AgentDisconnect).await;
        Ok(json!({"session": n, "state": "CLOSED", "message": "The browser is closed and its profile removed: the login to the page is gone with it."}))
    }

    /// Ends every session (logout, window close): browsers closed, profiles removed, `web_ended` with `code` (a stable one of
    /// `desktop_view.rs`) and `reason`. Returns how many were open.
    pub async fn end_all(&self, code: &'static str, reason: &str) -> usize {
        // First the opens that still wait for their tunnel: one that lists its session after this ends it itself.
        self.openings.lock().unwrap_or_else(|p| p.into_inner()).iter().for_each(|o| o.cancel());
        let all = self.all();
        for s in &all {
            self.end_session(s, EndReason::Application { code, text: reason.to_string() }).await;
        }
        self.lost.lock().unwrap_or_else(|p| p.into_inner()).clear();
        let watchers: Vec<_> = std::mem::take(&mut *self.watchers.lock().unwrap_or_else(|p| p.into_inner()));
        for h in watchers {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
        all.len()
    }

    // ---- the user's control

    /// The user takes the page in the window: the agents' actions and reads are refused until
    /// [`WebManager::resume_by_user`]; the form fields' state is hashed in the page so the user's edits can be told
    /// later (their values never leave the page). False when there is no such session or it was already paused.
    pub async fn pause_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if s.paused.swap(true, Ordering::SeqCst) {
            return false;
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = Some((by.to_string(), now_ms()));
        let marked = s.user_takes().await;
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_paused", json!({"by": "user", "user": by, "tabs": marked}));
        self.bump();
        true
    }

    /// The user gives control back: the fields they edited are remembered (reference, role, name; no values) and
    /// reported to the agent without their values until the page is submitted or loaded again. Returns how many.
    pub async fn resume_by_user(&self, name: &str) -> Option<usize> {
        let s = self.by_name(name)?;
        if !s.paused() {
            return None;
        }
        // The person's own session that nobody holds for them stays in the person's control: only a hand-over (the
        // agent's request, granted) ends it.
        if self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()) {
            return None;
        }
        let _turn = s.turn.lock().await;
        if !s.paused() {
            return None;
        }
        s.open_input(false);
        let edits = s.web.end_user_control().await;
        let n = edits.len();
        // The listed titles were read while the person had the pages, and the browser reports no change of a title: without this
        // the sessions list would go on showing one with what they were typing, long after the page took it back (job-qa9t).
        for t in s.web.tabs() {
            let _ = tokio::time::timeout(Duration::from_secs(2), s.web.page_info(&t.tab)).await;
        }
        {
            let mut u = s.user_edits.lock().unwrap_or_else(|p| p.into_inner());
            u.retain(|x| !edits.iter().any(|e| e.reference == x.reference));
            u.extend(edits);
        }
        *s.paused_by.lock().unwrap_or_else(|p| p.into_inner()) = None;
        s.paused.store(false, Ordering::SeqCst);
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_resumed", json!({"by": "user", "edited_fields": n}));
        self.bump();
        Some(n)
    }

    /// The user's mouse and keyboard from the window's view, to the current tab. Only while the user has control;
    /// otherwise refused with `not_paused`. Counts as input to the session (an approval held before it can no longer be
    /// redeemed). Not recorded: what the user types may be a password. Of a paste the length is recorded, as for the other
    /// sessions' clipboards; unlike theirs it is not refused for a secret in it: the person pastes passwords into the
    /// page's own login form, and what they enter is withheld from the agents (`typed.rs` of `partnerit-web`).
    pub fn user_input(&self, name: &str, events: &[UserInput]) -> Result<(), Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no web session '{}'.", shown(name))));
        };
        if !s.paused() {
            return Err(Fail::new(code::BUSY, "not_paused", "The agents control this session: take control (pause) before sending input.").with("session", json!(s.name())));
        }
        if events.is_empty() {
            return Ok(());
        }
        let open = s.input_open.lock().unwrap_or_else(|p| p.into_inner());
        if !*open {
            return Err(Fail::new(code::BUSY, "control_changes", "The control of the page is just changing hands: nothing was sent. Try again in a moment.").with("session", json!(s.name())));
        }
        let pastes = || events.iter().filter_map(|e| if let UserInput::Paste { text } = e { Some(text) } else { None });
        if pastes().any(|t| t.len() > partnerit_web::MAX_CLIPBOARD_BYTES) {
            return Err(clipboard_too_large());
        }
        for t in pastes() {
            record_with(&self.audit, &s.ctx.user_context(), &s.name(), "clipboard_set", json!({"direction": "to_session", "length": t.chars().count()}));
        }
        s.ctx.note_send();
        if events.iter().any(|e| !matches!(e, UserInput::Move { .. } | UserInput::Wheel { .. })) {
            s.person_used_the_page();
        }
        let tab = s.current_tab();
        s.web.input_from_user(&tab, events).map_err(|e| self.fail(&s, e))
    }

    /// What the person copied in the session's page last, for the clipboard of their computer; once, and only while they
    /// have control. `None` when there is nothing (`partnerit_web::WebSession::take_copy` has the rules). Recorded by its
    /// length.
    pub fn user_clipboard_get(&self, name: &str) -> Result<Option<String>, Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no web session '{}'.", shown(name))));
        };
        if !s.paused() {
            return Err(Fail::new(code::BUSY, "not_paused", "The agents control this session: its clipboard is not read.").with("session", json!(s.name())));
        }
        match s.web.take_copy() {
            None => Ok(None),
            Some(partnerit_web::Copied::TooLarge(_)) => Err(clipboard_too_large()),
            Some(partnerit_web::Copied::Text(t)) => {
                partnerit_desktop_tools::clipboard::record_from_session(&self.audit, &s.ctx, t.chars().count());
                Ok(Some(t))
            }
        }
    }

    // ---- the user's navigation (the window's address bar and tab strip)

    /// The session for a navigation by the user: it exists, runs, and the user has control of it.
    fn user_session(&self, name: &str) -> Result<Arc<Session>, Fail> {
        let Some(s) = self.by_name(name) else {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no web session '{}'.", shown(name))));
        };
        self.alive(&s, None)?;
        Self::user_in_control(&s)?;
        Ok(s)
    }

    /// Asked again after a wait for the action lock: the person may have given control back meanwhile.
    fn user_in_control(s: &Session) -> Result<(), Fail> {
        if !s.paused() {
            return Err(Fail::new(code::BUSY, "not_in_control", "The agents control this session: take control (pause) before navigating.").with("session", json!(s.name())));
        }
        Ok(())
    }

    /// The origin of an address the user typed: only http and https are opened (not file:, javascript:, data: or chrome:).
    fn user_url(url: &str) -> Result<String, Fail> {
        let origin = origin_of(url).filter(|o| o.starts_with("http://") || o.starts_with("https://"));
        origin.ok_or_else(|| Fail::new(code::USAGE, "bad_url", "Only http and https addresses are opened.").with("url", json!(origin_and_path(url))))
    }

    /// An address the user typed is the user's approval of its origin: no question for it (redirects to other new
    /// origins are still asked).
    fn allow_typed_origin(&self, s: &Session, origin: &str) {
        // An address the person types is meant as it is now.
        if let Some((host, _)) = partnerit_web::route::url_authority(origin) {
            s.relay_first.lock().unwrap_or_else(|p| p.into_inner()).remove(&host);
        }
        if s.web.origin_decision(origin) == Some(true) {
            return;
        }
        s.web.decide_origin(origin, true);
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_origin_allowed", json!({"origin": origin, "by": "user", "cause": "typed", "top_level": true}));
    }

    /// The tabs of a session and the one the view shows and the agents act on (`None` when there is no such session).
    pub fn user_tabs(&self, name: &str) -> Option<(Option<String>, Vec<partnerit_web::TabInfo>)> {
        let s = self.by_name(name)?;
        let tabs = s.web.tabs();
        let active = s.current_tab();
        Some((tabs.iter().any(|t| t.tab == active).then_some(active), tabs))
    }

    /// The user opens an address in the current tab. The records are those of the agent's navigation, with the user as
    /// the actor (`by: "user"`), written by the session's event task.
    pub async fn user_navigate(&self, name: &str, url: &str) -> Result<(), Fail> {
        let s = self.user_session(name)?;
        let origin = Self::user_url(url)?;
        self.allow_typed_origin(&s, &origin);
        let wait = self.settings.question_timeout + self.settings.load_wait;
        let _g = self.action(&s).await?;
        Self::user_in_control(&s)?;
        s.ctx.note_send();
        let n = s.web.navigate(&s.current_tab(), url, wait).await.map_err(|e| self.fail(&s, e))?;
        s.ctx.set_host(&s.origin_of_tab(&n.tab));
        self.bump();
        Ok(())
    }

    /// The user goes one page back in the current tab.
    pub async fn user_back(&self, name: &str) -> Result<(), Fail> {
        let s = self.user_session(name)?;
        let wait = self.settings.question_timeout + self.settings.load_wait;
        let _g = self.action(&s).await?;
        Self::user_in_control(&s)?;
        s.ctx.note_send();
        let n = s.web.back(&s.current_tab(), wait).await.map_err(|e| self.fail(&s, e))?;
        s.ctx.set_host(&s.origin_of_tab(&n.tab));
        self.bump();
        Ok(())
    }

    fn user_tab_of(&self, s: &Session, tab: &str) -> Result<(), Fail> {
        if s.web.tabs().iter().any(|t| t.tab == tab) {
            return Ok(());
        }
        Err(Fail::new(code::USAGE, "no_such_tab", format!("There is no tab '{}' in session '{}'.", shown(tab), s.name())))
    }

    /// The user makes a tab the current one.
    pub async fn user_tab_select(&self, name: &str, tab: &str) -> Result<(), Fail> {
        let s = self.user_session(name)?;
        self.user_tab_of(&s, tab)?;
        s.ctx.note_send();
        s.set_tab(tab);
        s.ctx.set_host(&s.origin_of_tab(tab));
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_tab", json!({"action": "switch", "by": "user"}));
        self.bump();
        Ok(())
    }

    /// The user closes a tab. The session's only tab stays (the user ends the session with Disconnect).
    pub async fn user_tab_close(&self, name: &str, tab: &str) -> Result<(), Fail> {
        let s = self.user_session(name)?;
        self.user_tab_of(&s, tab)?;
        if s.web.tabs().len() <= 1 {
            return Err(Fail::new(code::USAGE, "last_tab", "This is the session's only tab; end the session with Disconnect."));
        }
        let _g = self.action(&s).await?;
        Self::user_in_control(&s)?;
        s.ctx.note_send();
        s.web.close_tab(tab).await.map_err(|e| self.fail(&s, e))?;
        // The browser reports the close as an event: wait for it, so the list the window reads next no longer has the tab.
        let gone = Instant::now() + Duration::from_secs(5);
        while s.web.tabs().iter().any(|t| t.tab == tab) && Instant::now() < gone {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_tab", json!({"action": "close", "by": "user"}));
        let _ = s.current_tab();
        self.bump();
        Ok(())
    }

    /// The user opens a new tab, which becomes the current one, and loads `url` in it when given.
    pub async fn user_tab_new(&self, name: &str, url: Option<&str>) -> Result<(), Fail> {
        let s = self.user_session(name)?;
        let origin = url.map(Self::user_url).transpose()?;
        let _g = self.action(&s).await?;
        Self::user_in_control(&s)?;
        s.ctx.note_send();
        let tab = s.web.new_tab().await.map_err(|e| self.fail(&s, e))?;
        s.set_tab(&tab);
        s.ctx.set_host(&s.origin_of_tab(&tab));
        self.bump();
        if let (Some(url), Some(origin)) = (url, origin) {
            self.allow_typed_origin(&s, &origin);
            let wait = self.settings.question_timeout + self.settings.load_wait;
            let n = s.web.navigate(&tab, url, wait).await.map_err(|e| self.fail(&s, e))?;
            s.ctx.set_host(&s.origin_of_tab(&n.tab));
            self.bump();
        }
        Ok(())
    }

    /// The user ends the session from the window, whoever holds it. False when there is no such session.
    pub async fn disconnect_by_user(&self, name: &str, by: &str) -> bool {
        // First what is being opened: an ended session of the same name may still be closing.
        if self.stop_opening(name, by) {
            return true;
        }
        let Some(s) = self.by_name(name) else { return self.forget_lost(name) };
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_disconnect", json!({"by": "user", "user": by}));
        self.end_session(&s, EndReason::ClientDisconnect).await;
        true
    }
}

/// Why the core does not open a relay of a local session (`relay.open {target: "web"}`); the code the window gets is
/// `relay_refused`, `reason` is the relay rule's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRefusal {
    pub reason: &'static str,
}

/// How long the core waits for a name of a local session's connection to resolve.
const RESOLVE_LIMIT: Duration = Duration::from_secs(10);

impl WebManager {
    /// The local session `session` whose streams the token `token` names.
    pub fn local_session(&self, session: &str, token: &str) -> Option<Arc<Session>> {
        self.all().into_iter().find(|s| s.name() == session && s.local_token.as_deref() == Some(token) && !s.ended())
    }

    /// A connection of a local session's browser (`relay.open {target: "web", session, token, host, port}`), decided by
    /// the relay rule (`relay_rule.rs`): the addresses to connect to (only those the rule saw), or the refusal. A host
    /// the rule asks about holds the connection until the person's answer (one question per host and session).
    pub async fn relay_decide(&self, session: &str, token: &str, host: &str, port: u16) -> Result<tunnelled::RelayTarget, RelayRefusal> {
        let s = self.local_session(session, token).ok_or(RelayRefusal { reason: "no_session" })?;
        let host = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
        // Test-driver builds only: every host the browser asks for, recorded before the rule decides (the rule's quiet
        // refusals and its allowances leave no record of their own). The e2e case `web-local` asserts on these records.
        #[cfg(feature = "test-driver")]
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "web_relay_asked", json!({"host": host, "port": port}));
        if host.is_empty() || port == 0 {
            return Err(RelayRefusal { reason: "invalid_target" });
        }
        // The session's tunnelled `host:port` (job-vygv): the session's own opened origin, so the rule's first step would
        // pass it; it goes to the tunnel's local end, without a lookup (its name may resolve only beyond the tunnel).
        if let Some(t) = Self::tunnel_route(&s, &host, port) {
            return Ok(t);
        }
        let addrs = Self::resolve_host(&host, port).await;
        loop {
            let (verdict, to) = Self::relay_verdict(&s, &host, &addrs, false);
            match verdict {
                crate::relay_rule::Verdict::Allow(_) => return Ok(tunnelled::RelayTarget::Addresses(to)),
                crate::relay_rule::Verdict::RefuseQuietly(reason) => return Err(RelayRefusal { reason }),
                crate::relay_rule::Verdict::Refuse(reason) => {
                    self.record_of_page(&s, &s.ctx.user_context(), "web_relay_refused", json!({"host": host, "port": port, "reason": reason}));
                    return Err(RelayRefusal { reason });
                }
                crate::relay_rule::Verdict::Ask => {
                    if !self.ask_host(&s, &host, port).await {
                        let reason = "too_many_questions";
                        self.record_of_page(&s, &s.ctx.user_context(), "web_relay_refused", json!({"host": host, "port": port, "reason": reason}));
                        return Err(RelayRefusal { reason });
                    }
                }
            }
        }
    }

    /// The addresses of a host of the browser's connection; none when it does not resolve in time.
    async fn resolve_host(host: &str, port: u16) -> Vec<std::net::SocketAddr> {
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => vec![std::net::SocketAddr::new(ip, port)],
            Err(_) => match tokio::time::timeout(RESOLVE_LIMIT, tokio::net::lookup_host((host, port))).await {
                Ok(Ok(a)) => a.collect(),
                _ => Vec::new(),
            },
        }
    }

    /// The relay rule for a host other than the tunnelled `host:port`, with what the session knows about it, and the addresses
    /// of `addrs` a connection may go to. `unasked`: a public host that the rule would ask about is allowed. What an allowed
    /// host reached first is remembered; one that became public is public from then on.
    fn relay_verdict(s: &Session, host: &str, addrs: &[std::net::SocketAddr], unasked: bool) -> (crate::relay_rule::Verdict, Vec<std::net::SocketAddr>) {
        use crate::relay_rule::{connects_to, decide, reach, Facts, Reach, Verdict};
        let ips: Vec<std::net::IpAddr> = addrs.iter().map(|a| a.ip()).collect();
        let approved = s.web.allowed_authorities();
        let tunnelled = |h: &str, p: u16| s.tunnel.as_ref().is_some_and(|t| t.routes.find(h, p).is_some());
        let of_host = || approved.iter().filter(|(h, _)| h == host);
        let only_tunnelled = of_host().next().is_some() && of_host().all(|(h, p)| tunnelled(h, *p));
        let approved_hosts: Vec<String> = approved.iter().map(|(h, _)| h.clone()).collect();
        let answered = s.relay_hosts.lock().unwrap_or_else(|p| p.into_inner()).get(host).copied().or_else(|| {
            let undecided = s.relay_undecided.lock().unwrap_or_else(|p| p.into_inner()).get(host).copied();
            undecided.filter(|n| *n == s.web.navigations_asked()).map(|_| false)
        });
        let mut seen = s.relay_first.lock().unwrap_or_else(|p| p.into_inner());
        let first = seen.get(host).cloned().unwrap_or_default();
        let mut v = decide(&Facts { host, approved_hosts: &approved_hosts, only_tunnelled, first: &first, answered, addresses: &ips });
        let public = !ips.is_empty() && ips.iter().all(|a| reach(*a) == Reach::Public);
        // Chromium's own hosts too: a browser on the core reaches them without this rule.
        if unasked && public && matches!(v, Verdict::Ask | Verdict::RefuseQuietly(_)) {
            v = Verdict::Allow("public");
        }
        if !matches!(v, Verdict::Allow(_)) {
            return (v, Vec::new());
        }
        let to = connects_to(&first, &ips);
        let reached: Vec<Reach> = to.iter().map(|a| reach(*a)).collect();
        if first.is_empty() && !reached.is_empty() || reached.contains(&Reach::Public) {
            seen.insert(host.to_string(), reached);
        }
        (v, addrs.iter().filter(|a| to.contains(&a.ip())).copied().collect())
    }

    /// Where the proxy of a tunnelled session's browser on the core connects for a host that is not tunnelled: the relay
    /// rule, but a public host is not asked about, as for any browser on the core.
    pub(crate) async fn proxy_decide(&self, s: Option<Arc<Session>>, host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, RelayRefusal> {
        use crate::relay_rule::{is_public, Verdict};
        let host = partnerit_web::route::normal_host(host);
        let addrs = Self::resolve_host(&host, port).await;
        let public = !addrs.is_empty() && addrs.iter().all(|a| is_public(a.ip()));
        let reason = match s.as_ref().map(|s| Self::relay_verdict(s, &host, &addrs, true)) {
            Some((Verdict::Allow(_), to)) => return Ok(to),
            Some((Verdict::Refuse(r), _)) => r,
            // Before the session is listed.
            None if public => return Ok(addrs),
            _ => "not_public",
        };
        if let Some(s) = s {
            self.record_of_page(&s, &s.ctx.user_context(), "web_relay_refused", json!({"host": host, "port": port, "reason": reason}));
        }
        Err(RelayRefusal { reason })
    }

    /// The per-host question of the relay rule; a second connection to a host already asked about waits for the same
    /// answer. An answer is remembered for the session; without one the host stays refused until the next navigation asked for by
    /// the agent or the person, as a new origin does, so that the page itself cannot put the question again and again.
    /// False, and nothing is remembered, when the page has too many questions open or the session has asked about too many hosts.
    async fn ask_host(&self, s: &Arc<Session>, host: &str, port: u16) -> bool {
        let open = s.relay_asks.lock().unwrap_or_else(|p| p.into_inner()).get(host).cloned();
        if let Some(mut rx) = open {
            let _ = rx.wait_for(|v| v.is_some()).await;
            return true;
        }
        let asked = s.relay_hosts.lock().unwrap_or_else(|p| p.into_inner()).len() + s.relay_undecided.lock().unwrap_or_else(|p| p.into_inner()).len();
        let Some(_open) = (asked < MAX_ASKED_HOSTS).then(|| OpenQuestion::of(s)).flatten() else { return false };
        let (tx, rx) = watch::channel(None);
        s.relay_asks.lock().unwrap_or_else(|p| p.into_inner()).insert(host.to_string(), rx);
        // Also when the connection that asked goes before the answer: the next one asks again.
        struct Asking<'a>(&'a Session, &'a str);
        impl Drop for Asking<'_> {
            fn drop(&mut self) {
                self.0.relay_asks.lock().unwrap_or_else(|p| p.into_inner()).remove(self.1);
            }
        }
        let _asking = Asking(s, host);
        let q = HostQuestion { session: s.name(), purpose: s.purpose.clone(), host: host.to_string(), port, origin: s.origin_of_tab(&s.current_tab()) };
        let (allow, by) = match self.ask(self.responder.host(q)).await {
            Some(OriginAnswer::Allow) => (true, "user"),
            Some(OriginAnswer::Refuse) if self.no_operator() => (false, NO_OPERATOR_WINDOW),
            Some(OriginAnswer::Refuse) => (false, "user"),
            None => (false, "timeout"),
        };
        if by == "user" {
            s.relay_undecided.lock().unwrap_or_else(|p| p.into_inner()).remove(host);
            s.relay_hosts.lock().unwrap_or_else(|p| p.into_inner()).insert(host.to_string(), allow);
        } else {
            let now = s.web.navigations_asked();
            let mut undecided = s.relay_undecided.lock().unwrap_or_else(|p| p.into_inner());
            undecided.retain(|_, n| *n == now);
            undecided.insert(host.to_string(), now);
        }
        tx.send_replace(Some(allow));
        let kind = if allow { "web_host_allowed" } else { "web_host_refused" };
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), kind, json!({"host": host, "port": port, "by": by}));
        true
    }
}

/// The references of the snapshot's lines marked as a password, a one-time code or edited by the user: the fields a
/// screenshot covers.
pub fn masked_fields(snapshot: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in snapshot.lines() {
        let Some(rest) = line.trim_start().strip_prefix("- ") else { continue };
        let Some((_, after_role)) = rest.split_once(' ') else { continue };
        // The name is a JSON string; the marks follow it.
        let mut de = serde_json::Deserializer::from_str(after_role).into_iter::<String>();
        if !matches!(de.next(), Some(Ok(_))) {
            continue;
        }
        let tail = &after_role[de.byte_offset()..];
        let Some((marks, reference)) = tail.rsplit_once("[ref=") else { continue };
        if marks.split_whitespace().any(|t| matches!(t, "password" | "one-time-code" | "edited-by-user")) {
            out.push(reference.split(']').next().unwrap_or_default().to_string());
        }
    }
    out
}

/// The first line of a snapshot with the role (exact) and a name containing `name`: (reference, role, name).
pub fn find_element(snapshot: &str, role: Option<&str>, name: Option<&str>) -> Option<(String, String, String)> {
    for line in snapshot.lines() {
        let l = line.trim_start();
        let Some(rest) = l.strip_prefix("- ") else { continue };
        let (r, after) = rest.split_once(' ').unwrap_or((rest, ""));
        if role.is_some_and(|w| w != r) {
            continue;
        }
        let n: String = if after.starts_with('"') {
            let mut de = serde_json::Deserializer::from_str(after).into_iter::<String>();
            de.next().and_then(Result::ok).unwrap_or_default()
        } else {
            String::new()
        };
        if name.is_some_and(|w| !n.contains(w)) {
            continue;
        }
        let Some((_, reference)) = l.rsplit_once("[ref=") else { continue };
        let reference = reference.split(']').next().unwrap_or_default().to_string();
        return Some((reference, r.to_string(), n));
    }
    None
}

mod lines;
mod person;
mod tunnelled;
pub use tunnelled::{OpeningTunnel, RelayTarget, TunnelInfo, TunnelView};
pub use person::{PersonInfo, PersonOpen, PersonOpened};

#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod certificate_tests;
#[cfg(test)]
mod origin_tests;

#[cfg(test)]
mod page_tests;
#[cfg(test)]
mod typed_tests;

#[cfg(test)]
mod secret_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_covered_or_hidden_element_gets_next_steps() {
        // The details are the library's own words (partnerit-web); a change there must change them here.
        let page = include_str!("../../web/src/activation.rs");
        assert!(page.contains(&format!("{COVERED:?}")) && page.contains(&format!("{NOT_DISPLAYED:?}")));
        for d in [COVERED, NOT_DISPLAYED] {
            let next = wrong_element_next(d).unwrap();
            assert!(next.contains("tmux_web_snapshot") && next.contains("tmux_web_ask_user"), "{next}");
        }
        assert!(wrong_element_next(COVERED).unwrap().contains("close or accept it first"));
        assert_eq!(wrong_element_next("a div is not a text field"), None);
    }

    #[test]
    fn a_refused_address_says_what_came_why_and_that_nothing_was_opened() {
        let m = WebManager::check_url("not a url").unwrap_err().message;
        assert!(m.contains("`url` is") && m.contains("not a web address") && m.contains("Nothing was opened"), "{m}");
        let m = WebManager::check_url("ftp://files.example.test/x").unwrap_err().message;
        assert!(m.contains("only http and https") && m.contains("local files") && m.contains("Nothing was opened"), "{m}");
    }

    #[test]
    fn names_from_urls() {
        assert_eq!(default_name("https://panel.example.org/admin?x=1"), "ai-web-panel");
        assert_eq!(default_name("http://127.0.0.1:8701/"), "ai-web-127-0-0-1-8701");
        assert_eq!(default_name("https://[::1]:9443/"), "ai-web-1-9443");
        assert!(valid_session_name(&default_name("http://localhost:8080")));
    }

    #[test]
    fn elements_found_in_a_snapshot() {
        let s = "- heading \"Hosts\" [ref=e1]\n  - button \"Delete\" [ref=e7]\n  - textbox \"User\" value=\"admin\" [ref=e9]";
        assert_eq!(find_element(s, Some("button"), Some("Del")), Some(("e7".into(), "button".into(), "Delete".into())));
        assert_eq!(find_element(s, None, Some("User")).map(|x| x.0), Some("e9".into()));
        assert_eq!(find_element(s, Some("link"), None), None);
    }

    #[test]
    fn secret_and_edited_fields_are_masked() {
        let s = "- textbox \"Password\" password [ref=e3]\n- textbox \"One-time code\" one-time-code focused [ref=e4]\n- textbox \"User\" edited-by-user [ref=e5]\n- textbox \"password\" value=\"x\" [ref=e6]\n- button \"Sign in\" [ref=e7]";
        assert_eq!(masked_fields(s), vec!["e3", "e4", "e5"]);
    }
}
