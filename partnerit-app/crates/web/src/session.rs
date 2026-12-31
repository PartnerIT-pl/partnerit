//! A page session: one browser, its tabs and their frames, the navigation hold, the questions to the owner, and the
//! state the snapshot, the actions and the view share (`page.rs`, `view.rs`).
//!
//! Targets: the browser auto-attaches every page target with `waitForDebuggerOnStart` (spike 8.0: a tab opened by the
//! page arrives paused, before its first request), and each page auto-attaches its cross-process frames the same way.
//! A new target is set up (the hold, the file chooser, emulation) before it runs, so nothing it loads escapes the hold.
//! Other targets (workers, the browser's own UI) are resumed and left.
//!
//! The event task changes state and sends answers that need no reply (`post`); anything that waits for the browser
//! runs in a task of its own, so the protocol client's reader is never held up (see `cdp.rs`).

use crate::browser::{Browser, LaunchOptions};
use crate::cdp::{Connection, Event};
use crate::error::{Result, WebError};
use crate::events::*;
use crate::input::InputState;
use crate::origin::{host_port, origin_and_path, origin_of};
use crate::snapshot::RefTable;
use crate::view::View;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// How to start a session.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    pub launch: LaunchOptions,
    /// Where downloads are saved (made when missing).
    pub download_dir: PathBuf,
    /// The CSS size of a tab's viewport until a view sets its own.
    pub viewport: (u32, u32),
    /// The origins the session reaches through a tunnel (job-vygv): the certificate of such an origin is read through
    /// the tunnel's local end ([`crate::route`]). Empty for most sessions.
    pub routes: crate::route::Routes,
}

impl SessionOptions {
    pub fn new(profile_root: impl Into<PathBuf>, download_dir: impl Into<PathBuf>) -> SessionOptions {
        SessionOptions { launch: LaunchOptions::new(profile_root), download_dir: download_dir.into(), viewport: (1280, 800), routes: Default::default() }
    }
}

/// The document requests held (resource type `Document`: top-level pages and frames, at the request stage, before
/// anything is sent), and HTTP authentication handed to the owner.
pub(crate) fn fetch_params() -> Value {
    json!({"patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}], "handleAuthRequests": true})
}

/// How long a call to a tab is repeated while the browser swaps the tab's page ([`WebSession::call_tab`]).
const SWAP_WAIT: Duration = Duration::from_secs(5);

/// Whether a protocol error means that the tab's page is being swapped for one in another process.
fn is_swap_message(m: &str) -> bool {
    m.contains("Not attached to an active page")
}

/// The key of an element in one document generation of one target: (protocol session, epoch, backend node id).
pub(crate) type NodeKey = (String, u64, i64);

pub(crate) struct Tab {
    pub session: String,
    pub url: String,
    pub title: String,
    pub opener: Option<String>,
    /// Running and reported (its document requests are held).
    pub ready: bool,
    /// Every setup step done (page events, file chooser, emulation).
    pub set_up: bool,
    pub order: u64,
    pub load_seq: watch::Sender<u64>,
    pub nav_seq: watch::Sender<u64>,
    pub dialog_seq: watch::Sender<u64>,
    pub dialog: Option<(DialogInfo, String)>,
    pub input: InputState,
    pub view: Option<View>,
    /// The person's control of the tab, from its begin until its edits are marked (`typed.rs`).
    pub control: Option<crate::typed::Control>,
    /// A navigation this library asked for (its URL and when), for the `api` cause, or the cause of the lost load it repeats
    /// ([`repeat_lost_load`]): who asked for the page does not change with the repeat.
    pub api_nav: Option<(String, Instant, Option<String>)>,
    /// The cause of the tab's last top-level load, not of a redirect in it: as [`NavigationRequest::cause`].
    cause: Option<String>,
    /// The loader of the document the tab's root frame committed last (`Page.frameNavigated`): a navigation of this
    /// library waits for the commit of its own loader before it looks for the load (job-ling, job-lho6).
    pub loader: String,
    /// The `https` origins of the documents the tab committed lately, at most [`MAX_DOCUMENTS`].
    documents: std::collections::VecDeque<(String, Instant)>,
    /// The address of the tab's last top-level document request that the session refused (job-4wo).
    pub refused: Option<(String, bool)>,
    /// The origin of the tab's last top-level document request, when a certificate error of it was refused since the last
    /// navigation began ([`Navigated::refused_certificate`]).
    refused_certificate: Option<String>,
    /// The tab's last top-level document request has brought no document yet and was not refused about its origin: a
    /// certificate error of its origin may be the document's. Later ones are of what the shown page loads.
    awaited: bool,
    /// The address of the page the tab did not get because its certificate was not accepted
    /// ([`WebSession::page_without_certificate`]).
    refused_page: Option<String>,
    /// The navigations the root frame began and that brought no document yet, the newest last, at most [`MAX_BEGUN`]: whose
    /// a document request or a commit is ([`Tab::request_of`], [`Tab::committed`]).
    begun: Vec<Begun>,
    /// The navigation this library asked for and has not seen begin, with the number of the asking.
    asking_for: Option<(u64, Asked)>,
    asks: u64,
    /// The tab's last top-level document request: its address without the fragment, and its method. (Its `networkId`, the
    /// loader of the document it brings, comes only with the `Network` domain on.)
    request: Option<(String, String)>,
    /// The calls of [`WebSession::navigate`] that wait for the browser's answer: they repeat a lost load themselves.
    navigating: u32,
    /// The loader whose failure such a call has seen.
    reported: Option<String>,
    /// The failed load that is being looked at or repeated ([`repeat_lost_load`]).
    repeat: Option<Repeat>,
    /// The address whose load was repeated and how often, until the tab has a page again: at most [`REPEATS`] times.
    repeated: Option<(String, u32)>,
    /// The history entries of the error pages whose load [`WebSession::navigate`] repeated: the page is in the history twice
    /// then, and [`WebSession::back`] passes over the one that failed.
    lost_entries: HashSet<i64>,
}

impl Tab {
    /// How often the lost load of this address was repeated without the tab getting a page since.
    fn repeats_of(&self, url: &str) -> u32 {
        self.repeated.as_ref().filter(|(u, _)| u == url).map_or(0, |(_, n)| *n)
    }

    /// The root frame began a navigation (`Page.frameStartedNavigating`).
    fn navigation_begun(&mut self, loader: &str, url: &str, within_document: bool) {
        let asked = match &self.asking_for {
            // By origin alone: the browser writes the address in its own way. A page's own navigation to the same origin in
            // this moment counts as asked for, which can only show a notice, never hide one.
            Some((_, Asked::Origin(o))) => origin_of(url).as_ref() == Some(o),
            Some((_, Asked::Loader(l))) => l == loader,
            None => false,
        };
        if asked {
            self.asking_for = None;
        }
        // It brings no document.
        if within_document {
            return;
        }
        if self.begun.len() >= MAX_BEGUN {
            self.begun.remove(0);
        }
        self.begun.push(Begun { loader: loader.to_owned(), url: cut_address(without_fragment(url)), asked, requested: false, left: false });
    }

    /// The browser answered the asking `number`, or nobody waits for it any more. With the loader it named, that navigation is
    /// the one asked for, whatever its address; the browser's answer may be read before the event of its beginning is handled.
    /// Without one it began before this, or never will: a later one of the page is not taken for it (job-9fu2).
    fn asked_answered(&mut self, number: u64, loader: Option<&str>) {
        let begun = loader.and_then(|l| self.begun.iter_mut().find(|b| b.loader == l));
        let seen = begun.is_some();
        if let Some(b) = begun {
            b.asked = true;
            b.left = false;
        }
        // Another navigation may have been asked for meanwhile.
        if self.asking_for.as_ref().is_some_and(|(n, _)| *n == number) {
            self.asking_for = loader.filter(|l| !seen && self.loader != *l).map(|l| (number, Asked::Loader(l.to_owned())));
        }
    }

    /// Whose the top-level document request is that the browser holds now.
    fn request_of(&mut self, url: &str, redirect: bool) -> RequestOf {
        let url = cut_address(without_fragment(url));
        let i = match redirect {
            true => self.begun.iter().rposition(|b| b.requested),
            false => self.begun.iter().rposition(|b| !b.requested && b.url == url).or_else(|| self.begun.iter().rposition(|b| !b.requested)),
        };
        // A browser that does not report the beginning, or a tab still being set up.
        let Some(i) = i else { return RequestOf::Current };
        self.begun[i].requested = true;
        if self.begun[i + 1..].iter().any(|b| b.requested) {
            RequestOf::Overtaken
        } else if self.begun[i].left {
            RequestOf::PageLeft
        } else {
            RequestOf::Current
        }
    }

    /// The root frame has the document of `loader`: a notice about a page it did not get goes. Not the state of a navigation
    /// that began later and was asked for: that one is still under way, and its certificate may be refused, or already was.
    fn committed(&mut self, loader: &str) {
        let known = self.begun.iter().position(|b| b.loader == loader);
        if let Some(i) = known {
            self.begun.drain(..=i);
        }
        for b in &mut self.begun {
            b.left = !b.asked;
        }
        if known.is_none() || !self.begun.iter().rfind(|b| b.requested).is_some_and(|b| b.asked) {
            self.awaited = false;
            self.refused_page = None;
        }
        self.loader = loader.to_owned();
    }
}

/// What is known of a navigation this library asked for, until it begins.
enum Asked {
    Origin(String),
    Loader(String),
}

/// A navigation of a tab's root frame.
struct Begun {
    loader: String,
    /// Without the fragment, as [`cut_address`] leaves it.
    url: String,
    /// This library was asked for it, not the page.
    asked: bool,
    /// Its document request was held.
    requested: bool,
    /// The page that began it is not the tab's page any more.
    left: bool,
}

/// How many navigations are remembered until one brings a document: a page can begin them in a loop.
const MAX_BEGUN: usize = 32;

/// Whose a top-level document request is.
#[derive(Debug, PartialEq)]
enum RequestOf {
    Current,
    /// A navigation that the page before began just as the tab's page came (job-4x8t). Chromium 159 holds its request, and
    /// reports its certificate error, after the commit of the new page. The tab got the page it was to get, so a refusal is no
    /// news about it.
    PageLeft,
    /// One that a later navigation, already requested, has taken the place of.
    Overtaken,
}

/// A load that failed: the loader of the error page, and whether the load was asked for again.
struct Repeat {
    loader: String,
    sent: bool,
}

/// The browser's error for a load it gave up because a network interface of its computer got or lost an address, which the
/// start and the end of a container do (job-09fc). Measured with Chromium 159: a connection still being set up is ended,
/// also to 127.0.0.1, and with it the load. That includes the second connection the browser makes once a certificate is
/// accepted. A request on a connection that is ready goes on.
const NETWORK_CHANGED: &str = "ERR_NETWORK_CHANGED";
/// How long after such a loss the load is repeated. Changes come in bursts (an interface comes up, then gets its addresses, and
/// one container often follows another): repeated at once, the load was lost again in 4 of 15 runs beside a program that
/// started and removed containers.
const NETWORK_SETTLES: Duration = Duration::from_millis(700);
/// How often a lost load is repeated: another container may start during the repeated load. A network that keeps changing
/// ends it, and the caller hears why.
const REPEATS: u32 = 3;
/// How long the browser's error page is read for its error, and how long the repeated load may take to commit before
/// nobody waits for it any more.
const ERROR_PAGE_WAIT: Duration = Duration::from_secs(5);
const REPEAT_WAIT: Duration = Duration::from_secs(30);
/// How often a navigation looks at whether a question of the session is open.
const CLOCK_TICK: Duration = Duration::from_millis(100);

/// Whether a request may be sent a second time: it asks for a page and changes nothing.
fn repeatable(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

fn without_fragment(url: &str) -> &str {
    url.split('#').next().unwrap_or_default()
}

/// Counts a call that navigates the tab, as long as it lives.
struct Navigating<'a> {
    ws: &'a WebSession,
    tab: &'a str,
}

impl<'a> Navigating<'a> {
    fn new(ws: &'a WebSession, tab: &'a str) -> Navigating<'a> {
        if let Some(t) = ws.inner.st().tabs.get_mut(tab) {
            t.navigating += 1;
        }
        Navigating { ws, tab }
    }
}

impl Drop for Navigating<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.ws.inner.st().tabs.get_mut(self.tab) {
            t.navigating = t.navigating.saturating_sub(1);
        }
    }
}

/// The time a navigation has: the page's own, and beside it the time in which a question of the session is open.
struct Clock {
    page: Duration,
    questions: Duration,
}

impl Clock {
    fn passed(&mut self, time: Duration, asking: bool) {
        if asking && !self.questions.is_zero() {
            self.questions = self.questions.saturating_sub(time);
        } else {
            self.page = self.page.saturating_sub(time);
        }
    }
}

/// A protocol session of a target the library keeps: a tab's or a cross-process frame's.
pub(crate) struct TargetSession {
    pub target: String,
    pub tab: String,
    /// The session of the parent target (for a frame).
    pub parent: Option<String>,
    pub is_frame: bool,
    /// The document generation: one more each time the target's root frame commits a new document.
    pub epoch: u64,
    /// One more at each new document in the target, also in a frame of the same process.
    pub navigations: u64,
    /// The document came back from the back-forward cache, as it was left.
    pub from_cache: bool,
}

const MAX_DOCUMENTS: usize = 16;

/// A document request held at the request stage: its protocol session and request id, and for a tab's own document
/// the tab and the address (a refusal is recorded on the tab, job-4wo).
struct Held {
    session: String,
    request: String,
    /// The frame that asked: it holds one request, the last.
    frame: String,
    top: Option<(String, String)>,
}

/// The questions of one kind open at once in a session, and the requests that wait for them. A page that asks for more is
/// refused; an administration panel with its frames needs a few.
const MAX_QUESTIONS: usize = 50;
const MAX_HELD: usize = 200;
/// The certificate errors that wait for one reading, and the readings at once.
const MAX_WAITING: usize = 200;
const CERTIFICATE_READS: usize = 4;
/// How long the reading of a certificate may take, with its second connection (`tls.rs`).
const CERTIFICATE_READING: Duration = Duration::from_secs(8);
/// The longest address of a page's request kept with a question or told to the owner.
const MAX_ADDRESS: usize = 2048;

/// The beginning of an address: enough to show it and to compare it with another one cut the same way.
fn cut_address(url: &str) -> String {
    url.chars().take(MAX_ADDRESS).collect()
}

/// How much the downloads that wait for the person's answer may write together: the browser saves a download from its first
/// byte, before anybody was asked. The size of the largest file that goes to the window.
const UNDECIDED_MAX: u64 = if cfg!(test) { 64 * 1024 } else { 256 * 1024 * 1024 };
/// The longest file name of a download, in bytes: what file systems take, with room for a number.
const MAX_NAME: usize = 240;

/// The name a page gives its download, shortened in the middle: its extension stays.
fn cut_name(name: &str) -> String {
    if name.len() <= MAX_NAME {
        return name.to_owned();
    }
    let ext = name.rfind('.').map(|i| &name[i..]).filter(|e| e.len() <= 20).unwrap_or_default();
    let end = (0..=MAX_NAME - ext.len()).rev().find(|i| name.is_char_boundary(*i)).unwrap_or(0);
    format!("{}{ext}", &name[..end])
}

/// Counts what an undecided download has received; whether the undecided ones are now above the limit.
fn above_undecided(undecided: &mut HashMap<String, u64>, id: &str, received: u64) -> bool {
    let Some(n) = undecided.get_mut(id) else { return false };
    *n = received;
    undecided.values().fold(0u64, |a, b| a.saturating_add(*b)) > UNDECIDED_MAX
}

struct NavQuestion {
    origin: String,
    held: Vec<Held>,
}

struct CertQuestion {
    origin: String,
    fingerprint: Option<String>,
    /// [`CertificateQuestion::proved`].
    proved: bool,
    events: Vec<i64>,
    /// Asked because the browser's own certificate for the origin differed from the one decided on (job-ppmv): no
    /// request waits for it, and an acceptance lifts the origin's block.
    mismatch: bool,
}

#[derive(Default)]
pub(crate) struct State {
    pub tabs: HashMap<String, Tab>,
    pub sessions: HashMap<String, TargetSession>,
    order: u64,
    pub refs: RefTable,
    origins: HashMap<String, bool>,
    /// New origins whose question nobody decided ([`WebSession::leave_navigation`]): their requests are refused without
    /// a question until a navigation is asked for ([`WebSession::ask_again`]).
    origins_undecided: HashSet<String>,
    nav_questions: HashMap<u64, NavQuestion>,
    nav_by_origin: HashMap<String, u64>,
    frame_reasons: HashMap<String, (String, String)>,
    certs: HashMap<(String, String), bool>,
    /// The certificates the person accepted in this session although the server did not prove that it holds the key: asked once,
    /// not at every connection.
    cert_unproved: HashSet<(String, String)>,
    cert_questions: HashMap<u64, CertQuestion>,
    /// By origin, fingerprint and whether the key was proved: the answer to a proved one is not an answer for the other.
    cert_by_key: HashMap<(String, Option<String>, bool), u64>,
    /// The origins whose certificate errors were passed lately.
    cert_passed: HashMap<String, Instant>,
    /// The certificate accepted because the browser received it when this library's connection got another one: it is
    /// accepted beside the other, or the page would never load.
    cert_browser: HashMap<String, String>,
    /// [`WebSession::navigations_asked`].
    navigations_asked: u64,
    /// The certificate errors by the origin whose certificate is being read for them: one reading answers them all. A
    /// WebSocket's (`wss://…`) has a reading of its own, made as the browser opens it.
    cert_reading: HashMap<String, Vec<i64>>,
    /// Origins whose page came with another certificate than the one decided on (job-ppmv): their certificate errors
    /// are refused without a question until the certificate the browser received is accepted.
    cert_blocked: HashSet<String>,
    /// The blocked origins whose question nobody decided, with the certificate the browser received: it is asked about
    /// again when a certificate error of the origin comes after a navigation was asked for.
    cert_blocked_left: HashMap<String, String>,
    /// Origins with a certificate question nobody decided ([`WebSession::leave_certificate`]): their certificate errors are
    /// refused without a question until a navigation is asked for ([`WebSession::ask_again`]).
    cert_undecided: HashSet<String>,
    auth: HashMap<u64, (String, String)>,
    choosers: HashMap<u64, (String, i64)>,
    downloads: HashMap<String, String>,
    /// The bytes received of each download the person has not decided on ([`WebSession::download_answered`]).
    undecided: HashMap<String, u64>,
    /// The downloads [`WebSession::cancel_download`] stopped and whose end the browser has not reported yet.
    cancelled: HashSet<String>,
    /// Fields seen as secret in a document generation stay secret in it (a page may switch a field to `type=text`
    /// to show the password).
    pub secret_sticky: HashSet<NodeKey>,
    /// SHA-256 (hex) of the values the user entered into secret fields of this session, with their length in characters: a
    /// page may show the password by putting another, plain field with the same value in the place of the password field,
    /// or as text.
    pub secret_values: HashMap<String, usize>,
    /// The elements that hold what the person typed (`typed.rs`).
    pub edited: HashSet<NodeKey>,
    /// The editable elements that had content when they were last read. One of them that is withheld and has no text in the
    /// accessibility tree cannot be told from an empty one there.
    pub filled: HashSet<NodeKey>,
    pub person: crate::typed::Person,
    /// The dialogs opened in the session.
    pub dialogs: u64,
    pub clip: crate::clipboard::Clip,
}

pub(crate) struct Inner {
    pub browser: Browser,
    pub conn: Arc<Connection>,
    pub dsf: f64,
    pub viewport: (u32, u32),
    /// The parameters of `Emulation.setUserAgentOverride` every target of the session gets: the user agent instead of
    /// the headless browser's own ([`crate::browser::headful_user_agent`]) with the browser's own client hints. Unset
    /// for a browser with a window. Set once, in `setup_browser`, before the first target is set up.
    user_agent: OnceLock<Value>,
    download_dir: PathBuf,
    /// The tunnelled origins (job-vygv): their certificate is read through the tunnel.
    routes: crate::route::Routes,
    cert_reads: tokio::sync::Semaphore,
    st: Mutex<State>,
    events: mpsc::Sender<SessionEvent>,
    ended: watch::Sender<Option<EndReason>>,
    pub(crate) tabs_seq: watch::Sender<u64>,
    /// One use of the browser's own clipboard at a time, and the count of the person's copies (`clipboard.rs`).
    pub(crate) clip_lock: tokio::sync::Mutex<()>,
    pub(crate) copies: watch::Sender<u64>,
    next_id: AtomicU64,
    closing: AtomicBool,
}

/// A web session: one browser with its own fresh profile, its tabs, and the questions the owner answers. Cloning gives
/// another handle to the same session.
#[derive(Clone)]
pub struct WebSession {
    pub(crate) inner: Arc<Inner>,
}

impl Inner {
    pub(crate) fn st(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Tells the owner; false when the event could not be queued (the caller then answers a question itself).
    fn emit(&self, e: SessionEvent) -> bool {
        match self.events.try_send(e) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!("a web session event could not be queued: {err}");
                false
            }
        }
    }

    fn bump(s: &watch::Sender<u64>) {
        s.send_modify(|v| *v += 1);
    }
}

impl WebSession {
    /// Starts the browser and sets up the session. Events come out of the returned queue; questions among them must be
    /// answered, or the page waits.
    pub async fn launch(opts: SessionOptions) -> Result<(WebSession, mpsc::Receiver<SessionEvent>)> {
        let (browser, cdp_events) = Browser::launch(&opts.launch).await?;
        WebSession::start(browser, cdp_events, opts).await
    }

    /// Sets up the session on a browser that already runs: one this process started ([`Browser::launch`]), or one
    /// on the operator's computer that the window relays ([`Browser::in_window`]). For the latter the download
    /// directory is the window's: the window's gate puts the session's own directory into `Browser.setDownloadBehavior`
    /// whatever this side names, so `opts.download_dir` is not made here.
    pub async fn start(browser: Browser, cdp_events: mpsc::Receiver<Event>, opts: SessionOptions) -> Result<(WebSession, mpsc::Receiver<SessionEvent>)> {
        let download_dir = if browser.in_window_host() {
            opts.download_dir.clone()
        } else {
            std::fs::create_dir_all(&opts.download_dir).map_err(|e| WebError::Io(format!("cannot make {}: {e}", opts.download_dir.display())))?;
            crate::canonical(&opts.download_dir).unwrap_or(opts.download_dir.clone())
        };
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let conn = browser.conn.clone();
        let inner = Arc::new(Inner {
            browser,
            conn: conn.clone(),
            dsf: opts.launch.device_scale,
            viewport: opts.viewport,
            user_agent: OnceLock::new(),
            download_dir,
            routes: opts.routes.clone(),
            cert_reads: tokio::sync::Semaphore::new(CERTIFICATE_READS),
            st: Mutex::new(State::default()),
            events: tx,
            ended: watch::channel(None).0,
            tabs_seq: watch::channel(0).0,
            clip_lock: tokio::sync::Mutex::new(()),
            copies: watch::channel(0).0,
            next_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
        });
        tokio::spawn(event_loop(Arc::downgrade(&inner), cdp_events));
        let session = WebSession { inner };
        if let Err(e) = session.setup_browser().await {
            let _ = session.close().await;
            return Err(e);
        }
        Ok((session, rx))
    }

    async fn setup_browser(&self) -> Result<()> {
        let c = &self.inner.conn;
        let mut seq = self.inner.tabs_seq.subscribe();
        if let Some(ua) = self.inner.browser.user_agent_override() {
            let mut p = json!({"userAgent": ua});
            if self.inner.browser.in_window_host() {
                // The window's gate keeps the person's browser from opening `chrome://version/` and from attaching to
                // other targets (`local/gate.rs`, `CORE_BROWSER_ONLY`). Only a headless local browser (the tests) gets
                // here; one the person sees has no headless token to replace.
                tracing::info!("a browser on the operator's computer: its client hints are not read; pages see none");
            } else {
                match self.client_hints().await {
                    Ok(m) => p["userAgentMetadata"] = m,
                    Err(e) => tracing::warn!("the browser's client hints could not be read; pages see none: {e}"),
                }
            }
            let _ = self.inner.user_agent.set(p);
        }
        c.call("Target.setDiscoverTargets", json!({"discover": true}), None).await?;
        c.call("Security.enable", json!({}), None).await?;
        // The browser's certificate warning page must never be shown (the user could click through it in the
        // picture). Per-origin decisions rely on this deprecated method (spike 8.0); without it the session does not
        // start.
        c.call("Security.setOverrideCertificateErrors", json!({"override": true}), None)
            .await
            .map_err(|e| WebError::LaunchFailed(format!("per-origin certificate decisions are not available in this browser: {e}")))?;
        c.call(
            "Browser.setDownloadBehavior",
            json!({"behavior": "allowAndName", "downloadPath": self.inner.download_dir, "eventsEnabled": true}),
            None,
        )
        .await?;
        c.call("Target.setAutoAttach", json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}), None).await?;
        // The first tab (about:blank) is attached by the call above and set up by a task.
        let deadline = tokio::time::sleep(Duration::from_secs(15));
        tokio::pin!(deadline);
        loop {
            if self.inner.st().tabs.values().any(|t| t.set_up) {
                return Ok(());
            }
            tokio::select! {
                r = seq.changed() => if r.is_err() { return Err(WebError::BrowserEnded) },
                _ = &mut deadline => return Err(WebError::LaunchFailed("the first tab was not ready".into())),
            }
        }
    }

    /// The browser's own client hints, in the form of `Emulation.UserAgentMetadata`. An override of the user agent
    /// without them leaves the pages with no client hints at all (measured: `navigator.userAgentData.brands` empty),
    /// itself a sign of a robot. `navigator.userAgentData` exists only in a secure context, which the first tab's
    /// about:blank is not (measured), so they are read in a short-lived tab of the browser's own version page, which
    /// loads nothing from the network; called before target discovery is on, so the session never lists that tab.
    async fn client_hints(&self) -> Result<Value> {
        let c = &self.inner.conn;
        let t = c.call("Target.createTarget", json!({"url": "chrome://version/", "background": true}), None).await?;
        let target = t["targetId"].clone();
        let r = async {
            let s = c.call("Target.attachToTarget", json!({"targetId": target, "flatten": true}), None).await?;
            let s = s["sessionId"].as_str().unwrap_or_default().to_owned();
            c.call("Runtime.evaluate", json!({"expression": CLIENT_HINTS_JS, "awaitPromise": true, "returnByValue": true}), Some(&s)).await
        }
        .await;
        let _ = c.call("Target.closeTarget", json!({"targetId": target}), None).await;
        // The browser answers before the tab is gone; one still listed when auto-attach starts would be taken for the
        // session's first tab (seen in `tests/browser.rs`). So wait, briefly, until it is not listed.
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            let t = c.call("Target.getTargets", json!({}), None).await?;
            if !t["targetInfos"].as_array().is_some_and(|l| l.iter().any(|i| i["targetId"] == target)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let r = r?;
        match r["result"]["value"].clone() {
            Value::Object(m) if m.contains_key("brands") => Ok(Value::Object(m)),
            _ => Err(WebError::LaunchFailed(format!("no client hints: {}", r["exceptionDetails"]))),
        }
    }

    /// The browser's executable, version, process id and profile directory.
    pub fn browser(&self) -> &Browser {
        &self.inner.browser
    }

    /// The device scale factor fixed at launch (frame pixels per CSS pixel).
    pub fn device_scale(&self) -> f64 {
        self.inner.dsf
    }

    /// Ends the browser and removes its profile; the person ended the session, or the last handle went.
    pub async fn close(&self) -> Result<()> {
        self.close_as(EndReason::ClientDisconnect).await
    }

    /// [`WebSession::close`] with who or what ends the session. The first end counts.
    pub async fn close_as(&self, reason: EndReason) -> Result<()> {
        self.inner.closing.store(true, Ordering::SeqCst);
        self.inner.ended.send_if_modified(|e| {
            if e.is_none() {
                *e = Some(reason);
                true
            } else {
                false
            }
        });
        self.inner.browser.close().await
    }

    /// Why the session ended, once it has.
    pub fn end_reason(&self) -> Option<EndReason> {
        self.inner.ended.borrow().clone()
    }

    /// Waits until the session ends.
    pub async fn wait_ended(&self) -> EndReason {
        let mut rx = self.inner.ended.subscribe();
        loop {
            if let Some(r) = rx.borrow_and_update().clone() {
                return r;
            }
            if rx.changed().await.is_err() {
                return EndReason::BrowserExited;
            }
        }
    }

    // ----------------------------------------------------------------------------------------------------------------
    // Tabs

    /// The tabs, oldest first.
    pub fn tabs(&self) -> Vec<TabInfo> {
        let st = self.inner.st();
        let mut v: Vec<(&String, &Tab)> = st.tabs.iter().filter(|(_, t)| t.ready).collect();
        v.sort_by_key(|(_, t)| t.order);
        v.into_iter().map(|(id, t)| TabInfo { tab: id.clone(), url: t.url.clone(), title: t.title.clone(), opener: t.opener.clone() }).collect()
    }

    /// The oldest tab.
    pub fn first_tab(&self) -> Option<TabId> {
        self.tabs().first().map(|t| t.tab.clone())
    }

    /// Opens an empty tab and waits until it is set up.
    pub async fn new_tab(&self) -> Result<TabId> {
        let mut seq = self.inner.tabs_seq.subscribe();
        let r = self.inner.conn.call("Target.createTarget", json!({"url": "about:blank"}), None).await?;
        let id = r["targetId"].as_str().unwrap_or_default().to_owned();
        let deadline = tokio::time::sleep(Duration::from_secs(10));
        tokio::pin!(deadline);
        loop {
            if self.inner.st().tabs.get(&id).is_some_and(|t| t.set_up) {
                return Ok(id);
            }
            tokio::select! {
                r = seq.changed() => if r.is_err() { return Err(WebError::BrowserEnded) },
                _ = &mut deadline => return Err(WebError::TargetGone(id)),
            }
        }
    }

    pub async fn close_tab(&self, tab: &str) -> Result<()> {
        self.tab_session(tab)?;
        self.inner.conn.call("Target.closeTarget", json!({"targetId": tab}), None).await?;
        Ok(())
    }

    pub(crate) fn tab_session(&self, tab: &str) -> Result<String> {
        self.inner.st().tabs.get(tab).map(|t| t.session.clone()).ok_or_else(|| WebError::NoSuchTab(tab.to_owned()))
    }

    /// The protocol sessions of a tab: its own first, then its cross-process frames.
    pub(crate) fn tab_sessions(&self, tab: &str) -> Result<Vec<String>> {
        let st = self.inner.st();
        let own = st.tabs.get(tab).map(|t| t.session.clone()).ok_or_else(|| WebError::NoSuchTab(tab.to_owned()))?;
        let mut v = vec![own];
        let mut frames: Vec<&String> = st.sessions.iter().filter(|(_, s)| s.tab == tab && s.is_frame).map(|(k, _)| k).collect();
        frames.sort();
        v.extend(frames.into_iter().cloned());
        Ok(v)
    }

    // ----------------------------------------------------------------------------------------------------------------
    // Dialogs and the wait for the page

    /// The dialog that is open the longest, in any tab. One that opens while the person answers it comes after it.
    pub fn first_dialog(&self) -> Option<DialogInfo> {
        self.inner.st().tabs.values().filter(|t| t.ready).filter_map(|t| t.dialog.as_ref()).map(|d| &d.0).min_by_key(|d| d.number).cloned()
    }

    /// The script dialog open on a tab.
    pub fn dialog(&self, tab: &str) -> Option<DialogInfo> {
        self.inner.st().tabs.get(tab).and_then(|t| t.dialog.as_ref().map(|d| d.0.clone()))
    }

    pub(crate) fn refuse_if_dialog(&self, tab: &str) -> Result<()> {
        if self.dialog(tab).is_some() {
            return Err(WebError::DialogOpen);
        }
        Ok(())
    }

    fn seq_rx(&self, tab: &str, which: fn(&Tab) -> &watch::Sender<u64>) -> Result<watch::Receiver<u64>> {
        self.inner.st().tabs.get(tab).map(|t| which(t).subscribe()).ok_or_else(|| WebError::NoSuchTab(tab.to_owned()))
    }

    /// A call that the page may hold with a script dialog (input, navigation): returns early with the dialog when one
    /// opens on the tab meanwhile (the call itself is answered after the dialog closes, and that answer is dropped).
    pub(crate) async fn call_or_dialog(&self, tab: &str, method: &str, params: Value, session: &str, timeout: Duration) -> Result<(Option<Value>, Option<DialogInfo>)> {
        self.close_clipboard(tab, method, &params).await;
        let mut rx = self.seq_rx(tab, |t| &t.dialog_seq)?;
        let start = *rx.borrow_and_update();
        let conn = self.inner.conn.clone();
        let opened = async move {
            loop {
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                if *rx.borrow() != start {
                    return;
                }
            }
        };
        tokio::select! {
            r = conn.call_timeout(method, params, Some(session), timeout) => Ok((Some(r?), None)),
            _ = opened => Ok((None, self.dialog(tab))),
        }
    }

    /// Waits until a counter of the tab passes `from`.
    async fn wait_seq(&self, tab: &str, which: fn(&Tab) -> &watch::Sender<u64>, from: u64, until: Instant) -> bool {
        let Ok(mut rx) = self.seq_rx(tab, which) else { return false };
        let left = until.saturating_duration_since(Instant::now());
        tokio::time::timeout(left, rx.wait_for(|v| *v > from)).await.map(|r| r.is_ok()).unwrap_or(false)
    }

    /// A call to a tab's own protocol session that the browser cannot answer while it swaps the tab's page for one in
    /// another process (a navigation to another site): it answers `Not attached to an active page` until the new page
    /// is attached (job-3wnj: the user's Back failed with it). Such a call is repeated, for at most [`SWAP_WAIT`] in
    /// all (and never past `timeout`).
    pub(crate) async fn call_tab(&self, method: &str, params: Value, session: &str, timeout: Duration) -> Result<Value> {
        let until = Instant::now() + timeout.min(SWAP_WAIT);
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.inner.conn.call_timeout(method, params.clone(), Some(session), left).await {
                Err(WebError::Protocol(_, m)) if is_swap_message(&m) && Instant::now() < until => tokio::time::sleep(Duration::from_millis(50)).await,
                r => return r,
            }
        }
    }

    /// Waits until the tab's document has loaded (`document.readyState` is `complete`, or the next load event), at
    /// most `timeout`. False when it did not.
    pub async fn wait_for_load(&self, tab: &str, timeout: Duration) -> Result<bool> {
        let until = Instant::now() + timeout;
        loop {
            // The browser's error page in the place of a page that is asked for again is not the page.
            if !self.wait_repeated(tab, until).await {
                return Ok(false);
            }
            let loaded = self.wait_document(tab, until.saturating_duration_since(Instant::now())).await?;
            if !loaded || !self.repeating(tab) {
                return Ok(loaded);
            }
        }
    }

    fn repeating(&self, tab: &str) -> bool {
        self.inner.st().tabs.get(tab).is_some_and(|t| t.repeat.is_some())
    }

    /// Waits while a lost load of the tab is repeated ([`repeat_lost_load`]). False when it still is at `until`.
    pub(crate) async fn wait_repeated(&self, tab: &str, until: Instant) -> bool {
        let Ok(mut rx) = self.seq_rx(tab, |t| &t.nav_seq) else { return true };
        loop {
            rx.borrow_and_update();
            if !self.repeating(tab) {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return true,
                Err(_) => return !self.repeating(tab),
            }
        }
    }

    async fn wait_document(&self, tab: &str, timeout: Duration) -> Result<bool> {
        let until = Instant::now() + timeout;
        let s = self.tab_session(tab)?;
        let from = *self.seq_rx(tab, |t| &t.load_seq)?.borrow();
        // Repeated while the page is swapped: had the question failed, only the next load event would have counted, and
        // a page that had loaded meanwhile made the wait last until `timeout` (job-3wnj).
        let r = self.call_tab("Runtime.evaluate", json!({"expression": "document.readyState", "returnByValue": true}), &s, timeout).await;
        if let Ok(v) = r {
            if v["result"]["value"] == "complete" {
                return Ok(true);
            }
        }
        Ok(self.wait_seq(tab, |t| &t.load_seq, from, until).await)
    }

    /// Waits until the tab's root frame has committed the document of `loader`. False when it did not before `until`
    /// (or the tab is gone).
    async fn wait_commit(&self, tab: &str, loader: &str, until: Instant) -> bool {
        let Ok(mut rx) = self.seq_rx(tab, |t| &t.nav_seq) else { return false };
        let committed = |ws: &WebSession| ws.inner.st().tabs.get(tab).is_some_and(|t| t.loader == loader);
        loop {
            rx.borrow_and_update();
            if committed(self) {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || !matches!(tokio::time::timeout(left, rx.changed()).await, Ok(Ok(()))) {
                return committed(self);
            }
        }
    }

    /// The refusal recorded on the tab since `refused` was cleared, as the error of the navigation that caused it.
    fn take_refusal(&self, tab: &str) -> Option<WebError> {
        let (url, undecided) = self.inner.st().tabs.get_mut(tab).and_then(|t| t.refused.take())?;
        let url = origin_and_path(&url);
        Some(if undecided { WebError::NavigationUnanswered(url) } else { WebError::NavigationRefused(url) })
    }

    fn take_refused_certificate(&self, tab: &str) -> Option<String> {
        self.inner.st().tabs.get_mut(tab).and_then(|t| t.refused_certificate.take())
    }

    fn clear_refusal(&self, tab: &str) {
        if let Some(t) = self.inner.st().tabs.get_mut(tab) {
            t.refused = None;
            t.refused_certificate = None;
            t.refused_page = None;
        }
    }

    /// The new origins and the certificates nobody decided on may be asked about again. Called where this library is asked for a navigation
    /// (navigate, back, reload: the agent's, the person's and the address bar's all come here) and nowhere else. What the
    /// page does by itself (its frames, scripts and background requests, a script that loads it again in a loop) reaches the
    /// session only as events and never comes here, so it cannot put the question before the person again and again. Every
    /// origin, not only the address's: a redirect may lead to the one that waits.
    fn ask_again(&self) {
        let mut st = self.inner.st();
        st.cert_undecided.clear();
        st.origins_undecided.clear();
        st.navigations_asked += 1;
    }

    /// How many navigations this library was asked for: a question left unanswered at this number may be put again once it grows.
    pub fn navigations_asked(&self) -> u64 {
        self.inner.st().navigations_asked
    }

    /// The address (origin and path) of the page the tab did not get because its certificate was not accepted, or because it
    /// came with another certificate than the one checked. `None` once another page is asked for or shown.
    pub fn page_without_certificate(&self, tab: &str) -> Option<String> {
        self.inner.st().tabs.get(tab).and_then(|t| t.refused_page.as_deref()).map(origin_and_path)
    }

    /// The tab's URL and title as the browser has them now. [`WebSession::tabs`] keeps what the last target event said,
    /// and a loaded page's title can lag behind there (measured in 8.2: the title stayed the URL after a page with a
    /// `<title>` loaded). Refreshes the listed tab too. Added for the tool layer (8.2).
    pub async fn page_info(&self, tab: &str) -> Result<TabInfo> {
        let info = self.inner.conn.call("Target.getTargetInfo", json!({"targetId": tab}), None).await?;
        let ti = &info["targetInfo"];
        let (url, title) = (ti["url"].as_str().unwrap_or_default().to_owned(), ti["title"].as_str().unwrap_or_default().to_owned());
        let (opener, changed) = {
            let mut st = self.inner.st();
            let Some(t) = st.tabs.get_mut(tab) else { return Err(WebError::NoSuchTab(tab.to_owned())) };
            let changed = t.url != url || t.title != title;
            t.url = url.clone();
            t.title = title.clone();
            (t.opener.clone(), changed)
        };
        if changed {
            self.inner.emit(SessionEvent::TabChanged { tab: tab.to_owned(), url: url.clone(), title: title.clone() });
        }
        Ok(TabInfo { tab: tab.to_owned(), url, title, opener })
    }

    async fn navigated(&self, tab: &str, loaded: bool, error: Option<String>) -> Result<Navigated> {
        let info = self.inner.conn.call("Target.getTargetInfo", json!({"targetId": tab}), None).await?;
        let ti = &info["targetInfo"];
        Ok(Navigated {
            tab: tab.to_owned(),
            url: ti["url"].as_str().unwrap_or_default().to_owned(),
            title: ti["title"].as_str().unwrap_or_default().to_owned(),
            loaded,
            error,
            refused_certificate: None,
            dialog: None,
        })
    }

    /// The number of this asking, for [`WebSession::asked_loader`].
    fn mark_api_nav(&self, tab: &str, url: &str) -> u64 {
        let mut st = self.inner.st();
        let Some(t) = st.tabs.get_mut(tab) else { return 0 };
        t.api_nav = Some((url.to_owned(), Instant::now(), Some("api".to_owned())));
        t.asks += 1;
        t.asking_for = origin_of(url).map(|o| (t.asks, Asked::Origin(o)));
        t.asks
    }

    /// [`Tab::asked_answered`].
    fn asked_loader(&self, tab: &str, number: u64, loader: Option<&str>) {
        if let Some(t) = self.inner.st().tabs.get_mut(tab) {
            t.asked_answered(number, loader.filter(|l| !l.is_empty()));
        }
    }

    // ----------------------------------------------------------------------------------------------------------------
    // Navigation

    /// Opens a URL in a tab and waits up to `wait` for it: the origin's question (when the origin is new), the
    /// commit, then the load. A refused origin is [`WebError::NavigationRefused`]; a question still unanswered when
    /// `wait` runs out is [`WebError::NavigationPending`] (the request stays held until the answer).
    pub async fn navigate(&self, tab: &str, url: &str, wait: Duration) -> Result<Navigated> {
        self.navigate_asking(tab, url, wait, Duration::ZERO).await
    }

    /// As [`WebSession::navigate`], but the time in which a question of the session is open (a new origin, a certificate, an
    /// HTTP authentication) does not count to `wait`, for at most `questions` in all: the page still has its whole time to
    /// load after a late answer, and the caller gets the page, not the empty tab before it (job-xbb4).
    pub async fn navigate_asking(&self, tab: &str, url: &str, wait: Duration, questions: Duration) -> Result<Navigated> {
        if origin_of(url).is_none() {
            return Err(WebError::InvalidUrl(url.to_owned()));
        }
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        self.ask_again();
        let mut clock = Clock { page: wait, questions };
        let calling = Navigating::new(self, tab);
        let mut repeats = 0;
        let (v, dialog) = loop {
            let number = self.mark_api_nav(tab, url);
            self.clear_refusal(tab);
            let answer = self.navigate_once(tab, url, &s, &mut clock).await;
            self.asked_loader(tab, number, answer.as_ref().ok().and_then(|(v, _)| v.as_ref()).map(|v| str_of(v, "loaderId")));
            let (v, dialog) = answer?;
            let v = v.unwrap_or_default();
            let error = str_of(&v, "errorText");
            if !error.is_empty() {
                if let Some(t) = self.inner.st().tabs.get_mut(tab) {
                    t.reported = Some(str_of(&v, "loaderId").to_owned());
                }
            }
            // `Page.navigate` sends a GET, so asking again changes nothing. A certificate question raised by the load that was
            // lost stays open; the error of the repeated load joins it, or is answered with what was decided meanwhile.
            if repeats == REPEATS || error.strip_prefix("net::") != Some(NETWORK_CHANGED) || clock.page.is_zero() {
                break (v, dialog);
            }
            repeats += 1;
            let settles = NETWORK_SETTLES.min(clock.page);
            tokio::time::sleep(settles).await;
            clock.passed(settles, false);
            self.note_lost_entry(tab, &s, str_of(&v, "loaderId")).await;
            tracing::info!("a network interface changed during a load: the load is repeated ({repeats} of {REPEATS})");
            if let Some(t) = self.inner.st().tabs.get_mut(tab) {
                t.repeated = Some((url.to_owned(), repeats));
            }
        };
        drop(calling);
        let until = Instant::now() + clock.page;
        if let Some(d) = dialog {
            let mut n = self.navigated(tab, false, None).await?;
            n.dialog = Some(d);
            return Ok(n);
        }
        let error = v["errorText"].as_str().filter(|e| !e.is_empty()).map(str::to_owned);
        if error.is_some() {
            // Refused by the session: the address it refused (a redirect's, when a hop was refused), and the tab keeps
            // the document it had (see `release_request`).
            if let Some(e) = self.take_refusal(tab) {
                return Err(e);
            }
            if error.as_deref() == Some("net::ERR_BLOCKED_BY_CLIENT") {
                return Err(WebError::NavigationRefused(origin_and_path(url)));
            }
        }
        // A same-document navigation (a fragment) has no loader and no load event. Otherwise the commit of this
        // navigation's own loader is waited for first, then its load: the browser's answer comes by another way than
        // its events, and a load event of the document before (a tab's first about:blank) counted as this one's, so the
        // call returned with the tab still listed at the old address (job-ling, job-lho6).
        let loaded = if error.is_some() {
            false
        } else if let Some(loader) = v.get("loaderId").and_then(Value::as_str) {
            if self.wait_commit(tab, loader, until).await {
                let left = until.saturating_duration_since(Instant::now());
                self.wait_for_load(tab, left).await.unwrap_or(false)
            } else {
                if let Some(e) = self.take_refusal(tab) {
                    return Err(e);
                }
                false
            }
        } else {
            true
        };
        let failed = error.is_some();
        let shown = if error.as_deref() == Some("net::ERR_ABORTED") { self.settled_after_abort(tab, &s).await } else { None };
        let mut n = self.navigated(tab, loaded, error).await?;
        if let Some((url, title)) = shown {
            (n.url, n.title) = (url, title);
        }
        if failed {
            n.refused_certificate = self.take_refused_certificate(tab);
        }
        Ok(n)
    }

    /// Waits, for a moment at most, until the browser names the page the tab shows again: right after a navigation was aborted it
    /// still gives the address that was not opened, and a reload would go there. Gives the page's address and title from the
    /// tab's history, which never holds the one not opened.
    async fn settled_after_abort(&self, tab: &str, s: &str) -> Option<(String, String)> {
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            let h = self.call_tab("Page.getNavigationHistory", json!({}), s, ERROR_PAGE_WAIT).await.ok()?;
            let entry = &h["entries"][h["currentIndex"].as_u64()? as usize];
            let shown = (str_of(entry, "url").to_owned(), str_of(entry, "title").to_owned());
            let info = self.inner.conn.call("Target.getTargetInfo", json!({"targetId": tab}), None).await.ok()?;
            if info["targetInfo"]["url"] == shown.0.as_str() || Instant::now() >= until {
                return Some(shown);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Remembers the history entry of the error page a lost load left, when the tab shows it. Without the answer Back only goes
    /// to the page the tab shows already, as before.
    async fn note_lost_entry(&self, tab: &str, s: &str, loader: &str) {
        if self.inner.st().tabs.get(tab).is_none_or(|t| loader.is_empty() || t.loader != loader) {
            return;
        }
        let Ok(h) = self.call_tab("Page.getNavigationHistory", json!({}), s, ERROR_PAGE_WAIT).await else { return };
        let id = h["currentIndex"].as_u64().and_then(|i| h["entries"][i as usize]["id"].as_i64());
        if let (Some(id), Some(t)) = (id, self.inner.st().tabs.get_mut(tab)) {
            t.lost_entries.insert(id);
        }
    }

    /// One `Page.navigate`, answered when its document commits or fails.
    async fn navigate_once(&self, tab: &str, url: &str, s: &str, clock: &mut Clock) -> Result<(Option<Value>, Option<DialogInfo>)> {
        let call = self.call_or_dialog(tab, "Page.navigate", json!({"url": url}), s, clock.page + clock.questions + CLOCK_TICK);
        tokio::pin!(call);
        loop {
            let (at, asking) = (Instant::now(), self.inner.st().asking());
            let r = tokio::time::timeout(CLOCK_TICK.min(clock.page), &mut call).await;
            clock.passed(at.elapsed(), asking);
            match r {
                Ok(Err(WebError::ProtocolTimeout(_))) => return Err(WebError::NavigationPending(url.to_owned())),
                Ok(r) => return r,
                Err(_) if clock.page.is_zero() => return Err(WebError::NavigationPending(url.to_owned())),
                Err(_) => {}
            }
        }
    }

    /// Waits for the next commit after `nav0`, or for the session to refuse the document asked for (its origin, or its
    /// certificate): nothing commits then, so the refusal is looked for.
    async fn wait_commit_or_refusal(&self, tab: &str, nav0: u64, until: Instant) -> bool {
        loop {
            if self.wait_seq(tab, |t| &t.nav_seq, nav0, until.min(Instant::now() + CLOCK_TICK)).await {
                return true;
            }
            // `refused_page`: the certificate error was of the document asked for, not of one before it.
            let refused = self.inner.st().tabs.get(tab).is_none_or(|t| t.refused.is_some() || t.refused_certificate.is_some() && t.refused_page.is_some());
            if refused || Instant::now() >= until {
                return false;
            }
        }
    }

    /// `url` is the page that is moved to.
    async fn history_move(&self, tab: &str, url: &str, wait: Duration, act: impl std::future::Future<Output = Result<Value>>) -> Result<Navigated> {
        let number = self.mark_api_nav(tab, url);
        let r = self.history_moved(tab, wait, act).await;
        // The browser names no loader here. What it was to begin has begun by now, also when a dialog holds it.
        self.asked_loader(tab, number, None);
        r
    }

    async fn history_moved(&self, tab: &str, wait: Duration, act: impl std::future::Future<Output = Result<Value>>) -> Result<Navigated> {
        let until = Instant::now() + wait;
        let nav0 = *self.seq_rx(tab, |t| &t.nav_seq)?.borrow();
        self.clear_refusal(tab);
        self.ask_again();
        act.await?;
        let committed = self.wait_commit_or_refusal(tab, nav0, until).await;
        if let Some(d) = self.dialog(tab) {
            let mut n = self.navigated(tab, false, None).await?;
            n.dialog = Some(d);
            return Ok(n);
        }
        if !committed {
            if let Some(e) = self.take_refusal(tab) {
                return Err(e);
            }
            // Held for an answer about the origin, or slow, or ended because a certificate was refused.
            let mut n = self.navigated(tab, false, None).await?;
            n.refused_certificate = self.take_refused_certificate(tab);
            return Ok(n);
        }
        let left = until.saturating_duration_since(Instant::now());
        let loaded = self.wait_for_load(tab, left).await.unwrap_or(false);
        let n = self.navigated(tab, loaded, None).await?;
        if n.url.starts_with("chrome-error:") {
            return Err(WebError::NavigationRefused("the page could not be loaded".into()));
        }
        Ok(n)
    }

    /// Goes back one page in the tab's history.
    pub async fn back(&self, tab: &str, wait: Duration) -> Result<Navigated> {
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        let h = self.call_tab("Page.getNavigationHistory", json!({}), &s, self.inner.conn.default_timeout()).await?;
        let i = h["currentIndex"].as_u64().unwrap_or(0) as usize;
        let lost = self.inner.st().tabs.get(tab).map(|t| t.lost_entries.clone()).unwrap_or_default();
        let before = h["entries"].as_array().and_then(|e| e.iter().take(i).rev().find(|e| !e["id"].as_i64().is_some_and(|id| lost.contains(&id))));
        let Some(entry) = before else { return Err(WebError::NoHistory) };
        let id = entry["id"].clone();
        let ws = self.clone();
        self.history_move(tab, entry["url"].as_str().unwrap_or_default(), wait, async move { ws.call_tab("Page.navigateToHistoryEntry", json!({"entryId": id}), &s, ws.inner.conn.default_timeout()).await }).await
    }

    /// Loads the tab's page again.
    pub async fn reload(&self, tab: &str, wait: Duration) -> Result<Navigated> {
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        let url = self.inner.st().tabs.get(tab).map(|t| t.url.clone()).unwrap_or_default();
        let ws = self.clone();
        self.history_move(tab, &url, wait, async move { ws.call_tab("Page.reload", json!({}), &s, ws.inner.conn.default_timeout()).await }).await
    }

    // ----------------------------------------------------------------------------------------------------------------
    // Answers

    /// Answers a navigation question. The decision is remembered for the origin for the rest of the session, and every
    /// request of that origin held meanwhile goes on or is refused with it.
    pub fn answer_navigation(&self, id: u64, allow: bool) -> Result<()> {
        let q = {
            let mut st = self.inner.st();
            let q = st.nav_questions.remove(&id).ok_or(WebError::NoSuchQuestion(id))?;
            st.nav_by_origin.remove(&q.origin);
            st.origins.insert(q.origin.clone(), allow);
            q
        };
        for h in q.held {
            self.release_request(&h, allow);
        }
        Ok(())
    }

    /// Ends a navigation question nobody decided (no answer in time, nobody to ask). The requests held for it are
    /// refused, and no decision is remembered: the next navigation asked of this library asks again (as for a
    /// certificate, [`WebSession::leave_certificate`]).
    pub fn leave_navigation(&self, id: u64) -> Result<()> {
        let q = {
            let mut st = self.inner.st();
            let q = st.nav_questions.remove(&id).ok_or(WebError::NoSuchQuestion(id))?;
            st.nav_by_origin.remove(&q.origin);
            st.origins_undecided.insert(q.origin.clone());
            q
        };
        for h in q.held {
            self.release_request(&h, false);
        }
        Ok(())
    }

    /// Lets a held request go on, or refuses it. A refusal aborts the request (`Aborted`, not `BlockedByClient`): the
    /// browser then keeps the document the tab or frame had, where `BlockedByClient` committed the browser's own error
    /// page, in the system's language, which the agent then read as the page (job-4wo). A refused top-level request is
    /// recorded on its tab, so the library's navigation that caused it fails with [`WebError::NavigationRefused`].
    fn release_request(&self, h: &Held, allow: bool) {
        if allow {
            self.inner.conn.post("Fetch.continueRequest", json!({"requestId": h.request}), Some(&h.session));
            return;
        }
        if let Some((tab, url)) = &h.top {
            let mut st = self.inner.st();
            // Without a decision about the origin nobody refused it.
            let undecided = !st.origins.contains_key(&origin_of(url).unwrap_or_else(|| "invalid:".into()));
            if let Some(t) = st.tabs.get_mut(tab) {
                t.refused = Some((url.clone(), undecided));
                t.awaited = false;
            }
        }
        self.inner.conn.post("Fetch.failRequest", json!({"requestId": h.request, "errorReason": "Aborted"}), Some(&h.session));
    }

    /// Decides an origin ahead of any request (for example the address the owner opened the session with, when the
    /// owner has asked the user already). `origin` is as [`crate::origin_of`] gives it.
    pub fn decide_origin(&self, origin: &str, allow: bool) {
        self.inner.st().origins.insert(origin.to_owned(), allow);
    }

    /// The session's decision about an origin, if any.
    pub fn origin_decision(&self, origin: &str) -> Option<bool> {
        self.inner.st().origins.get(origin).copied()
    }

    /// The hosts and ports of the origins allowed in the session (the relay rule), lower case, an IPv6 literal without
    /// brackets.
    pub fn allowed_authorities(&self) -> Vec<(String, u16)> {
        let st = self.inner.st();
        let mut v: Vec<(String, u16)> = st.origins.iter().filter(|(_, ok)| **ok).filter_map(|(o, _)| crate::route::url_authority(o)).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Sends the window that runs this session's browser a request of the core's own (`{"partnerit": …}`), which the
    /// window acts on and never passes to the browser. Nothing for a browser this process runs.
    pub fn window_request(&self, request: Value) {
        if let Some(c) = self.inner.browser.window_channel() {
            let _ = c.request(&json!({ "partnerit": request }));
        }
    }

    /// Answers the script dialog open on a tab (`prompt_text` for a `prompt`).
    pub fn answer_dialog(&self, tab: &str, accept: bool, prompt_text: Option<&str>) -> Result<()> {
        let (_, session) = self.inner.st().tabs.get_mut(tab).ok_or_else(|| WebError::NoSuchTab(tab.to_owned()))?.dialog.take().ok_or(WebError::NoDialog)?;
        let mut p = json!({"accept": accept});
        if let Some(t) = prompt_text {
            p["promptText"] = json!(t);
        }
        self.inner.conn.post("Page.handleJavaScriptDialog", p, Some(&session));
        Ok(())
    }

    /// Answers an HTTP authentication. The credentials go to the browser and are not kept.
    pub fn answer_auth(&self, id: u64, answer: AuthAnswer) -> Result<()> {
        let (s, rid) = self.inner.st().auth.remove(&id).ok_or(WebError::NoSuchQuestion(id))?;
        let resp = match answer {
            AuthAnswer::Provide { username, password } => json!({"response": "ProvideCredentials", "username": username, "password": password}),
            AuthAnswer::Cancel => json!({"response": "CancelAuth"}),
        };
        self.inner.conn.post("Fetch.continueWithAuth", json!({"requestId": rid, "authChallengeResponse": resp}), Some(&s));
        Ok(())
    }

    /// Answers a file chooser: the files to give the page; none cancels. For a browser on the operator's computer the
    /// files are paths relative to the window's staging directory of the session (the window's gate resolves them
    /// there and refuses any other path).
    pub async fn answer_file_chooser(&self, id: u64, files: &[PathBuf]) -> Result<()> {
        let (s, backend) = self.inner.st().choosers.remove(&id).ok_or(WebError::NoSuchQuestion(id))?;
        if files.is_empty() {
            return Ok(());
        }
        let in_window = self.inner.browser.in_window_host();
        let files: Vec<String> = files
            .iter()
            .map(|f| if in_window { f.display().to_string() } else { crate::canonical(f).unwrap_or(f.clone()).display().to_string() })
            .collect();
        self.inner.conn.call("DOM.setFileInputFiles", json!({"files": files, "backendNodeId": backend}), Some(&s)).await?;
        Ok(())
    }

    /// Stops a download. One that the browser finishes before the order reaches it is removed, and reported as not completed.
    pub async fn cancel_download(&self, id: &str) -> Result<()> {
        {
            let mut st = self.inner.st();
            st.undecided.remove(id);
            // Not for one that ended already: nothing would take the mark off.
            if st.downloads.contains_key(id) {
                st.cancelled.insert(id.to_owned());
            }
        }
        self.inner.conn.call("Browser.cancelDownload", json!({"guid": id}), None).await?;
        Ok(())
    }

    /// The person has decided on the download: it no longer counts to what downloads may write before an answer.
    pub fn download_answered(&self, id: &str) {
        self.inner.st().undecided.remove(id);
    }

    /// Answers a certificate question. With a fingerprint the decision is remembered for that origin and that
    /// certificate; another origin, or a changed certificate, is asked again.
    pub fn answer_certificate(&self, id: u64, accept: bool) -> Result<()> {
        self.settle_certificate(id, Some(accept))
    }

    /// Ends a certificate question nobody decided (no answer in time, nobody to ask). What waits for it is refused, and
    /// nothing is remembered about the certificate: the next navigation asked of this library asks again. The block of an
    /// origin whose page came with another certificate than the one checked stays (only an acceptance lifts it), and the
    /// next navigation that meets it puts that question again.
    pub fn leave_certificate(&self, id: u64) -> Result<()> {
        self.settle_certificate(id, None)
    }

    /// `None`: nobody decided.
    fn settle_certificate(&self, id: u64, decision: Option<bool>) -> Result<()> {
        let accept = decision == Some(true);
        let q = {
            let mut st = self.inner.st();
            let q = st.cert_questions.remove(&id).ok_or(WebError::NoSuchQuestion(id))?;
            st.cert_by_key.remove(&(q.origin.clone(), q.fingerprint.clone(), q.proved));
            if decision.is_none() {
                st.cert_undecided.insert(q.origin.clone());
            }
            if let Some(fp) = q.fingerprint.as_ref().filter(|_| decision.is_some()) {
                if accept {
                    if q.mismatch {
                        st.cert_browser.insert(q.origin.clone(), fp.clone());
                    }
                    let st = &mut *st;
                    keep_only(&mut st.certs, &q.origin, &[Some(fp), st.cert_browser.get(&q.origin)]);
                }
                st.certs.insert((q.origin.clone(), fp.clone()), accept);
                if accept && !q.proved {
                    st.cert_unproved.insert((q.origin.clone(), fp.clone()));
                }
            }
            if accept {
                st.passed(&q.origin);
            }
            if q.mismatch {
                match (decision, &q.fingerprint) {
                    (None, Some(fp)) => drop(st.cert_blocked_left.insert(q.origin.clone(), fp.clone())),
                    _ => drop(st.cert_blocked_left.remove(&q.origin)),
                }
            }
            if q.mismatch && accept {
                st.cert_blocked.remove(&q.origin);
            }
            q
        };
        for ev in q.events {
            self.answer_cert_event(&q.origin, ev, accept);
        }
        Ok(())
    }

    /// Records a decision about a certificate ahead of time (the application's known certificates). It counts where the server
    /// proves that it holds the certificate's key; elsewhere the question comes all the same.
    pub fn decide_certificate(&self, origin: &str, fingerprint: &str, accept: bool) {
        self.inner.st().certs.insert((origin.to_owned(), fingerprint.to_owned()), accept);
    }

    /// The session's decision about a certificate of an origin, if any.
    pub fn certificate_decision(&self, origin: &str, fingerprint: &str) -> Option<bool> {
        self.inner.st().certs.get(&(origin.to_owned(), fingerprint.to_owned())).copied()
    }

    /// Whether the origin's certificate errors are refused without a question, because its page came with another certificate
    /// than the one checked and nobody has accepted that one.
    pub fn certificate_blocked(&self, origin: &str) -> bool {
        self.inner.st().cert_blocked.contains(origin)
    }

    /// The person accepted `fingerprint` for the origin in another session: every other certificate accepted for it
    /// before is asked about again.
    pub fn withdraw_certificates(&self, origin: &str, fingerprint: &str) {
        let mut st = self.inner.st();
        st.cert_browser.remove(origin);
        keep_only(&mut st.certs, origin, &[Some(&fingerprint.to_owned())]);
    }

    /// Answers one certificate error of the browser. A refusal is recorded on the tabs whose document it may have been.
    fn answer_cert_event(&self, origin: &str, event: i64, accept: bool) {
        if !accept {
            for t in self.inner.st().tabs.values_mut() {
                if t.request.as_ref().is_some_and(|(url, _)| origin_of(url).as_deref() == Some(origin)) {
                    t.refused_certificate = Some(origin.to_owned());
                    if std::mem::take(&mut t.awaited) {
                        t.refused_page = t.request.as_ref().map(|(url, _)| url.clone());
                    }
                }
            }
        }
        self.inner.conn.post("Security.handleCertificateError", json!({"eventId": event, "action": if accept {"continue"} else {"cancel"}}), None);
    }
}

// --------------------------------------------------------------------------------------------------------------------
// The event task

async fn event_loop(inner: Weak<Inner>, mut events: mpsc::Receiver<Event>) {
    while let Some(ev) = events.recv().await {
        let Some(i) = inner.upgrade() else { return };
        handle(&WebSession { inner: i }, ev);
    }
    // The pipe closed.
    if let Some(i) = inner.upgrade() {
        let by_owner = i.closing.load(Ordering::SeqCst);
        let reason = if by_owner { EndReason::ClientDisconnect } else { EndReason::BrowserExited };
        i.ended.send_if_modified(|e| {
            if e.is_none() {
                *e = Some(reason);
                true
            } else {
                false
            }
        });
        let code = i.ended.borrow().as_ref().map(|r| r.code()).unwrap_or("browser_ended");
        i.emit(SessionEvent::BrowserEnded { code });
        // Wake every waiter on a tab's counters.
        i.st().tabs.clear();
        Inner::bump(&i.tabs_seq);
    }
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

fn handle(ws: &WebSession, ev: Event) {
    let inner = &ws.inner;
    let p = &ev.params;
    let from = ev.session.clone();
    match ev.method.as_str() {
        "Target.attachedToTarget" => attached(ws, from, p),
        "Target.detachedFromTarget" => {
            let s = str_of(p, "sessionId");
            let mut st = inner.st();
            st.clip.session_gone(s);
            if let Some(ts) = st.sessions.remove(s) {
                if !ts.is_frame && st.tabs.get(&ts.tab).is_some_and(|t| t.session == s) {
                    drop(st);
                    tab_gone(ws, &ts.tab);
                }
            }
        }
        "Target.targetDestroyed" => {
            let t = str_of(p, "targetId");
            if inner.st().tabs.contains_key(t) {
                tab_gone(ws, t);
            }
        }
        "Target.targetCrashed" => {
            let t = str_of(p, "targetId");
            if inner.st().tabs.contains_key(t) {
                inner.emit(SessionEvent::Crashed { tab: t.to_owned() });
            }
        }
        "Target.targetInfoChanged" => {
            let ti = &p["targetInfo"];
            let t = str_of(ti, "targetId");
            let changed = {
                let mut st = inner.st();
                match st.tabs.get_mut(t) {
                    Some(tab) if tab.ready => {
                        let (u, ti) = (str_of(ti, "url").to_owned(), str_of(ti, "title").to_owned());
                        let c = tab.url != u || tab.title != ti;
                        tab.url = u;
                        tab.title = ti;
                        c.then(|| (tab.url.clone(), tab.title.clone()))
                    }
                    _ => None,
                }
            };
            if let Some((url, title)) = changed {
                inner.emit(SessionEvent::TabChanged { tab: t.to_owned(), url, title });
            }
        }
        "Page.frameNavigated" => {
            let Some(s) = from else { return };
            let frame = &p["frame"];
            let fid = str_of(frame, "id");
            ws.frame_opened(&s, fid);
            let mut st = inner.st();
            let st = &mut *st;
            let Some(ts) = st.sessions.get_mut(&s) else { return };
            ts.navigations += 1;
            if fid != ts.target {
                return;
            }
            ts.from_cache = str_of(p, "type") == "BackForwardCacheRestore";
            // The target's root frame has a new document: its references, secret marks and edits are of the old one.
            let old = ts.epoch;
            ts.epoch += 1;
            let (tab, is_frame) = (ts.tab.clone(), ts.is_frame);
            st.document_left(&tab);
            st.refs.retire(&s, old);
            st.secret_sticky.retain(|k| !(k.0 == s && k.1 == old));
            st.edited.retain(|k| !(k.0 == s && k.1 == old));
            st.filled.retain(|k| !(k.0 == s && k.1 == old));
            if !is_frame {
                if let Some(t) = st.tabs.get_mut(&tab) {
                    let url = str_of(frame, "url").to_owned();
                    let changed = t.ready && t.url != url;
                    t.url = url;
                    t.committed(str_of(frame, "loaderId"));
                    let lost = str_of(frame, "unreachableUrl");
                    let may_repeat = t.request.as_ref().is_some_and(|(u, method)| *u == without_fragment(lost) && repeatable(method));
                    t.repeat = None;
                    if lost.is_empty() {
                        t.repeated = None;
                    } else if may_repeat && t.navigating == 0 && t.reported.as_ref() != Some(&t.loader) && t.repeats_of(lost) < REPEATS {
                        t.repeat = Some(Repeat { loader: t.loader.clone(), sent: false });
                        tokio::spawn(repeat_lost_load(ws.clone(), tab.clone(), s.clone(), t.loader.clone(), lost.to_owned()));
                    }
                    if let Some(c) = &mut t.control {
                        c.document_opened(&inner.conn.unanswered_input().borrow());
                    }
                    st.person.at(&t.url);
                    if let Some(o) = origin_of(&t.url).filter(|o| o.starts_with("https://")) {
                        t.documents.retain(|(d, _)| *d != o);
                        t.documents.push_back((o, Instant::now()));
                        if t.documents.len() > MAX_DOCUMENTS {
                            t.documents.pop_front();
                        }
                    }
                    Inner::bump(&t.nav_seq);
                    // Said here too: `Target.targetInfoChanged` that comes later finds this address already recorded, so
                    // with an unchanged title it would report nothing and the window would keep the old address.
                    if changed {
                        inner.emit(SessionEvent::TabChanged { tab: tab.clone(), url: t.url.clone(), title: t.title.clone() });
                    }
                }
            }
        }
        "Page.frameStartedNavigating" => {
            let Some(s) = from else { return };
            let within = str_of(p, "navigationType").starts_with("sameDocument");
            let frame = str_of(p, "frameId");
            if let Some(t) = inner.st().tabs.get_mut(frame).filter(|t| t.session == s) {
                t.navigation_begun(str_of(p, "loaderId"), str_of(p, "url"), within);
            }
        }
        // The root frame loads nothing any more. Measured with Chromium 159: it comes after every navigation that ended, also
        // one without a document (a download, an answer 204, one that was stopped), and not while another one is under way,
        // whether the page shown finishes meanwhile or a new one comes. Without it such a navigation awaited its document for
        // ever, and a refused request the page made later in the background counted as its refusal (job-9fu2).
        "Page.frameStoppedLoading" => {
            let Some(s) = from else { return };
            if let Some(t) = inner.st().tabs.get_mut(str_of(p, "frameId")).filter(|t| t.session == s) {
                t.awaited = false;
            }
        }
        "Page.loadEventFired" => {
            let Some(s) = from else { return };
            let tab = {
                let st = inner.st();
                st.tabs.iter().find(|(_, t)| t.session == s).map(|(id, t)| {
                    Inner::bump(&t.load_seq);
                    id.clone()
                })
            };
            if let Some(tab) = tab {
                ws.opened_in_control(tab.clone());
                refresh_title(ws, tab);
            }
        }
        "Page.navigatedWithinDocument" => {
            // A page that changes its address by script (`history.pushState`) usually sets a new title too.
            let Some(s) = from else { return };
            if str_of(p, "frameId") != inner.st().sessions.get(&s).map(|t| t.target.as_str()).unwrap_or_default() {
                return;
            }
            let tab = inner.st().sessions.get(&s).filter(|t| !t.is_frame).map(|t| t.tab.clone());
            if let Some(tab) = tab {
                inner.st().person.at(str_of(p, "url"));
                refresh_title(ws, tab);
            }
        }
        "Page.javascriptDialogOpening" => {
            let Some(s) = from else { return };
            let info = {
                let mut st = inner.st();
                let Some(tab) = st.sessions.get(&s).map(|t| t.tab.clone()) else { return };
                st.dialogs += 1;
                let number = st.dialogs;
                let Some(t) = st.tabs.get_mut(&tab) else { return };
                let info = DialogInfo {
                    tab: tab.clone(),
                    number,
                    kind: str_of(p, "type").to_owned(),
                    message: str_of(p, "message").to_owned(),
                    default_prompt: str_of(p, "defaultPrompt").to_owned(),
                    url: origin_and_path(str_of(p, "url")),
                };
                t.dialog = Some((info.clone(), s.clone()));
                Inner::bump(&t.dialog_seq);
                info
            };
            if !inner.emit(SessionEvent::Dialog(info.clone())) {
                let _ = ws.answer_dialog(&info.tab, false, None);
            }
        }
        "Page.javascriptDialogClosed" => {
            let Some(s) = from else { return };
            let tab = {
                let mut st = inner.st();
                let Some(tab) = st.sessions.get(&s).map(|t| t.tab.clone()) else { return };
                if let Some(t) = st.tabs.get_mut(&tab) {
                    t.dialog = None;
                }
                tab
            };
            inner.emit(SessionEvent::DialogClosed { tab });
        }
        "Page.frameRequestedNavigation" => {
            let mut st = inner.st();
            // Reasons are matched to the next held request of the frame; ones never matched (a navigation that
            // needed no network request) must not pile up.
            if st.frame_reasons.len() > 1000 {
                st.frame_reasons.clear();
            }
            st.frame_reasons.insert(str_of(p, "frameId").to_owned(), (cut_address(str_of(p, "url")), str_of(p, "reason").to_owned()));
        }
        "Page.fileChooserOpened" => {
            let Some(s) = from else { return };
            let id = inner.id();
            let backend = p.get("backendNodeId").and_then(Value::as_i64);
            let req = {
                let mut st = inner.st();
                let st = &mut *st;
                let Some(ts) = st.sessions.get(&s) else { return };
                let (tab, epoch) = (ts.tab.clone(), ts.epoch);
                let reference = backend.map(|b| st.refs.reference(&tab, &s, epoch, b));
                if let Some(b) = backend {
                    st.choosers.insert(id, (s.clone(), b));
                }
                FileChooserRequest { id, tab, multiple: str_of(p, "mode") == "selectMultiple", reference }
            };
            if !inner.emit(SessionEvent::FileChooser(req)) {
                inner.st().choosers.remove(&id);
            }
        }
        "Fetch.requestPaused" => {
            let Some(s) = from else { return };
            paused(ws, &s, p);
        }
        "Fetch.authRequired" => {
            let Some(s) = from else { return };
            let id = inner.id();
            let rid = str_of(p, "requestId").to_owned();
            let ch = &p["authChallenge"];
            let req = {
                let mut st = inner.st();
                let Some(tab) = st.sessions.get(&s).map(|t| t.tab.clone()) else { return };
                st.auth.insert(id, (s.clone(), rid));
                AuthRequest {
                    id,
                    document: str_of(p, "resourceType") == "Document" && str_of(p, "frameId") == tab,
                    tab,
                    url: cut_address(&origin_and_path(str_of(&p["request"], "url"))),
                    origin: str_of(ch, "origin").to_owned(),
                    scheme: str_of(ch, "scheme").to_owned(),
                    realm: str_of(ch, "realm").to_owned(),
                    proxy: str_of(ch, "source") == "Proxy",
                }
            };
            if !inner.emit(SessionEvent::Auth(req)) {
                let _ = ws.answer_auth(id, AuthAnswer::Cancel);
            }
        }
        "Browser.downloadWillBegin" => {
            let guid = str_of(p, "guid").to_owned();
            let frame = str_of(p, "frameId");
            let name = cut_name(str_of(p, "suggestedFilename"));
            let tab = {
                let mut st = inner.st();
                st.downloads.insert(guid.clone(), name.clone());
                st.undecided.insert(guid.clone(), 0);
                st.tabs.contains_key(frame).then(|| frame.to_owned())
            };
            inner.emit(SessionEvent::DownloadStarted {
                id: guid,
                tab,
                url: cut_address(&origin_and_path(str_of(p, "url"))),
                suggested_name: name,
            });
        }
        "Browser.downloadProgress" => {
            let state = str_of(p, "state");
            let guid = str_of(p, "guid").to_owned();
            let size = p.get("receivedBytes").and_then(Value::as_f64).unwrap_or(0.0) as u64;
            let above = above_undecided(&mut inner.st().undecided, &guid, size);
            if state == "inProgress" {
                if above {
                    let ws = ws.clone();
                    tokio::spawn(async move {
                        let _ = ws.cancel_download(&guid).await;
                    });
                }
                return;
            }
            let suggested = inner.st().downloads.remove(&guid).unwrap_or_default();
            let in_window = inner.browser.in_window_host();
            // One that ended before it could be cancelled is removed like a cancelled one. The order to cancel may be on its
            // way (job-eikl): the count of `above` is gone by then, and the mark says it.
            let refused = inner.st().cancelled.remove(&guid) || above;
            let completed = state == "completed" && !refused;
            if !completed {
                inner.st().undecided.remove(&guid);
            }
            if refused && in_window {
                ws.window_request(json!({"remove_download": guid}));
            } else if refused {
                let _ = std::fs::remove_file(inner.download_dir.join(&guid));
            }
            let path = (completed && !in_window).then(|| finish_download(&inner.download_dir, &guid, &suggested)).flatten();
            inner.emit(SessionEvent::DownloadFinished { id: guid, completed, path, size });
        }
        // The browser target's event only: with `Security.enable` on the tabs too (for their security state), the browser
        // reports the same error on the tab's session as well, and it is answered once.
        "Security.certificateError" if from.is_none() => {
            let event = p.get("eventId").and_then(Value::as_i64).unwrap_or_default();
            let url = str_of(p, "requestURL").to_owned();
            let error = str_of(p, "errorType").to_owned();
            let ws = ws.clone();
            tokio::spawn(async move { certificate_error(ws, event, url, error).await });
        }
        "Security.visibleSecurityStateChanged" => {
            let Some(s) = from else { return };
            page_security_state(ws, s, p);
        }
        "Page.screencastFrame" => {
            let Some(s) = from else { return };
            crate::view::on_frame(ws, &s, p);
        }
        "Inspector.targetCrashed" => {
            let Some(s) = from else { return };
            let tab = inner.st().sessions.get(&s).map(|t| t.tab.clone());
            if let Some(tab) = tab {
                inner.emit(SessionEvent::Crashed { tab });
            }
        }
        _ => {}
    }
}

/// Asks again for a page whose load the browser gave up with [`NETWORK_CHANGED`]: one the page, the person or the
/// history asked for, or a call of this library that no longer waits. The browser's event does not name the error, and the
/// events that do (the `Network` domain) would report every request of every page, so it is read from the browser's own error
/// page, where it is the same in every language. Chromium itself loads a failed page again in some cases only, and a second
/// later (measured): until then an agent would read its error page.
async fn repeat_lost_load(ws: WebSession, tab: String, s: String, loader: String, url: String) {
    const ERROR_JS: &str = "[document.readyState,document.querySelector('.error-code')?.textContent.trim()||'']";
    let until = Instant::now() + ERROR_PAGE_WAIT;
    let mut error = String::new();
    while Instant::now() < until && error.is_empty() {
        let r = ws.call_tab("Runtime.evaluate", json!({"expression": ERROR_JS, "returnByValue": true}), &s, ERROR_PAGE_WAIT).await;
        let v = r.map(|v| v["result"]["value"].clone()).unwrap_or_default();
        error = v[1].as_str().unwrap_or_default().to_owned();
        if v[0] == "complete" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if error == NETWORK_CHANGED {
        tokio::time::sleep(NETWORK_SETTLES).await;
    }
    let ask = error == NETWORK_CHANGED && {
        let mut st = ws.inner.st();
        match st.tabs.get_mut(&tab) {
            Some(t) if t.loader == loader && t.dialog.is_none() => {
                t.api_nav = Some((url.clone(), Instant::now(), t.cause.clone()));
                t.repeated = Some((url.clone(), t.repeats_of(&url) + 1));
                if let Some(r) = &mut t.repeat {
                    r.sent = true;
                }
                true
            }
            _ => false,
        }
    };
    if ask {
        tracing::info!("a network interface changed during a load: the load is repeated, at most {REPEATS} times");
        // With the loader, the browser reloads only this error page, not a page that came in its place meanwhile. A reload
        // keeps the entry of the history and the referring page.
        let sent = ws.call_tab("Page.reload", json!({"loaderId": loader}), &s, ERROR_PAGE_WAIT).await;
        if let Err(e) = &sent {
            tracing::info!("the load was not repeated: {e}");
        }
        let until = Instant::now() + REPEAT_WAIT;
        let Ok(mut rx) = ws.seq_rx(&tab, |t| &t.nav_seq) else { return };
        while sent.is_ok() && ws.inner.st().tabs.get(&tab).is_some_and(|t| t.loader == loader && t.repeat.is_some()) {
            if !matches!(tokio::time::timeout(until.saturating_duration_since(Instant::now()), rx.changed()).await, Ok(Ok(()))) {
                break;
            }
        }
    }
    if let Some(t) = ws.inner.st().tabs.get_mut(&tab) {
        if t.repeat.as_ref().is_some_and(|r| r.loader == loader) {
            t.repeat = None;
            Inner::bump(&t.nav_seq);
        }
    }
}

/// When the tab's title is read again after a load ([`refresh_title`]): at once, then a second and three seconds later,
/// for a page that sets its title by script after the load.
const TITLE_READS: [Duration; 3] = [Duration::ZERO, Duration::from_secs(1), Duration::from_secs(2)];

/// Reads the tab's title from the browser again (job-2zi). The browser's `Target.targetInfoChanged` comes when the
/// address changes, before the new document has its title, and not when the title changes (measured: a page with a
/// `<title>`, and one that set its title by script after the load, stayed listed with the address as the title), so
/// [`WebSession::tabs`] and the rows built on it kept the address. The address is not taken from this answer: the
/// events keep it, and the browser may still name the page before while it swaps a page (`Page.frameNavigated`).
fn refresh_title(ws: &WebSession, tab: String) {
    let inner = Arc::downgrade(&ws.inner);
    tokio::spawn(async move {
        for delay in TITLE_READS {
            tokio::time::sleep(delay).await;
            let Some(i) = inner.upgrade() else { return };
            let Ok(info) = i.conn.call("Target.getTargetInfo", json!({"targetId": tab}), None).await else { return };
            let title = info["targetInfo"]["title"].as_str().unwrap_or_default().to_owned();
            let changed = {
                let mut st = i.st();
                match st.tabs.get_mut(&tab) {
                    None => return,
                    Some(t) if t.ready && !title.is_empty() && t.title != title => {
                        t.title = title;
                        Some((t.url.clone(), t.title.clone()))
                    }
                    Some(_) => None,
                }
            };
            if let Some((url, title)) = changed {
                i.emit(SessionEvent::TabChanged { tab: tab.clone(), url, title });
            }
        }
    });
}

fn tab_gone(ws: &WebSession, tab: &str) {
    let inner = &ws.inner;
    {
        let mut st = inner.st();
        if st.tabs.remove(tab).is_none() {
            return;
        }
        st.sessions.retain(|_, s| s.tab != tab);
        st.clip.tab_gone(tab);
        st.refs.retire_tab(tab);
    }
    Inner::bump(&inner.tabs_seq);
    inner.emit(SessionEvent::TabClosed { tab: tab.to_owned() });
}

fn attached(ws: &WebSession, parent: Option<String>, p: &Value) {
    let inner = &ws.inner;
    let s = str_of(p, "sessionId").to_owned();
    let info = &p["targetInfo"];
    let target = str_of(info, "targetId").to_owned();
    let kind = str_of(info, "type");
    let waiting = p.get("waitingForDebugger").and_then(Value::as_bool).unwrap_or(false);
    let leave = |inner: &Inner| {
        inner.conn.post("Runtime.runIfWaitingForDebugger", json!({}), Some(&s));
        inner.conn.post("Target.detachFromTarget", json!({"sessionId": s}), parent.as_deref());
    };
    match kind {
        "page" if inner.st().clip.is_reader(info) => {
            tokio::spawn(ws.clone().reader_attached(s));
        }
        "page" => {
            {
                let mut st = inner.st();
                // The same tab attached a second time (by the browser and by its opener): one session is enough.
                if st.tabs.contains_key(&target) {
                    drop(st);
                    leave(inner);
                    return;
                }
                st.order += 1;
                let order = st.order;
                let control = st.person.control_of_new_tab();
                st.tabs.insert(
                    target.clone(),
                    Tab {
                        session: s.clone(),
                        url: str_of(info, "url").to_owned(),
                        title: str_of(info, "title").to_owned(),
                        opener: info.get("openerId").and_then(Value::as_str).map(str::to_owned),
                        ready: false,
                        set_up: false,
                        order,
                        load_seq: watch::channel(0).0,
                        nav_seq: watch::channel(0).0,
                        dialog_seq: watch::channel(0).0,
                        dialog: None,
                        input: InputState::default(),
                        view: None,
                        control,
                        api_nav: None,
                        cause: None,
                        loader: String::new(),
                        documents: Default::default(),
                        refused: None,
                        refused_certificate: None,
                        awaited: false,
                        refused_page: None,
                        begun: Vec::new(),
                        asking_for: None,
                        asks: 0,
                        request: None,
                        navigating: 0,
                        reported: None,
                        repeat: None,
                        repeated: None,
                        lost_entries: HashSet::new(),
                    },
                );
                st.sessions.insert(s.clone(), TargetSession { target: target.clone(), tab: target.clone(), parent: None, is_frame: false, epoch: 0, navigations: 0, from_cache: false });
            }
            let ws = ws.clone();
            tokio::spawn(async move { setup_page(ws, target, s, waiting).await });
        }
        "iframe" => {
            let tab = parent.as_ref().and_then(|ps| inner.st().sessions.get(ps).map(|t| t.tab.clone()));
            let Some(tab) = tab else {
                leave(inner);
                return;
            };
            inner.st().sessions.insert(s.clone(), TargetSession { target: target.clone(), tab, parent: parent.clone(), is_frame: true, epoch: 0, navigations: 0, from_cache: false });
            let ws = ws.clone();
            tokio::spawn(async move { setup_frame(ws, target, s, waiting).await });
        }
        _ => leave(inner),
    }
}

/// Runs setup calls in order; false when the target or the browser is gone, and with `needed` when one of them failed.
async fn run_steps(c: &Connection, s: &str, what: &str, steps: Vec<(&str, Value)>, needed: bool) -> bool {
    for (m, params) in steps {
        if let Err(e) = c.call(m, params, Some(s)).await {
            tracing::warn!("setting up {what}: {m}: {e}");
            if needed || matches!(e, WebError::TargetGone(_) | WebError::BrowserEnded) {
                return false;
            }
        }
    }
    true
}

/// The steps a paused target answers before it runs (handled by the browser process): the hold of document requests
/// and the attachment of its frames. The rest needs the target's renderer, which a paused target does not answer
/// (seen: `Page.enable` on a paused tab did not answer), so it follows the resume.
fn before_resume() -> Vec<(&'static str, Value)> {
    vec![("Fetch.enable", fetch_params()), ("Target.setAutoAttach", json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}))]
}

/// Replaces the user agent of a headless browser in a target before its first request (job-h4x9: a site gave
/// `HeadlessChrome` no session cookie). Frames of another site run in targets of their own, so they get it too; workers
/// keep the browser's own. Sent without waiting for the answer: the browser process takes the user agent for the
/// target's requests at once, but answers only after the renderer has, which a paused target does not do before it
/// runs (measured: awaiting it kept a tab opened by a page from ever running).
fn override_user_agent(ws: &WebSession, s: &str) {
    if let Some(ua) = ws.inner.user_agent.get() {
        ws.inner.conn.post("Emulation.setUserAgentOverride", ua.clone(), Some(s));
    }
}

/// The client hints of `navigator.userAgentData` with every high-entropy value, in the fields of
/// `Emulation.UserAgentMetadata` (the names are the same).
const CLIENT_HINTS_JS: &str = "navigator.userAgentData.getHighEntropyValues(['architecture','bitness','formFactors','fullVersionList','model','platformVersion','wow64'])";

async fn setup_page(ws: WebSession, target: String, s: String, waiting: bool) {
    let c = ws.inner.conn.clone();
    let (w, h) = ws.inner.viewport;
    let what = format!("tab {target}");
    override_user_agent(&ws, &s);
    if !run_steps(&c, &s, &what, before_resume(), true).await {
        // Its requests would not be held: it does not run.
        let _ = c.call("Target.closeTarget", json!({"targetId": target}), None).await;
        return;
    }
    if waiting {
        let _ = c.call("Runtime.runIfWaitingForDebugger", json!({}), Some(&s)).await;
    }
    // Reported as soon as it runs: a tab whose first request waits for the owner's answer does not answer the
    // renderer-side steps below until then (seen in the tests), and the owner needs to know the tab to ask about it.
    let (opener, url) = {
        let mut st = ws.inner.st();
        let Some(t) = st.tabs.get_mut(&target) else { return };
        t.ready = true;
        (t.opener.clone(), t.url.clone())
    };
    Inner::bump(&ws.inner.tabs_seq);
    ws.inner.emit(SessionEvent::TabOpened { tab: target.clone(), opener, url });
    let after = vec![
        ("Page.enable", json!({})),
        // The tab's security state carries the certificate the browser itself received for the document
        // (`page_security_state`, job-ppmv).
        ("Security.enable", json!({})),
        ("Page.setInterceptFileChooserDialog", json!({"enabled": true})),
        ("Emulation.setDeviceMetricsOverride", json!({"width": w, "height": h, "deviceScaleFactor": ws.inner.dsf, "mobile": false})),
        // A headless page has no window focus; with this it behaves as the focused page (focus events, `:focus`).
        ("Emulation.setFocusEmulationEnabled", json!({"enabled": true})),
    ];
    if !run_steps(&c, &s, &what, after, false).await {
        return;
    }
    if let Some(t) = ws.inner.st().tabs.get_mut(&target) {
        t.set_up = true;
    }
    Inner::bump(&ws.inner.tabs_seq);
    ws.frame_opened(&s, &target);
}

async fn setup_frame(ws: WebSession, frame: String, s: String, waiting: bool) {
    let c = ws.inner.conn.clone();
    override_user_agent(&ws, &s);
    if !run_steps(&c, &s, "a frame", before_resume(), true).await {
        // Its requests would not be held: it stays paused.
        return;
    }
    if waiting {
        let _ = c.call("Runtime.runIfWaitingForDebugger", json!({}), Some(&s)).await;
    }
    run_steps(&c, &s, "a frame", vec![("Page.enable", json!({})), ("Page.setInterceptFileChooserDialog", json!({"enabled": true}))], false).await;
    ws.frame_opened(&s, &frame);
}

/// A document request held at the request stage.
fn paused(ws: &WebSession, s: &str, p: &Value) {
    let inner = &ws.inner;
    let rid = str_of(p, "requestId").to_owned();
    let url = str_of(&p["request"], "url").to_owned();
    let frame_id = str_of(p, "frameId").to_owned();
    let redirect = p.get("redirectedRequestId").is_some();
    let origin = origin_of(&url).unwrap_or_else(|| "invalid:".into());
    let id = inner.id();
    let mut given_up: Vec<Held> = Vec::new();
    let judged = 'judge: {
        let mut st = inner.st();
        let st = &mut *st;
        let Some(tab) = st.sessions.get(s).map(|t| t.tab.clone()) else {
            // Not a tab's own document: the refusal takes no lock of the state.
            ws.release_request(&Held { session: s.to_owned(), request: rid, frame: frame_id, top: None }, false);
            return;
        };
        let top_level = frame_id == tab;
        let short = cut_address(&url);
        let mut held = Held { session: s.to_owned(), request: rid.clone(), frame: frame_id.clone(), top: top_level.then(|| (tab.clone(), short.clone())) };
        // The frame's request before this one waits for nothing any more: the browser gave it up for this one.
        for q in st.nav_questions.values_mut() {
            q.held.retain(|h| {
                let old = h.frame == held.frame && h.session == held.session;
                if old {
                    given_up.push(Held { top: None, session: h.session.clone(), request: h.request.clone(), frame: h.frame.clone() });
                }
                !old
            });
        }
        if top_level {
            let method = str_of(&p["request"], "method");
            if let Some(t) = st.tabs.get_mut(&tab) {
                let full = without_fragment(str_of(&p["request"], "url"));
                let of = t.request_of(full, redirect);
                if of == RequestOf::Overtaken {
                    // Its refusal is none of the navigation under way.
                    held.top = None;
                } else {
                    t.request = Some((full.to_owned(), method.to_owned()));
                    // Of a page that was left: nothing is awaited, and a notice that came since stays.
                    if of == RequestOf::Current {
                        t.awaited = true;
                        t.refused_page = None;
                    }
                }
                // The repeated load would send again what a form sent: never, whatever the browser makes of the reload.
                if t.repeat.as_ref().is_some_and(|r| r.sent) && !repeatable(method) {
                    tracing::warn!("a repeated load would send {method} again: refused");
                    given_up.push(held);
                    break 'judge None;
                }
            }
        }
        let mut cause = None;
        if redirect {
            cause = Some("redirect".to_owned());
        } else if top_level {
            if let Some(t) = st.tabs.get_mut(&tab) {
                if let Some((u, at, why)) = t.api_nav.take() {
                    if at.elapsed() < Duration::from_secs(60) && u.trim_end_matches('/') == url.trim_end_matches('/') {
                        cause = why;
                    }
                }
            }
        }
        if cause.is_none() {
            if let Some((u, reason)) = st.frame_reasons.remove(&frame_id) {
                if u.trim_end_matches('/') == short.trim_end_matches('/') {
                    cause = Some(reason);
                }
            }
        }
        if top_level && !redirect {
            if let Some(t) = st.tabs.get_mut(&tab) {
                t.cause = cause.clone();
            }
        }
        let decision = st.origins.get(&origin).copied();
        let unanswered = decision.is_none() && st.origins_undecided.contains(&origin);
        let req = NavigationRequest { id, tab, url: short, origin: origin.clone(), top_level, frame_id, cause, redirect, question: decision.is_none() && !unanswered, refused: decision == Some(false), unanswered };
        if req.question {
            if let Some(q) = st.nav_by_origin.get(&origin).copied() {
                // A question about this origin is open: the request waits for the same answer.
                match st.nav_questions.get_mut(&q) {
                    Some(nq) if nq.held.len() < MAX_HELD => nq.held.push(held),
                    _ => given_up.push(held),
                }
                break 'judge None;
            }
            if st.nav_questions.len() >= MAX_QUESTIONS {
                tracing::warn!("a page asks for more new sites than may wait for an answer: refused");
                given_up.push(held);
                break 'judge None;
            }
            st.nav_by_origin.insert(origin.clone(), id);
            st.nav_questions.insert(id, NavQuestion { origin: origin.clone(), held: vec![held] });
            Some((req, decision, None))
        } else {
            Some((req, decision, Some(held)))
        }
    };
    for h in given_up {
        ws.release_request(&h, false);
    }
    let Some((req, decision, held)) = judged else { return };
    match req.question {
        false => {
            if let Some(h) = held {
                ws.release_request(&h, decision == Some(true));
            }
            inner.emit(SessionEvent::Navigation(req));
        }
        true => {
            if !inner.emit(SessionEvent::Navigation(req)) {
                // Nobody to ask: refused, and not remembered.
                let q = {
                    let mut st = inner.st();
                    st.nav_by_origin.remove(&origin);
                    st.nav_questions.remove(&id)
                };
                for h in q.map(|q| q.held).unwrap_or_default() {
                    ws.release_request(&h, false);
                }
            }
        }
    }
}

async fn certificate_error(ws: WebSession, event: i64, url: String, error: String) {
    let read_for = origin_of(&url).unwrap_or_default();
    let of = if read_for.starts_with("wss://") { crate::tls::Connection::WebSocket } else { crate::tls::Connection::Page };
    // The decision is one for both.
    let origin = crate::origin::certificate_origin(read_for.clone());
    {
        let mut st = ws.inner.st();
        let readings = st.cert_reading.len();
        match st.cert_reading.get_mut(&read_for) {
            // The certificate of this origin is being read: its answer is for this error too.
            Some(w) if w.len() < MAX_WAITING => {
                w.push(event);
                return;
            }
            None if readings < MAX_QUESTIONS => {
                st.cert_reading.insert(read_for.clone(), vec![event]);
            }
            _ => {
                drop(st);
                tracing::warn!("a page causes more certificate errors than may wait: refused");
                ws.answer_cert_event(&origin, event, false);
                return;
            }
        }
    }
    let reading = ws.inner.cert_reads.acquire().await;
    let read = match host_port(&origin) {
        // A tunnelled origin's certificate is read through the same tunnel as the browser's (job-vygv).
        Some((host, port)) => {
            let via = ws.inner.routes.find(&host, port).cloned();
            tokio::task::spawn_blocking(move || crate::tls::fetch_certificate_via(&host, port, via.as_ref(), of, CERTIFICATE_READING))
                .await
                .ok()
                .and_then(|r| r.map_err(|e| tracing::warn!("reading the certificate of {origin}: {e}")).ok())
        }
        None => None,
    };
    drop(reading);
    let proved = read.as_ref().is_some_and(|c| c.proved);
    let fingerprint = read.map(|c| c.fingerprint);
    let inner = &ws.inner;
    let id = inner.id();
    let q = {
        let mut st = inner.st();
        let events = st.cert_reading.remove(&read_for).unwrap_or_default();
        if st.cert_blocked.contains(&origin) {
            // Nothing passes. A question about it that nobody decided is put again after a navigation.
            let again = st.cert_blocked_left.get(&origin).cloned().filter(|_| !st.cert_undecided.contains(&origin)).and_then(|received| mismatch_question(&mut st, &origin, &received, id));
            drop(st);
            tracing::info!("a certificate error of {origin} refused: its page came with another certificate than the one checked");
            events.iter().for_each(|e| ws.answer_cert_event(&origin, *e, false));
            if let Some(q) = again {
                if !inner.emit(SessionEvent::Certificate(q)) {
                    let _ = ws.leave_certificate(id);
                }
            }
            return;
        }
        if let Some(fp) = &fingerprint {
            let key = (origin.clone(), fp.clone());
            // A certificate accepted before, shown now without a proof of its key, is a question again: once.
            if let Some(accept) = st.certs.get(&key).copied().filter(|accept| !accept || proved || st.cert_unproved.contains(&key)) {
                if accept {
                    st.passed(&origin);
                }
                drop(st);
                events.iter().for_each(|e| ws.answer_cert_event(&origin, *e, accept));
                return;
            }
        }
        if st.cert_undecided.contains(&origin) {
            drop(st);
            tracing::info!("a certificate error of {origin} refused: nobody answered the question about it, and no navigation was asked for since");
            events.iter().for_each(|e| ws.answer_cert_event(&origin, *e, false));
            return;
        }
        let key = (origin.clone(), fingerprint.clone(), proved);
        if let Some(q) = st.cert_by_key.get(&key).copied() {
            if let Some(cq) = st.cert_questions.get_mut(&q).filter(|cq| cq.events.len() < MAX_WAITING) {
                cq.events.extend(events);
                return;
            }
        }
        if st.cert_questions.len() >= MAX_QUESTIONS {
            drop(st);
            events.iter().for_each(|e| ws.answer_cert_event(&origin, *e, false));
            return;
        }
        st.cert_by_key.insert(key, id);
        st.cert_questions.insert(id, CertQuestion { origin: origin.clone(), fingerprint: fingerprint.clone(), proved, events, mismatch: false });
        CertificateQuestion { id, url: cut_address(&origin_and_path(&url)), origin, error, fingerprint, proved }
    };
    if !inner.emit(SessionEvent::Certificate(q)) {
        let _ = ws.leave_certificate(id);
    }
}

/// The error the question shows when the browser's own certificate differed from the one decided on.
pub const CERT_DIFFERS_FROM_CHECK: &str = "ERR_CERT_DIFFERS_FROM_CHECK";

/// The SHA-256 fingerprint of the certificate a tab's document came with, from `Security.visibleSecurityStateChanged`,
/// when the browser loaded it past a certificate error (a certificate the browser trusts was no decision of this
/// library). `None` otherwise.
fn received_certificate(p: &Value) -> Option<String> {
    use base64::Engine;
    let cs = &p["visibleSecurityState"]["certificateSecurityState"];
    cs.get("certificateNetworkError").and_then(Value::as_str).filter(|e| !e.is_empty())?;
    let leaf = cs["certificate"].as_array()?.first()?.as_str()?;
    let der = base64::engine::general_purpose::STANDARD.decode(leaf).ok()?;
    Some(crate::tls::fingerprint_der(&der))
}

/// Leaves only these accepted certificates of an origin; the refused ones stay refused.
fn keep_only(certs: &mut HashMap<(String, String), bool>, origin: &str, fingerprints: &[Option<&String>]) {
    certs.retain(|(o, fp), accept| o != origin || !*accept || fingerprints.contains(&Some(fp)));
}

/// How long an origin whose certificate error was passed, and a document a tab committed, may be the one a certificate
/// came with.
const CERTIFICATE_OF: Duration = Duration::from_secs(30);

impl State {
    /// Whether the page waits for an answer of the owner.
    fn asking(&self) -> bool {
        !self.nav_questions.is_empty() || !self.cert_questions.is_empty() || !self.auth.is_empty()
    }

    /// A certificate error of the origin was passed.
    fn passed(&mut self, origin: &str) {
        self.cert_passed.retain(|_, at| at.elapsed() < CERTIFICATE_OF);
        self.cert_passed.insert(origin.to_owned(), Instant::now());
    }
}

/// The origins an unknown certificate may have come with: `now` is the document the tab shows, `before` the ones it
/// committed lately, `passed` the origins whose certificate errors were passed lately. A page can leave its address at
/// once, so the address the tab shows when it is looked up may not be the one the certificate belongs to. Empty when the
/// certificate is accepted for one of those documents.
fn certificate_suspects(certs: &HashMap<(String, String), bool>, received: &str, now: Option<&str>, before: &[String], passed: &[String]) -> Vec<String> {
    let mut documents: Vec<String> = now.into_iter().map(str::to_owned).chain(before.iter().cloned()).filter(|o| o.starts_with("https://")).collect();
    if documents.iter().any(|o| received_was_accepted(certs, o, received)) {
        return Vec::new();
    }
    // Only an origin whose error was passed shows a page with one; with none on record, every document may be it.
    let of_passed: Vec<String> = documents.iter().filter(|o| passed.contains(o)).cloned().collect();
    if !of_passed.is_empty() {
        documents = of_passed;
    } else if documents.is_empty() {
        documents = passed.to_vec();
    }
    documents.sort();
    documents.dedup();
    documents
}

/// Whether the certificate the browser received for `origin` is one accepted for it.
fn received_was_accepted(certs: &HashMap<(String, String), bool>, origin: &str, received: &str) -> bool {
    certs.get(&(origin.to_owned(), received.to_owned())).copied() == Some(true)
}

/// A tab's security state changed (job-ppmv, audit finding F-16e218e47e). The decision on a certificate error is made
/// on the fingerprint of this library's own connection (`tls.rs`), because the browser's error event carries no
/// certificate, and the protocol shows none before the decision (measured with Chromium 159: `Network.getCertificate`
/// answers only after the document commits, and then with the first resource of the origin it finds; a DevTools
/// "continue" leaves no exception in the browser). A server, or someone on the way to it, could give that connection
/// one certificate and the browser another. So the first moment the browser's own certificate is visible, at the
/// commit of the tab's document, it is checked against the certificates accepted for the origin. Another one: the tab
/// is emptied (`about:blank`), the origin's certificate errors are refused from then on, and the person is asked about
/// the certificate the browser actually received; accepting it lifts the block.
///
/// Deliberately weaker than a decision on the browser's own connection, which the protocol does not allow: the request
/// that brought the document has been sent by then (with the origin's cookies), and only a tab's own document is
/// checked, not its frames, scripts, background requests or WebSockets. Of a WebSocket the browser reports its certificate
/// nowhere, before or after (`Security.certificateError`, `Network.webSocket*` and `Network.getCertificate`, which answers
/// with a page's resources only), so for its error the certificate is read with the protocols a WebSocket offers
/// (`tls::Connection`) and compared with the accepted one. That finds a server, or someone on the way, that goes by the
/// protocols, and not one that knows the browser's connection by another trait of its handshake.
fn page_security_state(ws: &WebSession, s: String, p: &Value) {
    let Some(received) = received_certificate(p) else { return };
    let ws = ws.clone();
    tokio::spawn(async move {
        // A tab's own session (a frame's security state is its tab's).
        if !ws.inner.st().sessions.get(&s).is_some_and(|ts| !ts.is_frame) {
            return;
        }
        // The committed entry's address (the tab's own record may not have the new address yet).
        let url = match ws.inner.conn.call("Page.getNavigationHistory", json!({}), Some(&s)).await {
            Ok(h) => h["currentIndex"].as_u64().and_then(|i| h["entries"].get(i as usize)).map(|e| str_of(e, "url").to_owned()).unwrap_or_default(),
            Err(_) => String::new(),
        };
        let suspects = {
            let st = ws.inner.st();
            let Some(t) = st.sessions.get(&s).and_then(|ts| st.tabs.get(&ts.tab)) else { return };
            let recent = |at: &Instant| at.elapsed() < CERTIFICATE_OF;
            let last = t.documents.back().map(|(o, _)| o.clone());
            let before: Vec<String> = t.documents.iter().filter(|(_, at)| recent(at)).map(|(o, _)| o.clone()).chain(last).collect();
            let passed: Vec<String> = st.cert_passed.iter().filter(|(_, at)| recent(at)).map(|(o, _)| o.clone()).collect();
            // Also a certificate the person has just replaced, when the browser took a connection from before that: which
            // connection a page came on is not known here, and somebody else may hold the old key.
            certificate_suspects(&st.certs, &received, origin_of(&url).as_deref(), &before, &passed)
        };
        if suspects.is_empty() {
            return;
        }
        // The address of the page that is taken away, for `page_without_certificate`.
        let address = suspects.iter().find(|o| origin_of(&url).as_ref() == Some(*o)).map_or_else(|| format!("{}/", suspects[0]), |_| url.clone());
        // The first poll sends the order, so the tab is being emptied before the person is asked.
        let (emptied, ()) = tokio::join!(ws.inner.conn.call("Page.navigate", json!({"url": "about:blank"}), Some(&s)), async {
            for origin in suspects {
                block_certificate(&ws, origin, &received);
            }
        });
        // Kept only once the empty page is there, whose commit clears what was kept, and not when the tab went on since.
        let Some(tab) = ws.inner.st().sessions.get(&s).map(|ts| ts.tab.clone()) else { return };
        let Some(loader) = emptied.ok().and_then(|v| v["loaderId"].as_str().map(str::to_owned)) else { return };
        if ws.wait_commit(&tab, &loader, Instant::now() + ws.inner.conn.default_timeout()).await {
            if let Some(t) = ws.inner.st().tabs.get_mut(&tab).filter(|t| t.loader == loader && !t.awaited) {
                t.refused_page = Some(address);
            }
        }
    });
}

/// The question about the certificate the browser `received` for a blocked origin; `None` when it is open already. No
/// request waits for it.
fn mismatch_question(st: &mut State, origin: &str, received: &str, id: u64) -> Option<CertificateQuestion> {
    // The browser checked the signature of the connection it came on.
    let key = (origin.to_owned(), Some(received.to_owned()), true);
    if st.cert_by_key.get(&key).is_some_and(|q| st.cert_questions.contains_key(q)) {
        return None;
    }
    st.cert_by_key.insert(key, id);
    st.cert_questions.insert(id, CertQuestion { origin: origin.to_owned(), fingerprint: Some(received.to_owned()), proved: true, events: Vec::new(), mismatch: true });
    Some(CertificateQuestion { id, url: format!("{origin}/"), origin: origin.to_owned(), error: CERT_DIFFERS_FROM_CHECK.into(), fingerprint: Some(received.to_owned()), proved: true })
}

/// Refuses an origin's certificate errors from now on and asks the person about the certificate the browser received.
fn block_certificate(ws: &WebSession, origin: String, received: &str) {
    {
        let inner = &ws.inner;
        let id = inner.id();
        let q = {
            let mut st = inner.st();
            st.cert_blocked.insert(origin.clone());
            // The accepted certificates of the origin were decided on this library's connection, which no longer
            // speaks for the browser's.
            st.certs.retain(|(o, _), accept| o != &origin || !*accept);
            mismatch_question(&mut st, &origin, received, id)
        };
        tracing::warn!("the page of {origin} came with another certificate than the one checked; the tab is emptied and the origin's certificate errors refused");
        if let Some(q) = q {
            if !inner.emit(SessionEvent::Certificate(q)) {
                let _ = ws.leave_certificate(id);
            }
        }
    }
}

/// Moves a finished download (saved under its id) to its suggested name, made safe and unique.
fn finish_download(dir: &std::path::Path, guid: &str, suggested: &str) -> Option<PathBuf> {
    let from = dir.join(guid);
    let mut name: String = suggested.chars().map(|c| if c == '/' || c == '\\' || c.is_control() { '_' } else { c }).collect();
    name = name.trim_start_matches('.').trim().to_owned();
    if name.is_empty() {
        name = "download".into();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (name[..i].to_owned(), name[i..].to_owned()),
        _ => (name.clone(), String::new()),
    };
    let mut to = dir.join(&name);
    let mut n = 1;
    while to.exists() {
        to = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    match std::fs::rename(&from, &to) {
        Ok(()) => Some(to),
        Err(_) => from.exists().then_some(from),
    }
}

#[cfg(test)]
mod notice_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_downloads_name_is_cut_and_keeps_its_extension() {
        assert_eq!(cut_name("report.pdf"), "report.pdf");
        let long = cut_name(&format!("{}.pdf", "ż".repeat(20_000_000)));
        assert!(long.len() <= MAX_NAME && long.ends_with("ż.pdf"), "{}", long.len());
        assert_eq!(cut_name(&format!("a.{}", "x".repeat(1000))).len(), MAX_NAME);
    }

    /// Before the person's answer the downloads of a session share one limit; an answered one leaves it.
    #[test]
    fn undecided_downloads_share_a_limit() {
        let mut u: HashMap<String, u64> = [("a".to_string(), 0), ("b".to_string(), 0)].into();
        assert!(!above_undecided(&mut u, "a", UNDECIDED_MAX));
        assert!(above_undecided(&mut u, "b", 1));
        u.remove("a");
        assert!(!above_undecided(&mut u, "b", UNDECIDED_MAX));
        assert!(!above_undecided(&mut u, "a", u64::MAX), "answered");
    }

    /// The browser saves a download from its first byte: one that is above the limit before the answer leaves no file, and
    /// one under it does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_download_is_not_kept_before_the_answer() {
        if let Err(e) = crate::find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return;
        }
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut s in server.incoming().flatten() {
                let _ = s.read(&mut [0u8; 4096]);
                let body = "<a id=x>x</a><script>function get(n,name){x.href=URL.createObjectURL(new Blob([new Uint8Array(n)]));x.download=name;x.click()}\
                            onhashchange=()=>{const [n,name]=location.hash.slice(1).split(',');get(+n,name)}</script>";
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let (profile, downloads) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (ws, mut events) = WebSession::launch(SessionOptions::new(profile.path(), downloads.path())).await.unwrap();
        let (tx, mut finished) = mpsc::unbounded_channel();
        let allow = ws.clone();
        tokio::spawn(async move {
            while let Some(e) = events.recv().await {
                match e {
                    SessionEvent::Navigation(n) if n.question => drop(allow.answer_navigation(n.id, true)),
                    SessionEvent::DownloadFinished { completed, path, .. } => drop(tx.send((completed, path))),
                    _ => {}
                }
            }
        });
        let tab = ws.first_tab().unwrap();
        let page = format!("http://127.0.0.1:{port}/");
        ws.navigate(&tab, &page, Duration::from_secs(20)).await.unwrap();
        for (hash, kept) in [("1000,small.bin", true), ("200000,large.bin", false)] {
            ws.navigate(&tab, &format!("{page}#{hash}"), Duration::from_secs(20)).await.unwrap();
            let (completed, path) = tokio::time::timeout(Duration::from_secs(20), finished.recv()).await.expect("the download ends").unwrap();
            assert_eq!((completed, path.is_some()), (kept, kept), "{hash}");
        }
        // The browser says that a download is cancelled before it has removed the part it had written.
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let left: Vec<_> = std::fs::read_dir(downloads.path()).unwrap().flatten().map(|e| e.file_name()).collect();
            if left == ["small.bin"] {
                break;
            }
            assert!(Instant::now() < until, "{left:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ws.close().await.unwrap();
    }

    #[test]
    fn download_names_are_safe_and_unique() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("g1"), b"a").unwrap();
        std::fs::write(d.path().join("g2"), b"b").unwrap();
        std::fs::write(d.path().join("g3"), b"c").unwrap();
        assert_eq!(finish_download(d.path(), "g1", "report.txt").unwrap(), d.path().join("report.txt"));
        assert_eq!(finish_download(d.path(), "g2", "report.txt").unwrap(), d.path().join("report (1).txt"));
        assert_eq!(finish_download(d.path(), "g3", "../../etc/passwd").unwrap(), d.path().join("_.._etc_passwd"));
    }

    #[test]
    fn the_received_certificate_is_read_only_past_a_certificate_error() {
        use base64::Engine;
        let der = b"FAKE certificate bytes";
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let state = |error: Value| json!({"visibleSecurityState": {"securityState": "insecure-broken", "certificateSecurityState": {"certificate": [b64, "aW50ZXJtZWRpYXRl"], "certificateNetworkError": error}}});
        assert_eq!(received_certificate(&state(json!("net::ERR_CERT_AUTHORITY_INVALID"))), Some(crate::tls::fingerprint_der(der)));
        // A trusted certificate, or a page without one: nothing this library decided.
        assert_eq!(received_certificate(&state(Value::Null)), None);
        assert_eq!(received_certificate(&state(json!(""))), None);
        assert_eq!(received_certificate(&json!({"visibleSecurityState": {"securityState": "neutral"}})), None);
    }

    #[test]
    fn a_new_certificate_withdraws_the_one_before() {
        let entry = |o: &str, fp: &str| (o.to_owned(), fp.to_owned());
        let mut certs = HashMap::from([(entry("https://a.test", "OLD"), true), (entry("https://a.test", "BAD"), false), (entry("https://a.test", "NEW"), true), (entry("https://b.test", "OLD"), true)]);
        keep_only(&mut certs, "https://a.test", &[Some(&"NEW".to_owned()), None]);
        assert!(!received_was_accepted(&certs, "https://a.test", "OLD") && received_was_accepted(&certs, "https://a.test", "NEW"));
        assert!(received_was_accepted(&certs, "https://b.test", "OLD") && certs.contains_key(&entry("https://a.test", "BAD")));
    }

    #[test]
    fn a_page_that_leaves_at_once_does_not_take_its_certificate_along() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let certs = HashMap::from([(("https://a.test".to_owned(), "AA".to_owned()), true), (("https://b.test".to_owned(), "BB".to_owned()), true)]);
        let suspects = |received: &str, now: Option<&str>, before: &[&str], passed: &[&str]| certificate_suspects(&certs, received, now, &v(before), &v(passed));
        assert_eq!(suspects("XX", Some("https://a.test"), &["https://a.test"], &["https://a.test"]), v(&["https://a.test"]));
        // The tab is somewhere else when the address is looked up.
        for now in [None, Some("about:"), Some("https://b.test"), Some("http://c.test")] {
            assert_eq!(suspects("XX", now, &["https://a.test"], &["https://a.test"]), v(&["https://a.test"]), "{now:?}");
            assert_eq!(suspects("XX", now.filter(|n| !n.starts_with("https")), &[], &["https://a.test"]), v(&["https://a.test"]), "{now:?}");
        }
        // The accepted certificate of the page before is nothing about the one shown now.
        assert!(suspects("AA", Some("https://b.test"), &["https://a.test"], &["https://a.test"]).is_empty());
        assert!(suspects("BB", Some("https://b.test"), &[], &[]).is_empty());
    }

    /// The hold of document requests is no step to go on without: the target is not resumed.
    #[cfg(unix)] // A pipe becomes a file through its descriptor.
    #[tokio::test]
    async fn a_target_whose_requests_cannot_be_held_does_not_run() {
        use std::io::{Read, Write};
        let pipe = || {
            let (r, w) = std::io::pipe().unwrap();
            (std::fs::File::from(std::os::fd::OwnedFd::from(r)), std::fs::File::from(std::os::fd::OwnedFd::from(w)))
        };
        let ((mut commands, cmd_w), (ev_r, mut answers)) = (pipe(), pipe());
        std::thread::spawn(move || {
            let (mut framer, mut buf) = (crate::framing::Framer::default(), [0u8; 4096]);
            while let Ok(n @ 1..) = commands.read(&mut buf) {
                for r in framer.push(&buf[..n]) {
                    let v: Value = serde_json::from_slice(&r).unwrap();
                    let answer = match v["method"] == "Fetch.enable" {
                        true => json!({"id": v["id"], "error": {"code": -32000, "message": "not now"}}),
                        false => json!({"id": v["id"], "result": {}}),
                    };
                    let _ = answers.write_all(&crate::framing::encode(&answer));
                }
            }
        });
        let (c, _events) = Connection::new(cmd_w, ev_r, Duration::from_secs(5));
        assert!(!run_steps(&c, "S", "a tab", before_resume(), true).await);
        assert!(run_steps(&c, "S", "a tab", before_resume(), false).await);
    }

    #[test]
    fn only_an_accepted_certificate_of_the_same_origin_passes() {
        let mut certs = HashMap::new();
        certs.insert(("https://a.test".to_owned(), "AA".to_owned()), true);
        certs.insert(("https://a.test".to_owned(), "BB".to_owned()), false);
        assert!(received_was_accepted(&certs, "https://a.test", "AA"));
        assert!(!received_was_accepted(&certs, "https://a.test", "BB"), "refused");
        assert!(!received_was_accepted(&certs, "https://a.test", "CC"), "never decided");
        assert!(!received_was_accepted(&certs, "https://b.test", "AA"), "accepted for another origin");
    }
}
