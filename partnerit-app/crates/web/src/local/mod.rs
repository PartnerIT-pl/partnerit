//! The window's side of the opt-in local-browser mode (plan: "Where the browser of a web session runs"; spike 9.19a):
//! the browser of a web session runs on the operator's computer, every connection it makes goes through the core, and
//! the core stays the DevTools client. Built with the `window` feature, for the window (`src-tauri`) and the headless
//! test window.
//!
//! - [`LocalBrowser::start`]: a Chromium-family browser on `--remote-debugging-pipe` (never a debugging port) with a
//!   fresh profile, its only way out the session's proxy ([`proxy`]): `--proxy-server=http://127.0.0.1:<port>`,
//!   `--proxy-bypass-list=<-loopback>` (so `localhost` goes to the core too), `--disable-quic`, and
//!   `--webrtc-ip-handling-policy=disable_non_proxied_udp` together with the profile preference
//!   `webrtc.ip_handling_policy` (the spike found the plan's `--force-…` spelling ignored). A managed browser policy
//!   takes priority over switches and preferences, so before the core gets the browser the window checks what it
//!   actually does ([`egress`]) and refuses the session when it goes past the proxy. Edge gives a tab that opens with an
//!   address the policy only after its first page has run, so there the window takes WebRTC out of the pages
//!   ([`takes_webrtc_out`]).
//! - [`Bridge`]: the browser's pipe on one side, the core's stream on the other (`relay.open {target: "cdp"}`, attached
//!   and detached as the link comes and goes). From the core only what the gate passes reaches the pipe
//!   ([`gate`]); a refused command is answered with an error at once. From the browser everything is forwarded but
//!   the window's own proxy challenge, which the window answers itself, and the answers to the window's own calls.
//!   While no stream is attached the browser's messages wait (at most [`BUFFER_LIMIT`] bytes; the screencast's
//!   pictures are dropped); more than that ends the session.
//! - The session's directory holds `downloads/` (the only place the browser saves to) and `staging/` (the only place
//!   a page's file chooser is answered from); both go with the session.
//! - The link's side ([`host`]): the core asks the window to start a browser (the window's own link question
//!   [`host::BROWSER_QUESTION`]); the window opens the streams.

pub mod egress;
pub mod gate;
pub mod host;
/// The session's proxy, now `crate::proxy` (shared with the core's tunnelled sessions, job-vygv); the old path stays.
pub use crate::proxy;

use crate::browser::{self, BrowserExe, LaunchOptions};
use crate::error::{Result, WebError};
use crate::framing::{encode, Framer};
use gate::{EventAction, Gate, WINDOW_IDS};
use proxy::{Credential, LocalProxy, Opener};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};

/// The most bytes of the browser's messages held while the core's stream is detached.
pub const BUFFER_LIMIT: usize = 16 * 1024 * 1024;
/// The most bytes that wait for an attached stream of the core, a message in one piece aside: a page that makes the browser
/// say more than the link carries ends its session, not the window. The screencast's frames are dropped first.
pub const STREAM_LIMIT: usize = 64 * 1024 * 1024;

/// The browser's records for the core, as [`Bridge::attach`] gives them.
pub struct ToCore {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    waiting: Arc<AtomicUsize>,
    /// The size of the record given out last: it counts until the next one is asked for.
    given: usize,
}

impl ToCore {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.waiting.fetch_sub(std::mem::take(&mut self.given), Ordering::Relaxed);
        let r = self.rx.recv().await;
        self.given = r.as_ref().map_or(0, Vec::len);
        r
    }
}

/// The switches of the local mode, after those of every start (`browser.rs`). `port` is the session's proxy.
pub fn local_switches(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=http://127.0.0.1:{port}"),
        "--proxy-bypass-list=<-loopback>".into(),
        "--disable-quic".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        // Chromium hides the computer's addresses from a page behind mDNS names, and for that it joins the mDNS group of the operator's
        // network as soon as a page makes an `RTCPeerConnection`. Under the policy above no address is gathered, so there is nothing to hide;
        // the exception is a managed policy that allows some sites more (`WebRtcIPHandlingUrl`, see the limits in `egress.rs`).
        "--disable-features=WebRtcHideLocalIpsWithMdns".into(),
    ]
}

/// The profile's preferences: those of every start, and the WebRTC policy as a second line behind the switch.
pub fn local_preferences() -> String {
    let mut v: Value = serde_json::from_str(browser::PREFERENCES).expect("the preferences are JSON");
    v["webrtc"] = json!({"ip_handling_policy": "disable_non_proxied_udp"});
    v.to_string()
}

/// Whether the window takes WebRTC out of every page of this browser instead of relying on the policy above (job-a9rl).
///
/// Measured with version 159, on Linux and on Windows: Edge applies the policy of the switch and of the preference to a tab
/// only after the tab's first page has loaded. When a tab opens with an address (a middle, Ctrl or Shift click on a link,
/// `Target.createTarget`), the scripts of that page and of its empty frames gather UDP candidates with the computer's
/// address. Holding the tab before it runs, for a second too, does not bring the policy forward, and no switch or feature
/// was found that does. A page that another page opens, a frame, and every later page of the tab obey. Chromium and Chrome
/// obeyed in every case; a configured browser of another name was not measured and is treated like Edge.
///
/// The cost: a page in Edge has no `RTCPeerConnection`, also not for the calls the policy would let through the proxy.
fn takes_webrtc_out(kind: browser::BrowserKind) -> bool {
    !matches!(kind, browser::BrowserKind::Chromium | browser::BrowserKind::Chrome)
}

/// Run in every page and frame before their own scripts ([`Bridge::take_webrtc_out`]).
const NO_WEBRTC_JS: &str = "for(const n of ['RTCPeerConnection','webkitRTCPeerConnection'])try{delete globalThis[n]}catch{}";

/// How the window starts the browsers of local sessions.
#[derive(Debug, Clone)]
pub struct LocalOptions {
    /// A configured browser; `None` finds one.
    pub executable: Option<PathBuf>,
    /// The window's directory for local sessions ([`root_in`], made and checked by [`private_root`]): profiles under
    /// `profiles/`, each session's downloads and staged files under `sessions/<token>/`.
    pub root: PathBuf,
    /// Headless: only the test window. The person's window shows the browser.
    pub headless: bool,
    /// More switches (the test window's container needs `--no-sandbox`); never set by the person's window.
    pub extra_switches: Vec<String>,
}

impl LocalOptions {
    pub fn new(root: impl Into<PathBuf>) -> LocalOptions {
        LocalOptions { executable: None, root: root.into(), headless: false, extra_switches: Vec::new() }
    }
}

struct BridgeState {
    out: Option<(u64, mpsc::UnboundedSender<Vec<u8>>)>,
    generation: u64,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// Bytes sent to `out` that its stream has not taken yet.
    waiting_bytes: Arc<AtomicUsize>,
    /// The proxy challenges already answered (a second challenge of the same request is cancelled, not looped).
    answered: HashSet<String>,
    ended: bool,
    /// The window's own calls that wait for their answers ([`Bridge::window_call`]).
    waiting: HashMap<u64, tokio::sync::oneshot::Sender<Value>>,
    /// The page of the browser's own that the launch check reads ([`egress`]): not closed like others that are no web page.
    own_target: Option<String>,
    /// The launch check runs: there is no core yet that lets a held tab go on ([`Bridge::take_webrtc_out`]).
    checking: bool,
}

/// The browser's pipe and the core's stream of one session.
pub struct Bridge {
    st: Mutex<BridgeState>,
    to_pipe: Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>,
    gate: Gate,
    credential: Arc<Credential>,
    /// See [`takes_webrtc_out`].
    no_webrtc: bool,
    next_id: AtomicU64,
    ended: watch::Sender<bool>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The parameters of `Target.setAutoAttach`, as the core sends them (`session.rs`).
fn hold_new(on: bool) -> Value {
    json!({"autoAttach": on, "waitForDebuggerOnStart": on, "flatten": true})
}

fn record(v: &Value) -> Vec<u8> {
    encode(v)
}

impl Bridge {
    fn new(gate: Gate, credential: Arc<Credential>, no_webrtc: bool, to_pipe: std::sync::mpsc::Sender<Vec<u8>>) -> Arc<Bridge> {
        Arc::new(Bridge {
            st: Mutex::new(BridgeState { out: None, generation: 0, held: VecDeque::new(), held_bytes: 0, waiting_bytes: Arc::default(), answered: HashSet::new(), ended: false, waiting: HashMap::new(), own_target: None, checking: false }),
            to_pipe: Mutex::new(Some(to_pipe)),
            gate,
            credential,
            no_webrtc,
            next_id: AtomicU64::new(WINDOW_IDS),
            ended: watch::channel(false).0,
        })
    }

    /// The core's stream attaches: the records for the core come out of the returned receiver (the held ones first).
    /// `None` once the session has ended.
    pub fn attach(&self) -> Option<(u64, ToCore)> {
        let mut st = lock(&self.st);
        if st.ended {
            return None;
        }
        st.generation += 1;
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = Arc::new(AtomicUsize::new(std::mem::take(&mut st.held_bytes)));
        for r in std::mem::take(&mut st.held) {
            let _ = tx.send(r);
        }
        st.out = Some((st.generation, tx));
        st.waiting_bytes = waiting.clone();
        Some((st.generation, ToCore { rx, waiting, given: 0 }))
    }

    /// The stream of generation `generation` ended.
    pub fn detach(&self, generation: u64) {
        let mut st = lock(&self.st);
        if st.out.as_ref().is_some_and(|(g, _)| *g == generation) {
            st.out = None;
        }
    }

    /// Whether the session has ended (the browser exited, or the core ended it).
    pub fn is_ended(&self) -> bool {
        lock(&self.st).ended
    }

    /// Waits until the session ends.
    pub async fn wait_ended(&self) {
        let mut rx = self.ended.subscribe();
        let _ = rx.wait_for(|e| *e).await;
    }

    fn end(&self) {
        let mut st = lock(&self.st);
        st.ended = true;
        st.out = None;
        st.held.clear();
        drop(st);
        lock(&self.to_pipe).take();
        self.ended.send_replace(true);
    }

    fn to_browser(&self, v: &Value) {
        if let Some(tx) = lock(&self.to_pipe).as_ref() {
            let _ = tx.send(record(v));
        }
    }

    fn own_call(&self, method: &str, params: Value, session: Option<&str>) {
        let id = self.own_id();
        self.send_own(id, method, params, session);
    }

    fn own_id(&self) -> u64 {
        // Within the window's range: [WINDOW_IDS, i32::MAX] (gate.rs).
        let n = self.next_id.fetch_add(1, Ordering::Relaxed) - WINDOW_IDS;
        WINDOW_IDS + n % (i32::MAX as u64 - WINDOW_IDS + 1)
    }

    fn send_own(&self, id: u64, method: &str, params: Value, session: Option<&str>) {
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        self.to_browser(&m);
    }

    /// A window's own call on the browser target that waits for its answer (at most 10 s); `None` without one. The
    /// answer, like every answer to the window's calls, never reaches the core.
    pub async fn window_call(&self, method: &str, params: Value) -> Option<Value> {
        self.window_call_in(method, params, None).await
    }

    /// [`Bridge::window_call`] on a session the window attached itself.
    async fn window_call_in(&self, method: &str, params: Value, session: Option<&str>) -> Option<Value> {
        let id = self.own_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        lock(&self.st).waiting.insert(id, tx);
        self.send_own(id, method, params, session);
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), rx).await.ok().and_then(|r| r.ok());
        lock(&self.st).waiting.remove(&id);
        r
    }

    /// Drops what the browser said before the core's first stream (the launch check's answers never get here; this is
    /// for anything else the check made it say).
    fn forget_held(&self) {
        let mut st = lock(&self.st);
        st.held.clear();
        st.held_bytes = 0;
    }

    fn to_core(&self, mut rec: Vec<u8>, droppable: bool) {
        let mut st = lock(&self.st);
        if st.ended {
            return;
        }
        if let Some((_, tx)) = &st.out {
            if st.waiting_bytes.load(Ordering::Relaxed) > STREAM_LIMIT {
                if !droppable {
                    drop(st);
                    tracing::warn!("the browser says more than the link to the core carries: the local browser's session ends");
                    self.end();
                }
                return;
            }
            st.waiting_bytes.fetch_add(rec.len(), Ordering::Relaxed);
            match tx.send(rec) {
                Ok(()) => return,
                Err(e) => rec = e.0,
            }
            st.out = None;
        }
        if droppable {
            return;
        }
        st.held_bytes += rec.len();
        st.held.push_back(rec);
        if st.held_bytes > BUFFER_LIMIT {
            drop(st);
            tracing::warn!("the core's stream stayed away too long: the local browser's session ends");
            self.end();
        }
    }

    /// A record from the core's stream of generation `generation`.
    pub fn from_core(&self, generation: u64, raw: &[u8]) {
        if !lock(&self.st).out.as_ref().is_some_and(|(g, _)| *g == generation) {
            return;
        }
        let Ok(msg) = serde_json::from_slice::<Value>(raw) else {
            tracing::warn!(bytes = raw.len(), "the core sent a record that is not JSON");
            return;
        };
        if let Some(c) = msg.get("partnerit") {
            self.control(c);
            return;
        }
        match self.gate.check(&msg) {
            Ok(m) => self.to_browser(&m),
            Err(why) => {
                let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or_default();
                tracing::info!(method, "the window refused a command of the core");
                self.to_core(record(&gate::refusal_answer(&msg, &why)), false);
            }
        }
    }

    /// The core's own requests to the window, never forwarded to the browser.
    fn control(&self, c: &Value) {
        if let Some(guid) = c.get("remove_download").and_then(Value::as_str) {
            if !guid.is_empty() && guid.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
                let _ = std::fs::remove_file(self.gate.download_dir().join(guid));
            }
        }
    }

    /// A tab or a frame was attached: its pages lose `RTCPeerConnection` before any of their scripts runs
    /// ([`takes_webrtc_out`]). The core attaches every tab and frame held (`waitForDebuggerOnStart`), and these calls go
    /// into the pipe before the core hears of the target, so before it can let the target go on. `Page.enable` first:
    /// without it Edge ran the script in the page itself, but not in the empty frames the page makes (measured).
    fn take_webrtc_out(&self, p: &Value) {
        let (Some(session), Some("page" | "iframe")) = (p["sessionId"].as_str(), p["targetInfo"]["type"].as_str()) else { return };
        self.own_call("Page.enable", json!({}), Some(session));
        self.own_call("Page.addScriptToEvaluateOnNewDocument", json!({"source": NO_WEBRTC_JS, "runImmediately": true}), Some(session));
        if lock(&self.st).checking && p["waitingForDebugger"] == json!(true) {
            self.own_call("Target.setAutoAttach", hold_new(true), Some(session));
            self.own_call("Runtime.runIfWaitingForDebugger", json!({}), Some(session));
        }
    }

    /// While the launch check runs, new tabs are held as the core holds them later, and let go by the window; the check
    /// then sees what a tab of the session gets. Nothing for a browser that keeps to its policy by itself.
    async fn hold_for_check(&self, on: bool) {
        if self.no_webrtc {
            lock(&self.st).checking = on;
            self.window_call("Target.setAutoAttach", hold_new(on)).await;
        }
    }

    /// A record from the browser's pipe.
    fn from_browser(&self, raw: Vec<u8>) {
        let Some(msg) = crate::framing::parse(&raw) else {
            // The core's call fails with it at once.
            if let Some(id) = crate::framing::answer_id(&raw).filter(|id| *id < WINDOW_IDS) {
                self.to_core(record(&json!({"id": id, "error": {"code": 0, "message": "the answer cannot be read"}})), false);
            }
            return;
        };
        if let Some(id) = msg.get("id").and_then(Value::as_u64).filter(|id| *id >= WINDOW_IDS) {
            if let Some(tx) = lock(&self.st).waiting.remove(&id) {
                let _ = tx.send(msg);
            }
            return;
        }
        if self.no_webrtc && msg.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
            self.take_webrtc_out(&msg["params"]);
        }
        match gate::on_event(&msg) {
            EventAction::AnswerProxy { request, session } => {
                let again = !lock(&self.st).answered.insert(request.clone());
                let response = if again {
                    json!({"response": "CancelAuth"})
                } else {
                    json!({"response": "ProvideCredentials", "username": self.credential.username, "password": self.credential.password})
                };
                self.own_call("Fetch.continueWithAuth", json!({"requestId": request, "authChallengeResponse": response}), session.as_deref());
                return;
            }
            EventAction::CloseTarget(target) if lock(&self.st).own_target.as_ref() == Some(&target) => return,
            EventAction::CloseTarget(target) => self.own_call("Target.closeTarget", json!({"targetId": target}), None),
            EventAction::Forward => {}
        }
        let droppable = msg.get("method").and_then(Value::as_str) == Some("Page.screencastFrame");
        let mut rec = raw;
        rec.push(0);
        self.to_core(rec, droppable);
    }
}

/// The browser of one local session on this computer.
pub struct LocalBrowser {
    session: String,
    token: String,
    exe: BrowserExe,
    pid: u32,
    profile: PathBuf,
    dir: PathBuf,
    bridge: Arc<Bridge>,
    _proxy: LocalProxy,
    staged: AtomicU64,
}

impl std::fmt::Debug for LocalBrowser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalBrowser").field("session", &self.session).field("pid", &self.pid).finish()
    }
}

/// A fresh path for the directory of one link's local sessions under `base`: `partnerit-web-local-<pid>-<random>`.
/// The random part keeps another local account from making the directory first (job-qir9, audit finding
/// F-07c9922d2f: the name used to be predictable from the process id); [`private_root`] makes it.
pub fn root_in(base: &Path) -> std::io::Result<PathBuf> {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).map_err(|e| std::io::Error::other(e.to_string()))?;
    let r: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(base.join(format!("partnerit-web-local-{}-{r}", std::process::id())))
}

/// Makes `root` (its parent must exist) a directory only this user may open, or checks that it already is one (job-qir9):
/// on Unix made with mode 0700, and an existing one must be a real directory (not a link) of this user with no access
/// for others; anything else is refused, as the askpass directory is (`crates/ssh/src/askpass.rs`). Everything of the
/// local sessions (profiles, downloads, staged uploads) lives below it, so its subdirectories need no check of their own.
pub fn private_root(root: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let m = std::fs::symlink_metadata(root)?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        if !m.is_dir() || m.uid() != me || m.mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a private directory of this user (owner {}, mode {:o})", root.display(), m.uid(), m.mode() & 0o7777),
            ));
        }
    }
    // Windows: the base is the per-user temporary directory inside the user's profile, whose access list lets no other
    // standard account in, and a new directory inherits it (as the askpass directory does, `crates/ssh/src/askpass.rs`);
    // an existing one must be a real directory, not a link or a junction (`is_symlink` covers both).
    #[cfg(not(unix))]
    {
        match std::fs::create_dir(root) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let m = std::fs::symlink_metadata(root)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{} is not a directory of its own", root.display())));
        }
    }
    Ok(())
}

fn private_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl LocalBrowser {
    /// Starts the proxy and the browser of session `session` (`token` names it on the link). `opener` opens the
    /// proxy's relay streams.
    pub async fn start(opts: &LocalOptions, session: &str, token: &str, opener: Opener) -> Result<Arc<LocalBrowser>> {
        if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || token.is_empty() {
            return Err(WebError::LaunchFailed("bad session token".into()));
        }
        let io = |e: std::io::Error| WebError::Io(e.to_string());
        private_root(&opts.root).map_err(|e| {
            tracing::warn!("the local browser's directory is refused: {e}");
            io(e)
        })?;
        let dir = opts.root.join("sessions").join(token);
        private_dir(&dir.join("downloads")).map_err(io)?;
        private_dir(&dir.join("staging")).map_err(io)?;
        let credential = Arc::new(Credential::random().map_err(io)?);
        let check = egress::ProxyCheck::start().await.map_err(io)?;
        let proxy = LocalProxy::start_checked(credential.clone(), opener, Some(check.clone())).await.map_err(io)?;
        let mut launch = LaunchOptions::new(opts.root.join("profiles"));
        launch.executable = opts.executable.clone();
        let mut extra = local_switches(proxy.port());
        extra.extend(opts.extra_switches.iter().cloned());
        let started = match browser::start(&launch, &extra, opts.headless, &local_preferences()) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        let gate = Gate::new(&dir.join("downloads"), &dir.join("staging"));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let bridge = Bridge::new(gate, credential, takes_webrtc_out(started.exe.kind), tx);
        let mut to_browser = started.to_browser;
        std::thread::Builder::new()
            .name("partnerit-web-local-w".into())
            .spawn(move || {
                while let Ok(rec) = rx.recv() {
                    if to_browser.write_all(&rec).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| WebError::LaunchFailed(e.to_string()))?;
        let reader_bridge = bridge.clone();
        let mut from_browser = started.from_browser;
        std::thread::Builder::new()
            .name("partnerit-web-local-r".into())
            .spawn(move || {
                let mut framer = Framer::default();
                let mut chunk = vec![0u8; 1 << 16];
                loop {
                    let n = match from_browser.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    for r in framer.push(&chunk[..n]) {
                        reader_bridge.from_browser(r);
                    }
                }
                reader_bridge.end();
            })
            .map_err(|e| WebError::LaunchFailed(e.to_string()))?;
        let mut exited = started.exited;
        let watcher = bridge.clone();
        tokio::spawn(async move {
            let _ = exited.wait_for(|e| *e).await;
            watcher.end();
        });
        let lb = Arc::new(LocalBrowser {
            session: session.to_string(),
            token: token.to_string(),
            exe: started.exe,
            pid: started.pid,
            profile: started.profile,
            dir,
            bridge,
            _proxy: proxy,
            staged: AtomicU64::new(0),
        });
        // Before the core gets the browser: does it really go out only through the proxy (job-as27)?
        if let Err(why) = egress::run(&lb.bridge, &check).await {
            tracing::warn!("the local browser does not keep to PartnerIT's proxy, so the session is refused (a managed browser policy may set its proxy or WebRTC): {why}");
            lb.close();
            return Err(WebError::ProxyBypassed(why));
        }
        lb.bridge.forget_held();
        Ok(lb)
    }

    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn executable(&self) -> &BrowserExe {
        &self.exe
    }
    pub fn bridge(&self) -> &Arc<Bridge> {
        &self.bridge
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Copies a file the person chose into the session's staging directory; the answer for the page's file chooser
    /// is the returned path, relative to that directory (`web_files_answer` takes it as an upload id).
    pub fn stage(&self, src: &Path) -> std::io::Result<String> {
        let name = src.file_name().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let n = self.staged.fetch_add(1, Ordering::Relaxed) + 1;
        let dir = self.dir.join("staging").join(n.to_string());
        private_dir(&dir)?;
        std::fs::copy(src, dir.join(name))?;
        Ok(format!("{n}/{name}"))
    }

    /// The file of a finished download (`id`, the browser's guid), in the session's download directory.
    pub fn download(&self, id: &str) -> Option<PathBuf> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        let p = self.dir.join("downloads").join(id);
        p.is_file().then_some(p)
    }

    /// Ends the browser and removes the session's profile, downloads and staged files.
    pub fn close(&self) {
        self.bridge.end();
        browser::kill_group(self.pid);
        let (profile, dir) = (self.profile.clone(), self.dir.clone());
        let _ = std::thread::Builder::new().name("partnerit-web-local-cleanup".into()).spawn(move || {
            let _ = browser::remove_profile(&profile);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}

impl Drop for LocalBrowser {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge() -> (tempfile::TempDir, Arc<Bridge>, std::sync::mpsc::Receiver<Vec<u8>>) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("downloads")).unwrap();
        std::fs::create_dir_all(d.path().join("staging")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let b = Bridge::new(Gate::new(&d.path().join("downloads"), &d.path().join("staging")), Arc::new(Credential::new("partnerit", "test-only-value")), false, tx);
        (d, b, rx)
    }

    fn json_of(rec: &[u8]) -> Value {
        serde_json::from_slice(rec.strip_suffix(&[0]).unwrap_or(rec)).unwrap()
    }

    #[tokio::test]
    async fn commands_pass_the_gate_and_refusals_answer_at_once() {
        let (_d, b, pipe) = bridge();
        let (g, mut core) = b.attach().unwrap();
        b.from_core(g, br#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"},"sessionId":"S"}"#);
        let a = json_of(&core.recv().await.unwrap());
        assert_eq!((a["id"].as_u64(), a["error"]["code"].as_i64()), (Some(1), Some(-32000)));
        assert!(pipe.try_recv().is_err(), "nothing reached the browser");
        b.from_core(g, br#"{"id":2,"method":"Page.navigate","params":{"url":"http://a.test/"}}"#);
        assert_eq!(json_of(&pipe.try_recv().unwrap())["method"], "Page.navigate");
    }

    #[tokio::test]
    async fn the_window_answers_its_proxy_and_keeps_it_from_the_core() {
        let (_d, b, pipe) = bridge();
        let (_g, mut core) = b.attach().unwrap();
        let challenge = br#"{"method":"Fetch.authRequired","sessionId":"S","params":{"requestId":"r1","authChallenge":{"source":"Proxy","scheme":"basic"}}}"#;
        b.from_browser(challenge.to_vec());
        let answer = json_of(&pipe.try_recv().unwrap());
        assert_eq!(answer["method"], "Fetch.continueWithAuth");
        assert!(answer["id"].as_u64().unwrap() >= WINDOW_IDS);
        assert_eq!(answer["params"]["authChallengeResponse"]["username"], "partnerit");
        // The answer to the window's own call is not forwarded, nor is the challenge.
        b.from_browser(format!(r#"{{"id":{},"result":{{}}}}"#, answer["id"]).into_bytes());
        // A second challenge of the same request is cancelled, not answered again.
        b.from_browser(challenge.to_vec());
        assert_eq!(json_of(&pipe.try_recv().unwrap())["params"]["authChallengeResponse"]["response"], "CancelAuth");
        b.from_browser(br#"{"method":"Page.loadEventFired","params":{}}"#.to_vec());
        let first = json_of(&core.recv().await.unwrap());
        assert_eq!(first["method"], "Page.loadEventFired", "the first record the core gets: {first}");
    }

    #[tokio::test]
    async fn messages_wait_while_detached_and_the_old_stream_is_ignored() {
        let (_d, b, pipe) = bridge();
        let (g1, _c1) = b.attach().unwrap();
        b.detach(g1);
        b.from_browser(br#"{"method":"Page.loadEventFired","params":{}}"#.to_vec());
        b.from_browser(br#"{"method":"Page.screencastFrame","params":{}}"#.to_vec());
        b.from_core(g1, br#"{"id":3,"method":"Page.reload","params":{}}"#);
        assert!(pipe.try_recv().is_err(), "a detached stream's commands are dropped");
        let (_g2, mut c2) = b.attach().unwrap();
        assert_eq!(json_of(&c2.recv().await.unwrap())["method"], "Page.loadEventFired");
        assert!(c2.rx.try_recv().is_err(), "the picture was dropped while detached");
    }

    #[tokio::test]
    async fn the_core_removes_a_refused_download() {
        let (d, b, pipe) = bridge();
        std::fs::write(d.path().join("downloads/g-1"), b"x").unwrap();
        let (g, _c) = b.attach().unwrap();
        b.from_core(g, br#"{"partnerit":{"remove_download":"../../secret"}}"#);
        b.from_core(g, br#"{"partnerit":{"remove_download":"g-1"}}"#);
        assert!(!d.path().join("downloads/g-1").exists());
        assert!(pipe.try_recv().is_err(), "a control record never reaches the browser");
    }

    #[cfg(unix)]
    #[test]
    fn the_root_is_private_and_a_foreign_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let (a, b) = (root_in(base.path()).unwrap(), root_in(base.path()).unwrap());
        assert_ne!(a, b, "the name is not predictable");
        assert!(a.file_name().unwrap().to_str().unwrap().starts_with(&format!("partnerit-web-local-{}-", std::process::id())));
        private_root(&a).unwrap();
        assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o700);
        private_root(&a).expect("this user's own private directory, again");
        // Made by someone else beforehand: open to others, or a link to elsewhere.
        std::fs::create_dir(&b).unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(private_root(&b).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert_eq!(private_root(&link).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        assert!(private_root(&base.path().join("missing/parent")).is_err(), "only the last directory is made");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_session_does_not_start_in_a_foreign_root() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("squatted");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        let opener: Opener = Arc::new(|_, _| Box::pin(async { Err(proxy::OpenError::Refused("test".into())) }));
        let e = LocalBrowser::start(&LocalOptions::new(&root), "s", "t1", opener).await.unwrap_err();
        assert_eq!(e.code(), "io_error", "{e}");
        assert!(!root.join("sessions").exists() && !root.join("profiles").exists(), "nothing was made in it");
    }

    /// job-a9rl: the script is on its way to the browser before the core hears of the tab, so before the core lets it run.
    #[tokio::test]
    async fn webrtc_is_taken_out_of_a_tab_before_the_core_hears_of_it() {
        use browser::BrowserKind::*;
        assert_eq!([Chromium, Chrome, Edge, Other].map(takes_webrtc_out), [false, false, true, true]);
        let (d, kept, pipe) = bridge();
        let attached = |kind: &str| json!({"method": "Target.attachedToTarget", "params": {"sessionId": "S1", "waitingForDebugger": true, "targetInfo": {"targetId": "T1", "type": kind, "url": ""}}}).to_string().into_bytes();
        kept.from_browser(attached("page"));
        assert!(pipe.try_recv().is_err(), "a browser that keeps to its policy");
        let (tx, pipe) = std::sync::mpsc::channel();
        let b = Bridge::new(Gate::new(&d.path().join("downloads"), &d.path().join("staging")), Arc::new(Credential::new("partnerit", "test-only-value")), true, tx);
        let sent = || pipe.try_iter().map(|r| json_of(&r)).inspect(|m| assert_eq!(m["sessionId"], "S1")).map(|m| m["method"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let (_, mut core) = b.attach().unwrap();
        for kind in ["page", "iframe"] {
            b.from_browser(attached(kind));
            assert_eq!(sent(), ["Page.enable", "Page.addScriptToEvaluateOnNewDocument"], "{kind}");
            assert_eq!(json_of(&core.recv().await.unwrap())["method"], "Target.attachedToTarget");
        }
        b.from_browser(attached("worker"));
        assert!(sent().is_empty(), "no WebRTC in a worker");
        // During the launch check the window lets the tab go on itself.
        lock(&b.st).checking = true;
        b.from_browser(attached("page"));
        assert_eq!(sent(), ["Page.enable", "Page.addScriptToEvaluateOnNewDocument", "Target.setAutoAttach", "Runtime.runIfWaitingForDebugger"]);
    }

    #[test]
    fn the_local_switches_and_preferences() {
        let s = local_switches(4242);
        assert!(s.contains(&"--proxy-server=http://127.0.0.1:4242".to_string()));
        assert!(s.contains(&"--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(s.contains(&"--disable-features=WebRtcHideLocalIpsWithMdns".to_string()), "no mDNS on the operator's network");
        assert!(!s.iter().any(|x| x.contains("force-webrtc") || x.contains("remote-debugging-port")));
        let p: Value = serde_json::from_str(&local_preferences()).unwrap();
        assert_eq!(p["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(p["credentials_enable_service"], false);
    }

    /// What the core does not take from an attached stream is bounded too: frames are dropped, then the session ends.
    #[tokio::test]
    async fn a_stream_the_core_does_not_read_ends_the_session() {
        let (_dir, b, _pipe) = bridge();
        let (_, mut core) = b.attach().unwrap();
        let event = |method: &str| format!("{{\"method\":\"{method}\",\"params\":{{\"x\":\"{}\"}}}}", "a".repeat(8 << 20)).into_bytes();
        for _ in 0..4 {
            b.from_browser(event("Page.frameNavigated"));
            assert!(core.recv().await.is_some());
        }
        for _ in 0..7 {
            b.from_browser(event("Page.frameNavigated"));
        }
        assert!(!b.is_ended());
        b.from_browser(event("Page.screencastFrame"));
        assert!(!b.is_ended(), "a frame is dropped");
        b.from_browser(event("Page.frameNavigated"));
        assert!(b.is_ended());
    }
}
