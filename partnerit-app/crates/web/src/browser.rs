//! The browser process: finding an installed Chromium-family browser, starting it headless on a pipe with a fresh
//! profile, ending it, and sweeping the profiles that ended sessions left behind.
//!
//! Measured in spike 8.0 (job-1sj.1): the browser and all its helper processes end 0.06–0.19 s after its pipe closes,
//! also when the owning process is killed, but the profile directory stays. So [`Browser::close`] removes the profile
//! itself (with a retry: helpers still write to it for a moment), and [`sweep`] removes the profiles of owners that
//! died, when the application starts.

use crate::cdp::{Connection, Event};
use crate::window_channel::{WindowChannel, WindowRecords};
use crate::error::{Result, WebError};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// The family member found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Chromium,
    Chrome,
    Edge,
    /// A configured path whose name is none of the known ones.
    Other,
}

/// An installed browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserExe {
    pub path: PathBuf,
    pub kind: BrowserKind,
}

/// Known names on `PATH`, in the order they are tried (the spike measured Chromium, Chrome and Edge alike).
#[cfg(not(windows))]
const KNOWN: &[(&str, BrowserKind)] = &[
    ("chromium", BrowserKind::Chromium),
    ("chromium-browser", BrowserKind::Chromium),
    ("google-chrome-stable", BrowserKind::Chrome),
    ("google-chrome", BrowserKind::Chrome),
    ("microsoft-edge-stable", BrowserKind::Edge),
    ("microsoft-edge", BrowserKind::Edge),
];
#[cfg(windows)]
const KNOWN: &[(&str, BrowserKind)] = &[("chrome.exe", BrowserKind::Chrome), ("msedge.exe", BrowserKind::Edge)];

/// Install locations that are not on `PATH` (macOS application bundles, Windows program folders).
fn known_paths() -> Vec<(PathBuf, BrowserKind)> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        v.push(("/Applications/Chromium.app/Contents/MacOS/Chromium".into(), BrowserKind::Chromium));
        v.push(("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(), BrowserKind::Chrome));
        v.push(("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge".into(), BrowserKind::Edge));
    }
    if cfg!(windows) {
        for base in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
            if let Some(b) = std::env::var_os(base) {
                let b = PathBuf::from(b);
                v.push((b.join("Google/Chrome/Application/chrome.exe"), BrowserKind::Chrome));
                v.push((b.join("Microsoft/Edge/Application/msedge.exe"), BrowserKind::Edge));
            }
        }
    }
    v
}

fn kind_of(path: &Path) -> BrowserKind {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name.contains("edge") {
        BrowserKind::Edge
    } else if name.contains("chromium") {
        BrowserKind::Chromium
    } else if name.contains("chrome") {
        BrowserKind::Chrome
    } else {
        BrowserKind::Other
    }
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

/// Finds a browser: the configured path first (an error when it is set but not executable), then the known names on
/// `PATH`, then the known install locations.
pub fn find_browser(configured: Option<&Path>) -> Result<BrowserExe> {
    if let Some(p) = configured {
        if is_executable(p) {
            return Ok(BrowserExe { path: p.to_path_buf(), kind: kind_of(p) });
        }
        return Err(WebError::NoBrowser(format!("the configured browser {} is not an executable file", p.display())));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for (name, kind) in KNOWN {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if is_executable(&p) {
                return Ok(BrowserExe { path: p, kind: *kind });
            }
        }
    }
    for (p, kind) in known_paths() {
        if is_executable(&p) {
            return Ok(BrowserExe { path: p, kind });
        }
    }
    let names: Vec<&str> = KNOWN.iter().map(|k| k.0).collect();
    Err(WebError::NoBrowser(format!("none of {} on PATH", names.join(", "))))
}

/// How to start the browser.
#[derive(Debug, Clone)]
pub struct LaunchOptions {
    /// A configured browser; `None` finds one ([`find_browser`]).
    pub executable: Option<PathBuf>,
    /// The directory under which the session's profile is made (under the application's runtime directory). Made with
    /// mode 0700 when missing. [`sweep`] works on the same directory.
    pub profile_root: PathBuf,
    /// The device scale factor (the window's). Fixed for the browser's life: the screencast follows only this flag
    /// (spike 8.0).
    pub device_scale: f64,
    /// The default timeout of a protocol call.
    pub call_timeout: Duration,
    /// More switches after those of every start: the session proxy of a tunnelled session (job-vygv,
    /// `partnerit-web-tools`). Empty otherwise.
    pub extra_switches: Vec<String>,
    /// The browser's only way out is a session proxy, which answers the pages of this check
    /// ([`crate::proxy::LocalProxy::start_checked`]): WebRTC must not send UDP past it from this computer. The same
    /// preference, and in Edge the same extension, as for a local session (`proxied.rs`), and the same check that they
    /// work before the session gets the browser.
    #[cfg(feature = "proxy")]
    pub proxied: Option<Arc<crate::egress::ProxyCheck>>,
}

impl LaunchOptions {
    pub fn new(profile_root: impl Into<PathBuf>) -> LaunchOptions {
        LaunchOptions {
            executable: None,
            profile_root: profile_root.into(),
            device_scale: 1.0,
            call_timeout: Duration::from_secs(15),
            extra_switches: Vec::new(),
            #[cfg(feature = "proxy")]
            proxied: None,
        }
    }
}

/// The switches of every start. No `--remote-debugging-port`, ever: the pipe is the only way in.
///
/// Chromium makes requests of its own, with no page asking for them. In the local-browser mode every one of them
/// reaches the core's relay as a host the rule must decide about (`partnerit_web_tools::relay_rule`), so they are
/// switched off here, at the source, instead of being listed as refused hosts. Measured with an idle browser and one
/// approved page (Chromium 159 and 156, `tests/local.rs`): before, `www.google.com`, `accounts.google.com` and
/// `clients2.google.com` were requested again and again. Every name below was looked up in the browser's binary.
pub(crate) const SWITCHES: &[&str] = &[
    "--headless=new",
    "--remote-debugging-pipe",
    "--no-first-run",
    "--no-default-browser-check",
    // The password store, sync and autofill off (spike 8.0, item 10, with the preferences below).
    "--disable-sync",
    "--password-store=basic",
    "--use-mock-keychain",
    // Background networking of the browser itself: its update and variations checks, the component updater, the
    // default apps, the extensions' own traffic.
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-extensions",
    // Reports and pings a page or the browser sends on its own: hyperlink auditing (`<a ping>`), domain-reliability
    // beacons, crash dumps; and the metrics switch, so that no usage reporting is started.
    "--no-pings",
    "--disable-domain-reliability",
    "--disable-breakpad",
    "--metrics-recording-only",
    // Features that fetch from Google: autofill's server, translation, the cast route discovery, optimisation hints,
    // the network time query (`clients2.google.com/time`, seen idle) and the AI-mode eligibility check
    // (`www.google.com/async/folae`, seen idle every few seconds). The last two are Edge's: its shopping assistant asked
    // `www.bing.com` for its settings and its list of shops soon after each start (Edge 159, on Linux and on Windows), and the person
    // would have been asked about that host; the preference `edge_shopping_assistant_enabled` did not stop it.
    "--disable-features=AutofillServerCommunication,Translate,MediaRouter,OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,msEdgeShoppingUI,msEdgeShoppingCohorts",
    // Chromium 159 and later: no list of the browser's Google accounts is fetched (`accounts.google.com/ListAccounts`,
    // seen idle every few seconds) while the profile holds no Google cookie. Chromium 156 does not know the feature
    // and still asks; the relay rule's background list is the net for it.
    "--enable-features=SkipListAccountsWithoutGaiaCookies",
    "--mute-audio",
    // Larger than any view: the screencast is cut to the browser window's size; the view's size is set by emulation.
    "--window-size=3840,2160",
];

/// The profile's preferences, written before the first start: no password manager, no leak check, no autofill, no
/// sign-in, no welcome page; and, against the browser's own requests: no search suggestions and no prediction of
/// connections (`www.google.com:443` was pre-connected for the default search engine, idle, whenever either was on),
/// no Safe Browsing lookups (they would be refused by the relay), and no sign-in at the next start either
/// (`signin.allowed` is recomputed from `signin.allowed_on_next_startup` when the browser starts).
pub(crate) const PREFERENCES: &str = r#"{"credentials_enable_service":false,"profile":{"password_manager_enabled":false,"password_manager_leak_detection":false},"autofill":{"profile_enabled":false,"credit_card_enabled":false,"enabled":false},"signin":{"allowed":false,"allowed_on_next_startup":false},"browser":{"has_seen_welcome_page":true},"download":{"prompt_for_download":false},"search":{"suggest_enabled":false},"net":{"network_prediction_options":2},"safebrowsing":{"enabled":false}}"#;

/// The user agent of a headless browser as the same browser reports itself with a window: `HeadlessChrome/<version>`
/// becomes `Chrome/<version>`; `None` when the agent has no headless token (a browser the person sees, in the
/// local-browser mode).
///
/// Why (job-h4x9): some sites treat `HeadlessChrome` as a robot and give it no session cookie. Measured on
/// 2026-12-15 with Chromium 156 on the jumphost test image: the login page of a single sign-on site answered a
/// `HeadlessChrome` user agent (and `curl`) without a `Set-Cookie`, and the same request with `Chrome` in its place
/// with its session cookie. Without that cookie the login form cannot be sent, and the page asks the person
/// to allow cookies, although the browser keeps cookies (the launch switches and preferences change nothing: a test
/// page's cookies survived a redirect round-trip with them and without them). The web sessions are the person's
/// browser in the managed network, so the browser reports itself as the browser it is. The client hints
/// (`Sec-CH-UA`) name `Chromium` in either mode and are left as they are.
pub fn headful_user_agent(user_agent: &str) -> Option<String> {
    user_agent.contains("HeadlessChrome/").then(|| user_agent.replace("HeadlessChrome/", "Chrome/"))
}

/// The prefix of a session's profile directory under the profile root.
pub const PROFILE_PREFIX: &str = "session-";
/// The file in a profile that names its owner (`<pid> <start time>`).
pub const OWNER_FILE: &str = "partnerit-owner";

/// The running browser of one session.
pub struct Browser {
    pub(crate) conn: Arc<Connection>,
    exe: BrowserExe,
    version: String,
    /// The browser's own user agent (`userAgent` of `Browser.getVersion`).
    user_agent: String,
    host: Host,
    closed: AtomicBool,
}

/// Where the browser runs.
enum Host {
    /// A child of this process, on its pipe, with its profile under the profile root.
    Child { pid: u32, profile: PathBuf, exited: watch::Receiver<bool> },
    /// On the operator's computer, started by the window (the opt-in local-browser mode): its process and profile are
    /// the window's.
    Window { channel: Arc<WindowChannel> },
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Browser");
        d.field("exe", &self.exe);
        match &self.host {
            Host::Child { pid, profile, .. } => d.field("pid", pid).field("profile", profile),
            Host::Window { .. } => d.field("host", &"window"),
        };
        d.finish()
    }
}

/// A browser started on a pipe, before a protocol connection is made on it.
pub(crate) struct Started {
    pub exe: BrowserExe,
    pub profile: PathBuf,
    pub pid: u32,
    pub to_browser: std::fs::File,
    pub from_browser: std::fs::File,
    pub exited: watch::Receiver<bool>,
}

/// Starts a browser with a fresh profile under `opts.profile_root`: the switches of every start, then `extra`
/// (without `--headless=new` when `headless` is false), `preferences` written into the profile first. A browser of a kind
/// that `no_webrtc` names gets the extension of [`take_webrtc_out`].
pub(crate) fn start(opts: &LaunchOptions, extra: &[String], headless: bool, preferences: &str, no_webrtc: fn(BrowserKind) -> bool) -> Result<Started> {
    let exe = find_browser(opts.executable.as_deref())?;
    make_private_dir(&opts.profile_root)?;
    let profile = opts.profile_root.join(format!("{PROFILE_PREFIX}{}-{}", std::process::id(), PROFILE_SEQ.fetch_add(1, Ordering::Relaxed)));
    make_profile(&profile, preferences)?;
    // A browser the person sees (the local-browser mode) keeps the screen's own scale and window size: those two
    // switches exist for the headless picture.
    let mut args: Vec<String> = SWITCHES.iter().filter(|s| headless || !(**s == "--headless=new" || s.starts_with("--window-size="))).map(|s| s.to_string()).collect();
    args.extend(extra.iter().cloned());
    join_features(&mut args);
    if no_webrtc(exe.kind) {
        take_webrtc_out(&profile, &mut args)?;
    }
    args.push(format!("--user-data-dir={}", profile.display()));
    if headless {
        args.push(format!("--force-device-scale-factor={}", opts.device_scale));
    }
    args.push("about:blank".into());
    match spawn(&exe.path, &args) {
        Ok(s) => Ok(Started { exe, profile, pid: s.pid, to_browser: s.to_browser, from_browser: s.from_browser, exited: s.exited }),
        Err(e) => {
            let _ = remove_profile(&profile);
            Err(e)
        }
    }
}

/// The directory in a profile with the extension that takes WebRTC out of every page.
const NO_WEBRTC_DIR: &str = "partnerit-no-webrtc";
/// Before any script of every document: also the empty ones and those a page makes itself (`about:`, `data:`, `blob:`).
const NO_WEBRTC_MANIFEST: &str = r#"{"manifest_version":3,"name":"PartnerIT: no WebRTC","version":"1","content_scripts":[{"matches":["<all_urls>"],"match_about_blank":true,"match_origin_as_fallback":true,"all_frames":true,"run_at":"document_start","world":"MAIN","js":["off.js"]}]}"#;
const NO_WEBRTC_JS: &str = "for(const n of ['RTCPeerConnection','webkitRTCPeerConnection'])try{delete globalThis[n]}catch{}\n";

/// Gives the browser one extension, whose only content script removes `RTCPeerConnection` from every page (job-a9rl; why
/// is in `proxied.rs`, `takes_webrtc_out`), and lets no other extension in.
///
/// An extension and not `Page.addScriptToEvaluateOnNewDocument`: a tab that opens with an address requests its page before
/// the browser reports the tab, and `waitForDebuggerOnStart` does not hold it, so a script sent over the protocol races
/// with the page. Measured with Edge 159 on a busy computer: it came too late in 8 tabs of 50; the browser knows a content
/// script before the first page exists, and it was in time in 80 of 80. The protocol script is not kept beside it: it
/// would hide from the launch check that the extension did not load. A comma in the profile's path splits the switch's
/// value; the extension is then not loaded and the check refuses the session.
fn take_webrtc_out(profile: &Path, args: &mut Vec<String>) -> Result<()> {
    let dir = profile.join(NO_WEBRTC_DIR);
    let io = |e: std::io::Error| WebError::Io(format!("cannot write {}: {e}", dir.display()));
    std::fs::create_dir_all(&dir).map_err(io)?;
    std::fs::write(dir.join("manifest.json"), NO_WEBRTC_MANIFEST).map_err(io)?;
    std::fs::write(dir.join("off.js"), NO_WEBRTC_JS).map_err(io)?;
    args.retain(|a| a != "--disable-extensions");
    args.push(format!("--disable-extensions-except={}", dir.display()));
    args.push(format!("--load-extension={}", dir.display()));
    Ok(())
}

/// Chromium reads only the last `--disable-features`: the lists of all of them become one, in the place of the first.
fn join_features(args: &mut Vec<String>) {
    const SWITCH: &str = "--disable-features=";
    let all: Vec<String> = args.iter().filter_map(|a| a.strip_prefix(SWITCH)).map(str::to_owned).collect();
    let Some(first) = args.iter().position(|a| a.starts_with(SWITCH)) else { return };
    args.retain(|a| !a.starts_with(SWITCH));
    args.insert(first, format!("{SWITCH}{}", all.join(",")));
}

static PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

impl Browser {
    /// Starts the browser with a fresh profile and waits for its first answer.
    pub async fn launch(opts: &LaunchOptions) -> Result<(Browser, mpsc::Receiver<Event>)> {
        #[cfg(feature = "proxy")]
        let proxied = opts.proxied.is_some();
        #[cfg(not(feature = "proxy"))]
        let proxied = false;
        let st = if proxied {
            start(opts, &opts.extra_switches, true, &crate::proxied::local_preferences(), crate::proxied::takes_webrtc_out)?
        } else {
            start(opts, &opts.extra_switches, true, PREFERENCES, |_| false)?
        };
        let (conn, events) = Connection::new(st.to_browser, st.from_browser, opts.call_timeout);
        let host = Host::Child { pid: st.pid, profile: st.profile, exited: st.exited };
        let started = Browser::first_answer(Browser { conn, exe: st.exe, version: String::new(), user_agent: String::new(), host, closed: AtomicBool::new(false) }, events).await?;
        #[cfg(feature = "proxy")]
        if let Some(check) = &opts.proxied {
            return Browser::checked(started, check).await;
        }
        Ok(started)
    }

    /// Whether a browser behind a session proxy really keeps to it ([`crate::egress`]); it ends when it does not.
    #[cfg(feature = "proxy")]
    async fn checked((b, mut events): (Browser, mpsc::Receiver<Event>), check: &crate::egress::ProxyCheck) -> Result<(Browser, mpsc::Receiver<Event>)> {
        if let Err(why) = crate::egress::run(&*b.conn, check).await {
            tracing::warn!("the core's browser does not keep to its session's proxy, so the session is refused (a managed browser policy may set its proxy or WebRTC): {why}");
            b.close().await.ok();
            return Err(WebError::ProxyBypassed(why));
        }
        // What the check's own tabs made the browser say is not the session's.
        while events.try_recv().is_ok() {}
        Ok((b, events))
    }

    /// The browser of a session that runs on the operator's computer: the window started it and relays its protocol
    /// over `channel` (attached when this is called). `exe` is what the window reported of it.
    pub async fn in_window(channel: Arc<WindowChannel>, records: WindowRecords, exe: BrowserExe, call_timeout: Duration) -> Result<(Browser, mpsc::Receiver<Event>)> {
        let (conn, events) = Connection::over_window(channel.clone(), records, call_timeout);
        Browser::first_answer(Browser { conn, exe, version: String::new(), user_agent: String::new(), host: Host::Window { channel }, closed: AtomicBool::new(false) }, events).await
    }

    async fn first_answer(mut b: Browser, events: mpsc::Receiver<Event>) -> Result<(Browser, mpsc::Receiver<Event>)> {
        match b.conn.call_timeout("Browser.getVersion", json!({}), None, Duration::from_secs(20)).await {
            Ok(v) => {
                b.version = v["product"].as_str().unwrap_or_default().to_owned();
                b.user_agent = v["userAgent"].as_str().unwrap_or_default().to_owned();
            }
            Err(e) => {
                b.close().await.ok();
                return Err(WebError::LaunchFailed(format!("{} did not answer on its pipe: {e}", b.exe.path.display())));
            }
        }
        Ok((b, events))
    }

    /// Whether the browser runs on the operator's computer (the opt-in local-browser mode).
    pub fn in_window_host(&self) -> bool {
        matches!(self.host, Host::Window { .. })
    }

    /// The window's channel of a browser on the operator's computer.
    pub fn window_channel(&self) -> Option<&Arc<WindowChannel>> {
        match &self.host {
            Host::Window { channel } => Some(channel),
            Host::Child { .. } => None,
        }
    }

    pub fn executable(&self) -> &BrowserExe {
        &self.exe
    }
    /// The browser's product and version (`Chrome/…`, from `Browser.getVersion`).
    pub fn version(&self) -> &str {
        &self.version
    }
    /// The browser's own user agent.
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }
    /// The user agent the session's pages and requests carry instead of the browser's own, when they need one: see
    /// [`headful_user_agent`].
    pub fn user_agent_override(&self) -> Option<String> {
        headful_user_agent(&self.user_agent)
    }
    /// The process id of a browser this process started; 0 for one the window runs.
    pub fn pid(&self) -> u32 {
        match &self.host {
            Host::Child { pid, .. } => *pid,
            Host::Window { .. } => 0,
        }
    }
    /// The profile of a browser this process started; empty for one the window runs.
    pub fn profile_dir(&self) -> &Path {
        match &self.host {
            Host::Child { profile, .. } => profile,
            Host::Window { .. } => Path::new(""),
        }
    }
    pub fn connection(&self) -> &Arc<Connection> {
        &self.conn
    }
    /// Whether the browser's main process has exited.
    pub fn has_exited(&self) -> bool {
        match &self.host {
            Host::Child { exited, .. } => *exited.borrow(),
            Host::Window { channel } => channel.is_ended(),
        }
    }

    async fn wait_exit(&self, d: Duration) -> bool {
        let Host::Child { exited, .. } = &self.host else { return true };
        let mut rx = exited.clone();
        let r = tokio::time::timeout(d, rx.wait_for(|e| *e)).await;
        matches!(r, Ok(Ok(_)))
    }

    /// Ends the browser and removes its profile: `Browser.close`, a wait, then the pipe closed and the process group
    /// killed, then the profile removed with a retry. Safe to call twice.
    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if !self.conn.is_ended() {
            let _ = self.conn.call_timeout("Browser.close", json!({}), None, Duration::from_secs(2)).await;
        }
        let (pid, profile) = match &self.host {
            Host::Child { pid, profile, .. } => (*pid, profile.clone()),
            // The window ends its browser and removes its profile when the browser closes or the channel ends.
            Host::Window { channel } => {
                channel.end();
                self.conn.close_pipe();
                return Ok(());
            }
        };
        if !self.wait_exit(Duration::from_secs(3)).await {
            self.conn.close_pipe();
            kill_group(pid);
            self.wait_exit(Duration::from_secs(3)).await;
        }
        self.conn.close_pipe();
        // Helpers of the group that outlive the main process (none were seen in the spike) go too.
        kill_group(pid);
        tokio::task::spawn_blocking(move || remove_profile(&profile)).await.map_err(|e| WebError::Io(e.to_string()))?
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // Not closed by the owner: the pipe's end ends the browser; the profile is removed off this thread.
        self.conn.close_pipe();
        let (pid, profile) = match &self.host {
            Host::Child { pid, profile, .. } => (*pid, profile.clone()),
            Host::Window { channel } => {
                channel.end();
                return;
            }
        };
        kill_group(pid);
        let _ = std::thread::Builder::new().name("partnerit-web-cleanup".into()).spawn(move || {
            let _ = remove_profile(&profile);
        });
    }
}

fn make_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| WebError::Io(format!("cannot make {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn make_profile(profile: &Path, preferences: &str) -> Result<()> {
    let io = |e: std::io::Error| WebError::Io(format!("cannot make the profile {}: {e}", profile.display()));
    make_private_dir(&profile.join("Default"))?;
    std::fs::write(profile.join(OWNER_FILE), owner_stamp(std::process::id()).unwrap_or_default()).map_err(io)?;
    std::fs::write(profile.join("Default/Preferences"), preferences).map_err(io)?;
    if cfg!(windows) {
        std::fs::write(profile.join("Local State"), local_state(std::time::SystemTime::now())).map_err(io)?;
    }
    Ok(())
}

/// The browser's own state in a new profile on Windows: the answer to whether the account's Windows password is blank
/// (job-flal). A Chromium browser that does not find it there asks Windows by signing in with a blank password
/// (`LogonUser`), which fails for every account with a password: measured with Edge 159, one event 4625 (type 2, Advapi,
/// wrong password) half a second after each start with a new profile, and ten of them within ten minutes locked the
/// account. It asks again only when the password was changed after the time kept here, so "now" is enough for a
/// session. The answer matters only to the password manager, which is off in these profiles.
fn local_state(now: std::time::SystemTime) -> String {
    /// Chromium counts microseconds from 1601-01-01.
    const TO_1970_S: u64 = 11_644_473_600;
    let us = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() + u128::from(TO_1970_S) * 1_000_000;
    json!({"password_manager": {"os_password_blank": false, "os_password_last_changed": us.to_string()}}).to_string()
}

/// Removes a profile directory, retrying while the browser's helpers still write into it (spike 8.0 saw "directory
/// not empty" right after the main process ended).
pub(crate) fn remove_profile(profile: &Path) -> Result<()> {
    let mut last = None;
    for _ in 0..30 {
        match std::fs::remove_dir_all(profile) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(WebError::Io(format!("cannot remove the profile {}: {}", profile.display(), last.map(|e| e.to_string()).unwrap_or_default())))
}

/// What [`sweep`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Profiles of dead owners, removed.
    pub removed: Vec<PathBuf>,
    /// Profiles of owners still alive, kept.
    pub kept: Vec<PathBuf>,
    /// Profiles that could not be removed, with the reason.
    pub failed: Vec<(PathBuf, String)>,
}

/// Removes the session profiles under `root` whose owner process has died (the owner file names its pid and start
/// time, so a reused pid does not keep a profile). A profile without a readable owner file is removed when it is older
/// than a minute (an owner that died between making the directory and writing the file). Run at the application's
/// start, before the first session.
pub fn sweep(root: &Path) -> SweepReport {
    let mut report = SweepReport::default();
    let Ok(entries) = std::fs::read_dir(root) else { return report };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with(PROFILE_PREFIX) || !path.is_dir() {
            continue;
        }
        let alive = match std::fs::read_to_string(path.join(OWNER_FILE)) {
            Ok(stamp) => owner_alive(&stamp),
            Err(_) => {
                let age = e.metadata().and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).unwrap_or_default();
                age < Duration::from_secs(60)
            }
        };
        if alive {
            report.kept.push(path);
            continue;
        }
        match remove_profile(&path) {
            Ok(()) => report.removed.push(path),
            Err(err) => report.failed.push((path, err.to_string())),
        }
    }
    report
}

/// `<pid> <start time>` of a process (the start time from `/proc` on Linux, `proc_pidinfo` on macOS, `GetProcessTimes`
/// on Windows).
pub(crate) fn owner_stamp(pid: u32) -> Option<String> {
    Some(format!("{pid} {}", start_time(pid).unwrap_or_default()))
}

#[cfg(not(any(target_os = "macos", windows)))]
fn start_time(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 22 counts from the whole line; the name (field 2) may contain spaces, so count after its last ')'.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19).map(str::to_owned)
}

/// macOS has no `/proc` (a deliberate difference from the Linux path): the start time is the microseconds since the
/// epoch from `proc_pidinfo(PROC_PIDTBSDINFO)`. A stamp is only compared on the machine that wrote it.
#[cfg(target_os = "macos")]
fn start_time(pid: u32) -> Option<String> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: `info` is plain data, valid for the stated size; the call writes at most that many bytes.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    if n != size {
        return None;
    }
    Some((info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec).to_string())
}

#[cfg(windows)]
fn start_time(pid: u32) -> Option<String> {
    crate::win::start_time(pid)
}

/// Whether the owner named by a stamp still runs (the same pid with the same start time).
pub(crate) fn owner_alive(stamp: &str) -> bool {
    let mut it = stamp.split_whitespace();
    let Some(pid) = it.next().and_then(|p| p.parse::<u32>().ok()) else { return false };
    let recorded = it.next().unwrap_or_default();
    if !process_exists(pid) {
        return false;
    }
    match start_time(pid) {
        Some(now) if !recorded.is_empty() => now == recorded,
        _ => true,
    }
}

#[cfg(unix)]
fn process_exists(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else { return false };
    // Signal 0: only the check. EPERM means it exists under another user.
    unsafe { libc::kill(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

#[cfg(windows)]
fn process_exists(pid: u32) -> bool {
    crate::win::process_exists(pid)
}

#[cfg(unix)]
pub(crate) fn kill_group(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        if pid > 1 {
            // The browser leads its own process group (set in `spawn`).
            unsafe {
                libc::killpg(pid, libc::SIGKILL);
            }
        }
    }
}

/// Windows: the browser's job object (`win.rs`).
#[cfg(windows)]
pub(crate) fn kill_group(pid: u32) {
    crate::win::kill_group(pid)
}

#[cfg(unix)]
struct Spawned {
    pid: u32,
    to_browser: std::fs::File,
    from_browser: std::fs::File,
    exited: watch::Receiver<bool>,
}

#[cfg(unix)]
fn pipe_pair() -> Result<(std::os::fd::RawFd, std::os::fd::RawFd)> {
    // `std::io::pipe` makes both ends close-on-exec on every Unix (pipe2 where it exists, pipe + fcntl elsewhere, for
    // example on macOS, which has no `pipe2`): the parent's descriptors are not inherited; the child gets its two
    // ends through dup2 in `pre_exec`.
    use std::os::fd::IntoRawFd;
    let (r, w) = std::io::pipe().map_err(|e| WebError::LaunchFailed(format!("pipe: {e}")))?;
    Ok((r.into_raw_fd(), w.into_raw_fd()))
}

/// Starts the browser with the pipe on its descriptors 3 and 4.
///
/// The child is started and waited for by a thread of its own that lives exactly as long as the child: on Linux
/// `PR_SET_PDEATHSIG` fires when the *thread* that forked the child ends, not the process, so a fork from a short-lived
/// runtime thread (tokio's blocking pool ends idle threads) would kill the browser early.
#[cfg(unix)]
fn spawn(exe: &Path, args: &[String]) -> Result<Spawned> {
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let (to_browser_r, to_browser_w) = pipe_pair()?;
    let (from_browser_r, from_browser_w) = match pipe_pair() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(to_browser_r);
                libc::close(to_browser_w);
            }
            return Err(e);
        }
    };
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::null());
    match std::env::var_os("PARTNERIT_WEB_BROWSER_LOG").and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok()) {
        Some(f) => cmd.stderr(f),
        None => cmd.stderr(Stdio::null()),
    };
    let parent = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            // Its own process group, so `close` can end every helper with one signal.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Moved above 100 first: one of the pipe's descriptors may itself be 3 or 4.
            let a = libc::fcntl(to_browser_r, libc::F_DUPFD, 100);
            let b = libc::fcntl(from_browser_w, libc::F_DUPFD, 100);
            if a < 0 || b < 0 || libc::dup2(a, 3) < 0 || libc::dup2(b, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(a);
            libc::close(b);
            // Belt and braces: the browser ends when its pipe closes, which happens when this process dies for any
            // reason (measured). PDEATHSIG also covers a browser that would ignore the pipe.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
            }
            let _ = parent;
            Ok(())
        });
    }
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (exited_tx, exited_rx) = watch::channel(false);
    std::thread::Builder::new()
        .name("partnerit-web-browser".into())
        .spawn(move || {
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = started_tx.send(Err(e));
                    return;
                }
            };
            let _ = started_tx.send(Ok(child.id()));
            let _ = child.wait();
            exited_tx.send_replace(true);
        })
        .map_err(|e| WebError::LaunchFailed(e.to_string()))?;
    let started = started_rx.recv().map_err(|e| WebError::LaunchFailed(e.to_string()));
    unsafe {
        // The child's ends; the child has its own copies (or failed to start).
        libc::close(to_browser_r);
        libc::close(from_browser_w);
    }
    let pid = match started {
        Ok(Ok(pid)) => pid,
        Ok(Err(e)) => {
            unsafe {
                libc::close(to_browser_w);
                libc::close(from_browser_r);
            }
            return Err(WebError::LaunchFailed(format!("{}: {e}", exe.display())));
        }
        Err(e) => {
            unsafe {
                libc::close(to_browser_w);
                libc::close(from_browser_r);
            }
            return Err(e);
        }
    };
    Ok(Spawned {
        pid,
        to_browser: unsafe { std::fs::File::from_raw_fd(to_browser_w) },
        from_browser: unsafe { std::fs::File::from_raw_fd(from_browser_r) },
        exited: exited_rx,
    })
}

// Windows has no `pre_exec`, no `PR_SET_PDEATHSIG` and no process groups: the pipe's handles are passed with
// `--remote-debugging-io-pipes`, and a job object takes the place of the death signal and the process group
// (`win.rs`, job-k9mu).
#[cfg(windows)]
use crate::win::spawn;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_profile_answers_the_question_about_a_blank_password() {
        let v: serde_json::Value = serde_json::from_str(&local_state(std::time::UNIX_EPOCH + Duration::from_secs(1))).unwrap();
        // A 64-bit number is a text in the browser's files.
        assert_eq!(v, serde_json::json!({"password_manager": {"os_password_blank": false, "os_password_last_changed": "11644473601000000"}}));
        let d = tempfile::tempdir().unwrap();
        make_profile(&d.path().join("p"), PREFERENCES).unwrap();
        assert_eq!(d.path().join("p/Local State").exists(), cfg!(windows));
    }

    /// job-a9rl: the extension is there before the browser starts, it reaches every document, and no other one is let in.
    #[test]
    fn webrtc_is_taken_out_by_an_extension_of_the_profile() {
        let d = tempfile::tempdir().unwrap();
        let mut args: Vec<String> = SWITCHES.iter().map(|s| s.to_string()).collect();
        take_webrtc_out(d.path(), &mut args).unwrap();
        let dir = d.path().join(NO_WEBRTC_DIR);
        assert!(!args.iter().any(|a| a == "--disable-extensions"));
        assert!(args.contains(&format!("--load-extension={}", dir.display())) && args.contains(&format!("--disable-extensions-except={}", dir.display())));
        let m: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        let script = &m["content_scripts"][0];
        assert_eq!((&script["world"], &script["run_at"], &script["all_frames"]), (&json!("MAIN"), &json!("document_start"), &json!(true)));
        assert!(script["match_about_blank"] == true && script["match_origin_as_fallback"] == true && dir.join(script["js"][0].as_str().unwrap()).is_file());
        assert!(m["permissions"].is_null() && m["background"].is_null(), "it can do nothing else");
    }

    #[test]
    fn no_debugging_port_switch() {
        assert!(SWITCHES.contains(&"--remote-debugging-pipe"));
        assert!(!SWITCHES.iter().any(|s| s.starts_with("--remote-debugging-port") || s.contains("ignore-certificate-errors")));
        let p: serde_json::Value = serde_json::from_str(PREFERENCES).unwrap();
        assert_eq!(p["credentials_enable_service"], false);
        assert_eq!(p["profile"]["password_manager_enabled"], false);
        assert_eq!(p["signin"]["allowed_on_next_startup"], false);
        assert_eq!(p["search"]["suggest_enabled"], false);
        assert_eq!(p["net"]["network_prediction_options"], 2);
        assert_eq!(p["safebrowsing"]["enabled"], false);
    }

    /// Chromium reads only the last `--disable-features` and the last `--enable-features`: each must appear once.
    #[test]
    fn the_feature_switches_are_single() {
        assert_eq!(SWITCHES.iter().filter(|s| s.starts_with("--disable-features=")).count(), 1);
        assert_eq!(SWITCHES.iter().filter(|s| s.starts_with("--enable-features=")).count(), 1);
    }

    #[test]
    fn the_disabled_features_of_a_start_are_one_switch() {
        let mut a: Vec<String> = ["--x", "--disable-features=A,B", "--y", "--disable-features=C"].map(String::from).into();
        join_features(&mut a);
        assert_eq!(a, ["--x", "--disable-features=A,B,C", "--y"]);
        let mut none = vec!["--x".to_string()];
        join_features(&mut none);
        assert_eq!(none, ["--x"]);
    }

    #[test]
    fn headless_user_agent_reports_the_browser_with_a_window() {
        let headless = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36";
        assert_eq!(
            headful_user_agent(headless).as_deref(),
            Some("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")
        );
        // Edge keeps its own token after the Chrome one.
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0";
        assert!(headful_user_agent(edge).unwrap().contains(" Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0"));
        // A browser with a window (the local-browser mode) is left alone.
        assert_eq!(headful_user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"), None);
        assert_eq!(headful_user_agent(""), None);
    }

    #[test]
    fn configured_path_must_exist() {
        assert!(matches!(find_browser(Some(Path::new("/nonexistent/chromium"))), Err(WebError::NoBrowser(_))));
        assert_eq!(kind_of(Path::new("/usr/bin/microsoft-edge-stable")), BrowserKind::Edge);
        assert_eq!(kind_of(Path::new("/usr/bin/google-chrome")), BrowserKind::Chrome);
        assert_eq!(kind_of(Path::new("/opt/x/chromium")), BrowserKind::Chromium);
    }

    /// Windows: Edge, installed with the system in its program folder and not on `PATH`, is found as an Edge browser
    /// (Chrome, when it is installed too, comes first).
    #[cfg(windows)]
    #[test]
    fn edge_in_its_program_folder_is_found() {
        let Some((edge, _)) = known_paths().into_iter().find(|(p, k)| *k == BrowserKind::Edge && p.is_file()) else {
            eprintln!("SKIP: Edge is not installed");
            return;
        };
        let found = find_browser(None).unwrap();
        assert!(found.kind == BrowserKind::Chrome || found == BrowserExe { path: edge.clone(), kind: BrowserKind::Edge }, "{found:?}, Edge at {}", edge.display());
        assert_eq!(kind_of(&edge), BrowserKind::Edge);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sweep_removes_profiles_of_dead_owners_only() {
        let root = tempfile::tempdir().unwrap();
        // Alive: this process.
        let mine = root.path().join(format!("{PROFILE_PREFIX}mine"));
        std::fs::create_dir_all(mine.join("Default")).unwrap();
        std::fs::write(mine.join(OWNER_FILE), owner_stamp(std::process::id()).unwrap()).unwrap();
        // Dead: a child that has exited.
        let mut c = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = c.id();
        c.wait().unwrap();
        let dead = root.path().join(format!("{PROFILE_PREFIX}dead"));
        std::fs::create_dir_all(dead.join("Default/Cache")).unwrap();
        std::fs::write(dead.join("Default/Cache/x"), b"x").unwrap();
        std::fs::write(dead.join(OWNER_FILE), format!("{dead_pid} 1")).unwrap();
        // Reused pid: this process's pid with another start time.
        let reused = root.path().join(format!("{PROFILE_PREFIX}reused"));
        std::fs::create_dir_all(&reused).unwrap();
        std::fs::write(reused.join(OWNER_FILE), format!("{} 1", std::process::id())).unwrap();
        // Young profile without an owner file: kept for now.
        let young = root.path().join(format!("{PROFILE_PREFIX}young"));
        std::fs::create_dir_all(&young).unwrap();
        // Not a profile: never touched.
        let other = root.path().join("something-else");
        std::fs::create_dir_all(&other).unwrap();

        let r = sweep(root.path());
        let mut removed = r.removed.clone();
        removed.sort();
        let mut want = vec![dead.clone(), reused.clone()];
        want.sort();
        assert_eq!(removed, want);
        assert!(mine.exists() && young.exists() && other.exists());
        assert!(!dead.exists() && !reused.exists());
        assert!(r.failed.is_empty());
        assert!(sweep(&root.path().join("missing")).removed.is_empty());
    }
}
