//! The core's side of the opt-in local-browser mode: the browsers of web sessions that run on the operator's computer
//! (plan: "Where the browser of a web session runs"). The core stays the DevTools client and the tools stay the guarded
//! `tmux_web_*`; only the browser's process is the window's.
//!
//! - **Placement** ([`placement`]): the core's computer unless the session asks for `local` or the core's setting
//!   `web_local` (`PARTNERIT_CORE_WEB_LOCAL`) is on; an explicit `core` wins over the setting. A `local` session that
//!   cannot run there is refused, never moved to the core's computer.
//! - **Starting** ([`LocalBrowsers::launch`]): with no window attached the open is refused at once
//!   (`web_window_detached`). Otherwise the core asks the window's own question `web_browser {session, token}` and waits
//!   for the window's DevTools stream (`relay.open {target: "cdp", session, token, browser}`), at most
//!   [`START_LIMIT`].
//! - **The link breaks**: the session's channel is detached (calls refused at once with `web_window_detached`, the
//!   session stays). The window keeps the browser and opens the stream again on its next link
//!   ([`LocalBrowsers::plug`]). A link that attaches and does not bring a session's stream back within [`GRACE`] (another
//!   window, or the window was closed) ends that session.

use partnerit_web::{Browser, BrowserExe, BrowserKind, WebError, WindowChannel};
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// The longest wait for the window to start a browser and open its stream.
pub const START_LIMIT: Duration = Duration::from_secs(30);
/// How long a link that attached has to bring back the streams of the sessions it holds.
pub const GRACE: Duration = Duration::from_secs(15);

/// Where a session's browser runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// On the core's computer, shown through the window's view (the default, always).
    Core,
    /// On the operator's computer, every connection through the core (opt-in).
    Local,
}

impl Placement {
    pub fn as_str(self) -> &'static str {
        match self {
            Placement::Core => "core",
            Placement::Local => "local",
        }
    }
}

/// The placement of a new session: the tool's `placement` (`core` or `local`) when given, else the core's setting
/// `web_local`. `Err` names a value that is neither.
pub fn placement(requested: Option<&str>, core_web_local: bool) -> Result<Placement, String> {
    match requested.map(str::trim) {
        Some("core") => Ok(Placement::Core),
        Some("local") => Ok(Placement::Local),
        Some(other) => Err(other.to_string()),
        None if core_web_local => Ok(Placement::Local),
        None => Ok(Placement::Core),
    }
}

/// The core's way to the attached window (the core program implements it on the link).
pub trait WindowLink: Send + Sync {
    /// Whether a window is attached now.
    fn attached(&self) -> bool;
    /// Asks the window's own question `web_browser` with `payload`; the window's choice, or `None` when no window is
    /// attached or the link ended first.
    fn ask_browser(&self, payload: Value) -> Pin<Box<dyn Future<Output = Option<String>> + Send>>;
}

/// The window's question that asks it to start a session's browser.
pub const BROWSER_QUESTION: &str = "web_browser";

struct Entry {
    session: String,
    channel: Weak<WindowChannel>,
    /// The first stream: the launch waits for it (with the browser's kind).
    first: Option<oneshot::Sender<BrowserKind>>,
}

/// The browsers of the core's local sessions, by token.
#[derive(Default)]
pub struct LocalBrowsers {
    link: OnceLock<Arc<dyn WindowLink>>,
    entries: Mutex<HashMap<String, Entry>>,
    next: std::sync::atomic::AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn kind_of(name: &str) -> BrowserKind {
    match name {
        "chromium" => BrowserKind::Chromium,
        "chrome" => BrowserKind::Chrome,
        "edge" => BrowserKind::Edge,
        _ => BrowserKind::Other,
    }
}

/// A stream the core accepted: its channel, generation and the records to write to it.
pub struct Plugged {
    pub channel: Arc<WindowChannel>,
    pub generation: u64,
    pub out: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl LocalBrowsers {
    /// Connects the window link; without it every local open is refused (`web_window_detached`).
    pub fn set_link(&self, link: Arc<dyn WindowLink>) -> bool {
        self.link.set(link).is_ok()
    }

    /// Whether a window is attached.
    pub fn attached(&self) -> bool {
        self.link.get().is_some_and(|l| l.attached())
    }

    /// Starts the browser of session `session` on the operator's computer and connects to it. Returns the browser,
    /// its events and the token that names its streams.
    pub async fn launch(&self, session: &str, call_timeout: Duration) -> Result<(Browser, mpsc::Receiver<partnerit_web::cdp::Event>, String), WebError> {
        let Some(link) = self.link.get().filter(|l| l.attached()).cloned() else { return Err(WebError::WindowDetached) };
        let n = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let token = format!("w{n}-{nanos:x}");
        let (channel, records) = WindowChannel::new();
        let (tx, rx) = oneshot::channel();
        lock(&self.entries).insert(token.clone(), Entry { session: session.to_string(), channel: Arc::downgrade(&channel), first: Some(tx) });
        let asked = link.ask_browser(serde_json::json!({"session": session, "token": token}));
        let outcome = tokio::time::timeout(START_LIMIT, async {
            tokio::pin!(asked);
            tokio::pin!(rx);
            tokio::select! {
                kind = &mut rx => kind.map_err(|_| WebError::LaunchFailed("the window's stream did not open".into())),
                choice = &mut asked => match choice.as_deref() {
                    // The answer may come just before the stream it announces.
                    Some("opened") => rx.await.map_err(|_| WebError::LaunchFailed("the window's stream did not open".into())),
                    None => Err(WebError::WindowDetached),
                    Some("no_browser") => Err(WebError::NoBrowser("on the operator's computer".into())),
                    Some("proxy_bypassed") => Err(WebError::ProxyBypassed("a policy of that browser may set its proxy or WebRTC".into())),
                    Some("unsupported_platform") => Err(WebError::UnsupportedPlatform),
                    Some(other) => Err(WebError::LaunchFailed(format!("the window answered {other}"))),
                },
            }
        })
        .await
        .unwrap_or_else(|_| Err(WebError::LaunchFailed("the window did not start the browser in time".into())));
        let kind = match outcome {
            Ok(k) => k,
            Err(e) => {
                lock(&self.entries).remove(&token);
                channel.end();
                return Err(e);
            }
        };
        let exe = BrowserExe { path: PathBuf::new(), kind };
        match Browser::in_window(channel.clone(), records, exe, call_timeout).await {
            Ok((b, events)) => Ok((b, events, token)),
            Err(e) => {
                lock(&self.entries).remove(&token);
                Err(e)
            }
        }
    }

    /// A DevTools stream of the window arrived (`relay.open {target: "cdp", session, token, browser}`): the first one of
    /// a launch, or one that brings a detached session back. `Err` with the reason when no such session waits for it.
    pub fn plug(&self, session: &str, token: &str, browser: &str) -> Result<Plugged, &'static str> {
        let mut entries = lock(&self.entries);
        let Some(e) = entries.get_mut(token) else { return Err("no local web session has this token") };
        if e.session != session {
            return Err("the session does not match its token");
        }
        let Some(channel) = e.channel.upgrade().filter(|c| !c.is_ended()) else {
            entries.remove(token);
            return Err("the local web session has ended");
        };
        let (generation, out) = channel.attach().ok_or("the local web session has ended")?;
        if let Some(first) = e.first.take() {
            let _ = first.send(kind_of(browser));
        }
        Ok(Plugged { channel, generation, out })
    }

    /// A window's link attached: the sessions whose stream it does not bring back within [`GRACE`] end.
    pub fn link_attached(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(GRACE).await;
            let Some(me) = me.upgrade() else { return };
            let gone: Vec<Arc<WindowChannel>> = {
                let mut entries = lock(&me.entries);
                entries.retain(|_, e| e.channel.strong_count() > 0);
                entries.values().filter(|e| e.first.is_none()).filter_map(|e| e.channel.upgrade()).filter(|c| !c.is_attached() && !c.is_ended()).collect()
            };
            for c in gone {
                c.end();
            }
        });
    }

    /// The session ended: its token is forgotten.
    pub fn forget(&self, token: &str) {
        lock(&self.entries).remove(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_is_the_core_unless_asked() {
        assert_eq!(placement(None, false), Ok(Placement::Core));
        assert_eq!(placement(None, true), Ok(Placement::Local));
        assert_eq!(placement(Some("local"), false), Ok(Placement::Local));
        assert_eq!(placement(Some("core"), true), Ok(Placement::Core), "an explicit core wins over the setting");
        assert_eq!(placement(Some("jumphost"), false), Err("jumphost".into()));
    }

    struct NoWindow;
    impl WindowLink for NoWindow {
        fn attached(&self) -> bool {
            false
        }
        fn ask_browser(&self, _: Value) -> Pin<Box<dyn Future<Output = Option<String>> + Send>> {
            Box::pin(async { None })
        }
    }

    #[tokio::test]
    async fn without_a_window_a_local_open_is_refused_at_once() {
        let l = LocalBrowsers::default();
        assert!(matches!(l.launch("ai-web-x", Duration::from_secs(1)).await, Err(WebError::WindowDetached)), "no link set");
        l.set_link(Arc::new(NoWindow));
        let t = std::time::Instant::now();
        assert!(matches!(l.launch("ai-web-x", Duration::from_secs(1)).await, Err(WebError::WindowDetached)));
        assert!(t.elapsed() < Duration::from_secs(1), "at once");
        assert_eq!(l.plug("ai-web-x", "w1-0", "chromium").err(), Some("no local web session has this token"));
    }
}
