//! The login view: where the person signs in on the server's own page (`docs/PLAN.md`, "Login and single sign-on",
//! steps 1 to 3; spike 9.0b).
//!
//! 1. The window asks its core for a login (`auth.begin`). The core is the OAuth client: it answers with the
//!    authorization request (PKCE, `state`, a loopback redirect nothing serves).
//! 2. The window adds its public key to that request (`window_key`, replacing any the core put there; the server binds
//!    the key to the user at this login) and shows it in the login view: a separate window with no capability (so no
//!    Tauri command is allowed in it), `incognito` (its own ephemeral web context: no cookie or storage outlives it, and
//!    the proxy does not touch the main view), and `proxy_url` to a [`RelayProxy`] whose only way out is
//!    `relay.open {"target":"server"}` on the core's link. TLS runs from the view to the server; the core sees ciphertext.
//!    The core's request has to be the server's login address in the form a core makes it, for a device that is no other
//!    core's (`logins.rs`).
//! 3. The navigation handler is the only judge of where the view goes: the server's own pages (none that names another
//!    device or another window key than this login's), `about:`, and the
//!    loopback redirect, which is caught, never loaded, and handed to the core (`auth.complete`). Everything else is
//!    refused.
//!
//! On Windows the view also gets a data directory of its own (WebView2 keeps one browser environment per directory, and
//! the proxy is an argument of that environment), removed after the view is gone.
//!
//! The view needs no command and gets none. Two controls refuse them, each on its own: the view's label is in no
//! capability file (`capabilities/`; the commands of the window and of the core are declared there as the permission
//! `page-commands`, `build.rs`), and no `remote.urls` names the server; and the window's command handler refuses every
//! webview that is not one of the application's own pages (`caller.rs`). The bridge object exists in the view. One script is injected, [`NO_BROWSER_KEYS`]; a test build
//! (`ui-selftest`) adds the one that fills in the server's page (`selftest_tools.rs`).

use crate::log_file::window_log;
use crate::core_link::{CoreLink, PageError};
use partnerit_link::{ProxyDecision, ProxyLog, ProxyTexts, RelayProxy};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, Manager as _, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

/// The texts of the proxy's `403` and `502` pages, in the window's language (the operating system's).
fn proxy_texts() -> ProxyTexts {
    let locale = partnerit_i18n::detect();
    let t = |key: &str| partnerit_i18n::t(locale, key).to_string();
    ProxyTexts {
        lang: locale.as_tag().to_string(),
        forbidden_title: t("login.proxy.forbidden.title"),
        forbidden_body: t("login.proxy.forbidden.body"),
        bad_gateway_title: t("login.proxy.bad_gateway.title"),
        bad_gateway_body: t("login.proxy.bad_gateway.body"),
    }
}

/// The login view's window label. No capability names it.
pub const LABEL: &str = "login";

/// Keeps the WebView's own menu (Back, Forward, Stop, Reload) and the keys and mouse buttons that do the same out of the view, as
/// `ui/src/webview-defaults.ts` does in the application's pages: a reload or a step back would break the login that was begun.
/// A field keeps the menu, for pasting. It reads nothing and calls nothing.
pub(crate) const NO_BROWSER_KEYS: &str = r#"(() => {
  const field = (e) => e.target instanceof Element && e.target.closest('textarea, input:not([type=button], [type=checkbox], [type=radio], [type=submit], [type=reset])')
  const mac = /Mac/.test(navigator.platform)
  addEventListener('contextmenu', (e) => { if (!field(e)) e.preventDefault() })
  addEventListener('keydown', (e) => {
    const reload = e.key === 'F5' || (e.code === 'KeyR' && !e.altKey && (mac ? e.metaKey : e.ctrlKey))
    const step = /^Browser(Back|Forward|Refresh|Stop|Home)$/.test(e.key) || (mac ? e.metaKey && /^Bracket(Left|Right)$/.test(e.code) : e.altKey && !e.ctrlKey && /^Arrow(Left|Right)$/.test(e.key))
    if (reload || step) e.preventDefault()
  }, true)
  for (const type of ['mousedown', 'mouseup', 'auxclick']) addEventListener(type, (e) => { if (e.button === 3 || e.button === 4) e.preventDefault() }, true)
})()"#;

/// How a login in the view ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The core completed the login: its status, and the device the login page was opened for.
    Completed { status: Value, device: String },
    /// The core refused the callback or could not complete the login: the core's error code.
    Failed(String),
    /// The person closed the view or pressed Cancel.
    Cancelled,
}

/// Where the view may go.
#[derive(Debug, PartialEq, Eq)]
enum Navigation {
    Allow,
    /// The loopback redirect of the login: handed to the core, never loaded.
    Callback,
    Refuse,
}

/// The parts of the authorization request the view is judged by.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// The server's scheme and `host:port` (lower case).
    scheme: String,
    authority: String,
    /// The redirect's port and path.
    redirect_port: u16,
    redirect_path: String,
    /// The core's device (`client_id`) and the window's key: what every page of this login is for.
    device: String,
    window_key: String,
}

/// The path of the server's login address, after the server's own.
const AUTHORIZE: &str = "/api/auth/oauth2/authorize";

/// The parameters of a core's authorization request (`AuthManager::begin`), each exactly once.
const PARAMETERS: [&str; 8] = ["response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource"];

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// `host:port` of a URL, lower case, the port the scheme's default when it has none.
pub fn authority_of(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(format!("{}:{}", host, url.port_or_known_default()?).to_ascii_lowercase())
}

fn judge(target: &Target, url: &Url) -> Navigation {
    if url.scheme() == "about" {
        return Navigation::Allow;
    }
    let host = url.host_str().unwrap_or_default();
    if url.scheme() == "http" && is_loopback(host) && url.port_or_known_default() == Some(target.redirect_port) && url.path() == target.redirect_path {
        return Navigation::Callback;
    }
    if url.scheme() != target.scheme || authority_of(url).as_deref() != Some(target.authority.as_str()) {
        return Navigation::Refuse;
    }
    // Wherever the server's pages lead, the login stays the one that was begun: this device, this window's key.
    let another = |name: &str, own: &str| url.query_pairs().any(|(k, v)| k == name && v != own);
    if another("client_id", &target.device) || another("window_key", &target.window_key) {
        return Navigation::Refuse;
    }
    Navigation::Allow
}

/// The authorization request the view is shown: the core's request with the window's key in place of any `window_key`
/// the core put there. It is the login address of the server the core relays to and nothing else of that server, with
/// the parameters of a login once each, and it redirects to a loopback address.
fn prepare(core_url: &str, server: &Url, window_key: &str) -> Result<(Url, Target), PageError> {
    let mismatch = || PageError::new("login_request_invalid");
    let url = Url::parse(core_url).map_err(|_| mismatch())?;
    let authority = authority_of(server).ok_or_else(mismatch)?;
    if url.scheme() != server.scheme() || authority_of(&url).as_deref() != Some(authority.as_str()) {
        return Err(mismatch());
    }
    if url.path() != format!("{}{AUTHORIZE}", server.path().trim_end_matches('/')) || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(mismatch());
    }
    let kept: Vec<(String, String)> = url.query_pairs().filter(|(k, _)| k != "window_key").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let mut names: Vec<&str> = kept.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    let mut expected = PARAMETERS;
    expected.sort_unstable();
    if names != expected {
        return Err(mismatch());
    }
    let value = |name: &str| kept.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or_default();
    let device = value("client_id").to_string();
    if device.is_empty() || value("response_type") != "code" || value("code_challenge_method") != "S256" {
        return Err(mismatch());
    }
    let redirect = Url::parse(value("redirect_uri")).map_err(|_| mismatch())?;
    if redirect.scheme() != "http" || !redirect.host_str().is_some_and(is_loopback) {
        return Err(mismatch());
    }
    let redirect_port = redirect.port_or_known_default().ok_or_else(mismatch)?;
    let mut shown = url.clone();
    shown.query_pairs_mut().clear().extend_pairs(&kept).append_pair("window_key", window_key);
    Ok((shown, Target { scheme: server.scheme().to_string(), authority, redirect_port, redirect_path: redirect.path().to_string(), device, window_key: window_key.to_string() }))
}

struct Open {
    generation: u64,
    window: WebviewWindow,
    /// Ends with the view: dropping it stops the proxy and every relay it carries.
    _proxy: RelayProxy,
    #[cfg(windows)]
    dir: std::path::PathBuf,
}

/// The window's login view (at most one at a time).
pub struct LoginView {
    open: Mutex<Option<Open>>,
    generation: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Called once per login with how it ended.
pub type OnEnd = Arc<dyn Fn(Outcome) + Send + Sync>;

/// Whether the login page may be opened for the device a core names (`logins::Logins::login_allowed`).
pub type DeviceCheck<'a> = &'a (dyn Fn(&str) -> Result<(), PageError> + Send + Sync);

impl LoginView {
    pub fn new() -> Arc<LoginView> {
        Arc::new(LoginView { open: Mutex::new(None), generation: AtomicU64::new(0) })
    }

    /// Whether a login view is open.
    pub fn is_open(&self) -> bool {
        lock(&self.open).is_some()
    }

    /// Begins a login with the core and shows it in a new login view; `on_end` hears how it ended. An open view is
    /// brought to the front instead. `device`: refuses the login of a device that is not this core's.
    pub async fn begin(self: &Arc<Self>, app: &AppHandle, link: &Arc<CoreLink>, server: &str, device: DeviceCheck<'_>, on_end: OnEnd) -> Result<(), PageError> {
        if let Some(open) = lock(&self.open).as_ref() {
            let _ = open.window.set_focus();
            return Ok(());
        }
        let server = Url::parse(server).map_err(|_| PageError::new("server_url_invalid"))?;
        let begun = link.call_json("auth.begin", Value::Null).await?;
        let core_url = begun.get("url").and_then(Value::as_str).ok_or_else(|| PageError::new("login_request_invalid"))?;
        let (shown, target) = prepare(core_url, &server, &link.shared().window_key_text())?;
        device(&target.device)?;

        let log: ProxyLog = Arc::new(|d: &ProxyDecision| match d {
            ProxyDecision::Allowed { method, authority } => window_log!("login view proxy: {} {} relayed through the core", short(method), short(authority)),
            ProxyDecision::Refused { method, authority } => window_log!("login view proxy: {} {} refused", short(method), short(authority)),
            ProxyDecision::RelayFailed { authority, code } => window_log!("login view proxy: the core did not open the relay to {} ({code})", short(authority)),
        });
        let proxy = RelayProxy::start(link.link_end()?, &target.authority, log, proxy_texts()).await.map_err(|e| PageError { code: "login_view_failed".into(), data: json!({ "detail": e.to_string() }) })?;
        let proxy_url = Url::parse(&proxy.url()).expect("the proxy's address is a URL");

        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let (callbacks_tx, mut callbacks) = tokio::sync::mpsc::unbounded_channel::<String>();
        let judged = target.clone();
        let handler = move |url: &Url| -> bool {
            match judge(&judged, url) {
                Navigation::Allow => true,
                Navigation::Callback => {
                    let _ = callbacks_tx.send(url.to_string());
                    false
                }
                Navigation::Refuse => {
                    window_log!("the login view was kept from going to {}://{}", url.scheme(), url.host_str().unwrap_or_default());
                    false
                }
            }
        };

        // Presentation: a title of its own in the system language, so the view is told from the main window in the
        // window list; a height that fits a 768-pixel screen with its panels; the keyboard at once; and the main window
        // as its parent, so the view stays in front of it and the window manager treats it as the application's dialog.
        let title = partnerit_i18n::t(partnerit_i18n::detect(), "login.view.title");
        let builder = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::External(shown))
            .title(title)
            .inner_size(520.0, 680.0)
            .min_inner_size(360.0, 440.0)
            .center()
            .focused(true)
            .incognito(true)
            .proxy_url(proxy_url)
            .initialization_script(NO_BROWSER_KEYS)
            .on_navigation(handler)
            .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny);
        let builder = match app.get_webview_window("main") {
            Some(main) => builder.parent(&main).map_err(|e| PageError { code: "login_view_failed".into(), data: json!({ "detail": e.to_string() }) })?,
            None => builder,
        };
        #[cfg(windows)]
        let dir = std::env::temp_dir().join(format!("partnerit-login-view-{}-{generation}", std::process::id()));
        // WebView2: an own data directory (one browser environment per directory, and the proxy is its argument).
        // Chromium sends loopback destinations past any proxy unless told otherwise; the arguments replace the ones wry
        // composes, so they repeat its defaults and the proxy (spike 9.0b, finding 3). Not run on Windows yet.
        #[cfg(windows)]
        let builder = builder.data_directory(dir.clone()).additional_browser_args(&format!(
            "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --proxy-server={} --proxy-bypass-list=<-loopback>",
            proxy.url()
        ));
        // The test build fills in the server's page with the test account (selftest_tools.rs).
        #[cfg(feature = "ui-selftest")]
        let builder = crate::selftest_tools::login_view_builder(builder);
        let window = builder.build().map_err(|e| PageError { code: "login_view_failed".into(), data: json!({ "detail": e.to_string() }) })?;
        #[cfg(feature = "ui-selftest")]
        crate::selftest_tools::login_view_opened(&window);

        // The person closes the view: the login is cancelled.
        let me = Arc::downgrade(self);
        let closed = on_end.clone();
        window.on_window_event(move |event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                if let Some(me) = me.upgrade() {
                    if me.end(generation, false) {
                        closed(Outcome::Cancelled);
                    }
                }
            }
        });
        *lock(&self.open) = Some(Open {
            generation,
            window,
            _proxy: proxy,
            #[cfg(windows)]
            dir,
        });

        // The redirect: handed to the core; a callback of another login leaves the view open.
        let me = Arc::downgrade(self);
        let link = link.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(callback) = callbacks.recv().await {
                // The test build may hold the redirect before it goes to the core (selftest_tools.rs).
                #[cfg(feature = "ui-selftest")]
                crate::selftest_tools::hold_before_complete(&link).await;
                let outcome = link.call_json("auth.complete", json!({ "callback": callback })).await;
                let Some(me) = me.upgrade() else { return };
                let outcome = match outcome {
                    Ok(status) => Outcome::Completed { status, device: target.device.clone() },
                    Err(e) if e.code == "not_this_login" => continue,
                    Err(e) => Outcome::Failed(e.code),
                };
                if me.end(generation, true) {
                    on_end(outcome);
                }
                return;
            }
        });
        Ok(())
    }

    /// Ends the view of `generation` (`destroy`: its window too; not when the window is going already); false when it
    /// is gone already (another path ended it).
    fn end(&self, generation: u64, destroy: bool) -> bool {
        let gone = {
            let mut open = lock(&self.open);
            if !open.as_ref().is_some_and(|o| o.generation == generation) {
                return false;
            }
            open.take().expect("checked")
        };
        Self::dispose(gone, destroy);
        true
    }

    /// Closes the open view, if any (Cancel, the logout, a change of the server); true when one was open.
    pub fn cancel(&self) -> bool {
        let gone = lock(&self.open).take();
        match gone {
            Some(open) => {
                Self::dispose(open, true);
                true
            }
            None => false,
        }
    }

    /// Ends a view: its window (unless it is gone already), its proxy and, on Windows, its data directory.
    fn dispose(open: Open, destroy: bool) {
        if destroy {
            let _ = open.window.destroy();
        }
        #[cfg(windows)]
        remove_data_directory(open.dir.clone());
        drop(open);
    }
}

/// Removes the data directory of a view that has gone (also `entra_view.rs`).
#[cfg(windows)]
pub(crate) fn remove_data_directory(dir: std::path::PathBuf) {
    // The browser processes leave a moment after the view; the directory goes once they have.
    std::thread::spawn(move || {
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
                return;
            }
        }
        window_log!("the data directory of a sign-in view could not be removed: {}", dir.display());
    });
}

/// A method or an authority as the log keeps it: a page of the login view can ask the proxy for anything, so no user
/// part and at most 200 characters.
fn short(asked: &str) -> String {
    asked.rsplit('@').next().unwrap_or_default().chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn core_url(extra: &str) -> String {
        format!("https://Server.example:8443/api/auth/oauth2/authorize?response_type=code&client_id=dev1&redirect_uri=http%3A%2F%2F127.0.0.1%3A41234%2Fcallback&scope=openid+offline_access&state=s1&code_challenge=c1&code_challenge_method=S256&resource=urn%3Afake{extra}")
    }

    #[test]
    fn the_window_key_replaces_any_the_core_put_in_the_request() {
        let server = Url::parse("https://server.example:8443").unwrap();
        let (shown, target) = prepare(&core_url("&window_key=core-made&window_key=again"), &server, KEY).unwrap();
        let keys: Vec<String> = shown.query_pairs().filter(|(k, _)| k == "window_key").map(|(_, v)| v.into_owned()).collect();
        assert_eq!(keys, [KEY]);
        for name in PARAMETERS {
            assert!(shown.query_pairs().any(|(k, _)| k == name), "{name} kept");
        }
        assert_eq!(target, Target { scheme: "https".into(), authority: "server.example:8443".into(), redirect_port: 41234, redirect_path: "/callback".into(), device: "dev1".into(), window_key: KEY.into() });
    }

    #[test]
    fn a_request_to_another_server_or_with_another_redirect_is_refused() {
        let server = Url::parse("https://server.example:8443").unwrap();
        assert!(prepare(&core_url("").replace("Server.example", "other.example"), &server, KEY).is_err());
        assert!(prepare(&core_url("").replace("8443", "9443"), &server, KEY).is_err());
        assert!(prepare(&core_url("").replace("https:", "http:"), &server, KEY).is_err());
        assert!(prepare(&core_url("").replace("127.0.0.1", "evil.example"), &server, KEY).is_err());
        assert!(prepare(&core_url("").replace("redirect_uri", "other"), &server, KEY).is_err());
        assert!(prepare("not a url", &server, KEY).is_err());
    }

    /// Only the login address, in the form a core makes it: another page of the server could lead on to a login that is
    /// not the one the window checked.
    #[test]
    fn another_page_of_the_server_or_another_form_of_the_request_is_refused() {
        let server = Url::parse("https://server.example:8443").unwrap();
        let ok = core_url("");
        assert!(prepare(&ok, &server, KEY).is_ok());
        for (from, to) in [
            ("/api/auth/oauth2/authorize", "/api/auth/other/x"),
            ("/api/auth/oauth2/authorize", "/api/auth/oauth2/authorize/"),
            ("/api/auth/oauth2/authorize", "/x/api/auth/oauth2/authorize"),
            ("client_id=dev1", "client_id="),
            ("client_id=dev1", "client_id=dev1&client_id=dev2"),
            ("client_id=dev1&", ""),
            ("&state=s1", ""),
            ("response_type=code", "response_type=token"),
            ("method=S256", "method=plain"),
            ("https://", "https://someone@"),
        ] {
            assert!(ok.contains(from), "{from}");
            assert_eq!(prepare(&ok.replacen(from, to, 1), &server, KEY).unwrap_err().code, "login_request_invalid", "{to}");
        }
        for extra in ["&callbackURL=%2Fx", "&prompt=none", "#x"] {
            assert!(prepare(&core_url(extra), &server, KEY).is_err(), "{extra}");
        }
        // A server below a path has its login address there.
        let below = Url::parse("https://server.example:8443/pit/").unwrap();
        assert!(prepare(&ok, &below, KEY).is_err());
        assert!(prepare(&ok.replacen("/api/", "/pit/api/", 1), &below, KEY).is_ok());
    }

    #[test]
    fn the_view_stays_with_the_device_and_the_key_the_login_began_with() {
        let server = Url::parse("https://server.example:8443").unwrap();
        let (shown, t) = prepare(&core_url(""), &server, KEY).unwrap();
        let j = |u: &str| judge(&t, &Url::parse(u).unwrap());
        assert_eq!(j(shown.as_str()), Navigation::Allow);
        assert_eq!(j(&format!("https://server.example:8443/login?client_id=dev1&window_key={KEY}&sig=x")), Navigation::Allow);
        assert_eq!(j("https://server.example:8443/login"), Navigation::Allow);
        for other in ["window_key=other", "client_id=dev2", &format!("window_key={KEY}&window_key=other"), "window%5Fkey=other"] {
            assert_eq!(j(&format!("https://server.example:8443/api/auth/oauth2/authorize?{other}")), Navigation::Refuse, "{other}");
            assert_eq!(j(&format!("https://server.example:8443/login?{other}")), Navigation::Refuse, "{other}");
        }
    }

    #[test]
    fn the_view_goes_to_the_server_and_hands_the_redirect_over() {
        let t = Target { scheme: "https".into(), authority: "server.example:443".into(), redirect_port: 41234, redirect_path: "/callback".into(), device: "dev1".into(), window_key: KEY.into() };
        let j = |u: &str| judge(&t, &Url::parse(u).unwrap());
        assert_eq!(j("https://server.example/login?x=1"), Navigation::Allow);
        assert_eq!(j("https://SERVER.example:443/a"), Navigation::Allow);
        assert_eq!(j("about:blank"), Navigation::Allow);
        assert_eq!(j("http://127.0.0.1:41234/callback?code=c&state=s"), Navigation::Callback);
        assert_eq!(j("http://localhost:41234/callback?code=c"), Navigation::Callback);
        assert_eq!(j("http://[::1]:41234/callback?code=c"), Navigation::Callback);
        for refused in ["http://server.example/login", "https://server.example:8443/", "https://other.example/", "http://127.0.0.1:41235/callback", "http://127.0.0.1:41234/other", "file:///etc/passwd", "data:text/html,x", "javascript:alert(1)"] {
            assert_eq!(j(refused), Navigation::Refuse, "{refused}");
        }
    }

    #[test]
    fn a_server_on_this_computer_is_told_apart_from_the_redirect_by_its_port() {
        let t = Target { scheme: "http".into(), authority: "127.0.0.1:3000".into(), redirect_port: 41234, redirect_path: "/callback".into(), device: "dev1".into(), window_key: KEY.into() };
        let j = |u: &str| judge(&t, &Url::parse(u).unwrap());
        assert_eq!(j("http://127.0.0.1:3000/login"), Navigation::Allow);
        assert_eq!(j("http://127.0.0.1:41234/callback?code=c"), Navigation::Callback);
        assert_eq!(j("http://127.0.0.1:41234/"), Navigation::Refuse);
    }
}
