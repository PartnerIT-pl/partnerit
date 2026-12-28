//! The web interface in the window (work package 8.3, logic): the `tmux_web_*` tools of the agents on the application's
//! own browser session, the user's questions, the view of the page and the sessions panel's actions. The page (work
//! package 8.4) is built on the contract written in this file, `web_prompts.rs` and `web_view.rs`.
//!
//! One [`WebLayer`] per login, made by `services.rs` next to the RDP and VNC layers and ended with them:
//! - [`WebManager`] (`partnerit-web-tools`) with the window's responder ([`WindowWebPrompts`], `web_prompts.rs`: the
//!   site, certificate, password and HTTP-authentication questions go to the page and back, never through the agent,
//!   the MCP server, a log or the audit log), the session profiles and downloads under `<runtime directory>/web/`
//!   (created 0700; every profile is removed when its session ends, the whole directory at the end of the login), the
//!   known certificates in `<data directory>/web/known_certificates`, the question time limit [`ASK_TIMEOUT`], and the
//!   login's user for the audit records;
//! - the shared approvals of the window (held `tmux_web_*` calls appear in the approval panel with the origin `web`)
//!   and the shared incident sink, set by `services.rs`;
//! - `partnerit_web_tools::register_tools` on the host's registry, so agents in the window get the web tools (the
//!   instructions that tell them so are work package 8.5);
//! - the views of the page (`web_view.rs`);
//! - [`WebLayer::end`] at the end of the login and when the window closes, in this order: open questions are
//!   cancelled (and every later one), the views closed, every session ended (browsers closed, profiles and downloads
//!   removed, `web_ended` recorded). The web has no dependency on SSH, so `services.rs` ends it before the SSH layer.
//!
//! # Leftover profiles
//!
//! A killed window leaves its browsers' profile directories (the browsers themselves end with the pipe). The manager
//! sweeps them when it is created, which is at every start of the services, so at the start of the window and after
//! every login; a profile whose owner process is still alive is kept (`partnerit_web::sweep`).
//!
//! # Decisions of this work package
//!
//! - **File chooser and download.** The first version does not ask: the responder keeps the library's defaults, so a
//!   page's file chooser is refused (the page gets no local file) and a download is refused (cancelled, the file
//!   removed). The manager records each refusal (`web_file_chooser`, `web_download` with `outcome: "refused"`). The
//!   questions `file_chooser` and `download` are therefore not in the page's queue. They need a design (which folder,
//!   what the user sees of a file) before a window can offer them safely.
//! - **No browser.** `tmux_web_open` fails for the agent with `no_browser` and the text "A Chromium-family browser
//!   (Chrome, Chromium or Edge) must be installed on this computer; tell the user" (the agent then tells the user).
//!   The window learns it from the command `web_status`, which the page can call whenever it shows web features (the
//!   settings, the first web row, a hint beside the agents): `{browser: {available, kind, path, error_code, detail}}`.
//!   The window does not find out by itself that an agent's open failed.
//! - **Device scale.** The browser's device scale is fixed when it starts (the settings' 1.0); pictures are in CSS
//!   pixels. On a high-density display they are scaled up by the page.
//!
//! # Commands of the sessions panel (web rows, `kind == "web"`)
//!
//! All take the session's `name` (`ai-web-...`; web names do not clash with the other kinds'). Errors are `ApiError`
//! `session_failed` with `{kind, detail}`.
//! - `web_session_pause({name})`: the user takes control. The agents' actions and reads are refused until the user hands
//!   it back (`web_session_resume`); the page's form fields are marked so what the user edits can be told to the agent
//!   later (without values); the view takes the user's input. The row shows `paused` with `by` (the user's label) and
//!   `since_ms`. No error when it was already paused.
//! - `web_session_resume({name})`: the user hands control back. The fields the user edited are reported to the agent
//!   as "edited by the user", without values. No error when it was not paused.
//! - `web_session_takeover({name, conversation})`: the user gives the session's lease to one of the window's agents
//!   (`conversation` from the `agents` list), also when another conversation holds it. Returns the short id of the
//!   previous holder, or `null`. Errors: `no_session`, `unknown_conversation`.
//! - `web_session_disconnect({name})`: the user ends the session, whoever holds it (the page asks for confirmation
//!   first): the browser closes and its profile (cookies, the login) is removed. The views get `closed`.
//!
//! Every action is recorded in the audit log with the user (`web_paused`, `web_resumed`, `web_disconnect` with `by:
//! "user"`, `lease_taken_over`); the `sessions` event follows.
//!
//! # Other commands
//!
//! - `web_prompts_pending`, `web_prompt_answer` and the event `web-prompts`: `web_prompts.rs`.
//! - `web_view_open`, `web_view_ack`, `web_view_close`, `web_view_input`, `web_view_resize`, `web_select_options`,
//!   `web_select_choose`, `web_dialog_answer`: `web_view.rs`.
//! - `web_status()` -> `{browser: {available, kind?, path?, error_code?, detail?}}`: whether an installed browser is
//!   found now. `kind` is `chromium`, `chrome`, `edge` or `other`; `error_code` is `no_browser` with the English
//!   `detail` when `available` is false. It needs no login and no services.
//! - `approval_picture({id})` -> the picture (PNG bytes, as an `ArrayBuffer`) of the element a held web call is about,
//!   for the approval panel. `id` is a hold's `id` from the `approvals` event; the hold's `origin` is `{kind: "web",
//!   session, origin}`. Error `approval_not_found` when the hold has no picture (not a web hold, no element, already
//!   decided). The picture is the application's own screenshot of the element (password fields and fields the user edited
//!   are covered). The hold's text says that the effect of a click on a web page cannot be measured.

use crate::desktop_view::{ViewOpened, Views};
use crate::error::ApiError;
use crate::services::Services;
use crate::web_prompts::{self, WebChoice, WebPromptsView, WindowWebPrompts, ASK_TIMEOUT};
use crate::web_view::{ViewState, WebSource};
use partnerit_audit::Writer;
use partnerit_lease::Consent;
use partnerit_web_tools::{Fail, WebManager, WebSettings};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use crate::ui::FrameSink;

/// The web part of one login.
pub struct WebLayer {
    pub mgr: Arc<WebManager>,
    pub prompts: Arc<WindowWebPrompts>,
    pub views: Views,
    /// The state of the open view of each session, by session name (the viewport the page asked for).
    view_states: Mutex<HashMap<String, Arc<ViewState>>>,
    /// The parent of the profiles and the downloads, removed at the end.
    root: PathBuf,
    /// The files the window sent for the file choosers (`files.rs`).
    pub files: crate::files::FileStore,
}

/// The settings of the window: profiles and downloads under the runtime directory, known certificates under the data
/// directory.
pub fn settings(runtime_dir: &Path, data_dir: &Path, user: Option<String>) -> WebSettings {
    let mut s = WebSettings::new(runtime_dir.join("web"), data_dir.join("web").join("known_certificates"));
    s.question_timeout = ASK_TIMEOUT;
    s.user_id = user;
    s
}

impl WebLayer {
    /// `notify` gets the question queue after every change (the window sends it as `web-prompts`). The directory of the
    /// known certificates is made here (0700); the manager makes the runtime directory and sweeps leftover profiles.
    pub fn new(audit: Arc<Writer>, settings: WebSettings, notify: impl Fn(WebPromptsView) + Send + Sync + 'static) -> Result<WebLayer, String> {
        if let Some(dir) = settings.known_certificates.parent() {
            crate::services::create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let prompts = WindowWebPrompts::new(notify);
        let root = settings.runtime_dir.clone();
        let mgr = WebManager::new(audit, prompts.clone(), settings);
        let files = crate::files::FileStore::new(root.join("uploads"));
        Ok(WebLayer { mgr, prompts, views: Views::default(), view_states: Mutex::new(HashMap::new()), root, files })
    }

    /// The end of the login or of the window. Returns the number of sessions that were running.
    pub async fn end(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_all();
        self.views.close_all();
        let n = self.mgr.end_all(code, reason).await;
        self.view_states.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.files.clear();
        let _ = std::fs::remove_dir_all(&self.root);
        n
    }

    /// "End all": every session (and its profile) ends while the layer stays usable, so the question queue stays open
    /// and the runtime directory, which the manager makes only once, stays. Returns the number of sessions that were
    /// running.
    pub async fn end_sessions(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_open();
        self.views.close_all();
        let n = self.mgr.end_all(code, reason).await;
        self.view_states.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.files.clear();
        n
    }

    /// Starts sending the session's page to `channel`.
    pub fn open_view(&self, session: Arc<partnerit_web_tools::Session>, channel: Arc<dyn FrameSink>) -> ViewOpened {
        let paused = session.paused();
        let settings = self.mgr.settings();
        let (source, state) = WebSource::new(session.clone(), settings.viewport, settings.device_scale);
        self.view_states.lock().unwrap_or_else(|p| p.into_inner()).insert(session.name(), state);
        self.views.open(source, paused, channel)
    }

    /// The state of the view last opened on a session.
    pub fn view_state(&self, name: &str) -> Option<Arc<ViewState>> {
        self.view_states.lock().unwrap_or_else(|p| p.into_inner()).get(name).cloned()
    }

    /// The picture of the element a held call is about (PNG).
    pub fn held_picture(&self, approval: &str) -> Option<Vec<u8>> {
        self.mgr.held_picture(approval)
    }
}

pub fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

fn emit_rows(services: &Services) {
    if let Some(r) = services.running() {
        crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    }
}

// ---- the questions

/// The open web questions (the page reads them once, then follows `web-prompts`).
pub fn web_prompts_pending(services: &Arc<Services>) -> WebPromptsView {
    services.running().map(|r| r.web.prompts.view()).unwrap_or_default()
}

/// The user's answer to a web question.
pub fn web_prompt_answer(services: &Arc<Services>, id: u64, choice: WebChoice, value: Option<web_prompts::Password>, account: Option<String>) -> Result<(), ApiError> {
    let r = services.require()?;
    r.web.prompts.answer(id, choice, value, account).map_err(|e| ApiError::new(e.code()))
}

// ---- the sessions panel

pub async fn web_session_pause(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.web.mgr.session(&name).is_none() {
        return Err(crate::web_view::no_session(&name));
    }
    r.web.mgr.pause_by_user(&name, &services.user_label()).await;
    emit_rows(&services);
    Ok(())
}

pub async fn web_session_resume(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.web.mgr.session(&name).is_none() {
        return Err(crate::web_view::no_session(&name));
    }
    r.web.mgr.resume_by_user(&name).await;
    emit_rows(&services);
    Ok(())
}

pub async fn web_session_takeover(services: &Arc<Services>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    let r = services.require()?;
    if r.web.mgr.session(&name).is_none() {
        return Err(crate::web_view::no_session(&name));
    }
    let who = r.agents.conversation_id(&conversation).ok_or_else(|| {
        ApiError::with("session_failed", json!({ "kind": "unknown_conversation", "detail": "The conversation is not an agent of this window." }))
    })?;
    let previous = r
        .web
        .mgr
        .takeover(&name, &who, Consent::Granted)
        .map_err(|e| ApiError::with("session_failed", json!({ "kind": "takeover_refused", "detail": format!("{e:?}") })))?;
    emit_rows(&services);
    Ok(previous.map(|p| p.id8().to_string()))
}

pub async fn web_session_disconnect(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if !r.web.mgr.disconnect_by_user(&name, &services.user_label()).await {
        return Err(crate::web_view::no_session(&name));
    }
    // The views of the session end by themselves: their forwarders send `closed` when the session's end is reported.
    emit_rows(&services);
    Ok(())
}

// ---- the user's navigation (the window's address bar and tab strip)

/// A tab in the answer of `web_tabs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebTab {
    pub tab: String,
    /// The tab's address as the browser has it. It goes to the window only (never to the audit log or an agent).
    pub url: String,
    pub title: String,
}

/// The answer of `web_tabs`: the tab the view shows (`null` when the session has no tab) and the tabs in their order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebTabs {
    pub active: Option<String>,
    pub tabs: Vec<WebTab>,
}

/// The error of a navigation by the user: `not_in_control` when the user has not taken control, `bad_url` for an address
/// that is not http or https, `no_session` as in the other web commands, otherwise `session_failed` with the library's
/// `kind` (for example `last_tab`, `no_such_tab`, `origin_refused`).
fn user_failed(f: Fail) -> ApiError {
    match f.kind {
        "not_in_control" => ApiError::with("not_in_control", json!({"detail": f.message})),
        "bad_url" => ApiError::with("bad_url", json!({"detail": f.message})),
        "no_session" => ApiError::with("session_failed", json!({"kind": "no_session", "detail": f.message})),
        _ => failed(f),
    }
}

/// The tabs of a web session (read-only, allowed at any time) and the active one.
pub fn web_tabs(services: &Arc<Services>, name: String) -> Result<WebTabs, ApiError> {
    let r = services.require()?;
    let (active, tabs) = r.web.mgr.user_tabs(&name).ok_or_else(|| crate::web_view::no_session(&name))?;
    Ok(WebTabs { active, tabs: tabs.into_iter().map(|t| WebTab { tab: t.tab, url: t.url, title: partnerit_secrets::redact(&t.title).text }).collect() })
}

/// The user opens an address in the current tab (the user has control). Typing the address approves its origin.
pub async fn web_user_navigate(services: &Arc<Services>, name: String, url: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let out = r.web.mgr.user_navigate(&name, &url).await.map_err(user_failed);
    emit_rows(&services);
    out
}

/// The user goes one page back in the current tab (the user has control).
pub async fn web_user_back(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let out = r.web.mgr.user_back(&name).await.map_err(user_failed);
    emit_rows(&services);
    out
}

/// The user makes a tab the current one (the user has control).
pub async fn web_user_tab_select(services: &Arc<Services>, name: String, tab: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let out = r.web.mgr.user_tab_select(&name, &tab).await.map_err(user_failed);
    emit_rows(&services);
    out
}

/// The user closes a tab (the user has control; the session's only tab stays: `last_tab`).
pub async fn web_user_tab_close(services: &Arc<Services>, name: String, tab: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let out = r.web.mgr.user_tab_close(&name, &tab).await.map_err(user_failed);
    emit_rows(&services);
    out
}

/// The user opens a new tab, which becomes the current one, and loads `url` when given (the user has control).
pub async fn web_user_tab_new(services: &Arc<Services>, name: String, url: Option<String>) -> Result<(), ApiError> {
    let r = services.require()?;
    let out = r.web.mgr.user_tab_new(&name, url.as_deref()).await.map_err(user_failed);
    emit_rows(&services);
    out
}

// ---- the browser, the held element's picture

/// Whether an installed browser is found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserStatus {
    pub available: bool,
    /// `chromium`, `chrome`, `edge` or `other`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<partnerit_web::BrowserKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `no_browser` when none was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    /// The English detail of the error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebStatus {
    pub browser: BrowserStatus,
}

/// What `web_status` says about a configured browser path (none today) and the installed ones.
pub fn browser_status(configured: Option<&Path>) -> BrowserStatus {
    match partnerit_web::find_browser(configured) {
        Ok(b) => BrowserStatus { available: true, kind: Some(b.kind), path: Some(b.path.display().to_string()), error_code: None, detail: None },
        Err(e) => BrowserStatus { available: false, kind: None, path: None, error_code: Some(e.code()), detail: Some(e.to_string()) },
    }
}

pub fn web_status(services: &Arc<Services>) -> WebStatus {
    let configured = services.running().and_then(|r| r.web.mgr.settings().browser.clone());
    WebStatus { browser: browser_status(configured.as_deref()) }
}

/// The picture of the element a held web call is about, for the approval panel (PNG bytes).
pub fn approval_picture(services: &Arc<Services>, id: String) -> Result<Vec<u8>, ApiError> {
    let r = services.require()?;
    r.web.held_picture(&id).ok_or_else(|| ApiError::new("approval_not_found"))
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn a_missing_browser_is_a_status_the_page_can_show() {
        let s = browser_status(Some(Path::new("/nonexistent/partnerit-test-browser")));
        assert!(!s.available && s.kind.is_none() && s.path.is_none());
        assert_eq!(s.error_code, Some("no_browser"));
        assert!(s.detail.as_deref().is_some_and(|d| d.contains("not an executable file")));
        let v = serde_json::to_value(WebStatus { browser: s }).unwrap();
        assert_eq!(v, json!({"browser": {"available": false, "error_code": "no_browser", "detail": v["browser"]["detail"]}}));
    }

    #[test]
    fn a_found_browser_names_its_kind() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("chromium");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let s = browser_status(Some(&exe));
        assert!(s.available && s.error_code.is_none());
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["kind"], "chromium");
        assert_eq!(v["path"], exe.display().to_string());
    }
}

/// The window's web layer against the local test pages' container (`tests/web/`) and the installed browser: the
/// questions go to a fake page and back, the sessions panel lists the session, the view sends the pictures with flow
/// control, the user's input follows the pause, a held "Delete" carries its picture, and the end of the login ends the
/// session. The container is named `partnerit-web-window-test-<pid>`, published on 127.0.0.1 only, has visibly fake
/// pages and passwords, and is removed when the test ends. Without docker or a browser the test prints SKIP and
/// passes.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::desktop_view::{FLAG_KEY, FLAG_LAST, FORMAT_JPEG, FORMAT_STORE, WINDOW};
    use crate::sessions::{web_rows_with, HolderView};
    use crate::web_prompts::WebChoice;
    use crate::ui::{Frame, SinkClosed};
    use partnerit_approvals::{Approvals, Config as ApprovalsConfig};
    use partnerit_audit::{SystemClock, WriterConfig};
    use partnerit_identity::ConversationId;
    use partnerit_web::UserInput;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// The visibly fake password of the test pages (`tests/web/server.py`).
    const PASSWORD: &str = "FAKE-password-123";

    fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("docker").args(args).stdin(Stdio::null()).output()
    }

    /// The tag of the test pages image: a short hash of the `tests/web` contents (the same pipeline as the shell
    /// scripts: sha256 of the sorted `sha256sum` listing), so checkouts with different pages never share a tag.
    fn image_tag(dir: &Path) -> Result<String, String> {
        let out = Command::new("sh")
            .args(["-c", "cd \"$1\" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12", "sh"])
            .arg(dir)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("hash of the test pages: {}", String::from_utf8_lossy(&out.stderr)));
        }
        Ok(format!("partnerit-web-test:{}", String::from_utf8_lossy(&out.stdout).trim()))
    }

    /// Builds the image from `dir` only when its tag is missing; tags of other contents are left alone.
    fn ensure_image(dir: &Path) -> Result<String, String> {
        let tag = image_tag(dir)?;
        let present = docker(&["image", "inspect", &tag]).map_err(|e| e.to_string())?;
        if !present.status.success() {
            let out = docker(&["build", "-q", "-t", &tag, dir.to_str().ok_or("path")?]).map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("docker build: {}", String::from_utf8_lossy(&out.stderr)));
            }
        }
        Ok(tag)
    }

    struct Container {
        name: String,
        http: u16,
        https: u16,
    }

    impl Drop for Container {
        fn drop(&mut self) {
            // Created by this test, removed by it.
            let _ = docker(&["rm", "-f", &self.name]);
        }
    }

    fn port_of(name: &str, port: &str) -> Result<u16, String> {
        let out = docker(&["port", name, port]).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines().filter_map(|l| l.strip_prefix("127.0.0.1:")).find_map(|p| p.trim().parse().ok()).ok_or_else(|| format!("no 127.0.0.1 port in {text:?}"))
    }

    impl Container {
        fn start() -> Result<Container, String> {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/web");
            let image = ensure_image(&dir)?;
            static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let name = format!("partnerit-web-window-test-{}-{}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
            let out = docker(&["run", "-d", "--name", &name, "-p", "127.0.0.1::8701", "-p", "127.0.0.1::8702", &image]).map_err(|e| e.to_string())?;
            let mut c = Container { name, http: 0, https: 0 };
            if !out.status.success() {
                return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
            }
            c.http = port_of(&c.name, "8701/tcp")?;
            c.https = port_of(&c.name, "8702/tcp")?;
            Ok(c)
        }
    }

    fn other(c: &ConversationId) -> HolderView {
        HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }
    }

    fn header(m: &[u8]) -> (u8, u8, [u16; 6]) {
        let mut v = [0u16; 6];
        for (i, x) in v.iter_mut().enumerate() {
            *x = u16::from_le_bytes([m[2 + i * 2], m[3 + i * 2]]);
        }
        (m[0], m[1], v)
    }

    /// The browser processes whose command line names `dir` (the session profiles).
    fn browsers_using(dir: &Path) -> Vec<u32> {
        let needle = dir.display().to_string();
        let mut found = Vec::new();
        for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            let Ok(cmd) = std::fs::read(e.path().join("cmdline")) else { continue };
            if String::from_utf8_lossy(&cmd).contains(&needle) {
                found.push(pid);
            }
        }
        found
    }

    #[test]
    fn the_window_runs_a_web_session_from_the_questions_to_the_end_of_the_login() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        println!("container {} on 127.0.0.1:{} and :{}", container.name, container.http, container.https);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run(&container));
    }

    async fn run(c: &Container) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", c.http)).await.is_err() {
            assert!(Instant::now() < deadline, "the test pages did not listen");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Writer::open(&audit_path, WriterConfig { device_id: "device-test-web-window".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let (approvals, panel) = Approvals::new(audit.clone(), ApprovalsConfig::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
        let runtime = dir.path().join("run");
        let mut st = settings(&runtime, &dir.path().join("data"), Some("user-test".into()));
        st.question_timeout = Duration::from_secs(30);
        let profiles = st.profile_root();

        // The fake page: everything it was told, and its answers.
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WebPromptsView>();
        let layer = {
            let told = told.clone();
            Arc::new(
                WebLayer::new(audit.clone(), st, move |v| {
                    told.lock().unwrap().push(serde_json::to_string(&v).unwrap());
                    let _ = tx.send(v);
                })
                .unwrap(),
            )
        };
        layer.mgr.set_approvals(approvals);
        let asked = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
        let page = {
            let (layer, asked) = (Arc::downgrade(&layer), asked.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    for q in v.questions {
                        if answered.contains(&q.id) {
                            continue;
                        }
                        answered.push(q.id);
                        asked.lock().unwrap().push((q.kind, q.origin.clone()));
                        let Some(layer) = layer.upgrade() else { return };
                        let pw = || Some(serde_json::from_value::<web_prompts::Password>(json!(PASSWORD)).unwrap());
                        let r = match q.kind {
                            "origin" => layer.prompts.answer(q.id, WebChoice::Allow, None, None),
                            "certificate" => layer.prompts.answer(q.id, WebChoice::Accept, None, None),
                            "secret" => layer.prompts.answer(q.id, WebChoice::Text, pw(), None),
                            "auth" => layer.prompts.answer(q.id, WebChoice::Text, pw(), Some("admin".into())),
                            other => panic!("unexpected question {other}"),
                        };
                        r.unwrap();
                    }
                }
            })
        };
        let kinds = || asked.lock().unwrap().iter().map(|(k, _)| *k).collect::<Vec<_>>();
        // The page task runs on its own thread of the runtime: under load it may lag behind the call that raised a
        // question, so the questions are waited for (bounded) and never read once.
        let wait_kinds = |expected: &'static [&'static str], what: &'static str| {
            let kinds = &kinds;
            async move {
                let until = Instant::now() + Duration::from_secs(20);
                while kinds() != expected {
                    assert!(Instant::now() < until, "{what}: expected the questions {expected:?} within 20 s, have {:?}", kinds());
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };

        // 1. The agent opens a session on the HTTPS pages (a self-signed certificate: a question), reaches another
        //    origin (a question), types into a password field (a question), and meets HTTP authentication (a question).
        let who = ConversationId::native("test-window-web-a").unwrap();
        let https = format!("https://127.0.0.1:{}", c.https);
        let v = layer.mgr.open(&who, &format!("{https}/login"), "check the test pages", None).await.expect("open");
        let name = v["session"].as_str().unwrap().to_string();
        wait_kinds(&["certificate"], "the certificate first (the agent's own origin is allowed)").await;
        assert!(dir.path().join("data/web/known_certificates").is_file(), "the accepted certificate is remembered");
        let mut results = vec![v.to_string()];

        let reference = element(&layer.mgr, &who, &name, "textbox", "Password", &v).await;
        let typed = layer.mgr.type_text(&who, Some(&name), &reference, "agent-typed-text", true, None).await;
        let fail = typed.expect_err("a password field is not typed into by a tool");
        results.push(format!("{} {} {}", fail.kind, fail.message, fail.data));
        assert_eq!(fail.kind, "refused_field");
        wait_kinds(&["certificate", "secret"], "the password question went to the page").await;

        let nav = layer.mgr.navigate(&who, Some(&name), &format!("http://localhost:{}/table", c.http)).await.expect("navigate");
        results.push(nav.to_string());
        wait_kinds(&["certificate", "secret", "origin"], "a new site is a question").await;
        let nav = layer.mgr.navigate(&who, Some(&name), &format!("http://127.0.0.1:{}/basic", c.http)).await;
        results.push(format!("{nav:?}"));
        wait_kinds(&["certificate", "secret", "origin", "origin", "auth"], "HTTP authentication is asked after the site").await;
        let told_text = told.lock().unwrap().join("\n");
        assert!(told_text.contains("\"certificate\"") && told_text.contains("\"auth\""), "the page is told the questions");
        assert!(!told_text.contains(PASSWORD), "never the answer");

        // 2. The sessions panel.
        let rows = web_rows_with(&layer.mgr, other);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!((row.kind, row.name.as_str(), row.state, row.phase), ("web", name.as_str(), "READY", "ready"));
        assert_eq!(row.holder.as_ref().map(|h| h.id.as_str()), Some(who.id8()), "the opening conversation holds it");
        let web = row.web.as_ref().expect("a web row has its page");
        assert!(web.origin.starts_with("http://127.0.0.1:"), "{}", web.origin);
        assert_eq!(web.tabs.len(), 1);
        assert!(row.desktop.as_ref().is_some_and(|d| d.width > 0 && d.height > 0));
        assert!(row.paused.is_none());

        // 3. The view: at most WINDOW pictures unacknowledged, then pictures go on once the page acknowledges.
        layer.mgr.navigate(&who, Some(&name), &format!("http://127.0.0.1:{}/anim", c.http)).await.expect("anim");
        let msgs = Arc::new(Mutex::new(Vec::<Frame>::new()));
        let ch = {
            let msgs = msgs.clone();
            Arc::new(move |m: Frame| -> Result<(), SinkClosed> {
                msgs.lock().unwrap().push(m);
                Ok(())
            })
        };
        let s = layer.mgr.session(&name).unwrap();
        let opened = layer.open_view(s.clone(), ch);
        assert_eq!(opened.control, "agent");
        let raw_of = |m: &Frame| if let Frame::Raw(b) = m { Some(b.clone()) } else { None };
        // How fast pictures come depends on what else the computer does, so every wait below is for the state, and its
        // limit only ends a test that hangs. After the first picture there is time for more than the window lets through.
        const PICTURES: Duration = Duration::from_secs(60);
        let until = Instant::now() + PICTURES;
        while !msgs.lock().unwrap().iter().any(|m| matches!(m, Frame::Raw(_))) {
            assert!(Instant::now() < until, "no picture came");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tokio::time::sleep(Duration::from_millis(2000)).await;
        // The window counts updates: an update is the messages up to the one flagged last.
        let ends = |ms: &[Vec<u8>]| ms.iter().filter(|m| m[1] & FLAG_LAST != 0).count();
        let before = ends(&msgs.lock().unwrap().iter().filter_map(raw_of).collect::<Vec<_>>());
        assert!((1..=WINDOW).contains(&before), "the window bounds the unacknowledged updates: {before}");
        let (mut acked, mut updates) = (0usize, 0usize);
        let until = Instant::now() + PICTURES;
        while updates < 12 {
            assert!(Instant::now() < until, "pictures did not keep coming after acknowledgements ({updates})");
            let new: Vec<Vec<u8>> = msgs.lock().unwrap().iter().filter_map(raw_of).skip(acked).collect();
            for (i, m) in new.iter().enumerate() {
                // The browser's pictures are compared with the previous one: the first update is a key of the whole
                // page, the animation's updates are its changed rectangles.
                let (format, flags, [x, y, w, h, dw, dh]) = header(m);
                assert!((FORMAT_JPEG..=FORMAT_STORE).contains(&format), "format {format}");
                assert!(u32::from(x) + u32::from(w) <= u32::from(dw) && u32::from(y) + u32::from(h) <= u32::from(dh));
                if acked == 0 && i == 0 {
                    assert_eq!(flags & FLAG_KEY, FLAG_KEY, "the first update is a key");
                }
            }
            acked += new.len();
            updates += ends(&new);
            layer.views.ack(opened.view, ends(&new) as u32);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        {
            let msgs = msgs.lock().unwrap();
            // The pointer may come first; the size comes before the first picture.
            let first_picture = msgs.iter().position(|m| matches!(m, Frame::Raw(_))).unwrap();
            assert!(
                msgs[..first_picture].iter().any(|m| matches!(m, Frame::Json(j) if j.starts_with(r#"{"type":"size","width":"#))),
                "the size comes before the first picture"
            );
        }
        println!("view: {updates} updates ({acked} messages) acknowledged");
        // A view of the page at another size: the panel was resized.
        crate::web_view::resize(&layer, &name, 900, 500).await.unwrap();
        assert_eq!(crate::web_view::resize(&layer, "ai-web-nothing", 900, 500).await.unwrap_err().data["kind"], "no_session");
        let until = Instant::now() + PICTURES;
        let resized = loop {
            assert!(Instant::now() < until, "no picture of the new size");
            let all: Vec<Vec<u8>> = msgs.lock().unwrap().iter().filter_map(raw_of).collect();
            if let Some(m) = all.iter().skip(acked).find(|m| header(m).2[4] == 900) {
                break header(m).2;
            }
            let n = ends(&all[acked..]);
            acked = all.len();
            layer.views.ack(opened.view, n as u32);
            tokio::time::sleep(Duration::from_millis(30)).await;
        };
        assert_eq!((resized[4], resized[5]), (900, 500), "the pictures follow the panel's size");

        // A second view of the session replaces the first, and the first one's end does not stop the second.
        let msgs2 = Arc::new(Mutex::new(Vec::<Frame>::new()));
        let ch2 = {
            let msgs2 = msgs2.clone();
            Arc::new(move |m: Frame| -> Result<(), SinkClosed> {
                msgs2.lock().unwrap().push(m);
                Ok(())
            })
        };
        let opened2 = layer.open_view(s.clone(), ch2);
        layer.views.close(opened.view);
        let mut acked2 = 0usize;
        let until = Instant::now() + PICTURES;
        while acked2 < 6 {
            assert!(Instant::now() < until, "the second view got no pictures ({acked2})");
            let n = ends(&msgs2.lock().unwrap().iter().filter_map(raw_of).collect::<Vec<_>>()) - acked2;
            acked2 += n;
            layer.views.ack(opened2.view, n as u32);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        layer.views.close(opened2.view);

        // 4. The user's input: refused while the agents have control; after the pause it reaches the page.
        layer.mgr.navigate(&who, Some(&name), &format!("http://127.0.0.1:{}/events", c.http)).await.expect("events page");
        // The text field of the events page and the button are in the page's top left; type with the user's keys.
        let snap_for_boxes = {
            let tab = s.current_tab();
            s.web().snapshot(&tab).await.unwrap().text
        };
        assert!(snap_for_boxes.contains("Text field"));
        let (field_ref, _, _) = partnerit_web_tools::find_element(&snap_for_boxes, Some("textbox"), Some("Text field")).expect("the text field");
        let field = s.web().bounds(&field_ref).await.unwrap();
        let (cx, cy) = (field.0 + field.2 / 2.0, field.1 + field.3 / 2.0);
        let click = [UserInput::Move { x: 40.0, y: 40.0 }];
        let refused = crate::web_view::user_input(&layer.mgr, &name, &click).unwrap_err();
        assert_eq!(refused.data["kind"], "not_paused", "view only while the agents have control");
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        let row = web_rows_with(&layer.mgr, other).remove(0);
        assert_eq!((row.state, row.paused.as_ref().map(|p| p.by.as_str())), ("PAUSED", Some("user-test")));
        assert!(layer.mgr.snapshot(&who, Some(&name)).await.is_err(), "the agent cannot read the page while the user has control");
        let mut events = vec![UserInput::Move { x: cx, y: cy }, UserInput::Button { button: partnerit_web::MouseButton::Left, down: true }, UserInput::Button { button: partnerit_web::MouseButton::Left, down: false }];
        for ch in ['h', 'i'] {
            let code = format!("Key{}", ch.to_ascii_uppercase());
            events.push(UserInput::Key { code: code.clone(), key: Some(ch.to_string()), down: true });
            events.push(UserInput::Key { code, key: Some(ch.to_string()), down: false });
        }
        events.push(UserInput::Text { text: "zażółć @".into() });
        assert_eq!(crate::web_view::user_input(&layer.mgr, &name, &events).unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(400)).await;
        // Over the limit: nothing is sent.
        let long = [UserInput::Text { text: "x".repeat(5000) }];
        assert_eq!(crate::web_view::user_input(&layer.mgr, &name, &long).unwrap_err().data["kind"], "bad_input");
        assert!(layer.mgr.resume_by_user(&name).await.is_some());
        let row = web_rows_with(&layer.mgr, other).remove(0);
        assert!(row.state == "READY" && row.paused.is_none());
        let snap = layer.mgr.snapshot(&who, Some(&name)).await.expect("snapshot after the user gave control back");
        let text = snap["text"].as_str().unwrap();
        results.push(snap.to_string());
        println!("snapshot after the user's input:\n{text}");
        let events_line = text.lines().find(|l| l.contains("events ")).unwrap_or_default().to_string();
        assert!(events_line.contains("keydown:TT ") || events_line.ends_with("keydown:TT\""), "two trusted key presses reached the page: {events_line}");
        assert!(events_line.contains("click:T") && events_line.contains("mousedown:T") && events_line.contains("input:TTT"), "{events_line}");
        assert!(!events_line.contains('F'), "every event the page saw was trusted: {events_line}");
        assert!(!text.contains("zażółć") && !text.contains("zaż"), "what the user typed is not in the agent's snapshot");
        assert!(text.contains("edited-by-user"), "the field the user edited is marked, without its value: {text}");

        // 4b. The window's own drop-down list and the answer to a script dialog, both for the user in control only.
        layer.mgr.navigate(&who, Some(&name), &format!("http://127.0.0.1:{}/widgets", c.http)).await.expect("widgets page");
        let snap = layer.mgr.snapshot(&who, Some(&name)).await.unwrap();
        let text = snap["text"].as_str().unwrap().to_string();
        let (select_ref, _, _) = partnerit_web_tools::find_element(&text, Some("combobox"), Some("Fruit")).expect("the drop-down");
        let (confirm_ref, _, _) = partnerit_web_tools::find_element(&text, Some("button"), Some("confirm")).expect("the confirm button");
        let centre = |b: (f64, f64, f64, f64)| (b.0 + b.2 / 2.0, b.1 + b.3 / 2.0);
        let select_at = centre(s.web().bounds(&select_ref).await.unwrap());
        let confirm_at = centre(s.web().bounds(&confirm_ref).await.unwrap());
        assert_eq!(crate::web_view::select_options(&layer.mgr, &name).await.unwrap_err().data["kind"], "not_paused");
        assert_eq!(crate::web_view::dialog_answer(&layer.mgr, &name, None, true, None).unwrap_err().data["kind"], "not_paused");
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        let click_at = |p: (f64, f64)| {
            [
                UserInput::Move { x: p.0, y: p.1 },
                UserInput::Button { button: partnerit_web::MouseButton::Left, down: true },
                UserInput::Button { button: partnerit_web::MouseButton::Left, down: false },
            ]
        };
        crate::web_view::user_input(&layer.mgr, &name, &click_at(select_at)).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let list = crate::web_view::select_options(&layer.mgr, &name).await.unwrap().expect("the focused drop-down");
        assert_eq!(list.options.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["alpha", "beta", "gamma", "delta"]);
        assert!(list.options[0].selected && !list.multiple);
        assert!(list.bounds.as_ref().is_some_and(|b| b.width > 0.0 && b.height > 0.0));
        crate::web_view::select_choose(&layer.mgr, &name, &list.reference, 2).await.unwrap();
        assert_eq!(crate::web_view::select_choose(&layer.mgr, &name, &list.reference, 9).await.unwrap_err().data["kind"], "no_such_option");
        assert!(web_rows_with(&layer.mgr, other).remove(0).web.unwrap().dialog.is_none());
        crate::web_view::user_input(&layer.mgr, &name, &click_at(confirm_at)).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let dialog = loop {
            if let Some(d) = web_rows_with(&layer.mgr, other).remove(0).web.unwrap().dialog {
                break d;
            }
            assert!(Instant::now() < until, "the dialog did not show in the row");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!((dialog.kind.as_str(), dialog.message.as_str()), ("confirm", "Really?"));
        // An answer to another dialog than the open one reaches none.
        let shown = crate::web_view::open_dialog(&layer.mgr.session(&name).unwrap()).unwrap().1.number;
        assert_eq!(crate::web_view::dialog_answer(&layer.mgr, &name, Some(shown + 1), true, None).unwrap_err().data["kind"], "no_dialog");
        crate::web_view::dialog_answer(&layer.mgr, &name, Some(shown), true, None).unwrap();
        assert_eq!(crate::web_view::dialog_answer(&layer.mgr, &name, None, true, None).unwrap_err().data["kind"], "no_dialog");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(layer.mgr.resume_by_user(&name).await.is_some());
        let snap = layer.mgr.snapshot(&who, Some(&name)).await.unwrap();
        let text = snap["text"].as_str().unwrap();
        // The library sets the option from script and fires `change` itself, so the page sees that event as untrusted.
        assert!(text.contains("select=g "), "the user's choice reached the page: {text}");
        assert!(text.contains("confirm=true"), "the user's answer reached the page: {text}");

        // 5. A held "Delete" carries a picture of the element.
        layer.mgr.navigate(&who, Some(&name), &format!("http://127.0.0.1:{}/table", c.http)).await.expect("table");
        let snap = layer.mgr.snapshot(&who, Some(&name)).await.unwrap();
        let text = snap["text"].as_str().unwrap();
        let (del_ref, _, _) = partnerit_web_tools::find_element(text, Some("button"), Some("Delete")).expect("a Delete button");
        let held = layer.mgr.click(&who, Some(&name), &del_ref, None).await.expect_err("a destructive click is held");
        assert_eq!(held.code, partnerit_web_tools::code::BLOCKED, "{} {}", held.kind, held.message);
        let pending = panel.pending();
        assert_eq!(pending.len(), 1, "one hold");
        let id = pending[0].id.as_str().to_string();
        let png = layer.held_picture(&id).expect("the hold carries the element's picture");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert!(layer.held_picture("no-such-hold").is_none());
        let info = layer.mgr.list();
        let hold = crate::services::hold_view(&pending[0], panel.origin(&pending[0].id), &[], &[], &[], &info, &[]);
        assert_eq!(hold.origin, crate::services::OriginView::Web { session: name.clone(), origin: Some(info[0].origin.clone()) });
        assert!(hold.command.contains("Delete") || hold.summary.contains("Delete") || hold.command.contains("click"), "{}", hold.command);

        // 6. The user gives the session to another conversation.
        let who2 = ConversationId::native("test-window-web-b").unwrap();
        let previous = layer.mgr.takeover(&name, &who2, Consent::Granted).unwrap();
        assert_eq!(previous.as_ref(), Some(&who));
        assert_eq!(web_rows_with(&layer.mgr, other).remove(0).holder.map(|h| h.id), Some(who2.id8().to_string()));

        // 7. The end of the login ends everything: the session, the profile, the browser.
        let during = browsers_using(&profiles);
        assert!(!during.is_empty(), "a browser runs on the session's profile");
        let view3 = {
            let ch3 = Arc::new(|_m: Frame| -> Result<(), SinkClosed> { Ok(()) });
            layer.open_view(s.clone(), ch3)
        };
        let _ = view3;
        assert_eq!(layer.views.count(), 1);
        assert_eq!(layer.end("login_ended", "the user logged out").await, 1, "one session was running");
        assert!(layer.mgr.list().is_empty() && web_rows_with(&layer.mgr, other).is_empty());
        assert_eq!(layer.views.count(), 0);
        assert!(!runtime.join("web").exists(), "the profiles and downloads are gone");
        let until = Instant::now() + Duration::from_secs(10);
        while !browsers_using(&profiles).is_empty() {
            assert!(Instant::now() < until, "a browser process is left: {:?}", browsers_using(&profiles));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(s.web().end_reason().is_some());
        assert!(matches!(layer.prompts.view().questions.as_slice(), []));
        page.abort();

        // The password is in no event, tool result, audit line or incident the window kept.
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD), "the audit log has no password");
        let events = told.lock().unwrap().join("\n");
        assert!(!events.contains(PASSWORD), "no event has the password");
        for r in &results {
            assert!(!r.contains(PASSWORD), "a tool result has the password: {r}");
        }
        assert!(!audit_text.contains("agent-typed-text") && !audit_text.contains("zażółć"), "no typed text in the audit log");
        for kind in ["web_opened", "web_origin_allowed", "web_paused", "web_resumed", "web_ended", "web_user_asked"] {
            if kind != "web_user_asked" {
                assert!(audit_text.contains(kind), "the audit log records {kind}");
            }
        }
    }

    #[test]
    fn the_user_navigates_and_manages_tabs_while_in_control() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_user_navigation(&container));
    }

    /// The audit records of a kind, as JSON.
    fn records(path: &Path, kind: &str) -> Vec<serde_json::Value> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v.to_string().contains(&format!("\"{kind}\"")))
            .collect()
    }

    async fn run_user_navigation(c: &Container) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", c.http)).await.is_err() {
            assert!(Instant::now() < deadline, "the test pages did not listen");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Writer::open(&audit_path, WriterConfig { device_id: "device-test-web-user-nav".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let mut st = settings(&dir.path().join("run"), &dir.path().join("data"), Some("user-test".into()));
        st.question_timeout = Duration::from_secs(30);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WebPromptsView>();
        let layer = Arc::new(WebLayer::new(audit.clone(), st, move |v| drop(tx.send(v))).unwrap());
        // The fake page answers every question with "yes" and keeps what was asked.
        let asked = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
        let page = {
            let (layer, asked) = (Arc::downgrade(&layer), asked.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    for q in v.questions {
                        if answered.contains(&q.id) {
                            continue;
                        }
                        answered.push(q.id);
                        asked.lock().unwrap().push((q.kind, q.origin.clone()));
                        let Some(layer) = layer.upgrade() else { return };
                        let r = match q.kind {
                            "origin" => layer.prompts.answer(q.id, WebChoice::Allow, None, None),
                            "certificate" => layer.prompts.answer(q.id, WebChoice::Accept, None, None),
                            other => panic!("unexpected question {other}"),
                        };
                        r.unwrap();
                    }
                }
            })
        };
        let questions = || asked.lock().unwrap().clone();
        let code_of = |e: Result<(), ApiError>| e.expect_err("an error").code;

        let who = ConversationId::native("test-window-web-user-nav").unwrap();
        let home = format!("http://127.0.0.1:{}", c.http);
        let v = layer.mgr.open(&who, &format!("{home}/table"), "check the user's navigation", None).await.expect("open");
        let name = v["session"].as_str().unwrap().to_string();
        assert!(questions().is_empty(), "the agent's own origin is allowed without a question");
        let tabs = |layer: &WebLayer| layer.mgr.user_tabs(&name).expect("the session");

        // 1. Without control nothing the user does reaches the page; `web_tabs` is allowed at any time.
        let before = tabs(&layer);
        assert_eq!(before.1.len(), 1);
        assert_eq!(before.0.as_deref(), Some(before.1[0].tab.as_str()));
        let first = before.1[0].tab.clone();
        for r in [
            layer.mgr.user_navigate(&name, &format!("{home}/long")).await,
            layer.mgr.user_back(&name).await,
            layer.mgr.user_tab_select(&name, &first).await,
            layer.mgr.user_tab_close(&name, &first).await,
            layer.mgr.user_tab_new(&name, None).await,
        ] {
            assert_eq!(code_of(r.map_err(user_failed)), "not_in_control");
        }
        assert_eq!(tabs(&layer).1, before.1, "nothing changed");
        assert!(layer.mgr.user_tabs("ai-web-nothing").is_none());
        assert_eq!(user_failed(layer.mgr.user_navigate("ai-web-nothing", &home).await.unwrap_err()).data["kind"], "no_session");

        // 2. In control: a typed origin that is new to the session is not asked about.
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        let other = format!("http://localhost:{}", c.http);
        layer.mgr.user_navigate(&name, &format!("{other}/long")).await.expect("navigate to a typed origin");
        let (_, list) = tabs(&layer);
        assert!(list[0].url.starts_with(&format!("{other}/long")), "{:?}", list[0]);
        assert!(questions().is_empty(), "typing an origin approves it: {:?}", questions());

        // 3. Addresses that are not http or https are refused with a stable code and the page stays.
        for bad in ["javascript:alert(1)", "file:///etc/hostname", "data:text/html,hello", "chrome://version", "about:blank", "not a url"] {
            let e = layer.mgr.user_navigate(&name, bad).await.map_err(user_failed).expect_err(bad);
            assert_eq!(e.code, "bad_url", "{bad}");
        }
        assert_eq!(code_of(layer.mgr.user_tab_new(&name, Some("javascript:alert(1)")).await.map_err(user_failed)), "bad_url");
        assert_eq!(tabs(&layer).1.len(), 1, "a refused address opened no tab");
        assert!(tabs(&layer).1[0].url.starts_with(&format!("{other}/long")));

        // 4. A redirect to another new origin is still a question (and an unknown certificate on it another one).
        let https = format!("https://127.0.0.1:{}", c.https);
        layer.mgr.user_navigate(&name, &format!("{home}/redirect?to={https}/login")).await.expect("navigate through a redirect");
        // The fake page answers on its own task: wait (bounded) for both questions instead of reading once.
        let until = Instant::now() + Duration::from_secs(20);
        while questions().len() < 2 {
            assert!(Instant::now() < until, "the redirect's origin and certificate questions did not arrive: {:?}", questions());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let q = questions();
        assert_eq!(q.iter().map(|(k, _)| *k).collect::<Vec<_>>(), ["origin", "certificate"], "{q:?}");
        assert_eq!(q[0].1, https, "the question is about the redirect's origin, not the typed one");
        // The tab's URL follows the navigation on the browser's own task (job-y1z: a snapshot taken right after the
        // questions arrived could still show the page before): wait, bounded, for the URL instead of reading it once.
        let wait_url = |layer: &WebLayer, prefix: String| {
            let mgr = layer.mgr.clone();
            let name = name.clone();
            async move {
                let until = Instant::now() + Duration::from_secs(20);
                loop {
                    let list = mgr.user_tabs(&name).expect("the session").1;
                    if list[0].url.starts_with(&prefix) {
                        return;
                    }
                    assert!(Instant::now() < until, "the tab did not reach {prefix}: {list:?}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        wait_url(&layer, format!("{https}/login")).await;

        // 5. Back goes to the page before.
        layer.mgr.user_back(&name).await.expect("back");
        wait_url(&layer, format!("{other}/long")).await;

        // 6. Tabs: new (empty, then with an address), select, close.
        layer.mgr.user_tab_new(&name, None).await.expect("a new tab");
        let (active, list) = tabs(&layer);
        assert_eq!(list.len(), 2);
        assert_eq!(active.as_deref(), Some(list[1].tab.as_str()), "the new tab is the active one");
        let second = list[1].tab.clone();
        layer.mgr.user_tab_new(&name, Some(&format!("{home}/events"))).await.expect("a new tab with an address");
        let (active, list) = tabs(&layer);
        assert_eq!(list.len(), 3);
        let third = list[2].tab.clone();
        assert_eq!(active.as_deref(), Some(third.as_str()));
        // The address and the title come with the browser's events, after the call has returned: wait, bounded, for both.
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let tab = tabs(&layer).1.remove(2);
            if tab.url.starts_with(&format!("{home}/events")) && !tab.title.is_empty() {
                break;
            }
            assert!(Instant::now() < until, "the new tab did not get its address and title: {tab:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        layer.mgr.user_tab_select(&name, &first).await.expect("select");
        assert_eq!(tabs(&layer).0.as_deref(), Some(first.as_str()));
        assert_eq!(layer.mgr.session(&name).unwrap().current_tab(), first, "the agents' tab follows the user's choice");
        assert_eq!(user_failed(layer.mgr.user_tab_select(&name, "no-such-tab").await.unwrap_err()).data["kind"], "no_such_tab");
        layer.mgr.user_tab_select(&name, &third).await.unwrap();
        layer.mgr.user_tab_close(&name, &third).await.expect("close the active tab");
        // The browser reports the closed tab after it has answered.
        let left = async |n: usize| {
            let until = Instant::now() + Duration::from_secs(20);
            while tabs(&layer).1.len() != n {
                assert!(Instant::now() < until, "not {n} tabs: {:?}", tabs(&layer).1);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        left(2).await;
        let (active, list) = tabs(&layer);
        assert!(active.is_some() && list.iter().any(|t| Some(&t.tab) == active.as_ref()), "the active tab is one that is left: {active:?}");
        layer.mgr.user_tab_close(&name, &second).await.expect("close");
        left(1).await;
        assert_eq!(user_failed(layer.mgr.user_tab_close(&name, &first).await.unwrap_err()).data["kind"], "last_tab", "the only tab stays");

        // 7. The rows of the sessions panel carry the same tabs.
        let row = web_rows_with(&layer.mgr, |c| HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }).remove(0);
        assert_eq!(row.web.unwrap().tabs.len(), 1);

        let user = |kind: &str, field: &str, value: &str| {
            records(&audit_path, kind).into_iter().filter(|v| v.to_string().contains("\"by\":\"user\"") && v.to_string().contains(&format!("\"{field}\":\"{value}\""))).count()
        };
        // The browser's events are recorded on the session's own task, as the user's act only while the user has the
        // control (job-y1z): wait, bounded, until the events of steps 5 and 6 are in the log before control goes back.
        let until = Instant::now() + Duration::from_secs(20);
        while user("web_navigated", "url", &format!("{other}/long")) < 2 || user("web_navigated", "url", &format!("{home}/events")) < 1 || user("web_tab", "action", "opened") < 2 {
            assert!(Instant::now() < until, "the user's navigation and tab records did not arrive: {:?} {:?}", records(&audit_path, "web_navigated"), records(&audit_path, "web_tab"));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 8. Control back to the agents: the user's commands are refused again.
        assert!(layer.mgr.resume_by_user(&name).await.is_some());
        assert_eq!(code_of(layer.mgr.user_navigate(&name, &format!("{home}/long")).await.map_err(user_failed)), "not_in_control");

        // 9. The audit log: every user action with the user as the actor, no conversation.
        println!("sample record: {}", records(&audit_path, "web_navigated").last().map(|v| v.to_string()).unwrap_or_default());
        assert!(user("web_origin_allowed", "origin", &other) >= 1, "the typed origin is approved by the user");
        assert!(records(&audit_path, "web_origin_allowed").iter().any(|v| v.to_string().contains(&https) && !v.to_string().contains("\"cause\":\"typed\"")), "the redirect's origin is approved through the question");
        assert!(user("web_navigated", "url", &format!("{other}/long")) >= 1, "the typed navigation");
        assert!(records(&audit_path, "web_navigated").iter().any(|v| v.to_string().contains(&format!("{https}/login"))), "the redirect's target is recorded (as the page's act: the redirect is not the user's)");
        assert!(user("web_navigated", "url", &format!("{other}/long")) >= 2, "the back navigation");
        assert!(user("web_navigated", "url", &format!("{home}/events")) >= 1, "the new tab's address");
        assert!(user("web_tab", "action", "opened") >= 2, "the two new tabs");
        assert!(user("web_tab", "action", "switch") >= 2);
        assert!(user("web_tab", "action", "close") >= 2);
        let agent_acts = records(&audit_path, "web_navigated").into_iter().filter(|v| v.to_string().contains("\"by\":\"agent\"")).count();
        assert_eq!(agent_acts, 1, "only the agent's own open is attributed to the agent");
        for kind in ["web_navigated", "web_tab"] {
            for v in records(&audit_path, kind) {
                let s = v.to_string();
                if s.contains("\"by\":\"user\"") {
                    assert!(!s.contains(who.as_str()), "a user action is not attributed to the agent's conversation: {s}");
                }
            }
        }

        layer.end("login_ended", "test over").await;
        page.abort();
    }

    /// job-grqo: the session's row says that a page was not loaded because of its certificate, and stops when it is.
    #[test]
    fn the_row_says_that_a_certificate_was_not_accepted() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_certificate_row(&container));
    }

    async fn run_certificate_row(c: &Container) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", c.https)).await.is_err() {
            assert!(Instant::now() < deadline, "the test pages did not listen");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-web-cert-row".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let mut st = settings(&dir.path().join("run"), &dir.path().join("data"), Some("user-test".into()));
        st.question_timeout = Duration::from_secs(2);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WebPromptsView>();
        let layer = Arc::new(WebLayer::new(audit, st, move |v| drop(tx.send(v))).unwrap());
        let who = ConversationId::native("test-window-web-cert-row").unwrap();
        let origin = format!("https://127.0.0.1:{}", c.https);
        // Nobody answers the question.
        let v = layer.mgr.open(&who, &format!("{origin}/table?view=FAKE-query"), "check the row", None).await.expect("open");
        let name = v["session"].as_str().unwrap().to_string();
        let row = || serde_json::to_value(&web_rows_with(&layer.mgr, other)[0]).unwrap()["web"]["certificate_refused"].clone();
        let said = row();
        assert_eq!(said, json!({"origin": origin, "url": format!("{origin}/table"), "error": "ERR_CERT_AUTHORITY_INVALID", "reason": "timeout"}));

        // The person tries again with the row's address, and accepts.
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        while rx.try_recv().is_ok() {}
        let again = {
            let (layer, name, url) = (layer.clone(), name.clone(), said["url"].as_str().unwrap().to_string());
            tokio::spawn(async move { layer.mgr.user_navigate(&name, &url).await })
        };
        let q = loop {
            let v = tokio::time::timeout(Duration::from_secs(20), rx.recv()).await.expect("asked again").unwrap();
            if let Some(q) = v.questions.into_iter().find(|q| q.kind == "certificate") {
                break q;
            }
        };
        assert!(row().is_null(), "gone with the new navigation: {}", row());
        layer.prompts.answer(q.id, WebChoice::Accept, None, None).unwrap();
        again.await.unwrap().expect("the page");
        assert!(row().is_null(), "{}", row());
        assert_eq!(layer.mgr.user_tabs(&name).unwrap().1[0].url, format!("{origin}/table"));
        layer.end("login_ended", "test over").await;
    }

    /// The reference of an element of the opened page, waited for (bounded); a failure says what the open gave and what the
    /// page shows (job-xbb4, job-3t4y: `expect` told neither).
    async fn element(mgr: &WebManager, who: &ConversationId, name: &str, role: &str, called: &str, opened: &serde_json::Value) -> String {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let snap = mgr.snapshot(who, Some(name)).await.expect("snapshot");
            if let Some((reference, _, _)) = partnerit_web_tools::find_element(snap["text"].as_str().unwrap(), Some(role), Some(called)) {
                return reference;
            }
            assert!(Instant::now() < until, "no {role} {called:?} within 20 s; the open gave {opened}; the page: {snap}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// A tab the page opens itself (`target=_blank`) reaches the sessions list well before the 1 s tick.
    #[test]
    fn a_tab_the_page_opens_reaches_the_rows_at_once() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(page_opens_tab(&container));
    }

    async fn page_opens_tab(c: &Container) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", c.http)).await.is_err() {
            assert!(Instant::now() < deadline, "the test pages did not listen");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-web-tabs".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let (approvals, _panel) = Approvals::new(audit.clone(), ApprovalsConfig::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
        let st = settings(&dir.path().join("run"), &dir.path().join("data"), Some("user-test".into()));
        let layer = Arc::new(WebLayer::new(audit, st, |_| {}).unwrap());
        layer.mgr.set_approvals(approvals);
        let who = ConversationId::native("test-window-web-tabs").unwrap();
        let v = layer.mgr.open(&who, &format!("http://127.0.0.1:{}/widgets", c.http), "tabs", None).await.expect("open");
        let name = v["session"].as_str().unwrap().to_string();
        let link = element(&layer.mgr, &who, &name, "link", "link with target=_blank", &v).await;
        assert_eq!(web_rows_with(&layer.mgr, other).remove(0).web.unwrap().tabs.len(), 1);

        // What `sessions::watch` does on a change of the web manager: wait, settle, read the rows. Every time the
        // rows differ from the last ones is an emission.
        let seen = Arc::new(Mutex::new(Vec::<(Instant, usize)>::new()));
        let watcher = {
            let (mgr, seen) = (layer.mgr.clone(), seen.clone());
            let mut changes = mgr.subscribe();
            tokio::spawn(async move {
                let mut last = 1usize;
                while changes.changed().await.is_ok() {
                    crate::sessions::settle_web(&mut changes, Duration::from_millis(100)).await;
                    let tabs = web_rows_with(&mgr, other).first().and_then(|r| r.web.as_ref().map(|w| w.tabs.len())).unwrap_or(0);
                    if tabs != last {
                        last = tabs;
                        seen.lock().unwrap().push((Instant::now(), tabs));
                    }
                }
            })
        };
        let emissions = || seen.lock().unwrap().len();
        let clicked = Instant::now();
        layer.mgr.click(&who, Some(&name), &link, None).await.expect("click");
        let clicked = clicked.max(Instant::now() - Duration::from_millis(1));
        let until = Instant::now() + Duration::from_secs(5);
        let at = loop {
            if let Some((t, 2)) = seen.lock().unwrap().first().copied() {
                break t;
            }
            assert!(Instant::now() < until, "the rows never showed the page's new tab");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let late = at.saturating_duration_since(clicked);
        println!("new tab in the rows {late:?} after the click returned");
        assert!(late < Duration::from_millis(500), "the rows lagged: {late:?}");

        // Closing it is shown as fast, and the whole thing stayed a few emissions (no flood).
        let closed = Instant::now();
        layer.mgr.tabs(&who, Some(&name), "close", Some("2")).await.expect("close the tab");
        let until = Instant::now() + Duration::from_secs(5);
        let at = loop {
            if let Some((t, 1)) = seen.lock().unwrap().get(1).copied() {
                break t;
            }
            assert!(Instant::now() < until, "the rows never showed the closed tab");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let late = at.saturating_duration_since(closed);
        println!("closed tab in the rows {late:?} after the call");
        assert!(late < Duration::from_millis(500), "the rows lagged: {late:?}");
        assert_eq!(emissions(), 2, "one emission per change of the tab count: {:?}", seen.lock().unwrap().iter().map(|e| e.1).collect::<Vec<_>>());
        watcher.abort();
        layer.mgr.close(&who, Some(&name)).await.ok();
    }

    /// job-o4rp: the browser answers a new size only when the page has drawn at it, and a page that is on its way to another
    /// one, busy or behind a script dialog may not for a long time. The view gets its picture all the same, opened and
    /// resized as the window does it.
    #[test]
    fn a_page_that_does_not_answer_the_new_size_gives_the_view_a_picture() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // A server for each page: a panel has one session.
            async fn serve() -> u16 {
                let server = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                let port = server.local_addr().unwrap().port();
                tokio::spawn(async move {
                    while let Ok((mut c, _)) = server.accept().await {
                        tokio::spawn(async move {
                            let mut b = [0u8; 4096];
                            let n = c.read(&mut b).await.unwrap_or(0);
                            let request = String::from_utf8_lossy(&b[..n]).into_owned();
                            let script = match request.split(' ').nth(1).unwrap_or_default() {
                                "/still" => "",
                                "/busy" => "setInterval(() => { const end = performance.now() + 350; while (performance.now() < end); }, 10)",
                                "/leaves" => "setTimeout(() => { location.href = '/never' }, 1500)",
                                "/asks" => "setTimeout(() => alert('FAKE'), 1500)",
                                // The answer never comes.
                                _ => return std::future::pending().await,
                            };
                            let page = format!("<!doctype html><title>A page</title><h1>A page</h1><script>{script}</script>");
                            let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
                        });
                    }
                });
                port
            }
            let dir = tempfile::tempdir().unwrap();
            let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-web-size".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
            let st = settings(&dir.path().join("run"), &dir.path().join("data"), Some("user-test".into()));
            let layer = Arc::new(WebLayer::new(audit, st, |_| {}).unwrap());
            let cases = ["still", "busy", "leaves", "asks"].map(|path| {
                let layer = layer.clone();
                tokio::spawn(async move {
                    let who = ConversationId::native(&format!("test-window-web-size-{path}")).unwrap();
                    let port = serve().await;
                    let v = layer.mgr.open(&who, &format!("http://127.0.0.1:{port}/{path}"), "a page", None).await.map_err(|e| println!("open failed: {} {}", e.kind, e.message)).unwrap();
                    let name = v["session"].as_str().unwrap().to_string();
                    let session = layer.mgr.session(&name).unwrap();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let messages = Arc::new(Mutex::new(Vec::<String>::new()));
                    let sink = {
                        let messages = messages.clone();
                        Arc::new(move |m: Frame| -> Result<(), SinkClosed> {
                            messages.lock().unwrap().push(match m {
                                Frame::Raw(_) => "picture".into(),
                                Frame::Json(j) => j.to_string(),
                            });
                            Ok(())
                        })
                    };
                    let started = Instant::now();
                    layer.open_view(session, sink);
                    // As the window: a moment after the view runs, the page gets the panel's size.
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    let resizing = {
                        let (layer, name) = (layer.clone(), name.clone());
                        tokio::spawn(async move { crate::web_view::resize(&layer, &name, 1500, 900).await })
                    };
                    // A size other than the one the browser starts with (a page with a dialog open gives a smaller one).
                    let resized = || messages.lock().unwrap().iter().any(|m| m.contains("\"size\"") && !m.contains("1280"));
                    let (mut first, mut sized) = (None, None);
                    while started.elapsed() < Duration::from_secs(12) && (first.is_none() || sized.is_none()) {
                        if first.is_none() && messages.lock().unwrap().iter().any(|m| m == "picture") {
                            first = Some(started.elapsed());
                        }
                        if sized.is_none() && resized() {
                            sized = Some(started.elapsed());
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    println!("{path}: first picture {first:?}, the panel's size {sized:?}, resize answered: {}, messages {:?}", resizing.is_finished(), messages.lock().unwrap().iter().filter(|m| *m != "picture").collect::<Vec<_>>());
                    (path, first, sized)
                })
            });
            let mut late = Vec::new();
            for c in cases {
                let (path, first, sized) = c.await.unwrap();
                if [first, sized].iter().any(|t| t.is_none_or(|t| t > Duration::from_secs(5))) {
                    late.push((path, first, sized));
                }
            }
            layer.end("login_ended", "test over").await;
            assert!(late.is_empty(), "no picture or not the panel's size, or late: {late:?}");
        });
    }
}
