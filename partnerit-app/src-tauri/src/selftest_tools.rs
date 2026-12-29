//! Test-only access to the application's tools for the window self-test. This module exists only with the
//! `ui-selftest` feature (see `main.rs`), which also turns on `partnerit-mcp/test-driver`; a default-feature build has neither,
//! and `scripts/check-release-has-no-test-driver.sh` fails when this module is reachable without the feature or its
//! command names are in a default-feature executable.
//!
//! * `selftest_tool_call` runs one tool call through the core's MCP host, as if it came from an agent of one of the
//!   core's two fixed test conversations (same login check, same audit records; no agent is started), and
//!   `selftest_ssh_state` reports what is left of the core's SSH layer. They are the core's own test-only commands
//!   (`test_tool_call`, `test_ssh_state`, `partnerit-core/src/test_driver.rs`), so they answer only from a core built
//!   with the `test-driver` feature; `tests/e2e-window.sh` puts such a core next to the self-test's window.
//! * `selftest_agent_start` starts an agent with a first prompt and a model (the paid cases) and `selftest_agent_state`
//!   reports the agent programs started and still running (by exact pid), the launch directories left, the MCP socket,
//!   the tools and the launches. They are the core's test-only `test_agent_start` and `test_agent_state`: the agents run
//!   in the core, so the window only asks it, and adds what only the test's environment knows (the work directory of the
//!   agent case, the CLI and the model of a paid run).
//! * [`core_test_args`]: the options of the core the run asks for. The core is started with an environment made from the
//!   account alone, so nothing reaches it through variables: `PARTNERIT_SELFTEST_TUNING` (the timers of the core's login,
//!   so a revocation is seen within seconds and a login can come too late), `PARTNERIT_SELFTEST_GUARD_S` (the wait for an
//!   agent launch's guard), `PARTNERIT_SELFTEST_CORE_PATH` (the core's search path: the stand-in CLI first, or no CLI at
//!   all) and `PARTNERIT_SELFTEST_CORE_HOME` (the core's `HOME`) become its options.
//! * [`hold_before_complete`]: `PARTNERIT_SELFTEST_LOGIN_HOLD=<n>` holds the n-th login redirect the view catches, before
//!   it is handed to the core, until the script has done its part (the login-refused case revokes the device there).
//! * `selftest_link_gap` breaks the link to the active core and holds the next link for a time, and
//!   `selftest_observe_host` has the core record a new host a moment later: together they make an event happen in a
//!   gap of the link, which the page must find again after the link is up (`core-events-missed`).
//! * `selftest_ssh_target` gives the page the test container's address and its visibly fake password from the test's
//!   environment (`PARTNERIT_SELFTEST_SSH_TARGET`, `PARTNERIT_SELFTEST_SSH_PORT`, `PARTNERIT_SELFTEST_SSH_PASSWORD`); the page types the
//!   password into the password window like a user. It is never in a file of the repository.
//! * `selftest_web_target` gives the web case the test pages' address (`PARTNERIT_SELFTEST_WEB_URL`).
//! * `selftest_pids_alive` says which of the given processes still run.
//! * `selftest_display_windows` lists the separate windows of display sessions with their titles and inner sizes, and
//!   `selftest_display_window_close` closes one as the person's close button does (the display-window case).
//! * `selftest_entra_ask` puts a question for a Microsoft sign-in on the list of the active core's questions, with a fake
//!   authority at 127.0.0.1 behind it, or takes it off again (without `page`); `selftest_entra_seen` says how the sign-in views are titled
//!   and what answer the last sign-in had (the entra case). The core itself has no such question, so the answer ends here.
//! * `selftest_core_children` lists the running child processes of the self-test's core (its terminals, sessions and
//!   agents): the core outlives a logout, what it ran must not.
//! * `selftest_core_token` says where the core keeps its refresh token and whether it holds one (no token).
//! * The login view (`login_view.rs`): [`login_view_builder`] injects a script that fills the server's own login page
//!   with the test account (`PARTNERIT_SELFTEST_EMAIL`, `PARTNERIT_SELFTEST_PASSWORD`) and submits it;
//!   [`login_view_opened`] writes the current TOTP code into the page every second (`window.__partneritTotp`, from the
//!   secret in `PARTNERIT_SELFTEST_TOTP_FILE`), because it changes every 30 seconds and the script must not hold the
//!   secret (spike 9.0b, section 4). The redirect then leaves the view through the navigation handler as in the product.
//! * [`token_copy_place`]: the window's copies of the cores' refresh tokens are files (mode 0600) under
//!   `PARTNERIT_SELFTEST_DIR/key-store`, so the next run's window can hand the copy to its new core. They hold the test
//!   server's tokens of the fake test account only.
//!
//! Everything answers only when `PARTNERIT_UI_SELFTEST=1`.

use crate::core_link::{CoreLink, PageError};
use crate::links::Links;
use crate::error::ApiError;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::State;

fn enabled() -> Result<(), ApiError> {
    if crate::selftest::enabled() {
        Ok(())
    } else {
        Err(ApiError::new("not_available"))
    }
}

#[derive(Serialize)]
pub struct SshTarget {
    pub target: String,
    pub port: u16,
    pub password: String,
}

#[tauri::command]
pub fn selftest_ssh_target() -> Result<SshTarget, ApiError> {
    enabled()?;
    let get = |k: &str| std::env::var(k).map_err(|_| ApiError::with("not_available", json!({ "detail": k })));
    Ok(SshTarget {
        target: get("PARTNERIT_SELFTEST_SSH_TARGET")?,
        port: get("PARTNERIT_SELFTEST_SSH_PORT")?.parse().map_err(|_| ApiError::new("not_available"))?,
        password: get("PARTNERIT_SELFTEST_SSH_PASSWORD")?,
    })
}

/// The RDP case's own target (`PARTNERIT_SELFTEST_RDP_TARGET`, `_PORT`, `_PASSWORD`); it falls back to nothing.
#[tauri::command]
pub fn selftest_rdp_target() -> Result<SshTarget, ApiError> {
    enabled()?;
    let get = |k: &str| std::env::var(k).map_err(|_| ApiError::with("not_available", json!({ "detail": k })));
    Ok(SshTarget {
        target: get("PARTNERIT_SELFTEST_RDP_TARGET")?,
        port: get("PARTNERIT_SELFTEST_RDP_PORT")?.parse().map_err(|_| ApiError::new("not_available"))?,
        password: get("PARTNERIT_SELFTEST_RDP_PASSWORD")?,
    })
}

/// The direct case's VNC target (`PARTNERIT_SELFTEST_VNC_TARGET`, `_PORT`, `_PASSWORD`): the TigerVNC container of the
/// test, reached directly. The password is the image's visibly fake one.
#[tauri::command]
pub fn selftest_vnc_target() -> Result<SshTarget, ApiError> {
    enabled()?;
    let get = |k: &str| std::env::var(k).map_err(|_| ApiError::with("not_available", json!({ "detail": k })));
    Ok(SshTarget {
        target: get("PARTNERIT_SELFTEST_VNC_TARGET")?,
        port: get("PARTNERIT_SELFTEST_VNC_PORT")?.parse().map_err(|_| ApiError::new("not_available"))?,
        password: get("PARTNERIT_SELFTEST_VNC_PASSWORD")?,
    })
}

#[derive(Serialize)]
pub struct WebTarget {
    /// The address of the test pages (`http://127.0.0.1:<port>`), as the page opens it through `tmux_web_open`.
    pub url: String,
}

/// The web case's own target (`PARTNERIT_SELFTEST_WEB_URL`: the base address of the test pages container,
/// `tests/web/`). The pages hold visibly fake passwords; nothing secret is passed.
#[tauri::command]
pub fn selftest_web_target() -> Result<WebTarget, ApiError> {
    enabled()?;
    let url = std::env::var("PARTNERIT_SELFTEST_WEB_URL").map_err(|_| ApiError::with("not_available", json!({ "detail": "PARTNERIT_SELFTEST_WEB_URL" })))?;
    Ok(WebTarget { url })
}

#[derive(Serialize, serde::Deserialize)]
pub struct CallResult {
    pub text: String,
    pub is_error: bool,
}

/// One tool call through the core's test driver, from its test conversation or, with `second`, from its second one (the
/// sessions case).
#[tauri::command]
pub async fn selftest_tool_call(links: State<'_, Arc<Links>>, tool: String, arguments: Value, second: Option<bool>) -> Result<CallResult, PageError> {
    enabled()?;
    let result = links.route(None)?.call_json("test_tool_call", json!({ "tool": tool, "args": arguments, "second": second.unwrap_or(false) })).await?;
    serde_json::from_value(result).map_err(|_| PageError::new("parse_error"))
}

/// What is left of the core's SSH layer (the core's test-only `test_ssh_state`): `{running, sessions, ssh_processes,
/// askpass_socket}`.
#[tauri::command]
pub async fn selftest_ssh_state(links: State<'_, Arc<Links>>) -> Result<Value, PageError> {
    enabled()?;
    Ok(links.route(None)?.call_json("test_ssh_state", Value::Null).await?)
}

/// The text of the last clipboard write of the page, kept in memory instead of the real clipboard while the self-test runs
/// (`clipboard.rs`), so that the self-test neither changes the person's clipboard nor reads it; `null` before the first one.
#[tauri::command]
pub fn selftest_clipboard_last() -> Result<Option<String>, ApiError> {
    enabled()?;
    Ok(crate::clipboard::last_selftest_write())
}

/// The test environment's value `name`, when it is set and not empty.
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The options of the core that this run asks for (`partnerit-core/src/test_driver.rs`): `--test-login-tuning <timers>`
/// from `PARTNERIT_SELFTEST_TUNING` (`tick=1,renew=3,…`: the revocation is seen within seconds, the login-timeout case
/// adds `timeout=0`), `--test-guard-wait <seconds>` from `PARTNERIT_SELFTEST_GUARD_S`, `--test-home <dir>` from
/// `PARTNERIT_SELFTEST_CORE_HOME` and the core's own `--path <dirs>` from `PARTNERIT_SELFTEST_CORE_PATH`.
pub fn core_test_args() -> Vec<std::ffi::OsString> {
    if enabled().is_err() {
        return Vec::new();
    }
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    for (variable, flag) in [
        ("PARTNERIT_SELFTEST_TUNING", "--test-login-tuning"),
        ("PARTNERIT_SELFTEST_GUARD_S", "--test-guard-wait"),
        ("PARTNERIT_SELFTEST_CORE_HOME", "--test-home"),
        ("PARTNERIT_SELFTEST_CORE_PATH", "--path"),
    ] {
        if let Some(value) = env(variable) {
            args.extend([flag.into(), value.into()]);
        }
    }
    args
}

/// Starts an agent like the page's "Start agent", with two test-only options: a first prompt for the CLI and a model
/// (the paid cases of `tests/e2e-window.sh` use them). The core's `agent_start` cannot be given a prompt or a model.
#[tauri::command]
pub async fn selftest_agent_start(links: State<'_, Arc<Links>>, request: Value, prompt: Option<String>, model: Option<String>) -> Result<Value, PageError> {
    enabled()?;
    Ok(links.route(None)?.call_json("test_agent_start", json!({ "request": request, "prompt": prompt, "model": model })).await?)
}

/// `selftest_observe_host`: the core records a new host `name` in its registry `after_ms` later and announces it like a
/// connect does (`registry_host_observed`).
#[tauri::command]
pub async fn selftest_observe_host(links: State<'_, Arc<Links>>, name: String, after_ms: u64) -> Result<Value, PageError> {
    enabled()?;
    Ok(links.route(None)?.call_json("test_observe_host", json!({ "after_ms": after_ms, "name": name })).await?)
}

/// When the next link of a core may be taken, in milliseconds since the epoch (`selftest_link_gap`); 0 for no hold.
static GAP_UNTIL_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// `selftest_link_gap`: breaks the link to the active core as a transport failure would and holds the next link for
/// `ms`, so the core can emit events the window does not get (a gap).
#[tauri::command]
pub fn selftest_link_gap(links: State<'_, Arc<Links>>, ms: u64) -> Result<(), PageError> {
    enabled()?;
    GAP_UNTIL_MS.store(now_ms() + ms, std::sync::atomic::Ordering::SeqCst);
    links.route(None)?.break_link();
    Ok(())
}

/// Waits while a gap of `selftest_link_gap` lasts: called by the link before it takes the core again.
pub async fn hold_reconnect() {
    let until = GAP_UNTIL_MS.load(std::sync::atomic::Ordering::SeqCst);
    let now = now_ms();
    if until > now {
        tokio::time::sleep(std::time::Duration::from_millis(until - now)).await;
    }
}

/// The agent launches and their processes (the core's `test_agent_state`), with the test's own settings: the work
/// directory of the agent case (`PARTNERIT_SELFTEST_AGENT_WORKDIR`), the CLI of a paid run (`PARTNERIT_SELFTEST_AGENT_CLI`)
/// and its model (`PARTNERIT_SELFTEST_AGENT_MODEL`).
#[tauri::command]
pub async fn selftest_agent_state(links: State<'_, Arc<Links>>) -> Result<Value, PageError> {
    enabled()?;
    let mut state = links.route(None)?.call_json("test_agent_state", Value::Null).await?;
    if let Some(object) = state.as_object_mut() {
        for (key, variable) in [("workdir", "PARTNERIT_SELFTEST_AGENT_WORKDIR"), ("cli", "PARTNERIT_SELFTEST_AGENT_CLI"), ("model", "PARTNERIT_SELFTEST_AGENT_MODEL")] {
            object.insert(key.into(), env(variable).map(Value::from).unwrap_or(Value::Null));
        }
    }
    Ok(state)
}

/// Holds the login redirect the view catches for the `PARTNERIT_SELFTEST_LOGIN_HOLD`-th time (counted from 1) before it
/// goes to the core: the core's device id is written to `login-device` in the self-test's directory, the point is signalled
/// (`signal-login-hold`), and the redirect waits for a file `login-go` there (at most a minute). The login-refused case
/// revokes the device on the server in that time: the code of the redirect is issued, the token exchange has not happened.
pub async fn hold_before_complete(link: &CoreLink) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CAUGHT: AtomicU64 = AtomicU64::new(0);
    let (Some(at), Some(dir)) = (env("PARTNERIT_SELFTEST_LOGIN_HOLD").and_then(|n| n.parse::<u64>().ok()), env("PARTNERIT_SELFTEST_DIR")) else { return };
    if enabled().is_err() || CAUGHT.fetch_add(1, Ordering::SeqCst) + 1 != at {
        return;
    }
    let dir = std::path::PathBuf::from(dir);
    let device = link.call_json("auth.status", Value::Null).await.ok().and_then(|s| s.get("device_id").and_then(Value::as_str).map(str::to_string));
    let _ = std::fs::write(dir.join("login-device"), device.unwrap_or_default());
    signal("login-hold");
    for _ in 0..600 {
        if dir.join("login-go").exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Where the core keeps its refresh token and whether it holds one (`auth.status`, without the rest), so the stored case
/// can prove that the core took the window's copy after its restart.
#[tauri::command]
pub async fn selftest_core_token(links: State<'_, Arc<Links>>) -> Result<Value, PageError> {
    enabled()?;
    let status = links.route(None)?.call_json("auth.status", Value::Null).await?;
    Ok(status.get("refresh_token").cloned().unwrap_or(Value::Null))
}

/// The running child processes of the self-test's core (none when no core runs).
#[tauri::command]
pub fn selftest_core_children(links: State<'_, Arc<Links>>) -> Result<Vec<u32>, ApiError> {
    enabled()?;
    let Some(core) = links.shared().test_core() else { return Ok(Vec::new()) };
    let Ok(dir) = core.places().lock_dir() else { return Ok(Vec::new()) };
    let Some(pid) = partnerit_link::start::probe(&dir).ok().and_then(|h| h.pid()) else { return Ok(Vec::new()) };
    Ok(children_of(pid))
}

/// The running processes whose parent is `parent` (a zombie does not count).
fn children_of(parent: u32) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            // After the command name in parentheses: the state, then the parent's pid.
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                s.rsplit_once(')').is_some_and(|(_, rest)| {
                    let mut f = rest.split_whitespace();
                    let state = f.next().unwrap_or("Z");
                    state != "Z" && state != "X" && f.next().and_then(|p| p.parse::<u32>().ok()) == Some(parent)
                })
            })
        })
        .collect()
}

/// Marks a point of the run for the script that drives it (a file `signal-<name>` in the self-test's directory).
pub fn signal(name: &str) {
    if let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR") {
        let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("signal-{safe}")), b"");
    }
}

/// Which of the given process ids still run (a zombie does not count). The agent case uses it for the child processes of an
/// agent's program: they must be gone after the tab closed, not only the program itself.
#[tauri::command]
pub fn selftest_pids_alive(pids: Vec<u32>) -> Result<Vec<u32>, ApiError> {
    enabled()?;
    Ok(pids.into_iter().filter(|p| pid_runs(*p)).collect())
}

/// A separate window of a display session as the window system has it now.
#[derive(Serialize)]
pub struct DisplayWindowState {
    pub label: String,
    pub title: String,
    /// The inner size in logical pixels (the physical size divided by the window's scale factor).
    pub width: f64,
    pub height: f64,
    pub visible: bool,
}

/// The separate windows of display sessions that exist now (`display-<n>`, display_windows.rs), read from the real
/// windows: their titles and inner sizes, which the page of the main window cannot see.
#[tauri::command]
pub async fn selftest_display_windows(app: tauri::AppHandle) -> Result<Vec<DisplayWindowState>, ApiError> {
    enabled()?;
    use tauri::Manager as _;
    let failed = |e: tauri::Error| ApiError::with("window_failed", json!({ "detail": e.to_string() }));
    let mut out = Vec::new();
    for (label, window) in app.webview_windows() {
        if !label.starts_with(crate::display_windows::LABEL_PREFIX) {
            continue;
        }
        let size = window.inner_size().map_err(failed)?.to_logical::<f64>(window.scale_factor().map_err(failed)?);
        out.push(DisplayWindowState { title: window.title().map_err(failed)?, width: size.width, height: size.height, visible: window.is_visible().map_err(failed)?, label });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(out)
}

/// Closes a separate window of a display session the way the person's close button does: the close is requested and
/// the window is destroyed, so its `Destroyed` event reaches display_windows.rs.
#[tauri::command]
pub async fn selftest_display_window_close(app: tauri::AppHandle, label: String) -> Result<(), ApiError> {
    enabled()?;
    use tauri::Manager as _;
    if !label.starts_with(crate::display_windows::LABEL_PREFIX) {
        return Err(ApiError::new("not_a_display_window"));
    }
    let window = app.get_webview_window(&label).ok_or_else(|| ApiError::new("not_a_display_window"))?;
    window.close().map_err(|e| ApiError::with("window_failed", json!({ "detail": e.to_string() })))
}

/// What the last sign-in of the entra case would have told the core: `signed_in` or an error's code.
static ENTRA_ANSWER: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

/// Notes the answer of a Microsoft sign-in (`entra_view.rs`), without its token.
pub fn entra_answered(value: &partnerit_rdp::Secret) {
    use partnerit_rdp::entra::EntraAnswer;
    *ENTRA_ANSWER.lock().unwrap() = Some(match EntraAnswer::from_value(value) {
        Some(EntraAnswer::SignedIn(_)) => "signed_in",
        Some(EntraAnswer::Failed(e)) => e.code(),
        _ => "unreadable",
    });
}

/// The address the last sign-in in the system browser would have opened.
static ENTRA_BROWSER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Takes the place of the system browser while a self-test runs (`entra_view.rs`): the owner's browser stays closed.
pub fn entra_browser_started(url: &str) -> Option<bool> {
    enabled().ok()?;
    *ENTRA_BROWSER.lock().unwrap() = Some(url.to_string());
    Some(true)
}

/// Does in the system browser's place what the person does there: signs in at the fake authority. Returns the address the
/// browser would have opened (`first`: PartnerIT's page, without the account of its fragment), the one its link leads to
/// (`opened`: Microsoft's) and the one at which it would end.
#[tauri::command]
pub fn selftest_entra_browse() -> Result<Value, ApiError> {
    enabled()?;
    use crate::entra_view::fake_authority::{browse, through_the_first_page};
    let first = ENTRA_BROWSER.lock().unwrap().take().ok_or_else(|| ApiError::new("no_browser_started"))?;
    let opened = through_the_first_page(&first);
    let ended = browse(&opened);
    Ok(json!({ "first": first.split('#').next(), "opened": opened, "ended": ended }))
}

/// The question of the entra case and the core it is of. The core does not know it, so every list of that core's questions
/// gets it (`rdp_link.rs`): the page reads the list while it starts, and the core's answer would end the question.
static ENTRA_QUESTION: std::sync::Mutex<Option<(String, Value)>> = std::sync::Mutex::new(None);

pub fn entra_question(core: &str) -> Option<Value> {
    ENTRA_QUESTION.lock().unwrap().as_ref().filter(|(c, _)| c == core).map(|(_, q)| q.clone())
}

/// `page`: a new question for the active core, which has the number 900000, and what the fake page does; without it the
/// question goes.
#[tauri::command]
pub fn selftest_entra_ask(links: State<'_, Arc<Links>>, page: Option<crate::entra_view::fake_authority::Page>) -> Result<u64, ApiError> {
    enabled()?;
    const ID: u64 = 900_000;
    let core = links.active_id().ok_or_else(|| ApiError::new("core_not_linked"))?;
    let question = page.map(|page| {
        crate::entra_view::fake_authority::run(page);
        *ENTRA_ANSWER.lock().unwrap() = None;
        *ENTRA_BROWSER.lock().unwrap() = None;
        json!({
            "id": ID, "kind": crate::entra_view::KIND, "session": "user-srv01", "opened_by": "user", "purpose": "RDP tester@example.test@192.0.2.20:3389",
            "target": "192.0.2.20:3389", "fingerprint": "SHA256:00", "known_fingerprint": null, "server_name": null, "chain_valid": false,
            "account": "tester@example.test", "domain": null, "device_name": "srv01", "answerWithinMs": 300_000,
            "req_cnf": "eyJraWQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0",
        })
    });
    *ENTRA_QUESTION.lock().unwrap() = question.map(|q| (core.clone(), q));
    links.shared().rdp().prompts().core_event(&core, &json!({ "questions": [] }));
    Ok(ID)
}

/// `{titles, answer}` of the Microsoft sign-in.
#[tauri::command]
pub async fn selftest_entra_seen(app: tauri::AppHandle) -> Result<Value, ApiError> {
    enabled()?;
    use tauri::Manager as _;
    let titles: Vec<String> = app.webview_windows().into_iter().filter(|(l, _)| l.starts_with(crate::entra_view::LABEL_PREFIX)).filter_map(|(_, w)| w.title().ok()).collect();
    Ok(json!({ "titles": titles, "answer": *ENTRA_ANSWER.lock().unwrap() }))
}

fn pid_runs(pid: u32) -> bool {
    // The state letter follows the command name, which is in parentheses and may itself hold spaces and parentheses.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().chars().next().is_some_and(|c| c != 'Z' && c != 'X')))
}

// ---- the login view

/// The test account of the run, when it names one: (email, password, TOTP secret). An empty `PARTNERIT_SELFTEST_EMAIL`
/// names none, so nobody fills in the login view (the login-cancel case).
fn login_account() -> Option<(String, String, String)> {
    enabled().ok()?;
    let email = std::env::var("PARTNERIT_SELFTEST_EMAIL").ok().filter(|e| !e.is_empty())?;
    let password = std::env::var("PARTNERIT_SELFTEST_PASSWORD").ok()?;
    let secret = std::fs::read_to_string(std::env::var_os("PARTNERIT_SELFTEST_TOTP_FILE")?).ok()?.trim().to_string();
    Some((email, password, secret))
}

/// Adds the filling script to the login view when the run names a test account.
pub fn login_view_builder<'a, R: tauri::Runtime, M: tauri::Manager<R>>(builder: tauri::WebviewWindowBuilder<'a, R, M>) -> tauri::WebviewWindowBuilder<'a, R, M> {
    match login_account() {
        Some((email, password, _)) => builder.initialization_script(login_script(&email, &password)),
        None => builder,
    }
}

/// Counts the login views, so the code writer of a closed view stops.
static LOGIN_VIEWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes the current TOTP code into the login view every second while it is the newest view (at most ten minutes).
pub fn login_view_opened<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    use std::sync::atomic::Ordering;
    let Some((_, _, secret)) = login_account() else { return };
    let mine = LOGIN_VIEWS.fetch_add(1, Ordering::SeqCst) + 1;
    let window = window.clone();
    std::thread::spawn(move || {
        for _ in 0..600 {
            if LOGIN_VIEWS.load(Ordering::SeqCst) != mine {
                return;
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let Some(code) = totp(&secret, now) else { return };
            if window.eval(format!("window.__partneritTotp = '{code}'")).is_err() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });
}

fn login_script(email: &str, password: &str) -> String {
    LOGIN_SCRIPT.replace("__EMAIL__", &serde_json::to_string(email).expect("a string")).replace("__PASSWORD__", &serde_json::to_string(password).expect("a string"))
}

/// Fills the server's login page (`partnerit-server/app/pages/login.vue`: `form[data-form=password]`, then
/// `form[data-form=code]`) on pages opened by an authorization request (a query string is present). Values are set
/// through the native setter and an `input` event so the page's `v-model` sees them. A code form still shown three
/// seconds after its submit is submitted again with a newer code (the 30-second step may end between reading the code
/// and the server's check).
const LOGIN_SCRIPT: &str = r#"
(function () {
  if (window.__partneritFill) return;
  window.__partneritFill = true;
  const EMAIL = __EMAIL__, PASSWORD = __PASSWORD__;
  const setValue = (el, v) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v);
    el.dispatchEvent(new Event('input', { bubbles: true }));
  };
  let codeSent = null, codeAt = 0, passwordAt = 0;
  // The server's page is rendered on the server and then hydrated: until Vue has mounted its app on the root element,
  // the form has no submit handler yet and the mount resets the fields to the page's own (empty) values. A slow first
  // view (a cold engine) would lose a fill made before that, so the driver waits for the mount, and fills again when
  // the password form is still shown five seconds after a submit.
  const hydrated = () => !!(document.getElementById('__nuxt') || {}).__vue_app__;
  setInterval(() => {
    if (location.search.length < 2 || !hydrated()) return;
    const pw = document.querySelector('form[data-form=password]');
    if (pw && Date.now() - passwordAt > 5000) {
      const e = pw.querySelector('input[name=email]'), p = pw.querySelector('input[name=password]');
      if (e && p) { passwordAt = Date.now(); setValue(e, EMAIL); setValue(p, PASSWORD); setTimeout(() => pw.requestSubmit(), 150); }
    }
    const cf = document.querySelector('form[data-form=code]');
    const code = window.__partneritTotp;
    if (cf && code && (codeSent === null || (Date.now() - codeAt > 3000 && code !== codeSent))) {
      const c = cf.querySelector('input[name=code]');
      if (c) { codeSent = code; codeAt = Date.now(); setValue(c, code); setTimeout(() => cf.requestSubmit(), 150); }
    }
  }, 250);
})();
"#;

/// RFC 6238 (SHA-1, 6 digits, 30-second steps) from a base32 secret; `None` for a secret that is not base32.
fn totp(secret: &str, unix_seconds: u64) -> Option<String> {
    use hmac::{Hmac, KeyInit, Mac};
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut key, mut bits, mut acc) = (Vec::new(), 0u32, 0u64);
    for c in secret.trim().trim_end_matches('=').to_ascii_uppercase().bytes() {
        acc = (acc << 5) | ALPHABET.iter().position(|a| *a == c)? as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((acc >> bits) as u8);
        }
    }
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).ok()?;
    mac.update(&(unix_seconds / 30).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 15) as usize;
    let value = (u32::from(hash[offset]) & 0x7f) << 24 | u32::from(hash[offset + 1]) << 16 | u32::from(hash[offset + 2]) << 8 | u32::from(hash[offset + 3]);
    Some(format!("{:06}", value % 1_000_000))
}

// ---- the copies of the cores' refresh tokens

/// One file per core under the self-test's directory, mode 0600.
struct FileTokenStore(std::path::PathBuf);

impl partnerit_auth::TokenStore for FileTokenStore {
    fn load(&self) -> Result<Option<partnerit_link::Secret>, partnerit_auth::AuthError> {
        match std::fs::read_to_string(&self.0) {
            Ok(text) => Ok(Some(partnerit_link::Secret::new(text))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(partnerit_auth::AuthError::Storage(format!("{:?}", e.kind()))),
        }
    }

    fn save(&self, token: &partnerit_link::Secret) -> Result<(), partnerit_auth::AuthError> {
        use std::io::Write;
        let failed = |e: std::io::Error| partnerit_auth::AuthError::Storage(format!("{:?}", e.kind()));
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir).map_err(failed)?;
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        // Windows: the file keeps the access list of the self-test's directory.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&self.0).map_err(failed)?;
        f.write_all(token.expose().as_bytes()).map_err(failed)
    }

    fn delete(&self) -> Result<(), partnerit_auth::AuthError> {
        match std::fs::remove_file(&self.0) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(partnerit_auth::AuthError::Storage(format!("{:?}", e.kind()))),
        }
    }
}

/// The self-test's place of the copies, when this is a self-test run with its directory.
pub fn token_copy_place() -> Option<crate::token_copy::Place> {
    enabled().ok()?;
    let dir = std::path::PathBuf::from(std::env::var_os("PARTNERIT_SELFTEST_DIR")?).join("key-store");
    Some(crate::token_copy::Place::Custom(Box::new(move |account: &str| {
        let name: String = account.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        Box::new(FileTokenStore(dir.join(name))) as Box<dyn partnerit_auth::TokenStore>
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_child_process_is_found_by_its_parent() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        assert!(children_of(std::process::id()).contains(&child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!children_of(std::process::id()).contains(&child.id()));
    }

    #[test]
    fn the_totp_code_is_rfc_6238_s() {
        // RFC 6238, appendix B: the SHA-1 secret "12345678901234567890" (base32 below), 8 digits there, the last 6 here.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp(secret, 59).as_deref(), Some("287082"));
        assert_eq!(totp(secret, 1111111109).as_deref(), Some("081804"));
        assert_eq!(totp(secret, 20000000000).as_deref(), Some("353130"));
        assert_eq!(totp("not base32!", 59), None);
    }

    #[test]
    fn the_filling_script_carries_the_account_as_json_strings() {
        let s = login_script("a\"b@example.invalid", "fake-'pw'");
        assert!(s.contains(r#"const EMAIL = "a\"b@example.invalid", PASSWORD = "fake-'pw'";"#), "{s}");
    }

    #[test]
    fn the_copy_files_are_private_and_named_by_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileTokenStore(dir.path().join("key-store/refresh-token-dev1"));
        use partnerit_auth::TokenStore as _;
        assert!(store.load().unwrap().is_none());
        store.save(&partnerit_link::Secret::new("visibly-fake-refresh-token")).unwrap();
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&store.0).unwrap().permissions()) & 0o777, 0o600);
        assert_eq!(store.load().unwrap().unwrap().expose(), "visibly-fake-refresh-token");
        store.delete().unwrap();
        store.delete().unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_running_process_is_alive_and_a_gone_one_is_not() {
        assert!(pid_runs(std::process::id()));
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        assert!(pid_runs(pid));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!pid_runs(pid), "a reaped child is gone");
        assert!(!pid_runs(u32::MAX - 1));
    }
}
