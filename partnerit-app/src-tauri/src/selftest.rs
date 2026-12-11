//! Self-test of the window: the page runs a scripted check (`PARTNERIT_SELFTEST_CASE` names the case: the real login against
//! the server fixture, a start with a stored login, a revocation, offline starts, and the terminal panel steps) and
//! reports to Rust, which prints one JSON object to stdout and ends the process with 0 or 1. Only with the
//! `ui-selftest` feature and `PARTNERIT_UI_SELFTEST=1`. The login uses the test browser opener and token store of
//! `selftest_login.rs`.
//!
//! The report is printed at exit, after the terminal core has been stopped, so the object also says whether the core
//! process or its socket remained. A watchdog thread ends a hung run after [`LIMIT`] with a failure report.
//! Nothing here takes screenshots; the page reads the DOM and the xterm buffer.
//!
//! The SSH case (`ssh`) gets a longer limit ([`LIMIT_SSH`]); its report also says whether an `ssh` process of the
//! application or the password socket remained. Every event sent to the page is copied to
//! `$PARTNERIT_SELFTEST_DIR/events.jsonl`, so the test can prove that no typed password was in one.

use crate::pty_host::Manager;
use crate::services::Services;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Manager as _};

#[cfg(feature = "ui-selftest")]
const LIMIT: Duration = Duration::from_secs(120);
/// The SSH case connects three times, waits for two decisions and logs in twice.
#[cfg(feature = "ui-selftest")]
const LIMIT_SSH: Duration = Duration::from_secs(240);
/// The free agent case starts four stand-in launches and waits out one guard deadline.
#[cfg(feature = "ui-selftest")]
const LIMIT_AGENT: Duration = Duration::from_secs(180);
/// A paid agent case waits for a real CLI to connect over SSH and finish (the driver scripts allow 300 s per run).
#[cfg(feature = "ui-selftest")]
const LIMIT_AGENT_PAID: Duration = Duration::from_secs(420);

/// The RDP case: the connect alone takes about a minute against xrdp (two PowerShell-worker attempts fail there).
#[cfg(feature = "ui-selftest")]
const LIMIT_RDP: Duration = Duration::from_secs(300);

/// The web case starts a browser per session and answers several questions.
#[cfg(feature = "ui-selftest")]
const LIMIT_WEB: Duration = Duration::from_secs(240);

/// The incident cases connect once and decide; the synchronisation cases wait out two outages of the server.
#[cfg(feature = "ui-selftest")]
const LIMIT_INCIDENTS: Duration = Duration::from_secs(180);
#[cfg(feature = "ui-selftest")]
const LIMIT_SYNC: Duration = Duration::from_secs(360);

static REPORT: Mutex<Option<Value>> = Mutex::new(None);
static PROGRESS: Mutex<Option<Value>> = Mutex::new(None);
static FINISHED: AtomicBool = AtomicBool::new(false);
/// Set just before the real restart of the mode test, so that the exit does not print a failed report.
static RESTARTING: AtomicBool = AtomicBool::new(false);

pub fn enabled() -> bool {
    cfg!(feature = "ui-selftest") && std::env::var("PARTNERIT_UI_SELFTEST").as_deref() == Ok("1")
}

#[derive(Serialize)]
pub struct Config {
    pub enabled: bool,
    /// The `LANG` this process was started with, so the page can say which language it expects.
    pub lang_env: Option<String>,
    /// The case to run (`PARTNERIT_SELFTEST_CASE`).
    pub case: Option<String>,
}

#[tauri::command]
pub fn selftest_config() -> Config {
    // The mode restart test (below) is driven from Rust; the page must not run its own checks beside it.
    Config { enabled: enabled() && mode_restart_target().is_none(), lang_env: std::env::var("LANG").ok(), case: std::env::var("PARTNERIT_SELFTEST_CASE").ok() }
}

/// What is left of the core's session: (processes, socket present). The self-test uses it to prove that the end of
/// the login left no terminal behind; it needs no login, unlike `terminal_list`.
#[tauri::command]
pub fn selftest_leftovers(app: AppHandle) -> Result<(usize, bool), crate::error::ApiError> {
    if !enabled() {
        return Err(crate::error::ApiError::new("not_available"));
    }
    Ok(leftovers(&app))
}

/// How many times the application asked for a browser in this run.
#[tauri::command]
pub fn selftest_browser_calls() -> Result<usize, crate::error::ApiError> {
    #[cfg(feature = "ui-selftest")]
    if enabled() {
        return Ok(crate::selftest_login::browser_calls());
    }
    Err(crate::error::ApiError::new("not_available"))
}

/// The server address the script wants the page to type into the login screen (`PARTNERIT_SELFTEST_SERVER_URL`): the
/// address case starts without `PARTNERIT_SERVER_URL`, so the field is editable, and the page has no other way to know it.
#[tauri::command]
pub fn selftest_server_url() -> Result<String, crate::error::ApiError> {
    #[cfg(feature = "ui-selftest")]
    if enabled() {
        return std::env::var("PARTNERIT_SELFTEST_SERVER_URL").map_err(|_| crate::error::ApiError::new("not_available"));
    }
    Err(crate::error::ApiError::new("not_available"))
}

/// Marks a point of the run for the script that drives it.
#[tauri::command]
pub fn selftest_signal(name: String) -> Result<(), crate::error::ApiError> {
    #[cfg(feature = "ui-selftest")]
    if enabled() {
        crate::selftest_login::signal(&name);
        return Ok(());
    }
    let _ = name;
    Err(crate::error::ApiError::new("not_available"))
}

/// What the page has done so far; a hung run reports it, so the failure says where it stopped.
#[tauri::command]
pub fn selftest_progress(report: Value) {
    if enabled() {
        *PROGRESS.lock().unwrap() = Some(report);
    }
}

/// The page's result. Stored, then the application exits through the same path as a closed window.
#[tauri::command]
pub fn selftest_report(app: AppHandle, report: Value) -> Result<(), crate::error::ApiError> {
    if !enabled() {
        return Err(crate::error::ApiError::new("not_available"));
    }
    *REPORT.lock().unwrap() = Some(report);
    app.exit(0);
    Ok(())
}

/// Window size and watchdog. A modest window: the run opens on the owner's live desktop.
#[cfg(feature = "ui-selftest")]
pub fn setup(app: &tauri::App) {
    if !enabled() {
        return;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.set_size(tauri::LogicalSize::new(960.0, 600.0));
    }
    mode_restart_test(app.handle().clone());
    let handle = app.handle().clone();
    let limit = match std::env::var("PARTNERIT_SELFTEST_CASE").as_deref() {
        Ok("ssh") => LIMIT_SSH,
        Ok("rdp") => LIMIT_RDP,
        Ok("web") => LIMIT_WEB,
        Ok("agent") => LIMIT_AGENT,
        Ok("agent-paid") => LIMIT_AGENT_PAID,
        Ok("incidents" | "incidents-after") => LIMIT_INCIDENTS,
        Ok("sync" | "sync-after") => LIMIT_SYNC,
        _ => LIMIT,
    };
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        let partial = PROGRESS.lock().unwrap().take();
        finish(&handle, partial, &format!("timeout: the self-test did not finish within {} seconds", limit.as_secs()));
    });
}

#[cfg(not(feature = "ui-selftest"))]
pub fn setup(_app: &tauri::App) {}

/// The work mode the restart test changes to (`PARTNERIT_SELFTEST_MODE_RESTART`), when the switch is set. Only in a build with
/// `ui-selftest` and with `PARTNERIT_UI_SELFTEST=1`.
#[cfg(feature = "ui-selftest")]
pub fn mode_restart_target() -> Option<crate::settings::WorkMode> {
    if !enabled() {
        return None;
    }
    crate::settings::WorkMode::parse(&std::env::var("PARTNERIT_SELFTEST_MODE_RESTART").ok()?)
}

#[cfg(not(feature = "ui-selftest"))]
pub fn mode_restart_target() -> Option<crate::settings::WorkMode> {
    None
}

/// Called by `Controller::set_work_mode` just before the real restart.
#[cfg(feature = "ui-selftest")]
pub fn restart_begins() {
    RESTARTING.store(true, Ordering::SeqCst);
}

#[cfg(not(feature = "ui-selftest"))]
pub fn restart_begins() {}

/// The restart test (`tests/e2e-mode.sh`), no page involved. The process that finds itself in another mode than the
/// target waits for its start-up (in the standalone mode also for the core), notes what it has in
/// `$PARTNERIT_SELFTEST_DIR/mode-first.json`, and changes the mode through `Controller::set_work_mode` with a real restart. The
/// restarted process finds itself in the target mode, waits for its start-up and prints its report (its pid, the pid it
/// replaced, `screen` and `work_mode` of its snapshot, the core it finds) through the usual end of a self-test run.
/// The second process is told apart by `replaced_pid` (the first passes its pid in `PARTNERIT_SELFTEST_REPLACED_PID`).
#[cfg(feature = "ui-selftest")]
fn mode_restart_test(app: AppHandle) {
    use crate::screen::Screen;
    let Some(target) = mode_restart_target() else { return };
    std::thread::spawn(move || {
        let controller = app.state::<Arc<crate::auth::Controller>>().inner().clone();
        let started = std::time::Instant::now();
        let wait = |done: &dyn Fn() -> bool| {
            while !done() && started.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        wait(&|| controller.snapshot().screen != Screen::Starting);
        let snap = controller.snapshot();
        if snap.work_mode.value == Some(target) {
            let (processes, socket) = leftovers(&app);
            let replaced = std::env::var("PARTNERIT_SELFTEST_REPLACED_PID").ok().and_then(|v| v.parse::<u32>().ok());
            let report = json!({
                "mode_restart": "second",
                "ok": true,
                "pid": std::process::id(),
                "replaced_pid": replaced,
                "screen": snap.screen,
                "work_mode": snap.work_mode,
                "core_at_report": { "processes": processes, "socket_present": socket },
            });
            finish(&app, Some(report), "");
        }
        if snap.work_mode.value != Some(target) && snap.work_mode.value == Some(crate::settings::WorkMode::Standalone) {
            wait(&|| leftovers(&app).0 > 0);
        }
        let (processes, socket) = leftovers(&app);
        let names = |dir: std::path::PathBuf| -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            v.sort();
            v
        };
        let dir = std::path::PathBuf::from(std::env::var_os("PARTNERIT_SELFTEST_DIR").unwrap_or_default());
        let first = json!({
            "pid": std::process::id(),
            "screen": snap.screen,
            "work_mode": snap.work_mode,
            "core_processes": processes,
            "socket_present": socket,
            "data_entries": names(dir.join("data")),
            "config_entries": names(dir.join("config")),
        });
        let _ = std::fs::write(dir.join("mode-first.json"), first.to_string());
        std::env::set_var("PARTNERIT_SELFTEST_REPLACED_PID", std::process::id().to_string());
        if let Err(e) = controller.set_work_mode(target.as_str()) {
            finish(&app, None, &format!("the mode restart test: the change to {} was refused: {}", target.as_str(), e.code));
        }
        // A real restart does not return. Reaching this line means the change did nothing.
        finish(&app, None, "the mode restart test: the change returned without restarting");
    });
}

/// Called from the exit event. Ordinary runs end the services and stop the core; a self-test run also prints its report and
/// exits.
pub fn on_exit(app: &AppHandle) {
    // A restart for the mode test ends this process without a report: the second process writes it.
    if enabled() && !RESTARTING.load(Ordering::SeqCst) {
        let page = REPORT.lock().unwrap().take();
        finish(app, page.clone(), if page.is_none() { "the page sent no report" } else { "" });
    }
    shut_down(app);
}

/// The end of the application: the services first (they end the SSH sessions in the core), then the core.
pub fn shut_down(app: &AppHandle) {
    if let Some(services) = app.try_state::<Arc<Services>>() {
        services.close_blocking("the application window was closed");
    }
    partnerit_services::rt::block_on(app.state::<Arc<Manager>>().shutdown());
}

/// Keeps a copy of an event sent to the page (self-test runs only).
#[cfg(feature = "ui-selftest")]
pub fn record_event<S: Serialize>(event: &str, payload: &S) {
    use std::io::Write;
    if !enabled() {
        return;
    }
    let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR") else { return };
    let line = json!({ "event": event, "payload": payload }).to_string();
    static FILE: Mutex<()> = Mutex::new(());
    let _one = FILE.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(&dir).join("events.jsonl")) {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(not(feature = "ui-selftest"))]
pub fn record_event<S: Serialize>(_event: &str, _payload: &S) {}

/// After the services end: `ssh` processes of the application and whether the password socket is still there.
#[cfg(feature = "ui-selftest")]
fn ssh_leftovers(app: &AppHandle) -> Option<(usize, bool)> {
    let services = app.try_state::<Arc<Services>>()?;
    services.close_blocking("the application window was closed");
    let state = crate::selftest_tools::settled_state(&services);
    Some((state.ssh_processes, state.askpass_socket))
}

#[cfg(not(feature = "ui-selftest"))]
fn ssh_leftovers(_app: &AppHandle) -> Option<(usize, bool)> {
    None
}

fn finish(app: &AppHandle, page: Option<Value>, failure: &str) -> ! {
    if FINISHED.swap(true, Ordering::SeqCst) {
        // The other path (watchdog or exit event) is already finishing the process.
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    // What the SSH layer leaves: measured after its end, before the core (which would end any ssh anyway) is stopped.
    let ssh = ssh_leftovers(app);
    shut_down(app);
    let (processes, socket) = leftovers(&app);
    // Agent programs the window started that still run after the end (by exact pid and start time, never by name).
    let agents_alive = app.try_state::<Arc<Services>>().map(|s| s.agent_processes_alive()).unwrap_or_default();
    let mut obj = match page {
        Some(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    let page_ok = failure.is_empty() && obj.get("ok") == Some(&Value::Bool(true));
    if !failure.is_empty() {
        obj.insert("failure".into(), json!(failure));
    }
    let ssh_clean = ssh.as_ref().is_none_or(|(p, s)| *p == 0 && !s);
    let mut cleanup = json!({ "core_processes": processes, "socket_present": socket, "agent_processes": agents_alive });
    if let Some((ssh_processes, askpass_socket)) = ssh {
        cleanup["ssh_processes"] = json!(ssh_processes);
        cleanup["askpass_socket_present"] = json!(askpass_socket);
    }
    obj.insert("cleanup".into(), cleanup);
    let ok = page_ok && processes == 0 && !socket && ssh_clean && agents_alive.is_empty();
    obj.insert("ok".into(), json!(ok));
    println!("{}", Value::Object(obj));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::process::exit(if ok { 0 } else { 1 });
}

/// What is left of the pseudo-terminals: (running terminals, a socket present: always false, they are in this process).
fn leftovers(app: &AppHandle) -> (usize, bool) {
    (partnerit_services::rt::block_on(app.state::<Arc<Manager>>().live_terminals()), false)
}
