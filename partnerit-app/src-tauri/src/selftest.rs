//! Self-test of the window: the page runs a scripted check (`PARTNERIT_SELFTEST_CASE` names the case) and reports to Rust,
//! which prints one JSON object to stdout and ends the process with 0 or 1. Only with the `ui-selftest` feature and
//! `PARTNERIT_UI_SELFTEST=1`.
//!
//! The window of a self-test links a core of its own, with its directories under `PARTNERIT_SELFTEST_DIR`
//! (`core_link::TestCore`). The test stops that core itself: the report is printed after the core has been stopped,
//! so the object also says whether the core's process or its socket remained. A watchdog thread ends a hung run after
//! [`LIMIT`] with a failure report. Nothing here takes screenshots; the page reads the DOM and the xterm buffer.
//!
//! Every event sent to the page is copied to `$PARTNERIT_SELFTEST_DIR/events.jsonl`, so the test can prove that no
//! typed password was in one.

use crate::log_file::window_log;
use crate::links::Links;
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
/// The login-grace case waits for a ticket of 60 s to run out and for the grace after it (150 s at most).
#[cfg(feature = "ui-selftest")]
const LIMIT_GRACE: Duration = Duration::from_secs(200);
/// A paid agent case waits for a real CLI to connect over SSH and finish (the driver scripts allow 300 s per run).
#[cfg(feature = "ui-selftest")]
const LIMIT_AGENT_PAID: Duration = Duration::from_secs(420);

/// The RDP case: the connect alone takes about a minute against xrdp (two PowerShell-worker attempts fail there).
#[cfg(feature = "ui-selftest")]
const LIMIT_RDP: Duration = Duration::from_secs(300);

/// The direct case opens four kinds of session in the window and hands one over to an agent.
#[cfg(feature = "ui-selftest")]
const LIMIT_DIRECT: Duration = Duration::from_secs(480);

/// The workspaces and issues cases fill many forms; the first also logs in over SSH four times.
#[cfg(feature = "ui-selftest")]
const LIMIT_SCOPES: Duration = Duration::from_secs(420);
/// Eight agents and their desktops one after another; two windows that wait for each other and for a refusal's minute.
#[cfg(feature = "ui-selftest")]
const LIMIT_WORKSPACES: Duration = Duration::from_secs(600);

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
    // The mode restart test and a script from outside the page (below) are driven from Rust; the page must not run its own
    // checks beside them.
    Config { enabled: enabled() && mode_restart_target().is_none() && page_script().is_none(), lang_env: std::env::var("LANG").ok(), case: std::env::var("PARTNERIT_SELFTEST_CASE").ok() }
}

/// What is left of the self-test's core: (processes, socket present). The self-test uses it to prove that a change of
/// the work mode stopped the core; it needs no login, unlike `terminal_list`.
#[tauri::command]
pub fn selftest_leftovers(app: AppHandle) -> Result<(usize, bool), crate::error::ApiError> {
    if !enabled() {
        return Err(crate::error::ApiError::new("not_available"));
    }
    Ok(leftovers(&app))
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
        crate::selftest_tools::signal(&name);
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
    run_page_script(app.handle().clone());
    let handle = app.handle().clone();
    let limit = match std::env::var("PARTNERIT_SELFTEST_CASE").as_deref() {
        Ok("ssh") => LIMIT_SSH,
        Ok("rdp" | "rdp-powershell") => LIMIT_RDP,
        Ok("web") => LIMIT_WEB,
        Ok("direct") => LIMIT_DIRECT,
        Ok("workspaces" | "issues" | "machines" | "cluster") => LIMIT_SCOPES,
        Ok("workspace-protocols" | "workspaces-shared" | "workspaces-peer") => LIMIT_WORKSPACES,
        Ok("agent") => LIMIT_AGENT,
        Ok("agent-paid" | "workspace-paid") => LIMIT_AGENT_PAID,
        Ok("login-grace") => LIMIT_GRACE,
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

/// A script of `tests/window` that is run in the page (`PARTNERIT_SELFTEST_SCRIPT`), for a case that needs nothing of the page's own
/// sources: it sees the page as a person does, calls the test commands of this file through the page's bridge and ends the run
/// with `selftest_report`. Only in a build with `ui-selftest` and with `PARTNERIT_UI_SELFTEST=1`.
#[cfg(feature = "ui-selftest")]
fn page_script() -> Option<std::path::PathBuf> {
    enabled().then(|| std::env::var_os("PARTNERIT_SELFTEST_SCRIPT")).flatten().map(Into::into)
}

#[cfg(not(feature = "ui-selftest"))]
fn page_script() -> Option<std::path::PathBuf> {
    None
}

/// Gives the script to the main window until it says that it runs (`selftest_progress`): what is evaluated before the page is
/// there is lost without an error. The script runs once, however often it is given.
#[cfg(feature = "ui-selftest")]
fn run_page_script(app: AppHandle) {
    let Some(path) = page_script() else { return };
    std::thread::spawn(move || {
        let script = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => finish(&app, None, &format!("the script {} cannot be read: {e}", path.display())),
        };
        let once = format!("if (window.__TAURI_INTERNALS__ && document.getElementById('app') && !window.__partneritScript) {{ window.__partneritScript = true;\n{script}\n}}");
        for _ in 0..60 {
            if PROGRESS.lock().unwrap().is_some() {
                return;
            }
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.eval(once.clone());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

/// Called by `Controller::set_work_mode` just before the real restart.
#[cfg(feature = "ui-selftest")]
pub fn restart_begins() {
    RESTARTING.store(true, Ordering::SeqCst);
}

#[cfg(not(feature = "ui-selftest"))]
pub fn restart_begins() {}

/// The restart into an updated version (tests/e2e-update.sh) leaves the core running, as the installed window does: the
/// second window links it, and its own end stops it.
#[cfg(feature = "ui-selftest")]
static KEEP_CORE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called by `updates::relaunch_and_exit` just before the exit.
#[cfg(feature = "ui-selftest")]
pub fn update_restart_begins() {
    RESTARTING.store(true, Ordering::SeqCst);
    KEEP_CORE.store(true, Ordering::SeqCst);
}

#[cfg(not(feature = "ui-selftest"))]
pub fn update_restart_begins() {}

/// The restart test (`tests/e2e-mode.sh`), no page involved. The process that finds itself in another mode than the
/// target waits for its start-up (in the standalone mode also for the core), notes what it has in
/// `$PARTNERIT_SELFTEST_DIR/mode-first.json`, and changes the mode through `Controller::set_work_mode` with a real restart. The
/// restarted process finds itself in the target mode, waits for its start-up and prints its report (its pid, the pid it
/// replaced, `screen` and `work_mode` of its snapshot, the core it finds) through the usual end of a self-test run.
/// The second process is told apart by `replaced_pid` (the first passes its pid in `PARTNERIT_SELFTEST_REPLACED_PID`).
#[cfg(feature = "ui-selftest")]
fn mode_restart_test(app: AppHandle) {
    use crate::app_state::Screen;
    let Some(target) = mode_restart_target() else { return };
    std::thread::spawn(move || {
        let controller = app.state::<Arc<crate::app_state::Controller>>().inner().clone();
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
        if let Err(e) = tauri::async_runtime::block_on(controller.set_work_mode(target.as_str())) {
            finish(&app, None, &format!("the mode restart test: the change to {} was refused: {}", target.as_str(), e.code()));
        }
        // A real restart does not return. Reaching this line means the change did nothing.
        finish(&app, None, "the mode restart test: the change returned without restarting");
    });
}

/// Called from the exit event. A self-test run prints its report (after stopping its core) and exits; every other run
/// leaves its core running: the core keeps its sessions while no window is attached.
pub fn on_exit(app: &AppHandle) {
    // A restart for the mode test ends this process without a report: the second process writes it.
    if enabled() && !RESTARTING.load(Ordering::SeqCst) {
        let page = REPORT.lock().unwrap().take();
        finish(app, page.clone(), if page.is_none() { "the page sent no report" } else { "" });
    }
    shut_down(app);
}

/// The end of a self-test run: it stops its own core (the installed window never stops the account's core).
pub fn shut_down(app: &AppHandle) {
    if !enabled() {
        return;
    }
    #[cfg(feature = "ui-selftest")]
    if KEEP_CORE.load(Ordering::SeqCst) {
        return;
    }
    if let Some(core) = app.try_state::<Arc<Links>>().and_then(|l| l.shared().test_core().cloned()) {
        if let Err(e) = crate::core_link::stop_core(&core.places()) {
            window_log!("the self-test's core did not stop: {e}");
        }
    }
}

/// Keeps a copy of an event sent to the page (self-test runs only): `{event, payload}`, and for a core's event
/// (`{core, payload}`, core_link.rs) `{event, core, payload}` with the core's own payload.
#[cfg(feature = "ui-selftest")]
pub fn record_event<S: Serialize>(event: &str, payload: &S) {
    use std::io::Write;
    if !enabled() {
        return;
    }
    let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR") else { return };
    let payload = serde_json::to_value(payload).unwrap_or(Value::Null);
    let line = match payload.as_object() {
        Some(m) if m.len() == 2 && m.get("core").is_some_and(Value::is_string) && m.contains_key("payload") => {
            json!({ "event": event, "core": m["core"], "payload": m["payload"] })
        }
        _ => json!({ "event": event, "payload": payload }),
    }
    .to_string();
    static FILE: Mutex<()> = Mutex::new(());
    let _one = FILE.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(&dir).join("events.jsonl")) {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(not(feature = "ui-selftest"))]
pub fn record_event<S: Serialize>(_event: &str, _payload: &S) {}

fn finish(app: &AppHandle, page: Option<Value>, failure: &str) -> ! {
    if FINISHED.swap(true, Ordering::SeqCst) {
        // The other path (watchdog or exit event) is already finishing the process.
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    shut_down(app);
    let (processes, socket) = leftovers(app);
    let mut obj = match page {
        Some(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    let page_ok = failure.is_empty() && obj.get("ok") == Some(&Value::Bool(true));
    if !failure.is_empty() {
        obj.insert("failure".into(), json!(failure));
    }
    obj.insert("cleanup".into(), json!({ "core_processes": processes, "socket_present": socket }));
    let ok = page_ok && processes == 0 && !socket;
    obj.insert("ok".into(), json!(ok));
    println!("{}", Value::Object(obj));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::process::exit(if ok { 0 } else { 1 });
}

/// What is left of the self-test's core: (a core process, its socket present).
fn leftovers(app: &AppHandle) -> (usize, bool) {
    match app.try_state::<Arc<Links>>().and_then(|l| l.shared().test_core().cloned()) {
        Some(core) => crate::core_link::leftovers(&core.places()),
        None => (0, false),
    }
}
