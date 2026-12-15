//! Terminal commands of the window and the stream of one terminal's bytes to the page.
//!
//! One attach per terminal (`AttachedTerminal`) lives in [`Term`] for the life of the terminal. The page is one
//! subscriber. A second, in-process subscriber (the guard's screen model) calls `Term::attached().subscribe()` on
//! the same handle. A subscriber that comes late or falls behind gets its screen from a private observe channel of
//! the core (`subscribe_with_paint`, `Subscription::repaint`), never by re-attaching the shared one.
//!
//! Stream to the page (a Tauri `Channel`):
//! * terminal bytes are sent as raw binary messages (`InvokeResponseBody::Raw`, an `ArrayBuffer` on the page) of at
//!   most [`CHUNK`] bytes; at most [`WINDOW`] chunks may be unacknowledged, the page acknowledges each chunk in the
//!   `term.write` callback (`terminal_ack`). Numbers from `docs/spikes/render.md`.
//! * control messages are JSON objects on the same channel, so they stay in order with the bytes:
//!   `{"type":"repaint"}` (reset the terminal, the bytes that follow are a complete screen), `{"type":"lagged"}`
//!   (the subscriber fell behind; Rust has asked for a repaint) and
//!   `{"type":"closed","reason":..,"exit_code":..,"signal":..}` (last message).

use crate::pty_host::{Manager, Terminals};
use crate::error::ApiError;
use crate::gate::Gate;
use partnerit_core_client::{AttachOptions, AttachedTerminal, CloseReason, Output, RunSpec, Subscription};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
// Windows: used only by Unix code (job-8vg.26).
#[cfg_attr(not(unix), allow(unused_imports))]
use std::path::Path;
use std::sync::{Arc, Mutex};
use crate::ui::{Frame, FrameSink};
use tokio::sync::{watch, Semaphore};

const CHUNK: usize = 64 * 1024;
const WINDOW: usize = 16;
/// Bytes one subscriber may have queued in the client library before it is told it lagged. Larger than the
/// library's default, so that a flood the page is still drawing does not end in a repaint.
const SUBSCRIBER_BUDGET: usize = 16 * 1024 * 1024;
/// One input frame; a bigger paste is split.
const INPUT_FRAME: usize = 16 * 1024;
const MIN_COLS: u16 = 2;
const MIN_ROWS: u16 = 1;
const MAX_SIZE: u16 = 1000;

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Repaint,
    Lagged,
    Closed { reason: String, exit_code: Option<i32>, signal: Option<i32> },
}

impl From<CloseReason> for Control {
    fn from(r: CloseReason) -> Control {
        Control::Closed { reason: r.reason, exit_code: r.exit_code, signal: r.signal }
    }
}

/// The page's current subscription. Dropping it (replacing it or closing the terminal) cancels the forwarder.
struct PageSub {
    generation: u64,
    window: Arc<Semaphore>,
    _cancel: watch::Sender<()>,
}

pub struct Term {
    attached: AttachedTerminal,
    /// Set for the view of an SSH session (work package 1.9): the session's id. The terminal belongs to the SSH layer
    /// and an agent may be using it, so the page's input reaches it only while the user has paused the session, its
    /// size is not changed from the page, and closing the tab only forgets the view.
    view_of: Option<u64>,
    /// The SSH layer the session belongs to (job-w646.3): the custody of a person session decides about the window's
    /// input and size there.
    ssh: std::sync::Weak<partnerit_ssh::SshManager>,
    /// The first subscription carries the first paint; the first `terminal_subscribe` takes it.
    first: Mutex<Option<Subscription>>,
    page: Mutex<Option<PageSub>>,
    next_generation: Mutex<u64>,
}

impl Term {
    /// The page's view of an SSH session's terminal, on the attach the SSH layer already holds.
    pub fn session_view(attached: AttachedTerminal, session_id: u64, ssh: &Arc<partnerit_ssh::SshManager>) -> Term {
        Term { attached, view_of: Some(session_id), ssh: Arc::downgrade(ssh), first: Mutex::new(None), page: Mutex::new(None), next_generation: Mutex::new(0) }
    }

    /// The SSH layer's answer for the window's input or size, as the window's error.
    fn ssh_error(e: partnerit_ssh::WindowInputError) -> ApiError {
        match e {
            partnerit_ssh::WindowInputError::Ended(ref why) => ApiError::with(e.code(), serde_json::json!({ "detail": why })),
            other => ApiError::new(other.code()),
        }
    }

    /// The shared attach handle: more subscribers (the end of an agent's program, later the guard's screen model) are
    /// made from it.
    pub fn attached(&self) -> &AttachedTerminal {
        &self.attached
    }

    /// The SSH session this terminal is the view of, if it is one.
    pub fn view_of(&self) -> Option<u64> {
        self.view_of
    }

    /// A subscription for a byte stream of the link: the first one carries the terminal's first paint, a later one gets
    /// a paint of its own from a private channel (the other subscribers are not disturbed).
    pub async fn stream_subscription(&self) -> Result<Subscription, ApiError> {
        let first = self.first.lock().unwrap().take();
        match first {
            Some(s) => Ok(s),
            None => Ok(self.attached.subscribe_with_paint().await?),
        }
    }

    /// Whether the window's typed input may reach this terminal now: the view of an agent's SSH session takes it only
    /// while the person has paused the session (an agent may be using it otherwise); the view of the person's own
    /// session while the person holds it, or has paused the agent it was handed to (job-w646.3,
    /// `SshManager::window_input_allowed`).
    pub fn input_allowed(&self, _services: &crate::services::Services) -> Result<(), ApiError> {
        if let Some(session) = self.view_of {
            let ssh = self.ssh.upgrade().ok_or_else(|| ApiError::new("session_ended"))?;
            ssh.window_input_allowed(session).map_err(Self::ssh_error)?;
        }
        Ok(())
    }

    /// The window's typed input, when [`Term::input_allowed`] lets it through, in frames the core takes. For an SSH
    /// session the check and the send are one step of the SSH layer, so a hand-over that starts in between stops it.
    pub fn input(&self, _services: &crate::services::Services, data: &[u8]) -> Result<(), ApiError> {
        if let Some(session) = self.view_of {
            let ssh = self.ssh.upgrade().ok_or_else(|| ApiError::new("session_ended"))?;
            return ssh.window_input(session, data, INPUT_FRAME).map_err(Self::ssh_error);
        }
        for piece in pieces(data, INPUT_FRAME) {
            self.attached.send_input(piece)?;
        }
        Ok(())
    }

    /// The window's size for the terminal. The view of an agent's SSH session keeps the size the SSH layer gave it (the
    /// agent's screen model depends on it); the person's own session follows the tab while the person holds it.
    pub fn resize_from_window(&self, cols: u16, rows: u16) -> Result<(), ApiError> {
        if let Some(session) = self.view_of {
            let (cols, rows) = clamp_size(cols, rows);
            if let Some(ssh) = self.ssh.upgrade() {
                ssh.window_resize(session, cols, rows).map_err(Self::ssh_error)?;
            }
            return Ok(());
        }
        let (cols, rows) = clamp_size(cols, rows);
        self.attached.resize(cols, rows)?;
        Ok(())
    }
}

// ---- pure helpers

/// The user's shell from `SHELL` when it is an absolute path to a file, else a safe fallback. Windows: PowerShell 7
/// (`pwsh.exe`) when it is on `PATH`, else Windows PowerShell (the core's own default; `cmd.exe` is chosen by giving
/// `argv`).
pub fn default_argv(shell_env: Option<&str>) -> Vec<String> {
    #[cfg(unix)]
    {
        match shell_env {
            Some(s) if Path::new(s).is_absolute() && Path::new(s).is_file() => vec![s.to_string()],
            _ => vec!["/bin/sh".to_string()],
        }
    }
    #[cfg(not(unix))]
    {
        let _ = shell_env;
        vec![windows_shell(std::env::var_os("PATH").as_deref(), std::env::var_os("SystemRoot").as_deref())]
    }
}

/// PowerShell 7 from `path` when it is there, else Windows PowerShell under `system_root`, else `powershell.exe` by
/// name.
#[cfg(not(unix))]
fn windows_shell(path: Option<&std::ffi::OsStr>, system_root: Option<&std::ffi::OsStr>) -> String {
    if let Some(p) = path.into_iter().flat_map(std::env::split_paths).map(|d| d.join("pwsh.exe")).find(|p| p.is_absolute() && p.is_file()) {
        return p.to_string_lossy().into_owned();
    }
    let ps = Path::new(system_root.unwrap_or(std::ffi::OsStr::new(r"C:\Windows"))).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if ps.is_file() {
        ps.to_string_lossy().into_owned()
    } else {
        "powershell.exe".to_string()
    }
}

/// The environment a terminal's program gets: a fixed list copied from this process (never the whole
/// environment: it carries the variables of whatever terminal or multiplexer started the application).
pub fn terminal_env(get: impl Fn(&str) -> Option<String>) -> BTreeMap<String, String> {
    const COPIED: &[&str] = &[
        "HOME", "USER", "LOGNAME", "PATH", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANGUAGE", "DISPLAY",
        "WAYLAND_DISPLAY", "XAUTHORITY",
    ];
    let mut env = BTreeMap::new();
    for k in COPIED {
        if let Some(v) = get(k).filter(|v| !v.is_empty()) {
            env.insert((*k).to_string(), v);
        }
    }
    env.insert("TERM".into(), "xterm-256color".into());
    env.insert("COLORTERM".into(), "truecolor".into());
    env
}

pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(MIN_COLS, MAX_SIZE), rows.clamp(MIN_ROWS, MAX_SIZE))
}

/// Splits `bytes` into pieces of at most `max` bytes.
fn pieces(bytes: &[u8], max: usize) -> impl Iterator<Item = &[u8]> {
    bytes.chunks(max)
}

// ---- forwarder

fn send_control(ch: &dyn FrameSink, c: Control) -> bool {
    ch.send(Frame::Json(serde_json::to_string(&c).expect("control messages serialize"))).is_ok()
}

/// Sends `bytes` in chunks, each after taking a credit. False when the page is gone or the subscription was replaced.
async fn send_bytes(
    ch: &dyn FrameSink,
    window: &Semaphore,
    cancel: &mut watch::Receiver<()>,
    bytes: &[u8],
) -> bool {
    for chunk in pieces(bytes, CHUNK) {
        tokio::select! {
            permit = window.acquire() => match permit {
                Ok(p) => p.forget(),
                Err(_) => return false,
            },
            _ = cancel.changed() => return false,
        }
        if ch.send(Frame::Raw(chunk.to_vec())).is_err() {
            return false;
        }
    }
    true
}

async fn forward(
    mut sub: Subscription,
    ch: Arc<dyn FrameSink>,
    window: Arc<Semaphore>,
    mut cancel: watch::Receiver<()>,
) {
    let mut carry: Option<Output> = None;
    loop {
        let item = match carry.take() {
            Some(o) => o,
            None => tokio::select! {
                o = sub.recv() => match o { Some(o) => o, None => return },
                _ = cancel.changed() => return,
            },
        };
        let ok = match item {
            Output::Data(mut bytes) => {
                // Coalesce what is already queued, so a burst of small frames is one chunk.
                while bytes.len() < CHUNK {
                    match sub.try_recv() {
                        Some(Output::Data(more)) => bytes.extend_from_slice(&more),
                        Some(other) => {
                            carry = Some(other);
                            break;
                        }
                        None => break,
                    }
                }
                send_bytes(&*ch, &window, &mut cancel, &bytes).await
            }
            Output::Repaint(bytes) => {
                send_control(&*ch, Control::Repaint) && send_bytes(&*ch, &window, &mut cancel, &bytes).await
            }
            Output::Lagged => {
                let sent = send_control(&*ch, Control::Lagged);
                // This subscriber's own paint: nobody else is affected by a page that fell behind.
                if let Err(e) = sub.repaint().await {
                    eprintln!("[PartnerIT] repaint after lag failed: {e}");
                }
                sent
            }
            Output::Closed(reason) => {
                send_control(&*ch, reason.into());
                return;
            }
        };
        if !ok {
            return;
        }
    }
}

// ---- commands

// Opening a terminal is new work and asks the gate. The other commands act on terminals that exist: they keep
// working while the ticket is being renewed (the plan, assumption 2), and they fail by themselves with "login
// required" once the end of the login has stopped the core.

/// Resolves when the pseudo-terminals are connected, or fails with the reason.
pub async fn core_ready(manager: &Manager) -> Result<(), ApiError> {
    manager.ready().await.map(|_| ())
}

#[derive(Deserialize)]
pub struct OpenRequest {
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Serialize)]
pub struct Opened {
    pub id: String,
    /// Why the terminal's programs have no desktop for a graphical interface (`{code, detail}`), when the link is not
    /// local and the person's display session is not there (`display.rs`). Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_unavailable: Option<serde_json::Value>,
}

/// Opens a terminal of the person with the core's own environment for graphical programs (no link has given another
/// one).
pub async fn terminal_open(manager: &Manager, gate: &Gate, request: OpenRequest) -> Result<Opened, ApiError> {
    open_for_person(manager, gate, request, None, None).await
}

/// Opens a terminal of the person. With `displays`, its programs get the desktop of the current link
/// (`display.rs`): the person's own on a local link, the display the link forwards from the person's X server when it
/// forwards one, the person's display session otherwise. `from_link` is the generation of the link whose request opens
/// the terminal: only the current link's forwarded display is given (`None` when the request is not a link's).
pub async fn open_for_person(manager: &Manager, gate: &Gate, request: OpenRequest, displays: Option<&crate::display::DisplayLayer>, from_link: Option<u64>) -> Result<Opened, ApiError> {
    gate.may_start_work()?;
    let (cols, rows) = clamp_size(request.cols, request.rows);
    let argv = match request.argv.filter(|a| !a.is_empty()) {
        Some(a) => a,
        None => default_argv(std::env::var("SHELL").ok().as_deref()),
    };
    let home = std::env::var("HOME").ok().or_else(|| std::env::var("USERPROFILE").ok());
    let mut env = terminal_env(|k| std::env::var(k).ok());
    let graphics = match displays {
        Some(d) => d.graphical_env(&crate::display::Owner::Person, from_link).await,
        None => crate::display::GraphicalEnv::Inherited,
    };
    graphics.apply(&mut env);
    let display_unavailable = match &graphics {
        crate::display::GraphicalEnv::Unavailable(e) => Some(serde_json::json!({ "code": e.code, "detail": e.detail })),
        _ => None,
    };
    env.extend(request.env.unwrap_or_default());
    let mut labels = BTreeMap::new();
    labels.insert("kind".to_string(), "terminal".to_string());
    let spec = RunSpec { argv, cwd: request.cwd.or(home), env, labels, size: Some((cols, rows)), name: None };
    let t = open_spec(&manager, &gate, spec).await?;
    Ok(Opened { id: t.address, display_unavailable })
}

/// Runs `spec` (its size already clamped) as a new terminal of the core, attaches it and keeps it for the page; the
/// terminal of an agent launch is made here too. Returns the core's record of the terminal (address, pid).
pub async fn open_spec(manager: &Manager, gate: &Gate, spec: RunSpec) -> Result<partnerit_core_client::Terminal, ApiError> {
    open_spec_reporting_exit(manager, gate, spec, false).await.map(|(t, _)| t)
}

/// [`open_spec`] that can tell a program that ended before the window attached to its terminal (a command that does
/// not exist ends at once, and a finished terminal cannot be attached): with `report_exit` the terminal is removed and
/// the call answers with the terminal's facts and the exit code (`-1` when the core gave none) instead of the attach's
/// error. Without it that error is returned. A live terminal comes back with `None`.
pub async fn open_spec_reporting_exit(manager: &Manager, gate: &Gate, spec: RunSpec, report_exit: bool) -> Result<(partnerit_core_client::Terminal, Option<i32>), ApiError> {
    let core = manager.ready().await?;
    let (cols, rows) = spec.size.unwrap_or((80, 24));
    let t = core.client.run(spec).await?;
    let mut opts = AttachOptions::new(cols, rows);
    opts.subscriber_budget = SUBSCRIBER_BUDGET;
    match core.client.attach(&t.address, opts).await {
        Ok((attached, first)) => {
            let term = Term {
                attached,
                view_of: None,
                ssh: std::sync::Weak::new(),
                first: Mutex::new(Some(first)),
                page: Mutex::new(None),
                next_generation: Mutex::new(0),
            };
            core.insert(t.address.clone(), Arc::new(term));
            // The login may have ended while the terminal was being made: the core this terminal lives in is then
            // gone or going, and the terminal must not outlive it.
            if !manager.core_now().is_ok_and(|now| Arc::ptr_eq(&now, &core)) || gate.may_start_work().is_err() {
                core.remove(&t.address);
                discard(&core, &t.address).await;
                return Err(ApiError::new("login_required"));
            }
            Ok((t, None))
        }
        Err(e) => {
            let ended = if report_exit { core.client.get(&t.address).await.ok().filter(|now| !now.is_live()) } else { None };
            discard(&core, &t.address).await;
            match ended {
                Some(now) => Ok((t, Some(now.exit_code.unwrap_or(-1)))),
                None => Err(e.into()),
            }
        }
    }
}

#[derive(Serialize)]
pub struct Subscribed {
    /// Acknowledgements must carry this number; those of an older subscription are ignored.
    pub subscription: u64,
}

/// Starts (or restarts, after a page reload) the stream of one terminal to the page.
pub async fn terminal_subscribe(manager: &Manager, id: String, on_data: Arc<dyn FrameSink>) -> Result<Subscribed, ApiError> {
    let core = manager.core_now()?;
    let term = core.term(&id)?;
    let window = Arc::new(Semaphore::new(WINDOW));
    let (cancel_tx, cancel_rx) = watch::channel(());
    let generation = {
        let mut g = term.next_generation.lock().unwrap();
        *g += 1;
        *g
    };
    // Replacing the previous page subscription drops its cancel sender and ends its forwarder.
    *term.page.lock().unwrap() = Some(PageSub { generation, window: window.clone(), _cancel: cancel_tx });
    // A late subscriber has no screen. It gets a paint of its own on a private channel of the core; the other
    // subscribers (the guard's screen model of an SSH session) are not disturbed, so a command an agent is running
    // while the user opens a view goes on (job-8vg.52).
    let first = term.first.lock().unwrap().take();
    let sub = match first {
        Some(s) => s,
        None => term.attached.subscribe_with_paint().await?,
    };
    crate::rt::spawn(forward(sub, on_data, window, cancel_rx));
    Ok(Subscribed { subscription: generation })
}

/// The page has written `count` chunks into the terminal view.
pub async fn terminal_ack(manager: &Manager, id: String, subscription: u64, count: u32) -> Result<(), ApiError> {
    let core = manager.core_now()?;
    let term = core.term(&id)?;
    if let Some(p) = term.page.lock().unwrap().as_ref().filter(|p| p.generation == subscription) {
        // Never more credits than the window, whatever the page sends.
        let room = WINDOW.saturating_sub(p.window.available_permits());
        p.window.add_permits((count as usize).min(room));
    }
    Ok(())
}

pub async fn terminal_input(manager: &Manager, services: &Arc<crate::services::Services>, id: String, data: String) -> Result<(), ApiError> {
    let term = manager.core_now()?.term(&id)?;
    // Keeps the window's keys off an SSH session an agent may be using (work package 1.9): the view of a session takes
    // input only while the user has paused it; the page's own check is only for the display. The link's terminal
    // streams ask the same check.
    term.input(services, data.as_bytes())
}

pub async fn terminal_resize(manager: &Manager, id: String, cols: u16, rows: u16) -> Result<(), ApiError> {
    manager.core_now()?.term(&id)?.resize_from_window(cols, rows)
}

/// Ends the terminal's program if it is still running and forgets the terminal. The terminal of an agent launch ends
/// its launch first (the program is killed, then the launch's credentials stop working and its directory is removed).
pub async fn terminal_close(manager: &Manager, services: &Arc<crate::services::Services>, id: String) -> Result<(), ApiError> {
    services.close_agent_terminal(&id).await;
    let core = manager.core_now()?;
    // The tab of an SSH session's view: forget the view, leave the session's terminal alone.
    if core.remove(&id).is_some_and(|t| t.view_of.is_some()) {
        return Ok(());
    }
    discard(&core, &id).await;
    Ok(())
}

/// Kills (when live) and removes one terminal in the core. A terminal that is already gone is not an error.
pub async fn discard(core: &Terminals, address: &str) {
    match core.client.kill(address).await {
        Ok(_) => {}
        Err(e) if matches!(e.rpc_kind(), Some("not_found" | "not_live" | "finished")) => {}
        Err(e) => eprintln!("[PartnerIT] kill of {address}: {e}"),
    }
    if let Err(e) = core.client.rm(address).await {
        if !matches!(e.rpc_kind(), Some("not_found")) {
            eprintln!("[PartnerIT] rm of {address}: {e}");
        }
    }
}

#[derive(Serialize)]
pub struct TerminalInfo {
    pub id: String,
    pub live: bool,
    pub exit_code: Option<i32>,
    pub reason: Option<String>,
}

/// This application's terminals as the core knows them (live and finished).
pub async fn terminal_list(manager: &Manager) -> Result<Vec<TerminalInfo>, ApiError> {
    let core = manager.core_now()?;
    let all = core.client.list_owned(true).await?;
    Ok(all
        .into_iter()
        .map(|t| TerminalInfo { live: t.is_live(), id: t.address, exit_code: t.exit_code, reason: t.reason })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_shell_comes_from_shell_when_it_is_a_file_else_falls_back() {
        #[cfg(unix)]
        {
            assert_eq!(default_argv(Some("/bin/sh")), vec!["/bin/sh".to_string()]);
            assert_eq!(default_argv(Some("relative/sh")), vec!["/bin/sh".to_string()]);
            assert_eq!(default_argv(Some("/no/such/shell")), vec!["/bin/sh".to_string()]);
            assert_eq!(default_argv(None), vec!["/bin/sh".to_string()]);
        }
        #[cfg(not(unix))]
        {
            let dir = tempfile::tempdir().unwrap();
            let empty = std::ffi::OsString::from(dir.path());
            let root = std::ffi::OsString::from(dir.path().join("no-windows"));
            assert_eq!(windows_shell(Some(&empty), Some(&root)), "powershell.exe");
            std::fs::write(dir.path().join("pwsh.exe"), b"").unwrap();
            assert_eq!(windows_shell(Some(&empty), Some(&root)), dir.path().join("pwsh.exe").to_string_lossy());
        }
    }

    #[test]
    fn terminal_environment_is_an_allow_list_without_the_enclosing_terminals_variables() {
        let env = terminal_env(|k| match k {
            "HOME" => Some("/home/x".into()),
            "TMUX" => Some("/tmp/tmux-1000/default,1,0".into()),
            "TMUX_PANE" => Some("%1".into()),
            "LANG" => Some("pl_PL.UTF-8".into()),
            "XAUTHORITY" => Some("/run/user/1000/xauth_fake".into()),
            "PATH" => Some(String::new()),
            _ => None,
        });
        assert_eq!(env.get("XAUTHORITY").map(String::as_str), Some("/run/user/1000/xauth_fake"), "an inherited desktop needs its cookie file");
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/x"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("pl_PL.UTF-8"));
        assert_eq!(env.get("TERM").map(String::as_str), Some("xterm-256color"));
        assert!(!env.contains_key("PATH"), "an empty value is not passed");
        assert!(env.keys().all(|k| !k.starts_with("TMUX")));
    }

    #[test]
    fn sizes_are_clamped() {
        assert_eq!(clamp_size(0, 0), (MIN_COLS, MIN_ROWS));
        assert_eq!(clamp_size(80, 24), (80, 24));
        assert_eq!(clamp_size(u16::MAX, u16::MAX), (MAX_SIZE, MAX_SIZE));
    }

    #[test]
    fn data_is_split_into_chunks_of_at_most_the_chunk_size() {
        let data = vec![7u8; CHUNK * 2 + 5];
        let sizes: Vec<usize> = pieces(&data, CHUNK).map(<[u8]>::len).collect();
        assert_eq!(sizes, [CHUNK, CHUNK, 5]);
    }

    #[test]
    fn control_messages_serialize_with_a_type_tag() {
        let v = serde_json::to_value(Control::Closed { reason: "exited".into(), exit_code: Some(3), signal: None }).unwrap();
        assert_eq!(v, json!({"type": "closed", "reason": "exited", "exit_code": 3, "signal": null}));
        assert_eq!(serde_json::to_value(Control::Repaint).unwrap(), json!({"type": "repaint"}));
        assert_eq!(serde_json::to_value(Control::Lagged).unwrap(), json!({"type": "lagged"}));
    }
}
