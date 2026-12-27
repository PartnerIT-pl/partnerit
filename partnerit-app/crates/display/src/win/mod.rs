//! The Windows capture source (spike 9.16b, plan: "Windows sessions and logon"): the account's interactive desktop,
//! captured inside the core and served as RFB on a named pipe.
//!
//! - **One desktop, one server.** The account has one interactive desktop, so the core runs one server for it,
//!   whoever asks: every display session of the core is a handle on that server, with its own RFB client. The
//!   person's display session shares it with the display session of one conversation; a second conversation is
//!   refused ([`StartError::Held`]) until the first closes its display session or ends. The server stops with the
//!   last handle.
//! - **Not with the PartnerIT window.** The window shows the approvals, so an agent that sees and clicks the window's
//!   desktop would answer its own questions. A conversation is refused while the window runs in the same Windows session
//!   (a core on the person's own computer), and a display session it already has reports [`SourceState::WindowHere`] from
//!   the second the window starts until it is closed. The person's display session is not affected.
//! - **The pipe** is `\\.\pipe\partnerit-core-display.<session id>-<pid>-<random>`, created by `partnerit-pipe` with
//!   the owner-only DACL `D:P(A;;GA;;;<the account's SID>)` and `PIPE_REJECT_REMOTE_CLIENTS`; the server also refuses
//!   a client that is not this process, since only the core's own VNC client reads it. (Spike 9.16b named it by the
//!   session id alone; the random part follows the rule of every other pipe of the core, so nobody can take the name
//!   first.) A new pipe instance waits before each connected one is served.
//! - **Pixels** by Desktop Duplication (`capture.rs`), opened again 250-500 ms after each error; a new size becomes
//!   the picture's size and the clients get DesktopSize. **Input** by `SendInput`, with the process per-monitor DPI
//!   aware. **Clipboard** text both ways (`CF_UNICODETEXT`, watched by its sequence number; the change the server made
//!   itself is not sent back). What reaches the window or an agent from it goes through the same checks as on Linux:
//!   the source only carries it.
//! - **State.** Every second and after every capture error the session's state is read
//!   (`WTSQuerySessionInformation(WTSSessionInfoEx)`): while it is disconnected or locked the display reports
//!   [`SourceState::Disconnected`]. The lock flag decides "locked", not the capture: on the console the lock screen's
//!   picture is capturable.
//! - **Focus.** A program the core starts appears without the keyboard; its window gets it (`focus.rs`).
//! - **Programs** need nothing to appear on the desktop: every program of the core's session does, so
//!   `child_env` is empty.
//! - **Size.** The desktop has the size of the RDP connection (or of the console); [`RunningDisplay::resize`] refuses.
//! - **The session** is the one the core runs in: the RDP session of an RDP link, or the console session of a core
//!   linked over WSS (the account logged on at the computer; Windows Home has only this one). The same capture serves
//!   both: Desktop Duplication on the console's display adapter or on the RDP session's. At the console, Win+L first
//!   shows the lock screen's picture on the account's own desktop, then the password prompt on the secure desktop;
//!   both count as locked (the lock flag), and so does a console session another RDP connection took over
//!   (disconnected). Capture resumes by itself when the session is shown again: unlocked at the computer, or opened
//!   by an RDP connection (on Pro the window can open one beside a WSS link:
//!   `partnerit-app/src-tauri/src/windows_session.rs`).
//!
//! A core that does not run in an interactive session (session 0, or a window station other than `WinSta0`) refuses
//! display sessions with the reason ([`RfbSource::check`]): log on at the computer, or on Pro link over RDP.

mod capture;
mod ffi;
mod focus;
mod input;

use crate::rfb::{self, Desk, Hub};
use crate::{Endpoint, RfbSource, RunningDisplay, SourceState, StartError, StartRequest, START_LIMIT};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use capture::{Duplication, Grab};
use ffi::*;

/// How long a start waits for the first picture of a desktop that is shown.
const FIRST_PICTURE_WAIT: Duration = Duration::from_secs(2);
/// How often the session's state is read.
const STATE_EVERY: Duration = Duration::from_secs(1);
/// How often the clipboard's sequence number is read.
const CLIPBOARD_EVERY: Duration = Duration::from_millis(250);

/// The program of the PartnerIT window.
const WINDOW_PROGRAM: &str = "partnerit-app.exe";
const WINDOW_HERE: &str = "the PartnerIT window runs on this Windows desktop, and an agent that can see and click it could answer the window's approvals itself. Agents get a display session on Windows only from a core in another Windows session or on another computer";

/// Whether the PartnerIT window runs in the Windows session `session`; also when the programs cannot be listed.
fn window_runs_in(session: u32) -> bool {
    // SAFETY: plain system calls on a snapshot this function owns, with an entry of the size it states.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot as isize == INVALID_HANDLE {
            log(&format!("the programs could not be listed (error {})", last_error()));
            return true;
        }
        let mut e: ProcessEntry = std::mem::zeroed();
        e.size = std::mem::size_of::<ProcessEntry>() as u32;
        let mut more = Process32FirstW(snapshot, &mut e) != 0;
        let mut found = !more;
        while more && !found {
            let mut its = 0u32;
            found = text_of_block(e.exe.as_ptr(), e.exe.len(), e.exe.len()).is_some_and(|n| n.eq_ignore_ascii_case(WINDOW_PROGRAM))
                && ProcessIdToSessionId(e.pid, &mut its) != 0
                && its == session;
            more = Process32NextW(snapshot, &mut e) != 0;
        }
        CloseHandle(snapshot);
        found
    }
}

fn log(msg: &str) {
    eprintln!("[PartnerIT] display (Windows): {msg}");
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---- the session

/// The Windows session of this process.
fn session_id() -> u32 {
    let mut s = 0u32;
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut s) };
    s
}

/// The name of this process's window station (`WinSta0` in an interactive session).
fn window_station() -> String {
    let h = unsafe { GetProcessWindowStation() };
    if h.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 64];
    let mut need = 0u32;
    let ok = unsafe { GetUserObjectInformationW(h, UOI_NAME, buf.as_mut_ptr() as *mut c_void, (buf.len() * 2) as u32, &mut need) };
    if ok == 0 {
        return String::new();
    }
    unsafe { from_wide(buf.as_ptr()) }
}

/// What the person can do when the core runs where no desktop can be shown.
const LOG_ON_HINT: &str = "log on at the computer as this account and start the core again, or (Windows Pro) link the core over RDP, which opens the account's session";

/// The session id when this process runs in an interactive session; otherwise why not.
fn interactive() -> Result<u32, String> {
    let sid = session_id();
    if sid == 0 {
        return Err(format!("display sessions need the core in an interactive session of the account; this core runs in session 0, which has no desktop: {LOG_ON_HINT}"));
    }
    let station = window_station();
    if !station.eq_ignore_ascii_case("WinSta0") {
        return Err(format!("display sessions need the core on the account's interactive window station; this core runs on the window station '{station}': {LOG_ON_HINT}"));
    }
    Ok(sid)
}

/// What the session's desktop is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Desktop {
    /// Connected and unlocked.
    Shown,
    /// No connection (an RDP session whose connection ended).
    Disconnected,
    /// Connected and locked.
    Locked,
    /// The state could not be read.
    Unknown,
}

fn desktop_state() -> Desktop {
    let mut p: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    let ok = unsafe { WTSQuerySessionInformationW(std::ptr::null_mut(), WTS_CURRENT_SESSION, WTS_SESSION_INFO_EX, &mut p, &mut len) };
    if ok == 0 || p.is_null() {
        return Desktop::Unknown;
    }
    // WTSINFOEXW: Level (4 bytes, then the union at offset 8), WTSINFOEX_LEVEL1_W: SessionId, SessionState,
    // SessionFlags (WTS_SESSIONSTATE_LOCK 0, WTS_SESSIONSTATE_UNLOCK 1, WTS_SESSIONSTATE_UNKNOWN 0xFFFFFFFF).
    let read = if len >= 20 {
        let b = p as *const u8;
        Some(unsafe { (std::ptr::read_unaligned(b.add(12) as *const i32), std::ptr::read_unaligned(b.add(16) as *const i32)) })
    } else {
        None
    };
    unsafe { WTSFreeMemory(p as *mut c_void) };
    match read {
        None => Desktop::Unknown,
        // WTSActive is 0; anything else (WTSDisconnected 4, WTSConnected 1 during a logon, …) shows nothing.
        Some((state, _)) if state != 0 => Desktop::Disconnected,
        Some((_, 0)) => Desktop::Locked,
        Some(_) => Desktop::Shown,
    }
}

/// Physical pixels for the capture and the pointer, whatever the display scale. Once per process: it must come before
/// any window of the process, and the core has none.
fn dpi_aware() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        if unsafe { SetProcessDpiAwarenessContext(DPI_PER_MONITOR_V2) } == 0 {
            log(&format!("the process could not be made DPI aware (error {}); pointer positions may be scaled", last_error()));
        }
    });
}

// ---- input and clipboard

struct WinDesk {
    keyboard: input::Keyboard,
    pointer: Mutex<input::Pointer>,
    /// How often a mouse button was pressed: a press chooses the window with the keyboard (`focus.rs`).
    presses: Arc<AtomicU64>,
    /// The clipboard's sequence number right after the server wrote it, so the watcher does not send it back.
    own_clipboard: Arc<AtomicU32>,
}

impl Desk for WinDesk {
    fn key(&self, keysym: u32, down: bool) {
        self.keyboard.event(keysym, down);
    }

    fn pointer(&self, mask: u8, x: u16, y: u16, width: u32, height: u32) {
        if lock(&self.pointer).event(mask, x, y, width, height) {
            self.presses.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn set_clipboard(&self, text: &str) {
        match input::set_clipboard(text) {
            Ok(()) => self.own_clipboard.store(input::clipboard_sequence(), Ordering::SeqCst),
            Err(e) => log(&format!("the clipboard could not be set: {e}")),
        }
    }
}

// ---- the server

struct Server {
    session: u32,
    /// See [`WinDesk::presses`].
    presses: Arc<AtomicU64>,
    pipe: String,
    /// The desktop is disconnected or locked.
    gone: Arc<AtomicBool>,
    /// The PartnerIT window runs on this desktop.
    window: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    capture: Mutex<Option<JoinHandle<()>>>,
    listener: Mutex<Option<JoinHandle<()>>>,
    stop_listener: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl Server {
    fn start(session: u32, width: u16, height: u16) -> Result<Arc<Server>, StartError> {
        dpi_aware();
        let hub = Hub::new(&format!("PartnerIT: Windows session {session}"), u32::from(width), u32::from(height));
        let gone = Arc::new(AtomicBool::new(matches!(desktop_state(), Desktop::Disconnected | Desktop::Locked)));
        let window = Arc::new(AtomicBool::new(window_runs_in(session)));
        let stop = Arc::new(AtomicBool::new(false));
        let own_clipboard = Arc::new(AtomicU32::new(0));
        let failed = |e: std::io::Error| StartError::Failed(format!("a thread of the capture could not start: {e}"));

        let capture = {
            let (hub, gone, window, stop, own) = (hub.clone(), gone.clone(), window.clone(), stop.clone(), own_clipboard.clone());
            std::thread::Builder::new().name("partnerit-display-capture".into()).spawn(move || capture_loop(&hub, session, (&gone, &window), &stop, &own)).map_err(failed)?
        };
        let pipe = partnerit_pipe::random_name(&format!("partnerit-core-display.{session}"));
        let presses = Arc::new(AtomicU64::new(0));
        let desk: Arc<dyn Desk> = Arc::new(WinDesk { keyboard: input::Keyboard::new(), pointer: Mutex::new(input::Pointer::new()), presses: presses.clone(), own_clipboard });
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let listener = {
            let (pipe, hub) = (pipe.clone(), hub.clone());
            std::thread::Builder::new().name("partnerit-display-pipe".into()).spawn(move || listen(&pipe, hub, desk, ready_tx, stop_rx)).map_err(failed)
        };
        let server = Arc::new(Server {
            session,
            presses,
            pipe,
            gone: gone.clone(),
            window: window.clone(),
            stop,
            capture: Mutex::new(Some(capture)),
            listener: Mutex::new(None),
            stop_listener: Mutex::new(Some(stop_tx)),
        });
        match listener {
            Ok(h) => *lock(&server.listener) = Some(h),
            Err(e) => {
                server.stop();
                return Err(e);
            }
        }
        match ready_rx.recv_timeout(START_LIMIT) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                server.stop();
                return Err(StartError::Failed(e));
            }
            Err(_) => {
                server.stop();
                return Err(StartError::Failed("the display's pipe did not open in time".into()));
            }
        }
        // The first picture comes within tens of milliseconds while the desktop is shown; a desktop that is not
        // shown starts black and is drawn when it comes back.
        let t = Instant::now();
        while hub.published() == 0 && !gone.load(Ordering::SeqCst) && t.elapsed() < FIRST_PICTURE_WAIT {
            std::thread::sleep(Duration::from_millis(20));
        }
        log(&format!("serving session {session} on {}", server.pipe));
        Ok(server)
    }

    fn alive(&self) -> bool {
        let running = |h: &Mutex<Option<JoinHandle<()>>>| lock(h).as_ref().is_some_and(|h| !h.is_finished());
        !self.stop.load(Ordering::SeqCst) && running(&self.capture) && running(&self.listener)
    }

    /// Stops the listener (its clients end) and the capture; bounded by the capture's longest wait and the
    /// runtime's shutdown (about two seconds).
    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(tx) = lock(&self.stop_listener).take() {
            let _ = tx.send(());
        }
        let handles = [lock(&self.listener).take(), lock(&self.capture).take()];
        for h in handles.into_iter().flatten() {
            let _ = h.join();
        }
    }
}

/// The pipe's listener: one RFB client per pipe instance, served on a small runtime of its own.
fn listen(pipe: &str, hub: Arc<Hub>, desk: Arc<dyn Desk>, ready: std::sync::mpsc::Sender<Result<(), String>>, stop: tokio::sync::oneshot::Receiver<()>) {
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("partnerit-display-rfb").enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.send(Err(format!("the display's runtime could not start: {e}")));
            return;
        }
    };
    rt.block_on(async move {
        let mut stop = stop;
        // The listener registers the pipe with the runtime's reactor, so it is made inside it.
        let mut listener = match partnerit_pipe::Listener::bind(pipe) {
            Ok(l) => l,
            Err(e) => {
                let _ = ready.send(Err(format!("the display's pipe could not be created: {e}")));
                return;
            }
        };
        let _ = ready.send(Ok(()));
        let me = std::process::id();
        loop {
            tokio::select! {
                _ = &mut stop => break,
                r = listener.accept() => match r {
                    Ok((stream, pid)) if pid == me => {
                        let (hub, desk) = (hub.clone(), desk.clone());
                        tokio::spawn(async move {
                            if let Err(e) = rfb::serve(stream, hub, desk).await {
                                if !matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe) {
                                    log(&format!("an RFB client ended with an error: {e}"));
                                }
                            }
                        });
                    }
                    // Only the core's own VNC client reads the display: another process of the account is refused.
                    Ok((_, pid)) => log(&format!("refused process {pid} on the display's pipe: only the core reads it")),
                    Err(e) => {
                        log(&format!("the display's pipe failed: {e}"));
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        }
    });
    rt.shutdown_timeout(Duration::from_secs(1));
}

/// Reads the session's state into `gone`; logs a change. `capturing`: whether the duplication works now (the state's
/// stand-in when the system does not report it).
fn update_state(gone: &AtomicBool, seen: &mut Option<Desktop>, capturing: bool) {
    let d = desktop_state();
    let is_gone = match d {
        Desktop::Shown => false,
        Desktop::Disconnected | Desktop::Locked => true,
        Desktop::Unknown => !capturing,
    };
    gone.store(is_gone, Ordering::SeqCst);
    if *seen != Some(d) {
        let what = match d {
            Desktop::Shown => "connected and unlocked",
            Desktop::Disconnected => "disconnected",
            Desktop::Locked => "locked",
            Desktop::Unknown => "of an unknown state",
        };
        log(&format!("the session's desktop is {what}"));
        *seen = Some(d);
    }
}

/// Sleeps `d` in small steps; false when the server is stopping.
fn pause(stop: &AtomicBool, d: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < d {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !stop.load(Ordering::SeqCst)
}

/// The capture thread: the duplication (opened again after every error), the session's state and the clipboard.
fn capture_loop(hub: &Hub, session: u32, (gone, window): (&AtomicBool, &AtomicBool), stop: &AtomicBool, own_clipboard: &AtomicU32) {
    let mut dup: Option<Duplication> = None;
    let mut last_error = String::new();
    let mut seen: Option<Desktop> = None;
    let mut state_at = Instant::now();
    update_state(gone, &mut seen, false);
    let mut clipboard_seq = input::clipboard_sequence();
    let mut clipboard_at = Instant::now();
    let mut refused = input::REFUSED.load(Ordering::Relaxed);
    while !stop.load(Ordering::SeqCst) {
        if state_at.elapsed() >= STATE_EVERY {
            state_at = Instant::now();
            update_state(gone, &mut seen, dup.is_some());
            let here = window_runs_in(session);
            if window.swap(here, Ordering::SeqCst) != here {
                log(if here { "the PartnerIT window started on this desktop: agents do not get it" } else { "the PartnerIT window is closed" });
            }
            let now = input::REFUSED.load(Ordering::Relaxed);
            if now != refused {
                log(&format!("{} input events refused by the system (last error {})", now - refused, input::LAST_REFUSAL.load(Ordering::Relaxed)));
                refused = now;
            }
        }
        if dup.is_none() {
            match Duplication::open() {
                Ok(d) => {
                    log(&format!("capture opened: {}", d.describe()));
                    last_error.clear();
                    dup = Some(d);
                }
                Err(e) => {
                    if e != last_error {
                        log(&format!("the capture could not open: {e}; trying again"));
                        last_error = e;
                    }
                    update_state(gone, &mut seen, false);
                    if !pause(stop, Duration::from_millis(500)) {
                        break;
                    }
                    continue;
                }
            }
        }
        if let Some(d) = dup.as_mut() {
            match d.grab(100) {
                Ok(Grab::Image(img)) => hub.publish(img.width, img.height, img.bgra),
                Ok(Grab::Same) => {}
                Err(e) => {
                    if e != last_error {
                        log(&format!("the capture failed: {e}; opening it again"));
                        last_error = e;
                    }
                    dup = None;
                    update_state(gone, &mut seen, false);
                    if !pause(stop, Duration::from_millis(250)) {
                        break;
                    }
                }
            }
        }
        if clipboard_at.elapsed() >= CLIPBOARD_EVERY {
            clipboard_at = Instant::now();
            let s = input::clipboard_sequence();
            if s != clipboard_seq {
                clipboard_seq = s;
                if s != own_clipboard.load(Ordering::SeqCst) {
                    match input::get_clipboard(rfb::CLIPBOARD_OUT_MAX) {
                        Ok(Some(text)) => {
                            if !hub.clipboard_changed(text) {
                                log("a clipboard text larger than the display passes on was not sent");
                            }
                        }
                        Ok(None) => {}
                        Err(e) => log(&format!("the clipboard could not be read: {e}")),
                    }
                }
            }
        }
    }
}

/// Opens a display's pipe ([`Endpoint::Pipe`]) for the core's VNC client: the server must run as this account.
pub async fn connect_pipe(name: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    partnerit_pipe::connect(name).await.map(|(client, _pid)| client)
}

// ---- the source and its displays

struct Holder {
    person: bool,
    /// The display session's name (`display-person`, `display-<conversation>`).
    name: String,
}

#[derive(Default)]
struct Shared {
    server: Option<Arc<Server>>,
    holders: BTreeMap<u64, Holder>,
    next: u64,
}

/// The source of display sessions on Windows (see the module documentation).
#[derive(Default)]
pub struct WindowsSource {
    shared: Arc<Mutex<Shared>>,
}

impl WindowsSource {
    pub fn new() -> WindowsSource {
        WindowsSource::default()
    }
}

impl RfbSource for WindowsSource {
    fn kind(&self) -> &'static str {
        "windows-capture"
    }

    fn check(&self) -> Result<(), StartError> {
        interactive().map(|_| ()).map_err(StartError::Unsupported)
    }

    /// `request.dir` is not used: the source writes no files (the pipe ends with the process).
    fn start(&self, request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, StartError> {
        let session = interactive().map_err(StartError::Unsupported)?;
        let name = request.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| request.name.to_string());
        if !request.person && window_runs_in(session) {
            return Err(StartError::Unsupported(WINDOW_HERE.into()));
        }
        let mut sh = lock(&self.shared);
        if !request.person {
            if let Some(h) = sh.holders.values().find(|h| !h.person && h.name != name) {
                return Err(StartError::Held { by: h.name.clone() });
            }
        }
        let server = match &sh.server {
            Some(s) if s.alive() => s.clone(),
            _ => {
                if let Some(old) = sh.server.take() {
                    old.stop();
                }
                let s = Server::start(session, request.width, request.height)?;
                sh.server = Some(s.clone());
                s
            }
        };
        let id = sh.next;
        sh.next += 1;
        sh.holders.insert(id, Holder { person: request.person, name });
        Ok(Box::new(WinDisplay { id, server, shared: self.shared.clone(), person: AtomicBool::new(request.person), awaited: Mutex::new(None), stopped: AtomicBool::new(false) }))
    }

    fn sweep(&self, _root: &Path) -> Vec<PathBuf> {
        Vec::new()
    }
}

/// One display session's handle on the server.
struct WinDisplay {
    id: u64,
    server: Arc<Server>,
    shared: Arc<Mutex<Shared>>,
    /// The person's, or left to them by the conversation that ended.
    person: AtomicBool,
    /// The program started last, until its window has had the keyboard.
    awaited: Mutex<Option<focus::Awaited>>,
    stopped: AtomicBool,
}

impl RunningDisplay for WinDisplay {
    fn label(&self) -> String {
        format!("Windows session {}", self.server.session)
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint::Pipe(self.server.pipe.clone())
    }

    fn child_env(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    fn state(&self) -> SourceState {
        SourceState::of_desktop(self.server.gone.load(Ordering::SeqCst), self.server.window.load(Ordering::SeqCst), self.person.load(Ordering::SeqCst))
    }

    fn program_starts(&self) {
        *lock(&self.awaited) = Some(focus::Awaited::start(self.server.presses.load(Ordering::SeqCst)));
    }

    fn program_failed(&self) {
        *lock(&self.awaited) = None;
    }

    fn focus_program(&self) -> bool {
        let mut a = lock(&self.awaited);
        if a.as_ref().is_some_and(|a| !a.settled(self.server.presses.load(Ordering::SeqCst))) {
            return false;
        }
        *a = None;
        true
    }

    /// The programs of a conversation that ended go on on the account's desktop, which the next conversation may then
    /// take: there is only one, so what is open on it is in its picture whoever started it.
    fn leave_conversation(&self) {
        self.person.store(true, Ordering::SeqCst);
        if let Some(h) = lock(&self.shared).holders.get_mut(&self.id) {
            h.person = true;
        }
    }

    fn alive(&self) -> bool {
        !self.stopped.load(Ordering::SeqCst) && self.server.alive()
    }

    fn resize(&self, _width: u16, _height: u16) -> Result<(), String> {
        Err("a display session on Windows shows the account's desktop at the size of its RDP connection or of the console; PartnerIT cannot change it".into())
    }

    fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let last = {
            let mut sh = lock(&self.shared);
            sh.holders.remove(&self.id);
            if sh.holders.is_empty() {
                sh.server.take()
            } else {
                None
            }
        };
        if let Some(server) = last {
            server.stop();
            log(&format!("stopped serving session {}", server.session));
        }
    }
}
