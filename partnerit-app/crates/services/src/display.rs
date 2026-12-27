//! Display sessions (plan: "Programs with a graphical interface"): a desktop the core owns for programs with a
//! graphical interface, served as RFB by a source of `partnerit-display` (Xvnc on Linux), read by the core's own VNC
//! client (`partnerit-vnc`) and shown in the window through the desktop view like a VNC session.
//!
//! # Which desktop a program gets
//!
//! Every program the core starts for the person (a terminal) or for an agent (a launch) gets the graphical variables
//! ([`GraphicalEnv`]) of the window's current link ([`CurrentLink`]):
//! - **a local link**: the person's own desktop, from the values the window sent in its hello (`DISPLAY` or
//!   `WAYLAND_DISPLAY`, `XAUTHORITY`, `DBUS_SESSION_BUS_ADDRESS`; nothing else is taken); a hello without them leaves
//!   the core's own environment, which is the person's desktop the window started the core in;
//! - **an SSH link that forwards X11** ([`LinkPlace::Remote`] with `x11`): the person's terminals opened from that link
//!   get the forwarded `DISPLAY` (and the cookie file's path when the login had one), so a program shows its window on
//!   the person's own X server. Only the person's terminals, only from the current link ([`CurrentLink::place_for`]):
//!   a conversation's launch never gets them, and neither does a terminal opened from a link that is no longer the
//!   current one (display numbers are reused, so a stale display could reach the next link's screen);
//! - **any other link** (SSH without forwarding, WSS, RDP): a display session. One per conversation (its agent
//!   launch's), one for the person (their terminals). It starts with the first program that needs it, before that program (a program's
//!   environment cannot change once it runs; the start takes about 50 ms), and the program gets `DISPLAY` and
//!   `XAUTHORITY` of it. When display sessions are switched off (the core's `display` setting) or cannot
//!   start (Xvnc is not installed), the program starts without graphical variables and the agent launch carries the
//!   reason among its warnings. On Windows the display session is the account's one desktop, where every program
//!   opens anyway: the person's terminals start the person's display session (so the window can show the desktop),
//!   an agent launch starts none, and a conversation's display session starts with its first display tool;
//! - **no link yet**: the core's own environment.
//!
//! # Lifetime
//!
//! Whose a display session is, what runs on it and what happens to it when its agent ends is in [`programs`]: an agent
//! that leaves no program takes its display session with it; programs it leaves go on until the person decides, and a
//! session the person kept ends with its last program. Every display session ends, with its programs, with "end all" on
//! the core, with the end of the login and when the core stops. A display session keeps running while no window is
//! attached: nothing of it needs the person. Directories that a killed core left are swept at the next start of the
//! services.
//!
//! # The page's commands
//!
//! - `display_sessions` → the list of [`DisplayView`]; the event [`EVENT`] carries the whole list after each change.
//! - `agent_programs {terminal}` → [`programs::AgentPrograms`]: what runs on the display of the agent in that tab, before
//!   `terminal_close {id, programs}` ends the agent with the person's answer (`end` or `keep`; without it the programs go on
//!   and the list asks).
//! - `display_programs_decide {name, decision}`: the answer for a session whose agent has ended ([`DisplayView::left`]).
//!   Both answers are taken from a window only.
//! - The view, as the VNC view (`vnc_view.rs`): `view.open {session, kind: "display"}` on the link
//!   (`display_view_open`, `display_view_ack`), `display_view_close({view})`, `display_view_input({name, events})` with
//!   the events of `vnc_view.rs`. The person's input is always taken, also on a conversation's display session: a
//!   password the person types into a program reaches it as input events and is recorded nowhere.
//! - While a source reports its desktop gone ([`partnerit_display::SourceState::Disconnected`], a Windows session that
//!   is disconnected or locked), opening a view and sending input answer [`DISCONNECTED`]. While the PartnerIT window runs on
//!   the desktop of a conversation's session ([`partnerit_display::SourceState::WindowHere`]), they answer [`WINDOW_HERE`].

pub mod programs;

use crate::desktop_view::{ViewOpened, Views};
use crate::error::ApiError;
use crate::services::Services;
use crate::ui::{self, FrameSink, UiPort};
use crate::vnc_view::{to_events, VncInput};
use partnerit_display::{Client, Endpoint, RfbSource, RunningDisplay, SourceState, StartRequest, WindowsLook, DEFAULT_HEIGHT, DEFAULT_WIDTH};
use partnerit_identity::ConversationId;
use partnerit_vnc::{CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Session};
use programs::{EndedDisplays, LeftView, RunningProgram, Settled, Tenure, Why, Wiring};
use serde::Serialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// The event with the list of display sessions.
pub const EVENT: &str = "display_sessions";
/// The name of the person's display session.
pub const PERSON: &str = "display-person";
/// The answer while a display session's desktop is gone (a disconnected or locked Windows session).
pub const DISCONNECTED: &str = "display_session_disconnected";
/// The answer while the PartnerIT window runs on the desktop of a conversation's display session (Windows). Unlocking or
/// connecting the session does not help then, closing that window does.
pub const WINDOW_HERE: &str = "display_window_here";

/// A source's state as the page's list names it ([`DisplayView::state`]), and the error while there is no desktop.
fn state_text(state: SourceState) -> (&'static str, Option<DisplayError>) {
    match state {
        SourceState::Active => ("active", None),
        SourceState::Disconnected => ("disconnected", Some(DisplayError::new(DISCONNECTED, "the desktop of this display session is disconnected or locked"))),
        SourceState::WindowHere => ("window_here", Some(DisplayError::new(WINDOW_HERE, "the PartnerIT window is open on the desktop of this display session"))),
    }
}

/// The graphical variables a program's environment loses before it gets those of its desktop.
const GRAPHICAL: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"];
/// The person's desktop values a local link's hello may carry.
const DESKTOP_VALUES: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"];
/// The longest desktop value taken from a hello.
const VALUE_MAX: usize = 4096;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---- the current link

/// Where the window of the current link is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LinkPlace {
    /// No window has linked since the core started.
    #[default]
    None,
    /// A window on this computer, with the desktop values of its hello (empty when it sent none).
    Local { desktop: Vec<(String, String)> },
    /// A window on another computer (SSH, WSS, RDP). `x11` holds the forwarded display (`DISPLAY`, and `XAUTHORITY`
    /// when set) of an SSH link whose window forwards X11; empty otherwise and once the link has ended.
    Remote { x11: Vec<(String, String)> },
}

#[derive(Debug, Default)]
struct Current {
    place: LinkPlace,
    /// The generation of the link the place belongs to; `None` while no link is attached.
    generation: Option<u64>,
}

/// The place of the current link, kept by the services for the life of the process and set by the core's program
/// each time a window links. The values of a link (a local window's desktop, a remote window's X11 display) belong to
/// the link's generation: they are given only while it is the current one, and [`CurrentLink::detach`] takes them back.
#[derive(Debug, Default)]
pub struct CurrentLink(Mutex<Current>);

impl CurrentLink {
    /// A window on this computer linked as `generation`, with the hello's desktop values as the window sent them.
    pub fn attach_local(&self, generation: u64, desktop: Option<&RawValue>) {
        *lock(&self.0) = Current { place: LinkPlace::Local { desktop: desktop_values(desktop) }, generation: Some(generation) };
    }

    /// A window on another computer linked as `generation`; `x11` the display its SSH link forwards (empty when none).
    pub fn attach_remote(&self, generation: u64, x11: Vec<(String, String)>) {
        *lock(&self.0) = Current { place: LinkPlace::Remote { x11 }, generation: Some(generation) };
    }

    /// The link of `generation` ended: when it is still the current one, its values are withdrawn. The place stays
    /// what it was (a local or a remote window), so a program started while no window is attached gets what that
    /// place gives without a link: the core's own environment, or a display session. A link that is not the current
    /// one changes nothing.
    pub fn detach(&self, generation: u64) {
        let mut cur = lock(&self.0);
        if cur.generation != Some(generation) {
            return;
        }
        cur.generation = None;
        cur.place = match std::mem::take(&mut cur.place) {
            LinkPlace::Local { .. } => LinkPlace::Local { desktop: Vec::new() },
            LinkPlace::Remote { .. } => LinkPlace::Remote { x11: Vec::new() },
            LinkPlace::None => LinkPlace::None,
        };
    }

    /// The place as the current link left it.
    pub fn place(&self) -> LinkPlace {
        lock(&self.0).place.clone()
    }

    /// The place for a program started on behalf of the link `from`: the forwarded X11 display is kept only when `from`
    /// is the generation of the current link, so a request of a link that a newer one has replaced gets none of it.
    pub fn place_for(&self, from: Option<u64>) -> LinkPlace {
        let cur = lock(&self.0);
        match &cur.place {
            LinkPlace::Remote { .. } if from.is_none() || from != cur.generation => LinkPlace::Remote { x11: Vec::new() },
            place => place.clone(),
        }
    }
}

/// The desktop values of a hello: an object of variable names and string values. Only the names of [`DESKTOP_VALUES`]
/// are taken, a value must be a non-empty string without NUL of at most [`VALUE_MAX`] bytes; anything else is ignored.
pub fn desktop_values(raw: Option<&RawValue>) -> Vec<(String, String)> {
    let Some(map) = raw.and_then(|r| serde_json::from_str::<BTreeMap<String, serde_json::Value>>(r.get()).ok()) else { return Vec::new() };
    map.into_iter()
        .filter(|(k, _)| DESKTOP_VALUES.contains(&k.as_str()))
        .filter_map(|(k, v)| match v {
            serde_json::Value::String(s) if !s.is_empty() && s.len() <= VALUE_MAX && !s.contains('\0') => Some((k, s)),
            _ => None,
        })
        .collect()
}

// ---- the environment of a program

/// Why a display session is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayError {
    pub code: &'static str,
    pub detail: String,
}

impl DisplayError {
    fn new(code: &'static str, detail: impl Into<String>) -> DisplayError {
        DisplayError { code, detail: detail.into() }
    }

    fn off() -> DisplayError {
        DisplayError::new("display_sessions_off", "display sessions are switched off on this core (its display setting: --no-display, PARTNERIT_CORE_DISPLAY=0 or display = false in core.toml)")
    }

    fn ended() -> DisplayError {
        DisplayError::new("display_sessions_ended", "the services of this core are ending")
    }

    fn agent_ended() -> DisplayError {
        DisplayError::new("display_agent_ended", "the agent of this conversation has ended")
    }

    pub fn to_api(&self) -> ApiError {
        ApiError::with(self.code, json!({ "detail": self.detail }))
    }
}

impl std::fmt::Display for DisplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// The graphical variables of one program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphicalEnv {
    /// The core's own environment, unchanged.
    Inherited,
    /// The person's desktop, from a local link's hello.
    Desktop(Vec<(String, String)>),
    /// The display an SSH link forwards from the person's own X server (`DISPLAY`, and `XAUTHORITY` when set): for the
    /// person's terminals opened from that link only.
    Forwarded(Vec<(String, String)>),
    /// A display session.
    Display { name: String, vars: Vec<(String, String)> },
    /// No desktop: the link is not local and no display session is there.
    Unavailable(DisplayError),
}

impl GraphicalEnv {
    /// Puts these variables into `env` (the variables that name another desktop are removed first).
    pub fn apply(&self, env: &mut BTreeMap<String, String>) {
        let vars = match self {
            GraphicalEnv::Inherited => return,
            GraphicalEnv::Desktop(v) | GraphicalEnv::Forwarded(v) => v.as_slice(),
            GraphicalEnv::Display { vars, .. } => vars.as_slice(),
            GraphicalEnv::Unavailable(_) => &[],
        };
        for k in GRAPHICAL {
            env.remove(*k);
        }
        env.extend(vars.iter().cloned());
    }

    /// The reason a program gets no desktop, for a launch's warnings.
    pub fn warning(&self) -> Option<String> {
        match self {
            GraphicalEnv::Unavailable(e) => Some(format!("programs with a graphical interface cannot be shown: {e}")),
            _ => None,
        }
    }
}

// ---- the sessions

/// Whom a display session is started for. Whose it is later is its [`Tenure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Person,
    Conversation(ConversationId),
}

impl Owner {
    /// `display-person`, or `display-<the conversation's first 8 characters>`.
    pub fn name(&self) -> String {
        match self {
            Owner::Person => PERSON.to_string(),
            Owner::Conversation(c) => format!("display-{}", c.id8()),
        }
    }
}

/// What the page sees of a display session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisplayView {
    pub name: String,
    /// `person` (also a session whose programs the person kept) or `conversation`.
    pub owner: &'static str,
    /// The conversation's identifier, for a conversation's display session; its agent has ended when `left` is set.
    pub conversation: Option<String>,
    /// The display as programs name it (`:5`).
    pub display: String,
    pub width: u16,
    pub height: u16,
    /// `active`, `disconnected` while the source's desktop is gone, or `window_here` while the PartnerIT window runs on the
    /// desktop of a conversation's session ([`WINDOW_HERE`]).
    pub state: &'static str,
    pub started_ms: u64,
    /// The programs `tmux_display_run` started in it: the person sees their terminals in the window.
    pub programs: Vec<DisplayProgram>,
    /// Whether a program has a window on the display: `some`, or `none` (a display session is made with every agent of a
    /// remote core before any program with a window runs, so it is usually empty and its picture black). `null` when
    /// the source cannot tell (Windows) or its looks keep failing, and during the first two seconds. `some` is shown at
    /// the first look that sees a window; `none` and `null` only after two looks in a row say so, so a program that shows
    /// a splash and then its main window does not flicker.
    pub windows: Option<&'static str>,
    /// What runs on the display now: the programs of `programs` that are live and every process with a window (see
    /// [`programs`]). Updated once a second.
    pub running: Vec<RunningProgram>,
    /// Set when the agent of this session has ended and its programs go on: the person is asked (`kept` false) or has
    /// kept them (`kept` true).
    pub left: Option<LeftView>,
}

/// The verdict on the windows of a display, with the hysteresis that [`DisplayView::windows`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Unknown,
    Empty,
    Some,
}

/// What the looks at a display's windows have settled on: a window counts at once, anything else after two looks in a row.
#[derive(Debug)]
struct Steady {
    shown: Verdict,
    candidate: Verdict,
    run: u8,
}

impl Steady {
    fn new() -> Steady {
        Steady { shown: Verdict::Unknown, candidate: Verdict::Unknown, run: 0 }
    }

    /// Takes one look; true when the shown verdict changed.
    fn look(&mut self, seen: Verdict) -> bool {
        let before = self.shown;
        if seen == Verdict::Some || seen == self.shown {
            self.shown = seen;
            (self.candidate, self.run) = (seen, 0);
        } else {
            self.run = if self.candidate == seen { self.run + 1 } else { 1 };
            self.candidate = seen;
            if self.run >= 2 {
                (self.shown, self.run) = (seen, 0);
            }
        }
        self.shown != before
    }
}

/// A program started in a display session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisplayProgram {
    /// The core's terminal of the program (its address).
    pub terminal: String,
    /// The executable's file name (see [`program_name`]); empty when the command names none.
    pub program: String,
}

/// The executable's file name of a shell command line: its first word that is not a variable assignment, without
/// quotes and directories (`FOO=1 "/opt/My App/gimp" -x` gives `gimp`, `C:\Tools\app.exe` gives `app.exe`).
pub fn program_name(command: &str) -> String {
    let mut rest = command.trim_start();
    loop {
        let quoted = rest.starts_with(['"', '\'']);
        let (word, after) = match rest.chars().next() {
            Some(q) if quoted => match rest[1..].find(q) {
                Some(end) => (&rest[1..1 + end], &rest[end + 2..]),
                None => (&rest[1..], ""),
            },
            _ => match rest.find(char::is_whitespace) {
                Some(end) => (&rest[..end], &rest[end..]),
                None => (rest, ""),
            },
        };
        let assignment = !quoted && word.split_once('=').is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        if assignment && !after.trim().is_empty() {
            rest = after.trim_start();
            continue;
        }
        return word.rsplit(['/', '\\']).next().unwrap_or("").trim().to_string();
    }
}

/// One display session: the running display and the core's VNC client on it.
pub struct DisplaySession {
    pub name: String,
    tenure: Mutex<Tenure>,
    display: Box<dyn RunningDisplay>,
    vnc: Arc<Session>,
    started_ms: u64,
    /// The terminals of the programs `tmux_display_run` started in this display.
    programs: Mutex<Vec<DisplayProgram>>,
    /// Set when the person or an agent set the size ([`DisplayLayer::resize`]): the display is then no longer sized to
    /// the programs' windows by itself.
    sized_by_request: AtomicBool,
    /// What the looks at the programs' windows have settled on ([`DisplayView::windows`]).
    windows: Mutex<Steady>,
    /// What runs on the display, as the page sees it.
    running: Mutex<Vec<RunningProgram>>,
    /// The processes with a window at the last look that could tell.
    clients: Mutex<Vec<Client>>,
    /// The session is ending: nobody reaches it any more.
    ending: AtomicBool,
    /// Set once the end is done: how many programs ended.
    ended: tokio::sync::OnceCell<usize>,
}

impl DisplaySession {
    /// The core's VNC client of this display (frames, input, clipboard).
    pub fn vnc(&self) -> &Arc<Session> {
        &self.vnc
    }

    /// The variables a program needs to appear in it.
    pub fn child_env(&self) -> Vec<(String, String)> {
        self.display.child_env()
    }

    /// The display as programs name it.
    pub fn label(&self) -> String {
        self.display.label()
    }

    /// The display server runs, the client is connected and the session is not ending.
    pub fn live(&self) -> bool {
        !self.ending.load(Ordering::SeqCst) && self.vnc.end_reason().is_none() && self.display.alive()
    }

    /// Waits at most `within` until the program started last has its window and the keyboard. A program that ended with an
    /// error (`exit_code`) shows none; one that ended well may have started another that does (`Start-Process`).
    async fn focus_after(&self, exit_code: Option<i32>, within: std::time::Duration) -> bool {
        if exit_code.is_some_and(|c| c != 0) {
            self.display.program_failed();
        }
        let until = std::time::Instant::now() + within;
        loop {
            if self.display.focus_program() {
                return true;
            }
            if std::time::Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// `Err` with [`DISCONNECTED`] or [`WINDOW_HERE`] while the source's desktop is gone.
    pub fn shown(&self) -> Result<(), DisplayError> {
        state_text(self.display.state()).1.map_or(Ok(()), Err)
    }

    /// Sets the desktop's size; the core's VNC client follows it ([`DisplaySession::view`] shows the new size once the
    /// server has sent it). Blocking: the source may run a helper program.
    fn resize_blocking(&self, width: u16, height: u16) -> Result<(), String> {
        self.display.resize(width, height)
    }

    pub fn view(&self) -> DisplayView {
        let (width, height) = self.vnc.size();
        let (owner, conversation) = match self.tenure() {
            Tenure::Person | Tenure::Kept(_) => ("person", None),
            Tenure::Agent(c) => ("conversation", Some(c.as_str().to_string())),
            Tenure::Settling(f) | Tenure::Asked(f) => ("conversation", Some(f.conversation.as_str().to_string())),
        };
        let state = state_text(self.display.state()).0;
        let programs = lock(&self.programs).clone();
        let windows = match lock(&self.windows).shown {
            Verdict::Unknown => None,
            Verdict::Empty => Some("none"),
            Verdict::Some => Some("some"),
        };
        DisplayView { name: self.name.clone(), owner, conversation, display: self.label(), width, height, state, started_ms: self.started_ms, programs, windows, running: lock(&self.running).clone(), left: self.left_view() }
    }
}

/// The credential source of the core's VNC client on a display: the RFB socket is the account's only and asks for no
/// password (`-SecurityTypes None`), so a question never comes; one that did is cancelled.
struct NoCredentials;

impl CredentialSource<CredentialRequest, CredentialAnswer> for NoCredentials {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        Box::pin(async { CredentialAnswer::Cancel })
    }
}

/// The display sessions of one login of the services.
pub struct DisplayLayer {
    ui: Arc<dyn UiPort>,
    link: Arc<CurrentLink>,
    /// `None` while display sessions are switched off.
    source: Option<Arc<dyn RfbSource>>,
    /// The private directory of the displays (`<runtime directory>/display`).
    root: PathBuf,
    sessions: Mutex<BTreeMap<String, Arc<DisplaySession>>>,
    /// One start at a time, so two programs of one owner never start two displays.
    starting: tokio::sync::Mutex<()>,
    /// The end of the login: nothing starts any more.
    closed: AtomicBool,
    /// The conversations whose agents have ended: none of them gets a display session any more.
    gone: Mutex<HashSet<ConversationId>>,
    wiring: std::sync::OnceLock<Wiring>,
    pub views: Views,
    me: Weak<DisplayLayer>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl DisplayLayer {
    /// `source` is `None` when display sessions are switched off. Sweeps what displays of an earlier run left in
    /// `root`.
    pub fn new(ui: Arc<dyn UiPort>, link: Arc<CurrentLink>, source: Option<Arc<dyn RfbSource>>, root: PathBuf) -> Arc<DisplayLayer> {
        if let Some(s) = &source {
            for d in s.sweep(&root) {
                eprintln!("[PartnerIT] removed the display session directory {} left by an earlier run of the core", d.display());
            }
        }
        Arc::new_cyclic(|me| DisplayLayer {
            ui,
            link,
            source,
            root,
            sessions: Mutex::new(BTreeMap::new()),
            starting: tokio::sync::Mutex::new(()),
            closed: AtomicBool::new(false),
            gone: Mutex::new(HashSet::new()),
            wiring: std::sync::OnceLock::new(),
            views: Views::default(),
            me: me.clone(),
        })
    }

    /// The graphical variables of a program started for `owner` (see the module documentation). `from` is the generation
    /// of the link whose request starts the program (a terminal the person opens); a launch for an agent has none.
    pub async fn graphical_env(&self, owner: &Owner, from: Option<u64>) -> GraphicalEnv {
        match self.link.place_for(from) {
            LinkPlace::None => GraphicalEnv::Inherited,
            LinkPlace::Local { desktop } if desktop.is_empty() => GraphicalEnv::Inherited,
            LinkPlace::Local { desktop } => GraphicalEnv::Desktop(desktop),
            LinkPlace::Remote { x11 } if *owner == Owner::Person && !x11.is_empty() => GraphicalEnv::Forwarded(x11),
            // On Windows every program of the core's session opens on the account's one desktop whatever its
            // environment, and one conversation's display session at a time may show it: an agent launch does not
            // take it, the conversation's display session starts with its first display tool.
            LinkPlace::Remote { .. } if cfg!(windows) && *owner != Owner::Person => GraphicalEnv::Inherited,
            LinkPlace::Remote { .. } => match self.open(owner).await {
                Ok(s) => GraphicalEnv::Display { name: s.name.clone(), vars: s.child_env() },
                Err(e) => {
                    eprintln!("[PartnerIT] no display session for {}: {e}", owner.name());
                    GraphicalEnv::Unavailable(e)
                }
            },
        }
    }

    /// The display session of `owner`, started when it is not running.
    pub async fn open(&self, owner: &Owner) -> Result<Arc<DisplaySession>, DisplayError> {
        let _turn = self.starting.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(DisplayError::ended());
        }
        let existing = match owner {
            Owner::Person => lock(&self.sessions).get(PERSON).cloned(),
            Owner::Conversation(c) if lock(&self.gone).contains(c) => return Err(DisplayError::agent_ended()),
            Owner::Conversation(c) => self.agents_session(c),
        };
        if let Some(s) = existing {
            if s.live() {
                return Ok(s);
            }
            self.finish(&s, Why::Itself).await;
        }
        let name = self.free_name(owner);
        let source = self.source.clone().ok_or_else(DisplayError::off)?;
        source.check().map_err(|e| DisplayError::new(e.code(), e.to_string()))?;
        let dir = self.root.join(&name);
        let desktop = format!("PartnerIT {name}");
        let person = *owner == Owner::Person;
        let started = crate::rt::spawn_blocking(move || source.start(&StartRequest { dir: &dir, name: &desktop, width: DEFAULT_WIDTH, height: DEFAULT_HEIGHT, person })).await;
        let display = match started {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => return Err(DisplayError::new(e.code(), e.to_string())),
            Err(e) => return Err(DisplayError::new("display_start_failed", format!("the display start failed: {e}"))),
        };
        let vnc = match connect(display.as_ref()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = crate::rt::spawn_blocking(move || display.stop()).await;
                return Err(e);
            }
        };
        let tenure = match owner {
            Owner::Person => Tenure::Person,
            Owner::Conversation(c) => Tenure::Agent(c.clone()),
        };
        let session = Arc::new(DisplaySession {
            name: name.clone(),
            tenure: Mutex::new(tenure),
            display,
            vnc,
            started_ms: now_ms(),
            programs: Mutex::new(Vec::new()),
            sized_by_request: AtomicBool::new(false),
            windows: Mutex::new(Steady::new()),
            running: Mutex::new(Vec::new()),
            clients: Mutex::new(Vec::new()),
            ending: AtomicBool::new(false),
            ended: tokio::sync::OnceCell::new(),
        });
        lock(&self.sessions).insert(name.clone(), session.clone());
        // Its agent ended while the display started: `agent_ended` found no session then, so nobody else would end it.
        if matches!(owner, Owner::Conversation(c) if lock(&self.gone).contains(c)) {
            self.finish(&session, Why::StartFailed).await;
            return Err(DisplayError::agent_ended());
        }
        self.watch(&session);
        self.follow_state(&session);
        self.follow_windows(&session);
        eprintln!("[PartnerIT] display session {name} started on {}", session.label());
        self.emit();
        Ok(session)
    }

    /// Forgets a display session whose server or client ended by itself.
    fn watch(&self, session: &Arc<DisplaySession>) {
        let (me, weak) = (self.me.clone(), Arc::downgrade(session));
        let vnc = session.vnc.clone();
        crate::rt::spawn(async move {
            vnc.wait_ended().await;
            let (Some(layer), Some(session)) = (me.upgrade(), weak.upgrade()) else { return };
            if !session.ending.load(Ordering::SeqCst) {
                eprintln!("[PartnerIT] display session {} ended by itself", session.name);
                layer.finish(&session, Why::Itself).await;
            }
        });
    }

    /// The name of a new session of `owner`. A conversation's first 8 characters may be those of one whose display
    /// session goes on without its agent: the name, which is also the directory, stays that one's.
    fn free_name(&self, owner: &Owner) -> String {
        let base = owner.name();
        let map = lock(&self.sessions);
        if !map.contains_key(&base) {
            return base;
        }
        (2u32..).map(|n| format!("{base}-{n}")).find(|n| !map.contains_key(n)).unwrap_or(base)
    }

    /// The session of the running agent `who`, also one whose server has just ended.
    fn agents_session(&self, who: &ConversationId) -> Option<Arc<DisplaySession>> {
        lock(&self.sessions).values().find(|s| s.is_of_agent(who) && !s.ending.load(Ordering::SeqCst)).cloned()
    }

    /// Follows the source's state once a second: when the desktop goes or comes back (a Windows session disconnected,
    /// locked, connected again), the list the page reads says so.
    fn follow_state(&self, session: &Arc<DisplaySession>) {
        let (me, weak) = (self.me.clone(), Arc::downgrade(session));
        crate::rt::spawn(async move {
            let mut last: Option<SourceState> = None;
            loop {
                {
                    let (Some(layer), Some(s)) = (me.upgrade(), weak.upgrade()) else { return };
                    if !s.live() {
                        return;
                    }
                    let now = s.display.state();
                    if last.is_some_and(|l| l != now) {
                        let what = match now {
                            SourceState::Active => "is shown again",
                            SourceState::Disconnected => "is disconnected or locked",
                            SourceState::WindowHere => "has the PartnerIT window on it",
                        };
                        eprintln!("[PartnerIT] the desktop of display session {} {what}", s.name);
                        layer.emit();
                    }
                    last = Some(now);
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    /// Looks at the programs and their windows once a second, also for a session whose agent has ended
    /// ([`DisplayLayer::settle`]). The look tells the page whether any program has a window
    /// ([`DisplayView::windows`]; the list is sent when that changes) and sizes the display to them by itself (spike
    /// 9.16a): the source tells the box that holds every top-level window; a box that stays the same for two looks and
    /// differs from the desktop's size is set (kept between [`AUTO_MIN`] and [`AUTO_MAX`]), and the clients follow. A
    /// display with no window keeps its size. The sizing stops when a size is set on request or when the source cannot
    /// size; the looks go on until the session ends.
    fn follow_windows(&self, session: &Arc<DisplaySession>) {
        let (me, weak) = (self.me.clone(), Arc::downgrade(session));
        crate::rt::spawn(async move {
            let (mut seen, mut applied): (Option<(u16, u16)>, Option<(u16, u16)>) = (None, None);
            let mut can_size = true;
            let mut settled = Settled::default();
            loop {
                tokio::time::sleep(AUTO_SIZE_POLL).await;
                let Some(s) = weak.upgrade() else { return };
                if !s.live() {
                    return;
                }
                let Some(layer) = me.upgrade() else { return };
                let found = layer.look(&s).await;
                let look = found.windows;
                let verdict = match look {
                    WindowsLook::Extent(..) => Verdict::Some,
                    WindowsLook::None => Verdict::Empty,
                    WindowsLook::Unknown => Verdict::Unknown,
                };
                let shown = lock(&s.windows).look(verdict);
                if layer.publish(&s, &found) || shown {
                    layer.emit();
                }
                if layer.settle(&s, &found, &mut settled).await {
                    return;
                }
                drop(layer);
                if s.shown().is_err() {
                    continue;
                }
                let WindowsLook::Extent(w, h) = look else {
                    seen = None;
                    continue;
                };
                if !can_size || s.sized_by_request.load(Ordering::SeqCst) {
                    continue;
                }
                let want = (w.clamp(AUTO_MIN.0, AUTO_MAX.0), h.clamp(AUTO_MIN.1, AUTO_MAX.1));
                let steady = seen == Some(want);
                seen = Some(want);
                if !steady || applied == Some(want) || s.vnc.size() == want {
                    continue;
                }
                let sizing = s.clone();
                match crate::rt::spawn_blocking(move || sizing.resize_blocking(want.0, want.1)).await {
                    Ok(Ok(())) => applied = Some(want),
                    Ok(Err(e)) => {
                        eprintln!("[PartnerIT] display session {} is not sized to its programs: {e}", s.name);
                        can_size = false;
                    }
                    Err(_) => can_size = false,
                }
            }
        });
    }

    pub fn session(&self, name: &str) -> Option<Arc<DisplaySession>> {
        lock(&self.sessions).get(name).filter(|s| s.live()).cloned()
    }

    /// The running session the tools know as `d`: the same display, not a later one of the same name.
    fn desktop(&self, d: &partnerit_display_tools::Desktop) -> Option<Arc<DisplaySession>> {
        self.session(&d.name).filter(|s| Arc::ptr_eq(&s.vnc, &d.vnc))
    }

    /// Sets the desktop of session `name` to `width` x `height` (see [`display_resize`]).
    pub async fn resize(&self, name: &str, width: u16, height: u16) -> Result<(), ApiError> {
        let s = self.session(name).ok_or_else(|| no_session(name))?;
        s.shown().map_err(|e| e.to_api())?;
        if !(RESIZE_MIN..=RESIZE_MAX).contains(&width) || !(RESIZE_MIN..=RESIZE_MAX).contains(&height) {
            return Err(ApiError::with("session_failed", json!({ "kind": "bad_size", "detail": format!("The size must be between {RESIZE_MIN} and {RESIZE_MAX} in both directions.") })));
        }
        let failed = |detail: String| ApiError::with("session_failed", json!({ "kind": "resize_failed", "detail": detail }));
        // A size that was asked for stays: the display stops following the programs' windows.
        s.sized_by_request.store(true, Ordering::SeqCst);
        crate::rt::spawn_blocking(move || s.resize_blocking(width, height)).await.map_err(|e| failed(e.to_string()))?.map_err(failed)
    }

    pub fn list(&self) -> Vec<DisplayView> {
        let all: Vec<Arc<DisplaySession>> = lock(&self.sessions).values().cloned().collect();
        all.iter().filter(|s| s.live()).map(|s| s.view()).collect()
    }

    fn emit(&self) {
        ui::emit(&*self.ui, EVENT, self.list());
    }

    /// The agent's own tool closes the display session of `conversation`: its programs end with it. How many ran; `None`
    /// when it had no session.
    pub async fn close_for_agent(&self, conversation: &ConversationId) -> Option<usize> {
        let s = self.agents_session(conversation)?;
        Some(self.finish(&s, Why::Tool).await)
    }

    /// The agent of `conversation` did not start: its display session ends.
    pub async fn start_failed(&self, conversation: &ConversationId) {
        lock(&self.gone).insert(conversation.clone());
        if let Some(s) = self.agents_session(conversation) {
            self.finish(&s, Why::StartFailed).await;
        }
    }

    /// "End all": every display session ends with its programs; new ones may start afterwards. Returns how many ran.
    pub async fn end_sessions(&self) -> EndedDisplays {
        self.end_every(Why::EndAll).await
    }

    /// The end of the login and the stop of the core: every display session ends and none starts any more.
    pub async fn end(&self) -> EndedDisplays {
        self.closed.store(true, Ordering::SeqCst);
        self.end_every(Why::Stop).await
    }

    async fn end_every(&self, why: Why) -> EndedDisplays {
        let _turn = self.starting.lock().await;
        self.views.close_all();
        // Those that are ending already are waited for as well.
        let all: Vec<Arc<DisplaySession>> = lock(&self.sessions).values().cloned().collect();
        let displays = all.iter().filter(|s| s.live()).count();
        let mut set = tokio::task::JoinSet::new();
        for s in all {
            let Some(me) = self.me.upgrade() else { break };
            set.spawn(async move {
                let counted = s.live();
                let n = me.finish(&s, why).await;
                if counted { n } else { 0 }
            });
        }
        let mut programs = 0;
        while let Some(n) = set.join_next().await {
            programs += n.unwrap_or(0);
        }
        self.emit();
        EndedDisplays { displays, programs }
    }
}

/// The core's VNC client on a display's endpoint.
async fn connect(display: &dyn RunningDisplay) -> Result<Arc<Session>, DisplayError> {
    let failed = |e: String| DisplayError::new("display_start_failed", format!("the core's VNC client could not read the display: {e}"));
    // The target only names the display in the client's records; nothing connects to it.
    let target = partnerit_vnc::Target::new("localhost", partnerit_vnc::DEFAULT_PORT).map_err(|e| failed(e.to_string()))?;
    match display.endpoint() {
        #[cfg(unix)]
        Endpoint::Unix(socket) => partnerit_vnc::connect_unix(&socket, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials)
            .await
            .map(Arc::new)
            .map_err(|e| failed(e.to_string())),
        #[cfg(windows)]
        Endpoint::Pipe(name) => {
            let pipe = partnerit_display::connect_pipe(&name).await.map_err(|e| failed(e.to_string()))?;
            partnerit_vnc::connect_stream(pipe, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials).await.map(Arc::new).map_err(|e| failed(e.to_string()))
        }
    }
}

// ---- the agents' tools

/// How long `tmux_display_run` waits to see whether the terminal's program ended at once.
const EARLY_EXIT_WAIT: std::time::Duration = std::time::Duration::from_millis(600);
/// How long it waits, from the start, for the program's window to have the keyboard.
const WINDOW_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long keys and text wait for it, when it had not come by then.
const TYPE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The display sessions for the `tmux_display_*` tools (`partnerit-display-tools`): the conversation's display from
/// the layer, and the program in a terminal of the core, so the person sees it in the window.
pub struct ToolBackend {
    layer: Arc<DisplayLayer>,
    manager: Arc<crate::pty_host::Manager>,
    gate: Arc<crate::gate::Gate>,
}

impl ToolBackend {
    pub fn new(layer: Arc<DisplayLayer>, manager: Arc<crate::pty_host::Manager>, gate: Arc<crate::gate::Gate>) -> ToolBackend {
        ToolBackend { layer, manager, gate }
    }
}

fn refusal(e: DisplayError) -> partnerit_display_tools::Refusal {
    partnerit_display_tools::Refusal::new(e.code, e.detail)
}

fn desktop_of(s: &DisplaySession) -> partnerit_display_tools::Desktop {
    partnerit_display_tools::Desktop { name: s.name.clone(), vnc: s.vnc().clone(), label: s.label() }
}

fn not_running(d: &partnerit_display_tools::Desktop) -> partnerit_display_tools::Refusal {
    partnerit_display_tools::Refusal::new("no_session", format!("The display session {} is not running.", d.name))
}

/// The argument vector that runs `command` in the core's shell.
fn shell_argv(command: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["/bin/sh".into(), "-c".into(), command.into()]
    }
    #[cfg(not(unix))]
    {
        // PowerShell does not wait for a program with a window that ends a pipeline; piped onward it does. So the
        // terminal runs as long as the program, as `sh -c` does on Linux, and the program's processes stay in the
        // terminal's job (they end with it).
        let mut argv = crate::terminals::default_argv(None);
        argv.extend(["-NoProfile".into(), "-Command".into(), format!("& {{ {command} }} | Out-Default")]);
        argv
    }
}

impl partnerit_display_tools::DisplayBackend for ToolBackend {
    fn open<'a>(&'a self, who: &'a ConversationId) -> partnerit_display_tools::BackendFuture<'a, partnerit_display_tools::Desktop> {
        Box::pin(async move {
            let s = self.layer.open(&Owner::Conversation(who.clone())).await.map_err(refusal)?;
            Ok(desktop_of(&s))
        })
    }

    fn current(&self, who: &ConversationId) -> Option<partnerit_display_tools::Desktop> {
        self.layer.agents_session(who).filter(|s| s.live()).map(|s| desktop_of(&s))
    }

    fn shown(&self, desktop: &partnerit_display_tools::Desktop) -> Result<(), partnerit_display_tools::Refusal> {
        match self.layer.desktop(desktop) {
            Some(s) if s.is_agents() => s.shown().map_err(refusal),
            // Its agent has ended: it is out of reach for the tools.
            Some(_) => Err(not_running(desktop)),
            // Gone: the tools see it ended through the VNC client.
            None => Ok(()),
        }
    }

    fn run<'a>(&'a self, desktop: &'a partnerit_display_tools::Desktop, command: &'a str) -> partnerit_display_tools::BackendFuture<'a, partnerit_display_tools::Program> {
        Box::pin(async move {
            let session = self.layer.desktop(desktop).filter(|s| s.is_agents()).ok_or_else(|| not_running(desktop))?;
            let mut env = crate::terminals::terminal_env(|k| std::env::var(k).ok());
            GraphicalEnv::Display { name: session.name.clone(), vars: session.child_env() }.apply(&mut env);
            let home = std::env::var("HOME").ok().or_else(|| std::env::var("USERPROFILE").ok());
            let mut labels = BTreeMap::new();
            labels.insert("kind".to_string(), "display_program".to_string());
            labels.insert("display".to_string(), session.name.clone());
            let spec = partnerit_core_client::RunSpec { argv: shell_argv(command), cwd: home, env, labels, size: Some((120, 30)), name: None };
            let failed = |e: ApiError| partnerit_display_tools::Refusal::new("display_run_failed", format!("The program's terminal could not be opened ({})", e.code));
            session.display.program_starts();
            let (t, ended) = match crate::terminals::open_spec_reporting_exit(&self.manager, &self.gate, spec, true).await {
                Ok(opened) => opened,
                Err(e) => {
                    session.display.program_failed();
                    return Err(failed(e));
                }
            };
            if ended.is_some() {
                // It ended before the window attached to its terminal, which is gone: say so, with the exit code.
                let focused = session.focus_after(ended, WINDOW_WAIT).await;
                return Ok(partnerit_display_tools::Program { terminal: t.address, exit_code: ended, focused });
            }
            let core = self.manager.core_now().map_err(failed)?;
            // The name is shown and recorded; with `TOKEN=x` alone, or a value with a space, it would be a piece of a secret.
            let named = partnerit_secrets::redact_command(command, &[partnerit_secrets::CommandShell::Posix, partnerit_secrets::CommandShell::PowerShell]).text;
            if !self.layer.note_program(&session.name, &t.address, &named) {
                // The session ended while the program started: the program ends like the others.
                core.remove(&t.address);
                crate::terminals::discard(&core, &t.address).await;
                return Err(not_running(desktop));
            }
            // A program that did not start ends at once: say so, with its exit code.
            let deadline = std::time::Instant::now() + EARLY_EXIT_WAIT;
            let mut exit_code = None;
            while std::time::Instant::now() < deadline {
                match core.client.get(&t.address).await {
                    Ok(now) if !now.is_live() => {
                        exit_code = Some(now.exit_code.unwrap_or(-1));
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let focused = session.focus_after(exit_code, WINDOW_WAIT).await;
            Ok(partnerit_display_tools::Program { terminal: t.address, exit_code, focused })
        })
    }

    fn focus<'a>(&'a self, desktop: &'a partnerit_display_tools::Desktop) -> partnerit_display_tools::BackendFuture<'a, ()> {
        Box::pin(async move {
            let session = self.layer.desktop(desktop).filter(|s| s.is_agents()).ok_or_else(|| not_running(desktop))?;
            if session.focus_after(None, TYPE_WAIT).await {
                return Ok(());
            }
            Err(partnerit_display_tools::Refusal::new("display_program_not_ready", "The program started last in this display session has not shown a window yet, so it does not have the keyboard"))
        })
    }

    fn close<'a>(&'a self, who: &'a ConversationId) -> partnerit_display_tools::BackendFuture<'a, usize> {
        Box::pin(async move { Ok(self.layer.close_for_agent(who).await.unwrap_or(0)) })
    }
}

// ---- commands of the page

fn layer(services: &Services) -> Result<Arc<DisplayLayer>, ApiError> {
    Ok(services.require()?.display.clone())
}

pub fn no_session(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no display session '{name}'.") }))
}

/// The display sessions (the page reads them once, then follows [`EVENT`]).
pub fn display_sessions(services: &Arc<Services>) -> Vec<DisplayView> {
    services.running().map(|r| r.display.list()).unwrap_or_default()
}

pub async fn display_view_open(services: &Arc<Services>, name: String, on_frame: Arc<dyn FrameSink>) -> Result<ViewOpened, ApiError> {
    let l = layer(services)?;
    let s = l.session(&name).ok_or_else(|| no_session(&name))?;
    s.shown().map_err(|e| e.to_api())?;
    // The person may always type into a display session (see the module documentation): the view takes input.
    Ok(l.views.open(s.vnc().clone(), true, on_frame))
}

pub async fn display_view_ack(services: &Arc<Services>, view: u64, count: u32) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.display.views.ack(view, count);
    }
    Ok(())
}

/// The page asks for a key picture (`{"type":"refresh"}` on the view's stream): it lost messages or could not draw one.
pub async fn display_view_refresh(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.display.views.refresh(view);
    }
    Ok(())
}

pub async fn display_view_close(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.display.views.close(view);
    }
    Ok(())
}

/// The smallest and the largest side of a desktop the page may ask for.
/// How often the windows of the programs in a display session are looked at.
const AUTO_SIZE_POLL: std::time::Duration = std::time::Duration::from_secs(1);
/// The smallest and the largest size a display takes when it is sized to the programs' windows by itself.
const AUTO_MIN: (u16, u16) = (320, 200);
const AUTO_MAX: (u16, u16) = (2560, 1600);

pub const RESIZE_MIN: u16 = 64;
pub const RESIZE_MAX: u16 = 8192;

/// The page asks for the desktop of a display session to be `width` x `height`: a display that holds one program is
/// sized to it, so the window that shows the program (a tab or a separate window of the application) has its size.
/// The new size reaches every open view as its `size` message. Answers the size asked for.
pub async fn display_resize(services: &Arc<Services>, name: String, width: u16, height: u16) -> Result<(u16, u16), ApiError> {
    layer(services)?.resize(&name, width, height).await?;
    Ok((width, height))
}

/// The person's input to a display session. Returns the number of events skipped (as `vnc_view_input`).
pub async fn display_view_input(services: &Arc<Services>, name: String, events: Vec<VncInput>) -> Result<usize, ApiError> {
    let l = layer(services)?;
    let s = l.session(&name).ok_or_else(|| no_session(&name))?;
    s.shown().map_err(|e| e.to_api())?;
    let (events, skipped) =
        to_events(&events, s.vnc().size()).map_err(|e| ApiError::with("session_failed", json!({ "kind": "bad_input", "detail": e.0 })))?;
    s.vnc()
        .input_from_user(&events)
        .await
        .map_err(|e| ApiError::with("session_failed", json!({ "kind": "input_failed", "detail": e.to_string() })))?;
    Ok(skipped)
}

/// The audit context of the person's own clipboard use in a display session: the user, the session by its name.
fn clipboard_context(services: &Services) -> partnerit_audit::Context {
    partnerit_audit::Context { user_id: Some(services.user_label()), ..partnerit_audit::Context::default() }
}

/// The person's text for the display session's clipboard (`clipboard.rs`): checked for secrets, then sent. A secret
/// raises an incident (the rule, never the text) and writes the audit record `clipboard_blocked`; the audit records
/// carry the length only. A display session has no sign of agent control to wait for, like its input.
pub async fn display_clipboard_set(services: &Arc<Services>, name: String, text: String) -> Result<crate::clipboard::ClipboardSent, ApiError> {
    let l = layer(services)?;
    let s = l.session(&name).ok_or_else(|| no_session(&name))?;
    s.shown().map_err(|e| e.to_api())?;
    let r = services.require()?;
    if let Err(rule) = r.display_tools.check_user_clipboard(&name, &text) {
        return Err(ApiError::with("clipboard_secret", json!({ "rule": rule })));
    }
    let sent = s.vnc().set_clipboard_text(&text).await.map_err(|e| match e {
        partnerit_vnc::SessionError::TooLarge { limit } => ApiError::with("clipboard_too_large", json!({ "limit": limit })),
        other => ApiError::with("session_failed", json!({ "kind": "clipboard_failed", "detail": other.message() })),
    })?;
    Ok(crate::clipboard::ClipboardSent { replaced: sent.replaced })
}

/// The text the display session last copied (`clipboard.rs`).
pub async fn display_clipboard_get(services: &Arc<Services>, name: String) -> Result<crate::clipboard::ClipboardText, ApiError> {
    let l = layer(services)?;
    let s = l.session(&name).ok_or_else(|| no_session(&name))?;
    let text = s
        .vnc()
        .clipboard_text()
        .map_err(|e| match e {
            partnerit_vnc::SessionError::TooLarge { limit } => ApiError::with("clipboard_too_large", json!({ "limit": limit })),
            other => ApiError::with("session_failed", json!({ "kind": "clipboard_failed", "detail": other.message() })),
        })?
        .map(|c| c.text);
    let r = services.require()?;
    let length = text.as_ref().map(|t| t.chars().count()).unwrap_or(0);
    partnerit_desktop_tools::ctx::record_with(r.audit(), &clipboard_context(services), &name, "clipboard_read", json!({"direction": "from_session", "length": length}));
    Ok(crate::clipboard::ClipboardText { text })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(v: serde_json::Value) -> Box<RawValue> {
        serde_json::value::to_raw_value(&v).unwrap()
    }

    /// job-fy51: the page and the tools hear which of the two reasons withholds the desktop.
    #[test]
    fn each_state_of_a_source_has_its_name_and_its_error() {
        assert!(matches!(state_text(SourceState::Active), ("active", None)));
        for (state, name, code) in [(SourceState::Disconnected, "disconnected", "display_session_disconnected"), (SourceState::WindowHere, "window_here", "display_window_here")] {
            let (shown, e) = state_text(state);
            assert_eq!((shown, refusal(e.unwrap()).code), (name, code));
        }
    }

    #[test]
    fn a_window_counts_at_once_and_its_absence_after_two_looks() {
        let mut s = Steady::new();
        assert_eq!(s.shown, Verdict::Unknown);
        assert!(!s.look(Verdict::Unknown), "nothing known, nothing changes");
        assert!(!s.look(Verdict::Empty), "the first empty look does not count");
        assert!(s.look(Verdict::Empty) && s.shown == Verdict::Empty, "two empty looks do");
        assert!(!s.look(Verdict::Empty));
        assert!(s.look(Verdict::Some) && s.shown == Verdict::Some, "a window counts at the first look");
        // A splash window that closes before the main one opens: one empty look in between changes nothing.
        assert!(!s.look(Verdict::Empty));
        assert!(!s.look(Verdict::Some) && s.shown == Verdict::Some);
        // One failed look is ignored; two in a row make it unknown; an empty look then needs two again.
        assert!(!s.look(Verdict::Unknown) && !s.look(Verdict::Some) && !s.look(Verdict::Unknown));
        assert!(s.look(Verdict::Unknown) && s.shown == Verdict::Unknown);
        assert!(!s.look(Verdict::Empty) && s.look(Verdict::Empty) && s.shown == Verdict::Empty);
        // Alternating answers never settle.
        let mut s = Steady::new();
        for seen in [Verdict::Empty, Verdict::Unknown, Verdict::Empty, Verdict::Unknown] {
            assert!(!s.look(seen));
        }
        assert_eq!(s.shown, Verdict::Unknown);
    }

    #[test]
    fn a_program_is_named_by_the_executables_file_name() {
        for (command, name) in [
            ("gimp", "gimp"),
            ("  /usr/bin/gimp --new", "gimp"),
            ("FOO=1 BAR=x \"/opt/My App/gimp\" -x", "gimp"),
            ("'C:\\Tools\\app.exe' /s", "app.exe"),
            ("python3 /tmp/app.py out", "python3"),
            ("A=1", "A=1"),
            ("", ""),
        ] {
            assert_eq!(program_name(command), name, "{command:?}");
        }
    }

    #[test]
    fn a_hello_gives_only_the_desktop_values_it_may() {
        let r = raw(json!({
            "DISPLAY": ":0",
            "XAUTHORITY": "/run/user/1000/xauth",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "LD_PRELOAD": "/tmp/evil.so",
            "WAYLAND_DISPLAY": "",
            "PATH": "/tmp",
        }));
        let v = desktop_values(Some(&r));
        let names: Vec<&str> = v.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "XAUTHORITY"]);
        assert!(desktop_values(Some(&raw(json!(["DISPLAY", ":0"])))).is_empty(), "not an object");
        assert!(desktop_values(Some(&raw(json!({ "DISPLAY": 0 })))).is_empty(), "not a string");
        assert!(desktop_values(None).is_empty());
    }

    #[test]
    fn the_link_decides_which_desktop_a_program_gets() {
        let link = CurrentLink::default();
        assert_eq!(link.place(), LinkPlace::None);
        link.attach_local(1, Some(&raw(json!({ "WAYLAND_DISPLAY": "wayland-1" }))));
        assert_eq!(link.place(), LinkPlace::Local { desktop: vec![("WAYLAND_DISPLAY".into(), "wayland-1".into())] });
        link.attach_remote(2, Vec::new());
        assert_eq!(link.place(), LinkPlace::Remote { x11: Vec::new() }, "a remote window's desktop values are not used");
    }

    fn forwarded() -> Vec<(String, String)> {
        vec![("DISPLAY".into(), "localhost:10.0".into())]
    }

    #[test]
    fn detach_withdraws_the_values_of_the_link_that_is_still_the_current_one_and_of_no_other() {
        let link = CurrentLink::default();
        link.attach_local(1, Some(&raw(json!({ "DISPLAY": ":0" }))));
        link.detach(7);
        assert_eq!(link.place(), LinkPlace::Local { desktop: vec![("DISPLAY".into(), ":0".into())] }, "another generation changes nothing");
        link.detach(1);
        assert_eq!(link.place(), LinkPlace::Local { desktop: Vec::new() });
        link.attach_remote(2, forwarded());
        link.attach_remote(3, Vec::new());
        link.detach(2);
        assert_eq!(link.place_for(Some(3)), LinkPlace::Remote { x11: Vec::new() });
        link.attach_remote(4, forwarded());
        assert_eq!(link.place_for(Some(4)), LinkPlace::Remote { x11: forwarded() });
        link.detach(4);
        assert_eq!(link.place(), LinkPlace::Remote { x11: Vec::new() }, "a remote place stays remote: agents keep their display sessions");
    }

    #[test]
    fn x11_values_are_given_only_to_a_request_of_the_current_link() {
        let link = CurrentLink::default();
        link.attach_remote(5, forwarded());
        assert_eq!(link.place_for(Some(5)), LinkPlace::Remote { x11: forwarded() });
        assert_eq!(link.place_for(Some(4)), LinkPlace::Remote { x11: Vec::new() }, "a terminal of an older link");
        assert_eq!(link.place_for(Some(6)), LinkPlace::Remote { x11: Vec::new() }, "a link that is not attached");
        assert_eq!(link.place_for(None), LinkPlace::Remote { x11: Vec::new() }, "a request that is not a link's");
    }

    #[test]
    fn a_desktop_replaces_the_graphical_variables_and_none_removes_them() {
        let base = || -> BTreeMap<String, String> {
            [("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0"), ("XAUTHORITY", "/home/a/.Xauthority"), ("PATH", "/bin")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let mut env = base();
        GraphicalEnv::Inherited.apply(&mut env);
        assert_eq!(env, base());

        let mut env = base();
        GraphicalEnv::Display { name: PERSON.into(), vars: vec![("DISPLAY".into(), ":7".into()), ("XAUTHORITY".into(), "/run/x/xauth".into())] }.apply(&mut env);
        assert_eq!(env.get("DISPLAY").map(String::as_str), Some(":7"));
        assert_eq!(env.get("XAUTHORITY").map(String::as_str), Some("/run/x/xauth"));
        assert!(!env.contains_key("WAYLAND_DISPLAY"), "a toolkit must not choose the person's Wayland desktop");
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin"));

        let mut env = base();
        GraphicalEnv::Desktop(vec![("WAYLAND_DISPLAY".into(), "wayland-1".into())]).apply(&mut env);
        assert_eq!(env.get("WAYLAND_DISPLAY").map(String::as_str), Some("wayland-1"));
        assert!(!env.contains_key("DISPLAY") && !env.contains_key("XAUTHORITY"));

        let mut env = base();
        let none = GraphicalEnv::Unavailable(DisplayError::off());
        none.apply(&mut env);
        assert!(GRAPHICAL.iter().all(|k| !env.contains_key(*k)));
        assert!(none.warning().unwrap().contains("switched off"));
    }

    #[test]
    fn a_local_link_gives_the_persons_desktop_and_starts_no_display_session() {
        let root = tempfile::tempdir().unwrap();
        let link = Arc::new(CurrentLink::default());
        // A source that would fail loudly: nothing may start one on a local link.
        let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link.clone(), Some(Arc::new(Refusing)), root.path().join("display"));
        let conversation = Owner::Conversation(ConversationId::native("0123456789abcdef").unwrap());
        crate::rt::block_on(async {
            assert_eq!(layer.graphical_env(&conversation, None).await, GraphicalEnv::Inherited, "no link yet");
            link.attach_local(1, Some(&raw(json!({ "DISPLAY": ":0", "XAUTHORITY": "/run/user/1000/xauth" }))));
            let g = layer.graphical_env(&conversation, None).await;
            assert_eq!(g, GraphicalEnv::Desktop(vec![("DISPLAY".into(), ":0".into()), ("XAUTHORITY".into(), "/run/user/1000/xauth".into())]));
            // The agent's environment then names the person's desktop.
            let mut env = crate::agents::agent_env(|k| (k == "DISPLAY").then(|| ":42".to_string()), &BTreeMap::new());
            g.apply(&mut env);
            assert_eq!(env.get("DISPLAY").map(String::as_str), Some(":0"));
            assert!(layer.list().is_empty());
            link.attach_local(2, None);
            assert_eq!(layer.graphical_env(&Owner::Person, None).await, GraphicalEnv::Inherited, "a hello without values keeps the core's own");
        });
    }

    // An agent of a core on Windows takes the desktop of its session (`graphical_env`); X11 is not forwarded there.
    #[cfg(unix)]
    #[test]
    fn forwarded_x11_goes_to_the_persons_terminal_of_the_current_link_and_to_nothing_else() {
        let root = tempfile::tempdir().unwrap();
        let link = Arc::new(CurrentLink::default());
        // A source that fails loudly: a program that gets the forwarded display starts no display session, and an agent
        // launch, which gets none of it, tries one (and is refused here, which shows it did not get the forwarded one).
        let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link.clone(), Some(Arc::new(Refusing)), root.path().join("display"));
        let conversation = Owner::Conversation(ConversationId::native("0123456789abcdef").unwrap());
        crate::rt::block_on(async {
            link.attach_remote(3, forwarded());
            assert_eq!(layer.graphical_env(&Owner::Person, Some(3)).await, GraphicalEnv::Forwarded(forwarded()), "the person's terminal of the current link");
            for (owner, from, what) in [
                (&conversation, Some(3), "an agent launch, even on the current link"),
                (&conversation, None, "an agent launch"),
                (&Owner::Person, Some(2), "a terminal of an older link"),
                (&Owner::Person, None, "a terminal not opened from a link"),
            ] {
                match layer.graphical_env(owner, from).await {
                    GraphicalEnv::Unavailable(e) => assert_eq!(e.code, "display_source_missing", "{what}"),
                    other => panic!("{what} got {other:?}"),
                }
            }
            // The link ended: its display is withdrawn, also for a terminal that names its generation.
            link.detach(3);
            let after = layer.graphical_env(&Owner::Person, Some(3)).await;
            assert!(matches!(after, GraphicalEnv::Unavailable(_)), "{after:?}");
        });
    }

    #[test]
    fn the_forwarded_display_replaces_the_graphical_variables() {
        let mut env: BTreeMap<String, String> =
            [("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0"), ("XAUTHORITY", "/home/a/.Xauthority"), ("PATH", "/bin")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        GraphicalEnv::Forwarded(forwarded()).apply(&mut env);
        assert_eq!(env.get("DISPLAY").map(String::as_str), Some("localhost:10.0"));
        assert!(!env.contains_key("WAYLAND_DISPLAY") && !env.contains_key("XAUTHORITY"), "the core's own cookie file is not the forwarded display's");
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin"));
    }

    #[test]
    fn switched_off_or_missing_display_sessions_are_a_clear_refusal() {
        let root = tempfile::tempdir().unwrap();
        let link = Arc::new(CurrentLink::default());
        link.attach_remote(1, Vec::new());
        crate::rt::block_on(async {
            let off = DisplayLayer::new(Arc::new(crate::ui::NoUi), link.clone(), None, root.path().join("a"));
            let GraphicalEnv::Unavailable(e) = off.graphical_env(&Owner::Person, None).await else { panic!("not unavailable") };
            assert_eq!(e.code, "display_sessions_off");
            let missing = DisplayLayer::new(Arc::new(crate::ui::NoUi), link.clone(), Some(Arc::new(Refusing)), root.path().join("b"));
            let e = missing.open(&Owner::Person).await.err().unwrap();
            assert_eq!(e.code, "display_source_missing");
            assert!(e.detail.contains("TigerVNC"), "{e}");
        });
    }

    /// A source whose server is not installed.
    struct Refusing;

    impl RfbSource for Refusing {
        fn kind(&self) -> &'static str {
            "refusing"
        }
        fn check(&self) -> Result<(), partnerit_display::StartError> {
            Err(partnerit_display::StartError::NotInstalled { program: "Xvnc", hint: "install TigerVNC" })
        }
        fn start(&self, _request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, partnerit_display::StartError> {
            panic!("a refusing source was started")
        }
        fn sweep(&self, _root: &std::path::Path) -> Vec<PathBuf> {
            Vec::new()
        }
    }

    /// Display sessions on the TigerVNC `Xvnc` of this computer: a program started with a session's variables appears
    /// in the frame the core's VNC client reads (the person's terminal on a remote link, and a conversation's program),
    /// the conversation's session ends with the conversation, and "end all" ends the person's. Without `Xvnc` or a
    /// program that draws a window (python3 with tkinter) the test prints SKIP and passes. The X server picks a free
    /// display number itself: nobody's own display is touched.
    #[cfg(target_os = "linux")]
    mod xvnc {
        use super::*;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        /// A window of 240x160 at the top left, all red (no window manager places it elsewhere).
        const RED_WINDOW: &str = "import tkinter as tk\nr = tk.Tk()\nr.geometry('240x160+0+0')\nr.configure(bg='#ff0000')\nr.mainloop()\n";

        fn ready() -> Option<partnerit_display::XvncSource> {
            let Some(xvnc) = partnerit_display::find_xvnc(std::env::var_os("PATH").as_deref()) else {
                println!("SKIP: Xvnc (TigerVNC) is not installed on this computer");
                return None;
            };
            let tk = Command::new("python3").args(["-c", "import tkinter"]).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
            if !tk {
                println!("SKIP: python3 with tkinter is not installed (the test's program with a window)");
                return None;
            }
            Some(partnerit_display::XvncSource::with_program(xvnc))
        }

        fn red_at(frame: &partnerit_vnc::Frame, x: usize, y: usize) -> bool {
            if x >= frame.width as usize || y >= frame.height as usize {
                return false;
            }
            let i = (y * frame.width as usize + x) * 4;
            let p = &frame.rgba[i..i + 4];
            p[0] > 200 && p[1] < 60 && p[2] < 60
        }

        /// Waits until the list says `windows` for the session `name` (the look runs once a second).
        async fn wait_windows(layer: &DisplayLayer, name: &str, windows: &str) -> bool {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if layer.list().iter().any(|v| v.name == name && v.windows == Some(windows)) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }

        async fn wait_red(s: &DisplaySession) -> bool {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if red_at(&s.vnc().frame(), 120, 80) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }

        #[test]
        fn a_program_in_a_display_session_is_in_the_frame_and_the_session_ends_with_its_conversation() {
            let Some(source) = ready() else { return };
            let root = tempfile::tempdir().unwrap();
            let link = Arc::new(CurrentLink::default());
            link.attach_remote(1, Vec::new());
            let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link, Some(Arc::new(source)), root.path().join("display"));
            let c = ConversationId::native("conversation-display-test").unwrap();
            let owner = Owner::Conversation(c.clone());
            crate::rt::block_on(async {
                let t = Instant::now();
                let GraphicalEnv::Display { name, vars } = layer.graphical_env(&owner, None).await else { panic!("no display session") };
                println!("display session {name} ready in {:?}: {vars:?}", t.elapsed());
                assert_eq!(name, "display-conversa");
                let session = layer.session(&name).unwrap();
                let dir = root.path().join("display").join(&name);
                assert!(dir.join("rfb.sock").exists());
                assert!(wait_windows(&layer, &name, "none").await, "an empty display says none: {:?}", layer.list());

                // The program gets only the session's variables (and PATH): it appears in the frame of the VNC client.
                let mut program = Command::new("python3");
                program.args(["-c", RED_WINDOW]).env_clear().env("PATH", std::env::var("PATH").unwrap_or_default()).stdout(Stdio::null()).stderr(Stdio::null());
                for (k, v) in &vars {
                    program.env(k, v);
                }
                let mut program = program.spawn().unwrap();
                assert!(wait_red(&session).await, "the program's window is not in the frame");
                assert_eq!(layer.list().len(), 1);
                assert!(wait_windows(&layer, &name, "some").await, "a display with a window says some: {:?}", layer.list());
                // The display is sized to the program's window (240x160, below the smallest size it takes).
                let deadline = Instant::now() + Duration::from_secs(10);
                while session.vnc().size() != AUTO_MIN && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if Command::new("xrandr").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok() {
                    assert_eq!(session.vnc().size(), AUTO_MIN, "the display follows the window's size");
                } else {
                    println!("SKIP of the size: xrandr is not installed");
                }

                // The same conversation gets the same display session.
                let GraphicalEnv::Display { vars: again, .. } = layer.graphical_env(&owner, None).await else { panic!() };
                assert_eq!(again, vars);

                // The conversation ends: its display session ends, the program loses its display, the directory goes.
                layer.agent_ended(&c, "claude", Some(programs::Decision::End)).await;
                assert!(layer.session(&name).is_none() && layer.list().is_empty());
                assert!(session.vnc().end_reason().is_some(), "the VNC client ended");
                assert!(!dir.exists(), "the display's directory is removed");
                let deadline = Instant::now() + Duration::from_secs(10);
                while program.try_wait().unwrap().is_none() && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let ended = program.try_wait().unwrap().is_some();
                if !ended {
                    let _ = program.kill();
                }
                let _ = program.wait();
                assert!(ended, "the program did not end with its display");
            });
        }

        #[test]
        fn the_persons_terminal_on_a_remote_link_shows_its_programs_in_the_persons_display_session_until_end_all() {
            let Some(source) = ready() else { return };
            let root = tempfile::tempdir().unwrap();
            let link = Arc::new(CurrentLink::default());
            link.attach_remote(1, Vec::new());
            let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link, Some(Arc::new(source)), root.path().join("display"));
            let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), PathBuf::from("/")));
            let gate = crate::gate::Gate::new(true);
            crate::rt::block_on(async {
                manager.start().await.unwrap();
                let request = crate::terminals::OpenRequest {
                    argv: Some(vec!["python3".into(), "-c".into(), RED_WINDOW.into()]),
                    cwd: None,
                    env: None,
                    cols: 80,
                    rows: 24,
                };
                let opened = crate::terminals::open_for_person(&manager, &gate, request, Some(&layer), None).await.unwrap();
                assert!(opened.display_unavailable.is_none());
                let session = layer.session(PERSON).expect("the person's display session started with the terminal");
                assert!(wait_red(&session).await, "the terminal's program is not in the person's display session");

                assert_eq!(layer.end_sessions().await, EndedDisplays { displays: 1, programs: 1 });
                assert!(layer.list().is_empty() && session.vnc().end_reason().is_some());
                // A later program starts a new one: "end all" leaves the services usable.
                assert!(layer.open(&Owner::Person).await.is_ok());
                assert_eq!(layer.end().await.displays, 1);
                assert_eq!(layer.open(&Owner::Person).await.err().map(|e| e.code), Some("display_sessions_ended"));
                manager.shutdown().await;
            });
        }

        #[test]
        fn a_display_session_is_sized_on_request_and_the_clients_follow() {
            let Some(source) = ready() else { return };
            if Command::new("xrandr").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_err() {
                println!("SKIP: xrandr is not installed");
                return;
            }
            let root = tempfile::tempdir().unwrap();
            let link = Arc::new(CurrentLink::default());
            link.attach_remote(1, Vec::new());
            let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link, Some(Arc::new(source)), root.path().join("display"));
            crate::rt::block_on(async {
                let session = layer.open(&Owner::Person).await.unwrap();
                let name = session.name.clone();
                for (w, h) in [(420u16, 260u16), (320, 200), (420, 260)] {
                    layer.resize(&name, w, h).await.unwrap();
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while session.vnc().size() != (w, h) && Instant::now() < deadline {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    assert_eq!(session.vnc().size(), (w, h), "the client did not follow the resize");
                    assert_eq!((session.view().width, session.view().height), (w, h));
                }
                let bad = layer.resize(&name, 10, 10).await.unwrap_err();
                assert_eq!(bad.data["kind"], "bad_size");
                assert_eq!(layer.resize("display-nothing", 300, 200).await.unwrap_err().data["kind"], "no_session");
                assert_eq!(layer.end().await.displays, 1);
            });
        }

        /// A window with an `OK` button (writes `ok`), a `Delete all` button (writes `deleted`), an entry (Return writes its
        /// text to `entry`), all at fixed places; the first argument is the directory the files go to.
        const TOOLS_WINDOW: &str = r#"
import os, sys, tkinter as tk
out = sys.argv[1]
def write(name, text=''):
    # Moved into place: the test must not read the file between its creation and its text.
    with open(out + '/.' + name, 'w') as f:
        f.write(text)
    os.rename(out + '/.' + name, out + '/' + name)
r = tk.Tk()
r.geometry('400x300+0+0')
r.configure(bg='#ff0000')
tk.Button(r, text='OK', command=lambda: write('ok')).place(x=20, y=20, width=100, height=40)
tk.Button(r, text='Delete all', command=lambda: write('deleted')).place(x=20, y=100, width=100, height=40)
e = tk.Entry(r)
e.place(x=20, y=200, width=300, height=30)
e.bind('<Return>', lambda ev: write('entry', e.get()))
r.mainloop()
"#;

        async fn wait_file(path: &std::path::Path) -> Option<String> {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok(t) = std::fs::read_to_string(path) {
                    return Some(t);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            None
        }

        /// The tools of an agent's conversation on the Xvnc of this computer (`partnerit-display-tools` through the
        /// services' backend): a program started by `tmux_display_run` is in the screenshot, a click and typed text land in
        /// it, a click on a destructive label is held by the approval gate, a secret is refused, the records are in the audit
        /// log, and closing the session ends the program and its terminal.
        #[test]
        fn the_display_tools_start_a_program_see_it_operate_it_and_hold_a_destructive_label() {
            use partnerit_approvals::{Approvals, Config as ApprovalsConfig};
            use partnerit_audit::{SystemClock, Writer, WriterConfig};
            use partnerit_display_tools::{DisplayManager, DisplaySettings};

            let Some(source) = ready() else { return };
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out");
            std::fs::create_dir_all(&out).unwrap();
            let app = dir.path().join("app.py");
            std::fs::write(&app, TOOLS_WINDOW).unwrap();
            let audit_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Writer::open(&audit_path, WriterConfig { device_id: "device-test-display-tools".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
            let (approvals, panel) = Approvals::new(audit.clone(), ApprovalsConfig::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
            let link = Arc::new(CurrentLink::default());
            link.attach_remote(1, Vec::new());
            let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link, Some(Arc::new(source)), dir.path().join("display"));
            let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), PathBuf::from("/")));
            let gate = crate::gate::Gate::new(true);
            let backend = Arc::new(ToolBackend::new(layer.clone(), manager.clone(), gate));
            let tools = DisplayManager::new(audit.clone(), backend, DisplaySettings { user_id: Some("user-test".into()), ..DisplaySettings::default() });
            tools.set_approvals(approvals);
            let c = ConversationId::native("conversation-display-tools").unwrap();

            crate::rt::block_on(async {
                manager.start().await.unwrap();

                // Nothing before the open.
                let f = tools.screenshot(&c, None, true).await.expect_err("no session yet");
                assert_eq!(f.kind, "no_session", "{}", f.message);

                // The first program opens the session.
                let command = format!("python3 {} {}", app.display(), out.display());
                let v = tools.run(&c, &command, None).await.expect("the program starts");
                assert_eq!(v["started"], true, "{v}");
                assert!(v["session"].as_str().unwrap().starts_with("display-"), "{v}");
                assert!(v.get("exit_code").is_none(), "the program is running: {v}");
                let terminal = v["terminal"].as_str().unwrap().to_string();
                let session = layer.session("display-conversa").expect("the conversation's display session");
                assert_eq!(layer.list()[0].programs, vec![DisplayProgram { terminal: terminal.clone(), program: "python3".into() }], "the page can open the program's terminal and names it");
                assert!(wait_red(&session).await, "the program's window is not in the display");

                // `open` returns the same session.
                let v = tools.open(&c).await.unwrap();
                assert_eq!((v["already_open"].clone(), v["state"].clone()), (json!(true), json!("READY")), "{v}");

                // A screenshot is a PNG with the grid.
                let (v, image) = tools.screenshot(&c, None, true).await.expect("a screenshot");
                assert_eq!(&image.data[..8], b"\x89PNG\r\n\x1a\n");
                assert_eq!(v["grid_step"], 100, "{v}");

                // A click lands: the OK button writes its file.
                let v = tools.click(&c, 70, 40, "left", Some("OK"), None).await.expect("a click");
                assert_eq!(v["clicked"], json!([70, 40]), "{v}");
                assert!(wait_file(&out.join("ok")).await.is_some(), "the click did not reach the program");

                // Typed text and a key land in the entry.
                tools.click(&c, 150, 215, "left", Some("Name"), None).await.expect("click into the entry");
                tools.type_text(&c, "hello", None).await.expect("typed text");
                tools.key(&c, &["Return".to_string()], None).await.expect("a key");
                assert_eq!(wait_file(&out.join("entry")).await.as_deref(), Some("hello"), "the typed text did not reach the program");

                // A destructive label is held by the approval gate and nothing is clicked.
                let held = tools.click(&c, 70, 120, "left", Some("Delete all"), None).await.expect_err("the click is held");
                assert_eq!((held.kind, held.code), ("held_for_approval", partnerit_display_tools::manager::exit_code::BLOCKED), "{}", held.message);
                let pending = panel.pending();
                assert_eq!(pending.len(), 1, "one hold");
                let origin = crate::services::hold_view(&pending[0], panel.origin(&pending[0].id), &[], &[], &[], &[], &[]).origin;
                assert_eq!(origin, crate::services::OriginView::Other { origin: "display session".into() });
                tokio::time::sleep(Duration::from_millis(700)).await;
                assert!(!out.join("deleted").exists(), "a held click was sent");

                // A command with a secret runs; text that is nothing but one is not typed; a program that is not installed is reported.
                let v = tools.type_text(&c, "export API_TOKEN=fake-not-secret-e2e-0001", None).await.expect("typed");
                assert!(v["notes"].to_string().contains("recorded as an incident"), "{v}");
                let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "e2eDisplayCase01"].concat();
                let f = tools.type_text(&c, &token, None).await.expect_err("a bare secret is refused");
                assert_eq!(f.kind, "blocked_secret", "{}", f.message);
                let v = tools.run(&c, "echo token=fake-not-secret-e2e-0002", None).await.expect("a command with a secret runs");
                assert!(v["notes"].to_string().contains("recorded as an incident") && !v.to_string().contains("e2e-0002"), "{v}");
                let v = tools.run(&c, "sleep 0.3; exit 3", None).await.expect("a command that ends at once");
                assert_eq!(v["exit_code"], 3, "{v}");
                // One that ends before the window attaches to its terminal answers with its exit code too (not an error).
                let v = tools.run(&c, "exit 4", None).await.expect("a command that ends before the terminal attaches");
                assert_eq!(v["exit_code"], 4, "{v}");

                // Closing ends the session, its programs and their terminals.
                let v = tools.close(&c).await.expect("close");
                assert_eq!(v["state"], "CLOSED", "{v}");
                assert!(layer.list().is_empty() && session.vnc().end_reason().is_some());
                assert_eq!(manager.live_terminals().await, 0, "the programs terminals ended before the call returned");
                let f = tools.screenshot(&c, None, true).await.expect_err("the session is closed");
                assert_eq!(f.kind, "no_session");
                assert!(f.message.contains("closed by the agent"), "{}", f.message);

                // A new open starts a new session.
                assert_eq!(tools.open(&c).await.unwrap()["already_open"], false);
                assert_eq!(tools.end_all("test over").await, 1);
                assert_eq!(layer.end().await.displays, 1);
                manager.shutdown().await;
            });

            // The audit log holds the records of the session, and not the secret.
            let log = std::fs::read_to_string(&audit_path).unwrap();
            for kind in ["display_opened", "display_program_started", "display_closed", "display_input_blocked", "session_opened", "session_closed"] {
                assert!(log.contains(&format!("\"kind\":\"{kind}\"")), "{kind} is not in the audit log:\n{log}");
            }
            assert!(!log.contains("fake-not-secret-e2e-000") && !log.contains("e2eDisplayCase01"), "a secret reached the audit log");
            assert!(log.contains("\"started_by\":\"tool\"") && log.contains("python3"), "the opening and the program's command are recorded");
        }
    }
}
