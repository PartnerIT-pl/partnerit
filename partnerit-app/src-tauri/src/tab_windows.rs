//! Tabs in windows of their own (job-h17y): a person takes a tab out of the main window (a terminal, an agent, the view
//! of an SSH session or a console, RDP, VNC, web) into a new window of the application, moves it to another one, and
//! docks it back. The work of the tab is in the core and never notices: what moves is the window that shows it.
//!
//! The window process keeps which window owns which tab, and it is the only one that decides. A tab window is labelled
//! `tab-<n>` and shows the application's page, which asks what it has to show ([`tab_window_state`]). Display sessions
//! are not tabs in this sense: they have their own windows (`display_windows.rs`), which this module does not touch.
//!
//! # A move, step by step
//!
//! 1. The page that shows the tab finishes what it holds (it waits for the typed text it is still sending, releases the
//!    pressed keys of a desktop) and calls `tab_move {tab, to: "new" | <label>, index?, title?, at?, width?, height?}`. The tab
//!    is only *offered* now: its window stays the owner, shows it and may type into it, however long the other page takes.
//! 2. The target learns of the offer: a new window from `tab_window_state` at its start, an open one from the event
//!    [`OFFER_EVENT`] (sent to every window, `to` names the target). It calls `tab_accept {id, offer}`.
//! 3. `tab_accept` is the hand-over, one step under one lock: the owner changes, the terminal's stream or the desktop's
//!    view of the old window ends, and [`PLACE_EVENT`] tells every window. The new owner opens the stream
//!    (`terminal_subscribe` paints the screen with its history; a view starts with a key picture); the old one drops the
//!    tab without closing its terminal.
//! 4. An offer that nobody takes ends ([`OFFER_ENDED_EVENT`]): refused, too late, or its window was closed. The tab is
//!    where it was. A window left without tabs and without offers is closed by this process.
//!
//! So there is no moment with two owners or with none. What an old window still sends is held against the owner:
//! `terminal_subscribe`, `terminal_resize`, `terminal_close`, `<kind>_view_open`, `<kind>_view_input` and
//! `web_view_resize` of a tab that another window owns are refused with `tab_elsewhere`; acknowledgements carry the number
//! of the stream they belong to. Typed text is the exception: text that left the old window before it heard of the move
//! still reaches the terminal for [`LATE_INPUT`], as long as the new window has typed nothing, so nothing the person typed
//! is lost and nothing arrives after what they typed later.
//!
//! # Windows that go
//!
//! A tab window closed by its frame gives its tabs back to the main window (`why` `window_closed`): the main window owns
//! them at once, also when its page is just being loaded again, and builds them from the event or from
//! `tab_window_state`. Closing the main window ends the application, as it does with display windows: the core's work goes
//! on (`main.rs`). When the workspace is left (a logout, another core that is not ready), the tab windows are closed and
//! their terminals with them, as the main window's page does with its own tabs ([`TabWindows::reset`]).
//!
//! # Questions
//!
//! Every window hears every question of the cores, so one of them has to ask it. A page shows a question only after
//! `question_claim` gave it that question; the answers of a question another window holds are refused
//! (`question_elsewhere`), and a tab window answers only what it holds. A question of a tab can be held only by the
//! window with the tab, and is let go when the tab moves. The answer goes from that window to the core and is in no event.
//!
//! What is kept of a tab is what the page needs to build it again ([`Tab`]): kinds, ids and names, never a title that a
//! program set, text of a session or anything typed.

use crate::core_link::PageError;
use crate::error::ApiError;
use crate::links::Links;
use crate::log_file::window_log;
use crate::terminals::Subscriptions;
use crate::views::{Kind as ViewKind, Views};
use crate::window_fit::{self, Rect};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, Runtime, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};

/// The label of a tab window is this prefix and a number (the capabilities name it).
pub const LABEL_PREFIX: &str = "tab-";
/// The main window's label.
pub const MAIN: &str = "main";
/// The event of a tab that is in another window now.
pub const PLACE_EVENT: &str = "tab-place";
/// The event of a tab offered to a window.
pub const OFFER_EVENT: &str = "tab-offer";
/// The event of an offer that ended without a move.
pub const OFFER_ENDED_EVENT: &str = "tab-offer-ended";
/// The event of a tab this process does not know any more (closed, or never moved after all): `{id}`.
pub const GONE_EVENT: &str = "tab-gone";
/// The event of a tab being dragged, and of the end of the drag.
pub const DRAG_EVENT: &str = "tab-drag";
/// The event that asks the main window to send a close again that did not reach the core.
pub const CLOSE_EVENT: &str = "tab-close-undelivered";

/// How long an offer waits for its window: a new window has to load its page first.
const OFFER_LIMIT: Duration = Duration::from_secs(30);
/// How long typed text of the old window still reaches the terminal after a move.
const LATE_INPUT: Duration = Duration::from_secs(2);
/// How long a drop waits for the window under the pointer to say so.
const DROP_WAIT: Duration = Duration::from_millis(200);
/// The size of a new window when the page gives none, and the limits of a size it gives (logical pixels).
const DEFAULT_SIZE: (u32, u32) = (1000, 700);
const MIN_SIZE: (u32, u32) = (480, 320);
const MAX_SIDE: u32 = 4096;
/// The longest identifier and the longest name of a tab, in characters.
const ID_MAX: usize = 512;
const NAME_MAX: usize = 200;
/// The longest title of a window.
const TITLE_MAX: usize = 120;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// What a tab shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabKind {
    /// A shell.
    Terminal,
    /// The terminal of an agent's launch.
    Agent,
    /// The view of an agent's SSH session or console.
    SessionView,
    /// The person's own SSH session or console.
    Person,
    Rdp,
    Vnc,
    Web,
}

impl TabKind {
    /// The kind of its desktop view; `None` for a terminal.
    fn view(self) -> Option<ViewKind> {
        match self {
            TabKind::Rdp => Some(ViewKind::Rdp),
            TabKind::Vnc => Some(ViewKind::Vnc),
            TabKind::Web => Some(ViewKind::Web),
            _ => None,
        }
    }
}

/// What `session` of a terminal's tab names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Ssh,
    Console,
}

/// What the page needs to build a tab again: kinds, ids and names. Unknown fields are refused, so nothing else gets in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tab {
    pub kind: TabKind,
    /// The core's id on the list of cores.
    pub core: String,
    /// The core's address of the terminal; every tab but a desktop has one.
    #[serde(default)]
    pub terminal: Option<String>,
    /// The session's name: a desktop, a session's view, the person's own session.
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub of: Option<SessionKind>,
    /// An agent's CLI.
    #[serde(default)]
    pub agent: Option<String>,
    /// The host the person's own session was opened to.
    #[serde(default)]
    pub host: Option<String>,
    /// The name the person gave the tab.
    #[serde(default)]
    pub name: Option<String>,
    /// The tab's number in the window it was opened in ("Terminal 3").
    #[serde(default)]
    pub number: Option<u32>,
}

/// What a tab shows in the core; one tab at most shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Subject {
    Terminal(String, String),
    View(String, ViewKind, String),
}

impl Tab {
    fn check(&self) -> Result<(), ApiError> {
        let bad = |field: &'static str| ApiError::with("invalid_tab", json!({ "field": field }));
        let plain = |s: &str, max: usize| !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control);
        if !plain(&self.core, ID_MAX) {
            return Err(bad("core"));
        }
        for (field, value, max) in [("terminal", &self.terminal, ID_MAX), ("session", &self.session, ID_MAX), ("agent", &self.agent, ID_MAX), ("host", &self.host, ID_MAX), ("name", &self.name, NAME_MAX)] {
            if value.as_deref().is_some_and(|v| !plain(v, max)) {
                return Err(bad(field));
            }
        }
        // A terminal that is still starting has no address yet: there is nothing another window could attach to.
        if self.kind.view().is_none() && self.terminal.is_none() {
            return Err(ApiError::new("tab_not_ready"));
        }
        if self.session.is_none() && (self.kind.view().is_some() || self.kind == TabKind::SessionView) {
            return Err(bad("session"));
        }
        if self.agent.is_none() && self.kind == TabKind::Agent {
            return Err(bad("agent"));
        }
        Ok(())
    }

    fn subject(&self) -> Subject {
        match self.kind.view() {
            Some(kind) => Subject::View(self.core.clone(), kind, self.session.clone().unwrap_or_default()),
            None => Subject::Terminal(self.core.clone(), self.terminal.clone().unwrap_or_default()),
        }
    }
}

/// An open offer of a tab to a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub offer: u64,
    /// The window it is offered to.
    pub to: String,
    /// Where in that window's strip the person dropped it; the end when none.
    pub index: Option<u32>,
}

/// A tab the process knows, with its place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placed {
    pub id: String,
    /// The window that owns it.
    pub window: String,
    /// Grows with every change of owner.
    pub generation: u64,
    pub tab: Tab,
    pub offer: Option<Offer>,
}

struct Entry {
    tab: Tab,
    owner: String,
    generation: u64,
    offer: Option<Offer>,
    /// The tab has changed windows at least once. An offer that fails before that leaves nothing behind.
    moved: bool,
    /// The window it came from and when, while text that window still sends is let through.
    late: Option<(String, Instant)>,
}

/// A drag of a tab over the windows of the application.
struct Drag {
    from: String,
    /// The window that heard the pointer after the release, and where.
    over: Option<Over>,
}

#[derive(Clone)]
struct Over {
    window: String,
    strip: bool,
    index: Option<u32>,
}

/// A question as the page names it: the queue, the core and the id.
type Question = (String, String, String);

struct Claim {
    window: String,
    /// The tab the question belongs to.
    tab: Option<String>,
}

#[derive(Default)]
struct Inner {
    tabs: BTreeMap<String, Entry>,
    /// One counter for the ids of tabs, offers, generations and windows: none of them is ever used twice.
    next: u64,
    /// The windows the person used, the last one last.
    focused: Vec<String>,
    drag: Option<Drag>,
    claims: BTreeMap<Question, Claim>,
}

impl Inner {
    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn placed(&self, id: &str) -> Option<Placed> {
        self.tabs.get(id).map(|e| Placed { id: id.to_string(), window: e.owner.clone(), generation: e.generation, tab: e.tab.clone(), offer: e.offer.clone() })
    }

    fn all(&self) -> Vec<Placed> {
        self.tabs.keys().filter_map(|id| self.placed(id)).collect()
    }

    fn of_subject(&self, subject: &Subject) -> Option<&Entry> {
        self.tabs.values().find(|e| e.tab.subject() == *subject)
    }

    /// Changes the owner; the questions of the tab are let go, so its new window asks them.
    fn give(&mut self, id: &str, to: &str) -> Option<Placed> {
        let generation = self.number();
        let e = self.tabs.get_mut(id)?;
        e.late = Some((std::mem::replace(&mut e.owner, to.to_string()), Instant::now()));
        e.generation = generation;
        e.moved = true;
        self.claims.retain(|_, c| c.tab.as_deref() != Some(id));
        self.placed(id)
    }

    /// Whether a tab window has nothing to show and nothing coming.
    fn empty(&self, label: &str) -> bool {
        label.starts_with(LABEL_PREFIX) && !self.tabs.values().any(|e| e.owner == label || e.offer.as_ref().is_some_and(|o| o.to == label))
    }
}

/// What the event [`PLACE_EVENT`] carries.
#[derive(Debug, Clone, Serialize)]
pub struct PlaceChange {
    #[serde(flatten)]
    pub placed: Placed,
    pub from: String,
    /// `moved` (the owner accepted it) or `window_closed` (its window was closed; the main window owns it now).
    pub why: &'static str,
    /// Where in the new window's strip it goes; the end when none.
    pub index: Option<u32>,
}

/// What the event [`OFFER_ENDED_EVENT`] carries.
#[derive(Debug, Clone, Serialize)]
pub struct OfferEnded {
    pub id: String,
    pub offer: u64,
    pub to: String,
    /// The window that still owns the tab.
    pub window: String,
    /// `refused`, `timeout`, `window_closed`, `replaced` (a newer offer of the tab) or `tab_closed`.
    pub why: &'static str,
    /// The refusing page's error code.
    pub code: Option<String>,
}

/// What the windows of the application own and are offered.
#[derive(Default)]
pub struct TabWindows {
    inner: Mutex<Inner>,
}

impl TabWindows {
    fn elsewhere(e: &Entry) -> PageError {
        PageError { code: "tab_elsewhere".into(), data: json!({ "window": e.owner }) }
    }

    fn owned(&self, label: &str, subject: &Subject) -> Result<(), PageError> {
        match lock(&self.inner).of_subject(subject) {
            Some(e) if e.owner != label => Err(Self::elsewhere(e)),
            _ => Ok(()),
        }
    }

    /// Whether `label` may show the terminal: a terminal that is on no list belongs to whoever opened it.
    pub fn terminal_allowed(&self, label: &str, core: &str, terminal: &str) -> Result<(), PageError> {
        self.owned(label, &Subject::Terminal(core.into(), terminal.into()))
    }

    /// Whether `label` may open, or type into, the desktop view.
    pub fn view_allowed(&self, label: &str, core: &str, kind: ViewKind, session: &str) -> Result<(), PageError> {
        self.owned(label, &Subject::View(core.into(), kind, session.into()))
    }

    /// Runs `then` when `label` may still show the terminal, with no change of owner in between: a stream that was being
    /// opened while the tab moved is not put in the place of the new owner's.
    pub fn while_terminal_allowed<T>(&self, label: &str, core: &str, terminal: &str, then: impl FnOnce() -> T) -> Result<T, PageError> {
        self.while_owned(label, &Subject::Terminal(core.into(), terminal.into()), then)
    }

    pub fn while_view_allowed<T>(&self, label: &str, core: &str, kind: ViewKind, session: &str, then: impl FnOnce() -> T) -> Result<T, PageError> {
        self.while_owned(label, &Subject::View(core.into(), kind, session.into()), then)
    }

    fn while_owned<T>(&self, label: &str, subject: &Subject, then: impl FnOnce() -> T) -> Result<T, PageError> {
        let inner = lock(&self.inner);
        match inner.of_subject(subject) {
            Some(e) if e.owner != label => Err(Self::elsewhere(e)),
            _ => Ok(then()),
        }
    }

    /// Typed text of `label`: the owner's, or what the window the tab came from had sent before it knew (see the module).
    fn typed(&self, label: &str, core: &str, terminal: &str) -> Result<(), PageError> {
        let mut inner = lock(&self.inner);
        let subject = Subject::Terminal(core.into(), terminal.into());
        let Some(e) = inner.tabs.values_mut().find(|e| e.tab.subject() == subject) else { return Ok(()) };
        if e.owner == label {
            e.late = None;
            return Ok(());
        }
        match &e.late {
            Some((from, at)) if from == label && at.elapsed() < LATE_INPUT => Ok(()),
            _ => Err(Self::elsewhere(e)),
        }
    }

    /// Whether a command that goes to a core is held back: one about a tab another window owns, or the answer of a
    /// question another window asks (`forward.rs`). `core` is the core the command goes to.
    pub fn refuses(&self, label: &str, core: Option<&str>, command: &str, args: &Value) -> Option<PageError> {
        let core = core?;
        let text = |key: &str| args.get(key).and_then(Value::as_str);
        let checked = match command {
            "terminal_input" => self.typed(label, core, text("id")?),
            "terminal_resize" => self.terminal_allowed(label, core, text("id")?),
            // `tab: false`: the person ends an agent from the Sessions panel, wherever its tab is.
            "terminal_close" if args.get("tab") != Some(&Value::Bool(false)) => self.terminal_allowed(label, core, text("id")?),
            "web_view_resize" => self.view_allowed(label, core, ViewKind::Web, text("name")?),
            _ => {
                let queue = answered_queue(command)?;
                self.answer_allowed(label, queue, core, &id_text(args.get("id")?))
            }
        };
        checked.err()
    }

    /// Whether `label` may answer a question (see the module): the window that holds it. One that nobody holds is
    /// answered as before tab windows existed, by the main window and the display windows.
    fn answer_allowed(&self, label: &str, queue: &str, core: &str, id: &str) -> Result<(), PageError> {
        let inner = lock(&self.inner);
        let window = match inner.claims.get(&(queue.to_string(), core.to_string(), id.to_string())) {
            Some(c) if c.window == label => return Ok(()),
            Some(c) => Some(c.window.clone()),
            None if !label.starts_with(LABEL_PREFIX) => return Ok(()),
            None => None,
        };
        Err(PageError { code: "question_elsewhere".into(), data: json!({ "window": window }) })
    }

    /// Gives a question to `label` unless another window has it, or has the tab it belongs to.
    fn claim(&self, label: &str, question: Question, tab: Option<String>) -> Claimed {
        let mut inner = lock(&self.inner);
        if let Some(owner) = tab.as_deref().and_then(|id| inner.tabs.get(id)).map(|e| e.owner.clone()) {
            if owner != label {
                return Claimed { mine: false, window: owner };
            }
        }
        let c = inner.claims.entry(question).or_insert_with(|| Claim { window: label.to_string(), tab });
        Claimed { mine: c.window == label, window: c.window.clone() }
    }

    fn release(&self, label: &str, question: &Question) {
        let mut inner = lock(&self.inner);
        if inner.claims.get(question).is_some_and(|c| c.window == label) {
            inner.claims.remove(question);
        }
    }

    /// The person used a window: the order tells which of two windows on top of each other is the upper one.
    pub fn focused(&self, label: &str) {
        let mut inner = lock(&self.inner);
        inner.focused.retain(|l| l != label);
        inner.focused.push(label.to_string());
    }
}

/// The queue of the questions a command answers (`forward.rs` `answer_of` has the ones of the link; the others are answers
/// of a web session's questions that go as the command itself).
fn answered_queue(command: &str) -> Option<&'static str> {
    Some(match command {
        "prompt_answer" => "ssh",
        "rdp_prompt_answer" => "rdp",
        "vnc_prompt_answer" => "vnc",
        "console_prompt_answer" => "console",
        "web_prompt_answer" | "web_files_answer" => "web",
        "sessions_prompt_answer" => "sessions",
        "approval_decide" => "approvals",
        _ => return None,
    })
}

/// A question's id as text: the cores use numbers for some kinds and text for others.
fn id_text(id: &Value) -> String {
    id.as_str().map(str::to_string).unwrap_or_else(|| id.to_string())
}

fn announce<R: Runtime, S: Serialize + Clone>(app: &AppHandle<R>, event: &str, payload: S) {
    crate::selftest::record_event(event, &payload);
    let _ = app.emit(event, payload);
}

/// The title of a tab window: the tab's name and the product. What a program could put into a title (control characters,
/// a very long line) is left out.
pub fn window_title(name: Option<&str>) -> String {
    let clean: String = name.unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    if clean.is_empty() {
        return "PartnerIT".into();
    }
    let cut: String = clean.chars().take(TITLE_MAX).collect();
    format!("{}{} \u{2013} PartnerIT", cut.trim_end(), if cut.len() < clean.len() { "\u{2026}" } else { "" })
}

/// Where a new window opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum At {
    /// With its strip under the pointer (a tab dropped outside the windows).
    Pointer,
    /// A little below and beside the window the tab was in (the context menu).
    Beside,
}

/// Whether windows can be read and put at places on the screen: not on Wayland, where a client knows neither.
fn places_known() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    let set = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    // GTK takes Wayland when there is a Wayland display, unless GDK_BACKEND names X11 first.
    set("WAYLAND_DISPLAY").is_none() || set("GDK_BACKEND").is_some_and(|b| b.starts_with("x11"))
}

fn window_rect<R: Runtime>(app: &AppHandle<R>, label: &str) -> Option<Rect> {
    let w = app.get_webview_window(label)?;
    let (at, size) = (w.outer_position().ok()?, w.outer_size().ok()?);
    Some(Rect { x: at.x, y: at.y, w: size.width, h: size.height })
}

/// The frame of a new window in physical pixels: at the pointer or beside its opener, inside the work area of the screen
/// that place is on. `None` where the platform decides.
fn new_frame<R: Runtime>(app: &AppHandle<R>, from: &str, at: At, size: (u32, u32)) -> Option<Rect> {
    if !places_known() {
        return None;
    }
    let (x, y) = match at {
        At::Pointer => app.cursor_position().ok().map(|p| (p.x as i32, p.y as i32))?,
        At::Beside => window_rect(app, from).map(|r| (r.x, r.y))?,
    };
    let screens: Vec<(Rect, f64)> = app
        .available_monitors()
        .ok()?
        .iter()
        .map(|m| {
            let a = m.work_area();
            (Rect { x: a.position.x, y: a.position.y, w: a.size.width, h: a.size.height }, m.scale_factor())
        })
        .collect();
    let (work, scale) = window_fit::screen_of((x, y), &screens)?;
    let px = |n: u32| (f64::from(n) * scale) as u32;
    let offset = match at {
        At::Pointer => (-(px(80) as i32), -(px(20) as i32)),
        At::Beside => (px(40) as i32, px(40) as i32),
    };
    Some(window_fit::fitted(Rect { x: x.saturating_add(offset.0), y: y.saturating_add(offset.1), w: px(size.0), h: px(size.1) }, work))
}

fn clamp_size(width: Option<u32>, height: Option<u32>) -> (u32, u32) {
    (width.unwrap_or(DEFAULT_SIZE.0).clamp(MIN_SIZE.0, MAX_SIDE), height.unwrap_or(DEFAULT_SIZE.1).clamp(MIN_SIZE.1, MAX_SIDE))
}

/// Opens an empty tab window; its page asks for the offers it was opened for.
fn open_window<R: Runtime>(app: &AppHandle<R>, tabs: &Arc<TabWindows>, label: &str, title: Option<&str>, size: (u32, u32), frame: Option<Rect>) -> Result<(), ApiError> {
    let failed = |e: tauri::Error| ApiError::with("window_failed", json!({ "detail": e.to_string() }));
    let mut builder = WebviewWindowBuilder::new(app, label, WebviewUrl::App("index.html".into()))
        .title(window_title(title))
        .inner_size(f64::from(size.0), f64::from(size.1))
        .min_inner_size(f64::from(MIN_SIZE.0), f64::from(MIN_SIZE.1))
        .background_color(tauri::window::Color(0x1a, 0x1c, 0x20, 0xff));
    if frame.is_some() {
        // Placed before it is seen, in physical pixels: a logical place is ambiguous between screens of two scales.
        builder = builder.visible(false);
    }
    let window = builder.build().map_err(failed)?;
    if let Some(f) = frame {
        let _ = window.set_position(tauri::PhysicalPosition::new(f.x, f.y));
        let _ = window.set_size(tauri::PhysicalSize::new(f.w, f.h));
        window.show().map_err(failed)?;
        // The size above is the one without the frame, so the frame can still hang over the edge.
        #[cfg(not(target_os = "linux"))]
        window_fit::fit(&window);
    }
    let (handle, tabs, label) = (app.clone(), tabs.clone(), label.to_string());
    window.on_window_event(move |event| match event {
        WindowEvent::Destroyed => window_gone(&handle, &tabs, &label),
        WindowEvent::Focused(true) => tabs.focused(&label),
        _ => {}
    });
    Ok(())
}

/// Closes a tab window that has nothing to show and nothing coming.
fn close_if_empty<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, label: &str) {
    if !lock(&tabs.inner).empty(label) {
        return;
    }
    if let Some(w) = app.get_webview_window(label) {
        let _ = w.destroy();
    }
}

/// Ends an offer that was not taken: every window is told, and a window opened for it alone is closed.
fn end_offer<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, id: &str, offer: u64, why: &'static str, code: Option<String>) -> bool {
    let (ended, gone) = {
        let mut inner = lock(&tabs.inner);
        let Some(e) = inner.tabs.get_mut(id) else { return false };
        if e.offer.as_ref().is_none_or(|o| o.offer != offer) {
            return false;
        }
        let o = e.offer.take().expect("just seen");
        let ended = OfferEnded { id: id.to_string(), offer, to: o.to, window: e.owner.clone(), why, code };
        let gone = !e.moved;
        if gone {
            inner.tabs.remove(id);
        }
        (ended, gone)
    };
    let to = ended.to.clone();
    announce(app, OFFER_ENDED_EVENT, ended);
    if gone {
        announce(app, GONE_EVENT, json!({ "id": id }));
    }
    close_if_empty(app, tabs, &to);
    true
}

/// A tab window is gone: its tabs are the main window's, and the offers to it end.
fn window_gone<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, label: &str) {
    let (returned, offers) = {
        let mut inner = lock(&tabs.inner);
        inner.focused.retain(|l| l != label);
        inner.claims.retain(|_, c| c.window != label);
        if inner.drag.as_ref().is_some_and(|d| d.from == label) {
            inner.drag = None;
        }
        let mine: Vec<String> = inner.tabs.iter().filter(|(_, e)| e.owner == label).map(|(id, _)| id.clone()).collect();
        let returned: Vec<PlaceChange> = mine
            .iter()
            .filter_map(|id| {
                let placed = inner.give(id, MAIN)?;
                // The streams of the page that went are ended before the main window hears of the tab.
                drop_streams(app, &placed.tab);
                Some(PlaceChange { placed, from: label.to_string(), why: "window_closed", index: None })
            })
            .collect();
        // Also an offer to the main window of a tab that is the main window's now: taking it would move it onto itself.
        let offers: Vec<(String, u64)> = inner.tabs.iter().filter_map(|(id, e)| e.offer.as_ref().filter(|o| o.to == label || o.to == e.owner).map(|o| (id.clone(), o.offer))).collect();
        (returned, offers)
    };
    for change in returned {
        announce(app, PLACE_EVENT, change);
    }
    for (id, offer) in offers {
        end_offer(app, tabs, &id, offer, "window_closed", None);
    }
}

/// Ends the stream or the views of a tab in the window that had it. Pressed keys and buttons of a desktop are released
/// (`views.rs`): the window that saw them go down does not see them go up.
fn drop_streams<R: Runtime>(app: &AppHandle<R>, tab: &Tab) {
    match tab.subject() {
        Subject::Terminal(core, terminal) => {
            if let Some(s) = app.try_state::<Arc<Subscriptions>>() {
                s.leave(&core, &terminal);
            }
        }
        Subject::View(core, kind, session) => {
            if let Some(v) = app.try_state::<Arc<Views>>() {
                v.leave(&core, kind, &session);
            }
        }
    }
}

/// What `tab_move` asks for.
struct Move<'a> {
    from: &'a str,
    tab: Tab,
    to: &'a str,
    index: Option<u32>,
    title: Option<&'a str>,
    size: (u32, u32),
    at: At,
}

/// Offers a tab of the window `from` to another one, opened for it when `to` is `new`.
fn offer<R: Runtime>(app: &AppHandle<R>, tabs: &Arc<TabWindows>, m: Move<'_>) -> Result<Placed, ApiError> {
    m.tab.check()?;
    if m.to == m.from {
        return Err(ApiError::new("tab_already_here"));
    }
    let new = m.to == "new";
    if !new && !((m.to == MAIN || m.to.starts_with(LABEL_PREFIX)) && app.get_webview_window(m.to).is_some()) {
        return Err(ApiError::new("window_not_found"));
    }
    let (placed, replaced) = {
        let mut inner = lock(&tabs.inner);
        let subject = m.tab.subject();
        let known = inner.tabs.iter().find(|(_, e)| e.tab.subject() == subject).map(|(id, e)| (id.clone(), e.owner.clone()));
        if let Some((_, owner)) = known.as_ref().filter(|(_, o)| o != m.from) {
            return Err(ApiError::with("tab_elsewhere", json!({ "window": owner })));
        }
        let to = if new { format!("{LABEL_PREFIX}{}", inner.number()) } else { m.to.to_string() };
        let offer = Offer { offer: inner.number(), to, index: m.index };
        let id = known.map(|(id, _)| id).unwrap_or_else(|| format!("t{}", inner.number()));
        let generation = inner.number();
        let e = inner.tabs.entry(id.clone()).or_insert_with(|| Entry { tab: m.tab.clone(), owner: m.from.to_string(), generation, offer: None, moved: false, late: None });
        // The person may have renamed it since.
        e.tab = m.tab;
        let replaced = e.offer.replace(offer).map(|old| OfferEnded { id: id.clone(), offer: old.offer, to: old.to, window: m.from.to_string(), why: "replaced", code: None });
        (inner.placed(&id).expect("just put"), replaced)
    };
    if let Some(old) = replaced {
        let to = old.to.clone();
        announce(app, OFFER_ENDED_EVENT, old);
        close_if_empty(app, tabs, &to);
    }
    let o = placed.offer.clone().expect("just offered");
    if new {
        let frame = new_frame(app, m.from, m.at, m.size);
        if let Err(e) = open_window(app, tabs, &o.to, m.title.or(placed.tab.name.as_deref()), m.size, frame) {
            end_offer(app, tabs, &placed.id, o.offer, "window_closed", Some(e.code.into()));
            return Err(e);
        }
    }
    announce(app, OFFER_EVENT, &placed);
    let (app, tabs, id) = (app.clone(), tabs.clone(), placed.id.clone());
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(OFFER_LIMIT).await;
        if end_offer(&app, &tabs, &id, o.offer, "timeout", None) {
            window_log!("the window {} did not take a tab in {} s; the tab stays where it was", o.to, OFFER_LIMIT.as_secs());
        }
    });
    Ok(placed)
}

/// The hand-over (see the module).
fn accept<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, label: &str, id: &str, offer: u64) -> Result<Placed, ApiError> {
    let change = {
        let mut inner = lock(&tabs.inner);
        let taken = inner.tabs.get_mut(id).filter(|e| e.offer.as_ref().is_some_and(|o| o.offer == offer && o.to == label)).and_then(|e| Some((e.offer.take()?, e.owner.clone())));
        let Some((o, from)) = taken else { return Err(ApiError::new("tab_offer_gone")) };
        let placed = inner.give(id, label).expect("the tab was just seen");
        drop_streams(app, &placed.tab);
        PlaceChange { placed, from, why: "moved", index: o.index }
    };
    announce(app, PLACE_EVENT, change.clone());
    close_if_empty(app, tabs, &change.from);
    Ok(change.placed)
}

/// The owner closed the tab (or it ended): the process forgets it.
fn closed<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, label: &str, id: &str, undelivered: bool) -> Result<(), ApiError> {
    let gone = {
        let mut inner = lock(&tabs.inner);
        match inner.tabs.get(id) {
            None => None,
            Some(e) if e.owner != label => return Err(ApiError::with("tab_elsewhere", json!({ "window": e.owner }))),
            Some(_) => {
                inner.claims.retain(|_, c| c.tab.as_deref() != Some(id));
                inner.tabs.remove(id)
            }
        }
    };
    let Some(e) = gone else { return Ok(()) };
    announce(app, GONE_EVENT, json!({ "id": id }));
    if let Some(o) = e.offer {
        announce(app, OFFER_ENDED_EVENT, OfferEnded { id: id.to_string(), offer: o.offer, to: o.to.clone(), window: label.to_string(), why: "tab_closed", code: None });
        close_if_empty(app, tabs, &o.to);
    }
    // The page that keeps the close until its core is linked again may go with its window; the main window's stays.
    if let (true, Some(terminal), true) = (undelivered, &e.tab.terminal, label != MAIN) {
        announce(app, CLOSE_EVENT, json!({ "core": e.tab.core, "terminal": terminal }));
    }
    close_if_empty(app, tabs, label);
    Ok(())
}

impl TabWindows {
    /// The workspace was left (`app_state.rs`): every tab window is closed. The terminals they showed, by core, are the
    /// caller's to close, as the main window's page closes the terminals of its own tabs then.
    pub fn reset<R: Runtime>(&self, app: &AppHandle<R>) -> Vec<(String, String)> {
        let tabs = {
            let mut inner = lock(&self.inner);
            inner.claims.clear();
            inner.drag = None;
            std::mem::take(&mut inner.tabs)
        };
        for id in tabs.keys() {
            announce(app, GONE_EVENT, json!({ "id": id }));
        }
        let mut terminals = Vec::new();
        for e in tabs.into_values().filter(|e| e.owner != MAIN) {
            drop_streams(app, &e.tab);
            if let Subject::Terminal(core, terminal) = e.tab.subject() {
                terminals.push((core, terminal));
            }
        }
        for (label, w) in app.webview_windows() {
            if label.starts_with(LABEL_PREFIX) {
                let _ = w.destroy();
            }
        }
        terminals
    }
}

/// [`TabWindows::reset`] of the application, with the closes sent to the cores.
pub fn leave_workspace<R: Runtime>(app: &AppHandle<R>, links: &Links) {
    let Some(tabs) = app.try_state::<Arc<TabWindows>>() else { return };
    for (core, terminal) in tabs.reset(app) {
        if let Some(link) = links.get(&core) {
            tauri::async_runtime::spawn(async move {
                let _ = link.call_json("terminal_close", json!({ "id": terminal })).await;
            });
        }
    }
}

// ---- dragging a tab over the windows

/// Where a dropped tab goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dropped {
    /// A window's label, `new`, or `null`: it stays.
    pub to: Option<String>,
    /// It was dropped on that window's strip.
    pub strip: bool,
    pub index: Option<u32>,
}

/// The upper window at a point, by which one the person used last.
fn topmost(at: (i32, i32), windows: &[(String, Rect)], focused: &[String]) -> Option<String> {
    let rank = |l: &str| focused.iter().position(|f| f == l).map_or(0, |i| i + 1);
    windows.iter().filter(|(_, r)| r.holds(at)).max_by_key(|(l, _)| rank(l)).map(|(l, _)| l.clone())
}

impl TabWindows {
    fn drag_begin(&self, from: &str) {
        lock(&self.inner).drag = Some(Drag { from: from.to_string(), over: None });
    }

    /// The pointer is over `label` with no button pressed while a tab is dragged: the button was released there. While it
    /// is pressed only the window the drag began in hears the pointer.
    fn drag_here(&self, label: &str, strip: bool, index: Option<u32>) {
        if let Some(d) = lock(&self.inner).drag.as_mut().filter(|d| d.from != label) {
            d.over = Some(Over { window: label.to_string(), strip, index });
        }
    }

    fn dragged_over(&self) -> Option<Over> {
        lock(&self.inner).drag.as_ref().and_then(|d| d.over.clone())
    }
}

/// Decides where a tab goes that was released: the window that heard the pointer, else (where places on the screen are
/// known) the one under it, else a new one when it was released outside its strip.
async fn dropped<R: Runtime>(app: &AppHandle<R>, tabs: &TabWindows, from: &str, outside: bool) -> Dropped {
    let until = Instant::now() + DROP_WAIT;
    let over = loop {
        match tabs.dragged_over() {
            Some(o) => break Some(o),
            None if Instant::now() >= until => break None,
            None => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    lock(&tabs.inner).drag = None;
    if let Some(o) = over {
        return Dropped { to: Some(o.window), strip: o.strip, index: o.index };
    }
    if !outside {
        return Dropped { to: None, strip: false, index: None };
    }
    if let Some(p) = app.cursor_position().ok().filter(|_| places_known()) {
        let windows: Vec<(String, Rect)> = app
            .webview_windows()
            .into_iter()
            .filter(|(l, w)| (l == MAIN || l.starts_with(LABEL_PREFIX)) && !w.is_minimized().unwrap_or(false))
            .filter_map(|(l, _)| window_rect(app, &l).map(|r| (l, r)))
            .collect();
        let focused = lock(&tabs.inner).focused.clone();
        if let Some(under) = topmost((p.x as i32, p.y as i32), &windows, &focused).filter(|l| l != from) {
            return Dropped { to: Some(under), strip: false, index: None };
        }
    }
    Dropped { to: Some("new".into()), strip: false, index: None }
}

// ---- the page's commands

/// What a window's page builds at its start.
#[derive(Debug, Serialize)]
pub struct WindowState {
    /// The window's own label.
    pub window: String,
    /// Every tab the process knows: the ones with this `window` are to be shown here, the others tell where they are.
    pub tabs: Vec<Placed>,
}

/// What this window shows and is offered: the tabs whose `window` is its own, and those whose `offer.to` is (to be
/// accepted). The page subscribes to the events first and asks then.
#[tauri::command]
pub fn tab_window_state(webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>) -> WindowState {
    WindowState { window: webview.label().to_string(), tabs: lock(&tabs.inner).all() }
}

/// Offers a tab of the calling window to `to`: the label of an open window (`main` docks it back) or `new`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn tab_move(
    app: AppHandle,
    webview: tauri::Webview,
    tabs: State<'_, Arc<TabWindows>>,
    tab: Tab,
    to: String,
    index: Option<u32>,
    title: Option<String>,
    at: Option<At>,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<Placed, ApiError> {
    offer(&app, &tabs, Move { from: webview.label(), tab, to: &to, index, title: title.as_deref(), size: clamp_size(width, height), at: at.unwrap_or(At::Beside) })
}

/// The window an offer was made to takes the tab: from this answer on it is the owner.
#[tauri::command]
pub async fn tab_accept(app: AppHandle, webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, id: String, offer: u64) -> Result<Placed, ApiError> {
    accept(&app, &tabs, webview.label(), &id, offer)
}

/// The window an offer was made to cannot show the tab: it stays where it is. The owner takes an offer back the same way.
#[tauri::command]
pub async fn tab_refuse(app: AppHandle, webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, id: String, offer: u64, code: Option<String>) -> Result<(), ApiError> {
    let of_caller = lock(&tabs.inner).tabs.get(&id).is_some_and(|e| e.owner == webview.label() || e.offer.as_ref().is_some_and(|o| o.to == webview.label()));
    if of_caller {
        end_offer(&app, &tabs, &id, offer, "refused", code.map(|c| c.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect()));
    }
    Ok(())
}

/// The window closed a tab of its own (the terminal's close is a command of its own, `terminal_close`, sent before).
/// `undelivered`: that close did not reach the core; the main window sends it again ([`CLOSE_EVENT`]).
#[tauri::command]
pub async fn tab_closed(app: AppHandle, webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, id: String, undelivered: Option<bool>) -> Result<(), ApiError> {
    closed(&app, &tabs, webview.label(), &id, undelivered.unwrap_or(false))
}

/// The person renamed a tab of the calling window (`null`: the name is taken away).
#[tauri::command]
pub fn tab_name_set(webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, id: String, name: Option<String>) -> Result<(), ApiError> {
    let mut inner = lock(&tabs.inner);
    let Some(e) = inner.tabs.get_mut(&id) else { return Ok(()) };
    if e.owner != webview.label() {
        return Err(ApiError::with("tab_elsewhere", json!({ "window": e.owner })));
    }
    let tab = Tab { name, ..e.tab.clone() };
    tab.check()?;
    e.tab = tab;
    Ok(())
}

/// Names the calling tab window after the tab it shows. The title is given to the system and not kept.
#[tauri::command]
pub fn tab_window_title(app: AppHandle, webview: tauri::Webview, title: String) -> Result<(), ApiError> {
    let window = app.get_webview_window(webview.label()).filter(|w| w.label().starts_with(LABEL_PREFIX)).ok_or_else(|| ApiError::new("not_a_tab_window"))?;
    window.set_title(&window_title(Some(&title))).map_err(|e| ApiError::with("window_failed", json!({ "detail": e.to_string() })))
}

/// Brings a window to the front (the tab the person asked for is there). A Wayland compositor may only mark it.
#[tauri::command]
pub fn tab_window_focus(app: AppHandle, window: String) -> Result<(), ApiError> {
    let w = app.get_webview_window(&window).filter(|w| w.label() == MAIN || w.label().starts_with(LABEL_PREFIX)).ok_or_else(|| ApiError::new("window_not_found"))?;
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_focus();
    Ok(())
}

/// The person drags a tab of the calling window: the other windows say when the pointer is over them ([`DRAG_EVENT`]).
/// `active` false ends a drag without a drop (Escape).
#[tauri::command]
pub fn tab_drag(app: AppHandle, webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, active: bool) {
    if active {
        tabs.drag_begin(webview.label());
    } else {
        lock(&tabs.inner).drag = None;
    }
    announce(&app, DRAG_EVENT, json!({ "from": webview.label(), "active": active }));
}

/// The pointer is over the calling window with no button pressed, while a tab of another window is dragged.
#[tauri::command]
pub fn tab_drag_here(webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, strip: bool, index: Option<u32>) {
    tabs.drag_here(webview.label(), strip, index);
}

/// The person released the dragged tab: where it goes. The page then calls `tab_move` itself. `outside`: it was released
/// away from its own strip.
#[tauri::command]
pub async fn tab_drop(app: AppHandle, webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, outside: bool) -> Result<Dropped, ApiError> {
    let to = dropped(&app, &tabs, webview.label(), outside).await;
    announce(&app, DRAG_EVENT, json!({ "from": webview.label(), "active": false }));
    Ok(to)
}

/// Whether the calling window asks a question, else which one does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claimed {
    pub mine: bool,
    pub window: String,
}

fn question_key(links: &Links, queue: String, core_id: Option<String>, id: &Value) -> Result<Question, ApiError> {
    let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| ApiError::new("core_not_linked"))?;
    Ok((queue, core, id_text(id)))
}

/// The calling window wants to ask question `id` of `queue` (`ssh`, `rdp`, `vnc`, `console`, `web`, `sessions`,
/// `approvals`). `tab`: the tab the question belongs to, when it has one the process knows.
#[tauri::command]
pub fn question_claim(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, queue: String, id: Value, tab: Option<String>, core_id: Option<String>) -> Result<Claimed, ApiError> {
    Ok(tabs.claim(webview.label(), question_key(&links, queue, core_id, &id)?, tab))
}

/// The calling window does not ask the question any more (it was answered, or it is gone).
#[tauri::command]
pub fn question_release(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, queue: String, id: Value, core_id: Option<String>) -> Result<(), ApiError> {
    tabs.release(webview.label(), &question_key(&links, queue, core_id, &id)?);
    Ok(())
}

#[cfg(test)]
mod tests;
