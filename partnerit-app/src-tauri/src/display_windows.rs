//! Where a display session is shown: in a tab of the main window or in a separate window of the application (plan:
//! "Programs with a graphical interface", "Where it is shown"). A separate window is a second kind of window that hosts
//! one desktop view: the page of the window is the same page, which mounts the display session's view for the window's
//! label (`display_window_info`), and the view's frames come over the same view stream as in a tab (`views.rs`,
//! `display_view_open`): the window opens its own view of the session, with its own channel.
//!
//! The window keeps what the page needs to put a session in a place, and the page does the drawing:
//!
//! - `display_open {name, program, place?, width?, height?, coreId?}` shows session `name` of the core in a `tab` or a
//!   `window`. Without `place` the choice remembered for `program` is used, else a tab; a `place` that is given is
//!   remembered for the program. A session that is already shown there is not opened a second time (its window is
//!   focused).
//! - `display_move {name, to, width?, height?, coreId?}` moves a shown session between the two; the choice is
//!   remembered for its program.
//! - `display_choice {program}` reads the remembered choice (`"tab"`, `"window"` or `null`), `display_choice_set
//!   {program, place}` stores one without opening anything, `display_places` lists the sessions that are shown now,
//!   `display_tab_closed {name, coreId?}` tells the window the page closed the session's tab (the session leaves
//!   `display_places`; a session in a separate window is not touched),
//!   `display_window_fit {name, width, height, coreId?}` gives the session's separate window the desktop's size (the
//!   page calls it when the view reports a new `size`; the display itself is sized by the core's `display_resize`),
//!   `display_window_info` answers a separate window's page which session it shows.
//! - Every change of place is the event [`EVENT`] (`display-place`) to every window of the application:
//!   `{core, name, program, place: "tab" | "window" | "none", window}`. The main window's page opens or closes the
//!   session's tab on it; a separate window's page ignores it. `none` means the person closed the separate window.
//!
//! The choice is remembered by the program's name (the program's file name, [`program_key`]) in `display-places.json` of
//! the window's settings directory, a file of its own, so it never races with the server address and the work mode.
//! A separate window is labelled `display-<n>` and keeps the core of its session; the events of every core reach it
//! as they reach the main window.

use crate::app_state::Controller;
use crate::error::ApiError;
use crate::links::Links;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, Emitter, Manager, Runtime, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};

/// The event of a change of place.
pub const EVENT: &str = "display-place";
/// The label of a separate window is this prefix and a number (the capability of the windows names it).
pub const LABEL_PREFIX: &str = "display-";
const FILE: &str = "display-places.json";
/// The size of a separate window when the page gives none, and the limits of a size it gives (logical pixels).
const DEFAULT_SIZE: (u32, u32) = (800, 600);
const MIN_SIDE: u32 = 160;
const MAX_SIDE: u32 = 4096;
/// The longest program name that is kept.
const PROGRAM_MAX: usize = 128;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where a display session is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Tab,
    Window,
}

impl Place {
    fn as_str(self) -> &'static str {
        match self {
            Place::Tab => "tab",
            Place::Window => "window",
        }
    }

    fn parse(text: &str) -> Option<Place> {
        match text {
            "tab" => Some(Place::Tab),
            "window" => Some(Place::Window),
            _ => None,
        }
    }
}

/// The key a choice is remembered under: the program's file name (a path loses its directories), at most
/// [`PROGRAM_MAX`] characters and no control characters. `None` for a name that is empty after that.
pub fn program_key(program: &str) -> Option<String> {
    let base = program.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base.chars().count() > PROGRAM_MAX || base.chars().any(char::is_control) {
        return None;
    }
    Some(base.to_string())
}

/// A session that is shown now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shown {
    pub core: String,
    pub name: String,
    pub program: String,
    /// `tab`, `window`, or `none` in the event that says a separate window was closed.
    pub place: &'static str,
    /// The label of the separate window.
    pub window: Option<String>,
}

struct Entry {
    program: String,
    place: Place,
    window: Option<String>,
}

/// The remembered choices and the sessions that are shown.
pub struct DisplayPlaces {
    file: PathBuf,
    chosen: Mutex<BTreeMap<String, Place>>,
    shown: Mutex<BTreeMap<(String, String), Entry>>,
    next: AtomicU64,
}

impl DisplayPlaces {
    /// Reads the remembered choices of the settings directory; a missing or unreadable file is an empty one, and a
    /// value that is not a place is dropped.
    pub fn load(config_dir: &Path) -> Arc<DisplayPlaces> {
        let file = config_dir.join(FILE);
        let chosen = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| serde_json::from_str::<BTreeMap<String, String>>(&t).ok())
            .map(|m| m.into_iter().filter_map(|(k, v)| Some((program_key(&k)?, Place::parse(&v)?))).collect())
            .unwrap_or_default();
        Arc::new(DisplayPlaces { file, chosen: Mutex::new(chosen), shown: Mutex::new(BTreeMap::new()), next: AtomicU64::new(1) })
    }

    /// The place remembered for a program.
    pub fn choice(&self, program: &str) -> Option<Place> {
        lock(&self.chosen).get(&program_key(program)?).copied()
    }

    /// Remembers a place for a program: written through a temporary file and a rename, so a crash never leaves half a
    /// file.
    pub fn remember(&self, program: &str, place: Place) -> Result<(), ApiError> {
        let key = program_key(program).ok_or_else(|| ApiError::new("invalid_program"))?;
        let mut chosen = lock(&self.chosen);
        let mut next = chosen.clone();
        next.insert(key, place);
        let text: BTreeMap<&str, &str> = next.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let saved = (|| -> std::io::Result<()> {
            if let Some(dir) = self.file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let temp = self.file.with_extension("json.tmp");
            std::fs::write(&temp, serde_json::to_vec_pretty(&text).map_err(std::io::Error::other)?)?;
            std::fs::rename(&temp, &self.file)
        })();
        saved.map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
        *chosen = next;
        Ok(())
    }

    fn view(core: &str, name: &str, e: &Entry) -> Shown {
        Shown { core: core.to_string(), name: name.to_string(), program: e.program.clone(), place: e.place.as_str(), window: e.window.clone() }
    }

    /// The sessions that are shown now.
    pub fn list(&self) -> Vec<Shown> {
        lock(&self.shown).iter().map(|((c, n), e)| Self::view(c, n, e)).collect()
    }

    fn get(&self, core: &str, name: &str) -> Option<Shown> {
        lock(&self.shown).get(&(core.to_string(), name.to_string())).map(|e| Self::view(core, name, e))
    }

    fn by_window(&self, label: &str) -> Option<Shown> {
        lock(&self.shown).iter().find(|(_, e)| e.window.as_deref() == Some(label)).map(|((c, n), e)| Self::view(c, n, e))
    }

    fn set(&self, core: &str, name: &str, program: &str, place: Place, window: Option<String>) {
        lock(&self.shown).insert((core.to_string(), name.to_string()), Entry { program: program.to_string(), place, window });
    }

    fn remove(&self, core: &str, name: &str) -> Option<Shown> {
        lock(&self.shown).remove(&(core.to_string(), name.to_string())).map(|e| Self::view(core, name, &e))
    }

    /// The session left its tab: it is off the list when it was shown in one; `true` when something was forgotten.
    fn forget_tab(&self, core: &str, name: &str) -> bool {
        let mut shown = lock(&self.shown);
        let key = (core.to_string(), name.to_string());
        if shown.get(&key).is_some_and(|e| e.place == Place::Tab) {
            shown.remove(&key);
            return true;
        }
        false
    }

    fn label(&self) -> String {
        format!("{LABEL_PREFIX}{}", self.next.fetch_add(1, Ordering::SeqCst))
    }
}

fn clamp_size(size: Option<(u32, u32)>) -> (f64, f64) {
    let (w, h) = size.unwrap_or(DEFAULT_SIZE);
    (f64::from(w.clamp(MIN_SIDE, MAX_SIDE)), f64::from(h.clamp(MIN_SIDE, MAX_SIDE)))
}

fn announce<R: Runtime>(app: &AppHandle<R>, change: &Shown) {
    crate::selftest::record_event(EVENT, change);
    let _ = app.emit(EVENT, change);
}

/// The title of a separate window: the program, the core the session runs on and the product. The local core has no
/// name of its own (the page names it), so its windows carry only the program.
pub fn window_title(program: &str, core_name: Option<&str>) -> String {
    match core_name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(core) => format!("{program} \u{2013} {core} \u{2013} PartnerIT"),
        None => format!("{program} \u{2013} PartnerIT"),
    }
}

/// Opens the separate window of a session and watches for the person closing it.
fn open_window<R: Runtime>(app: &AppHandle<R>, places: &Arc<DisplayPlaces>, program: &str, core_name: Option<&str>, size: Option<(u32, u32)>) -> Result<WebviewWindow<R>, ApiError> {
    let label = places.label();
    let (w, h) = clamp_size(size);
    let window = WebviewWindowBuilder::new(app, &label, WebviewUrl::App("index.html".into()))
        .title(window_title(program, core_name))
        .inner_size(w, h)
        .build()
        .map_err(|e| ApiError::with("window_failed", json!({ "detail": e.to_string() })))?;
    let (handle, places) = (app.clone(), places.clone());
    window.on_window_event(move |event| {
        if let WindowEvent::Destroyed = event {
            window_gone(&handle, &places, &label);
        }
    });
    Ok(window)
}

/// A separate window is gone. A window closed on purpose (a move to a tab) is already off the list: nothing is announced.
fn window_gone<R: Runtime>(app: &AppHandle<R>, places: &DisplayPlaces, label: &str) {
    if let Some(gone) = places.by_window(label) {
        places.remove(&gone.core, &gone.name);
        announce(app, &Shown { place: "none", window: None, ..gone });
    }
}

/// Shows session `name` of `core` in `place`, remembering the choice when `remember` is set. Already there: a window
/// is focused, a tab is announced again so the page selects it.
fn show<R: Runtime>(app: &AppHandle<R>, places: &Arc<DisplayPlaces>, core: &str, core_name: Option<&str>, name: &str, program: &str, place: Place, remember: bool, size: Option<(u32, u32)>) -> Result<Shown, ApiError> {
    let program = program_key(program).ok_or_else(|| ApiError::new("invalid_program"))?;
    if remember {
        places.remember(&program, place)?;
    }
    let before = places.get(core, name);
    if let (Some(now), Place::Window) = (&before, place) {
        if now.place == "window" {
            if let Some(w) = now.window.as_deref().and_then(|l| app.get_webview_window(l)) {
                let _ = w.unminimize();
                let _ = w.set_focus();
                return Ok(now.clone());
            }
        }
    }
    let window = match place {
        Place::Window => Some(open_window(app, places, &program, core_name, size)?),
        Place::Tab => None,
    };
    // The entry is replaced before the old window is closed, so closing it announces nothing.
    places.set(core, name, &program, place, window.as_ref().map(|w| w.label().to_string()));
    if let Some(old) = before.and_then(|b| b.window) {
        if let Some(w) = app.get_webview_window(&old) {
            let _ = w.destroy();
        }
    }
    let change = places.get(core, name).expect("the entry was just set");
    announce(app, &change);
    Ok(change)
}

fn route(links: &Links, core_id: Option<&str>) -> Result<String, ApiError> {
    links.core_or_active(core_id).ok_or_else(|| ApiError::new("core_not_linked"))
}

fn size_of(width: Option<u32>, height: Option<u32>) -> Option<(u32, u32)> {
    Some((width?, height?))
}

/// Shows a display session in a tab or a separate window (see the module).
#[tauri::command]
pub async fn display_open(
    app: AppHandle,
    links: State<'_, Arc<Links>>,
    controller: State<'_, Arc<Controller>>,
    places: State<'_, Arc<DisplayPlaces>>,
    name: String,
    program: String,
    place: Option<Place>,
    width: Option<u32>,
    height: Option<u32>,
    core_id: Option<String>,
) -> Result<Shown, ApiError> {
    let core = route(&links, core_id.as_deref())?;
    let chosen = place.or_else(|| places.choice(&program)).unwrap_or(Place::Tab);
    show(&app, &places, &core, controller.core_name(&core).as_deref(), &name, &program, chosen, place.is_some(), size_of(width, height))
}

/// Moves a shown display session to a tab or a separate window and remembers the choice for its program.
#[tauri::command]
pub async fn display_move(
    app: AppHandle,
    links: State<'_, Arc<Links>>,
    controller: State<'_, Arc<Controller>>,
    places: State<'_, Arc<DisplayPlaces>>,
    name: String,
    to: Place,
    width: Option<u32>,
    height: Option<u32>,
    core_id: Option<String>,
) -> Result<Shown, ApiError> {
    let core = route(&links, core_id.as_deref())?;
    let now = places.get(&core, &name).ok_or_else(|| ApiError::with("display_not_shown", json!({ "name": name })))?;
    show(&app, &places, &core, controller.core_name(&core).as_deref(), &name, &now.program, to, true, size_of(width, height))
}

/// The page closed the tab of a display session: the session is no longer shown in a tab, so `display_places` forgets
/// it. A session shown in a separate window is left as it is (that window announces its own end); nothing is announced.
#[tauri::command]
pub fn display_tab_closed(links: State<'_, Arc<Links>>, places: State<'_, Arc<DisplayPlaces>>, name: String, core_id: Option<String>) -> Result<(), ApiError> {
    let core = route(&links, core_id.as_deref())?;
    places.forget_tab(&core, &name);
    Ok(())
}

/// The place remembered for a program: `"tab"`, `"window"` or `null`.
#[tauri::command]
pub fn display_choice(places: State<'_, Arc<DisplayPlaces>>, program: String) -> Option<Place> {
    places.choice(&program)
}

/// Remembers a place for a program without opening anything.
#[tauri::command]
pub fn display_choice_set(places: State<'_, Arc<DisplayPlaces>>, program: String, place: Place) -> Result<(), ApiError> {
    places.remember(&program, place)
}

/// The display sessions that are shown now, in a tab or a window.
#[tauri::command]
pub fn display_places(places: State<'_, Arc<DisplayPlaces>>) -> Vec<Shown> {
    places.list()
}

/// Gives the separate window of a session the size of its desktop (the window's inner size, logical pixels).
#[tauri::command]
pub fn display_window_fit(app: AppHandle, links: State<'_, Arc<Links>>, places: State<'_, Arc<DisplayPlaces>>, name: String, width: u32, height: u32, core_id: Option<String>) -> Result<(), ApiError> {
    let core = route(&links, core_id.as_deref())?;
    fit(&app, &places, &core, &name, width, height)
}

fn fit<R: Runtime>(app: &AppHandle<R>, places: &DisplayPlaces, core: &str, name: &str, width: u32, height: u32) -> Result<(), ApiError> {
    let label = places.get(core, name).and_then(|s| s.window).ok_or_else(|| ApiError::with("display_not_shown", json!({ "name": name })))?;
    let window = app.get_webview_window(&label).ok_or_else(|| ApiError::with("display_not_shown", json!({ "name": name })))?;
    let (w, h) = clamp_size(Some((width, height)));
    window.set_size(tauri::LogicalSize::new(w, h)).map_err(|e| ApiError::with("window_failed", json!({ "detail": e.to_string() })))
}

/// What a separate window's page shows: its session and program.
#[tauri::command]
pub fn display_window_info(window: tauri::Window, places: State<'_, Arc<DisplayPlaces>>) -> Result<Shown, ApiError> {
    places.by_window(window.label()).ok_or_else(|| ApiError::new("not_a_display_window"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::Listener;
    use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};

    fn app() -> tauri::App<MockRuntime> {
        mock_builder().build(mock_context(noop_assets())).unwrap()
    }

    /// The payloads of the place events the app sent.
    fn collect(app: &tauri::App<MockRuntime>) -> Arc<Mutex<Vec<serde_json::Value>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        app.listen(EVENT, move |e| lock(&sink).push(serde_json::from_str(e.payload()).unwrap()));
        seen
    }

    #[test]
    fn a_program_is_known_by_its_file_name() {
        assert_eq!(program_key("gimp"), Some("gimp".into()));
        assert_eq!(program_key("  /usr/bin/gimp "), Some("gimp".into()));
        assert_eq!(program_key(r"C:\Program Files\App\app.exe"), Some("app.exe".into()));
        for bad in ["", "   ", "/usr/bin/", "a\nb", &"x".repeat(PROGRAM_MAX + 1)] {
            assert_eq!(program_key(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_choice_is_read_back_from_the_settings_and_junk_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        assert_eq!(places.choice("gimp"), None);
        places.remember("/usr/bin/gimp", Place::Window).unwrap();
        places.remember("xterm", Place::Tab).unwrap();
        assert!(places.remember("  ", Place::Tab).is_err());
        let again = DisplayPlaces::load(dir.path());
        assert_eq!((again.choice("gimp"), again.choice("xterm"), again.choice("other")), (Some(Place::Window), Some(Place::Tab), None));
        std::fs::write(dir.path().join(FILE), r#"{"gimp": "window", "x": "sideways", "": "tab"}"#).unwrap();
        let junk = DisplayPlaces::load(dir.path());
        assert_eq!((junk.choice("gimp"), junk.choice("x")), (Some(Place::Window), None));
        std::fs::write(dir.path().join(FILE), "not json").unwrap();
        assert_eq!(DisplayPlaces::load(dir.path()).choice("gimp"), None);
    }

    #[test]
    fn a_display_view_opens_in_a_second_window_moves_to_a_tab_and_back_and_the_choice_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        let app = app();
        let handle = app.handle().clone();
        let seen = collect(&app);

        // A program with no choice opens in a tab.
        let tab = show(&handle, &places, "core-a", None, "display-person", "gimp", places.choice("gimp").unwrap_or(Place::Tab), false, None).unwrap();
        assert_eq!((tab.place, tab.window.clone()), ("tab", None));
        assert_eq!(places.choice("gimp"), None, "an open without a given place remembers nothing");

        // The person moves it to a window: a window of the application with its own label and the program in its title.
        let moved = show(&handle, &places, "core-a", None, "display-person", "gimp", Place::Window, true, Some((420, 260))).unwrap();
        let label = moved.window.clone().expect("a window");
        assert!(label.starts_with(LABEL_PREFIX) && moved.place == "window");
        assert!(handle.get_webview_window(&label).is_some(), "the second window exists");
        assert_eq!(places.by_window(&label).unwrap().name, "display-person");
        assert_eq!(places.choice("gimp"), Some(Place::Window));

        // Opened again in a window: the same window, no second one.
        let again = show(&handle, &places, "core-a", None, "display-person", "gimp", Place::Window, true, None).unwrap();
        assert_eq!(again.window, Some(label.clone()));
        assert_eq!(handle.webview_windows().keys().filter(|l| l.starts_with(LABEL_PREFIX)).count(), 1);

        // Back to a tab: the window is closed and the choice follows.
        let back = show(&handle, &places, "core-a", None, "display-person", "gimp", Place::Tab, true, None).unwrap();
        assert_eq!((back.place, back.window), ("tab", None));
        // The window's destruction is asked of the runtime (the mock keeps the window listed); the session is off it.
        assert!(places.by_window(&label).is_none(), "the session left the window with the move to a tab");
        assert_eq!(places.choice("gimp"), Some(Place::Tab));

        // And to a window again: a new window.
        let second = show(&handle, &places, "core-a", None, "display-person", "gimp", Place::Window, true, None).unwrap().window.unwrap();
        assert_ne!(second, label);
        assert!(handle.get_webview_window(&second).is_some());

        // The same session of another core is another session.
        let other = show(&handle, &places, "core-b", None, "display-person", "gimp", Place::Window, false, None).unwrap().window.unwrap();
        assert_ne!(other, second);
        assert_eq!(places.list().len(), 2);

        // The choice is read back from the settings by a new start of the window.
        assert_eq!(DisplayPlaces::load(dir.path()).choice("gimp"), Some(Place::Window));

        // Every change was announced with its place (focusing the window that was already there announced nothing).
        let places_seen: Vec<String> = lock(&seen).iter().map(|e| e["place"].as_str().unwrap().to_string()).collect();
        assert_eq!(places_seen, ["tab", "window", "tab", "window", "window"]);
    }

    #[test]
    fn closing_a_separate_window_announces_that_the_session_is_not_shown() {
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        let app = app();
        let handle = app.handle().clone();
        let seen = collect(&app);
        let label = show(&handle, &places, "core-a", None, "display-person", "xterm", Place::Window, true, None).unwrap().window.unwrap();
        // The person closes the window: the runtime's destroyed event (the mock runtime sends none) reaches the handler.
        handle.get_webview_window(&label).unwrap().destroy().unwrap();
        window_gone(&handle, &places, &label);
        window_gone(&handle, &places, &label);
        assert!(places.list().is_empty());
        let last = lock(&seen).last().cloned().unwrap();
        assert_eq!((last["place"].as_str(), last["name"].as_str()), (Some("none"), Some("display-person")));
        assert_eq!(places.choice("xterm"), Some(Place::Window), "closing a window does not change the choice");
    }

    #[test]
    fn a_closed_tab_is_forgotten_but_a_separate_window_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        let app = app();
        let handle = app.handle().clone();
        show(&handle, &places, "core-a", None, "display-one", "xterm", Place::Tab, false, None).unwrap();
        show(&handle, &places, "core-a", None, "display-two", "xterm", Place::Window, false, None).unwrap();
        assert_eq!(places.list().len(), 2);
        assert!(!places.forget_tab("core-b", "display-one"), "another core's session of that name is not this one");
        assert!(places.forget_tab("core-a", "display-one"));
        assert!(!places.forget_tab("core-a", "display-one"), "forgotten once");
        assert!(!places.forget_tab("core-a", "display-two"), "a window is not a tab");
        assert_eq!(places.list().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["display-two"]);
    }

    #[test]
    fn the_title_of_a_separate_window_names_the_program_and_the_core() {
        assert_eq!(window_title("gimp", Some("Jumphost A")), "gimp \u{2013} Jumphost A \u{2013} PartnerIT");
        assert_eq!(window_title("gimp", None), "gimp \u{2013} PartnerIT");
        assert_eq!(window_title("gimp", Some("  ")), "gimp \u{2013} PartnerIT");
        // The mock runtime keeps no window title, so the window itself is not read back; a window with a core name opens.
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        let app = app();
        let shown = show(app.handle(), &places, "core-a", Some("Jumphost A"), "display-one", "gimp", Place::Window, false, None).unwrap();
        assert!(shown.window.is_some());
    }

    #[test]
    fn a_window_is_fitted_to_the_desktop_only_while_it_is_shown_there() {
        let dir = tempfile::tempdir().unwrap();
        let places = DisplayPlaces::load(dir.path());
        let app = app();
        let handle = app.handle().clone();
        assert!(fit(&handle, &places, "core-a", "display-person", 400, 300).is_err());
        show(&handle, &places, "core-a", None, "display-person", "xterm", Place::Tab, false, None).unwrap();
        assert_eq!(fit(&handle, &places, "core-a", "display-person", 400, 300).unwrap_err().code, "display_not_shown");
        let label = show(&handle, &places, "core-a", None, "display-person", "xterm", Place::Window, false, Some((800, 600))).unwrap().window.unwrap();
        fit(&handle, &places, "core-a", "display-person", 420, 260).unwrap();
        assert!(handle.get_webview_window(&label).is_some());
        assert_eq!(clamp_size(Some((10, 99999))), (160.0, 4096.0));
    }
}
