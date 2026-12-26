//! The desktop theme the window can follow. Today that is the Omarchy theme (an Arch-based Hyprland desktop): its active
//! palette is read from Omarchy's state directory and sent to the page as a neutral palette (named colours plus light or
//! dark). Nothing here maps colours onto the window's design tokens; that is the page's job.
//!
//! How Omarchy exposes the theme (read from `omarchy-theme-set` and the files it writes, see the notes of job-7tk):
//! - `~/.local/state/omarchy/current/theme/colors.toml` is the active palette: flat `key = "value"` lines, `mode = "dark"`
//!   or `"light"`, and named colours such as `background`, `foreground`, `accent`, `red`, `bright_red`. Some keys hold
//!   Hyprland border strings (`rgba(8a8588ee) rgba(e2dddcee)`), which are not colours and are skipped.
//! - `current/theme.name` holds the theme's slug and `current/theme.generation` a token that changes on every switch.
//! - A switch deletes and recreates the whole `current/theme` directory, so a watch on that directory would break; the
//!   generation file is rewritten after the swap. This module therefore polls the generation and name files (two small
//!   reads and a `stat` every few seconds) and re-reads the palette only when one of them changes.
//!
//! Omarchy is detected only when `colors.toml` exists; everywhere else the module sends `null` once and does nothing
//! more. The on/off switch is kept in its own small file next to `settings.json` (not inside it: `auth.rs` rewrites
//! `settings.json` from a cached copy and would drop the member).

use crate::log_file::window_log;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

/// The event the page listens to; the payload is `DesktopTheme | null` (null: the page should use its own colours).
pub const EVENT: &str = "desktop_theme_changed";
/// How often the active theme's marker files are read.
const POLL: Duration = Duration::from_secs(2);
const SETTINGS_FILE: &str = "desktop-theme.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Light,
    Dark,
}

/// The palette of the active desktop theme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesktopTheme {
    /// Which desktop it comes from; today always `omarchy`.
    pub source: &'static str,
    /// The theme's slug (`theme.name`), when known.
    pub name: Option<String>,
    pub mode: Mode,
    /// Named colours as lowercase `#rrggbb`, keyed by the names the theme uses (`background`, `accent`, `red`, ...).
    pub colors: BTreeMap<String, String>,
}

/// What the page needs for the settings switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DesktopThemeSettings {
    /// Omarchy's theme files exist on this machine.
    pub detected: bool,
    pub enabled: bool,
}

// ---- parsing ----

/// `#rgb` or `#rrggbb` (a leading `#` is required) as lowercase `#rrggbb`.
fn normalize_color(text: &str) -> Option<String> {
    let hex = text.trim().strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        6 => Some(format!("#{}", hex.to_ascii_lowercase())),
        3 => Some(format!("#{}", hex.chars().flat_map(|c| [c, c]).collect::<String>().to_ascii_lowercase())),
        _ => None,
    }
}

/// Used only when the file has no `mode`.
fn is_dark(color: &str) -> bool {
    let channel = |i: usize| u8::from_str_radix(&color[1 + 2 * i..3 + 2 * i], 16).unwrap_or(0) as f32;
    0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2) < 128.0
}

/// Parses `colors.toml`: flat `key = "value"` lines (single or double quotes, `#` comments). Values that are not
/// colours are dropped; a file without a single colour is not a palette.
pub fn parse_colors(text: &str, name: Option<String>) -> Option<DesktopTheme> {
    let mut colors = BTreeMap::new();
    let mut mode = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        let value = value.trim();
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) => match value[1..].find(q) {
                Some(end) => &value[1..1 + end],
                None => continue,
            },
            _ => value.split(" #").next().unwrap_or("").trim(),
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            continue;
        }
        if key == "mode" {
            mode = match value.to_ascii_lowercase().as_str() {
                "light" => Some(Mode::Light),
                "dark" => Some(Mode::Dark),
                _ => None,
            };
        } else if let Some(color) = normalize_color(value) {
            colors.insert(key.to_string(), color);
        }
    }
    if colors.is_empty() {
        return None;
    }
    let mode = mode.unwrap_or_else(|| match colors.get("background") {
        Some(bg) if !is_dark(bg) => Mode::Light,
        _ => Mode::Dark,
    });
    Some(DesktopTheme { source: "omarchy", name, mode, colors })
}

// ---- reading and watching ----

/// `<state>/omarchy/current`, where `<state>` is `$XDG_STATE_HOME` or `~/.local/state`. Omarchy's own scripts use the
/// fixed `$HOME/.local/state/omarchy/current`; the variable is honoured only when it is absolute.
pub fn current_dir(xdg_state_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    let base = match xdg_state_home.map(str::trim).filter(|v| Path::new(v).is_absolute()) {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(home.map(str::trim).filter(|v| !v.is_empty())?).join(".local/state"),
    };
    Some(base.join("omarchy/current"))
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

/// Reads the active palette; `None` when Omarchy is not there or the file is not a palette.
pub fn read_theme(current: &Path) -> Option<DesktopTheme> {
    let text = std::fs::read_to_string(current.join("theme/colors.toml")).ok()?;
    parse_colors(&text, read_trimmed(&current.join("theme.name")))
}

/// What changes when the theme is switched: the name and the generation token (`omarchy-theme-set` writes both after
/// swapping the directory), plus the length and modification time of `colors.toml` for a theme edited in place.
fn fingerprint(current: &Path) -> Option<String> {
    let meta = std::fs::metadata(current.join("theme/colors.toml")).ok()?;
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
    Some(format!(
        "{}|{}|{}|{}",
        read_trimmed(&current.join("theme.generation")).unwrap_or_default(),
        read_trimmed(&current.join("theme.name")).unwrap_or_default(),
        meta.len(),
        mtime
    ))
}

/// Detects a change of the active theme between calls. Cheap: two small reads and a `stat`; the palette is parsed only
/// after the fingerprint moved.
pub struct Watcher {
    current: PathBuf,
    last: Option<Option<String>>,
}

impl Watcher {
    pub fn new(current: PathBuf) -> Self {
        Watcher { current, last: None }
    }

    /// `Some(theme)` on the first call and whenever the theme changed since the previous call (the inner `None`: Omarchy
    /// is gone or the palette is unreadable); `None` when nothing changed.
    pub fn poll(&mut self) -> Option<Option<DesktopTheme>> {
        let now = fingerprint(&self.current);
        if self.last.as_ref() == Some(&now) {
            return None;
        }
        self.last = Some(now.clone());
        Some(now.and_then(|_| read_theme(&self.current)))
    }
}

// ---- the on/off switch ----

#[derive(Debug, Default, Serialize, Deserialize)]
struct SettingsFile {
    #[serde(default)]
    enabled: Option<bool>,
}

fn load_enabled(config_dir: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(config_dir.join(SETTINGS_FILE)).ok()?;
    serde_json::from_str::<SettingsFile>(&text).ok()?.enabled
}

fn save_enabled(config_dir: &Path, enabled: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir)?;
    let temp = config_dir.join(format!("{SETTINGS_FILE}.tmp"));
    std::fs::write(&temp, serde_json::to_vec_pretty(&SettingsFile { enabled: Some(enabled) }).map_err(std::io::Error::other)?)?;
    std::fs::rename(&temp, config_dir.join(SETTINGS_FILE))
}

// ---- the service ----

pub struct DesktopThemeService {
    config_dir: PathBuf,
    enabled: AtomicBool,
    /// The palette last read (whatever the switch says); the commands answer from it.
    latest: Mutex<Option<DesktopTheme>>,
}

impl DesktopThemeService {
    fn latest(&self) -> Option<DesktopTheme> {
        self.latest.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn visible(&self) -> Option<DesktopTheme> {
        if self.enabled.load(Ordering::Relaxed) {
            self.latest()
        } else {
            None
        }
    }
}

/// Starts the watcher thread and registers the service. Without a home directory nothing starts. Called from the
/// window's setup.
pub fn start(app: &AppHandle, config_dir: PathBuf) {
    let current = current_dir(std::env::var("XDG_STATE_HOME").ok().as_deref(), std::env::var("HOME").ok().as_deref());
    let Some(current) = current else { return };
    let enabled = load_enabled(&config_dir).unwrap_or(true);
    let service = Arc::new(DesktopThemeService { config_dir, enabled: AtomicBool::new(enabled), latest: Mutex::new(None) });
    app.manage(service.clone());
    let handle = app.clone();
    let spawned = std::thread::Builder::new().name("desktop-theme".into()).spawn(move || {
        let mut watcher = Watcher::new(current);
        loop {
            if let Some(theme) = watcher.poll() {
                *service.latest.lock().unwrap_or_else(|e| e.into_inner()) = theme;
                crate::page::emit(&handle, EVENT, service.visible());
            }
            std::thread::sleep(POLL);
        }
    });
    if let Err(e) = spawned {
        window_log!("desktop theme: the watcher did not start: {e}");
    }
}

type Service = Arc<DesktopThemeService>;

/// The palette to apply now, or null when the desktop is not supported, the switch is off or the palette is unreadable.
#[tauri::command]
pub fn desktop_theme_get(app: AppHandle) -> Option<DesktopTheme> {
    app.try_state::<Service>()?.visible()
}

/// Whether a supported desktop was found and whether following it is on (default: on).
#[tauri::command]
pub fn desktop_theme_settings(app: AppHandle) -> DesktopThemeSettings {
    match app.try_state::<Service>() {
        Some(s) => DesktopThemeSettings { detected: s.latest().is_some(), enabled: s.enabled.load(Ordering::Relaxed) },
        None => DesktopThemeSettings { detected: false, enabled: true },
    }
}

/// Turns following the desktop theme on or off, stores the choice and sends the new state to the page at once.
#[tauri::command]
pub fn desktop_theme_set_enabled(app: AppHandle, enabled: bool) -> Result<(), crate::error::ApiError> {
    let Some(service) = app.try_state::<Service>() else { return Ok(()) };
    save_enabled(&service.config_dir, enabled)
        .map_err(|e| crate::error::ApiError::with("settings_not_saved", serde_json::json!({ "detail": e.to_string() })))?;
    service.enabled.store(enabled, Ordering::Relaxed);
    crate::page::emit(&app, EVENT, service.visible());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DARK: &str = r##"mode = "dark"

accent = "#b59790"
background = "#0C0B0C"
foreground = "#FAFCFB"
hyprland_active_border = "rgba(8a8588ee) rgba(e2dddcee)"
red = '#c38b7b'
short = "#abc"
# a comment
bad = "#12345"
"##;

    #[test]
    fn the_palette_keeps_colours_and_drops_the_rest() {
        let t = parse_colors(DARK, Some("sample".into())).unwrap();
        assert_eq!(t.mode, Mode::Dark);
        assert_eq!(t.name.as_deref(), Some("sample"));
        assert_eq!(t.colors["background"], "#0c0b0c");
        assert_eq!(t.colors["red"], "#c38b7b");
        assert_eq!(t.colors["short"], "#aabbcc");
        assert!(!t.colors.contains_key("hyprland_active_border"));
        assert!(!t.colors.contains_key("bad"));
        assert!(!t.colors.contains_key("mode"));
    }

    #[test]
    fn a_light_theme_is_marked_by_its_mode_or_by_its_background() {
        let marked = parse_colors("mode = \"light\"\nbackground = \"#000000\"\n", None).unwrap();
        assert_eq!(marked.mode, Mode::Light);
        let by_background = parse_colors("background = \"#ffffff\"\n", None).unwrap();
        assert_eq!(by_background.mode, Mode::Light);
        let none = parse_colors("foreground = \"#ffffff\"\n", None).unwrap();
        assert_eq!(none.mode, Mode::Dark);
    }

    #[test]
    fn a_file_without_colours_is_not_a_palette() {
        assert!(parse_colors("mode = \"dark\"\nx = \"y\"\n", None).is_none());
        assert!(parse_colors("", None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_state_directory_follows_the_xdg_variable_only_when_absolute() {
        assert_eq!(current_dir(None, Some("/home/u")), Some(PathBuf::from("/home/u/.local/state/omarchy/current")));
        assert_eq!(current_dir(Some("/s"), Some("/home/u")), Some(PathBuf::from("/s/omarchy/current")));
        assert_eq!(current_dir(Some("rel"), Some("/home/u")), Some(PathBuf::from("/home/u/.local/state/omarchy/current")));
        assert_eq!(current_dir(None, None), None);
    }

    fn install(current: &Path, name: &str, generation: &str, colors: &str) {
        let theme = current.join("theme");
        let _ = std::fs::remove_dir_all(&theme);
        std::fs::create_dir_all(&theme).unwrap();
        std::fs::write(theme.join("colors.toml"), colors).unwrap();
        std::fs::write(current.join("theme.name"), format!("{name}\n")).unwrap();
        std::fs::write(current.join("theme.generation"), format!("{generation}\n")).unwrap();
    }

    #[test]
    fn nothing_is_detected_without_the_theme_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Watcher::new(dir.path().join("omarchy/current"));
        assert_eq!(w.poll(), Some(None));
        assert_eq!(w.poll(), None);
    }

    #[test]
    fn a_theme_switch_is_reported_once_even_though_the_directory_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("current");
        install(&current, "one", "g1", DARK);
        let mut w = Watcher::new(current.clone());
        let first = w.poll().unwrap().unwrap();
        assert_eq!(first.name.as_deref(), Some("one"));
        assert_eq!(w.poll(), None);

        install(&current, "two", "g2", "mode = \"light\"\nbackground = \"#fafafa\"\n");
        let second = w.poll().unwrap().unwrap();
        assert_eq!(second.name.as_deref(), Some("two"));
        assert_eq!(second.mode, Mode::Light);
        assert_eq!(w.poll(), None);

        std::fs::remove_dir_all(current.join("theme")).unwrap();
        assert_eq!(w.poll(), Some(None));
    }

    #[test]
    fn the_switch_defaults_to_on_and_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_enabled(dir.path()), None);
        save_enabled(dir.path(), false).unwrap();
        assert_eq!(load_enabled(dir.path()), Some(false));
        save_enabled(dir.path(), true).unwrap();
        assert_eq!(load_enabled(dir.path()), Some(true));
    }
}
