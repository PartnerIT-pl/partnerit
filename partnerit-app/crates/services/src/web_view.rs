//! The view of a web session's page in the window (work package 8.3): pictures to the page, and the user's mouse and
//! keyboard back while the user has control. The counterpart of `rdp_view.rs` and `vnc_view.rs`; the frame transport is
//! the same code (`desktop_view.rs`), so the page draws all three with one piece of code.
//!
//! The page is a picture: the browser (`partnerit-web`, an installed Chromium-family browser, headless) gives its
//! screencast as whole JPEG pictures of the viewport. They go to the page as they are, one rectangle of format
//! [`FORMAT_JPEG`](crate::desktop_view::FORMAT_JPEG) covering the whole desktop, without decoding. The browser sends the
//! next picture only when the page has acknowledged one, so the page's drawing speed sets the rate (the library holds
//! at most 3 unacknowledged; so does the core).
//!
//! The screencast follows the view's level, which the link chooses (`desktop_view.rs`): [`WEB_LEVELS`], JPEG quality 85
//! down to 45, then pictures scaled to three quarters and to half of the viewport (spike 9.0c: at 5 Mbit/s and below a
//! whole viewport is too large at any quality; a typed character took 2-7 s to show), the last also with every second
//! frame only.
//!
//! # Contract with the page
//!
//! ## Opening, acknowledging, closing, and the messages on `onFrame`
//!
//! As for RDP (`rdp_view.rs`, sections "Opening, acknowledging, closing" and "Messages on `onFrame`"), with the commands
//! named `web_view_*` and `name` a session of the sessions panel with `kind == "web"`:
//! - `web_view_open({name, onFrame})` -> `{view, width, height, control}`; `width` and `height` are the size of the
//!   picture the browser will send (the viewport times the device scale; until the page calls `web_view_resize` the
//!   default viewport of the settings, 1280 x 800). Errors: `session_failed` with `kind` `no_session`;
//! - `web_view_ack({view, count})` after every drawn binary message (the core keeps at most 3 updates unacknowledged);
//! - `web_view_close({view})`;
//! - the binary rectangles are always one whole picture each: `format` 2 (JPEG), `x` = `y` = 0, `width` x `height` the
//!   desktop's size, the flag "last" set. At the scaled levels the JPEG is smaller than the rectangle: draw it scaled to
//!   the rectangle. A `pointer` message may come first; the `size` comes before the first
//!   picture, and a picture of another size (after `web_view_resize`) is announced by a new `size` first. Draw it like
//!   any JPEG rectangle.
//!
//! One view of a session at a time: opening another view of the same session replaces the first (the browser has one
//! screencast per tab). The replaced view's forwarder ends with `closed` and code `ended`.
//!
//! The view follows the session's current tab: when the page opens a tab from the current one, or the current tab
//! closes, the view reopens on the new current tab (a picture of another size is announced by `size`).
//!
//! The `pointer` message: `visible` is true while the user has control (the browser draws no cursor into its pictures,
//! so the page draws a marker); `x`, `y` are the user's last pointer position in picture pixels.
//!
//! The `closed` message's codes are those of `desktop_view.rs`; the web view produces `client_disconnected` (the
//! application ended the session: the user's Disconnect, the agent's close, the end of the login or of the window) and
//! `browser_ended` (the browser died by itself). When the whole login ends the views are closed first and get no
//! message.
//!
//! ## `web_view_resize({name, width, height})`
//!
//! The panel's size changed: the page's viewport becomes `width` x `height` CSS pixels (at least 50, at most 7680 x
//! 4320) and the pictures follow. The device scale stays that of the browser's start. The next picture has the new
//! size (announced by `size`). No error when no view is open.
//!
//! ## The user's input
//!
//! `web_view_input({name, events})`, `events` a list of [`UserInput`] in order, in picture pixels. Taken only while the
//! user has control (`control == "user"`, the row of the session shows it `PAUSED`); otherwise refused with
//! `session_failed`, `kind` `not_paused` and nothing is sent. Returns 0 (the number of events skipped: none are). The
//! page takes control with `web_session_pause` and hands it back with `web_session_resume` (`web.rs`). What the user
//! types is not recorded anywhere: it may be a password. The agent does not see what the user typed: a field the user
//! edited is reported to it as "edited by the user", without its value.
//!
//! The events are those of the VNC view in shape, in picture pixels (`serde` tag `type`):
//! - `{"type":"move","x":X,"y":Y}`: numbers, not clamped by the application (the browser ignores positions outside
//!   the page);
//! - `{"type":"button","button":"left"|"right"|"middle"|"back"|"forward","down":B}`; a second press close in time and
//!   place is a double click;
//! - `{"type":"wheel","vertical":B,"units":N}`: 120 units a notch, positive is up (or right); about 100 CSS pixels a
//!   notch;
//! - `{"type":"key","code":"KeyA","key":"A","down":B}`: `code` is `KeyboardEvent.code`, `key` is `KeyboardEvent.key`
//!   (send the `key` of the `keydown` with its `keyup`). A printable `key` without Ctrl, Alt or Meta held types that
//!   character; Enter types a line break; the other keys act as keys (arrows, Tab, Backspace, Escape, F-keys). The
//!   right Alt key (AltGr) is not a modifier for the browser;
//! - `{"type":"text","text":"zażółć"}`: inserted into the focused field as text, at most 4096 characters. The page
//!   sends a character as text when it is not the plain result of a key press: an AltGr character (`ł`, `@` on a
//!   Polish layout), an input method's result, a paste.
//!
//! At most 1024 events a call; a longer list or a longer text refuses the call with `session_failed`, `kind`
//! `bad_input`.
//!
//! ## The window's own drop-down list
//!
//! The open list of a `<select>` is the browser's own popup and is not in the picture. When the user clicks a drop-down
//! (while in control), the page asks the window for the list and draws its own:
//! - `web_select_options({name})` -> `null` or `{reference, multiple, options: [{index, label, value, selected,
//!   disabled}], bounds}`: the `<select>` that has the focus in the current tab; `bounds` is `{x, y, width, height}` in
//!   picture pixels where the page draws the list (absent when it is not visible). Refused with `not_paused` unless
//!   the user has control. Call it after the click that opened the list;
//! - `web_select_choose({name, reference, index})`: chooses the option `index` of the select `reference` (from
//!   `web_select_options`); the page's `change` event fires as for a user's choice. Refused with `not_paused` unless
//!   the user has control. Errors: `session_failed` with `kind` `no_such_option`, `wrong_element` or `stale_reference`.
//!
//! ## Script dialogs
//!
//! A script dialog (`alert`, `confirm`, `prompt`, `beforeunload`) is not in the picture either. The session's row
//! carries `web.dialog` `{kind, message, default_prompt}` while one is open; `web_dialog_answer({name, accept, text?})`
//! answers it (the user's `text` is for `prompt`). Refused with `not_paused` unless the user has control, with
//! `no_dialog` when none is open. The text is not recorded.

use crate::ui::FrameSink;
use crate::desktop_view::{AckHook, Damage, Rect, Source, Update, ViewOpened, START_LEVEL, WINDOW};
use crate::error::ApiError;
use crate::services::Services;
use partnerit_web::{OptionChoice, Screencast, UserInput, WebError};
use partnerit_web_tools::{Session, WebManager};
use serde::Serialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Longest text of one `text` input event.
const MAX_TEXT: usize = 4096;
/// Most events of one `web_view_input` call.
const MAX_EVENTS: usize = 1024;
/// The largest viewport the page may ask for.
const MAX_VIEWPORT: (u32, u32) = (7680, 4320);
/// How often the view looks whether the session's current tab changed.
const TAB_TICK: Duration = Duration::from_millis(250);

/// The levels of the web view, the best first: the screencast's parameters and the relative size of a picture
/// (spike 9.0c, a scrolled text page: 274, 227, 199, 178, 161 KB at qualities 85 to 45; the scaled sizes are estimates
/// from the area, not measured).
pub const WEB_LEVELS: [(Screencast, f64); 7] = [
    (Screencast { quality: 85, scale: 1.0, every_nth_frame: 1 }, 1.0),
    (Screencast { quality: 75, scale: 1.0, every_nth_frame: 1 }, 0.83),
    (Screencast { quality: 65, scale: 1.0, every_nth_frame: 1 }, 0.73),
    (Screencast { quality: 55, scale: 1.0, every_nth_frame: 1 }, 0.65),
    (Screencast { quality: 45, scale: 1.0, every_nth_frame: 1 }, 0.59),
    (Screencast { quality: 45, scale: 0.75, every_nth_frame: 1 }, 0.36),
    (Screencast { quality: 45, scale: 0.5, every_nth_frame: 2 }, 0.18),
];

fn cast_of(level: usize) -> Screencast {
    WEB_LEVELS[level.min(WEB_LEVELS.len() - 1)].0
}

/// The state a view shares with its commands: the viewport the page asked for, the size of the last picture, the tab
/// the screencast runs on and the view's level.
#[derive(Debug)]
pub struct ViewState {
    pub css: Mutex<(u32, u32)>,
    size: Mutex<(u16, u16)>,
    tab: Mutex<String>,
    level: Mutex<usize>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A web session as a source of the desktop view.
pub struct WebSource {
    session: Arc<Session>,
    state: Arc<ViewState>,
}

impl WebSource {
    pub fn new(session: Arc<Session>, css: (u32, u32), scale: f64) -> (WebSource, Arc<ViewState>) {
        let size = ((f64::from(css.0) * scale).round() as u16, (f64::from(css.1) * scale).round() as u16);
        let state = Arc::new(ViewState { css: Mutex::new(css), size: Mutex::new(size), tab: Mutex::new(String::new()), level: Mutex::new(START_LEVEL) });
        (WebSource { session, state: state.clone() }, state)
    }
}

impl Source for WebSource {
    fn size(&self) -> (u16, u16) {
        *locked(&self.state.size)
    }

    fn damage(&self) -> Box<dyn Damage> {
        Box::new(WebDamage { session: self.session.clone(), state: self.state.clone(), stream: None, tick: tokio::time::interval(TAB_TICK) })
    }

    fn pointer(&self) -> (u16, u16, bool) {
        let tab = locked(&self.state.tab).clone();
        let (x, y) = self.session.web().pointer(&tab);
        (x.clamp(0.0, f64::from(u16::MAX)) as u16, y.clamp(0.0, f64::from(u16::MAX)) as u16, self.session.paused())
    }

    fn end_message(&self) -> Option<String> {
        self.session.web().end_reason().map(|r| r.message())
    }

    fn end_code(&self) -> Option<&'static str> {
        self.session.web().end_reason().map(|r| r.code())
    }

    fn ack_hook(&self) -> Option<AckHook> {
        let (session, state) = (self.session.clone(), self.state.clone());
        Some(Box::new(move |count| {
            let tab = locked(&state.tab).clone();
            session.web().ack_frames(&tab, count);
        }))
    }

    fn levels(&self) -> Vec<f64> {
        WEB_LEVELS.iter().map(|l| l.1).collect()
    }

    fn set_level(&self, level: usize) {
        *locked(&self.state.level) = level;
        let (session, tab) = (self.session.clone(), locked(&self.state.tab).clone());
        // The screencast restarts with the level's parameters; a failure leaves the old ones (the next level change or
        // view tries again).
        crate::rt::spawn(async move {
            let _ = session.web().set_screencast(&tab, cast_of(level)).await;
        });
    }
}

/// The screencast of the session's current tab, as the view's damage stream.
struct WebDamage {
    session: Arc<Session>,
    state: Arc<ViewState>,
    /// Opened at the first call (the library's `view` is async).
    stream: Option<partnerit_web::FrameStream>,
    tick: tokio::time::Interval,
}

impl Damage for WebDamage {
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
        Box::pin(async move {
            loop {
                if self.stream.is_none() {
                    let tab = self.session.current_tab();
                    let css = *locked(&self.state.css);
                    // Before the call, so that an acknowledgement of the first picture finds its tab.
                    *locked(&self.state.tab) = tab.clone();
                    let cast = cast_of(*locked(&self.state.level));
                    match self.session.web().view(&tab, css, WINDOW, cast).await {
                        Ok(s) => self.stream = Some(s),
                        Err(_) => return None,
                    }
                }
                let Some(stream) = self.stream.as_mut() else { continue };
                tokio::select! {
                    frame = stream.next() => match frame {
                        Some(f) => {
                            // The desktop is the viewport's size; a scaled picture is drawn at it.
                            let (w, h) = (f.view_width, f.view_height);
                            *locked(&self.state.size) = (w, h);
                            return Some(Update {
                                width: w,
                                height: h,
                                rects: vec![Rect { x: 0, y: 0, width: w, height: h, rgba: Vec::new(), jpeg: Some(f.jpeg) }],
                            });
                        }
                        None => {
                            // The view ended: the session did, the tab closed (the view moves on), or another view
                            // replaced this one (this one ends).
                            if self.session.web().end_reason().is_some() || self.session.current_tab() == stream.tab() {
                                return None;
                            }
                            self.stream = None;
                        }
                    },
                    _ = self.tick.tick() => {
                        if self.session.current_tab() != stream.tab() {
                            // Dropping the old stream stops only its own screencast.
                            self.stream = None;
                        }
                    }
                }
            }
        })
    }
}

fn web_error(e: WebError) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": e.code(), "detail": e.to_string() }))
}

pub fn no_session(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no web session '{name}'.") }))
}

fn not_paused(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "not_paused", "detail": format!("The agents control web session '{name}': take control (pause) first.") }))
}

/// Sends the page's input to the session, only while the user has control. Returns the number of events skipped (none).
pub fn user_input(mgr: &WebManager, name: &str, input: &[UserInput]) -> Result<usize, ApiError> {
    if input.len() > MAX_EVENTS {
        return Err(ApiError::with("session_failed", json!({"kind": "bad_input", "detail": format!("at most {MAX_EVENTS} events in one call")})));
    }
    if input.iter().any(|e| matches!(e, UserInput::Text { text } if text.chars().count() > MAX_TEXT)) {
        return Err(ApiError::with("session_failed", json!({"kind": "bad_input", "detail": format!("at most {MAX_TEXT} characters of text in one event")})));
    }
    mgr.user_input(name, input).map_err(crate::web::failed)?;
    Ok(0)
}

/// A drop-down's option as the page draws it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectOptionView {
    pub index: usize,
    pub label: String,
    pub value: String,
    pub selected: bool,
    pub disabled: bool,
}

/// The box of the drop-down in picture pixels.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoundsView {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SelectView {
    pub reference: String,
    pub multiple: bool,
    pub options: Vec<SelectOptionView>,
    pub bounds: Option<BoundsView>,
}

fn session_under_user_control(mgr: &WebManager, name: &str) -> Result<Arc<Session>, ApiError> {
    let s = mgr.session(name).ok_or_else(|| no_session(name))?;
    if !s.paused() {
        return Err(not_paused(name));
    }
    Ok(s)
}

/// The focused drop-down of the current tab (the user has control).
pub async fn select_options(mgr: &WebManager, name: &str) -> Result<Option<SelectView>, ApiError> {
    let s = session_under_user_control(mgr, name)?;
    let tab = s.current_tab();
    let info = s.web().focused_select(&tab).await.map_err(web_error)?;
    Ok(info.map(|i| SelectView {
        reference: i.reference,
        multiple: i.multiple,
        options: i.options.into_iter().enumerate().map(|(index, o)| SelectOptionView { index, label: o.label, value: o.value, selected: o.selected, disabled: o.disabled }).collect(),
        bounds: i.bounds.map(|(x, y, width, height)| BoundsView { x, y, width, height }),
    }))
}

/// The user's choice in the window's list (the user has control).
pub async fn select_choose(mgr: &WebManager, name: &str, reference: &str, index: usize) -> Result<(), ApiError> {
    let s = session_under_user_control(mgr, name)?;
    s.web().select_option(reference, &OptionChoice::Index(index)).await.map(|_| ()).map_err(web_error)
}

/// The script dialog open in a tab of the session, if any: its tab and what it says.
pub fn open_dialog(s: &Session) -> Option<(String, partnerit_web::DialogInfo)> {
    s.web().tabs().into_iter().find_map(|t| s.web().dialog(&t.tab).map(|d| (t.tab, d)))
}

/// The user's answer to a script dialog (the user has control). The text of a prompt is not kept.
pub fn dialog_answer(mgr: &WebManager, name: &str, accept: bool, text: Option<&str>) -> Result<(), ApiError> {
    let s = session_under_user_control(mgr, name)?;
    let (tab, _) = open_dialog(&s).ok_or_else(|| ApiError::with("session_failed", json!({"kind": "no_dialog", "detail": "No script dialog is open."})))?;
    s.web().answer_dialog(&tab, accept, text).map_err(web_error)
}

// ---- commands of the page

pub async fn web_view_open(services: &Arc<Services>, name: String, on_frame: Arc<dyn FrameSink>) -> Result<ViewOpened, ApiError> {
    let r = services.require()?;
    let s = r.web.mgr.session(&name).ok_or_else(|| no_session(&name))?;
    Ok(r.web.open_view(s, on_frame))
}

pub async fn web_view_ack(services: &Arc<Services>, view: u64, count: u32) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.web.views.ack(view, count);
    }
    Ok(())
}

pub async fn web_view_close(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.web.views.close(view);
    }
    Ok(())
}

pub async fn web_view_input(services: &Arc<Services>, name: String, events: Vec<UserInput>) -> Result<usize, ApiError> {
    let r = services.require()?;
    user_input(&r.web.mgr, &name, &events)
}

/// The panel's size changed: the viewport and the pictures follow. Nothing happens when no view was opened.
pub async fn resize(layer: &crate::web::WebLayer, name: &str, width: u32, height: u32) -> Result<(), ApiError> {
    let s = layer.mgr.session(name).ok_or_else(|| no_session(name))?;
    let css = (width.clamp(50, MAX_VIEWPORT.0), height.clamp(50, MAX_VIEWPORT.1));
    let Some(state) = layer.view_state(name) else { return Ok(()) };
    *locked(&state.css) = css;
    let tab = locked(&state.tab).clone();
    let tab = if tab.is_empty() { s.current_tab() } else { tab };
    s.web().resize_view(&tab, css).await.map_err(web_error)
}

pub async fn web_view_resize(services: &Arc<Services>, name: String, width: u32, height: u32) -> Result<(), ApiError> {
    let r = services.require()?;
    resize(&r.web, &name, width, height).await
}

pub async fn web_select_options(services: &Arc<Services>, name: String) -> Result<Option<SelectView>, ApiError> {
    let r = services.require()?;
    select_options(&r.web.mgr, &name).await
}

pub async fn web_select_choose(services: &Arc<Services>, name: String, reference: String, index: usize) -> Result<(), ApiError> {
    let r = services.require()?;
    select_choose(&r.web.mgr, &name, &reference, index).await
}

pub async fn web_dialog_answer(services: &Arc<Services>, name: String, accept: bool, text: Option<String>) -> Result<(), ApiError> {
    let r = services.require()?;
    dialog_answer(&r.web.mgr, &name, accept, text.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_events_have_the_vnc_shape_and_a_polish_text_survives() {
        let input: Vec<UserInput> = serde_json::from_value(json!([
            {"type": "move", "x": 12, "y": 30.5},
            {"type": "button", "button": "left", "down": true},
            {"type": "button", "button": "back", "down": false},
            {"type": "wheel", "vertical": true, "units": -120},
            {"type": "key", "code": "KeyA", "key": "A", "down": true},
            {"type": "key", "code": "Enter", "down": false},
            {"type": "text", "text": "zażółć gęślą jaźń @"},
        ]))
        .unwrap();
        assert_eq!(input.len(), 7);
        assert_eq!(input[6], UserInput::Text { text: "zażółć gęślą jaźń @".into() });
        for bad in [json!([{"type": "button", "button": "thumb", "down": true}]), json!([{"type": "combo", "name": "ctrl+c"}])] {
            assert!(serde_json::from_value::<Vec<UserInput>>(bad).is_err());
        }
    }
}
