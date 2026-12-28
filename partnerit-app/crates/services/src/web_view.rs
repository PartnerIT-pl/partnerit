//! The view of a web session's page in the window (work package 8.3): pictures to the page, and the user's mouse and
//! keyboard back while the user has control. The counterpart of `rdp_view.rs` and `vnc_view.rs`; the frame transport is
//! the same code (`desktop_view.rs`), so the page draws all three with one piece of code.
//!
//! The page is a picture: the browser (`partnerit-web`, an installed Chromium-family browser, headless) gives its
//! screencast as whole pictures of the viewport, lossless (PNG). The core decodes each and the view's encoder
//! (`desktop_view.rs`, `partnerit-picture`) sends only what changed against the previous one, as for RDP and VNC: a
//! typed character costs its rectangle, a scrolled page a copy and the new lines, text stays exact, and photos go as
//! JPEG at the view's level. The browser sends the next picture only when the page has drawn an update (the library
//! holds at most 3 unacknowledged; so does the core), or at once when a picture changed nothing.
//!
//! Work package 9.10 had the browser encode JPEG and scaled the pictures down on a slow link (levels at three quarters
//! and half of the viewport, every second frame), because a whole viewport went for every change; since 9.10c the
//! levels are the JPEG qualities of the other views, and the pictures keep the viewport's size (spike 9.10b: the
//! changes of a user interface are a few kilobytes; a scaled picture would make every frame differ everywhere). The
//! cost moved to the browser (PNG instead of JPEG) and the core (decoding it), measured in the work package's report.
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
//! - the binary messages are those of every desktop view (`rdp_view.rs`, "Messages on `onFrame`"): the first update
//!   is a key picture of the whole page, then what changed. The `size` comes before the first picture, and a picture
//!   of another size (after `web_view_resize`) is announced by a new `size` first; a `pointer` message may come
//!   first.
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
//! The message `{"type":"copied"}`: the person copied text in the page within five seconds of a press, by the browser's own
//! copying or a button of the page; one a press. `web_clipboard_get` (`clipboard.rs`) gives the text once.
//!
//! The `closed` message's codes are those of `desktop_view.rs`: who or what ended the session, as for RDP and VNC, and
//! `browser_ended` when the browser died by itself. When the whole login ends the views are closed first and get no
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
//!   Polish layout), an input method's result;
//! - `{"type":"paste","text":"..."}`: the person's paste, at most 1 MiB of UTF-8 (the window checks it too, since a refusal
//!   on the stream is not reported): the page gets a real `paste` event with it, and the events after it wait until it has.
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
//! carries `web.dialog` `{number, origin?, kind, message, default_prompt}` while one is open; `web_dialog_answer({name, number?, accept, text?})`
//! answers it (the user's `text` is for `prompt`). Refused with `not_paused` unless the user has control, with
//! `no_dialog` when none is open. The text is not recorded.

use crate::ui::FrameSink;
use crate::desktop_view::{AckHook, Damage, Rect, Source, Update, ViewOpened, WINDOW};
use crate::error::ApiError;
use crate::services::Services;
use partnerit_web::{Screencast, UserInput, WebError};
use partnerit_web_tools::{Session, WebManager};
use serde::Serialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Longest text of one `text` input event.
const MAX_TEXT: usize = 4096;
/// The options of a drop-down list the window draws, and the length of one: a page can have any number of them.
const MAX_OPTIONS: usize = 1000;
const OPTION_CHARS: usize = 200;
/// Most events of one `web_view_input` call.
const MAX_EVENTS: usize = 1024;
/// The largest viewport the page may ask for.
const MAX_VIEWPORT: (u32, u32) = (7680, 4320);
/// How often the view looks whether the session's current tab changed.
const TAB_TICK: Duration = Duration::from_millis(250);

/// The state a view shares with its commands: the viewport the page asked for, the size of the last picture and the
/// tab the screencast runs on.
#[derive(Debug)]
pub struct ViewState {
    pub css: Mutex<(u32, u32)>,
    size: Mutex<(u16, u16)>,
    tab: Mutex<String>,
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
        let state = Arc::new(ViewState { css: Mutex::new(css), size: Mutex::new(size), tab: Mutex::new(String::new()) });
        (WebSource { session, state: state.clone() }, state)
    }
}

impl Source for WebSource {
    fn size(&self) -> (u16, u16) {
        *locked(&self.state.size)
    }

    fn damage(&self) -> Box<dyn Damage> {
        Box::new(WebDamage { session: self.session.clone(), state: self.state.clone(), stream: None, opening: None, tick: tokio::time::interval(TAB_TICK), decoding: None })
    }

    fn pointer(&self) -> (u16, u16, bool) {
        let tab = locked(&self.state.tab).clone();
        let (x, y) = self.session.web().pointer(&tab);
        (x.clamp(0.0, f64::from(u16::MAX)) as u16, y.clamp(0.0, f64::from(u16::MAX)) as u16, self.session.paused())
    }

    fn copies(&self) -> u64 {
        self.session.web().copies()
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

}

type Opening = Pin<Box<dyn Future<Output = Result<partnerit_web::FrameStream, WebError>> + Send>>;

/// The screencast of the session's current tab, as the view's damage stream.
struct WebDamage {
    session: Arc<Session>,
    state: Arc<ViewState>,
    /// Opened at the first call (the library's `view` is async).
    stream: Option<partnerit_web::FrameStream>,
    /// The screencast being opened. Kept here for the reason `decoding` is: the forwarder drops `next` at every
    /// tick of the pointer, and an opening that takes longer than a tick has to go on, not begin again.
    opening: Option<Opening>,
    tick: tokio::time::Interval,
    /// The picture being decoded, with its tab. Kept here, not in `next`'s future: the forwarder polls `next` in a
    /// `select!` that drops it when the pointer's tick comes first, and a picture dropped mid-decode would never be
    /// acknowledged to the browser, which then stops after its three unacknowledged frames.
    decoding: Option<(String, tokio::task::JoinHandle<Option<(u16, u16, Vec<u8>)>>)>,
}

impl Damage for WebDamage {
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
        Box::pin(async move {
            loop {
                // Awaiting the handle through `&mut` is cancel-safe: a dropped `next` leaves it to the next call.
                if let Some((_, handle)) = self.decoding.as_mut() {
                    let decoded = handle.await;
                    let (tab, _) = self.decoding.take().expect("set above");
                    match decoded {
                        Ok(Some((w, h, rgba))) => {
                            *locked(&self.state.size) = (w, h);
                            return Some(Update { width: w, height: h, rects: vec![Rect { x: 0, y: 0, width: w, height: h, rgba }] });
                        }
                        // A picture that does not decode is skipped, and counts as drawn so the browser goes on.
                        _ => self.session.web().ack_frames(&tab, 1),
                    }
                }
                if self.stream.is_none() {
                    let (session, state) = (&self.session, &self.state);
                    let opening = self.opening.get_or_insert_with(|| {
                        let (session, tab, css) = (session.clone(), session.current_tab(), *locked(&state.css));
                        // Before the call, so that an acknowledgement of the first picture finds its tab.
                        *locked(&state.tab) = tab.clone();
                        Box::pin(async move { session.web().view(&tab, css, WINDOW, Screencast::default()).await })
                    });
                    let opened = opening.await;
                    self.opening = None;
                    match opened {
                        Ok(s) => self.stream = Some(s),
                        Err(_) => return None,
                    }
                }
                let Some(stream) = self.stream.as_mut() else { continue };
                tokio::select! {
                    frame = stream.next() => match frame {
                        Some(f) => {
                            // Decoded off the runtime's threads (a full viewport takes some milliseconds); the loop's
                            // start waits for it.
                            let tab = f.tab.clone();
                            self.decoding = Some((tab, tokio::task::spawn_blocking(move || png_rgba(&f.png))));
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

/// A PNG as RGBA with its size; `None` when it does not decode or is larger than a desktop can be.
fn png_rgba(png: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
    let mut d = png::Decoder::new(std::io::Cursor::new(png));
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().ok()?;
    let mut buf = vec![0; r.output_buffer_size()?];
    let info = r.next_frame(&mut buf).ok()?;
    let (w, h) = (u16::try_from(info.width).ok()?, u16::try_from(info.height).ok()?);
    let n = usize::from(w) * usize::from(h);
    let px = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => px.to_vec(),
        png::ColorType::Rgb => px.chunks_exact(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        png::ColorType::Grayscale => px.iter().flat_map(|v| [*v, *v, *v, 255]).collect(),
        png::ColorType::GrayscaleAlpha => px.chunks_exact(2).flat_map(|p| [p[0], p[0], p[0], 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    (rgba.len() == n * 4).then_some((w, h, rgba))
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
    /// The first [`MAX_OPTIONS`].
    pub options: Vec<SelectOptionView>,
    /// How many are not listed.
    pub more: usize,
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
    let said = |text: &str, max: usize| crate::sessions::page_text(text, max, |t| s.web().without_secrets(t));
    Ok(info.map(|i| SelectView {
        reference: i.reference,
        multiple: i.multiple,
        more: i.options.len().saturating_sub(MAX_OPTIONS),
        options: i
            .options
            .into_iter()
            .enumerate()
            .take(MAX_OPTIONS)
            .map(|(index, o)| SelectOptionView { index, label: said(&o.label, OPTION_CHARS), value: said(&o.value, OPTION_CHARS), selected: o.selected, disabled: o.disabled })
            .collect(),
        bounds: i.bounds.map(|(x, y, width, height)| BoundsView { x, y, width, height }),
    }))
}

/// The user's choice in the window's list (the user has control).
pub async fn select_choose(mgr: &WebManager, name: &str, reference: &str, index: usize) -> Result<(), ApiError> {
    let s = session_under_user_control(mgr, name)?;
    s.web().choose_option(reference, index).await.map_err(web_error)
}

/// The script dialog the person is shown: the first one opened of those open in the session's tabs, with its tab. The
/// answer goes to the same one; a page that opens another dialog meanwhile does not get it.
pub fn open_dialog(s: &Session) -> Option<(String, partnerit_web::DialogInfo)> {
    s.web().first_dialog().map(|d| (d.tab.clone(), d))
}

/// The user's answer to a script dialog (the user has control). The text of a prompt is not kept.
pub fn dialog_answer(mgr: &WebManager, name: &str, number: Option<u64>, accept: bool, text: Option<&str>) -> Result<(), ApiError> {
    let s = session_under_user_control(mgr, name)?;
    let (tab, _) = open_dialog(&s).filter(|(_, d)| number.is_none_or(|n| n == d.number)).ok_or_else(|| ApiError::with("session_failed", json!({"kind": "no_dialog", "detail": "The script dialog that was shown is not open any more."})))?;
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

/// The page asks for a key picture (`{"type":"refresh"}` on the view's stream): it lost messages or could not draw one.
pub async fn web_view_refresh(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.web.views.refresh(view);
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

pub async fn web_dialog_answer(services: &Arc<Services>, name: String, number: Option<u64>, accept: bool, text: Option<String>) -> Result<(), ApiError> {
    let r = services.require()?;
    dialog_answer(&r.web.mgr, &name, number, accept, text.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG of `w` x `h` pixels of colour type `ct` (RGB or RGBA), pixel i of value i.
    fn png_of(w: u32, h: u32, ct: png::ColorType) -> Vec<u8> {
        let n = if ct == png::ColorType::Rgb { 3 } else { 4 };
        let data: Vec<u8> = (0..w * h * n).map(|i| (i / n) as u8).collect();
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(ct);
        e.set_depth(png::BitDepth::Eight);
        e.write_header().unwrap().write_image_data(&data).unwrap();
        out
    }

    #[test]
    fn the_browsers_pngs_become_rgba() {
        for ct in [png::ColorType::Rgb, png::ColorType::Rgba] {
            let (w, h, rgba) = png_rgba(&png_of(40, 30, ct)).expect("decodes");
            assert_eq!((w, h, rgba.len()), (40, 30, 40 * 30 * 4), "{ct:?}");
            assert_eq!(&rgba[4 * 7..4 * 8], &[7, 7, 7, if ct == png::ColorType::Rgb { 255 } else { 7 }], "{ct:?}");
        }
        assert!(png_rgba(b"not a png").is_none());
    }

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
            {"type": "paste", "text": "FAKE line 1\nline 2"},
        ]))
        .unwrap();
        assert_eq!(input.len(), 8);
        assert_eq!(input[7], UserInput::Paste { text: "FAKE line 1\nline 2".into() });
        assert_eq!(input[6], UserInput::Text { text: "zażółć gęślą jaźń @".into() });
        for bad in [json!([{"type": "button", "button": "thumb", "down": true}]), json!([{"type": "combo", "name": "ctrl+c"}])] {
            assert!(serde_json::from_value::<Vec<UserInput>>(bad).is_err());
        }
    }
}
