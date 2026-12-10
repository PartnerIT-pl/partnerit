//! The view of an RDP session's desktop in the window (work package 2.3): frames to the page, and the user's mouse and
//! keyboard back while the user has control.
//!
//! The original opened `vncviewer` on the Xvnc screen of the session (`rdp.sh view`); it was view-only while the agent
//! had control and took the human's input after `rdp.sh pause`. Here the desktop is the RDP client's frame buffer, and
//! the view is a canvas in the page.
//!
//! # Contract with the page
//!
//! ## Opening, acknowledging, closing
//!
//! - `rdp_view_open({name, onFrame})` → [`ViewOpened`] `{view, width, height, control}`. `name` is the RDP session's
//!   name from the sessions panel (`kind == "rdp"`), `onFrame` a Tauri `Channel`. `control` is `agent` (view only) or
//!   `user` (the agents are paused; input is taken) at the moment of opening; afterwards the page follows the session's
//!   row in the `sessions` event (`state` `PAUSED` and `paused` mean the user has control). Several views of one
//!   session may be open (each its own `view` number). Errors: `session_failed` with `kind` `no_session`.
//! - `rdp_view_ack({view, count})`: the page drew `count` binary messages of this view (call it after `drawImage` or
//!   `putImageData` returned). At most [`WINDOW`] binary messages are unacknowledged; then Rust waits, and the changes
//!   meanwhile are merged into fewer, larger rectangles (the client library bounds them to one desktop's worth), so a
//!   slow page never makes memory grow and always catches up with the current picture.
//! - `rdp_view_close({view})`: the page closed the view (tab closed, view hidden). Idempotent. A view also ends when
//!   the session ends (then a `closed` message is the last one) and when the login ends.
//!
//! ## Messages on `onFrame`
//!
//! Binary messages (`ArrayBuffer`) are changed rectangles of the desktop, in order. Header of [`HEADER`] bytes,
//! little-endian:
//!
//! | offset | type | field |
//! |---|---|---|
//! | 0 | u8 | format: [`FORMAT_RAW`] (1) RGBA, 4 bytes a pixel, rows top to bottom, alpha 255; [`FORMAT_JPEG`] (2) a baseline JPEG |
//! | 1 | u8 | flags: bit 0 set on the last rectangle of one update (draw, or present a back buffer, after it) |
//! | 2 | u16 | x of the rectangle on the desktop |
//! | 4 | u16 | y |
//! | 6 | u16 | width |
//! | 8 | u16 | height |
//! | 10 | u16 | desktop width when this was sent |
//! | 12 | u16 | desktop height |
//! | 14 | u16 | reserved, 0 |
//!
//! The payload follows the header. Draw a raw rectangle with `new ImageData(new Uint8ClampedArray(buf, 16, w*h*4), w,
//! h)` and `putImageData(img, x, y)`; a JPEG with `createImageBitmap(new Blob([new Uint8Array(buf, 16)], {type:
//! "image/jpeg"}))` and `drawImage(bitmap, x, y)`. Acknowledge every binary message, whatever its format.
//!
//! JSON messages (strings; they take no place in the window):
//! - `{"type":"size","width":W,"height":H}`: the desktop has this size from now on (sent before the first rectangle
//!   and after every change; the rectangles that follow cover the whole new desktop). Resize the canvas.
//! - `{"type":"pointer","x":X,"y":Y,"visible":B}`: where the session's pointer is (the agent's or the server's last
//!   move). The pointer is not drawn into the frames; the page draws a marker (its shape is not sent yet).
//! - `{"type":"closed","reason":"..."}`: the session ended (English text from the client library); last message.
//!
//! The first rectangles after opening cover the whole desktop.
//!
//! ## The user's input
//!
//! `rdp_view_input({name, events})`, `events` a list of [`UserInput`] in order, desktop coordinates (the page maps
//! from the scaled canvas). Taken only while the user has control (`control == "user"`, the session's row shows it
//! paused); otherwise refused with `session_failed`, `kind` `not_paused` and nothing is sent. Returns the number of
//! events skipped (an unknown key `code`). The page takes control with `rdp_session_pause` and hands it back with
//! `rdp_session_resume` (`rdp.rs`). What the user types is not recorded anywhere: it may be a password.
//!
//! # Frame format and rate (spike 0.7, `docs/spikes/render.md`)
//!
//! The spike chose JPEG over a `Channel`, at most 3 frames in flight acknowledged after drawing, and only changed
//! rectangles where the decoder reports them. A rectangle of at most [`RAW_MAX_PIXELS`] pixels goes raw instead: the
//! JPEG header and the encoding cost more than the pixels there (a typed character, a blinking caret), and raw is
//! lossless. The rate is not fixed: a new rectangle goes as soon as the window has room, so the page's drawing speed
//! sets the rate.

use crate::error::ApiError;
use crate::services::Services;
use partnerit_rdp::{FrameUpdate, InputEvent, Key, Modifier, MouseButton, Region, Scancode, Session};
use partnerit_rdp_tools::RdpManager;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;
use tokio::sync::{watch, Semaphore};

/// Binary messages a view may have unacknowledged (spike 0.7: 3 frames in flight).
pub const WINDOW: usize = 3;
/// Bytes of the header of a binary message.
pub const HEADER: usize = 16;
pub const FORMAT_RAW: u8 = 1;
pub const FORMAT_JPEG: u8 = 2;
/// Flag of the last rectangle of an update.
pub const FLAG_LAST: u8 = 1;
/// The largest rectangle sent raw (64 KiB of pixels).
pub const RAW_MAX_PIXELS: usize = 128 * 128;
/// JPEG quality (spike 0.7 measured 80).
pub const JPEG_QUALITY: u8 = 80;
/// How often the pointer position is looked at when nothing else changes.
const POINTER_TICK: Duration = Duration::from_millis(100);
/// Longest text of one `text` input event.
const MAX_TEXT: usize = 4096;
/// Most events of one `rdp_view_input` call.
const MAX_EVENTS: usize = 1024;

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Size { width: u16, height: u16 },
    Pointer { x: u16, y: u16, visible: bool },
    Closed { reason: String },
}

fn json_message(c: &Control) -> InvokeResponseBody {
    InvokeResponseBody::Json(serde_json::to_string(c).expect("control messages serialize"))
}

/// One rectangle as a binary message: the header, then the pixels raw or as a JPEG.
pub fn encode_region(r: &Region, desktop: (u16, u16), last: bool) -> Vec<u8> {
    let pixels = usize::from(r.width) * usize::from(r.height);
    let mut out = Vec::with_capacity(HEADER + if pixels <= RAW_MAX_PIXELS { pixels * 4 } else { pixels / 4 });
    out.extend_from_slice(&[0u8; HEADER]);
    let mut format = FORMAT_RAW;
    if pixels > RAW_MAX_PIXELS {
        let mut jpeg = Vec::with_capacity(pixels / 4);
        match jpeg_encoder::Encoder::new(&mut jpeg, JPEG_QUALITY).encode(&r.rgba, r.width, r.height, jpeg_encoder::ColorType::Rgba) {
            Ok(()) => {
                format = FORMAT_JPEG;
                out.extend_from_slice(&jpeg);
            }
            // Not expected (the size is checked by the library); the rectangle then goes raw.
            Err(_) => out.extend_from_slice(&r.rgba),
        }
    } else {
        out.extend_from_slice(&r.rgba);
    }
    out[0] = format;
    out[1] = if last { FLAG_LAST } else { 0 };
    for (i, v) in [r.x, r.y, r.width, r.height, desktop.0, desktop.1, 0].into_iter().enumerate() {
        out[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// The page's open view.
struct PageView {
    window: Arc<Semaphore>,
    /// Dropping it ends the forwarder.
    _cancel: watch::Sender<()>,
}

/// The open views of one login.
#[derive(Default)]
pub struct Views {
    open: Mutex<BTreeMap<u64, PageView>>,
    next: AtomicU64,
}

/// What `rdp_view_open` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewOpened {
    pub view: u64,
    pub width: u16,
    pub height: u16,
    /// `agent` (view only) or `user`.
    pub control: &'static str,
}

impl Views {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, PageView>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Starts sending the session's desktop to `channel`.
    pub fn open(&self, session: Arc<Session>, paused: bool, channel: Channel<InvokeResponseBody>) -> ViewOpened {
        let view = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let window = Arc::new(Semaphore::new(WINDOW));
        let (cancel, cancelled) = watch::channel(());
        let (width, height) = session.size();
        tauri::async_runtime::spawn(forward(session, channel, window.clone(), cancelled));
        self.lock().insert(view, PageView { window, _cancel: cancel });
        ViewOpened { view, width, height, control: if paused { "user" } else { "agent" } }
    }

    /// The page drew `count` binary messages. The window never grows past [`WINDOW`], whatever the page claims.
    pub fn ack(&self, view: u64, count: u32) {
        if let Some(v) = self.lock().get(&view) {
            let room = WINDOW.saturating_sub(v.window.available_permits());
            v.window.add_permits((count as usize).min(room));
        }
    }

    pub fn close(&self, view: u64) {
        self.lock().remove(&view);
    }

    /// The end of the login.
    pub fn close_all(&self) {
        self.lock().clear();
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.lock().len()
    }
}

/// Sends the desktop's changes until the session ends, the page goes, or the view is closed.
async fn forward(session: Arc<Session>, ch: Channel<InvokeResponseBody>, window: Arc<Semaphore>, mut cancelled: watch::Receiver<()>) {
    let mut stream = session.damage();
    let mut size = (0u16, 0u16);
    let mut pointer: Option<(u16, u16, bool)> = None;
    let mut tick = tokio::time::interval(POINTER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let send_pointer = |pointer: &mut Option<(u16, u16, bool)>| -> bool {
        let p = session.pointer();
        let now = (p.x, p.y, p.visible);
        if *pointer != Some(now) {
            *pointer = Some(now);
            return ch.send(json_message(&Control::Pointer { x: p.x, y: p.y, visible: p.visible })).is_ok();
        }
        true
    };
    loop {
        let update: FrameUpdate = tokio::select! {
            _ = cancelled.changed() => return,
            _ = tick.tick() => {
                if !send_pointer(&mut pointer) {
                    return;
                }
                continue;
            }
            u = stream.next() => match u {
                Some(u) => u,
                None => {
                    let reason = session.end_reason().map(|r| r.message()).unwrap_or_else(|| "the session ended".into());
                    let _ = ch.send(json_message(&Control::Closed { reason }));
                    return;
                }
            },
        };
        if (update.width, update.height) != size {
            size = (update.width, update.height);
            if ch.send(json_message(&Control::Size { width: size.0, height: size.1 })).is_err() {
                return;
            }
        }
        let n = update.regions.len();
        for (i, region) in update.regions.into_iter().enumerate() {
            tokio::select! {
                _ = cancelled.changed() => return,
                permit = window.acquire() => match permit {
                    Ok(p) => p.forget(),
                    Err(_) => return,
                },
            }
            let last = i + 1 == n;
            let msg = match tokio::task::spawn_blocking(move || encode_region(&region, size, last)).await {
                Ok(m) => m,
                Err(_) => return,
            };
            if ch.send(InvokeResponseBody::Raw(msg)).is_err() {
                return;
            }
        }
        if !send_pointer(&mut pointer) {
            return;
        }
    }
}

// ---- the user's input

/// One input event of the page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UserInput {
    /// The pointer moved to `x`, `y` (desktop coordinates; clamped to the desktop).
    Move { x: i32, y: i32 },
    /// `button`: `left`, `right`, `middle`, `back`, `forward`.
    Button { button: String, down: bool },
    /// Wheel units, 120 a notch; positive is away from the user (up) or to the right (`vertical: false`). The page
    /// negates `WheelEvent.deltaY`.
    Wheel { vertical: bool, units: i32 },
    /// A physical key by `KeyboardEvent.code` (`KeyA`, `ShiftLeft`, `Enter`, `Numpad5`, ...): the session's keyboard
    /// layout decides the character, as on a real keyboard.
    Key { code: String, down: bool },
    /// Text as Unicode key events (an input method's result, a paste the user typed into the view). At most 4096
    /// characters.
    Text { text: String },
    /// A key combination the browser or the operating system would catch, by name: `ctrl+alt+delete`, `win+r`,
    /// `alt+tab`, ... (the names of `tmux_rdp_key`).
    Combo { name: String },
}

/// The set-1 scan code of a `KeyboardEvent.code`.
pub fn scancode_of(code: &str) -> Option<Scancode> {
    const LETTERS: [(&str, u8); 26] = [
        ("Q", 0x10), ("W", 0x11), ("E", 0x12), ("R", 0x13), ("T", 0x14), ("Y", 0x15), ("U", 0x16), ("I", 0x17), ("O", 0x18), ("P", 0x19),
        ("A", 0x1E), ("S", 0x1F), ("D", 0x20), ("F", 0x21), ("G", 0x22), ("H", 0x23), ("J", 0x24), ("K", 0x25), ("L", 0x26),
        ("Z", 0x2C), ("X", 0x2D), ("C", 0x2E), ("V", 0x2F), ("B", 0x30), ("N", 0x31), ("M", 0x32),
    ];
    if let Some(l) = code.strip_prefix("Key") {
        return LETTERS.iter().find(|(n, _)| *n == l).map(|(_, c)| Scancode::new(*c));
    }
    if let Some(d) = code.strip_prefix("Digit") {
        let d: u8 = d.parse().ok().filter(|d| *d <= 9)?;
        return Some(Scancode::new(if d == 0 { 0x0B } else { 0x01 + d }));
    }
    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse::<u8>().ok()) {
        return Key::F(n).scancode();
    }
    let (c, e) = match code {
        "Escape" => (0x01, false),
        "Minus" => (0x0C, false),
        "Equal" => (0x0D, false),
        "Backspace" => (0x0E, false),
        "Tab" => (0x0F, false),
        "BracketLeft" => (0x1A, false),
        "BracketRight" => (0x1B, false),
        "Enter" => (0x1C, false),
        "ControlLeft" => (0x1D, false),
        "Semicolon" => (0x27, false),
        "Quote" => (0x28, false),
        "Backquote" => (0x29, false),
        "ShiftLeft" => (0x2A, false),
        "Backslash" => (0x2B, false),
        "Comma" => (0x33, false),
        "Period" => (0x34, false),
        "Slash" => (0x35, false),
        "ShiftRight" => (0x36, false),
        "NumpadMultiply" => (0x37, false),
        "AltLeft" => (0x38, false),
        "Space" => (0x39, false),
        "CapsLock" => (0x3A, false),
        "NumLock" => (0x45, false),
        "ScrollLock" => (0x46, false),
        "Numpad7" => (0x47, false),
        "Numpad8" => (0x48, false),
        "Numpad9" => (0x49, false),
        "NumpadSubtract" => (0x4A, false),
        "Numpad4" => (0x4B, false),
        "Numpad5" => (0x4C, false),
        "Numpad6" => (0x4D, false),
        "NumpadAdd" => (0x4E, false),
        "Numpad1" => (0x4F, false),
        "Numpad2" => (0x50, false),
        "Numpad3" => (0x51, false),
        "Numpad0" => (0x52, false),
        "NumpadDecimal" => (0x53, false),
        "IntlBackslash" => (0x56, false),
        "IntlRo" => (0x73, false),
        "IntlYen" => (0x7D, false),
        "NumpadEnter" => (0x1C, true),
        "ControlRight" => (0x1D, true),
        "NumpadDivide" => (0x35, true),
        "PrintScreen" => (0x37, true),
        "AltRight" => (0x38, true),
        "Home" => (0x47, true),
        "ArrowUp" => (0x48, true),
        "PageUp" => (0x49, true),
        "ArrowLeft" => (0x4B, true),
        "ArrowRight" => (0x4D, true),
        "End" => (0x4F, true),
        "ArrowDown" => (0x50, true),
        "PageDown" => (0x51, true),
        "Insert" => (0x52, true),
        "Delete" => (0x53, true),
        "MetaLeft" | "OSLeft" => (0x5B, true),
        "MetaRight" | "OSRight" => (0x5C, true),
        "ContextMenu" => (0x5D, true),
        _ => return None,
    };
    Some(Scancode { code: c, extended: e })
}

fn modifier_key(m: Modifier) -> Key {
    match m {
        Modifier::Ctrl => Key::LeftCtrl,
        Modifier::Alt => Key::LeftAlt,
        Modifier::Shift => Key::LeftShift,
        Modifier::Win => Key::LeftWin,
    }
}

/// Why the page's input was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

/// The page's events as RDP input events, and how many were skipped (unknown key codes). A malformed event (an unknown
/// button, text too long, an unknown combination) refuses the whole call: nothing is sent.
pub fn to_events(input: &[UserInput], desktop: (u16, u16)) -> Result<(Vec<InputEvent>, usize), InputError> {
    if input.len() > MAX_EVENTS {
        return Err(InputError(format!("at most {MAX_EVENTS} events in one call")));
    }
    let clamp = |v: i32, max: u16| v.clamp(0, i32::from(max.max(1)) - 1) as u16;
    let mut out = Vec::new();
    let mut skipped = 0;
    for e in input {
        match e {
            UserInput::Move { x, y } => out.push(InputEvent::MouseMove { x: clamp(*x, desktop.0), y: clamp(*y, desktop.1) }),
            UserInput::Button { button, down } => {
                let button = match button.as_str() {
                    "left" => MouseButton::Left,
                    "right" => MouseButton::Right,
                    "middle" => MouseButton::Middle,
                    "back" => MouseButton::X1,
                    "forward" => MouseButton::X2,
                    _ => return Err(InputError("unknown mouse button".into())),
                };
                out.push(InputEvent::MouseButton { button, down: *down });
            }
            UserInput::Wheel { vertical, units } => {
                out.push(InputEvent::Wheel { vertical: *vertical, units: (*units).clamp(-32768, 32767) as i16 });
            }
            UserInput::Key { code, down } => match scancode_of(code) {
                Some(scancode) => out.push(InputEvent::Key { scancode, down: *down }),
                None => skipped += 1,
            },
            UserInput::Text { text } => {
                if text.chars().count() > MAX_TEXT {
                    return Err(InputError(format!("at most {MAX_TEXT} characters of text in one event")));
                }
                for ch in text.chars() {
                    out.push(InputEvent::Unicode { ch, down: true });
                    out.push(InputEvent::Unicode { ch, down: false });
                }
            }
            UserInput::Combo { name } => {
                let combo = partnerit_rdp_tools::keys::parse(name).map_err(InputError)?;
                let keys: Vec<Scancode> = combo.modifiers.iter().map(|m| modifier_key(*m)).chain([combo.key]).filter_map(Key::scancode).collect();
                out.extend(keys.iter().map(|s| InputEvent::Key { scancode: *s, down: true }));
                out.extend(keys.iter().rev().map(|s| InputEvent::Key { scancode: *s, down: false }));
            }
        }
    }
    Ok((out, skipped))
}

/// Sends the page's input to the session, only while the user has control.
pub async fn user_input(mgr: &RdpManager, name: &str, input: &[UserInput]) -> Result<usize, ApiError> {
    let session = mgr.session(name).ok_or_else(|| no_session(name))?;
    let (events, skipped) = to_events(input, session.rdp().size()).map_err(|e| ApiError::with("session_failed", json!({"kind": "bad_input", "detail": e.0})))?;
    mgr.user_input(name, &events).await.map_err(crate::rdp::failed)?;
    Ok(skipped)
}

pub(crate) fn no_session(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no RDP session '{name}'.") }))
}

// ---- commands of the page

#[tauri::command]
pub async fn rdp_view_open(services: State<'_, Arc<Services>>, name: String, on_frame: Channel<InvokeResponseBody>) -> Result<ViewOpened, ApiError> {
    let r = services.require()?;
    let s = r.rdp.mgr.session(&name).ok_or_else(|| no_session(&name))?;
    Ok(r.rdp.views.open(s.rdp().clone(), s.paused(), on_frame))
}

#[tauri::command]
pub async fn rdp_view_ack(services: State<'_, Arc<Services>>, view: u64, count: u32) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.rdp.views.ack(view, count);
    }
    Ok(())
}

#[tauri::command]
pub async fn rdp_view_close(services: State<'_, Arc<Services>>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.rdp.views.close(view);
    }
    Ok(())
}

#[tauri::command]
pub async fn rdp_view_input(services: State<'_, Arc<Services>>, name: String, events: Vec<UserInput>) -> Result<usize, ApiError> {
    let r = services.require()?;
    user_input(&r.rdp.mgr, &name, &events).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(w: u16, h: u16) -> Region {
        let mut rgba = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
        for y in 0..h {
            for x in 0..w {
                rgba.extend_from_slice(&[(x % 256) as u8, (y % 256) as u8, ((x / 7 + y / 5) % 256) as u8, 255]);
            }
        }
        Region { x: 10, y: 20, width: w, height: h, rgba }
    }

    fn header(m: &[u8]) -> (u8, u8, [u16; 7]) {
        let mut v = [0u16; 7];
        for (i, x) in v.iter_mut().enumerate() {
            *x = u16::from_le_bytes([m[2 + i * 2], m[3 + i * 2]]);
        }
        (m[0], m[1], v)
    }

    #[test]
    fn small_rectangles_go_raw_and_large_ones_as_jpeg_with_the_same_header() {
        let small = encode_region(&region(16, 20), (1024, 768), false);
        assert_eq!(header(&small), (FORMAT_RAW, 0, [10, 20, 16, 20, 1024, 768, 0]));
        assert_eq!(small.len(), HEADER + 16 * 20 * 4);

        let big = encode_region(&region(400, 300), (1024, 768), true);
        assert_eq!(header(&big), (FORMAT_JPEG, FLAG_LAST, [10, 20, 400, 300, 1024, 768, 0]));
        assert_eq!(&big[HEADER..HEADER + 2], &[0xFF, 0xD8], "a JPEG starts with SOI");
        assert_eq!(&big[big.len() - 2..], &[0xFF, 0xD9], "and ends with EOI");
        assert!(big.len() < HEADER + 400 * 300 * 4 / 4, "JPEG is smaller than a quarter of raw: {}", big.len());
    }

    #[test]
    fn key_codes_map_to_set_one_scan_codes() {
        assert_eq!(scancode_of("KeyA"), Some(Scancode::new(0x1E)));
        assert_eq!(scancode_of("KeyQ"), Some(Scancode::new(0x10)));
        assert_eq!(scancode_of("KeyM"), Some(Scancode::new(0x32)));
        assert_eq!(scancode_of("Digit1"), Some(Scancode::new(0x02)));
        assert_eq!(scancode_of("Digit0"), Some(Scancode::new(0x0B)));
        assert_eq!(scancode_of("F1"), Some(Scancode::new(0x3B)));
        assert_eq!(scancode_of("F12"), Some(Scancode::new(0x58)));
        assert_eq!(scancode_of("AltRight"), Some(Scancode::extended(0x38)));
        assert_eq!(scancode_of("ArrowLeft"), Some(Scancode::extended(0x4B)));
        assert_eq!(scancode_of("NumpadEnter"), Some(Scancode::extended(0x1C)));
        assert_eq!(scancode_of("MetaLeft"), Some(Scancode::extended(0x5B)));
        for bad in ["", "KeyAA", "Digit10", "F13", "Fn", "Pause", "Unidentified"] {
            assert_eq!(scancode_of(bad), None, "{bad}");
        }
        // Every key of the US layout's character rows agrees with the client library's table.
        for (code, ch) in [("KeyZ", 'z'), ("KeyL", 'l'), ("Semicolon", ';'), ("Quote", '\''), ("Backquote", '`'), ("Comma", ','), ("Slash", '/'), ("Minus", '-'), ("BracketRight", ']')] {
            assert_eq!(scancode_of(code).map(|s| s.code), partnerit_rdp::us_scancode(ch).map(|c| c.0), "{code}");
        }
    }

    #[test]
    fn page_events_become_input_events_and_bad_ones_refuse_the_call() {
        let input: Vec<UserInput> = serde_json::from_value(json!([
            {"type": "move", "x": 5000, "y": -3},
            {"type": "button", "button": "left", "down": true},
            {"type": "wheel", "vertical": true, "units": 120},
            {"type": "key", "code": "ShiftLeft", "down": true},
            {"type": "key", "code": "Unidentified", "down": true},
            {"type": "text", "text": "zó"},
            {"type": "combo", "name": "ctrl+alt+delete"},
        ]))
        .unwrap();
        let (events, skipped) = to_events(&input, (1024, 768)).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(events[0], InputEvent::MouseMove { x: 1023, y: 0 }, "clamped to the desktop");
        assert_eq!(events[1], InputEvent::MouseButton { button: MouseButton::Left, down: true });
        assert_eq!(events[2], InputEvent::Wheel { vertical: true, units: 120 });
        assert_eq!(events[3], InputEvent::Key { scancode: Scancode::new(0x2A), down: true });
        assert_eq!(&events[4..8], &[
            InputEvent::Unicode { ch: 'z', down: true }, InputEvent::Unicode { ch: 'z', down: false },
            InputEvent::Unicode { ch: 'ó', down: true }, InputEvent::Unicode { ch: 'ó', down: false },
        ]);
        let combo: Vec<_> = events[8..].iter().map(|e| match e { InputEvent::Key { scancode, down } => (scancode.code, scancode.extended, *down), _ => panic!("{e:?}") }).collect();
        assert_eq!(combo, [(0x1D, false, true), (0x38, false, true), (0x53, true, true), (0x53, true, false), (0x38, false, false), (0x1D, false, false)]);

        for bad in [json!([{"type": "button", "button": "thumb", "down": true}]), json!([{"type": "combo", "name": "ctrl+nonsense"}]), json!([{"type": "text", "text": "x".repeat(MAX_TEXT + 1)}])] {
            let input: Vec<UserInput> = serde_json::from_value(bad.clone()).unwrap();
            assert!(to_events(&input, (1024, 768)).is_err(), "{bad}");
        }
    }
}
