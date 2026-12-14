//! The page's view of a Windows run's own RDP session (job-1q6w): while the UAC prompt of `elevated_uac` waits, the
//! person sees the session and answers the prompt in it with their own mouse and keyboard.
//!
//! The session is the window's RDP connection of the run (`rdp_link::WorkerSession`), not a core's: no core is
//! involved, and no second connection (a second RDP connection to the same account would take the session over).
//! The connection is made without a picture (Suppress Output); the first open view turns the picture on and the last
//! closed one turns it off again.
//!
//! The messages on the page's channel are those of a core's RDP view (`partnerit_services::rdp_view`, "Messages on
//! `onFrame`"): JSON `size`, `pointer` and `closed`, and the binary pictures of `partnerit-picture`, so the page draws
//! them with its RDP view's code (`ui/src/desktop-picture.ts`). The input events are that view's `UserInput`.
//!
//! Differs from the services' view on purpose: the window does not link `partnerit-services` (it brings the core's
//! services with it, see `rdp_link.rs`), so the forwarder and the input mapping are trimmed copies of
//! `partnerit_services::desktop_view` and `rdp_view`: one fixed quality (the services' start level, 65) instead of the
//! link's levels, which a view inside the window does not have; combinations by a short list of names instead of
//! `partnerit_rdp_tools::keys`. What the person types is not recorded anywhere: it may be an administrator's password.

use partnerit_picture::Encoder;
use partnerit_rdp::{InputEvent, Key, Modifier, MouseButton, Scancode, Session};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify, Semaphore};

/// Updates a view may have unacknowledged (as the services' views, `desktop_view::WINDOW`).
pub const WINDOW: usize = 3;
/// The JPEG quality of the rectangles of many colours (the services' start level).
const QUALITY: u8 = 65;
/// How often the pointer position is looked at when nothing else changes.
const POINTER_TICK: Duration = Duration::from_millis(100);
/// Longest text of one `text` input event.
const MAX_TEXT: usize = 4096;
/// Most events of one input call.
const MAX_EVENTS: usize = 1024;

/// One message to the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Json(String),
    Binary(Vec<u8>),
}

/// Where a view's messages go; `Err` when the page is gone.
pub type ViewSink = Arc<dyn Fn(Message) -> Result<(), ()> + Send + Sync>;

/// What opening a view answers (the fields of a core's RDP view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Opened {
    pub view: u64,
    pub width: u16,
    pub height: u16,
    /// Always `user`: the person has control (no agent works in this session).
    pub control: &'static str,
}

struct Open {
    window: Arc<Semaphore>,
    refresh: Arc<Notify>,
    /// Dropping it ends the forwarder; a value sent ends it with that `closed` message ([`Views::end`]).
    cancel: watch::Sender<Option<(&'static str, String)>>,
}

/// The open views of the runs' sessions.
#[derive(Default)]
pub struct Views {
    open: Mutex<BTreeMap<u64, Open>>,
    next: AtomicU64,
}

impl Views {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Open>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Starts sending the session's desktop to `sink`.
    pub fn open(&self, session: Arc<Session>, sink: ViewSink) -> Opened {
        let view = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let window = Arc::new(Semaphore::new(WINDOW));
        let refresh = Arc::new(Notify::new());
        let (cancel, cancelled) = watch::channel(None);
        let (width, height) = session.size();
        tauri::async_runtime::spawn(forward(session, sink, window.clone(), refresh.clone(), cancelled));
        self.lock().insert(view, Open { window, refresh, cancel });
        Opened { view, width, height, control: "user" }
    }

    /// `count` updates were drawn; the window never grows past [`WINDOW`].
    pub fn ack(&self, view: u64, count: u32) {
        if let Some(v) = self.lock().get(&view) {
            let room = WINDOW.saturating_sub(v.window.available_permits());
            v.window.add_permits((count as usize).min(room));
        }
    }

    /// The page asks for a key picture.
    pub fn refresh(&self, view: u64) {
        if let Some(v) = self.lock().get(&view) {
            v.refresh.notify_one();
        }
    }

    /// Ends the view; idempotent.
    pub fn close(&self, view: u64) -> bool {
        self.lock().remove(&view).is_some()
    }

    /// Ends the view with a `closed` message of `code` and `reason` while its session stays connected (the run's
    /// connection kept for the new core's link, job-ds8r): the page sees the end as when the connection closes.
    pub fn end(&self, view: u64, code: &'static str, reason: &str) {
        if let Some(v) = self.lock().remove(&view) {
            let _ = v.cancel.send(Some((code, reason.to_string())));
        }
    }
}

/// The forwarder's end when its view was closed: the `closed` message [`Views::end`] asked for, if any.
fn ended(sink: &ViewSink, cancelled: &watch::Receiver<Option<(&'static str, String)>>) {
    let end = cancelled.borrow().clone();
    if let Some((code, reason)) = end {
        let _ = sink(json_message(json!({ "type": "closed", "code": code, "reason": reason })));
    }
}

fn json_message(v: serde_json::Value) -> Message {
    Message::Json(v.to_string())
}

/// The forwarder: the session's damage painted into the view's encoder and sent as the window has room.
async fn forward(session: Arc<Session>, sink: ViewSink, window: Arc<Semaphore>, refresh: Arc<Notify>, mut cancelled: watch::Receiver<Option<(&'static str, String)>>) {
    let mut stream = session.damage();
    let mut size = (0u16, 0u16);
    let mut encoder: Option<Box<Encoder>> = None;
    let mut pointer: Option<(u16, u16, bool)> = None;
    let mut tick = tokio::time::interval(POINTER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let send_pointer = |pointer: &mut Option<(u16, u16, bool)>| -> bool {
        let p = session.pointer();
        let now = (p.x, p.y, p.visible);
        if *pointer != Some(now) {
            *pointer = Some(now);
            return sink(json_message(json!({ "type": "pointer", "x": now.0, "y": now.1, "visible": now.2 }))).is_ok();
        }
        true
    };
    loop {
        let update = tokio::select! {
            _ = cancelled.changed() => return ended(&sink, &cancelled),
            _ = tick.tick() => {
                if !send_pointer(&mut pointer) {
                    return;
                }
                continue;
            }
            _ = refresh.notified() => {
                if let Some(e) = encoder.as_mut() {
                    e.request_key();
                }
                None
            }
            u = stream.next() => match u {
                Some(u) => Some(u),
                None => {
                    let end = session.end_reason();
                    let reason = end.as_ref().map(|r| r.message()).unwrap_or_else(|| "the session ended".into());
                    let code = end.as_ref().map(end_code).unwrap_or("ended");
                    let _ = sink(json_message(json!({ "type": "closed", "code": code, "reason": reason })));
                    return;
                }
            },
        };
        if let Some(update) = update {
            if (update.width, update.height) != size {
                size = (update.width, update.height);
                if sink(json_message(json!({ "type": "size", "width": size.0, "height": size.1 }))).is_err() {
                    return;
                }
                match encoder.as_mut() {
                    Some(e) => e.resize(size.0, size.1),
                    None => encoder = Some(Box::new(Encoder::new(size.0, size.1))),
                }
            }
            if let Some(e) = encoder.as_mut() {
                for r in &update.regions {
                    e.paint(r.x, r.y, r.width, r.height, &r.rgba);
                }
            }
        }
        let Some(e) = encoder.take() else { continue };
        if !e.pending() {
            encoder = Some(e);
            continue;
        }
        tokio::select! {
            _ = cancelled.changed() => return ended(&sink, &cancelled),
            permit = window.acquire() => match permit {
                Ok(p) => p.forget(),
                Err(_) => return,
            },
        }
        let (e, out) = match tauri::async_runtime::spawn_blocking(move || {
            let mut e = e;
            let out = e.encode(QUALITY);
            (e, out)
        })
        .await
        {
            Ok(r) => r,
            Err(_) => return,
        };
        encoder = Some(e);
        if out.messages.is_empty() {
            window.add_permits(1);
        } else {
            for m in out.messages {
                if sink(Message::Binary(m)).is_err() {
                    return;
                }
            }
        }
        if !send_pointer(&mut pointer) {
            return;
        }
    }
}

/// The stable code of the session's end (the services' table, `desktop_view::rdp_end_code`; the window's connection
/// knows no login, so `login_ended` and `window_closed` do not occur).
fn end_code(r: &partnerit_rdp::EndReason) -> &'static str {
    use partnerit_rdp::EndReason as R;
    match r {
        R::ClientDisconnect => "client_disconnected",
        R::OtherConnection => "taken_over",
        R::ConnectionLost(_) | R::NotAnswering(_) => "network_lost",
        R::Protocol(_) => "failed",
        _ => "server_ended",
    }
}

// ---- the person's input

/// One input event of the page (`partnerit_services::rdp_view::UserInput`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UserInput {
    Move { x: i32, y: i32 },
    /// `left`, `right`, `middle`, `back`, `forward`.
    Button { button: String, down: bool },
    Wheel { vertical: bool, units: i32 },
    /// A physical key by `KeyboardEvent.code`.
    Key { code: String, down: bool },
    /// Text as Unicode key events, at most 4096 characters.
    Text { text: String },
    /// A combination the browser or the system would catch: `ctrl+alt+delete`, `alt+tab`, `win+r`, ...
    Combo { name: String },
}

/// The set-1 scan code of a `KeyboardEvent.code` (`partnerit_services::rdp_view::scancode_of`).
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

/// A combination by name: modifiers (`ctrl`, `alt`, `shift`, `win`) and one key, joined with `+`.
fn combo(name: &str) -> Result<Vec<Scancode>, String> {
    let parts: Vec<String> = name.split('+').map(|p| p.trim().to_ascii_lowercase()).collect();
    let (key, mods) = parts.split_last().ok_or_else(|| "empty combination".to_string())?;
    let mut keys = Vec::new();
    for m in mods {
        keys.push(match m.as_str() {
            "ctrl" | "control" => Modifier::Ctrl,
            "alt" => Modifier::Alt,
            "shift" => Modifier::Shift,
            "win" | "super" | "meta" => Modifier::Win,
            _ => return Err(format!("unknown modifier in {name}")),
        });
    }
    let key = match key.as_str() {
        "delete" | "del" => Key::Delete,
        "tab" => Key::Tab,
        "esc" | "escape" => Key::Esc,
        "enter" | "return" => Key::Enter,
        "space" => Key::Space,
        "backspace" => Key::Backspace,
        k if k.len() > 1 && k.starts_with('f') && k[1..].parse::<u8>().is_ok() => Key::F(k[1..].parse().unwrap_or(1)),
        k if k.chars().count() == 1 => Key::Char(k.chars().next().unwrap_or(' ')),
        _ => return Err(format!("unknown key in {name}")),
    };
    let modifier = |m: &Modifier| match m {
        Modifier::Ctrl => Key::LeftCtrl,
        Modifier::Alt => Key::LeftAlt,
        Modifier::Shift => Key::LeftShift,
        Modifier::Win => Key::LeftWin,
    };
    let all: Vec<Scancode> = keys.iter().map(modifier).chain([key]).filter_map(Key::scancode).collect();
    if all.len() != keys.len() + 1 {
        return Err(format!("unknown key in {name}"));
    }
    Ok(all)
}

/// The page's events as RDP input events, and how many were skipped (unknown key codes). A malformed event refuses
/// the whole call: nothing is sent.
pub fn to_events(input: &[UserInput], desktop: (u16, u16)) -> Result<(Vec<InputEvent>, usize), String> {
    if input.len() > MAX_EVENTS {
        return Err(format!("at most {MAX_EVENTS} events in one call"));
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
                    _ => return Err("unknown mouse button".into()),
                };
                out.push(InputEvent::MouseButton { button, down: *down });
            }
            UserInput::Wheel { vertical, units } => out.push(InputEvent::Wheel { vertical: *vertical, units: (*units).clamp(-32768, 32767) as i16 }),
            UserInput::Key { code, down } => match scancode_of(code) {
                Some(scancode) => out.push(InputEvent::Key { scancode, down: *down }),
                None => skipped += 1,
            },
            UserInput::Text { text } => {
                if text.chars().count() > MAX_TEXT {
                    return Err(format!("at most {MAX_TEXT} characters of text in one event"));
                }
                for ch in text.chars() {
                    out.push(InputEvent::Unicode { ch, down: true });
                    out.push(InputEvent::Unicode { ch, down: false });
                }
            }
            UserInput::Combo { name } => {
                let keys = combo(name)?;
                out.extend(keys.iter().map(|s| InputEvent::Key { scancode: *s, down: true }));
                out.extend(keys.iter().rev().map(|s| InputEvent::Key { scancode: *s, down: false }));
            }
        }
    }
    Ok((out, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_s_events_become_rdp_input() {
        let input: Vec<UserInput> = serde_json::from_value(json!([
            { "type": "move", "x": 5000, "y": -3 },
            { "type": "button", "button": "left", "down": true },
            { "type": "key", "code": "Tab", "down": true },
            { "type": "key", "code": "NoSuchKey", "down": true },
            { "type": "text", "text": "ó" },
            { "type": "combo", "name": "ctrl+alt+delete" },
        ]))
        .unwrap();
        let (events, skipped) = to_events(&input, (1280, 800)).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(events[0], InputEvent::MouseMove { x: 1279, y: 0 }, "clamped to the desktop");
        assert_eq!(events[1], InputEvent::MouseButton { button: MouseButton::Left, down: true });
        assert_eq!(events[2], InputEvent::Key { scancode: Scancode::new(0x0F), down: true });
        assert_eq!(&events[3..5], &[InputEvent::Unicode { ch: 'ó', down: true }, InputEvent::Unicode { ch: 'ó', down: false }]);
        let combo: Vec<_> = events[5..].iter().map(|e| match e { InputEvent::Key { scancode, down } => (scancode.code, scancode.extended, *down), _ => panic!("{e:?}") }).collect();
        assert_eq!(combo, [(0x1D, false, true), (0x38, false, true), (0x53, true, true), (0x53, true, false), (0x38, false, false), (0x1D, false, false)]);
        assert!(to_events(&[UserInput::Button { button: "sixth".into(), down: true }], (1280, 800)).is_err());
        assert!(to_events(&[UserInput::Combo { name: "hyper+x".into() }], (1280, 800)).is_err());
        assert_eq!(scancode_of("KeyY"), Some(Scancode::new(0x15)));
        assert_eq!(scancode_of("ArrowLeft"), Some(Scancode { code: 0x4B, extended: true }));
    }
}
