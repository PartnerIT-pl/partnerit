//! The view of a VNC session's desktop in the window (work package 3.3): frames to the page, and the user's mouse and
//! keyboard back while the user has control. The counterpart of `rdp_view.rs`; the frame transport is the same code
//! (`desktop_view.rs`), so the page draws both with one piece of code.
//!
//! # Contract with the page
//!
//! ## Opening, acknowledging, closing, and the messages on `onFrame`
//!
//! As for RDP (`rdp_view.rs`, sections "Opening, acknowledging, closing" and "Messages on `onFrame`"), with the commands
//! named `vnc_view_*` and `name` a session of the sessions panel with `kind == "vnc"`:
//! - `vnc_view_open({name, onFrame})` → `{view, width, height, control}`; errors: `session_failed` with `kind`
//!   `no_session`;
//! - `vnc_view_ack({view, count})` after every drawn binary message (the core keeps at most 3 updates unacknowledged);
//! - `vnc_view_close({view})`.
//!
//! The same binary rectangles (16-byte header, raw RGBA or JPEG), the same JSON messages `size` and `closed`. The
//! `pointer` message differs in one detail: `visible` is true when the VNC server has sent a cursor shape. The position
//! is the last one a client sent (the agent's or the user's move): `vnc-rs` does not report the server's own pointer
//! position. A VNC server stops drawing its pointer into the frame once the client asks for the shape, so the page
//! draws a marker. The shape itself is not sent yet.
//!
//! ## The user's input
//!
//! `vnc_view_input({name, events})`, `events` a list of [`VncInput`] in order, desktop coordinates. Taken only while
//! the user has control (`control == "user"`, the row of the session shows it `PAUSED`); otherwise refused with
//! `session_failed`, `kind` `not_paused` and nothing is sent. Returns the number of events skipped (an unknown key, a
//! horizontal wheel, the `back` and `forward` buttons: VNC has no such events). The page takes control with
//! `vnc_session_pause` and hands it back with `vnc_session_resume` (`vnc.rs`). What the user types is not recorded
//! anywhere: it may be a password.
//!
//! The events are those of the RDP view, except for `key`: VNC sends keysyms, which name a character, not a key of a
//! layout, so the page sends the character too:
//! `{"type":"key","code":"KeyA","key":"A","down":true}` with `code` = `KeyboardEvent.code` and `key` =
//! `KeyboardEvent.key`. A key whose `key` is one character is sent as that character's keysym (`A` with Shift held is
//! the keysym of `A`, an AltGr character is its own), every other key (`Enter`, `ArrowLeft`, `F5`, `ShiftLeft`,
//! `ControlLeft`, `MetaLeft`, ...) by its `code`. Send on `keyup` the same `key` that went with the `keydown` of that
//! `code` (as noVNC does): the user may release Shift first, and the key-up must release the keysym that was pressed,
//! or the server keeps a key held. When a session is paused or ended the held keys are released by the application.
//!
//! - `move {x, y}`: clamped to the desktop. `button {button, down}`: `left`, `right`, `middle`; `back` and `forward` are
//!   skipped. `wheel {vertical, units}`: 120 units a notch, positive is up; a horizontal wheel is skipped.
//! - `text {text}`: typed as keysyms, at most 4096 characters; a newline is Enter, a tab is Tab; other control
//!   characters refuse the call.
//! - `combo {name}`: a combination by name (`ctrl+alt+delete`, `alt+tab`, ...; the names of `tmux_vnc_key`).

use crate::ui::FrameSink;
use crate::desktop_view::ViewOpened;
use crate::error::ApiError;
use crate::services::Services;
use partnerit_vnc::{char_keysym, text_events, InputEvent, MouseButton};
use partnerit_vnc_tools::VncManager;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

/// Longest text of one `text` input event.
const MAX_TEXT: usize = 4096;
/// Most events of one `vnc_view_input` call.
const MAX_EVENTS: usize = 1024;

/// One input event of the page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VncInput {
    Move { x: i32, y: i32 },
    Button { button: String, down: bool },
    Wheel { vertical: bool, units: i32 },
    /// `code` is `KeyboardEvent.code`, `key` is `KeyboardEvent.key` (see the module documentation).
    Key { code: String, #[serde(default)] key: Option<String>, down: bool },
    Text { text: String },
    Combo { name: String },
}

/// Why the page's input was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

/// The keysym of a key that is not a character (or whose character the page did not send): by `KeyboardEvent.code`,
/// on the US layout for the keys that have a character.
pub fn keysym_of_code(code: &str) -> Option<u32> {
    const NAMED: &[(&str, u32)] = &[
        ("Backspace", 0xFF08), ("Tab", 0xFF09), ("Enter", 0xFF0D), ("NumpadEnter", 0xFF8D), ("Pause", 0xFF13), ("ScrollLock", 0xFF14),
        ("Escape", 0xFF1B), ("Home", 0xFF50), ("ArrowLeft", 0xFF51), ("ArrowUp", 0xFF52), ("ArrowRight", 0xFF53), ("ArrowDown", 0xFF54),
        ("PageUp", 0xFF55), ("PageDown", 0xFF56), ("End", 0xFF57), ("PrintScreen", 0xFF61), ("Insert", 0xFF63), ("ContextMenu", 0xFF67),
        ("NumLock", 0xFF7F), ("NumpadMultiply", 0xFFAA), ("NumpadAdd", 0xFFAB), ("NumpadSubtract", 0xFFAD), ("NumpadDecimal", 0xFFAE),
        ("NumpadDivide", 0xFFAF), ("ShiftLeft", 0xFFE1), ("ShiftRight", 0xFFE2), ("ControlLeft", 0xFFE3), ("ControlRight", 0xFFE4),
        ("CapsLock", 0xFFE5), ("AltLeft", 0xFFE9), ("AltRight", 0xFFEA), ("MetaLeft", 0xFFEB), ("OSLeft", 0xFFEB), ("MetaRight", 0xFFEC),
        ("OSRight", 0xFFEC), ("Delete", 0xFFFF),
    ];
    if let Some((_, k)) = NAMED.iter().find(|(c, _)| *c == code) {
        return Some(*k);
    }
    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse::<u32>().ok()) {
        return (1..=12).contains(&n).then(|| 0xFFBE + n - 1);
    }
    if let Some(n) = code.strip_prefix("Numpad").and_then(|n| n.parse::<u32>().ok()) {
        return (n <= 9).then(|| 0xFFB0 + n);
    }
    if let Some(l) = code.strip_prefix("Key") {
        let mut it = l.chars();
        return match (it.next(), it.next()) {
            (Some(c), None) if c.is_ascii_uppercase() => Some(u32::from(c.to_ascii_lowercase())),
            _ => None,
        };
    }
    if let Some(d) = code.strip_prefix("Digit") {
        let mut it = d.chars();
        return match (it.next(), it.next()) {
            (Some(c), None) if c.is_ascii_digit() => Some(u32::from(c)),
            _ => None,
        };
    }
    let c = match code {
        "Space" => ' ',
        "Minus" => '-',
        "Equal" => '=',
        "BracketLeft" => '[',
        "BracketRight" => ']',
        "Semicolon" => ';',
        "Quote" => '\'',
        "Backquote" => '`',
        "Backslash" | "IntlBackslash" => '\\',
        "Comma" => ',',
        "Period" => '.',
        "Slash" => '/',
        _ => return None,
    };
    Some(u32::from(c))
}

/// The keysym of one key event: the character of `key` when it is one character, else the key's `code`.
pub fn keysym_of(code: &str, key: Option<&str>) -> Option<u32> {
    if let Some(k) = key {
        let mut it = k.chars();
        if let (Some(c), None) = (it.next(), it.next()) {
            if let Some(sym) = char_keysym(c) {
                return Some(sym);
            }
        }
    }
    keysym_of_code(code)
}

/// The page's events as VNC input events, and how many were skipped. A malformed event (an unknown button, text too long
/// or with a control character, an unknown combination) refuses the whole call: nothing is sent.
pub fn to_events(input: &[VncInput], desktop: (u16, u16)) -> Result<(Vec<InputEvent>, usize), InputError> {
    if input.len() > MAX_EVENTS {
        return Err(InputError(format!("at most {MAX_EVENTS} events in one call")));
    }
    let clamp = |v: i32, max: u16| v.clamp(0, i32::from(max.max(1)) - 1) as u16;
    let mut out = Vec::new();
    let mut skipped = 0;
    for e in input {
        match e {
            VncInput::Move { x, y } => out.push(InputEvent::MouseMove { x: clamp(*x, desktop.0), y: clamp(*y, desktop.1) }),
            VncInput::Button { button, down } => match button.as_str() {
                "left" => out.push(InputEvent::MouseButton { button: MouseButton::Left, down: *down }),
                "right" => out.push(InputEvent::MouseButton { button: MouseButton::Right, down: *down }),
                "middle" => out.push(InputEvent::MouseButton { button: MouseButton::Middle, down: *down }),
                "back" | "forward" => skipped += 1,
                _ => return Err(InputError("unknown mouse button".into())),
            },
            VncInput::Wheel { vertical, units } => {
                if *vertical {
                    out.push(InputEvent::Wheel { units: (*units).clamp(-32768, 32767) as i16 });
                } else {
                    skipped += 1;
                }
            }
            VncInput::Key { code, key, down } => match keysym_of(code, key.as_deref()) {
                Some(keysym) => out.push(InputEvent::Key { keysym, down: *down }),
                None => skipped += 1,
            },
            VncInput::Text { text } => {
                if text.chars().count() > MAX_TEXT {
                    return Err(InputError(format!("at most {MAX_TEXT} characters of text in one event")));
                }
                out.extend(text_events(text).map_err(InputError)?);
            }
            VncInput::Combo { name } => {
                let combo = partnerit_vnc_tools::keys::parse(name).map_err(InputError)?;
                out.extend(combo.events().map_err(InputError)?);
            }
        }
    }
    Ok((out, skipped))
}

pub fn no_session(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no VNC session '{name}'.") }))
}

/// Sends the page's input to the session, only while the user has control.
pub async fn user_input(mgr: &VncManager, name: &str, input: &[VncInput]) -> Result<usize, ApiError> {
    let session = mgr.session(name).ok_or_else(|| no_session(name))?;
    let (events, skipped) = to_events(input, session.vnc().size()).map_err(|e| ApiError::with("session_failed", json!({"kind": "bad_input", "detail": e.0})))?;
    mgr.user_input(name, &events).await.map_err(crate::vnc::failed)?;
    Ok(skipped)
}

// ---- commands of the page

pub async fn vnc_view_open(services: &Arc<Services>, name: String, on_frame: Arc<dyn FrameSink>) -> Result<ViewOpened, ApiError> {
    let r = services.require()?;
    let s = r.vnc.mgr.session(&name).ok_or_else(|| no_session(&name))?;
    // The person's own session (job-w646.5) starts with the person in control.
    Ok(r.vnc.views.open(s.vnc().clone(), r.vnc.mgr.user_has_control(&name), on_frame))
}

pub async fn vnc_view_ack(services: &Arc<Services>, view: u64, count: u32) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.vnc.views.ack(view, count);
    }
    Ok(())
}

/// The page asks for a key picture (`{"type":"refresh"}` on the view's stream): it lost messages or could not draw one.
pub async fn vnc_view_refresh(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.vnc.views.refresh(view);
    }
    Ok(())
}

pub async fn vnc_view_close(services: &Arc<Services>, view: u64) -> Result<(), ApiError> {
    if let Some(r) = services.running() {
        r.vnc.views.close(view);
    }
    Ok(())
}

pub async fn vnc_view_input(services: &Arc<Services>, name: String, events: Vec<VncInput>) -> Result<usize, ApiError> {
    let r = services.require()?;
    user_input(&r.vnc.mgr, &name, &events).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_go_by_their_character_or_by_their_code() {
        // The character wins for printable keys: Shift+A is the keysym of `A`, an AltGr character its own.
        assert_eq!(keysym_of("KeyA", Some("A")), Some(0x41));
        assert_eq!(keysym_of("KeyA", Some("a")), Some(0x61));
        assert_eq!(keysym_of("KeyS", Some("ś")), char_keysym('ś'));
        assert_eq!(keysym_of("Digit2", Some("@")), Some(0x40));
        assert_eq!(keysym_of("Space", Some(" ")), Some(0x20));
        // No character: the code, on the US layout.
        assert_eq!(keysym_of("KeyA", None), Some(0x61));
        assert_eq!(keysym_of("Digit0", Some("Dead")), Some(0x30));
        assert_eq!(keysym_of("Semicolon", None), Some(0x3B));
        assert_eq!(keysym_of("Numpad5", None), Some(0xFFB5));
        // Keys that are not characters.
        for (code, key, sym) in [
            ("Enter", "Enter", 0xFF0D), ("Backspace", "Backspace", 0xFF08), ("ArrowLeft", "ArrowLeft", 0xFF51), ("Escape", "Escape", 0xFF1B),
            ("F1", "F1", 0xFFBE), ("F12", "F12", 0xFFC9), ("ShiftLeft", "Shift", 0xFFE1), ("ControlRight", "Control", 0xFFE4),
            ("MetaLeft", "Meta", 0xFFEB), ("Delete", "Delete", 0xFFFF), ("AltRight", "AltGraph", 0xFFEA),
        ] {
            assert_eq!(keysym_of(code, Some(key)), Some(sym), "{code}");
        }
        for bad in ["", "KeyAA", "Digit10", "F13", "Fn", "Unidentified", "Numpad10"] {
            assert_eq!(keysym_of(bad, None), None, "{bad}");
        }
        // A control character as `key` is not a character: the code decides.
        assert_eq!(keysym_of("KeyC", Some("\u{3}")), Some(0x63));
    }

    #[test]
    fn page_events_become_input_events_and_bad_ones_refuse_the_call() {
        let input: Vec<VncInput> = serde_json::from_value(json!([
            {"type": "move", "x": 5000, "y": -3},
            {"type": "button", "button": "left", "down": true},
            {"type": "button", "button": "back", "down": true},
            {"type": "wheel", "vertical": true, "units": 120},
            {"type": "wheel", "vertical": false, "units": 120},
            {"type": "key", "code": "ShiftLeft", "key": "Shift", "down": true},
            {"type": "key", "code": "KeyA", "key": "A", "down": true},
            {"type": "key", "code": "Unidentified", "down": true},
            {"type": "text", "text": "z\n"},
            {"type": "combo", "name": "ctrl+alt+delete"},
        ]))
        .unwrap();
        let (events, skipped) = to_events(&input, (1024, 768)).unwrap();
        assert_eq!(skipped, 3, "back, the horizontal wheel and the unknown key");
        assert_eq!(events[0], InputEvent::MouseMove { x: 1023, y: 0 }, "clamped to the desktop");
        assert_eq!(events[1], InputEvent::MouseButton { button: MouseButton::Left, down: true });
        assert_eq!(events[2], InputEvent::Wheel { units: 120 });
        assert_eq!(events[3], InputEvent::Key { keysym: 0xFFE1, down: true });
        assert_eq!(events[4], InputEvent::Key { keysym: 0x41, down: true });
        assert_eq!(&events[5..9], &text_events("z\n").unwrap()[..]);
        let combo: Vec<_> = events[9..].iter().map(|e| match e { InputEvent::Key { keysym, down } => (*keysym, *down), _ => panic!("{e:?}") }).collect();
        assert_eq!(combo, [(0xFFE3, true), (0xFFE9, true), (0xFFFF, true), (0xFFFF, false), (0xFFE9, false), (0xFFE3, false)]);

        for bad in [
            json!([{"type": "button", "button": "thumb", "down": true}]),
            json!([{"type": "combo", "name": "ctrl+nonsense"}]),
            json!([{"type": "text", "text": "x".repeat(MAX_TEXT + 1)}]),
            json!([{"type": "text", "text": "\u{1b}"}]),
        ] {
            let input: Vec<VncInput> = serde_json::from_value(bad.clone()).unwrap();
            assert!(to_events(&input, (1024, 768)).is_err(), "{bad}");
        }
    }
}
