//! Input: the keys an agent names (`Enter`, `Control+A`), and the user's events from the window's desktop view (the
//! RDP and VNC views' event format, in frame pixels), turned into `Input.dispatch*` parameters. Ported from the spike's
//! window path (`spikes/web/demo/src/web_a.rs`), where the page saw every event as trusted.

use serde::Deserialize;
use serde_json::{json, Value};

/// Modifier bits of the protocol.
pub const ALT: i64 = 1;
pub const CTRL: i64 = 2;
pub const META: i64 = 4;
pub const SHIFT: i64 = 8;

/// A key with modifiers, as an agent names it: `Enter`, `a`, `Control+A`, `Shift+Tab`, `Alt+ArrowLeft`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPress {
    /// The key's DOM `key` value (`Enter`, `a`, `ArrowDown`, `F5`).
    pub key: String,
    pub modifiers: i64,
}

impl KeyPress {
    /// Parses `Mod+Mod+Key`. Modifier names: `Control`/`Ctrl`, `Shift`, `Alt`, `Meta`/`Cmd`/`Super`. Key names are
    /// the DOM's (`Enter`, `Escape`, `Tab`, `Backspace`, `Delete`, `ArrowUp`, `PageDown`, `Home`, `F1`…`F12`, `Space`)
    /// or one character. A control character is the key that types it (a line end is Enter, a tab is Tab), as the browser
    /// takes it, so that the key is judged by what it does; the others are no keys.
    pub fn parse(spec: &str) -> Option<KeyPress> {
        let parts: Vec<&str> = spec.split('+').collect();
        // `Control++` names the plus key.
        let (mods, key) = if spec.ends_with("++") { (&parts[..parts.len() - 2], "+") } else { (&parts[..parts.len() - 1], *parts.last()?) };
        let mut modifiers = 0;
        for m in mods {
            modifiers |= match m.to_ascii_lowercase().as_str() {
                "control" | "ctrl" => CTRL,
                "shift" => SHIFT,
                "alt" | "option" => ALT,
                "meta" | "cmd" | "command" | "super" | "win" => META,
                _ => return None,
            };
        }
        let key = match key {
            "Space" | "space" => " ".to_owned(),
            "Esc" => "Escape".to_owned(),
            "Return" | "NumpadEnter" | "\r" | "\n" | "\r\n" => "Enter".to_owned(),
            "\t" => "Tab".to_owned(),
            "\u{8}" => "Backspace".to_owned(),
            "\u{1b}" => "Escape".to_owned(),
            "Del" | "\u{7f}" => "Delete".to_owned(),
            k => k.to_owned(),
        };
        if key.is_empty() || key.chars().any(char::is_control) || (key.chars().count() > 1 && code_of(&key).is_none()) {
            return None;
        }
        Some(KeyPress { key, modifiers })
    }

    /// Whether the key acts on the focused element like a click: Enter or Space, with any modifiers. (Measured: Space with
    /// Control clicks a button, Enter with Control, Alt or Meta follows a link, and pages submit on Control+Enter.)
    pub fn activates(&self) -> bool {
        self.key == "Enter" || self.key == " "
    }
}

/// The DOM `code` and the Windows virtual key code of a named key (the browser needs the latter for editing keys to
/// act).
pub fn code_of(key: &str) -> Option<(String, i64)> {
    let named: &[(&str, &str, i64)] = &[
        ("Backspace", "Backspace", 8),
        ("Tab", "Tab", 9),
        ("Enter", "Enter", 13),
        ("Shift", "ShiftLeft", 16),
        ("Control", "ControlLeft", 17),
        ("Alt", "AltLeft", 18),
        ("Escape", "Escape", 27),
        (" ", "Space", 32),
        ("PageUp", "PageUp", 33),
        ("PageDown", "PageDown", 34),
        ("End", "End", 35),
        ("Home", "Home", 36),
        ("ArrowLeft", "ArrowLeft", 37),
        ("ArrowUp", "ArrowUp", 38),
        ("ArrowRight", "ArrowRight", 39),
        ("ArrowDown", "ArrowDown", 40),
        ("Insert", "Insert", 45),
        ("Delete", "Delete", 46),
        ("Meta", "MetaLeft", 91),
    ];
    if let Some((_, c, vk)) = named.iter().find(|(k, _, _)| *k == key) {
        return Some(((*c).to_owned(), *vk));
    }
    if let Some(n) = key.strip_prefix('F').and_then(|n| n.parse::<i64>().ok()).filter(|n| (1..=24).contains(n)) {
        return Some((key.to_owned(), 111 + n));
    }
    let mut chars = key.chars();
    let c = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    if c.is_ascii_alphabetic() {
        let u = c.to_ascii_uppercase();
        return Some((format!("Key{u}"), u as i64));
    }
    if c.is_ascii_digit() {
        return Some((format!("Digit{c}"), c as i64));
    }
    let punct: &[(char, &str, i64)] = &[
        ('-', "Minus", 189),
        ('=', "Equal", 187),
        ('[', "BracketLeft", 219),
        (']', "BracketRight", 221),
        (';', "Semicolon", 186),
        ('\'', "Quote", 222),
        ('`', "Backquote", 192),
        ('\\', "Backslash", 220),
        (',', "Comma", 188),
        ('.', "Period", 190),
        ('/', "Slash", 191),
    ];
    punct.iter().find(|(p, _, _)| *p == c).map(|(_, code, vk)| ((*code).to_owned(), *vk)).or(Some((String::new(), 0)))
}

/// The `Input.dispatchKeyEvent` parameters of a key press (down, then up).
pub fn key_events(k: &KeyPress) -> [Value; 2] {
    let (code, vk) = code_of(&k.key).unwrap_or_default();
    let printable = k.key.chars().count() == 1 && k.modifiers & (CTRL | ALT | META) == 0;
    let mut down = json!({"key": k.key, "code": code, "windowsVirtualKeyCode": vk, "modifiers": k.modifiers});
    if printable {
        down["type"] = json!("keyDown");
        down["text"] = json!(k.key);
    } else if k.key == "Enter" && k.modifiers & (CTRL | ALT | META) == 0 {
        down["type"] = json!("keyDown");
        down["text"] = json!("\r");
    } else {
        down["type"] = json!("rawKeyDown");
    }
    let up = json!({"type": "keyUp", "key": k.key, "code": code, "windowsVirtualKeyCode": vk, "modifiers": k.modifiers});
    [down, up]
}

/// A mouse button of the user's events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

impl MouseButton {
    fn name(self) -> &'static str {
        match self {
            MouseButton::Left => "left",
            MouseButton::Right => "right",
            MouseButton::Middle => "middle",
            MouseButton::Back => "back",
            MouseButton::Forward => "forward",
        }
    }
    fn bit(self) -> i64 {
        match self {
            MouseButton::Left => 1,
            MouseButton::Right => 2,
            MouseButton::Middle => 4,
            MouseButton::Back => 8,
            MouseButton::Forward => 16,
        }
    }
}

/// One event of the user's input, in the desktop view's format: positions in frame pixels (device pixels), wheel in
/// units of 120 a notch (positive up or right), keys by their DOM `code` with the `key` the window's keyboard layout
/// produced, text for characters typed with AltGr or an input method.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UserInput {
    Move { x: f64, y: f64 },
    Button { button: MouseButton, down: bool },
    Wheel { vertical: bool, units: f64 },
    Key { code: String, #[serde(default)] key: Option<String>, down: bool },
    Text { text: String },
    /// The person pastes: the page gets the text as a paste (`clipboard.rs`).
    Paste { text: String },
}

/// The user's input state of one tab (pointer, buttons held, modifiers held, the last press for double clicks).
#[derive(Debug, Default, Clone)]
pub struct InputState {
    /// CSS pixels.
    pub x: f64,
    pub y: f64,
    buttons: i64,
    modifiers: i64,
    last_press: Option<(std::time::Instant, f64, f64, i64)>,
}

impl InputState {
    /// Whether an input can change a field of the page: a key, text, a press or a drag. A pointer that only moves cannot.
    pub(crate) fn can_edit(&self, e: &UserInput) -> bool {
        match e {
            UserInput::Move { .. } => self.buttons != 0,
            UserInput::Button { down, .. } | UserInput::Key { down, .. } => *down,
            UserInput::Text { .. } | UserInput::Paste { .. } => true,
            UserInput::Wheel { .. } => false,
        }
    }

    /// Whether an input can make the page load another one by itself: Enter or a press.
    pub(crate) fn can_leave(e: &UserInput) -> bool {
        matches!(e, UserInput::Button { down: true, .. }) || matches!(e, UserInput::Key { code, down: true, .. } if code.ends_with("Enter"))
    }
}

impl InputState {
    /// Whether an input can move the focus to another element: a press, or a key that types nothing and deletes nothing.
    pub(crate) fn can_move_focus(e: &UserInput) -> bool {
        match e {
            UserInput::Button { down, .. } => *down,
            UserInput::Key { code, key, down } => *down && !matches!(code.as_str(), "Backspace" | "Delete") && key.as_ref().is_none_or(|k| k.chars().count() != 1),
            _ => false,
        }
    }
}

fn modifier_bit(code: &str) -> i64 {
    match code {
        "AltLeft" => ALT,
        // AltGr is not Alt for the browser: Ctrl+Alt with a character produced no text (spike 8.0), so the window
        // sends AltGr characters as text.
        "AltRight" => 0,
        "ControlLeft" | "ControlRight" => CTRL,
        "MetaLeft" | "MetaRight" => META,
        "ShiftLeft" | "ShiftRight" => SHIFT,
        _ => 0,
    }
}

fn vk_of_code(code: &str) -> i64 {
    if let Some(l) = code.strip_prefix("Key") {
        return l.bytes().next().map(i64::from).unwrap_or(0);
    }
    if let Some(d) = code.strip_prefix("Digit") {
        return d.bytes().next().map(i64::from).unwrap_or(0);
    }
    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse::<i64>().ok()) {
        return 111 + n;
    }
    match code {
        "NumpadEnter" => 13,
        "ShiftRight" => 16,
        "ControlRight" => 17,
        "AltRight" => 18,
        "MetaRight" => 91,
        "Space" => 32,
        c => {
            let key = match c {
                "Minus" => "-",
                "Equal" => "=",
                "BracketLeft" => "[",
                "BracketRight" => "]",
                "Semicolon" => ";",
                "Quote" => "'",
                "Backquote" => "`",
                "Backslash" => "\\",
                "Comma" => ",",
                "Period" => ".",
                "Slash" => "/",
                "ShiftLeft" => "Shift",
                "ControlLeft" => "Control",
                "AltLeft" => "Alt",
                "MetaLeft" => "Meta",
                other => other,
            };
            code_of(key).map(|c| c.1).unwrap_or(0)
        }
    }
}

impl InputState {
    /// The protocol calls (method, parameters) for one user event. `scale` is the device scale factor (frame pixels
    /// per CSS pixel).
    pub fn translate(&mut self, e: &UserInput, scale: f64) -> Vec<(&'static str, Value)> {
        let scale = if scale > 0.0 { scale } else { 1.0 };
        match e {
            UserInput::Move { x, y } => {
                self.x = x / scale;
                self.y = y / scale;
                vec![("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": self.x, "y": self.y, "buttons": self.buttons, "modifiers": self.modifiers}))]
            }
            UserInput::Button { button, down } => {
                let mut count = 1;
                if *down {
                    self.buttons |= button.bit();
                    if let Some((t, x, y, c)) = self.last_press {
                        if t.elapsed().as_millis() < 450 && (x - self.x).abs() < 4.0 && (y - self.y).abs() < 4.0 {
                            count = c + 1;
                        }
                    }
                    self.last_press = Some((std::time::Instant::now(), self.x, self.y, count));
                } else {
                    self.buttons &= !button.bit();
                    count = self.last_press.map(|p| p.3).unwrap_or(1);
                }
                vec![(
                    "Input.dispatchMouseEvent",
                    json!({"type": if *down {"mousePressed"} else {"mouseReleased"}, "x": self.x, "y": self.y, "button": button.name(),
                           "buttons": self.buttons, "clickCount": count, "modifiers": self.modifiers}),
                )]
            }
            UserInput::Wheel { vertical, units } => {
                // About 100 CSS pixels a notch.
                let d = units / 120.0 * 100.0;
                let (dx, dy) = if *vertical { (0.0, -d) } else { (d, 0.0) };
                vec![("Input.dispatchMouseEvent", json!({"type": "mouseWheel", "x": self.x, "y": self.y, "deltaX": dx, "deltaY": dy, "modifiers": self.modifiers}))]
            }
            UserInput::Key { code, key, down } => {
                let bit = modifier_bit(code);
                if *down {
                    self.modifiers |= bit;
                } else {
                    self.modifiers &= !bit;
                }
                let key = key.clone().unwrap_or_default();
                let printable = key.chars().count() == 1 && self.modifiers & (ALT | CTRL | META) == 0;
                let mut p = json!({"key": key, "code": code, "windowsVirtualKeyCode": vk_of_code(code), "modifiers": self.modifiers});
                if *down {
                    if printable {
                        p["type"] = json!("keyDown");
                        p["text"] = json!(key);
                    } else if code == "Enter" || code == "NumpadEnter" {
                        p["type"] = json!("keyDown");
                        p["text"] = json!("\r");
                    } else {
                        p["type"] = json!("rawKeyDown");
                        // Command+C and Command+X of a Mac: only a browser on a Mac knows them by itself.
                        match key.as_str() {
                            "c" if self.modifiers == META => p["commands"] = json!(["copy"]),
                            "x" if self.modifiers == META => p["commands"] = json!(["cut"]),
                            _ => {}
                        }
                    }
                } else {
                    p["type"] = json!("keyUp");
                }
                vec![("Input.dispatchKeyEvent", p)]
            }
            UserInput::Text { text } => vec![("Input.insertText", json!({"text": text}))],
            // Not one call: `WebSession::waits_for_paste` takes it before.
            UserInput::Paste { .. } => vec![],
        }
    }

    /// The last pointer position in frame pixels.
    pub fn pointer(&self, scale: f64) -> (f64, f64) {
        (self.x * scale, self.y * scale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_key_specs() {
        assert_eq!(KeyPress::parse("Enter"), Some(KeyPress { key: "Enter".into(), modifiers: 0 }));
        assert_eq!(KeyPress::parse("Control+a"), Some(KeyPress { key: "a".into(), modifiers: CTRL }));
        assert_eq!(KeyPress::parse("ctrl+shift+Tab"), Some(KeyPress { key: "Tab".into(), modifiers: CTRL | SHIFT }));
        assert_eq!(KeyPress::parse("Control++"), Some(KeyPress { key: "+".into(), modifiers: CTRL }));
        assert_eq!(KeyPress::parse("Space").unwrap().key, " ");
        assert_eq!(KeyPress::parse("F5").unwrap().key, "F5");
        assert_eq!(KeyPress::parse("ą"), Some(KeyPress { key: "ą".into(), modifiers: 0 }));
        assert_eq!(KeyPress::parse("Hyper+a"), None);
        assert_eq!(KeyPress::parse("NoSuchKey"), None);
    }

    #[test]
    fn key_event_shapes() {
        let [d, u] = key_events(&KeyPress::parse("a").unwrap());
        assert_eq!((d["type"].as_str(), d["text"].as_str(), d["code"].as_str(), d["windowsVirtualKeyCode"].as_i64()), (Some("keyDown"), Some("a"), Some("KeyA"), Some(65)));
        assert_eq!(u["type"], "keyUp");
        let [d, _] = key_events(&KeyPress::parse("Control+a").unwrap());
        assert_eq!((d["type"].as_str(), d.get("text")), (Some("rawKeyDown"), None));
        let [d, _] = key_events(&KeyPress::parse("Enter").unwrap());
        assert_eq!((d["type"].as_str(), d["text"].as_str()), (Some("keyDown"), Some("\r")));
        let [d, _] = key_events(&KeyPress::parse("ArrowDown").unwrap());
        assert_eq!((d["type"].as_str(), d["windowsVirtualKeyCode"].as_i64()), (Some("rawKeyDown"), Some(40)));
    }

    #[test]
    fn user_events_map_frame_pixels_and_modifiers() {
        let mut st = InputState::default();
        let ev: Vec<UserInput> = serde_json::from_str(
            r#"[{"type":"move","x":200,"y":100},{"type":"button","button":"left","down":true},{"type":"button","button":"left","down":false},
                {"type":"key","code":"ShiftLeft","key":"Shift","down":true},{"type":"key","code":"KeyA","key":"A","down":true},
                {"type":"key","code":"ShiftLeft","key":"Shift","down":false},{"type":"key","code":"AltRight","key":"AltGraph","down":true},
                {"type":"text","text":"ą"},{"type":"wheel","vertical":true,"units":-240}]"#,
        )
        .unwrap();
        let calls: Vec<_> = ev.iter().flat_map(|e| st.translate(e, 2.0)).collect();
        assert_eq!((calls[0].1["x"].as_f64(), calls[0].1["y"].as_f64()), (Some(100.0), Some(50.0)));
        assert_eq!((calls[1].1["type"].as_str(), calls[1].1["buttons"].as_i64()), (Some("mousePressed"), Some(1)));
        assert_eq!((calls[2].1["type"].as_str(), calls[2].1["buttons"].as_i64()), (Some("mouseReleased"), Some(0)));
        assert_eq!((calls[4].1["text"].as_str(), calls[4].1["modifiers"].as_i64()), (Some("A"), Some(SHIFT)));
        // AltGr held: no Alt bit, the character comes as text.
        assert_eq!(calls[6].1["modifiers"].as_i64(), Some(0));
        assert_eq!((calls[7].0, calls[7].1["text"].as_str()), ("Input.insertText", Some("ą")));
        assert_eq!(calls[8].1["deltaY"].as_f64(), Some(200.0));
        assert_eq!(st.pointer(2.0), (200.0, 100.0));
    }
}
