//! Input as a small typed API: mouse, keys by scan code, text, key combinations.
//!
//! Text (spike, Q4 and pitfall 18): on Windows the session user's keyboard layout decides what a scan code means
//! (Polish programmers: `~` is a dead key), so text goes as Unicode key events, which carry the character itself
//! ([`TextMode::Unicode`], the default). xrdp drops non-ASCII Unicode events (its chansrv is built without IBus);
//! ASCII Unicode events and US-layout scan codes both arrive there ([`TextMode::UsScancodes`], the original
//! `rdp.sh` way with `/kbd:layout:0x409`). The client announces the US layout (0x409). Line breaks and tabs are sent
//! as the Enter and Tab keys in both modes. Never Esc before typed text: Esc followed by a letter is Meta+letter in
//! bash (pitfall 9); nothing here adds one.

use ironrdp_input::{MousePosition, Operation, WheelRotations};

/// A PC/AT set 1 scan code; `extended` for the E0-prefixed keys (Win, right Ctrl/Alt, arrows, Insert/Delete, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scancode {
    pub code: u8,
    pub extended: bool,
}

impl Scancode {
    pub const fn new(code: u8) -> Scancode {
        Scancode { code, extended: false }
    }
    pub const fn extended(code: u8) -> Scancode {
        Scancode { code, extended: true }
    }
    pub(crate) fn to_ironrdp(self) -> ironrdp_input::Scancode {
        ironrdp_input::Scancode::from_u8(self.extended, self.code)
    }
}

/// Named keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Esc,
    Enter,
    Tab,
    Backspace,
    Space,
    Insert,
    Delete,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    /// F1 to F12.
    F(u8),
    /// A letter, digit or symbol by its position on the US layout (`a`, `1`, `/`); upper case means the same key.
    Char(char),
    LeftCtrl,
    RightCtrl,
    LeftAlt,
    RightAlt,
    LeftShift,
    RightShift,
    LeftWin,
    Menu,
    PrintScreen,
    Raw(Scancode),
}

impl Key {
    pub fn scancode(self) -> Option<Scancode> {
        use Scancode as S;
        Some(match self {
            Key::Esc => S::new(0x01),
            Key::Enter => S::new(0x1C),
            Key::Tab => S::new(0x0F),
            Key::Backspace => S::new(0x0E),
            Key::Space => S::new(0x39),
            Key::Insert => S::extended(0x52),
            Key::Delete => S::extended(0x53),
            Key::Home => S::extended(0x47),
            Key::End => S::extended(0x4F),
            Key::PageUp => S::extended(0x49),
            Key::PageDown => S::extended(0x51),
            Key::Up => S::extended(0x48),
            Key::Down => S::extended(0x50),
            Key::Left => S::extended(0x4B),
            Key::Right => S::extended(0x4D),
            Key::F(n @ 1..=10) => S::new(0x3A + n),
            Key::F(11) => S::new(0x57),
            Key::F(12) => S::new(0x58),
            Key::F(_) => return None,
            Key::Char(c) => S::new(us_scancode(c.to_ascii_lowercase())?.0),
            Key::LeftCtrl => S::new(0x1D),
            Key::RightCtrl => S::extended(0x1D),
            Key::LeftAlt => S::new(0x38),
            Key::RightAlt => S::extended(0x38),
            Key::LeftShift => S::new(0x2A),
            Key::RightShift => S::new(0x36),
            Key::LeftWin => S::extended(0x5B),
            Key::Menu => S::extended(0x5D),
            Key::PrintScreen => S::extended(0x37),
            Key::Raw(s) => s,
        })
    }
}

/// Modifiers of a combination, pressed in the order given and released in reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modifier {
    Ctrl,
    Alt,
    Shift,
    Win,
}

impl Modifier {
    fn key(self) -> Key {
        match self {
            Modifier::Ctrl => Key::LeftCtrl,
            Modifier::Alt => Key::LeftAlt,
            Modifier::Shift => Key::LeftShift,
            Modifier::Win => Key::LeftWin,
        }
    }
}

/// A key combination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Combo {
    pub modifiers: Vec<Modifier>,
    pub key: Key,
}

impl Combo {
    pub fn new(modifiers: &[Modifier], key: Key) -> Combo {
        Combo { modifiers: modifiers.to_vec(), key }
    }
    /// The secure attention sequence: left Ctrl, left Alt, extended Delete pressed in that order and released in
    /// reverse, as RDP clients send it (the server, not the client, acts on it).
    pub fn ctrl_alt_del() -> Combo {
        Combo::new(&[Modifier::Ctrl, Modifier::Alt], Key::Delete)
    }
    /// The Run dialog on Windows (the worker start of the original `rdp.sh`).
    pub fn win_r() -> Combo {
        Combo::new(&[Modifier::Win], Key::Char('r'))
    }
    pub fn alt_tab() -> Combo {
        Combo::new(&[Modifier::Alt], Key::Tab)
    }
    pub fn alt_f4() -> Combo {
        Combo::new(&[Modifier::Alt], Key::F(4))
    }
    pub fn ctrl_shift_esc() -> Combo {
        Combo::new(&[Modifier::Ctrl, Modifier::Shift], Key::Esc)
    }

    pub(crate) fn operations(&self) -> Result<Vec<Operation>, String> {
        let key = self.key.scancode().ok_or_else(|| format!("no scan code for {:?}", self.key))?;
        let mods: Vec<Scancode> = self.modifiers.iter().filter_map(|m| m.key().scancode()).collect();
        let mut ops: Vec<Operation> = mods.iter().map(|m| Operation::KeyPressed(m.to_ironrdp())).collect();
        ops.push(Operation::KeyPressed(key.to_ironrdp()));
        ops.push(Operation::KeyReleased(key.to_ironrdp()));
        ops.extend(mods.iter().rev().map(|m| Operation::KeyReleased(m.to_ironrdp())));
        Ok(ops)
    }
}

/// How [`crate::Session::type_text`] sends text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextMode {
    /// Unicode key events: independent of the session's keyboard layout (Windows); ASCII only on xrdp.
    #[default]
    Unicode,
    /// US-layout scan codes with Shift where needed: ASCII only; the character typed depends on the session's layout.
    UsScancodes,
}

/// Mouse buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    /// Back.
    X1,
    /// Forward.
    X2,
}

impl MouseButton {
    fn to_ironrdp(self) -> ironrdp_input::MouseButton {
        match self {
            MouseButton::Left => ironrdp_input::MouseButton::Left,
            MouseButton::Right => ironrdp_input::MouseButton::Right,
            MouseButton::Middle => ironrdp_input::MouseButton::Middle,
            MouseButton::X1 => ironrdp_input::MouseButton::X1,
            MouseButton::X2 => ironrdp_input::MouseButton::X2,
        }
    }
}

/// One input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    MouseMove { x: u16, y: u16 },
    MouseButton { button: MouseButton, down: bool },
    /// Positive: away from the user (up) or right. One notch is 120 units.
    Wheel { vertical: bool, units: i16 },
    Key { scancode: Scancode, down: bool },
    Unicode { ch: char, down: bool },
}

impl InputEvent {
    pub(crate) fn operation(self) -> Operation {
        match self {
            InputEvent::MouseMove { x, y } => Operation::MouseMove(MousePosition { x, y }),
            InputEvent::MouseButton { button, down: true } => Operation::MouseButtonPressed(button.to_ironrdp()),
            InputEvent::MouseButton { button, down: false } => Operation::MouseButtonReleased(button.to_ironrdp()),
            InputEvent::Wheel { vertical, units } => {
                Operation::WheelRotations(WheelRotations { is_vertical: vertical, rotation_units: units })
            }
            InputEvent::Key { scancode, down: true } => Operation::KeyPressed(scancode.to_ironrdp()),
            InputEvent::Key { scancode, down: false } => Operation::KeyReleased(scancode.to_ironrdp()),
            InputEvent::Unicode { ch, down: true } => Operation::UnicodeKeyPressed(ch),
            InputEvent::Unicode { ch, down: false } => Operation::UnicodeKeyReleased(ch),
        }
    }
}

/// (scan code, needs Shift) of a character on the US layout (the RDP spike's table, `docs/spikes/rdp.md`).
pub fn us_scancode(c: char) -> Option<(u8, bool)> {
    const ROWS: [(&str, &str, u8); 4] = [
        ("1234567890-=", "!@#$%^&*()_+", 0x02),
        ("qwertyuiop[]", "QWERTYUIOP{}", 0x10),
        ("asdfghjkl;'`", "ASDFGHJKL:\"~", 0x1E),
        ("zxcvbnm,./", "ZXCVBNM<>?", 0x2C),
    ];
    for (plain, shifted, base) in ROWS {
        if let Some(i) = plain.chars().position(|x| x == c) {
            return Some((base + i as u8, false));
        }
        if let Some(i) = shifted.chars().position(|x| x == c) {
            return Some((base + i as u8, true));
        }
    }
    match c {
        ' ' => Some((0x39, false)),
        '\\' => Some((0x2B, false)),
        '|' => Some((0x2B, true)),
        _ => None,
    }
}

/// The operations that type `text`. `\n` is Enter and `\t` is Tab in both modes; `\r` is skipped.
pub(crate) fn text_operations(text: &str, mode: TextMode) -> Result<Vec<Operation>, String> {
    let key = |k: Key| {
        let s = k.scancode().expect("named key").to_ironrdp();
        [Operation::KeyPressed(s), Operation::KeyReleased(s)]
    };
    let shift = Key::LeftShift.scancode().expect("shift").to_ironrdp();
    let mut ops = Vec::with_capacity(text.len() * 2);
    for c in text.chars() {
        match c {
            '\r' => {}
            '\n' => ops.extend(key(Key::Enter)),
            '\t' => ops.extend(key(Key::Tab)),
            c if c.is_control() => return Err(format!("control character U+{:04X} cannot be typed", c as u32)),
            c => match mode {
                TextMode::Unicode => {
                    ops.push(Operation::UnicodeKeyPressed(c));
                    ops.push(Operation::UnicodeKeyReleased(c));
                }
                TextMode::UsScancodes => {
                    let (code, shifted) =
                        us_scancode(c).ok_or_else(|| format!("no US-layout key for {c:?}; use Unicode mode or the clipboard"))?;
                    let s = Scancode::new(code).to_ironrdp();
                    if shifted {
                        ops.push(Operation::KeyPressed(shift));
                    }
                    ops.push(Operation::KeyPressed(s));
                    ops.push(Operation::KeyReleased(s));
                    if shifted {
                        ops.push(Operation::KeyReleased(shift));
                    }
                }
            },
        }
    }
    Ok(ops)
}

/// The operations of [`text_operations`], one group per typed character (`\r` gives none), for typing at a human
/// pace. The whole text is checked first, so an untypable character sends nothing.
pub(crate) fn text_keystrokes(text: &str, mode: TextMode) -> Result<Vec<Vec<Operation>>, String> {
    text_operations(text, mode)?;
    let mut out = Vec::with_capacity(text.len());
    let mut buf = [0u8; 4];
    for c in text.chars() {
        let ops = text_operations(c.encode_utf8(&mut buf), mode)?;
        if !ops.is_empty() {
            out.push(ops);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystrokes_are_one_group_per_character() {
        let k = text_keystrokes("aB\r\n", TextMode::UsScancodes).unwrap();
        assert_eq!(k.len(), 3, "a, B, Enter; \\r gives nothing");
        assert_eq!(k[0].len(), 2, "a: press and release");
        assert_eq!(k[1].len(), 4, "B: shift, press, release, shift");
        let joined: Vec<String> = k.concat().iter().map(d).collect();
        let whole: Vec<String> = text_operations("aB\r\n", TextMode::UsScancodes).unwrap().iter().map(d).collect();
        assert_eq!(joined, whole, "the same operations as the whole text");
        assert!(text_keystrokes("aż", TextMode::UsScancodes).is_err(), "checked as a whole before anything is sent");
    }

    // `Operation` has no `PartialEq`: compared through its `Debug` form.
    fn d(op: &Operation) -> String {
        format!("{op:?}")
    }

    #[test]
    fn ctrl_alt_del_sequence() {
        let ops = Combo::ctrl_alt_del().operations().unwrap();
        let ctrl = ironrdp_input::Scancode::from_u8(false, 0x1D);
        let alt = ironrdp_input::Scancode::from_u8(false, 0x38);
        let del = ironrdp_input::Scancode::from_u8(true, 0x53);
        let want = [
            Operation::KeyPressed(ctrl),
            Operation::KeyPressed(alt),
            Operation::KeyPressed(del),
            Operation::KeyReleased(del),
            Operation::KeyReleased(alt),
            Operation::KeyReleased(ctrl),
        ];
        assert_eq!(ops.iter().map(d).collect::<Vec<_>>(), want.iter().map(d).collect::<Vec<_>>());
        let win = Combo::win_r().operations().unwrap();
        assert_eq!(d(&win[0]), d(&Operation::KeyPressed(ironrdp_input::Scancode::from_u8(true, 0x5B))), "Win is extended");
    }

    #[test]
    fn text_modes() {
        let u = text_operations("a€\n", TextMode::Unicode).unwrap();
        assert_eq!(d(&u[2]), d(&Operation::UnicodeKeyPressed('€')));
        assert_eq!(d(&u[4]), d(&Operation::KeyPressed(ironrdp_input::Scancode::from_u8(false, 0x1C))), "newline is Enter");
        let s = text_operations("A|", TextMode::UsScancodes).unwrap();
        assert_eq!(s.len(), 8, "two shifted keys");
        assert!(text_operations("ż", TextMode::UsScancodes).is_err());
        assert!(text_operations("\u{1b}x", TextMode::Unicode).is_err(), "no Esc in typed text");
        assert_eq!(Key::F(4).scancode(), Some(Scancode::new(0x3E)));
        assert_eq!(Key::F(12).scancode(), Some(Scancode::new(0x58)));
        assert_eq!(Key::F(13).scancode(), None);
    }
}
