//! Input as a small typed API: pointer, keys by X11 keysym, text, key combinations.
//!
//! Keys are X11 keysyms, as the RFB `KeyEvent` message carries them (RFC 6143 section 7.5.4). Text is typed by the
//! keysym of each character: Latin-1 characters are their own keysym, every other Unicode character is
//! `0x01000000 + code point`. No Shift key events are generated for text: section 7.5.4 says the server must interpret
//! an upper case keysym ("A") as an upper case letter even when no Shift is down, and that the shift state "should only
//! be used as a hint". (A server that wants Shift for such keysyms synthesises it itself, as TigerVNC does.) Combinations
//! press their modifiers explicitly, because there the modifier is the point.

/// Keysyms of the named keys (`X11/keysymdef.h`).
mod sym {
    pub const BACKSPACE: u32 = 0xFF08;
    pub const TAB: u32 = 0xFF09;
    pub const RETURN: u32 = 0xFF0D;
    pub const ESCAPE: u32 = 0xFF1B;
    pub const HOME: u32 = 0xFF50;
    pub const LEFT: u32 = 0xFF51;
    pub const UP: u32 = 0xFF52;
    pub const RIGHT: u32 = 0xFF53;
    pub const DOWN: u32 = 0xFF54;
    pub const PAGE_UP: u32 = 0xFF55;
    pub const PAGE_DOWN: u32 = 0xFF56;
    pub const END: u32 = 0xFF57;
    pub const PRINT: u32 = 0xFF61;
    pub const INSERT: u32 = 0xFF63;
    pub const MENU: u32 = 0xFF67;
    pub const F1: u32 = 0xFFBE;
    pub const SHIFT_L: u32 = 0xFFE1;
    pub const CONTROL_L: u32 = 0xFFE3;
    pub const ALT_L: u32 = 0xFFE9;
    pub const SUPER_L: u32 = 0xFFEB;
    pub const DELETE: u32 = 0xFFFF;
}

/// Named keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Escape,
    Enter,
    Tab,
    Backspace,
    Delete,
    Insert,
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
    /// The key that produces this character (see the module documentation for the keysym).
    Char(char),
    Shift,
    Ctrl,
    Alt,
    /// The Windows / Command key ("Super").
    Super,
    Menu,
    PrintScreen,
    /// Any keysym.
    Keysym(u32),
}

impl Key {
    /// The X11 keysym, or `None` for a key that has none (F0, F13 and above, a control character).
    pub fn keysym(self) -> Option<u32> {
        Some(match self {
            Key::Escape => sym::ESCAPE,
            Key::Enter => sym::RETURN,
            Key::Tab => sym::TAB,
            Key::Backspace => sym::BACKSPACE,
            Key::Delete => sym::DELETE,
            Key::Insert => sym::INSERT,
            Key::Home => sym::HOME,
            Key::End => sym::END,
            Key::PageUp => sym::PAGE_UP,
            Key::PageDown => sym::PAGE_DOWN,
            Key::Up => sym::UP,
            Key::Down => sym::DOWN,
            Key::Left => sym::LEFT,
            Key::Right => sym::RIGHT,
            Key::F(n @ 1..=12) => sym::F1 + u32::from(n) - 1,
            Key::F(_) => return None,
            Key::Char(c) => char_keysym(c)?,
            Key::Shift => sym::SHIFT_L,
            Key::Ctrl => sym::CONTROL_L,
            Key::Alt => sym::ALT_L,
            Key::Super => sym::SUPER_L,
            Key::Menu => sym::MENU,
            Key::PrintScreen => sym::PRINT,
            Key::Keysym(k) => k,
        })
    }
}

/// The keysym of a printable character: Latin-1 as is, everything else `0x01000000 + code point`. Control characters
/// have none (a newline and a tab are the Enter and Tab keys, handled by the text typing).
pub fn char_keysym(c: char) -> Option<u32> {
    let cp = u32::from(c);
    match cp {
        0x20..=0x7E | 0xA0..=0xFF => Some(cp),
        _ if c.is_control() => None,
        _ => Some(0x0100_0000 + cp),
    }
}

/// Modifiers of a combination, pressed in the order given and released in reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modifier {
    Ctrl,
    Alt,
    Shift,
    Super,
}

impl Modifier {
    fn keysym(self) -> u32 {
        match self {
            Modifier::Ctrl => sym::CONTROL_L,
            Modifier::Alt => sym::ALT_L,
            Modifier::Shift => sym::SHIFT_L,
            Modifier::Super => sym::SUPER_L,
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
    /// Left Ctrl, left Alt and Delete pressed in that order and released in reverse. What the server does with it is
    /// the server's business (a Linux desktop may log out, a Windows machine behind a VNC server shows the security
    /// screen only when its VNC server injects the secure attention sequence).
    pub fn ctrl_alt_del() -> Combo {
        Combo::new(&[Modifier::Ctrl, Modifier::Alt], Key::Delete)
    }
    pub fn alt_tab() -> Combo {
        Combo::new(&[Modifier::Alt], Key::Tab)
    }
    pub fn alt_f4() -> Combo {
        Combo::new(&[Modifier::Alt], Key::F(4))
    }
    /// Super+R: the Run dialog on Windows.
    pub fn super_r() -> Combo {
        Combo::new(&[Modifier::Super], Key::Char('r'))
    }

    /// The events that press the combination: modifiers down in order, the key, then everything up in reverse.
    pub fn events(&self) -> Result<Vec<InputEvent>, String> {
        let key = self.key.keysym().ok_or_else(|| format!("no keysym for {:?}", self.key))?;
        let mods: Vec<u32> = self.modifiers.iter().map(|m| m.keysym()).collect();
        let mut ev: Vec<InputEvent> = mods.iter().map(|k| InputEvent::Key { keysym: *k, down: true }).collect();
        ev.push(InputEvent::Key { keysym: key, down: true });
        ev.push(InputEvent::Key { keysym: key, down: false });
        ev.extend(mods.iter().rev().map(|k| InputEvent::Key { keysym: *k, down: false }));
        Ok(ev)
    }
}

/// Pointer buttons. The wheel is [`InputEvent::Wheel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

impl MouseButton {
    /// The bit in the RFB button mask (buttons 1, 2 and 3).
    pub(crate) fn mask(self) -> u8 {
        match self {
            MouseButton::Left => 1,
            MouseButton::Middle => 2,
            MouseButton::Right => 4,
        }
    }
}

/// One input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    MouseMove { x: u16, y: u16 },
    MouseButton { button: MouseButton, down: bool },
    /// Vertical wheel: positive scrolls up (away from the user). One notch is 120 units; the wheel is sent as
    /// presses and releases of buttons 4 and 5, one per started notch.
    Wheel { units: i16 },
    Key { keysym: u32, down: bool },
}

/// The events that type `text`. `\n` is Enter and `\t` is Tab; `\r` is skipped; other control characters are refused.
pub fn text_events(text: &str) -> Result<Vec<InputEvent>, String> {
    let mut ev = Vec::with_capacity(text.len() * 2);
    for c in text.chars() {
        let keysym = match c {
            '\r' => continue,
            '\n' => sym::RETURN,
            '\t' => sym::TAB,
            c => char_keysym(c).ok_or_else(|| format!("control character U+{:04X} cannot be typed", c as u32))?,
        };
        ev.push(InputEvent::Key { keysym, down: true });
        ev.push(InputEvent::Key { keysym, down: false });
    }
    Ok(ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_rule() {
        assert_eq!(char_keysym('A'), Some(0x41));
        assert_eq!(char_keysym('é'), Some(0xE9));
        assert_eq!(char_keysym('ż'), Some(0x0100_017C));
        assert_eq!(char_keysym('€'), Some(0x0100_20AC));
        assert_eq!(char_keysym('\u{7}'), None);
        assert_eq!(char_keysym('\u{85}'), None);
        assert_eq!(Key::F(12).keysym(), Some(0xFFC9));
        assert_eq!(Key::F(13).keysym(), None);
    }

    #[test]
    fn combo_order() {
        let ev = Combo::ctrl_alt_del().events().unwrap();
        let k = |keysym, down| InputEvent::Key { keysym, down };
        assert_eq!(
            ev,
            vec![k(0xFFE3, true), k(0xFFE9, true), k(0xFFFF, true), k(0xFFFF, false), k(0xFFE9, false), k(0xFFE3, false)]
        );
        assert_eq!(Combo::super_r().events().unwrap()[0], k(0xFFEB, true));
    }

    #[test]
    fn text_typing() {
        let ev = text_events("A\n\r\tż").unwrap();
        assert_eq!(ev.len(), 8);
        assert_eq!(ev[0], InputEvent::Key { keysym: 0x41, down: true });
        assert_eq!(ev[2], InputEvent::Key { keysym: 0xFF0D, down: true });
        assert_eq!(ev[6], InputEvent::Key { keysym: 0x0100_017C, down: true });
        assert!(text_events("\u{1b}").is_err());
    }
}
