//! Key names of `tmux_vnc_key`: the closed list shared with the RDP tools (`partnerit_desktop_tools::keys`), mapped to
//! `partnerit-vnc`'s keysym combinations. VNC sends keysyms, so `plus` is the `+` keysym itself (the RDP tools, which send
//! scan codes, add Shift to `=`).

use partnerit_desktop_tools::keys::{self as shared, KeyCombo, KeyName, Mod};
use partnerit_vnc::{char_keysym, Combo, Key, Modifier};

pub use shared::{accepted, MODIFIERS};

/// Reads one key name, for the guard ([`partnerit_desktop_tools::line::Intent::keys`]).
pub fn read(name: &str) -> Result<KeyCombo, String> {
    shared::parse(name, |ch| char_keysym(ch).is_some())
}

/// Parses one key name into a combination.
pub fn parse(name: &str) -> Result<Combo, String> {
    let c = read(name)?;
    let mods: Vec<Modifier> = c
        .modifiers
        .iter()
        .map(|m| match m {
            Mod::Ctrl => Modifier::Ctrl,
            Mod::Alt => Modifier::Alt,
            Mod::Shift => Modifier::Shift,
            Mod::Win => Modifier::Super,
        })
        .collect();
    let key = match c.key {
        KeyName::Enter => Key::Enter,
        KeyName::Esc => Key::Escape,
        KeyName::Tab => Key::Tab,
        KeyName::Backspace => Key::Backspace,
        KeyName::Space => Key::Char(' '),
        KeyName::Delete => Key::Delete,
        KeyName::Insert => Key::Insert,
        KeyName::Home => Key::Home,
        KeyName::End => Key::End,
        KeyName::PageUp => Key::PageUp,
        KeyName::PageDown => Key::PageDown,
        KeyName::Up => Key::Up,
        KeyName::Down => Key::Down,
        KeyName::Left => Key::Left,
        KeyName::Right => Key::Right,
        KeyName::Menu => Key::Menu,
        KeyName::PrintScreen => Key::PrintScreen,
        KeyName::F(n) => Key::F(n),
        KeyName::Char(ch) => Key::Char(ch),
    };
    Ok(Combo::new(&mods, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(parse("Return").unwrap(), Combo::new(&[], Key::Enter));
        assert_eq!(parse("ctrl+c").unwrap(), Combo::new(&[Modifier::Ctrl], Key::Char('c')));
        assert_eq!(parse("ctrl+alt+Delete").unwrap(), Combo::ctrl_alt_del());
        assert_eq!(parse("super+r").unwrap(), Combo::super_r());
        assert_eq!(parse("space").unwrap(), Combo::new(&[], Key::Char(' ')));
        assert_eq!(parse("ctrl+plus").unwrap(), Combo::new(&[Modifier::Ctrl], Key::Char('+')));
        assert!(parse("hyper+x").unwrap_err().contains("ctrl"));
        assert!(parse("").is_err());
    }
}
