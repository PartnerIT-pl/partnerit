//! Key names of `tmux_rdp_key`: the closed list of `partnerit-desktop-tools` (`partnerit_desktop_tools::keys`, moved there in work
//! package 3.2), mapped to combinations of `partnerit-rdp`. A single character must have a scan code.

use partnerit_desktop_tools::keys::{KeyCombo, KeyName, Mod};
use partnerit_rdp::{Combo, Key, Modifier};

pub use partnerit_desktop_tools::keys::{accepted, MODIFIERS};

/// Reads one key name, for the guard ([`partnerit_desktop_tools::line::Intent::keys`]).
pub fn read(name: &str) -> Result<KeyCombo, String> {
    partnerit_desktop_tools::keys::parse(name, |c| Key::Char(c).scancode().is_some())
}

/// One `xdotool`-style key name: `ctrl+alt+Delete`, `Return`, `a`. A `+` key itself is written `plus` (Shift+`=` on
/// the US layout).
pub fn parse(name: &str) -> Result<Combo, String> {
    let c = read(name)?;
    let mut ms: Vec<Modifier> = c
        .modifiers
        .iter()
        .map(|m| match m {
            Mod::Ctrl => Modifier::Ctrl,
            Mod::Alt => Modifier::Alt,
            Mod::Shift => Modifier::Shift,
            Mod::Win => Modifier::Win,
        })
        .collect();
    let key = match c.key {
        KeyName::Enter => Key::Enter,
        KeyName::Esc => Key::Esc,
        KeyName::Tab => Key::Tab,
        KeyName::Backspace => Key::Backspace,
        KeyName::Space => Key::Space,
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
        // `plus` is Shift+= on the US layout.
        KeyName::Char('+') => {
            if !ms.contains(&Modifier::Shift) {
                ms.push(Modifier::Shift);
            }
            Key::Char('=')
        }
        KeyName::Char(ch) => Key::Char(ch),
    };
    Ok(Combo::new(&ms, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_originals_names_parse() {
        assert_eq!(parse("Return").unwrap(), Combo::new(&[], Key::Enter));
        assert_eq!(parse("ctrl+c").unwrap(), Combo::new(&[Modifier::Ctrl], Key::Char('c')));
        assert_eq!(parse("super+r").unwrap(), Combo::win_r());
        assert_eq!(parse("alt+F4").unwrap(), Combo::new(&[Modifier::Alt], Key::F(4)));
        assert_eq!(parse("ctrl+alt+Delete").unwrap(), Combo::new(&[Modifier::Ctrl, Modifier::Alt], Key::Delete));
        assert_eq!(parse("ctrl+shift+Escape").unwrap(), Combo::new(&[Modifier::Ctrl, Modifier::Shift], Key::Esc));
        assert_eq!(parse("A").unwrap(), Combo::new(&[], Key::Char('a')));
        assert_eq!(parse("/").unwrap(), Combo::new(&[], Key::Char('/')));
        assert_eq!(parse("ctrl+plus").unwrap(), Combo::new(&[Modifier::Ctrl, Modifier::Shift], Key::Char('=')));
        assert!(parse("F13").is_err());
        let m = parse("hyper+x").unwrap_err();
        assert!(m.contains("Modifier 'hyper'") && m.contains("Nothing was sent"));
        let m = parse("XF86AudioMute").unwrap_err();
        assert!(m.contains("Key 'XF86AudioMute' is not known") && m.contains("Accepted:"));
        assert!(parse("ctrl+").is_err());
        assert!(parse("ż").is_err());
    }
}
