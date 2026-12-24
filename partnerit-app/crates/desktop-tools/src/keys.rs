//! Key names of `tmux_rdp_key` and `tmux_vnc_key`: a closed list in the names the original passed to `xdotool key`
//! (`Return`, `ctrl+c`, `alt+F4`, `super+r`, `ctrl+alt+Delete`), parsed into a neutral [`KeyCombo`]. Moved from
//! `partnerit-rdp-tools` (which parsed straight into `partnerit_rdp::Combo`); each tool family maps the neutral combination to its
//! client's key type, and says which single characters its client can send ([`parse`]'s `char_ok`).
//!
//! Deliberate difference from the original: `xdotool` accepted every X keysym; the tools accept the list below and
//! refuse the rest with the list, so a typo is reported instead of typing something else.

/// Modifier names.
pub const MODIFIERS: &[&str] = &["ctrl", "control", "alt", "shift", "super", "win"];

/// The description of the accepted names, for errors and the tool description.
pub fn accepted() -> String {
    "a key, optionally after modifiers joined with '+': modifiers ctrl, alt, shift, super (Windows key); keys Return \
     (Enter), Escape, Tab, BackSpace, space, Delete, Insert, Home, End, Page_Up, Page_Down, Up, Down, Left, Right, \
     F1-F12, Menu, Print, or one letter, digit or US-layout symbol (a, 7, /, -). Examples: Return, ctrl+c, alt+Tab, \
     super+r, ctrl+shift+Escape"
        .into()
}

/// A named key, independent of the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyName {
    Enter,
    Esc,
    Tab,
    Backspace,
    Space,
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
    Menu,
    PrintScreen,
    /// F1 to F12.
    F(u8),
    /// One character, lower case for a letter. `plus` is `Char('+')`: on the US layout it is Shift+`=`, which a
    /// family that sends scan codes adds itself.
    Char(char),
}

/// A modifier, independent of the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mod {
    Ctrl,
    Alt,
    Shift,
    /// The Windows key.
    Win,
}

/// One parsed key name: modifiers in the order given (each once), then the key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyCombo {
    pub modifiers: Vec<Mod>,
    pub key: KeyName,
}

impl KeyCombo {
    /// The one name of the combination, whatever alias, order or case it was given in: the modifiers in the order ctrl, alt,
    /// shift, super, then the key.
    pub fn name(&self) -> String {
        let mut parts: Vec<String> = [(Mod::Ctrl, "ctrl"), (Mod::Alt, "alt"), (Mod::Shift, "shift"), (Mod::Win, "super")]
            .into_iter()
            .filter(|(m, _)| self.modifiers.contains(m))
            .map(|(_, n)| n.to_string())
            .collect();
        parts.push(match self.key {
            KeyName::Enter => "Return".into(),
            KeyName::Esc => "Escape".into(),
            KeyName::Backspace => "BackSpace".into(),
            KeyName::Space => "space".into(),
            KeyName::PageUp => "Page_Up".into(),
            KeyName::PageDown => "Page_Down".into(),
            KeyName::PrintScreen => "Print".into(),
            KeyName::F(n) => format!("F{n}"),
            KeyName::Char('+') => "plus".into(),
            KeyName::Char(c) => c.to_string(),
            k @ (KeyName::Tab | KeyName::Delete | KeyName::Insert | KeyName::Home | KeyName::End | KeyName::Up | KeyName::Down | KeyName::Left | KeyName::Right | KeyName::Menu) => format!("{k:?}"),
        });
        parts.join("+")
    }
}

fn named(k: &str, char_ok: &dyn Fn(char) -> bool) -> Option<KeyName> {
    let l = k.to_ascii_lowercase();
    Some(match l.as_str() {
        "return" | "enter" | "kp_enter" => KeyName::Enter,
        "escape" | "esc" => KeyName::Esc,
        "tab" => KeyName::Tab,
        "backspace" => KeyName::Backspace,
        "space" => KeyName::Space,
        "delete" | "del" => KeyName::Delete,
        "insert" => KeyName::Insert,
        "home" => KeyName::Home,
        "end" => KeyName::End,
        "page_up" | "prior" | "pageup" => KeyName::PageUp,
        "page_down" | "next" | "pagedown" => KeyName::PageDown,
        "up" => KeyName::Up,
        "down" => KeyName::Down,
        "left" => KeyName::Left,
        "right" => KeyName::Right,
        "menu" => KeyName::Menu,
        "print" => KeyName::PrintScreen,
        _ => {
            if let Some(n) = l.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()) {
                if (1..=12).contains(&n) {
                    return Some(KeyName::F(n));
                }
                return None;
            }
            let mut cs = k.chars();
            let (Some(c), None) = (cs.next(), cs.next()) else { return None };
            // A letter, digit or US-layout symbol the family's client can send.
            let c = c.to_ascii_lowercase();
            if !char_ok(c) {
                return None;
            }
            KeyName::Char(c)
        }
    })
}

fn modifier(m: &str) -> Option<Mod> {
    Some(match m.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Mod::Ctrl,
        "alt" => Mod::Alt,
        "shift" => Mod::Shift,
        "super" | "win" => Mod::Win,
        _ => return None,
    })
}

/// One `xdotool`-style key name: `ctrl+alt+Delete`, `Return`, `a`. A `+` key itself is written `plus`. `char_ok` says
/// whether a single character can be sent by the family's client (for RDP: it has a scan code).
pub fn parse(name: &str, char_ok: impl Fn(char) -> bool) -> Result<KeyCombo, String> {
    let parts: Vec<&str> = name.split('+').collect();
    if name.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err(format!("Key name '{}' is not accepted: a key name is one key, optionally after modifiers joined with '+', and none of the parts may be empty. Nothing was sent. Accepted: {}", shown(name), accepted()));
    }
    let (last, mods) = parts.split_last().expect("not empty");
    let mut ms = Vec::new();
    for m in mods {
        let Some(m) = modifier(m) else {
            return Err(format!("Modifier '{}' in key name '{}' is not known, so the combination could not be pressed as meant. Nothing was sent. Accepted: {}", shown(m), shown(name), accepted()));
        };
        if !ms.contains(&m) {
            ms.push(m);
        }
    }
    let key = if last.eq_ignore_ascii_case("plus") { Some(KeyName::Char('+')) } else { named(last, &char_ok) };
    match key {
        Some(k) => Ok(KeyCombo { modifiers: ms, key: k }),
        None => Err(format!("Key '{}' is not known or cannot be sent by this client. Nothing was sent. Accepted: {}", shown(last), accepted())),
    }
}

fn shown(s: &str) -> String {
    s.chars().take(40).map(|c| if c.is_control() { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii(c: char) -> bool {
        c.is_ascii_graphic()
    }

    #[test]
    fn a_combination_has_one_name() {
        for (given, name) in [("control+alt+del", "ctrl+alt+Delete"), ("alt+ctrl+Delete", "ctrl+alt+Delete"), ("win+L", "super+l"), ("alt+F04", "alt+F4"), ("enter", "Return"), ("ctrl+plus", "ctrl+plus")] {
            let k = parse(given, ascii).unwrap();
            assert_eq!(k.name(), name);
            assert_eq!(parse(name, ascii).unwrap().name(), name);
        }
    }

    #[test]
    fn names_parse() {
        assert_eq!(parse("Return", ascii).unwrap(), KeyCombo { modifiers: vec![], key: KeyName::Enter });
        assert_eq!(parse("ctrl+alt+Delete", ascii).unwrap(), KeyCombo { modifiers: vec![Mod::Ctrl, Mod::Alt], key: KeyName::Delete });
        assert_eq!(parse("super+R", ascii).unwrap(), KeyCombo { modifiers: vec![Mod::Win], key: KeyName::Char('r') });
        assert_eq!(parse("ctrl+plus", ascii).unwrap(), KeyCombo { modifiers: vec![Mod::Ctrl], key: KeyName::Char('+') });
        assert!(parse("F13", ascii).is_err());
        let m = parse("hyper+x", ascii).unwrap_err();
        assert!(m.contains("Modifier 'hyper'") && m.contains("Nothing was sent"));
        let m = parse("XF86AudioMute", ascii).unwrap_err();
        assert!(m.contains("Key 'XF86AudioMute' is not known") && m.contains("Accepted:"));
        assert!(parse("ctrl+", ascii).is_err());
        assert!(parse("ż", ascii).is_err());
    }
}
