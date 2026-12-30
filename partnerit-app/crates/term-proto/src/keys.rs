//! Named keys: the subset of tmux `send-keys` key names that `cmd_keys` (`tmux.sh:1711`) passed through, turned into
//! the bytes a terminal sends.
//!
//! As in tmux, an argument that is not a key name is sent as literal text (`keys q` types `q`). Cursor and Home/End
//! keys follow the terminal's cursor-key mode (DECCKM), which the screen model tracks.
//!
//! Beyond the original's subset (job-yz55, full-screen programs): Shift, Alt and Control with a cursor or function key
//! (`S-Up`, `C-Left`, `M-F4`, `C-S-End`) in xterm's form, and the usual other names of some keys (`Esc`, `Return`, `Backspace`,
//! `Del`, `S-Tab`), which would otherwise be typed as text.

/// Bytes for one `send-keys` argument.
pub fn key_bytes(name: &str, application_cursor: bool) -> Vec<u8> {
    if let Some(b) = named(name, application_cursor) {
        return b;
    }
    if let Some(b) = modified(name) {
        return b;
    }
    if let Some(rest) = name.strip_prefix("C-").or_else(|| name.strip_prefix("c-")) {
        if let Some(b) = control(rest) {
            return vec![b];
        }
    }
    if let Some(rest) = name.strip_prefix("M-").or_else(|| name.strip_prefix("m-")) {
        if !rest.is_empty() {
            let mut v = vec![0x1b];
            v.extend(key_bytes(rest, application_cursor));
            return v;
        }
    }
    if let Some(rest) = name.strip_prefix('^') {
        if let Some(b) = control(rest) {
            return vec![b];
        }
    }
    name.as_bytes().to_vec()
}

/// The bytes of several arguments, in order (`tmux send-keys a b c`).
pub fn keys_bytes<S: AsRef<str>>(names: &[S], application_cursor: bool) -> Vec<u8> {
    names.iter().flat_map(|n| key_bytes(n.as_ref(), application_cursor)).collect()
}

/// A cursor or function key with modifiers: `CSI 1 ; <m> <letter>` or `CSI <n> ; <m> ~`, `m` being 1 + Shift + 2 Alt + 4 Control.
fn modified(name: &str) -> Option<Vec<u8>> {
    let (mut rest, mut m) = (name, 0u8);
    while let Some((p, r)) = rest.split_once('-').filter(|(_, r)| !r.is_empty()) {
        m |= match p {
            "S" | "s" => 1,
            "M" | "m" => 2,
            "C" | "c" => 4,
            _ => return None,
        };
        rest = r;
    }
    if m == 1 && rest == "Tab" {
        return named("BTab", false);
    }
    // Alt alone is Escape before the key, as for a letter, except where xterm has a form of its own.
    let plain = named(rest, false).filter(|_| m > 0)?;
    let body = plain.strip_prefix(b"\x1b[").or_else(|| plain.strip_prefix(b"\x1bO"))?;
    let (last, number) = body.split_last()?;
    let number = std::str::from_utf8(number).ok().filter(|n| !n.is_empty()).unwrap_or("1");
    (rest != "BTab").then(|| format!("\x1b[{number};{}{}", m + 1, char::from(*last)).into_bytes())
}

fn control(rest: &str) -> Option<u8> {
    let mut ch = rest.chars();
    let c = ch.next()?;
    if ch.next().is_some() {
        return if rest.eq_ignore_ascii_case("space") { Some(0) } else { None };
    }
    match c {
        'a'..='z' => Some(c as u8 - b'a' + 1),
        'A'..='Z' => Some(c as u8 - b'A' + 1),
        '@' | ' ' | '2' => Some(0),
        '[' | '3' => Some(0x1b),
        '\\' | '4' => Some(0x1c),
        ']' | '5' => Some(0x1d),
        '^' | '6' => Some(0x1e),
        '_' | '7' | '/' => Some(0x1f),
        '?' | '8' => Some(0x7f),
        _ => None,
    }
}

fn named(name: &str, app: bool) -> Option<Vec<u8>> {
    let csi_or_ss3 = |c: u8| -> Vec<u8> { if app { vec![0x1b, b'O', c] } else { vec![0x1b, b'[', c] } };
    let tilde = |n: &str| -> Vec<u8> { format!("\x1b[{n}~").into_bytes() };
    Some(match name {
        "Enter" | "Return" | "KPEnter" => b"\r".to_vec(),
        "Escape" | "Esc" => b"\x1b".to_vec(),
        "Tab" => b"\t".to_vec(),
        "BTab" | "BackTab" => b"\x1b[Z".to_vec(),
        "Space" => b" ".to_vec(),
        "BSpace" | "Backspace" => b"\x7f".to_vec(),
        "Up" => csi_or_ss3(b'A'),
        "Down" => csi_or_ss3(b'B'),
        "Right" => csi_or_ss3(b'C'),
        "Left" => csi_or_ss3(b'D'),
        "Home" => csi_or_ss3(b'H'),
        "End" => csi_or_ss3(b'F'),
        "PageUp" | "PgUp" | "PPage" => tilde("5"),
        "PageDown" | "PgDn" | "NPage" => tilde("6"),
        "Insert" | "IC" => tilde("2"),
        "Delete" | "Del" | "DC" => tilde("3"),
        "F1" => b"\x1bOP".to_vec(),
        "F2" => b"\x1bOQ".to_vec(),
        "F3" => b"\x1bOR".to_vec(),
        "F4" => b"\x1bOS".to_vec(),
        "F5" => tilde("15"),
        "F6" => tilde("17"),
        "F7" => tilde("18"),
        "F8" => tilde("19"),
        "F9" => tilde("20"),
        "F10" => tilde("21"),
        "F11" => tilde("23"),
        "F12" => tilde("24"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_controls_and_literals() {
        assert_eq!(key_bytes("C-c", false), vec![3]);
        assert_eq!(key_bytes("C-u", false), vec![0x15]);
        assert_eq!(key_bytes("C-C", false), vec![3]);
        assert_eq!(key_bytes("^D", false), vec![4]);
        assert_eq!(key_bytes("Enter", false), b"\r");
        assert_eq!(key_bytes("q", false), b"q");
        assert_eq!(key_bytes("hello world", false), b"hello world");
        assert_eq!(key_bytes("M-x", false), b"\x1bx");
        assert_eq!(key_bytes("Up", false), b"\x1b[A");
        assert_eq!(key_bytes("Up", true), b"\x1bOA");
        assert_eq!(key_bytes("PageDown", false), b"\x1b[6~");
        assert_eq!(keys_bytes(&["y", "Enter"], false), b"y\r");
        for (name, bytes) in [
            ("F1", "\x1bOP"), ("F5", "\x1b[15~"), ("F10", "\x1b[21~"), ("F12", "\x1b[24~"), ("Space", " "), ("Tab", "\t"),
            ("S-Tab", "\x1b[Z"), ("BTab", "\x1b[Z"), ("Esc", "\x1b"), ("Return", "\r"), ("Del", "\x1b[3~"), ("Backspace", "\x7f"),
            ("S-Up", "\x1b[1;2A"), ("C-Left", "\x1b[1;5D"), ("M-Right", "\x1b[1;3C"), ("S-F1", "\x1b[1;2P"), ("C-F5", "\x1b[15;5~"),
            ("C-S-End", "\x1b[1;6F"), ("S-PageUp", "\x1b[5;2~"), ("M-Enter", "\x1b\r"), ("M-C-x", "\x1b\x18"), ("M-Tab", "\x1b\t"),
        ] {
            assert_eq!(key_bytes(name, false), bytes.as_bytes(), "{name}");
        }
        assert_eq!(key_bytes("C-Up", true), b"\x1b[1;5A", "no cursor-key mode with a modifier");
        for text in ["S-", "a-b", "S-x", "C-", "-", "x-Up"] {
            assert_eq!(key_bytes(text, false), text.as_bytes(), "{text}");
        }
        // Not a control name: literal, as tmux does.
        assert_eq!(key_bytes("C-cat", false), b"C-cat");
    }
}
