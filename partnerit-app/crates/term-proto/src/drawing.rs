//! Whether a program draws a page of its own on the main screen (job-yz55).
//!
//! `less`, `vim` and `htop` take the alternate screen, and the original knew full-screen programs by that alone. pfTop does not:
//! it switches the cursor keys and the keypad to the application's, clears the screen and draws its table in place, so by the
//! alternate screen it is a running command whose last line may end like a prompt.
//!
//! The keypad modes alone prove nothing: zsh and fish switch them on while a command line is edited, and off before a command
//! runs. What a line editor does not do is to put the cursor on a numbered row: it moves relative to where it is, because it does
//! not know the row. So a page is one when a program, with such a mode on or the cursor hidden, places the cursor on a row below
//! the first (`CSI 5;1H`; `CSI H` alone is also a shell's `C-l`). It ends when all those modes are off again, which programs do as
//! they leave, or when a line editor starts (bracketed paste on), for a program that was killed and left the modes on.
//!
//! The bytes are read here because `vt100` does not tell how the cursor came to its place.

/// Reads the output for the signs above.
#[derive(Debug, Default)]
pub(crate) struct Drawing {
    state: Scan,
    params: Vec<u8>,
    cursor_keys: bool,
    keypad: bool,
    hidden: bool,
    alternate: bool,
    on: bool,
    /// The screen was cleared since the modes were switched on: nothing on it is older than the program.
    cleared: bool,
    home: bool,
    pages: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Scan {
    #[default]
    Text,
    Escape,
    Sequence,
}

/// The line-drawing characters of the terminal's second character set.
///
/// `dialog` and other curses programs draw their frames with `ESC ( 0` and letters (`lqqk`), which `vt100` shows as the letters. Added
/// for the screenshot (job-yz55): they become the lines that a person sees, before the emulator reads them. Not for what a
/// repaint shows: the core has the letters there too.
#[derive(Debug, Default)]
pub(crate) struct Frames {
    /// The set of G0 and of G1 is the line drawing.
    drawn: [bool; 2],
    /// SO chose G1.
    second: bool,
    state: Set,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Set {
    #[default]
    Text,
    Escape,
    /// `ESC (` (0) or `ESC )` (1) was read.
    Designate(usize),
    Sequence,
    /// A string (`ESC ]`, `ESC P`, ...), up to BEL or the next escape.
    String,
}

/// From 0x60 (`` ` ``) to 0x7e (`~`).
const LINES: [char; 31] = [
    '◆', '▒', '␉', '␌', '␍', '␊', '°', '±', '␤', '␋', '┘', '┐', '┌', '└', '┼', '⎺', '⎻', '─', '⎼', '⎽', '├', '┤', '┴', '┬', '│', '≤', '≥', 'π', '≠', '£', '·',
];

impl Frames {
    pub(crate) fn draw<'a>(&mut self, bytes: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        let mut out: Option<Vec<u8>> = None;
        for (i, &b) in bytes.iter().enumerate() {
            let mut line = None;
            self.state = match (self.state, b) {
                (_, 0x1b) => Set::Escape,
                (Set::Escape, b'(') => Set::Designate(0),
                (Set::Escape, b')') => Set::Designate(1),
                (Set::Escape, b'[') => Set::Sequence,
                (Set::Escape, b']' | b'P' | b'X' | b'^' | b'_') => Set::String,
                (Set::Escape, b'c') => {
                    *self = Frames::default();
                    Set::Text
                }
                (Set::Escape, 0x20..=0x2f) => Set::Escape,
                (Set::Designate(g), _) => {
                    self.drawn[g] = b == b'0';
                    Set::Text
                }
                (Set::Sequence, 0x40..=0x7e) | (Set::String, 0x07) => Set::Text,
                (Set::Sequence, _) => Set::Sequence,
                (Set::String, _) => Set::String,
                (Set::Escape | Set::Text, _) => {
                    match b {
                        0x0e => self.second = true,
                        0x0f => self.second = false,
                        0x60..=0x7e if self.state == Set::Text && self.drawn[usize::from(self.second)] => line = Some(LINES[usize::from(b - 0x60)]),
                        _ => {}
                    }
                    Set::Text
                }
            };
            match (line, &mut out) {
                (Some(c), out) => out.get_or_insert_with(|| bytes[..i].to_vec()).extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
                (None, Some(out)) => out.push(b),
                (None, None) => {}
            }
        }
        out.map_or(std::borrow::Cow::Borrowed(bytes), std::borrow::Cow::Owned)
    }
}

/// Longer parameters belong to nothing that is looked for.
const MAX_PARAMS: usize = 32;

impl Drawing {
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match (self.state, b) {
                (_, 0x1b) => self.state = Scan::Escape,
                (Scan::Text, _) => self.home &= b < 0x20,
                (Scan::Escape, b'[') => {
                    self.state = Scan::Sequence;
                    self.params.clear();
                }
                (Scan::Escape, _) => {
                    match b {
                        b'=' => self.keypad = true,
                        b'>' => self.keypad = false,
                        b'c' => *self = Drawing { pages: self.pages, ..Drawing::default() },
                        _ => {}
                    }
                    self.state = Scan::Text;
                    self.modes_changed();
                }
                (Scan::Sequence, 0x20..=0x3f) => {
                    if self.params.len() < MAX_PARAMS {
                        self.params.push(b);
                    }
                }
                (Scan::Sequence, 0x40..=0x7e) => {
                    self.state = Scan::Text;
                    self.sequence(b);
                }
                // A control character inside a sequence acts and the sequence goes on.
                (Scan::Sequence, _) => {}
            }
        }
    }

    fn sequence(&mut self, last: u8) {
        let params = String::from_utf8_lossy(&self.params).into_owned();
        match last {
            b'h' | b'l' if params.starts_with('?') => {
                let set = last == b'h';
                for p in params[1..].split(';') {
                    match p {
                        "1" => self.cursor_keys = set,
                        "25" => self.hidden = !set,
                        "47" | "1047" | "1049" => self.alternate = set,
                        "2004" if set => self.on = false,
                        _ => {}
                    }
                }
                self.modes_changed();
            }
            b'H' | b'f' => {
                let row = params.split(';').next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(1);
                self.home = row <= 1;
                if row > 1 && self.modes() && !self.alternate && !self.on {
                    self.on = true;
                    self.pages += 1;
                }
            }
            b'J' if params == "2" || params == "3" || (self.home && matches!(params.as_str(), "" | "0")) => self.cleared |= self.modes(),
            _ => {}
        }
    }

    fn modes(&self) -> bool {
        self.cursor_keys || self.keypad || self.hidden
    }

    fn modes_changed(&mut self) {
        if !self.modes() {
            self.on = false;
            self.cleared = false;
        }
    }

    /// After a repaint, which draws every screen with numbered rows: `page` is what the caller sees on it.
    pub(crate) fn repainted(&mut self, page: bool) {
        self.on = page && self.modes() && !self.alternate;
        self.pages += u64::from(self.on);
        self.cleared = false;
    }

    /// A program draws a page on the main screen.
    pub(crate) fn on(&self) -> bool {
        self.on
    }

    pub(crate) fn cleared(&self) -> bool {
        self.on && self.cleared
    }

    pub(crate) fn pages(&self) -> u64 {
        self.pages
    }
}
