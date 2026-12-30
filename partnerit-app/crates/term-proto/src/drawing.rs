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
//!
//! For the same reason the clearing of a page is followed here. A page has nothing older on it only when all of it was cleared:
//! `CSI 2 J`, `CSI J` with the cursor in the corner, or mode 1049, which empties the alternate screen. Mode 47 shows the alternate
//! screen as the last program left it, `CSI 3 J` clears the history alone, and `CSI J` below the first line leaves what is above.

/// Reads the output for the signs above.
#[derive(Debug, Default)]
pub(crate) struct Drawing {
    state: Scan,
    params: Vec<u8>,
    cursor_keys: bool,
    keypad: bool,
    hidden: bool,
    /// The alternate screen as `vt100` knows it: modes 47 and 1049.
    alternate: bool,
    /// Mode 1047, which `vt100` does not know.
    alternate_1047: bool,
    /// The cursor's rows count from the scroll region.
    origin: bool,
    on: bool,
    /// The screen was cleared since the modes were switched on: nothing on it is older than the program.
    cleared: bool,
    /// The cursor is in the first column of the first row.
    home: bool,
    pages: u64,
    /// How many times a program took the alternate screen, and which of them last cleared it.
    alternate_pages: u64,
    alternate_cleared: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Scan {
    #[default]
    Text,
    Escape,
    /// `ESC (` and the like: the next byte names a character set.
    Set,
    Sequence,
}

/// Control characters that leave the cursor in the corner.
fn stays(b: u8) -> bool {
    matches!(b, 0x00 | 0x07 | 0x08 | 0x0d..=0x0f)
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
                (Scan::Text, _) => self.home &= stays(b),
                (Scan::Escape, b'[') => {
                    self.state = Scan::Sequence;
                    self.params.clear();
                }
                (Scan::Escape, 0x20..=0x2f) => self.state = Scan::Set,
                (Scan::Set, _) => self.state = Scan::Text,
                (Scan::Escape, _) => {
                    match b {
                        b'=' => self.keypad = true,
                        b'>' => self.keypad = false,
                        b'c' => {
                            *self = Drawing { pages: self.pages, alternate_pages: self.alternate_pages, ..Drawing::default() };
                            self.alternate_emptied();
                        }
                        b'7' => {}
                        _ => self.home = false,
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
                (Scan::Sequence, _) => self.home &= stays(b),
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
                        "6" => {
                            self.origin = set;
                            self.home = false;
                        }
                        "47" | "1049" => {
                            self.alternate_pages += u64::from(set && !self.alternate);
                            self.alternate = set;
                            self.home = false;
                            if set && p == "1049" {
                                self.alternate_cleared = self.alternate_pages;
                            }
                        }
                        "1047" => self.alternate_1047 = set,
                        "2004" if set => self.on = false,
                        _ => {}
                    }
                }
                self.modes_changed();
            }
            b'H' | b'f' => {
                let mut at = params.split(';').map(|p| p.parse::<u32>().unwrap_or(1));
                let (row, column) = (at.next().unwrap_or(1), at.next().unwrap_or(1));
                self.home = row <= 1 && column <= 1 && !self.origin;
                if row > 1 && self.modes() && !self.alternate && !self.alternate_1047 && !self.on {
                    self.on = true;
                    self.pages += 1;
                }
            }
            b'J' if params == "2" || (self.home && matches!(params.as_str(), "" | "0")) => {
                if self.alternate {
                    self.alternate_cleared = self.alternate_pages;
                } else {
                    self.cleared |= self.modes();
                }
            }
            // These do not move the cursor.
            b'J' | b'K' | b'L' | b'M' | b'P' | b'X' | b'@' | b'm' | b'n' | b'c' | b'q' | b't' | b'h' | b'l' => {}
            _ => self.home = false,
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
        self.on = page && self.modes() && !self.alternate && !self.alternate_1047;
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

    pub(crate) fn alternate_pages(&self) -> u64 {
        self.alternate_pages
    }

    /// The number of the page on the alternate screen during which it was last cleared.
    pub(crate) fn alternate_cleared(&self) -> u64 {
        self.alternate_cleared
    }

    /// The alternate screen was emptied while it was not shown.
    pub(crate) fn alternate_emptied(&mut self) {
        self.alternate_cleared = self.alternate_pages + 1;
    }

    /// A new emulator shows the main screen.
    pub(crate) fn restarted(&mut self) {
        self.alternate = false;
    }
}
