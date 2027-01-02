//! Screen model of one terminal: what the program has drawn, kept so that a client attaching at any moment can be
//! given a complete picture (the "paint") and so that `terminal.read` can answer without a client.
//!
//! # Emulator
//!
//! The model is the `vt100` crate (0.18), the emulator the guard's screen model in the application already uses, so a
//! paint produced here rebuilds the same screen there. It provides the cell grid with attributes, the cursor (with
//! the pending-wrap state at the last column), the input modes (cursor keys, keypad, bracketed paste, mouse), the
//! cursor style, the title (through a callback) and every row that leaves the top of the screen (through a
//! callback), which is how the history for `terminal.read` and for an attach with `history` is kept.
//!
//! What `vt100` does not expose, and how this module covers it:
//! * The main screen while the alternate screen is active. Its grid is private, so the moment a program switches to
//!   the alternate screen the model keeps a copy of the screen (`main`), taken just before the switch. While the
//!   alternate screen is active nothing is drawn on the main screen; a resize is applied to the copy as well.
//! * DEC mode 1047, the third way to the alternate screen, which the emulator does not know ([`Model::switch_1047`]).
//! * The scroll margins (`CSI t;b r`). They are tracked here per screen, with the emulator's own rules, and put into
//!   the paint.
//! * Focus reporting (`CSI ? 1004 h`): tracked, so FOCUS frames reach only a program that asked for focus reports.
//! * The kitty keyboard protocol's flags ([`KeyFlags`]): one stack per screen, tracked here, answered here and put
//!   into the paint, so a viewer attaching later encodes keys the way the program asked for.
//!
//! Known limits of the paint (none of them is reproduced by the emulator's own formatted output): the cursor saved
//! with `ESC 7`, origin mode, tab stops other than every 8 columns, character sets, and a title set while no
//! program reads it are not part of it; a scroll region in the paint is set with `ESC 7`/`ESC 8`, which leaves the
//! saved cursor at the current position.
//!
//! # Terminal queries
//!
//! Like the previous core, the core answers three queries itself and removes them from what clients receive, so a
//! program gets exactly one answer whether or not a client (whose own terminal would answer too) is attached:
//! primary device attributes (`CSI c`), the status report (`CSI 5 n`) and the cursor position report (`CSI 6 n`).
//! This core also answers the kitty keyboard protocol's query (`CSI ? u`, see [`KeyFlags`]); the previous core had no
//! such protocol. A program such as Claude Code sends that query followed by `CSI c` and decides from the order of
//! the answers: an answer to `CSI ? u` given by a client would arrive after the core's answer to `CSI c`, too late.
//! Every other query passes through to the clients. A query split between two reads of the terminal is held back
//! (at most [`HOLD_MAX`] bytes) until the rest arrives, and so is any escape sequence cut by the end of a read; held
//! bytes are neither in the model nor sent to anyone yet, so the paint and the live bytes always agree.
//!
//! # What a program can make the model keep
//!
//! Everything here has a bound the program does not decide: the grid (at most [`MAX_SIZE`] squared, 22 bytes of text a
//! cell), the history ([`HISTORY_ROWS`] and [`HISTORY_BYTES`]; a line without an end is rows of it), the held-back tail
//! ([`HOLD_MAX`]), the keyboard stacks, the title (512 characters) and an operating system command (`partnerit-osc`,
//! which the emulator would otherwise keep until its end). The emulator keeps nothing of the other string sequences
//! (DCS, APC, PM, SOS). Of the operating system commands the model uses only the title; a link, a copied text (OSC 52) or
//! a working directory (OSC 7) is not in the paint. The clients get every byte of all of them.

use partnerit_osc::{OscBound, WholeCharacters};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::num::NonZeroU16;
use vt100::capture::{basic_formatted_to_plain, BasicFormattedCaptureState, RowContents};

/// Size of a terminal nobody has claimed (the previous core's headless default).
pub const DEFAULT_COLS: u16 = 200;
pub const DEFAULT_ROWS: u16 = 120;
pub const MAX_SIZE: u16 = 1000;
/// Rows kept above the screen for `terminal.read` and for an attach with `history`.
const HISTORY_ROWS: usize = 10_000;
const HISTORY_BYTES: usize = 8 * 1024 * 1024;
/// Longest unfinished escape sequence held back at the end of a read.
const HOLD_MAX: usize = 64;

/// Answer to primary device attributes: a VT220-class terminal with ANSI colour, the previous core's answer.
const DA1_REPLY: &[u8] = b"\x1b[?62;22c";

/// The kitty keyboard protocol's flags the window's terminal encodes (`partnerit-app/ui/src/kitty-keyboard.ts`, which
/// holds the same value): only "disambiguate escape codes" (1). Flags a program asks for beyond these are dropped when
/// they are stored, so the answer to `CSI ? u` names exactly what the program gets.
pub const KEY_FLAGS_SUPPORTED: u8 = 1;
/// Depth of each stack, as in kitty: a push onto a full stack drops the oldest entry.
const KEY_FLAGS_DEPTH: usize = 8;
/// In a paint: empties the receiver's stack of the screen it is on (any count larger than the depth does).
const KEY_FLAGS_CLEAR: &str = "\x1b[<99u";

/// One screen's stack of the kitty keyboard protocol (https://sw.kovidgoyal.net/kitty/keyboard-protocol/): push
/// `CSI > flags u`, pop `CSI < n u`, set `CSI = flags ; mode u`, query `CSI ? u`. The flags in force are the top
/// entry, 0 when the stack is empty. The main and the alternate screen have one each; the alternate screen's stack is
/// emptied when the alternate screen is entered, so a full-screen program that ended without popping does not leave
/// the next one with its keys encoded. The window's tracker (`kitty-keyboard.ts`) keeps the same rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyFlags(Vec<u8>);

impl KeyFlags {
    pub fn current(&self) -> u8 {
        self.0.last().copied().unwrap_or(0)
    }

    pub fn push(&mut self, flags: u16) {
        if self.0.len() == KEY_FLAGS_DEPTH {
            self.0.remove(0);
        }
        self.0.push(mask(flags));
    }

    /// `n` 0 (the parameter left out) pops one entry, as in kitty.
    pub fn pop(&mut self, n: u16) {
        let n = usize::from(n.max(1)).min(self.0.len());
        self.0.truncate(self.0.len() - n);
    }

    /// Mode 1 (or left out) replaces the flags in force, 2 adds to them, 3 removes from them; on an empty stack the
    /// change applies to a first entry of 0.
    pub fn set(&mut self, flags: u16, mode: u16) {
        if self.0.is_empty() {
            self.0.push(0);
        }
        let top = self.0.last_mut().expect("not empty");
        let q = mask(flags);
        match mode {
            0 | 1 => *top = q,
            2 => *top |= q,
            3 => *top &= !q,
            _ => {}
        }
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The pushes that rebuild this stack in a receiver whose stack is empty.
    fn replay(&self, s: &mut String) {
        for f in &self.0 {
            s.push_str(&format!("\x1b[>{f}u"));
        }
    }
}

fn mask(flags: u16) -> u8 {
    (flags & u16::from(KEY_FLAGS_SUPPORTED)) as u8
}

/// The start of every paint: abandon whatever sequence the receiver is in, reset modes, margins, attributes and the
/// cursor, return to the main screen and clear it. A receiver that keeps its state across a paint (the window's
/// terminal after a lag) ends up where a fresh one starts.
const PREAMBLE: &str = concat!(
    "\x18",
    "\x1b[!p",
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l",
    "\x1b[?1004l\x1b[?2004l\x1b[?1l\x1b>",
    "\x1b[?1049l\x1b[?47l",
    "\x1b[?6l\x1b[r\x1b[m\x1b[?25h\x1b[0 q",
    "\x1b[H\x1b[2J",
);

pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(1, MAX_SIZE), rows.clamp(1, MAX_SIZE))
}

fn nz(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v.max(1)).expect("non-zero")
}

struct HistoryRow {
    /// The row in the emulator's "basic formatted" form: text and SGR sequences only.
    text: String,
    /// The row continues on the next one (the program's line was wider than the terminal).
    wrapped: bool,
}

#[derive(Default)]
struct Callbacks {
    title: String,
    history: VecDeque<HistoryRow>,
    history_bytes: usize,
    capture: BasicFormattedCaptureState,
}

impl vt100::Callbacks for Callbacks {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.title = String::from_utf8_lossy(title).chars().filter(|c| !c.is_control()).take(512).collect();
    }

    fn on_scroll(&mut self, row: RowContents<'_>, alternate_screen: bool) {
        if alternate_screen {
            return;
        }
        let mut text = String::new();
        let _ = row.write_formatted_basic(&mut text, &mut self.capture);
        // The capture writes a newline before a row when the row before it ended a line; no newline means the row
        // before it wrapped into this one.
        match text.strip_prefix('\n') {
            Some(rest) => text = rest.to_string(),
            None => {
                if let Some(prev) = self.history.back_mut() {
                    prev.wrapped = true;
                }
            }
        }
        self.history_bytes += text.len();
        self.history.push_back(HistoryRow { text, wrapped: false });
        while self.history.len() > HISTORY_ROWS || self.history_bytes > HISTORY_BYTES {
            match self.history.pop_front() {
                Some(r) => self.history_bytes -= r.text.len(),
                None => break,
            }
        }
    }
}

/// What one read of the terminal produced.
pub struct Processed {
    /// Bytes for the clients: the input minus the answered queries and minus a held-back tail.
    pub out: Vec<u8>,
    /// Answers to write back to the program.
    pub replies: Vec<u8>,
}

/// `terminal.read`'s answer.
pub struct ReadOut {
    pub text: String,
    pub complete: bool,
    pub how: &'static str,
    pub why: Option<&'static str>,
}

/// Copies of the screen that one part of the output may cost ([`Model::process_part`]).
const MAX_COPIES: usize = 4;

pub struct Model {
    parser: vt100::Parser<Callbacks>,
    /// The main screen as it was when the alternate screen was entered; `None` while the main screen is active.
    main: Option<vt100::Screen>,
    /// Scroll margins of the main (0) and alternate (1) screen, 0-based; `None` is the whole screen.
    region: [Option<(u16, u16)>; 2],
    focus_reporting: bool,
    /// The kitty keyboard protocol's stacks of the main (0) and alternate (1) screen.
    key_flags: [KeyFlags; 2],
    /// Held-back bytes: an escape sequence cut by the end of the last read.
    pending: Vec<u8>,
    /// Bounds an operating system command for the emulator alone: the clients get it whole.
    osc: OscBound,
    /// Holds back a character cut by the end of a read, also for the emulator alone.
    characters: WholeCharacters,
}

struct Csi {
    end: usize,
    private: Option<u8>,
    params: Vec<u16>,
    intermediates: bool,
    fin: u8,
}

enum Seq {
    /// The sequence is not complete in the buffer.
    Incomplete,
    /// Nothing of interest; scanning goes on at this index.
    Skip(usize),
    Esc { end: usize, fin: u8 },
    Csi(Csi),
}

/// Reads the escape sequence that starts at `esc` (an `ESC` byte), the way the emulator's parser would.
fn parse(b: &[u8], esc: usize) -> Seq {
    let Some(&k) = b.get(esc + 1) else { return Seq::Incomplete };
    match k {
        b'[' => {
            let mut j = esc + 2;
            let mut private = None;
            if let Some(&c) = b.get(j) {
                if matches!(c, b'<' | b'=' | b'>' | b'?') {
                    private = Some(c);
                    j += 1;
                }
            }
            let mut params = Vec::new();
            let mut cur: Option<u32> = None;
            let mut sub = false;
            while let Some(&c) = b.get(j) {
                match c {
                    b'0'..=b'9' if !sub => cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(u32::from(c - b'0'))),
                    b'0'..=b'9' => {}
                    b';' => {
                        params.push(cur.unwrap_or(0).min(u32::from(u16::MAX)) as u16);
                        cur = None;
                        sub = false;
                    }
                    b':' => sub = true,
                    0x3c..=0x3f => {}
                    _ => break,
                }
                j += 1;
            }
            if let Some(v) = cur {
                params.push(v.min(u32::from(u16::MAX)) as u16);
            }
            let mut intermediates = false;
            while let Some(&c) = b.get(j) {
                if (0x20..=0x2f).contains(&c) {
                    intermediates = true;
                    j += 1;
                } else {
                    break;
                }
            }
            match b.get(j) {
                None => Seq::Incomplete,
                Some(&fin) if (0x40..=0x7e).contains(&fin) => Seq::Csi(Csi { end: j + 1, private, params, intermediates, fin }),
                // A control character inside a sequence: not one this module cares about.
                Some(_) => Seq::Skip(j),
            }
        }
        // String sequences (OSC, DCS, APC, PM, SOS) are not looked into; an ESC inside one ends it, as in the parser.
        b']' | b'P' | b'_' | b'^' | b'X' => Seq::Skip(esc + 2),
        _ => {
            let mut j = esc + 1;
            while let Some(&c) = b.get(j) {
                if (0x20..=0x2f).contains(&c) {
                    j += 1;
                } else {
                    break;
                }
            }
            match b.get(j) {
                None => Seq::Incomplete,
                Some(&fin) if fin >= 0x30 => Seq::Esc { end: j + 1, fin },
                Some(_) => Seq::Skip(j),
            }
        }
    }
}

impl Model {
    pub fn new(cols: u16, rows: u16) -> Model {
        let (cols, rows) = clamp_size(cols, rows);
        Model {
            parser: vt100::Parser::new_with_callbacks(nz(rows), nz(cols), 0, Callbacks::default()),
            main: None,
            region: [None, None],
            focus_reporting: false,
            key_flags: [KeyFlags::default(), KeyFlags::default()],
            pending: Vec::new(),
            osc: OscBound::default(),
            characters: WholeCharacters::default(),
        }
    }

    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (cols.get(), rows.get())
    }

    pub fn title(&self) -> &str {
        &self.parser.callbacks().title
    }

    #[cfg(test)]
    pub fn alternate_screen(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    pub fn focus_reporting(&self) -> bool {
        self.focus_reporting
    }

    /// The kitty keyboard flags in force on the active screen.
    pub fn key_flags(&self) -> u8 {
        self.key_flags[usize::from(self.parser.screen().alternate_screen())].current()
    }

    fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        self.parser.process(&self.osc.bound(self.characters.take(Cow::Borrowed(bytes))));
        out.extend_from_slice(bytes);
        if self.main.is_some() && !self.parser.screen().alternate_screen() {
            self.main = None;
        }
    }

    /// Bytes for the emulator alone: the clients got the program's own.
    fn emulate(&mut self, bytes: &[u8]) {
        self.parser.process(&self.osc.bound(Cow::Borrowed(bytes)));
    }

    /// `CSI ? 1047 h` and `l`, which the emulator ignores: without this a program's full-screen picture was drawn over
    /// the main screen here, while the window's terminal showed the alternate one. As in xterm and in the window's
    /// xterm.js: the cursor stays where it is in both directions (nothing is saved or restored, which is 1049's part),
    /// the alternate screen starts empty with whole-screen margins (xterm empties it on the way back, xterm.js on both;
    /// nobody sees the difference), and a switch to the screen that is already active changes nothing.
    fn switch_1047(&mut self, alternate: bool) {
        let screen = self.parser.screen();
        if screen.alternate_screen() == alternate {
            return;
        }
        let (row, col) = screen.cursor_position();
        if alternate {
            self.main = Some(screen.clone());
            self.region[1] = None;
            self.key_flags[1].clear();
        } else {
            self.main = None;
        }
        let switch = if alternate { "\x1b[?47h\x1b[?6l\x1b[r\x1b[2J" } else { "\x1b[?47l" };
        self.emulate(format!("{switch}\x1b[{};{}H", row + 1, col + 1).as_bytes());
    }

    /// Takes one read of the program's output.
    #[cfg(test)]
    pub fn process(&mut self, input: &[u8]) -> Processed {
        let mut all = Processed { out: Vec::new(), replies: Vec::new() };
        let mut taken = 0;
        while taken < input.len() {
            let (p, n) = self.process_part(&input[taken..]);
            taken += n;
            all.out.extend(p.out);
            all.replies.extend(p.replies);
        }
        all
    }

    /// Takes the start of `input` and says how many bytes that was: all of it, unless the program switched to the alternate
    /// screen [`MAX_COPIES`] times in it. Each switch copies the whole screen for a few bytes of output, so the caller lets go of
    /// the terminal between two parts. A part ends between two sequences: a paint may follow it.
    pub fn process_part(&mut self, input: &[u8]) -> (Processed, usize) {
        let mut buf = std::mem::take(&mut self.pending);
        let held = buf.len();
        buf.extend_from_slice(input);
        let mut copies = 0;
        let mut p = Processed { out: Vec::with_capacity(buf.len()), replies: Vec::new() };
        // `buf[fed..]` has not been given to the emulator yet.
        let mut fed = 0;
        let mut i = 0;
        while let Some(off) = memchr::memchr(0x1b, &buf[i..]) {
            if copies >= MAX_COPIES {
                self.feed(&buf[fed..i], &mut p.out);
                // The last switch ended behind what was held back, which was no whole sequence.
                return (p, i - held);
            }
            let esc = i + off;
            match parse(&buf, esc) {
                Seq::Incomplete => {
                    if buf.len() - esc <= HOLD_MAX {
                        self.feed(&buf[fed..esc], &mut p.out);
                        self.pending = buf[esc..].to_vec();
                        return (p, input.len());
                    }
                    break;
                }
                Seq::Skip(next) => i = next,
                Seq::Esc { end, fin } => {
                    if fin == b'c' {
                        // Full reset: the emulator starts again, and so does what is tracked here.
                        self.feed(&buf[fed..end], &mut p.out);
                        fed = end;
                        self.main = None;
                        self.region = [None, None];
                        self.focus_reporting = false;
                        self.key_flags = [KeyFlags::default(), KeyFlags::default()];
                    }
                    i = end;
                }
                Seq::Csi(c) => {
                    let plain = c.private.is_none() && !c.intermediates;
                    if plain && c.fin == b'c' && c.params.iter().all(|v| *v == 0) && c.params.len() <= 1 {
                        self.feed(&buf[fed..esc], &mut p.out);
                        fed = c.end;
                        p.replies.extend_from_slice(DA1_REPLY);
                    } else if plain && c.fin == b'n' && c.params == [5] {
                        self.feed(&buf[fed..esc], &mut p.out);
                        fed = c.end;
                        p.replies.extend_from_slice(b"\x1b[0n");
                    } else if plain && c.fin == b'n' && c.params == [6] {
                        self.feed(&buf[fed..esc], &mut p.out);
                        fed = c.end;
                        let (row, col) = self.parser.screen().cursor_position();
                        let (cols, _) = self.size();
                        p.replies.extend_from_slice(format!("\x1b[{};{}R", row + 1, col.min(cols - 1) + 1).as_bytes());
                    } else if c.private == Some(b'?') && !c.intermediates && c.fin == b'u' {
                        // The kitty keyboard query: answered here and hidden, like the queries above.
                        self.feed(&buf[fed..esc], &mut p.out);
                        fed = c.end;
                        p.replies.extend_from_slice(format!("\x1b[?{}u", self.key_flags()).as_bytes());
                    } else if matches!(c.private, Some(b'>' | b'<' | b'=')) && !c.intermediates && c.fin == b'u' {
                        // Push, pop or set: passed on to the clients, whose terminals encode keys by them.
                        self.feed(&buf[fed..c.end], &mut p.out);
                        fed = c.end;
                        let first = c.params.first().copied().unwrap_or(0);
                        let flags = &mut self.key_flags[usize::from(self.parser.screen().alternate_screen())];
                        match c.private {
                            Some(b'>') => flags.push(first),
                            Some(b'<') => flags.pop(first),
                            _ => flags.set(first, c.params.get(1).copied().unwrap_or(1)),
                        }
                    } else if c.private == Some(b'?') && !c.intermediates && (c.fin == b'h' || c.fin == b'l') {
                        if c.params.contains(&1004) {
                            self.focus_reporting = c.fin == b'h';
                        }
                        if c.params.contains(&1047) && !c.params.iter().any(|v| matches!(v, 47 | 1049)) {
                            // The whole sequence first: its other modes are the emulator's, 1047 it passes over.
                            self.feed(&buf[fed..c.end], &mut p.out);
                            fed = c.end;
                            self.switch_1047(c.fin == b'h');
                            copies += usize::from(c.fin == b'h');
                        } else if c.fin == b'h' && c.params.iter().any(|v| matches!(v, 47 | 1049)) {
                            // Entering the alternate screen starts its keyboard stack afresh (see `KeyFlags`); the
                            // bytes before the sequence first, so the emulator knows which screen is active.
                            self.feed(&buf[fed..esc], &mut p.out);
                            fed = esc;
                            if !self.parser.screen().alternate_screen() {
                                self.key_flags[1].clear();
                            }
                        }
                        if c.fin == b'h' && c.params.iter().any(|v| *v == 47 || *v == 1049) {
                            // Up to the final byte: the screen is as it is just before the switch.
                            self.feed(&buf[fed..c.end - 1], &mut p.out);
                            fed = c.end - 1;
                            if !self.parser.screen().alternate_screen() {
                                self.main = Some(self.parser.screen().clone());
                                copies += 1;
                            }
                            if c.params.contains(&1049) {
                                // The emulator clears the alternate screen, margins included.
                                self.region[1] = None;
                            }
                        }
                    } else if plain && c.fin == b'r' {
                        self.feed(&buf[fed..c.end], &mut p.out);
                        fed = c.end;
                        self.set_region(&c.params);
                    }
                    i = c.end;
                }
            }
        }
        let rest = buf[fed..].to_vec();
        self.feed(&rest, &mut p.out);
        (p, input.len())
    }

    /// Gives the held-back tail to the emulator and returns it for the clients (the program has ended).
    pub fn flush_pending(&mut self) -> Vec<u8> {
        let pending = std::mem::take(&mut self.pending);
        let mut out = Vec::new();
        self.feed(&pending, &mut out);
        out
    }

    /// The emulator's rules for `CSI t;b r`: 0 or a missing value is the edge; an empty region is the whole screen.
    fn set_region(&mut self, params: &[u16]) {
        let (_, rows) = self.size();
        let top = params.first().copied().filter(|v| *v != 0).unwrap_or(1);
        let bottom = params.get(1).copied().filter(|v| *v != 0).unwrap_or(rows);
        let (t, b) = (top - 1, (bottom - 1).min(rows - 1));
        let idx = usize::from(self.parser.screen().alternate_screen());
        self.region[idx] = (t < b && !(t == 0 && b == rows - 1)).then_some((t, b));
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = clamp_size(cols, rows);
        if (cols, rows) == self.size() {
            return;
        }
        self.parser.set_size(nz(rows), nz(cols));
        if let Some(main) = &mut self.main {
            main.set_size(nz(rows), nz(cols));
        }
        // The emulator resets the margins of both screens on a resize.
        self.region = [None, None];
    }

    /// A complete picture of the terminal: fed to a fresh emulator of the terminal's size, it gives the same screen,
    /// alternate-screen state, cursor, attributes, input modes and title. `history` rows of the main screen's history
    /// come first, so they end up in the receiver's scrollback.
    pub fn paint(&self, history: u32) -> Vec<u8> {
        let screen = self.parser.screen();
        let cb = self.parser.callbacks();
        let (_, rows) = self.size();
        let mut s = String::with_capacity(4096);
        s.push_str(PREAMBLE);
        let n = (history as usize).min(cb.history.len());
        if n > 0 {
            // Rows separated by CR LF, also a row that wrapped: its exact width is not known here.
            for (k, row) in cb.history.iter().skip(cb.history.len() - n).enumerate() {
                if k > 0 {
                    s.push_str("\r\n");
                }
                s.push_str(&row.text);
            }
            // From the bottom row, one line feed per history row still on the screen pushes exactly those rows into
            // the receiver's scrollback; the screen itself is drawn next.
            s.push_str(&format!("\x1b[m\x1b[{rows};1H"));
            for _ in 0..n.min(usize::from(rows)) {
                s.push('\n');
            }
        }
        let alternate = screen.alternate_screen();
        let main = if alternate { self.main.as_ref().unwrap_or(screen) } else { screen };
        s.push_str(&main.contents_formatted());
        region_fix(&mut s, self.region[0]);
        // Each screen's keyboard stack is emptied and pushed again on the screen it belongs to: the receiver may have
        // kept a stack of its own (the window's terminal resets before a repaint, another receiver may not).
        s.push_str(KEY_FLAGS_CLEAR);
        self.key_flags[0].replay(&mut s);
        if alternate {
            s.push_str("\x1b[?1049h");
            s.push_str(&screen.contents_formatted());
            region_fix(&mut s, self.region[1]);
            s.push_str(KEY_FLAGS_CLEAR);
            self.key_flags[1].replay(&mut s);
        }
        s.push_str(&screen.input_mode_formatted());
        if self.focus_reporting {
            s.push_str("\x1b[?1004h");
        }
        let style = match screen.cursor_style() {
            vt100::CursorStyle::Default => 0,
            vt100::CursorStyle::BlinkBlock => 1,
            vt100::CursorStyle::SteadyBlock => 2,
            vt100::CursorStyle::BlinkUnderline => 3,
            vt100::CursorStyle::SteadyUnderline => 4,
            vt100::CursorStyle::BlinkVerticalBar => 5,
            vt100::CursorStyle::SteadyVerticalBar => 6,
        };
        if style != 0 {
            s.push_str(&format!("\x1b[{style} q"));
        }
        if !cb.title.is_empty() {
            s.push_str(&format!("\x1b]2;{}\x1b\\", cb.title));
        }
        s.into_bytes()
    }

    /// Plain text of the screen, with `lines` rows of history above it when the main screen is active. Lines that
    /// wrapped are joined; trailing blanks and trailing empty lines are left out.
    ///
    /// The previous core could answer a history read on the alternate screen by scrolling the program ("stitched").
    /// This core never moves a program to read it: on the alternate screen the answer is the screen alone, marked
    /// incomplete when history was asked for.
    pub fn read(&self, lines: u32) -> ReadOut {
        let screen = self.parser.screen();
        let alternate = screen.alternate_screen();
        let mut logical: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut push = |text: &str, wrapped: bool| {
            cur.push_str(text);
            if !wrapped {
                logical.push(std::mem::take(&mut cur));
            }
        };
        let out = if lines > 0 && !alternate {
            let cb = self.parser.callbacks();
            let avail = cb.history.len();
            let take = (lines as usize).min(avail);
            for (k, row) in cb.history.iter().skip(avail - take).enumerate() {
                let plain: String = basic_formatted_to_plain(&row.text).collect();
                // Whether the newest history row wrapped into the screen's top row is known only once another row
                // follows it; until then it is in the capture state, whose fields are private but shown by `Debug`.
                // The unit test `read_joins_wrapped_lines_and_counts_history` fails if a new `vt100` changes that.
                let wrapped = if k + 1 == take { row.wrapped || format!("{:?}", cb.capture).contains("newline_pending: false") } else { row.wrapped };
                push(&plain, wrapped);
            }
            (avail >= lines as usize, "history", None)
        } else if lines > 0 {
            (false, "screen", Some("alternate_screen"))
        } else {
            (true, "screen", None)
        };
        let (cols, _) = self.size();
        for (i, row) in screen.rows(0, cols).enumerate() {
            push(&row, screen.row_wrapped(i as u16));
        }
        if !cur.is_empty() {
            logical.push(cur);
        }
        let mut lines_out: Vec<&str> = logical.iter().map(|l| l.trim_end()).collect();
        while lines_out.last().is_some_and(|l| l.is_empty()) {
            lines_out.pop();
        }
        ReadOut { text: lines_out.join("\n"), complete: out.0, how: out.1, why: out.2 }
    }
}

/// Sets the margins of the screen just drawn without moving its cursor (`CSI r` homes the cursor).
fn region_fix(s: &mut String, region: Option<(u16, u16)>) {
    if let Some((t, b)) = region {
        s.push_str(&format!("\x1b7\x1b[{};{}r\x1b8", t + 1, b + 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(m: &mut Model, chunks: &[&[u8]]) -> Processed {
        let mut all = Processed { out: Vec::new(), replies: Vec::new() };
        for c in chunks {
            let p = m.process(c);
            all.out.extend(p.out);
            all.replies.extend(p.replies);
        }
        all
    }

    /// A receiver that starts from nothing, as a new viewer does.
    fn rebuilt(m: &Model) -> vt100::Parser {
        let (cols, rows) = m.size();
        let mut p = vt100::Parser::new(nz(rows), nz(cols), 0);
        p.process(&m.paint(0));
        p
    }

    fn state(s: &vt100::Screen) -> (String, (u16, u16), bool, String, bool, bool) {
        (s.contents_formatted(), s.cursor_position(), s.alternate_screen(), s.input_mode_formatted(), s.hide_cursor(), s.bracketed_paste())
    }

    /// The model and a receiver rebuilt from its paint, then both fed the same bytes: same state.
    fn assert_follows(m: &mut Model, then: &[u8]) {
        let mut r = rebuilt(m);
        assert_eq!(state(r.screen()), state(m.parser.screen()), "right after the paint");
        let p = m.process(then);
        r.process(&p.out);
        assert_eq!(state(r.screen()), state(m.parser.screen()), "after the bytes that followed the paint");
    }

    #[test]
    fn paint_rebuilds_the_main_screen_with_colours_modes_and_a_cursor_waiting_to_wrap() {
        let mut m = Model::new(20, 5);
        m.process(b"\x1b[1;31mred\x1b[0m plain\r\n\x1b[?2004h\x1b[?1h\x1b[?25l");
        m.process(b"01234567890123456789");
        assert_follows(&mut m, b"X\x1b[32mgreen");
    }

    #[test]
    fn paint_on_the_alternate_screen_keeps_the_main_screen_underneath() {
        let mut m = Model::new(30, 6);
        m.process(b"main line 1\r\nmain line 2\r\n$ ");
        m.process(b"\x1b[?1049h\x1b[2J\x1b[H\x1b[1;32mALT\x1b[0m");
        assert!(m.alternate_screen());
        assert_follows(&mut m, b"\x1b[3;1Hmore alt");
        // Back to the main screen: the receiver must show what the main screen showed before.
        assert_follows(&mut m, b"\x1b[?1049lafter");
        assert!(!m.alternate_screen());
        assert!(m.read(0).text.starts_with("main line 1\nmain line 2\n$ after"), "{}", m.read(0).text);
    }

    /// job-2d9w: mode 1047, both ways, as the window's xterm.js does it.
    #[test]
    fn mode_1047_switches_to_an_empty_alternate_screen_and_back_with_the_cursor_kept() {
        let mut m = Model::new(30, 6);
        m.process(b"main line 1\r\n$ ");
        // A picture an earlier program left on the alternate screen, with margins: 1047 shows none of it.
        m.process(b"\x1b[?47hold\x1b[2;4r\x1b[?47l");
        let p = m.process(b"\x1b[?1047;2004h");
        assert_eq!(p.out, b"\x1b[?1047;2004h", "the clients get the program's own bytes");
        assert!(m.alternate_screen() && m.parser.screen().bracketed_paste());
        assert_eq!((m.parser.screen().contents().as_str(), m.parser.screen().cursor_position()), ("", (1, 2)), "empty, the cursor where it was");
        assert_follows(&mut m, b"\x1b[1;1HALT\n\n\n\n\n\nend");
        assert_eq!(m.read(10).why, Some("alternate_screen"));
        // Again while it is active: nothing changes.
        assert_follows(&mut m, b"\x1b[?1047h");
        assert!(m.parser.screen().contents().contains("end"));
        m.process(b"\x1b[3;5H");
        m.process(b"\x1b[?10");
        m.process(b"47l");
        assert!(!m.alternate_screen() && m.main.is_none());
        assert_eq!((m.read(0).text.as_str(), m.parser.screen().cursor_position()), ("main line 1\n$", (2, 4)), "the main screen is as it was, the cursor stays");
        // The other ways in and out meet it.
        m.process(b"\x1b[?1049hfull\x1b[?1047l");
        assert!(!m.alternate_screen() && m.read(0).text.starts_with("main line 1\n$"), "{}", m.read(0).text);
        m.process(b"\x1b[?1047hfull\x1b[?1049l");
        assert!(!m.alternate_screen() && m.read(0).text.starts_with("main line 1\n$"), "{}", m.read(0).text);
    }

    #[test]
    fn a_switch_split_between_reads_still_keeps_the_main_screen() {
        let mut m = Model::new(30, 6);
        m.process(b"under\r\n");
        m.process(b"\x1b[?10");
        m.process(b"49hALT");
        let mut r = rebuilt(&m);
        let p = m.process(b"\x1b[?1049l");
        r.process(&p.out);
        assert_eq!(state(r.screen()), state(m.parser.screen()));
        assert!(r.screen().contents().starts_with("under"));
    }

    #[test]
    fn scroll_margins_are_part_of_the_paint() {
        let mut m = Model::new(20, 8);
        m.process(b"\x1b[?1049h\x1b[2;5r\x1b[5;1H");
        assert_follows(&mut m, b"a\nb\nc\nd\ne\nf\n");
    }

    #[test]
    fn title_and_focus_reporting_are_part_of_the_paint() {
        let mut m = Model::new(20, 4);
        m.process(b"\x1b]2;my title\x07\x1b[?1004h");
        assert_eq!(m.title(), "my title");
        assert!(m.focus_reporting());
        let paint = String::from_utf8(m.paint(0)).unwrap();
        assert!(paint.contains("\x1b]2;my title\x1b\\") && paint.ends_with("\x1b\\") && paint.contains("\x1b[?1004h"));
        m.process(b"\x1b[?1004l");
        assert!(!m.focus_reporting());
    }

    #[test]
    fn queries_are_answered_and_hidden_also_when_split() {
        let mut m = Model::new(20, 4);
        let p = feed_all(&mut m, &[b"ab\x1b[", b"c", b"cd\x1b[6n\x1b[5n\x1b[>c"]);
        assert_eq!(p.out, b"abcd\x1b[>c");
        assert_eq!(p.replies, b"\x1b[?62;22c\x1b[1;5R\x1b[0n");
    }

    #[test]
    fn an_unfinished_sequence_is_held_until_its_end_arrives() {
        let mut m = Model::new(20, 4);
        let p = m.process(b"x\x1b[1;3");
        assert_eq!(p.out, b"x");
        let paint = m.paint(0);
        assert!(!String::from_utf8_lossy(&paint).contains("1;3"));
        let p = m.process(b"1mred");
        assert_eq!(p.out, b"\x1b[1;31mred");
        assert!(m.process(b"tail\x1b").out == b"tail");
        assert_eq!(m.flush_pending(), b"\x1b");
    }

    #[test]
    fn read_joins_wrapped_lines_and_counts_history() {
        let mut m = Model::new(10, 3);
        m.process(b"one\r\ntwo\r\n0123456789abc\r\nlast  \r\n$ ");
        // Screen rows: "abc", "last", "$ "; history: "one", "two", "0123456789" (wrapped into "abc").
        let r = m.read(0);
        assert_eq!((r.text.as_str(), r.complete, r.how), ("abc\nlast\n$", true, "screen"));
        let r = m.read(2);
        assert_eq!((r.text.as_str(), r.complete, r.how), ("two\n0123456789abc\nlast\n$", true, "history"));
        let r = m.read(50);
        assert_eq!((r.text.as_str(), r.complete), ("one\ntwo\n0123456789abc\nlast\n$", false));
        m.process(b"\x1b[?1049hfull screen");
        let r = m.read(5);
        assert_eq!((r.text.as_str(), r.complete, r.how, r.why), ("full screen", false, "screen", Some("alternate_screen")));
    }

    #[test]
    fn a_paint_with_history_puts_it_into_the_receivers_scrollback() {
        let mut m = Model::new(10, 3);
        m.process(b"h1\r\nh2\r\nh3\r\ns1\r\ns2\r\ns3");
        let mut r = vt100::Parser::new(nz(3), nz(10), 100);
        r.process(&m.paint(2));
        assert_eq!(r.screen().contents(), "s1\ns2\ns3");
        r.screen_mut().set_scrollback(2);
        assert_eq!(r.screen().contents(), "h2\nh3\ns1");
    }

    #[test]
    fn the_kitty_keyboard_query_is_answered_in_order_and_hidden() {
        let mut m = Model::new(20, 4);
        // Claude Code's probe: the query, then primary device attributes as the sentinel.
        let p = feed_all(&mut m, &[b"a\x1b[?u\x1b[c"]);
        assert_eq!(p.out, b"a");
        assert_eq!(p.replies, b"\x1b[?0u\x1b[?62;22c");
        // Push, set and pop pass through to the clients; the answer names only the supported flags.
        let p = feed_all(&mut m, &[b"\x1b[>31u\x1b[?", b"u"]);
        assert_eq!(p.out, b"\x1b[>31u");
        assert_eq!(p.replies, b"\x1b[?1u");
        let p = m.process(b"\x1b[=0;1u\x1b[?u\x1b[=1;2u\x1b[?u\x1b[=1;3u\x1b[?u\x1b[<u\x1b[?u");
        assert_eq!(p.out, b"\x1b[=0;1u\x1b[=1;2u\x1b[=1;3u\x1b[<u");
        assert_eq!(p.replies, b"\x1b[?0u\x1b[?1u\x1b[?0u\x1b[?0u");
        // `CSI u` without a prefix restores the cursor: not the protocol's, so it passes and nothing is answered.
        let p = m.process(b"\x1b[u");
        assert_eq!((p.out.as_slice(), p.replies.as_slice()), (b"\x1b[u".as_slice(), b"".as_slice()));
    }

    #[test]
    fn kitty_keyboard_stacks_are_per_screen_and_reset() {
        let mut m = Model::new(20, 4);
        m.process(b"\x1b[>1u\x1b[>0u\x1b[>1u");
        assert_eq!(m.key_flags(), 1);
        m.process(b"\x1b[<2u");
        assert_eq!(m.key_flags(), 1, "two of three popped");
        m.process(b"\x1b[<9u");
        assert_eq!(m.key_flags(), 0, "popping past the bottom empties the stack");
        m.process(b"\x1b[>1u\x1b[?1049h");
        assert_eq!(m.key_flags(), 0, "the alternate screen has its own stack");
        m.process(b"\x1b[>1u");
        assert_eq!(m.key_flags(), 1);
        m.process(b"\x1b[?1049l");
        assert_eq!(m.key_flags(), 1, "the main screen's stack is kept");
        m.process(b"\x1b[<u");
        assert_eq!(m.key_flags(), 0);
        // Leaving and entering again in one read: the alternate screen's stack starts afresh.
        m.process(b"\x1b[?1049h\x1b[?1049l\x1b[?1049h");
        assert_eq!(m.key_flags(), 0);
        m.process(b"\x1b[>1u\x1b[?1049l\x1b[>1u\x1bc");
        assert_eq!(m.key_flags(), 0, "a full reset empties both stacks");
        m.process(b"\x1b[?1049h");
        assert_eq!(m.key_flags(), 0);
        // A full stack drops its oldest entry.
        let mut f = KeyFlags::default();
        for _ in 0..KEY_FLAGS_DEPTH {
            f.push(1);
        }
        f.push(0);
        assert_eq!((f.0.len(), f.0[0], f.current()), (KEY_FLAGS_DEPTH, 1, 0));
    }

    #[test]
    fn a_paint_rebuilds_both_kitty_keyboard_stacks() {
        let mut m = Model::new(20, 4);
        m.process(b"\x1b[>1u\x1b[>0u\x1b[?1049h\x1b[>1u");
        // A receiver that kept stacks of its own (here: a deeper main stack) ends up with the program's.
        let mut r = Model::new(20, 4);
        r.process(b"\x1b[>1u\x1b[>1u\x1b[>1u");
        r.process(&m.paint(0));
        assert_eq!(r.key_flags, m.key_flags);
        let p = r.process(b"\x1b[?u");
        assert_eq!(p.replies, b"\x1b[?1u");
        r.process(b"\x1b[?1049l");
        m.process(b"\x1b[?1049l");
        assert_eq!((r.key_flags(), m.key_flags()), (0, 0));
        r.process(b"\x1b[<u");
        assert_eq!(r.key_flags(), 1, "the main screen's lower entry is there too");
        // The paint of a terminal that never used the protocol only empties the receiver's stack.
        let fresh = String::from_utf8(Model::new(20, 4).paint(0)).unwrap();
        assert!(fresh.contains(KEY_FLAGS_CLEAR) && !fresh.contains("\x1b[>"));
    }

    /// The memory of this process, in bytes.
    #[cfg(target_os = "linux")]
    fn resident() -> usize {
        std::fs::read_to_string("/proc/self/statm").unwrap().split(' ').nth(1).unwrap().parse::<usize>().unwrap() * 4096
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_string_without_an_end_takes_no_memory_and_reaches_the_clients_whole() {
        let part = vec![b'x'; 64 * 1024];
        for start in [b"\x1b]52;c;".as_slice(), b"\x1b]2;", b"\x1bPq", b"\x1b_G", b"\x1b^"] {
            let mut m = Model::new(40, 5);
            feed_all(&mut m, &[b"before ", start]);
            let before = resident();
            for _ in 0..2048 {
                assert!(m.process(&part).out == part, "the clients get every byte");
            }
            let grown = resident().saturating_sub(before);
            assert!(grown < 48 * 1024 * 1024, "{grown} bytes for 128 MiB after {start:?}");
            assert_eq!(m.process(b"\x1b\\after").out, b"\x1b\\after");
            assert_eq!(m.read(0).text, "before after");
        }
    }

    #[test]
    fn a_long_title_is_kept_as_far_as_it_is_shown() {
        let mut m = Model::new(40, 5);
        let long = vec![b't'; 200_000];
        feed_all(&mut m, &[b"\x1b]2;", &long, &long, b"\x07$ "]);
        assert_eq!(m.title(), "t".repeat(512));
        feed_all(&mut m, &[b"\x1b]2;next\x07"]);
        assert_eq!((m.title(), m.read(0).text.as_str()), ("next", "$"));
    }

    /// A program that switches screens all the time costs a bounded number of copies at a time, and the picture is the same as
    /// in one piece.
    #[test]
    fn a_read_full_of_screen_switches_is_taken_in_parts() {
        let read: Vec<u8> = (0..60).flat_map(|n| if n % 2 == 0 { format!("m{n}\x1b[?47ha{n}\x1b[?47l") } else { format!("m{n}\x1b[?1047ha{n}\x1b[?1047l") }.into_bytes()).chain(*b"end\x1b[?1049hALT\x1b[?10").collect();
        let mut m = Model::new(20, 5);
        m.process(b"\x1b[?4");
        let (mut taken, mut parts, mut out) = (0, 0, Vec::new());
        let read: Vec<u8> = [b"7l".to_vec(), read].concat();
        while taken < read.len() {
            let (p, n) = m.process_part(&read[taken..]);
            assert!(n > 0, "it goes on");
            taken += n;
            parts += 1;
            out.extend(p.out);
            assert_eq!(state(rebuilt(&m).screen()), state(m.parser.screen()), "a paint between two parts");
        }
        assert_eq!(parts, 61usize.div_ceil(MAX_COPIES));
        assert_eq!(out, [&b"\x1b[?4"[..], &read[..read.len() - 5]].concat(), "the clients get every byte but the unfinished sequence");
        assert_eq!((m.alternate_screen(), m.pending.as_slice()), (true, &b"\x1b[?10"[..]));
        assert!(m.main.as_ref().unwrap().contents().contains("end") && !m.main.as_ref().unwrap().contents().contains("ALT"));
    }

    /// `vte` lost the space when a read ended inside the `ą`.
    #[test]
    fn a_character_cut_by_the_end_of_a_read_costs_no_other() {
        let text = "ą ó 日 本".as_bytes();
        for n in 0..=text.len() {
            let mut m = Model::new(20, 2);
            assert_eq!(feed_all(&mut m, &[&text[..n], &text[n..]]).out, text, "the clients get every byte");
            assert_eq!(m.parser.screen().contents(), "ą ó 日 本", "cut at {n}");
        }
    }

    #[test]
    fn resize_while_on_the_alternate_screen_resizes_the_main_screen_too() {
        let mut m = Model::new(30, 6);
        m.process(b"under\r\n\x1b[?1049hALT");
        m.resize(20, 4);
        assert_follows(&mut m, b"\x1b[?1049l");
    }
}
