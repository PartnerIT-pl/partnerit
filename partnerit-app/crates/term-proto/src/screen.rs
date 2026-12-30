//! Screen model: the guard's own picture of one terminal, fed from the bytes of its attach stream.
//!
//! The original driver (`tmux.sh`) asked tmux for everything it needed about the pane: `capture-pane -p -J` for the
//! visible text and the whole history, `#{alternate_on}` for full-screen programs, and `#{history_size}` plus
//! `#{cursor_y}` for the "line counter" that baselines are measured in. Here there is no tmux, so this model
//! provides the same three things from the stream of one [`partnerit_core_client::Subscription`].
//!
//! # Choice of the emulator crate
//!
//! The terminal state itself comes from the `vt100` crate (0.18). The candidates were compared on what the port
//! needs, not on rendering:
//!
//! * `vt100` keeps a cell that a program wrote a space into apart from a cell that was never written, as tmux
//!   does. That matters for safety: the original's pattern `^>+ $` (a shell continuation prompt) only matches
//!   while the space after `>` survives; without it the bare `>` matches the free-prompt expression and a command
//!   would be typed into an unfinished command. It also reports every row that leaves the top of the screen
//!   (`Callbacks::on_scroll`), so the history can be kept here as compact text of any length instead of as a grid
//!   of cells. And it is small (`vte`, `unicode-width`, `itoa`).
//! * `alacritty_terminal` is well maintained and fast, but its cells are spaces from the start, so a written space
//!   cannot be told from an empty cell, and it has no hook for rows scrolling off; history would have to be a grid
//!   of 24-byte cells per column. It also pulls in its PTY layer (`polling`, `signal-hook`, `rustix-openpty`).
//! * `termwiz` has the escape parser and a surface, but the terminal emulation (`wezterm-term`) is not a
//!   published crate.
//!
//! # Lines and line numbers
//!
//! Text is handled in *logical* lines: rows that the terminal wrapped are joined, as `capture-pane -J` does. A
//! line number is the index of a logical line since the last repaint; the cursor's line is [`ScreenModel::line_now`].
//! Rows that scroll off the top go into a text log of completed lines (bounded by [`ScreenOptions`]), so "lines since
//! a baseline" is exact for any amount of output that fits the log, not only for the ~2000 lines of tmux's default
//! history. A repaint ([`ScreenModel::repaint`]) starts a new numbering; [`ScreenModel::generation`] tells callers
//! that a baseline taken earlier no longer applies.
//!
//! Known limits: `vt100` knows the alternate screen by mode 1049 and by the older 47 (which shows what the last program left
//! there, see [`ScreenModel::forget_before`]), not by 1047, and `CSI 2 J` clears the screen without pushing it into history (tmux pushes it). Programs started with `TERM=xterm-256color`
//! use 1049.
//!
//! # Tabs
//!
//! tmux 3.x remembers a tab character that moved the cursor over blank cells, and `capture-pane` gives the tab
//! back; `vt100` only moves the cursor. So that `run`, `capture` and job logs return the bytes of a `Makefile` or of
//! TSV data, every tab byte of the stream passes through [`ScreenModel`] before the emulator sees it, and the rule
//! is tmux's, established by experiment with tmux 3.8 (each case is a unit test below, with tmux's result):
//!
//! * A tab is kept when the cursor is not at the last column and every cell from the cursor up to the next tab stop
//!   is blank (never written, erased, or a written space). Those cells are then written with marker characters:
//!   the first records the tab and its width, the others are padding. Over text (`abcdefghij`, `\r`, tab) the tab
//!   only moves the cursor, as in tmux.
//! * At the last column, and when the cursor waits there to wrap, the tab does nothing, as in tmux; the byte is not
//!   given to `vt100`, which would pull a waiting cursor back and overwrite the last character.
//! * When text is read, a tab's first marker followed by all its padding becomes `\t`. Anything that changed one of
//!   its cells since (a space or text written into it, erased, inserted or deleted cells) leaves an incomplete run,
//!   and each of its marker cells reads as a space, as tmux's cells of a broken tab do (`a\tb`, `\r`, `CSI 3 C`, two
//!   spaces: `a       b`). So a tab is returned only where tmux returns one too.
//!
//! Because the markers are cells, it moves with the screen: scrolling, scroll regions, inserted and deleted lines,
//! wrapped rows, the alternate screen, and rows that leave the top into the log all keep their tabs. Lines are
//! decoded row by row before wrapped rows are joined. Marker characters that arrive in the output itself (plane-16
//! private use, U+10FFF1 to U+10FFF9) are replaced by U+10FFF0, a private-use character of the same width that is
//! not a marker, so they cannot pose as a tab (`vt100` drops U+FFFD, which would shift the columns).
//!
//! Deliberate differences from tmux, where tmux's text does not match its own screen: when cells inside a tab are
//! erased (`ECH`) or shifted (`ICH`, `DCH`, `EL` from inside it), tmux keeps the tab and adds stray spaces after it
//! (`a\t  b`, `a\t b          `, `a\t     `) or leaves text in the wrong column (`a\tb` after `DCH`, where `b`
//! moved one column left); here such a tab reads as the spaces the screen shows. Limits of
//! `vt100` that remain: tab stops are fixed every 8 columns (`tabs 4`, `ESC H`, `CSI g` are ignored, so the cursor
//! lands elsewhere, but the tab is still returned), there is no insert mode (`CSI 4 h`) and no `CSI Z` (back tab).
//! Text that the core painted when the session attached (a repaint) has no tab information: tabs from before it
//! come back as spaces.
//!
//! # Repaints
//!
//! A repaint (the first paint of an attach, or one asked for after a lag or by a late subscriber) is the core's
//! drawing of its screen (`partnerit-core/PROTOCOL.md`, section 5.2): a reset, then the rows with their attributes, the
//! modes and the cursor. Rows that the terminal wrapped are drawn as one continuous line, so the model keeps a logical
//! line wider than the screen as one line after a repaint. Tabs are not in the paint (the screen has only cells), so
//! after a repaint they read as spaces (job-8vg.23, asserted in `tests/shells.rs`; the core bundled before drew every
//! row as a line of its own, so wrapped lines then read as one line per row). This affects `capture` of text painted
//! before the repaint; `run` reads the live stream, and a repaint during a run ends it with a protocol error rather
//! than with output stitched from a paint.

use crate::drawing::{Drawing, Frames};
use partnerit_osc::OscBound;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::num::NonZeroU16;
use vt100::capture::{basic_formatted_to_plain, BasicFormattedCaptureState, RowContents};

/// Bounds of the text log of lines that scrolled off the screen.
#[derive(Debug, Clone)]
pub struct ScreenOptions {
    pub log_max_lines: usize,
    pub log_max_bytes: usize,
}

impl Default for ScreenOptions {
    fn default() -> Self {
        ScreenOptions { log_max_lines: 200_000, log_max_bytes: 32 * 1024 * 1024 }
    }
}

/// How much of a line [`ScreenModel::line_starts_from`] gives of the part above the screen.
const LINE_START: usize = 4096;

/// Whether the model reflects the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelStatus {
    /// No repaint yet, or the stream lagged: the state is unknown until the next repaint.
    Unknown,
    Live,
    /// The stream ended; the reason is the core's word (`exited`, `killed`, `connection_lost`, ...).
    Closed(String),
}

/// Collects rows as they leave the top of the screen and turns them into logical lines.
#[derive(Default)]
struct Harvest {
    state: BasicFormattedCaptureState,
    buf: String,
    /// Start of a logical line whose last row wrapped: it continues on the top row of the screen.
    pending: String,
    /// The length at which `pending` is closed as a line although its last row wrapped (see [`Harvest::new`]).
    pending_max: usize,
    completed: Vec<String>,
    /// Reused buffer for one row with tab markers.
    row: String,
}

impl Harvest {
    /// `pending` holds a logical line until a row of it ends without wrapping, and the program writing to the terminal
    /// decides when that is. Its bound is the byte bound of the whole log (`log_max_bytes`, 32 MiB by default), so it is
    /// met only by a line that alone fills the log: a 30 MB JSON document on one line is still one line. Memory for
    /// one terminal's text is therefore at most the log (or one line of this length) and one unfinished line, about
    /// 64 MiB by default.
    ///
    /// At the bound the part so far becomes a line of its own and the rest goes on as the next line. That line takes
    /// the whole log, so everything older leaves it, as with any output longer than the log: a `run` whose start marker is
    /// gone ends with an error, and a read from a baseline older than [`ScreenModel::oldest_line`] says so. The cut is
    /// never given out as complete output.
    fn new(opts: &ScreenOptions) -> Harvest {
        Harvest { pending_max: opts.log_max_bytes.max(1), ..Harvest::default() }
    }
}

/// `RowContents` does not say whether the row wrapped, but `write_formatted_basic` records it in the capture
/// state (`newline_pending = !wrapped`), whose fields are private. The derived `Debug` shows it. The unit test
/// `wrapped_rows_join_across_the_log` fails if a new `vt100` changes this.
fn last_row_wrapped(state: &BasicFormattedCaptureState) -> bool {
    format!("{state:?}").contains("newline_pending: false")
}

impl vt100::Callbacks for Harvest {
    fn on_scroll(&mut self, row: RowContents<'_>, alternate_screen: bool) {
        // Rows of a full-screen program are not output; the main screen keeps its own history.
        if alternate_screen {
            return;
        }
        self.buf.clear();
        let _ = row.write_formatted_basic(&mut self.buf, &mut self.state);
        let text = self.buf.strip_prefix('\n').unwrap_or(&self.buf);
        // Decoded per row: a tab never spans two rows, and a marker at the end of a wrapped row is followed by the
        // next row's text, not by its own blank cells.
        if has_marker_bytes(text) {
            let mut row = std::mem::take(&mut self.row);
            row.clear();
            row.extend(basic_formatted_to_plain(text));
            push_decoded(&mut self.pending, &row);
            self.row = row;
        } else {
            self.pending.extend(basic_formatted_to_plain(text));
        }
        if !last_row_wrapped(&self.state) {
            self.completed.push(std::mem::take(&mut self.pending));
        } else if self.pending.len() >= self.pending_max {
            // `push_str` doubled the buffer on the way: only the text is kept.
            self.pending.shrink_to_fit();
            self.completed.push(std::mem::take(&mut self.pending));
        }
    }
}

/// A line looked for in the output ([`ScreenModel::watch_for`]).
struct Watched {
    line: regex::bytes::Regex,
    /// The end of the output so far: the line may come in pieces.
    last: Vec<u8>,
    seen: bool,
}

/// The longest line [`Watched`] is found in.
const WATCHED_LINE: usize = 2048;

impl Watched {
    fn feed(&mut self, bytes: &[u8]) {
        if self.seen {
            return;
        }
        self.last.extend_from_slice(bytes);
        self.seen = self.line.is_match(&self.last);
        let cut = if self.seen { self.last.len() } else { self.last.len().saturating_sub(WATCHED_LINE) };
        self.last.drain(..cut);
    }
}

/// See the module documentation.
pub struct ScreenModel {
    parser: vt100::Parser<Harvest>,
    cols: u16,
    rows: u16,
    opts: ScreenOptions,
    log: VecDeque<String>,
    log_bytes: usize,
    /// Completed lines that left the screen since the last repaint, including those dropped from the log.
    log_total: u64,
    status: ModelStatus,
    generation: u64,
    /// `(generation, line)`: the generation the last repaint started and the first line number written after it (see
    /// [`ScreenModel::first_line_after_repaint`]).
    repainted: Option<(u64, u64)>,
    /// The start of a marker character's UTF-8 encoding at the end of the last chunk, held back until the next
    /// one shows whether it is a marker (see [`ScreenModel::neutralise`]).
    carry: Vec<u8>,
    /// Reused buffer of [`ScreenModel::process`].
    scratch: Vec<u8>,
    drawing: Drawing,
    frames: Frames,
    /// See [`ScreenModel::watch_for`].
    watched: Option<Watched>,
    /// Bounds an operating system command that has no end (job-fyd6); the model uses none of them.
    osc: OscBound,
}

/// Tabs (see "Tabs" in the module documentation): the first cell of a tab of width `w` (1 to 8 columns) holds
/// `U+10FFF0 + w`, each of its other cells [`PAD`]; all in plane-16 private use. Their UTF-8 encodings are
/// `F4 8F BF B0+w` and `F4 8F BF B9`.
const MARK_BASE: u32 = 0x10FFF0;
const MARK_PREFIX: [u8; 3] = [0xF4, 0x8F, 0xBF];
const PAD: [u8; 4] = [0xF4, 0x8F, 0xBF, 0xB9];
/// What a marker character that arrives in the output becomes: U+10FFF0.
const NOT_A_MARK: [u8; 4] = [0xF4, 0x8F, 0xBF, 0xB0];
/// `vt100` puts a tab stop every 8 columns.
const TAB_STOP: u16 = 8;

fn tab_mark(width: u16) -> char {
    char::from_u32(MARK_BASE + u32::from(width)).expect("plane-16 private use")
}

/// Whether `s` may contain a marker: a marker's encoding starts with the byte `F4`, which only characters of plane
/// 16 start with.
fn has_marker_bytes(s: &str) -> bool {
    s.as_bytes().contains(&MARK_PREFIX[0])
}

/// The width of the tab whose first marker's UTF-8 encoding starts `b`, if it is one.
fn mark_at(b: &[u8]) -> Option<usize> {
    match b {
        [p0, p1, p2, last, ..] if [*p0, *p1, *p2] == MARK_PREFIX && (0xB1..=0xB0 + TAB_STOP as u8).contains(last) => Some(usize::from(last - 0xB0)),
        _ => None,
    }
}

/// Whether `b` starts with any marker character: a tab's first cell or padding.
fn any_marker_at(b: &[u8]) -> bool {
    mark_at(b).is_some() || b.starts_with(&PAD)
}

/// One row of the screen as text with its tab markers turned back into tabs: a tab's first marker followed by all
/// its padding becomes `\t`; every marker of an incomplete run becomes a space, as the cell it occupies.
fn decode_tabs(row: &str) -> Cow<'_, str> {
    if !has_marker_bytes(row) {
        return Cow::Borrowed(row);
    }
    let mut out = String::with_capacity(row.len());
    push_decoded(&mut out, row);
    Cow::Owned(out)
}

/// [`decode_tabs`] appending to `out`. Works on bytes: every marker is 4 bytes.
fn push_decoded(out: &mut String, row: &str) {
    let b = row.as_bytes();
    let (mut copied, mut i) = (0, 0);
    while let Some(off) = b[i..].iter().position(|&x| x == MARK_PREFIX[0]) {
        let at = i + off;
        if !any_marker_at(&b[at..]) {
            i = at + 1;
            continue;
        }
        out.push_str(&row[copied..at]);
        let mut next = at + 4;
        match mark_at(&b[at..]) {
            Some(width) if b[next..].chunks(4).take(width - 1).take_while(|c| *c == PAD).count() == width - 1 => {
                out.push('\t');
                next += 4 * (width - 1);
            }
            _ => out.push(' '),
        }
        copied = next;
        i = next;
    }
    out.push_str(&row[copied..]);
}

/// Whether the cells `from..to` of `row` are blank for a tab (tmux: spaces, written or not). The cells of an earlier
/// tab are not blank: tmux does not record a tab inside another one (`a`, tab, two columns back, tab: `a\tX`).
fn span_is_blank(screen: &vt100::Screen, row: u16, from: u16, to: u16) -> bool {
    (from..to).all(|col| screen.cell(row, col).is_some_and(|cell| !cell.is_wide_continuation() && matches!(cell.contents(), "" | " ")))
}

/// The fewest blank cells between the cursor and a right-hand prompt ([`ScreenModel::left_of_right_prompt`]).
const RIGHT_PROMPT_GAP: usize = 2;

/// The logical lines of the visible screen, and where the cursor is among them.
struct Visible {
    lines: Vec<String>,
    cursor_line: usize,
}

fn nz(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v.max(1)).unwrap()
}

impl ScreenModel {
    /// A model of a `cols` x `rows` terminal. Its state is [`ModelStatus::Unknown`] until the first repaint.
    pub fn new(cols: u16, rows: u16, opts: ScreenOptions) -> ScreenModel {
        ScreenModel {
            parser: vt100::Parser::new_with_callbacks(nz(rows), nz(cols), 0, Harvest::new(&opts)),
            cols: cols.max(1),
            rows: rows.max(1),
            opts,
            log: VecDeque::new(),
            log_bytes: 0,
            log_total: 0,
            status: ModelStatus::Unknown,
            generation: 0,
            repainted: None,
            carry: Vec::new(),
            scratch: Vec::new(),
            osc: OscBound::default(),
            drawing: Drawing::default(),
            frames: Frames::default(),
            watched: None,
        }
    }

    /// From now on [`ScreenModel::watched_seen`] tells whether a line of the output matched `line`, also when a program cleared
    /// the screen right after it.
    pub fn watch_for(&mut self, line: regex::bytes::Regex) {
        self.watched = Some(Watched { line, last: Vec::new(), seen: false });
    }

    /// Whether the line of [`ScreenModel::watch_for`] has come.
    pub fn watched_seen(&self) -> bool {
        self.watched.as_ref().is_some_and(|w| w.seen)
    }

    /// Replaces the whole state with a fresh paint (`Output::Repaint`). Line numbers start again from zero.
    pub fn repaint(&mut self, paint: &[u8]) {
        self.parser = vt100::Parser::new_with_callbacks(nz(self.rows), nz(self.cols), 0, Harvest::new(&self.opts));
        self.log.clear();
        self.log_bytes = 0;
        self.log_total = 0;
        self.generation += 1;
        self.status = ModelStatus::Live;
        self.carry.clear();
        self.osc = OscBound::default();
        self.frames = Frames::default();
        self.drawing.restarted();
        self.process(paint);
        self.drawing.repainted(self.text_below_cursor());
        // A paint draws rows with their attributes: the line is looked for in the text too.
        if self.watched.as_ref().is_some_and(|w| !w.seen) {
            let shown = format!("\n{}\n", self.visible_lines().join("\n"));
            let at_start = self.cursor().1 == 0;
            if let Some(w) = &mut self.watched {
                w.seen = w.line.is_match(shown.as_bytes());
                // What follows continues the painted line, or starts one; the paint's own sequences are neither.
                w.last = if at_start { b"\n".to_vec() } else { b".".to_vec() };
            }
        }
        // What the paint showed is older than this moment. Below the cursor, rows the paint left blank can only be
        // written later; when it showed text below the cursor, only lines past its bottom row are later.
        let vis = self.visible();
        let below_blank = vis.lines.iter().skip(vis.cursor_line + 1).all(|l| l.trim().is_empty());
        let first = if below_blank { vis.cursor_line + 1 } else { vis.lines.len() };
        self.repainted = Some((self.generation, self.log_total + first as u64));
    }

    /// Feeds live bytes (`Output::Data`). Ignored, returning false, while the state is not live.
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        if self.status != ModelStatus::Live {
            return false;
        }
        self.process(bytes);
        true
    }

    fn process(&mut self, bytes: &[u8]) {
        if let Some(w) = &mut self.watched {
            w.feed(bytes);
        }
        self.drawing.feed(bytes);
        let bytes = self.neutralise(bytes);
        let bytes = self.osc.bound(bytes);
        let drawn = match self.frames.draw(&bytes) {
            Cow::Owned(v) => Some(v),
            Cow::Borrowed(_) => None,
        };
        let bytes = drawn.map_or(bytes, Cow::Owned);
        // Fast path: a chunk without a tab goes to the emulator whole (`contains` on bytes is a `memchr`).
        if !bytes.contains(&b'\t') {
            self.parser.process(&bytes);
        } else {
            // Each tab is decided on the screen as it is just before the tab; what stands for the tab goes to the
            // emulator together with the bytes up to the next tab, so a tab costs one call of the emulator.
            let mut buf = std::mem::take(&mut self.scratch);
            let mut rest: &[u8] = &bytes;
            while let Some(i) = rest.iter().position(|&b| b == b'\t') {
                buf.extend_from_slice(&rest[..i]);
                self.parser.process(&buf);
                buf.clear();
                self.tab(&mut buf);
                rest = &rest[i + 1..];
            }
            buf.extend_from_slice(rest);
            self.parser.process(&buf);
            buf.clear();
            self.scratch = buf;
        }
        let done = std::mem::take(&mut self.parser.callbacks_mut().completed);
        for line in done {
            self.push_log(line);
        }
    }

    /// Replaces marker characters that arrive in the output with U+10FFF0 (also one column), so only [`Self::tab`]
    /// makes markers. A marker's encoding split between two chunks is completed from the next one first.
    fn neutralise<'a>(&mut self, bytes: &'a [u8]) -> Cow<'a, [u8]> {
        let input: Cow<'a, [u8]> = if self.carry.is_empty() {
            Cow::Borrowed(bytes)
        } else {
            let mut v = std::mem::take(&mut self.carry);
            v.extend_from_slice(bytes);
            Cow::Owned(v)
        };
        if !input.contains(&MARK_PREFIX[0]) {
            return input;
        }
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0;
        while i < input.len() {
            let rest = &input[i..];
            if rest[0] == MARK_PREFIX[0] {
                if rest.len() < 4 && MARK_PREFIX.starts_with(rest) {
                    self.carry = rest.to_vec();
                    break;
                }
                if any_marker_at(rest) {
                    out.extend_from_slice(&NOT_A_MARK);
                    i += 4;
                    continue;
                }
            }
            out.push(rest[0]);
            i += 1;
        }
        Cow::Owned(out)
    }

    /// One tab byte of the stream (see "Tabs" in the module documentation): puts into `out` what the emulator gets
    /// in its place, nothing at the last column, the marker and the tab over blank cells, and the tab otherwise.
    fn tab(&mut self, out: &mut Vec<u8>) {
        let screen = self.parser.screen();
        let (row, col) = screen.cursor_position();
        let cols = screen.size().1.get();
        // tmux does nothing at the last column, nor when the cursor waits there to wrap (`col == cols` in
        // `vt100`); `vt100` would move a waiting cursor back onto the last character.
        if col.saturating_add(1) >= cols {
            return;
        }
        let stop = ((col / TAB_STOP + 1) * TAB_STOP).min(cols - 1);
        if !span_is_blank(screen, row, col, stop) {
            out.push(b'\t');
            return;
        }
        // The markers take the tab's cells and leave the cursor at the stop, where the tab leaves it.
        //
        // Side effects, all for byte sequences that programs do not send: a tab inside an escape string (a window
        // title) puts the markers into that string instead of the screen; a tab inside an unfinished control
        // sequence may end that sequence early; `CSI b` (repeat the last character) right after a tab would repeat
        // a marker instead of the character before the tab.
        let mut enc = [0u8; 4];
        out.extend_from_slice(tab_mark(stop - col).encode_utf8(&mut enc).as_bytes());
        for _ in 1..stop - col {
            out.extend_from_slice(&PAD);
        }
    }

    fn push_log(&mut self, line: String) {
        self.log_total += 1;
        self.log_bytes += line.len();
        self.log.push_back(line);
        while self.log.len() > self.opts.log_max_lines || (self.log_bytes > self.opts.log_max_bytes && self.log.len() > 1) {
            if let Some(old) = self.log.pop_front() {
                self.log_bytes -= old.len();
            }
        }
    }

    /// The stream lagged (`Output::Lagged`): nothing is known until the next repaint.
    pub fn mark_lagged(&mut self) {
        if !matches!(self.status, ModelStatus::Closed(_)) {
            self.status = ModelStatus::Unknown;
            self.generation += 1;
        }
    }

    /// The stream ended (`Output::Closed`).
    pub fn mark_closed(&mut self, reason: impl Into<String>) {
        self.status = ModelStatus::Closed(reason.into());
        self.generation += 1;
    }

    /// Follows a size change of the terminal. Rows pushed off the top go into the log.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.cols = cols.max(1);
        self.rows = rows.max(1);
        self.parser.set_size(nz(self.rows), nz(self.cols));
        let done = std::mem::take(&mut self.parser.callbacks_mut().completed);
        for line in done {
            self.push_log(line);
        }
    }

    pub fn status(&self) -> &ModelStatus {
        &self.status
    }

    pub fn is_live(&self) -> bool {
        self.status == ModelStatus::Live
    }

    /// Changes at every repaint, lag and close. A baseline from another generation does not apply.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    /// Port of `#{alternate_on}`: a full-screen program (less, vim, top) is active.
    pub fn alternate_screen(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    /// The number of the full-screen program on the screen (counted apart for the alternate screen and the main one), `None` without one.
    pub fn page(&self) -> Option<u64> {
        self.full_screen().then_some(if self.alternate_screen() { self.drawing.alternate_pages() } else { self.drawing.pages() })
    }

    /// Whether a full-screen program has the terminal: it took the alternate screen, or it draws its page on the main one
    /// (`drawing.rs`).
    pub fn full_screen(&self) -> bool {
        self.alternate_screen() || self.drawing.on()
    }

    /// How many full-screen programs have taken the alternate screen.
    pub fn alternate_pages(&self) -> u64 {
        self.drawing.alternate_pages()
    }

    /// Whether a full-screen program's page has nothing on it from an earlier one. On the main screen: the program cleared it. On the
    /// alternate one: it was cleared by a program after the first `earlier` ([`ScreenModel::alternate_pages`]). Taking it is not
    /// enough, because mode 47 shows what the last program left there.
    pub fn page_is_clean(&self, earlier: u64) -> bool {
        if self.alternate_screen() { self.drawing.alternate_cleared() > earlier } else { self.drawing.cleared() }
    }

    fn text_below_cursor(&self) -> bool {
        let screen = self.parser.screen();
        screen.rows(0, self.cols).skip(usize::from(screen.cursor_position().0) + 1).any(|r| !r.trim().is_empty())
    }

    /// The cursor's line when the cursor stands directly after its text (at most two blanks between them) on the main screen, is
    /// visible, and nothing stands right of it or below: where a shell or a question waits for input.
    pub fn text_at_cursor(&self) -> Option<String> {
        let screen = self.parser.screen();
        let (row, col) = screen.cursor_position();
        if self.full_screen() || screen.hide_cursor() || self.text_below_cursor() {
            return None;
        }
        let near = (col.saturating_sub(3)..col).any(|c| screen.cell(row, c).is_some_and(|c| c.is_wide_continuation() || !c.contents().trim().is_empty()));
        let (before, after) = self.cursor_line();
        (near && after.trim().is_empty()).then_some(before)
    }

    /// [`ScreenModel::text_at_cursor`], or the part left of the cursor when the row has a right-hand prompt.
    pub fn waiting_line(&self) -> Option<String> {
        let right = || (!self.full_screen() && !self.parser.screen().hide_cursor()).then(|| self.left_of_right_prompt()).flatten();
        self.text_at_cursor().or_else(right)
    }

    pub(crate) fn emulator(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    /// The text of each row, and whether the terminal wrapped it into the next one.
    pub(crate) fn row_texts(&self) -> Vec<(String, bool)> {
        let screen = self.parser.screen();
        screen.rows(0, self.cols).enumerate().map(|(r, t)| (decode_tabs(&t).into_owned(), screen.row_wrapped(r as u16))).collect()
    }

    /// How much of the first row's line stands above the screen, in bytes.
    pub(crate) fn above_first_row(&self) -> usize {
        self.pending().len()
    }

    /// Cursor keys send `ESC O x` instead of `ESC [ x` (DECCKM).
    pub fn application_cursor(&self) -> bool {
        self.parser.screen().application_cursor()
    }

    /// (row, column) of the cursor on the visible screen.
    pub fn cursor(&self) -> (u16, u16) {
        self.parser.screen().cursor_position()
    }

    /// The part of the screen's first line that has left the screen. A full-screen program's first row continues nothing: what
    /// left was a row of the main screen.
    fn pending(&self) -> &str {
        if self.alternate_screen() { "" } else { &self.parser.callbacks().pending }
    }

    fn visible(&self) -> Visible {
        self.visible_with(self.pending())
    }

    /// `pending`: the part of the first line that has left the screen.
    fn visible_with(&self, pending: &str) -> Visible {
        let screen = self.parser.screen();
        let (crow, _) = screen.cursor_position();
        let mut lines: Vec<String> = Vec::new();
        let mut cursor_line = 0;
        let mut continues = !pending.is_empty();
        for (r, text) in screen.rows(0, self.cols).enumerate() {
            let text = match decode_tabs(&text) {
                Cow::Borrowed(_) => text,
                Cow::Owned(decoded) => decoded,
            };
            if continues {
                match lines.last_mut() {
                    Some(l) => l.push_str(&text),
                    None => lines.push(format!("{pending}{text}")),
                }
            } else {
                lines.push(text);
            }
            if r == usize::from(crow) {
                cursor_line = lines.len() - 1;
            }
            continues = screen.row_wrapped(r as u16);
        }
        Visible { lines, cursor_line }
    }

    /// Port of `capture-pane -p -J` (visible screen only): the logical lines on the screen, blank ones included.
    pub fn visible_lines(&self) -> Vec<String> {
        self.visible().lines
    }

    /// Port of `last_pane_line`: the last visible line that is not blank (`grep -v '^[[:space:]]*$' | tail -1`).
    pub fn last_nonblank_line(&self) -> String {
        self.visible().lines.into_iter().rev().find(|l| !l.trim().is_empty()).unwrap_or_default()
    }

    /// The text left of the cursor on the cursor's row, when that row has the shape of a prompt with a right-hand part
    /// (zsh `RPROMPT`, the right side of a one-line powerlevel10k prompt); `None` for every other screen.
    ///
    /// Not in the original, which has only the text of the pane and so refuses every command on such a shell until
    /// the user configures a prompt expression (job-8vg.53). The model knows where the cursor is: a shell that draws a
    /// right-hand prompt puts the cursor back after the left one. The shape is deliberately narrow, so that typed
    /// text or a program's output right of the cursor is not taken for a right-hand prompt:
    /// - the cursor's row is one whole logical line (not wrapped, not the continuation of a wrapped one) and nothing
    ///   is drawn below it;
    /// - right of the cursor come at least [`RIGHT_PROMPT_GAP`] blank cells, then text without a gap of two blank
    ///   cells inside it, ending in one of the last two columns (zsh leaves one column free by default,
    ///   `ZLE_RPROMPT_INDENT`).
    ///
    /// Text typed at the prompt starts at the cursor, or ends at it, so it never has this shape; when the typed text
    /// reaches the right-hand prompt the shell removes that prompt.
    pub fn left_of_right_prompt(&self) -> Option<String> {
        let screen = self.parser.screen();
        let (crow, ccol) = screen.cursor_position();
        if ccol == 0 || ccol >= self.cols || screen.row_wrapped(crow) {
            return None;
        }
        let continues = if crow == 0 { !self.pending().is_empty() } else { screen.row_wrapped(crow - 1) };
        if continues {
            return None;
        }
        if screen.rows(0, self.cols).skip(usize::from(crow) + 1).any(|r| !r.trim().is_empty()) {
            return None;
        }
        // Per cell from the cursor to the edge: blank or not. The second cell of a wide character counts as the first.
        let mut blank: Vec<bool> = Vec::with_capacity(usize::from(self.cols - ccol));
        for col in ccol..self.cols {
            let cell = screen.cell(crow, col)?;
            let b = if cell.is_wide_continuation() { blank.last().copied().unwrap_or(true) } else { cell.contents().trim().is_empty() };
            blank.push(b);
        }
        let first = blank.iter().position(|b| !b)?;
        let last = blank.iter().rposition(|b| !b)?;
        if first < RIGHT_PROMPT_GAP || last + 2 < blank.len() || blank[first..=last].windows(2).any(|w| w[0] && w[1]) {
            return None;
        }
        let left = screen.rows(0, ccol).nth(usize::from(crow))?;
        Some(decode_tabs(&left).into_owned())
    }

    /// The cursor's logical line, split at the cursor. One blank cell left of the cursor is kept as a blank, so that text
    /// typed next does not grow together with the word before it.
    pub fn cursor_line(&self) -> (String, String) {
        let screen = self.parser.screen();
        let (crow, ccol) = screen.cursor_position();
        let ccol = ccol.min(self.cols);
        let rows: Vec<String> = screen.rows(0, self.cols).map(|r| decode_tabs(&r).into_owned()).collect();
        let row = usize::from(crow);
        let mut top = row;
        while top > 0 && screen.row_wrapped(top as u16 - 1) {
            top -= 1;
        }
        let mut before = if top == 0 { self.pending().to_string() } else { String::new() };
        before.push_str(&rows[top..row].concat());
        before.push_str(&decode_tabs(&screen.rows(0, ccol).nth(row).unwrap_or_default()));
        if ccol > 0 && !before.ends_with(char::is_whitespace) && screen.cell(crow, ccol - 1).is_some_and(|c| !c.is_wide_continuation() && c.contents().trim().is_empty()) {
            before.push(' ');
        }
        let mut after = if ccol < self.cols { decode_tabs(&screen.rows(ccol, self.cols - ccol).nth(row).unwrap_or_default()).into_owned() } else { String::new() };
        let mut r = row;
        while screen.row_wrapped(r as u16) && r + 1 < rows.len() {
            r += 1;
            after.push_str(&rows[r]);
        }
        (before, after)
    }

    /// The line a caller should judge when it asks "is this a shell prompt": the part left of a right-hand prompt
    /// when the cursor's row has one ([`ScreenModel::left_of_right_prompt`]), the last non-blank line otherwise.
    pub fn prompt_line(&self) -> String {
        self.left_of_right_prompt().unwrap_or_else(|| self.last_nonblank_line())
    }

    /// Port of `pane_line_now` (`history_size + cursor_y`): the number of the cursor's logical line.
    pub fn line_now(&self) -> u64 {
        // The cursor's logical line is the number of rows above it that end a line. The text is not read: this is asked
        // for often while output runs, and an unfinished long line may be megabytes.
        let screen = self.parser.screen();
        self.log_total + (0..screen.cursor_position().0).filter(|r| !screen.row_wrapped(*r)).count() as u64
    }

    /// The oldest line number still available (older lines were dropped from the log).
    pub fn oldest_line(&self) -> u64 {
        self.log_total - self.log.len() as u64
    }

    /// All logical lines from line number `from` to the bottom of the screen (blank screen rows included). When
    /// `from` is older than the log reaches, the result starts at [`ScreenModel::oldest_line`]; the second value is
    /// the number of the first returned line.
    pub fn lines_from(&self, from: u64) -> (Vec<String>, u64) {
        self.lines_with(from, self.visible())
    }

    /// [`ScreenModel::lines_from`] for a caller that asks after every change of the screen and knows the line it looks for by
    /// its start: of a line whose start has left the screen only the first [`LINE_START`] bytes are copied, because an
    /// unfinished line may be megabytes long.
    pub fn line_starts_from(&self, from: u64) -> (Vec<String>, u64) {
        let pending = self.pending();
        let cut = (0..=LINE_START.min(pending.len())).rev().find(|i| pending.is_char_boundary(*i)).unwrap_or(0);
        self.lines_with(from, self.visible_with(&pending[..cut]))
    }

    /// Takes everything above line `line` out of the model: the log, the text on the screen, which becomes blank rows, and the
    /// screen that is not shown (the page a pager left; under a full-screen program the main screen), which a later program
    /// can show again with mode 47. Returns the line's number after that (a wrapped line above it is now several blank ones). For what the person did before an agent got the terminal: the lines are
    /// known by their place on the screen, and a program can move rows down past any line. The terminal itself keeps them,
    /// and a repaint brings them back ([`ScreenModel::first_line_after_repaint`] says where the later ones begin).
    pub fn forget_before(&mut self, line: u64) -> u64 {
        while self.oldest_line() < line {
            let Some(old) = self.log.pop_front() else { break };
            self.log_bytes -= old.len();
        }
        // The rows are reached by their number whatever scroll region and origin mode a program left: the mode is off while they
        // are cleared, and `ESC 8` brings it back with the cursor.
        let clear = |rows: u16| -> String { (1..=rows).map(|r| format!("\x1b[{r};1H\x1b[2K")).collect() };
        if self.alternate_screen() {
            // The rows shown are a program's; [`ScreenModel::page_is_clean`] tells that they are still there when they are shown again.
            // Mode 47 changes the screen and nothing else.
            let out = format!("\x1b[?47l\x1b7\x1b[?6l{}\x1b8\x1b[?47h", clear(self.rows));
            self.parser.process(out.as_bytes());
            self.parser.callbacks_mut().pending.clear();
            return line;
        }
        // Entering it by mode 1049 empties the alternate screen; leaving it puts the cursor back.
        self.parser.process(b"\x1b[?1049h\x1b[?1049l");
        self.drawing.alternate_emptied();
        if line <= self.log_total {
            return line;
        }
        let now = self.line_now();
        let above = {
            let screen = self.parser.screen();
            let mut at = self.log_total;
            (0..self.rows)
                .take_while(|r| {
                    let of_row = at;
                    at += u64::from(!screen.row_wrapped(*r));
                    of_row < line
                })
                .count()
        };
        self.parser.process(format!("\x1b7\x1b[?6l{}\x1b8", clear(above as u16)).as_bytes());
        self.parser.callbacks_mut().pending.clear();
        line + (self.line_now() - now)
    }

    fn lines_with(&self, from: u64, vis: Visible) -> (Vec<String>, u64) {
        let start = from.max(self.oldest_line());
        let skip = (start - self.oldest_line()) as usize;
        let mut out: Vec<String> = self.log.iter().skip(skip).cloned().collect();
        let vis_skip = start.saturating_sub(self.log_total) as usize;
        out.extend(vis.lines.into_iter().skip(vis_skip));
        (out, start)
    }

    /// Lines that have scrolled off the screen since the last repaint.
    pub fn log_total(&self) -> u64 {
        self.log_total
    }

    /// The first line number that was written after the repaint that started the current generation: the line below
    /// the cursor the paint left, or below the paint's bottom row when the paint showed text below the cursor. `None`
    /// when the current generation did not start with a repaint (the stream lagged or closed since). For reads that
    /// must show nothing from before a moment older than that repaint (a person session's baseline, design
    /// job-w646.1 7.5).
    pub fn first_line_after_repaint(&self) -> Option<u64> {
        self.repainted.filter(|(g, _)| *g == self.generation).map(|(_, l)| l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(cols: u16, rows: u16, bytes: &[u8]) -> ScreenModel {
        let mut m = ScreenModel::new(cols, rows, ScreenOptions::default());
        m.repaint(bytes);
        m
    }

    #[test]
    fn the_cursor_line_is_split_at_the_cursor() {
        let split = |cols, bytes: &[u8]| model(cols, 5, bytes).cursor_line();
        assert_eq!(split(20, b"old\r\n$ ls -la"), ("$ ls -la".into(), "".into()));
        assert_eq!(split(20, b"$ git push "), ("$ git push ".into(), "".into()));
        assert_eq!(split(20, b"$ rm -rf x\x1b[3D"), ("$ rm -r".into(), "f x".into()));
        // Wrapped over two rows, the cursor in either.
        assert_eq!(split(10, b"$ echo 123456"), ("$ echo 123456".into(), "".into()));
        assert_eq!(split(10, b"$ echo 123456\x1b[1A"), ("$ e".into(), "cho 123456".into()));
    }

    /// A wrapped line of the main screen whose start has left the screen is not joined with the first row of a full-screen
    /// program, and is whole again when the program ends.
    #[test]
    fn a_full_screen_program_does_not_continue_a_wrapped_line() {
        let mut m = model(10, 3, b"old\r\n0123456789abcdefghijABCDEFGHIJklmno");
        assert_eq!(m.visible_lines()[0], "0123456789abcdefghijABCDEFGHIJklmno");
        let (now, total) = (m.line_now(), m.log_total());
        m.feed(b"\x1b[?1049h\x1b[Htop\r\nq to quit");
        assert_eq!(m.visible_lines(), ["top", "q to quit", ""]);
        assert_eq!(m.lines_from(total).0, ["top", "q to quit", ""]);
        assert_eq!(m.line_starts_from(total).0, ["top", "q to quit", ""]);
        m.feed(b"\x1b[H");
        assert_eq!(m.cursor_line(), ("".into(), "top".into()));
        m.feed(b"\x1b[?1049l");
        assert_eq!(m.visible_lines()[0], "0123456789abcdefghijABCDEFGHIJklmno");
        assert_eq!(m.line_now(), now);
    }

    #[test]
    fn unknown_until_repaint() {
        let mut m = ScreenModel::new(20, 5, ScreenOptions::default());
        assert_eq!(m.status(), &ModelStatus::Unknown);
        assert!(!m.feed(b"x"));
        m.repaint(b"$ ");
        assert!(m.is_live());
        assert!(m.feed(b"ls"));
        assert_eq!(m.last_nonblank_line(), "$ ls");
        m.mark_lagged();
        assert_eq!(m.status(), &ModelStatus::Unknown);
        m.mark_closed("exited");
        assert_eq!(m.status(), &ModelStatus::Closed("exited".into()));
    }

    #[test]
    fn written_trailing_space_is_kept() {
        // The continuation prompt "> " must keep its space, as in tmux.
        let m = model(20, 5, b"$ echo 'a\r\n> ");
        assert_eq!(m.last_nonblank_line(), "> ");
        let m = model(20, 5, b"$ echo\r\n>");
        assert_eq!(m.last_nonblank_line(), ">");
    }

    #[test]
    fn scrolled_lines_go_to_the_log_and_keep_numbers() {
        let mut m = model(10, 3, b"");
        let base = m.line_now();
        assert_eq!(base, 0);
        let mut text = Vec::new();
        for i in 0..1000 {
            text.extend_from_slice(format!("{i}\r\n").as_bytes());
        }
        m.feed(&text);
        m.feed(b"$ ");
        assert_eq!(m.line_now(), 1000);
        let (lines, first) = m.lines_from(base);
        assert_eq!(first, 0);
        assert_eq!(lines[0], "0");
        assert_eq!(lines[999], "999");
        assert_eq!(lines[1000], "$ ");
        let (tail, first) = m.lines_from(998);
        assert_eq!(first, 998);
        assert_eq!(&tail[..3], &["998".to_string(), "999".to_string(), "$ ".to_string()]);
    }

    #[test]
    fn wrapped_rows_join_across_the_log() {
        let mut m = model(10, 3, b"");
        // 25 characters on a 10-column screen: three rows, one logical line; then enough lines to scroll it off.
        m.feed(b"abcdefghijklmnopqrstuvwxy\r\nnext\r\n");
        let (lines, _) = m.lines_from(0);
        assert_eq!(lines[0], "abcdefghijklmnopqrstuvwxy");
        assert_eq!(lines[1], "next");
        assert_eq!(m.log_total(), 0, "two of its rows left the screen, the third is still on it");
        m.feed(b"more\r\n");
        assert_eq!(m.log_total(), 1, "the long line left the screen as one completed line");
        let (lines, _) = m.lines_from(0);
        assert_eq!(&lines[..3], &["abcdefghijklmnopqrstuvwxy".to_string(), "next".to_string(), "more".to_string()]);
        // A wrapped line split between the log and the screen.
        let mut m = model(10, 3, b"");
        m.feed(b"0123456789abcdefghij0123456789ABCDE");
        let (lines, _) = m.lines_from(0);
        assert_eq!(lines[0], "0123456789abcdefghij0123456789ABCDE");
        assert_eq!(m.line_now(), 0);
    }

    #[test]
    fn a_line_without_an_end_is_bounded_and_the_cut_is_reported() {
        const MAX: usize = 10_000;
        let mut m = ScreenModel::new(100, 3, ScreenOptions { log_max_lines: 1000, log_max_bytes: MAX });
        m.repaint(b"START\r\n");
        // One line just below the bound stays one line.
        m.feed(&[b'a'; MAX - 100]);
        let (lines, first) = m.lines_from(0);
        assert_eq!((first, lines[0].as_str(), lines[1].len()), (0, "START", MAX - 100));
        // Fifty times the bound, still without an end.
        for _ in 0..5000 {
            m.feed(&[b'b'; 100]);
            let held = m.parser.callbacks().pending.capacity() + m.log.iter().map(String::capacity).sum::<usize>();
            assert!(held <= 4 * MAX, "{held} bytes are held for a line with a bound of {MAX}");
            assert_eq!(m.line_now(), m.log_total() + m.visible().cursor_line as u64);
        }
        // What is left says that it is not all: the line before it is gone from the log.
        let (_, first) = m.lines_from(0);
        assert!(first > 0 && first == m.oldest_line());
        // Lines after it are whole again.
        m.feed(b"\r\nafter\r\n$ ");
        let (lines, _) = m.lines_from(m.line_now() - 1);
        assert_eq!(&lines[..2], ["after", "$ "]);
    }

    #[test]
    fn an_operating_system_command_without_an_end_is_bounded() {
        let part = vec![b'x'; 4096];
        // Every way the start of the command can be split between chunks, and a control character inside it.
        for start in [&[b"\x1b]0;t".as_slice()][..], &[b"\x1b", b"]0;t"], &[b"\x1b]", b"0;t"], &[b"\x1b\r", b"\n]0;t"], &[b"\x1b[1m\x1b]52;c;"]] {
            for end in [b"\x07".as_slice(), b"\x1b\\"] {
                let mut m = model(40, 5, b"before ");
                for s in start {
                    m.feed(s);
                }
                let mut passed = 0;
                for _ in 0..100 {
                    passed += m.osc.bound(Cow::Borrowed(&part)).len();
                    m.feed(&part);
                }
                assert!(passed <= partnerit_osc::OSC_MAX, "{passed} bytes for {start:?}");
                m.feed(end);
                assert_eq!(m.osc, OscBound::default());
                m.feed(b"after");
                assert!(m.last_nonblank_line().ends_with("after") && !m.last_nonblank_line().contains('x'), "{:?}", m.visible_lines());
            }
        }
        // Plain text of any length passes whole, also after a sequence that is not such a command.
        let mut m = model(40, 5, b"\x1b[31m\x1b]0;title\x07\x1b(B");
        assert!((0..100).all(|_| m.osc.bound(Cow::Borrowed(&part)).len() == part.len()));
    }

    #[test]
    fn log_is_bounded_and_reports_the_oldest_line() {
        let mut m = ScreenModel::new(10, 2, ScreenOptions { log_max_lines: 100, log_max_bytes: 1 << 20 });
        m.repaint(b"");
        for i in 0..500 {
            m.feed(format!("{i}\r\n").as_bytes());
        }
        assert_eq!(m.oldest_line(), m.log_total() - 100);
        let (lines, first) = m.lines_from(0);
        assert_eq!(first, m.oldest_line());
        assert_eq!(lines[0], (first).to_string());
    }

    #[test]
    fn alternate_screen_rows_do_not_enter_the_log() {
        let mut m = model(10, 3, b"$ less x\r\n");
        m.feed(b"\x1b[?1049h");
        assert!(m.alternate_screen());
        for i in 0..20 {
            m.feed(format!("page{i}\r\n").as_bytes());
        }
        m.feed(b"\x1b[?1049l");
        assert!(!m.alternate_screen());
        let (lines, _) = m.lines_from(0);
        assert!(lines.iter().all(|l| !l.starts_with("page")), "{lines:?}");
    }

    /// What the person did before an agent got the terminal: no sequence of a later program brings it under the baseline.
    #[test]
    fn forgotten_lines_do_not_come_back() {
        for (before, text) in [("secret-1\r\nsecret-2\r\nsecret-3\r\n$ ", 3), ("secret that is longer than the row\r\nsecret\r\n$ ", 2), ("a\r\nb\r\nsecret\r\nc\r\nsecret\r\nd\r\nsecret-7\r\n$ ", 7)] {
            let mut m = model(20, 6, before.as_bytes());
            assert_eq!(m.line_now(), text, "{before:?}");
            let from = m.forget_before(m.line_now());
            assert_eq!((from, m.lines_from(from).0[0].as_str()), (m.line_now(), "$ "), "{before:?}");
            assert_eq!(m.cursor_line().0, "$ ");
            m.feed(b"run\r\nout\r\n\x1b[H\x1b[4L\x1b[3T\x1b[999;1H$ ");
            let (all, _) = m.lines_from(0);
            assert!(!all.concat().contains("secret") && all.concat().contains("$ "), "{all:?}");
        }
        // Shown again: the page of a program that ended, and the main screen under one that runs.
        for back in ["\x1b[?47h", "\x1b[?47h\x1b[H\x1b[3L"] {
            let mut m = model(20, 6, b"\x1b[?1049h\x1b[Hsecret-1\r\nsecret-2\r\nsecret-3\r\nsecret-4\x1b[?1049l$ ");
            m.forget_before(m.line_now());
            assert_eq!((m.alternate_screen(), m.cursor_line().0.as_str()), (false, "$ "));
            m.feed(back.as_bytes());
            assert!(m.alternate_screen() && !m.visible_lines().concat().contains("secret"), "{:?}", m.visible_lines());
        }
        let mut m = model(20, 6, b"secret-1\r\nsecret-2\r\n$ less\r\n\x1b[?1049h\x1b[Hpage\r\n:");
        m.forget_before(m.line_now());
        assert!(m.alternate_screen() && m.visible_lines()[..2] == ["page", ":"], "{:?}", m.visible_lines());
        m.feed(b"\x1b[?1049l$ ");
        assert!(!m.alternate_screen() && !m.visible_lines().concat().contains("secret"), "{:?}", m.visible_lines());
        assert_eq!(m.cursor(), (3, 2), "the program's end finds the cursor where it was");
        // A scroll region below the person's lines, with origin mode; both are as they were afterwards.
        let mut m = model(20, 8, b"secret-1\r\nsecret-2\r\nsecret-3\r\nsecret-4\x1b[5;8r\x1b[?6h$ ");
        assert_eq!(m.cursor(), (4, 2));
        m.forget_before(m.line_now());
        assert_eq!(m.cursor(), (4, 2));
        m.feed(b"\x1b[1;1H");
        assert_eq!(m.cursor(), (4, 0));
        m.feed(b"\x1b[?6l\x1b[r\x1b[H\x1b[4L");
        assert!(!m.lines_from(0).0.concat().contains("secret"), "{:?}", m.visible_lines());
        // Lines the person shares stay.
        let mut m = model(20, 6, b"secret\r\nshared\r\n$ ");
        let from = m.forget_before(1);
        assert_eq!(m.lines_from(from).0[..2], ["shared", "$ "]);
    }

    #[test]
    fn the_start_of_a_long_unfinished_line_is_enough_to_look_for_a_marker() {
        let mut m = model(20, 4, "x".repeat(100_000).as_bytes());
        assert!(m.lines_from(0).0[0].len() == 100_000 && m.line_starts_from(0).0[0].len() < 5_000);
        m.feed(b"\r\nnext\r\n");
        assert_eq!(m.line_starts_from(1).0, m.lines_from(1).0);
    }

    #[test]
    fn repaint_resets_numbering() {
        let mut m = model(10, 2, b"a\r\nb\r\nc\r\n");
        let g = m.generation();
        assert!(m.line_now() > 0);
        m.repaint(b"$ ");
        assert_eq!(m.line_now(), 0);
        assert_ne!(m.generation(), g);
    }

    /// The logical lines after `bytes` on a 20 x 6 model (the size of the tmux experiments), the log included,
    /// trailing blank lines dropped (as the experiments printed `capture-pane -p -J -S -`).
    fn text20(bytes: &[u8]) -> Vec<String> {
        let m = model(20, 6, bytes);
        let (mut lines, _) = m.lines_from(0);
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines
    }

    /// One case: its name, the bytes the program wrote, the port's text, and tmux 3.8's text for the same bytes
    /// (`capture-pane -p -J -S -` of a 20 x 6 pane) where it differs. `None`: tmux gave the same.
    type Case<'a> = (&'a str, &'a str, &'a [&'a str], Option<&'a [&'a str]>);

    fn check(cases: &[Case<'_>]) {
        for (name, input, port, _tmux) in cases {
            assert_eq!(text20(input.as_bytes()), *port, "case {name}");
        }
    }

    #[test]
    fn tabs_over_blank_cells_are_kept() {
        check(&[
            ("tab at column 0", "\tX\r\n", &["\tX"], None),
            ("tab in the middle", "a\tb\r\n", &["a\tb"], None),
            ("tab of width 1", "abcdefg\tX\r\n", &["abcdefg\tX"], None),
            ("tab from a tab stop (full width)", "abcdefgh\tX\r\n", &["abcdefgh\tX"], None),
            ("consecutive tabs", "a\t\tb\r\n", &["a\t\tb"], None),
            ("trailing tab", "a\t\r\n", &["a\t"], None),
            ("two trailing tabs", "a\t\t\r\n", &["a\t\t"], None),
            ("Makefile recipe", "all:\r\n\tcc -o x x.c\r\n", &["all:", "\tcc -o x x.c"], None),
            ("TSV line", "one\ttwo\tthree\r\n", &["one\ttwo\tthree"], None),
            ("wide character before", "漢\tb\r\n", &["漢\tb"], None),
            ("tab over written spaces", "        \r\tX\r\n", &["\tX"], None),
            ("tab over one written space", " \r\tX\r\n", &["\tX"], None),
            ("tab over an erased line (EL)", "abcdefghij\r\x1b[K\tX\r\n", &["\tX"], None),
            ("tab over erased cells (ECH)", "abcdefghij\r\x1b[8X\tX\r\n", &["\tXj"], None),
            ("tab before text further right", "\x1b[11GZ\r\tX\r\n", &["\tX Z"], None),
            ("cursor moved over the tab without writing", "a\tb\r\x1b[3C\r\n", &["a\tb"], None),
            ("text at the tab stop", "a\tb\r\x1b[8CZ\r\n", &["a\tZ"], None),
            ("line erased after the tab", "a\tb\r\x1b[9C\x1b[K\r\n", &["a\tb"], None),
        ]);
    }

    #[test]
    fn spaces_stay_spaces_and_tabs_over_text_only_move() {
        check(&[
            // Spaces that happen to end on a tab stop were not a tab.
            ("spaces up to a tab stop", "a       b\r\n", &["a       b"], None),
            ("tab over text", "abcdefghij\r\tX\r\n", &["abcdefghXj"], None),
            ("tab over a character and spaces", "a       \r\tX\r\n", &["a       X"], None),
            ("tab after cursor back over text", "abc\x08\x08\tX\r\n", &["abc     X"], None),
            ("tab over a wide character", "\r\n漢漢漢\r\tX\r\n", &["", "漢漢漢  X"], None),
            // `CSI I` (forward tab) is ignored by both: the cursor stays.
            ("CHT", "a\x1b[Ib\r\n", &["ab"], None),
        ]);
    }

    #[test]
    fn writing_over_a_tab_removes_it() {
        check(&[
            ("first cell overwritten by text after CR", "a\tb\rZ\r\n", &["Z\tb"], None),
            ("whole line overwritten", "a\tb\rXYZWVUTSRQ\r\n", &["XYZWVUTSRQ"], None),
            ("text written inside the tab", "a\tb\x1b[5DQ\r\n", &["a   Q   b"], None),
            ("cursor back into the tab, then text", "a\t\x08Z\r\n", &["a      Z"], None),
            ("space written over the tab's first cell", "a\tb\r  \r\n", &["        b"], None),
            ("spaces written inside the tab", "a\tb\r\x1b[3C  \r\n", &["a       b"], None),
            ("line erased", "a\tb\r\x1b[K\r\n", &[], None),
            // tmux keeps the first tab and does not record one inside it.
            ("tab inside a tab", "a\t\r\x1b[2C\tX\r\n", &["a\tX"], None),
            ("tab again from the same column", "\tX\r\tY\r\n", &["\tY"], None),
        ]);
    }

    #[test]
    fn tabs_at_the_right_margin_and_across_a_wrap() {
        check(&[
            // From column 16 the tab goes to the last column (19), not to column 24.
            ("tab to the last column", "abcdefghijklmnop\tX\r\n", &["abcdefghijklmnop\tX"], None),
            ("tab at the last column does nothing", "abcdefghijklmnopqrs\tX\r\n", &["abcdefghijklmnopqrsX"], None),
            // The cursor waits to wrap after the 20th character: tmux ignores the tab and `X` wraps.
            ("tab while the cursor waits to wrap", "abcdefghijklmnopqrst\tX\r\n", &["abcdefghijklmnopqrstX"], None),
            ("tab on the second row of a wrapped line", "abcdefghijklmnopqrstuv\tX\r\n", &["abcdefghijklmnopqrstuv\tX"], None),
        ]);
    }

    #[test]
    fn tabs_with_colours_stops_and_screens() {
        check(&[
            ("coloured text", "\x1b[31ma\tb\x1b[0m\tc\r\n", &["a\tb\tc"], None),
            ("coloured background", "\x1b[41ma\tb\x1b[0m\r\n", &["a\tb"], None),
            ("bold before the tab", "\x1b[1m\tX\x1b[0m\r\n", &["\tX"], None),
            ("background on the tab", "\x1b[44m\t\x1b[0mX\r\n", &["\tX"], None),
            // `tabs 4`: vt100 ignores the stops (the cursor goes to column 8, tmux's to 4); the text is the same.
            ("changed tab stops", "\x1b[3g\x1b[5G\x1bH\x1b[9G\x1bH\x1b[13G\x1bH\x1b[17G\x1bH\ra\tb\tc\r\n", &["a\tb\tc"], None),
            ("no tab stops", "\x1b[3g\ra\tb\r\n", &["a\tb"], None),
        ]);
        // After `clear` (vt100 does not push the cleared screen into the log, tmux does: the known limit above).
        let tmux: &[&str] = &["old\tx", "a\tb"];
        check(&[("after clear", "old\tx\r\n\x1b[H\x1b[2Ja\tb\r\n", &["a\tb"], Some(tmux))]);
        // The alternate screen: the tab is on its screen (its rows never enter the log). tmux: `a\tb` on the
        // alternate screen.
        let mut m = model(20, 6, b"$ less\r\n");
        m.feed(b"\x1b[?1049ha\tb\r\n");
        assert_eq!(m.visible_lines()[0], "a\tb");
        m.feed(b"\x1b[?1049l");
        assert_eq!(m.visible_lines()[0], "$ less");
    }

    #[test]
    fn tabs_leave_the_screen_with_their_lines() {
        // Into the log, also as part of a wrapped line.
        check(&[
            ("history", "h1\tx\r\nh2\ty\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n", &["h1\tx", "h2\ty", "1", "2", "3", "4", "5", "6", "7"], None),
            (
                "coloured line into history",
                "\x1b[31ma\tb\x1b[0m\tc\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n",
                &["a\tb\tc", "1", "2", "3", "4", "5", "6", "7"],
                None,
            ),
            (
                "wrapped line into history",
                "abcdefghijklmnopqrstuv\tX\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n",
                &["abcdefghijklmnopqrstuv\tX", "1", "2", "3", "4", "5", "6", "7"],
                None,
            ),
        ]);
        let m = model(20, 6, b"abcdefghijklmnopqrstuv\tX\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n");
        assert_eq!(m.log_total(), 3, "the wrapped line left as one line");
        // A scroll region moves the rows, and the tabs with them. tmux, for the same bytes (its history keeps rows
        // that a region scrolled out, vt100 does not): `2`, `3`, `1`, `4`, `a\tb`, `c\td`, ``, `6`.
        let mut m = model(20, 6, b"1\r\n2\r\n3\r\n4\r\n5\r\n6");
        m.feed(b"\x1b[2;5r\x1b[5;1Ha\tb\r\nc\td\r\n\x1b[r");
        let v = m.visible_lines();
        assert!(v.contains(&"a\tb".to_string()) && v.contains(&"c\td".to_string()), "{v:?}");
        // A tab byte split from its line by the chunking of the stream.
        let mut m = model(20, 6, b"");
        for b in b"x\ty\tz\r\n" {
            m.feed(&[*b]);
        }
        assert_eq!(m.visible_lines()[0], "x\ty\tz");
    }

    #[test]
    fn tmux_inconsistencies_are_not_copied() {
        // Cells inside a tab erased or shifted: tmux's text no longer matches its screen (stray spaces, or `b` one
        // column off). Here such a tab reads as the spaces the screen shows.
        check(&[
            ("ECH inside the tab", "a\tb\r\x1b[2C\x1b[2X\r\n", &["a       b"], Some(&["a\t  b"])),
            ("ICH inside the tab (b moves to column 9)", "a\tb\r\x1b[2C\x1b[@\r\n", &["a        b"], Some(&["a\t b          "])),
            ("DCH inside the tab (b moves to column 7)", "a\tb\r\x1b[2C\x1b[P\r\n", &["a      b"], Some(&["a\tb           "])),
            ("EL from inside the tab", "a\tb\r\x1b[4C\x1b[K\r\n", &["a   "], Some(&["a\t     "])),
            // Limits of vt100, not of the tab rule: no insert mode, no back tab.
            ("insert mode", "\x1b[4ha\tb\r\tZ\x1b[4l\r\n", &["a\tZ"], Some(&["a\tZb          "])),
            ("CBT", "abcdefghij\x1b[ZX\r\n", &["abcdefghijX"], Some(&["abcdefghXj"])),
        ]);
    }

    #[test]
    fn marker_characters_in_the_output_cannot_pose_as_tabs() {
        let mark = "\u{10FFF3}";
        assert_eq!(text20(format!("a{mark}b\r\n").as_bytes()), ["a\u{10FFF0}b"]);
        // Split between chunks.
        let mut m = model(20, 6, b"");
        for part in [&mark.as_bytes()[..2], &mark.as_bytes()[2..], b"b\r\n"] {
            m.feed(part);
        }
        assert_eq!(m.visible_lines()[0], "\u{10FFF0}b");
        // The padding marker too.
        assert_eq!(text20("a\u{10FFF9}b\r\n".as_bytes()), ["a\u{10FFF0}b"]);
        // Other plane-16 characters pass unchanged.
        assert_eq!(text20("\u{10FFFD}\u{100000}\r\n".as_bytes()), ["\u{10FFFD}\u{100000}"]);
        assert_eq!(decode_tabs("x\u{10FFF8}y"), "x y");
    }

    #[test]
    fn wide_characters_and_unicode() {
        let m = model(20, 3, "zażółć 漢字 ok\r\n$ ".as_bytes());
        assert_eq!(m.visible_lines()[0], "zażółć 漢字 ok");
    }
}
