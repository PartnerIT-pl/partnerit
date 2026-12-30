//! The screen as a person sees it, as text (job-yz55): the rows, where the cursor is, whether a full-screen program runs, and
//! which parts stand out by their background. For an agent that operates such a program: the text alone does not say which
//! entry of a menu is selected, because that is only a colour.
//!
//! No counterpart in the original, whose `capture` gave the last lines of the pane without any attribute.
//!
//! What stands out is told as data beside the rows (row, columns, how, text), never as signs inside them, so nothing in the
//! rows can be mistaken for a mark and no program can imitate one.

use crate::screen::ScreenModel;
use vt100::Color;

/// The most highlights one view lists.
pub const MAX_HIGHLIGHTS: usize = 40;

/// Highest region that counts as a highlight, in rows: a selected entry or a button. A taller one is the background of a window.
const MAX_THICKNESS: usize = 2;

/// One row of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenRow {
    pub text: String,
    /// The row's part of [`ScreenView::text`], in bytes.
    pub range: std::ops::Range<usize>,
    /// The number of its line ([`ScreenModel::line_now`]); of no meaning on the alternate screen.
    pub line: u64,
    /// Not for the reader ([`crate::TermSession::view`]).
    pub hidden: bool,
}

/// A part of a row whose background differs from what is above and below it. Rows and columns count from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Highlight {
    pub row: u16,
    pub from: u16,
    pub to: u16,
    /// `reverse video`, `blue background`, `default background`.
    pub how: String,
    pub text: String,
}

/// See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenView {
    pub cols: u16,
    pub rows: u16,
    /// Row and column of the cursor, from 1.
    pub cursor: (u16, u16),
    pub cursor_visible: bool,
    pub alternate_screen: bool,
    pub full_screen: bool,
    /// The history above the screen that was asked for, then the lines of the screen, joined with `\n`: what the rows' ranges refer
    /// to, so that a secret is looked for in whole lines and in their context.
    pub text: String,
    pub screen: Vec<ScreenRow>,
    /// The rows by columns: one character per cell, the first of a cell with several, a blank for the second half of a wide one.
    pub cells: Vec<Vec<char>>,
    pub highlights: Vec<Highlight>,
    /// Highlights left out because of [`MAX_HIGHLIGHTS`].
    pub more_highlights: usize,
}

/// The background of a cell as it is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Back {
    Plain,
    Color(Color),
    /// Reverse video: the text's colour is the background.
    Reverse(Color),
}

fn back(m: &ScreenModel, row: u16, col: u16) -> Back {
    // The second half of a wide character is drawn as the first.
    let col = if col > 0 && m.emulator().cell(row, col).is_some_and(|c| c.is_wide_continuation()) { col - 1 } else { col };
    match m.emulator().cell(row, col) {
        Some(c) if c.inverse() => Back::Reverse(c.fgcolor()),
        Some(c) if c.bgcolor() != Color::Default => Back::Color(c.bgcolor()),
        _ => Back::Plain,
    }
}

fn describe(b: Back) -> String {
    const NAMES: [&str; 8] = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"];
    match b {
        Back::Plain => "default background".into(),
        Back::Reverse(_) => "reverse video".into(),
        Back::Color(Color::Idx(i)) if i < 8 => format!("{} background", NAMES[usize::from(i)]),
        Back::Color(Color::Idx(i)) if i < 16 => format!("bright {} background", NAMES[usize::from(i) - 8]),
        Back::Color(Color::Idx(i)) => format!("background color {i}"),
        Back::Color(Color::Rgb(r, g, b)) => format!("background #{r:02x}{g:02x}{b:02x}"),
        Back::Color(Color::Default) => "default background".into(),
    }
}

/// For each cell whether its region (cells of one background that touch each other) is flat enough to be a highlight. By the
/// region and not by the cell above and below: the lines of a window around its selected entry are flat pieces too, and belong
/// to the window by its margin. The plain background counts only as an island that reaches neither side of the screen.
fn regions(grid: &[Vec<Back>]) -> Vec<Vec<bool>> {
    let (rows, cols) = (grid.len(), grid.first().map_or(0, Vec::len));
    let mut flat = vec![vec![false; cols]; rows];
    let mut seen = vec![vec![false; cols]; rows];
    for r in 0..rows {
        for c in 0..cols {
            if seen[r][c] {
                continue;
            }
            seen[r][c] = true;
            let (mut cells, mut next) = (vec![(r, c)], 0);
            while next < cells.len() {
                let (y, x) = cells[next];
                next += 1;
                let around = [(y.wrapping_sub(1), x), (y + 1, x), (y, x.wrapping_sub(1)), (y, x + 1)];
                for (y, x) in around.into_iter().filter(|(y, x)| *y < rows && *x < cols) {
                    if !seen[y][x] && grid[y][x] == grid[r][c] {
                        seen[y][x] = true;
                        cells.push((y, x));
                    }
                }
            }
            let bottom = cells.iter().map(|(y, _)| *y).max().unwrap_or(r);
            let island = grid[r][c] != Back::Plain || cells.iter().all(|(_, x)| *x > 0 && x + 1 < cols);
            if island && bottom - r < MAX_THICKNESS {
                cells.iter().for_each(|(y, x)| flat[*y][*x] = true);
            }
        }
    }
    flat
}

impl ScreenModel {
    /// The screen as it is now, with at most `lead` lines of the history above it in [`ScreenView::text`].
    pub fn view(&self, lead: usize) -> ScreenView {
        let (cols, rows) = self.size();
        let (crow, ccol) = self.cursor();
        let first = self.log_total();
        let (lines, start) = self.lines_from(first.saturating_sub(lead as u64));
        let above = (first - start) as usize;
        let mut at = lines[..above].iter().map(|l| l.len() + 1).sum::<usize>() + self.above_first_row();
        let mut line = first;
        let mut screen = Vec::new();
        for (text, wrapped) in self.row_texts() {
            let range = at..at + text.len();
            at = range.end + usize::from(!wrapped);
            screen.push(ScreenRow { text, range, line, hidden: false });
            line += u64::from(!wrapped);
        }
        let (highlights, more_highlights) = self.highlights();
        ScreenView {
            cols,
            rows,
            cursor: (crow + 1, ccol.min(cols - 1) + 1),
            cursor_visible: !self.emulator().hide_cursor(),
            alternate_screen: self.alternate_screen(),
            full_screen: self.full_screen(),
            text: lines.join("\n"),
            screen,
            cells: (0..rows).map(|r| (0..cols).map(|c| self.emulator().cell(r, c).and_then(|c| c.contents().chars().next()).filter(|c| !c.is_whitespace()).unwrap_or(' ')).collect()).collect(),
            highlights,
            more_highlights,
        }
    }

    pub(crate) fn highlights(&self) -> (Vec<Highlight>, usize) {
        let (cols, rows) = self.size();
        let grid: Vec<Vec<Back>> = (0..rows).map(|r| (0..cols).map(|c| back(self, r, c)).collect()).collect();
        let regions = regions(&grid);
        let mut all: Vec<Highlight> = Vec::new();
        for r in 0..rows {
            let row = &grid[usize::from(r)];
            let mut from = 0;
            while from < row.len() {
                let b = row[from];
                let to = from + row[from..].iter().take_while(|x| **x == b).count();
                let run = from..to;
                from = to;
                if !regions[usize::from(r)][run.start] {
                    continue;
                }
                let mut text = String::new();
                let (mut first, mut last) = (None, 0);
                // A check box that has the focus: `whiptail` colours only the place of its mark, which may be blank.
                let sign = |c: Option<usize>| c.and_then(|c| self.emulator().cell(r, c as u16)).map(|c| c.contents().to_string()).unwrap_or_default();
                if run.len() == 1 && matches!((sign(run.start.checked_sub(1)).as_str(), sign(Some(run.end)).as_str()), ("[", "]") | ("(", ")")) {
                    let mark = Some(sign(Some(run.start))).filter(|s| !s.trim().is_empty()).unwrap_or_else(|| " ".into());
                    let text = format!("{}{mark}{}", sign(Some(run.start - 1)), sign(Some(run.end)));
                    all.push(Highlight { row: r + 1, from: run.start as u16, to: run.end as u16 + 1, how: describe(b), text });
                    continue;
                }
                for c in run {
                    let Some(cell) = self.emulator().cell(r, c as u16) else { continue };
                    if cell.is_wide_continuation() {
                        last = if text.ends_with(' ') { last } else { c };
                        continue;
                    }
                    let blank = cell.contents().trim().is_empty() || cell.contents().chars().all(|c| ('\u{10fff0}'..='\u{10ffff}').contains(&c));
                    if !blank {
                        first.get_or_insert(c);
                        last = c;
                    }
                    if first.is_some() {
                        text.push_str(if blank { " " } else { cell.contents() });
                    }
                }
                let Some(first) = first else { continue };
                all.push(Highlight { row: r + 1, from: first as u16 + 1, to: last as u16 + 1, how: describe(b), text: text.trim_end().to_string() });
            }
        }
        if all.len() <= MAX_HIGHLIGHTS {
            return (all, 0);
        }
        // The rarest kind is the likeliest selection.
        let mut count = std::collections::HashMap::new();
        for h in &all {
            *count.entry(h.how.clone()).or_insert(0usize) += 1;
        }
        let more = all.len() - MAX_HIGHLIGHTS;
        all.sort_by_key(|h| count[&h.how]);
        all.truncate(MAX_HIGHLIGHTS);
        all.sort_by_key(|h| (h.row, h.from));
        (all, more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::ScreenOptions;

    fn model(cols: u16, rows: u16, bytes: &[u8]) -> ScreenModel {
        let mut m = ScreenModel::new(cols, rows, ScreenOptions::default());
        m.repaint(b"");
        m.feed(bytes);
        m
    }

    fn marks(m: &ScreenModel) -> Vec<(u16, u16, u16, String, String)> {
        m.view(0).highlights.into_iter().map(|h| (h.row, h.from, h.to, h.how, h.text)).collect()
    }

    #[test]
    fn the_selected_entry_of_a_menu_is_told_by_its_background() {
        let m = model(30, 6, b"\x1b[?1049h\x1b[2J\x1b[HMenu\r\n  one\r\n  \x1b[7mtwo  \x1b[0m\r\n  three\x1b[?25l");
        let v = m.view(0);
        assert_eq!((v.cols, v.rows, v.cursor, v.cursor_visible, v.alternate_screen, v.full_screen), (30, 6, (4, 8), false, true, true));
        assert_eq!(v.screen.iter().map(|r| r.text.trim_end()).collect::<Vec<_>>(), ["Menu", "  one", "  two", "  three", "", ""]);
        assert_eq!(marks(&m), [(3, 3, 5, "reverse video".into(), "two".into())]);
    }

    #[test]
    fn the_background_of_a_window_is_no_highlight_and_what_differs_in_it_is() {
        // A white window on blue, one entry in it on blue again, and one plain.
        let mut s = String::from("\x1b[?1049h\x1b[44m\x1b[2J");
        for (r, t) in ["title", "alpha", "beta ", "gamma", "delta", "     "].iter().enumerate() {
            let on = match r {
                2 => "\x1b[44m",
                4 => "\x1b[49m",
                _ => "\x1b[47m",
            };
            s.push_str(&format!("\x1b[{};5H\x1b[47m  {on}{t}\x1b[47m  ", r + 2));
        }
        let m = model(20, 9, s.as_bytes());
        assert_eq!(marks(&m), [(4, 7, 10, "blue background".into(), "beta".into()), (6, 7, 11, "default background".into(), "delta".into())]);
    }

    #[test]
    fn plain_text_and_blank_bars_have_no_highlight() {
        assert!(marks(&model(20, 4, b"one\r\ntwo\r\n\x1b[41m      \x1b[0m\r\nend")).is_empty());
        assert_eq!(marks(&model(20, 4, "a \x1b[7m界 x\x1b[0m".as_bytes())), [(1, 3, 6, "reverse video".into(), "界 x".into())]);
    }

    #[test]
    fn a_check_box_with_the_focus_is_told_by_the_place_of_its_mark() {
        let m = model(30, 4, b"\x1b[?1049h\x1b[H [*] ssh\r\n [\x1b[41m \x1b[m] wipe\r\n (\x1b[41mx\x1b[m) one\r\n \x1b[41m \x1b[m");
        let red = || "red background".to_string();
        assert_eq!(marks(&m), [(2, 2, 4, red(), "[ ]".into()), (3, 2, 4, red(), "(x)".into())]);
        assert_eq!(m.view(0).cells[1][1..8].iter().collect::<String>(), "[ ] wip");
    }

    #[test]
    fn the_rows_know_their_place_in_the_text() {
        let mut m = model(10, 3, b"0\r\n1\r\nabcdefghijklmno\r\nend");
        for more in [b"".as_slice(), b"\r\nx\ty\r\nlast", b"\x1b[?1049h\x1b[Htop"] {
            m.feed(more);
            let v = m.view(5);
            for r in &v.screen {
                assert_eq!(v.text[r.range.clone()], r.text, "{v:?}");
            }
            assert_eq!(v.screen.len(), 3);
        }
        assert!(m.view(5).text.starts_with("0\n1\n") && m.view(0).text.starts_with("top"));
    }

    #[test]
    fn a_program_that_draws_on_the_main_screen_is_seen() {
        use crate::detect::{classify_screen, PaneState, PromptPatterns};
        // As pfTop starts, draws, scrolls and leaves; its last row could be a prompt.
        let mut m = model(60, 8, b"menu\r\nEnter an option: 9\r\n");
        assert!(!m.full_screen() && m.page().is_none());
        m.feed(b"\x1b[1;8r\x1b[m\x1b[4l\x1b[?1h\x1b=\x1b[H\x1b[2JpfTop: Up State\x1b[3;1HPR DIR\x1b[4");
        m.feed(b";1Htcp In\x1b[5;1Hcost $");
        assert!(m.full_screen() && m.page_is_clean(0) && !m.alternate_screen());
        assert_eq!((m.page(), classify_screen(&m, &PromptPatterns::default())), (Some(1), PaneState::AlternateScreen));
        m.feed(b"\x1b[2;1H\x1b[1L\x1b[8;1H\r\x1b[?1l\x1b>");
        assert!(!m.full_screen());
        m.feed(b"\r\n$ ");
        assert_eq!(classify_screen(&m, &PromptPatterns::default()), PaneState::Free);
        // With only the cursor hidden, and with the cursor's row given to the other sequence.
        assert!(model(20, 5, b"\x1b[?25l\x1b[2;3fa").full_screen());
        // Drawn over what was there, also after a clear that is none, or only one of the rows below.
        for clear in ["", "\x1b[3J", "\x1b[H\n\x1b[J", "\x1b[H\x1b[2B\x1b[J", "\x1b[1;5H\x1b[J", "\x1b[2;5r\x1b[?6h\x1b[H\x1b[J", "\x1b[?47h\x1b[2J\x1b[?47l"] {
            let m = model(20, 5, format!("old\r\nold\x1b[?1h{clear}\x1b[?6l\x1b[3;1Hx").as_bytes());
            assert!(m.full_screen() && !m.page_is_clean(0) && m.visible_lines().concat().contains("old"), "{clear:?}: {:?}", m.visible_lines());
        }
        for clear in ["\x1b[2J", "\x1b[H\x1b[J", "\x1b[H\x1b(B\x1b[m\x1b[0J", "\x1b[1;1H\r\x1b[J"] {
            let m = model(20, 5, format!("old\r\nold\x1b[?1h{clear}\x1b[3;1Hx").as_bytes());
            assert!(m.page_is_clean(0) && !m.visible_lines().concat().contains("old"), "{clear:?}: {:?}", m.visible_lines());
        }
    }

    #[test]
    fn the_alternate_screen_is_clean_only_after_a_clear() {
        let mut m = model(20, 5, b"$ ");
        assert_eq!(m.alternate_pages(), 0);
        m.feed(b"\x1b[?1049h\x1b[Hearlier\x1b[?1049l$ ");
        let earlier = m.alternate_pages();
        assert_eq!(earlier, 1);
        // Shown again, and cleared by the next program.
        m.feed(b"\x1b[?47h");
        assert!(!m.page_is_clean(earlier) && m.visible_lines()[0].contains("earlier"));
        m.feed(b"\x1b[2J");
        assert!(m.page_is_clean(earlier) && m.page() == Some(2));
        // The page that is open at the moment stays the earlier one, whatever it clears; two programs in one piece of output are two.
        let now = m.alternate_pages();
        m.feed(b"\x1b[2Jx");
        assert!(!m.page_is_clean(now));
        m.feed(b"\x1b[?47l\x1b[?47h");
        assert!(!m.page_is_clean(now) && m.page() == Some(3));
        m.feed(b"\x1b[?47l\x1b[?1049h");
        assert!(m.page_is_clean(now) && m.page() == Some(4));
        // Emptied while it was not shown.
        m.feed(b"\x1b[?1049l$ ");
        m.forget_before(m.line_now());
        let now = m.alternate_pages();
        m.feed(b"\x1b[?47h");
        assert!(m.page_is_clean(now));
    }

    #[test]
    fn a_line_editor_is_no_full_screen_program() {
        for s in [
            b"\x1b[?1h\x1b=$ ".as_slice(),
            // C-l, a completion list below the line, a redrawn line.
            b"\x1b[?1h\x1b=\x1b[H\x1b[2J$ ls",
            b"\x1b[?1h\x1b=$ ls \r\na  b\x1b[1A\x1b[5C",
            // Placing the cursor without a mode: `clear`, a prompt kept at the bottom.
            b"\x1b[H\x1b[2J\x1b[5;1H$ ",
            // A program was killed with its modes on; the shell's line editor starts.
            b"\x1b[?1h\x1b=\x1b[H\x1b[2J\x1b[3;1Hx\r\n\x1b[?2004h$ ",
        ] {
            assert!(!model(30, 6, s).full_screen(), "{:?}", String::from_utf8_lossy(s));
        }
        // A paint draws with numbered rows, whatever runs.
        let mut m = model(30, 6, b"");
        m.repaint(b"\x1bc\x1b[?1h\x1b=\x1b[1;1Hold\x1b[2;1H$ \x1b[2;3H");
        assert!(!m.full_screen());
        m.repaint(b"\x1bc\x1b[?1h\x1b=\x1b[1;1Ha\x1b[2;1Hb\x1b[1;1H");
        assert!(m.full_screen() && !m.page_is_clean(0));
    }

    #[test]
    fn frames_are_lines_and_text_stays_text() {
        let mut m = model(12, 6, b"\x1b(0lqk\x1b(B lqk\r\n\x1b)0\x0ex\x0f\x1b[1mx\x1b[m\x0ex\x0f x\r\n\x1b]0;lqk\x07ok\r\n");
        m.feed(b"\x1b(");
        m.feed(b"0m");
        m.feed(b"qj\x1b(B~");
        let rows: Vec<String> = m.view(0).screen.iter().map(|r| r.text.trim_end().to_string()).collect();
        assert_eq!(rows[..4], ["┌─┐ lqk", "│x│ x", "ok", "└─┘~"]);
    }

    #[test]
    fn a_watched_line_is_found_in_the_output_and_in_a_paint() {
        let line = || regex::bytes::Regex::new(r"(?m)^it is over\r*$").unwrap();
        let watching = |paint: &[u8], pieces: &[&[u8]]| {
            let mut m = ScreenModel::new(40, 5, ScreenOptions::default());
            m.watch_for(line());
            m.repaint(paint);
            pieces.iter().for_each(|p| {
                m.feed(p);
            });
            m.watched_seen()
        };
        assert!(watching(b"\x1b[?25h\x1b[<99u", &[b"it is over\r\r\n"]));
        assert!(watching(b"", &[b"a\r\nit is", b" over\r\r\n"]));
        assert!(watching(b"\x1b[2;1Hit is over\x1b[3;1Hprompt ", &[]));
        assert!(!watching(b"I think ", &[b"it is over\r\r\n"]));
        assert!(!watching(b"", &[b"now it is over\r\r\n"]));
    }

    #[test]
    fn the_list_of_highlights_is_bounded_and_keeps_the_rarest() {
        let mut s = String::new();
        for r in 1..=50 {
            let on = if r == 48 { "\x1b[44m" } else { "\x1b[7m" };
            s.push_str(&format!("\x1b[{};1H{on}e{r}\x1b[0m", 2 * r));
        }
        let v = model(20, 100, s.as_bytes()).view(0);
        assert_eq!((v.highlights.len(), v.more_highlights), (MAX_HIGHLIGHTS, 10));
        assert!(v.highlights.iter().any(|h| h.text == "e48"));
    }
}
