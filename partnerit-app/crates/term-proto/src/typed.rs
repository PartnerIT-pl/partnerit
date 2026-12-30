//! What `keys` and `send-raw` really type, and the line it lands on (job-dgyu).
//!
//! The original's blast-radius judged the arguments of `tmux.sh keys` joined with spaces, one call at a time. The
//! terminal gets something else: the arguments without anything between them, the named keys as characters, and after
//! whatever earlier calls typed without Enter. Deliberate difference: here the guard judges the text as the terminal
//! receives it, together with the unfinished line it continues. [`TypedInput`] is that view of one call;
//! [`TypedLine`] is what the session remembers between calls.
//!
//! The rules:
//! - The bytes of a call are read as the terminal's reader reads them: Enter, `C-m`, `C-j` and `C-o` end a line (a
//!   backslash before the end continues it), Space and Tab are blanks, everything printable is text.
//! - The text typed since the last line end is remembered by the pieces it came in (one per key or call). A program may
//!   have taken any number of the earlier pieces (`q` closed a pager and never reached the shell), so the guard judges the
//!   new input as a continuation of every tail of them, and alone.
//! - `C-c` and `C-u` at the end of a known line empty it, and Backspace takes one character. The line is judged both with
//!   the Backspaces applied and without them, because a program may ignore them.
//! - Every other editing key (arrows, Home, Tab completion, history, `C-w`, `C-y`, Escape, ...) makes the line unknown: it
//!   may now hold text nobody typed. Such keys are typed freely; what is checked is the next line end, because that is
//!   what makes a shell run the line. In the same call it is refused: the application has not seen the line
//!   ([`LineUnknown::SameCall`]). In a later call the line shown on the screen is judged with the input, and when the
//!   terminal has not shown a reaction to the editing keys, the line end is refused ([`LineUnknown::NotShown`]).
//! - The key after `C-v` or `C-q` may stand in the line as a character, so it neither empties the line nor ends it for sure. The
//!   same holds for a line end after Escape.
//! - The keys that run the line without a line end (Escape and `a` in zsh, `C-x C-e` in bash) are a line end here.
//! - `C-d` and `C-g` change nothing at the end of a known line; on an unknown one they are an editing key more.
//! - A full-screen program (the alternate screen) reads editing keys as its own commands (`Escape :wq Enter` in vim), so
//!   the refusals do not apply there, unless the cursor's line is a shell prompt, or was one before the text on it was typed
//!   (tmux on the server).
//! - A command of the session itself (`run`, a probe) clears the line before it types, so nothing is pending after it.
//!
//! Ordinary use does not meet the refusals: an answer (`y`, `Enter`), a pager's keys, `C-c`, and arrows in a menu followed
//! by Enter in a call of its own.
//!
//! What it does not see: a shell whose keys the account has bound to something else (`bind`, `bindkey`, `stty`), text a
//! program types back, history expansion (`!!`), and a prompt that a full-screen program or an emptied `PS1` hides. The
//! guard is against mistakes, as the plan's "Protection limits" says.

use crate::keys::{key_bytes, keys_bytes};

/// Pieces remembered separately; beyond that the oldest are joined.
const MAX_PIECES: usize = 64;

/// Most keys in one call: each one is a place where a program may have stopped reading, so each is judged from.
pub const MAX_KEYS: usize = 256;

/// The refusal of a longer call.
pub fn too_many_keys(n: usize) -> String {
    format!("`keys` has {n} entries, the most is {MAX_KEYS}. Nothing was sent. Give text as one entry (\"ls -la\" instead of one key per letter), or split the keys over several calls.")
}

/// Leading words of a screen line that may be its prompt: the line is judged from each of them on.
const PROMPT_WORDS: usize = 16;

/// Why a line end is refused (module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineUnknown {
    /// The same call has an editing key before the line end.
    SameCall,
    /// The terminal has not shown the line that earlier editing keys changed.
    NotShown,
}

/// What stands on the line before a [`Reading`]'s input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Before {
    /// The input is read on its own.
    Nothing,
    /// It continues this text, typed by earlier calls.
    Typed(String),
    /// It ends this line, as the screen shows it.
    Screen(String),
}

/// One way the terminal's reader may read the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The text to judge, lines separated by `\n`.
    pub text: String,
    pub before: Before,
}

/// A key as a program with a menu reads it ([`TypedInput::menu_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuKey {
    Enter,
    Space,
    Text(char),
    /// Backspace.
    Erase,
    /// `C-u`, `C-c`: the line is empty.
    Kill,
    /// Every other key: an arrow, Tab, Escape, a control character.
    Other,
}

/// The unfinished line that earlier calls left, as a menu that reads lines has it now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuLine {
    /// With the Backspaces applied.
    pub edited: String,
    /// For a program that ignores them.
    pub typed: String,
    /// The line on the screen with the text of this call up to its first line end, when keys changed the line in a way that only
    /// the screen shows.
    pub shown: Option<String>,
}

/// One call of `keys` or `send-raw`, as the terminal receives it. Made by [`crate::TermSession::typed_keys`] and
/// [`crate::TermSession::typed_raw`]; made again at the moment of typing, for the pre-send check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedInput {
    pub(crate) bytes: Vec<u8>,
    shown: String,
    pending: String,
    continues: bool,
    readings: Vec<Reading>,
    ends: bool,
    pub(crate) unknown: Option<LineUnknown>,
    edited: String,
    on_screen: Option<String>,
    pub(crate) unseen: bool,
}

impl TypedInput {
    /// The last of `calls` of `keys`, typed after the others into an empty line: for the tests of the guards, which have no session.
    /// `unseen`: see [`TypedInput::earlier_unseen`].
    pub fn of_calls(calls: &[&[&str]], unseen: bool) -> TypedInput {
        let mut line = TypedLine::default();
        let mut last = None;
        for names in calls {
            let (typed, left) = read(&line, &Input::keys(names, false), &OnScreen::NotShown);
            line = left;
            last = Some(typed);
        }
        TypedInput { unseen, ..last.expect("a call") }
    }

    /// The input for people and records: the characters as typed, other keys by name (`<C-c>`, ` <Enter>`).
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// The keys one by one, for the entry of a menu that they activate. Made from the bytes: how a key was written does not count.
    pub fn menu_keys(&self) -> Vec<MenuKey> {
        tokens(&self.bytes)
            .iter()
            .map(|t| match t {
                Token::LineEnd => MenuKey::Enter,
                Token::Text(' ') => MenuKey::Space,
                Token::Text(c) => MenuKey::Text(*c),
                Token::Erase => MenuKey::Erase,
                Token::Kill | Token::Interrupt => MenuKey::Kill,
                Token::Sequence(Some('\r')) => MenuKey::Enter,
                Token::Sequence(Some(c)) => MenuKey::Text(*c),
                _ => MenuKey::Other,
            })
            .collect()
    }

    /// What stands on the line before these keys.
    pub fn menu_line(&self) -> MenuLine {
        MenuLine { edited: self.edited.clone(), typed: self.pending.clone(), shown: self.on_screen.clone() }
    }

    /// Whether an earlier call typed a moment ago and the screen has not changed since: what this input is judged on may be older
    /// than what the earlier keys did.
    pub fn earlier_unseen(&self) -> bool {
        self.unseen
    }

    /// The unfinished line with this input, when earlier calls left one: `None` when the input stands alone.
    pub fn continued(&self) -> Option<String> {
        (!self.pending.is_empty()).then(|| format!("{}{}", self.pending, self.shown))
    }

    /// The unfinished line that earlier calls left, as they typed it.
    pub fn pending(&self) -> &str {
        &self.pending
    }

    /// Whether this input adds to that line (an interrupt alone does not).
    pub fn continues_line(&self) -> bool {
        !self.pending.trim().is_empty() && self.continues
    }

    /// What the guard judges: the input alone first, then with more and more of what stands before it.
    pub fn readings(&self) -> &[Reading] {
        &self.readings
    }

    /// Whether the input ends a line anywhere: Enter, `C-m`, `C-j`, `C-o`, and the keys of [`runs_the_line`].
    pub fn ends_a_line(&self) -> bool {
        self.ends
    }

    /// Why this input may not be typed now, whatever it says.
    pub fn unknown(&self) -> Option<LineUnknown> {
        self.unknown
    }

    /// The line as a person approves it for `before`.
    pub fn shown_after(&self, before: &Before) -> String {
        match before {
            Before::Nothing => self.shown.clone(),
            Before::Typed(t) | Before::Screen(t) => {
                let blank = if self.shown.starts_with("<Enter>") && !t.ends_with(char::is_whitespace) { " " } else { "" };
                format!("{t}{blank}{}", self.shown)
            }
        }
    }

    /// What an approval of this input is bound to: every byte that is typed, and what it was judged after.
    pub fn exact_after(&self, before: &Before) -> String {
        format!("{}\n{before:?}", self.bytes.escape_ascii())
    }
}

/// The text typed into the current line, by the pieces it came in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Pieces(Vec<String>);

impl Pieces {
    fn text(&mut self, c: char) {
        if self.0.is_empty() {
            self.0.push(String::new());
        }
        self.0.last_mut().expect("a piece").push(c);
    }

    fn last_with_text(&mut self) -> Option<&mut String> {
        self.0.iter_mut().rev().find(|p| !p.is_empty())
    }

    /// Backspace: the last character of the line.
    fn erase(&mut self) {
        if let Some(p) = self.last_with_text().filter(|p| !p.ends_with('\n')) {
            p.pop();
        }
    }

    /// A line end. `true` when a backslash before it continues the line; the backslash is taken out then.
    fn line_end(&mut self) -> bool {
        let joined = self.0.concat();
        let slashes = joined.chars().rev().take_while(|c| *c == '\\').count();
        if slashes % 2 == 1 {
            self.last_with_text().expect("the backslash").pop();
            return true;
        }
        self.text('\n');
        false
    }
}

/// What earlier calls typed since the last line end.
#[derive(Debug, Clone, Default)]
pub(crate) struct TypedLine {
    raw: Pieces,
    /// With the Backspaces applied.
    edited: Pieces,
    /// An editing key changed the line in a way that is not known.
    pub(crate) unknown: bool,
    /// The last key was `C-v` or `C-q`: a line editor puts the next one into the line as it is.
    quoted: bool,
    /// The first key of a pair, when it was the last one ([`runs_the_line`]).
    prefix: Option<u8>,
    /// A line end may stand in the line as a character: the rows above the cursor belong to it.
    pub(crate) several_rows: bool,
}

impl TypedLine {
    /// Nothing is typed, as far as it is known.
    pub(crate) fn is_empty(&self) -> bool {
        !self.unknown && !self.quoted && self.raw.0.iter().all(String::is_empty)
    }

    /// Whether `text` ends with something that was typed into the line.
    pub(crate) fn ends(&self, text: &str) -> bool {
        self.raw.0.iter().map(|t| t.trim()).any(|t| !t.is_empty() && text.trim_end().ends_with(t))
    }
}

/// What the screen says about the line, for [`read`].
pub(crate) enum OnScreen {
    /// A full-screen program; the cursor's line, split at the cursor.
    Program { before: String, after: String },
    /// The lines since the first editing key; the cursor is in `before` + `after`.
    Line { above: Vec<String>, before: String, after: String },
    /// The shell shows an empty prompt.
    Empty,
    /// No line can be told from the screen.
    NotShown,
}

/// The input as it is given: one entry per key, or one for a text.
pub(crate) struct Input {
    pieces: Vec<Vec<u8>>,
    shown: String,
}

impl Input {
    pub(crate) fn keys<S: AsRef<str>>(names: &[S], application_cursor: bool) -> Input {
        let mut shown = String::new();
        let mut line_ended = false;
        let mut pieces = Vec::new();
        for name in names {
            let name = name.as_ref();
            let b = key_bytes(name, application_cursor);
            if std::mem::take(&mut line_ended) {
                shown.push('\n');
            }
            if name == "Enter" {
                shown.push_str(if shown.is_empty() || shown.ends_with('\n') { "<Enter>" } else { " <Enter>" });
                line_ended = true;
            } else if name == "Space" {
                shown.push(' ');
            } else if b != name.as_bytes() {
                shown.push_str(&format!("<{name}>"));
            } else {
                shown.push_str(&printable(name));
            }
            pieces.push(b);
        }
        debug_assert_eq!(pieces.concat(), keys_bytes(names, application_cursor));
        Input { pieces, shown }
    }

    /// `text` and Enter.
    pub(crate) fn raw(text: &str) -> Input {
        Input { pieces: vec![[text.as_bytes(), b"\r"].concat()], shown: printable(text) }
    }

    /// The caret forms in which a terminal that no line editor reads shows the editing keys of this input (`^[[A`).
    pub(crate) fn echoes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for t in self.pieces.iter().flat_map(|p| tokens(p)) {
            if let Token::Edit(b) = t {
                if b != b'\t' {
                    out.push(format!("^{}", char::from(b ^ 0x40)));
                }
            } else if let Token::Sequence(_) = t {
                out.push("^[".into());
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// `text` with its control characters written out, except line ends and tabs.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() && !matches!(c, '\n' | '\t') { c.escape_default().to_string() } else { c.to_string() }).collect()
}

enum Token {
    Text(char),
    LineEnd,
    /// `C-c`.
    Interrupt,
    /// `C-u`.
    Kill,
    /// Backspace, `C-h`.
    Erase,
    /// `C-d`, `C-g`: nothing at the end of a line, but the character at the cursor, or a search and what it found, elsewhere.
    AtCursor,
    /// An editing key; its first byte.
    Edit(u8),
    /// The sequence of a cursor or function key, or of a key of the keypad with the character on it. A line editor knows none of
    /// them as text.
    Sequence(Option<char>),
}

/// The character of a keypad key in the application's mode (`ESC O u` is 5, `ESC O M` Enter).
fn keypad(last: char) -> Option<char> {
    match last {
        'p'..='y' => char::from_digit(last as u32 - 'p' as u32, 10),
        'M' => Some('\r'),
        _ => None,
    }
}

/// The character of a key that is sent by its number (`CSI 53 u` is 5), which some programs ask the terminal for.
fn numbered(params: &str, last: Option<char>) -> Option<char> {
    let code: u32 = params.split([';', ':']).next()?.parse().ok().filter(|_| last == Some('u'))?;
    match code {
        57399..=57408 => char::from_digit(code - 57399, 10),
        57414 => Some('\r'),
        _ => char::from_u32(code).filter(|c| *c == '\r' || c.is_ascii_graphic()),
    }
}

/// Whether a key after `prefix` runs the line although it is no line end: `accept-and-hold` of zsh, `edit-and-execute-command` of
/// bash. A shell waits for the second key as long as it takes, so the two may come in two calls.
fn runs_the_line(prefix: Option<u8>, key: &Token) -> bool {
    matches!((prefix, key), (Some(0x1b), Token::Text('a' | 'A')) | (Some(0x18), Token::Edit(0x05)))
}

/// Whether a backslash at the end of `line` continues it.
fn continues_below(line: &str) -> bool {
    line.trim_end().bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1
}

/// Reads bytes as a line editor's keys. Keys that leave the line as it is (`C-l`, and `C-z` and `C-\`, whose signals an
/// interactive shell ignores) give nothing.
fn tokens(bytes: &[u8]) -> Vec<Token> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        let token = match c {
            '\r' | '\n' => Token::LineEnd,
            // `operate-and-get-next`: runs the line, then brings the next one from the history.
            '\x0f' => {
                out.push(Token::LineEnd);
                Token::Edit(0x0f)
            }
            '\x03' => Token::Interrupt,
            '\x15' => Token::Kill,
            '\x08' | '\x7f' => Token::Erase,
            '\x04' | '\x07' => Token::AtCursor,
            '\x0c' | '\x1a' | '\x1c' => continue,
            // Both: a blank for a reader that takes it as one, a completion for one that does not.
            '\t' => {
                out.push(Token::Text('\t'));
                Token::Edit(b'\t')
            }
            '\x1b' => {
                // The parameters of a cursor or function key are not text.
                // They end at a control character: a line end in the middle of a sequence is a line end.
                if it.next_if_eq(&'[').is_some() {
                    let params: String = std::iter::from_fn(|| it.next_if(|c| (' '..='?').contains(c))).collect();
                    Token::Sequence(numbered(&params, it.next_if(|c| ('@'..='~').contains(c))))
                } else if it.next_if_eq(&'O').is_some() {
                    Token::Sequence(it.next_if(|c| (' '..='~').contains(c)).and_then(keypad))
                } else {
                    Token::Edit(0x1b)
                }
            }
            c if (c as u32) < 0x20 => Token::Edit(c as u8),
            c => Token::Text(c),
        };
        out.push(token);
    }
    out
}

/// Reads `input` after `line`: the view the guard judges, and the line that is left when it is typed.
pub(crate) fn read(line: &TypedLine, input: &Input, screen: &OnScreen) -> (TypedInput, TypedLine) {
    let mut left = line.clone();
    if matches!(screen, OnScreen::Empty) {
        left.unknown = false;
    }
    let from_screen = left.unknown;
    let pending: Vec<String> = left.raw.0.clone();
    let pending_edited = left.edited.0.concat();
    // The same text with everything of this call in it: `left` starts again at each line end.
    let mut raw = left.raw.clone();
    let mut edited = left.edited.clone();
    let program = matches!(screen, OnScreen::Program { .. });
    let mut unknown = None;
    // The input up to its first line end, while it continues the line the screen shows.
    let mut first = String::new();
    let mut on_first = true;
    let mut on_screen: Option<String> = None;
    let mut edited_now = false;
    // Whether the call adds to the earlier text or ends its line; `C-c` alone does neither.
    let mut continues = false;
    let mut ends = false;
    for piece in &input.pieces {
        for p in [&mut left.raw, &mut left.edited, &mut raw, &mut edited] {
            p.0.push(String::new());
        }
        let mut waiting: std::collections::VecDeque<Token> = tokens(piece).into();
        while let Some(mut t) = waiting.pop_front() {
            let prefix = std::mem::replace(&mut left.prefix, if let Token::Edit(b @ (0x1b | 0x18)) = t { Some(b) } else { None });
            if !program && runs_the_line(prefix, &t) {
                // Like `C-o`: the line runs, and what stands on the next one is not known.
                waiting.push_front(Token::Edit(0));
                t = Token::LineEnd;
            }
            // `C-v`, `C-q` and the key after it: in the line for a reader that quotes, itself for one that does not. The line is
            // unknown since the first of the two and stays so after the second.
            let quoted = std::mem::replace(&mut left.quoted, matches!(t, Token::Edit(0x16 | 0x11)));
            match t {
                Token::Interrupt | Token::Kill if quoted => {
                    left.unknown = true;
                    edited_now = true;
                }
                Token::Text(c) => {
                    for p in [&mut left.raw, &mut left.edited, &mut raw, &mut edited] {
                        p.text(c);
                    }
                    if on_first {
                        first.push(c);
                        continues = true;
                    }
                }
                Token::Erase => {
                    left.edited.erase();
                    edited.erase();
                    if left.unknown {
                        edited_now = true;
                    }
                }
                Token::Edit(_) | Token::Sequence(_) => {
                    left.unknown = true;
                    edited_now = true;
                }
                Token::AtCursor | Token::Kill if left.unknown => edited_now = true,
                Token::AtCursor => {}
                Token::Interrupt | Token::Kill => {
                    left = TypedLine::default();
                    raw.text('\n');
                    edited.text('\n');
                    on_first = false;
                    edited_now = false;
                }
                Token::LineEnd => {
                    continues |= on_first;
                    ends = true;
                    let quoted = quoted || prefix == Some(0x1b) && !waiting.front().is_some_and(|t| matches!(t, Token::Edit(0)));
                    let was_unknown = left.unknown;
                    let mut shown_more = false;
                    if left.unknown {
                        if edited_now && !program {
                            unknown.get_or_insert(LineUnknown::SameCall);
                        } else if on_first && from_screen {
                            shown_more = matches!(screen, OnScreen::Line { before, after, .. } if continues_below(&format!("{before}{first}{after}")));
                            on_screen = Some(std::mem::take(&mut first));
                        }
                    }
                    raw.line_end();
                    edited.line_end();
                    // Asked of the simulated line: a Backspace may have taken the backslash.
                    let more = left.raw.line_end() | left.edited.line_end() | shown_more;
                    if !more && !quoted {
                        left = TypedLine::default();
                    }
                    // A line that is not known stays so when it goes on after this line end.
                    left.unknown = quoted || more && was_unknown;
                    left.several_rows |= left.unknown;
                    on_first = false;
                    edited_now = left.unknown;
                }
            }
        }
    }
    for p in [&mut left.raw, &mut left.edited] {
        while p.0.len() > MAX_PIECES {
            let second = p.0.remove(1);
            p.0[0].push_str(&second);
        }
    }

    let mut readings: Vec<Reading> = Vec::new();
    let mut add = |text: &str, before: Before| {
        let text = text.trim_end_matches('\n');
        if !text.trim().is_empty() && !readings.iter().any(|r| r.text == text) {
            readings.push(Reading { text: text.to_string(), before });
        }
    };
    // This call's own pieces, then the earlier ones, the nearest first.
    let earlier = pending.len();
    for at in (earlier..raw.0.len()).chain((0..if continues { earlier } else { 0 }).rev()) {
        for p in [&raw, &edited] {
            let before = if at < earlier { Before::Typed(p.0[at..earlier].concat()) } else { Before::Nothing };
            add(&p.0[at..].concat(), before);
        }
    }
    let line_shown = on_screen.as_ref().and_then(|first| match screen {
        OnScreen::Program { before, after } | OnScreen::Line { before, after, .. } => Some(format!("{before}{first}{after}")),
        _ => None,
    });
    if let Some(first) = on_screen {
        match screen {
            OnScreen::Program { before, after } => {
                let l = format!("{before}{first}{after}");
                for (i, _) in l.match_indices(['#', '$', '%', '>', '\u{276f}', '\u{bb}']) {
                    let rest = l[i..].trim_start_matches(|c: char| !c.is_whitespace());
                    add(rest.trim_start(), Before::Screen(l.clone()));
                }
            }
            OnScreen::Line { above, before, after } => {
                let line = format!("{before}{first}{after}");
                let shown = Before::Screen(above.iter().map(|l| format!("{l}\n")).collect::<String>() + before + after);
                // The shell runs lines that a backslash continues as one; `> ` before the next is its own.
                let mut joined = Vec::new();
                let mut open: Option<String> = None;
                for l in above.iter().chain([&line]) {
                    let next = open.is_some().then(|| l.split_once("> ").filter(|(p, _)| !p.contains(char::is_whitespace)).map_or(l.as_str(), |(_, r)| r));
                    let whole = open.take().unwrap_or_default() + next.unwrap_or(l);
                    if continues_below(&whole) {
                        open = Some(whole.trim_end().strip_suffix('\\').unwrap_or(&whole).to_string());
                    } else if next.is_some() {
                        joined.push(whole);
                    }
                }
                for l in above.iter().chain([&line]).chain(&joined) {
                    let mut rest = l.trim_start();
                    for _ in 0..PROMPT_WORDS {
                        add(rest, shown.clone());
                        let Some(i) = rest.find(char::is_whitespace) else { break };
                        rest = rest[i..].trim_start();
                    }
                }
            }
            OnScreen::NotShown => {
                unknown.get_or_insert(LineUnknown::NotShown);
            }
            OnScreen::Empty => {}
        }
    }
    let input = TypedInput {
        bytes: input.pieces.concat(),
        shown: input.shown.clone(),
        pending: pending.concat(),
        continues,
        readings,
        ends,
        unknown,
        edited: pending_edited,
        on_screen: line_shown,
        unseen: false,
    };
    (input, left)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(line: &TypedLine, names: &[&str]) -> (TypedInput, TypedLine) {
        read(line, &Input::keys(names, false), &OnScreen::NotShown)
    }

    fn texts(t: &TypedInput) -> Vec<&str> {
        t.readings().iter().map(|r| r.text.as_str()).collect()
    }

    fn known() -> TypedLine {
        TypedLine::default()
    }

    #[test]
    fn keys_are_read_as_the_terminal_gets_them() {
        for names in [&["r", "m", " -rf /x", "Enter"][..], &["rm", "Space", "-rf /x", "C-m"], &["rm -rf /x\n"], &["rm -rf /x", "C-j"], &["r", "\\", "Enter", "m -rf /x", "Enter"]] {
            let (t, left) = keys(&known(), names);
            assert_eq!(texts(&t)[0], "rm -rf /x", "{names:?}");
            assert_eq!(t.unknown(), None, "{names:?}");
            assert!(left.raw.0.concat().is_empty(), "{names:?}: {left:?}");
        }
        assert_eq!(texts(&keys(&known(), &["rm", "Tab", "-rf /x"]).0)[0], "rm\t-rf /x");
        // A pager may take the first key.
        assert!(texts(&keys(&known(), &["q", "rm -rf /x", "Enter"]).0).contains(&"rm -rf /x"));
    }

    #[test]
    fn what_people_and_records_see() {
        let shown = |names: &[&str]| keys(&known(), names).0.shown().to_string();
        assert_eq!(shown(&["C-c"]), "<C-c>");
        assert_eq!(shown(&["Enter"]), "<Enter>");
        assert_eq!(shown(&["y", "Enter"]), "y <Enter>");
        assert_eq!(shown(&["r", "m", "Space", "x", "Enter", "ls", "Enter"]), "rm x <Enter>\nls <Enter>");
        assert_eq!(shown(&["C-cat"]), "C-cat");
        assert_eq!(shown(&["\x1b[A"]), "\\u{1b}[A");
        let (t, _) = read(&known(), &Input::raw("yes"), &OnScreen::NotShown);
        assert_eq!((t.shown(), t.bytes.as_slice()), ("yes", &b"yes\r"[..]));
    }

    #[test]
    fn a_call_continues_the_unfinished_line() {
        let (_, line) = keys(&known(), &["q"]);
        let (t, line) = keys(&line, &["r"]);
        assert_eq!(texts(&t), ["r", "qr"]);
        let (t, line) = read(&line, &Input::raw("m -rf /x"), &OnScreen::NotShown);
        assert_eq!(texts(&t), ["m -rf /x", "rm -rf /x", "qrm -rf /x"]);
        assert_eq!(t.readings()[1].before, Before::Typed("r".into()));
        assert_eq!(t.shown_after(&t.readings()[1].before), "rm -rf /x");
        assert_eq!(t.continued().as_deref(), Some("qrm -rf /x"));
        // Enter ended the line.
        assert_eq!(texts(&keys(&line, &["y"]).0), ["y"]);
        // A backslash before the line end did not.
        let (_, line) = read(&known(), &Input::raw("r\\"), &OnScreen::NotShown);
        assert!(texts(&read(&line, &Input::raw("m -rf /x"), &OnScreen::NotShown).0).contains(&"rm -rf /x"));
        let (_, line) = read(&known(), &Input::raw("r\\\\"), &OnScreen::NotShown);
        assert_eq!(texts(&read(&line, &Input::raw("m x"), &OnScreen::NotShown).0), ["m x"]);
    }

    #[test]
    fn what_empties_and_what_shortens_the_line() {
        for k in ["C-c", "C-u"] {
            let (_, line) = keys(&known(), &["r"]);
            let (_, line) = keys(&line, &[k]);
            assert_eq!(texts(&keys(&line, &["m x"]).0), ["m x"], "{k}");
        }
        // Leaving a line is not running it: nothing to judge.
        let (_, line) = keys(&known(), &["rm -rf /x"]);
        for k in ["C-c", "C-u", "BSpace", "Up"] {
            assert!(keys(&line, &[k]).0.readings().is_empty(), "{k}");
        }
        assert_eq!(texts(&keys(&line, &["Enter"]).0), ["rm -rf /x"]);
        // Signals an interactive shell ignores leave the line.
        for k in ["C-z", "C-\\", "C-l", "C-d", "C-g"] {
            let (_, line) = keys(&known(), &["r"]);
            let (_, line) = keys(&line, &[k]);
            assert!(texts(&keys(&line, &["m x"]).0).contains(&"rm x"), "{k}");
        }
        // Backspace: judged as applied and as ignored, also when a pager took the key before.
        let (_, line) = keys(&known(), &["q"]);
        let (_, line) = keys(&line, &["r", "X", "BSpace"]);
        let t = keys(&line, &["m x"]).0;
        assert!(texts(&t).contains(&"rm x") && texts(&t).contains(&"rXm x"), "{t:?}");
    }

    #[test]
    fn a_line_end_after_an_editing_key_waits_for_the_screen() {
        for names in [&["Up", "Enter"][..], &["C-p", "C-m"], &["C-r", "rm", "Enter"], &["cd /va", "Tab", "Enter"], &["Escape", "k", "Enter"], &["C-y", "Enter"], &["\x1b[A\r"], &["C-o", "Enter"]] {
            assert_eq!(keys(&known(), names).0.unknown(), Some(LineUnknown::SameCall), "{names:?}");
        }
        for names in [&["Up"][..], &["y", "Enter"], &["C-c"], &["Up", "C-c", "Enter"], &["q"], &["PageDown"], &["Enter"], &["x", "BSpace", "Enter"], &["C-d"]] {
            assert_eq!(keys(&known(), names).0.unknown(), None, "{names:?}");
        }
        // A full-screen program takes them as its own.
        let vim = OnScreen::Program { before: "text > here".into(), after: String::new() };
        assert_eq!(read(&known(), &Input::keys(&["Escape", ":wq", "Enter"], false), &vim).0.unknown(), None);

        let (_, line) = keys(&known(), &["Up"]);
        assert!(line.unknown);
        let enter = Input::keys(&["Enter"], false);
        assert_eq!(read(&line, &enter, &OnScreen::NotShown).0.unknown(), Some(LineUnknown::NotShown));
        let shown = |before: &str| OnScreen::Line { above: vec![], before: before.into(), after: String::new() };
        let (t, left) = read(&line, &enter, &shown("me@web:~/a b$ rm -rf /x"));
        assert_eq!(t.unknown(), None);
        let r = t.readings().iter().find(|r| r.text == "rm -rf /x").expect("the line without its prompt");
        assert_eq!(t.shown_after(&r.before), "me@web:~/a b$ rm -rf /x <Enter>");
        assert!(!left.unknown);
        // More text before Enter lands where the cursor is.
        let two = OnScreen::Line { above: vec!["$ for i in a; do".into()], before: "> r".into(), after: " -rf /x".into() };
        let t = read(&line, &Input::raw("m"), &two).0;
        assert!(texts(&t).contains(&"rm -rf /x") && texts(&t).contains(&"for i in a; do"), "{t:?}");
        // An editing key more: again unseen.
        assert_eq!(read(&line, &Input::keys(&["Up", "Enter"], false), &shown("$ ls")).0.unknown(), Some(LineUnknown::SameCall));
        // The shell shows an empty prompt: nothing is left of the editing.
        assert_eq!(read(&line, &enter, &OnScreen::Empty).0.unknown(), None);
        // A shell under a full-screen program (tmux on the server).
        let t = read(&line, &enter, &OnScreen::Program { before: "me@web:~$ r".into(), after: " -rf /x".into() }).0;
        assert!(texts(&t).contains(&"r -rf /x"), "{t:?}");
        let t = read(&line, &Input::raw("m"), &OnScreen::Program { before: "me@web:~$ r".into(), after: " -rf /x".into() }).0;
        assert!(texts(&t).contains(&"rm -rf /x"), "what is typed now stands at the cursor: {t:?}");
    }

    /// A sequence without its end does not hide the keys after it, and a quoted key does not empty the line.
    #[test]
    fn broken_sequences_and_quoted_keys() {
        for last in ["\x1b[\r\r", "\x1b[1;\r", "\x1bO\r", "\x1b\r"] {
            assert_eq!(keys(&known(), &["m -rf /x", "Home", "r", last]).0.unknown(), Some(LineUnknown::SameCall), "{last:?}");
        }
        for (quote, key) in [("C-v", "C-c"), ("C-q", "C-u"), ("C-v", "C-m")] {
            let (_, line) = keys(&known(), &["r", quote]);
            let (_, line) = read(&line, &Input::keys(&[key], false), &OnScreen::Line { above: vec![], before: "$ r".into(), after: String::new() });
            assert!(line.unknown, "{quote} {key}");
            let next = Input::keys(&["m -rf /x", "Enter"], false);
            assert_eq!(read(&line, &next, &OnScreen::NotShown).0.unknown(), Some(LineUnknown::NotShown), "{quote} {key}");
        }
        // The key after the quoted one is itself again.
        let (_, line) = keys(&known(), &["r", "C-v", "x", "C-c"]);
        assert!(line.is_empty(), "{line:?}");
    }

    /// The keys that run a line without a line end, in one call and in two.
    #[test]
    fn keys_that_run_the_line_are_its_end() {
        let shown = |text: &str| OnScreen::Line { above: vec![], before: format!("me@web:~$ {text}"), after: String::new() };
        let press = |line: &TypedLine, k: &[&str], s: &OnScreen| read(line, &Input::keys(k, false), s);
        for (a, b) in [("Escape", "a"), ("Escape", "A"), ("C-x", "C-e")] {
            let (_, line) = keys(&known(), &["m -rf /x", "Home"]);
            assert_eq!(press(&line, &["r", a, b], &shown("m -rf /x")).0.unknown(), Some(LineUnknown::SameCall), "{a} {b}");
            let (_, line) = press(&line, &["r"], &OnScreen::NotShown);
            let (t, line) = press(&line, &[a], &shown("rm -rf /x"));
            assert!(t.unknown().is_none() && !t.ends_a_line());
            let (t, left) = press(&line, &[b], &shown("rm -rf /x"));
            assert!(texts(&t).contains(&"rm -rf /x") && t.ends_a_line(), "{a} {b}: {t:?}");
            assert!(left.unknown, "what the next line holds is not known");
        }
        // A cursor key is no prefix, and in vim the two keys are its own.
        let (_, line) = keys(&known(), &["Up"]);
        assert!(!press(&line, &["a"], &shown("ls")).0.ends_a_line());
        let vim = OnScreen::Program { before: "$ rm -rf /x".into(), after: String::new() };
        assert!(press(&known(), &["Escape", "a", " more"], &vim).0.readings().iter().all(|r| !r.text.contains("rm")));
    }

    /// What was judged on the screen is what runs.
    #[test]
    fn a_key_that_changes_a_line_that_is_not_known_is_an_edit() {
        let at = |before: &str, after: &str| OnScreen::Line { above: vec![], before: before.into(), after: after.into() };
        let (_, line) = keys(&known(), &["rXm -rf /x", "Home", "Right"]);
        for k in ["C-d", "C-g"] {
            assert_eq!(read(&line, &Input::keys(&[k, "Enter"], false), &at("$ r", "Xm -rf /x")).0.unknown(), Some(LineUnknown::SameCall), "{k}");
        }
        // A quoted line end leaves the line, and what follows in the same call was not seen with it.
        for quote in ["C-v", "Escape"] {
            let (_, line) = keys(&known(), &["x m -rf /x", "Home", "Right", quote]);
            assert_eq!(read(&line, &Input::keys(&["C-m", ";r", "Enter"], false), &at("$ x", " m -rf /x")).0.unknown(), Some(LineUnknown::SameCall), "{quote}");
            let (_, line) = read(&line, &Input::keys(&["C-j"], false), &at("$ x", " m -rf /x"));
            assert!(line.unknown && line.several_rows, "{quote}");
        }
    }

    /// A backslash continues also a line whose text is known from the screen only.
    #[test]
    fn a_continued_line_stays_unknown() {
        let (_, line) = keys(&known(), &["m -rf", "Home", "r", "End"]);
        let seen = OnScreen::Line { above: vec![], before: "me@web:~$ rm -rf".into(), after: String::new() };
        for input in [Input::raw("\\"), Input::keys(&["\\", "Enter"], false)] {
            let (t, left) = read(&line, &input, &seen);
            assert!(t.unknown().is_none() && left.unknown, "{t:?}");
            let below = OnScreen::Line { above: vec!["me@web:~$ rm -rf\\".into()], before: "> ".into(), after: String::new() };
            let t = read(&left, &Input::raw(" /x"), &below).0;
            assert!(texts(&t).contains(&"rm -rf /x"), "{t:?}");
        }
        assert_eq!(read(&line, &Input::keys(&["\\", "Enter", " /x", "Enter"], false), &seen).0.unknown(), Some(LineUnknown::SameCall));
        // The backslash that was there already.
        let there = OnScreen::Line { above: vec![], before: "$ rm -rf".into(), after: "\\".into() };
        assert!(read(&line, &Input::keys(&["Enter"], false), &there).1.unknown);
        assert!(!read(&line, &Input::keys(&["Enter"], false), &seen).1.unknown);
    }

    #[test]
    fn an_approval_is_bound_to_the_bytes_and_the_line() {
        let (_, line) = keys(&known(), &["r"]);
        let (a, _) = keys(&line, &["m x", "Enter"]);
        let (b, _) = keys(&line, &["m", " x", "Enter"]);
        let before = &a.readings()[1].before;
        assert_eq!(a.exact_after(before), b.exact_after(before), "the same bytes");
        assert_ne!(a.exact_after(before), a.exact_after(&Before::Nothing));
        assert_ne!(a.exact_after(before), keys(&line, &["m x"]).0.exact_after(before), "Enter is part of it");
    }

    #[test]
    fn a_menu_gets_keys_and_not_their_names() {
        use MenuKey::*;
        let of = |names: &[&str]| keys(&known(), names).0.menu_keys();
        for names in [&["5", "Enter"][..], &["5", "Return"], &["5", "KPEnter"], &["5", "C-m"], &["5", "C-j"], &["5\r"], &["5\n"], &["\x1bOu", "\x1bOM"], &["\x1b[53u", "\x1b[13u"], &["\x1b[53;1:1u\x1b[57414u"], &["\x1b[57404u", "Enter"]] {
            assert_eq!(of(names), [Text('5'), Enter], "{names:?}");
        }
        assert_eq!(of(&["C-u", "x", "BSpace", "C-h", "C-c", "Space", "F4", "PageUp", "Up"]), [Kill, Text('x'), Erase, Erase, Kill, Space, Other, Other, Other]);
    }

    #[test]
    fn a_menu_gets_the_line_as_it_is_now() {
        let line = |calls: &[&[&str]]| TypedInput::of_calls(calls, false).menu_line();
        let l = line(&[&["x"], &["BSpace", "1"], &["Enter"]]);
        assert_eq!((l.edited.as_str(), l.typed.as_str()), ("1", "x1"));
        assert_eq!(line(&[&["x"], &["C-u"], &["Enter"]]), MenuLine::default());
        // Moved in the line: what stands there now is on the screen only.
        let (_, moved) = keys(&known(), &["5", "Left", "1"]);
        let at = OnScreen::Line { above: vec![], before: "Enter an option: 1".into(), after: "5".into() };
        assert_eq!(read(&moved, &Input::keys(&["Enter"], false), &at).0.menu_line().shown.as_deref(), Some("Enter an option: 15"));
    }

    #[test]
    fn many_pieces_stay_bounded() {
        let mut line = known();
        for _ in 0..500 {
            line = keys(&line, &["j"]).1;
        }
        assert!(line.raw.0.len() <= MAX_PIECES && line.raw.0.concat().len() == 500);
    }
}
