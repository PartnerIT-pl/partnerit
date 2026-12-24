//! The line an agent types on a desktop: what `type` and `key` of the RDP, VNC and display tools put together, over several
//! calls, and the decision about it.
//!
//! Deliberate difference from the original: `rdp.sh` judged the text of one `type` call and knew three key combinations.
//! The window with the focus gets one stream of characters, whichever tool and however many calls they came from, so that
//! stream is what is judged here (as the SSH tools do for a terminal, `partnerit_term_proto::typed`):
//! - key names that type a character are text, Return ends the line;
//! - the pieces typed since the last Return are kept, and new input is judged alone and after every tail of them: where the
//!   focus was for the earlier pieces is not known, so a click does not make them go away;
//! - Backspace, Delete and the keys that move in a line are applied, also the control keys of a shell's line editor
//!   (`ctrl+a`, `ctrl+w`, ...), and the line is judged without them too, because the window may take them for something else;
//! - a line that ends with an odd number of its shell's continuation characters goes on after Return, and is judged joined and
//!   not joined, because the window may be another shell;
//! - a carriage return without a line feed is not a key: the clients send nothing for it, so it does not end the line here. A
//!   web page does get it ([`Strokes::of_page_text`]), and there it is judged both as the end of a line and as nothing;
//! - every other key that can change a line makes its text not known ([`effect`]): the history, a paste, a completion, a deletion
//!   by words, a move past the end of the text (a shell takes its own suggestion there), and text after a click, a move by words
//!   or a selection. So do an input that stopped on its way and a line too long to be kept. The end of such a line waits for the
//!   person ([`LINE_UNKNOWN`]);
//! - an approval covers the whole line as the person read it and only the Return that follows at once: anything else that
//!   reaches the session ends it. After a click the approved text is not judged again, but what is typed there makes the line
//!   one whose text is not known.
//!
//! When a Return waits although the text alone is harmless: after Up, Down, the page keys, a function key or another key that
//! brings text back (also on an empty line); after Right or End at the end of the text; after Tab or a click between two texts of one line, as when a form of a desktop
//! program is filled in; after a paste with the keyboard or with the right or middle button. Text and Return, the editing keys
//! above, the keys that switch or open windows, Escape before a word, and Tab or a click before the text ask nothing. Shift+Tab and
//! Ctrl+Space complete a command in PowerShell, so they count as Tab does. Tab on an
//! empty line moves the focus of a form far more often than it completes something, so it leaves the line empty here.
//!
//! The guard is against mistakes: it does not see what a program in the window makes of the text.

use crate::ctx::DesktopCtx;
use crate::guard::{self, Block};
use crate::keys::{KeyCombo, KeyName, Mod};
use partnerit_secrets::CommandShell;

/// Pieces judged separately; beyond that the oldest are joined.
const MAX_PIECES: usize = 32;
/// Strokes kept of one line; the oldest pieces go first.
const MAX_STROKES: usize = 4096;

/// The risk of a line that ends although its text is not known; the window has its name (`approvals.risk`).
pub const LINE_UNKNOWN: &str = "line-not-known";

/// One key as the window gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stroke {
    Text(char),
    /// Return, and the forms a terminal reads as one.
    Enter,
    /// A carriage return in the text for a page: Return in a terminal, nothing in some editors. The line is judged both ways,
    /// and it is kept until a Return that ends it everywhere.
    CarriageReturn,
    /// Any other key.
    Key(KeyCombo),
    /// A click that can move the cursor.
    Click,
    /// Something that put unknown text on the line, by its name for the person.
    Lost(&'static str),
    /// The text of the field was selected to be replaced (`clear` of the web tools). A form's field is empty then; a terminal in
    /// a page keeps its line. The line is judged both ways.
    Cleared,
}

/// The input of one call. A piece is where a window may have begun to read: a text, or one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Strokes(Vec<Vec<Stroke>>);

impl Strokes {
    /// The text of `type`.
    pub fn of_text(text: &str) -> Strokes {
        // The clients press Return for a line feed only and skip a carriage return.
        Strokes(vec![text.chars().filter(|c| *c != '\r').map(|c| if c == '\n' { Stroke::Enter } else { Stroke::Text(c) }).collect()])
    }

    /// The text of `tmux_web_type`: a page gets it unchanged, with its carriage returns.
    pub fn of_page_text(text: &str) -> Strokes {
        let one = |c| match c {
            '\n' => Stroke::Enter,
            '\r' => Stroke::CarriageReturn,
            c => Stroke::Text(c),
        };
        Strokes(vec![text.replace("\r\n", "\n").chars().map(one).collect()])
    }

    /// One key that types a character, whatever keyboard it is on.
    pub fn of_char(c: char) -> Strokes {
        Strokes(vec![vec![Stroke::Text(c)]])
    }

    /// The keys of `key`.
    pub fn of_keys(keys: &[KeyCombo]) -> Strokes {
        Strokes(keys.iter().map(|k| vec![stroke(k)]).collect())
    }

    fn iter(&self) -> impl Iterator<Item = &Stroke> {
        self.0.iter().flatten()
    }

    /// Whether anything of it is text or ends a line.
    fn writes(&self) -> bool {
        self.iter().any(|s| match s {
            Stroke::Key(k) => effect(k) == Effect::Submits,
            s => matches!(s, Stroke::Text(_) | Stroke::Enter | Stroke::CarriageReturn),
        })
    }

    /// Whether it only ends a line.
    fn only_ends(&self) -> bool {
        self.iter().all(|s| matches!(s, Stroke::Enter | Stroke::CarriageReturn))
    }

    /// The text of the call on its own.
    pub fn text(&self) -> String {
        read(self.iter(), Editing::Line, None)
    }
}

/// The character a key types on the US layout with Shift.
fn shifted(c: char) -> char {
    const PLAIN: &str = "`1234567890-=[]\\;',./";
    const SHIFT: &str = "~!@#$%^&*()_+{}|:\"<>?";
    match PLAIN.find(c) {
        Some(i) => SHIFT.as_bytes()[i].into(),
        None => c.to_ascii_uppercase(),
    }
}

fn stroke(k: &KeyCombo) -> Stroke {
    let shift = k.modifiers == [Mod::Shift];
    match k.key {
        KeyName::Char(c) if k.modifiers.is_empty() => Stroke::Text(c),
        KeyName::Char(c) if shift => Stroke::Text(shifted(c)),
        KeyName::Space if k.modifiers.is_empty() || shift => Stroke::Text(' '),
        KeyName::Tab if k.modifiers.is_empty() => Stroke::Text('\t'),
        KeyName::Enter if !k.modifiers.contains(&Mod::Alt) && !k.modifiers.contains(&Mod::Win) => Stroke::Enter,
        KeyName::Char('m' | 'j') if k.modifiers == [Mod::Ctrl] => Stroke::Enter,
        KeyName::Char('h') if k.modifiers == [Mod::Ctrl] => Stroke::Key(KeyCombo { modifiers: Vec::new(), key: KeyName::Backspace }),
        KeyName::Backspace | KeyName::Delete if shift => Stroke::Key(KeyCombo { modifiers: Vec::new(), key: k.key }),
        _ => Stroke::Key(k.clone()),
    }
}

/// Which keys a window takes for the editing of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Editing {
    /// As `Line`, and [`Stroke::Cleared`] empties the line.
    Field,
    /// The keys without a modifier and the control keys of a shell's line editor.
    Line,
    /// The keys without a modifier.
    Plain,
    None,
}

impl Editing {
    fn of_line(self) -> bool {
        matches!(self, Editing::Field | Editing::Line)
    }
}

/// The key without a modifier that does the same in a shell's line editor.
fn line_editor(k: &KeyCombo) -> Option<KeyName> {
    match k.key {
        KeyName::Char(c) if k.modifiers == [Mod::Ctrl] => Some(match c {
            'a' => KeyName::Home,
            'e' => KeyName::End,
            'b' => KeyName::Left,
            'f' => KeyName::Right,
            'd' => KeyName::Delete,
            _ => return None,
        }),
        _ => None,
    }
}

/// What a key does to a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// [`Reader`] applies it.
    Applied,
    /// The text stays, and so does the cursor.
    Nothing,
    /// Moves by words or selects: the text stays, but where more text goes is not known.
    Moves,
    /// Changes the text that is there; nothing on an empty line.
    Changes,
    /// Can put text on an empty line too.
    Brings,
    /// A shell's line editor takes it with the next key.
    Escape,
    /// Ends the line in some shells and keeps or brings a text.
    Submits,
}

/// The effect of a key that types nothing, in any window: what is a word, and which keys a program has, differs between them.
/// A key that is not listed can bring text.
fn effect(k: &KeyCombo) -> Effect {
    use Effect::*;
    use KeyName as K;
    let has = |m| k.modifiers.contains(&m);
    if has(Mod::Win) {
        // Opens or moves windows; `super+v` is the clipboard's history.
        return if matches!(k.key, K::Char('v') | K::Insert) { Brings } else { Nothing };
    }
    match (has(Mod::Ctrl), has(Mod::Alt), has(Mod::Shift), k.key) {
        (_, _, _, K::PrintScreen) => Nothing,
        (false, false, _, K::Esc) => Escape,
        (false, false, false, K::Backspace | K::Delete | K::Left | K::Right | K::Home | K::End) => Applied,
        (true, false, false, K::Char('a' | 'e' | 'b' | 'f' | 'd' | 'u' | 'k' | 'w')) => Applied,
        (true, false, false, K::Char('[')) => Escape,
        (true, false, false, K::Char('c' | 'l' | 'g' | '\\') | K::Insert | K::Tab | K::PageUp | K::PageDown | K::Esc) => Nothing,
        // Copy, new tabs and windows, the task manager.
        (true, false, true, K::Char('c' | 't' | 'n') | K::Esc | K::Tab) => Nothing,
        (true, true, _, K::Delete | K::Char('t')) => Nothing,
        (false, true, _, K::Tab | K::Esc | K::F(_)) => Nothing,
        (_, false, true, K::Left | K::Right | K::Up | K::Down | K::Home | K::End | K::PageUp | K::PageDown) => Moves,
        (true, false, false, K::Left | K::Right | K::Home | K::End) => Moves,
        (false, true, false, K::Left | K::Right) => Moves,
        (false, false, false, K::Insert) => Moves,
        (true, false, _, K::Backspace | K::Delete) | (false, true, _, K::Backspace | K::Delete) => Changes,
        // PowerShell completes with them (PSReadLine: TabCompletePrevious, MenuComplete).
        (false, false, true, K::Tab) | (true, false, false, K::Space) => Changes,
        // A completion, a transposition, a search forward: nothing without text before it. New windows and tabs, save, zoom.
        (true, false, false, K::Char('i' | 't' | 'n' | 's' | 'q' | ']' | '@' | '=' | '+' | '-' | '0'..='9')) => Changes,
        (true, false, _, K::Char('o')) | (_, true, _, K::Enter) => Submits,
        _ => Brings,
    }
}

/// A key that goes on to the right: at the end of the text a shell with suggestions puts its own text there.
fn goes_right(k: &KeyCombo) -> bool {
    let plain = k.modifiers.is_empty() || k.modifiers == [Mod::Ctrl] || k.modifiers == [Mod::Alt];
    plain && matches!(k.key, KeyName::Right | KeyName::End) || matches!(line_editor(k), Some(KeyName::Right | KeyName::End))
}

/// What is known about the line that some strokes left, and whether one of its ends came while its text was not known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Known {
    text: bool,
    /// Where more text goes is not known.
    moved: bool,
    unknown: bool,
    escape: bool,
    submitted_unknown: bool,
}

impl Known {
    /// `goes_on`: the line continues after this Return. `at_end`: the cursor is behind the last character.
    fn step(&mut self, s: &Stroke, goes_on: bool, at_end: bool) {
        let escape = std::mem::take(&mut self.escape);
        match s {
            // After Escape a line editor takes these for what the history holds. A letter it takes for a search there (`p`, `n`)
            // is the start of an ordinary word after a menu was closed, so it is text here.
            Stroke::Text(c) => {
                self.unknown |= self.text && (self.moved || escape || *c == '\t') || escape && matches!(c, '.' | '_' | '<' | '>' | '#' | '*' | '&' | '-' | '0'..='9');
                self.text |= *c != '\t';
            }
            Stroke::Enter => {
                self.submitted_unknown |= self.unknown;
                if !goes_on {
                    *self = Known { submitted_unknown: self.submitted_unknown, ..Known::default() };
                }
            }
            // Whether the line ended is not known, so what is known of it stays.
            Stroke::CarriageReturn => self.submitted_unknown |= self.unknown,
            Stroke::Click => self.moved |= self.text,
            Stroke::Lost(_) => self.unknown = true,
            Stroke::Cleared => {}
            // On an empty line only Right brings something: a character of the last command, in `cmd`.
            Stroke::Key(k) if goes_right(k) && if self.text { at_end || self.moved } else { k.modifiers.is_empty() && k.key == KeyName::Right } => self.unknown = true,
            Stroke::Key(k) => match effect(k) {
                Effect::Applied => {
                    let deletes = matches!(k.key, KeyName::Backspace | KeyName::Delete | KeyName::Char('d' | 'u' | 'k' | 'w'));
                    self.unknown |= self.text && (escape || self.moved && deletes);
                }
                Effect::Nothing => {}
                Effect::Moves => self.moved |= self.text,
                Effect::Changes => self.unknown |= self.text,
                Effect::Brings => self.unknown = true,
                // Twice completes a text; on an empty line the second one takes the first with it.
                Effect::Escape if escape => self.unknown |= self.text,
                Effect::Escape => self.escape = true,
                Effect::Submits => {
                    self.submitted_unknown |= self.unknown;
                    self.unknown = true;
                }
            },
        }
    }
}

/// The strokes for a person when the text alone does not say what is on the line: keys by name.
fn with_keys<'a>(strokes: impl Iterator<Item = &'a Stroke>) -> String {
    strokes
        .map(|s| match s {
            Stroke::Text(c) => c.to_string(),
            Stroke::Enter | Stroke::CarriageReturn => "\n".into(),
            Stroke::Key(k) => format!(" <{}> ", k.name()),
            Stroke::Click => " <click> ".into(),
            Stroke::Lost(what) => format!(" <{what}> "),
            Stroke::Cleared => " <cleared> ".into(),
        })
        .collect()
}

/// The characters that make a line go on after Return when an odd number of them ends it.
fn continuations(shells: &[CommandShell]) -> &'static [char] {
    match (shells.contains(&CommandShell::Posix), shells.contains(&CommandShell::PowerShell)) {
        (true, false) => &['\\'],
        // A desktop of Windows may show `cmd` as well.
        (false, _) => &['`', '^'],
        (true, true) => &['\\', '`', '^'],
    }
}

/// Reads strokes as one kind of window does.
struct Reader {
    editing: Editing,
    /// The continuation characters, when a line that ends with one is joined with the next. Empty: every Return ends the line,
    /// a carriage return too; else a carriage return is left out.
    joins: &'static [char],
    done: String,
    line: Vec<char>,
    at: usize,
}

impl Reader {
    fn new(editing: Editing, joins: Option<&'static [char]>) -> Reader {
        Reader { editing, joins: joins.unwrap_or_default(), done: String::new(), line: Vec::new(), at: 0 }
    }

    /// Whether the line goes on after a Return now.
    fn goes_on(&self) -> bool {
        self.line.last().is_some_and(|l| self.joins.contains(l) && self.line.iter().rev().take_while(|c| *c == l).count() % 2 == 1)
    }

    /// Applies a stroke, with the keys of `editing`.
    fn step(&mut self, s: &Stroke) {
        let goes_on = self.goes_on();
        let (line, at) = (&mut self.line, &mut self.at);
        match s {
            Stroke::Text(c) => {
                line.insert(*at, *c);
                *at += 1;
            }
            Stroke::Enter | Stroke::CarriageReturn if goes_on => {
                line.pop();
                *at = line.len();
            }
            Stroke::CarriageReturn if !self.joins.is_empty() => {}
            Stroke::Enter | Stroke::CarriageReturn => {
                self.done.extend(line.drain(..));
                self.done.push('\n');
                *at = 0;
            }
            // Deletes to the start of the line, to its end, or the word before the cursor.
            Stroke::Key(k) if self.editing.of_line() && k.modifiers == [Mod::Ctrl] && matches!(k.key, KeyName::Char('u' | 'k' | 'w')) => match k.key {
                KeyName::Char('k') => line.truncate(*at),
                key => {
                    let mut from = 0;
                    if key == KeyName::Char('w') {
                        from = *at;
                        while from > 0 && line[from - 1].is_whitespace() {
                            from -= 1;
                        }
                        while from > 0 && !line[from - 1].is_whitespace() {
                            from -= 1;
                        }
                    }
                    line.drain(from..*at);
                    *at = from;
                }
            },
            Stroke::Key(k) if self.editing != Editing::None => match line_editor(k).filter(|_| self.editing.of_line()).or(k.modifiers.is_empty().then_some(k.key)).unwrap_or(KeyName::Esc) {
                KeyName::Backspace if *at > 0 => {
                    *at -= 1;
                    line.remove(*at);
                }
                KeyName::Delete if *at < line.len() => {
                    line.remove(*at);
                }
                KeyName::Left => *at = at.saturating_sub(1),
                KeyName::Right => *at = (*at + 1).min(line.len()),
                KeyName::Home => *at = 0,
                KeyName::End => *at = line.len(),
                _ => {}
            },
            Stroke::Cleared if self.editing == Editing::Field => {
                line.clear();
                *at = 0;
            }
            Stroke::Key(_) | Stroke::Click | Stroke::Lost(_) | Stroke::Cleared => {}
        }
    }

    fn text(mut self) -> String {
        self.done.extend(self.line);
        self.done
    }
}

/// The text the strokes write, lines ended by `\n`, with the keys of `editing` applied; `joins`: see [`Reader::joins`].
fn read<'a>(strokes: impl Iterator<Item = &'a Stroke>, editing: Editing, joins: Option<&'static [char]>) -> String {
    let mut r = Reader::new(editing, joins);
    strokes.for_each(|s| r.step(s));
    r.text()
}

/// The ways a window can read the keys.
const EDITINGS: [Editing; 4] = [Editing::Line, Editing::Plain, Editing::None, Editing::Field];

/// The line's state across strokes: what is known of it, and whether it goes on after a Return in any reading.
struct Follow {
    readers: [Reader; 4],
    known: Known,
}

impl Follow {
    fn new(joins: &'static [char], cut: bool) -> Follow {
        Follow { readers: EDITINGS.map(|e| Reader::new(e, Some(joins))), known: Known { unknown: cut, text: cut, ..Known::default() } }
    }

    /// Whether the line goes on after the stroke.
    fn step(&mut self, s: &Stroke) -> bool {
        let goes_on = *s != Stroke::Enter || self.readers.iter().any(Reader::goes_on);
        let of_line = &self.readers[0];
        self.known.step(s, goes_on, of_line.at == of_line.line.len());
        for r in &mut self.readers {
            r.step(s);
            r.done.clear();
        }
        goes_on
    }
}

/// What an input tool is about to send, as the guard and the person see it.
pub struct Intent {
    sent: String,
    kind: Kind,
}

enum Kind {
    /// A click, a move: judged as it is.
    Plain(Judged),
    /// A click: as it is, and what it does to the line.
    Click(Judged, Stroke),
    Typed { strokes: Strokes, shown: String, keys: Option<Block>, shells: &'static [CommandShell], decide: fn(&str) -> Option<Block> },
}

impl Intent {
    pub fn plain(text: &str, block: Option<Block>) -> Intent {
        Intent { sent: text.to_string(), kind: Kind::Plain(Judged { block, text: text.to_string() }) }
    }

    /// A click, `text` as the tools write it: `<x> <y> <button> <label>`.
    pub fn click(text: &str, block: Option<Block>) -> Intent {
        // The right and the middle button paste in many terminals.
        let pastes = matches!(text.split(' ').nth(2), Some("r" | "right" | "m" | "middle"));
        let stroke = if pastes { Stroke::Lost("click with another button") } else { Stroke::Click };
        Intent { sent: text.to_string(), kind: Kind::Click(Judged { block, text: text.to_string() }, stroke) }
    }

    /// The text of `type`.
    pub fn text(text: &str, shells: &'static [CommandShell], decide: fn(&str) -> Option<Block>) -> Intent {
        Intent { sent: text.to_string(), kind: Kind::Typed { strokes: Strokes::of_text(text), shown: text.to_string(), keys: None, shells, decide } }
    }

    /// The keys of `key`, `names` as the agent gave them.
    pub fn keys(names: &[String], keys: &[KeyCombo], shells: &'static [CommandShell], decide: fn(&str) -> Option<Block>) -> Intent {
        Intent { sent: names.join(" "), kind: Kind::Typed { strokes: Strokes::of_keys(keys), shown: shown(keys), keys: guard::decide_keys(keys), shells, decide } }
    }

    /// What an approval is bound to besides the text the person read.
    pub fn sent(&self) -> &str {
        &self.sent
    }

    /// The guard's decision with the session as it is now.
    pub fn judge(&self, ctx: &DesktopCtx) -> Judged {
        match &self.kind {
            Kind::Plain(j) | Kind::Click(j, _) => j.clone(),
            Kind::Typed { strokes, shown, keys, shells, decide } => {
                let own = strokes.text();
                let mut j = ctx.line().judge(strokes, shells, decide);
                if j.text == own {
                    j.text = shown.clone();
                } else if keys.is_some() {
                    j.text = format!("{}\n{shown}", j.text);
                }
                if let (None, Some(b)) = (&j.block, keys) {
                    j.block = Some(b.clone());
                }
                j
            }
        }
    }

    /// The text in which a secret of the call is found: its own, or the line it completes.
    pub fn secret_text(&self, ctx: &DesktopCtx) -> String {
        match &self.kind {
            Kind::Plain(j) | Kind::Click(j, _) => j.text.clone(),
            Kind::Typed { strokes, shown, shells, .. } => {
                let whole = ctx.line().with(strokes, shells);
                if guard::secret_in(shown, shells).is_none() && guard::secret_in(&whole, shells).is_some() {
                    whole
                } else {
                    shown.clone()
                }
            }
        }
    }

    /// The input is being sent; `approved` is the text the person approved it as.
    pub fn sending(&self, ctx: &DesktopCtx, approved: Option<&str>) {
        match &self.kind {
            Kind::Typed { strokes, shells, .. } => ctx.line().sent(strokes, shells, approved.is_some()),
            Kind::Click(_, stroke) => ctx.line().happened(stroke.clone()),
            Kind::Plain(_) => {}
        }
    }

    /// As [`Intent::sending`], for a caller that sees whether all of it arrives: until [`Sending::done`] the input counts as
    /// interrupted, and then nobody knows how much of it is on the line.
    #[must_use = "without `done` the line is not known"]
    pub fn sending_all<'a>(&self, ctx: &'a DesktopCtx, approved: Option<&str>) -> Sending<'a> {
        self.sending(ctx, approved);
        Sending { ctx, typed: matches!(self.kind, Kind::Typed { .. }) }
    }
}

/// An input on its way ([`Intent::sending_all`]).
pub struct Sending<'a> {
    ctx: &'a DesktopCtx,
    typed: bool,
}

impl Sending<'_> {
    /// All of it was sent.
    pub fn done(mut self) {
        self.typed = false;
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        if self.typed {
            self.ctx.line().happened(Stroke::Lost("input interrupted"));
        }
    }
}

/// Keys for a person and the records: what they type as text, the others by name.
pub(crate) fn shown(keys: &[KeyCombo]) -> String {
    let mut out = String::new();
    let mut typing = false;
    for k in keys {
        let (text, types) = match stroke(k) {
            Stroke::Text(c) if c != '\t' => (c.to_string(), true),
            _ => (k.name(), false),
        };
        if !out.is_empty() && !(typing && types) {
            out.push(' ');
        }
        out.push_str(&text);
        typing = types;
    }
    out
}

/// What the guard says about one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub block: Option<Block>,
    /// What the person reads and the records keep: the text of the call, with what it continues when that is why it is held.
    pub text: String,
}

/// Stands for the beginning of a line that is not kept.
const CUT: &str = "<the beginning is not known> ";

/// What was typed since the last Return. One per session, whoever holds it.
#[derive(Debug, Clone, Default)]
pub struct DesktopLine {
    pieces: Vec<Vec<Stroke>>,
    /// The first pieces, which the person approved before a click: they are shown, but not judged again.
    settled: usize,
    /// The person approved the line as it is now.
    approved: bool,
    /// Its beginning is not kept.
    cut: bool,
}

impl DesktopLine {
    /// Judges `input` alone, then after more and more of what was typed before it. `decide`: the rules of the family;
    /// `shells`: whose secrets count for text that is nothing but one, and whose lines go on after which character.
    pub fn judge(&self, input: &Strokes, shells: &[CommandShell], decide: impl Fn(&str) -> Option<Block>) -> Judged {
        self.judge_text(input, shells, |t| guard::bare_secret(t, shells).or_else(|| decide(t)))
    }

    /// [`DesktopLine::judge`] by the given rules alone: a page says which field gets a text, so a secret alone is no reason to
    /// refuse it there.
    pub fn judge_text(&self, input: &Strokes, shells: &[CommandShell], decide: impl Fn(&str) -> Option<Block>) -> Judged {
        let own = input.text();
        if !input.writes() || self.approved && input.only_ends() {
            return Judged { block: None, text: own };
        }
        let joins = continuations(shells);
        let all: Vec<&Vec<Stroke>> = self.pieces.iter().chain(&input.0).collect();
        let strokes = || all.iter().copied().flatten();
        let mut follow = Follow::new(joins, self.cut);
        strokes().for_each(|s| {
            follow.step(s);
        });
        let known = follow.known;
        let earlier = self.pieces.len();
        // The person reads the whole line, also when the new text alone is what needs the approval: the start may name
        // another host or directory (`ssh db-01 `, `cd /srv && `).
        let shown = |editing| match () {
            () if known.unknown || known.submitted_unknown => format!("{}{}", if self.cut { CUT } else { "" }, with_keys(strokes())),
            () if earlier == 0 => own.clone(),
            () => read(strokes(), editing, None),
        };
        let mut seen: Vec<String> = Vec::new();
        for from in (earlier..all.len()).chain((self.settled..earlier).rev()) {
            for editing in EDITINGS {
                for joins in [None, Some(joins)] {
                    let text = read(all[from..].iter().copied().flatten(), editing, joins);
                    if text.trim().is_empty() || seen.contains(&text) {
                        continue;
                    }
                    match decide(&text) {
                        Some(Block::NeedsApproval { rule, mut risks }) => {
                            if known.unknown || known.submitted_unknown {
                                risks.push(LINE_UNKNOWN.into());
                            }
                            return Judged { block: Some(Block::NeedsApproval { rule, risks }), text: shown(editing) };
                        }
                        Some(block) => return Judged { block: Some(block), text: shown(editing) },
                        None => seen.push(text),
                    }
                }
            }
        }
        if known.submitted_unknown {
            return Judged { block: Some(Block::NeedsApproval { rule: None, risks: vec![LINE_UNKNOWN.into()] }), text: shown(Editing::None) };
        }
        Judged { block: None, text: shown(Editing::Line) }
    }

    /// The unfinished line with `input` after it.
    fn with(&self, input: &Strokes, shells: &[CommandShell]) -> String {
        read(self.pieces.iter().flatten().chain(input.iter()), Editing::Line, Some(continuations(shells)))
    }

    /// The unfinished line for the person: its text, with everything else that happened on it by name.
    pub fn described(&self) -> String {
        format!("{}{}", if self.cut { CUT } else { "" }, with_keys(self.pieces.iter().flatten()))
    }

    /// Whether text was typed on the line.
    pub fn has_text(&self) -> bool {
        self.cut || self.pieces.iter().flatten().any(|s| matches!(s, Stroke::Text(_)))
    }

    /// Whether nothing is known to be on the line.
    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty() && !self.cut
    }

    /// The person used the keyboard or the mouse in the session: text the agent left on the line is not known any more. An
    /// empty line stays one: what the person leaves on it is theirs, and to ask after every sign-in would teach to approve
    /// without reading.
    pub fn person_acted(&mut self) {
        if !self.is_empty() {
            self.happened(Stroke::Lost("input of the person"));
        }
    }

    /// Something other than typing reached the line. It ends an approval; what was approved stays shown, not judged.
    pub fn happened(&mut self, stroke: Stroke) {
        // The approved text is not judged again, because the next text goes where the click went. A cleared field may be a
        // terminal, which keeps it in front of the next text.
        if std::mem::take(&mut self.approved) && stroke != Stroke::Cleared {
            self.settled = self.pieces.len();
        }
        if matches!(stroke, Stroke::Lost(_)) || !self.pieces.is_empty() {
            self.pieces.push(vec![stroke]);
            self.bound();
        }
    }

    /// `input` is being sent. `approved`: the person approved it with the line it continues.
    pub fn sent(&mut self, input: &Strokes, shells: &[CommandShell], approved: bool) {
        let mut follow = Follow::new(continuations(shells), self.cut);
        self.pieces.iter().flatten().for_each(|s| {
            follow.step(s);
        });
        for piece in &input.0 {
            self.pieces.push(Vec::new());
            for s in piece {
                let goes_on = follow.step(s);
                if goes_on {
                    self.pieces.last_mut().expect("a piece").push(s.clone());
                } else {
                    (self.pieces, self.settled, self.cut) = (Vec::new(), 0, false);
                }
                if matches!(s, Stroke::Enter | Stroke::CarriageReturn) {
                    // What follows may be a line of its own.
                    self.pieces.push(Vec::new());
                }
            }
        }
        self.pieces.retain(|p| !p.is_empty());
        self.bound();
        // It covers the Return that follows, not a line that this input ended.
        self.approved = approved && input.writes() && !self.pieces.is_empty() && !matches!(self.pieces.last().and_then(|p| p.last()), Some(Stroke::Enter | Stroke::CarriageReturn));
    }

    /// A line of which nothing is kept.
    pub fn forgotten() -> DesktopLine {
        DesktopLine { cut: true, ..DesktopLine::default() }
    }

    /// Keeps the memory bounded. What is lost makes the line one whose text is not known.
    fn bound(&mut self) {
        let writes = |p: &Vec<Stroke>| p.iter().any(|s| matches!(s, Stroke::Text(_)));
        while self.pieces.len() > MAX_PIECES {
            // A window begins to read after a key or a click, so those places go last.
            let at = (1..self.pieces.len()).find(|i| matches!(self.pieces[i - 1].last(), Some(Stroke::Text(_))) || !writes(&self.pieces[*i]));
            self.cut |= at.is_none();
            let at = at.unwrap_or(1);
            let next = self.pieces.remove(at);
            self.pieces[at - 1].extend(next);
            self.settled = if self.settled > at { self.settled - 1 } else { self.settled.min(at - 1) };
        }
        let mut over = self.pieces.iter().map(Vec::len).sum::<usize>().saturating_sub(MAX_STROKES);
        self.cut |= over > 0;
        while over > 0 {
            let first = &mut self.pieces[0];
            if first.len() > over {
                first.drain(..over);
                break;
            }
            over -= first.len();
            self.pieces.remove(0);
            self.settled = self.settled.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{decide_typed_any, ANY_SHELL};
    use crate::keys::parse;

    fn keys(names: &[&str]) -> Strokes {
        Strokes::of_keys(&names.iter().map(|n| parse(n, |c| c.is_ascii_graphic()).unwrap()).collect::<Vec<_>>())
    }

    fn judge(line: &DesktopLine, input: &Strokes) -> Judged {
        line.judge(input, ANY_SHELL, decide_typed_any)
    }

    fn unknown() -> Option<Block> {
        Some(Block::NeedsApproval { rule: None, risks: vec![LINE_UNKNOWN.into()] })
    }

    /// Sends the inputs in turn and gives the text the first held one is held for.
    fn held(inputs: &[Strokes]) -> Option<String> {
        let mut line = DesktopLine::default();
        for i in inputs {
            let j = line.judge(i, ANY_SHELL, decide_typed_any);
            if j.block.is_some() {
                return Some(j.text);
            }
            line.sent(i, ANY_SHELL, false);
        }
        None
    }

    #[test]
    fn a_command_in_pieces_is_judged_as_one() {
        let t = Strokes::of_text;
        assert_eq!(held(&[t("Stop-Ser"), t("vice W3SVC\n")]).as_deref(), Some("Stop-Service W3SVC\n"));
        assert_eq!(held(&[t("rm "), t("-rf /srv/x\n")]).as_deref(), Some("rm -rf /srv/x\n"));
        assert!(held(&[t("rm "), t("-rf /srv/x")]).is_some(), "before the Return already");
        // Text that went to another window before.
        assert_eq!(held(&[t("notes"), t("Stop-Ser"), t("x\n")]), None);
        assert_eq!(held(&[t("notes "), t("Stop-Ser"), t("vice W3SVC\n")]).as_deref(), Some("notes Stop-Service W3SVC\n"));
        // Return ends the line.
        assert_eq!(held(&[t("rm \n"), t("-rf /srv/x\n")]), None);
        assert_eq!(held(&[t("rm "), keys(&["Return"]), t("-rf /srv/x\n")]), None);
        for harmless in [&[t("echo a"), t(" b\n")][..], &[t("ls"), keys(&["Return"])], &[keys(&["ctrl+c"]), keys(&["alt+Tab"]), t("hello")]] {
            assert_eq!(held(harmless), None);
        }
    }

    #[test]
    fn keys_that_type_are_text() {
        assert_eq!(held(&[keys(&["r", "m", "space", "-"]), Strokes::of_text("rf /srv/x\n")]).as_deref(), Some("rm -rf /srv/x\n"));
        assert_eq!(held(&[keys(&["r", "m", "space", "-", "r", "f", "space", "/", "s", "r", "v", "Return"])]).as_deref(), Some("rm -rf /srv\n"));
        assert_eq!(held(&[Strokes::of_text("rm "), keys(&["-", "r", "f", "space", "/", "s", "r", "v"]), keys(&["ctrl+m"])]).as_deref(), Some("rm -rf /srv"));
        assert_eq!(keys(&["shift+a", "shift+;", "shift+plus", "shift+7", "shift+space", "Tab"]).text(), "A:+& \t");
    }

    #[test]
    fn editing_keys_are_applied_and_ignored() {
        let t = Strokes::of_text;
        assert!(held(&[t("m -rf /srv/x"), keys(&["Home"]), t("r"), keys(&["Return"])]).is_some());
        assert!(held(&[t("rX"), keys(&["BackSpace"]), t("m -rf /srv/x\n")]).is_some());
        assert!(held(&[t("rm "), keys(&["Left", "ctrl+a"]), t("-rf /srv/x\n")]).is_some(), "a window that takes them for something else");
        assert_eq!(keys(&["a", "b", "Left", "Delete", "c", "End", "d"]).text(), "acd");
        // With a modifier, and the line editor's own keys.
        for (first, k, then) in [
            ("rX", &["shift+BackSpace"][..], "m -rf /srv/x\n"),
            ("Xm -rf /srv/x", &["Home", "shift+Delete", "r"], "\n"),
            ("m -rf /srv/x", &["ctrl+a"], "r\n"),
            ("m -rf /srv/x", &["ctrl+a", "r", "ctrl+e"], "\n"),
            ("rm foo", &["ctrl+w"], "-rf /srv/x\n"),
            ("Xm -rf /srv/x", &["ctrl+a", "ctrl+d", "r"], "\n"),
            // Bold in an editor, not a move.
            ("rX", &["ctrl+b", "BackSpace"], "m -rf /srv/x\n"),
        ] {
            assert!(held(&[t(first), keys(k), t(then)]).is_some_and(|h| h.contains("rm -rf /srv/x")), "{first} {k:?} {then}");
        }
        assert_eq!(keys(&["a", "b", "ctrl+u", "c", "ctrl+b", "d", "ctrl+k"]).text(), "d");
    }

    #[test]
    fn a_line_changed_in_an_unknown_way_waits_at_its_end() {
        let t = Strokes::of_text;
        assert_eq!(held(&[t("rX"), keys(&["shift+Left"]), t("m -rf /srv/x\n")]).as_deref(), Some("rX <shift+Left> m -rf /srv/x\n"));
        for k in ["shift+Home", "ctrl+shift+Left", "ctrl+Left", "ctrl+BackSpace", "alt+BackSpace", "ctrl+Delete"] {
            assert!(held(&[t("rX"), keys(&[k]), t("m -rf /srv/x"), keys(&["Return"])]).is_some(), "{k}");
        }
        // Not before the line ends, not when nothing was typed before or after it, not for the next line.
        for harmless in [
            &[t("hello"), keys(&["shift+Home"]), t("there")][..],
            &[keys(&["shift+Home"]), t("there\n")],
            &[t("hello"), keys(&["shift+Home", "ctrl+c"]), t("\n")],
            &[keys(&["Escape", "Escape"]), t("notepad\n")],
            &[keys(&["super+r"]), t("notepad\n")],
            &[keys(&["ctrl+t"]), t("example.test\n")],
            &[keys(&["Tab"]), t("hello\n")],
            &[t("hello\n"), keys(&["ctrl+Left"]), t("there\n")],
            &[t("hello"), keys(&["ctrl+a"]), t("there\n")],
        ] {
            assert_eq!(held(harmless), None, "{harmless:?}");
        }
        // Approved with its Return in a call of its own: asked about once.
        let mut line = DesktopLine::default();
        line.sent(&t("rX"), ANY_SHELL, false);
        line.sent(&keys(&["shift+Left"]), ANY_SHELL, false);
        let end = t("m -rf /srv/x");
        assert_eq!(judge(&line, &end).block, None);
        line.sent(&end, ANY_SHELL, false);
        assert_eq!(judge(&line, &keys(&["Return"])).block, unknown());
        line.sent(&keys(&["Return"]), ANY_SHELL, true);
        assert!(line.is_empty() && !line.approved);
    }

    /// Every key that can put text on a line or change it there makes the Return wait, also when nothing was typed before it.
    #[test]
    fn a_line_with_a_text_nobody_typed_waits_at_its_end() {
        let t = Strokes::of_text;
        for k in ["Up", "Down", "Page_Up", "ctrl+p", "ctrl+r", "ctrl+y", "ctrl+v", "ctrl+shift+v", "shift+Insert", "super+v", "ctrl+z", "alt+.", "alt+y", "F3", "ctrl+x"] {
            assert!(held(&[keys(&[k]), keys(&["Return"])]).is_some(), "{k}");
            assert!(held(&[keys(&[k, "Return"])]).is_some(), "{k} in one call");
            assert!(held(&[keys(&[k]), t("x\n")]).is_some(), "{k} and text");
        }
        for k in ["ctrl+t", "Tab", "shift+Tab", "ctrl+space", "alt+f", "alt+t", "ctrl+i", "ctrl+s"] {
            assert_eq!(held(&[t("mr"), keys(&[k]), t(" -rf /srv/x\n")]).as_deref().map(|h| h.starts_with("mr")), Some(true), "{k}");
        }
        assert!(held(&[t("ls"), keys(&["Escape"]), t("x\n")]).is_some());
        // Another key that ends a line, and it brings the next one.
        assert!(held(&[keys(&["Up", "ctrl+o"])]).is_some());
        assert!(held(&[keys(&["ctrl+o"]), keys(&["Return"])]).is_some());
        // It says so also when the text alone needs the approval.
        let mut line = DesktopLine::default();
        line.sent(&keys(&["Up"]), ANY_SHELL, false);
        let j = judge(&line, &t("rm -rf /srv/x"));
        let Some(Block::NeedsApproval { risks, .. }) = j.block else { panic!("{j:?}") };
        assert!(risks.contains(&LINE_UNKNOWN.to_string()) && j.text.contains("<Up>"), "{risks:?} {}", j.text);
        line.sent(&t("rm -rf /srv/x"), ANY_SHELL, true);
        assert_eq!(judge(&line, &t("\n")).block, None, "read with the line that is not known");
    }

    /// At the end of the text a shell takes its suggestion with the keys that go right; inside it they only move.
    #[test]
    fn a_suggestion_taken_at_the_end_makes_the_line_unknown() {
        let t = Strokes::of_text;
        for k in ["Right", "End", "ctrl+e", "ctrl+f", "ctrl+Right", "alt+Right"] {
            assert!(held(&[t("ls"), keys(&[k]), keys(&["Return"])]).is_some(), "{k}");
            assert_eq!(held(&[t("ls"), keys(&["Home", k]), keys(&["Return"])]), None, "{k} from the start");
        }
        assert!(held(&[t("ls"), keys(&["Left", "Right", "Right"]), t("\n")]).is_some());
        assert!(held(&[t("ls"), keys(&["ctrl+Left", "End"]), t("\n")]).is_some(), "where it was is not known");
        assert!(held(&[keys(&["Right", "Return"])]).is_some());
        assert!(held(&[t("ls"), keys(&["Escape", "Escape"]), t("\n")]).is_some());
        for harmless in [&["End", "Return"][..], &["ctrl+f", "a", "Return"], &["ctrl+Right", "Return"], &["Escape", "p", "Return"]] {
            assert_eq!(held(&[keys(harmless)]), None, "{harmless:?}");
        }
    }

    /// Where text goes after a click is not known; a click alone changes nothing, and another button pastes in a terminal.
    #[test]
    fn a_click_inside_a_line_makes_it_unknown() {
        let ctx = |n| DesktopCtx::new(crate::Transport::Vnc, n, "ai-test", None, "host.example.test");
        let text = |t: &str| Intent::text(t, ANY_SHELL, decide_typed_any);
        let click = |button: &str| Intent::click(&format!("10 10 {button} OK"), None);
        let c = ctx(11);
        text("m -rf /srv/x").sending(&c, None);
        click("left").sending(&c, None);
        assert_eq!(text("\n").judge(&c).block, None);
        text("r").sending(&c, None);
        let j = text("\n").judge(&c);
        assert_eq!((j.block, j.text.as_str()), (unknown(), "m -rf /srv/x <click> r\n"));
        text("\n").sending(&c, Some("read"));
        // Text and Return after a click, line by line, ask nothing.
        for _ in 0..3 {
            click("left").sending(&c, None);
            assert_eq!(text("web01\n").judge(&c).block, None);
            text("web01\n").sending(&c, None);
        }
        for b in ["right", "r", "middle", "m"] {
            let c = ctx(12);
            click(b).sending(&c, None);
            assert_eq!(text("\n").judge(&c).block, unknown(), "{b}");
        }
    }

    /// The approval ends with the line as it was read: any key, a click or the person's own input after it.
    #[test]
    fn an_approval_ends_when_the_line_changes() {
        let t = Strokes::of_text;
        for k in ["alt+BackSpace", "BackSpace", "Left", "ctrl+w", "Up", "ctrl+c"] {
            let mut line = DesktopLine::default();
            line.sent(&t("rm -rf /srv/x"), ANY_SHELL, true);
            line.sent(&keys(&[k]), ANY_SHELL, false);
            assert!(judge(&line, &keys(&["Return"])).block.is_some(), "{k}");
        }
        let mut line = DesktopLine::default();
        line.sent(&t("rm -rf /srv/x"), ANY_SHELL, true);
        line.person_acted();
        assert_eq!(judge(&line, &t("\n")).block, unknown());
        // The person's input on an empty line leaves nothing to ask about.
        let mut line = DesktopLine::default();
        line.person_acted();
        assert_eq!(judge(&line, &t("ls\n")).block, None);
        // An approved line that a Return did not end in every shell is judged again with its next line.
        let mut line = DesktopLine::default();
        line.sent(&t("rm -rf /srv/x \\\n"), ANY_SHELL, true);
        assert!(judge(&line, &t("/etc\n")).block.is_some());
    }

    /// The clients send nothing for a carriage return, so it does not end the line for the guard either.
    #[test]
    fn a_lone_carriage_return_is_no_return() {
        let t = Strokes::of_text;
        assert!(held(&[t("rm\r -rf /srv/x\n")]).is_some());
        assert!(held(&[t("rm\r"), t(" -rf /srv/x\n")]).is_some());
        assert_eq!(t("a\r\nb").text(), "a\nb");
    }

    /// PowerShell completes a command with these keys, so Return waits; on an empty line they only move in a form.
    #[test]
    fn a_completion_with_a_modifier_makes_the_line_unknown() {
        let t = Strokes::of_text;
        for k in ["Tab", "shift+Tab", "ctrl+space"] {
            assert!(held(&[t("Restart-Comp"), keys(&[k]), keys(&["Return"])]).is_some(), "{k}");
            assert_eq!(held(&[keys(&[k]), t("web01\n"), keys(&[k]), keys(&["Return"])]), None, "{k} on an empty line");
        }
    }

    /// A page gets a carriage return: it may end the line or be left out, also when the rest comes with a later call.
    #[test]
    fn a_carriage_return_for_a_page_is_judged_both_ways() {
        let t = Strokes::of_page_text;
        for ends in [&[t("echo a\rrm"), t(" -rf /srv/x\n")][..], &[t("echo a\r"), t("rm"), t(" -rf /srv/x\r")], &[t("echo a\rrm -rf /srv/x\r")], &[t("r\\\r"), t("m -rf /srv/x\n")]] {
            assert!(held(ends).is_some(), "{ends:?}");
        }
        for left_out in [&[t("rm\r"), t(" -rf /srv/x\n")][..], &[t("rm\r -rf /srv/x\n")]] {
            assert!(held(left_out).is_some(), "{left_out:?}");
        }
        assert!(held(&[keys(&["Up"]), t("\r")]).is_some());
        assert_eq!(held(&[t("ls\r"), t("cd /srv\r"), t("ls\n"), t("a\r\nb\r\n")]), None);
        assert_eq!(held(&[t("rm\r\n"), t(" -rf /srv/x\n")]), None, "a line feed ends the line everywhere");
        // The approval covers the Return that follows, not the line after one.
        let mut line = DesktopLine::default();
        line.sent(&t("rm -rf /srv/x"), ANY_SHELL, true);
        assert_eq!(judge(&line, &t("\r")).block, None);
        line.sent(&t("\r"), ANY_SHELL, false);
        assert!(!line.approved);
    }

    /// A Return after a continuation character does not end the line.
    #[test]
    fn a_continued_line_is_judged_as_one() {
        let t = Strokes::of_text;
        assert_eq!(held(&[t("r\\\nm -rf /srv/x\n")]).as_deref(), Some("r\\\nm -rf /srv/x\n"));
        assert_eq!(held(&[t("r\\\n"), t("m -rf /srv/x\n")]).as_deref(), Some("r\\\nm -rf /srv/x\n"));
        assert!(held(&[t("r\\"), keys(&["Return"]), t("m -rf /srv/x\n")]).is_some());
        assert!(held(&[t("Stop-Ser`\n"), t("vice W3SVC\n")]).is_some());
        // Two of them are one character, and the last part of a path is no reason to ask.
        assert_eq!(held(&[t("r\\\\\n"), t("m -rf /srv/x\n")]), None);
        assert_eq!(held(&[t("cd C:\\\n"), t("dir\n")]), None);
        // A window that ends the line there.
        assert!(held(&[t("cd C:\\\n"), t("rm "), t("-rf /srv/x\n")]).is_some());
        assert_eq!(DesktopLine::default().judge(&t("r\\\nm -rf /srv/x\n"), guard::POWERSHELL, guard::decide_powershell).block, None, "PowerShell does not join them");
    }

    /// The whole line is what the person reads, also when its new part alone needs the approval.
    #[test]
    fn a_held_line_is_shown_whole() {
        let t = Strokes::of_text;
        assert_eq!(held(&[t("cd /srv/prod && "), t("rm -rf *\n")]).as_deref(), Some("cd /srv/prod && rm -rf *\n"));
        assert_eq!(held(&[t("ssh db-01 "), keys(&["BackSpace", "space"]), t("rm -rf /srv/x\n")]).as_deref(), Some("ssh db-01 rm -rf /srv/x\n"));
        // A combination held for itself, with text in the same call.
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 13, "ai-test", None, "host.example.test");
        Intent::text("hello", ANY_SHELL, decide_typed_any).sending(&ctx, None);
        let names = ["a".to_string(), "alt+F4".to_string()];
        let combos: Vec<KeyCombo> = names.iter().map(|n| parse(n, |c| c.is_ascii_graphic()).unwrap()).collect();
        assert_eq!(Intent::keys(&names, &combos, ANY_SHELL, decide_typed_any).judge(&ctx).text, "helloa\na alt+F4");
    }

    /// A cleared field is empty or, in a terminal of a page, is not: both are judged.
    #[test]
    fn a_cleared_line_is_judged_with_and_without_its_text() {
        let t = Strokes::of_text;
        let after = |earlier: &str, then: &str, approved: bool| {
            let mut line = DesktopLine::default();
            line.sent(&t(earlier), ANY_SHELL, approved);
            line.happened(Stroke::Cleared);
            judge(&line, &t(then))
        };
        let j = after("rm", " -rf /srv/x", false);
        assert!(j.block.is_some());
        assert_eq!(after("web01", "web02\n", false).block, None, "a form's field");
        assert!(after("rm -rf /srv/x", "yz\n", true).block.is_some(), "not the line that was approved");
        assert!(after("x", "rm -rf /srv/x\n", false).block.is_some());
        let mut line = DesktopLine::default();
        line.happened(Stroke::Cleared);
        assert!(line.is_empty());
        assert_eq!(judge(&DesktopLine::forgotten(), &t("\n")).block, unknown());
    }

    /// An input that did not arrive whole leaves a line nobody knows.
    #[test]
    fn an_interrupted_input_makes_the_line_unknown() {
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 14, "ai-test", None, "host.example.test");
        let text = |t: &str| Intent::text(t, ANY_SHELL, decide_typed_any);
        text("ls\n").sending_all(&ctx, None).done();
        assert_eq!(text("ls\n").judge(&ctx).block, None);
        drop(text("rm \n").sending_all(&ctx, None));
        let j = text("-rf /srv/x\n").judge(&ctx);
        assert!(j.block.is_some() && j.text.contains("<input interrupted>"), "{}", j.text);
        // Not a click or a move.
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 15, "ai-test", None, "host.example.test");
        drop(Intent::click("1 1 left ", None).sending_all(&ctx, None));
        assert_eq!(text("ls\n").judge(&ctx).block, None);
    }

    #[test]
    fn a_click_ends_an_approved_line_only() {
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 3, "ai-test", None, "host.example.test");
        let text = |t: &str| Intent::text(t, ANY_SHELL, decide_typed_any);
        let service = text("Restart-Service W3SVC");
        let j = service.judge(&ctx);
        assert!(j.block.is_some());
        service.sending(&ctx, Some(&j.text));
        assert!(text("report.txt").judge(&ctx).block.is_some(), "the same line");
        Intent::click("10 10 left ", None).sending(&ctx, None);
        assert_eq!(text("report.txt").judge(&ctx).block, None);
        // Pieces nobody approved stay: the click may have gone to the same field.
        text("Stop-Ser").sending(&ctx, None);
        Intent::click("10 10 left ", None).sending(&ctx, None);
        assert!(text("vice W3SVC\n").judge(&ctx).text.ends_with("Stop-Ser <click> vice W3SVC\n"));
        assert!(text("vice W3SVC\n").judge(&ctx).block.is_some());
    }

    #[test]
    fn what_the_person_reads() {
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 1, "ai-test", None, "host.example.test");
        let key = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let combos: Vec<KeyCombo> = names.iter().map(|n| parse(n, |c| c.is_ascii_graphic()).unwrap()).collect();
            Intent::keys(&names, &combos, ANY_SHELL, decide_typed_any)
        };
        let text = |t: &str| Intent::text(t, ANY_SHELL, decide_typed_any);
        assert_eq!(key(&["control+alt+del"]).judge(&ctx).text, "ctrl+alt+Delete");
        assert_eq!(key(&["r", "m", "space", "-", "r", "f", "space", "x", "Return"]).judge(&ctx).text, "rm -rf x Return");
        let first = text("rm ");
        assert_eq!(first.judge(&ctx).block, None);
        first.sending(&ctx, None);
        let j = text("-rf /srv/x\n").judge(&ctx);
        assert!(j.block.is_some());
        assert_eq!(j.text, "rm -rf /srv/x\n", "the whole line, not only its end");
        assert_eq!(key(&["f", "alt+F4"]).judge(&ctx).text, "rm f\nf alt+F4", "the line it is typed on, then the call");
        // A secret in two parts.
        let token = ["gh", "p_", &"FaKeVnC0TeSt".repeat(3)].concat();
        let ctx = DesktopCtx::new(crate::Transport::Vnc, 2, "ai-test", None, "host.example.test");
        let (a, b) = token.split_at(12);
        text(a).sending(&ctx, None);
        assert_eq!(text(b).secret_text(&ctx), token);
        assert!(matches!(text(b).judge(&ctx).block, Some(Block::Secret(_))));
    }

    #[test]
    fn an_approved_line_is_not_asked_about_again() {
        let mut line = DesktopLine::default();
        let first = Strokes::of_text("rm -rf /srv/x");
        let j = line.judge(&first, ANY_SHELL, decide_typed_any);
        assert!(j.block.is_some());
        line.sent(&first, ANY_SHELL, true);
        assert_eq!(line.judge(&keys(&["Return"]), ANY_SHELL, decide_typed_any).block, None);
        // More of it is another line.
        assert!(line.judge(&Strokes::of_text(" /etc\n"), ANY_SHELL, decide_typed_any).block.is_some());
        line.sent(&keys(&["Return"]), ANY_SHELL, false);
        assert_eq!(line.judge(&Strokes::of_text("ls\n"), ANY_SHELL, decide_typed_any).block, None);
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let t = Strokes::of_text;
        let mut line = DesktopLine::default();
        for _ in 0..500 {
            line.sent(&t(&"x".repeat(50)), ANY_SHELL, false);
        }
        assert!(line.pieces.len() <= MAX_PIECES && line.pieces.iter().map(Vec::len).sum::<usize>() <= MAX_STROKES);
        line.sent(&t(&"x".repeat(3 * MAX_STROKES)), ANY_SHELL, false);
        assert!(line.pieces.iter().map(Vec::len).sum::<usize>() <= MAX_STROKES);
        assert_eq!(judge(&line, &t("\n")).block, unknown());
        line.sent(&t("\n"), ANY_SHELL, false);
        assert!(line.is_empty());
        for _ in 0..500 {
            line.happened(Stroke::Click);
            line.sent(&keys(&["ctrl+c"]), ANY_SHELL, false);
        }
        assert!(line.pieces.len() <= MAX_PIECES);
    }

    /// A beginning that is not kept makes the line unknown, and typing key by key keeps the places where a window may begin.
    #[test]
    fn a_line_with_a_lost_beginning_waits() {
        let t = Strokes::of_text;
        assert!(held(&[t("rm"), t(&" ".repeat(MAX_STROKES + 1)), t("-rf /srv/x\n")]).is_some());
        assert_eq!(held(&[t(&"x".repeat(MAX_STROKES)), t("\n"), t("ls\n")]), None);
        let mut inputs = vec![t("notes"), keys(&["alt+Tab"]), t("r"), t("m"), t(" ")];
        inputs.extend("-rf /srv/a-directory-with-a-long-name/x".chars().map(|c| t(&c.to_string())));
        inputs.push(t("\n"));
        assert!(held(&inputs).is_some());
        // Too many places: not known.
        let mut inputs = Vec::new();
        for _ in 0..=MAX_PIECES {
            inputs.extend([t("a"), keys(&["ctrl+c"])]);
        }
        inputs.push(t("\n"));
        assert!(held(&inputs).is_some());
    }
}
