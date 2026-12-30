//! Answers to a menu that a program shows in the terminal: which entry a typed `5` or an Enter on the highlighted one selects, and
//! whether that entry is risky. For the SSH sessions and the consoles of devices.
//!
//! Appliances (firewalls, storage, consoles) log in to a menu whose entries reset, reboot or halt the machine. For the guard's
//! patterns `5` is harmless text, and the original typed it without a question. Deliberate difference (job-8wgj): the entry's
//! words are read from the screen, and an answer that selects a risky one is held for the person's approval, with those words
//! in the hold. The judgement is by words, for any menu; no product's menu is known by name.
//!
//! # What an answer is
//!
//! It is read from the keys that the terminal gets ([`TypedInput::menu_keys`]), never from how they were written: `Return`, `C-m`,
//! the Enter of the keypad and a line end inside a text are one key. A program reads them in one of two ways, and both are judged:
//!
//! - **By lines.** The line at each Enter and at the end of the call, with Backspace and `C-u` applied, also after what earlier calls
//!   left on it. The same is read as a device does that ignores Backspace, and in pieces between other keys; what comes out only
//!   that way is held for a risky entry that can be read, not for one that cannot.
//! - **By one key.** In a menu whose keys are all single characters `5` acts before the `y` behind it arrives, so each character of a
//!   short answer is judged by itself. The menu has to stand at the bottom of the screen: a longer answer, or one to a question
//!   further below, is text (an address typed into a form that a menu opened).
//!
//! # The highlighted entry
//!
//! Enter, and Space where it is a key of its own, take the entry that is highlighted ([`ScreenView::highlights`]). Highlights are
//! everywhere: a pager's search hit, the bars of an editor, the header of a table, the selected file of a file manager. A
//! highlight is a menu's selection only in one of two places. Both rules were made from what real programs draw
//! (`test-support/screens`), and a wrong hold costs a person's attention, so what is not certain is no menu.
//!
//! 1. **In a frame** that closes around it: a line left and right of it, with a corner at both ends of each (`dialog`, `whiptail`,
//!    `nmtui`, GRUB, a menu of mc). The panels of mc fail this: the line right of a file name separates two columns and ends in the
//!    panel's border. The focused button decides the direction: with `Cancel` highlighted Enter leaves the box, whatever entry is
//!    still marked. A `Yes` or `OK` beside a second button is judged by the words of the box (`Reboot the system now?`); the only
//!    button of a message is a notice, and passes.
//! 2. **In a list without a frame**: rows below each other that begin in the same column, the whole entry highlighted, and either
//!    the cursor hidden, as programs with a list of their own do, or the entries numbered. An editor and a pager keep the
//!    cursor visible; that is what tells vim's marked line from a list.
//!
//! In both, a row that looks like a file (`reset.sh`, `update/`, rights) or a row of a table (more than two parts) is no entry, and
//! nothing is a menu while the last row is a pager's.
//!
//! Keys that move the selection in front of Enter in the same call (`["Down", "Enter"]`): nobody has seen what Enter will take. Such
//! a call is held when one of the entries on the screen is risky. That is rare, because the tools say to press one key at a
//! time and to look. The same holds for Enter in a call of its own while the screen has not changed since the keys before it
//! ([`TypedInput::earlier_unseen`]): over a slow link two calls sent together are one. A harmless number excuses the highlight only
//! when the call is that number and at most one Enter behind it. When the menu is recognisable but nothing in it is highlighted (a terminal without colours), nothing is
//! held: there every Enter would be.
//!
//! # What it does not see
//!
//! - A menu that has left the screen (a typed number's hold then says that the words could not be read).
//! - Entries whose words say nothing of what they do, and the text of a message box with one button.
//! - A selection shown by a pointer or by the text's colour alone (`❯ Reboot`), a list without a frame and numbers whose program
//!   leaves the cursor visible, and a menu's own keys for an entry (a letter, `Right`, F-keys).
//! - Entries below or above the part of a long list that is on the screen, for keys that move there in the same call.
//! - An answer that a program reads out of a longer text (`5x`, `1,5`), or as a number written with other digits than ASCII's.
//! - The effect of an earlier key that takes longer than some seconds to come, or that something else on the screen, a clock, seems
//!   to show.
//!
//! It also takes some lists for a menu that are none: a framed list of commits with `restart` in one of them. The guard is against
//! mistakes.

use partnerit_audit::{HeldMenu, MenuChoice, MenuUnread};
use partnerit_classify::guard::label_guard;
use partnerit_term_proto::{Highlight, MenuKey, ScreenView, TypedInput};
use regex::Regex;
use std::sync::LazyLock;

/// Words of an entry that changes, stops or cuts off something. Beside the rule for the buttons of a graphical interface.
/// `enable` too: a menu names a switch by what it does next, or by both (`Enable/Disable`).
static RISKY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(re-?set|re-?boot|re-?root|re-?start|re-?load|halt|shut ?down|power ?(off|down|cycle)|factory|defaults?|delete|remove|erase|wipe|purge|clear|destroy|",
        r"(re-?)?format|re-?install|install|uninstall|disable|enable|stop|kill|restore|roll ?back|revert|recover|update|upgrade|downgrade|single[ -]user|",
        r"usuń|usuwanie|skasuj|wyczyść|zresetuj|przywróć|przywracanie|uruchom ponownie|wyłącz|włącz|zatrzymaj|zamknij system|zaktualizuj|aktualizacja|sformatuj)\b",
        r"|\b(assign|set|change|configure|edit)\b.*\b(interfaces?|ip|address|network|password|vlans?)\b"
    ))
    .expect("risky entries")
});

/// The start of an entry: `5) `, `5. `, `[5] `, `(5) `, `5 - `, `5: `, `Y/y: `.
static HEAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^\s*[│|]?\s*|\s{2,}|[│|]\s*)[\[(]?([0-9]{1,3}|[A-Za-z](?:/[A-Za-z])?)(?:[\])][.:]?|[.:]| -)\s+").expect("menu entries"));

/// The last line of a menu asks for a choice.
static ASKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(options?|choice|choose|selection|select|menu|item|wybierz|wybór|opcj[aęi]|pozycj[aęi])\b[^$#%]*[:>?\])]\s*$").expect("menu questions"));

/// The entry taken by Enter alone: `Choice [5]: `.
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\[(](?:default[ :=]*)?([0-9]{1,3}|[A-Za-z])[\])]\s*[:>?]?\s*$").expect("default entry"));

/// What an answer selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// Its words are on the screen.
    pub read: bool,
    /// For the person and the agent: `menu entry 5: Reboot system`.
    pub says: String,
    how: MenuChoice,
    key: Option<String>,
    words: Option<String>,
    question: Option<String>,
    unread: Option<MenuUnread>,
    /// From 1.
    row: Option<usize>,
}

impl Selected {
    fn new(how: MenuChoice, read: bool, says: String) -> Selected {
        Selected { read, says, how, key: None, words: None, question: None, unread: None, row: None }
    }

    /// An entry on a row that the caller of the tool may not see: what is told about it says nothing of its words.
    fn hidden(how: MenuChoice, key: Option<String>, row: Option<usize>, says: String) -> Selected {
        Selected { key, row, unread: Some(MenuUnread::Hidden), ..Selected::new(how, false, says) }
    }

    /// For the hold, the window and the records.
    pub fn held(&self, redact: impl Fn(&str) -> String) -> HeldMenu {
        let says = redact(&self.says);
        // A secret may be recognised by the text around it, which a part alone does not have: a part tells no more than the sentence.
        let part = |t: &Option<String>| t.as_deref().map(|t| Some(redact(t)).filter(|t| says.contains(t.as_str())).unwrap_or_else(|| "[REDACTED]".into()));
        HeldMenu { how: self.how, key: self.key.clone(), words: part(&self.words), question: part(&self.question), unread: self.unread, row: self.row, says }
    }
}

/// An entry of a menu with keys.
struct Keyed {
    line: usize,
    key: String,
    words: String,
}

/// The entries of the menus on `lines`, top to bottom.
fn entries(lines: &[String]) -> Vec<Keyed> {
    let mut out = Vec::new();
    for (line, l) in lines.iter().enumerate() {
        let heads: Vec<_> = HEAD.captures_iter(l).filter_map(|c| Some((c.get(0)?, c.get(2)?.as_str().to_string()))).collect();
        for (i, (head, key)) in heads.iter().enumerate() {
            let end = heads.get(i + 1).map_or(l.len(), |(next, _)| next.start());
            let words = l[head.end()..end].trim_matches(|c: char| c.is_whitespace() || matches!(c, '│' | '|'));
            if !words.is_empty() {
                out.push(Keyed { line, key: key.clone(), words: words.to_string() });
            }
        }
    }
    out
}

/// Whether `lines` show the entries of a menu with keys: two or more with different ones.
pub fn has_entries(lines: &[String]) -> bool {
    let all = entries(lines);
    all.iter().any(|e| e.key != all[0].key)
}

/// The key as menus compare it: without zeros in front and without the signs around it. A shell's `read` takes the backslashes out.
fn key_of(answer: &str) -> Option<String> {
    let a = answer.replace('\\', "");
    let a = a.trim().trim_end_matches([')', '.']);
    if a.len() == 1 && a.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Some(a.to_string());
    }
    let a = a.strip_prefix('+').unwrap_or(a);
    let number = a.trim_start_matches('0');
    (!a.is_empty() && number.len() <= 3 && a.bytes().all(|b| b.is_ascii_digit())).then(|| if number.is_empty() { "0".into() } else { number.to_string() })
}

fn is_key(entry: &str, key: &str) -> bool {
    entry == key || entry.split('/').any(|k| k.eq_ignore_ascii_case(key))
}

/// `Listing format`: a form and not a deed.
static A_FORM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(listing|list|date|time|output|display|view|file|number|log|report|export) formats?\b").expect("forms"));

fn risky(words: &str) -> bool {
    let words = A_FORM.replace_all(words, "");
    RISKY.is_match(&words) || label_guard(&words, false).is_err()
}

/// What a typed answer selects in a menu whose entries have keys.
enum Typed {
    Risky(Selected),
    /// An entry whose words are harmless.
    Harmless,
    Nothing,
}

/// What a call answers.
#[derive(Default)]
struct Answers {
    lines: Vec<Line>,
    /// The characters of each line, whatever other keys stand between them, for a menu that acts on one key.
    pressed: Vec<String>,
}

/// One way to read a line.
#[derive(PartialEq, Eq)]
struct Line {
    text: String,
    /// Any program that reads lines gets it.
    sure: bool,
}

impl Answers {
    fn of(typed: &TypedInput) -> Answers {
        let (keys, before) = (typed.menu_keys(), typed.menu_line());
        let mut out = Answers::default();
        // This call alone: a menu that acts on one key has taken the earlier ones.
        out.read(&keys, "", true);
        out.read(&keys, &before.edited, true);
        out.read(&keys, "", false);
        out.read(&keys, &before.typed, false);
        // The line as other keys, or the person, have left it: the question and the answer behind it.
        if let Some((_, answer)) = before.shown.as_deref().and_then(|l| l.trim_end().rsplit_once([':', '>', '?', ')', ']'])) {
            if !answer.trim().is_empty() {
                out.add(answer, false);
            }
        }
        let mut line = String::new();
        for k in keys {
            match k {
                MenuKey::Text(c) => line.push(c),
                MenuKey::Space => line.push(' '),
                MenuKey::Enter => out.pressed.push(std::mem::take(&mut line)),
                _ => {}
            }
        }
        out.pressed.push(line);
        out
    }

    fn add(&mut self, text: &str, sure: bool) {
        match self.lines.iter_mut().find(|l| l.text == text) {
            Some(l) => l.sure |= sure,
            None => self.lines.push(Line { text: text.to_string(), sure }),
        }
    }

    /// The lines of `keys`, the first one behind `before`. `edits`: Backspace works.
    fn read(&mut self, keys: &[MenuKey], before: &str, edits: bool) {
        // The whole line, and the piece of it since the last key that is no text: such a key may have ended an answer.
        let (mut line, mut piece, mut pieces) = (before.to_string(), before.to_string(), false);
        for k in keys {
            match k {
                MenuKey::Text(_) | MenuKey::Space => {
                    let c = if let MenuKey::Text(c) = k { *c } else { ' ' };
                    line.push(c);
                    piece.push(c);
                }
                MenuKey::Erase if edits => {
                    line.pop();
                    piece.pop();
                }
                MenuKey::Erase => {}
                MenuKey::Kill => (line, piece, pieces) = Default::default(),
                MenuKey::Other => {
                    if !piece.trim().is_empty() {
                        self.add(&piece, false);
                    }
                    piece.clear();
                    pieces = true;
                }
                MenuKey::Enter => {
                    self.add(&line, edits && !pieces);
                    if pieces {
                        self.add(&piece, false);
                    }
                    // A backslash continues the line for a shell's `read`.
                    let more = line.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1;
                    line = if more { line[..line.len() - 1].to_string() } else { String::new() };
                    (piece, pieces) = (line.clone(), false);
                }
            }
        }
        // Without a line end the text itself is the answer of a menu that acts on one key.
        for (text, sure) in [(line, edits && !pieces), (piece, false)] {
            if !text.trim().is_empty() {
                self.add(&text, sure);
            }
        }
    }
}

/// The longest answer whose characters are judged one by one, when not all of them are keys of the menu.
const SHORT: usize = 4;

/// The keys that `pressed` may be for a menu that acts on one key, when the lowest menu on the screen can be one.
fn single_keys(all: &[Keyed], lines: &[String], full_screen: bool, pressed: &[String]) -> Vec<String> {
    let Some(last) = all.last() else { return Vec::new() };
    // The entries of the lowest menu stand below each other, with a blank line between them at most.
    let mut top = last.line;
    let menu: Vec<&Keyed> = all.iter().rev().take_while(|e| top - e.line <= 2 && { top = e.line; true }).collect();
    let single = menu.iter().all(|e| e.key.split('/').all(|k| k.len() == 1)) && menu.iter().any(|e| e.key != last.key);
    // A page is drawn anew when it changes; on lines what was asked since stands below the menu.
    let below = lines[last.line + 1..].iter().filter(|l| !l.trim().is_empty()).count();
    if !single || !full_screen && below > 1 {
        return Vec::new();
    }
    let is_one = |c: char| menu.iter().any(|e| is_key(&e.key, c.encode_utf8(&mut [0; 4])));
    let mut out = Vec::new();
    for p in pressed {
        let typed: Vec<char> = p.chars().filter(|c| !c.is_whitespace()).collect();
        let whole = typed.len() == p.trim().chars().count();
        if typed.len() > SHORT && !typed.iter().all(|c| is_one(*c)) {
            continue;
        }
        // Behind a character that is no key of the menu a letter belongs to a word; a number may still be a key.
        let words = typed.iter().position(|c| !is_one(*c)).unwrap_or(typed.len());
        out.extend(typed.iter().enumerate().filter(|(i, c)| *i < words || whole && c.is_ascii_digit()).map(|(_, c)| c.to_string()));
    }
    out
}

/// The risky entry that one of `answers` selects in the menu on `lines` (the visible screen; the terminal is not at a shell
/// prompt), or the first one whose words are not there although the last line asks for a choice.
///
/// `full_screen`: a full-screen program drew the lines. Its letters are commands of its own (`d` in a pager), whatever list the
/// text it shows has, so only numbers are judged there; and one by one only in a program that hides the cursor, as menus do
/// (`5j` in an editor moves five lines).
fn typed_entry(lines: &[String], answers: &Answers, full_screen: bool, cursor_visible: bool) -> Typed {
    let all = entries(lines);
    let menu = all.len() >= 2;
    let last = lines.iter().rev().find(|l| !l.trim().is_empty()).map(String::as_str).unwrap_or_default();
    let asks = ASKS.is_match(last);
    let (mut unread, mut harmless) = (None, false);
    let singles = if full_screen && cursor_visible { Vec::new() } else { single_keys(&all, lines, full_screen, &answers.pressed) };
    let number = |a: &str| !full_screen || a.trim().starts_with(|c: char| c.is_ascii_digit() || matches!(c, '+' | '\\'));
    let of_lines = answers.lines.iter().map(|l| (l.text.as_str(), l.sure));
    for (a, sure) in of_lines.chain(singles.iter().map(|k| (k.as_str(), false))).filter(|(a, _)| number(a)) {
        let default = a.trim().is_empty().then(|| DEFAULT.captures(last).map(|c| c[1].to_string())).flatten();
        let Some(key) = default.or_else(|| key_of(a)) else { continue };
        // The exact letter first: `S` and `s` may be two entries. The lowest one: an earlier menu may still be on the screen.
        let of = |same: &dyn Fn(&str) -> bool| all.iter().rev().find(|e| same(&e.key)).filter(|_| menu);
        match of(&|k| k == key).or_else(|| of(&|k| is_key(k, &key))) {
            Some(Keyed { words, line, .. }) if risky(words) => {
                let says = format!("menu entry {key}: {words}");
                return Typed::Risky(Selected { words: Some(words.clone()), row: Some(line + 1), key: Some(key), ..Selected::new(MenuChoice::Typed, true, says) });
            }
            Some(_) => harmless = true,
            None if sure && asks && !matches!(key.as_str(), "y" | "Y" | "n" | "N" | "q" | "Q") => {
                let says = format!("menu entry {key}: its words could not be read from the screen, so it is not known what it does");
                unread.get_or_insert(Selected { unread: Some(MenuUnread::NotOnScreen), key: Some(key), ..Selected::new(MenuChoice::Typed, false, says) });
            }
            None => {}
        }
    }
    match unread {
        Some(s) => Typed::Risky(s),
        None if harmless => Typed::Harmless,
        None => Typed::Nothing,
    }
}

/// What the guard knows of a screen that may show a menu.
pub struct Screen {
    /// The lines on which a menu with numbers may stand: the ones the caller of the tool may see.
    pub lines: Vec<String>,
    /// The whole screen, with its highlights. A row the caller may not see is `hidden`: its words are not told.
    pub view: ScreenView,
}

/// What `typed` selects.
pub fn selects(screen: &Screen, typed: &TypedInput) -> Option<Selected> {
    let (answers, keys, v) = (Answers::of(typed), typed.menu_keys(), &screen.view);
    let by_highlight = || highlighted(v, &keys, typed.earlier_unseen());
    match typed_entry(&screen.lines, &answers, v.full_screen, v.cursor_visible) {
        // The row is told only of an entry whose words are not. The question may be all that the caller sees of a menu.
        Typed::Risky(s) => Some(match hidden_entry(v, &answers).filter(|h| !s.read && h.unread == Some(MenuUnread::Hidden) && h.key == s.key) {
            Some(hidden) => Selected { says: s.says, ..hidden },
            None => Selected { row: None, ..s },
        }),
        // Only the one answer: an Enter before or after it takes what is highlighted.
        Typed::Harmless if one_answer(&keys) => None,
        Typed::Harmless => by_highlight(),
        Typed::Nothing => hidden_entry(v, &answers).or_else(by_highlight),
    }
}

/// Whether `keys` are one typed answer with at most the Enter that ends it.
fn one_answer(keys: &[MenuKey]) -> bool {
    let typed = keys.strip_suffix(&[MenuKey::Enter]).unwrap_or(keys);
    typed.iter().all(|k| matches!(k, MenuKey::Text(_) | MenuKey::Space | MenuKey::Erase | MenuKey::Kill))
}

/// An answer to a menu whose rows the caller of the tool may not see. The person can.
fn hidden_entry(v: &ScreenView, answers: &Answers) -> Option<Selected> {
    if !v.screen.iter().any(|r| r.hidden) {
        return None;
    }
    match typed_entry(&v.screen.iter().map(|r| r.text.clone()).collect::<Vec<_>>(), answers, v.full_screen, v.cursor_visible) {
        Typed::Risky(s) if s.read => Some(Selected::hidden(s.how, s.key, s.row, "an entry of a menu that this conversation may not see (it is older than its access to the session); the entry's words are risky: read them in the terminal".into())),
        Typed::Risky(s) => Some(s),
        _ => None,
    }
}

// The highlighted entry

/// The last row of a pager.
static PAGER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(:|.*\(END\)|.*-+ ?\(?more\b.*|lines \d+.*|Manual page .*|.*press h for help.*)\s*$").expect("pagers"));

/// The name of a file or a directory, or rights as `ls -l` writes them.
static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[*@/~|]?[\w.+-]+(\.[A-Za-z]\w{0,4}|/)$|^[/~]\S*$|^[*@]?\.\w|(^|\s)[-dlbcps]([-r][-w][-xsStT]){3}\b").expect("files"));

/// A button of a box: `<OK>`, `< Yes >`, `[ No ]`.
static BUTTON: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<\s*\p{L}[^<>]{0,24}>|\[\s*\p{L}[^\[\]]{0,24}\]").expect("buttons"));

/// A button that goes on, without a word of what it does.
static YES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(yes|ok|okay|continue|proceed|confirm|accept|select|apply|next|tak|dalej|potwierdź|wybierz|zastosuj)$").expect("yes"));

/// A button that leaves the box.
static NO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(no|cancel|back|go back|quit|exit|close|abort|help|return|skip|nie|anuluj|wróć|wstecz|zamknij|zakończ|pomoc|pomiń)$").expect("no"));

fn upright(c: char) -> bool {
    // `x`, `l`, `q` ...: the line-drawing characters as a repaint of the terminal shows them.
    matches!(c, '│' | '┃' | '║' | '|' | 'x' | '├' | '┤' | '╠' | '╣' | '╟' | '╢' | 't' | 'u')
}
fn level(c: char) -> bool {
    matches!(c, '─' | '━' | '═' | '-' | '=' | 'q')
}
fn upper_corner(c: char) -> bool {
    matches!(c, '┌' | '┐' | '╔' | '╗' | '┏' | '┓' | '╭' | '╮' | '+' | '.' | 'l' | 'k')
}
fn lower_corner(c: char) -> bool {
    matches!(c, '└' | '┘' | '╚' | '╝' | '┗' | '┛' | '╰' | '╯' | '+' | '`' | '\'' | 'm' | 'j')
}

/// A closed frame: its lines are at these rows and columns, from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    top: usize,
    bottom: usize,
    left: usize,
    right: usize,
}

type Cells = [Vec<char>];
/// The row and the words of an entry.
type Entry = (usize, String);
/// A highlight in a frame: its row, first and last column.
type Marked = (Frame, usize, usize, usize);

impl Frame {
    /// The smallest frame around the cells `from..=to` of `row`.
    fn around(g: &Cells, row: usize, from: usize, to: usize) -> Option<Frame> {
        // The nearest corner in a column that is a line up to it.
        let end = |col: usize, up: bool| {
            let rows: Box<dyn Iterator<Item = usize>> = if up { Box::new((0..row).rev()) } else { Box::new(row + 1..g.len()) };
            for r in rows {
                match g[r][col] {
                    c if if up { upper_corner(c) } else { lower_corner(c) } => return Some(r),
                    c if upright(c) => {}
                    _ => return None,
                }
            }
            None
        };
        let line = |col: usize| upright(g[row][col]).then(|| Some((end(col, true)?, end(col, false)?))).flatten();
        // The nearest line on each side has to be the frame's: one that ends elsewhere separates columns.
        let bar = |c: &usize| matches!(g[row][*c], '│' | '┃' | '║' | '|') || line(*c).is_some();
        let left = (0..from).rev().find(bar)?;
        let right = (to + 1..g[row].len()).find(bar)?;
        let ((top, bottom), other) = (line(left)?, line(right)?);
        let border = |r: usize| level(g[r][left + 1]) || level(g[r][right - 1]);
        (other == (top, bottom) && border(top) && border(bottom)).then_some(Frame { top, bottom, left, right })
    }

    /// The frame that this one stands in.
    fn outer(&self, g: &Cells) -> Option<Frame> {
        (self.left > 0 && self.right + 1 < g[0].len()).then(|| Frame::around(g, self.top + 1, self.left, self.right)).flatten()
    }

    fn row(&self, g: &Cells, r: usize) -> String {
        words(&g[r][self.left + 1..self.right])
    }

    /// The rows with text, without lines of the frame and of frames in it.
    fn rows(&self, g: &Cells) -> Vec<(usize, String)> {
        (self.top + 1..self.bottom).filter(|r| !matches!(g[*r][self.left], '├' | '╠' | '╟' | 't')).map(|r| (r, self.row(g, r))).filter(|(_, t)| t.chars().any(char::is_alphanumeric)).collect()
    }
}

fn words(cells: &[char]) -> String {
    cells.iter().collect::<String>().trim_matches(|c: char| c.is_whitespace() || matches!(c, '│' | '┃' | '║' | '|')).to_string()
}

/// Whether a row can be an entry of a menu.
fn is_entry(text: &str) -> bool {
    let parts = text.split("  ").filter(|p| !p.trim().is_empty()).count();
    // A check mark, a pointer and a number are no part of their own.
    let mark = text.split("  ").next().is_some_and(|p| !p.chars().any(char::is_alphabetic));
    parts <= 2 + usize::from(mark) && text.chars().count() <= 100 && text.chars().any(char::is_alphabetic)
}

fn is_file(text: &str) -> bool {
    let t = text.trim_start_matches(['>', '*', ' ']);
    FILE.is_match(t.split("  ").next().unwrap_or(t).trim())
}

/// What Enter takes, as far as the screen tells.
struct Choice {
    /// The entries (the row and the words) that are highlighted: one, seldom two.
    taken: Vec<Entry>,
    /// All of them on the screen.
    all: Vec<Entry>,
    /// What a bare yes is about.
    about: String,
}

/// The menu on the screen that has a highlighted entry or button.
fn choice(v: &ScreenView) -> Option<Choice> {
    let g = &v.cells;
    if g.iter().rev().map(|r| words(r)).find(|r| !r.is_empty()).is_some_and(|l| PAGER.is_match(&l)) {
        return None;
    }
    // On the main screen a menu may be what is left of a program: then the cursor stands below it, behind a prompt or a question.
    let crow = usize::from(v.cursor.0) - 1;
    let asked = words(&g[crow]).ends_with([':', '?', '>', '#', '$', '%', ']', ')']) && g[crow + 1..].iter().all(|r| words(r).is_empty());
    let live = |r: usize| v.full_screen || !v.cursor_visible || crow <= r || !asked;
    let at = |h: &Highlight| (usize::from(h.row) - 1, usize::from(h.from) - 1, usize::from(h.to) - 1);
    let framed: Vec<Marked> = v.highlights.iter().map(at).filter(|(r, ..)| live(*r)).filter_map(|(r, a, b)| Some((Frame::around(g, r, a, b)?, r, a, b))).collect();
    if let Some(c) = in_frame(g, &framed) {
        return Some(c);
    }
    let numbered = |t: &str| HEAD.is_match(t);
    v.highlights.iter().map(at).filter(|(r, ..)| live(*r)).find_map(|(r, a, b)| in_list(g, r, a, b).filter(|c| !v.cursor_visible || c.all.iter().filter(|(_, t)| numbered(t)).count() >= 2))
}

fn in_frame(g: &Cells, framed: &[Marked]) -> Option<Choice> {
    let buttons_of = |r: usize, f: &Frame| -> Vec<(usize, usize, String)> {
        let line: String = g[r][f.left + 1..f.right].iter().collect();
        BUTTON
            .find_iter(&line)
            .map(|m| {
                let from = f.left + 1 + line[..m.start()].chars().count();
                (from, from + m.as_str().chars().count() - 1, m.as_str().trim_matches(|c: char| !c.is_alphanumeric()).to_string())
            })
            .collect()
    };
    // The innermost box is the one that has the keys, and the last one drawn covers the others.
    let mut entries: Option<(Frame, Vec<usize>)> = None;
    struct Button {
        frame: Frame,
        own: Entry,
        all: Vec<Entry>,
    }
    let mut button: Option<Button> = None;
    for (f, r, a, b) in framed {
        let buttons = buttons_of(*r, f);
        if let Some((_, _, t)) = buttons.iter().find(|(x, y, _)| a <= y && b >= x) {
            button = Some(Button { frame: *f, own: (*r, t.clone()), all: buttons.iter().map(|(_, _, t)| (*r, t.clone())).collect() });
        } else if is_entry(&f.row(g, *r)) {
            match &mut entries {
                Some((e, rows)) if e == f => rows.push(*r),
                None => entries = Some((*f, vec![*r])),
                _ => {}
            }
        }
    }
    let about = |f: &Frame| {
        let title = words(&g[f.top][f.left + 1..f.right].iter().map(|c| if level(*c) || matches!(c, '┤' | '├') { ' ' } else { *c }).collect::<Vec<_>>());
        let rows = f.rows(g).into_iter().map(|(_, t)| t).filter(|t| !BUTTON.is_match(t));
        std::iter::once(title).chain(rows).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ")
    };
    // A box beside or above the one with the button is not the one that gets the key.
    let entries = entries.filter(|(f, _)| button.as_ref().is_none_or(|b| *f == b.frame || f.outer(g) == Some(b.frame)));
    let leaves = button.as_ref().is_some_and(|b| NO.is_match(&b.own.1));
    let Some((f, mut taken)) = entries else {
        let Button { frame: f, own, mut all } = button?;
        // The only button of a message.
        if all.len() == 1 && YES.is_match(&own.1) {
            all.clear();
        }
        let taken = if leaves || all.is_empty() { Vec::new() } else { vec![own] };
        return Some(Choice { taken, all, about: about(&f) });
    };
    taken.dedup();
    // The buttons of the list's own box (whiptail) are no entries of it.
    let all: Vec<Entry> = f.rows(g).into_iter().filter(|(_, t)| is_entry(t) && !BUTTON.is_match(t)).collect();
    // One row, or a list in which every other row is coloured, tells nothing.
    if all.len() < 2 || taken.len() > 2 || all.iter().any(|(_, t)| is_file(t)) {
        return None;
    }
    Some(Choice { taken: all.iter().filter(|(r, _)| !leaves && taken.contains(r)).cloned().collect(), all, about: about(&f) })
}

/// The list without a frame in which the cells `from..=to` of `row` are a whole entry.
fn in_list(g: &Cells, row: usize, from: usize, to: usize) -> Option<Choice> {
    let blank = |r: usize, c: usize| g[r].get(c).is_none_or(|c| *c == ' ');
    let pointer = |c: char| matches!(c, '>' | '*' | '-' | '→' | '►' | '▶' | '❯' | '•');
    let start = |r: usize| (0..g[r].len()).find(|c| g[r][*c].is_alphanumeric());
    // The entry's own text in a row, from its first letter or number on. Two blanks end it only where the highlight does too.
    let mut left = from;
    while left > 0 && (pointer(g[row][left - 1]) || g[row][left - 1] == ' ' && left > 1 && pointer(g[row][left - 2])) {
        left -= 1;
    }
    let alone = (left < 2 || blank(row, left - 1) && blank(row, left - 2)) && blank(row, to + 1) && blank(row, to + 2);
    let first = (from..=to).find(|c| g[row][*c].is_alphanumeric())?;
    let text = words(&g[row][from..=to]);
    if !alone || !is_entry(&text) {
        return None;
    }
    let of = |r: usize| -> Option<Entry> {
        let begins = |c: usize| g[r].get(c).is_some_and(|x| x.is_alphanumeric()) && (c < 1 || !g[r][c - 1].is_alphanumeric());
        // Numbers of one and of two digits end in the same column.
        let c = [first, first.wrapping_sub(1), first + 1].into_iter().find(|c| begins(*c)).filter(|c| start(r) == Some(*c) || blank(r, c.wrapping_sub(2)))?;
        let line: String = g[r][c..].iter().collect();
        let end = line.find("   ").unwrap_or(line.len());
        Some((r, line[..end].trim().to_string()))
    };
    let mut all = vec![(row, text.clone())];
    for up in [true, false] {
        let (mut r, mut gap) = (row, 0);
        while let Some(next) = if up { r.checked_sub(1) } else { Some(r + 1).filter(|n| *n < g.len()) } {
            r = next;
            match of(r) {
                Some(e) => {
                    gap = 0;
                    all.push(e);
                }
                None if words(&g[r]).is_empty() && gap == 0 => gap = 1,
                None => break,
            }
        }
    }
    all.sort();
    let good = all.len() >= 2 && all.iter().all(|(_, t)| is_entry(t) && !is_file(t));
    let top = all.first().map_or(row, |(r, _)| *r);
    let about = (top.saturating_sub(4)..top).map(|r| words(&g[r])).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    good.then(|| Choice { taken: vec![(row, text)], all, about })
}

/// The risky entry that `keys` activate by the highlight. `unseen`: the screen may not show yet what earlier keys did.
fn highlighted(v: &ScreenView, keys: &[MenuKey], unseen: bool) -> Option<Selected> {
    // Space among text is text.
    let is_text = |k: &MenuKey| matches!(k, MenuKey::Text(_));
    let written = |i: usize| keys[..i].iter().any(is_text) || keys.get(i + 1).is_some_and(is_text);
    let at = keys.iter().enumerate().position(|(i, k)| *k == MenuKey::Enter || *k == MenuKey::Space && !written(i))?;
    let c = choice(v)?;
    // The words of an entry on a row that the caller of the tool may not see are for the person alone, who sees the terminal.
    let told = |r: usize, says: String, words: String, question: Option<String>| {
        if v.screen.get(r).is_some_and(|r| r.hidden) {
            Selected::hidden(MenuChoice::Highlighted, None, Some(r + 1), format!("the highlighted entry on row {} of a menu that this conversation may not see (it is older than its access to the session); the entry's words are risky: read them in the terminal", r + 1))
        } else {
            Selected { words: Some(words), question, ..Selected::new(MenuChoice::Highlighted, true, says) }
        }
    };
    let cut = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect::<String>();
    let judge = |(r, t): &Entry| {
        let bare = t.trim_matches(|c: char| !c.is_alphanumeric());
        if YES.is_match(bare) {
            let question = cut(&c.about);
            return risky(&c.about).then(|| told(*r, format!("the highlighted answer {bare:?} to: {question}"), bare.to_string(), Some(question)));
        }
        risky(t).then(|| told(*r, format!("the highlighted menu entry: {}", cut(t)), cut(t), None))
    };
    let first = keys[..at].iter().any(|k| if is_text(k) { c.all.len() > 1 } else { *k != MenuKey::Space });
    let again = keys[at + 1..].contains(&MenuKey::Enter) && keys[at] == MenuKey::Enter;
    if !first && !unseen {
        if let Some(s) = c.taken.iter().find_map(judge) {
            return Some(s);
        }
        if !again {
            return None;
        }
    }
    let of = c.all.iter().find_map(judge)?;
    let why = if first || again { "this call presses more than one key of a menu" } else { "the screen has not changed yet since the last keys (look at it again, then press this key alone)" };
    let says = format!("{why}, so it is not known which entry Enter takes; {} is on the screen", of.says.trim_start_matches("the highlighted "));
    Some(Selected { read: false, says, how: MenuChoice::Several, ..of })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MENU: &str = "\
*** Welcome to the test appliance ***

 0) Logout / Disconnect SSH            9) pfTop
 1) Assign Interfaces                 10) Filter Logs
 2) Set interface(s) IP address       11) Restart GUI
 3) Reset admin account and password  12) PHP shell
 4) Reset to factory defaults         13) Update from console
 5) Reboot system                     14) Enable/Disable sshd
 6) Halt system                       15) Restore recent configuration
 7) Ping host                         16) Restart PHP-FPM
 8) Shell

Enter an option: ";

    fn on(screen: &str, answer: &str) -> Option<Selected> {
        press(screen, &[&[answer, "Enter"]])
    }

    /// What the last of `calls` selects in a menu of lines that is all the screen shows.
    fn press(screen: &str, calls: &[&[&str]]) -> Option<Selected> {
        let v = drawn(100, 40, screen.replace('\n', "\r\n").as_bytes());
        selects(&Screen { lines: v.screen.iter().map(|r| r.text.clone()).collect(), view: v }, &TypedInput::of_calls(calls, false))
    }

    #[test]
    fn risky_entries_of_a_menu_are_held_by_their_words() {
        for (key, words) in [
            ("3", "Reset admin account and password"),
            ("4", "Reset to factory defaults"),
            ("5", "Reboot system"),
            ("05", "Reboot system"),
            ("6", "Halt system"),
            ("11", "Restart GUI"),
            ("13", "Update from console"),
            ("14", "Enable/Disable sshd"),
            ("15", "Restore recent configuration"),
            ("16", "Restart PHP-FPM"),
            ("1", "Assign Interfaces"),
            ("2", "Set interface(s) IP address"),
        ] {
            let s = on(MENU, key).unwrap_or_else(|| panic!("{key}"));
            assert_eq!((s.read, s.says.split_once(": ").unwrap().1), (true, words), "{key}");
        }
        for key in ["0", "7", "8", "9", "10", "12", " 8 ", "y", "ls", "", "192.0.2.1"] {
            assert_eq!(on(MENU, key), None, "{key}");
        }
    }

    #[test]
    fn the_second_question_of_a_reboot_is_read_too() {
        let s = format!("{MENU}5\n\nThe appliance will reboot.\nDo you want to proceed?\n\n    Y/y: Reboot normally\n    R/r: Reroot (Stop processes, remount disks)\n    S: Reboot into Single User Mode (requires console access!)\nEnter an option: ");
        for key in ["y", "Y", "R", "r", "S", "s"] {
            assert_eq!(on(&s, key).map(|s| s.read), Some(true), "{key}");
        }
        assert_eq!(on(&s, "n"), None);
        assert_eq!(on(&s, "8"), None);
    }

    #[test]
    fn other_forms_of_menus_and_no_menu() {
        for menu in ["1. Status\n2. Reboot\nChoice: ", "[1] Status\n[2] Reboot\n> ", "(1) Status  (2) Reboot\nSelect: ", "1 - Status\n2 - Reboot\nOption? ", "│ 1) Status │\n│ 2) Uruchom ponownie │\nWybierz: ", "1: Status\n2: Delete all\n"] {
            assert!(on(menu, "2").is_some() && on(menu, "1").is_none(), "{menu}");
        }
        // Enter takes the entry in brackets.
        assert!(on("1) Status\n2) Reboot\nChoice [2]: ", "").is_some());
        assert!(on("1) Status\n2) Reboot\nChoice [1]: ", "").is_none());
        // The lowest menu counts.
        assert!(on("1) Reboot\n2) Halt\nChoice: 9\n1) Status\n2) Logs\nChoice: ", "1").is_none());
        // One numbered line is no menu, and an ordinary question asks for no entry.
        for text in ["step 2) Reboot\nContinue? ", "Days to keep: ", "Overwrite the file [y/n] "] {
            assert!(on(text, "2").is_none() && on(text, "y").is_none(), "{text}");
        }
    }

    #[test]
    fn an_entry_that_cannot_be_read_says_so() {
        let s = on("some output\nEnter an option: ", "5").unwrap();
        assert!(!s.read && s.says.contains("could not be read"), "{s:?}");
        assert!(!on(MENU, "42").unwrap().read);
        assert_eq!(on("Enter an option: ", "n"), None);
    }

    /// A recorded screen (`tests/sshd-shells/record-screens.py`) of 100 by 30.
    fn recorded(name: &str) -> ScreenView {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test-support/screens").join(format!("{name}.vt"));
        drawn(100, 30, &std::fs::read(&file).unwrap_or_else(|e| panic!("{file:?}: {e}")))
    }

    fn drawn(cols: u16, rows: u16, bytes: &[u8]) -> ScreenView {
        let mut m = partnerit_term_proto::ScreenModel::new(cols, rows, Default::default());
        m.repaint(b"");
        m.feed(bytes);
        m.view(0)
    }

    #[test]
    fn a_key_counts_by_what_it_types() {
        for keys in [
            &["5", "Enter"][..], &["5", "Return"], &["5", "KPEnter"], &["5", "C-m"], &["5", "C-j"], &["5\r"], &["5\n"], &["5\r\n"], &["C-u", "5", "Enter"], &["C-c", "5", "Enter"],
            &["x", "BSpace", "5", "Enter"], &["x", "C-u", "5", "Enter"], &["1x", "C-h", "BSpace", "5", "Enter"], &["7", "C-m", "5", "C-m"], &["Return", "5"], &["Space", "5", "C-j"],
            &["\x1bOu", "\x1bOM"], &["\x1b[53u", "Enter"], &["Escape", "5"], &["M-5"], &["5", "C-d"], &["5", "Tab"], &["5", "F1"], &["C-v", "5", "Enter"], &["\\5", "Enter"], &["5\\", "Enter", "Enter"],
            &["0005", "Enter"], &["+5", "Enter"], &["1\\", "Enter", "5", "Enter"], &["8", "Enter", "5"],
        ] {
            let s = press(MENU, &[keys]);
            assert!(s.as_ref().is_some_and(|s| s.read), "{keys:?}: {s:?}");
        }
        for keys in [&["8", "Return"][..], &["C-u", "8", "C-m"], &["5", "BSpace", "8", "KPEnter"], &["5", "C-u", "8", "Enter"], &["C-u"], &["5", "C-c"], &["C-c"], &["Tab"], &["Up"], &["Return"], &["ls -la", "C-m"], &["C-d"]] {
            assert_eq!(press(MENU, &[keys]), None, "{keys:?}");
        }
        // Behind what earlier calls left, as it is now and for a device that knows no Backspace.
        for calls in [&[&["1"][..], &["5", "C-m"]][..], &[&["x"], &["BSpace", "5"], &["Return"]], &[&["x"], &["BSpace"], &["1"], &["6"], &["Return"]], &[&["1"], &["BSpace"], &["5"], &["Return"]]] {
            assert!(press(MENU, calls).is_some_and(|s| s.read), "{calls:?}");
        }
        for calls in [&[&["5"][..], &["BSpace"], &["8", "C-m"]][..], &[&["5"], &["C-u"], &["8", "Enter"]], &[&["8"], &["Return"]], &[&["5"], &["C-c"], &["Return"]]] {
            assert_eq!(press(MENU, calls), None, "{calls:?}");
        }
        // Words that cannot be read hold only what is certainly an answer.
        for (keys, held) in [(&["5", "C-m"][..], true), (&["C-u", "5"], true), (&["Escape", "5"], false), (&["x", "BSpace", "n", "Enter"], false)] {
            assert_eq!(press("some output\nEnter an option: ", &[keys]).map(|s| s.read), held.then_some(false), "{keys:?}");
        }
    }

    #[test]
    fn a_menu_that_acts_on_one_key_takes_the_first() {
        let menu = "1) Status\n2) Logs\n5) Reboot system\nq) Quit\n\nPress a key: ";
        for keys in [&["5", "y"][..], &["5", "5"], &["5", "y", "Enter"], &["5y"], &["1", "5"], &["x", "5"], &["1", "2", "1", "2", "5"], &["5", "BSpace", "1"], &["5", "C-u", "1", "Enter"], &["5", "yes"]] {
            assert!(press(menu, &[keys]).is_some_and(|s| s.read && s.says.ends_with("Reboot system")), "{keys:?}");
        }
        for keys in [&["1", "y"][..], &["1", "2"], &["192.0.2.5", "Enter"], &["server5", "Enter"], &["ls -5", "Enter"], &["port 5", "Enter"], &["yes", "Enter"], &["q"]] {
            assert_eq!(press(menu, &[keys]), None, "{keys:?}");
        }
        // Numbers of two digits need a line, and a question below the menu is another one.
        assert_eq!(press("1) Status\n5) Reboot system\n12) Logs\nChoice: ", &[&["5", "7"]]).filter(|s| s.read), None);
        assert_eq!(press(&format!("{menu}2\nDays to keep: "), &[&["15", "Enter"]]), None);
        // Letters: a word that begins with none of the keys is a word.
        let letters = "S) Shut down\nL) Logs\nChoice: ";
        assert!(press(letters, &[&["l", "s"]]).is_some() && press(letters, &[&["s", "y"]]).is_some());
        assert_eq!(press(letters, &[&["yes", "Enter"]]), None);
        // On a page of a program that hides the cursor, and not in an editor.
        let page = |cursor: &str| drawn(60, 12, format!("\x1b[?1049h\x1b[2J\x1b[2;3H1. Status\x1b[3;3H5. Reboot system\x1b[9;3HUse the numbers\x1b[10;3HF1 Help{cursor}").as_bytes());
        let on_page = |v: ScreenView, keys: &[&str]| selects(&Screen { lines: v.screen.iter().map(|r| r.text.clone()).collect(), view: v }, &TypedInput::of_calls(&[keys], false));
        assert!(on_page(page("\x1b[?25l"), &["5", "y"]).is_some());
        assert_eq!(on_page(page(""), &["5", "j"]), None);
    }

    /// The switch's menu whose entries have numbers and one of which is highlighted.
    #[test]
    fn a_harmless_number_does_not_excuse_an_enter_beside_it() {
        let menu = |at: usize| {
            let rows = ["1. Show the state", "5. Reboot system", "8. Show the logs"];
            let mut s = String::from("\x1b[?1049h\x1b[?25l\x1b[2J");
            for (i, r) in rows.iter().enumerate() {
                s.push_str(&format!("\x1b[{};10H{}{r}\x1b[m", i + 4, if i == at { "\x1b[7m" } else { "" }));
            }
            drawn(60, 12, s.as_bytes())
        };
        let on = |at: usize, keys: &[&str], unseen: bool| {
            let view = menu(at);
            selects(&Screen { lines: view.screen.iter().map(|r| r.text.clone()).collect(), view }, &TypedInput::of_calls(&[keys], unseen))
        };
        for keys in [&["Enter", "1"][..], &["C-m", "1", "Enter"], &["8", "Enter", "Down", "Enter"], &["Down", "8", "Enter"], &["8", "Return", "Return"]] {
            assert!(on(1, keys, false).is_some(), "{keys:?}");
        }
        assert!(on(0, &["8", "Enter", "Down", "Enter"], false).is_some());
        for keys in [&["1"][..], &["8", "Enter"], &["8", "C-m"], &["x", "BSpace", "8", "Enter"], &["C-u", "8", "KPEnter"]] {
            assert_eq!(on(1, keys, false), None, "{keys:?}");
        }
        // An earlier key whose effect the screen does not show yet.
        assert_eq!(on(0, &["Enter"], false), None);
        let s = on(0, &["Enter"], true).unwrap();
        assert!(!s.read && s.says.contains("has not changed yet"), "{s:?}");
        assert_eq!(on(0, &["8", "Enter"], true), None);
        assert_eq!(on(0, &["Down"], true), None);
    }

    const ENTER: &[MenuKey] = &[MenuKey::Enter];
    const SPACE: &[MenuKey] = &[MenuKey::Space];

    fn says(v: &ScreenView, keys: &[MenuKey]) -> Option<String> {
        highlighted(v, keys, false).map(|s| s.says)
    }

    #[test]
    fn enter_on_a_risky_entry_is_held_by_its_words() {
        for (name, words) in [
            ("whiptail-menu-down", "entry: reboot Reboot system"),
            ("whiptail-menu-down-tab", "entry: reboot Reboot system"),
            ("dialog-menu-down", "entry: reboot Reboot system"),
            ("whiptail-check-down", "entry: [ ] wipe Erase the disk"),
            ("dialog-check-down", "entry: [ ] wipe Erase the disk"),
            ("curses-list-down", "entry: Reboot system"),
            ("whiptail-yes", "answer \"Yes\" to: Reboot the system now?"),
            ("dialog-yes", "answer \"Yes\" to: Reboot the system now?"),
            ("mc-delete", "answer \"Yes\" to: Delete Delete file \"reset.sh\"?"),
        ] {
            let v = recorded(name);
            for keys in [ENTER, SPACE] {
                assert!(says(&v, keys).is_some_and(|s| s.contains(words)), "{name}: {:?}", says(&v, keys));
            }
            for keys in [&[][..], &[MenuKey::Other], &[MenuKey::Text('x')]] {
                assert_eq!(says(&v, keys), None, "{name}: a key that takes nothing");
            }
        }
    }

    #[test]
    fn a_harmless_entry_and_a_no_pass() {
        for name in ["whiptail-menu", "dialog-menu", "curses-list", "whiptail-menu-down-cancel", "dialog-menu-down-cancel", "whiptail-no", "dialog-no", "whiptail-msg", "mc-menu"] {
            assert_eq!(says(&recorded(name), ENTER), None, "{name}");
            assert_eq!(says(&recorded(name), SPACE), None, "{name}");
        }
    }

    #[test]
    fn programs_with_other_highlights_are_no_menus() {
        for name in ["less-search", "less-search-word", "vim", "vim-cursorline", "vim-reset", "htop-down", "top", "nano", "mc"] {
            let v = recorded(name);
            assert!(!v.highlights.is_empty() && choice(&v).is_none(), "{name}");
        }
        // The same places with risky words.
        let kill = b"\x1b[?1049h\x1b[?25l\x1b[2;1H\x1b[7m  PID USER   PRI  COMMAND\x1b[m\x1b[3;1H\x1b[46m   12 root    20  shutdown -r now   \x1b[m\x1b[4;1H   13 root    20  sh\x1b[8;1HF9\x1b[46mKill\x1b[mF10\x1b[46mReset \x1b[m";
        assert!(choice(&drawn(60, 8, kill)).is_none());
        let files = b"\x1b[?1049h\x1b[?25l\x1b[2;3Hinstall\x1b[3;3H\x1b[7mreset\x1b[m\x1b[4;3Hupdate.sh";
        assert!(choice(&drawn(60, 8, files)).is_none());
    }

    #[test]
    fn keys_that_move_before_enter_are_held_only_with_a_risky_entry_in_reach() {
        use MenuKey::*;
        for name in ["whiptail-menu", "dialog-menu", "curses-list", "whiptail-menu-down-cancel", "whiptail-no", "dialog-no"] {
            for keys in [&[Other, Enter][..], &[Other, Other, Space]] {
                let s = highlighted(&recorded(name), keys, false).unwrap_or_else(|| panic!("{name}"));
                assert!(!s.read && s.says.contains("not known which entry"), "{name}: {}", s.says);
            }
        }
        assert!(says(&recorded("whiptail-menu"), &[Enter, Enter]).is_some());
        for name in ["mc-menu", "whiptail-msg", "less-search", "vim", "vim-cursorline"] {
            assert_eq!(says(&recorded(name), &[Other, Enter]), None, "{name}");
            assert_eq!(says(&recorded(name), &[Text('a'), Space, Text('b'), Enter]), None, "{name}");
        }
    }

    /// The menus of switches: numbered, reverse video, the cursor left where it is, frames of plain characters.
    #[test]
    fn menus_of_devices() {
        let list = |at: usize, cursor: &str| {
            let rows = ["1. Status and Counters...", "2. Switch Configuration...", "9. Diagnostics", "10. Reboot Switch", "0. Logout"];
            let mut s = String::from("\x1b[2J\x1b[2;20HMain Menu");
            for (i, r) in rows.iter().enumerate() {
                let col = if r.starts_with("10") { 9 } else { 10 };
                s.push_str(&format!("\x1b[{};{col}H{}{r}\x1b[m", i + 4, if i == at { "\x1b[7m" } else { "" }));
            }
            drawn(80, 24, (s + "\x1b[20;3HProvides the menu to display status." + cursor).as_bytes())
        };
        for cursor in ["", "\x1b[7;9H", "\x1b[?25l"] {
            assert!(says(&list(3, cursor), ENTER).is_some_and(|s| s.ends_with("10. Reboot Switch")), "{cursor:?}");
            assert_eq!(says(&list(0, cursor), ENTER), None);
        }
        let plain = "\x1b[2J\x1b[3;5H+------------------+\x1b[4;5H| Boot normally    |\x1b[5;5H|\x1b[7m Factory reset    \x1b[m|\x1b[6;5H+------------------+\x1b[1;1H";
        assert!(says(&drawn(60, 12, plain.as_bytes()), ENTER).is_some_and(|s| s.ends_with("Factory reset")));
        // As the core paints a frame that was drawn with the other character set.
        let letters = plain.replace('|', "x").replacen('+', "l", 1).replacen('+', "k", 1).replacen('+', "m", 1).replacen('+', "j", 1).replace('-', "q");
        assert!(says(&drawn(60, 12, letters.as_bytes()), ENTER).is_some_and(|s| s.ends_with("Factory reset")));
        // Its program has ended, and a question follows on the main screen.
        assert_eq!(says(&drawn(60, 12, format!("{plain}\x1b[8;1HReload the page? ").as_bytes()), ENTER), None);
    }

    #[test]
    fn a_format_is_a_risk_only_as_a_verb() {
        for t in ["Format flash", "2. Format", "Quick format", "Reformat disk", "Erase and format the disk"] {
            assert!(risky(t), "{t}");
        }
        assert!(!risky("Listing format...") && !risky("Date format"));
    }

    #[test]
    fn an_entry_on_a_hidden_row_is_held_without_its_words() {
        let mut v = recorded("whiptail-menu-down");
        v.screen.iter_mut().for_each(|r| r.hidden = true);
        let s = highlighted(&v, ENTER, false).unwrap();
        assert!(!s.read && !s.says.contains("Reboot") && s.says.contains("may not see"), "{s:?}");
        let mut v = drawn(60, 12, b"1) Show the state\r\n5) Reboot system\r\n\r\nEnter an option: ");
        v.screen.iter_mut().for_each(|r| r.hidden = true);
        let typed = |t: &str| hidden_entry(&v, &Answers::of(&TypedInput::of_calls(&[&[t]], false))).map(|s| s.says);
        assert!(typed("5").is_some_and(|s| !s.contains("Reboot")) && typed("1").is_none());
    }

    #[test]
    fn a_hold_tells_the_parts_of_what_it_says() {
        let on = |v: &ScreenView, keys: &[&str]| {
            let lines = v.screen.iter().map(|r| if r.hidden { String::new() } else { r.text.clone() }).collect();
            let s = selects(&Screen { lines, view: v.clone() }, &TypedInput::of_calls(&[keys], false)).unwrap_or_else(|| panic!("{keys:?}"));
            let h = s.held(str::to_string);
            assert_eq!((&h.says, h.words.is_none()), (&s.says, h.unread.is_some()));
            (h.how, h.key, h.words, h.question, h.unread, h.row)
        };
        let some = |t: &str| Some(t.to_string());
        let numbers = drawn(60, 12, b"1) Show the state\r\n5) Reboot system\r\n\r\nEnter an option: ");
        assert_eq!(on(&numbers, &["05", "Enter"]), (MenuChoice::Typed, some("5"), some("Reboot system"), None, None, None));
        assert_eq!(on(&numbers, &["42", "Enter"]), (MenuChoice::Typed, some("42"), None, None, Some(MenuUnread::NotOnScreen), None));
        let menu = recorded("whiptail-menu-down");
        assert_eq!(on(&menu, &["Enter"]), (MenuChoice::Highlighted, None, some("reboot Reboot system"), None, None, None));
        assert_eq!(on(&menu, &["Down", "Enter"]).0, MenuChoice::Several);
        assert!(on(&menu, &["Down", "Enter"]).2.is_some_and(|w| w.contains("Reboot system")));
        assert_eq!(on(&recorded("whiptail-yes"), &["Enter"]), (MenuChoice::Highlighted, None, some("Yes"), some("Reboot the system now?"), None, None));

        // Rows that the agent may not see: no words, and the row for the person.
        let hide = |v: &ScreenView, but: &str| {
            let mut v = v.clone();
            v.screen.iter_mut().for_each(|r| r.hidden = but.is_empty() || !r.text.contains(but));
            v
        };
        for but in ["", "Enter an option"] {
            assert_eq!(on(&hide(&numbers, but), &["5"]), (MenuChoice::Typed, some("5"), None, None, Some(MenuUnread::Hidden), Some(2)), "{but:?}");
        }
        let row = menu.screen.iter().position(|r| r.text.contains("Reboot system")).unwrap() + 1;
        assert_eq!(on(&hide(&menu, ""), &["Enter"]), (MenuChoice::Highlighted, None, None, None, Some(MenuUnread::Hidden), Some(row)));
        let (how, _, words, _, unread, row) = on(&hide(&menu, ""), &["Down", "Enter"]);
        assert!(how == MenuChoice::Several && words.is_none() && unread == Some(MenuUnread::Hidden) && row.is_some());
    }

    #[test]
    fn a_part_tells_no_more_than_the_redacted_sentence() {
        let v = drawn(60, 12, b"1) Show the state\r\n5) Delete the key fake-value\r\n\r\nEnter an option: ");
        let s = selects(&Screen { lines: v.screen.iter().map(|r| r.text.clone()).collect(), view: v }, &TypedInput::of_calls(&[&["5"]], false)).unwrap();
        let h = s.held(|t| t.replace("fake-value", "[REDACTED:test:1]"));
        assert_eq!((h.words.as_deref(), h.says.as_str()), (Some("Delete the key [REDACTED:test:1]"), "menu entry 5: Delete the key [REDACTED:test:1]"));
        // The rule needs the text in front of the words.
        let h = s.held(|t| if t.starts_with("menu entry") { t.replace("fake-value", "[REDACTED:test:1]") } else { t.to_string() });
        assert_eq!(h.words.as_deref(), Some("[REDACTED]"));
    }
}
