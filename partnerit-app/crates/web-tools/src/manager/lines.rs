//! The unfinished lines the agent types into the elements of a page, on the line model of the desktop tools
//! (`partnerit_desktop_tools::line`), one line for each element: a terminal in a page runs the pieces as one line, also with calls to other
//! elements between them.
//!
//! What differs from a desktop, because the page says which element it is:
//! - an `<input>` holds one line, and what it holds can be read. It takes no line ends (the browser leaves them out of the
//!   text), and when a key changed it in a way that is not known, its value is judged instead of asking
//!   ([`WebManager::judge_line`]). Its `clear` empties it;
//! - the end of a line that is not known asks only in an element that takes text, or where the agent typed text: the arrow keys
//!   and Enter choose in a menu or a list;
//! - in a text area and an editor inside the page (which is what a terminal in a page is) it asks after the same keys as on a
//!   desktop: Enter after an arrow up or down, a paste, a completion with Tab, or a deletion by words.

use super::*;
use partnerit_desktop_tools::keys::{KeyCombo, KeyName, Mod};
use partnerit_desktop_tools::line::{DesktopLine, Stroke, Strokes, LINE_UNKNOWN};

/// The elements whose unfinished lines are kept.
const MAX_LINES: usize = 32;
/// The elements of which it is still known that they had one.
const MAX_FORGOTTEN: usize = 1024;

/// The lines by the reference of their element, the latest last. (A reference is never used again for another element, so the
/// lines of a replaced document only take room.)
#[derive(Default)]
pub(super) struct Lines(VecDeque<(String, DesktopLine)>);

impl Lines {
    pub(super) fn of(&self, reference: &str) -> DesktopLine {
        self.0.iter().find(|(r, _)| r == reference).map(|(_, l)| l.clone()).unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn set(&mut self, reference: &str, line: DesktopLine) {
        self.0.retain(|(r, _)| r != reference);
        if !line.is_empty() {
            self.0.push_back((reference.to_string(), line));
        }
        if let Some(i) = self.0.len().checked_sub(MAX_LINES + 1) {
            self.0[i].1 = DesktopLine::forgotten();
        }
        if self.0.len() > MAX_FORGOTTEN {
            self.0.pop_front();
        }
    }
}

/// Text or a key for an element, and its line before it.
pub(super) struct LineInput {
    pub before: DesktopLine,
    strokes: Strokes,
    /// The text for an `<input>` as the agent gave it, when it has line ends, which the strokes leave out.
    raw: Option<String>,
    /// The element's text was selected, so that this replaces it.
    clear: bool,
    /// The element holds nothing else after it.
    replaces: bool,
}

impl LineInput {
    /// What stands before the input, for the person; empty for nothing.
    pub fn after(&self) -> String {
        match self.line().described() {
            l if l.is_empty() => l,
            l => format!(" after {}", serde_json::to_string(&written(&l, ANY_SHELL)).unwrap_or_default()),
        }
    }

    /// The line with what happens to it before the input arrives.
    fn line(&self) -> DesktopLine {
        let mut line = self.before.clone();
        if self.clear {
            line.happened(Stroke::Cleared);
        }
        line
    }
}

/// What the person reads besides the line when a decision is about one whose text is not known.
pub(super) fn not_known(block: &Option<Block>) -> &'static str {
    match block {
        Some(Block::NeedsApproval { risks, .. }) if risks.iter().any(|r| r == LINE_UNKNOWN) => " (what is on this line now is not known)",
        _ => "",
    }
}

/// Whether a library error says that nothing reached the page.
pub(super) fn nothing_sent(e: &WebError) -> bool {
    use WebError::*;
    matches!(e, RefusedField(_) | DialogOpen | StaleReference(_) | UnknownReference(_) | WrongElement(_) | Undetermined(_) | Changed(_) | UserInControl | WindowDetached)
}

/// The name of a key on a desktop.
fn combo(k: &KeyPress) -> KeyCombo {
    use partnerit_web::input::{ALT, CTRL, META, SHIFT};
    let modifiers: Vec<Mod> = [(CTRL, Mod::Ctrl), (ALT, Mod::Alt), (SHIFT, Mod::Shift), (META, Mod::Win)].into_iter().filter(|(b, _)| k.modifiers & b != 0).map(|(_, m)| m).collect();
    let key = match k.key.as_str() {
        "Enter" => KeyName::Enter,
        "Escape" => KeyName::Esc,
        "Tab" => KeyName::Tab,
        "Backspace" => KeyName::Backspace,
        " " => KeyName::Space,
        "Delete" => KeyName::Delete,
        "Insert" => KeyName::Insert,
        "Home" => KeyName::Home,
        "End" => KeyName::End,
        "PageUp" => KeyName::PageUp,
        "PageDown" => KeyName::PageDown,
        "ArrowUp" => KeyName::Up,
        "ArrowDown" => KeyName::Down,
        "ArrowLeft" => KeyName::Left,
        "ArrowRight" => KeyName::Right,
        "PrintScreen" => KeyName::PrintScreen,
        k => match (k.strip_prefix('F').and_then(|n| n.parse().ok()), k.chars().next()) {
            (Some(n), _) => KeyName::F(n),
            (None, Some(c)) if k.chars().count() == 1 => KeyName::Char(c.to_ascii_lowercase()),
            // A key without a rule of its own, as the menu key.
            _ => KeyName::Menu,
        },
    };
    // No window manager takes the key before the page: a terminal there reads Meta+Enter as Enter.
    let modifiers = match key {
        KeyName::Char(_) => modifiers,
        _ => modifiers.into_iter().filter(|m| *m != Mod::Win).collect(),
    };
    KeyCombo { modifiers, key }
}

/// Whether Enter there may end a line whatever the agent typed: a text area, an editor of the page's own, or a picture that a
/// console is drawn on.
fn takes_text(el: &ElementInfo) -> bool {
    matches!(el.tag.as_str(), "textarea" | "canvas") || matches!(el.role.as_str(), "textbox" | "searchbox") && el.tag != "input"
}

impl Session {
    fn lines(&self) -> std::sync::MutexGuard<'_, Lines> {
        self.lines.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the element's line is still the one an input was judged with.
    pub(super) fn same_line(&self, reference: &str, input: &LineInput) -> bool {
        self.lines().of(reference).described() == input.before.described() || input.replaces
    }

    /// `type` into an element.
    pub(super) fn typing(&self, el: &ElementInfo, text: &str, clear: bool) -> LineInput {
        let before = self.lines().of(&el.reference);
        if el.tag == "input" {
            // The field takes the text without its line ends.
            let one: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
            let raw = (one != text).then(|| text.replace("\r\n", "\n").replace('\r', "\n"));
            return LineInput { before: if clear { DesktopLine::default() } else { before }, strokes: Strokes::of_text(&one), raw, clear: false, replaces: clear };
        }
        LineInput { before, strokes: Strokes::of_page_text(text), raw: None, clear, replaces: false }
    }

    /// A key for an element.
    pub(super) fn pressing(&self, el: &ElementInfo, key: &KeyPress) -> LineInput {
        let strokes = match key.key.chars().next() {
            Some(c) if guard::types_character(key) => Strokes::of_char(c),
            _ => Strokes::of_keys(&[combo(key)]),
        };
        LineInput { before: self.lines().of(&el.reference), strokes, raw: None, clear: false, replaces: false }
    }

    /// The input is being sent; `approved`: the person approved it with the line it continues.
    pub(super) fn line_sent(&self, el: &ElementInfo, input: &LineInput, approved: bool) {
        let mut line = input.line();
        line.sent(&input.strokes, ANY_SHELL, approved);
        self.lines().set(&el.reference, line);
    }

    /// The input did not arrive: `nothing` when that is certain, else nobody knows how much of it did.
    pub(super) fn line_failed(&self, el: &ElementInfo, input: LineInput, nothing: bool) {
        let mut line = input.before;
        if !nothing {
            line.happened(Stroke::Lost("input interrupted"));
        }
        self.lines().set(&el.reference, line);
    }

    /// A click on the element: where the next text goes in its line is not known.
    pub(super) fn line_clicked(&self, reference: &str) {
        let mut lines = self.lines();
        let mut line = lines.of(reference);
        if !line.is_empty() {
            line.happened(Stroke::Click);
            lines.set(reference, line);
        }
    }

    /// The person used the page.
    pub(super) fn person_used_the_page(&self) {
        self.lines().0.iter_mut().for_each(|(_, l)| l.person_acted());
    }
}

impl WebManager {
    /// The gate's decision about an input with the line it continues, and the field's text where that decided.
    pub(super) async fn judge_line(&self, s: &Session, el: &ElementInfo, input: &LineInput) -> (Option<Block>, Option<String>) {
        let line = input.line();
        let j = line.judge_text(&input.strokes, ANY_SHELL, guard::decide_text);
        let own = || input.raw.as_deref().and_then(guard::decide_text);
        match &j.block {
            None => (own(), None),
            Some(Block::NeedsApproval { rule: None, risks }) if *risks == [LINE_UNKNOWN] => {
                if el.tag == "input" {
                    // What it holds is known after all, unless the person typed there.
                    if let Ok(Some(value)) = s.web.input_value(&el.reference).await {
                        return (guard::decide_text(&format!("{value}\n")), Some(value));
                    }
                }
                let asks = takes_text(el) || line.has_text();
                (j.block.filter(|_| asks), None)
            }
            _ => (j.block, None),
        }
    }
}
