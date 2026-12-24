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
//! - after a selection or a move or deletion by words the text is not known any more: when it changes after that, the Return
//!   that ends the line waits for the person ([`LINE_UNKNOWN`]);
//! - what the person approved is not asked about again when only Return follows, and a click after it ends that line: the text
//!   was approved to be there, and what comes next goes where the click went. A click into the same field and more text there
//!   are therefore judged without it.
//!
//! Not seen: what a paste, a completion or the history of a shell puts on the line. The guard is against mistakes.

use crate::ctx::DesktopCtx;
use crate::guard::{self, Block};
use crate::keys::{KeyCombo, KeyName, Mod};
use partnerit_secrets::CommandShell;

/// Pieces judged separately; beyond that the oldest are joined.
const MAX_PIECES: usize = 32;
/// Strokes kept of one line; the oldest pieces go first.
const MAX_STROKES: usize = 4096;

/// The risk of a line that ends after an editing key whose effect on it is not known.
pub const LINE_UNKNOWN: &str = "line-not-known";

/// One key as the window gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stroke {
    Text(char),
    /// Return, and the forms a terminal reads as one.
    Enter,
    /// Any other key.
    Key(KeyCombo),
}

/// The input of one call. A piece is where a window may have begun to read: a text, or one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Strokes(Vec<Vec<Stroke>>);

impl Strokes {
    /// The text of `type`.
    pub fn of_text(text: &str) -> Strokes {
        let mut out = Vec::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            out.push(match c {
                '\r' => {
                    chars.next_if_eq(&'\n');
                    Stroke::Enter
                }
                '\n' => Stroke::Enter,
                c => Stroke::Text(c),
            });
        }
        Strokes(vec![out])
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
        self.iter().any(|s| !matches!(s, Stroke::Key(_)))
    }

    /// Whether it only ends a line.
    fn only_ends(&self) -> bool {
        self.iter().all(|s| matches!(s, Stroke::Enter))
    }

    /// The text of the call on its own.
    pub fn text(&self) -> String {
        read(self.iter(), Editing::Line)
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
    /// The keys without a modifier and the control keys of a shell's line editor.
    Line,
    /// The keys without a modifier.
    Plain,
    None,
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

/// Whether `k` selects text, or moves or deletes by words: what is a word differs between windows. Not the keys with Alt and a
/// letter, which open a menu in most windows.
fn effect_unknown(k: &KeyCombo) -> bool {
    use KeyName::*;
    let has = |m| k.modifiers.contains(&m);
    match k.key {
        Left | Right | Up | Down | Home | End | PageUp | PageDown if has(Mod::Shift) => true,
        Left | Right => has(Mod::Ctrl),
        Backspace | Delete => has(Mod::Ctrl) != has(Mod::Alt),
        _ => false,
    }
}

/// Whether a line of the strokes ends after its text was changed in a way that is not known.
fn ends_unknown<'a>(strokes: impl Iterator<Item = &'a Stroke>) -> bool {
    let (mut text, mut unknown, mut changed) = (false, false, false);
    for s in strokes {
        match s {
            Stroke::Text(_) => {
                text = true;
                changed |= unknown;
            }
            Stroke::Enter if changed => return true,
            Stroke::Enter => (text, unknown) = (false, false),
            Stroke::Key(k) => {
                let deletes = matches!(k.key, KeyName::Backspace | KeyName::Delete);
                unknown |= text && effect_unknown(k);
                changed |= unknown && deletes;
            }
        }
    }
    false
}

/// The strokes for a person when the text alone does not say what is on the line: editing keys by name.
fn with_keys<'a>(strokes: impl Iterator<Item = &'a Stroke>) -> String {
    strokes
        .map(|s| match s {
            Stroke::Text(c) => c.to_string(),
            Stroke::Enter => "\n".into(),
            Stroke::Key(k) => format!(" <{}> ", k.name()),
        })
        .collect()
}

/// The text the strokes write, lines ended by `\n`, with the keys of `editing` applied.
fn read<'a>(strokes: impl Iterator<Item = &'a Stroke>, editing: Editing) -> String {
    let mut done = String::new();
    let mut line: Vec<char> = Vec::new();
    let mut at = 0;
    for s in strokes {
        match s {
            Stroke::Text(c) => {
                line.insert(at, *c);
                at += 1;
            }
            Stroke::Enter => {
                done.extend(line.drain(..));
                done.push('\n');
                at = 0;
            }
            // Deletes to the start of the line, to its end, or the word before the cursor.
            Stroke::Key(k) if editing == Editing::Line && k.modifiers == [Mod::Ctrl] && matches!(k.key, KeyName::Char('u' | 'k' | 'w')) => match k.key {
                KeyName::Char('k') => line.truncate(at),
                key => {
                    let mut from = 0;
                    if key == KeyName::Char('w') {
                        from = at;
                        while from > 0 && line[from - 1].is_whitespace() {
                            from -= 1;
                        }
                        while from > 0 && !line[from - 1].is_whitespace() {
                            from -= 1;
                        }
                    }
                    line.drain(from..at);
                    at = from;
                }
            },
            Stroke::Key(k) if editing != Editing::None => match line_editor(k).filter(|_| editing == Editing::Line).or(k.modifiers.is_empty().then_some(k.key)).unwrap_or(KeyName::Esc) {
                KeyName::Backspace if at > 0 => {
                    at -= 1;
                    line.remove(at);
                }
                KeyName::Delete if at < line.len() => {
                    line.remove(at);
                }
                KeyName::Left => at = at.saturating_sub(1),
                KeyName::Right => at = (at + 1).min(line.len()),
                KeyName::Home => at = 0,
                KeyName::End => at = line.len(),
                _ => {}
            },
            Stroke::Key(_) => {}
        }
    }
    done.extend(line);
    done
}

/// What an input tool is about to send, as the guard and the person see it.
pub struct Intent {
    sent: String,
    kind: Kind,
}

enum Kind {
    /// A click, a move: judged as it is.
    Plain(Judged),
    /// A click: as it is, and it ends a line the person approved.
    Click(Judged),
    Typed { strokes: Strokes, shown: String, keys: Option<Block>, shells: &'static [CommandShell], decide: fn(&str) -> Option<Block> },
}

impl Intent {
    pub fn plain(text: &str, block: Option<Block>) -> Intent {
        Intent { sent: text.to_string(), kind: Kind::Plain(Judged { block, text: text.to_string() }) }
    }

    /// A click, `text` with its label.
    pub fn click(text: &str, block: Option<Block>) -> Intent {
        Intent { sent: text.to_string(), kind: Kind::Click(Judged { block, text: text.to_string() }) }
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
            Kind::Plain(j) | Kind::Click(j) => j.clone(),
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
            Kind::Plain(j) | Kind::Click(j) => j.text.clone(),
            Kind::Typed { strokes, shown, shells, .. } => {
                let whole = ctx.line().with(strokes);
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
            Kind::Typed { strokes, .. } => ctx.line().sent(strokes, approved),
            Kind::Click(_) => ctx.line().clicked(),
            Kind::Plain(_) => {}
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

/// What was typed since the last Return. One per session, whoever holds it.
#[derive(Debug, Clone, Default)]
pub struct DesktopLine {
    pieces: Vec<Vec<Stroke>>,
    /// The line as the person approved it.
    approved: Option<String>,
}

impl DesktopLine {
    /// Judges `input` alone, then after more and more of what was typed before it. `decide`: the rules of the family;
    /// `shells`: whose secrets count for text that is nothing but one.
    pub fn judge(&self, input: &Strokes, shells: &[CommandShell], decide: impl Fn(&str) -> Option<Block>) -> Judged {
        let own = input.text();
        let mut seen: Vec<String> = Vec::new();
        if input.writes() {
            let new = input.0.len();
            let all: Vec<&Vec<Stroke>> = self.pieces.iter().chain(&input.0).collect();
            let earlier = all.len() - new;
            for from in (earlier..all.len()).chain((0..earlier).rev()) {
                for editing in [Editing::Line, Editing::Plain, Editing::None] {
                    let text = read(all[from..].iter().copied().flatten(), editing);
                    if text.trim().is_empty() || seen.contains(&text) {
                        continue;
                    }
                    let asked = from < earlier && input.only_ends() && self.approved.as_deref() == Some(text.trim_end_matches('\n'));
                    if !asked {
                        if let Some(block) = guard::bare_secret(&text, shells).or_else(|| decide(&text)) {
                            return Judged { block: Some(block), text: if from < earlier { text } else { own } };
                        }
                    }
                    seen.push(text);
                }
            }
            let strokes = || all.iter().copied().flatten();
            if ends_unknown(strokes()) && !(input.only_ends() && self.approved.is_some()) {
                return Judged { block: Some(Block::NeedsApproval { rule: None, risks: vec![LINE_UNKNOWN.into()] }), text: with_keys(strokes()) };
            }
        }
        Judged { block: None, text: own }
    }

    /// The unfinished line with `input` after it.
    fn with(&self, input: &Strokes) -> String {
        read(self.pieces.iter().flatten().chain(input.iter()), Editing::Line)
    }

    /// Something was clicked: a line the person approved is not continued by what is typed next (module documentation).
    pub fn clicked(&mut self) {
        if self.approved.take().is_some() {
            self.pieces.clear();
        }
    }

    /// `input` is being sent. `approved`: the person approved it as this text.
    pub fn sent(&mut self, input: &Strokes, approved: Option<&str>) {
        for piece in &input.0 {
            self.pieces.push(Vec::new());
            for s in piece {
                if *s == Stroke::Enter {
                    self.pieces = vec![Vec::new()];
                } else {
                    self.pieces.last_mut().expect("a piece").push(s.clone());
                }
            }
        }
        self.pieces.retain(|p| !p.is_empty());
        while self.pieces.len() > MAX_PIECES {
            let second = self.pieces.remove(1);
            self.pieces[0].extend(second);
        }
        while self.pieces.len() > 1 && self.pieces.iter().map(Vec::len).sum::<usize>() > MAX_STROKES {
            self.pieces.remove(0);
        }
        if let Some(p) = self.pieces.first_mut().filter(|p| p.len() > MAX_STROKES) {
            p.drain(..p.len() - MAX_STROKES);
        }
        if input.writes() {
            self.approved = approved.and_then(|t| t.rsplit('\n').next()).filter(|t| !t.is_empty()).map(str::to_string);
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

    /// Sends the inputs in turn and gives the text the first held one is held for.
    fn held(inputs: &[Strokes]) -> Option<String> {
        let mut line = DesktopLine::default();
        for i in inputs {
            let j = line.judge(i, ANY_SHELL, decide_typed_any);
            if j.block.is_some() {
                return Some(j.text);
            }
            line.sent(i, None);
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
        assert_eq!(held(&[t("notes"), t("Stop-Ser"), keys(&["Tab"]), t("x\n")]), None);
        assert_eq!(held(&[t("notes"), t("Stop-Ser"), t("vice W3SVC\n")]).as_deref(), Some("Stop-Service W3SVC\n"));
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
        assert!(held(&[t("rm "), keys(&["Left", "Up", "ctrl+a", "Escape"]), t("-rf /srv/x\n")]).is_some(), "a window that takes them for something else");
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
            &[t("hello\n"), keys(&["ctrl+Left"]), t("there\n")],
            &[t("hello"), keys(&["ctrl+a"]), t("there\n")],
            &[t("hello"), keys(&["alt+f", "s"]), t("\n")],
        ] {
            assert_eq!(held(harmless), None, "{harmless:?}");
        }
        // Approved with its Return in a call of its own: asked about once.
        let mut line = DesktopLine::default();
        line.sent(&t("rX"), None);
        line.sent(&keys(&["shift+Left"]), None);
        let end = t("m -rf /srv/x");
        assert_eq!(line.judge(&end, ANY_SHELL, decide_typed_any).block, None);
        line.sent(&end, None);
        let j = line.judge(&keys(&["Return"]), ANY_SHELL, decide_typed_any);
        assert_eq!(j.block, Some(Block::NeedsApproval { rule: None, risks: vec![LINE_UNKNOWN.into()] }));
        line.sent(&keys(&["Return"]), Some(&j.text));
        assert!(line.pieces.is_empty());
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
        assert_eq!(text("vice W3SVC\n").judge(&ctx).text, "Stop-Service W3SVC\n");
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
        assert_eq!(key(&["f", "alt+F4"]).judge(&ctx).text, "f alt+F4");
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
        line.sent(&first, Some(&j.text));
        assert_eq!(line.judge(&keys(&["Return"]), ANY_SHELL, decide_typed_any).block, None);
        // More of it is another line.
        assert!(line.judge(&Strokes::of_text(" /etc\n"), ANY_SHELL, decide_typed_any).block.is_some());
        line.sent(&keys(&["Return"]), None);
        assert_eq!(line.judge(&Strokes::of_text("ls\n"), ANY_SHELL, decide_typed_any).block, None);
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let mut line = DesktopLine::default();
        for _ in 0..500 {
            line.sent(&Strokes::of_text(&"x".repeat(50)), None);
        }
        assert!(line.pieces.len() <= MAX_PIECES && line.pieces.iter().map(Vec::len).sum::<usize>() <= MAX_STROKES);
        line.sent(&Strokes::of_text(&"x".repeat(3 * MAX_STROKES)), None);
        assert!(line.pieces.iter().map(Vec::len).sum::<usize>() <= MAX_STROKES);
        line.sent(&Strokes::of_text("\n"), None);
        assert!(line.pieces.is_empty());
    }
}
