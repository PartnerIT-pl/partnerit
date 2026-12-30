//! Shell prompts that the original's expression ([`crate::detect::DEFAULT_PROMPT_RE`], a line that ends in `# $ % > ❯ »`)
//! does not know (job-8wgj): the shapes accepted on sight, and the forms a session has learned.
//!
//! Deliberate difference from the original, where every other prompt needed an expression the user configured
//! (`AI_TMUX_PROMPT_RE`), so a login to a machine with such a prompt never became ready. The rule that decides what is in the
//! list below: a wrong "free" types a command into a question, a wrong "busy" only costs one more call. So a sign is accepted on
//! sight only when questions, menus and progress lines do not end with it, and only when the cursor stands directly after it on
//! the main screen with nothing below ([`ScreenModel::text_at_cursor`]); a program that has printed the sign and goes on
//! working leaves the cursor somewhere else.
//!
//! Left out on purpose, and therefore a matter for the proof ([`crate::TermSession::prove_prompt`]):
//! - `:` ends most questions (`Password:`, `Enter an option:`), so it counts only in the whole shape `[version][user@host]/path: `;
//! - `›`, `?` and `▸` end the questions of common question libraries;
//! - `✗`, `✔`, `⚡` and `●` end progress lines and lists of results;
//! - `→`, `⇒` and `▶` stand in "from → to" lines and in menus, so they count only after `user@host` and a path;
//! - `|`, `-`, `=`, `~`, `!`, a bare word, and any text after the prompt sign.

use regex::Regex;
use std::sync::LazyLock;

use crate::screen::ScreenModel;

/// Signs that end the prompts of shell themes and of nothing else that is common: lambda, the heavy arrows of zsh themes, the
/// heavy angle brackets, and the right-pointing separators of the "powerline" symbols (private use U+E0B0...).
const SIGN: &str = r"[λ➜➤❱⟩\x{e0b0}\x{e0b1}\x{e0b4}\x{e0b5}\x{e0b8}\x{e0bc}\x{e0c0}\x{e0c4}\x{e0c6}\x{e0c8}]\s{0,2}$";

/// The lower corner of a two-line prompt whose second line has no sign of its own (`╰─ `). Only below its upper corner.
const CORNER: &str = r"^[╰└][─━]{1,4}[╼╾]?\s{1,2}$";

/// Whole lines that are a prompt whatever words their names have.
///
/// 1. `[2.7.2-RELEASE][root@fw.example.test]/root: `, the prompt of the tcsh that firewall appliances start: the account and the
///    host in brackets, directly after them an absolute path or `~`, then the colon. A question that names an account
///    (`[adm@db01] Password: `) has a blank or no path there.
/// 2. `➜  ~ ` and `➜  site git:(main) ✗ `, a widespread zsh theme. With a bare directory and no branch it reads like a progress
///    line (`➜  Installing `), so that is left to [`PromptForm`].
/// 3. `adm@web01:~/site → `: an arrow after an account, a host and a path.
const WHOLE: &str = concat!(
    r"^(?:\[[\w .+-]{1,60}\])?\[[\w.+\\-]+@[\w.-]+\][~/][^\s:]*: {0,2}$",
    r"|^➜ {2}(?:~|\S+ git:\(\S+\)(?: ✗)?) {1,2}$",
    r"|^[\w.+\\-]+@[\w.-]+[: ][~/]\S* ?[→⇒▶►]\s{0,2}$"
);

/// Words of a question or a menu. More than the interactive patterns: they are asked only about lines that end in an unusual
/// way, where a refusal costs one call.
const QUESTION: &str = r"(?i)(\?\s*$|\b(enter|choose|choice|select|selection|option|press|confirm|continue|proceed|overwrite|answer|type|input|pin|code|key|retry|abort|yes|no|y/n|podaj|wybierz|wybór|opcj[aęi]|potwierdź|kontynuować|wpisz|tak|nie)\b)";

struct Rules {
    sign: Regex,
    corner: Regex,
    whole: Regex,
    question: Regex,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| Rules {
    sign: Regex::new(SIGN).expect("prompt signs"),
    corner: Regex::new(CORNER).expect("prompt corner"),
    whole: Regex::new(WHOLE).expect("whole prompts"),
    question: Regex::new(QUESTION).expect("question words"),
});

/// Whether `line` as a whole is a prompt whose names may contain question words.
fn whole_prompt(line: &str) -> bool {
    RULES.whole.is_match(line)
}

/// Whether the screen shows one of the unusual prompts of this module. `interactive`: the line matches the question patterns.
pub(crate) fn unusual_prompt(m: &ScreenModel, interactive: bool) -> bool {
    let Some(line) = m.text_at_cursor() else { return false };
    if whole_prompt(&line) {
        return true;
    }
    if interactive || RULES.question.is_match(&line) {
        return false;
    }
    if RULES.sign.is_match(&line) {
        return true;
    }
    RULES.corner.is_match(&line) && {
        let lines = m.visible_lines();
        let at = lines.iter().rposition(|l| !l.trim().is_empty()).unwrap_or(0);
        lines[at.saturating_sub(3)..at].iter().any(|l| l.starts_with(['╭', '┌']))
    }
}

/// Whether `line` reads like a question or a menu's request, so that it is not even tried as a prompt. A line that is a prompt as a
/// whole does not, whatever its names say.
pub fn reads_like_a_question(line: &str) -> bool {
    // `Volume name: `, `Size (GB): `: words and a colon, with nothing of a prompt (an account and host, a path, brackets). A shell with such
    // a prompt cannot be proven; the wrong way round, the test line would be the answer to a question.
    static NAMES_A_VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*[\p{L}\p{N}][\p{L}\p{N} _'",.()-]*:\s*$"#).expect("questions for a value"));
    !whole_prompt(line) && (RULES.question.is_match(line) || NAMES_A_VALUE.is_match(line))
}

#[cfg(test)]
#[test]
fn a_name_and_a_colon_ask_for_a_value() {
    for l in ["Volume name: ", "Size (GB): ", "Nazwa sieci:", "New LAN IPv4 address: ", "Enter an option: "] {
        assert!(reads_like_a_question(l), "{l}");
    }
    for l in ["10:00:00 ops ~ :: ", "[2.6.0-RELEASE][admin@fw.example.test]/root: ", "me@web01 /srv: ", "web01 ~ :: "] {
        assert!(!reads_like_a_question(l), "{l}");
    }
}

/// The form of one proven prompt: its text with only the directory and the numbers in it free to change. Made by the
/// application from the line on the screen and from what the shell said about its directory, never from an expression of an
/// agent.
#[derive(Debug, Clone)]
pub struct PromptForm {
    re: Regex,
    /// Whether a line that also matches the question patterns may still be this prompt (see [`PromptForm::of`]).
    strong: bool,
}

impl PromptForm {
    /// The form of `line`, the prompt of a shell whose directory is `dir` and whose home is `home`; `None` when so little of it is
    /// fixed that a program's question could have the same form (`: `, `-> `).
    pub fn of(line: &str, dir: &str, home: &str) -> Option<PromptForm> {
        let (re, literal, path) = Self::parts(line, dir, home)?;
        let names = literal.chars().filter(|c| c.is_alphanumeric()).count();
        let symbol = literal.chars().any(|c| !c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace()) || literal.contains('λ');
        if reads_like_a_question(line) || !(names >= 3 || symbol || path == Dir::Path) {
            return None;
        }
        Some(PromptForm { re, strong: path != Dir::Name && (names >= 3 || symbol) })
    }

    /// The form of `line` without the question whether it can be told from other lines: only to know again a prompt that was
    /// recognised by another rule.
    pub(crate) fn same_as(line: &str, dir: &str, home: &str) -> Option<PromptForm> {
        Self::parts(line, dir, home).map(|(re, _, _)| PromptForm { re, strong: false })
    }

    fn parts(line: &str, dir: &str, home: &str) -> Option<(Regex, String, Dir)> {
        let line = line.trim_end();
        if line.trim().is_empty() {
            return None;
        }
        let (at, len, path) = find_dir(line, dir, home).unwrap_or((line.len(), 0, Dir::None));
        let (before, after) = (&line[..at], &line[at + len..]);
        let any = match path {
            Dir::Path => r"[~/]\S*",
            Dir::Name => r"[^\s:]+",
            Dir::None => "",
        };
        let re = Regex::new(&format!("^{}{any}{}\\s{{0,2}}$", numbers_free(before), numbers_free(after))).ok()?;
        Some((re, format!("{before}{after}"), path))
    }

    /// Whether the screen shows this prompt: on the main screen, the cursor directly after it.
    pub fn is_shown(&self, m: &ScreenModel) -> bool {
        m.waiting_line().is_some_and(|l| self.matches(&l))
    }

    pub(crate) fn is_strong(&self) -> bool {
        self.strong
    }

    pub fn matches(&self, line: &str) -> bool {
        self.re.is_match(line)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dir {
    /// Starts with `~` or `/`.
    Path,
    /// The last part of the directory's name alone.
    Name,
    None,
}

/// Where a prompt shows the directory: the whole path, the path from the home, or its last part as a word of its own.
fn find_dir(line: &str, dir: &str, home: &str) -> Option<(usize, usize, Dir)> {
    if !dir.starts_with('/') {
        return None;
    }
    let from_home = (home.len() > 1).then(|| dir.strip_prefix(home).filter(|r| r.is_empty() || r.starts_with('/'))).flatten().map(|r| format!("~{r}"));
    // A longer name around it is another word (`/srv` in `/srv-old`).
    let word = |at: usize, len: usize| {
        let inside = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '~');
        !line[..at].chars().next_back().is_some_and(inside) && !line[at + len..].chars().next().is_some_and(inside)
    };
    let find = |what: &str| line.rmatch_indices(what).map(|(i, _)| i).find(|i| word(*i, what.len()));
    for what in from_home.iter().map(String::as_str).chain([dir]) {
        if let Some(at) = find(what) {
            return Some((at, what.len(), Dir::Path));
        }
    }
    let name = dir.rsplit('/').next().filter(|n| !n.is_empty() && !n.contains(char::is_whitespace))?;
    find(name).map(|at| (at, name.len(), Dir::Name))
}

/// `text` as an expression, its numbers free: a clock, a history number, an exit code. Not a number in a name (`web01`).
fn numbers_free(text: &str) -> String {
    static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[0-9]+\b").expect("digits"));
    DIGITS.replace_all(&regex::escape(text), "[0-9]+").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{classify_screen, PaneState, PromptPatterns};
    use crate::screen::ScreenOptions;

    fn model(text: &str) -> ScreenModel {
        let mut m = ScreenModel::new(80, 24, ScreenOptions::default());
        m.repaint(b"\x1b[H\x1b[2J");
        m.feed(text.as_bytes());
        m
    }

    fn state(text: &str) -> PaneState {
        classify_screen(&model(text), &PromptPatterns::default())
    }

    const ACCEPTED: &[&str] = &[
        "λ ",
        "~/src λ ",
        "adm@web01 ~ ➜ ",
        "➤ ",
        "web01 ❱ ",
        "~ ⟩ ",
        "\x1b[44m adm \x1b[0m\x1b[34m\u{e0b0}\x1b[0m ",
        " ~/src \u{e0b1} main \u{e0b0} ",
        "\u{e0b6}~\u{e0b4} ",
        "╭─adm@web01 ~/src\r\n╰─ ",
        "┌──(adm㉿web01)-[~]\r\n└─ ",
        "┌─[adm@web01]─[~]\r\n└──╼ ",
        "➜  ~ ",
        "➜  site git:(main) ",
        "➜  site git:(fix/a-b) ✗ ",
        "adm@web01:~/site → ",
        "adm@web01 /srv ⇒ ",
        "[2.7.2-RELEASE][root@fw.example.test]/root: ",
        "[24.7][root@login.example.test]~/token: ",
        "[root@fw]/usr/local/etc: ",
    ];

    /// Questions, menus, progress lines, pagers and unfinished commands: each stays "not free".
    const REFUSED: &[&str] = &[
        // questions
        "Password: ",
        "adm@web01's password: ",
        "[adm@web01] Password: ",
        "[sudo] password for adm: ",
        "Enter an option: ",
        "Enter the new LAN IPv4 address: ",
        "[root@fw]Enter an option: ",
        "[1.0][root@fw] /root: ",
        "Continue ➜ ",
        "Select a disk ➤ ",
        "Podaj kod ➤ ",
        "Choice λ ",
        "? Pick a color › ",
        "Name › ",
        "Username: ",
        "Overwrite? ",
        "Proceed [y/N] ",
        "Token: ",
        "ftp: ",
        "Please type yes ➜ ",
        // menus
        " 1) Reboot\r\n 2) Shell\r\n: ",
        " 1) Reboot\r\n 2) Shell\r\n",
        "❱ one\r\n  two\r\n  three",
        "  one\r\n➤ two\r\n  three\x1b[1A",
        "Disk (1-3) - ",
        "* ",
        // progress and results
        "➜  Installing ",
        "➜  Local: ",
        "a.txt → ",
        "copy a → b ",
        "tests ✗ ",
        "done ✔ ",
        "[2/5] building: ",
        "[build][adm@ci] step: ",
        "Loading modules... ",
        "50% |=====>    | ",
        "λ x: ",
        "└── ",
        "├── src\r\n└── ",
        "│ text │\r\n╰─ ",
        "┌────┐\r\n│ ok │\r\n└────┘",
        // pagers and unfinished commands
        ":",
        "--More--",
        "(END)",
        "> ",
        "quote> ",
        // the sign without the cursor directly after it
        "λ \r\n",
        "λ ls",
        "λ          ",
        "λ \x1b[?25l",
        "\x1b[?1049hλ ",
        "λ \x1b[s\r\nbelow\x1b[u",
    ];

    #[test]
    fn unusual_prompts_are_free_and_everything_like_a_question_is_not() {
        for p in ACCEPTED {
            assert_eq!(state(p), PaneState::Free, "{p:?}");
            assert_eq!(state(&format!("some output\r\n\r\n{p}")), PaneState::Free, "{p:?} after output");
            // Started command: the cursor is on the next row.
            assert_ne!(state(&format!("{p}sleep 9\r\n")), PaneState::Free, "{p:?} busy");
            assert_ne!(state(&format!("{p}ls")), PaneState::Free, "{p:?} with typed text");
        }
        for p in REFUSED {
            assert_ne!(state(p), PaneState::Free, "{p:?}");
        }
        assert!(REFUSED.len() >= 2 * ACCEPTED.len());
    }

    #[test]
    fn a_configured_expression_does_not_switch_the_shapes_off() {
        let p = PromptPatterns::new(Some("READY$")).unwrap();
        assert_eq!(classify_screen(&model("λ "), &p), PaneState::Free);
    }

    #[test]
    fn a_form_keeps_everything_but_the_directory_and_the_numbers() {
        let f = PromptForm::of("12:04 web01 ~/site :: ", "/home/adm/site", "/home/adm").unwrap();
        for yes in ["12:04 web01 ~/site :: ", "9:59 web01 ~ :: ", "00:00 web01 /etc/ssh ::"] {
            assert!(f.matches(yes), "{yes}");
        }
        for no in ["12:04 web02 ~ :: ", "12:04 web01 Password :: ", "12:04 web01 ~ a :: ", "x 12:04 web01 ~ :: ", "12:04 web01 ~ :: ls", "Password: "] {
            assert!(!f.matches(no), "{no}");
        }
        // The last part of the directory alone.
        let f = PromptForm::of("➜  site ", "/srv/site", "/home/adm").unwrap();
        assert!(f.matches("➜  tmp ") && !f.matches("➜  a b ") && !f.matches("➜ tmp ") && !f.matches("➜  Password: "));
        // No directory in it.
        let f = PromptForm::of("fw01 [ops]: ", "/root", "/root").unwrap();
        assert!(f.matches("fw01 [ops]: ") && !f.matches("fw01 [dev]: ") && !f.matches("fw22 [ops]: "));
        // The directory is not looked for inside another word.
        let f = PromptForm::of("srv-old [says]: ", "/srv", "/root").unwrap();
        assert!(f.matches("srv-old [says]: ") && !f.matches("etc-old [says]: "));
    }

    #[test]
    fn a_form_that_a_question_could_have_is_none() {
        for (line, dir) in [(": ", "/root"), ("-> ", "/root"), ("root: ", "/root"), ("", "/"), ("a: ", "/srv"), ("Enter option: ", "/srv"), ("choose: ", "/srv/choose")] {
            assert!(PromptForm::of(line, dir, "/home/adm").is_none(), "{line:?}");
        }
        assert!(PromptForm::same_as("-> ", "/root", "/root").unwrap().matches("-> "));
        assert!(PromptForm::of("/srv: ", "/srv", "/root").unwrap().matches("/etc: "));
    }
}
