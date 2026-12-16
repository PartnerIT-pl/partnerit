//! Does a local shell command line run one of a set of programs? For the hook that checks the
//! agent's own shell commands (the application passes `ssh`, `scp`, `sftp`, `sshpass`, `partnerit-core`,
//! `bd`, `tmux.sh`, `rdp.sh`).
//!
//! Built on the scanner of blast-radius and on what its `stripLead`/`driverOf`/`parseLine`
//! (`blast-radius.mjs:318-410`) see through: assignments, `env`, `command`, `exec`, `nohup`,
//! reserved words, path prefixes, variables assigned earlier in the same line, wrappers such as
//! `timeout`, `bash` and `sudo -u x`, pipelines and lists. Deliberate differences from the
//! original, which only looks for its two drivers:
//! - it takes a set of program names, compared with the last path component of the command word;
//! - the original accepts a driver at any word position when the next word is a known
//!   subcommand; a generic name has no subcommand, so here the command word is found by peeling
//!   known wrappers (with their options), and a name in argument position of any other command
//!   (`grep ssh file`, `echo ssh`, `man ssh`) is not a run;
//! - it also looks into `bash -c '…'` and other shells' command strings, `eval` of literal text,
//!   `env -S`, `watch`, `su -c`, `find -exec`, `xargs` and command substitutions;
//! - where the line cannot be seen through, it answers [`Detection::CannotTell`] instead of "no":
//!   a variable not assigned in the line (the original maps `$AITMUX` and `$RDP` to its default
//!   driver paths; the hook cannot know them), a computed command word, `eval` of computed text,
//!   a shell reading a script file or its standard input from elsewhere, `source`, and a command
//!   word that is a shell script (`*.sh`).
//!
//! Programs that run a named program internally (`rsync -e ssh`, `git` over SSH, `parallel`,
//! `make`) are outside this function: their command line does not name the program as a command.
//!
//! Windows (job-68zk, the port's own: the original guards only bash lines): [`detect_in`] with
//! [`Dialect::Windows`] reads a line the way PowerShell, `cmd` and Git Bash would, with Windows program names
//! (`C:\Windows\System32\OpenSSH\ssh.exe`, `ssh.EXE`, `& 'C:\Program Files\…\ssh.exe'` all run `ssh`). What it
//! covers and what it deliberately does not is described in [`windows`].

use std::collections::BTreeMap;

use crate::shell::{is_redirect_bare, is_redirect_joined, segments, shell_scan, split_assignment, Sep, Word};

mod windows;

pub use windows::windows_program_name;

/// Why a line cannot be seen through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unseen {
    /// The command word is a variable that the line does not assign.
    UnknownVariable(String),
    /// The command word is the output of a command substitution.
    CommandSubstitution,
    /// The command word is built from expansions (`${X:-a}b`, `$HOME/x`).
    ComputedCommand(String),
    /// A shell script file runs (`bash x.sh`, `./x.sh`, `source x`, `bash < x`).
    ScriptFile(String),
    /// `eval` of text that contains expansions.
    Eval,
    /// A shell reads commands from a pipe.
    ShellReadsStdin,
    /// After a wrapper, the next word is still an option: the wrapper's options were not understood.
    UnrecognisedOptions(String),
    /// Nesting deeper than the scanner follows.
    TooDeep,
    /// `powershell -EncodedCommand` with text that does not decode (Base64 of UTF-16LE).
    EncodedCommand,
}

/// The answer of [`detect_programs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    /// The line runs these programs (names from the set, in order of appearance).
    Runs(Vec<String>),
    /// No named program was found, but part of the line cannot be seen through.
    CannotTell(Vec<Unseen>),
    /// The line runs none of the programs.
    No,
}

/// Whether `line` would run one of `names`.
pub fn detect_programs(line: &str, names: &[&str]) -> Detection {
    detect_with(line, &|words: &[&str]| program_named(words, names))
}

/// `words[0]`'s last path component when it is one of `names`: the matcher of [`detect_programs`]. On a Windows line
/// the scanner offers `words[0]` already as [`windows_program_name`] gives it (lower case), so `names` are compared as
/// written: keep them in lower case.
pub fn program_named(words: &[&str], names: &[&str]) -> Option<String> {
    let base = basename(words.first()?);
    names.contains(&base).then(|| base.to_string())
}

/// What a [`detect_with`] matcher gets: the words of one simple command from its command word on (wrappers are offered
/// to it before they are peeled, so `sudo chromium` is offered as `["sudo", "chromium"]` and then as `["chromium"]`). It
/// answers a label for the audit log and the denial message when the command is one it looks for.
pub type Matcher<'a> = dyn Fn(&[&str]) -> Option<String> + 'a;

/// Like [`detect_programs`], with a matcher that sees the whole command (its arguments too), for rules that depend on
/// more than the program name (`npx playwright`, `chromium --remote-debugging-port=9222`, `xdg-open <URL>`). A shell
/// running a script file offers the file as a one-word command.
pub fn detect_with(line: &str, matcher: &Matcher<'_>) -> Detection {
    detect_in(line, Dialect::Posix, matcher)
}

/// Which shells may read a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// bash, sh and the other POSIX shells on Linux and macOS (WSL too). A command word whose last path component ends
    /// in `.exe` is still read as a Windows program (WSL runs Windows programs: `ssh.exe`, `cmd.exe /c`).
    Posix,
    /// A line on Windows. The hook cannot tell which shell reads it: Claude Code's `Bash` is Git Bash there, its
    /// `PowerShell` and Copilot's `powershell` are PowerShell, Codex sends its PowerShell lines as `Bash`, and OpenCode
    /// and Pi use whatever shell they find. So the line is read both ways, as PowerShell and as a POSIX line, and what
    /// either reading runs counts. Program names are Windows names ([`windows_program_name`]). The cost: what only one
    /// of the shells treats as data is a command for the other reading and is denied: a bash heredoc line `ssh host`
    /// (PowerShell reads it as a statement), a quoted name at the start of a PowerShell statement (`'ssh' | Out-File x`,
    /// bash runs `'ssh'`).
    Windows,
}

/// Like [`detect_with`], for a line read by the shells of `dialect`.
pub fn detect_in(line: &str, dialect: Dialect, matcher: &Matcher<'_>) -> Detection {
    let mut ctx = Ctx { matcher, runs: Vec::new(), unseen: Vec::new(), windows: dialect == Dialect::Windows, nested: None };
    let mut vars = BTreeMap::new();
    ctx.scan_text(line, &mut vars, 0);
    fn dedup<T: PartialEq>(v: Vec<T>) -> Vec<T> {
        let mut seen = Vec::new();
        for r in v {
            if !seen.contains(&r) {
                seen.push(r);
            }
        }
        seen
    }
    if !ctx.runs.is_empty() {
        Detection::Runs(dedup(ctx.runs))
    } else if !ctx.unseen.is_empty() {
        // A Windows line is read twice, so the same reason may be found twice.
        Detection::CannotTell(dedup(ctx.unseen))
    } else {
        Detection::No
    }
}

/// Offers the simple command `words` (without its redirections and leading assignments) to `matcher` as [`detect_in`]
/// does, and hands every command text inside it (`sh -c '…'`, `eval '…'`, `watch '…'`) to `nested` with whether that text
/// is for a Windows shell, instead of reading it. For [`crate::output`], which follows where each output goes.
pub(crate) fn detect_command(words: Vec<Word>, vars: &BTreeMap<String, String>, windows: bool, matcher: &Matcher<'_>, nested: &dyn Fn(&str, bool)) {
    Ctx { matcher, runs: Vec::new(), unseen: Vec::new(), windows, nested: Some(nested) }.command(words, vars, None, 0);
}

const MAX_DEPTH: usize = 12;
const SHELLS: [&str; 8] = ["bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish"];
/// Reserved words that may precede a command (only unquoted).
pub(crate) const RESERVED: [&str; 12] = ["then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "coproc", "[["];
pub(crate) const DECLARATIONS: [&str; 5] = ["export", "local", "declare", "readonly", "typeset"];

struct Ctx<'a> {
    matcher: &'a Matcher<'a>,
    runs: Vec<String>,
    unseen: Vec<Unseen>,
    /// The text being read is a Windows line ([`Dialect::Windows`]), or PowerShell or `cmd` text reached from a POSIX
    /// line (`powershell.exe -Command` in WSL).
    windows: bool,
    /// Takes the command texts inside the command instead of [`Ctx::scan_text`] ([`detect_command`]).
    nested: Option<&'a dyn Fn(&str, bool)>,
}

/// Last path component.
fn basename(w: &str) -> &str {
    w.rsplit('/').next().unwrap_or(w)
}

/// `NAME=value` with the `NAME=` part unquoted (bash's rule for an assignment).
pub(crate) fn assignment(w: &Word) -> Option<(String, String)> {
    let (name, value) = split_assignment(&w.w)?;
    let eq_pos = name.chars().count();
    if w.quote_start.is_some_and(|q| q <= eq_pos) {
        return None;
    }
    Some((name.to_string(), value.to_string()))
}

/// `$NAME` or `${NAME}`.
fn simple_variable(w: &str) -> Option<&str> {
    let inner = w.strip_prefix('$')?;
    let inner = match inner.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}')?,
        None => inner,
    };
    let mut chars = inner.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(inner)
}

/// `$(…)` starting at `t[i]` (`$`, `(`): the body and the index after the closing parenthesis.
fn take_dollar_paren(t: &[char], i: usize) -> (String, usize) {
    let mut depth = 1;
    let mut j = i + 2;
    while j < t.len() && depth > 0 {
        match t[j] {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    let end = if depth == 0 { j - 1 } else { t.len() };
    (t[i + 2..end].iter().collect(), j)
}

/// `` `…` `` starting at `t[i]`: the body and the index after the closing backtick.
fn take_backtick(t: &[char], i: usize) -> (String, usize) {
    let mut j = i + 1;
    while j < t.len() && t[j] != '`' {
        if t[j] == '\\' {
            j += 1;
        }
        j += 1;
    }
    (t[i + 1..j.min(t.len())].iter().collect(), j + 1)
}

/// Substitutions in a heredoc body with an unquoted delimiter (quotes are plain text there).
fn body_substitutions(body: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        match body[i] {
            '\\' => i += 1,
            '$' if body.get(i + 1) == Some(&'(') => {
                let (inner, next) = take_dollar_paren(body, i);
                out.push(inner);
                i = next;
                continue;
            }
            '`' => {
                let (inner, next) = take_backtick(body, i);
                out.push(inner);
                i = next;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Bodies of the command substitutions the shell would run: `$(…)` and `` `…` `` outside single
/// quotes (also inside double quotes, which the scanner keeps as one word) and in heredoc bodies
/// with an unquoted delimiter. Comments and bodies of heredocs with a quoted delimiter are skipped.
fn substitutions(text: &str) -> Vec<String> {
    substitution_spans(&text.chars().collect::<Vec<_>>(), false).into_iter().map(|s| s.body).collect()
}

/// A command substitution in a line.
pub(crate) struct Span {
    /// Characters of the line it takes; for one in a heredoc body the empty range behind the heredoc's delimiter.
    pub range: std::ops::Range<usize>,
    pub body: String,
    pub heredoc: bool,
}

/// The substitutions of [`substitutions`] with their places; with `process` also `<(…)`.
pub(crate) fn substitution_spans(t: &[char], process: bool) -> Vec<Span> {
    let n = t.len();
    let mut out: Vec<Span> = Vec::new();
    let span = |range, body| Span { range, body, heredoc: false };
    let mut in_double = false;
    // Heredocs waiting for the end of the line: delimiter, `<<-`, body expanded, where the delimiter ends.
    let mut pending: Vec<(String, bool, bool, usize)> = Vec::new();
    let mut i = 0;
    while i < n {
        let c = t[i];
        if in_double {
            match c {
                '\\' => i += 1,
                '"' => in_double = false,
                '$' if t.get(i + 1) == Some(&'(') => {
                    let (inner, next) = take_dollar_paren(t, i);
                    out.push(span(i..next.min(n), inner));
                    i = next;
                    continue;
                }
                '`' => {
                    let (inner, next) = take_backtick(t, i);
                    out.push(span(i..next.min(n), inner));
                    i = next;
                    continue;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        match c {
            '\\' => i += 1,
            '\'' => {
                i = t[i + 1..].iter().position(|&x| x == '\'').map(|p| p + i + 1).unwrap_or(n);
            }
            '"' => in_double = true,
            '#' if i == 0 || matches!(t[i - 1], ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')') => {
                while i < n && t[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            // A here-string is no heredoc, but its second `<` starts one below, so the guards do not see a substitution in it.
            // Corrected only for the reading of outputs (`process`): which commands are held is decided elsewhere.
            '<' if process && t[i..].starts_with(&['<', '<', '<']) => {
                i += 3;
                continue;
            }
            '<' if t.get(i + 1) == Some(&'<') && t.get(i + 2) != Some(&'<') => {
                let mut k = i + 2;
                let strip = t.get(k) == Some(&'-');
                if strip {
                    k += 1;
                }
                while matches!(t.get(k), Some(' ' | '\t')) {
                    k += 1;
                }
                let mut delim = String::new();
                let mut quoted = false;
                while k < n && !(crate::shell::is_js_space(t[k]) || matches!(t[k], ';' | '&' | '|' | '(' | ')' | '<' | '>')) {
                    if matches!(t[k], '\'' | '"' | '\\') {
                        quoted = true;
                    } else {
                        delim.push(t[k]);
                    }
                    k += 1;
                }
                if !delim.is_empty() {
                    pending.push((delim, strip, !quoted, k));
                }
                i = k;
                continue;
            }
            '\n' if !pending.is_empty() => {
                let mut k = i + 1;
                for (delim, strip, expands, at) in pending.drain(..) {
                    let mut body: Vec<char> = Vec::new();
                    while k < n {
                        let end = t[k..].iter().position(|&x| x == '\n').map(|p| p + k).unwrap_or(n);
                        let line = &t[k..end];
                        let cmp = if strip { &line[line.iter().take_while(|&&x| x == '\t').count()..] } else { line };
                        k = end + 1;
                        if cmp.iter().copied().eq(delim.chars()) {
                            break;
                        }
                        body.extend_from_slice(line);
                        body.push('\n');
                    }
                    if expands {
                        out.extend(body_substitutions(&body).into_iter().map(|body| Span { range: at..at, body, heredoc: true }));
                    }
                }
                i = k;
                continue;
            }
            '$' | '<' if t.get(i + 1) == Some(&'(') && (c == '$' || process) => {
                let (inner, next) = take_dollar_paren(t, i);
                out.push(span(i..next.min(n), inner));
                i = next;
                continue;
            }
            '`' => {
                let (inner, next) = take_backtick(t, i);
                out.push(span(i..next.min(n), inner));
                i = next;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The leading options of a wrapper, parsed: letters that take a value (attached or the next
/// word), long options that take the next word. Ends at `--` (counted) or the first non-option.
struct Options {
    len: usize,
    shorts: Vec<(char, Option<String>)>,
    longs: Vec<(String, Option<String>)>,
}

impl Options {
    fn parse(words: &[Word], value_letters: &str, long_with_value: &[&str]) -> Options {
        let mut o = Options { len: 0, shorts: Vec::new(), longs: Vec::new() };
        while let Some(w) = words.get(o.len) {
            let w = w.w.as_str();
            if w == "--" {
                o.len += 1;
                break;
            }
            if !w.starts_with('-') || w == "-" {
                break;
            }
            o.len += 1;
            if let Some(long) = w.strip_prefix("--") {
                match long.split_once('=') {
                    Some((name, value)) => o.longs.push((name.to_string(), Some(value.to_string()))),
                    None if long_with_value.contains(&long) => {
                        o.longs.push((long.to_string(), words.get(o.len).map(|x| x.w.clone())));
                        o.len += 1;
                    }
                    None => o.longs.push((long.to_string(), None)),
                }
                continue;
            }
            let cluster: Vec<char> = w[1..].chars().collect();
            for (k, &c) in cluster.iter().enumerate() {
                if value_letters.contains(c) {
                    let value = if k + 1 < cluster.len() {
                        Some(cluster[k + 1..].iter().collect())
                    } else {
                        let v = words.get(o.len).map(|x| x.w.clone());
                        o.len += 1;
                        v
                    };
                    o.shorts.push((c, value));
                    break;
                }
                o.shorts.push((c, None));
            }
        }
        o.len = o.len.min(words.len());
        o
    }

    fn short(&self, c: char) -> Option<&Option<String>> {
        self.shorts.iter().find(|(x, _)| *x == c).map(|(_, v)| v)
    }

    fn long(&self, name: &str) -> Option<&Option<String>> {
        self.longs.iter().find(|(x, _)| x == name).map(|(_, v)| v)
    }

    fn has(&self, c: char, long: &str) -> bool {
        self.short(c).is_some() || self.long(long).is_some()
    }
}

/// Removes the wrapper's leading options; returns them.
fn skip_options(words: &mut Vec<Word>, value_letters: &str, long_with_value: &[&str]) -> Options {
    let o = Options::parse(words, value_letters, long_with_value);
    words.drain(..o.len);
    o
}

fn strip_assignments(words: &mut Vec<Word>) {
    while words.first().is_some_and(|w| assignment(w).is_some()) {
        words.remove(0);
    }
}

impl Ctx<'_> {
    /// Reads `text` as a POSIX line and, on Windows, also as PowerShell ([`Dialect::Windows`]). Nested command text
    /// (`bash -c`, `powershell -Command`, `cmd /c`, `eval`) comes back here, so it is read the same way.
    fn scan_text(&mut self, text: &str, vars: &mut BTreeMap<String, String>, depth: usize) {
        if let Some(nested) = self.nested {
            nested(text, self.windows);
            return;
        }
        self.scan_posix(text, vars, depth);
        if self.windows {
            self.scan_powershell(text, &mut BTreeMap::new(), depth);
        }
    }

    /// The name a command word runs, for the wrappers below and for the matcher: on a Windows line (or for a word that
    /// ends in `.exe` on a POSIX line, a Windows program in WSL) [`windows_program_name`], otherwise the last path
    /// component as written.
    fn command_name(&self, w: &str) -> (String, bool) {
        let base = basename(w);
        if self.windows || base.to_ascii_lowercase().trim_end_matches(['.', ' ']).ends_with(".exe") {
            (windows_program_name(w), true)
        } else {
            (base.to_string(), false)
        }
    }

    fn scan_posix(&mut self, text: &str, vars: &mut BTreeMap<String, String>, depth: usize) {
        if depth > MAX_DEPTH {
            self.unseen.push(Unseen::TooDeep);
            return;
        }
        for sub in substitutions(text) {
            self.scan_text(&sub, &mut vars.clone(), depth + 1);
        }
        let mut prev: Option<Sep> = None;
        for seg in segments(&shell_scan(text, true)) {
            self.scan_simple_command(&seg.words, vars, prev, depth);
            prev = seg.sep;
        }
    }

    fn scan_simple_command(&mut self, words: &[Word], vars: &mut BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        let mut scope = vars.clone();
        let mut assigned = Vec::new();
        let mut i = 0;
        while i < words.len() {
            let w = &words[i];
            if let Some((name, value)) = assignment(w) {
                scope.insert(name.clone(), value.clone());
                assigned.push((name, value));
            } else if !w.q && (RESERVED.contains(&w.w.as_str()) || DECLARATIONS.contains(&w.w.as_str())) {
                // `export X=ssh`, `declare -x X=ssh`: the options of a declaration are skipped too.
                if DECLARATIONS.contains(&w.w.as_str()) {
                    while words.get(i + 1).is_some_and(|x| x.w.starts_with('-')) {
                        i += 1;
                    }
                }
            } else {
                break;
            }
            i += 1;
        }
        if i == words.len() {
            // Only assignments: they hold for the rest of the line (`X=ssh; $X -V`).
            vars.extend(assigned);
            return;
        }
        self.command(words[i..].to_vec(), &scope, prev, depth);
    }

    /// Finds the command word of `words`, peeling wrappers, and records what it runs.
    fn command(&mut self, words: Vec<Word>, scope: &BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        // Redirections: drop them, but keep here-strings and note a stdin redirection (for a shell).
        let mut herestrings = Vec::new();
        let mut stdin_file = false;
        let mut words: Vec<Word> = {
            let mut kept = Vec::new();
            let mut k = 0;
            while k < words.len() {
                let w = &words[k];
                if !w.q && w.w == "<<<" {
                    if let Some(next) = words.get(k + 1) {
                        herestrings.push(next.w.clone());
                    }
                    k += 2;
                    continue;
                }
                if !w.q && w.w.starts_with("<<<") {
                    herestrings.push(w.w[3..].to_string());
                    k += 1;
                    continue;
                }
                let input = w.w.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with('<');
                if !w.q && is_redirect_bare(&w.w) {
                    stdin_file |= input;
                    k += 2;
                    continue;
                }
                if !w.q && is_redirect_joined(&w.w) {
                    stdin_file |= input;
                    k += 1;
                    continue;
                }
                kept.push(w.clone());
                k += 1;
            }
            kept
        };
        let mut resolutions = 0;
        let mut peeled = false;
        loop {
            let Some(first) = words.first().cloned() else { return };
            if peeled && first.w.starts_with('-') && first.w != "-" {
                self.unseen.push(Unseen::UnrecognisedOptions(first.w.clone()));
                return;
            }
            if !first.q && RESERVED.contains(&first.w.as_str()) {
                words.remove(0);
                continue;
            }
            if let Some(name) = simple_variable(&first.w) {
                resolutions += 1;
                if resolutions > MAX_DEPTH {
                    self.unseen.push(Unseen::TooDeep);
                    return;
                }
                match scope.get(name) {
                    Some(value) => {
                        // Word splitting of the unquoted expansion.
                        let parts: Vec<Word> = value.split([' ', '\t', '\n']).filter(|p| !p.is_empty()).map(Word::plain).collect();
                        words.splice(0..1, parts);
                        continue;
                    }
                    None => {
                        self.unseen.push(Unseen::UnknownVariable(name.to_string()));
                        return;
                    }
                }
            }
            let w = first.w.as_str();
            if w == "$" || w.starts_with("$(") || w.contains('`') {
                self.unseen.push(Unseen::CommandSubstitution);
                return;
            }
            let (name, windows) = self.command_name(w);
            let base = name.as_str();
            let mut plain: Vec<&str> = words.iter().map(|x| x.w.as_str()).collect();
            if windows {
                // The matcher gets the Windows name (`ssh`, not `C:\…\SSH.EXE`), so its labels stay the plain names.
                plain[0] = base;
            }
            if let Some(label) = (self.matcher)(&plain) {
                self.runs.push(label);
                return;
            }
            if w.contains('$') || (windows && w.contains('%')) {
                // `%X%` is a variable of `cmd`.
                self.unseen.push(Unseen::ComputedCommand(w.to_string()));
                return;
            }
            peeled = true;
            if windows {
                match self.windows_wrapper(base, &mut words, depth) {
                    windows::Wrapped::Done => return,
                    windows::Wrapped::Peeled => continue,
                    windows::Wrapped::No => {}
                }
            }
            match base {
                "sudo" => {
                    words.remove(0);
                    let o = skip_options(
                        &mut words,
                        "ugCDhprtTU",
                        &["user", "group", "host", "prompt", "chdir", "role", "type", "close-from", "other-user", "command-timeout"],
                    );
                    if o.has('e', "edit") || o.has('l', "list") || o.has('v', "validate") || o.has('k', "reset-timestamp") {
                        return;
                    }
                    strip_assignments(&mut words);
                    if words.is_empty() && (o.has('i', "login") || o.has('s', "shell")) {
                        // A login shell reading its standard input (a heredoc the scanner did not keep).
                        self.unseen.push(Unseen::ShellReadsStdin);
                        return;
                    }
                }
                "doas" => {
                    words.remove(0);
                    let o = skip_options(&mut words, "uC", &[]);
                    if words.is_empty() && o.short('s').is_some() {
                        self.unseen.push(Unseen::ShellReadsStdin);
                        return;
                    }
                }
                "env" => {
                    words.remove(0);
                    // `env -` is `env -i`.
                    while words.first().is_some_and(|x| x.w == "-") {
                        words.remove(0);
                    }
                    let o = skip_options(&mut words, "uCS", &["unset", "chdir", "split-string"]);
                    // `env -S 'ssh -V'` / `--split-string=…`: the string is split into words.
                    if let Some(value) = o.short('S').or_else(|| o.long("split-string")) {
                        let rest: Vec<String> = words.iter().map(|x| x.w.clone()).collect();
                        let text = std::iter::once(value.clone().unwrap_or_default()).chain(rest).collect::<Vec<_>>().join(" ");
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                        return;
                    }
                    while words.first().is_some_and(|x| x.w == "-") {
                        words.remove(0);
                    }
                    strip_assignments(&mut words);
                }
                "command" => {
                    words.remove(0);
                    let o = skip_options(&mut words, "", &[]);
                    if o.short('v').is_some() || o.short('V').is_some() {
                        return; // `command -v ssh` only looks the name up
                    }
                }
                "exec" => {
                    words.remove(0);
                    skip_options(&mut words, "a", &[]);
                }
                "nohup" | "setsid" | "unbuffer" => {
                    words.remove(0);
                    skip_options(&mut words, "", &[]);
                }
                "time" => {
                    words.remove(0);
                    skip_options(&mut words, "of", &["output", "format"]);
                }
                "stdbuf" => {
                    words.remove(0);
                    skip_options(&mut words, "ioe", &["input", "output", "error"]);
                }
                "nice" => {
                    words.remove(0);
                    skip_options(&mut words, "n", &["adjustment"]);
                }
                "ionice" => {
                    words.remove(0);
                    skip_options(&mut words, "cnpPu", &["class", "classdata", "pid", "pgid", "uid"]);
                }
                "timeout" => {
                    words.remove(0);
                    skip_options(&mut words, "sk", &["signal", "kill-after"]);
                    if !words.is_empty() {
                        words.remove(0); // the duration
                    }
                }
                "chrt" | "taskset" => {
                    words.remove(0);
                    let o = skip_options(&mut words, if base == "chrt" { "TPD" } else { "" }, &["sched-runtime", "sched-period", "sched-deadline"]);
                    if o.has('p', "pid") {
                        return; // acts on a running process
                    }
                    if !words.is_empty() {
                        words.remove(0); // priority or CPU mask
                    }
                }
                "flock" => {
                    words.remove(0);
                    skip_options(&mut words, "wE", &["timeout", "wait", "conflict-exit-code"]);
                    if !words.is_empty() {
                        words.remove(0); // the lock file
                    }
                    // `flock FILE -c COMMAND` runs COMMAND through `sh -c`.
                    let first = words.first().map(|x| x.w.clone()).unwrap_or_default();
                    let text = if first == "-c" || first == "--command" {
                        words.get(1).map(|x| x.w.clone())
                    } else {
                        first.strip_prefix("--command=").map(str::to_string)
                    };
                    if let Some(text) = text {
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                        return;
                    }
                }
                "xargs" => {
                    words.remove(0);
                    skip_options(&mut words, "adEILnPs", &["arg-file", "delimiter", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"]);
                }
                "watch" => {
                    words.remove(0);
                    let o = skip_options(&mut words, "nq", &["interval", "equexit"]);
                    if !o.has('x', "exec") {
                        // watch passes the rest to `sh -c`
                        let text = words.iter().map(|x| x.w.as_str()).collect::<Vec<_>>().join(" ");
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                        return;
                    }
                }
                "su" | "runuser" => {
                    words.remove(0);
                    let o = Options::parse(&words, "ugGsc", &["user", "group", "supp-group", "shell", "command"]);
                    if let Some(text) = o.short('c').or_else(|| o.long("command")) {
                        self.scan_text(&text.clone().unwrap_or_default(), &mut scope.clone(), depth + 1);
                        return;
                    }
                    if base == "runuser" && o.has('u', "user") {
                        // `runuser -u USER [--] COMMAND`
                        words.drain(..o.len);
                        continue;
                    }
                    // `su [-] USER -c COMMAND`: su hands the arguments after the user to the shell.
                    if let Some(p) = words.iter().position(|x| x.w == "-c" || x.w == "--command" || x.w.starts_with("--command=")) {
                        let text = match words[p].w.strip_prefix("--command=") {
                            Some(v) => v.to_string(),
                            None => words.get(p + 1).map(|x| x.w.clone()).unwrap_or_default(),
                        };
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                        return;
                    }
                    // A shell as another user reads its standard input (interactive or a heredoc
                    // the scanner did not keep).
                    self.unseen.push(Unseen::ShellReadsStdin);
                    return;
                }
                "find" => {
                    let mut k = 1;
                    while k < words.len() {
                        if matches!(words[k].w.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                            let end = words[k + 1..].iter().position(|x| x.w == ";" || x.w == "+").map(|p| p + k + 1).unwrap_or(words.len());
                            self.command(words[k + 1..end].to_vec(), scope, None, depth + 1);
                            k = end;
                        }
                        k += 1;
                    }
                    return;
                }
                "source" | "." => {
                    if let Some(file) = words.get(1) {
                        self.unseen.push(Unseen::ScriptFile(file.w.clone()));
                    }
                    return;
                }
                "eval" => {
                    let text = words[1..].iter().map(|x| x.w.as_str()).collect::<Vec<_>>().join(" ");
                    if text.contains('$') || text.contains('`') {
                        self.unseen.push(Unseen::Eval);
                    } else {
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                    }
                    return;
                }
                "function" => {
                    words.drain(..2.min(words.len()));
                }
                _ if SHELLS.contains(&base) => {
                    self.shell(&words, scope, prev, &herestrings, stdin_file, depth);
                    return;
                }
                _ if base.ends_with(".sh") || base.ends_with(".bash") || base.ends_with(".zsh") => {
                    self.unseen.push(Unseen::ScriptFile(w.to_string()));
                    return;
                }
                // A PowerShell or batch script (the name has lost `.bat`, so the word is checked).
                _ if windows && (base.ends_with(".ps1") || w.to_ascii_lowercase().trim_end_matches(['.', ' ']).ends_with(".bat")) => {
                    self.unseen.push(Unseen::ScriptFile(w.to_string()));
                    return;
                }
                _ => return, // any other program: its arguments are data
            }
        }
    }

    /// A shell: `-c` text is scanned, a script file named in the set is a run, any other script
    /// file or a piped standard input cannot be seen through.
    fn shell(&mut self, words: &[Word], scope: &BTreeMap<String, String>, prev: Option<Sep>, herestrings: &[String], stdin_file: bool, depth: usize) {
        let mut command_mode = false;
        let mut i = 1;
        while i < words.len() {
            let w = words[i].w.as_str();
            if w == "--" || w == "-" {
                i += 1;
                break;
            }
            if let Some(long) = w.strip_prefix("--") {
                i += if matches!(long, "rcfile" | "init-file") { 2 } else { 1 };
                continue;
            }
            if (w.starts_with('-') || w.starts_with('+')) && w.len() > 1 {
                let cluster = &w[1..];
                if cluster.contains('c') {
                    command_mode = true;
                }
                i += if cluster.contains('o') || cluster.contains('O') { 2 } else { 1 };
                continue;
            }
            break;
        }
        if command_mode {
            if let Some(text) = words.get(i) {
                self.scan_text(&text.w.clone(), &mut scope.clone(), depth + 1);
            }
            return;
        }
        if let Some(script) = words.get(i) {
            if let Some(label) = (self.matcher)(&[script.w.as_str()]) {
                self.runs.push(label);
            } else {
                self.unseen.push(Unseen::ScriptFile(script.w.clone()));
            }
            return;
        }
        for h in herestrings {
            self.scan_text(h, &mut scope.clone(), depth + 1);
        }
        if !herestrings.is_empty() {
            return;
        }
        if stdin_file {
            self.unseen.push(Unseen::ScriptFile("<standard input redirection>".into()));
        } else if prev == Some(Sep::Pipe) || !crate::shell::SHELLS.contains(&self.command_name(&words[0].w).0.as_str()) {
            // The scanner keeps heredoc bodies only for bash, sh, zsh and dash; for another shell
            // the body is hidden from it.
            self.unseen.push(Unseen::ShellReadsStdin);
        }
        // Otherwise: a heredoc (its body is code, the scanner keeps it) or an interactive shell.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posix::PosixRisk;

    const APP: [&str; 8] = ["ssh", "scp", "sftp", "sshpass", "partnerit-core", "bd", "tmux.sh", "rdp.sh"];

    fn runs(line: &str) -> Vec<String> {
        match detect_programs(line, &APP) {
            Detection::Runs(v) => v,
            other => panic!("{line:?}: expected a run, got {other:?}"),
        }
    }

    fn no(line: &str) {
        assert_eq!(detect_programs(line, &APP), Detection::No, "{line:?}");
    }

    fn cannot(line: &str) {
        assert!(matches!(detect_programs(line, &APP), Detection::CannotTell(_)), "{line:?}: {:?}", detect_programs(line, &APP));
    }

    // The bypasses of plain deny rules found by the stage 0 hook spike.
    #[test]
    fn spike_bypasses() {
        assert_eq!(runs("bash -c 'ssh -V'"), ["ssh"]);
        assert_eq!(runs("env ssh -V"), ["ssh"]);
        assert_eq!(runs("X=ssh; $X -V"), ["ssh"]);
        assert_eq!(runs("/usr/bin/ssh -V"), ["ssh"]);
        assert_eq!(runs("~/.claude/skills/tmux/tmux.sh run 'uptime'"), ["tmux.sh"]);
    }

    #[test]
    fn wrappers_and_lists() {
        assert_eq!(runs("timeout 60 ssh h"), ["ssh"]);
        assert_eq!(runs("echo h | xargs -n1 ssh"), ["ssh"]);
        assert_eq!(runs("sudo -u root -- scp a h:b"), ["scp"]);
        assert_eq!(runs("nohup nice -n 5 sftp h &"), ["sftp"]);
        assert_eq!(runs("ls && { partnerit-core serve; }"), ["partnerit-core"]);
        assert_eq!(runs("command bd ready"), ["bd"]);
        assert_eq!(runs("exec -a x ssh h"), ["ssh"]);
        assert_eq!(runs("FOO=1 BAR=2 'ssh' h"), ["ssh"]);
        assert_eq!(runs("\\ssh h"), ["ssh"]);
        assert_eq!(runs("sh -lc \"bash -c 'ssh h'\""), ["ssh"]);
        assert_eq!(runs("echo \"$(ssh h cat /etc/x)\""), ["ssh"]);
        assert_eq!(runs("echo `sshpass -p x ssh h`"), ["sshpass"]);
        assert_eq!(runs("find . -name x -exec scp {} h: \\;"), ["scp"]);
        assert_eq!(runs("env -S 'ssh -V'"), ["ssh"]);
        assert_eq!(runs("eval \"ssh h\""), ["ssh"]);
        assert_eq!(runs("watch -n 5 ssh h uptime"), ["ssh"]);
        assert_eq!(runs("su - bob -c 'ssh h'"), ["ssh"]);
        assert_eq!(runs("bash <<'EOF'\nssh h\nEOF"), ["ssh"]);
        assert_eq!(runs("bash <<< 'ssh h'"), ["ssh"]);
        assert_eq!(runs("export T=/x/rdp.sh; $T exec 'Get-Date'"), ["rdp.sh"]);
        assert_eq!(runs("X=\"ssh -V\"; $X"), ["ssh"]);
        assert_eq!(runs("bash ~/.claude/skills/tmux/tmux.sh start 'x'"), ["tmux.sh"]);
        assert_eq!(runs("if ssh h true; then echo ok; fi"), ["ssh"]);
        assert_eq!(runs("for h in a b; do ssh $h; done"), ["ssh"]);
        assert_eq!(runs("function f { ssh h; }"), ["ssh"]);
        assert_eq!(runs("2>/dev/null ssh h"), ["ssh"]);
    }

    // Ported from blast-radius.test.ts, "tmux: ścieżka, ~, $AITMUX, ${AITMUX}, prefiks sesji, bash,
    // export" and the driver lines of "lokalnie: …". The original treats an unassigned `$AITMUX`
    // as its default driver path; here that is "cannot tell" (deliberate, see the module comment).
    #[test]
    fn driver_lines_of_the_original_tests() {
        let drivers = ["tmux.sh", "rdp.sh"];
        let runs = |l: &str| detect_programs(l, &drivers) == Detection::Runs(vec!["tmux.sh".into()]);
        let cannot = |l: &str| matches!(detect_programs(l, &drivers), Detection::CannotTell(ref u) if u.iter().any(|x| matches!(x, Unseen::UnknownVariable(v) if v == "AITMUX")));
        assert!(runs("~/.claude/skills/tmux/tmux.sh run \"rm -rf build\""));
        assert!(runs("/home/u/.agents/skills/tmux/tmux.sh run \"rm -rf build\""));
        assert!(runs("bash ~/.claude/skills/tmux/tmux.sh start \"rm -rf build\" 2>&1 | tail -3"));
        assert!(runs("T=~/.claude/skills/tmux/tmux.sh; $T run -f \"uptime\""));
        assert!(cannot("AI_TMUX_SESSION=ai-x $AITMUX run \"rm -rf build\""));
        assert!(cannot("${AITMUX} run -t 30 \"rm -rf build\""));
        assert!(cannot("export AI_TMUX_SESSION=ai-y; $AITMUX run 'rm -rf build' && echo gotowe"));
        assert!(cannot("timeout 60 $AITMUX run --force \"uptime\""));
        assert_eq!(
            detect_programs("AI_RDP_SESSION=ai-dc01 ~/.claude/skills/win-rdp/rdp.sh exec \"Remove-Item .\\stare -Recurse\"", &drivers),
            Detection::Runs(vec!["rdp.sh".into()])
        );
        // The local part of a mixed line is classified on its own: only `rm -rf dist` is local.
        let local = crate::guard::assess_local("$AITMUX run \"rm -rf build\" && rm -rf dist");
        assert!(matches!(&local[..], [PosixRisk::Remove { targets, .. }] if targets == &["dist"]));
    }

    #[test]
    fn names_as_data_are_not_runs() {
        no("grep ssh /etc/services");
        no("echo ssh");
        no("man ssh");
        no("cat ~/.ssh/config");
        no("command -v ssh");
        no("which partnerit-core");
        no("ls -la");
        no("echo '$(ssh h)'");
        no("cat <<EOF\nssh h\nEOF");
        no("sshd -t");
        no("git commit -m 'use ssh'");
    }

    // Cases found in review: each answered "no" before.
    #[test]
    fn review_cases() {
        assert_eq!(runs("# don't\nx=\"$(ssh h id)\""), ["ssh"]);
        assert_eq!(runs("cat <<EOF\nit's\nEOF\nx=\"$(ssh h id)\""), ["ssh"]);
        assert_eq!(runs("cat <<EOF\n$(ssh h id)\nEOF"), ["ssh"]);
        no("cat <<'EOF'\n$(ssh h id)\nEOF");
        assert_eq!(runs("time -p ssh h"), ["ssh"]);
        assert_eq!(runs("env - ssh h"), ["ssh"]);
        assert_eq!(runs("env ssh -S none h"), ["ssh"]);
        assert_eq!(runs("flock /tmp/l ssh -c aes256-ctr h"), ["ssh"]);
        assert_eq!(runs("flock /tmp/l -c 'ssh h'"), ["ssh"]);
        assert_eq!(runs("runuser -u bob -- ssh -c aes256-ctr h"), ["ssh"]);
        assert_eq!(runs("taskset --cpu-list 0 ssh h"), ["ssh"]);
        no("taskset -p 1234");
        cannot("ksh <<EOF\nssh h\nEOF");
        cannot("sudo -i <<EOF\nssh h\nEOF");
        cannot("su - bob <<EOF\nssh h\nEOF");
        assert_eq!(runs("sudo --frobnicate ssh h"), ["ssh"]);
        cannot("nohup -- -x ssh h");
        no("echo it's # $(ssh h)");
    }

    #[test]
    fn cannot_tell() {
        cannot("$AITMUX run 'uptime'");
        cannot("timeout 60 $AITMUX run --force uptime");
        cannot("${RDP} exec 'Get-Date'");
        cannot("bash deploy.sh");
        cannot("./deploy.sh");
        cannot("source ./env.sh");
        cannot("eval \"$CMD\"");
        cannot("$(which ssh) -V");
        cannot("curl -s https://example.invalid/x | bash");
        cannot("bash < script");
        cannot("${X:-ssh} -V");
        // A run elsewhere in the line wins over a part that cannot be seen through.
        assert_eq!(detect_programs("$X; ssh h", &APP), Detection::Runs(vec!["ssh".into()]));
    }
}
