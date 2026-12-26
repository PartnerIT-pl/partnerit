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

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::reading::{scan, substitution_spans};
use crate::shell::{is_redirect_bare, is_redirect_joined, segments, split_assignment, unquoted_operator, Sep, Word};

mod risks;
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
    /// Nesting deeper than the scanner follows, or more work than [`WORK_PER_CHARACTER`] allows.
    TooDeep,
    /// A `$(…)` or `<(…)` without its end: which of the text it contains is not known.
    Unclosed,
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
    let mut ctx = Ctx::new(matcher, dialect == Dialect::Windows, line.len());
    ctx.scan_text(line, &mut BTreeMap::new(), 0);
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

/// Like [`detect_in`], for the rules that hold a command: reads also what only may run. `true` when a part of the line was not
/// read, because it is nested too deep, takes too much work or is an encoded text that does not decode: then it has to be held
/// as it is.
///
/// What it reads besides, in [`risks`]: a command word that the line does not tell, commands in the arguments of programs that
/// run them (`git bisect run`, `parallel`, `awk`), and the text behind a quote or a `${` that has no end. The terminal may already be inside a string
/// that this quote ends.
pub(crate) fn detect_risks(line: &str, dialect: Dialect, matcher: &Matcher<'_>) -> bool {
    read_risks(line, dialect, &RefCell::default(), matcher).unread
}

/// What a matcher may ask about the command that it judges.
#[derive(Default, Clone)]
pub(crate) struct Input {
    /// The text that the line writes to its standard input, when it tells it.
    pub text: Option<String>,
    /// The command stands behind `xargs` and was judged with the words that `xargs` gives it before: this reading, without them, may
    /// find a risk, but says nothing about what the command changes for the rest of the line.
    pub again: bool,
    /// With `again`: the line shows all the words that `xargs` gives.
    pub shown: bool,
}

/// What [`read_risks`] could not judge.
pub(crate) struct Unjudged {
    /// See [`detect_risks`].
    pub unread: bool,
    /// A shell in the line takes its commands from the standard input.
    pub reads_input: bool,
}

/// [`detect_risks`] for a matcher that needs more than the words, such as the standard input of a program that hands it to a
/// command elsewhere (`kubectl exec -i`, `ssh`): `input` holds it while `matcher` judges a command.
pub(crate) fn read_risks<'a>(line: &str, dialect: Dialect, input: &'a RefCell<Input>, matcher: &'a Matcher<'a>) -> Unjudged {
    let mut ctx = Ctx::new(matcher, dialect == Dialect::Windows, line.len());
    ctx.risks = true;
    ctx.input = Some(input);
    ctx.scan_text(line, &mut BTreeMap::new(), 0);
    // Behind a wrapper with an option that is not known the command is not known either. (In a Windows line the same names have
    // parameters of PowerShell: `start -FilePath x`.)
    let unread = ctx.unseen.iter().any(|u| matches!(u, Unseen::TooDeep | Unseen::Unclosed | Unseen::EncodedCommand) || (dialect == Dialect::Posix && matches!(u, Unseen::UnrecognisedOptions(_))));
    Unjudged { unread, reads_input: ctx.reads_input || ctx.unseen.contains(&Unseen::ShellReadsStdin) }
}

/// Offers the simple command `words` (without its redirections and leading assignments) to `matcher` as [`detect_in`]
/// does, and hands every command text inside it (`sh -c '…'`, `eval '…'`, `watch '…'`) to `nested` with whether that text
/// is for a Windows shell, instead of reading it. For [`crate::output`], which follows where each output goes.
pub(crate) fn detect_command(words: Vec<Word>, vars: &BTreeMap<String, String>, windows: bool, matcher: &Matcher<'_>, nested: &dyn Fn(&str, bool)) {
    let mut ctx = Ctx::new(matcher, windows, words.iter().map(|w| w.w.len()).sum());
    ctx.nested = Some(nested);
    ctx.command(words, vars, None, 0);
}

/// The rule for what is read besides the plain text of a line: a more exact reading (the values of variables, the input of `xargs`,
/// the parameters of a shell) may add a command. It takes one away only when it is certain. Otherwise the line is read without
/// it as well.
const MAX_DEPTH: usize = 12;
/// Behind the name of a variable: the value that it has when the last assignment was not made.
const OTHER: char = '\u{1}';
/// How much is read of one line: characters of command texts and words of commands, per character of the line, and on top
/// for a short one. An ordinary line takes three or four per character. Without a limit a line in which each text carries
/// two others would take work that doubles with each level.
const WORK_PER_CHARACTER: usize = 24;
const WORK_AT_LEAST: usize = 20_000;
pub(crate) const SHELLS: [&str; 11] = ["bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish", "rbash", "csh", "tcsh"];
/// The long options of bash without a value.
const BASH_LONG: [&str; 9] = ["login", "noprofile", "norc", "posix", "restricted", "verbose", "debugger", "noediting", "noenv"];
/// The files that are the standard input of the command that opens them.
pub(crate) const STANDARD_INPUT: [&str; 4] = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/proc/$$/fd/0"];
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
    /// Read for [`detect_risks`].
    risks: bool,
    /// The literal text that the command before the pipe writes (only for [`detect_risks`]).
    piped: Option<String>,
    /// `piped` is all that is written there, not only what the line tells of it.
    whole: bool,
    /// See [`Input`].
    again: bool,
    shown: bool,
    /// A shell runs without a script and without a pipe before it: it reads what the line gets.
    reads_input: bool,
    /// Where [`Ctx::offer`] shows these to the matcher.
    input: Option<&'a RefCell<Input>>,
    /// What is left of [`WORK_PER_CHARACTER`].
    work: usize,
}

impl<'a> Ctx<'a> {
    fn new(matcher: &'a Matcher<'a>, windows: bool, length: usize) -> Ctx<'a> {
        Ctx { matcher, runs: Vec::new(), unseen: Vec::new(), windows, nested: None, risks: false, piped: None, whole: false, again: false, shown: false, reads_input: false, input: None, work: length.saturating_mul(WORK_PER_CHARACTER).saturating_add(WORK_AT_LEAST) }
    }

    /// Takes `amount` of the work that is left; `false` when there is not enough.
    fn work(&mut self, amount: usize) -> bool {
        match self.work.checked_sub(amount) {
            Some(left) => self.work = left,
            None => {
                self.work = 0;
                self.unseen.push(Unseen::TooDeep);
                return false;
            }
        }
        true
    }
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

/// `NAME+=value`: the name and what is appended to its value.
pub(crate) fn appended(w: &Word) -> Option<(String, String)> {
    let (name, value) = w.w.split_once("+=")?;
    let plain = Word { w: format!("{name}={value}"), q: w.q, quote_start: w.quote_start.map(|q| q.saturating_sub(1)) };
    assignment(&plain)
}

/// `$NAME` or `${NAME}`, also `${NAME[@]}` and `${NAME[*]}`: all elements of an array.
fn simple_variable(w: &str) -> Option<&str> {
    let inner = w.strip_prefix('$')?;
    let inner = match inner.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}').map(|rest| rest.strip_suffix("[@]").or_else(|| rest.strip_suffix("[*]")).unwrap_or(rest))?,
        None => inner,
    };
    let mut chars = inner.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(inner)
}

/// The name of the variable that starts at `t[i]`, and the index behind it: `$NAME`, `${NAME}`, `${NAME[0]}`, `$1`, `$@`; with `windows`
/// also `$env:NAME`.
fn variable_at(t: &[char], i: usize, windows: bool) -> Option<(String, usize)> {
    if t.get(i) != Some(&'$') {
        return None;
    }
    let braced = t.get(i + 1) == Some(&'{');
    let from = i + 1 + usize::from(braced);
    let own = |c: &char| c.is_ascii_alphanumeric() || *c == '_' || (windows && *c == ':');
    let mut end = from;
    match t.get(from)? {
        '@' | '*' | '0'..='9' => end += 1,
        c if c.is_ascii_alphabetic() || *c == '_' => end += t[from..].iter().take_while(|c| own(c)).count(),
        _ => return None,
    }
    let name: String = t[from..end].iter().collect();
    if braced {
        // The elements of an array are kept as one text.
        if let Some(index) = ["[@]", "[*]", "[0]"].iter().find(|index| t[end..].starts_with(&index.chars().collect::<Vec<_>>())) {
            end += index.len();
        }
        if t.get(end) != Some(&'}') {
            return None;
        }
        end += 1;
    }
    Some((name, end))
}

/// `word` with the variables of `scope` in it (`--replicas=$N`, `of=$D`); `None` when it has none of them. What stands in `$(…)` and
/// `${x:-…}` stays. The text ends behind `limit`: that is more than the work that is left.
fn substituted(word: &str, scope: &BTreeMap<String, String>, windows: bool, limit: usize) -> Option<String> {
    if !word.contains('$') || scope.is_empty() {
        return None;
    }
    // An assignment of Git Bash keeps the name as it is written; the names of PowerShell are kept in lower case.
    let value = |name: &str| scope.get(name).or_else(|| scope.get(&name.to_ascii_lowercase()).filter(|_| windows));
    let t: Vec<char> = word.chars().collect();
    let (mut out, mut changed, mut i) = (String::new(), false, 0);
    while i < t.len() && out.len() <= limit {
        if let Some((value, end)) = variable_at(&t, i, windows).and_then(|(name, end)| Some((value(&name)?, end))) {
            // `${A[0]}` of an array: its first element.
            let first = t[i..end].ends_with(&['[', '0', ']', '}']);
            out.push_str(if first { value.split_whitespace().next().unwrap_or_default() } else { value });
            (changed, i) = (true, end);
        } else if let Some(end) = crate::reading::behind_construct(&t, i) {
            out.extend(&t[i..end]);
            i = end;
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    changed.then_some(out)
}

/// The words of a text in which values stand for variables: `$(which git)` and `${x:-a b}` stay one word.
fn fields(text: &str) -> Vec<String> {
    let t: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut word = String::new();
    let mut i = 0;
    while i < t.len() {
        if t[i].is_whitespace() {
            out.extend(Some(std::mem::take(&mut word)).filter(|w| !w.is_empty()));
            i += 1;
            continue;
        }
        let end = crate::reading::behind_construct(&t, i).unwrap_or(i + 1);
        word.extend(&t[i..end]);
        i = end;
    }
    out.extend(Some(word).filter(|w| !w.is_empty()));
    out
}

/// The leading options of a wrapper, parsed: letters that take a value (attached or the next
/// word), long options that take the next word. Ends at `--` (counted) or the first non-option.
struct Options {
    len: usize,
    /// They ended with `--`: what follows is no option.
    ended: bool,
    shorts: Vec<(char, Option<String>)>,
    longs: Vec<(String, Option<String>)>,
}

impl Options {
    fn parse(words: &[Word], value_letters: &str, long_with_value: &[&str]) -> Options {
        Options::read(words, value_letters, long_with_value, false, &[])
    }

    /// [`Options::parse`] with the names of options without a value that are the beginning of one with a value (`--tag`,
    /// `--tagstring`).
    fn parse_with(words: &[Word], value_letters: &str, long_with_value: &[&str], switches: &[&str]) -> Options {
        Options::read(words, value_letters, long_with_value, false, switches)
    }

    /// The options wherever they stand among the other words, as `getopt_long` reads them (`su app -lc 'x'`).
    fn anywhere(words: &[Word], value_letters: &str, long_with_value: &[&str]) -> Options {
        Options::read(words, value_letters, long_with_value, true, &[])
    }

    fn read(words: &[Word], value_letters: &str, long_with_value: &[&str], anywhere: bool, switches: &[&str]) -> Options {
        let mut o = Options { len: 0, ended: false, shorts: Vec::new(), longs: Vec::new() };
        while let Some(w) = words.get(o.len) {
            let w = w.w.as_str();
            if w == "--" {
                o.len += 1;
                o.ended = true;
                break;
            }
            if !w.starts_with('-') || w == "-" {
                if anywhere {
                    o.len += 1;
                    continue;
                }
                break;
            }
            o.len += 1;
            if let Some(long) = w.strip_prefix("--") {
                match long.split_once('=') {
                    Some((name, value)) => o.longs.push((long_option(name, long_with_value).unwrap_or(name).to_string(), Some(value.to_string()))),
                    None => match long_option(long, long_with_value).filter(|_| !switches.contains(&long)) {
                        Some(name) => {
                            o.longs.push((name.to_string(), words.get(o.len).map(|x| x.w.clone())));
                            o.len += 1;
                        }
                        None => o.longs.push((long.to_string(), None)),
                    },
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

    /// Every value of the option: which one a program takes when it is given twice differs, and `env -S` takes all.
    fn values(&self, c: char, longs: &[&str]) -> Vec<String> {
        let shorts = self.shorts.iter().filter(|(x, _)| *x == c).map(|(_, v)| v);
        let longs = self.longs.iter().filter(|(x, _)| longs.contains(&x.as_str())).map(|(_, v)| v);
        shorts.chain(longs).map(|v| v.clone().unwrap_or_default()).collect()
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
    let kept = words.iter().position(|w| assignment(w).is_none());
    words.drain(..kept.unwrap_or(words.len()));
}

/// The option of `names` that `long` is, as written or by its beginning, as `getopt_long` reads it.
fn long_option<'n>(long: &str, names: &[&'n str]) -> Option<&'n str> {
    names.iter().find(|n| **n == long).or_else(|| names.iter().find(|n| !long.is_empty() && n.starts_with(long))).copied()
}

/// The options of `sudo` that take a value.
const SUDO_VALUES: (&str, [&str; 11]) = ("ugCDhprRtTU", ["user", "group", "host", "prompt", "chdir", "chroot", "role", "type", "close-from", "other-user", "command-timeout"]);

/// The options of `doas` and `env` that take a value (`-P` with the `env` of BSD and macOS only).
const DOAS_VALUES: &str = "uC";
const ENV_VALUES: (&str, [&str; 4]) = ("uCSaP", ["unset", "chdir", "split-string", "argv0"]);

/// The options of `program`, one that runs its other words as a command, that stand before that command: the letters and the long
/// names, the ones with a value written in full.
pub(crate) fn wrapper_options(program: &str, args: &[&str]) -> (Vec<char>, Vec<String>) {
    let (letters, longs): (&str, &[&str]) = match program {
        "sudo" => (SUDO_VALUES.0, &SUDO_VALUES.1),
        "doas" => (DOAS_VALUES, &[]),
        "env" => (ENV_VALUES.0, &ENV_VALUES.1),
        _ => plain_wrapper(program).map(|(letters, longs, _)| (letters, longs)).unwrap_or_default(),
    };
    let mut words: Vec<Word> = args.iter().map(|a| Word::plain(a)).collect();
    let (mut shorts, mut names) = (Vec::new(), Vec::new());
    loop {
        // `env -` is `env -i`.
        words.drain(..words.iter().position(|w| w.w != "-").unwrap_or(words.len()));
        let o = skip_options(&mut words, letters, longs);
        shorts.extend(o.shorts.into_iter().map(|(c, _)| c));
        names.extend(o.longs.into_iter().map(|(name, _)| name));
        // `sudo A=b -D /srv COMMAND`: options go on behind an assignment.
        let before = words.len();
        if program == "sudo" && !o.ended {
            strip_assignments(&mut words);
        }
        if words.len() == before {
            return (shorts, names);
        }
    }
}

/// Commands that run the rest of their words as a command: the letters and the long options that take a value, and how many
/// words stand before the command.
fn plain_wrapper(name: &str) -> Option<(&'static str, &'static [&'static str], usize)> {
    Some(match name {
        "builtin" | "busybox" | "toybox" | "firejail" | "linux32" | "linux64" => ("", &[], 0),
        "chroot" => ("", &["groups", "userspec"], 1),
        "gosu" | "su-exec" | "setuidgid" | "s6-setuidgid" => ("", &[], 1),
        "setarch" => ("", &[], 1),
        "chpst" => ("uUbedfopcmtrlLn/", &[], 0),
        "unshare" => ("SGRw", &["setuid", "setgid", "root", "wd", "propagation", "setgroups", "map-users", "map-groups", "monotonic", "boottime"], 0),
        "nsenter" => ("tSGW", &["target", "setuid", "setgid", "wdns"], 0),
        "systemd-run" => (
            "pHMuE",
            &[
                "unit", "property", "description", "slice", "uid", "gid", "nice", "working-directory", "setenv", "on-active", "on-boot", "on-startup", "on-unit-active",
                "on-unit-inactive", "on-calendar", "timer-property", "path-property", "socket-property", "host", "machine", "service-type", "background", "job-mode",
            ],
            0,
        ),
        "systemd-inhibit" => ("", &["what", "who", "why", "mode"], 0),
        "strace" | "ltrace" => ("abeEIoOpPsSuUX", &["attach", "columns", "env", "output", "string-limit", "summary-sort-by", "trace-path", "user"], 0),
        "caffeinate" => ("tw", &[], 0),
        "pkexec" => ("", &["user"], 0),
        "run0" => ("ugD", &["unit", "property", "description", "slice", "user", "group", "nice", "chdir", "setenv", "background", "machine"], 0),
        "fakeroot" => ("lsifb", &["lib", "faked"], 0),
        "dbus-run-session" => ("", &["config-file", "dbus-daemon"], 0),
        "numactl" => ("iNmCp", &["interleave", "cpunodebind", "physcpubind", "membind", "preferred"], 0),
        "prlimit" => ("po", &["pid", "output"], 0),
        "setpriv" => (
            "",
            &[
                "ruid", "euid", "reuid", "rgid", "egid", "regid", "groups", "inh-caps", "ambient-caps", "bounding-set", "securebits", "pdeathsig", "selinux-label",
                "apparmor-profile",
            ],
            0,
        ),
        _ => return None,
    })
}

impl Ctx<'_> {
    /// Reads `text` as a POSIX line and, on Windows, also as PowerShell ([`Dialect::Windows`]). Nested command text
    /// (`bash -c`, `powershell -Command`, `cmd /c`, `eval`) comes back here, so it is read the same way.
    fn scan_text(&mut self, text: &str, vars: &mut BTreeMap<String, String>, depth: usize) {
        if let Some(nested) = self.nested {
            nested(text, self.windows);
            return;
        }
        let given = vars.clone();
        self.scan_posix(text, vars, depth);
        if self.windows {
            self.scan_powershell(text, &mut { given }, depth);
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

    /// [`skip_options`], also of the options that a variable of the line holds (`OPTS=-n; sudo $OPTS systemctl status x`).
    fn skip_options(&mut self, words: &mut Vec<Word>, scope: &BTreeMap<String, String>, value_letters: &str, long_with_value: &[&str]) -> Options {
        let mut all = skip_options(words, value_letters, long_with_value);
        while !all.ended && self.expand_options(words, scope) {
            let more = skip_options(words, value_letters, long_with_value);
            all.ended = more.ended;
            all.shorts.extend(more.shorts);
            all.longs.extend(more.longs);
        }
        all
    }

    /// Puts the value of the variable that `words` begin with in its place when it is empty or begins with an option.
    fn expand_options(&mut self, words: &mut Vec<Word>, scope: &BTreeMap<String, String>) -> bool {
        let Some(mut value) = words.first().filter(|w| simple_variable(&w.w).is_some()).map(|w| vec![w.clone()]) else { return false };
        for _ in 0..MAX_DEPTH {
            let Some(name) = value.first().and_then(|w| simple_variable(&w.w)) else { break };
            let Some(text) = scope.get(name) else { return false };
            if !self.work(text.len()) {
                return false;
            }
            value.splice(0..1, text.split([' ', '\t', '\n']).filter(|p| !p.is_empty()).map(Word::plain).collect::<Vec<_>>());
        }
        let options = value.first().is_none_or(|w| w.w.starts_with('-') && w.w != "-");
        if options {
            words.splice(0..1, value);
        }
        options
    }

    /// Takes the leading assignments away, also those that a variable of the line holds (`E='A=1'; env $E git status`), and the
    /// options behind them.
    fn strip_environment(&mut self, words: &mut Vec<Word>, scope: &BTreeMap<String, String>, value_letters: &str, long_with_value: &[&str]) {
        for _ in 0..MAX_DEPTH {
            strip_assignments(words);
            let Some(value) = words.first().filter(|w| !w.q).and_then(|w| scope.get(simple_variable(&w.w)?)).cloned() else { return };
            let parts: Vec<Word> = fields(&value).iter().map(|p| Word::plain(p)).collect();
            if !self.work(value.len()) || parts.first().is_some_and(|w| assignment(w).is_none()) {
                return;
            }
            words.splice(0..1, parts);
            strip_assignments(words);
            self.skip_options(words, scope, value_letters, long_with_value);
        }
    }

    /// The matcher's answer for the simple command `words`.
    fn offer(&self, words: &[&str]) -> Option<String> {
        if let Some(input) = self.input {
            *input.borrow_mut() = Input { text: self.piped.clone(), again: self.again, shown: self.shown };
        }
        (self.matcher)(words)
    }

    fn scan_posix(&mut self, text: &str, vars: &mut BTreeMap<String, String>, depth: usize) {
        if depth > MAX_DEPTH {
            self.unseen.push(Unseen::TooDeep);
            return;
        }
        if !self.work(text.len()) {
            return;
        }
        let read = scan(text);
        let t: Vec<char> = text.chars().collect();
        for sub in substitution_spans(&t, true, &read.code) {
            // In a Windows line a backtick without a second one is the escape character of PowerShell.
            let from = sub.range.start;
            if self.windows && t.get(from) == Some(&'`') && !sub.heredoc && (sub.range.len() < 2 || t.get(sub.range.end - 1) != Some(&'`')) {
                continue;
            }
            self.scan_text(&sub.body, &mut vars.clone(), depth + 1);
        }
        let mut prev: Option<Sep> = None;
        let mut array: Option<(String, Vec<String>)> = None;
        // What the commands of the line have written so far, and where in it each open group or loop starts, which hands on what is
        // written in it (`(echo a; echo b) | sh`). `None`: the line does not tell what a command writes.
        let mut texts: Vec<Option<String>> = Vec::new();
        let (mut starts, mut closed): (Vec<usize>, usize) = (Vec::new(), 0);
        for seg in segments(&read.tokens) {
            let command = seg.words.iter().position(|w| w.q || !RESERVED.contains(&w.w.as_str())).unwrap_or(seg.words.len());
            if self.risks {
                let opens = |w: &&Word| !w.q && matches!(w.w.as_str(), "{" | "if" | "while" | "until" | "for" | "select" | "case");
                let end = (command + 1).min(seg.words.len());
                starts.extend(seg.words[..end].iter().filter(opens).map(|_| texts.len()));
                if seg.words.first().is_some_and(|w| !w.q && matches!(w.w.as_str(), "}" | "done" | "fi" | "esac")) {
                    closed = starts.pop().unwrap_or(0);
                }
            }
            let ends_group = match &seg.words[..] {
                [] => prev == Some(Sep::Close),
                [first, ..] => !first.q && matches!(first.w.as_str(), "}" | "done" | "fi" | "esac"),
            };
            let mut whole = true;
            let piped = if !self.risks {
                None
            } else if ends_group && seg.sep == Some(Sep::Pipe) {
                let written = texts.split_off(closed.min(texts.len()));
                whole = written.iter().all(Option::is_some);
                let written: Vec<String> = written.into_iter().flatten().collect();
                (!written.is_empty()).then(|| written.join("\n"))
            } else {
                let text = if command < seg.words.len() { self.written(&seg.words[command..]) } else { None };
                if seg.sep == Some(Sep::Pipe) {
                    text
                } else {
                    if command < seg.words.len() && !ends_group {
                        texts.push(text);
                    }
                    None
                }
            };
            match seg.sep {
                Some(Sep::Open) => starts.push(texts.len()),
                Some(Sep::Close) => closed = starts.pop().unwrap_or(0),
                _ => {}
            }
            self.scan_simple_command(&seg.words, vars, prev, depth);
            (self.piped, self.whole) = (piped, whole);
            prev = seg.sep;
            // `NAME=(a b)`: the scanner cuts it into `NAME=`, `a b` and what follows.
            if let Some((_, elements)) = array.as_mut() {
                elements.extend(seg.words.iter().map(|w| w.w.clone()));
            }
            if seg.sep == Some(Sep::Close) {
                if let Some((name, elements)) = array.take() {
                    let before = name.strip_suffix('+').map(|name| vars.get(name).cloned().unwrap_or_default() + " ").unwrap_or_default();
                    vars.insert(name.trim_end_matches('+').to_string(), before + &elements.join(" "));
                }
            } else if seg.sep == Some(Sep::Open) {
                let name = seg.words.last().filter(|w| !w.q).and_then(|w| w.w.strip_suffix('='));
                array = name.filter(|name| simple_variable(&format!("${}", name.trim_end_matches('+'))).is_some()).map(|name| (name.to_string(), Vec::new()));
            }
        }
        if read.unclosed && self.risks && !self.windows {
            self.unseen.push(Unseen::Unclosed);
        }
        if let Some(rest) = read.open.filter(|_| self.risks) {
            self.scan_text(&rest, &mut vars.clone(), depth + 1);
        }
    }

    fn scan_simple_command(&mut self, words: &[Word], vars: &mut BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        let mut scope = vars.clone();
        let mut assigned: Vec<(String, String)> = Vec::new();
        let mut i = 0;
        // How many assignments stand before the word that declares: those are only for that command.
        let mut declares: Option<usize> = None;
        while i < words.len() {
            let w = &words[i];
            if let Some((name, value)) = assignment(w) {
                scope.insert(name.clone(), value.clone());
                assigned.push((name, value));
            } else if let Some((name, more)) = appended(w) {
                let value = scope.get(&name).cloned().unwrap_or_default() + &more;
                if self.work(value.len()) {
                    scope.insert(name.clone(), value.clone());
                    assigned.push((name, value));
                }
            } else if !w.q && (RESERVED.contains(&w.w.as_str()) || DECLARATIONS.contains(&w.w.as_str())) {
                // `export X=ssh`, `declare -x X=ssh`: the options of a declaration are skipped too.
                if DECLARATIONS.contains(&w.w.as_str()) {
                    declares.get_or_insert(assigned.len());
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
            self.assign(assigned, declares.unwrap_or(0), words, vars, prev);
            return;
        }
        if let Some(before) = declares.filter(|_| self.risks) {
            // `export H=--hard NAME`: a declaration runs nothing, and what it assigns stays.
            self.assign(assigned.clone(), before, words, vars, prev);
        }
        let mut words = words[i..].to_vec();
        if self.risks && declares.is_none() && assigned.iter().any(|(name, _)| vars.contains_key(name)) {
            // bash puts the variables into the words before it makes the assignments in front of them: `X=git; X=echo $X status`.
            let before: BTreeMap<String, String> = assigned.iter().filter_map(|(name, _)| Some((name.clone(), vars.get(name)?.clone()))).collect();
            let mut expanded = Vec::new();
            for w in words {
                match substituted(&w.w, &before, self.windows, self.work).filter(|text| self.work(text.len())) {
                    Some(text) if w.q => expanded.push(Word { w: text, ..w }),
                    Some(text) => expanded.extend(fields(&text).iter().map(|part| Word::plain(part))),
                    None => expanded.push(w),
                }
            }
            words = expanded;
        }
        // The other values that the variables of these words may have. The command is read once with all of them.
        let others: Vec<(String, String)> = scope.iter().filter_map(|(name, value)| Some((name.strip_suffix(OTHER)?.to_string(), value.clone()))).collect();
        if !others.is_empty() {
            scope.retain(|name, _| !name.ends_with(OTHER));
            if words.iter().any(|w| w.w.contains('$')) {
                let mut second = scope.clone();
                second.extend(others);
                self.command(words.clone(), &second, prev, depth);
            }
        }
        self.command(words, &scope, prev, depth);
    }

    /// Keeps what a command assigns for the rest of the line. The first `temporary` ones stand before a declaration (`X=1 export
    /// Y`), and `words` is that command. Where it is not certain that the assignment is made, or that it is made in this shell, the
    /// value before stays possible.
    fn assign(&mut self, assigned: Vec<(String, String)>, temporary: usize, words: &[Word], vars: &mut BTreeMap<String, String>, prev: Option<Sep>) {
        // `false && H=--soft`, `if a; then H=--soft`, `(H=--soft)`
        let branch = words.first().is_some_and(|w| !w.q && matches!(w.w.as_str(), "then" | "do" | "else"));
        let doubtful = branch || matches!(prev, Some(Sep::And | Sep::Or | Sep::Pipe | Sep::Open | Sep::Close));
        for (n, (name, value)) in assigned.into_iter().enumerate() {
            if self.risks && (doubtful || n < temporary) {
                if let Some(before) = vars.get(&name).filter(|before| **before != value).cloned() {
                    vars.insert(format!("{name}{OTHER}"), before);
                }
            } else {
                vars.remove(&format!("{name}{OTHER}"));
            }
            vars.insert(name, value);
        }
    }

    /// Finds the command word of `words`, peeling wrappers, and records what it runs.
    fn command(&mut self, words: Vec<Word>, scope: &BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        let before = (self.again, self.shown);
        self.peel(words, scope, prev, depth);
        (self.again, self.shown) = before;
    }

    /// [`Ctx::command`]; may leave `again` and `shown` changed.
    fn peel(&mut self, words: Vec<Word>, scope: &BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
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
                if unquoted_operator(w) && w.w.starts_with("<<<") {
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
                if unquoted_operator(w) && is_redirect_joined(&w.w) {
                    stdin_file |= input;
                    k += 1;
                    continue;
                }
                kept.push(w.clone());
                k += 1;
            }
            kept
        };
        if self.risks && !herestrings.is_empty() {
            (self.piped, self.whole) = (Some(herestrings.join("\n")), true);
        }
        let mut resolutions = 0;
        let mut peeled = false;
        loop {
            let Some(first) = words.first().cloned() else { return };
            if !self.work(words.len()) {
                return;
            }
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
                    // `X="$X -v"`: a value from elsewhere that the line adds to.
                    self.unseen.push(Unseen::UnknownVariable(name.to_string()));
                    self.unknown_command(&words, scope, prev, depth);
                    return;
                }
                match scope.get(name) {
                    Some(value) => {
                        // Word splitting of the unquoted expansion.
                        let parts: Vec<Word> = fields(&value).iter().map(|p| Word::plain(p)).collect();
                        words.splice(0..1, parts);
                        continue;
                    }
                    None => {
                        self.unseen.push(Unseen::UnknownVariable(name.to_string()));
                        self.unknown_command(&words, scope, prev, depth);
                        return;
                    }
                }
            }
            // `{rm,-rf,x}`
            if let Some(parts) = self.braced(&first) {
                words.splice(0..1, parts.iter().map(|part| Word::plain(part)));
                continue;
            }
            // `$BIN/rm`, `g${X}t`
            if let Some(text) = substituted(&first.w, scope, self.windows, self.work).filter(|_| self.risks && resolutions < MAX_DEPTH) {
                resolutions += 1;
                if !self.work(text.len()) {
                    return;
                }
                // (Each element of `"$@"` is a word of its own.)
                let parts: Vec<Word> = if first.q && !matches!(first.w.as_str(), "$@" | "${@}") { vec![Word { w: text, ..first }] } else { fields(&text).iter().map(|part| Word::plain(part)).collect() };
                words.splice(0..1, parts);
                continue;
            }
            let w = first.w.as_str();
            if w == "$" || w.starts_with("$(") || w.contains('`') {
                self.unseen.push(Unseen::CommandSubstitution);
                self.unknown_command(&words, scope, prev, depth);
                return;
            }
            let (name, windows) = self.command_name(w);
            let base = name.as_str();
            let mut plain: Vec<&str> = words.iter().map(|x| x.w.as_str()).collect();
            if windows {
                // The matcher gets the Windows name (`ssh`, not `C:\…\SSH.EXE`), so its labels stay the plain names.
                plain[0] = base;
            }
            if let Some(label) = self.offer(&plain) {
                self.runs.push(label);
                return;
            }
            if let Some(label) = self.resolved(&words, base, scope).and_then(|words| self.offer(&words.iter().map(String::as_str).collect::<Vec<_>>())) {
                self.runs.push(label);
                return;
            }
            if w.contains('$') || (windows && w.contains('%')) {
                // `%X%` is a variable of `cmd`.
                self.unseen.push(Unseen::ComputedCommand(w.to_string()));
                self.unknown_command(&words, scope, prev, depth);
                return;
            }
            // `/bin/r?`: a pattern that names a program.
            if self.risks && !first.q && w.contains(['*', '?', '[']) && w != "[" {
                self.unknown_command(&words, scope, prev, depth);
                return;
            }
            peeled = true;
            if windows {
                match self.windows_wrapper(base, &mut words, scope, depth) {
                    windows::Wrapped::Done => return,
                    windows::Wrapped::Peeled => continue,
                    windows::Wrapped::No => {}
                }
            }
            match base {
                "sudo" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, SUDO_VALUES.0, &SUDO_VALUES.1);
                    // `sudo -k COMMAND` runs the command; `-k` alone leaves no words.
                    if o.has('e', "edit") || o.has('l', "list") || o.has('v', "validate") {
                        return;
                    }
                    // `sudo HOME=/x -u app COMMAND`: options go on behind an assignment.
                    loop {
                        let before = words.len();
                        self.strip_environment(&mut words, scope, SUDO_VALUES.0, &SUDO_VALUES.1);
                        if words.len() == before {
                            break;
                        }
                        self.skip_options(&mut words, scope, SUDO_VALUES.0, &SUDO_VALUES.1);
                    }
                    if words.is_empty() && (o.has('i', "login") || o.has('s', "shell")) {
                        // A login shell reading its standard input (a heredoc the scanner did not keep).
                        self.unseen.push(Unseen::ShellReadsStdin);
                        return;
                    }
                }
                "doas" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, DOAS_VALUES, &[]);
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
                    let o = self.skip_options(&mut words, scope, ENV_VALUES.0, &ENV_VALUES.1);
                    // `env -S 'ssh -V'` / `--split-string=…`: the string is split into words.
                    let strings = o.values('S', &["split-string"]);
                    if !strings.is_empty() {
                        for value in strings {
                            let text = std::iter::once(value.as_str()).chain(words.iter().map(|x| x.w.as_str())).collect::<Vec<_>>().join(" ");
                            // Its first words may be options of `env` again.
                            let text = if self.risks && text.trim_start().starts_with('-') { format!("env {text}") } else { text };
                            self.scan_text(&text, &mut scope.clone(), depth + 1);
                        }
                        return;
                    }
                    while words.first().is_some_and(|x| x.w == "-") {
                        words.remove(0);
                    }
                    self.strip_environment(&mut words, scope, ENV_VALUES.0, &ENV_VALUES.1);
                }
                "command" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, "", &[]);
                    if o.short('v').is_some() || o.short('V').is_some() {
                        return; // `command -v ssh` only looks the name up
                    }
                }
                "exec" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "a", &[]);
                }
                "nohup" | "setsid" | "unbuffer" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "", &[]);
                }
                "time" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "of", &["output", "format"]);
                }
                "stdbuf" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "ioe", &["input", "output", "error"]);
                }
                "nice" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "n", &["adjustment"]);
                }
                "ionice" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "cnpPu", &["class", "classdata", "pid", "pgid", "uid"]);
                }
                "timeout" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "sk", &["signal", "kill-after"]);
                    if !words.is_empty() {
                        words.remove(0); // the duration
                    }
                }
                "chrt" | "taskset" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, if base == "chrt" { "TPD" } else { "" }, &["sched-runtime", "sched-period", "sched-deadline"]);
                    if o.has('p', "pid") {
                        return; // acts on a running process
                    }
                    if !words.is_empty() {
                        words.remove(0); // priority or CPU mask
                    }
                }
                "flock" => {
                    words.remove(0);
                    self.skip_options(&mut words, scope, "wE", &["timeout", "wait", "conflict-exit-code"]);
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
                    // (`-J`, `-R` and `-S` with a value are those of BSD and macOS.)
                    let o = self.skip_options(&mut words, scope, "adEILnPsJRS", &["arg-file", "delimiter", "max-args", "max-procs", "max-chars", "process-slot-var"]);
                    // What was said of an `xargs` around this one does not hold for its input.
                    self.shown = false;
                    let whole = self.whole;
                    // `echo delete ns shop | xargs kubectl`: with the words that the line writes to it.
                    if let Some(text) = self.piped.take().filter(|_| self.risks && prev == Some(Sep::Pipe) && !words.is_empty()) {
                        let input: Vec<Word> = text.split_whitespace().map(Word::plain).collect();
                        let mark = ['I', 'J', 'i'].iter().find_map(|c| o.short(*c)).or_else(|| o.long("replace")).map(|mark| mark.clone().unwrap_or_else(|| "{}".into()));
                        let mut fed: Vec<Word> = Vec::new();
                        match mark {
                            Some(mark) if !mark.is_empty() => {
                                for w in &words {
                                    if w.w == mark { fed.extend(input.iter().cloned()) } else { fed.push(Word { w: w.w.replace(&mark, text.trim()), ..w.clone() }) }
                                    if !self.work(text.len()) {
                                        return;
                                    }
                                }
                            }
                            _ => fed.extend(words.iter().cloned().chain(input)),
                        }
                        let held = self.runs.len();
                        self.command(fed, scope, None, depth + 1);
                        if self.runs.len() > held {
                            return;
                        }
                        // `-n1` gives each word to a command of its own, `-a FILE` others: the command counts without them too.
                        if !o.has('a', "arg-file") {
                            self.again = true;
                            self.shown = whole && !text.contains(['$', '`']);
                        }
                    }
                }
                "watch" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, "nq", &["interval", "equexit"]);
                    if !o.has('x', "exec") {
                        // watch passes the rest to `sh -c`
                        let text = words.iter().map(|x| x.w.as_str()).collect::<Vec<_>>().join(" ");
                        self.scan_text(&text, &mut scope.clone(), depth + 1);
                        return;
                    }
                }
                "su" | "runuser" => {
                    words.remove(0);
                    let (letters, longs) = ("ugGscw", ["user", "group", "supp-group", "shell", "command", "session-command", "whitelist-environment"]);
                    let o = Options::parse(&words, letters, &longs);
                    if base == "runuser" && o.has('u', "user") {
                        // `runuser -u USER [--] COMMAND`
                        words.drain(..o.len);
                        continue;
                    }
                    // `su [-] USER -c COMMAND`: options may stand behind the user, and su hands what follows `--` to the shell.
                    let split = words.iter().position(|x| x.w == "--");
                    let parts = [&words[..split.unwrap_or(words.len())], split.map_or(&[][..], |at| &words[at + 1..])];
                    let texts: Vec<String> = parts.iter().flat_map(|part| Options::anywhere(part, letters, &longs).values('c', &["command", "session-command"])).collect();
                    if texts.is_empty() {
                        // A shell as another user reads its standard input.
                        self.standard_input(scope, prev, !herestrings.is_empty(), depth);
                    }
                    for text in texts {
                        self.shell_code(&text, scope, &[], depth);
                    }
                    return;
                }
                // `ip netns exec NAME COMMAND`
                "ip" => {
                    // Each word may be shortened; `ip -all netns exec COMMAND` names no namespace.
                    let object = |w: &str| w.len() >= 3 && ("netns".starts_with(w) || "vrf" == w);
                    let Some(at) = (2..words.len()).find(|&at| !words[at].w.is_empty() && "exec".starts_with(words[at].w.as_str()) && object(&words[at - 1].w)) else { return };
                    // (`vrf exec` always takes a name.)
                    let all = words[at - 1].w != "vrf" && words[1..at].iter().any(|x| matches!(x.w.trim_start_matches('-'), "a" | "al" | "all") && x.w.starts_with('-'));
                    words.drain(..(at + 2 - usize::from(all)).min(words.len()));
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
                    if let Some(file) = words.get(1).cloned() {
                        if STANDARD_INPUT.contains(&file.w.as_str()) {
                            self.standard_input(scope, prev, !herestrings.is_empty(), depth);
                        } else if !self.process_text(&file, scope, depth) {
                            self.unseen.push(Unseen::ScriptFile(file.w));
                        }
                    }
                    return;
                }
                "eval" => {
                    let text = words[1..].iter().skip(usize::from(words.get(1).is_some_and(|x| x.w == "--"))).map(|x| x.w.as_str()).collect::<Vec<_>>().join(" ");
                    let computed = text.contains('$') || text.contains('`');
                    if computed {
                        self.unseen.push(Unseen::Eval);
                    }
                    if !computed || self.risks {
                        self.code(&text, scope, depth);
                    }
                    return;
                }
                "function" => {
                    words.drain(..2.min(words.len()));
                }
                // `trap 'rm -rf "$tmp"' EXIT`
                "trap" => {
                    words.remove(0);
                    let o = self.skip_options(&mut words, scope, "", &[]);
                    if let Some(text) = words.first().filter(|x| x.w != "-" && o.shorts.is_empty()) {
                        self.scan_text(&text.w, &mut scope.clone(), depth + 1);
                    }
                    return;
                }
                // `script -c COMMAND FILE`
                "script" => {
                    let o = Options::anywhere(&words[1..], "cEmoBIOT", &["command", "echo", "logging-format", "output-limit", "log-io", "log-in", "log-out", "log-timing"]);
                    let texts = o.values('c', &["command"]);
                    // `script FILE COMMAND` of BSD and macOS.
                    let operands = 1 + Options::parse(&words[1..], "cEmoBIOTt", &[]).len;
                    if !texts.is_empty() {
                        for text in texts {
                            self.shell_code(&text, scope, &[], depth);
                        }
                    } else if self.risks && !o.ended && operands + 1 < words.len() {
                        self.command(words[operands + 1..].to_vec(), scope, None, depth + 1);
                    } else if o.len < words.len() - 1 {
                        // `script FILE -- COMMAND`
                        self.command(words[1 + o.len..].to_vec(), scope, None, depth + 1);
                    }
                    return;
                }
                // `sg GROUP [-c] COMMAND`
                "sg" => {
                    let text = words[1..].iter().skip_while(|x| x.w == "-").skip(1).find(|x| x.w != "-c");
                    if let Some(text) = text {
                        self.scan_text(&text.w, &mut scope.clone(), depth + 1);
                    }
                    return;
                }
                _ if plain_wrapper(base).is_some() => {
                    let (letters, longs, operands) = plain_wrapper(base).unwrap_or_default();
                    words.remove(0);
                    let mut before = operands;
                    // `setarch [x86_64] -R COMMAND`: the machine may be left out.
                    if base == "setarch" {
                        let machine = words.first().is_some_and(|x| !x.w.starts_with('-'));
                        words.drain(..usize::from(machine));
                        before = 0;
                    }
                    let o = self.skip_options(&mut words, scope, letters, longs);
                    if matches!(base, "strace" | "ltrace" | "prlimit") && o.short('p').is_some() && words.is_empty() {
                        return; // acts on a running process
                    }
                    words.drain(..before.min(words.len()));
                    strip_assignments(&mut words); // `systemd-run`, `busybox env`: `NAME=value` before a command
                }
                _ if self.risks && self.carried(base, &words, scope, depth) => return,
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

    /// A text that a shell gets as its commands. One that `cat` puts in from a heredoc (`bash -c "$(cat <<E …)"`) is read too.
    fn code(&mut self, text: &str, scope: &BTreeMap<String, String>, depth: usize) {
        self.scan_text(text, &mut scope.clone(), depth + 1);
        if self.risks && text.contains("<<") {
            for body in crate::reading::inserted_heredocs(text) {
                self.scan_text(&body, &mut scope.clone(), depth + 1);
            }
        }
    }

    /// [`Ctx::code`] for a shell of its own with these arguments (`$0`, `$1`, …). It does not know the parameters of the shell around
    /// it, but a text in `"…"` got their values there, so with such parameters it is read both ways.
    fn shell_code(&mut self, text: &str, scope: &BTreeMap<String, String>, arguments: &[Word], depth: usize) {
        let mut given: BTreeMap<String, String> = BTreeMap::new();
        if self.risks && !arguments.is_empty() && self.work(arguments.iter().map(|w| w.w.len()).sum()) {
            given.extend(arguments.iter().take(10).enumerate().map(|(n, w)| (n.to_string(), w.w.clone())));
            let all = arguments[1..].iter().map(|w| w.w.as_str()).collect::<Vec<_>>().join(" ");
            given.extend([("@".to_string(), all.clone()), ("*".to_string(), all)]);
        }
        let parameter = |name: &str| matches!(name, "@" | "*") || name.starts_with(|c: char| c.is_ascii_digit());
        let mut own = scope.clone();
        own.retain(|name, _| !parameter(name));
        own.extend(given.clone());
        let outer = scope.keys().any(|name| parameter(name) && !given.contains_key(name));
        self.code(text, &own, depth);
        if outer && text.contains('$') {
            let mut both = scope.clone();
            both.extend(given);
            self.code(text, &both, depth);
        }
    }

    /// Commands from the standard input: a here-string, or what the command before the pipe writes when the line tells it.
    fn standard_input(&mut self, scope: &BTreeMap<String, String>, prev: Option<Sep>, here: bool, depth: usize) {
        self.unseen.push(Unseen::ShellReadsStdin);
        if let Some(text) = self.piped.take().filter(|_| here || prev == Some(Sep::Pipe)) {
            self.scan_text(&text, &mut scope.clone(), depth + 1);
        }
    }

    /// A script `<(echo '…')`: the commands that it writes, when the line tells them. `false` for any other word.
    fn process_text(&mut self, word: &Word, scope: &BTreeMap<String, String>, depth: usize) -> bool {
        let Some(body) = word.w.strip_prefix("<(").and_then(|w| w.strip_suffix(')')).filter(|_| self.risks && !word.q) else { return false };
        let read = segments(&scan(body).tokens);
        let Some(text) = read.first().filter(|_| read.len() == 1).and_then(|seg| self.written(&seg.words)) else { return false };
        self.scan_text(&text, &mut scope.clone(), depth + 1);
        true
    }

    /// A shell: `-c` text is scanned, a script file named in the set is a run, any other script
    /// file or a piped standard input cannot be seen through.
    fn shell(&mut self, words: &[Word], scope: &BTreeMap<String, String>, prev: Option<Sep>, herestrings: &[String], stdin_file: bool, depth: usize) {
        let mut words = words.to_vec();
        let mut command_mode = false;
        let mut from_input = false;
        let mut told = false;
        let mut i = 1;
        while i < words.len() {
            let w = words[i].w.as_str();
            if w == "--" || w == "-" {
                i += 1;
                break;
            }
            // (bash also takes its long options behind one dash.)
            let long = w.strip_prefix("--").or_else(|| w.strip_prefix('-').filter(|long| BASH_LONG.contains(long)));
            if let Some(long) = long {
                // `fish --command='…'`, `--init-command`
                let (name, value) = long.split_once('=').map_or((long, None), |(name, value)| (name, Some(value.to_string())));
                if self.risks && name.len() > 2 && ("command".starts_with(name) || "init-command".starts_with(name)) {
                    let text = value.clone().or_else(|| words.get(i + 1).map(|w| w.w.clone())).unwrap_or_default();
                    self.shell_code(&text, scope, &[], depth);
                    // Every one of them is run, also those behind `-c`.
                    told |= "command".starts_with(name);
                    i += 1 + usize::from(value.is_none());
                    continue;
                }
                i += if matches!(long, "rcfile" | "init-file") { 2 } else { 1 };
                continue;
            }
            if (w.starts_with('-') || w.starts_with('+')) && w.len() > 1 {
                let cluster = &w[1..];
                command_mode |= cluster.contains('c');
                from_input |= cluster.contains('s');
                i += if cluster.contains('o') || cluster.contains('O') { 2 } else { 1 };
                continue;
            }
            // `O=-x; bash $O -c '…'`
            let mut rest = words[i..].to_vec();
            if self.expand_options(&mut rest, scope) {
                words.splice(i.., rest);
                continue;
            }
            break;
        }
        if command_mode {
            if let Some(text) = words.get(i) {
                // `sh -c '"$@"' NAME ARGUMENT…`
                let arguments = &words[(i + 1).min(words.len())..];
                self.shell_code(&text.w, scope, arguments, depth);
                // `fish -c a -c b --command=c`
                if self.risks && self.command_name(&words[0].w).0 == "fish" {
                    let o = Options::anywhere(arguments, "cCdDfop", &["command", "init-command"]);
                    for text in o.values('c', &["command"]).into_iter().chain(o.values('C', &["init-command"])) {
                        self.shell_code(&text, scope, &[], depth);
                    }
                }
            }
            return;
        }
        if told {
            return;
        }
        // `bash -s x`: the commands come from the input, `x` is `$1`.
        if let Some(script) = words.get(i).filter(|script| !from_input && !STANDARD_INPUT.contains(&script.w.as_str())) {
            if self.process_text(script, scope, depth) {
                return;
            }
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
            // A heredoc for another shell than bash, sh, zsh and dash is read as well, but whether there is one is not
            // known here.
            self.unseen.push(Unseen::ShellReadsStdin);
            if let Some(text) = self.piped.take().filter(|_| prev == Some(Sep::Pipe)) {
                self.scan_text(&text, &mut scope.clone(), depth + 1);
            }
        }
        self.reads_input = true;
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
        assert_eq!(runs("cat <<< \"$(ssh h id)\""), ["ssh"]);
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
        // A heredoc for these is code too (the port's own scanner, job-v05g).
        assert_eq!(runs("ksh <<EOF\nssh h\nEOF"), ["ssh"]);
        assert_eq!(runs("sudo -i <<EOF\nssh h\nEOF"), ["ssh"]);
        assert_eq!(runs("su - bob <<EOF\nssh h\nEOF"), ["ssh"]);
        assert_eq!(runs("sudo --frobnicate ssh h"), ["ssh"]);
        // Wrappers and spellings of their options (job-6o14).
        for line in [
            "sudo -k ssh h",
            "sudo --us bob ssh h",
            "sudo -R /srv ssh h",
            "timeout --sig KILL 5 ssh h",
            "env --chd /tmp ssh h",
            "chroot /srv ssh h",
            "unshare -n ssh h",
            "nsenter -t 1 -n ssh h",
            "systemd-run --unit x --user ssh h",
            "strace -f -o /tmp/t ssh h",
            "setarch x86_64 -R ssh h",
            "setpriv --reuid 1000 ssh h",
            "gosu bob ssh h",
            "busybox ssh h",
            "builtin command ssh h",
            "script -qc 'ssh h' /dev/null",
            "sg docker -c 'ssh h'",
            "trap 'ssh h' EXIT",
        ] {
            assert_eq!(runs(line), ["ssh"], "{line}");
        }
        for line in ["trap - EXIT", "trap 'echo ssh' EXIT", "sudo -k", "strace -p 12", "chroot /srv", "script /tmp/ssh", "$TOOL ssh h; true", "parallel ssh ::: a"] {
            assert!(!matches!(detect_programs(line, &APP), Detection::Runs(_)), "{line}");
        }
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
