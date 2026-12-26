//! Windows lines for [`super::detect_in`] (job-68zk). The port's own: the original guard (blast-radius) reads only bash
//! lines, and its PowerShell scanner (`psScan`, `psStatements`, `psCmdIndex`, `psCmd`, ported in
//! [`crate::powershell`]) only classifies the text sent to the RDP driver. This module reuses that scanner to find the
//! command word of each PowerShell statement, and hands the words to the same wrapper logic as a POSIX line.
//!
//! What a Windows line is checked for, as far as the POSIX side sees through bash:
//! - program names: the last path component after `/` or `\`, PowerShell's escape character removed, lower case,
//!   without `.exe`, `.cmd`, `.bat` or `.com` and without the trailing dots and spaces Windows ignores
//!   ([`windows_program_name`]); quotes and the call operators `&` and `.` are removed by the scanners;
//! - PowerShell statements and pipeline stages: separated by `;`, newlines, `{`/`}` (script blocks, so
//!   `Invoke-Command { ssh h }` and `ForEach-Object { … }` are read), `|`, `&&` and `||`;
//! - `$x = 'C:\…\ssh.exe'; & $x` (a literal assigned in the line), `$out = ssh host` (the right side of an
//!   assignment is a pipeline), `& $unknown` is "cannot tell";
//! - `Start-Process`/`start`/`saps` with `-FilePath` or a positional program, and its `-ArgumentList`;
//! - `Invoke-Expression`/`iex` of a literal, also `'ssh -V' | iex`; with an expansion it is "cannot tell";
//! - `powershell`/`pwsh` with `-Command` (or a bare command), `-EncodedCommand` (decoded), `-File`;
//! - `cmd /c` and `/k` (also `//c` from Git Bash), `cmd`'s `start` and `call`, `winpty`, `wsl`, `runas`, and Windows
//!   `sudo` through the POSIX `sudo` rule;
//! - `(…)` and `$(…)` sub-expressions through the POSIX reading of the same line, which treats `(`/`)` as separators
//!   and reads `$(…)` bodies.
//!
//! Deliberately not covered (the guards prevent mistakes; they are not a security boundary): aliases and functions
//! defined in the line (`Set-Alias s ssh; s h`), .NET and WMI calls (`[Diagnostics.Process]::Start('ssh')`,
//! `Invoke-CimMethod Win32_Process`), `Invoke-Item`, script blocks built from strings
//! (`[scriptblock]::Create(…)`), splatted or computed program names other than a literal variable, `cmd`'s `^` escape
//! inside a name and its `%VAR%` expansion (a command word with `%` is "cannot tell"), and programs that run another
//! program internally.

use std::collections::BTreeMap;

use partnerit_patterns::ps_lex::{braced_variable_at, comment_at, decode_encoded, is_dash, is_single_quote, literal_at, shell_option, words_before_command, ShellOption};

use super::{skip_options, substituted, Ctx, Unseen};
use crate::powershell::{ps_statements, PsToken, PsWord, Quote};
use crate::shell::Word;

/// The program a command word runs on Windows, compared case-insensitively: the last path component after `/` or `\`,
/// without PowerShell's escape character, in lower case, without the trailing dots and spaces Windows ignores, and
/// without `.exe`, `.cmd`, `.bat` or `.com`. `C:\Windows\System32\OpenSSH\SSH.EXE` gives `ssh`.
pub fn windows_program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lower: String = base.chars().filter(|c| *c != '`').collect::<String>().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(['.', ' ']);
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stem) = trimmed.strip_suffix(ext) {
            if !stem.is_empty() {
                return stem.to_string();
            }
        }
    }
    trimmed.to_string()
}

/// Whether the `-` that `args` of `powershell` end with is all that it gets for its command: then it runs its standard input.
fn only_input(args: &[PsWord]) -> bool {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let lower = a.w.to_ascii_lowercase();
        if a.q != Quote::None || lower.len() < 2 || !lower.starts_with(|c| c == '/' || is_dash(c)) {
            break;
        }
        i += match shell_option(lower.trim_start_matches(|c| c == '/' || is_dash(c))) {
            ShellOption::Command | ShellOption::File => return i + 2 == args.len(),
            ShellOption::Encoded => return false,
            ShellOption::Value => 2,
            ShellOption::Switch => 1,
        };
    }
    i + 1 == args.len()
}

/// What [`Ctx::windows_wrapper`] did with a command.
pub(super) enum Wrapped {
    /// It read the whole command.
    Done,
    /// It removed a wrapper; the next word is the command word.
    Peeled,
    /// Not a Windows wrapper.
    No,
}

/// PowerShell keywords that start a statement which is not a command call (their parenthesised parts are read by the
/// POSIX reading, their blocks are statements of their own).
const PS_KEYWORDS: &[&str] = &[
    "if", "elseif", "else", "while", "for", "foreach", "do", "until", "switch", "try", "catch", "finally", "trap", "function", "filter", "workflow",
    "param", "begin", "process", "end", "return", "throw", "break", "continue", "exit", "class", "enum", "using", "data", "dynamicparam",
    "configuration",
];

/// `Start-Process` switches (no value) and the parameters with a value other than the program and its arguments.
const START_SWITCHES: &[&str] = &["wait", "nonewwindow", "passthru", "loaduserprofile", "usenewenvironment", "whatif", "confirm", "verbose", "debug"];
const START_VALUES: &[&str] = &[
    "credential", "environment", "redirectstandarderror", "redirectstandardinput", "redirectstandardoutput", "verb", "windowstyle", "workingdirectory",
    "filepath", "argumentlist",
];

/// `-Name` or `-Name:value` of PowerShell: the name in lower case and the value after `:`.
fn ps_parameter(w: &str) -> Option<(String, Option<String>)> {
    let rest = w.strip_prefix(is_dash)?;
    if !rest.chars().next()?.is_ascii_alphabetic() {
        return None;
    }
    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
    let name = rest[..end].to_ascii_lowercase();
    match &rest[end..] {
        "" => Some((name, None)),
        tail => tail.strip_prefix(':').map(|v| (name, Some(v.to_string()))),
    }
}

/// `$name`, `${name}`, `$env:NAME`, `$script:name`: the variable's name in lower case (PowerShell's names are not case
/// sensitive).
fn ps_variable(w: &str) -> Option<String> {
    let inner = w.strip_prefix('$')?;
    let inner = match inner.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}')?,
        None => inner,
    };
    let mut chars = inner.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_') && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .then(|| inner.to_ascii_lowercase())
}

/// The variable an assignment statement sets: `$x = …` (the `=` a word of its own) or `$x=…` (the value glued to it).
fn assignment_target(w: &PsWord, next: Option<&PsWord>) -> Option<(String, Option<String>)> {
    if w.q == Quote::None && next.is_some_and(|n| n.q == Quote::None && n.w == "=") {
        return ps_variable(&w.w).map(|n| (n, None));
    }
    let (left, right) = w.w.split_once('=')?;
    if right.starts_with('=') {
        return None;
    }
    ps_variable(left).map(|n| (n, Some(right.to_string())))
}

/// A whole number without quotes, which PowerShell reads as a value and not as a command.
fn is_number(w: &PsWord) -> bool {
    w.q == Quote::None && !w.w.is_empty() && w.w.bytes().all(|b| b.is_ascii_digit())
}

/// A Word of the POSIX side for a PowerShell word (a quoted word is not a reserved word or a redirection there): as the program
/// gets it, without the escape characters of an unquoted word.
fn posix_word(w: &PsWord) -> Word {
    let q = w.q != Quote::None;
    let mut chars = w.w.chars();
    let mut text = String::with_capacity(w.w.len());
    while let Some(c) = chars.next() {
        text.push(if c == '`' && !q { chars.next().unwrap_or(c) } else { c });
    }
    Word { w: text, q, quote_start: q.then_some(0) }
}

/// The text of a statement that is one literal string (`'ssh -V'`, or `"ssh -V"` without an expansion), or a variable with one.
fn literal_stage(stage: &[PsToken], vars: &BTreeMap<String, String>) -> Option<String> {
    match stage {
        [PsToken::Word(w)] if w.q != Quote::Single && ps_variable(&w.w).is_some() => vars.get(&ps_variable(&w.w)?).cloned(),
        [PsToken::Word(w)] if w.q == Quote::Single || (w.q == Quote::Double && !w.w.contains('$')) => Some(w.w.clone()),
        _ => None,
    }
}

/// `<# … #>` block comments removed (outside strings), also in the middle of a word, where the scanner sees none.
fn strip_block_comments(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < t.len() {
        if let Some(string) = literal_at(&t, i) {
            out.extend(&t[i..string.end]);
            i = string.end;
        } else if let Some(end) = braced_variable_at(&t, i) {
            out.extend(&t[i..end]);
            i = end;
        } else if let Some(end) = comment_at(&t, i, t[i] == '#') {
            out.push(' ');
            i = end;
        } else {
            // An escaped character opens nothing.
            let n = if t[i] == '`' && i + 1 < t.len() { 2 } else { 1 };
            out.extend(&t[i..i + n]);
            i += n;
        }
    }
    out
}

/// The elements of a list of literals (`'delete','ns'`, `@('delete', 'ns')`), or `None` when the words are something else.
fn literal_list(words: &[PsWord]) -> Option<Vec<String>> {
    let mut elements: Vec<String> = words.iter().filter(|w| w.w != "," || w.q != Quote::None).map(|w| w.w.clone()).collect();
    let literal = |w: &PsWord| (w.w == "," && w.q == Quote::None) || w.q == Quote::Single || (w.q == Quote::Double && !w.w.contains('$'));
    let bracketed = words.first().is_some_and(|w| w.w.starts_with("@("));
    if elements.is_empty() || !words.iter().all(literal) || (elements.len() < 2 && !bracketed) {
        return None;
    }
    without_brackets(&mut elements);
    Some(elements)
}

/// Takes the `@(…)` or `(…)` around the values of a list away.
fn without_brackets(values: &mut [String]) {
    let from = match values.first() {
        Some(v) if v.starts_with("@(") => 2,
        Some(v) if v.starts_with('(') => 1,
        _ => return,
    };
    if values.last().is_some_and(|v| v.ends_with(')')) {
        values[0].drain(..from);
        if let Some(last) = values.last_mut() {
            last.pop();
        }
    }
}

/// Words joined into a command line again (for `-Command`, `/c`, `-ArgumentList`): each scanner reads it once more.
fn joined(words: &[Word]) -> String {
    words.iter().map(|w| w.w.as_str()).collect::<Vec<_>>().join(" ")
}

/// [`joined`], with each word that has white space in quotes: the program that gets the line splits it into the same words again.
fn joined_words(words: &[Word]) -> String {
    match words {
        [text] => text.w.clone(),
        _ => words.iter().map(|w| if w.w.contains(char::is_whitespace) { format!("'{}'", w.w.replace('\'', "'\\''")) } else { w.w.clone() }).collect::<Vec<_>>().join(" "),
    }
}

impl Ctx<'_> {
    /// Reads `text` as PowerShell: each pipeline stage of each statement.
    pub(super) fn scan_powershell(&mut self, text: &str, vars: &mut BTreeMap<String, String>, depth: usize) {
        if depth > super::MAX_DEPTH {
            self.unseen.push(Unseen::TooDeep);
            return;
        }
        let was = std::mem::replace(&mut self.windows, true);
        let text = strip_block_comments(text);
        for statement in ps_statements(&text) {
            let mut prev: Option<&[PsToken]> = None;
            for stage in &statement {
                // Commas stay as words of their own: `Start-Process` reads `-ArgumentList a,b` from them.
                let words: Vec<PsWord> = stage
                    .iter()
                    .filter_map(|t| match t {
                        PsToken::Word(w) => Some(w.clone()),
                        PsToken::Comma => Some(PsWord { w: ",".into(), q: Quote::None, unclear: false }),
                        PsToken::Sep(_) => None,
                    })
                    .collect();
                self.ps_words(&words, prev, vars, depth);
                prev = Some(stage);
            }
        }
        self.windows = was;
    }

    /// The words of a `cmd /c` line. A program gets each quoted word as one, so its text is read with those quotes; when the first
    /// word is a whole text (`cmd /c "rd /s" x`), `cmd` takes its quotes off and reads the line without them.
    fn scan_cmd_line(&mut self, words: &[Word], scope: &BTreeMap<String, String>, depth: usize) {
        // `@` in front of a command only keeps `cmd` from showing it.
        let mut words = words.to_vec();
        if let Some(first) = words.first_mut() {
            first.w = first.w.trim_start_matches('@').to_string();
        }
        let words = &words[..];
        let quoted = |w: &Word| match (w.w.contains(char::is_whitespace), w.w.contains('"')) {
            (true, false) => format!("\"{}\"", w.w),
            (true, true) => format!("'{}'", w.w.replace('\'', "'\\''")),
            _ => w.w.clone(),
        };
        let (plain, quoted) = (joined(words), words.iter().map(quoted).collect::<Vec<_>>().join(" "));
        let whole = words.first().is_some_and(|w| w.w.contains(char::is_whitespace));
        if !whole && plain != quoted {
            self.scan_windows_text(&quoted, scope, depth);
            return;
        }
        self.scan_windows_text(&plain, scope, depth);
        if words.len() > 1 && plain != quoted {
            self.scan_windows_text(&quoted, scope, depth);
        }
    }

    /// Text that is Windows command text whatever line it came from (`powershell -Command`, `cmd /c`): read both ways.
    /// `scope`: the variables of the line that it stands in.
    fn scan_windows_text(&mut self, text: &str, scope: &BTreeMap<String, String>, depth: usize) {
        let was = std::mem::replace(&mut self.windows, true);
        self.scan_text(text, &mut scope.clone(), depth);
        self.windows = was;
    }

    /// `words` with the values of the variables that the line has assigned.
    fn expanded(&mut self, words: &[Word], scope: &BTreeMap<String, String>) -> Vec<Word> {
        let mut left = self.work;
        let mut out = Vec::with_capacity(words.len());
        for w in words {
            let text = substituted(&w.w, scope, true, left).unwrap_or_else(|| w.w.clone());
            left = left.saturating_sub(text.len());
            out.push(Word { w: text, ..w.clone() });
        }
        if self.work(out.iter().map(|w| w.w.len()).sum()) { out } else { words.to_vec() }
    }

    /// One pipeline stage of PowerShell.
    fn ps_words(&mut self, words: &[PsWord], prev: Option<&[PsToken]>, vars: &mut BTreeMap<String, String>, depth: usize) {
        let mut i = 0;
        // A type constraint before an assignment: `[string]$x = …`.
        while words.get(i).is_some_and(|w| w.q == Quote::None && w.w.starts_with('[') && w.w.ends_with(']') && !w.w.contains("]::")) {
            i += 1;
        }
        let Some(first) = words.get(i) else { return };
        // `[string]$x = …` written without a space.
        let uncast;
        let first = match first.w.find("]$") {
            Some(p) if first.q == Quote::None && first.w.starts_with('[') => {
                uncast = PsWord { w: first.w[p + 1..].to_string(), q: first.q, unclear: first.unclear };
                &uncast
            }
            _ => first,
        };
        if let Some((name, glued)) = assignment_target(first, words.get(i + 1)) {
            let mut rhs: Vec<PsWord> = Vec::new();
            match glued {
                // `$x='ssh'`: the scanner gives one word whose quote is the value's.
                Some(v) if !v.is_empty() => {
                    rhs.push(PsWord { w: v, q: first.q, unclear: first.unclear });
                    rhs.extend(words[i + 1..].iter().cloned());
                }
                Some(_) => rhs.extend(words[i + 1..].iter().cloned()),
                None => rhs.extend(words[i + 2..].iter().cloned()),
            }
            match rhs.as_slice() {
                // (A bare number is a value too: `$n = 0`.)
                [one] if one.q == Quote::Single || (one.q == Quote::Double && !one.w.contains('$')) || is_number(one) => {
                    vars.insert(name, one.w.clone());
                }
                // `$a = 'delete','ns','shop'; kubectl $a`: each element is an argument.
                list if literal_list(list).is_some_and(|list| self.work(list.iter().map(String::len).sum())) => {
                    vars.insert(name, literal_list(list).unwrap_or_default().join(" "));
                }
                // The right side is a pipeline: `$out = ssh host uptime`.
                _ => self.ps_words(&rhs, None, vars, depth),
            }
            return;
        }
        let mut cmd = first.clone();
        let mut call = false;
        if cmd.q == Quote::None && (cmd.w == "&" || cmd.w == ".") {
            call = true;
            i += 1;
            let Some(next) = words.get(i) else { return };
            cmd = next.clone();
        } else if cmd.w.len() > 1 && cmd.w.starts_with('&') {
            // `&'C:\…\ssh.exe'`: the scanner glues the operator to the quoted path (and records the quote).
            call = true;
            cmd.w.remove(0);
        }
        if call {
            if cmd.q != Quote::Single {
                if let Some(var) = ps_variable(&cmd.w) {
                    match vars.get(&var) {
                        Some(value) => cmd = PsWord { w: value.clone(), q: Quote::Single, unclear: false },
                        None => {
                            self.unseen.push(Unseen::UnknownVariable(var));
                            return;
                        }
                    }
                } else if cmd.w.starts_with('(') || cmd.w.starts_with("$(") || cmd.w.starts_with('{') {
                    // `& (Get-Command ssh)`: computed; the inside is read on its own by the POSIX reading.
                    self.unseen.push(Unseen::CommandSubstitution);
                    // `& (Get-Command [-Name] kubectl).Source delete …`: the words behind the parenthesis are the arguments.
                    let of_command = self.risks && matches!(cmd.w.to_ascii_lowercase().as_str(), "(get-command" | "(gcm");
                    let end = words[i + 1..].iter().position(|w| w.w.contains(')')).map(|end| i + 1 + end);
                    if let Some(end) = end.filter(|_| of_command) {
                        let named = words[i + 1..=end].iter().filter(|w| w.w != "," && !w.w.starts_with(is_dash));
                        let names: Vec<String> = named.map(|w| w.w.split(')').next().unwrap_or_default().to_string()).filter(|name| !name.is_empty()).take(4).collect();
                        for program in names {
                            let all = std::iter::once(PsWord { w: program, q: Quote::Single, unclear: false }).chain(words[end + 1..].iter().cloned());
                            self.command(all.map(|w| posix_word(&w)).collect(), vars, None, depth);
                        }
                    }
                    return;
                }
            }
        } else {
            // Without a call operator a string, a variable, a number or a parenthesised expression is a value, not a
            // command (`'ssh' | Out-File x`, `$x -eq 'ssh'`).
            if cmd.q != Quote::None {
                return;
            }
            if cmd.w.starts_with(['$', '(', '@', '[', '{', '<', '>', '-', '+', '!', '=', ',']) {
                return;
            }
            // `return kubectl …`, and `if exist x rd …` in a text for `cmd.exe`.
            let line: Vec<&str> = words[i..].iter().take(64).map(|w| w.w.as_str()).collect();
            let skip = words_before_command(&line);
            if skip > 0 && i + skip < words.len() {
                let mut rest = words[i + skip..].to_vec();
                if rest[0].q == Quote::None && rest[0].w.len() > 1 && rest[0].w.starts_with('(') {
                    rest[0].w.remove(0); // `if exist x (rd …)`
                }
                self.ps_words(&rest, prev, vars, depth);
                return;
            }
            if PS_KEYWORDS.contains(&cmd.w.to_ascii_lowercase().as_str()) {
                return;
            }
        }
        if cmd.q != Quote::Single {
            // PowerShell's escape character: `s`sh` is `ssh`.
            cmd.w = cmd.w.replace('`', "");
        }
        let args = &words[i + 1..];
        let name = windows_program_name(&cmd.w);
        if name == "iex" || name == "invoke-expression" {
            self.ps_invoke_expression(args, prev, vars, depth);
            return;
        }
        if name == "start" && !call {
            // In PowerShell `start` is the alias of `Start-Process`, not `cmd`'s `start`.
            let args = self.expanded(&args.iter().map(posix_word).collect::<Vec<_>>(), vars);
            self.start_process(&args, vars, depth);
            return;
        }
        if matches!(name.as_str(), "powershell" | "pwsh") && args.last().is_some_and(|w| w.w == "-") {
            // `'…' | powershell -Command -`; with a text of its own (`-Command 'a' -`) it runs that one, which is read below.
            if let Some(text) = prev.and_then(|stage| literal_stage(stage, vars)) {
                self.scan_windows_text(&text, &BTreeMap::new(), depth + 1);
                if only_input(args) {
                    return;
                }
            }
        }
        let mut all = vec![posix_word(&cmd)];
        // `@a` gives a program the elements of `$a`.
        let splat = |w: &PsWord| w.w.strip_prefix('@').filter(|name| w.q == Quote::None && vars.contains_key(&name.to_ascii_lowercase())).map(|name| Word::plain(&format!("${}", name.to_ascii_lowercase())));
        all.extend(args.iter().map(|w| splat(w).unwrap_or_else(|| posix_word(w))));
        self.command(all, vars, None, depth);
    }

    /// `Invoke-Expression` (`iex`) in a PowerShell stage: a literal is read as PowerShell, an expansion cannot be.
    fn ps_invoke_expression(&mut self, args: &[PsWord], prev: Option<&[PsToken]>, vars: &BTreeMap<String, String>, depth: usize) {
        let mut values: Vec<PsWord> = Vec::new();
        for a in args {
            if a.w == "," {
                continue;
            }
            if a.q == Quote::None {
                if let Some((name, None)) = ps_parameter(&a.w) {
                    if "command".starts_with(name.as_str()) {
                        continue;
                    }
                }
            }
            // `-Command:'…'`
            let glued = ps_parameter(&a.w).filter(|(name, _)| "command".starts_with(name.as_str())).and_then(|(_, value)| value);
            let text = glued.unwrap_or_else(|| a.w.clone());
            let known = if a.q == Quote::Single { None } else { substituted(&text, vars, true, self.work).filter(|text| self.work(text.len())) };
            // What was a variable is known text now.
            let q = if known.as_ref().is_some_and(|text| !text.contains('$')) { Quote::Single } else { a.q };
            values.push(PsWord { w: known.unwrap_or(text), q, unclear: false });
        }
        if values.is_empty() {
            // `'ssh -V' | iex`
            match prev.and_then(|stage| literal_stage(stage, vars)) {
                Some(text) => self.scan_windows_text(&text, vars, depth + 1),
                None => self.unseen.push(Unseen::Eval),
            }
            return;
        }
        if values.iter().any(|v| v.q != Quote::Single && (v.w.contains('$') || v.w.starts_with('('))) {
            self.unseen.push(Unseen::Eval);
            // The words around the expansion may tell already.
            if !self.risks {
                return;
            }
        }
        let text = values.iter().map(|v| v.w.as_str()).collect::<Vec<_>>().join(" ");
        self.scan_windows_text(&text, vars, depth + 1);
    }

    /// The Windows wrappers and shells of a command whose (Windows) name is `name`; `words[0]` is its command word.
    pub(super) fn windows_wrapper(&mut self, name: &str, words: &mut Vec<Word>, scope: &BTreeMap<String, String>, depth: usize) -> Wrapped {
        if matches!(name, "powershell" | "pwsh" | "cmd" | "start-process" | "saps" | "iex" | "invoke-expression" | "runas") {
            *words = self.expanded(words, scope);
        }
        match name {
            "powershell" | "pwsh" => {
                self.powershell_command(&words[1..], scope, depth);
                Wrapped::Done
            }
            "cmd" => {
                self.cmd_command(&words[1..], scope, depth);
                Wrapped::Done
            }
            "start-process" | "saps" => {
                self.start_process(&words[1..], scope, depth);
                Wrapped::Done
            }
            "iex" | "invoke-expression" => {
                // Reached from the POSIX reading or behind a wrapper; quotes are gone, so any `$` cannot be seen through.
                let text = joined(&words[1..]);
                let computed = words.len() < 2 || text.contains('$');
                if computed {
                    self.unseen.push(Unseen::Eval);
                }
                if !computed || (self.risks && words.len() > 1) {
                    self.scan_windows_text(&text, scope, depth + 1);
                }
                Wrapped::Done
            }
            // `cmd`'s `start [/d dir] [/b] ["title"] program …` (and Git Bash's `start`, which calls it); PowerShell's
            // `start` is `Start-Process` and is read in its stage before this.
            "start" => {
                words.remove(0);
                loop {
                    let Some(w) = words.first() else { break };
                    let lower = w.w.to_ascii_lowercase();
                    if !w.q && lower.starts_with('/') {
                        let with_value = matches!(lower.as_str(), "/d" | "/node" | "/affinity");
                        words.drain(..if with_value { 2.min(words.len()) } else { 1 });
                    } else if w.q && words.len() > 1 {
                        words.remove(0); // the window title
                    } else {
                        break;
                    }
                }
                Wrapped::Peeled
            }
            "call" => {
                words.remove(0);
                Wrapped::Peeled
            }
            // Git Bash's console wrapper: `winpty ssh host`.
            "winpty" => {
                words.remove(0);
                skip_options(words, "", &[]);
                Wrapped::Peeled
            }
            // `wsl [options] [--exec|-e program args | -- command line | command line]`.
            "wsl" => {
                let mut k = 1;
                while let Some(w) = words.get(k) {
                    match w.w.as_str() {
                        "-d" | "--distribution" | "-u" | "--user" | "--cd" | "--shell-type" | "--distribution-id" => k += 2,
                        "-e" | "--exec" => {
                            let rest = words[k + 1..].to_vec();
                            self.command(rest, &BTreeMap::new(), None, depth + 1);
                            return Wrapped::Done;
                        }
                        "--" => {
                            k += 1;
                            break;
                        }
                        // `~`: in the home directory.
                        o if o.starts_with('-') || o == "~" => k += 1,
                        _ => break,
                    }
                }
                if k < words.len() {
                    let text = joined_words(&words[k..]);
                    self.scan_text(&text, &mut BTreeMap::new(), depth + 1);
                }
                Wrapped::Done
            }
            // `runas /user:x "program args"`: the command line is the last word.
            "runas" => {
                if let Some(text) = words[1..].iter().rev().find(|w| !w.w.starts_with('/')).map(|w| w.w.clone()) {
                    self.scan_windows_text(&text, scope, depth + 1);
                }
                Wrapped::Done
            }
            _ => Wrapped::No,
        }
    }

    /// `powershell`/`pwsh` and its options: the text of `-Command` (or of a bare command), `-EncodedCommand` decoded,
    /// the file of `-File`.
    fn powershell_command(&mut self, args: &[Word], scope: &BTreeMap<String, String>, depth: usize) {
        let mut i = 0;
        while let Some(a) = args.get(i) {
            let lower = a.w.to_ascii_lowercase();
            if !a.q && lower.len() > 1 && lower.starts_with(|c| c == '/' || is_dash(c)) {
                let n = lower.trim_start_matches(|c| c == '/' || is_dash(c));
                match shell_option(n) {
                    ShellOption::Command => {
                        let text = joined(&args[i + 1..]);
                        if text.trim() == "-" {
                            self.unseen.push(Unseen::ShellReadsStdin);
                        } else if !text.trim().is_empty() {
                            self.scan_windows_text(&text, scope, depth + 1);
                        }
                        return;
                    }
                    ShellOption::Encoded => {
                        match args.get(i + 1).and_then(|w| decode_encoded(&w.w)) {
                            Some(text) => self.scan_windows_text(&text, scope, depth + 1),
                            None => self.unseen.push(Unseen::EncodedCommand),
                        }
                        return;
                    }
                    ShellOption::File => {
                        if let Some(f) = args.get(i + 1) {
                            self.script_file(&f.w);
                        }
                        return;
                    }
                    ShellOption::Value => i += 2,
                    ShellOption::Switch => i += 1,
                }
                continue;
            }
            // A bare word: Windows PowerShell reads the rest as `-Command`, PowerShell 7 as `-File`.
            if lower.trim_end_matches(['.', ' ']).ends_with(".ps1") {
                self.script_file(&a.w);
            } else {
                self.scan_windows_text(&joined(&args[i..]), scope, depth + 1);
            }
            return;
        }
        // No command: an interactive shell, which the matcher was offered already.
    }

    /// A script file a shell runs: a run when the matcher knows its name, otherwise it cannot be seen through.
    fn script_file(&mut self, file: &str) {
        let name = windows_program_name(file);
        match (self.matcher)(&[name.as_str()]) {
            Some(label) => self.runs.push(label),
            None => self.unseen.push(Unseen::ScriptFile(file.to_string())),
        }
    }

    /// `cmd [/d] [/q] [/s] … /c|/k command line`. Git Bash passes the switch as `//c` so that its path conversion
    /// leaves it alone.
    fn cmd_command(&mut self, args: &[Word], scope: &BTreeMap<String, String>, depth: usize) {
        for (i, a) in args.iter().enumerate() {
            let lower = a.w.to_ascii_lowercase();
            let Some(switch) = lower.strip_prefix("//").or_else(|| lower.strip_prefix('/')) else {
                return; // a bare word: nothing for `cmd` to run
            };
            // `/cdir`: the command may follow the switch directly. `/d/c`: so may another switch.
            let at = std::iter::once(0).chain(switch.match_indices('/').map(|(k, _)| k + 1)).find(|&k| switch[k..].starts_with(['c', 'k']));
            if let Some(at) = at {
                let glued = &a.w[a.w.len() - switch.len() + at + 1..];
                let mut line = args[i + 1..].to_vec();
                if !glued.trim().is_empty() {
                    line.insert(0, Word { w: glued.to_string(), ..a.clone() });
                }
                if !line.is_empty() {
                    self.scan_cmd_line(&line, scope, depth + 1);
                }
                return;
            }
        }
    }

    /// `Start-Process [-FilePath] program [[-ArgumentList] args]`: the program with its arguments is read as a command
    /// line; a web address as the program opens the user's browser (offered to the matcher as `start <address>`).
    fn start_process(&mut self, args: &[Word], scope: &BTreeMap<String, String>, depth: usize) {
        let values = |i: usize| -> (Vec<String>, usize) {
            let mut v = vec![args[i].w.clone()];
            let mut k = i;
            while args.get(k + 1).is_some_and(|w| w.w == ",") && args.get(k + 2).is_some() {
                v.push(args[k + 2].w.clone());
                k += 2;
            }
            without_brackets(&mut v);
            (v, k + 1)
        };
        // `-ArgumentList:'delete ns shop'` is one word with a quote in it.
        let quoted_value = |w: &Word| ps_parameter(&w.w).filter(|(n, value)| value.is_some() && n.len() > 1 && ("filepath".starts_with(n.as_str()) || "argumentlist".starts_with(n.as_str())));
        let mut file: Option<String> = None;
        let mut arguments: Vec<String> = Vec::new();
        let mut positional = 0;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a.w == "," {
                i += 1;
                continue;
            }
            if let Some((n, glued)) = if a.q { quoted_value(a) } else { ps_parameter(&a.w) } {
                let is_file = n == "path" || n == "pspath" || "filepath".starts_with(n.as_str());
                let is_args = n == "args" || "argumentlist".starts_with(n.as_str());
                let is_switch = START_SWITCHES.iter().any(|s| s.starts_with(n.as_str())) && !START_VALUES.iter().any(|s| s.starts_with(n.as_str()));
                let value = match glued {
                    Some(v) => {
                        i += 1;
                        Some(vec![v])
                    }
                    None if is_switch || i + 1 >= args.len() => {
                        i += 1;
                        None
                    }
                    None => {
                        let (v, next) = values(i + 1);
                        i = next;
                        Some(v)
                    }
                };
                match (is_file, is_args, value) {
                    (true, _, Some(v)) => file = v.into_iter().next(),
                    (_, true, Some(v)) => arguments = v,
                    _ => {}
                }
                continue;
            }
            let (v, next) = values(i);
            i = next;
            match positional {
                0 if file.is_none() => file = v.into_iter().next(),
                _ if arguments.is_empty() => arguments = v,
                _ => {}
            }
            positional += 1;
        }
        let Some(file) = file else { return };
        if let Some(label) = (self.matcher)(&["start", file.as_str()]) {
            self.runs.push(label);
            return;
        }
        // Read again by the scanner, not run.
        let quoted: String = file.chars().flat_map(|c| std::iter::repeat_n(c, if is_single_quote(c) { 2 } else { 1 })).collect();
        let text = format!("& '{quoted}' {}", arguments.join(" "));
        self.scan_windows_text(&text, scope, depth + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{detect_in, program_named, Detection, Dialect};

    const APP: [&str; 8] = ["ssh", "scp", "sftp", "sshpass", "partnerit-core", "bd", "tmux.sh", "rdp.sh"];

    fn detect(line: &str, dialect: Dialect) -> Detection {
        detect_in(line, dialect, &|w: &[&str]| program_named(w, &APP).or_else(|| crate::browser_launch(w)))
    }

    /// Lines of PowerShell, `cmd` and Git Bash on Windows that run a guarded program.
    #[test]
    fn windows_lines_that_run_a_guarded_program() {
        let runs = [
            ("ssh.exe -V", "ssh"),
            ("ssh.EXE -V", "ssh"),
            ("SSH -V", "ssh"),
            (r"C:\Windows\System32\OpenSSH\ssh -V", "ssh"),
            (r"C:\Windows\System32\OpenSSH\ssh.exe -V", "ssh"),
            (r"& 'C:\Program Files\OpenSSH\ssh.exe' admin@host", "ssh"),
            (r#"& "C:\Program Files\OpenSSH\ssh.exe" admin@host"#, "ssh"),
            (r"&'C:\Program Files\OpenSSH\ssh.exe' admin@host", "ssh"),
            (r". C:\tools\ssh.exe -V", "ssh"),
            (r".\ssh.exe -V", "ssh"),
            (r#"& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -V"#, "ssh"),
            ("Get-Date; ssh.exe -V", "ssh"),
            ("Get-Date && ssh -V", "ssh"),
            ("Test-Path x || ssh -V", "ssh"),
            ("Get-Date\nssh -V", "ssh"),
            ("ssh -V 2>&1 | Out-String", "ssh"),
            ("$out = ssh.exe host uptime", "ssh"),
            ("[string]$out = ssh host uptime", "ssh"),
            (r"$x = 'C:\Program Files\OpenSSH\ssh.exe'; & $x -V", "ssh"),
            ("$X='ssh'; & $x -V", "ssh"),
            ("Start-Process ssh -ArgumentList 'host'", "ssh"),
            (r"Start-Process -FilePath 'C:\Windows\System32\OpenSSH\ssh.exe' -ArgumentList '-V' -Wait -NoNewWindow", "ssh"),
            ("start ssh.exe", "ssh"),
            ("saps -Wait ssh", "ssh"),
            ("Start-Process powershell -ArgumentList '-Command','ssh -V'", "ssh"),
            ("cmd /c ssh -V", "ssh"),
            (r#"cmd.exe /c "ssh.exe -V""#, "ssh"),
            (r#"cmd /c "dir & ssh -V""#, "ssh"),
            ("cmd //c ssh -V", "ssh"),
            (r#"cmd /s /c "ssh host""#, "ssh"),
            (r#"cmd /c start "" ssh host"#, "ssh"),
            (r#"powershell -Command "ssh -V""#, "ssh"),
            (r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& 'C:\Windows\System32\OpenSSH\ssh.exe' -V""#, "ssh"),
            ("pwsh -c 'Get-Date; ssh -V'", "ssh"),
            ("powershell -EncodedCommand cwBzAGgAIAAtAFYA", "ssh"),
            ("powershell ssh -V", "ssh"),
            ("iex 'ssh -V'", "ssh"),
            (r#"Invoke-Expression -Command "ssh -V""#, "ssh"),
            ("'ssh -V' | iex", "ssh"),
            ("Invoke-Command -ScriptBlock { ssh host }", "ssh"),
            (r#"1..3 | ForEach-Object { ssh "h$_" uptime }"#, "ssh"),
            ("if (Test-Path x) { ssh h }", "ssh"),
            ("Write-Output (ssh h uptime)", "ssh"),
            ("$v = $(ssh -V)", "ssh"),
            ("s`sh -V", "ssh"),
            ("<# note #> ssh -V", "ssh"),
            ("scp.exe a h:b", "scp"),
            ("sftp.exe h", "sftp"),
            ("partnerit-core.exe serve", "partnerit-core"),
            (r"C:\Users\u\bin\bd.cmd ready", "bd"),
            ("/c/Windows/System32/OpenSSH/ssh.exe -V", "ssh"),
            ("'/c/Program Files/OpenSSH/ssh.exe' host", "ssh"),
            ("bash -c 'ssh.exe -V'", "ssh"),
            (r#""C:\Program Files\Git\bin\bash.exe" -lc 'ssh -V'"#, "ssh"),
            ("winpty ssh host", "ssh"),
            ("wsl ssh host", "ssh"),
            ("wsl -d Ubuntu -e ssh host", "ssh"),
            ("sudo ssh host", "ssh"),
            (r#"runas /user:admin "ssh host""#, "ssh"),
            ("Start-Process msedge.exe 'https://example.org'", "msedge"),
            ("Start-Process 'https://example.org'", "a web address opened in the user's browser"),
            (r"& 'C:\Program Files\Google\Chrome\Application\chrome.exe' --headless", "chrome"),
        ];
        let wrong: Vec<String> = runs
            .iter()
            .filter(|(line, label)| detect(line, Dialect::Windows) != Detection::Runs(vec![label.to_string()]))
            .map(|(line, _)| format!("{line:?}: {:?}", detect(line, Dialect::Windows)))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn windows_lines_that_cannot_be_seen_through() {
        for line in ["& $exe -V", "iex $cmd", "powershell -EncodedCommand AAAA!", r"powershell -File .\deploy.ps1", r".\deploy.ps1", "& (Get-Command ssh) -V", "%SSH% -V"] {
            assert!(matches!(detect(line, Dialect::Windows), Detection::CannotTell(_)), "{line:?}: {:?}", detect(line, Dialect::Windows));
        }
    }

    /// Names as data, and names that only look like a guarded one.
    #[test]
    fn windows_lines_that_run_none() {
        let wrong = [
            "Get-Content ssh.txt",
            "echo ssh",
            "Write-Output ssh",
            "myssh.exe -V",
            r"C:\tools\sshd\x.exe",
            "sshd.exe -t",
            "ssh-keygen.exe -l -f key.pub",
            "Get-Command ssh",
            "where.exe ssh",
            "Select-String -Pattern ssh -Path x",
            r"Get-ChildItem C:\Windows\System32\OpenSSH",
            r#"git commit -m "use ssh.exe""#,
            "cmd /c dir",
            "powershell -Command Get-Date",
            r"Test-Path 'C:\Windows\System32\OpenSSH\ssh.exe'",
            "Start-Process notepad.exe",
        ]
        .iter()
        .filter(|line| detect(line, Dialect::Windows) != Detection::No)
        .map(|line| format!("{line:?}: {:?}", detect(line, Dialect::Windows)))
        .collect::<Vec<_>>();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // A variable compared with a name: an expression, not a run (the POSIX reading cannot see `$x`).
        assert!(!matches!(detect("$x -eq 'ssh'", Dialect::Windows), Detection::Runs(_)));
    }

    /// The documented cost of reading a Windows line both ways: a heredoc's data line is a command for PowerShell, a
    /// quoted name at the start of a PowerShell statement is a command for bash.
    #[test]
    fn a_line_is_read_by_both_shells() {
        assert_eq!(detect("'ssh' | Out-File x.txt", Dialect::Windows), Detection::Runs(vec!["ssh".into()]));
        assert_eq!(detect("cat <<'EOF' > notes.txt\nssh h\nEOF", Dialect::Windows), Detection::Runs(vec!["ssh".into()]));
        assert_eq!(detect("cat <<'EOF' > notes.txt\nssh h\nEOF", Dialect::Posix), Detection::No);
    }

    /// POSIX lines keep the POSIX rules; a `.exe` word is a Windows program run through WSL.
    #[test]
    fn posix_lines_keep_posix_names() {
        assert_eq!(detect("SSH -V", Dialect::Posix), Detection::No);
        assert_eq!(detect("echo ssh.exe", Dialect::Posix), Detection::No);
        for line in ["/mnt/c/Windows/System32/OpenSSH/ssh.exe -V", "ssh.exe -V", "powershell.exe -Command 'ssh -V'", "cmd.exe /c ssh -V"] {
            assert_eq!(detect(line, Dialect::Posix), Detection::Runs(vec!["ssh".into()]), "{line:?}");
        }
    }

    #[test]
    fn program_names() {
        for (word, name) in [
            ("ssh.exe", "ssh"),
            ("SSH.EXE", "ssh"),
            (r"C:\Windows\System32\OpenSSH\ssh", "ssh"),
            (r"C:\Program Files\OpenSSH\ssh.exe", "ssh"),
            ("/c/Windows/System32/OpenSSH/ssh.exe", "ssh"),
            ("s`sh", "ssh"),
            ("ssh.exe.", "ssh"),
            ("partnerit-core.EXE", "partnerit-core"),
            ("bd.cmd", "bd"),
            ("tmux.sh", "tmux.sh"),
            (r"C:\tools\sshd\x.exe", "x"),
            ("myssh.exe", "myssh"),
            (".exe", ".exe"),
        ] {
            assert_eq!(windows_program_name(word), name, "{word}");
        }
    }

    #[test]
    fn encoded_commands_decode() {
        // `ssh -V` in UTF-16LE, Base64.
        assert_eq!(decode_encoded("cwBzAGgAIAAtAFYA").as_deref(), Some("ssh -V"));
        assert_eq!(decode_encoded("not base64!"), None);
    }

    #[test]
    fn block_comments_are_removed() {
        assert_eq!(strip_block_comments("a <# ssh h #> b").split_whitespace().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(strip_block_comments("'<# kept #>'"), "'<# kept #>'");
    }
}
