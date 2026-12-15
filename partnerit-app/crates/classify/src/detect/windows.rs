//! Windows lines for [`super::detect_in`] (job-68zk). The port's own: the original guard (blast-radius) reads only bash
//! lines, and its PowerShell scanner (`psScan`, `psStatements`, `psCmdIndex`, `psCmd`, ported in
//! [`crate::powershell`]) only classifies the text sent to the RDP driver. This module reuses that scanner unchanged
//! (the differential test compares it with the original) to find the command word of each PowerShell statement, and
//! hands the words to the same wrapper logic as a POSIX line.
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

use super::{skip_options, Ctx, Unseen};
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

/// Options of `powershell`/`pwsh` that take a value (full names; a prefix of two or more letters is accepted, as
/// PowerShell does).
const PS_VALUE_OPTIONS: &[&str] = &[
    "executionpolicy", "windowstyle", "workingdirectory", "inputformat", "outputformat", "configurationname", "version", "custompipename",
    "settingsfile", "psconsolefile",
];
/// Their short aliases.
const PS_VALUE_ALIASES: &[&str] = &["ep", "ex", "w", "wd", "if", "of", "v", "config"];

/// `Start-Process` switches (no value) and the parameters with a value other than the program and its arguments.
const START_SWITCHES: &[&str] = &["wait", "nonewwindow", "passthru", "loaduserprofile", "usenewenvironment", "whatif", "confirm", "verbose", "debug"];
const START_VALUES: &[&str] = &[
    "credential", "environment", "redirectstandarderror", "redirectstandardinput", "redirectstandardoutput", "verb", "windowstyle", "workingdirectory",
    "filepath", "argumentlist",
];

/// `-Name` or `-Name:value` of PowerShell: the name in lower case and the value after `:`.
fn ps_parameter(w: &str) -> Option<(String, Option<String>)> {
    let rest = w.strip_prefix('-')?;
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

/// A Word of the POSIX side for a PowerShell word (a quoted word is not a reserved word or a redirection there).
fn posix_word(w: &PsWord) -> Word {
    let q = w.q != Quote::None;
    Word { w: w.w.clone(), q, quote_start: q.then_some(0) }
}

/// The text of a statement that is one literal string (`'ssh -V'`, or `"ssh -V"` without an expansion).
fn literal_stage(stage: &[PsToken]) -> Option<String> {
    match stage {
        [PsToken::Word(w)] if w.q == Quote::Single || (w.q == Quote::Double && !w.w.contains('$')) => Some(w.w.clone()),
        _ => None,
    }
}

/// `<# … #>` block comments removed (outside quotes): a block comment is not code, and the scanner of the original
/// knows only `#` line comments.
fn strip_block_comments(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < t.len() {
        let c = t[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '<' && t.get(i + 1) == Some(&'#') => {
                let end = (i + 2..t.len().saturating_sub(1)).find(|&k| t[k] == '#' && t[k + 1] == '>');
                i = end.map(|k| k + 2).unwrap_or(t.len());
                out.push(' ');
                continue;
            }
            None => {}
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The text of `powershell -EncodedCommand`: Base64 of UTF-16LE.
fn decode_encoded(text: &str) -> Option<String> {
    let mut bits: u32 = 0;
    let mut n = 0;
    let mut bytes = Vec::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return None,
        };
        bits = (bits << 6) | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            bytes.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes.chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    String::from_utf16(&units).ok()
}

/// Words joined into a command line again (for `-Command`, `/c`, `-ArgumentList`): each scanner reads it once more.
fn joined(words: &[Word]) -> String {
    words.iter().map(|w| w.w.as_str()).collect::<Vec<_>>().join(" ")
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
                        PsToken::Comma => Some(PsWord { w: ",".into(), q: Quote::None }),
                        PsToken::Sep(_) => None,
                    })
                    .collect();
                self.ps_words(&words, prev, vars, depth);
                prev = Some(stage);
            }
        }
        self.windows = was;
    }

    /// Text that is Windows command text whatever line it came from (`powershell -Command`, `cmd /c`): read both ways.
    fn scan_windows_text(&mut self, text: &str, depth: usize) {
        let was = std::mem::replace(&mut self.windows, true);
        self.scan_text(text, &mut BTreeMap::new(), depth);
        self.windows = was;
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
                uncast = PsWord { w: first.w[p + 1..].to_string(), q: first.q };
                &uncast
            }
            _ => first,
        };
        if let Some((name, glued)) = assignment_target(first, words.get(i + 1)) {
            let mut rhs: Vec<PsWord> = Vec::new();
            match glued {
                // `$x='ssh'`: the scanner gives one word whose quote is the value's.
                Some(v) if !v.is_empty() => {
                    rhs.push(PsWord { w: v, q: first.q });
                    rhs.extend(words[i + 1..].iter().cloned());
                }
                Some(_) => rhs.extend(words[i + 1..].iter().cloned()),
                None => rhs.extend(words[i + 2..].iter().cloned()),
            }
            match rhs.as_slice() {
                [one] if one.q == Quote::Single || (one.q == Quote::Double && !one.w.contains('$')) => {
                    vars.insert(name, one.w.clone());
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
                        Some(value) => cmd = PsWord { w: value.clone(), q: Quote::Single },
                        None => {
                            self.unseen.push(Unseen::UnknownVariable(var));
                            return;
                        }
                    }
                } else if cmd.w.starts_with('(') || cmd.w.starts_with("$(") || cmd.w.starts_with('{') {
                    // `& (Get-Command ssh)`: computed; the inside is read on its own by the POSIX reading.
                    self.unseen.push(Unseen::CommandSubstitution);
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
            self.ps_invoke_expression(args, prev, depth);
            return;
        }
        if name == "start" && !call {
            // In PowerShell `start` is the alias of `Start-Process`, not `cmd`'s `start`.
            self.start_process(&args.iter().map(posix_word).collect::<Vec<_>>(), depth);
            return;
        }
        let mut all = vec![posix_word(&cmd)];
        all.extend(args.iter().map(posix_word));
        self.command(all, &BTreeMap::new(), None, depth);
    }

    /// `Invoke-Expression` (`iex`) in a PowerShell stage: a literal is read as PowerShell, an expansion cannot be.
    fn ps_invoke_expression(&mut self, args: &[PsWord], prev: Option<&[PsToken]>, depth: usize) {
        let mut values: Vec<&PsWord> = Vec::new();
        for a in args {
            if a.w == "," {
                continue;
            }
            if a.q == Quote::None {
                if let Some((name, _)) = ps_parameter(&a.w) {
                    if "command".starts_with(name.as_str()) {
                        continue;
                    }
                }
            }
            values.push(a);
        }
        if values.is_empty() {
            // `'ssh -V' | iex`
            match prev.and_then(literal_stage) {
                Some(text) => self.scan_windows_text(&text, depth + 1),
                None => self.unseen.push(Unseen::Eval),
            }
            return;
        }
        if values.iter().any(|v| v.q != Quote::Single && (v.w.contains('$') || v.w.starts_with('('))) {
            self.unseen.push(Unseen::Eval);
            return;
        }
        let text = values.iter().map(|v| v.w.as_str()).collect::<Vec<_>>().join(" ");
        self.scan_windows_text(&text, depth + 1);
    }

    /// The Windows wrappers and shells of a command whose (Windows) name is `name`; `words[0]` is its command word.
    pub(super) fn windows_wrapper(&mut self, name: &str, words: &mut Vec<Word>, depth: usize) -> Wrapped {
        match name {
            "powershell" | "pwsh" => {
                self.powershell_command(&words[1..], depth);
                Wrapped::Done
            }
            "cmd" => {
                self.cmd_command(&words[1..], depth);
                Wrapped::Done
            }
            "start-process" | "saps" => {
                self.start_process(&words[1..], depth);
                Wrapped::Done
            }
            "iex" | "invoke-expression" => {
                // Reached from the POSIX reading or behind a wrapper; quotes are gone, so any `$` cannot be seen through.
                let text = joined(&words[1..]);
                if words.len() < 2 || text.contains('$') {
                    self.unseen.push(Unseen::Eval);
                } else {
                    self.scan_windows_text(&text, depth + 1);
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
                        o if o.starts_with('-') => k += 1,
                        _ => break,
                    }
                }
                if k < words.len() {
                    let text = joined(&words[k..]);
                    self.scan_text(&text, &mut BTreeMap::new(), depth + 1);
                }
                Wrapped::Done
            }
            // `runas /user:x "program args"`: the command line is the last word.
            "runas" => {
                if let Some(text) = words[1..].iter().rev().find(|w| !w.w.starts_with('/')).map(|w| w.w.clone()) {
                    self.scan_windows_text(&text, depth + 1);
                }
                Wrapped::Done
            }
            _ => Wrapped::No,
        }
    }

    /// `powershell`/`pwsh` and its options: the text of `-Command` (or of a bare command), `-EncodedCommand` decoded,
    /// the file of `-File`.
    fn powershell_command(&mut self, args: &[Word], depth: usize) {
        let mut i = 0;
        while let Some(a) = args.get(i) {
            let lower = a.w.to_ascii_lowercase();
            if !a.q && lower.len() > 1 && (lower.starts_with('-') || lower.starts_with('/')) {
                let n = lower.trim_start_matches(['-', '/']);
                if n == "commandwithargs" || n == "cwa" || "command".starts_with(n) {
                    let text = joined(&args[i + 1..]);
                    if text.trim() == "-" {
                        self.unseen.push(Unseen::ShellReadsStdin);
                    } else if !text.trim().is_empty() {
                        self.scan_windows_text(&text, depth + 1);
                    }
                    return;
                }
                if n == "ec" || (n.starts_with('e') && !n.starts_with("ex") && "encodedcommand".starts_with(n)) {
                    match args.get(i + 1).and_then(|w| decode_encoded(&w.w)) {
                        Some(text) => self.scan_windows_text(&text, depth + 1),
                        None => self.unseen.push(Unseen::EncodedCommand),
                    }
                    return;
                }
                if "file".starts_with(n) {
                    if let Some(f) = args.get(i + 1) {
                        self.script_file(&f.w);
                    }
                    return;
                }
                let takes_value = PS_VALUE_ALIASES.contains(&n) || (n.len() >= 2 && PS_VALUE_OPTIONS.iter().any(|o| o.starts_with(n)));
                i += if takes_value { 2 } else { 1 };
                continue;
            }
            // A bare word: Windows PowerShell reads the rest as `-Command`, PowerShell 7 as `-File`.
            if lower.trim_end_matches(['.', ' ']).ends_with(".ps1") {
                self.script_file(&a.w);
            } else {
                self.scan_windows_text(&joined(&args[i..]), depth + 1);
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
    fn cmd_command(&mut self, args: &[Word], depth: usize) {
        for (i, a) in args.iter().enumerate() {
            let lower = a.w.to_ascii_lowercase();
            let Some(switch) = lower.strip_prefix("//").or_else(|| lower.strip_prefix('/')) else {
                return; // a bare word: nothing for `cmd` to run
            };
            if switch.starts_with('c') || switch.starts_with('k') {
                // `/cdir`: the command may follow the switch directly.
                let glued = &a.w[a.w.len() - switch.len() + 1..];
                let text = std::iter::once(glued).chain(args[i + 1..].iter().map(|w| w.w.as_str())).collect::<Vec<_>>().join(" ");
                if !text.trim().is_empty() {
                    self.scan_windows_text(&text, depth + 1);
                }
                return;
            }
        }
    }

    /// `Start-Process [-FilePath] program [[-ArgumentList] args]`: the program with its arguments is read as a command
    /// line; a web address as the program opens the user's browser (offered to the matcher as `start <address>`).
    fn start_process(&mut self, args: &[Word], depth: usize) {
        let values = |i: usize| -> (Vec<String>, usize) {
            let mut v = vec![args[i].w.clone()];
            let mut k = i;
            while args.get(k + 1).is_some_and(|w| w.w == ",") && args.get(k + 2).is_some() {
                v.push(args[k + 2].w.clone());
                k += 2;
            }
            (v, k + 1)
        };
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
            if let Some((n, glued)) = (!a.q).then(|| ps_parameter(&a.w)).flatten() {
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
        let text = format!("& '{}' {}", file.replace('\'', "''"), arguments.join(" "));
        self.scan_windows_text(&text, depth + 1);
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
