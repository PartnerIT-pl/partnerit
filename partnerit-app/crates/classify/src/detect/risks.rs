//! What [`super::detect_risks`] reads besides a plain [`super::detect_in`] (job-6o14). The hook that denies a program must be
//! sure that the line runs it; a rule that holds a command for a person's decision also counts what may run.
//!
//! - A command word that the line does not tell (`$GIT`, `$(which git)`, `${X:-git}`): when its text names a common program, it
//!   is that one; otherwise the words are offered with an empty command word, to be judged by the arguments alone.
//! - Variables the line assigns, in arguments (`H=--hard; git reset $H`), and braces (`rm -{r,f} x`).
//! - Text for a shell: `echo '…' | sh`, `eval` with expansions, the values of `alias`.
//! - Programs that carry commands: `git` (`bisect run`, `submodule foreach`, `rebase --exec`, `filter-branch`, `-c alias.x=…` and
//!   other settings), `fd -x`, `parallel`, `awk` (`system()`, pipes) and `sed` (`e`, `s///e`).
//!
//! Limits: a pattern (`/bin/r?`) is judged like an unknown name; a command put together from pieces (`$A$B`, `print |
//! "sh"` in `awk`), written by a program other than `echo` and `printf`, or run by another interpreter (`python -c`, `perl -e`,
//! `make`) is not read.

use std::collections::BTreeMap;

use crate::indirect::PLACEHOLDER;
use super::{basename, fields, simple_variable, substituted, Ctx, Options, Unseen, MAX_DEPTH, SHELLS};
use crate::posix::git_subcommand;
use crate::reading::{behind_construct, scan};
use crate::shell::{segments, Sep, Word};

/// Programs that a variable may be named after. Those that are never held are here because others share their arguments
/// (`$DOCKER rm -f web`, `$CP -rf a b`).
const NAMED: [&str; 40] = [
    "aws", "az", "bash", "chmod", "chown", "compose", "cp", "docker", "doas", "dotnet", "find", "gcloud", "git", "grep", "gsutil", "helm", "kubectl", "ln", "ls", "make", "mv", "nerdctl", "npm",
    "oc", "pnpm", "podman", "python", "restic", "rm", "rsync", "scp", "sh", "ssh", "sudo", "svn", "systemctl", "tar", "xargs", "yarn", "zsh",
];
/// Programs whose name behind an unknown word is a command that it runs (`$RUN git push --force`). Not `rm`: that is also a
/// subcommand (`$X rm -f web`).
const CARRIED: [&str; 19] = [
    "aws", "bash", "command", "doas", "env", "exec", "find", "gcloud", "git", "helm", "kubectl", "nice", "nohup", "oc", "sh", "sudo", "timeout", "xargs", "az",
];
/// Options of `parallel` that take the next word.
const PARALLEL_LONG: [&str; 38] = [
    "arg-file", "arg-file-sep", "arg-sep", "basefile", "block", "colsep", "compress-program", "delay", "delimiter", "env", "halt", "id", "jobs", "joblog", "limit", "load", "max-args", "max-chars",
    "max-procs", "max-replace-args", "memfree", "nice", "profile", "recend", "recstart", "replace", "results", "retries", "return", "semaphore-name", "semaphore-timeout", "sshlogin",
    "sshloginfile", "tagstring", "timeout", "tmpdir", "trim", "workdir",
];
/// Its common options without a value.
const PARALLEL_SWITCHES: [&str; 33] = [
    "plus", "shuf", "group", "ungroup", "tty", "quote", "dryrun", "resume", "resume-failed", "retry-failed", "no-run-if-empty", "nonall", "onall", "xargs", "silent", "color", "line-buffered", "transfer", "cleanup",
    "bar", "eta", "progress", "keep-order", "dry-run", "verbose", "no-notice", "pipe", "line-buffer", "tag", "will-cite", "fg", "bg", "wait",
];

/// What `echo` or `printf` with these words writes, when that is a command of its own. Takes what a format makes from `work`, as
/// [`braces`] does.
fn written(words: &[Word], work: &mut usize) -> Option<String> {
    let (first, rest) = words.split_first()?;
    let rest = rest.iter().map(|w| w.w.as_str());
    let text = match basename(&first.w) {
        "echo" => rest.skip_while(|w| matches!(*w, "-n" | "-e" | "-E" | "-ne" | "-en")).collect::<Vec<_>>().join(" "),
        // The format with the words put in, the format on its own, and the words that it does not use.
        "printf" => {
            let rest: Vec<&str> = rest.skip_while(|w| *w == "--").collect();
            let whole = formatted(&rest, work);
            let own = if rest.first().is_some_and(|format| format.contains('%')) { &rest[..1] } else { rest.get(1..).unwrap_or_default() };
            format!("{whole}\n{}", own.join("\n"))
        }
        _ => return None,
    };
    Some(text.replace("\\n", "\n"))
}

/// What `printf` makes of a format and its arguments: each conversion (`%s`, `%b`, `%q`, `%-5d`) takes the next one, and the
/// format is used again while there are more. When `work` is not enough, the rest is left out and `work` is 0: a long format with
/// many words makes a text of the product of both.
fn formatted(words: &[&str], work: &mut usize) -> String {
    let Some((format, mut args)) = words.split_first() else { return String::new() };
    let mut out = String::new();
    loop {
        // What one use of the format can add at most.
        let used = args.iter().take(format.matches('%').count()).map(|a| a.len()).sum::<usize>();
        let Some(left) = work.checked_sub(format.len() + used) else {
            *work = 0;
            return out;
        };
        *work = left;
        let before = args.len();
        let mut parts = format.split('%');
        out.push_str(parts.next().unwrap_or_default());
        while let Some(part) = parts.next() {
            if part.is_empty() {
                // `%%`
                out.push('%');
                out.push_str(parts.next().unwrap_or_default());
                continue;
            }
            let end = part.find(|c: char| c.is_ascii_alphabetic()).map_or(part.len(), |at| at + 1);
            if let Some((first, rest)) = args.split_first() {
                out.push_str(first);
                args = rest;
            }
            out.push_str(&part[end..]);
        }
        if args.is_empty() || args.len() == before {
            return out;
        }
    }
}

/// The program that an unknown command word names.
fn named(word: &str) -> Option<String> {
    // `$(which git || echo git)`: one of them, when each tells its program.
    if let Some(body) = word.strip_prefix("$(").and_then(|w| w.strip_suffix(')')).filter(|body| body.contains("||")) {
        let names: Vec<String> = body.split("||").map(|part| named(&format!("$({})", part.trim()))).collect::<Option<_>>()?;
        return names.iter().rev().find(|name| NAMED.contains(&name.as_str())).or(names.first()).cloned();
    }
    let body = word.strip_prefix("$(").and_then(|w| w.strip_suffix(')')).or_else(|| word.strip_prefix('`').and_then(|w| w.strip_suffix('`')));
    if let Some(body) = body {
        // `$(which git)`, `$(command -v git 2>/dev/null)`, `$(echo rm)`. Of several commands none tells the program.
        if body.contains([';', '|', '\n']) || body.replace("2>&1", "").replace("&>", ">").contains('&') {
            return None;
        }
        let mut words = body.split_whitespace();
        let first = words.next()?;
        let mut target = false;
        // Neither a redirection nor its target.
        let mut words = words.filter(|w| {
            let redirection = w.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&').starts_with(['<', '>']);
            let bare = redirection && w.ends_with(['<', '>']);
            !(std::mem::replace(&mut target, bare) || redirection)
        });
        let word = match first {
            "which" | "type" | "echo" => words.find(|w| !w.starts_with('-')),
            "command" => words.next().filter(|w| matches!(*w, "-v" | "-V" | "-pv" | "-vp")).and_then(|_| words.next()),
            "printf" => words.last(),
            _ => None,
        };
        return word.map(|w| basename(w.trim_matches(['"', '\''])).to_string()).filter(|w| !w.is_empty());
    }
    if let Some((_, path)) = word.rsplit_once(")/") {
        return Some(basename(path).to_string()); // `$(brew --prefix)/bin/git`
    }
    // A path tells the program in its last part: `$HOME/git/app/gradlew` is no `git`.
    let word = last_part(word);
    if word.is_empty() {
        return None;
    }
    // Only a plain name: anything else (a cut `` `…` ``) would be an unknown word again.
    if word.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')) {
        return Some(word.to_string());
    }
    let parts = word.split(|c: char| !c.is_ascii_alphanumeric()).map(str::to_ascii_lowercase);
    let known = |p: String| if p == "shell" { Some("sh".to_string()) } else { NAMED.contains(&p.as_str()).then_some(p) };
    parts.filter_map(known).last()
}

/// What stands behind the last `/` of a word that is not in `${…}`.
fn last_part(word: &str) -> &str {
    let (mut depth, mut from) = (0usize, 0);
    for (i, c) in word.char_indices() {
        match c {
            '{' if depth > 0 || word[..i].ends_with('$') => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            '/' if depth == 0 => from = i + 1,
            _ => {}
        }
    }
    &word[from..]
}

/// How much is copied to expand the braces of one word.
const MAX_BRACE_WORK: usize = 256 * 1024;

/// The first `{a,b}` of `t` to be closed: where it starts, its commas, and where it ends. What stands in `$(…)`, `<(…)` and
/// `${…}` is no brace expansion of this word.
fn brace_group(t: &[char]) -> Option<(usize, Vec<usize>, usize)> {
    let mut open: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if let Some(end) = behind_construct(t, i) {
            i = end;
            continue;
        }
        match t[i] {
            '{' => open.push((i, Vec::new())),
            ',' => open.last_mut().into_iter().for_each(|(_, commas)| commas.push(i)),
            '}' => {
                if let Some((from, commas)) = open.pop().filter(|(_, commas)| !commas.is_empty()) {
                    return Some((from, commas, i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The words that bash makes of a word with `{a,b}`, some of them twice when braces nest; `None` when it has no such braces.
/// Takes what it copies from `work`; when that is not enough, the rest is left out and `work` is 0.
fn braces(word: &str, work: &mut usize) -> Option<Vec<String>> {
    if !word.contains('{') || !word.contains(',') {
        return None;
    }
    let mut out = Vec::new();
    let mut expanded = false;
    // The next word is at the end.
    let mut waiting: Vec<Vec<char>> = vec![word.chars().collect()];
    while let Some(t) = waiting.pop() {
        let Some(left) = work.checked_sub(t.len() + 1) else {
            *work = 0;
            break;
        };
        *work = left;
        let Some((from, commas, to)) = brace_group(&t) else {
            out.push(t.into_iter().collect::<String>());
            continue;
        };
        expanded = true;
        let ends: Vec<usize> = commas.into_iter().chain([to]).collect();
        let around = t.len() - (to - from);
        let Some(left) = work.checked_sub(around.saturating_mul(ends.len())) else {
            *work = 0;
            break;
        };
        *work = left;
        let starts = std::iter::once(from + 1).chain(ends.iter().map(|end| end + 1));
        let parts: Vec<Vec<char>> = starts.zip(&ends).map(|(start, end)| [&t[..from], &t[start..*end], &t[to + 1..]].concat()).collect();
        waiting.extend(parts.into_iter().rev());
    }
    out.retain(|w| !w.is_empty());
    (expanded || *work == 0).then_some(out)
}

/// The index behind the regular expression of `awk` that starts at `from`; `None` when its line does not end it.
fn behind_expression(t: &[char], from: usize) -> Option<usize> {
    let mut i = from + 1;
    // Where a bracket opened: a `/` in it does not end the expression, a `]` right behind it (`[]/]`, `[^]/]`) does not close it.
    let mut bracket = None;
    while let Some(c) = t.get(i).filter(|c| **c != '\n') {
        match (c, bracket) {
            ('\\', _) => i += 1,
            ('[', None) => bracket = Some(i + usize::from(t.get(i + 1) == Some(&'^'))),
            (']', Some(open)) if i > open + 1 => bracket = None,
            ('/', None) => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The values that the arguments of `awk` give to its variables: `-v c='…'`, `-vc='…'`, `c='…'`.
fn awk_values(args: &[&str]) -> Vec<String> {
    let value = |a: &str| crate::shell::split_assignment(a.strip_prefix("-v").unwrap_or(a)).map(|(_, value)| value.to_string());
    args.iter().filter_map(|a| value(a)).filter(|v| !v.is_empty()).collect()
}

/// The commands in an `awk` program: the strings behind `system(` and `|`, and before `| getline`. When one of those is computed
/// (`system(sprintf("rm %s", $1))`, `cmd = "rm " $1; system(cmd)`, `system("cd " $1 " && rm x")`), each string of the program may be the
/// command, and so may the `values` of its variables.
fn awk_commands(program: &str, values: &[String]) -> Vec<String> {
    let t: Vec<char> = program.chars().collect();
    let mut out = Vec::new();
    let mut all = Vec::new();
    let mut computed = false;
    let mut before = String::new();
    let mut i = 0;
    // The last character that is no space, or the end of a line.
    let mut last = '\n';
    while i < t.len() {
        // `/a|b/`: a pipe or a quote in a regular expression is none. Behind a value a `/` divides.
        if t[i] == '/' && matches!(last, '\n' | '(' | '{' | '}' | ',' | ';' | '!' | '~' | '&' | '|' | '?' | ':' | '=') {
            if let Some(end) = behind_expression(&t, i) {
                i = end;
                last = '/';
                before.push('/');
                continue;
            }
        }
        if !t[i].is_whitespace() || t[i] == '\n' {
            last = t[i];
        }
        if t[i] != '"' {
            if !t[i].is_whitespace() {
                // `system(cmd)`, `print | cmd`, `cmd | getline`
                // (`"date" | getline` runs its string.)
                let runs = before.ends_with("system(") || (before.ends_with('|') && !before.ends_with("||") && !(before.ends_with("\"|") && t[i..].starts_with(&['g', 'e', 't', 'l', 'i', 'n', 'e'])));
                computed |= runs && (t[i].is_alphabetic() || matches!(t[i], '(' | '$' | '_'));
                before.push(t[i]);
            }
            i += 1;
            continue;
        }
        let mut text = String::new();
        i += 1;
        while i < t.len() && t[i] != '"' {
            i += usize::from(t[i] == '\\' && i + 1 < t.len());
            text.push(t[i]);
            i += 1;
        }
        i += 1;
        let read = || t[i.min(t.len())..].iter().filter(|c| !c.is_whitespace()).take(8).collect::<String>() == "|getline";
        let piped = (before.ends_with('|') && !before.ends_with("||")) || before.ends_with("|&");
        if before.ends_with("system(") || piped || read() {
            out.push(text.clone());
        }
        // More than this string in the parentheses: `system("cd " $1 …)`.
        computed |= before.ends_with("system(") && t[i.min(t.len())..].iter().find(|c| !c.is_whitespace()).is_some_and(|c| *c != ')');
        // What a format puts in is a path that only the run knows.
        all.push(text.replace("%s", PLACEHOLDER));
        before.clear();
        before.push('"');
    }
    if computed {
        out = all;
        out.extend(values.iter().cloned());
    }
    out
}

/// The commands in a `sed` script: `e COMMAND` and the replacement of `s///e`, behind any address and any other command.
fn sed_commands(argument: &str) -> Vec<String> {
    let script = ["--expression=", "-e", "-ne", "-Ee", "-re"].iter().find_map(|option| argument.strip_prefix(option)).unwrap_or(argument);
    let t: Vec<char> = script.chars().collect();
    // The index behind the part of an expression that `mark` ends.
    let part = |from: usize, mark: char| {
        let mut k = from;
        while k < t.len() && t[k] != mark {
            k += if t[k] == '\\' { 2 } else { 1 };
        }
        k + 1
    };
    let line_end = |from: usize| t[from.min(t.len())..].iter().position(|c| *c == '\n').map_or(t.len(), |p| p + from);
    let text = |from: usize, to: usize| t[from.min(t.len())..to.min(t.len()).max(from.min(t.len()))].iter().collect::<String>();
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        match t[i] {
            '/' => i = part(i + 1, '/'),
            '\\' => i = t.get(i + 1).map_or(t.len(), |mark| part(i + 2, *mark)),
            's' | 'y' => {
                let Some(&mark) = t.get(i + 1) else { break };
                let replacement = part(i + 2, mark);
                let end = part(replacement, mark);
                let flags = t[end.min(t.len())..].iter().take_while(|c| c.is_ascii_digit() || "gpiImMe".contains(**c)).count();
                if t[i] == 's' && t[end.min(t.len())..].iter().take(flags).any(|c| *c == 'e') {
                    out.push(text(replacement, end - 1));
                }
                i = end + flags;
                if t.get(i) == Some(&'w') {
                    i = line_end(i);
                }
            }
            'e' => {
                let end = line_end(i);
                out.push(text(i + 1, end).trim().to_string());
                i = end;
            }
            // The rest of the line is text or a file name.
            'a' | 'i' | 'c' | 'r' | 'R' | 'w' | 'W' | '#' | ':' => {
                i = line_end(i);
                while i > 0 && t.get(i - 1) == Some(&'\\') && i < t.len() {
                    i = line_end(i + 1);
                }
            }
            // A jump to a label.
            'b' | 't' | 'T' => i = (i..t.len()).find(|&k| matches!(t[k], ';' | '\n' | '}')).unwrap_or(t.len()),
            // An address, a separator or a command of one letter.
            _ => i += 1,
        }
    }
    out.retain(|command| !command.is_empty());
    out
}

/// The texts that `git` with these arguments runs.
fn git_commands(args: &[&str]) -> Vec<String> {
    let at = git_subcommand(args);
    let mut out = Vec::new();
    for pair in args[..at].windows(2).filter(|pair| pair[0] == "-c") {
        let Some((key, value)) = pair[1].split_once('=') else { continue };
        if !key.to_ascii_lowercase().starts_with("alias.") {
            out.push(value.to_string()); // `core.pager`, `core.sshCommand`; any other value is no command that is held
        } else {
            out.push(value.strip_prefix('!').map_or_else(|| format!("git {value}"), str::to_string));
        }
    }
    let Some((sub, rest)) = args[at..].split_first() else { return out };
    match (*sub, rest.first()) {
        ("bisect", Some(&"run")) => out.push(quoted(&rest[1..])),
        // `git config alias.x '!…'`: read like the alias of a shell.
        ("config", _) => {
            if let Some(pair) = rest.windows(2).find(|pair| pair[0].to_ascii_lowercase().starts_with("alias.")) {
                out.push(pair[1].strip_prefix('!').map_or_else(|| format!("git {}", pair[1]), str::to_string));
            }
        }
        ("submodule", _) => {
            if let Some(at) = rest.iter().position(|a| *a == "foreach") {
                let command: Vec<&str> = rest[at + 1..].iter().copied().skip_while(|a| a.starts_with('-')).collect();
                out.push(if let [text] = command[..] { text.to_string() } else { quoted(&command) });
            }
        }
        ("rebase", _) => {
            for (i, a) in rest.iter().enumerate() {
                let next = || rest.get(i + 1).map(|text| text.to_string());
                out.extend(if matches!(*a, "-x" | "--exec") { next() } else { a.strip_prefix("--exec=").or_else(|| a.strip_prefix("-x")).map(str::to_string) });
            }
        }
        ("filter-branch", _) => out.extend(rest.windows(2).filter(|pair| pair[0].ends_with("-filter")).map(|pair| pair[1].to_string())),
        _ => {}
    }
    out
}

/// The words as a line that splits into the same words.
fn quoted(words: &[&str]) -> String {
    words.iter().map(|w| format!("'{}'", w.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ")
}

impl Ctx<'_> {
    /// [`written`]. A text that takes too much work counts as not read.
    pub(super) fn written(&mut self, words: &[Word]) -> Option<String> {
        let text = written(words, &mut self.work);
        if text.is_some() && self.work == 0 {
            self.unseen.push(Unseen::TooDeep);
        }
        text
    }

    /// What `echo` or `printf` with these words writes, and nothing besides, unlike [`Ctx::written`].
    fn exactly_written(&mut self, words: &[Word]) -> Option<String> {
        let (first, rest) = words.split_first()?;
        if basename(&first.w) != "printf" {
            return self.written(words);
        }
        let rest: Vec<&str> = rest.iter().map(|w| w.w.as_str()).skip_while(|w| *w == "--").collect();
        let text = formatted(&rest, &mut self.work);
        if self.work == 0 {
            self.unseen.push(Unseen::TooDeep);
        }
        Some(text.replace("\\n", "\n"))
    }

    /// Reads a command whose command word the line does not tell.
    pub(super) fn unknown_command(&mut self, words: &[Word], scope: &BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        if !self.risks {
            return;
        }
        if depth > MAX_DEPTH {
            self.unseen.push(Unseen::TooDeep);
            return;
        }
        let Some((first, rest)) = words.split_first() else { return };
        // `$(echo git reset) --hard` runs all the words that are written. Of several commands (`$(which git | head -1)`) each known
        // program may be the one.
        if let Some(body) = first.w.strip_prefix("$(").and_then(|w| w.strip_suffix(')')) {
            let read = segments(&scan(body).tokens);
            let written = if read.len() == 1 { self.exactly_written(&read[0].words) } else { None };
            if let Some(text) = written {
                let all: Vec<Word> = text.split_whitespace().map(Word::plain).chain(rest.iter().cloned()).collect();
                if all.len() > rest.len() {
                    self.command(all, scope, prev, depth + 1);
                }
                // The program that its last word names is read below as well.
            }
            if read.len() > 1 && named(&first.w).is_none() {
                let mut programs: Vec<&str> = read.iter().flat_map(|seg| &seg.words).map(|w| basename(&w.w)).filter(|w| NAMED.contains(w)).collect();
                programs.dedup();
                for program in programs.into_iter().take(4) {
                    let named = std::iter::once(Word::plain(program)).chain(rest.iter().cloned()).collect();
                    self.command(named, scope, prev, depth + 1);
                }
            }
        }
        if let Some(name) = named(&first.w) {
            let named = std::iter::once(Word::plain(&name)).chain(rest.iter().cloned()).collect();
            self.command(named, scope, prev, depth + 1);
            return;
        }
        if rest.first().is_some_and(|w| CARRIED.contains(&basename(&w.w))) {
            self.command(rest.to_vec(), scope, None, depth + 1);
        }
        let offered: Vec<&str> = std::iter::once("").chain(rest.iter().map(|w| w.w.as_str())).collect();
        if let Some(label) = (self.matcher)(&offered) {
            self.runs.push(label);
        }
    }

    /// [`braces`] of a word that is not quoted. A word with too many of them counts as not read.
    pub(super) fn braced(&mut self, word: &Word) -> Option<Vec<String>> {
        if !self.risks || word.q {
            return None;
        }
        let given = self.work.min(MAX_BRACE_WORK);
        let mut left = given;
        let words = braces(&word.w, &mut left);
        self.work -= given - left;
        if words.is_some() && left == 0 {
            self.unseen.push(Unseen::TooDeep);
        }
        words
    }

    /// The words with the variables that the line assigns and without braces; `None` when that changes nothing. `name` stands for the command word.
    pub(super) fn resolved(&mut self, words: &[Word], name: &str, scope: &BTreeMap<String, String>) -> Option<Vec<String>> {
        if !self.risks {
            return None;
        }
        // (The names of PowerShell are kept in lower case, because it does not tell the case apart.)
        let windows = self.windows;
        let value = |w: &Word| simple_variable(&w.w).and_then(|name| scope.get(name).or_else(|| scope.get(&name.to_ascii_lowercase()).filter(|_| windows)));
        let size: usize = words[1..].iter().filter_map(value).map(String::len).sum();
        let braced = words[1..].iter().any(|w| !w.q && w.w.contains('{') && w.w.contains(','));
        // `--replicas=$N`, `of=$D`: a variable that is a part of the word.
        let mut left = self.work;
        let mut part = |w: &Word| {
            let text = substituted(&w.w, scope, windows, left)?;
            left = left.saturating_sub(text.len());
            Some(text)
        };
        let parts: Vec<Option<String>> = words[1..].iter().map(|w| if value(w).is_some() { None } else { part(w) }).collect();
        let size = size + parts.iter().flatten().map(String::len).sum::<usize>();
        let empty = words[1..].iter().any(|w| !w.q && value(w).is_some_and(String::is_empty));
        if (size == 0 && !braced && !empty) || !self.work(size) {
            return None;
        }
        let mut out = vec![name.to_string()];
        for (w, part) in words[1..].iter().zip(parts) {
            if let Some(text) = part {
                if w.q { out.push(text) } else { out.extend(fields(&text)) }
                continue;
            }
            match value(w) {
                // Each element of `"${NAME[@]}"` is a word of its own.
                Some(value) if w.q && !w.w.ends_with("[@]}") => out.push(value.clone()),
                Some(value) => out.extend(value.split_whitespace().map(str::to_string)),
                None => match self.braced(w) {
                    Some(parts) => out.extend(parts),
                    None => out.push(w.w.clone()),
                },
            }
        }
        Some(out)
    }

    /// Reads the commands in the arguments of a program that runs them; `false` when `base` is none of those.
    pub(super) fn carried(&mut self, base: &str, words: &[Word], scope: &BTreeMap<String, String>, depth: usize) -> bool {
        const CARRIERS: [&str; 14] = ["alias", "awk", "gawk", "mawk", "nawk", "sed", "gsed", "git", "fd", "fdfind", "parallel", "sem", "at", "batch"];
        if !CARRIERS.contains(&base) {
            return false;
        }
        // With the values of the variables that the line assigns: `S='1e rm x'; sed "$S" f`.
        let known: Option<Vec<Word>> = self.resolved(words, base, scope).map(|words| words.into_iter().map(|w| Word { w, q: true, quote_start: Some(0) }).collect());
        let words = known.as_deref().unwrap_or(words);
        let args: Vec<&str> = words[1..].iter().map(|w| w.w.as_str()).collect();
        let texts: Vec<String> = match base {
            "alias" => args.iter().filter_map(|a| a.split_once('=')).map(|(_, value)| value.to_string()).collect(),
            "awk" | "gawk" | "mawk" | "nawk" => {
                let values = awk_values(&args);
                args.iter().flat_map(|a| awk_commands(a, &values)).collect()
            }
            "sed" | "gsed" => args.iter().flat_map(|a| sed_commands(a)).collect(),
            "git" => git_commands(&args),
            "fd" | "fdfind" => {
                // `-x`, also behind other letters and with the program in the same word: `-Hx`, `-xrm`.
                let glued = |a: &str| {
                    let letters = a.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
                    let at = letters.find(['x', 'X']).filter(|at| !letters[..*at].contains(['d', 't', 'e', 'E', 'c', 'j', 'S', 'o']))?;
                    Some(letters[at + 1..].to_string())
                };
                let long = |a: &str| matches!(a, "--exec" | "--exec-batch").then(String::new).or_else(|| a.strip_prefix("--exec=").or_else(|| a.strip_prefix("--exec-batch=")).map(str::to_string));
                // Each `;` ends a command, and another `-x` may follow.
                let mut from = 0;
                while let Some((at, program)) = (from..args.len()).find_map(|at| Some((at, glued(args[at]).or_else(|| long(args[at]))?))) {
                    let end = args[at + 1..].iter().position(|a| *a == ";").map_or(args.len(), |end| at + 1 + end);
                    let program = (!program.is_empty()).then(|| Word::plain(&program));
                    self.command(program.into_iter().chain(words[at + 2..end + 1].iter().cloned()).collect(), scope, None, depth + 1);
                    from = end + 1;
                }
                return true;
            }
            "parallel" | "sem" => {
                let o = Options::parse_with(&words[1..], "jnNLdaSIPsC", &PARALLEL_LONG, &PARALLEL_SWITCHES);
                let rest = &args[o.len..];
                let (template, input) = rest.split_at(rest.iter().position(|a| a.starts_with(":::")).unwrap_or(rest.len()));
                // Without a template each input is a command.
                if template.is_empty() { input.iter().map(|a| a.to_string()).chain(self.piped.take()).collect() } else {
                    // Behind an option that is not known the first word may be its value, and options may follow that.
                    let value = o.longs.iter().any(|(name, value)| value.is_none() && !PARALLEL_SWITCHES.contains(&name.as_str()));
                    let starts = if value { template.len().min(6) } else { 1 };
                    (0..starts).map(|from| template[from..].join(" ")).collect()
                }
            }
            "at" | "batch" => self.piped.take().into_iter().collect(),
            _ => return false,
        };
        debug_assert!(!SHELLS.contains(&base));
        for text in texts {
            self.scan_text(&text, &mut scope.clone(), depth + 1);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_that_words_name() {
        for (word, name) in [
            ("$GIT", Some("git")),
            ("${GIT:-/usr/bin/git}", Some("git")),
            ("$KUBECTL_BIN", Some("kubectl")),
            ("$SHELL", Some("sh")),
            ("$(which git)", Some("git")),
            ("$(command -v /usr/bin/rm)", Some("rm")),
            ("`which git`", Some("git")),
            ("$(git rev-parse --show-toplevel)/gradlew", Some("gradlew")),
            ("$(which git 2>/dev/null)", Some("git")),
            ("$(command -v rm 2> /dev/null)", Some("rm")),
            ("$(type -P git 2>&1)", Some("git")),
            ("$(which -a git)", Some("git")),
            ("$(which hub || echo git)", Some("git")),
            ("$(which git; echo hub)", None),
            ("$(command git config x)", None),
            ("$(git config x.y)", None),
            ("$CMD", None),
            ("$HOME/git/app/gradlew", Some("gradlew")),
            ("$HOME/git/$TOOL", None),
            ("~/git/*/gradlew", Some("gradlew")),
            ("$BIN/rm", Some("rm")),
            ("x`cat a/b`", None),
            ("$BIN/", None),
            ("$TRIM", None),
        ] {
            assert_eq!(named(word).as_deref(), name, "{word}");
        }
    }

    #[test]
    fn words_of_braces() {
        let words = |w: &str| braces(w, &mut 10_000).map(|w| w.join(" "));
        assert_eq!(words("{rm,-rf,x}").as_deref(), Some("rm -rf x"));
        assert_eq!(words("a{b,{c,d}}e").as_deref(), Some("abe ace abe ade"));
        assert_eq!(words("g{i,}t{,}").as_deref(), Some("git git gt gt"));
        for none in ["{}", "{a}", "${x:-a,b}", "a,b", "}{,", "{a,b", "$(echo {a,b})", "<(echo {a,b})"] {
            assert_eq!(words(none), None, "{none}");
        }
        // Too many: bounded work, and the caller learns it.
        for word in ["{a,b}".repeat(30), "{a,b}".repeat(20_000), "{,}".repeat(40), "{,}".repeat(20_000), format!("{}{}", "{a,".repeat(20_000), "}".repeat(20_000))] {
            let mut work = MAX_BRACE_WORK;
            assert!(braces(&word, &mut work).is_some());
            assert_eq!(work, 0);
        }
        let mut work = MAX_BRACE_WORK;
        assert_eq!(braces(&format!("{{{}}}", vec!["ab"; 300].join(",")), &mut work).map(|w| w.len()), Some(300));
        assert!(work > 0);
    }

    #[test]
    fn commands_in_programs() {
        assert_eq!(awk_commands(r#"{ system("rm -rf x"); print "x || y" | "sort -n"; "date" | getline d; if (a || "b") print "c" }"#, &[]), ["rm -rf x", "sort -n", "date"]);
        assert_eq!(awk_commands(r#"BEGIN { FS="|" } { print $1 "|" $2 }"#, &[]), Vec::<String>::new());
        assert_eq!(sed_commands("s/a/b/g; 1e rm x\ns/.*/rm y/ge"), ["rm x", "rm y"]);
        for program in [r#"{system(sprintf("rm -rf %s", $1))}"#, r#"{cmd = "rm -rf " $1; system(cmd)}"#, r#"{c="rm -rf x"; print | c}"#, r#"{c="rm -rf x"; c | getline}"#] {
            assert!(awk_commands(program, &[]).iter().any(|c| c.starts_with("rm -rf ")), "{program}");
        }
        assert_eq!(awk_commands(r#"{ if (a || b) print "rm -rf x", f("y") }"#, &[]), Vec::<String>::new());
        // `|` and `"` in a regular expression; a `/` behind a value divides.
        for program in [r#"/Evicted|Error/ {print "rm -rf x " $1}"#, r#"$1 ~ /a|b/ && !/c|d/ {print "rm -rf x"}"#, "NR > 1\n/a|b/ {print \"rm -rf x\"}", r#"/[/]|x\/|y/ {print "rm -rf x"}"#] {
            assert_eq!(awk_commands(program, &[]), Vec::<String>::new(), "{program}");
        }
        for program in [r#"/"/ {system("rm -rf x")}"#, r#"{a = $1 / 2; system("rm -rf x"); b = $2 / 2}"#, r#"/a|b/ {c = "rm -rf x"; print | c}"#, r#"/a {system("rm -rf x")}"#] {
            assert!(awk_commands(program, &[]).iter().any(|c| c == "rm -rf x"), "{program}");
        }
        assert_eq!(sed_commands("s/one/e f/"), Vec::<String>::new());
        for script in ["s/a/b/;s/.*/rm y/e", "/x/e rm y", "1erm y", "$!{e rm y\n}", "--expression=1e rm y", "-e1e rm y", "s,a/b,c,;/x\\/y/,+2 s|.*|rm y|e", "y/a/e/;p;e rm y", "\\,x,e rm y"] {
            assert_eq!(sed_commands(script), ["rm y"], "{script}");
        }
        for script in ["s/a/b/w e.txt", "a\\\ne rm y", "i e rm y", "r e.txt", "be;p;:e", "/e rm y/d", "s/x/e rm y/;p", "s/[a-z]*/rm y/g", "# e rm y", "s/", "\\", "s"] {
            assert_eq!(sed_commands(script), Vec::<String>::new(), "{script}");
        }
        assert_eq!(formatted(&["git %s --hard", "reset"], &mut 1_000), "git reset --hard");
        assert_eq!(formatted(&["%-5s %d%%;", "a", "1", "b"], &mut 1_000), "a 1%;b %;");
        assert_eq!(formatted(&["x", "a"], &mut 1_000), "x");
        // A long format with many words: bounded work, and the caller learns it.
        let (format, mut work) = (format!("{}%s", "x".repeat(50_000)), 1_000_000);
        assert!(formatted(&[&[format.as_str()], &vec!["a"; 25_000][..]].concat(), &mut work).len() <= 1_000_000);
        assert_eq!(work, 0);
        assert_eq!(git_commands(&["-c", "alias.x=!rm y", "-c", "alias.z=reset", "x"]), ["rm y", "git reset"]);
        assert_eq!(git_commands(&["submodule", "foreach", "--recursive", "git clean -fd"]), ["git clean -fd"]);
        assert_eq!(git_commands(&["rebase", "-x", "make", "--exec=a b", "main"]), ["make", "a b"]);
        assert_eq!(git_commands(&["commit", "-m", "bisect run x"]), Vec::<String>::new());
    }
}
