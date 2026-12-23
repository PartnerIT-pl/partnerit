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

use super::{basename, simple_variable, Ctx, Options, SHELLS};
use crate::posix::git_subcommand;
use crate::shell::{Sep, Word};

/// Programs that a variable may be named after. Those that are never held are here because others share their arguments
/// (`$DOCKER rm -f web`, `$CP -rf a b`).
const NAMED: [&str; 38] = [
    "aws", "az", "bash", "chmod", "chown", "compose", "cp", "docker", "doas", "find", "gcloud", "git", "grep", "gsutil", "helm", "kubectl", "ln", "ls", "make", "mv", "nerdctl", "npm",
    "oc", "pnpm", "podman", "python", "rm", "rsync", "scp", "sh", "ssh", "sudo", "svn", "systemctl", "tar", "xargs", "yarn", "zsh",
];
/// Programs whose name behind an unknown word is a command that it runs (`$RUN git push --force`). Not `rm`: that is also a
/// subcommand (`$X rm -f web`).
const CARRIED: [&str; 19] = [
    "aws", "bash", "command", "doas", "env", "exec", "find", "gcloud", "git", "helm", "kubectl", "nice", "nohup", "oc", "sh", "sudo", "timeout", "xargs", "az",
];
/// Options of `parallel` that take the next word.
const PARALLEL_LONG: [&str; 20] = [
    "arg-file", "arg-sep", "colsep", "delay", "delimiter", "env", "halt", "jobs", "joblog", "load", "max-args", "max-procs", "memfree", "replace", "results", "retries", "sshlogin", "tagstring",
    "timeout", "workdir",
];

/// What `echo` or `printf` with these words writes, when that is a command of its own.
pub(super) fn written(words: &[Word]) -> Option<String> {
    let (first, rest) = words.split_first()?;
    let rest = rest.iter().map(|w| w.w.as_str());
    let text = match basename(&first.w) {
        "echo" => rest.skip_while(|w| matches!(*w, "-n" | "-e" | "-E" | "-ne" | "-en")).collect::<Vec<_>>().join(" "),
        // The format, and each word that it may put in.
        "printf" => rest.collect::<Vec<_>>().join("\n"),
        _ => return None,
    };
    Some(text.replace("\\n", "\n"))
}

/// The program that an unknown command word names.
fn named(word: &str) -> Option<String> {
    let body = word.strip_prefix("$(").and_then(|w| w.strip_suffix(')')).or_else(|| word.strip_prefix('`').and_then(|w| w.strip_suffix('`')));
    if let Some(body) = body {
        // `$(which git)`, `$(command -v git)`, `$(echo rm)`.
        let words: Vec<&str> = body.split_whitespace().collect();
        let tells = matches!(words.first(), Some(&("which" | "command" | "type" | "echo" | "printf")));
        return words.last().filter(|_| tells && words.len() > 1).map(|w| basename(w.trim_matches(['"', '\''])).to_string());
    }
    if let Some((_, path)) = word.rsplit_once(")/") {
        return Some(basename(path).to_string()); // `$(brew --prefix)/bin/git`
    }
    let parts = word.split(|c: char| !c.is_ascii_alphanumeric()).map(str::to_ascii_lowercase);
    let known = |p: String| if p == "shell" { Some("sh".to_string()) } else { NAMED.contains(&p.as_str()).then_some(p) };
    parts.filter_map(known).last()
}

/// How many words the braces of one word may give; what more it gives is left out.
const MAX_BRACE_WORDS: usize = 64;

/// The words that bash makes of a word with `{a,b}`, some of them twice when braces nest; `None` when it has no such braces.
pub(super) fn braces(word: &str) -> Option<Vec<String>> {
    if !word.contains('{') || !word.contains(',') {
        return None;
    }
    let t: Vec<char> = word.chars().collect();
    let mut open: Vec<(usize, Vec<usize>)> = Vec::new();
    for (i, c) in t.iter().enumerate() {
        match c {
            '{' => open.push((i, Vec::new())),
            ',' => open.last_mut().into_iter().for_each(|(_, commas)| commas.push(i)),
            '}' => {
                let Some((from, commas)) = open.pop() else { continue };
                if commas.is_empty() || (from > 0 && t[from - 1] == '$') {
                    continue;
                }
                let ends: Vec<usize> = commas.into_iter().chain([i]).collect();
                let starts = std::iter::once(from + 1).chain(ends.iter().map(|end| end + 1));
                let mut out = Vec::new();
                for (start, end) in starts.zip(&ends) {
                    let one: String = t[..from].iter().chain(&t[start..*end]).chain(&t[i + 1..]).collect();
                    match braces(&one) {
                        Some(more) => out.extend(more),
                        None => out.push(one),
                    }
                    if out.len() >= MAX_BRACE_WORDS {
                        break;
                    }
                }
                out.truncate(MAX_BRACE_WORDS);
                return Some(out.into_iter().filter(|w| !w.is_empty()).collect());
            }
            _ => {}
        }
    }
    None
}

/// The commands in an `awk` program: the strings behind `system(` and `|`, and before `| getline`.
fn awk_commands(program: &str) -> Vec<String> {
    let t: Vec<char> = program.chars().collect();
    let mut out = Vec::new();
    let mut before = String::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] != '"' {
            if !t[i].is_whitespace() {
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
            out.push(text);
        }
        before.clear();
        before.push('"');
    }
    out
}

/// The commands in a `sed` script: `e COMMAND` and the replacement of `s///e`.
fn sed_commands(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let command = |part: &str| part.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '$' | ',' | '!' | ' ' | '{')).to_string();
    for line in script.lines() {
        out.extend(line.split(';').filter_map(|part| command(part).strip_prefix("e ").map(str::to_string)));
        let line = command(line);
        let mut chars = line.chars();
        if let (Some('s'), Some(mark)) = (chars.next(), chars.next().filter(|c| c.is_ascii_punctuation())) {
            let parts: Vec<&str> = chars.as_str().splitn(3, mark).collect();
            if let [_, replacement, flags] = parts[..] {
                if flags.chars().take_while(|c| c.is_ascii_digit() || "gpiImMe".contains(*c)).any(|c| c == 'e') {
                    out.push(replacement.to_string());
                }
            }
        }
    }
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
    /// Reads a command whose command word the line does not tell.
    pub(super) fn unknown_command(&mut self, words: &[Word], scope: &BTreeMap<String, String>, prev: Option<Sep>, depth: usize) {
        if !self.risks {
            return;
        }
        let Some((first, rest)) = words.split_first() else { return };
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

    /// The words with the variables that the line assigns and without braces; `None` when that changes nothing. `name` stands for the command word.
    pub(super) fn resolved(&mut self, words: &[Word], name: &str, scope: &BTreeMap<String, String>) -> Option<Vec<String>> {
        if !self.risks {
            return None;
        }
        let value = |w: &Word| simple_variable(&w.w).and_then(|name| scope.get(name));
        let size: usize = words[1..].iter().filter_map(value).map(String::len).sum();
        let braced = words[1..].iter().any(|w| !w.q && w.w.contains('{') && w.w.contains(','));
        if (size == 0 && !braced) || !self.work(size) {
            return None;
        }
        let mut out = vec![name.to_string()];
        for w in &words[1..] {
            match value(w) {
                Some(value) if w.q => out.push(value.clone()),
                Some(value) => out.extend(value.split_whitespace().map(str::to_string)),
                None => match Some(w).filter(|w| !w.q && self.work(w.w.len())).and_then(|w| braces(&w.w)) {
                    Some(parts) => out.extend(parts),
                    None => out.push(w.w.clone()),
                },
            }
        }
        Some(out)
    }

    /// Reads the commands in the arguments of a program that runs them; `false` when `base` is none of those.
    pub(super) fn carried(&mut self, base: &str, words: &[Word], scope: &BTreeMap<String, String>, depth: usize) -> bool {
        let args: Vec<&str> = words[1..].iter().map(|w| w.w.as_str()).collect();
        let texts: Vec<String> = match base {
            "alias" => args.iter().filter_map(|a| a.split_once('=')).map(|(_, value)| value.to_string()).collect(),
            "awk" | "gawk" | "mawk" | "nawk" => args.iter().flat_map(|a| awk_commands(a)).collect(),
            "sed" | "gsed" => args.iter().flat_map(|a| sed_commands(a)).collect(),
            "git" => git_commands(&args),
            "fd" | "fdfind" => {
                if let Some(at) = args.iter().position(|a| matches!(*a, "-x" | "-X" | "--exec" | "--exec-batch")) {
                    let end = args[at + 1..].iter().position(|a| *a == ";").map_or(args.len(), |end| at + 1 + end);
                    self.command(words[at + 2..end + 1].to_vec(), scope, None, depth + 1);
                }
                return true;
            }
            "parallel" => {
                let o = Options::parse(&words[1..], "jnNLdaSIPsC", &PARALLEL_LONG);
                let rest = &args[o.len..];
                let (template, input) = rest.split_at(rest.iter().position(|a| a.starts_with(":::")).unwrap_or(rest.len()));
                // Without a template each input is a command.
                if template.is_empty() { input.iter().map(|a| a.to_string()).chain(self.piped.take()).collect() } else { vec![template.join(" ")] }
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
            ("$(git config x.y)", None),
            ("$CMD", None),
            ("$TRIM", None),
        ] {
            assert_eq!(named(word).as_deref(), name, "{word}");
        }
    }

    #[test]
    fn words_of_braces() {
        let words = |w: &str| braces(w).map(|w| w.join(" "));
        assert_eq!(words("{rm,-rf,x}").as_deref(), Some("rm -rf x"));
        assert_eq!(words("a{b,{c,d}}e").as_deref(), Some("abe ace abe ade"));
        assert_eq!(words("g{i,}t{,}").as_deref(), Some("git git gt gt"));
        for none in ["{}", "{a}", "${x:-a,b}", "a,b", "}{,", "{a,b"] {
            assert_eq!(words(none), None, "{none}");
        }
        assert_eq!(braces(&"{a,b}".repeat(30)).map(|w| w.len()), Some(MAX_BRACE_WORDS));
    }

    #[test]
    fn commands_in_programs() {
        assert_eq!(awk_commands(r#"{ system("rm -rf " $1); print "x || y" | "sort -n"; "date" | getline d; if (a || "b") print "c" }"#), ["rm -rf ", "sort -n", "date"]);
        assert_eq!(awk_commands(r#"BEGIN { FS="|" } { print $1 "|" $2 }"#), Vec::<String>::new());
        assert_eq!(sed_commands("s/a/b/g; 1e rm x\ns/.*/rm y/ge"), ["rm x", "rm y"]);
        assert_eq!(sed_commands("s/one/e f/"), Vec::<String>::new());
        assert_eq!(git_commands(&["-c", "alias.x=!rm y", "-c", "alias.z=reset", "x"]), ["rm y", "git reset"]);
        assert_eq!(git_commands(&["submodule", "foreach", "--recursive", "git clean -fd"]), ["git clean -fd"]);
        assert_eq!(git_commands(&["rebase", "-x", "make", "--exec=a b", "main"]), ["make", "a b"]);
        assert_eq!(git_commands(&["commit", "-m", "bisect run x"]), Vec::<String>::new());
    }
}
