//! Does a command line print the value of a secret? For the redaction of its output (`partnerit-secrets`): a value that
//! `kubectl get secret x -o jsonpath={.data.password}` or `aws … --query SecretString --output text` prints stands alone,
//! without a name beside it, so no rule for text can recognise it; the command can (job-cdhm). The port's own: neither the
//! harness's drivers nor blast-radius look at what a command prints.
//!
//! Which commands print a value is in `cloud/reveal.rs`. This module follows the value through the line:
//! - a pipeline: `base64 -d`, `jq -r .x`, `awk` and any program not known here pass it on, possibly changed; `grep` and `head`
//!   pass lines on; `wc`, `sha256sum`, `docker login --password-stdin`, `kubectl apply -f -` do not ([`behind`]);
//! - redirections, `tee`, a file that a later command of the line prints;
//! - a variable (`P=$(kubectl …)`, `read P`, PowerShell's `$p = kubectl …`), which counts when `echo` or a here-string prints it;
//! - groups, loops, conditions, substitutions, and command texts inside commands (`sh -c`, `eval`, `watch`, `kubectl exec --`).
//!
//! The command word is found by [`crate::detect`], so wrappers (`sudo`, `env`, `timeout`, `xargs`), full paths and variables
//! are seen through as there, with the same limits: a script file, an alias or a function defined elsewhere, a computed
//! command word.
//!
//! When in doubt the output counts as a value: hiding an answer costs the agent one more command, showing a secret costs a
//! rotation. A line that the walk cannot follow but in which [`crate::detect::detect_in`] finds such a command counts too.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::take;

use crate::cloud::{field_matches, reveals, Form, Found, Reveal};
use crate::detect::{appended, assignment, detect_command, detect_in, Dialect, DECLARATIONS, RESERVED, SHELLS};
use crate::reading::substitution_spans;
use crate::shell::{is_redirect_bare, is_redirect_joined, shell_scan, unquoted_operator, Sep, Token, Word};

/// What kind of secret a command prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// The values of a Kubernetes `Secret`.
    Kubernetes,
    /// A token for a cluster, a registry or a cloud account.
    Token,
    /// Keys or passwords of an account (`aws sts assume-role`, `kubectl config view --raw`).
    Credentials,
    /// A value kept in a secret store (Secrets Manager, Parameter Store, Key Vault, Secret Manager).
    Stored,
}

/// How the value stands in the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputForm {
    /// The output is the value (or several), possibly with names that the command itself chose.
    Bare,
    /// An answer with named fields: the values are in the fields [`OutputForm::holds`] accepts. `only`: the rest is known to be
    /// other fields; otherwise an output that shows no names is a value as a whole.
    Fields { names: Vec<&'static str>, only: bool },
    /// Parts of Kubernetes `Secret` objects: the values are under `data` and `stringData`, if those lines are there.
    KubernetesFragment,
}

impl OutputForm {
    /// Whether the field `name` of the answer holds a value.
    pub fn holds(&self, name: &str) -> bool {
        matches!(self, OutputForm::Fields { names, .. } if field_matches(name, names))
    }
}

/// What a command line prints of secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretOutput {
    pub kind: SecretKind,
    pub form: OutputForm,
    /// Lines that the command prints itself (`echo "--- token"`, the headings of `custom-columns`): no secrets, they stand
    /// in the command.
    pub literals: Vec<String>,
    /// The value goes to the error output too (`>&2`, `set -x`).
    pub errors: bool,
}

/// What `line` prints of secrets, when it does.
pub fn secret_output(line: &str, dialect: Dialect) -> Option<SecretOutput> {
    let mut w = Walk { windows: dialect == Dialect::Windows, ..Walk::default() };
    let mut found = w.text(line, &[]);
    if w.seen.is_empty() || w.deep {
        let offered = RefCell::new(Vec::new());
        detect_in(line, dialect, &|words| {
            if let Some(Reveal::Prints(f)) = reveals(words) {
                offered.borrow_mut().push(f);
            }
            None
        });
        let deep = w.deep;
        add(&mut found, offered.into_inner().into_iter().map(|f| if deep { f.text("") } else { f }).collect());
    }
    if !w.seen.is_empty() && w.trace {
        found = take(&mut w.seen).into_iter().map(|f| f.text("")).collect();
    }
    add(&mut found, take(&mut w.aside));
    let found: Vec<Found> = found.into_iter().filter(|f| !matches!(f.form, Form::Object | Form::Manifests | Form::Values { .. })).collect();
    let first = found.iter().find(|f| f.form == Form::Bare).or(found.first())?;
    let form = if found.iter().all(|f| f.form == Form::Fragment) {
        OutputForm::KubernetesFragment
    } else if found.iter().any(|f| matches!(f.form, Form::Bare | Form::Fragment)) {
        OutputForm::Bare
    } else {
        let names = |f: &Found| if let Form::Fields(n) | Form::Named(n) = f.form { n.to_vec() } else { Vec::new() };
        OutputForm::Fields { names: found.iter().flat_map(names).collect(), only: found.iter().all(|f| matches!(f.form, Form::Named(_))) }
    };
    Some(SecretOutput { kind: first.kind, form, literals: w.literals, errors: w.errors })
}

/// How deep commands inside commands and groups inside groups are followed.
const MAX_NESTING: usize = 12;
/// Marks of a substitution taken out of the text: `<OPEN>number<CLOSE>` (private use characters, which no command has).
const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';

#[derive(Default)]
struct Walk {
    windows: bool,
    depth: usize,
    /// The substitutions taken out of the text, read when a word names them: only then are the variables before them known.
    substitutions: Vec<(String, Option<Vec<Found>>)>,
    /// Literal variables, for the command word.
    variables: BTreeMap<String, String>,
    /// Variables and files of this line that hold a value.
    held: BTreeMap<String, Vec<Found>>,
    /// By the last part of the name: `p` and `./p` are one file, and where a relative name leads is not known.
    files: BTreeMap<String, Vec<Found>>,
    /// The functions that the line defines.
    functions: BTreeSet<String>,
    /// A part is nested deeper than is followed.
    deep: bool,
    /// In the text of `eval` or `source`: what a substitution prints there is code, mostly assignments, not the name of a command.
    evaluated: bool,
    literals: Vec<String>,
    /// Every command that prints a value, wherever its output goes.
    seen: Vec<Found>,
    trace: bool,
    errors: bool,
    /// What a command in the middle of a pipeline or of a substitution shows besides its output (`tee /dev/stderr`).
    aside: Vec<Found>,
}

/// What ends a list of commands.
#[derive(Clone, Copy, PartialEq)]
enum Until {
    End,
    Parenthesis,
    /// `}`, `fi`, `done`, `esac`.
    Word,
}

enum Target {
    Shown,
    /// The error output or the terminal: shown also when the output goes on through a pipe.
    Aside,
    Nowhere,
    File(String),
}

/// The key of a file in [`Walk::files`].
fn file_key(name: &str) -> String {
    name.trim_end_matches('/').rsplit(['/', '\\']).next().unwrap_or(name).to_string()
}

/// `NAME[0]=value`, `NAME[key]+=value`: the name of the array and the value.
fn element(w: &Word) -> Option<(String, String)> {
    // (`P=[$(…)]=x` is an ordinary assignment.)
    let (name, rest) = w.w.split_once('[').filter(|(name, _)| !name.contains('='))?;
    let (_, value) = rest.split_once("]=").or_else(|| rest.split_once("]+="))?;
    assignment(&Word { w: format!("{name}={value}"), q: w.q, quote_start: w.quote_start.map(|q| q.max(name.len() + 1)) })
}

fn add(to: &mut Vec<Found>, more: Vec<Found>) {
    for f in more {
        if !to.contains(&f) {
            to.push(f);
        }
    }
}

/// The redirections that start at `t[i]`, with their targets.
fn redirection_words(t: &[Token], i: &mut usize) -> Vec<Word> {
    let mut words = Vec::new();
    while let Some(Token::Word(w)) = t.get(*i) {
        let bare = !w.q && (is_redirect_bare(&w.w) || w.w == "<<<");
        if !(bare || (unquoted_operator(w) && (is_redirect_joined(&w.w) || w.w.starts_with("<<<")))) {
            break;
        }
        *i += 1;
        words.push(w.clone());
        if let (true, Some(Token::Word(target))) = (bare, t.get(*i)) {
            words.push(target.clone());
            *i += 1;
        }
    }
    words
}

/// The index behind the group whose body starts at `t[i]`.
fn group_end(t: &[Token], i: usize, until: Until) -> usize {
    let mut open = 1;
    let mut first = true;
    for (k, token) in t.iter().enumerate().skip(i) {
        let step = match token {
            Token::Sep(Sep::Open) if until == Until::Parenthesis => 1,
            Token::Sep(Sep::Close) if until == Until::Parenthesis => -1,
            Token::Word(w) if first && !w.q && until == Until::Word => match w.w.as_str() {
                "{" | "if" | "while" | "until" | "for" | "select" | "case" => 1,
                "}" | "fi" | "done" | "esac" => -1,
                _ => 0,
            },
            _ => 0,
        };
        first = match token {
            Token::Sep(_) => true,
            Token::Word(w) => first && !w.q && matches!(w.w.as_str(), "{" | "if" | "while" | "until" | "then" | "do" | "else" | "elif" | "!" | "coproc" | "time"),
        };
        open += step;
        if open == 0 {
            return k + 1;
        }
    }
    t.len()
}

impl Walk {
    /// What a command line prints. `input`: what its commands read.
    fn text(&mut self, line: &str, input: &[Found]) -> Vec<Found> {
        if self.depth >= MAX_NESTING {
            self.deep = true;
            return Vec::new();
        }
        self.depth += 1;
        // PowerShell's backtick at the end of a line joins lines; in a POSIX shell it would open a substitution.
        let line = if self.windows { line.replace("`\r\n", " ").replace("`\n", " ") } else { line.to_string() };
        let chars: Vec<char> = line.chars().collect();
        let mut spans = substitution_spans(&chars, true, &Default::default());
        spans.sort_by_key(|s| s.range.start);
        let first = self.substitutions.len();
        let mut lifted = String::with_capacity(line.len());
        let mut at = 0;
        for s in spans {
            if s.range.start < at {
                continue;
            }
            lifted.extend(&chars[at..s.range.start]);
            at = s.range.end;
            let mark = format!("{OPEN}{}{CLOSE}", self.substitutions.len());
            // A body that a heredoc expands is read like a here-string.
            lifted.push_str(&if s.heredoc { format!(" <<<{mark}") } else { mark });
            self.substitutions.push((s.body, None));
        }
        lifted.extend(&chars[at..]);
        let tokens = shell_scan(&lifted, true);
        let mut out = Vec::new();
        let mut i = 0;
        while i < tokens.len() {
            add(&mut out, self.list(&tokens, &mut i, input, true, Until::End));
        }
        // Those that no output named (`eval "$(…)"`, an argument): read too, so that the commands in them are seen.
        for n in first..self.substitutions.len() {
            self.substitution(n);
        }
        self.depth -= 1;
        out
    }

    /// The commands from `i` on, up to what ends the list. `whole`: `input` is read by whatever reads here (a pipeline), not
    /// only by the programs known to read it (the body of a loop).
    fn list(&mut self, t: &[Token], i: &mut usize, input: &[Found], whole: bool, until: Until) -> Vec<Found> {
        let mut shown = Vec::new();
        // The output of the stage before, when there is one.
        let mut piped: Option<Vec<Found>> = None;
        self.deep |= self.depth >= MAX_NESTING;
        while *i < t.len() {
            let (stdin, whole) = match &piped {
                Some(p) => (p.clone(), true),
                None => (input.to_vec(), whole),
            };
            let mut out = Vec::new();
            let word = |i: usize| match t.get(i) {
                Some(Token::Word(w)) if !w.q => Some(w.w.as_str()),
                _ => None,
            };
            while word(*i).is_some_and(|w| matches!(w, "then" | "do" | "else" | "elif" | "!" | "coproc" | "time")) {
                *i += 1;
            }
            match word(*i) {
                Some("}" | "fi" | "done" | "esac") => {
                    *i += 1;
                    if until == Until::Word {
                        return shown;
                    }
                    continue;
                }
                Some("{" | "if" | "while" | "until") if self.depth < MAX_NESTING => {
                    *i += 1;
                    out = self.group(t, i, &stdin, Until::Word);
                }
                Some("for" | "select" | "case") if self.depth < MAX_NESTING => {
                    let case = word(*i) == Some("case");
                    let mut words = Vec::new();
                    while let Some(Token::Word(w)) = t.get(*i) {
                        *i += 1;
                        words.push(w.clone());
                        if case && w.w == "in" {
                            break;
                        }
                    }
                    let taken: Vec<Found> = words.iter().skip(2).flat_map(|w| self.word(&w.w)).collect();
                    if let Some(name) = words.get(1).filter(|_| !taken.is_empty() && !case) {
                        self.held.insert(name.w.clone(), taken.into_iter().map(|f| f.text("")).collect());
                    }
                    while !case && matches!(t.get(*i), Some(Token::Sep(Sep::Semicolon | Sep::Newline))) {
                        *i += 1;
                    }
                    out = self.group(t, i, &stdin, Until::Word);
                }
                _ => {
                    let mut words = Vec::new();
                    while let Some(Token::Word(w)) = t.get(*i) {
                        *i += 1;
                        words.push(w.clone());
                    }
                    if matches!(t.get(*i), Some(Token::Sep(Sep::Open))) && self.depth < MAX_NESTING {
                        *i += 1;
                        if words.len() == 1 && matches!(t.get(*i), Some(Token::Sep(Sep::Close))) {
                            // `name() { … }`
                            self.functions.insert(words[0].w.to_ascii_lowercase());
                            *i += 1;
                            continue;
                        }
                        let inner = self.group_body(t, i, &stdin, Until::Parenthesis);
                        match words.last().map(|w| w.w.as_str()) {
                            // An array, or PowerShell's `$x = (kubectl …)`.
                            Some(last) if last.ends_with('=') => {
                                let name = if last == "=" { words.get(words.len().wrapping_sub(2)).map_or("", |w| &w.w) } else { last };
                                self.hold(name, inner);
                            }
                            Some("[void]") => {}
                            _ => {
                                // `[Convert]::FromBase64String((kubectl …))`, a subshell.
                                out = self.simple(words, &stdin, whole);
                                add(&mut out, inner);
                            }
                        }
                        out = self.redirected(t, i, out);
                    } else if !words.is_empty() {
                        out = self.simple(words, &stdin, whole);
                    }
                }
            }
            match t.get(*i) {
                Some(Token::Sep(s)) => {
                    *i += 1;
                    match s {
                        Sep::Pipe => {
                            // `|&`
                            if matches!(t.get(*i), Some(Token::Sep(Sep::Background))) {
                                *i += 1;
                            }
                            piped = Some(out);
                            continue;
                        }
                        Sep::Close if until == Until::Parenthesis => {
                            add(&mut shown, out);
                            return shown;
                        }
                        // A group after words is taken above; this one opens a list item.
                        Sep::Open => {
                            *i -= 1;
                        }
                        _ => {}
                    }
                }
                // Words after a group that are not redirections (PowerShell's `(…).data.x`).
                Some(Token::Word(_)) => {
                    piped = Some(out);
                    continue;
                }
                None => {}
            }
            if matches!(t.get(*i), Some(Token::Sep(Sep::Open))) && self.depth >= MAX_NESTING {
                *i += 1;
            }
            piped = None;
            add(&mut shown, out);
        }
        shown
    }

    fn group(&mut self, t: &[Token], i: &mut usize, input: &[Found], until: Until) -> Vec<Found> {
        let out = self.group_body(t, i, input, until);
        self.redirected(t, i, out)
    }

    fn group_body(&mut self, t: &[Token], i: &mut usize, input: &[Found], until: Until) -> Vec<Found> {
        self.depth += 1;
        // `while read l; do …; done < <(…)`: what stands behind the group is its input.
        let behind = redirection_words(t, &mut group_end(t, *i, until));
        let mut input = input.to_vec();
        if behind.iter().any(|w| w.w.contains('<')) {
            let (_, _, given) = self.redirections(behind);
            add(&mut input, given);
        }
        let out = self.list(t, i, &input, false, until);
        self.depth -= 1;
        out
    }

    /// The redirections behind a group.
    fn redirected(&mut self, t: &[Token], i: &mut usize, out: Vec<Found>) -> Vec<Found> {
        let words = redirection_words(t, i);
        let (_, target, _) = self.redirections(words);
        self.sent(target, out)
    }

    /// What stays visible of an output that goes to `target`.
    fn sent(&mut self, target: Target, out: Vec<Found>) -> Vec<Found> {
        match target {
            Target::Shown => out,
            Target::Aside => {
                add(&mut self.aside, out);
                Vec::new()
            }
            Target::Nowhere => Vec::new(),
            Target::File(name) => {
                if !out.is_empty() {
                    // A file of the same name in another directory may hold something else, and this one may be added to.
                    add(self.files.entry(file_key(&name)).or_default(), out);
                }
                Vec::new()
            }
        }
    }

    /// The words without their redirections, where the output goes, and what the input holds.
    fn redirections(&mut self, words: Vec<Word>) -> (Vec<Word>, Target, Vec<Found>) {
        let (mut kept, mut target, mut input) = (Vec::new(), Target::Shown, Vec::new());
        let mut words = words.into_iter();
        while let Some(w) = words.next() {
            // A quoted file name behind `>` marks the word as quoted too; the operator itself is never quoted.
            let operator = w.quote_start.is_none_or(|q| q > 0);
            let here = operator && w.w.starts_with("<<<");
            let bare = operator && (is_redirect_bare(&w.w) || w.w == "<<<");
            if !(here || bare || (operator && is_redirect_joined(&w.w))) {
                kept.push(w);
                continue;
            }
            let at = w.w.find(['<', '>']).unwrap_or(0);
            let (from, rest) = w.w.split_at(at);
            let name = rest.trim_start_matches(['<', '>']);
            let (operator, joined) = (&rest[..rest.len() - name.len()], name.trim_start_matches('&'));
            let duplicates = name.starts_with('&');
            let file = if bare { words.next().map(|w| w.w).unwrap_or_default() } else { joined.to_string() };
            if operator.starts_with('<') {
                input.extend(self.word(&file));
                input.extend(self.file(&file));
            } else if matches!(from, "" | "1" | "&") {
                target = match file.as_str() {
                    // `>&1` leaves it where it goes; `>&3` is another name for what the line has given it.
                    "1" if duplicates => target,
                    "2" if duplicates => self.place("/dev/stderr"),
                    n if duplicates && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Target::Aside,
                    _ => self.place(&file),
                };
            }
        }
        (kept, target, input)
    }

    /// What the files hold that `name` stands for: also `*.txt`, whose names are not known.
    fn file(&self, name: &str) -> Vec<Found> {
        if self.files.is_empty() {
            return Vec::new();
        }
        let key = file_key(name);
        match key.split_once(['*', '?', '[']) {
            Some((start, _)) => self.files.iter().filter(|(file, _)| file.starts_with(start)).take(16).flat_map(|(_, found)| found.clone()).collect(),
            None => self.files.get(&key).cloned().unwrap_or_default(),
        }
    }

    /// Where an output into the file `name` goes: a redirection, `tee`, `dd of=`.
    fn place(&mut self, name: &str) -> Target {
        match name.to_ascii_lowercase().as_str() {
            "/dev/null" | "$null" | "nul" | "-" => Target::Nowhere,
            "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1" => Target::Shown,
            "/dev/stderr" | "/dev/fd/2" | "/proc/self/fd/2" => {
                self.errors = true;
                Target::Aside
            }
            "/dev/tty" | "/dev/console" => Target::Aside,
            n if ["/dev/pts/", "/dev/fd/", "/proc/self/fd/"].iter().any(|dir| n.starts_with(dir)) => Target::Aside,
            _ => Target::File(name.to_string()),
        }
    }

    /// What substitution number `n` prints.
    fn substitution(&mut self, n: usize) -> Vec<Found> {
        let Some((body, known)) = self.substitutions.get(n).cloned() else { return Vec::new() };
        known.unwrap_or_else(|| {
            let literals = take(&mut self.literals);
            let found = self.text(&body, &[]);
            self.literals = literals;
            self.substitutions[n].1 = Some(found.clone());
            found
        })
    }

    /// What a word holds: substitutions and variables with a value.
    fn word(&mut self, w: &str) -> Vec<Found> {
        let mut out = Vec::new();
        let marks: Vec<usize> = w.split(OPEN).skip(1).filter_map(|p| p.split(CLOSE).next()?.parse().ok()).collect();
        for n in marks {
            add(&mut out, self.substitution(n));
        }
        for p in w.split('$').skip(1) {
            let braced = p.starts_with('{');
            let p = p.strip_prefix('{').unwrap_or(p);
            if p.starts_with(['@', '*']) {
                add(&mut out, self.held.get("@").cloned().unwrap_or_default());
                continue;
            }
            let name: String = p.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':')).collect();
            // `${NAME:=value}` assigns.
            if braced && p[name.len()..].starts_with('=') && p.contains(OPEN) {
                let found = out.clone();
                self.hold(name.trim_end_matches(':'), found);
            }
            let name = name.to_ascii_lowercase();
            let name = if name.starts_with("env:") { name.as_str() } else { name.split(':').next().unwrap_or("") };
            add(&mut out, self.held.get(name).cloned().unwrap_or_default());
        }
        out
    }

    /// Names are kept without case, as PowerShell reads them.
    fn hold(&mut self, name: &str, found: Vec<Found>) {
        let name = name.trim_start_matches('$').trim_end_matches(['=', '+']).to_ascii_lowercase();
        if !found.is_empty() && name != "null" {
            self.held.insert(name, found);
        }
    }

    /// What one simple command prints. `input` and `whole` as in [`Walk::list`].
    fn simple(&mut self, words: Vec<Word>, input: &[Found], whole: bool) -> Vec<Found> {
        let (mut words, target, here) = self.redirections(words);
        // PowerShell: `$x = kubectl …`.
        if self.windows && words.len() > 1 && words[0].w.starts_with('$') && matches!(words[1].w.as_str(), "=" | "+=") {
            let name = words[0].w.clone();
            let found = self.simple(words.split_off(2), &[], true);
            self.hold(&name, found);
            return Vec::new();
        }
        // `declare -p`, `export -p` and `export` alone print the variables.
        let lists = words.split_first().filter(|(first, _)| !first.q && DECLARATIONS.contains(&first.w.as_str())).is_some_and(|(first, rest)| {
            (rest.is_empty() && first.w != "local") || rest.iter().any(|w| w.w.starts_with('-') && w.w.contains('p'))
        });
        let mut at = 0;
        while let Some(w) = words.get(at) {
            if let Some((name, value)) = appended(w).or_else(|| element(w)) {
                let mut found = self.held.get(&name.to_ascii_lowercase()).cloned().unwrap_or_default();
                add(&mut found, self.word(&value));
                self.hold(&name, found);
            } else if let Some((name, value)) = assignment(w) {
                let found = self.word(&value);
                self.hold(&name, found);
                self.variables.insert(name, value);
            } else if w.q || !(RESERVED.contains(&w.w.as_str()) || DECLARATIONS.contains(&w.w.as_str()) || (at > 0 && w.w.starts_with('-') && DECLARATIONS.contains(&words[at - 1].w.as_str()))) {
                break;
            }
            at += 1;
        }
        // (`export -p NAME=value` assigns too.)
        if lists {
            let out = self.held.values().flatten().map(|f| f.clone().text("")).collect();
            return self.sent(target, out);
        }
        let words = words.split_off(at);
        let mut stdin = input.to_vec();
        add(&mut stdin, here.clone());
        let out = if words.is_empty() { Vec::new() } else { self.command(&words, &stdin, whole || !here.is_empty()) };
        self.sent(target, out)
    }

    fn command(&mut self, words: &[Word], stdin: &[Found], whole: bool) -> Vec<Found> {
        let offers: RefCell<Vec<Vec<String>>> = RefCell::default();
        let texts: RefCell<Vec<(String, bool)>> = RefCell::default();
        detect_command(
            words.to_vec(),
            &self.variables,
            self.windows,
            &|words| {
                offers.borrow_mut().push(words.iter().map(|w| w.to_string()).collect());
                None
            },
            &|text, windows| texts.borrow_mut().push((text.to_string(), windows)),
        );
        let offers = offers.into_inner();
        // A shell names a command that it does not find: `$(kubectl get secret …)` alone.
        let called = if self.windows || self.evaluated { Vec::new() } else { self.word(&words[0].w) };
        if !called.is_empty() {
            self.errors = true;
            add(&mut self.aside, called.into_iter().map(|f| f.text("")).collect());
        }
        let mut out = Vec::new();
        let mut known = false;
        // `bash -xc '…'` shows every command with its values, like `set -x`.
        if offers.iter().any(|offer| traces(offer)) {
            self.trace = true;
            self.errors = true;
        }
        for offer in &offers {
            let offer: Vec<&str> = offer.iter().map(String::as_str).collect();
            match reveals(&offer) {
                Some(Reveal::Prints(f)) => {
                    known = true;
                    self.columns(&offer);
                    add(&mut self.seen, vec![f.clone()]);
                    add(&mut out, vec![f]);
                }
                Some(Reveal::Runs(line)) => {
                    known = true;
                    add(&mut out, self.text(&line, stdin));
                }
                None => {}
            }
        }
        let through_xargs = offers.iter().any(|o| o[0].rsplit('/').next() == Some("xargs"));
        for (text, windows) in texts.into_inner() {
            known = true;
            if through_xargs {
                // `xargs -I% sh -c 'echo %'`: the text does not show where the value goes.
                add(&mut out, stdin.iter().map(|f| f.clone().text("")).collect());
            }
            let evaluates = matches!(words[0].w.as_str(), "eval" | "source" | ".");
            let was = (std::mem::replace(&mut self.windows, windows), std::mem::replace(&mut self.evaluated, evaluates));
            add(&mut out, self.text(&text, stdin));
            (self.windows, self.evaluated) = was;
        }
        if known {
            return out;
        }
        let plain: Vec<String> = offers.last().cloned().unwrap_or_else(|| words.iter().map(|w| w.w.clone()).collect());
        let name = plain[0].rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let args: Vec<&str> = plain[1..].iter().map(String::as_str).collect();
        let held: Vec<Found> = args.iter().flat_map(|a| self.word(a)).collect();
        let text = |f: Vec<Found>| f.into_iter().map(|f| f.text("")).collect::<Vec<_>>();
        let all = |walk: &Walk| walk.held.values().flatten().map(|f| f.clone().text("")).collect::<Vec<_>>();
        if name == "set" && shows_commands(&args) {
            self.trace = true;
            self.errors = true;
        }
        match name.as_str() {
            "write-error" | "write-warning" | "write-verbose" | "write-debug" | "write-information" | "throw" if !held.is_empty() => {
                self.errors = true;
                return text(held);
            }
            // The sent headers are shown with the answer.
            "curl" if !held.is_empty() && curl_tells(&args) => {
                self.errors = true;
                return text(held);
            }
            "set" if args.contains(&"--") && !held.is_empty() => {
                for n in std::iter::once("@".to_string()).chain((1..=args.len().min(9)).map(|n| n.to_string())) {
                    self.hold(&n, text(held.clone()));
                }
                return Vec::new();
            }
            // What the function does with its arguments was read where it is defined, without them.
            _ if self.functions.contains(&name) && !held.is_empty() => return text(held),
            "cp" | "mv" | "ln" | "install" => {
                let found: Vec<Found> = args.iter().flat_map(|a| self.file(a)).collect();
                if let Some(to) = args.last().filter(|_| !found.is_empty()) {
                    return match self.place(to) {
                        Target::File(to) => {
                            add(self.files.entry(file_key(&to)).or_default(), found);
                            Vec::new()
                        }
                        target => self.sent(target, found),
                    };
                }
            }
            "echo" | "printf" | "print" | "write-output" | "write-host" | "write" | ":" => {
                if name == ":" {
                    return Vec::new();
                }
                if !held.is_empty() {
                    return text(held);
                }
                if through_xargs {
                    return text(stdin.to_vec());
                }
                let said: Vec<&str> = args.iter().copied().skip_while(|a| matches!(*a, "-n" | "-e" | "-ne" | "-en" | "--")).collect();
                let printf = name == "printf";
                let lines = said.join(" ");
                self.literals.extend(lines.split('\n').flat_map(|l| if printf { l.split("\\n").collect() } else { vec![l] }).map(|l| l.trim().to_string()).filter(|l| !l.is_empty()));
                return Vec::new();
            }
            "read" | "mapfile" | "readarray" => {
                for a in args.iter().filter(|a| !a.starts_with('-')) {
                    self.hold(a, text(stdin.to_vec()));
                }
                return Vec::new();
            }
            "set" if shows_commands(&args) => return Vec::new(),
            "env" | "printenv" | "set" if args.is_empty() || args.iter().any(|a| self.held.contains_key(&a.to_ascii_lowercase())) => {
                return text(self.held.values().flatten().cloned().collect());
            }
            _ => {}
        }
        // The variables reach a program through the environment too, besides what it reads and what stands in its arguments.
        let environment = if !self.held.is_empty() && reads_environment(&name, &args) { all(self) } else { Vec::new() };
        // PowerShell prints the value of an expression: `$x`, `$x.data.password`, `"$x"`.
        if self.windows && plain[0].contains('$') {
            let found = self.word(&plain[0]);
            return text(found);
        }
        if edits_in_place(&name, &args) {
            // Nothing is printed, but the files hold the value from now on.
            let mut held = text(held);
            add(&mut held, environment);
            for file in args.iter().filter(|a| !held.is_empty() && !a.starts_with('-')) {
                if let Target::File(file) = self.place(file) {
                    add(self.files.entry(file_key(&file)).or_default(), held.clone());
                }
            }
            return Vec::new();
        }
        let mut out = self.passed_on(&name, &args, held, stdin, whole, through_xargs);
        add(&mut out, environment);
        out
    }

    /// What a program that is not known by itself prints of its input, of the files that it reads, and of `held`, the values among its
    /// arguments.
    fn passed_on(&mut self, name: &str, args: &[&str], held: Vec<Found>, stdin: &[Found], whole: bool, through_xargs: bool) -> Vec<Found> {
        let text = |f: Vec<Found>| f.into_iter().map(|f| f.text("")).collect::<Vec<_>>();
        let mut input = stdin.to_vec();
        add(&mut input, held.clone().into_iter().filter(|_| args.iter().any(|a| a.starts_with(OPEN))).collect());
        for a in args {
            add(&mut input, self.file(a.strip_prefix("if=").unwrap_or(a)));
        }
        let reads_files = input.len() > stdin.len();
        // A value among the arguments: `jq -n --arg p "$P" '$p'`, `python3 -c "print('$P')"`, `sed "s/x/$P/" f`.
        let writes = matches!(name, "tee" | "sponge" | "tee-object" | "out-file" | "set-content" | "add-content");
        if writes || prints_arguments(name, args) {
            add(&mut input, held);
        }
        if input.is_empty() {
            return Vec::new();
        }
        if writes || name == "dd" {
            for a in args {
                // `Out-File -FilePath x`, `dd of=x`
                let file = if name == "dd" { a.strip_prefix("of=") } else { Some(*a).filter(|a| !a.starts_with('-')) };
                let Some(file) = file else { continue };
                if let Some(n) = file.strip_prefix(OPEN).and_then(|f| f.split(CLOSE).next()?.parse::<usize>().ok()) {
                    // `tee >(base64 -d >&2)`: the command there reads the same.
                    let body = self.substitutions.get(n).map(|(body, _)| body.clone()).unwrap_or_default();
                    let shown = self.text(&body, &input);
                    add(&mut self.aside, shown);
                    continue;
                }
                match self.place(file) {
                    // `tee` writes there anyway, `dd` instead.
                    Target::Shown if name == "dd" => return input,
                    Target::Shown | Target::Nowhere => {}
                    target => {
                        self.sent(target, input.clone());
                    }
                }
            }
        }
        if through_xargs && !matches!(behind(name, args), Behind::Nothing) {
            return text(input);
        }
        match behind(name, args) {
            Behind::Nothing => Vec::new(),
            Behind::Same => input,
            Behind::Lines => input.into_iter().map(|f| f.lines(&args.join(" "))).collect(),
            Behind::Query(e) => input.into_iter().filter_map(|f| f.queried(&e)).collect(),
            Behind::Text => input.into_iter().map(|f| f.text(&args.join(" "))).collect(),
            // In the body of a loop, or with a file as an argument, an unknown program need not print what it reads.
            Behind::Unknown if whole && !reads_files => input.into_iter().map(|f| f.text(&args.join(" "))).collect(),
            Behind::Unknown => Vec::new(),
        }
    }

    /// The headings of `-o custom-columns=NAME:.metadata.name,…` are the command's own words, and so is a template, which
    /// `kubectl` quotes when it fails.
    fn columns(&mut self, words: &[&str]) {
        for w in words {
            if let Some((_, columns)) = w.split_once("custom-columns=") {
                self.literals.push(columns.split(',').filter_map(|c| c.split(':').next()).collect::<Vec<_>>().join(" "));
            } else if let Some((_, template)) = w.split_once('=').filter(|(_, t)| t.starts_with('{')) {
                self.literals.push(template.to_string());
            }
        }
    }
}

/// Whether a command is a shell that is told to show the commands it runs (`bash -x`, `sh -exc '…'`, `bash -o xtrace`).
fn traces(offer: &[String]) -> bool {
    let shell = offer.first().is_some_and(|w| SHELLS.contains(&w.rsplit('/').next().unwrap_or(w)));
    let mut words = offer.iter().skip(1);
    while let Some(w) = words.next().filter(|w| shell && w.starts_with(['-', '+'])) {
        let letters = if w.starts_with("--") { "" } else { &w[1..] };
        if w.starts_with('-') && letters.contains('x') {
            return true;
        }
        // Each `o` and `O` takes a word: `-euo pipefail -xc`.
        for _ in letters.matches(['o', 'O']) {
            if words.next().is_some_and(|name| name == "xtrace") && w.starts_with('-') {
                return true;
            }
        }
    }
    false
}

/// Whether `set` with these arguments shows the commands that follow: `-x`, `-eux`, `-o xtrace`, also before `--`.
fn shows_commands(args: &[&str]) -> bool {
    args.iter().take_while(|a| **a != "--").any(|a| *a == "xtrace" || (a.starts_with('-') && a.contains('x')))
}

/// Whether `curl` shows the request that it sends: `-v`, `--trace`.
fn curl_tells(args: &[&str]) -> bool {
    const VALUED: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";
    args.iter().any(|a| match a.strip_prefix("--") {
        Some(long) => long == "verbose" || long.starts_with("trace"),
        None => a.strip_prefix('-').is_some_and(|letters| letters.chars().take_while(|c| !VALUED.contains(*c)).any(|c| c == 'v')),
    })
}

/// Whether a program may print the environment: `envsubst`, a program text that names it, the drive of PowerShell.
fn reads_environment(name: &str, args: &[&str]) -> bool {
    let says = |marks: &[&str]| args.iter().any(|a| marks.iter().any(|mark| a.contains(mark)));
    match name {
        "envsubst" => true,
        "get-childitem" | "gci" | "dir" | "ls" | "get-item" | "gi" | "get-content" | "gc" => args.iter().any(|a| a.to_ascii_lowercase().starts_with("env:")),
        "get-variable" | "gv" => true,
        _ => prints_arguments(name, args) && says(&["environ", "ENV", "getenv", "process.env", "env.", "env("]),
    }
}

/// Whether a program prints what stands in its arguments. Clients (`curl -H`, `psql`) only use it, and a script file may.
fn prints_arguments(name: &str, args: &[&str]) -> bool {
    match name {
        "jq" | "gojq" | "jaq" | "yq" | "sed" | "gsed" | "awk" | "gawk" | "mawk" => true,
        "python" | "python3" | "perl" | "ruby" | "node" | "php" => args.iter().any(|a| matches!(*a, "-c" | "-e" | "-E" | "-r" | "-p" | "-ne" | "-pe" | "-le" | "-lne")),
        _ => false,
    }
}

/// Whether a program writes its result into the files that it reads (`sed -i`, `yq -i`, `perl -pi -e`, `gawk -i inplace`). `false`
/// also when its text could still print something: `w /dev/stdout`, `print STDERR`, a block outside the files.
fn edits_in_place(name: &str, args: &[&str]) -> bool {
    let options = || args.iter().take_while(|a| **a != "--");
    // The letters of a word up to one that takes the rest of it.
    let letter = |wanted: &[char], valued: &[char]| {
        options().filter_map(|a| a.strip_prefix('-').filter(|l| !l.starts_with('-'))).any(|l| l.split(valued).next().unwrap_or_default().contains(wanted))
    };
    let long = || options().any(|a| a.starts_with("--in-place") || a.starts_with("--inplace"));
    let says = |words: &[&str]| args.iter().any(|a| words.iter().any(|w| a.contains(w)));
    const DEVICES: [&str; 3] = ["/dev/std", "/dev/fd", "/dev/tty"];
    match name {
        "sed" | "gsed" => (long() || letter(&['i'], &['e', 'f', 'l'])) && !says(&["/dev/std", "--debug"]),
        "yq" | "jaq" => long() || letter(&['i'], &['o', 'p', 'I', 'f', 's', 'L']),
        // `-i` takes the rest of the word (`-i.bak`), and counts only for the loop of `-n` or `-p`.
        "perl" => {
            let valued = ['e', 'E', 'I', 'M', 'm', 'F', 'x', 'C', 'D'];
            let looped = letter(&['n', 'p'], &[&valued[..], &['i']].concat());
            looped && letter(&['i'], &valued) && !says(&DEVICES) && !says(&["STDERR", "STDOUT", "BEGIN", "END", "warn", "die", "system"])
        }
        "awk" | "gawk" => {
            let included = args.windows(2).any(|w| matches!(w[0], "-i" | "--include") && w[1] == "inplace") || args.iter().any(|a| matches!(*a, "-iinplace" | "--include=inplace"));
            included && !says(&DEVICES) && !says(&["BEGIN", "END", "|", "system"])
        }
        _ => false,
    }
}

/// What a program prints of what it reads.
enum Behind {
    /// Nothing of it: a count, a digest, the answer of a login.
    Nothing,
    Same,
    /// Some of its lines.
    Lines,
    /// What an expression selects.
    Query(String),
    /// A changed text.
    Text,
    Unknown,
}

fn behind(name: &str, args: &[&str]) -> Behind {
    let has = |list: &[&str]| args.iter().any(|a| list.contains(a));
    let short = |c: char| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c));
    // The letters of a program whose options `valued` take the rest of the word: the pattern of `grep -iesecret` is none.
    let letter = |wanted: &[char], valued: &[char]| {
        let own = |a: &&str| a.strip_prefix('-').filter(|l| !l.starts_with('-')).map(|l| l.split(valued).next().unwrap_or_default().to_string());
        args.iter().filter_map(own).any(|letters| letters.contains(wanted))
    };
    match name {
        // A page of a pager need not show the kind of the object.
        "less" | "more" | "most" | "bat" | "batcat" | "view" | "vim" | "vi" | "nano" | "select-string" | "sls" | "out-host" => Behind::Lines,
        "cat" | "get-content" | "gc" | "type" | "tee" | "tee-object" | "pv" | "ts" | "unbuffer" => Behind::Same,
        "grep" | "egrep" | "fgrep" | "rg" | "ag" | "zgrep" => {
            let silent = match name {
                // `-L` follows links here.
                "rg" => letter(&['q', 'c', 'l'], &['e', 'f', 'm', 'A', 'B', 'C', 'g', 't', 'T', 'j', 'M', 'r', 'E', 'd']),
                "ag" => letter(&['c', 'l', 'L'], &['A', 'B', 'C', 'g', 'G', 'm', 'p', 'W']),
                _ => letter(&['q', 'c', 'l', 'L'], &['e', 'f', 'm', 'A', 'B', 'C', 'd', 'D']),
            };
            if silent || has(&["--quiet", "--silent", "--count", "--files-with-matches"]) {
                Behind::Nothing
            } else {
                Behind::Lines
            }
        }
        "head" | "tail" | "sort" | "uniq" | "tac" | "nl" | "column" | "findstr" => Behind::Lines,
        "jq" | "gojq" | "jaq" | "yq" => query(args),
        "base64" | "base32" | "basenc" | "tr" | "sed" | "gsed" | "awk" | "gawk" | "mawk" | "cut" | "rev" | "fold" | "fmt" | "paste" | "xxd" | "hexdump" | "od" | "strings"
        | "perl" | "python" | "python3" | "ruby" | "node" | "php" | "gunzip" | "zcat" | "gzip" | "iconv" | "dos2unix" | "comm" | "diff" | "join" => Behind::Text,
        // The program in the container reads the input.
        // (`docker compose run` keeps the input open without `-i`.)
        "docker" | "podman" | "nerdctl" if args.contains(&"run") && (short('i') || args.contains(&"compose") || args.iter().any(|a| a.starts_with("--interactive"))) => Behind::Text,
        "docker-compose" | "podman-compose" if args.contains(&"run") => Behind::Text,
        "wc" | "cmp" | "true" | "false" | "test" | "[" | "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum" | "sha512sum" | "b2sum" | "b3sum" | "shasum" | "cksum"
        | "sum" | "sponge" | "split" | "pbcopy" | "xclip" | "xsel" | "wl-copy" | "clip" | "curl" | "wget" | "http" | "psql" | "mysql" | "mariadb" | "redis-cli" | "mongosh"
        | "sqlcmd" | "docker" | "podman" | "nerdctl" | "buildah" | "skopeo" | "crane" | "oras" | "cosign" | "kubectl" | "oc" | "k" | "helm" | "az" | "gcloud" | "aws" | "gh"
        | "glab" | "vault" | "kubeseal" | "age" | "npm" | "git" | "ssh-add" | "chpasswd" | "passwd" | "sleep" | "kill" | "rm" | "exit" | "install" | "out-null" | "out-file"
        | "set-content" | "add-content" | "set-clipboard" | "measure-object" | "get-filehash" => Behind::Nothing,
        // `-text` prints the numbers of a private key, whatever `-noout` says.
        "openssl" if has(&["-text"]) && matches!(args.first(), Some(&("rsa" | "pkey" | "ec" | "dsa" | "pkcs8" | "pkcs12"))) => Behind::Text,
        "openssl" => match args.first() {
            Some(&("base64" | "enc" | "rsa" | "pkey" | "ec" | "pkcs12" | "pkcs8" | "asn1parse")) if !has(&["-noout", "-pubout"]) => Behind::Text,
            _ => Behind::Nothing,
        },
        "ssh-keygen" if short('l') || short('y') => Behind::Nothing,
        "gpg" | "gpg2" if !(short('d') || has(&["--decrypt"])) => Behind::Nothing,
        "dd" if args.iter().any(|a| a.starts_with("of=")) => Behind::Nothing,
        "dd" => Behind::Same,
        _ => Behind::Unknown,
    }
}

/// The expression of `jq` and `yq`.
fn query(args: &[&str]) -> Behind {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        i += match *a {
            "--arg" | "--argjson" | "--slurpfile" | "--rawfile" => 3,
            "--indent" | "-o" | "-p" | "--output-format" | "--input-format" | "-L" => 2,
            // The expression is in a file, or it uses the arguments.
            "-f" | "--from-file" | "--args" | "--jsonargs" => return Behind::Text,
            "e" | "eval" | "ea" | "eval-all" | "r" => 1,
            a if a.starts_with('-') => 1,
            e => return Behind::Query(e.to_string()),
        };
    }
    Behind::Same
}

#[cfg(test)]
mod tests;
