//! Classifier of POSIX command lines: which simple commands are risky and in which directory they
//! would run. Port of `classifySegs`, `classify`, `classifyWords` and `joinDir` of blast-radius
//! (`blast-radius.mjs:718-857`). The gate uses the typed result to choose a read-only measurement.

use crate::cloud::{is_cloud_tool, CloudRisk};
use crate::powershell::PsRisk;
use crate::shell::{is_js_space, is_redirect_bare, is_redirect_joined, segments, shell_scan, unquoted_operator, Segment, Sep, Word};

/// A migration tool recognised by the classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationTool {
    Alembic,
    Rails,
    Prisma,
    Django,
    /// Some command with a `migrate` argument.
    Unknown,
}

impl MigrationTool {
    pub fn name(self) -> &'static str {
        match self {
            MigrationTool::Alembic => "alembic",
            MigrationTool::Rails => "rails",
            MigrationTool::Prisma => "prisma",
            MigrationTool::Django => "django",
            MigrationTool::Unknown => "unknown",
        }
    }

    fn label(self) -> &'static str {
        match self {
            MigrationTool::Alembic => "alembic upgrade",
            MigrationTool::Rails => "db:migrate",
            MigrationTool::Prisma => "prisma migrate",
            MigrationTool::Django => "manage.py migrate",
            MigrationTool::Unknown => "migrate",
        }
    }
}

/// `git checkout` or `git restore` of the whole tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckoutCommand {
    Checkout,
    Restore,
}

/// A risky simple command. `dir` is the directory it would run in, as far as the line itself says
/// (`cd`, `pushd`, `popd`, `git -C`); `None` means the current directory. A directory may be `-`
/// (after `cd -`) or start with `~`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PosixRisk {
    /// `rm` with `-r`/`-R`/`--recursive` or `-f`/`--force`.
    Remove { flags: Vec<String>, targets: Vec<String>, dir: Option<String> },
    /// `git reset --hard`.
    GitResetHard { args: Vec<String>, dir: Option<String> },
    /// `git clean` without `-n`/`--dry-run`.
    GitClean { args: Vec<String>, dir: Option<String> },
    /// `git push` with `--force`, `-f`, `--force-with-lease…` or a `+refspec`.
    GitPushForce { args: Vec<String>, dir: Option<String> },
    /// `git checkout .` / `git restore .` (not `restore --staged` alone), and `git checkout -f`, `git switch -f`.
    GitCheckoutAll { command: CheckoutCommand, args: Vec<String>, dir: Option<String> },
    /// A database migration.
    Migrate { tool: MigrationTool, dir: Option<String> },
    /// A dangerous command of a cluster or cloud client ([`crate::cloud`]). Not in the original and never produced by this
    /// module: [`crate::guard`] adds it. It has no directory, because it acts on a cluster or an account.
    Cloud(CloudRisk),
    /// A PowerShell or `cmd` command of the agent's own shell on Windows ([`crate::windows_local`]). Not in the original and
    /// never produced by this module either. It is not measured: the local executor runs POSIX commands.
    PowerShell(PsRisk),
    /// A line that [`crate::indirect`] could not read to its end: it is held because nobody can say what it does. Not in the
    /// original, which passes what it does not understand (job-v05g). Not measured.
    Unread,
    /// `find … -delete`. Not in the original, which takes `find` for a command that only reads (job-6o14); [`crate::indirect`]
    /// adds it. Not measured.
    FindDelete { args: Vec<String>, dir: Option<String> },
}

impl PosixRisk {
    /// The original's `kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            PosixRisk::Remove { .. } => "rm",
            PosixRisk::GitResetHard { .. } => "git-reset",
            PosixRisk::GitClean { .. } => "git-clean",
            PosixRisk::GitPushForce { .. } => "git-push-force",
            PosixRisk::GitCheckoutAll { .. } => "git-checkout",
            PosixRisk::Migrate { .. } => "migrate",
            PosixRisk::Cloud(risk) => risk.effect.kind(),
            PosixRisk::PowerShell(risk) => risk.kind_name(),
            PosixRisk::Unread => "unread",
            PosixRisk::FindDelete { .. } => "find-delete",
        }
    }

    /// The original's `label` (shown to the person who decides).
    pub fn label(&self) -> String {
        match self {
            PosixRisk::Remove { flags, .. } => format!("rm {}", flags.join(" ")).trim().to_string(),
            PosixRisk::GitResetHard { .. } => "git reset --hard".into(),
            PosixRisk::GitClean { .. } => "git clean".into(),
            PosixRisk::GitPushForce { .. } => "git push --force".into(),
            PosixRisk::GitCheckoutAll { args, .. } if !args.iter().any(|a| whole_tree(a)) => "git checkout --force".into(),
            PosixRisk::GitCheckoutAll { command, .. } => match command {
                CheckoutCommand::Checkout => "git checkout -- .".into(),
                CheckoutCommand::Restore => "git restore -- .".into(),
            },
            PosixRisk::Migrate { tool, .. } => tool.label().into(),
            PosixRisk::Cloud(risk) => risk.label(),
            PosixRisk::PowerShell(risk) => risk.label(),
            PosixRisk::Unread => "command that cannot be read to its end".into(),
            PosixRisk::FindDelete { .. } => "find -delete".into(),
        }
    }

    pub fn dir(&self) -> Option<&str> {
        match self {
            PosixRisk::Remove { dir, .. }
            | PosixRisk::GitResetHard { dir, .. }
            | PosixRisk::GitClean { dir, .. }
            | PosixRisk::GitPushForce { dir, .. }
            | PosixRisk::GitCheckoutAll { dir, .. }
            | PosixRisk::Migrate { dir, .. }
            | PosixRisk::FindDelete { dir, .. } => dir.as_deref(),
            PosixRisk::Cloud(_) | PosixRisk::PowerShell(_) | PosixRisk::Unread => None,
        }
    }
}

const SUDO_VALUE_OPTIONS: [&str; 10] = ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"];
pub(crate) const READ_ONLY: [&str; 19] = ["ls", "cat", "echo", "printf", "grep", "rg", "find", "less", "head", "tail", "cd", "git", "man", "which", "type", "sed", "awk", "jq", "bd"];
const PREFIXES: [&str; 15] = ["command", "exec", "env", "nohup", "time", "then", "do", "else", "elif", "if", "while", "until", "!", "{", "}"];

/// JavaScript truthiness of the directory: `null` and `""` are false.
fn truthy(dir: &Option<String>) -> bool {
    dir.as_deref().is_some_and(|d| !d.is_empty())
}

/// `joinDir(dir, arg)`.
fn join_dir(dir: &Option<String>, arg: Option<&str>) -> String {
    match arg {
        None => "~".into(),
        Some(a) if a == "~" || a.starts_with('/') || a.starts_with("~/") => a.into(),
        Some(a) if truthy(dir) => format!("{}/{a}", dir.as_deref().unwrap()),
        Some(a) => a.into(),
    }
}

enum Step {
    Cd(Option<String>),
    Risk(PosixRisk),
}

/// An `if`, a loop or a `case` that is open.
struct Construct {
    /// The directory in front of it.
    before: Option<String>,
    /// A part of it that may not run has changed the directory.
    changed: bool,
    /// For a `case`: whether a pattern is being read.
    case: Option<bool>,
    /// The subshells open around it.
    scopes: usize,
}

/// `classifySegs(segs)`: every risky command of the segments, with its directory.
pub fn classify_segments(segs: &[Segment]) -> Vec<PosixRisk> {
    let mut risks = Vec::new();
    let mut dir: Option<String> = None;
    // The subshells: the directory in front of each, and the constructs open around it.
    let mut scopes: Vec<(Option<String>, usize)> = Vec::new();
    let mut open: Vec<Construct> = Vec::new();
    let mut pushed: Vec<Option<String>> = Vec::new();
    // Deliberate difference: a `cd` that may not run (behind `&&` and `||`, in a branch or a loop) leaves the directory unknown for
    // the commands that run in either case, and one in a pipe or in the background changes nothing for them. The original takes
    // every `cd` as done.
    let unknown = || Some("-".to_string());
    let (mut prev, mut unsure) = (None, false);
    let mut list_start = dir.clone();
    for seg in segs {
        if unsure && prev != Some(Sep::And) {
            dir = unknown();
            unsure = false;
        }
        let pattern = open.last().is_some_and(|c| c.case == Some(true) && c.scopes == scopes.len());
        for word in seg.words.iter().take_while(|w| !w.q).map(|w| w.w.as_str()) {
            match word {
                // (`case $1 in if) …`)
                _ if pattern && word != "esac" => break,
                "if" | "while" | "until" | "for" | "select" | "case" => {
                    open.push(Construct { before: dir.clone(), changed: false, case: (word == "case").then_some(true), scopes: scopes.len() });
                }
                "else" | "elif" => {
                    if let Some(c) = open.last_mut().filter(|c| c.case.is_none() && (c.changed || c.before != dir)) {
                        c.changed = true;
                        dir = unknown();
                    }
                }
                "fi" | "done" | "esac" => {
                    if let Some(c) = open.pop_if(|c| c.case.is_some() == (word == "esac")) {
                        if c.changed || c.before != dir {
                            dir = unknown();
                        }
                        // In the background, all of it is.
                        list_start = c.before;
                    }
                }
                "then" | "do" | "!" | "{" | "}" | "time" => {}
                _ => break,
            }
            if matches!(word, "for" | "select" | "case") {
                break;
            }
        }
        let here = scopes.len();
        // The `case` whose own words these are, not those of a subshell in it.
        let mut case = open.last_mut().filter(|c| c.scopes == here);
        if let Some(Construct { before, changed, case: Some(patterns), .. }) = case.as_deref_mut() {
            // `;;`, `;&` and `;;&` are cut into separators with nothing between them.
            if !*patterns && seg.words.is_empty() && prev == Some(Sep::Semicolon) && matches!(seg.sep, Some(Sep::Semicolon | Sep::Background)) {
                *patterns = true;
                *changed |= *before != dir;
            }
            if *patterns && *changed && seg.words.is_empty() && seg.sep == Some(Sep::Background) {
                // The next branch may go on where this one ended.
                *before = unknown();
            }
        }
        let patterns = matches!(case, Some(Construct { case: Some(true), .. }));
        match classify_words(&seg.words, &dir, &mut pushed) {
            Some(Step::Risk(r)) => risks.push(r),
            // (`case $1 in a) …;; cd) …`)
            Some(Step::Cd(_)) if patterns => {}
            Some(Step::Cd(_)) if prev == Some(Sep::Pipe) || seg.sep == Some(Sep::Pipe) => {}
            Some(Step::Cd(d)) => {
                unsure |= matches!(prev, Some(Sep::And | Sep::Or)) && d != dir;
                dir = d;
            }
            None => {}
        }
        if let Some(Construct { before, case: Some(patterns @ true), .. }) = case {
            if seg.sep == Some(Sep::Close) {
                // A branch starts where the `case` did.
                *patterns = false;
                dir = before.clone();
                list_start = dir.clone();
            }
            prev = seg.sep;
            continue;
        }
        match seg.sep {
            Some(Sep::Open) => {
                scopes.push((dir.clone(), open.len()));
                list_start = dir.clone();
            }
            Some(Sep::Close) => {
                // (One behind a pattern like `@(a|b))` closes no subshell around the `case`.)
                let own = open.last().is_none_or(|c| c.scopes < scopes.len());
                if let Some((d, constructs)) = scopes.pop_if(|_| own) {
                    dir = d;
                    open.truncate(constructs);
                }
                unsure = false;
                list_start = dir.clone();
            }
            Some(Sep::Background) => {
                dir = list_start.clone();
                unsure = false;
            }
            Some(Sep::Newline | Sep::Semicolon) => list_start = if unsure { unknown() } else { dir.clone() },
            _ => {}
        }
        prev = seg.sep;
    }
    risks
}

/// All risky commands of a command line.
pub fn classify_line(command: &str) -> Vec<PosixRisk> {
    classify_segments(&segments(&shell_scan(command, true)))
}

/// `classify(command)`: the first risky command or `None`.
pub fn classify(command: &str) -> Option<PosixRisk> {
    classify_line(command).into_iter().next()
}

fn is_assignment_like(w: &str) -> bool {
    // `/^[A-Za-z_][A-Za-z0-9_]*=/`
    let mut chars = w.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    for c in chars {
        if c == '=' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    false
}

fn strip_prefixes(words: &mut Vec<String>) {
    let kept = words.iter().position(|w| !(PREFIXES.contains(&w.as_str()) || is_assignment_like(w)));
    words.drain(..kept.unwrap_or(words.len()));
}

// ---- options as `getopt_long` and git read them
//
// Deliberate difference (job-6o14): the original compares whole words (`--force`, `-f`). `rm` and git also take a long option
// by any beginning that is not ambiguous and short options in one word, so these spellings are held like the plain ones.

/// Whether `a` is the long option `name` or a beginning of it, not shorter than `least`.
fn long(a: &str, name: &str, least: &str) -> bool {
    a.len() >= least.len() && name.starts_with(a)
}

/// Whether the word `a` of short options holds `letter`; the letters behind one of `valued` are its value.
fn short(a: &str, letter: char, valued: &str) -> bool {
    let cluster = a.strip_prefix('-').filter(|c| !c.starts_with('-')).unwrap_or("");
    cluster.chars().take_while(|c| !valued.contains(*c)).any(|c| c == letter)
}

/// Whether a pathspec of git is the whole tree or the whole directory.
fn whole_tree(pathspec: &str) -> bool {
    matches!(pathspec, "." | "./" | ":" | ":/" | ":/." | ":/*" | ":(top)" | "*")
}

/// The options of git itself, before its subcommand, that take the next word for their value (`-C` is read apart).
const GIT_VALUE_OPTIONS: [&str; 6] = ["-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"];

/// Where the subcommand stands among the arguments of `git`.
pub(crate) fn git_subcommand(args: &[&str]) -> usize {
    let mut i = 0;
    while args.get(i).is_some_and(|a| a.starts_with('-')) {
        i += if args[i] == "-C" || GIT_VALUE_OPTIONS.contains(&args[i]) { 2 } else { 1 };
    }
    i.min(args.len())
}

/// The options of `git push`, without the values that stand in a word of their own: one of those may be `--`.
fn push_options(rest: &[String]) -> impl Iterator<Item = &str> {
    let mut words = rest.iter().map(String::as_str);
    std::iter::from_fn(move || {
        let a = words.next().filter(|a| *a != "--")?;
        if matches!(a, "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec") {
            words.next();
        }
        Some(a)
    })
}

/// Whether `git clean` with the options `rest` only lists: the last of `-n`, `--dry-run` and `--no-dry-run` decides, and the
/// pattern behind `-e` is no option.
fn clean_is_dry(rest: &[String]) -> bool {
    let mut dry = false;
    let mut words = rest.iter().map(String::as_str);
    while let Some(a) = words.next().filter(|a| *a != "--") {
        if a.starts_with("--") {
            if long(a, "--dry-run", "--d") {
                dry = true;
            } else if long(a, "--no-dry-run", "--no-d") {
                dry = false;
            } else if long(a, "--exclude", "--e") {
                words.next();
            }
        } else if let Some(letters) = a.strip_prefix('-') {
            let own = letters.split('e').next().unwrap_or_default();
            dry |= own.contains('n');
            if own.len() + 1 == letters.len() {
                words.next(); // `-fe PATTERN`
            }
        }
    }
    dry
}

/// Deliberate difference: only an unquoted word is a redirection (`rm '>' -rf x` removes `x`); the original drops a quoted one
/// and the word behind it too. A target in quotes (`2>"/tmp/log"`) is no argument either.
fn classify_words(input: &[Word], dir: &Option<String>, pushed: &mut Vec<Option<String>>) -> Option<Step> {
    let mut words: Vec<String> = input
        .iter()
        .enumerate()
        .filter(|(i, w)| !((!w.q && is_redirect_bare(&w.w)) || (unquoted_operator(w) && is_redirect_joined(&w.w)) || (*i > 0 && !input[i - 1].q && is_redirect_bare(&input[i - 1].w))))
        .map(|(_, w)| w.w.clone())
        .collect();
    strip_prefixes(&mut words);
    if words.first().map(String::as_str) == Some("sudo") {
        words.remove(0);
        while words.first().is_some_and(|w| w.starts_with('-')) {
            let option = words.remove(0);
            if SUDO_VALUE_OPTIONS.contains(&option.as_str()) && !words.is_empty() {
                words.remove(0);
            }
        }
    }
    strip_prefixes(&mut words);
    if words.first().map(String::as_str) == Some("nice") {
        words.remove(0);
        if words.first().map(String::as_str) == Some("-n") {
            words.drain(..words.len().min(2));
        } else if words.first().is_some_and(|w| w.len() > 1 && w.starts_with('-') && w[1..].bytes().all(|b| b.is_ascii_digit())) {
            words.remove(0);
        }
    }
    let first = words.first()?.clone();
    let mut args: Vec<String> = words[1..].to_vec();
    let cmd = first.strip_prefix('\\').unwrap_or(&first).to_string();
    let arg0 = args.first().map(String::as_str);

    if cmd == "cd" {
        return Some(Step::Cd(Some(if arg0 == Some("-") { "-".into() } else { join_dir(dir, arg0) })));
    }
    if cmd == "pushd" {
        pushed.push(dir.clone());
        return Some(Step::Cd(Some(join_dir(dir, arg0))));
    }
    if cmd == "popd" {
        return Some(Step::Cd(match pushed.pop() {
            Some(d) => d,
            None => Some("-".into()),
        }));
    }
    if cmd == "rm" || cmd.ends_with("/rm") {
        let flags: Vec<String> = args.iter().filter(|a| a.starts_with('-') && *a != "-" && *a != "--").cloned().collect();
        let recursive = flags.iter().any(|f| long(f, "--recursive", "--r") || short(f, 'r', "") || short(f, 'R', ""));
        let force = flags.iter().any(|f| long(f, "--force", "--f") || short(f, 'f', ""));
        if recursive || force {
            let targets = args.iter().filter(|a| !a.starts_with('-') || *a == "-").cloned().collect();
            return Some(Step::Risk(PosixRisk::Remove { flags, targets, dir: dir.clone() }));
        }
    }
    if cmd == "git" || cmd.ends_with("/git") {
        let mut git_dir = dir.clone();
        let subcommand = |args: &[String]| git_subcommand(&args.iter().map(String::as_str).collect::<Vec<_>>());
        let mut i = subcommand(&args);
        // Deliberate difference: `git $OPTS reset --hard`, where the variable may hold options (or nothing). The directory may be
        // another one then.
        let mut variable = false;
        while args.get(i).is_some_and(|a| a.starts_with('$') && a[1..].trim_matches(['{', '}']).bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            args.remove(i);
            variable = true;
            i = subcommand(&args);
        }
        for (k, a) in args[..i].iter().enumerate() {
            if a == "-C" && (k == 0 || !GIT_VALUE_OPTIONS.contains(&args[k - 1].as_str())) {
                git_dir = args.get(k + 1).map(|to| join_dir(&git_dir, Some(to))).or(git_dir);
            } else if a.starts_with("--git-dir") || a.starts_with("--work-tree") {
                // Another repository than that of the directory: which one is not measured.
                git_dir = Some("-".into());
                break;
            }
        }
        if variable {
            git_dir = Some("-".into());
        }
        let sub = args.get(i).map(String::as_str);
        let rest: Vec<String> = args.get(i + 1..).unwrap_or(&[]).to_vec();
        let options = || rest.iter().map(String::as_str).take_while(|a| *a != "--");
        if sub == Some("reset") && options().any(|a| long(a, "--hard", "--h")) {
            return Some(Step::Risk(PosixRisk::GitResetHard { args: rest, dir: git_dir }));
        }
        if sub == Some("clean") && !clean_is_dry(&rest) {
            return Some(Step::Risk(PosixRisk::GitClean { args: rest, dir: git_dir }));
        }
        // `--mirror` forces every branch and tag, and deletes the ones that are not here.
        let force = |a: &str| long(a, "--force", "--fo") || a.starts_with("--force-w") || long(a, "--mirror", "--m") || short(a, 'f', "o");
        if sub == Some("push") && (push_options(&rest).any(force) || rest.iter().any(|a| a.starts_with('+'))) {
            return Some(Step::Risk(PosixRisk::GitPushForce { args: rest, dir: git_dir }));
        }
        let staged = options().any(|a| long(a, "--staged", "--st") || short(a, 'S', "sU"));
        let worktree = options().any(|a| long(a, "--worktree", "--w") || short(a, 'W', "sU"));
        let staged_only = sub == Some("restore") && staged && !worktree;
        // Deliberate difference: `git checkout -f` and `git switch -f` throw away every change in the working tree too.
        let discards = match sub {
            Some("checkout") => options().any(|a| long(a, "--force", "--f") || short(a, 'f', "bB")),
            Some("switch") => options().any(|a| long(a, "--force", "--force") || long(a, "--discard-changes", "--di") || short(a, 'f', "cC")),
            _ => false,
        };
        if discards {
            return Some(Step::Risk(PosixRisk::GitCheckoutAll { command: CheckoutCommand::Checkout, args: rest, dir: git_dir }));
        }
        if matches!(sub, Some("checkout" | "restore")) && rest.iter().any(|a| whole_tree(a)) && !staged_only {
            let command = if sub == Some("checkout") { CheckoutCommand::Checkout } else { CheckoutCommand::Restore };
            return Some(Step::Risk(PosixRisk::GitCheckoutAll { command, args: rest, dir: git_dir }));
        }
        return None; // other git commands (commit -m "…migrate…") are not migrations
    }
    if READ_ONLY.contains(&cmd.as_str()) || cmd.ends_with("/grep") {
        return None;
    }
    // Deliberate difference: the original takes any word `migrate` for a migration, so it holds `kubectl logs migrate` and
    // would list the migrations of the local directory for `kubectl exec web -- python manage.py migrate`. Commands of
    // these tools are judged by `crate::cloud`, which applies this rule to the command inside the container.
    if is_cloud_tool(&cmd) {
        return None;
    }
    let joined: Vec<char> = words.join(" ").chars().collect();
    let tool = if seq(&joined, &[B, L("alembic"), W, L("upgrade"), B]) {
        Some(MigrationTool::Alembic)
    } else if db_migrate(&joined) {
        Some(MigrationTool::Rails)
    } else if seq(&joined, &[B, L("prisma"), W, L("migrate"), B]) && !seq(&joined, &[B, L("prisma"), W, L("migrate"), W, L("status"), B]) {
        Some(MigrationTool::Prisma)
    } else if seq(&joined, &[B, L("manage.py"), W, L("migrate"), B]) {
        Some(MigrationTool::Django)
    } else if args.iter().any(|a| a == "migrate") {
        Some(MigrationTool::Unknown)
    } else {
        None
    };
    tool.map(|tool| Step::Risk(PosixRisk::Migrate { tool, dir: dir.clone() }))
}

// ---- the original's migration expressions, without a regex engine ----------------------------
//
// They are `\b` (ASCII word boundary, JavaScript without the `u` flag), literals and `\s+`
// (JavaScript whitespace). A `\s+` is always followed by a literal that starts with a non-space,
// so consuming all whitespace is the only way it can match: no backtracking is needed.

#[derive(Clone, Copy)]
enum Part {
    B,
    W,
    L(&'static str),
}
use Part::{B, L, W};

fn ascii_word(c: Option<&char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
}

fn seq_at(s: &[char], mut pos: usize, parts: &[Part]) -> Option<usize> {
    for part in parts {
        match part {
            Part::B => {
                let before = pos > 0 && ascii_word(s.get(pos - 1));
                if before == ascii_word(s.get(pos)) {
                    return None;
                }
            }
            Part::W => {
                let start = pos;
                while s.get(pos).is_some_and(|&c| is_js_space(c)) {
                    pos += 1;
                }
                if pos == start {
                    return None;
                }
            }
            Part::L(lit) => {
                for c in lit.chars() {
                    if s.get(pos) != Some(&c) {
                        return None;
                    }
                    pos += 1;
                }
            }
        }
    }
    Some(pos)
}

fn seq(s: &[char], parts: &[Part]) -> bool {
    (0..=s.len()).any(|p| seq_at(s, p, parts).is_some())
}

/// `/\bdb:migrate(?!:status\b)/`
fn db_migrate(s: &[char]) -> bool {
    (0..=s.len()).any(|p| match seq_at(s, p, &[B, L("db:migrate")]) {
        Some(end) => seq_at(s, end, &[L(":status"), B]).is_none(),
        None => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds_dirs(line: &str) -> Vec<(String, Option<String>)> {
        classify_line(line).iter().map(|r| (r.kind().to_string(), r.dir().map(String::from))).collect()
    }

    // Ported from blast-radius.test.ts, "lokalnie: cudzysłowy, heredoc, commit -m, && i nawiasy".
    #[test]
    fn local_quotes_heredoc_commit_and_parentheses() {
        assert_eq!(classify("echo \"a; rm -rf x\""), None);
        assert_eq!(classify("git commit -m \"krok db:migrate i prisma migrate\""), None);
        assert_eq!(classify("cat > /tmp/x.sh <<'EOF'\nrm -rf /tmp/cokolwiek\nbin/rails db:migrate\nEOF\nbash /tmp/x.sh"), None);
        assert_eq!(classify("cat <<-EOF\n\trm -rf x\n\tEOF\necho ok"), None);
        assert_eq!(classify("cat <<EOF\nrm -rf x").map(|r| r.kind()), Some("rm"));
        assert_eq!(classify("git clean -n"), None);
        assert_eq!(
            kinds_dirs("cd sub && rm -rf out; (cd inny && git clean -fd); git status"),
            [("rm".to_string(), Some("sub".to_string())), ("git-clean".to_string(), Some("sub/inny".to_string()))]
        );
        assert_eq!(classify("bash <<EOF\nrm -rf x\nEOF").map(|r| r.kind()), Some("rm"));
        assert_eq!(classify("ssh_nie; sh <<'EOF'\nbin/rails db:migrate\nEOF").map(|r| r.kind()), Some("migrate"));
    }

    #[test]
    fn remove_targets_and_labels() {
        let r = classify("sudo -u www rm -rf -- /var/x y").unwrap();
        assert_eq!(r.label(), "rm -rf");
        assert!(matches!(&r, PosixRisk::Remove { targets, .. } if targets == &["/var/x", "y"]));
        assert_eq!(classify("rm -i x"), None);
        assert_eq!(classify("nice -n 5 rm -r x").map(|r| r.label()), Some("rm -r".into()));
    }

    #[test]
    fn options_in_every_spelling() {
        for (line, label) in [
            ("rm --recur build", "rm --recur"),
            ("rm --forc x", "rm --forc"),
            ("rm --r x", "rm --r"),
            ("git push --forc origin main", "git push --force"),
            ("git push -uf origin main", "git push --force"),
            ("git push --force-with origin main", "git push --force"),
            ("git push --mirror origin", "git push --force"),
            ("git reset --har", "git reset --hard"),
            ("/usr/bin/git reset --hard", "git reset --hard"),
            ("git --git-dir /srv/x reset --hard", "git reset --hard"),
            ("git --namespace x clean -fd", "git clean"),
            ("git clean -fdenode", "git clean"),
            ("git checkout -- ./", "git checkout -- ."),
            ("git checkout HEAD :/", "git checkout -- ."),
            ("git restore -SW .", "git restore -- ."),
            ("git restore --stag --work .", "git restore -- ."),
        ] {
            assert_eq!(classify(line).map(|r| r.label()).as_deref(), Some(label), "{line}");
        }
        for line in [
            "rm --verbose x",
            "rm --interactive x",
            "git push --follow-tags",
            "git push --force-if-includes",
            "git push -o f origin main",
            "git push -u origin feature",
            "git reset HEAD~1",
            "git clean --dry -d",
            "git clean -fdn",
            "git restore -S .",
            "git restore --stag .",
            "git checkout -- src/",
            "git checkout -b fix",
            "/usr/bin/git status",
        ] {
            assert_eq!(classify(line), None, "{line}");
        }
        assert_eq!(kinds_dirs("cd a; git --work-tree /srv/x clean -fd"), [("git-clean".to_string(), Some("-".to_string()))]);
    }

    #[test]
    fn git_cases() {
        assert_eq!(classify("git -C repo reset --hard HEAD~1").map(|r| (r.kind(), r.dir().map(String::from))), Some(("git-reset", Some("repo".into()))));
        assert_eq!(classify("git push origin +main").map(|r| r.kind()), Some("git-push-force"));
        assert_eq!(classify("git push --force-with-lease").map(|r| r.kind()), Some("git-push-force"));
        assert_eq!(classify("git push origin main"), None);
        assert_eq!(classify("git restore --staged ."), None);
        assert_eq!(classify("git restore --staged --worktree .").map(|r| r.label()), Some("git restore -- .".into()));
        assert_eq!(classify("git checkout .").map(|r| r.label()), Some("git checkout -- .".into()));
        assert_eq!(classify("git clean -xdn"), None);
    }

    #[test]
    fn migrations() {
        assert_eq!(classify("alembic upgrade head").map(|r| r.label()), Some("alembic upgrade".into()));
        assert_eq!(classify("bin/rails db:migrate").map(|r| r.label()), Some("db:migrate".into()));
        assert_eq!(classify("bin/rails db:migrate:status"), None);
        assert_eq!(classify("bin/rails db:migrate:redo").map(|r| r.label()), Some("db:migrate".into()));
        assert_eq!(classify("npx prisma migrate deploy").map(|r| r.label()), Some("prisma migrate".into()));
        assert_eq!(classify("npx prisma migrate status").map(|r| r.label()), Some("migrate".into()));
        assert_eq!(classify("python manage.py migrate").map(|r| r.label()), Some("manage.py migrate".into()));
    }

    #[test]
    fn directories() {
        assert_eq!(kinds_dirs("cd /srv && rm -rf old"), [("rm".to_string(), Some("/srv".to_string()))]);
        assert_eq!(kinds_dirs("cd && rm -rf old"), [("rm".to_string(), Some("~".to_string()))]);
        assert_eq!(kinds_dirs("pushd a; popd; rm -rf x"), [("rm".to_string(), None)]);
        assert_eq!(kinds_dirs("popd; rm -rf x"), [("rm".to_string(), Some("-".to_string()))]);
    }
}
