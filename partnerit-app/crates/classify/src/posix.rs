//! Classifier of POSIX command lines: which simple commands are risky and in which directory they
//! would run. Port of `classifySegs`, `classify`, `classifyWords` and `joinDir` of blast-radius
//! (`blast-radius.mjs:718-857`). The gate uses the typed result to choose a read-only measurement.

use crate::cloud::{is_cloud_tool, CloudRisk};
use crate::powershell::PsRisk;
use crate::shell::{is_js_space, is_redirect_bare, is_redirect_joined, segments, shell_scan, Segment, Sep};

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
    /// `git checkout .` / `git restore .` (not `restore --staged` alone).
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
        }
    }

    /// The original's `label` (shown to the person who decides).
    pub fn label(&self) -> String {
        match self {
            PosixRisk::Remove { flags, .. } => format!("rm {}", flags.join(" ")).trim().to_string(),
            PosixRisk::GitResetHard { .. } => "git reset --hard".into(),
            PosixRisk::GitClean { .. } => "git clean".into(),
            PosixRisk::GitPushForce { .. } => "git push --force".into(),
            PosixRisk::GitCheckoutAll { command, .. } => match command {
                CheckoutCommand::Checkout => "git checkout -- .".into(),
                CheckoutCommand::Restore => "git restore -- .".into(),
            },
            PosixRisk::Migrate { tool, .. } => tool.label().into(),
            PosixRisk::Cloud(risk) => risk.label(),
            PosixRisk::PowerShell(risk) => risk.label(),
            PosixRisk::Unread => "command nested too deep to read".into(),
        }
    }

    pub fn dir(&self) -> Option<&str> {
        match self {
            PosixRisk::Remove { dir, .. }
            | PosixRisk::GitResetHard { dir, .. }
            | PosixRisk::GitClean { dir, .. }
            | PosixRisk::GitPushForce { dir, .. }
            | PosixRisk::GitCheckoutAll { dir, .. }
            | PosixRisk::Migrate { dir, .. } => dir.as_deref(),
            PosixRisk::Cloud(_) | PosixRisk::PowerShell(_) | PosixRisk::Unread => None,
        }
    }
}

const SUDO_VALUE_OPTIONS: [&str; 10] = ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"];
const READ_ONLY: [&str; 19] = ["ls", "cat", "echo", "printf", "grep", "rg", "find", "less", "head", "tail", "cd", "git", "man", "which", "type", "sed", "awk", "jq", "bd"];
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

/// `classifySegs(segs)`: every risky command of the segments, with its directory.
pub fn classify_segments(segs: &[Segment]) -> Vec<PosixRisk> {
    let mut risks = Vec::new();
    let mut dir: Option<String> = None;
    let mut scopes: Vec<Option<String>> = Vec::new();
    let mut pushed: Vec<Option<String>> = Vec::new();
    for seg in segs {
        let words: Vec<&str> = seg.words.iter().map(|w| w.w.as_str()).collect();
        match classify_words(&words, &dir, &mut pushed) {
            Some(Step::Risk(r)) => risks.push(r),
            Some(Step::Cd(d)) => dir = d,
            None => {}
        }
        if seg.sep == Some(Sep::Open) {
            scopes.push(dir.clone());
        } else if seg.sep == Some(Sep::Close) {
            if let Some(d) = scopes.pop() {
                dir = d;
            }
        }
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
    while words.first().is_some_and(|w| PREFIXES.contains(&w.as_str()) || is_assignment_like(w)) {
        words.remove(0);
    }
}

fn classify_words(input: &[&str], dir: &Option<String>, pushed: &mut Vec<Option<String>>) -> Option<Step> {
    let mut words: Vec<String> = input
        .iter()
        .enumerate()
        .filter(|(i, w)| !(is_redirect_bare(w) || is_redirect_joined(w) || (*i > 0 && is_redirect_bare(input[i - 1]))))
        .map(|(_, w)| w.to_string())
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
    let args: Vec<String> = words[1..].to_vec();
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
        let short = |f: &str| f.len() > 1 && f.starts_with('-') && !f[1..].starts_with('-');
        let recursive = flags.iter().any(|f| f == "--recursive" || (short(f) && (f.contains('r') || f.contains('R'))));
        let force = flags.iter().any(|f| f == "--force" || (short(f) && f.contains('f')));
        if recursive || force {
            let targets = args.iter().filter(|a| !a.starts_with('-') || *a == "-").cloned().collect();
            return Some(Step::Risk(PosixRisk::Remove { flags, targets, dir: dir.clone() }));
        }
    }
    if cmd == "git" {
        let mut git_dir = dir.clone();
        let mut i = 0;
        while i < args.len() && args[i].starts_with('-') {
            if args[i] == "-C" && i + 1 < args.len() {
                git_dir = Some(join_dir(&git_dir, Some(&args[i + 1])));
                i += 2;
            } else if args[i] == "-c" && i + 1 < args.len() {
                i += 2;
            } else {
                i += 1;
            }
        }
        let sub = args.get(i).map(String::as_str);
        let rest: Vec<String> = args.get(i + 1..).unwrap_or(&[]).to_vec();
        let has = |x: &str| rest.iter().any(|a| a == x);
        if sub == Some("reset") && has("--hard") {
            return Some(Step::Risk(PosixRisk::GitResetHard { args: rest, dir: git_dir }));
        }
        let short_letters = |a: &str| a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_alphabetic());
        if sub == Some("clean") && !rest.iter().any(|a| a == "-n" || a == "--dry-run" || (short_letters(a) && a.contains('n'))) {
            return Some(Step::Risk(PosixRisk::GitClean { args: rest, dir: git_dir }));
        }
        if sub == Some("push") && rest.iter().any(|a| a == "--force" || a == "-f" || a.starts_with("--force-with-lease") || a.starts_with('+')) {
            return Some(Step::Risk(PosixRisk::GitPushForce { args: rest, dir: git_dir }));
        }
        let staged_only = sub == Some("restore") && has("--staged") && !has("--worktree") && !has("-W");
        if matches!(sub, Some("checkout" | "restore")) && has(".") && !staged_only {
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
