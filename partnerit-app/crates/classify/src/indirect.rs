//! Risks of [`crate::posix`] in commands that another command carries: `sh -c 'rm -rf x'`, `xargs rm -rf`,
//! `timeout 60 rm -rf x`, `find … -exec rm -rf {} +`, `eval`, `"$(…)"` (job-jg3u).
//!
//! Deliberate difference: blast-radius reads only the command word of each simple command and lists `bash -c`, `eval`
//! and `xargs rm` among its limits. An agent writes these forms in ordinary work, so here they are held like the plain
//! command. The ported classifier stays as it was; [`crate::guard`] adds what this module finds. The scanner is the one
//! of the local hook ([`crate::detect`]).
//!
//! What the text does not tell is marked, so that the gate does not measure the wrong thing and report "nothing would
//! be removed": a directory changed somewhere in the line gives the directory `-` (unknown), and paths that `xargs` or
//! `find` put in give the target [`PLACEHOLDER`].
//!
//! `find … -delete` and an `rm` without `-i` for what `find` found are held as well (job-6o14): they remove without a question as
//! many files as `rm -rf` does. When the command word is not known, only arguments that hardly any other program takes are held
//! ([`judged_by_arguments`]), because the `$CMD` of a script is usually harmless.
//!
//! Limits: script files, text piped into a shell by another command than `echo` and `printf`, an unknown command whose
//! arguments do not tell either, and commands of other programs (`ssh` from inside a session, `docker exec`, `make`); see also
//! `detect/risks.rs`.

use std::cell::RefCell;

use crate::detect::{read_risks, wrapper_options, Dialect, Input};
use crate::posix::{classify_segments, PosixRisk};
use crate::shell::{Segment, Word};

/// The target that stands for paths known only when the command runs.
pub const PLACEHOLDER: &str = "{}";

#[derive(Default)]
struct State {
    /// The line changes its directory somewhere.
    moved: bool,
    /// A program runs its command in another directory (`sudo -D`, `sudo -i`, `env -C`), or below another root (`chroot`): then
    /// an absolute path is another one too.
    elsewhere: bool,
    rooted: bool,
    /// The words of each program that runs a shell as another account: in the text of that shell `~` is another home directory.
    other_account: Vec<Vec<String>>,
    /// The words of the last `xargs` and its replacement text (`-I %`).
    xargs: Option<(Vec<String>, Option<String>)>,
    /// The words of the last `find` or `fd`.
    find: Option<Vec<String>>,
    found: Vec<PosixRisk>,
}

/// The risks in `line` that are not among `direct`, the risks the ported classifier found in it.
///
/// The directory of a direct risk becomes unknown when a program before it changes the directory ([`State::elsewhere`]): the
/// ported classifier drops `sudo` with its options.
pub(crate) fn indirect_risks(line: &str, direct: &mut [PosixRisk]) -> Vec<PosixRisk> {
    let state = RefCell::new(State::default());
    let input: RefCell<Input> = RefCell::default();
    let read = read_risks(line, Dialect::Posix, &input, &|words| {
        let mut state = state.borrow_mut();
        let name = words.first().map(|w| w.rsplit('/').next().unwrap_or(w)).unwrap_or("");
        match name {
            "cd" | "pushd" | "popd" | "su" | "runuser" => state.moved = true,
            "git" if words.contains(&"submodule") && words.contains(&"foreach") => state.moved = true,
            "env" | "sudo" | "doas" | "run0" | "systemd-run" | "unshare" | "nsenter" | "chroot" | "firejail" => {
                let (elsewhere, rooted) = changes_directory(name, &words[1..]);
                state.elsewhere |= elsewhere;
                state.rooted |= rooted;
                state.moved |= elsewhere || rooted;
                other_account(&mut state, name, words);
            }
            "pkexec" => other_account(&mut state, name, words),
            "find" | "fd" | "fdfind" => {
                state.moved |= words.contains(&"-execdir");
                state.find = Some(words.iter().map(|w| w.to_string()).collect());
                if name == "find" && words.contains(&"-delete") {
                    state.found.push(PosixRisk::FindDelete { args: words[1..].iter().map(|w| w.to_string()).collect(), dir: None });
                }
            }
            "xargs" => state.xargs = Some((words.iter().map(|w| w.to_string()).collect(), replacement(words))),
            _ => {}
        }
        let mut risk = match words.first() {
            Some(&"") => judged_by_arguments(&words[1..])?,
            _ => classified(words).or_else(|| removal_of_found(words, &state, input.borrow().shown))?,
        };
        // A push may overwrite and delete.
        let mut more = if matches!(risk, PosixRisk::GitPushForce { .. }) { classified_all(words).into_iter().nth(1) } else { None };
        let label = risk.label();
        if let PosixRisk::Remove { targets, .. } = &mut risk {
            if let Some((carrier, replace)) = &state.xargs {
                match replace {
                    Some(text) => targets.iter_mut().filter(|t| t.contains(text.as_str())).for_each(|t| *t = t.replace(text.as_str(), PLACEHOLDER)),
                    // `xargs rm -rf build`: the paths it reads come after the ones written here.
                    None if carrier.len() > words.len() && carrier.ends_with(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()) => targets.push(PLACEHOLDER.into()),
                    None => {}
                }
            }
        }
        // `git branch --merged | xargs git push origin --delete`
        if let (Some((carrier, None)), Some(PosixRisk::GitPushDelete { args, .. })) = (&state.xargs, if more.is_some() { more.as_mut() } else { Some(&mut risk) }) {
            if carrier.len() > words.len() && carrier.ends_with(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()) {
                args.push(PLACEHOLDER.into());
            }
        }
        // `sudo rm -rf ~/x` is the home directory of the account that runs `sudo`: its shell expands the word.
        let own = |carrier: &Vec<String>| carrier.len() > words.len() && carrier[carrier.len() - words.len()..].iter().eq(words.iter());
        if !state.other_account.is_empty() && in_home(&risk) && !state.other_account.iter().any(own) {
            risk = in_dir(risk, Some("-".into()));
            more = more.map(|r| in_dir(r, Some("-".into())));
        }
        state.found.push(risk);
        state.found.extend(more);
        Some(label)
    });
    let unread = read.unread;
    let State { moved, elsewhere, rooted, found, other_account, .. } = state.into_inner();
    let mut known: Vec<PosixRisk> = direct.iter().cloned().map(|r| in_dir(r, None)).collect();
    let absolute = |risk: &PosixRisk| !rooted && matches!(risk, PosixRisk::Remove { targets, .. } if targets.iter().all(|t| t.starts_with('/')));
    if elsewhere || rooted {
        for risk in direct.iter_mut().filter(|risk| !absolute(risk)) {
            *risk = in_dir(risk.clone(), Some("-".into()));
        }
    }
    // `sudo bash <<EOF`: the ported classifier finds what stands in the heredoc, without the shell that reads it.
    if other_account.iter().any(|words| !words.iter().any(|w| w.starts_with('-') && !w.starts_with("--") && w.ends_with('c'))) {
        for risk in direct.iter_mut().filter(|risk| in_home(risk)) {
            *risk = in_dir(risk.clone(), Some("-".into()));
        }
    }
    let mut out: Vec<PosixRisk> = Vec::new();
    // The scanner also sees the plain commands; each of those answers for one found here, first for the one with the same words.
    // The ported scanner cuts a word at `$(`, so there only the label is the same.
    let mut left = Vec::new();
    for risk in found {
        match known.iter().position(|k| *k == in_dir(risk.clone(), None)) {
            Some(i) => drop(known.remove(i)),
            None => left.push(risk),
        }
    }
    for risk in left {
        if let Some(i) = known.iter().position(|k| has_substitution(&risk) && k.label() == risk.label()) {
            known.remove(i);
            continue;
        }
        let mut risk = risk;
        if let PosixRisk::Remove { targets, .. } = &mut risk {
            if targets.is_empty() {
                targets.push(PLACEHOLDER.into()); // `awk '{system("rm -rf " $1)}'`
            }
        }
        let risk = if moved && !absolute(&risk) { in_dir(risk, Some("-".into())) } else { risk };
        // A command that is read with two values of a variable is one command.
        if !out.contains(&risk) && !direct.contains(&risk) {
            out.push(risk);
        }
    }
    if unread {
        out.push(PosixRisk::Unread);
    }
    out
}

fn other_account(state: &mut State, name: &str, words: &[&str]) {
    let shell = |w: &&str| crate::shell::SHELLS.contains(&w.rsplit('/').next().unwrap_or(w));
    if matches!(name, "sudo" | "doas" | "run0" | "pkexec") && words[1..].iter().any(shell) {
        state.other_account.push(words.iter().map(|w| w.to_string()).collect());
    }
}

/// Whether a path of the risk, or its directory, is in the home directory of the account that runs it.
fn in_home(risk: &PosixRisk) -> bool {
    let home = |path: &str| path == "~" || path.starts_with("~/");
    risk.dir().is_some_and(home) || matches!(risk, PosixRisk::Remove { targets, .. } if targets.iter().any(|t| home(t)))
}

/// Whether the options of a program before its command change the directory, and the root directory.
fn changes_directory(program: &str, args: &[&str]) -> (bool, bool) {
    // The letters of the options that change the directory, and those that change the root.
    let (chdir, root) = match program {
        "sudo" => ("iD", "R"),
        "env" => ("C", ""),
        "run0" => ("D", ""),
        "unshare" => ("w", "R"),
        "nsenter" => ("wW", "mr"),
        "chroot" => return (true, true),
        // A unit of its own starts in the root directory.
        "systemd-run" => return (true, false),
        _ => ("", ""),
    };
    let (letters, names) = wrapper_options(program, args);
    // `getopt_long` also takes the beginning of a name.
    let any = |of: &[&str]| names.iter().any(|name| !name.is_empty() && of.iter().any(|long| long.starts_with(name.as_str())));
    let elsewhere = letters.iter().any(|c| chdir.contains(*c)) || any(&["login", "chdir", "wd", "wdns"]);
    let rooted = letters.iter().any(|c| root.contains(*c)) || any(&["chroot", "root", "mount", "overlay"]);
    (elsewhere, rooted)
}

/// (A redirection is no longer among the words here, so none of them is one: `rm '>' -rf x`.)
fn classified(words: &[&str]) -> Option<PosixRisk> {
    classified_all(words).into_iter().next()
}

fn classified_all(words: &[&str]) -> Vec<PosixRisk> {
    let segment = Segment { words: words.iter().map(|w| Word { w: w.to_string(), q: true, quote_start: Some(0) }).collect(), sep: None };
    classify_segments(&[segment])
}

/// `find … -exec rm {} +`, `find … | xargs rm`, `fd … -x rm`: an `rm` that asks nothing and gets its files from a search.
fn removal_of_found(words: &[&str], state: &State, shown: bool) -> Option<PosixRisk> {
    let find = state.find.as_ref()?;
    // `find … | wc -l; echo old.log | xargs rm`: what this `xargs` gives stands in the line, so it is not from the search.
    let xargs = state.xargs.as_ref().filter(|_| !shown);
    let ends = |carrier: &[String]| carrier.len() > words.len() && carrier[carrier.len() - words.len()..].iter().eq(words.iter());
    let executed = find.iter().any(|w| matches!(w.as_str(), "-exec" | "-execdir")) && words[1..].iter().any(|w| w.contains(PLACEHOLDER));
    // (`xargs -I{} rm {}` writes `{}` too, so there the command has to be the one of the search.)
    let executed = executed && (!shown || find.windows(words.len()).any(|part| part.iter().eq(words.iter())));
    // `… | xargs sh -c 'rm "$@"' _`: in the text of a shell, with what the search gives it.
    let inserted = words[1..].iter().any(|w| w.contains('$') || w.contains(PLACEHOLDER) || xargs.and_then(|(_, r)| r.as_deref()).is_some_and(|r| w.contains(r)));
    let holds = |carrier: &[String]| inserted && carrier.iter().any(|text| text.contains(char::is_whitespace) && words.iter().all(|w| text.contains(w)));
    let searches = find.iter().any(|w| matches!(w.as_str(), "-exec" | "-execdir" | "-x" | "-X" | "--exec" | "--exec-batch"));
    let in_text = (searches && holds(find)) || xargs.is_some_and(|(carrier, _)| holds(carrier));
    let fed = executed || in_text || ends(find) || xargs.is_some_and(|(carrier, _)| ends(carrier));
    // `--interactive=never`, by any beginning of its two parts.
    let never = |w: &str| w.split_once('=').is_some_and(|(_, when)| when.starts_with('n'));
    // The last option decides.
    let asks = words[1..].iter().filter(|w| w.starts_with("--i") || (w.starts_with('-') && !w.starts_with("--") && w.contains(['i', 'I']))).next_back().is_some_and(|w| !w.starts_with("--") || !never(w));
    if !fed || asks || words.first()?.rsplit('/').next() != Some("rm") {
        return None;
    }
    let (flags, mut targets): (Vec<String>, Vec<String>) = words[1..].iter().map(|w| w.to_string()).partition(|w: &String| w.starts_with('-') && w.len() > 1);
    // (`"$1"` and `"$@"` in the text of a shell hold what was found.)
    targets.iter_mut().filter(|t| in_text && t.starts_with('$')).for_each(|t| *t = PLACEHOLDER.into());
    Some(PosixRisk::Remove { flags, targets, dir: None })
}

/// The risk of a command whose command word is not known: what `git` or `rm -rf` would do with these arguments, when hardly
/// anything else takes them.
fn judged_by_arguments(args: &[&str]) -> Option<PosixRisk> {
    let run_as = |name: &str| classified(&[&[name], args].concat());
    // `-dWriteXRefStm` or `-root` is an option of another program: only words of the letters that `rm` and `git clean` know.
    let letters = |a: &str| a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b"rRfvidIxXq".contains(&b));
    let forced = || args.iter().any(|a| a.starts_with("--f") || (letters(a) && a.contains('f')));
    match run_as("git") {
        Some(PosixRisk::GitClean { .. }) if !forced() => {}
        Some(risk) => return Some(risk),
        None => {}
    }
    let recursive = |f: &String| f.starts_with("--r") || (letters(f) && f.contains(['r', 'R']));
    let removal = |risk: &PosixRisk, both: bool| matches!(risk, PosixRisk::Remove { flags, .. } if flags.iter().any(recursive) && (!both || forced()));
    classified(args).filter(|risk| removal(risk, false)).or_else(|| run_as("rm").filter(|risk| removal(risk, true)))
}

/// Whether a word of the risk holds an expansion with a command or braces in it.
fn has_substitution(risk: &PosixRisk) -> bool {
    let words = match risk {
        PosixRisk::Remove { targets, .. } => targets,
        PosixRisk::GitPushForce { args, .. } | PosixRisk::GitPushDelete { args, .. } | PosixRisk::GitClean { args, .. } | PosixRisk::GitResetHard { args, .. } | PosixRisk::GitCheckoutAll { args, .. } => args,
        _ => return false,
    };
    words.iter().any(|w| ["$(", "`", "<(", ">("].iter().any(|s| w.contains(s)))
}

/// The text `xargs` replaces: `-I %`, `-I%`, `-i` and `--replace` (`{}`), `--replace=%`.
fn replacement(words: &[&str]) -> Option<String> {
    let mut i = 1;
    while let Some(w) = words.get(i).filter(|w| w.starts_with('-')) {
        if let Some(text) = w.strip_prefix("-I") {
            return if text.is_empty() { words.get(i + 1).map(|w| w.to_string()) } else { Some(text.into()) };
        }
        if let Some(text) = w.strip_prefix("--replace=").or_else(|| w.strip_prefix("-i")) {
            return Some(if text.is_empty() { PLACEHOLDER.into() } else { text.into() });
        }
        if *w == "--replace" {
            return Some(PLACEHOLDER.into());
        }
        // `-n 1`, `-P 4`, `-d '\n'`: the value is the next word.
        i += if matches!(*w, "-n" | "-P" | "-L" | "-s" | "-d" | "-E" | "-a") { 2 } else { 1 };
    }
    None
}

fn in_dir(mut risk: PosixRisk, to: Option<String>) -> PosixRisk {
    match &mut risk {
        PosixRisk::Remove { dir, .. }
        | PosixRisk::Migrate { dir, .. }
        | PosixRisk::GitPushForce { dir, .. }
        | PosixRisk::GitPushDelete { dir, .. }
        | PosixRisk::GitClean { dir, .. }
        | PosixRisk::GitResetHard { dir, .. }
        | PosixRisk::GitCheckoutAll { dir, .. }
        | PosixRisk::FindDelete { dir, .. } => *dir = to,
        PosixRisk::Cloud(_) | PosixRisk::PowerShell(_) | PosixRisk::Unread => {}
    }
    risk
}

#[cfg(test)]
mod tests {
    use crate::guard::assess_local;
    use crate::posix::{classify_line, PosixRisk};

    /// `label targets @dir` of each risk.
    fn risks(line: &str) -> Vec<String> {
        assess_local(line)
            .iter()
            .map(|r| {
                let targets = if let PosixRisk::Remove { targets, .. } = r { targets.join(" ") } else { String::new() };
                format!("{} {targets}@{}", r.label(), r.dir().unwrap_or(""))
            })
            .collect()
    }

    #[test]
    fn carried_commands_are_held() {
        for (line, want) in [
            ("sh -c 'rm -rf /data'", "rm -rf /data@"),
            ("bash -lc \"rm -rf build\"", "rm -rf build@"),
            ("sudo sh -c 'ls; rm -rf /data'", "rm -rf /data@"),
            ("timeout 60 rm -rf build", "rm -rf build@"),
            ("eval 'rm -rf build'", "rm -rf build@"),
            ("echo \"$(rm -rf build)\"", "rm -rf build@"),
            ("cat <<< \"$(rm -rf build)\"", "rm -rf build@"),
            ("sh -c 'git reset --hard'", "git reset --hard @"),
            ("if true; then sh -c 'rm -rf a'; fi", "rm -rf a@"),
            // Paths that come from elsewhere.
            ("echo x | xargs rm -rf", "rm -rf x@"),
            ("cat list | xargs rm -rf", "rm -rf {}@"),
            ("ls | xargs -0 -n 1 rm -rf build", "rm -rf build {}@"),
            ("ls | xargs -I % rm -rf out/%", "rm -rf out/{}@"),
            ("ls | xargs -I% sh -c 'rm -rf %'", "rm -rf {}@"),
            ("find . -name build -exec rm -rf {} +", "rm -rf {}@"),
            // The directory is not told.
            ("cd /srv && timeout 9 rm -rf x", "rm -rf x@-"),
            ("sh -c 'cd /srv && rm -rf x'", "rm -rf x@-"),
            ("cd /srv && sh -c 'rm -rf /data'", "rm -rf /data@"),
            ("env -C /srv rm -rf x", "rm -rf x@-"),
            ("D='-D /srv'; sudo $D rm -rf x", "rm -rf x@-"),
            // Another account has another home directory (job-59cw).
            ("sudo sh -c 'rm -rf ~/x'", "rm -rf ~/x@-"),
            ("sudo -u www bash -c 'ls && rm -rf /data ~/x'", "rm -rf /data ~/x@-"),
            ("sudo sh -c 'git -C ~/x clean -fd'", "git clean @-"),
            ("sudo bash <<EOF\nrm -rf ~/x\nEOF", "rm -rf ~/x@-"),
            ("sh -c 'rm -rf ~/x'", "rm -rf ~/x@"),
            ("sudo rm -rf ~/x", "rm -rf ~/x@"),
            ("sudo sh -c 'ls'; rm -rf ~/x", "rm -rf ~/x@"),
            // Options of a shell or a wrapper that the line keeps in a variable.
            ("O=-x; bash $O -c 'rm -rf build'", "rm -rf build@"),
            ("O='-x -c'; bash $O 'rm -rf build'", "rm -rf build@"),
            ("O=; bash $O -c 'rm -rf build'", "rm -rf build@"),
            ("O=-n; sudo $O rm -rf build", "rm -rf build@"),
            ("O='-k 5'; timeout $O 60 rm -rf build", "rm -rf build@"),
            // Wrappers and options in every spelling (job-6o14).
            ("sudo --user www rm -rf build", "rm -rf build@"),
            ("sudo --us www rm -rf build", "rm -rf build@"),
            ("timeout --sig KILL 9 git clean -fd", "git clean @"),
            ("systemd-run --unit x rm -rf build", "rm -rf build@-"),
            ("chroot /srv rm -rf build", "rm -rf build@-"),
            ("busybox rm -rf build", "rm -rf build@"),
            ("trap 'rm -rf \"$tmp\"' EXIT", "rm -rf $tmp@"),
            // Programs that were taken for ones that only read.
            ("find . -name x -delete", "find -delete @"),
            ("find . -name x -exec rm {} \\;", "rm {}@"),
            ("find . -name x | xargs rm", "rm {}@"),
            ("find . -name x | xargs rm --interactive=never", "rm --interactive=never {}@"),
            ("find . -name x | xargs rm -i --interactive=never", "rm -i --interactive=never {}@"),
            ("find . -type f -exec sh -c 'rm \"$1\"' _ {} \\;", "rm {}@"),
            ("find . -type f | xargs sh -c 'rm \"$@\"' _", "rm {}@"),
            ("find . | xargs -I{} sh -c 'rm {}'", "rm {}@"),
            // The directory is the one of the user, or of each submodule.
            ("runuser -l app -c 'rm -rf build'", "rm -rf build@-"),
            ("fd -e log -x rm -rf", "rm -rf {}@"),
            ("ls | awk '{system(\"rm -rf \" $1)}'", "rm -rf {}@"),
            ("sed '1e rm -rf build' f", "rm -rf build@"),
            ("git bisect run git reset --hard", "git reset --hard @"),
            ("git submodule foreach 'git reset --hard'", "git reset --hard @-"),
            ("git rebase --exec 'git clean -fd' main", "git clean @"),
            ("git -c alias.x='reset --hard' x", "git reset --hard @"),
            ("alias x='rm -rf'", "rm -rf {}@"),
            ("parallel rm -rf {} ::: a b", "rm -rf {}@"),
            ("echo 'rm -rf build' | sh", "rm -rf build@"),
            ("printf '%s\\n' 'rm -rf build' | sudo bash -s", "rm -rf build@"),
            // Names that the line does not tell, or tells elsewhere.
            ("X=git; $X reset --hard", "git reset --hard @"),
            ("H=--hard; git reset $H", "git reset --hard @"),
            ("F='-rf build'; sudo rm $F", "rm -rf build@"),
            ("$GIT reset --hard", "git reset --hard @"),
            ("$(which git) clean -fd", "git clean @"),
            ("$(echo rm) -r build", "rm -r build@"),
            ("$X reset --hard", "git reset --hard @"),
            ("$X -rf build", "rm -rf build@"),
            ("$X rm -rf build", "rm -rf build@"),
            ("$SUDO rm -f build", "rm -f build@"),
            ("$RUN git push --force", "git push --force @"),
            ("eval \"rm -rf $x\"", "rm -rf $x@"),
            ("{rm,-rf,build}", "rm -rf build@"),
            ("git reset --{hard,quiet}", "git reset --hard @"),
            ("git reset --hard&>/dev/null", "git reset --hard @"),
            ("$BIN/rm -rf build", "rm -rf build@"),
            ("${GIT:-/usr/bin/git} clean -fd", "git clean @"),
            ("/bin/r? -rf build", "rm -rf build@"),
            ("at now <<< 'rm -rf build'", "rm -rf build@"),
            ("rm -rf {a,b}", "rm -rf {a,b}@"),
            ("rm -rf $(cat list)", "rm -rf $@"),
        ] {
            assert_eq!(risks(line), [want], "{line}");
        }
    }

    /// Commands that a word holds, and quotes that the ported scanner reads differently (job-v05g).
    #[test]
    fn commands_inside_words_are_held() {
        for (line, want) in [
            ("echo \"`git reset --hard`\"", "git reset --hard @"),
            ("echo \"$(git clean -fdx)\"", "git clean @"),
            ("echo `git clean -fd`", "git clean @"),
            ("echo $'\\'' ; rm -rf build #'", "rm -rf build@"),
            ("$'rm' -rf build", "rm -rf build@"),
            ("$'\\x72m' -rf build", "rm -rf build@"),
            ("$\"rm\" -rf build", "rm -rf build@"),
            ("x=\"$(echo \")\"; rm -rf build)\"", "rm -rf build@"),
            ("x=\"$(echo ')' \"$(rm -rf build)\")\"", "rm -rf build@"),
            ("echo \"${x:-$(rm -rf build)}\"", "rm -rf build@"),
            ("echo $(( $(rm -rf build) + 1 ))", "rm -rf build@"),
            ("diff <(rm -rf build) x", "rm -rf build@"),
            ("echo \"`echo \\`rm -rf build\\``\"", "rm -rf build@"),
            ("cat <<EOF\n$(rm -rf build)\nEOF", "rm -rf build@"),
            ("bash <<'EOF'\nout=$(timeout 60 rm -rf build 2>&1)\nEOF", "rm -rf build@"),
            ("bash <<'EOF'\necho \"$(timeout 60 rm -rf build)\"\nEOF", "rm -rf build@"),
            ("cat <<'EOF' | sh\nout=$(rm -rf build)\nEOF", "rm -rf build@"),
            ("cat > f <<'EOF'\r\nx\r\nEOF\r\nout=$(timeout 60 rm -rf build)\r\n", "rm -rf build@"),
            ("cat <<E'O'F\nit's\nEOF\nx=\"$(rm -rf build)\"", "rm -rf build@"),
            ("echo $$'a\\'; rm -rf build; echo ''", "rm -rf build@"),
            ("echo \"$$\"'a\\'; rm -rf build; echo ''", "rm -rf build@"),
            ("echo \"$(echo $$'a\\'; rm -rf build; echo '')\"", "rm -rf build@"),
            // The end of the string is not in the text: the terminal may already be inside one.
            ("it's; rm -rf build", "rm -rf build@"),
        ] {
            let found = risks(line);
            assert!(found.iter().any(|r| r == want), "{line}: {found:?}");
        }
        for line in ["echo '$(rm -rf x)'", "echo \"\\$(rm -rf x)\"", "cat <<'EOF'\n$(rm -rf x)\nEOF", "echo \"$(ls \"$(pwd)\")\"", "x`cat a/b` c", "`cat a/b`/`c` d", "echo $'rm -rf x'", "git commit -m \"$(cat <<'EOF'\nit's: rm -rf x\nEOF\n)\"", "echo $((1 << 2))"] {
            assert_eq!(risks(line), Vec::<String>::new(), "{line}");
        }
    }

    /// What is nested too deep to be read is held, after a bounded amount of work.
    #[test]
    fn a_line_that_is_not_read_is_held() {
        let nested = (0..40).fold("ls".to_string(), |inner, _| format!("echo $({inner})"));
        assert_eq!(risks(&nested), ["command that cannot be read to its end @"]);
        let long = format!("printf '{}%s' {} | sh", "x".repeat(50_000), "a ".repeat(25_000));
        assert_eq!(risks(&long), ["command that cannot be read to its end @"]);
        assert_eq!(risks(&format!("printf '%s\\n' {} | cat", "a ".repeat(25_000))), Vec::<String>::new());
        let quoted = |n: usize| (0..n).fold("ls".to_string(), |inner, _| format!("sh -c '{}'", inner.replace('\'', "'\\''")));
        assert_eq!(risks(&quoted(3)), Vec::<String>::new());
        let started = std::time::Instant::now();
        for text in ["$(".repeat(20_000), "`".repeat(40_001), "echo \"$(".repeat(8_000), "${x:-".repeat(9_000), "<<a ".repeat(10_000), "sh -c \"$X\" $(".repeat(4_000), "'\"".repeat(20_001), format!("echo {}", "{,}".repeat(10_000)), format!("echo {}", "{a,b}".repeat(10_000)), "{a,b} ".repeat(8_000),
            // What the reader puts together itself: values in words, groups, bodies of heredocs, alternatives of a variable.
            format!("A={}; echo {}", "x".repeat(20_000), "$A".repeat(10_000)), format!("A={}; echo {}", "x ".repeat(10_000), "x$A ".repeat(8_000)), format!("A=1; echo {}", "$(".repeat(10_000)),
            "false && A=$A$A; ".repeat(3_000), format!("{}echo rm{}| sh", "{ ".repeat(8_000), "; }".repeat(8_000)), "(echo x) | sh; ".repeat(3_000), format!("bash -c \"{}\"", "$(cat <<E\nx\nE\n)".repeat(3_000)),
            "ssh h <<E\nx\nE\n".repeat(4_000), format!("echo {} | xargs -I{{}} rm {}", "a ".repeat(8_000), "{} ".repeat(8_000)), "sh -c 'x $1' a b; ".repeat(3_000), format!("find . -exec sh -c '{}' \\;", "rm $1; ".repeat(4_000)),
            format!("parallel --x {}", "a ".repeat(30_000)), format!("fd {}", "-x rm ".repeat(6_000)), "cd a && ".repeat(6_000)] {
            let _ = risks(&text);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn a_plain_command_is_held_once_and_keeps_its_directory() {
        for line in ["rm -rf x", "sudo -u www rm -rf x", "cd sub && rm -rf x", "nice -n 5 rm -r x", "cd a; rm -rf x; (cd b && rm -rf x)", "bash <<EOF\nrm -rf x\nEOF", "python manage.py migrate"] {
            assert_eq!(assess_local(line), classify_line(line), "{line}");
        }
        assert_eq!(risks("rm -rf x; sh -c 'cd /y; rm -rf x'"), ["rm -rf x@", "rm -rf x@-"], "the second one is another directory");
    }

    #[test]
    fn harmless_lines_stay_harmless() {
        for line in [
            "sh -c 'ls -la'",
            "OPTS=\"-n\"; sudo $OPTS systemctl status nginx",
            "U='-u app'; O=\"$U -n\"; sudo $O systemctl status nginx",
            "O=; sudo $O -n systemctl status nginx",
            "O=(-n -u app); sudo \"${O[@]}\" systemctl status nginx",
            "O=-n; sudo A=b $O systemctl status nginx",
            "kubectl get pods | awk '/Evicted|Error/ {print \"rm -rf \" $1}'",
            "$HOME/git/app/gradlew clean build",
            "~/git/*/gradlew clean",
            "$DOTNET restore .",
            "find . -name x | xargs rm --interactive=once",
            "diff <(cat <<'EOF'\n{\"a\": 1, \"b\": {\"c\": 2, \"d\": 3}}\nEOF\n) x.json",
            "echo \"sh -c 'rm -rf x'\"",
            "grep -r \"xargs rm -rf\" .",
            "git commit -m \"sh -c 'rm -rf x' is held\"",
            "ls | xargs rm -i",
            "find . -exec ls {} +",
            "cat <<'EOF'\nsh -c 'rm -rf x'\nEOF",
            "# sh -c 'rm -rf x'",
            "sh -c 'bin/rails db:migrate:status'",
            "$CMD",
            "[ -f x ]",
            "./*.test -f x",
            "cp x.{conf,bak}",
            "mkdir -p {src,rm,-rf}",
            "\"$@\"",
            "$cmd -f x",
            "$MAKE clean",
            "$MAKE clean -f Makefile",
            "$DOCKER rm -f web",
            "\"$ENGINE\" rm -f web",
            "$CP -rf a b",
            "$TOOL -r report",
            "exec \"$gs\" -dWriteXRefStm=false -dSAFER -f x",
            "O=\"$O $1\"; $O x",
            "$X clean",
            "$(git rev-parse --show-toplevel)/gradlew clean",
            "eval \"$(ssh-agent -s)\"",
            "find . -name x -print0 | xargs -0 rm -i",
            "find . -name x -ok rm {} \\;",
            "find . -name x; rm y",
            "find . | xargs grep rm",
            "echo 'rm -rf x' | tee notes",
            "awk '{print \"rm -rf \" $1}' list",
            "sed -n 's/rm -rf x/y/p' f",
            "alias ll='ls -l'",
            "trap - EXIT",
            "trap cleanup EXIT",
            "git -c core.pager=cat log",
            "git submodule foreach git status",
            "parallel gzip ::: a b",
        ] {
            assert_eq!(risks(line), Vec::<String>::new(), "{line}");
        }
    }
}
