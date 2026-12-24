//! Commands that a line composes: from variables, behind the options of another program, on the standard input of a shell, or in a
//! text for one (job-z2lw). Each held line runs a command that is held when it is written plainly; each other line does not.

use partnerit_classify::guard::{assess_local, assess_posix, assess_powershell_exec, Assessment, Context};

fn posix(line: &str) -> Vec<String> {
    match assess_posix(line, Context::Job, false) {
        Assessment::Hold { risks, .. } => risks.iter().map(|r| r.label()).collect(),
        Assessment::Refused(refusal) => vec![format!("refused {refusal:?}")],
        Assessment::Pass => Vec::new(),
    }
}

fn powershell(line: &str) -> Vec<String> {
    match assess_powershell_exec(line, false) {
        Assessment::Hold { risks, .. } => risks.iter().map(|r| r.label()).collect(),
        Assessment::Refused(refusal) => vec![format!("refused {refusal:?}")],
        Assessment::Pass => Vec::new(),
    }
}

fn check(labels: fn(&str) -> Vec<String>, held: &[&str], passed: &[&str]) {
    let mut wrong: Vec<String> = held.iter().filter(|line| labels(line).is_empty()).map(|line| format!("not held: {line:?}")).collect();
    wrong.extend(passed.iter().map(|line| (line, labels(line))).filter(|(_, l)| !l.is_empty()).map(|(line, l)| format!("held: {line:?} {l:?}")));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A word is a redirection when its operator is not quoted, whatever its target is.
#[test]
fn quoted_targets_of_redirections() {
    check(
        posix,
        &[
            "2>\"/tmp/log\" rm -rf build",
            ">\"/dev/null\" kubectl delete ns shop",
            "git 2>'/tmp/log' reset --hard",
            "rm -rf \">x\"",
        ],
        &["2>\"/tmp/log\" ls", "echo \">\" rm -rf build", ">'/tmp/out' git status"],
    );
}

/// Where a comment, a construct and a heredoc end.
#[test]
fn ends_of_constructs() {
    check(
        posix,
        &[
            "[[ a =~ (b)# ]]; rm -rf build",
            "cat <<$(a)\n$\n: '\n$(a)\nrm -rf build #'",
            ": \"$(f() { case x in a) : '\"';; esac; })\"; rm -rf build #'",
            "sh -c ': \"${x:-'\\''}\"; rm -rf build; : \"'\\''}\"'",
        ],
        &["[[ $x =~ ^(a|b)$ ]] # rm -rf build", "echo \"${x#'a'}\" \"${x:-it's}\"; git status", "f() { case $1 in a) echo a;; esac; }; f a"],
    );
}
