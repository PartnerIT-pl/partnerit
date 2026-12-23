//! What the guard of the SSH tools holds when bash cuts or carries a command in a way of its own (job-skk0). Each held line
//! runs `git reset --hard`, `rm -rf build` or another command that is held on its own; each other line does not.

use partnerit_classify::guard::{assess_local, assess_posix, Assessment, Context};

fn labels(line: &str) -> Vec<String> {
    match assess_posix(line, Context::Job, false) {
        Assessment::Hold { risks, .. } => risks.iter().map(|r| r.label()).collect(),
        Assessment::Refused(refusal) => vec![format!("refused {refusal:?}")],
        Assessment::Pass => Vec::new(),
    }
}

/// The local gate, which takes the body of a heredoc for text.
fn local(line: &str) -> Vec<String> {
    assess_local(line).iter().map(|r| r.label()).collect()
}

fn check(held: &[&str], passed: &[&str]) {
    check_with(labels, held, passed);
}

fn check_with(labels: fn(&str) -> Vec<String>, held: &[&str], passed: &[&str]) {
    let mut wrong: Vec<String> = held.iter().filter(|line| labels(line).is_empty()).map(|line| format!("not held: {line:?}")).collect();
    wrong.extend(passed.iter().map(|line| (line, labels(line))).filter(|(_, l)| !l.is_empty()).map(|(line, l)| format!("held: {line:?} {l:?}")));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn words_strings_and_constructs() {
    check(
        &[
            r"echo $'\c'; git reset --hard; echo ''",
            r"$'git\0x' reset --hard",
            r"$'\x{72}m' -rf build",
            r"$'\562m' -rf build",
            "echo $(true)#$(git reset --hard)",
            "echo `true`#$(git reset --hard)",
            r"echo \ #$(git reset --hard)",
            "echo \u{0B}# ; git reset --hard",
            "echo \u{0C}# ; git reset --hard",
            "bash -c 'echo \"$(case x in esac)\"; git reset --hard; echo \"\"'",
            "echo \"$(case x in case) a;; esac)\"; git reset --hard; echo \"\"",
            "echo \"$((echo '\"') ; true)\"; git reset --hard; echo \"\"",
            "echo $(cat x; git reset --hard",
        ],
        &[
            r"echo $'it\'s'; git status",
            r"printf '%s' $'a\tb\n'",
            "echo a#b; git status # git reset --hard",
            "(git status)# git reset --hard",
            "echo $(git status) # git reset --hard",
            "echo \"$(case $x in a|b) echo y;; *) echo n;; esac)\"; git status",
            "for x in case esac; do echo $x; done",
            "echo $((1 << 2)) \"$((a[1] + 2))\"; git status",
            "echo it is done > \"note $(date +%F).txt\"",
        ],
    );
}

#[test]
fn heredocs() {
    check_with(
        local,
        &[
            "cat <<\"a\\$b\"\na$b\ngit reset --hard\na\\$b",
            "cat <<$'\\x45'\nE\ngit reset --hard\n\\x45",
            "cat <<E\nx\\\nE\nE\ngit reset --hard\nE",
            "cat <<E\nE\r\nE\ngit reset --hard\nE",
            "bash -c $'cat <<\"a\\\\$b\"\\na$b\\ngit reset --hard\\na\\\\$b'",
        ],
        &[
            "cat <<\"E\"\ngit reset --hard\nE",
            "cat <<E\ngit reset \\\n--hard\nE\ngit status",
        ],
    );
}
