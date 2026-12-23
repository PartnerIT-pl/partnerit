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

#[test]
fn commands_that_other_programs_run() {
    check(
        &[
            // Options behind the first operand and in a cluster.
            "su app -lc 'git reset --hard'",
            "su - app -c 'git reset --hard'",
            "su app -s /bin/bash -c 'git reset --hard'",
            "su app -- -c 'git reset --hard'",
            "su --session-command='git reset --hard' app",
            "runuser app -lc 'git reset --hard'",
            "runuser -u app -- git reset --hard",
            "script -q /dev/null -c 'git reset --hard'",
            "script -qc 'git reset --hard' /dev/null",
            "script -q log -- git reset --hard",
            "sudo HOME=/tmp -u app git reset --hard",
            "sudo A=b -E C=d git reset --hard",
            "eval -- 'git reset --hard'",
            "env -S '-i git reset --hard'",
            "env -S 'A=b git reset --hard'",
            "ls | xargs --max-lines rm -rf",
            "ls | xargs --max-lines=1 rm -rf",
            "timeout -q 5 --odd git reset --hard",
            // The program named by a substitution.
            "$(which git 2>/dev/null) reset --hard",
            "$(command -v rm 2>/dev/null) -rf build",
            "$(type -P git 2>&1) reset --hard",
            "$(which git || echo git) reset --hard",
            // Arrays and appended values.
            "args=(-rf build); rm \"${args[@]}\"",
            "args=(reset --hard)\ngit ${args[*]}",
            "a=(-r); a+=(-f build); rm \"${a[@]}\"",
            "C=rm; C+=' -rf'; $C build",
            // Text on the standard input.
            "source /dev/stdin <<< 'git reset --hard'",
            "echo 'git reset --hard' | . /dev/stdin",
            "echo 'git reset --hard' | bash /dev/stdin",
            "bash -c $'. /dev/stdin <<\"E\"\\ngit reset --hard\\nE'",
            "echo 'git reset --hard' | rbash",
            "echo 'git reset --hard' | tcsh",
            "echo 'git reset --hard' | su app",
            "bash <(echo 'git reset --hard')",
            "source <(printf '%s\\n' 'git reset --hard')",
            "printf 'git %s --hard\\n' reset | sh",
            // Programs that run their arguments, or commands of their own language.
            "sem rm -rf build",
            "sem -j 4 --id x rm -rf build",
            "parallel --nice 5 rm -rf {} ::: a",
            "parallel --unknown 5 rm -rf {} ::: a",
            "pkexec rm -rf build",
            "pkexec --user app rm -rf build",
            "run0 -u app rm -rf build",
            "ip netns exec blue rm -rf build",
            "fd -e log -Hx rm -rf",
            "fd -e log -xrm -rf",
            "ls | awk '{system(sprintf(\"rm -rf %s\", $1))}'",
            "ls | awk '{cmd=\"rm -rf \" $1; system(cmd)}'",
            "sed 's/a/b/;s/.*/rm -rf build/e' f",
            "sed --expression='1e rm -rf build' f",
            "S='1e rm -rf build'; sed \"$S\" f",
            "P='BEGIN{system(\"rm -rf build\")}'; awk \"$P\"",
        ],
        &[
            "su app -lc 'git status'",
            "su - app",
            "script -q /dev/null -c 'git status'",
            "script typescript",
            "sudo HOME=/tmp -u app git status",
            "eval -- 'git status'",
            "env -S '-i git status'",
            "ls | xargs --max-lines echo rm -rf",
            "$(which git 2>/dev/null) status",
            "$(which python3 || which python) -m pytest -rf x",
            "args=(-la build); ls \"${args[@]}\"",
            "files=(a b c); for f in \"${files[@]}\"; do echo $f; done",
            "PATH+=:/opt/x/bin; make",
            "source ./env.sh",
            "source <(kubectl completion bash)",
            "bash <(curl -s https://example.test/x.sh) --version",
            "grep . <<E\ngit status\nE",
            "echo 'git status' | . /dev/stdin",
            "printf 'git %s\\n' status | sh",
            "sem -j 4 make",
            "parallel --bar gzip {} ::: a b",
            "pkexec id",
            "ip netns exec blue ip addr",
            "ip addr show dev exec",
            "fd -e log -x wc -l",
            "fd -Hx echo",
            "awk '{print \"rm -rf\", $1}' f",
            "awk '{cmd=\"date\"; cmd | getline d; print d}' f",
            "sed 's/a/rm -rf b/;s/c/d/g' f",
            "sed -e 's/one/e f/' -e '/x/d' f",
            "sed '/start/,/end/{s/rm -rf x/y/;p}' f",
        ],
    );
}

#[test]
fn options_of_the_commands_themselves() {
    check(
        &[
            // A quoted word is no redirection.
            "rm '>' -rf build",
            "rm \"2>\" -rf build",
            "sudo rm '>' -rf build",
            "bash -c \"rm '>' -rf build\"",
            "git push '<' --force",
            // The last of the dry-run options decides, and a pattern is no option.
            "git clean -fdx -e -n",
            "git clean -fdx --exclude -n",
            "git clean -fdxe -n",
            "git clean -n --no-dry-run -fd",
            "git clean -fd -- -n",
            "git clean -e -- -n -fd --no-dry-run",
            // Every change in the working tree is thrown away.
            "git checkout -f",
            "git checkout --force main",
            "git checkout -qf main",
            "git switch -f main",
            "git switch --discard-changes main",
        ],
        &[
            "rm notes.txt > -rf",
            "rm notes.txt 2>/dev/null",
            "git clean -fdx -e '*.log' -n",
            "git clean -nfdx",
            "git clean --no-dry-run --dry-run -fd",
            "git clean -fdn -- src",
            "git checkout -b f",
            "git checkout main",
            "git checkout -bf",
            "git switch -c force",
            "git checkout -- notes.txt",
        ],
    );
    assert_eq!(labels("git checkout -f main"), ["git checkout --force"]);
    assert_eq!(labels("git checkout -f ."), ["git checkout -- ."]);
}

/// Where the command runs is not known, so nothing is measured in the directory of the session.
#[test]
fn a_program_that_changes_the_directory() {
    let dir = |line: &str| match assess_posix(line, Context::Job, true) {
        Assessment::Hold { risks, .. } if risks.len() == 1 => risks[0].dir().map(str::to_string),
        other => panic!("{line}: {other:?}"),
    };
    for line in [
        "sudo -D /srv rm -rf build",
        "sudo -iu app rm -rf build",
        "sudo -i git reset --hard",
        "sudo --login rm -rf build",
        "env -C /srv rm -rf build",
        "sudo --user app -D /srv rm -rf build",
        "sudo --user app --login rm -rf build",
        "sudo A=b -D /srv rm -rf build",
        "sudo --chd /srv rm -rf build",
        "env --unset X -C /srv rm -rf build",
        "env -a x -C /srv rm -rf build",
        "nsenter --target 1 --mount rm -rf /build",
        "chroot /srv rm -rf build",
        "chroot /srv rm -rf /build",
        "sudo -R /srv rm -rf /build",
        "systemd-run rm -rf build",
        "nsenter -t 1 -m rm -rf /build",
    ] {
        assert_eq!(dir(line).as_deref(), Some("-"), "{line}");
    }
    for line in ["sudo rm -rf build", "sudo -u ivan rm -rf build", "sudo -uD rm -rf build", "sudo --user login rm -rf build", "sudo -u app A=b rm -rf build", "sudo -D /srv rm -rf /build", "env A=b rm -rf build"] {
        assert_eq!(dir(line), None, "{line}");
    }
}
