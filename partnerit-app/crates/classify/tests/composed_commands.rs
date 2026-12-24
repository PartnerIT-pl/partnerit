//! Commands that a line composes: from variables, behind the options of another program, on the standard input of a shell, or in a
//! text for one (job-z2lw). Each held line runs a command that is held when it is written plainly; each other line does not.

use partnerit_classify::detect::Dialect;
use partnerit_classify::guard::{assess_local, assess_local_in, assess_posix, assess_powershell_exec, Assessment, Context};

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

/// Known variables are put in wherever they stand in a word.
#[test]
fn variables_inside_words() {
    check(
        posix,
        &[
            "D=/dev/sdb; dd if=img of=$D",
            "H=hard; git reset --$H",
            "H=hard; git reset --${H}",
            "A=(--hard); git reset ${A[0]}",
            "export H=--hard NAME; git reset $H",
            "N=0; kubectl scale deploy web --replicas=$N",
            "B=/bin; $B/rm -rf build",
            "X=git; X=echo $X reset --hard",
            "H=--hard; false && H=--soft; git reset $H",
            "H=--hard; if false; then H=--soft; fi; git reset $H",
            "E='A=1'; env $E git reset --hard",
            "sh -c '\"$@\"' _ git reset --hard",
            "bash -c 'git reset \"$1\"' _ --hard",
            "OPTS=; git $OPTS reset --hard",
            "git $OPTS reset --hard",
            "$(echo git reset) --hard",
            "$(which -a git | head -1) reset --hard",
        ],
        &[
            "N=3; kubectl scale deploy web --replicas=$N",
            "D=/tmp/x.img; dd if=/dev/zero of=$D bs=1M count=1",
            "H=--soft; git reset $H",
            "X=git; X=echo $X status",
            "export PATH=$HOME/bin:$PATH EDITOR; git status",
            "git $OPTS status",
            "bash -c 'git log \"$1\"' _ --oneline",
        ],
    );
}

/// Git Bash on Windows keeps the name of a variable as it is written; PowerShell does not tell the case apart.
#[test]
fn variables_inside_words_on_windows() {
    let windows = |line: &str| assess_local_in(line, Dialect::Windows).iter().map(|r| r.label()).collect();
    check(
        windows,
        &[
            "N=0; kubectl scale deploy web --replicas=$N",
            "n=0; kubectl scale deploy web --replicas=$n",
            "N=0; kubectl scale deploy web --replicas=${N}",
            "B=/usr/bin; $B/kubectl delete ns shop",
            "V=delete; kubectl $V ns shop",
            "Profile=prod; aws s3 rm s3://b --recursive --profile=$Profile",
            "$N = '0'; kubectl scale deploy web --replicas=$n",
            "$env:N = '0'; kubectl scale deploy web --replicas=$env:n",
            "$N = 0; kubectl scale deploy web --replicas=$n",
            "$n=0; kubectl scale deploy web --replicas=$n",
        ],
        &["N=3; kubectl scale deploy web --replicas=$N", "$N = 3; kubectl scale deploy web --replicas=$n", "B=/usr/bin; $B/kubectl get ns shop"],
    );
}

#[test]
fn variables_of_powershell() {
    check(
        powershell,
        &[
            "$env:V='delete'; kubectl $env:V ns shop",
            "$c = 'kubectl delete ns shop'; iex $c",
            "$c = 'kubectl delete ns shop'; $c | iex",
            "$c = 'kubectl delete ns shop'; cmd /c $c",
            "$c = 'kubectl delete ns shop'; powershell -Command $c",
            "$a = 'delete ns shop'; Start-Process kubectl -ArgumentList $a",
            "$a = 'delete','ns','shop'; kubectl $a",
            "$a = @('delete','ns','shop'); kubectl @a",
            "$a = @('delete', 'ns', 'shop'); & kubectl $a",
        ],
        &["$c = 'kubectl get ns'; iex $c", "$a = @('get','ns'); kubectl @a", "$names = 'web','api'; $names | ForEach-Object { kubectl get deploy $_ }"],
    );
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

/// What a shell reads: a heredoc for `ssh`, `$SHELL` or `"$(cat <<E …)"`, and what a group writes into it.
#[test]
fn commands_on_the_standard_input() {
    check(
        posix,
        &[
            "ssh node <<EOF\nkubectl delete ns shop\nEOF",
            "ssh -p 22 app@node <<'EOF'\ngit reset --hard\nEOF",
            "gcloud compute ssh vm-1 --zone europe-west3-a <<'EOF'\nkubectl delete ns shop\nEOF",
            "bash -c \"$(cat <<'E'\nrm -rf build\nE\n)\"",
            "$SHELL <<'E'\nrm -rf build\nE",
            "(echo 'git reset --hard') | sh",
            "{ echo 'git reset --hard'; } | sh",
            "for x in 1; do echo 'git reset --hard'; done | bash",
            "echo delete ns shop | xargs kubectl",
            "echo shop | xargs -I{} kubectl delete ns {}",
        ],
        &[
            "git commit -m \"$(cat <<'E'\nrm -rf build is gone\nE\n)\"",
            "(echo 'git status') | sh",
            "echo web api | xargs kubectl get deploy",
            "(echo a; echo b) | sort",
            "for x in a b; do echo $x; done | tee list",
        ],
    );
    check(|line| assess_local(line).iter().map(|r| r.label()).collect(), &["$SHELL <<'E'\nrm -rf build\nE", "bash -c \"$(cat <<'E'\nrm -rf build\nE\n)\""], &["cat <<'E' > notes\nrm -rf build\nE", "ssh node 'cat > /etc/motd' <<E\nrm -rf build is a command\nE"]);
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

/// The options of programs that run another one.
#[test]
fn options_of_carriers() {
    check(
        posix,
        &[
            "ls | parallel --tag kubectl delete ns {}",
            "ls | parallel --plus kubectl delete ns {}",
            "ls | parallel --shuf kubectl delete ns {}",
            "ls | parallel --tmpdir /x --bar kubectl delete ns {}",
            "ls | parallel --unheard-of /x --bar kubectl delete ns {}",
            "env -P /usr/bin git reset --hard",
            "ls | xargs -J % git reset --hard %",
            "script -c true -c 'git reset --hard' /dev/null",
            "su app -c true -c 'git reset --hard'",
            "env -S '-i' -S 'git reset --hard'",
            "ip -all netns exec git reset --hard",
            "ip netns e blue git reset --hard",
            "script -q /dev/null git reset --hard",
            "bash -login -c 'git reset --hard'",
            "bash -noprofile -norc -c 'git reset --hard'",
            "fish --command='git reset --hard'",
            "fish --command 'git reset --hard'",
            "ls | awk '{system(\"cd \" $1 \" && git reset --hard\")}'",
            "awk -v c='git reset --hard' 'BEGIN{system(c)}'",
            "git config alias.x '!git reset --hard' && git x",
            "git config --global alias.undo 'reset --hard'",
            "fd -e log -x echo {} \\; -x rm -rf {}",
        ],
        &[
            "ls | parallel --tag -j4 kubectl get pods -n {}",
            "ls | parallel --bar gzip {}",
            "ip netns exec blue ip addr",
            "script -q /dev/null",
            "script -q -c 'git status' /dev/null",
            "bash -login -c 'git status'",
            "awk -v n=3 '{print $n}' file",
            "git config alias.st status",
            "git config --global user.name 'A B'",
            "fd -e log -x gzip {}",
        ],
    );
}

/// The programs of Windows that run another one.
#[test]
fn windows_carriers() {
    check(
        powershell,
        &[
            "& (Get-Command kubectl).Source delete ns shop",
            "& (Get-Command -Name kubectl) delete ns shop",
            "& (Get-Command kubectl -ErrorAction Stop).Source delete ns shop",
            "Start-Process kubectl -ArgumentList @('delete','ns','shop')",
            "Start-Process kubectl -ArgumentList ('delete ns shop')",
            "Start-Process kubectl -ArgumentList:'delete ns shop'",
            "iex -Command:'kubectl delete ns shop'",
            "'kubectl delete ns shop' | powershell -Command -",
            "cmd /c \"@kubectl delete ns shop\"",
            "cmd /c bash -lc 'kubectl delete ns \"shop\"'",
            "wsl ~ kubectl delete ns shop",
        ],
        &[
            "& (Get-Command kubectl).Source get ns",
            "Start-Process kubectl -ArgumentList @('get','ns')",
            "Start-Process notepad -ArgumentList 'delete.txt'",
            "cmd /c \"@echo delete ns shop\"",
            "wsl ~ ls",
        ],
    );
    // A part that is not read is held.
    let deep = format!("{}kubectl delete ns shop{}", "echo $(".repeat(13), ")".repeat(13));
    assert_eq!(powershell(&deep), ["command that cannot be read to its end"]);
}

/// The block of a pipeline, words behind a block, `-WhatIf` for a program, and a text with two readings.
#[test]
fn blocks_and_releases() {
    check(
        powershell,
        &[
            "Get-ChildItem .\\build | ForEach-Object { Remove-Item $_.FullName }",
            "Remove-Item .\\build -Exclude {a;b} -Recurse -Force",
            "psql -c \"DROP DATABASE prod\" -L -WhatIf",
            "$x='a'# '\nwhoami -WhatIf x'b'#; Remove-Item .\\data -Recurse -Force\nwhoami #' -WhatIf",
        ],
        &["Get-ChildItem .\\build | ForEach-Object { $_.FullName }", "Remove-Item .\\build -Exclude {a;b} -Recurse -WhatIf", "Remove-Item .\\build -Recurse -Force -WhatIf"],
    );
}

/// What the words of a command mean: options of git, a verb in quotes.
#[test]
fn words_of_the_commands_themselves() {
    check(posix, &["git push --repo -- --force origin main", "systemctl re\"boot\"", "kubectl $OPTS delete ns shop"], &["git push -o -- origin main", "git push --repo origin main", "systemctl \"status\" nginx"]);
}

/// The directory in which a removal is measured is the one it runs in, or is not told.
#[test]
fn the_directory_of_a_command() {
    let dirs = |line: &str| -> Vec<String> { assess_local(line).iter().map(|r| r.dir().unwrap_or(".").to_string()).collect() };
    let mut wrong = Vec::new();
    for (line, want) in [
        ("true || cd /tmp/empty; rm -rf build", "-"),
        ("false && cd /tmp/empty; rm -rf build", "-"),
        ("cd /tmp/empty | true; rm -rf build", "."),
        ("cd /tmp/empty & rm -rf build", "."),
        ("if test -d x; then cd x; fi; rm -rf build", "-"),
        // A `cd` that is certain, or without which the command does not run.
        ("cd /srv; rm -rf build", "/srv"),
        ("cd /srv && rm -rf build", "/srv"),
        ("cd /srv || exit 1; rm -rf build", "/srv"),
        ("mkdir -p x && cd x && rm -rf build", "x"),
        ("if test -d x; then cd x; rm -rf build; fi", "x"),
        ("(cd /srv && ls); rm -rf build", "."),
        // The body of a construct on lines of its own, and a loop.
        ("if test -d x\nthen\n  cd x\nfi\nrm -rf build", "-"),
        ("if test -d x; then ls; cd x; fi; rm -rf build", "-"),
        ("if test -d x; then ls; else rm -rf build; fi", "."),
        ("for d in a b; do cd /srv; done; rm -rf build", "-"),
        ("cd /srv; for d in a b; do ls $d; done; rm -rf build", "/srv"),
        // Each branch of a `case` starts where the `case` did.
        ("case $1 in a) cd /srv/a;; b) rm -rf build;; esac", "."),
        ("cd /srv; case $1 in a) cd a;; b) rm -rf build;; esac", "/srv"),
        ("case $1 in\n  (a|b)\n    cd /srv/a\n    ;;\n  *) rm -rf build ;;\nesac", "."),
        ("case $1 in a) cd /srv/a; rm -rf build;; esac", "/srv/a"),
        ("case $1 in a) cd /srv/a;; esac; rm -rf build", "-"),
        ("case $1 in a) cd /srv/a; esac; rm -rf build", "-"),
        ("case $1 in a) cd /srv/a;; b) ls;; esac; rm -rf build", "-"),
        ("case $1 in a) true && cd /srv/a;; esac; rm -rf build", "-"),
        ("cd /srv; case $1 in cd) ls;; ls | cd) ls;; esac; rm -rf build", "/srv"),
        ("case $1 in x) ls;; if) cd /srv/a;; b) rm -rf build;; esac", "."),
        // `;&` goes on with the next branch.
        ("case $1 in a) cd /srv/a;& b) rm -rf build;; esac", "-"),
        ("case $1 in a) cd /srv/a;;& *) rm -rf build;; esac", "-"),
        // Subshells and other constructs in and around it.
        ("case $1 in a) (cd /srv/a; ls);; esac; rm -rf build", "."),
        ("case $1 in a) if x; then cd /srv/a; fi;; b) rm -rf build;; esac", "."),
        ("case $(uname -s) in Linux) cd /srv/a;; *) rm -rf build;; esac", "."),
        ("cd /srv; (cd a; case $1 in @(x|y)) ls;; esac; rm -rf build)", "/srv/a"),
        ("if x; then case $1 in a) cd /srv/a;; esac; fi; rm -rf build", "-"),
    ] {
        let found = dirs(line);
        if found != [want] {
            wrong.push(format!("{line:?}: {found:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Each command is told once, also when the same one stands in the text of a shell.
    assert_eq!(assess_local("sh -c 'rm -rf $(cat list)'; rm -rf build").len(), 2);
}
