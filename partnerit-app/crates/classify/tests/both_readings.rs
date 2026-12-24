//! A more exact reading of a line stands beside the simpler one and does not replace it, unless it is certain (job-z2lw): each held
//! line runs a command that is held when it is written plainly, or may run it; each other line does not.

use partnerit_classify::cloud::{cloud_risks, Scope};
use partnerit_classify::detect::Dialect;
use partnerit_classify::guard::{assess_local, assess_posix, assess_powershell_exec, Assessment, Context};

fn labels<R>(assessment: Assessment<R>, label: impl Fn(&R) -> String) -> Vec<String> {
    match assessment {
        Assessment::Hold { risks, .. } => risks.iter().map(label).collect(),
        Assessment::Refused(refusal) => vec![format!("refused {refusal:?}")],
        Assessment::Pass => Vec::new(),
    }
}

fn posix(line: &str) -> Vec<String> {
    labels(assess_posix(line, Context::Job, false), |r| r.label())
}

/// The local gate, which takes the body of a heredoc for text.
fn local(line: &str) -> Vec<String> {
    assess_local(line).iter().map(|r| r.label()).collect()
}

fn powershell(line: &str) -> Vec<String> {
    labels(assess_powershell_exec(line, false), |r| r.label())
}

fn check(labels: fn(&str) -> Vec<String>, held: &[&str], passed: &[&str]) {
    let mut wrong: Vec<String> = held.iter().filter(|line| labels(line).is_empty()).map(|line| format!("not held: {line:?}")).collect();
    wrong.extend(passed.iter().map(|line| (line, labels(line))).filter(|(_, l)| !l.is_empty()).map(|(line, l)| format!("held: {line:?} {l:?}")));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A program that a substitution names, by what it writes and by its last word.
#[test]
fn a_program_written_by_a_substitution() {
    check(
        posix,
        &["$(printf '%s' git) push --force", "$(printf %s git) reset --hard", "$(printf '%s%s' gi t) push --force", "$(printf 'git %s' reset) --hard", "$(echo git) push --force"],
        &["$(printf '%s' git) push", "$(printf '%s' ls) -la", "$(echo git status) --short"],
    );
}

/// Which assignments hold for the rest of the line, and which may not have been made.
#[test]
fn assignments_that_hold() {
    check(
        posix,
        &[
            "X=rm; X=ls echo export; $X -rf build",
            "H=--hard; H=--soft git status local; git reset $H",
            "H=--hard; false && export H=--soft X; git reset $H",
            "H=--hard; (export H=--soft X); git reset $H",
            "H=--hard; H=--soft export X; git reset $H",
            "export H=--hard X; git reset $H",
        ],
        &["H=--hard; export H=--soft X; git reset $H", "H=--hard; export H=--soft; git reset $H", "X=1 echo export; git status"],
    );
}

/// Only the value of a variable is cut into words, not a substitution beside it.
#[test]
fn substitutions_stay_one_word() {
    check(
        posix,
        &["A=1; A=2 $(which git) push --force", "A=1; A=2 `which git` reset --hard", "A=/usr/bin; A=2 $A$(echo /git) reset --hard", "X=git; X=echo $X reset --hard", "G=$(which git); $G push --force", "G=`command -v git`; $G reset --hard"],
        &["A=1; A=2 $(which git) push", "A=1; A=2 echo $(date +%F) reset --hard", "G=$(which git); $G status"],
    );
}

/// `xargs` may give a command its input in parts, or not the input that the line shows.
#[test]
fn input_split_by_xargs() {
    check(
        posix,
        &[
            "echo 'build --dry-run' | xargs -n1 git clean -fd",
            "echo 'build --dry-run' | xargs -L1 git clean -fd",
            "echo '--dry-run' | xargs -a list git clean -fd",
            "echo 'web --dry-run' | xargs -n1 kubectl delete ns",
            "echo delete ns shop | xargs kubectl",
        ],
        &["echo a | xargs git clean -n", "echo web api | xargs kubectl get deploy", "echo 'web api' | xargs -n1 echo"],
    );
    // One command stays one question.
    assert_eq!(posix("echo x | xargs rm -rf"), ["rm -rf"]);
}

/// What a command behind `xargs` chooses for the rest of the line is read with the words that `xargs` gives it.
#[test]
fn a_choice_behind_xargs_stays() {
    let places = |line: &str| {
        let risks = cloud_risks(line, Dialect::Posix);
        assert_eq!(risks.len(), 1, "{line:?}: {risks:?}");
        let place = |scope| risks[0].scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone());
        (place(Scope::Context), place(Scope::Namespace))
    };
    let (prod, web) = (Some("prod".to_string()), Some("web".to_string()));
    for (line, want) in [
        ("echo prod | xargs kubectl config use-context; kubectl delete deploy shop", (prod.clone(), None)),
        ("echo prod | xargs -I{} kubectl config use-context {}; kubectl delete deploy shop", (prod.clone(), None)),
        ("echo prod | xargs -I% kubectx %; kubectl delete deploy shop", (prod.clone(), None)),
        ("echo web | xargs -I{} kubectl config set-context --current --namespace {}; kubectl delete deploy shop", (None, web.clone())),
        ("echo web | xargs -I{} kubens {}; kubectl delete deploy shop", (None, web)),
        ("echo prod | xargs -n1 sh -c 'kubectl config use-context $0'; kubectl delete deploy shop", (prod, None)),
        // The names come from the file, or from a command whose output the line does not tell.
        ("echo prod | xargs -a list kubectl config use-context; kubectl delete deploy shop", (None, None)),
        ("kubectl config use-context dev; cat name | xargs kubectl config use-context; kubectl delete deploy shop", (None, None)),
    ] {
        assert_eq!(places(line), want, "{line:?}");
    }
}

/// A plain `rm` of files that the line names is not one of what an earlier `find` found.
#[test]
fn named_files_beside_a_search() {
    check(
        posix,
        &[
            "find logs -name '*.log' | xargs rm",
            "find logs -name '*.log' > list; echo x | xargs -a list rm",
            "F=$(find logs -name '*.log'); echo $F | xargs rm",
            "echo \"$(find logs -name '*.log')\" | xargs rm",
            "{ echo old.log; find logs -name '*.log'; } | xargs rm",
            "echo logs | xargs sh -c 'find $0 | xargs rm'",
            "find logs | wc -l; echo logs/old.log | xargs rm -rf",
            "echo '-i x' | xargs -n1 sh -c 'find logs -exec rm $0 {} +'",
        ],
        &[
            "find logs -name '*.log' | wc -l; echo logs/old.log | xargs rm",
            "find logs -name '*.log' | wc -l; echo logs/old.log | xargs -I{} rm {}",
            "find logs -name '*.log' -exec grep -l x {} \\;; echo logs/old.log | xargs -I{} rm {}",
            "find logs -name '*.log' | wc -l; (echo a.log; echo b.log) | xargs -n1 rm",
        ],
    );
}

/// The parameters of a shell are not those of a shell in it; a text in `"…"` got them from the outer one.
#[test]
fn parameters_of_a_shell_in_a_shell() {
    check(
        posix,
        &[
            "sh -c \"bash -c '\\$1 git push --force'\" _ echo",
            "sh -c 'bash -c \"$1\"' _ 'git reset --hard'",
            "sh -c \"su app -c '\\$1 git push --force'\" _ echo",
            "sh -c \"bash -c '\\$1 git push --force' _\" _ echo",
        ],
        &["sh -c \"bash -c '\\$1 git push'\" _ echo", "sh -c '$1 git status' _ echo", "sh -c 'bash -c \"ls $1\"' _ /tmp"],
    );
}

/// Every text that `fish` gets is run.
#[test]
fn every_command_text_of_a_shell() {
    check(
        posix,
        &[
            "fish --command=true -c 'git reset --hard'",
            "fish --command true --command 'git reset --hard'",
            "fish -c true --command='git reset --hard'",
            "fish -c true -c 'git reset --hard'",
        ],
        &["fish --command=true -c 'git status'", "fish -c 'git status' x", "bash -c 'git status' -c x"],
    );
}

/// `[[` opens a test only where a command begins; a `#` behind a parenthesis is a comment elsewhere.
#[test]
fn a_test_and_a_word_that_looks_like_one() {
    check(
        local,
        &[
            "echo [[; (ls)# <<E\nkubectl delete ns shop\nE",
            "echo if [[; (ls)# <<E\nkubectl delete ns shop\nE",
            "[[ a ; (ls)# <<E\nkubectl delete ns shop\nE",
            "echo \\; [[; (ls)# <<E\nkubectl delete ns shop\nE",
            "echo [[; (ls)# <<'E'\n$(kubectl delete ns shop)\nE",
            "[[ a =~ (b)# ]]; rm -rf build",
            "if ! [[ a =~ (b)# ]]; then rm -rf build; fi",
            "true;[[ a =~ (b)#c|(d)# ]] || $(rm -rf build)",
        ],
        &["[[ $x =~ ^(a|b)$ ]] # rm -rf build", "echo [[; (ls)# rm -rf build", "if [[ -d x && ( -f y ) ]]; then ls; fi # rm -rf build"],
    );
}

/// The quotes in the body of a heredoc end with it.
#[test]
fn heredocs_that_a_shell_may_read() {
    check(
        local,
        &[
            "tee ssh notes <<'E'\nit's\nE\nkubectl delete ns shop\necho 'ok'",
            "ssh host <<'E'\nit's\nE\nkubectl delete ns shop\necho 'ok'",
            "$SHELL <<'E'\nit's\nE\nkubectl delete ns shop\necho 'ok'",
            "ssh host <<'E'\nit's\nE\necho $(kubectl delete ns shop)\necho 'ok'",
            "ssh host <<'E'\nkubectl delete ns shop\nE",
            "ssh host <<'E'\nit's; kubectl delete ns shop\nE",
            "bash <<'A'\nsh <<'B'\nkubectl delete ns shop\nB\nA",
            "bash <<'A' ; sh <<'B'\necho a\nA\nkubectl delete ns shop\nB",
            "bash <<'E'\nkubectl delete ns shop",
        ],
        &["ssh host <<'E'\nkubectl get ns\nE\necho 'kubectl delete ns shop'", "cat <<'E'\nit's kubectl delete ns shop\nE\necho 'ok'"],
    );
}

/// Whether an apostrophe in `"${…}"` quotes depends on the operator, whatever stands before that.
#[test]
fn apostrophes_in_expansions() {
    check(
        local,
        &[
            "echo \"${x[$i]#'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${x[$((i+1))]%'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${x[\"$i\"]#'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${$#'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${?#'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${-#'\"'}\"; git reset --hard; echo }\"a\"",
            "echo \"${x[`i`]#'\"'}\"; git reset --hard; echo }\"a\"",
        ],
        &["echo \"${x[$i]:-it's} git reset --hard\"; git status", "echo \"${d[$(date +%u)]} git reset --hard\"", "echo \"${#x[@]} ${x[-1]} it's\"; git status", "echo \"${?} ${$} it's git reset --hard\"", "echo \"${x[`i`]} git reset --hard\""],
    );
}

/// `ip` runs a command in a namespace, whatever the names are.
#[test]
fn names_of_namespaces() {
    check(
        posix,
        &[
            "ip -n e netns exec blue git reset --hard",
            "ip -all vrf exec red git reset --hard",
            "ip vrf exec red git reset --hard",
            "ip netns exec blue git reset --hard",
            "ip -all netns exec git reset --hard",
        ],
        &["ip -n e netns exec blue git status", "ip -all vrf exec red git status", "ip netns exec blue ip addr", "ip -n e addr"],
    );
}

/// What PowerShell gets on the standard input stands beside its own arguments.
#[test]
fn input_and_arguments_of_powershell() {
    check(
        powershell,
        &[
            "<# ' #> 'x' | powershell -Command 'kubectl delete ns shop #' -",
            "'kubectl delete ns shop' | powershell -Command -",
            "'kubectl delete ns shop' | powershell -NoProfile -",
            "'x' | powershell -NoProfile -Command kubectl delete ns shop -",
        ],
        &["'kubectl get ns' | powershell -Command -", "'x' | powershell -Command 'kubectl get ns #' -"],
    );
}

/// An option that is complete for one operation is the beginning of another one elsewhere.
#[test]
fn shortened_options() {
    check(
        posix,
        &[
            "aws cloudformation update-termination-protection --stack-name prod --no-enable",
            "aws guardduty update-detector --detector-id d --no-enable",
            "gcloud compute ssh vm-1 --tunnel-through-iap --command='git reset --hard'",
        ],
        &["aws cloudformation update-termination-protection --stack-name prod --enable-termination-protection", "gcloud compute ssh vm-1 --tunnel-through-iap --command='git status'", "aws s3 cp a s3://b --recursive --exclude '*' --include '*.txt'"],
    );
}

/// The container is named unless `podman` is told to take the latest one; the value of another option says nothing.
#[test]
fn the_latest_container() {
    check(
        posix,
        &[
            "podman exec -e -l web systemctl stop nginx",
            "podman exec -e -l web kubectl delete ns shop",
            "podman exec --env --latest web kubectl delete ns shop",
            "podman exec -l kubectl delete ns shop",
            "podman exec -it --latest kubectl delete ns shop",
        ],
        &["podman exec -e -l web systemctl status nginx", "podman exec -l kubectl get ns"],
    );
    let inside = |line: &str| cloud_risks(line, Dialect::Posix).len();
    assert_eq!((inside("podman exec -e -l web kubectl delete ns shop"), inside("podman exec -l web kubectl get ns")), (1, 0));
}

/// The place that is shown to the person: a value is left out only when it certainly does not reach the command.
#[test]
fn places_in_doubtful_text() {
    let place = |line: &str, scope: Scope| cloud_risks(line, Dialect::Posix).first().and_then(|r| r.scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone()));
    const END: &str = "aws ec2 terminate-instances --instance-ids i-1";
    let mut wrong = Vec::new();
    for (start, want) in [
        ("echo \"a\\\" # b\"; export AWS_PROFILE=prod; ", Some("prod")),
        ("echo \"a\n# b\"; export AWS_PROFILE=prod; ", Some("prod")),
        ("echo \"it's # b\"; export AWS_PROFILE=prod; ", Some("prod")),
        ("echo 'C:\\' \"# b\"; export AWS_PROFILE=prod; ", Some("prod")),
        ("export AWS_PROFILE=dev; AWS_PROFILE=prod >/dev/null; ", Some("dev | prod")),
        ("export AWS_PROFILE=dev; AWS_PROFILE=prod 2> /dev/null; ", Some("dev | prod")),
        ("AWS_PROFILE=prod bash <<EOF\n", Some("prod")),
        ("AWS_PROFILE=prod sudo -E sh ./x.sh; ", Some("prod")),
        // What is certain.
        ("export AWS_PROFILE=prod # AWS_PROFILE=dev\n", Some("prod")),
        ("# AWS_PROFILE=dev\nexport AWS_PROFILE=prod; ", Some("prod")),
        ("AWS_PROFILE=dev terraform plan >/dev/null; AWS_PROFILE=prod ", Some("prod")),
        ("AWS_PROFILE=dev >/dev/null terraform plan; ", None),
    ] {
        let line = format!("{start}{END}");
        let found = place(&line, Scope::Profile);
        if found.as_deref() != want {
            wrong.push(format!("{line:?}: {found:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let kube = place("echo \"a\\\" # b\"; export KUBECONFIG=/tmp/prod; kubectl delete ns shop", Scope::Kubeconfig);
    assert_eq!(kube.as_deref(), Some("/tmp/prod"));
}

/// Two readings at every level do not multiply: the work is bounded, and what is not read is held.
#[test]
fn two_readings_take_bounded_work() {
    // Each level doubles the backslashes, so the text soon has the length of the others.
    let mut nested = "git status \"$1\"".to_string();
    while nested.len() < 50_000 {
        nested = format!("sh -c {} _ a b", format!("{nested} $3").replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace(' ', "\\ "));
    }
    let started = std::time::Instant::now();
    for line in [
        nested,
        format!("{}git status", "echo a | xargs -n1 ".repeat(5_000)),
        format!("echo a | {}git status", "xargs ".repeat(5_000)),
        format!("echo '#'; {}", "AWS_PROFILE=a aws ec2 terminate-instances --instance-ids i-1; ".repeat(300)),
        format!("{}$(which git) status", "A=1; A=2 $A ".repeat(5_000)),
        format!("$({}git status", "printf %s $(".repeat(5_000)),
        "ssh h <<'E'\nit's\nE\n".repeat(5_000),
        "fish -c a ".repeat(10_000),
    ] {
        let _ = (local(&line), cloud_risks(&line, Dialect::Windows));
    }
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}
