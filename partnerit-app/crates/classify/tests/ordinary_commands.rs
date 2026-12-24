//! The everyday commands of administrators, with what the guards say to them (job-z2lw): a list against new questions.
//!
//! `fixtures/ordinary-commands.tsv` has a line for each: the shell (`sh`, `ps`), what every reader says, the command. `\n` in a
//! command is a line end, `\\` a backslash. The verdicts were recorded before the readers were changed; a line whose verdict becomes
//! stricter needs a reason, because it is a question for the person that was not there before.
//!
//! `PARTNERIT_RECORD_ORDINARY=1` writes the file with the present verdicts.

use partnerit_classify::guard::{assess_local_in, assess_posix, assess_powershell, assess_powershell_exec, Assessment, Context};
use partnerit_classify::{secret_output, Dialect};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ordinary-commands.tsv");

fn verdict<R>(assessment: Assessment<R>, label: impl Fn(&R) -> String) -> String {
    match assessment {
        Assessment::Pass => "pass".into(),
        Assessment::Hold { risks, .. } => format!("hold({})", risks.iter().map(label).collect::<Vec<_>>().join("; ")),
        Assessment::Refused(refusal) => format!("refused({refusal:?})"),
    }
}

fn local(command: &str, dialect: Dialect) -> String {
    let risks = assess_local_in(command, dialect);
    if risks.is_empty() { "pass".into() } else { format!("hold({})", risks.iter().map(|r| r.label()).collect::<Vec<_>>().join("; ")) }
}

/// What each reader says, by its name; only what is not `pass`.
fn verdicts(shell: &str, command: &str) -> String {
    let secret = |dialect| secret_output(command, dialect).map_or("pass".into(), |s| format!("{s:?}"));
    let all = if shell == "sh" {
        vec![
            ("remote", verdict(assess_posix(command, Context::Interactive, false), |r| r.label())),
            ("local", local(command, Dialect::Posix)),
            ("output", secret(Dialect::Posix)),
        ]
    } else {
        vec![
            ("typed", verdict(assess_powershell(command, false), |r| r.label())),
            ("exec", verdict(assess_powershell_exec(command, false), |r| r.label())),
            ("local", local(command, Dialect::Windows)),
            ("output", secret(Dialect::Windows)),
        ]
    };
    let strict: Vec<String> = all.into_iter().filter(|(_, v)| v != "pass").map(|(name, v)| format!("{name}: {v}")).collect();
    if strict.is_empty() { "pass".into() } else { strict.join(", ") }
}

fn unescaped(command: &str) -> String {
    let mut out = String::new();
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match (c, c == '\\') {
            (_, true) => match chars.next() {
                Some('n') => out.push('\n'),
                other => out.extend(other),
            },
            (c, _) => out.push(c),
        }
    }
    out
}

#[test]
fn ordinary_commands_get_no_new_questions() {
    let text = std::fs::read_to_string(FILE).unwrap();
    let record = std::env::var_os("PARTNERIT_RECORD_ORDINARY").is_some();
    let (mut out, mut wrong, mut number) = (String::new(), Vec::new(), 0);
    for line in text.lines() {
        let mut fields = line.splitn(3, '\t');
        let (Some(shell), Some(known), Some(command)) = (fields.next(), fields.next(), fields.next()) else { panic!("{line}") };
        let now = verdicts(shell, &unescaped(command));
        number += 1;
        if now != known {
            wrong.push(format!("{command}\n  before: {known}\n  now:    {now}"));
        }
        out.push_str(&format!("{shell}\t{now}\t{command}\n"));
    }
    if record {
        std::fs::write(FILE, out).unwrap();
        return;
    }
    assert!(number >= 150);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
