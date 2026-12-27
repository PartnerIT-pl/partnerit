//! The risks of the agent's own shell on Windows (job-gbr8): PowerShell and `cmd` commands, next to those of the POSIX
//! reading (Git Bash is possible there, and nothing tells which shell gets the line).
//!
//! The port's own: blast-radius reads the agent's shell as bash only and its PowerShell rules only the text for a remote
//! desktop. The rules here are those of [`crate::powershell::ps_classify`] and the port's own expressions, with these
//! differences, because this text is not sent to a server but is the ordinary work of an agent:
//! - an expression counts only when the command itself is what it describes: `git commit -m "… Stop-Service …"`,
//!   `rg diskpart` and `Get-Help Stop-Computer` are not held (over RDP they are);
//! - commands that another construct carries are found as [`crate::cloud`] finds them ([`crate::detect`]): `$x = …`, `(…)`,
//!   `cmd /c`, `powershell -Command`, `Invoke-Expression` of a literal, `Start-Process`;
//! - `rd /s`, `rmdir /s`, `del /s` and `erase /s` of `cmd` remove as `-Recurse` does, and `-WhatIf` does not release them.
//!
//! Limits: those of [`crate::detect`] for Windows lines (aliases and functions of the line, .NET, WMI, script files); a
//! command with the same effect that no rule names (`Stop-Process` with a number, `sc delete`, `[IO.Directory]::Delete`); SQL in the
//! argument of a client. A line of a Git Bash heredoc counts as a statement, because PowerShell has no heredoc.

use std::cell::RefCell;

use partnerit_patterns::powershell::{addition_pattern, destructive_pattern_any, DestructiveKind};
use partnerit_patterns::ps_lex::{for_both_readings, groups, without_blocks};
use partnerit_patterns::RuleId;

use crate::detect::{detect_risks, windows_program_name, Dialect};
use crate::posix::PosixRisk;
use crate::powershell::{ps_args, ps_cmd, ps_cmd_index, ps_param, ps_units, stage_is_exempt, stage_names, stage_text, PsRisk, PsToken, PsWord, Quote, Stage, PS_REMOVE};

/// Adds the risks of `line` to those of its POSIX reading.
pub(crate) fn add_windows_risks(risks: &mut Vec<PosixRisk>, line: &str) {
    let mut direct = Vec::new();
    let nested = groups(line).unwrap_or_default();
    // The words behind a block belong to the command in front of it.
    let outer = without_blocks(line);
    for unit in std::iter::once(line).chain(nested.iter().map(String::as_str)).chain(outer.as_deref()).flat_map(ps_units).filter(|unit| !unit.exempt) {
        let Some(risk) = unit_risk(unit.stage, unit.piped, unit.left) else { continue };
        let words = |risk: &PsRisk| stage_text(risk.stage());
        if !direct.iter().map(words).any(|known| known.contains(&words(&risk))) {
            direct.push(risk);
        }
    }
    let (carried, unread) = carried_risks(line, &direct);
    direct.into_iter().chain(carried).for_each(|risk| add(risks, risk));
    if unread && !risks.contains(&PosixRisk::Unread) {
        risks.push(PosixRisk::Unread);
    }
}

/// The risks of the commands that another construct of `line` carries (`cmd /c`, `powershell -Command`, `Start-Process`), without
/// those that `direct`, the risks of the plain commands, shows already; and whether a part of the line could not be read.
pub(crate) fn carried_risks(line: &str, direct: &[PsRisk]) -> (Vec<PsRisk>, bool) {
    let released: Vec<Vec<String>> = ps_units(line).iter().filter(|unit| unit.exempt).map(|unit| compared(&unit.stage)).collect();
    let carried = RefCell::new(Vec::new());
    let unread = detect_risks(&for_both_readings(line), Dialect::Windows, &|words| {
        let stage: Stage = words.iter().map(|w| if *w == "," { PsToken::Comma } else { PsToken::Word(PsWord { w: w.to_string(), q: Quote::None, unclear: false }) }).collect();
        if stage_is_exempt(&stage) {
            return None;
        }
        let risk = unit_risk(stage, false, None)?;
        let label = risk.label();
        carried.borrow_mut().push(risk);
        Some(label)
    });
    let carried = carried.into_inner();
    let mut known: Vec<String> = direct.iter().map(PsRisk::label).collect();
    let all: Vec<String> = direct.iter().chain(&carried).map(PsRisk::label).collect();
    // The detector sees the plain commands too, twice and without their quotes: only a label that is not known is new. In
    // the POSIX reading a path loses its `\` and ends in the name (`C:WindowsSystem32reg`).
    let plain: String = line.to_ascii_lowercase().chars().filter(|c| !matches!(c, '`' | '\'' | '"')).collect();
    let nested_shell = ["powershell", "pwsh"].iter().any(|shell| plain.contains(shell));
    let mut out = Vec::new();
    for risk in carried {
        // The detector ends a command at a `(`, so it does not see the `-WhatIf` behind one. When the line has the name
        // once and the released command starts with the same words, it is that one; a text for another PowerShell may hide the
        // name (`-enc`).
        let words = compared(risk.stage());
        let name = command_name(risk.stage());
        if !nested_shell && released.iter().any(|own| own.starts_with(&words)) && plain.matches(name.as_str()).count() == 1 {
            continue;
        }
        // Cut off at a `(`, a command that is known already looks like another one.
        let cut = |own: &PsRisk| own.stage().iter().any(|t| matches!(t, PsToken::Word(w) if w.w.contains('('))) && compared(own.stage()) == words;
        if direct.iter().any(cut) {
            continue;
        }
        let label = risk.label();
        if !known.contains(&label) && !all.iter().any(|l| *l != label && label.ends_with(l.as_str())) {
            known.push(label);
            out.push(risk);
        }
    }
    (out, unread)
}

/// The words of a stage in the form in which both readings of a line have them: the plain name of the command, and its
/// arguments without `\`, quotes and what stands from a parenthesis on.
fn compared(stage: &[PsToken]) -> Vec<String> {
    let start = ps_cmd_index(stage).map_or(stage.len(), |i| i + 1);
    let word = |t: &PsToken| if let PsToken::Word(w) = t { w.w.to_ascii_lowercase().chars().filter(|c| !matches!(c, '\\' | '`' | '\'' | '"')).collect() } else { ",".to_string() };
    std::iter::once(command_name(stage)).chain(stage[start..].iter().map(word).take_while(|w| !w.starts_with('(') && w != "@")).collect()
}

/// `rm` is a command of both shells. The POSIX risk is measured, so it stays when both readings name the same paths;
/// when they do not (`C:\x` loses its `\` in bash), a measurement of the POSIX ones would tell of files that the command does
/// not touch, and the PowerShell risk takes its place.
fn add(risks: &mut Vec<PosixRisk>, risk: PsRisk) {
    if let PsRisk::Remove { command, stage, .. } = &risk {
        if command == "rm" {
            let start = ps_cmd_index(stage).map_or(0, |i| i + 1);
            let paths: Vec<&str> = stage[start..]
                .iter()
                .filter_map(|t| if let PsToken::Word(w) = t { Some(w) } else { None })
                .filter(|w| w.q != Quote::None || !w.w.starts_with('-'))
                .map(|w| w.w.as_str())
                .collect();
            let key = |paths: &[&str]| paths.iter().flat_map(|p| p.chars()).filter(|c| !matches!(c, '\\' | ',')).collect::<String>();
            for known in risks.iter_mut() {
                let PosixRisk::Remove { targets, .. } = known else { continue };
                let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
                if targets == paths && !paths.iter().any(|p| p.contains('\\')) {
                    return;
                }
                if key(&targets) == key(&paths) {
                    *known = PosixRisk::PowerShell(risk);
                    return;
                }
            }
        }
    }
    risks.push(PosixRisk::PowerShell(risk));
}

/// Without the path or the module in front (`C:\Windows\System32\shutdown.exe`).
fn command_name(stage: &[PsToken]) -> String {
    PsRisk::cmd_recursive(stage).unwrap_or_else(|| windows_program_name(&ps_cmd(stage)))
}

/// The risk of one pipeline stage that its parameters do not release.
fn unit_risk(stage: Stage, piped: bool, left: Option<Stage>) -> Option<PsRisk> {
    let name = command_name(&stage);
    // `(Stop-Service x)`: the detector reads it without the parenthesis. A name with a space is a text, for example a
    // here-string that is written to a file.
    if name.is_empty() || name.contains(|c: char| c == '(' || c.is_whitespace()) {
        return None;
    }
    let args = &stage[ps_cmd_index(&stage)? + 1..];
    if PS_REMOVE.contains(&name.as_str()) {
        let parsed = ps_args(&stage);
        let flagged = ps_param(&parsed, &["recurse"]).is_some() || ps_param(&parsed, &["force"]).is_some() || PsRisk::cmd_recursive(&stage).is_some();
        // Without a path it can only remove what a pipe gives it (`rm` and `rmdir` are left out: `xargs rm`).
        let fed = !matches!(name.as_str(), "rm" | "rmdir") && parsed.positional.is_empty() && ps_param(&parsed, &["path", "literalpath", "lp", "pspath"]).is_none();
        let piped = piped || fed;
        return (piped || flagged).then_some(PsRisk::Remove { command: name, piped, flagged, stage, left });
    }
    let args_text = stage_names(args);
    let found = pattern(&name).or_else(|| {
        let whole = pattern(&format!("{name}{args_text}"))?;
        // With another command in front the arguments alone match: they only speak of it.
        pattern(&format!("x{args_text}")).is_none().then_some(whole)
    });
    // `Get-Process node | Stop-Process`
    let (rule, kind) = found.or_else(|| piped.then(|| addition_pattern(&format!("| {name}"))).flatten())?;
    let first = args_text.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
    let label = match name.as_str() {
        "reg" | "wevtutil" | "vssadmin" | "wbadmin" => format!("{name} {first}"),
        "net" => "net user /delete".into(),
        _ => name,
    };
    Some(PsRisk::Destructive { kind, rule, label, stage, left })
}

/// The driver's expressions, then the port's.
fn pattern(text: &str) -> Option<(RuleId, DestructiveKind)> {
    destructive_pattern_any(&[&format!(" {text}"), text]).or_else(|| addition_pattern(text))
}
