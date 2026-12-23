//! PowerShell scanner and classifier. Port of `psScan`, `psStatements`, `stageText`,
//! `psCmdIndex`, `psCmd`, `psArgs`, `psParam` and `psClassify` of blast-radius
//! (`blast-radius.mjs:859-1064`). Enough to pull commands and arguments out of a line; it does not
//! evaluate anything.

use partnerit_patterns::powershell::{destructive_pattern_any, DestructiveKind};
use partnerit_patterns::ps_lex::{comment_at, continuation_at, groups, is_dash, is_space, literal_at, plain_dashes};
use partnerit_patterns::RuleId;

use crate::cloud::CloudRisk;
use crate::shell::is_js_line_terminator;

/// How a word was quoted (the first quote of the word counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quote {
    None,
    Single,
    Double,
}

impl Quote {
    /// The original's `q`: `""`, `"'"` or `'"'`.
    pub fn as_str(self) -> &'static str {
        match self {
            Quote::None => "",
            Quote::Single => "'",
            Quote::Double => "\"",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsWord {
    pub w: String,
    pub q: Quote,
}

/// A statement separator: newline (also for `\r`), `;` (also for `&&` and `||`), `{`, `}`, `|`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsSep {
    Newline,
    Semicolon,
    Open,
    Close,
    Pipe,
}

impl PsSep {
    pub fn as_str(self) -> &'static str {
        match self {
            PsSep::Newline => "\n",
            PsSep::Semicolon => ";",
            PsSep::Open => "{",
            PsSep::Close => "}",
            PsSep::Pipe => "|",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsToken {
    Word(PsWord),
    Sep(PsSep),
    Comma,
}

/// A pipeline stage: words and commas.
pub type Stage = Vec<PsToken>;

/// `psScan(text)`.
///
/// Deliberate difference: strings (with typographic quotes and here-strings), comments (`<# … #>` too), line ends and the
/// escape character are read as PowerShell reads them ([`partnerit_patterns::ps_lex`]). In the original a command could
/// stand behind an apostrophe in a comment or a here-string, or behind a typographic quote, and not be found.
pub fn ps_scan(text: &str) -> Vec<PsToken> {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut q = Quote::None;
    let push = |out: &mut Vec<PsToken>, cur: &mut Option<String>, q: &mut Quote| {
        if let Some(w) = cur.take() {
            out.push(PsToken::Word(PsWord { w, q: *q }));
            *q = Quote::None;
        }
    };
    let mut i = 0;
    while i < n {
        let c = t[i];
        // After a parenthesis `#` starts a comment, although the original's words go on there.
        let in_word = cur.is_some() && !matches!(t[i - 1], '(' | ')');
        if let Some(string) = literal_at(&t, i) {
            cur.get_or_insert_with(String::new).push_str(&string.content);
            if q == Quote::None {
                q = if string.double { Quote::Double } else { Quote::Single };
            }
            i = string.end;
            continue;
        } else if let Some(end) = continuation_at(&t, i) {
            push(&mut out, &mut cur, &mut q);
            i = end;
            continue;
        } else if let Some(end) = comment_at(&t, i, in_word) {
            push(&mut out, &mut cur, &mut q);
            i = end;
            continue;
        } else if c == '`' && i + 1 < n {
            // An escaped character separates and opens nothing. The word keeps the escape: `ps_value` measures no such word.
            cur.get_or_insert_with(String::new).extend([c, t[i + 1]]);
            i += 1;
        } else if matches!(c, '\n' | '\r' | ';' | '{' | '}') {
            push(&mut out, &mut cur, &mut q);
            out.push(PsToken::Sep(match c {
                '\n' | '\r' => PsSep::Newline,
                ';' => PsSep::Semicolon,
                '{' => PsSep::Open,
                _ => PsSep::Close,
            }));
        } else if (c == '&' && t.get(i + 1) == Some(&'&')) || (c == '|' && t.get(i + 1) == Some(&'|')) {
            push(&mut out, &mut cur, &mut q);
            out.push(PsToken::Sep(PsSep::Semicolon));
            i += 1;
        } else if c == '|' {
            push(&mut out, &mut cur, &mut q);
            out.push(PsToken::Sep(PsSep::Pipe));
        } else if c == ',' {
            push(&mut out, &mut cur, &mut q);
            out.push(PsToken::Comma);
        } else if is_space(c) {
            push(&mut out, &mut cur, &mut q);
        } else {
            cur.get_or_insert_with(String::new).push(c);
        }
        i += 1;
    }
    push(&mut out, &mut cur, &mut q);
    out
}

/// `psStatements(text)`: statements, each a list of non-empty pipeline stages.
pub fn ps_statements(text: &str) -> Vec<Vec<Stage>> {
    let mut statements = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();
    let mut words: Stage = Vec::new();
    let finish = |stages: &mut Vec<Stage>, statements: &mut Vec<Vec<Stage>>| {
        if stages.iter().any(|s| !s.is_empty()) {
            statements.push(stages.drain(..).filter(|s| !s.is_empty()).collect());
        }
        stages.clear();
    };
    for t in ps_scan(text) {
        match t {
            PsToken::Sep(PsSep::Pipe) => stages.push(std::mem::take(&mut words)),
            PsToken::Sep(_) => {
                stages.push(std::mem::take(&mut words));
                finish(&mut stages, &mut statements);
            }
            other => words.push(other),
        }
    }
    stages.push(words);
    finish(&mut stages, &mut statements);
    statements
}

/// `stageText(stage)`.
pub fn stage_text(stage: &[PsToken]) -> String {
    stage
        .iter()
        .map(|t| match t {
            PsToken::Comma => ",",
            PsToken::Word(w) => w.w.as_str(),
            PsToken::Sep(s) => s.as_str(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// [`stage_text`] with the words as PowerShell compares them ([`plain`]), after a space.
pub(crate) fn stage_names(stage: &[PsToken]) -> String {
    let words = stage.iter().map(|t| match t {
        PsToken::Word(w) => plain(w),
        other => stage_text(std::slice::from_ref(other)),
    });
    words.fold(String::new(), |line, w| line + " " + &w)
}

/// `psCmdIndex(stage)`: the command word, skipping the call operators `&` and `.`.
pub fn ps_cmd_index(stage: &[PsToken]) -> Option<usize> {
    stage.iter().position(|t| match t {
        PsToken::Word(w) => !(w.q == Quote::None && (w.w == "&" || w.w == ".")),
        _ => false,
    })
}

/// A word as PowerShell compares names: without the escape character of an unquoted word, with `-` for every dash.
fn plain(w: &PsWord) -> String {
    let text = plain_dashes(&w.w);
    if w.q == Quote::None { text.replace('`', "") } else { text }
}

/// `psCmd(stage)`: the command name in lower case, without `.exe` (deliberate difference: read by [`plain`]).
pub fn ps_cmd(stage: &[PsToken]) -> String {
    let word = ps_cmd_index(stage).and_then(|i| match &stage[i] {
        PsToken::Word(w) => Some(plain(w)),
        _ => None,
    });
    let lower = word.unwrap_or_default().to_lowercase();
    lower.strip_suffix(".exe").map(str::to_string).unwrap_or(lower)
}

/// Arguments of a stage. Named parameters keep the order of first appearance (a repeated name
/// replaces the value in place, like a JavaScript object key).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsArgs {
    pub params: Vec<(String, Vec<PsWord>)>,
    pub positional: Vec<Vec<PsWord>>,
}

const PS_SWITCHES: [&str; 10] = ["recurse", "force", "confirm", "whatif", "verbose", "debug", "passthru", "asjob", "nowait", "includeinput"];
const RECURSE_FORCE_PREFIXES: [&str; 9] = ["r", "re", "rec", "recu", "recur", "recurs", "fo", "for", "forc"];

/// `/^-([A-Za-z][\w]*)(?::(.*))?$/`: name and the value after `:` (deliberate difference: any dash of PowerShell, and an
/// escape character in the name).
fn parameter(w: &str) -> Option<(String, Option<String>)> {
    let rest = w.strip_prefix(is_dash)?;
    let (name, value) = rest.split_at(rest.find(':').unwrap_or(rest.len()));
    let rest = &format!("{}{value}", name.replace('`', ""));
    let mut chars = rest.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return None,
    }
    let end = rest.char_indices().find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_')).map(|(i, _)| i).unwrap_or(rest.len());
    let name = rest[..end].to_string();
    let tail = &rest[end..];
    if tail.is_empty() {
        return Some((name, None));
    }
    let value = tail.strip_prefix(':')?;
    if value.chars().any(is_js_line_terminator) {
        return None;
    }
    Some((name, Some(value.to_string())))
}

/// `psArgs(stage)`.
pub fn ps_args(stage: &[PsToken]) -> PsArgs {
    let start = ps_cmd_index(stage).map(|i| i + 1).unwrap_or(0);
    let toks = &stage[start..];
    let word = |i: usize| match &toks[i] {
        PsToken::Word(w) => w.clone(),
        _ => unreachable!("value() starts on a word"),
    };
    let is_comma = |i: usize| matches!(toks.get(i), Some(PsToken::Comma));
    // `value(i)`: a word and the words joined to it by commas.
    let value = |mut i: usize| -> (Vec<PsWord>, usize) {
        let mut vals = vec![word(i)];
        while is_comma(i + 1) && i + 2 < toks.len() && !is_comma(i + 2) {
            vals.push(word(i + 2));
            i += 2;
        }
        (vals, i)
    };
    let mut args = PsArgs::default();
    let set = |args: &mut PsArgs, name: String, vals: Vec<PsWord>| match args.params.iter_mut().find(|(k, _)| *k == name) {
        Some(slot) => slot.1 = vals,
        None => args.params.push((name, vals)),
    };
    let mut i = 0;
    while i < toks.len() {
        let PsToken::Word(t) = &toks[i] else {
            i += 1;
            continue;
        };
        let m = if t.q == Quote::None { parameter(&t.w) } else { None };
        if let Some((name, inline)) = m {
            let name = name.to_lowercase();
            if let Some(v) = inline {
                set(&mut args, name, vec![PsWord { w: v, q: Quote::None }]);
            } else if PS_SWITCHES.contains(&name.as_str()) || RECURSE_FORCE_PREFIXES.contains(&name.as_str()) {
                set(&mut args, name, Vec::new());
            } else if i + 1 < toks.len() && !is_comma(i + 1) {
                let (vals, next) = value(i + 1);
                set(&mut args, name, vals);
                i = next;
            } else {
                set(&mut args, name, Vec::new());
            }
        } else {
            let (vals, next) = value(i);
            args.positional.push(vals);
            i = next;
        }
        i += 1;
    }
    args
}

/// `psParam(args, ...names)`: the value of a parameter, accepting PowerShell's unambiguous
/// prefixes (`-Rec`, and `-r` for `-Recurse`).
pub fn ps_param<'a>(args: &'a PsArgs, names: &[&str]) -> Option<&'a [PsWord]> {
    for n in names {
        for (k, v) in &args.params {
            if k == n || (n.starts_with(k.as_str()) && (k.chars().count() >= 2 || *n == "recurse")) {
                return Some(v);
            }
        }
    }
    None
}

/// A risky PowerShell statement stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsRisk {
    /// A removal command with `-Recurse`/`-Force`, or behind a pipe.
    Remove { command: String, piped: bool, flagged: bool, stage: Stage, left: Option<Stage> },
    /// A stage matching `DESTRUCTIVE_PATTERNS` of `rdp.sh`.
    Destructive { kind: DestructiveKind, rule: RuleId, label: String, stage: Stage, left: Option<Stage> },
    /// A dangerous command of a cluster or cloud client ([`crate::cloud`]). Not in the original and never produced by
    /// [`ps_classify`]: [`crate::guard::assess_powershell`] adds it.
    Cloud(CloudRisk),
}

impl PsRisk {
    /// The original's `kind`: `ps-remove` or `ps-<kind>`.
    pub fn kind(&self) -> String {
        self.kind_name().into()
    }

    pub(crate) fn kind_name(&self) -> &'static str {
        match self {
            PsRisk::Remove { .. } => "ps-remove",
            PsRisk::Destructive { kind, .. } => match kind {
                DestructiveKind::Disk => "ps-disk",
                DestructiveKind::Computer => "ps-computer",
                DestructiveKind::Service => "ps-service",
                DestructiveKind::Ad => "ps-ad",
                DestructiveKind::Registry => "ps-reg",
                DestructiveKind::Other => "ps-other",
            },
            PsRisk::Cloud(risk) => risk.effect.kind(),
        }
    }

    /// `rd`, `rmdir`, `del` or `erase` with the `/s` of `cmd`, which removes a tree: its name. The switches may be written
    /// together, also directly behind the name (`rd /s/q`, `rd/s/q`). Only [`crate::windows_local`] holds a command for it.
    pub(crate) fn cmd_recursive(stage: &[PsToken]) -> Option<String> {
        let cmd = ps_cmd(stage);
        let (name, joined) = cmd.split_once('/').unwrap_or((&cmd, ""));
        let recursive = |switches: &str| switches.split('/').any(|s| s.eq_ignore_ascii_case("s"));
        let own = |t: &PsToken| matches!(t, PsToken::Word(w) if w.q == Quote::None && w.w.strip_prefix('/').is_some_and(recursive));
        (matches!(name, "rd" | "rmdir" | "del" | "erase") && (recursive(joined) || stage.iter().any(own))).then(|| name.to_string())
    }

    pub fn label(&self) -> String {
        match self {
            PsRisk::Remove { command, piped: true, .. } => format!("… | {command}"),
            PsRisk::Remove { command, stage, .. } if PsRisk::cmd_recursive(stage).is_some() => format!("{command} /s"),
            PsRisk::Remove { command, flagged, .. } => format!("{command}{}", if *flagged { " -Recurse/-Force" } else { "" }),
            PsRisk::Destructive { label, .. } => label.clone(),
            PsRisk::Cloud(risk) => risk.label(),
        }
    }

    pub fn stage(&self) -> &[PsToken] {
        match self {
            PsRisk::Remove { stage, .. } | PsRisk::Destructive { stage, .. } => stage,
            PsRisk::Cloud(_) => &[],
        }
    }

    /// The stage before this one in the pipeline (what feeds a piped removal).
    pub fn left(&self) -> Option<&[PsToken]> {
        match self {
            PsRisk::Remove { left, .. } | PsRisk::Destructive { left, .. } => left.as_deref(),
            PsRisk::Cloud(_) => None,
        }
    }
}

pub(crate) const PS_REMOVE: [&str; 7] = ["remove-item", "ri", "rm", "rmdir", "rd", "del", "erase"];

/// Whether a stage's own (unquoted) words carry `-WhatIf` (or `-WhatIf:$true`), or the stage is
/// `shutdown … /a`.
///
/// Deliberate difference: the original tests the statement's text, with
/// `/(^|\s)-whatif(:\$true)?(\s|$)/i` and `/^\s*shutdown(\.exe)?\s.*\s\/a(\s|$)/i`, so a `-WhatIf`
/// in a quoted string or in another stage of the pipeline released the statement, and the abort
/// needed a word between `shutdown` and `/a` (`shutdown /a` alone was held while the driver's guard
/// let it pass). Here only the stage's own parameters count, as in the port's guard
/// (`partnerit_patterns::powershell::destructive_hit`).
/// `-WhatIf` does not release the `rd /s` of `cmd`, which does not know it (job-rfwz; as in the port's guard).
/// Words after a `<#` that the scanner did not take for a comment (in the middle of a word, or without its end) do not
/// count.
pub(crate) fn stage_is_exempt(stage: &[PsToken]) -> bool {
    let own: Vec<String> = stage
        .iter()
        .filter_map(|t| if let PsToken::Word(w) = t { Some(w) } else { None })
        .take_while(|w| !(w.q == Quote::None && w.w.contains("<#")))
        .filter(|w| w.q == Quote::None)
        .map(|w| w.w.to_ascii_lowercase())
        .collect();
    let words = || own.iter().map(String::as_str);
    let whatif = words().any(|w| w == "-whatif" || w == "-whatif:$true");
    let cmd = ps_cmd(stage);
    let abort = (cmd == "shutdown" || cmd.ends_with("\\shutdown") || cmd.ends_with("/shutdown")) && words().any(|w| w == "/a");
    (whatif && PsRisk::cmd_recursive(stage).is_none()) || abort
}

/// A stage cut at each unquoted `&` word that follows a command word (PowerShell 7's background
/// operator, `cmd.exe`'s command separator); a leading `&` is the call operator and stays.
///
/// Deliberate difference: the original's scanner does not split there, so
/// `shutdown /r & shutdown /a` was one stage, released by the abort.
fn split_background(stage: &[PsToken]) -> Vec<Stage> {
    let mut parts: Vec<Stage> = vec![Vec::new()];
    for t in stage {
        let last = parts.last_mut().expect("at least one part");
        let is_amp = matches!(t, PsToken::Word(w) if w.q == Quote::None && w.w == "&");
        if is_amp && last.iter().any(|x| matches!(x, PsToken::Word(_))) {
            parts.push(Vec::new());
        } else {
            last.push(t.clone());
        }
    }
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}

/// The pipeline stages of a text as commands, cut at a background `&` too: the stage, whether it is behind a pipe, and the
/// stage before it in the pipeline.
pub(crate) fn ps_units(text: &str) -> Vec<(Stage, bool, Option<Stage>)> {
    let mut units = Vec::new();
    for stages in ps_statements(text) {
        for (s, stage) in stages.iter().enumerate() {
            for (k, part) in split_background(stage).into_iter().enumerate() {
                let piped = s > 0 && k == 0;
                // What feeds a piped stage is the last command of the stage before it.
                let left = if piped { split_background(&stages[s - 1]).pop() } else { None };
                units.push((part, piped, left));
            }
        }
    }
    units
}

/// `psClassify(text)`: risky statement stages.
///
/// Deliberate difference: the original skips a whole statement when its text carries `-WhatIf` or
/// `shutdown … /a`; here only the stage that carries it as its own parameter is skipped
/// ([`stage_is_exempt`]), and a stage is cut at a background `&` ([`split_background`]), so the
/// classifier finds the risks the port's guard refuses (`… -Recurse -Force | Out-Null -WhatIf`).
///
/// Deliberate difference: a command in the parentheses of another one is also classified on its own
/// ([`partnerit_patterns::ps_lex::groups`]). A `-WhatIf` of the outer one does not release it, and a removal there
/// is found although `(` stands at its name.
pub fn ps_classify(text: &str) -> Vec<PsRisk> {
    let Some(nested) = groups(text) else {
        // Too much to read: nothing is released.
        return classify_flat(text, false);
    };
    let mut risks = classify_flat(text, true);
    for risk in nested.iter().flat_map(|group| classify_flat(group, true)) {
        // The outer command, or an inner one, already shows it.
        let words = stage_text(risk.stage());
        if !risks.iter().map(|known| stage_text(known.stage())).any(|known| known.contains(&words) || words.contains(&known)) {
            risks.push(risk);
        }
    }
    risks
}

/// [`ps_classify`] without the nested commands.
fn classify_flat(text: &str, release: bool) -> Vec<PsRisk> {
    let mut risks = Vec::new();
    for (stage, piped, left) in ps_units(text) {
        if release && stage_is_exempt(&stage) {
            continue;
        }
        let stage = &stage;
        let cmd = ps_cmd(stage);
        let text1 = stage_text(stage);
        if PS_REMOVE.contains(&cmd.as_str()) {
            let args = ps_args(stage);
            let flagged = ps_param(&args, &["recurse"]).is_some() || ps_param(&args, &["force"]).is_some();
            if piped || flagged {
                risks.push(PsRisk::Remove { command: cmd, piped, flagged, stage: stage.clone(), left });
            }
            continue;
        }
        // Deliberate difference: the original tests its JavaScript copies of the expressions;
        // this uses partnerit-patterns, i.e. the driver's grep semantics (line by line, glibc spaces
        // and case folding). They differ only on unusual characters inside a stage.
        let spaced = format!(" {text1}");
        // The third text is deliberately added: the words as PowerShell compares them ([`plain`]).
        let names = stage_names(stage);
        if let Some((rule, kind)) = destructive_pattern_any(&[&spaced, &text1, &names]) {
            let first = text1.split(' ').next().unwrap_or("");
            let label = format!("{first}{}", if cmd == "reg" { " delete" } else { "" });
            risks.push(PsRisk::Destructive { kind, rule, label, stage: stage.clone(), left });
        }
    }
    risks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        ps_classify(text).iter().map(PsRisk::kind).collect()
    }

    #[test]
    fn statements_and_stages() {
        let st = ps_statements("Get-ChildItem C:\\x | Remove-Item; Get-Date && Get-Host");
        assert_eq!(st.len(), 3);
        assert_eq!(st[0].len(), 2);
        assert_eq!(stage_text(&st[0][1]), "Remove-Item");
    }

    #[test]
    fn args_and_abbreviations() {
        let st = ps_statements("Stop-Service -Name W3SVC,WAS -Force -Rec:$true x");
        let a = ps_args(&st[0][0]);
        assert_eq!(a.params[0].0, "name");
        assert_eq!(a.params[0].1.iter().map(|w| w.w.as_str()).collect::<Vec<_>>(), ["W3SVC", "WAS"]);
        assert!(ps_param(&a, &["force"]).is_some());
        assert_eq!(ps_param(&a, &["recurse"]).unwrap()[0].w, "$true");
        assert_eq!(a.positional.len(), 1);
        let r = ps_args(&ps_statements("ri x -r")[0][0]);
        assert!(ps_param(&r, &["recurse"]).is_some());
    }

    // Ported from blast-radius.test.ts, "rdp: exec/type zbieżne z guard_ps, -WhatIf per instrukcja".
    #[test]
    fn whatif_per_statement() {
        assert_eq!(kinds("Remove-Item .\\stare -Recurse -WhatIf:$false"), ["ps-remove"]);
        assert!(kinds("Remove-Item .\\stare -Recurse -WhatIf:$true").is_empty());
        assert!(kinds("Remove-Item C:\\x -Recurse -WhatIf").is_empty());
        assert_eq!(kinds("Get-ChildItem C:\\x -WhatIf; Remove-Item C:\\y -Recurse -Force"), ["ps-remove"]);
        assert_eq!(kinds("Stop-Service W3SVC -Force"), ["ps-service"]);
        assert!(kinds("Get-Date").is_empty());
        assert!(kinds("Get-Service W3SVC | Format-Table").is_empty());
        assert!(kinds("shutdown /r /a").is_empty());
    }

    // Deliberate differences: the exemption belongs to the stage that carries it.
    #[test]
    fn whatif_and_abort_per_stage() {
        assert!(kinds("shutdown /a").is_empty());
        assert!(kinds("shutdown.exe /a").is_empty());
        assert_eq!(kinds("Remove-Item C:\\x -Recurse -Force | Out-Null -WhatIf"), ["ps-remove"]);
        assert_eq!(kinds("Get-ChildItem C:\\x -WhatIf | Remove-Item"), ["ps-remove"]);
        assert!(kinds("Get-ChildItem C:\\x | Remove-Item -WhatIf").is_empty());
        assert_eq!(kinds("Stop-Service W3SVC \"-WhatIf\""), ["ps-service"]);
        assert_eq!(kinds("shutdown /r & shutdown /a"), ["ps-computer"]);
        assert_eq!(kinds("net user bob /delete & shutdown /a"), ["ps-ad"]);
        // A leading `&` is the call operator.
        assert_eq!(kinds("& Stop-Service W3SVC"), ["ps-service"]);
        let r = ps_classify("Get-ChildItem C:\\x & Get-Date | Remove-Item");
        assert_eq!(r.len(), 1);
        assert_eq!(stage_text(r[0].left().unwrap()), "Get-Date");
    }

    #[test]
    fn labels() {
        let r = ps_classify("Get-ChildItem C:\\x | Remove-Item");
        assert_eq!(r[0].label(), "… | remove-item");
        assert_eq!(stage_text(r[0].left().unwrap()), "Get-ChildItem C:\\x");
        assert_eq!(ps_classify("reg delete HKLM\\Software\\X /f")[0].label(), "reg delete");
        assert_eq!(ps_classify("Remove-Item C:\\x -Recurse")[0].label(), "remove-item -Recurse/-Force");
    }
}
