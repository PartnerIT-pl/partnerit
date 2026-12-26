//! PowerShell scanner and classifier. Port of `psScan`, `psStatements`, `stageText`,
//! `psCmdIndex`, `psCmd`, `psArgs`, `psParam` and `psClassify` of blast-radius
//! (`blast-radius.mjs:859-1064`). Enough to pull commands and arguments out of a line; it does not
//! evaluate anything.

use partnerit_patterns::powershell::{destructive_pattern_any, is_cmdlet, DestructiveKind};
use partnerit_patterns::ps_lex::{braced_variable_at, comment_at, continuation_at, doubtful, groups, is_dash, is_space, literal_at, other_reading, outer_commands, plain_dashes, without_blocks, without_groups, words_before_command};
use partnerit_patterns::{RuleId, PS_UNREAD_RULE};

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
    /// PowerShell does not read the word as the one value `w`: more stands behind its string (`'a'b` is two arguments), the string
    /// has no end, or what stands beside it is no plain text. Deliberate difference (job-srxt): the original measures `w`, for
    /// example `C:\x\its` for `'C:\x\it’s'`, whose string ends at the typographic quote. Only the measurement asks for this.
    pub unclear: bool,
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
    let mut unclear = false;
    let push = |out: &mut Vec<PsToken>, cur: &mut Option<String>, q: &mut Quote, unclear: &mut bool| {
        if let Some(w) = cur.take() {
            out.push(PsToken::Word(PsWord { w, q: *q, unclear: std::mem::take(unclear) }));
            *q = Quote::None;
        }
    };
    // The word has characters outside quotes: a string that starts a word is a whole one for PowerShell, so a comment may follow.
    let mut bare = false;
    // It starts with one, and is a single argument whatever follows.
    let mut bare_start = false;
    let mut i = 0;
    while i < n {
        let c = t[i];
        // After a parenthesis `#` starts a comment, although the original's words go on there.
        let in_word = cur.is_some() && bare && !matches!(t[i - 1], '(' | ')');
        if let Some(string) = literal_at(&t, i) {
            bare &= cur.is_some();
            let known = if string.double { Quote::Double } else { Quote::Single };
            // More behind another string, strings of two kinds, no last quote, or no plain text in front.
            unclear |= !string.closed || if q == Quote::None { cur.as_deref().is_some_and(|w| w.contains(['$', '`', '(', '@']) || w.starts_with(is_dash)) } else { !bare_start || q != known };
            if q == Quote::None {
                (q, bare_start) = (known, cur.is_some());
            }
            cur.get_or_insert_with(String::new).push_str(&string.content);
            i = string.end;
            continue;
        } else if let Some(end) = braced_variable_at(&t, i) {
            unclear |= q != Quote::None;
            cur.get_or_insert_with(String::new).extend(&t[i..end]);
            bare = true;
            i = end;
            continue;
        } else if let Some(end) = continuation_at(&t, i) {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            i = end;
            continue;
        } else if let Some(end) = comment_at(&t, i, in_word) {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            i = end;
            continue;
        } else if c == '`' && i + 1 < n {
            // An escaped character separates and opens nothing. The word keeps the escape: `ps_value` measures no such word.
            cur.get_or_insert_with(String::new).extend([c, t[i + 1]]);
            unclear |= q != Quote::None;
            bare = true;
            i += 1;
        } else if matches!(c, '\n' | '\r' | ';' | '{' | '}') {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            out.push(PsToken::Sep(match c {
                '\n' | '\r' => PsSep::Newline,
                ';' => PsSep::Semicolon,
                '{' => PsSep::Open,
                _ => PsSep::Close,
            }));
        } else if (c == '&' && t.get(i + 1) == Some(&'&')) || (c == '|' && t.get(i + 1) == Some(&'|')) {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            out.push(PsToken::Sep(PsSep::Semicolon));
            i += 1;
        } else if c == '|' {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            out.push(PsToken::Sep(PsSep::Pipe));
        } else if c == ',' {
            push(&mut out, &mut cur, &mut q, &mut unclear);
            out.push(PsToken::Comma);
        } else if is_space(c) {
            push(&mut out, &mut cur, &mut q, &mut unclear);
        } else {
            cur.get_or_insert_with(String::new).push(c);
            unclear |= q != Quote::None && (!bare_start || matches!(c, '$' | '(' | ')' | '@'));
            bare = true;
        }
        i += 1;
    }
    push(&mut out, &mut cur, &mut q, &mut unclear);
    out
}

/// `psStatements(text)`: statements, each a list of non-empty pipeline stages.
///
/// Deliberate difference: a pipeline goes on after a line end behind `|` or a comma, and on a line that starts with `|`, as in
/// PowerShell. In the original the command on the next line was one of its own, without what feeds it.
pub fn ps_statements(text: &str) -> Vec<Vec<Stage>> {
    statements_in_blocks(text).into_iter().map(|(stages, _)| stages).collect()
}

/// [`ps_statements`], and whether each stands in a block that `ForEach-Object` runs for what the pipeline gives it.
fn statements_in_blocks(text: &str) -> Vec<(Vec<Stage>, bool)> {
    let mut statements = Vec::new();
    // The open blocks, and whether each is one of `ForEach-Object`.
    let mut blocks: Vec<bool> = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();
    let mut words: Stage = Vec::new();
    let finish = |stages: &mut Vec<Stage>, statements: &mut Vec<(Vec<Stage>, bool)>, blocks: &[bool]| {
        if stages.iter().any(|s| !s.is_empty()) {
            statements.push((stages.drain(..).filter(|s| !s.is_empty()).collect(), blocks.contains(&true)));
        }
        stages.clear();
    };
    // The last statement ended at a line end.
    let mut line_end = false;
    for t in ps_scan(text) {
        match t {
            PsToken::Sep(PsSep::Newline) if (words.is_empty() && (line_end || !stages.is_empty())) || words.last() == Some(&PsToken::Comma) => continue,
            PsToken::Sep(PsSep::Pipe) if line_end && words.is_empty() && stages.is_empty() => stages = statements.pop().map(|(stages, _)| stages).unwrap_or_default(),
            PsToken::Sep(PsSep::Pipe) => stages.push(std::mem::take(&mut words)),
            PsToken::Sep(sep) => {
                let name = ps_cmd(&words);
                let repeats = sep == PsSep::Open && (matches!(name.as_str(), "foreach-object" | "-process" | "-parallel") || (matches!(name.as_str(), "%" | "foreach") && !stages.is_empty()));
                stages.push(std::mem::take(&mut words));
                finish(&mut stages, &mut statements, &blocks);
                match sep {
                    PsSep::Open => blocks.push(repeats),
                    PsSep::Close => drop(blocks.pop()),
                    _ => {}
                }
                line_end = sep == PsSep::Newline;
                continue;
            }
            other => words.push(other),
        }
        line_end = false;
    }
    stages.push(words);
    finish(&mut stages, &mut statements, &blocks);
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
                set(&mut args, name, vec![PsWord { w: v, q: Quote::None, unclear: false }]);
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
    /// A part of the text cannot be read, so what it does is not known. Like `Cloud`, never produced by [`ps_classify`].
    pub(crate) fn unread() -> PsRisk {
        PsRisk::Destructive { kind: DestructiveKind::Other, rule: PS_UNREAD_RULE, label: crate::posix::PosixRisk::Unread.label(), stage: Vec::new(), left: None }
    }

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
    /// together, also directly behind the name (`rd /s/q`, `rd/s/q`).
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
/// count. Neither does an element of a list (`Stop-Service x, -WhatIf`), a word behind `--`, and for `/a` the value of another
/// switch or the target of a redirection (`shutdown /r /c /a`).
pub(crate) fn stage_is_exempt(stage: &[PsToken]) -> bool {
    // Each unquoted word, with the token before it (`,` for a comma, nothing for a string).
    let mut own: Vec<(String, String)> = Vec::new();
    let mut before = String::new();
    for t in stage {
        let text = match t {
            PsToken::Word(w) if w.q == Quote::None && (w.w.contains("<#") || w.w == "--") => break,
            PsToken::Word(w) if w.q == Quote::None => w.w.to_ascii_lowercase(),
            PsToken::Word(_) => String::new(),
            _ => ",".into(),
        };
        own.push((text.clone(), std::mem::replace(&mut before, text)));
    }
    let whatif = own.iter().any(|(w, before)| (w == "-whatif" || w == "-whatif:$true") && before != ",");
    let cmd = ps_cmd(stage);
    let value_of = |before: &str| before == "," || before.ends_with('>') || matches!(before, "/c" | "/d" | "/m" | "/t" | "-c" | "-d" | "-m" | "-t");
    let abort = (cmd == "shutdown" || cmd.ends_with("\\shutdown") || cmd.ends_with("/shutdown")) && own.iter().any(|(w, before)| w == "/a" && !value_of(before));
    // Deliberate difference: only commands of PowerShell know `-WhatIf`; a program takes it for an argument of its own.
    let name = cmd.rsplit(['\\', '/']).next().unwrap_or(&cmd);
    let cmdlet = is_cmdlet(name) || matches!(name.trim_end_matches(".exe"), "powershell" | "pwsh");
    (whatif && cmdlet && PsRisk::cmd_recursive(stage).is_none()) || abort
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

/// One pipeline stage of a text as a command.
pub(crate) struct Unit {
    /// Its words, from the command word on ([`command_stage`]).
    pub stage: Stage,
    /// It stands behind a `|`, or gets what a pipeline finds in a block of `ForEach-Object`.
    pub piped: bool,
    /// The stage before it in the pipeline.
    pub left: Option<Stage>,
    /// Its own parameters release it ([`stage_is_exempt`]); those in parentheses do not.
    pub exempt: bool,
}

/// The pipeline stages of a text as commands, cut at a background `&` too. A command keeps the parameters behind its
/// parentheses; the commands inside are not read here ([`groups`]).
pub(crate) fn ps_units(text: &str) -> Vec<Unit> {
    let cut = |text: &str| {
        let mut units = Vec::new();
        for (stages, repeated) in statements_in_blocks(text) {
            for (s, stage) in stages.iter().enumerate() {
                for (k, part) in split_background(stage).into_iter().enumerate() {
                    let piped = s > 0 && k == 0;
                    // What feeds a piped stage is the last command of the stage before it.
                    let left = if piped { split_background(&stages[s - 1]).pop() } else { None };
                    let stage = command_stage(part);
                    // Deliberate difference: a command in the block of `ForEach-Object` that uses a variable gets what the pipeline
                    // finds, like one behind the `|`. (With `-Recurse` or `-Force` it is a removal of its own, as in the original.)
                    let flagged = || ps_param(&ps_args(&stage), &["recurse"]).is_some() || ps_param(&ps_args(&stage), &["force"]).is_some();
                    let piped = piped || (repeated && !flagged() && stage.iter().any(|t| matches!(t, PsToken::Word(w) if w.w.contains('$'))));
                    units.push(Unit { exempt: stage_is_exempt(&stage), stage, piped, left });
                }
            }
        }
        units
    };
    let mut units = cut(outer_commands(text).as_deref().unwrap_or(text));
    if let Some(own) = without_groups(text).map(|text| cut(&text)).filter(|own| own.len() == units.len()) {
        units.iter_mut().zip(own).for_each(|(unit, own)| unit.exempt = own.exempt);
    }
    units
}

/// A stage from its command word on: without the assignment in front of it (`$x = …`, `[string]$x += …`: the right side is a
/// command), `return`, `throw` and `exit`, and what `cmd.exe` lets stand there (`@`, `call`, `if exist PATH`, `for … do`).
/// A string behind an assignment is a value, so that stage stays as it is.
///
/// Deliberate difference: the original takes the first word of the stage, so an assignment hid the command.
fn command_stage(stage: Stage) -> Stage {
    let mut at = 0;
    let mut glued: Option<PsWord> = None;
    loop {
        let first = match (&glued, stage.get(at)) {
            (Some(w), _) => w.clone(),
            (None, Some(PsToken::Word(w))) => w.clone(),
            _ => return stage,
        };
        if first.q != Quote::None {
            if at > 0 || glued.is_some() {
                return stage;
            }
            break;
        }
        if first.w.starts_with(['$', '[']) {
            // The first `=` outside the words before it: `$x = …`, `$a, $b = …`, `$x=…`.
            let Some((k, rest)) = (at..stage.len()).find_map(|k| match (&stage[k], &glued) {
                (PsToken::Word(_), Some(w)) if k == at => assigned(&w.w).map(|rest| (k, rest)),
                (PsToken::Word(w), _) if w.q == Quote::None => assigned(&w.w).map(|rest| (k, rest)),
                // `$x='a'` is one word.
                (PsToken::Word(w), _) if k == at || w.w.starts_with('$') => assigned(&w.w).map(|_| (stage.len(), String::new())),
                _ => None,
            }) else {
                break;
            };
            if k + usize::from(rest.is_empty()) >= stage.len() {
                return stage;
            }
            (at, glued) = if rest.is_empty() { (k + 1, None) } else { (k, Some(PsWord { w: rest, q: Quote::None, unclear: false })) };
            continue;
        }
        if let Some(name) = first.w.strip_prefix('@').filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic())) {
            glued = Some(PsWord { w: name.to_string(), q: Quote::None, unclear: false });
            break;
        }
        // Commas count as words here, so that the numbers agree.
        let words: Vec<&str> = std::iter::once(first.w.as_str()).chain(stage[at + 1..].iter().take(64).map(|t| if let PsToken::Word(w) = t { w.w.as_str() } else { "," })).collect();
        let skip = words_before_command(&words);
        if skip == 0 || at + skip >= stage.len() {
            break;
        }
        (at, glued) = (at + skip, None);
        // `if exist x (rd /s x)`
        if let Some(PsToken::Word(w)) = stage.get(at) {
            if let Some(rest) = w.w.strip_prefix('(').filter(|rest| w.q == Quote::None && !rest.is_empty()) {
                glued = Some(PsWord { w: rest.to_string(), q: Quote::None, unclear: false });
            }
        }
    }
    match glued {
        Some(w) => std::iter::once(PsToken::Word(w)).chain(stage[at + 1..].iter().cloned()).collect(),
        None => stage[at..].to_vec(),
    }
}

/// What stands behind the `=` of a word that assigns (`=`, `+=`, `$x=…`); nothing when the value is a word of its own.
fn assigned(word: &str) -> Option<String> {
    let (left, right) = word.split_once('=')?;
    let left = left.trim_end_matches(['+', '-', '*', '/', '%', '?']);
    (!right.starts_with('=') && (left.is_empty() || left.starts_with(['$', '[']))).then(|| right.to_string())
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
///
/// Deliberate difference: a text that PowerShell may read in another way than the scanner is read both ways
/// ([`partnerit_patterns::ps_lex::other_reading`]).
pub fn ps_classify(text: &str) -> Vec<PsRisk> {
    let mut risks = classify_nested(text);
    if let Some(other) = other_reading(text) {
        add_unknown(&mut risks, classify_nested(&other));
    }
    // Deliberate difference: the words behind a block belong to the command in front of it.
    if let Some(outer) = without_blocks(text) {
        add_unknown(&mut risks, classify_nested(&outer));
    }
    // Deliberate difference: when the ends of the strings are not certain, each piece is read as a command, and nothing is released.
    if doubtful(text) {
        for piece in text.split(['\n', '\r', ';', '|', '&', '{', '}']).filter(|piece| !piece.trim().is_empty()) {
            add_unknown(&mut risks, classify_flat(piece, false));
        }
    }
    risks
}

/// For each of `risks`, which [`ps_classify`] found in `text`: the other computers on which it runs, when it stands in the block
/// of an `Invoke-Command` with a target.
///
/// A block kept in a variable (`$b = {…}; icm web01 $b`) counts too, so of a text with such a command only what stands outside
/// every block is certain to run here. Of two equal commands, one outside and one inside, neither is certain.
pub fn ps_other_computers(text: &str, risks: &[PsRisk]) -> Vec<Option<Vec<String>>> {
    const TARGETS: [&str; 9] = ["computername", "cn", "session", "hostname", "vmname", "vmid", "containerid", "connectionuri", "sshconnection"];
    // The parameters behind a block belong to the command in front of it.
    let outside = without_blocks(text).unwrap_or_else(|| text.to_string());
    let computers: Vec<String> = std::iter::once(outside.clone())
        .chain(groups(&outside).unwrap_or_default())
        .flat_map(|text| ps_units(&text))
        .filter(|unit| matches!(ps_cmd(&unit.stage).rsplit('\\').next(), Some("invoke-command" | "icm")))
        .flat_map(|unit| {
            let args = ps_args(&unit.stage);
            // (`without_blocks` leaves an empty string where a block was.)
            let first = args.positional.iter().map(Vec::as_slice).find(|words| words.iter().any(|w| !w.w.is_empty()));
            let words = ps_param(&args, &TARGETS).or(first).unwrap_or_default();
            words.iter().map(|w| w.w.clone()).collect::<Vec<_>>()
        })
        .collect();
    if computers.is_empty() {
        return vec![None; risks.len()];
    }
    let here = ps_classify(&outside);
    let equal = |all: &[PsRisk], risk: &PsRisk| all.iter().filter(|r| stage_text(r.stage()) == stage_text(risk.stage())).count();
    risks.iter().map(|risk| (equal(&here, risk) < equal(risks, risk)).then(|| computers.clone())).collect()
}

fn classify_nested(text: &str) -> Vec<PsRisk> {
    let Some(nested) = groups(text) else {
        // Too much to read: nothing is released.
        return classify_flat(text, false);
    };
    let mut risks = classify_flat(text, true);
    for group in &nested {
        add_unknown(&mut risks, classify_flat(group, true));
    }
    risks
}

/// Adds the risks that no known one shows: neither the outer command nor an inner one.
fn add_unknown(risks: &mut Vec<PsRisk>, more: Vec<PsRisk>) {
    let words = |risk: &PsRisk| stage_text(risk.stage()).split_whitespace().collect::<Vec<_>>().join(" ");
    for risk in more {
        let text = words(&risk);
        if !risks.iter().map(words).any(|known| known.contains(&text) || text.contains(&known)) {
            risks.push(risk);
        }
    }
}

/// [`ps_classify`] without the nested commands.
fn classify_flat(text: &str, release: bool) -> Vec<PsRisk> {
    let mut risks = Vec::new();
    for Unit { stage, piped, left, exempt } in ps_units(text) {
        if release && exempt {
            continue;
        }
        let stage = &stage;
        let cmd = ps_cmd(stage);
        let text1 = stage_text(stage);
        // Deliberate differences: a path or a module in front of the name (`Microsoft.PowerShell.Management\Remove-Item`), and the
        // `/s` of `cmd.exe`, for a text that `cmd /c` gets or that is typed into its window.
        let recursive = PsRisk::cmd_recursive(stage);
        let name = recursive.as_deref().unwrap_or_else(|| cmd.rsplit(['\\', '/']).next().unwrap_or(&cmd)).to_string();
        if PS_REMOVE.contains(&name.as_str()) {
            let args = ps_args(stage);
            let flagged = recursive.is_some() || ps_param(&args, &["recurse"]).is_some() || ps_param(&args, &["force"]).is_some();
            if piped || flagged {
                risks.push(PsRisk::Remove { command: name, piped, flagged, stage: stage.clone(), left });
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
