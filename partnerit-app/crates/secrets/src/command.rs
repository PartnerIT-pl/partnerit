//! Secrets in a command sent through a tool.
//!
//! The harness drivers refuse such a command ("block, not redact"), and so did this port. Deliberate difference since
//! 2026-12-17 (owner's decision: an agent may run `docker login -p …` or `curl -U u:…`, and it should then appear among the
//! incidents): the command is judged as if the secret were not there, it runs or waits for approval like any other, and
//! an incident records it. What is stored because of it (notes, issues, files, the clipboard) is refused as before.
//!
//! The command-line rules ported from the drivers live in `partnerit-patterns` (`posix.secret.*`, `ps.secret.*`) and stay
//! there; this module calls them and adds the text rules of this crate (a private key, a token or a JWT pasted into a
//! command, which the driver patterns do not look for). `driver.rs` finds the place of the values.
//!
//! [`RedactionContext::redact_command`] is the form of a command that may be written anywhere. The plain redaction of a text
//! is not enough for a command, because it does not know the drivers' rules.

use std::ops::Range;

use crate::context::{marker, CorrelationKey, RedactionContext};
use crate::detect::{markers, Hit};
use crate::driver::{self, Places};
use crate::format::SecretFormat;

/// The shell a command is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandShell {
    /// A POSIX shell (`tmux.sh run|start`; `SECRET_PATTERNS` of `tmux.sh`).
    Posix,
    /// PowerShell (`rdp.sh exec|type`; `SECRET_PATTERNS` of `rdp.sh`).
    PowerShell,
}

/// A secret found in a command. Carries the rule, never the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSecret {
    /// Rule identifier: `posix.secret.*` / `ps.secret.*` from `partnerit-patterns`, or `text.secret.*` from this crate.
    pub rule: String,
    /// The type shown in markers and incidents (`credential` for the `partnerit-patterns` rules, which do not say more).
    pub kind: String,
    /// Byte range of the value, when the rule knows it (the `partnerit-patterns` rules return only an identifier).
    pub range: Option<Range<usize>>,
    /// Whether the value can be a real token of its type; [`SecretFormat::Unknown`] without a range.
    pub format: SecretFormat,
}

/// The first secret in `command`: the driver rules first (so a command the driver refuses reports the same rule as
/// before), then this crate's text rules, then the driver rules on what the command decodes from base64 (the text rules
/// look there themselves). A driver rule whose option has no literal value (`mysql -p"$PW"`, `sshpass -e`) reports nothing.
pub fn command_secret(command: &str, shell: CommandShell) -> Option<CommandSecret> {
    let credential = |rule: &str, range| CommandSecret { rule: rule.to_string(), kind: CREDENTIAL.to_string(), range, format: SecretFormat::Unknown };
    let hits = crate::scan(command);
    // A marker that the agent copied from an earlier result holds no value, but `-token:1]` looks like a parameter's.
    let marks = markers(command.as_bytes());
    for (rule, places) in driver::found(command, shell) {
        match places {
            Places::Unknown => return Some(credential(rule.as_str(), None)),
            Places::At(values) => {
                let Some(v) = values.into_iter().find(|v| !marks.iter().any(|m| m.start <= v.start && v.end <= m.end)) else { continue };
                // The text rules know better where a token starts, and its place is the one every other text of the
                // conversation is compared by.
                let same = hits.iter().find(|h| overlap(&h.range, &v));
                let mut s = credential(rule.as_str(), Some(same.map_or(v, |h| h.range.clone())));
                if let Some(h) = same {
                    s.format = h.format(command.as_bytes());
                }
                return Some(s);
            }
        }
    }
    hits.into_iter().next().map(|h| h.command_secret(command)).or_else(|| encoded(command, shell).into_iter().next().map(|(rule, range)| credential(rule, Some(range))))
}

/// What the agent is told about a command with a secret that was recorded as an incident. Never the value.
pub fn secret_note(rule: &str) -> String {
    format!(
        "NOTE: what you sent has a secret in it (rule {rule}). It was recorded as an incident for the user: the value is known to the model and is in the records of this conversation. \
         Next time keep the value out of it: let the program read it from a file the user prepared or from a variable the user set, or use the application's password window where there is one. \
         Do not repeat the value, and do not ask the user for one."
    )
}

/// The type in the marker of a value that only a driver rule knows.
const CREDENTIAL: &str = "credential";

fn overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// The base64 arguments of `command` in which a driver rule sees a secret once they are decoded.
fn encoded(command: &str, shell: CommandShell) -> Vec<(&'static str, Range<usize>)> {
    crate::detect::decoded_arguments(command)
        .into_iter()
        .filter_map(|a| {
            let shell = if a.powershell { CommandShell::PowerShell } else { shell };
            let found = driver::found(std::str::from_utf8(&a.content).ok()?, shell);
            let (rule, _) = found.into_iter().find(|(_, p)| !matches!(p, Places::At(v) if v.is_empty()))?;
            Some((rule.as_str(), a.range))
        })
        .collect()
}

/// A command whose secrets are replaced ([`RedactionContext::redact_command`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandText {
    /// The text that may be written.
    pub text: String,
    /// The secrets in their order.
    pub secrets: Vec<CommandMark>,
    /// A rule sees a secret and not where it is: `text` is a sentence in place of the command.
    pub withheld: bool,
}

/// One replaced secret of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandMark {
    /// Bytes in the original command.
    pub original: Range<usize>,
    /// Bytes of the marker in the redacted one.
    pub redacted: Range<usize>,
    pub marker: String,
    pub correlation: CorrelationKey,
}

impl RedactionContext {
    /// `command` with every secret replaced that [`command_secret`] sees for one of `shells`, for the audit log, the
    /// approval list, the sessions panel and everything else that keeps a command.
    pub fn redact_command(&mut self, command: &str, shells: &[CommandShell]) -> CommandText {
        // (the whole part that is replaced, the value it is known by, its type)
        let mut parts: Vec<(Range<usize>, Range<usize>, &'static str)> =
            crate::scan(command).iter().map(|h: &Hit| (h.range.clone(), h.range.clone(), h.rule().kind())).collect();
        let mut add = |r: Range<usize>| match parts.iter_mut().find(|(p, ..)| overlap(p, &r)) {
            Some((p, ..)) => *p = p.start.min(r.start)..p.end.max(r.end),
            None => parts.push((r.clone(), r, CREDENTIAL)),
        };
        for &shell in shells {
            for (rule, places) in driver::found(command, shell) {
                match places {
                    Places::At(values) => values.into_iter().for_each(&mut add),
                    Places::Unknown => {
                        let text = format!("(command withheld: it has a secret at a place the rule {} does not tell)", rule.as_str());
                        return CommandText { text, secrets: Vec::new(), withheld: true };
                    }
                }
            }
            encoded(command, shell).into_iter().for_each(|(_, r)| add(r));
        }
        // The same value where no rule recognises it. One like an ordinary word stays: its marker would tell it.
        for (_, value, kind) in parts.clone() {
            let v = &command[value.clone()];
            if crate::output::can_be_told(v.as_bytes()) {
                for (at, _) in command.match_indices(v) {
                    if !parts.iter().any(|(p, ..)| overlap(p, &(at..at + v.len()))) {
                        parts.push((at..at + v.len(), at..at + v.len(), kind));
                    }
                }
            }
        }
        let marks = markers(command.as_bytes());
        parts.retain(|(p, ..)| !marks.iter().any(|m| m.start <= p.start && p.end <= m.end));
        parts.sort_by_key(|(p, ..)| (p.start, p.end));
        let (mut text, mut secrets, mut at) = (String::with_capacity(command.len()), Vec::<CommandMark>::new(), 0);
        for (p, value, kind) in parts {
            // Two parts that grew together.
            if p.start < at {
                at = at.max(p.end);
                if let Some(last) = secrets.last_mut() {
                    last.original.end = at;
                }
                continue;
            }
            text.push_str(&command[at..p.start]);
            let (n, correlation) = self.number(&command.as_bytes()[value]);
            let m = marker(kind, n);
            secrets.push(CommandMark { original: p.clone(), redacted: text.len()..text.len() + m.len(), marker: m.clone(), correlation });
            text.push_str(&m);
            at = p.end;
        }
        text.push_str(&command[at..]);
        CommandText { text, secrets, withheld: false }
    }
}

/// [`RedactionContext::redact_command`] with numbers of its own.
pub fn redact_command(command: &str, shells: &[CommandShell]) -> CommandText {
    RedactionContext::new().without_excerpts().redact_command(command, shells)
}
