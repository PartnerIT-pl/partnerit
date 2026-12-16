//! Secrets in a command sent through a tool (route "commands sent through the tools": block, not redact).
//!
//! The command-line rules ported from the harness drivers live in `partnerit-patterns` (`posix.secret.*`, `ps.secret.*`)
//! and stay there; this module calls them and adds the text rules of this crate (a private key, a token or a JWT
//! pasted into a command, which the driver patterns do not look for).

use std::ops::Range;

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
/// look there themselves).
pub fn command_secret(command: &str, shell: CommandShell) -> Option<CommandSecret> {
    let driver = |command: &str, shell| match shell {
        CommandShell::Posix => partnerit_patterns::posix::secret_hit(command),
        CommandShell::PowerShell => partnerit_patterns::powershell::secret_hit(command),
    };
    let credential = |rule: partnerit_patterns::RuleId, range| CommandSecret { rule: rule.as_str().to_string(), kind: "credential".to_string(), range, format: SecretFormat::Unknown };
    if let Some(rule) = driver(command, shell) {
        return Some(credential(rule, None));
    }
    let text = crate::scan(command).into_iter().next().map(|h| CommandSecret {
        rule: h.rule().id().to_string(),
        kind: h.rule().kind().to_string(),
        range: Some(h.range()),
        format: h.format(command.as_bytes()),
    });
    text.or_else(|| {
        crate::detect::decoded_arguments(command).into_iter().find_map(|a| {
            let shell = if a.powershell { CommandShell::PowerShell } else { shell };
            Some(credential(driver(std::str::from_utf8(&a.content).ok()?, shell)?, Some(a.range)))
        })
    })
}
