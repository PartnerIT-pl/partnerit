//! The guard of the RDP tools: port of `guard_ps` (exec and type), `guard_label` (click) and the key check of
//! `cmd_key` of `rdp.sh`, through `partnerit-classify`, plus the secret rules of `partnerit-secrets`.
//!
//! What is refused (nothing is sent, the refusal is recorded in the audit log):
//! - `exec`, `type`: a credential (the driver's PowerShell secret patterns, and since work package 6.2 the text rules
//!   of `partnerit-secrets`: a pasted key, token or JWT). Always, with or without approval. Only the rule's identifier is
//!   recorded, and the refusal is an incident (route `command`);
//! - `put`: the same secret rules on the file's content (the original copied any file; see the manager);
//! - `exec`, `type`: a destructive PowerShell command (`DESTRUCTIVE_PATTERNS`, removal with `-Recurse`/`-Force` on an
//!   absolute path or behind a pipe) or one the blast-radius classifier marks as risky (`psClassify`), unless the user
//!   approved exactly this call;
//! - `click` with a label that looks irreversible (`LABEL_DESTRUCTIVE`), `key` with `alt+F4`, `ctrl+alt+Delete` or
//!   `super+l`, with the same exception.
//!
//! Deliberate differences from the original:
//! - there is no `force`: in the original those calls passed with `--force`, and blast-radius held every forced call
//!   for the human's approval (`assessRdp`). Here the approval id is the only way through;
//! - a refusal message names the rule, never the text;
//! - a secret the driver's patterns do not know is refused too (the original typed it).
//!
//! The decisions themselves moved to `partnerit-desktop-tools` (`partnerit_desktop_tools::guard`) in work package 3.2, so the VNC
//! tools use the same code; this module keeps the RDP choices (PowerShell rules only) and the RDP-only checks.

use partnerit_classify::guard::{assess_powershell, Assessment, Refusal};
use partnerit_desktop_tools::guard as shared;
use partnerit_secrets::{command_secret, CommandShell, Incident};
use serde_json::{Map, Value};

use crate::audit::RdpCtx;

pub use partnerit_desktop_tools::guard::{decide_powershell, Block, COMMAND_REACH};

/// The risks of a destructive PowerShell text as the gate measures them (the original held it only with `--force`;
/// its risks come from the forced assessment).
pub fn powershell_risks(text: &str) -> (bool, Vec<partnerit_classify::PsRisk>) {
    match assess_powershell(text, false) {
        Assessment::Refused(Refusal::Destructive(_)) => match assess_powershell(text, true) {
            Assessment::Hold { forced, risks } => (forced, risks),
            _ => (true, Vec::new()),
        },
        Assessment::Hold { forced, risks } => (forced, risks),
        _ => (false, Vec::new()),
    }
}

/// The key check of `cmd_key` (`alt+F4`, `ctrl+alt+Delete`, `super+l`); a secret typed as key names is refused too.
pub fn decide_keys(keys: &[String]) -> Option<Block> {
    shared::decide_keys(keys, shared::POWERSHELL)
}

/// `guard_label` for `click`.
pub fn decide_label(label: &str) -> Option<Block> {
    shared::decide_label(label, shared::POWERSHELL)
}

/// The secret check of a file's content for `put`: the rule, when a secret was found.
pub fn content_secret(text: &str) -> Option<String> {
    command_secret(text, CommandShell::PowerShell).map(|c| c.rule).or_else(|| partnerit_secrets::scan(text).first().map(|h| h.rule().id().to_string()))
}

/// The incident of a refused text (`field`: `command`, `text`, `keys`, `label`, `content`).
pub(crate) fn command_incident(ctx: &RdpCtx, rule: &str, text: &str, field: &str, tool: &str) -> Incident {
    shared::command_incident(ctx, rule, text, field, tool, shared::POWERSHELL)
}

/// The audit summary of a tool's arguments (`partnerit_mcp::ArgSummary`): coordinates, key names and labels as they are;
/// the typed text only as its length (the original logged `TEKST (<n> znaków)`); a PowerShell command as it is, as the
/// SSH tools record commands, but replaced by the rule when the guard finds a secret in it; a file's content only as
/// its size.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    shared::summarise_args(args, &decide_powershell, shared::POWERSHELL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fake_token() -> String {
        // Assembled at run time: a visibly fake GitHub-style token.
        ["gh", "p_", &"FaKeRdP0TeSt".repeat(3)].concat()
    }

    #[test]
    fn powershell_decisions() {
        assert_eq!(decide_powershell("Get-Service | Select-Object -First 3"), None);
        assert!(matches!(decide_powershell("Stop-Service partnerit-demo"), Some(Block::NeedsApproval { rule: Some(_), .. })));
        assert!(matches!(decide_powershell("Remove-Item C:\\x -Recurse -Force"), Some(Block::NeedsApproval { .. })));
        // The typed line of the driver case: harmless in bash, destructive for the PowerShell rules.
        assert!(matches!(decide_powershell("echo stop-service partnerit-demo > /tmp/partnerit-rdp/held.txt"), Some(Block::NeedsApproval { .. })));
        let (forced, risks) = powershell_risks("Stop-Service partnerit-demo");
        assert!(forced || !risks.is_empty());
        assert!(matches!(decide_powershell(&format!("echo {}", fake_token())), Some(Block::Secret(_))));
        assert!(matches!(decide_powershell("net user admin Fake-Pass-1"), Some(Block::Secret(_))));
        // The allow list: -WhatIf.
        assert_eq!(decide_powershell("Stop-Service partnerit-demo -WhatIf"), None);
    }

    #[test]
    fn keys_and_labels() {
        assert_eq!(decide_keys(&["ctrl+c".into()]), None);
        assert!(matches!(decide_keys(&["alt+F4".into()]), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_keys(&["ctrl+alt+Delete".into()]), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_keys(&["super+l".into()]), Some(Block::NeedsApproval { .. })));
        assert_eq!(decide_label("OK"), None);
        assert_eq!(decide_label(""), None);
        assert!(matches!(decide_label("Delete all"), Some(Block::NeedsApproval { .. })));
    }

    #[test]
    fn summaries_keep_lengths_and_withhold_secrets() {
        let mut a = Map::new();
        a.insert("text".into(), json!("echo hello"));
        a.insert("x".into(), json!(10));
        assert_eq!(summarise_args(&a), r#"{"text":"[typed text: 10 characters]","x":10}"#);
        let t = fake_token();
        a.insert("text".into(), json!(format!("echo {t}")));
        let s = summarise_args(&a);
        assert!(!s.contains(&t) && s.contains("withheld"));
        let mut b = Map::new();
        b.insert("command".into(), json!(format!("Write-Output {t}")));
        let s = summarise_args(&b);
        assert!(!s.contains(&t) && s.contains("withheld: secret"));
        let mut c = Map::new();
        c.insert("command".into(), json!("Get-Date"));
        c.insert("content".into(), json!("abc"));
        assert_eq!(summarise_args(&c), r#"{"command":"Get-Date","content":"[3 bytes]"}"#);
        assert!(content_secret(&format!("token: {t}\n")).is_some());
        assert_eq!(content_secret("plain text\n"), None);
    }
}
