//! The guard of the RDP tools: port of `guard_ps` (exec and type), `guard_label` (click) and the key check of
//! `cmd_key` of `rdp.sh`, through `partnerit-classify`, plus the secret rules of `partnerit-secrets`.
//!
//! What is refused (nothing is sent, the refusal is recorded in the audit log):
//! - `type`: text that is nothing but a credential ([`shared::bare_secret`]): it can be meant for a password field;
//! - `put`: a credential in the file's content (the driver's PowerShell secret patterns and the text rules of `partnerit-secrets`), an
//!   incident of the route `command` (the original copied any file; see the manager);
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
//! - a command or typed text with a secret in it is not refused (owner's decision, 2026-12-17): it is judged as if the secret
//!   were not there, and one incident records it. `guard_ps` refused it.
//!
//! The decisions themselves moved to `partnerit-desktop-tools` (`partnerit_desktop_tools::guard`) in work package 3.2, so the VNC
//! tools use the same code; this module keeps the RDP choices (PowerShell rules only) and the RDP-only checks.

use partnerit_classify::guard::{assess_powershell_exec, Assessment, Refusal};
use partnerit_desktop_tools::guard as shared;
use partnerit_secrets::CommandSecret;
use serde_json::{Map, Value};

pub use partnerit_desktop_tools::guard::{decide_keys, decide_label, decide_powershell, Block};

/// The risks of a destructive PowerShell text as the gate measures them (the original held it only with `--force`;
/// its risks come from the forced assessment). For `exec`: typed text is not measured.
pub fn powershell_risks(text: &str) -> (bool, Vec<partnerit_classify::PsRisk>) {
    match assess_powershell_exec(text, false) {
        Assessment::Refused(Refusal::Destructive(_)) => match assess_powershell_exec(text, true) {
            Assessment::Hold { forced, risks } => (forced, risks),
            _ => (true, Vec::new()),
        },
        Assessment::Hold { forced, risks } => (forced, risks),
        _ => (false, Vec::new()),
    }
}

/// The decision about a command of `exec`, which only PowerShell reads: the lines of a here-string, for example one that is
/// written to a file, are not commands. [`decide_powershell`] also reads them as a window would get them.
pub fn decide_exec(text: &str) -> Option<Block> {
    match assess_powershell_exec(text, false) {
        Assessment::Pass => None,
        Assessment::Refused(r) => Some(Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() }),
        Assessment::Hold { risks, .. } => Some(Block::NeedsApproval { rule: None, risks: risks.iter().map(|r| r.kind()).collect() }),
    }
}

/// The secret in a text for the session: of the driver's PowerShell rules or the text rules.
pub fn secret_in(text: &str) -> Option<CommandSecret> {
    shared::secret_in(text, shared::POWERSHELL)
}

/// [`shared::written`] with the PowerShell rules.
pub fn written(text: &str) -> String {
    shared::written(text, shared::POWERSHELL)
}

/// The decision about typed text.
pub fn decide_typed(text: &str) -> Option<Block> {
    shared::bare_secret(text, shared::POWERSHELL).or_else(|| decide_powershell(text))
}

/// The audit summary of a tool's arguments (`partnerit_mcp::ArgSummary`): coordinates, key names and labels as they are;
/// the typed text only as its length (the original logged `TEKST (<n> znaków)`); a PowerShell command as it is, as the
/// SSH tools record commands, but replaced by the rule when the guard finds a secret in it; a file's content only as
/// its size.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    shared::summarise_args(args, shared::POWERSHELL)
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
        // A secret changes no decision, hides no other reason and is in no copy.
        for c in [format!("echo {}", fake_token()), "net user admin Fake-Pass-1".to_string()] {
            assert_eq!(decide_typed(&c), None, "{c}");
            let risky = format!("{c}; Stop-Service partnerit-demo");
            assert!(matches!(decide_powershell(&risky), Some(Block::NeedsApproval { rule: Some(_), .. })), "{risky}");
            assert!(!powershell_risks(&risky).1.is_empty(), "measured as without the secret");
            assert!(secret_in(&risky).is_some());
            assert_eq!(secret_in(&written(&risky)), None, "{}", written(&risky));
        }
        assert!(matches!(decide_typed(&fake_token()), Some(Block::Secret(_))), "nothing but a secret can be meant for a password field");
        // A command nested in one with -WhatIf runs (job-bkt4), through `exec` and typed.
        for decide in [decide_exec, decide_typed] {
            assert!(matches!(decide("Get-Item (Stop-Service partnerit-demo) -WhatIf"), Some(Block::NeedsApproval { rule: Some(_), .. })));
            assert_eq!(decide("Stop-Service (Get-Item partnerit-demo) -WhatIf"), None);
        }
        // A text of several lines: PowerShell writes it to a file, another window would run its lines.
        for text in ["@'\nit's\nrd build -Recurse\n'@ | Set-Content fake.ps1", "Set-Content fake.ps1 @'\nkubectl delete ns fake\n'@"] {
            assert_eq!(decide_exec(text), None, "{text}");
            assert!(decide_typed(text).is_some(), "{text}");
        }
        // The allow list: -WhatIf.
        assert_eq!(decide_powershell("Stop-Service partnerit-demo -WhatIf"), None);
        // Not for the forms of cmd, which does not know it (job-rfwz).
        for form in ["rd /s /q", "rmdir /s", "del /s", "erase /s/q"] {
            let text = format!("{form} C:\\fake -WhatIf");
            for decide in [decide_exec, decide_typed] {
                assert!(matches!(decide(&text), Some(Block::NeedsApproval { rule: Some(_), .. })), "{text}");
            }
        }
        assert_eq!(decide_typed("rd C:\\fake -Recurse -WhatIf"), None);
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
        assert!(secret_in(&format!("token: {t}\n")).is_some());
        assert_eq!(secret_in("plain text\n"), None);
    }
}
