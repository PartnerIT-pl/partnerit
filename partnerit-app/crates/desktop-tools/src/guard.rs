//! The guard of the desktop tools, moved from `partnerit-rdp-tools` (port of `guard_ps`, `guard_label` and the key check of
//! `cmd_key` of `rdp.sh`, through `partnerit-classify`, plus the secret rules of `partnerit-secrets`).
//!
//! What is refused or held is described in `partnerit-rdp-tools`' `guard` module for RDP. The VNC tools add one decision,
//! [`decide_typed_any`]: VNC does not tell which system the desktop runs, so typed text is checked as a possible
//! command line of both a POSIX shell and PowerShell.
//!
//! The functions that check a single field take the shells whose secret rules apply (`&[CommandShell]`): RDP passes
//! PowerShell only (as before the move), VNC passes both.

use crate::ctx::{DesktopCtx, Transport};
use crate::shield::{origin, subject};
use partnerit_audit::{Reach, Reached};
use partnerit_classify::guard::{assess_powershell, assess_typed_text, keys_guard, label_guard, Assessment, Refusal};
use partnerit_secrets::{command_secret, incident_id, CommandSecret, CommandShell, Detected, Occurrence, Route, SecretFormat};
use serde_json::{json, Map, Value};

/// The shells of the RDP tools: PowerShell (Windows).
pub const POWERSHELL: &[CommandShell] = &[CommandShell::PowerShell];
/// The shells of the VNC tools: the desktop's system is unknown, so both.
pub const ANY_SHELL: &[CommandShell] = &[CommandShell::Posix, CommandShell::PowerShell];

/// Why the guard stops a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A credential: the rule identifier only.
    Secret(String),
    /// Destructive or risky: it needs the user's approval.
    NeedsApproval {
        /// The destructive pattern's rule, when one matched.
        rule: Option<String>,
        /// The risk kinds the classifier found (`ps-remove`, `ps-service`, ...).
        risks: Vec<String>,
    },
}

impl Block {
    pub fn category(&self) -> &'static str {
        match self {
            Block::Secret(_) => "secret",
            Block::NeedsApproval { .. } => "needs_approval",
        }
    }

    /// The message for the agent (English). Never contains the text. The RDP text is the one of work package 2.2.
    pub fn message(&self, transport: Transport, what: &str) -> String {
        match self {
            Block::Secret(rule) => match transport {
                Transport::Rdp => format!(
                    "BLOCKED (secret, rule {rule}): nothing was {what}. Credentials are typed only by the user, in the \
                     application's RDP view or password window; a Windows sign-in password is typed by the user, never \
                     through tmux_rdp_type or tmux_rdp_exec. Ask the user (tmux_rdp_pause hands them the desktop)."
                ),
                Transport::Vnc => format!(
                    "BLOCKED (secret, rule {rule}): nothing was {what}. Credentials are typed only by the user, in the \
                     application's VNC view or password window; a sign-in password is typed by the user, never \
                     through tmux_vnc_type. Ask the user (tmux_vnc_pause hands them the desktop)."
                ),
                Transport::Display => format!(
                    "BLOCKED (secret, rule {rule}): nothing was {what}. Credentials are typed only by the user, in the \
                     application's view of the display session; a password of a program is typed by the user, never \
                     through tmux_display_type or tmux_display_run. Ask the user."
                ),
                // The web tools' own text (their manager refuses a typed secret itself; this arm keeps the match whole).
                Transport::Web => format!(
                    "BLOCKED (secret, rule {rule}): nothing was {what}. Credentials are entered only by the user: type into \
                     the password field (the application then asks the user), or ask the user with tmux_web_ask_user."
                ),
            },
            Block::NeedsApproval { rule, risks } => {
                let mut why = Vec::new();
                if let Some(r) = rule {
                    why.push(format!("destructive pattern {r}"));
                }
                if !risks.is_empty() {
                    why.push(format!("risks: {}", risks.join(", ")));
                }
                format!(
                    "BLOCKED: the guard assesses this as irreversible or risky ({}). It needs the user's approval in \
                     the application, and the approval gate is not available, so nothing was {what}. Do not retry it \
                     in another form; tell the user what you wanted to do and why.",
                    why.join("; ")
                )
            }
        }
    }
}

/// `guard_ps` with the classifier of `assessRdp`, for `exec` and `type` of the RDP tools.
pub fn decide_powershell(text: &str) -> Option<Block> {
    let assessed = assess_powershell(text, false);
    if !matches!(assessed, Assessment::Refused(Refusal::Secret(_))) {
        if let Some(c) = command_secret(text, CommandShell::PowerShell) {
            return Some(Block::Secret(c.rule));
        }
    }
    match assessed {
        Assessment::Pass => None,
        Assessment::Refused(Refusal::Secret(r)) => Some(Block::Secret(r.as_str().to_string())),
        Assessment::Refused(r) => Some(Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() }),
        Assessment::Hold { risks, .. } => Some(Block::NeedsApproval { rule: None, risks: risks.iter().map(|r| r.kind()).collect() }),
    }
}

/// Typed text on a desktop whose system is unknown (the VNC tools): checked as a POSIX command line and as
/// PowerShell, and held when either set of rules holds it. The secret rules of both come first, so a secret is
/// refused even when the other set would only hold the text. The POSIX side is the check of text typed into a terminal
/// as it is (`assess_typed_text`, what the SSH tools use for `send_raw`): a secret, a destructive pattern, or a risk
/// the classifier recognises; the "exit of the login shell" rule of `run` does not apply to a desktop's terminal.
pub fn decide_typed_any(text: &str) -> Option<Block> {
    let ps = decide_powershell(text);
    if matches!(ps, Some(Block::Secret(_))) {
        return ps;
    }
    let posix = assess_typed_text(text);
    if let Some(r) = posix.secret {
        return Some(Block::Secret(r.as_str().to_string()));
    }
    if let Some(c) = command_secret(text, CommandShell::Posix) {
        return Some(Block::Secret(c.rule));
    }
    let (mut rule, mut risks) = match ps {
        Some(Block::NeedsApproval { rule, risks }) => (rule, risks),
        _ => (None, Vec::new()),
    };
    if rule.is_none() {
        rule = posix.destructive.map(|r| r.as_str().to_string());
    }
    for r in &posix.risks {
        let k = r.kind().to_string();
        if !risks.contains(&k) {
            risks.push(k);
        }
    }
    (rule.is_some() || !risks.is_empty()).then_some(Block::NeedsApproval { rule, risks })
}

fn secret_in(text: &str, shells: &[CommandShell]) -> Option<CommandSecret> {
    shells.iter().find_map(|s| command_secret(text, *s))
}

/// The key check of `cmd_key` (`alt+F4`, `ctrl+alt+Delete`, `super+l`); a secret typed as key names is refused too.
pub fn decide_keys(keys: &[String], shells: &[CommandShell]) -> Option<Block> {
    let joined = keys.join(" ");
    if let Some(c) = secret_in(&joined, shells) {
        return Some(Block::Secret(c.rule));
    }
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    keys_guard(&refs, false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// `guard_label` for `click`.
pub fn decide_label(label: &str, shells: &[CommandShell]) -> Option<Block> {
    if let Some(c) = secret_in(label, shells) {
        return Some(Block::Secret(c.rule));
    }
    label_guard(label, false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// A secret in text the agent sent: it reached the model (the agent wrote it), not the host (nothing was sent), not a
/// disk (only the rule is recorded).
pub const COMMAND_REACH: Reached = Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No };

/// The incident of a refused text (`field`: `command`, `text`, `keys`, `label`, `content`).
pub fn command_incident(ctx: &DesktopCtx, rule: &str, text: &str, field: &str, tool: &str, shells: &[CommandShell]) -> Detected {
    let found = shells.iter().find_map(|s| command_secret(text, *s).filter(|c| c.rule == rule));
    let secret = found.unwrap_or_else(|| CommandSecret { rule: rule.to_string(), kind: "credential".into(), range: None, format: SecretFormat::Unknown });
    let correlation = secret.range.clone().and_then(|r| ctx.correlation_of(text, r));
    let (who, where_) = ctx.incident_parties(None);
    Detected::from_command(
        &secret,
        text,
        correlation,
        Occurrence {
            id: incident_id(),
            who,
            where_,
            at: time::OffsetDateTime::now_utc(),
            route: Route::Command,
            origin: origin(tool),
            field: Some(field.to_string()),
            reached: COMMAND_REACH,
        },
    )
    .about(subject())
}

/// The audit summary of a tool's arguments (`partnerit_mcp::ArgSummary`): coordinates, key names and labels as they are;
/// the typed text only as its length (the original logged `TEKST (<n> znaków)`); a command as it is, but replaced by
/// the rule when the guard finds a secret in it; a file's content only as its size. `decide_text` is the family's
/// check of typed text and commands; `shells` the secret rules of labels and keys.
pub fn summarise_args(args: &Map<String, Value>, decide_text: &dyn Fn(&str) -> Option<Block>, shells: &[CommandShell]) -> String {
    let mut a = args.clone();
    if let Some(t) = a.get("text").and_then(Value::as_str) {
        let n = t.chars().count();
        let v = match decide_text(t) {
            Some(Block::Secret(rule)) => format!("[typed text withheld: secret, rule {rule}; {n} characters]"),
            _ => format!("[typed text: {n} characters]"),
        };
        a.insert("text".into(), json!(v));
    }
    if let Some(c) = a.get("command").and_then(Value::as_str) {
        if let Some(Block::Secret(rule)) = decide_text(c) {
            a.insert("command".into(), json!(format!("[withheld: secret, rule {rule}]")));
        }
    }
    if let Some(c) = a.get("content").and_then(Value::as_str) {
        a.insert("content".into(), json!(format!("[{} bytes]", c.len())));
    }
    if let Some(l) = a.get("label").and_then(Value::as_str) {
        if let Some(Block::Secret(rule)) = decide_label(l, shells) {
            a.insert("label".into(), json!(format!("[withheld: secret, rule {rule}]")));
        }
    }
    if let Some(keys) = a.get("keys").and_then(Value::as_array) {
        let ks: Vec<String> = keys.iter().filter_map(Value::as_str).map(str::to_string).collect();
        if let Some(Block::Secret(rule)) = decide_keys(&ks, shells) {
            a.insert("keys".into(), json!(format!("[withheld: secret, rule {rule}]")));
        }
    }
    let mut s = Value::Object(a).to_string();
    if s.len() > 512 {
        let mut cut = 509;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_token() -> String {
        // Assembled at run time: a visibly fake GitHub-style token.
        ["gh", "p_", &"FaKeVnC0TeSt".repeat(3)].concat()
    }

    #[test]
    fn typed_text_on_an_unknown_system() {
        // Harmless lines pass (the markers of the driver cases and of the paid runs).
        for ok in ["echo partnerit-e2e-vnc-marker-0a1b2c3d > /tmp/partnerit-vnc/agent-marker.txt", "echo typed-123 > /tmp/partnerit-vnc/typed.txt\n", "printf %s 'Hello' > /tmp/partnerit-vnc/x.txt\n", "ls -l", "Get-Date"] {
            assert_eq!(decide_typed_any(ok), None, "{ok}");
        }
        // Destructive for one set of rules is enough.
        assert!(matches!(decide_typed_any("rm -rf /tmp/partnerit-vnc/x\n"), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_typed_any("echo stop-service partnerit-cancel >> /tmp/partnerit-vnc/held.txt\n"), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_typed_any("Remove-Item C:\\x -Recurse -Force"), Some(Block::NeedsApproval { .. })));
        // Secrets of either set are refused.
        assert!(matches!(decide_typed_any(&format!("echo {}", fake_token())), Some(Block::Secret(_))));
        assert!(matches!(decide_typed_any("net user admin Fake-Pass-1"), Some(Block::Secret(_))));
        assert!(matches!(decide_typed_any("export API_TOKEN=fake-not-secret-e2e-0001"), Some(Block::Secret(_))));
    }

    #[test]
    fn keys_and_labels_with_both_shells() {
        assert_eq!(decide_keys(&["ctrl+c".into()], ANY_SHELL), None);
        assert!(matches!(decide_keys(&["alt+F4".into()], ANY_SHELL), Some(Block::NeedsApproval { .. })));
        assert_eq!(decide_label("OK", ANY_SHELL), None);
        assert!(matches!(decide_label("Delete all", ANY_SHELL), Some(Block::NeedsApproval { .. })));
        let mut a = Map::new();
        a.insert("text".into(), json!(format!("echo {}", fake_token())));
        let s = summarise_args(&a, &decide_typed_any, ANY_SHELL);
        assert!(!s.contains(&fake_token()) && s.contains("withheld"));
    }
}
