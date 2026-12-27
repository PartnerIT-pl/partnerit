//! The guard of the desktop tools, moved from `partnerit-rdp-tools` (port of `guard_ps`, `guard_label` and the key check of
//! `cmd_key` of `rdp.sh`, through `partnerit-classify`, plus the secret rules of `partnerit-secrets`).
//!
//! What is refused or held is described in `partnerit-rdp-tools`' `guard` module for RDP. The VNC tools add one decision,
//! [`decide_typed_any`]: VNC does not tell which system the desktop runs, so typed text is checked as a possible
//! command line of both a POSIX shell and PowerShell.
//!
//! A secret does not stop a call (owner's decision, 2026-12-17; the original's `guard_ps` refuses it): the text is judged
//! as if it were not there, and one incident records it ([`partnerit_tool_common::command`]). The exception is typed text that is
//! nothing but a secret ([`bare_secret`]). [`secret_in`] and [`written`] take the shells whose secret rules apply
//! (`&[CommandShell]`): RDP passes PowerShell only (as before the move), VNC passes both.

use crate::ctx::Transport;
use crate::keys::{self, KeyCombo, Mod};
use crate::line;
use partnerit_classify::guard::{assess_powershell, assess_typed_text, keys_guard, label_guard, Assessment};
use partnerit_secrets::{command_secret, redact_command, CommandSecret, CommandShell};
use serde_json::{json, Map, Value};

/// The shells of the RDP tools: PowerShell (Windows).
pub const POWERSHELL: &[CommandShell] = &[CommandShell::PowerShell];
/// The shells of the VNC tools: the desktop's system is unknown, so both.
pub const ANY_SHELL: &[CommandShell] = &[CommandShell::Posix, CommandShell::PowerShell];

/// Why the guard stops a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A credential where none may be typed or stored ([`bare_secret`], a file's content): the rule identifier only.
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
                Transport::Console => format!(
                    "BLOCKED (secret, rule {rule}): nothing was {what}. A password of a device is typed only by the user: \
                     when the device asks for one, the application asks the user and sends the answer straight to the device. \
                     Never send it with tmux_console_send or tmux_console_keys."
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
    match assess_powershell(text, false) {
        Assessment::Pass => None,
        Assessment::Refused(r) => Some(Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() }),
        Assessment::Hold { risks, .. } => Some(Block::NeedsApproval { rule: None, risks: risks.iter().map(|r| r.kind()).collect() }),
    }
}

/// Typed text on a desktop whose system is unknown (the VNC tools): checked as a POSIX command line and as
/// PowerShell, and held when either set of rules holds it. The POSIX side is the check of text typed into a terminal
/// as it is (`assess_typed_text`, what the SSH tools use for `send_raw`): a destructive pattern, or a risk the classifier
/// recognises; the "exit of the login shell" rule of `run` does not apply to a desktop's terminal.
pub fn decide_typed_any(text: &str) -> Option<Block> {
    let ps = decide_powershell(text);
    let posix = assess_typed_text(text);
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

/// The secret in a text for a session.
pub fn secret_in(text: &str, shells: &[CommandShell]) -> Option<CommandSecret> {
    shells.iter().find_map(|s| command_secret(text, *s))
}

/// The form of a command or a label that is written anywhere: its secrets replaced, also those only the drivers' rules know.
pub fn written(text: &str, shells: &[CommandShell]) -> String {
    redact_command(text, shells).text
}

/// Typed text that is nothing but a secret is no command, it fills a field. The application cannot see which one on a
/// desktop, and what goes into a password field comes from the person only, so it is refused.
pub fn bare_secret(text: &str, shells: &[CommandShell]) -> Option<Block> {
    let secret = secret_in(text, shells)?;
    let red = redact_command(text, shells);
    let mut rest = String::new();
    let mut at = 0;
    for m in &red.secrets {
        rest.push_str(&red.text[at..m.redacted.start]);
        at = m.redacted.end;
    }
    rest.push_str(&red.text[at..]);
    let rest = rest.trim();
    // A token's own prefix (`ghp_`) can stand in front of the marker.
    let bare = !red.withheld && !red.secrets.is_empty() && rest.len() <= 12 && rest.chars().all(|c| c.is_ascii_alphanumeric() || "_-.\"'".contains(c));
    bare.then_some(Block::Secret(secret.rule))
}

/// The key check of `cmd_key` (`alt+F4`, `ctrl+alt+Delete`, `super+l`). Deliberate difference: the original matched the names as
/// they were given; here the combination that is sent is checked, whatever alias or order it was written in, and also with
/// more modifiers held than the rule names.
pub fn decide_keys(keys: &[KeyCombo]) -> Option<Block> {
    let without = |k: &KeyCombo, off: &[Mod]| KeyCombo { modifiers: k.modifiers.iter().copied().filter(|m| !off.contains(m)).collect(), key: k.key }.name();
    let forms = |k: &KeyCombo| [without(k, &[Mod::Shift]), without(k, &[Mod::Shift, Mod::Win])];
    let names: Vec<String> = keys.iter().flat_map(forms).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    keys_guard(&refs, false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// `guard_label` for `click`.
pub fn decide_label(label: &str) -> Option<Block> {
    label_guard(label, false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// The audit summary of a tool's arguments (`partnerit_mcp::ArgSummary`): coordinates, key names and labels as they are;
/// the typed text only as its length (the original logged `TEKST (<n> znaków)`); a command as it is, but replaced by
/// the rule when it has a secret in it (the summary is cut, and a cut could leave half a value); a file's content only as
/// its size. `shells`: whose secret rules apply.
pub fn summarise_args(args: &Map<String, Value>, shells: &[CommandShell]) -> String {
    let mut a = args.clone();
    let withheld = |t: &str| secret_in(t, shells).map(|s| format!("[withheld: secret, rule {}]", s.rule));
    if let Some(t) = a.get("text").and_then(Value::as_str) {
        let n = t.chars().count();
        let v = match secret_in(t, shells) {
            Some(s) => format!("[typed text withheld: secret, rule {}; {n} characters]", s.rule),
            None => format!("[typed text: {n} characters]"),
        };
        a.insert("text".into(), json!(v));
    }
    for key in ["command", "label"] {
        if let Some(w) = a.get(key).and_then(Value::as_str).and_then(withheld) {
            a.insert(key.into(), json!(w));
        }
    }
    if let Some(c) = a.get("content").and_then(Value::as_str) {
        a.insert("content".into(), json!(format!("[{} bytes]", c.len())));
    }
    if let Some(keys) = a.get("keys").and_then(Value::as_array) {
        let ks: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
        // Also as the text the keys type together.
        let typed = line::shown(&ks.iter().filter_map(|k| keys::parse(k, |c| !c.is_control()).ok()).collect::<Vec<_>>());
        if let Some(w) = withheld(&ks.join(" ")).or_else(|| withheld(&typed)) {
            a.insert("keys".into(), json!(w));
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
        // A secret of either set changes nothing, and hides no other reason.
        for (secret, held) in [(format!("echo {}", fake_token()), "; rm -rf /x"), ("net user admin Fake-Pass-1 ".into(), "; Stop-Service W3SVC"), ("export API_TOKEN=fake-not-secret-e2e-0001".into(), "; rm -rf /x")] {
            assert!(secret_in(&secret, ANY_SHELL).is_some(), "{secret}");
            assert_eq!(decide_typed_any(&secret), None, "{secret}");
            assert_eq!(bare_secret(&secret, ANY_SHELL), None, "{secret}");
            let both = format!("{secret}{held}");
            assert!(matches!(decide_typed_any(&both), Some(Block::NeedsApproval { .. })), "{both}");
            let w = written(&both, ANY_SHELL);
            assert!(w.contains("[REDACTED:") && w.ends_with(held) && !w.contains(&fake_token()) && !w.contains("Fake-Pass-1") && !w.contains("e2e-0001"), "{w}");
        }
    }

    /// Nothing but a secret can be meant for a password field.
    #[test]
    fn a_bare_secret_is_not_typed() {
        for t in [fake_token(), format!(" {}\n", fake_token())] {
            assert!(matches!(bare_secret(&t, ANY_SHELL), Some(Block::Secret(_))), "{t}");
        }
        assert_eq!(bare_secret("hello", ANY_SHELL), None);
    }

    #[test]
    fn keys_and_labels() {
        let decide = |names: &[&str]| decide_keys(&names.iter().map(|n| keys::parse(n, |c| c.is_ascii_graphic()).unwrap()).collect::<Vec<_>>());
        for ordinary in ["ctrl+c", "alt+Tab", "super+r", "F4", "ctrl+Delete", "l"] {
            assert_eq!(decide(&[ordinary]), None, "{ordinary}");
        }
        for risky in ["alt+F4", "alt+F04", "alt+shift+F4", "shift+alt+f4", "super+alt+F4", "ctrl+alt+Delete", "control+alt+del", "alt+ctrl+Delete", "ctrl+shift+alt+del", "super+l", "win+l", "win+L"] {
            assert!(matches!(decide(&["Return", risky]), Some(Block::NeedsApproval { .. })), "{risky}");
        }
        assert_eq!(decide_label("OK"), None);
        assert!(matches!(decide_label("Delete all"), Some(Block::NeedsApproval { .. })));
        let mut a = Map::new();
        a.insert("text".into(), json!(format!("echo {}", fake_token())));
        let s = summarise_args(&a, ANY_SHELL);
        assert!(!s.contains(&fake_token()) && s.contains("withheld"));
    }
}
