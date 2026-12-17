//! The clipboard text of a desktop session (RDP, VNC, display) that crosses the link between the window's person and
//! the session. Text going to the session passes secret detection like every other text that reaches a session; the
//! audit records carry the length, never the text.
//!
//! | kind | when | data |
//! |---|---|---|
//! | `clipboard_set` | the person's text went to the session's clipboard | direction `to_session`, length |
//! | `clipboard_blocked` | the text held a secret and went nowhere | direction `to_session`, category `secret`, rule, length |
//! | `clipboard_read` | the person read the session's clipboard | direction `from_session`, length |

use crate::ctx::{record_with, DesktopCtx};
use crate::guard::secret_in;
use crate::shield::SinkSlot;
use partnerit_audit::Writer;
use partnerit_secrets::CommandShell;
use partnerit_tool_common::command::{refused, Sent};
use serde_json::json;

/// The rule that finds a secret in `text`, when one does: the secret rules of a command line in each of `shells`, then
/// the detector of credentials in any text.
pub fn secret_rule(text: &str, shells: &[CommandShell]) -> Option<String> {
    // The rules of a command line include the detector of credentials in any text.
    secret_in(text, shells).map(|c| c.rule)
}

/// Checks the text the person sends to the session's clipboard. A secret refuses it (`Err` with the rule): an incident
/// is recorded and so is the audit record `clipboard_blocked`. Otherwise `clipboard_set` is recorded (the caller has
/// not sent it yet; a failed send is the caller's error).
pub fn check_to_session(audit: &Writer, incidents: &SinkSlot, ctx: &DesktopCtx, text: &str, shells: &[CommandShell]) -> Result<(), String> {
    let length = text.chars().count();
    if let Some(secret) = secret_in(text, shells) {
        refused(ctx, incidents, Sent { tool: "window_clipboard", field: "clipboard", text, who: None, approved: false }, &secret);
        let rule = secret.rule;
        record_with(audit, &ctx.user_context(), &ctx.name(), "clipboard_blocked", json!({"direction": "to_session", "category": "secret", "rule": rule, "length": length}));
        return Err(rule);
    }
    record_with(audit, &ctx.user_context(), &ctx.name(), "clipboard_set", json!({"direction": "to_session", "length": length}));
    Ok(())
}

/// Records that the person read the session's clipboard.
pub fn record_from_session(audit: &Writer, ctx: &DesktopCtx, length: usize) {
    record_with(audit, &ctx.user_context(), &ctx.name(), "clipboard_read", json!({"direction": "from_session", "length": length}));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{ANY_SHELL, POWERSHELL};

    /// A visibly fake token of the shape a code host issues, assembled at run time.
    fn fake_token() -> String {
        ["gh", "p_", &"FaKeClIpB0aRd".repeat(3)].concat()
    }

    #[test]
    fn a_credential_is_found_and_plain_text_is_not() {
        assert!(secret_rule(&format!("export T={}", fake_token()), ANY_SHELL).is_some());
        assert!(secret_rule(&fake_token(), POWERSHELL).is_some());
        assert_eq!(secret_rule("meeting notes: lunch at noon", ANY_SHELL), None);
    }
}
