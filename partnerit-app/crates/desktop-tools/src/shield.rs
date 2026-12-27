//! Secret redaction of what the desktop and web tools return (plan, "Secret leak control"), and the incidents of their
//! routes: [`partnerit_tool_common::shield`] for a [`DesktopCtx`]. The shield, the call being served ([`CALL`]) and the
//! sink are shared with the SSH tools since job-yd4.9 (2) and job-jmb; before that this crate had a copy of the SSH
//! tools' module and the web tools a copy of this one.

use crate::ctx::{DesktopCtx, Transport};
use crate::fail::Fail;
use partnerit_audit::{Reach, Reached};
use partnerit_identity::ConversationId;
use partnerit_secrets::{CorrelationKey, Redaction, Where, Who};
use partnerit_tool_common::command::{CommandCtx, CommandLog};
use serde_json::Value;

pub use partnerit_tool_common::shield::{cut_redacted, origin, subject, CallInfo, ShieldCtx, SinkSlot, ToolFail, CALL, TOOL_RESULT_REACH};

/// The redaction of one tool result of a desktop or web session.
pub type Shield = partnerit_tool_common::shield::Shield<DesktopCtx>;

/// A secret in a web page: not the model (redacted), the host (it served it), not the application's disk (the web
/// tools keep no page on disk).
pub const PAGE_REACH: Reached = Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No };

impl ShieldCtx for DesktopCtx {
    fn redact(&self, text: &str) -> Redaction {
        DesktopCtx::redact(self, text)
    }

    /// A secret of a command that is an incident already is not another one when the result shows it.
    fn first_report(&self, _rule: &str, key: &CorrelationKey) -> bool {
        !self.commands.known(key)
    }

    /// The session's place now: a web page's origin changes with a navigation during the call. For RDP and VNC the
    /// host is fixed, so this is the place the shield was made with.
    fn current_where(&self) -> Option<Where> {
        Some(self.incident_parties(None).1)
    }

    fn reach(&self) -> Reached {
        match self.transport {
            Transport::Web => PAGE_REACH,
            Transport::Rdp | Transport::Vnc | Transport::Display | Transport::Console => TOOL_RESULT_REACH,
        }
    }
}

impl CommandCtx for DesktopCtx {
    fn command_log(&self) -> &CommandLog {
        &self.commands
    }

    fn correlation_of(&self, text: &str, range: std::ops::Range<usize>) -> Option<CorrelationKey> {
        DesktopCtx::correlation_of(self, text, range)
    }

    fn parties(&self, who: Option<&ConversationId>) -> (Who, Where) {
        self.incident_parties(who)
    }
}

impl ToolFail for Fail {
    fn parts_mut(&mut self) -> (&mut String, &mut Value) {
        (&mut self.message, &mut self.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_redacted_and_cut_outside_markers() {
        let token = ["gh", "p_", &"FaKeRdP0ShIeLd".repeat(3)[..36]].concat();
        let mut sh = Shield::new(None, Who::default(), Where::default(), "tmux_rdp_exec");
        let red = sh.text("output", &format!("value {token}\n"));
        assert!(!red.contains(&token) && red.contains(partnerit_secrets::MARKER_WORD), "{red}");
        let start = red.find('[').unwrap();
        let (cut, was) = cut_redacted(red.clone(), start + 3);
        assert!(was && cut.len() == start);
    }

    #[test]
    fn a_web_session_reaches_no_disk() {
        let web = DesktopCtx::new(Transport::Web, 1, "ai-web", None, "https://example.test");
        let rdp = DesktopCtx::new(Transport::Rdp, 2, "ai-win", None, "win01");
        assert_eq!(ShieldCtx::reach(&web), PAGE_REACH);
        assert_eq!(ShieldCtx::reach(&rdp), TOOL_RESULT_REACH);
        web.set_host("https://other.test");
        assert_eq!(web.current_where().unwrap().host.as_deref(), Some("https://other.test"));
    }
}
