//! `partnerit-desktop-tools`: what the two remote-desktop tool families share (work package 3.2). The RDP tools
//! (`partnerit-rdp-tools`, work package 2.2) had these pieces first; they moved here unchanged so the VNC tools
//! (`partnerit-vnc-tools`) use the same code instead of a copy. Nothing here knows a protocol: the RDP and VNC clients stay in
//! their tool crates.
//!
//! - [`grid`]: the screenshot with the original's coordinate grid (`rdp.sh` `add_grid`).
//! - [`keys`]: the closed list of key names (`xdotool` style), parsed into a neutral [`keys::KeyCombo`] that each
//!   family maps to its client's key type.
//! - [`guard`]: the secret check and the hold of risky typed text, keys and click labels ([`guard::Block`]).
//! - [`line`]: the line an agent types over several calls, judged as one.
//! - [`gate`]: the approval hold of GUI input (type, click, key) through `partnerit-approvals`, and the redemption of an
//!   approval.
//! - [`shield`]: secret redaction of tool results and the incidents of the desktop routes.
//! - [`ctx`]: the audit context of one desktop session ([`ctx::DesktopCtx`]) and the custom audit records.
//! - [`lease`]: the lease bookkeeping with concurrent calls of one conversation ([`lease::LeaseBook`]).
//! - [`fail`]: the error of a tool ([`Fail`]) and the exit codes of `rdp.sh` ([`code`]).
//! - [`responder`]: the shape of the human's answer to a password question ([`PasswordAnswer`]).
//! - [`tool`]: argument helpers of the tool layer.

pub mod clipboard;
pub mod ctx;
pub mod fail;
pub mod gate;
pub mod grid;
pub mod guard;
pub mod keys;
pub mod lease;
pub mod line;
pub mod responder;
pub mod shield;
pub mod tool;

pub use ctx::{DesktopCtx, Transport};
pub use partnerit_tool_common::limits;
pub use fail::{code, Fail};
pub use responder::{PasswordAnswer, PasswordFuture};

/// A text an agent sent, shortened and with control characters replaced, for an error message.
pub fn shown(s: &str) -> String {
    s.chars().take(80).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// The time now in milliseconds since the epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Who opened the session named `name`, as the window's questions say it: `user` for the person's own session
/// (`user-<label>`), `agent` for an agent's (`ai-<label>`, the only form an agent may give); `None` for any other name
/// (the window's own links and installations), where neither is true.
pub fn opened_by(name: &str) -> Option<&'static str> {
    if name.starts_with("user-") {
        Some("user")
    } else if name.starts_with("ai-") {
        Some("agent")
    } else {
        None
    }
}

/// Whether `n` is a session name an agent may give: `ai-<letters, digits, - or _>`, at most 64 bytes.
pub fn valid_session_name(n: &str) -> bool {
    n.len() <= 64 && n.starts_with("ai-") && n.len() > 3 && n[3..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
/// Whether two names of a server are the same name: the case and the dot at the end of a full DNS name do not matter. An address
/// and a name of one server stay two: only the network knows that they are one.
pub fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_has_one_name_in_every_spelling() {
        assert!(same_host("srv.lan.", "SRV.lan") && !same_host("srv.lan", "srv2.lan") && !same_host("192.0.2.1", "srv.lan"));
    }
}
