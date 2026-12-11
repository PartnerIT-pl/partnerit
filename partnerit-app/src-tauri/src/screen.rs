//! What the window shows for each state of the login, and what each login event makes the window do. Pure logic (no
//! window, no network), so the mapping is unit-tested.

use partnerit_auth::{AuthError, AuthEvent, EndReason, SessionState};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Screen {
    /// Start-up: the terminal core is being found and the stored login is being checked.
    Starting,
    /// The work mode has not been chosen yet: "standalone" or "server" is asked before anything else, and no work starts.
    ModeChoice,
    Login,
    Workspace,
}

/// A message on the login screen about why the user is there. The page translates `login.notice.<code>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    Ended(EndReason),
    /// The ticket has expired and the server cannot be reached: it is needed to continue.
    ServerNeeded,
}

impl Notice {
    pub fn code(self) -> &'static str {
        match self {
            Notice::Ended(EndReason::Logout) => "logout",
            Notice::Ended(EndReason::Revoked) => "revoked",
            Notice::Ended(EndReason::OfflineGrace) => "offline_grace",
            Notice::Ended(EndReason::ExpiredNoRefresh) => "expired_no_refresh",
            Notice::ServerNeeded => "server_needed",
        }
    }
}

/// What the controller has to do besides updating the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The user may work: start the bundled core if it is not running.
    StartWork,
    /// End every terminal (and, later, every session and agent) now.
    EndAllSessions(EndReason),
}

/// The window's own memory of the login, beside the state kept by `partnerit-auth`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UiState {
    pub startup_done: bool,
    /// Work has been possible in this run since the last end of all sessions. While the ticket is being renewed after
    /// its expiry, terminals that are open stay on screen; at a start with an expired ticket there are none.
    pub work_open: bool,
    pub notice: Option<Notice>,
    /// An unobtrusive status line for a failed renewal: the code of the error (`login.status.<code>`).
    pub status: Option<&'static str>,
}

impl UiState {
    pub fn screen(&self, state: SessionState) -> Screen {
        if !self.startup_done {
            return Screen::Starting;
        }
        match state {
            SessionState::LoggedOut | SessionState::LoginRequired => Screen::Login,
            SessionState::Valid => Screen::Workspace,
            SessionState::ExpiredRenewing if self.work_open => Screen::Workspace,
            SessionState::ExpiredRenewing => Screen::Login,
        }
    }

    /// The effect of one event of `partnerit-auth` on the window.
    pub fn apply(&mut self, event: &AuthEvent) -> Vec<Effect> {
        match event {
            AuthEvent::LoggedIn { .. } | AuthEvent::Renewed { .. } => {
                self.work_open = true;
                self.notice = None;
                self.status = None;
                vec![Effect::StartWork]
            }
            AuthEvent::RenewalFailed { code, .. } => {
                self.status = Some(error_status(code));
                Vec::new()
            }
            AuthEvent::EndAllSessions { reason } => {
                // After a start with an expired ticket nothing was running, so "the offline time ran out" would
                // only confuse: the page keeps saying that the server is needed.
                if self.work_open || *reason != EndReason::OfflineGrace {
                    self.notice = Some(Notice::Ended(*reason));
                }
                self.work_open = false;
                self.status = None;
                vec![Effect::EndAllSessions(*reason)]
            }
            AuthEvent::LoginRequired | AuthEvent::LoggedOut => Vec::new(),
        }
    }

    /// The start-up renewal of an expired ticket failed: the user needs the server.
    pub fn server_needed(&mut self) {
        if self.notice.is_none() {
            self.notice = Some(Notice::ServerNeeded);
        }
    }
}

/// The status text for a failed renewal depends only on whether the server was the problem.
fn error_status(code: &str) -> &'static str {
    match code {
        "network" => "network",
        "server_status" => "server_status",
        "storage" => "storage",
        _ => "failed",
    }
}

/// The code of the text shown on the login screen when a login ends in an error (`login.error.<code>`).
pub fn login_error_code(error: &AuthError) -> &'static str {
    match error {
        AuthError::Network(_) | AuthError::ServerStatus(_) => "unreachable",
        AuthError::LoginCancelled => "cancelled",
        AuthError::LoginTimeout => "timeout",
        // The server refuses the device: revoked or deleted by an administrator.
        AuthError::Rejected { error, .. } if error == "invalid_client" => "device_refused",
        AuthError::Rejected { .. } | AuthError::AuthorizationDenied(_) => "refused",
        AuthError::BrowserOpen(_) => "browser",
        AuthError::Storage(_) => "storage",
        AuthError::LoginInProgress => "in_progress",
        AuthError::Listener(_) => "listener",
        AuthError::Protocol(_) | AuthError::Ticket(_) | AuthError::IssuerMismatch => "protocol",
        AuthError::NotLoggedIn => "protocol",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_auth::Ticket;

    fn ticket() -> Ticket {
        Ticket { user_id: "u1".into(), name: None, roles: vec!["operator".into()], device_id: "d1".into(), issued_at: Some(1), expires_at: 100 }
    }

    fn started() -> UiState {
        UiState { startup_done: true, ..UiState::default() }
    }

    #[test]
    fn the_screen_follows_the_state() {
        let s = started();
        assert_eq!(s.screen(SessionState::LoggedOut), Screen::Login);
        assert_eq!(s.screen(SessionState::LoginRequired), Screen::Login);
        assert_eq!(s.screen(SessionState::Valid), Screen::Workspace);
        assert_eq!(UiState::default().screen(SessionState::Valid), Screen::Starting);
    }

    #[test]
    fn an_expired_ticket_keeps_open_terminals_but_does_not_open_the_workspace_at_start() {
        let mut s = started();
        assert_eq!(s.screen(SessionState::ExpiredRenewing), Screen::Login);
        s.apply(&AuthEvent::LoggedIn { ticket: ticket() });
        assert_eq!(s.screen(SessionState::ExpiredRenewing), Screen::Workspace);
    }

    #[test]
    fn login_and_renewal_start_work_and_clear_the_messages() {
        let mut s = started();
        s.notice = Some(Notice::ServerNeeded);
        s.status = Some("network");
        assert_eq!(s.apply(&AuthEvent::LoggedIn { ticket: ticket() }), vec![Effect::StartWork]);
        assert_eq!((s.notice, s.status, s.work_open), (None, None, true));
        s.status = Some("network");
        assert_eq!(s.apply(&AuthEvent::Renewed { ticket: ticket() }), vec![Effect::StartWork]);
        assert_eq!(s.status, None);
    }

    #[test]
    fn a_failed_renewal_only_sets_the_status() {
        let mut s = started();
        s.work_open = true;
        assert!(s.apply(&AuthEvent::RenewalFailed { will_retry: true, code: "network" }).is_empty());
        assert_eq!(s.status, Some("network"));
        s.apply(&AuthEvent::RenewalFailed { will_retry: true, code: "something_else" });
        assert_eq!(s.status, Some("failed"));
        assert!(s.work_open, "the terminals keep running through the grace period");
    }

    #[test]
    fn every_end_reason_ends_all_sessions_and_leaves_a_notice() {
        for (reason, code) in [
            (EndReason::Logout, "logout"),
            (EndReason::Revoked, "revoked"),
            (EndReason::OfflineGrace, "offline_grace"),
            (EndReason::ExpiredNoRefresh, "expired_no_refresh"),
        ] {
            let mut s = started();
            s.work_open = true;
            s.status = Some("network");
            assert_eq!(s.apply(&AuthEvent::EndAllSessions { reason }), vec![Effect::EndAllSessions(reason)]);
            assert_eq!(s.notice.map(Notice::code), Some(code));
            assert!(!s.work_open && s.status.is_none());
            assert!(s.apply(&AuthEvent::LoginRequired).is_empty());
            assert!(s.apply(&AuthEvent::LoggedOut).is_empty());
        }
    }

    #[test]
    fn running_out_of_grace_after_a_start_without_work_keeps_saying_the_server_is_needed() {
        let mut s = started();
        s.server_needed();
        s.apply(&AuthEvent::EndAllSessions { reason: EndReason::OfflineGrace });
        assert_eq!(s.notice, Some(Notice::ServerNeeded));
        s.apply(&AuthEvent::EndAllSessions { reason: EndReason::Revoked });
        assert_eq!(s.notice, Some(Notice::Ended(EndReason::Revoked)));
    }

    #[test]
    fn login_errors_map_to_translatable_codes() {
        assert_eq!(login_error_code(&AuthError::Network("x".into())), "unreachable");
        assert_eq!(login_error_code(&AuthError::ServerStatus(502)), "unreachable");
        assert_eq!(login_error_code(&AuthError::LoginCancelled), "cancelled");
        assert_eq!(login_error_code(&AuthError::LoginTimeout), "timeout");
        assert_eq!(login_error_code(&AuthError::Rejected { error: "invalid_client".into(), status: 401 }), "device_refused");
        assert_eq!(login_error_code(&AuthError::Rejected { error: "invalid_grant".into(), status: 400 }), "refused");
        assert_eq!(login_error_code(&AuthError::AuthorizationDenied("access_denied".into())), "refused");
        assert_eq!(login_error_code(&AuthError::BrowserOpen("x".into())), "browser");
        assert_eq!(login_error_code(&AuthError::Storage("x".into())), "storage");
    }
}
