//! Failure reasons: why a connection attempt failed ([`ConnectError`]), why a session ended ([`EndReason`]), why a
//! session operation was refused ([`SessionError`]). Closed enums with an English message each; no message ever carries
//! a credential.

use std::fmt;
use std::time::Duration;

use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_session::GracefulDisconnectReason;

use crate::entra::EntraError;
use crate::tls::Fingerprint;

/// The phase of the connection sequence a timeout hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// TCP connect.
    Tcp,
    /// X.224 negotiation and the TLS handshake.
    Negotiation,
    /// CredSSP (NLA), licensing, capabilities, connection finalisation.
    Finalization,
    /// Waiting for evidence of a logon on a server without NLA.
    Logon,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Tcp => "TCP connect",
            Stage::Negotiation => "negotiation and TLS handshake",
            Stage::Finalization => "authentication and connection finalisation",
            Stage::Logon => "waiting for the logon",
        }
    }
}

/// How an authentication failure was established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvidence {
    /// The server refused the credentials during CredSSP (NLA), or sent a logon error notification.
    ServerRefused,
    /// A server without NLA (xrdp, or Windows with the TLS security layer) gives no error for a wrong password: it
    /// shows its own login screen. The library waits for evidence of a logon (the server's logon notification, or its
    /// "user logged on" message on the drive channel) and reports this when none came within the given time. Inferred,
    /// not stated by the server.
    NoLogonWithin(Duration),
    /// The sign-in with a Microsoft Entra account failed.
    Entra(EntraError),
}

/// What the server said about the account (CredSSP status or logon notification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountProblem {
    Disabled,
    LockedOut,
    Expired,
    PasswordExpired,
    PasswordMustChange,
    /// A restriction such as "blank password not allowed".
    Restricted,
    LogonHours,
    Workstation,
    /// The account has no right to log on remotely.
    LogonNotGranted,
}

impl AccountProblem {
    pub fn message(self) -> &'static str {
        match self {
            AccountProblem::Disabled => "the account is disabled",
            AccountProblem::LockedOut => "the account is locked out",
            AccountProblem::Expired => "the account has expired",
            AccountProblem::PasswordExpired => "the password has expired",
            AccountProblem::PasswordMustChange => "the password must be changed before the first logon",
            AccountProblem::Restricted => "an account restriction prevents this logon",
            AccountProblem::LogonHours => "the account may not log on at this time",
            AccountProblem::Workstation => "the account may not log on from this computer",
            AccountProblem::LogonNotGranted => "the account has no right to log on remotely",
        }
    }
}

/// Why Windows holds a logon that has not finished: the server's logon notification of a dialog that Winlogon shows in
/// this connection's session ([MS-RDPBCGR] 2.2.10.1.1.4.1.1, the `LOGON_MSG_*` types; the spec gives only the dialog's
/// name). These are states, not failures (job-4lj.129): the logon can still go on when the dialog is answered, or when
/// the other account lets the session go, which Windows usually does by itself after a while. A connection that shows
/// no picture cannot see the dialog, so the reason is kept and named when a wait for the logon runs out.
///
/// Untested against a real second account: the Windows test machine has one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogonNotice {
    /// `LOGON_MSG_BUMP_OPTIONS`: the "Session Contention" dialog. Another account holds the computer's session, and
    /// Windows asks in this connection's session whether to take it over.
    SessionContention,
    /// `LOGON_MSG_SESSION_BUSY_OPTIONS`: the "Session Busy" dialog. Another account is signed in, and Windows asks it to
    /// let the session go.
    SessionBusy,
    /// `LOGON_MSG_DISCONNECT_REFUSED`: the "Disconnection Refused" dialog. The signed-in account refused to let the
    /// session go.
    DisconnectRefused,
    /// `LOGON_MSG_RECONNECT_OPTIONS`: the "Session Reconnection" dialog, shown in this connection's session.
    Reconnection,
}

impl LogonNotice {
    pub fn message(self) -> &'static str {
        match self {
            LogonNotice::SessionContention => {
                "another account is signed in on the Windows computer, or this account has another session there that does not \
                 answer, and Windows shows its Session Contention dialog in this connection's session, asking whether to \
                 end the other session; the logon goes on only \
                 when the dialog is answered in the session's picture or the other account signs out"
            }
            LogonNotice::SessionBusy => {
                "another account is signed in on the Windows computer, and Windows shows its Session Busy dialog: it is \
                 asking that account to let the session go; the logon goes on when it agrees, or when Windows \
                 disconnects it after it does not answer"
            }
            LogonNotice::DisconnectRefused => {
                "the account signed in on the Windows computer refused to let its session go (Windows shows its \
                 Disconnection Refused dialog); the logon cannot go on until that account signs out"
            }
            LogonNotice::Reconnection => {
                "Windows shows its Session Reconnection dialog in this connection's session; the logon waits for an \
                 answer there"
            }
        }
    }

    /// Whether the logon cannot go on without a change at the computer, so a wait for it can stop at once. Only a
    /// refusal by the signed-in account says so; the other dialogs wait for an answer.
    pub fn is_final(self) -> bool {
        matches!(self, LogonNotice::DisconnectRefused)
    }
}

impl fmt::Display for LogonNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// The text of [`ConnectError::NlaRequired`] when the server takes only Microsoft Entra accounts and the connection was
/// started with a password ([`ConnectError::is_entra_required`]).
pub(crate) const ENTRA_REQUIRED: &str = "Microsoft Entra authentication (this server takes no password: connect with a Microsoft Entra account)";

/// Why a connection attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    InvalidTarget(String),
    InvalidOptions(String),
    /// The name did not resolve, or no route to the host.
    Unreachable(String),
    /// Nothing listens on the port.
    Refused,
    TimedOut { stage: Stage, after: Duration },
    /// The TLS handshake failed (including a handshake signature that does not match the certificate).
    Tls(String),
    /// The human (or the caller's trust decision) did not accept an unknown certificate.
    CertificateNotTrusted { fingerprint: Fingerprint },
    /// The certificate differs from the one known for this host and the change was not accepted explicitly.
    CertificateChanged { known: Fingerprint, presented: Fingerprint },
    /// NLA was required by the options, and the server selected a weaker protocol.
    NlaNotOffered { selected: String },
    /// The server requires a security protocol the client did not offer.
    NlaRequired(String),
    AuthenticationFailed { evidence: AuthEvidence },
    AccountRestricted(AccountProblem),
    /// No logon came while Windows held it with one of its logon dialogs (the last one it reported). `after` is how
    /// long the wait ran; a [`LogonNotice::is_final`] notice ends the wait at once.
    LogonHeld { notice: LogonNotice, after: Duration },
    /// The human cancelled a question (certificate or credentials).
    Cancelled,
    /// A TLS record the client could not decrypt, after CredSSP had succeeded (spike pitfall 15). Retried once
    /// automatically; this is reported when the retry failed the same way.
    TlsRecordError,
    /// The server ended the connection during the connection sequence.
    ServerEnded(EndReason),
    Protocol(String),
}

impl From<crate::target::InvalidTarget> for ConnectError {
    fn from(e: crate::target::InvalidTarget) -> ConnectError {
        ConnectError::InvalidTarget(e.0)
    }
}

impl ConnectError {
    pub fn message(&self) -> String {
        match self {
            ConnectError::InvalidTarget(m) => format!("invalid target: {m}"),
            ConnectError::InvalidOptions(m) => format!("invalid options: {m}"),
            ConnectError::Unreachable(m) => format!("server unreachable: {m}"),
            ConnectError::Refused => "connection refused: nothing listens on that port".into(),
            ConnectError::TimedOut { stage, after } => {
                format!("timed out during {} after {} ms (server not answering)", stage.as_str(), after.as_millis())
            }
            ConnectError::Tls(m) => format!("TLS failure: {m}"),
            ConnectError::CertificateNotTrusted { fingerprint } => {
                format!("server certificate not trusted ({fingerprint})")
            }
            ConnectError::CertificateChanged { known, presented } => format!(
                "server certificate changed: known {known}, presented {presented}; refused before any credential was \
                 sent (accept the change explicitly only if the server's certificate was really replaced)"
            ),
            ConnectError::NlaNotOffered { selected } => {
                format!("the server did not offer NLA (it selected {selected}) and the options require it")
            }
            ConnectError::NlaRequired(m) => format!("the server requires a security protocol the client did not offer: {m}"),
            ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused } => {
                "authentication failed: the server refused the user name or password".into()
            }
            ConnectError::AuthenticationFailed { evidence: AuthEvidence::NoLogonWithin(d) } => format!(
                "authentication failed: no logon within {} s (a server without NLA shows its own login screen \
                 instead of an error; wrong user name or password is the usual cause)",
                d.as_secs()
            ),
            ConnectError::AuthenticationFailed { evidence: AuthEvidence::Entra(e) } => format!("Microsoft Entra sign-in failed: {}", e.message()),
            ConnectError::AccountRestricted(p) => format!("logon refused: {}", p.message()),
            ConnectError::LogonHeld { notice, after } => format!("no logon after {} s: {}", after.as_secs(), notice.message()),
            ConnectError::Cancelled => "cancelled by the user".into(),
            ConnectError::TlsRecordError => {
                "the server sent a TLS record the client could not decrypt after authentication, also on the retry".into()
            }
            ConnectError::ServerEnded(r) => format!("the server ended the connection during the connection sequence: {}", r.message()),
            ConnectError::Protocol(m) => format!("protocol error: {m}"),
        }
    }

    /// The server takes only Microsoft Entra accounts, and the connection was started with a password.
    pub fn is_entra_required(&self) -> bool {
        matches!(self, ConnectError::NlaRequired(m) if m == ENTRA_REQUIRED)
    }

    /// Whether a later attempt may succeed without a change: a refused logon or a changed certificate is final.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            ConnectError::Unreachable(_)
                | ConnectError::Refused
                | ConnectError::TimedOut { .. }
                | ConnectError::TlsRecordError
                | ConnectError::ServerEnded(_)
                | ConnectError::LogonHeld { .. }
        )
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for ConnectError {}

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// [`crate::Session::disconnect`] was called: the person ended it, or the last handle went.
    ClientDisconnect,
    /// [`crate::Session::disconnect_by_agent`] was called.
    AgentDisconnect,
    /// The application ended it for a reason of its own ([`crate::Manager::end_all`],
    /// [`crate::Session::end_by_application`]): the caller's stable code, which readers match on, and its text, which
    /// they only show.
    Application { code: &'static str, text: String },
    /// The server ended the connection without a specific reason. On xrdp a takeover by a second connection reads like
    /// this too (spike, Q7).
    ServerDisconnect,
    /// Another connection took over the session (Windows: "Another user connected to the server").
    OtherConnection,
    /// An administrator disconnected the session.
    AdminDisconnect,
    /// An administrator logged the session off.
    AdminLogoff,
    /// The user logged off.
    UserLogoff,
    IdleTimeout,
    SessionTimeLimit,
    ServerShutdown,
    ServerReboot,
    /// Any other reason the server gave, as its text.
    ServerReason(String),
    /// The connection broke (reset, end of stream, network loss).
    ConnectionLost(String),
    /// The server did not finish a step that needs its answer in time.
    NotAnswering(Duration),
    Protocol(String),
}

impl EndReason {
    pub fn message(&self) -> String {
        match self {
            EndReason::ClientDisconnect => "disconnected by the client".into(),
            EndReason::AgentDisconnect => "disconnected by the agent".into(),
            EndReason::Application { text, .. } => format!("ended by the application: {text}"),
            EndReason::ServerDisconnect => "the server ended the connection (no reason given)".into(),
            EndReason::OtherConnection => "another connection took over the session".into(),
            EndReason::AdminDisconnect => "session disconnected by an administrator".into(),
            EndReason::AdminLogoff => "session ended by an administrator (logoff)".into(),
            EndReason::UserLogoff => "the user logged off".into(),
            EndReason::IdleTimeout => "the server's idle time limit elapsed".into(),
            EndReason::SessionTimeLimit => "the server's session time limit elapsed".into(),
            EndReason::ServerShutdown => "the server is shutting down".into(),
            EndReason::ServerReboot => "the server is restarting".into(),
            EndReason::ServerReason(r) => format!("ended by the server: {r}"),
            EndReason::ConnectionLost(r) => format!("connection lost: {r}"),
            EndReason::NotAnswering(d) => format!("the server stopped answering (no reply within {} s)", d.as_secs()),
            EndReason::Protocol(r) => format!("protocol error: {r}"),
        }
    }

    /// Whether this end, seen while the logon or the worker start is still going on, is Windows ending the new session
    /// right after sign-in ("logoff by user"). It happens just after another account's session on the same computer
    /// ended. `AdminLogoff` is left out on purpose: it is an administrator's deliberate act, and telling the person
    /// that signing in again usually works would mislead.
    pub fn is_logon_ended(&self) -> bool {
        matches!(self, EndReason::UserLogoff)
    }

    /// The message for [`EndReason::is_logon_ended`]: what happened, why it can, and what to do.
    pub fn logon_ended_message() -> &'static str {
        "Windows ended the new session before it was ready to use. This can happen when another account is signed in on \
         that computer, or when its session has just ended. Try again. If it happens again, sign out the other account first."
    }

    /// Whether the session on the server probably still exists, so a reconnect lands in it.
    pub fn session_may_survive(&self) -> bool {
        !matches!(
            self,
            EndReason::AdminLogoff | EndReason::UserLogoff | EndReason::ServerShutdown | EndReason::ServerReboot
        )
    }

    /// Maps IronRDP's disconnect reason. `client_asked` tells whether the client had sent a shutdown request (then the
    /// server's plain MCS "user requested" is the answer to it).
    pub(crate) fn from_server(reason: &GracefulDisconnectReason, client_asked: bool) -> EndReason {
        match reason {
            GracefulDisconnectReason::UserInitiated if client_asked => EndReason::ClientDisconnect,
            GracefulDisconnectReason::UserInitiated | GracefulDisconnectReason::ServerInitiated => {
                EndReason::ServerDisconnect
            }
            GracefulDisconnectReason::Other(text) => from_error_info_text(text),
        }
    }
}

/// `ironrdp-session` turns a Server Set Error Info code into its description text only
/// (`GracefulDisconnectReason::Other`), so the known codes are recognised by comparing with the texts the same
/// `ironrdp-pdu` version produces for them.
fn from_error_info_text(text: &str) -> EndReason {
    use ProtocolIndependentCode as C;
    let known = [
        (C::DisconnectedByOtherconnection, EndReason::OtherConnection),
        (C::RpcInitiatedDisconnect, EndReason::AdminDisconnect),
        (C::RpcInitiatedDisconnectByuser, EndReason::AdminDisconnect),
        (C::RpcInitiatedLogoff, EndReason::AdminLogoff),
        (C::LogoffByUser, EndReason::UserLogoff),
        (C::IdleTimeout, EndReason::IdleTimeout),
        (C::LogonTimeout, EndReason::SessionTimeLimit),
        (C::ServerShutdown, EndReason::ServerShutdown),
        (C::ServerReboot, EndReason::ServerReboot),
    ];
    for (code, reason) in known {
        if ErrorInfo::ProtocolIndependentCode(code).description() == text {
            return reason;
        }
    }
    EndReason::ServerReason(text.to_owned())
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

/// Why a session operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The session has ended.
    Ended(EndReason),
    /// Input is paused ([`crate::Session::pause_input`]).
    InputPaused,
    InvalidInput(String),
    /// The feature is not available (yet) on this connection, with the reason.
    NotAvailable(String),
    TooLarge { limit: usize },
    TimedOut(Duration),
    Protocol(String),
}

impl SessionError {
    pub fn message(&self) -> String {
        match self {
            SessionError::Ended(r) => format!("the session has ended: {}", r.message()),
            SessionError::InputPaused => "input is paused".into(),
            SessionError::InvalidInput(m) => format!("invalid input: {m}"),
            SessionError::NotAvailable(m) => format!("not available: {m}"),
            SessionError::TooLarge { limit } => format!("larger than the limit of {limit} bytes"),
            SessionError::TimedOut(d) => format!("no answer within {} ms", d.as_millis()),
            SessionError::Protocol(m) => format!("protocol error: {m}"),
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for SessionError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_user_logoff_is_a_logon_that_ended() {
        assert!(EndReason::UserLogoff.is_logon_ended());
        assert!(!EndReason::AdminLogoff.is_logon_ended());
        assert!(!EndReason::ServerDisconnect.is_logon_ended());
        assert!(EndReason::logon_ended_message().contains("sign out the other account first"));
    }

    #[test]
    fn server_error_info_texts_map_to_reasons() {
        let other = |c| GracefulDisconnectReason::Other(ErrorInfo::ProtocolIndependentCode(c).description());
        assert_eq!(
            EndReason::from_server(&other(ProtocolIndependentCode::DisconnectedByOtherconnection), false),
            EndReason::OtherConnection
        );
        assert_eq!(
            EndReason::from_server(&other(ProtocolIndependentCode::RpcInitiatedDisconnect), false),
            EndReason::AdminDisconnect
        );
        assert_eq!(EndReason::from_server(&other(ProtocolIndependentCode::RpcInitiatedLogoff), false), EndReason::AdminLogoff);
        assert_eq!(
            EndReason::from_server(&GracefulDisconnectReason::UserInitiated, true),
            EndReason::ClientDisconnect
        );
        assert_eq!(
            EndReason::from_server(&GracefulDisconnectReason::UserInitiated, false),
            EndReason::ServerDisconnect
        );
        assert!(matches!(
            EndReason::from_server(&GracefulDisconnectReason::Other("x".into()), false),
            EndReason::ServerReason(_)
        ));
        assert_eq!(EndReason::OtherConnection.message(), "another connection took over the session");
        assert_eq!(EndReason::AdminLogoff.message(), "session ended by an administrator (logoff)");
    }
}
