//! Failure reasons: why a connection attempt failed ([`ConnectError`]), why a session ended ([`EndReason`]), why a
//! session operation was refused ([`SessionError`]). Closed enums with an English message each; no message ever carries
//! a credential.

use std::fmt;
use std::time::Duration;

/// The phase of the connection sequence a timeout hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// TCP connect.
    Tcp,
    /// Waiting for the server's protocol version (an RFB server speaks first).
    Banner,
    /// Security negotiation, authentication and the server's initialisation message (desktop size and name). The time
    /// the human spends in the credential prompt is not counted.
    Handshake,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Tcp => "TCP connect",
            Stage::Banner => "waiting for the server's protocol version",
            Stage::Handshake => "the handshake (security negotiation, authentication, initialisation)",
        }
    }
}

/// The name of an RFB security type number (RFC 6143 section 7.1.2 and the registry of common extensions).
pub fn security_type_name(n: u8) -> String {
    match n {
        1 => "None".into(),
        2 => "VNC authentication".into(),
        5 => "RA2".into(),
        6 => "RA2ne".into(),
        16 => "Tight".into(),
        17 => "Ultra".into(),
        18 => "TLS".into(),
        19 => "VeNCrypt".into(),
        20 => "SASL".into(),
        21 => "MD5 hash".into(),
        22 => "xvp".into(),
        30 => "Apple Remote Desktop".into(),
        n => format!("type {n}"),
    }
}

/// Why a connection attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    InvalidTarget(String),
    InvalidOptions(String),
    /// VNC authentication and the session are not encrypted, and the address is not a literal loopback address. Refused
    /// before any network traffic; tunnel through SSH to a loopback port, or set `allow_unencrypted` explicitly.
    UnencryptedRefused { host: String },
    /// The name did not resolve, or no route to the host.
    Unreachable(String),
    /// Nothing listens on the port.
    Refused,
    TimedOut { stage: Stage, after: Duration },
    /// The server did not start with an RFB protocol version string (not a VNC server, or not one this client can
    /// talk to without a security layer in front of it).
    NotRfb,
    /// A protocol version other than 3.x.
    UnsupportedVersion(String),
    /// None of the security types the server offered is one this client implements (None, VNC authentication, Apple
    /// Remote Desktop). `offered` holds the type numbers; see [`security_type_name`].
    NoSupportedSecurity { offered: Vec<u8> },
    /// The server refused the password (or the account). `reason` is the server's text, when it sent one.
    AuthenticationFailed { reason: Option<String> },
    /// The server refuses further attempts (typically after repeated wrong passwords), with its text.
    TooManyAttempts(String),
    /// The server refused the connection with a reason before authentication.
    ServerRefused(String),
    /// The port is on this computer and another person's account listens on it, named here (see `partnerit-local-owner`). Nothing
    /// was sent to it and no password was asked for.
    ForeignListener { account: String },
    /// The human cancelled the credential question.
    Cancelled,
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
            ConnectError::UnencryptedRefused { host } => format!(
                "refused: VNC authentication and the session are not encrypted, and '{host}' is not a loopback address \
                 (tunnel through SSH to a loopback port, or allow an unencrypted connection explicitly)"
            ),
            ConnectError::Unreachable(m) => format!("server unreachable: {m}"),
            ConnectError::Refused => "connection refused: nothing listens on that port".into(),
            ConnectError::TimedOut { stage, after } => {
                format!("timed out during {} after {} ms (server not answering)", stage.as_str(), after.as_millis())
            }
            ConnectError::NotRfb => "the server did not send an RFB protocol version: not a VNC server".into(),
            ConnectError::UnsupportedVersion(v) => format!("unsupported RFB protocol version '{v}' (only 3.x is spoken)"),
            ConnectError::NoSupportedSecurity { offered } => {
                let names: Vec<String> = offered.iter().map(|n| security_type_name(*n)).collect();
                let offered = if names.is_empty() { "nothing this client could name".to_owned() } else { names.join(", ") };
                format!(
                    "no supported security type: the server offered {offered}; this client implements None, VNC \
                     authentication and Apple Remote Desktop (no VeNCrypt, TLS or RSA-AES)"
                )
            }
            ConnectError::AuthenticationFailed { reason: None } => "authentication failed: wrong password".into(),
            ConnectError::AuthenticationFailed { reason: Some(r) } => format!("authentication failed: {r}"),
            ConnectError::TooManyAttempts(r) => format!("too many authentication attempts: the server says '{r}'"),
            ConnectError::ServerRefused(r) => format!("the server refused the connection: {r}"),
            ConnectError::ForeignListener { account } => format!(
                "refused: another account of this computer listens on that port ({account}); nothing was sent to it and no \
                 password was asked for"
            ),
            ConnectError::Cancelled => "cancelled by the user".into(),
            ConnectError::Protocol(m) => format!("protocol error: {m}"),
        }
    }

    /// Whether a later attempt may succeed without a change.
    pub fn is_retryable(&self) -> bool {
        matches!(self, ConnectError::Unreachable(_) | ConnectError::Refused | ConnectError::TimedOut { .. })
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
    /// The connection closed. `vnc-rs` does not tell a server that closed it (a stopped server, a kicked viewer, an
    /// exclusive connection that replaced this one) from a network loss, so this covers both.
    ConnectionClosed,
    /// The VNC engine reported an error (malformed data, a limit exceeded), with its text.
    Failed(String),
    Protocol(String),
}

impl EndReason {
    pub fn message(&self) -> String {
        match self {
            EndReason::ClientDisconnect => "disconnected by the client".into(),
            EndReason::AgentDisconnect => "disconnected by the agent".into(),
            EndReason::Application { text, .. } => format!("ended by the application: {text}"),
            EndReason::ConnectionClosed => "the connection closed (the server ended it, or the network broke)".into(),
            EndReason::Failed(r) => format!("the VNC engine failed: {r}"),
            EndReason::Protocol(r) => format!("protocol error: {r}"),
        }
    }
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
    TooLarge { limit: usize },
    TimedOut(Duration),
}

impl SessionError {
    pub fn message(&self) -> String {
        match self {
            SessionError::Ended(r) => format!("the session has ended: {}", r.message()),
            SessionError::InputPaused => "input is paused".into(),
            SessionError::InvalidInput(m) => format!("invalid input: {m}"),
            SessionError::TooLarge { limit } => format!("larger than the limit of {limit} bytes"),
            SessionError::TimedOut(d) => format!("no answer within {} ms", d.as_millis()),
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for SessionError {}
