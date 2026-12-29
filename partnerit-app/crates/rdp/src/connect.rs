//! The connection sequence: TCP, X.224 negotiation, the TLS upgrade with the application's verifier, the trust
//! decision, the credentials, CredSSP (NLA) and the rest of the connection sequence, then the session task.
//!
//! Port of the RDP spike's `Client::connect` (its code was removed after its findings were recorded) and its "Recommended design" (`docs/spikes/rdp.md`):
//! - the certificate is decided after the TLS handshake and before anything else is sent, so no credential goes to a
//!   server whose certificate was not accepted, and CredSSP binds the public key of that same certificate;
//! - the credentials are asked for only then (the spike took them from the environment);
//! - `connect_finalize` of `ironrdp-async` is driven here step by step instead (same steps, same multitransport
//!   refusal), so that the password can be zeroed in the connector right after the Client Info PDU, before the
//!   connector clones its configuration into the reactivation factory (see the crate documentation, "Credentials");
//! - one automatic retry after a TLS record error in finalization (spike, pitfall 15), recorded in [`ConnectInfo`];
//! - on a server without NLA (xrdp) the connection completes even with a wrong password: the server shows its own login
//!   screen. Success is then the evidence of a logon (see [`ConnectOptions::logon_timeout`]).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::credssp::CredsspSequence;
use ironrdp_connector::sspi::credssp::NStatusCode;
use ironrdp_connector::State as _;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, ClientConnectorState, ConnectionOutcome, ConnectorError, ConnectorErrorKind,
    Credentials as RdpCredentials, DesktopSize, MultitransportResult, ServerName,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::nego::{FailureCode, SecurityProtocol};
use ironrdp_pdu::rdp::capability_sets::{client_codecs_capabilities, BitmapCodecs, MajorPlatformType};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu;
use ironrdp_rdpdr::Rdpdr;
use ironrdp_session::ActiveStageBuilder;
use ironrdp_tokio::TokioFramed;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::clipboard::{ClipBackend, ClipShared, DEFAULT_CLIPBOARD_LIMIT};
use crate::credentials::{CredentialAnswer, CredentialRequest, CredentialSource, Credentials};
use crate::drive::{DriveBackend, DriveOptions, DriveShared};
use crate::entra::{self, Device, EntraAnswer, EntraError, EntraRequest, EntraTarget, PopKey, SignedIn, SIGN_IN_TIMEOUT};
use crate::limits::{new_image, Limits};
use crate::error::{AccountProblem, AuthEvidence, ConnectError, EndReason, Stage, ENTRA_REQUIRED};
use crate::manager::{Event, NoObserver, SessionObserver};
use partnerit_credentials::{zero_bytes, zero_string};
use crate::session::{Liveness, Session, Shared, TaskParts};
use crate::target::Target;
use crate::tls::{self, EntraDevice, Fingerprint};
use crate::trust::{self, TrustDecision, TrustOutcome};

/// Which security the connection accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Security {
    /// NLA (CredSSP) when the server offers it, otherwise TLS with the password in the Client Info PDU (xrdp).
    #[default]
    NlaPreferred,
    /// Refuse a server that does not select NLA ([`ConnectError::NlaNotOffered`]), before any credential is asked.
    NlaRequired,
}

/// Connection options. Credentials are not here: they come from the [`CredentialSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectOptions {
    pub security: Security,
    /// The desktop size asked for (the server may choose another).
    pub desktop: (u16, u16),
    /// Advertise RemoteFX (surface commands). Off: bitmap updates only.
    pub remotefx: bool,
    /// Advertise the graphics pipeline (EGFX) without H.264. Off by default: the spike found it no better on xrdp.
    pub graphics_pipeline: bool,
    pub clipboard: bool,
    /// Clipboard text limit in UTF-8 bytes, both directions.
    pub clipboard_limit: usize,
    /// A directory shared as a drive.
    pub drive: Option<DriveOptions>,
    /// The client name the server sees (at most 15 characters are kept by the protocol).
    pub client_name: String,
    /// Limit of each network stage (TCP connect, negotiation with TLS, the rest of the connection sequence). The
    /// human's answers are not counted.
    pub connect_timeout: Duration,
    /// Limit of each question to the human (certificate, credentials); then the attempt is cancelled.
    pub prompt_timeout: Duration,
    /// On a server without NLA: how long to wait for the evidence of a logon (the server's logon notification, or its
    /// "user logged on" message on the drive channel) before reporting a failed authentication. xrdp sends neither
    /// while it shows its own login screen after a wrong password.
    pub logon_timeout: Duration,
    /// `TCP_USER_TIMEOUT` (Linux only): unacknowledged data for this long ends the connection. Elsewhere the system's
    /// own limit of retransmissions ends it (Windows: about 20 s; macOS: some minutes).
    pub tcp_user_timeout: Option<Duration>,
    /// The idle-connection probe; `None` turns it off.
    pub liveness: Option<Liveness>,
    /// Register the link channel ([`crate::LINK_CHANNEL`]): the connection of a window's link to a core in the
    /// session (the RDP transport). The stream is [`Session::link_stream`].
    pub link_channel: bool,
    /// Ask the server for no graphics updates from the start (Suppress Output without a rectangle), and send that
    /// again after every reactivation instead of asking for a redraw: a link connection shows no picture. Windows
    /// honours it only while the desktop does not change (spike 9.0f, "Logon without the picture"); with
    /// [`ConnectOptions::graphics_pipeline`] what it still sends is small. Input can be lost while it is on: see
    /// [`Session::suppress`].
    pub suppress_graphics: bool,
}

impl Default for ConnectOptions {
    fn default() -> ConnectOptions {
        ConnectOptions {
            security: Security::NlaPreferred,
            desktop: (1280, 800),
            remotefx: true,
            graphics_pipeline: false,
            clipboard: true,
            clipboard_limit: DEFAULT_CLIPBOARD_LIMIT,
            drive: None,
            client_name: "partnerit".to_owned(),
            connect_timeout: Duration::from_secs(30),
            prompt_timeout: Duration::from_secs(600),
            logon_timeout: Duration::from_secs(30),
            tcp_user_timeout: Some(Duration::from_secs(10)),
            liveness: Some(Liveness::default()),
            link_channel: false,
            suppress_graphics: false,
        }
    }
}

impl ConnectOptions {
    fn validate(&self) -> Result<(), ConnectError> {
        let (w, h) = self.desktop;
        if !(200..=8192).contains(&w) || !(200..=8192).contains(&h) {
            return Err(ConnectError::InvalidOptions(format!("desktop {w}x{h} outside 200-8192")));
        }
        if self.client_name.is_empty() || self.client_name.chars().any(|c| c.is_control()) {
            return Err(ConnectError::InvalidOptions("empty client name or a control character in it".into()));
        }
        if self.clipboard_limit == 0 {
            return Err(ConnectError::InvalidOptions("clipboard limit 0".into()));
        }
        if let Some(d) = &self.drive {
            d.validate().map_err(ConnectError::InvalidOptions)?;
        }
        Ok(())
    }
}

/// What the connection negotiated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectInfo {
    pub target: Target,
    /// `true`: CredSSP (NLA) authenticated the account; `false`: TLS only, the password went in the Client Info PDU.
    pub nla: bool,
    /// The account signed in with Microsoft Entra (RDS AAD Auth); `nla` is `false` then.
    pub entra: bool,
    pub tls_version: String,
    pub tls_cipher: String,
    pub fingerprint: Fingerprint,
    /// The computer's name: the certificate's subject common name, or with `entra_device` its name, else the one of the sign-in.
    pub server_name: Option<String>,
    /// The server showed the certificate of its Entra device, whose fingerprint is another one each day.
    pub entra_device: Option<EntraDevice>,
    pub trust: TrustOutcome,
    pub desktop: (u16, u16),
    /// The failed attempts that were retried automatically, oldest first.
    pub retries: Vec<ConnectError>,
    /// From the call to a connected and (without NLA) logged-on session, human answers included.
    pub connected_after: Duration,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Connects to `target`. Asks `trust` about a certificate whose chain does not validate, then `credentials` for the
/// account. On success the session runs in its own task until [`Session::disconnect`], the server ends it, or the
/// connection is lost.
pub async fn connect(
    target: &Target,
    options: &ConnectOptions,
    credentials: &dyn CredentialSource<CredentialRequest, CredentialAnswer>,
    trust: &dyn TrustDecision,
) -> Result<Session, ConnectError> {
    connect_with(target, options, SignIn::Password(credentials), trust, Arc::new(NoObserver)).await
}

/// As [`connect`], with a Microsoft Entra account instead of a password (see [`crate::entra`]). The server has to offer
/// RDS AAD Auth: nothing else is offered to it, and no password is ever asked for. `source` is asked once, after the
/// certificate is trusted, and has [`SIGN_IN_TIMEOUT`]. [`ConnectOptions::security`] does not apply.
pub async fn connect_entra(
    target: &Target,
    options: &ConnectOptions,
    entra: &EntraTarget,
    source: &dyn CredentialSource<EntraRequest, EntraAnswer>,
    trust: &dyn TrustDecision,
) -> Result<Session, ConnectError> {
    connect_with(target, options, SignIn::Entra(entra, source), trust, Arc::new(NoObserver)).await
}

/// How the connection signs in.
#[derive(Clone, Copy)]
pub(crate) enum SignIn<'a> {
    Password(&'a dyn CredentialSource<CredentialRequest, CredentialAnswer>),
    Entra(&'a EntraTarget, &'a dyn CredentialSource<EntraRequest, EntraAnswer>),
}

/// The computer's name: the certificate's, except where that is only the id of an Entra device.
fn name_of(subject: Option<String>, device: Option<&EntraDevice>, sign_in: Option<&Device>) -> Option<String> {
    let Some(shown) = device else { return subject };
    shown.name.clone().or_else(|| match sign_in {
        Some(Device::Name(n)) => Some(n.clone()),
        Some(Device::Id(_)) | None => None,
    })
}

pub(crate) async fn connect_with(
    target: &Target,
    options: &ConnectOptions,
    sign_in: SignIn<'_>,
    trust: &dyn TrustDecision,
    observer: Arc<dyn SessionObserver>,
) -> Result<Session, ConnectError> {
    options.validate()?;
    let started = Instant::now();
    let mut state = AttemptState::default();
    let mut retries = Vec::new();
    loop {
        match attempt(target, options, sign_in, trust, &mut state, &observer, started).await {
            // The person signed in with Entra: the connection that asked was closed, and this one carries the answer.
            Ok(None) => {}
            Ok(Some(session)) => {
                session.shared.info.lock().unwrap_or_else(|p| p.into_inner()).retries = retries;
                return Ok(session);
            }
            Err(e) => {
                let retry = retries.is_empty()
                    && (state.credentials.is_some() || (state.entra.is_some() && !state.assertion_sent))
                    && (matches!(e, ConnectError::TlsRecordError) || (state.long_prompt && matches!(e, ConnectError::ServerEnded(_))));
                if !retry {
                    return Err(e);
                }
                tracing::info!(target: "partnerit_rdp", "{}: connection attempt failed ({}); retrying once", target, e.message());
                retries.push(e);
                // Let the server close the previous connection first (spike, "Reconnect and the TLS decrypt error").
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

/// What a retry reuses: the accepted certificate and the credentials (no second question).
#[derive(Default)]
struct AttemptState {
    accepted: Option<(Fingerprint, TrustOutcome)>,
    credentials: Option<Credentials>,
    entra: Option<(PopKey, SignedIn)>,
    /// The assertion went out. Its nonces are for one handshake, so nothing is tried again after it.
    assertion_sent: bool,
    /// The human took long enough for the server to drop the waiting connection.
    long_prompt: bool,
}

const LONG_PROMPT: Duration = Duration::from_secs(15);

async fn staged<T>(stage: Stage, limit: Duration, f: impl std::future::Future<Output = T>) -> Result<T, ConnectError> {
    tokio::time::timeout(limit, f).await.map_err(|_| ConnectError::TimedOut { stage, after: limit })
}

/// A connection on which nothing was heard is asked by TCP itself, and ends when no question is acknowledged: this and
/// the idle probe ([`Liveness`]) are how a dead peer is noticed while nobody works in the session.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const KEEPALIVE_RETRIES: u32 = 3;

async fn tcp_connect(target: &Target, options: &ConnectOptions) -> Result<TcpStream, ConnectError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|e| ConnectError::Unreachable(format!("{}: name did not resolve: {e}", target.host)))?
        .collect();
    let mut last = ConnectError::Unreachable(format!("{}: no address", target.host));
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => {
                tcp.set_nodelay(true).map_err(|e| ConnectError::Protocol(format!("TCP_NODELAY: {e}")))?;
                let sock = socket2::SockRef::from(&tcp);
                let _ = sock.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE).with_interval(KEEPALIVE_INTERVAL).with_retries(KEEPALIVE_RETRIES));
                #[cfg(target_os = "linux")]
                if let Some(t) = options.tcp_user_timeout {
                    let _ = sock.set_tcp_user_timeout(Some(t));
                }
                #[cfg(not(target_os = "linux"))]
                let _ = options;
                return Ok(tcp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => last = ConnectError::Refused,
            Err(e) => last = ConnectError::Unreachable(format!("{addr}: {e}")),
        }
    }
    Err(last)
}

fn rdp_config(options: &ConnectOptions) -> Result<ironrdp_connector::Config, ConnectError> {
    let codecs = if options.remotefx {
        client_codecs_capabilities(&["remotefx"]).map_err(|e| ConnectError::InvalidOptions(format!("codecs: {e}")))?
    } else {
        BitmapCodecs(Vec::new())
    };
    let platform = if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::OSX
    } else {
        MajorPlatformType::UNIX
    };
    Ok(ironrdp_connector::Config {
        // Empty until the certificate is trusted: an empty user name also suppresses the X.224 `mstshash` cookie, so
        // nothing about the account leaves before that.
        credentials: RdpCredentials::UsernamePassword { username: String::new(), password: String::new() },
        domain: None,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        // US layout (0x409), as the original and the spike: the server maps scan codes with this layout.
        keyboard_layout: 0x409,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: options.desktop.0, height: options.desktop.1 },
        monitor_layout: None,
        bitmap: Some(BitmapConfig { lossy_compression: options.remotefx, color_depth: 32, codecs }),
        client_build: 0,
        client_name: options.client_name.clone(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        platform,
        // The pointer comes as its own shape and position (`Session::pointer`), not drawn into the image: the spike
        // drew it in software, which put the pointer into screenshots.
        enable_server_pointer: true,
        pointer_software_rendering: false,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        compression_type: None,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: options.graphics_pipeline,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
    })
}

/// Graphics pipeline without H.264: every callback keeps its default (decoded surfaces are composited into the
/// session image by `ironrdp-session`).
struct NoGfxObserver;

impl ironrdp_egfx::client::GraphicsPipelineHandler for NoGfxObserver {}

/// Kerberos is not configured (`kerberos_config: None`), so CredSSP runs NTLM and never asks for network access.
struct NoNetwork;

impl ironrdp_tokio::NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("Kerberos KDC access is not configured"))
    }
}

/// Zeroes the password the connector holds.
fn scrub(connector: &mut ClientConnector) {
    if let RdpCredentials::UsernamePassword { password, .. } = &mut connector.config.credentials {
        zero_string(password);
    }
}

/// Whether a rustls `DecryptError` is anywhere in the error's chain. `io::Error::source` skips the wrapped error, so
/// each `io::Error` is looked into with `get_ref`.
fn is_tls_record_error(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if matches!(err.downcast_ref::<tokio_rustls::rustls::Error>(), Some(tokio_rustls::rustls::Error::DecryptError)) {
            return true;
        }
        if let Some(inner) = err.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            if is_tls_record_error(inner) {
                return true;
            }
        }
        cur = err.source();
    }
    false
}

/// The first `io::Error` in the chain, for transport failures.
fn io_error_kind(e: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        cur = err.source();
    }
    None
}

fn nstatus_error(code: NStatusCode) -> Option<ConnectError> {
    let account = |p| Some(ConnectError::AccountRestricted(p));
    match code {
        NStatusCode::LOGON_FAILURE | NStatusCode::WRONG_PASSWORD | NStatusCode::NO_SUCH_USER => {
            Some(ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused })
        }
        NStatusCode::ACCOUNT_RESTRICTION => account(AccountProblem::Restricted),
        NStatusCode::INVALID_LOGON_HOURS => account(AccountProblem::LogonHours),
        NStatusCode::INVALID_WORKSTATION => account(AccountProblem::Workstation),
        NStatusCode::PASSWORD_EXPIRED => account(AccountProblem::PasswordExpired),
        NStatusCode::ACCOUNT_DISABLED => account(AccountProblem::Disabled),
        NStatusCode::ACCOUNT_LOCKED_OUT => account(AccountProblem::LockedOut),
        // STATUS_ACCOUNT_EXPIRED; sspi 0.23 has no constant for it.
        NStatusCode(0xC000_0193) => account(AccountProblem::Expired),
        NStatusCode::PASSWORD_MUST_CHANGE => account(AccountProblem::PasswordMustChange),
        NStatusCode::LOGON_TYPE_NOT_GRANTED | NStatusCode::LOGON_NOT_GRANTED => account(AccountProblem::LogonNotGranted),
        _ => None,
    }
}

/// Maps an error of the connection sequence to its reason.
fn classify(stage: Stage, e: &ConnectorError) -> ConnectError {
    match e.kind() {
        ConnectorErrorKind::Credssp(sspi) => {
            if let Some(err) = sspi.nstatus.and_then(nstatus_error) {
                return err;
            }
            if sspi.error_type == ironrdp_connector::sspi::ErrorKind::LogonDenied {
                return ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused };
            }
            ConnectError::Protocol(format!("CredSSP: {:?}: {}", sspi.error_type, sspi.description))
        }
        ConnectorErrorKind::Negotiation(failure) => {
            let code = failure.code();
            let what = match code {
                FailureCode::SSL_REQUIRED_BY_SERVER => "TLS".to_owned(),
                FailureCode::SSL_NOT_ALLOWED_BY_SERVER => "standard RDP security (not supported by this client)".to_owned(),
                FailureCode::HYBRID_REQUIRED_BY_SERVER => "NLA (CredSSP)".to_owned(),
                FailureCode::SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER => "TLS with a client certificate".to_owned(),
                FailureCode::ENTRA_AUTH_REQUIRED_BY_SERVER => ENTRA_REQUIRED.to_owned(),
                other => format!("negotiation failure {other:?}"),
            };
            ConnectError::NlaRequired(what)
        }
        ConnectorErrorKind::EntraAuth(hresult) => entra::result_error(*hresult),
        ConnectorErrorKind::AccessDenied => ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused },
        _ => {
            if stage == Stage::Finalization && is_tls_record_error(e) {
                return ConnectError::TlsRecordError;
            }
            match io_error_kind(e) {
                Some(
                    std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe,
                ) => ConnectError::ServerEnded(EndReason::ConnectionLost(format!("during {}: {}", stage.as_str(), e.report()))),
                _ => ConnectError::Protocol(format!("{}: {}", stage.as_str(), e.report())),
            }
        }
    }
}

/// Maps an error of the negotiation that offered RDS AAD Auth only: a failure code, and an answer that selects another
/// protocol (the connector's `Reason`), both say that the server does not do it.
fn classify_entra_negotiation(e: &ConnectorError) -> ConnectError {
    match e.kind() {
        ConnectorErrorKind::Negotiation(_) | ConnectorErrorKind::Reason(_) => EntraError::NotOffered.into(),
        _ => classify(Stage::Negotiation, e),
    }
}

type Framed = crate::session::Framed;

/// Answers the server's nonce with the signed assertion, and zeroes the buffer it was sent from.
async fn send_assertion(connector: &mut ClientConnector, framed: &mut Framed, buf: &mut WriteBuf, assertion: &str) -> Result<(), ConnectError> {
    buf.clear();
    let written = connector.submit_entra_assertion(assertion, buf).map_err(|e| classify(Stage::Finalization, &e));
    let sent = match written {
        Ok(_) => ironrdp_tokio::FramedWrite::write_all(framed, buf.filled())
            .await
            .map_err(|e| ConnectError::ServerEnded(EndReason::ConnectionLost(format!("during {}: {e}", Stage::Finalization.as_str())))),
        Err(e) => Err(e),
    };
    zero_bytes(buf.filled_mut());
    buf.clear();
    sent
}

/// The rest of the connection sequence after the TLS upgrade, as `ironrdp_async::connect_finalize`, with the password
/// zeroed in the connector and in the write buffer as soon as it has been sent.
async fn finalize(
    connector: &mut ClientConnector,
    framed: &mut Framed,
    host: &str,
    public_key: Vec<u8>,
    entra: Option<(&EntraTarget, &PopKey, &SignedIn, &mut bool)>,
) -> Result<ironrdp_connector::ConnectionResult, ConnectError> {
    let mut buf = WriteBuf::new();
    if connector.should_perform_credssp() {
        let ClientConnectorState::Credssp { selected_protocol } = connector.state else {
            return Err(ConnectError::Protocol("invalid connector state for CredSSP".into()));
        };
        let (sequence, ts_request) = CredsspSequence::init(
            connector.config.credentials.clone(),
            connector.config.domain.as_deref(),
            selected_protocol,
            ServerName::new(host),
            public_key,
            None,
        )
        .map_err(|e| classify(Stage::Finalization, &e))?;
        let r = ironrdp_tokio::perform_credssp(framed, &mut NoNetwork, &mut buf, sequence, ts_request).await;
        zero_bytes(buf.filled_mut());
        r.map_err(|e| classify(Stage::Finalization, &e))?;
        connector.mark_credssp_as_done();
    }
    let mut entra = entra;
    let outcome = loop {
        if let Some(nonce) = connector.entra_server_nonce() {
            let Some((to, key, signed, sent)) = entra.take() else {
                return Err(ConnectError::Protocol("the server asked for an Entra sign-in twice".into()));
            };
            let assertion = key.assertion(signed, &to.device, nonce)?;
            *sent = true;
            send_assertion(connector, framed, &mut buf, assertion.expose()).await?;
        }
        if connector.should_perform_multitransport() {
            // As `connect_finalize`: UDP transports are not offered, so the server's request is refused.
            ironrdp_tokio::complete_multitransport(connector, framed, MultitransportResult::Failure(MultitransportResponsePdu::E_ABORT))
                .await
                .map_err(|e| classify(Stage::Finalization, &e))?;
            continue;
        }
        let client_info = matches!(connector.state, ClientConnectorState::SecureSettingsExchange { .. });
        let r = ironrdp_tokio::single_sequence_step(framed, connector, &mut buf).await;
        if client_info {
            // The Client Info PDU (with the password) has been encoded into `buf` and sent: zero both copies before the
            // connector clones its configuration for the capability exchange and the reactivation factory.
            zero_bytes(buf.filled_mut());
            scrub(connector);
        }
        r.map_err(|e| classify(Stage::Finalization, &e))?;
        if let Some(outcome) = connector.state.take_outcome() {
            break outcome;
        }
    };
    match outcome {
        ConnectionOutcome::Connected(result) => Ok(result),
        ConnectionOutcome::Redirected(_) => {
            Err(ConnectError::Protocol("the server redirected the connection (a connection broker); redirection is not supported".into()))
        }
    }
}

fn no_clear_text(leftover: &[u8]) -> Result<(), ConnectError> {
    if leftover.is_empty() {
        return Ok(());
    }
    Err(ConnectError::Protocol(format!("{} bytes came before the encryption was set up; the connection was ended and no credential was sent", leftover.len())))
}

async fn attempt(
    target: &Target,
    options: &ConnectOptions,
    sign_in: SignIn<'_>,
    trust: &dyn TrustDecision,
    state: &mut AttemptState,
    observer: &Arc<dyn SessionObserver>,
    started: Instant,
) -> Result<Option<Session>, ConnectError> {
    let limit = options.connect_timeout;
    let tcp = staged(Stage::Tcp, limit, tcp_connect(target, options)).await??;
    let client_addr = tcp.local_addr().map_err(|e| ConnectError::Protocol(format!("local address: {e}")))?;

    let (clip_tx, clip_rx) = mpsc::unbounded_channel();
    let clip = ClipShared::new(options.clipboard_limit);
    let drive = DriveShared::new(options.drive.is_some());

    let entra = matches!(sign_in, SignIn::Entra(..));
    let mut connector = ClientConnector::new(rdp_config(options)?, client_addr);
    if entra {
        connector = connector.with_entra_auth();
    }
    let mut drdynvc = DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
    if options.graphics_pipeline {
        drdynvc = drdynvc.with_dynamic_channel(ironrdp_egfx::client::GraphicsPipelineClient::new(Box::new(NoGfxObserver), None));
    }
    let (link_tx, link_rx) = mpsc::unbounded_channel();
    if options.link_channel {
        // A factory, not a one-time channel: the core closes the channel after a refused handshake and opens it
        // again on the same connection, and a one-time listener would refuse the second open. The factory also
        // keeps a sender for the life of the connection, so the events end only when the connection does.
        let link_waiting = Arc::<std::sync::atomic::AtomicUsize>::default();
        drdynvc = drdynvc.with_dynamic_channel_factory(crate::link::LINK_CHANNEL, move || crate::link::LinkDvc::new(link_tx.clone(), link_waiting.clone()));
    }
    connector = connector.with_static_channel(drdynvc);
    if options.clipboard {
        connector = connector.with_static_channel(CliprdrClient::new(Box::new(ClipBackend::new(clip_tx, Arc::clone(&clip)))));
    }
    // The drive channel is always open, with or without a drive: its "user logged on" message is the evidence of a
    // logon on a server without NLA. The wrapper announces the drive itself (8-bit DeviceData, see drive.rs), so the
    // crate gets the drive capability only. A Windows server sends nothing on "rdpdr" unless the client also
    // advertises "rdpsnd" ([MS-RDPEFS] Appendix A <1>; spike, pitfall 11): its handler plays nothing.
    let backend = DriveBackend::new(options.drive.as_ref(), Arc::clone(&drive)).map_err(ConnectError::InvalidOptions)?;
    let computer = options.client_name.to_ascii_uppercase();
    connector = connector.with_static_channel(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(ironrdp_rdpsnd::client::NoopRdpsndBackend)));
    connector = connector.with_static_channel(Rdpdr::new(Box::new(backend), computer).with_drives(None));

    // X.224 negotiation and the TLS upgrade.
    let mut framed = TokioFramed::new(tcp);
    let should_upgrade = staged(Stage::Negotiation, limit, ironrdp_tokio::connect_begin(&mut framed, &mut connector))
        .await?
        .map_err(|e| if entra { classify_entra_negotiation(&e) } else { classify(Stage::Negotiation, &e) })?;
    let ClientConnectorState::EnhancedSecurityUpgrade { selected_protocol } = connector.state else {
        return Err(ConnectError::Protocol(format!("unexpected state after negotiation: {}", connector.state.name())));
    };
    let nla = selected_protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX);
    if !nla && !entra && options.security == Security::NlaRequired {
        return Err(ConnectError::NlaNotOffered { selected: format!("{selected_protocol:?}") });
    }
    let (stream, leftover) = framed.into_inner();
    // The server has nothing to say between its answer and the client's TLS greeting. Whatever came anyway came in the clear,
    // from anybody on the way: it must not be read as if it had come through TLS.
    no_clear_text(&leftover)?;
    let upgraded = staged(Stage::Negotiation, limit, tls::upgrade(stream, &target.host))
        .await?
        .map_err(|e| ConnectError::Tls(e.to_string()))?;
    let fingerprint = Fingerprint::of_der(&upgraded.presented.der);
    let mut cert = tls::cert_info(&upgraded.presented.der).map_err(ConnectError::Tls)?;
    // Only a sign-in with Entra knows this certificate. Nothing vouches for it, so with a password it is a certificate like any
    // other: who shows a made-up one instead of the computer's own must get the question about a changed certificate.
    if matches!(sign_in, SignIn::Password(_)) {
        cert.device = None;
    }

    // The trust decision, before any credential is sent.
    let trusted = match state.accepted {
        Some((known, outcome)) if known == fingerprint => outcome,
        Some((known, _)) => return Err(ConnectError::CertificateChanged { known, presented: fingerprint }),
        None => {
            let t = Instant::now();
            let outcome = trust::decide(
                trust,
                target,
                fingerprint,
                upgraded.presented.chain_valid,
                cert.common_name.clone(),
                cert.device.clone(),
                options.prompt_timeout,
            )
            .await?;
            state.long_prompt |= t.elapsed() >= LONG_PROMPT;
            state.accepted = Some((fingerprint, outcome));
            outcome
        }
    };
    tracing::info!(target: "partnerit_rdp", "{}: certificate {} trusted ({:?}), {} {}", target, fingerprint, trusted, upgraded.version, upgraded.cipher);

    match sign_in {
        // The credentials, from the caller's source.
        SignIn::Password(source) => {
            if state.credentials.is_none() {
                let t = Instant::now();
                let request = CredentialRequest { target: target.clone(), fingerprint, server_name: cert.common_name.clone() };
                let answer = tokio::time::timeout(options.prompt_timeout, source.credentials(request))
                    .await
                    .unwrap_or(CredentialAnswer::Cancel);
                state.long_prompt |= t.elapsed() >= LONG_PROMPT;
                match answer {
                    CredentialAnswer::Cancel => return Err(ConnectError::Cancelled),
                    CredentialAnswer::Provided(c) => {
                        state.credentials = Some(c.normalized().map_err(ConnectError::InvalidOptions)?);
                    }
                }
            }
            let Some(creds) = state.credentials.as_ref() else {
                return Err(ConnectError::Cancelled);
            };
            connector.config.credentials =
                RdpCredentials::UsernamePassword { username: creds.username.clone(), password: creds.password.expose().to_owned() };
            connector.config.domain = creds.domain.clone();
        }
        SignIn::Entra(to, source) => {
            if state.entra.is_none() {
                // No server waits while the person signs in (see `entra`, "The order").
                drop(upgraded);
                let key = tokio::task::spawn_blocking(PopKey::generate).await.map_err(|e| ConnectError::Protocol(format!("the key of the Entra sign-in: {e}")))??;
                let request = EntraRequest {
                    target: target.clone(),
                    device: to.device.clone(),
                    account: to.account.clone(),
                    key_id: key.id().to_owned(),
                    fingerprint,
                    server_name: name_of(cert.common_name, cert.device.as_ref(), Some(&to.device)),
                };
                let signed = match tokio::time::timeout(SIGN_IN_TIMEOUT, source.credentials(request)).await.unwrap_or(EntraAnswer::Cancel) {
                    EntraAnswer::SignedIn(s) => s,
                    EntraAnswer::Failed(e) => return Err(e.into()),
                    EntraAnswer::Cancel => return Err(ConnectError::Cancelled),
                };
                state.entra = Some((key, signed));
                return Ok(None);
            }
            // The Client Info PDU names the account; there is no password.
            connector.config.credentials = RdpCredentials::UsernamePassword { username: to.account.clone(), password: String::new() };
        }
    }

    let _upgraded_marker = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(upgraded.stream);
    let signed = match (sign_in, &state.entra) {
        (SignIn::Entra(to, _), Some((key, signed))) => Some((to, key, signed, &mut state.assertion_sent)),
        _ => None,
    };
    let result = staged(Stage::Finalization, limit, finalize(&mut connector, &mut framed, &target.host, cert.public_key, signed)).await;
    // Every path, also an error or a timeout: the connector's copy of the password is zeroed.
    scrub(&mut connector);
    drop(connector);
    let result = result??;

    let desktop = (result.desktop_size.width, result.desktop_size.height);
    // The server's choice, whatever size was asked for.
    let image = new_image(desktop.0, desktop.1).map_err(ConnectError::Protocol)?;
    let limits = Limits::new(
        result.io_channel_id,
        result.message_channel_id,
        result.static_channels.get_channel_id_by_type::<ironrdp_dvc::DrdynvcClient>(),
    );
    let device = match sign_in {
        SignIn::Password(_) => None,
        SignIn::Entra(to, _) => Some(&to.device),
    };
    let server_name = name_of(cert.common_name, cert.device.as_ref(), device);
    let info = ConnectInfo {
        target: target.clone(),
        nla,
        entra,
        tls_version: upgraded.version,
        tls_cipher: upgraded.cipher,
        fingerprint,
        server_name,
        entra_device: cert.device,
        trust: trusted,
        desktop,
        retries: Vec::new(),
        connected_after: started.elapsed(),
    };
    let stage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let shared = Shared::new(
        id,
        info,
        image,
        clip,
        options.clipboard,
        drive,
        Arc::clone(observer),
        nla || entra,
    );
    let parts = TaskParts {
        framed,
        stage,
        limits,
        factory: result.activation_factory,
        desktop,
        refresh_rect: result.refresh_rect_support,
        suppress_output: result.suppress_output_support,
        clip_rx,
        liveness: options.liveness,
        link_rx,
        suppress_graphics: options.suppress_graphics,
    };
    let session = Session::start(shared, parts);

    if !nla && !entra {
        if let Err(e) = wait_logon(&session, options.logon_timeout).await {
            session.end(EndReason::ClientDisconnect).await;
            return Err(e);
        }
    }
    let info = {
        let mut info = session.shared.info.lock().unwrap_or_else(|p| p.into_inner());
        info.connected_after = started.elapsed();
        info.clone()
    };
    session.shared.reported.store(true, Ordering::SeqCst);
    tracing::info!(target: "partnerit_rdp", session = id, "{}: connected in {} ms ({}x{}, NLA {}, Entra {})", target, info.connected_after.as_millis(), desktop.0, desktop.1, nla, entra);
    observer.event(id, &Event::Connected { info });
    if let Some(e) = session.shared.ended() {
        // Ended between the logon and the report: tell the observer too.
        observer.event(id, &Event::Disconnected { reason: e.reason, after: e.after });
    }
    Ok(Some(session))
}

/// Waits for the evidence of a logon on a server without NLA (see [`ConnectOptions::logon_timeout`]).
async fn wait_logon(session: &Session, timeout: Duration) -> Result<(), ConnectError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut rx = session.shared.changes.subscribe();
    loop {
        if let Some(e) = session.shared.logon_error.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            return Err(e);
        }
        if session.logged_on() {
            return Ok(());
        }
        if let Some(e) = session.shared.ended() {
            return Err(ConnectError::ServerEnded(e.reason));
        }
        // A logon Windows holds with one of its dialogs (job-4lj.129): the timeout names the dialog instead of guessing
        // a wrong password, and a refusal by the signed-in account ends the wait at once.
        let notice = session.logon_notice();
        if let Some(notice) = notice.filter(|n| n.is_final()) {
            let after = timeout.saturating_sub(deadline.saturating_duration_since(tokio::time::Instant::now()));
            return Err(ConnectError::LogonHeld { notice, after });
        }
        if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
            return Err(match session.logon_notice() {
                Some(notice) => ConnectError::LogonHeld { notice, after: timeout },
                None => ConnectError::AuthenticationFailed { evidence: AuthEvidence::NoLogonWithin(timeout) },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_validated() {
        assert!(ConnectOptions::default().validate().is_ok());
        let bad = ConnectOptions { desktop: (100, 800), ..ConnectOptions::default() };
        assert!(matches!(bad.validate(), Err(ConnectError::InvalidOptions(_))));
        let bad = ConnectOptions { client_name: "a\nb".into(), ..ConnectOptions::default() };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn a_device_id_in_the_certificate_is_no_computer_name() {
        let id = "00000000-aaaa-bbbb-cccc-000000000001";
        let device = |name: Option<&str>| EntraDevice { id: id.into(), tenant: "00000000-aaaa-bbbb-cccc-000000000002".into(), name: name.map(Into::into) };
        let to = Device::parse("srv01.example.test").unwrap();
        let named = |d: Option<&EntraDevice>, to: Option<&Device>| name_of(Some(id.into()), d, to);
        assert_eq!(named(Some(&device(Some("SRV02"))), Some(&to)).as_deref(), Some("SRV02"), "the server's own word");
        assert_eq!(named(Some(&device(None)), Some(&to)).as_deref(), Some("srv01"));
        assert_eq!(named(Some(&device(None)), Some(&Device::parse(id).unwrap())), None);
        assert_eq!(name_of(Some("SRV01".into()), None, Some(&to)).as_deref(), Some("SRV01"), "the computer's own certificate");
    }

    /// Bytes behind the server's answer, before TLS: nothing of them is taken for the server's words.
    #[tokio::test]
    async fn clear_text_before_the_encryption_ends_the_attempt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        struct Never;
        impl CredentialSource<CredentialRequest, CredentialAnswer> for Never {
            fn credentials(&self, _: CredentialRequest) -> crate::CredentialFuture {
                panic!("a credential was asked for")
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 4];
            s.read_exact(&mut head).await.unwrap();
            let mut rest = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]])) - 4];
            s.read_exact(&mut rest).await.unwrap();
            // X.224 Connection Confirm with RDP_NEG_RSP: TLS; then what somebody on the way added.
            let mut answer = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0];
            answer.extend_from_slice(&[3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0]);
            s.write_all(&answer).await.unwrap();
            let mut more = Vec::new();
            let _ = s.read_to_end(&mut more).await;
            more
        });
        let trust = trust::tests::Scripted::new(crate::TrustAnswer::Accept);
        let e = connect(&target, &ConnectOptions::default(), &Never, &trust).await.unwrap_err();
        assert!(matches!(&e, ConnectError::Protocol(m) if m.contains("before the encryption")), "{e}");
        assert!(server.await.unwrap().is_empty(), "not even a TLS greeting was sent");
    }

    #[test]
    fn nstatus_codes_map_to_reasons() {
        assert_eq!(
            nstatus_error(NStatusCode::LOGON_FAILURE),
            Some(ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused })
        );
        assert_eq!(nstatus_error(NStatusCode::ACCOUNT_LOCKED_OUT), Some(ConnectError::AccountRestricted(AccountProblem::LockedOut)));
        assert_eq!(nstatus_error(NStatusCode::SUCCESS), None);
    }

    #[test]
    fn tls_record_error_is_found_through_io_errors() {
        let io = std::io::Error::new(std::io::ErrorKind::InvalidData, tokio_rustls::rustls::Error::DecryptError);
        let e = ironrdp_connector::custom_err!("read frame", io);
        assert_eq!(classify(Stage::Finalization, &e), ConnectError::TlsRecordError);
        let io = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        let e = ironrdp_connector::custom_err!("read frame", io);
        assert!(matches!(classify(Stage::Finalization, &e), ConnectError::ServerEnded(EndReason::ConnectionLost(_))));
    }
}
