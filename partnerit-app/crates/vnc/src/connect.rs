//! The connection sequence: TCP, the server's protocol version, the credentials when the server asks for them, the
//! handshake and initialisation by `vnc-rs`, then the session task.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use vnc::{PixelFormat, VncConnector, VncEncoding, VncError, VncEvent};

use crate::credentials::{CredentialAnswer, CredentialKind, CredentialRequest, CredentialSource, Credentials};
use crate::error::{ConnectError, Stage};
use crate::manager::{NoObserver, SessionObserver};
use crate::secret::Secret;
use crate::session::{Session, StartParams, DEFAULT_CLIPBOARD_LIMIT};
use crate::target::Target;
use crate::wire::{parse_version, SecurityTranscript, Tap};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The security type the connection used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// No authentication: anyone who can reach the port has the desktop.
    None,
    /// Classic VNC authentication: a DES challenge and response keyed by the first 8 bytes of the password. It
    /// protects the password from being sent in the clear and nothing else: the session itself is not encrypted, and
    /// the scheme is weak by modern standards.
    VncAuth,
    /// Apple Remote Desktop: a Diffie-Hellman exchange and an AES-encrypted account name and password; the session
    /// itself is not encrypted.
    AppleArd,
}

impl Security {
    pub fn as_str(self) -> &'static str {
        match self {
            Security::None => "None",
            Security::VncAuth => "VNC authentication",
            Security::AppleArd => "Apple Remote Desktop",
        }
    }
}

/// What the connection negotiated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectInfo {
    pub target: Target,
    /// The desktop name the server announced. A label, not an authenticated identity.
    pub server_name: String,
    pub width: u16,
    pub height: u16,
    /// The protocol version spoken, such as `3.8`.
    pub rfb_version: String,
    pub security: Security,
    /// With [`Security::VncAuth`]: the password was longer than 8 bytes, and the server used only the first 8. (The
    /// limit is in bytes: a password with non-ASCII characters may also differ from what another viewer sends.)
    pub password_truncated: bool,
    /// The share flag sent: other viewers were not disconnected when true.
    pub shared: bool,
}

/// How to connect.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Do not disconnect other viewers (the RFB "shared" flag). When false the server may drop them.
    pub shared: bool,
    /// Allow an address that is not a literal loopback address. VNC authentication and the session are not
    /// encrypted; the intended use is an SSH tunnel to a loopback port. Default false.
    pub allow_unencrypted: bool,
    pub connect_timeout: Duration,
    /// How long the server may take to send its protocol version.
    pub banner_timeout: Duration,
    /// The handshake after the banner (not counting the time in the credential prompt).
    pub handshake_timeout: Duration,
    /// The largest clipboard text, in bytes, either way.
    pub clipboard_limit: usize,
}

impl Default for ConnectOptions {
    fn default() -> ConnectOptions {
        ConnectOptions {
            shared: true,
            allow_unencrypted: false,
            connect_timeout: Duration::from_secs(10),
            banner_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(15),
            clipboard_limit: DEFAULT_CLIPBOARD_LIMIT,
        }
    }
}

/// Connects, without an observer. See [`crate::Manager::connect`] for a connection that is tracked and observed.
pub async fn connect(
    target: &Target,
    options: &ConnectOptions,
    credentials: &dyn CredentialSource,
) -> Result<Session, ConnectError> {
    connect_with(target, options, credentials, Arc::new(NoObserver)).await
}

pub(crate) async fn connect_with(
    target: &Target,
    options: &ConnectOptions,
    credentials: &dyn CredentialSource,
    observer: Arc<dyn SessionObserver>,
) -> Result<Session, ConnectError> {
    if options.connect_timeout.is_zero() || options.banner_timeout.is_zero() || options.handshake_timeout.is_zero() {
        return Err(ConnectError::InvalidOptions("a timeout of zero".into()));
    }
    if options.clipboard_limit == 0 || options.clipboard_limit > 1024 * 1024 {
        return Err(ConnectError::InvalidOptions("the clipboard limit must be 1 byte to 1 MiB".into()));
    }
    // Before any network traffic (a name lookup is traffic too).
    if !options.allow_unencrypted && !target.is_loopback() {
        return Err(ConnectError::UnencryptedRefused { host: target.host.clone() });
    }

    let mut stream = tcp(target, options).await?;
    let banner = read_banner(&mut stream, options).await?;
    let version = parse_version(&banner).ok_or(ConnectError::NotRfb)?;
    if version.0 != 3 {
        return Err(ConnectError::UnsupportedVersion(String::from_utf8_lossy(&banner[4..11]).into_owned()));
    }
    let apple = &banner == b"RFB 003.889\n";

    // An Apple server can take an account name and password, which `vnc-rs` needs before the handshake starts: for
    // such a server the question comes now, not when the server asks for a password.
    let mut answer: Option<Credentials> = None;
    if apple {
        answer = Some(ask(credentials, target, CredentialKind::AppleAccount).await?);
    }

    let (tap, wire) = Tap::new(stream, banner.to_vec());
    let (ask_tx, mut ask_rx) = oneshot::channel::<()>();
    let (pw_tx, pw_rx) = oneshot::channel::<Secret>();
    let mut pw_tx = Some(pw_tx);
    let auth_sent = Arc::new(AtomicBool::new(false));
    let auth_flag = Arc::clone(&auth_sent);
    // The future `vnc-rs` awaits when the server wants a password. It only signals and waits: the question is put to
    // the credential source below, outside `vnc-rs`, so the prompt is not counted against the handshake timeout and a
    // cancelled prompt just drops this whole attempt. The only copy of the password that `vnc-rs` gets is the `String`
    // this future returns.
    let auth = async move {
        let _ = ask_tx.send(());
        match pw_rx.await {
            Ok(secret) => {
                auth_flag.store(true, Ordering::SeqCst);
                Ok(secret.expose().to_owned())
            }
            Err(_) => Err(VncError::General("no password available".into())),
        }
    };

    let mut connector = VncConnector::new(tap).set_auth_method(auth).allow_shared(options.shared);
    // Order of preference, then the pseudo-encodings: cursor shape, and desktop size changes (both kinds).
    for e in [
        VncEncoding::Tight,
        VncEncoding::Zrle,
        VncEncoding::CopyRect,
        VncEncoding::Raw,
        VncEncoding::CursorPseudo,
        VncEncoding::DesktopSizePseudo,
        VncEncoding::ExtendedDesktopSizePseudo,
    ] {
        connector = connector.add_encoding(e);
    }
    // RGBA bytes in the order [r, g, b, x]; the library makes the alpha 255.
    connector = connector.set_pixel_format(PixelFormat::rgba());
    if let Some(c) = &answer {
        if let Some(user) = c.username.as_deref().filter(|u| !u.is_empty()) {
            connector = connector.set_ard_credentials(user, c.password.expose());
        }
    }
    let state = connector.build().map_err(|e| ConnectError::Protocol(e.to_string()))?;
    let mut handshake = state.try_start();

    let mut deadline = tokio::time::Instant::now() + options.handshake_timeout;
    let mut asked = false;
    let mut password_over_8 = false;
    let state = loop {
        tokio::select! {
            r = &mut handshake => break r,
            _ = &mut ask_rx, if !asked => {
                asked = true;
                let secret = match answer.take() {
                    Some(c) => c.password,
                    None => ask(credentials, target, CredentialKind::Password).await?.password,
                };
                password_over_8 = secret.expose().len() > 8;
                if let Some(tx) = pw_tx.take() {
                    let _ = tx.send(secret);
                }
                deadline = tokio::time::Instant::now() + options.handshake_timeout;
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(ConnectError::TimedOut { stage: Stage::Handshake, after: options.handshake_timeout });
            }
        }
    };
    let transcript = wire.transcript();
    let client = match state.and_then(|s| s.finish()) {
        Ok(c) => c,
        Err(e) => return Err(classify(&e, &transcript, auth_sent.load(Ordering::SeqCst))),
    };

    // ServerInit announced the size first: it is the first event.
    let started = Instant::now();
    let (width, height) = loop {
        let left = options.handshake_timeout.saturating_sub(started.elapsed());
        match tokio::time::timeout(left, client.recv_event()).await {
            Ok(Ok(VncEvent::SetResolution(s))) => break (s.width, s.height),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(ConnectError::Protocol(e.to_string())),
            Err(_) => return Err(ConnectError::TimedOut { stage: Stage::Handshake, after: options.handshake_timeout }),
        }
    };

    let security = match transcript.chosen {
        Some(1) => Security::None,
        Some(30) => Security::AppleArd,
        Some(2) => Security::VncAuth,
        _ if asked => Security::VncAuth,
        _ => Security::None,
    };
    let (maj, min) = transcript.version.unwrap_or(version);
    let info = ConnectInfo {
        target: target.clone(),
        server_name: client.server_name().to_owned(),
        width,
        height,
        rfb_version: format!("{maj}.{min}"),
        security,
        password_truncated: security == Security::VncAuth && password_over_8,
        shared: options.shared,
    };
    Ok(Session::start(StartParams {
        id: NEXT_ID.fetch_add(1, Ordering::SeqCst),
        info,
        client,
        wire,
        clipboard_limit: options.clipboard_limit,
        observer,
    }))
}

async fn ask(source: &dyn CredentialSource, target: &Target, kind: CredentialKind) -> Result<Credentials, ConnectError> {
    match source.credentials(CredentialRequest { target: target.clone(), kind }).await {
        CredentialAnswer::Provided(c) => Ok(c),
        CredentialAnswer::Cancel => Err(ConnectError::Cancelled),
    }
}

async fn tcp(target: &Target, options: &ConnectOptions) -> Result<TcpStream, ConnectError> {
    let connect = TcpStream::connect((target.host.as_str(), target.port));
    let stream = match tokio::time::timeout(options.connect_timeout, connect).await {
        Err(_) => return Err(ConnectError::TimedOut { stage: Stage::Tcp, after: options.connect_timeout }),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(ConnectError::Refused),
        Ok(Err(e)) => return Err(ConnectError::Unreachable(e.to_string())),
        Ok(Ok(s)) => s,
    };
    // Keys and pointer events are small and latency matters; a peer that vanished is noticed by keep-alive.
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30)).with_interval(Duration::from_secs(10));
    let _ = SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    Ok(stream)
}

async fn read_banner(stream: &mut TcpStream, options: &ConnectOptions) -> Result<[u8; 12], ConnectError> {
    let mut banner = [0u8; 12];
    match tokio::time::timeout(options.banner_timeout, stream.read_exact(&mut banner)).await {
        Err(_) => Err(ConnectError::TimedOut { stage: Stage::Banner, after: options.banner_timeout }),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(ConnectError::Protocol("the server closed the connection before it sent its protocol version".into()))
        }
        Ok(Err(e)) => Err(ConnectError::Unreachable(e.to_string())),
        Ok(Ok(_)) => Ok(banner),
    }
}

/// Maps a `vnc-rs` failure to a reason. `vnc-rs` reports several different failures as `General(text)`, so the
/// position in the conversation decides, not the text: what the server offered and refused comes from the recorded
/// bytes, and whether a password had been sent says which phase failed.
fn classify(e: &VncError, t: &SecurityTranscript, auth_sent: bool) -> ConnectError {
    let refused = |reason: &str| {
        if reason.to_ascii_lowercase().contains("too many") {
            ConnectError::TooManyAttempts(reason.to_owned())
        } else {
            ConnectError::ServerRefused(reason.to_owned())
        }
    };
    if let Some(reason) = &t.refusal {
        return refused(reason);
    }
    let unsupported = || ConnectError::NoSupportedSecurity { offered: t.offered.clone() };
    match e {
        VncError::WrongPassword => ConnectError::AuthenticationFailed { reason: None },
        VncError::ArdAuthFailed(r) => ConnectError::AuthenticationFailed { reason: Some(r.clone()) },
        VncError::ArdNotOffered | VncError::InvalidSecurityTyep(_) | VncError::ConnectError => unsupported(),
        VncError::General(text) if auth_sent => {
            if text.to_ascii_lowercase().contains("too many") {
                ConnectError::TooManyAttempts(text.clone())
            } else {
                ConnectError::AuthenticationFailed { reason: Some(text.clone()) }
            }
        }
        VncError::General(_) if t.chosen.is_none() && !t.offered.is_empty() => unsupported(),
        VncError::IoError(io) if matches!(
            io.kind(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
        ) =>
        {
            if auth_sent {
                // After a refused password some servers close without a reason (RFB 3.3 and 3.7 send none).
                ConnectError::AuthenticationFailed { reason: Some("the server closed the connection after the password".into()) }
            } else {
                ConnectError::Protocol("the server closed the connection during the handshake".into())
            }
        }
        e => ConnectError::Protocol(e.to_string()),
    }
}
