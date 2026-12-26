//! The WSS transport (`PROTOCOL.md`, section 1, "WSS"): TLS 1.3 with the core's own certificate authority, WebSocket
//! inside, and the link's handshake with the window key bound to the TLS exporter value.
//!
//! **The core's side** ([`ServerTls`], [`accept`]). The front listener hands the account's core a TCP connection whose
//! ClientHello is still unread; the core terminates TLS itself. Its certificate comes from its own authority, made at
//! the first start of a core whose WSS switch is set ([`ServerTls::own_authority`]): for every server name a window
//! asks for (`<account>.<jumphost>`, set by the window) the core issues a certificate of that authority, so no name has
//! to be configured. A company certificate may replace it ([`ServerTls::certificate`]); the last certificate of its
//! chain file is then the authority windows pin. Inside TLS the window opens a WebSocket on [`PATH`], and the link's
//! bytes travel as binary messages. The handshake's binding value is the TLS exporter value of that connection
//! ([`EXPORTER_LABEL`]), so a window key's signature or a pairing proof made for one TLS connection opens no other,
//! and a man in the middle, who holds two TLS connections with two exporter values, cannot pass either on.
//! Behind a TLS-terminating proxy the exporter values of the two ends differ by design; [`ServerTls::behind_proxy`]
//! drops the binding (the binding value is empty), which is weaker: a signature is then bound to the core's nonce and
//! to the authority the window pinned for that core ([`Meant::Proxied`]), not to the connection, and the proxy sees the
//! link in plaintext. A pairing there is bound to the certificates the window was shown, which the core checks against its
//! own authority ([`Meant::ProxiedPairing`]), and the core proves the authority itself with the code.
//!
//! **The window's side** ([`Target`], [`connect`], [`pair`]). The window sets the server name `<account>.<jumphost>`
//! itself and trusts exactly one authority per core: the one it pinned when it paired, as the only trust anchor of the
//! standard verifier (rustls' WebPKI verifier). A certificate of any other authority ends the TLS handshake. Pairing
//! (the code typed into the window) accepts a certificate the window has not pinned yet, but the handshake signatures
//! are still verified with the presented certificate's key ([`PairingVerifier`], as the RDP client's verifier of
//! job-yd4.1, never an "accept any" verifier). The core sends its authority with its proof of the code; the window
//! pins it only after that proof over the exporter value checked and after the presented certificate verifies against
//! that authority for the server name ([`pair`]).

use crate::conn::Options;
use crate::handshake::{self, HandshakeError, Incoming, Meant, Shown, Stated, Transport, WindowHello, Welcomed, WINDOW_TIME_LIMIT};
use crate::pairing::{PairingCode, PAIRING_TIME_LIMIT};
use crate::window::{Questions, WindowEnd};
use futures_util::{SinkExt, StreamExt};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{self, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zeroize::Zeroizing;

/// The front listener's port on a jumphost.
pub const PORT: u16 = 7443;
/// The WebSocket's path; the core answers any other with 404.
pub const PATH: &str = "/partnerit-link";
/// The label of the TLS exporter value that binds the handshake to the connection (RFC 8446, section 7.5; a label
/// outside the IANA registry starts with `EXPORTER`).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-PartnerIT-link-binding";
const BINDING_LEN: usize = 32;
/// The directory of the core's own authority under its data directory, and its two files (PEM; the key 0600).
pub const AUTHORITY_DIR: &str = "wss";
const AUTHORITY_CERT: &str = "authority.pem";
const AUTHORITY_KEY: &str = "authority.key";
/// The most server names whose certificates the core keeps issued; past it the cache starts again.
const MAX_NAMES: usize = 64;
/// The longest server name the core issues a certificate for.
const MAX_NAME: usize = 253;
/// One WebSocket message carries at most one read of the link's stream.
const CHUNK: usize = 64 * 1024;
/// The largest WebSocket message either end accepts.
const MAX_MESSAGE: usize = 2 * CHUNK;
/// The buffer between the WebSocket and the link's end. Small: what waits here has left the link's tiers, so a
/// keystroke's echo queued after it waits behind it (spike 9.0c); the socket under the TLS holds little more
/// (`tune_tcp`).
const PIPE: usize = 16 * 1024;
/// The most bytes a WebSocket holds for a peer that does not read: one message of the link and the answers to its
/// pings. A peer over it loses the connection.
const MAX_WRITE_BUFFER: usize = 4 * CHUNK;
/// How long the bridge may still write once the link's side of it is gone, and then wait for the other side's close.
const BRIDGE_END_LIMIT: Duration = Duration::from_secs(2);

/// The crypto provider of every WSS connection: aws-lc-rs, built explicitly (never installed as the process default).
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls_error(what: &str, e: impl fmt::Display) -> io::Error {
    io::Error::other(format!("{what}: {e}"))
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .write_buffer_size(CHUNK)
        .max_write_buffer_size(MAX_WRITE_BUFFER)
}

/// The exporter value of a TLS connection.
fn exporter<D>(conn: &rustls::ConnectionCommon<D>) -> io::Result<Vec<u8>> {
    conn.export_keying_material([0u8; BINDING_LEN], EXPORTER_LABEL, None).map(|b| b.to_vec()).map_err(|e| tls_error("the TLS exporter value", e))
}

// ---------------------------------------------------------------------------------------------------------------------
// The core's side.

/// The core's TLS: its certificates and the authority a pairing window pins.
pub struct ServerTls {
    config: Arc<rustls::ServerConfig>,
    authority: Vec<u8>,
    behind_proxy: bool,
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls").field("authority_len", &self.authority.len()).field("behind_proxy", &self.behind_proxy).finish_non_exhaustive()
    }
}

impl ServerTls {
    /// The core's own authority in `dir` (made there at the first call: an ECDSA P-256 key, 0600, and its self-signed
    /// certificate named `name`), issuing a certificate for every server name a window asks for.
    pub fn own_authority(dir: &Path, name: &str) -> io::Result<ServerTls> {
        let (cert, key) = load_or_make_authority(dir, name)?;
        let issuer = Issuer::from_ca_cert_der(&cert, key).map_err(|e| tls_error("the core's authority", e))?;
        let provider = provider();
        let resolver = ByName { issuer, provider: provider.clone(), names: Mutex::default() };
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| tls_error("the TLS configuration", e))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        Ok(ServerTls { config: Arc::new(config), authority: cert.to_vec(), behind_proxy: false })
    }

    /// A configured certificate in place of the core's own authority: `cert` holds the chain (PEM, the core's
    /// certificate first) up to the authority windows pin, which is its last certificate; `key` holds the key (PEM).
    pub fn certificate(cert: &Path, key: &Path) -> io::Result<ServerTls> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .and_then(|i| i.collect::<Result<_, _>>())
            .map_err(|e| tls_error(&format!("the certificate {}", cert.display()), format!("{e:?}")))?;
        let authority = chain.last().ok_or_else(|| io::Error::other(format!("the certificate file {} holds no certificate", cert.display())))?.to_vec();
        let key = PrivateKeyDer::from_pem_file(key).map_err(|e| tls_error(&format!("the key {}", key.display()), format!("{e:?}")))?;
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| tls_error("the TLS configuration", e))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| tls_error("the certificate and its key", e))?;
        Ok(ServerTls { config: Arc::new(config), authority, behind_proxy: false })
    }

    /// Behind a TLS-terminating proxy: the handshake's binding value is empty (see the module).
    pub fn behind_proxy(mut self, on: bool) -> ServerTls {
        self.behind_proxy = on;
        self
    }

    /// The certificate (DER) of the authority a pairing window pins.
    pub fn authority(&self) -> &[u8] {
        &self.authority
    }
}

/// Reads the authority in `dir`, or makes it when its files are not there.
fn load_or_make_authority(dir: &Path, name: &str) -> io::Result<(CertificateDer<'static>, KeyPair)> {
    let (cert_path, key_path) = (dir.join(AUTHORITY_CERT), dir.join(AUTHORITY_KEY));
    if cert_path.exists() && key_path.exists() {
        let cert = CertificateDer::from_pem_file(&cert_path).map_err(|e| tls_error(&format!("{}", cert_path.display()), format!("{e:?}")))?;
        let key = PrivatePkcs8KeyDer::from_pem_file(&key_path).map_err(|e| tls_error(&format!("{}", key_path.display()), format!("{e:?}")))?;
        let key = KeyPair::try_from(&key).map_err(|e| tls_error(&format!("{}", key_path.display()), e))?;
        return Ok((cert, key));
    }
    private_dir(dir)?;
    let key = KeyPair::generate().map_err(|e| tls_error("the authority's key", e))?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| tls_error("the authority's certificate", e))?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let cert = params.self_signed(&key).map_err(|e| tls_error("the authority's certificate", e))?;
    // The key first: a certificate without its key is never left behind as a valid pair.
    write_private(&key_path, &pem("PRIVATE KEY", &key.serialize_der()))?;
    write_private(&cert_path, &pem("CERTIFICATE", cert.der()))?;
    Ok((cert.der().clone(), key))
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    use base64::Engine;
    let text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Writes a file readable by its owner alone, through a temporary file renamed into place.
fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let tmp: PathBuf = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp)?;
    io::Write::write_all(&mut f, text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Issues, for the server name of each ClientHello, a certificate of the core's authority.
struct ByName {
    issuer: Issuer<'static, KeyPair>,
    provider: Arc<CryptoProvider>,
    names: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for ByName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByName").finish_non_exhaustive()
    }
}

impl ByName {
    fn issue(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let key = KeyPair::generate().ok()?;
        let mut params = CertificateParams::new(vec![name.to_string()]).ok()?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer).ok()?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing = self.provider.key_provider.load_private_key(der).ok()?;
        Some(Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing)))
    }
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // No server name, no certificate: the window always sets one, and the front routed by it.
        let name = hello.server_name()?.to_ascii_lowercase();
        if name.is_empty() || name.len() > MAX_NAME {
            return None;
        }
        let mut names = self.names.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(k) = names.get(&name) {
            return Some(k.clone());
        }
        let issued = self.issue(&name)?;
        if names.len() >= MAX_NAMES {
            names.clear();
        }
        names.insert(name, issued.clone());
        Some(issued)
    }
}

/// Runs TLS and the WebSocket handshake on a connection the core accepted (a connection handed over by the front, its
/// ClientHello unread) and returns the link's byte stream with the [`Incoming`] the core's acceptor takes: the
/// transport known by the core (`wss`), the exporter value as the binding (empty behind a proxy), `source` for the
/// attempt limits and the authority a pairing window pins. The caller bounds its time.
pub async fn accept<S>(stream: S, source: String, tls: &ServerTls) -> io::Result<(WssStream, Incoming)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_stream = tokio_rustls::TlsAcceptor::from(tls.config.clone()).accept(stream).await?;
    let binding = if tls.behind_proxy { Vec::new() } else { exporter(tls_stream.get_ref().1)? };
    let only_the_link = |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() == PATH {
            Ok(res)
        } else {
            let mut refusal = ErrorResponse::new(None);
            *refusal.status_mut() = StatusCode::NOT_FOUND;
            Err(refusal)
        }
    };
    let ws = tokio_tungstenite::accept_hdr_async_with_config(tls_stream, only_the_link, Some(ws_config())).await.map_err(|e| tls_error("the WebSocket handshake", e))?;
    let incoming = Incoming { stated: Stated::ByCore(Transport::Wss), binding, source, authority: Some(tls.authority.clone()) };
    Ok((bridge(ws), incoming))
}

/// The link's byte stream over a WebSocket ([`accept`], [`open`]). Dropping it ends the connection, whether the other
/// side reads or not.
#[derive(Debug)]
pub struct WssStream {
    io: DuplexStream,
    /// Dropped with the stream: the bridge learns that nobody holds the link's side any more.
    _held: oneshot::Sender<()>,
}

impl AsyncRead for WssStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for WssStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The link's byte stream over a WebSocket: what the link writes goes out as binary messages, and the binary messages
/// that come in are what it reads. Either direction ending ends both. Once the link's side is dropped (the link ended,
/// or its handshake was refused or ran out of time), what it wrote last has [`BRIDGE_END_LIMIT`] to go out.
fn bridge<S>(ws: WebSocketStream<S>) -> WssStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let (held, link_side) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut sink, mut messages) = ws.split();
        let (mut from_link, mut to_link) = tokio::io::split(theirs);
        let out = async {
            // The link's frames may carry secrets (answers, tokens); the buffer is zeroed when the bridge ends.
            let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
            loop {
                match from_link.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sink.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = sink.send(Message::Close(None)).await;
            let _ = sink.close().await;
        };
        let inbound = async {
            while let Some(Ok(m)) = messages.next().await {
                match m {
                    Message::Binary(b) => {
                        if to_link.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    // Text is not part of the link; a close ends it.
                    _ => break,
                }
            }
            let _ = to_link.shutdown().await;
        };
        let abandoned = async {
            let _ = link_side.await;
            tokio::time::sleep(BRIDGE_END_LIMIT).await;
        };
        let written = tokio::select! {
            _ = out => true,
            _ = inbound => false,
            _ = abandoned => false,
        };
        if written {
            // The other side's close, so that a socket closed with unread bytes does not reset the connection before
            // the last message (why the core ended the link) was read.
            let _ = tokio::time::timeout(BRIDGE_END_LIMIT, async { while let Some(Ok(_)) = messages.next().await {} }).await;
        }
    });
    WssStream { io: ours, _held: held }
}

// ---------------------------------------------------------------------------------------------------------------------
// The window's side.

/// A core reached over WSS, as the window's core entry names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The jumphost: a DNS name or an address, as the window connects to it.
    pub host: String,
    pub port: u16,
    /// The core's account on the jumphost: the first label of the server name.
    pub account: String,
    /// The core runs behind a TLS-terminating proxy: no binding value (see the module).
    pub behind_proxy: bool,
}

impl Target {
    pub fn new(host: &str, account: &str) -> Target {
        Target { host: host.into(), port: PORT, account: account.into(), behind_proxy: false }
    }

    /// The server name the window sets: `<account>.<jumphost>`. The front reads the account from it.
    pub fn server_name(&self) -> String {
        format!("{}.{}", self.account, self.host.trim_end_matches('.'))
    }
}

/// What the window trusts of a core's certificate.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// The pinned authority (DER) of a paired core: the only trust anchor of the standard verifier.
    Pinned(&'a [u8]),
    /// A pairing: any certificate whose key signs the handshake ([`PairingVerifier`]); decided after the code proof.
    Pairing,
}

/// A WSS connection the window opened, before the link's handshake.
pub struct Opened {
    /// The link's byte stream.
    pub stream: WssStream,
    /// The binding value the window signs: the exporter value, empty behind a proxy.
    pub binding: Vec<u8>,
    /// What the core presented, recorded on a pairing.
    presented: Option<Presented>,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened").field("binding_len", &self.binding.len()).finish_non_exhaustive()
    }
}

/// The certificate chain (DER) a core presented, its own certificate first.
type Presented = Vec<Vec<u8>>;

/// The verifier of a pairing: the certificate is recorded and decided after the code proof, and the handshake
/// signatures (TLS 1.3 CertificateVerify) are verified by the crypto provider with the presented certificate's key, so
/// a server that does not hold the key of the certificate it shows ends the handshake. The same design as the RDP
/// client's verifier (crates/rdp/src/tls.rs, job-yd4.1); unlike it, there is no chain check here at all, because the
/// only authority a WSS core may use is the one it proves with the code.
#[derive(Debug)]
pub struct PairingVerifier {
    provider: Arc<CryptoProvider>,
    presented: Mutex<Option<Presented>>,
}

impl PairingVerifier {
    fn new(provider: Arc<CryptoProvider>) -> PairingVerifier {
        PairingVerifier { provider, presented: Mutex::new(None) }
    }

    fn presented(&self) -> Option<Presented> {
        self.presented.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl ServerCertVerifier for PairingVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        *self.presented.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(std::iter::once(end_entity).chain(intermediates).map(|c| c.to_vec()).collect());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The standard verifier with `authority` as its only trust anchor.
fn pinned_verifier(provider: Arc<CryptoProvider>, authority: &[u8]) -> io::Result<Arc<WebPkiServerVerifier>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(authority.to_vec())).map_err(|e| tls_error("the pinned authority", e))?;
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().map_err(|e| tls_error("the pinned authority", e))
}

fn server_name(target: &Target) -> io::Result<ServerName<'static>> {
    ServerName::try_from(target.server_name()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a valid server name", target.server_name())))
}

/// Opens TLS and the WebSocket to a core on `stream` (a TCP connection to the jumphost's front, or any stream in
/// tests). With [`Trust::Pinned`] a certificate of another authority ends the TLS handshake.
pub async fn open<S>(stream: S, target: &Target, trust: Trust<'_>) -> io::Result<Opened>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    open_with(stream, target, trust, None).await
}

/// [`open`] with an early proof ([`crate::early`]) in the ClientHello.
async fn open_with<S>(stream: S, target: &Target, trust: Trust<'_>, proof: Option<Vec<u8>>) -> io::Result<Opened>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let provider = provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| tls_error("the TLS configuration", e))?;
    let (mut config, pairing) = match trust {
        Trust::Pinned(authority) => (builder.with_webpki_verifier(pinned_verifier(provider, authority)?).with_no_client_auth(), None),
        Trust::Pairing => {
            let v = Arc::new(PairingVerifier::new(provider));
            (builder.dangerous().with_custom_certificate_verifier(v.clone()).with_no_client_auth(), Some(v))
        }
    };
    // Every connection is a full handshake, so the pairing verifier always sees the certificate.
    config.resumption = rustls::client::Resumption::disabled();
    // The list ends with what is spoken inside, for whoever on the way reads it. The core answers no entry.
    config.alpn_protocols = proof.map_or_else(Vec::new, |p| vec![p, b"http/1.1".to_vec()]);
    let name = server_name(target)?;
    let tls_stream = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
    let binding = if target.behind_proxy { Vec::new() } else { exporter(tls_stream.get_ref().1)? };
    let presented = match &pairing {
        Some(v) => Some(v.presented().ok_or_else(|| io::Error::other("the core presented no certificate"))?),
        None => None,
    };
    let request = format!("wss://{}{PATH}", target.server_name());
    let (ws, _) = tokio_tungstenite::client_async_with_config(request, tls_stream, Some(ws_config())).await.map_err(|e| tls_error("the WebSocket handshake", e))?;
    Ok(Opened { stream: bridge(ws), binding, presented })
}

/// A failure to open the connection as the handshake reports it: a certificate the window does not trust is
/// `untrusted_certificate`; an alert the jumphost's front listener answers with (it holds no certificate, so a TLS
/// alert in the clear is all it can say) is a refusal with its reason; anything else the link was lost.
fn open_error(e: io::Error) -> HandshakeError {
    let tls = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(_)) => HandshakeError::UntrustedCertificate,
        Some(rustls::Error::AlertReceived(alert)) => match front_refusal(*alert) {
            Some((code, message)) => HandshakeError::Refused { code: code.into(), message: message.into() },
            None => HandshakeError::Io(e),
        },
        _ => HandshakeError::Io(e),
    }
}

/// The reasons the front listener refuses with, by the alert it sends before any handshake (`partnerit-core`,
/// `src/front`). A core's own TLS ends with the same alerts only on a mismatch of TLS versions or ciphers, which two
/// ends of one PartnerIT version do not have.
fn front_refusal(alert: rustls::AlertDescription) -> Option<(&'static str, &'static str)> {
    match alert {
        rustls::AlertDescription::UnrecognisedName => {
            Some(("front_account_not_served", "the jumphost's front listener does not serve this account: there is no such account there, or it is not in the group the front serves"))
        }
        rustls::AlertDescription::AccessDenied => Some((
            "no_interactive_session",
            "the account is not logged on at the jumphost: its core starts only in the account's interactive session (Windows); log on there, or open the session over RDP, and link again",
        )),
        rustls::AlertDescription::HandshakeFailure => Some((
            "front_no_core",
            "the account's core on the jumphost does not take WSS links: its WSS switch is off, or it has not run there with the switch set (the front listener's log says which)",
        )),
        _ => None,
    }
}

async fn within<T>(limit: Duration, f: impl std::future::Future<Output = Result<T, HandshakeError>>) -> Result<T, HandshakeError> {
    tokio::time::timeout(limit, f).await.unwrap_or(Err(HandshakeError::Timeout))
}

/// Links a paired core on `stream`: TLS trusting only `authority`, the WebSocket, and the handshake with the window key
/// bound to the exporter value.
pub async fn connect_over<S>(stream: S, target: &Target, authority: &[u8], hello: &WindowHello<'_>, time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Not through a proxy that ends the TLS: the hello does not reach the core, and a proxy may refuse protocols it does
    // not know. A window without random numbers for it links as one without a proof.
    let proof = if target.behind_proxy { None } else { crate::early::proof(hello.key, &target.server_name()).ok() };
    let opened = within(time_limit, async { open_with(stream, target, Trust::Pinned(authority), proof).await.map_err(open_error) }).await?;
    let meant = if target.behind_proxy { Meant::Proxied(authority) } else { Meant::Over(Transport::Wss) };
    handshake::connect_stream(opened.stream, hello, meant, &opened.binding, time_limit, opts).await
}

/// Pairs with a core on `stream` with the code the person typed, and links it. Returns the authority to pin in
/// [`Welcomed::authority`]: present only when the core proved the code over this connection's exporter value (behind a
/// proxy: over the authority itself) and the certificate it presented verifies against that authority for the server name.
pub async fn pair_over<S>(stream: S, target: &Target, code: &PairingCode, hello: &WindowHello<'_>, time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let opened = within(time_limit, async { open(stream, target, Trust::Pairing).await.map_err(open_error) }).await?;
    let presented = opened.presented.clone().ok_or(HandshakeError::UntrustedCertificate)?;
    let name = target.server_name();
    let meant = if target.behind_proxy { Meant::ProxiedPairing(Shown { name: &name, chain: &presented }) } else { Meant::Over(Transport::Wss) };
    let (welcomed, end, questions) = handshake::pair_stream(opened.stream, hello, code, meant, &opened.binding, time_limit, opts).await?;
    let checked = match (&welcomed.paired, &welcomed.authority) {
        (true, Some(authority)) => chain_checks(authority, &presented, &name),
        _ => false,
    };
    if !checked {
        end.close();
        return Err(HandshakeError::UntrustedCertificate);
    }
    Ok((welcomed, end, questions))
}

/// Whether the chain (DER, the server's own certificate first) verifies against `authority` for the server name with
/// the standard verifier.
pub(crate) fn chain_checks(authority: &[u8], chain: &[Vec<u8>], name: &str) -> bool {
    let (Ok(verifier), Ok(name)) = (pinned_verifier(provider(), authority), ServerName::try_from(name.to_string())) else { return false };
    let certificates: Vec<CertificateDer<'_>> = chain.iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let Some((end_entity, intermediates)) = certificates.split_first() else { return false };
    verifier.verify_server_cert(end_entity, intermediates, &name, &[], UnixTime::now()).is_ok()
}

async fn tcp(target: &Target) -> Result<tokio::net::TcpStream, HandshakeError> {
    let s = tokio::net::TcpStream::connect((target.host.as_str(), target.port)).await.map_err(HandshakeError::Io)?;
    crate::tune_tcp(&s);
    Ok(s)
}

/// [`connect_over`] a TCP connection to the jumphost's front, within [`WINDOW_TIME_LIMIT`].
pub async fn connect(target: &Target, authority: &[u8], hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let stream = within(WINDOW_TIME_LIMIT, tcp(target)).await?;
    connect_over(stream, target, authority, hello, WINDOW_TIME_LIMIT, opts).await
}

/// [`pair_over`] a TCP connection to the jumphost's front, within [`PAIRING_TIME_LIMIT`].
pub async fn pair(target: &Target, code: &PairingCode, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let stream = within(WINDOW_TIME_LIMIT, tcp(target)).await?;
    pair_over(stream, target, code, hello, PAIRING_TIME_LIMIT, opts).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::protocol::Role;

    /// A bridge over an in-memory connection, and the raw connection of the other side.
    async fn bridged() -> (WssStream, WebSocketStream<DuplexStream>) {
        let (near, far) = tokio::io::duplex(16 * 1024);
        let core = WebSocketStream::from_raw_socket(near, Role::Server, Some(ws_config())).await;
        // The other side of the tests holds whatever it likes: only the core's side has the limits under test.
        (bridge(core), WebSocketStream::from_raw_socket(far, Role::Client, None).await)
    }

    /// A stream the link let go ends its connection within the limit although the other side reads nothing and says
    /// nothing: neither the task nor the socket stays.
    #[tokio::test]
    async fn a_bridge_ends_with_its_link_although_the_other_side_does_not_read() {
        let (mut link, peer) = bridged().await;
        // More than the connection holds: the bridge waits for a peer that reads nothing.
        let _ = tokio::time::timeout(Duration::from_millis(300), link.write_all(&vec![7u8; 1024 * 1024])).await;
        drop(link);
        let ended = tokio::time::timeout(BRIDGE_END_LIMIT * 3, async {
            let mut raw = peer.into_inner();
            // A write fails only once the other end of the connection is gone.
            while raw.write_all(&[0u8]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        ended.await.expect("the connection ended with the link");
    }

    /// Answers to pings that nobody reads do not pile up: past the limit nothing more is held for the peer.
    #[tokio::test]
    async fn answers_to_pings_that_nobody_reads_have_a_limit() {
        let (near, far) = tokio::io::duplex(16 * 1024);
        let mut core = WebSocketStream::from_raw_socket(near, Role::Server, Some(ws_config())).await;
        let (mut unread, mut pings) = tokio::io::split(far);
        // A masked ping of 125 bytes with a zero mask.
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.extend_from_slice(&[1u8; 125]);
        let count = 6 * MAX_WRITE_BUFFER / ping.len();
        let flood = async {
            for _ in 0..count {
                pings.write_all(&ping).await.expect("the core reads on");
            }
        };
        let read = async {
            for _ in 0..count {
                assert!(matches!(core.next().await, Some(Ok(Message::Ping(_)))));
            }
        };
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(flood, read) }).await.expect("every ping was read");
        let held = tokio::spawn(async move {
            let mut all = Vec::new();
            let _ = unread.read_to_end(&mut all).await;
            all.len()
        });
        core.flush().await.unwrap();
        drop((core, pings));
        let held = held.await.unwrap();
        assert!(held <= 2 * MAX_WRITE_BUFFER, "{held} bytes of answers were held");
    }
}
