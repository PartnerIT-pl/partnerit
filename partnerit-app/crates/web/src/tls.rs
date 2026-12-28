//! The certificate of a host as this application sees it: its own TLS connection, the chain not verified, the SHA-256
//! fingerprint of the server's certificate (spike 8.0, item 8: it matched the fingerprint the browser reported after
//! the page loaded). The browser's certificate error event carries no certificate, so the question to the user is
//! built from this.
//!
//! Nothing is sent on the connection after the handshake; it is closed at once.
//!
//! The browser is more tolerant than rustls (job-6e5j), and a certificate that cannot be read is refused without a
//! question, so a panel the browser would open stayed closed. Therefore:
//! - the certificate counts from the moment the server showed it, also when the handshake fails after it: webpki refuses
//!   the signature of a 1024-bit RSA key and every X.509 v1 certificate;
//! - when the server showed none, a second connection asks for it with the cipher suites the browser has and rustls
//!   lacks (`tls12.rs`).
//!
//! A certificate is public, so whoever answers for a panel's address can show a copy of it. [`Certificate::proved`] says
//! whether the server also proved that it holds the key; without it (an old key size, or the second connection, which ends
//! before the proof) a certificate known from before is asked about again (`session.rs`). A wrong signature is no
//! certificate: the reading fails, and there is no second one. The proof does not say more about the browser's connection:
//! whoever can answer the two connections differently can also pass this one on to the certificate's true owner.
//!
//! What binds the person's decision to the page is the session's own check: when the page commits, the
//! certificate the browser itself received is compared with the accepted one (`page_security_state` in `session.rs`,
//! job-ppmv).

use crate::possession::{judge, Proof};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Accepts any certificate chain (the point is to read it) and keeps the server's certificate. The handshake's signature is
/// checked, and what it proved is kept; a certificate whose key cannot be checked counts without it (see above).
#[derive(Debug)]
struct Recorder {
    provider: Arc<CryptoProvider>,
    seen: Mutex<Option<Vec<u8>>>,
    proof: Mutex<Proof>,
}

impl Recorder {
    fn checked(&self, webpki: Result<HandshakeSignatureValid, rustls::Error>, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct, tls13: bool) -> Result<HandshakeSignatureValid, rustls::Error> {
        let proof = match &webpki {
            Ok(_) => Proof::Held,
            // A scheme that TLS 1.3 does not have.
            Err(rustls::Error::PeerMisbehaved(_)) => Proof::Unknown,
            Err(_) => judge(message, cert, dss, &self.provider.signature_verification_algorithms, tls13),
        };
        *self.proof.lock().unwrap_or_else(|p| p.into_inner()) = proof;
        if proof == Proof::Held { Ok(HandshakeSignatureValid::assertion()) } else { webpki }
    }
}

/// What a reading found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// SHA-256, as [`fingerprint_der`] writes it.
    pub fingerprint: String,
    /// Whether the server proved that it holds the certificate's key.
    pub proved: bool,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.checked(verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms), message, cert, dss, false)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.checked(verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms), message, cert, dss, true)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The SHA-256 fingerprint of a DER certificate: uppercase hex pairs joined by `:` (the form `openssl` prints).
pub fn fingerprint_der(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// A connection that ends at a moment: every read and write waits at most until then, so a server that sends a byte now and
/// then does not keep it.
struct Until {
    sock: Box<dyn crate::route::ReadWrite>,
    end: Instant,
}

impl Until {
    fn limit(&self) -> std::io::Result<()> {
        match self.end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
            Some(left) => self.sock.wait_at_most(left),
            None => Err(std::io::ErrorKind::TimedOut.into()),
        }
    }
}

impl std::io::Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.limit()?;
        self.sock.read(buf)
    }
}

impl std::io::Write for Until {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.limit()?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

/// Which of the browser's connections the certificate is read for: the library offers the same protocols (ALPN) as that one,
/// so a server cannot tell the two apart by them and give two certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// A page and what it loads.
    Page,
    /// A `wss` connection, which the browser opens with http/1.1 alone (measured with Chromium 159).
    WebSocket,
}

impl Connection {
    pub(crate) fn protocols(self) -> &'static [&'static [u8]] {
        match self {
            Connection::Page => &[b"h2", b"http/1.1"],
            Connection::WebSocket => &[b"http/1.1"],
        }
    }
}

/// Connects to `host:port` and returns the certificate the server shows a page; `timeout` is for all of
/// it, the second connection included. Blocking; run it off the async runtime.
pub fn fetch_certificate(host: &str, port: u16, timeout: Duration) -> Result<Certificate, String> {
    fetch_certificate_via(host, port, None, Connection::Page, timeout)
}

/// [`fetch_certificate`] for an origin the session reaches through a tunnel (job-vygv): the TCP connections go to the
/// tunnel's local end `via`, the handshake still names `host` (the server name the browser sends), so the certificate
/// read is the one the browser gets through the same tunnel. Without `via`, the host itself.
pub fn fetch_certificate_via(host: &str, port: u16, via: Option<&crate::route::LocalEnd>, of: Connection, timeout: Duration) -> Result<Certificate, String> {
    let end = Instant::now() + timeout;
    // The application's one provider (job-yd4.5 (3); this was `ring`, deprecated in rustls 0.23.48).
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut sock = connect(host, port, via, end)?;
    let first = match handshake(host, &mut sock, of, provider.clone()) {
        Ok((der, Proof::Wrong)) => return Err(format!("the server does not hold the key of the certificate it showed ({})", fingerprint_der(&der))),
        Ok((der, proof)) => return Ok(Certificate { fingerprint: fingerprint_der(&der), proved: proof == Proof::Held }),
        Err(e) => e,
    };
    drop(sock);
    let mut random = [0u8; 32];
    provider.secure_random.fill(&mut random).map_err(|_| "no random numbers")?;
    connect(host, port, via, end)
        .and_then(|mut sock| crate::tls12::read_certificate(&mut sock, host, of, &random))
        .map(|der| Certificate { fingerprint: fingerprint_der(&der), proved: false })
        .map_err(|second| format!("{first}; with the browser's older cipher suites: {second}"))
}

/// A connection to the host, or to the tunnel's local end, that ends at `end`.
fn connect(host: &str, port: u16, via: Option<&crate::route::LocalEnd>, end: Instant) -> Result<Until, String> {
    let left = || end.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    if let Some(local) = via {
        let sock = local.connect_blocking(left()).map_err(|e| format!("the tunnel's local end {local}: {e}"))?;
        return Ok(Until { sock, end });
    }
    // Every address of the name in turn, as the browser does (`localhost` gives `::1` first, and a server may
    // listen on 127.0.0.1 only).
    let mut last = "no address".to_owned();
    for addr in (host, port).to_socket_addrs().map_err(|e| e.to_string())? {
        match TcpStream::connect_timeout(&addr, left()) {
            Ok(s) => return Ok(Until { sock: Box::new(s), end }),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// A TLS handshake with rustls: the server's certificate, also when the handshake failed after the server showed it, and
/// what its signature proved.
fn handshake(host: &str, sock: &mut Until, of: Connection, provider: Arc<CryptoProvider>) -> Result<(Vec<u8>, Proof), String> {
    let rec = Arc::new(Recorder { provider: provider.clone(), seen: Mutex::new(None), proof: Mutex::new(Proof::Unknown) });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    // The protocols the browser offers (job-ppmv): without them a server could tell this connection from the browser's
    // by the missing ALPN alone and give the two different certificates. Other differences of the handshake remain;
    // the session checks the certificate the browser received when its page commits (`session.rs`).
    config.alpn_protocols = of.protocols().iter().map(|p| p.to_vec()).collect();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut failed = None;
    while failed.is_none() && conn.is_handshaking() {
        failed = conn.complete_io(sock).err();
    }
    let seen = rec.seen.lock().unwrap_or_else(|p| p.into_inner()).take();
    let proof = *rec.proof.lock().unwrap_or_else(|p| p.into_inner());
    match (seen, failed) {
        (Some(der), None) => {
            conn.send_close_notify();
            let _ = conn.complete_io(sock);
            Ok((der, proof))
        }
        (Some(der), Some(e)) => {
            tracing::info!("the certificate of {host} was read, though the connection failed after it: {e}");
            Ok((der, proof))
        }
        (None, Some(e)) => Err(e.to_string()),
        (None, None) => Err("the server sent no certificate".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format() {
        let f = fingerprint_der(b"");
        assert_eq!(f, "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55");
    }

    /// A server that keeps sending a little does not keep the connection.
    #[test]
    fn a_slow_server_does_not_hold_the_reading() {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // The header of a long handshake record, then its bytes one at a time.
            let _ = s.write_all(&[22, 3, 3, 0x40, 0]);
            for _ in 0..80 {
                let _ = s.write_all(&[2]);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let start = Instant::now();
        assert!(fetch_certificate("127.0.0.1", port, Duration::from_millis(700)).is_err());
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    }

    #[test]
    fn refused_connection_is_an_error() {
        // A port nothing listens on (bound, then closed).
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert!(fetch_certificate("127.0.0.1", port, Duration::from_secs(2)).is_err());
    }
}
