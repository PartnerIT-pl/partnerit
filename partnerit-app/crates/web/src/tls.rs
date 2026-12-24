//! The certificate of a host as this application sees it: its own TLS connection, the chain not verified, the SHA-256
//! fingerprint of the server's certificate (spike 8.0, item 8: it matched the fingerprint the browser reported after
//! the page loaded). The browser's certificate error event carries no certificate, so the question to the user is
//! built from this.
//!
//! Nothing is sent on the connection after the handshake; it is closed at once.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Accepts any certificate chain (the point is to read it), but checks the handshake's signatures, so the certificate
/// read is the one whose key the server holds.
#[derive(Debug)]
struct Recorder {
    provider: Arc<CryptoProvider>,
    seen: Mutex<Option<Vec<u8>>>,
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
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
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

/// Connects to `host:port`, completes a TLS handshake and returns the server certificate's fingerprint; `timeout` is for all
/// of it. Blocking; run it off the async runtime.
pub fn fetch_fingerprint(host: &str, port: u16, timeout: Duration) -> Result<String, String> {
    fetch_fingerprint_via(host, port, None, timeout)
}

/// [`fetch_fingerprint`] for an origin the session reaches through a tunnel (job-vygv): the TCP connection goes to the
/// tunnel's local end `via`, the handshake still names `host` (the server name the browser sends), so the certificate
/// read is the one the browser gets through the same tunnel. Without `via`, the host itself.
pub fn fetch_fingerprint_via(host: &str, port: u16, via: Option<&crate::route::LocalEnd>, timeout: Duration) -> Result<String, String> {
    let end = Instant::now() + timeout;
    let left = || end.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    // The application's one provider (job-yd4.5 (3); this was `ring`, deprecated in rustls 0.23.48).
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let rec = Arc::new(Recorder { provider: provider.clone(), seen: Mutex::new(None) });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    // The protocols the browser offers (job-ppmv): without them a server could tell this connection from the browser's
    // by the missing ALPN alone and give the two different certificates. Other differences of the handshake remain;
    // the session checks the certificate the browser received when its page commits (`session.rs`).
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let sock: Box<dyn crate::route::ReadWrite> = match via {
        Some(end) => end.connect_blocking(timeout).map_err(|e| format!("the tunnel's local end {end}: {e}"))?,
        None => {
            // Every address of the name in turn, as the browser does (`localhost` gives `::1` first, and a server may
            // listen on 127.0.0.1 only).
            let mut last = "no address".to_owned();
            let mut sock = None;
            for addr in (host, port).to_socket_addrs().map_err(|e| e.to_string())? {
                match TcpStream::connect_timeout(&addr, left()) {
                    Ok(s) => {
                        sock = Some(s);
                        break;
                    }
                    Err(e) => last = e.to_string(),
                }
            }
            Box::new(sock.ok_or(last)?)
        }
    };
    let mut sock = Until { sock, end };
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    let der = rec.seen.lock().unwrap_or_else(|p| p.into_inner()).take().ok_or("the server sent no certificate")?;
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(fingerprint_der(&der))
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
        assert!(fetch_fingerprint("127.0.0.1", port, Duration::from_millis(700)).is_err());
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    }

    #[test]
    fn refused_connection_is_an_error() {
        // A port nothing listens on (bound, then closed).
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert!(fetch_fingerprint("127.0.0.1", port, Duration::from_secs(2)).is_err());
    }
}
