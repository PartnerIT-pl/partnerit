//! The TLS upgrade of an RDP connection with the application's own certificate verifier (issue job-yd4.1).
//!
//! Why not `ironrdp-tls`: its `DangerouslyAcceptInvalidCertificate` verifier returns
//! `HandshakeSignatureValid::assertion()` without checking anything, so a pinned certificate hash would not prove that
//! the server holds the certificate's private key (spike pitfall 16), and its client configuration installs
//! `rustls::KeyLogFile`, which writes the TLS secrets to the file named by `SSLKEYLOGFILE` (pitfall 17).
//!
//! What this verifier does:
//! - the handshake signatures (TLS 1.2 ServerKeyExchange, TLS 1.3 CertificateVerify) are verified by the crypto
//!   provider with the public key of the presented certificate, so a server that does not hold the key fails the
//!   handshake;
//! - the certificate itself is checked against the operating system's roots for the host name; the result is only
//!   recorded, because a self-signed RDP certificate (the normal case) is decided after the handshake by the caller's
//!   [`crate::TrustDecision`], which may ask the human and so cannot run inside the synchronous rustls callback. A
//!   handshake with a bad signature therefore ends before any trust decision;
//! - no key log: the configuration keeps rustls' default `NoKeyLog`.
//!
//! The certificate the handshake was verified against is the one the trust decision sees and the one whose public key
//! CredSSP binds (`connect.rs`).

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{DigitallySignedStruct, SignatureScheme};

/// SHA-256 of the server certificate (DER).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    pub fn of_der(der: &[u8]) -> Fingerprint {
        use sha2::Digest as _;
        Fingerprint(sha2::Sha256::digest(der).into())
    }

    /// Lowercase hex, 64 characters.
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Accepts the hex form with or without a `SHA256:` prefix and with or without `:` separators, in any case.
    pub fn parse(s: &str) -> Option<Fingerprint> {
        let s = s.trim();
        let s = s.strip_prefix("SHA256:").or_else(|| s.strip_prefix("sha256:")).unwrap_or(s);
        let hex: String = s.chars().filter(|c| *c != ':').collect();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Fingerprint(out))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256:{}", self.hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The crypto provider of every connection: aws-lc-rs, built explicitly (never installed as the process default, so
/// other crates of the application keep their own choice).
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// What the server presented, recorded by the verifier.
#[derive(Debug, Clone)]
pub(crate) struct Presented {
    pub der: Vec<u8>,
    /// A normal certificate chain to the operating system's roots validated for the host name.
    pub chain_valid: bool,
}

#[derive(Debug)]
pub(crate) struct AppVerifier {
    provider: Arc<CryptoProvider>,
    /// `None` when the platform verifier could not be created (then no chain is ever valid and the fingerprint
    /// decides).
    chain: Option<rustls_platform_verifier::Verifier>,
    presented: Mutex<Option<Presented>>,
}

impl AppVerifier {
    pub(crate) fn new(provider: Arc<CryptoProvider>) -> AppVerifier {
        let chain = match rustls_platform_verifier::Verifier::new(Arc::clone(&provider)) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("system certificate verifier unavailable, certificates are decided by fingerprint: {e}");
                None
            }
        };
        AppVerifier { provider, chain, presented: Mutex::new(None) }
    }

    pub(crate) fn presented(&self) -> Option<Presented> {
        self.presented.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl ServerCertVerifier for AppVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain_valid = self
            .chain
            .as_ref()
            .is_some_and(|v| v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now).is_ok());
        *self.presented.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Presented { der: end_entity.as_ref().to_vec(), chain_valid });
        // Trust is decided after the handshake (see the module comment); the handshake signatures are still verified
        // below, so reaching the decision proves possession of the certificate's key.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The client configuration: the given verifier, TLS 1.2 and 1.3, no session resumption (as `ironrdp-tls`: CredSSP
/// binds the certificate of a full handshake), no client certificate, and rustls' default `NoKeyLog`.
pub(crate) fn client_config(provider: Arc<CryptoProvider>, verifier: Arc<AppVerifier>) -> Result<rustls::ClientConfig, rustls::Error> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// A finished TLS upgrade.
pub(crate) struct Upgraded<S> {
    pub stream: TlsStream<S>,
    pub presented: Presented,
    pub version: String,
    pub cipher: String,
}

/// Runs the TLS handshake on `stream`. Fails when the handshake fails, including a handshake signature that does not
/// match the presented certificate.
pub(crate) async fn upgrade<S>(stream: S, host: &str) -> io::Result<Upgraded<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = provider();
    let verifier = Arc::new(AppVerifier::new(Arc::clone(&provider)));
    let config = client_config(provider, Arc::clone(&verifier)).map_err(io::Error::other)?;
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
    tls.flush().await?;
    let (_, conn) = tls.get_ref();
    let peer = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| io::Error::other("the server presented no certificate"))?;
    let presented = verifier.presented().ok_or_else(|| io::Error::other("the certificate was not verified"))?;
    if presented.der != peer {
        // Defensive: rustls verifies the signatures with the certificate it handed to the verifier.
        return Err(io::Error::other("the verified certificate differs from the connection's certificate"));
    }
    let version = conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default();
    let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
    Ok(Upgraded { stream: tls, presented, version, cipher })
}

/// The parts of the certificate the connection needs.
pub(crate) struct CertInfo {
    /// subjectPublicKeyInfo.subjectPublicKey, the key CredSSP binds (as `ironrdp_tls::extract_tls_server_public_key`).
    pub public_key: Vec<u8>,
    /// The subject's common name (Windows: the computer name).
    pub common_name: Option<String>,
    pub device: Option<EntraDevice>,
}

/// The Microsoft Entra device a server's certificate names. A Windows server that signs people in with Entra shows a
/// certificate that Entra issues for the device: its subject is the device id and the tenant, and Windows gets a new one each day
/// (seen 2026-12-29 at a real server: valid for one day, issuer `MS-Organization-P2P-Access [2026]`, sent without the issuer's
/// certificate, so nothing here can check it). The id stays, so it stands for the computer where the fingerprint cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntraDevice {
    /// The device id, a GUID in lower case.
    pub id: String,
    pub tenant: String,
    /// The computer's name, from the subject alternative names.
    pub name: Option<String>,
}

impl EntraDevice {
    /// What stands for the device where its certificate would be new each day: the hash of the two ids. They are public, so
    /// unlike a certificate's it proves nothing: a server can show the ids of another one.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(format!("entra-device:{}/{}", self.tenant, self.id).as_bytes())
    }
}

const DEVICE_ISSUER: &str = "MS-Organization-P2P-Access";

/// The first attribute of the name with this object identifier, as text. The crate's own `Display` writes a BMPString as
/// hexadecimal, and that is how Microsoft writes the issuer of a device's certificate (UTF-16, big endian).
fn attribute(name: &x509_cert::name::Name, oid: &str) -> Option<String> {
    use x509_cert::der::{Tag, Tagged as _};
    let a = name.iter().find(|a| a.oid.to_string() == oid)?;
    let bytes = a.value.value();
    match a.value.tag() {
        Tag::BmpString => String::from_utf16(&bytes.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()).ok(),
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => String::from_utf8(bytes.to_vec()).ok(),
        _ => None,
    }
}

const COMMON_NAME: &str = "2.5.4.3";
const DOMAIN_COMPONENT: &str = "0.9.2342.19200300.100.1.25";

fn entra_device(tbs: &x509_cert::TbsCertificate, common_name: Option<&str>) -> Option<EntraDevice> {
    use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
    let guid = |s: &str| crate::entra::is_guid(s).then(|| s.to_ascii_lowercase());
    if !attribute(tbs.issuer(), COMMON_NAME)?.starts_with(DEVICE_ISSUER) {
        return None;
    }
    let (id, tenant) = (guid(common_name?)?, guid(&attribute(tbs.subject(), DOMAIN_COMPONENT)?)?);
    let names = tbs.get_extension::<SubjectAltName>().ok().flatten().map(|(_, n)| n.0).unwrap_or_default();
    // The computer's addresses stand there as DNS names too.
    let name = names.iter().find_map(|n| match n {
        GeneralName::DnsName(d) => match crate::entra::Device::parse(d.as_str()) {
            Ok(crate::entra::Device::Name(name)) => Some(name),
            _ => None,
        },
        _ => None,
    });
    Some(EntraDevice { id, tenant, name })
}

pub(crate) fn cert_info(der: &[u8]) -> Result<CertInfo, String> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(der).map_err(|e| format!("server certificate: {e}"))?;
    let tbs = cert.tbs_certificate();
    let public_key = tbs
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or("server certificate: public key is not a whole number of bytes")?
        .to_vec();
    let common_name = attribute(tbs.subject(), COMMON_NAME);
    let device = entra_device(tbs, common_name.as_deref());
    Ok(CertInfo { public_key, common_name, device })
}

#[cfg(test)]
mod tests {
    //! An in-process TLS server (rustls over an in-memory pipe) against the client upgrade.

    use super::*;
    use crate::trust::{tests::Scripted, TrustAnswer};
    use crate::Target;
    use std::sync::atomic::Ordering;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
    use tokio_rustls::rustls::sign::CertifiedKey;

    struct TestCert {
        der: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    fn test_cert(name: &str) -> TestCert {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("params").self_signed(&key).expect("cert");
        TestCert { der: cert.der().clone(), key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())) }
    }

    /// Presents `cert` and signs the handshake with `key`, without the consistency check `with_single_cert` does.
    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);

    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    fn server_config(cert: &CertificateDer<'static>, key: &PrivateKeyDer<'static>, tls12: bool) -> rustls::ServerConfig {
        let provider = provider();
        let signing = provider.key_provider.load_private_key(key.clone_key()).expect("signing key");
        let ck = Arc::new(CertifiedKey::new(vec![cert.clone()], signing));
        let versions: &[&rustls::SupportedProtocolVersion] =
            if tls12 { &[&rustls::version::TLS12] } else { &[&rustls::version::TLS13] };
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(ck)))
    }

    /// Runs the server on one end of a pipe and the client's upgrade plus trust decision on the other.
    async fn handshake(server: rustls::ServerConfig, trust: &Scripted) -> Result<crate::trust::TrustOutcome, crate::ConnectError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let server_task = tokio::spawn(async move {
            if let Ok(mut s) = acceptor.accept(server_io).await {
                let _ = s.write_all(b"x").await;
                let _ = s.flush().await;
            }
        });
        let target = Target::new("partnerit-test-server", 3389).unwrap();
        let result = match upgrade(client_io, &target.host).await {
            Ok(up) => {
                let fp = Fingerprint::of_der(&up.presented.der);
                crate::trust::decide(trust, &target, fp, up.presented.chain_valid, None, None, std::time::Duration::from_secs(5)).await
            }
            Err(e) => Err(crate::ConnectError::Tls(e.to_string())),
        };
        server_task.abort();
        result
    }

    #[tokio::test]
    async fn untrusted_certificate_with_valid_signature_reaches_the_trust_decision() {
        for tls12 in [false, true] {
            let c = test_cert("partnerit-test-server");
            let trust = Scripted::new(TrustAnswer::Accept);
            let out = handshake(server_config(&c.der, &c.key, tls12), &trust).await;
            assert!(out.is_ok(), "tls12={tls12}: {out:?}");
            assert_eq!(trust.asked.load(Ordering::SeqCst), 1, "tls12={tls12}: the human was asked once");
            let q = trust.last.lock().unwrap().clone().expect("question");
            assert_eq!(q.presented, Fingerprint::of_der(&c.der), "the question carries the presented certificate");
            assert_eq!(q.known, None);
        }
    }

    #[tokio::test]
    async fn signature_by_another_key_is_refused_before_any_trust_decision() {
        for tls12 in [false, true] {
            let presented = test_cert("partnerit-test-server");
            let other = test_cert("partnerit-test-server");
            let trust = Scripted::new(TrustAnswer::Accept);
            let out = handshake(server_config(&presented.der, &other.key, tls12), &trust).await;
            match out {
                Err(crate::ConnectError::Tls(m)) => assert!(
                    m.to_lowercase().contains("signature") || m.to_lowercase().contains("decrypt"),
                    "tls12={tls12}: {m}"
                ),
                other => panic!("tls12={tls12}: expected a TLS failure, got {other:?}"),
            }
            assert_eq!(trust.asked.load(Ordering::SeqCst), 0, "tls12={tls12}: no question was asked");
            assert_eq!(trust.known_calls.load(Ordering::SeqCst), 0, "tls12={tls12}: the store was not consulted");
        }
    }

    #[tokio::test]
    async fn no_tls_key_log_even_with_sslkeylogfile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.log");
        // The variable `rustls::KeyLogFile` reads; this test binary sets it for itself only.
        std::env::set_var("SSLKEYLOGFILE", &path);
        let provider = provider();
        let config = client_config(Arc::clone(&provider), Arc::new(AppVerifier::new(provider))).unwrap();
        assert!(!config.key_log.will_log("CLIENT_RANDOM"), "key log must be the no-op");
        assert_eq!(format!("{:?}", config.key_log), "NoKeyLog");
        let c = test_cert("partnerit-test-server");
        let trust = Scripted::new(TrustAnswer::Accept);
        handshake(server_config(&c.der, &c.key, false), &trust).await.unwrap();
        handshake(server_config(&c.der, &c.key, true), &trust).await.unwrap();
        let written = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        std::env::remove_var("SSLKEYLOGFILE");
        assert_eq!(written, 0, "no TLS secret was written to SSLKEYLOGFILE");
    }

    #[test]
    fn fingerprint_forms() {
        let f = Fingerprint::of_der(b"x");
        assert_eq!(Fingerprint::parse(&f.to_string()), Some(f));
        assert_eq!(Fingerprint::parse(&f.hex().to_uppercase()), Some(f));
        let colons: Vec<String> = f.0.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(Fingerprint::parse(&colons.join(":")), Some(f));
        assert_eq!(Fingerprint::parse("SHA256:abc"), None);
    }

    #[test]
    fn certificate_parts() {
        let c = test_cert("partnerit-test-server");
        let info = cert_info(&c.der).unwrap();
        assert!(!info.public_key.is_empty());
        // rcgen's default distinguished name is "CN=rcgen self signed cert".
        assert_eq!(info.common_name.as_deref(), Some("rcgen self signed cert"));
        assert_eq!(info.device, None);
    }

    /// Built as the one of a real server (2026-12-29), with made-up values and its kinds of strings: the issuer's name is a
    /// BMPString there, the subject's id a PrintableString.
    #[test]
    fn the_certificate_of_an_entra_device() {
        use rcgen::{CertificateParams, DnType, Issuer, KeyPair};
        let (id, tenant) = ("00000000-AAAA-bbbb-cccc-000000000001", "00000000-aaaa-bbbb-cccc-000000000002");
        let made = |issuer: rcgen::DnValue, cn: &str, names: &[&str]| {
            let (ca_key, key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
            let mut ca = CertificateParams::default();
            ca.distinguished_name = rcgen::DistinguishedName::new();
            ca.distinguished_name.push(DnType::CommonName, issuer);
            let mut p = CertificateParams::default();
            p.subject_alt_names = names.iter().map(|n| rcgen::SanType::DnsName((*n).try_into().unwrap())).collect();
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 25]), tenant);
            p.distinguished_name.push(DnType::CommonName, rcgen::DnValue::PrintableString(cn.try_into().unwrap()));
            cert_info(p.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap().der()).unwrap()
        };
        let name = "MS-Organization-P2P-Access [2026]";
        let bmp = || rcgen::DnValue::BmpString(name.try_into().unwrap());
        let device = |name: Option<&str>| Some(EntraDevice { id: id.to_lowercase(), tenant: tenant.into(), name: name.map(Into::into) });
        assert_eq!(made(bmp(), id, &["192.0.2.7", "SRV01", "169.254.0.1"]).device, device(Some("SRV01")), "an address is no name");
        assert_eq!(made(bmp(), id, &[]).device, device(None));
        assert_eq!(made(bmp(), "SRV01", &["SRV01"]).device, None);
        assert_eq!(made(name.into(), id, &["SRV01"]).device, device(Some("SRV01")), "the same name as a UTF8String");
        assert_eq!(made("SRV01".into(), id, &["SRV01"]).device, None);
    }
}
