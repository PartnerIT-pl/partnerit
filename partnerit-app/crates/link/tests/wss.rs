//! The WSS transport end to end on loopback TCP: the core's TLS with its own authority, the WebSocket, the handshake
//! bound to the TLS exporter value, pairing with the authority pinned afterwards, and the refusals.

mod common;

use common::*;
use partnerit_link::wss::{self, ServerTls, Target, Trust};
use partnerit_link::*;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const LIMIT: Duration = Duration::from_secs(20);

#[derive(Clone, Default)]
struct Keys(Arc<Mutex<HashSet<WindowKey>>>);

impl WindowKeys for Keys {
    fn accepts(&self, key: &WindowKey) -> bool {
        self.0.lock().unwrap().contains(key)
    }
}

/// A core on loopback TCP that serves WSS links as the core program does: TLS and the WebSocket, then the handshake;
/// a pairing window's key is added before the welcome.
struct Core {
    addr: SocketAddr,
    keys: Keys,
    codes: CodeFile,
    authority: Vec<u8>,
    /// The binding values the core's handshakes used, in order.
    bindings: Arc<Mutex<Vec<Vec<u8>>>>,
    _dir: tempfile::TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Core {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn core_with(tls: ServerTls, dir: tempfile::TempDir) -> Core {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let keys = Keys::default();
    let codes = CodeFile::in_dir(dir.path());
    let mut config = config();
    config.transports = vec![Transport::Wss];
    let acceptor = Acceptor::new(config, Arc::new(keys.clone()), Attempts::default()).with_pairing(CodeFile::in_dir(dir.path()));
    let authority = tls.authority().to_vec();
    let bindings = Arc::new(Mutex::new(Vec::new()));
    let tls = Arc::new(tls);
    let (k, b) = (keys.clone(), bindings.clone());
    let task = tokio::spawn(async move {
        loop {
            let (tcp, peer) = listener.accept().await.unwrap();
            let (acceptor, keys, bindings, tls) = (acceptor.clone(), k.clone(), b.clone(), tls.clone());
            tokio::spawn(async move {
                let Ok((stream, incoming)) = wss::accept(tcp, peer.ip().to_string(), &tls).await else { return };
                bindings.lock().unwrap().push(incoming.binding.clone());
                let Ok(v) = acceptor.accept_stream(stream, incoming).await else { return };
                if v.is_pairing() {
                    keys.0.lock().unwrap().insert(v.hello().key.clone());
                }
                if let Ok((_, end, _)) = v.welcome(welcome(), Options::default()).await {
                    end.closed().await;
                }
            });
        }
    });
    Core { addr, keys, codes, authority, bindings, _dir: dir, task }
}

/// A core with its own authority, made in a fresh directory.
async fn own_core() -> Core {
    let dir = tempfile::tempdir().unwrap();
    let tls = ServerTls::own_authority(&dir.path().join(wss::AUTHORITY_DIR), "PartnerIT core operator@jumphost.test").unwrap();
    core_with(tls, dir).await
}

fn target() -> Target {
    Target::new("jumphost.test", "operator")
}

async fn tcp(core: &Core) -> TcpStream {
    TcpStream::connect(core.addr).await.unwrap()
}

async fn pair_with(core: &Core, key: &WindowKeyPair) -> Result<Welcomed, HandshakeError> {
    let code = core.codes.issue().unwrap();
    wss::pair_over(tcp(core).await, &target(), &code, &hello(key), LIMIT, Options::default()).await.map(|(w, _, _)| w)
}

async fn link_with(core: &Core, key: &WindowKeyPair, authority: &[u8]) -> Result<(Welcomed, WindowEnd), HandshakeError> {
    wss::connect_over(tcp(core).await, &target(), authority, &hello(key), LIMIT, Options::default()).await.map(|(w, e, _)| (w, e))
}

#[tokio::test]
async fn a_window_pairs_over_wss_pins_the_authority_and_links_with_it() {
    let core = own_core().await;
    let key = WindowKeyPair::generate().unwrap();
    // Not paired yet: the core does not accept the key.
    assert!(link_with(&core, &key, &core.authority).await.is_err());

    let welcomed = pair_with(&core, &key).await.expect("paired");
    assert!(welcomed.paired);
    assert_eq!(welcomed.transport, Transport::Wss, "the core knows the transport itself");
    assert_eq!(welcomed.authority.as_deref(), Some(core.authority.as_slice()), "the window receives the core's authority to pin");
    assert!(core.keys.accepts(&key.public()));

    let (welcomed, end) = link_with(&core, &key, welcomed.authority.as_deref().unwrap()).await.expect("linked with the pinned authority");
    assert!(!welcomed.paired && welcomed.authority.is_none(), "a normal link carries no authority");
    assert!(!end.is_closed());
    let bindings = core.bindings.lock().unwrap().clone();
    assert!(bindings.iter().all(|b| b.len() == 32), "every handshake is bound to the TLS exporter value");
    assert_eq!(bindings.iter().collect::<HashSet<_>>().len(), bindings.len(), "each TLS connection has its own value");
}

#[tokio::test]
async fn the_core_keeps_its_authority_across_starts() {
    let dir = tempfile::tempdir().unwrap();
    let place = dir.path().join(wss::AUTHORITY_DIR);
    let first = ServerTls::own_authority(&place, "PartnerIT core operator@jumphost.test").unwrap();
    let again = ServerTls::own_authority(&place, "PartnerIT core operator@jumphost.test").unwrap();
    assert_eq!(first.authority(), again.authority(), "made once, at the first start");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(place.join("authority.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the authority's key is the account's alone");
    }
    // A core started again on the same directory serves a window that pinned the first start's authority.
    let core = core_with(again, dir).await;
    let key = WindowKeyPair::generate().unwrap();
    let pinned = pair_with(&core, &key).await.unwrap().authority.unwrap();
    assert_eq!(pinned, first.authority());
}

#[tokio::test]
async fn a_certificate_of_another_authority_is_refused_after_pairing() {
    let core = own_core().await;
    let other = own_core().await;
    let key = WindowKeyPair::generate().unwrap();
    let pinned = pair_with(&core, &key).await.unwrap().authority.unwrap();
    // The other core even accepts the window's key: the window still refuses its certificate.
    other.keys.0.lock().unwrap().insert(key.public());
    let e = link_with(&other, &key, &pinned).await.unwrap_err();
    assert_eq!(e.code(), "untrusted_certificate", "{e}");
    assert!(other.bindings.lock().unwrap().is_empty(), "no handshake reached the other core");
}

/// A man in the middle: it terminates the window's TLS with an authority of its own and opens its own TLS to the core,
/// accepting the core's certificate as a pairing window would, and passes the link's bytes between the two.
async fn man_in_the_middle(core: &Core) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tls = Arc::new(ServerTls::own_authority(&dir.path().join("mitm"), "not the core").unwrap());
    let core_addr = core.addr;
    let task = tokio::spawn(async move {
        let _dir = dir;
        loop {
            let (tcp, peer) = listener.accept().await.unwrap();
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok((mut window_side, _)) = wss::accept(tcp, peer.ip().to_string(), &tls).await else { return };
                let to_core = TcpStream::connect(core_addr).await.unwrap();
                let Ok(opened) = wss::open(to_core, &target(), Trust::Pairing).await else { return };
                let mut core_side = opened.stream;
                let _ = tokio::io::copy_bidirectional(&mut window_side, &mut core_side).await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn a_pairing_through_a_man_in_the_middle_is_refused() {
    let core = own_core().await;
    let (mitm, task) = man_in_the_middle(&core).await;
    let key = WindowKeyPair::generate().unwrap();
    let code = core.codes.issue().unwrap();
    let e = wss::pair_over(TcpStream::connect(mitm).await.unwrap(), &target(), &code, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
    // The window signed the exporter value of its own TLS connection, which is not the core's.
    assert_eq!(e.code(), "bad_signature", "{e}");
    assert!(!core.keys.accepts(&key.public()), "the core did not pair the key");
    assert_eq!(core.bindings.lock().unwrap().len(), 1, "the core saw the relayed handshake");
    task.abort();
}

#[tokio::test]
async fn a_signature_made_for_another_tls_connection_is_refused() {
    let core = own_core().await;
    let key = WindowKeyPair::generate().unwrap();
    let pinned = pair_with(&core, &key).await.unwrap().authority.unwrap();
    let first = wss::open(tcp(&core).await, &target(), Trust::Pinned(&pinned)).await.unwrap();
    let second = wss::open(tcp(&core).await, &target(), Trust::Pinned(&pinned)).await.unwrap();
    assert_ne!(first.binding, second.binding);
    // The window's handshake on the first connection, signed over the second connection's exporter value.
    let e = connect_stream(first.stream, &hello(&key), Meant::Over(Transport::Wss), &second.binding, LIMIT, Options::default()).await.unwrap_err();
    assert_eq!(e.code(), "bad_signature", "{e}");
    // The same key over the second connection, with its own value, links.
    connect_stream(second.stream, &hello(&key), Meant::Over(Transport::Wss), &second.binding, LIMIT, Options::default()).await.expect("linked");
}

#[tokio::test]
async fn behind_a_proxy_the_binding_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let tls = ServerTls::own_authority(&dir.path().join(wss::AUTHORITY_DIR), "PartnerIT core operator@jumphost.test").unwrap().behind_proxy(true);
    let core = core_with(tls, dir).await;
    let key = WindowKeyPair::generate().unwrap();
    let code = core.codes.issue().unwrap();
    let proxied = Target { behind_proxy: true, ..target() };
    let (welcomed, _, _) = wss::pair_over(tcp(&core).await, &proxied, &code, &hello(&key), LIMIT, Options::default()).await.expect("paired");
    wss::connect_over(tcp(&core).await, &proxied, &welcomed.authority.unwrap(), &hello(&key), LIMIT, Options::default()).await.expect("linked");
    assert!(core.bindings.lock().unwrap().iter().all(Vec::is_empty), "no exporter binding behind a proxy");
}

/// Something between the window and a core behind a proxy ends the window's TLS with a certificate of its own authority and
/// passes everything on. The core sees in the window's signature which certificate the window was shown: no link, and
/// the window's key is not added.
#[tokio::test]
async fn behind_a_proxy_a_pairing_through_another_certificate_gives_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let tls = ServerTls::own_authority(&dir.path().join(wss::AUTHORITY_DIR), "PartnerIT core operator@jumphost.test").unwrap().behind_proxy(true);
    let core = core_with(tls, dir).await;
    let elsewhere = tempfile::tempdir().unwrap();
    let theirs = ServerTls::own_authority(elsewhere.path(), "Another authority").unwrap().behind_proxy(true);
    let between = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = between.local_addr().unwrap();
    let to_core = tcp(&core).await;
    let proxied = Target { behind_proxy: true, ..target() };
    let onward = proxied.clone();
    let passing = tokio::spawn(async move {
        let (window, _) = between.accept().await.unwrap();
        let (mut window, _) = wss::accept(window, "between".into(), &theirs).await.unwrap();
        let mut core = wss::open(to_core, &onward, Trust::Pairing).await.unwrap().stream;
        let _ = tokio::io::copy_bidirectional(&mut window, &mut core).await;
    });
    let key = WindowKeyPair::generate().unwrap();
    let code = core.codes.issue().unwrap();
    let e = wss::pair_over(TcpStream::connect(addr).await.unwrap(), &proxied, &code, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
    assert_eq!(e.code(), "untrusted_certificate", "{e}");
    assert!(matches!(e, HandshakeError::Refused { .. }), "the core refused it: {e:?}");
    assert!(!core.keys.accepts(&key.public()), "the key is not added");
    passing.abort();
}

/// The authority a window pins behind a proxy is the one the core proved with the code: another one in its place, or one
/// without a proof, ends the pairing.
#[tokio::test]
async fn behind_a_proxy_the_authority_is_part_of_the_core_s_proof() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, company, leaf) = company_certificate(dir.path());
    let codes = CodeFile::in_dir(dir.path());
    let key = WindowKeyPair::generate().unwrap();
    let chain = [leaf];
    for (change, want) in [("none", None), ("authority", Some("bad_pairing_proof")), ("no proof", Some("bad_pairing_proof"))] {
        let public = key.public();
        let added = Arc::new(Mutex::new(false));
        let accepts = added.clone();
        let acceptor = Acceptor::new(config(), Arc::new(move |k: &WindowKey| *k == public && *accepts.lock().unwrap()), Attempts::default()).with_pairing(codes.clone());
        let incoming = Incoming { stated: Stated::ByCore(Transport::Wss), binding: Vec::new(), source: "192.0.2.7".into(), authority: Some(company.clone()) };
        let (core_end, core_far) = tokio::io::duplex(1 << 16);
        let (window_end, window_far) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let v = acceptor.accept_stream(core_end, incoming).await.expect("the code and the certificates are good");
            *added.lock().unwrap() = true;
            if let Ok((_, end, _)) = v.welcome(welcome(), Options::default()).await {
                end.closed().await;
            }
        });
        tokio::spawn(async move {
            let (mut from_core, mut to_core) = tokio::io::split(core_far);
            let (mut from_window, mut to_window) = tokio::io::split(window_far);
            tokio::spawn(async move { tokio::io::copy(&mut from_window, &mut to_core).await });
            while let Some(mut m) = recv(&mut from_core).await {
                if m["type"] == "paired" {
                    match change {
                        "authority" => m["authority"] = "AAAA".into(),
                        "no proof" => drop(m.as_object_mut().unwrap().remove("authority_proof")),
                        _ => {}
                    }
                }
                send(&mut to_window, m).await;
            }
        });
        let code = codes.issue().unwrap();
        let meant = Meant::ProxiedPairing(Shown { name: "operator.jumphost.test", chain: &chain });
        let paired = pair_stream(window_end, &hello(&key), &code, meant, &[], LIMIT, Options::default()).await;
        assert_eq!(paired.as_ref().err().map(|e| e.code()), want, "{change}");
        if let Ok((welcomed, _, _)) = paired {
            assert_eq!(welcomed.authority.as_deref(), Some(company.as_slice()));
        }
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// A company's authority and a certificate it issued for the core's server name, as PEM files in `dir`; then both, in DER.
fn company_certificate(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, "Example Company test authority");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["operator.jumphost.test".to_string()]).unwrap().signed_by(&key, &issuer).unwrap();
    let (cert_file, key_file) = (dir.join("core.pem"), dir.join("core.key"));
    std::fs::write(&cert_file, pem("CERTIFICATE", leaf.der()) + &pem("CERTIFICATE", ca_cert.der())).unwrap();
    std::fs::write(&key_file, pem("PRIVATE KEY", &key.serialize_der())).unwrap();
    (cert_file, key_file, ca_cert.der().to_vec(), leaf.der().to_vec())
}

#[tokio::test]
async fn a_company_certificate_replaces_the_core_authority() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key_file, company, _) = company_certificate(dir.path());
    let tls = ServerTls::certificate(&cert, &key_file).unwrap();
    assert_eq!(tls.authority(), company.as_slice(), "the chain's last certificate is the authority windows pin");
    let core = core_with(tls, dir).await;
    let key = WindowKeyPair::generate().unwrap();
    let pinned = pair_with(&core, &key).await.expect("paired").authority.unwrap();
    assert_eq!(pinned, company);
    link_with(&core, &key, &pinned).await.expect("linked");
    // Another server name than the certificate's is refused by the standard verifier.
    let elsewhere = Target::new("jumphost.test", "someone-else");
    let e = wss::connect_over(tcp(&core).await, &elsewhere, &pinned, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
    assert_eq!(e.code(), "untrusted_certificate", "{e}");
}

/// A front listener that refuses: it reads the ClientHello, answers with one TLS alert in the clear and closes.
async fn refusing_front(alert: u8) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp.write_all(&[21, 3, 3, 0, 2, 2, alert]).await;
            let _ = tcp.shutdown().await;
        }
    });
    addr
}

#[tokio::test]
async fn a_front_listener_s_refusal_reaches_the_window_with_its_reason() {
    let key = WindowKeyPair::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let code = CodeFile::in_dir(dir.path()).issue().unwrap();
    let authority = own_core().await.authority.clone();
    for (alert, want) in [(112u8, "front_account_not_served"), (49, "no_interactive_session"), (40, "front_no_core")] {
        let front = refusing_front(alert).await;
        let e = wss::pair_over(TcpStream::connect(front).await.unwrap(), &target(), &code, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
        assert_eq!(e.code(), want, "alert {alert}: {e}");
        let e = wss::connect_over(TcpStream::connect(front).await.unwrap(), &target(), &authority, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
        assert_eq!(e.code(), want, "alert {alert} on a pinned link: {e}");
    }
}
