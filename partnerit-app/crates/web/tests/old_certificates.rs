//! job-6e5j: a panel with an old or unusual self-signed certificate, or with old cipher suites, opens after the person accepts
//! its certificate, as with an ordinary one. rustls is stricter than the browser there, and before this such a panel was
//! refused without a question.
//!
//! The servers are `openssl s_server` on 127.0.0.1 with certificates made here (rustls cannot serve them). Skipped, with a
//! message, without `openssl` or without a Chromium-family browser.

use partnerit_web::*;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn openssl(args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("openssl").args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then_some(out.stdout)
}

/// Makes `<name>.crt` and `<name>.key` for a fake host in `dir`; the certificate's fingerprint. `None` when this openssl cannot.
fn certificate(dir: &Path, name: &str, args: &[&str]) -> Option<String> {
    let (crt, key) = (dir.join(format!("{name}.crt")).display().to_string(), dir.join(format!("{name}.key")).display().to_string());
    openssl(&[&["req", "-x509", "-nodes", "-subj", "/CN=panel.example.test", "-days", "30", "-keyout", &key, "-out", &crt], args].concat())?;
    Some(tls::fingerprint_der(&openssl(&["x509", "-in", &crt, "-outform", "DER"])?))
}

struct Server(Child, u16);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `None` when this openssl does not start with these arguments (a build without the old suites).
fn serve(dir: &Path, cert: &str, args: &[&str]) -> Option<Server> {
    let file = |e: &str| dir.join(format!("{cert}.{e}")).display().to_string();
    let ciphers: &[&str] = if args.contains(&"-cipher") { &[] } else { &["-cipher", "DEFAULT:@SECLEVEL=0"] };
    let mut child = Command::new("openssl")
        .args(["s_server", "-www", "-accept", "127.0.0.1:0", "-cert", &file("crt"), "-key", &file("key")])
        .args(args)
        .args(ciphers)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // `ACCEPT 127.0.0.1:<port>` once it listens; the rest of its output is read away.
    let mut lines = BufReader::new(child.stdout.take()?).lines().map_while(|l| l.ok());
    let port = lines.find_map(|l| l.strip_prefix("ACCEPT ")?.rsplit_once(':')?.1.trim().parse().ok());
    std::thread::spawn(move || lines.for_each(drop));
    let server = Server(child, port.unwrap_or(0));
    port.is_some().then_some(server)
}

const RSA: &[&str] = &["-newkey", "rsa:2048"];

/// The certificates: name and how it is made.
const CERTIFICATES: &[(&str, &[&str])] = &[
    ("ordinary", RSA),
    ("rsa-1024", &["-newkey", "rsa:1024"]),
    ("x509-v1", &["-newkey", "rsa:2048", "-x509v1"]),
    ("sha-1", &["-newkey", "rsa:2048", "-sha1"]),
];

/// Certificate, the server's arguments, whether the page opens once the certificate is accepted. The others the browser
/// itself refuses.
const CASES: &[(&str, &[&str], bool)] = &[
    ("ordinary", &[], true),
    ("ordinary", &["-tls1_2"], true),
    ("rsa-1024", &[], true),
    ("rsa-1024", &["-tls1_2"], true),
    ("x509-v1", &[], true),
    ("x509-v1", &["-tls1_2"], true),
    ("sha-1", &[], true),
    ("ordinary", &["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"], true),
    ("ordinary", &["-tls1_2", "-cipher", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"], true),
    ("ordinary", &["-tls1_2", "-cipher", "AES128-GCM-SHA256:@SECLEVEL=0"], true),
    ("ordinary", &["-tls1_2", "-cipher", "AES256-SHA:@SECLEVEL=0"], true),
    ("rsa-1024", &["-tls1_2", "-cipher", "AES128-SHA:@SECLEVEL=0"], true),
    ("ordinary", &["-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0"], false),
    ("ordinary", &["-tls1", "-cipher", "ALL:@SECLEVEL=0"], false),
];

/// Every case that can run here: a name, the server, the fingerprint, whether it opens.
fn each(mut run: impl FnMut(String, u16, String, bool)) {
    let dir = tempfile::tempdir().unwrap();
    if openssl(&["version"]).is_none() {
        eprintln!("SKIPPED: no openssl");
        return;
    }
    let made: Vec<_> = CERTIFICATES.iter().map(|(name, args)| (*name, certificate(dir.path(), name, args))).collect();
    for (cert, args, opens) in CASES {
        let name = format!("{cert} {}", args.join(" "));
        let fingerprint = made.iter().find(|(n, _)| n == cert).and_then(|(_, f)| f.clone());
        let Some(fingerprint) = fingerprint else {
            eprintln!("SKIPPED: {name}: this openssl does not make the certificate");
            continue;
        };
        let Some(server) = serve(dir.path(), cert, args) else {
            eprintln!("SKIPPED: {name}: this openssl does not serve it");
            continue;
        };
        run(name, server.1, fingerprint, *opens);
    }
}

#[test]
fn the_certificate_is_read_where_the_browser_would_open_the_page() {
    each(|name, port, fingerprint, opens| {
        let read = tls::fetch_certificate("127.0.0.1", port, Duration::from_secs(5));
        if opens {
            // Not for a short key, and not where the second connection read it.
            let proved = !name.starts_with("rsa-1024") && !name.contains("-cipher");
            assert_eq!(read, Ok(tls::Certificate { fingerprint, proved }), "{name}");
        } else {
            assert!(read.is_err(), "{name}: {read:?}");
        }
    });
}

/// The second connection goes through the tunnel's local end as the first does: the name leads nowhere.
#[cfg(unix)]
#[test]
fn both_readings_go_through_the_tunnels_end() {
    let dir = tempfile::tempdir().unwrap();
    let Some(fingerprint) = certificate(dir.path(), "ordinary", RSA) else {
        eprintln!("SKIPPED: no openssl");
        return;
    };
    let Some(server) = serve(dir.path(), "ordinary", &["-tls1_2", "-cipher", "AES128-SHA:@SECLEVEL=0"]) else {
        eprintln!("SKIPPED: this openssl does not serve the old suite");
        return;
    };
    let path = dir.path().join("tunnel");
    let tunnel = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let (port, connections) = (server.1, Arc::new(Mutex::new(0)));
    let count = connections.clone();
    std::thread::spawn(move || {
        for a in tunnel.incoming().flatten() {
            *count.lock().unwrap() += 1;
            let b = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut a2, &mut b2);
                let _ = b2.shutdown(std::net::Shutdown::Write);
            });
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut &b, &mut &a);
                let _ = a.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    let read = tls::fetch_certificate_via("panel.example.test", 443, Some(&route::LocalEnd::Unix(path)), tls::Connection::Page, Duration::from_secs(5));
    assert_eq!((read, *connections.lock().unwrap()), (Ok(tls::Certificate { fingerprint, proved: false }), 2));
}

/// A copy of a panel's certificate, shown by a server that has another key: no certificate where the signature can be
/// checked, and no proof where it cannot.
#[test]
fn a_copied_certificate_is_not_proved() {
    let dir = tempfile::tempdir().unwrap();
    for (name, args) in CERTIFICATES {
        let Some(fingerprint) = certificate(dir.path(), name, args) else {
            eprintln!("SKIPPED: {name}: this openssl does not make the certificate");
            continue;
        };
        for version in [tls_copy::Version::Tls12, tls_copy::Version::Tls13] {
            let port = tls_copy::serve(&dir.path().join(format!("{name}.crt")), if *name == "rsa-1024" { 1024 } else { 2048 }, version);
            let read = tls::fetch_certificate("127.0.0.1", port, Duration::from_secs(5));
            if *name == "rsa-1024" {
                assert_eq!(read, Ok(tls::Certificate { fingerprint: fingerprint.clone(), proved: false }), "{name}");
            } else {
                assert!(read.as_ref().is_err_and(|e| e.contains("does not hold the key")), "{name}: {read:?}");
            }
        }
    }
}

/// A server with a certificate that is not its key's.
mod tls_copy {
    use rustls::pki_types::CertificateDer;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::{CertifiedKey, Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};
    use std::path::Path;
    use std::sync::Arc;

    pub enum Version {
        Tls12,
        Tls13,
    }

    /// Signs with bytes that are no signature, of the length of the certificate's key.
    #[derive(Debug, Clone)]
    struct Wrong(usize);

    impl SigningKey for Wrong {
        fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            Some(Box::new(self.clone()))
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::RSA
        }
    }

    impl Signer for Wrong {
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            Ok(vec![7; self.0 / 8])
        }
        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::RSA_PSS_SHA256
        }
    }

    #[derive(Debug)]
    struct Only(Arc<CertifiedKey>);

    impl ResolvesServerCert for Only {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    pub fn serve(crt: &Path, bits: usize, version: Version) -> u16 {
        let der = super::openssl(&["x509", "-in", &crt.display().to_string(), "-outform", "DER"]).unwrap();
        let key = Arc::new(CertifiedKey::new(vec![CertificateDer::from(der)], Arc::new(Wrong(bits))));
        let version = match version {
            Version::Tls12 => &rustls::version::TLS12,
            Version::Tls13 => &rustls::version::TLS13,
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Only(key)));
        let config = Arc::new(config);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                while conn.is_handshaking() && conn.complete_io(&mut s).is_ok() {}
            }
        });
        port
    }
}

/// The whole way: one question with the certificate's fingerprint, and after a yes the page, which stays (the browser's
/// own certificate is the accepted one).
#[tokio::test(flavor = "multi_thread")]
async fn the_page_opens_after_the_certificate_is_accepted() {
    if let Err(e) = find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return;
    }
    let (profile, downloads) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (ws, mut rx) = WebSession::launch(SessionOptions::new(profile.path(), downloads.path())).await.expect("the browser starts");
    let tab = ws.first_tab().expect("a first tab");
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (answering, seen) = (ws.clone(), asked.clone());
    tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            match e {
                SessionEvent::Navigation(n) if n.question => drop(answering.answer_navigation(n.id, true)),
                SessionEvent::Certificate(q) => {
                    seen.lock().unwrap().push(q.fingerprint.clone());
                    let _ = answering.answer_certificate(q.id, q.fingerprint.is_some());
                }
                _ => {}
            }
        }
    });
    let runtime = tokio::runtime::Handle::current();
    let session = ws.clone();
    tokio::task::spawn_blocking(move || {
        each(|name, port, fingerprint, opens| {
            runtime.block_on(async {
                asked.lock().unwrap().clear();
                let url = format!("https://127.0.0.1:{port}/");
                // Known from before: enough where the server proves that it holds the key, and a question where it does not.
                let proved = tls::fetch_certificate("127.0.0.1", port, Duration::from_secs(5)).is_ok_and(|c| c.proved);
                let known = name.starts_with("ordinary") || name.starts_with("rsa-1024");
                if known {
                    session.decide_certificate(&format!("https://127.0.0.1:{port}"), &fingerprint, true);
                }
                let n = session.navigate(&tab, &url, Duration::from_secs(20)).await.unwrap_or_else(|e| panic!("{name}: {e}"));
                if !opens {
                    assert!(n.error.is_some() && !n.loaded && asked.lock().unwrap().is_empty(), "{name}: {n:?}");
                    return;
                }
                assert!(n.loaded && n.error.is_none() && n.refused_certificate.is_none(), "{name}: {n:?}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                let questions = if known && proved { vec![] } else { vec![Some(fingerprint)] };
                assert_eq!(*asked.lock().unwrap(), questions, "{name}");
                // Once in a session, not at every connection.
                let n = session.navigate(&tab, &format!("{url}again"), Duration::from_secs(20)).await.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(n.error.is_none(), "{name}: {n:?}");
                assert_eq!(*asked.lock().unwrap(), questions, "{name}");
                assert!(session.tabs().iter().any(|t| t.tab == tab && t.url == format!("{url}again")), "{name}: the page did not stay: {:?}", session.tabs());
            });
        });
    })
    .await
    .unwrap();
    let _ = ws.close().await;
}
