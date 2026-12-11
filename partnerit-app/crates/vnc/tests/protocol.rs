//! Failure reasons against scripted servers on a loopback socket (no container): what the library says when the
//! server is not what it expects.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use partnerit_vnc::{
    connect, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialKind, CredentialRequest,
    CredentialSource, Credentials, Secret, Target,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A visibly fake password.
const FAKE: &str = "fake-pw-for-scripts";

struct Script {
    answer: Mutex<Option<&'static str>>,
    kinds: Mutex<Vec<CredentialKind>>,
    asked: AtomicUsize,
}

impl Script {
    fn new(answer: Option<&'static str>) -> Script {
        Script { answer: Mutex::new(answer), kinds: Mutex::new(Vec::new()), asked: AtomicUsize::new(0) }
    }
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for Script {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.kinds.lock().unwrap().push(request.kind);
        let answer = match *self.answer.lock().unwrap() {
            Some(p) => CredentialAnswer::Provided(Credentials { username: Some("fake-user".into()), password: Secret::new(p) }),
            None => CredentialAnswer::Cancel,
        };
        Box::pin(async move { answer })
    }
}

/// Listens on a loopback port; `serve` plays the server for the one connection.
async fn server<F, Fut>(serve: F) -> Target
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        serve(s).await;
    });
    Target::new("127.0.0.1", port).unwrap()
}

async fn version_exchange(s: &mut TcpStream, banner: &[u8; 12]) {
    s.write_all(banner).await.unwrap();
    let mut v = [0u8; 12];
    s.read_exact(&mut v).await.unwrap();
}

fn opts() -> ConnectOptions {
    ConnectOptions { banner_timeout: Duration::from_secs(2), handshake_timeout: Duration::from_secs(5), ..ConnectOptions::default() }
}

#[tokio::test]
async fn a_non_loopback_address_is_refused_before_any_traffic() {
    // A listener on a loopback port proves nothing about other addresses, so the proof is the speed and the reason:
    // an address that would need a network round trip (or hang) returns at once, and a name is not even looked up.
    let creds = Script::new(Some(FAKE));
    for host in ["192.0.2.1", "10.255.255.1", "localhost", "vnc.example.invalid", "fe80::1"] {
        let target = Target::new(host, 5900).unwrap();
        let t = std::time::Instant::now();
        let err = connect(&target, &opts(), &creds).await.expect_err(host);
        assert_eq!(err, ConnectError::UnencryptedRefused { host: host.into() }, "{host}");
        assert!(t.elapsed() < Duration::from_millis(200), "{host}: {:?}", t.elapsed());
    }
    assert_eq!(creds.asked.load(Ordering::SeqCst), 0);
    // Set explicitly, the same kind of address is tried (here: refused by the network, not by the library).
    let o = ConnectOptions { allow_unencrypted: true, connect_timeout: Duration::from_millis(300), ..opts() };
    let err = connect(&Target::new("192.0.2.1", 5900).unwrap(), &o, &creds).await.expect_err("nothing there");
    assert!(!matches!(err, ConnectError::UnencryptedRefused { .. }), "{err}");
}

#[tokio::test]
async fn nothing_listening_is_refused() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let err = connect(&Target::new("127.0.0.1", port).unwrap(), &opts(), &Script::new(None)).await.expect_err("closed port");
    assert_eq!(err, ConnectError::Refused);
}

#[tokio::test]
async fn not_an_rfb_server() {
    let t = server(|mut s| async move {
        s.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    assert_eq!(connect(&t, &opts(), &Script::new(None)).await.expect_err("ssh"), ConnectError::NotRfb);
}

#[tokio::test]
async fn a_silent_server_times_out_in_the_banner_stage() {
    let t = server(|s| async move {
        let _keep = s;
        tokio::time::sleep(Duration::from_secs(3)).await
    }).await;
    let o = ConnectOptions { banner_timeout: Duration::from_millis(300), ..opts() };
    let err = connect(&t, &o, &Script::new(None)).await.expect_err("silent");
    assert!(matches!(err, ConnectError::TimedOut { stage: partnerit_vnc::Stage::Banner, .. }), "{err}");
}

#[tokio::test]
async fn another_major_version() {
    let t = server(|mut s| async move {
        s.write_all(b"RFB 004.001\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    assert!(matches!(connect(&t, &opts(), &Script::new(None)).await, Err(ConnectError::UnsupportedVersion(_))));
}

#[tokio::test]
async fn vencrypt_only_names_what_was_offered() {
    let t = server(|mut s| async move {
        version_exchange(&mut s, b"RFB 003.008\n").await;
        s.write_all(&[2, 19, 18]).await.unwrap(); // VeNCrypt, TLS
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    let creds = Script::new(Some(FAKE));
    let err = connect(&t, &opts(), &creds).await.expect_err("vencrypt");
    assert_eq!(err, ConnectError::NoSupportedSecurity { offered: vec![19, 18] });
    assert!(err.message().contains("VeNCrypt") && err.message().contains("TLS"), "{err}");
    assert_eq!(creds.asked.load(Ordering::SeqCst), 0, "no password for a server that cannot be authenticated to");
}

#[tokio::test]
async fn only_types_the_library_does_not_know() {
    let t = server(|mut s| async move {
        version_exchange(&mut s, b"RFB 003.008\n").await;
        s.write_all(&[1, 250]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    let err = connect(&t, &opts(), &Script::new(None)).await.expect_err("unknown");
    assert_eq!(err, ConnectError::NoSupportedSecurity { offered: vec![250] });
}

#[tokio::test]
async fn too_many_attempts_carries_the_servers_text() {
    let t = server(|mut s| async move {
        version_exchange(&mut s, b"RFB 003.008\n").await;
        let reason = b"Too many authentication failures";
        s.write_all(&[0]).await.unwrap();
        s.write_all(&(reason.len() as u32).to_be_bytes()).await.unwrap();
        s.write_all(reason).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    let err = connect(&t, &opts(), &Script::new(None)).await.expect_err("blacklisted");
    assert_eq!(err, ConnectError::TooManyAttempts("Too many authentication failures".into()));
}

/// An Apple Remote Desktop server (version string 003.889) is asked for an account before the handshake; here it
/// offers only VNC authentication and refuses the password with a reason.
#[tokio::test]
async fn an_apple_server_asks_for_an_account_and_a_refusal_is_authentication_failed() {
    let t = server(|mut s| async move {
        version_exchange(&mut s, b"RFB 003.889\n").await;
        s.write_all(&[1, 2]).await.unwrap();
        let mut chosen = [0u8; 1];
        s.read_exact(&mut chosen).await.unwrap();
        assert_eq!(chosen[0], 2);
        s.write_all(&[7u8; 16]).await.unwrap();
        let mut response = [0u8; 16];
        s.read_exact(&mut response).await.unwrap();
        s.write_all(&1u32.to_be_bytes()).await.unwrap();
        let reason = b"Authentication failed";
        s.write_all(&(reason.len() as u32).to_be_bytes()).await.unwrap();
        s.write_all(reason).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    let creds = Arc::new(Script::new(Some(FAKE)));
    let err = connect(&t, &opts(), creds.as_ref()).await.expect_err("refused");
    assert_eq!(err, ConnectError::AuthenticationFailed { reason: Some("Authentication failed".into()) });
    assert_eq!(*creds.kinds.lock().unwrap(), vec![CredentialKind::AppleAccount], "asked once, as an Apple account");
}

#[tokio::test]
async fn a_cancelled_prompt_ends_the_attempt() {
    let t = server(|mut s| async move {
        version_exchange(&mut s, b"RFB 003.008\n").await;
        s.write_all(&[1, 2]).await.unwrap();
        let mut chosen = [0u8; 1];
        let _ = s.read_exact(&mut chosen).await;
        s.write_all(&[7u8; 16]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    })
    .await;
    let creds = Script::new(None);
    let err = connect(&t, &opts(), &creds).await.expect_err("cancel");
    assert_eq!(err, ConnectError::Cancelled);
    assert_eq!(*creds.kinds.lock().unwrap(), vec![CredentialKind::Password]);
}

/// job-rrg.3: the local end of an SSH tunnel is a Unix stream socket. The handshake runs over it, the target only names
/// the server (a name such as `localhost`, which a TCP connection would refuse as not loopback), and a missing socket
/// is refused like a closed port.
#[cfg(unix)]
#[tokio::test]
async fn a_unix_socket_carries_the_handshake_and_the_target_only_names_the_server() {
    let dir = std::env::temp_dir().join(format!("partnerit-vnc-unix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("tunnel.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"RFB 003.008\n").await.unwrap();
        let mut v = [0u8; 12];
        s.read_exact(&mut v).await.unwrap();
        s.write_all(&[1, 2]).await.unwrap();
        let mut chosen = [0u8; 1];
        s.read_exact(&mut chosen).await.unwrap();
        s.write_all(&[7u8; 16]).await.unwrap();
        let mut response = [0u8; 16];
        s.read_exact(&mut response).await.unwrap();
        s.write_all(&1u32.to_be_bytes()).await.unwrap();
        let reason = b"Authentication failed";
        s.write_all(&(reason.len() as u32).to_be_bytes()).await.unwrap();
        s.write_all(reason).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let named = Target::new("localhost", 5901).unwrap();
    let creds = Script::new(Some(FAKE));
    let err = partnerit_vnc::connect_unix(&path, &named, &opts(), &creds).await.expect_err("refused password");
    assert_eq!(err, ConnectError::AuthenticationFailed { reason: Some("Authentication failed".into()) });
    assert_eq!(*creds.kinds.lock().unwrap(), vec![CredentialKind::Password], "the password was asked over the socket");

    let err = partnerit_vnc::connect_unix(&dir.join("missing.sock"), &named, &opts(), &creds).await.expect_err("no socket");
    assert_eq!(err, ConnectError::Refused);
    std::fs::remove_dir_all(&dir).unwrap();
}
