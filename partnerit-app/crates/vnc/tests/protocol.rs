//! Failure reasons against scripted servers on a loopback socket (no container): what the library says when the
//! server is not what it expects.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use partnerit_vnc::{
    connect, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialKind, CredentialRequest,
    CredentialSource, Credentials, EndReason, Secret, Target,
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

/// The handshake of a server without a password up to its ServerInit, with a desktop of `width` x `height`.
async fn announce(s: &mut TcpStream, width: u16, height: u16) {
    version_exchange(s, b"RFB 003.008\n").await;
    s.write_all(&[1, 1]).await.unwrap(); // one security type: None
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    s.write_all(&0u32.to_be_bytes()).await.unwrap(); // SecurityResult: OK
    s.read_exact(&mut b).await.unwrap(); // ClientInit
    let mut init = Vec::new();
    init.extend_from_slice(&width.to_be_bytes());
    init.extend_from_slice(&height.to_be_bytes());
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"fake");
    s.write_all(&init).await.unwrap();
}

/// Reads (and ignores) what the client sends until it closes.
async fn drain(mut s: TcpStream) {
    let mut b = [0u8; 4096];
    while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
}

#[tokio::test]
async fn a_desktop_beyond_the_bound_ends_the_connect_with_its_reason() {
    for (w, h) in [(u16::MAX, u16::MAX), (8193, 100), (0, 600)] {
        let target = server(move |mut s| async move {
            announce(&mut s, w, h).await;
            drain(s).await;
        })
        .await;
        let e = connect(&target, &opts(), &Script::new(None)).await.unwrap_err();
        assert!(matches!(&e, ConnectError::Protocol(m) if m.contains("desktop size") && m.contains("8192x8192")), "{e}");
    }
}

/// A resize beyond the bound ends a running session, the picture stays what it was, and nothing is allocated for the new
/// size.
#[tokio::test]
async fn a_resize_beyond_the_bound_ends_the_session() {
    let target = server(|mut s| async move {
        announce(&mut s, 64, 48).await;
        // FramebufferUpdate, one rectangle: DesktopSize (-223) to 65535 x 65535.
        let mut m = vec![0u8, 0, 0, 1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        m.extend_from_slice(&(-223i32).to_be_bytes());
        s.write_all(&m).await.unwrap();
        drain(s).await;
    })
    .await;
    let session = connect(&target, &opts(), &Script::new(None)).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), session.wait_ended()).await.expect("the session went on");
    assert!(matches!(end, EndReason::Failed(_) | EndReason::Protocol(_)), "{end}");
    assert_eq!(session.size(), (64, 48));
}

/// The header of an update with one rectangle.
fn update(x: u16, y: u16, w: u16, h: u16, encoding: i32) -> Vec<u8> {
    let mut m = vec![0u8, 0, 0, 1];
    for v in [x, y, w, h] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m.extend_from_slice(&encoding.to_be_bytes());
    m
}

async fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what} did not come");
}

/// A 5K screen, two 4K screens side by side and the largest desktop open; an update of the whole desktop, a small one in its
/// last corner and a move of nearly all of it are painted at their places. (Colours go over the wire as the client asked:
/// red, green, blue, unused; Tight's one colour is red, green, blue.)
#[tokio::test]
async fn desktops_above_4k_open_and_are_painted_to_their_last_pixel() {
    for (w, h) in [(5120u16, 2880u16), (7680, 2160), (8192, 8192)] {
        let target = server(move |mut s| async move {
            announce(&mut s, w, h).await;
            let mut m = update(0, 0, w, h, 7); // Tight, one colour
            m.extend_from_slice(&[0x80, 10, 20, 30]);
            m.extend(update(w - 1, h - 1, 1, 1, 0)); // Raw
            m.extend_from_slice(&[1, 2, 3, 0]);
            m.extend(update(0, 0, w - 1, h - 1, 1)); // CopyRect, from 1,1
            m.extend_from_slice(&[0, 1, 0, 1]);
            s.write_all(&m).await.unwrap();
            // A raw rectangle of several bands: three rows more than one band holds.
            let rows = (1024 * 1024 / usize::from(w)) as u16 + 3;
            let mut m = update(0, 0, w, rows, 0);
            for y in 0..rows {
                m.extend([(y % 251) as u8, 7, 7, 0].repeat(usize::from(w)));
            }
            s.write_all(&m).await.unwrap();
            drain(s).await;
        })
        .await;
        let session = connect(&target, &opts(), &Script::new(None)).await.unwrap();
        assert_eq!(session.size(), (w, h));
        let rows = 1024 * 1024 / usize::from(w) + 3;
        let last = [((rows - 1) % 251) as u8, 7, 7, 255];
        let stream = &mut session.damage();
        // The damage names every change; read a whole frame only when the last band may be there.
        let mut done = false;
        while !done {
            let u = tokio::time::timeout(Duration::from_secs(60), stream.next()).await.expect("no more updates").expect("the session ended");
            done = u.regions.iter().any(|r| {
                let (x, y) = (usize::from(r.x), usize::from(r.y));
                x == 0 && y < rows && y + usize::from(r.height) >= rows && r.rgba[(rows - 1 - y) * usize::from(r.width) * 4..][..4] == last
            });
        }
        let f = session.frame();
        let at = |x: usize, y: usize| <[u8; 4]>::try_from(&f.rgba[(y * usize::from(w) + x) * 4..][..4]).unwrap();
        let (r, b) = (usize::from(w) - 1, usize::from(h) - 1);
        assert_eq!(at(r, 0), [0, 7, 7, 255], "{w}x{h}: the first raw row");
        assert_eq!(at(r, rows - 1), last, "the last raw row, in the second band");
        assert_eq!(at(3, rows), [10, 20, 30, 255], "the one colour below it");
        assert_eq!(at(r - 1, b - 1), [1, 2, 3, 255], "the corner moved up and left");
        assert_eq!(at(r, b), [1, 2, 3, 255], "and stayed where it was");
        session.disconnect().await;
    }
    wait_for("the end of every session", || partnerit_vnc::live_session_tasks() == 0).await;
}
