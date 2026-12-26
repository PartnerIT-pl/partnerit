//! WSS links of the whole core: a TCP connection handed to the core (as the front listener hands it, its ClientHello
//! unread) is served with the core's own authority, made at the start of a core whose WSS switch is set; a window
//! pairs over it with the code, pins the authority and links again with it; the pairing is an audit record with the
//! transport `wss`. A core whose WSS switch is off refuses a handed connection before TLS.

mod program;

use partnerit_core::config::Switches;
use partnerit_link::wss::{self, Target};
use partnerit_link::*;
use partnerit_services::rt;
use program::*;
use serde_json::json;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const LIMIT: Duration = Duration::from_secs(30);

fn hello(key: &WindowKeyPair) -> WindowHello<'_> {
    WindowHello { id: "window-test", key, resume: None, desktop: None }
}

fn target() -> Target {
    Target::new("jumphost.test", "operator")
}

/// A window's TCP connection whose core end is handed to the core, as the front listener does.
async fn handed_to(core: &Core) -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let window = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    // The front hands over a plain descriptor; the core makes it non-blocking itself.
    let std = accepted.into_std().unwrap();
    std.set_nonblocking(false).unwrap();
    core.program().wss().hand(std);
    window
}

#[test]
fn a_window_pairs_and_links_over_a_connection_handed_to_the_core() {
    let core = Core::start_switched(Switches { ssh: true, wss: true });
    let authority = core.program().wss().authority().expect("a core with the WSS switch set has its authority");
    assert!(core.data.join(wss::AUTHORITY_DIR).join("authority.pem").exists(), "made at the start, in the data directory");
    rt::block_on(async {
        let key = WindowKeyPair::generate().unwrap();
        let code = CodeFile::in_dir(&core.dir.path().join("s")).issue().unwrap();
        let (welcomed, end, _q) = wss::pair_over(handed_to(&core).await, &target(), &code, &hello(&key), LIMIT, Options::default()).await.expect("paired over WSS");
        assert!(welcomed.paired);
        assert_eq!(welcomed.transport, Transport::Wss);
        assert_eq!(welcomed.authority.as_deref(), Some(authority.as_slice()), "the window pins the core's authority");
        end.close();

        let (welcomed, window, _q) = wss::connect_over(handed_to(&core).await, &target(), &authority, &hello(&key), LIMIT, Options::default()).await.expect("linked over WSS");
        assert_eq!(welcomed.transport, Transport::Wss);
        let status = call(&window, "tools_status", json!(null)).await;
        assert_eq!(status["state"], "ready", "{status}");
        assert!(core.program().window_attached());
        window.close();
    });
    // The pairing is recorded with its transport.
    let authorized = std::fs::read_to_string(core.data.join(partnerit_core::authorized::FILE)).unwrap();
    assert!(authorized.contains("(paired over wss)"), "{authorized}");
    core.stop();
}

/// Connections of strangers that never finish their TLS leave a place for a source a link authenticated from.
#[test]
fn a_source_whose_link_authenticated_keeps_its_place() {
    let core = Core::start_switched(Switches { ssh: true, wss: true });
    let known = core.program().wss().known();
    let ours = "127.0.0.1".parse().unwrap();
    rt::block_on(async {
        let key = WindowKeyPair::generate().unwrap();
        let stranger = wss::connect_over(handed_to(&core).await, &target(), &core.program().wss().authority().unwrap(), &hello(&key), LIMIT, Options::default()).await;
        assert!(stranger.is_err() && !known.contains(ours), "a key the core does not know");
        let code = CodeFile::in_dir(&core.dir.path().join("s")).issue().unwrap();
        let (_, end, _q) = wss::pair_over(handed_to(&core).await, &target(), &code, &hello(&key), LIMIT, Options::default()).await.expect("paired over WSS");
        end.close();
        assert_eq!(known.all(), [ours]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut silent = Vec::new();
        for i in 0..40 {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(format!("127.0.2.{i}:0").parse().unwrap()).unwrap();
            silent.push(socket.connect(listener.local_addr().unwrap()).await.unwrap());
            core.program().wss().hand(listener.accept().await.unwrap().0.into_std().unwrap());
        }
        let authority = core.program().wss().authority().unwrap();
        let (_, end, _q) = wss::connect_over(handed_to(&core).await, &target(), &authority, &hello(&key), LIMIT, Options::default()).await.expect("linked although strangers hold every shared place");
        end.close();
    });
    core.stop();
}

#[test]
fn a_core_whose_wss_switch_is_off_refuses_a_handed_connection() {
    let core = Core::start_switched(Switches { ssh: true, wss: false });
    assert!(core.program().wss().authority().is_none());
    assert!(!core.data.join(wss::AUTHORITY_DIR).exists(), "no authority is made while WSS is off");
    rt::block_on(async {
        let key = WindowKeyPair::generate().unwrap();
        let code = CodeFile::in_dir(&core.dir.path().join("s")).issue().unwrap();
        let e = wss::pair_over(handed_to(&core).await, &target(), &code, &hello(&key), LIMIT, Options::default()).await.unwrap_err();
        // Closed before TLS: the window's TLS handshake ends without an answer.
        assert_eq!(e.code(), "link_lost", "{e}");
    });
    core.stop();
}

/// [`handed_to`] as the front does it: the core gets the connection once its ClientHello has arrived.
async fn handed_with_hello(core: &Core) -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let window = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let links = core.program().wss();
    tokio::spawn(async move {
        // One write on the loopback: the first bytes are the whole hello.
        stream.peek(&mut [0u8; 1]).await.unwrap();
        links.hand(stream.into_std().unwrap());
    });
    window
}

/// Connections of strangers at the window's own address that open TLS and the WebSocket and then say nothing hold every
/// handshake the address may have open; a paired window links all the same, and one that does not prove its key does not.
#[test]
fn a_paired_window_links_beside_silent_handshakes_from_its_own_address() {
    let core = Core::start_switched(Switches { ssh: true, wss: true });
    let authority = core.program().wss().authority().unwrap();
    rt::block_on(async {
        let key = WindowKeyPair::generate().unwrap();
        let code = CodeFile::in_dir(&core.dir.path().join("s")).issue().unwrap();
        let (_, end, _q) = wss::pair_over(handed_with_hello(&core).await, &target(), &code, &hello(&key), LIMIT, Options::default()).await.expect("paired over WSS");
        end.close();
        let mut silent = Vec::new();
        for _ in 0..8 {
            silent.push(wss::open(handed_with_hello(&core).await, &target(), wss::Trust::Pinned(&authority)).await.unwrap());
        }
        // The paired window without its early proof (as one before it): the address has no handshake left.
        let opened = wss::open(handed_with_hello(&core).await, &target(), wss::Trust::Pinned(&authority)).await.unwrap();
        let e = connect_stream(opened.stream, &hello(&key), Meant::Over(Transport::Wss), &opened.binding, LIMIT, Options::default()).await.unwrap_err();
        assert_eq!(e.code(), "too_many_attempts", "{e}");
        let e = wss::connect_over(handed_with_hello(&core).await, &target(), &authority, &hello(&WindowKeyPair::generate().unwrap()), LIMIT, Options::default()).await.unwrap_err();
        assert_eq!(e.code(), "too_many_attempts", "a key the core does not accept: {e}");
        let (_, end, _q) = wss::connect_over(handed_with_hello(&core).await, &target(), &authority, &hello(&key), LIMIT, Options::default()).await.expect("linked beside them");
        end.close();
        drop(silent);
    });
    core.stop();
}

/// The whole way: a flood of connections from the window's own address against the front listener, and the paired
/// window links through it.
#[cfg(target_os = "linux")]
#[test]
fn a_paired_window_links_through_a_front_flooded_from_its_own_address() {
    use partnerit_core::front::directory::{Directory, Served};
    use partnerit_core::front::{handoff, Config, Front, Starter};
    use std::sync::Arc;
    struct Only(u32);
    impl Directory for Only {
        fn served(&self, account: &str) -> Served {
            if account == "operator" { Served::Uid(self.0) } else { Served::Unknown }
        }
        fn serves_uid(&self, uid: u32) -> bool {
            uid == self.0
        }
        fn may_log_in(&self, _: &str) -> std::io::Result<bool> {
            Ok(true)
        }
    }
    impl Starter for Only {
        fn start(&self, _: &str) -> std::io::Result<()> {
            Ok(())
        }
    }
    let core = Core::start_switched(Switches { ssh: true, wss: true });
    let authority = core.program().wss().authority().unwrap();
    rt::block_on(async {
        // SAFETY: no preconditions.
        let me = unsafe { libc::geteuid() };
        let socket = core.dir.path().join("handoff.sock");
        let front = Front::bind(Config::new("127.0.0.1:0".parse().unwrap(), socket.clone()), Arc::new(Only(me)), Arc::new(Only(me))).await.unwrap();
        let addr = front.local_addr().unwrap();
        let front = tokio::spawn(front.run());
        let links = core.program().wss();
        let linked = tokio::spawn(handoff::serve_handed(socket, Duration::from_millis(50), links.known(), move |s| links.hand(s)));
        let key = WindowKeyPair::generate().unwrap();
        let code = CodeFile::in_dir(&core.dir.path().join("s")).issue().unwrap();
        let (_, end, _q) = wss::pair_over(TcpStream::connect(addr).await.unwrap(), &target(), &code, &hello(&key), LIMIT, Options::default()).await.expect("paired through the front");
        end.close();

        let flood = tokio::spawn(async move {
            let mut held = std::collections::VecDeque::new();
            loop {
                if let Ok(s) = TcpStream::connect(addr).await {
                    held.push_back(s);
                }
                if held.len() > 200 {
                    held.pop_front();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        // A window without a proof gets in only when it comes upon a place the flood has just let go of.
        let refused = async {
            while wss::open(TcpStream::connect(addr).await.unwrap(), &target(), wss::Trust::Pinned(&authority)).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), refused).await.expect("the flood takes every place of the address");
        for _ in 0..3 {
            let (_, end, _q) = wss::connect_over(TcpStream::connect(addr).await.unwrap(), &target(), &authority, &hello(&key), LIMIT, Options::default()).await.expect("linked through the flood");
            end.close();
        }
        flood.abort();
        front.abort();
        linked.abort();
    });
    core.stop();
}
