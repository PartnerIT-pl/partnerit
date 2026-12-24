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
