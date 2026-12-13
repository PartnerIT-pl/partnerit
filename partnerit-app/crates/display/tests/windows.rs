//! The Windows capture source in the account's interactive session: run on a Windows machine from a process of a
//! connected session (the win11 VM's RDP session). The picture comes through the owner-only pipe to the core's own VNC
//! client, the person's display session shares the one desktop with one conversation's and a second conversation is
//! refused, the pipe cannot be opened by its network path, and the server stops with its last display.
#![cfg(windows)]

use partnerit_display::{Endpoint, RfbSource, SourceState, StartError, StartRequest, WindowsSource};
use partnerit_vnc::{CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource};
use std::path::Path;
use std::time::Duration;

struct NoCredentials;

impl CredentialSource<CredentialRequest, CredentialAnswer> for NoCredentials {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        Box::pin(async { CredentialAnswer::Cancel })
    }
}

fn request<'a>(dir: &'a Path, person: bool) -> StartRequest<'a> {
    StartRequest { dir, name: "PartnerIT test", width: 1280, height: 800, person }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desktop_comes_through_the_pipe_and_is_shared_by_the_person_and_one_conversation() {
    let source = WindowsSource::new();
    if let Err(e) = source.check() {
        println!("SKIP: {e}");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let person = source.start(&request(&root.path().join("display-person"), true)).expect("the person's display");
    let first = source.start(&request(&root.path().join("display-conv0001"), false)).expect("a conversation's display");
    let second = source.start(&request(&root.path().join("display-conv0002"), false)).err().expect("a second conversation is refused");
    assert_eq!(second, StartError::Held { by: "display-conv0001".into() });
    assert_eq!(second.code(), "display_desktop_held");
    println!("label={} state={:?}", first.label(), first.state());
    assert_eq!(first.state(), SourceState::Active, "the test runs in a connected, unlocked session");
    assert!(first.child_env().is_empty());
    assert!(first.resize(800, 600).is_err());

    let Endpoint::Pipe(pipe) = first.endpoint();
    assert_eq!(person.endpoint(), first.endpoint(), "one server for the one desktop");
    println!("pipe={pipe}");
    assert!(pipe.starts_with(r"\\.\pipe\partnerit-core-display."));
    // The network path of the same pipe is refused (PIPE_REJECT_REMOTE_CLIENTS), also from this computer.
    let remote = pipe.replacen(r"\\.\", r"\\localhost\", 1);
    let refused = std::fs::OpenOptions::new().read(true).write(true).open(&remote);
    println!("remote path {remote}: {:?}", refused.as_ref().err());
    assert!(refused.is_err(), "the pipe refuses its network path");

    let stream = partnerit_display::connect_pipe(&pipe).await.expect("the core's end of the pipe");
    let target = partnerit_vnc::Target::new("localhost", partnerit_vnc::DEFAULT_PORT).unwrap();
    let vnc = partnerit_vnc::connect_stream(stream, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials).await.expect("RFB over the pipe");
    let (w, h) = vnc.wait_ready(Duration::from_secs(10)).await.expect("the first picture");
    println!("desktop {w}x{h}");
    assert!(w >= 640 && h >= 480);
    let t = std::time::Instant::now();
    let lit = loop {
        let f = vnc.frame();
        let lit = f.rgba.chunks_exact(4).filter(|p| p[0] > 16 || p[1] > 16 || p[2] > 16).count();
        if lit > 1000 || t.elapsed() > Duration::from_secs(10) {
            break lit;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    println!("pixels that are not black: {lit}");
    assert!(lit > 1000, "the picture shows the desktop, not black");

    // The conversation's display ends; another conversation may take the desktop, and the server goes on for the person.
    first.stop();
    let other = source.start(&request(&root.path().join("display-conv0002"), false)).expect("the desktop is free again");
    assert!(person.alive() && other.alive());
    other.stop();
    person.stop();
    assert!(!person.alive());
    let ended = tokio::time::timeout(Duration::from_secs(10), vnc.wait_ended()).await.expect("the client ends with the server");
    println!("client ended: {}", ended.message());
}
