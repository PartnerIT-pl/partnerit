//! The capture source's RFB server read by the core's own VNC client (`partnerit-vnc`), over an in-memory stream in
//! place of the Windows named pipe: pictures, a size change, pointer and keys, and the clipboard both ways.

use partnerit_display::rfb::{serve, Desk, Hub};
use partnerit_vnc::{CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, MouseButton};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Recorded {
    keys: Vec<(u32, bool)>,
    pointer: Vec<(u8, u16, u16, u32, u32)>,
    clipboard: Vec<String>,
}

#[derive(Default)]
struct FakeDesk(Mutex<Recorded>);

impl Desk for FakeDesk {
    fn key(&self, keysym: u32, down: bool) {
        self.0.lock().unwrap().keys.push((keysym, down));
    }
    fn pointer(&self, mask: u8, x: u16, y: u16, width: u32, height: u32) {
        self.0.lock().unwrap().pointer.push((mask, x, y, width, height));
    }
    fn set_clipboard(&self, text: &str) {
        self.0.lock().unwrap().clipboard.push(text.to_string());
    }
}

struct NoCredentials;

impl CredentialSource<CredentialRequest, CredentialAnswer> for NoCredentials {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        Box::pin(async { CredentialAnswer::Cancel })
    }
}

fn solid(w: u32, h: u32, bgra: [u8; 4]) -> Vec<u8> {
    bgra.iter().copied().cycle().take((w * h * 4) as usize).collect()
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(10), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cores_vnc_client_sees_the_pictures_and_operates_the_desk() {
    let hub = Hub::new("PartnerIT test desktop", 64, 48);
    hub.publish(64, 48, solid(64, 48, [0, 0, 255, 0]));
    let desk = Arc::new(FakeDesk::default());
    let (client_end, server_end) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(serve(server_end, hub.clone(), desk.clone() as Arc<dyn Desk>));

    let target = partnerit_vnc::Target::new("localhost", partnerit_vnc::DEFAULT_PORT).unwrap();
    let vnc = partnerit_vnc::connect_stream(client_end, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials).await.expect("connects");
    assert_eq!(vnc.size(), (64, 48));
    // Red in the capture's order (blue, green, red) is red in the client's RGBA picture.
    let red = |f: &partnerit_vnc::Frame, x: usize, y: usize| {
        let i = (y * usize::from(f.width) + x) * 4;
        f.rgba[i..i + 3] == [255, 0, 0]
    };
    until("the first picture", || red(&vnc.frame(), 10, 10)).await;

    // A change in one corner arrives as an update.
    let mut next = solid(64, 48, [0, 0, 255, 0]);
    for y in 40..48 {
        for x in 56..64 {
            let i = ((y * 64 + x) * 4) as usize;
            next[i..i + 4].copy_from_slice(&[255, 0, 0, 0]);
        }
    }
    hub.publish(64, 48, next);
    until("the changed corner", || {
        let f = vnc.frame();
        let i = (47 * 64 + 63) * 4;
        f.rgba[i..i + 3] == [0, 0, 255] && red(&f, 0, 0)
    })
    .await;

    // A new desktop size (a reconnect at another size) reaches the client as DesktopSize.
    hub.publish(80, 60, solid(80, 60, [0, 255, 0, 0]));
    until("the new size", || vnc.size() == (80, 60)).await;
    until("the picture at the new size", || {
        let f = vnc.frame();
        f.rgba[0..3] == [0, 255, 0]
    })
    .await;

    // Pointer and keys go to the desk, with the picture's size for the pointer.
    vnc.click(MouseButton::Left, 30, 20).await.unwrap();
    vnc.type_text("a").await.unwrap();
    until("the input", || {
        let r = desk.0.lock().unwrap();
        r.pointer.iter().any(|p| p.0 & 1 == 1) && r.keys.contains(&(u32::from(b'a'), true)) && r.keys.contains(&(u32::from(b'a'), false))
    })
    .await;
    {
        let r = desk.0.lock().unwrap();
        let down = r.pointer.iter().find(|p| p.0 & 1 == 1).unwrap();
        assert_eq!((down.1, down.2, down.3, down.4), (30, 20, 80, 60));
        assert_eq!(r.pointer.last().unwrap().0 & 1, 0, "the button is released");
    }

    // The clipboard both ways.
    vnc.set_clipboard_text("from the window 123").await.unwrap();
    until("the client's text on the desk", || desk.0.lock().unwrap().clipboard.iter().any(|t| t == "from the window 123")).await;
    assert!(hub.clipboard_changed("z pulpitu: zażółć 456".into()));
    let got = vnc.wait_clipboard(0, Duration::from_secs(10)).await.expect("the desktop's text");
    assert_eq!(got.text, "z pulpitu: zażółć 456");

    vnc.disconnect().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), server).await.expect("the server ends with its client");
    let _ = ended.unwrap();
}
