//! A whole VNC session with a server that is not trusted: handshake, pictures in every encoding, cursor, clipboard, resize.
//!
//! - The session ends when the server's bytes end; nothing hangs.
//! - The picture always has the size the session names, and every damaged rectangle lies inside it.
//! - The password never goes to the server in clear.
//!
//! The first byte chooses between a handshake that is made here (the rest are the server's messages) and a server whose
//! every byte comes from the input. No network: the stream is in memory, and the clock stands still.
#![no_main]

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::Input;
use partnerit_vnc::{connect_stream, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials, Secret, Target};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A visibly fake password.
const PASSWORD: &str = "fake-pw-for-fuzzing";
const CLIPBOARD: usize = 4096;

struct Server {
    bytes: Vec<u8>,
    at: usize,
    chunk: usize,
    got: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Server {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let n = (self.bytes.len() - self.at).min(buf.remaining()).min(self.chunk);
        buf.put_slice(&self.bytes[self.at..self.at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Server {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.got.lock().unwrap().extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Person;

impl CredentialSource<CredentialRequest, CredentialAnswer> for Person {
    fn credentials(&self, _: CredentialRequest) -> CredentialFuture {
        Box::pin(async { CredentialAnswer::Provided(Credentials { username: Some("fake-user".into()), password: Secret::new(PASSWORD) }) })
    }
}

/// The server's side of a handshake without a password, for a small desktop.
fn handshake(width: u8, height: u8) -> Vec<u8> {
    let mut b = b"RFB 003.008\n".to_vec();
    b.extend([1, 1]); // one security type: none
    b.extend([0, 0, 0, 0]); // accepted
    b.extend([0, width.max(1), 0, height.max(1)]);
    b.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    b.extend([0, 0, 0, 4]);
    b.extend(b"fuzz");
    b
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mode = input.byte();
    let chunk = 1 + usize::from(input.byte()) * 16;
    let mut bytes = if mode & 1 == 0 { handshake(input.byte(), input.byte()) } else { Vec::new() };
    bytes.extend_from_slice(input.0);

    let got = Arc::new(Mutex::new(Vec::new()));
    let server = Server { bytes, at: 0, chunk, got: Arc::clone(&got) };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    runtime.block_on(async {
        let options = ConnectOptions { clipboard_limit: CLIPBOARD, ..ConnectOptions::default() };
        let target = Target::new("127.0.0.1", 5900).unwrap();
        let Ok(session) = connect_stream(server, &target, &options, &Person).await else { return };
        let mut damage = session.damage();
        tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(update) = damage.next().await {
                for r in update.regions {
                    assert!(u32::from(r.x) + u32::from(r.width) <= u32::from(update.width));
                    assert!(u32::from(r.y) + u32::from(r.height) <= u32::from(update.height));
                    assert_eq!(r.rgba.len(), usize::from(r.width) * usize::from(r.height) * 4);
                }
            }
            session.wait_ended().await;
        })
        .await
        .expect("the session goes on after the server's last byte");
        let frame = session.frame();
        assert_eq!((frame.width, frame.height), session.size());
        assert_eq!(frame.rgba.len(), usize::from(frame.width) * usize::from(frame.height) * 4);
        if let Ok(Some(text)) = session.clipboard_text() {
            assert!(text.text.len() <= CLIPBOARD, "a clipboard text above the limit");
        }
    });
    assert!(!got.lock().unwrap().windows(8).any(|w| w == &PASSWORD.as_bytes()[..8]), "the password in clear");
});
