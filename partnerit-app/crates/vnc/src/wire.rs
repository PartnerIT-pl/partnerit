//! The stream `vnc-rs` talks over: the TCP connection, wrapped so that this library can (a) give back the protocol
//! version string it has already read, (b) see the start of the handshake and name the server's security types when
//! `vnc-rs` cannot (it skips types it does not know, and reports "not implemented" as a bare text), and (c) count the
//! bytes written, so a disconnect can wait until the key releases it queued have left.
//!
//! Only the first bytes of each direction are kept (the handshake); nothing after the security result is stored. The
//! password never passes through here in clear: VNC authentication sends a DES-encrypted challenge response (and only
//! the first 8 bytes of the password make the key), Apple Remote Desktop an AES-encrypted block.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The byte stream to the server: a TCP connection, or a Unix stream (the local end of an SSH tunnel, job-rrg.3).
pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> Stream for T {}

/// How much of the server's start is kept: the version, a security list of up to 255 types, a refusal reason.
const READ_KEEP: usize = 12 + 1 + 255 + 4 + 200;
/// The version string and the chosen security type.
const WRITE_KEEP: usize = 13;

#[derive(Debug, Default)]
pub(crate) struct Wire {
    read: Mutex<Vec<u8>>,
    write: Mutex<Vec<u8>>,
    written: AtomicU64,
}

/// What the server said about security at the start of the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SecurityTranscript {
    /// The security types on offer (RFB 3.7 and later), or the single type the server chose (3.3). Empty when the
    /// server refused.
    pub offered: Vec<u8>,
    /// The server's reason when it refused before authentication.
    pub refusal: Option<String>,
    /// The type the client selected (3.7 and later), or the server's choice (3.3).
    pub chosen: Option<u8>,
    /// The negotiated version, as `(major, minor)` of the string the client wrote.
    pub version: Option<(u8, u8)>,
}

impl Wire {
    pub(crate) fn written(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }

    fn lock<'a>(m: &'a Mutex<Vec<u8>>) -> std::sync::MutexGuard<'a, Vec<u8>> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn transcript(&self) -> SecurityTranscript {
        let read = Self::lock(&self.read).clone();
        let write = Self::lock(&self.write).clone();
        let mut t = SecurityTranscript::default();
        let version = write.get(..12).and_then(parse_version);
        t.version = version;
        let reason = |at: usize| -> Option<String> {
            let len = u32::from_be_bytes(read.get(at..at + 4)?.try_into().ok()?) as usize;
            let bytes = read.get(at + 4..)?;
            Some(String::from_utf8_lossy(&bytes[..len.min(bytes.len())]).into_owned())
        };
        match version {
            Some((3, 3)) => {
                if let Some(b) = read.get(12..16) {
                    let kind = u32::from_be_bytes(b.try_into().unwrap_or_default());
                    if kind == 0 {
                        t.refusal = reason(16);
                    } else if let Ok(k) = u8::try_from(kind) {
                        t.offered = vec![k];
                        t.chosen = Some(k);
                    }
                }
            }
            Some(_) => {
                if let Some(&n) = read.get(12) {
                    if n == 0 {
                        t.refusal = reason(13);
                    } else {
                        t.offered = read.get(13..13 + usize::from(n)).map(<[u8]>::to_vec).unwrap_or_default();
                    }
                }
                t.chosen = write.get(12).copied();
            }
            None => {}
        }
        t
    }
}

/// `RFB 003.008\n` as `(3, 8)`; the Apple `003.889` is reported as `(3, 8)` too (it speaks the 3.8 handshake).
pub(crate) fn parse_version(b: &[u8]) -> Option<(u8, u8)> {
    let s = std::str::from_utf8(b).ok()?;
    let rest = s.strip_prefix("RFB ")?.strip_suffix('\n')?;
    let (maj, min) = rest.split_once('.')?;
    if maj.len() != 3 || min.len() != 3 || !maj.bytes().chain(min.bytes()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (maj, min): (u16, u16) = (maj.parse().ok()?, min.parse().ok()?);
    let maj = u8::try_from(maj).ok()?;
    Some((maj, if maj == 3 && min > 8 { 8 } else { u8::try_from(min).ok()? }))
}

pub(crate) struct Tap {
    inner: Box<dyn Stream>,
    prefix: Vec<u8>,
    pos: usize,
    wire: Arc<Wire>,
}

impl Tap {
    /// `prefix` is what the server already sent (read by the caller); `vnc-rs` reads it again first.
    pub(crate) fn new(inner: Box<dyn Stream>, prefix: Vec<u8>) -> (Tap, Arc<Wire>) {
        let wire = Arc::new(Wire::default());
        Wire::lock(&wire.read).extend_from_slice(&prefix);
        (Tap { inner, prefix, pos: 0, wire: Arc::clone(&wire) }, wire)
    }
}

impl AsyncRead for Tap {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let mut keep = Wire::lock(&this.wire.read);
            if keep.len() < READ_KEEP {
                let new = &buf.filled()[before..];
                let room = READ_KEEP - keep.len();
                keep.extend_from_slice(&new[..new.len().min(room)]);
            }
        }
        r
    }
}

impl AsyncWrite for Tap {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let r = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            this.wire.written.fetch_add(*n as u64, Ordering::SeqCst);
            let mut keep = Wire::lock(&this.wire.write);
            if keep.len() < WRITE_KEEP {
                let room = WRITE_KEEP - keep.len();
                keep.extend_from_slice(&data[..(*n).min(room)]);
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version(b"RFB 003.008\n"), Some((3, 8)));
        assert_eq!(parse_version(b"RFB 003.889\n"), Some((3, 8)));
        assert_eq!(parse_version(b"RFB 003.003\n"), Some((3, 3)));
        assert_eq!(parse_version(b"RFB 004.001\n"), Some((4, 1)));
        assert_eq!(parse_version(b"SSH-2.0-Ope"), None);
        assert_eq!(parse_version(b"RFB 03.008\n\n"), None);
    }

    fn wire_with(read: &[u8], write: &[u8]) -> Wire {
        let w = Wire::default();
        w.read.lock().unwrap().extend_from_slice(read);
        w.write.lock().unwrap().extend_from_slice(write);
        w
    }

    #[test]
    fn transcript_of_a_security_list_and_a_refusal() {
        let mut read = b"RFB 003.008\n".to_vec();
        read.extend_from_slice(&[2, 19, 18]);
        let t = wire_with(&read, b"RFB 003.008\n").transcript();
        assert_eq!(t.offered, vec![19, 18]);
        assert_eq!(t.chosen, None);

        let mut read = b"RFB 003.008\n".to_vec();
        read.push(0);
        read.extend_from_slice(&5u32.to_be_bytes());
        read.extend_from_slice(b"Too many");
        let t = wire_with(&read, b"RFB 003.008\n").transcript();
        assert!(t.offered.is_empty());
        assert_eq!(t.refusal.as_deref(), Some("Too m"));

        let mut read = b"RFB 003.003\n".to_vec();
        read.extend_from_slice(&2u32.to_be_bytes());
        let t = wire_with(&read, b"RFB 003.003\n").transcript();
        assert_eq!((t.offered, t.chosen), (vec![2], Some(2)));

        let mut w = b"RFB 003.008\n".to_vec();
        w.push(2);
        assert_eq!(wire_with(b"RFB 003.008\n\x01\x02", &w).transcript().chosen, Some(2));
    }
}
