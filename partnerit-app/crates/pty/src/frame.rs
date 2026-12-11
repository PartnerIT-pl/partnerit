//! Frames of the framed mode: `[u32 channel LE][u8 kind][u32 length LE][payload]`.
//!
//! Channel 0 carries JSON-RPC calls and replies. Every other channel is a stream opened by a call (an attach or an
//! events subscription). See `PROTOCOL.md` for what each kind means in each direction.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HEADER_LEN: usize = 9;
/// Largest payload accepted from a client. Calls and typed input are far smaller; the window splits a paste.
pub const MAX_INBOUND: usize = 16 * 1024 * 1024;

pub const DATA: u8 = 0;
pub const CREDIT: u8 = 1;
pub const CLOSE: u8 = 2;
pub const RESIZE: u8 = 3;
pub const FOCUS: u8 = 4;
/// Kind 5 is reserved (the previous core named it in its schema); this core never sends it and ignores it.
pub const AUTOMATIC_INPUT: u8 = 6;

pub struct Frame {
    pub channel: u32,
    pub kind: u8,
    pub payload: Vec<u8>,
}

pub fn encode(channel: u32, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + payload.len());
    b.extend_from_slice(&channel.to_le_bytes());
    b.push(kind);
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    b
}

/// One frame, or `None` at a clean end of stream between frames.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut h = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        let n = r.read(&mut h[got..]).await?;
        if n == 0 {
            return if got == 0 { Ok(None) } else { Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream ended inside a frame header")) };
        }
        got += n;
    }
    let channel = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let kind = h[4];
    let len = u32::from_le_bytes([h[5], h[6], h[7], h[8]]) as usize;
    if len > MAX_INBOUND {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame payload of {len} bytes exceeds the cap")));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(Frame { channel, kind, payload }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout() {
        assert_eq!(encode(1, CREDIT, &[9, 9]), vec![1, 0, 0, 0, 1, 2, 0, 0, 0, 9, 9]);
    }

    #[tokio::test]
    async fn round_trip_and_clean_end() {
        let mut wire = encode(7, DATA, b"abc");
        wire.extend(encode(0, CLOSE, b""));
        let mut r = &wire[..];
        let f = read_frame(&mut r).await.unwrap().unwrap();
        assert_eq!((f.channel, f.kind, f.payload.as_slice()), (7, DATA, &b"abc"[..]));
        let f = read_frame(&mut r).await.unwrap().unwrap();
        assert_eq!((f.channel, f.kind, f.payload.len()), (0, CLOSE, 0));
        assert!(read_frame(&mut r).await.unwrap().is_none());
        let mut cut = &[1u8, 0][..];
        assert!(read_frame(&mut cut).await.is_err());
    }
}
