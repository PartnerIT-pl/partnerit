//! Frames: `[u32 channel LE][u8 kind][u32 length LE][payload]`, the format of the pseudo-terminal protocol
//! (`partnerit-core/PROTOCOL.md`, section 3) with the kinds of the link (`PROTOCOL.md` of this crate, section 3).

use std::fmt;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HEADER_LEN: usize = 9;
/// Largest payload either side accepts in one frame. Larger pictures travel in several frames (`PART`).
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// Bytes of a stream, a JSON-RPC message on channel 0, event lines, or the last part of a picture.
pub const DATA: u8 = 0;
/// u32 LE: bytes of DATA the receiver has consumed on a byte stream or events channel.
pub const CREDIT: u8 = 1;
/// End of a channel. From the core a JSON reason, from the window empty.
pub const CLOSE: u8 = 2;
/// u16 LE columns, u16 LE rows (terminal attach, window to core).
pub const RESIZE: u8 = 3;
/// One byte, 1 focused, 0 not (terminal attach, window to core).
pub const FOCUS: u8 = 4;
/// One JSON message of a frame stream: a control message of the view or an input event from the window.
pub const TEXT: u8 = 5;
/// Input a program sends on the person's behalf; it does not claim the terminal's size.
pub const AUTOMATIC_INPUT: u8 = 6;
/// u32 LE: binary messages of a frame stream the window has drawn.
pub const ACK: u8 = 7;
/// A part of a binary message of a frame stream that is not its last; the message ends with a DATA frame.
pub const PART: u8 = 8;
/// Channel 0, u64 LE: the core asks for a PONG with the same payload (the round trip), or [`arrival_ping`].
pub const PING: u8 = 9;
/// Channel 0, the payload of the PING it answers.
pub const PONG: u8 = 10;
/// A frame of another kind compressed with zstd: one byte of its kind, then one zstd frame of its payload. Only when
/// both ends offered `zstd` in the handshake.
pub const ZSTD: u8 = 11;

/// One frame as read. Its `Debug` shows the channel, the kind and the length only: a payload may hold a secret answer
/// or terminal content, and neither may reach a log.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub channel: u32,
    pub kind: u8,
    pub payload: Vec<u8>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame").field("channel", &self.channel).field("kind", &self.kind).field("len", &self.payload.len()).finish()
    }
}

pub fn encode(channel: u32, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + payload.len());
    b.extend_from_slice(&channel.to_le_bytes());
    b.push(kind);
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    b
}

/// A header with a zero length, for a payload written after it in place (so a secret is never copied into a second
/// buffer); [`finish_in_place`] writes the length.
pub(crate) fn header_in_place(channel: u32, kind: u8, capacity: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + capacity);
    b.extend_from_slice(&channel.to_le_bytes());
    b.push(kind);
    b.extend_from_slice(&[0, 0, 0, 0]);
    b
}

pub(crate) fn finish_in_place(b: &mut [u8]) {
    let len = (b.len() - HEADER_LEN) as u32;
    b[5..9].copy_from_slice(&len.to_le_bytes());
}

/// Reads one frame straight into its payload buffer (no buffered reader holds a copy of it). `Ok(None)` is a clean end
/// of stream between frames.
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
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame payload of {len} bytes exceeds the cap")));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(Frame { channel, kind, payload }))
}

/// The frame a ZSTD frame stands for. The decompressed payload may be at most [`MAX_PAYLOAD`] bytes, as its frame
/// header declares (a frame that does not declare its size is refused), so a small frame cannot make the reader
/// allocate without bound.
pub(crate) fn decompress(f: &Frame) -> io::Result<Frame> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("compressed frame: {what}"));
    let (&kind, z) = f.payload.split_first().ok_or_else(|| bad("empty"))?;
    if kind == ZSTD {
        return Err(bad("nested"));
    }
    let size = match zstd::zstd_safe::get_frame_content_size(z) {
        Ok(Some(n)) if n <= MAX_PAYLOAD as u64 => n as usize,
        Ok(Some(_)) => return Err(bad("too large")),
        _ => return Err(bad("no declared size")),
    };
    let payload = zstd::bulk::decompress(z, size).map_err(|_| bad("does not decompress"))?;
    if payload.len() != size {
        return Err(bad("size differs from its header"));
    }
    Ok(Frame { channel: f.channel, kind, payload })
}

pub(crate) fn u32_payload(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

pub(crate) fn read_u32(payload: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(payload.get(..4)?.try_into().ok()?))
}

/// The payload of the PING behind a binary message of a view: the message's number and a 1, which tells it from the
/// clock of the other PINGs. Every window answers it, because a PONG repeats whatever the PING carried.
pub(crate) fn arrival_ping(no: u64) -> [u8; 9] {
    let mut p = [1u8; 9];
    p[..8].copy_from_slice(&no.to_le_bytes());
    p
}

/// The number of [`arrival_ping`] in a PONG's payload.
pub(crate) fn arrived(payload: &[u8]) -> Option<u64> {
    match payload.split_first_chunk::<8>() {
        Some((no, [1])) => Some(u64::from_le_bytes(*no)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout() {
        assert_eq!(encode(1, CREDIT, &[9, 9]), vec![1, 0, 0, 0, 1, 2, 0, 0, 0, 9, 9]);
        let mut b = header_in_place(3, DATA, 2);
        b.extend_from_slice(b"hi");
        finish_in_place(&mut b);
        assert_eq!(b, encode(3, DATA, b"hi"));
    }

    #[tokio::test]
    async fn every_kind_round_trips_and_a_clean_end_is_none() {
        let kinds = [DATA, CREDIT, CLOSE, RESIZE, FOCUS, TEXT, AUTOMATIC_INPUT, ACK, PART, PING, PONG, ZSTD, 200];
        let mut wire = Vec::new();
        for (i, k) in kinds.iter().enumerate() {
            wire.extend(encode(i as u32 * 1000, *k, &vec![*k; i]));
        }
        let mut r = &wire[..];
        for (i, k) in kinds.iter().enumerate() {
            let f = read_frame(&mut r).await.unwrap().unwrap();
            assert_eq!(f, Frame { channel: i as u32 * 1000, kind: *k, payload: vec![*k; i] });
        }
        assert!(read_frame(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_cut_header_a_cut_payload_and_an_oversized_length_are_errors() {
        assert!(read_frame(&mut &[1u8, 0][..]).await.is_err());
        let mut cut = encode(1, DATA, b"abcdef");
        cut.truncate(cut.len() - 2);
        assert!(read_frame(&mut &cut[..]).await.is_err());
        let mut big = encode(1, DATA, b"");
        big[5..9].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
        assert_eq!(read_frame(&mut &big[..]).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_compressed_frame_is_bounded_by_its_declared_size() {
        let text = vec![b'x'; 10_000];
        let mut p = vec![DATA];
        p.extend(zstd::bulk::compress(&text, 1).unwrap());
        let f = decompress(&Frame { channel: 3, kind: ZSTD, payload: p }).unwrap();
        assert_eq!((f.channel, f.kind, f.payload), (3, DATA, text));
        // A zstd frame that declares more than a frame may hold, one that does not decompress, a nested one.
        let mut big = vec![DATA];
        big.extend(zstd::bulk::compress(&vec![0u8; MAX_PAYLOAD + 1], 1).unwrap());
        assert!(decompress(&Frame { channel: 3, kind: ZSTD, payload: big }).is_err());
        assert!(decompress(&Frame { channel: 3, kind: ZSTD, payload: vec![DATA, 1, 2, 3] }).is_err());
        assert!(decompress(&Frame { channel: 3, kind: ZSTD, payload: vec![ZSTD, 1] }).is_err());
        assert!(decompress(&Frame { channel: 3, kind: ZSTD, payload: vec![] }).is_err());
    }

    #[test]
    fn debug_shows_no_payload() {
        let f = Frame { channel: 0, kind: DATA, payload: b"visibly-fake-payload".to_vec() };
        let s = format!("{f:?} {f:#?}");
        assert!(!s.contains("visibly-fake") && s.contains("len"), "{s}");
    }
}
