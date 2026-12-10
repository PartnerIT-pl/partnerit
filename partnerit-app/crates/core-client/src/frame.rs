//! Frame codec of the framed mode: `[u32 channel LE][u8 kind][u32 length LE][payload]`.
//!
//! Kind numbers: DATA 0, CREDIT 1 and CLOSE 2 are from the spike (`docs/spikes/terminal-core.md`); AUTOMATIC_INPUT 6 is named
//! in the core's schema. RESIZE 3 (payload: u16 LE columns, u16 LE rows) and FOCUS 4 (payload: one byte, 1 = focus
//! in, 0 = focus out) were measured against the bundled core (0.1.23) while writing this crate; the schema names
//! them without numbers. FACTS 5 is named in the schema, its payload is not documented and is passed through
//! opaquely. Kind 7 exists in the protocol but its meaning is not known; it is read as `Kind::Unknown` and ignored.

use crate::error::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HEADER_LEN: usize = 9;
/// Sanity cap for one frame payload; the core sends far smaller frames.
pub const MAX_PAYLOAD: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Data,
    Credit,
    Close,
    Resize,
    Focus,
    Facts,
    AutomaticInput,
    /// Not known to this client. Frames of such kinds from the core are ignored, not fatal.
    Unknown(u8),
}

impl Kind {
    pub fn from_u8(v: u8) -> Kind {
        match v {
            0 => Kind::Data,
            1 => Kind::Credit,
            2 => Kind::Close,
            3 => Kind::Resize,
            4 => Kind::Focus,
            5 => Kind::Facts,
            6 => Kind::AutomaticInput,
            other => Kind::Unknown(other),
        }
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Kind::Data => 0,
            Kind::Credit => 1,
            Kind::Close => 2,
            Kind::Resize => 3,
            Kind::Focus => 4,
            Kind::Facts => 5,
            Kind::AutomaticInput => 6,
            Kind::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub channel: u32,
    pub kind: Kind,
    pub payload: Vec<u8>,
}

pub fn encode(channel: u32, kind: Kind, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + payload.len());
    b.extend_from_slice(&channel.to_le_bytes());
    b.push(kind.to_u8());
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    b
}

/// Reads one frame. `Ok(None)` is a clean end of stream at a frame boundary.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>> {
    let mut h = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        let n = r.read(&mut h[got..]).await?;
        if n == 0 {
            return if got == 0 { Ok(None) } else { Err(Error::Protocol("stream ended inside a frame header".into())) };
        }
        got += n;
    }
    let channel = u32::from_le_bytes(h[0..4].try_into().unwrap());
    let kind = Kind::from_u8(h[4]);
    let len = u32::from_le_bytes(h[5..9].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD {
        return Err(Error::Protocol(format!("frame payload of {len} bytes exceeds the cap")));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(Frame { channel, kind, payload }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_all_kinds_and_unknown() {
        let mut wire = Vec::new();
        for k in [Kind::Data, Kind::Credit, Kind::Close, Kind::Resize, Kind::Focus, Kind::Facts, Kind::AutomaticInput, Kind::Unknown(7)] {
            wire.extend(encode(5, k, b"abc"));
        }
        let mut r = &wire[..];
        for k in [Kind::Data, Kind::Credit, Kind::Close, Kind::Resize, Kind::Focus, Kind::Facts, Kind::AutomaticInput, Kind::Unknown(7)] {
            let f = read_frame(&mut r).await.unwrap().unwrap();
            assert_eq!((f.channel, f.kind, f.payload.as_slice()), (5, k, &b"abc"[..]));
        }
        assert!(read_frame(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn truncated_header_is_an_error() {
        let mut r = &[1u8, 0, 0][..];
        assert!(read_frame(&mut r).await.is_err());
    }

    #[test]
    fn header_layout() {
        assert_eq!(encode(1, Kind::Credit, &[9, 9]), vec![1, 0, 0, 0, 1, 2, 0, 0, 0, 9, 9]);
    }
}
