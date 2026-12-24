//! A scripted RFB server for the tests of the desktop tools: no password, a 64x48 desktop; it records the pointer and the key events
//! it receives, in order.

use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const W: u16 = 64;
const H: u16 = 48;

/// Pointer events as the server received them: (button mask, x, y).
pub type Pointer = Arc<Mutex<Vec<(u8, u16, u16)>>>;

/// Key presses as the server received them: the keysyms.
pub type Keys = Arc<Mutex<Vec<u32>>>;

async fn frame(s: &mut TcpStream) -> std::io::Result<()> {
    let mut m = vec![0u8, 0, 0, 1];
    for v in [0, 0, W, H] {
        m.extend(v.to_be_bytes());
    }
    m.extend(0i32.to_be_bytes());
    m.extend(std::iter::repeat_n(0x80u8, usize::from(W) * usize::from(H) * 4));
    s.write_all(&m).await
}

/// RFB 3.8 without authentication; a whole raw frame for the first and every non-incremental update request, nothing
/// for an incremental one (the session asks again only after an update).
pub async fn serve(mut s: TcpStream, pointer: Pointer, keys: Keys) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n").await?;
    s.read_exact(&mut [0u8; 12]).await?;
    s.write_all(&[1, 1]).await?;
    s.read_exact(&mut [0u8; 1]).await?;
    s.write_all(&0u32.to_be_bytes()).await?;
    s.read_exact(&mut [0u8; 1]).await?;
    let mut init = Vec::new();
    init.extend(W.to_be_bytes());
    init.extend(H.to_be_bytes());
    // 32 bits per pixel, depth 24, little endian, true colour, 255 per channel, shifts 0/8/16.
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    init.extend(4u32.to_be_bytes());
    init.extend(b"test");
    s.write_all(&init).await?;
    let mut first = true;
    loop {
        match s.read_u8().await? {
            0 => {
                s.read_exact(&mut [0u8; 19]).await?;
            }
            2 => {
                s.read_u8().await?;
                let n = s.read_u16().await?;
                let mut e = vec![0u8; usize::from(n) * 4];
                s.read_exact(&mut e).await?;
            }
            3 => {
                let incremental = s.read_u8().await? != 0;
                s.read_exact(&mut [0u8; 8]).await?;
                if first || !incremental {
                    first = false;
                    frame(&mut s).await?;
                }
            }
            4 => {
                let down = s.read_u8().await? != 0;
                s.read_exact(&mut [0u8; 2]).await?;
                let keysym = s.read_u32().await?;
                if down {
                    keys.lock().unwrap().push(keysym);
                }
            }
            5 => {
                let mask = s.read_u8().await?;
                let x = s.read_u16().await?;
                let y = s.read_u16().await?;
                pointer.lock().unwrap().push((mask, x, y));
            }
            6 => {
                s.read_exact(&mut [0u8; 3]).await?;
                let n = s.read_u32().await?;
                let mut t = vec![0u8; n as usize];
                s.read_exact(&mut t).await?;
            }
            other => return Err(std::io::Error::other(format!("unexpected client message {other}"))),
        }
    }
}
