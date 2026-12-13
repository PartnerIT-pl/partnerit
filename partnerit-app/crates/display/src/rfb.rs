//! The RFB server of a capture source (spike 9.16b): protocol 3.8 with security None, Raw rectangles of the 64x64
//! tiles that changed, the DesktopSize pseudo-encoding, key and pointer events, and cut text both ways.
//!
//! The access control is the transport's, not RFB's: the Windows source serves it on a named pipe that only the
//! account can open and that refuses remote clients, and its only client is the core's own VNC client
//! (`partnerit-vnc`) in the same process. Raw is enough on a local pipe: the core re-encodes what the window sees.
//!
//! The server knows nothing of the platform: pictures come from a [`Hub`] that the capture fills, and input and the
//! clipboard go to a [`Desk`]. It compiles everywhere so that its tests run on every system with the core's own VNC
//! client; only the Windows source uses it.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, watch};

/// The longest cut text a client may send (the core's VNC client stays far below it).
const CUT_TEXT_MAX: usize = 1 << 20;
/// The longest clipboard text the server passes to its clients: `vnc-rs` ends its session on a server text above
/// 1 MiB, so a larger clipboard is not sent at all.
pub const CLIPBOARD_OUT_MAX: usize = 512 * 1024;
/// The side of the tiles compared between two pictures.
const TILE: u32 = 64;
/// The DesktopSize pseudo-encoding.
const DESKTOP_SIZE: i32 = -223;

/// One picture of the desktop: rows top-down, 4 bytes per pixel in the order blue, green, red, unused.
#[derive(Debug)]
pub struct Frame {
    /// Grows with every new picture.
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// Where a source's pictures and clipboard texts meet the RFB clients.
pub struct Hub {
    name: String,
    frame: watch::Sender<Arc<Frame>>,
    clipboard: broadcast::Sender<String>,
    seq: AtomicU64,
}

impl Hub {
    /// A hub whose picture is black at `width` x `height` until the capture publishes one.
    pub fn new(name: &str, width: u32, height: u32) -> Arc<Hub> {
        let black = Frame { seq: 0, width, height, bgra: vec![0; (width * height * 4) as usize] };
        let (frame, _) = watch::channel(Arc::new(black));
        let (clipboard, _) = broadcast::channel(8);
        Arc::new(Hub { name: name.to_string(), frame, clipboard, seq: AtomicU64::new(0) })
    }

    /// A new picture. `bgra` holds `width * height * 4` bytes.
    pub fn publish(&self, width: u32, height: u32, bgra: Vec<u8>) {
        debug_assert_eq!(bgra.len(), (width * height * 4) as usize);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.frame.send_replace(Arc::new(Frame { seq, width, height, bgra }));
    }

    /// How many pictures the capture published.
    pub fn published(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// The current picture.
    pub fn frame(&self) -> Arc<Frame> {
        self.frame.borrow().clone()
    }

    /// Text that the desktop's clipboard got from a program: every client gets it. A text above
    /// [`CLIPBOARD_OUT_MAX`] bytes is not sent; returns whether it was.
    pub fn clipboard_changed(&self, text: String) -> bool {
        if text.len() > CLIPBOARD_OUT_MAX {
            return false;
        }
        let _ = self.clipboard.send(text);
        true
    }
}

/// Where a client's input and clipboard go: the platform's desktop.
pub trait Desk: Send + Sync + 'static {
    /// An X keysym pressed or released.
    fn key(&self, keysym: u32, down: bool);
    /// The pointer at `x`, `y` in the picture's pixels with the RFB button mask; `width`, `height` the picture's size.
    fn pointer(&self, mask: u8, x: u16, y: u16, width: u32, height: u32);
    /// Text a client put on the desktop's clipboard. Blocking (the clipboard may be held by a program for a moment).
    fn set_clipboard(&self, text: &str);
}

#[derive(Clone, Copy, Debug)]
struct PixelFormat {
    bpp: u8,
    big_endian: bool,
    max: [u16; 3],
    shift: [u8; 3],
}

impl PixelFormat {
    /// What the server announces: 32 bits, little-endian, the capture's own byte order (blue, green, red, unused).
    fn native() -> PixelFormat {
        PixelFormat { bpp: 32, big_endian: false, max: [255, 255, 255], shift: [16, 8, 0] }
    }

    fn bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.bpp;
        b[1] = 24;
        b[2] = u8::from(self.big_endian);
        b[3] = 1;
        b[4..6].copy_from_slice(&self.max[0].to_be_bytes());
        b[6..8].copy_from_slice(&self.max[1].to_be_bytes());
        b[8..10].copy_from_slice(&self.max[2].to_be_bytes());
        b[10] = self.shift[0];
        b[11] = self.shift[1];
        b[12] = self.shift[2];
        b
    }

    fn parse(b: &[u8; 16]) -> PixelFormat {
        PixelFormat {
            bpp: b[0],
            big_endian: b[2] != 0,
            max: [u16::from_be_bytes([b[4], b[5]]), u16::from_be_bytes([b[6], b[7]]), u16::from_be_bytes([b[8], b[9]])],
            shift: [b[10], b[11], b[12]],
        }
    }

    /// Whether a pixel is 32 bits little-endian with 8-bit channels on byte boundaries (any order).
    fn byte_aligned(&self) -> bool {
        self.bpp == 32 && !self.big_endian && self.max == [255, 255, 255] && self.shift.iter().all(|s| s % 8 == 0 && *s <= 24)
    }

    fn put(&self, out: &mut Vec<u8>, b: u8, g: u8, r: u8) {
        let c = |v: u8, i: usize| ((u32::from(v) * u32::from(self.max[i]) + 127) / 255) << self.shift[i];
        let px = c(r, 0) | c(g, 1) | c(b, 2);
        match (self.bpp, self.big_endian) {
            (32, false) => out.extend_from_slice(&px.to_le_bytes()),
            (32, true) => out.extend_from_slice(&px.to_be_bytes()),
            (16, false) => out.extend_from_slice(&(px as u16).to_le_bytes()),
            (16, true) => out.extend_from_slice(&(px as u16).to_be_bytes()),
            _ => out.push(px as u8),
        }
    }
}

enum Msg {
    SetPixelFormat(PixelFormat),
    Encodings(Vec<i32>),
    Request { incremental: bool },
    Cut(String),
}

/// The tiles of `cur` that differ from `prev`, merged along each row of tiles: `(x, y, width, height)`.
fn changed(prev: &Frame, cur: &Frame) -> Vec<(u32, u32, u32, u32)> {
    let (w, h) = (cur.width, cur.height);
    let mut out = Vec::new();
    for ty in (0..h).step_by(TILE as usize) {
        let th = TILE.min(h - ty);
        let mut run: Option<(u32, u32)> = None;
        for tx in (0..w).step_by(TILE as usize) {
            let tw = TILE.min(w - tx);
            let dirty = (ty..ty + th).any(|y| {
                let a = ((y * w + tx) * 4) as usize;
                let n = (tw * 4) as usize;
                prev.bgra[a..a + n] != cur.bgra[a..a + n]
            });
            match (dirty, run) {
                (true, None) => run = Some((tx, tw)),
                (true, Some((x0, rw))) => run = Some((x0, rw + tw)),
                (false, Some((x0, rw))) => {
                    out.push((x0, ty, rw, th));
                    run = None;
                }
                (false, None) => {}
            }
        }
        if let Some((x0, rw)) = run {
            out.push((x0, ty, rw, th));
        }
    }
    out
}

/// A FramebufferUpdate of Raw rectangles of `cur`.
fn encode(cur: &Frame, rects: &[(u32, u32, u32, u32)], pf: &PixelFormat) -> Vec<u8> {
    let bytes_pp = usize::from((pf.bpp / 8).max(1));
    let total: usize = rects.iter().map(|r| (r.2 * r.3) as usize * bytes_pp + 12).sum();
    let mut out = Vec::with_capacity(4 + total);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    let aligned = pf.byte_aligned();
    let (ri, gi, bi) = (usize::from(pf.shift[0] / 8), usize::from(pf.shift[1] / 8), usize::from(pf.shift[2] / 8));
    for &(x, y, w, h) in rects {
        for v in [x as u16, y as u16, w as u16, h as u16] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&0i32.to_be_bytes());
        for row in y..y + h {
            let a = ((row * cur.width + x) * 4) as usize;
            let src = &cur.bgra[a..a + (w * 4) as usize];
            if aligned {
                for p in src.chunks_exact(4) {
                    let mut px = [0u8; 4];
                    px[ri] = p[2];
                    px[gi] = p[1];
                    px[bi] = p[0];
                    out.extend_from_slice(&px);
                }
            } else {
                for p in src.chunks_exact(4) {
                    pf.put(&mut out, p[0], p[1], p[2]);
                }
            }
        }
    }
    out
}

/// A DesktopSize rectangle: the client resizes its picture and asks for a full one.
fn desktop_size(width: u32, height: u32) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 1];
    for v in [0u16, 0, width as u16, height as u16] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m.extend_from_slice(&DESKTOP_SIZE.to_be_bytes());
    m
}

/// A ServerCutText message.
///
/// RFB says cut text is Latin-1, but the only client of this server is the core's own VNC client, whose library
/// (`vnc-rs`) decodes the bytes as UTF-8: the text goes as UTF-8 so that every character arrives as it is. (Spike 9.16b
/// sent Latin-1 with `?` for the rest; this differs on purpose.)
fn cut_text(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut m = vec![3, 0, 0, 0];
    m.extend_from_slice(&(b.len() as u32).to_be_bytes());
    m.extend_from_slice(b);
    m
}

async fn read_messages<R: AsyncRead + Unpin>(mut rd: R, hub: Arc<Hub>, desk: Arc<dyn Desk>, tx: mpsc::UnboundedSender<Msg>) -> io::Result<()> {
    loop {
        match rd.read_u8().await? {
            0 => {
                let mut b = [0u8; 19];
                rd.read_exact(&mut b).await?;
                let mut pf = [0u8; 16];
                pf.copy_from_slice(&b[3..19]);
                let _ = tx.send(Msg::SetPixelFormat(PixelFormat::parse(&pf)));
            }
            2 => {
                let _ = rd.read_u8().await?;
                let n = rd.read_u16().await?;
                let mut v = Vec::with_capacity(usize::from(n));
                for _ in 0..n {
                    v.push(rd.read_i32().await?);
                }
                let _ = tx.send(Msg::Encodings(v));
            }
            3 => {
                let incremental = rd.read_u8().await? != 0;
                let mut b = [0u8; 8];
                rd.read_exact(&mut b).await?;
                let _ = tx.send(Msg::Request { incremental });
            }
            4 => {
                let down = rd.read_u8().await? != 0;
                let _ = rd.read_u16().await?;
                let keysym = rd.read_u32().await?;
                desk.key(keysym, down);
            }
            5 => {
                let mask = rd.read_u8().await?;
                let x = rd.read_u16().await?;
                let y = rd.read_u16().await?;
                let f = hub.frame();
                desk.pointer(mask, x, y, f.width, f.height);
            }
            6 => {
                let mut pad = [0u8; 3];
                rd.read_exact(&mut pad).await?;
                let n = rd.read_u32().await? as usize;
                if n > CUT_TEXT_MAX {
                    return Err(io::Error::other("a client's cut text over 1 MiB"));
                }
                let mut b = vec![0u8; n];
                rd.read_exact(&mut b).await?;
                // The core's VNC client sends ASCII (anything else as `?`); UTF-8 reads that unchanged.
                let _ = tx.send(Msg::Cut(String::from_utf8_lossy(&b).into_owned()));
            }
            other => return Err(io::Error::other(format!("unknown client message {other}"))),
        }
    }
}

/// Serves one client on `stream` until it goes away or the stream fails.
pub async fn serve<S>(stream: S, hub: Arc<Hub>, desk: Arc<dyn Desk>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = rd;
    wr.write_all(b"RFB 003.008\n").await?;
    let mut v = [0u8; 12];
    rd.read_exact(&mut v).await?;
    let minor = std::str::from_utf8(&v[8..11]).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    if minor >= 7 {
        wr.write_all(&[1, 1]).await?;
        let chosen = rd.read_u8().await?;
        if chosen != 1 {
            return Err(io::Error::other(format!("the client chose security type {chosen}")));
        }
        if minor >= 8 {
            wr.write_all(&0u32.to_be_bytes()).await?;
        }
    } else {
        wr.write_all(&1u32.to_be_bytes()).await?;
    }
    let _shared = rd.read_u8().await?;

    let mut frames = hub.frame.subscribe();
    let first = frames.borrow_and_update().clone();
    let (mut cw, mut ch) = (first.width, first.height);
    let mut init = Vec::new();
    init.extend_from_slice(&(cw as u16).to_be_bytes());
    init.extend_from_slice(&(ch as u16).to_be_bytes());
    init.extend_from_slice(&PixelFormat::native().bytes());
    init.extend_from_slice(&(hub.name.len() as u32).to_be_bytes());
    init.extend_from_slice(hub.name.as_bytes());
    wr.write_all(&init).await?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let reader = tokio::spawn(read_messages(rd, hub.clone(), desk.clone(), tx));
    let mut clips = hub.clipboard.subscribe();
    let mut pf = PixelFormat::native();
    let mut sizes = false;
    // The client's outstanding request: `Some(incremental)`.
    let mut pending: Option<bool> = None;
    let mut last: Option<Arc<Frame>> = None;
    let result: io::Result<()> = async {
        loop {
            if let Some(incremental) = pending {
                let cur = frames.borrow_and_update().clone();
                if (cur.width, cur.height) != (cw, ch) {
                    if sizes {
                        wr.write_all(&desktop_size(cur.width, cur.height)).await?;
                        (cw, ch) = (cur.width, cur.height);
                        last = None;
                        pending = None;
                    }
                    // A client without DesktopSize keeps its size and gets nothing until the size is back.
                } else {
                    let rects = match &last {
                        Some(l) if incremental && (l.width, l.height) == (cur.width, cur.height) => {
                            if l.seq == cur.seq {
                                None
                            } else {
                                Some(changed(l, &cur))
                            }
                        }
                        _ => Some(vec![(0, 0, cur.width, cur.height)]),
                    };
                    if let Some(rects) = rects {
                        if !rects.is_empty() {
                            wr.write_all(&encode(&cur, &rects, &pf)).await?;
                            pending = None;
                        }
                        last = Some(cur);
                    }
                }
            }
            tokio::select! {
                m = rx.recv() => match m {
                    None => return Ok(()),
                    Some(Msg::Request { incremental }) => pending = Some(pending.map_or(incremental, |p| p && incremental)),
                    Some(Msg::SetPixelFormat(p)) => {
                        pf = p;
                        last = None;
                    }
                    Some(Msg::Encodings(e)) => sizes = e.contains(&DESKTOP_SIZE),
                    Some(Msg::Cut(text)) => {
                        let desk = desk.clone();
                        let _ = tokio::task::spawn_blocking(move || desk.set_clipboard(&text)).await;
                    }
                },
                _ = frames.changed() => {}
                c = clips.recv() => match c {
                    Ok(text) => wr.write_all(&cut_text(&text)).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
                // A picture that changed while the client had no request is sent with its next request; this only
                // bounds how long a lost wake-up could delay it.
                _ = tokio::time::sleep(Duration::from_secs(1)), if pending.is_some() => {}
            }
        }
    }
    .await;
    reader.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: u64, w: u32, h: u32, fill: u8) -> Frame {
        Frame { seq, width: w, height: h, bgra: vec![fill; (w * h * 4) as usize] }
    }

    #[test]
    fn only_the_tiles_that_changed_are_sent_merged_along_a_row() {
        let a = frame(1, 200, 100, 0);
        let mut b = frame(2, 200, 100, 0);
        // One pixel in the first tile row at x=70 (second tile) and one at x=130 (third tile), one in the second row.
        for (x, y) in [(70u32, 5u32), (130, 5), (10, 80)] {
            let i = ((y * 200 + x) * 4) as usize;
            b.bgra[i] = 9;
        }
        assert_eq!(changed(&a, &b), vec![(64, 0, 128, 64), (0, 64, 64, 36)]);
        assert!(changed(&a, &a).is_empty());
    }

    #[test]
    fn pixels_follow_the_clients_format() {
        let mut f = frame(1, 1, 1, 0);
        f.bgra.copy_from_slice(&[0x10, 0x20, 0x30, 0]);
        // RGBX in memory (red in the lowest byte).
        let rgbx = PixelFormat { bpp: 32, big_endian: false, max: [255, 255, 255], shift: [0, 8, 16] };
        let m = encode(&f, &[(0, 0, 1, 1)], &rgbx);
        assert_eq!(&m[m.len() - 4..], &[0x30, 0x20, 0x10, 0]);
        // 16 bits, 5-6-5.
        let rgb565 = PixelFormat { bpp: 16, big_endian: false, max: [31, 63, 31], shift: [11, 5, 0] };
        let m = encode(&f, &[(0, 0, 1, 1)], &rgb565);
        let px = u16::from_le_bytes([m[m.len() - 2], m[m.len() - 1]]);
        assert_eq!((px >> 11, (px >> 5) & 63, px & 31), (6, 8, 2));
    }

    #[test]
    fn a_clipboard_text_too_large_for_the_client_is_not_sent() {
        let hub = Hub::new("t", 4, 4);
        let mut rx = hub.clipboard.subscribe();
        assert!(!hub.clipboard_changed("x".repeat(CLIPBOARD_OUT_MAX + 1)));
        assert!(hub.clipboard_changed("zażółć".into()));
        assert_eq!(rx.try_recv().unwrap(), "zażółć");
    }
}
