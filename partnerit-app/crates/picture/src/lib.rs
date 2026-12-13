//! The picture coding of the desktop views (work package 9.10c, from spike 9.10b, `docs/spikes/codec-spike.md`).
//!
//! The core keeps the previous picture of each view and sends the window only what changed, reusing the pixels the
//! window already has:
//! 1. **damage**: the source's rectangles (RDP, VNC: the redrawn rectangles; web: the whole viewport) are compared
//!    with the previous picture in [`TILE`]-pixel tiles, so a coarse redraw becomes the tiles that really changed;
//! 2. **COPY**: one vertical move of the changed columns (a scroll) is found from row hashes over the pixel columns
//!    that changed (so a window off the tile columns, over a wallpaper or inside a frame, is found too) and sent as a
//!    copy the window makes inside its own picture;
//! 3. **REF**: a [`BLOCK`] x [`BLOCK`] block whose content the window holds in its block cache ([`SLOTS`] slots, 32 MB of
//!    RGBA) is sent as a reference to the slot. The core mirrors the cache exactly: it chooses the slots and tells the
//!    window what to keep ([`FORMAT_STORE`]), and it keeps only the blocks' hashes;
//! 4. **PALETTE**: a rectangle of at most 256 colours (user interfaces: flat colours and antialiased text) goes as a
//!    palette and one index byte a pixel through zlib (deflate), lossless. A rectangle of more colours is decided per
//!    tile (job-4lj.125): a tile of at most 32 colours, or of at most 128 of which the 4 most frequent cover half of it
//!    (text, also subpixel text, flat colours, a gradient's rows), goes as a palette, in bands of 64 rows. A band of
//!    more than 256 colours (subpixel text) gets a palette of its 256 most frequent colours, each other colour drawn as
//!    the nearest of them: on the themed scroll 1-3 % of the pixels change, by 0.03-0.07 per channel on average, and the
//!    band costs 26-38 % less than as JPEG. When the reduction would change more than a tenth of a band, the band goes as
//!    JPEG. At the two lowest of the link's levels (JPEG quality below 60, job-4lj.131) the palettes are coarser too:
//!    each colour within 16 (quality 55) or 32 (quality 45) in every channel of a more frequent colour is drawn as that
//!    one, and the indices are deflated at level 6, which halves the palettes of the recorded scenes (to 47 % and 40 %
//!    of their bytes at quality 85). The encoder remembers per tile how coarse the window's picture there is, also
//!    where a copy moved it or a reference drew it from the cache, and sends such tiles again in an update at a better
//!    quality, also when nothing changed there ([`Encoder::coarser_than`]): the picture sharpens back to the top
//!    levels' once the link allows. From the start level (quality 65) up the palettes are as before;
//! 5. **JPEG** only for the tiles of a photo or a video, joined into rectangles (a group of them that fills half of its
//!    bounding box as that box), at the view's quality (a JPEG is not sent again at a better one: it sharpens when the
//!    source changes there). A region that
//!    changed in most of the last updates and was sent as JPEG lately (a video) goes as one JPEG, without palette
//!    attempts and without the cache, until it is still; its last picture then stays as the JPEG sent.
//!
//! The spike measured, against JPEG at quality 65 on recorded X11 scenes: 2.6 against 7.3 KB per keystroke, 1.5
//! against 21 KB per menu, 11 against 119 KB per window switch, 7 against 170 KB per 3-line scroll step.
//!
//! # Messages
//!
//! Every message is a 16-byte header ([`HEADER`], little-endian) and a payload:
//!
//! | offset | type | field |
//! |---|---|---|
//! | 0 | u8 | format (below) |
//! | 1 | u8 | flags: [`FLAG_LAST`] the last message of its update; [`FLAG_KEY`] the first message of a key update |
//! | 2 | u16 | x of the rectangle the message draws (0 for REF and STORE) |
//! | 4 | u16 | y |
//! | 6 | u16 | width (0 for REF and STORE) |
//! | 8 | u16 | height (0 for REF and STORE) |
//! | 10 | u16 | desktop width when this was sent |
//! | 12 | u16 | desktop height |
//! | 14 | u16 | the view's message number, counting from 0 at its first message, wrapping |
//!
//! Formats:
//! - [`FORMAT_JPEG`]: a baseline JPEG of the rectangle;
//! - [`FORMAT_PALETTE`]: `n - 1` (u8), `n` colours as RGB, then a zlib stream (RFC 1950) of `width * height` bytes,
//!   each the index of a pixel's colour, rows top to bottom;
//! - [`FORMAT_COPY`]: source x (u16), source y (u16): the window copies the `width` x `height` rectangle of its picture
//!   at the source to the header's rectangle (as through a separate copy: the two may overlap);
//! - [`FORMAT_REF`]: entries of slot (u16), x (u16), y (u16): the window draws the block it holds in the slot at x, y;
//! - [`FORMAT_STORE`]: entries of slot (u16), x (u16), y (u16), count (u16): the window keeps the blocks at
//!   `(x + BLOCK * i, y)` for `i < count`, as its picture is after the update's earlier messages, in the slots
//!   `slot + i`. It always comes last in its update.
//!
//! An update is the messages up to the one flagged last, in the order COPY, REF, the pictures, STORE; the window
//! applies them in order. A **key** update draws the whole desktop without using anything the window held before (its
//! first message has [`FLAG_KEY`]); the core sends one first, after the desktop's size changes and when the window asks
//! for one. A message number that does not follow the last one is fine only on a key; otherwise the window has lost
//! messages and asks for a key, drawing nothing until it comes.
//!
//! A message that draws the whole desktop alone (one picture at 0, 0 the desktop's size, flagged last) is a **whole
//! picture** to the link (`partnerit-link`, `is_whole_picture`), which lets it replace messages still waiting. The
//! encoder sends such a message only as a key update and then forgets its cache, so what the link dropped cannot be
//! referenced; COPY, REF and STORE never have that shape.

mod decode;
mod encode;

pub use decode::{DecodeError, Decoder};
pub use encode::{Encoded, Encoder};

/// Bytes of the header of a message.
pub const HEADER: usize = 16;
/// A baseline JPEG. (Before 9.10c a rectangle of at most 16 x 16 pixels went as raw RGBA; such a rectangle has at
/// most 256 colours, so it is a palette now.)
pub const FORMAT_JPEG: u8 = 1;
/// A palette and the pixels' indices through zlib.
pub const FORMAT_PALETTE: u8 = 2;
/// A copy inside the window's picture.
pub const FORMAT_COPY: u8 = 3;
/// Blocks drawn from the window's cache.
pub const FORMAT_REF: u8 = 4;
/// Blocks the window keeps in its cache.
pub const FORMAT_STORE: u8 = 5;
/// Flag: the last message of an update.
pub const FLAG_LAST: u8 = 1;
/// Flag: the first message of a key update.
pub const FLAG_KEY: u8 = 2;
/// The side of the tiles the damage is compared in (spike 9.10b; the 9.0c capture's tiles).
pub const TILE: usize = 16;
/// The side of a cached block.
pub const BLOCK: usize = 32;
/// The slots of the block cache: 8192 blocks of 4 KiB, 32 MB of RGBA in the window per view.
pub const SLOTS: usize = 8192;
/// The most colours a palette holds.
pub const PALETTE_MAX: usize = 256;

/// A message's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub format: u8,
    pub flags: u8,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub desktop: (u16, u16),
    pub seq: u16,
}

impl Header {
    /// Reads the header of a message; `None` when it is shorter than [`HEADER`].
    pub fn parse(m: &[u8]) -> Option<Header> {
        if m.len() < HEADER {
            return None;
        }
        let u = |i: usize| u16::from_le_bytes([m[i], m[i + 1]]);
        Some(Header { format: m[0], flags: m[1], x: u(2), y: u(4), width: u(6), height: u(8), desktop: (u(10), u(12)), seq: u(14) })
    }

    /// The header's bytes.
    pub fn bytes(&self) -> [u8; HEADER] {
        let mut b = [0u8; HEADER];
        b[0] = self.format;
        b[1] = self.flags;
        for (i, v) in [self.x, self.y, self.width, self.height, self.desktop.0, self.desktop.1, self.seq].into_iter().enumerate() {
            b[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn last(&self) -> bool {
        self.flags & FLAG_LAST != 0
    }

    pub fn key(&self) -> bool {
        self.flags & FLAG_KEY != 0
    }

    /// The link's whole picture (`partnerit-link`, `is_whole_picture`): one rectangle at 0, 0 the desktop's size,
    /// flagged last.
    pub fn whole_picture(&self) -> bool {
        self.last() && self.x == 0 && self.y == 0 && self.width > 0 && self.height > 0 && (self.width, self.height) == self.desktop
    }
}

/// A rectangle of the desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}
