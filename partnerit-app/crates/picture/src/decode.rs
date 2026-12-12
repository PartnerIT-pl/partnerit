//! The window's side in Rust: what the page does (`partnerit-app/ui/src/desktop-picture.ts`), on an RGBA buffer. The
//! tests and the trace tool check the encoder with it; the window itself decodes in the page.

use crate::{Header, BLOCK, FORMAT_COPY, FORMAT_JPEG, FORMAT_PALETTE, FORMAT_REF, FORMAT_STORE, HEADER, SLOTS};
use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than its header or its payload says.
    Short,
    /// A message number that does not follow the last one, on a message that is not a key: messages were lost.
    Gap { expected: u16, got: u16 },
    /// A JPEG: this decoder does not decode them.
    Jpeg,
    /// A reference to a slot that holds nothing, or a rectangle outside the desktop.
    Bad(&'static str),
    UnknownFormat(u8),
}

/// A window's picture and block cache.
pub struct Decoder {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    slots: Vec<Option<Box<[u8]>>>,
    next: Option<u16>,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder { width: 0, height: 0, pixels: Vec::new(), slots: vec![None; SLOTS], next: None }
    }

    /// The picture, RGBA.
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    pub fn size(&self) -> (u16, u16) {
        (self.width as u16, self.height as u16)
    }

    /// Applies one message. A desktop of another size starts black (the page resizes its canvas on `size`).
    pub fn apply(&mut self, m: &[u8]) -> Result<Header, DecodeError> {
        let h = Header::parse(m).ok_or(DecodeError::Short)?;
        if let Some(expected) = self.next {
            if h.seq != expected && !h.key() {
                return Err(DecodeError::Gap { expected, got: h.seq });
            }
        }
        self.next = Some(h.seq.wrapping_add(1));
        let (dw, dh) = (usize::from(h.desktop.0), usize::from(h.desktop.1));
        if (dw, dh) != (self.width, self.height) {
            self.width = dw;
            self.height = dh;
            self.pixels = vec![0; dw * dh * 4];
            for p in self.pixels.chunks_exact_mut(4) {
                p[3] = 255;
            }
        }
        let p = &m[HEADER..];
        let (x, y, w, ht) = (usize::from(h.x), usize::from(h.y), usize::from(h.width), usize::from(h.height));
        let inside = x + w <= self.width && y + ht <= self.height;
        match h.format {
            FORMAT_JPEG => return Err(DecodeError::Jpeg),
            FORMAT_PALETTE => {
                if !inside {
                    return Err(DecodeError::Bad("outside"));
                }
                let n = usize::from(*p.first().ok_or(DecodeError::Short)?) + 1;
                let colours = p.get(1..1 + n * 3).ok_or(DecodeError::Short)?;
                let mut idx = Vec::with_capacity(w * ht);
                flate2::read::ZlibDecoder::new(&p[1 + n * 3..]).read_to_end(&mut idx).map_err(|_| DecodeError::Bad("zlib"))?;
                if idx.len() != w * ht {
                    return Err(DecodeError::Short);
                }
                let mut px = Vec::with_capacity(w * ht * 4);
                for i in idx {
                    let c = colours.get(usize::from(i) * 3..usize::from(i) * 3 + 3).ok_or(DecodeError::Bad("index"))?;
                    px.extend_from_slice(&[c[0], c[1], c[2], 255]);
                }
                self.put(x, y, w, ht, &px);
            }
            FORMAT_COPY => {
                let u = |i: usize| p.get(i..i + 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]]))).ok_or(DecodeError::Short);
                let (sx, sy) = (u(0)?, u(2)?);
                if !inside || sx + w > self.width || sy + ht > self.height {
                    return Err(DecodeError::Bad("outside"));
                }
                let src = self.get(sx, sy, w, ht);
                self.put(x, y, w, ht, &src);
            }
            FORMAT_REF => {
                for e in p.chunks_exact(6) {
                    let u = |i: usize| usize::from(u16::from_le_bytes([e[i], e[i + 1]]));
                    let (slot, bx, by) = (u(0), u(2), u(4));
                    if bx + BLOCK > self.width || by + BLOCK > self.height {
                        return Err(DecodeError::Bad("outside"));
                    }
                    let block = self.slots.get(slot).and_then(|s| s.clone()).ok_or(DecodeError::Bad("empty slot"))?;
                    self.put(bx, by, BLOCK, BLOCK, &block);
                }
            }
            FORMAT_STORE => {
                for e in p.chunks_exact(8) {
                    let u = |i: usize| usize::from(u16::from_le_bytes([e[i], e[i + 1]]));
                    let (slot, bx, by, count) = (u(0), u(2), u(4), u(6));
                    if slot + count > SLOTS || bx + count * BLOCK > self.width || by + BLOCK > self.height {
                        return Err(DecodeError::Bad("outside"));
                    }
                    for i in 0..count {
                        self.slots[slot + i] = Some(self.get(bx + i * BLOCK, by, BLOCK, BLOCK).into_boxed_slice());
                    }
                }
            }
            f => return Err(DecodeError::UnknownFormat(f)),
        }
        Ok(h)
    }

    fn put(&mut self, x: usize, y: usize, w: usize, h: usize, px: &[u8]) {
        for row in 0..h {
            let at = ((y + row) * self.width + x) * 4;
            self.pixels[at..at + w * 4].copy_from_slice(&px[row * w * 4..(row + 1) * w * 4]);
        }
    }

    fn get(&self, x: usize, y: usize, w: usize, h: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(w * h * 4);
        for row in 0..h {
            let at = ((y + row) * self.width + x) * 4;
            out.extend_from_slice(&self.pixels[at..at + w * 4]);
        }
        out
    }
}
