//! Writes the messages of a few desktop scenes and the picture the reference decoder draws from them, for the round
//! trip of the window's decoder (`ui/scripts/check-desktop-picture.mjs`, which runs this example):
//!
//! ```text
//! cargo run -p partnerit-picture --example fixtures -- <file>
//! ```
//!
//! The file is a sequence of updates: `u32` message count, each message as `u32` length and bytes, then the desktop's
//! `u16` width and height and its RGBA pixels after the update (all little-endian). The scenes are lossless only (the
//! check has no JPEG decoder): a key of text, typing, a scroll, a menu closed, a resize, and enough screens to wrap
//! the block cache.

use partnerit_picture::{Decoder, Encoder};
use std::io::Write;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

struct Screen {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

impl Screen {
    fn new(w: usize, h: usize) -> Screen {
        let mut s = Screen { w, h, px: vec![0; w * h * 4] };
        s.fill(0, 0, w, h, [30, 32, 40]);
        s
    }

    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, c: [u8; 3]) {
        for yy in y..(y + h).min(self.h) {
            for xx in x..(x + w).min(self.w) {
                let i = (yy * self.w + xx) * 4;
                self.px[i..i + 4].copy_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
    }

    /// A line of "text" at row `y`: glyphs of a foreground and two shades.
    fn text(&mut self, y: usize, seed: u64) {
        self.fill(16, y, self.w - 32, 16, [30, 32, 40]);
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for x in 16..self.w - 16 {
            for gy in 2..14 {
                let c = match r.next() % 5 {
                    0 => [90, 92, 96],
                    1 => [220, 220, 210],
                    2 => [160, 160, 155],
                    _ => continue,
                };
                self.fill(x, y + gy, 1, 1, c);
            }
        }
    }

    fn document(&mut self, first: u64) {
        for l in 0..(self.h - 32) / 16 {
            self.text(16 + l * 16, first + l as u64);
        }
    }
}

fn update(out: &mut Vec<u8>, enc: &mut Encoder, dec: &mut Decoder, s: &Screen) {
    if enc.size() != (s.w as u16, s.h as u16) {
        enc.resize(s.w as u16, s.h as u16);
    }
    enc.paint_frame(&s.px);
    let e = enc.encode(65);
    out.extend_from_slice(&(e.messages.len() as u32).to_le_bytes());
    for m in &e.messages {
        dec.apply(m).expect("the reference decoder draws every message");
        out.extend_from_slice(&(m.len() as u32).to_le_bytes());
        out.extend_from_slice(m);
    }
    let (w, h) = dec.size();
    out.extend_from_slice(&w.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    out.extend_from_slice(dec.pixels());
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: fixtures <file>");
    let mut out = Vec::new();
    let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());

    // A key of a document, then typing on one line.
    let mut s = Screen::new(640, 400);
    s.document(1);
    update(&mut out, &mut enc, &mut dec, &s);
    s.text(16 + 5 * 16, 999);
    update(&mut out, &mut enc, &mut dec, &s);
    // A scroll by three lines: a copy and the new lines.
    s.document(4);
    update(&mut out, &mut enc, &mut dec, &s);
    // A menu opened and closed: the closed menu comes from the cache.
    let before = s.px.clone();
    s.fill(200, 100, 200, 160, [240, 240, 240]);
    update(&mut out, &mut enc, &mut dec, &s);
    s.px = before;
    update(&mut out, &mut enc, &mut dec, &s);
    // A new size: a key.
    let mut s = Screen::new(512, 320);
    s.document(50);
    update(&mut out, &mut enc, &mut dec, &s);
    // Enough different screens to wrap the cache (8192 slots, 160 blocks a screen), then back through the last ones.
    let screens: Vec<Screen> = (0..60)
        .map(|i| {
            let mut s = Screen::new(512, 320);
            s.document(1000 + i * 100);
            s
        })
        .collect();
    for s in screens.iter().chain(screens.iter().rev().take(8)) {
        update(&mut out, &mut enc, &mut dec, s);
    }
    std::fs::File::create(&path).and_then(|mut f| f.write_all(&out)).expect("write the fixtures");
    eprintln!("{} bytes of fixtures in {path}", out.len());
}
