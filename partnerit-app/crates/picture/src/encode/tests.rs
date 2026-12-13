use super::*;
use crate::{Decoder, DecodeError, FLAG_KEY, FLAG_LAST};

/// A small pseudo-random generator, so the pictures are the same in every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// A picture like a user interface: a background, panels of flat colours and lines of "text" (8 x 16 glyphs of a
/// foreground and two antialiasing shades).
struct Screen {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

const BG: [u8; 3] = [30, 32, 40];
const FG: [u8; 3] = [220, 220, 210];
const SHADES: [[u8; 3]; 2] = [[90, 92, 96], [160, 160, 155]];

impl Screen {
    fn new(w: usize, h: usize) -> Screen {
        let mut s = Screen { w, h, px: vec![0; w * h * 4] };
        s.fill(0, 0, w, h, BG);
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

    /// A glyph of `seed` at a cell.
    fn glyph(&mut self, x: usize, y: usize, seed: u64) {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for gy in 2..14 {
            for gx in 1..7 {
                let v = r.next() % 4;
                let c = match v {
                    0 => continue,
                    1 => SHADES[0],
                    2 => SHADES[1],
                    _ => FG,
                };
                self.fill(x + gx, y + gy, 1, 1, c);
            }
        }
    }

    /// A line of text: `n` glyphs from `seed` at row `y` (in pixels).
    fn text(&mut self, x: usize, y: usize, n: usize, seed: u64) {
        self.fill(x, y, n * 8, 16, BG);
        for i in 0..n {
            self.glyph(x + i * 8, y, seed * 1000 + i as u64);
        }
    }

    /// A document of `lines` lines starting at line `first`, in the area from row `top`.
    fn document(&mut self, top: usize, lines: usize, first: u64) {
        for l in 0..lines {
            self.text(16, top + l * 16, (self.w - 32) / 8, first + l as u64);
        }
    }

    /// A line of subpixel text: each pixel of a glyph has its own level in each channel, so a tile has up to 65
    /// colours, and the levels depend on the line, so a few lines together have more than 256.
    fn subpixel_text(&mut self, x: usize, y: usize, n: usize, seed: u64) {
        self.fill(x, y, n * 8, 16, BG);
        let base = [(seed * 7 % 50) as u8, (seed * 13 % 50) as u8, (seed * 29 % 50) as u8];
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for i in 0..n {
            for gy in 2..14 {
                for gx in 1..7 {
                    let v = r.next();
                    if v % 3 == 0 {
                        continue;
                    }
                    let c = [0, 1, 2].map(|k| 100 + base[k] + ((v >> (8 + 2 * k)) % 4) as u8 * 30);
                    self.fill(x + i * 8 + gx, y + gy, 1, 1, c);
                }
            }
        }
    }

    fn subpixel_document(&mut self, top: usize, lines: usize, first: u64) {
        for l in 0..lines {
            self.subpixel_text(16, top + l * 16, (self.w - 32) / 8, first + l as u64);
        }
    }

    fn noise(&mut self, x: usize, y: usize, w: usize, h: usize, seed: u64) {
        let mut r = Rng(seed | 1);
        for yy in y..y + h {
            for xx in x..x + w {
                let v = r.next();
                let i = (yy * self.w + xx) * 4;
                self.px[i..i + 4].copy_from_slice(&[v as u8, (v >> 8) as u8, (v >> 16) as u8, 255]);
            }
        }
    }
}

/// Sends the screen's whole picture as the source's damage and checks the window's picture after the update.
fn update(enc: &mut Encoder, dec: &mut Decoder, s: &Screen) -> Encoded {
    enc.paint_frame(&s.px);
    let e = enc.encode(65);
    check(dec, &e);
    assert_eq!(dec.pixels(), &s.px[..], "the window's picture is the source's");
    e
}

/// As [`update`], for text whose bands have more than 256 colours: no JPEG, and the window's picture is the source's
/// but for a few pixels of rare colours, each drawn as the nearest frequent one.
fn update_close(enc: &mut Encoder, dec: &mut Decoder, s: &Screen) -> Encoded {
    enc.paint_frame(&s.px);
    let e = enc.encode(65);
    assert!(!formats(&e).contains(&FORMAT_JPEG), "{:?}", formats(&e));
    check(dec, &e);
    let (mut off, mut error) = (0usize, 0u64);
    for (a, b) in dec.pixels().chunks_exact(4).zip(s.px.chunks_exact(4)) {
        off += usize::from(a != b);
        error += (0..3).map(|i| u64::from(a[i].abs_diff(b[i]))).sum::<u64>();
    }
    let n = s.px.len() / 4;
    assert!(off * 20 < n, "{off} of {n} pixels differ");
    assert!(error < (n * 3) as u64, "mean error {} per channel", error as f64 / (n * 3) as f64);
    e
}

fn check(dec: &mut Decoder, e: &Encoded) {
    for (i, m) in e.messages.iter().enumerate() {
        let h = dec.apply(m).unwrap_or_else(|err| panic!("message {i}: {err:?}"));
        assert_eq!(h.last(), i + 1 == e.messages.len(), "only the last message is flagged last");
        assert_eq!(h.key(), i == 0 && e.key, "only a key's first message is flagged key");
    }
}

fn formats(e: &Encoded) -> Vec<u8> {
    e.messages.iter().map(|m| m[0]).collect()
}

#[test]
fn a_key_typing_and_nothing_round_trip_losslessly() {
    let mut s = Screen::new(640, 400);
    s.fill(0, 0, 640, 24, [60, 60, 70]);
    s.document(40, 20, 1);
    let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());
    let key = update(&mut enc, &mut dec, &s);
    assert!(key.key);
    assert_eq!(formats(&key), vec![FORMAT_PALETTE, FORMAT_STORE], "a UI picture is one palette, then the blocks are kept");
    assert!(key.bytes < 640 * 400 / 4, "lossless text is small: {}", key.bytes);
    assert_eq!(key.jpeg_bytes, 0);

    // A keystroke: one glyph.
    s.glyph(16 + 8 * 10, 40 + 16 * 5, 77_777);
    let typed = update(&mut enc, &mut dec, &s);
    assert!(!typed.key);
    assert!(typed.messages.iter().any(|m| m[0] == FORMAT_PALETTE));
    assert!(typed.bytes < 600, "a keystroke costs a few hundred bytes: {}", typed.bytes);

    // The source redraws without a change (RDP and VNC do): nothing goes.
    let same = update(&mut enc, &mut dec, &s);
    assert!(same.messages.is_empty());
    assert!(!enc.pending());
}

#[test]
fn a_scroll_is_a_copy_and_the_new_lines() {
    let mut s = Screen::new(800, 600);
    s.document(0, 37, 1);
    let (mut enc, mut dec) = (Encoder::new(800, 600), Decoder::new());
    let key = update(&mut enc, &mut dec, &s);
    // Three lines up.
    s.document(0, 37, 4);
    let step = update(&mut enc, &mut dec, &s);
    assert_eq!(step.messages[0][0], FORMAT_COPY, "{:?}", formats(&step));
    let h = Header::parse(&step.messages[0]).unwrap();
    assert_eq!((h.x, h.width), (16, 768), "the columns of the text: {h:?}");
    let src_y = u16::from_le_bytes([step.messages[0][HEADER + 2], step.messages[0][HEADER + 3]]);
    assert_eq!(i32::from(src_y) - i32::from(h.y), 48, "moved up three lines");
    assert!(step.bytes * 4 < key.bytes, "a scroll step is a fraction of the picture: {} of {}", step.bytes, key.bytes);
    // And down again: the lines that come back are in the cache or copied.
    s.document(0, 37, 1);
    let back = update(&mut enc, &mut dec, &s);
    assert!(back.bytes * 4 < key.bytes, "{} of {}", back.bytes, key.bytes);
}

/// A text window at x = 40 over a wallpaper whose rows all differ (a vertical gradient), with a frame and a scrollbar
/// whose thumb is at `thumb`; the text starts at line `first` (spike 9.10d: the themed desktop and Windows 11).
fn window_off_the_tiles(first: u64, thumb: usize) -> Screen {
    let (w, h) = (1280, 800);
    let mut s = Screen::new(w, h);
    for y in 0..h {
        s.fill(0, y, w, 1, [(y % 256) as u8, (y / 256 * 60) as u8, 120]);
    }
    s.fill(40, 40, 1100, 720, [60, 60, 70]);
    s.fill(42, 70, 1080, 688, BG);
    for l in 0..42 {
        s.text(46, 72 + l * 16, 130, first + l as u64);
    }
    s.fill(1124, 70, 14, 688, [50, 50, 55]);
    s.fill(1126, 70 + thumb, 10, 60, [150, 150, 150]);
    s
}

#[test]
fn a_scroll_in_a_window_off_the_tile_columns_is_a_copy() {
    // The edge tile columns hold the wallpaper and the frame, which do not move (job-4lj.122).
    let s = window_off_the_tiles(1, 0);
    let (mut enc, mut dec) = (Encoder::new(1280, 800), Decoder::new());
    let key = update(&mut enc, &mut dec, &s);
    for (lines, thumb) in [(3u64, 6usize), (21, 40)] {
        let s = window_off_the_tiles(1 + lines, thumb);
        let step = update(&mut enc, &mut dec, &s);
        assert_eq!(step.messages[0][0], FORMAT_COPY, "{lines} lines: {:?}", formats(&step));
        let h = Header::parse(&step.messages[0]).unwrap();
        let src_y = u16::from_le_bytes([step.messages[0][HEADER + 2], step.messages[0][HEADER + 3]]);
        assert_eq!(i32::from(src_y) - i32::from(h.y), 16 * lines as i32, "moved up {lines} lines");
        assert!((40..=47).contains(&h.x) && (1086..=1138).contains(&(h.x + h.width)), "the text's columns, not the wallpaper: {h:?}");
        // Only the new lines are sent: their share of the window's 42 lines, and a little.
        assert!(step.bytes * 42 < key.bytes * (lines as usize + 2), "{lines} lines: {} bytes of a {}-byte picture", step.bytes, key.bytes);
        // Back to the first lines for the next step.
        update(&mut enc, &mut dec, &window_off_the_tiles(1, 0));
    }
}

/// A frame of a "video" at x = 200, y = 104, 320 x 192: its left part many colours, its right part a flat colour of
/// the frame with a few stripes (the dark, flat parts of a real video go as palettes on their own).
fn video_frame(s: &mut Screen, k: u64) {
    s.noise(200, 104, 160, 192, 1000 + 2 * k);
    let c = [(10 + k * 7 % 40) as u8, 12, 20];
    s.fill(360, 104, 160, 192, c);
    for i in 0..6 {
        s.fill(360 + ((k as usize * 13 + i * 29) % 150), 104 + i * 30, 6, 20, [40, 44, 60]);
    }
}

#[test]
fn a_region_that_keeps_changing_goes_as_jpeg_alone_until_it_calms_down() {
    let mut s = Screen::new(640, 400);
    s.document(0, 24, 1);
    let mut enc = Encoder::new(640, 400);
    encode_lossy(&mut enc, &s);
    let mut steady = Vec::new();
    for k in 0..12 {
        video_frame(&mut s, k);
        let e = encode_lossy(&mut enc, &s);
        if k >= 6 {
            steady.push(e);
        }
    }
    for e in &steady {
        assert_eq!(formats(e), vec![FORMAT_JPEG], "a playing video is one JPEG, no palette and no cache");
        let h = Header::parse(&e.messages[0]).unwrap();
        assert_eq!((h.x, h.y, h.width, h.height), (192, 96, 336, 208), "the video's tiles");
    }
    // The video stops; a few updates later a keystroke beside it is lossless again and the text around it is cached.
    for _ in 0..6 {
        encode_lossy(&mut enc, &s);
    }
    s.glyph(16 + 8 * 2, 16 * 20, 4242);
    let typed = encode_lossy(&mut enc, &s);
    assert!(formats(&typed).contains(&FORMAT_PALETTE) && !formats(&typed).contains(&FORMAT_JPEG), "{:?}", formats(&typed));
}

#[test]
fn text_that_changes_in_every_update_stays_lossless() {
    // A scroll and a terminal change the same tiles in every update, but they never went as JPEG: no video.
    let mut s = Screen::new(800, 600);
    let (mut enc, mut dec) = (Encoder::new(800, 600), Decoder::new());
    for k in 1..16 {
        s.document(0, 37, k);
        let e = update(&mut enc, &mut dec, &s);
        assert!(!formats(&e).contains(&FORMAT_JPEG), "step {k}: {:?}", formats(&e));
    }
}

/// An update that may hold JPEG messages, which the test decoder does not decode: only the flags are checked.
fn encode_lossy(enc: &mut Encoder, s: &Screen) -> Encoded {
    enc.paint_frame(&s.px);
    let e = enc.encode(65);
    for (i, m) in e.messages.iter().enumerate() {
        let h = Header::parse(m).unwrap();
        assert_eq!(h.last(), i + 1 == e.messages.len(), "only the last message is flagged last");
    }
    e
}

#[test]
fn a_closed_menu_is_references_to_the_cache() {
    let mut s = Screen::new(640, 480);
    s.document(0, 30, 1);
    let before = s.px.clone();
    let (mut enc, mut dec) = (Encoder::new(640, 480), Decoder::new());
    update(&mut enc, &mut dec, &s);
    // A menu opens over the text, then closes.
    s.fill(96, 64, 160, 192, [230, 230, 230]);
    for i in 0..10 {
        s.text(104, 72 + i * 18, 16, 900 + i as u64);
    }
    let open = update(&mut enc, &mut dec, &s);
    s.px = before;
    let closed = update(&mut enc, &mut dec, &s);
    assert_eq!(formats(&closed)[0], FORMAT_REF, "{:?}", formats(&closed));
    assert!(closed.bytes < open.bytes / 4, "closing costs references: {} against {}", closed.bytes, open.bytes);
    // Opening it again: the menu's blocks are in the cache too.
    s.fill(96, 64, 160, 192, [230, 230, 230]);
    for i in 0..10 {
        s.text(104, 72 + i * 18, 16, 900 + i as u64);
    }
    let again = update(&mut enc, &mut dec, &s);
    assert!(again.bytes < open.bytes / 2, "{} against {}", again.bytes, open.bytes);
}

#[test]
fn many_colours_go_as_jpeg_and_the_text_beside_them_stays_lossless() {
    let mut s = Screen::new(640, 480);
    s.document(0, 30, 1);
    s.noise(400, 300, 200, 150, 5);
    let mut enc = Encoder::new(640, 480);
    enc.paint_frame(&s.px);
    let e = enc.encode(65);
    let f = formats(&e);
    assert!(f.contains(&FORMAT_JPEG) && f.contains(&FORMAT_PALETTE), "{f:?}");
    assert!(e.jpeg_bytes > 0 && e.jpeg_bytes < e.bytes);
    // Every JPEG rectangle touches the photo; the rest of the text is not in a JPEG.
    for m in &e.messages {
        let h = Header::parse(m).unwrap();
        if h.format == FORMAT_JPEG {
            assert!(usize::from(h.x + h.width) > 400 && usize::from(h.y + h.height) > 300 && h.x < 600 && h.y < 450, "{h:?}");
        }
    }
    // A lower quality makes the JPEG part smaller.
    let mut low = Encoder::new(640, 480);
    low.paint_frame(&s.px);
    assert!(low.encode(30).jpeg_bytes < e.jpeg_bytes);
}

#[test]
fn subpixel_text_of_many_colours_is_palettes_and_a_photo_beside_it_is_jpeg() {
    // The rectangle has more than 256 colours, each tile of text 65 at most: the text is palettes, reduced where a band
    // has more than 256 colours (job-4lj.125).
    let mut s = Screen::new(640, 480);
    s.subpixel_document(0, 30, 1);
    assert!(Indexed::of(&s.px).is_none(), "the picture has more than 256 colours");
    let (mut enc, mut dec) = (Encoder::new(640, 480), Decoder::new());
    let e = update_close(&mut enc, &mut dec, &s);
    assert!(e.messages.len() <= 10, "one palette a band: {} messages", e.messages.len());
    // A photo in a corner goes as JPEG, its own tiles only.
    s.noise(400, 304, 192, 144, 5);
    let e = encode_lossy(&mut enc, &s);
    for m in &e.messages {
        let h = Header::parse(m).unwrap();
        if h.format == FORMAT_JPEG {
            assert_eq!((h.x, h.y, h.width, h.height), (400, 304, 192, 144), "the photo's tiles alone");
        }
    }
    assert!(formats(&e).contains(&FORMAT_JPEG));
}

#[test]
fn a_scroll_of_subpixel_text_is_palettes_and_no_video() {
    // A scroll's new lines change in every update; with subpixel text they went as JPEG and a half-page jump was taken
    // for a video (job-4lj.125).
    let mut s = Screen::new(800, 600);
    let (mut enc, mut dec) = (Encoder::new(800, 600), Decoder::new());
    for k in 1..16 {
        s.subpixel_document(0, 37, k);
        let e = update_close(&mut enc, &mut dec, &s);
        if k > 1 {
            assert_eq!(formats(&e)[0], FORMAT_COPY, "step {k}");
        }
    }
}

#[test]
fn a_reduced_palette_keeps_the_frequent_colours_exact() {
    // 300 colours: 200 frequent ones (4 pixels each) and 100 rare ones (1 pixel each), each rare one next to a frequent.
    let mut px = Vec::new();
    for i in 0..200u32 {
        for _ in 0..4 {
            px.extend_from_slice(&[i as u8, 0, 7, 255]);
        }
    }
    for i in 0..100u32 {
        px.extend_from_slice(&[i as u8, 1, 7, 255]);
    }
    assert!(Indexed::of(&px).is_none());
    let (p, off) = Indexed::reduced(&px);
    assert_eq!(off, 100 - 56, "the rare colours not kept, one pixel each");
    assert_eq!(p.colours.len(), PALETTE_MAX);
    for (k, idx) in p.indices.iter().enumerate() {
        let c = p.colours[usize::from(*idx)];
        let src = &px[k * 4..k * 4 + 3];
        if k < 800 {
            assert_eq!(&c[..], src, "a frequent colour is exact");
        } else {
            assert!((0..3).all(|i| c[i].abs_diff(src[i]) <= 1), "a rare colour is drawn as its nearest: {c:?} for {src:?}");
        }
    }
}

#[test]
fn a_small_rectangle_of_noise_is_still_lossless() {
    // A tile has at most 256 pixels, so at most 256 colours: a changed tile of noise is a palette.
    let mut s = Screen::new(256, 256);
    let (mut enc, mut dec) = (Encoder::new(256, 256), Decoder::new());
    update(&mut enc, &mut dec, &s);
    s.noise(96, 96, 16, 16, 9);
    let e = update(&mut enc, &mut dec, &s);
    assert_eq!(formats(&e)[0], FORMAT_PALETTE, "{:?}", formats(&e));
}

#[test]
fn the_cache_wraps_and_the_window_stays_exact() {
    // Twelve different screens of 1000 blocks each fill the 8192 slots and wrap; going back over them, every
    // reference must still point at what the window holds.
    let (w, h) = (1280, 800);
    let screens: Vec<Vec<u8>> = (0..12u64)
        .map(|k| {
            let mut s = Screen::new(w, h);
            s.document(0, 50, k * 100);
            s.px
        })
        .collect();
    let (mut enc, mut dec) = (Encoder::new(w as u16, h as u16), Decoder::new());
    let mut refs = 0;
    for round in 0..2 {
        // Back the second time: the screens seen last are the ones still in the ring.
        let order: Vec<&Vec<u8>> = if round == 0 { screens.iter().collect() } else { screens.iter().rev().collect() };
        for px in order {
            enc.paint_frame(px);
            let e = enc.encode(65);
            check(&mut dec, &e);
            assert_eq!(dec.pixels(), &px[..]);
            if round == 1 {
                refs += e.messages.iter().filter(|m| m[0] == FORMAT_REF).count();
            }
        }
    }
    assert!(refs > 0, "the screens seen last are still in the cache");
}

#[test]
fn a_whole_picture_alone_is_a_key_and_restarts_the_cache() {
    // Smaller than a block: nothing is cached, so an update of the whole desktop is one message.
    let mut s = Screen::new(24, 24);
    let (mut enc, mut dec) = (Encoder::new(24, 24), Decoder::new());
    let first = update(&mut enc, &mut dec, &s);
    assert_eq!(first.messages.len(), 1);
    let h = Header::parse(&first.messages[0]).unwrap();
    assert!(h.whole_picture() && h.key());
    s.fill(0, 0, 24, 24, [200, 10, 10]);
    let next = update(&mut enc, &mut dec, &s);
    let h = Header::parse(&next.messages[0]).unwrap();
    assert!(h.whole_picture());
    assert_eq!(h.flags, FLAG_LAST | FLAG_KEY, "the link may let it replace what waits, so it is a key");
    assert!(next.key);
}

#[test]
fn no_other_message_has_the_shape_of_a_whole_picture() {
    let mut s = Screen::new(640, 480);
    s.document(0, 30, 1);
    let (mut enc, mut dec) = (Encoder::new(640, 480), Decoder::new());
    for k in 2..8 {
        let e = update(&mut enc, &mut dec, &s);
        for m in &e.messages {
            let h = Header::parse(m).unwrap();
            assert!(!h.whole_picture() || h.key(), "{h:?}");
        }
        s.document(0, 30, k);
    }
}

#[test]
fn a_lost_message_is_noticed_and_a_key_repairs_it() {
    let mut s = Screen::new(320, 240);
    s.document(0, 15, 1);
    let (mut enc, mut dec) = (Encoder::new(320, 240), Decoder::new());
    update(&mut enc, &mut dec, &s);
    s.document(0, 15, 2);
    enc.paint_frame(&s.px);
    let lost = enc.encode(65);
    assert!(!lost.messages.is_empty());
    s.document(0, 15, 3);
    enc.paint_frame(&s.px);
    let next = enc.encode(65);
    assert!(matches!(dec.apply(&next.messages[0]), Err(DecodeError::Gap { .. })));
    // The window asks for a key.
    enc.request_key();
    assert!(enc.pending());
    let key = enc.encode(65);
    assert!(key.key && key.messages[0][1] & FLAG_KEY != 0);
    check(&mut dec, &key);
    assert_eq!(dec.pixels(), &s.px[..]);
}

#[test]
fn a_new_size_starts_with_a_key() {
    let mut s = Screen::new(320, 240);
    s.document(0, 15, 1);
    let (mut enc, mut dec) = (Encoder::new(320, 240), Decoder::new());
    update(&mut enc, &mut dec, &s);
    let mut s = Screen::new(400, 300);
    s.document(0, 18, 1);
    enc.resize(400, 300);
    let e = update(&mut enc, &mut dec, &s);
    assert!(e.key);
    assert_eq!(dec.size(), (400, 300));
}

#[test]
fn rectangles_are_painted_into_the_picture_and_clipped() {
    let mut enc = Encoder::new(64, 64);
    enc.encode(65);
    // A rectangle half outside the desktop: its inside part is the damage.
    let rgba = vec![200u8; 48 * 16 * 4];
    enc.paint(40, 8, 48, 16, &rgba);
    let e = enc.encode(65);
    let mut dec = Decoder::new();
    // The decoder needs the key first; check the damage's message instead.
    let h = Header::parse(&e.messages[0]).unwrap();
    assert_eq!((h.x, h.y, h.width, h.height), (32, 0, 32, 32), "the changed tiles");
    assert!(matches!(dec.apply(&e.messages[0]), Ok(_)), "a first message is taken");
}

/// Text antialiased in fine shades: 13 levels from the background towards the foreground, 15 apart in each channel, so
/// a palette holds it exactly and close shades merge at the low qualities.
fn fine_text(s: &mut Screen, top: usize, lines: usize, first: u64) {
    for l in 0..lines {
        let y = top + l * 16;
        s.fill(16, y, s.w - 32, 16, BG);
        let mut r = Rng((first + l as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for x in 16..s.w - 16 {
            for gy in 2..14 {
                let v = r.next();
                if v % 3 == 0 {
                    continue;
                }
                let k = (v >> 8) % 13;
                let c = [0, 1, 2].map(|i| (u64::from(BG[i]) + k * 15).min(255) as u8);
                s.fill(x, y + gy, 1, 1, c);
            }
        }
    }
}

/// An update at `quality` after the screen is painted whole; the window's picture follows it.
fn at_quality(enc: &mut Encoder, dec: &mut Decoder, s: &Screen, quality: u8) -> Encoded {
    enc.paint_frame(&s.px);
    let e = enc.encode(quality);
    check(dec, &e);
    e
}

/// The mean error per channel of the window's picture and the share of its pixels off by more than 16 in a channel.
fn error_of(dec: &Decoder, s: &Screen) -> (f64, f64) {
    let (mut sum, mut off) = (0u64, 0usize);
    for (a, b) in dec.pixels().chunks_exact(4).zip(s.px.chunks_exact(4)) {
        sum += (0..3).map(|i| u64::from(a[i].abs_diff(b[i]))).sum::<u64>();
        off += usize::from((0..3).any(|i| a[i].abs_diff(b[i]) > 16));
    }
    let n = s.px.len() / 4;
    (sum as f64 / (n * 3) as f64, off as f64 / n as f64)
}

#[test]
fn text_in_fine_shades_is_coarser_and_smaller_at_the_low_qualities_and_exact_again_when_the_link_recovers() {
    let mut s = Screen::new(640, 400);
    s.fill(0, 0, 640, 24, [60, 60, 70]);
    fine_text(&mut s, 40, 20, 1);
    let top = at_quality(&mut Encoder::new(640, 400), &mut Decoder::new(), &s, 85);
    for q in [85, 75, 65] {
        let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());
        let e = at_quality(&mut enc, &mut dec, &s, q);
        assert_eq!(dec.pixels(), &s.px[..], "exact at quality {q}");
        assert_eq!(e.bytes, top.bytes, "the palettes do not follow the quality from the start level up");
        assert!(!enc.coarser_than(85));
    }
    let mut sizes = Vec::new();
    for q in [55, 45] {
        let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());
        let e = at_quality(&mut enc, &mut dec, &s, q);
        assert_ne!(dec.pixels(), &s.px[..], "close shades merge at quality {q}");
        assert!(e.jpeg_bytes == 0 && e.palette_bytes > 0, "{e:?}");
        sizes.push(e.bytes);
    }
    assert!(sizes[0] * 10 < top.bytes * 8, "quality 55 is at least a fifth smaller: {sizes:?} against {}", top.bytes);
    assert!(sizes[1] <= sizes[0], "{sizes:?}");
    let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());
    at_quality(&mut enc, &mut dec, &s, 45);
    let (err, _) = error_of(&dec, &s);
    assert!(err > 0.0 && err < 8.0, "coarse, not wrong: mean error {err}");
    assert!(enc.coarser_than(85) && enc.coarser_than(55) && !enc.coarser_than(45));
    assert!(!enc.pending(), "nothing changed");
    assert!(enc.encode(45).messages.is_empty(), "still at quality 45: nothing to send");
    // The link allows quality 55, then 85: the window's picture sharpens without a change of the source.
    let mid = enc.encode(55);
    check(&mut dec, &mid);
    assert!(!mid.messages.is_empty() && !enc.coarser_than(55) && enc.coarser_than(65));
    let back = enc.encode(85);
    check(&mut dec, &back);
    assert_eq!(dec.pixels(), &s.px[..], "exact again at the top level");
    assert!(!enc.coarser_than(85));
    assert!(enc.encode(85).messages.is_empty(), "and then nothing more to send");
}

#[test]
fn subpixel_text_is_smaller_at_the_low_qualities_and_as_close_as_the_top_levels_after_the_link_recovers() {
    let mut s = Screen::new(640, 480);
    s.subpixel_document(0, 30, 1);
    let (mut te, mut td) = (Encoder::new(640, 480), Decoder::new());
    let top = at_quality(&mut te, &mut td, &s, 85);
    let top_error = error_of(&td, &s);
    let (mut enc, mut dec) = (Encoder::new(640, 480), Decoder::new());
    let low = at_quality(&mut enc, &mut dec, &s, 45);
    assert!(!formats(&low).contains(&FORMAT_JPEG), "{:?}", formats(&low));
    assert!(low.bytes * 10 < top.bytes * 8, "quality 45 is at least a fifth smaller: {} against {}", low.bytes, top.bytes);
    let low_error = error_of(&dec, &s);
    assert!(low_error.0 > top_error.0, "{low_error:?} {top_error:?}");
    let back = enc.encode(85);
    check(&mut dec, &back);
    let back_error = error_of(&dec, &s);
    assert!(back_error.0 <= top_error.0 * 1.2 + 0.01 && back_error.1 <= top_error.1 * 1.2 + 0.001, "{back_error:?} against the top level's {top_error:?}");
    assert!(!enc.coarser_than(85));
}

#[test]
fn coarse_tiles_moved_by_a_scroll_or_drawn_from_the_cache_sharpen_too() {
    let mut s = Screen::new(640, 400);
    let (mut enc, mut dec) = (Encoder::new(640, 400), Decoder::new());
    // A scroll at quality 45: the coarse lines move with the copy.
    for k in 1..6 {
        fine_text(&mut s, 0, 25, k);
        let e = at_quality(&mut enc, &mut dec, &s, 45);
        if k > 1 {
            assert_eq!(formats(&e)[0], FORMAT_COPY, "step {k}");
        }
    }
    // A menu opens and closes at quality 45: the closed menu's blocks come from the cache, as coarse as they were kept.
    let under = s.px.clone();
    s.fill(192, 96, 192, 160, [70, 74, 80]);
    at_quality(&mut enc, &mut dec, &s, 45);
    s.px = under.clone();
    let closed = at_quality(&mut enc, &mut dec, &s, 45);
    assert!(formats(&closed).contains(&FORMAT_REF), "{:?}", formats(&closed));
    assert_ne!(dec.pixels(), &s.px[..]);
    // The link recovers: the whole picture is exact.
    let back = enc.encode(85);
    check(&mut dec, &back);
    assert_eq!(dec.pixels(), &s.px[..], "exact again at the top level");
    // A block kept coarse is not drawn from the cache at the top level: the menu opens and closes exactly.
    s.fill(192, 96, 192, 160, [70, 74, 80]);
    at_quality(&mut enc, &mut dec, &s, 85);
    s.px = under;
    at_quality(&mut enc, &mut dec, &s, 85);
    assert_eq!(dec.pixels(), &s.px[..], "exact after the menu closed at the top level");
}
