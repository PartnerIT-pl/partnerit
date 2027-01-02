//! The coding of a remote desktop's picture (RDP, VNC, web) for the window.
//!
//! The rectangles and pixels are the remote side's. After every update the window's picture is the remote one: exactly for a
//! picture of few colours at the upper qualities, within the documented tolerance at the lower ones. No message draws outside
//! the desktop or uses a block the window does not hold.
#![no_main]

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::Input;
use partnerit_picture::{DecodeError, Decoder, Encoder};

/// A quality of each kind, and the largest difference in a channel that it allows (`TOLERANCE` in `encode.rs`).
const QUALITIES: [(u8, u8); 4] = [(85, 0), (65, 0), (55, 16), (45, 32)];

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let (mut width, mut height) = (1 + u16::from(input.byte()), 1 + u16::from(input.byte()));
    let many_colours = input.byte() & 1 == 1;
    let mut palette = [[0u8; 3]; 16];
    for c in palette.iter_mut() {
        *c = [input.byte(), input.byte(), input.byte()];
    }

    let mut encoder = Encoder::new(width, height);
    let mut window = Decoder::new();
    let blank = |w: u16, h: u16| vec![0u8; usize::from(w) * usize::from(h) * 4];
    let mut desktop = blank(width, height);
    for _ in 0..48 {
        if input.is_empty() {
            break;
        }
        match input.byte() % 8 {
            0 => encoder.request_key(),
            1 => {
                (width, height) = (1 + u16::from(input.byte()), 1 + u16::from(input.byte()));
                encoder.resize(width, height);
                desktop = blank(width, height);
            }
            2 => {
                // The whole picture moved up or down: a scroll.
                let (by, row) = (usize::from(input.byte()) % usize::from(height), usize::from(width) * 4);
                if input.byte() & 1 == 0 { desktop.rotate_left(by * row) } else { desktop.rotate_right(by * row) }
                encoder.paint_frame(&desktop);
            }
            _ => {
                let (x, y) = (u16::from(input.byte()), u16::from(input.byte()));
                let (w, h) = (u16::from(input.byte()), u16::from(input.byte()));
                let (a, b, step) = (input.byte(), input.byte(), usize::from(input.byte() % 64) + 1);
                let mut pixels = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
                for i in 0..usize::from(w) * usize::from(h) {
                    let c = if many_colours {
                        [(i % 251) as u8, (i / 7) as u8 ^ a, (i / step) as u8 ^ b]
                    } else {
                        palette[usize::from(if i / step % 2 == 0 { a } else { b }) % 16]
                    };
                    pixels.extend([c[0], c[1], c[2], 255]);
                }
                encoder.paint(x, y, w, h, &pixels);
                for row in 0..usize::from(h.min(height.saturating_sub(y))) {
                    let n = usize::from(w.min(width.saturating_sub(x))) * 4;
                    let to = ((usize::from(y) + row) * usize::from(width) + usize::from(x)) * 4;
                    let from = row * usize::from(w) * 4;
                    if n > 0 {
                        desktop[to..to + n].copy_from_slice(&pixels[from..from + n]);
                    }
                }
            }
        }
        // Several rectangles may come before an update.
        if input.byte() & 1 == 1 {
            continue;
        }
        let (quality, tolerance) = QUALITIES[usize::from(input.byte() % 4)];
        let update = encoder.encode(quality);
        for (i, m) in update.messages.iter().enumerate() {
            match window.apply(m) {
                Ok(h) => assert_eq!(h.last(), i + 1 == update.messages.len()),
                // The decoder of the tests draws no JPEG; the message itself was in order.
                Err(DecodeError::Jpeg) => assert!(many_colours, "a JPEG for 16 colours"),
                Err(e) => panic!("message {i}: {e:?}"),
            }
        }
        if !many_colours && !update.messages.is_empty() {
            assert_eq!(window.size(), (width, height));
            let off = window.pixels().chunks_exact(4).zip(desktop.chunks_exact(4)).position(|(a, b)| (0..3).any(|i| a[i].abs_diff(b[i]) > tolerance));
            assert_eq!(off, None, "the pixel differs by more than {tolerance} at quality {quality}");
        }
    }
});
