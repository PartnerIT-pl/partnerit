//! The bound on an operating system command (a window title, a link) that a remote program never ends.
//!
//! - The emulator shows the same screen with the bound as without it.
//! - No command that reaches the emulator is longer than the bound and one chunk.
//!
//! In the input, 0xFF and a count stand for a long run of one letter, so that a small input passes the bound of 64 KiB.
#![no_main]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::{chunks, Input};
use partnerit_osc::{OscBound, WholeCharacters, OSC_MAX};

const LONGEST_CHUNK: usize = 8 * 1024;

#[derive(Default)]
struct Titles {
    longest: usize,
}

impl vt100::Callbacks for Titles {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.longest = self.longest.max(title.len());
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let seed = input.u16().max(1);
    let mut bytes = Vec::new();
    while !input.is_empty() && bytes.len() < 2 * OSC_MAX {
        match input.byte() {
            0xFF => bytes.resize(bytes.len() + usize::from(input.byte()) * 512, b'x'),
            b => bytes.push(b),
        }
    }

    let size = || (24.try_into().unwrap(), 80.try_into().unwrap());
    let mut plain = vt100::Parser::new(size().0, size().1, 0);
    let mut bounded = vt100::Parser::new_with_callbacks(size().0, size().1, 0, Titles::default());
    let (mut bound, mut characters) = (OscBound::default(), WholeCharacters::default());
    for chunk in chunks(&bytes, seed, LONGEST_CHUNK) {
        let whole = characters.take(Cow::Borrowed(chunk));
        plain.process(&whole);
        let kept = bound.bound(Cow::Borrowed(&whole));
        assert!(kept.len() <= whole.len());
        bounded.process(&kept);
    }
    assert_eq!(plain.screen().state_formatted(), bounded.screen().state_formatted());
    assert!(bounded.callbacks().longest <= OSC_MAX + LONGEST_CHUNK);
});
