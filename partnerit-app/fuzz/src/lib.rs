//! What the targets share: taking an input apart into settings and a payload, and cutting a payload into chunks.

/// Reads settings from the front of an input. An input that ends early gives zeros, so every input is a valid one.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Cuts `bytes` into chunks of 1 to `longest` bytes; `seed` decides where (xorshift). A seed of 0 cuts after every byte.
pub fn chunks(bytes: &[u8], seed: u16, longest: usize) -> impl Iterator<Item = &[u8]> {
    let mut state = u32::from(seed) << 8 | 1;
    let mut rest = bytes;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let n = if seed == 0 { 1 } else { 1 + state as usize % longest }.min(rest.len());
        let (chunk, behind) = rest.split_at(n);
        rest = behind;
        Some(chunk)
    })
}
