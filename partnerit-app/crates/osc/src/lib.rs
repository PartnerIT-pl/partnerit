//! What a terminal's output goes through before the emulator: the bound on one operating system command (OSC: `ESC ]` up to
//! BEL or `ESC \`), and the hold on a character cut by the end of a chunk ([`WholeCharacters`]). Shared by the two screen
//! models: the core's (`partnerit-pty`) and the guard's (`partnerit-term-proto`). Both feed the `vt100` emulator, whose parser
//! (`vte`) keeps the whole command until its end, which the program writing to the terminal decides. A crate of its own
//! because neither of the two should depend on the other.

use std::borrow::Cow;

/// The most bytes of one operating system command that reach the emulator (and at most one chunk more, when the command
/// starts and grows past this in the same chunk). A window title or a link is a few hundred bytes, and of the large ones
/// (a copied text, a picture) the models use nothing.
pub const OSC_MAX: usize = 64 * 1024;

/// Follows the chunks given to one emulator and leaves out the bytes of a command beyond [`OSC_MAX`]. The text after the
/// command is read as always.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OscBound(At);

/// Where the last chunk ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum At {
    /// Not inside a command.
    #[default]
    No,
    /// After an ESC: the next byte says what it starts.
    Escape,
    /// Inside a command that has this many bytes so far.
    Inside(usize),
}

/// The bytes that end an operating system command in `vte`: BEL, CAN, SUB, and ESC (the start of `ESC \`).
fn ends(b: u8) -> bool {
    matches!(b, 0x07 | 0x18 | 0x1A | 0x1B)
}

/// Where `bytes` end, for a chunk that starts after an ESC (`escape`) or in plain text. Only the last ESC matters: an
/// ESC starts a new sequence wherever it stands.
fn at_the_end(bytes: &[u8], escape: bool) -> At {
    let rest = match bytes.iter().rposition(|&b| b == 0x1B) {
        Some(i) => &bytes[i + 1..],
        None if escape => bytes,
        None => return At::No,
    };
    // `vte` carries out a control character between the ESC and the next byte, ignores DEL and every byte above it, and waits
    // on in both cases; CAN and SUB cancel.
    match rest.iter().position(|&b| (0x20..0x7F).contains(&b) || matches!(b, 0x18 | 0x1A)) {
        None => At::Escape,
        Some(i) if rest[i] == b']' && !rest[i + 1..].iter().any(|&b| ends(b)) => At::Inside(rest.len() - i - 1),
        Some(_) => At::No,
    }
}

impl OscBound {
    /// What the emulator gets of the next chunk.
    pub fn bound<'a>(&mut self, mut bytes: Cow<'a, [u8]>) -> Cow<'a, [u8]> {
        if let At::Inside(before) = self.0 {
            let end = bytes.iter().position(|&b| ends(b));
            let inside = end.unwrap_or(bytes.len());
            let keep = OSC_MAX.saturating_sub(before).min(inside);
            if keep < inside {
                bytes.to_mut().drain(keep..inside);
            }
            if end.is_none() {
                self.0 = At::Inside(before.saturating_add(inside));
                return bytes;
            }
        }
        self.0 = at_the_end(&bytes, self.0 == At::Escape);
        bytes
    }
}

/// Gives the emulator whole characters: the first bytes of one that the end of a chunk cut wait for the next chunk.
///
/// `vte` 0.15 can complete such a character itself, but then it drops the one behind it when a third one is cut by the four
/// bytes it looks at: `ą`, a space and `ó` came without the space when a chunk ended inside the `ą`. Nothing is shown later
/// because of the hold: the emulator draws no part of a character either.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WholeCharacters {
    held: [u8; 3],
    len: usize,
}

/// How many bytes at the end of `bytes` are the start of a character whose end is missing.
fn cut_character(bytes: &[u8]) -> usize {
    let cut = |n: &usize| {
        let tail = &bytes[bytes.len() - n..];
        tail[0] >= 0xC0 && std::str::from_utf8(tail).is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
    };
    (1..=bytes.len().min(3)).find(cut).unwrap_or(0)
}

impl WholeCharacters {
    /// What the emulator gets of the next chunk.
    pub fn take<'a>(&mut self, mut bytes: Cow<'a, [u8]>) -> Cow<'a, [u8]> {
        if self.len > 0 {
            bytes.to_mut().splice(..0, self.held[..self.len].iter().copied());
        }
        self.len = cut_character(&bytes);
        let whole = bytes.len() - self.len;
        self.held[..self.len].copy_from_slice(&bytes[whole..]);
        match bytes {
            Cow::Borrowed(b) => Cow::Borrowed(&b[..whole]),
            Cow::Owned(mut b) => {
                b.truncate(whole);
                Cow::Owned(b)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_character_cut_by_the_end_of_a_chunk_comes_whole() {
        let text = "ą ó 日本 👩x".as_bytes();
        for n in 0..=text.len() {
            let mut w = WholeCharacters::default();
            let parts = [w.take(Cow::Borrowed(&text[..n])).into_owned(), w.take(Cow::Borrowed(&text[n..])).into_owned()];
            assert!(parts.iter().all(|p| std::str::from_utf8(p).is_ok()), "cut at {n}");
            assert_eq!(parts.concat(), text);
        }
        // Byte by byte, and bytes that start no character go on at once.
        let mut w = WholeCharacters::default();
        assert_eq!(text.iter().flat_map(|b| w.take(Cow::Borrowed(&[*b])).into_owned()).collect::<Vec<_>>(), text);
        for broken in [b"a\x85".as_slice(), b"\xC3(", b"\xFF", b"\xED\xA0", b"\xF5", b"\xE6\x9C\x1B"] {
            assert_eq!(&*w.take(Cow::Borrowed(broken)), broken);
        }
    }

    #[test]
    fn a_command_without_an_end_is_cut_and_what_follows_it_is_not() {
        let part = vec![b'x'; 4096];
        // Every way the start of the command can be split between chunks, and a control character or a byte that is not
        // ASCII inside it.
        for start in [&[b"\x1b]0;t".as_slice()][..], &[b"\x1b", b"]0;t"], &[b"\x1b]", b"0;t"], &[b"\x1b\r", b"\n]0;t"], &[b"\x1b[1m\x1b]52;c;"], &[b"\x1b\x80]0;t"], &[b"\x1b\xc3", b"\xa9]0;t"]] {
            for end in [b"\x07".as_slice(), b"\x1b\\", b"\x18"] {
                let mut o = OscBound::default();
                for s in start {
                    assert_eq!(&*o.bound(Cow::Borrowed(s)), *s);
                }
                let passed: usize = (0..100).map(|_| o.bound(Cow::Borrowed(&part)).len()).sum();
                assert!(passed <= OSC_MAX && passed > OSC_MAX - 4096, "{passed} bytes for {start:?}");
                let last = [b"xx", end, b"after"].concat();
                assert_eq!(&*o.bound(Cow::Borrowed(&last)), [end, b"after"].concat());
                assert_eq!(o, OscBound::default());
            }
        }
    }

    #[test]
    fn everything_else_passes_whole() {
        let part = vec![b'x'; 4096];
        let mut o = OscBound::default();
        for start in [b"".as_slice(), b"\x1b[31m\x1b]0;title\x07", b"\x1b]0;title\x1b\\", b"\x1b(B", b"\x1bP1$r", b"\x1b_G"] {
            o.bound(Cow::Borrowed(start));
            assert!((0..100).all(|_| o.bound(Cow::Borrowed(&part)).len() == part.len()), "{start:?}");
        }
    }
}
