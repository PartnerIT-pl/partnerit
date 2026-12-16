//! Secrets written in another form: a decoded copy of a whole text and the way back from it to the original bytes.
//!
//! `detect::whole` scans the text itself and then, when there is something to decode, the copy with the same rules. A hit
//! in the copy is widened to everything in the original that it was decoded from, so the marker never leaves half an
//! escape behind. A hit of the text itself keeps its rule; where both overlap they become one (`detect::join`).
//!
//! # Escapes ([`escapes`])
//!
//! - `\uXXXX` (surrogate pairs included) and `\/`, anywhere: `ConvertTo-Json` of Windows PowerShell writes `&`, `<`, `>`
//!   and `'` as `\u0026` and so on, PHP writes every `/` as `\/`, which hides the password of a URL;
//! - `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`, `&#38;`, `&#x26;`, anywhere;
//! - the other escapes of JSON (`\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`) only between double quotes. A private key in a
//!   JSON string does not need them (its rule reads `\n`), but a configuration file or a JSON document in a JSON string
//!   does: `"password: x\nhost: y"` and `"{\"password\":\"x\"}"` (AWS `SecretString`, the last applied configuration of
//!   Kubernetes, `docker inspect`) were not found. Outside quotes `\n` and `\t` are mostly parts of Windows paths. A string
//!   with an `\n` stands on lines of its own in the copy, because many rules look for the start or the end of a line.
//!
//! One level only: what an escape decodes to is not decoded again (`\\u0041` is the text `\u0041`).
//!
//! # UTF-16LE ([`utf16`])
//!
//! Windows PowerShell writes it by default (`>`, `Out-File`). Clipboard text of a desktop session arrives converted
//! (`partnerit-rdp`), and so does the output of a command, but not
//! - a file of the session's share: its bytes go through `String::from_utf8_lossy` (`partnerit-rdp-tools`, `read`), which
//!   keeps a NUL after every ASCII character and makes the byte order mark and every byte from 0x80 up a U+FFFD;
//! - a file without a byte order mark that `Get-Content`, `type` or an agent's own tool printed: the same NULs, between
//!   lines of ordinary text, with the line breaks of the program that printed it.
//!
//! So the text is not taken as a whole, by its byte order mark or its share of zeros. A stretch starts where
//! [`RUN`] ASCII characters in a row each have a NUL behind them, which no other text or number format has, and goes on as
//! long as that holds; other characters in between are decoded when ASCII follows soon ([`FOREIGN`]). The rest of the
//! text is copied as it is. Big-endian text with ASCII content has the same NULs, one byte later, and is read the same way.
//!
//! This is the character set of the text, not an encoding inside it, so it comes first: a JSON file in UTF-16 is
//! converted, and the result is searched like any other text, escapes included.

use std::ops::Range;

use zeroize::Zeroizing;

/// A decoded copy of a text. Zeroed on drop: it may hold a secret in plain form.
pub(crate) struct Decoded {
    pub text: Zeroizing<Vec<u8>>,
    pieces: Vec<Piece>,
    /// Length of the original.
    original: usize,
}

/// A part of the copy, up to the start of the next one.
struct Piece {
    /// Where it starts in the copy and in the original.
    copy: usize,
    original: usize,
    /// How many bytes of the original stand for one byte of the copy; 0: the piece stands for its original as a whole.
    stride: usize,
}

impl Decoded {
    /// `original`: the length of the text to decode. The buffer never has to move, which would leave its content behind.
    /// Escapes are longer than what they stand for, and the two line breaks that [`escapes`] adds to a string (at least
    /// four bytes long, with an escape in it) add a quarter at most. UTF-16 has two bytes for an ASCII character and, at
    /// worst, 2 for 3 in the characters between (`FOREIGN`), which adds less than a half.
    fn new(original: usize) -> Decoded {
        Decoded { text: Zeroizing::new(Vec::with_capacity(original + original / 2)), pieces: Vec::new(), original }
    }

    /// Appends `bytes`, which stand for the original from `at` on. Empty pieces are left out.
    fn push(&mut self, bytes: &[u8], at: usize, stride: usize) {
        if !bytes.is_empty() {
            self.pieces.push(Piece { copy: self.text.len(), original: at, stride });
            self.text.extend_from_slice(bytes);
        }
    }

    fn push_char(&mut self, c: char, at: usize) {
        self.push(c.encode_utf8(&mut [0; 4]).as_bytes(), at, 0);
    }

    /// The bytes of the original that `range` of the copy (not empty) was decoded from.
    pub(crate) fn original(&self, range: &Range<usize>) -> Range<usize> {
        let place = |byte: usize| {
            let i = self.pieces.partition_point(|p| p.copy <= byte) - 1;
            let p = &self.pieces[i];
            match p.stride {
                0 => p.original..self.pieces.get(i + 1).map_or(self.original, |next| next.original),
                n => p.original + (byte - p.copy) * n..p.original + (byte - p.copy + 1) * n,
            }
        };
        place(range.start).start..place(range.end - 1).end
    }
}

/// The copy of `text` without its escapes (see the module documentation), or `None` when it has none.
pub(crate) fn escapes(text: &[u8]) -> Option<Decoded> {
    // The cheap test: most texts have no escape, and `&` and `\` alone (a URL, a Windows path) are none.
    memchr::memchr2_iter(b'\\', b'&', text).find(|&p| escape(text, p, true).is_some())?;
    let mut out = Decoded::new(text.len());
    let (mut copied, mut at, mut quoted, mut lines) = (0, 0, false, false);
    while let Some(next) = next_special(text, at, quoted) {
        match text[next] {
            b'"' => {
                if !quoted {
                    lines = has_lines(&text[next + 1..]);
                }
                if lines {
                    out.push(&text[copied..next], copied, 1);
                    out.push(if quoted { b"\n\"" } else { b"\"\n" }, next, 0);
                    copied = next + 1;
                }
                (quoted, at) = (!quoted, next + 1);
            }
            // A JSON string does not span lines, so a lone quote (`5" disk`) counts for its line only.
            b'\n' => (quoted, at) = (false, next + 1),
            _ => match escape(text, next, quoted) {
                Some((c, len)) => {
                    out.push(&text[copied..next], copied, 1);
                    out.push_char(c, next);
                    (copied, at) = (next + len, next + len);
                }
                None => at = next + 1,
            },
        }
    }
    if copied == 0 {
        return None;
    }
    out.push(&text[copied..], copied, 1);
    Some(out)
}

/// So many ASCII characters in a row, each followed by a NUL, start a stretch of UTF-16.
const RUN: usize = 4;
/// So many other characters may stand between ASCII in a stretch; behind more of them the stretch ends.
const FOREIGN: usize = 32;

/// One byte of a text that was bytes once; `None` for U+FFFD, which `from_utf8_lossy` puts in place of a byte.
#[derive(Clone, Copy, PartialEq)]
struct Byte(Option<u8>, usize);

fn byte(text: &[u8], at: usize) -> Option<Byte> {
    let rest = text.get(at..).filter(|r| !r.is_empty())?;
    Some(if rest.starts_with("\u{fffd}".as_bytes()) { Byte(None, 3) } else { Byte(Some(rest[0]), 1) })
}

/// The code unit at `at` and its length in the text. A unit with an unknown byte is U+FFFD.
fn code_unit(text: &[u8], at: usize) -> Option<(u16, usize)> {
    let low = byte(text, at)?;
    let high = byte(text, at + low.1)?;
    let unit = match (low.0, high.0) {
        (Some(l), Some(h)) => u16::from_le_bytes([l, h]),
        _ => 0xfffd,
    };
    Some((unit, low.1 + high.1))
}

/// Whether an ASCII character with a NUL behind it stands at `at`. Not NUL itself: zeros are no text.
fn wide_ascii(text: &[u8], at: usize) -> bool {
    matches!(text.get(at..at + 2), Some([1..=0x7f, 0]))
}

/// The copy of `text` with its stretches of UTF-16LE as UTF-8 (see the module documentation), or `None` without one.
pub(crate) fn utf16(text: &[u8]) -> Option<Decoded> {
    let mut out: Option<Decoded> = None;
    let (mut copied, mut at) = (0, 0);
    while let Some(nul) = memchr::memchr(0, &text[at..]).map(|i| at + i) {
        // `at` is behind everything already looked at.
        let start = nul.max(at + 1) - 1;
        if start + 1 != nul || !(0..RUN).all(|i| wide_ascii(text, start + 2 * i)) {
            at = nul + 1;
            continue;
        }
        let out = out.get_or_insert_with(|| Decoded::new(text.len()));
        out.push(&text[copied..start], copied, 1);
        at = stretch(text, start, out);
        copied = at;
    }
    let mut out = out?;
    out.push(&text[copied..], copied, 1);
    Some(out)
}

/// Decodes the stretch that starts at `at`; returns where it ends.
fn stretch(text: &[u8], mut at: usize, out: &mut Decoded) -> usize {
    loop {
        let ascii = (0..).take_while(|i| wide_ascii(text, at + 2 * i)).count();
        if ascii > 0 {
            out.pieces.push(Piece { copy: out.text.len(), original: at, stride: 2 });
            out.text.extend(text[at..at + 2 * ascii].iter().step_by(2));
            at += 2 * ascii;
        }
        let end = foreign(text, at);
        if end == at {
            return at;
        }
        while at < end {
            let Some((first, mut len)) = code_unit(text, at) else { break };
            let mut c = char::from_u32(u32::from(first));
            if let Some((second, more)) = code_unit(text, at + len).filter(|_| c.is_none()) {
                if let Some(Ok(pair)) = char::decode_utf16([first, second]).next() {
                    (c, len) = (Some(pair), len + more);
                }
            }
            out.push_char(c.unwrap_or(char::REPLACEMENT_CHARACTER), at);
            at += len;
        }
    }
}

/// The end of the characters other than ASCII at `at`, or `at` when the stretch ends here: no two ASCII characters follow
/// soon, or something stands in between that is not text in UTF-16, such as the line break of a program that printed the
/// file line by line (`\r\n` without NULs).
fn foreign(text: &[u8], at: usize) -> usize {
    let mut end = at;
    for _ in 0..FOREIGN {
        match code_unit(text, end) {
            Some((unit, len)) if !unit.to_le_bytes().iter().all(|b| matches!(b, 0 | b'\t' | b'\r' | b'\n')) => end += len,
            _ => return at,
        }
        if wide_ascii(text, end) && wide_ascii(text, end + 2) {
            return end;
        }
    }
    at
}

/// Whether the JSON string that starts here (behind its quote) holds an `\n`.
fn has_lines(string: &[u8]) -> bool {
    let mut at = 0;
    while let Some(i) = string.get(at..).and_then(|s| memchr::memchr3(b'\\', b'"', b'\n', s)) {
        match &string[at + i..] {
            [b'\\', b'n', ..] => return true,
            [b'\\', ..] => at += i + 2,
            _ => return false,
        }
    }
    false
}

/// The next byte at or after `at` that can matter. A line break matters only between quotes.
fn next_special(text: &[u8], at: usize, quoted: bool) -> Option<usize> {
    let rest = text.get(at..)?;
    let escape = |b: &u8| matches!(b, b'\\' | b'&' | b'"') || (quoted && *b == b'\n');
    if quoted { rest.iter().position(escape) } else { memchr::memchr3(b'\\', b'&', b'"', rest) }.map(|i| at + i)
}

/// The character that the escape at `p` stands for, and the length of the escape. `quoted`: between double quotes.
fn escape(text: &[u8], p: usize, quoted: bool) -> Option<(char, usize)> {
    let rest = &text[p..];
    if rest[0] == b'&' {
        return entity(rest);
    }
    let c = match *rest.get(1)? {
        b'u' => return unicode(rest),
        b'/' => '/',
        c @ (b'"' | b'\\') if quoted => char::from(c),
        b'n' if quoted => '\n',
        b'r' if quoted => '\r',
        b't' if quoted => '\t',
        b'b' if quoted => '\u{8}',
        b'f' if quoted => '\u{c}',
        _ => return None,
    };
    Some((c, 2))
}

/// `\uXXXX`, or two of them that make a surrogate pair. Half a pair becomes U+FFFD.
fn unicode(text: &[u8]) -> Option<(char, usize)> {
    let unit = |t: &[u8]| {
        let digits = t.strip_prefix(b"\\u")?.get(..4)?;
        digits.iter().try_fold(0, |n, d| Some(n * 16 + char::from(*d).to_digit(16)?))
    };
    let first = unit(text)?;
    if (0xd800..0xdc00).contains(&first) {
        if let Some(second) = unit(&text[6..]).filter(|s| (0xdc00..0xe000).contains(s)) {
            return Some((char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00))?, 12));
        }
    }
    Some((char::from_u32(first).unwrap_or(char::REPLACEMENT_CHARACTER), 6))
}

/// `&name;`, `&#38;` or `&#x26;`.
fn entity(text: &[u8]) -> Option<(char, usize)> {
    // The longest form is `&#x10FFFF;` with a few leading zeros.
    let end = text.iter().take(12).position(|c| *c == b';')?;
    let c = match &text[1..end] {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        b"nbsp" => ' ',
        [b'#', b'x' | b'X', hex @ ..] => number(hex, 16)?,
        [b'#', decimal @ ..] => number(decimal, 10)?,
        _ => return None,
    };
    Some((c, end + 1))
}

/// Digits only: `from_str_radix` would also take a sign.
fn number(digits: &[u8], radix: u32) -> Option<char> {
    if digits.is_empty() {
        return None;
    }
    char::from_u32(digits.iter().try_fold(0u32, |n, d| n.checked_mul(radix)?.checked_add(char::from(*d).to_digit(radix)?))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy(text: &str) -> String {
        escapes(text.as_bytes()).map_or_else(|| "-".into(), |d| String::from_utf8(d.text.to_vec()).unwrap())
    }

    #[test]
    fn escapes_are_decoded_once() {
        for (text, decoded) in [
            (r"a\u0026b\/c", "a&b/c"),
            (r"\ud83d\ude00", "😀"),
            (r"\ud83dx \ude00 \ud83d\u0041", "\u{fffd}x \u{fffd} \u{fffd}A"),
            ("&lt;a&gt;&amp;&quot;&apos;&nbsp;&#65;&#x42;&#X43;", "<a>&\"' ABC"),
            ("&amp;lt;", "&lt;"),
            (r#"{"a":"x\ny\t\"z\" \\u0041 \\n"}"#, "{\"a\":\"\nx\ny\t\"z\" \\u0041 \\n\n\"}"),
            (r#""\n""#, "\"\n\n\n\""),
            (r#"{"a\tb":"c\\n"}"#, "{\"a\tb\":\"c\\n\"}"),
            // Outside quotes these are parts of a path; a lone quote ends with its line.
            (r"C:\new\temp\file", "-"),
            ("5\" disk\nC:\\new \\/", "5\" disk\nC:\\new /"),
            (r"\u00g0 \u12 &unknown; &#; &#x; &#xzz; &#1114112; &#+65; & ; \", "-"),
        ] {
            assert_eq!(copy(text), decoded, "{text}");
        }
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn utf16_is_found_by_its_zeros() {
        let copy = |t: &[u8]| utf16(t).map(|d| String::from_utf8_lossy(&d.text).into_owned());
        let all = "pass ąęzażółć 😀 中文 end\r\n";
        assert_eq!(copy(&wide(all)).as_deref(), Some(all));
        // What `from_utf8_lossy` leaves of it: 0xf3 (ó), 0x87 (in 文) and bytes of the surrogates are gone.
        let lossy = String::from_utf8_lossy(&wide(all)).into_owned();
        let c = copy(lossy.as_bytes()).unwrap();
        assert!(c.starts_with("pass ąęzaż\u{fffd}łć ") && c.ends_with(" 中\u{fffd} end\r\n"), "{c}");
        // Inside other text, and with the line breaks of the program that printed it.
        let mixed = [b"$ type a\n", &wide("ab: cd")[..], b"\r\n", &wide("ef=gh")[..], b"\r\n$ exit\n"].concat();
        assert_eq!(copy(&mixed).as_deref(), Some("$ type a\nab: cd\r\nef=gh\r\n$ exit\n"));
        // Big-endian.
        let big: Vec<u8> = "\npassword=x\n".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(copy(&big).as_deref(), Some("\0\npassword=x\n"));
        for none in [&b"plain"[..], b"", b"\0", b"a\0b\0c\0d", &[0; 64], b"a\0b\0c\0\0\0d\0", &(0u32..90).flat_map(u32::to_le_bytes).collect::<Vec<_>>()] {
            assert_eq!(copy(none), None, "{none:?}");
        }
    }

    #[test]
    fn utf16_ranges_lead_back_to_whole_units() {
        let text = [b"x ", &wide("abcd ż😀e fg")[..], b" y"].concat();
        let d = utf16(&text).unwrap();
        let find = |s: &str| {
            let at = memchr::memmem::find(&d.text, s.as_bytes()).unwrap();
            d.original(&(at..at + s.len()))
        };
        assert_eq!(text[find("bc")], wide("bc"));
        assert_eq!(text[find("ż😀e")], wide("ż😀e"));
        assert_eq!(find("x a"), 0..4);
        assert_eq!(text[find("g y")], *b"g\0 y");
    }

    #[test]
    fn ranges_lead_back_to_whole_escapes() {
        let text = r"ab\u0026cd&lt;ż\/";
        let d = escapes(text.as_bytes()).unwrap();
        assert_eq!(&d.text[..], "ab&cd<ż/".as_bytes());
        let back = |r: Range<usize>| &text[d.original(&r)];
        assert_eq!(back(0..2), "ab");
        assert_eq!(back(2..3), r"\u0026");
        assert_eq!(back(1..4), r"b\u0026c");
        assert_eq!(back(4..6), "d&lt;");
        assert_eq!(back(6..9), r"ż\/");
        assert_eq!(back(0..9), text);
    }
}
