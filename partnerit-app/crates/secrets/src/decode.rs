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
    /// `original`: the length of the text to decode. The buffer never has to move, which would leave its content behind:
    /// decoding makes a text shorter, and the two line breaks that [`escapes`] adds to a string at least four bytes long,
    /// with an escape in it, add a quarter at most.
    fn new(original: usize) -> Decoded {
        Decoded { text: Zeroizing::new(Vec::with_capacity(original + original / 4)), pieces: Vec::new(), original }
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
