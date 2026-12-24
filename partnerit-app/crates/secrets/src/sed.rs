//! The parts of a substitution, `s/password=.*/password=…/g`, for the assignment rules.
//!
//! Its delimiters stand where the rules want the start of a line, a space or a quote in front of a key, and end no value for them. So
//! each part is a text of its own: the pattern (which may name the old password) and the replacement (which holds the new one).
//! With a reference to a group the key stands in the pattern alone: `s/\(password=\).*/\1…/`.
//!
//! No parser of regular expressions: a delimiter inside `[…]`, which sed takes as it is, only gives one part more.

use std::ops::Range;
use std::sync::OnceLock;

use regex::bytes::Regex;

/// The most parts read behind one `s/`: the pattern in up to three pieces, the replacement, the flags.
const MAX_PARTS: usize = 5;

/// One part of a substitution, as a range of the line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// A text to read as a line.
    Line(Range<usize>),
    /// The text behind a reference to a group that ends with the name of a credential.
    Value(Range<usize>),
}

/// The substitutions of `line`. Every part begins behind another delimiter, and each byte is in at most [`MAX_PARTS`] of them for
/// each delimiter character.
pub(crate) fn parts(line: &[u8]) -> Vec<Part> {
    let mut out = Vec::new();
    // Where the last part read for a delimiter starts: the parts of the next `s/` behind it may be the same.
    let mut last = [0usize; 128];
    for i in memchr::memchr_iter(b's', line) {
        let Some(&d) = line.get(i + 1) else { break };
        // An address may stand in front: `3s/…`, `/x/s/…`.
        let word = i > 0 && (line[i - 1].is_ascii_alphabetic() || matches!(line[i - 1], b'_' | b'-' | b'.' | b'\\'));
        // "the shop's, …" is prose.
        let owner = i > 1 && line[i - 1] == b'\'' && line[i - 2].is_ascii_alphabetic() && matches!(d, b',' | b':' | b'!');
        // "took 2s, token: valid" is a duration. An address in front of `s` with one of these delimiters is given up for it.
        let duration = i > 0 && line[i - 1].is_ascii_digit() && matches!(d, b',' | b':' | b'!' | b'%' | b'+');
        // "h, m, s, …" is a list; in quotes a command may go on with a space.
        let quoted = i > 0 && matches!(line[i - 1], b'"' | b'\'');
        let list = !quoted && matches!(d, b',' | b':') && line.get(i + 2).is_some_and(u8::is_ascii_whitespace);
        if word || owner || duration || list || !matches!(d, b'/' | b'|' | b'#' | b',' | b'@' | b'!' | b'%' | b'~' | b'+' | b':') {
            continue;
        }
        let mut start = i + 2;
        // Whether a group so far ends with the name of a credential, and whether what joins it to the value is in the group too.
        let mut keyed: Option<bool> = None;
        // Whether the replacement stands behind the name without a reference: `\K` and look-behind of Perl.
        let mut kept = false;
        for n in 0..MAX_PARTS {
            let end = delimiter(line, start, d);
            // No substitution without an end of its pattern.
            if n == 0 && end.is_none() {
                break;
            }
            let part = start..end.unwrap_or(line.len());
            let text = &line[part.clone()];
            if start > last[usize::from(d)] {
                last[usize::from(d)] = start;
                // What the rules do not take for the start of a line.
                let skip = if n == 0 { anchor().find(text).map_or(0, |m| m.end()) } else { 0 };
                out.push(Part::Line(start + skip..part.end));
            }
            if n > 0 && kept {
                out.push(Part::Value(start..start + value_len(text)));
                kept = false;
            } else if let Some((joined, r)) = keyed.zip(reference().captures(text)) {
                let from = r.get_match().end();
                if joined || r.get(1).is_some() {
                    out.push(Part::Value(start + from..start + from + value_len(&text[from..])));
                }
            }
            if let Some(c) = group().captures(text) {
                let joined = c.get(1).is_some();
                keyed = Some(joined);
                kept = n == 0 && joined && (c.get_match().as_bytes().ends_with(b"K") || memchr::memmem::find(text, b"(?<=").is_some());
            }
            match end {
                Some(e) => start = e + 1,
                None => break,
            }
        }
    }
    out
}

/// The next `d` in `line` from `from` on that no backslash stands in front of.
fn delimiter(line: &[u8], from: usize, d: u8) -> Option<usize> {
    let mut i = from;
    while let Some(n) = memchr::memchr2(d, b'\\', line.get(i..)?) {
        i += n;
        if line[i] == d {
            return Some(i);
        }
        i += 2;
    }
    None
}

/// The value behind a reference: to the end of the part, a quote, or the next reference.
fn value_len(v: &[u8]) -> usize {
    (0..v.len()).find(|i| matches!(v[*i], b'"' | b'\'') || v[*i] == b'\\' && v.get(i + 1).is_some_and(u8::is_ascii_digit)).unwrap_or(v.len())
}

fn compiled(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("sed expression"))
}

/// The start of a pattern in front of its first literal: `^\s*`, `.*`.
fn anchor() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compiled(&R, r"^\^?(?:(?:\\s|\[\[:space:\]\]|\[ (?:\\t)?\]|\.| )[*+]?)*")
}

/// A group, or what Perl's `\K` and look-behind keep, that ends with the name of a credential and what joins it to the value.
fn group() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compiled(
        &R,
        r#"(?i)(?:password|passwd|passphrase|[_.-]pass|[_.-]pwd|secret|token|credentials?|(?:api|access|auth|secret|private|signing|encryption|master)[_-]?key)["']?(?:(?:\\s|\[\[:space:\]\]|\\?\)|[\s*+?])*([:=])(?:\\s|\[\[:space:\]\]|[\s*+?"'])*)?(?:\\?\)|\\K)"#,
    )
}

/// A reference to a group at the start of a replacement, perhaps behind a comment character, with what joins it to the value and the quote behind it.
fn reference() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compiled(&R, r#"^[#;\s]*(?:\\[1-9]|\$[1-9]|\$\{[1-9]\}|\\g<[0-9]>|\\g\{[0-9]\})["']?\s*([:=])?\s*["']?"#)
}

#[cfg(test)]
mod tests {
    use super::{parts, Part};

    #[test]
    fn a_substitution_is_read_in_its_parts() {
        let of = |line: &str| -> Vec<String> {
            parts(line.as_bytes())
                .into_iter()
                .map(|p| match p {
                    Part::Line(r) => line[r].to_string(),
                    Part::Value(r) => format!("={}", &line[r]),
                })
                .collect()
        };
        assert_eq!(of("sed 's/a=.*/b=c/g' x"), ["a=.*", "b=c", "g' x"]);
        assert_eq!(of(r"sed 's|^\s*a\|b|c\|d|'"), [r"a\|b", r"c\|d", "'"]);
        assert_eq!(of("s/a[^/]*/b/"), ["a[^", "]*", "b", ""]);
        assert_eq!(of(r"sed 's/\(password=\).*/\1Fk9Q/'"), [r"\(password=\).*", r"\1Fk9Q", "=Fk9Q", "'"]);
        assert_eq!(of(r"s/(password)=.*/\1=Fk9Q/"), [r"(password)=.*", r"\1=Fk9Q", "=Fk9Q", ""]);
        assert_eq!(of(r"s/token=\K.*/Fk9Q/"), [r"token=\K.*", "Fk9Q", "=Fk9Q", ""]);
        assert_eq!(of(r"s/(?<=token=).*/Fk9Q/"), [r"(?<=token=).*", "Fk9Q", "=Fk9Q", ""]);
        assert_eq!(of(r"s/(password).*/\1 is set/"), [r"(password).*", r"\1 is set", ""]);
        assert_eq!(of(r"3s/a/b/;/x/s|c|d|"), ["a", "b", ";", "x", "s|c|d|", "c", "d", ""]);
        assert_eq!(of(r#"s/("token": *")[^"]*"/\1Fk9Q"/"#), [r#"("token": *")[^"]*""#, r#"\1Fk9Q""#, "=Fk9Q", ""]);
        // Not closed, no substitution.
        for line in ["", "s", "s/", "ls /etc/apps/x", "s/a", "it's|x|", "the shop's, a, b, c", "yes/no/x", "a_s/b/c/", "took 2s, a, b", "2s: a: b", "5s! a! b", "h, m, s, a, b"] {
            assert_eq!(of(line).len(), if line.starts_with("it") { 2 } else { 0 }, "{line}");
        }
    }
}
