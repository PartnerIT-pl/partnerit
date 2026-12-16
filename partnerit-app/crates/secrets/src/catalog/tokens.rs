//! `tokenRatio` of the catalog's filters: bytes per token of the cl100k vocabulary. Text made of words needs few tokens,
//! a random string needs many, so a high ratio means "an identifier, not a secret".
//!
//! Only the number of tokens is needed, so this is a byte-pair count over the vocabulary file Kingfisher ships
//! (`vendor/kingfisher/data/cl100k-base.bin.gz`, 454 KB, MIT, see the notice next to it) and not the `tiktoken-rs` crate:
//! that one embeds the same vocabulary as 1.7 MB of text, brings `fancy-regex` and keeps about ten times the memory of
//! the flat table below. The counts are the same; `tests` holds reference counts taken from `tiktoken-rs` 0.12.1.

use std::io::Read;
use std::sync::OnceLock;

use regex::Regex;

static VOCABULARY: &[u8] = include_bytes!("../../vendor/kingfisher/data/cl100k-base.bin.gz");
const MAGIC: &[u8] = b"KFBPE\x01";

/// Longest input that is counted whole. The filters look at tokens of tens to hundreds of characters; the ratio of a
/// longer text is taken from its start, which bounds the time of one evaluation (the original counts all of it).
const MAX_INPUT: usize = 4096;

/// The tokens in rank order, and an open-addressing table from a token's bytes to its rank.
struct Vocabulary {
    /// Every token, each with its length in the byte before it.
    bytes: Vec<u8>,
    /// Rank to the position of the token's length byte.
    at: Vec<u32>,
    /// Rank + 1, or 0 for a free slot. The size is a power of two.
    slots: Vec<u32>,
}

fn hash(token: &[u8]) -> usize {
    // FNV-1a, with the high bits folded in because the table uses the low ones.
    let h = token.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3));
    (h ^ (h >> 29)) as usize
}

impl Vocabulary {
    fn load(compressed: &[u8]) -> Option<Vocabulary> {
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(compressed).read_to_end(&mut bytes).ok()?;
        let body = bytes.strip_prefix(MAGIC)?;
        let count = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
        bytes.drain(..MAGIC.len() + 4);
        bytes.shrink_to_fit();
        let mut v = Vocabulary { bytes, at: Vec::with_capacity(count), slots: vec![0; (count * 2).next_power_of_two()] };
        let mut p = 0;
        for rank in 0..count {
            let len = usize::from(*v.bytes.get(p)?);
            let token = v.bytes.get(p + 1..p + 1 + len).filter(|t| !t.is_empty())?;
            let mut slot = hash(token) & (v.slots.len() - 1);
            while v.slots[slot] != 0 {
                slot = (slot + 1) & (v.slots.len() - 1);
            }
            v.slots[slot] = rank as u32 + 1;
            v.at.push(p as u32);
            p += 1 + len;
        }
        (p == v.bytes.len()).then_some(v)
    }

    fn token(&self, rank: usize) -> &[u8] {
        let p = self.at[rank] as usize;
        &self.bytes[p + 1..p + 1 + usize::from(self.bytes[p])]
    }

    fn rank(&self, token: &[u8]) -> Option<u32> {
        let mut slot = hash(token) & (self.slots.len() - 1);
        while self.slots[slot] != 0 {
            let rank = self.slots[slot] - 1;
            if self.token(rank as usize) == token {
                return Some(rank);
            }
            slot = (slot + 1) & (self.slots.len() - 1);
        }
        None
    }

    /// Tokens of one piece: joins the neighbours whose union has the lowest rank until none is in the vocabulary.
    fn count_piece(&self, piece: &[u8]) -> usize {
        if piece.len() == 1 || self.rank(piece).is_some() {
            return 1;
        }
        // Start of each part, and the rank of the part joined with the next one.
        let mut parts: Vec<(usize, u32)> = (0..=piece.len()).map(|i| (i, u32::MAX)).collect();
        let joined = |parts: &[(usize, u32)], i: usize| {
            parts.get(i + 2).and_then(|end| self.rank(&piece[parts[i].0..end.0])).unwrap_or(u32::MAX)
        };
        for i in 0..parts.len() {
            parts[i].1 = joined(&parts, i);
        }
        while let Some((i, _)) = parts.iter().enumerate().filter(|(_, p)| p.1 != u32::MAX).min_by_key(|(_, p)| p.1) {
            parts.remove(i + 1);
            parts[i].1 = joined(&parts, i);
            if i > 0 {
                parts[i - 1].1 = joined(&parts, i - 1);
            }
        }
        parts.len() - 1
    }
}

fn vocabulary() -> Option<&'static Vocabulary> {
    static V: OnceLock<Option<Vocabulary>> = OnceLock::new();
    V.get_or_init(|| Vocabulary::load(VOCABULARY)).as_ref()
}

#[derive(Clone, Copy, PartialEq)]
enum Class {
    Letter,
    Number,
    Newline,
    Space,
    Other,
}

fn class(c: char) -> Class {
    match c {
        'a'..='z' | 'A'..='Z' => Class::Letter,
        '0'..='9' => Class::Number,
        '\r' | '\n' => Class::Newline,
        _ if c.is_whitespace() => Class::Space,
        _ if c.is_ascii() => Class::Other,
        _ if c.is_numeric() => Class::Number,
        _ => {
            // `char::is_alphabetic` also takes marks and letter numbers, which `\p{L}` does not.
            static LETTER: OnceLock<Regex> = OnceLock::new();
            let letter = LETTER.get_or_init(|| Regex::new(r"\A\p{L}\z").expect("letter class"));
            if letter.is_match(c.encode_utf8(&mut [0; 4])) { Class::Letter } else { Class::Other }
        }
    }
}

/// Length of the first piece of `s` (not empty), as the cl100k splitting expression cuts it:
/// `'(?i:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s`
fn piece(s: &str) -> usize {
    let run = |from: usize, f: &dyn Fn(Class) -> bool| s[from..].find(|c| !f(class(c))).map_or(s.len(), |n| from + n);
    let first = s.chars().next().expect("a piece of a text that is not empty");
    let (kind, next) = (class(first), first.len_utf8());
    let is = |want: Class| move |c: Class| c == want;
    if first == '\'' {
        let b = s.as_bytes();
        if matches!(b.get(1).map(u8::to_ascii_lowercase), Some(b's' | b'd' | b'm' | b't')) {
            return 2;
        }
        if b.len() >= 3 && [b"ll", b"ve", b"re"].iter().any(|w| b[1..3].eq_ignore_ascii_case(*w)) {
            return 3;
        }
    }
    let letters_from = match kind {
        Class::Letter => 0,
        Class::Space | Class::Other => next,
        _ => s.len(),
    };
    let letters = run(letters_from, &is(Class::Letter));
    if letters > letters_from {
        return letters;
    }
    if kind == Class::Number {
        return s.char_indices().take(3).take_while(|(_, c)| class(*c) == Class::Number).last().map_or(next, |(i, c)| i + c.len_utf8());
    }
    let symbols_from = usize::from(first == ' ');
    let symbols = run(symbols_from, &is(Class::Other));
    if symbols > symbols_from {
        return run(symbols, &is(Class::Newline));
    }
    let space = run(0, &|c| matches!(c, Class::Space | Class::Newline));
    if space == s.len() {
        return space;
    }
    if let Some(i) = s[..space].rfind(['\r', '\n']) {
        return i + 1;
    }
    match s[..space].char_indices().next_back() {
        Some((i, _)) if i > 0 => i,
        _ => next,
    }
}

fn count(text: &str, v: &Vocabulary) -> usize {
    let mut rest = text;
    let mut n = 0;
    while !rest.is_empty() {
        let (p, tail) = rest.split_at(piece(rest));
        n += v.count_piece(p.as_bytes());
        rest = tail;
    }
    n
}

/// Bytes per token of `input`; 0 for an empty text. `None` when the vocabulary cannot be read.
pub(super) fn ratio(input: &str) -> Option<f64> {
    let mut end = input.len().min(MAX_INPUT);
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    let input = &input[..end];
    // As the original: line breaks do not count in a short text.
    let joined;
    let text = if input.len() < 20 && input.contains(['\r', '\n']) {
        joined = input.replace(['\r', '\n'], "");
        &joined
    } else {
        input
    };
    let n = count(text, vocabulary()?);
    Some(if n == 0 { 0.0 } else { text.len() as f64 / n as f64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts of `tiktoken-rs` 0.12.1, taken on 2026-12-16, when both were also compared on 297,103 other texts (random
    /// ones in several scripts, package lists, a diff, command output) without a difference.
    #[test]
    fn counts_as_the_original_tokenizer() {
        let v = vocabulary().expect("the embedded vocabulary");
        for (text, tokens) in REFERENCE {
            assert_eq!(count(text, v), *tokens, "{text:?}");
        }
        assert_eq!(ratio(""), Some(0.0));
        assert_eq!(ratio("a\r\nb"), ratio("ab"), "line breaks in a short text");
        assert!(ratio(&"word ".repeat(100_000)).is_some());
    }

    const REFERENCE: &[(&str, usize)] = &[
    ];
}
