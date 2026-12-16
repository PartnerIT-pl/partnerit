//! A text for every rule of the Kingfisher catalog, made at test time from the rule's own expression with a fixed seed, so
//! that no file of the repository holds a string in the form of a credential. Used by `tests/catalog*.rs` and by the unit
//! tests of `src/catalog`.

#![allow(dead_code)]

use regex_syntax::hir::{Class, Hir, HirKind};

pub struct Definition {
    pub id: String,
    pub pattern: String,
    pub keyword: String,
}

/// The rules as the vendored catalog has them, in its order.
pub fn definitions() -> Vec<Definition> {
    let file: serde_json::Value = serde_json::from_str(include_str!("../../vendor/kingfisher/catalog.json")).unwrap();
    let comments = regex::Regex::new(r"(?m)(\(\?#[^)]*\))|(\s\#[\sa-zA-Z]*$)").unwrap();
    let rules = file["rules"].as_array().unwrap().iter();
    rules
        .map(|r| Definition {
            id: r["id"].as_str().unwrap().to_string(),
            pattern: comments.replace_all(r["pattern"].as_str().unwrap(), "").into_owned(),
            keyword: r["keywords"][0].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }
}

/// A printable byte of the class, mostly a letter or a digit.
fn pick(ranges: &[(u8, u8)], rng: &mut Rng) -> u8 {
    let printable: Vec<u8> = ranges.iter().flat_map(|&(a, b)| a.max(0x21)..=b.min(0x7e)).collect();
    if printable.is_empty() {
        return ranges.first().map_or(b'a', |r| r.0);
    }
    let plain: Vec<u8> = printable.iter().copied().filter(u8::is_ascii_alphanumeric).collect();
    if !plain.is_empty() && rng.below(10) < 8 { plain[rng.below(plain.len())] } else { printable[rng.below(printable.len())] }
}

fn sample(h: &Hir, rng: &mut Rng, out: &mut Vec<u8>) {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => out.extend_from_slice(&l.0),
        HirKind::Class(Class::Unicode(c)) => {
            let ascii = c.ranges().iter().filter(|r| r.start().is_ascii());
            let ranges: Vec<(u8, u8)> = ascii.map(|r| (r.start() as u8, (r.end() as u32).min(127) as u8)).collect();
            out.push(if ranges.is_empty() { b'a' } else { pick(&ranges, rng) });
        }
        HirKind::Class(Class::Bytes(c)) => {
            let ranges: Vec<(u8, u8)> = c.ranges().iter().map(|r| (r.start(), r.end())).collect();
            out.push(pick(&ranges, rng));
        }
        HirKind::Repetition(r) => {
            let max = r.max.unwrap_or(r.min + 24).min(r.min + 40);
            for _ in 0..r.min as usize + rng.below((max - r.min) as usize + 1) {
                sample(&r.sub, rng, out);
            }
        }
        HirKind::Capture(c) => sample(&c.sub, rng, out),
        HirKind::Concat(v) => v.iter().for_each(|x| sample(x, rng, out)),
        HirKind::Alternation(v) => sample(&v[rng.below(v.len())], rng, out),
    }
}

/// A text the rule's expression matches, with its keyword. The same on every run.
pub fn text(d: &Definition) -> Option<String> {
    let expression = regex::bytes::RegexBuilder::new(&d.pattern).unicode(false).size_limit(16 << 20).build().ok()?;
    let hir = regex_syntax::ParserBuilder::new().unicode(false).utf8(false).build().parse(&d.pattern).ok()?;
    let seed = d.id.bytes().fold(0x9E37_79B9_7F4A_7C15u64, |s, b| s.wrapping_mul(0x100_0000_01B3) ^ u64::from(b));
    let mut rng = Rng(seed | 1);
    let keyword = &d.keyword;
    (0..60).find_map(|_| {
        let mut value = Vec::new();
        sample(&hir, &mut rng, &mut value);
        let value = String::from_utf8(value).ok().filter(|v| !v.contains('\n') || v.len() <= 4000)?;
        let texts = [format!("{value}\n# {keyword}\n"), format!("# {keyword}\n{value}\n"), format!("{keyword} {value}\n")];
        texts.into_iter().find(|t| expression.is_match(t.as_bytes()))
    })
}

/// FNV-1a, to see that a generated text is the one the original engine was given.
pub fn fingerprint(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}
