//! Literals that every match of an expression must contain. A catalog rule without keywords (110 of 607) would have to
//! run over every text; with them the keyword automaton decides whether it can match at all. When the length of a match
//! is bounded too, they also say where in the text it can be.

use regex_syntax::hir::{Class, Hir, HirKind};
use regex_syntax::ParserBuilder;

/// More alternatives than this are no useful filter.
const MAX_ALTERNATIVES: usize = 24;

/// The one byte a node stands for, without case: a literal byte or a class such as `[Kk]`.
fn byte(h: &Hir) -> Option<u8> {
    let single = match h.kind() {
        HirKind::Class(Class::Bytes(c)) => c.ranges().iter().map(|r| (u32::from(r.start()), u32::from(r.end()))).collect::<Vec<_>>(),
        HirKind::Class(Class::Unicode(c)) => c.ranges().iter().map(|r| (u32::from(r.start()), u32::from(r.end()))).collect(),
        _ => return None,
    };
    let ascii = |(a, b): (u32, u32)| (a == b).then(|| u8::try_from(a).ok().filter(u8::is_ascii)).flatten();
    match single[..] {
        [one] => ascii(one),
        [upper, lower] => {
            let (u, l) = (ascii(upper)?, ascii(lower)?);
            (u.is_ascii_uppercase() && u.to_ascii_lowercase() == l).then_some(l)
        }
        _ => None,
    }
}

/// Literals of which every match of `h` contains at least one, or nothing when there is no such set.
fn required(h: &Hir) -> Option<Vec<Vec<u8>>> {
    match h.kind() {
        HirKind::Literal(l) => Some(vec![l.0.to_vec()]),
        HirKind::Class(_) => byte(h).map(|b| vec![vec![b]]),
        HirKind::Capture(c) => required(&c.sub),
        HirKind::Repetition(r) if r.min >= 1 => required(&r.sub),
        HirKind::Alternation(v) => {
            let mut all = Vec::new();
            for x in v {
                all.extend(required(x)?);
            }
            (all.len() <= MAX_ALTERNATIVES).then_some(all)
        }
        HirKind::Concat(v) => {
            // Neighbouring literals join into one; of all candidates the one with the longest shortest literal is the
            // strictest filter.
            let score = |s: &[Vec<u8>]| s.iter().map(Vec::len).min().unwrap_or(0) as i64 * 4 - s.len() as i64;
            let mut best: Option<Vec<Vec<u8>>> = None;
            let mut offer = |s: Vec<Vec<u8>>| {
                if best.as_ref().is_none_or(|b| score(&s) > score(b)) {
                    best = Some(s);
                }
            };
            let mut run = Vec::new();
            for x in v {
                if let HirKind::Literal(l) = x.kind() {
                    run.extend_from_slice(&l.0);
                } else if let Some(b) = byte(x) {
                    run.push(b);
                } else {
                    if !run.is_empty() {
                        offer(vec![std::mem::take(&mut run)]);
                    }
                    if let Some(s) = required(x) {
                        offer(s);
                    }
                }
            }
            if !run.is_empty() {
                offer(vec![run]);
            }
            best
        }
        _ => None,
    }
}

pub(super) struct Literals {
    /// Every match contains at least one of these, compared without ASCII case.
    pub any: Vec<Vec<u8>>,
    /// The longest match in bytes, when there is a limit.
    pub longest: Option<usize>,
}

/// The literals of `pattern` (an expression of the catalog, in ASCII mode), each at least `min` bytes long.
pub(super) fn of(pattern: &str, min: usize) -> Option<Literals> {
    let hir = ParserBuilder::new().unicode(false).utf8(false).build().parse(pattern).ok()?;
    let any = required(&hir).filter(|s| s.iter().all(|l| l.len() >= min))?;
    Some(Literals { any, longest: hir.properties().maximum_len() })
}

#[cfg(test)]
mod tests {
    use super::of;

    fn texts(pattern: &str) -> Option<Vec<String>> {
        of(pattern, 3).map(|l| l.any.into_iter().map(|l| String::from_utf8(l).unwrap()).collect())
    }

    #[test]
    fn literals_every_match_contains() {
        assert_eq!(texts(r"(?:\A|[^a-z])(tok_[a-z]{20})"), Some(vec!["tok_".into()]));
        assert_eq!(texts(r"(?i)\bexa[._-]?key\b"), Some(vec!["exa".into()]));
        assert_eq!(texts(r"(?:alpha|beta)[0-9]+"), Some(vec!["alpha".into(), "beta".into()]));
        assert_eq!(texts(r"(?:alpha|[0-9]+)x"), None);
        assert_eq!(texts(r"(?:alpha)?[0-9]+"), None);
        assert_eq!(texts(r"ab[0-9]+"), None);
        assert_eq!(of(r"\btok_[a-z]{2,20}$", 3).unwrap().longest, Some(24));
        assert_eq!(of(r"tok_[a-z]+", 3).unwrap().longest, None);
    }
}
