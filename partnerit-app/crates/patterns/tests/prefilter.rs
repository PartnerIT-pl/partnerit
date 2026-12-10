//! The prefilter of `ere` (job-5d5.2) must not change any answer: for every guard expression, `Ere::is_match` (prefilter,
//! then the NFA on the lines it picks) agrees with `Ere::is_match_nfa` (every line through the NFA) on the corpus
//! texts, on texts of several lines built from them, and on generated texts around the points where the prefilter is
//! wider than the expression (word assertions, line anchors, glibc classes, case folding, empty lines, newlines).

mod common;

use partnerit_patterns::ere::{Case, Ere};
use partnerit_patterns::upstream::{self, PatternSet};
use partnerit_patterns::additions;

fn expressions() -> Vec<(String, Ere)> {
    let mut out = Vec::new();
    for set in PatternSet::ALL {
        for e in upstream::expressions(set).into_iter().chain(additions::expressions(set)) {
            out.push((format!("{} /{e}/", set.name()), Ere::new(e, set.case()).unwrap()));
        }
    }
    out
}

/// Deterministic pseudo-random numbers (xorshift), so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize
    }
}

/// Pieces the generated texts are made of: characters at the edges of the classes and of case folding, separators,
/// and words from the corpus.
const PIECES: &[&str] = &[
    "\n", "\n", " ", "\t", "\u{a0}", "\u{2003}", "\u{2007}", "_", "-", "=", ":", ";", "|", "&", "'", "\"", "$", "(", ")", "*", ".",
    "/", "\\", "ą", "ś", "ſ", "ı", "\u{212a}", "\u{301}", "‿", "x", "X", "0", "9",
];

fn generated(rng: &mut Rng, words: &[&str]) -> String {
    let n = 1 + rng.next() % 12;
    let mut s = String::new();
    for _ in 0..n {
        if rng.next() % 2 == 0 {
            s.push_str(PIECES[rng.next() % PIECES.len()]);
        } else {
            s.push_str(words[rng.next() % words.len()]);
        }
    }
    s
}

#[test]
fn every_guard_expression_has_a_prefilter() {
    let missing: Vec<String> = expressions().into_iter().filter(|(_, e)| !e.has_prefilter()).map(|(name, _)| name).collect();
    assert!(missing.is_empty(), "expressions without a prefilter (slower, same answers): {missing:#?}");
}

#[test]
fn prefilter_gives_the_nfa_answer() {
    let exprs = expressions();
    let corpus = common::all_texts();
    let mut texts: Vec<String> = Vec::new();
    for (i, t) in corpus.iter().enumerate() {
        let other = &corpus[(i * 31 + 7) % corpus.len()];
        texts.push(t.clone());
        texts.push(format!("{t}\n"));
        texts.push(format!("\n{t}"));
        texts.push(format!("{other}\n{t}\n{other}"));
        texts.push(format!("{t}\n\n{other}\n"));
        texts.push(format!("x{t}x"));
        texts.push(format!("ą{t}_"));
        texts.push(t.to_uppercase());
        texts.push(t.replace(' ', "\n"));
    }
    for t in ["", "\n", "\n\n", "x\n", "\nx", " \n ", "\u{a0}"] {
        texts.push(t.to_string());
    }
    let words: Vec<&str> = corpus.iter().flat_map(|t| t.split(' ')).filter(|w| !w.is_empty()).collect();
    let mut rng = Rng(0x5d5_2);
    for _ in 0..3000 {
        texts.push(generated(&mut rng, &words));
    }

    let mut differ = Vec::new();
    for t in &texts {
        for (name, e) in &exprs {
            if e.is_match(t) != e.is_match_nfa(t) {
                differ.push(format!("{name} on {t:?}: NFA {}", e.is_match_nfa(t)));
            }
        }
    }
    assert!(differ.is_empty(), "{} disagreements, first: {:#?}", differ.len(), &differ[..differ.len().min(10)]);
}

#[test]
fn prefilter_keeps_the_glibc_semantics() {
    // The cases of the module's own tests, through the public matcher: each one depends on a point where the `regex`
    // crate alone would answer differently.
    let m = |p: &str, case: Case, t: &str| Ere::new(p, case).unwrap().is_match(t);
    assert!(!m("a[[:space:]]b", Case::Sensitive, "a\u{a0}b"));
    assert!(m("a[[:space:]]b", Case::Sensitive, "a\u{2003}b"));
    assert!(!m("a[[:space:]]b", Case::Sensitive, "a\nb"));
    assert!(m(r"shutdown\b", Case::Sensitive, "shutdown\u{301}"));
    assert!(!m(r"shutdown\b", Case::Sensitive, "shutdownę"));
    assert!(m(r"shutdown\b", Case::Sensitive, "shutdownę\nshutdown now"));
    assert!(m("^i$", Case::Insensitive, "\u{131}"));
    assert!(m("^s$", Case::Insensitive, "\u{17f}"));
    assert!(!m("^k$", Case::Insensitive, "\u{212a}"));
    assert!(m("^exit$", Case::Sensitive, "ls\nexit\n"));
    assert!(!m("^$", Case::Sensitive, ""));
    assert!(m("^$", Case::Sensitive, "a\n\nb"));
    assert!(!m("^$", Case::Sensitive, "a\n"));
    assert!(m("^$", Case::Sensitive, "\n"));
    assert!(!m("a.b", Case::Sensitive, "a\nb"));
    assert!(!m("a[^x]b", Case::Sensitive, "a\nb"));
}
