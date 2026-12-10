//! Exhaustive check of the engine's character semantics against GNU grep's own answers
//! (`tests/fixtures/char-classes.txt`, produced by `scripts/gen-chartables.mjs`): `[[:space:]]`,
//! the word characters of `\b` (which also checks the alnum table), and the `-i` counterparts of
//! every letter of the case-insensitive sets. Every code point except surrogates and newline.

use partnerit_patterns::ere::{case_counterparts, is_space, is_word, Case, Ere};

fn fixture() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/char-classes.txt")).unwrap()
}

fn hex(s: &str) -> u32 {
    u32::from_str_radix(s, 16).unwrap()
}

fn all_code_points() -> impl Iterator<Item = char> {
    (1u32..=0x10FFFF).filter(|&c| c != 10).filter_map(char::from_u32)
}

#[test]
fn space_class_matches_glibc() {
    let data = fixture();
    let line = data.lines().find_map(|l| l.strip_prefix("space ")).unwrap();
    let want: Vec<u32> = line.split(' ').map(hex).collect();
    let got: Vec<u32> = all_code_points().filter(|&c| is_space(c)).map(|c| c as u32).collect();
    assert_eq!(got, want);
}

#[test]
fn word_characters_match_glibc() {
    let data = fixture();
    let line = data.lines().find_map(|l| l.strip_prefix("word ")).unwrap();
    let ranges: Vec<(u32, u32)> = line
        .split(' ')
        .map(|r| {
            let (a, b) = r.split_once('-').unwrap();
            (hex(a), hex(b))
        })
        .collect();
    let mut wrong = Vec::new();
    for c in all_code_points() {
        let want = ranges.iter().any(|&(a, b)| a <= c as u32 && c as u32 <= b);
        if is_word(c) != want {
            wrong.push(format!("U+{:04X}", c as u32));
        }
    }
    assert!(wrong.is_empty(), "{} code points differ: {:?}", wrong.len(), &wrong[..wrong.len().min(20)]);
}

#[test]
fn case_folding_matches_grep_i() {
    let data = fixture();
    let mut n = 0;
    for line in data.lines().filter_map(|l| l.strip_prefix("fold ")) {
        let (c, list) = line.split_once(": ").unwrap();
        let c = char::from_u32(hex(c)).unwrap();
        let mut want: Vec<u32> = list.split(' ').map(hex).collect();
        want.sort_unstable();
        let mut got: Vec<u32> = case_counterparts(c).into_iter().map(|x| x as u32).collect();
        got.sort_unstable();
        got.dedup();
        assert_eq!(got, want, "counterparts of {c:?}");
        // The same through a compiled bracket and a compiled literal.
        let bracket = Ere::new(&format!("^[{c}]$"), Case::Insensitive).unwrap();
        let literal = Ere::new(&format!("^{c}$"), Case::Insensitive).unwrap();
        for x in &want {
            let s = char::from_u32(*x).unwrap().to_string();
            assert!(bracket.is_match(&s) && literal.is_match(&s), "{c:?} should match U+{x:04X}");
        }
        n += 1;
    }
    assert!(n >= 52);
}
