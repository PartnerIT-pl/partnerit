//! The matcher of the guards' expressions (POSIX ERE with the semantics of GNU grep), on a command that an agent sends.
//!
//! `is_match` first picks lines with the `regex` crate and then asks its own automaton. The answer must be the automaton's:
//! a line the first step passes over would be a destructive command that no guard sees.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::Input;
use partnerit_patterns::additions;
use partnerit_patterns::ere::{Case, Ere};
use partnerit_patterns::upstream::{self, PatternSet};

fn guards() -> &'static [Ere] {
    static ALL: OnceLock<Vec<Ere>> = OnceLock::new();
    ALL.get_or_init(|| {
        PatternSet::ALL
            .into_iter()
            .flat_map(|set| upstream::expressions(set).into_iter().chain(additions::expressions(set)).map(move |e| Ere::new(e, set.case()).unwrap()))
            .collect()
    })
}

fn agree(e: &Ere, text: &str) {
    assert_eq!(e.is_match(text), e.is_match_nfa(text), "/{}/ on {text:?}", e.as_str());
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let pattern_length = usize::from(input.byte());
    let Ok(text) = std::str::from_utf8(input.0) else { return };
    if pattern_length == 0 {
        // The expressions the guards use.
        for e in guards() {
            agree(e, text);
        }
        return;
    }
    // An expression from the input. They come from the program's own tables, so a short one is enough, and repetitions of
    // repetitions, which only cost time, are left out.
    let Some((pattern, text)) = text.split_at_checked(pattern_length.min(32)) else { return };
    if pattern.matches('{').count() > 1 {
        return;
    }
    for case in [Case::Sensitive, Case::Insensitive] {
        if let Ok(e) = Ere::new(pattern, case) {
            agree(&e, text);
        }
    }
});
