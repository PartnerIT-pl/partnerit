//! The guards' picture of a terminal, drawn from the bytes a remote machine sends. They read prompts, questions and the output
//! of commands from it.
//!
//! - However the bytes are cut into chunks, the picture is the same.
//! - The cursor is on the screen and the line numbers fit together.
//! - A tab marker never shows: remote output can neither read one nor pass for one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use partnerit_fuzz::{chunks, Input};
use partnerit_term_proto::{ScreenModel, ScreenOptions};

/// What the callers of the model ask it.
#[derive(Debug, PartialEq)]
struct Shown {
    lines: (Vec<String>, u64),
    visible: Vec<String>,
    cursor: (u16, u16),
    at_cursor: (Option<String>, Option<String>, (String, String), String),
    line_now: u64,
    log_total: u64,
    page: Option<u64>,
    modes: (bool, bool, bool, u64),
}

fn shown(m: &ScreenModel) -> Shown {
    Shown {
        lines: m.lines_from(0),
        visible: m.visible_lines(),
        cursor: m.cursor(),
        at_cursor: (m.text_at_cursor(), m.waiting_line(), m.cursor_line(), m.prompt_line()),
        line_now: m.line_now(),
        log_total: m.log_total(),
        page: m.page(),
        modes: (m.alternate_screen(), m.full_screen(), m.application_cursor(), m.alternate_pages()),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let seed = input.u16();
    let size = (1 + u16::from(input.byte()) % 132, 1 + u16::from(input.byte()) % 50);
    let resized = (1 + u16::from(input.byte()) % 132, 1 + u16::from(input.byte()) % 50);
    let (before, after) = input.0.split_at(input.0.len() * usize::from(seed % 5) / 4);

    let options = || ScreenOptions { log_max_lines: 200, log_max_bytes: 16 * 1024 };
    let (mut whole, mut cut) = (ScreenModel::new(size.0, size.1, options()), ScreenModel::new(size.0, size.1, options()));
    for m in [&mut whole, &mut cut] {
        m.repaint(b"");
    }
    for part in [before, after] {
        assert!(whole.feed(part));
        for chunk in chunks(part, seed, 24) {
            assert!(cut.feed(chunk));
        }
        let picture = shown(&whole);
        assert_eq!(picture, shown(&cut));

        let (cols, rows) = whole.size();
        assert!(picture.visible.len() <= usize::from(rows));
        // The cursor may wait behind the last column to wrap.
        assert!(picture.cursor.0 < rows && picture.cursor.1 <= cols);
        assert!(whole.oldest_line() <= picture.log_total && picture.log_total <= picture.line_now);
        assert!(picture.lines.0.iter().all(|l| !l.contains(|c| ('\u{10FFF1}'..='\u{10FFF9}').contains(&c))), "{:?}", picture.lines);

        whole.resize(resized.0, resized.1);
        cut.resize(resized.0, resized.1);
    }
    let line = whole.line_now();
    let line = whole.forget_before(line);
    assert!(whole.oldest_line() <= line.max(whole.log_total()));
});
