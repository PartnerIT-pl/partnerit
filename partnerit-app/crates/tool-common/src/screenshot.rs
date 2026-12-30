//! The text screenshot as a tool gives it (job-yz55): `partnerit_term_proto`'s view of the screen with the secrets taken out.
//!
//! The search for secrets reads the whole text with the history above it, as for the tail of the output. Its hits are then put on
//! the rows, so that a row without one is exactly the row on the screen, and the cursor and the highlights stay true.

use partnerit_secrets::Redaction;
use partnerit_term_proto::{Highlight, ScreenView};
use serde_json::{json, Value};

/// The fields of the result beside `screen`, and the text for `screen` with the hits that are on the shown rows, for the caller's
/// shield. `red`: [`ScreenView::text`], redacted.
pub fn fields(v: &ScreenView, red: &Redaction) -> (Value, Redaction) {
    let (rows, highlights, hits) = place(v, red);
    let mut out = json!({
        "size": {"columns": v.cols, "rows": v.rows},
        "cursor": {"row": v.cursor.0, "column": v.cursor.1, "visible": v.cursor_visible},
        "full_screen": v.full_screen, "alternate_screen": v.alternate_screen,
        "highlighted": highlights.iter().map(|h| match &h.text {
            Some(t) => json!({"row": h.row, "columns": format!("{}-{}", h.from, h.to), "text": t, "shown_as": h.how}),
            None => json!({"row": h.row, "shown_as": h.how}),
        }).collect::<Vec<_>>(),
    });
    if v.more_highlights > 0 {
        out["more_highlighted"] = json!(v.more_highlights);
    }
    (out, Redaction { text: rows.join("\n"), hits })
}

/// A highlight as it is shown: without its text and place where the row has a secret.
struct Shown {
    row: u16,
    from: u16,
    to: u16,
    how: String,
    text: Option<String>,
}

const HIDDEN: &str = "(rows from before this conversation had the session are not shown)";

/// The rows of `v` with the markers of `red` in place of the secrets, the highlights, and the hits that are on the shown rows.
fn place(v: &ScreenView, red: &partnerit_secrets::Redaction) -> (Vec<String>, Vec<Shown>, Vec<partnerit_secrets::RedactedHit>) {
    let mut hits: Vec<_> = red.hits.iter().filter(|h| h.original.start <= h.original.end && h.original.end <= v.text.len()).collect();
    hits.sort_by_key(|h| h.original.start);
    let mut rebuilt = String::new();
    let mut at = 0;
    let whole = hits.len() == red.hits.len()
        && hits.iter().all(|h| {
            let ok = h.original.start >= at && v.text.is_char_boundary(h.original.start) && v.text.is_char_boundary(h.original.end);
            if ok {
                rebuilt.push_str(&v.text[at..h.original.start]);
                rebuilt.push_str(&h.marker());
                at = h.original.end;
            }
            ok
        });
    if whole {
        rebuilt.push_str(&v.text[at..]);
    }
    if !whole || rebuilt != red.text {
        if v.screen.iter().any(|r| r.hidden) {
            return (vec![HIDDEN.into()], Vec::new(), Vec::new());
        }
        let lines: Vec<&str> = red.text.lines().collect();
        return (lines[lines.len().saturating_sub(v.screen.len())..].iter().map(|l| l.to_string()).collect(), Vec::new(), red.hits.clone());
    }
    let (mut rows, mut touched) = (Vec::new(), Vec::new());
    let mut used = vec![false; hits.len()];
    for r in &v.screen {
        if r.hidden {
            let told = rows.iter().any(|r| r == HIDDEN);
            rows.push(if !told && !v.text[r.range.clone()].trim().is_empty() { HIDDEN.to_string() } else { String::new() });
            touched.push(false);
            continue;
        }
        let (mut out, mut at, mut any) = (String::new(), r.range.start, false);
        for (i, h) in hits.iter().enumerate().filter(|(_, h)| h.original.start < r.range.end && h.original.end > r.range.start) {
            any = true;
            out.push_str(&v.text[at..h.original.start.max(at)]);
            // On its first shown row; the others have only lost their part.
            if !std::mem::replace(&mut used[i], true) {
                out.push_str(&h.marker());
            }
            at = h.original.end.min(r.range.end);
        }
        out.push_str(&v.text[at..r.range.end]);
        rows.push(out);
        touched.push(any);
    }
    while rows.last().is_some_and(|r| r.trim().is_empty()) {
        rows.pop();
    }
    let show = |h: &Highlight| {
        let clean = !touched[usize::from(h.row) - 1];
        Shown { row: h.row, from: h.from, to: h.to, how: h.how.clone(), text: clean.then(|| h.text.clone()) }
    };
    let highlights = v.highlights.iter().map(show).collect();
    let hits = hits.into_iter().zip(used).filter(|(_, u)| *u).map(|(h, _)| h.clone()).collect();
    (rows, highlights, hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_term_proto::{ScreenModel, ScreenOptions};

    fn view(cols: u16, rows: u16, bytes: &[u8]) -> ScreenView {
        let mut m = ScreenModel::new(cols, rows, ScreenOptions::default());
        m.repaint(b"");
        m.feed(bytes);
        m.view(100)
    }

    /// A visibly fake token, built from parts so that the source holds no secret-shaped literal.
    fn fake_token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
    }

    #[test]
    fn a_secret_leaves_neither_its_row_nor_its_highlight() {
        let t = fake_token();
        // The first is wrapped over two rows, the second is highlighted.
        let v = view(30, 8, format!("\x1b[?1049h\x1b[2;1Htoken {t}\x1b[5;1Hplain\x1b[6;1H\x1b[7mk {}\x1b[m", &t[..]).as_bytes());
        let red = partnerit_secrets::RedactionContext::new().redact(&v.text);
        let (rows, high, hits) = place(&v, &red);
        let all = rows.join("\n");
        assert!(rows[1].starts_with("token [REDACTED:github-token:1]") && rows[4] == "plain" && rows[5].starts_with("k ghp_[REDACTED:github-token:"), "{rows:?}");
        for part in [&t[4..14], &t[20..30], &t[30..]] {
            assert!(!all.contains(part) && high.iter().all(|h| h.text.as_deref().is_none_or(|t| !t.contains(part))), "{rows:?}");
        }
        assert_eq!((hits.len(), high.first().map(|h| h.text.is_none())), (2, Some(true)));
        // Hidden rows give neither text nor a finding.
        let mut v = v;
        v.screen[1].hidden = true;
        v.screen[2].hidden = true;
        let (rows, _, hits) = place(&v, &red);
        assert!(!rows.join("\n").contains("token [") && hits.len() == 1, "{rows:?}");
    }
}
