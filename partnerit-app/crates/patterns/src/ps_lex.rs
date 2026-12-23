//! What PowerShell's tokenizer takes for a quote, a dash, white space, a line end, a string and a comment: one place for
//! every scanner of PowerShell text (`crate::powershell::statements` and `commands`, `ps_scan` of `partnerit-classify`) and
//! for the quoting of the gate's measurement script. Two scanners that disagree here are a hole in the guard: what one
//! takes for text, the other lets run (job-8c06, job-etec, job-a3kx).
//!
//! Deliberate difference: the scanners of the drivers and of blast-radius know `'` and `"` only, end a line comment only at
//! `\n`, and know neither block comments nor here-strings nor the escape character outside a string.
//!
//! Not read as PowerShell does: a quote inside a `$( )` of a double-quoted string (it ends the string here), `--%`, and
//! `<#` in the middle of a word (the callers treat it as doubtful).

/// A character that opens or closes a single-quoted string: `'` and U+2018–U+201B.
pub fn is_single_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}'..='\u{201B}')
}

/// A character that opens or closes a double-quoted string: `"` and U+201C–U+201E.
pub fn is_double_quote(c: char) -> bool {
    matches!(c, '"' | '\u{201C}'..='\u{201E}')
}

/// A quote that only PowerShell takes for one.
pub fn is_typographic_quote(c: char) -> bool {
    matches!(c, '\u{2018}'..='\u{201E}')
}

/// A character that may stand for `-` in a parameter or a command name: `-`, the en dash, the em dash and U+2015.
pub fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2013}'..='\u{2015}')
}

/// `text` with every dash written `-`.
pub fn plain_dashes(text: &str) -> String {
    text.chars().map(|c| if is_dash(c) { '-' } else { c }).collect()
}

/// A line end: a lone `\r` is one too.
pub fn is_newline(c: char) -> bool {
    matches!(c, '\n' | '\r')
}

/// White space: JavaScript's `\s`, which the original's scanner uses, and U+0085, which PowerShell adds.
pub fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{85}' | '\u{A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// A string of a PowerShell text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Literal {
    /// `"…"` (its variables are expanded), not `'…'`.
    pub double: bool,
    /// What is inside, with a doubled quote as one. The escapes of a double-quoted string stay as written.
    pub content: String,
    /// The same string written with `'` or `"` as its quotes, also for a here-string. Without the last quote when the text
    /// ends before it.
    pub plain: String,
    /// The index after it.
    pub end: usize,
}

/// The string that starts at `t[i]`, a here-string (`@'`, line end, …, line end, `'@`) included.
///
/// A string without its last quote reaches to the end of the text, as in the original. One that a typographic quote opens is
/// not a string then: PowerShell runs nothing of such a text, but other shells know no such quote, so the caller goes on
/// reading what follows.
pub fn literal_at(t: &[char], i: usize) -> Option<Literal> {
    let open = *t.get(i)?;
    if open == '@' {
        return here_string_at(t, i);
    }
    let double = is_double_quote(open);
    if !double && !is_single_quote(open) {
        return None;
    }
    let (is, quote): (fn(char) -> bool, char) = if double { (is_double_quote, '"') } else { (is_single_quote, '\'') };
    let mut lit = Literal { double, content: String::new(), plain: quote.into(), end: i + 1 };
    let mut closed = false;
    while let Some(&c) = t.get(lit.end) {
        let next = t.get(lit.end + 1).copied();
        lit.end += 1;
        if double && c == '`' && next.is_some() {
            lit.content.extend([c, t[lit.end]]);
            lit.plain.extend([c, t[lit.end]]);
            lit.end += 1;
        } else if !is(c) {
            lit.content.push(c);
            lit.plain.push(c);
        } else if let Some(second) = next.filter(|n| is(*n)) {
            lit.content.push(second);
            lit.plain.extend([quote, quote]);
            lit.end += 1;
        } else {
            lit.plain.push(quote);
            closed = true;
            break;
        }
    }
    (closed || !is_typographic_quote(open)).then_some(lit)
}

/// `None` also for one without its end: PowerShell runs nothing of the text then, and `@` is an ordinary character for the
/// caller.
fn here_string_at(t: &[char], i: usize) -> Option<Literal> {
    // Inside a word `@` is a part of it.
    if i.checked_sub(1).is_some_and(|before| !is_space(t[before]) && !"=(){},;|&[".contains(t[before])) {
        return None;
    }
    let open = *t.get(i + 1)?;
    let double = is_double_quote(open);
    if !double && !is_single_quote(open) {
        return None;
    }
    let (is, quote): (fn(char) -> bool, char) = if double { (is_double_quote, '"') } else { (is_single_quote, '\'') };
    let header = (i + 2..t.len()).find(|&k| is_newline(t[k]) || !is_space(t[k])).filter(|&k| is_newline(t[k]))?;
    let start = if t[header] == '\r' && t.get(header + 1) == Some(&'\n') { header + 2 } else { header + 1 };
    // The line end before the closing quote is not part of the string.
    let last = (start - 1..t.len()).find(|&k| is_newline(t[k]) && t.get(k + 1).is_some_and(|&c| is(c)) && t.get(k + 2) == Some(&'@'))?;
    let stop = if last > start && t[last] == '\n' && t[last - 1] == '\r' { last - 1 } else { last };
    let content: String = t.get(start..stop).unwrap_or_default().iter().collect();
    let plain = format!("{quote}{}{quote}", content.replace(quote, &format!("{quote}{quote}")));
    Some(Literal { double, content, plain, end: last + 3 })
}

/// The index after the comment that starts at `t[i]`: `# …` up to the line end (not included), or `<# … #>`. A `#` inside a
/// word starts none, and neither does a `<#` without its end.
pub fn comment_at(t: &[char], i: usize, in_word: bool) -> Option<usize> {
    if in_word {
        return None;
    }
    match t.get(i)? {
        '#' => Some((i..t.len()).find(|&k| is_newline(t[k])).unwrap_or(t.len())),
        '<' if t.get(i + 1) == Some(&'#') => (i + 2..t.len()).find(|&k| t[k] == '#' && t.get(k + 1) == Some(&'>')).map(|k| k + 2),
        _ => None,
    }
}

/// The index after the escape character at `t[i]` and the line end it hides, when it continues the command on the next line.
pub fn continuation_at(t: &[char], i: usize) -> Option<usize> {
    match (t.get(i)?, t.get(i + 1)?, t.get(i + 2)) {
        ('`', '\r', Some('\n')) => Some(i + 3),
        ('`', '\r' | '\n', _) => Some(i + 2),
        _ => None,
    }
}

/// `text` with the parts that only PowerShell knows written so that a POSIX reader sees the same thing: a here-string as an
/// ordinary string, a block comment and a continued line as a space. For a line that is read both ways.
pub fn for_both_readings(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < t.len() {
        if let Some(lit) = literal_at(&t, i) {
            if t[i] == '@' {
                out.push_str(&lit.plain);
            } else {
                out.extend(&t[i..lit.end]);
            }
            i = lit.end;
        } else if let Some(end) = continuation_at(&t, i).or_else(|| (t[i] == '<').then(|| comment_at(&t, i, false)).flatten()) {
            out.push(' ');
            i = end;
        } else {
            // An escaped character opens nothing.
            let n = if t[i] == '`' && i + 1 < t.len() { 2 } else { 1 };
            out.extend(&t[i..i + n]);
            i += n;
        }
    }
    out
}

/// `text` as one single-quoted PowerShell string that holds exactly this text, or `None` when that is not certain.
///
/// The only way a value of the agent's command gets into a script that the application runs. A quote is doubled; a value with a
/// typographic quote, a line end or another control character is refused rather than escaped, because a value that is
/// not measured costs a remark in the approval, and one that is read as code runs before the person decides.
pub fn quoted(text: &str) -> Option<String> {
    is_plain_value(text).then(|| format!("'{}'", text.replace('\'', "''")))
}

/// Whether `text` has none of the characters that [`quoted`] refuses.
pub fn is_plain_value(text: &str) -> bool {
    !text.chars().any(|c| is_typographic_quote(c) || c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(text: &str) -> Option<(String, String, usize)> {
        literal_at(&text.chars().collect::<Vec<_>>(), 0).map(|l| (l.content, l.plain, l.end))
    }

    fn some(content: &str, plain: &str, end: usize) -> Option<(String, String, usize)> {
        Some((content.into(), plain.into(), end))
    }

    #[test]
    fn strings() {
        assert_eq!(lit("'a''b' c"), some("a'b", "'a''b'", 6));
        assert_eq!(lit("\u{2018}a\u{2019}\u{201B}b' c"), some("a\u{201B}b", "'a''b'", 6));
        assert_eq!(lit("\"a`\"b\u{201D} c"), some("a`\"b", "\"a`\"b\"", 6));
        assert_eq!(lit("'open"), some("open", "'open", 5));
        assert_eq!(lit("\u{2019}open"), None);
        assert_eq!(lit("''"), some("", "''", 2));
        assert_eq!(lit("x"), None);
        assert_eq!(lit(""), None);
    }

    #[test]
    fn here_strings() {
        assert_eq!(lit("@'\nit's\n'@ x"), some("it's", "'it''s'", 10));
        assert_eq!(lit("@\"  \r\na\r\nb\r\n\"@"), some("a\r\nb", "\"a\r\nb\"", 14));
        assert_eq!(lit("@'\n'@"), some("", "''", 5));
        assert_eq!(lit("@'\r\n'@"), some("", "''", 6));
        // Not one: text on the first line, no end, an end that is not at the start of a line.
        for text in ["@'a'", "@'\na", "@'\na '@", "@(1)", "@"] {
            assert_eq!(lit(text), None, "{text:?}");
        }
        for (text, is) in [("x@'\na\n'@", false), ("=@'\na\n'@", true), (" @'\na\n'@", true)] {
            assert_eq!(literal_at(&text.chars().collect::<Vec<_>>(), 1).is_some(), is, "{text:?}");
        }
    }

    #[test]
    fn comments_and_continued_lines() {
        let end = |t: &str, word| comment_at(&t.chars().collect::<Vec<_>>(), 0, word);
        assert_eq!(end("# a\rb", false), Some(3));
        assert_eq!(end("# a", false), Some(3));
        assert_eq!(end("<# a\n#> b", false), Some(7));
        assert_eq!(end("<# a", false), None);
        assert_eq!(end("# a", true), None);
        assert_eq!(for_both_readings("a `\n b <# it's #> `' @'\nx'y\n'@ 'c`' # d"), "a   b   `' 'x''y' 'c`' # d");
    }

    #[test]
    fn a_value_is_quoted_or_refused() {
        assert_eq!(quoted("C:\\it's $x `n").as_deref(), Some("'C:\\it''s $x `n'"));
        assert_eq!(quoted("zażółć").as_deref(), Some("'zażółć'"));
        for c in ["\u{2018}", "\u{201B}", "\u{201C}", "\u{201E}", "\n", "\r", "\0", "\u{85}", "\u{2028}"] {
            assert_eq!(quoted(c), None, "{c:?}");
        }
    }
}
