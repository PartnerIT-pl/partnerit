//! POSIX shell line scanner: words and separators with quoting respected, heredoc bodies and
//! comments skipped, no substitution performed ([`crate::reading`] reads those). Port of `shellScan`, `heredocEnd`, `segments`,
//! `stripLead` and `dropRedirects` of blast-radius (`blast-radius.mjs:162-347`).
//!
//! Character classes follow JavaScript, because the original runs there: "whitespace" is
//! JavaScript's `\s` (it includes U+00A0 and U+FEFF), and a word is split on it.

use std::collections::BTreeMap;

/// JavaScript's `\s`.
pub fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// JavaScript's line terminators (what `.` does not match).
pub fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// A separator between simple commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sep {
    Newline,
    Semicolon,
    Open,
    Close,
    Background,
    And,
    Pipe,
    Or,
}

impl Sep {
    pub fn as_str(self) -> &'static str {
        match self {
            Sep::Newline => "\n",
            Sep::Semicolon => ";",
            Sep::Open => "(",
            Sep::Close => ")",
            Sep::Background => "&",
            Sep::And => "&&",
            Sep::Pipe => "|",
            Sep::Or => "||",
        }
    }
}

/// A word after quote removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The text with quotes and escaping backslashes removed.
    pub w: String,
    /// Whether any part of the word was quoted.
    pub q: bool,
    /// Character offset in `w` where the first quoted part begins (not in the original, which only
    /// keeps `q`; program detection needs it to tell `X="ssh"`, an assignment, from `"X=ssh"`).
    pub quote_start: Option<usize>,
}

impl Word {
    pub fn plain(w: &str) -> Word {
        Word { w: w.to_string(), q: false, quote_start: None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Word(Word),
    Sep(Sep),
}

/// Shells whose heredoc is code rather than data.
pub const SHELLS: [&str; 4] = ["bash", "sh", "zsh", "dash"];

/// `w.replace(/^.*\//, "")` in JavaScript: strips up to the last `/` that comes before the first
/// line terminator (JavaScript's `.` does not cross one).
pub fn js_basename(w: &str) -> &str {
    let head_end = w.find(is_js_line_terminator).unwrap_or(w.len());
    match w[..head_end].rfind('/') {
        Some(i) => &w[i + 1..],
        None => w,
    }
}

/// The text of a `$'…'` string that starts at `t[from]` (behind the opening quote), with its escapes decoded, and the index
/// behind its closing quote; `None` when it has none.
///
/// As in bash, the end is looked for first: a backslash protects the character behind it and nothing more (`$'\c'` ends there),
/// and only then are the escapes read. A NUL character ends the text.
pub(crate) fn ansi_c(t: &[char], from: usize) -> Option<(Vec<char>, usize)> {
    let mut close = from;
    while *t.get(close)? != '\'' {
        close += if t[close] == '\\' { 2 } else { 1 };
    }
    let t = &t[..close];
    let mut out = Vec::new();
    let mut i = from;
    while i < close {
        if t[i] != '\\' || i + 1 >= close {
            out.push(t[i]);
            i += 1;
            continue;
        }
        let c = t[i + 1];
        i += 2;
        // Up to `most` digits of a character's number.
        let number = |from: usize, radix: u32, most: usize| {
            let digits = t[from.min(t.len())..].iter().take(most).map_while(|c| c.to_digit(radix));
            digits.fold((0u32, from), |(value, end), d| (value.wrapping_mul(radix).wrapping_add(d), end + 1))
        };
        let (value, end) = match c {
            '0'..='7' => {
                let (value, end) = number(i - 1, 8, 3);
                (value & 0xFF, end)
            }
            // `\x{72}`
            'x' if t.get(i) == Some(&'{') => {
                let (value, end) = number(i + 1, 16, usize::MAX);
                (value & 0xFF, end + usize::from(t.get(end) == Some(&'}')))
            }
            'x' | 'u' | 'U' => {
                let (value, end) = number(i, 16, if c == 'x' { 2 } else if c == 'u' { 4 } else { 8 });
                if end == i {
                    out.extend(['\\', c]); // no number
                    continue;
                }
                (value, end)
            }
            'c' if i < close => (t[i] as u32 & 0x1f, i + 1),
            _ => {
                match c {
                    'a' => out.push('\u{07}'),
                    'b' => out.push('\u{08}'),
                    'e' | 'E' => out.push('\u{1B}'),
                    'f' => out.push('\u{0C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'v' => out.push('\u{0B}'),
                    '\\' | '\'' | '"' | '?' => out.push(c),
                    _ => out.extend(['\\', c]),
                }
                continue;
            }
        };
        if value == 0 {
            break;
        }
        out.extend(char::from_u32(value));
        i = end;
    }
    Some((out, close + 1))
}

struct Pending {
    delim: String,
    strip: bool,
}

/// `shellScan(text, skipHeredoc)`.
///
/// Deliberate difference (job-v05g): `$'…'` and `$"…"` are strings of their own. The original reads `$` and then `'…'`, so a
/// `\'` in the first ended it, and the next quote hid the rest of the line; the `$` stayed at the word (`$rm`). Its other
/// simplifications are kept here and made good in [`crate::reading`].
pub fn shell_scan(text: &str, skip_heredoc: bool) -> Vec<Token> {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut out: Vec<Token> = Vec::new();
    let mut seg_start = 0usize;
    let mut cur: Option<String> = None;
    let mut quoted = false;
    let mut quote_start: Option<usize> = None;
    let mut pending: Vec<Pending> = Vec::new();

    fn push(out: &mut Vec<Token>, cur: &mut Option<String>, quoted: &mut bool, quote_start: &mut Option<usize>) {
        if let Some(w) = cur.take() {
            out.push(Token::Word(Word { w, q: *quoted, quote_start: quote_start.take() }));
            *quoted = false;
        }
    }
    let mark = |cur: &Option<String>, quote_start: &mut Option<usize>| {
        if quote_start.is_none() {
            *quote_start = Some(cur.as_ref().map(|s| s.chars().count()).unwrap_or(0));
        }
    };

    let mut i = 0usize;
    while i < n {
        let c = t[i];
        if c == '$' && t.get(i + 1) == Some(&'$') {
            // The number of the process, not the start of `$'…'`.
            cur.get_or_insert_with(String::new).push_str("$$");
            i += 2;
            continue;
        } else if c == '$' && t.get(i + 1) == Some(&'"') {
            i += 1;
            continue;
        } else if let Some((string, end)) = (c == '$' && t.get(i + 1) == Some(&'\'')).then(|| ansi_c(&t, i + 2)).flatten() {
            mark(&cur, &mut quote_start);
            cur.get_or_insert_with(String::new).extend(string);
            quoted = true;
            i = end;
            continue;
        } else if c == '\'' {
            let end = t[i + 1..].iter().position(|&x| x == '\'').map(|p| p + i + 1).unwrap_or(n);
            mark(&cur, &mut quote_start);
            let s = cur.get_or_insert_with(String::new);
            s.extend(&t[i + 1..end]);
            quoted = true;
            i = end;
        } else if c == '"' {
            mark(&cur, &mut quote_start);
            let s = cur.get_or_insert_with(String::new);
            quoted = true;
            i += 1;
            while i < n && t[i] != '"' {
                if t[i] == '\\' && i + 1 < n && matches!(t[i + 1], '$' | '`' | '"' | '\\' | '\n') {
                    if t[i + 1] != '\n' {
                        s.push(t[i + 1]);
                    }
                    i += 2;
                } else {
                    s.push(t[i]);
                    i += 1;
                }
            }
        } else if c == '\\' {
            if i + 1 < n && t[i + 1] != '\n' {
                cur.get_or_insert_with(String::new).push(t[i + 1]);
            }
            i += 1;
        } else if c == '#' && cur.is_none() {
            while i + 1 < n && t[i + 1] != '\n' {
                i += 1;
            }
        } else if skip_heredoc && c == '<' && t.get(i + 1) == Some(&'<') && t.get(i + 2) != Some(&'<') && cur.is_none() {
            // heredoc: `<<EOF`, `<<-EOF`, `<<'EOF'`, `<< "EOF"`
            let mut k = i + 2;
            let strip = t.get(k) == Some(&'-');
            if strip {
                k += 1;
            }
            while matches!(t.get(k), Some(' ' | '\t')) {
                k += 1;
            }
            let mut delim = String::new();
            while k < n && !(is_js_space(t[k]) || matches!(t[k], ';' | '&' | '|' | '(' | ')' | '<' | '>')) {
                if !matches!(t[k], '\'' | '"' | '\\') {
                    delim.push(t[k]);
                }
                k += 1;
            }
            // A heredoc that feeds a shell (`bash <<EOF`) is code, so it is not skipped.
            let feeds_shell = out[seg_start..].iter().any(|tok| matches!(tok, Token::Word(w) if SHELLS.contains(&js_basename(&w.w))));
            if !delim.is_empty() && !feeds_shell {
                pending.push(Pending { delim, strip });
            }
            i = k;
            continue;
        } else if matches!(c, '\n' | ';' | '(' | ')') {
            push(&mut out, &mut cur, &mut quoted, &mut quote_start);
            out.push(Token::Sep(match c {
                '\n' => Sep::Newline,
                ';' => Sep::Semicolon,
                '(' => Sep::Open,
                _ => Sep::Close,
            }));
            seg_start = out.len();
            if c == '\n' && !pending.is_empty() {
                // Skip heredoc bodies up to the delimiter lines. A heredoc without its delimiter is
                // not skipped: a wrong guess must not hide commands.
                let after = heredoc_end(&t, i + 1, &pending);
                pending.clear();
                if let Some(after) = after {
                    i = after;
                    continue;
                }
            }
        } else if is_js_space(c) {
            push(&mut out, &mut cur, &mut quoted, &mut quote_start);
        } else if c == '&' && (t.get(i + 1) == Some(&'>') || cur.as_ref().is_some_and(|s| s.ends_with(['<', '>']))) {
            // `&>`, `2>&1` are redirections, not separators
            cur.get_or_insert_with(String::new).push(c);
        } else if c == '&' || c == '|' {
            push(&mut out, &mut cur, &mut quoted, &mut quote_start);
            let double = t.get(i + 1) == Some(&c);
            out.push(Token::Sep(match (c, double) {
                ('&', false) => Sep::Background,
                ('&', true) => Sep::And,
                ('|', false) => Sep::Pipe,
                _ => Sep::Or,
            }));
            seg_start = out.len();
            if double {
                i += 1;
            }
        } else {
            cur.get_or_insert_with(String::new).push(c);
        }
        i += 1;
    }
    push(&mut out, &mut cur, &mut quoted, &mut quote_start);
    out
}

/// `heredocEnd`: position after the line of the last delimiter, or `None` when one is missing.
fn heredoc_end(t: &[char], start: usize, pending: &[Pending]) -> Option<usize> {
    let n = t.len();
    let mut k = start;
    let mut idx = 0;
    while idx < pending.len() {
        if k > n {
            return None;
        }
        let end = t[k..].iter().position(|&c| c == '\n').map(|p| p + k).unwrap_or(n);
        let mut line = &t[k..end];
        if pending[idx].strip {
            let tabs = line.iter().take_while(|&&c| c == '\t').count();
            line = &line[tabs..];
        }
        if line.iter().copied().eq(pending[idx].delim.chars()) {
            idx += 1;
        }
        k = end + 1;
    }
    Some(k)
}

/// A simple command and the separator after it (`None` after the last one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub words: Vec<Word>,
    pub sep: Option<Sep>,
}

/// `segments(tokens)`.
pub fn segments(tokens: &[Token]) -> Vec<Segment> {
    let mut segs = Vec::new();
    let mut words = Vec::new();
    for t in tokens {
        match t {
            Token::Sep(s) => segs.push(Segment { words: std::mem::take(&mut words), sep: Some(*s) }),
            Token::Word(w) => words.push(w.clone()),
        }
    }
    segs.push(Segment { words, sep: None });
    segs
}

/// Words that the original strips before the command word (`CALL_PREFIXES`).
pub const CALL_PREFIXES: [&str; 19] =
    ["command", "exec", "env", "nohup", "time", "then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "export", "local", "declare", "readonly"];

fn is_call_prefix(w: &str) -> bool {
    CALL_PREFIXES.contains(&w)
}

/// `ASSIGN_RE` (`/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s`): name and value.
pub fn split_assignment(w: &str) -> Option<(&str, &str)> {
    let eq = w.find('=')?;
    let name = &w[..eq];
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((name, &w[eq + 1..]))
}

/// `stripLead(words)`: leading assignments (unquoted words only) and call prefixes.
pub fn strip_lead(words: &[Word]) -> (BTreeMap<String, String>, Vec<Word>) {
    let mut assign = BTreeMap::new();
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if !w.q {
            if let Some((name, value)) = split_assignment(&w.w) {
                assign.insert(name.to_string(), value.to_string());
                i += 1;
                continue;
            }
            if is_call_prefix(&w.w) {
                i += 1;
                continue;
            }
        }
        break;
    }
    (assign, words[i..].to_vec())
}

/// Possible lengths of the `(?:\d*|&)` prefix of the redirection expressions. A shorter run of
/// digits cannot help (the next character must be `<` or `>`), so only the whole run counts.
fn redirect_prefixes(w: &str) -> Vec<usize> {
    let digits = w.bytes().take_while(|b| b.is_ascii_digit()).count();
    let mut v = vec![digits];
    if digits == 0 && w.starts_with('&') {
        v.push(1);
    }
    v
}

/// Whether the operator of a redirection at the start of a word may be one: no quote stands in front of its end (`2>"/tmp/log"` is a
/// redirection, `">"x` is none).
pub(crate) fn unquoted_operator(w: &Word) -> bool {
    let digits = w.w.chars().take_while(char::is_ascii_digit).count();
    let operator = w.w.chars().skip(digits).take_while(|c| matches!(c, '<' | '>' | '&')).count();
    w.quote_start.map_or(!w.q, |at| operator > 0 && at >= digits + operator)
}

/// `REDIRECT_BARE` (`/^(?:\d*|&)[<>]{1,2}&?$/`): `>`, `2>`, `&>`, `>&` — the target is the next word.
pub fn is_redirect_bare(w: &str) -> bool {
    redirect_prefixes(w).into_iter().any(|p| {
        let r = &w.as_bytes()[p..];
        let ops = r.iter().take(2).take_while(|&&b| b == b'<' || b == b'>').count();
        ops >= 1 && (r.len() == ops || (r.len() == ops + 1 && r[ops] == b'&'))
    })
}

/// `REDIRECT_JOINED` (`/^(?:\d*|&)[<>]{1,2}&?\S+$/`): `2>/dev/null`, `>&2`.
pub fn is_redirect_joined(w: &str) -> bool {
    redirect_prefixes(w).into_iter().any(|p| {
        let r = &w[p..];
        // With a one-character operator the rest must be one or more non-space characters; a
        // longer operator only moves characters of that rest into the operator.
        r.starts_with(['<', '>']) && r.len() > 1 && !r[1..].chars().any(is_js_space)
    })
}

/// `dropRedirects(words)`: arguments without redirections (only unquoted words can be one).
///
/// Deliberate difference: a target in quotes (`2>"/tmp/log"`) makes the word no argument; for the original it stayed one, and in front
/// of a command it was the command word.
pub fn drop_redirects(words: &[Word]) -> Vec<Word> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if !w.q && is_redirect_bare(&w.w) {
            i += 2;
            continue;
        }
        if !(unquoted_operator(w) && is_redirect_joined(&w.w)) {
            out.push(w.clone());
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        shell_scan(text, true)
            .into_iter()
            .map(|t| match t {
                Token::Word(w) => w.w,
                Token::Sep(s) => format!("<{}>", s.as_str()),
            })
            .collect()
    }

    #[test]
    fn quoting_and_separators() {
        assert_eq!(words(r#"echo "a; rm -rf x""#), ["echo", "a; rm -rf x"]);
        assert_eq!(words("a && b || c | d & e"), ["a", "<&&>", "b", "<||>", "c", "<|>", "d", "<&>", "e"]);
        assert_eq!(words("cmd 2>&1 &>/dev/null"), ["cmd", "2>&1", "&>/dev/null"]);
        assert_eq!(words("X='a b'c"), ["X=a bc"]);
    }

    #[test]
    fn heredoc_skipped_unless_it_feeds_a_shell() {
        assert_eq!(words("cat <<'EOF'\nrm -rf x\nEOF\necho ok"), ["cat", "<\n>", "echo", "ok"]);
        assert_eq!(words("bash <<EOF\nrm -rf x\nEOF"), ["bash", "<\n>", "rm", "-rf", "x", "<\n>", "EOF"]);
        assert_eq!(words("cat <<EOF\nrm -rf x"), ["cat", "<\n>", "rm", "-rf", "x"]);
    }

    #[test]
    fn redirects() {
        for w in [">", "2>", "&>", ">&", ">>", "<", "2>>&"] {
            assert!(is_redirect_bare(w), "{w}");
        }
        for w in ["2>/dev/null", ">&2", "&>x", "<file", ">>>"] {
            assert!(is_redirect_joined(w), "{w}");
        }
        for w in ["x>", "a", "->", "> x"] {
            assert!(!is_redirect_bare(w) && !is_redirect_joined(w), "{w}");
        }
    }

    #[test]
    fn quote_start_marks_assignments_with_quoted_values() {
        let t = shell_scan(r#"X="ssh -V" "Y=z""#, true);
        let Token::Word(a) = &t[0] else { panic!() };
        let Token::Word(b) = &t[1] else { panic!() };
        assert_eq!((a.w.as_str(), a.quote_start), ("X=ssh -V", Some(2)));
        assert_eq!((b.w.as_str(), b.quote_start), ("Y=z", Some(0)));
    }
}
