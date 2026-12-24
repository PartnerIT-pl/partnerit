//! How bash cuts a line into commands and words, where the ported scanner ([`crate::shell::shell_scan`]) simplifies
//! (job-v05g). [`crate::detect`] reads with this module; the ported scanner stays for the ported classifier, which the
//! differential tests compare with the original.
//!
//! Deliberate differences from the original's `shellScan`:
//! - a substitution (`$(…)`, `` `…` ``, `<(…)`) and `${…}` are one part of the word they stand in, whatever quotes,
//!   separators and comments are in them ([`construct_end`]); [`substitution_spans`] gives their commands. In the original
//!   the first `"` inside `"$(…)"` ended the string, and everything behind it was read with the quotes the wrong way round;
//! - a `<` or `>` ends the word before it (`rm>/dev/null -rf x`), and a heredoc may stand directly behind a word;
//! - the delimiter of a heredoc may be quoted with spaces in it, and a `<<` in `((…))` is a shift;
//! - a heredoc that a later command of the pipeline gives to a shell (`cat <<EOF | sh`) is code. It is read as a text of its own,
//!   so that a quote in it ends with it;
//! - a quote or a substitution without its end is reported ([`Scan::open`]): the text behind it may be commands, because
//!   the terminal may already be inside a string that this quote ends.
//!
//! Every function reads its text a bounded number of times, also when it is deeply nested or never closed.

use std::collections::BTreeMap;
use std::ops::Range;

use crate::detect::{RESERVED, STANDARD_INPUT};
use crate::shell::{ansi_c, js_basename, Sep, Token, Word};

/// A command substitution in a line.
pub(crate) struct Span {
    /// Characters of the line it takes; for one in a heredoc body the empty range behind the heredoc's delimiter.
    pub range: Range<usize>,
    pub body: String,
    pub heredoc: bool,
}

/// `${…}` inside `${…}` is followed this deep; what is deeper is read as a command.
const MAX_BRACES: usize = 16;

/// A heredoc whose body starts behind the next line end.
struct Heredoc {
    delimiter: Vec<char>,
    strip: bool,
    /// The body is expanded (no part of the delimiter is quoted).
    expands: bool,
    /// A `\r` of a CRLF line end stands behind the delimiter: the lines of the body have one too.
    crlf: bool,
    /// Where the delimiter ends.
    at: usize,
}

/// The heredoc operator at `t[i]` (`<<`, `<<-`), or `None` when it has no delimiter.
fn heredoc_at(t: &[char], i: usize) -> Option<Heredoc> {
    let mut k = i + 2;
    let strip = t.get(k) == Some(&'-');
    if strip {
        k += 1;
    }
    while matches!(t.get(k), Some(' ' | '\t')) {
        k += 1;
    }
    let mut delimiter = Vec::new();
    let mut expands = true;
    let mut quote: Option<char> = None;
    while let Some(&c) = t.get(k) {
        match quote {
            Some(_) if c == '\n' => break,
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' && matches!(t.get(k + 1), Some('$' | '`' | '"' | '\\' | '\n')) => {
                delimiter.extend(t.get(k + 1).filter(|c| **c != '\n'));
                k += 1;
            }
            Some(_) => delimiter.push(c),
            None if matches!(c, '\'' | '"') => (quote, expands) = (Some(c), false),
            None if c == '$' && t.get(k + 1) == Some(&'\'') => {
                let (text, end) = ansi_c(t, k + 2)?;
                delimiter.extend(text);
                (k, expands) = (end, false);
                continue;
            }
            None if c == '$' && t.get(k + 1) == Some(&'"') => {}
            None if c == '\\' => {
                expands = false;
                if let Some(&next) = t.get(k + 1).filter(|n| **n != '\n') {
                    delimiter.push(next);
                    k += 1;
                }
            }
            // `<<$(a)`: the text of a substitution is a part of the delimiter as it stands.
            None if starts_construct(t, k) => {
                let end = construct_end(t, k)?;
                delimiter.extend(&t[k..end]);
                k = end;
                continue;
            }
            None if blank_at(t, k) || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>') => break,
            None => delimiter.push(c),
        }
        k += 1;
    }
    (!delimiter.is_empty() || !expands).then_some(Heredoc { delimiter, strip, expands, crlf: t[k.min(t.len())..].starts_with(&['\r', '\n']), at: k })
}

/// The heredocs whose bodies a shell reads, by where their delimiters end: the body and the position behind the line that ends it.
/// `None` when it has no such line: then it is read like the lines around it.
pub(crate) type CodeBodies = BTreeMap<usize, Option<(Range<usize>, usize)>>;

/// Bodies that are code are followed this deep in one another; what is deeper is read like the lines around it.
const MAX_BODIES: usize = 8;

/// The body of `heredoc` that starts at `t[from]`, and the position behind its delimiter's line; `None` without that line.
fn heredoc_body(t: &[char], from: usize, heredoc: &Heredoc) -> Option<(Range<usize>, usize)> {
    let mut k = from;
    while k <= t.len() {
        let start = k;
        let mut end = line_end(t, k);
        // In a body that is expanded a backslash at the end of a line joins it with the next one.
        let mut joined: Vec<char> = Vec::new();
        while heredoc.expands && end < t.len() && t[k..end].iter().rev().take_while(|c| **c == '\\').count() % 2 == 1 {
            joined.extend(&t[k..end - 1]);
            k = end + 1;
            end = line_end(t, k);
        }
        let whole;
        let mut line = &t[k..end];
        if !joined.is_empty() {
            joined.extend(line);
            whole = joined;
            line = &whole;
        }
        if heredoc.strip {
            line = &line[line.iter().take_while(|&&c| c == '\t').count()..];
        }
        // Text with CRLF line ends: the `\r` is no part of the delimiter, so it is no part of this line either. (Only the last line
        // may be without one.)
        let ends = if heredoc.crlf { line.strip_suffix(&['\r']) == Some(&heredoc.delimiter[..]) || (end == t.len() && line == heredoc.delimiter) } else { line == heredoc.delimiter };
        if ends {
            return Some((from..start, (end + 1).min(t.len())));
        }
        k = end + 1;
    }
    None
}

fn line_end(t: &[char], from: usize) -> usize {
    t[from..].iter().position(|&c| c == '\n').map_or(t.len(), |p| p + from)
}

/// The position behind the bodies that start at `t[from]`; `from` itself when a delimiter is missing: a wrong guess must
/// not hide commands. After the first missing one no other is looked for (`missing`), so the text is searched once.
fn behind_bodies(t: &[char], from: usize, pending: &mut Vec<Heredoc>, missing: &mut bool) -> usize {
    let mut k = from;
    for heredoc in std::mem::take(pending) {
        match (!*missing).then(|| heredoc_body(t, k, &heredoc)).flatten() {
            Some((_, next)) => k = next,
            None => {
                *missing = true;
                return from;
            }
        }
    }
    k
}

/// The index of the closing quote of `'…'` whose text starts at `t[from]`.
fn single_end(t: &[char], from: usize) -> Option<usize> {
    t[from.min(t.len())..].iter().position(|&c| c == '\'').map(|p| p + from)
}

/// The index behind the backtick that closes the one at `t[i]`.
fn backtick_end(t: &[char], i: usize) -> Option<usize> {
    let mut k = i + 1;
    while k < t.len() {
        match t[k] {
            '`' => return Some(k + 1),
            '\\' => k += 2,
            _ => k += 1,
        }
    }
    None
}

/// What a construct is inside of, from the outside in ([`construct_end`]).
enum Inside {
    /// Commands: `$(…)`, `<(…)`, `(…)`. `pattern`: where a pattern of `case` stands. `group`: a `(…)`, which is no part of a
    /// word.
    Commands { cases: usize, pending: Vec<Heredoc>, first: bool, pattern: bool, group: bool },
    /// `$((…))` and `((…))`: how many parentheses are open.
    Arithmetic(usize),
    /// `"…"`.
    Double,
    /// `${…}`, and whether it stands in `"…"`.
    Braces { quoted: bool },
}

fn commands() -> Inside {
    Inside::Commands { cases: 0, pending: Vec::new(), first: true, pattern: false, group: false }
}

/// Whether white space between words stands at `t[i]`: a space, a tab, a line end. Any other (a vertical tab, a no-break space)
/// is a character of the word for bash, unlike for the ported scanner. A `\r` counts only as a part of a CRLF line end.
fn blank_at(t: &[char], i: usize) -> bool {
    match t[i] {
        ' ' | '\t' | '\n' => true,
        '\r' => t.get(i + 1).is_none_or(|c| *c == '\n'),
        _ => false,
    }
}

/// Whether one of the constructs of [`construct_end`] that may stand in a string starts at `t[i]`.
fn starts_construct(t: &[char], i: usize) -> bool {
    t[i] == '`' || (t[i] == '$' && matches!(t.get(i + 1), Some('(' | '{')))
}

/// The index behind the construct that starts at `t[i]`: `$(…)`, `$((…))`, `((…))`, `<(…)`, `>(…)`, `${…}`, `` `…` ``.
/// Quotes, comments, heredocs and `case` patterns in it are read, so a `)` in them does not end it. `None` when it has no
/// end.
fn construct_end(t: &[char], i: usize) -> Option<usize> {
    construct_end_in(t, i, false)
}

/// How far the end of an index (`${x[…]}`) is looked for, and how much of the text behind one that is not read is looked at.
const MAX_INDEX: usize = 256;
const MAX_REST: usize = 4096;

/// The index behind the `[…]` that starts at `t[from]`; `None` when it is not certain.
fn behind_index(t: &[char], from: usize) -> Option<usize> {
    let t = &t[..t.len().min(from + MAX_INDEX)];
    let (mut brackets, mut parentheses) = (0_usize, 0_usize);
    let mut k = from;
    while let Some(&c) = t.get(k) {
        match c {
            '\\' => k += 1,
            '\'' | '"' => k += 1 + t[k + 1..].iter().position(|q| *q == c)?,
            '`' => return None,
            '(' => parentheses += 1,
            ')' => parentheses = parentheses.checked_sub(1)?,
            '[' if parentheses == 0 => brackets += 1,
            ']' if parentheses == 0 => brackets -= 1,
            _ => {}
        }
        k += 1;
        if brackets == 0 {
            return Some(k);
        }
    }
    None
}

/// Whether a `'` in the `${…}` at `t[i]` is an ordinary character when that stands in `"…"` or in a heredoc: in a default value
/// (`"${x:-it's}"`) it is, in a pattern (`"${x#'a'}"`) it quotes. `None` when the operator is not found.
fn plain_apostrophes(t: &[char], i: usize) -> Option<bool> {
    let operator = |k: usize| matches!(t.get(k), Some('#' | '%' | '/' | '^' | ','));
    // `${#x}` is a length, `${##x}` and `${#%x}` cut `$#`, `${!x}` reads the variable that `x` names.
    let from = i + 2 + usize::from(matches!(t.get(i + 2), Some('#' | '!')) && !matches!(t.get(i + 3), None | Some('}')));
    if t.get(i + 2) == Some(&'#') && operator(from) {
        return Some(false);
    }
    let behind = match t.get(from) {
        Some(c) if c.is_ascii_alphanumeric() || *c == '_' => from + t[from..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').count(),
        Some('@' | '*' | '?' | '$' | '-' | '!' | '#') => from + 1,
        _ => from,
    };
    if t.get(behind) != Some(&'[') {
        return Some(!operator(behind));
    }
    match behind_index(t, behind) {
        Some(behind) => Some(!operator(behind)),
        // Without a `'` in the rest there is no question.
        None => (t.len() - behind < MAX_REST && !t[behind..].contains(&'\'')).then_some(true),
    }
}

/// [`construct_end`] for one that stands in `"…"` (`quoted`) or not. `None` also when it is not certain which `'` in it quotes
/// ([`Scan::unclosed`]).
fn construct_end_in(t: &[char], i: usize, quoted: bool) -> Option<usize> {
    if t[i] == '`' {
        return backtick_end(t, i);
    }
    let mut open: Vec<Inside> = Vec::new();
    let mut missing = false;
    // Behind the last escaped character or construct: a `#` there is in the middle of a word, whatever the character before is.
    let mut joined = 0;
    let mut k = i;
    loop {
        let c = *t.get(k)?;
        let next = t.get(k + 1).copied();
        // What opens something in every state.
        if c == '\\' {
            k += 2;
            joined = k;
            if let Some(Inside::Commands { first, .. }) = open.last_mut() {
                *first = false;
            }
            continue;
        }
        if c == '`' {
            k = backtick_end(t, k)?;
            joined = k;
            continue;
        }
        // `$$` is the number of the process: what follows is not `$'…'` or `$(…)`.
        if c == '$' && next == Some('$') {
            k += 2;
            continue;
        }
        if c == '$' && next == Some('{') {
            let inside = matches!(open.last(), Some(Inside::Double | Inside::Braces { quoted: true })) || (open.is_empty() && quoted);
            open.push(Inside::Braces { quoted: inside && plain_apostrophes(t, k)? });
            k += 2;
            continue;
        }
        if c == '$' && next == Some('(') {
            let arithmetic = t.get(k + 2) == Some(&'(');
            open.push(if arithmetic { Inside::Arithmetic(2) } else { commands() });
            k += if arithmetic { 3 } else { 2 };
            continue;
        }
        let Some(top) = open.last_mut() else {
            // The start: `((`, `<(`, `>(`.
            let arithmetic = c == '(';
            open.push(if arithmetic { Inside::Arithmetic(2) } else { commands() });
            k += 2;
            continue;
        };
        k += 1;
        match top {
            Inside::Double => {
                if c == '"' {
                    open.pop();
                }
            }
            Inside::Arithmetic(depth) => match c {
                '(' => *depth += 1,
                ')' => {
                    *depth -= 1;
                    if *depth == 0 {
                        open.pop();
                        joined = k;
                    } else if *depth == 1 && next != Some(')') {
                        // `$((a); b)`: no arithmetic, but a command in parentheses.
                        *top = Inside::Commands { cases: 0, pending: Vec::new(), first: false, pattern: false, group: false };
                    }
                }
                '"' => open.push(Inside::Double),
                '\'' => k = single_end(t, k)? + 1,
                _ => {}
            },
            Inside::Braces { quoted } => match c {
                '}' => {
                    open.pop();
                    joined = k;
                }
                '"' => open.push(Inside::Double),
                '$' if next == Some('\'') && !*quoted => k = ansi_c(t, k + 1)?.1,
                '\'' if !*quoted => k = single_end(t, k)? + 1,
                _ => {}
            },
            Inside::Commands { cases, pending, first, pattern, group } => match c {
                '\n' => {
                    k = behind_bodies(t, k, pending, &mut missing);
                    *first = true;
                }
                '\'' => (k, *first) = (single_end(t, k)? + 1, false),
                '$' if next == Some('\'') => (k, *first) = (ansi_c(t, k + 1)?.1, false),
                '"' => {
                    *first = false;
                    open.push(Inside::Double);
                }
                // `case x in (a) …`
                '(' if *pattern => {}
                '(' => open.push(Inside::Commands { cases: 0, pending: Vec::new(), first: true, pattern: false, group: true }),
                // The end of a pattern of `case`.
                ')' if *cases > 0 => (*first, *pattern) = (true, false),
                ')' => {
                    let group = *group;
                    if !group {
                        joined = k;
                    }
                    open.pop();
                    // `f() { case …`: a command may start behind it.
                    if let (true, Some(Inside::Commands { first, .. })) = (group, open.last_mut()) {
                        *first = true;
                    }
                }
                ';' | '&' | '|' => {
                    *first = true;
                    *pattern |= *cases > 0 && c == ';' && matches!(next, Some(';' | '&'));
                }
                '#' if joined != k - 1 && (k < 2 || blank_at(t, k - 2) || matches!(t[k - 2], ';' | '&' | '|' | '(' | ')')) => k = line_end(t, k),
                '<' if next == Some('<') && t.get(k + 1) == Some(&'<') => k += 2,
                '<' if next == Some('<') => {
                    if let Some(heredoc) = heredoc_at(t, k - 1) {
                        k = heredoc.at;
                        pending.push(heredoc);
                    } else {
                        k += 1;
                    }
                }
                _ if blank_at(t, k - 1) => {}
                _ => {
                    let from = k - 1;
                    while t.get(k).is_some_and(|c| c.is_ascii_alphanumeric()) {
                        k += 1;
                    }
                    if *first {
                        let word: String = t[from..k].iter().collect();
                        match word.as_str() {
                            "case" if !*pattern => *cases += 1,
                            "esac" => (*cases, *pattern) = (cases.saturating_sub(1), false),
                            _ => {}
                        }
                        *first = matches!(word.as_str(), "then" | "do" | "else" | "elif" | "if" | "while" | "until" | "time" | "{" | "!");
                    } else if *cases > 0 && !*pattern && t[from..k] == ['i', 'n'] {
                        // The first pattern, or `esac`.
                        (*first, *pattern) = (true, true);
                    }
                }
            },
        }
        if open.is_empty() {
            return Some(k);
        }
    }
}

/// The commands of a `` `…` `` between `t[from]` and `t[to]`: one level of backslashes is taken off.
fn backtick_body(t: &[char], from: usize, to: usize, quoted: bool) -> String {
    let mut out = String::new();
    let mut k = from;
    while k < to {
        if t[k] == '\\' && k + 1 < to && (matches!(t[k + 1], '`' | '\\' | '$') || (quoted && t[k + 1] == '"')) {
            k += 1;
        }
        out.push(t[k]);
        k += 1;
    }
    out
}

/// The command substitutions the shell would run: `$(…)` and `` `…` `` outside single quotes (also inside double quotes and
/// `${…}`), with `process` also `<(…)` and `>(…)`, and those in heredoc bodies with an unquoted delimiter. One without its
/// end reaches to the end of the text. Comments and the bodies of heredocs with a quoted delimiter are skipped, but not the
/// bodies in `code` ([`Scan::code`]): a shell reads those, so they are commands.
pub(crate) fn substitution_spans(t: &[char], process: bool, code: &CodeBodies) -> Vec<Span> {
    let mut out = Vec::new();
    spans(t, 0..t.len(), process, code, false, false, 0, &mut out);
    out
}

/// The index behind the construct that starts at `t[i]`, the end of the text when it has no end, and `None` when none starts there.
pub(crate) fn behind_construct(t: &[char], i: usize) -> Option<usize> {
    let process = matches!(t[i], '<' | '>') && t.get(i + 1) == Some(&'(');
    (process || starts_construct(t, i)).then(|| construct_end(t, i).unwrap_or(t.len()))
}

/// Whether a command begins at `t[i]` of `t[from..]`: the text begins there, or a separator or a reserved word (`if`, `!`) that
/// begins a command itself stands before it. `joined` as in [`construct_end`]: a separator that ends there is none.
fn begins_command(t: &[char], from: usize, i: usize, joined: usize) -> bool {
    let mut i = i;
    // (`if ! [[`: no more than a few of them.)
    for _ in 0..8 {
        while i > from && matches!(t[i - 1], ' ' | '\t') {
            i -= 1;
        }
        if i == from || (i != joined && matches!(t[i - 1], '\n' | ';' | '&' | '|' | '(' | ')')) {
            return true;
        }
        let word = t[from..i].iter().rev().take(6).take_while(|c| c.is_ascii_alphabetic() || matches!(c, '!' | '{')).count();
        let text: String = t[i - word..i].iter().collect();
        if word == 0 || !(text == "time" || RESERVED.contains(&text.as_str())) || !(i - word == from || matches!(t[i - word - 1], ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')')) {
            return false;
        }
        i -= word;
    }
    false
}

/// Whether a `[[ … ]]` begins (`Some(true)`) or ends at `t[i]`, outside quotes. In one, a `#` behind a parenthesis belongs to a
/// regular expression; elsewhere `[[` is a word like any other.
fn test_at(t: &[char], from: usize, i: usize, joined: usize) -> Option<bool> {
    let blank = |k: usize| t.get(k).is_none_or(|_| blank_at(t, k));
    match (t[i], t.get(i + 1)) {
        ('[', Some('[')) if blank(i + 2) && i != joined => begins_command(t, from, i, joined).then_some(true),
        (']', Some(']')) if i > from && blank(i - 1) => Some(false),
        _ => None,
    }
}

/// The substitutions of `t[range]`. `text`: the body of a heredoc, where quotes are plain characters.
#[allow(clippy::too_many_arguments)]
fn spans(t: &[char], range: Range<usize>, process: bool, code: &CodeBodies, mut in_double: bool, text: bool, depth: usize, out: &mut Vec<Span>) {
    let n = range.end;
    let mut pending: Vec<Heredoc> = Vec::new();
    // A quoted delimiter was not found: no other one is looked for, so the text is searched once.
    let mut missing = false;
    // The end of a `((…))`, where `<<` is a shift.
    let mut arithmetic = 0;
    // In `[[ … ]]` a `#` behind a parenthesis belongs to a regular expression.
    let mut test = false;
    // Behind the last escaped character or construct, as in [`construct_end`].
    let mut joined = usize::MAX;
    let mut i = range.start;
    while i < n {
        let c = t[i];
        let next = t.get(i + 1).filter(|_| i + 1 < n).copied();
        match c {
            '\\' => {
                i += 1;
                joined = i + 1;
            }
            '$' if next == Some('$') => i += 1,
            '`' => {
                let end = backtick_end(&t[..n], i);
                let to = end.map_or(n, |e| e - 1);
                out.push(Span { range: i..end.unwrap_or(n), body: backtick_body(t, i + 1, to, in_double), heredoc: false });
                i = end.unwrap_or(n);
                joined = i;
                continue;
            }
            '$' if next == Some('{') => {
                let end = construct_end_in(&t[..n], i, in_double || text);
                let inside = i + 2..end.map_or(n, |e| e - 1);
                if depth < MAX_BRACES {
                    spans(t, inside, process, code, in_double, text, depth + 1, out);
                } else {
                    out.push(Span { range: i..end.unwrap_or(n), body: t[inside].iter().collect(), heredoc: false });
                }
                i = end.unwrap_or(n);
                joined = i;
                continue;
            }
            '$' | '<' | '>' if next == Some('(') && (c == '$' || (process && !in_double && !text)) => {
                let end = construct_end(&t[..n], i);
                out.push(Span { range: i..end.unwrap_or(n), body: t[i + 2..end.map_or(n, |e| e - 1)].iter().collect(), heredoc: false });
                i = end.unwrap_or(n);
                joined = i;
                continue;
            }
            _ if text => {}
            '"' => in_double = !in_double,
            _ if in_double => {}
            '$' if next == Some('\'') => {
                i = ansi_c(&t[..n], i + 2).map_or(n, |(_, end)| end);
                continue;
            }
            '\'' => i = single_end(&t[..n], i + 1).unwrap_or(n),
            '[' | ']' if next == Some(c) => test = test_at(&t[..n], range.start, i, joined).unwrap_or(test),
            // (No test goes on behind it.)
            ';' => test = false,
            '#' if test && i > range.start && t[i - 1] == ')' => {}
            '#' if depth == 0 && i != joined && (i == range.start || matches!(t[i - 1], ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')')) => {
                i = line_end(&t[..n], i);
                continue;
            }
            '(' if next == Some('(') && i >= arithmetic => arithmetic = construct_end(&t[..n], i).unwrap_or(n),
            // A here-string is no heredoc, but its second `<` would start one below and hide a substitution in it.
            '<' if t[i..n].starts_with(&['<', '<', '<']) => {
                i += 3;
                continue;
            }
            '<' if next == Some('<') && i >= arithmetic => {
                if let Some(heredoc) = heredoc_at(&t[..n], i) {
                    i = heredoc.at;
                    pending.push(heredoc);
                    continue;
                }
            }
            '\n' if !pending.is_empty() => {
                let mut k = i + 1;
                for heredoc in pending.drain(..) {
                    let commands = code.get(&heredoc.at);
                    if let Some(Some((body, behind))) = commands.filter(|_| !heredoc.expands) {
                        spans(t, body.clone(), process, code, false, false, depth, out);
                        k = *behind;
                        continue;
                    }
                    // The rest of the text is read like the lines around it: a body that a shell reads, and, as in
                    // [`behind_bodies`], what stands behind a heredoc without its end.
                    if !heredoc.expands && (missing || commands.is_some()) {
                        missing = true;
                        break;
                    }
                    let found = heredoc_body(&t[..n], k, &heredoc);
                    if !heredoc.expands && found.is_none() {
                        missing = true;
                        break;
                    }
                    let (body, behind) = found.unwrap_or((k.min(n)..n, n));
                    if heredoc.expands {
                        let first = out.len();
                        spans(t, body, false, code, false, true, depth, out);
                        for span in &mut out[first..] {
                            (span.range, span.heredoc) = (heredoc.at..heredoc.at, true);
                        }
                    }
                    k = behind;
                }
                i = k;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
}

/// A line cut into words and separators.
pub(crate) struct Scan {
    pub tokens: Vec<Token>,
    /// What stands behind a quote, a substitution or a `${` that has no end.
    /// (Of several, the texts one below the other.)
    pub open: Option<String>,
    /// A `$(…)` or `<(…)` has no end, or it is not certain which quotes in a `${…}` count: what of the text is a command is not known.
    pub unclosed: bool,
    /// The heredocs whose bodies a shell reads: the bodies are in `tokens`.
    pub code: CodeBodies,
    /// Where the comments are.
    pub comments: Vec<Range<usize>>,
}

/// Commands that read commands from their input, besides those of the original.
const READS_COMMANDS: [&str; 14] = ["ksh", "mksh", "ash", "fish", "rbash", "csh", "tcsh", "su", "runuser", "busybox", "at", "batch", "parallel", "sem"];
/// Variables that name the shell of the person.
const SHELL_VARIABLES: [&str; 4] = ["$SHELL", "${SHELL}", "$BASH", "${BASH}"];

/// Whether an `ssh` in `tokens` has no command: the shell there reads what the line gives it. With one (`ssh host 'cat > x' <<E`) that
/// command does. `gcloud compute ssh NAME` too.
fn shell_elsewhere(tokens: &[Token]) -> bool {
    tokens.split(|t| matches!(t, Token::Sep(_))).any(|command| {
        let words: Vec<&str> = command.iter().filter_map(|t| if let Token::Word(w) = t { Some(w.w.as_str()) } else { None }).collect();
        let Some(at) = words.iter().position(|w| js_basename(w) == "ssh") else { return false };
        if words[..at].iter().any(|w| js_basename(w) == "gcloud") {
            return !words[at..].iter().any(|w| *w == "--" || w.starts_with("--comm"));
        }
        let mut operands = 0;
        let mut i = at + 1;
        while let Some(w) = words.get(i) {
            i += 1;
            if w.starts_with(['<', '>']) || w.starts_with("2>") {
                i += usize::from(w.ends_with(['<', '>']));
            } else if let Some(letters) = w.strip_prefix('-').filter(|l| !l.is_empty()) {
                // The value of the last letter is the next word.
                let value = letters.char_indices().find(|(_, c)| "BbcDEeFIiJLlmOoPpQRSWw".contains(*c));
                i += usize::from(value.is_some_and(|(at, _)| at + 1 == letters.len()));
            } else {
                operands += 1;
            }
        }
        operands == 1
    })
}

/// The bodies of the heredocs that `cat` puts into `text` (`"$(cat <<E …)"`).
pub(crate) fn inserted_heredocs(text: &str) -> Vec<String> {
    let t: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] != '$' || t.get(i + 1) != Some(&'(') {
            i += 1;
            continue;
        }
        let end = construct_end(&t, i).unwrap_or(t.len());
        let body = &t[i + 2..end.saturating_sub(1).max(i + 2)];
        let line = line_end(body, 0);
        let head: String = body[..line].iter().collect();
        if head.split_whitespace().next().is_some_and(|w| js_basename(w) == "cat") {
            let heredoc = (0..line).find(|&k| body[k..].starts_with(&['<', '<']) && !body[k..].starts_with(&['<', '<', '<'])).and_then(|k| heredoc_at(body, k));
            if let Some((inside, _)) = heredoc.and_then(|heredoc| heredoc_body(body, (line + 1).min(body.len()), &heredoc)) {
                out.push(body[inside].iter().collect());
            }
        }
        i = end;
    }
    out
}

/// Whether one of the words is a command that takes its input for commands (as in the original, wherever it stands: `sudo
/// sh`, `ssh host bash`).
fn reads_commands(tokens: &[Token]) -> bool {
    let words = || tokens.iter().filter_map(|t| if let Token::Word(w) = t { Some(w.w.as_str()) } else { None });
    // `sudo -i`, `doas -s`.
    let shell = |w: &str| matches!(w, "-i" | "-s" | "--login" | "--shell");
    words().any(|w| crate::shell::SHELLS.contains(&js_basename(w)) || READS_COMMANDS.contains(&js_basename(w)) || SHELL_VARIABLES.contains(&w))
        || shell_elsewhere(tokens)
        // `. /dev/stdin <<E`
        || words().zip(words().skip(1)).any(|(w, file)| matches!(w, "source" | ".") && STANDARD_INPUT.contains(&file))
        || (words().any(|w| matches!(js_basename(w), "sudo" | "doas")) && words().any(shell))
}

/// The words being collected.
#[derive(Default)]
struct Words {
    tokens: Vec<Token>,
    word: Option<String>,
    quote_start: Option<usize>,
}

impl Words {
    fn push(&mut self, c: char) {
        self.word.get_or_insert_with(String::new).push(c);
    }

    fn extend(&mut self, part: &[char]) {
        self.word.get_or_insert_with(String::new).extend(part);
    }

    fn quote(&mut self) {
        let at = self.word.get_or_insert_with(String::new).chars().count();
        self.quote_start.get_or_insert(at);
    }

    fn end_word(&mut self) {
        let quote_start = self.quote_start.take();
        if let Some(w) = self.word.take() {
            self.tokens.push(Token::Word(Word { w, q: quote_start.is_some(), quote_start }));
        }
    }
}

/// Cuts `text` into words and separators. Heredoc bodies are left out, unless a shell reads them.
pub(crate) fn scan(text: &str) -> Scan {
    let t: Vec<char> = text.chars().collect();
    let mut read = Scan { tokens: Vec::new(), open: None, unclosed: false, code: CodeBodies::new(), comments: Vec::new() };
    scan_range(&t, 0..t.len(), 0, &mut read);
    read
}

/// [`scan`] of `t[range]`, a text of its own, whose words and separators go behind those that `read` has. `depth`: how many bodies
/// of heredocs it stands in.
fn scan_range(t: &[char], range: Range<usize>, depth: usize, read: &mut Scan) {
    let n = range.end;
    let t = &t[..n];
    let mut out = Words::default();
    let mut open: Option<String> = None;
    // Behind the last escaped character or construct, as in [`construct_end`], and whether this is in a `[[ … ]]`.
    let mut joined = usize::MAX;
    let mut test = false;
    let mut pending: Vec<Heredoc> = Vec::new();
    // Where the commands of this line start: for a heredoc that a later one of them reads.
    let mut line_start = 0;
    let mut missing = false;
    let mut arithmetic = 0;
    let mut i = range.start;
    let rest = |from: usize| Some(t[from.min(n)..].iter().collect::<String>());
    while i < n {
        let c = t[i];
        let next = t.get(i + 1).copied();
        if matches!(c, '[' | ']') && out.word.is_none() {
            test = test_at(t, range.start, i, joined).unwrap_or(test);
        }
        let process = matches!(c, '<' | '>') && next == Some('(') && !out.word.as_ref().is_some_and(|w| w.ends_with(['<', '>']));
        if c == '$' && next == Some('$') {
            out.extend(&['$', '$']);
            i += 2;
            continue;
        } else if c == '$' && next == Some('\'') {
            out.quote();
            let Some((s, end)) = ansi_c(t, i + 2) else {
                open = rest(i + 2);
                break;
            };
            out.extend(&s);
            i = end;
            continue;
        } else if c == '$' && next == Some('"') {
            // `$"…"`: a translated string; the `$` is no part of it.
        } else if starts_construct(t, i) || process {
            let Some(end) = construct_end(t, i) else {
                // Its commands are found by `substitution_spans`; a `${` has none of its own.
                if next == Some('{') {
                    open = rest(i + 2);
                }
                read.unclosed |= next == Some('(');
                out.extend(&t[i..]);
                break;
            };
            if process {
                out.end_word();
            }
            out.extend(&t[i..end]);
            i = end;
            joined = i;
            continue;
        } else if c == '\'' {
            out.quote();
            let Some(end) = single_end(t, i + 1) else {
                open = rest(i + 1);
                break;
            };
            out.extend(&t[i + 1..end]);
            i = end;
        } else if c == '"' {
            out.quote();
            let from = i + 1;
            i += 1;
            while i < n && t[i] != '"' {
                if t[i] == '\\' && i + 1 < n && matches!(t[i + 1], '$' | '`' | '"' | '\\' | '\n') {
                    if t[i + 1] != '\n' {
                        out.push(t[i + 1]);
                    }
                    i += 2;
                } else if t[i] == '$' && t.get(i + 1) == Some(&'$') {
                    out.extend(&['$', '$']);
                    i += 2;
                } else if starts_construct(t, i) {
                    let end = construct_end_in(t, i, true);
                    read.unclosed |= end.is_none() && (t.get(i + 1) == Some(&'(') || (t[i] == '$' && plain_apostrophes(t, i).is_none()));
                    out.extend(&t[i..end.unwrap_or(n)]);
                    i = end.unwrap_or(n);
                } else {
                    out.push(t[i]);
                    i += 1;
                }
            }
            if i >= n {
                open = rest(from);
                break;
            }
        } else if c == '\\' {
            if let Some(c) = next.filter(|c| *c != '\n') {
                out.push(c);
            }
            i += 1;
            joined = i + 1;
        } else if c == '#' && out.word.is_none() && !(i > range.start && t[i - 1] == ')' && test) {
            let end = line_end(t, i);
            read.comments.push(i..end);
            i = end;
            continue;
        } else if c == '<' && next == Some('<') && t.get(i + 2) != Some(&'<') && i >= arithmetic && !out.word.as_ref().is_some_and(|w| w.ends_with('<')) {
            if let Some(heredoc) = heredoc_at(t, i) {
                // `0<<EOF`: the number belongs to the redirection.
                if out.word.as_ref().is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit())) {
                    out.word = None;
                }
                out.end_word();
                i = heredoc.at;
                pending.push(heredoc);
                continue;
            }
            out.push(c);
        } else if matches!(c, '<' | '>') {
            // A redirection ends the word before it, unless that is its number or its first character.
            if out.quote_start.is_some() || out.word.as_ref().is_some_and(|w| !w.bytes().all(|b| b.is_ascii_digit()) && !matches!(w.trim_start_matches(|c: char| c.is_ascii_digit()), "&" | "&>" | "<" | ">" | "<<")) {
                out.end_word();
            }
            out.push(c);
        } else if matches!(c, '\n' | ';' | '(' | ')') {
            out.end_word();
            test &= c != ';';
            if c == '(' && next == Some('(') && i >= arithmetic {
                arithmetic = construct_end(t, i).unwrap_or(n);
            }
            out.tokens.push(Token::Sep(match c {
                '\n' => Sep::Newline,
                ';' => Sep::Semicolon,
                '(' => Sep::Open,
                _ => Sep::Close,
            }));
            if c == '\n' {
                let code = !pending.is_empty() && reads_commands(&out.tokens[line_start..]);
                line_start = out.tokens.len();
                if !code {
                    i = behind_bodies(t, i + 1, &mut pending, &mut missing);
                    continue;
                }
                i += 1;
                for heredoc in std::mem::take(&mut pending) {
                    let found = (!missing && depth < MAX_BODIES).then(|| heredoc_body(t, i, &heredoc)).flatten();
                    if let Some((body, behind)) = found.clone() {
                        read.tokens.append(&mut out.tokens);
                        scan_range(t, body, depth + 1, read);
                        read.tokens.push(Token::Sep(Sep::Newline));
                        i = behind;
                    } else {
                        // The rest is read like the lines around it, and so are the bodies behind this one.
                        missing = true;
                    }
                    read.code.insert(heredoc.at, found);
                }
                line_start = out.tokens.len();
                continue;
            }
        } else if blank_at(t, i) {
            out.end_word();
        } else if c == '&' && (next == Some('>') || out.word.as_ref().is_some_and(|s| s.ends_with(['<', '>']))) {
            // `&>`, `2>&1` are redirections, not separators. `&>` ends the word before it.
            if next == Some('>') && !out.word.as_ref().is_some_and(|s| s.ends_with(['<', '>'])) {
                out.end_word();
            }
            out.push(c);
        } else if c == '&' || c == '|' {
            // `>|` is a redirection.
            if c == '|' && out.quote_start.is_none() && out.word.as_ref().is_some_and(|w| w.trim_start_matches(|c: char| c.is_ascii_digit()) == ">") {
                i += 1;
                continue;
            }
            out.end_word();
            let double = next == Some(c);
            out.tokens.push(Token::Sep(match (c, double) {
                ('&', false) => Sep::Background,
                ('&', true) => Sep::And,
                ('|', false) => Sep::Pipe,
                _ => Sep::Or,
            }));
            i += usize::from(double);
        } else {
            out.push(c);
        }
        i += 1;
    }
    out.end_word();
    read.tokens.append(&mut out.tokens);
    if let Some(rest) = open {
        read.open = Some(read.open.take().map_or_else(|| rest.clone(), |before| format!("{before}\n{rest}")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        scan(text)
            .tokens
            .into_iter()
            .map(|t| match t {
                Token::Word(w) => w.w,
                Token::Sep(s) => format!("<{}>", s.as_str()),
            })
            .collect()
    }

    fn bodies(text: &str) -> Vec<String> {
        substitution_spans(&text.chars().collect::<Vec<_>>(), true, &scan(text).code).into_iter().map(|s| s.body).collect()
    }

    // Each expectation was compared with what bash 5 prints for the line.
    #[test]
    fn a_construct_is_one_part_of_its_word() {
        assert_eq!(words(r#"echo "$(echo "a b")" c"#), ["echo", r#"$(echo "a b")"#, "c"]);
        assert_eq!(words("echo $(a; b) `c; d` x"), ["echo", "$(a; b)", "`c; d`", "x"]);
        assert_eq!(words(r#"echo ${x#\"}; y"#), ["echo", r#"${x#\"}"#, "<;>", "y"]);
        assert_eq!(words(r#"echo "${x#"a"}"; y"#), ["echo", r#"${x#"a"}"#, "<;>", "y"]);
        assert_eq!(words("diff <(a; b) >(c)"), ["diff", "<(a; b)", ">(c)"]);
        assert_eq!(words("echo $(case x in x) a;; (y) b;; esac) c"), ["echo", "$(case x in x) a;; (y) b;; esac)", "c"]);
        assert_eq!(words("echo $(a # it's )\nb) c"), ["echo", "$(a # it's )\nb)", "c"]);
        assert_eq!(words("echo $((1 << 2)); y"), ["echo", "$((1 << 2))", "<;>", "y"]);
        assert_eq!(words("echo ${#x}; echo $#; y"), ["echo", "${#x}", "<;>", "echo", "$#", "<;>", "y"]);
        assert_eq!(words("echo $(case x in esac) c"), ["echo", "$(case x in esac)", "c"]);
        assert_eq!(words("echo $(case x in (x) a;; case) b;; esac) c"), ["echo", "$(case x in (x) a;; case) b;; esac)", "c"]);
        assert_eq!(words("echo $(for x in case; do a; done) c"), ["echo", "$(for x in case; do a; done)", "c"]);
        assert_eq!(words("echo $((a '\"') ; b) c"), ["echo", "$((a '\"') ; b)", "c"]);
        assert_eq!(words("echo $(a $(b)#c) d"), ["echo", "$(a $(b)#c)", "d"]);
        assert_eq!(words("echo $(a \\ #c) d"), ["echo", "$(a \\ #c)", "d"]);
        assert_eq!(words("echo $((a) # it's )\n) d"), ["echo", "$((a) # it's )\n)", "d"]);
    }

    #[test]
    fn quotes_and_redirections() {
        assert_eq!(words(r"echo $'\'' ; y #'"), ["echo", "'", "<;>", "y"]);
        assert_eq!(words(r#"$"a b" "$'" ; y"#), ["a b", "$'", "<;>", "y"]);
        assert_eq!(words("rm>/dev/null -rf x 2>&1 &>y >|z"), ["rm", ">/dev/null", "-rf", "x", "2>&1", "&>y", ">z"]);
        assert_eq!(words("a --hard&>/dev/null b&>>c"), ["a", "--hard", "&>/dev/null", "b", "&>>c"]);
        assert_eq!(words("a <<<b"), ["a", "<<<b"]);
        assert_eq!(words("a > >(b)"), ["a", ">", ">(b)"]);
        assert_eq!(scan("echo 'a; b").open.as_deref(), Some("a; b"));
        assert_eq!(scan("echo \"a; b").open.as_deref(), Some("a; b"));
        assert_eq!(scan("echo ${a; b").open.as_deref(), Some("a; b"));
        assert_eq!(scan("echo 'a' \"b\" $(c)").open, None);
    }

    #[test]
    fn only_a_space_a_tab_and_a_line_end_separate_words() {
        assert_eq!(words("a \u{0B}# ; b"), ["a", "\u{0B}#", "<;>", "b"]);
        assert_eq!(words("a \u{0C}# ; b"), ["a", "\u{0C}#", "<;>", "b"]);
        assert_eq!(words("a \r# ; b"), ["a", "\r#", "<;>", "b"]);
        assert_eq!(words("a b\r\nc\r"), ["a", "b", "<\n>", "c"]);
    }

    #[test]
    fn escapes_of_a_dollar_string() {
        let decoded = |text: &str| ansi_c(&text.chars().collect::<Vec<_>>(), 0).map(|(s, end)| (s.into_iter().collect::<String>(), end));
        for (text, want, end) in [
            ("\\c'; b", "\\c", 3),
            ("\\ca'", "\u{1}", 4),
            ("a\\'b'", "a'b", 5),
            ("git\\0x'", "git", 7),
            ("\\162\\x6d'", "rm", 9),
            ("\\x{72}m'", "rm", 8),
            ("\\562'", "r", 5),
            ("\\u0072\\xzz'", "r\\xzz", 11),
        ] {
            assert_eq!(decoded(text), Some((want.to_string(), end)), "{text}");
        }
        assert_eq!(decoded("a\\'"), None);
    }

    #[test]
    fn heredocs() {
        for (head, behind) in [("cat << \"E F\"", "\nE\nE F\ny"), ("cat 0<<E", "\nit's\nE\ny"), ("cat <<$'E'", "\nit's\nE\ny"), ("cat <<\\E", "\nit's\nE\ny"), ("cat <<-E", "\n\tit's\n\tE\ny")] {
            assert_eq!(words(&format!("{head}{behind}")), ["cat", "<\n>", "y"], "{head}");
        }
        assert_eq!(words("a x<<E\nit's\nE\ny"), ["a", "x", "<\n>", "y"]);
        assert_eq!(words("(( x = 1 << 2 ))\ny\n2"), ["<(>", "<(>", "x", "=", "1", "<<", "2", "<)>", "<)>", "<\n>", "y", "<\n>", "2"]);
        for reader in ["cat <<E | sh", "ksh <<E", "su - x <<E", "sudo -i <<E"] {
            assert!(words(&format!("{reader}\nrm x\nE")).ends_with(&["rm", "x", "<\n>", "<\n>"].map(String::from)), "{reader}");
        }
        // The delimiter as bash reads it, and a line that goes on.
        for (delimiter, end) in [(r#""a\$b""#, "a$b"), (r#""a\b""#, "a\\b"), (r"$'\x45'", "E"), (r"$'a\'b'", "a'b")] {
            assert_eq!(words(&format!("cat <<{delimiter}\nit's\n{end}\ny")), ["cat", "<\n>", "y"], "{delimiter}");
        }
        assert_eq!(words("cat <<E\nit's\\\nE\nE\ny"), ["cat", "<\n>", "y"]);
        assert_eq!(words("cat <<E\nx\\\\\nE\ny"), ["cat", "<\n>", "y"]);
        assert_eq!(words("cat <<'E'\nx\\\nE\ny"), ["cat", "<\n>", "y"]);
        assert_eq!(words("cat <<E\nE\r\nit's\nE\ny"), ["cat", "<\n>", "y"]);
        assert_eq!(words("cat <<E\ny"), ["cat", "<\n>", "y"], "without its end");
        assert_eq!(words("cat <<'E'\r\nit's\r\nE\r\ny\r\n"), ["cat", "<\n>", "y", "<\n>"]);
    }

    #[test]
    fn bodies_of_substitutions() {
        assert_eq!(bodies(r#"echo "$(echo ')'; y)""#), ["echo ')'; y"]);
        assert_eq!(bodies(r"echo `echo \`y\``"), ["echo `y`"]);
        assert_eq!(bodies(r#"echo ${x:-$(y)} "${z:-`w`}" '$(n)'"#), ["y", "w"]);
        assert_eq!(bodies("echo \"$(cat <<'E'\n)\nE\ny)\""), ["cat <<'E'\n)\nE\ny"]);
        assert_eq!(bodies("cat <<E\nit's $(y) <(n)\nE"), ["y"]);
        assert_eq!(bodies("cat <<'E'\n$(n)\nE\n$(y)"), ["y"]);
        assert_eq!(bodies(r"echo $'\'$(n)' $(y)"), ["y"]);
        // A body for a shell is code: there `'…'` hides a substitution, unless the outer shell has expanded it before.
        assert_eq!(bodies("bash <<'E'\nx=$(y) '$(n)'\nE\n$(z)"), ["y", "z"]);
        assert_eq!(bodies("bash <<E\nx=$(y) '$(w)'\nE\n$(z)"), ["y", "w", "z"]);
        assert_eq!(bodies("cat <<'E' | sh\nsh <<'F'\n$(y)\nF\nE"), ["y"]);
        // Without its end, and with CRLF line ends.
        assert_eq!(bodies("cat <<'E'\nx\n$(y)"), ["y"]);
        assert_eq!(bodies("cat <<'E'\r\n$(n)\r\nE\r\n$(y)\r\n"), ["y"]);
        assert_eq!(bodies("a <(b) $(c"), ["b", "c"]);
        assert_eq!(bodies("a # $(n)\n$(y)"), ["y"]);
        // A `#` in the middle of a word.
        assert_eq!(bodies("a $(b)#$(y)"), ["b", "y"]);
        assert_eq!(bodies("a `b`#$(y)"), ["b", "y"]);
        assert_eq!(bodies(r"a \ #$(y)"), ["y"]);
        assert_eq!(bodies("(a)#$(n)"), Vec::<String>::new());
        assert_eq!(bodies(r#"a "$(case x in esac)"; $(y)"#), ["case x in esac", "y"]);
    }

    /// Long and deeply nested texts: the work grows with the length, not faster.
    #[test]
    fn bad_input_takes_bounded_work() {
        let started = std::time::Instant::now();
        for part in ["$(", "${", "\"$(", "`", "'", "$'", "<(", "((", "<<E ", "${a:-", "\"${", "$(\"", "$(case x in x", "$((", "\\", "<<E\n", "$(<<E\n", "<<'E'\n", "sh <<'E'\n", "sh <<'E'\n$(x)\nE\n", "\"${x[`", "\"${x[", "[[ ", "! ", "sh <<E\nE\n", "[[ a =~ (b)# "] {
            let text = part.repeat(100_000 / part.len());
            bodies(&text);
        }
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }
}
