//! What PowerShell's tokenizer takes for a quote, a dash, white space, a line end, a string and a comment: one place for
//! every scanner of PowerShell text (`crate::powershell::statements` and `commands`, `ps_scan` of `partnerit-classify`) and
//! for the quoting of the gate's measurement script. Two scanners that disagree here are a hole in the guard: what one
//! takes for text, the other lets run (job-8c06, job-etec, job-a3kx).
//!
//! Deliberate difference: the scanners of the drivers and of blast-radius know `'` and `"` only, end a line comment only at
//! `\n`, and know neither block comments nor here-strings nor the escape character outside a string.
//!
//! Where the text alone does not tell how PowerShell reads it (`<#` in the middle of a word, a here-string directly behind an
//! operator) and behind `--%`, there is a second reading ([`other_reading`]). The callers check both: a command that either of
//! them shows is held.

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
    /// The text has its last quote.
    pub closed: bool,
}

/// The string that starts at `t[i]`, a here-string (`@'`, line end, …, line end, `'@`) included.
///
/// A `$( )` of a double-quoted string is code with its own quotes, so none of them ends the string ([`subexpression_end`]). One
/// without its end is no code: then the next quote ends the string.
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
    let mut lit = Literal { double, content: String::new(), plain: quote.into(), end: i + 1, closed: false };
    while let Some(&c) = t.get(lit.end) {
        let next = t.get(lit.end + 1).copied();
        lit.end += 1;
        if double && c == '`' && next.is_some() {
            lit.content.extend([c, t[lit.end]]);
            lit.plain.extend([c, t[lit.end]]);
            lit.end += 1;
        } else if let Some(end) = (double && c == '$' && next == Some('(')).then(|| subexpression_end(t, lit.end + 1)).flatten() {
            lit.content.extend(&t[lit.end - 1..end]);
            lit.plain.extend(&t[lit.end - 1..end]);
            lit.end = end;
        } else if !is(c) {
            lit.content.push(c);
            lit.plain.push(c);
        } else if let Some(second) = next.filter(|n| is(*n)) {
            lit.content.push(second);
            lit.plain.extend([quote, quote]);
            lit.end += 1;
        } else {
            lit.plain.push(quote);
            lit.closed = true;
            break;
        }
    }
    (lit.closed || !is_typographic_quote(open)).then_some(lit)
}

/// How many parentheses and strings inside each other [`subexpression_end`] follows. It bounds the work for a text in which each
/// string opens another one.
const MAX_SUBEXPRESSIONS: usize = 64;

/// The index after the `)` that ends the `$(` whose code starts at `t[i]`, with the strings and the comments in it read as such.
/// `None` when it has no end, or is nested deeper than is followed.
fn subexpression_end(t: &[char], i: usize) -> Option<usize> {
    // What is open: a parenthesis, or a double-quoted string around one.
    let mut open = vec![false];
    let mut in_word = false;
    let mut i = i;
    while let Some(&c) = t.get(i) {
        let next = t.get(i + 1).copied();
        if open.last() == Some(&true) {
            match c {
                '`' => i += 1,
                '$' if next == Some('(') => {
                    (in_word, i) = (false, i + 1);
                    open.push(false);
                }
                c if is_double_quote(c) && next.is_some_and(is_double_quote) => i += 1,
                c if is_double_quote(c) => {
                    open.pop();
                }
                _ => {}
            }
            i += 1;
        } else if is_double_quote(c) {
            open.push(true);
            i += 1;
        } else if let Some(end) = literal_at(t, i).map(|l| l.end).or_else(|| continuation_at(t, i)).or_else(|| comment_at(t, i, in_word)) {
            i = end;
        } else {
            match c {
                '`' => i += 1,
                '(' => open.push(false),
                ')' => {
                    open.pop();
                    if open.is_empty() {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
            in_word = !(is_space(c) || matches!(c, '(' | ')' | ';' | ',' | '{' | '}' | '|' | '&'));
            i += 1;
        }
        if open.len() > MAX_SUBEXPRESSIONS {
            return None;
        }
    }
    None
}

/// The index after the variable `${name}` that starts at `t[i]`. Its name may hold any character, also a quote, a `;` or a `#`,
/// and a backtick escapes one. `None` for a `${` without its end, which PowerShell does not run.
pub fn braced_variable_at(t: &[char], i: usize) -> Option<usize> {
    if t.get(i) != Some(&'$') || t.get(i + 1) != Some(&'{') {
        return None;
    }
    let mut k = i + 2;
    while let Some(&c) = t.get(k) {
        match c {
            '`' => k += 1,
            '}' => return Some(k + 1),
            // Not in a name: a block, `${` in front of it is no variable.
            '{' => return None,
            _ => {}
        }
        k += 1;
    }
    None
}

/// `None` also for one without its end: PowerShell runs nothing of the text then, and `@` is an ordinary character for the
/// caller.
fn here_string_at(t: &[char], i: usize) -> Option<Literal> {
    // Inside a word `@` is a part of it. (Behind an operator or a type it depends on what stands before: [`other_reading`].)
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
    Some(Literal { double, content, plain, end: last + 3, closed: true })
}

/// The index after the comment that starts at `t[i]`: `# …` up to the line end (not included), or `<# … #>`. A `#` inside a
/// word starts none, and neither does a `<#` without its end.
///
/// A string that starts a word is a whole word for PowerShell, so a `#` directly behind it does start one: the callers pass
/// `in_word` as it was before the string.
pub fn comment_at(t: &[char], i: usize, in_word: bool) -> Option<usize> {
    // PowerShell does not take U+FEFF for white space, so the word before it goes on ([`is_space`] has it from the original).
    if in_word || (i > 1 && t[i - 1] == '\u{FEFF}') {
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
        } else if let Some(end) = braced_variable_at(&t, i) {
            out.extend(&t[i..end]);
            i = end;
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

/// Whether `text` asks for a release (`-WhatIf`, `/a`) and has a place whose reading depends on what only PowerShell's own parser
/// knows, or that `cmd.exe` reads in another way: which words belong to which command is not certain then, so the release counts for
/// none of them. Such places are:
/// - U+FEFF, which PowerShell does not take for a space;
/// - a quote in the name of a variable (`${x'}`), and more parentheses than [`subexpression_end`] follows;
/// - `^` before a quote, which `cmd.exe` takes for an ordinary character;
/// - a quote behind `--%`;
/// - `#` and the start of a here-string in the middle of a word, when the text has quotes: in an expression both end the word.
pub fn doubtful(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("-whatif") && !lower.contains("/a") {
        return false;
    }
    let quote = |c: char| is_single_quote(c) || is_double_quote(c);
    if text.contains('\u{FEFF}') || text.matches('(').count() > MAX_SUBEXPRESSIONS || text.split("--%").skip(1).any(|rest| rest.contains(quote)) {
        return true;
    }
    let quotes = text.contains(quote);
    let mut before: Option<char> = None;
    // Inside `${…}`.
    let mut name = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let word = before.is_some_and(|b| !is_space(b) && !is_newline(b) && !"<(;|&{},".contains(b));
        match c {
            '{' if before == Some('$') => name = true,
            '}' => name = false,
            c if quote(c) && (name || before == Some('^')) => return true,
            '#' if quotes && word => return true,
            '@' if word && chars.peek().is_some_and(|&next| quote(next)) => return true,
            _ => {}
        }
        before = Some(c);
    }
    false
}

/// `text` with each block (`{ … }`) that stands among the words of a command written as an empty string, or `None` when it has none:
/// PowerShell gives such a block to a parameter, and the words behind it belong to the command too
/// (`Remove-Item x -Exclude {a;b} -Recurse`). What stands in the blocks is read apart.
pub fn without_blocks(text: &str) -> Option<String> {
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut depth, mut blocks, mut i) = (0usize, false, 0);
    // Something of the command stands in front.
    let mut words = false;
    while i < t.len() {
        let end = literal_at(&t, i).map(|l| l.end).or_else(|| braced_variable_at(&t, i)).or_else(|| continuation_at(&t, i));
        let comment = if end.is_none() { comment_at(&t, i, i > 0 && !is_space(t[i - 1]) && !is_newline(t[i - 1])) } else { None };
        let end = end.or(comment).unwrap_or(if t[i] == '`' { (i + 2).min(t.len()) } else { i + 1 });
        match t[i] {
            '{' if end == i + 1 && (depth > 0 || words) => {
                if depth == 0 {
                    out.push_str(" ''");
                    blocks = true;
                }
                depth += 1;
            }
            '}' if end == i + 1 && depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(' ');
                }
            }
            _ if depth > 0 => {}
            c => {
                words = if comment.is_some() { words } else if end == i + 1 && (is_newline(c) || matches!(c, ';' | '|' | '&' | '{' | '}')) { false } else { words || !is_space(c) };
                out.extend(&t[i..end]);
            }
        }
        i = end;
    }
    blocks.then_some(out)
}

/// `text` with the places that PowerShell may read in another way than the scanners do written so that they are read that way,
/// or `None` when it has no such place:
/// - `<# … #>` in the middle of a word, and `#` behind a string there (`$x='a'#`), start a comment;
/// - `@'` and a line end behind an operator or a type (`$a+@'`, `[string]@'`) start a here-string;
/// - behind the word `--%` a quote, a `;` and a brace are ordinary characters up to the next `|` or line end. `&` stays, because
///   `cmd.exe` may get it.
pub fn other_reading(text: &str) -> Option<String> {
    if !["<#", "'#", "\"#", "@'", "@\"", "--%"].iter().any(|mark| text.contains(mark)) && !text.contains(is_typographic_quote) {
        return None;
    }
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut in_word = false;
    let mut after_string = false;
    let mut i = 0;
    while i < t.len() {
        if let Some(end) = literal_at(&t, i).map(|l| l.end).or_else(|| braced_variable_at(&t, i)) {
            after_string = t[i] != '$';
            out.extend(&t[i..end]);
            i = end;
            continue;
        }
        if std::mem::take(&mut after_string) && in_word && t[i] == '#' {
            i = comment_at(&t, i, false).unwrap_or(t.len());
            changed = true;
            continue;
        }
        if t[i] == '@' && in_word && i > 0 && "+*/%!]-.<>".contains(t[i - 1]) {
            let spaced: Vec<char> = std::iter::once(' ').chain(t[i..].iter().copied()).collect();
            if let Some(string) = here_string_at(&spaced, 1) {
                out.push(' ');
                out.push_str(&string.plain);
                (i, changed) = (i + string.end - 1, true);
                continue;
            }
        }
        if let Some(end) = comment_at(&t, i, in_word) {
            out.extend(&t[i..end]);
            i = end;
            continue;
        }
        if let Some(end) = (t[i] == '<' && t.get(i + 1) == Some(&'#')).then(|| comment_at(&t, i, false)).flatten() {
            out.push(' ');
            (i, changed, in_word) = (end, true, false);
            continue;
        }
        if !in_word && t[i..].starts_with(&['-', '-', '%']) && t.get(i + 3).is_none_or(|&c| is_space(c)) {
            let end = (i..t.len()).find(|&k| is_newline(t[k]) || t[k] == '|').unwrap_or(t.len());
            let ordinary = |c: char| if is_single_quote(c) || is_double_quote(c) || "`;{}()#$@<".contains(c) { '?' } else { c };
            out.extend(t[i..end].iter().map(|&c| ordinary(c)));
            (i, changed) = (end, true);
            continue;
        }
        let n = if t[i] == '`' && i + 1 < t.len() { 2 } else { 1 };
        out.extend(&t[i..i + n]);
        in_word = n == 2 || !(is_space(t[i]) || matches!(t[i], '(' | ')' | ';' | ',' | '{' | '}' | '|' | '&'));
        i += n;
    }
    changed.then_some(out)
}

/// `text` with each `( )` as a part of the command it stands in: what separates the commands inside it (`;`, `|`, `&`, braces, a
/// line end) is written as a space, so that a parameter behind the parentheses stays with its command. The commands inside are
/// those of [`groups`]. `None` when there is no such place, or when the parentheses do not match: then they are ordinary
/// characters for whatever reads the text.
pub fn outer_commands(text: &str) -> Option<String> {
    around_groups(text, true)
}

/// `text` with nothing between its outermost `( )`: only the own words of the commands around them. `None` as for
/// [`outer_commands`].
pub fn without_groups(text: &str) -> Option<String> {
    around_groups(text, false)
}

fn around_groups(text: &str, keep: bool) -> Option<String> {
    if !text.contains('(') {
        return None;
    }
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut depth, mut changed, mut in_word) = (0usize, false, false);
    let mut i = 0;
    while i < t.len() {
        if let Some(string) = literal_at(&t, i) {
            // A here-string has line ends, which are no longer in their place.
            if depth > 0 && !keep {
                changed = true;
            } else if t[i] == '@' && depth > 0 {
                out.push_str(&string.plain);
            } else {
                out.extend(&t[i..string.end]);
            }
            i = string.end;
            continue;
        }
        if let Some(end) = braced_variable_at(&t, i) {
            if depth == 0 || keep {
                out.extend(&t[i..end]);
            }
            (i, in_word) = (end, true);
            continue;
        }
        if let Some(end) = continuation_at(&t, i).or_else(|| comment_at(&t, i, in_word)) {
            // (The commands outside keep their line ends.)
            out.push(' ');
            (i, in_word) = (end, false);
            continue;
        }
        let n = if t[i] == '`' && i + 1 < t.len() { 2 } else { 1 };
        match t[i] {
            '(' => depth += 1,
            ')' => match depth.checked_sub(1) {
                Some(left) => depth = left,
                None => return None,
            },
            _ => {}
        }
        if !keep && (depth > 1 || (depth == 1 && t[i] != '(')) {
            changed = true;
        } else if depth > 0 && matches!(t[i], ';' | '|' | '&' | '{' | '}' | '\n' | '\r') {
            out.push(' ');
            changed = true;
        } else {
            out.extend(&t[i..i + n]);
        }
        in_word = n == 2 || !(is_space(t[i]) || matches!(t[i], '(' | ')' | ';' | ',' | '{' | '}' | '|' | '&'));
        i += n;
    }
    (changed && depth == 0).then_some(out)
}

/// How many of the words `words` a program reads before the command that they go on with: `return`, `throw` and `exit` of
/// PowerShell, and `call`, `else`, `if [/i] [not] exist PATH`, `if a==b`, `for %i in (…) do` of `cmd.exe`. 0 when the first
/// word is the command.
pub fn words_before_command(words: &[&str]) -> usize {
    let word = |i: usize| words.get(i).map(|w| w.to_ascii_lowercase()).unwrap_or_default();
    match word(0).as_str() {
        "return" | "throw" | "exit" | "call" | "else" => 1,
        "if" => {
            let test = (1..words.len()).find(|&i| !matches!(word(i).as_str(), "not" | "/i")).unwrap_or(words.len());
            match word(test).as_str() {
                "exist" | "defined" | "errorlevel" | "cmdextversion" => test + 2,
                _ if matches!(word(test + 1).as_str(), "==" | "equ" | "neq" | "lss" | "leq" | "gtr" | "geq") => test + 3,
                t if t.contains("==") => test + 1,
                _ => 0,
            }
        }
        "for" if word(1).starts_with(['%', '/']) => (2..words.len()).find(|&i| word(i) == "do").map_or(0, |i| i + 1),
        _ => 0,
    }
}

/// The most characters [`groups`] returns together.
const MAX_GROUPS: usize = 1 << 20;

/// The contents of every `( )`, `$( )` and `@( )` of a text at any depth, also of a `$( )` inside a double-quoted string:
/// commands that PowerShell runs before the command they stand in, whatever parameters that one has. The inner ones come
/// first. One without its end reaches to the end of the text. `None` when they are too long together to be read.
pub fn groups(text: &str) -> Option<Vec<String>> {
    let t: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut size = 0;
    // Where a scan starts: the text, and each `$(` of a string.
    let mut starts = vec![0];
    let mut seen = std::collections::HashSet::new();
    let mut next = 0;
    while let Some(&start) = starts.get(next) {
        let mut open: Vec<usize> = if next == 0 { Vec::new() } else { vec![start] };
        next += 1;
        // Each scan reads up to the whole text.
        size += t.len() / 16;
        let mut in_word = false;
        let mut i = start;
        while i < t.len() {
            if let Some(string) = literal_at(&t, i) {
                let mut k = i;
                while string.double && k + 1 < string.end {
                    match (t[k], t[k + 1]) {
                        ('`', _) => k += 1,
                        ('$', '(') if seen.insert(k + 2) => {
                            starts.push(k + 2);
                            // What is inside it is found by its own scan.
                            k = subexpression_end(&t, k + 2).map_or(k, |end| end.min(string.end) - 1);
                        }
                        _ => {}
                    }
                    k += 1;
                }
                i = string.end;
                continue;
            }
            if let Some(end) = braced_variable_at(&t, i) {
                (i, in_word) = (end, true);
                continue;
            }
            if let Some(end) = continuation_at(&t, i).or_else(|| comment_at(&t, i, in_word)) {
                (i, in_word) = (end, false);
                continue;
            }
            match t[i] {
                '`' => (i, in_word) = (i + 1, true),
                '(' => {
                    open.push(i + 1);
                    in_word = false;
                }
                ')' => {
                    in_word = false;
                    if let Some(from) = open.pop() {
                        size += i - from;
                        if size > MAX_GROUPS {
                            return None;
                        }
                        out.push(t[from..i].iter().collect());
                        if open.is_empty() && next > 1 {
                            break;
                        }
                    }
                }
                c => in_word = !(is_space(c) || matches!(c, ';' | ',' | '{' | '}' | '|' | '&')),
            }
            i += 1;
        }
        if i >= t.len() {
            for from in open.into_iter().rev() {
                size += t.len() - from.min(t.len());
                if size > MAX_GROUPS {
                    return None;
                }
                out.push(t[from.min(t.len())..].iter().collect());
            }
        }
        if size > MAX_GROUPS {
            return None;
        }
    }
    Some(out)
}

/// The lines of `text` as a program gets them that knows neither PowerShell's here-strings nor its other strings of several
/// lines (`cmd.exe`, when the text is typed into its window): each is a command line of its own. Typographic quotes, and a `'`
/// without a second one on its line, are ordinary characters (`?`). A line that PowerShell continues stays one, so that a
/// `-WhatIf` on the next line counts.
///
/// A line with a separator of `cmd.exe` (`&`, `|`) comes a second time as only that program reads it: there `'`, `#`, a
/// backtick and braces are ordinary characters and `;` separates words, so none of them hides a command behind the separator.
pub fn typed_lines(text: &str) -> Vec<String> {
    let t: Vec<char> = text.chars().collect();
    let mut lines = vec![String::new()];
    let mut i = 0;
    while i < t.len() {
        let line = lines.last_mut().expect("never empty");
        if let Some(end) = continuation_at(&t, i) {
            line.push(' ');
            i = end;
            continue;
        }
        match t[i] {
            c if is_newline(c) => lines.push(String::new()),
            c if is_typographic_quote(c) => line.push('?'),
            c => line.push(c),
        }
        i += 1;
    }
    lines.retain(|l| !l.trim_matches(is_space).is_empty());
    for line in &mut lines {
        if line.matches('\'').count() % 2 == 1 {
            *line = line.replace('\'', "?");
        }
    }
    let for_cmd = |line: &String| {
        let own = |c: char| match c {
            '\'' | '#' | '`' | '{' | '}' => '?',
            ';' => ' ',
            c => c,
        };
        let read: String = line.chars().map(own).collect();
        (line.contains(['&', '|']) && read != *line).then_some(read)
    };
    let second: Vec<String> = lines.iter().filter_map(for_cmd).collect();
    lines.extend(second);
    lines
}

/// The text of `powershell -EncodedCommand`: Base64 of UTF-16LE.
pub fn decode_encoded(text: &str) -> Option<String> {
    let mut bits: u32 = 0;
    let mut n = 0;
    let mut bytes = Vec::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return None,
        };
        bits = (bits << 6) | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            bytes.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes.chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    String::from_utf16(&units).ok()
}

/// What an option of `powershell`/`pwsh` is, by its name without the dash, in lower case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellOption {
    /// `-Command`, `-CommandWithArgs`: the rest is the command text.
    Command,
    /// `-EncodedCommand`: the next word is ([`decode_encoded`]).
    Encoded,
    /// `-File`: the next word is a script.
    File,
    /// Another one, which takes the next word.
    Value,
    Switch,
}

/// Full names; a prefix of two or more letters is accepted, as PowerShell does.
const SHELL_VALUE_OPTIONS: [&str; 11] = [
    "executionpolicy", "windowstyle", "workingdirectory", "inputformat", "outputformat", "configurationname", "configurationfile", "version", "custompipename",
    "settingsfile", "psconsolefile",
];
/// Their short aliases. (`-ea` and `-encodeda…`: `-EncodedArguments`.)
const SHELL_VALUE_ALIASES: [&str; 9] = ["ep", "ex", "w", "wd", "if", "of", "v", "config", "ea"];

pub fn shell_option(name: &str) -> ShellOption {
    if name == "commandwithargs" || name == "cwa" || "command".starts_with(name) {
        ShellOption::Command
    } else if name == "ec" || (name.starts_with('e') && !name.starts_with("ex") && "encodedcommand".starts_with(name)) {
        ShellOption::Encoded
    } else if "file".starts_with(name) {
        ShellOption::File
    } else if SHELL_VALUE_ALIASES.contains(&name) || (name.len() >= 2 && SHELL_VALUE_OPTIONS.iter().any(|o| o.starts_with(name))) || (name.starts_with("encodeda") && "encodedarguments".starts_with(name)) {
        ShellOption::Value
    } else {
        ShellOption::Switch
    }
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
        // The quotes of a `$( )` are its own.
        assert_eq!(lit("\"$(a \"b\")\" c"), some("$(a \"b\")", "\"$(a \"b\")\"", 10));
        assert_eq!(lit("\"$(a ')' \"$(\u{201C}b\")\") d\u{201D} c"), some("$(a ')' \"$(\u{201C}b\")\") d", "\"$(a ')' \"$(\u{201C}b\")\") d\"", 21));
        assert_eq!(lit("\"$(a # \")\n)\" c"), some("$(a # \")\n)", "\"$(a # \")\n)\"", 12));
        // One without its end is no code.
        assert_eq!(lit("\"$(a\" c"), some("$(a", "\"$(a\"", 5));
        assert_eq!(lit("\"`$(a\" c"), some("`$(a", "\"`$(a\"", 6));
    }

    #[test]
    fn braced_variables() {
        let end = |t: &str| braced_variable_at(&t.chars().collect::<Vec<_>>(), 0);
        assert_eq!(end("${env:ProgramFiles(x86)}\\x"), Some(24));
        assert_eq!(end("${a'; b # `} c} d"), Some(15));
        for text in ["$a", "${a", "$ {a}", "{a}", "${ {a} }"] {
            assert_eq!(end(text), None, "{text}");
        }
    }

    #[test]
    fn the_other_reading() {
        let other = |t: &str| other_reading(t);
        assert_eq!(other("a<# b #>c").as_deref(), Some("a c"));
        assert_eq!(other("$a+@'\nit's\n'@; b").as_deref(), Some("$a+ 'it''s'; b"));
        assert_eq!(other("[string]@\"\na\n\"@").as_deref(), Some("[string] \"a\""));
        assert_eq!(other("$x='a'# 'b\nc 'd'# 'e").as_deref(), Some("$x='a'\nc 'd'# 'e"));
        assert_eq!(other("a --% 'b; {c} | d 'e'\nf").as_deref(), Some("a --% ?b? ?c? | d 'e'\nf"));
        for text in ["a <# b #> c", "a '<# b #>c'", "$a = @'\nb\n'@", "a '--% x'", "a --%b", "git log --format=%h", "a b", "x@'b'", "a#--% '"] {
            assert_eq!(other(text), None, "{text}");
        }
    }

    #[test]
    fn commands_around_parentheses() {
        let outer = |t: &str| outer_commands(t);
        assert_eq!(outer("a (b | c; {d}\ne) -f; g").as_deref(), Some("a (b   c   d  e) -f; g"));
        assert_eq!(outer("a (b ';' # it's\n) -f | g").as_deref(), Some("a (b ';'   ) -f | g"));
        assert_eq!(outer("a (b; @'\nit's\n'@) -f").as_deref(), Some("a (b  'it''s') -f"));
        for text in ["a; b", "a (b) c", "a (b; c", "a; b) c (d; e)", "'(a; b)'", "a `(b; c`)"] {
            assert_eq!(outer(text), None, "{text}");
        }
        assert_eq!(without_groups("a (b (c) 'd') -f, $(e \"$(f)\") g").as_deref(), Some("a () -f, $() g"));
        assert_eq!(without_groups("a ) b"), None);
    }

    #[test]
    fn what_stands_before_a_command() {
        let skip = |t: &str| words_before_command(&t.split(' ').collect::<Vec<_>>());
        for (text, n) in [
            ("return a", 1), ("CALL a", 1), ("if exist x a", 3), ("if /i not exist x a", 5), ("if a == b c", 4), ("if a==b c", 2), ("if errorlevel 1 c", 3),
            ("for %i in (a b) do c", 6), ("for /f %%i in (a) do c", 6), ("if ($a) c", 0), ("foreach a", 0), ("for (;;) a", 0), ("for %i in (a)", 0), ("a return", 0), ("", 0),
        ] {
            assert_eq!(skip(text), n, "{text}");
        }
    }

    #[test]
    fn options_of_the_shell() {
        use ShellOption::*;
        for (name, is) in [
            ("command", Command), ("c", Command), ("cwa", Command), ("e", Encoded), ("enc", Encoded), ("ec", Encoded), ("encodedcommand", Encoded), ("ex", Value), ("executionpolicy", Value),
            ("ep", Value), ("f", File), ("file", File), ("noprofile", Switch), ("nop", Switch), ("noni", Switch), ("w", Value), ("configurationfile", Value), ("sta", Switch),
        ] {
            assert_eq!(shell_option(name), is, "{name}");
        }
        // `ssh -V` in UTF-16LE, Base64.
        assert_eq!(decode_encoded("cwBzAGgAIAAtAFYA").as_deref(), Some("ssh -V"));
        assert_eq!(decode_encoded("not base64!"), None);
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
    fn nested_commands() {
        let of = |t: &str| groups(t).unwrap();
        assert_eq!(of("a (b (c) d) e"), ["c", "b (c) d"]);
        assert_eq!(of("a $(b) @(c)"), ["b", "c"]);
        assert_eq!(of("a \"x $(b \"y)\" (c)) z\""), ["c", "b \"y)\" (c)"]);
        assert_eq!(of("a @\"\n$(b)\n\"@"), ["b"]);
        assert_eq!(of("a '(b)' \"(c)\" \"`$(d)\" `(e <# (f) #> # (g)"), Vec::<String>::new());
        assert_eq!(of("a (b"), ["b"]);
        assert_eq!(of("a ) ("), [""]);
        // The strings of a string that never ends: a bounded amount of work.
        assert_eq!(groups(&"\"$(".repeat(100_000)), None);
        assert_eq!(groups(&"(".repeat(100_000)), None);
        assert_eq!(of(&"(a) ".repeat(10_000)).len(), 10_000);
    }

    #[test]
    fn lines_as_a_window_gets_them() {
        assert_eq!(typed_lines("@'\nit's x\r\n'y' `\n z\u{201D}\n'@"), ["@?", "it?s x", "'y'   z?", "?@"]);
        assert_eq!(typed_lines("a 'b'"), ["a 'b'"]);
        // As `cmd.exe` reads them, when a second command may stand there.
        assert_eq!(typed_lines("a ' & b & c '"), ["a ' & b & c '", "a ? & b & c ?"]);
        assert_eq!(typed_lines("a # ` & {b;}"), ["a # ` & {b;}", "a ? ? & ?b ?"]);
        assert_eq!(typed_lines("a & b"), ["a & b"]);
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
