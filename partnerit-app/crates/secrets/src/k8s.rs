//! The Kubernetes `Secret` rule: values under `data:` / `stringData:` of an object whose `kind` is `Secret`.
//!
//! `kubectl get secret -o yaml` prints `data:` before `kind: Secret` (keys in alphabetical order), so a line rule
//! cannot decide; this module reads the structure by indentation, which covers YAML (documents, `items:` lists) and
//! pretty-printed JSON (`-o json`, also indented with tabs), plus mappings on one line: compact JSON (`jq -c`) and the flow
//! style of YAML (`data: {password: …}`).
//!
//! A *mapping* at column `K` is the set of key lines at column `K` (with their deeper lines) between two lines that
//! close it. A line closes a mapping at column `K` when it is a document separator (`---`, `...`), starts left of
//! `K`, or starts at `K` but is neither a key, a list item nor a closing bracket (for example a shell prompt). Blank
//! and comment lines never close. The same rule decides the extent of an object in [`scan`] and when the stream
//! redactor may stop holding output ([`Tracker`]), which is what makes the two agree.

/// What one line is, for this rule.
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blank,
    Separator,
    Bracket,
    /// A key line; for a list item (`- key: v`) the key is the item's first key.
    Key { item: bool },
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Line {
    /// Byte offsets in the text: start of the line, end without `\r\n`.
    start: usize,
    end: usize,
    /// Column of the first character that is no space or tab (the dash of a list item). A tab counts as one column: a document
    /// is indented with one or the other.
    col: usize,
    kind: Kind,
    /// Column of the key (for a list item, the column after `- `).
    key_col: usize,
    key: (usize, usize),
    value: (usize, usize),
}

impl Line {
    fn key<'a>(&self, text: &'a [u8]) -> &'a [u8] {
        let k = &text[self.key.0..self.key.1];
        strip_quotes(k)
    }

    fn value<'a>(&self, text: &'a [u8]) -> &'a [u8] {
        &text[self.value.0..self.value.1]
    }

    /// Whether this line closes a mapping whose keys are at column `k`.
    fn closes(&self, k: usize) -> bool {
        match self.kind {
            Kind::Blank => false,
            Kind::Separator => true,
            _ if self.col < k => true,
            Kind::Other => self.col == k,
            _ => false,
        }
    }
}

fn strip_quotes(v: &[u8]) -> &[u8] {
    if v.len() >= 2 && ((v[0] == b'"' && v[v.len() - 1] == b'"') || (v[0] == b'\'' && v[v.len() - 1] == b'\'')) {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn trim(text: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    while s < e && text[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && text[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    (s, e)
}

/// Parses the line `text[start..end]` (`end` excludes the `\n`).
fn parse(text: &[u8], start: usize, end: usize) -> Line {
    let mut end = end;
    if end > start && text[end - 1] == b'\r' {
        end -= 1;
    }
    let mut i = start;
    while i < end && matches!(text[i], b' ' | b'\t') {
        i += 1;
    }
    let col = i - start;
    let mut line = Line { start, end, col, kind: Kind::Other, key_col: col, key: (i, i), value: (end, end) };
    let rest = &text[i..end];
    if rest.iter().all(|c| c.is_ascii_whitespace()) || rest.starts_with(b"#") {
        line.kind = Kind::Blank;
        return line;
    }
    if col == 0 && (rest == b"---" || rest.starts_with(b"--- ") || rest == b"...") {
        line.kind = Kind::Separator;
        return line;
    }
    if rest.iter().all(|c| matches!(c, b'}' | b']' | b',' | b'{' | b'[' | b' ' | b'\t')) {
        line.kind = Kind::Bracket;
        return line;
    }
    let mut item = false;
    let mut k = i;
    if rest == b"-" || rest.starts_with(b"- ") {
        item = true;
        k += 1;
        while k < end && text[k] == b' ' {
            k += 1;
        }
    }
    if let Some((key_end, value_start)) = key_at(text, k, end) {
        line.kind = Kind::Key { item };
        line.key_col = k - start;
        line.key = (k, key_end);
        line.value = trim(text, value_start, end);
    } else if item {
        // A list item whose content is not a key (`- value`) behaves as a key line for closing purposes.
        line.kind = Kind::Key { item: true };
        line.key_col = k - start;
        line.key = (k, k);
        line.value = trim(text, k, end);
    }
    line
}

/// A key at `text[k..]`: a plain YAML key or a quoted key, then `:` followed by a space or the end of the line.
/// Returns (end of the key, start of the value).
fn key_at(text: &[u8], k: usize, end: usize) -> Option<(usize, usize)> {
    let mut j = k;
    if j < end && (text[j] == b'"' || text[j] == b'\'') {
        let q = text[j];
        j += 1;
        while j < end && text[j] != q {
            j += 1;
        }
        if j >= end {
            return None;
        }
        j += 1;
    } else {
        while j < end && (text[j].is_ascii_alphanumeric() || matches!(text[j], b'_' | b'.' | b'-' | b'/')) {
            j += 1;
        }
        if j == k {
            return None;
        }
    }
    let key_end = j;
    while j < end && text[j] == b' ' {
        j += 1;
    }
    if j < end && text[j] == b':' && (j + 1 == end || matches!(text[j + 1], b' ' | b'\t')) {
        Some((key_end, j + 1))
    } else {
        None
    }
}

/// How many bytes in front of a line belong to the program that printed it.
type Prefix = fn(&[u8]) -> usize;

/// The sign of `git diff` and `git show`, or the blank of a line that did not change.
fn diff_sign(line: &[u8]) -> usize {
    usize::from(matches!(line.first(), Some(b'+' | b'-' | b' ')))
}

/// The number of `cat -n` or of a reading tool of an agent program (`1. text`, `1→text`), or the file and the number of `grep -n`.
fn line_number(line: &[u8]) -> usize {
    static RE: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::bytes::Regex::new(r"^(?:[ \t]*[0-9]+(?:\t|→|\.(?: |$))|(?:[^\s:]*[:-])?[0-9]+[:-])").expect("line number"));
    re.find(line).map_or(0, |m| m.end())
}

/// The runs of lines in `text` that have such a prefix and hold a line `kind:` behind it. A text may hold a diff and other things.
fn runs_with_prefix(text: &[u8], prefix: Prefix) -> Vec<Range<usize>> {
    let (mut out, mut run, mut found, mut s) = (Vec::new(), 0..0, false, 0);
    while s <= text.len() {
        let e = memchr::memchr(b'\n', &text[s..]).map_or(text.len(), |i| s + i);
        let line = &text[s..e];
        let (n, hunk) = (prefix(line), line.starts_with(b"@@ -"));
        if n == 0 && !hunk && !(line.trim_ascii().is_empty() && e < text.len()) {
            if found {
                out.push(run.clone());
            }
            (run, found) = (e + 1..e + 1, false);
        } else {
            run.end = e;
            // The blank of `git diff` alone is an indentation, and `- kind: Secret` an item of a list.
            let sign = line[..n] != *b" " && (!line.starts_with(b"- ") || line.starts_with(b"-  "));
            found |= hunk || n > 0 && sign && line[n..].trim_ascii_start().starts_with(b"kind:");
        }
        s = e + 1;
    }
    if found {
        out.push(run);
    }
    out
}

fn lines(text: &[u8], prefix: Prefix) -> Vec<Line> {
    let mut out = Vec::new();
    let mut s = 0;
    while s < text.len() {
        let e = memchr::memchr(b'\n', &text[s..]).map_or(text.len(), |i| s + i);
        out.push(parse(text, s + prefix(&text[s..e]), e));
        s = e + 1;
    }
    out
}

fn is_secret_kind(text: &[u8], l: &Line) -> bool {
    if !matches!(l.kind, Kind::Key { .. }) || l.key(text) != b"kind" {
        return false;
    }
    let v = without_comment(l.value(text));
    let v = v.strip_suffix(b",").unwrap_or(v);
    strip_quotes(v) == b"Secret"
}

/// A plain or quoted value without the YAML comment behind it.
fn without_comment(v: &[u8]) -> &[u8] {
    let from = match v.first() {
        Some(b'#') => return b"",
        Some(q @ (b'"' | b'\'')) => v[1..].iter().position(|c| c == q).map_or(v.len(), |i| i + 2),
        _ => 0,
    };
    let cut = memchr::memmem::find(&v[from..], b" #").map_or(v.len(), |i| from + i);
    v[..cut].trim_ascii_end()
}

fn is_data_key(text: &[u8], l: &Line) -> bool {
    matches!(l.kind, Kind::Key { .. }) && matches!(l.key(text), b"data" | b"stringData")
}

/// Keys that open a hold in the stream: the ones whose position decides the rule.
fn is_relevant_key(text: &[u8], l: &Line) -> bool {
    matches!(l.kind, Kind::Key { .. }) && matches!(l.key(text), b"apiVersion" | b"kind" | b"data" | b"stringData")
}

fn is_block_indicator(v: &[u8]) -> bool {
    matches!(v.first(), Some(b'|' | b'>')) && v.len() <= 3 && v[1..].iter().all(|c| matches!(c, b'-' | b'+' | b'0'..=b'9'))
}

/// Pushes the byte ranges of the secret values in `text`. Cheap when `text` has no `Secret`.
pub(crate) fn scan(text: &[u8], out: &mut Vec<(usize, usize)>) {
    if memchr::memmem::find(text, b"Secret").is_none() {
        return;
    }
    objects(text, &lines(text, |_| 0), out);
    for prefix in [diff_sign as Prefix, line_number] {
        for run in runs_with_prefix(text, prefix) {
            let from = out.len();
            objects(&text[run.clone()], &lines(&text[run.clone()], prefix), out);
            out[from..].iter_mut().for_each(|(s, e)| (*s, *e) = (*s + run.start, *e + run.start));
        }
    }
}

/// The values of the `Secret` objects in the lines `ls` of `text`.
fn objects(text: &[u8], ls: &[Line], out: &mut Vec<(usize, usize)>) {
    flow_objects(text, ls, out);
    // The objects already processed: key column -> end line. A later `kind: Secret` line at the same column before that
    // end lies in the same object: no line between them closes the mapping, and a list item at that column would
    // (its dash is left of the column), so its walks would find the same extent and push the same values. Skipping
    // it keeps the scan linear when one mapping repeats the key many times (without it, every repetition walked the
    // whole mapping). One entry per column, not only the last object: nested objects with the key in between would
    // otherwise make the outer mapping be walked again after each of them.
    let mut processed: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (i, l) in ls.iter().enumerate() {
        compact_json(&text[l.start..l.end], l.start, out);
        if !is_secret_kind(text, l) {
            continue;
        }
        let k = l.key_col;
        if processed.get(&k).is_some_and(|&plast| i < plast) {
            continue;
        }
        // Extent of the object: up to the line that starts it, down to the line that closes it.
        let mut first = i;
        for j in (0..i).rev() {
            let u = &ls[j];
            if u.kind == Kind::Blank {
                continue;
            }
            if u.kind == Kind::Separator {
                break;
            }
            if matches!(u.kind, Kind::Key { item: true }) && u.key_col == k {
                first = j;
                break;
            }
            if u.col < k || (u.col == k && u.kind == Kind::Other) {
                break;
            }
            first = j;
        }
        let mut last = ls.len();
        for (j, d) in ls.iter().enumerate().skip(i + 1) {
            if d.closes(k) {
                last = j;
                break;
            }
        }
        processed.insert(k, last);
        for j in first..last {
            let d = &ls[j];
            if d.key_col != k || !is_data_key(text, d) {
                continue;
            }
            let v = without_comment(d.value(text));
            // `data: {password: …}`, which may go on below; an anchor (`data: &name`) stands in front of the entries.
            if let Some(inner) = v.strip_prefix(b"{") {
                if !inner.is_empty() && flow_values(&text[..d.value.1], d.value.0 + 1, 0, out).is_some() {
                    continue;
                }
            } else if v.first() == Some(&b'&') {
                let name = v.iter().position(u8::is_ascii_whitespace).unwrap_or(v.len());
                let at = d.value.0 + blanks(v, name);
                if text[at..d.value.1].starts_with(b"{") && flow_values(&text[..d.value.1], at + 1, 0, out).is_some() {
                    continue;
                }
            } else if !v.is_empty() {
                continue;
            }
            values_below(text, &ls[j + 1..last], k, out);
        }
    }
}

/// The values of the entries of a `data:` block whose key is at column `k`.
fn values_below(text: &[u8], block: &[Line], k: usize, out: &mut Vec<(usize, usize)>) {
    let mut entry_col: Option<usize> = None;
    // Whether an entry stands above: what is deeper than its key belongs to its value, be it a block (`|`), a quoted text over
    // several lines or a plain one. There a `#` starts no comment.
    let mut scalar_block = false;
    for d in block {
        if d.kind == Kind::Blank && !(scalar_block && entry_col.is_some_and(|ec| d.col > ec)) {
            continue;
        }
        if d.col <= k {
            break;
        }
        let ec = *entry_col.get_or_insert(d.key_col);
        if scalar_block && d.col > ec {
            let (s, e) = trim(text, d.start + d.col, d.end);
            if s < e {
                out.push((s, e));
            }
            continue;
        }
        if d.key_col != ec || !matches!(d.kind, Kind::Key { item: false }) {
            continue;
        }
        scalar_block = true;
        let v = d.value(text);
        if v.is_empty() || is_block_indicator(v) {
            continue;
        }
        let (mut s, mut e) = d.value;
        if text[e - 1] == b',' {
            e -= 1;
        }
        if e - s >= 2 && (text[s] == b'"' || text[s] == b'\'') && text[e - 1] == text[s] {
            s += 1;
            e -= 1;
        }
        if s < e {
            out.push((s, e));
        }
    }
}

/// An object on one line, as JSON (`kubectl get secret x -o json | jq -c`) or in YAML's flow style: `"kind":"Secret"` and
/// `"data":{…}` on the same line.
fn compact_json(s: &[u8], base: usize, out: &mut Vec<(usize, usize)>) {
    if memchr::memchr(b'{', s).is_none() || !contains_kind_secret(s) {
        return;
    }
    for key in [&b"data"[..], b"stringData"] {
        let mut from = 0;
        while let Some(i) = memchr::memmem::find(&s[from..], key).map(|i| from + i) {
            from = i + key.len();
            let Some(j) = value_of_key(s, i, from).filter(|j| s.get(*j) == Some(&b'{')) else { continue };
            // Behind the mapping, so that no byte is read twice however deep the mappings are.
            from = flow_values(s, j + 1, base, out).unwrap_or(s.len());
        }
    }
}

/// Objects in braces over several lines whose first line holds more than the brace (`{"kind": "Secret",` and `"data": {…}}` on the
/// next one). With the brace alone on its line, the keys below it are read like YAML.
fn flow_objects(text: &[u8], ls: &[Line], out: &mut Vec<(usize, usize)>) {
    let mut behind = 0;
    for l in ls {
        let start = l.start + l.col;
        if start < behind || matches!(l.kind, Kind::Blank | Kind::Bracket) {
            continue;
        }
        let start = start + if text[start..l.end].starts_with(b"- ") { 2 } else { 0 };
        if !text[start..l.end].starts_with(b"{") {
            continue;
        }
        let end = behind_brackets(text, start);
        if end > l.end {
            compact_json(&text[start..end], start, out);
            behind = end;
        }
    }
}

/// The position behind the bracket that closes the one at `i`, or the end of the text.
fn behind_brackets(s: &[u8], mut i: usize) -> usize {
    let (mut depth, mut before) = (0usize, s[i]);
    while i < s.len() {
        match s[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b'"' => i = closing_quote(s, i),
            // Where a text starts. Inside one without quotes it is an apostrophe.
            b'\'' if matches!(before, b'{' | b'[' | b',' | b':') => i = closing_quote(s, i),
            _ => {}
        }
        if s.get(i).is_some_and(|c| !c.is_ascii_whitespace()) {
            before = s[i];
        }
        i += 1;
        if depth == 0 {
            break;
        }
    }
    i.min(s.len())
}

/// The position of the quote that closes the text at `i`, or the end. `\"` in double quotes and `''` in single ones are a quote of
/// the text itself.
fn closing_quote(s: &[u8], i: usize) -> usize {
    let q = s[i];
    let mut j = i + 1;
    while j < s.len() && (s[j] != q || q == b'\'' && s.get(j + 1) == Some(&q)) {
        j += if s[j] == b'\\' && q == b'"' || s[j] == q { 2 } else { 1 };
    }
    j.min(s.len())
}

/// Where the value starts, when `s[i..end]` is a whole key of a mapping on one line, quoted or not.
fn value_of_key(s: &[u8], i: usize, end: usize) -> Option<usize> {
    let quote = i.checked_sub(1).map(|p| s[p]).filter(|c| matches!(c, b'"' | b'\''));
    if quote.is_none() && !i.checked_sub(1).is_none_or(|p| matches!(s[p], b'{' | b',' | b' ' | b'\t' | b'\n')) || quote.is_some() && s.get(end) != quote.as_ref() {
        return None;
    }
    let colon = blanks(s, end + usize::from(quote.is_some()));
    (s.get(colon) == Some(&b':')).then(|| blanks(s, colon + 1))
}

/// The first position from `i` on that is no white space.
fn blanks(s: &[u8], i: usize) -> usize {
    i + s[i.min(s.len())..].iter().take_while(|c| c.is_ascii_whitespace()).count()
}

fn contains_kind_secret(s: &[u8]) -> bool {
    memchr::memmem::find_iter(s, b"kind").any(|i| {
        value_of_key(s, i, i + 4).is_some_and(|v| {
            let v = &s[v..];
            let v = v.strip_prefix(b"\"").or_else(|| v.strip_prefix(b"'")).unwrap_or(v);
            v.strip_prefix(b"Secret").is_some_and(|r| !r.first().is_some_and(u8::is_ascii_alphanumeric))
        })
    })
}

/// The values of a mapping in braces, from behind its `{` at `i` on: pushes their ranges (offset by `base`) and returns the
/// position behind its `}`. A brace, a comma or an escaped quote inside a quoted value is part of it, also in a nested one. A
/// mapping that does not end in `s` gives `None`; what is there of its last value is pushed too.
fn flow_values(s: &[u8], mut i: usize, base: usize, out: &mut Vec<(usize, usize)>) -> Option<usize> {
    let mut push = |a: usize, b: usize| {
        let (a, b) = trim(s, a, b);
        if a < b {
            out.push((base + a, base + b));
        }
    };
    loop {
        while i < s.len() && (s[i].is_ascii_whitespace() || s[i] == b',') {
            i += 1;
        }
        match s.get(i)? {
            b'}' => return Some(i + 1),
            b'"' | b'\'' => i = closing_quote(s, i) + 1,
            _ => i += memchr::memchr3(b':', b'}', b',', &s[i..])?,
        }
        i = blanks(s, i);
        if s.get(i)? != &b':' {
            // No key: go on behind this character.
            i += usize::from(!matches!(s[i], b'}' | b','));
            continue;
        }
        i = blanks(s, i + 1);
        match s.get(i)? {
            b'"' | b'\'' => {
                let end = closing_quote(s, i);
                push(i + 1, end);
                i = end + 1;
            }
            b'{' | b'[' => {
                // A secret has no nested values; whatever this is, all of it is hidden.
                let start = i;
                i = behind_brackets(s, i);
                push(start, i);
            }
            _ => {
                let end = memchr::memchr2(b',', b'}', &s[i..]).map_or(s.len(), |n| i + n);
                push(i, end);
                i = end;
            }
        }
        if i > s.len() {
            return None;
        }
    }
}

/// The stream redactor's view of the rule: from which byte output must be held because a mapping that may be (or
/// contain) a `Secret` is still open.
#[derive(Debug, Default, Clone)]
pub(crate) struct Tracker {
    /// Offset of the next complete line not processed yet.
    done: usize,
    /// Start offset and key column of the open mapping.
    open: Option<(usize, usize)>,
}

impl Tracker {
    /// Processes the complete lines of `text[..complete_end]` not processed yet.
    pub(crate) fn advance(&mut self, text: &[u8], complete_end: usize) {
        while self.done < complete_end {
            let e = memchr::memchr(b'\n', &text[self.done..complete_end]).map_or(complete_end, |i| self.done + i);
            let l = parse(text, self.done, e);
            if let Some((_, k)) = self.open {
                if l.closes(k) {
                    self.open = None;
                }
            }
            if self.open.is_none() && is_relevant_key(text, &l) {
                self.open = Some((l.start, l.key_col));
            }
            self.done = e + 1;
        }
    }

    /// Where the hold starts, if a mapping is open.
    pub(crate) fn hold_from(&self) -> Option<usize> {
        self.open.map(|(s, _)| s)
    }

    /// `n` bytes were removed from the front of the text.
    pub(crate) fn shift(&mut self, n: usize) {
        self.done = self.done.saturating_sub(n);
        if let Some((s, _)) = &mut self.open {
            if *s < n {
                self.open = None;
            } else {
                *s -= n;
            }
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Tracker::default();
    }
}
