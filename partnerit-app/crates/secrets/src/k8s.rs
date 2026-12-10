//! The Kubernetes `Secret` rule: values under `data:` / `stringData:` of an object whose `kind` is `Secret`.
//!
//! `kubectl get secret -o yaml` prints `data:` before `kind: Secret` (keys in alphabetical order), so a line rule
//! cannot decide; this module reads the structure by indentation, which covers YAML (documents, `items:` lists) and
//! pretty-printed JSON (`-o json`), plus compact one-line JSON (`jq -c`).
//!
//! A *mapping* at column `K` is the set of key lines at column `K` (with their deeper lines) between two lines that
//! close it. A line closes a mapping at column `K` when it is a document separator (`---`, `...`), starts left of
//! `K`, or starts at `K` but is neither a key, a list item nor a closing bracket (for example a shell prompt). Blank
//! and comment lines never close. The same rule decides the extent of an object in [`scan`] and when the stream
//! redactor may stop holding output ([`Tracker`]), which is what makes the two agree.

/// What one line is, for this rule.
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
    /// Column of the first non-space character (the dash of a list item).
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
    while i < end && text[i] == b' ' {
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

fn lines(text: &[u8]) -> Vec<Line> {
    let mut out = Vec::new();
    let mut s = 0;
    while s < text.len() {
        let e = memchr::memchr(b'\n', &text[s..]).map_or(text.len(), |i| s + i);
        out.push(parse(text, s, e));
        s = e + 1;
    }
    out
}

fn is_secret_kind(text: &[u8], l: &Line) -> bool {
    if !matches!(l.kind, Kind::Key { .. }) || l.key(text) != b"kind" {
        return false;
    }
    let v = l.value(text);
    let v = v.strip_suffix(b",").unwrap_or(v);
    strip_quotes(v) == b"Secret"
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
    let ls = lines(text);
    // The objects already processed: key column -> end line. A later `kind: Secret` line at the same column before that
    // end lies in the same object: no line between them closes the mapping, and a list item at that column would
    // (its dash is left of the column), so its walks would find the same extent and push the same values. Skipping
    // it keeps the scan linear when one mapping repeats the key many times (without it, every repetition walked the
    // whole mapping). One entry per column, not only the last object: nested objects with the key in between would
    // otherwise make the outer mapping be walked again after each of them.
    let mut processed: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (i, l) in ls.iter().enumerate() {
        compact_json(text, l, out);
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
            let v = d.value(text);
            if !(v.is_empty() || v == b"{") {
                continue;
            }
            values_below(text, &ls[j + 1..last], k, out);
        }
    }
}

/// The values of the entries of a `data:` block whose key is at column `k`.
fn values_below(text: &[u8], block: &[Line], k: usize, out: &mut Vec<(usize, usize)>) {
    let mut entry_col: Option<usize> = None;
    let mut scalar_block = false;
    for d in block {
        if d.kind == Kind::Blank {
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
        scalar_block = false;
        if d.key_col != ec || !matches!(d.kind, Kind::Key { item: false }) {
            continue;
        }
        let v = d.value(text);
        if v.is_empty() || is_block_indicator(v) {
            scalar_block = true;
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

/// One-line JSON (`kubectl get secret x -o json | jq -c`): `"kind":"Secret"` and `"data":{…}` on the same line.
fn compact_json(text: &[u8], l: &Line, out: &mut Vec<(usize, usize)>) {
    let s = &text[l.start..l.end];
    if !(contains_kind_secret(s)) {
        return;
    }
    for key in [&b"\"data\""[..], b"\"stringData\""] {
        let mut from = 0;
        while let Some(p) = memchr::memmem::find(&s[from..], key) {
            let mut j = from + p + key.len();
            from = j;
            while j < s.len() && s[j] == b' ' {
                j += 1;
            }
            if j >= s.len() || s[j] != b':' {
                continue;
            }
            j += 1;
            while j < s.len() && s[j] == b' ' {
                j += 1;
            }
            if j >= s.len() || s[j] != b'{' {
                continue;
            }
            let Some(close) = memchr::memchr2(b'}', b'{', &s[j + 1..]).map(|c| j + 1 + c) else { continue };
            if s[close] != b'}' {
                continue;
            }
            json_values(s, j + 1, close, l.start, out);
        }
    }
}

fn contains_kind_secret(s: &[u8]) -> bool {
    let mut from = 0;
    while let Some(p) = memchr::memmem::find(&s[from..], b"\"kind\"") {
        let mut j = from + p + 6;
        from = j;
        while j < s.len() && s[j] == b' ' {
            j += 1;
        }
        if j < s.len() && s[j] == b':' {
            j += 1;
            while j < s.len() && s[j] == b' ' {
                j += 1;
            }
            if s[j..].starts_with(b"\"Secret\"") {
                return true;
            }
        }
    }
    false
}

/// `"k":"v"` pairs in `s[a..b]`; pushes the ranges of the values (offset by `base`).
fn json_values(s: &[u8], a: usize, b: usize, base: usize, out: &mut Vec<(usize, usize)>) {
    let mut i = a;
    let mut strings = Vec::new();
    while i < b {
        if s[i] == b'"' {
            let st = i + 1;
            let mut j = st;
            while j < b && s[j] != b'"' {
                if s[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j >= b {
                break;
            }
            strings.push((st, j));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    for [_, (vs, ve)] in strings.as_chunks::<2>().0 {
        let (vs, ve) = (*vs, *ve);
        if vs < ve {
            out.push((base + vs, base + ve));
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
