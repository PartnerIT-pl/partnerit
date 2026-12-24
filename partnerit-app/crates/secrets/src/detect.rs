//! The detector: one case-insensitive Aho-Corasick pass over the rule triggers, then each triggered rule's expression
//! on the triggered line (line rules) or anchored at the trigger (block rules), then the Kubernetes rule, then the
//! value checks and the merge of overlapping hits. [`plain`] adds the Kingfisher catalog (`catalog/mod.rs`) to it, and
//! [`whole`] does both again on the decoded copies of the text (`decode.rs`).
//!
//! All expressions use the `regex` crate (finite automata, no backtracking, no look-around), so the time of one
//! search is linear in the text it looks at. Line rules look only at one line; block rules stop at their own bounds
//! (see `rules.rs`), so the total work stays linear in the input even with many triggers.

use std::ops::Range;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::Regex;

use crate::catalog::whole_characters;
use crate::decode::{self, Decoded};
use crate::format::{self, SecretFormat};
use crate::placeholder::is_placeholder;
use crate::rules::{Shape, RULES};
use crate::template::{self, Template};
use crate::validate;

/// One detected secret: which rule, where. It never holds the matched text; the text is only reachable through the
/// crate-internal `secret_bytes`, which the redactor uses to number values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub(crate) rule: u16,
    pub(crate) range: Range<usize>,
    /// What the decoded copy it was found in says about its format; `Unknown` for a hit in the text itself.
    decoded: SecretFormat,
}

impl Hit {
    pub(crate) fn new(rule: u16, range: Range<usize>) -> Hit {
        Hit { rule, range, decoded: SecretFormat::Unknown }
    }

    /// The rule that found it.
    pub fn rule(&self) -> &'static crate::Rule {
        // A catalog rule is numbered behind our own table, so `merge` prefers ours by the number alone.
        RULES.get(usize::from(self.rule)).or_else(|| crate::output::rule_at(self.rule)).unwrap_or_else(|| crate::catalog::catalog().rule(usize::from(self.rule)))
    }

    /// Byte range of the secret in the scanned text.
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    /// Whether the value can be a real token of its type (`format.rs`). `text` is the text that was scanned.
    pub fn format(&self, text: &[u8]) -> SecretFormat {
        format::stronger(format::check(text, &self.range), self.decoded)
    }

    /// The bytes of the secret. Crate-internal on purpose: only the redactor reads them, to compute the keyed hash.
    pub(crate) fn secret_bytes<'t>(&self, text: &'t [u8]) -> &'t [u8] {
        &text[self.range.clone()]
    }
}

pub(crate) struct Compiled {
    pub re: Option<Regex>,
    /// Capture group indexes that hold the secret (every group not named `k`).
    secret_groups: Vec<usize>,
    key_group: Option<usize>,
}

pub(crate) struct Engine {
    pub rules: Vec<Compiled>,
    /// All triggers; pattern id → (rule index, is block). Behind them `decode::BASE64_CONTEXTS`, so that looking for those
    /// costs no pass of its own.
    ac: AhoCorasick,
    ac_rules: Vec<(usize, bool)>,
    /// Block triggers only (for the stream's hold detection).
    pub block_ac: AhoCorasick,
    pub block_rules: Vec<usize>,
    pub block_trigger_max: usize,
    /// Line rules without triggers (run over the whole text).
    always: Vec<usize>,
    k8s: usize,
}

pub(crate) fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(Engine::build)
}

fn ac(patterns: &[&str]) -> AhoCorasick {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .expect("trigger automaton")
}

impl Engine {
    fn build() -> Engine {
        let mut rules = Vec::new();
        let mut pats = Vec::new();
        let mut ac_rules = Vec::new();
        let mut block_pats = Vec::new();
        let mut block_rules = Vec::new();
        let mut always = Vec::new();
        let mut k8s = usize::MAX;
        for (i, r) in RULES.iter().enumerate() {
            let compiled = if matches!(r.shape, Shape::Kubernetes | Shape::Words(_)) {
                if r.shape == Shape::Kubernetes {
                    k8s = i;
                }
                Compiled { re: None, secret_groups: vec![], key_group: None }
            } else {
                let re = Regex::new(r.pattern).unwrap_or_else(|e| panic!("rule {}: {e}", r.id));
                let mut secret_groups = Vec::new();
                let mut key_group = None;
                for (g, name) in re.capture_names().enumerate().skip(1) {
                    if name == Some("k") {
                        key_group = Some(g);
                    } else {
                        secret_groups.push(g);
                    }
                }
                Compiled { re: Some(re), secret_groups, key_group }
            };
            rules.push(compiled);
            let is_block = matches!(r.shape, Shape::Block { .. });
            if r.shape == Shape::Line && r.triggers.is_empty() {
                always.push(i);
            }
            for t in r.triggers {
                pats.push(*t);
                ac_rules.push((i, is_block));
                if is_block {
                    block_pats.push(*t);
                    block_rules.push(i);
                }
            }
        }
        pats.extend(decode::BASE64_CONTEXTS);
        let block_trigger_max = block_pats.iter().map(|p| p.len()).max().unwrap_or(1);
        Engine {
            rules,
            ac: ac(&pats),
            ac_rules,
            block_ac: ac(&block_pats),
            block_rules,
            block_trigger_max,
            always,
            k8s,
        }
    }

    /// Whether a block rule may start at `p` (the word-start condition).
    pub(crate) fn block_may_start(&self, rule: usize, text: &[u8], p: usize) -> bool {
        match RULES[rule].shape {
            Shape::Block { word_start: true } => p == 0 || !(text[p - 1].is_ascii_alphanumeric() || text[p - 1] == b'_'),
            _ => true,
        }
    }

    /// The anchored match of a block rule at `p`: the end of the whole match and the hit (if the value passes).
    pub(crate) fn block_match(&self, rule: usize, text: &[u8], p: usize, out: &mut Vec<Hit>) -> Option<usize> {
        let c = &self.rules[rule];
        let hay = &text[p..];
        let caps = c.re.as_ref()?.captures(hay)?;
        let whole = caps.get(0)?;
        self.accept(rule, hay, &caps, p, out);
        Some(p + whole.end())
    }

    /// Scans `text`. `prefilter: false` runs every line rule on every line (for the tests that check the triggers).
    pub(crate) fn scan(&self, text: &[u8], prefilter: bool) -> Vec<Hit> {
        self.scan_with_contexts(text, prefilter, &mut Vec::new())
    }

    /// [`Self::scan`], which also appends where `decode::BASE64_CONTEXTS` stand, as `decode::base64` takes them.
    fn scan_with_contexts(&self, text: &[u8], prefilter: bool, contexts: &mut Vec<(usize, usize)>) -> Vec<Hit> {
        let mut out = Vec::new();
        let n = self.rules.len();
        let mut last_line: Vec<usize> = vec![usize::MAX; n];
        let mut last_block: Vec<usize> = vec![usize::MAX; n];
        let mut line_jobs: Vec<(usize, usize, usize)> = Vec::new();
        // Current line bounds, cached across trigger matches (they come in order of their end).
        let mut cur = (usize::MAX, 0usize);
        for m in self.ac.find_overlapping_iter(text) {
            let p = m.start();
            let Some(&(rule, is_block)) = self.ac_rules.get(m.pattern().as_usize()) else {
                contexts.push((m.pattern().as_usize() - self.ac_rules.len(), p));
                continue;
            };
            if is_block {
                if last_block[rule] != p && self.block_may_start(rule, text, p) {
                    last_block[rule] = p;
                    self.block_match(rule, text, p, &mut out);
                }
                continue;
            }
            if !prefilter {
                continue;
            }
            if cur.0 == usize::MAX || p < cur.0 || p > cur.1 {
                let ls = memchr::memrchr(b'\n', &text[..p]).map_or(0, |i| i + 1);
                let le = memchr::memchr(b'\n', &text[p..]).map_or(text.len(), |i| p + i);
                cur = (ls, le);
            }
            if last_line[rule] != cur.0 {
                last_line[rule] = cur.0;
                line_jobs.push((rule, cur.0, cur.1));
            }
        }
        if !prefilter {
            let mut s = 0;
            while s <= text.len() {
                let e = memchr::memchr(b'\n', &text[s..]).map_or(text.len(), |i| s + i);
                for (rule, r) in RULES.iter().enumerate() {
                    if matches!(r.shape, Shape::Line | Shape::Words(_)) && !r.triggers.is_empty() {
                        line_jobs.push((rule, s, e));
                    }
                }
                if e == text.len() {
                    break;
                }
                s = e + 1;
            }
        }
        let mut hits = Vec::new();
        for (rule, ls, le) in line_jobs {
            let line = &text[ls..le];
            if let Shape::Words(form) = RULES[rule].shape {
                let mut found = Vec::new();
                crate::cmdline::line(form, line, &mut found);
                for r in found {
                    self.accept_range(rule, text, r.start + ls, r.end + ls, None, &mut out);
                }
                continue;
            }
            self.line(rule, line, ls, &mut out);
            if RULES[rule].in_sed() {
                for part in crate::sed::parts(line) {
                    match part {
                        crate::sed::Part::Line(r) => self.line(rule, &line[r.clone()], ls + r.start, &mut out),
                        crate::sed::Part::Value(r) => {
                            let part = &line[r.clone()];
                            let whole = [b"password=", part].concat();
                            // Shorter than any value that counts, or the flags of a pattern.
                            if part.len() >= 3 {
                                self.accept_range(rule, line, r.start, r.end, Some(&whole), &mut hits);
                                out.extend(hits.drain(..).map(|h| Hit::new(h.rule, h.range.start + ls..h.range.end + ls)));
                            }
                        }
                    }
                }
            }
        }
        for &rule in &self.always {
            let re = self.rules[rule].re.as_ref().expect("line rule");
            for caps in re.captures_iter(text) {
                self.accept(rule, text, &caps, 0, &mut out);
            }
        }
        if self.k8s != usize::MAX {
            let mut ranges = Vec::new();
            crate::k8s::scan(text, &mut ranges);
            for (s, e) in ranges {
                self.accept_range(self.k8s, text, s, e, None, &mut out);
            }
        }
        drop_marker_overlaps(text, &mut out);
        merge(out)
    }

    /// One line rule on `line`, which starts at `base` in the text.
    fn line(&self, rule: usize, line: &[u8], base: usize, out: &mut Vec<Hit>) {
        let re = self.rules[rule].re.as_ref().expect("line rule");
        let mut from = 0;
        let (mut marks, mut restarts) = (None, 0);
        while let Some(caps) = re.captures_at(line, from) {
            let found = out.len();
            let end = caps.get_match().end().max(from + 1);
            // A match that read a marker's own words (`[REDACTED:password:1],DB_PASSWORD=…`) says nothing about what stands
            // behind the marker. Each new start may read to the end of the line, so their number is limited.
            let start = self.value(rule, &caps).map_or(end, |v| v.start());
            let marks = marks.get_or_insert_with(|| markers(line));
            if let Some(m) = marks.get(marks.partition_point(|m| m.end <= start)).filter(|m| m.start < start && restarts < MAX_RESTARTS) {
                (from, restarts) = (m.end, restarts + 1);
                continue;
            }
            self.accept(rule, line, &caps, base, out);
            // A command in backticks that is no value may hold an assignment itself (`` token=`curl -d password=x` ``).
            // The text between two backticks holds no third one, so every part of the line is read at most twice.
            from = match self.value(rule, &caps) {
                Some(v) if out.len() == found && v.start() > from && line[v.start() - 1] == b'`' => v.start(),
                _ => end,
            };
            if from > line.len() {
                break;
            }
        }
    }

    /// What a command over several lines holds ([`crate::cmdline::across`]). Not for a stream, which cuts at the line.
    fn across(&self, text: &[u8]) -> Vec<Hit> {
        let mut found = Vec::new();
        crate::cmdline::across(text, &mut found);
        let mut out = Vec::new();
        for (form, r) in found {
            let rule = RULES.iter().position(|x| x.shape == Shape::Words(form)).expect("a rule for each form");
            self.accept_range(rule, text, r.start, r.end, None, &mut out);
        }
        drop_marker_overlaps(text, &mut out);
        out
    }

    /// What a match of the rule captured as the value.
    fn value<'t>(&self, rule: usize, caps: &regex::bytes::Captures<'t>) -> Option<regex::bytes::Match<'t>> {
        let groups = &self.rules[rule].secret_groups;
        if groups.is_empty() { caps.get(0) } else { groups.iter().find_map(|&g| caps.get(g)) }
    }

    /// Turns one regex match into a hit, after trimming and the checks. `base` is the offset of `hay` in the text;
    /// `hay` is the slice the expression ran on (a line, or the text from a block trigger).
    fn accept(&self, rule: usize, hay: &[u8], caps: &regex::bytes::Captures<'_>, base: usize, out: &mut Vec<Hit>) {
        let c = &self.rules[rule];
        let Some(m) = self.value(rule, caps) else { return };
        let key = c.key_group.and_then(|g| caps.get(g)).map(|k| k.as_bytes());
        // `hay` starts at `base` in the text; `accept_range` works on absolute offsets with the hay as the text.
        let (s, e) = (m.start(), m.end());
        let mut hits = Vec::new();
        match key.is_some_and(|_| RULES[rule].in_sed() && starts_line(hay, caps)).then(|| word_end(hay, s, e)).flatten() {
            // What stands in front of the `;` is too short to count alone.
            Some(end) if e - s < RULES[rule].min_len => self.accept_range(rule, hay, s, end, None, &mut hits),
            end => {
                self.accept_range(rule, hay, s, e, key, &mut hits);
                if let (Some(end), Some(h)) = (end, hits.last_mut().filter(|h| h.range.end == e)) {
                    h.range.end = end;
                }
            }
        }
        out.extend(hits.into_iter().map(|h| Hit::new(h.rule, h.range.start + base..h.range.end + base)));
    }

    fn accept_range(&self, rule: usize, text: &[u8], mut s: usize, mut e: usize, key: Option<&[u8]>, out: &mut Vec<Hit>) {
        let r = &RULES[rule];
        while s < e && text[s].is_ascii_whitespace() {
            s += 1;
        }
        while e > s && text[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        if r.trim_comma && e > s && text[e - 1] == b',' {
            e -= 1;
        }
        // A value that starts with an expression of a shell or a template is judged with what stands behind it on its line.
        let limit = text.len().min(e + template::WINDOW);
        let line = memchr::memchr(b'\n', &text[e..limit]).map_or(limit, |i| e + i);
        match template::read(&text[s..line], e - s) {
            Template::No if is_placeholder(&text[s..e]) && !(r.id == "text.secret.redis.password" && crate::placeholder::odd_variable(&text[s..e])) => return,
            Template::No => {}
            Template::Whole => return,
            Template::Literal(len) => e = s + len,
        }
        let v = &text[s..e];
        if v.len() < r.min_len || !validate::passes(r.check, v, key) {
            return;
        }
        out.push(Hit::new(rule as u16, s..e));
    }
}

/// Whether the assignment of `caps` is the first thing on its line, as in a file of settings.
fn starts_line(line: &[u8], caps: &regex::bytes::Captures<'_>) -> bool {
    caps.name("k").is_some_and(|k| matches!(line[..k.start()].trim_ascii(), b"" | b"export"))
}

/// The end of the word that a bare value `line[s..e]` belongs to, when it goes on behind a `;` or a quote: in a file of settings these
/// may be characters of the password (`DB_PASSWORD=ab1;cdef99`). Not before another assignment (`Password=x;Server=y`).
fn word_end(line: &[u8], s: usize, e: usize) -> Option<usize> {
    let quoted = s > 0 && matches!(line[s - 1], b'"' | b'\'' | b'`');
    if quoted || !matches!(line.get(e), Some(b';' | b'"' | b'\'')) {
        return None;
    }
    let more = &line[e..e + line[e..].iter().position(u8::is_ascii_whitespace).unwrap_or(line.len() - e)];
    let last = more.iter().rposition(|c| !matches!(c, b';' | b'"' | b'\'' | b','))?;
    let literal = e - s <= 2 && more[0] != b';';
    (!literal && more.iter().any(u8::is_ascii_alphanumeric) && !more.contains(&b'=')).then_some(e + last + 1)
}

/// How often a rule starts again behind a marker on one line.
const MAX_RESTARTS: usize = 64;

/// Takes the markers `[REDACTED:<type>:<n>]` already in the text out of the hits, so that redacting a redacted text changes
/// nothing (a marker's `:<type>:` would otherwise read as `key: value` to the assignment rules). What a hit holds besides a
/// marker stays hidden: a text of this form in a value or beside it says nothing about the rest.
pub(crate) fn drop_marker_overlaps(text: &[u8], hits: &mut Vec<Hit>) {
    if !hits.is_empty() {
        cut_markers(text, hits, &markers(text));
    }
}

fn cut_markers(text: &[u8], hits: &mut Vec<Hit>, markers: &[Range<usize>]) {
    if markers.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(hits.len());
    for h in hits.drain(..) {
        let first = markers.partition_point(|m| m.end <= h.range.start);
        let inside = &markers[first..first + markers[first..].partition_point(|m| m.start < h.range.end)];
        // A hit that starts inside a marker read the marker's own words.
        if inside.first().is_some_and(|m| m.start < h.range.start) {
            continue;
        }
        if inside.is_empty() {
            out.push(h);
            continue;
        }
        let mut from = h.range.start;
        for (end, next) in inside.iter().map(|m| (m.start, m.end)).chain([(h.range.end, h.range.end)]) {
            // Only separators beside a marker are no value.
            if from < end && text[from..end].iter().any(|c| c.is_ascii_alphanumeric() || *c >= 0x80) {
                out.push(Hit { range: from..end, ..h.clone() });
            }
            from = next;
        }
    }
    *hits = out;
}

/// The markers in `text`, in order.
pub(crate) fn markers(text: &[u8]) -> Vec<Range<usize>> {
    let prefix = format!("[{}:", crate::MARKER_WORD);
    let mut markers = Vec::new();
    let mut from = 0;
    while let Some(i) = memchr::memmem::find(&text[from..], prefix.as_bytes()) {
        let s = from + i;
        let body = &text[s + prefix.len()..];
        let len = body.iter().take(64).position(|c| *c == b']');
        match len {
            Some(l) if is_marker_body(&body[..l]) => {
                let e = s + prefix.len() + l + 1;
                markers.push(s..e);
                from = e;
            }
            _ => from = s + 1,
        }
    }
    markers
}

/// Removes the hits that overlap one of `ranges` (sorted, apart from each other).
fn drop_overlaps(hits: &mut Vec<Hit>, ranges: &[Range<usize>]) {
    hits.retain(|h| {
        let before_end = ranges.partition_point(|r| r.start < h.range.end);
        ranges[..before_end].last().is_none_or(|r| r.end <= h.range.start)
    });
}

/// Puts the catalog's `found` (sorted, apart from each other) and our `own` hits together.
///
/// Where they overlap, our rule names the hit: our rules know placeholders and the text around a value, and the identifiers and
/// markers people know do not change. A finding that reaches past ours makes it longer, so that no part of a secret stays
/// readable, except where the rest is known to be none: what stands around the value in a finding of a whole object or address
/// ([`crate::catalog::holds_more`], and an address whose password `url.password` found), and what stands in front of the value
/// when that is the prefix of a vendor (`ghp_`) or an address without credentials (`https://hooks.slack.com/services/`).
fn add_catalog(text: &[u8], mut own: Vec<Hit>, found: Vec<Hit>) -> Vec<Hit> {
    let url = RULES.iter().position(|r| r.id == "text.secret.url.password");
    let count = own.len();
    let mut longer = false;
    for f in found {
        let first = own[..count].partition_point(|h| h.range.end <= f.range.start);
        let last = first + own[first..count].partition_point(|h| h.range.start < f.range.end);
        if first == last {
            own.push(f);
            continue;
        }
        if crate::catalog::holds_more(f.rule().id()) || own[first..last].iter().any(|h| Some(usize::from(h.rule)) == url) {
            continue;
        }
        let front = &text[f.range.start.min(own[first].range.start)..own[first].range.start];
        let prefix = front.len() <= 16 && front.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'));
        let address = memchr::memmem::find(front, b"://").is_some() && !front.contains(&b'@');
        if !prefix && !address {
            own[first].range.start = f.range.start;
        }
        let end = own[last - 1].range.end.max(f.range.end);
        longer |= last - first > 1;
        own[first].range.end = end;
    }
    own.sort_by_key(|h| h.range.start);
    if longer { merge(own) } else { own }
}

/// `<type>:<n>` with a lower-case type and a decimal number.
fn is_marker_body(b: &[u8]) -> bool {
    match b.iter().position(|c| *c == b':') {
        Some(i) => {
            i > 0
                && b[..i].iter().all(|c| c.is_ascii_lowercase() || *c == b'-')
                && i + 1 < b.len()
                && b[i + 1..].iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

/// Sorts hits and merges overlapping ones: the union of the ranges, reported with the rule that comes first in the
/// table (the more specific one). Touching ranges stay separate. Deterministic for a given set of hits.
pub(crate) fn merge(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| a.range.start.cmp(&b.range.start).then(a.rule.cmp(&b.rule)).then(b.range.end.cmp(&a.range.end)));
    let mut out: Vec<Hit> = Vec::with_capacity(hits.len());
    for h in hits {
        if let Some(last) = out.last_mut() {
            if h.range.start < last.range.end {
                last.range.end = last.range.end.max(h.range.end);
                last.rule = last.rule.min(h.rule);
                continue;
            }
        }
        out.push(h);
    }
    out
}

/// Every secret of a whole text. Where it holds UTF-16, what is inside is a text of its own, escapes included.
pub(crate) fn whole(text: &[u8]) -> Vec<Hit> {
    let own = readable(text);
    match decode::utf16(text) {
        Some(copy) => join(own, through(text, &copy, readable(&copy.text))),
        None => own,
    }
}

/// The secrets of a text in one character set: as it stands ([`plain`]), in its copy without escapes, and in what it
/// holds in base64.
fn readable(text: &[u8]) -> Vec<Hit> {
    let mut contexts = Vec::new();
    let own = plain(text, &mut contexts);
    let mut decoded = match decode::escapes(text) {
        Some(copy) => through(text, &copy, plain(&copy.text, &mut Vec::new())),
        None => Vec::new(),
    };
    let strings = decode::base64(text, &contexts);
    if !strings.is_empty() {
        let copy = decode::joined(&strings, text.len());
        decoded.extend(through(text, &copy, plain(&copy.text, &mut Vec::new())));
    }
    join(own, decoded)
}

/// The strings in base64 that `command` decodes, for the command rules of `command.rs`.
pub(crate) fn decoded_arguments(command: &str) -> Vec<decode::Base64> {
    let mut contexts = Vec::new();
    engine().scan_with_contexts(command.as_bytes(), true, &mut contexts);
    decode::base64(command.as_bytes(), &contexts)
}

/// The hits of a decoded copy as hits of the original `text`, without those that overlap one of our markers in it.
fn through(text: &[u8], copy: &Decoded, hits: Vec<Hit>) -> Vec<Hit> {
    // The format is checked here, where the value stands decoded.
    let back = |h: Hit| Hit { decoded: h.format(&copy.text), range: whole_characters(text, copy.original(&h.range)), rule: h.rule };
    let mut hits: Vec<Hit> = hits.into_iter().map(back).collect();
    // Whole: a marker in a value of the copy is one there too, and was taken out of the hit already.
    if !hits.is_empty() {
        drop_overlaps(&mut hits, &markers(text));
    }
    hits
}

/// Adds the hits of decoded copies to those of the text itself. Hits that overlap become one over all their bytes,
/// because a value can end too early in the text (`Fk9Q&amp` before the `;` of an entity). A rule that found something in
/// the text itself names the hit.
pub(crate) fn join(own: Vec<Hit>, decoded: Vec<Hit>) -> Vec<Hit> {
    if decoded.is_empty() {
        return own;
    }
    let mut all: Vec<(bool, Hit)> = own.into_iter().map(|h| (false, h)).chain(decoded.into_iter().map(|h| (true, h))).collect();
    all.sort_by_key(|(decoded, h)| (h.range.start, *decoded, h.rule));
    let mut out: Vec<(bool, Hit)> = Vec::with_capacity(all.len());
    for (decoded, h) in all {
        match out.last_mut() {
            Some((d, last)) if h.range.start < last.range.end => {
                last.range.end = last.range.end.max(h.range.end);
                last.decoded = format::stronger(last.decoded, h.decoded);
                (*d, last.rule) = (*d, last.rule).min((decoded, h.rule));
            }
            _ => out.push((decoded, h)),
        }
    }
    out.into_iter().map(|(_, h)| h).collect()
}

/// Our own rules and the Kingfisher catalog on a text as it stands. Appends to `contexts` as `Engine::scan_with_contexts`.
///
/// Where a catalog finding overlaps one of ours, ours names the hit ([`add_catalog`]). Overlapping catalog findings become one
/// hit, named by the rule the catalog ranks first.
fn plain(text: &[u8], contexts: &mut Vec<(usize, usize)>) -> Vec<Hit> {
    let mut own = engine().scan_with_contexts(text, true, contexts);
    let across = engine().across(text);
    if !across.is_empty() {
        own.extend(across);
        own = merge(own);
    }
    let markers = markers(text);
    let mut found = crate::catalog::catalog().hits(text, &markers);
    if !found.is_empty() {
        // A finding of a whole object or address holds more than the secret, which one of the markers in it already stands for.
        let whole = |h: &Hit| crate::catalog::holds_more(h.rule().id()) || memchr::memmem::find(&text[h.range.clone()], b"://").is_some();
        let (mut wide, narrow) = found.into_iter().partition::<Vec<Hit>, _>(whole);
        drop_overlaps(&mut wide, &markers);
        found = narrow;
        cut_markers(text, &mut found, &markers);
        found.extend(wide);
        own = add_catalog(text, own, merge(found));
    }
    own
}

/// Scans `text` for secrets, with our own rules and the Kingfisher catalog, also in escaped form, in UTF-16
/// and in base64 that the text names as such. The hits are sorted, do not overlap, and carry no text.
pub fn scan(text: &str) -> Vec<Hit> {
    whole(text.as_bytes())
}

/// [`scan`] for bytes (a file, terminal output that may not be valid UTF-8).
pub fn scan_bytes(text: &[u8]) -> Vec<Hit> {
    whole(text)
}

/// [`scan_bytes`] with our own rules only, as [`crate::StreamRedactor`] scans. Only for tests that compare with it.
#[doc(hidden)]
pub fn scan_own_rules(text: &[u8]) -> Vec<Hit> {
    engine().scan(text, true)
}

/// What the Kingfisher catalog alone finds, excluded rules included, before placeholders are dropped and findings merged.
/// Only to compare with the original engine and to count what excluded rules would report.
#[doc(hidden)]
pub fn scan_catalog_raw(text: &[u8]) -> Vec<(&'static str, Range<usize>)> {
    crate::catalog::catalog().raw(text)
}

/// Every line rule on every line, without the trigger prefilter. Only for tests that check that the triggers do not
/// lose a match; much slower.
#[doc(hidden)]
pub fn scan_without_prefilter(text: &[u8]) -> Vec<Hit> {
    engine().scan(text, false)
}
