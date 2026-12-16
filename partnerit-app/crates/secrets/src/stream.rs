//! Redaction of output that arrives in chunks (a terminal).
//!
//! **Only this crate's own rules** ([`crate::Rule::all`]). The Kingfisher catalog, which the functions for whole texts also use,
//! does not run here: its rules can span lines without a known start, need another match anywhere in the text, or need a
//! keyword that stands behind the value, so the guarantee below would not hold. "Whole-text redaction" in this file means
//! redaction with our own rules; a token that only the catalog knows passes a stream unchanged.
//!
//! The stream redactor emits text in segments and redacts each segment exactly as those rules would redact the
//! whole text, because it only cuts where no rule can look across the cut:
//!
//! - **At line boundaries.** Line rules look at one line; a line is emitted when its `\n` has arrived.
//! - **Not inside an open block.** At every block trigger (`-----BEGIN `, `Private-Lines:`, `<Password>`,
//!   `machine`…) the redactor runs the rule's automaton (a lazy DFA, all-matches semantics) over the bytes that
//!   follow. While the automaton is still alive at the end of the buffer, a match may still start or grow there, so
//!   output is held from the start of the trigger's line. When it dies, the match (if any) is final; the redactor
//!   never cuts inside it.
//! - **Not inside an open Kubernetes mapping** (`k8s::Tracker`): from the first `apiVersion` / `kind` / `data` /
//!   `stringData` key of a mapping until the line that closes it.
//!
//! So nothing is emitted that later turns out to be the first half of a secret, and for any split of the input into
//! chunks, the concatenated output of [`StreamRedactor::push`] followed by [`StreamRedactor::finish`] equals the
//! whole-text redaction (same bytes, same hits, same numbers), as long as the bounds below are not reached and
//! [`StreamRedactor::flush_idle`] is not called.
//!
//! **Bounds.** The buffer holds at most [`MAX_HOLD`] bytes plus one chunk. When more is held (a line longer than
//! that without a `\n`, or a block or Kubernetes object that does not end within it), the redactor cuts anyway: at
//! the last complete line, or, inside one long line, after the last space or tab that is at least [`FORCED_TAIL`]
//! bytes before the end of the buffer (or at that distance when there is none). After such a forced cut the result
//! may differ from the whole-text redaction: a private key larger than 64 KiB without its END line, or a token split
//! exactly at the forced cut, can be partly emitted.
//!
//! **Delay.** A complete line that is not inside an open block or object is emitted by the `push` that completes it.
//! A partial line (a prompt such as `Password: ` that has no `\n`) is held until its `\n` arrives or the caller calls
//! [`StreamRedactor::flush_idle`]; the caller should do so when the output has been quiet for a short time (the
//! terminal panel's idle interval, for example 200 ms). `flush_idle` emits everything not held by an open block or
//! object, including the partial line, redacted as if the text ended there; it keeps holding a partial line that
//! ends with the beginning of a block trigger (`-----BEG`). A secret written with a pause longer than the idle
//! interval in its middle may then be redacted only in its first part. Open blocks and objects are released by
//! their end, by the size bound, or by [`StreamRedactor::finish`].

use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::hybrid::LazyStateID;
use regex_automata::util::start;
use regex_automata::{Anchored, MatchKind};
use std::sync::OnceLock;
use zeroize::Zeroize;

use crate::context::{RedactedHit, RedactionContext};
use crate::detect::engine;
use crate::k8s::Tracker;
use crate::rules::{Shape, RULES};

/// Most bytes held back before a forced cut.
pub const MAX_HOLD: usize = 64 * 1024;
/// Distance from the end of the buffer of a forced cut inside one long line.
pub const FORCED_TAIL: usize = 4 * 1024;

/// What one call emitted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StreamOutput {
    /// Redacted bytes to show or forward, in order.
    pub bytes: Vec<u8>,
    /// The secrets in `bytes`; offsets count from the start of the stream (original and redacted).
    pub hits: Vec<RedactedHit>,
}

impl StreamOutput {
    fn append(&mut self, other: StreamOutput) {
        self.bytes.extend_from_slice(&other.bytes);
        self.hits.extend(other.hits);
    }
}

fn block_dfas() -> &'static [Option<DFA>] {
    static DFAS: OnceLock<Vec<Option<DFA>>> = OnceLock::new();
    DFAS.get_or_init(|| {
        RULES
            .iter()
            .map(|r| match r.shape {
                Shape::Block { .. } => Some(
                    DFA::builder()
                        .configure(DFA::config().match_kind(MatchKind::All))
                        .build(r.pattern)
                        .unwrap_or_else(|e| panic!("rule {}: {e}", r.id)),
                ),
                _ => None,
            })
            .collect()
    })
}

#[derive(Debug)]
struct OpenBlock {
    rule: usize,
    start: usize,
    /// `None` when the lazy DFA gave up (cache trouble): treated as alive until the size bound.
    state: Option<LazyStateID>,
    fed: usize,
}

/// Redacts a stream of output chunks. Owns its [`RedactionContext`], so the numbers stay consistent over the stream.
pub struct StreamRedactor {
    ctx: RedactionContext,
    buf: Vec<u8>,
    complete_end: usize,
    open: Vec<OpenBlock>,
    spans: Vec<(usize, usize)>,
    k8s: Tracker,
    caches: Vec<Option<Cache>>,
    orig_emitted: usize,
    red_emitted: usize,
    line: u64,
}

impl std::fmt::Debug for StreamRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamRedactor").field("held", &self.buf.len()).finish_non_exhaustive()
    }
}

impl Default for StreamRedactor {
    fn default() -> Self {
        Self::new(RedactionContext::new())
    }
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

fn line_start(buf: &[u8], p: usize) -> usize {
    memchr::memrchr(b'\n', &buf[..p]).map_or(0, |i| i + 1)
}

impl StreamRedactor {
    /// A stream redactor numbering secrets with `ctx`.
    pub fn new(ctx: RedactionContext) -> Self {
        let dfas = block_dfas();
        StreamRedactor {
            ctx,
            buf: Vec::with_capacity(MAX_HOLD + 16 * 1024),
            complete_end: 0,
            open: Vec::new(),
            spans: Vec::new(),
            k8s: Tracker::default(),
            caches: dfas.iter().map(|d| d.as_ref().map(DFA::create_cache)).collect(),
            orig_emitted: 0,
            red_emitted: 0,
            line: 1,
        }
    }

    /// The context, for redacting other texts with the same numbering.
    pub fn context_mut(&mut self) -> &mut RedactionContext {
        &mut self.ctx
    }

    /// Bytes held back now.
    pub fn held(&self) -> usize {
        self.buf.len()
    }

    /// Appends a chunk and returns what can be emitted.
    pub fn push(&mut self, chunk: &[u8]) -> StreamOutput {
        let mut out = StreamOutput::default();
        let mut rest = chunk;
        // Feed large chunks in pieces so the size bound holds for the buffer.
        while !rest.is_empty() {
            let n = rest.len().min(MAX_HOLD);
            self.push_piece(&rest[..n], &mut out);
            rest = &rest[n..];
        }
        out
    }

    fn push_piece(&mut self, chunk: &[u8], out: &mut StreamOutput) {
        let prev = self.buf.len();
        self.extend(chunk);
        if let Some(i) = memchr::memrchr(b'\n', &self.buf[prev..]) {
            self.complete_end = prev + i + 1;
        }
        self.find_triggers(prev);
        self.advance_open();
        self.k8s.advance(&self.buf, self.complete_end);
        let c = self.safe_cut(self.complete_end);
        if c > 0 {
            out.append(self.emit(c));
        }
        while self.buf.len() > MAX_HOLD {
            let c = self.forced_cut();
            // `emit` drops the open blocks that start before the cut; later ones stay held.
            out.append(self.emit(c));
        }
    }

    /// Emits everything not held by an open block or object, including a partial last line (see the module
    /// documentation). Call it when the output has been quiet for the idle interval.
    pub fn flush_idle(&mut self) -> StreamOutput {
        let mut c = self.safe_cut(self.buf.len());
        if c == self.buf.len() {
            if let Some(p) = self.trailing_trigger_prefix() {
                c = c.min(line_start(&self.buf, p));
            }
        }
        if c == 0 {
            return StreamOutput::default();
        }
        self.emit(c)
    }

    /// Emits everything held, as the end of the text. The redactor can be used again afterwards (with the same
    /// numbering).
    pub fn finish(&mut self) -> StreamOutput {
        let n = self.buf.len();
        let out = if n > 0 { self.emit(n) } else { StreamOutput::default() };
        self.open.clear();
        self.spans.clear();
        self.k8s.reset();
        self.complete_end = 0;
        out
    }

    fn extend(&mut self, chunk: &[u8]) {
        let need = self.buf.len() + chunk.len();
        if need > self.buf.capacity() {
            // Grow by hand so the old allocation is zeroed before it is freed.
            let mut bigger = Vec::with_capacity(need.max(self.buf.capacity() * 2));
            bigger.extend_from_slice(&self.buf);
            self.buf.zeroize();
            self.buf = bigger;
        }
        self.buf.extend_from_slice(chunk);
    }

    fn find_triggers(&mut self, prev: usize) {
        let e = engine();
        let from = prev.saturating_sub(e.block_trigger_max.saturating_sub(1));
        let dfas = block_dfas();
        for m in e.block_ac.find_overlapping_iter(&self.buf[from..]) {
            if from + m.end() <= prev {
                continue;
            }
            let p = from + m.start();
            let rule = e.block_rules[m.pattern().as_usize()];
            if !e.block_may_start(rule, &self.buf, p) || self.open.iter().any(|o| o.rule == rule && o.start == p) {
                continue;
            }
            let dfa = dfas[rule].as_ref().expect("block DFA");
            let cache = self.caches[rule].as_mut().expect("block cache");
            let state = dfa.start_state(cache, &start::Config::new().anchored(Anchored::Yes)).ok();
            self.open.push(OpenBlock { rule, start: p, state, fed: p });
        }
    }

    fn advance_open(&mut self) {
        let dfas = block_dfas();
        let len = self.buf.len();
        let mut i = 0;
        while i < self.open.len() {
            let o = &mut self.open[i];
            let mut dead = false;
            if let Some(mut sid) = o.state {
                let dfa = dfas[o.rule].as_ref().expect("block DFA");
                let cache = self.caches[o.rule].as_mut().expect("block cache");
                let mut at = o.fed;
                while at < len {
                    match dfa.next_state(cache, sid, self.buf[at]) {
                        Ok(s) => sid = s,
                        Err(_) => {
                            o.state = None;
                            break;
                        }
                    }
                    at += 1;
                    if sid.is_dead() {
                        dead = true;
                        break;
                    }
                }
                if o.state.is_some() {
                    o.state = Some(sid);
                }
                o.fed = at;
            }
            if dead {
                let o = self.open.swap_remove(i);
                let mut scratch = Vec::new();
                if let Some(end) = engine().block_match(o.rule, &self.buf, o.start, &mut scratch) {
                    self.spans.push((o.start, end));
                }
            } else {
                i += 1;
            }
        }
    }

    fn safe_cut(&self, limit: usize) -> usize {
        let mut c = limit;
        for o in &self.open {
            c = c.min(line_start(&self.buf, o.start));
        }
        if let Some(h) = self.k8s.hold_from() {
            c = c.min(h);
        }
        loop {
            let mut changed = false;
            for &(s, e) in &self.spans {
                if s < c && c < e {
                    c = line_start(&self.buf, s);
                    changed = true;
                }
            }
            if !changed {
                return c;
            }
        }
    }

    fn forced_cut(&self) -> usize {
        if self.complete_end > 0 {
            let c = self.safe_cut_spans_only(self.complete_end);
            return if c > 0 { c } else { self.complete_end };
        }
        let limit = self.buf.len() - FORCED_TAIL;
        match self.buf[..limit].iter().rposition(|b| *b == b' ' || *b == b'\t') {
            Some(i) if i > 0 => i + 1,
            _ => limit,
        }
    }

    fn safe_cut_spans_only(&self, limit: usize) -> usize {
        let mut c = limit;
        loop {
            let mut changed = false;
            for &(s, e) in &self.spans {
                if s < c && c < e {
                    c = line_start(&self.buf, s);
                    changed = true;
                }
            }
            if !changed {
                return c;
            }
        }
    }

    /// Start of a partial last line's tail that is the beginning of a block trigger (at least 3 bytes).
    fn trailing_trigger_prefix(&self) -> Option<usize> {
        let tail_start = self.complete_end;
        let tail = &self.buf[tail_start..];
        for r in RULES.iter().filter(|r| matches!(r.shape, Shape::Block { .. })) {
            for t in r.triggers {
                let t = t.as_bytes();
                for k in (3..t.len()).rev() {
                    if tail.len() >= k && tail[tail.len() - k..].eq_ignore_ascii_case(&t[..k]) {
                        return Some(self.buf.len() - k);
                    }
                }
            }
        }
        None
    }

    /// Redacts and emits `buf[..c]`, then drops it from the buffer (zeroing the freed tail).
    fn emit(&mut self, c: usize) -> StreamOutput {
        let mut out = StreamOutput::default();
        {
            let seg = &self.buf[..c];
            let hits = engine().scan(seg, true);
            self.ctx.apply(seg, &hits, self.orig_emitted, self.red_emitted, self.line, &mut out.bytes, &mut out.hits);
        }
        self.orig_emitted += c;
        self.red_emitted += out.bytes.len();
        self.line += memchr::memchr_iter(b'\n', &out.bytes).count() as u64;
        let len = self.buf.len();
        self.buf.copy_within(c..len, 0);
        self.buf[len - c..len].zeroize();
        self.buf.truncate(len - c);
        self.complete_end = self.complete_end.saturating_sub(c);
        self.open.retain(|o| o.start >= c);
        for o in &mut self.open {
            o.start -= c;
            o.fed -= c;
        }
        self.spans.retain(|&(_, e)| e > c);
        for s in &mut self.spans {
            s.0 = s.0.saturating_sub(c);
            s.1 -= c;
        }
        self.k8s.shift(c);
        out
    }
}
