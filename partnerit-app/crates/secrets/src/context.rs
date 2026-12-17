//! Redaction: markers, numbering of distinct secrets, the keyed hash.
//!
//! A [`RedactionContext`] numbers distinct secrets: the first secret it sees is 1, the next different one 2, and the
//! same value seen again (by any rule, in any later text redacted with the same context) gets its number again. To do
//! that without keeping the values, it keeps only `HMAC-SHA256(key, value)` for each value, under a 256-bit key drawn
//! from the system random source when the context is made. The key never leaves the context and is zeroed when the
//! context is dropped.
//!
//! The same digest, cut to 128 bits and written in hex, is the incident's correlation key ([`CorrelationKey`]). It
//! cannot be turned back into the secret: HMAC is a one-way function and, without the key, a guess of the value
//! (even a short dictionary password) cannot be checked against it. For the same reason two contexts give
//! unrelated keys for the same secret, so correlation keys cannot be compared across conversations or devices; that
//! is intended.
//!
//! # Seen again
//!
//! A value that only its command told ([`RedactionContext::redact_output`]) is hidden in every later text of the context, with
//! its number: the context keeps its keyed digest, compares the digests of the words of the later text with it, and keeps
//! nothing else but the lengths of such values, in memory, so that few words need a digest. The base64 form of a value and what
//! its base64 holds count as the value. Not found again: a value under 8 characters or one that reads like an ordinary word or
//! a host name (it would hide ordinary text), one with spaces, a part of a value, and any other encoding.
//!
//! What is and is not guaranteed about memory: the key, the stream buffer and the original excerpts of the hits
//! ([`crate::Evidence`]) are zeroed on drop (`zeroize`), and the
//! stream buffer's freed tail is zeroed when emitted text is removed from it. Not guaranteed: copies the allocator
//! left behind when a buffer grew before this crate could zero it (the stream buffer reserves its bound up front to
//! make that rare), copies in the caller's own strings (the text passed to `redact` belongs to the caller), and
//! copies the compiler or the regex engine make in registers or on the stack.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use partnerit_classify::SecretOutput;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::detect::{drop_marker_overlaps, join, whole, Hit};
use crate::evidence::{self, Shown};
use crate::format::SecretFormat;
use crate::Rule;

/// The word in the marker `[REDACTED:<type>:<n>]`. The plan's table writes the marker with this word.
pub const MARKER_WORD: &str = "REDACTED";

/// The marker for a secret of `kind` numbered `n` in its context. It says nothing about the value: no length, no
/// prefix, no hash.
pub fn marker(kind: &str, n: u32) -> String {
    format!("[{MARKER_WORD}:{kind}:{n}]")
}

/// A keyed digest of a secret, for grouping the same secret within one context. See the module documentation for
/// why it cannot be reversed or compared across contexts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct CorrelationKey(pub String);

/// One redacted secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedHit {
    /// The rule that found it.
    pub rule: &'static Rule,
    /// Byte range of the secret in the original text (for a stream: counted from the start of the stream).
    pub original: Range<usize>,
    /// Byte range of the marker in the redacted text (for a stream: in the redacted output from its start).
    pub redacted: Range<usize>,
    /// Line of the marker in the redacted text, from 1.
    pub line: u64,
    /// Number of the secret in its context (the `n` of the marker).
    pub number: u32,
    /// Keyed digest of the value.
    pub correlation: CorrelationKey,
    /// Whether the value can be a real token of its type.
    pub format: SecretFormat,
    /// What a person can be shown of it: of the first hit of each secret in a whole text. `None` for a repeat, in a stream
    /// and in a context made [`RedactionContext::without_excerpts`].
    pub shown: Option<Shown>,
}

impl RedactedHit {
    /// The marker that replaced the secret.
    pub fn marker(&self) -> String {
        marker(self.rule.kind(), self.number)
    }
}

/// A redacted text with its hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    pub text: String,
    pub hits: Vec<RedactedHit>,
}

/// Numbers secrets consistently within one context (a conversation, a session, one tool result: the caller decides).
pub struct RedactionContext {
    key: Zeroizing<[u8; 32]>,
    numbers: HashMap<[u8; 32], u32>,
    next: u32,
    /// Digests of the values that only a command told, with the rule they were found by (module documentation, "Seen
    /// again"), and the lengths of those values.
    told: HashMap<[u8; 32], u16>,
    told_lengths: HashSet<usize>,
    excerpts: bool,
}

impl std::fmt::Debug for RedactionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactionContext").field("secrets", &self.numbers.len()).finish_non_exhaustive()
    }
}

impl Default for RedactionContext {
    fn default() -> Self {
        Self::new()
    }
}

impl RedactionContext {
    /// A context with a fresh random key.
    ///
    /// # Panics
    /// When the system random source fails (as the other crates of the application do).
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut()).expect("system random source");
        Self::with_key(*key)
    }

    /// A context with a given key. For tests that need stable correlation keys; the application uses [`Self::new`].
    pub fn with_key(key: [u8; 32]) -> Self {
        let mut k = key;
        let ctx = RedactionContext { key: Zeroizing::new(k), numbers: HashMap::new(), next: 1, told: HashMap::new(), told_lengths: HashSet::new(), excerpts: true };
        k.zeroize();
        ctx
    }

    /// For a text whose hits become no incident: nothing is copied out of it.
    pub fn without_excerpts(mut self) -> Self {
        self.excerpts = false;
        self
    }

    fn digest(&self, secret: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.key[..], secret)
    }

    /// The number and correlation key of a secret value, assigning the next number to a new value.
    pub(crate) fn number(&mut self, secret: &[u8]) -> (u32, CorrelationKey) {
        let d = self.digest(secret);
        let n = match self.numbers.get(&d) {
            Some(n) => *n,
            None => {
                let n = self.next;
                self.next += 1;
                self.numbers.insert(d, n);
                n
            }
        };
        (n, CorrelationKey(hex(&d[..16])))
    }

    /// The correlation key of the bytes `range` of `text`, without numbering them (for command-line hits that are
    /// refused rather than redacted).
    pub fn correlation_of(&self, text: &str, range: Range<usize>) -> Option<CorrelationKey> {
        let v = text.as_bytes().get(range)?;
        Some(CorrelationKey(hex(&self.digest(v)[..16])))
    }

    /// Redacts a whole text, with our own rules and the Kingfisher catalog.
    pub fn redact(&mut self, text: &str) -> Redaction {
        let hits = self.all(text, Vec::new());
        self.replace(text, &hits)
    }

    /// Redacts the output of a command that prints a secret (`partnerit_classify::secret_output`): also what no rule
    /// recognises, because only the command tells that it is one.
    pub fn redact_output(&mut self, text: &str, of: &SecretOutput) -> Redaction {
        self.redact_told(text, crate::output::hits(text, of))
    }

    /// [`Self::redact_output`] for the error output, where that is separate: messages, and the object that a failed template
    /// quotes.
    pub fn redact_error_output(&mut self, text: &str, of: &SecretOutput) -> Redaction {
        self.redact_told(text, crate::output::error_hits(text, of))
    }

    /// Redacts a terminal's text, where commands that print a secret stand in front of their output. `known` says what a
    /// command prints that its text does not tell (the log of a background job). `page`: from this byte on a full-screen
    /// program shows the output of a command whose line is not on the screen.
    pub fn redact_screen(&mut self, text: &str, known: &dyn Fn(&str) -> Option<SecretOutput>, page: Option<(usize, &SecretOutput)>) -> Redaction {
        self.redact_told(text, crate::output::screen(text, known, page))
    }

    fn redact_told(&mut self, text: &str, mut told: Vec<Hit>) -> Redaction {
        drop_marker_overlaps(text.as_bytes(), &mut told);
        let hits = self.all(text, told.clone());
        let r = self.replace(text, &hits);
        for t in told {
            // The number is that of the hit the value ended up in.
            let behind = r.hits.partition_point(|h| h.original.start <= t.range.start);
            let Some(h) = behind.checked_sub(1).map(|i| &r.hits[i]).filter(|h| t.range.end <= h.original.end) else { continue };
            let value = &text.as_bytes()[t.range.clone()];
            for v in std::iter::once(value).chain(value.split(u8::is_ascii_whitespace)) {
                let forms = crate::output::other_forms(v).into_iter().map(Zeroizing::new).collect::<Vec<_>>();
                for v in std::iter::once(v).chain(forms.iter().map(|f| f.as_slice())).filter(|v| crate::output::can_be_told(v)) {
                    let d = self.digest(v);
                    self.numbers.entry(d).or_insert(h.number);
                    self.told.entry(d).or_insert(t.rule);
                    self.told_lengths.insert(v.len());
                }
            }
        }
        r
    }

    /// What the rules find in `text`, what its command told, and what a command told earlier.
    fn all(&self, text: &str, told: Vec<Hit>) -> Vec<Hit> {
        let text = text.as_bytes();
        let mut again = Vec::new();
        if !self.told.is_empty() {
            crate::output::candidates(text, |r| {
                if self.told_lengths.contains(&r.len()) {
                    if let Some(rule) = self.told.get(&self.digest(&text[r.clone()])) {
                        again.push(Hit::new(*rule, r));
                    }
                }
            });
            drop_marker_overlaps(text, &mut again);
        }
        join(join(whole(text), again), told)
    }

    /// [`Self::redact`] with our own rules only: what [`crate::StreamRedactor`] makes of the same text. Only for tests that
    /// compare the two.
    #[doc(hidden)]
    pub fn redact_own_rules(&mut self, text: &str) -> Redaction {
        self.replace(text, &crate::scan_own_rules(text.as_bytes()))
    }

    fn replace(&mut self, text: &str, hits: &[Hit]) -> Redaction {
        let mut out = Vec::with_capacity(text.len());
        let mut rh = Vec::with_capacity(hits.len());
        self.apply(text.as_bytes(), hits, 0, 0, 1, &mut out, &mut rh);
        let out = into_string(out);
        if self.excerpts && !rh.is_empty() {
            evidence::attach(text, &out, &mut rh);
        }
        Redaction { text: out, hits: rh }
    }

    /// Replaces `hits` in `text`, appending to `out`. `orig_base`, `red_base` and `line_base` place the text in a
    /// longer stream (offsets of its first byte, line number of its first line).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply(
        &mut self,
        text: &[u8],
        hits: &[Hit],
        orig_base: usize,
        red_base: usize,
        line_base: u64,
        out: &mut Vec<u8>,
        rh: &mut Vec<RedactedHit>,
    ) {
        let start_len = out.len();
        let mut line = line_base;
        let mut pos = 0;
        for h in hits {
            let seg = &text[pos..h.range.start];
            line += memchr::memchr_iter(b'\n', seg).count() as u64;
            out.extend_from_slice(seg);
            let rule = h.rule();
            let (n, correlation) = self.number(identity(rule, h.secret_bytes(text)));
            let m = marker(rule.kind(), n);
            let at = red_base + (out.len() - start_len);
            out.extend_from_slice(m.as_bytes());
            rh.push(RedactedHit {
                rule,
                original: orig_base + h.range.start..orig_base + h.range.end,
                redacted: at..at + m.len(),
                line,
                number: n,
                correlation,
                format: h.format(text),
                shown: None,
            });
            pos = h.range.end;
        }
        out.extend_from_slice(&text[pos..]);
    }
}

/// How many leading bytes of a private-key block identify it (job-5d5.8): a header line and the first lines of the
/// body, which carry the key's entropy. A block seen again after it grew (a truncated key on a screen that is still
/// being filled) has the same prefix, so it keeps its number and correlation key instead of becoming a second
/// secret. A block cut short before this many bytes still grows into a new identity; it holds almost no key material.
pub(crate) const BLOCK_IDENTITY_BYTES: usize = 160;

/// The bytes that identify a secret within its context: the whole value, except for a private-key block (the one rule
/// shape whose match grows with the text), which is identified by its first [`BLOCK_IDENTITY_BYTES`].
fn identity<'a>(rule: &Rule, secret: &'a [u8]) -> &'a [u8] {
    if rule.kind() == "private-key" && secret.len() > BLOCK_IDENTITY_BYTES {
        &secret[..BLOCK_IDENTITY_BYTES]
    } else {
        secret
    }
}

pub(crate) fn into_string(out: Vec<u8>) -> String {
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Redacts `text` with a fresh context.
pub fn redact(text: &str) -> Redaction {
    RedactionContext::new().without_excerpts().redact(text)
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// HMAC-SHA256 (RFC 2104) over `sha2` 0.10, the SHA-256 implementation partnerit-audit already uses; the `hmac` crate in
/// the lock file is built for a newer `digest` and would bring a second SHA-256 into the build.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad[..]);
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad[..]);
    outer.update(inner);
    outer.finalize().into()
}

/// The audit writer's redactor (`partnerit_audit::Redactor`). Each call uses a fresh context, so the numbers in one field
/// start at 1. The audit record of a hit keeps the original position and length (`SecretDetected`), which the marker
/// itself deliberately does not show.
#[derive(Debug, Default, Clone, Copy)]
pub struct AuditRedactor;

impl partnerit_audit::Redactor for AuditRedactor {
    fn redact(&self, text: &str) -> partnerit_audit::Redacted {
        let r = RedactionContext::new().without_excerpts().redact(text);
        partnerit_audit::Redacted {
            text: r.text,
            hits: r
                .hits
                .into_iter()
                .map(|h| partnerit_audit::Hit { rule: h.rule.id().to_string(), position: h.original.start, length: h.original.len(), format: Some(h.format) })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_case_2() {
        let d = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex(&d), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn a_key_block_that_grew_keeps_its_number_and_correlation() {
        let header = "-----BEGIN OPENSSH PRIVATE KEY-----";
        let line = |i: usize| format!("{}{i:02}", "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtF");
        let cut1 = format!("{header}\n{}\n{}\n{}\n", line(1), line(2), line(3));
        let cut2 = format!("{cut1}{}\n{}\n", line(4), line(5));
        let mut c = RedactionContext::with_key([5; 32]);
        let a = c.redact(&cut1);
        let b = c.redact(&cut2);
        assert_eq!((a.hits.len(), b.hits.len()), (1, 1), "{a:?} {b:?}");
        assert_eq!((a.hits[0].number, &a.hits[0].correlation), (b.hits[0].number, &b.hits[0].correlation));
        // A different key with the same header is another secret.
        let other = format!("{header}\n{}\n{}\n", line(7).replace('R', "Q"), line(8));
        let o = c.redact(&other);
        assert_eq!(o.hits.len(), 1);
        assert_ne!(o.hits[0].correlation, a.hits[0].correlation);
        assert_eq!(o.hits[0].number, 2);
    }

    #[test]
    fn same_secret_same_number() {
        let mut c = RedactionContext::with_key([7; 32]);
        assert_eq!(c.number(b"one").0, 1);
        assert_eq!(c.number(b"two").0, 2);
        assert_eq!(c.number(b"one").0, 1);
        let other = RedactionContext::with_key([8; 32]).number(b"one").1;
        assert_ne!(c.number(b"one").1, other);
    }
}
