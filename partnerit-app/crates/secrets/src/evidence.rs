//! What a person who decides about an incident can be shown of it, in two forms that are made together, where the
//! redaction sees the original text, the redacted text and every value it replaced.
//!
//! 1. [`Evidence`]: the lines around the value in the **original** text. It holds the secret, so it lives in memory only:
//!    it has no `Serialize`, its `Debug` hides the content and its memory is overwritten when the last handle is dropped.
//!    It travels beside the incident in a [`Detected`], never in it, to the [`crate::IncidentStore`], which hands it to the
//!    one command of the window that shows it.
//! 2. [`Excerpt`]: the same lines of the **redacted** text. It is a part of the [`Incident`], so it is stored and
//!    synchronised. Why it holds no detected secret:
//!    - it is cut from the text in which every hit was replaced already, and never through a marker or through a value that
//!      stands there a second time, so a secret at the edge of the cut is there as its marker or not at all;
//!    - a value that stands in it a second time, where no rule recognises it, is replaced too ([`cleaned`]). A value that
//!      reads like an ordinary word is not (its replacement would tell it): the excerpt is left out;
//!    - the finished excerpt is scanned again, and one in which a rule still finds something is left out.
//!
//!    What no rule recognises and no hit of the same text had as its value is not a detected secret; like the audit log,
//!    the excerpt can hold it.
//!
//! An excerpt that is left out is named by its reason ([`Missing`]).
//!
//! Places inside a text are counted in UTF-16 code units, the unit of a JavaScript string (`text.slice(start, end)`),
//! because only pages read them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use partnerit_credentials::Secret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::command::{CommandSecret, CommandShell};
use crate::context::{CorrelationKey, RedactedHit, RedactionContext};
use crate::detect::{markers, Hit};
use crate::incident::{CommandOutcome, Incident, Occurrence};

/// Lines shown before and after the line of the value.
const LINES_AROUND: usize = 3;
/// The most bytes of text in one excerpt.
pub const MAX_EXCERPT_BYTES: usize = 2048;
/// The most bytes of the value itself in the original excerpt: of a key block, its beginning.
const MAX_VALUE_BYTES: usize = 1024;
/// Bytes an [`Excerpt`] may grow to when markers replace repeated values in it.
const MAX_GROWN_BYTES: usize = 2 * MAX_EXCERPT_BYTES;
/// Distinct secrets of one text that are shown. With more of them, none has a redacted excerpt: each would have to be
/// compared with every value.
const MAX_SHOWN: usize = 200;
/// How often the edges of an excerpt are moved off something before it is given up.
const MAX_MOVES: usize = 8;
/// From how many bytes on the beginning or the end of a value at a cut edge counts as a part of it.
const MIN_TORN_BYTES: usize = 4;
/// The most characters of a [`Subject`].
pub const MAX_SUBJECT_CHARS: usize = 500;
/// Incidents whose [`Evidence`] is held at once; the oldest goes first.
pub const MAX_HELD: usize = 200;

/// A part of a text, in UTF-16 code units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    /// The bytes `r` of `text`.
    fn of(text: &str, r: &Range<usize>) -> Span {
        let start = utf16_len(&text[..r.start]);
        Span { start, end: start + utf16_len(&text[r.clone()]) }
    }
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

// ---- the original, in memory

struct Original {
    text: Secret,
    value: Option<Span>,
    /// The bytes of `value` in `text`, for the comparisons of this module.
    bytes: Option<Range<usize>>,
    value_cut: bool,
    cut_start: bool,
    cut_end: bool,
    first_line: u64,
}

/// The original text around a detected value (module documentation). Deliberately without `Serialize`.
#[derive(Clone)]
pub struct Evidence(Arc<Original>);

impl std::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Evidence(hidden)")
    }
}

impl PartialEq for Evidence {
    fn eq(&self, other: &Evidence) -> bool {
        self.expose() == other.expose() && self.0.value == other.0.value && self.0.first_line == other.0.first_line
    }
}

impl Eq for Evidence {}

impl Evidence {
    /// The text around the bytes `value` of `text`, or the beginning of `text` when the rule names no place in it.
    pub fn of(text: &str, value: Option<Range<usize>>) -> Evidence {
        let line = value.as_ref().map_or(1, |v| 1 + newlines(&text.as_bytes()[..v.start.min(text.len())]));
        Evidence::at(text, value, line)
    }

    /// `line`: the line of the value's first byte, from 1.
    fn at(text: &str, value: Option<Range<usize>>, line: u64) -> Evidence {
        let whole = value.map(|v| floor(text, v.start)..ceil(text, v.end));
        let shown = whole.clone().map(|v| v.start..floor(text, v.end.min(v.start + MAX_VALUE_BYTES)));
        let value_cut = whole != shown;
        let mut w = window(text, shown.clone().unwrap_or(0..0), if shown.is_some() { LINES_AROUND } else { usize::MAX });
        if let (true, Some(v)) = (value_cut, &shown) {
            w.end = v.end;
        }
        let part = &text[w.clone()];
        let bytes = shown.map(|v| v.start - w.start..v.end - w.start);
        Evidence(Arc::new(Original {
            value: bytes.as_ref().map(|b| Span::of(part, b)),
            first_line: line - bytes.as_ref().map_or(0, |b| newlines(&part.as_bytes()[..b.start])),
            bytes,
            value_cut,
            cut_start: mid_line_start(text, w.start),
            cut_end: value_cut || mid_line_end(text, w.end),
            text: Secret::new(part),
        }))
    }

    /// The text, for the answer to the window and for nothing else.
    pub fn expose(&self) -> &str {
        self.0.text.expose()
    }

    /// Where the value is in the text; `None` when the rule does not say which part of the text is the secret.
    pub fn value(&self) -> Option<Span> {
        self.0.value
    }

    /// Whether the text holds only the beginning of the value.
    pub fn value_cut(&self) -> bool {
        self.0.value_cut
    }

    /// Whether the text starts inside a line.
    pub fn cut_start(&self) -> bool {
        self.0.cut_start
    }

    /// Whether the text ends inside a line.
    pub fn cut_end(&self) -> bool {
        self.0.cut_end
    }

    /// The line of the original output or command on which the text starts, from 1.
    pub fn first_line(&self) -> u64 {
        self.0.first_line
    }

    /// The value, to look for it in other texts.
    fn secret(&self) -> Option<Replaced<'_>> {
        self.0.bytes.clone().map(|b| &self.expose()[b]).filter(|v| !v.is_empty()).map(|v| Replaced::new(v.as_bytes(), String::new()))
    }
}

/// How [`Missing`] stands in an incident's record: `excerpt_missing`, and `more_secrets` for the incident that sums up others.
pub(crate) mod in_record {
    use super::Missing;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Fields {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        excerpt_missing: Option<Missing>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        more_secrets: Option<u32>,
    }

    pub fn serialize<S: Serializer>(missing: &Option<Missing>, s: S) -> Result<S::Ok, S::Error> {
        let fields = match *missing {
            Some(Missing::Rest(n)) => Fields { excerpt_missing: Some(Missing::TooMany), more_secrets: Some(n) },
            excerpt_missing => Fields { excerpt_missing, more_secrets: None },
        };
        fields.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Missing>, D::Error> {
        let f = Fields::deserialize(d)?;
        Ok(match f.more_secrets {
            Some(n) => Some(Missing::Rest(n)),
            None => f.excerpt_missing,
        })
    }
}

// ---- the redacted excerpt

/// The redacted text around an incident's marker (module documentation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Excerpt {
    /// At most [`MAX_EXCERPT_BYTES`], twice that where markers replaced repeated values.
    pub text: String,
    /// The incident's own marker in `text`.
    pub marker: Span,
    /// The line of the redacted output or command on which `text` starts, from 1.
    pub first_line: u64,
    /// Whether `text` starts, or ends, inside a line.
    pub cut_start: bool,
    pub cut_end: bool,
}

/// Why an incident has no [`Excerpt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Missing {
    /// The rule does not say which part of the command is the secret.
    NoRange,
    /// The output was too large to check; the application never saw it.
    NotChecked,
    /// The read of a credential file was refused: nothing was read, so there is no text.
    NothingRead,
    /// The text could not be shown to be free of the secret after the redaction.
    Unreliable,
    /// The text held too many different secrets.
    TooMany,
    /// As `TooMany`, of the one incident that sums up the secrets behind [`crate::sink::MAX_GROUPS`]: how many different ones it
    /// stands for. An incident writes it as `excerpt_missing: "too_many"`, which every reader knows, with `more_secrets` beside
    /// it ([`in_record`]).
    #[serde(skip)]
    Rest(u32),
    /// A reason a later version names.
    #[serde(other)]
    Other,
}

/// What one hit can be shown by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub evidence: Option<Evidence>,
    pub excerpt: Result<Excerpt, Missing>,
}

/// A value that was replaced.
struct Replaced<'t> {
    value: &'t [u8],
    marker: String,
    /// The value is unlike an ordinary word, so a marker in its place does not tell it.
    unlike_words: bool,
    /// Its other spellings (base64), of a value unlike words.
    forms: Vec<Zeroizing<Vec<u8>>>,
}

impl<'t> Replaced<'t> {
    fn new(value: &'t [u8], marker: String) -> Replaced<'t> {
        let unlike_words = crate::output::can_be_told(value);
        let forms = if unlike_words { crate::output::other_forms(value).into_iter().map(Zeroizing::new).filter(|f| f.len() >= 8).collect() } else { Vec::new() };
        Replaced { value, marker, unlike_words, forms }
    }

    /// The value and its other spellings.
    fn spellings(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.value).chain(self.forms.iter().map(|f| &f[..])).filter(|v| !v.is_empty())
    }

    /// Whether the value, in one of its spellings, stands in `text` outside the markers.
    fn is_in(&self, text: &str) -> bool {
        outside(text).any(|piece| self.spellings().any(|v| memchr::memmem::find(piece.as_bytes(), v).is_some()))
    }

    /// Whether an edge at which `text` was cut (`start`, `end`) shows a part of the value.
    fn is_torn(&self, text: &str, start: bool, end: bool) -> bool {
        let text = text.as_bytes();
        self.spellings().any(|v| {
            (MIN_TORN_BYTES..v.len().min(text.len() + 1)).any(|n| (start && text.starts_with(&v[v.len() - n..])) || (end && text.ends_with(&v[..n])))
        })
    }

    /// A place in `text` where one of the spellings stands on both sides of `edge`.
    fn across(&self, text: &str, edge: usize) -> Option<Range<usize>> {
        self.spellings().find_map(|v| {
            let from = edge.saturating_sub(v.len() - 1);
            let near = &text.as_bytes()[from..text.len().min(edge + v.len() - 1)];
            memchr::memmem::find(near, v).map(|i| from + i..from + i + v.len())
        })
    }
}

/// Gives the first hit of every distinct secret in `hits` what it can be shown by. `text` is the original, `redacted` the
/// text in which the hits were replaced.
pub(crate) fn attach(text: &str, redacted: &str, hits: &mut [RedactedHit]) {
    let mut values: Vec<Replaced<'_>> = Vec::new();
    let mut numbers = HashSet::new();
    for h in hits.iter() {
        if numbers.len() <= MAX_SHOWN && numbers.insert(h.number) {
            values.push(Replaced::new(&text.as_bytes()[h.original.clone()], h.marker()));
        }
    }
    // The longest first: a value that is a part of another one would be replaced inside it and leave the rest of the other.
    values.sort_by_key(|v| std::cmp::Reverse(v.value.len()));
    let too_many = numbers.len() > MAX_SHOWN;
    let marks = markers(redacted.as_bytes());
    let mut seen = HashSet::new();
    let (mut line, mut counted) = (1, 0);
    for h in hits {
        line += newlines(&text.as_bytes()[counted..h.original.start]);
        counted = h.original.start;
        if seen.len() >= MAX_SHOWN || !seen.insert((h.rule.id(), h.number)) {
            continue;
        }
        h.shown = Some(Shown {
            evidence: Some(Evidence::at(text, Some(h.original.clone()), line)),
            excerpt: if too_many { Err(Missing::TooMany) } else { excerpt(redacted, h.redacted.clone(), h.line, &marks, &values) },
        });
    }
}

/// The excerpt around the marker at the bytes `own` of `redacted`, on line `line`.
fn excerpt(redacted: &str, own: Range<usize>, line: u64, marks: &[Range<usize>], values: &[Replaced<'_>]) -> Result<Excerpt, Missing> {
    // Text that was not valid UTF-8 after the replacement has moved: the place is not known.
    if marks.binary_search_by_key(&own.start, |m| m.start).ok().is_none_or(|i| marks[i] != own) {
        return Err(Missing::Unreliable);
    }
    let mut w = window(redacted, own.clone(), LINES_AROUND);
    // Each edge goes off the marker, and off the value standing there again, that it cuts through: `cleaned` finds only whole ones.
    let mut settled = false;
    for _ in 0..MAX_MOVES {
        let was = w.clone();
        for m in marks {
            if m.start < w.start && w.start < m.end {
                w.start = m.end;
            }
            if m.start < w.end && w.end < m.end {
                w.end = m.start;
            }
        }
        for v in values {
            if let Some(m) = v.across(redacted, w.start) {
                w.start = ceil(redacted, m.end).min(own.start);
            }
            if let Some(m) = v.across(redacted, w.end) {
                w.end = floor(redacted, m.start).max(own.end);
            }
        }
        if w == was {
            settled = true;
            break;
        }
    }
    if !settled {
        return Err(Missing::Unreliable);
    }
    let before = cleaned(&redacted[w.start..own.start], values)?;
    let after = cleaned(&redacted[own.end..w.end], values)?;
    // The server writes a NUL as the six characters of its escape, which would move the marker's place.
    let text = [&before, &redacted[own.clone()], &after].concat().replace('\0', "\u{FFFD}");
    if text.len() > MAX_GROWN_BYTES || !crate::scan(&text).is_empty() {
        return Err(Missing::Unreliable);
    }
    let start = utf16_len(&before);
    Ok(Excerpt {
        marker: Span { start, end: start + own.len() },
        first_line: line - newlines(&redacted.as_bytes()[w.start..own.start]),
        cut_start: mid_line_start(redacted, w.start),
        cut_end: mid_line_end(redacted, w.end),
        text,
    })
}

/// `text` without the values that stand in it again outside a marker. An error when such a value cannot be replaced
/// without telling it: a short one or one like an ordinary word is told by what surrounds its marker, and the other
/// spelling (base64) of a value has no marker of its own.
fn cleaned(text: &str, values: &[Replaced<'_>]) -> Result<String, Missing> {
    let mut text = text.to_string();
    for Replaced { value, marker, unlike_words, forms } in values.iter().filter(|v| !v.value.is_empty()) {
        if forms.iter().any(|f| memchr::memmem::find(text.as_bytes(), f).is_some()) {
            return Err(Missing::Unreliable);
        }
        if memchr::memmem::find(text.as_bytes(), value).is_none() {
            continue;
        }
        let value = std::str::from_utf8(value).map_err(|_| Missing::Unreliable)?;
        let marks = markers(text.as_bytes());
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for m in marks.into_iter().chain([text.len()..text.len()]) {
            let piece = &text[at..m.start];
            if !unlike_words && piece.contains(value) {
                return Err(Missing::Unreliable);
            }
            out.push_str(&piece.replace(value, marker));
            out.push_str(&text[m.clone()]);
            at = m.end;
        }
        text = out;
        if text.len() > MAX_GROWN_BYTES {
            return Err(Missing::Unreliable);
        }
    }
    Ok(text)
}

/// The excerpt of a command: the command with its values replaced, around the value at `range`.
fn command_excerpt(command: &str, range: &Range<usize>) -> Result<Excerpt, Missing> {
    let red = RedactionContext::new().redact_command(command, SHELLS);
    if red.withheld {
        return Err(Missing::Unreliable);
    }
    let own = red.secrets.iter().find(|m| m.original.start <= range.start && range.start < m.original.end).ok_or(Missing::Unreliable)?;
    let mut values: Vec<Replaced<'_>> = red.secrets.iter().take(MAX_SHOWN).map(|m| Replaced::new(&command.as_bytes()[m.original.clone()], m.marker.clone())).collect();
    values.sort_by_key(|v| std::cmp::Reverse(v.value.len()));
    let line = 1 + newlines(&red.text.as_bytes()[..own.redacted.start]);
    excerpt(&red.text, own.redacted.clone(), line, &markers(red.text.as_bytes()), &values)
}

const SHELLS: &[CommandShell] = &[CommandShell::Posix, CommandShell::PowerShell];

// ---- what the tool worked on

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    File,
    Command,
}

/// What the tool worked on when the secret was found: a file's path, or a command, redacted as the audit log does it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub kind: SubjectKind,
    /// At most [`MAX_SUBJECT_CHARS`] characters, an ellipsis at the end when it was cut.
    pub text: String,
}

impl Subject {
    /// `None` for an empty text, and for one in which a rule for command lines sees a secret and not where it is.
    pub fn new(kind: SubjectKind, text: &str) -> Option<Subject> {
        let red = crate::redact_command(text.trim(), SHELLS);
        if red.text.is_empty() || red.withheld {
            return None;
        }
        let red = red.text.replace('\0', "\u{FFFD}");
        let text = match red.char_indices().nth(MAX_SUBJECT_CHARS) {
            None => red,
            Some(_) => red.chars().take(MAX_SUBJECT_CHARS - 1).chain(['…']).collect(),
        };
        Some(Subject { kind, text })
    }

    /// What a tool call with the arguments `args` works on: its `command`, or its `file_path`, `path`, `notebook_path` or
    /// `file`. Never typed text (`text`, `content`): the audit log has only its length.
    pub fn of_arguments(args: &serde_json::Map<String, serde_json::Value>) -> Option<Subject> {
        let text = |k: &str| args.get(k).and_then(serde_json::Value::as_str);
        if let Some(c) = text("command") {
            return Subject::new(SubjectKind::Command, c);
        }
        ["file_path", "path", "notebook_path", "file"].into_iter().find_map(text).and_then(|f| Subject::new(SubjectKind::File, f))
    }
}

// ---- an incident on its way to the store

/// An incident with the original text it was found in. Only the incident is serialised, stored and synchronised.
#[derive(Debug, Clone)]
pub struct Detected {
    pub incident: Incident,
    pub evidence: Option<Evidence>,
}

impl From<Incident> for Detected {
    fn from(incident: Incident) -> Detected {
        Detected { incident, evidence: None }
    }
}

impl Detected {
    /// From a redacted hit ([`Incident::from_hit`]).
    pub fn from_hit(hit: &RedactedHit, o: Occurrence) -> Detected {
        Detected { incident: Incident::from_hit(hit, o), evidence: hit.shown.as_ref().and_then(|s| s.evidence.clone()) }
    }

    /// From a command or typed text ([`Incident::from_command`]).
    pub fn from_command(secret: &CommandSecret, text: &str, correlation: Option<CorrelationKey>, o: Occurrence) -> Detected {
        let mut incident = Incident::from_command(secret, correlation, o);
        match secret.range.as_ref().ok_or(Missing::NoRange).and_then(|r| command_excerpt(text, r)) {
            Ok(e) => incident.excerpt = Some(e),
            Err(why) => incident.excerpt_missing = Some(why),
        }
        Detected { incident, evidence: Some(Evidence::of(text, secret.range.clone())) }
    }

    /// Says what became of the command ([`CommandOutcome`]) and what the secret reached by it.
    pub fn with_outcome(mut self, outcome: CommandOutcome) -> Detected {
        self.incident.command = Some(outcome);
        self.incident.reached = outcome.reached();
        self
    }

    /// Says on what the tool worked. A subject that has the secret in it, where no rule sees it, is left out.
    pub fn about(self, subject: Option<Subject>) -> Detected {
        let mut one = [self];
        Detected::all_about(&mut one, subject);
        let [d] = one;
        d
    }

    /// [`Self::about`] for the incidents of one carrier: the subject goes with none of them when it has the secret of one,
    /// or when there were too many secrets to keep the value of each (`crate::HitGroups`).
    pub fn all_about(found: &mut [Detected], subject: Option<Subject>) {
        let too_many = found.iter().any(|d| matches!(d.incident.excerpt_missing, Some(Missing::TooMany | Missing::Rest(_))));
        let subject = subject.filter(|s| !too_many && !found.iter().filter_map(|d| d.evidence.as_ref()?.secret()).any(|v| v.is_in(&s.text) || s.text.strip_suffix('…').is_some_and(|t| v.is_torn(t, false, true))));
        for d in found {
            d.incident.subject = subject.clone();
        }
    }
}

/// Leaves out the excerpt of a secret where the value of another secret of the same carrier stands in it: the fields of
/// one carrier are redacted one by one, and a field can show bare what another field names as a password.
pub(crate) fn compare<T>(groups: &mut [(T, RedactedHit, u32)]) {
    let all: Vec<Evidence> = groups.iter().filter_map(|(_, h, _)| h.shown.as_ref()?.evidence.clone()).collect();
    // As in one text: with more, the comparison of each with each takes too long.
    let too_many = all.len() > MAX_SHOWN;
    let values: Vec<Replaced<'_>> = if too_many { Vec::new() } else { all.iter().filter_map(Evidence::secret).collect() };
    for s in groups.iter_mut().filter_map(|(_, h, _)| h.shown.as_mut()) {
        let Ok(e) = &s.excerpt else { continue };
        if too_many {
            s.excerpt = Err(Missing::TooMany);
        } else if values.iter().any(|v| v.is_in(&e.text) || v.is_torn(&e.text, e.cut_start, e.cut_end)) {
            s.excerpt = Err(Missing::Unreliable);
        }
    }
}

// ---- the holder

/// Why there is no [`Evidence`] of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gone {
    /// The application never had the text (an output too large to check, a read that was refused).
    NotKept,
    /// The person decided about the incident. Taking the decision back does not bring it back.
    Decided,
    /// The login ended.
    SignedOut,
    /// Only the newest [`MAX_HELD`] are held.
    Limit,
    /// The incident was found by an earlier run of the core.
    EarlierRun,
}

/// The evidence of the open incidents, in memory, a part of the [`crate::IncidentStore`].
#[derive(Default)]
pub(crate) struct Holder {
    /// Oldest first. The flag: the person has looked at it.
    held: VecDeque<(String, Evidence, bool)>,
    gone: HashMap<String, Gone>,
    /// The login ended, so nothing more is held.
    closed: bool,
}

impl Holder {
    pub(crate) fn put(&mut self, id: &str, evidence: Option<Evidence>) {
        match evidence {
            _ if self.closed => self.mark(id, Gone::SignedOut),
            None => self.mark(id, Gone::NotKept),
            Some(e) => {
                if self.held.len() >= MAX_HELD {
                    if let Some((old, ..)) = self.held.pop_front() {
                        self.mark(&old, Gone::Limit);
                    }
                }
                self.held.push_back((id.to_string(), e, false));
            }
        }
    }

    fn mark(&mut self, id: &str, why: Gone) {
        self.gone.insert(id.to_string(), why);
    }

    pub(crate) fn decided(&mut self, id: &str) {
        if let Some(i) = self.held.iter().position(|(h, ..)| h == id) {
            self.held.remove(i);
            self.mark(id, Gone::Decided);
        }
    }

    /// The incident left the store.
    pub(crate) fn forget(&mut self, id: &str) {
        self.held.retain(|(h, ..)| h != id);
        self.gone.remove(id);
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        for (id, ..) in std::mem::take(&mut self.held) {
            self.mark(&id, Gone::SignedOut);
        }
    }

    pub(crate) fn open(&mut self) {
        self.closed = false;
    }

    pub(crate) fn get(&self, id: &str) -> Result<Evidence, Gone> {
        match self.held.iter().find(|(h, ..)| h == id) {
            Some((_, e, _)) => Ok(e.clone()),
            None => Err(self.gone.get(id).copied().unwrap_or(Gone::EarlierRun)),
        }
    }

    /// Sets whether the person looked at it and returns what was set before.
    pub(crate) fn set_looked(&mut self, id: &str, looked: bool) -> bool {
        self.held.iter_mut().find(|(h, ..)| h == id).is_some_and(|(_, _, l)| std::mem::replace(l, looked))
    }
}

// ---- cutting

fn newlines(b: &[u8]) -> u64 {
    memchr::memchr_iter(b'\n', b).count() as u64
}

fn floor(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn mid_line_start(text: &str, i: usize) -> bool {
    i > 0 && text.as_bytes()[i - 1] != b'\n'
}

fn mid_line_end(text: &str, i: usize) -> bool {
    i < text.len() && text.as_bytes()[i] != b'\n'
}

/// The pieces of `text` between its markers.
fn outside(text: &str) -> impl Iterator<Item = &str> {
    let mut at = 0;
    markers(text.as_bytes()).into_iter().chain([text.len()..text.len()]).map(move |m| {
        let piece = &text[at..m.start];
        at = m.end;
        piece
    })
}

/// The bytes around `at` (on character boundaries): `lines` lines before and after its own, together with `at` at most
/// [`MAX_EXCERPT_BYTES`], so that of long lines the part around `at` stays.
fn window(text: &str, at: Range<usize>, lines: usize) -> Range<usize> {
    let b = text.as_bytes();
    let low = at.start.saturating_sub(MAX_EXCERPT_BYTES);
    let start = memchr::memrchr_iter(b'\n', &b[low..at.start]).nth(lines).map_or(low, |i| low + i + 1);
    let high = b.len().min(at.end + MAX_EXCERPT_BYTES);
    let end = memchr::memchr_iter(b'\n', &b[at.end..high]).nth(lines).map_or(high, |i| at.end + i);
    let room = MAX_EXCERPT_BYTES.saturating_sub(at.len());
    let (before, after) = (at.start - start, end - at.end);
    let before = before.min((room / 2).max(room.saturating_sub(after)));
    let after = after.min(room - before);
    ceil(text, at.start - before)..floor(text, at.end + after)
}

impl Hit {
    /// The secret of a refused text as the command rules name it, with its place.
    pub fn command_secret(&self, text: &str) -> CommandSecret {
        CommandSecret { rule: self.rule().id().to_string(), kind: self.rule().kind().to_string(), range: Some(self.range()), format: self.format(text.as_bytes()) }
    }
}
