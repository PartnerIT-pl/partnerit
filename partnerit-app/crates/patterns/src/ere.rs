//! A matcher for the subset of POSIX extended regular expressions that the harness guards use,
//! with the semantics of GNU grep (`grep -E`, `grep -Ei`) in a UTF-8 glibc locale.
//!
//! Why not the `regex` crate: the guards are specified as `grep -E` calls, and the `regex` crate
//! differs from GNU grep on exactly the points the expressions rely on. Probes against GNU grep
//! 3.12 / glibc 2.44 showed:
//! - `[[:space:]]` is 20 code points in glibc (no U+00A0, U+0085, U+2007, U+202F); the crate's
//!   `[[:space:]]` is ASCII-only and its `\s` is Unicode `White_Space` (includes those four);
//! - `[[:alnum:]]` covers about 148 000 code points in glibc; the crate's class is ASCII-only;
//! - `\b` uses glibc word characters (alnum and `_`); the crate's `\w` also contains combining
//!   marks, connector punctuation and joiners, so `shutdown\u{301}` or `shutdown‿` would differ;
//! - `-i` folds through `towupper`/`towlower` plus glibc's "lonesome lower" list, so `i` also
//!   matches U+0131 and `s` also matches U+017F, but `k` does not match the Kelvin sign U+212A;
//!   the crate's `(?i)` uses Unicode simple case folding (Kelvin yes, dotless i no);
//! - inside a bracket expression a backslash is an ordinary character, `]` first is a literal,
//!   and `[a-z]` ranges are by code point.
//!
//! Rather than translating each expression and hoping every construct survives, this module
//! parses the original expression strings and runs them on a small Thompson NFA. Anything outside
//! the supported subset (back-references, `[=x=]`, `[.x.]`, classes other than `alnum`, `digit`,
//! `space`, an unescaped `{` that is not an interval, unknown escapes) is rejected at compile time,
//! so a change in the harness that uses a new construct fails loudly instead of matching wrongly.
//!
//! Like grep, a text is matched line by line: it matches when any of its lines does.
//!
//! Speed (job-5d5.2): the NFA alone scans about 0.5–3 MB/s per set of expressions, too slow for large outputs. Each
//! expression therefore also gets a prefilter: the same expression translated into the `regex` crate with every
//! character set spelled out as explicit code points (so the glibc classes and case folding are kept exactly) and the
//! word assertions (`\b`, `\B`, `\<`, `\>`) left out. Leaving a constraint out only widens what matches, so the
//! prefilter matches every line the NFA matches; it only picks the lines the NFA then checks. The answer always comes
//! from the NFA, so the `regex` crate's own semantics (listed above) never decide a match.

use std::fmt;
use std::sync::OnceLock;

/// Whether letters match in any case (`grep -i`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Sensitive,
    Insensitive,
}

/// An expression this matcher does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EreError {
    pub pattern: String,
    /// Character offset in the pattern.
    pub position: usize,
    pub message: &'static str,
}

impl fmt::Display for EreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at character {} of /{}/", self.message, self.position, self.pattern)
    }
}

impl std::error::Error for EreError {}

/// A compiled expression.
#[derive(Debug, Clone)]
pub struct Ere {
    source: String,
    case: Case,
    sets: Vec<CharSet>,
    prog: Vec<Inst>,
    /// Matches at least every line the NFA matches (see the module documentation); `None` when the translation does
    /// not compile, and then every line goes to the NFA.
    prefilter: Option<regex::Regex>,
}

impl Ere {
    /// Compiles a GNU ERE string.
    pub fn new(pattern: &str, case: Case) -> Result<Ere, EreError> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = Parser { pattern, chars: &chars, pos: 0, case };
        let node = parser.parse_alt(0)?;
        if parser.pos != chars.len() {
            return Err(parser.error("unmatched )"));
        }
        let mut compiler = Compiler { sets: Vec::new(), prog: Vec::new() };
        compiler.compile(&node).map_err(|message| EreError { pattern: pattern.to_string(), position: 0, message })?;
        compiler.prog.push(Inst::Match);
        let prefilter = prefilter(&node);
        Ok(Ere { source: pattern.to_string(), case, sets: compiler.sets, prog: compiler.prog, prefilter })
    }

    /// Whether this expression has a prefilter (for tests: every expression of the guards should have one).
    pub fn has_prefilter(&self) -> bool {
        self.prefilter.is_some()
    }

    /// [`Ere::is_match`] without the prefilter: every line through the NFA (the reference for tests and benchmarks).
    pub fn is_match_nfa(&self, text: &str) -> bool {
        grep_lines(text).any(|line| self.is_match_line(line))
    }

    /// The expression as it was given.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    pub fn case(&self) -> Case {
        self.case
    }

    /// Whether any line of `text` contains a match, as `printf '%s' "$text" | grep -Eq` answers.
    pub fn is_match(&self, text: &str) -> bool {
        let Some(re) = &self.prefilter else {
            return self.is_match_nfa(text);
        };
        if text.is_empty() {
            return false;
        }
        // The lines of `grep_lines`: `body` split at every newline.
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mut pos = 0;
        while pos <= body.len() {
            // A prefilter match never contains a newline, so the line holding its end holds all of it. A match that
            // ends right after a newline is empty and lies on the line that starts there; one that ends on a newline
            // lies on the line before it.
            let Some(end) = re.shortest_match_at(body, pos) else {
                return false;
            };
            let start = body[pos..end].rfind('\n').map_or(pos, |i| pos + i + 1);
            let stop = body[end..].find('\n').map_or(body.len(), |i| end + i);
            if self.is_match_line(&body[start..stop]) {
                return true;
            }
            pos = stop + 1;
        }
        false
    }

    /// Whether this single line (no newline inside) contains a match.
    pub fn is_match_line(&self, line: &str) -> bool {
        let chars: Vec<char> = line.chars().collect();
        let n = self.prog.len();
        let mut current = ThreadSet::new(n);
        let mut next = ThreadSet::new(n);
        for pos in 0..=chars.len() {
            // A new thread starts at every position: the search is not anchored.
            if self.add(&mut current, 0, pos, &chars) {
                return true;
            }
            if pos == chars.len() {
                break;
            }
            let c = chars[pos];
            next.clear();
            for i in 0..current.len() {
                let pc = current.get(i);
                if let Inst::Set(s) = self.prog[pc] {
                    if self.sets[s].matches(c) && self.add(&mut next, pc + 1, pos + 1, &chars) {
                        return true;
                    }
                }
            }
            std::mem::swap(&mut current, &mut next);
        }
        false
    }

    /// Follows the empty transitions from `pc`; true when the match state is reached.
    fn add(&self, set: &mut ThreadSet, pc: usize, pos: usize, chars: &[char]) -> bool {
        if !set.insert(pc) {
            return false;
        }
        match self.prog[pc] {
            Inst::Match => true,
            Inst::Set(_) => false,
            Inst::Jmp(to) => self.add(set, to, pos, chars),
            Inst::Split(a, b) => self.add(set, a, pos, chars) || self.add(set, b, pos, chars),
            Inst::Assert(a) => a.holds(pos, chars) && self.add(set, pc + 1, pos, chars),
        }
    }
}

/// The lines grep sees in `printf '%s' "$text"`: none for an empty text, and a final newline
/// ends the last line instead of starting an empty one.
pub fn grep_lines(text: &str) -> impl Iterator<Item = &str> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let empty = text.is_empty();
    body.split('\n').filter(move |_| !empty)
}

// ---- prefilter ------------------------------------------------------------------------------

/// The prefilter of an expression: its translation into the `regex` crate (see the module documentation).
fn prefilter(node: &Node) -> Option<regex::Regex> {
    let mut pattern = String::new();
    to_regex(node, &mut pattern);
    // The expanded classes (glibc's alnum has about 800 ranges) and intervals make large automata; the limits are
    // raised so that every expression of the guards compiles. A translation that still fails leaves the expression
    // without a prefilter, which is slower but matches the same.
    regex::RegexBuilder::new(&pattern).size_limit(64 << 20).dfa_size_limit(16 << 20).build().ok()
}

fn to_regex(node: &Node, out: &mut String) {
    match node {
        Node::Empty => out.push_str("(?:)"),
        Node::Set(set) => class_to_regex(set, out),
        Node::Assert(Assertion::LineStart) => out.push_str("(?m:^)"),
        Node::Assert(Assertion::LineEnd) => out.push_str("(?m:$)"),
        // The word assertions use glibc's word characters, which the `regex` crate's `\b` does not; left out, they
        // only widen the prefilter.
        Node::Assert(Assertion::WordBoundary | Assertion::NotWordBoundary | Assertion::WordStart | Assertion::WordEnd) => out.push_str("(?:)"),
        Node::Cat(items) => {
            for item in items {
                out.push_str("(?:");
                to_regex(item, out);
                out.push(')');
            }
        }
        Node::Alt(alts) => {
            out.push_str("(?:");
            for (i, alt) in alts.iter().enumerate() {
                if i > 0 {
                    out.push('|');
                }
                out.push_str("(?:");
                to_regex(alt, out);
                out.push(')');
            }
            out.push(')');
        }
        Node::Repeat(body, min, max) => {
            out.push_str("(?:");
            to_regex(body, out);
            out.push(')');
            match max {
                Some(max) => out.push_str(&format!("{{{min},{max}}}")),
                None => out.push_str(&format!("{{{min},}}")),
            }
        }
    }
}

fn push_char(c: char, out: &mut String) {
    out.push_str(&format!("\\x{{{:X}}}", c as u32));
}

fn push_range(lo: u32, hi: u32, out: &mut String) {
    out.push_str(&format!("\\x{{{lo:X}}}-\\x{{{hi:X}}}"));
}

fn class_items(class: Class, out: &mut String) {
    let alnum = |out: &mut String| {
        // ASCII as `is_alnum` decides it; the table only for the rest.
        out.push_str("0-9A-Za-z");
        for &(lo, hi) in alnum_ranges() {
            if hi >= 0x80 {
                push_range(lo.max(0x80), hi, out);
            }
        }
    };
    match class {
        Class::Alnum => alnum(out),
        Class::Digit => out.push_str("0-9"),
        Class::Space => {
            for c in ['\t', '\n', '\u{0B}', '\u{0C}', '\r', ' ', '\u{1680}', '\u{2028}', '\u{2029}', '\u{205F}', '\u{3000}'] {
                push_char(c, out);
            }
            push_range(0x2000, 0x2006, out);
            push_range(0x2008, 0x200A, out);
        }
        Class::Word => {
            out.push('_');
            alnum(out);
        }
    }
}

/// A character set as a `regex` class that never contains the newline: a line never does, so the NFA never matches
/// one, and the prefilter's matches then never span two lines (which `Ere::is_match` relies on).
fn class_to_regex(set: &CharSet, out: &mut String) {
    match set {
        CharSet::Any => out.push_str("[^\\n]"),
        CharSet::Chars(chars) => {
            out.push_str("[[");
            for &c in chars {
                push_char(c, out);
            }
            out.push_str("]&&[^\\n]]");
        }
        CharSet::Bracket { negated, chars, ranges, classes } => {
            let mut items = String::new();
            for &c in chars {
                push_char(c, &mut items);
            }
            for &(lo, hi) in ranges {
                push_range(lo as u32, hi as u32, &mut items);
            }
            for &class in classes {
                class_items(class, &mut items);
            }
            if *negated {
                out.push_str("[^");
                out.push_str(&items);
                out.push_str("\\n]");
            } else {
                out.push_str("[[");
                out.push_str(&items);
                out.push_str("]&&[^\\n]]");
            }
        }
    }
}

// ---- character semantics of glibc ----------------------------------------------------------

const ALNUM_DATA: &str = include_str!("../data/glibc-alnum.ranges");

fn alnum_ranges() -> &'static [(u32, u32)] {
    static RANGES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    RANGES.get_or_init(|| {
        ALNUM_DATA
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| {
                let (a, b) = l.split_once('-').expect("range line");
                (u32::from_str_radix(a, 16).expect("hex"), u32::from_str_radix(b, 16).expect("hex"))
            })
            .collect()
    })
}

/// `[[:alnum:]]` of a glibc UTF-8 locale (table generated from GNU grep).
pub fn is_alnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    let cp = c as u32;
    let ranges = alnum_ranges();
    let i = ranges.partition_point(|&(_, hi)| hi < cp);
    i < ranges.len() && ranges[i].0 <= cp
}

/// `[[:space:]]` of a glibc UTF-8 locale.
pub fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{1680}' | '\u{2000}'..='\u{2006}' | '\u{2008}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{205F}' | '\u{3000}'
    )
}

/// The word characters of `\b`, `\<`, `\>` and `\w`: alnum and the underscore.
pub fn is_word(c: char) -> bool {
    c == '_' || is_alnum(c)
}

fn single(mut it: impl Iterator<Item = char>, c: char) -> char {
    match (it.next(), it.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

fn to_upper(c: char) -> char {
    single(c.to_uppercase(), c)
}

fn to_lower(c: char) -> char {
    single(c.to_lowercase(), c)
}

/// Lower-case letters whose upper case maps back to a different lower case letter; GNU grep adds
/// them to the counterparts of that upper case letter (`case_folded_counterparts` in gnulib).
const LONESOME_LOWER: [char; 19] = [
    '\u{00B5}', '\u{0131}', '\u{017F}', '\u{01C5}', '\u{01C8}', '\u{01CB}', '\u{01F2}', '\u{0345}', '\u{03C2}', '\u{03D0}', '\u{03D1}', '\u{03D5}',
    '\u{03D6}', '\u{03F0}', '\u{03F1}', '\u{03F2}', '\u{03F5}', '\u{1E9B}', '\u{1FBE}',
];

/// The characters a pattern character `c` matches under `grep -i` (including `c`).
pub fn case_counterparts(c: char) -> Vec<char> {
    let mut out = vec![c];
    let uc = to_upper(c);
    let lc = to_lower(uc);
    if uc != c {
        out.push(uc);
    }
    if lc != uc && lc != c && to_upper(lc) == uc {
        out.push(lc);
    }
    for li in LONESOME_LOWER {
        if li != lc && li != uc && li != c && to_upper(li) == uc {
            out.push(li);
        }
    }
    out
}

// ---- program --------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assertion {
    LineStart,
    LineEnd,
    WordBoundary,
    NotWordBoundary,
    WordStart,
    WordEnd,
}

impl Assertion {
    fn holds(self, pos: usize, chars: &[char]) -> bool {
        let before = pos > 0 && is_word(chars[pos - 1]);
        let after = pos < chars.len() && is_word(chars[pos]);
        match self {
            Assertion::LineStart => pos == 0,
            Assertion::LineEnd => pos == chars.len(),
            Assertion::WordBoundary => before != after,
            Assertion::NotWordBoundary => before == after,
            Assertion::WordStart => !before && after,
            Assertion::WordEnd => before && !after,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Alnum,
    Digit,
    Space,
    Word,
}

impl Class {
    fn contains(self, c: char) -> bool {
        match self {
            Class::Alnum => is_alnum(c),
            Class::Digit => c.is_ascii_digit(),
            Class::Space => is_space(c),
            Class::Word => is_word(c),
        }
    }
}

#[derive(Debug, Clone)]
enum CharSet {
    /// `.`: any character (a line never contains the newline).
    Any,
    /// Sorted, without duplicates.
    Chars(Vec<char>),
    Bracket { negated: bool, chars: Vec<char>, ranges: Vec<(char, char)>, classes: Vec<Class> },
}

impl CharSet {
    fn matches(&self, c: char) -> bool {
        match self {
            CharSet::Any => true,
            CharSet::Chars(v) => v.binary_search(&c).is_ok(),
            CharSet::Bracket { negated, chars, ranges, classes } => {
                let hit = chars.binary_search(&c).is_ok() || ranges.iter().any(|&(a, b)| a <= c && c <= b) || classes.iter().any(|k| k.contains(c));
                hit != *negated
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Inst {
    Set(usize),
    Split(usize, usize),
    Jmp(usize),
    Assert(Assertion),
    Match,
}

#[derive(Debug)]
enum Node {
    Empty,
    Set(CharSet),
    Assert(Assertion),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat(Box<Node>, u32, Option<u32>),
}

// ---- parser ---------------------------------------------------------------------------------

struct Parser<'a> {
    pattern: &'a str,
    chars: &'a [char],
    pos: usize,
    case: Case,
}

/// Characters that stand for themselves after a backslash.
const LITERAL_ESCAPES: &str = "^.[]$()|*+?{}\\";
const MAX_REPEAT: u32 = 255;

impl Parser<'_> {
    fn error(&self, message: &'static str) -> EreError {
        EreError { pattern: self.pattern.to_string(), position: self.pos, message }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Node, EreError> {
        let mut alts = vec![self.parse_cat(depth)?];
        while self.peek() == Some('|') {
            self.pos += 1;
            alts.push(self.parse_cat(depth)?);
        }
        Ok(if alts.len() == 1 { alts.pop().unwrap() } else { Node::Alt(alts) })
    }

    fn parse_cat(&mut self, depth: usize) -> Result<Node, EreError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' {
                break;
            }
            if c == ')' {
                if depth == 0 {
                    return Err(self.error("unmatched )"));
                }
                break;
            }
            let mut atom = self.parse_atom(depth)?;
            loop {
                let (min, max) = match self.peek() {
                    Some('*') => (0, None),
                    Some('+') => (1, None),
                    Some('?') => (0, Some(1)),
                    Some('{') => {
                        // Leaves `pos` on `}`, which the common step below skips.
                        self.pos += 1;
                        self.parse_interval()?
                    }
                    _ => break,
                };
                if matches!(atom, Node::Assert(_)) {
                    return Err(self.error("repetition of an anchor"));
                }
                self.pos += 1;
                atom = Node::Repeat(Box::new(atom), min, max);
            }
            items.push(atom);
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap(),
            _ => Node::Cat(items),
        })
    }

    /// After `{`: `m}`, `m,}` or `m,n}`; leaves `pos` on the closing brace.
    fn parse_interval(&mut self) -> Result<(u32, Option<u32>), EreError> {
        let number = |p: &mut Parser| -> Option<u32> {
            let start = p.pos;
            while p.peek().is_some_and(|c| c.is_ascii_digit()) {
                p.pos += 1;
            }
            if p.pos == start {
                return None;
            }
            p.chars[start..p.pos].iter().collect::<String>().parse().ok()
        };
        let min = number(self).ok_or_else(|| self.error("{ that is not an interval"))?;
        let max = if self.peek() == Some(',') {
            self.pos += 1;
            number(self)
        } else {
            Some(min)
        };
        if self.peek() != Some('}') {
            return Err(self.error("{ that is not an interval"));
        }
        if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT || m < min) {
            return Err(self.error("invalid interval bounds"));
        }
        Ok((min, max))
    }

    fn literal(&self, c: char) -> Node {
        let mut chars = match self.case {
            Case::Sensitive => vec![c],
            Case::Insensitive => case_counterparts(c),
        };
        chars.sort_unstable();
        chars.dedup();
        Node::Set(CharSet::Chars(chars))
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Node, EreError> {
        let c = self.peek().expect("caller checked");
        match c {
            '(' => {
                self.pos += 1;
                if self.peek() == Some(')') {
                    self.pos += 1;
                    return Ok(Node::Empty);
                }
                let inner = self.parse_alt(depth + 1)?;
                if self.peek() != Some(')') {
                    return Err(self.error("unmatched ("));
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_bracket(),
            '.' => {
                self.pos += 1;
                Ok(Node::Set(CharSet::Any))
            }
            '^' => {
                self.pos += 1;
                Ok(Node::Assert(Assertion::LineStart))
            }
            '$' => {
                self.pos += 1;
                Ok(Node::Assert(Assertion::LineEnd))
            }
            '*' | '+' | '?' | '{' => Err(self.error("repetition operator without an operand")),
            '\\' => {
                self.pos += 1;
                let e = self.peek().ok_or_else(|| self.error("trailing backslash"))?;
                self.pos += 1;
                let class = |negated, class| Node::Set(CharSet::Bracket { negated, chars: Vec::new(), ranges: Vec::new(), classes: vec![class] });
                Ok(match e {
                    'b' => Node::Assert(Assertion::WordBoundary),
                    'B' => Node::Assert(Assertion::NotWordBoundary),
                    '<' => Node::Assert(Assertion::WordStart),
                    '>' => Node::Assert(Assertion::WordEnd),
                    'w' => class(false, Class::Word),
                    'W' => class(true, Class::Word),
                    's' => class(false, Class::Space),
                    'S' => class(true, Class::Space),
                    _ if LITERAL_ESCAPES.contains(e) => self.literal(e),
                    _ => {
                        self.pos -= 1;
                        return Err(self.error("unsupported escape"));
                    }
                })
            }
            _ => {
                self.pos += 1;
                Ok(self.literal(c))
            }
        }
    }

    fn parse_bracket(&mut self) -> Result<Node, EreError> {
        self.pos += 1; // '['
        let negated = self.peek() == Some('^');
        if negated {
            self.pos += 1;
        }
        let mut chars = Vec::new();
        let mut ranges = Vec::new();
        let mut classes = Vec::new();
        let mut first = true;
        loop {
            let c = self.peek().ok_or_else(|| self.error("unterminated bracket expression"))?;
            self.pos += 1;
            if c == ']' && !first {
                break;
            }
            first = false;
            if c == '[' && matches!(self.peek(), Some(':' | '=' | '.')) {
                let kind = self.peek().unwrap();
                if kind != ':' {
                    return Err(self.error("equivalence classes and collating symbols are not supported"));
                }
                let start = self.pos + 1;
                let end = (start..self.chars.len().saturating_sub(1))
                    .find(|&i| self.chars[i] == ':' && self.chars[i + 1] == ']')
                    .ok_or_else(|| self.error("unterminated character class"))?;
                let name: String = self.chars[start..end].iter().collect();
                classes.push(match name.as_str() {
                    "alnum" => Class::Alnum,
                    "digit" => Class::Digit,
                    "space" => Class::Space,
                    _ => return Err(self.error("unsupported character class")),
                });
                self.pos = end + 2;
                continue;
            }
            // A range `c-d`, unless the `-` is the last character before `]`.
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&d| d != ']') {
                let hi = self.chars[self.pos + 1];
                if hi == '[' && matches!(self.chars.get(self.pos + 2), Some(':' | '=' | '.')) {
                    return Err(self.error("a class cannot end a range"));
                }
                if hi < c {
                    return Err(self.error("invalid range end"));
                }
                self.pos += 2;
                if self.case == Case::Insensitive {
                    if (hi as u32) - (c as u32) > 0x3000 {
                        return Err(self.error("range too large for case folding"));
                    }
                    for x in (c as u32)..=(hi as u32) {
                        if let Some(x) = char::from_u32(x) {
                            chars.extend(case_counterparts(x));
                        }
                    }
                }
                ranges.push((c, hi));
                continue;
            }
            match self.case {
                Case::Sensitive => chars.push(c),
                Case::Insensitive => chars.extend(case_counterparts(c)),
            }
        }
        chars.sort_unstable();
        chars.dedup();
        Ok(Node::Set(CharSet::Bracket { negated, chars, ranges, classes }))
    }
}

// ---- compiler -------------------------------------------------------------------------------

const MAX_PROGRAM: usize = 20_000;

struct Compiler {
    sets: Vec<CharSet>,
    prog: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, &'static str> {
        if self.prog.len() >= MAX_PROGRAM {
            return Err("expression too large");
        }
        self.prog.push(inst);
        Ok(self.prog.len() - 1)
    }

    fn compile(&mut self, node: &Node) -> Result<(), &'static str> {
        match node {
            Node::Empty => {}
            Node::Set(s) => {
                self.sets.push(s.clone());
                let index = self.sets.len() - 1;
                self.emit(Inst::Set(index))?;
            }
            Node::Assert(a) => {
                self.emit(Inst::Assert(*a))?;
            }
            Node::Cat(items) => {
                for item in items {
                    self.compile(item)?;
                }
            }
            Node::Alt(alts) => {
                let mut jumps = Vec::new();
                for (i, alt) in alts.iter().enumerate() {
                    if i + 1 < alts.len() {
                        let split = self.emit(Inst::Split(0, 0))?;
                        self.compile(alt)?;
                        jumps.push(self.emit(Inst::Jmp(0))?);
                        let next = self.prog.len();
                        self.prog[split] = Inst::Split(split + 1, next);
                    } else {
                        self.compile(alt)?;
                    }
                }
                let end = self.prog.len();
                for j in jumps {
                    self.prog[j] = Inst::Jmp(end);
                }
            }
            Node::Repeat(body, min, max) => {
                for _ in 0..*min {
                    self.compile(body)?;
                }
                match max {
                    None => {
                        let split = self.emit(Inst::Split(0, 0))?;
                        self.compile(body)?;
                        self.emit(Inst::Jmp(split))?;
                        let end = self.prog.len();
                        self.prog[split] = Inst::Split(split + 1, end);
                    }
                    Some(max) => {
                        let mut splits = Vec::new();
                        for _ in *min..*max {
                            splits.push(self.emit(Inst::Split(0, 0))?);
                            self.compile(body)?;
                        }
                        let end = self.prog.len();
                        for s in splits {
                            self.prog[s] = Inst::Split(s + 1, end);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ---- thread set -----------------------------------------------------------------------------

struct ThreadSet {
    dense: Vec<usize>,
    seen: Vec<bool>,
}

impl ThreadSet {
    fn new(n: usize) -> ThreadSet {
        ThreadSet { dense: Vec::with_capacity(n), seen: vec![false; n] }
    }

    fn insert(&mut self, pc: usize) -> bool {
        if self.seen[pc] {
            return false;
        }
        self.seen[pc] = true;
        self.dense.push(pc);
        true
    }

    fn len(&self) -> usize {
        self.dense.len()
    }

    fn get(&self, i: usize) -> usize {
        self.dense[i]
    }

    fn clear(&mut self) {
        for &pc in &self.dense {
            self.seen[pc] = false;
        }
        self.dense.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, t: &str) -> bool {
        Ere::new(p, Case::Sensitive).unwrap().is_match(t)
    }

    fn mi(p: &str, t: &str) -> bool {
        Ere::new(p, Case::Insensitive).unwrap().is_match(t)
    }

    #[test]
    fn basics() {
        assert!(m("abc", "xxabcxx"));
        assert!(!m("abc", "ab c"));
        assert!(m("^a|b$", "ab"));
        assert!(m("(^|;)[[:space:]]*exit($|;)", "ls; exit"));
        assert!(!m("(^|;)[[:space:]]*exit($|;)", "echo exit"));
        assert!(m("a{2,3}b", "aab"));
        assert!(!m("xa{2,3}b", "xab"));
        assert!(m("[a-z0-9+/=._~-]{12,}", "abcdefghijkl"));
        assert!(!m("[a-z0-9+/=._~-]{12,}", "abcdefghijk"));
        assert!(m(r":\(\)\{.*\};:", ":(){ :|:& };:"));
        assert!(m(r"[^][:space:]$()<*.'[]", "x"));
        assert!(!m(r"=[^][:space:]$()<*.'[]", "=]"));
        assert!(m(r"[\x]", "\\"));
        assert!(m("(a*)*b", "aaab"));
        assert!(m("()x", "x"));
    }

    #[test]
    fn lines_and_anchors() {
        assert!(m("^exit$", "ls\nexit\n"));
        assert!(!m("^$", ""));
        assert!(m("^$", "a\n\nb"));
        assert!(!m("^$", "a\n"));
    }

    #[test]
    fn glibc_classes_and_case() {
        assert!(!m("a[[:space:]]b", "a\u{a0}b"));
        assert!(m("a[[:space:]]b", "a\u{2003}b"));
        assert!(m("^[[:alnum:]]$", "ą"));
        assert!(m(r"shutdown\b", "shutdown\u{301}"));
        assert!(!m(r"shutdown\b", "shutdownę"));
        assert!(mi("^i$", "\u{131}"));
        assert!(mi("^s$", "\u{17f}"));
        assert!(!mi("^k$", "\u{212a}"));
        assert!(mi("usuń", "USUŃ"));
        assert!(!mi("^[^q]$", "Q"));
        assert!(!m("^[a-z]$", "ą"));
    }

    #[test]
    fn rejects_unsupported() {
        for p in [r"(a)\1", "[[=a=]]", "[[.a.]]", "[[:upper:]]", "a{", "*a", r"\d", "(a", "a)", "[a", "^*", "a{3,2}"] {
            assert!(Ere::new(p, Case::Sensitive).is_err(), "{p}");
        }
    }
}
