//! The filter expressions of the catalog: most rules carry one that looks at a match and says whether to discard it
//! (placeholders, example values, too little entropy, an identifier made of words).
//!
//! `tools/kingfisher_catalog.py` stores Kingfisher's syntax tree as nested arrays; [`Loader::expression`] reads them and
//! prepares the constant pattern and word lists, which many rules share, so that each is compiled once, on first use.
//! The meaning of the operations follows `betterleaks_filter.rs` of Kingfisher (Apache-2.0), reduced to what the catalog
//! uses. An expression that uses anything else, or that fails on a value, is an [`Unknown`]: the caller keeps the finding.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde_json::Value as Json;

/// Why an expression has no answer. Never holds a value of the scanned text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unknown(pub &'static str);

type Result<T> = std::result::Result<T, Unknown>;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value<'a> {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(Cow<'a, str>),
    List(Vec<Value<'a>>),
}

impl<'a> Value<'a> {
    fn truth(&self) -> bool {
        match self {
            Value::Nil => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0,
            Value::Text(s) => !s.is_empty(),
            Value::List(v) => !v.is_empty(),
        }
    }

    fn text(&self) -> Result<&str> {
        match self {
            Value::Text(s) => Ok(s),
            _ => Err(Unknown("not a text")),
        }
    }

    fn number(&self) -> Result<f64> {
        match self {
            Value::Int(i) => Ok(*i as f64),
            Value::Float(f) => Ok(*f),
            _ => Err(Unknown("not a number")),
        }
    }

    fn integer(&self) -> Result<i64> {
        match self {
            Value::Int(i) => Ok(*i),
            _ => Err(Unknown("not an integer")),
        }
    }

    fn equals(&self, other: &Value<'_>) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Float(b)) | (Value::Float(b), Value::Int(a)) => *a as f64 == *b,
            (Value::Text(a), Value::Text(b)) => a == b,
            (Value::List(a), Value::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.equals(y)),
            (Value::Nil, Value::Nil) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a == b,
            _ => false,
        }
    }
}

/// The match a filter looks at. Positions are byte offsets in `fragment`.
pub(super) struct Subject<'a> {
    pub secret: &'a str,
    pub whole: &'a str,
    pub fragment: &'a str,
    pub start: usize,
    pub end: usize,
    pub line_start: usize,
    pub line_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Field {
    Secret,
    Match,
    Line,
    Fragment,
    Start,
    End,
    LineStart,
    LineEnd,
    /// `attributes.path`: always empty, a text has no path.
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Operator {
    Or,
    And,
    Equal,
    Different,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Plus,
    Minus,
    Remainder,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Function {
    Entropy,
    TokenRatio,
    Lower,
    Len,
    Max,
    Min,
    Split,
    Join,
    Replace,
    Repeat,
    FromBase64,
    StartsWith,
}

/// Expressions of `matchesAny`: true when one of them matches. Compiled together on first use.
#[derive(Debug)]
pub(super) struct Patterns {
    sources: Vec<String>,
    set: OnceLock<Option<RegexSet>>,
}

/// Words of `containsAny`, compared without case.
#[derive(Debug)]
pub(super) struct Words {
    sources: Vec<String>,
    automaton: OnceLock<Option<AhoCorasick>>,
}

/// One expression of `matches` or `findMatch`.
#[derive(Debug)]
pub(super) struct Pattern {
    source: String,
    regex: OnceLock<Option<Regex>>,
}

const SIZE_LIMIT: usize = 16 << 20;

impl Patterns {
    pub(super) fn get(&self) -> Option<&RegexSet> {
        self.set.get_or_init(|| RegexSetBuilder::new(self.sources.iter().map(|s| from_go(s))).size_limit(SIZE_LIMIT).build().ok()).as_ref()
    }
}

impl Words {
    pub(super) fn get(&self) -> Option<&AhoCorasick> {
        self.automaton.get_or_init(|| AhoCorasick::new(self.sources.iter().map(|s| s.to_lowercase())).ok()).as_ref()
    }
}

impl Pattern {
    pub(super) fn get(&self) -> Option<&Regex> {
        self.regex.get_or_init(|| RegexBuilder::new(&from_go(&self.source)).size_limit(SIZE_LIMIT).build().ok()).as_ref()
    }
}

#[derive(Debug)]
pub(super) enum Expression {
    Constant(Value<'static>),
    Field(Field),
    Variable(String),
    /// `list[index]`; nothing when the index is outside.
    Item(Box<Expression>, Box<Expression>),
    Slice(Box<Expression>, Box<Expression>, Box<Expression>),
    Not(Box<Expression>),
    Binary(Operator, Box<Expression>, Box<Expression>),
    If(Box<Expression>, Box<Expression>, Box<Expression>),
    Let(String, Box<Expression>, Box<Expression>),
    Call(Function, Vec<Expression>),
    MatchesAny(Box<Expression>, Arc<Patterns>),
    ContainsAny(Box<Expression>, Arc<Words>),
    Matches(Box<Expression>, Arc<Pattern>),
    FindMatch(Box<Expression>, Arc<Pattern>),
    /// Something this reader does not know. Only an excluded rule may hold one (`tests::every_running_filter_is_known`).
    #[cfg_attr(not(test), allow(dead_code))]
    Unsupported(String),
}

/// Reads filters; shares equal lists between them.
#[derive(Default)]
pub(super) struct Loader {
    pub patterns: HashMap<Vec<String>, Arc<Patterns>>,
    pub words: HashMap<Vec<String>, Arc<Words>>,
    pub single: HashMap<String, Arc<Pattern>>,
}

impl Loader {
    pub(super) fn expression(&mut self, j: &Json) -> Expression {
        self.read(j).unwrap_or_else(|| {
            let what = j.get(0).and_then(Json::as_str).unwrap_or("?");
            Expression::Unsupported(format!("{what} {}", j.get(1).and_then(Json::as_str).unwrap_or("")))
        })
    }

    fn boxed(&mut self, j: &Json) -> Option<Box<Expression>> {
        Some(Box::new(self.expression(j)))
    }

    /// The strings of a `["list", …]` of constants.
    fn strings(j: &Json) -> Option<Vec<String>> {
        let (head, items) = j.as_array()?.split_first()?;
        (head == "list").then(|| items.iter().map(|i| i.as_str().map(str::to_string)).collect())?
    }

    fn pattern(&mut self, j: &Json) -> Option<Arc<Pattern>> {
        let source = j.as_str()?.to_string();
        Some(self.single.entry(source.clone()).or_insert_with(|| Arc::new(Pattern { source, regex: OnceLock::new() })).clone())
    }

    fn read(&mut self, j: &Json) -> Option<Expression> {
        let a = match j {
            Json::Null => return Some(Expression::Constant(Value::Nil)),
            Json::Bool(b) => return Some(Expression::Constant(Value::Bool(*b))),
            Json::String(s) => return Some(Expression::Constant(Value::Text(Cow::Owned(s.clone())))),
            Json::Number(n) => {
                return Some(Expression::Constant(match n.as_i64() {
                    Some(i) => Value::Int(i),
                    None => Value::Float(n.as_f64()?),
                }))
            }
            Json::Array(a) => a,
            Json::Object(_) => return None,
        };
        let name = |i: usize| a.get(i).and_then(Json::as_str);
        Some(match (name(0)?, a.len()) {
            ("var", 2) => Expression::Variable(name(1)?.to_string()),
            ("get", 3) => {
                let of = |v: &str| a[1].as_array().is_some_and(|n| n.len() == 2 && n[0] == "var" && n[1] == v);
                match (of("finding"), of("attributes"), name(2)) {
                    (true, _, Some(field)) => Expression::Field(match field {
                        "secret" => Field::Secret,
                        "match" => Field::Match,
                        "line" => Field::Line,
                        "fragment_raw" => Field::Fragment,
                        "match_start_idx" => Field::Start,
                        "match_end_idx" => Field::End,
                        "match_line_start_idx" => Field::LineStart,
                        "match_line_end_idx" => Field::LineEnd,
                        _ => return None,
                    }),
                    (_, true, Some("path")) => Expression::Field(Field::Path),
                    (false, false, None) => Expression::Item(self.boxed(&a[1])?, self.boxed(&a[2])?),
                    _ => return None,
                }
            }
            ("slice", 4) => Expression::Slice(self.boxed(&a[1])?, self.boxed(&a[2])?, self.boxed(&a[3])?),
            ("op1", 3) if matches!(name(1), Some("!" | "not")) => Expression::Not(self.boxed(&a[2])?),
            ("op2", 4) if name(1) == Some("matches") => Expression::Matches(self.boxed(&a[2])?, self.pattern(&a[3])?),
            ("op2", 4) => {
                let op = match name(1)? {
                    "||" | "or" => Operator::Or,
                    "&&" | "and" => Operator::And,
                    "==" => Operator::Equal,
                    "!=" => Operator::Different,
                    "<" => Operator::Less,
                    "<=" => Operator::LessOrEqual,
                    ">" => Operator::Greater,
                    ">=" => Operator::GreaterOrEqual,
                    "+" => Operator::Plus,
                    "-" => Operator::Minus,
                    "%" => Operator::Remainder,
                    "contains" => Operator::Contains,
                    "startsWith" => Operator::StartsWith,
                    "endsWith" => Operator::EndsWith,
                    _ => return None,
                };
                Expression::Binary(op, self.boxed(&a[2])?, self.boxed(&a[3])?)
            }
            ("if", 4) => Expression::If(self.boxed(&a[1])?, self.boxed(&a[2])?, self.boxed(&a[3])?),
            ("let", 4) => Expression::Let(name(1)?.to_string(), self.boxed(&a[2])?, self.boxed(&a[3])?),
            ("call", 4) if name(1) == Some("matchesAny") => {
                let sources = Self::strings(&a[3])?;
                let set = self.patterns.entry(sources.clone()).or_insert_with(|| Arc::new(Patterns { sources, set: OnceLock::new() })).clone();
                Expression::MatchesAny(self.boxed(&a[2])?, set)
            }
            ("call", 4) if name(1) == Some("containsAny") => {
                let sources = Self::strings(&a[3])?;
                let set = self.words.entry(sources.clone()).or_insert_with(|| Arc::new(Words { sources, automaton: OnceLock::new() })).clone();
                Expression::ContainsAny(self.boxed(&a[2])?, set)
            }
            ("call", 4) if name(1) == Some("findMatch") => Expression::FindMatch(self.boxed(&a[2])?, self.pattern(&a[3])?),
            ("call", n) => {
                let (function, arity) = match name(1)? {
                    "entropy" => (Function::Entropy, 1),
                    "tokenRatio" => (Function::TokenRatio, 1),
                    "lower" => (Function::Lower, 1),
                    "len" => (Function::Len, 1),
                    "max" => (Function::Max, 2),
                    "min" => (Function::Min, 2),
                    "split" => (Function::Split, 2),
                    "join" => (Function::Join, 2),
                    "replace" => (Function::Replace, 3),
                    "repeat" => (Function::Repeat, 2),
                    "fromBase64" => (Function::FromBase64, 1),
                    "startsWith" => (Function::StartsWith, 2),
                    _ => return None,
                };
                if n != arity + 2 {
                    return None;
                }
                Expression::Call(function, a[2..].iter().map(|x| self.expression(x)).collect())
            }
            _ => return None,
        })
    }
}

impl Expression {
    /// Whether the filter discards the match.
    pub(super) fn discards(&self, subject: &Subject<'_>) -> Result<bool> {
        Ok(self.value(subject, &mut Vec::new())?.truth())
    }

    /// The parts this reader did not know, here or below.
    #[cfg(test)]
    pub(super) fn unsupported(&self, out: &mut Vec<String>) {
        use Expression::*;
        match self {
            Unsupported(what) => out.push(what.clone()),
            Constant(_) | Field(_) | Variable(_) => {}
            Not(a) | MatchesAny(a, _) | ContainsAny(a, _) | Matches(a, _) | FindMatch(a, _) => a.unsupported(out),
            Item(a, b) | Binary(_, a, b) | Let(_, a, b) => [a, b].iter().for_each(|x| x.unsupported(out)),
            Slice(a, b, c) | If(a, b, c) => [a, b, c].iter().for_each(|x| x.unsupported(out)),
            Call(_, v) => v.iter().for_each(|x| x.unsupported(out)),
        }
    }

    fn value<'a>(&'a self, s: &Subject<'a>, vars: &mut Vec<(&'a str, Value<'a>)>) -> Result<Value<'a>> {
        let text = |t: &'a str| Value::Text(Cow::Borrowed(t));
        Ok(match self {
            Expression::Constant(v) => v.clone(),
            Expression::Field(f) => match f {
                Field::Secret => text(s.secret),
                Field::Match => text(s.whole),
                Field::Line => text(&s.fragment[s.line_start..s.line_end]),
                Field::Fragment => text(s.fragment),
                Field::Start => Value::Int(s.start as i64),
                Field::End => Value::Int(s.end as i64),
                Field::LineStart => Value::Int(s.line_start as i64),
                Field::LineEnd => Value::Int(s.line_end as i64),
                Field::Path => text(""),
            },
            Expression::Variable(name) => {
                vars.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.clone()).ok_or(Unknown("a variable without a value"))?
            }
            Expression::Item(list, index) => {
                let Value::List(items) = list.value(s, vars)? else { return Err(Unknown("not a list")) };
                let i = index.value(s, vars)?.integer()?;
                usize::try_from(i).ok().and_then(|i| items.get(i).cloned()).unwrap_or(Value::Nil)
            }
            Expression::Slice(of, from, to) => {
                let of = of.value(s, vars)?;
                let (from, to) = (from.value(s, vars)?.integer()?, to.value(s, vars)?.integer()?);
                // Byte offsets moved to the next character boundary. (The original counts characters here although the
                // positions it is given are bytes, which shifts the window in a text that is not ASCII.)
                let at = |t: &str, i: i64| {
                    let mut i = usize::try_from(i).unwrap_or(0).min(t.len());
                    while !t.is_char_boundary(i) {
                        i += 1;
                    }
                    i
                };
                match of {
                    Value::Text(Cow::Borrowed(t)) => text(&t[at(t, from)..at(t, to).max(at(t, from))]),
                    Value::Text(Cow::Owned(t)) => Value::Text(Cow::Owned(t[at(&t, from)..at(&t, to).max(at(&t, from))].to_string())),
                    _ => return Err(Unknown("a slice of something that is not a text")),
                }
            }
            Expression::Not(e) => Value::Bool(!e.value(s, vars)?.truth()),
            Expression::Binary(op, l, r) => {
                let l = l.value(s, vars)?;
                match op {
                    Operator::Or if l.truth() => return Ok(Value::Bool(true)),
                    Operator::And if !l.truth() => return Ok(Value::Bool(false)),
                    _ => binary(*op, &l, &r.value(s, vars)?)?,
                }
            }
            Expression::If(c, yes, no) => {
                if c.value(s, vars)?.truth() {
                    yes.value(s, vars)?
                } else {
                    no.value(s, vars)?
                }
            }
            Expression::Let(name, v, body) => {
                let v = v.value(s, vars)?;
                vars.push((name, v));
                let r = body.value(s, vars);
                vars.pop();
                r?
            }
            Expression::MatchesAny(input, patterns) => {
                let input = input.value(s, vars)?;
                Value::Bool(patterns.get().ok_or(Unknown("an expression that does not compile"))?.is_match(input.text()?))
            }
            Expression::ContainsAny(input, words) => {
                let input = input.value(s, vars)?.text()?.to_lowercase();
                Value::Bool(words.get().ok_or(Unknown("a word list that does not compile"))?.is_match(&input))
            }
            Expression::Matches(input, pattern) => {
                let input = input.value(s, vars)?;
                Value::Bool(pattern.get().ok_or(Unknown("an expression that does not compile"))?.is_match(input.text()?))
            }
            Expression::FindMatch(input, pattern) => {
                let input = input.value(s, vars)?;
                let re = pattern.get().ok_or(Unknown("an expression that does not compile"))?;
                Value::Text(Cow::Owned(re.find(input.text()?).map_or(String::new(), |m| m.as_str().to_string())))
            }
            Expression::Call(function, arguments) => {
                let a = arguments.iter().map(|x| x.value(s, vars)).collect::<Result<Vec<_>>>()?;
                call(*function, &a)?
            }
            Expression::Unsupported(_) => return Err(Unknown("an operation this crate does not know")),
        })
    }
}

fn binary<'a>(op: Operator, l: &Value<'a>, r: &Value<'a>) -> Result<Value<'a>> {
    use Operator::*;
    let int = |f: fn(i64, i64) -> Option<i64>| match (l, r) {
        (Value::Int(a), Value::Int(b)) => f(*a, *b).map(Value::Int).ok_or(Unknown("arithmetic")),
        _ => Err(Unknown("arithmetic on something that is not an integer")),
    };
    Ok(match op {
        Or | And => Value::Bool(r.truth()),
        Equal => Value::Bool(l.equals(r)),
        Different => Value::Bool(!l.equals(r)),
        Less => Value::Bool(l.number()? < r.number()?),
        LessOrEqual => Value::Bool(l.number()? <= r.number()?),
        Greater => Value::Bool(l.number()? > r.number()?),
        GreaterOrEqual => Value::Bool(l.number()? >= r.number()?),
        Plus => match (l, r) {
            (Value::Text(a), Value::Text(b)) => Value::Text(Cow::Owned(format!("{a}{b}"))),
            _ => int(i64::checked_add)?,
        },
        Minus => int(i64::checked_sub)?,
        Remainder => int(i64::checked_rem)?,
        Contains => Value::Bool(l.text()?.contains(r.text()?)),
        StartsWith => Value::Bool(l.text()?.starts_with(r.text()?)),
        EndsWith => Value::Bool(l.text()?.ends_with(r.text()?)),
    })
}

fn call<'a>(function: Function, a: &[Value<'a>]) -> Result<Value<'a>> {
    let owned = |s: String| Value::Text(Cow::Owned(s));
    Ok(match function {
        Function::Entropy => Value::Float(crate::validate::entropy(a[0].text()?.as_bytes())),
        Function::TokenRatio => Value::Float(super::tokens::ratio(a[0].text()?).ok_or(Unknown("no token vocabulary"))?),
        Function::Lower => owned(a[0].text()?.to_lowercase()),
        Function::Len => Value::Int(match &a[0] {
            Value::Text(t) => t.chars().count(),
            Value::List(v) => v.len(),
            _ => return Err(Unknown("the length of something that has none")),
        } as i64),
        Function::Max | Function::Min => {
            let (x, y) = (a[0].integer()?, a[1].integer()?);
            Value::Int(if function == Function::Max { x.max(y) } else { x.min(y) })
        }
        Function::Split => Value::List(a[0].text()?.split(a[1].text()?).map(|p| owned(p.to_string())).collect()),
        Function::Join => {
            let Value::List(v) = &a[0] else { return Err(Unknown("a join of something that is not a list")) };
            owned(v.iter().map(Value::text).collect::<Result<Vec<_>>>()?.join(a[1].text()?))
        }
        Function::Replace => owned(a[0].text()?.replace(a[1].text()?, a[2].text()?)),
        Function::Repeat => {
            let n = usize::try_from(a[1].integer()?).ok().filter(|n| *n <= 64).ok_or(Unknown("a repetition out of range"))?;
            owned(a[0].text()?.repeat(n))
        }
        // Bytes that are not UTF-8 become replacement characters, so the value is compared and does not match. The
        // original stops with an error there and loses every finding of the text.
        Function::FromBase64 => {
            let bytes = crate::validate::base64url_decode(a[0].text()?.as_bytes()).ok_or(Unknown("not base64"))?;
            owned(String::from_utf8_lossy(&bytes).into_owned())
        }
        Function::StartsWith => Value::Bool(a[0].text()?.starts_with(a[1].text()?)),
    })
}

/// Rewrites an expression from Go's syntax, in which the filters are written: there `\d`, `\w`, `\s` and `\b` are ASCII, and
/// a `{` that does not start a repetition is a character. Follows `normalize_go_regex` of Kingfisher.
fn from_go(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut rest = pattern.chars().peekable();
    let mut consumed = 0;
    let mut in_class = false;
    // Whether the class already has a member: a `]` right after `[` or `[^` is a character.
    let mut member = false;
    while let Some(c) = rest.next() {
        consumed += c.len_utf8();
        match c {
            '\\' => {
                let Some(e) = rest.next() else {
                    out.push('\\');
                    break;
                };
                consumed += e.len_utf8();
                let ascii = match e.to_ascii_lowercase() {
                    'd' => Some("0-9"),
                    'w' => Some("0-9A-Z_a-z"),
                    's' => Some(r"\t\n\f\r "),
                    _ => None,
                };
                match (ascii, e) {
                    (Some(set), _) if e.is_ascii_uppercase() => out.push_str(&format!("[^{set}]")),
                    (Some(set), _) if in_class => out.push_str(set),
                    (Some(set), _) => out.push_str(&format!("[{set}]")),
                    (None, 'b') if !in_class => out.push_str(r"(?-u:\b)"),
                    _ => out.extend(['\\', e]),
                }
                member = true;
            }
            '[' if !in_class => {
                (in_class, member) = (true, false);
                out.push('[');
            }
            '[' => {
                out.push_str(r"\[");
                member = true;
            }
            ']' if in_class && !member => {
                out.push_str(r"\]");
                member = true;
            }
            ']' => {
                in_class = false;
                out.push(']');
            }
            '^' if in_class && !member => out.push('^'),
            '{' if !in_class => {
                let count = pattern[consumed..].split_once('}').map(|(n, _)| n);
                let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
                let repetition = count.is_some_and(|n| match n.split_once(',') {
                    Some((from, to)) => !from.is_empty() && digits(from) && digits(to),
                    None => !n.is_empty() && digits(n),
                });
                if let (true, Some(n)) = (repetition, count) {
                    out.push_str(&format!("{{{n}}}"));
                    for _ in 0..=n.len() {
                        rest.next();
                    }
                    consumed += n.len() + 1;
                } else {
                    out.push_str(r"\{");
                }
            }
            '}' if !in_class => out.push_str(r"\}"),
            _ => {
                out.push(c);
                member = true;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discards(json: &str, secret: &str) -> Result<bool> {
        let e = Loader::default().expression(&serde_json::from_str(json).unwrap());
        // The test's expression lives as long as the process; a catalog's does too.
        let e: &'static Expression = Box::leak(Box::new(e));
        let fragment = format!("zażółć {secret} end");
        let start = fragment.find(secret).unwrap();
        e.discards(&Subject { secret, whole: secret, fragment: &fragment, start, end: start + secret.len(), line_start: 0, line_end: fragment.len() })
    }

    #[test]
    fn operations() {
        let secret = r#"["get",["var","finding"],"secret"]"#;
        assert_eq!(discards(&format!(r#"["call","matchesAny",{secret},["list","^a","b$"]]"#), "xb"), Ok(true));
        assert_eq!(discards(&format!(r#"["call","containsAny",{secret},["list","EXAMPLE"]]"#), "an-Example-1"), Ok(true));
        assert_eq!(discards(&format!(r#"["op2","<",["call","entropy",{secret}],3.5]"#), "aaaaaaab"), Ok(true));
        assert_eq!(discards(&format!(r#"["op2",">=",["call","tokenRatio",{secret}],2.5]"#), "authentication_provider_name"), Ok(true));
        assert_eq!(discards(&format!(r#"["op2",">=",["call","tokenRatio",{secret}],2.5]"#), "q7Zx1Vb9Kp3Rt8Lw2Yd6Jh4"), Ok(false));
        let parts = format!(r#"["let","p",["call","split",{secret},"."],["op2","==",["call","len",["get",["var","p"],1]],3]]"#);
        assert_eq!(discards(&parts, "a.bcd"), Ok(true));
        // Positions are bytes: the window before the match holds the letters in front of it, also when they are not ASCII.
        let window = r#"["op2","contains",["slice",["get",["var","finding"],"fragment_raw"],0,["get",["var","finding"],"match_start_idx"]],"żółć"]"#;
        assert_eq!(discards(window, "xyz"), Ok(true));
        assert_eq!(discards(&format!(r#"["op2","matches",["call","fromBase64",{secret}],"^ab"]"#), "YWJj"), Ok(true));
    }

    #[test]
    fn what_cannot_be_evaluated_is_no_answer() {
        assert!(discards(r#"["call","somethingNew",["get",["var","finding"],"secret"]]"#, "x").is_err());
        assert!(discards(r#"["op2","<","text",3]"#, "x").is_err());
        assert!(discards(r#"["var","nobody"]"#, "x").is_err());
        assert!(discards(r#"["op2","matches",["get",["var","finding"],"secret"],"(?=x)"]"#, "x").is_err());
        assert!(discards(r#"["op2","%",1,0]"#, "x").is_err());
    }

    #[test]
    fn go_expressions() {
        let is = |p: &str, t: &str| Regex::new(&from_go(p)).unwrap().is_match(t);
        assert!(is(r"^\$(?:\d+|{\d+})$", "${12}"));
        assert!(is(r"^\{\{[ \t]*x[ \t]*}}$", "{{ x }}"));
        assert!(is(r"^x{2,3}$", "xxx") && !is(r"^x{2,3}$", "xxxx") && is(r"^x{4,}$", "xxxxx"));
        assert!(is(r"^[\w.-]+$", "a.b-c") && !is(r"^[\w.-]+$", "ż"));
        assert!(is(r"^[]a]$", "]") && is(r"^[^]a]$", "b") && !is(r"^[^]a]$", "]"));
        assert!(!is(r"^\d$", "\u{0663}"));
    }
}
