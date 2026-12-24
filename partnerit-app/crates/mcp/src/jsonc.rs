//! JSON with comments, as several agent CLIs read their configuration. Here and not in `partnerit-agents`, because the reader of Antigravity
//! CLI's places ([`crate::antigravity::discover`]) needs it too.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// JSON with comments (`//`, `/* */`) and trailing commas, made plain JSON. A line comment ends at a carriage return too: the readers of
/// Copilot CLI (the Rust crate `jsonc-parser`, 0.34) and OpenCode (the package `jsonc-parser`, 3.3) end a line there.
pub fn strip_jsonc(text: &str) -> String {
    strip(text).0
}

/// A file of a project that a CLI reads itself, when every reader reads the same in it. `None` for what is not JSON, and for what a
/// CLI may read differently from this program: an object with one key twice, a comment without an end, or a line comment with a line end that
/// only some readers know. The caller treats such a file like one that it could not read.
pub fn parse_exact(text: &str) -> Option<Value> {
    let (plain, exact) = strip(text.trim_start_matches('\u{feff}'));
    exact.then(|| serde_json::from_str::<Exact>(&plain).ok()).flatten().map(|v| v.0)
}

/// A JSON value without a key twice in one object (`serde_json` keeps the last one without a word).
struct Exact(Value);

impl<'de> Deserialize<'de> for Exact {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Exact, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Exact;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Exact, E> {
                Ok(Exact(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Exact, E> {
                Ok(Exact(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Exact, E> {
                Ok(Exact(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Exact, E> {
                Ok(Exact(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Exact, E> {
                Ok(Exact(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Exact, E> {
                Ok(Exact(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Exact, A::Error> {
                let mut out = Vec::new();
                while let Some(Exact(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(Exact(out.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Exact, A::Error> {
                let mut out = Map::new();
                while let Some((k, Exact(v))) = a.next_entry::<String, Exact>()? {
                    if out.insert(k, v).is_some() {
                        return Err(A::Error::custom("a key stands twice in one object"));
                    }
                }
                Ok(Exact(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}

/// The plain JSON, and whether every reader takes the comments for the same.
fn strip(text: &str) -> (String, bool) {
    let mut exact = true;
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    // Where the last comma stands in `out`, while nothing but white space follows it.
    let mut comma: Option<usize> = None;
    while i < c.len() {
        match c[i] {
            '"' => {
                comma = None;
                out.push('"');
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' && i + 1 < c.len() {
                        out.push(c[i]);
                        i += 1;
                    }
                    out.push(c[i]);
                    i += 1;
                }
                out.push('"');
                i += 1;
            }
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && !matches!(c[i], '\n' | '\r') {
                    exact &= !matches!(c[i], '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}');
                    i += 1;
                }
                exact &= c.get(i) != Some(&'\r') || c.get(i + 1) == Some(&'\n');
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                i += 2;
                while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                exact &= i < c.len();
                i += 2;
            }
            x => {
                // A comma before a closing bracket goes, also with a comment between the two.
                if let Some(at) = comma.filter(|_| matches!(x, '}' | ']')) {
                    out.remove(at);
                }
                if !x.is_whitespace() {
                    comma = (x == ',').then_some(out.len());
                }
                out.push(x);
                i += 1;
            }
        }
    }
    (out, exact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_trailing_commas_go_and_strings_stay() {
        let v: serde_json::Value = serde_json::from_str(&strip_jsonc("// a\n{\"u\": \"http://x, }\\\" // no\", /* b, */ \"l\": [1, 2, ],\n}")).unwrap();
        assert_eq!(v, serde_json::json!({"u": "http://x, }\" // no", "l": [1, 2]}));
        for text in ["[1, 2, // two\n]", "[1, 2, /* two */ /* , */ ]", "[1, 2 /* , */,\n]"] {
            assert_eq!(serde_json::from_str::<serde_json::Value>(&strip_jsonc(text)).unwrap(), serde_json::json!([1, 2]), "{text}");
        }
        assert_eq!(strip_jsonc("[1,,]"), "[1,]", "one comma, and only at the end");
    }
    #[test]
    fn a_comment_ends_where_the_readers_of_the_clis_end_it() {
        let v: Value = serde_json::from_str(&strip_jsonc("{// a\r\"hooks\": {\"x\": 1}\n}")).unwrap();
        assert_eq!(v, serde_json::json!({"hooks": {"x": 1}}));
    }

    #[test]
    fn what_readers_may_read_differently_is_not_read() {
        let ok = "\u{feff}{// a\r\n\"a\": [1, -2, 0.5, true, null, \"\u{2028}\"], /* b\r */ \"b\": {\"a\": {}},\r}";
        assert_eq!(parse_exact(ok), Some(serde_json::json!({"a": [1, -2, 0.5, true, null, "\u{2028}"], "b": {"a": {}}})));
        for text in [
            "{\"a\": 1, \"a\": 2}",
            "[{\"b\": {\"a\": 1, \"\\u0061\": 1}}]",
            "{} /* no end",
            "{// a\r\"b\": 1\n}",
            "{// a\u{2028}\"b\": 1\n}",
            "{",
            "",
        ] {
            assert_eq!(parse_exact(text), None, "{text:?}");
        }
    }
}
