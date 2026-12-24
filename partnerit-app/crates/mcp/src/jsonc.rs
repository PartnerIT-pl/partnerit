//! JSON with comments, as several agent CLIs read their configuration. Here and not in `partnerit-agents`, because the reader of Antigravity
//! CLI's places ([`crate::antigravity::discover`]) needs it too.

/// JSON with comments (`//`, `/* */`) and trailing commas, made plain JSON.
pub fn strip_jsonc(text: &str) -> String {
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
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                i += 2;
                while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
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
    out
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
}
