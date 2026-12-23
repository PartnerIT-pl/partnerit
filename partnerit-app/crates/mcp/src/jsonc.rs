//! JSON with comments, as several agent CLIs read their configuration. Here and not in `partnerit-agents`, because the reader of Antigravity
//! CLI's places ([`crate::antigravity::discover`]) needs it too.

/// JSON with comments (`//`, `/* */`) and trailing commas, made plain JSON.
pub fn strip_jsonc(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '"' => {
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
            ',' => {
                let next = c[i + 1..].iter().position(|x| !x.is_whitespace()).map(|p| c[i + 1 + p]);
                if !matches!(next, Some('}') | Some(']')) {
                    out.push(',');
                }
                i += 1;
            }
            x => {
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
    }
}
