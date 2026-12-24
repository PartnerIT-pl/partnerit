//! Expressions of shells and templates in the place of a value: `${NAME}`, `$(command)`, `{{ … }}`, `{% … %}`, `#{…}`, `%(name)s`,
//! `ENC[…]`.
//!
//! A value that starts with one is no credential when all of it is made of expressions, and of paths, separators and names behind
//! them (`${HOME}/x`, `${USER}-${ENV}`). Any other text behind an expression is a literal, and the value holds a credential
//! (`${NAME}Fk9Q7z`). What stands inside an expression is not judged: a program puts another text in its place. Nor are the other
//! options of a list behind it (`password=${PW},uid=1000`), unless their name says that they hold a credential too.
//!
//! The rules end a bare value at the first space, which may stand inside the expression (`{{ .Values.x }}`), so the text is read
//! on to where the expression ends. One pass, no recursion.

use crate::validate::name_runs;

/// How far behind the end of a value its expression is looked for.
pub(crate) const WINDOW: usize = 1024;

/// What a value is that may start with an expression.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Template {
    /// It starts with none.
    No,
    /// It is made of expressions.
    Whole,
    /// It holds a literal too. The value ends here (never before the end that was given).
    Literal(usize),
}

enum Expression {
    No,
    Open,
    /// Its length.
    Closed(usize),
}

/// The expression at the start of `v`.
fn expression(v: &[u8]) -> Expression {
    let ends = |from: usize, close: &[u8]| match memchr::memmem::find(&v[from..], close) {
        Some(i) => Expression::Closed(from + i + close.len()),
        None => Expression::Open,
    };
    let nested = |open: u8, close: u8| {
        let mut depth = 0usize;
        for (i, c) in v.iter().enumerate() {
            if *c == open {
                depth += 1;
            } else if *c == close {
                depth -= 1;
                if depth == 0 {
                    return Expression::Closed(i + 1);
                }
            }
        }
        Expression::Open
    };
    match v {
        [b'$' | b'#', b'{', ..] => nested(b'{', b'}'),
        [b'$', b'(', ..] => nested(b'(', b')'),
        // The letter behind it is the conversion.
        [b'%', b'(', ..] => match nested(b'(', b')') {
            Expression::Closed(n) => Expression::Closed(n + usize::from(v.get(n).is_some_and(u8::is_ascii_alphabetic))),
            open => open,
        },
        [b'{', b'{', ..] => ends(2, b"}}"),
        [b'{', b'%', ..] => ends(2, b"%}"),
        [b'E', b'N', b'C', b'[', ..] => ends(4, b"]"),
        _ => Expression::No,
    }
}

/// `$NAME` behind another expression: its length.
fn variable(v: &[u8]) -> Option<usize> {
    let name = v.strip_prefix(b"$")?;
    name.first().filter(|c| c.is_ascii_alphabetic() || **c == b'_')?;
    Some(1 + name.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count())
}

/// The length of what may stand between the expressions, names and directories of a value: punctuation, a control character, a
/// typographic quote or dash (U+2000 to U+203F).
fn separator(v: &[u8]) -> usize {
    match v {
        [0xe2, 0x80, _, ..] => 3,
        // The end of a line in a string of source code or JSON.
        [b'\\', b'n' | b'r' | b't', ..] => 2,
        [c, ..] if c.is_ascii_control() || b" /\\-_.:,@|=&+~()[]{}<>\"'`;%?".contains(c) => 1,
        _ => 0,
    }
}

/// Whether the words of `v` are names and not random. For the part of an expression that stands in front of a space or a quote.
fn plain(v: &[u8]) -> bool {
    // `k3s`, `K8S`: too short to be random.
    let short = |w: &[u8]| w.len() < 3 || w.len() == 3 && w.iter().filter(|c| c.is_ascii_digit()).count() < 2;
    v.iter().filter(|c| c.is_ascii_digit()).count() < 4 && v.split(|c| !c.is_ascii_alphanumeric() && c.is_ascii()).all(|w| short(w) || name_runs(w).is_some())
}

/// The next option of a list, `,uid=` or `&user=`: its length up to the `=`, and whether it is named like a credential.
fn option(v: &[u8]) -> Option<(usize, bool)> {
    const CREDENTIAL: &[&[u8]] = &[b"pass", b"pwd", b"secret", b"token", b"key", b"cred", b"auth"];
    let name = v.strip_prefix(b",").or_else(|| v.strip_prefix(b"&"))?;
    let len = name.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'[' | b']')).count();
    let name = &name[..len];
    // A random text with the padding of base64 is no name.
    if !name.first()?.is_ascii_alphabetic() || v.get(len + 1) != Some(&b'=') || !plain(name) {
        return None;
    }
    let last = name.rsplit(|c| *c == b'.').next().unwrap_or(name).to_ascii_lowercase();
    Some((len + 2, CREDENTIAL.iter().any(|w| memchr::memmem::find(&last, w).is_some())))
}

/// Reads the value `text[..len]`. Behind it `text` goes on with the rest of the line, or with as much of it as [`WINDOW`] allows.
pub(crate) fn read(text: &[u8], len: usize) -> Template {
    if matches!(expression(&text[..len]), Expression::No) {
        return Template::No;
    }
    let (mut i, mut end) = (0, len);
    let (mut separated, mut digits) = (false, 0);
    // Within the value of another option, which is no credential.
    let mut other = false;
    while i < end {
        match expression(&text[i..]) {
            Expression::Closed(n) if i + n <= end => {
                i += n;
                separated = false;
                continue;
            }
            Expression::No => {}
            // A space or a quote cut it off, or it is none and only starts like one. A quote may be the end of the text, and
            // the bracket that closes it may belong to the JSON around it; behind a space the expression goes on.
            cut => {
                let goes_on = matches!(cut, Expression::Closed(_)) && text.get(end).is_some_and(u8::is_ascii_whitespace);
                if !goes_on && !plain(&text[i + 2..end.max(i + 2)]) {
                    return Template::Literal(end);
                }
                let Expression::Closed(n) = cut else { return Template::Whole };
                i += n;
                // What touches its end belongs to the value.
                end = i + text[i..].iter().take_while(|c| !(c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'`' | b';'))).count();
                separated = false;
                continue;
            }
        }
        let rest = &text[i..end];
        if let Some((n, credential)) = option(rest) {
            i += n;
            other = !credential;
            separated = true;
            continue;
        }
        if other {
            // To the next expression or option.
            i += 1;
            continue;
        }
        if let Some(n) = variable(rest) {
            i += n;
            separated = false;
            continue;
        }
        let n = separator(rest);
        if n > 0 {
            i += n;
            separated = true;
            continue;
        }
        let word = (1..rest.len()).find(|j| separator(&rest[*j..]) > 0 || variable(&rest[*j..]).is_some() || !matches!(expression(&rest[*j..(*j + 2).min(rest.len())]), Expression::No)).unwrap_or(rest.len());
        let word = &rest[..word];
        digits += word.iter().filter(|c| c.is_ascii_digit()).count();
        // Shorter than any value that counts, or a name behind a separator.
        if digits >= 4 || word.len() >= 3 && !(separated && name_runs(word).is_some()) {
            return Template::Literal(end);
        }
        i += word.len();
        separated = false;
    }
    Template::Whole
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_of_expressions_is_told_from_one_with_a_literal() {
        let of = |t: &str| {
            let (value, line) = t.split_once('|').unwrap_or((t, ""));
            read(format!("{value}{line}").as_bytes(), value.len())
        };
        // `|` marks the end of the value that a rule captured.
        for t in [
            "${X}", "$(cat x)", "{{ .Values.x }}", "{%if a%}", "#{x}", "ENC[AES256_GCM,data:Fk9Q7zX3]", "%(pw)s", "${HOME}/x", "${USER}-${ENV}", "${A}${B}", "${dir}/ca.key", "${X}}", "${X}).",
            "${{| secrets.DB_PASS }}", "{{| .Values.x }}", "{{|", "$(cat| /run/x)", "$(aws| secretsmanager get --id \"a\")", "${X:-|\"Fk9Q\"}", "$(cat| /run/x)/y", "{{-| x }}\"", "${A}/$USER/data",
            "${X}s", "%(host)s:%(port)s", "{% if a %}{{ b }}{% endif %}", "${X}\u{201d}", "${X}\u{1b}[0m", "#{ENV[|\"X\"]}", "$((1 + 2))", "${X}\\nHost: x", "$(date|",
            "${X},uid=1000,gid=1000", "${X},a.port=8080", "${X}&expires=86400", "${X},tag=v2.10.15,b=${Y},c=Fk9Q7z", "$(k3s| x)", "$(k8s-token| x)", "${K3S_TOKEN:-|\"\"}", "$(k3s|", "$(Fk9Q7z| x)",
        ] {
            assert_eq!(of(t), Template::Whole, "{t}");
        }
        for t in [
            "${X}Fk9Q7z", "$(cat x)Fk9Q7z", "{{ x }}Fk9Q7z", "{%if a%}Fk9Q7z", "#{x}Fk9Q7z", "ENC[x]Fk9Q7z", "%(pw)sFk9Q7z", "${X}summer", "${X}/Fk9Q7z", "${X}-Summer2024", "${A}${B}Fk9Q7z",
            "{{| x }}Fk9Q7z", "$(cat| /run/x)Fk9Q7z", "$(cat| /run/x)/Fk9Q7z", "${Fk9Q7z!x", "$(Fk9Q7z|", "{{Fk9Q7z|\",\"b\":{\"c\":{}}", "ENC[Fk9Q7z", "#{Fk9Q7z", "{%Fk9Q7z", "${X}żółć", "${X}!Fk9Q",
            "${X},Fk9Q7z", "${X},Fk9Q7z=", "${X}Fk9Q7z,uid=1000", "${X},uid=1000,password=Fk9Q7z", "${X},a={{| x }},token=Fk9Q7z", "${Fk9Q7z|\",\"b\":{\"c\":1}}",
        ] {
            assert!(matches!(of(t), Template::Literal(_)), "{t}");
        }
        for t in ["$X", "$6$salt", "{x}", "x${Y}", "ENC", "#x", "", "%s"] {
            assert_eq!(of(t), Template::No, "{t}");
        }
        // To the end of the text that touches the expression, not further.
        assert_eq!(of("{{| x }}Fk9Q7z y"), Template::Literal("{{ x }}Fk9Q7z".len()));
        assert_eq!(of("${X}Fk9Q7z| y"), Template::Literal("${X}Fk9Q7z".len()));
    }
}
