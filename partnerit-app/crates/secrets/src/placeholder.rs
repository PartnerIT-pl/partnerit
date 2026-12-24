//! Values that are not secrets: placeholders, references to variables, masks, patterns and code.
//!
//! Applied to the captured value of every rule (after trimming). The list, exactly:
//!
//! 1. A text that is, as a whole, a placeholder or a piece of a regular expression ([`bracketed`]): `<password>`, a tag, this
//!    crate's own marker `[REDACTED:<type>:<n>]` (so redacting a redacted text changes nothing), `[hidden by policy]`,
//!    `(none)`, `[^ ]*`, `(\S+)`, `.*`, and the first word of such a text where the value ends at a space (`<set to the key …>`).
//!    `SECRET_PATTERNS` of `tmux.sh` (lines 819-829 of the original) excuses every value that starts with `[`, `(`, `)`, `<`
//!    or `*`, for the sake of `sed` and `grep` patterns that mask passwords. Here the first character is not enough: this
//!    list judges the content of files too, where a password may start with any character.
//! 2. A reference to a variable or a template: `${…}`, `$(…)`, `$NAME`, `$section::name`, `$object->member` (the whole value), `%s`, `%d`, `%v`, `%(name)s`, `%NAME%`,
//!    `{{ … }}`, `{% … %}`, `{}`, `{name}`, `{one|other}`, `#{…}`, Ansible `!vault`, sops `ENC[…]`. An expression in brackets
//!    excuses the value only when all of it is made of expressions, paths, separators and names ([`crate::template`]): in
//!    `${NAME}Fk9Q` the text behind the expression is a literal.
//! 3. A mask: the same one of `x X * # . - ? •` repeated three or more times (`xxxxx`, `########`), also with the
//!    padding of base64 (`xxxxx=`); `*` alone, four or more `*` with up to four last characters (`****************AB12`), and
//!    capitals between `*` (`*SENSITIVE*DATA*DELETED*`, Windows setup logs).
//! 4. One of these words, ignoring case: `redacted`, `hidden`, `masked`, `removed`, `omitted`, `data+omitted`,
//!    `null`, `none`, `nil`, `undefined`, `true`, `false`, `yes`, `no`, `on`, `off`, `required`, `optional`, `str`,
//!    `string`, `bytes`, `secretstr`, `int`, `env`, `prompt`, `stdin`, `put your unique phrase here` (the
//!    `wp-config-sample.php` default); several of these words joined by `|` (`on|off` in usage text); one HTML entity
//!    (`&quot`: the value behind it is found in the decoded copy of a whole text); or a value starting with `your_` / `your-` (`your_api_key_here`).
//! 5. A comparison (`==`, `=~`, `==null`), or the PowerShell cmdlet that supplies the value (`$password = ConvertTo-SecureString …`,
//!    `$password = Read-Host`; the literal after it has its own rule). Other code (`getenv(`, `settings.db_password`) counts only
//!    where the value has no quotes: `validate::source_code`.
//! 6. An example value that a provider publishes in its own documentation ([`documented_example`]).
//!
//! The assignment rules (`config.*`) also drop a value that is, as a whole, a word of documentation or code ([`is_word`]).
//!
//! Not on the list, so reported: default and weak passwords such as `changeme`, `password`, `admin`, `secret`; they
//! are real credentials on a real system.

use crate::template::{self, Template};

/// Example credentials that a provider prints as constants in its documentation, read there on 2026-12-16. Compared as
/// whole values. They are stored without a vendor prefix where the rules capture the value without it.
const DOCUMENTED: &[&[u8]] = &[
    // AWS STS API reference, AssumeRole: the usual example secret key with one letter too many (41 characters).
    b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",
    // Azure Storage: the fixed account key of the local emulator (Azurite), the same on every machine.
    b"Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
    // Azure Cosmos DB: the fixed account key of the local emulator.
    b"C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==",
    // Slack, incoming webhooks: the path of the example URL.
    b"T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
];

/// Whether `value` is, as a whole, an example credential from a provider's own documentation. Part of the placeholder
/// test of every rule here; public so that findings of another rule source can be checked too (pass the secret value,
/// not the text around it).
///
/// Besides the constants in `DOCUMENTED`, two shapes AWS uses throughout its documentation:
/// - an access key id or another IAM unique id: a four-letter prefix such as `AKIA`, upper-case letters and digits,
///   ending in `EXAMPLE`, 20 or 21 characters (`AKIAIOSFODNN7EXAMPLE`, `AIDACKCEVSQ6C2EXAMPLE`);
/// - a secret access key: 40 characters of its alphabet ending in `EXAMPLEKEY` or `EXAMPLE`.
///
/// Narrow on purpose: a value that contains "example" elsewhere, or has another length, is still a secret. AWS draws its
/// keys at random, so a real one ends in these seven letters with a probability below 1 in 10^10.
pub fn documented_example(value: &[u8]) -> bool {
    const ID_PREFIXES: &[&[u8]] = &[b"AKIA", b"ASIA", b"AIDA", b"AROA", b"AGPA", b"AIPA", b"ANPA", b"ANVA", b"ASCA"];
    if DOCUMENTED.contains(&value.strip_prefix(b"https://hooks.slack.com/services/").unwrap_or(value)) {
        return true;
    }
    let key_id = matches!(value.len(), 20 | 21)
        && value.ends_with(b"EXAMPLE")
        && ID_PREFIXES.iter().any(|p| value.starts_with(p))
        && value.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    let secret_key = value.len() == 40
        && (value.ends_with(b"EXAMPLEKEY") || value.ends_with(b"EXAMPLE"))
        && value.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'+'));
    key_id || secret_key
}

/// `v` without the bytes at its start that `f` accepts.
fn trim(v: &[u8], f: fn(u8) -> bool) -> &[u8] {
    &v[v.iter().take_while(|c| f(**c)).count()..]
}

/// Nothing but what closes the text around a value: brackets, quotes and punctuation.
fn only_closers(v: &[u8]) -> bool {
    v.iter().all(|c| matches!(c, b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'`' | b',' | b';' | b':' | b'.' | b'?' | b'/' | b'\\' | b'|'))
}

/// How often a placeholder may stand in or behind another one (`(=(=…`, `<a>/<b>/…`). One nested deeper is a value: a remote
/// command decides how long the text is, and a step into the stack for every few of its bytes would end the process.
const MAX_DEPTH: u8 = 8;

/// A value that starts with a bracket (or `.` or an escape of a regular expression) and is, as a whole, no credential.
fn bracketed(v: &[u8], depth: u8) -> bool {
    match v[0] {
        b'<' => {
            // `<password>`, `</label><input`, `<HIDDEN>/g`: names in angle brackets, then a delimiter. An open one ends with the value.
            let mut rest = v;
            while let Some(inner) = rest.strip_prefix(b"<") {
                let inner = inner.strip_prefix(b"/").unwrap_or(inner);
                match inner.iter().position(|c| *c == b'>') {
                    Some(i) if names(&inner[..i]) => rest = &inner[i + 1..],
                    Some(_) => return false,
                    None => return open_words(inner.split(|c| matches!(c, b' ' | b'=')).next().unwrap_or(inner)) && !inner.iter().any(u8::is_ascii_digit),
                }
                // `<strong>****</strong>`
                let text = rest.iter().position(|c| *c == b'<').unwrap_or(0);
                if text > 0 && placeholder(&rest[..text], depth) {
                    rest = &rest[text..];
                }
            }
            text_ends(rest, depth)
        }
        b'[' => match v.iter().position(|c| *c == b']') {
            _ if pattern(v, depth) => true,
            Some(i) => names(&v[1..i]) && (text_ends(&v[i + 1..], depth) || link_target(&v[i + 1..])),
            None => open_words(&v[1..]),
        },
        b'(' => {
            let inner = trim(v, |c| c == b'(');
            match inner.iter().position(|c| *c == b')') {
                _ if pattern(v, depth) => true,
                Some(i) => names(&inner[..i]) && !word_with_number(&inner[..i]) && text_ends(&inner[i + 1..], depth),
                None => open_words(inner) || inner.len() < v.len() && !inner.is_empty() && (placeholder(inner, depth) || cmdlet(inner)),
            }
        }
        // What closes the text in front: `(password=)[^ ]*`.
        b')' => {
            let rest = trim(v, |c| c == b')');
            only_closers(rest) || placeholder(rest, depth)
        }
        b'.' | b'\\' => pattern(v, depth),
        _ => false,
    }
}

/// Behind a closed bracket: the end, or a separator and nothing that could be a value: another placeholder, the flags of a `sed`
/// command (`<HIDDEN>/g`), the next parameter of a query (`<password>&user=x`, which has rules of its own). Any other text is
/// (the rest of) a value: `<Admin>/Fk9Q`, and `[REDACTED:a:1]/Fk9Q`, of which the marker is cut out later.
fn text_ends(v: &[u8], depth: u8) -> bool {
    let rest = trim(v, |c| only_closers(&[c]) || c == b'@');
    if rest.is_empty() {
        return true;
    }
    let parameter = rest.strip_prefix(b"&").is_some_and(|p| {
        let name = p.iter().take_while(|c| c.is_ascii_lowercase() || matches!(c, b'_' | b'-')).count();
        name > 0 && p.get(name) == Some(&b'=')
    });
    let flags = rest.iter().take_while(|c| matches!(c, b'g' | b'i' | b'I' | b'p')).count();
    let sed = matches!(v[0], b'/' | b'|') && (1..=3).contains(&flags) && only_closers(&rest[flags..]);
    parameter || sed || (rest.len() < v.len() || matches!(rest[0], b'<' | b'&')) && placeholder(rest, depth)
}

/// The address of a link in Markdown behind its text: `[tokens](docs/x.md#rotate)`, perhaps cut off at a space.
fn link_target(v: &[u8]) -> bool {
    v.strip_prefix(b"(").is_some_and(|t| {
        let end = t.iter().position(|c| *c == b')').unwrap_or(t.len());
        t[..end].split(|c| *c == b'#').all(names) && only_closers(&t[end..])
    })
}

/// Words as people write them between brackets, not a random value and not a word with a year (`crate::validate::name_runs`).
fn names(v: &[u8]) -> bool {
    v.len() <= 80
        && v.iter().filter(|c| c.is_ascii_digit()).count() < 4
        && v.split(|c| matches!(c, b' ' | b':' | b'/' | b',' | b'|' | b'=' | b'\'' | b'"')).all(|w| w.is_empty() || w.iter().all(u8::is_ascii_digit) || crate::validate::name_runs(w).is_some())
}

/// One word with a number of two digits or more behind it, as people make passwords (`Winter24`).
fn word_with_number(v: &[u8]) -> bool {
    let letters = v.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    letters >= 3 && v.len() >= letters + 2 && v[letters..].iter().all(u8::is_ascii_digit)
}

/// Whether `$name` is no name that people give a variable, but a password: small letters and digits mixed (`$ecretw0rd`). Only for
/// files that know no variables.
pub(crate) fn odd_variable(v: &[u8]) -> bool {
    v.strip_prefix(b"$").is_some_and(|n| {
        let letters = n.iter().take_while(|c| c.is_ascii_alphabetic()).count();
        n.iter().all(u8::is_ascii_alphanumeric) && n.iter().any(u8::is_ascii_lowercase) && n[letters..].iter().any(u8::is_ascii_alphabetic)
    })
}

/// The first word of a text in brackets that a space cut off: small letters, perhaps with a capital in front, and `-` or `_`.
fn open_words(v: &[u8]) -> bool {
    let word = v.strip_suffix(b",").or_else(|| v.strip_suffix(b":")).unwrap_or(v);
    word.iter().enumerate().all(|(i, c)| c.is_ascii_lowercase() || matches!(c, b'_' | b'-') || i == 0 && c.is_ascii_uppercase())
}

/// `Verb-Noun`, a command of PowerShell.
fn cmdlet(v: &[u8]) -> bool {
    let word = |w: &[u8]| w.len() > 1 && w[0].is_ascii_uppercase() && w.iter().all(u8::is_ascii_alphabetic);
    v.iter().position(|c| *c == b'-').is_some_and(|i| word(&v[..i]) && word(&v[i + 1..]))
}

/// A regular expression that matches a value: character classes, escapes, groups and quantifiers, and no text of its own. It may
/// end early, where a quote or a space inside a class ends the value (`[^`), or go on behind the `/` of a `sed` command with a
/// replacement that holds no value ([`no_value_put_in`]).
fn pattern(v: &[u8], depth: u8) -> bool {
    let (mut i, mut found) = (0, false);
    while i < v.len() {
        match v[i] {
            b'[' => {
                let first = i + 1 + usize::from(v.get(i + 1) == Some(&b'^'));
                let class = &v[first.min(v.len())..];
                // `]` as the first character of a class is one of its characters; `[:alnum:]` holds one.
                let mut end = usize::from(class.first() == Some(&b']'));
                while end < class.len() && class[end] != b']' {
                    end += if class[end..].starts_with(b"[:") {
                        // Within the length of the longest name (`[:xdigit:]`): a search to the end of the value for every `[:`
                        // takes the square of its length.
                        class[end..].windows(2).take(12).position(|w| w == b":]").map_or(1, |n| n + 2)
                    } else {
                        1 + usize::from(class[end] == b'\\')
                    };
                }
                let own = &class[..end.min(class.len())];
                let negated = first > i + 1;
                if end >= class.len() {
                    return negated && !own.iter().any(u8::is_ascii_alphanumeric);
                }
                let range = own.windows(3).any(|w| w[1] == b'-' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric());
                if !(negated && own.len() <= 12 || range || own.contains(&b'\\') || own.starts_with(b"[:")) {
                    return false;
                }
                found = true;
                i = first + end + 1;
            }
            b'\\' => {
                found |= v.get(i + 1).is_some_and(|c| matches!(c, b'S' | b's' | b'w' | b'W' | b'd' | b'D'));
                i += 2;
            }
            b'.' if matches!(v.get(i + 1), Some(b'*' | b'+' | b'?' | b'{')) => {
                found = true;
                i += 1;
            }
            b'{' => match v[i..].iter().position(|c| *c == b'}') {
                Some(n) if v[i + 1..i + n].iter().all(|c| c.is_ascii_digit() || *c == b',') => i += n + 1,
                _ => return false,
            },
            b'(' if v[i..].starts_with(b"(?") => {
                // `(?:`, `(?=`, `(?P<name>`, `(?i)`.
                found = true;
                i += 2 + v[i + 2..].iter().take_while(|c| c.is_ascii_alphabetic() || matches!(c, b'<' | b'>' | b'_' | b'=' | b'!' | b':')).count();
            }
            b'/' if found => return no_value_put_in(&v[i + 1..], depth),
            // The next alternative: `password=.*|token=.+`.
            b'|' if found && v[i + 1..].first().is_some_and(u8::is_ascii_lowercase) => {
                let name = v[i + 1..].iter().take_while(|c| c.is_ascii_lowercase() || **c == b'_').count();
                if !matches!(v.get(i + 1 + name), Some(b'=' | b':')) {
                    return false;
                }
                i += name + 2;
            }
            b'(' | b')' | b'*' | b'+' | b'?' | b'|' | b'^' | b'$' | b'.' | b'"' | b'\'' | b',' | b';' | b'&' => i += 1,
            _ => return false,
        }
    }
    found
}

/// What stands behind the pattern of a `sed` command, the replacement and perhaps its flags: nothing, a placeholder, or words. A
/// value may stand behind the name of a setting or behind a reference to the group that matched the name: `password=<HIDDEN>/`,
/// `\1****/g`, but not `\1Fk9Q/`. A comment character in front of the reference changes nothing.
fn no_value_put_in(v: &[u8], depth: u8) -> bool {
    // The last delimiter, when only flags stand behind it.
    let end = v.iter().rposition(|c| *c == b'/').filter(|e| v.len() - e <= 5 && v[e + 1..].iter().all(|c| matches!(c, b'g' | b'i' | b'I' | b'p' | b'm' | b'M') || only_closers(&[*c]))).unwrap_or(v.len());
    let text = &v[..end];
    // The line is only commented out: `#\1`, `# &`, and `#` alone where the value ends at the space.
    let behind = trim(text, |c| matches!(c, b'#' | b';' | b'/' | b' '));
    let text = if matches!(behind, [] | [b'&', ..] | [b'\\' | b'$', b'0'..=b'9', ..]) { behind } else { text };
    let digits = usize::from(text.get(1).is_some_and(u8::is_ascii_digit));
    let rest = match text {
        [b'\\' | b'$', ..] if digits == 1 => &text[2..],
        [b'&', rest @ ..] => rest,
        _ => text,
    };
    let name = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'"' | b'\'')).count();
    let value = match rest.get(name) {
        Some(b'=' | b':') => trim(&rest[name + 1..], |c| matches!(c, b'"' | b'\'')),
        _ if rest.len() < text.len() => rest,
        // Words behind no name: a path.
        _ => return names(rest) || placeholder(rest, depth),
    };
    let value = &value[..value.iter().rposition(|c| !matches!(c, b'"' | b'\'')).map_or(0, |i| i + 1)];
    // Between references to other groups: `\1xxx\2`.
    value.split(|c| *c == b'\\').enumerate().all(|(i, part)| {
        let part = if i > 0 && part.first().is_some_and(u8::is_ascii_digit) { &part[1..] } else { part };
        only_closers(part) || is_word(part) || placeholder(part, depth)
    })
}

pub(crate) fn is_placeholder(v: &[u8]) -> bool {
    placeholder(v, MAX_DEPTH)
}

/// [`is_placeholder`] for a text that stands in or behind `MAX_DEPTH - depth` others.
fn placeholder(v: &[u8], depth: u8) -> bool {
    let Some(&first) = v.first() else { return true };
    let Some(depth) = depth.checked_sub(1) else { return false };
    // 1. Placeholders and patterns, as a whole.
    if bracketed(v, depth) {
        return true;
    }
    // 2. Variables and templates.
    match template::read(v, v.len()) {
        Template::Whole => return true,
        Template::Literal(_) => return false,
        Template::No => {}
    }
    match first {
        b'$' => {
            // `$NAME` as the whole value. Not a prefix test: crypt hashes start with `$y$`, `$apr1$`.
            if v.len() >= 2
                && (v[1].is_ascii_alphabetic() || v[1] == b'_')
                && (v[2..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') || is_member(&v[1..]))
            {
                return true;
            }
        }
        b'%' => {
            if v.len() == 2 && matches!(v[1], b's' | b'd' | b'v') {
                return true;
            }
            if v.len() >= 3 && v[v.len() - 1] == b'%' && v[1..v.len() - 1].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                return true;
            }
        }
        b'{' => {
            if v[v.len() - 1] == b'}' && v[1..v.len() - 1].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'|')) {
                return true;
            }
        }
        // The tag as a whole, alone or cut off from its text: `!Vault2026` is a password.
        b'!' if v.len() >= 6 && v[1..6].eq_ignore_ascii_case(b"vault") && (matches!(v.get(6), None | Some(b' ' | b'|')) || v[6..].eq_ignore_ascii_case(b"-encrypted")) => return true,
        b'=' => {
            let operand = trim(v, |c| matches!(c, b'=' | b'~' | b'>'));
            return only_closers(operand) || matches!(operand[0], b'"' | b'\'' | b'`') || placeholder(operand, depth);
        }
        _ => {}
    }
    // 3. Masks.
    let unpadded = v.strip_suffix(b"=").map_or(v, |u| u.strip_suffix(b"=").unwrap_or(u));
    if unpadded.len() >= 3 && matches!(first, b'x' | b'X' | b'*' | b'#' | b'.' | b'-' | b'?') && unpadded.iter().all(|c| *c == first) {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(v) {
        let mut chars = s.chars();
        if let Some(c0) = chars.next() {
            if c0 == '\u{2022}' && s.chars().count() >= 3 && s.chars().all(|c| c == c0) {
                return true;
            }
        }
    }
    if first == b'*' {
        let shown = trim(v, |c| c == b'*');
        let stars = v.len() - shown.len();
        if only_closers(shown) || stars >= 4 && shown.len() <= 4 && shown.iter().all(u8::is_ascii_alphanumeric) {
            return true;
        }
        if v.len() > 4 && v.ends_with(b"*") && v.iter().all(|c| c.is_ascii_uppercase() || *c == b'*') {
            return true;
        }
    }
    // 4. Words.
    const WORDS: &[&[u8]] = &[
        b"redacted",
        b"hidden",
        b"masked",
        b"removed",
        b"omitted",
        b"data+omitted",
        b"null",
        b"none",
        b"nil",
        b"undefined",
        b"true",
        b"false",
        b"yes",
        b"no",
        b"on",
        b"off",
        b"required",
        b"optional",
        b"str",
        b"string",
        b"bytes",
        b"secretstr",
        b"int",
        b"env",
        b"prompt",
        b"stdin",
        b"put your unique phrase here",
    ];
    if v.split(|c| *c == b'|').all(|part| WORDS.iter().any(|w| part.eq_ignore_ascii_case(w))) {
        return true;
    }
    const ENTITIES: &[&[u8]] = &[b"&quot", b"&apos", b"&amp", b"&lt", b"&gt", b"&nbsp", b"&#34", b"&#39", b"&#x22", b"&#x27"];
    if ENTITIES.contains(&v) {
        return true;
    }
    if v.len() > 5 && (v[..5].eq_ignore_ascii_case(b"your_") || v[..5].eq_ignore_ascii_case(b"your-")) {
        return true;
    }
    // 5. Code.
    if CMDLETS.iter().any(|c| v.eq_ignore_ascii_case(c)) {
        return true;
    }
    // 6. Documented example values.
    documented_example(v)
}

/// Words and identifiers that the assignment rules (`config.*`) meet where a value would stand, collected on 2026-12-16 from
/// what those rules reported in /etc, documentation, manual pages, unit files and installed source code. Compared as whole
/// values ([`is_word`]): inside a longer value they say nothing. Passwords that people do choose are left out even when they are
/// words of a manual too (`password`, `secret`, `test`, `admin`, `user`, `default`, `internet`); a test holds a list of those.
const NAMES: &[&str] = &[
    // Prose behind the name of a setting ("see LoadCredential= and …").
    "accepts", "allows", "also", "and", "any", "are", "because", "been", "but", "can", "cannot", "contains",
    "defaults", "described", "does", "each", "either", "fails", "for", "from", "has", "have", "instead", "into",
    "its", "may", "means", "must", "not", "now", "only", "see", "set", "sets", "shall", "should", "since",
    "specified", "specifies", "specify", "such", "take", "takes", "than", "that", "the", "then", "therefore",
    "these", "this", "unless", "used", "uses", "using", "via", "was", "were", "when", "where", "whether", "which",
    "while", "will", "with", "within", "without", "would", "you", "your",
    // What a manual page or a usage text puts in the place of a value.
    "argument", "arguments", "command", "commands", "directive", "field", "file", "filename", "flag", "keyword",
    "option", "options", "param", "parameter", "parameters", "path", "pathname", "placeholder", "property",
    "section", "setting", "settings", "switch", "value", "values", "variable", "yourapikey", "yourpassword",
    "yoursecret", "yoursecretaccesskey", "yoursecretkey", "yourtoken",
    // States and modes of a setting.
    "always", "auto", "automatic", "disabled", "empty", "enabled", "eui64", "ignore", "ignored", "inherit",
    "invalid", "never", "prefixstable", "unknown", "unset", "unspecified",
    // Types and words of programming languages (`token: usize`, `password = self.password`, `token = new Token()`).
    "async", "await", "bool", "boolean", "bstr", "char", "class", "clone", "const", "cstring", "double", "dword",
    "enum", "eof", "float", "function", "handle", "hwnd", "include", "integer", "isize", "lambda", "literal",
    "lpbyte", "lpcstr", "lpcwstr", "lpstr", "lpvoid", "lpwstr", "lsa_unicode_string", "match", "new", "nullptr",
    "object", "osstring", "parse", "pcwstr", "pvoid", "pwstr", "return", "self", "size_t", "some", "static",
    "struct", "typeof", "uchar", "uint", "ulong", "undef", "unicode_string", "unsafe", "usize", "void", "yychar",
    "yylex", "yytranslate",
    // Names of variables and fields that hold a credential. Not the single words `password`, `secret`, `token` and
    // `key`: they are weak passwords.
    "access_key", "access_token", "accesstoken", "api_key", "api_token", "apikey", "auth_key", "auth_token",
    "authtoken", "base_dn", "cancellationtoken", "client_secret", "completiontoken", "current_token", "db_password",
    "entry_token", "handletoken", "id_token", "idtoken", "key_password", "new_password", "new_token",
    "old_password", "old_token", "passwd_query", "password_hash", "private_key", "privatekey", "progresstoken",
    "refresh_token", "refreshtoken", "registrationtoken", "secret_access_key", "secret_key", "secretkey",
    "session_token", "shared_secret", "signing_key", "signingkey", "tokenstr", "user_password",
];

/// Whether `v`, without one closing punctuation mark, is as a whole one of [`NAMES`]; case and `-` for `_` do not matter.
/// Only for rules that know nothing about the value but the name in front of it: `http.bearer` and `keyword.high-entropy`
/// demand digits and a length that no word here has.
pub(crate) fn is_word(v: &[u8]) -> bool {
    let word = v.strip_suffix(b".").or_else(|| v.strip_suffix(b",")).or_else(|| v.strip_suffix(b":")).unwrap_or(v);
    let same = |n: &str| n.len() == word.len() && n.bytes().zip(word).all(|(a, b)| a == b.to_ascii_lowercase() || a == b'_' && *b == b'-');
    NAMES.iter().any(|n| same(n))
}

/// PowerShell cmdlets that stand where a value would: `$password = Read-Host -AsSecureString`.
const CMDLETS: &[&[u8]] = &[
    b"ConvertTo-SecureString", b"ConvertFrom-SecureString", b"Read-Host", b"Get-Content", b"Get-Credential", b"Get-Secret", b"New-Object",
    b"Import-Clixml",
];

/// `section::name` (OpenSSL configuration, PHP, Perl) or `object->member`, as a whole.
fn is_member(v: &[u8]) -> bool {
    let name = |p: &[u8]| !p.is_empty() && !p[0].is_ascii_digit() && p.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    v.windows(2).position(|w| w == b"::" || w == b"->").is_some_and(|i| name(&v[..i]) && name(&v[i + 2..]))
}

#[cfg(test)]
mod tests {
    use super::{DOCUMENTED, NAMES, documented_example, is_placeholder, is_word};

    #[test]
    fn placeholders_and_values() {
        for p in [
            "<password>", "****", "${DB_PASS}", "$(cat /run/x)", "$PASS", "%s", "%(pw)s", "%DBPASS%", "{{ vault_pw }}", "{}", "{0}",
            "xxxxx", "XXXXXXXX", "xxxxxx==", "########", "[REDACTED:password:1]", "[^ ]*", ".*", "null", "False", "!vault", "ENC[AES256_GCM,data:x]",
            "Read-Host", "ConvertTo-SecureString", "==", "=", "=~", "==null", "=\"", "your_token_here", "*SENSITIVE*DATA*DELETED*", "•••",
            "$insta::secret", "$self->token", "on|off", "{all|private}", "&quot",
            "<your password>", "<set", "<none>", "</label><input", "<HIDDEN>/g", "[hidden]", "[HIDDEN-by-policy-7]", "[", "[]", "[db,", "[tokens](docs/x)", "(none)",
            "(known", "(sensitive", "(Get-Secret", "(Get-VaultItem", "($env", ")", "))", ")[^ ]*", "(.*)", "(\\S+)", "([^\"]+)", "([^", "(?P<pw>[^&]+)", "[^&]*&",
            "[A-Za-z0-9]+", "[[:alnum:]_]{8,}", "[^ ]*/password=<HIDDEN>/", ".*/\\1****/g", ".*/\\1xxx\\2/", "\\S+", "\\K.*", "\\([^ ]*\\)", ".{8,}$", "*", "**", "****************AB12", "*)", "<b>****</b>", "</b><font color=", "[1..10]</dt>", "=`a`||b", ".*|token=.+",
            "<user>:<password>@<host>", "<password>&user=bob", "[hidden].", "(none)/", "<HIDDEN>|gI", "<b>.</b>", "[a](docs/tokens.md#rotate)", "[a](docs", "<pw>&quot",
        ] {
            assert!(is_placeholder(p.as_bytes()), "{p} should be a placeholder");
        }
        for s in ["changeme", "password", "Fk9Q-EXAMPLE-7zW3", "{SSHA}Zm9vYmFy", "$6$salt$hash", "$y$j9T$salt$hash", "x9", "a.b9", "$a::9b", "$ab->", "on|Zx8", "&quote", "a|b",
            // A password may start with any character, and look like code.
            "[Fk9Q!x", "[Fk9Q7z]", "[a]Fk9Q", "(Fk9Q", "(fk9Q)", "(Summer2024)", ")Fk9Q", "<Fk9Q", "<Fk9Q7z>", "<b>Fk9Q</b>", "<b>Fk9Q7z</b", "*Fk9Q7z", "****Fk9Q7z", "*fake*word", "=Fk9Q7z", "==Fk9Q",
            "<Admin>/Fk9Q7z", "[Shop].Fk9Q7z", "(Shop):Fk9Q7z", "<Shop>@Fk9Q7z", "[REDACTED:a:1]/Fk9Q7z", "[Shop](Fk9Q7z2x)", "[Shop](x)Fk9Q7z", "<Admin>&Fk9Q7z",
            "${DB_PASS}Fk9Q7z", "$(cat /run/x)Fk9Q7z", "{{ vault_pw }}Fk9Q7z", "{%x%}Fk9Q7z", "#{x}Fk9Q7z", "ENC[AES256_GCM,data:x]Fk9Q7z", "%(pw)sFk9Q7z",
            "\\Fk9Q7z", "\\S+Fk9Q", ".*/Fk9Q7z", ".*/\\1Fk9Q7z/", ".*/\\1xxx\\2Fk9Q/", "[^ ]*/password=Fk9Q7z/g", ".*/&Fk9Q7z",
            "<Admin>/gFk9Q", ".*Fk9Q", ".+fake", "[^x]fake", "Zima2026(!x", "Admin[2026]", "correct.horse.battery", "getenv(", "settings.db_password",
        ] {
            assert!(!is_placeholder(s.as_bytes()), "{s} should not be a placeholder");
        }
    }

    #[test]
    fn words_match_as_whole_values_and_spare_weak_passwords() {
        for w in ["and", "VALUE", "option.", "Access-Token", "usize", "yoursecretaccesskey", "EUI64"] {
            assert!(is_word(w.as_bytes()), "{w}");
        }
        for v in ["and1", "value-Fk9Q", "xoption", "option..", "", "Fk9Q.token", "the key"] {
            assert!(!is_word(v.as_bytes()), "{v}");
        }
        for weak in [
            "password", "passwd", "pass", "secret", "token", "key", "admin", "administrator", "root", "user", "guest", "test", "testtest",
            "changeme", "change_me", "default", "welcome", "letmein", "qwerty", "abc123", "123456", "master", "manager", "oracle", "cisco",
            "public", "private", "internet", "web", "wap", "system", "server", "service", "backup", "monitor", "login", "access", "example",
            "demo", "hello", "foobar", "foobared", "topsecret", "mysecret", "supersecret", "postgres", "mysql", "redis", "ubuntu", "vagrant",
            "raspberry", "alpine", "toor", "calvin", "security", "computer", "network", "owner", "operator", "support", "temp", "temporary",
            "dragon", "monkey", "sunshine", "princess", "shadow", "football", "iloveyou", "hunter2", "trustno1", "company", "office",
        ] {
            assert!(!is_word(weak.as_bytes()) && !is_placeholder(weak.as_bytes()), "{weak}");
        }
        assert!(NAMES.iter().all(|n| n.len() >= 3 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')));
    }

    /// The values are assembled here, so that the source holds no literal that a repository scanner takes for a leak.
    #[test]
    fn documented_examples_match_as_whole_values_only() {
        let body = |n: usize| "Ab1/".chars().cycle().take(n).collect::<String>();
        let slack_path = format!("T{0}/B{0}/{1}", "0".repeat(8), "X".repeat(24));
        for p in [
            format!("{}IOSFODNN7EXAMPLE", "AKIA"),
            format!("{}I44QH8DHBEXAMPLE", "ASIA"),
            format!("{}CKCEVSQ6C2EXAMPLE", "AIDA"),
            format!("{}EXAMPLEKEY", body(30)),
            format!("{}EXAMPLE", body(33)),
            String::from_utf8(DOCUMENTED[0].to_vec()).unwrap(),
            slack_path.clone(),
            format!("https://hooks.slack.com/services/{slack_path}"),
        ] {
            assert!(documented_example(p.as_bytes()) && is_placeholder(p.as_bytes()), "{p}");
        }
        for s in [
            "EXAMPLE".to_string(),
            "EXAMPLEKEY".into(),
            "Fk9Q-EXAMPLE".into(),
            "example".into(),
            "my-example-password".into(),
            format!("{}EXAMPLE7IOSFODNN", "AKIA"),
            format!("{}iosfodnn7example", "akia"),
            format!("{}IOSFODNN7EXAMPLE", "XKIA"),
            format!("{}IOSFODNN7EXAMPLE0", "AKIA"),
            format!("EXAMPLEKEY{}", body(30)),
            format!("{}EXAMPLEKEY", body(28)),
            format!("{}-{}EXAMPLEKEY", body(10), body(19)),
        ] {
            assert!(!documented_example(s.as_bytes()), "{s}");
        }
    }
}
