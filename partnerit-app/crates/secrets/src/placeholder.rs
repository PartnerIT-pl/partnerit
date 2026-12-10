//! Values that are not secrets: placeholders, references to variables, masks, patterns and code.
//!
//! Applied to the captured value of every rule (after trimming). The list, exactly:
//!
//! 1. Starts with `[`, `(`, `)`, `<` or `*`, or with `.` followed by `*`, `+`, `?` or `{`. Port of the exception in
//!    `SECRET_PATTERNS` of `tmux.sh` (lines 819-829 of the original): such a value is a regular expression or a
//!    placeholder, typically a `sed`/`grep` pattern that masks passwords (`s/password=[^ ]*/password=<HIDDEN>/`), and
//!    refusing it taught the agent to read files without masking. This also covers `<password>`, `****`,
//!    `*SENSITIVE*DATA*DELETED*` (Windows setup logs) and this crate's own marker `[REDACTED:<type>:<n>]`, so redacting
//!    a redacted text changes nothing.
//! 2. A reference to a variable or a template: `${…}`, `$(…)`, `$NAME` (the whole value), `%s`, `%d`, `%v`, `%(name)s`, `%NAME%`,
//!    `{{ … }}`, `{% … %}`, `{}`, `{name}`, `#{…}`, Ansible `!vault`, sops `ENC[…]`.
//! 3. A mask: the same one of `x X * # . - ? •` repeated three or more times (`xxxxx`, `########`).
//! 4. One of these words, ignoring case: `redacted`, `hidden`, `masked`, `removed`, `omitted`, `data+omitted`,
//!    `null`, `none`, `nil`, `undefined`, `true`, `false`, `yes`, `no`, `on`, `off`, `required`, `optional`, `str`,
//!    `string`, `bytes`, `secretstr`, `int`, `env`, `prompt`, `stdin`, `put your unique phrase here` (the
//!    `wp-config-sample.php` default); or a value starting with `your_` / `your-` (`your_api_key_here`).
//! 5. Code rather than a value: starts with `=` (a comparison `==`), a call or index on an identifier (`getenv(`,
//!    `os.environ[`), or a dotted lower-case identifier (`settings.db_password`).
//!
//! Not on the list, so reported: default and weak passwords such as `changeme`, `password`, `admin`, `secret`; they
//! are real credentials on a real system.

pub(crate) fn is_placeholder(v: &[u8]) -> bool {
    let Some(&first) = v.first() else { return true };
    // 1. The first-character exception of tmux.sh.
    if matches!(first, b'[' | b'(' | b')' | b'<' | b'*') {
        return true;
    }
    if first == b'.' && matches!(v.get(1), Some(b'*' | b'+' | b'?' | b'{')) {
        return true;
    }
    // 2. Variables and templates.
    match first {
        b'$' => {
            // `${…}`, `$(…)`, or `$NAME` as the whole value. Not a prefix test for `$NAME`: crypt hashes start with
            // `$y$`, `$apr1$`.
            if matches!(v.get(1), Some(b'{' | b'(')) {
                return true;
            }
            if v.len() >= 2
                && (v[1].is_ascii_alphabetic() || v[1] == b'_')
                && v[2..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                return true;
            }
        }
        b'%' => {
            if matches!(v.get(1), Some(b's' | b'd' | b'v' | b'(')) && (v.len() == 2 || v[1] == b'(') {
                return true;
            }
            if v.len() >= 3 && v[v.len() - 1] == b'%' && v[1..v.len() - 1].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                return true;
            }
        }
        b'{' => {
            if v.starts_with(b"{{") || v.starts_with(b"{%") {
                return true;
            }
            if v[v.len() - 1] == b'}' && v[1..v.len() - 1].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.') {
                return true;
            }
        }
        b'#' if v.get(1) == Some(&b'{') => return true,
        b'!' if v.len() >= 6 && v[1..6].eq_ignore_ascii_case(b"vault") => return true,
        b'E' if v.starts_with(b"ENC[") => return true,
        b'=' => return true,
        _ => {}
    }
    // 3. Masks.
    if v.len() >= 3 && matches!(first, b'x' | b'X' | b'*' | b'#' | b'.' | b'-' | b'?') && v.iter().all(|c| *c == first) {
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
    if WORDS.iter().any(|w| v.eq_ignore_ascii_case(w)) {
        return true;
    }
    if v.len() > 5 && (v[..5].eq_ignore_ascii_case(b"your_") || v[..5].eq_ignore_ascii_case(b"your-")) {
        return true;
    }
    // 5. Code.
    if is_identifier_call(v) || is_dotted_identifier(v) {
        return true;
    }
    false
}

/// `name(`… or `name[`… where name is an identifier, possibly dotted (`os.environ[`, `getenv(`).
fn is_identifier_call(v: &[u8]) -> bool {
    if !(v[0].is_ascii_alphabetic() || v[0] == b'_') {
        return false;
    }
    match v.iter().position(|c| *c == b'(' || *c == b'[') {
        Some(i) => v[..i].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.'),
        None => false,
    }
}

/// `a.b` or `a.b.c` made of lower-case letters and `_` only.
fn is_dotted_identifier(v: &[u8]) -> bool {
    let parts = v.split(|c| *c == b'.');
    let mut n = 0;
    for p in parts {
        if p.is_empty() || !p.iter().all(|c| c.is_ascii_lowercase() || *c == b'_') {
            return false;
        }
        n += 1;
    }
    n >= 2
}

#[cfg(test)]
mod tests {
    use super::is_placeholder;

    #[test]
    fn placeholders_and_values() {
        for p in [
            "<password>", "****", "${DB_PASS}", "$(cat /run/x)", "$PASS", "%s", "%(pw)s", "%DBPASS%", "{{ vault_pw }}", "{}", "{0}",
            "xxxxx", "XXXXXXXX", "########", "[REDACTED:password:1]", "[^ ]*", ".*", "null", "False", "!vault", "ENC[AES256_GCM,data:x]",
            "getenv(", "os.environ[", "settings.db_password", "==", "your_token_here", "*SENSITIVE*DATA*DELETED*", "•••",
        ] {
            assert!(is_placeholder(p.as_bytes()), "{p} should be a placeholder");
        }
        for s in ["changeme", "password", "Fk9Q-EXAMPLE-7zW3", "{SSHA}Zm9vYmFy", "$6$salt$hash", "$y$j9T$salt$hash", "x9", "a.b9"] {
            assert!(!is_placeholder(s.as_bytes()), "{s} should not be a placeholder");
        }
    }
}
