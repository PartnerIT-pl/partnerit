//! The value checks of [`crate::rules::Check`].

use std::borrow::Cow;

use crate::placeholder::{is_placeholder, is_word};
use crate::rules::Check;

/// Whether `value` passes the rule's check. `key` is the rule's group `k`: for [`Check::ConfigPassword`] and
/// [`Check::ConfigReference`] (where the rule has one) the whole assignment ([`Assignment`]), for [`Check::ConnectionString`] the whole match, for
/// [`Check::Entropy`] the first run of the value.
pub(crate) fn passes(check: Check, value: &[u8], key: Option<&[u8]>) -> bool {
    match check {
        Check::None => true,
        Check::LetterAndDigit => value.iter().any(u8::is_ascii_alphabetic) && value.iter().any(u8::is_ascii_digit),
        Check::HttpToken => match key {
            Some(header) => header_token(header, value),
            None => value.len() >= 12 && passes(Check::LetterAndDigit, value, None),
        },
        Check::MixedCase => mixed_case(value),
        Check::OpenAiKey => mixed_case(value) && !value.starts_with(b"ant-"),
        Check::Jwt => jwt_header(value),
        // Not a member of an object (`token = t_1.CancellationToken`), which `config.token` drops as well.
        Check::Entropy => high_entropy(key.unwrap_or(value)) && !(value.contains(&b'.') && code_shape(value)),
        Check::ConfigPassword => {
            !system_path(&plain_slashes(value))
                && !variable_reference(value)
                && !key.map(|k| Assignment::of(k, value)).is_some_and(|a| {
                    a.key.eq_ignore_ascii_case(b"nopasswd") || nsswitch_source(&a, value)
                        || a.key.len() >= 3 && a.key[a.key.len() - 3..].eq_ignore_ascii_case(b"pwd") && (path_like(value) || a.bare && value == b"pwd")
                        || no_value(a.key, value) || source_code(&a, value, true) || a.names_no_value(value)
                })
        }
        Check::Pgpass => !hex_fingerprint_tail(value),
        Check::ConnectionString => {
            !path_like(value) && !key_reference(value) && !variable_reference(value)
                && !key.is_some_and(|k| {
                    // The match starts at what stands before the key. A statement such as `password = read();` has the form too.
                    let start = k.iter().take_while(|c| c.is_ascii_whitespace() || matches!(c, b';' | b'"' | b'\'')).count();
                    braced_name(k, value) || source_code(&Assignment::of(&k[start..], value), value, true)
                })
        }
        Check::ConfigReference => {
            !path_like(value) && !key_reference(value) && !variable_reference(value)
                && !key.map(|k| Assignment::of(k, value)).is_some_and(|a| {
                    names_other_object(a.key, value) || no_value(a.key, value) || source_code(&a, value, false) || a.names_no_value(value)
                })
        }
        Check::RedisAnswer => admin_literal(value) && !redis_prompt_or_name(value),
        Check::OptionPassword => !text_file(value) && ![&b"env:"[..], b"file:", b"fd:"].iter().any(|p| value.starts_with(p)),
        Check::PowerShellLiteral => admin_literal(value) && !powershell_expression(value),
        Check::AdminLiteral => {
            admin_literal(value) && !key.is_some_and(is_username_prose) && (key != Some(&b"6"[..]) || cisco_type6(value))
        }
    }
}

/// What stands on the line after `requirepass` when it is not Redis's answer: the first line of the answer behind the
/// command, a shell prompt (`root@web01:~#`) or the prompt of `redis-cli` (`127.0.0.1:6379>`).
fn redis_prompt_or_name(v: &[u8]) -> bool {
    let name = v.eq_ignore_ascii_case(b"requirepass") || v.eq_ignore_ascii_case(b"masterauth");
    let shell = matches!(v.last(), Some(b'#' | b'$')) && v.iter().position(|c| *c == b'@').is_some_and(|i| v[i..].contains(&b':'));
    let redis = v.strip_suffix(b">").is_some_and(|r| {
        r.iter().rposition(|c| *c == b':').is_some_and(|i| r.get(i + 1).is_some_and(u8::is_ascii_digit))
    });
    name || shell || redis
}

/// The value of an `Authorization` header. `header` holds the name, what joins it to the value, and the scheme if there is one.
/// - Behind `Bearer` or `Token` everything is a token except the name of one (`ACCESS_TOKEN`) and a word of documentation.
/// - Behind another first word, or none, it needs a letter and a digit: "authorization: required", "authorization: user admin".
/// - Behind `=` without a quote and without a scheme it may be an expression of source code, so it must look random.
fn header_token(header: &[u8], v: &[u8]) -> bool {
    if no_value(b"", v) {
        return false;
    }
    let words = header.trim_ascii_end();
    let scheme = &words[words.iter().rposition(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))).map_or(0, |i| i + 1)..];
    if [&b"bearer"[..], b"token"].iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
        return true;
    }
    // A list may open in between: `authorization=[…`.
    let joined = words.strip_suffix(b"[").unwrap_or(words).trim_ascii_end();
    if scheme.is_empty() && joined.ends_with(b"=") {
        return high_entropy(v);
    }
    passes(Check::LetterAndDigit, v, None) && !path_like(v)
}

fn mixed_case(v: &[u8]) -> bool {
    v.iter().any(u8::is_ascii_uppercase) && v.iter().any(u8::is_ascii_lowercase) && v.iter().any(u8::is_ascii_digit)
}

/// Shannon entropy of the bytes, in bits per byte.
pub(crate) fn entropy(v: &[u8]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in v {
        counts[b as usize] += 1;
    }
    let n = v.len() as f64;
    counts.iter().filter(|c| **c > 0).map(|&c| {
        let p = f64::from(c) / n;
        -p * p.log2()
    }).sum()
}

/// A random-looking credential: 20 bytes or more, letters and digits, not a UUID, not a path, and enough bits per byte: 3.5, which
/// keeps words, dotted names and paths out and lets random base64 and API keys through. Hexadecimal digits alone have at most
/// 4 bits, and nearly one random key of 32 in five stays below 3.5; no word, name or path is made of them alone, so there 2.6 is
/// enough (one random value of 20 in some 4,000 is below, of 32 fewer than one in 100,000). A longer value is judged by its first kilobyte.
pub(crate) fn high_entropy(v: &[u8]) -> bool {
    // The full stop of a sentence and the like behind the digits are none of the key.
    let digits = &v[..v.iter().rposition(|c| !matches!(c, b'.' | b'=' | b'-' | b'_' | b'~')).map_or(0, |i| i + 1)];
    let (v, least) = if digits.iter().all(u8::is_ascii_hexdigit) { (digits, 2.6) } else { (v, 3.5) };
    v.len() >= 20
        && v.iter().any(u8::is_ascii_alphabetic)
        && v.iter().any(u8::is_ascii_digit)
        && !is_uuid(v)
        && !path_like(v)
        && !option(v)
        && entropy(&v[..v.len().min(1024)]) >= least
}

fn is_uuid(v: &[u8]) -> bool {
    v.len() == 36
        && v.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

/// A value that is a path. One in 64 random base64 values starts with `/`, so that alone says nothing: the value must
/// stand below a standard directory ([`system_path`]), or every part between its slashes must look like a name
/// ([`name_runs`]). Where capitals occur and no variable does, the runs of letters must also be four characters long on
/// average. Of random base64 values of 16 to 23 characters that start with `/`, one in some 3,000 still passes for a path,
/// of those from 32 characters on about one in a million.
fn path_like(v: &[u8]) -> bool {
    let v = &*plain_slashes(v);
    if v.starts_with(b"./") || v.starts_with(b"../") || v.starts_with(b"~/")
        || (v.len() > 2 && v[0].is_ascii_alphabetic() && v[1] == b':' && (v[2] == b'\\' || v[2] == b'/'))
    {
        return true;
    }
    let Some(rest) = v.strip_prefix(b"/") else { return false };
    let rest = rest.strip_suffix(b"/").unwrap_or(rest);
    if system_path(v) {
        return true;
    }
    let mut runs = 0;
    for segment in rest.split(|c| *c == b'/') {
        match name_runs(segment) {
            Some(n) => runs += n,
            None => return false,
        }
    }
    let letters = rest.iter().filter(|c| c.is_ascii_alphabetic()).count();
    (rest.contains(&b'/') || !rest.iter().any(u8::is_ascii_digit))
        && (letters >= 4 * runs || rest.contains(&b'{') || !rest.iter().any(u8::is_ascii_uppercase))
}

/// `\/` is how JSON may write `/`.
fn plain_slashes(v: &[u8]) -> Cow<'_, [u8]> {
    if !contains(v, b"\\/") {
        return Cow::Borrowed(v);
    }
    let mut out = Vec::with_capacity(v.len());
    for (i, c) in v.iter().enumerate() {
        if !(*c == b'\\' && v.get(i + 1) == Some(&b'/')) {
            out.push(*c);
        }
    }
    Cow::Owned(out)
}

/// A directory or file name as people and programs write them: words joined by `.`, `_`, `-`, `@` or a variable's braces,
/// each made of at most four runs. A run is two or more lower-case letters, a capital and lower-case letters, two or more
/// capitals; digits may end one of them. A word may also be a number, or one letter with up to two digits (`v1`). Random
/// text (`k3Jf9`) breaks this soon. Returns the number of runs, `None` for anything else.
pub(crate) fn name_runs(segment: &[u8]) -> Option<usize> {
    let (mut words, mut total) = (0, 0);
    for word in segment.split(|c| matches!(c, b'.' | b'_' | b'-' | b'@' | b'$' | b'{' | b'}' | b'%')).filter(|w| !w.is_empty()) {
        words += 1;
        if word[0].is_ascii_alphabetic() && word.len() <= 3 && word[1..].iter().all(u8::is_ascii_digit) {
            continue;
        }
        if word.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let (mut i, mut runs, mut numbers) = (0, 0, 0);
        while i < word.len() {
            let count = |from: usize, f: fn(&u8) -> bool| word[from..].iter().take_while(|c| f(c)).count();
            let capitals = count(i, u8::is_ascii_uppercase);
            let lower = count(i + capitals, u8::is_ascii_lowercase);
            if !matches!((capitals, lower), (0, 2..) | (1, 1..) | (2.., 0)) {
                return None;
            }
            let digits = count(i + capitals + lower, u8::is_ascii_digit);
            i += capitals + lower + digits;
            runs += 1;
            numbers += usize::from(digits > 0);
        }
        if runs > 4 || numbers > 1 {
            return None;
        }
        total += runs;
    }
    (words > 0).then_some(total)
}

/// A path below a standard directory (`password: /run/secrets/db`). The only paths that `config.password` drops, because
/// people do choose passwords that start with `/`. The names have three letters or more and the slash behind them, so a
/// random value meets one with a probability below 1 in 10^6.
fn system_path(v: &[u8]) -> bool {
    const ROOTS: &[&[u8]] = &[
        b"/etc/", b"/run/", b"/var/", b"/usr/", b"/home/", b"/root/", b"/opt/", b"/srv/", b"/proc/", b"/dev/", b"/tmp/", b"/sys/",
        b"/mnt/", b"/media/", b"/boot/", b"/lib/", b"/bin/", b"/sbin/", b"/nix/", b"/snap/", b"/Users/", b"/Library/", b"/Applications/",
        b"/Volumes/", b"/private/", b"/app/", b"/data/", b"/secrets/", b"/config/", b"/vault/",
    ];
    ROOTS.iter().any(|r| v.starts_with(r))
}

/// A PowerShell variable with its scope (`$env:DB_PASSWORD`, `$script:pw`) or a member of one (`$cred.Password`), as a
/// whole. Narrower than [`powershell_expression`], because a password in a file may start with `$`: the scope must be one
/// PowerShell has, and the names before and behind a dot hold no digit.
fn variable_reference(v: &[u8]) -> bool {
    const SCOPES: &[&[u8]] = &[b"env", b"script", b"global", b"local", b"private", b"using", b"variable"];
    let Some(rest) = v.strip_prefix(b"$") else { return false };
    let name = |n: &[u8]| !n.is_empty() && !n[0].is_ascii_digit() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    if let Some(i) = rest.iter().position(|c| *c == b':') {
        return SCOPES.iter().any(|s| rest[..i].eq_ignore_ascii_case(s)) && name(&rest[i + 1..]);
    }
    rest.contains(&b'.') && rest.split(|c| *c == b'.').all(|n| name(n) && !n.iter().any(u8::is_ascii_digit))
}

/// `PWD={db_password}`: the braces of a template, not those with which ODBC quotes a value. Only a name that ends with a
/// word for a password; `{abc123}` is a quoted password. A driver needs the braces only around special characters, so
/// `{password}` is a name here, although `password` without braces is reported as a weak password.
fn braced_name(whole: &[u8], v: &[u8]) -> bool {
    const LAST: &[&[u8]] = &[b"password", b"passwd", b"passphrase", b"pass", b"pwd", b"pw"];
    v.iter().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.'))
        && LAST.iter().any(|w| v.len() >= w.len() && v[v.len() - w.len()..].eq_ignore_ascii_case(w))
        && memchr::memmem::find_iter(whole, v).any(|i| i > 0 && whole[i - 1] == b'{' && whole.get(i + v.len()) == Some(&b'}'))
}

/// A value that says where a key is, as opposed to the key: a path that starts with a variable (`$dir/ca.key`, systemd's
/// `%d/name`), a file name of a key or certificate (`tls-server.key`), a PKCS#11 URI without a PIN, or the `id=…,src=…`
/// list with which podman and docker name a secret.
fn key_reference(v: &[u8]) -> bool {
    const FILES: &[&[u8]] = &[b".pem", b".key", b".crt", b".cer", b".der", b".p12", b".pfx", b".jks"];
    let variable = match v {
        [b'$', rest @ ..] => {
            let name = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
            name > 0 && rest.get(name) == Some(&b'/')
        }
        [b'%', c, b'/', ..] => c.is_ascii_alphabetic(),
        _ => false,
    };
    let file = FILES.iter().any(|f| v.len() > f.len() && v.ends_with(f))
        && v.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'));
    let pkcs11 = v.starts_with(b"pkcs11:") && !contains(v, b"pin-value");
    let named = [&b"id="[..], b"type=", b"source="].iter().any(|p| v.starts_with(p))
        || [&b",type="[..], b",target=", b",src="].iter().any(|p| contains(v, p));
    variable || file || pkcs11 || named
}

/// A text file named by small letters (`-passphrase passphrase.txt`).
fn text_file(v: &[u8]) -> bool {
    v.strip_suffix(b".txt").is_some_and(|n| !n.is_empty() && n.iter().all(|c| c.is_ascii_lowercase() || matches!(c, b'_' | b'-' | b'.' | b'/')))
}

/// Whether `r` is a Go type followed by `=` (`Token = …`, `*pkg.Token = …`, `[]byte = …`): the rest of `var name Type = …`.
fn go_type_then_assignment(r: &[u8]) -> bool {
    let n = r.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'*' | b'[' | b']')).count();
    let after = r[n..].trim_ascii_start();
    n > 0 && r[..n].iter().any(u8::is_ascii_alphabetic) && after.starts_with(b"=") && !after.starts_with(b"==")
}

/// An assignment as the `config.*` rules capture it in `k`.
struct Assignment<'a> {
    /// Whether a keyword of a programming language stands before the key (`let`, `const`, `pub`).
    declared: bool,
    key: &'a [u8],
    /// Whether `:` joins key and value: what follows a key of source code there is mostly a type.
    colon: bool,
    /// Whether the value is neither quoted nor a literal in a constructor.
    bare: bool,
    /// Whether `*` stands before the key (`char *token = "…"`, `*token = value`).
    pointer: bool,
    /// What stands between the separator and the first quote, when that shows a literal only source code has: a type
    /// (`&str = `), a prefix (`b`), nothing before a backtick. `None` for a plain literal and one in a constructor.
    literal: Option<(&'a [u8], u8)>,
}

impl<'a> Assignment<'a> {
    fn of(k: &'a [u8], value: &[u8]) -> Assignment<'a> {
        const KEYWORDS: &[&[u8]] = &[b"let", b"const", b"var", b"val", b"mut", b"static", b"pub"];
        let pointer = k.starts_with(b"*");
        let (mut rest, mut declared) = (&k[usize::from(pointer)..], false);
        while let Some(i) = rest.iter().position(u8::is_ascii_whitespace) {
            if !KEYWORDS.contains(&&rest[..i]) {
                break;
            }
            (rest, declared) = (rest[i..].trim_ascii_start(), true);
        }
        let end = if rest.len() > 7 && rest[..7].eq_ignore_ascii_case(b"pkcs11:") {
            rest.len()
        } else {
            rest.iter().position(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))).unwrap_or(rest.len())
        };
        let (key, rest) = rest.split_at(end);
        // Go declares the type behind the name with a space (`var token Token = parser`, job-txin): read as `token: Token =
        // parser`, so that the type is not taken for the key of an assignment.
        let go = declared && rest.first().is_some_and(u8::is_ascii_whitespace) && go_type_then_assignment(rest.trim_ascii_start());
        let rest = rest.strip_prefix(b"\"").or_else(|| rest.strip_prefix(b"'")).unwrap_or(rest).trim_ascii_start();
        let colon = go || rest.starts_with(b":") && !rest.starts_with(b":=");
        let separator = rest.iter().take_while(|c| matches!(c, b':' | b'=' | b'>')).count();
        // A bare value may start with one of these itself (`token==other`).
        let own = value.iter().take_while(|c| matches!(c, b':' | b'=' | b'>')).count();
        let separator = separator.saturating_sub(own).max(separator.min(1));
        // After `:` the value itself may start with `:` (`password: :x`), but not without a space in between.
        let rest = rest[if go { 0 } else if colon { 1 } else { separator.min(2) }..].trim_ascii_start();
        // `password: Summer = "Summer"`: the type is not the value. Behind a bare value after `:` stands at most a comment.
        let behind = rest.strip_prefix(value).map(|r| r.strip_prefix(b",").unwrap_or(r).trim_ascii_start());
        let bare = behind.is_some_and(|r| !colon || r.is_empty() || r.starts_with(b"#"));
        // `let token: Token = parser`: a bare value behind a type. Key and value are joined by the `=`.
        let typed = declared && colon && !bare && {
            let after = rest.iter().rev().take_while(|c| c.is_ascii_whitespace() || matches!(c, b',' | b';')).count();
            rest[..rest.len() - after].strip_suffix(value).is_some_and(|r| r.trim_ascii_end().ends_with(b"="))
        };
        let (bare, colon) = (bare || typed, colon && !typed);
        let quote = rest.iter().position(|c| matches!(c, b'"' | b'\'' | b'`')).filter(|_| !bare);
        let literal = quote.map(|i| (&rest[..i], rest[i])).filter(|(head, q)| !head.ends_with(b"(") && !(head.is_empty() && *q != b'`'));
        Assignment { declared, key, colon, bare, pointer, literal }
    }

    /// Whether a literal behind a type or with a prefix is none of a credential. Constants of source code often hold the
    /// name of something instead; counted on 2026-12-16 in the cargo registry:
    /// - an object identifier (`szOID_USER_PASSWORD: &str = "2.5.4.35"`);
    /// - the name of the constant itself, in two words or more (`LN_userPassword = b"userPassword\0"`). One word stays a value,
    ///   because `PASSWORD: &str = "password"` is a weak password as often;
    /// - a text put together from variables, with fewer than eight letters and digits of its own (`` `file:${name}` ``).
    ///
    /// A plain `key = "…"` is judged as before: in a configuration file any of these can be the password.
    fn names_no_value(&self, v: &[u8]) -> bool {
        let Some((head, quote)) = self.literal else { return false };
        if quote == b'`' && v.iter().any(u8::is_ascii_whitespace) {
            return !spaced_literal(v, self.declared || !head.is_empty());
        }
        let numbers = v.split(|c| *c == b'.').filter(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit)).count();
        if numbers >= 4 && v.split(|c| *c == b'.').count() == numbers {
            return true;
        }
        let name = v.strip_suffix(b"\\0").unwrap_or(v);
        let words = name.windows(2).any(|w| matches!(w[0], b'_' | b'-') || w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
        let plain = |n: &[u8]| n.iter().filter(|c| c.is_ascii_alphanumeric()).map(u8::to_ascii_lowercase).collect::<Vec<u8>>();
        if words && name.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) && plain(self.key).ends_with(&plain(name)) {
            return true;
        }
        let interpolated = quote == b'`' || matches!(head.last(), Some(b'f' | b'F' | b'$')) || head.ends_with(b"$@");
        interpolated && own_text(v, if quote == b'`' { b"${" } else { b"{" }).is_some_and(|n| n < 8)
    }
}

/// Whether a bare value is a type, an expression or a call of source code, by its shape. Agents read source code through
/// the redactor, and `token: [REDACTED:token:1]` in the place of `token: Token![=]` makes it unreadable for them. A quoted
/// literal never counts as code. What could also be a password in a configuration file stays a value: one word
/// (`token = parser`, `password: Summer`, `token: Avx2`), a number, a name in capitals (`CHANGE_ME_NOW`).
///
/// Measured on 2026-12-16 as hits of the three `config.*` assignment rules on bare values: 7637 before and 1092 after on
/// the crates in the cargo registry (1 GB), 1492 and 447 on the project's `node_modules`, 98 and 32 on Python's standard
/// library. No hit on a quoted literal was lost.
fn source_code(a: &Assignment<'_>, v: &[u8], password: bool) -> bool {
    if !a.bare {
        return false;
    }
    // `*token = value;` writes through a pointer: an expression of names, or a number. `*Password: x` and `*password=Summer2024`
    // are text with a mark in front.
    if a.pointer && !a.colon {
        let v = trim_statement(v);
        let expression = Path::read(without_operators(v)).is_some_and(|p| {
            continues_as_code(p.rest) && !(p.names == 1 && p.rest.is_empty() && p.last.iter().any(u8::is_ascii_digit))
        });
        if expression || v.iter().all(u8::is_ascii_digit) {
            return true;
        }
    }
    let member = a.key.starts_with(b"self.") || a.key.starts_with(b"this.");
    // `let token = parser`, `pub token: Token`, `this.token = token`: no language here has a bare literal of letters.
    // What stands behind the names must be code too, and one word with a digit behind `:` is as well a value in prose
    // (`static password: Summer2024`).
    if (a.declared || member)
        && Path::read(without_operators(v)).is_some_and(|p| {
            // `Summer.2024` and `Welcome!` are as well a value in prose.
            let prose = p.last.iter().any(u8::is_ascii_digit) || p.rest == b"!" || matches!(p.rest, [b'.', c, ..] if c.is_ascii_digit());
            continues_as_code(p.rest) && !(a.colon && p.names == 1 && prose)
        })
    {
        return true;
    }
    if names_of_code(a, v) {
        return true;
    }
    // The end of the call, list or block around the assignment: `f(password=None):`.
    let inner = trim_closers(v);
    if inner.len() < v.len() && !inner.is_empty() && (is_placeholder(inner) || is_word(inner)) {
        return true;
    }
    code_shape(v) || a.colon && type_name(inner, password)
}

/// `v` without the `;` that ends a statement.
fn trim_statement(v: &[u8]) -> &[u8] {
    v.strip_suffix(b";").unwrap_or(v)
}

/// How many operands and arguments of an expression are read, one within the other or one behind the other. A longer one is a
/// value: each is a step deeper into the stack, and a remote command decides how many there are.
const MAX_OPERANDS: u8 = 8;

/// Whether `rest`, what follows the names at the start of a value, is the syntax of an expression: nothing, a call or an index
/// ([`bracket_of_code`]), the end of the text around it, or an operator between two operands.
fn continues_as_code(rest: &[u8]) -> bool {
    expression_goes_on(rest, MAX_OPERANDS)
}

/// [`continues_as_code`] with at most `left` more operands.
fn expression_goes_on(rest: &[u8], left: u8) -> bool {
    let Some(left) = left.checked_sub(1) else { return false };
    let rest = trim_statement(rest);
    trim_closers(rest).is_empty()
        || match rest[0] {
            b'(' | b'[' => arguments_of_code(rest, left),
            b'<' | b'{' | b'.' => true,
            // `!=`, `==`, `||`, `&&`, `+x`, `, y`, `)?`.
            b'!' | b'=' | b'|' | b'&' | b'+' | b'-' | b'*' | b'?' | b',' | b')' | b']' | b'}' | b':' | b'/' => {
                let operand = rest.iter().take(3).take_while(|c| !c.is_ascii_alphanumeric() && **c != b'_').count();
                operand == rest.len() || operand > 1 && rest[0] != b'!' || rest.starts_with(b"!=")
                    || rest[0] != b'!' && Path::read(&rest[operand..]).is_some_and(|p| {
                        expression_goes_on(p.rest, left) && !p.last.iter().any(u8::is_ascii_digit)
                    })
            }
            _ => false,
        }
}

/// Whether `rest`, which starts with `(` or `[`, goes on like the arguments of a call or an index: it ends there (a quote or a
/// space cut the value off), it is closed at once, or its first argument is a name or a small number followed by more code.
fn bracket_of_code(rest: &[u8]) -> bool {
    arguments_of_code(rest, MAX_OPERANDS)
}

/// [`bracket_of_code`] with at most `left` more operands.
fn arguments_of_code(rest: &[u8], left: u8) -> bool {
    let inner = &rest[1..];
    let argument = &inner[inner.iter().take_while(|c| matches!(c, b'&' | b'*' | b'$' | b'(' | b'[')).count()..];
    let Some(first) = argument.first() else { return true };
    if matches!(first, b')' | b']' | b'{') {
        return true;
    }
    // A slice (`[:-1]`, `[2:]`).
    if rest[0] == b'[' && inner.iter().position(|c| *c == b']').is_some_and(|i| {
        inner[..i].contains(&b':') && i <= 8 && inner[..i].iter().all(|c| c.is_ascii_digit() || matches!(c, b':' | b'-'))
    }) || inner.starts_with(b"-1]") {
        return true;
    }
    let digits = argument.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        return digits <= 3 && argument.get(digits).is_none_or(|c| matches!(c, b')' | b']' | b','));
    }
    Path::read(argument).is_some_and(|p| expression_goes_on(p.rest, left))
}

/// The other shapes of an expression that a bare value may have, whatever stands before the key:
/// - a call or an index of a name (`getenv(`, `os.environ[`, `input()`);
/// - names in small letters joined by dots (`settings.db_password`), unless the key is written as a variable of the environment is
///   (`DB_PASSWORD=correct.horse.battery`);
/// - the same behind an opening bracket or a cast (`(self.token`, `[args.token]`, `(char*)malloc(`);
/// - what a pointer or an alias names (`*other`, `*default_token` of YAML);
/// - a comparison (`==other`) or a version (`==1.2.0`);
/// - a function of C++ (`[&](const`).
fn names_of_code(a: &Assignment<'_>, v: &[u8]) -> bool {
    let v = trim_statement(v);
    let plain = |n: &[u8]| !n.is_empty() && n.iter().all(|c| c.is_ascii_lowercase() || *c == b'_');
    if let Some(operand) = v.strip_prefix(b"=") {
        let operand = operand.strip_prefix(b"=").unwrap_or(operand);
        return Path::read(operand).is_some_and(|p| continues_as_code(p.rest) && !p.last.iter().any(u8::is_ascii_digit))
            || operand.contains(&b'.') && operand.iter().all(|c| c.is_ascii_digit() || *c == b'.');
    }
    if let Some(name) = v.strip_prefix(b"*") {
        return plain(name.strip_prefix(b"*").unwrap_or(name));
    }
    if v.starts_with(b"[&](") || v.starts_with(b"[=](") {
        return true;
    }
    let inner = &v[v.iter().take_while(|c| matches!(c, b'(' | b'[')).count()..];
    let bracketed = inner.len() < v.len();
    if bracketed {
        // A cast: a type, `*`, the closing bracket and what is cast.
        if let Some(i) = inner.iter().position(|c| *c == b')') {
            let kind = &inner[..i - inner[..i].iter().rev().take_while(|c| **c == b'*').count()];
            let cast = &inner[i + 1..];
            if v[0] == b'(' && Path::read(kind).is_some_and(|p| p.rest.is_empty() && !p.last.iter().any(u8::is_ascii_uppercase))
                && (is_placeholder(cast) || Path::read(cast.strip_prefix(b"$").unwrap_or(cast)).is_some_and(|p| continues_as_code(p.rest)))
            {
                return true;
            }
        }
    }
    let Some(path) = Path::read(inner) else { return false };
    let environment = !bracketed && !a.key.iter().any(u8::is_ascii_lowercase);
    // `Pass(word` in the environment: with a capital in front only what is closed, or cut off right behind the bracket.
    let call = matches!(path.rest.first(), Some(b'(' | b'[')) && bracket_of_code(path.rest) && !random_call(path.last, &path.rest[1..])
        && (!environment || path.names > 1 || path.member || path.rest.len() == 1 || path.rest.ends_with(b")"));
    // A constant or a type with its bracket: `(SEC_ERROR_BASE`, `(uint8_t`.
    let constant = bracketed && path.names == 1 && path.rest.is_empty() && path.last.contains(&b'_') && name_runs(path.last).is_some();
    let dotted = path.names >= 2
        && !environment
        && inner[..inner.len() - path.rest.len()].iter().all(|c| c.is_ascii_lowercase() || matches!(c, b'_' | b'.' | b'?' | b'-' | b'>' | b':'));
    call || constant || dotted && continues_as_code(path.rest) || bracketed && path.names >= 2 && path.member && continues_as_code(path.rest)
}

/// Whether `name(argument` is a random value with a bracket in it (`Kx7w(Tq9mLz`) and no call: one of the two is no name as people
/// write them, or both mix capitals, small letters and digits.
fn random_call(name: &[u8], argument: &[u8]) -> bool {
    let argument = &argument[..argument.iter().take_while(|c| c.is_ascii_alphanumeric()).count()];
    let mixed = |n: &[u8]| n.iter().any(u8::is_ascii_uppercase) && n.iter().any(u8::is_ascii_lowercase) && n.iter().any(u8::is_ascii_digit);
    let random = |n: &[u8]| mixed(n) && name_runs(n).is_none();
    random(name) || random(argument) || mixed(name) && mixed(argument)
}

/// Whether the text between backticks, with white space in it, holds a credential. Most are a command (`` `cat /run/pw` ``)
/// or a template (`` `Bearer ${token}` ``). A credential is:
/// - the word behind the name of a scheme (`` `Bearer x1…` ``, `` `Basic …` ``), when nothing else is there;
/// - a word with the shape of a random value anywhere ([`random_word`]), so also in a command's argument;
/// - any text without a variable behind a declaration or a type (`` const password = `correct horse` ``): JavaScript and Go
///   run no commands in backticks. Without the declaration the same text may be a command of Perl or Ruby.
fn spaced_literal(v: &[u8], declared: bool) -> bool {
    const SCHEMES: &[&[u8]] = &[b"bearer", b"basic", b"token", b"apikey", b"api-key"];
    let own = without_variables(v);
    let words: Vec<&[u8]> = own
        .split(|c| c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b',' | b';'))
        .filter(|w| !w.is_empty())
        .collect();
    if let [scheme, word] = words[..] {
        let whole = word.len() >= 8 && !word.contains(&b'$') && word.iter().any(u8::is_ascii_alphabetic) && word.iter().any(u8::is_ascii_digit);
        if whole && SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
            return true;
        }
    }
    declared && own.len() == v.len() || words.iter().any(|w| random_word(w))
}

/// Eight or more characters of a token's alphabet with capitals, small letters and digits, which are neither an option, an
/// assignment (the rules look at it by itself: `curl -d password=…`), a URL nor a path or name as people write them
/// (`Fk9Q7zX3`, not `--region=Eu1`, `Prod/DbPassword1` or `sha256sum`).
pub(crate) fn random_word(w: &[u8]) -> bool {
    w.len() >= 8
        && w[0] != b'-'
        && mixed_case(w)
        && w.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'.' | b'~' | b'-' | b'!' | b'@' | b'#' | b'%' | b':' | b'|'))
        && !contains(w, b"://")
        && !w.strip_suffix(b"==").or_else(|| w.strip_suffix(b"=")).unwrap_or(w).contains(&b'=')
        && !w.split(|c| matches!(c, b'/' | b':')).all(|s| s.is_empty() || name_runs(s).is_some())
}

/// `v` without its `${…}`; one that is not closed goes to the end.
fn without_variables(v: &[u8]) -> Vec<u8> {
    let (mut out, mut depth, mut i) = (Vec::with_capacity(v.len()), 0usize, 0);
    while i < v.len() {
        if depth == 0 && v[i..].starts_with(b"${") {
            (depth, i) = (1, i + 2);
            continue;
        }
        match v[i] {
            b'{' if depth > 0 => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            c if depth == 0 => out.push(c),
            _ => {}
        }
        i += 1;
    }
    out
}

/// The number of letters and digits outside the `open … }` of an interpolated string, `None` when it has none of those.
fn own_text(v: &[u8], open: &[u8]) -> Option<usize> {
    let (mut own, mut depth, mut found, mut i) = (0, 0usize, false, 0);
    while i < v.len() {
        if depth == 0 && v[i..].starts_with(open) {
            (depth, found, i) = (1, true, i + open.len());
            continue;
        }
        match v[i] {
            b'{' if depth > 0 => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            c if depth == 0 => own += usize::from(c.is_ascii_alphanumeric()),
            _ => {}
        }
        i += 1;
    }
    found.then_some(own)
}

/// `v` without `&`, `*` or `!` in front (`&token`, `!!options.token`).
fn without_operators(v: &[u8]) -> &[u8] {
    &v[v.iter().take(2).take_while(|c| matches!(c, b'&' | b'*' | b'!')).count()..]
}

/// `v` without the closing brackets and the punctuation at its end.
fn trim_closers(v: &[u8]) -> &[u8] {
    let n = v.iter().rev().take_while(|c| matches!(c, b')' | b']' | b'}' | b',' | b':' | b'?')).count();
    &v[..v.len() - n]
}

/// The shapes that are code whatever the key is. A value after `=` ends at its first space or quote, so a call or a generic
/// type may be cut off.
///
/// | Shape | Examples |
/// |---|---|
/// | a path of names | `syn::Token`, `::std::option::Option<`, `Token::new(x)?` |
/// | a macro of Rust | `Token![=]`, `vec![0;`, `format!(` |
/// | a generic type | `Option<String>`, `Vec<Token![:]>`, `HashMap<u8,` |
/// | a reference or pointer | `&[u8]`, `&Option<u8>`, `&mut`, `&self.token` |
/// | a primitive type | `u32`, `__be16`, `uint8_t` |
/// | a member | `options.apiKey`, `this.token,x`, `process.env.API_KEY`, `input.parse::<Token>()` |
/// | a small hexadecimal constant | `0x0004` |
/// | an entry of a generated enumeration | `9]=` (`e[e.Token=9]="Token"`) |
/// | a comment or a regular expression | `/*`, `/^[a-z]` |
fn code_shape(v: &[u8]) -> bool {
    if v.starts_with(b"/*") || v.starts_with(b"/^") {
        return true;
    }
    if let Some(hex) = v.strip_prefix(b"0x") {
        let hex = trim_closers(hex);
        return (1..=8).contains(&hex.len()) && hex.iter().all(u8::is_ascii_hexdigit);
    }
    let digits = v.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        return &v[digits..] == b"]=";
    }
    let reference = v[0] == b'&';
    let v = without_operators(v);
    if reference && (v == b"mut" || v == b"self" || slice_type(v)) {
        return true;
    }
    let Some(path) = Path::read(v) else { return false };
    let rest = path.rest;
    let ends = trim_closers(rest).is_empty();
    if path.scoped {
        return ends || matches!(rest[0], b'(' | b'<' | b'{' | b'[' | b'!' | b',' | b'.' | b')' | b'?' | b':' | b'&' | b'|' | b'+');
    }
    if rest.starts_with(b"<") {
        return generic(path.last, rest) && (path.last[0].is_ascii_uppercase() || contains(rest, b">("));
    }
    if rest.starts_with(b"![") || rest.starts_with(b"!(") || rest.starts_with(b"!{") {
        return path.names == 1 && (path.last == b"Token" || path.last.iter().all(|c| c.is_ascii_lowercase() || *c == b'_'));
    }
    if path.names == 1 {
        return ends && primitive(path.last) || reference && ends && (credential_name(path.last) || primitive(path.last));
    }
    let operator = ends || rest.starts_with(b"!=") || matches!(rest[0], b',' | b')' | b']' | b'}' | b'?' | b'|' | b'&' | b'=' | b'[' | b'(' | b'<' | b'+');
    let constant = path.environment && path.last.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_');
    operator && (constant || path.own || path.member && credential_name(path.last))
}

/// Names joined by `::`, `.`, `?.` or `->` at the start of a value.
struct Path<'a> {
    names: usize,
    last: &'a [u8],
    /// Joined by `::` at least once, or started with it.
    scoped: bool,
    /// Starts with `this.`, `self.`.
    own: bool,
    /// Starts with a lower-case letter or `_`, as a variable does.
    member: bool,
    /// Contains `env.`.
    environment: bool,
    rest: &'a [u8],
}

impl<'a> Path<'a> {
    fn read(v: &'a [u8]) -> Option<Path<'a>> {
        let mut rest = v.strip_prefix(b"::").unwrap_or(v);
        let mut path = Path { names: 0, last: b"", scoped: rest.len() < v.len(), own: false, member: false, environment: false, rest };
        loop {
            let n = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
            let name = &rest[..n];
            if !plain_name(name) {
                return None;
            }
            path.own |= path.names == 0 && matches!(name, b"this" | b"self");
            path.member |= path.names == 0 && !name[0].is_ascii_uppercase();
            path.environment |= name == b"env";
            path.names += 1;
            path.last = name;
            rest = &rest[n..];
            path.rest = rest;
            let joint = [&b"::"[..], b"?.", b"->", b"."].into_iter().find(|j| rest.starts_with(j));
            let Some(joint) = joint else { return Some(path) };
            let next = rest[joint.len()..].first();
            if joint == b"::" {
                path.scoped = true;
                // `name::<T>` and a path cut off behind `::`.
                if !next.is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') {
                    return Some(path);
                }
            } else if !next.is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') {
                return Some(path);
            }
            rest = &rest[joint.len()..];
        }
    }
}

/// An identifier as people write them, as opposed to a piece of a random value that happens to hold no other character: it
/// does not start with a digit and goes from a digit to a letter at most once (`sha2_256`, `x509Key`).
fn plain_name(n: &[u8]) -> bool {
    !n.is_empty()
        && !n[0].is_ascii_digit()
        && n.len() <= 64
        && n.windows(2).filter(|w| w[0].is_ascii_digit() && w[1].is_ascii_alphabetic()).count() <= 1
}

/// `[u8]`, `[u8;32]`: a slice or an array behind `&`.
fn slice_type(v: &[u8]) -> bool {
    v.strip_prefix(b"[").is_some_and(|i| {
        i.first().is_some_and(u8::is_ascii_alphabetic) && i.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b';' | b']' | b')' | b',' | b'<' | b'>'))
            && i.contains(&b']')
    })
}

/// `name<…`: closed again, or cut off behind a type that every program uses.
fn generic(name: &[u8], rest: &[u8]) -> bool {
    const KNOWN: &[&[u8]] = &[
        b"Option", b"Vec", b"Result", b"Box", b"Arc", b"Rc", b"Cow", b"HashMap", b"BTreeMap", b"HashSet", b"Mutex", b"RwLock", b"PhantomData",
        b"Promise", b"Array", b"Map", b"Set", b"Record", b"Partial", b"Readonly", b"Ref", b"List", b"Dictionary", b"Punctuated",
    ];
    let inside = rest.get(1).is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'&' | b'_' | b'(' | b'[' | b'{' | b':'));
    let closed = trim_closers(rest).ends_with(b">") || [&b">("[..], b">::", b">{"].iter().any(|e| contains(rest, e));
    inside && closed || KNOWN.contains(&name)
}

/// The number types of Rust, C and the Linux kernel. The other primitive types are in `placeholder::NAMES`.
fn primitive(n: &[u8]) -> bool {
    let n = n.strip_prefix(b"__").unwrap_or(n);
    let n = n.strip_suffix(b"_t").unwrap_or(n);
    let letters = n.iter().take_while(|c| c.is_ascii_lowercase()).count();
    matches!(&n[..letters], b"u" | b"i" | b"f" | b"s" | b"int" | b"uint" | b"float" | b"le" | b"be")
        && matches!(&n[letters..], b"8" | b"16" | b"32" | b"64" | b"128")
}

/// The last word of a name in camel case or with `_` is one for a credential (`authToken`, `api_key`, `DB_PASSWORD`).
fn credential_name(n: &[u8]) -> bool {
    const LAST: &[&[u8]] = &[b"token", b"tokens", b"key", b"secret", b"password", b"passwd", b"passphrase", b"credential", b"credentials"];
    LAST.iter().any(|w| {
        let Some(i) = n.len().checked_sub(w.len()) else { return false };
        n[i..].eq_ignore_ascii_case(w) && (i == 0 || n[i - 1] == b'_' || n[i].is_ascii_uppercase())
    })
}

/// A type after `:` that names itself one: words with capitals, the last one a word for a kind of data
/// (`token: AccessToken`, `secret: SecretString`), or `Token` and `Credentials` alone. Not behind a first word with which
/// people build weak passwords (`TestToken`, `MasterKey`), and for a password only words that do not name a credential.
fn type_name(v: &[u8], password: bool) -> bool {
    const ALONE: &[&[u8]] = &[b"Token", b"Credentials", b"Credential"];
    const DATA: &[&[u8]] = &[
        b"String", b"Str", b"Stream", b"Kind", b"Type", b"Config", b"Provider", b"Options", b"Option", b"Bytes", b"Buffer", b"Handle", b"Source",
        b"Store", b"Info", b"Builder", b"Error", b"Set", b"Ref", b"Value", b"Callback", b"Hash", b"Input", b"Params",
    ];
    const CREDENTIAL: &[&[u8]] = &[b"Token", b"Tokens", b"Key", b"Credentials", b"Credential", b"Id"];
    const WEAK_FIRST: &[&[u8]] = &[
        b"My", b"Your", b"Our", b"The", b"Test", b"Admin", b"Master", b"Root", b"Super", b"Top", b"User", b"Demo", b"Dev", b"Prod", b"New",
        b"Default", b"Some", b"Change", b"Secure", b"Strong", b"Example",
    ];
    if !password && ALONE.contains(&v) {
        return true;
    }
    if !v[..v.len().min(1)].iter().all(u8::is_ascii_uppercase) || !v.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    let first = 1 + v.iter().skip(1).take_while(|c| c.is_ascii_lowercase()).count();
    let Some(last) = v.iter().rposition(u8::is_ascii_uppercase).filter(|i| *i > 0) else { return false };
    !WEAK_FIRST.contains(&&v[..first]) && (DATA.contains(&&v[last..]) || !password && CREDENTIAL.contains(&&v[last..]))
}

/// A long command-line option: `--`, lower-case letters, then nothing, `-` or `=`.
fn option(v: &[u8]) -> bool {
    let Some(rest) = v.strip_prefix(b"--") else { return false };
    let word = rest.iter().take_while(|c| c.is_ascii_lowercase()).count();
    word >= 2 && matches!(rest.get(word), None | Some(b'-' | b'='))
}

/// What stands behind a key without being its value:
/// - the next option in usage text (`--key-pass= --ca`), only when the key is an option too;
/// - the closing half of an optional argument (`[--password=STRING]`);
/// - the name of an environment variable (`secret_key = S3_SECRET_KEY`): upper-case words joined by `_`, the last one a
///   credential word;
/// - a word of documentation or code (`placeholder::is_word`).
fn no_value(key: &[u8], v: &[u8]) -> bool {
    const LAST: &[&[u8]] = &[b"KEY", b"TOKEN", b"SECRET", b"PASSWORD", b"PASSWD", b"PASS", b"PASSPHRASE"];
    let usage = v.strip_suffix(b"]").is_some_and(|w| w.len() >= 2 && w.iter().all(|c| c.is_ascii_uppercase() || *c == b'_'));
    let mut words = v.rsplit(|c| *c == b'_');
    let variable = words.next().is_some_and(|w| LAST.contains(&w))
        && v.contains(&b'_')
        && v[0].is_ascii_uppercase()
        && words.all(|w| !w.is_empty() && w.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
    key.starts_with(b"-") && option(v) || usage || variable || is_word(v)
}

/// `nsswitch.conf` sources: `passwd: files` is a database lookup order, not a password. Only behind that file's own keys: under
/// any other name the same word is a weak password. `grep` puts the file's name in front of a line of context.
fn nsswitch_source(a: &Assignment<'_>, v: &[u8]) -> bool {
    const SOURCES: &[&[u8]] = &[
        b"files", b"compat", b"db", b"nis", b"nisplus", b"ldap", b"sss", b"systemd", b"winbind", b"cache", b"hesiod", b"dns",
        b"mdns", b"mymachines", b"extrausers", b"altfiles",
    ];
    let key = match memchr::memmem::rfind(a.key, b"nsswitch.conf-") {
        Some(i) => &a.key[i + b"nsswitch.conf-".len()..],
        None => a.key,
    };
    // Its number, too: `nsswitch.conf-12-passwd`.
    let key = key.iter().position(|c| !c.is_ascii_digit()).filter(|n| *n > 0 && key[*n] == b'-').map_or(key, |n| &key[n + 1..]);
    a.colon && a.bare && (key == b"passwd" || key == b"passwd_compat") && SOURCES.contains(&v)
}

/// The rest of a certificate or key fingerprint (`AB:12:CD:…`, hex pairs joined by colons) that the `.pgpass` pattern reads
/// as `host:port:db:user:password` when the first pairs happen to fit. Four or more pairs: a real password is not that.
fn hex_fingerprint_tail(v: &[u8]) -> bool {
    v.len() >= 11 && v.len() % 3 == 2 && v.chunks(3).all(|c| {
        c.len() >= 2 && c[0].is_ascii_hexdigit() && c[1].is_ascii_hexdigit() && (c.len() == 2 || c[2] == b':')
    })
}

/// A key that names another object holding the secret: Helm's `existingSecret` and the names of the keys in it
/// (`existingSecretPasswordKey`), the `token=` of a PKCS#11 URI, and the settings with which systemd passes a credential on by
/// its name (`ImportCredential=`, `LoadCredential=`, `--load-credential=`). `SetCredential=<name>:<value>` does hold the secret,
/// but only with something behind the colon. The keys are compared as a whole: `asset_credential` and `existing_token` hold the
/// value itself.
fn names_other_object(k: &[u8], v: &[u8]) -> bool {
    const BY_NAME: &[&[u8]] = &[
        b"importcredential", b"loadcredential", b"loadcredentialencrypted", b"conditioncredential", b"assertcredential", b"passcredential",
    ];
    if k.len() > 7 && k[..7].eq_ignore_ascii_case(b"pkcs11:") {
        return true;
    }
    // `systemd.set_credential=` on the kernel's command line, `redis.auth.existingSecret=` behind `helm --set`.
    let last = k.rsplit(|c| *c == b'.').next().unwrap_or(k);
    if last.starts_with(b"existingSecret") || last.starts_with(b"existing_secret") || last.starts_with(b"existing-secret") {
        // The name of an object (`shop-db-7k2m9f5h`) or of a key in it (`REDIS_PASSWORD`).
        let object = v.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'));
        return object || name_runs(v).is_some();
    }
    let word: Vec<u8> = last.iter().filter(|c| c.is_ascii_alphanumeric()).map(u8::to_ascii_lowercase).collect();
    let word = word.strip_suffix(b"s").unwrap_or(&word);
    BY_NAME.contains(&word) || word == b"setcredential" && v.iter().position(|c| *c == b':').is_none_or(|i| i + 1 == v.len())
}

/// A literal value in an administrator's command or device configuration, as opposed to:
/// - a word of the sentence around the command ("enable secret command", "enable password authentication"), or the
///   `WORD` / `LINE` of Cisco's command help;
/// - a PowerShell expression (`$env:PW`, `$cred.Password`); a plain `$name` is already a placeholder. The `windows.*` rules, which
///   read PowerShell, excuse more of them ([`powershell_expression`]); elsewhere a password may start with `$` and go on with
///   anything ([`variable_reference`]);
/// - code that builds the statement (`"IDENTIFIED BY '" + pw + "'"`: the text between the quotes is `" + pw + "`).
///
/// Weak passwords (`cisco`, `public`, `password`) are not on the list: they are real credentials on a real device.
fn admin_literal(v: &[u8]) -> bool {
    const PROSE: &[&[u8]] = &[
        b"and", b"are", b"authentication", b"can", b"cmdlet", b"command", b"commands", b"directive", b"encryption", b"expiration",
        b"for", b"from", b"has", b"hashing", b"history", b"line", b"must", b"option", b"parameter", b"policies", b"policy", b"protection",
        b"prompt", b"reset", b"rotation", b"scanning", b"setting", b"should", b"strings", b"sync", b"synchronization", b"that", b"the",
        b"using", b"validation", b"value", b"was", b"when", b"will", b"with", b"without", b"word", b"writeback",
    ];
    let word = v.strip_suffix(b".").or_else(|| v.strip_suffix(b",")).unwrap_or(v);
    let concatenation = v.len() >= 2 && matches!(v[0], b'"' | b'\'') && v[v.len() - 1] == v[0];
    // `COMMUNITY` in capitals is the usage line of `com2sec` in its manual page.
    !PROSE.iter().any(|w| word.eq_ignore_ascii_case(w)) && v != b"COMMUNITY" && !variable_reference(v) && !concatenation
}

/// `$name` followed by a member, a scope or an index: `$cred.Password`, `$env:PW`, `$args[0]`.
fn powershell_expression(v: &[u8]) -> bool {
    let Some(rest) = v.strip_prefix(b"$") else { return false };
    let name = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
    name > 0
        && !rest[0].is_ascii_digit()
        && match rest.get(name) {
            Some(b'.' | b':') => rest.get(name + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_'),
            Some(b'[') => true,
            _ => false,
        }
}

/// The shape of a Cisco type 6 (AES) string: ten or more characters, at least two of them upper-case letters, so that
/// "password 6 characters" is prose.
fn cisco_type6(v: &[u8]) -> bool {
    v.len() >= 10 && v.iter().filter(|c| c.is_ascii_uppercase()).count() >= 2
}

/// `username and password …`: a sentence, not the command `username <name> password …`.
fn is_username_prose(k: &[u8]) -> bool {
    let mut words = k.split(u8::is_ascii_whitespace).filter(|w| !w.is_empty());
    words.next().is_some_and(|w| w.eq_ignore_ascii_case(b"username"))
        && words.next().is_some_and(|w| [&b"and"[..], b"or", b"&", b"/", b"with", b"+"].iter().any(|x| w.eq_ignore_ascii_case(x)))
}

/// The first part of a JWT decodes to a JSON object header.
fn jwt_header(token: &[u8]) -> bool {
    let header = token.split(|c| *c == b'.').next().unwrap_or_default();
    match base64url_decode(header) {
        Some(bytes) => {
            let trimmed: Vec<u8> = bytes.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
            trimmed.first() == Some(&b'{')
                && (contains(&trimmed, b"\"alg\"") || contains(&trimmed, b"\"typ\"") || contains(&trimmed, b"\"enc\""))
        }
        None => false,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// Decodes unpadded base64url (also accepts the standard alphabet). `None` on an invalid character.
pub(crate) fn base64url_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_words_and_random() {
        assert!(!high_entropy(b"authentication_failure_reason"));
        assert!(!high_entropy(b"123e4567-e89b-12d3-a456-426614174000"));
        assert!(high_entropy(b"Q7fK2pX9mZ4vR8tL1wN6bH3c"));
    }

    #[test]
    fn literals_of_source_code() {
        let none = |k: &str, v: &str| Assignment::of(k.as_bytes(), v.as_bytes()).names_no_value(v.as_bytes());
        for (k, v) in [
            (r#"OID_PASSWORD: &str = "1.2.840.5""#, "1.2.840.5"),
            (r#"LN_userPassword: &[u8; 13] = b"userPassword\0""#, r"userPassword\0"),
            ("token = `a:${f({b})}`", "a:${f({b})}"),
            (r#"token = f"a:{b}""#, "a:{b}"),
        ] {
            assert!(none(k, v), "{k}");
        }
        for (k, v) in [
            (r#"password = "1.2.840.5""#, "1.2.840.5"),
            (r#"user_password = "user_password""#, "user_password"),
            (r#"PASSWORD: &str = "password""#, "password"),
            (r#"IP_PASSWORD: &str = "1.2.840""#, "1.2.840"),
            ("token = `Fk9Q7zX3${b}`", "Fk9Q7zX3${b}"),
            (r#"token = b"a:{b}""#, "a:{b}"),
        ] {
            assert!(!none(k, v), "{k}");
        }
        let bare = |k: &str, v: &str| Assignment::of(k.as_bytes(), v.as_bytes()).bare;
        let key = |k: &'static str, v: &str| (Assignment::of(k.as_bytes(), v.as_bytes()).key, Assignment::of(k.as_bytes(), v.as_bytes()).colon);
        assert_eq!(key("let t: Token = parser;", "parser"), (&b"t"[..], false));
        assert_eq!(key("let t: Token", "Token"), (&b"t"[..], true));
        assert_eq!(key("var t Token = parser", "parser"), (&b"t"[..], false));
        assert!(bare("var t Token = parser", "parser") && !bare("var t Token = \"Fk9Q7zX3\"", "Fk9Q7zX3"));
        for (v, declared) in [
            ("Bearer fk9q7z3x", false), ("cat -n Fk9Q7zX3", false), ("a ${b} Fk9Q7zX3", true), ("correct horse", true), ("a $b", true),
        ] {
            assert!(spaced_literal(v.as_bytes(), declared), "{v}");
        }
        for (v, declared) in [
            ("Bearer ${a}", true), ("Bearer ${a", true), ("correct horse", false), ("Bearer reader", false), ("cat /run/x9/Pw1", false),
            ("pass show Prod/DbPassword1", false), ("a --region=Eu1Fk9Q7", false), ("curl https://Fk9Q7zX3.test", false), ("sha256sum -b", false),
            ("curl -d token=Fk9Q7zX3", false),
        ] {
            assert!(!spaced_literal(v.as_bytes(), declared), "{v}");
        }
        assert!(bare("token: Token", "Token") && bare("token: Token, # x", "Token") && bare("*token = value", "value"));
        assert!(!bare("token: Token = \"Token", "Token") && !bare("token: Tokens = \"Token", "Token"));
    }

    #[test]
    fn references_and_names_are_not_values() {
        for v in ["$dir/private/ca.key", "%d/app-key", "tls-server.key", "a/b.pem", "pkcs11:token=x;id=%01", "id=a,src=b", "app,type=env"] {
            assert!(key_reference(v.as_bytes()), "{v}");
        }
        for v in ["$dir", "%d", ".key", "a b.pem", "pkcs11:token=x?pin-value=1234", "Zx8.key9", "id", "%ab/c"] {
            assert!(!key_reference(v.as_bytes()), "{v}");
        }
        for (k, v) in [("--key-pass", "--ca"), ("--pass", "--hash=SHA-256"), ("--password", "STRING]"), ("token", "GITHUB_TOKEN"), ("key", "S3_SECRET_KEY")] {
            assert!(no_value(k.as_bytes(), v.as_bytes()), "{k} {v}");
        }
        for (k, v) in [("password", "--ca"), ("--pass", "--"), ("--pass", "--Zx8"), ("password", "PASSWORD"), ("password", "STRING"), ("key", "Zx8_KEY"), ("key", "_KEY"), ("key", "FK9Q_EXAMPLE")] {
            assert!(!no_value(k.as_bytes(), v.as_bytes()), "{k} {v}");
        }
        assert!(names_other_object(b"ImportCredential", b"x:y") && names_other_object(b"SetCredential", b"x:") && names_other_object(b"PassCredentials", b"x"));
        assert!(!names_other_object(b"SetCredential", b"x:y") && !names_other_object(b"credentials", b"x"));
    }

    #[test]
    fn paths_and_random_values_that_start_with_a_slash() {
        for v in [
            "/data/keys/app.key", "/custom/db_password", "/oauth2/token", "/token", "/api/v1/auth", "/Custom/MyApp/appSettings.json", "/keys/",
            "/x86_64-linux-gnu/lib64", "\\/home\\/fake", "\\/custom\\/db", "/run/Fk9Q7z", "./x", "~/.token", "C:\\keys", "/org/${NAME}/key",
        ] {
            assert!(path_like(v.as_bytes()), "{v}");
        }
        for v in ["/hunter2", "/Fk9Q/x7Zw3", "/k3Jf9Qz/data", "/custom/k3Jf9Qz", "//", "/", "/+abc", "a/b/c", "/runFk9", "/ab="] {
            assert!(!path_like(v.as_bytes()), "{v}");
        }
        // Random base64 behind a slash, 16 to 64 characters, counted by length / 8.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as usize
        };
        let mut dropped = [0; 9];
        for n in 0..400_000 {
            let value: Vec<u8> = std::iter::once(b'/').chain((1..16 + n % 49).map(|_| alphabet[next() % 64])).collect();
            dropped[value.len() / 8] += usize::from(path_like(&value));
        }
        assert!(dropped[2] + dropped[3] < 100 && dropped[4..].iter().sum::<usize>() < 2, "{dropped:?}");
    }

    #[test]
    fn references_to_powershell_variables() {
        for v in ["$env:DB_PASSWORD", "$ENV:PW1", "$script:pw", "$cred.Password", "$config.Db.Password"] {
            assert!(variable_reference(v.as_bytes()), "{v}");
        }
        for v in ["$Fk9:Q7z", "$env:", "$env:a-b", "$Fk9Q.x7Z", "$abc.9", "$abc.", "$6$salt$hash", "abc.def", "$env"] {
            assert!(!variable_reference(v.as_bytes()), "{v}");
        }
    }

    #[test]
    fn source_code_is_told_by_its_shape() {
        for v in [
            "syn::Token", "::std::option::Option<", "Token::new(x)?", "sha2::Sha256::digest(&key", "Token![=]", "Token![,](span)", "vec![0", "format!(",
            "Option<String>", "Vec<Token![:]>", "HashMap<u8", "Box<dyn", "&[u8]", "&[u8;32]", "&Option<u8>", "&self.token", "&auth_token", "u32", "__be16",
            "uint8_t", "options.apiKey", "this.token,x", "process.env.API_KEY", "input.parse::<Token>()?", "e?.authToken", "!!e.authToken", "0x0004",
            "9]=", "/*@__PURE__*/", "InjectionToken<Options>(",
        ] {
            assert!(code_shape(v.as_bytes()), "{v}");
        }
        for v in [
            "parser", "Summer", "Summer2024", "hunter2", "letmein", "CHANGE_ME_NOW", "&Summer", "!password", "Pass!word", "Summer![2024]", "a<b", "pass<word>",
            "john.smith1", "John.Password", "Fk9Q::x7Z3w", "9f86d081", "0x9f86d081884c7d659a", "123456", "&Fk9Q[x", "abc&def", "Zx8(Fk9)", "`hunter2`", "::", "&",
            "&&", "$Fk9Q", "/Fk9Q/x7Zw3", "//Fk9Q",
        ] {
            assert!(!code_shape(v.as_bytes()), "{v}");
        }
        for v in ["AccessToken", "SecretString", "Token", "TokenStream"] {
            assert!(type_name(v.as_bytes(), false), "{v}");
        }
        for v in ["Summer", "MyToken", "TestKey", "MasterKey", "SuperSecret", "AdminPassword", "token", "SecretKey9"] {
            assert!(!type_name(v.as_bytes(), false), "{v}");
        }
        assert!(type_name(b"PasswordHash", true) && !type_name(b"AccessToken", true) && !type_name(b"Token", true));
    }

    #[test]
    fn an_assignment_is_taken_apart() {
        let of = |k: &'static str, v: &str| {
            let a = Assignment::of(k.as_bytes(), v.as_bytes());
            (a.declared, std::str::from_utf8(a.key).unwrap(), a.colon, a.bare)
        };
        assert_eq!(of("db.password = abc", "abc"), (false, "db.password", false, true));
        assert_eq!(of("password\" : \"abc", "abc"), (false, "password", true, false));
        assert_eq!(of("let mut token: abc,", "abc"), (true, "token", true, true));
        assert_eq!(of("token := 'abc'", "abc"), (false, "token", false, false));
        assert_eq!(of("token => abc", "abc"), (false, "token", false, true));
        assert_eq!(of("password: :abc", ":abc"), (false, "password", true, true));
        assert_eq!(of("password = Some(\"abc\"", "abc"), (false, "password", false, false));
        assert_eq!(of("pkcs11:model=x;token=abc", "abc"), (false, "pkcs11:model=x;token=abc", false, false));
    }

    #[test]
    fn base64url() {
        assert_eq!(base64url_decode(b"eyJhIjoxfQ").as_deref(), Some(&b"{\"a\":1}"[..]));
    }
}
