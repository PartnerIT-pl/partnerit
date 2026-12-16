//! The value checks of [`crate::rules::Check`].

use std::borrow::Cow;

use crate::placeholder::is_word;
use crate::rules::Check;

/// Whether `value` passes the rule's check. `key` is the rule's group `k`: the assignment key, for [`Check::Entropy`] the
/// first run of the value, for [`Check::ConnectionString`] the whole match.
pub(crate) fn passes(check: Check, value: &[u8], key: Option<&[u8]>) -> bool {
    match check {
        Check::None => true,
        Check::LetterAndDigit => value.iter().any(u8::is_ascii_alphabetic) && value.iter().any(u8::is_ascii_digit),
        Check::MixedCase => mixed_case(value),
        Check::OpenAiKey => mixed_case(value) && !value.starts_with(b"ant-"),
        Check::Jwt => jwt_header(value),
        Check::Entropy => high_entropy(key.unwrap_or(value)),
        Check::ConfigPassword => {
            !nsswitch_source(value)
                && !system_path(&plain_slashes(value))
                && !variable_reference(value)
                && !key.is_some_and(|k| k.eq_ignore_ascii_case(b"nopasswd") || no_value(k, value))
        }
        Check::Pgpass => !hex_fingerprint_tail(value),
        Check::ConnectionString => {
            !path_like(value) && !key_reference(value) && !variable_reference(value) && !key.is_some_and(|k| braced_name(k, value))
        }
        Check::ConfigReference => {
            !path_like(value) && !key_reference(value) && !variable_reference(value) && !key.is_some_and(|k| names_other_object(k, value) || no_value(k, value))
        }
        Check::RedisAnswer => admin_literal(value) && !redis_prompt_or_name(value),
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

/// A random-looking credential: 20 to 1024 bytes, at least 3.5 bits per byte, letters and digits, not a UUID, not a
/// path. The threshold keeps words, dotted names and paths out; random base64, hex of 32+ characters and API keys
/// are above it.
pub(crate) fn high_entropy(v: &[u8]) -> bool {
    (20..=1024).contains(&v.len())
        && v.iter().any(u8::is_ascii_alphabetic)
        && v.iter().any(u8::is_ascii_digit)
        && !is_uuid(v)
        && !path_like(v)
        && !option(v)
        && entropy(v) >= 3.5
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
fn name_runs(segment: &[u8]) -> Option<usize> {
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

/// `nsswitch.conf` sources: `passwd: files` is a database lookup order, not a password.
fn nsswitch_source(v: &[u8]) -> bool {
    const SOURCES: &[&[u8]] = &[
        b"files", b"compat", b"db", b"nis", b"nisplus", b"ldap", b"sss", b"systemd", b"winbind", b"cache", b"hesiod", b"dns",
        b"mdns", b"mymachines", b"extrausers", b"altfiles",
    ];
    SOURCES.iter().any(|s| v.eq_ignore_ascii_case(s))
}

/// The rest of a certificate or key fingerprint (`AB:12:CD:…`, hex pairs joined by colons) that the `.pgpass` pattern reads
/// as `host:port:db:user:password` when the first pairs happen to fit. Four or more pairs: a real password is not that.
fn hex_fingerprint_tail(v: &[u8]) -> bool {
    v.len() >= 11 && v.len() % 3 == 2 && v.chunks(3).all(|c| {
        c.len() >= 2 && c[0].is_ascii_hexdigit() && c[1].is_ascii_hexdigit() && (c.len() == 2 || c[2] == b':')
    })
}

/// A key that names another object holding the secret: Helm's `existingSecret` (`secretName`-like keys end elsewhere), the
/// `token=` of a PKCS#11 URI, and the settings with which systemd passes a credential on by its name
/// (`ImportCredential=`, `LoadCredential=`, `--load-credential=`). `SetCredential=<name>:<value>` does hold the secret,
/// but only with something behind the colon.
fn names_other_object(k: &[u8], v: &[u8]) -> bool {
    const BY_NAME: &[&str] = &["importcredential", "loadcredential", "conditioncredential", "assertcredential", "passcredential"];
    if k.len() >= 8 && k[..8].eq_ignore_ascii_case(b"existing") || k.len() > 7 && k[..7].eq_ignore_ascii_case(b"pkcs11:") {
        return true;
    }
    let word: String = k.iter().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase() as char).collect();
    let word = word.strip_suffix('s').unwrap_or(&word);
    BY_NAME.iter().any(|n| word.ends_with(n))
        || word.ends_with("setcredential") && v.iter().position(|c| *c == b':').is_none_or(|i| i + 1 == v.len())
}

/// A literal value in an administrator's command or device configuration, as opposed to:
/// - a word of the sentence around the command ("enable secret command", "enable password authentication"), or the
///   `WORD` / `LINE` of Cisco's command help;
/// - a PowerShell expression (`$env:PW`, `$cred.Password`, `$args[0]`); a plain `$name` is already a placeholder;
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
    !PROSE.iter().any(|w| word.eq_ignore_ascii_case(w)) && v != b"COMMUNITY" && !powershell_expression(v) && !concatenation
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
    fn base64url() {
        assert_eq!(base64url_decode(b"eyJhIjoxfQ").as_deref(), Some(&b"{\"a\":1}"[..]));
    }
}
