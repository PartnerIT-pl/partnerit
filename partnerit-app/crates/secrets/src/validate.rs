//! The value checks of [`crate::rules::Check`].

use crate::placeholder::is_word;
use crate::rules::Check;

/// Whether `value` passes the rule's check. `key` is the rule's group `k`: the assignment key, or for
/// [`Check::Entropy`] the first run of the value.
pub(crate) fn passes(check: Check, value: &[u8], key: Option<&[u8]>) -> bool {
    match check {
        Check::None => true,
        Check::LetterAndDigit => value.iter().any(u8::is_ascii_alphabetic) && value.iter().any(u8::is_ascii_digit),
        Check::MixedCase => mixed_case(value),
        Check::OpenAiKey => mixed_case(value) && !value.starts_with(b"ant-"),
        Check::Jwt => jwt_header(value),
        Check::Entropy => high_entropy(key.unwrap_or(value)),
        Check::ConfigPassword => {
            !nsswitch_source(value) && !system_path(value) && !key.is_some_and(|k| k.eq_ignore_ascii_case(b"nopasswd") || no_value(k, value))
        }
        Check::Pgpass => !hex_fingerprint_tail(value),
        Check::ConfigReference => {
            !path_like(value) && !key_reference(value) && !key.is_some_and(|k| names_other_object(k, value) || no_value(k, value))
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

fn path_like(v: &[u8]) -> bool {
    v.starts_with(b"/") || v.starts_with(b"./") || v.starts_with(b"../") || v.starts_with(b"~/")
        || (v.len() > 2 && v[0].is_ascii_alphabetic() && v[1] == b':' && (v[2] == b'\\' || v[2] == b'/'))
}

/// A path below a standard directory (`password: /run/secrets/db`). Narrower than [`path_like`], because a random password
/// may start with `/`.
fn system_path(v: &[u8]) -> bool {
    const ROOTS: &[&[u8]] = &[b"/etc/", b"/run/", b"/var/", b"/usr/", b"/home/", b"/root/", b"/opt/", b"/srv/", b"/proc/", b"/dev/", b"/tmp/"];
    ROOTS.iter().any(|r| v.starts_with(r))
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
    !PROSE.iter().any(|w| word.eq_ignore_ascii_case(w)) && !powershell_expression(v) && !concatenation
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
    fn base64url() {
        assert_eq!(base64url_decode(b"eyJhIjoxfQ").as_deref(), Some(&b"{\"a\":1}"[..]));
    }
}
