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
//! 2. A reference to a variable or a template: `${…}`, `$(…)`, `$NAME`, `$section::name`, `$object->member` (the whole value), `%s`, `%d`, `%v`, `%(name)s`, `%NAME%`,
//!    `{{ … }}`, `{% … %}`, `{}`, `{name}`, `{one|other}`, `#{…}`, Ansible `!vault`, sops `ENC[…]`.
//! 3. A mask: the same one of `x X * # . - ? •` repeated three or more times (`xxxxx`, `########`), also with the
//!    padding of base64 (`xxxxx=`).
//! 4. One of these words, ignoring case: `redacted`, `hidden`, `masked`, `removed`, `omitted`, `data+omitted`,
//!    `null`, `none`, `nil`, `undefined`, `true`, `false`, `yes`, `no`, `on`, `off`, `required`, `optional`, `str`,
//!    `string`, `bytes`, `secretstr`, `int`, `env`, `prompt`, `stdin`, `put your unique phrase here` (the
//!    `wp-config-sample.php` default); several of these words joined by `|` (`on|off` in usage text); one HTML entity
//!    (`&quot`: the value behind it is found in the decoded copy of a whole text); or a value starting with `your_` / `your-` (`your_api_key_here`).
//! 5. Code rather than a value: starts with `=` (a comparison `==`), a call or index on an identifier (`getenv(`,
//!    `os.environ[`), a dotted lower-case identifier (`settings.db_password`), or the PowerShell cmdlet that supplies
//!    the value (`$password = ConvertTo-SecureString …`, `$password = Read-Host`; the literal after it has its own rule).
//! 6. An example value that a provider publishes in its own documentation ([`documented_example`]).
//!
//! The assignment rules (`config.*`) also drop a value that is, as a whole, a word of documentation or code ([`is_word`]).
//!
//! Not on the list, so reported: default and weak passwords such as `changeme`, `password`, `admin`, `secret`; they
//! are real credentials on a real system.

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
                && (v[2..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') || is_member(&v[1..]))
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
            if v[v.len() - 1] == b'}' && v[1..v.len() - 1].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'|')) {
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
    if CMDLETS.iter().any(|c| v.eq_ignore_ascii_case(c)) || is_identifier_call(v) || is_dotted_identifier(v) {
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
    use super::{DOCUMENTED, NAMES, documented_example, is_placeholder, is_word};

    #[test]
    fn placeholders_and_values() {
        for p in [
            "<password>", "****", "${DB_PASS}", "$(cat /run/x)", "$PASS", "%s", "%(pw)s", "%DBPASS%", "{{ vault_pw }}", "{}", "{0}",
            "xxxxx", "XXXXXXXX", "xxxxxx==", "########", "[REDACTED:password:1]", "[^ ]*", ".*", "null", "False", "!vault", "ENC[AES256_GCM,data:x]",
            "getenv(", "Read-Host", "ConvertTo-SecureString", "os.environ[", "settings.db_password", "==", "your_token_here", "*SENSITIVE*DATA*DELETED*", "•••",
            "$insta::secret", "$self->token", "on|off", "{all|private}", "&quot",
        ] {
            assert!(is_placeholder(p.as_bytes()), "{p} should be a placeholder");
        }
        for s in ["changeme", "password", "Fk9Q-EXAMPLE-7zW3", "{SSHA}Zm9vYmFy", "$6$salt$hash", "$y$j9T$salt$hash", "x9", "a.b9", "$a::9b", "$ab->", "on|Zx8", "&quote", "a|b"] {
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
