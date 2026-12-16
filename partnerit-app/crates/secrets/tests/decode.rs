//! Secrets written with escapes, in UTF-16 or in base64: found, hidden whole, and nothing else changes.

mod common;

use common::expand;
use partnerit_secrets::{command_secret, redact, scan, scan_bytes, CommandShell};

/// The redacted text and the rules.
fn redacted(text: &str) -> (String, Vec<&'static str>) {
    let r = redact(text);
    assert_eq!(redact(&r.text).text, r.text, "redacting twice changes {text}");
    (r.text, r.hits.iter().map(|h| h.rule.id()).collect())
}

const PASSWORD: &str = "text.secret.config.password";
const URL: &str = "text.secret.url.password";

#[test]
fn escaped_secrets_are_hidden_whole() {
    for (text, expected, rule) in [
        // PHP and Windows PowerShell.
        (r#"{"u":"https:\/\/fake:Fk9Q\u0026EXAMPLE@db.example.test\/x"}"#, r#"{"u":"https:\/\/fake:[REDACTED:password:1]@db.example.test\/x"}"#, URL),
        (r#"{"x":"\u003cPassword\u003eFk9Q\u0027EXAMPLE\u003c/Password\u003e"}"#, r#"{"x":"\u003cPassword\u003e[REDACTED:password:1]\u003c/Password\u003e"}"#, "text.secret.windows.unattend"),
        (r#"{"u":"https:\/\/fake:\ud83d\ude00Fk9Q-EXAMPLE\ud83d\ude00@h\/"}"#, r#"{"u":"https:\/\/fake:[REDACTED:password:1]@h\/"}"#, URL),
        // Files and documents inside a JSON string.
        (r#"{"f": "user: a\npassword: Fk9Q-EXAMPLE-7\nhost: b\n"}"#, r#"{"f": "user: a\npassword: [REDACTED:password:1]\nhost: b\n"}"#, PASSWORD),
        (r#"{"f": "user: a\npassword: Fk9Q-EXAMPLE-7"}"#, r#"{"f": "user: a\npassword: [REDACTED:password:1]"}"#, PASSWORD),
        (r#"{"f":"db:5432:app:a:Fk9Q-EXAMPLE-7\n"}"#, r#"{"f":"db:5432:app:a:[REDACTED:password:1]\n"}"#, "text.secret.config.pgpass"),
        (r#"{"SecretString": "{\"username\":\"a\",\"password\":\"Fk9Q EXAMPLE\"}"}"#, r#"{"SecretString": "{\"username\":\"a\",\"password\":\"[REDACTED:password:1]\"}"}"#, PASSWORD),
        (
            r#"{"last-applied": "{\"data\":{\"k\":\"RmFrZQ==\"},\"kind\":\"Secret\"}\n"}"#,
            r#"{"last-applied": "{\"data\":{\"k\":\"[REDACTED:kubernetes-secret:1]\"},\"kind\":\"Secret\"}\n"}"#,
            "text.secret.kubernetes.secret-data",
        ),
        // HTML and XML.
        ("&quot;password&quot;: &quot;Fk9Q-EXAMPLE&quot;", "&quot;password&quot;: &quot;[REDACTED:password:1]&quot;", PASSWORD),
        ("&#60;Password&#x3E;Fk9Q-EXAMPLE&#x3c;/Password>", "&#60;Password&#x3E;[REDACTED:password:1]&#x3c;/Password>", "text.secret.windows.unattend"),
    ] {
        assert_eq!(redacted(text), (expected.to_string(), vec![rule]), "{text}");
    }
}

#[test]
fn a_catalog_rule_finds_an_escaped_value() {
    let token = format!("do{}_v1_{}", "o", "3f2a9c1b7d4e5c06".repeat(4));
    let plain = scan(&token);
    let escaped = token.replace('_', r"\u005f");
    let text = format!("x {escaped} y");
    assert!(scan(&escaped.replace("u005f", "x5f")).is_empty());
    let hits = scan(&text);
    assert_eq!((hits.len(), hits[0].rule(), &text[hits[0].range()]), (1, plain[0].rule(), escaped.as_str()));
}

#[test]
fn one_value_is_one_hit_named_by_the_rule_that_saw_the_text() {
    // The rule for connection strings takes the `;` of the entity for the end of the value.
    let text = "password=Fk9Q&amp;EXAMPLE-7 x";
    assert_eq!(redacted(text), ("password=[REDACTED:password:1] x".into(), vec!["text.secret.connection-string.password"]));
    // One hit in the text, two in the copy.
    let text = r"https://h/?password=Fk9Q-EXAMPLE\u0026token=Fk9Q-EXAMPLE-8";
    assert_eq!(redacted(text).1, ["text.secret.url.query-password"]);
    // A private key needs no decoding: its rule reads the line breaks of JSON.
    let key = expand("{{PEM-BEGIN:PRIVATE KEY}}\\nRkFLRUZB\\/0\\n{{PEM-END:PRIVATE KEY}}");
    assert_eq!(redacted(&format!("{{\"k\":\"{key}\\n\"}}")), ("{\"k\":\"[REDACTED:private-key:1]\\n\"}".into(), vec!["text.secret.private-key.pem"]));
}

#[test]
fn escaped_placeholders_are_no_secrets() {
    for text in [
        r#"{"c": "{\"password\":\"${DB_PASS}\",\"token\":\"\"}"}"#,
        r#"{"c": "password: \u003cpassword\u003e\n"}"#,
        r#"{"c": "{\"password\":\"[REDACTED:password:1]\"}"}"#,
        r"C:\Users\new\token\test.txt",
        "a &lt;password&gt; element, https://example.test/?a=1&amp;b=2",
    ] {
        assert!(scan(text).is_empty(), "{text}");
    }
}

/// Every entry of the corpora as a JSON string: what is found in the entry is found in the string, and the decoded copy
/// adds nothing to a clean entry. (The text itself can give a hit there with or without a copy: an unquoted value that was
/// a placeholder runs on through `\n`.)
#[test]
fn the_corpora_inside_a_json_string() {
    let json = |s: &str| {
        let s = serde_json::to_string(s).unwrap();
        s[1..s.len() - 1].to_string()
    };
    for p in common::positives() {
        let json = |s: &str| json(s).replace('/', r"\/");
        let text = format!("{{\"f\":\"{}\"}}", json(&p.text));
        let r = redact(&text);
        for (rule, range) in &p.expected {
            let value = &p.text[range.clone()];
            assert!(!r.text.contains(&json(value)) || p.text.matches(value).count() > 1, "{rule} is still in {}", r.text);
        }
        assert_eq!(redact(&r.text).text, r.text, "entry {}", p.name);
    }
    for n in common::negatives() {
        let text = format!("{{\"f\":\"{}\"}}", json(&n.text));
        let own = partnerit_secrets::scan_own_rules(text.as_bytes());
        let new = |h: &&partnerit_secrets::Hit| !own.iter().any(|o| o.range().start < h.range().end && h.range().start < o.range().end);
        let hits: Vec<_> = scan(&text).iter().filter(new).map(|h| (h.rule().id(), text[h.range()].to_string())).collect();
        assert!(hits.is_empty(), "entry {}: {hits:?}", n.name);
    }
}

#[test]
fn a_command_with_an_escaped_secret_is_refused() {
    let command = r#"curl -d "{\"password\": \"Fk9Q EXAMPLE\"}" https://example.test"#;
    let found = command_secret(command, CommandShell::Posix).unwrap();
    assert_eq!((found.rule.as_str(), &command[found.range.unwrap()]), (PASSWORD, "Fk9Q EXAMPLE"));
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A file of an RDP session's share as `partnerit-rdp-tools` reads it.
fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_file_of_windows_powershell_is_searched() {
    let text = "\u{feff}Name : db\r\nPassword=Fk9Q-EXAMPLE-ż7\r\nHost : a\r\n";
    let value = "Fk9Q-EXAMPLE-ż7";
    let bytes = utf16(text);
    let hits = scan_bytes(&bytes);
    assert_eq!((hits.len(), &bytes[hits[0].range()]), (1, &utf16(value)[..]));
    assert_eq!(redacted(&lossy(&bytes)), (lossy(&bytes).replace(&lossy(&utf16(value)), "[REDACTED:password:1]"), vec![PASSWORD]));
}

#[test]
fn utf16_printed_in_the_middle_of_other_text_is_searched() {
    // `Get-Content` without a byte order mark splits the lines itself and leaves the zeros of the line breaks.
    let w = |s: &str| lossy(&utf16(s));
    let text = format!("PS C:\\> type a.txt\r\n{}\r\n\0\r\n\0{}\r\nPS C:\\> ", w("user=a"), w("password=Fk9Q-EXAMPLE-7"));
    assert_eq!(redacted(&text), (text.replace(&w("Fk9Q-EXAMPLE-7"), "[REDACTED:password:1]"), vec![PASSWORD]));
    // A hit of the text next to it stays, and no line is joined to another.
    let text = format!("password=Fk9Q-EXAMPLE-1\n{}\npassword=Fk9Q-EXAMPLE-2\n", w("password=Fk9Q-EXAMPLE-3"));
    assert_eq!(redact(&text).text.lines().filter(|l| l.contains("[REDACTED:password:")).count(), 3);
}

#[test]
fn json_in_utf16_is_searched_with_its_escapes() {
    let text = r#"{"u":"https://fake:Fk9Q\u0026EXAMPLE@h/","f":"a: b\npassword: Fk9Q-EXAMPLE-7\n"}"#;
    let w = |s: &str| lossy(&utf16(s));
    let expected = w(text).replace(&w(r"Fk9Q\u0026EXAMPLE"), "[REDACTED:password:1]").replace(&w("Fk9Q-EXAMPLE-7"), "[REDACTED:password:2]");
    assert_eq!(redacted(&w(text)), (expected, vec![URL, PASSWORD]));
}

/// Every entry of the corpora in UTF-16 gives the hits it gives in UTF-8, as bytes and after `from_utf8_lossy`.
#[test]
fn the_corpora_in_utf16() {
    for (name, text) in common::all_texts() {
        let expected: Vec<_> = scan(&text).iter().map(|h| (h.rule().id(), utf16(&text[h.range()]))).collect();
        let bytes = utf16(&text);
        let hits: Vec<_> = scan_bytes(&bytes).iter().map(|h| (h.rule().id(), bytes[h.range()].to_vec())).collect();
        assert_eq!(hits, expected, "entry {name}");
        let found: Vec<_> = redacted(&lossy(&bytes)).1;
        assert_eq!(found, expected.iter().map(|e| e.0).collect::<Vec<_>>(), "entry {name}");
    }
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let group = |c: &[u8]| {
        let n = c.iter().chain(&[0, 0]).take(3).fold(0, |n, b| n << 8 | usize::from(*b));
        (0..4).map(|i| if i <= c.len() { char::from(DIGITS[n >> (18 - 6 * i) & 63]) } else { '=' }).collect::<String>()
    };
    bytes.chunks(3).map(group).collect()
}

#[test]
fn base64_that_a_command_decodes_is_searched() {
    let value = base64(b"user=a\npassword=Fk9Q-EXAMPLE-7\n");
    assert!(value.ends_with('='));
    let wide = base64(&utf16("$c = Connect-Db; $password = 'Fk9Q-EXAMPLE-7'"));
    for text in [
        format!("echo {value} | base64 -d"),
        format!("printf '%s\\n' \"{value}\" | /usr/bin/base64 --decode > /etc/app.env"),
        format!("printf '{value}\\n'|base64 -w 0 -di|sh"),
        format!("echo {value} | openssl base64 -d"),
        format!("{{\"command\":\"echo \\\"{value}\\\" | base64 -d\"}}"),
        format!("base64 -d <<< '{value}'"),
        format!("base64 -D <<<{value}"),
        format!("$t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{value}'))"),
        format!("[convert]::frombase64string( \"{wide}\" )"),
        format!("powershell.exe -NoProfile -EncodedCommand {wide}"),
        format!("pwsh -enc \"{wide}\""),
        format!("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -e {wide}"),
        format!("[\"pwsh\",\"-ec\",\"{wide}\"]"),
    ] {
        let value = if text.contains(&wide) { &wide } else { &value };
        assert_eq!(redacted(&text), (text.replace(value.as_str(), "[REDACTED:password:1]"), vec![PASSWORD]), "{text}");
        let found = command_secret(&text, CommandShell::Posix).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(&text[found.range.unwrap()], value, "{text}");
    }
}

#[test]
fn the_command_rules_read_what_a_command_decodes() {
    // `sshpass` is the driver's rule; `net user` in an encoded command is PowerShell, whatever the shell around it.
    let command = format!("echo {} | base64 -d | sh", base64(b"PASSWORD=x9 ./deploy"));
    let found = command_secret(&command, CommandShell::Posix).unwrap();
    assert!(command[found.range.unwrap()].starts_with("UEFT"), "{}", found.rule);
    let script = "net user admin Fk9Q-EXAMPLE-7 /add";
    let driver = command_secret(script, CommandShell::PowerShell).unwrap();
    assert!(driver.rule.starts_with("ps.secret."));
    assert!(command_secret(&format!("powershell -enc {}", base64(&utf16(script))), CommandShell::Posix).is_some());
    // An encoded command is refused exactly when the plain one is.
    for script in [
        "Get-Service | Select-Object -First 3",
        "Get-ChildItem Env: ; Connect-Db -Credential $c",
        "$password = Read-Host -AsSecureString",
        "cmdkey /add:a /user:b /pass:Fk9Q-EXAMPLE-7",
        "Invoke-RestMethod https://fake:Fk9Q-EXAMPLE-7@example.test",
    ] {
        let plain = command_secret(script, CommandShell::PowerShell);
        let encoded = command_secret(&format!("powershell -EncodedCommand {}", base64(&utf16(script))), CommandShell::PowerShell);
        assert_eq!(plain.is_some(), encoded.is_some(), "{script}: {plain:?} {encoded:?}");
    }
}

#[test]
fn fields_of_kubernetes_outside_a_secret_object_are_searched() {
    let key = base64(expand("{{PEM-BEGIN:PRIVATE KEY}}\nRkFLRUZBS0U=\n{{PEM-END:PRIVATE KEY}}\n").as_bytes());
    let certificate = base64(expand("{{PEM-BEGIN:CERTIFICATE}}\nRkFLRUZBS0U=\n{{PEM-END:CERTIFICATE}}\n").as_bytes());
    let docker = base64(br#"{"auths":{"r.example.test":{"username":"u","password":"Fk9Q-EXAMPLE-7"}}}"#);
    for (text, value, kind) in [
        (format!("{{\"tls.crt\":\"{certificate}\",\"tls.key\":\"{key}\"}}"), &key, "private-key"),
        (format!("  ca.crt: {certificate}\n  ca.key: {key}\n"), &key, "private-key"),
        (format!("{{\".dockerconfigjson\":\"{docker}\"}}"), &docker, "password"),
    ] {
        assert_eq!(redacted(&text).0, text.replace(value.as_str(), &format!("[REDACTED:{kind}:1]")));
    }
}

/// What a generic rule, the one for Docker's `auth` or the one for `kind: Secret` finds is hidden whole without being
/// decoded, under the rule that found it.
#[test]
fn base64_that_is_hidden_already_keeps_its_rule() {
    let token = base64(expand("{{ghp}}{{FILL:36}}").as_bytes());
    for (text, rule) in [
        (format!("token: {token}\n"), "text.secret.config.token"),
        (format!("{{\"password\":\"{token}\"}}"), PASSWORD),
        (format!("\"auth\": \"{token}\""), "text.secret.config.docker-auth"),
        (format!("data:\n  tls.key: {token}\nkind: Secret\n"), "text.secret.kubernetes.secret-data"),
    ] {
        let (red, rules) = redacted(&text);
        assert!(!red.contains(&token[..8]) && rules == [rule], "{red} {rules:?}");
    }
}

#[test]
fn other_base64_is_left_alone() {
    let value = base64(b"password=Fk9Q-EXAMPLE-7");
    let twice = base64(format!("echo {value} | base64 -d").as_bytes());
    let long = base64(format!("password=Fk9Q-EXAMPLE-7\n{}", "a b ".repeat(16 << 10)).as_bytes());
    for text in [
        format!("image: {value}"),
        format!("echo {value} | base64"),
        format!("echo {value} | base64 -w 0"),
        format!("echo -e {value}"),
        format!("grep -e {value} file"),
        format!("bash-encoded {value}"),
        format!("the tls.key {value}"),
        "base64 -d file.b64 > out; cat image.b64 | base64 -d; [Convert]::FromBase64String($value)".into(),
        // One level, and at most 64 KiB.
        format!("echo {twice} | base64 -d"),
        format!("echo {long} | base64 -d"),
    ] {
        assert!(scan(&text).is_empty(), "{}", &text[..text.len().min(200)]);
    }
}
