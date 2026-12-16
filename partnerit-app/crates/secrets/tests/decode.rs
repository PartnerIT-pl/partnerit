//! Secrets written with escapes or in UTF-16: found, hidden whole, and nothing else changes.

mod common;

use common::expand;
use partnerit_secrets::{redact, scan, scan_bytes, CommandShell};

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
    let found = partnerit_secrets::command_secret(command, CommandShell::Posix).unwrap();
    assert!(found.range.is_none_or(|r| command[r].contains("EXAMPLE")));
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
