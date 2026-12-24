//! Loading of the corpora in `tests/fixtures/`.
//!
//! Format: entries separated by header lines `=== <name or rule ids>`. In the positives, the header lists the
//! expected rule of each secret in order (the last one repeats), and each secret is written between `⟦` and `⟧`.
//!
//! Assembled at test time, so that no fixture file contains a literal that repository scanners or the owner's secret
//! hooks take for a real leak: `{{PEM-BEGIN:<label>}}` / `{{PEM-END:<label>}}` (the PEM armour lines), the vendor
//! prefixes `{{AKIA}}`, `{{ASIA}}`, `{{ghp}}`, `{{ghs}}`, `{{github_pat}}`, `{{glpat}}`, `{{glrt}}`, `{{xoxb}}`, `{{sk_live}}`,
//! `{{whsec}}`, `{{npm}}`, `{{sk-ant}}`, `{{sk-proj}}`, `{{AIza}}`, a whole JWT `{{JWT}}`, the path of
//! Slack's documented example webhook `{{slack-example}}`, base64 `{{B64:<text>}}`,
//! and fillers `{{FILL:<n>}}` (mixed-case letters and digits, with FAKE/EXAMPLE inside) and `{{HEX:<n>}}`. Every
//! value is fake: the fillers repeat a fixed pattern and no token has a valid checksum.

#![allow(dead_code)]

use std::ops::Range;

pub struct Positive {
    pub name: String,
    pub text: String,
    /// (rule id, byte range of the secret)
    pub expected: Vec<(String, Range<usize>)>,
}

pub struct Negative {
    pub name: String,
    pub text: String,
}

const FILL: &str = "FaKe0ExAmPlE1q7W9z2X";
const HEX: &str = "f4ce0e1a9b3d7c25";

fn b64(data: &[u8], url: bool) -> String {
    let alphabet: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

fn cycle(pattern: &str, n: usize) -> String {
    pattern.chars().cycle().take(n).collect()
}

fn dashes() -> String {
    "-".repeat(5)
}

fn expand_macro(m: &str) -> String {
    if let Some(label) = m.strip_prefix("PEM-BEGIN:") {
        return format!("{}{} {}{}", dashes(), "BEGIN", label, dashes());
    }
    if let Some(label) = m.strip_prefix("PEM-END:") {
        return format!("{}{} {}{}", dashes(), "END", label, dashes());
    }
    if let Some(t) = m.strip_prefix("B64:") {
        return b64(t.as_bytes(), false);
    }
    if let Some(n) = m.strip_prefix("FILL:") {
        return cycle(FILL, n.parse().expect("FILL length"));
    }
    if let Some(n) = m.strip_prefix("HEX:") {
        return cycle(HEX, n.parse().expect("HEX length"));
    }
    if m == "slack-example" {
        return format!("T{0}/B{0}/{1}", "0".repeat(8), "X".repeat(24));
    }
    let parts: &[&str] = match m {
        "AKIA" => &["AK", "IA"],
        "ASIA" => &["AS", "IA"],
        "ghp" => &["gh", "p_"],
        "ghs" => &["gh", "s_"],
        "github_pat" => &["github", "_pat_"],
        "glpat" => &["gl", "pat-"],
        "glrt" => &["gl", "rt-"],
        "xoxb" => &["xo", "xb-"],
        "sk_live" => &["sk", "_live_"],
        "whsec" => &["wh", "sec_"],
        "npm" => &["np", "m_"],
        "sk-ant" => &["sk", "-ant-"],
        "sk-proj" => &["sk", "-proj-"],
        "AIza" => &["AI", "za"],
        "JWT" => {
            return format!(
                "{}.{}.{}",
                b64(br#"{"alg":"HS256","typ":"JWT"}"#, true),
                b64(br#"{"sub":"FAKE-EXAMPLE","name":"Fake Example"}"#, true),
                "FAKE0EXAMPLE0SIGNATURE0Q7W9Z"
            )
        }
        other => panic!("unknown fixture macro {other}"),
    };
    parts.concat()
}

/// Expands `{{…}}` macros.
pub fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        // `{{ x }}` with spaces is template text in a fixture, not a macro.
        let after = &rest[i + 2..];
        if after.starts_with(' ') {
            out.push_str(&rest[..i + 2]);
            rest = after;
            continue;
        }
        let j = after.find("}}").expect("unclosed macro");
        out.push_str(&rest[..i]);
        out.push_str(&expand_macro(&after[..j]));
        rest = &after[j + 2..];
    }
    out.push_str(rest);
    out
}

fn entries(data: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in data.split_inclusive('\n') {
        if let Some(h) = line.strip_prefix("=== ") {
            out.push((h.trim().to_string(), String::new()));
        } else if let Some(last) = out.last_mut() {
            last.1.push_str(line);
        }
    }
    out
}

pub fn positives() -> Vec<Positive> {
    let data = include_str!("../fixtures/positives.txt");
    entries(data)
        .into_iter()
        .map(|(header, body)| {
            let rules: Vec<String> = header.split_whitespace().map(str::to_string).collect();
            let body = expand(&body);
            let mut text = String::new();
            let mut expected = Vec::new();
            let mut rest = body.as_str();
            let mut k = 0;
            while let Some(i) = rest.find('⟦') {
                text.push_str(&rest[..i]);
                let after = &rest[i + '⟦'.len_utf8()..];
                let j = after.find('⟧').expect("unclosed ⟦");
                let start = text.len();
                text.push_str(&after[..j]);
                let rule = rules.get(k).or(rules.last()).expect("rule list").clone();
                expected.push((rule, start..text.len()));
                k += 1;
                rest = &after[j + '⟧'.len_utf8()..];
            }
            text.push_str(rest);
            Positive { name: header, text, expected }
        })
        .collect()
}

pub fn negatives() -> Vec<Negative> {
    let data = include_str!("../fixtures/negatives.txt");
    entries(data).into_iter().map(|(name, body)| Negative { name, text: expand(&body) }).collect()
}

/// Output of everyday tools, in which nothing is a secret.
pub fn ordinary() -> Vec<Negative> {
    let data = include_str!("../fixtures/ordinary.txt");
    entries(data).into_iter().map(|(name, body)| Negative { name, text: expand(&body) }).collect()
}

/// Every corpus text (positives, negatives and ordinary output).
pub fn all_texts() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = positives().into_iter().map(|p| (p.name, p.text)).collect();
    v.extend(negatives().into_iter().chain(ordinary()).map(|n| (n.name, n.text)));
    v
}
