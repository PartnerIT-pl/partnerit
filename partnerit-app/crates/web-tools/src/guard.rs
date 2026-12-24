//! The guard of the web tools: what is refused and what is held for the user's approval, on the RDP and VNC tools'
//! rules (`partnerit_desktop_tools::guard`, `partnerit-classify`'s `label_guard` and `keys_guard`, the destructive label set
//! `gui.label.destructive` and the key set `gui.keys.dangerous` of `partnerit-patterns`).
//!
//! - Typed text (`type`, a `prompt` dialog's answer): text that a POSIX shell or PowerShell would run destructively is held
//!   (the VNC tools' check, `decide_typed_any`: a web panel may hold a terminal, and the system behind it is unknown). A secret
//!   in it stops nothing since 2026-12-17 (owner's decision): one incident records it. A password or one-time-code field is
//!   never typed into (the user is asked), and a secret is no answer to a dialog that asks for a password.
//! - The agent's message to the user and the purpose of a page are stored and shown: a secret in them is refused.
//! - The accessible name of every element an input activates (`partnerit_web::Activation`: `click`, `key` Enter or Space),
//!   the chosen option of a `<select>`, the message of a `confirm` the agent accepts): held when it matches the
//!   destructive labels.
//! - A key combination: held when it matches the dangerous keys (`alt+F4`, `ctrl+alt+Delete`, `super+l`), after
//!   the web key names are turned into the RDP tools' names ([`key_name`]).
//!
//! The page itself is input from outside: it can give a destructive button a harmless name. The label check stops a
//! mistake, not a hostile page (plan, "Protection limits").

use partnerit_classify::guard::{keys_guard, label_guard};
use partnerit_desktop_tools::guard::decide_typed_any;
pub use partnerit_desktop_tools::guard::Block;
use partnerit_desktop_tools::guard::{secret_in, ANY_SHELL};
use partnerit_secrets::CommandSecret;
use partnerit_web::input::{ALT, CTRL, META, SHIFT};
use partnerit_web::{Activation, ElementInfo, KeyPress};
use serde_json::{json, Map, Value};

/// The secret in a text, when there is one: the shells' secret rules first (as RDP's `type`), then the text rules
/// (keys, tokens, JWT) of `partnerit-secrets`.
pub fn text_secret(text: &str) -> Option<CommandSecret> {
    secret_in(text, ANY_SHELL)
}

/// Typed text: held when a shell would run it destructively.
pub fn decide_text(text: &str) -> Option<Block> {
    decide_typed_any(text)
}

/// An element's (or an option's, or a dialog's) text that is about to be acted on.
pub fn decide_label(label: &str) -> Option<Block> {
    label_guard(label, false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// The RDP tools' name of a web key (`Control+Alt+Delete` → `ctrl+alt+delete`, `Meta+l` → `super+l`): modifiers in the
/// order ctrl, alt, shift, super, then the key, lowercased.
pub fn key_name(k: &KeyPress) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (bit, name) in [(CTRL, "ctrl"), (ALT, "alt"), (SHIFT, "shift"), (META, "super")] {
        if k.modifiers & bit != 0 {
            parts.push(name.into());
        }
    }
    let key = match k.key.as_str() {
        " " => "space".to_string(),
        "+" => "plus".to_string(),
        other => other.to_lowercase(),
    };
    parts.push(key);
    parts.join("+")
}

/// A dangerous key combination.
pub fn decide_key(k: &KeyPress) -> Option<Block> {
    let name = key_name(k);
    keys_guard(&[name.as_str()], false).err().map(|r| Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() })
}

/// Whether the key types a character (into a field): one character without Control, Alt or Meta.
pub fn types_character(k: &KeyPress) -> bool {
    k.key.chars().count() == 1 && k.modifiers & (CTRL | ALT | META) == 0
}

/// The first of the elements an input activates (`partnerit_web::Activation`) whose name is held, with the block. Every one
/// is judged: a click on a card may press the button under the point, Enter in a field the form's default button.
pub fn decide_activation(a: &Activation) -> Option<(Block, &ElementInfo)> {
    a.all().find_map(|e| decide_label(e.judged_name()).map(|b| (b, e)))
}

/// The audit summary of a tool's arguments (`partnerit_mcp::ArgSummary`), written before the call runs: a URL as origin
/// and path (the query and the fragment carry tokens); typed text and a dialog's answer only as their length, with the
/// rule when the guard finds a secret; the agent's message to the user as it is unless it holds a secret; references,
/// keys, options and names as they are.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    let mut a = args.clone();
    if let Some(u) = a.get("url").and_then(Value::as_str) {
        a.insert("url".into(), json!(partnerit_web::origin_and_path(u)));
    }
    for field in ["text", "prompt_text"] {
        if let Some(t) = a.get(field).and_then(Value::as_str) {
            let n = t.chars().count();
            let v = match text_secret(t) {
                Some(s) => format!("[typed text withheld: secret, rule {}; {n} characters]", s.rule),
                None => format!("[typed text: {n} characters]"),
            };
            a.insert(field.into(), json!(v));
        }
    }
    for field in ["message", "name", "role", "option", "purpose"] {
        if let Some(t) = a.get(field).and_then(Value::as_str) {
            if let Some(s) = text_secret(t) {
                a.insert(field.into(), json!(format!("[withheld: secret, rule {}]", s.rule)));
            }
        }
    }
    let mut s = Value::Object(a).to_string();
    if s.len() > 512 {
        let mut cut = 509;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_token() -> String {
        // Assembled at run time: a visibly fake GitHub-style token.
        ["gh", "p_", &"FaKeWeB0TeSt".repeat(3)].concat()
    }

    #[test]
    fn typed_text() {
        assert_eq!(decide_text("vm-042"), None);
        assert_eq!(decide_text("admin"), None);
        for t in [fake_token(), "aws_secret_access_key = FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake".to_string()] {
            assert!(text_secret(&t).is_some() && decide_text(&t).is_none(), "{t}");
            assert!(matches!(decide_text(&format!("{t}; rm -rf /var/lib/x\n")), Some(Block::NeedsApproval { .. })), "{t}");
        }
        assert!(matches!(decide_text("rm -rf /var/lib/x\n"), Some(Block::NeedsApproval { .. })));
    }

    #[test]
    fn labels_and_keys() {
        assert!(matches!(decide_label("Delete"), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_label("Remove host"), Some(Block::NeedsApproval { .. })));
        assert_eq!(decide_label("Sign in"), None);
        assert_eq!(decide_label("Edit"), None);
        assert_eq!(decide_label(""), None);
        let k = |s: &str| KeyPress::parse(s).unwrap();
        assert_eq!(key_name(&k("Control+Alt+Delete")), "ctrl+alt+delete");
        assert_eq!(key_name(&k("Meta+l")), "super+l");
        assert_eq!(key_name(&k("Alt+F4")), "alt+f4");
        assert!(matches!(decide_key(&k("Alt+F4")), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_key(&k("Control+Alt+Delete")), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide_key(&k("Meta+l")), Some(Block::NeedsApproval { .. })));
        assert_eq!(decide_key(&k("Enter")), None);
        assert_eq!(decide_key(&k("Control+a")), None);
        assert!(types_character(&k("a")) && types_character(&k("Shift+A")) && !types_character(&k("Control+a")) && !types_character(&k("Enter")));
        for key in ["Enter", "Return", "NumpadEnter", "\r", "\n", "Shift+Enter", "Control+Enter", "Shift+\r", "Space", " ", "Control+Space"] {
            assert!(k(key).activates(), "{key:?}");
            assert_eq!(k(key).key.chars().filter(|c| c.is_control()).count(), 0, "{key:?}");
        }
        assert!(!k("Tab").activates() && !k("\t").activates() && !types_character(&k("\t")) && !types_character(&k("\r")));
        // No keys of any keyboard.
        for key in ["\0", "\u{3}", "Control+\u{85}"] {
            assert_eq!(KeyPress::parse(key), None, "{key:?}");
        }
    }

    #[test]
    fn summaries_drop_queries_and_text() {
        let mut a = Map::new();
        a.insert("url".into(), json!("https://panel.example.test/a/b?token=FAKE-query-token#frag"));
        a.insert("text".into(), json!("hello"));
        let s = summarise_args(&a);
        assert!(s.contains("https://panel.example.test/a/b") && !s.contains("FAKE-query-token") && !s.contains("frag"), "{s}");
        assert!(s.contains("[typed text: 5 characters]") && !s.contains("hello"), "{s}");
        a.insert("text".into(), json!(fake_token()));
        let s = summarise_args(&a);
        assert!(!s.contains(&fake_token()) && s.contains("withheld"), "{s}");
    }
}
