//! The text snapshot of a page: the accessibility tree (`Accessibility.getFullAXTree`) pruned to the lines an agent
//! needs, one line per element, each with a reference (spike 8.0, item 5: an administration page of 50 hosts is about
//! 26 KiB of text).
//!
//! References are the library's own (`e1`, `e2`, …), mapped to the element's backend node id in its target and the
//! document it belongs to. The same element keeps its reference across snapshots and DOM changes; a reference of a
//! replaced document (reload, navigation) is reported as stale and never points to an element of the new document,
//! even where the browser reuses the backend id.
//!
//! Values: the value of a password or one-time-code field, and of a field the user edited while in control, is never
//! in the text, and neither is anything under it (the tree repeats an input's value in its text children). The
//! accessibility tree masks password values but shows one-time-code values in plain text (spike 8.0), so the removal
//! is by node, from the DOM's view of the field, not from the tree's.

use crate::error::SecretKind;
use serde_json::Value;
use std::collections::HashMap;

/// Roles that only wrap other content.
const SKIP_ROLES: &[&str] = &["none", "generic", "InlineTextBox", "LineBreak", "presentation"];
/// Boolean properties shown on a line when true.
const FLAGS: &[&str] = &["checked", "expanded", "focused", "disabled", "selected", "required", "readonly"];
/// The longest name or value shown, in characters.
const MAX_TEXT: usize = 2000;

/// Where a reference points.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RefTarget {
    /// The tab (page target id) the element is in.
    pub tab: String,
    /// The protocol session of the target that owns the element's document (the tab's, or an out-of-process frame's).
    pub session: String,
    /// The document generation of that target when the reference was given.
    pub epoch: u64,
    pub backend: i64,
}

/// The references of one session.
#[derive(Debug, Default)]
pub struct RefTable {
    next: u64,
    by_key: HashMap<(String, u64, i64), String>,
    by_ref: HashMap<String, RefTarget>,
}

impl RefTable {
    /// The reference of an element, made on first sight.
    pub fn reference(&mut self, tab: &str, session: &str, epoch: u64, backend: i64) -> String {
        let key = (session.to_owned(), epoch, backend);
        if let Some(r) = self.by_key.get(&key) {
            return r.clone();
        }
        self.next += 1;
        let r = format!("e{}", self.next);
        self.by_key.insert(key, r.clone());
        self.by_ref.insert(r.clone(), RefTarget { tab: tab.to_owned(), session: session.to_owned(), epoch, backend });
        r
    }

    pub fn get(&self, reference: &str) -> Option<&RefTarget> {
        self.by_ref.get(reference)
    }

    /// Forgets the references of a document generation that has been replaced (they stay known as stale).
    pub fn retire(&mut self, session: &str, epoch: u64) {
        self.by_key.retain(|(s, e, _), _| !(s == session && *e == epoch));
    }
}

/// How a field is marked in the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldMark {
    Secret(SecretKind),
    EditedByUser,
}

/// One accessibility tree (a frame's) and the frames under it.
pub struct Tree {
    pub session: String,
    pub epoch: u64,
    pub nodes: Vec<Value>,
    /// Backend id of an `<iframe>` element in this tree → the index of its frame's tree.
    pub frames: HashMap<i64, usize>,
}

/// The snapshot's text and the number of lines with a reference.
pub struct Rendered {
    pub text: String,
    pub elements: usize,
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

fn clip(t: &str) -> String {
    if t.chars().count() <= MAX_TEXT {
        t.to_owned()
    } else {
        let mut c: String = t.chars().take(MAX_TEXT).collect();
        c.push('…');
        c
    }
}

fn quoted(t: &str) -> String {
    serde_json::to_string(&clip(t)).unwrap_or_else(|_| "\"\"".into())
}

/// Renders the trees from `trees[0]` down. `mark` says which fields are secret or edited, by (session, backend).
pub fn render(trees: &[Tree], tab: &str, refs: &mut RefTable, mark: &dyn Fn(&str, i64) -> Option<FieldMark>) -> Rendered {
    let mut out = Vec::new();
    let mut elements = 0;
    if let Some(t) = trees.first() {
        render_tree(trees, 0, t.nodes.first(), 0, "", tab, refs, mark, &mut out, &mut elements, &mut vec![0]);
    }
    Rendered { text: out.join("\n"), elements }
}

#[allow(clippy::too_many_arguments)]
fn render_tree(
    trees: &[Tree],
    ti: usize,
    root: Option<&Value>,
    depth: usize,
    parent_text: &str,
    tab: &str,
    refs: &mut RefTable,
    mark: &dyn Fn(&str, i64) -> Option<FieldMark>,
    out: &mut Vec<String>,
    elements: &mut usize,
    visiting: &mut Vec<usize>,
) {
    let tree = &trees[ti];
    let by_id: HashMap<&str, &Value> = tree.nodes.iter().filter_map(|n| Some((s(n, &["nodeId"])?, n))).collect();
    // Iterative walk: (node, depth, the text of the nearest shown ancestor).
    let mut stack: Vec<(&Value, usize, String)> = Vec::new();
    if let Some(r) = root {
        stack.push((r, depth, parent_text.to_owned()));
    }
    while let Some((n, d, ptext)) = stack.pop() {
        let role = s(n, &["role", "value"]).unwrap_or_default();
        let name = s(n, &["name", "value"]).unwrap_or_default();
        let backend = n.get("backendDOMNodeId").and_then(Value::as_i64);
        let ignored = n.get("ignored").and_then(Value::as_bool).unwrap_or(false);
        let mut m = backend.and_then(|b| mark(&tree.session, b));
        let raw_value = n.get("value").and_then(|v| v.get("value")).map(|v| match v {
            Value::String(t) => t.clone(),
            other => other.to_string(),
        });
        // The tree masks a password's value with bullets: such a field is secret even when the DOM did not say so.
        if m.is_none() && raw_value.as_deref().is_some_and(|v| !v.is_empty() && v.chars().all(|c| c == '•')) {
            m = Some(FieldMark::Secret(SecretKind::Password));
        }
        let mut keep = !ignored && !SKIP_ROLES.contains(&role);
        if role == "StaticText" {
            // The text of a link, a button or a field is already its name or value.
            keep = keep && !name.trim().is_empty() && name.trim() != ptext.trim();
        }
        if role == "LabelText" && name.is_empty() {
            keep = false;
        }
        let mut child_depth = d;
        let mut child_text = ptext.clone();
        if keep {
            let props: HashMap<&str, &Value> = n
                .get("properties")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|p| Some((s(p, &["name"])?, p.get("value")?.get("value")?))).collect())
                .unwrap_or_default();
            let mut line = format!("{}- {} {}", "  ".repeat(d), role, quoted(name));
            match m {
                Some(FieldMark::Secret(k)) => line.push_str(&format!(" {}", k.as_str())),
                Some(FieldMark::EditedByUser) => line.push_str(" edited-by-user"),
                None => {
                    if let Some(v) = raw_value.as_deref().filter(|v| !v.is_empty()) {
                        line.push_str(&format!(" value={}", quoted(v)));
                    }
                }
            }
            for f in FLAGS {
                match props.get(f) {
                    None | Some(Value::Bool(false)) => {}
                    Some(Value::String(v)) if v == "false" => {}
                    Some(Value::String(v)) if v != "true" => line.push_str(&format!(" {f}={v}")),
                    Some(_) => line.push_str(&format!(" {f}")),
                }
            }
            if let Some(b) = backend {
                let r = refs.reference(tab, &tree.session, tree.epoch, b);
                line.push_str(&format!(" [ref={r}]"));
                *elements += 1;
            }
            out.push(line);
            child_depth = d + 1;
            child_text = match (&m, raw_value.as_deref()) {
                (None, Some(v)) if !v.is_empty() => v.to_owned(),
                _ => name.to_owned(),
            };
        }
        // Nothing under a secret or edited field: its text children repeat the value.
        if m.is_some() {
            continue;
        }
        // An <iframe> whose frame has a tree of its own: that tree goes here.
        if let Some(fi) = backend.and_then(|b| tree.frames.get(&b)).copied() {
            if !visiting.contains(&fi) && fi < trees.len() {
                visiting.push(fi);
                let sub = &trees[fi];
                render_tree(trees, fi, sub.nodes.first(), child_depth, &child_text, tab, refs, mark, out, elements, visiting);
                visiting.pop();
            }
        }
        let kids: Vec<&Value> = n
            .get("childIds")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|c| c.as_str()).filter_map(|c| by_id.get(c).copied()).collect())
            .unwrap_or_default();
        for k in kids.into_iter().rev() {
            stack.push((k, child_depth, child_text.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(id: &str, role: &str, name: &str, backend: i64, kids: &[&str]) -> Value {
        json!({"nodeId": id, "role": {"type": "role", "value": role}, "name": {"type": "computedString", "value": name},
               "backendDOMNodeId": backend, "childIds": kids, "ignored": false})
    }

    fn with_value(mut n: Value, v: &str) -> Value {
        n["value"] = json!({"type": "string", "value": v});
        n
    }

    fn login_tree() -> Vec<Value> {
        let mut focused = with_value(node("6", "textbox", "Password", 16, &["6a"]), "•••••••");
        focused["properties"] = json!([{"name": "focused", "value": {"type": "booleanOrUndefined", "value": true}},
                                      {"name": "required", "value": {"type": "boolean", "value": false}}]);
        vec![
            node("1", "RootWebArea", "Login", 1, &["2"]),
            node("2", "generic", "", 2, &["3", "4", "6", "7", "9", "11"]),
            node("3", "heading", "Login", 13, &["3a"]),
            node("3a", "StaticText", "Login", 113, &[]),
            node("4", "StaticText", "User ", 14, &[]),
            focused,
            node("6a", "StaticText", "FAKE-password-123", 116, &[]),
            with_value(node("7", "textbox", "One-time code", 17, &["8"]), "123456"),
            node("8", "StaticText", "123456", 18, &[]),
            with_value(node("9", "textbox", "Comment", 19, &["10"]), "typed by the user"),
            node("10", "StaticText", "typed by the user", 20, &[]),
            with_value(node("11", "textbox", "User", 21, &["12"]), "admin"),
            node("12", "StaticText", "admin", 22, &[]),
        ]
    }

    fn marks(_s: &str, b: i64) -> Option<FieldMark> {
        match b {
            17 => Some(FieldMark::Secret(SecretKind::OneTimeCode)),
            19 => Some(FieldMark::EditedByUser),
            _ => None,
        }
    }

    #[test]
    fn prunes_and_removes_values_by_node() {
        let mut refs = RefTable::default();
        let trees = vec![Tree { session: "S".into(), epoch: 1, nodes: login_tree(), frames: HashMap::new() }];
        let r = render(&trees, "T", &mut refs, &marks);
        let want = [
            "- RootWebArea \"Login\" [ref=e1]",
            "  - heading \"Login\" [ref=e2]",
            "  - StaticText \"User \" [ref=e3]",
            "  - textbox \"Password\" password focused [ref=e4]",
            "  - textbox \"One-time code\" one-time-code [ref=e5]",
            "  - textbox \"Comment\" edited-by-user [ref=e6]",
            "  - textbox \"User\" value=\"admin\" [ref=e7]",
        ];
        assert_eq!(r.text, want.join("\n"));
        assert_eq!(r.elements, 7);
        for secret in ["123456", "FAKE-password-123", "typed by the user", "•"] {
            assert!(!r.text.contains(secret), "{secret} leaked");
        }
    }

    #[test]
    fn references_are_stable_and_new_documents_get_new_ones() {
        let mut refs = RefTable::default();
        let trees = vec![Tree { session: "S".into(), epoch: 1, nodes: login_tree(), frames: HashMap::new() }];
        let a = render(&trees, "T", &mut refs, &marks).text;
        // The DOM changed: the heading is gone; the other elements keep their references.
        let mut changed = login_tree();
        changed[1]["childIds"] = json!(["4", "6", "7", "9", "11"]);
        let trees2 = vec![Tree { session: "S".into(), epoch: 1, nodes: changed, frames: HashMap::new() }];
        let b = render(&trees2, "T", &mut refs, &marks).text;
        assert!(a.contains("\"User\" value=\"admin\" [ref=e7]") && b.contains("\"User\" value=\"admin\" [ref=e7]"));
        assert!(!b.contains("ref=e2]"));
        // The document was loaded again (a new epoch), with the same backend ids: new references, the old ones stale.
        refs.retire("S", 1);
        let trees3 = vec![Tree { session: "S".into(), epoch: 2, nodes: login_tree(), frames: HashMap::new() }];
        let c = render(&trees3, "T", &mut refs, &marks).text;
        assert!(c.contains("[ref=e8]") && !c.contains("[ref=e1]"));
        let old = refs.get("e7").unwrap();
        assert_eq!((old.epoch, old.backend), (1, 21));
    }

    #[test]
    fn frames_are_spliced_under_their_iframe() {
        let main = vec![
            node("1", "RootWebArea", "Frames", 1, &["2", "3"]),
            node("2", "Iframe", "", 50, &[]),
            node("3", "button", "After", 51, &[]),
        ];
        let inner = vec![
            node("1", "RootWebArea", "Inner frame", 1, &["2"]),
            with_value(node("2", "textbox", "Frame code", 2, &["3"]), "654321"),
            node("3", "StaticText", "654321", 3, &[]),
        ];
        let otp = |s: &str, b: i64| (s == "F" && b == 2).then_some(FieldMark::Secret(SecretKind::OneTimeCode));
        let trees = vec![
            Tree { session: "S".into(), epoch: 1, nodes: main, frames: HashMap::from([(50, 1)]) },
            Tree { session: "F".into(), epoch: 1, nodes: inner, frames: HashMap::new() },
        ];
        let mut refs = RefTable::default();
        let r = render(&trees, "T", &mut refs, &otp);
        let want = [
            "- RootWebArea \"Frames\" [ref=e1]",
            "  - Iframe \"\" [ref=e2]",
            "    - RootWebArea \"Inner frame\" [ref=e3]",
            "      - textbox \"Frame code\" one-time-code [ref=e4]",
            "  - button \"After\" [ref=e5]",
        ];
        assert_eq!(r.text, want.join("\n"));
        // Same backend id 1 in two targets: two references.
        assert_eq!(refs.get("e3").unwrap().session, "F");
        assert_eq!(refs.get("e1").unwrap().session, "S");
    }

    #[test]
    fn ignored_nodes_pass_their_children_and_long_text_is_cut() {
        let mut ign = node("2", "generic", "", 2, &["3"]);
        ign["ignored"] = json!(true);
        let long = "x".repeat(MAX_TEXT + 10);
        let nodes = vec![node("1", "RootWebArea", "P", 1, &["2"]), ign, node("3", "paragraph", &long, 3, &[])];
        let mut refs = RefTable::default();
        let r = render(&[Tree { session: "S".into(), epoch: 0, nodes, frames: HashMap::new() }], "T", &mut refs, &|_, _| None);
        let lines: Vec<&str> = r.text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("  - paragraph \"xxx") && lines[1].contains("…\" [ref=e2]"));
    }
}
