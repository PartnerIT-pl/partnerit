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
//!
//! Names: a name made of an element's content, or of another element (`aria-labelledby`, a label), repeats the value of a
//! field inside it. Such a name is shown without the values of the withheld fields it is made of ([`Withheld`]).

use crate::error::SecretKind;
use serde_json::Value;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// Roles that only wrap other content.
const SKIP_ROLES: &[&str] = &["none", "generic", "InlineTextBox", "LineBreak", "presentation"];
/// Boolean properties shown on a line when true.
const FLAGS: &[&str] = &["checked", "expanded", "focused", "disabled", "selected", "required", "readonly"];
/// The longest name or value shown, in characters.
pub(crate) const MAX_TEXT: usize = 2000;
/// The text of a page stops at this size; the tools show a fraction of it.
const MAX_PAGE: usize = 4 * 1024 * 1024;
/// The deepest indent. Deeper elements are shown at this one.
const MAX_INDENT: usize = 100;
/// The references kept. A page that makes new elements all the time loses the oldest half.
const MAX_REFERENCES: usize = 400_000;
/// The pairs of a withheld field and an element around it that are kept; past it no name made of content is shown.
const MAX_AROUND: usize = 2_000_000;
/// The elements and bytes under withheld fields that are looked at; past it no name made of content is shown. Fields inside
/// each other each have the text of all below them.
const MAX_UNDER: usize = 16 * 1024 * 1024;
/// The longest secret that is looked for past the shown part of a name. A name long enough to have a part of a longer one
/// at its end is withheld.
const MAX_SECRET: usize = 10_000;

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
    /// Whether a reference that is not in the table was given once: its element or its document is gone.
    pub fn was_given(&self, reference: &str) -> bool {
        reference.strip_prefix('e').and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n >= 1 && n <= self.next && reference == format!("e{n}"))
    }

    /// Makes room before a page is read: the oldest references go when there are too many.
    pub(crate) fn make_room(&mut self) {
        if self.by_ref.len() > MAX_REFERENCES {
            let from = self.next - (MAX_REFERENCES / 2) as u64;
            self.by_ref.retain(|r, _| r[1..].parse::<u64>().is_ok_and(|n| n > from));
            self.by_key.retain(|_, r| self.by_ref.contains_key(r));
        }
    }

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

    /// Forgets the references of a document generation that has been replaced ([`RefTable::was_given`] tells them from
    /// ones never given).
    pub fn retire(&mut self, session: &str, epoch: u64) {
        self.by_key.retain(|(s, e, _), _| !(s == session && *e == epoch));
        self.by_ref.retain(|_, t| !(t.session == session && t.epoch == epoch));
    }

    /// Forgets the references of a tab that is gone.
    pub fn retire_tab(&mut self, tab: &str) {
        self.by_ref.retain(|_, t| t.tab != tab);
        self.by_key.retain(|_, r| self.by_ref.contains_key(r));
    }
}

/// How a field is marked in the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldMark {
    Secret(SecretKind),
    EditedByUser,
}

/// What stands for a text that is not shown.
pub(crate) const WITHHELD: &str = "[withheld]";
/// The comparisons of characters spent on names of one page; a name that needs more is withheld as a whole.
const MAX_COMPARISONS: usize = 50_000_000;

/// A text without the characters marked `hidden`.
pub(crate) fn withhold(chars: &[char], hidden: &[bool]) -> String {
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        if !hidden[i] {
            out.push(*c);
        } else if i == 0 || !hidden[i - 1] {
            out.push_str(WITHHELD);
        }
    }
    out
}

/// The withheld fields of one document and what may repeat them.
#[derive(Debug, Default)]
pub(crate) struct Withheld {
    /// The texts of each withheld field: its value, then the texts under it.
    texts: HashMap<i64, Vec<String>>,
    /// The withheld fields that have content. One without a text in the tree (hidden, or of a kind the tree gives no value
    /// for) can be in a name, and what of it is not known.
    filled: HashSet<i64>,
    /// The withheld fields inside each element that has some.
    inside: HashMap<i64, Vec<i64>>,
    around: usize,
    under: usize,
    spent: Cell<usize>,
    /// The characters of a name that are looked at: what is shown and the longest secret of the person, which the search
    /// for those needs whole ([`crate::typed::Secrets::cleaned`]).
    reach: usize,
    /// The person gave a secret that is longer than what is looked at.
    past_reach: bool,
}

fn backend_of(n: &Value) -> Option<i64> {
    n.get("backendDOMNodeId").and_then(Value::as_i64)
}

fn value_of(n: &Value) -> Option<String> {
    n.get("value").and_then(|v| v.get("value")).map(|v| match v {
        Value::String(t) => t.clone(),
        other => other.to_string(),
    })
}

fn children_of(n: &Value) -> impl Iterator<Item = &str> {
    n.get("childIds").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

/// The source of a node's name that won.
fn name_source(n: &Value) -> Option<&Value> {
    n.get("name")?.get("sources")?.as_array()?.iter().find(|s| s.get("superseded").and_then(Value::as_bool) != Some(true) && s.get("value").is_some())
}

/// The elements a name's source took its text from: those of `aria-labelledby` or a native label.
fn related_nodes(source: Option<&Value>) -> Vec<i64> {
    let lists = ["attributeValue", "nativeSourceValue", "value"].into_iter().filter_map(|k| source?.get(k)?.get("relatedNodes")?.as_array());
    lists.flatten().filter_map(backend_of).collect()
}

impl Withheld {
    pub(crate) fn new(longest_secret: usize, filled: HashSet<i64>) -> Withheld {
        Withheld { reach: MAX_TEXT + longest_secret.min(MAX_SECRET), past_reach: longest_secret > MAX_SECRET, filled, ..Withheld::default() }
    }

    /// More withheld content than is kept: nothing is known of any name.
    pub(crate) fn full(&self) -> bool {
        self.around > MAX_AROUND || self.under > MAX_UNDER
    }

    /// Whether a withheld field has content that the tree does not say.
    fn unsaid(&self, field: i64) -> bool {
        self.filled.contains(&field) && self.texts.get(&field).is_none_or(|t| t.is_empty())
    }

    /// The fields `marked` of a whole tree.
    fn of_tree(by_id: &HashMap<&str, &Value>, nodes: &[Value], longest_secret: usize, filled: HashSet<i64>, marked: &dyn Fn(i64) -> bool) -> Withheld {
        let mut w = Withheld::new(longest_secret, filled);
        let fields: Vec<(&Value, i64)> = nodes.iter().filter_map(|n| Some((n, backend_of(n)?))).filter(|(_, b)| marked(*b)).collect();
        if fields.is_empty() {
            return w;
        }
        let parents: HashMap<&str, &str> = nodes.iter().filter_map(|n| Some((n, s(n, &["nodeId"])?))).flat_map(|(n, id)| children_of(n).map(move |c| (c, id))).collect();
        for (n, b) in fields {
            if w.full() {
                break;
            }
            let mut above = Vec::new();
            let mut cur = s(n, &["nodeId"]).unwrap_or_default();
            while let Some(p) = parents.get(cur).filter(|_| above.len() < nodes.len() && w.around + above.len() <= MAX_AROUND) {
                above.extend(by_id.get(p).and_then(|n| backend_of(n)));
                cur = p;
            }
            w.add(b, n, by_id, above);
        }
        w
    }

    /// A field by its partial tree with relatives (`Accessibility.getPartialAXTree`), which has the way up from it.
    pub(crate) fn add_partial(&mut self, backend: i64, ax: &Value) {
        let path = crate::activation::ancestors(ax, backend);
        let Some(n) = path.first() else { return };
        let by_id = ax["nodes"].as_array().into_iter().flatten().filter_map(|n| Some((s(n, &["nodeId"])?, n))).collect();
        self.add(backend, n, &by_id, path[1..].iter().filter_map(|n| backend_of(n)).collect());
    }

    fn add(&mut self, field: i64, n: &Value, by_id: &HashMap<&str, &Value>, above: Vec<i64>) {
        let mut texts: Vec<String> = value_of(n).into_iter().collect();
        self.under += texts.iter().map(String::len).sum::<usize>();
        let mut under: Vec<&str> = children_of(n).collect();
        let mut seen = HashSet::new();
        while let Some(id) = under.pop() {
            let Some(c) = by_id.get(id).filter(|_| seen.insert(id)) else { continue };
            self.under += 1 + s(c, &["name", "value"]).map_or(0, str::len);
            if self.full() {
                self.texts.clear();
                return;
            }
            if s(c, &["role", "value"]) == Some("StaticText") {
                texts.extend(s(c, &["name", "value"]).map(str::to_owned));
            }
            under.extend(children_of(c));
        }
        texts.retain(|t| !t.trim().is_empty());
        self.around += above.len();
        self.texts.insert(field, texts);
        for a in above {
            self.inside.entry(a).or_default().push(field);
        }
    }

    /// Whether a node's name is made of the content of elements, not of an attribute or a page's title.
    pub(crate) fn made_of_content(n: &Value) -> bool {
        if s(n, &["role", "value"]) == Some("RootWebArea") {
            return false;
        }
        name_source(n).is_none_or(|src| matches!(s(src, &["type"]), Some("contents" | "relatedElement")))
    }

    /// The node's name without the texts of the withheld fields it is made of.
    pub(crate) fn name(&self, n: &Value) -> String {
        let name = s(n, &["name", "value"]).unwrap_or_default();
        if name.is_empty() || (self.texts.is_empty() && self.filled.is_empty() && !self.full()) || !Self::made_of_content(n) {
            return name.to_owned();
        }
        if self.full() {
            return WITHHELD.into();
        }
        let own = backend_of(n);
        let source = name_source(n);
        let mut fields: Vec<i64> = Vec::new();
        if source.is_none_or(|src| s(src, &["type"]) != Some("relatedElement")) {
            fields.extend(own.and_then(|b| self.inside.get(&b)).into_iter().flatten());
        }
        let related = related_nodes(source);
        if related.is_empty() && source.is_some_and(|src| s(src, &["type"]) == Some("relatedElement")) {
            // It is not said which elements.
            return WITHHELD.into();
        }
        for r in related {
            fields.push(r);
            fields.extend(self.inside.get(&r).into_iter().flatten());
        }
        // As below: of its own content only in a name made of it.
        let own_content = related_nodes(source).is_empty();
        if fields.iter().any(|f| Some(*f) != own && self.unsaid(*f)) || (own_content && own.is_some_and(|b| self.unsaid(b))) {
            return WITHHELD.into();
        }
        let chars: Vec<char> = name.chars().take(self.reach + 1).collect();
        if self.past_reach && chars.len() > self.reach {
            return WITHHELD.into();
        }
        let mut hidden = vec![false; chars.len()];
        // Its own content is in a name only when the name is made of it; a label around a field leaves the field out.
        for f in own.into_iter().filter(|b| self.texts.contains_key(b)) {
            self.hide(&chars, &mut hidden, f);
            if self.spent.get() > MAX_COMPARISONS {
                return WITHHELD.into();
            }
        }
        for f in fields.into_iter().filter(|f| Some(*f) != own) {
            let empty = self.texts.get(&f).is_none_or(|t| t.is_empty());
            // A field's text that is in the name in another form (a date) is not found.
            if !empty && !self.hide(&chars, &mut hidden, f) {
                return WITHHELD.into();
            }
        }
        withhold(&chars, &hidden)
    }

    /// Marks the texts of a field in a name; false when none was found, or the work is above the limit.
    fn hide(&self, name: &[char], hidden: &mut [bool], field: i64) -> bool {
        let Some(texts) = self.texts.get(&field).filter(|_| self.spent.get() <= MAX_COMPARISONS) else { return false };
        let mut found = false;
        for (i, t) in texts.iter().enumerate() {
            found |= self.hide_text(name, hidden, t);
            // The value has all of it; the texts under the field are for a name that joins them in another way.
            if (i == 0 && found) || self.spent.get() > MAX_COMPARISONS {
                break;
            }
        }
        found && self.spent.get() <= MAX_COMPARISONS
    }

    /// Marks a text wherever it is in a name, white space aside: a name joins lines and paragraphs in its own way.
    fn hide_text(&self, name: &[char], hidden: &mut [bool], text: &str) -> bool {
        let text: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).take(self.reach + 1).collect();
        let mut found = false;
        for start in (0..name.len()).filter(|i| !name[*i].is_whitespace()) {
            if self.spent.get() > MAX_COMPARISONS {
                return false;
            }
            let (mut i, mut k) = (start, 0);
            while i < name.len() && k < text.len() {
                if name[i].is_whitespace() {
                    i += 1;
                } else if name[i] == text[k] {
                    (i, k) = (i + 1, k + 1);
                } else {
                    break;
                }
            }
            self.spent.set(self.spent.get() + k + 1);
            // The end of a name that is cut counts as the rest of the text.
            if k == text.len() || (i == name.len() && name.len() > self.reach) {
                hidden[start..i].fill(true);
                found = true;
            }
        }
        found
    }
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
    /// The elements whose name or value had a text `scrub` replaced, by (session, backend).
    pub scrubbed: Vec<(String, i64)>,
    /// The bytes of the lines.
    size: usize,
}

/// What a page may not show, as the session knows it.
pub(crate) struct Hidden<'a> {
    /// Which fields are secret or edited, by (session, backend).
    pub mark: &'a dyn Fn(&str, i64) -> Option<FieldMark>,
    /// A shown text without the secrets the person gave, and whether one was in it; `None` when it can be shown as it is.
    pub scrub: &'a dyn Fn(&str) -> Option<(String, bool)>,
    /// The withheld fields of a session that have content.
    pub filled: &'a dyn Fn(&str) -> HashSet<i64>,
    /// The longest of those secrets, in characters.
    pub longest_secret: usize,
}

/// Gives the reference of an element, by (session, epoch, backend).
pub(crate) type Refer<'a> = &'a mut dyn FnMut(&str, u64, i64) -> String;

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

/// The mark of a node: the session's, or a password for a value the tree masks with bullets, whatever the DOM says.
fn mark_of(n: &Value, session: &str, hidden: &Hidden<'_>) -> Option<FieldMark> {
    let masked = || n.get("value").and_then(|v| v.get("value")).and_then(Value::as_str).is_some_and(|v| !v.is_empty() && v.chars().all(|c| c == '•'));
    backend_of(n).and_then(|b| (hidden.mark)(session, b)).or_else(|| masked().then_some(FieldMark::Secret(SecretKind::Password)))
}

/// Renders the trees from `trees[0]` down, without what is `hidden`.
pub(crate) fn render(trees: &[Tree], refer: Refer<'_>, hidden: &Hidden<'_>) -> Rendered {
    let mut out = Vec::new();
    let mut r = Rendered { text: String::new(), elements: 0, scrubbed: Vec::new(), size: 0 };
    if let Some(t) = trees.first() {
        render_tree(trees, 0, t.nodes.first(), 0, "", refer, hidden, &mut out, &mut r, &mut vec![0]);
    }
    r.text = out.join("\n");
    r
}

#[allow(clippy::too_many_arguments)]
fn render_tree(
    trees: &[Tree],
    ti: usize,
    root: Option<&Value>,
    depth: usize,
    parent_text: &str,
    refer: Refer<'_>,
    hidden: &Hidden<'_>,
    out: &mut Vec<String>,
    done: &mut Rendered,
    visiting: &mut Vec<usize>,
) {
    let tree = &trees[ti];
    let by_id: HashMap<&str, &Value> = tree.nodes.iter().filter_map(|n| Some((s(n, &["nodeId"])?, n))).collect();
    let marked: HashSet<i64> = tree.nodes.iter().filter(|n| mark_of(n, &tree.session, hidden).is_some()).filter_map(backend_of).collect();
    let withheld = Withheld::of_tree(&by_id, &tree.nodes, hidden.longest_secret, (hidden.filled)(&tree.session), &|b| marked.contains(&b));
    // Iterative walk: (node, depth, the text of the nearest shown ancestor, shared by all its children).
    let mut stack: Vec<(&Value, usize, Rc<str>)> = Vec::new();
    if let Some(r) = root {
        stack.push((r, depth, parent_text.into()));
    }
    while let Some((n, d, ptext)) = stack.pop() {
        if done.size > MAX_PAGE {
            return;
        }
        let role = s(n, &["role", "value"]).unwrap_or_default();
        let name = withheld.name(n);
        let backend = backend_of(n);
        let ignored = n.get("ignored").and_then(Value::as_bool).unwrap_or(false);
        let m = mark_of(n, &tree.session, hidden);
        let raw_value = value_of(n);
        // An edited element without a role of its own (`contenteditable`) is shown: its content is not.
        let mut keep = !ignored && (!SKIP_ROLES.contains(&role) || m == Some(FieldMark::EditedByUser));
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
            let mut shown = |t: &str| match (hidden.scrub)(t) {
                Some((clean, found)) => {
                    done.scrubbed.extend(backend.filter(|_| found).map(|b| (tree.session.clone(), b)));
                    quoted(&clean)
                }
                None => quoted(t),
            };
            let mut line = format!("{}- {} {}", "  ".repeat(d.min(MAX_INDENT)), role, shown(&name));
            match m {
                Some(FieldMark::Secret(k)) => line.push_str(&format!(" {}", k.as_str())),
                Some(FieldMark::EditedByUser) => line.push_str(" edited-by-user"),
                None => {
                    if let Some(v) = raw_value.as_deref().filter(|v| !v.is_empty()) {
                        line.push_str(&format!(" value={}", shown(v)));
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
                let r = refer(&tree.session, tree.epoch, b);
                line.push_str(&format!(" [ref={r}]"));
                done.elements += 1;
            }
            done.size += line.len() + 1;
            if done.size > MAX_PAGE {
                out.push("- (the page goes on: its text is too long to be shown whole)".into());
                return;
            }
            out.push(line);
            child_depth = d + 1;
            child_text = match (&m, raw_value.as_deref()) {
                (None, Some(v)) if !v.is_empty() => v.into(),
                _ => name.into(),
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
                render_tree(trees, fi, sub.nodes.first(), child_depth, &child_text, &mut *refer, hidden, out, done, visiting);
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

    fn render(trees: &[Tree], tab: &str, refs: &mut RefTable, mark: &dyn Fn(&str, i64) -> Option<FieldMark>) -> Rendered {
        refs.make_room();
        super::render(trees, &mut |s, e, b| refs.reference(tab, s, e, b), &Hidden { mark, scrub: &|_| None, filled: &|_| HashSet::from([49, 59]), longest_secret: 0 })
    }

    fn marks(_s: &str, b: i64) -> Option<FieldMark> {
        match b {
            17 => Some(FieldMark::Secret(SecretKind::OneTimeCode)),
            19 | 49 => Some(FieldMark::EditedByUser),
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
        assert!(refs.get("e7").is_none() && refs.was_given("e7"), "stale, not unknown");
        assert!(!refs.was_given("e99") && !refs.was_given("e0") && !refs.was_given("e07") && !refs.was_given("x"));
        refs.retire_tab("T");
        assert!(refs.by_ref.is_empty() && refs.by_key.is_empty());
    }

    #[test]
    fn a_page_with_new_elements_all_the_time_does_not_grow_the_table() {
        let mut refs = RefTable::default();
        for b in 0..=MAX_REFERENCES as i64 {
            refs.reference("T", "S", 1, b);
        }
        refs.make_room();
        assert_eq!((refs.by_ref.len(), refs.by_key.len()), (MAX_REFERENCES / 2, MAX_REFERENCES / 2));
        assert!(refs.get("e1").is_none() && refs.was_given("e1") && refs.get(&format!("e{}", MAX_REFERENCES + 1)).is_some());
    }

    /// A long name with many children, and many levels: the work and the text stay in proportion to the page.
    #[test]
    fn a_page_of_any_shape_takes_bounded_memory() {
        let n = 20_000;
        let ids: Vec<String> = (2..n + 2).map(|i| i.to_string()).collect();
        let kids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let mut nodes = vec![node("1", "group", &"g".repeat(2_000_000), 1, &kids)];
        nodes.extend(ids.iter().enumerate().map(|(i, id)| node(id, "StaticText", &"t".repeat(1000), i as i64 + 2, &[])));
        // (Copies of the name for the children would be 40 GB.)
        let r = render(&[Tree { session: "S".into(), epoch: 0, nodes, frames: HashMap::new() }], "T", &mut RefTable::default(), &|_, _| None);
        assert!(r.text.len() < MAX_PAGE + 100 && r.text.ends_with("shown whole)"), "{}", r.text.len());
        let nodes: Vec<Value> = (0..n).map(|i| node(&i.to_string(), "group", "x", i, &[&(i + 1).to_string()])).collect();
        let r = render(&[Tree { session: "S".into(), epoch: 0, nodes, frames: HashMap::new() }], "T", &mut RefTable::default(), &|_, _| None);
        assert!(r.text.len() < n as usize * (2 * MAX_INDENT + 40));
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

    /// A node whose name comes from the elements `of` (its content when empty).
    fn named_by(mut n: Value, of: &[i64]) -> Value {
        let related: Vec<Value> = of.iter().map(|b| json!({"backendDOMNodeId": b})).collect();
        let kind = if of.is_empty() { "contents" } else { "relatedElement" };
        n["name"]["sources"] = json!([{"type": "attribute"}, {"type": kind, "value": {"type": "computedString"}, "attributeValue": {"type": "idrefList", "relatedNodes": related}}, {"type": "contents", "superseded": true, "value": {}}]);
        n
    }

    #[test]
    fn names_made_of_an_edited_field_leave_its_text_out() {
        let mut attr = node("7", "button", "one two", 7, &[]);
        attr["name"]["sources"] = json!([{"type": "attribute", "value": {"value": "one two"}}]);
        let nodes = vec![
            node("1", "RootWebArea", "one two", 1, &["2", "5", "6", "7", "8", "10"]),
            named_by(node("2", "row", "Row one  two end", 2, &["3"]), &[]),
            named_by(with_value(node("3", "textbox", "Row end", 19, &["4"]), "one\n\ntwo"), &[2]),
            node("4", "StaticText", "one", 4, &[]),
            named_by(node("5", "button", "one two", 5, &[]), &[19]),
            named_by(node("6", "link", "one two", 6, &[]), &[]),
            attr,
            // The value is in the name in another form.
            named_by(node("8", "cell", "Due 02/01", 8, &["9"]), &[]),
            with_value(node("9", "Date", "", 29, &[]), "2026-01-02"),
            // A group with a heading for a name, around a withheld field.
            named_by(node("10", "group", "Heading", 10, &["11"]), &[6]),
            with_value(node("11", "textbox", "", 39, &[]), "typed"),
        ];
        let edited = |_: &str, b: i64| (b % 10 == 9).then_some(FieldMark::EditedByUser);
        let r = render(&[Tree { session: "S".into(), epoch: 1, nodes, frames: HashMap::new() }], "T", &mut RefTable::default(), &edited);
        let want = [
            "- RootWebArea \"one two\" [ref=e1]",
            "  - row \"Row [withheld] end\" [ref=e2]",
            "    - textbox \"Row end\" edited-by-user [ref=e3]",
            "  - button \"[withheld]\" [ref=e4]",
            "  - link \"one two\" [ref=e5]",
            "  - button \"one two\" [ref=e6]",
            "  - cell \"[withheld]\" [ref=e7]",
            "    - Date \"\" edited-by-user [ref=e8]",
            "  - group \"Heading\" [ref=e9]",
            "    - textbox \"\" edited-by-user [ref=e10]",
        ];
        assert_eq!(r.text, want.join("\n"));
    }

    fn full_of(depth: usize, text: &str) -> Vec<Value> {
        // Editors inside each other around one text.
        let mut nodes = vec![node("0", "RootWebArea", "Page", 1, &["b", "1"]), node("b", "button", "Refresh", 2, &["t"]), node("t", "StaticText", "Refresh", 3, &[])];
        nodes.extend((1..=depth).map(|i| node(&i.to_string(), "textbox", "", 1000 + i as i64, &[&(i + 1).to_string()])));
        nodes.push(node(&(depth + 1).to_string(), "StaticText", text, 4, &[]));
        nodes
    }

    /// What withheld fields repeat of each other is kept up to a limit; past it no name made of content is shown.
    #[test]
    fn the_text_of_withheld_fields_is_bounded() {
        let edited = |_: &str, b: i64| (b > 1000).then_some(FieldMark::EditedByUser);
        let text = "typed words ".repeat(10_000);
        for (depth, shown) in [(2, "Refresh"), (1000, "[withheld]")] {
            let mut nodes = full_of(depth, &text);
            nodes[1]["name"]["sources"] = json!([{"type": "contents", "value": {}}]);
            let by_id: HashMap<&str, &Value> = nodes.iter().filter_map(|n| Some((s(n, &["nodeId"])?, n))).collect();
            let w = Withheld::of_tree(&by_id, &nodes, 0, HashSet::new(), &|b| edited("", b).is_some());
            assert!(w.texts.values().flatten().map(String::len).sum::<usize>() <= MAX_UNDER, "{depth}");
            assert_eq!(w.name(&nodes[1]), shown, "{depth}");
        }
    }

    /// One comparison ends at the limit of the work too, and a secret of any length the page claims does not raise it.
    #[test]
    fn looking_for_a_fields_text_in_a_name_is_bounded() {
        let nodes = vec![named_by(node("1", "cell", &"a".repeat(3_000_000), 1, &["2"]), &[]), with_value(node("2", "textbox", "", 19, &[]), &format!("{}b", "a".repeat(2_000_000)))];
        let by_id: HashMap<&str, &Value> = nodes.iter().filter_map(|n| Some((s(n, &["nodeId"])?, n))).collect();
        let w = Withheld::of_tree(&by_id, &nodes, 2_000_000, HashSet::new(), &|b| b == 19);
        assert_eq!(w.name(&nodes[0]), WITHHELD);
        let w = Withheld::of_tree(&by_id, &nodes, MAX_SECRET, HashSet::new(), &|b| b == 19);
        assert_eq!(w.name(&nodes[0]), WITHHELD);
        assert!(w.spent.get() <= MAX_COMPARISONS + MAX_TEXT + MAX_SECRET + 2, "{}", w.spent.get());
        let before = w.spent.get();
        assert_eq!((w.name(&nodes[0]).as_str(), w.spent.get()), (WITHHELD, before));
    }

    /// A withheld field with content that the tree gives no text of, or that is not in the tree, can be in a name.
    #[test]
    fn a_name_made_of_a_field_the_tree_says_nothing_of_is_withheld() {
        let nodes = vec![
            node("1", "RootWebArea", "Page", 1, &["2", "3", "4", "6"]),
            named_by(node("2", "button", "typed text", 2, &[]), &[59]),
            named_by(node("3", "button", "Find", 3, &[]), &[69]),
            named_by(node("4", "row", "Row typed", 4, &["5"]), &[]),
            // A label around the field leaves the field out.
            named_by(node("5", "textbox", "Row", 49, &[]), &[4]),
            // Its label is another element: nothing of the field is in it.
            named_by(node("6", "button", "Go", 6, &[]), &[3]),
        ];
        let r = render(&[Tree { session: "S".into(), epoch: 1, nodes, frames: HashMap::new() }], "T", &mut RefTable::default(), &marks);
        let shown = ["button \"[withheld]\"", "button \"Find\"", "row \"[withheld]\"", "textbox \"Row\"", "button \"Go\""];
        assert!(shown.iter().all(|t| r.text.contains(t)) && !r.text.contains("typed"), "{}", r.text);
    }

    #[test]
    fn a_text_cut_by_the_limit_is_withheld_to_its_end() {
        let typed = "secret words ".repeat(300);
        let nodes = vec![named_by(node("1", "cell", &format!("Note {typed}"), 1, &["2"]), &[]), with_value(node("2", "textbox", "", 19, &[]), &typed)];
        let r = render(&[Tree { session: "S".into(), epoch: 1, nodes, frames: HashMap::new() }], "T", &mut RefTable::default(), &marks);
        assert!(r.text.starts_with("- cell \"Note [withheld]") && !r.text.contains("words"), "{}", &r.text[..80]);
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
