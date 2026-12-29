//! What an input really does: the one place that decides which elements a click or a key activates. The tool layer's gate
//! asks about exactly these elements, and the click compares them again right before the button goes down.
//!
//! - A click goes to what lies under its point, not to the element a reference names: a control inside the element, the
//!   link or button around it, or the field a label belongs to. The hit node is the browser's
//!   (`DOM.getNodeForLocation`), and the way up from it is the accessibility tree's, which is the flattened tree: slotted
//!   content and open and closed shadow roots are in it. An element without an interactive role can have a click handler
//!   too, its own or a framework's further up, and nothing tells reliably: so what a person reads on the elements between
//!   the hit node and the control (or the element of the reference) is judged as well, when their names do not say it. When
//!   the element of the reference does not act by itself, the elements around it with a label of their own are too.
//! - A key goes to the focused element, which may lie in a frame of the same process, a cross-process frame, a `<frame>`
//!   or an `<object>`, or a shadow root of either kind. Enter in a form control also clicks the form's default button
//!   (measured on Chromium 159: text-like fields, check boxes, radio buttons, ranges, dates, list boxes; with and without
//!   Shift), and in a list with an active descendant it acts on that one.
//!
//! What cannot be told is an error ([`WebError::Undetermined`]), never "nothing": the caller then does not send the input.
//! Scripts run in a world of our own, where the page has replaced no property.

use crate::dom;
use crate::error::{Result, WebError};
use crate::events::{Activation, ElementInfo};
use crate::input::KeyPress;
use crate::session::WebSession;
use crate::snapshot::RefTarget;
use crate::typed::own_group;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Accessibility roles of the elements that act when they are clicked.
const INTERACTIVE_ROLES: &[&str] = &[
    "button", "checkbox", "combobox", "ComboBoxMenuButton", "ColorWell", "Date", "DateTime", "DisclosureTriangle", "DisclosureTriangleGrouped", "InputTime", "link",
    "ListBoxOption", "listbox", "MenuListOption", "MenuListPopup", "menuitem", "menuitemcheckbox", "menuitemradio", "option", "PopUpButton", "radio", "searchbox",
    "slider", "spinbutton", "switch", "tab", "textbox", "ToggleButton", "treeitem",
];
/// Elements that act when they are clicked, for a node the accessibility tree leaves out (`aria-hidden`).
const INTERACTIVE_TAGS: &[&str] = &["area", "button", "input", "option", "select", "summary", "textarea"];
/// The deepest focus or accessibility path followed.
const MAX_STEPS: usize = 256;
/// How much an iframe's viewport may differ from its box (a classic scroll bar) before its content counts as scaled.
const SCROLLBAR: f64 = 20.0;

const COVERED: &str = "another element covers it";

/// Where a key goes: the session and the backend id of an element, or of the `<body>` (or the root) of a document when no
/// element in it has the focus.
enum Focus {
    Element(String, i64),
    Document(String, i64),
}

/// The element a click at a point activates.
#[derive(Debug, Clone)]
struct Hit {
    /// The elements without an interactive role from the hit node up to the one that acts, or up to and with the element
    /// clicked.
    between: Vec<i64>,
    /// `None`: nothing under the point acts by itself; the click is only the element's own.
    activates: Option<i64>,
    /// The element clicked does not act by itself, so one around it may: those above it are looked at too.
    above: bool,
    x: f64,
    y: f64,
}

/// The script object of an element, with the group that everything made from it goes into. The group goes with it.
pub(crate) struct Object<'a> {
    web: &'a WebSession,
    session: String,
    pub id: String,
    pub group: String,
    /// An object of a script world of our own.
    pub isolated: bool,
}

impl<'a> Object<'a> {
    pub fn new(web: &'a WebSession, session: &str, group: &str, id: &str, isolated: bool) -> Object<'a> {
        Object { web, session: session.into(), id: id.into(), group: group.into(), isolated }
    }
}

impl Drop for Object<'_> {
    fn drop(&mut self) {
        self.web.release_group(&self.session, &self.group);
    }
}

fn undetermined(why: impl Into<String>) -> WebError {
    WebError::Undetermined(why.into())
}

impl WebSession {
    /// The script world of our own in a frame; `None` for a window of an older version, which hosts the browser of a local
    /// session and refuses `Page.createIsolatedWorld` (the page's own world is then used, as before).
    pub(crate) async fn world(&self, session: &str, frame: &str) -> Result<Option<i64>> {
        match self.inner.conn.call("Page.createIsolatedWorld", json!({"frameId": frame, "worldName": "partnerit"}), Some(session)).await {
            Ok(w) => Ok(w["executionContextId"].as_i64()),
            Err(WebError::Protocol(_, m)) if m.contains("allow-list") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Runs a function in the page's own world of the frame whose world of ours is `world`, with one argument.
    pub(crate) async fn in_main_world(&self, session: &str, world: i64, function: &str, argument: Value) -> Result<()> {
        let (c, group) = (&self.inner.conn, crate::typed::own_group());
        let r = async {
            let d = c.call("Runtime.evaluate", json!({"expression": "document", "contextId": world, "objectGroup": group}), Some(session)).await?;
            let (backend, _) = self.node_of(session, d["result"]["objectId"].as_str().unwrap_or_default()).await?;
            let document = self.node_object(session, backend, None, &group).await?;
            c.call("Runtime.callFunctionOn", json!({"objectId": document, "functionDeclaration": function, "arguments": [{"value": argument}]}), Some(session)).await
        };
        let r = r.await;
        self.release_group(session, &group);
        r.map(|_| ())
    }

    /// Lets the script objects of a group go. Every reading has a group of its own ([`own_group`]): they run beside each other,
    /// and a release takes the objects of every call of the group.
    pub(crate) fn release_group(&self, session: &str, group: &str) {
        self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": group}), Some(session));
    }

    /// The node behind a script object: its backend id and the rest of `DOM.describeNode`.
    async fn node_of(&self, session: &str, object: &str) -> Result<(i64, Value)> {
        let d = self.inner.conn.call("DOM.describeNode", json!({"objectId": object}), Some(session)).await?;
        let node = d["node"].clone();
        let backend = node["backendNodeId"].as_i64().ok_or_else(|| undetermined("the browser does not name the element"))?;
        Ok((backend, node))
    }

    /// The node a key pressed in the tab goes to, as (session, backend id); `None` when only a document has the focus.
    pub(crate) async fn focused_node(&self, tab: &str) -> Result<Option<(String, i64)>> {
        self.focused_node_in(tab, &own_group()).await
    }

    async fn focus_in(&self, tab: &str, group: &str) -> Result<Option<Focus>> {
        let mut session = self.tab_session(tab)?;
        let mut used = vec![session.clone()];
        let r = self.follow_focus(tab, group, &mut session, &mut used).await;
        for s in used {
            self.release_group(&s, group);
        }
        r
    }

    /// [`WebSession::focused_node`] with the script objects in a group.
    pub(crate) async fn focused_node_in(&self, tab: &str, group: &str) -> Result<Option<(String, i64)>> {
        Ok(match self.focus_in(tab, group).await? {
            Some(Focus::Element(session, backend)) => Some((session, backend)),
            _ => None,
        })
    }

    async fn follow_focus(&self, tab: &str, group: &str, session: &mut String, used: &mut Vec<String>) -> Result<Option<Focus>> {
        let mut frame = tab.to_owned();
        // The document of a frame of the same process or the shadow root to look in; `None`: the session's own document.
        let mut scope: Option<i64> = None;
        let mut last: Option<Focus> = None;
        for _ in 0..MAX_STEPS {
            let world = self.world(session, &frame).await?;
            let r = match scope {
                None => {
                    let mut p = json!({"expression": "document.activeElement", "objectGroup": group});
                    if let Some(w) = world {
                        p["contextId"] = json!(w);
                    }
                    self.inner.conn.call("Runtime.evaluate", p, Some(session.as_str())).await?
                }
                Some(backend) => {
                    let object = self.node_object(session, backend, world, group).await?;
                    let call = json!({"objectId": object, "functionDeclaration": "function(){return this.activeElement}", "objectGroup": group});
                    self.inner.conn.call("Runtime.callFunctionOn", call, Some(session.as_str())).await?
                }
            };
            if r.get("exceptionDetails").is_some() {
                return Err(undetermined("the page does not say which element has the focus"));
            }
            let Some(object) = r["result"]["objectId"].as_str() else {
                // A frame's document without a body: which site gets the key cannot be told.
                return if last.is_none() && frame != tab { Err(undetermined("the focus is in a frame that cannot be read")) } else { Ok(last) };
            };
            let (backend, node) = self.node_of(session, object).await?;
            // The browser's own shadow roots (inside a field) are not the page's.
            let root = node["shadowRoots"].as_array().into_iter().flatten().find(|r| r["shadowRootType"].as_str() != Some("user-agent"));
            if let Some(root) = root.and_then(|r| r["backendNodeId"].as_i64()) {
                scope = Some(root);
                last = Some(Focus::Element(session.clone(), backend));
                continue;
            }
            if let Some(child) = node["frameId"].as_str() {
                last = None;
                frame = child.to_owned();
                if let Some(doc) = node["contentDocument"]["backendNodeId"].as_i64() {
                    scope = Some(doc);
                    continue;
                }
                let own = self.inner.st().sessions.iter().find(|(_, s)| s.tab == tab && s.is_frame && s.target == frame).map(|(k, _)| k.clone());
                *session = own.ok_or_else(|| undetermined("the focus is in a frame that cannot be read"))?;
                used.push(session.clone());
                scope = None;
                continue;
            }
            if matches!(node["localName"].as_str(), Some("body" | "html")) {
                return Ok(Some(Focus::Document(session.clone(), backend)));
            }
            return Ok(Some(Focus::Element(session.clone(), backend)));
        }
        Err(undetermined("the focus is nested too deeply"))
    }

    async fn node_object(&self, session: &str, backend: i64, world: Option<i64>, group: &str) -> Result<String> {
        let mut p = json!({"backendNodeId": backend, "objectGroup": group});
        if let Some(w) = world {
            p["executionContextId"] = json!(w);
        }
        let r = self.inner.conn.call("DOM.resolveNode", p, Some(session)).await?;
        r["object"]["objectId"].as_str().map(str::to_owned).ok_or_else(|| undetermined("the browser does not give the element"))
    }

    /// A reference for a node of a tab's session.
    pub(crate) fn reference_of(&self, tab: &str, session: &str, backend: i64) -> Result<String> {
        let mut st = self.inner.st();
        let st = &mut *st;
        let epoch = st.sessions.get(session).map(|t| t.epoch).ok_or_else(|| undetermined("the frame is gone"))?;
        Ok(st.refs.reference(tab, session, epoch, backend))
    }

    /// What a key would do: the element it goes to (the one of `reference`, once focused, or the focused one) and the
    /// elements it activates besides. Without a reference `element` is `None` when nothing but a document has the focus, and
    /// `document` says which.
    pub async fn key_activation(&self, tab: &str, reference: Option<&str>, key: &KeyPress) -> Result<Activation> {
        let element = match reference {
            Some(r) => self.describe(r).await?,
            None => match self.focus_in(tab, &own_group()).await? {
                Some(Focus::Element(session, backend)) => self.describe(&self.reference_of(tab, &session, backend)?).await?,
                Some(Focus::Document(session, backend)) => return Ok(Activation { document: Some(self.reference_of(tab, &session, backend)?), ..Activation::default() }),
                None => return Ok(Activation::default()),
            },
        };
        let mut also = Vec::new();
        if key.activates() {
            let rt = self.resolve(&element.reference)?;
            let r = self.activated_by_key(&element.reference, &rt, &key.key).await;
            for backend in r? {
                also.push(self.describe(&self.reference_of(&rt.tab, &rt.session, backend)?).await?);
            }
        }
        Ok(Activation { element: Some(element), document: None, also })
    }

    async fn activated_by_key(&self, reference: &str, rt: &RefTarget, key: &str) -> Result<Vec<i64>> {
        let object = self.isolated_object_of(reference, rt).await?;
        let mut out = Vec::new();
        // One object an answer: a list of elements would need another protocol method.
        for i in 0..4 {
            let call = json!({"objectId": object.id, "functionDeclaration": dom::KEY_ACTIVATES_JS, "arguments": [{"value": key}, {"value": i}], "objectGroup": object.group});
            let r = self.node_call(reference, rt, "Runtime.callFunctionOn", call).await?;
            if r.get("exceptionDetails").is_some() {
                return Err(undetermined("the page does not say what the key does"));
            }
            let Some(found) = r["result"]["objectId"].as_str() else { break };
            let backend = self.node_of(&rt.session, found).await?.0;
            if backend != rt.backend {
                out.push(backend);
            }
        }
        Ok(out)
    }

    /// What a click on the element would do: the element and, when the click activates another one (a control under the
    /// point, the link around it, the field of a label), that one. Scrolls the element into view.
    pub async fn click_activation(&self, reference: &str) -> Result<Activation> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        self.aim(reference, &rt).await.map(|a| a.0)
    }

    /// The activation of a click on the element and the point to click, in the tab's viewport.
    pub(crate) async fn aim(&self, reference: &str, rt: &RefTarget) -> Result<(Activation, f64, f64)> {
        let element = self.describe(reference).await?;
        let clicked = rt.backend;
        let own = self.element_of_text(reference, rt).await?;
        let hit = self.hit(reference, rt, &own).await?;
        let rt = &own;
        let mut also = Vec::new();
        if let Some(b) = hit.activates.filter(|b| *b != clicked) {
            also.push(self.describe(&self.reference_of(&rt.tab, &rt.session, b)?).await?);
        }
        let mut said: Vec<String> = also.iter().chain([&element]).map(|e| words(e.judged_name())).collect();
        // (The element, whether its text counts beside its label, whether that is without the controls inside it.)
        let mut around: Vec<(i64, bool, bool)> = hit.between.into_iter().map(|b| (b, true, b == rt.backend)).collect();
        if hit.above {
            around.extend(self.named_above(reference, rt).await?.into_iter().map(|(b, text)| (b, text, true)));
        }
        for (b, text, apart) in around {
            let r = self.reference_of(&rt.tab, &rt.session, b)?;
            let (whole, shown) = match text {
                true => self.shown_text(&r, &RefTarget { backend: b, ..rt.clone() }, true, apart).await?,
                false => self.own_label(&r, &RefTarget { backend: b, ..rt.clone() }).await?,
            };
            let text = words(&whole);
            if text.is_empty() || said.iter().any(|s| s.contains(&text)) {
                continue;
            }
            said.push(text);
            // The page can make an editor a plain element again: what the person typed there stays out of what is shown.
            let made_of_content = json!({"backendDOMNodeId": b, "name": {"value": shown}});
            let shown = self.name_without_typed(&RefTarget { backend: b, ..rt.clone() }, &made_of_content).await?;
            let (name, judged) = self.name_and_judged(whole, shown);
            also.push(ElementInfo { name, judged, ..self.describe(&r).await? });
        }
        Ok((Activation { element: Some(element), document: None, also }, hit.x, hit.y))
    }

    /// The elements around the one clicked, up to the first that acts by itself, that may have the click handler and say
    /// something of their own (job-qa9t: a `<div>` with `onclick` and a title around an icon). Nothing tells reliably which
    /// element has a handler, and a page has many around every element, so what is taken stays narrow, or every click in a
    /// dialog "Delete the machine?" would be asked about: the label and the title of an element that is no region, dialog, list
    /// or the like; and of one that says itself that it takes clicks (`onclick`, a hand cursor of its own) the short text too
    /// (`true`).
    async fn named_above(&self, reference: &str, rt: &RefTarget) -> Result<Vec<(i64, bool)>> {
        let object = self.isolated_object_of(reference, rt).await?;
        let mut out = Vec::new();
        for i in 0..MAX_STEPS {
            for all in [true, false] {
                let call = json!({"objectId": object.id, "functionDeclaration": dom::NAMED_ABOVE_JS, "arguments": [{"value": i}, {"value": all}], "objectGroup": object.group});
                let r = self.node_call(reference, rt, "Runtime.callFunctionOn", call).await?;
                if r.get("exceptionDetails").is_some() {
                    return Err(undetermined("the page does not say what is around the element"));
                }
                match r["result"]["objectId"].as_str() {
                    Some(found) => {
                        out.push((self.node_of(&rt.session, found).await?.0, all));
                        break;
                    }
                    // The second question is whether there is one of the other kind at this place.
                    None if all => {}
                    None => return Ok(out),
                }
            }
        }
        Ok(out)
    }

    /// The label and the title of an element itself, as [`WebSession::shown_text`] gives a text.
    async fn own_label(&self, reference: &str, rt: &RefTarget) -> Result<(String, String)> {
        let object = self.isolated_object_of(reference, rt).await?;
        let v = self.call_object(reference, rt, object, dom::OWN_LABEL_JS, Vec::new()).await?;
        let label = v.as_str().ok_or_else(|| undetermined("the page does not say what the element shows"))?;
        Ok((label.to_owned(), label.chars().take(500).collect()))
    }

    /// The element a text is in, or the element itself. A snapshot has references of texts too, and the text below an icon is often all
    /// that a page says of it, but the browser names an element under a point and never a text.
    pub(crate) async fn element_of_text(&self, reference: &str, rt: &RefTarget) -> Result<RefTarget> {
        let node = self.node_call(reference, rt, "DOM.describeNode", json!({"backendNodeId": rt.backend})).await?;
        if node["node"]["nodeType"].as_i64() != Some(3) {
            return Ok(rt.clone());
        }
        let object = self.isolated_object_of(reference, rt).await?;
        let call = json!({"objectId": object.id, "functionDeclaration": "function(){const p=this.parentNode;return p&&p.nodeType===11?p.host||null:p}", "objectGroup": object.group});
        let r = self.node_call(reference, rt, "Runtime.callFunctionOn", call).await?;
        let Some(o) = r["result"]["objectId"].as_str().filter(|_| r.get("exceptionDetails").is_none()) else {
            return Err(undetermined("the page does not say which element the text is in"));
        };
        Ok(RefTarget { backend: self.node_of(&rt.session, o).await?.0, ..rt.clone() })
    }

    /// `at`: what is clicked. `rt`: the element that gets the click, another one only for a text ([`Self::element_of_text`]).
    async fn hit(&self, reference: &str, at: &RefTarget, rt: &RefTarget) -> Result<Hit> {
        let _ = self.node_call(reference, rt, "DOM.scrollIntoViewIfNeeded", json!({"backendNodeId": at.backend})).await;
        let (x, y, w, h) = self.quad(reference, at).await?.ok_or_else(|| WebError::WrongElement("the element is not displayed".into()))?;
        // Whole CSS pixels: the hit test takes no others, and the click must go to the point that was tested.
        let (x, y) = ((x + w / 2.0).floor(), (y + h / 2.0).floor());
        let covered = || WebError::WrongElement(COVERED.into());
        let hit = self.node_at(&rt.session, x, y).await?.ok_or_else(covered)?;
        let node = self.node_call(reference, rt, "DOM.describeNode", json!({"backendNodeId": hit})).await?;
        if node["node"]["frameId"].is_string() {
            return Err(WebError::WrongElement("the point is inside a frame: act on an element of the frame instead".into()));
        }
        let ax = self.node_call(reference, rt, "Accessibility.getPartialAXTree", json!({"backendNodeId": hit, "fetchRelatives": true})).await?;
        let path = ancestors(&ax, hit);
        if path.is_empty() {
            return Err(undetermined("the browser does not say what is under the click"));
        }
        let mut within = path.iter().any(|n| n["backendDOMNodeId"].as_i64() == Some(rt.backend));
        let mut activates = None;
        let (mut between, mut below, mut above) = (Vec::new(), true, false);
        for n in &path {
            let Some(b) = n["backendDOMNodeId"].as_i64() else { continue };
            let own = b == rt.backend;
            let role = n["role"]["value"].as_str().unwrap_or_default();
            let ignored = n["ignored"].as_bool().unwrap_or(false);
            let tag = if ignored { self.tag_and_role(reference, rt, b).await? } else { (String::new(), String::new()) };
            if role == "LabelText" || tag.0 == "label" {
                if let Some(c) = self.control_of_label(reference, rt, b).await? {
                    // A click on its label is a click on the field.
                    within |= c == rt.backend;
                    activates = Some(c);
                    above = false;
                    break;
                }
                if below {
                    between.push(b);
                }
                below &= !own;
                above |= own;
                continue;
            }
            if INTERACTIVE_ROLES.contains(&role) || INTERACTIVE_TAGS.contains(&tag.0.as_str()) || INTERACTIVE_ROLES.contains(&tag.1.as_str()) {
                activates = Some(b);
                break;
            }
            if below && role != "RootWebArea" {
                between.push(b);
            }
            below &= !own;
            above |= own;
        }
        if !within {
            return Err(covered());
        }
        let (x, y) = self.in_tab(&rt.session, x, y).await?;
        Ok(Hit { between, activates, above, x, y })
    }

    /// The node a mouse event at a point of a session's viewport goes to. `pointer-events: none` is honoured, as for a
    /// real click: such an element does not get it.
    async fn node_at(&self, session: &str, x: f64, y: f64) -> Result<Option<i64>> {
        let p = json!({"x": x as i64, "y": y as i64, "includeUserAgentShadowDOM": false, "ignorePointerEventsNone": false});
        match self.inner.conn.call("DOM.getNodeForLocation", p, Some(session)).await {
            Ok(r) => Ok(r["backendNodeId"].as_i64()),
            Err(WebError::Protocol(_, m)) if m.contains("No node found at given location") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The tag of an element the accessibility tree leaves out, and its `role` (`link` for an `<a>` with an address).
    async fn tag_and_role(&self, reference: &str, rt: &RefTarget, backend: i64) -> Result<(String, String)> {
        let d = self.node_call(reference, rt, "DOM.describeNode", json!({"backendNodeId": backend})).await?;
        let node = &d["node"];
        let attrs = dom::attrs_of(node);
        let tag = node["localName"].as_str().unwrap_or_default().to_ascii_lowercase();
        let role = match attrs.get("role") {
            Some(r) => r.split_whitespace().next().unwrap_or_default().to_ascii_lowercase(),
            None if tag == "a" && attrs.contains_key("href") => "link".into(),
            None => String::new(),
        };
        Ok((tag, role))
    }

    async fn control_of_label(&self, reference: &str, rt: &RefTarget, label: i64) -> Result<Option<i64>> {
        let object = self.isolated_object_of(reference, &RefTarget { backend: label, ..rt.clone() }).await?;
        let call = json!({"objectId": object.id, "functionDeclaration": "function(){return this.control||null}", "objectGroup": object.group});
        let r = self.node_call(reference, rt, "Runtime.callFunctionOn", call).await?;
        match r["result"]["objectId"].as_str() {
            Some(o) => self.node_of(&rt.session, o).await.map(|n| Some(n.0)),
            None if r.get("exceptionDetails").is_some() => Err(undetermined("the page does not say which field the label belongs to")),
            None => Ok(None),
        }
    }

    /// A point of a session's viewport in the tab's viewport. For a cross-process frame every frame element on the way
    /// must itself be what lies under the point (an overlay of the parent page would get the click), and must show its
    /// document at its own size.
    async fn in_tab(&self, session: &str, x: f64, y: f64) -> Result<(f64, f64)> {
        let (mut x, mut y, mut cur) = (x, y, session.to_owned());
        for _ in 0..MAX_STEPS {
            let (target, parent) = match self.inner.st().sessions.get(&cur) {
                Some(ts) if ts.is_frame => (ts.target.clone(), ts.parent.clone()),
                Some(_) => return Ok((x, y)),
                None => return Err(undetermined("the frame is gone")),
            };
            let parent = parent.ok_or_else(|| undetermined("the frame's page is not known"))?;
            let c = &self.inner.conn;
            let owner = c.call("DOM.getFrameOwner", json!({"frameId": target}), Some(&parent)).await?["backendNodeId"].as_i64().ok_or_else(|| undetermined("the frame has no element"))?;
            let bm = c.call("DOM.getBoxModel", json!({"backendNodeId": owner}), Some(&parent)).await?;
            let q: Vec<f64> = bm["model"]["content"].as_array().into_iter().flatten().filter_map(Value::as_f64).collect();
            let view = c.call("Page.getLayoutMetrics", json!({}), Some(&cur)).await?;
            let view = (view["cssLayoutViewport"]["clientWidth"].as_f64().unwrap_or(-1.0), view["cssLayoutViewport"]["clientHeight"].as_f64().unwrap_or(-1.0));
            if !shown_at_own_size(&q, view) {
                return Err(undetermined("the frame is shown scaled or turned"));
            }
            (x, y) = ((x + q[0]).floor(), (y + q[1]).floor());
            if self.node_at(&parent, x, y).await? != Some(owner) {
                return Err(WebError::WrongElement(COVERED.into()));
            }
            cur = parent;
        }
        Err(undetermined("the frame is nested too deeply"))
    }

    /// What a person would read on an element: the whole for the gate, and the part to show, without the content of editable
    /// elements ([`dom::SHOWN_TEXT_JS`]). `all`: its label, its text and its title, not only the first of them. `apart`: without
    /// the controls inside it.
    pub(crate) async fn shown_text(&self, reference: &str, rt: &RefTarget, all: bool, apart: bool) -> Result<(String, String)> {
        let object = self.isolated_object_of(reference, rt).await?;
        let v = self.call_object(reference, rt, object, dom::SHOWN_TEXT_JS, vec![json!(all), json!(apart)]).await?;
        match (v[0].as_str(), v[1].as_str()) {
            (Some(whole), Some(shown)) => Ok((whole.to_owned(), shown.to_owned())),
            _ => Err(undetermined("the page does not say what the element shows")),
        }
    }

    /// The focused element of a tab with its role and name; `None` when only a document has the focus.
    pub async fn focused(&self, tab: &str) -> Result<Option<ElementInfo>> {
        match self.focused_node(tab).await? {
            Some((session, backend)) => self.describe(&self.reference_of(tab, &session, backend)?).await.map(Some),
            None => Ok(None),
        }
    }
}

/// A text for comparing: its words in lower case.
fn words(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The nodes of a partial accessibility tree from the node of `backend` up to its document.
pub(crate) fn ancestors(ax: &Value, backend: i64) -> Vec<&Value> {
    let nodes: Vec<&Value> = ax["nodes"].as_array().into_iter().flatten().collect();
    let by_id: HashMap<&str, &Value> = nodes.iter().filter_map(|n| Some((n["nodeId"].as_str()?, *n))).collect();
    let mut out = Vec::new();
    let mut cur = nodes.iter().find(|n| n["backendDOMNodeId"].as_i64() == Some(backend)).copied();
    while let Some(n) = cur {
        out.push(n);
        if out.len() >= MAX_STEPS || n["role"]["value"].as_str() == Some("RootWebArea") {
            break;
        }
        cur = n["parentId"].as_str().and_then(|p| by_id.get(p).copied());
    }
    out
}

/// Whether a frame element's content box (a quad of four corners) shows a viewport of the given size without scaling or
/// turning it.
pub(crate) fn shown_at_own_size(q: &[f64], view: (f64, f64)) -> bool {
    let near = |a: f64, b: f64, by: f64| (a - b).abs() <= by;
    q.len() == 8 && near(q[1], q[3], 0.5) && near(q[0], q[6], 0.5) && near(q[2], q[4], 0.5) && near(q[2] - q[0], view.0, SCROLLBAR) && near(q[5] - q[1], view.1, SCROLLBAR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_at_its_own_size_or_not() {
        let q = |x: f64, y: f64, w: f64, h: f64| [x, y, x + w, y, x + w, y + h, x, y + h];
        assert!(shown_at_own_size(&q(10.0, 20.0, 600.0, 110.0), (600.0, 110.0)));
        assert!(shown_at_own_size(&q(10.0, 20.0, 600.0, 110.0), (585.0, 95.0)), "scroll bars");
        assert!(!shown_at_own_size(&q(10.0, 20.0, 300.0, 55.0), (600.0, 110.0)), "scaled");
        assert!(!shown_at_own_size(&[0.0, 0.0, 10.0, 10.0, 0.0, 20.0, -10.0, 10.0], (14.0, 14.0)), "turned");
        assert!(!shown_at_own_size(&[], (0.0, 0.0)));
    }

    #[test]
    fn the_path_goes_up_to_the_document() {
        let n = |id: &str, parent: &str, b: i64, role: &str| json!({"nodeId": id, "parentId": parent, "backendDOMNodeId": b, "role": {"value": role}});
        let ax = json!({"nodes": [n("3", "2", 13, "generic"), n("9", "3", 19, "StaticText"), n("2", "1", 12, "button"), n("1", "0", 11, "RootWebArea"), n("0", "", 10, "Iframe")]});
        let ids: Vec<i64> = ancestors(&ax, 13).iter().filter_map(|n| n["backendDOMNodeId"].as_i64()).collect();
        assert_eq!(ids, [13, 12, 11]);
        assert!(ancestors(&ax, 99).is_empty());
    }
}
