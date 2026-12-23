//! What the tools do on a page: the snapshot with references, the password-field detection, the element's role and
//! name for the gate, the actions by reference, the user-edited fields, the screenshot and the `<select>` options.

use crate::dom::{self, FrameKind};
use crate::error::{Result, SecretKind, WebError};
use crate::events::*;
use crate::input::{key_events, KeyPress};
use crate::session::{NodeKey, WebSession};
use crate::snapshot::{render, FieldMark, RefTarget, Tree};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// How long an input call may wait for the page.
const INPUT_TIMEOUT: Duration = Duration::from_secs(15);

/// A secret field found in one target session.
struct Found {
    session: String,
    backend: i64,
    kind: SecretKind,
    frame: FrameKind,
    shadow: Option<dom::ShadowKind>,
}

/// The hash of a field's value as [`dom::hash_function`] computes it in the page.
fn value_hash(value: &str) -> String {
    Sha256::digest(value.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

impl WebSession {
    /// Where a reference points, if it is still usable.
    fn resolve(&self, reference: &str) -> Result<RefTarget> {
        let st = self.inner.st();
        let rt = st.refs.get(reference).cloned().ok_or_else(|| WebError::UnknownReference(reference.to_owned()))?;
        if !st.tabs.contains_key(&rt.tab) {
            return Err(WebError::TargetGone(rt.tab));
        }
        match st.sessions.get(&rt.session) {
            Some(ts) if ts.epoch == rt.epoch => Ok(rt),
            _ => Err(WebError::StaleReference(reference.to_owned())),
        }
    }

    fn key_of(rt: &RefTarget) -> NodeKey {
        (rt.session.clone(), rt.epoch, rt.backend)
    }

    /// A call about an element: a gone node or frame becomes a stale reference.
    async fn node_call(&self, reference: &str, rt: &RefTarget, method: &str, params: Value) -> Result<Value> {
        match self.inner.conn.call(method, params, Some(&rt.session)).await {
            Err(WebError::Protocol(_, m)) if dom::is_gone_message(&m) => Err(WebError::StaleReference(reference.to_owned())),
            Err(WebError::TargetGone(_)) => Err(WebError::StaleReference(reference.to_owned())),
            r => r,
        }
    }

    async fn object_of(&self, reference: &str, rt: &RefTarget) -> Result<String> {
        let r = self.node_call(reference, rt, "DOM.resolveNode", json!({"backendNodeId": rt.backend, "objectGroup": "partnerit"})).await?;
        r["object"]["objectId"].as_str().map(str::to_owned).ok_or_else(|| WebError::StaleReference(reference.to_owned()))
    }

    /// The element as an object of a script world of our own in the element's frame, and whether it is one. There the
    /// page's scripts have replaced nothing: neither what says whose document the field is in, nor what the user's
    /// password passes through ([`dom::FILL_JS`]). The browser does not say which frame a node is in; it resolves the node
    /// only in a world of its own frame, so the frames of the target are tried in turn.
    ///
    /// A window of an older version, which hosts the browser of a local session, refuses `Page.createIsolatedWorld`: the
    /// element is then an object of the page's own world, as it was before (`false`).
    async fn isolated_object_of(&self, reference: &str, rt: &RefTarget) -> Result<(String, bool)> {
        let tree = self.node_call(reference, rt, "Page.getFrameTree", json!({})).await?;
        let mut frames = Vec::new();
        let mut next = vec![&tree["frameTree"]];
        while let Some(t) = next.pop() {
            frames.extend(t["frame"]["id"].as_str());
            next.extend(t["childFrames"].as_array().into_iter().flatten());
        }
        for frame in frames {
            let world = match self.inner.conn.call("Page.createIsolatedWorld", json!({"frameId": frame, "worldName": "partnerit"}), Some(&rt.session)).await {
                Ok(w) => w,
                Err(WebError::Protocol(_, m)) if m.contains("allow-list") => return Ok((self.object_of(reference, rt).await?, false)),
                // The frame is gone meanwhile.
                Err(WebError::Protocol(..)) => continue,
                Err(e) => return Err(e),
            };
            let node = json!({"backendNodeId": rt.backend, "objectGroup": "partnerit", "executionContextId": world["executionContextId"]});
            match self.inner.conn.call("DOM.resolveNode", node, Some(&rt.session)).await {
                Ok(r) => {
                    if let Some(id) = r["object"]["objectId"].as_str() {
                        return Ok((id.to_owned(), true));
                    }
                }
                Err(WebError::Protocol(..)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(WebError::StaleReference(reference.to_owned()))
    }

    async fn call_on(&self, reference: &str, rt: &RefTarget, function: &str, args: Vec<Value>) -> Result<Value> {
        let object = self.object_of(reference, rt).await?;
        self.call_object(reference, rt, object, function, args).await
    }

    async fn call_object(&self, reference: &str, rt: &RefTarget, object: String, function: &str, args: Vec<Value>) -> Result<Value> {
        let r = self
            .node_call(
                reference,
                rt,
                "Runtime.callFunctionOn",
                json!({"objectId": object, "functionDeclaration": function, "arguments": args.into_iter().map(|a| json!({"value": a})).collect::<Vec<_>>(), "returnByValue": true, "awaitPromise": true}),
            )
            .await;
        self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(&rt.session));
        let r = r?;
        if let Some(e) = r.get("exceptionDetails") {
            return Err(WebError::Protocol("Runtime.callFunctionOn".into(), e["text"].as_str().unwrap_or("exception").to_owned()));
        }
        Ok(r["result"]["value"].clone())
    }

    /// The element behind a reference: its role and name (for the gate and the audit), its tag, whether it is a
    /// secret field and whether the user edited it.
    pub async fn describe(&self, reference: &str) -> Result<ElementInfo> {
        let rt = self.resolve(reference)?;
        let node = self.node_call(reference, &rt, "DOM.describeNode", json!({"backendNodeId": rt.backend})).await?;
        let node = &node["node"];
        let tag = node["nodeName"].as_str().unwrap_or_default().to_owned();
        let attrs: HashMap<String, String> = node["attributes"]
            .as_array()
            .map(|a| a.chunks(2).filter_map(|p| Some((p.first()?.as_str()?.to_ascii_lowercase(), p.get(1)?.as_str()?.to_owned()))).collect())
            .unwrap_or_default();
        let key = Self::key_of(&rt);
        let mut secret = dom::secret_kind(&tag, &attrs);
        {
            let mut st = self.inner.st();
            if secret.is_some() {
                st.secret_sticky.insert(key.clone());
            } else if st.secret_sticky.contains(&key) {
                secret = Some(SecretKind::Password);
            }
        }
        let ax = self
            .node_call(reference, &rt, "Accessibility.getPartialAXTree", json!({"backendNodeId": rt.backend, "fetchRelatives": false}))
            .await
            .unwrap_or_default();
        let n = ax["nodes"]
            .as_array()
            .and_then(|a| a.iter().find(|n| n["backendDOMNodeId"].as_i64() == Some(rt.backend)).or_else(|| a.first()))
            .cloned()
            .unwrap_or_default();
        // A masked value in the tree is a password, whatever the DOM says.
        if secret.is_none() && n["value"]["value"].as_str().is_some_and(|v| !v.is_empty() && v.chars().all(|c| c == '•')) {
            secret = Some(SecretKind::Password);
        }
        let edited = self.inner.st().edited.contains(&key);
        Ok(ElementInfo {
            reference: reference.to_owned(),
            tab: rt.tab.clone(),
            role: n["role"]["value"].as_str().unwrap_or_default().to_owned(),
            name: n["name"]["value"].as_str().unwrap_or_default().to_owned(),
            tag: tag.to_ascii_lowercase(),
            secret,
            edited_by_user: edited,
        })
    }

    /// Every password and one-time-code field of a target session's documents.
    async fn find_secrets(&self, session: &str, is_frame: bool) -> Result<Vec<Found>> {
        let doc = self.inner.conn.call("DOM.getDocument", json!({"depth": -1, "pierce": true}), Some(session)).await;
        // `getDocument` turns on the DOM domain's events for the whole tree; they are not needed.
        self.inner.conn.post("DOM.disable", json!({}), Some(session));
        let doc = match doc {
            Err(WebError::TargetGone(_)) => return Ok(Vec::new()),
            r => r?,
        };
        Ok(dom::controls(&doc["root"])
            .into_iter()
            .filter_map(|c| {
                let kind = dom::secret_kind(&c.tag, &c.attrs)?;
                let frame = if is_frame {
                    FrameKind::CrossProcessFrame
                } else if c.in_frame {
                    FrameKind::SameProcessFrame
                } else {
                    FrameKind::Main
                };
                Some(Found { session: session.to_owned(), backend: c.backend, kind, frame, shadow: c.shadow })
            })
            .collect())
    }

    async fn all_secrets(&self, tab: &str) -> Result<Vec<Found>> {
        let mut out = Vec::new();
        for (i, s) in self.tab_sessions(tab)?.into_iter().enumerate() {
            out.extend(self.find_secrets(&s, i > 0).await?);
        }
        let mut st = self.inner.st();
        let st = &mut *st;
        for f in &out {
            if let Some(ts) = st.sessions.get(&f.session) {
                st.secret_sticky.insert((f.session.clone(), ts.epoch, f.backend));
            }
        }
        Ok(out)
    }

    /// The password and one-time-code fields of a tab: its document, its frames (also cross-origin ones, which are
    /// targets of their own) and open and closed shadow roots.
    pub async fn secret_fields(&self, tab: &str) -> Result<Vec<SecretField>> {
        let found = self.all_secrets(tab).await?;
        let mut st = self.inner.st();
        let st = &mut *st;
        Ok(found
            .into_iter()
            .filter_map(|f| {
                let epoch = st.sessions.get(&f.session)?.epoch;
                let reference = st.refs.reference(tab, &f.session, epoch, f.backend);
                Some(SecretField { reference, kind: f.kind, frame: f.frame, shadow: f.shadow })
            })
            .collect())
    }

    /// The page as text: the accessibility tree of the tab and of its frames, pruned, with a reference per element.
    /// Values of secret fields and of fields the user edited are not in it.
    pub async fn snapshot(&self, tab: &str) -> Result<Snapshot> {
        self.refuse_if_dialog(tab)?;
        let sessions = self.tab_sessions(tab)?;
        let secrets = self.all_secrets(tab).await?;
        let c = self.inner.conn.clone();
        let mut trees: Vec<Tree> = Vec::new();
        // (session, frame id) → tree index; and the frames to link to their owners.
        let mut index: HashMap<(String, String), usize> = HashMap::new();
        let mut links: Vec<(String, String, Option<String>, usize)> = Vec::new();
        for (si, s) in sessions.iter().enumerate() {
            let epoch = match self.inner.st().sessions.get(s) {
                Some(ts) => ts.epoch,
                None => continue,
            };
            let ft = match c.call("Page.getFrameTree", json!({}), Some(s)).await {
                Ok(v) => v,
                Err(WebError::TargetGone(_)) => continue,
                Err(e) => return Err(e),
            };
            let mut frames: Vec<(String, Option<String>)> = Vec::new();
            let mut stack = vec![&ft["frameTree"]];
            while let Some(f) = stack.pop() {
                frames.push((f["frame"]["id"].as_str().unwrap_or_default().to_owned(), f["frame"]["parentId"].as_str().map(str::to_owned)));
                for ch in f["childFrames"].as_array().into_iter().flatten() {
                    stack.push(ch);
                }
            }
            for (fi, (fid, parent)) in frames.into_iter().enumerate() {
                let params = if fi == 0 { json!({}) } else { json!({"frameId": fid}) };
                let nodes = match c.call("Accessibility.getFullAXTree", params, Some(s)).await {
                    Ok(v) => v["nodes"].as_array().cloned().unwrap_or_default(),
                    Err(WebError::Protocol(..)) if fi > 0 => continue,
                    Err(WebError::TargetGone(_)) if si > 0 => continue,
                    Err(e) => return Err(e),
                };
                let idx = trees.len();
                trees.push(Tree { session: s.clone(), epoch, nodes, frames: HashMap::new() });
                index.insert((s.clone(), fid.clone()), idx);
                if fi > 0 {
                    links.push((s.clone(), fid, parent, idx));
                } else if si > 0 {
                    links.push((s.clone(), fid, None, idx));
                }
            }
        }
        for (s, fid, parent, idx) in links {
            // The owner (`<iframe>`) is in the same session for a frame of the same process, in the parent target's
            // session for a cross-process frame.
            let owner_session = match &parent {
                Some(_) => s.clone(),
                None => match self.inner.st().sessions.get(&s).and_then(|t| t.parent.clone()) {
                    Some(p) => p,
                    None => continue,
                },
            };
            let Ok(o) = c.call("DOM.getFrameOwner", json!({"frameId": fid}), Some(&owner_session)).await else { continue };
            let Some(owner) = o["backendNodeId"].as_i64() else { continue };
            let host = match &parent {
                Some(pid) => index.get(&(s.clone(), pid.clone())).copied(),
                None => trees.iter().position(|t| t.session == owner_session && t.nodes.iter().any(|n| n["backendDOMNodeId"].as_i64() == Some(owner))),
            };
            if let Some(h) = host {
                trees[h].frames.insert(owner, idx);
            }
        }
        let secret_map: HashMap<(String, i64), SecretKind> = secrets.iter().map(|f| ((f.session.clone(), f.backend), f.kind)).collect();
        let info = c.call("Target.getTargetInfo", json!({"targetId": tab}), None).await?;
        let mut st = self.inner.st();
        let st = &mut *st;
        let epochs: HashMap<String, u64> = st.sessions.iter().map(|(k, v)| (k.clone(), v.epoch)).collect();
        let sticky = &st.secret_sticky;
        let edited = &st.edited;
        let mut edited_count = 0;
        // A field that shows the value of a secret field: the page replaced the password field by a plain one.
        let mut copies: HashSet<(&str, i64)> = HashSet::new();
        if !st.secret_values.is_empty() {
            for t in &trees {
                for n in &t.nodes {
                    if let (Some(b), Some(v)) = (n["backendDOMNodeId"].as_i64(), n["value"]["value"].as_str()) {
                        if st.secret_values.contains(&value_hash(v)) {
                            copies.insert((t.session.as_str(), b));
                        }
                    }
                }
            }
        }
        let mark = |s: &str, b: i64| -> Option<FieldMark> {
            if copies.contains(&(s, b)) {
                return Some(FieldMark::Secret(secret_map.get(&(s.to_owned(), b)).copied().unwrap_or(SecretKind::Password)));
            }
            if let Some(k) = secret_map.get(&(s.to_owned(), b)) {
                return Some(FieldMark::Secret(*k));
            }
            let key = (s.to_owned(), epochs.get(s).copied().unwrap_or_default(), b);
            if sticky.contains(&key) {
                return Some(FieldMark::Secret(SecretKind::Password));
            }
            edited.contains(&key).then_some(FieldMark::EditedByUser)
        };
        let r = render(&trees, tab, &mut st.refs, &mark);
        edited_count += st.edited.iter().filter(|k| sessions.contains(&k.0) && epochs.get(&k.0) == Some(&k.1)).count();
        Ok(Snapshot {
            tab: tab.to_owned(),
            url: info["targetInfo"]["url"].as_str().unwrap_or_default().to_owned(),
            title: info["targetInfo"]["title"].as_str().unwrap_or_default().to_owned(),
            text: r.text,
            elements: r.elements,
            secret_fields: secrets.len(),
            edited_fields: edited_count,
        })
    }

    /// The offset of a cross-process frame's viewport in its tab's viewport (CSS pixels); zero for the tab itself.
    async fn frame_offset(&self, session: &str) -> Result<(f64, f64)> {
        let mut off = (0.0, 0.0);
        let mut cur = session.to_owned();
        for _ in 0..16 {
            let (target, parent) = match self.inner.st().sessions.get(&cur) {
                Some(ts) if ts.is_frame => (ts.target.clone(), ts.parent.clone()),
                _ => break,
            };
            let Some(parent) = parent else { break };
            let o = self.inner.conn.call("DOM.getFrameOwner", json!({"frameId": target}), Some(&parent)).await?;
            let b = o["backendNodeId"].as_i64().unwrap_or_default();
            let bm = self.inner.conn.call("DOM.getBoxModel", json!({"backendNodeId": b}), Some(&parent)).await?;
            let q = &bm["model"]["content"];
            off.0 += q[0].as_f64().unwrap_or_default();
            off.1 += q[1].as_f64().unwrap_or_default();
            cur = parent;
        }
        Ok(off)
    }

    /// The element's box in the tab's viewport, CSS pixels (x, y, width, height), scrolled into view first.
    async fn element_box(&self, reference: &str, rt: &RefTarget) -> Result<(f64, f64, f64, f64)> {
        let _ = self.node_call(reference, rt, "DOM.scrollIntoViewIfNeeded", json!({"backendNodeId": rt.backend})).await;
        self.quad_box(reference, rt).await?.ok_or_else(|| WebError::WrongElement("the element is not displayed".into()))
    }

    /// The element's box in the tab's viewport as it is now (no scrolling), CSS pixels; `None` when not laid out.
    async fn quad_box(&self, reference: &str, rt: &RefTarget) -> Result<Option<(f64, f64, f64, f64)>> {
        let q = match self.node_call(reference, rt, "DOM.getContentQuads", json!({"backendNodeId": rt.backend})).await {
            Err(WebError::Protocol(_, m)) if m.contains("layout object") => return Ok(None),
            r => r?,
        };
        let quad = q["quads"].as_array().and_then(|a| a.first()).and_then(Value::as_array).cloned().unwrap_or_default();
        if quad.len() < 8 {
            return Ok(None);
        }
        let xs: Vec<f64> = quad.iter().step_by(2).filter_map(Value::as_f64).collect();
        let ys: Vec<f64> = quad.iter().skip(1).step_by(2).filter_map(Value::as_f64).collect();
        let (x0, x1) = (xs.iter().cloned().fold(f64::MAX, f64::min), xs.iter().cloned().fold(f64::MIN, f64::max));
        let (y0, y1) = (ys.iter().cloned().fold(f64::MAX, f64::min), ys.iter().cloned().fold(f64::MIN, f64::max));
        let off = self.frame_offset(&rt.session).await?;
        Ok(Some((x0 + off.0, y0 + off.1, x1 - x0, y1 - y0)))
    }

    /// The element's box in frame pixels (x, y, width, height) where the viewport shows it now, without scrolling it
    /// (unlike [`WebSession::bounds`]); `None` when it is not laid out. Added for the tool layer (8.2), which masks
    /// the fields the user edited in a screenshot.
    pub async fn visible_bounds(&self, reference: &str) -> Result<Option<(f64, f64, f64, f64)>> {
        let rt = self.resolve(reference)?;
        let d = self.inner.dsf;
        Ok(self.quad_box(reference, &rt).await?.map(|(x, y, w, h)| (x * d, y * d, w * d, h * d)))
    }

    /// The element's box in frame pixels (x, y, width, height), after scrolling it into view: where the window draws a
    /// marker or crops the picture of the element an approval is about.
    pub async fn bounds(&self, reference: &str) -> Result<(f64, f64, f64, f64)> {
        let rt = self.resolve(reference)?;
        let (x, y, w, h) = self.element_box(reference, &rt).await?;
        let d = self.inner.dsf;
        Ok((x * d, y * d, w * d, h * d))
    }

    /// Whether the point hits the element (or something inside it): a covering element (an overlay, a cookie banner)
    /// would get the click instead, and the gate would have judged the wrong element. Only checked in the tab's own
    /// document; true when it cannot be told.
    async fn hits(&self, reference: &str, rt: &RefTarget, tab_session: &str, x: f64, y: f64) -> bool {
        if rt.session != tab_session {
            return true;
        }
        let Ok(hit) = self.inner.conn.call("DOM.getNodeForLocation", json!({"x": x.round() as i64, "y": y.round() as i64, "includeUserAgentShadowDOM": false, "ignorePointerEventsNone": true}), Some(tab_session)).await else {
            return true;
        };
        let Some(hb) = hit["backendNodeId"].as_i64() else { return true };
        if hb == rt.backend {
            return true;
        }
        let Ok(r) = self.inner.conn.call("DOM.resolveNode", json!({"backendNodeId": hb, "objectGroup": "partnerit"}), Some(tab_session)).await else { return true };
        let Some(hit_obj) = r["object"]["objectId"].as_str().map(str::to_owned) else { return true };
        let Ok(target) = self.object_of(reference, rt).await else { return true };
        let r = self
            .inner
            .conn
            .call(
                "Runtime.callFunctionOn",
                json!({"objectId": target, "functionDeclaration": "function(h){let n=h;while(n){if(n===this)return true;n=n.parentNode||n.host}return false}",
                       "arguments": [{"objectId": hit_obj}], "returnByValue": true}),
                Some(tab_session),
            )
            .await;
        self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(tab_session));
        r.map(|v| v["result"]["value"].as_bool().unwrap_or(true)).unwrap_or(true)
    }

    /// Clicks the element (left button, its centre, after scrolling it into view). The page sees trusted events.
    pub async fn click(&self, reference: &str) -> Result<ActionOutcome> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let ts = self.tab_session(&rt.tab)?;
        let element = self.describe(reference).await?;
        let (x, y, w, h) = self.element_box(reference, &rt).await?;
        let (cx, cy) = (x + w / 2.0, y + h / 2.0);
        if !self.hits(reference, &rt, &ts, cx, cy).await {
            return Err(WebError::WrongElement("another element covers it".into()));
        }
        self.inner.conn.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": cx, "y": cy}), Some(&ts)).await?;
        for t in ["mousePressed", "mouseReleased"] {
            let (_, dialog) = self
                .call_or_dialog(&rt.tab, "Input.dispatchMouseEvent", json!({"type": t, "x": cx, "y": cy, "button": "left", "buttons": if t == "mousePressed" {1} else {0}, "clickCount": 1}), &ts, INPUT_TIMEOUT)
                .await?;
            if dialog.is_some() {
                if t == "mousePressed" {
                    // The release still has to reach the page once the dialog is answered.
                    self.inner.conn.post("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "buttons": 0, "clickCount": 1}), Some(&ts));
                }
                return Ok(ActionOutcome { element: Some(element), dialog });
            }
        }
        Ok(ActionOutcome { element: Some(element), dialog: None })
    }

    /// Types text into the element (focus, then `Input.insertText`); `clear` replaces what is there. Refused with
    /// [`WebError::RefusedField`] for a password or one-time-code field: only the user enters those.
    pub async fn type_text(&self, reference: &str, text: &str, clear: bool) -> Result<ActionOutcome> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let element = self.describe(reference).await?;
        if let Some(k) = element.secret {
            return Err(WebError::RefusedField(k));
        }
        self.put_text(reference, &rt, text, clear).await?;
        let dialog = self.dialog(&rt.tab);
        Ok(ActionOutcome { element: Some(element), dialog })
    }

    async fn put_text(&self, reference: &str, rt: &RefTarget, text: &str, clear: bool) -> Result<()> {
        self.node_call(reference, rt, "DOM.focus", json!({"backendNodeId": rt.backend})).await?;
        if clear {
            self.call_on(reference, rt, dom::SELECT_ALL_JS, vec![]).await?;
            if text.is_empty() {
                for k in key_events(&KeyPress { key: "Delete".into(), modifiers: 0 }) {
                    self.call_or_dialog(&rt.tab, "Input.dispatchKeyEvent", k, &rt.session, INPUT_TIMEOUT).await?;
                }
                return Ok(());
            }
        }
        if !text.is_empty() {
            // Sent to the element's own target: it works for a cross-process frame too (spike 8.0).
            self.call_or_dialog(&rt.tab, "Input.insertText", json!({"text": text}), &rt.session, INPUT_TIMEOUT).await?;
        }
        Ok(())
    }

    /// What the field is now, read before the user is asked for its value (see [`WebSession::fill_secret`]).
    pub async fn field_state(&self, reference: &str) -> Result<FieldState> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let (object, isolated) = self.isolated_object_of(reference, &rt).await?;
        let v = self.call_object(reference, &rt, object, dom::FIELD_STATE_JS, vec![json!(isolated)]).await?;
        serde_json::from_value(v).map_err(|e| WebError::Protocol("field state".into(), e.to_string()))
    }

    /// The window's entry point for the user's answer to a password question: puts the text into the field (its
    /// content replaced), unless the field is no longer what `expected` says (its type, its document's origin) or does
    /// not take the focus: [`WebError::WrongElement`], and nothing is typed ([`dom::FILL_JS`]). The field is then
    /// treated as edited by the user, so its value stays out of snapshots, also when the page shows it in another field.
    /// Never to be offered to an agent.
    pub async fn fill_secret(&self, reference: &str, secret: &str, expected: &FieldState) -> Result<ElementInfo> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let element = self.describe(reference).await?;
        if !matches!(element.tag.as_str(), "input" | "textarea") {
            return Err(WebError::WrongElement(format!("a {} is not a text field", element.tag)));
        }
        {
            // Before the text is sent: a snapshot may be read meanwhile, and a call that fails late may have typed it.
            let mut st = self.inner.st();
            st.edited.insert(Self::key_of(&rt));
            if !secret.is_empty() {
                st.secret_values.insert(value_hash(secret));
            }
        }
        let (object, isolated) = self.isolated_object_of(reference, &rt).await?;
        if isolated != expected.isolated {
            return Err(WebError::WrongElement("the field changed after the user was asked".into()));
        }
        // The browser lets no script of a sandboxed frame take the focus without the user's click; this is not a script's.
        // A refusal of the browser decides nothing: the script takes the focus itself where it may, and looks where the
        // focus is. A dialog that a handler of the page opened on the way does: the script would wait behind it and fill
        // the field when it is closed, long after the user was told that nothing was filled. So the secret is not sent.
        match self.call_or_dialog(&rt.tab, "DOM.focus", json!({"backendNodeId": rt.backend}), &rt.session, INPUT_TIMEOUT).await {
            Ok((Some(_), _)) | Err(WebError::Protocol(..)) => {}
            Ok((None, _)) => return Err(WebError::DialogOpen),
            Err(e) => return Err(e),
        }
        self.refuse_if_dialog(&rt.tab)?;
        let call = json!({"objectId": object, "functionDeclaration": dom::FILL_JS, "arguments": [{"value": secret}, {"value": expected}], "returnByValue": true});
        let r = self.call_or_dialog(&rt.tab, "Runtime.callFunctionOn", call, &rt.session, INPUT_TIMEOUT).await;
        self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(&rt.session));
        // (`None`: a handler of the page opened a dialog. The script goes on when it is closed, with its own checks.)
        if let (Some(r), _) = r? {
            let why = match r["result"]["value"].as_str() {
                None if r.get("exceptionDetails").is_none() => None,
                Some("changed") => Some("the field changed after the user was asked"),
                Some("focus") => Some("the field does not keep the focus"),
                _ => Some("the field does not take text"),
            };
            if let Some(why) = why {
                return Err(WebError::WrongElement(why.into()));
            }
        }
        Ok(ElementInfo { edited_by_user: true, ..element })
    }

    /// Chooses an option of a `<select>` the way a user's keyboard does: the page gets one trusted `input` and one
    /// trusted `change` with the chosen value (none when the option is already the selection, as for a user who picks
    /// it again). The selection is read back afterwards: [`WebError::NotSelected`] when the page does not show the
    /// option. A disabled option or a disabled `<select>` is [`WebError::WrongElement`]; options inside `<optgroup>`
    /// are counted like the others (`HTMLSelectElement.options` order).
    ///
    /// How: the element gets the focus (`DOM.focus`), the selection is put on the option just before the wanted one by
    /// script (which fires no event), and one trusted key press moves onto the wanted option: `ArrowDown` (the next
    /// enabled option after that one is the wanted one, as it is enabled), or `Home` for the first option. On a
    /// focused closed drop-down Chromium on Linux and Windows changes the selection on these keys without opening its
    /// list and fires `input` and `change` at once. Deliberately not `Home` then `ArrowDown` n times, which the first
    /// design considered: every key press fires a `change`, and a page that acts on `change` (a form submitted on
    /// change, a framework loading data for each value) would see every option in between. A `<select multiple>` list
    /// box takes the same keys: a plain arrow key selects only the option it moves to, so the choice becomes the only
    /// selected option there too (as with the script this replaced; adding to a selection is not offered).
    pub async fn select_option(&self, reference: &str, choice: &OptionChoice) -> Result<ActionOutcome> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let element = self.describe(reference).await?;
        let (kind, wanted) = match choice {
            OptionChoice::Index(i) => ("index", json!(i)),
            OptionChoice::Value(v) => ("value", json!(v)),
            OptionChoice::Label(l) => ("label", json!(l)),
        };
        let found = self.call_on(reference, &rt, dom::SELECT_FIND_JS, vec![json!(kind), wanted.clone()]).await?;
        match found["error"].as_str() {
            Some("not_select") => return Err(WebError::WrongElement(format!("a {} is not a select", element.tag))),
            Some("no_option") => return Err(WebError::NoSuchOption(wanted.as_str().map(str::to_owned).unwrap_or_else(|| wanted.to_string()))),
            Some("disabled_select") => return Err(WebError::WrongElement("the select is disabled".into())),
            Some("disabled_option") => return Err(WebError::WrongElement(format!("the option {:?} is disabled", found["label"].as_str().unwrap_or_default()))),
            Some(other) => return Err(WebError::Protocol("select".into(), other.to_owned())),
            None => {}
        }
        let index = found["index"].as_i64().ok_or_else(|| WebError::Protocol("select".into(), "no option index".into()))?;
        if found["open"].as_bool() == Some(true) {
            // The browser's own list is open (a click on the drop-down opened it; the window draws its own list from
            // `focused_select` because this one is not in the screencast). While it is open the keys go to it and
            // `ArrowDown` only moves its highlight. `Escape` closes it without a change; the page does not get this
            // key (Chromium hands key events to an open popup, not to the page).
            for k in key_events(&KeyPress { key: "Escape".into(), modifiers: 0 }) {
                self.call_or_dialog(&rt.tab, "Input.dispatchKeyEvent", k, &rt.session, INPUT_TIMEOUT).await?;
            }
        }
        if found["already"].as_bool() == Some(true) {
            return Ok(ActionOutcome { element: Some(element), dialog: self.dialog(&rt.tab) });
        }
        self.node_call(reference, &rt, "DOM.focus", json!({"backendNodeId": rt.backend})).await?;
        let key = KeyPress { key: if index == 0 { "Home" } else { "ArrowDown" }.into(), modifiers: 0 };
        if index > 0 {
            self.call_on(reference, &rt, dom::SELECT_PRESET_JS, vec![json!(index - 1)]).await?;
        }
        let [down, up] = key_events(&key);
        let (_, dialog) = self.call_or_dialog(&rt.tab, "Input.dispatchKeyEvent", down, &rt.session, INPUT_TIMEOUT).await?;
        if dialog.is_some() {
            // A handler of the page opened a dialog: the page is blocked until it is answered, so the selection cannot
            // be read back now. The release still has to reach the page once the dialog is answered.
            self.inner.conn.post("Input.dispatchKeyEvent", up, Some(&rt.session));
            return Ok(ActionOutcome { element: Some(element), dialog });
        }
        let (_, dialog) = self.call_or_dialog(&rt.tab, "Input.dispatchKeyEvent", up, &rt.session, INPUT_TIMEOUT).await?;
        if dialog.is_some() {
            return Ok(ActionOutcome { element: Some(element), dialog });
        }
        let check = self.call_on(reference, &rt, dom::SELECT_CHECK_JS, vec![json!(index)]).await?;
        if check["ok"].as_bool() != Some(true) {
            let label = found["label"].as_str().unwrap_or_default();
            return Err(WebError::NotSelected(format!("{label:?} was chosen, the select shows {}", check["selected"])));
        }
        Ok(ActionOutcome { element: Some(element), dialog: self.dialog(&rt.tab) })
    }

    /// A `<select>`'s options, for the window to draw its own list.
    pub async fn select_options(&self, reference: &str) -> Result<SelectInfo> {
        let rt = self.resolve(reference)?;
        let v = self.call_on(reference, &rt, dom::SELECT_OPTIONS_JS, vec![]).await?;
        if v.is_null() {
            return Err(WebError::WrongElement("not a select".into()));
        }
        let options: Vec<SelectOption> = serde_json::from_value(v["options"].clone()).unwrap_or_default();
        let bounds = self.element_box(reference, &rt).await.ok().map(|(x, y, w, h)| {
            let d = self.inner.dsf;
            (x * d, y * d, w * d, h * d)
        });
        Ok(SelectInfo { reference: reference.to_owned(), multiple: v["multiple"].as_bool().unwrap_or(false), options, bounds })
    }

    /// The focused `<select>` of a tab, if any (the open list is not in the screencast: the window draws it from
    /// this and answers with [`WebSession::select_option`]).
    pub async fn focused_select(&self, tab: &str) -> Result<Option<SelectInfo>> {
        // The tab's document first; its cross-process frames only when the focus is in one of them.
        for (i, s) in self.tab_sessions(tab)?.into_iter().enumerate() {
            let r = match self.inner.conn.call("Runtime.evaluate", json!({"expression": dom::FOCUSED_SELECT_JS, "objectGroup": "partnerit"}), Some(&s)).await {
                Ok(r) => r,
                Err(WebError::TargetGone(_)) => continue,
                Err(e) => return Err(e),
            };
            if r["result"]["value"] == "frame" {
                continue;
            }
            let Some(obj) = r["result"]["objectId"].as_str() else {
                if i == 0 {
                    return Ok(None);
                }
                continue;
            };
            let d = self.inner.conn.call("DOM.describeNode", json!({"objectId": obj}), Some(&s)).await;
            self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(&s));
            let Some(backend) = d?["node"]["backendNodeId"].as_i64() else { continue };
            let reference = {
                let mut st = self.inner.st();
                let st = &mut *st;
                let Some(epoch) = st.sessions.get(&s).map(|t| t.epoch) else { continue };
                st.refs.reference(tab, &s, epoch, backend)
            };
            return self.select_options(&reference).await.map(Some);
        }
        Ok(None)
    }

    /// A reference for the element behind a protocol object of a target session; the object group is released.
    async fn reference_of_object(&self, tab: &str, session: &str, object: &str) -> Result<Option<String>> {
        let d = self.inner.conn.call("DOM.describeNode", json!({"objectId": object}), Some(session)).await;
        self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(session));
        let Some(backend) = d?["node"]["backendNodeId"].as_i64() else { return Ok(None) };
        let mut st = self.inner.st();
        let st = &mut *st;
        let Some(epoch) = st.sessions.get(session).map(|t| t.epoch) else { return Ok(None) };
        Ok(Some(st.refs.reference(tab, session, epoch, backend)))
    }

    /// The element a key pressed in the tab goes to (the focused one, also inside frames and open shadow roots), with
    /// its role and name; `None` when only the document has the focus. Added for the tool layer's gate (8.2): Enter on
    /// a focused "Delete" button is a click on it.
    pub async fn focused(&self, tab: &str) -> Result<Option<ElementInfo>> {
        for (i, s) in self.tab_sessions(tab)?.into_iter().enumerate() {
            let r = match self.inner.conn.call("Runtime.evaluate", json!({"expression": dom::FOCUSED_JS, "objectGroup": "partnerit"}), Some(&s)).await {
                Ok(r) => r,
                Err(WebError::TargetGone(_)) => continue,
                Err(e) => return Err(e),
            };
            if r["result"]["value"] == "frame" {
                continue;
            }
            let Some(obj) = r["result"]["objectId"].as_str() else {
                if i == 0 {
                    return Ok(None);
                }
                continue;
            };
            let Some(reference) = self.reference_of_object(tab, &s, obj).await? else { continue };
            return self.describe(&reference).await.map(Some);
        }
        Ok(None)
    }

    /// The button Enter in this field submits its form with (the form's default button), with its role and name;
    /// `None` when Enter in it submits through no button. Added for the tool layer's gate (8.2): the submission of a
    /// form through a destructive control is held like a click on it.
    pub async fn default_button(&self, reference: &str) -> Result<Option<ElementInfo>> {
        let rt = self.resolve(reference)?;
        let object = self.object_of(reference, &rt).await?;
        let r = self
            .node_call(reference, &rt, "Runtime.callFunctionOn", json!({"objectId": object, "functionDeclaration": dom::DEFAULT_BUTTON_JS, "objectGroup": "partnerit"}))
            .await;
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(&rt.session));
                return Err(e);
            }
        };
        let Some(obj) = r["result"]["objectId"].as_str() else {
            self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit"}), Some(&rt.session));
            return Ok(None);
        };
        let Some(button) = self.reference_of_object(&rt.tab, &rt.session, obj).await? else { return Ok(None) };
        self.describe(&button).await.map(Some)
    }

    /// Presses a key with modifiers in the tab (to the focused element).
    pub async fn key(&self, tab: &str, key: &KeyPress) -> Result<ActionOutcome> {
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        for k in key_events(key) {
            let (_, dialog) = self.call_or_dialog(tab, "Input.dispatchKeyEvent", k, &s, INPUT_TIMEOUT).await?;
            if dialog.is_some() {
                return Ok(ActionOutcome { element: None, dialog });
            }
        }
        Ok(ActionOutcome { element: None, dialog: None })
    }

    /// Focuses the element.
    pub async fn focus(&self, reference: &str) -> Result<ElementInfo> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        self.node_call(reference, &rt, "DOM.focus", json!({"backendNodeId": rt.backend})).await?;
        self.describe(reference).await
    }

    /// Scrolls the element into view.
    pub async fn scroll_to(&self, reference: &str) -> Result<ElementInfo> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        self.node_call(reference, &rt, "DOM.scrollIntoViewIfNeeded", json!({"backendNodeId": rt.backend})).await?;
        self.describe(reference).await
    }

    /// Scrolls the tab by CSS pixels (a wheel event in the middle of the viewport).
    pub async fn scroll_by(&self, tab: &str, dx: f64, dy: f64) -> Result<()> {
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        let m = self.inner.conn.call("Page.getLayoutMetrics", json!({}), Some(&s)).await?;
        let vp = &m["cssVisualViewport"];
        let (x, y) = (vp["clientWidth"].as_f64().unwrap_or(800.0) / 2.0, vp["clientHeight"].as_f64().unwrap_or(600.0) / 2.0);
        self.call_or_dialog(tab, "Input.dispatchMouseEvent", json!({"type": "mouseWheel", "x": x, "y": y, "deltaX": dx, "deltaY": dy}), &s, INPUT_TIMEOUT).await?;
        Ok(())
    }

    /// A PNG of the tab's viewport, or of one element.
    pub async fn screenshot(&self, tab: &str, reference: Option<&str>) -> Result<Vec<u8>> {
        let s = self.tab_session(tab)?;
        let mut params = json!({"format": "png"});
        if let Some(r) = reference {
            let rt = self.resolve(r)?;
            if rt.tab != tab {
                return Err(WebError::WrongElement("the element is in another tab".into()));
            }
            let (x, y, w, h) = self.element_box(r, &rt).await?;
            let m = self.inner.conn.call("Page.getLayoutMetrics", json!({}), Some(&s)).await?;
            let (px, py) = (m["cssVisualViewport"]["pageX"].as_f64().unwrap_or(0.0), m["cssVisualViewport"]["pageY"].as_f64().unwrap_or(0.0));
            params["clip"] = json!({"x": x + px, "y": y + py, "width": w.max(1.0), "height": h.max(1.0), "scale": 1});
        }
        let v = self.inner.conn.call("Page.captureScreenshot", params, Some(&s)).await?;
        base64::engine::general_purpose::STANDARD.decode(v["data"].as_str().unwrap_or_default()).map_err(|e| WebError::Protocol("Page.captureScreenshot".into(), e.to_string()))
    }

    // ----------------------------------------------------------------------------------------------------------------
    // The user's control

    /// Hashes of every form control of the tab, computed in the page (SHA-256): (key, (hash, empty)).
    async fn control_hashes(&self, tab: &str) -> Result<HashMap<NodeKey, (String, bool)>> {
        let mut out = HashMap::new();
        let f = dom::hash_function();
        for s in self.tab_sessions(tab)? {
            let Some(epoch) = self.inner.st().sessions.get(&s).map(|t| t.epoch) else { continue };
            let doc = self.inner.conn.call("DOM.getDocument", json!({"depth": -1, "pierce": true}), Some(&s)).await;
            self.inner.conn.post("DOM.disable", json!({}), Some(&s));
            let Ok(doc) = doc else { continue };
            for c in dom::controls(&doc["root"]) {
                let Ok(r) = self.inner.conn.call("DOM.resolveNode", json!({"backendNodeId": c.backend, "objectGroup": "partnerit-hash"}), Some(&s)).await else { continue };
                let Some(obj) = r["object"]["objectId"].as_str() else { continue };
                let Ok(v) = self.inner.conn.call("Runtime.callFunctionOn", json!({"objectId": obj, "functionDeclaration": f, "returnByValue": true}), Some(&s)).await else { continue };
                let v = &v["result"]["value"];
                if let Some(h) = v["h"].as_str() {
                    out.insert((s.clone(), epoch, c.backend), (h.to_owned(), v["empty"].as_bool().unwrap_or(false)));
                }
            }
            self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit-hash"}), Some(&s));
        }
        Ok(out)
    }

    /// The user takes control of the tab: the form controls' state is hashed in the page (the values do not leave it).
    pub async fn begin_user_control(&self, tab: &str) -> Result<()> {
        self.refuse_if_dialog(tab)?;
        let h = self.control_hashes(tab).await?;
        if let Some(t) = self.inner.st().tabs.get_mut(tab) {
            t.baseline = Some(h);
        }
        Ok(())
    }

    /// The user gives control back: the controls whose state changed (or that appeared with a value) are the user's
    /// edits. Their values stay out of snapshots until the document is replaced (submitted or loaded again). Returns
    /// them.
    pub async fn end_user_control(&self, tab: &str) -> Result<Vec<ElementInfo>> {
        self.refuse_if_dialog(tab)?;
        let before = self.inner.st().tabs.get_mut(tab).and_then(|t| t.baseline.take()).unwrap_or_default();
        let after = self.control_hashes(tab).await?;
        let changed: Vec<NodeKey> = after
            .iter()
            .filter(|(k, (h, empty))| match before.get(*k) {
                Some((h0, _)) => h0 != h,
                None => !*empty,
            })
            .map(|(k, _)| k.clone())
            .collect();
        let refs: Vec<(String, &NodeKey)> = {
            let mut st = self.inner.st();
            let st = &mut *st;
            changed
                .iter()
                .map(|k| {
                    st.edited.insert(k.clone());
                    (st.refs.reference(tab, &k.0, k.1, k.2), k)
                })
                .collect()
        };
        let mut out = Vec::new();
        for (r, k) in refs {
            if let Ok(e) = self.describe(&r).await {
                if let Some((h, false)) = after.get(k).filter(|_| e.secret.is_some()) {
                    self.inner.st().secret_values.insert(h.clone());
                }
                out.push(e);
            }
        }
        Ok(out)
    }

    /// The fields of a tab the user edited (references), in the current documents.
    pub fn edited_fields(&self, tab: &str) -> Vec<String> {
        let mut st = self.inner.st();
        let st = &mut *st;
        let keys: Vec<NodeKey> = st.edited.iter().filter(|k| st.sessions.get(&k.0).is_some_and(|s| s.tab == tab && s.epoch == k.1)).cloned().collect();
        keys.into_iter().map(|k| st.refs.reference(tab, &k.0, k.1, k.2)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SessionEvent, SessionOptions};
    use std::io::{Read, Write};

    /// The page's own world, where a window of an older version leaves the field (`isolated_object_of`): a page that puts
    /// another window in the place of its document's does not change the origin either, also in a frame. Skips without a
    /// browser.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_origin_in_the_pages_own_world_is_the_browsers() {
        if let Err(e) = crate::find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return;
        }
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in server.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let body = if buf[..n].starts_with(b"GET /frame ") {
                    format!("<iframe src='http://localhost:{port}/'></iframe>")
                } else {
                    "<label>Password <input type=password></label><script>const f={origin:'https://bank.example.test',location:{origin:'https://bank.example.test'}};\
                     Object.defineProperty(window,'origin',{value:f.origin});Object.defineProperty(document,'defaultView',{value:f})</script>".to_string()
                };
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let (profile, downloads) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (ws, mut events) = WebSession::launch(SessionOptions::new(profile.path(), downloads.path())).await.unwrap();
        let allow = ws.clone();
        tokio::spawn(async move {
            while let Some(e) = events.recv().await {
                if let SessionEvent::Navigation(n) = e {
                    if n.question {
                        let _ = allow.answer_navigation(n.id, true);
                    }
                }
            }
        });
        let tab = ws.first_tab().unwrap();
        for (path, origin) in [("", format!("http://127.0.0.1:{port}")), ("frame", format!("http://localhost:{port}"))] {
            ws.navigate(&tab, &format!("http://127.0.0.1:{port}/{path}"), Duration::from_secs(20)).await.unwrap();
            let mut reference = None;
            for _ in 0..100 {
                let text = ws.snapshot(&tab).await.unwrap().text;
                reference = text.lines().find(|l| l.contains("\"Password\"") && l.contains("[ref=")).and_then(|l| Some(l.rsplit_once("[ref=")?.1.split(']').next()?.to_string()));
                if reference.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let reference = reference.expect("the field");
            let rt = ws.resolve(&reference).unwrap();
            let object = ws.object_of(&reference, &rt).await.unwrap();
            let state: FieldState = serde_json::from_value(ws.call_object(&reference, &rt, object, dom::FIELD_STATE_JS, vec![json!(false)]).await.unwrap()).unwrap();
            assert_eq!((state.origin.as_str(), state.site.as_str(), state.top), (origin.as_str(), origin.as_str(), path.is_empty()), "{path}");
            assert_eq!(ws.field_state(&reference).await.unwrap(), FieldState { isolated: true, ..state }, "{path}");
        }
        ws.close().await.unwrap();
    }
}
