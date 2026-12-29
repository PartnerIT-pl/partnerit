//! What the tools do on a page: the snapshot with references, the password-field detection, the element's role and
//! name for the gate, the actions by reference, the screenshot and the `<select>` options.

use crate::activation::{shown_at_own_size, Object};
use crate::dom;
use crate::error::{Result, SecretKind, WebError};
use crate::events::*;
use crate::input::{key_events, KeyPress};
use crate::session::{NodeKey, WebSession};
use crate::snapshot::{render, FieldMark, Hidden, RefTarget, Tree};
use crate::typed::{new_fields, own_group, picture, secret_mark, Secrets};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How long an input call may wait for the page.
const INPUT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a snapshot waits for a page that is asked for again. A repeat that is lost too comes a second or two after the one
/// before, so all of them fit.
const REPEATED_WAIT: Duration = Duration::from_secs(8);

impl WebSession {
    /// Where a reference points, if it is still usable.
    pub(crate) fn resolve(&self, reference: &str) -> Result<RefTarget> {
        let st = self.inner.st();
        let rt = st.refs.get(reference).cloned().ok_or_else(|| match st.refs.was_given(reference) {
            true => WebError::StaleReference(reference.to_owned()),
            false => WebError::UnknownReference(reference.to_owned()),
        })?;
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
    pub(crate) async fn node_call(&self, reference: &str, rt: &RefTarget, method: &str, params: Value) -> Result<Value> {
        match self.inner.conn.call(method, params, Some(&rt.session)).await {
            Err(WebError::Protocol(_, m)) if dom::is_gone_message(&m) => Err(WebError::StaleReference(reference.to_owned())),
            Err(WebError::TargetGone(_)) => Err(WebError::StaleReference(reference.to_owned())),
            r => r,
        }
    }

    async fn object_of(&self, reference: &str, rt: &RefTarget) -> Result<Object<'_>> {
        let group = own_group();
        let r = self.node_call(reference, rt, "DOM.resolveNode", json!({"backendNodeId": rt.backend, "objectGroup": group})).await?;
        r["object"]["objectId"].as_str().map(|id| Object::new(self, &rt.session, &group, id, false)).ok_or_else(|| WebError::StaleReference(reference.to_owned()))
    }

    /// The element as an object of a script world of our own in the element's frame, and whether it is one. There the
    /// page's scripts have replaced nothing: neither what says whose document the field is in, nor what the user's
    /// password passes through ([`dom::FILL_JS`]). The browser does not say which frame a node is in; it resolves the node
    /// only in a world of its own frame, so the frames of the target are tried in turn.
    ///
    /// A window of an older version, which hosts the browser of a local session, refuses `Page.createIsolatedWorld`: the
    /// element is then an object of the page's own world, as it was before (`false`).
    pub(crate) async fn isolated_object_of(&self, reference: &str, rt: &RefTarget) -> Result<Object<'_>> {
        let group = own_group();
        let tree = self.node_call(reference, rt, "Page.getFrameTree", json!({})).await?;
        let mut frames = Vec::new();
        let mut next = vec![&tree["frameTree"]];
        while let Some(t) = next.pop() {
            frames.extend(t["frame"]["id"].as_str());
            next.extend(t["childFrames"].as_array().into_iter().flatten());
        }
        for frame in frames {
            let world = match self.world(&rt.session, frame).await {
                Ok(Some(w)) => w,
                Ok(None) => return self.object_of(reference, rt).await,
                // The frame is gone meanwhile.
                Err(WebError::Protocol(..)) => continue,
                Err(e) => return Err(e),
            };
            let node = json!({"backendNodeId": rt.backend, "objectGroup": group, "executionContextId": world});
            match self.inner.conn.call("DOM.resolveNode", node, Some(&rt.session)).await {
                Ok(r) => {
                    if let Some(id) = r["object"]["objectId"].as_str() {
                        return Ok(Object::new(self, &rt.session, &group, id, true));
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

    pub(crate) async fn call_object(&self, reference: &str, rt: &RefTarget, object: Object<'_>, function: &str, args: Vec<Value>) -> Result<Value> {
        let r = self
            .node_call(
                reference,
                rt,
                "Runtime.callFunctionOn",
                json!({"objectId": object.id, "functionDeclaration": function, "arguments": args.into_iter().map(|a| json!({"value": a})).collect::<Vec<_>>(), "returnByValue": true, "awaitPromise": true}),
            )
            .await?;
        if let Some(e) = r.get("exceptionDetails") {
            return Err(WebError::Protocol("Runtime.callFunctionOn".into(), e["text"].as_str().unwrap_or("exception").to_owned()));
        }
        Ok(r["result"]["value"].clone())
    }

    /// The element behind a reference: its role and name (for the gate and the audit), its tag, whether it is a
    /// secret field and whether the user edited it. The name leaves out what the user typed into a field the name is made
    /// of; the gate judges [`ElementInfo::judged_name`], which does not. Refused while the user has control.
    pub async fn describe(&self, reference: &str) -> Result<ElementInfo> {
        let turn = self.not_the_persons(None)?;
        self.finish_marking(&self.resolve(reference)?.tab).await?;
        let e = self.describe_field(reference).await?;
        self.not_the_persons(Some(turn))?;
        Ok(e)
    }

    /// [`WebSession::describe`] for the application itself, also while the user has control.
    async fn describe_field(&self, reference: &str) -> Result<ElementInfo> {
        let rt = self.resolve(reference)?;
        let node = self.node_call(reference, &rt, "DOM.describeNode", json!({"backendNodeId": rt.backend})).await?;
        let node = &node["node"];
        let tag = dom::tag_of(node);
        let attrs = dom::attrs_of(node);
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
        // Without the tree the element has no name, and the gate would judge an empty one: an error, not a guess.
        let ax = self.node_call(reference, &rt, "Accessibility.getPartialAXTree", json!({"backendNodeId": rt.backend, "fetchRelatives": false})).await?;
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
        let mut whole = n["name"]["value"].as_str().unwrap_or_default().to_owned();
        let mut shown = self.name_without_typed(&rt, &n).await?;
        if whole.is_empty() && !edited && secret.is_none() && n["ignored"].as_bool() == Some(true) {
            // An element hidden from the tree (`aria-hidden`) still gets a click.
            (whole, shown) = self.shown_text(reference, &rt, false, false).await?;
        }
        let (name, judged) = self.name_and_judged(whole, shown);
        Ok(ElementInfo {
            reference: reference.to_owned(),
            tab: rt.tab.clone(),
            role: n["role"]["value"].as_str().unwrap_or_default().to_owned(),
            name,
            tag,
            secret,
            edited_by_user: edited,
            judged,
        })
    }

    /// The name to show for an element and the one to judge when it is another: `shown` leaves out what the person typed into
    /// editable elements; the secrets they gave are taken out here.
    pub(crate) fn name_and_judged(&self, whole: String, shown: String) -> (String, Option<String>) {
        let name = self.without_secrets(&shown);
        let judged = (name != whole).then_some(whole);
        (name, judged)
    }

    /// The password and one-time-code fields of a tab: its document, its frames (also cross-origin ones, which are
    /// targets of their own) and open and closed shadow roots.
    pub async fn secret_fields(&self, tab: &str) -> Result<Vec<SecretField>> {
        let read = self.tab_fields(tab).await?;
        let found = self.remember_secrets(&read);
        let mut st = self.inner.st();
        Ok(found.into_iter().map(|(s, epoch, c, kind, frame)| SecretField { reference: st.refs.reference(tab, &s, epoch, c.backend), kind, frame, shadow: c.shadow }).collect())
    }

    /// The page as text: the accessibility tree of the tab and of its frames, pruned, with a reference per element.
    /// Values of secret fields and of fields the user edited are not in it, nor names made of them, nor a secret the user
    /// gave wherever the page shows it. An error when that cannot be made sure: the user has control or took it meanwhile,
    /// the documents were replaced, the fields could not be read.
    pub async fn snapshot(&self, tab: &str) -> Result<Snapshot> {
        // A page that is asked for again after a lost load is waited for: the browser's error page is not what the site shows.
        // Before each reading: the load may be lost during one.
        let until = Instant::now() + REPEATED_WAIT;
        self.steadily(|| async move {
            self.wait_repeated(tab, until).await;
            self.snapshot_once(tab).await
        })
        .await
    }

    async fn snapshot_once(&self, tab: &str) -> Result<Snapshot> {
        self.refuse_if_dialog(tab)?;
        let read = self.tab_fields(tab).await?;
        self.mark_typed(tab, &read).await?;
        let secrets = self.remember_secrets(&read);
        let sessions: Vec<String> = read.iter().map(|r| r.session.clone()).collect();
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
                    Ok(mut v) => match v["nodes"].take() {
                        Value::Array(a) => a,
                        _ => Vec::new(),
                    },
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
        // A field the page made after the fields were read has no mark, and the trees show its content: a form drawn again
        // with what the person typed.
        if self.inner.st().person.ever() && new_fields(&read, &self.tab_fields(tab).await?) {
            return Err(WebError::Changed("the page's fields were replaced while it was read".into()));
        }
        let secret_map: HashMap<(String, i64), SecretKind> = secrets.iter().map(|(s, _, c, kind, _)| ((s.clone(), c.backend), *kind)).collect();
        let info = c.call("Target.getTargetInfo", json!({"targetId": tab}), None).await?;
        // The state is copied and let go: the text of a large page takes a while to make, and events and the person's input wait
        // for the state.
        let gone = || WebError::Changed("the page's document was replaced while it was read".into());
        let (epochs, marked, filled, edited_fields, secrets_given) = {
            let mut st = self.inner.st();
            // The marks belong to the documents of the fields read; the tree must be of the same ones.
            if !st.unchanged(&read) {
                return Err(gone());
            }
            st.refs.make_room();
            let epochs: HashMap<String, u64> = sessions.iter().filter_map(|s| Some((s.clone(), st.sessions.get(s)?.epoch))).collect();
            let here = |k: &&NodeKey| epochs.get(&k.0) == Some(&k.1);
            let mut marked: HashMap<(String, i64), FieldMark> = st.edited.iter().filter(here).map(|k| ((k.0.clone(), k.2), FieldMark::EditedByUser)).collect();
            let edited_fields = marked.len();
            marked.extend(st.secret_sticky.iter().filter(here).map(|k| ((k.0.clone(), k.2), FieldMark::Secret(SecretKind::Password))));
            let mut filled: HashMap<String, HashSet<i64>> = HashMap::new();
            for k in st.filled.iter().filter(here).filter(|k| st.edited.contains(k) || st.secret_sticky.contains(k)) {
                filled.entry(k.0.clone()).or_default().insert(k.2);
            }
            (epochs, marked, filled, edited_fields, Secrets::of(&st.secret_values))
        };
        let title = info["targetInfo"]["title"].as_str().unwrap_or_default().to_owned();
        let (inner, tab_id) = (self.inner.clone(), tab.to_owned());
        let work = move || {
            let mut marked = marked;
            marked.extend(secret_map.iter().map(|(k, kind)| (k.clone(), FieldMark::Secret(*kind))));
            // A field that shows the value of a secret field: the page replaced the password field by a plain one.
            let mut copies: Vec<(String, i64)> = Vec::new();
            for t in &trees {
                for n in &t.nodes {
                    if let (Some(b), Some(v)) = (n["backendDOMNodeId"].as_i64(), n["value"]["value"].as_str()) {
                        if secrets_given.is(v) {
                            copies.push((t.session.clone(), b));
                        }
                    }
                }
            }
            for k in &copies {
                marked.insert(k.clone(), FieldMark::Secret(secret_map.get(k).copied().unwrap_or(SecretKind::Password)));
            }
            let mark = |s: &str, b: i64| marked.get(&(s.to_owned(), b)).copied();
            let scrub = |t: &str| secrets_given.cleaned(t);
            let mut refer = |s: &str, epoch: u64, b: i64| inner.st().refs.reference(&tab_id, s, epoch, b);
            let r = render(&trees, &mut refer, &Hidden { mark: &mark, scrub: &scrub, filled: &|s| filled.get(s).cloned().unwrap_or_default(), longest_secret: secrets_given.longest() });
            let title = scrub(&title).map_or(title, |c| c.0);
            let shows_secret = copies.into_iter().chain(r.scrubbed).map(|(s, b)| (epochs.get(&s).copied().unwrap_or_default(), s, b)).map(|(e, s, b)| (s, e, b)).collect();
            (r.text, r.elements, title, shows_secret)
        };
        let (text, elements, title, shows_secret) = tokio::task::spawn_blocking(work).await.map_err(|e| WebError::Protocol("snapshot".into(), e.to_string()))?;
        if !self.inner.st().unchanged(&read) {
            return Err(gone());
        }
        Ok(Snapshot {
            tab: tab.to_owned(),
            url: self.without_secrets(info["targetInfo"]["url"].as_str().unwrap_or_default()),
            title,
            text,
            elements,
            secret_fields: secrets.len(),
            edited_fields,
            shows_secret,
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
        let Some((x, y, w, h)) = self.quad(reference, rt).await? else { return Ok(None) };
        let off = self.frame_offset(&rt.session).await?;
        Ok(Some((x + off.0, y + off.1, w, h)))
    }

    /// The box around everything an element shows now, in the tab's viewport (CSS pixels); `None` when it is not laid out.
    /// For an element in a cross-process frame that is shown scaled or turned it is the frame's box.
    pub(crate) async fn box_in_tab(&self, session: &str, backend: i64) -> Result<Option<(f64, f64, f64, f64)>> {
        let c = &self.inner.conn;
        let mut around = match c.call("DOM.getContentQuads", json!({"backendNodeId": backend}), Some(session)).await {
            Err(WebError::Protocol(_, m)) if m.contains("layout object") => return Ok(None),
            r => match bounding(&r?["quads"]) {
                Some(b) => b,
                None => return Ok(None),
            },
        };
        let mut cur = session.to_owned();
        for _ in 0..16 {
            let (target, parent) = match self.inner.st().sessions.get(&cur) {
                Some(ts) if ts.is_frame => (ts.target.clone(), ts.parent.clone()),
                Some(_) => return Ok(Some(around)),
                None => return Err(WebError::TargetGone(cur)),
            };
            let parent = parent.ok_or_else(|| WebError::TargetGone(target.clone()))?;
            let owner = c.call("DOM.getFrameOwner", json!({"frameId": target}), Some(&parent)).await?["backendNodeId"].clone();
            let bm = c.call("DOM.getBoxModel", json!({"backendNodeId": owner}), Some(&parent)).await?;
            let view = c.call("Page.getLayoutMetrics", json!({}), Some(&cur)).await?;
            let view = &view["cssLayoutViewport"];
            let quad: Vec<f64> = bm["model"]["content"].as_array().into_iter().flatten().filter_map(Value::as_f64).collect();
            let frame = bounding(&json!([bm["model"]["content"]])).ok_or_else(|| WebError::Protocol("DOM.getBoxModel".into(), "the frame has no box".into()))?;
            around = match shown_at_own_size(&quad, (view["clientWidth"].as_f64().unwrap_or(-1.0), view["clientHeight"].as_f64().unwrap_or(-1.0))) {
                true => (around.0 + frame.0, around.1 + frame.1, around.2, around.3),
                false => frame,
            };
            cur = parent;
        }
        Err(WebError::Protocol("DOM.getFrameOwner".into(), "the frame is nested too deeply".into()))
    }

    /// The element's box in the viewport of its own target (a cross-process frame's, not the tab's).
    pub(crate) async fn quad(&self, reference: &str, rt: &RefTarget) -> Result<Option<(f64, f64, f64, f64)>> {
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
        Ok(Some((x0, y0, x1 - x0, y1 - y0)))
    }

    /// The element's box in frame pixels (x, y, width, height) where the viewport shows it now, without scrolling it
    /// (unlike [`WebSession::bounds`]); `None` when it is not laid out.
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

    /// Clicks the element (left button, its centre, after scrolling it into view). The page sees trusted events.
    pub async fn click(&self, reference: &str) -> Result<ActionOutcome> {
        let activation = self.click_activation(reference).await?;
        self.click_expecting(reference, &activation).await
    }

    /// Clicks the element when the click activates exactly what `expected` says ([`WebSession::click_activation`]), which
    /// is read again after the pointer has moved there; [`WebError::Changed`] otherwise, and no button was pressed.
    pub async fn click_expecting(&self, reference: &str, expected: &Activation) -> Result<ActionOutcome> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        let ts = self.tab_session(&rt.tab)?;
        let (_, cx, cy) = self.aim(reference, &rt).await?;
        self.inner.conn.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": cx, "y": cy}), Some(&ts)).await?;
        // The pointer's arrival can open a menu or show another control.
        let (now, cx, cy) = self.aim(reference, &rt).await?;
        if !now.same_as(expected) {
            return Err(WebError::Changed("the click would act on another element".into()));
        }
        let element = now.element;
        for t in ["mousePressed", "mouseReleased"] {
            let r = self
                .call_or_dialog(&rt.tab, "Input.dispatchMouseEvent", json!({"type": t, "x": cx, "y": cy, "button": "left", "buttons": if t == "mousePressed" {1} else {0}, "clickCount": 1}), &ts, INPUT_TIMEOUT)
                .await;
            let dialog = match r {
                Ok((_, dialog)) => dialog,
                // The button was pressed, and the tab closed: a page that closes itself at the click. The browser does not answer
                // the release then.
                Err(WebError::TargetGone(_)) if t == "mouseReleased" => None,
                Err(e) => return Err(e),
            };
            if dialog.is_some() {
                if t == "mousePressed" {
                    // The release still has to reach the page once the dialog is answered.
                    self.inner.conn.post("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "buttons": 0, "clickCount": 1}), Some(&ts));
                }
                return Ok(ActionOutcome { element, dialog });
            }
        }
        Ok(ActionOutcome { element, dialog: None })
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

    /// The value of an `<input>`, for the gate's decision about a key that submits it: never to be shown to an agent or recorded.
    /// `None` when it is the person's, or a secret one.
    pub async fn input_value(&self, reference: &str) -> Result<Option<String>> {
        let e = self.describe(reference).await?;
        if e.tag != "input" || e.secret.is_some() || e.edited_by_user {
            return Ok(None);
        }
        let rt = self.resolve(reference)?;
        let object = self.isolated_object_of(reference, &rt).await?;
        let v = self.call_object(reference, &rt, object, "function(){return String(this.value)}", vec![]).await?;
        Ok(v.as_str().map(str::to_owned))
    }

    /// What the field is now, read before the user is asked for its value (see [`WebSession::fill_secret`]).
    pub async fn field_state(&self, reference: &str) -> Result<FieldState> {
        let rt = self.resolve(reference)?;
        self.refuse_if_dialog(&rt.tab)?;
        // The action on a text is one on its element, in the same document.
        let rt = self.element_of_text(reference, &rt).await?;
        let object = self.isolated_object_of(reference, &rt).await?;
        let isolated = object.isolated;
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
        // (An answer given while the user has control is put in: it is the user's own input.)
        let element = self.describe_field(reference).await?;
        if !matches!(element.tag.as_str(), "input" | "textarea") {
            return Err(WebError::WrongElement(format!("a {} is not a text field", element.tag)));
        }
        {
            // Before the text is sent: a snapshot may be read meanwhile, and a call that fails late may have typed it.
            let mut st = self.inner.st();
            st.edited.insert(Self::key_of(&rt));
            st.filled.insert(Self::key_of(&rt));
            if !secret.is_empty() {
                let (hash, length) = secret_mark(secret);
                st.secret_values.insert(hash, length);
            }
        }
        let object = self.isolated_object_of(reference, &rt).await?;
        if object.isolated != expected.isolated {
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
        let call = json!({"objectId": object.id, "functionDeclaration": dom::FILL_JS, "arguments": [{"value": secret}, {"value": expected}], "returnByValue": true});
        let r = self.call_or_dialog(&rt.tab, "Runtime.callFunctionOn", call, &rt.session, INPUT_TIMEOUT).await;
        drop(object);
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
        self.refuse_if_dialog(&self.resolve(reference)?.tab)?;
        let element = self.describe(reference).await?;
        self.select(reference, choice, element).await
    }

    /// The person's choice in the window's own list, while they have control. Nothing about the page is returned:
    /// [`WebSession::select_option`], the agent's way, is refused then.
    pub async fn choose_option(&self, reference: &str, index: usize) -> Result<()> {
        let tab = self.resolve(reference)?.tab;
        self.refuse_if_dialog(&tab)?;
        // Counted before, so that the page is not read as untouched meanwhile, and after, so that the choice is read.
        let note = || self.inner.st().tabs.get_mut(&tab).and_then(|t| t.control.as_mut()).is_some_and(|c| c.note_input(None, false, false));
        let start = note();
        let r = match self.describe_field(reference).await {
            Ok(element) => self.select(reference, &OptionChoice::Index(index), element).await.map(drop),
            Err(e) => Err(e),
        };
        if note() || start {
            self.follow_typing(tab.clone());
        }
        r
    }

    async fn select(&self, reference: &str, choice: &OptionChoice, element: ElementInfo) -> Result<ActionOutcome> {
        let rt = self.resolve(reference)?;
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
            Some("disabled_option") => return Err(WebError::WrongElement(format!("the option {:?} is disabled", self.without_secrets(found["label"].as_str().unwrap_or_default())))),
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
            let label = self.without_secrets(found["label"].as_str().unwrap_or_default());
            return Err(WebError::NotSelected(format!("{label:?} was chosen, the select shows {}", self.without_secrets(&check["selected"].to_string()))));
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
    /// this and answers with [`WebSession::choose_option`]). For the person's eyes, so also while they have control.
    pub async fn focused_select(&self, tab: &str) -> Result<Option<SelectInfo>> {
        let Some((session, backend)) = self.focused_node(tab).await? else { return Ok(None) };
        let reference = self.reference_of(tab, &session, backend)?;
        let rt = self.resolve(&reference)?;
        let node = self.node_call(&reference, &rt, "DOM.describeNode", json!({"backendNodeId": backend})).await?;
        match dom::tag_of(&node["node"]).as_str() {
            "select" => self.select_options(&reference).await.map(Some),
            _ => Ok(None),
        }
    }

    /// Presses a key with modifiers in the tab (to the focused element).
    pub async fn key(&self, tab: &str, key: &KeyPress) -> Result<ActionOutcome> {
        self.refuse_if_dialog(tab)?;
        let s = self.tab_session(tab)?;
        for (up, k) in key_events(key).into_iter().enumerate() {
            let dialog = match self.call_or_dialog(tab, "Input.dispatchKeyEvent", k, &s, INPUT_TIMEOUT).await {
                Ok((_, dialog)) => dialog,
                // The page closed itself at the key, as in [`WebSession::click`].
                Err(WebError::TargetGone(_)) if up == 1 => None,
                Err(e) => return Err(e),
            };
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

    /// A PNG of the tab's viewport, or of one element, as it is: for the user's eyes. What an agent gets is
    /// [`WebSession::screenshot_with_boxes`].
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
        picture(&v)
    }
}

/// The box around the quads of `DOM.getContentQuads`.
fn bounding(quads: &Value) -> Option<(f64, f64, f64, f64)> {
    let points: Vec<f64> = quads.as_array()?.iter().filter_map(Value::as_array).flatten().filter_map(Value::as_f64).collect();
    if points.len() < 8 {
        return None;
    }
    let ends = |skip: usize| points.iter().skip(skip).step_by(2).fold((f64::MAX, f64::MIN), |(a, b), v| (a.min(*v), b.max(*v)));
    let ((x0, x1), (y0, y1)) = (ends(0), ends(1));
    Some((x0, y0, x1 - x0, y1 - y0))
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
