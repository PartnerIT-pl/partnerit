//! What the person typed: which editable elements hold it, and how it stays out of names, snapshots and pictures.
//!
//! While the person controls the page nothing of it is read. The state of every editable element (form controls,
//! `contenteditable` elements, documents in design mode) is hashed in the page when the person takes control and again when
//! they give it back; an element whose state changed, or that appeared with content, is marked as edited. A mark stays
//! until its document is replaced. The same text is recognised later in three places where the browser or the page puts it
//! into other elements or brings it back: a control with the same name and value of the same origin (a page that renders its
//! form again), a page of the history the person was on (the browser restores what was entered, also what this library
//! never saw), and a page restored whole from the back-forward cache.
//!
//! What cannot be read counts as typed, and when the marking itself fails (a page dialog is open, a frame does not answer)
//! it stays due: every later reading does it first, and returns nothing until it succeeds.
//!
//! Not covered: a page that draws the typed text itself, outside an editable element (a terminal, a canvas editor). Nothing
//! tells it from the page's own text.

use crate::dom::{self, FrameKind};
use crate::error::{Result, SecretKind, WebError};
use crate::events::*;
use crate::page::value_hash;
use crate::session::{NodeKey, State, WebSession};
use crate::snapshot::{RefTarget, Withheld};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

/// The state of one editable element, computed in the page ([`dom::FIELD_HASH_JS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldHash {
    Read {
        hash: String,
        empty: bool,
        /// The hash of the element's origin, kind, name and content; empty for one that is not recognised later.
        id: String,
        /// The browser restored it with content that is not the page's.
        restored: bool,
        /// Characters of the content.
        length: usize,
    },
    /// The page's scripts do not let it be read.
    Unreadable,
}

/// The person's control of one tab.
#[derive(Debug, Default)]
pub(crate) struct Control {
    /// The state when the control began. Without an entry an element with content counts as edited: a document that came
    /// later, a tab that could not be read.
    baseline: HashMap<NodeKey, FieldHash>,
    /// The edits of the control before this one were never marked, so there is no baseline.
    due: bool,
}

/// What a session keeps about the person's input. No text: hashes only.
#[derive(Debug, Default)]
pub(crate) struct Person {
    in_control: bool,
    /// The person has had control of the session.
    ever: bool,
    /// One more at each time the person takes control.
    turns: u64,
    /// The addresses (without the fragment) the session's tabs were on while the person had control.
    visited: HashSet<String>,
    /// [`FieldHash::Read::id`] of the edited elements.
    typed: HashSet<String>,
}

/// The most addresses and typed values remembered. Past the first limit every page counts as visited.
const MAX_VISITED: usize = 2000;
const MAX_TYPED: usize = 20_000;
/// The calls to the browser in flight at once when many elements are read.
const AT_ONCE: usize = 64;
/// How long the person's last input may take to reach the page.
const INPUT_ARRIVES: Duration = Duration::from_secs(2);
/// How often a reading starts again when the page's document is replaced meanwhile.
const READINGS: usize = 3;
/// The most calls for one document that nests too deeply for one answer.
const MAX_PARTS: usize = 5000;

impl Person {
    /// The control of a tab that opens now.
    pub(crate) fn control_of_new_tab(&self) -> Option<Control> {
        self.in_control.then(Control::default)
    }

    /// A tab is at an address now.
    pub(crate) fn at(&mut self, url: &str) {
        if self.in_control && self.visited.len() < MAX_VISITED {
            self.visited.insert(url.split('#').next().unwrap_or_default().to_owned());
        }
    }

    fn was_at(&self, url: &str) -> bool {
        self.ever && (self.visited.len() >= MAX_VISITED || self.visited.contains(url.split('#').next().unwrap_or_default()))
    }

    fn remember(&mut self, id: &str) {
        if !id.is_empty() && self.typed.len() < MAX_TYPED {
            self.typed.insert(id.to_owned());
        }
    }
}

/// The editable elements of one target session.
pub(crate) struct SessionFields {
    pub session: String,
    pub epoch: u64,
    pub is_frame: bool,
    /// The count of navigations in the session when it was read.
    navigations: u64,
    pub fields: dom::Fields,
}

/// Runs the futures, at most [`AT_ONCE`] at a time, and gives their results in order.
async fn all<T>(mut futures: impl Iterator<Item = impl Future<Output = T>>) -> Vec<T> {
    let mut out = Vec::new();
    loop {
        let mut part: Vec<(Pin<Box<_>>, Option<T>)> = futures.by_ref().take(AT_ONCE).map(|f| (Box::pin(f), None)).collect();
        if part.is_empty() {
            return out;
        }
        std::future::poll_fn(|cx| {
            let mut waiting = false;
            for (f, r) in part.iter_mut().filter(|(_, r)| r.is_none()) {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *r = Some(v),
                    Poll::Pending => waiting = true,
                }
            }
            if waiting { Poll::Pending } else { Poll::Ready(()) }
        })
        .await;
        out.extend(part.into_iter().filter_map(|(_, r)| r));
    }
}

fn is_gone(e: &WebError) -> bool {
    matches!(e, WebError::Protocol(_, m) if dom::is_gone_message(m)) || matches!(e, WebError::TargetGone(_) | WebError::StaleReference(_))
}

fn replaced() -> WebError {
    WebError::Changed("the page's document was replaced while it was read".into())
}

impl State {
    /// Whether the documents of these sessions are still the ones that were read.
    pub(crate) fn unchanged(&self, read: &[SessionFields]) -> bool {
        read.iter().all(|f| self.sessions.get(&f.session).is_none_or(|t| t.navigations == f.navigations))
    }

    /// The elements of a tab whose content is withheld: edited by the person, or a secret field.
    fn withheld_nodes(&self, tab: &str) -> Vec<NodeKey> {
        let current = |k: &&NodeKey| self.sessions.get(&k.0).is_some_and(|s| s.tab == tab && s.epoch == k.1);
        let mut v: Vec<NodeKey> = self.edited.union(&self.secret_sticky).filter(current).cloned().collect();
        v.sort();
        v
    }
}

impl WebSession {
    /// Fails while the person has control, or when they took it after `turn` was read: what was read since may hold what
    /// they type.
    pub(crate) fn not_the_persons(&self, turn: Option<u64>) -> Result<u64> {
        let p = &self.inner.st().person;
        if p.in_control || turn.is_some_and(|t| t != p.turns) {
            return Err(WebError::UserInControl);
        }
        Ok(p.turns)
    }

    /// The editable elements of a target session's documents.
    async fn fields_of(&self, session: &str) -> Result<dom::Fields> {
        let c = &self.inner.conn;
        let mut out = dom::Fields::default();
        let first = c.call("DOM.getDocument", json!({"depth": -1, "pierce": true}), Some(session)).await;
        // `getDocument` turns on the DOM domain's events for the whole tree; they are not needed.
        c.post("DOM.disable", json!({}), Some(session));
        match first {
            Ok(doc) => {
                out.walk(&doc["root"], dom::Place::default(), false);
                return Ok(out);
            }
            // The answer would nest deeper than the browser writes: the document is read in parts.
            Err(WebError::Protocol(_, m)) if m.contains("stack limit") => {}
            Err(e) => return Err(e),
        }
        let doc = c.call("DOM.getDocument", json!({"depth": 1, "pierce": false}), Some(session)).await;
        c.post("DOM.disable", json!({}), Some(session));
        let doc = doc?;
        let root = doc["root"]["backendNodeId"].as_i64().ok_or_else(|| WebError::Protocol("DOM.getDocument".into(), "no document".into()))?;
        let mut parts = vec![(root, dom::Place::default(), false)];
        for _ in 0..MAX_PARTS {
            let Some((backend, place, seen)) = parts.pop() else { return Ok(out) };
            let mut node = Err(WebError::Protocol("DOM.describeNode".into(), "the page nests too deeply".into()));
            for depth in [40, 8, 1] {
                node = c.call("DOM.describeNode", json!({"backendNodeId": backend, "depth": depth, "pierce": true}), Some(session)).await;
                if !matches!(&node, Err(WebError::Protocol(_, m)) if m.contains("stack limit")) {
                    break;
                }
            }
            match node {
                Ok(n) => {
                    out.walk(&n["node"], place, seen);
                    parts.extend(out.cut.drain(..).map(|(b, p)| (b, p, true)));
                }
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(WebError::Protocol("DOM.describeNode".into(), "the page is too large to be read".into()))
    }

    /// The editable elements of a tab and of its cross-process frames.
    pub(crate) async fn tab_fields(&self, tab: &str) -> Result<Vec<SessionFields>> {
        self.input_arrived(tab).await?;
        let mut out = Vec::new();
        for (i, s) in self.tab_sessions(tab)?.into_iter().enumerate() {
            let Some((epoch, navigations)) = self.inner.st().sessions.get(&s).map(|t| (t.epoch, t.navigations)) else { continue };
            match self.fields_of(&s).await {
                Ok(fields) => out.push(SessionFields { session: s, epoch, is_frame: i > 0, navigations, fields }),
                Err(WebError::TargetGone(_)) if i > 0 => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The person's input that was sent has been handled by the page. The calls of a reading go another way through the
    /// browser than input does, so they could come before the last keys.
    async fn input_arrived(&self, tab: &str) -> Result<()> {
        let mut rx = self.inner.conn.unanswered_input();
        let r = match tokio::time::timeout(INPUT_ARRIVES, rx.wait_for(|i| i.is_empty())).await {
            Ok(_) => Ok(()),
            Err(_) if self.dialog(tab).is_some() => Err(WebError::DialogOpen),
            Err(_) => Err(WebError::ProtocolTimeout("Input".into())),
        };
        r
    }

    /// The state of the editable elements, by element. One that is gone meanwhile is left out.
    async fn hashes(&self, tab: &str, read: &[SessionFields]) -> Result<HashMap<NodeKey, FieldHash>> {
        let f = dom::field_hash_function();
        let mut out = HashMap::new();
        for r in read {
            let restored = {
                let st = self.inner.st();
                let from_cache = st.sessions.get(&r.session).is_some_and(|t| t.from_cache) && st.person.ever;
                let was_there = st.tabs.get(tab).is_some_and(|t| st.person.was_at(&t.url));
                json!({"cache": from_cache, "visited": was_there})
            };
            let one = |backend: i64| {
                let (c, f, restored) = (self.inner.conn.clone(), &f, restored.clone());
                async move {
                    let node = c.call("DOM.resolveNode", json!({"backendNodeId": backend, "objectGroup": "partnerit-hash"}), Some(&r.session)).await?;
                    let Some(object) = node["object"]["objectId"].as_str() else { return Ok(Some(FieldHash::Unreadable)) };
                    let call = json!({"objectId": object, "functionDeclaration": f, "arguments": [{"value": restored}], "returnByValue": true});
                    let v = c.call("Runtime.callFunctionOn", call, Some(&r.session)).await?;
                    Ok(field_hash(&v))
                }
            };
            let nodes: Vec<i64> = r.fields.backends().collect();
            let states = all(nodes.iter().map(|b| one(*b))).await;
            self.inner.conn.post("Runtime.releaseObjectGroup", json!({"objectGroup": "partnerit-hash"}), Some(&r.session));
            for (b, s) in nodes.into_iter().zip(states) {
                match s {
                    Ok(Some(h)) => {
                        out.insert((r.session.clone(), r.epoch, b), h);
                    }
                    Ok(None) => {}
                    Err(e) if is_gone(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(out)
    }

    /// Marks what the person typed in the documents read: the edits of a control that ended, and text of earlier edits
    /// that came back. An error means that it is not known, and nothing of the page may be shown.
    pub(crate) async fn mark_typed(&self, tab: &str, read: &[SessionFields]) -> Result<Vec<NodeKey>> {
        {
            let st = self.inner.st();
            if st.person.in_control {
                return Err(WebError::UserInControl);
            }
            if !st.person.ever {
                return Ok(Vec::new());
            }
        }
        let states = self.hashes(tab, read).await?;
        let mut st = self.inner.st();
        let st = &mut *st;
        if st.person.in_control {
            return Err(WebError::UserInControl);
        }
        if !st.unchanged(read) {
            return Err(replaced());
        }
        let ended = st.tabs.get_mut(tab).and_then(|t| t.control.take());
        let secret: HashSet<(&str, i64)> = read.iter().flat_map(|r| r.fields.secrets().map(|(c, _)| (r.session.as_str(), c.backend))).collect();
        let mut marked = Vec::new();
        for (k, s) in states {
            let typed = match &s {
                FieldHash::Unreadable => true,
                FieldHash::Read { hash, empty, id, restored, .. } => {
                    let edited = ended.as_ref().is_some_and(|c| match c.baseline.get(&k) {
                        Some(FieldHash::Read { hash: before, .. }) => before != hash,
                        Some(FieldHash::Unreadable) => true,
                        None => !*empty,
                    });
                    edited || *restored || st.person.typed.contains(id)
                }
            };
            if !typed {
                continue;
            }
            if let FieldHash::Read { hash, empty: false, id, length, .. } = &s {
                st.person.remember(id);
                if secret.contains(&(k.0.as_str(), k.2)) || st.secret_sticky.contains(&k) {
                    st.secret_values.insert(hash.clone(), *length);
                }
            }
            if st.edited.insert(k.clone()) || ended.is_some() {
                marked.push(k);
            }
        }
        marked.sort();
        Ok(marked)
    }

    /// The person takes control of the session's tabs: the state of the editable elements is hashed in the pages (their
    /// content does not leave them), and nothing is read until [`WebSession::end_user_control`]. Input of the person must
    /// not be sent before this returns. Returns how many tabs were read; in one that could not be, everything with content
    /// counts as edited afterwards. Called again while the person has control and has sent no input yet, it reads the state
    /// anew.
    pub async fn begin_user_control(&self) -> usize {
        let tabs: Vec<String> = {
            let mut st = self.inner.st();
            let st = &mut *st;
            let again = std::mem::replace(&mut st.person.in_control, true);
            st.person.ever = true;
            st.person.turns += 1;
            for t in st.tabs.values_mut() {
                st.person.at(&t.url);
                t.control = Some(Control { baseline: HashMap::new(), due: t.control.as_ref().is_some_and(|c| c.due || !again) });
            }
            st.tabs.keys().cloned().collect()
        };
        let mut n = 0;
        for tab in tabs {
            let r = async {
                self.refuse_if_dialog(&tab)?;
                let read = self.tab_fields(&tab).await?;
                self.hashes(&tab, &read).await
            };
            let Ok(baseline) = r.await else { continue };
            if let Some(c) = self.inner.st().tabs.get_mut(&tab).and_then(|t| t.control.as_mut()).filter(|c| !c.due) {
                c.baseline = baseline;
                n += 1;
            }
        }
        n
    }

    /// The person gives control back: the elements they edited are marked, and their content stays out of names, snapshots
    /// and pictures. Returns them. Input of the person must not be sent any more. A tab whose edits cannot be marked now (a
    /// dialog is open on it) is not readable until they are.
    pub async fn end_user_control(&self) -> Vec<ElementInfo> {
        let tabs: Vec<String> = {
            let mut st = self.inner.st();
            st.person.in_control = false;
            st.tabs.iter().filter(|(_, t)| t.control.is_some()).map(|(k, _)| k.clone()).collect()
        };
        let mut out = Vec::new();
        for tab in tabs {
            let r = async {
                self.refuse_if_dialog(&tab)?;
                let read = self.tab_fields(&tab).await?;
                self.mark_typed(&tab, &read).await
            };
            for k in r.await.unwrap_or_default() {
                let reference = self.inner.st().refs.reference(&tab, &k.0, k.1, k.2);
                out.extend(self.describe(&reference).await.ok());
            }
        }
        out
    }

    /// The fields of a tab the user edited (references), in the current documents.
    pub fn edited_fields(&self, tab: &str) -> Vec<String> {
        let mut st = self.inner.st();
        let st = &mut *st;
        let keys: Vec<NodeKey> = st.edited.iter().filter(|k| st.sessions.get(&k.0).is_some_and(|s| s.tab == tab && s.epoch == k.1)).cloned().collect();
        keys.into_iter().map(|k| st.refs.reference(tab, &k.0, k.1, k.2)).collect()
    }

    /// The password and one-time-code fields read; they stay secret in their document (a page may switch a field to
    /// `type=text`).
    pub(crate) fn remember_secrets(&self, read: &[SessionFields]) -> Vec<(String, u64, dom::Control, SecretKind, FrameKind)> {
        let mut st = self.inner.st();
        let mut out = Vec::new();
        for r in read {
            for (c, kind) in r.fields.secrets() {
                let frame = if r.is_frame {
                    FrameKind::CrossProcessFrame
                } else if c.in_frame {
                    FrameKind::SameProcessFrame
                } else {
                    FrameKind::Main
                };
                st.secret_sticky.insert((r.session.clone(), r.epoch, c.backend));
                out.push((r.session.clone(), r.epoch, c.clone(), kind, frame));
            }
        }
        out
    }

    /// Marks edits that are still due, before anything of the tab is read. An error: they cannot be marked now.
    pub(crate) async fn finish_marking(&self, tab: &str) -> Result<()> {
        if self.inner.st().tabs.get(tab).is_none_or(|t| t.control.is_none()) {
            return Ok(());
        }
        self.refuse_if_dialog(tab)?;
        let read = self.tab_fields(tab).await?;
        self.mark_typed(tab, &read).await.map(drop)
    }

    /// The name of an element (its accessibility node `n`) without the content of withheld fields in or behind it.
    pub(crate) async fn name_without_typed(&self, rt: &RefTarget, n: &Value) -> Result<String> {
        let name = n["name"]["value"].as_str().unwrap_or_default();
        if name.is_empty() || !Withheld::made_of_content(n) {
            return Ok(name.to_owned());
        }
        let keys: Vec<i64> = self.inner.st().withheld_nodes(&rt.tab).into_iter().filter(|k| k.0 == rt.session).map(|k| k.2).collect();
        let nodes = all(keys.into_iter().map(|b| {
            let p = json!({"backendNodeId": b, "fetchRelatives": true});
            async move { (b, self.inner.conn.call("Accessibility.getPartialAXTree", p, Some(&rt.session)).await) }
        }))
        .await;
        let mut w = Withheld::default();
        for (b, r) in nodes {
            match r {
                Ok(ax) => w.add_partial(b, &ax),
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(w.name(n))
    }

    // ----------------------------------------------------------------------------------------------------------------
    // Pictures

    /// The boxes of the withheld fields of a tab where its viewport shows them now, in frame pixels.
    async fn withheld_boxes(&self, tab: &str) -> Result<Vec<Rect>> {
        let read = self.tab_fields(tab).await?;
        self.mark_typed(tab, &read).await?;
        self.remember_secrets(&read);
        let (mut keys, secrets_known) = {
            let st = self.inner.st();
            if !st.unchanged(&read) {
                return Err(replaced());
            }
            (st.withheld_nodes(tab), !st.secret_values.is_empty())
        };
        if secrets_known {
            // The page may show an entered secret elsewhere.
            keys.extend(self.snapshot(tab).await?.shows_secret);
            keys.sort();
            keys.dedup();
        }
        let d = self.inner.dsf;
        let boxes = all(keys.iter().map(|k| async move {
            match self.box_in_tab(&k.0, k.2).await {
                Err(e) if is_gone(&e) => Ok(None),
                r => r,
            }
        }))
        .await;
        let mut out = Vec::new();
        for b in boxes {
            out.extend(b?.map(|(x, y, w, h)| (x * d, y * d, w * d, h * d)));
        }
        Ok(out)
    }

    /// A PNG of the tab's viewport or of one element, and the boxes in it (in the picture's pixels) that show what the
    /// person typed or a secret field. The boxes are read before and after the picture and are for the same documents;
    /// otherwise there is no picture.
    pub async fn screenshot_with_boxes(&self, tab: &str, reference: Option<&str>) -> Result<(Vec<u8>, Vec<Rect>)> {
        let turn = self.not_the_persons(None)?;
        let place = || async {
            match reference {
                Some(r) => self.bounds(r).await.map(|b| (b.0, b.1)),
                None => Ok((0.0, 0.0)),
            }
        };
        for last in (0..READINGS).map(|i| i + 1 == READINGS) {
            let documents = self.documents(tab)?;
            let r = async {
                let at = place().await?;
                let before = self.withheld_boxes(tab).await?;
                let png = self.screenshot(tab, reference).await?;
                let after = self.withheld_boxes(tab).await?;
                Ok::<_, WebError>((png, at, before, after, place().await?))
            }
            .await;
            self.not_the_persons(Some(turn))?;
            match r {
                Ok((png, at, before, after, at2)) if self.documents(tab)? == documents => {
                    // On a page that moves all the time both places are covered.
                    if (before == after && at == at2) || last {
                        let boxes = [(before, at), (after, at2)].into_iter().flat_map(|(b, o)| b.into_iter().map(move |(x, y, w, h)| (x - o.0, y - o.1, w, h)));
                        let mut out: Vec<Rect> = Vec::new();
                        boxes.for_each(|b| if !out.contains(&b) { out.push(b) });
                        return Ok((png, out));
                    }
                }
                Err(e) if !matches!(e, WebError::Changed(_)) => return Err(e),
                _ => {}
            }
        }
        Err(replaced())
    }

    /// The documents of a tab, as the count of navigations of each of its sessions.
    fn documents(&self, tab: &str) -> Result<Vec<(String, u64)>> {
        let sessions = self.tab_sessions(tab)?;
        let st = self.inner.st();
        Ok(sessions.into_iter().filter_map(|s| st.sessions.get(&s).map(|t| t.navigations).map(|n| (s, n))).collect())
    }

    /// Reads a page while its documents stay the same: again when one was replaced meanwhile, at most [`READINGS`] times.
    pub(crate) async fn steadily<T, F: Future<Output = Result<T>>>(&self, read: impl Fn() -> F) -> Result<T> {
        let turn = self.not_the_persons(None)?;
        let mut r = Err(replaced());
        for _ in 0..READINGS {
            r = read().await;
            self.not_the_persons(Some(turn))?;
            if !matches!(r, Err(WebError::Changed(_))) {
                break;
            }
        }
        r
    }
}

/// A box in frame pixels: x, y, width, height.
pub type Rect = (f64, f64, f64, f64);

/// The answer of [`dom::field_hash_function`]; `None` for an element that is not editable.
fn field_hash(answer: &Value) -> Option<FieldHash> {
    let v = &answer["result"]["value"];
    if answer.get("exceptionDetails").is_none() && v.is_null() {
        return None;
    }
    let read = || {
        let hash = v["h"].as_str().filter(|h| h.len() == 64)?.to_owned();
        Some(FieldHash::Read { hash, empty: v["empty"].as_bool()?, id: v["id"].as_str()?.to_owned(), restored: v["restored"].as_bool()?, length: v["length"].as_u64()? as usize })
    };
    Some(read().unwrap_or(FieldHash::Unreadable))
}

/// The text without the secrets the person gave, by their hashes and lengths; `None` when none is in it. A secret of less
/// than four characters is looked for only as a whole word: it would be found in ordinary text.
pub(crate) fn without_secrets(secrets: &HashMap<String, usize>, text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut hidden = vec![false; chars.len()];
    let lengths: HashSet<usize> = secrets.values().copied().filter(|n| *n > 0 && *n <= chars.len()).collect();
    let mut found = false;
    for n in lengths {
        let edge = |i: usize| i == 0 || i >= chars.len() || !chars[i - 1].is_alphanumeric() || !chars[i].is_alphanumeric();
        for i in 0..=chars.len() - n {
            if n < 4 && !(edge(i) && edge(i + n)) {
                continue;
            }
            if secrets.get(&value_hash(&chars[i..i + n].iter().collect::<String>())) == Some(&n) {
                hidden[i..i + n].fill(true);
                found = true;
            }
        }
    }
    found.then(|| crate::snapshot::withhold(&chars, &hidden))
}

/// Decodes a picture of the browser.
pub(crate) fn picture(v: &Value) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(v["data"].as_str().unwrap_or_default()).map_err(|e| WebError::Protocol("Page.captureScreenshot".into(), e.to_string()))
}

/// The hash and the length of a secret the person gave.
pub(crate) fn secret_mark(secret: &str) -> (String, usize) {
    (value_hash(secret), secret.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_page_does_not_say_is_unreadable() {
        assert_eq!(field_hash(&json!({"result": {"type": "object", "value": null}})), None);
        assert_eq!(field_hash(&json!({"result": {"value": null}, "exceptionDetails": {}})), Some(FieldHash::Unreadable));
        assert_eq!(field_hash(&json!({"result": {"value": {"h": "short", "empty": true, "id": "", "restored": false, "length": 0}}})), Some(FieldHash::Unreadable));
        let h = "a".repeat(64);
        assert!(matches!(field_hash(&json!({"result": {"value": {"h": h, "empty": true, "id": "", "restored": false, "length": 0}}})), Some(FieldHash::Read { empty: true, .. })));
    }

    #[test]
    fn an_entered_secret_is_found_in_text() {
        let s: HashMap<String, usize> = ["FAKE-pass 1", "42"].into_iter().map(secret_mark).collect();
        assert_eq!(without_secrets(&s, "Your password is FAKE-pass 1.").as_deref(), Some("Your password is [withheld]."));
        assert_eq!(without_secrets(&s, "code 42").as_deref(), Some("code [withheld]"));
        assert_eq!(without_secrets(&s, "port 4242 of FAKE-pass 2"), None);
    }

    #[test]
    fn pages_past_the_limit_count_as_visited() {
        let mut p = Person { in_control: true, ever: true, ..Person::default() };
        p.at("http://a.test/x#f");
        assert!(p.was_at("http://a.test/x#g") && !p.was_at("http://a.test/y"));
        (0..MAX_VISITED * 2).for_each(|i| p.at(&format!("http://a.test/{i}")));
        assert!(p.visited.len() == MAX_VISITED && p.was_at("http://b.test/"));
    }
}
