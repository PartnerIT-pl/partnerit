//! What the person typed: which editable elements hold it, and how it stays out of names, snapshots and pictures.
//!
//! While the person controls the page nothing of it is read. The state of every editable element (form controls,
//! `contenteditable` elements, documents in design mode) is hashed in the page when the person takes control and again when
//! they give it back; an element whose state changed, or that appeared with content, is marked as edited. A page that opens
//! while the person has control is hashed too, as long as they have done nothing on it ([`WebSession::read_opened`]), so what
//! the page itself prefilled is not taken for theirs; and the element they type into is followed
//! ([`WebSession::follow_typing`]), so a next page that shows the text again is recognised. A mark stays until its document is
//! replaced. The same text is recognised later in three places where the browser or the page puts it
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
use crate::session::{NodeKey, State, WebSession};
use crate::snapshot::{RefTarget, Withheld, MAX_TEXT, WITHHELD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// The person's inputs that can change a field, counted, and the last one's id among the input the browser has not
    /// answered ([`crate::cdp::Connection::unanswered_input`]).
    inputs: u64,
    last: Option<u64>,
    /// The last one can make the page load another one by itself.
    leaving: bool,
    /// The count up to which `latest` has what the person typed.
    kept: u64,
    /// The focus may have moved on before `latest` had what was typed in the element before.
    missed: bool,
    /// The state of the elements the person typed into, and whether each is a secret field
    /// ([`WebSession::follow_typing`]).
    latest: HashMap<NodeKey, (FieldHash, bool)>,
    following: bool,
    /// The count when the tab's document was opened during this control. `None`: it was there before, or an input may have
    /// reached it already.
    opened: Option<u64>,
}

impl Control {
    /// An input that can change a field. True when [`WebSession::follow_typing`] is to be started.
    pub(crate) fn note_input(&mut self, id: Option<u64>, leaving: bool, moves_focus: bool) -> bool {
        self.missed |= moves_focus && self.kept < self.inputs;
        self.inputs += 1;
        self.last = id.or(self.last);
        self.leaving = leaving;
        !std::mem::replace(&mut self.following, true)
    }

    /// The tab has a new document. An input the browser has not answered yet may be on its way into it.
    pub(crate) fn document_opened(&mut self, unanswered: &crate::cdp::Unanswered) {
        let answered = self.last.is_none_or(|id| !unanswered.contains_key(&id));
        // Of the input that made the page leave nothing is known, but it typed nothing.
        let known = self.kept + u64::from(self.leaving) >= self.inputs;
        let missed = std::mem::take(&mut self.missed);
        self.opened = (answered && !self.due && known && !missed).then_some(self.inputs);
    }

    /// Nothing the person did can be in the document.
    fn untouched(&self) -> bool {
        !self.due && self.opened == Some(self.inputs)
    }

    /// Whether the content of an element is the person's: it is not the one of the baseline.
    fn edited(&self, k: &NodeKey, hash: &str, empty: bool) -> bool {
        match self.baseline.get(k) {
            Some(FieldHash::Read { hash: before, .. }) => before != hash,
            Some(FieldHash::Unreadable) => true,
            None => !empty,
        }
    }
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
/// The withheld fields whose place in the accessibility tree is read for one element's name, and how many of the answers
/// (each has the way up to the document and what is under the field) are held at once. With more fields a name made of
/// content is withheld.
const MAX_NAMED: usize = 1000;
const NAMED_AT_ONCE: usize = 8;
/// The calls to the browser in flight at once when many elements are read.
const AT_ONCE: usize = 64;
/// When a page that opened while the person has control is read, after its load: again later, for a page that fills its form
/// by script.
const OPENED_READS: [Duration; 6] = [Duration::ZERO, Duration::from_millis(250), Duration::from_millis(250), Duration::from_millis(500), Duration::from_secs(1), Duration::from_secs(2)];
/// How long one reading of the element the person types into may take.
const TYPING_READ: Duration = Duration::from_secs(3);
/// How long the person's last input may take to reach the page.
const INPUT_ARRIVES: Duration = Duration::from_secs(2);
/// How often a reading starts again when the page's document is replaced meanwhile.
const READINGS: usize = 3;
/// The most calls for one document that nests too deeply for one answer.
const MAX_PARTS: usize = 5000;

/// Whether the second reading of a tab has an editable element that the first one has not.
pub(crate) fn new_fields(first: &[SessionFields], then: &[SessionFields]) -> bool {
    let known: HashSet<(&str, i64)> = first.iter().flat_map(|r| r.fields.backends().map(|b| (r.session.as_str(), b))).collect();
    then.iter().any(|r| r.fields.backends().any(|b| !known.contains(&(r.session.as_str(), b))))
}

impl Person {
    pub(crate) fn in_control(&self) -> bool {
        self.in_control
    }

    /// The person has had control of the session, so a page can show what they typed.
    pub(crate) fn ever(&self) -> bool {
        self.ever
    }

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

    /// Whether a field with content was typed by the person before. Past the limit every one that can be recognised counts.
    fn typed_before(&self, id: &str) -> bool {
        !id.is_empty() && (self.typed.len() >= MAX_TYPED || self.typed.contains(id))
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
pub(crate) async fn all<T>(mut futures: impl Iterator<Item = impl Future<Output = T>>) -> Vec<T> {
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

/// A group of script objects for one reading: readings run beside each other, and a release takes the objects of its group.
pub(crate) fn own_group() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("partnerit-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn is_gone(e: &WebError) -> bool {
    matches!(e, WebError::Protocol(_, m) if dom::is_gone_message(m)) || matches!(e, WebError::TargetGone(_) | WebError::StaleReference(_))
}

/// The password and one-time-code fields read, by (session, backend).
fn secret_nodes(read: &[SessionFields]) -> HashSet<(&str, i64)> {
    read.iter().flat_map(|r| r.fields.secrets().map(|(c, _)| (r.session.as_str(), c.backend))).collect()
}

fn replaced() -> WebError {
    WebError::Changed("the page's document was replaced while it was read".into())
}

impl State {
    /// Whether the documents of these sessions are still the ones that were read.
    pub(crate) fn unchanged(&self, read: &[SessionFields]) -> bool {
        read.iter().all(|f| self.sessions.get(&f.session).is_none_or(|t| t.navigations == f.navigations))
    }

    /// The documents of a tab, as the count of navigations of each of its sessions.
    fn documents(&self, tab: &str) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self.sessions.iter().filter(|(_, t)| t.tab == tab).map(|(s, t)| (s.clone(), t.navigations)).collect();
        v.sort();
        v
    }

    /// A document of the tab is replaced while the person may have control: what they typed is remembered.
    pub(crate) fn document_left(&mut self, tab: &str) {
        let Some(mut c) = self.tabs.get_mut(tab).and_then(|t| t.control.take()) else { return };
        let latest = std::mem::take(&mut c.latest);
        self.remember_latest(&c, latest);
        if let Some(t) = self.tabs.get_mut(tab) {
            t.control = Some(c);
        }
    }

    fn remember_latest(&mut self, c: &Control, latest: impl IntoIterator<Item = (NodeKey, (FieldHash, bool))>) {
        for (k, (s, secret)) in latest {
            if let FieldHash::Read { hash, empty: false, id, length, .. } = s {
                if c.edited(&k, &hash, false) {
                    self.remember(&k, &id, &hash, length, secret);
                }
            }
        }
    }

    /// Keeps what tells an edited element's content later. No text: hashes only.
    fn remember(&mut self, k: &NodeKey, id: &str, hash: &str, length: usize, secret: bool) {
        self.person.remember(id);
        if secret || self.secret_sticky.contains(k) {
            self.secret_values.insert(hash.to_owned(), length);
        }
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

    /// The number of times the person has taken control; `None` while they have it. The same number before and after a
    /// reading: nothing in it was read while they typed.
    pub fn persons_turn(&self) -> Option<u64> {
        self.not_the_persons(None).ok()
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
        // A paste and what waits behind it are input that was taken and not sent yet.
        let _ = tokio::time::timeout(INPUT_ARRIVES, self.pasted(tab)).await;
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
        let mut out = HashMap::new();
        let group = own_group();
        for r in read {
            let restored = {
                let st = self.inner.st();
                let from_cache = st.sessions.get(&r.session).is_some_and(|t| t.from_cache) && st.person.ever;
                let was_there = st.tabs.get(tab).is_some_and(|t| st.person.was_at(&t.url));
                json!({"cache": from_cache, "visited": was_there})
            };
            let nodes: Vec<i64> = r.fields.backends().collect();
            let states = all(nodes.iter().map(|b| self.hash_of(&r.session, *b, &restored, &group))).await;
            self.release_group(&r.session, &group);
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
        let mut ended = st.tabs.get_mut(tab).and_then(|t| t.control.take());
        let mut marked = Vec::new();
        // What they typed in a frame that is gone, or in an element that is not editable any more. The second still shows it,
        // so it is marked too; for an element that is gone the mark means nothing.
        let gone: Vec<_> = ended.as_mut().map(|c| std::mem::take(&mut c.latest)).into_iter().flatten().filter(|(k, _)| !states.contains_key(k)).collect();
        if let Some(c) = &ended {
            for (k, (state, _)) in &gone {
                let theirs = match state {
                    FieldHash::Unreadable => true,
                    FieldHash::Read { hash, empty, .. } => c.edited(k, hash, *empty),
                };
                if theirs && st.sessions.get(&k.0).is_some_and(|s| s.epoch == k.1) {
                    st.edited.insert(k.clone());
                    st.filled.insert(k.clone());
                    marked.push(k.clone());
                }
            }
            st.remember_latest(c, gone);
        }
        let secret = secret_nodes(read);
        for (k, s) in states {
            if matches!(s, FieldHash::Read { empty: true, .. }) {
                st.filled.remove(&k);
            } else {
                st.filled.insert(k.clone());
            }
            let typed = match &s {
                FieldHash::Unreadable => true,
                FieldHash::Read { hash, empty, id, restored, .. } => {
                    ended.as_ref().is_some_and(|c| c.edited(&k, hash, *empty)) || *restored || (!*empty && st.person.typed_before(id))
                }
            };
            if !typed {
                continue;
            }
            if let FieldHash::Read { hash, empty: false, id, length, .. } = &s {
                st.remember(&k, id, hash, *length, secret.contains(&(k.0.as_str(), k.2)));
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
                t.control = Some(Control { due: t.control.as_ref().is_some_and(|c| c.due || !again), ..Control::default() });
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
        self.clipboard_opens().await;
        n
    }

    /// Takes the state of a page that opened while the person has control as the one the person found, when nothing they did
    /// can be in it. Otherwise everything with content on it that was not read before counts as edited.
    pub async fn read_opened(&self, tab: &str) {
        let untouched = |st: &State| st.person.in_control && st.tabs.get(tab).and_then(|t| t.control.as_ref()).is_some_and(Control::untouched);
        let turn = {
            let st = self.inner.st();
            if !untouched(&st) {
                return;
            }
            st.person.turns
        };
        let r = async {
            self.refuse_if_dialog(tab)?;
            let read = self.tab_fields(tab).await?;
            let states = self.hashes(tab, &read).await?;
            Ok::<_, WebError>((read, states))
        };
        let Ok((read, states)) = r.await else { return };
        let mut st = self.inner.st();
        if untouched(&st) && st.person.turns == turn && st.unchanged(&read) {
            if let Some(c) = st.tabs.get_mut(tab).and_then(|t| t.control.as_mut()) {
                c.baseline.extend(states);
            }
        }
    }

    /// Reads a page that has just loaded while the person has control ([`WebSession::read_opened`]).
    pub(crate) fn opened_in_control(&self, tab: String) {
        if !self.inner.st().person.in_control {
            return;
        }
        let inner = std::sync::Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            for delay in OPENED_READS {
                tokio::time::sleep(delay).await;
                let Some(inner) = inner.upgrade() else { return };
                WebSession { inner }.read_opened(&tab).await;
            }
        });
    }

    /// Keeps the state of the element the person types into up to date, for the moment its page goes ([`State::document_left`]):
    /// the next page may show the text again (a search field, a form with an error), and a password stays theirs. It cannot be
    /// read then: the browser answers no question about a page whose next one was requested (measured with Chromium 159).
    /// Runs until it has read the state after the last input.
    pub(crate) fn follow_typing(&self, tab: String) {
        let ws = self.clone();
        tokio::spawn(async move {
            loop {
                let (inputs, documents) = {
                    let st = ws.inner.st();
                    let Some(c) = st.tabs.get(&tab).and_then(|t| t.control.as_ref()) else { return };
                    (c.inputs, st.documents(&tab))
                };
                let r = tokio::time::timeout(TYPING_READ, ws.focused_state(&tab)).await;
                let mut st = ws.inner.st();
                let same = st.documents(&tab) == documents;
                let Some(c) = st.tabs.get_mut(&tab).and_then(|t| t.control.as_mut()) else { return };
                if let (Ok(Ok(state)), true) = (r, same) {
                    if let Some((k, state)) = state {
                        c.latest.insert(k, state);
                    }
                    c.kept = inputs;
                }
                if c.inputs == inputs {
                    c.following = false;
                    return;
                }
            }
        });
    }

    /// The state of the focused element and whether it is a secret field; `None` when no element has the focus, or it is not
    /// editable.
    async fn focused_state(&self, tab: &str) -> Result<Option<(NodeKey, (FieldHash, bool))>> {
        self.input_arrived(tab).await?;
        let group = own_group();
        let Some((session, backend)) = self.focused_node_in(tab, &group).await? else { return Ok(None) };
        let epoch = self.inner.st().sessions.get(&session).map(|t| t.epoch).ok_or_else(replaced)?;
        let node = self.inner.conn.call("DOM.describeNode", json!({"backendNodeId": backend}), Some(&session)).await?;
        let secret = dom::secret_kind(&dom::tag_of(&node["node"]), &dom::attrs_of(&node["node"])).is_some();
        let state = self.hash_of(&session, backend, &json!({"cache": false, "visited": false}), &group).await;
        self.release_group(&session, &group);
        Ok(state?.map(|s| ((session, epoch, backend), (s, secret))))
    }

    /// The state of one element ([`dom::field_hash_function`]).
    async fn hash_of(&self, session: &str, backend: i64, at: &Value, group: &str) -> Result<Option<FieldHash>> {
        let c = &self.inner.conn;
        let node = c.call("DOM.resolveNode", json!({"backendNodeId": backend, "objectGroup": group}), Some(session)).await?;
        let Some(object) = node["object"]["objectId"].as_str() else { return Ok(Some(FieldHash::Unreadable)) };
        let call = json!({"objectId": object, "functionDeclaration": dom::field_hash_function(), "arguments": [{"value": at}], "returnByValue": true});
        Ok(field_hash(&c.call("Runtime.callFunctionOn", call, Some(session)).await?))
    }

    /// The person gives control back: the elements they edited are marked, and their content stays out of names, snapshots
    /// and pictures. Returns them. Input of the person must not be sent any more. A tab whose edits cannot be marked now (a
    /// dialog is open on it) is not readable until they are.
    pub async fn end_user_control(&self) -> Vec<ElementInfo> {
        let open: Vec<String> = self.inner.st().tabs.keys().cloned().collect();
        for tab in open {
            let _ = tokio::time::timeout(INPUT_ARRIVES, self.pasted(&tab)).await;
            self.read_opened(&tab).await;
        }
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
        self.clipboard_closes().await;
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
        let (keys, filled, longest): (Vec<i64>, HashSet<i64>, usize) = {
            let st = self.inner.st();
            let nodes: Vec<NodeKey> = st.withheld_nodes(&rt.tab).into_iter().filter(|k| k.0 == rt.session).collect();
            let filled = nodes.iter().filter(|k| st.filled.contains(k)).map(|k| k.2).collect();
            (nodes.into_iter().map(|k| k.2).collect(), filled, st.secret_values.values().copied().max().unwrap_or(0))
        };
        if keys.len() > MAX_NAMED {
            return Ok(WITHHELD.into());
        }
        let mut w = Withheld::new(longest, filled);
        for part in keys.chunks(NAMED_AT_ONCE) {
            let nodes = all(part.iter().map(|b| {
                let p = json!({"backendNodeId": b, "fetchRelatives": true});
                async move { (*b, self.inner.conn.call("Accessibility.getPartialAXTree", p, Some(&rt.session)).await) }
            }))
            .await;
            for (b, r) in nodes {
                match r {
                    Ok(ax) => w.add_partial(b, &ax),
                    Err(e) if is_gone(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            if w.full() {
                break;
            }
        }
        Ok(w.name(n))
    }

    /// The secrets the person gave in this session.
    pub(crate) fn secrets(&self) -> Secrets {
        Secrets::of(&self.inner.st().secret_values)
    }

    /// A text of the page (a title, a dialog's message, an option) without the secrets the person gave, for a result or a
    /// record. Once there are any it is also cut at the length a snapshot shows.
    pub fn without_secrets(&self, text: &str) -> String {
        self.secrets().cleaned(text).map_or_else(|| text.to_owned(), |c| c.0)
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

    /// The documents of a tab ([`State::documents`]).
    fn documents(&self, tab: &str) -> Result<Vec<(String, u64)>> {
        self.tab_session(tab)?;
        Ok(self.inner.st().documents(tab))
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

/// The SHA-256 blocks spent on looking for secrets in one page (well under a second of work); a text that needs more is
/// withheld as a whole.
const MAX_BLOCKS: usize = 4_000_000;

/// The secrets the person gave, as a copy that is searched for without holding the session's state.
pub(crate) struct Secrets {
    /// The digests by the length of the secret in characters.
    by_length: HashMap<usize, HashSet<[u8; 32]>>,
    longest: usize,
    left: Cell<usize>,
}

impl Secrets {
    pub(crate) fn of(values: &HashMap<String, usize>) -> Secrets {
        let mut by_length: HashMap<usize, HashSet<[u8; 32]>> = HashMap::new();
        for (hash, n) in values.iter().filter(|(_, n)| **n > 0) {
            let mut digest = [0u8; 32];
            if (0..32).all(|i| hash.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()).map(|b| digest[i] = b).is_some()) {
                by_length.entry(*n).or_default().insert(digest);
            }
        }
        Secrets { longest: by_length.keys().copied().max().unwrap_or(0), by_length, left: Cell::new(MAX_BLOCKS) }
    }

    /// The length of the longest one, in characters.
    pub(crate) fn longest(&self) -> usize {
        self.longest
    }

    /// Whether a text is one of them.
    pub(crate) fn is(&self, text: &str) -> bool {
        !self.by_length.is_empty() && self.by_length.get(&text.chars().count()).is_some_and(|d| d.contains(&digest(text)))
    }

    /// The part of a text that is shown ([`MAX_TEXT`] characters) without the secrets, and whether one was in it. `None` when
    /// the text can be shown as it is. A secret of less than four characters is looked for only as a whole word: it would be
    /// found in ordinary text.
    pub(crate) fn cleaned(&self, text: &str) -> Option<(String, bool)> {
        if self.by_length.is_empty() {
            return None;
        }
        // A secret that begins in the shown part is looked at whole, also one written with escapes.
        let escaped = text.contains('%');
        let reach = self.longest.saturating_mul(if escaped { MAX_ESCAPED } else { 1 });
        let chars: Vec<char> = text.chars().take(MAX_TEXT.saturating_add(reach)).collect();
        let shown = chars.len().min(MAX_TEXT);
        let mut hidden = vec![false; chars.len()];
        // As the text is, and as an address has it: `%XX` for the bytes of UTF-8, `+` for a space in a form's query. A page
        // without a title has its address for one, and a page can show an address.
        let mut found = false;
        for reading in [Some((false, false)), escaped.then_some((true, false)), chars.contains(&'+').then_some((true, true))].into_iter().flatten() {
            let (plain, from) = match reading {
                (false, _) => (chars.clone(), (0..=chars.len()).collect()),
                (true, plus) => unescaped(&chars, plus),
            };
            match self.hide(&plain, &from, shown, &mut hidden) {
                Some(f) => found |= f,
                None => return Some((WITHHELD.into(), true)),
            }
        }
        let cut = chars.len() > shown;
        (found || cut).then(|| {
            let mut t = crate::snapshot::withhold(&chars[..shown], &hidden[..shown]);
            if cut {
                t.push('…');
            }
            (t, found)
        })
    }

    /// Marks in `hidden` the secrets of a text that begin before `shown`; `from` has the place in `hidden` of each character
    /// and of the end. Whether there was one; `None` when the work is over its limit.
    fn hide(&self, chars: &[char], from: &[usize], shown: usize, hidden: &mut [bool]) -> Option<bool> {
        let part: String = chars.iter().collect();
        let mut at: Vec<usize> = part.char_indices().map(|(i, _)| i).collect();
        at.push(part.len());
        let edge = |i: usize| i == 0 || i >= chars.len() || !chars[i - 1].is_alphanumeric() || !chars[i].is_alphanumeric();
        let mut found = false;
        for (&n, digests) in self.by_length.iter().filter(|(n, _)| **n <= chars.len()) {
            for i in (0..=chars.len() - n).take_while(|i| from[*i] < shown) {
                if n < 4 && !(edge(i) && edge(i + n)) {
                    continue;
                }
                let window = &part[at[i]..at[i + n]];
                // (The padding takes nine bytes.)
                self.left.set(self.left.get().checked_sub((window.len() + 9).div_ceil(64))?);
                if digests.contains(&digest(window)) {
                    hidden[from[i]..from[i + n]].fill(true);
                    found = true;
                }
            }
        }
        Some(found)
    }
}

/// The longest escape of one character: four bytes of UTF-8, `%XX` each.
const MAX_ESCAPED: usize = 12;

/// A text with its escapes read (`plus`: `+` is a space too), and the place in it where each character began, and its end.
/// What is no escape of a character stays as it is.
fn unescaped(chars: &[char], plus: bool) -> (Vec<char>, Vec<usize>) {
    let byte = |i: usize| match chars.get(i..i + 3) {
        Some(['%', a, b]) => Some((a.to_digit(16)? * 16 + b.to_digit(16)?) as u8),
        _ => None,
    };
    let (mut out, mut from, mut i) = (Vec::with_capacity(chars.len()), Vec::with_capacity(chars.len() + 1), 0);
    while i < chars.len() {
        let bytes: Vec<u8> = (0..4).map_while(|n| byte(i + 3 * n)).collect();
        let read = (1..=bytes.len()).find_map(|n| Some((std::str::from_utf8(&bytes[..n]).ok()?.chars().next()?, 3 * n)));
        let (c, length) = read.unwrap_or((if plus && chars[i] == '+' { ' ' } else { chars[i] }, 1));
        from.push(i);
        out.push(c);
        i += length;
    }
    from.push(chars.len());
    (out, from)
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

/// Decodes a picture of the browser.
pub(crate) fn picture(v: &Value) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(v["data"].as_str().unwrap_or_default()).map_err(|e| WebError::Protocol("Page.captureScreenshot".into(), e.to_string()))
}

/// The hash and the length of a secret the person gave.
pub(crate) fn secret_mark(secret: &str) -> (String, usize) {
    (digest(secret).iter().map(|b| format!("{b:02x}")).collect(), secret.chars().count())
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

    fn secrets(of: &[&str]) -> Secrets {
        Secrets::of(&of.iter().map(|s| secret_mark(s)).collect())
    }

    #[test]
    fn an_entered_secret_is_found_in_text() {
        let s = secrets(&["FAKE-pass 1", "42", "zażółć"]);
        let clean = |t: &str| s.cleaned(t).map(|c| c.0);
        assert_eq!(clean("Your password is FAKE-pass 1.").as_deref(), Some("Your password is [withheld]."));
        assert_eq!(clean("code 42").as_deref(), Some("code [withheld]"));
        assert_eq!(clean("„zażółć”").as_deref(), Some("„[withheld]”"));
        assert_eq!(clean("port 4242 of FAKE-pass 2"), None);
        assert!(s.is("FAKE-pass 1") && !s.is("FAKE-pass 2") && !s.is("FAKE-pass 1 "));
        assert_eq!(secrets(&[]).cleaned(&"x".repeat(5000)), None);
    }

    /// An address has a secret with its escapes, in more than one way.
    #[test]
    fn an_entered_secret_is_found_in_an_address() {
        let s = secrets(&["FAKE-pass 1", "FAKE/żół+ć&", "42"]);
        let clean = |t: &str| s.cleaned(t).map(|c| c.0);
        assert_eq!(clean("http://h.test/in/FAKE-pass%201/x").as_deref(), Some("http://h.test/in/[withheld]/x"));
        assert_eq!(clean("h.test/?p=FAKE-pass+1&q=2").as_deref(), Some("h.test/?p=[withheld]&q=2"));
        assert_eq!(clean("h.test/?p=FAKE%2F%C5%BC%c3%b3%C5%82%2B%C4%87%26&q=2").as_deref(), Some("h.test/?p=[withheld]&q=2"));
        assert_eq!(clean("h.test/%46AKE-pass%201").as_deref(), Some("h.test/[withheld]"));
        assert_eq!(clean("h.test/a/42?x=%34%32").as_deref(), Some("h.test/a/[withheld]?x=[withheld]"));
        // Ordinary addresses stay as they are, broken escapes too.
        for t in ["http://h.test/my%20files/a+b/4242", "100% of %zz and %C5", "h.test/FAKE-pass%202"] {
            assert_eq!(clean(t), None, "{t}");
        }
        let (t, found) = s.cleaned(&format!("{}FAKE-pass%201", "x".repeat(MAX_TEXT - 3))).unwrap();
        assert!(found && !t.contains("FAK"), "at the end of the shown part");
    }

    /// Only the shown part of a long text is searched, with what a secret at its end needs; past the limit of the work a text
    /// is withheld.
    #[test]
    fn looking_for_secrets_is_bounded() {
        let s = secrets(&["FAKE-pass 1"]);
        let (t, found) = s.cleaned(&"x".repeat(20_000_000)).unwrap();
        assert!(!found && t.chars().count() == MAX_TEXT + 1 && MAX_BLOCKS - s.left.get() <= MAX_TEXT + 1);
        // A secret across the end of the shown part, and one after it.
        let (t, found) = s.cleaned(&format!("{}FAKE-pass 1 and more", "x".repeat(MAX_TEXT - 4))).unwrap();
        assert!(found && t.ends_with("x[withheld]…"), "{}", &t[MAX_TEXT - 10..]);
        assert!(!s.cleaned(&format!("{}FAKE-pass 1", "x".repeat(MAX_TEXT))).unwrap().1);
        let many = secrets(&["FAKE-pass 1"]);
        let texts = (0..).take_while(|_| many.cleaned(&"x".repeat(MAX_TEXT)).is_none()).count();
        assert_eq!(texts, MAX_BLOCKS / (MAX_TEXT - 10));
        assert_eq!(many.cleaned("Refresh the list"), Some((WITHHELD.into(), true)));
    }

    /// The person's input decides whether what a new page holds can be theirs.
    #[test]
    fn a_page_is_the_pages_own_until_the_person_does_something() {
        let (none, waiting) = (crate::cdp::Unanswered::new(), crate::cdp::Unanswered::from([(7, None), (9, None)]));
        let mut c = Control::default();
        c.document_opened(&waiting);
        assert!(c.untouched(), "only the pointer moved");
        assert!(c.note_input(Some(7), false, false) && !c.note_input(Some(7), false, false));
        assert!(!c.untouched());
        c.document_opened(&none);
        assert!(!c.untouched(), "the edits of the page before are not known");
        c.kept = 1;
        c.leaving = true;
        c.document_opened(&none);
        assert!(c.untouched(), "all but the Enter that left it");
        c.leaving = false;
        c.note_input(Some(9), false, true);
        c.kept = c.inputs;
        c.document_opened(&none);
        assert!(!c.untouched(), "the focus moved on before the text was read");
        c.kept = c.inputs;
        c.document_opened(&waiting);
        assert!(!c.untouched(), "an input is on its way");
        c.document_opened(&none);
        assert!(c.untouched());
        c.due = true;
        assert!(!c.untouched());
    }

    #[test]
    fn pages_past_the_limit_count_as_visited() {
        let mut p = Person { in_control: true, ever: true, ..Person::default() };
        p.at("http://a.test/x#f");
        assert!(p.was_at("http://a.test/x#g") && !p.was_at("http://a.test/y"));
        (0..MAX_VISITED * 2).for_each(|i| p.at(&format!("http://a.test/{i}")));
        assert!(p.visited.len() == MAX_VISITED && p.was_at("http://b.test/"));
    }

    #[test]
    fn fields_past_the_limit_count_as_typed() {
        let mut p = Person::default();
        p.remember("a");
        assert!(p.typed_before("a") && !p.typed_before("b") && !p.typed_before(""));
        (0..MAX_TYPED * 2).for_each(|i| p.remember(&i.to_string()));
        assert!(p.typed.len() == MAX_TYPED && p.typed_before("b") && !p.typed_before(""));
    }
}
