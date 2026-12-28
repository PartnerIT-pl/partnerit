//! Text between a web session's pages and the clipboard of the person's computer.
//!
//! The rules, all decided here and not in a page:
//! - A copy leaves the browser only after the person's own press (a mouse button or a key of the window's view), within
//!   [`GESTURE`], and one copy a press. What an agent's input or a page by itself copies is never handed out.
//! - The person's text goes into a page only when the person pastes it, as a real paste (a trusted `paste` event), so an
//!   editor or a terminal in a page takes it as from the keyboard. A page cannot read it by itself.
//! - The text is in no event, log or error: [`WebSession::copies`] only counts, [`WebSession::take_copy`] gives it once.
//!
//! How, by where the browser runs (measured with Chromium 159, 2026-12-28):
//!
//! **The core's own browser** is headless and then has a clipboard of its own, in its process, on every platform
//! (Chromium's `HeadlessClipboard`), so one session's copies cannot reach another's or the computer's. Whatever puts text
//! there (Ctrl+C, `execCommand('copy')`, `navigator.clipboard`, in any frame, shadow root or pop-up) is read by the
//! *reader*: an empty tab of ours in a browser context of its own, which gets the browser's paste command. No page can see
//! or change it, and no script runs in the page. After each reading the clipboard is emptied, so a second copy of the same
//! text is a copy again, and an agent that later presses Ctrl+V does not get what the person copied.
//!
//! **The browser on the operator's computer** has a window and the computer's own clipboard. The reader must not be used
//! there: it would carry whatever the person copied elsewhere to the core. What a page copies by itself in the
//! browser's window is the browser's matter, but the view needs help: on Wayland a browser without the keyboard focus
//! neither sets the computer's clipboard nor sees a change of it (measured in sway), and that is the state it is in while
//! the person works in PartnerIT's view. So [`PAGE_JS`] listens in a script world of our own in every frame, and [`MAIN_JS`]
//! reports `navigator.clipboard` calls from the page's world. A page can forge such a report, and the browser would not let
//! every page copy: it refuses a frame the person did not just act in, and a tab in the background. So a report counts
//! only in a frame with the person's activation, as our own world sees it (the click in a page does not give it to a
//! frame of another site in it), and a copy only in the tab the person pressed in, which is the one the view showed. What is
//! left to a forged report is what the frame could have copied itself.
//!
//! There an agent's click or Ctrl+C would change the computer's clipboard and its
//! Ctrl+V would read it, so for [`GUARD`] after each input of an agent the pages' copy and paste are refused
//! ([`WebSession::close_clipboard`]).

use crate::error::{Result, WebError};
use crate::input::UserInput;
use crate::session::{State, WebSession};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The most text one copy or paste carries, in bytes of UTF-8 (the window's own limit, `src-tauri/src/clipboard.rs`).
pub const MAX_BYTES: usize = 1024 * 1024;
/// How long after the person's press a copy still counts as theirs: as long as the browser itself lets a page copy after
/// one, and as the terminals' copies (`ui/src/terminal-clipboard.ts`).
const GESTURE: Duration = Duration::from_secs(5);
/// How long the pages' clipboard stays closed after an agent's input: longer than [`GESTURE`], the browser's own limit.
const GUARD: Duration = Duration::from_secs(6);
/// An agent's action is several inputs; the guard is set again only after this.
const GUARD_AGAIN: Duration = Duration::from_secs(1);
/// How long a copy waits to be taken by the window.
const KEPT: Duration = Duration::from_secs(10);
/// How often a copy is looked for: soon after a press, then slower.
const LOOK: (Duration, Duration) = (Duration::from_millis(80), Duration::from_millis(400));
/// The longest any one step here may hold up what waits for it.
const STEP: Duration = Duration::from_secs(2);
/// The person's input that may wait behind a paste.
const MAX_WAITING: usize = 4096;

/// The name of the event [`MAIN_JS`] reports with.
const REPORT: &str = "partnerit-copied";

/// The reader's page: its next copy command puts `put`, its paste command keeps what came.
const READER_JS: &str = "if(!globalThis.partnerit){let put='';const P=globalThis.partnerit={got:null,put(t){put=t},\
take(max){const t=P.got;P.got=null;if(!t)return null;if(t.length>max)return{bytes:t.length};const bytes=new TextEncoder().encode(t).length;return bytes>max?{bytes}:{bytes,text:t}}};\
addEventListener('copy',e=>{e.preventDefault();e.clipboardData.setData('text/plain',put)},true);\
addEventListener('paste',e=>{e.preventDefault();P.got=e.clipboardData.getData('text/plain')},true)}";

/// In our own script world of a frame, in a browser on the operator's computer. `true` when it was not there yet.
const PAGE_JS: &str = r#"(report=>{if(globalThis.partneritClip)return false;
let last=null,closed=0,want=null,put=null,seen='none';
const same=(a,b)=>a.replaceAll('\r\n','\n')===b.replaceAll('\r\n','\n');
const note=t=>{last=t?{t,at:Date.now()}:null};
const stop=e=>{e.stopImmediatePropagation();e.preventDefault()};
const chosen=e=>{const a=e.composedPath()[0];
 if(a?.localName==='input'||a?.localName==='textarea')try{return a.value.slice(a.selectionStart,a.selectionEnd)}catch{return ''}
 const r=a?.getRootNode?.();return String((r?.getSelection?r:document).getSelection()??'')};
globalThis.partneritClip={close(ms){closed=Date.now()+ms;last=null},want(t){want=t;seen='none'},put(t){put=t;seen='none'},seen:()=>seen,done(){want=put=null},
 take(age,max){const l=last;last=null;if(!l||Date.now()-l.at>age)return null;const at=l.at;if(l.t.length>max)return{at,bytes:l.t.length};
  const bytes=new TextEncoder().encode(l.t).length;return bytes>max?{at,bytes}:{at,bytes,text:l.t}}};
for(const n of['copy','cut']){
 addEventListener(n,e=>{if(!e.isTrusted)return;
  if(put!==null){stop(e);e.clipboardData.clearData();e.clipboardData.setData('text/plain',put);seen='put'}
  else if(Date.now()<closed){stop(e);e.clipboardData.clearData()}
  else note(chosen(e))},true);
 addEventListener(n,e=>{if(e.isTrusted&&e.defaultPrevented)note(e.clipboardData.getData('text/plain'))})}
addEventListener('paste',e=>{if(!e.isTrusted)return;
 if(Date.now()<closed&&want===null)return stop(e);
 if(want===null)return;
 if(same(e.clipboardData.getData('text/plain'),want))seen='pasted';else{stop(e);seen='other'}},true);
addEventListener(report,e=>{if(typeof e.detail==='string'&&Date.now()>=closed&&navigator.userActivation?.isActive===true)note(e.detail)});
return true})"#;

/// In the page's own world: what `navigator.clipboard` wrote is told to [`PAGE_JS`]. Only in a secure context is there one.
const MAIN_JS: &str = "function(report){const C=globalThis.Clipboard?.prototype;if(!C)return;const tell=t=>{dispatchEvent(new CustomEvent(report,{detail:String(t)}))};\
const text=C.writeText,items=C.write;\
if(text)C.writeText=function writeText(t){const r=text.apply(this,arguments);r.then(()=>tell(t),()=>{});return r};\
if(items)C.write=function write(l){const r=items.apply(this,arguments);r.then(async()=>{for(const i of l)if(i.types.includes('text/plain'))return tell(await(await i.getType('text/plain')).text())}).catch(()=>{});return r}}";

/// What the person copied in a page.
#[derive(Clone, PartialEq, Eq)]
pub enum Copied {
    Text(String),
    /// More than [`MAX_BYTES`]; how much (at least).
    TooLarge(usize),
}

/// Without the text.
impl std::fmt::Debug for Copied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Copied::Text(t) => write!(f, "Text({} bytes)", t.len()),
            Copied::TooLarge(n) => write!(f, "TooLarge({n})"),
        }
    }
}

fn copied(v: &Value) -> Option<Copied> {
    let bytes = v["bytes"].as_u64()? as usize;
    match v["text"].as_str() {
        // What a page's script says is measured here again.
        Some("") => None,
        Some(t) if t.len() <= MAX_BYTES => Some(Copied::Text(t.to_owned())),
        Some(t) => Some(Copied::TooLarge(t.len())),
        None => Some(Copied::TooLarge(bytes)),
    }
}

/// The clipboard's part of a session's state.
#[derive(Default)]
pub(crate) struct Clip {
    /// The tab the person pressed something in, while no copy was handed out for it yet.
    credit: Option<String>,
    /// Until when a copy is looked for, and whether a task does.
    until: Option<Instant>,
    looking: bool,
    taken: Option<(Copied, Instant)>,
    /// The reader's browser context and protocol session.
    context: Option<String>,
    reader: Option<String>,
    /// Our script worlds by protocol session and frame.
    worlds: HashMap<(String, String), i64>,
    /// The agents' guard: until when, and when it was last set.
    closed: Option<(Instant, Instant)>,
    /// The person's input that waits behind a paste, by tab.
    waiting: HashMap<String, VecDeque<UserInput>>,
}

impl Clip {
    /// Whether an attached page is the reader's, by its browser context.
    pub(crate) fn is_reader(&self, info: &Value) -> bool {
        self.context.is_some() && info["browserContextId"].as_str() == self.context.as_deref()
    }

    /// A protocol session ended.
    pub(crate) fn session_gone(&mut self, session: &str) {
        if self.reader.as_deref() == Some(session) {
            (self.reader, self.context) = (None, None);
        }
        self.worlds.retain(|(s, _), _| s != session);
    }

    /// A tab closed: what waited for its paste goes with it.
    pub(crate) fn tab_gone(&mut self, tab: &str) {
        self.waiting.remove(tab);
    }

    fn press(&mut self, tab: &str) {
        self.credit = Some(tab.to_owned());
        self.until = Some(Instant::now() + GESTURE);
    }
}

/// The browser's own editing command as a key event without a key: the page gets the command's event and no Ctrl+V to act on.
fn command(name: &str) -> [(&'static str, Value); 2] {
    [("Input.dispatchKeyEvent", json!({"type": "rawKeyDown", "commands": [name]})), ("Input.dispatchKeyEvent", json!({"type": "keyUp"}))]
}

impl WebSession {
    /// Whether the browser has the clipboard of the computer it runs on, not one of its own.
    fn shares_clipboard(&self) -> bool {
        self.inner.browser.in_window_host()
    }

    // ---- what the window sees

    /// How many copies of the person there were; one more when [`WebSession::take_copy`] has something new.
    pub fn copies(&self) -> u64 {
        *self.inner.copies.borrow()
    }

    /// What the person copied last, once and only shortly after.
    pub fn take_copy(&self) -> Option<Copied> {
        self.inner.st().clip.taken.take().filter(|(_, at)| at.elapsed() < KEPT).map(|(c, _)| c)
    }

    // ---- the person's control

    /// The person takes control: nothing copied before counts.
    pub(crate) async fn clipboard_opens(&self) {
        let _ = tokio::time::timeout(STEP, async {
            if self.shares_clipboard() {
                let tabs: Vec<String> = self.inner.st().tabs.keys().cloned().collect();
                for t in tabs {
                    self.listen_in(&t).await;
                }
            } else {
                let _one = self.inner.clip_lock.lock().await;
                if let Err(e) = self.put(None).await {
                    tracing::warn!("copies in the web session's pages cannot be read: {e}");
                }
            }
        })
        .await;
        // What an agent's last click still makes the page copy is read and thrown away.
        self.look(|c| {
            c.credit = None;
            c.until = Some(Instant::now() + GUARD);
        });
    }

    /// The person gives control back: what they copied and nobody took is forgotten, also in the browser.
    pub(crate) async fn clipboard_closes(&self) {
        {
            let mut st = self.inner.st();
            (st.clip.credit, st.clip.until, st.clip.taken) = (None, None, None);
            if self.shares_clipboard() || st.clip.reader.is_none() {
                return;
            }
        }
        let _ = tokio::time::timeout(STEP, async {
            let _one = self.inner.clip_lock.lock().await;
            self.put(None).await
        })
        .await;
    }

    /// An input of the person was sent: a press may be followed by a copy. The release of a button copies too (a click acts
    /// on it), but it is the same press.
    pub(crate) fn pressed(&self, st: &mut State, tab: &str, e: &UserInput) {
        match e {
            UserInput::Button { down: true, .. } | UserInput::Key { down: true, .. } => st.clip.press(tab),
            UserInput::Button { down: false, .. } => st.clip.until = Some(Instant::now() + GESTURE),
            _ => return,
        }
        self.start_looking(st);
    }

    fn look(&self, set: impl FnOnce(&mut Clip)) {
        let mut st = self.inner.st();
        set(&mut st.clip);
        self.start_looking(&mut st);
    }

    fn start_looking(&self, st: &mut State) {
        if std::mem::replace(&mut st.clip.looking, true) {
            return;
        }
        let inner = std::sync::Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                let wait = {
                    let Some(inner) = inner.upgrade() else { return };
                    let mut st = inner.st();
                    let left = st.clip.until.map(|u| u.saturating_duration_since(Instant::now())).unwrap_or_default();
                    if left.is_zero() || !st.person.in_control() || inner.conn.is_ended() {
                        st.clip.looking = false;
                        return;
                    }
                    if left + Duration::from_secs(1) > GESTURE { LOOK.0 } else { LOOK.1 }
                };
                tokio::time::sleep(wait).await;
                let Some(inner) = inner.upgrade() else { return };
                let ws = WebSession { inner };
                let Ok(Some(c)) = tokio::time::timeout(STEP, ws.read_copy()).await else { continue };
                let mut st = ws.inner.st();
                let timely = st.clip.until.is_some_and(|u| u > Instant::now()) && st.person.in_control();
                if timely && st.clip.credit.take().is_some() {
                    st.clip.taken = Some((c, Instant::now()));
                    drop(st);
                    ws.inner.copies.send_modify(|n| *n += 1);
                }
            }
        });
    }

    /// What was copied since the last call; it is taken out of the browser's own clipboard.
    async fn read_copy(&self) -> Option<Copied> {
        if self.shares_clipboard() {
            // Every tab's is taken, so that what another tab reported does not wait there for a press in it.
            let said = self.in_tabs(None, &format!("partneritClip.take({},{MAX_BYTES})", GESTURE.as_millis())).await;
            let pressed = self.inner.st().clip.credit.clone()?;
            return said.iter().filter(|(tab, v)| *tab == pressed && v.is_object()).map(|(_, v)| v).max_by_key(|v| v["at"].as_u64()).and_then(copied);
        }
        let _one = self.inner.clip_lock.lock().await;
        let s = self.reader().await.ok()?;
        self.command_in(&s, "paste").await.ok()?;
        let c = copied(&self.in_reader(&s, &format!("partnerit.take({MAX_BYTES})")).await.ok()?)?;
        self.put(None).await.ok();
        Some(c)
    }

    // ---- the reader (the core's own browser); its callers hold `clip_lock`

    /// The reader's protocol session; opens the reader when there is none.
    async fn reader(&self) -> Result<String> {
        if let Some(s) = self.inner.st().clip.reader.clone() {
            return Ok(s);
        }
        let c = &self.inner.conn;
        let mut seq = self.inner.tabs_seq.subscribe();
        let context = c.call("Target.createBrowserContext", json!({}), None).await?["browserContextId"].clone();
        // Known before the tab is reported, so it is never taken for one of the session's.
        self.inner.st().clip.context = context.as_str().map(str::to_owned);
        c.call("Target.createTarget", json!({"url": "about:blank", "browserContextId": context}), None).await?;
        let ready = async {
            loop {
                if let Some(s) = self.inner.st().clip.reader.clone() {
                    return Ok(s);
                }
                seq.changed().await.map_err(|_| WebError::BrowserEnded)?;
            }
        };
        tokio::time::timeout(STEP, ready).await.map_err(|_| WebError::ProtocolTimeout("the clipboard's tab".into()))?
    }

    /// The reader's tab was attached ([`Clip::is_reader`]).
    pub(crate) async fn reader_attached(self, session: String) {
        let c = &self.inner.conn;
        for (m, p) in [("Runtime.runIfWaitingForDebugger", json!({})), ("Emulation.setFocusEmulationEnabled", json!({"enabled": true}))] {
            if let Err(e) = c.call(m, p, Some(&session)).await {
                tracing::warn!("setting up the clipboard's tab: {m}: {e}");
                return;
            }
        }
        self.inner.st().clip.reader = Some(session);
        self.inner.tabs_seq.send_modify(|v| *v += 1);
    }

    async fn in_reader(&self, session: &str, expression: &str) -> Result<Value> {
        let r = self.inner.conn.call("Runtime.evaluate", json!({"expression": format!("{READER_JS};{expression}"), "returnByValue": true}), Some(session)).await?;
        Ok(r["result"]["value"].clone())
    }

    async fn command_in(&self, session: &str, name: &str) -> Result<()> {
        for (m, p) in command(name) {
            self.inner.conn.call(m, p, Some(session)).await?;
        }
        Ok(())
    }

    /// Puts a text on the browser's own clipboard; `None` empties it.
    async fn put(&self, text: Option<&str>) -> Result<()> {
        let s = self.reader().await?;
        self.in_reader(&s, &format!("partnerit.put({})", json!(text.unwrap_or_default()))).await?;
        self.command_in(&s, "copy").await
    }

    // ---- the person's paste

    /// Whether the event waits behind a paste, or is one: it is then sent, in order, by a task.
    pub(crate) fn waits_for_paste(&self, st: &mut State, tab: &str, e: &UserInput) -> bool {
        if let Some(w) = st.clip.waiting.get_mut(tab) {
            if w.len() < MAX_WAITING {
                w.push_back(e.clone());
            }
            return true;
        }
        let UserInput::Paste { text } = e else { return false };
        st.clip.waiting.insert(tab.to_owned(), VecDeque::new());
        let (ws, tab, mut text) = (self.clone(), tab.to_owned(), text.clone());
        tokio::spawn(async move {
            loop {
                ws.paste(&tab, &text).await;
                let mut st = ws.inner.st();
                let next = loop {
                    match st.clip.waiting.get_mut(&tab).and_then(VecDeque::pop_front) {
                        Some(UserInput::Paste { text }) => break Some(text),
                        Some(e) if st.person.in_control() => ws.send_input(&mut st, &tab, &e),
                        Some(_) => {}
                        None => break None,
                    }
                };
                match next {
                    Some(t) => text = t,
                    None => {
                        st.clip.waiting.remove(&tab);
                        return;
                    }
                }
            }
        });
        true
    }

    /// Waits until the pastes of a tab, and what waited behind them, were sent.
    pub(crate) async fn pasted(&self, tab: &str) {
        while self.inner.st().clip.waiting.contains_key(tab) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn paste(&self, tab: &str, text: &str) {
        self.answered().await;
        // A tab that went, or control that was given back, gets nothing.
        let sendable = || self.inner.st().person.in_control() && self.tab_session(tab).is_ok();
        if !sendable() {
            return;
        }
        let done = if self.shares_clipboard() { self.paste_shared(tab, text).await } else { self.paste_own(tab, text).await };
        if !done && sendable() {
            // As before there was a paste: the text without a paste event.
            self.send_paste(tab, vec![("Input.insertText", json!({"text": text}))]);
        }
        self.answered().await;
    }

    /// Whether the page got the paste from the core's own browser's clipboard, which holds the text only meanwhile.
    async fn paste_own(&self, tab: &str, text: &str) -> bool {
        let _one = self.inner.clip_lock.lock().await;
        if let Err(e) = self.put(Some(text)).await {
            tracing::warn!("the clipboard's tab did not take the text: {e}");
            return false;
        }
        self.send_paste(tab, command("paste").into());
        self.answered().await;
        if let Err(e) = self.put(None).await {
            tracing::warn!("the browser's clipboard was not emptied after a paste: {e}");
        }
        true
    }

    /// The same in a browser with the computer's clipboard. What that browser holds may be an older text (on Wayland it does
    /// not see a change without the focus), and a listener the page added before ours reads whatever a paste carries. So
    /// the browser is never asked with a paste: it is made to copy the person's text first, by a copy command our listener
    /// answers, and pastes only after that. The computer's clipboard then holds the same text, as plain text only.
    async fn paste_shared(&self, tab: &str, text: &str) -> bool {
        self.listen_in(tab).await;
        let quoted = json!(text);
        self.in_worlds(Some(tab), &format!("partneritClip.put({quoted})")).await;
        self.send_paste(tab, command("copy").into());
        self.answered().await;
        // Not answered: a password field, which does not copy, a page that stops the event, or a window that lets us have no
        // world. The text goes in as typed.
        let mut done = self.in_worlds(Some(tab), "partneritClip.seen()").await.iter().any(|v| v == "put");
        if done {
            self.in_worlds(Some(tab), &format!("partneritClip.put(null);partneritClip.want({quoted})")).await;
            self.send_paste(tab, command("paste").into());
            self.answered().await;
            // Something else came onto the clipboard meanwhile: the paste was stopped.
            done = !self.in_worlds(Some(tab), "partneritClip.seen()").await.iter().any(|v| v == "other");
        }
        self.in_worlds(Some(tab), "partneritClip.done()").await;
        done
    }

    fn send_paste(&self, tab: &str, calls: Vec<(&'static str, Value)>) {
        self.send_calls(&mut self.inner.st(), tab, calls, true, (false, false));
    }

    /// The page has handled the person's input, or it takes too long to wait for it.
    async fn answered(&self) {
        let mut rx = self.inner.conn.unanswered_input();
        let _ = tokio::time::timeout(STEP, rx.wait_for(|i| i.is_empty())).await;
    }

    // ---- the browser on the operator's computer

    /// Our listeners in every frame of a tab.
    async fn listen_in(&self, tab: &str) {
        for s in self.tab_sessions(tab).unwrap_or_default() {
            let Ok(tree) = self.inner.conn.call("Page.getFrameTree", json!({}), Some(&s)).await else { continue };
            let mut open = vec![&tree["frameTree"]];
            while let Some(f) = open.pop() {
                open.extend(f["childFrames"].as_array().into_iter().flatten());
                if let Some(id) = f["frame"]["id"].as_str() {
                    self.listen_in_frame(&s, id).await;
                }
            }
        }
    }

    async fn listen_in_frame(&self, session: &str, frame: &str) {
        let r = async {
            // `None`: a window that does not let us have a world of our own.
            let Some(world) = self.world(session, frame).await? else { return Ok(()) };
            let c = &self.inner.conn;
            let new = c.call("Runtime.evaluate", json!({"expression": format!("{PAGE_JS}({})", json!(REPORT)), "contextId": world, "returnByValue": true}), Some(session)).await?;
            self.inner.st().clip.worlds.insert((session.to_owned(), frame.to_owned()), world);
            if new["result"]["value"] == true {
                self.in_main_world(session, world, MAIN_JS, json!(REPORT)).await?;
            }
            Ok::<_, WebError>(())
        };
        if let Err(e) = r.await {
            tracing::debug!("a frame's copies are not followed: {e}");
        }
    }

    /// An expression in our worlds, of one tab or of all; the answers that came.
    async fn in_worlds(&self, tab: Option<&str>, expression: &str) -> Vec<Value> {
        self.in_tabs(tab, expression).await.into_iter().map(|(_, v)| v).collect()
    }

    /// [`WebSession::in_worlds`], each answer with its tab.
    async fn in_tabs(&self, tab: Option<&str>, expression: &str) -> Vec<(String, Value)> {
        let worlds: Vec<(String, String, i64)> = {
            let st = self.inner.st();
            let tab_of = |s: &String| st.sessions.get(s).map(|x| x.tab.clone()).filter(|x| tab.is_none_or(|t| x == t));
            st.clip.worlds.iter().filter_map(|((s, _), w)| Some((tab_of(s)?, s.clone(), *w))).collect()
        };
        let calls = worlds.iter().map(|(_, s, w)| {
            let p = json!({"expression": expression, "contextId": w, "returnByValue": true});
            self.inner.conn.call_timeout("Runtime.evaluate", p, Some(s), STEP)
        });
        // A world whose document is gone answers with an error.
        let answers = crate::typed::all(calls).await;
        worlds.into_iter().zip(answers).filter_map(|((t, _, _), r)| r.ok().filter(|r| r.get("exceptionDetails").is_none()).map(|r| (t, r["result"]["value"].clone()))).collect()
    }

    /// A frame has a new document, or was just attached.
    pub(crate) fn frame_opened(&self, session: &str, frame: &str) {
        if !self.shares_clipboard() {
            return;
        }
        let closed = {
            let st = self.inner.st();
            let closed = st.clip.closed.map(|(until, _)| until.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
            if closed.is_none() && !st.person.in_control() {
                return;
            }
            closed
        };
        let (ws, session, frame) = (self.clone(), session.to_owned(), frame.to_owned());
        tokio::spawn(async move {
            ws.listen_in_frame(&session, &frame).await;
            if let Some(left) = closed {
                ws.in_worlds(None, &format!("partneritClip.close({})", left.as_millis())).await;
            }
        });
    }

    /// Before an agent's input to a browser with the computer's clipboard: for [`GUARD`] its pages neither copy nor paste,
    /// so the agent does not change what the person has on the clipboard and does not read it. The person's own use of the
    /// browser's window is held up as long. `method` and `params` are the input's.
    pub(crate) async fn close_clipboard(&self, tab: &str, method: &str, params: &Value) {
        if !self.shares_clipboard() || !(method == "Input.dispatchKeyEvent" || method == "Input.dispatchMouseEvent" && params["type"] != "mouseWheel") {
            return;
        }
        let now = Instant::now();
        let first = {
            let mut st = self.inner.st();
            if st.clip.closed.is_some_and(|(_, set)| set.elapsed() < GUARD_AGAIN) {
                return;
            }
            st.clip.closed.replace((now + GUARD, now)).is_none()
        };
        let set = async {
            // `navigator.clipboard` has no event to refuse.
            if let Err(e) = self.inner.conn.call("Browser.setPermission", json!({"permission": {"name": "clipboard-write"}, "setting": "denied"}), None).await {
                tracing::warn!("the pages' clipboard is not closed to an agent's click: {e}");
            }
            self.listen_in(tab).await;
            self.in_worlds(None, &format!("partneritClip.close({})", GUARD.as_millis())).await;
        };
        let _ = tokio::time::timeout(STEP, set).await;
        if !first {
            return;
        }
        let ws = self.clone();
        tokio::spawn(async move {
            loop {
                let left = {
                    let mut st = ws.inner.st();
                    let left = st.clip.closed.map(|(until, _)| until.saturating_duration_since(Instant::now())).unwrap_or_default();
                    if left.is_zero() {
                        st.clip.closed = None;
                    }
                    left
                };
                if left.is_zero() {
                    // Not the setting `prompt`: that is an answer too, and `writeText` in a click then fails (measured).
                    ws.inner.conn.post("Browser.resetPermissions", json!({}), None);
                    return;
                }
                tokio::time::sleep(left).await;
            }
        });
    }
}
