//! The desktop views of the core on the page: RDP, VNC, web and display sessions. Each view is a frame stream of the
//! link (`view.open {session, kind}`, `partnerit-app/crates/link/PROTOCOL.md`, section 5.4), and the page keeps the
//! commands and the channel it draws from:
//!
//! - `<kind>_view_open {name, onFrame}` opens the view and answers with the core's result (`view`, `width`, `height`,
//!   `control`). The core's messages go to `onFrame`: its control messages (`size`, `pointer`, `closed`) as JSON the
//!   window has read and written again ([`page_json`]; a text that is not JSON ends the view, `closed` with the code
//!   `view_message_invalid`), its binary messages (the 16-byte header, then a picture, a copy or cached blocks; `crates/picture`) as bytes.
//! - `<kind>_view_ack {view, count}`: the page has drawn `count` binary messages; the window returns them to the core
//!   as ACK, never more than it has passed to the page and not yet seen acknowledged. The core keeps at most three
//!   binary messages unacknowledged on the stream and lets a whole picture replace the ones still waiting, so a slow page
//!   gets the latest picture, not a backlog.
//! - `<kind>_view_input {name, events}`: the page's input events go to the core as one TEXT message on the stream of
//!   the session's view, and the command answers `0`. The core applies them only while the user has control and drops
//!   them otherwise; a refusal is not reported back, since the stream has no answer for an input message. The one
//!   exception is `[{"type":"refresh"}]`, the page's request for a key picture after lost messages, which the core
//!   takes whoever has control. With no view of the session open in this window the command is refused
//!   (`session_failed`, kind `view_not_open`).
//! - `<kind>_view_close {view}` leaves the view (CLOSE on the stream); the session goes on in the core.
//!
//! `<kind>` is `rdp`, `vnc`, `web` or `display` (a display session of the core, `display-person` or
//! `display-<conversation>`).
//!
//! Session names and view numbers are a core's own: every command names the core of its view (`coreId`, else the
//! active core, `links.rs`), and the window keeps the views by core, kind and number.
//!
//! A tab can be in a window of its own (`tab_windows.rs`): only the window that owns the tab of an RDP, VNC or web session
//! opens a view of it and types into it. The hand-over ends the old window's view ([`Views::leave`]) and first releases the
//! keys and buttons the session has as pressed through it, since no window would see them go up; the core takes that
//! input under the same rule as any other. Who has control of the session is the core's and does not change.
//!
//! When the link breaks the page keeps the view's last picture; once the window has linked the same core again, the
//! view is opened again in place on the same channel (the page keeps the view number it has): its `size` and a whole
//! picture come first. When the window gives the core up, or the session is no longer there, the page gets a `closed`
//! message (`code` `core_link_lost`, or the code of the refusal).

use crate::log_file::{self, window_log};
use crate::core_link::{CoreLink, LinkMark, PageError};
use crate::links::Links;
use crate::tab_windows::TabWindows;
use partnerit_link::{CloseReason, ViewItem, ViewMessage, WindowView};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;
use tokio::sync::mpsc;

/// The kinds of `view.open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Rdp,
    Vnc,
    Web,
    Display,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Rdp => "rdp",
            Kind::Vnc => "vnc",
            Kind::Web => "web",
            Kind::Display => "display",
        }
    }
}

/// What the page sends to an open view.
enum ToView {
    /// The page has drawn this many binary messages.
    Ack(u32),
    /// Input events, as the JSON the page wrote.
    Input(String),
    /// The tab went to another window: the view ends after what was sent before.
    Leave,
}

struct Open {
    session: String,
    tx: mpsc::UnboundedSender<ToView>,
    /// None once the view was told to end by itself ([`ToView::Leave`]).
    task: Option<tauri::async_runtime::JoinHandle<()>>,
    /// The keys and buttons that are down in the session, each with the event that releases it.
    down: BTreeMap<String, Value>,
}

impl Drop for Open {
    fn drop(&mut self) {
        // The task owns the link's end of the view: ending it drops that end, which sends CLOSE.
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Notes which keys and buttons the events leave down: an event with `down` true holds its `code` or `button`.
fn note_down(down: &mut BTreeMap<String, Value>, events: &Value) {
    let events = events.as_array().map(Vec::as_slice).unwrap_or(std::slice::from_ref(events));
    for e in events {
        let Some(held) = e.get("down").and_then(Value::as_bool) else { continue };
        let Some(what) = e.get("code").or_else(|| e.get("button")).and_then(Value::as_str) else { continue };
        if held {
            let mut up = e.clone();
            up["down"] = Value::Bool(false);
            down.insert(what.to_string(), up);
        } else {
            down.remove(what);
        }
    }
}

/// A view of the page: its core, its kind and the core's view number.
type Key = (String, Kind, u64);

/// The views the page has open, by their core, kind and the core's view number.
#[derive(Default)]
pub struct Views {
    open: Mutex<BTreeMap<Key, Open>>,
}

impl Views {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Open>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn open(&self, tabs: &TabWindows, label: &str, link: &Arc<CoreLink>, kind: Kind, name: String, ch: Channel<InvokeResponseBody>) -> Result<Box<serde_json::value::RawValue>, PageError> {
        tabs.view_allowed(label, link.core_id(), kind, &name)?;
        let (mark, result, view) = link.view(&name, kind.name()).await?;
        let number = serde_json::from_str::<Value>(result.get()).ok().and_then(|r| r.get("view").and_then(Value::as_u64)).ok_or_else(|| PageError::new("parse_error"))?;
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tauri::async_runtime::spawn(follow(link.clone(), kind, name.clone(), mark, view, ch, rx));
        let open = Open { session: name.clone(), tx, task: Some(task), down: BTreeMap::new() };
        // The tab may have changed windows while the core opened the view: the check and the insert are one step.
        tabs.while_view_allowed(label, link.core_id(), kind, &name, || self.lock().insert((link.core_id().to_string(), kind, number), open))?;
        Ok(result)
    }

    /// Ends every view of a session whose tab went to another window (see the module).
    pub fn leave(&self, core: &str, kind: Kind, session: &str) {
        let mut by = self.lock();
        let keys: Vec<Key> = by.iter().filter(|((c, k, _), o)| c == core && *k == kind && o.session == session).map(|(key, _)| key.clone()).collect();
        for key in keys {
            let Some(mut open) = by.remove(&key) else { continue };
            let ups: Vec<Value> = std::mem::take(&mut open.down).into_values().collect();
            if !ups.is_empty() {
                let _ = open.tx.send(ToView::Input(Value::Array(ups).to_string()));
            }
            if open.tx.send(ToView::Leave).is_ok() {
                // It ends by itself, after the releases.
                open.task = None;
            }
        }
    }

    fn ack(&self, core: &str, kind: Kind, view: u64, count: u32) {
        if let Some(o) = self.lock().get(&(core.to_string(), kind, view)) {
            let _ = o.tx.send(ToView::Ack(count));
        }
    }

    fn close(&self, core: &str, kind: Kind, view: u64) {
        let gone = self.lock().remove(&(core.to_string(), kind, view));
        drop(gone);
    }

    fn input(&self, core: &str, kind: Kind, name: &str, events: &Value) -> Result<usize, PageError> {
        let mut by = self.lock();
        // The most recent view of the session (the highest number) when the page has more than one open.
        let open = by.iter_mut().rev().find(|((c, k, _), o)| c == core && *k == kind && o.session == name && !o.tx.is_closed()).map(|(_, o)| o);
        let Some(open) = open else {
            return Err(PageError { code: "session_failed".into(), data: json!({ "kind": "view_not_open", "name": name }) });
        };
        open.tx.send(ToView::Input(events.to_string())).map_err(|_| PageError::new("core_not_linked"))?;
        note_down(&mut open.down, events);
        Ok(0)
    }
}

/// How many acknowledgements may go to the core: never more than the binary messages passed to the page and not yet
/// acknowledged, whatever the page sends.
fn acknowledged(unacknowledged: &mut u32, count: u32) -> u32 {
    let n = count.min(*unacknowledged);
    *unacknowledged -= n;
    n
}

/// How one view's stream ended.
#[derive(Debug, PartialEq)]
enum Ended {
    /// The page left, or the core ended the view.
    Done,
    /// The link broke: the session goes on in the core.
    Lost,
}

/// A control message of a core as the page may get it: read as JSON and written again; `None` when it is not JSON. The
/// window does not trust a core's text further than that: Tauri puts a channel's JSON into a script it runs in the page
/// (`tauri::ipc::Channel`), so only text this process wrote itself may go there.
fn page_json(text: &str) -> Option<String> {
    serde_json::from_str::<Value>(text).ok().map(|v| v.to_string())
}

/// The `closed` message of a view that ended because its core sent a control message that is not JSON.
fn invalid_message() -> String {
    json!({ "type": "closed", "code": "view_message_invalid", "reason": "the core sent a message of the view that is not valid JSON" }).to_string()
}

/// What became of a control message.
#[derive(Debug, PartialEq)]
enum Passed {
    ToPage,
    /// The page is not there any more.
    PageGone,
    /// It was not JSON: the page got the `closed` message instead, and the view must end.
    Invalid,
}

fn pass_text(text: &str, ch: &Channel<InvokeResponseBody>) -> Passed {
    match page_json(text) {
        Some(json) => match ch.send(InvokeResponseBody::Json(json)) {
            Ok(()) => Passed::ToPage,
            Err(_) => Passed::PageGone,
        },
        None => {
            let _ = ch.send(InvokeResponseBody::Json(invalid_message()));
            Passed::Invalid
        }
    }
}

/// The `closed` message of a view the window could not open again.
fn closed_message(code: &str) -> String {
    json!({ "type": "closed", "code": code, "reason": "the view could not be opened again after the link to the core broke" }).to_string()
}

/// Passes the view of session `name` to the page across the links of the same core: when a link breaks, the view is
/// opened again on the next one.
async fn follow(link: Arc<CoreLink>, kind: Kind, name: String, mut mark: LinkMark, mut view: WindowView, ch: Channel<InvokeResponseBody>, mut from_page: mpsc::UnboundedReceiver<ToView>) {
    while pass(view, &ch, &mut from_page).await == Ended::Lost {
        let reopened = match link.relinked(mark).await {
            Some(_) => link.view(&name, kind.name()).await,
            None => Err(PageError::new("core_link_lost")),
        };
        match reopened {
            Ok((m, _, v)) => {
                mark = m;
                view = v;
            }
            Err(e) => {
                let _ = ch.send(InvokeResponseBody::Json(closed_message(&e.code)));
                return;
            }
        }
    }
}

/// Passes one view to the page, and the page's acknowledgements and input to the core, until either side ends it.
async fn pass(mut view: WindowView, ch: &Channel<InvokeResponseBody>, from_page: &mut mpsc::UnboundedReceiver<ToView>) -> Ended {
    // A view opened again starts with nothing in flight: acknowledgements of the pictures of the broken link are dropped.
    let mut unacknowledged = 0u32;
    loop {
        tokio::select! {
            item = view.recv() => match item {
                Some(ViewItem::Message(ViewMessage::Text(t))) => match pass_text(&t, ch) {
                    Passed::ToPage => {}
                    Passed::PageGone => break,
                    Passed::Invalid => {
                        window_log!("a desktop view was closed: its core sent a message that is not valid JSON");
                        break;
                    }
                },
                Some(ViewItem::Message(ViewMessage::Binary(b))) => {
                    unacknowledged += 1;
                    if ch.send(InvokeResponseBody::Raw(b)).is_err() {
                        break;
                    }
                }
                // The core ended the view; its `closed` message, when the session ended, came before.
                Some(ViewItem::Closed(CloseReason::Closed(_))) => return Ended::Done,
                // The link ended: the session goes on in the core, and the page keeps the last picture.
                Some(ViewItem::Closed(CloseReason::Lost)) | None => return Ended::Lost,
            },
            msg = from_page.recv() => match msg {
                Some(ToView::Ack(count)) => view.ack(acknowledged(&mut unacknowledged, count)),
                // Input while the link is down is dropped with it.
                Some(ToView::Input(json)) => {
                    if view.input(&json).is_err() {
                        return Ended::Lost;
                    }
                }
                Some(ToView::Leave) | None => break,
            },
        }
    }
    // The page left, or the core's message was refused: the view is left, the session stays in the core.
    view.close();
    Ended::Done
}

// The page's commands, by kind.

macro_rules! view_commands {
    ($kind:expr, $open:ident, $ack:ident, $close:ident, $input:ident) => {
        #[tauri::command]
        pub async fn $open(webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, links: State<'_, Arc<Links>>, views: State<'_, Arc<Views>>, name: String, core_id: Option<String>, on_frame: Channel<InvokeResponseBody>) -> Result<Box<serde_json::value::RawValue>, PageError> {
            let link = links.route(core_id.as_deref())?;
            views.open(&tabs, webview.label(), &link, $kind, name, on_frame).await
        }

        #[tauri::command]
        pub fn $ack(links: State<'_, Arc<Links>>, views: State<'_, Arc<Views>>, view: u64, core_id: Option<String>, count: u32) {
            if let Some(core) = links.core_or_active(core_id.as_deref()) {
                views.ack(&core, $kind, view, count)
            }
        }

        #[tauri::command]
        pub fn $close(links: State<'_, Arc<Links>>, views: State<'_, Arc<Views>>, view: u64, core_id: Option<String>) {
            if let Some(core) = links.core_or_active(core_id.as_deref()) {
                views.close(&core, $kind, view)
            }
        }

        #[tauri::command]
        pub fn $input(webview: tauri::Webview, tabs: State<'_, Arc<TabWindows>>, links: State<'_, Arc<Links>>, views: State<'_, Arc<Views>>, name: String, core_id: Option<String>, events: Value) -> Result<usize, PageError> {
            let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| PageError::new("core_not_linked"))?;
            tabs.view_allowed(webview.label(), &core, $kind, &name)?;
            views.input(&core, $kind, &name, &events)
        }
    };
}

view_commands!(Kind::Rdp, rdp_view_open, rdp_view_ack, rdp_view_close, rdp_view_input);
view_commands!(Kind::Vnc, vnc_view_open, vnc_view_ack, vnc_view_close, vnc_view_input);
view_commands!(Kind::Web, web_view_open, web_view_ack, web_view_close, web_view_input);
view_commands!(Kind::Display, display_view_open, display_view_ack, display_view_close, display_view_input);

// ---- the view log (job-7328)

/// The kinds of view the page notes: the four of the core and the window's own RDP view of a core's installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShownKind {
    Rdp,
    Vnc,
    Web,
    Display,
    Install,
}

/// `opened`: a new view's first picture; `shown`: a view shown again after a hide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShownEvent {
    Opened,
    Shown,
}

/// The transport of the view's core, as the window's list of cores has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShownCore {
    Local,
    Wss,
    Ssh,
    Rdp,
    Unknown,
}

/// What the page reports about one open or show of a view, once its key picture is drawn (or after 30 s): only kinds,
/// numbers and flags, so no text of the page, of the session or of the user can reach the log.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ViewShown {
    pub event: ShownEvent,
    pub kind: ShownKind,
    pub core: ShownCore,
    /// How long the view was hidden, in milliseconds (0 for an open).
    pub hidden_ms: u64,
    /// From the open or the show to the first message drawn and to the key picture drawn, in milliseconds; -1: none.
    pub first_ms: i64,
    pub key_ms: i64,
    /// Bytes drawn from the open or the show up to and with the key picture's first message.
    pub key_bytes: u64,
    pub width: u32,
    pub height: u32,
    /// Messages waiting in the page when the view was shown, and drawn since.
    pub queued: u32,
    pub drawn: u32,
    /// A key picture was asked for at the show, and one arrived since.
    pub key_asked: bool,
    pub key_arrived: bool,
    /// Nine sampled pixels of the canvas are of one colour (a lost picture, or a plain page or desktop).
    pub uniform: bool,
    /// The canvas's 2D context was lost (and restored) this many times since the view opened.
    pub context_lost: u32,
}

/// The view log's size at which it is moved to `views.log.1` (the one older copy kept).
const VIEW_LOG_MAX: u64 = 512 * 1024;

fn view_shown_line(at: std::time::Duration, n: &ViewShown) -> String {
    format!(
        "{} view {} kind={} core={} hidden_ms={} first_ms={} key_ms={} key_bytes={} canvas={}x{} queued={} drawn={} key_asked={} key_arrived={} uniform={} context_lost={}\n",
        log_file::utc(at),
        format!("{:?}", n.event).to_lowercase(),
        format!("{:?}", n.kind).to_lowercase(),
        format!("{:?}", n.core).to_lowercase(),
        n.hidden_ms,
        n.first_ms,
        n.key_ms,
        n.key_bytes,
        n.width,
        n.height,
        n.queued,
        n.drawn,
        n.key_asked,
        n.key_arrived,
        n.uniform,
        n.context_lost
    )
}

/// Appends `line` to `views.log` in `dir`, moving a full log to `views.log.1` first.
fn append_view_log(dir: &std::path::Path, line: &str) -> std::io::Result<()> {
    log_file::append(dir, "views.log", VIEW_LOG_MAX, line)
}

/// The page notes one show of a view in the window's view log: `views.log` in the window's log directory (on Linux
/// `~/.local/share/pl.partnerit.app/logs`), or in the self-test's directory during a self-test. A diagnostic for the
/// picture of a tab shown again (job-7328); a failure to write is ignored.
#[tauri::command]
pub fn view_shown_note(app: tauri::AppHandle, note: ViewShown) {
    let Some(dir) = log_file::dir(&app) else { return };
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let _ = append_view_log(&dir, &view_shown_line(at, &note));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_cannot_acknowledge_more_than_it_was_given() {
        let mut waiting = 3;
        assert_eq!(acknowledged(&mut waiting, 2), 2);
        assert_eq!(acknowledged(&mut waiting, 5), 1, "only what is still unacknowledged");
        assert_eq!(acknowledged(&mut waiting, 1), 0);
        assert_eq!(waiting, 0);
    }

    /// Only JSON the window wrote itself reaches the page; any other text ends the view with a reason.
    #[test]
    fn a_core_s_control_message_reaches_the_page_as_json_or_ends_the_view() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = sent.clone();
        let ch: Channel<InvokeResponseBody> = Channel::new(move |b| {
            match b {
                InvokeResponseBody::Json(j) => log.lock().unwrap().push(j),
                InvokeResponseBody::Raw(_) => panic!("no binary message was sent"),
            }
            Ok(())
        });
        assert_eq!(pass_text(" {\"type\": \"size\",\n \"width\": 800, \"title\": \"a\\u0022b\"} ", &ch), Passed::ToPage);
        let got = sent.lock().unwrap().pop().unwrap();
        assert!(!got.contains(['\n', ' ']), "written again: {got}");
        assert_eq!(serde_json::from_str::<Value>(&got).unwrap(), json!({ "type": "size", "width": 800, "title": "a\"b" }));
        for text in ["", "size", "{type: 1}", "{\"type\":\"size\"} x", "0}),f(),({a:0", "{\"a\":1},{\"b\":2}", "// {}", "undefined"] {
            assert_eq!(pass_text(text, &ch), Passed::Invalid, "{text}");
            let got: Value = serde_json::from_str(&sent.lock().unwrap().pop().unwrap()).expect("the page gets JSON");
            assert_eq!((got["type"].as_str(), got["code"].as_str()), (Some("closed"), Some("view_message_invalid")), "{text}");
            assert!(sent.lock().unwrap().is_empty(), "nothing else for {text}");
        }
        let gone: Channel<InvokeResponseBody> = Channel::new(|_| Err(tauri::Error::WindowNotFound));
        assert_eq!(pass_text("{}", &gone), Passed::PageGone);
    }

    #[test]
    fn a_show_is_one_line_of_kinds_numbers_and_flags() {
        let n: ViewShown = serde_json::from_value(json!({"event": "shown", "kind": "rdp", "core": "ssh", "hidden_ms": 1500, "first_ms": 40, "key_ms": 180, "key_bytes": 250000, "width": 1024, "height": 768, "queued": 0, "drawn": 2, "key_asked": true, "key_arrived": true, "uniform": false, "context_lost": 0})).unwrap();
        let line = view_shown_line(std::time::Duration::from_millis(1_766_400_000_123), &n);
        assert_eq!(line, "2025-12-22T10:40:00.123Z view shown kind=rdp core=ssh hidden_ms=1500 first_ms=40 key_ms=180 key_bytes=250000 canvas=1024x768 queued=0 drawn=2 key_asked=true key_arrived=true uniform=false context_lost=0\n");
        assert!(serde_json::from_value::<ViewShown>(json!({"event": "shown", "kind": "something else", "core": "local", "hidden_ms": 0, "first_ms": -1, "key_ms": -1, "key_bytes": 0, "width": 0, "height": 0, "queued": 0, "drawn": 0, "key_asked": false, "key_arrived": false, "uniform": true, "context_lost": 0})).is_err(), "only the known kinds");
    }

    #[test]
    fn the_view_log_keeps_one_older_copy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("views.log"), vec![b'x'; VIEW_LOG_MAX as usize]).unwrap();
        append_view_log(dir.path(), "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("views.log")).unwrap(), "new\n");
        assert_eq!(std::fs::metadata(dir.path().join("views.log.1")).unwrap().len(), VIEW_LOG_MAX);
        append_view_log(dir.path(), "next\n").unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("views.log")).unwrap(), "new\nnext\n");
    }

    /// The tab went to another window with a key and a button down: the session gets their release, then the view ends.
    #[test]
    fn a_view_that_leaves_releases_what_is_pressed_and_only_then_ends() {
        let views = Views::default();
        let mut receivers = Vec::new();
        for (number, session) in [(1, "r1"), (2, "r2")] {
            let (tx, rx) = mpsc::unbounded_channel();
            let task = tauri::async_runtime::spawn(async {});
            views.lock().insert(("local".to_string(), Kind::Rdp, number), Open { session: session.into(), tx, task: Some(task), down: BTreeMap::new() });
            receivers.push(rx);
        }
        let press = json!([{ "type": "key", "code": "ControlLeft", "down": true }, { "type": "key", "code": "KeyA", "down": true }, { "type": "key", "code": "KeyA", "down": false }, { "type": "move", "x": 1, "y": 2 }, { "type": "button", "button": "left", "down": true }]);
        views.input("local", Kind::Rdp, "r1", &press).unwrap();
        views.leave("local", Kind::Rdp, "r1");
        let mut got = Vec::new();
        while let Ok(m) = receivers[0].try_recv() {
            got.push(match m {
                ToView::Input(j) => serde_json::from_str::<Value>(&j).unwrap(),
                ToView::Leave => json!("leave"),
                ToView::Ack(_) => json!("ack"),
            });
        }
        assert_eq!(got, [press, json!([{ "type": "key", "code": "ControlLeft", "down": false }, { "type": "button", "button": "left", "down": false }]), json!("leave")]);
        assert!(receivers[1].try_recv().is_err(), "another session's view goes on");
        assert_eq!(views.input("local", Kind::Rdp, "r1", &json!([])).unwrap_err().data["kind"], "view_not_open");
        assert!(views.input("local", Kind::Rdp, "r2", &json!([])).is_ok());
    }

    #[test]
    fn input_without_an_open_view_is_refused() {
        let views = Views::default();
        let e = views.input("local", Kind::Rdp, "r1", &json!([{ "type": "key", "code": "F7", "down": true }])).unwrap_err();
        assert_eq!((e.code.as_str(), e.data["kind"].as_str()), ("session_failed", Some("view_not_open")));
    }

    #[test]
    fn input_goes_to_the_latest_open_view_of_its_session_and_kind() {
        let views = Views::default();
        let mut receivers = Vec::new();
        // The same session name and a higher view number on another core: not this core's view.
        for (core, kind, number, session) in [("local", Kind::Rdp, 1, "r1"), ("local", Kind::Rdp, 4, "r1"), ("local", Kind::Vnc, 7, "r1"), ("local", Kind::Rdp, 9, "r2"), ("wss:op@jump:7443", Kind::Rdp, 8, "r1")] {
            let (tx, rx) = mpsc::unbounded_channel();
            let task = tauri::async_runtime::spawn(async {});
            views.lock().insert((core.to_string(), kind, number), Open { session: session.into(), tx, task: Some(task), down: BTreeMap::new() });
            receivers.push(((core, kind, number), rx));
        }
        assert_eq!(views.input("local", Kind::Rdp, "r1", &json!([{ "type": "key" }])).unwrap(), 0);
        for ((core, kind, number), mut rx) in receivers {
            let got = rx.try_recv().ok().map(|m| match m {
                ToView::Input(j) => j,
                ToView::Ack(_) | ToView::Leave => String::new(),
            });
            assert_eq!(got.is_some(), (core, kind, number) == ("local", Kind::Rdp, 4), "{core} {kind:?} {number}");
        }
        views.close("local", Kind::Rdp, 4);
        assert!(views.lock().get(&("local".to_string(), Kind::Rdp, 4)).is_none());
        assert!(views.lock().get(&("wss:op@jump:7443".to_string(), Kind::Rdp, 8)).is_some(), "another core's view stays");
    }
}
