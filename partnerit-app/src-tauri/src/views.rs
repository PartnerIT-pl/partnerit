//! The desktop views of the core on the page: RDP, VNC, web and display sessions. Each view is a frame stream of the
//! link (`view.open {session, kind}`, `partnerit-app/crates/link/PROTOCOL.md`, section 5.4), and the page keeps the
//! commands and the channel it draws from:
//!
//! - `<kind>_view_open {name, onFrame}` opens the view and answers with the core's result (`view`, `width`, `height`,
//!   `control`). The core's messages go to `onFrame` unchanged: its control messages (`size`, `pointer`, `closed`) as
//!   JSON, its binary messages (the 16-byte header, then a picture, a copy or cached blocks; `crates/picture`) as bytes.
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
//! When the link breaks the page keeps the view's last picture; once the window has linked the same core again, the
//! view is opened again in place on the same channel (the page keeps the view number it has): its `size` and a whole
//! picture come first. When the window gives the core up, or the session is no longer there, the page gets a `closed`
//! message (`code` `core_link_lost`, or the code of the refusal).

use crate::core_link::{CoreLink, LinkMark, PageError};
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
}

struct Open {
    session: String,
    tx: mpsc::UnboundedSender<ToView>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl Drop for Open {
    fn drop(&mut self) {
        // The task owns the link's end of the view: ending it drops that end, which sends CLOSE.
        self.task.abort();
    }
}

/// The views the page has open, by their kind and the core's view number.
#[derive(Default)]
pub struct Views {
    open: Mutex<BTreeMap<(Kind, u64), Open>>,
}

impl Views {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(Kind, u64), Open>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn open(&self, link: &Arc<CoreLink>, kind: Kind, name: String, ch: Channel<InvokeResponseBody>) -> Result<Box<serde_json::value::RawValue>, PageError> {
        let (mark, result, view) = link.view(&name, kind.name()).await?;
        let number = serde_json::from_str::<Value>(result.get()).ok().and_then(|r| r.get("view").and_then(Value::as_u64)).ok_or_else(|| PageError::new("parse_error"))?;
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tauri::async_runtime::spawn(follow(link.clone(), kind, name.clone(), mark, view, ch, rx));
        self.lock().insert((kind, number), Open { session: name, tx, task });
        Ok(result)
    }

    fn ack(&self, kind: Kind, view: u64, count: u32) {
        if let Some(o) = self.lock().get(&(kind, view)) {
            let _ = o.tx.send(ToView::Ack(count));
        }
    }

    fn close(&self, kind: Kind, view: u64) {
        let gone = self.lock().remove(&(kind, view));
        drop(gone);
    }

    fn input(&self, kind: Kind, name: &str, events: &Value) -> Result<usize, PageError> {
        let by = self.lock();
        // The most recent view of the session (the highest number) when the page has more than one open.
        let open = by.iter().rev().find(|((k, _), o)| *k == kind && o.session == name && !o.tx.is_closed()).map(|(_, o)| o);
        let Some(open) = open else {
            return Err(PageError { code: "session_failed".into(), data: json!({ "kind": "view_not_open", "name": name }) });
        };
        open.tx.send(ToView::Input(events.to_string())).map_err(|_| PageError::new("core_not_linked"))?;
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
                Some(ViewItem::Message(ViewMessage::Text(t))) => {
                    if ch.send(InvokeResponseBody::Json(t)).is_err() {
                        break;
                    }
                }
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
                None => break,
            },
        }
    }
    // The page left: the view is left, the session stays in the core.
    view.close();
    Ended::Done
}

// The page's commands, by kind.

macro_rules! view_commands {
    ($kind:expr, $open:ident, $ack:ident, $close:ident, $input:ident) => {
        #[tauri::command]
        pub async fn $open(link: State<'_, Arc<CoreLink>>, views: State<'_, Arc<Views>>, name: String, on_frame: Channel<InvokeResponseBody>) -> Result<Box<serde_json::value::RawValue>, PageError> {
            views.open(link.inner(), $kind, name, on_frame).await
        }

        #[tauri::command]
        pub fn $ack(views: State<'_, Arc<Views>>, view: u64, count: u32) {
            views.ack($kind, view, count)
        }

        #[tauri::command]
        pub fn $close(views: State<'_, Arc<Views>>, view: u64) {
            views.close($kind, view)
        }

        #[tauri::command]
        pub fn $input(views: State<'_, Arc<Views>>, name: String, events: Value) -> Result<usize, PageError> {
            views.input($kind, &name, &events)
        }
    };
}

view_commands!(Kind::Rdp, rdp_view_open, rdp_view_ack, rdp_view_close, rdp_view_input);
view_commands!(Kind::Vnc, vnc_view_open, vnc_view_ack, vnc_view_close, vnc_view_input);
view_commands!(Kind::Web, web_view_open, web_view_ack, web_view_close, web_view_input);
view_commands!(Kind::Display, display_view_open, display_view_ack, display_view_close, display_view_input);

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

    #[test]
    fn input_without_an_open_view_is_refused() {
        let views = Views::default();
        let e = views.input(Kind::Rdp, "r1", &json!([{ "type": "key", "code": "F7", "down": true }])).unwrap_err();
        assert_eq!((e.code.as_str(), e.data["kind"].as_str()), ("session_failed", Some("view_not_open")));
    }

    #[test]
    fn input_goes_to_the_latest_open_view_of_its_session_and_kind() {
        let views = Views::default();
        let mut receivers = Vec::new();
        for (kind, number, session) in [(Kind::Rdp, 1, "r1"), (Kind::Rdp, 4, "r1"), (Kind::Vnc, 7, "r1"), (Kind::Rdp, 9, "r2")] {
            let (tx, rx) = mpsc::unbounded_channel();
            let task = tauri::async_runtime::spawn(async {});
            views.lock().insert((kind, number), Open { session: session.into(), tx, task });
            receivers.push(((kind, number), rx));
        }
        assert_eq!(views.input(Kind::Rdp, "r1", &json!([{ "type": "key" }])).unwrap(), 0);
        for ((kind, number), mut rx) in receivers {
            let got = rx.try_recv().ok().map(|m| match m {
                ToView::Input(j) => j,
                ToView::Ack(_) => String::new(),
            });
            assert_eq!(got.is_some(), (kind, number) == (Kind::Rdp, 4), "{kind:?} {number}");
        }
        views.close(Kind::Rdp, 4);
        assert!(views.lock().get(&(Kind::Rdp, 4)).is_none());
    }
}
