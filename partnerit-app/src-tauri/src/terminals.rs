//! A terminal of the core on the page: `terminal_subscribe` attaches it over the link (`terminal.attach`, a byte
//! stream whose first DATA is the paint) and passes its bytes to the page's channel in the form the page has always
//! read: a `{"type":"repaint"}` control message before the paint, the bytes in chunks of at most [`CHUNK`], and a
//! `{"type":"closed","reason","exit_code","signal"}` message when the program ends. The page acknowledges each chunk
//! with `terminal_ack`; at most [`WINDOW`] chunks are unacknowledged, and the window takes bytes from the link (which
//! returns them to the core as CREDIT) only as the page makes room, so a slow page slows the core's stream and the core
//! repaints after an overflow.
//!
//! Every paint carries the terminal's history (`TERMINAL_HISTORY` rows), since the page resets the terminal before it.
//! When the link breaks the page keeps the terminal's last picture; once the window has linked the same core again, the
//! terminal is attached again in place: a `repaint` message, the paint with the history, then the live bytes. When the
//! window gives the core up (another core, another instance of it, the core taken over), or the terminal is no longer
//! there, the page gets a `closed` message.
//!
//! Terminal ids are a core's own: the page names the core of a terminal (`coreId`, else the active core, `links.rs`),
//! and the window keeps one subscription per core and terminal.
//!
//! A tab can be in a window of its own (`tab_windows.rs`): only the window that owns a terminal's tab subscribes, and the
//! hand-over of the tab ends the old window's subscription ([`Subscriptions::leave`]). Subscriptions are numbered when they are
//! asked for, so one that was slow to attach never takes the place of a newer one (`subscription_replaced`).
//!
//! Every other terminal command (`terminal_open`, `terminal_input`, `terminal_resize`, `terminal_close`,
//! `terminal_list`, `core_ready`) is a command of the core (`forward.rs`).

use crate::core_link::{CoreLink, LinkMark, PageError};
use crate::links::Links;
use crate::tab_windows::TabWindows;
use partnerit_link::{ByteStream, CloseReason, StreamItem};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;
use tokio::sync::Semaphore;

/// The largest chunk the page receives.
const CHUNK: usize = 64 * 1024;
/// How many chunks the page may have unacknowledged.
const WINDOW: usize = 16;

/// The page's current subscription of each terminal, by core and terminal.
#[derive(Default)]
pub struct Subscriptions {
    by_terminal: Mutex<BTreeMap<(String, String), Sub>>,
    next: Mutex<u64>,
}

impl Subscriptions {
    fn number(&self) -> u64 {
        let mut n = self.next.lock().unwrap_or_else(|p| p.into_inner());
        *n += 1;
        *n
    }

    /// Puts a subscription in place, unless a newer one is there: `false`, and it ends.
    fn put(&self, core: &str, terminal: &str, sub: Sub) -> bool {
        let mut by = self.by_terminal.lock().unwrap_or_else(|p| p.into_inner());
        let key = (core.to_string(), terminal.to_string());
        if by.get(&key).is_some_and(|s| s.generation > sub.generation) {
            return false;
        }
        by.insert(key, sub);
        true
    }

    /// Ends the subscription of a terminal whose tab went to another window; the terminal stays in the core.
    pub fn leave(&self, core: &str, terminal: &str) {
        let gone = self.by_terminal.lock().unwrap_or_else(|p| p.into_inner()).remove(&(core.to_string(), terminal.to_string()));
        drop(gone);
    }
}

struct Sub {
    generation: u64,
    window: Arc<Semaphore>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl Drop for Sub {
    fn drop(&mut self) {
        // Replacing a subscription (a page reload) ends the old one: its stream is dropped and closed.
        self.task.abort();
    }
}

#[derive(Serialize)]
pub struct Subscribed {
    /// Acknowledgements must carry this number; those of an older subscription are ignored.
    pub subscription: u64,
}

/// Starts (or restarts, after a page reload) the stream of one terminal of a core to the page.
#[tauri::command]
pub async fn terminal_subscribe<R: tauri::Runtime>(webview: tauri::Webview<R>, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, subs: State<'_, Arc<Subscriptions>>, id: String, core_id: Option<String>, on_data: Channel<InvokeResponseBody>) -> Result<Subscribed, PageError> {
    let link = links.route(core_id.as_deref())?;
    let core = link.core_id().to_string();
    tabs.terminal_allowed(webview.label(), &core, &id)?;
    let generation = subs.number();
    let (mark, stream) = link.attach(&id).await?;
    let window = Arc::new(Semaphore::new(WINDOW));
    let task = tauri::async_runtime::spawn(follow(link, id.clone(), mark, stream, on_data, window.clone()));
    let sub = Sub { generation, window, task };
    // The tab may have changed windows while the core attached the terminal: the check and the put are one step.
    if !tabs.while_terminal_allowed(webview.label(), &core, &id, || subs.put(&core, &id, sub))? {
        return Err(PageError::new("subscription_replaced"));
    }
    Ok(Subscribed { subscription: generation })
}

/// The page has written `count` chunks into the terminal view. The subscription's number is the window's own and names
/// one core's terminal.
#[tauri::command]
pub fn terminal_ack(subs: State<'_, Arc<Subscriptions>>, id: String, subscription: u64, count: u32) {
    let by = subs.by_terminal.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(s) = by.iter().find(|((_, t), s)| *t == id && s.generation == subscription).map(|(_, s)| s) {
        // Never more credits than the window, whatever the page sends.
        let room = WINDOW.saturating_sub(s.window.available_permits());
        s.window.add_permits((count as usize).min(room));
    }
}

fn control(ch: &Channel<InvokeResponseBody>, message: Value) -> bool {
    ch.send(InvokeResponseBody::Json(message.to_string())).is_ok()
}

/// The page's form of the core's CLOSE reason of a terminal.
fn closed(reason: Option<&Value>) -> Value {
    let field = |k: &str| reason.and_then(|r| r.get(k)).cloned().unwrap_or(Value::Null);
    let text = reason.and_then(|r| r.get("reason")).and_then(Value::as_str).unwrap_or("exited");
    json!({ "type": "closed", "reason": text, "exit_code": field("exit_code"), "signal": field("signal") })
}

/// How one terminal stream ended.
#[derive(Debug, PartialEq)]
enum Ended {
    /// The page left, or the program ended (the page was told).
    Done,
    /// The link broke: the terminal goes on in the core.
    Lost,
}

/// Passes terminal `id` to the page across the links of the same core: when a link breaks, the terminal is attached
/// again on the next one.
async fn follow(link: Arc<CoreLink>, id: String, mut mark: LinkMark, mut stream: ByteStream, ch: Channel<InvokeResponseBody>, window: Arc<Semaphore>) {
    while pass(stream, &ch, &window).await == Ended::Lost {
        if link.relinked(mark).await.is_none() {
            control(&ch, closed(Some(&json!({ "reason": "core_link_lost" }))));
            return;
        }
        match link.attach(&id).await {
            Ok((m, s)) => {
                mark = m;
                stream = s;
            }
            Err(e) => {
                control(&ch, closed(Some(&json!({ "reason": e.code }))));
                return;
            }
        }
    }
}

/// Passes one terminal stream to the page until either side ends it.
async fn pass(stream: ByteStream, ch: &Channel<InvokeResponseBody>, window: &Semaphore) -> Ended {
    let ByteStream { sender, mut receiver } = stream;
    let mut first = true;
    loop {
        // Room on the page first: taking the next item returns its bytes to the core as credit.
        let Ok(permit) = window.acquire().await else { break };
        permit.forget();
        let Some(item) = receiver.recv().await else { break };
        match item {
            StreamItem::Data(bytes) => {
                if first {
                    first = false;
                    if !control(ch, json!({ "type": "repaint" })) {
                        break;
                    }
                }
                // The permit taken above covers the first chunk; a larger item takes one per further chunk.
                let mut pieces = bytes.chunks(CHUNK);
                let mut ok = pieces.next().is_none_or(|c| ch.send(InvokeResponseBody::Raw(c.to_vec())).is_ok());
                for c in pieces {
                    if !ok {
                        break;
                    }
                    let Ok(p) = window.acquire().await else { return Ended::Done };
                    p.forget();
                    ok = ch.send(InvokeResponseBody::Raw(c.to_vec())).is_ok();
                }
                if !ok {
                    break;
                }
            }
            StreamItem::Closed(CloseReason::Closed(reason)) => {
                control(ch, closed(reason.as_ref()));
                return Ended::Done;
            }
            // The link ended: the terminal goes on in the core, and the page keeps its last picture.
            StreamItem::Closed(CloseReason::Lost) => return Ended::Lost,
            _ => {
                // Nothing was sent to the page: give the room back.
                window.add_permits(1);
            }
        }
    }
    // The page left: the terminal stays in the core.
    sender.close(None);
    Ended::Done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(generation: u64) -> Sub {
        Sub { generation, window: Arc::new(Semaphore::new(0)), task: tauri::async_runtime::spawn(std::future::pending()) }
    }

    /// A page reload, or a tab that moved, asks again while the first attach is still on its way: the late one ends.
    #[test]
    fn a_subscription_that_was_slow_to_attach_does_not_replace_a_newer_one() {
        let subs = Subscriptions::default();
        let (first, second) = (subs.number(), subs.number());
        assert!(subs.put("local", "t1", sub(second)));
        assert!(!subs.put("local", "t1", sub(first)));
        assert_eq!(subs.by_terminal.lock().unwrap()[&("local".to_string(), "t1".to_string())].generation, second);
        assert!(subs.put("wss:op@jump:7443", "t1", sub(first)), "another core's terminal of that id");
        subs.leave("local", "t1");
        assert_eq!(subs.by_terminal.lock().unwrap().len(), 1, "only the named one left");
    }

    #[test]
    fn the_core_s_close_reason_becomes_the_page_s_closed_message() {
        let r = json!({ "exit_code": 3, "finished_ms": 1, "reason": "exited", "signal": null });
        assert_eq!(closed(Some(&r)), json!({ "type": "closed", "reason": "exited", "exit_code": 3, "signal": null }));
        assert_eq!(closed(None), json!({ "type": "closed", "reason": "exited", "exit_code": null, "signal": null }));
    }
}
