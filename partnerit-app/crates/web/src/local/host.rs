//! The local-browser mode on the window's link to a core (`partnerit-link`'s `PROTOCOL.md` 5.3 and 5.5).
//!
//! 1. The core asks the window's own question [`BROWSER_QUESTION`] with the payload `{session, token}`. The window
//!    never shows it to the page: [`WindowHost::on_question`] takes it.
//! 2. The window starts the session's proxy and browser ([`LocalBrowser::start`]) and opens the session's DevTools
//!    stream, `relay.open {target: "cdp", session, token, browser}` (`browser`: `chromium`, `chrome`, `edge` or
//!    `other`). It then answers the question `opened`, or the error's code (`no_browser`, `launch_failed`,
//!    `unsupported_platform`, `io_error`) when the browser could not start.
//! 3. Each connection of the browser is `relay.open {target: "web", session, token, host, port}`; the core decides it
//!    by its relay rule and answers `relay_refused` (`403` to the browser) or opens it.
//! 4. A link that comes back ([`WindowHost::link_up`]) opens the DevTools stream of every browser still running
//!    again, so the session goes on. The core closes the stream with `{"ended": true}` when the session ends; the
//!    window then ends the browser and removes its directory. A browser that exits ends the stream with
//!    `{"browser_ended": true}`.
//!
//! The token names the session's streams on the link; it is no credential (the link itself is authenticated) and is
//! never logged. The proxy's credential stays in this process.

use super::proxy::{OpenError, Opener, Upstream};
use super::{LocalBrowser, LocalOptions};
use crate::browser::BrowserKind;
use crate::framing::Framer;
use partnerit_link::{CallError, CloseReason, Question, StreamItem, WindowEnd};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

/// The window's own link question that asks it to start a session's browser.
pub const BROWSER_QUESTION: &str = "web_browser";

/// The answer when the browser runs and its stream is open.
pub const OPENED: &str = "opened";

/// The local sessions of one core's link.
pub struct WindowHost {
    opts: LocalOptions,
    link: Mutex<Option<WindowEnd>>,
    /// The running browsers, by token.
    browsers: Mutex<HashMap<String, Arc<LocalBrowser>>>,
    me: Weak<WindowHost>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn raw(v: &Value) -> Box<serde_json::value::RawValue> {
    serde_json::value::to_raw_value(v).expect("serialises")
}

fn kind_name(k: BrowserKind) -> &'static str {
    match k {
        BrowserKind::Chromium => "chromium",
        BrowserKind::Chrome => "chrome",
        BrowserKind::Edge => "edge",
        BrowserKind::Other => "other",
    }
}

impl WindowHost {
    pub fn new(opts: LocalOptions) -> Arc<WindowHost> {
        Arc::new_cyclic(|me| WindowHost { opts, link: Mutex::new(None), browsers: Mutex::new(HashMap::new()), me: me.clone() })
    }

    /// A link to the core is up (the first, or one after a break): the DevTools stream of every running browser is
    /// opened on it.
    pub fn link_up(&self, end: WindowEnd) {
        *lock(&self.link) = Some(end.clone());
        let live: Vec<Arc<LocalBrowser>> = lock(&self.browsers).values().cloned().collect();
        for b in live {
            if let Some(me) = self.me.upgrade() {
                let end = end.clone();
                tokio::spawn(async move { me.serve(end, b).await });
            }
        }
    }

    /// Takes the question when it is [`BROWSER_QUESTION`] (true); other questions are the caller's.
    pub fn on_question(&self, end: &WindowEnd, q: &Question) -> bool {
        if q.kind != BROWSER_QUESTION {
            return false;
        }
        let Some(me) = self.me.upgrade() else { return true };
        let (end, id, payload) = (end.clone(), q.id.clone(), q.payload.get().to_string());
        tokio::spawn(async move {
            let choice = me.start(&end, &payload).await;
            let _ = end.answer(&id, &choice, None);
        });
        true
    }

    /// The running browser of a session, by its name.
    pub fn browser(&self, session: &str) -> Option<Arc<LocalBrowser>> {
        lock(&self.browsers).values().find(|b| b.session() == session).cloned()
    }

    /// Ends every browser (the window closes, or the core is removed from its list).
    pub fn close_all(&self) {
        for (_, b) in lock(&self.browsers).drain() {
            b.close();
        }
    }

    async fn start(self: &Arc<Self>, end: &WindowEnd, payload: &str) -> String {
        #[derive(Deserialize)]
        struct Ask {
            session: String,
            token: String,
        }
        let Ok(ask) = serde_json::from_str::<Ask>(payload) else { return "invalid_question".into() };
        *lock(&self.link) = Some(end.clone());
        let existing = lock(&self.browsers).get(&ask.token).cloned();
        if let Some(b) = existing {
            let me = self.clone();
            let end = end.clone();
            tokio::spawn(async move { me.serve(end, b).await });
            return OPENED.into();
        }
        let b = match LocalBrowser::start(&self.opts, &ask.session, &ask.token, self.opener(&ask.session, &ask.token)).await {
            Ok(b) => b,
            Err(e) => return e.code().into(),
        };
        lock(&self.browsers).insert(ask.token.clone(), b.clone());
        // The browser exits, or the core ends the session: it goes.
        let (me, watched) = (self.me.clone(), b.clone());
        tokio::spawn(async move {
            watched.bridge().wait_ended().await;
            if let Some(me) = me.upgrade() {
                lock(&me.browsers).remove(watched.token());
            }
            watched.close();
        });
        let me = self.clone();
        let end = end.clone();
        tokio::spawn(async move { me.serve(end, b).await });
        OPENED.into()
    }

    /// The proxy's way out: a relay stream of the current link, decided by the core.
    fn opener(&self, session: &str, token: &str) -> Opener {
        let (me, session, token) = (self.me.clone(), session.to_string(), token.to_string());
        Arc::new(move |host: String, port: u16| {
            let (me, session, token) = (me.clone(), session.clone(), token.clone());
            Box::pin(async move {
                let end = me.upgrade().and_then(|m| lock(&m.link).clone()).filter(|e| !e.is_closed()).ok_or_else(|| OpenError::Failed("the core is not linked".into()))?;
                let params = raw(&json!({"target": "web", "session": session, "token": token, "host": host, "port": port}));
                match end.relay(&params).await {
                    Ok((_, stream)) => Ok(Box::new(stream.into_io()) as Box<dyn Upstream>),
                    Err(CallError::Api { code, .. }) if code == "relay_refused" => Err(OpenError::Refused(code)),
                    Err(e) => Err(OpenError::Failed(e.to_string())),
                }
            })
        })
    }

    /// Carries the session's DevTools records on a stream of `end` until the stream, the link or the session ends.
    async fn serve(self: Arc<Self>, end: WindowEnd, b: Arc<LocalBrowser>) {
        let bridge = b.bridge().clone();
        let Some((generation, mut out)) = bridge.attach() else { return };
        let params = raw(&json!({"target": "cdp", "session": b.session(), "token": b.token(), "browser": kind_name(b.executable().kind)}));
        let stream = match end.relay(&params).await {
            Ok((_, s)) => s,
            Err(e) => {
                bridge.detach(generation);
                // The core no longer has the session: the browser goes.
                if matches!(&e, CallError::Api { code, .. } if code == "relay_refused") {
                    tracing::info!("the core no longer has a local web session: its browser ends");
                    b.close();
                }
                return;
            }
        };
        let (sender, mut receiver) = (stream.sender, stream.receiver);
        let up_sender = sender.clone();
        let upward = async {
            while let Some(rec) = out.recv().await {
                if up_sender.write(&rec).await.is_err() {
                    return false;
                }
            }
            // The bridge stopped sending: the session ended, or a newer stream replaced this one.
            true
        };
        let down_bridge = bridge.clone();
        let downward = async move {
            let mut framer = Framer::default();
            while let Some(item) = receiver.recv().await {
                match item {
                    StreamItem::Data(bytes) => match framer.push(&bytes) {
                        Ok(records) => {
                            for r in records {
                                down_bridge.from_core(generation, &r);
                            }
                        }
                        Err(_) => return false,
                    },
                    StreamItem::Closed(CloseReason::Closed(Some(v))) if v.get("ended").and_then(Value::as_bool) == Some(true) => return true,
                    StreamItem::Closed(_) => return false,
                    _ => {}
                }
            }
            false
        };
        let ended_by_core = tokio::select! {
            _ = upward => false,
            e = downward => e,
        };
        bridge.detach(generation);
        if ended_by_core {
            b.close();
        } else if bridge.is_ended() {
            sender.close(Some(&json!({"browser_ended": true})));
        } else {
            sender.close(None);
        }
        let _ = self;
    }
}
