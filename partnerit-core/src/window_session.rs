//! The window session of a core and the one window attached to it (`partnerit-app/crates/link/PROTOCOL.md`, section 2).
//!
//! - **One session.** The core keeps one window session: its id, the window key it belongs to, the resume token of its
//!   last welcome and the numbers of its events ([`EventSeq`]). A link resumes it when its hello presents the session's
//!   id and that token with the same key; any other link opens a new session, which replaces it. Every welcome carries
//!   a fresh token, so a token resumes once. The token is kept in memory only: a core that starts again has no session.
//! - **Generations.** Every link gets the next generation. The values that belong to a link (the desktop values of a
//!   local link's hello, the X11 display an SSH link forwards) are given only while that link is the current one: a
//!   newer link replaces them, and when the current link ends they are taken back
//!   ([`partnerit_services::display::CurrentLink::detach`]). A request of a link is served with its generation, so a
//!   terminal opened from a link that a newer one has replaced gets no forwarded display. A link whose handshake finished after a newer one attached is closed at
//!   once, so the order of the welcomes decides nothing.
//! - **One window per core.** A link that attaches while another is attached replaces it. When it resumed that link's
//!   own session (the same window came back before the core saw the old link end), the old link is closed. Otherwise the
//!   old window is told that it was taken over (`closing {reason: "taken_over", data: {window, transport}}`) and its link
//!   is closed; it does not come back by itself.
//! - **Audit.** `core_link_opened` (a new session) or `core_link_resumed`, `core_link_taken_over` (with the window that
//!   was attached before) and `core_link_closed` (with the reason: `ended` when the link ended or the window closed it,
//!   `taken_over`, `replaced` by the same session's next link, `superseded` for a link that lost the race to a newer
//!   one, `window_key_revoked`, `core_stopping` when the core stops). Each names the window (`{key, id, transport}`), the session and the generation.

use crate::link_ui::LinkUi;
use partnerit_audit::{Context, Event};
use partnerit_link::{CoreEnd, EventSeq, Resume, Secret, Transport, WindowKey};
use partnerit_services::rt;
use partnerit_services::services::Services;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// The audit records of the links.
pub const OPENED: &str = "core_link_opened";
pub const RESUMED: &str = "core_link_resumed";
pub const TAKEN_OVER: &str = "core_link_taken_over";
pub const CLOSED: &str = "core_link_closed";

/// The reason of the `closing` notification a window gets when another window takes the core over.
pub const TAKEN_OVER_REASON: &str = "taken_over";
/// The reason of the `closing` notification a window gets when its key was revoked.
pub const REVOKED_REASON: &str = "window_key_revoked";
/// The reason of the `closing` notification every window gets when the core stops. The window shows "the core
/// stopped" and does not link it again by itself, unless `data` says `restart: "upgrade"` ([`crate::upgrade`]).
pub const CORE_STOPPING_REASON: &str = "core_stopping";

struct Session {
    id: String,
    key: WindowKey,
    token: Secret,
    events: EventSeq,
}

/// One link that is attached or still ending.
struct Live {
    end: CoreEnd,
    key: WindowKey,
    /// `{key, id, transport}`, for the records.
    window: Value,
    session: String,
    /// Why the core closed it, when it did.
    reason: Option<&'static str>,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    generation: u64,
    current: Option<u64>,
    live: BTreeMap<u64, Live>,
    /// The core is stopping, with what its windows are told: a link that finishes its handshake only now is told the
    /// same and closed.
    stopping: Option<Value>,
}

/// What [`WindowSessions::begin`] chose for a link whose window key is accepted.
#[derive(Debug)]
pub struct Begun {
    pub session: String,
    pub generation: u64,
    pub events: EventSeq,
    pub resumed: bool,
}

/// The link a window opened, as [`WindowSessions::attach`] takes it.
pub struct LinkInfo<'a> {
    pub key: &'a WindowKey,
    pub window_id: &'a str,
    pub transport: Transport,
    /// The hello's desktop values (used on a local link only).
    pub desktop: Option<&'a serde_json::value::RawValue>,
    /// The X11 display the SSH link forwards, as `partnerit-core stdio` stated it (empty on any other link).
    pub x11: &'a [(String, String)],
}

/// The window session and the attached link of one core.
pub struct WindowSessions {
    state: Mutex<State>,
    ui: Arc<LinkUi>,
    services: Arc<Services>,
    me: Weak<WindowSessions>,
}

fn new_token() -> Secret {
    Secret::new(hex(&random::<32>()))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = getrandom::fill(&mut b);
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Compares two tokens in a time that does not depend on where they differ.
fn same_token(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl WindowSessions {
    pub fn new(ui: Arc<LinkUi>, services: Arc<Services>) -> Arc<WindowSessions> {
        Arc::new_cyclic(|me| WindowSessions { state: Mutex::default(), ui, services, me: me.clone() })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Chooses the session of a link whose key is accepted: the current one when `resume` presents its id and its last
    /// token with the key it belongs to, else a new one. Gives the link its generation and the session a fresh token,
    /// which the welcome carries.
    pub fn begin(&self, key: &WindowKey, resume: Option<&Resume>) -> (Begun, Secret) {
        let mut st = self.lock();
        st.generation += 1;
        let generation = st.generation;
        let resumed = match (&st.session, resume) {
            (Some(s), Some(r)) => s.id == r.session && s.key == *key && same_token(s.token.expose(), r.token.expose()),
            _ => false,
        };
        let token = new_token();
        match st.session.as_mut().filter(|_| resumed) {
            Some(s) => s.token = token.clone(),
            None => {
                st.session = Some(Session { id: format!("ws-{}", hex(&random::<8>())), key: key.clone(), token: token.clone(), events: EventSeq::new() });
            }
        }
        let s = st.session.as_ref().expect("set above");
        (Begun { session: s.id.clone(), generation, events: s.events.clone(), resumed }, token)
    }

    /// Attaches a welcomed link: it becomes the current one, the link it replaces is closed (its window told when it
    /// was taken over), the link's desktop values are given from now on, and its records are written.
    pub fn attach(&self, begun: &Begun, end: CoreEnd, link: LinkInfo<'_>) {
        let window = json!({ "key": link.key.to_text(), "id": link.window_id, "transport": link.transport.as_str() });
        let local = link.transport == Transport::Local;
        let mut st = self.lock();
        if let Some(data) = st.stopping.clone() {
            // The window was welcomed while the core began to stop, so [`Self::close_for_stop`] did not see its link.
            drop(st);
            end.close_because(CORE_STOPPING_REASON, &data);
            return;
        }
        if st.current.is_some_and(|g| g > begun.generation) {
            // A newer link attached while this one finished its handshake: it is not the current one.
            drop(st);
            self.record(CLOSED, json!({ "window": window, "session": begun.session, "generation": begun.generation, "reason": "superseded" }));
            end.close();
            return;
        }
        let previous = st.current.and_then(|g| st.live.get(&g).filter(|l| !l.end.is_closed()).map(|l| (g, l.end.clone(), l.window.clone(), l.session.clone())));
        st.live.insert(begun.generation, Live { end: end.clone(), key: link.key.clone(), window: window.clone(), session: begun.session.clone(), reason: None });
        st.current = Some(begun.generation);
        // Under the lock, so the place of the current link and the link the questions go to change together.
        if local {
            self.services.link().attach_local(begun.generation, link.desktop);
        } else {
            self.services.link().attach_remote(begun.generation, link.x11.to_vec());
        }
        // The UI port takes the new link first: the old link's end then no longer counts as the window's detaching.
        self.ui.attach(end.clone(), begun.events.clone());
        let taken = previous.map(|(g, old, old_window, old_session)| {
            let reason = if old_session == begun.session { "replaced" } else { TAKEN_OVER_REASON };
            if let Some(l) = st.live.get_mut(&g) {
                l.reason = Some(reason);
            }
            (old, old_window, old_session, g, reason)
        });
        drop(st);
        let kind = if begun.resumed { RESUMED } else { OPENED };
        self.record(kind, json!({ "window": window, "session": begun.session, "generation": begun.generation }));
        if let Some((old, old_window, old_session, old_generation, reason)) = taken {
            if reason == TAKEN_OVER_REASON {
                self.record(
                    TAKEN_OVER,
                    json!({
                        "window": window,
                        "session": begun.session,
                        "generation": begun.generation,
                        "previous": { "window": old_window, "session": old_session, "generation": old_generation },
                    }),
                );
                old.close_because(TAKEN_OVER_REASON, &json!({ "window": link.window_id, "transport": link.transport.as_str() }));
            } else {
                old.close();
            }
        }
        let me = self.me.clone();
        let generation = begun.generation;
        rt::spawn(async move {
            end.closed().await;
            if let Some(me) = me.upgrade() {
                me.ended(generation);
            }
        });
    }

    /// A link ended: when it was the current one its values are no longer given; its record is written.
    fn ended(&self, generation: u64) {
        let mut st = self.lock();
        let Some(live) = st.live.remove(&generation) else { return };
        if st.current == Some(generation) {
            st.current = None;
            // The link's values (a local window's desktop, the display an SSH link forwards) belong to that link:
            // programs started while no window is attached get the core's own environment, or a display session.
            self.services.link().detach(generation);
        }
        drop(st);
        self.record(CLOSED, json!({ "window": live.window, "session": live.session, "generation": generation, "reason": live.reason.unwrap_or("ended") }));
    }

    /// The key and the end of the attached link.
    pub fn current_link(&self) -> Option<(WindowKey, CoreEnd)> {
        let st = self.lock();
        st.current.and_then(|g| st.live.get(&g)).map(|l| (l.key.clone(), l.end.clone()))
    }

    /// The keys of every link that is still open, not only of the attached one.
    pub fn open_keys(&self) -> Vec<WindowKey> {
        self.lock().live.values().filter(|l| !l.end.is_closed()).map(|l| l.key.clone()).collect()
    }

    /// Closes every open link of `key` because the key was revoked, telling its window why. Nothing that arrives on such a
    /// link is carried out from here on, whatever its window does with what it is sent ([`CoreEnd::close`]).
    pub fn close_revoked(&self, key: &WindowKey) {
        let mut st = self.lock();
        let ends: Vec<CoreEnd> = st
            .live
            .values_mut()
            .filter(|l| l.key == *key && !l.end.is_closed())
            .map(|l| {
                l.reason = Some(REVOKED_REASON);
                l.end.clone()
            })
            .collect();
        drop(st);
        for end in ends {
            end.close_because(REVOKED_REASON, &json!({}));
        }
    }

    /// Closes every link that is still open because the core is stopping, telling each window why
    /// ([`CORE_STOPPING_REASON`]); `data` goes with it.
    pub fn close_for_stop(&self, data: &Value) {
        let mut st = self.lock();
        st.stopping = Some(data.clone());
        let ends: Vec<CoreEnd> = st
            .live
            .values_mut()
            .filter(|l| !l.end.is_closed())
            .map(|l| {
                l.reason = Some(CORE_STOPPING_REASON);
                l.end.clone()
            })
            .collect();
        drop(st);
        for end in ends {
            end.close_because(CORE_STOPPING_REASON, data);
        }
    }

    /// The generation of the current link; `None` while no window is attached.
    pub fn current_generation(&self) -> Option<u64> {
        self.lock().current
    }

    fn record(&self, kind: &str, data: Value) {
        let Some(running) = self.services.running() else { return };
        if let Err(e) = running.audit().append(&Context::default(), Event::Unknown { kind: kind.into(), data }) {
            eprintln!("[PartnerIT] the {kind} record could not be written: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::same_token;

    #[test]
    fn a_token_matches_only_itself() {
        assert!(same_token("abcd", "abcd"));
        assert!(!same_token("abcd", "abce"));
        assert!(!same_token("abcd", "abc"));
        assert!(!same_token("", "a"));
    }
}
