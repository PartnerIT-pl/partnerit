//! The account's Windows session opened over RDP beside a WSS link (plan: "Windows sessions and logon"; work package
//! 9.18b; spikes 9.16b and 9.0g).
//!
//! A core on Windows linked over WSS runs in the account's interactive session: at the console while the account is
//! logged on at the computer (Windows Home has only this one), or in an RDP session. Its display sessions show that
//! session's desktop, and while the session is locked or disconnected the core answers `display_session_disconnected`
//! (`partnerit-display`, `win/`). The person at the computer brings it back by unlocking it there. On Windows Pro the
//! window can also bring it back from here:
//!
//! - **When.** Only for a core linked over WSS that has a display session whose desktop is gone (`state:
//!   "disconnected"` in its `display_sessions`; only the Windows source reports that state, so it also tells the window
//!   that the core is on Windows). Otherwise the window refuses with `windows_session_not_needed`, and for a core
//!   linked another way with `windows_session_wss_only` (an RDP link holds its session itself).
//! - **The logon.** An RDP connection to the WSS target's host, port 3389, as the target's account, made by
//!   [`RdpLinks::open_session`]: NLA, a picture that nobody sees (without it Windows can drop the input, job-grms), no drive, no link
//!   channel. The certificate and the password are the window's RDP questions under the core's id (`rdp-prompts`), as
//!   for an RDP link: the password is typed in the window and goes only into the RDP client. The NLA logon unlocks the
//!   session. A client edition gives the account one interactive session, so a session at the console moves to this
//!   connection and the computer's screen shows the lock screen; the page says so before it asks.
//! - **Unreachable.** Windows Home has no RDP server, and on Pro it can be switched off or blocked:
//!   `windows_session_rdp_unreachable`, with the reason and what to do instead (log on at the computer). The other
//!   failures keep the codes of an RDP link's logon (`rdp_auth_failed`, `rdp_cancelled`, ...).
//! - **Kept while display sessions are in use.** Every [`WATCH_EVERY`] the window reads the core's `display_sessions`:
//!   after [`EMPTY_READS`] reads in a row with none, or [`UNREACHABLE_FOR`] without an answer (the link is gone), the
//!   window disconnects. It also ends when the person closes it (`windows_session_close`), when the core leaves the
//!   window's list, and by itself when someone logs on at the computer (which takes the session) or the computer ends
//!   it. Disconnecting leaves the session disconnected, not logged off: the core and its programs go on, and its
//!   display sessions answer `display_session_disconnected` again.
//! - **No automatic logon.** Nothing opens the session without the person's request and password; the window keeps no
//!   password.
//!
//! The page's commands are `windows_session_open {coreId}`, `windows_session_close {coreId}`,
//! `windows_session_cancel {coreId}` (ends an opening that waits for the person's answer: the open command then
//! answers `rdp_cancelled`) and `windows_session_state {coreId}`; each change is the event [`EVENT`] with `{core,
//! payload: {state, host, port, reason?, detail?, held?}}`, `state` one of `opening`, `open` and `closed`, `host` and
//! `port` the Remote Desktop address the session is opened at.
//!
//! - **A logon another account holds** (job-4lj.133). While another account is signed in at the computer, Windows holds
//!   this account's logon with one of its own dialogs, which this connection never shows to anybody, and announces it
//!   as a logon notice (`partnerit_rdp::LogonNotice`). The connection then stays `opening`, now with `held` (the dialog:
//!   [`notice_code`]) and `detail` (the English text of what Windows asks); it becomes `open` only when the dialog is
//!   over (the notice is gone), and ends `closed` with the reason `rdp_logon_held` (the code and the page's text of an
//!   RDP link's held logon) when the signed-in account refuses at once, or when the dialog still holds the logon after
//!   [`HELD_LIMIT`]. It differs from the RDP link's wait (`rdp_link.rs`, `wait_drive`) in what it waits for: this
//!   connection has no drive, so nothing announces a finished logon. The session is `open` when no dialog was
//!   announced within [`LOGON_GRACE`] of the connection, or when an announced dialog is over. A dialog announced later
//!   than [`LOGON_GRACE`] is not seen. Untested against a real second account: the test machine has one account.

use crate::log_file::window_log;
use crate::core_link::{CoreLink, Endpoint, PageError};
use crate::links::Links;
use crate::rdp_link::{RdpLinks, RdpTarget};
use partnerit_rdp::{LogonNotice, Session};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// The event of every change of a core's Windows session connection.
pub const EVENT: &str = "windows-session";
/// The RDP port the window logs on at (the Windows default; a WSS target names only the front's port).
pub const RDP_PORT: u16 = 3389;
/// How often the window reads whether the core still has display sessions.
const WATCH_EVERY: Duration = Duration::from_secs(5);
/// Reads in a row without a display session after which the connection ends.
const EMPTY_READS: u32 = 2;
/// How long the window keeps the connection while it cannot read the core's display sessions.
const UNREACHABLE_FOR: Duration = Duration::from_secs(120);

/// How long after the connection the window waits for Windows to announce a dialog that holds the logon.
const LOGON_GRACE: Duration = Duration::from_secs(5);
/// How long a dialog may hold the logon before the opening fails (the RDP link's wait for its drive is as long).
const HELD_LIMIT: Duration = Duration::from_secs(60);
/// How often the logon's state is read while the opening waits.
const SETTLE_POLL: Duration = Duration::from_millis(100);

/// The code of the dialog that holds a logon, as the page receives it in `held`.
pub fn notice_code(n: LogonNotice) -> &'static str {
    match n {
        LogonNotice::SessionContention => "session_contention",
        LogonNotice::SessionBusy => "session_busy",
        LogonNotice::DisconnectRefused => "disconnect_refused",
        LogonNotice::Reconnection => "reconnection",
    }
}

/// The error of a logon that a dialog of Windows held: the code and the detail of an RDP link's held logon.
fn logon_held(n: LogonNotice) -> partnerit_link::HandshakeError {
    partnerit_link::HandshakeError::Refused { code: "rdp_logon_held".into(), message: format!("the Windows session did not finish its logon: {}", n.message()) }
}

/// Waits for the logon of a connection that is made to be `open`: `Ok` when no dialog was announced within `grace`, or
/// when the announced dialog is over; `Err` with the dialog when it is final (a refusal by the signed-in account) or
/// still holds the logon after `limit` (counted from its first announcement). `on_held` hears each dialog once, as it
/// is announced. An ended connection is `Ok` too: the keeper reports its end.
async fn settle(notice: impl Fn() -> Option<LogonNotice>, ended: impl Fn() -> bool, mut on_held: impl FnMut(LogonNotice), grace: Duration, limit: Duration, poll: Duration) -> Result<(), LogonNotice> {
    let start = Instant::now();
    let mut held: Option<(Instant, LogonNotice)> = None;
    loop {
        if ended() {
            return Ok(());
        }
        match (notice(), held) {
            (Some(n), prev) => {
                let first = prev.map(|(t, _)| t).unwrap_or_else(Instant::now);
                if prev.map(|(_, p)| p) != Some(n) {
                    on_held(n);
                }
                held = Some((first, n));
                if n.is_final() || first.elapsed() >= limit {
                    return Err(n);
                }
            }
            // The dialog is over: Windows went on with the logon.
            (None, Some(_)) => return Ok(()),
            (None, None) if start.elapsed() >= grace => return Ok(()),
            (None, None) => {}
        }
        tokio::time::sleep(poll).await;
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where the events go: the page, or a test's list.
pub type Emit = crate::ssh_link::Emit;

/// Reads the core's `display_sessions`: `None` when the window no longer has the core.
pub type Lister = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<Result<Value, PageError>>> + Send>> + Send + Sync>;

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The core has no display session any more.
    NoDisplaySessions,
    /// The core's display sessions could not be read for [`UNREACHABLE_FOR`].
    CoreUnreachable,
    /// The core left the window's list.
    CoreRemoved,
    /// The person closed it.
    ByPerson,
    /// The connection ended by itself (someone logged on at the computer, the computer ended it, the network).
    Ended,
}

impl Closed {
    pub fn code(&self) -> &'static str {
        match self {
            Closed::NoDisplaySessions => "no_display_sessions",
            Closed::CoreUnreachable => "core_unreachable",
            Closed::CoreRemoved => "core_removed",
            Closed::ByPerson => "closed_by_person",
            Closed::Ended => "connection_ended",
        }
    }
}

/// One read of the core's display sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// The number of display sessions.
    Sessions(usize),
    /// No answer (the link is down, the call failed or took too long).
    Failed,
    /// The window no longer has the core.
    Gone,
}

/// Decides, read by read, when a kept connection is no longer needed.
#[derive(Debug, Default)]
struct Watch {
    empty: u32,
    failing_since: Option<Instant>,
}

impl Watch {
    fn next(&mut self, read: Read, now: Instant) -> Option<Closed> {
        match read {
            Read::Gone => return Some(Closed::CoreRemoved),
            Read::Failed => {
                let since = *self.failing_since.get_or_insert(now);
                if now.duration_since(since) >= UNREACHABLE_FOR {
                    return Some(Closed::CoreUnreachable);
                }
            }
            Read::Sessions(n) => {
                self.failing_since = None;
                self.empty = if n == 0 { self.empty + 1 } else { 0 };
                if self.empty >= EMPTY_READS {
                    return Some(Closed::NoDisplaySessions);
                }
            }
        }
        None
    }
}

/// The display sessions of a `display_sessions` answer.
fn sessions(list: &Value) -> &[Value] {
    list.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Whether a display session of the core waits for its Windows session (its desktop is disconnected or locked).
fn waits(list: &Value) -> bool {
    sessions(list).iter().any(|s| s["state"] == "disconnected")
}

/// The Windows session a core of `endpoint` is opened at: the WSS target's host and account, on the RDP port.
pub fn rdp_target(endpoint: &Endpoint) -> Result<RdpTarget, PageError> {
    match endpoint {
        Endpoint::Wss { target, .. } => Ok(RdpTarget { host: target.host.clone(), port: RDP_PORT, account: target.account.clone() }),
        _ => Err(PageError {
            code: "windows_session_wss_only".into(),
            data: json!({ "detail": "the window opens the Windows session over RDP only for a core linked over WSS; an RDP link holds its session itself" }),
        }),
    }
}

/// The page's error of a logon that failed.
fn logon_error(target: &RdpTarget, e: &partnerit_link::HandshakeError) -> PageError {
    match e.code() {
        "rdp_unreachable" | "rdp_timed_out" => PageError {
            code: "windows_session_rdp_unreachable".into(),
            data: json!({
                "host": target.host,
                "port": target.port,
                "detail": format!(
                    "the Remote Desktop port {}:{} does not answer ({e}): Windows Home has no Remote Desktop, and on Windows Pro it may be switched off or blocked by a firewall; log on at the computer and unlock the session there",
                    target.host, target.port
                ),
            }),
        },
        code => PageError { code: code.to_string(), data: json!({ "detail": e.to_string() }) },
    }
}

/// A kept connection.
struct Held {
    session: Arc<Session>,
    stop: Arc<Notify>,
    since: Instant,
}

enum Slot {
    /// The logon runs (the person may be answering its questions, or a dialog of Windows holds it: `held`); the
    /// notification cancels it.
    Opening { cancel: Arc<Notify>, held: Option<LogonNotice> },
    Open(Held),
}

/// The window's RDP connections that keep the Windows sessions of its WSS-linked cores open, one per core.
pub struct WindowsSessions {
    rdp: Arc<RdpLinks>,
    emit: Emit,
    slots: Mutex<BTreeMap<String, Slot>>,
}

impl WindowsSessions {
    /// `rdp`: the window's RDP links, whose questions and known certificates the logon uses.
    pub fn new(rdp: Arc<RdpLinks>, emit: Emit) -> Arc<WindowsSessions> {
        Arc::new(WindowsSessions { rdp, emit, slots: Mutex::new(BTreeMap::new()) })
    }

    /// Emits a change of the core's connection: `payload` with the address the session is opened at.
    fn publish(&self, core: &str, target: &RdpTarget, mut payload: Value) {
        payload["host"] = json!(target.host);
        payload["port"] = json!(target.port);
        (self.emit)(EVENT, json!({ "core": core, "payload": payload }));
    }

    /// The state of the core's connection: `{state}`, with `open_ms` (how long it has been open) while it is open.
    pub fn state(&self, core: &str) -> Value {
        Self::state_of(&lock(&self.slots), core)
    }

    /// Opens the Windows session of the core `core` at `target` and keeps it while `list` reports display sessions.
    /// An open connection is kept as it is; a second request while the logon runs is refused with
    /// `windows_session_opening`.
    pub async fn open(self: &Arc<Self>, core: &str, target: RdpTarget, list: Lister) -> Result<Value, PageError> {
        {
            let slots = lock(&self.slots);
            match slots.get(core) {
                Some(Slot::Open(h)) if h.session.end_reason().is_none() => return Ok(Self::state_of(&slots, core)),
                Some(Slot::Opening { .. }) => return Err(PageError::new("windows_session_opening")),
                _ => {}
            }
        }
        let shown = list().await.ok_or_else(|| PageError::new("core_not_linked"))??;
        if !waits(&shown) {
            return Err(PageError {
                code: "windows_session_not_needed".into(),
                data: json!({ "detail": "no display session of this core waits for its Windows session: none is disconnected or locked" }),
            });
        }
        let cancel = Arc::new(Notify::new());
        {
            let mut slots = lock(&self.slots);
            match slots.get(core) {
                Some(Slot::Open(h)) if h.session.end_reason().is_none() => return Ok(Self::state_of(&slots, core)),
                Some(Slot::Opening { .. }) => return Err(PageError::new("windows_session_opening")),
                _ => {}
            }
            slots.insert(core.to_string(), Slot::Opening { cancel: cancel.clone(), held: None });
        }
        self.publish(core, &target, json!({ "state": "opening" }));
        // Dropping the logon ends it, and with it the question the person has not answered, or the wait for a dialog.
        let logon = async {
            let session = self.rdp.open_session(core, &target).await?;
            let on_held = |n: LogonNotice| {
                if let Some(Slot::Opening { held, .. }) = lock(&self.slots).get_mut(core) {
                    *held = Some(n);
                }
                self.publish(core, &target, Self::opening_with(Some(n)));
            };
            match settle(|| session.logon_notice(), || session.end_reason().is_some(), on_held, LOGON_GRACE, HELD_LIMIT, SETTLE_POLL).await {
                Ok(()) => Ok(session),
                Err(n) => {
                    session.disconnect().await;
                    Err(logon_held(n))
                }
            }
        };
        let opened = tokio::select! {
            r = logon => r,
            _ = cancel.notified() => Err(partnerit_link::HandshakeError::Refused { code: "rdp_cancelled".into(), message: "the person cancelled the opening".into() }),
        };
        match opened {
            Ok(session) => {
                let session = Arc::new(session);
                let stop = Arc::new(Notify::new());
                lock(&self.slots).insert(core.to_string(), Slot::Open(Held { session: session.clone(), stop: stop.clone(), since: Instant::now() }));
                window_log!("the Windows session of the core {core} is open over RDP ({}:{})", target.host, target.port);
                self.publish(core, &target, json!({ "state": "open" }));
                tokio::spawn(self.clone().keep(core.to_string(), target, session, stop, list));
                Ok(self.state(core))
            }
            Err(e) => {
                lock(&self.slots).remove(core);
                let error = logon_error(&target, &e);
                window_log!("the Windows session of the core {core} did not open: {} ({e})", error.code);
                self.publish(core, &target, json!({ "state": "closed", "reason": error.code, "detail": error.data["detail"] }));
                Err(error)
            }
        }
    }

    /// The state `opening`; `held` names the dialog of Windows that holds the logon, with what it asks.
    fn opening_with(held: Option<LogonNotice>) -> Value {
        match held {
            Some(n) => json!({ "state": "opening", "held": notice_code(n), "detail": n.message() }),
            None => json!({ "state": "opening" }),
        }
    }

    fn state_of(slots: &BTreeMap<String, Slot>, core: &str) -> Value {
        match slots.get(core) {
            Some(Slot::Open(h)) => json!({ "state": "open", "open_ms": h.since.elapsed().as_millis() as u64 }),
            Some(Slot::Opening { held, .. }) => Self::opening_with(*held),
            None => json!({ "state": "closed" }),
        }
    }

    /// Ends the core's connection: whether one was open.
    pub fn close(&self, core: &str) -> bool {
        match lock(&self.slots).get(core) {
            Some(Slot::Open(h)) => {
                h.stop.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Cancels the core's opening that waits for the person's answer (the certificate or the password): whether one was
    /// running. The open command that started it answers `rdp_cancelled`.
    pub fn cancel(&self, core: &str) -> bool {
        match lock(&self.slots).get(core) {
            Some(Slot::Opening { cancel, .. }) => {
                cancel.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Keeps the connection until it is no longer needed, then disconnects it.
    async fn keep(self: Arc<Self>, core: String, target: RdpTarget, session: Arc<Session>, stop: Arc<Notify>, list: Lister) {
        let mut watch = Watch::default();
        let reason = loop {
            tokio::select! {
                _ = stop.notified() => break Closed::ByPerson,
                _ = session.wait_ended() => break Closed::Ended,
                _ = tokio::time::sleep(WATCH_EVERY) => {
                    let read = match tokio::time::timeout(WATCH_EVERY, list()).await {
                        Ok(None) => Read::Gone,
                        Ok(Some(Ok(v))) => Read::Sessions(sessions(&v).len()),
                        Ok(Some(Err(_))) | Err(_) => Read::Failed,
                    };
                    if let Some(r) = watch.next(read, Instant::now()) {
                        break r;
                    }
                }
            }
        };
        let detail = match reason {
            Closed::Ended => session.end_reason().map(|e| e.message()),
            _ => {
                session.disconnect().await;
                None
            }
        };
        {
            let mut slots = lock(&self.slots);
            if matches!(slots.get(&core), Some(Slot::Open(h)) if Arc::ptr_eq(&h.session, &session)) {
                slots.remove(&core);
            }
        }
        window_log!("the Windows session connection of the core {core} ended: {}{}", reason.code(), detail.as_deref().map(|d| format!(" ({d})")).unwrap_or_default());
        self.publish(&core, &target, json!({ "state": "closed", "reason": reason.code(), "detail": detail }));
    }
}

/// Reads `display_sessions` over the core's link for as long as the window has it.
fn lister(link: &Arc<CoreLink>) -> Lister {
    let weak = Arc::downgrade(link);
    Arc::new(move || {
        let weak = weak.clone();
        Box::pin(async move {
            let link = weak.upgrade()?;
            Some(link.call_json("display_sessions", json!({})).await)
        })
    })
}

/// `windows_session_open {coreId}`: opens the core's Windows session over RDP (see the module).
#[tauri::command]
pub async fn windows_session_open(links: tauri::State<'_, Arc<Links>>, sessions: tauri::State<'_, Arc<WindowsSessions>>, core_id: Option<String>) -> Result<Value, PageError> {
    let link = links.route(core_id.as_deref())?;
    let target = rdp_target(&link.endpoint())?;
    let sessions = sessions.inner().clone();
    sessions.open(link.core_id(), target, lister(&link)).await
}

/// `windows_session_close {coreId}`: ends the core's connection; `{closed}` says whether one was open.
#[tauri::command]
pub fn windows_session_close(links: tauri::State<'_, Arc<Links>>, sessions: tauri::State<'_, Arc<WindowsSessions>>, core_id: Option<String>) -> Result<Value, PageError> {
    let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| PageError::new("core_not_linked"))?;
    Ok(json!({ "closed": sessions.close(&core) }))
}

/// `windows_session_cancel {coreId}`: ends the core's opening that waits for the person's answer; `{cancelled}` says
/// whether one was running. Its `windows_session_open` answers `rdp_cancelled`.
#[tauri::command]
pub fn windows_session_cancel(links: tauri::State<'_, Arc<Links>>, sessions: tauri::State<'_, Arc<WindowsSessions>>, core_id: Option<String>) -> Result<Value, PageError> {
    let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| PageError::new("core_not_linked"))?;
    Ok(json!({ "cancelled": sessions.cancel(&core) }))
}

/// `windows_session_state {coreId}`: `{state}` of the core's connection.
#[tauri::command]
pub fn windows_session_state(links: tauri::State<'_, Arc<Links>>, sessions: tauri::State<'_, Arc<WindowsSessions>>, core_id: Option<String>) -> Result<Value, PageError> {
    let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| PageError::new("core_not_linked"))?;
    Ok(sessions.state(&core))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_connection_ends_after_two_reads_without_display_sessions() {
        let t = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.next(Read::Sessions(1), t), None);
        assert_eq!(w.next(Read::Sessions(0), t), None, "one empty read is not enough: a display session may be starting again");
        assert_eq!(w.next(Read::Sessions(2), t), None, "a display session in between starts the count again");
        assert_eq!(w.next(Read::Sessions(0), t), None);
        assert_eq!(w.next(Read::Sessions(0), t), Some(Closed::NoDisplaySessions));
    }

    #[test]
    fn a_kept_connection_outlives_a_short_break_of_the_link_but_not_a_long_one() {
        let t = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.next(Read::Failed, t), None);
        assert_eq!(w.next(Read::Failed, t + UNREACHABLE_FOR / 2), None);
        assert_eq!(w.next(Read::Sessions(1), t + UNREACHABLE_FOR / 2), None, "an answer ends the break");
        assert_eq!(w.next(Read::Failed, t + UNREACHABLE_FOR), None, "the break is counted from its own start");
        assert_eq!(w.next(Read::Failed, t + UNREACHABLE_FOR * 2), Some(Closed::CoreUnreachable));
        assert_eq!(Watch::default().next(Read::Gone, t), Some(Closed::CoreRemoved), "a core that left the list ends it at once");
    }

    #[test]
    fn only_a_display_session_whose_desktop_is_gone_asks_for_the_session() {
        assert!(waits(&json!([{ "name": "display-person", "state": "active" }, { "name": "display-c1", "state": "disconnected" }])));
        assert!(!waits(&json!([{ "name": "display-person", "state": "active" }])));
        assert!(!waits(&json!([])));
        assert!(!waits(&Value::Null));
    }

    #[test]
    fn the_session_is_opened_at_the_wss_target_s_host_and_account_on_the_rdp_port() {
        let target = partnerit_link::wss::Target::new("win11.example", "User");
        let wss = Endpoint::Wss { target, authority: vec![1] };
        assert_eq!(rdp_target(&wss).unwrap(), RdpTarget { host: "win11.example".into(), port: 3389, account: "User".into() });
        assert_eq!(rdp_target(&Endpoint::Local).unwrap_err().code, "windows_session_wss_only");
        let rdp = Endpoint::Rdp { target: RdpTarget { host: "h".into(), port: 3389, account: "a".into() } };
        assert_eq!(rdp_target(&rdp).unwrap_err().code, "windows_session_wss_only");
    }

    /// A logon whose notice the test sets: what `settle` reads of a session.
    #[derive(Default)]
    struct FakeLogon {
        notice: Mutex<Option<LogonNotice>>,
        heard: Mutex<Vec<LogonNotice>>,
    }

    impl FakeLogon {
        fn set(&self, n: Option<LogonNotice>) {
            *lock(&self.notice) = n;
        }
        async fn settle(&self, grace: Duration, limit: Duration) -> Result<(), LogonNotice> {
            settle(|| *lock(&self.notice), || false, |n| lock(&self.heard).push(n), grace, limit, Duration::from_millis(5)).await
        }
    }

    #[tokio::test]
    async fn a_logon_no_dialog_holds_is_open_after_the_grace() {
        let logon = FakeLogon::default();
        let t = Instant::now();
        assert_eq!(logon.settle(Duration::from_millis(60), Duration::from_secs(5)).await, Ok(()));
        assert!(t.elapsed() >= Duration::from_millis(60), "the notice may still be announced within the grace");
        assert!(lock(&logon.heard).is_empty());
    }

    #[tokio::test]
    async fn a_dialog_holds_the_logon_until_it_is_over() {
        let logon = Arc::new(FakeLogon::default());
        logon.set(Some(LogonNotice::SessionBusy));
        let releaser = {
            let logon = logon.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                logon.set(None);
            })
        };
        let t = Instant::now();
        // The grace is over long before: the dialog, not the grace, decides.
        assert_eq!(logon.settle(Duration::from_millis(10), Duration::from_secs(5)).await, Ok(()));
        assert!(t.elapsed() >= Duration::from_millis(140), "held until the dialog was over: {:?}", t.elapsed());
        assert_eq!(*lock(&logon.heard), [LogonNotice::SessionBusy], "each dialog is announced once");
        releaser.await.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_ends_the_wait_at_once_and_a_dialog_that_stays_ends_it_at_the_limit() {
        let logon = FakeLogon::default();
        logon.set(Some(LogonNotice::DisconnectRefused));
        let t = Instant::now();
        assert_eq!(logon.settle(Duration::from_secs(5), Duration::from_secs(30)).await, Err(LogonNotice::DisconnectRefused));
        assert!(t.elapsed() < Duration::from_secs(1));
        let logon = FakeLogon::default();
        logon.set(Some(LogonNotice::SessionContention));
        assert_eq!(logon.settle(Duration::from_millis(10), Duration::from_millis(80)).await, Err(LogonNotice::SessionContention));
        // A dialog replaced by another is announced again, and the limit counts from the first.
        let logon = FakeLogon::default();
        logon.set(Some(LogonNotice::SessionBusy));
        let swap = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            logon.set(Some(LogonNotice::SessionContention));
        };
        let (r, ()) = tokio::join!(logon.settle(Duration::from_millis(10), Duration::from_millis(100)), swap);
        assert_eq!(r, Err(LogonNotice::SessionContention));
        assert_eq!(*lock(&logon.heard), [LogonNotice::SessionBusy, LogonNotice::SessionContention]);
    }

    #[test]
    fn a_held_logon_is_named_to_the_page_as_the_rdp_link_names_it() {
        let e = logon_held(LogonNotice::SessionBusy);
        assert_eq!(e.code(), "rdp_logon_held");
        let page = logon_error(&RdpTarget { host: "h".into(), port: 3389, account: "a".into() }, &e);
        assert_eq!(page.code, "rdp_logon_held");
        assert!(page.data["detail"].as_str().unwrap().contains("another account is signed in"));
        let opening = WindowsSessions::opening_with(Some(LogonNotice::SessionContention));
        assert_eq!((opening["state"].as_str(), opening["held"].as_str()), (Some("opening"), Some("session_contention")));
        assert!(opening["detail"].as_str().unwrap().contains("Session Contention"));
        assert_eq!(WindowsSessions::opening_with(None), json!({ "state": "opening" }));
        let mut slots = BTreeMap::new();
        slots.insert("c".to_string(), Slot::Opening { cancel: Arc::new(Notify::new()), held: Some(LogonNotice::Reconnection) });
        assert_eq!(WindowsSessions::state_of(&slots, "c")["held"], "reconnection");
    }

    fn sessions_for_test() -> (Arc<WindowsSessions>, tokio::sync::mpsc::UnboundedReceiver<(String, Value)>, std::path::PathBuf) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
        let dir = std::env::temp_dir().join(format!("pit-winsession-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::create_dir_all(&dir);
        let emit: Emit = Arc::new(move |e, p| drop(tx.send((e.to_string(), p))));
        let rdp = RdpLinks::new(emit.clone(), dir.join(crate::rdp_link::KNOWN_CERTIFICATES));
        (WindowsSessions::new(rdp, emit), rx, dir)
    }

    fn listing(list: Value) -> Lister {
        Arc::new(move || {
            let list = list.clone();
            Box::pin(async move { Some(Ok(list)) })
        })
    }

    #[tokio::test]
    async fn the_session_is_not_opened_when_no_display_session_waits_for_it() {
        let (sessions, _events, dir) = sessions_for_test();
        let target = RdpTarget { host: "127.0.0.1".into(), port: 9, account: "User".into() };
        let e = sessions.open("wss:User@win11:7443", target.clone(), listing(json!([{ "name": "display-person", "state": "active" }]))).await.unwrap_err();
        assert_eq!(e.code, "windows_session_not_needed");
        let gone: Lister = Arc::new(|| Box::pin(async { None }));
        assert_eq!(sessions.open("wss:User@win11:7443", target, gone).await.unwrap_err().code, "core_not_linked");
        assert_eq!(sessions.state("wss:User@win11:7443")["state"], "closed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_unreachable_rdp_port_is_refused_with_the_reason_and_what_to_do_instead() {
        let (sessions, mut events, dir) = sessions_for_test();
        // A port nothing listens on: the RDP client's connection is refused.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let target = RdpTarget { host: "127.0.0.1".into(), port, account: "User".into() };
        let e = sessions.open("wss:User@win11:7443", target, listing(json!([{ "name": "display-person", "state": "disconnected" }]))).await.unwrap_err();
        assert_eq!(e.code, "windows_session_rdp_unreachable", "{e:?}");
        let detail = e.data["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("Windows Home") && detail.contains("log on at the computer"), "{detail}");
        assert_eq!(e.data["port"], port);
        assert_eq!(sessions.state("wss:User@win11:7443")["state"], "closed");
        let mut states = Vec::new();
        while let Ok((event, payload)) = events.try_recv() {
            if event == EVENT {
                states.push(payload["payload"]["state"].as_str().unwrap_or_default().to_string());
            }
        }
        assert_eq!(states, ["opening", "closed"], "the page sees the attempt and its end");
        assert!(!sessions.close("wss:User@win11:7443"), "nothing is open to close");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_opening_that_waits_is_cancelled_and_every_event_names_the_address() {
        let (sessions, mut events, dir) = sessions_for_test();
        // A server that accepts the connection and never answers: the logon waits like one that waits for a password.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let core = "wss:User@win11:7443";
        let target = RdpTarget { host: "127.0.0.1".into(), port, account: "User".into() };
        let opening = {
            let sessions = sessions.clone();
            tokio::spawn(async move { sessions.open(core, target, listing(json!([{ "name": "display-person", "state": "disconnected" }]))).await })
        };
        for _ in 0..200 {
            if sessions.state(core)["state"] == "opening" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sessions.state(core)["state"], "opening");
        assert!(!sessions.cancel("wss:other@host:7443"), "another core has nothing to cancel");
        assert!(sessions.cancel(core));
        let e = tokio::time::timeout(Duration::from_secs(10), opening).await.expect("the cancelled opening ends").unwrap().unwrap_err();
        assert_eq!(e.code, "rdp_cancelled", "{e:?}");
        assert_eq!(sessions.state(core)["state"], "closed");
        assert!(!sessions.cancel(core), "nothing is left to cancel");
        let mut seen = Vec::new();
        while let Ok((event, payload)) = events.try_recv() {
            if event == EVENT {
                assert_eq!((payload["payload"]["host"].as_str(), payload["payload"]["port"].as_u64()), (Some("127.0.0.1"), Some(u64::from(port))), "{payload}");
                seen.push((payload["payload"]["state"].as_str().unwrap_or_default().to_string(), payload["payload"]["reason"].as_str().map(str::to_string)));
            }
        }
        assert_eq!(seen, [("opening".to_string(), None), ("closed".to_string(), Some("rdp_cancelled".to_string()))]);
        drop(silent);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- the check on the win11 VM (job-4lj.56)

    use crate::rdp_link::tests::{win11_call, win11_click_through, win11_json, win11_links, win11_tool, WIN11_FORM};
    use base64::Engine as _;
    use partnerit_link::wss::Target;
    use partnerit_link::{PairingCode, WindowEnd, WindowHello, WindowKeyPair};

    /// The jumphost's name in the server name (`User.win11`); the connection goes to the VM's address.
    const WIN11_JUMPHOST: &str = "win11";
    const WIN11_CORE: &str = "wss:User@win11:7443";

    fn win11_host() -> String {
        std::env::var("PARTNERIT_WSS_WIN_HOST").expect("PARTNERIT_WSS_WIN_HOST")
    }

    /// The WSS target of the VM's front and a dialer to the VM's address.
    fn win11_target() -> (Target, crate::cores::Dialer) {
        let host = win11_host();
        let dialer: crate::cores::Dialer = Arc::new(move |t: Target| {
            let host = host.clone();
            Box::pin(async move { tokio::net::TcpStream::connect((host.as_str(), t.port)).await })
        });
        (Target::new(WIN11_JUMPHOST, "User"), dialer)
    }

    /// The file `PARTNERIT_WSS_WIN_KEY` keeps the check's own window key and the pinned authority between the pairing
    /// and the check: base64 lines, owner-only. It is the check's throwaway key, removed with the check's files.
    fn win11_key_file() -> std::path::PathBuf {
        std::env::var("PARTNERIT_WSS_WIN_KEY").expect("PARTNERIT_WSS_WIN_KEY").into()
    }

    /// Pairs the check's window with the VM's core over WSS through the front, with the code `partnerit-core pair`
    /// printed on the VM.
    ///
    /// PARTNERIT_WSS_WIN_HOST=<VM address> PARTNERIT_WSS_WIN_KEY=<file> PARTNERIT_WSS_WIN_CODE=<code>
    /// cargo test -p partnerit-app --features ui-selftest win11_wss_pair -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_wss_pair() {
        let code = PairingCode::parse(&std::env::var("PARTNERIT_WSS_WIN_CODE").expect("PARTNERIT_WSS_WIN_CODE")).expect("a pairing code");
        let (target, dialer) = win11_target();
        let key = WindowKeyPair::generate().unwrap();
        let hello = WindowHello { id: "w-win11-wss", key: &key, resume: None, desktop: None };
        let paired = crate::cores::pair_wss(&dialer, &target, &code, &hello).await.unwrap_or_else(|e| panic!("pairing: {} {e}", e.code()));
        println!("[win11] paired over WSS: instance={} host={} account={}", paired.instance, paired.host, paired.account);
        let b64 = base64::engine::general_purpose::STANDARD;
        let text = format!("{}\n{}\n", b64.encode(*key.secret_bytes()), b64.encode(&paired.authority));
        let path = win11_key_file();
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn win11_load() -> (WindowKeyPair, Vec<u8>) {
        let text = std::fs::read_to_string(win11_key_file()).expect("the key file of win11_wss_pair");
        let mut lines = text.lines();
        let b64 = base64::engine::general_purpose::STANDARD;
        let secret: [u8; 32] = b64.decode(lines.next().unwrap()).unwrap().try_into().unwrap();
        let authority = b64.decode(lines.next().unwrap()).unwrap();
        (WindowKeyPair::from_secret_bytes(&secret), authority)
    }

    async fn win11_list(end: &WindowEnd) -> Value {
        win11_call(end, "display_sessions", json!({})).await.expect("display_sessions")
    }

    /// Waits (at most `limit`) until every display session of the core is in `state`.
    async fn win11_wait_state(end: &WindowEnd, state: &str, limit: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < limit {
            let list = win11_list(end).await;
            if !sessions(&list).is_empty() && sessions(&list).iter().all(|s| s["state"] == state) {
                println!("[win11] display sessions {state} after {} ms", t.elapsed().as_millis());
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        false
    }

    async fn win11_refused_disconnected(end: &WindowEnd, what: &str) {
        let shot = win11_tool(end, "tmux_display_screenshot", json!({})).await;
        assert_eq!(shot["is_error"], true, "{what}: the screenshot is refused: {shot}");
        assert!(shot["text"].as_str().unwrap_or_default().contains("display_session_disconnected"), "{what}: {shot}");
        let click = win11_tool(end, "tmux_display_click", json!({ "x": 300, "y": 250, "label": "Press" })).await;
        assert_eq!(click["is_error"], true, "{what}: the click is refused: {click}");
        assert!(click["text"].as_str().unwrap_or_default().contains("display_session_disconnected"), "{what}: {click}");
    }

    /// Sends keys to the VM's console keyboard (`virsh send-key`), when `PARTNERIT_WSS_WIN_VIRSH` names the domain.
    fn win11_console_keys(keys: &[&str]) -> bool {
        let Ok(domain) = std::env::var("PARTNERIT_WSS_WIN_VIRSH") else { return false };
        let ok = std::process::Command::new("virsh").args(["-c", "qemu:///system", "send-key", &domain]).args(keys).status().is_ok_and(|s| s.success());
        println!("[win11] console keys {keys:?}: {ok}");
        ok
    }

    /// With the account signed out (no session of it, the computer shows the sign-in screen) the front starts no core:
    /// the link is refused with `no_interactive_session` and its reason. Needs the front and the key file as below.
    ///
    /// PARTNERIT_WSS_WIN_HOST=<VM address> PARTNERIT_WSS_WIN_KEY=<file>
    /// cargo test -p partnerit-app --features ui-selftest win11_wss_signed_out -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_wss_signed_out_is_refused_with_the_reason() {
        let (target, dialer) = win11_target();
        let (key, authority) = win11_load();
        let hello = WindowHello { id: "w-win11-wss", key: &key, resume: None, desktop: None };
        let t = Instant::now();
        let e = match crate::cores::link_wss(&dialer, &target, &authority, &hello).await {
            Ok((w, end, _)) => {
                end.close();
                panic!("a signed-out account has no core to link: linked {} interactive_session={}", w.core.instance, w.interactive_session)
            }
            Err(e) => e,
        };
        println!("[win11] signed out: refused after {} ms: {} ({e})", t.elapsed().as_millis(), e.code());
        assert_eq!(e.code(), "no_interactive_session");
    }

    /// job-uacd on the win11 VM: strangers at the paired window's address use up the address's places at the Windows front. The
    /// front turns the next stranger away without asking the core; the paired window, which proves its key in its first
    /// bytes, links all the same. Needs the front, the key file and the logged-on account as [`win11_wss_display_on_the_console_pauses_while_locked_and_the_window_s_rdp_connection_brings_it_back`].
    ///
    /// PARTNERIT_WSS_WIN_HOST=<VM address> PARTNERIT_WSS_WIN_KEY=<file>
    /// cargo test -p partnerit-app --features ui-selftest win11_wss_strangers -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_wss_strangers_at_the_same_address_do_not_keep_the_paired_window_out() {
        let (target, dialer) = win11_target();
        let (key, authority) = win11_load();
        let link = |key: WindowKeyPair| {
            let (target, dialer, authority) = (target.clone(), dialer.clone(), authority.clone());
            async move {
                let hello = WindowHello { id: "w-win11-wss", key: &key, resume: None, desktop: None };
                let t = Instant::now();
                let r = crate::cores::link_wss(&dialer, &target, &authority, &hello).await.map(|(w, end, _)| {
                    end.close();
                    w.core.instance
                });
                (r.map_err(|e| format!("{}: {e}", e.code())), t.elapsed().as_millis())
            }
        };
        let paired = || WindowKeyPair::from_secret_bytes(&key.secret_bytes());
        let (first, ms) = link(paired()).await;
        println!("[win11] the paired window before the strangers: {first:?} after {ms} ms");
        first.expect("the paired window links");
        let mut answers: Vec<(String, u32)> = Vec::new();
        for _ in 0..45 {
            let e = link(WindowKeyPair::generate().unwrap()).await.0.expect_err("a stranger's key");
            match answers.last_mut() {
                Some((last, n)) if *last == e => *n += 1,
                _ => answers.push((e, 1)),
            }
        }
        println!("[win11] 45 strangers: {answers:?}");
        for round in 0..3 {
            let (r, ms) = link(paired()).await;
            println!("[win11] the paired window beside them, {round}: {r:?} after {ms} ms");
            r.expect("the paired window has places of its own");
        }
        let last = link(WindowKeyPair::generate().unwrap()).await.0.expect_err("a stranger's key");
        println!("[win11] one more stranger: {last}");
        assert_eq!(last, answers.last().unwrap().0);
        assert!(answers.len() > 1, "the places of the address were never used up: {answers:?}");
    }

    /// The check of job-4lj.56 on the win11 VM (Windows 11 Pro) over a WSS link, with the account logged on at the
    /// computer's console and the core started there by the front: `tmux_display_run` starts a program on the
    /// account's console desktop, the window's view of it gets pictures, and the program is clicked through the tools;
    /// with the session locked (and, with `PARTNERIT_WSS_WIN_VIRSH`, its password prompt shown at the console) the
    /// tools answer `display_session_disconnected`; the window opens the session over RDP beside the link and the
    /// display comes back; the connection is kept while the display session is in use and ends with it. Needs the
    /// front installed on the VM, the core (built with `test-driver`) installed per user with its WSS switch set, the
    /// key file of `win11_wss_pair`, and the account logged on at the console.
    ///
    /// PARTNERIT_WSS_WIN_HOST=<VM address> PARTNERIT_WSS_WIN_KEY=<file> [PARTNERIT_WSS_WIN_VIRSH=win11]
    /// cargo test -p partnerit-app --features ui-selftest win11_wss_display -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn win11_wss_display_on_the_console_pauses_while_locked_and_the_window_s_rdp_connection_brings_it_back() {
        let host = win11_host();
        let (target, dialer) = win11_target();
        let (key, authority) = win11_load();
        let hello = WindowHello { id: "w-win11-wss", key: &key, resume: None, desktop: None };
        let t = Instant::now();
        let (welcomed, end, _questions) = crate::cores::link_wss(&dialer, &target, &authority, &hello).await.unwrap_or_else(|e| panic!("link: {} {e}", e.code()));
        println!(
            "[win11] linked over WSS after {} ms: transport={} interactive_session={} instance={} host={} account={}",
            t.elapsed().as_millis(),
            welcomed.transport,
            welcomed.interactive_session,
            welcomed.core.instance,
            welcomed.core.host,
            welcomed.core.account
        );
        assert_eq!(welcomed.transport, partnerit_link::Transport::Wss);
        assert!(welcomed.interactive_session, "the front started the core in the account's interactive session");

        // The program on the console's desktop, shown in the window and clicked through the tools.
        let open = win11_tool(&end, "tmux_display_open", json!({})).await;
        assert_eq!(open["is_error"], false, "{open}");
        let name = win11_json(&open)["session"].as_str().expect("the session's name").to_string();
        let run = win11_tool(&end, "tmux_display_run", json!({ "command": WIN11_FORM })).await;
        assert_eq!(run["is_error"], false, "{run}");
        let list = win11_list(&end).await;
        println!("[win11] display_sessions: {list}");
        assert!(win11_wait_state(&end, "active", Duration::from_secs(10)).await, "the console's desktop is shown: {list}");
        let (opened, mut view) = end.view(&crate::rdp_link::tests::win11_raw(&json!({ "session": name, "kind": "display" }))).await.expect("the window opens the display's view");
        let first = tokio::time::timeout(Duration::from_secs(15), view.recv()).await.expect("a picture within 15 s");
        println!("[win11] view opened: {} first item: {}", opened.get(), first.is_some());
        assert!(first.is_some(), "the view's stream carries the console's desktop");
        view.close();
        tokio::time::sleep(Duration::from_secs(4)).await;
        win11_click_through(&end, &name, "console-123").await;

        // The session is locked: Win+L's lock screen, then (at the console) its password prompt.
        let lock_run = win11_tool(&end, "tmux_display_run", json!({ "command": "rundll32.exe user32.dll,LockWorkStation" })).await;
        assert_eq!(lock_run["is_error"], false, "{lock_run}");
        assert!(win11_wait_state(&end, "disconnected", Duration::from_secs(15)).await, "the locked session is reported: {}", win11_list(&end).await);
        win11_refused_disconnected(&end, "the lock screen").await;
        if win11_console_keys(&["KEY_SPACE"]) {
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(win11_wait_state(&end, "disconnected", Duration::from_secs(5)).await, "the password prompt is still locked");
            win11_refused_disconnected(&end, "the password prompt").await;
        }

        // Pro: the window opens the session over RDP beside the WSS link (password typed in the window, nothing shown).
        let (links, dir) = win11_links();
        let (tx, mut events) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
        let windows = WindowsSessions::new(links, Arc::new(move |e, p| drop(tx.send((e.to_string(), p)))));
        let lister: Lister = {
            let end = end.clone();
            Arc::new(move || {
                let end = end.clone();
                Box::pin(async move { Some(win11_call(&end, "display_sessions", json!({})).await.map_err(|e| PageError { code: "call_failed".into(), data: json!({ "detail": e }) })) })
            })
        };
        let rdp = RdpTarget { host: host.clone(), port: RDP_PORT, account: "User".into() };
        let t = Instant::now();
        let state = windows.open(WIN11_CORE, rdp.clone(), lister.clone()).await.unwrap_or_else(|e| panic!("the window's RDP connection: {e:?}"));
        println!("[win11] the window's RDP connection is open after {} ms: {state}", t.elapsed().as_millis());
        assert_eq!(state["state"], "open");
        let again = windows.open(WIN11_CORE, rdp, lister).await.expect("an open connection is kept");
        assert_eq!(again["state"], "open", "a second request keeps the open connection");
        let t = Instant::now();
        loop {
            let shot = win11_tool(&end, "tmux_display_screenshot", json!({})).await;
            if shot["is_error"] == false {
                println!("[win11] the display works again {} ms after the RDP logon", t.elapsed().as_millis());
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(30), "the display came back after the RDP logon: {shot}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(win11_wait_state(&end, "active", Duration::from_secs(5)).await, "the list says active again");
        tokio::time::sleep(Duration::from_secs(2)).await;
        win11_click_through(&end, &name, "over-rdp-456").await;
        tokio::time::sleep(WATCH_EVERY * 3).await;
        assert_eq!(windows.state(WIN11_CORE)["state"], "open", "kept while the display session is in use");

        // The display session ends: the window's RDP connection ends with it (the session stays, disconnected).
        let close = win11_tool(&end, "tmux_display_close", json!({})).await;
        assert_eq!(close["is_error"], false, "{close}");
        let t = Instant::now();
        let mut ended = None;
        while t.elapsed() < WATCH_EVERY * (EMPTY_READS + 3) && ended.is_none() {
            match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
                Ok(Some((_, p))) if p["payload"]["state"] == "closed" => ended = Some(p["payload"].clone()),
                _ => {}
            }
        }
        println!("[win11] the window's RDP connection after the display session closed ({} ms): {ended:?}", t.elapsed().as_millis());
        assert_eq!(ended.as_ref().map(|p| p["reason"].clone()), Some(json!("no_display_sessions")), "the connection ends when no display session needs it");
        assert_eq!(windows.state(WIN11_CORE)["state"], "closed");

        // The core's audit.
        let audit = win11_call(&end, "audit_page", json!({ "limit": 300 })).await.expect("audit_page");
        let records: Vec<Value> = audit["records"].as_array().or_else(|| audit["items"].as_array()).cloned().unwrap_or_default();
        for r in records.iter().filter(|r| r.to_string().contains("display")) {
            println!("[win11] audit: {}", r.to_string().chars().take(300).collect::<String>());
        }
        let text = audit.to_string();
        for want in ["display_program_started", "tmux_display_click", "display_session_disconnected", "clipboard_set"] {
            assert!(text.contains(want), "the core's audit has {want}");
        }
        end.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
