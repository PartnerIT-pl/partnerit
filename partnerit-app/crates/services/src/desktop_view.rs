//! The frame transport shared by the views of remote desktops in the window: the RDP view (`rdp_view.rs`, work
//! package 2.3) and the VNC view (`vnc_view.rs`, work package 3.3) send frames to the page the same way, so they share
//! this part and the page can draw both with one piece of code.
//!
//! What is here: the control messages (the contract is written in `rdp_view.rs`, section "Messages on `onFrame`", and
//! holds for VNC unchanged), the flow control (at most [`WINDOW`] updates unacknowledged per view), the levels of the
//! pictures, the table of the open views of one login ([`Views`]) and the forwarder task that turns a session's damage
//! into messages. What a protocol adds is a [`Source`]: how to read its session's size, damage, pointer and end.
//!
//! What is not here: the user's input (the events differ: RDP sends scan codes, VNC sends keysyms, the browser's
//! events go to the DevTools protocol) and the commands of the page, which are per protocol (`rdp_view_*`,
//! `vnc_view_*`, `web_view_*`).
//!
//! The pictures (work package 9.10c): the forwarder keeps the view's picture in a `partnerit_picture::Encoder`, paints
//! the source's changed rectangles into it and sends only what changed: copies inside the window's picture (a scroll),
//! references to blocks the window holds in its cache, user interfaces losslessly as a palette and deflate, and JPEG
//! only for rectangles of many colours (the message formats are in `crates/picture` and `PROTOCOL.md` 5.4). The window
//! asks for a key picture with the input event `{"type":"refresh"}` when it lost messages ([`Views::refresh`]).
//!
//! The web view (`web_view.rs`, work package 8.3) uses the same forwarder. Its source gives the browser's whole
//! pictures, decoded from PNG; the encoder compares each with the previous one, so a typed character costs its
//! rectangle, not the viewport. The source is told when the page has drawn an update ([`Source::ack_hook`]), so the
//! browser sends the next picture only then.
//!
//! The levels: the link measures how fast updates get through and chooses a level for each view (`partnerit-link`,
//! `pace.rs`); the level is the JPEG quality of the rectangles of many colours ([`QUALITIES`]), and at the two lowest
//! levels the palettes merge close colours too (job-4lj.131). Only those parts of an update follow the level, so the
//! forwarder tells the link the sizes of the levels from the recent shares of JPEG and palette bytes ([`Mix`]). When
//! the link allows a better level than parts of the window's picture were sent at, the forwarder sends them again at
//! its next pointer tick, also when the desktop is still.
//!
//! The pointer message is `{"type":"pointer","x":X,"y":Y,"visible":B}`. RDP reports whether the server hides its
//! pointer; VNC reports `visible` when the server has sent a cursor shape (VNC servers stop drawing the pointer into the
//! frame once the client asks for the shape, so the page draws a marker; the shape itself is not sent yet).

//!
//! A web session's `{"type":"copied"}` says that the person copied text in the page: the page asks for it with
//! `web_clipboard_get` (`clipboard.rs`).
//!
//! The last message is `{"type":"closed","code":"<code>","reason":"<English detail>"}`. The page shows its own text for
//! the `code` (the `reason` is the library's English text, for a detail line or a log). The codes, stable:
//!
//! | code | meaning | produced by |
//! |---|---|---|
//! | `client_disconnected` | the person ended the session from the window | `ClientDisconnect` |
//! | `agent_disconnected` | an agent disconnected the session it opened | `AgentDisconnect` |
//! | `host_refused` | the person did not allow the agent's work on the host the session reached | `Application`, `end_unjudged` of the tools |
//! | `login_ended` | the login ended (logout, revocation, offline grace, expiry) | `Application`, `services::Ending::Login` |
//! | `core_stopped` | the core program stopped | `Application`, `services::Ending::CoreStopped` |
//! | `ended_all` | the person chose "end all" on the core | `Application`, `Services::end_all_work` |
//! | `server_ended` | the server ended the session (no reason, an administrator, a logoff, a time limit, a shutdown, any reason text) | RDP `ServerDisconnect`, `AdminDisconnect`, `AdminLogoff`, `UserLogoff`, `IdleTimeout`, `SessionTimeLimit`, `ServerShutdown`, `ServerReboot`, `ServerReason` |
//! | `taken_over` | another connection took the session over | RDP `OtherConnection` |
//! | `network_lost` | the connection broke or the server stopped answering | RDP `ConnectionLost`, `NotAnswering` |
//! | `connection_closed` | the connection closed and the library cannot say whether the server or the network did | VNC `ConnectionClosed` |
//! | `tunnel_closed` | the SSH tunnel the session ran through ended | `VncSession::ended_with_tunnel`, web `Application` |
//! | `forward_closed` | the forwarded connection of a web session through a cluster or a cloud (kubectl port-forward, Session Manager, IAP, Azure Bastion) ended; the reason names it | web `Application` |
//! | `browser_ended` | the browser of a web session ended by itself (it crashed, was killed, or its pipe broke) | web `BrowserExited` |
//! | `failed` | a protocol error or an engine failure | `Protocol`, VNC `Failed` |
//! | `ended` | the session ended and no reason was recorded | none |

use serde::Serialize;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::ui::{Frame, FrameSink};
use partnerit_picture::Encoder;
use tokio::sync::{watch, Notify, Semaphore};

pub use partnerit_picture::{FLAG_KEY, FLAG_LAST, FORMAT_COPY, FORMAT_JPEG, FORMAT_PALETTE, FORMAT_REF, FORMAT_STORE, HEADER};

/// Updates a view may have unacknowledged (spike 0.7: 3 frames in flight; spike 9.0c: counted by update, the binary
/// messages up to the one flagged last). The link counts the same way (`partnerit_link::VIEW_WINDOW`), and an
/// acknowledgement here counts updates.
pub const WINDOW: usize = 3;
/// The JPEG qualities of the levels, the best first (spike 9.0c: each step saves 11-19 % of a JPEG; 40 would add only
/// 5-6 % over 45). They apply to the rectangles of many colours only.
pub const QUALITIES: [u8; 5] = [85, 75, 65, 55, 45];
/// How often the pointer position is looked at when nothing else changes.
const POINTER_TICK: Duration = Duration::from_millis(100);

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Size { width: u16, height: u16 },
    Pointer { x: u16, y: u16, visible: bool },
    Closed { code: &'static str, reason: String },
    /// The person copied text in the session; the page fetches it (`web_clipboard_get`). Never the text.
    Copied,
}

fn json_message(c: &Control) -> Frame {
    Frame::Json(serde_json::to_string(c).expect("control messages serialize"))
}

/// A changed rectangle of the desktop, RGBA with alpha 255.
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// What a source's damage stream yields: the rectangles that changed, for a desktop of this size.
pub struct Update {
    pub width: u16,
    pub height: u16,
    pub rects: Vec<Rect>,
}

/// The damage of one session; `None` once the session has ended.
pub trait Damage: Send {
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>>;
}

/// A session the view can show: implemented for the RDP and the VNC client's session.
pub trait Source: Send + Sync + 'static {
    fn size(&self) -> (u16, u16);
    fn damage(&self) -> Box<dyn Damage>;
    /// `(x, y, visible)`.
    fn pointer(&self) -> (u16, u16, bool);
    /// How many copies of the person there were, for a source that tells ([`Control::Copied`]); looked at with the pointer.
    fn copies(&self) -> u64 {
        0
    }
    /// Why the session ended, in English, once it has.
    fn end_message(&self) -> Option<String>;
    /// The stable code of the end (see the table at the top), once it has ended.
    fn end_code(&self) -> Option<&'static str>;
    /// Called once the damage stream has ended and before [`Source::end_message`] and [`Source::end_code`]: a source that
    /// learns why it ended a moment later waits here, for a bounded time.
    fn settled(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
    /// Called with the number of updates the page has drawn (never more than are unacknowledged), so a source with a
    /// flow control of its own (the browser's screencast, one picture an update) can go on. RDP and VNC need nothing.
    fn ack_hook(&self) -> Option<AckHook> {
        None
    }
}

/// What a source does when the page has drawn `count` updates.
pub type AckHook = Box<dyn Fn(usize) + Send + Sync>;

/// The code of an RDP session's end.
pub fn rdp_end_code(r: &partnerit_rdp::EndReason) -> &'static str {
    use partnerit_rdp::EndReason as R;
    match r {
        R::ClientDisconnect => "client_disconnected",
        R::AgentDisconnect => "agent_disconnected",
        R::Application { code, .. } => code,
        R::OtherConnection => "taken_over",
        R::ServerDisconnect
        | R::AdminDisconnect
        | R::AdminLogoff
        | R::UserLogoff
        | R::IdleTimeout
        | R::SessionTimeLimit
        | R::ServerShutdown
        | R::ServerReboot
        | R::ServerReason(_) => "server_ended",
        R::ConnectionLost(_) | R::NotAnswering(_) => "network_lost",
        R::Protocol(_) => "failed",
    }
}

/// The code of a VNC session's end.
pub fn vnc_end_code(r: &partnerit_vnc::EndReason) -> &'static str {
    use partnerit_vnc::EndReason as R;
    match r {
        R::ClientDisconnect => "client_disconnected",
        R::AgentDisconnect => "agent_disconnected",
        R::Application { code, .. } => code,
        R::ConnectionClosed => "connection_closed",
        R::Failed(_) | R::Protocol(_) => "failed",
    }
}

impl Source for Arc<partnerit_rdp::Session> {
    fn size(&self) -> (u16, u16) {
        partnerit_rdp::Session::size(self)
    }
    fn damage(&self) -> Box<dyn Damage> {
        struct D(partnerit_rdp::DamageStream);
        impl Damage for D {
            fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
                Box::pin(async move {
                    let u = self.0.next().await?;
                    let rects = u.regions.into_iter().map(|r| Rect { x: r.x, y: r.y, width: r.width, height: r.height, rgba: r.rgba }).collect();
                    Some(Update { width: u.width, height: u.height, rects })
                })
            }
        }
        Box::new(D(partnerit_rdp::Session::damage(self)))
    }
    fn pointer(&self) -> (u16, u16, bool) {
        let p = partnerit_rdp::Session::pointer(self);
        (p.x, p.y, p.visible)
    }
    fn end_message(&self) -> Option<String> {
        partnerit_rdp::Session::end_reason(self).map(|r| r.message())
    }
    fn end_code(&self) -> Option<&'static str> {
        partnerit_rdp::Session::end_reason(self).map(|r| rdp_end_code(&r))
    }
}

impl Source for Arc<partnerit_vnc::Session> {
    fn size(&self) -> (u16, u16) {
        partnerit_vnc::Session::size(self)
    }
    fn damage(&self) -> Box<dyn Damage> {
        struct D(partnerit_vnc::DamageStream);
        impl Damage for D {
            fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
                Box::pin(async move {
                    let u = self.0.next().await?;
                    let rects = u.regions.into_iter().map(|r| Rect { x: r.x, y: r.y, width: r.width, height: r.height, rgba: r.rgba }).collect();
                    Some(Update { width: u.width, height: u.height, rects })
                })
            }
        }
        Box::new(D(partnerit_vnc::Session::damage(self)))
    }
    fn pointer(&self) -> (u16, u16, bool) {
        let p = partnerit_vnc::Session::pointer(self);
        (p.x, p.y, p.shape.is_some())
    }
    fn end_message(&self) -> Option<String> {
        partnerit_vnc::Session::end_reason(self).map(|r| r.message())
    }
    fn end_code(&self) -> Option<&'static str> {
        partnerit_vnc::Session::end_reason(self).map(|r| vnc_end_code(&r))
    }
}

/// A VNC session of the tools, which knows whether its SSH tunnel ended it.
pub struct VncSource {
    session: Arc<partnerit_vnc_tools::VncSession>,
    /// Why the tunnel ended, when it ended the session.
    tunnel: Option<String>,
}

impl VncSource {
    pub fn new(session: Arc<partnerit_vnc_tools::VncSession>) -> VncSource {
        VncSource { session, tunnel: None }
    }
}

impl Source for VncSource {
    fn size(&self) -> (u16, u16) {
        Source::size(self.session.vnc())
    }
    fn damage(&self) -> Box<dyn Damage> {
        Source::damage(self.session.vnc())
    }
    fn pointer(&self) -> (u16, u16, bool) {
        Source::pointer(self.session.vnc())
    }
    fn settled(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { self.tunnel = self.session.ended_with_tunnel().await })
    }
    fn end_message(&self) -> Option<String> {
        self.tunnel.clone().or_else(|| Source::end_message(self.session.vnc()))
    }
    fn end_code(&self) -> Option<&'static str> {
        if self.tunnel.is_some() {
            return Some("tunnel_closed");
        }
        Source::end_code(self.session.vnc())
    }
}

/// The page's open view.
struct PageView {
    window: Arc<Semaphore>,
    on_ack: Option<Arc<AckHook>>,
    /// Wakes the forwarder to send a key picture.
    refresh: Arc<Notify>,
    /// Dropping it ends the forwarder.
    _cancel: watch::Sender<()>,
}

/// The open views of one login and one protocol.
#[derive(Default)]
pub struct Views {
    open: Mutex<BTreeMap<u64, PageView>>,
    next: AtomicU64,
}

/// What `rdp_view_open` and `vnc_view_open` return.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewOpened {
    pub view: u64,
    pub width: u16,
    pub height: u16,
    /// `agent` (view only) or `user`.
    pub control: &'static str,
}

impl Views {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, PageView>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Starts sending the session's desktop to `channel`.
    pub fn open<S: Source>(&self, session: S, paused: bool, channel: Arc<dyn FrameSink>) -> ViewOpened {
        let view = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let window = Arc::new(Semaphore::new(WINDOW));
        let (cancel, cancelled) = watch::channel(());
        let (width, height) = session.size();
        let on_ack = session.ack_hook().map(Arc::new);
        let refresh = Arc::new(Notify::new());
        let task = Forward { channel, window: window.clone(), on_ack: on_ack.clone(), refresh: refresh.clone(), cancelled };
        crate::rt::spawn(task.run(session));
        self.lock().insert(view, PageView { window, on_ack, refresh, _cancel: cancel });
        ViewOpened { view, width, height, control: if paused { "user" } else { "agent" } }
    }

    /// `count` updates were drawn (the link's `Released`). The window never grows past [`WINDOW`], whatever is claimed.
    pub fn ack(&self, view: u64, count: u32) {
        if let Some(v) = self.lock().get(&view) {
            let room = WINDOW.saturating_sub(v.window.available_permits());
            let n = (count as usize).min(room);
            v.window.add_permits(n);
            if let (Some(hook), true) = (&v.on_ack, n > 0) {
                hook(n);
            }
        }
    }

    /// The window asks for a key picture (it lost messages, or could not draw one): the next update draws the whole
    /// desktop without using what the window held.
    pub fn refresh(&self, view: u64) {
        if let Some(v) = self.lock().get(&view) {
            v.refresh.notify_one();
        }
    }

    pub fn close(&self, view: u64) {
        self.lock().remove(&view);
    }

    /// The end of the login.
    pub fn close_all(&self) {
        self.lock().clear();
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.lock().len()
    }
}

/// The relative size of an update's JPEG part at each of [`QUALITIES`] (spike 9.0c, RDP scrolling: 187, 152, 132, 116,
/// 105 KB).
pub const QUALITY_SIZES: [f64; 5] = [1.0, 0.81, 0.70, 0.62, 0.56];
/// The level a view starts at: quality 65 (spike 9.0c: a whole desktop at quality 85 takes 0.9-1.04 s at 2 Mbit/s).
/// The link raises it within a second when it carries more (`partnerit-link`, `pace.rs`).
pub const START_LEVEL: usize = 2;

/// The relative size of an update's palette part at each of [`QUALITIES`] (job-4lj.131): the palettes are as at the
/// best level down to the start level, and merge close colours at the two lower levels (`partnerit-picture`,
/// `coarseness`). Measured on the recorded scenes of the 9.10d spike, plain and themed desktops: the palette bytes at
/// quality 55 and 45 were 38-50 % and 30-45 % of those at quality 85, 47 % and 40 % over all scenes.
pub const PALETTE_SIZES: [f64; 5] = [1.0, 1.0, 1.0, 0.47, 0.40];

/// The shares of JPEG and palette bytes in a view's recent updates, and the sizes of the levels they give the link:
/// only those parts of an update change with the level (spike 9.10b: "the size ratios given to adapt must come from the
/// mixed sizes"). Until the first update the sizes are JPEG's alone, as in 9.10.
#[derive(Debug)]
pub struct Mix {
    jpeg: f64,
    palette: f64,
    all: f64,
    /// The shares the link was told last: JPEG, palettes.
    told: (f64, f64),
}

/// How much each update's weight fades: about the last ten updates count.
const MIX_FADE: f64 = 0.9;
/// The change of the share that is worth telling the link.
const MIX_STEP: f64 = 0.05;

impl Default for Mix {
    fn default() -> Self {
        Mix { jpeg: 0.0, palette: 0.0, all: 0.0, told: (1.0, 0.0) }
    }
}

impl Mix {
    /// An update of `bytes` with `jpeg` bytes of JPEG and `palette` bytes of palettes; the levels' sizes when they moved
    /// enough to tell the link.
    pub fn add(&mut self, jpeg: usize, palette: usize, bytes: usize) -> Option<Vec<f64>> {
        self.jpeg = self.jpeg * MIX_FADE + jpeg as f64;
        self.palette = self.palette * MIX_FADE + palette as f64;
        self.all = self.all * MIX_FADE + bytes as f64;
        if self.all <= 0.0 {
            return None;
        }
        let share = (self.jpeg / self.all, self.palette / self.all);
        if (share.0 - self.told.0).abs() < MIX_STEP && (share.1 - self.told.1).abs() < MIX_STEP {
            return None;
        }
        self.told = share;
        Some(Mix::sizes(share.0, share.1))
    }

    /// The levels' sizes when `jpeg` of an update is JPEG and `palette` of it palettes.
    pub fn sizes(jpeg: f64, palette: f64) -> Vec<f64> {
        QUALITY_SIZES.iter().zip(PALETTE_SIZES).map(|(q, p)| 1.0 - jpeg - palette + jpeg * q + palette * p).collect()
    }
}

/// The forwarder of one view: sends the desktop's changes until the session ends, the page goes, or the view is
/// closed. Each update with something to send takes one place of the window; its rectangles of many colours are
/// encoded at the level the link chose.
struct Forward {
    channel: Arc<dyn FrameSink>,
    window: Arc<Semaphore>,
    on_ack: Option<Arc<AckHook>>,
    refresh: Arc<Notify>,
    cancelled: watch::Receiver<()>,
}

impl Forward {
    async fn run<S: Source>(mut self, mut session: S) {
        let ch = self.channel.clone();
        ch.adapt(QUALITY_SIZES.to_vec(), START_LEVEL);
        let mut level = START_LEVEL;
        let mut mix = Mix::default();
        let mut stream = session.damage();
        let mut size = (0u16, 0u16);
        let mut encoder: Option<Box<Encoder>> = None;
        let mut pointer: Option<(u16, u16, bool)> = None;
        let mut copies = session.copies();
        let mut tick = tokio::time::interval(POINTER_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let send_pointer = |pointer: &mut Option<(u16, u16, bool)>| -> bool {
            let now = session.pointer();
            if *pointer != Some(now) {
                *pointer = Some(now);
                return ch.send(json_message(&Control::Pointer { x: now.0, y: now.1, visible: now.2 })).is_ok();
            }
            true
        };
        loop {
            // A source's update, or a key the window asked for.
            let update: Option<Update> = tokio::select! {
                _ = self.cancelled.changed() => return,
                _ = tick.tick() => {
                    if !send_pointer(&mut pointer) {
                        return;
                    }
                    let now = session.copies();
                    if std::mem::replace(&mut copies, now) != now && ch.send(json_message(&Control::Copied)).is_err() {
                        return;
                    }
                    // The link may allow a better level than the one the window's picture was sent at in part: an
                    // update at it sharpens that part, also on a still desktop (job-4lj.131).
                    let now = ch.level().map_or(level, |l| l.min(QUALITIES.len() - 1));
                    if !encoder.as_ref().is_some_and(|e| e.coarser_than(QUALITIES[now])) {
                        continue;
                    }
                    None
                }
                _ = self.refresh.notified() => {
                    if let Some(e) = encoder.as_mut() {
                        e.request_key();
                    }
                    None
                }
                u = stream.next() => match u {
                    Some(u) => Some(u),
                    None => {
                        tokio::select! {
                            _ = self.cancelled.changed() => return,
                            () = session.settled() => {}
                        }
                        let reason = session.end_message().unwrap_or_else(|| "the session ended".into());
                        let code = session.end_code().unwrap_or("ended");
                        let _ = ch.send(json_message(&Control::Closed { code, reason }));
                        return;
                    }
                },
            };
            let frames = usize::from(update.is_some());
            if let Some(update) = update {
                if (update.width, update.height) != size {
                    size = (update.width, update.height);
                    if ch.send(json_message(&Control::Size { width: size.0, height: size.1 })).is_err() {
                        return;
                    }
                    match encoder.as_mut() {
                        Some(e) => e.resize(size.0, size.1),
                        None => encoder = Some(Box::new(Encoder::new(size.0, size.1))),
                    }
                }
                if let Some(e) = encoder.as_mut() {
                    for r in &update.rects {
                        e.paint(r.x, r.y, r.width, r.height, &r.rgba);
                    }
                }
            }
            let Some(e) = encoder.take() else { continue };
            let now = ch.level().map_or(level, |l| l.min(QUALITIES.len() - 1));
            if !e.pending() && !e.coarser_than(QUALITIES[now]) {
                encoder = Some(e);
                continue;
            }
            tokio::select! {
                _ = self.cancelled.changed() => return,
                permit = self.window.acquire() => match permit {
                    Ok(p) => p.forget(),
                    Err(_) => return,
                },
            }
            if let Some(l) = ch.level() {
                level = l.min(QUALITIES.len() - 1);
            }
            let quality = QUALITIES[level];
            let (e, out) = match tokio::task::spawn_blocking(move || {
                let mut e = e;
                let out = e.encode(quality);
                (e, out)
            })
            .await
            {
                Ok(r) => r,
                Err(_) => return,
            };
            encoder = Some(e);
            if out.messages.is_empty() {
                // Nothing changed after all (a redraw of the same pixels): the place goes back, and a source that
                // waits for the page's acknowledgement (the browser) may go on.
                self.window.add_permits(1);
                if let (Some(hook), true) = (&self.on_ack, frames > 0) {
                    hook(frames);
                }
            } else {
                if let Some(sizes) = mix.add(out.jpeg_bytes, out.palette_bytes, out.bytes) {
                    ch.level_sizes(sizes);
                }
                for m in out.messages {
                    if ch.send(Frame::Raw(m)).is_err() {
                        return;
                    }
                }
            }
            if !send_pointer(&mut pointer) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_picture::{Decoder, Header};
    use std::time::Duration;

    /// A source of `n` updates of five 32 x 32 rectangles each, then nothing. `noise`: the rectangles are noise (JPEG),
    /// else flat colours 12 apart in red (a palette, exact down to the start level, merged at the coarse levels);
    /// `still`: every update after the first repaints the same pixels. It counts the updates the page drew, as the
    /// browser's screencast does.
    struct Fake {
        n: usize,
        noise: bool,
        still: bool,
        drawn: Arc<Mutex<usize>>,
        copies: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Source for Fake {
        fn size(&self) -> (u16, u16) {
            (320, 32)
        }
        fn damage(&self) -> Box<dyn Damage> {
            struct D {
                left: usize,
                k: u32,
                noise: bool,
                still: bool,
            }
            impl Damage for D {
                fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
                    Box::pin(async move {
                        if self.left == 0 {
                            return std::future::pending().await;
                        }
                        self.left -= 1;
                        if !self.still {
                            self.k += 1;
                        }
                        let (k, noise) = (self.k, self.noise);
                        let px = move |i: u16| -> Vec<u8> {
                            if noise {
                                (0..32 * 32 * 4u32).map(|p| (p.wrapping_mul(2_654_435_761).wrapping_add(u32::from(i) * 97 + k * 7919) >> 13) as u8).collect()
                            } else {
                                [(i * 12) as u8, (k * 30) as u8, 7, 255].repeat(32 * 32)
                            }
                        };
                        let rects = (0..5).map(|i| Rect { x: i * 32, y: 0, width: 32, height: 32, rgba: px(i) }).collect();
                        Some(Update { width: 320, height: 32, rects })
                    })
                }
            }
            Box::new(D { left: self.n, k: 0, noise: self.noise, still: self.still })
        }
        fn pointer(&self) -> (u16, u16, bool) {
            (0, 0, false)
        }
        fn copies(&self) -> u64 {
            self.copies.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn end_message(&self) -> Option<String> {
            None
        }
        fn end_code(&self) -> Option<&'static str> {
            None
        }
        fn ack_hook(&self) -> Option<AckHook> {
            let drawn = self.drawn.clone();
            Some(Box::new(move |n| *drawn.lock().unwrap() += n))
        }
    }

    fn fake(n: usize, noise: bool, still: bool) -> (Fake, Arc<Mutex<usize>>) {
        let drawn = Arc::new(Mutex::new(0));
        (Fake { n, noise, still, drawn: drawn.clone(), copies: Default::default() }, drawn)
    }

    /// A sink that records the binary messages and answers the level it is told.
    #[derive(Default)]
    struct Sink {
        raw: Mutex<Vec<Vec<u8>>>,
        json: Mutex<Vec<String>>,
        adapted: Mutex<Option<(usize, usize)>>,
        sizes: Mutex<Vec<Vec<f64>>>,
        level: Mutex<Option<usize>>,
    }

    impl FrameSink for Sink {
        fn send(&self, frame: Frame) -> Result<(), crate::ui::SinkClosed> {
            match frame {
                Frame::Raw(b) => self.raw.lock().unwrap().push(b),
                Frame::Json(j) => self.json.lock().unwrap().push(j),
            }
            Ok(())
        }
        fn adapt(&self, sizes: Vec<f64>, start: usize) {
            *self.adapted.lock().unwrap() = Some((sizes.len(), start));
        }
        fn level_sizes(&self, sizes: Vec<f64>) {
            self.sizes.lock().unwrap().push(sizes);
        }
        fn level(&self) -> Option<usize> {
            *self.level.lock().unwrap()
        }
    }

    impl Sink {
        fn messages(&self) -> Vec<Vec<u8>> {
            self.raw.lock().unwrap().clone()
        }
    }

    fn updates(raw: &[Vec<u8>]) -> usize {
        raw.iter().filter(|m| m[1] & FLAG_LAST != 0).count()
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    #[tokio::test]
    async fn a_copy_is_told_once_and_not_to_a_view_opened_later() {
        let views = Views::default();
        let (source, _) = fake(1, false, false);
        let copies = source.copies.clone();
        copies.store(4, std::sync::atomic::Ordering::SeqCst);
        let sink = Arc::new(Sink::default());
        let opened = views.open(source, false, sink.clone());
        let told = || sink.json.lock().unwrap().iter().filter(|j| *j == r#"{"type":"copied"}"#).count();
        settle().await;
        assert_eq!(told(), 0, "copies made before the view was opened");
        copies.store(5, std::sync::atomic::Ordering::SeqCst);
        settle().await;
        assert_eq!(told(), 1);
        views.close(opened.view);
    }

    #[tokio::test]
    async fn the_window_counts_updates_and_the_level_sets_the_jpeg_quality() {
        let views = Views::default();
        let sink = Arc::new(Sink::default());
        let opened = views.open(fake(5, true, false).0, false, sink.clone());
        settle().await;
        assert_eq!(*sink.adapted.lock().unwrap(), Some((QUALITIES.len(), START_LEVEL)), "the sink learns the levels");
        let raw = sink.messages();
        assert_eq!(updates(&raw), 3, "three updates go before an acknowledgement");
        assert_eq!(raw[0][1] & FLAG_KEY, FLAG_KEY, "the first update is a key");
        assert!(raw.iter().any(|m| m[0] == FORMAT_JPEG), "noise goes as JPEG");
        let jpeg = |raw: &[Vec<u8>]| raw.iter().rev().find(|m| m[0] == FORMAT_JPEG).map(Vec::len).unwrap();
        let at65 = jpeg(&raw);
        // The link chose the lowest level: the next update's JPEG is encoded at quality 45.
        *sink.level.lock().unwrap() = Some(QUALITIES.len() - 1);
        views.ack(opened.view, 1);
        settle().await;
        let raw = sink.messages();
        assert_eq!(updates(&raw), 4);
        assert!(jpeg(&raw) < at65, "quality 45 is smaller than 65: {} {at65}", jpeg(&raw));
        views.close(opened.view);
    }

    #[tokio::test]
    async fn a_picture_sent_coarse_sharpens_when_the_link_allows_a_better_level() {
        let views = Views::default();
        let sink = Arc::new(Sink::default());
        *sink.level.lock().unwrap() = Some(QUALITIES.len() - 1);
        let opened = views.open(fake(1, false, false).0, false, sink.clone());
        settle().await;
        let mut exact = vec![0u8; 320 * 32 * 4];
        for (n, p) in exact.chunks_exact_mut(4).enumerate() {
            let x = n % 320;
            p.copy_from_slice(&if x < 160 { [(x / 32 * 12) as u8, 30, 7, 255] } else { [0, 0, 0, 255] });
        }
        let mut dec = Decoder::new();
        let raw = sink.messages();
        assert_eq!(updates(&raw), 1);
        for m in &raw {
            dec.apply(m).unwrap();
        }
        assert_ne!(dec.pixels(), &exact[..], "at quality 45 close colours merge");
        // Still at the lowest level: nothing more goes.
        settle().await;
        assert_eq!(sink.messages().len(), raw.len());
        // The link allows the best level: the forwarder sharpens the picture on its own, the source being still.
        *sink.level.lock().unwrap() = Some(0);
        settle().await;
        let more = sink.messages();
        assert_eq!(updates(&more), 2, "one update sharpens it");
        for m in &more[raw.len()..] {
            dec.apply(m).unwrap();
        }
        assert_eq!(dec.pixels(), &exact[..], "exact at the best level");
        settle().await;
        assert_eq!(sink.messages().len(), more.len(), "and then nothing more");
        views.close(opened.view);
    }

    #[tokio::test]
    async fn an_update_without_change_gives_its_place_back_and_lets_the_source_go_on() {
        let views = Views::default();
        let sink = Arc::new(Sink::default());
        let (source, drawn) = fake(10, false, true);
        let opened = views.open(source, false, sink.clone());
        settle().await;
        assert_eq!(updates(&sink.messages()), 1, "only the first picture goes");
        assert_eq!(*drawn.lock().unwrap(), 9, "the nine repaints count as drawn at once");
        // Two places are free, and the first one comes back with its acknowledgement.
        views.ack(opened.view, 1);
        assert_eq!(*drawn.lock().unwrap(), 10);
        views.close(opened.view);
    }

    #[tokio::test]
    async fn the_window_can_ask_for_a_key() {
        let views = Views::default();
        let sink = Arc::new(Sink::default());
        let opened = views.open(fake(2, false, false).0, false, sink.clone());
        settle().await;
        let mut dec = Decoder::new();
        let raw = sink.messages();
        assert_eq!(updates(&raw), 2);
        for m in &raw {
            dec.apply(m).unwrap();
        }
        views.ack(opened.view, 2);
        views.refresh(opened.view);
        settle().await;
        let raw = sink.messages();
        assert_eq!(updates(&raw), 3, "a key went without a new picture of the source");
        let first = raw.iter().enumerate().skip(1).find(|(_, m)| Header::parse(m).unwrap().key()).map(|(i, _)| i).expect("a second key");
        let mut fresh = Decoder::new();
        for m in &raw[first..] {
            fresh.apply(m).unwrap();
        }
        assert_eq!(fresh.pixels(), dec.pixels(), "the key alone draws the picture");
        views.close(opened.view);
    }

    #[test]
    fn the_levels_sizes_follow_the_share_of_jpeg() {
        let mut m = Mix::default();
        let fixed = m.add(0, 0, 10_000).expect("from JPEG alone to none: worth telling");
        assert_eq!(fixed, vec![1.0; 5], "copies and references do not change with the level");
        assert_eq!(m.add(0, 0, 10_000), None, "no change, nothing to tell");
        let mut half = None;
        for _ in 0..40 {
            half = m.add(5_000, 0, 10_000).or(half);
        }
        let half = half.expect("the share moved to a half");
        assert!((half[4] - (0.5 + 0.5 * QUALITY_SIZES[4])).abs() < 0.03, "{half:?}");
        assert_eq!(Mix::sizes(1.0, 0.0), QUALITY_SIZES.to_vec());
        // Palettes get smaller only at the coarse levels (job-4lj.131).
        let palettes = Mix::sizes(0.0, 1.0);
        assert_eq!(palettes, PALETTE_SIZES.to_vec());
        assert_eq!(palettes[..=START_LEVEL], [1.0; START_LEVEL + 1]);
        let mut text = None;
        for _ in 0..40 {
            text = m.add(0, 8_000, 10_000).or(text);
        }
        let text = text.expect("the palettes' share moved");
        assert!((text[4] - (0.2 + 0.8 * PALETTE_SIZES[4])).abs() < 0.03, "{text:?}");
    }

    #[test]
    fn rdp_end_reasons_map_to_stable_codes() {
        use partnerit_rdp::EndReason as R;
        let cases = [
            (R::ClientDisconnect, "client_disconnected"),
            (R::AgentDisconnect, "agent_disconnected"),
            (R::Application { code: "login_ended", text: "the user logged out".into() }, "login_ended"),
            (R::Application { code: "core_stopped", text: "core_stopped".into() }, "core_stopped"),
            (R::OtherConnection, "taken_over"),
            (R::ServerDisconnect, "server_ended"),
            (R::AdminDisconnect, "server_ended"),
            (R::AdminLogoff, "server_ended"),
            (R::UserLogoff, "server_ended"),
            (R::IdleTimeout, "server_ended"),
            (R::SessionTimeLimit, "server_ended"),
            (R::ServerShutdown, "server_ended"),
            (R::ServerReboot, "server_ended"),
            (R::ServerReason("x".into()), "server_ended"),
            (R::ConnectionLost("reset".into()), "network_lost"),
            (R::NotAnswering(Duration::from_secs(5)), "network_lost"),
            (R::Protocol("x".into()), "failed"),
        ];
        for (reason, code) in cases {
            assert_eq!(rdp_end_code(&reason), code, "{reason:?}");
        }
    }

    #[test]
    fn vnc_end_reasons_map_to_stable_codes() {
        use partnerit_vnc::EndReason as R;
        let cases = [
            (R::ClientDisconnect, "client_disconnected"),
            (R::AgentDisconnect, "agent_disconnected"),
            (R::Application { code: "login_ended", text: "the user's access was revoked".into() }, "login_ended"),
            (R::Application { code: "core_stopped", text: "core_stopped".into() }, "core_stopped"),
            (R::ConnectionClosed, "connection_closed"),
            (R::Failed("x".into()), "failed"),
            (R::Protocol("x".into()), "failed"),
        ];
        for (reason, code) in cases {
            assert_eq!(vnc_end_code(&reason), code, "{reason:?}");
        }
    }

    #[test]
    fn the_closed_message_carries_code_and_reason() {
        let Frame::Json(j) = json_message(&Control::Closed { code: "server_ended", reason: "r".into() }) else { panic!() };
        assert_eq!(j, r#"{"type":"closed","code":"server_ended","reason":"r"}"#);
    }
}
