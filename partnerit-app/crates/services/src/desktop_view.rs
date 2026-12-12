//! The frame transport shared by the views of remote desktops in the window: the RDP view (`rdp_view.rs`, work
//! package 2.3) and the VNC view (`vnc_view.rs`, work package 3.3) send frames to the page the same way, so they share
//! this part and the page can draw both with one piece of code.
//!
//! What is here: the binary message format and the control messages (the contract is written in `rdp_view.rs`, section
//! "Messages on `onFrame`", and holds for VNC unchanged), the flow control (at most [`WINDOW`] updates
//! unacknowledged per view), the levels of the pictures, the table of the open views of one login ([`Views`]) and the forwarder task that turns a
//! session's damage into messages. What a protocol adds is a [`Source`]: how to read its session's size, damage,
//! pointer and end.
//!
//! What is not here: the user's input (the events differ: RDP sends scan codes, VNC sends keysyms, the browser's
//! events go to the DevTools protocol) and the commands of the page, which are per protocol (`rdp_view_*`,
//! `vnc_view_*`, `web_view_*`).
//!
//! The web view (`web_view.rs`, work package 8.3) uses the same messages. Its source gives whole JPEG pictures that
//! the browser already encoded: a rectangle with `jpeg` set goes to the page as it is, in one message
//! ([`FORMAT_JPEG`], the rectangle covering the picture), and the source is told when the page has drawn a picture
//! ([`Source::ack_hook`]), so the browser sends the next picture only then. On a slow link its pictures may be smaller
//! than the rectangle (the browser scales them down, `web_view.rs`); the page draws a JPEG scaled to its rectangle.
//!
//! The levels: the link measures how fast updates get through and chooses a level for each view (`partnerit-link`,
//! `pace.rs`); RDP, VNC and display views encode their rectangles at the level's JPEG quality ([`QUALITIES`]), the web
//! view changes its screencast ([`Source::set_level`]).
//!
//! The pointer message is `{"type":"pointer","x":X,"y":Y,"visible":B}`. RDP reports whether the server hides its
//! pointer; VNC reports `visible` when the server has sent a cursor shape (VNC servers stop drawing the pointer into the
//! frame once the client asks for the shape, so the page draws a marker; the shape itself is not sent yet).

//!
//! The last message is `{"type":"closed","code":"<code>","reason":"<English detail>"}`. The page shows its own text for
//! the `code` (the `reason` is the library's English text, for a detail line or a log). The codes, stable:
//!
//! | code | meaning | produced by |
//! |---|---|---|
//! | `client_disconnected` | this application ended the session (the user's Disconnect or an agent's disconnect: the client libraries do not tell them apart) | RDP and VNC `ClientDisconnect`, web `Closed` |
//! | `login_ended` | the login ended (logout, revocation, offline grace, expiry) | `EndAll` with any text but the window's |
//! | `window_closed` | the application window was closed | `EndAll("the application window was closed")` |
//! | `server_ended` | the server ended the session (no reason, an administrator, a logoff, a time limit, a shutdown, any reason text) | RDP `ServerDisconnect`, `AdminDisconnect`, `AdminLogoff`, `UserLogoff`, `IdleTimeout`, `SessionTimeLimit`, `ServerShutdown`, `ServerReboot`, `ServerReason` |
//! | `taken_over` | another connection took the session over | RDP `OtherConnection` |
//! | `network_lost` | the connection broke or the server stopped answering | RDP `ConnectionLost`, `NotAnswering` |
//! | `connection_closed` | the connection closed and the library cannot say whether the server or the network did; this includes a dying SSH tunnel (there is no separate `tunnel_closed`: the VNC library sees only a closed stream) | VNC `ConnectionClosed` |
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
use tokio::sync::{watch, Semaphore};

/// Updates a view may have unacknowledged (spike 0.7: 3 frames in flight; spike 9.0c: counted by update, the binary
/// messages up to the one flagged last, since a VNC update is often five rectangles). The link counts the same way
/// (`partnerit_link::VIEW_WINDOW`), and an acknowledgement here counts updates.
pub const WINDOW: usize = 3;
/// Bytes of the header of a binary message.
pub const HEADER: usize = 16;
pub const FORMAT_RAW: u8 = 1;
pub const FORMAT_JPEG: u8 = 2;
/// Flag of the last rectangle of an update.
pub const FLAG_LAST: u8 = 1;
/// The largest rectangle sent raw: 16 x 16 pixels, 1 KiB. Above it a JPEG is smaller (spike 9.0c: a typed character's
/// rectangle was 4.1 KB raw and 1.1 KB as JPEG).
pub const RAW_MAX_PIXELS: usize = 16 * 16;
/// The JPEG qualities of the levels of an RDP, VNC or display view, the best first (spike 9.0c: each step saves 11-19 %
/// of an update; 40 would add only 5-6 % over 45).
pub const QUALITIES: [u8; 5] = [85, 75, 65, 55, 45];
/// The relative size of an update at each of [`QUALITIES`] (spike 9.0c, RDP scrolling: 187, 152, 132, 116, 105 KB).
pub const QUALITY_SIZES: [f64; 5] = [1.0, 0.81, 0.70, 0.62, 0.56];
/// The level a view starts at: quality 65 (spike 9.0c: a whole desktop at quality 85 takes 0.9-1.04 s at 2 Mbit/s).
/// The link raises it within a second when it carries more (`partnerit-link`, `pace.rs`).
pub const START_LEVEL: usize = 2;
/// How often the pointer position is looked at when nothing else changes.
const POINTER_TICK: Duration = Duration::from_millis(100);

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Size { width: u16, height: u16 },
    Pointer { x: u16, y: u16, visible: bool },
    Closed { code: &'static str, reason: String },
}

fn json_message(c: &Control) -> Frame {
    Frame::Json(serde_json::to_string(c).expect("control messages serialize"))
}

/// A changed rectangle of the desktop, RGBA with alpha 255, or a JPEG picture the source already has.
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    /// The pixels; empty when `jpeg` is set.
    pub rgba: Vec<u8>,
    /// The rectangle as a baseline JPEG, sent to the page as it is (the web view: the browser's screencast).
    pub jpeg: Option<Vec<u8>>,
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
    /// Why the session ended, in English, once it has.
    fn end_message(&self) -> Option<String>;
    /// The stable code of the end (see the table at the top), once it has ended.
    fn end_code(&self) -> Option<&'static str>;
    /// Called with the number of updates the page has drawn (never more than are unacknowledged), so a source with a
    /// flow control of its own (the browser's screencast, one picture an update) can go on. RDP and VNC need nothing.
    fn ack_hook(&self) -> Option<AckHook> {
        None
    }
    /// The relative size of an update at each of the source's levels, the best first. RDP and VNC: the JPEG
    /// [`QUALITIES`] the forwarder encodes at.
    fn levels(&self) -> Vec<f64> {
        QUALITY_SIZES.to_vec()
    }
    /// The link chose another level. A source whose pictures are encoded elsewhere (the browser's screencast) changes
    /// its encoding; RDP and VNC need nothing (the forwarder encodes at the level's quality).
    fn set_level(&self, _level: usize) {}
}

/// What a source does when the page has drawn `count` updates.
pub type AckHook = Box<dyn Fn(usize) + Send + Sync>;

/// The text `Services::close_blocking` gives when the window closes: the one `EndAll` text that is not a login's end.
const WINDOW_CLOSED_TEXT: &str = "the application window was closed";

fn end_all_code(text: &str) -> &'static str {
    if text == WINDOW_CLOSED_TEXT {
        "window_closed"
    } else {
        "login_ended"
    }
}

/// The code of an RDP session's end.
pub fn rdp_end_code(r: &partnerit_rdp::EndReason) -> &'static str {
    use partnerit_rdp::EndReason as R;
    match r {
        R::ClientDisconnect => "client_disconnected",
        R::EndAll(t) => end_all_code(t),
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
        R::EndAll(t) => end_all_code(t),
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
                    let rects = u.regions.into_iter().map(|r| Rect { x: r.x, y: r.y, width: r.width, height: r.height, rgba: r.rgba, jpeg: None }).collect();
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
                    let rects = u.regions.into_iter().map(|r| Rect { x: r.x, y: r.y, width: r.width, height: r.height, rgba: r.rgba, jpeg: None }).collect();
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

/// One rectangle that is already a JPEG as a binary message.
pub fn encode_jpeg_rect(x: u16, y: u16, width: u16, height: u16, jpeg: &[u8], desktop: (u16, u16), last: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + jpeg.len());
    out.extend_from_slice(&[0u8; HEADER]);
    out.extend_from_slice(jpeg);
    out[0] = FORMAT_JPEG;
    out[1] = if last { FLAG_LAST } else { 0 };
    for (i, v) in [x, y, width, height, desktop.0, desktop.1, 0].into_iter().enumerate() {
        out[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// One rectangle as a binary message: the header, then the pixels raw (at most [`RAW_MAX_PIXELS`]) or as a JPEG of
/// `quality`.
#[allow(clippy::too_many_arguments)]
pub fn encode_rect(x: u16, y: u16, width: u16, height: u16, rgba: &[u8], desktop: (u16, u16), last: bool, quality: u8) -> Vec<u8> {
    let pixels = usize::from(width) * usize::from(height);
    let mut out = Vec::with_capacity(HEADER + if pixels <= RAW_MAX_PIXELS { pixels * 4 } else { pixels / 4 });
    out.extend_from_slice(&[0u8; HEADER]);
    let mut format = FORMAT_RAW;
    if pixels > RAW_MAX_PIXELS {
        let mut jpeg = Vec::with_capacity(pixels / 4);
        match jpeg_encoder::Encoder::new(&mut jpeg, quality).encode(rgba, width, height, jpeg_encoder::ColorType::Rgba) {
            Ok(()) => {
                format = FORMAT_JPEG;
                out.extend_from_slice(&jpeg);
            }
            // Not expected (the size is checked by the library); the rectangle then goes raw.
            Err(_) => out.extend_from_slice(rgba),
        }
    } else {
        out.extend_from_slice(rgba);
    }
    out[0] = format;
    out[1] = if last { FLAG_LAST } else { 0 };
    for (i, v) in [x, y, width, height, desktop.0, desktop.1, 0].into_iter().enumerate() {
        out[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// The page's open view.
struct PageView {
    window: Arc<Semaphore>,
    on_ack: Option<AckHook>,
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
        let on_ack = session.ack_hook();
        crate::rt::spawn(forward(session, channel, window.clone(), cancelled));
        self.lock().insert(view, PageView { window, on_ack, _cancel: cancel });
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

/// Sends the desktop's changes until the session ends, the page goes, or the view is closed. Each update takes one
/// place of the window; its rectangles are encoded at the level the link chose.
async fn forward<S: Source>(session: S, ch: Arc<dyn FrameSink>, window: Arc<Semaphore>, mut cancelled: watch::Receiver<()>) {
    let levels = session.levels();
    let start = START_LEVEL.min(levels.len().saturating_sub(1));
    ch.adapt(levels, start);
    let mut level = start;
    let mut stream = session.damage();
    let mut size = (0u16, 0u16);
    let mut pointer: Option<(u16, u16, bool)> = None;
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
        let update: Update = tokio::select! {
            _ = cancelled.changed() => return,
            _ = tick.tick() => {
                if !send_pointer(&mut pointer) {
                    return;
                }
                continue;
            }
            u = stream.next() => match u {
                Some(u) => u,
                None => {
                    let reason = session.end_message().unwrap_or_else(|| "the session ended".into());
                    let code = session.end_code().unwrap_or("ended");
                    let _ = ch.send(json_message(&Control::Closed { code, reason }));
                    return;
                }
            },
        };
        if (update.width, update.height) != size {
            size = (update.width, update.height);
            if ch.send(json_message(&Control::Size { width: size.0, height: size.1 })).is_err() {
                return;
            }
        }
        let n = update.rects.len();
        if n > 0 {
            tokio::select! {
                _ = cancelled.changed() => return,
                permit = window.acquire() => match permit {
                    Ok(p) => p.forget(),
                    Err(_) => return,
                },
            }
        }
        if let Some(l) = ch.level() {
            if l != level {
                level = l;
                session.set_level(l);
            }
        }
        let quality = QUALITIES[level.min(QUALITIES.len() - 1)];
        for (i, rect) in update.rects.into_iter().enumerate() {
            let last = i + 1 == n;
            let msg = match tokio::task::spawn_blocking(move || match &rect.jpeg {
                Some(jpeg) => encode_jpeg_rect(rect.x, rect.y, rect.width, rect.height, jpeg, size, last),
                None => encode_rect(rect.x, rect.y, rect.width, rect.height, &rect.rgba, size, last, quality),
            })
            .await
            {
                Ok(m) => m,
                Err(_) => return,
            };
            if ch.send(Frame::Raw(msg)).is_err() {
                return;
            }
        }
        if !send_pointer(&mut pointer) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A source of `n` updates of five 32 x 32 rectangles each, then nothing; it records the levels it was given.
    struct Fake {
        n: usize,
        set: Arc<Mutex<Vec<usize>>>,
    }

    impl Source for Fake {
        fn size(&self) -> (u16, u16) {
            (320, 32)
        }
        fn damage(&self) -> Box<dyn Damage> {
            struct D(usize);
            impl Damage for D {
                fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Update>> + Send + '_>> {
                    Box::pin(async move {
                        if self.0 == 0 {
                            return std::future::pending().await;
                        }
                        self.0 -= 1;
                        // Noise, so the JPEG's size depends on its quality.
                        let noise = |i: u16| (0..32 * 32 * 4u32).map(|p| (p.wrapping_mul(2_654_435_761).wrapping_add(u32::from(i) * 97) >> 13) as u8).collect();
                        let rects = (0..5).map(|i| Rect { x: i * 32, y: 0, width: 32, height: 32, rgba: noise(i), jpeg: None }).collect();
                        Some(Update { width: 320, height: 32, rects })
                    })
                }
            }
            Box::new(D(self.n))
        }
        fn pointer(&self) -> (u16, u16, bool) {
            (0, 0, false)
        }
        fn end_message(&self) -> Option<String> {
            None
        }
        fn end_code(&self) -> Option<&'static str> {
            None
        }
        fn set_level(&self, level: usize) {
            self.set.lock().unwrap().push(level);
        }
    }

    /// A sink that records the binary messages and answers the level it is told.
    #[derive(Default)]
    struct Sink {
        raw: Mutex<Vec<Vec<u8>>>,
        adapted: Mutex<Option<(usize, usize)>>,
        level: Mutex<Option<usize>>,
    }

    impl FrameSink for Sink {
        fn send(&self, frame: Frame) -> Result<(), crate::ui::SinkClosed> {
            if let Frame::Raw(b) = frame {
                self.raw.lock().unwrap().push(b);
            }
            Ok(())
        }
        fn adapt(&self, sizes: Vec<f64>, start: usize) {
            *self.adapted.lock().unwrap() = Some((sizes.len(), start));
        }
        fn level(&self) -> Option<usize> {
            *self.level.lock().unwrap()
        }
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    #[tokio::test]
    async fn the_window_counts_updates_and_the_level_reaches_the_source() {
        let views = Views::default();
        let sink = Arc::new(Sink::default());
        let set = Arc::new(Mutex::new(Vec::new()));
        let opened = views.open(Fake { n: 5, set: set.clone() }, false, sink.clone());
        settle().await;
        assert_eq!(*sink.adapted.lock().unwrap(), Some((QUALITIES.len(), START_LEVEL)), "the sink learns the levels");
        let raw = sink.raw.lock().unwrap().clone();
        assert_eq!(raw.len(), 15, "three updates of five rectangles go before an acknowledgement");
        assert!(raw.iter().all(|m| m[0] == FORMAT_JPEG), "32 x 32 rectangles go as JPEG");
        assert_eq!(raw.iter().filter(|m| m[1] & FLAG_LAST != 0).count(), 3);
        // The link chose the lowest level: the next update is encoded at quality 45, and the source is told.
        *sink.level.lock().unwrap() = Some(QUALITIES.len() - 1);
        views.ack(opened.view, 1);
        settle().await;
        let raw = sink.raw.lock().unwrap().clone();
        assert_eq!(raw.len(), 20);
        assert!(raw[19].len() < raw[14].len(), "quality 45 is smaller than 65: {} {}", raw[19].len(), raw[14].len());
        assert_eq!(*set.lock().unwrap(), vec![QUALITIES.len() - 1]);
        views.close(opened.view);
    }

    #[test]
    fn only_the_smallest_rectangles_go_raw() {
        let small = encode_rect(0, 0, 16, 16, &[7u8; 16 * 16 * 4], (100, 100), true, 65);
        assert_eq!((small[0], small.len()), (FORMAT_RAW, HEADER + 16 * 16 * 4));
        let typed = encode_rect(0, 0, 24, 40, &[7u8; 24 * 40 * 4], (100, 100), true, 65);
        assert_eq!(typed[0], FORMAT_JPEG);
        assert!(typed.len() < 24 * 40 * 4 / 2, "{}", typed.len());
    }

    #[test]
    fn rdp_end_reasons_map_to_stable_codes() {
        use partnerit_rdp::EndReason as R;
        let cases = [
            (R::ClientDisconnect, "client_disconnected"),
            (R::EndAll("the user logged out".into()), "login_ended"),
            (R::EndAll(WINDOW_CLOSED_TEXT.into()), "window_closed"),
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
            (R::EndAll("the user's access was revoked".into()), "login_ended"),
            (R::EndAll(WINDOW_CLOSED_TEXT.into()), "window_closed"),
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
