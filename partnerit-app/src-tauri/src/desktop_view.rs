//! The frame transport shared by the views of remote desktops in the window: the RDP view (`rdp_view.rs`, work
//! package 2.3) and the VNC view (`vnc_view.rs`, work package 3.3) send frames to the page the same way, so they share
//! this part and the page can draw both with one piece of code.
//!
//! What is here: the binary message format and the control messages (the contract is written in `rdp_view.rs`, section
//! "Messages on `onFrame`", and holds for VNC unchanged), the flow control (at most [`WINDOW`] binary messages
//! unacknowledged per view), the table of the open views of one login ([`Views`]) and the forwarder task that turns a
//! session's damage into messages. What a protocol adds is a [`Source`]: how to read its session's size, damage,
//! pointer and end.
//!
//! What is not here: the user's input (the events differ: RDP sends scan codes, VNC sends keysyms, the browser's
//! events go to the DevTools protocol) and the commands of the page, which are per protocol (`rdp_view_*`,
//! `vnc_view_*`, `web_view_*`).
//!
//! The web view (`web_view.rs`, work package 8.3) uses the same messages. Its source gives whole JPEG pictures that
//! the browser already encoded: a rectangle with `jpeg` set goes to the page as it is, in one message
//! ([`FORMAT_JPEG`], the rectangle covering the picture), and the source is told when the page has drawn a message
//! ([`Source::ack_hook`]), so the browser sends the next picture only then.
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
use tauri::ipc::{Channel, InvokeResponseBody};
use tokio::sync::{watch, Semaphore};

/// Binary messages a view may have unacknowledged (spike 0.7: 3 frames in flight).
pub const WINDOW: usize = 3;
/// Bytes of the header of a binary message.
pub const HEADER: usize = 16;
pub const FORMAT_RAW: u8 = 1;
pub const FORMAT_JPEG: u8 = 2;
/// Flag of the last rectangle of an update.
pub const FLAG_LAST: u8 = 1;
/// The largest rectangle sent raw (64 KiB of pixels).
pub const RAW_MAX_PIXELS: usize = 128 * 128;
/// JPEG quality (spike 0.7 measured 80).
pub const JPEG_QUALITY: u8 = 80;
/// How often the pointer position is looked at when nothing else changes.
const POINTER_TICK: Duration = Duration::from_millis(100);

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Size { width: u16, height: u16 },
    Pointer { x: u16, y: u16, visible: bool },
    Closed { code: &'static str, reason: String },
}

fn json_message(c: &Control) -> InvokeResponseBody {
    InvokeResponseBody::Json(serde_json::to_string(c).expect("control messages serialize"))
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
    /// Called with the number of binary messages the page has drawn (never more than are unacknowledged), so a source
    /// with a flow control of its own (the browser's screencast) can go on. RDP and VNC need nothing.
    fn ack_hook(&self) -> Option<AckHook> {
        None
    }
}

/// What a source does when the page has drawn `count` messages.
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

/// One rectangle as a binary message: the header, then the pixels raw or as a JPEG.
pub fn encode_rect(x: u16, y: u16, width: u16, height: u16, rgba: &[u8], desktop: (u16, u16), last: bool) -> Vec<u8> {
    let pixels = usize::from(width) * usize::from(height);
    let mut out = Vec::with_capacity(HEADER + if pixels <= RAW_MAX_PIXELS { pixels * 4 } else { pixels / 4 });
    out.extend_from_slice(&[0u8; HEADER]);
    let mut format = FORMAT_RAW;
    if pixels > RAW_MAX_PIXELS {
        let mut jpeg = Vec::with_capacity(pixels / 4);
        match jpeg_encoder::Encoder::new(&mut jpeg, JPEG_QUALITY).encode(rgba, width, height, jpeg_encoder::ColorType::Rgba) {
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
    pub fn open<S: Source>(&self, session: S, paused: bool, channel: Channel<InvokeResponseBody>) -> ViewOpened {
        let view = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let window = Arc::new(Semaphore::new(WINDOW));
        let (cancel, cancelled) = watch::channel(());
        let (width, height) = session.size();
        let on_ack = session.ack_hook();
        tauri::async_runtime::spawn(forward(session, channel, window.clone(), cancelled));
        self.lock().insert(view, PageView { window, on_ack, _cancel: cancel });
        ViewOpened { view, width, height, control: if paused { "user" } else { "agent" } }
    }

    /// The page drew `count` binary messages. The window never grows past [`WINDOW`], whatever the page claims.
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

/// Sends the desktop's changes until the session ends, the page goes, or the view is closed.
async fn forward<S: Source>(session: S, ch: Channel<InvokeResponseBody>, window: Arc<Semaphore>, mut cancelled: watch::Receiver<()>) {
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
        for (i, rect) in update.rects.into_iter().enumerate() {
            tokio::select! {
                _ = cancelled.changed() => return,
                permit = window.acquire() => match permit {
                    Ok(p) => p.forget(),
                    Err(_) => return,
                },
            }
            let last = i + 1 == n;
            let msg = match tokio::task::spawn_blocking(move || match &rect.jpeg {
                Some(jpeg) => encode_jpeg_rect(rect.x, rect.y, rect.width, rect.height, jpeg, size, last),
                None => encode_rect(rect.x, rect.y, rect.width, rect.height, &rect.rgba, size, last),
            })
            .await
            {
                Ok(m) => m,
                Err(_) => return,
            };
            if ch.send(InvokeResponseBody::Raw(msg)).is_err() {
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
        let InvokeResponseBody::Json(j) = json_message(&Control::Closed { code: "server_ended", reason: "r".into() }) else { panic!() };
        assert_eq!(j, r#"{"type":"closed","code":"server_ended","reason":"r"}"#);
    }
}
