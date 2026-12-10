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
//! What is not here: the user's input (the events differ: RDP sends scan codes, VNC sends keysyms) and the commands of
//! the page, which are per protocol (`rdp_view_*`, `vnc_view_*`).
//!
//! The pointer message is `{"type":"pointer","x":X,"y":Y,"visible":B}`. RDP reports whether the server hides its
//! pointer; VNC reports `visible` when the server has sent a cursor shape (VNC servers stop drawing the pointer into the
//! frame once the client asks for the shape, so the page draws a marker; the shape itself is not sent yet).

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
    Closed { reason: String },
}

fn json_message(c: &Control) -> InvokeResponseBody {
    InvokeResponseBody::Json(serde_json::to_string(c).expect("control messages serialize"))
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
    /// Why the session ended, in English, once it has.
    fn end_message(&self) -> Option<String>;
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
        tauri::async_runtime::spawn(forward(session, channel, window.clone(), cancelled));
        self.lock().insert(view, PageView { window, _cancel: cancel });
        ViewOpened { view, width, height, control: if paused { "user" } else { "agent" } }
    }

    /// The page drew `count` binary messages. The window never grows past [`WINDOW`], whatever the page claims.
    pub fn ack(&self, view: u64, count: u32) {
        if let Some(v) = self.lock().get(&view) {
            let room = WINDOW.saturating_sub(v.window.available_permits());
            v.window.add_permits((count as usize).min(room));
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
                    let _ = ch.send(json_message(&Control::Closed { reason }));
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
            let msg = match tokio::task::spawn_blocking(move || encode_rect(rect.x, rect.y, rect.width, rect.height, &rect.rgba, size, last)).await {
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
