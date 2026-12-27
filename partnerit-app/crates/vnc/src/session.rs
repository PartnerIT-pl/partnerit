//! A connected session: one task owns the `vnc-rs` client, the handle talks to it through a command channel.
//!
//! The task is the only caller of the client: `VncClient::recv_event` holds the client's lock while it waits, and
//! `input` and `close` need the same lock, so the task resolves its `select!` to a value first and acts afterwards.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;
use vnc::{ClientKeyEvent, ClientMouseEvent, Rect as VncRect, VncClient, VncError, VncEvent, X11Event};

use crate::connect::ConnectInfo;
use crate::error::{EndReason, SessionError};
use crate::keys::{text_events, Combo, InputEvent, Key, MouseButton};
use crate::manager::{Event, SessionObserver};
use crate::wire::Wire;

/// Session tasks alive in this process (for tests and diagnostics: zero after every session ended).
static LIVE_TASKS: AtomicUsize = AtomicUsize::new(0);

/// The number of session tasks still running in this process.
pub fn live_session_tasks() -> usize {
    LIVE_TASKS.load(Ordering::SeqCst)
}

/// The default limit on clipboard text, in bytes. (`vnc-rs` itself ends the session on a server text above 1 MiB.)
pub const DEFAULT_CLIPBOARD_LIMIT: usize = 1024 * 1024;

/// Damaged rectangles kept per subscriber before they are merged into their bounding box.
const MAX_PENDING_RECTS: usize = 32;
/// How long [`Session::disconnect`] waits for the task before it aborts it.
const DISCONNECT_WAIT: Duration = Duration::from_secs(3);
/// How long the task waits for queued key releases to leave the socket before it closes the connection.
const RELEASE_WAIT: Duration = Duration::from_millis(500);
/// Between an image event and the next incremental update request (the server answers a request only when something
/// changed, and `vnc-rs` sends no request after the first one).
const REFRESH_AFTER_IMAGE: Duration = Duration::from_millis(16);
/// A request is repeated at least this often when nothing arrives.
const REFRESH_IDLE: Duration = Duration::from_secs(1);
/// The most wheel notches one event may send.
const MAX_WHEEL_NOTCHES: i32 = 50;

/// The whole desktop, or a part of it ([`Session::frame_of`]), RGBA, alpha 255.
pub struct Frame {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// A rectangle of the desktop, in its pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Frame {{ {}x{}, {} bytes }}", self.width, self.height, self.rgba.len())
    }
}

/// A rectangle of the desktop with its pixels (RGBA, alpha 255).
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for Region {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Region {{ {},{} {}x{} }}", self.x, self.y, self.width, self.height)
    }
}

/// What [`DamageStream::next`] returns: the damaged regions and the desktop size they belong to.
#[derive(Debug)]
pub struct FrameUpdate {
    pub width: u16,
    pub height: u16,
    pub regions: Vec<Region>,
}

/// The pointer's shape as the server sent it (RGBA with alpha from the server's mask).
pub struct CursorShape {
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for CursorShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CursorShape {{ {}x{} hotspot {},{} }}", self.width, self.height, self.hotspot_x, self.hotspot_y)
    }
}

/// The pointer. The position is the last one this client sent: the server's own pointer position is not reported by
/// `vnc-rs`. The shape is `None` until the server sends one (or when it sends an empty one: a hidden cursor).
#[derive(Debug, Clone, Default)]
pub struct PointerState {
    pub x: u16,
    pub y: u16,
    pub shape: Option<Arc<CursorShape>>,
}

/// Text the server put on its clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardText {
    pub text: String,
    /// The text contained bytes that were not valid UTF-8 (Latin-1 characters above ASCII, which `vnc-rs` decodes as
    /// UTF-8 with replacement): they are U+FFFD in `text`.
    pub lossy: bool,
    /// Counts the texts received; pass it to [`Session::wait_clipboard`] to wait for a newer one.
    pub version: u64,
}

/// What [`Session::set_clipboard_text`] sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardSent {
    pub bytes: usize,
    /// Characters that were not ASCII and went as `?`.
    pub replaced: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    left: u16,
    top: u16,
    right: u16,
    bottom: u16,
}

impl Rect {
    fn of(r: &VncRect) -> Rect {
        Rect {
            left: r.x,
            top: r.y,
            right: r.x.saturating_add(r.width.saturating_sub(1)),
            bottom: r.y.saturating_add(r.height.saturating_sub(1)),
        }
    }

    fn union(self, o: Rect) -> Rect {
        Rect { left: self.left.min(o.left), top: self.top.min(o.top), right: self.right.max(o.right), bottom: self.bottom.max(o.bottom) }
    }

    fn area(self) -> u64 {
        (u64::from(self.right) + 1).saturating_sub(u64::from(self.left))
            * (u64::from(self.bottom) + 1).saturating_sub(u64::from(self.top))
    }
}

#[derive(Debug, Default)]
struct DamageState {
    rects: Vec<Rect>,
    closed: bool,
}

/// One subscriber's pending damage: bounded, merged into the bounding box when a slow consumer lets it grow.
#[derive(Debug, Default)]
pub(crate) struct DamageQueue {
    state: Mutex<DamageState>,
    notify: Notify,
}

impl DamageQueue {
    /// Adds a damaged rectangle. The pending rectangles are merged into their bounding box when there are more than
    /// [`MAX_PENDING_RECTS`] or when their areas add up to more than that box (the same rule as `partnerit_rdp`): one `next()`
    /// then copies at most one desktop's worth of pixels, however slow the consumer.
    fn push(&self, r: Rect) {
        {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            s.rects.push(r);
            let bbox = s.rects.iter().fold(r, |acc, x| acc.union(*x));
            let total: u64 = s.rects.iter().map(|x| x.area()).sum();
            if s.rects.len() > MAX_PENDING_RECTS || total > bbox.area() {
                s.rects.clear();
                s.rects.push(bbox);
            }
        }
        self.notify.notify_one();
    }

    fn reset_to(&self, r: Rect) {
        {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            s.rects.clear();
            s.rects.push(r);
        }
        self.notify.notify_one();
    }

    fn close(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).closed = true;
        self.notify.notify_one();
    }
}

/// The live view's feed: damaged regions with their pixels. Memory stays bounded however slow the consumer is.
pub struct DamageStream {
    queue: Arc<DamageQueue>,
    shared: Arc<Shared>,
}

impl DamageStream {
    /// Waits for damage and returns it with the current pixels; `None` once the session has ended.
    pub async fn next(&mut self) -> Option<FrameUpdate> {
        loop {
            let rects = {
                let mut s = self.queue.state.lock().unwrap_or_else(|p| p.into_inner());
                if s.rects.is_empty() && s.closed {
                    return None;
                }
                std::mem::take(&mut s.rects)
            };
            if !rects.is_empty() {
                let fb = self.shared.fb.lock().unwrap_or_else(|p| p.into_inner());
                let regions = rects.into_iter().filter_map(|r| fb.region(r)).collect();
                return Some(FrameUpdate { width: fb.width, height: fb.height, regions });
            }
            self.queue.notify.notified().await;
        }
    }
}

/// The most pixels a desktop may have. The server chooses the size, when the session starts and at any later resize, and
/// the client keeps a picture of it: 8192 x 8192 = 67,108,864 pixels, 4 bytes each, is 256 MiB. Four 5K monitors side by
/// side (20480 x 2880 = 58,982,400) and eight 4K ones (66,355,200) are below it. The RDP client has the same bound
/// (`partnerit-rdp`, `session::MAX_DESKTOP_PIXELS`).
///
/// The library has the same bound and one more, a side of at most 8192 (`vendor/vnc-rs/src/limits.rs`; the published version
/// stops at 3840 x 2160): this one is what holds when that copy is replaced.
const MAX_DESKTOP_PIXELS: u64 = 8192 * 8192;

/// Whether a desktop of this size gets a picture: not empty and at most [`MAX_DESKTOP_PIXELS`]. Asked before anything is
/// allocated for it.
pub(crate) fn check_size(width: u16, height: u16) -> Result<(), String> {
    let pixels = u64::from(width) * u64::from(height);
    if pixels == 0 || pixels > MAX_DESKTOP_PIXELS {
        return Err(format!("the server announced a desktop of {width}x{height} pixels; this client opens one of 1 to {MAX_DESKTOP_PIXELS} pixels"));
    }
    Ok(())
}

/// The framebuffer: RGBA, row after row, alpha always 255.
struct Fb {
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    /// Pixels painted by image updates since the last (re)allocation, to tell when the whole desktop arrived.
    painted: u64,
}

impl Fb {
    /// The caller has checked the size ([`check_size`]).
    fn new(width: u16, height: u16) -> Fb {
        let mut rgba = vec![0u8; usize::from(width) * usize::from(height) * 4];
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Fb { width, height, rgba, painted: 0 }
    }

    /// A copy of the part that `choose` names, and of nothing else.
    fn part<E>(&self, choose: impl FnOnce(u16, u16) -> Result<Part, E>) -> Result<Frame, E> {
        let p = choose(self.width, self.height)?;
        let (left, top) = (p.x.min(self.width), p.y.min(self.height));
        let (width, height) = (p.width.min(self.width - left), p.height.min(self.height - top));
        let line = usize::from(width) * 4;
        let mut rgba = Vec::with_capacity(line * usize::from(height));
        for y in top..top + height {
            let at = (usize::from(y) * usize::from(self.width) + usize::from(left)) * 4;
            rgba.extend_from_slice(&self.rgba[at..at + line]);
        }
        Ok(Frame { width, height, rgba })
    }

    fn fits(&self, r: &VncRect) -> bool {
        r.width > 0
            && r.height > 0
            && u32::from(r.x) + u32::from(r.width) <= u32::from(self.width)
            && u32::from(r.y) + u32::from(r.height) <= u32::from(self.height)
    }

    /// Paints `data` (RGBA, `r.width * r.height` pixels). The length is checked: a decoder that returned a short buffer
    /// ends the session instead of panicking here.
    fn blit(&mut self, r: &VncRect, data: &[u8]) -> Result<(), String> {
        if !self.fits(r) || data.len() != usize::from(r.width) * usize::from(r.height) * 4 {
            return Err(format!(
                "an image update {}x{} at {},{} with {} bytes does not fit the {}x{} desktop",
                r.width,
                r.height,
                r.x,
                r.y,
                data.len(),
                self.width,
                self.height
            ));
        }
        let row = usize::from(r.width) * 4;
        for (i, src) in data.chunks_exact(row).enumerate() {
            let at = ((usize::from(r.y) + i) * usize::from(self.width) + usize::from(r.x)) * 4;
            let dst = &mut self.rgba[at..at + row];
            dst.copy_from_slice(src);
            for px in dst.as_chunks_mut::<4>().0 {
                px[3] = 255;
            }
        }
        self.painted += u64::from(r.width) * u64::from(r.height);
        Ok(())
    }

    fn copy(&mut self, dst: &VncRect, src: &VncRect) -> Result<(), String> {
        if !self.fits(dst) || !self.fits(src) || dst.width != src.width || dst.height != src.height {
            return Err("a copy update does not fit the desktop".into());
        }
        let row = usize::from(src.width) * 4;
        let stride = usize::from(self.width) * 4;
        // Row by row in place: a whole large desktop may move, and a copy of it would double its memory. Moving down starts at the
        // bottom, so that no row is written before it is read.
        let rows = usize::from(src.height);
        for i in 0..rows {
            let i = if dst.y > src.y { rows - 1 - i } else { i };
            let from = (usize::from(src.y) + i) * stride + usize::from(src.x) * 4;
            self.rgba.copy_within(from..from + row, (usize::from(dst.y) + i) * stride + usize::from(dst.x) * 4);
        }
        Ok(())
    }

    fn region(&self, r: Rect) -> Option<Region> {
        if self.width == 0 || self.height == 0 || r.left >= self.width || r.top >= self.height {
            return None;
        }
        let right = r.right.min(self.width - 1);
        let bottom = r.bottom.min(self.height - 1);
        let (rw, rh) = (right - r.left + 1, bottom - r.top + 1);
        let stride = usize::from(self.width) * 4;
        let mut rgba = Vec::with_capacity(usize::from(rw) * usize::from(rh) * 4);
        for y in r.top..=bottom {
            let start = usize::from(y) * stride + usize::from(r.left) * 4;
            rgba.extend_from_slice(&self.rgba[start..start + usize::from(rw) * 4]);
        }
        Some(Region { x: r.left, y: r.top, width: rw, height: rh, rgba })
    }
}

#[derive(Debug, Default)]
struct ClipState {
    remote: Option<String>,
    lossy: bool,
    too_large: bool,
    version: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Ended {
    pub reason: EndReason,
}

/// State shared by the task and the handle.
pub(crate) struct Shared {
    id: u64,
    info: ConnectInfo,
    fb: Mutex<Fb>,
    pointer: Mutex<PointerState>,
    damage: Mutex<Vec<Weak<DamageQueue>>>,
    clip: Mutex<ClipState>,
    clip_limit: usize,
    input_paused: AtomicBool,
    /// Counts who has the desktop: see [`Session::turn`].
    turn: AtomicU64,
    /// The person's inputs so far.
    person_inputs: AtomicU64,
    /// The connection was reported to the observer; the end is reported only then.
    reported: AtomicBool,
    /// Bumped whenever something a waiter looks at changes.
    changes: watch::Sender<u64>,
    ended: watch::Sender<Option<Ended>>,
    observer: Arc<dyn SessionObserver>,
}

impl Shared {
    /// Whether input of an agent's turn may still be sent.
    fn may_send(&self, turn: u64) -> bool {
        !self.input_paused.load(Ordering::SeqCst) && self.turn.load(Ordering::SeqCst) == turn
    }

    fn bump(&self) {
        self.changes.send_modify(|v| *v += 1);
    }

    fn ended(&self) -> Option<Ended> {
        self.ended.borrow().clone()
    }

    fn push_damage(&self, r: Rect) {
        for q in self.damage.lock().unwrap_or_else(|p| p.into_inner()).iter().filter_map(Weak::upgrade) {
            q.push(r);
        }
    }

    fn reset_damage(&self, r: Rect) {
        for q in self.damage.lock().unwrap_or_else(|p| p.into_inner()).iter().filter_map(Weak::upgrade) {
            q.reset_to(r);
        }
    }
}

type Reply<T> = oneshot::Sender<Result<T, SessionError>>;

enum Command {
    /// The turn is that of an agent's input; `None` for the person's.
    Input(Vec<InputEvent>, Option<u64>, Reply<()>),
    ReleaseAll(Reply<()>),
    SetClipboard(String, Reply<()>),
    Redraw(Reply<()>),
    Disconnect(EndReason),
}

pub(crate) struct StartParams {
    pub id: u64,
    pub info: ConnectInfo,
    pub client: VncClient,
    pub wire: Arc<Wire>,
    pub clipboard_limit: usize,
    pub observer: Arc<dyn SessionObserver>,
}

/// A connected VNC session.
pub struct Session {
    shared: Arc<Shared>,
    cmd: mpsc::Sender<Command>,
    task: Mutex<Option<JoinHandle<()>>>,
}

/// The agents' input for one turn ([`Session::turn`]).
#[derive(Clone, Copy)]
pub struct Hand<'a> {
    session: &'a Session,
    turn: u64,
}

impl Hand<'_> {
    /// Sends input events in order, unless the turn is over.
    pub async fn input(&self, events: &[InputEvent]) -> Result<(), SessionError> {
        if !self.session.shared.may_send(self.turn) {
            return Err(SessionError::InputPaused);
        }
        self.session.send_input(events, Some(self.turn)).await
    }

    pub async fn mouse_move(&self, x: u16, y: u16) -> Result<(), SessionError> {
        self.input(&[InputEvent::MouseMove { x, y }]).await
    }

    pub async fn mouse_button(&self, button: MouseButton, down: bool) -> Result<(), SessionError> {
        self.input(&[InputEvent::MouseButton { button, down }]).await
    }

    /// Moves to (x, y), presses and releases the button.
    pub async fn click(&self, button: MouseButton, x: u16, y: u16) -> Result<(), SessionError> {
        self.input(&[
            InputEvent::MouseMove { x, y },
            InputEvent::MouseButton { button, down: true },
            InputEvent::MouseButton { button, down: false },
        ])
        .await
    }

    /// Vertical wheel: positive scrolls up. One notch is 120 units.
    pub async fn wheel(&self, units: i16) -> Result<(), SessionError> {
        self.input(&[InputEvent::Wheel { units }]).await
    }

    /// A key by X11 keysym.
    pub async fn key(&self, keysym: u32, down: bool) -> Result<(), SessionError> {
        self.input(&[InputEvent::Key { keysym, down }]).await
    }

    /// Presses and releases one named key.
    pub async fn key_press(&self, key: Key) -> Result<(), SessionError> {
        let keysym = key.keysym().ok_or_else(|| SessionError::InvalidInput(format!("no keysym for {key:?}")))?;
        self.input(&[InputEvent::Key { keysym, down: true }, InputEvent::Key { keysym, down: false }]).await
    }

    /// A key combination such as [`Combo::ctrl_alt_del`] or [`Combo::super_r`].
    pub async fn key_combo(&self, combo: &Combo) -> Result<(), SessionError> {
        let ev = combo.events().map_err(SessionError::InvalidInput)?;
        self.input(&ev).await
    }

    /// Types text: one key press and release per character, by keysym (see the [`crate::keys`] rule).
    pub async fn type_text(&self, text: &str) -> Result<(), SessionError> {
        let ev = text_events(text).map_err(SessionError::InvalidInput)?;
        self.input(&ev).await
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("id", &self.shared.id).field("target", &self.shared.info.target).finish()
    }
}

impl Session {
    pub(crate) fn start(p: StartParams) -> Session {
        let (cmd, cmd_rx) = mpsc::channel(64);
        let (changes, _) = watch::channel(0u64);
        let (ended, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            id: p.id,
            fb: Mutex::new(Fb::new(p.info.width, p.info.height)),
            info: p.info,
            pointer: Mutex::new(PointerState::default()),
            damage: Mutex::new(Vec::new()),
            clip: Mutex::new(ClipState::default()),
            clip_limit: p.clipboard_limit,
            input_paused: AtomicBool::new(false),
            turn: AtomicU64::new(0),
            person_inputs: AtomicU64::new(0),
            reported: AtomicBool::new(true),
            changes,
            ended,
            observer: p.observer,
        });
        // Reported before the task exists, so the observer hears the connection before anything else.
        shared.observer.event(shared.id, &Event::Connected { info: shared.info.clone() });
        LIVE_TASKS.fetch_add(1, Ordering::SeqCst);
        let runner = Runner {
            client: p.client,
            base_written: p.wire.written(),
            wire: p.wire,
            shared: Arc::clone(&shared),
            cmd_rx,
            keys: Vec::new(),
            buttons: 0,
            pos: (0, 0),
            enqueued: 0,
            need_refresh: true,
            full_refresh: false,
            last_refresh: None,
            pending_error: None,
            started: Instant::now(),
        };
        let task = tokio::spawn(runner.run());
        Session { shared, cmd, task: Mutex::new(Some(task)) }
    }

    pub fn id(&self) -> u64 {
        self.shared.id
    }

    /// What the connection negotiated.
    pub fn info(&self) -> ConnectInfo {
        self.shared.info.clone()
    }

    /// The desktop size.
    pub fn size(&self) -> (u16, u16) {
        let fb = self.shared.fb.lock().unwrap_or_else(|p| p.into_inner());
        (fb.width, fb.height)
    }

    /// A copy of the whole desktop (for a screenshot). The pointer is not in it: the server draws the pointer into the
    /// framebuffer only when the client does not advertise a cursor shape, and this client does ([`Session::pointer`]).
    pub fn frame(&self) -> Frame {
        let fb = self.shared.fb.lock().unwrap_or_else(|p| p.into_inner());
        Frame { width: fb.width, height: fb.height, rgba: fb.rgba.clone() }
    }

    /// A copy of one part of the desktop. `choose` gets the size that the desktop has at that moment and names the part (what is
    /// outside the desktop is cut off), or refuses, and then nothing is copied: a server may announce a desktop of 256 MiB.
    pub fn frame_of<E>(&self, choose: impl FnOnce(u16, u16) -> Result<Part, E>) -> Result<Frame, E> {
        self.shared.fb.lock().unwrap_or_else(|p| p.into_inner()).part(choose)
    }

    /// Subscribes to damaged regions (for the live view). The first update covers the whole desktop.
    pub fn damage(&self) -> DamageStream {
        let queue = Arc::new(DamageQueue::default());
        let (w, h) = self.size();
        if w > 0 && h > 0 {
            queue.reset_to(Rect { left: 0, top: 0, right: w - 1, bottom: h - 1 });
        }
        if self.shared.ended().is_some() {
            queue.close();
        }
        let mut subs = self.shared.damage.lock().unwrap_or_else(|p| p.into_inner());
        subs.retain(|w| w.strong_count() > 0);
        subs.push(Arc::downgrade(&queue));
        DamageStream { queue, shared: Arc::clone(&self.shared) }
    }

    pub fn pointer(&self) -> PointerState {
        self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Why the session ended, once it has.
    pub fn end_reason(&self) -> Option<EndReason> {
        self.shared.ended().map(|e| e.reason)
    }

    /// Waits until the session ends and returns why.
    pub async fn wait_ended(&self) -> EndReason {
        let mut rx = self.shared.ended.subscribe();
        loop {
            if let Some(e) = rx.borrow_and_update().clone() {
                return e.reason;
            }
            if rx.changed().await.is_err() {
                return EndReason::Protocol("session state dropped".into());
            }
        }
    }

    async fn call<T>(&self, make: impl FnOnce(Reply<T>) -> Command) -> Result<T, SessionError> {
        if let Some(e) = self.shared.ended() {
            return Err(SessionError::Ended(e.reason));
        }
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(make(tx)).await.is_err() {
            return Err(self.ended_error());
        }
        rx.await.unwrap_or_else(|_| Err(self.ended_error()))
    }

    fn ended_error(&self) -> SessionError {
        SessionError::Ended(self.shared.ended().map(|e| e.reason).unwrap_or(EndReason::Protocol("session task ended".into())))
    }

    /// Sends input events in order.
    pub async fn input(&self, events: &[InputEvent]) -> Result<(), SessionError> {
        self.hand(self.turn()).input(events).await
    }

    /// The agents' turn at the input. A call takes it once and sends through [`Session::hand`]; when the desktop goes to
    /// somebody else meanwhile (a pause, [`Session::end_turn`]), nothing more of that call is sent, also after the input
    /// is let in again.
    pub fn turn(&self) -> u64 {
        self.shared.turn.load(Ordering::SeqCst)
    }

    /// Ends the turn: input that is still being sent for the agents stops where it is.
    pub fn end_turn(&self) {
        self.shared.turn.fetch_add(1, Ordering::SeqCst);
    }

    /// The input of one turn.
    pub fn hand(&self, turn: u64) -> Hand<'_> {
        Hand { session: self, turn }
    }

    /// Sends the human's input from the application's view. Unlike [`Session::input`] it is not refused while the
    /// input is paused: [`Session::pause_input`] stops the agents' input so that the human can take the desktop (the
    /// counterpart of `partnerit_rdp::Session::input_from_user`). Who may call it, and when, is the caller's decision.
    pub async fn input_from_user(&self, events: &[InputEvent]) -> Result<(), SessionError> {
        if events.iter().any(|e| !matches!(e, InputEvent::MouseMove { .. })) {
            self.shared.person_inputs.fetch_add(1, Ordering::SeqCst);
        }
        self.send_input(events, None).await
    }

    /// How many times the person's input was sent: whoever measured or was allowed something before the last one looks again.
    /// The pointer's moves alone are not counted: it crosses the desktop on its way elsewhere. Where the last one left it is in
    /// [`Session::pointer`].
    pub fn person_inputs(&self) -> u64 {
        self.shared.person_inputs.load(Ordering::SeqCst)
    }

    async fn send_input(&self, events: &[InputEvent], turn: Option<u64>) -> Result<(), SessionError> {
        let (w, h) = self.size();
        for e in events {
            if let InputEvent::MouseMove { x, y } = e {
                if *x >= w || *y >= h {
                    return Err(SessionError::InvalidInput(format!("pointer position {x},{y} is outside the {w}x{h} desktop")));
                }
            }
        }
        let events = events.to_vec();
        self.call(|tx| Command::Input(events, turn, tx)).await
    }

    /// [`Hand::mouse_move`] of the current turn, as the methods below.
    pub async fn mouse_move(&self, x: u16, y: u16) -> Result<(), SessionError> {
        self.hand(self.turn()).mouse_move(x, y).await
    }

    /// [`Hand::mouse_button`].
    pub async fn mouse_button(&self, button: MouseButton, down: bool) -> Result<(), SessionError> {
        self.hand(self.turn()).mouse_button(button, down).await
    }

    /// [`Hand::click`].
    pub async fn click(&self, button: MouseButton, x: u16, y: u16) -> Result<(), SessionError> {
        self.hand(self.turn()).click(button, x, y).await
    }

    /// [`Hand::wheel`].
    pub async fn wheel(&self, units: i16) -> Result<(), SessionError> {
        self.hand(self.turn()).wheel(units).await
    }

    /// [`Hand::key`].
    pub async fn key(&self, keysym: u32, down: bool) -> Result<(), SessionError> {
        self.hand(self.turn()).key(keysym, down).await
    }

    /// [`Hand::key_press`].
    pub async fn key_press(&self, key: Key) -> Result<(), SessionError> {
        self.hand(self.turn()).key_press(key).await
    }

    /// [`Hand::key_combo`].
    pub async fn key_combo(&self, combo: &Combo) -> Result<(), SessionError> {
        self.hand(self.turn()).key_combo(combo).await
    }

    /// [`Hand::type_text`].
    pub async fn type_text(&self, text: &str) -> Result<(), SessionError> {
        self.hand(self.turn()).type_text(text).await
    }

    /// Releases every key and button the client believes is down, so no modifier stays stuck.
    pub async fn release_all(&self) -> Result<(), SessionError> {
        self.call(Command::ReleaseAll).await
    }

    /// Releases every key and button and refuses input until [`Session::resume_input`].
    pub async fn pause_input(&self) -> Result<(), SessionError> {
        self.shared.input_paused.store(true, Ordering::SeqCst);
        self.end_turn();
        self.release_all().await
    }

    pub fn resume_input(&self) {
        self.shared.input_paused.store(false, Ordering::SeqCst);
    }

    pub fn input_paused(&self) -> bool {
        self.shared.input_paused.load(Ordering::SeqCst)
    }

    /// Puts text on the server's clipboard. The cut text of RFB is Latin-1, and `vnc-rs` sends a Rust string as its
    /// UTF-8 bytes, so only ASCII arrives intact: every other character is sent as `?` and counted in the result.
    /// Refused above the clipboard limit.
    pub async fn set_clipboard_text(&self, text: &str) -> Result<ClipboardSent, SessionError> {
        let (clean, replaced) = ascii_only(text);
        if clean.len() > self.shared.clip_limit {
            return Err(SessionError::TooLarge { limit: self.shared.clip_limit });
        }
        let bytes = clean.len();
        self.call(|tx| Command::SetClipboard(clean, tx)).await?;
        Ok(ClipboardSent { bytes, replaced })
    }

    /// The text the server last put on its clipboard. `None` when it has not. Texts above the limit are dropped
    /// ([`SessionError::TooLarge`]).
    pub fn clipboard_text(&self) -> Result<Option<ClipboardText>, SessionError> {
        let c = self.shared.clip.lock().unwrap_or_else(|p| p.into_inner());
        if c.too_large {
            return Err(SessionError::TooLarge { limit: self.shared.clip_limit });
        }
        Ok(c.remote.clone().map(|text| ClipboardText { text, lossy: c.lossy, version: c.version }))
    }

    /// Waits up to `wait` for a server text newer than `newer_than` (a [`ClipboardText::version`]; 0 for any).
    pub async fn wait_clipboard(&self, newer_than: u64, wait: Duration) -> Result<ClipboardText, SessionError> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut rx = self.shared.changes.subscribe();
        loop {
            if let Some(c) = self.clipboard_text()? {
                if c.version > newer_than {
                    return Ok(c);
                }
            }
            if let Some(e) = self.shared.ended() {
                return Err(SessionError::Ended(e.reason));
            }
            if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
                return Err(SessionError::TimedOut(wait));
            }
        }
    }

    /// Asks the server to repaint the whole desktop (a non-incremental update request).
    pub async fn request_redraw(&self) -> Result<(), SessionError> {
        self.call(Command::Redraw).await
    }

    /// Waits until the whole desktop has been painted since the connection (or the last resize).
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(u16, u16), SessionError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = self.shared.changes.subscribe();
        loop {
            {
                let fb = self.shared.fb.lock().unwrap_or_else(|p| p.into_inner());
                if fb.painted >= u64::from(fb.width) * u64::from(fb.height) {
                    return Ok((fb.width, fb.height));
                }
            }
            if let Some(e) = self.shared.ended() {
                return Err(SessionError::Ended(e.reason));
            }
            if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
                return Err(SessionError::TimedOut(timeout));
            }
        }
    }

    /// Ends the session: releases keys, closes the connection. Returns within about 3 s whatever the server does.
    pub async fn disconnect(&self) -> EndReason {
        self.end(EndReason::ClientDisconnect).await
    }

    /// [`Session::disconnect`] at the request of an agent.
    pub async fn disconnect_by_agent(&self) -> EndReason {
        self.end(EndReason::AgentDisconnect).await
    }

    /// [`Session::disconnect`] by the application itself, for the reason `code` and `text` give.
    pub async fn end_by_application(&self, code: &'static str, text: &str) -> EndReason {
        self.end(EndReason::Application { code, text: text.to_owned() }).await
    }

    pub(crate) async fn end(&self, reason: EndReason) -> EndReason {
        let task = self.task.lock().unwrap_or_else(|p| p.into_inner()).take();
        match task {
            Some(mut task) => {
                let _ = self.cmd.try_send(Command::Disconnect(reason.clone()));
                if tokio::time::timeout(DISCONNECT_WAIT, &mut task).await.is_err() {
                    task.abort();
                    let _ = task.await;
                }
                if self.shared.ended().is_none() {
                    // The task was aborted before it recorded the end.
                    finish(&self.shared, reason, Duration::ZERO);
                }
            }
            None => {
                let _ = self.wait_ended().await;
            }
        }
        self.end_reason().unwrap_or(EndReason::ClientDisconnect)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Dropping the handle closes the command channel: the task then ends on its own. A task that does not is
        // aborted here, so nothing outlives the handle for long.
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            if !task.is_finished() {
                let handle = task.abort_handle();
                match tokio::runtime::Handle::try_current() {
                    Ok(rt) => {
                        rt.spawn(async move {
                            tokio::time::sleep(DISCONNECT_WAIT).await;
                            handle.abort();
                        });
                    }
                    Err(_) => handle.abort(),
                }
            }
        }
    }
}

/// Every character above ASCII becomes `?`; the count is returned.
pub(crate) fn ascii_only(text: &str) -> (String, usize) {
    let mut replaced = 0;
    let clean = text
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c
            } else {
                replaced += 1;
                '?'
            }
        })
        .collect();
    (clean, replaced)
}

/// Records the end once: sets the reason, closes the damage streams, wakes the waiters, tells the observer.
fn finish(shared: &Shared, reason: EndReason, after: Duration) {
    let first = shared.ended.send_if_modified(|e| {
        if e.is_none() {
            *e = Some(Ended { reason: reason.clone() });
            true
        } else {
            false
        }
    });
    if !first {
        return;
    }
    tracing::info!(target: "partnerit_vnc", session = shared.id, "session ended after {} ms: {}", after.as_millis(), reason.message());
    for q in shared.damage.lock().unwrap_or_else(|p| p.into_inner()).iter().filter_map(Weak::upgrade) {
        q.close();
    }
    shared.bump();
    if shared.reported.load(Ordering::SeqCst) {
        shared.observer.event(shared.id, &Event::Disconnected { reason, after });
    }
}

struct LiveGuard;

impl Drop for LiveGuard {
    fn drop(&mut self) {
        LIVE_TASKS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn engine_end(e: &VncError) -> EndReason {
    match e {
        VncError::ClientNotRunning => EndReason::ConnectionClosed,
        VncError::IoError(_) => EndReason::ConnectionClosed,
        e => EndReason::Failed(e.to_string()),
    }
}

/// Tells the caller how its command went; a failure also ends the session.
fn answer(tx: Reply<()>, result: Result<(), EndReason>) -> Result<(), EndReason> {
    match result {
        Ok(()) => {
            let _ = tx.send(Ok(()));
            Ok(())
        }
        Err(reason) => {
            let _ = tx.send(Err(SessionError::Ended(reason.clone())));
            Err(reason)
        }
    }
}

struct Runner {
    client: VncClient,
    wire: Arc<Wire>,
    shared: Arc<Shared>,
    cmd_rx: mpsc::Receiver<Command>,
    /// Keysyms the client believes are down, in the order they went down.
    keys: Vec<u32>,
    buttons: u8,
    pos: (u16, u16),
    /// Bytes this task queued for the server, and the socket's written-byte count when it started: together they say
    /// when everything queued has left (see `shutdown`).
    enqueued: u64,
    base_written: u64,
    need_refresh: bool,
    full_refresh: bool,
    last_refresh: Option<tokio::time::Instant>,
    pending_error: Option<String>,
    started: Instant,
}

enum Act {
    Cmd(Option<Command>),
    Event(Result<VncEvent, VncError>),
    Tick,
}

impl Runner {
    async fn run(mut self) {
        let _live = LiveGuard;
        let reason = self.main_loop().await;
        let release = matches!(reason, EndReason::ClientDisconnect | EndReason::AgentDisconnect | EndReason::Application { .. });
        self.shutdown(release).await;
        finish(&self.shared, reason, self.started.elapsed());
    }

    async fn main_loop(&mut self) -> EndReason {
        loop {
            let next = match (self.last_refresh, self.need_refresh || self.full_refresh) {
                (None, _) => tokio::time::Instant::now(),
                (Some(t), true) => t + REFRESH_AFTER_IMAGE,
                (Some(t), false) => t + REFRESH_IDLE,
            };
            let act = tokio::select! {
                c = self.cmd_rx.recv() => Act::Cmd(c),
                e = self.client.recv_event() => Act::Event(e),
                _ = tokio::time::sleep_until(next) => Act::Tick,
            };
            let result = match act {
                // The handle was dropped.
                Act::Cmd(None) => Err(EndReason::ClientDisconnect),
                Act::Cmd(Some(Command::Disconnect(reason))) => Err(reason),
                Act::Cmd(Some(c)) => self.command(c).await,
                Act::Event(Ok(e)) => self.event(e),
                Act::Event(Err(e)) => Err(match self.pending_error.take() {
                    Some(m) => EndReason::Failed(m),
                    None => engine_end(&e),
                }),
                Act::Tick => self.refresh().await,
            };
            if let Err(reason) = result {
                return reason;
            }
        }
    }

    async fn refresh(&mut self) -> Result<(), EndReason> {
        let ev = if std::mem::take(&mut self.full_refresh) { X11Event::FullRefresh } else { X11Event::Refresh };
        self.need_refresh = false;
        self.last_refresh = Some(tokio::time::Instant::now());
        self.send(ev, 10).await
    }

    async fn send(&mut self, ev: X11Event, size: u64) -> Result<(), EndReason> {
        self.client.input(ev).await.map_err(|e| engine_end(&e))?;
        self.enqueued += size;
        Ok(())
    }

    async fn pointer(&mut self) -> Result<(), EndReason> {
        let ev = X11Event::PointerEvent(ClientMouseEvent { position_x: self.pos.0, position_y: self.pos.1, bottons: self.buttons });
        self.send(ev, 6).await
    }

    async fn key(&mut self, keysym: u32, down: bool) -> Result<(), EndReason> {
        if down {
            if !self.keys.contains(&keysym) {
                self.keys.push(keysym);
            }
        } else {
            self.keys.retain(|k| *k != keysym);
        }
        self.send(X11Event::KeyEvent(ClientKeyEvent { keycode: keysym, down }), 8).await
    }

    async fn apply(&mut self, e: InputEvent) -> Result<(), EndReason> {
        match e {
            InputEvent::MouseMove { x, y } => {
                self.pos = (x, y);
                {
                    let mut p = self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner());
                    (p.x, p.y) = (x, y);
                }
                self.pointer().await
            }
            InputEvent::MouseButton { button, down } => {
                if down {
                    self.buttons |= button.mask();
                } else {
                    self.buttons &= !button.mask();
                }
                self.pointer().await
            }
            InputEvent::Wheel { units } => {
                // Buttons 4 (up) and 5 (down), one press and release per started notch (RFC 6143 section 7.5.5).
                let bit = if units >= 0 { 8 } else { 16 };
                let notches = ((i32::from(units).abs() + 119) / 120).clamp(1, MAX_WHEEL_NOTCHES);
                let held = self.buttons;
                for _ in 0..notches {
                    self.buttons = held | bit;
                    self.pointer().await?;
                    self.buttons = held;
                    self.pointer().await?;
                }
                Ok(())
            }
            InputEvent::Key { keysym, down } => self.key(keysym, down).await,
        }
    }

    async fn release_all(&mut self) -> Result<(), EndReason> {
        while let Some(k) = self.keys.pop() {
            self.send(X11Event::KeyEvent(ClientKeyEvent { keycode: k, down: false }), 8).await?;
        }
        if self.buttons != 0 {
            self.buttons = 0;
            self.pointer().await?;
        }
        Ok(())
    }

    async fn command(&mut self, c: Command) -> Result<(), EndReason> {
        match c {
            Command::Input(events, turn, tx) => {
                let mut r = Ok(());
                for e in events {
                    // A long text is one command: it stops where the person takes the desktop.
                    if turn.is_some_and(|t| !self.shared.may_send(t)) {
                        r = self.release_all().await;
                        if r.is_ok() {
                            let _ = tx.send(Err(SessionError::InputPaused));
                            return Ok(());
                        }
                        break;
                    }
                    r = self.apply(e).await;
                    if r.is_err() {
                        break;
                    }
                }
                answer(tx, r)
            }
            Command::ReleaseAll(tx) => {
                let r = self.release_all().await;
                answer(tx, r)
            }
            Command::SetClipboard(text, tx) => {
                let size = 8 + text.len() as u64;
                let r = self.send(X11Event::CopyText(text), size).await;
                answer(tx, r)
            }
            Command::Redraw(tx) => {
                self.last_refresh = Some(tokio::time::Instant::now());
                let r = self.send(X11Event::FullRefresh, 10).await;
                answer(tx, r)
            }
            Command::Disconnect(_) => unreachable!("handled by the loop"),
        }
    }

    /// Takes the framebuffer to `width` x `height` when that is a change; tells the observer. A size the client does not
    /// open ends the session.
    fn resize(&mut self, width: u16, height: u16) -> Result<(), EndReason> {
        check_size(width, height).map_err(EndReason::Protocol)?;
        {
            let mut fb = self.shared.fb.lock().unwrap_or_else(|p| p.into_inner());
            if (fb.width, fb.height) == (width, height) {
                return Ok(());
            }
            fb.rgba = Vec::new(); // the old picture goes before the new one comes
            *fb = Fb::new(width, height);
        }
        self.shared.reset_damage(Rect { left: 0, top: 0, right: width - 1, bottom: height - 1 });
        // The old content is gone; ask for all of the new one.
        self.full_refresh = true;
        self.shared.bump();
        self.shared.observer.event(self.shared.id, &Event::Resized { width, height });
        Ok(())
    }

    fn event(&mut self, e: VncEvent) -> Result<(), EndReason> {
        match e {
            VncEvent::SetResolution(s) => self.resize(s.width, s.height)?,
            VncEvent::DesktopUpdate(u) => {
                if let Some(l) = u.layout {
                    self.resize(l.width, l.height)?;
                }
            }
            VncEvent::RawImage(r, data) => {
                self.shared.fb.lock().unwrap_or_else(|p| p.into_inner()).blit(&r, &data).map_err(EndReason::Protocol)?;
                self.shared.push_damage(Rect::of(&r));
                self.need_refresh = true;
                self.shared.bump();
            }
            VncEvent::Copy(dst, src) => {
                self.shared.fb.lock().unwrap_or_else(|p| p.into_inner()).copy(&dst, &src).map_err(EndReason::Protocol)?;
                self.shared.push_damage(Rect::of(&dst));
                self.need_refresh = true;
            }
            VncEvent::JpegImage(..) => {
                // `vnc-rs` cannot advertise a JPEG quality level, so a server should not send Tight JPEG; there is no
                // decoder here to show it.
                return Err(EndReason::Protocol("the server sent JPEG image data, which was not requested".into()));
            }
            VncEvent::SetCursor(r, data) => {
                let shape = if r.width > 0 && r.height > 0 && data.len() == usize::from(r.width) * usize::from(r.height) * 4 {
                    Some(Arc::new(CursorShape { width: r.width, height: r.height, hotspot_x: r.x, hotspot_y: r.y, rgba: data }))
                } else {
                    None
                };
                self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner()).shape = shape;
                self.shared.bump();
            }
            VncEvent::Text(text) => {
                let mut c = self.shared.clip.lock().unwrap_or_else(|p| p.into_inner());
                c.version += 1;
                if text.len() > self.shared.clip_limit {
                    c.too_large = true;
                    c.remote = None;
                } else {
                    c.too_large = false;
                    c.lossy = text.contains('\u{FFFD}');
                    c.remote = Some(text);
                }
                drop(c);
                self.shared.bump();
            }
            VncEvent::Error(m) => self.pending_error = Some(m),
            _ => {}
        }
        Ok(())
    }

    /// Ends the connection. After a disconnect requested by the caller the keys and buttons are released first, and the
    /// task waits until those messages have left the socket: `vnc-rs`'s network loop may take the stop signal before
    /// messages still queued, so they could otherwise be dropped. A last update request is the marker: it is queued
    /// after the releases, so when all but its 10 bytes have been written the releases are out.
    async fn shutdown(&mut self, release: bool) {
        if release {
            let _ = tokio::time::timeout(RELEASE_WAIT, async {
                if self.release_all().await.is_ok() && self.send(X11Event::Refresh, 10).await.is_ok() {
                    let want = (self.base_written + self.enqueued).saturating_sub(10);
                    while self.wire.written() < want {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            })
            .await;
        }
        let _ = self.client.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_text_is_ascii_only() {
        assert_eq!(ascii_only("plain text 1"), ("plain text 1".to_owned(), 0));
        assert_eq!(ascii_only("zażółć €"), ("za???? ?".to_owned(), 5));
    }

    #[test]
    fn only_the_part_that_is_asked_for_is_copied() {
        let mut fb = Fb::new(5, 4);
        for (i, px) in fb.rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = i as u8;
        }
        let part = |x, y, width, height| fb.part(|_, _| Ok::<_, ()>(Part { x, y, width, height })).unwrap();
        let first = |f: &Frame| f.rgba.as_chunks::<4>().0.iter().map(|p| p[0]).collect::<Vec<_>>();
        let f = part(1, 2, 3, 2);
        assert_eq!((f.width, f.height, first(&f)), (3, 2, vec![11, 12, 13, 16, 17, 18]));
        assert!(f.rgba.capacity() < fb.rgba.len());
        assert_eq!(part(0, 0, 5, 4).rgba, fb.rgba);
        let f = part(4, 3, 100, 100);
        assert_eq!((f.width, f.height, first(&f)), (1, 1, vec![19]));
        assert!(part(9, 9, 2, 2).rgba.is_empty());
        assert_eq!(fb.part(|w, h| Err::<Part, _>((w, h))).unwrap_err(), (5, 4));
    }

    fn rect(x: u16, y: u16, width: u16, height: u16) -> VncRect {
        VncRect { x, y, width, height }
    }

    #[test]
    fn blit_copy_and_bounds() {
        let mut fb = Fb::new(4, 3);
        assert!(fb.rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
        let data: Vec<u8> = (0..2 * 2 * 4).map(|i| if i % 4 == 3 { 0 } else { i as u8 + 1 }).collect();
        fb.blit(&rect(1, 1, 2, 2), &data).unwrap();
        assert_eq!(&fb.rgba[(4 + 1) * 4..(4 + 1) * 4 + 4], &[1, 2, 3, 255], "alpha is forced to 255");
        assert_eq!(fb.painted, 4);
        assert!(fb.blit(&rect(3, 1, 2, 2), &data).is_err(), "outside the desktop");
        assert!(fb.blit(&rect(0, 0, 2, 2), &data[..8]).is_err(), "short data is an error, not a panic");
        fb.copy(&rect(0, 0, 2, 2), &rect(1, 1, 2, 2)).unwrap();
        assert_eq!(&fb.rgba[0..4], &[1, 2, 3, 255]);
        // Overlapping moves in every direction equal a copy through a second picture.
        for (dst, src) in [((0, 0), (1, 1)), ((1, 1), (0, 0)), ((1, 0), (0, 0)), ((0, 0), (1, 0)), ((0, 1), (1, 0)), ((1, 0), (0, 1))] {
            let mut fb = Fb::new(4, 3);
            fb.blit(&rect(0, 0, 4, 3), &(1..=48).collect::<Vec<u8>>()).unwrap();
            let old = fb.region(Rect { left: src.0, top: src.1, right: src.0 + 2, bottom: src.1 + 1 }).unwrap().rgba;
            fb.copy(&rect(dst.0, dst.1, 3, 2), &rect(src.0, src.1, 3, 2)).unwrap();
            assert_eq!(fb.region(Rect { left: dst.0, top: dst.1, right: dst.0 + 2, bottom: dst.1 + 1 }).unwrap().rgba, old, "{src:?} to {dst:?}");
        }
        let reg = fb.region(Rect { left: 0, top: 0, right: 9, bottom: 9 }).unwrap();
        assert_eq!((reg.width, reg.height), (4, 3));
    }

    #[test]
    fn a_desktop_size_is_checked_before_anything_is_allocated_for_it() {
        for (w, h) in [(1, 1), (3840, 2160), (5120, 2880), (4 * 5120, 2880), (4 * 3840, 2 * 2160), (8192, 8192)] {
            assert_eq!(check_size(w, h), Ok(()), "{w}x{h}");
        }
        for (w, h) in [(0, 0), (0, 1080), (1920, 0), (8193, 8192), (u16::MAX, u16::MAX)] {
            assert!(check_size(w, h).unwrap_err().contains(&format!("{w}x{h}")));
        }
    }

    #[test]
    fn damage_is_bounded() {
        let q = DamageQueue::default();
        for i in 0..200u16 {
            q.push(Rect { left: i, top: 0, right: i, bottom: 0 });
        }
        let n = q.state.lock().unwrap().rects.len();
        assert!(n <= MAX_PENDING_RECTS, "{n}");
    }
}
