//! A connected session: one tokio task owns the connection (`TokioFramed`) and IronRDP's `ActiveStage`, and the
//! [`Session`] handle talks to it through a command channel (spike, "Recommended design", session task).
//!
//! The task `select!`s between reading a PDU (`Framed::read_pdu` is cancel-safe), the commands, the clipboard
//! backend's messages, and a 50 ms timer that pumps the drive backend's deferred answers (the reference client does
//! the same) and runs the liveness probe. It decodes the image into a framebuffer the handle can copy at any time,
//! reports damaged rectangles to subscribers, keeps the pointer's shape and position, runs the
//! Deactivation-Reactivation Sequence (after a resize, or when the server asks), and ends with a reason.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationState};
use ironrdp_core::WriteBuf;
use ironrdp_input::Operation;
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::rdp::headers::ShareDataPdu;
use ironrdp_pdu::rdp::refresh_rectangle::RefreshRectanglePdu;
use ironrdp_pdu::rdp::session_info::{LogonErrorNotificationData, LogonErrorNotificationDataErrorCode, LogonErrorNotificationType};
use ironrdp_pdu::Action;
use ironrdp_rdpdr::Rdpdr;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;

use crate::clipboard::ClipShared;
use crate::connect::ConnectInfo;
use crate::drive::{DriveShared, DriveStatus};
use crate::error::{AccountProblem, AuthEvidence, ConnectError, EndReason, LogonNotice, SessionError};
use crate::limits::{new_image, Limits};
use crate::input::{text_keystrokes, Combo, InputEvent, Key, MouseButton, Scancode, TextMode};
use crate::manager::{Event, SessionObserver};

pub(crate) type Framed = TokioFramed<tokio_rustls::client::TlsStream<TcpStream>>;

/// Session tasks alive in this process (for tests and diagnostics: zero after every session ended).
static LIVE_TASKS: AtomicUsize = AtomicUsize::new(0);

/// The number of session tasks still running in this process.
pub fn live_session_tasks() -> usize {
    LIVE_TASKS.load(Ordering::SeqCst)
}

/// Damaged rectangles kept per subscriber before they are merged into their bounding box.
const MAX_PENDING_RECTS: usize = 32;
/// How long the task waits for the server to end the connection after the client's shutdown request.
const SHUTDOWN_WAIT: Duration = Duration::from_millis(1000);
/// The pause between typed characters ([`Session::type_text`]). The original's `xdotool type` waits 12 ms; 15 ms is the
/// pause tested on Windows 11 (job-yd4.3).
pub const TYPE_DELAY: Duration = Duration::from_millis(15);
/// A resize asked for sooner than this after an activation is held until this much time has passed. xrdp 0.10.1
/// crashed (its connection process ended with SIGSEGV, ending the connection) on a Display Control resize about 0.35 s
/// after a reconnection attached to the session, while it was still resizing the session to the new connection; 1 s
/// later it worked (found by this crate's xrdp test; the spike resized later and did not see it).
const RESIZE_SETTLE: Duration = Duration::from_secs(2);
/// How long [`Session::disconnect`] waits for the task before it aborts it.
const DISCONNECT_WAIT: Duration = Duration::from_millis(2500);

/// A copy of the whole desktop, RGBA 8 bits per channel, rows top to bottom, alpha always 255. The pointer is not
/// drawn into it (see [`Session::pointer`]).
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Frame({}x{})", self.width, self.height)
    }
}

/// A damaged part of the desktop with its current pixels (RGBA, alpha 255).
#[derive(Clone, PartialEq, Eq)]
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for Region {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Region({}x{} at {},{})", self.width, self.height, self.x, self.y)
    }
}

/// What changed since the previous [`DamageStream::next`]. After a resize, `regions` covers the whole new desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameUpdate {
    pub width: u16,
    pub height: u16,
    pub regions: Vec<Region>,
}

/// The pointer's image: RGBA without premultiplied alpha.
#[derive(Clone, PartialEq, Eq)]
pub struct PointerShape {
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for PointerShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PointerShape({}x{} hotspot {},{})", self.width, self.height, self.hotspot_x, self.hotspot_y)
    }
}

/// The pointer as the server last described it, and its position (the server's or the client's last move).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PointerState {
    pub x: u16,
    pub y: u16,
    pub visible: bool,
    /// `None`: the system's default pointer.
    pub shape: Option<Arc<PointerShape>>,
}

/// What [`Session::wait_ready`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    pub width: u16,
    pub height: u16,
    pub drive: DriveStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    left: u16,
    top: u16,
    right: u16,
    bottom: u16,
}

impl Rect {
    /// The server gives the four edges; a rectangle whose right edge is left of its left one has no pixels.
    fn is_upright(self) -> bool {
        self.right >= self.left && self.bottom >= self.top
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
    /// [`MAX_PENDING_RECTS`] or when their areas add up to more than that box: one `next()` then copies at most one
    /// desktop's worth of pixels, however slow the consumer.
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
                let img = self.shared.image.lock().unwrap_or_else(|p| p.into_inner());
                let (w, h) = (img.width(), img.height());
                let regions = rects.into_iter().filter_map(|r| copy_region(&img, r)).collect();
                return Some(FrameUpdate { width: w, height: h, regions });
            }
            self.queue.notify.notified().await;
        }
    }
}

fn copy_region(img: &DecodedImage, r: Rect) -> Option<Region> {
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 || r.left >= w || r.top >= h || !r.is_upright() {
        return None;
    }
    let right = r.right.min(w - 1);
    let bottom = r.bottom.min(h - 1);
    let (rw, rh) = (right - r.left + 1, bottom - r.top + 1);
    let stride = img.stride();
    let data = img.data();
    let mut rgba = Vec::with_capacity(usize::from(rw) * usize::from(rh) * 4);
    for y in r.top..=bottom {
        let start = usize::from(y) * stride + usize::from(r.left) * 4;
        rgba.extend_from_slice(&data[start..start + usize::from(rw) * 4]);
    }
    opaque(&mut rgba);
    Some(Region { x: r.left, y: r.top, width: rw, height: rh, rgba })
}

/// The decoder leaves alpha at 0 in places; every pixel of the desktop is opaque.
fn opaque(rgba: &mut [u8]) {
    for px in rgba.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
}

/// Which 32x32 cells of the desktop were painted since the last redraw request.
#[derive(Debug, Default)]
struct Coverage {
    cols: usize,
    rows: usize,
    cells: Vec<bool>,
    covered: usize,
}

impl Coverage {
    const CELL: usize = 32;

    fn new(w: u16, h: u16) -> Coverage {
        let cols = usize::from(w).div_ceil(Self::CELL);
        let rows = usize::from(h).div_ceil(Self::CELL);
        Coverage { cols, rows, cells: vec![false; cols * rows], covered: 0 }
    }

    /// Returns true when this rectangle completed the coverage.
    fn add(&mut self, r: Rect) -> bool {
        if self.cells.is_empty() || self.covered == self.cells.len() {
            return false;
        }
        let c0 = usize::from(r.left) / Self::CELL;
        let c1 = (usize::from(r.right) / Self::CELL).min(self.cols - 1);
        let r0 = usize::from(r.top) / Self::CELL;
        let r1 = (usize::from(r.bottom) / Self::CELL).min(self.rows - 1);
        for row in r0..=r1 {
            for col in c0..=c1 {
                let i = row * self.cols + col;
                if !self.cells[i] {
                    self.cells[i] = true;
                    self.covered += 1;
                }
            }
        }
        self.covered == self.cells.len()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Ended {
    pub reason: EndReason,
    pub after: Duration,
}

/// What waiters look at; the task bumps the `changes` counter whenever any of it changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Status {
    logged_on: bool,
    drive: Option<DriveStatus>,
    clip_version: u64,
    painted: u64,
    display_control: bool,
    size: (u16, u16),
}

/// State shared by the task and the handle.
pub(crate) struct Shared {
    pub id: u64,
    pub info: Mutex<ConnectInfo>,
    pub image: Mutex<DecodedImage>,
    pointer: Mutex<PointerState>,
    damage: Mutex<Vec<Weak<DamageQueue>>>,
    pub clip: Arc<ClipShared>,
    pub clipboard_enabled: bool,
    pub drive: Arc<DriveShared>,
    /// Evidence of a logon: the server's logon notification, or the drive channel's "user logged on".
    pub logged_on: AtomicBool,
    pub logon_error: Mutex<Option<ConnectError>>,
    /// The last logon dialog Windows reported for a logon that has not finished; cleared when the logon completes or
    /// the server says it continues (job-4lj.129).
    pub logon_notice: Mutex<Option<LogonNotice>>,
    painted: AtomicUsize,
    display_control: AtomicBool,
    /// The server is asked for no picture now ([`Session::suppress`]).
    suppressed: AtomicBool,
    input_paused: AtomicBool,
    /// Counts who has the desktop: see [`Session::turn`].
    turn: AtomicU64,
    /// Set by `connect` when the connection was reported to the observer; the end is reported only then.
    pub reported: AtomicBool,
    pub changes: watch::Sender<u64>,
    pub ended: watch::Sender<Option<Ended>>,
    pub observer: Arc<dyn SessionObserver>,
}

impl Shared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: u64,
        info: ConnectInfo,
        image: DecodedImage,
        clip: Arc<ClipShared>,
        clipboard_enabled: bool,
        drive: Arc<DriveShared>,
        observer: Arc<dyn SessionObserver>,
        logged_on: bool,
    ) -> Arc<Shared> {
        Arc::new(Shared {
            id,
            info: Mutex::new(info),
            image: Mutex::new(image),
            pointer: Mutex::new(PointerState::default()),
            damage: Mutex::new(Vec::new()),
            clip,
            clipboard_enabled,
            drive,
            logged_on: AtomicBool::new(logged_on),
            logon_error: Mutex::new(None),
            logon_notice: Mutex::new(None),
            painted: AtomicUsize::new(0),
            display_control: AtomicBool::new(false),
            suppressed: AtomicBool::new(false),
            input_paused: AtomicBool::new(false),
            turn: AtomicU64::new(0),
            reported: AtomicBool::new(false),
            changes: watch::channel(0).0,
            ended: watch::channel(None).0,
            observer,
        })
    }

    fn bump(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub(crate) fn ended(&self) -> Option<Ended> {
        self.ended.borrow().clone()
    }
}

/// Commands to the task. Replies carry the result.
pub(crate) enum Command {
    Input(Vec<Operation>, oneshot::Sender<Result<(), SessionError>>),
    ReleaseAll(oneshot::Sender<Result<(), SessionError>>),
    SetClipboard(String, oneshot::Sender<Result<(), SessionError>>),
    Resize(u32, u32, oneshot::Sender<Result<(), SessionError>>),
    Redraw(oneshot::Sender<Result<(), SessionError>>),
    /// One message on the link channel.
    LinkSend(Vec<u8>, oneshot::Sender<Result<(), SessionError>>),
    /// Suppress Output on (`true`: no graphics updates) or off (the whole desktop again).
    Suppress(bool, oneshot::Sender<Result<(), SessionError>>),
    Disconnect(EndReason),
}

/// The idle probe: after `idle` without a PDU from the server, and again every `idle`, the session asks for a small
/// repaint. It puts bytes on an idle connection, and TCP finds out whether they arrive: a peer that acknowledges nothing
/// ends the connection (`connect.rs`, [`crate::ConnectOptions::tcp_user_timeout`] and keepalive).
///
/// Silence alone ends nothing (job-klg8). xrdp does not answer a repaint of what did not change, so a session left
/// without input used to end after 30 s on a server that was well, and no other request is safe to use as a question: a
/// full repaint sends the whole desktop, a Shutdown Request can end the session. The price is that a server whose
/// system still acknowledges while its RDP service hangs is noticed only when a step that needs its answer fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    pub idle: Duration,
}

impl Default for Liveness {
    fn default() -> Liveness {
        Liveness { idle: Duration::from_secs(20) }
    }
}

/// Everything the task needs, built by `connect`.
pub(crate) struct TaskParts {
    pub framed: Framed,
    pub stage: ActiveStage,
    pub limits: Limits,
    pub factory: ConnectionActivationFactory,
    pub desktop: (u16, u16),
    pub refresh_rect: bool,
    pub suppress_output: bool,
    pub clip_rx: mpsc::UnboundedReceiver<ClipboardMessage>,
    pub liveness: Option<Liveness>,
    pub link_rx: mpsc::UnboundedReceiver<crate::link::LinkEvent>,
    pub suppress_graphics: bool,
}

/// A connected RDP session.
pub struct Session {
    pub(crate) shared: Arc<Shared>,
    cmd: mpsc::Sender<Command>,
    task: Mutex<Option<JoinHandle<()>>>,
    /// The link channel's events while no stream of [`Session::link_stream`] holds them.
    link_events: Arc<Mutex<Option<crate::link::LinkEvents>>>,
}

/// The agents' input for one turn ([`Session::turn`]).
#[derive(Clone, Copy)]
pub struct Hand<'a> {
    session: &'a Session,
    /// `None`: the person's ([`Session::hand_of_user`]).
    turn: Option<u64>,
}

impl<'a> Hand<'a> {
    pub(crate) fn session(&self) -> &'a Session {
        self.session
    }

    /// Sends input events in order, unless the turn is over.
    pub async fn input(&self, events: &[InputEvent]) -> Result<(), SessionError> {
        self.send_ops(events.iter().map(|e| e.operation()).collect()).await
    }

    async fn send_ops(&self, ops: Vec<Operation>) -> Result<(), SessionError> {
        let shared = &self.session.shared;
        if self.turn.is_some_and(|t| shared.input_paused.load(Ordering::SeqCst) || shared.turn.load(Ordering::SeqCst) != t) {
            return Err(SessionError::InputPaused);
        }
        self.session.call(|tx| Command::Input(ops, tx)).await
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

    /// Vertical wheel: positive scrolls up (away from the user). One notch is 120 units.
    pub async fn wheel(&self, units: i16) -> Result<(), SessionError> {
        self.input(&[InputEvent::Wheel { vertical: true, units }]).await
    }

    pub async fn key(&self, scancode: Scancode, down: bool) -> Result<(), SessionError> {
        self.input(&[InputEvent::Key { scancode, down }]).await
    }

    /// Presses and releases one named key.
    pub async fn key_press(&self, key: Key) -> Result<(), SessionError> {
        let s = key.scancode().ok_or_else(|| SessionError::InvalidInput(format!("no scan code for {key:?}")))?;
        self.input(&[InputEvent::Key { scancode: s, down: true }, InputEvent::Key { scancode: s, down: false }]).await
    }

    /// A key combination such as [`Combo::ctrl_alt_del`] or [`Combo::win_r`].
    pub async fn key_combo(&self, combo: &Combo) -> Result<(), SessionError> {
        let ops = combo.operations().map_err(SessionError::InvalidInput)?;
        self.send_ops(ops).await
    }

    /// Types text (see [`TextMode`]), one character at a time with [`TYPE_DELAY`] between characters, as the
    /// original typed with `xdotool type` (12 ms between keystrokes by default).
    ///
    /// Until job-yd4.3 the whole text went in one input message. On Windows 11 (2026-12-11) the worker's Run line
    /// typed that way into Win+R arrived garbled (`powershellile`, parts of the line missing), both as Unicode events
    /// and as scan codes: the Run box's inline completion cannot keep up with a burst. Typed one character at a time
    /// with 15 ms pauses, the same line arrived intact. A pause of the input between characters stops the typing
    /// there ([`SessionError::InputPaused`]); the characters before it were sent.
    pub async fn type_text(&self, text: &str, mode: TextMode) -> Result<(), SessionError> {
        let keystrokes = text_keystrokes(text, mode).map_err(SessionError::InvalidInput)?;
        for (i, ops) in keystrokes.into_iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(TYPE_DELAY).await;
            }
            self.send_ops(ops).await?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("id", &self.shared.id).field("target", &self.info().target).finish()
    }
}

impl Session {
    pub(crate) fn start(shared: Arc<Shared>, parts: TaskParts) -> Session {
        let (cmd, cmd_rx) = mpsc::channel(64);
        LIVE_TASKS.fetch_add(1, Ordering::SeqCst);
        let runner = Runner {
            framed: parts.framed,
            stage: parts.stage,
            limits: parts.limits,
            factory: parts.factory,
            input: ironrdp_input::Database::new(),
            shared: Arc::clone(&shared),
            cmd_rx,
            clip_rx: parts.clip_rx,
            desktop: parts.desktop,
            refresh_rect: parts.refresh_rect,
            suppress_output: parts.suppress_output,
            shutdown_sent: false,
            last_rx: Instant::now(),
            probed_at: Instant::now(),
            liveness: parts.liveness,
            started: Instant::now(),
            coverage: Coverage::new(parts.desktop.0, parts.desktop.1),
            status: Status::default(),
            told_drive: None,
            activated_at: Instant::now(),
            pending_resize: None,
            suppress_graphics: parts.suppress_graphics,
        };
        let task = tokio::spawn(runner.run());
        let link_events = Arc::new(Mutex::new(Some(crate::link::LinkEvents { rx: parts.link_rx, opened: false })));
        Session { shared, cmd, task: Mutex::new(Some(task)), link_events }
    }

    /// The link channel ([`crate::ConnectOptions::link_channel`]) as a byte stream, once the process in the session has
    /// opened it (waited for up to `wait`). Each write becomes one message of at most [`crate::LINK_MESSAGE_MAX`]
    /// bytes; the stream ends when the channel closes or the session ends (see `link.rs`). One stream at a time: when
    /// it has ended, the next call waits for the channel's next open on the same connection. `NotAvailable` on a
    /// connection without the link channel, while another stream is open, and when the channel did not open in time.
    pub async fn link_stream(self: &Arc<Self>, wait: Duration) -> Result<tokio::io::DuplexStream, SessionError> {
        use crate::link::LinkEvents;
        let taken = self.link_events.lock().unwrap_or_else(|p| p.into_inner()).take();
        let LinkEvents { rx: mut events, opened } = taken.ok_or_else(|| SessionError::NotAvailable("the link channel is not registered on this connection, or a stream of it is open".into()))?;
        // `Some(Some(_))`: open, with what it brought; `Some(None)`: the session ended; `None`: not open in time.
        let state = tokio::time::timeout(wait, crate::link::next_open(&mut events, opened)).await.ok();
        let first = match state {
            Some(Some(first)) => first,
            state => {
                *self.link_events.lock().unwrap_or_else(|p| p.into_inner()) = Some(LinkEvents { rx: events, opened: false });
                return Err(match state {
                    Some(_) => self.ended_error(),
                    None => SessionError::NotAvailable(format!("the link channel did not open within {} s", wait.as_secs())),
                });
            }
        };
        let session = Arc::downgrade(self);
        let slot = Arc::downgrade(&self.link_events);
        Ok(crate::link::bridge(
            events,
            first,
            move |message| {
                let session = session.clone();
                Box::pin(async move {
                    match session.upgrade() {
                        Some(s) => s.link_send(message).await.is_ok(),
                        None => false,
                    }
                })
            },
            Box::new(move |events| {
                if let Some(slot) = slot.upgrade() {
                    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(events);
                }
            }),
        ))
    }

    /// Sends one message on the link channel; returns when it was written to the connection.
    pub async fn link_send(&self, data: Vec<u8>) -> Result<(), SessionError> {
        self.call(|tx| Command::LinkSend(data, tx)).await
    }

    /// Suppress Output on (no graphics updates) or off (the whole desktop again), also after a later reactivation.
    ///
    /// While it is on, Windows can drop all input: it treats the session as that of a minimised client and leaves it
    /// without a foreground window (job-28ir, seen on Windows 11). Turn it off before sending keys or the mouse.
    pub async fn suppress(&self, on: bool) -> Result<(), SessionError> {
        self.call(|tx| Command::Suppress(on, tx)).await
    }

    /// Whether the server is asked for no picture now.
    pub fn suppressed(&self) -> bool {
        self.shared.suppressed.load(Ordering::SeqCst)
    }

    pub fn id(&self) -> u64 {
        self.shared.id
    }

    /// What the connection negotiated.
    pub fn info(&self) -> ConnectInfo {
        self.shared.info.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The desktop size.
    pub fn size(&self) -> (u16, u16) {
        let img = self.shared.image.lock().unwrap_or_else(|p| p.into_inner());
        (img.width(), img.height())
    }

    /// A copy of the whole desktop (for a screenshot).
    pub fn frame(&self) -> Frame {
        self.frame_within(usize::MAX).expect("no limit")
    }

    /// [`Session::frame`], or `None` when the desktop has more than `most` pixels; nothing is copied then.
    pub(crate) fn frame_within(&self, most: usize) -> Option<Frame> {
        let img = self.shared.image.lock().unwrap_or_else(|p| p.into_inner());
        if usize::from(img.width()) * usize::from(img.height()) > most {
            return None;
        }
        let mut rgba = img.data().to_vec();
        opaque(&mut rgba);
        Some(Frame { width: img.width(), height: img.height(), rgba })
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

    /// Evidence of a logon has been seen (with NLA the logon happened during authentication).
    pub fn logged_on(&self) -> bool {
        self.shared.logged_on.load(Ordering::SeqCst)
    }

    /// Why Windows holds a logon that has not finished, when it said so: the last of its logon dialogs it reported
    /// (`LOGON_MSG_*`), or `None` once the logon completed or continues. With NLA [`Session::logged_on`] is true from
    /// the start, so a caller that waits for the logon's later evidence (the drive, the picture) names this reason
    /// when the wait runs out.
    pub fn logon_notice(&self) -> Option<LogonNotice> {
        *self.shared.logon_notice.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn drive_status(&self) -> DriveStatus {
        self.shared.drive.status()
    }

    /// Whether the server's Display Control channel is ready (needed by [`Session::resize`]).
    pub fn can_resize(&self) -> bool {
        self.shared.display_control.load(Ordering::SeqCst)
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

    async fn call<T>(&self, make: impl FnOnce(oneshot::Sender<Result<T, SessionError>>) -> Command) -> Result<T, SessionError> {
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
        Hand { session: self, turn: Some(turn) }
    }

    /// The person's input, in the shapes of [`Hand`] (a key combination, a typed line). As [`Session::input_from_user`] it
    /// is not refused while the agents' input is paused, and who may use it is the caller's decision.
    pub fn hand_of_user(&self) -> Hand<'_> {
        Hand { session: self, turn: None }
    }

    /// Sends the human's input from the application's view. Unlike [`Session::input`] it is not refused while the
    /// input is paused: [`Session::pause_input`] stops the agents' input so that the human can take the desktop (the
    /// original `rdp.sh pause`, after which the viewer accepts the human's mouse and keyboard). Who may call it, and
    /// when, is the caller's decision.
    pub async fn input_from_user(&self, events: &[InputEvent]) -> Result<(), SessionError> {
        let ops = events.iter().map(|e| e.operation()).collect();
        self.call(|tx| Command::Input(ops, tx)).await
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
    pub async fn key(&self, scancode: Scancode, down: bool) -> Result<(), SessionError> {
        self.hand(self.turn()).key(scancode, down).await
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
    pub async fn type_text(&self, text: &str, mode: TextMode) -> Result<(), SessionError> {
        self.hand(self.turn()).type_text(text, mode).await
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

    /// Puts text on the client's side of the clipboard and announces it to the session (the session's next paste gets
    /// it). Refused above the clipboard limit.
    pub async fn set_clipboard_text(&self, text: &str) -> Result<(), SessionError> {
        if !self.shared.clipboard_enabled {
            return Err(SessionError::NotAvailable("the clipboard is off in the connection options".into()));
        }
        if text.len() > self.shared.clip.limit {
            return Err(SessionError::TooLarge { limit: self.shared.clip.limit });
        }
        let text = text.to_owned();
        self.call(|tx| Command::SetClipboard(text, tx)).await
    }

    /// The text the session last copied, waiting up to `wait` for a fetch in flight. `None` when the session has not
    /// copied text.
    pub async fn clipboard_text(&self, wait: Duration) -> Result<Option<String>, SessionError> {
        if !self.shared.clipboard_enabled {
            return Err(SessionError::NotAvailable("the clipboard is off in the connection options".into()));
        }
        let deadline = tokio::time::Instant::now() + wait;
        let mut rx = self.shared.changes.subscribe();
        loop {
            {
                let s = self.shared.clip.lock();
                if !s.remote_pending {
                    if s.remote_too_large {
                        return Err(SessionError::TooLarge { limit: self.shared.clip.limit });
                    }
                    return Ok(s.remote.clone());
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

    /// Asks the server to repaint the whole desktop.
    pub async fn request_redraw(&self) -> Result<(), SessionError> {
        self.call(Command::Redraw).await
    }

    /// Asks the server for a new desktop size (Display Control). The new size arrives with a reactivation
    /// ([`Event::Resized`]). Within 2 s of the connection or of a reactivation the request is held and sent when that
    /// time has passed (the latest request wins): xrdp crashed on an earlier one.
    ///
    /// Returns once the request was written to the connection (job-yd4.5 (6): a held request used to return `Ok` at
    /// once, before anything was sent). A held request that a later one replaced gets the later one's result: the
    /// later size is the one sent. When the session ends while the request is held, the error says so.
    pub async fn resize(&self, width: u32, height: u32) -> Result<(), SessionError> {
        if !(200..=8192).contains(&width) || !(200..=8192).contains(&height) {
            return Err(SessionError::InvalidInput(format!("size {width}x{height} outside 200-8192")));
        }
        self.call(|tx| Command::Resize(width, height, tx)).await
    }

    /// Waits until the connection is usable, not only connected (spike, pitfall 19): the whole desktop painted after a
    /// redraw request and, with a drive, the drive accepted by the server. Reports the missing piece on timeout.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<Readiness, SessionError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = self.shared.changes.subscribe();
        let mut painted_at_request = self.shared.painted.load(Ordering::SeqCst);
        let mut last_request = tokio::time::Instant::now();
        self.request_redraw().await?;
        loop {
            let painted = self.shared.painted.load(Ordering::SeqCst) > painted_at_request;
            let drive = self.drive_status();
            let drive_ok = matches!(drive, DriveStatus::NotConfigured | DriveStatus::Accepted);
            if let DriveStatus::Refused(code) = &drive {
                return Err(SessionError::NotAvailable(format!("the server refused the drive ({code})")));
            }
            if painted && drive_ok {
                let (width, height) = self.size();
                return Ok(Readiness { width, height, drive });
            }
            if let Some(e) = self.shared.ended() {
                return Err(SessionError::Ended(e.reason));
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let mut missing = Vec::new();
                if !painted {
                    missing.push("no whole desktop after a redraw request".to_owned());
                }
                match drive {
                    DriveStatus::Waiting => missing.push("drive not announced: no logon notification on the drive channel".into()),
                    DriveStatus::Announced => missing.push("drive announced, the server did not answer".into()),
                    _ => {}
                }
                return Err(SessionError::NotAvailable(format!("not usable after {} ms: {}", timeout.as_millis(), missing.join("; "))));
            }
            // An xrdp session paints only after it attached the connection: ask again every 2 s.
            if !painted && now.duration_since(last_request) >= Duration::from_secs(2) {
                painted_at_request = self.shared.painted.load(Ordering::SeqCst);
                last_request = now;
                self.request_redraw().await?;
            }
            let wake = deadline.min(last_request + Duration::from_secs(2));
            let _ = tokio::time::timeout_at(wake, rx.changed()).await;
        }
    }

    /// Ends the session: releases keys, asks the server to end the connection, waits briefly for it, closes the
    /// socket. Returns within about 2.5 s whatever the server does. The session on the server stays (a disconnect,
    /// not a logoff), so a reconnect lands in it.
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
        // Dropping the handle closes the command channel: the task then shuts down gracefully on its own. A task that
        // does not end by itself is aborted here, so nothing outlives the handle for long.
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
                    // Outside a runtime (no graceful end possible from here): end the task at once.
                    Err(_) => handle.abort(),
                }
            }
        }
    }
}

/// Records the end once: sets the reason, closes the damage streams, wakes the waiters, tells the observer.
fn finish(shared: &Shared, reason: EndReason, after: Duration) {
    let first = shared.ended.send_if_modified(|e| {
        if e.is_none() {
            *e = Some(Ended { reason: reason.clone(), after });
            true
        } else {
            false
        }
    });
    if !first {
        return;
    }
    tracing::info!(target: "partnerit_rdp", session = shared.id, "session ended after {} ms: {}", after.as_millis(), reason.message());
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

struct Runner {
    framed: Framed,
    stage: ActiveStage,
    limits: Limits,
    factory: ConnectionActivationFactory,
    input: ironrdp_input::Database,
    shared: Arc<Shared>,
    cmd_rx: mpsc::Receiver<Command>,
    clip_rx: mpsc::UnboundedReceiver<ClipboardMessage>,
    desktop: (u16, u16),
    refresh_rect: bool,
    suppress_output: bool,
    /// The client sent its shutdown request: the server's plain "user requested" is the answer.
    shutdown_sent: bool,
    last_rx: Instant,
    probed_at: Instant,
    liveness: Option<Liveness>,
    started: Instant,
    coverage: Coverage,
    status: Status,
    /// The drive's answer the observer was told last: the server can give the same one again and again.
    told_drive: Option<DriveStatus>,
    /// When the last (re)activation finished.
    activated_at: Instant,
    /// A resize held until [`RESIZE_SETTLE`] after the activation (the latest request wins), with the callers waiting
    /// for it to be sent.
    pending_resize: Option<PendingResize>,
    /// [`crate::ConnectOptions::suppress_graphics`]: Suppress Output at the start and after every reactivation, in
    /// place of a redraw. Follows [`Session::suppress`].
    suppress_graphics: bool,
}

/// A held resize: the size to send and every caller waiting for it (see [`Session::resize`]).
struct PendingResize {
    size: (u32, u32),
    waiting: Vec<oneshot::Sender<Result<(), SessionError>>>,
}

/// How long the server may take to answer in the middle of a reactivation, and to take one message.
const REACTIVATE_WAIT: Duration = Duration::from_secs(30);
const WRITE_WAIT: Duration = Duration::from_secs(60);

/// A step that needs the server, bounded: a server that went silent in it ends the session.
async fn answered_within<T>(wait: Duration, step: impl std::future::Future<Output = Result<T, EndReason>>) -> Result<T, EndReason> {
    tokio::time::timeout(wait, step).await.unwrap_or(Err(EndReason::NotAnswering(wait)))
}

impl Runner {
    async fn run(mut self) {
        let _live = LiveGuard;
        // Lock keys off, as RDP clients do after connecting; then a redraw: xrdp does not repaint when it attaches the
        // connection to the session (spike, pitfall 3).
        let sync = ironrdp_input::synchronize_event(false, false, false, false);
        let mut reason = match self.fastpath(&[sync]).await {
            Ok(()) => self.refresh().await.err(),
            Err(r) => Some(r),
        };
        if reason.is_none() {
            reason = Some(self.main_loop().await);
        }
        let reason = reason.unwrap_or(EndReason::ClientDisconnect);
        finish(&self.shared, reason, self.started.elapsed());
        // `self` (and with it the socket) is dropped here.
    }

    async fn main_loop(&mut self) -> EndReason {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        // Every handle is gone.
                        self.shutdown().await;
                        return EndReason::ClientDisconnect;
                    };
                    if let Command::Disconnect(reason) = cmd {
                        self.shutdown().await;
                        return reason;
                    }
                    if let Err(r) = self.command(cmd).await {
                        return r;
                    }
                }
                // Before the server's next PDU: answers to its clipboard requests (each a copy of the local text) are sent
                // before more requests are read, so they do not pile up.
                Some(msg) = self.clip_rx.recv() => {
                    if let Err(r) = self.clip_message(msg).await {
                        return r;
                    }
                }
                pdu = self.framed.read_pdu() => {
                    match pdu {
                        Ok((action, payload)) => {
                            if let Err(r) = self.on_pdu(action, &payload).await {
                                return r;
                            }
                        }
                        Err(e) => return EndReason::ConnectionLost(format!("{} ({:?})", e, e.kind())),
                    }
                }
                _ = tick.tick() => {
                    if let Err(r) = self.on_tick().await {
                        return r;
                    }
                }
            }
            self.publish_status();
        }
    }

    async fn write(&mut self, frame: &[u8]) -> Result<(), EndReason> {
        answered_within(WRITE_WAIT, async { self.framed.write_all(frame).await.map_err(|e| EndReason::ConnectionLost(format!("write: {e}"))) }).await
    }

    async fn on_pdu(&mut self, action: Action, payload: &[u8]) -> Result<(), EndReason> {
        self.last_rx = Instant::now();
        self.limits.frame(action, payload).map_err(EndReason::Protocol)?;
        let received_at = self.framed.last_read_at();
        let outputs = {
            let mut img = self.shared.image.lock().unwrap_or_else(|p| p.into_inner());
            self.stage.process(&mut img, action, payload, received_at)
        }
        .map_err(|e| EndReason::Protocol(format!("{}", e.report())))?;
        self.outputs(outputs).await
    }

    async fn outputs(&mut self, outputs: Vec<ActiveStageOutput>) -> Result<(), EndReason> {
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => self.write(&frame).await?,
                ActiveStageOutput::GraphicsUpdate(rect) => self.damaged(&rect),
                ActiveStageOutput::PointerDefault => {
                    let mut p = self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner());
                    p.visible = true;
                    p.shape = None;
                }
                ActiveStageOutput::PointerHidden => {
                    self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner()).visible = false;
                }
                ActiveStageOutput::PointerPosition { x, y } => {
                    let mut p = self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner());
                    (p.x, p.y) = (x, y);
                }
                ActiveStageOutput::PointerBitmap(ptr) => {
                    self.limits.pointer(&ptr).map_err(EndReason::Protocol)?;
                    let shape = PointerShape {
                        width: ptr.width,
                        height: ptr.height,
                        hotspot_x: ptr.hotspot_x,
                        hotspot_y: ptr.hotspot_y,
                        rgba: ptr.bitmap_data.clone(),
                    };
                    let mut p = self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner());
                    p.visible = true;
                    p.shape = Some(Arc::new(shape));
                }
                ActiveStageOutput::Terminate(reason) => return Err(EndReason::from_server(&reason, self.shutdown_sent)),
                ActiveStageOutput::DeactivateAll => answered_within(REACTIVATE_WAIT, self.reactivate()).await?,
                ActiveStageOutput::SaveSessionInfo { logon_complete: true } => {
                    self.shared.logged_on.store(true, Ordering::SeqCst);
                    // The logon finished: a dialog that held it is over.
                    *self.shared.logon_notice.lock().unwrap_or_else(|p| p.into_inner()) = None;
                }
                ActiveStageOutput::SessionId(id) => {
                    tracing::info!(target: "partnerit_rdp", session = self.shared.id, "the server's session id: {id}");
                }
                ActiveStageOutput::LogonErrors(info) => {
                    // Every notification is logged (no secrets: a type and a code or a session id), so a probe sees
                    // what the server says during a logon, for example when it takes over a session (job-4lj.117).
                    tracing::info!(target: "partnerit_rdp", session = self.shared.id, "logon notification: {:?} {:?}", info.error_type, info.error_data);
                    match logon_outcome(info.error_type, info.error_data) {
                        LogonOutcome::Failed(err) => {
                            tracing::info!(target: "partnerit_rdp", session = self.shared.id, "logon error notification: {}", err.message());
                            *self.shared.logon_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(err);
                            self.shared.bump();
                        }
                        LogonOutcome::Held(notice) => {
                            tracing::info!(target: "partnerit_rdp", session = self.shared.id, "logon held: {}", notice.message());
                            *self.shared.logon_notice.lock().unwrap_or_else(|p| p.into_inner()) = Some(notice);
                            self.shared.bump();
                        }
                        LogonOutcome::Continues => {
                            *self.shared.logon_notice.lock().unwrap_or_else(|p| p.into_inner()) = None;
                            self.shared.bump();
                        }
                        LogonOutcome::Other => {}
                    }
                }
                ActiveStageOutput::ServerRedirection(_) => {
                    return Err(EndReason::Protocol("the server redirected the connection; redirection is not supported".into()))
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn damaged(&mut self, rect: &InclusiveRectangle) {
        // A surface-commands PDU with only frame markers comes back as an all-zero rectangle (spike, pitfall 8).
        if rect.left == 0 && rect.top == 0 && rect.right == 0 && rect.bottom == 0 {
            return;
        }
        let r = Rect { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
        if !r.is_upright() {
            return;
        }
        if self.coverage.add(r) {
            self.shared.painted.fetch_add(1, Ordering::SeqCst);
        }
        for q in self.shared.damage.lock().unwrap_or_else(|p| p.into_inner()).iter().filter_map(Weak::upgrade) {
            q.push(r);
        }
    }

    /// The Deactivation-Reactivation Sequence (after a resize, or whenever the server sends Deactivate All).
    async fn reactivate(&mut self) -> Result<(), EndReason> {
        let mut seq = self.factory.create();
        let mut buf = WriteBuf::new();
        loop {
            let written = ironrdp_tokio::single_sequence_step_read(&mut self.framed, &mut seq, &mut buf)
                .await
                .map_err(|e| EndReason::Protocol(format!("reactivation: {}", e.report())))?;
            if written.size().is_some() {
                let frame = buf.filled().to_vec();
                self.write(&frame).await?;
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                ..
            } = seq.connection_activation_state()
            {
                let (w, h) = (desktop_size.width, desktop_size.height);
                *self.shared.image.lock().unwrap_or_else(|p| p.into_inner()) = new_image(w, h).map_err(EndReason::Protocol)?;
                self.limits.set_io_channel(seq.io_channel_id());
                if !self.stage.reactivate(
                    seq.io_channel_id(),
                    seq.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                ) {
                    return Err(EndReason::Protocol("invalid static channel chunk size after reactivation".into()));
                }
                let resized = (w, h) != self.desktop;
                self.desktop = (w, h);
                self.coverage = Coverage::new(w, h);
                if w > 0 && h > 0 {
                    let all = Rect { left: 0, top: 0, right: w - 1, bottom: h - 1 };
                    for q in self.shared.damage.lock().unwrap_or_else(|p| p.into_inner()).iter().filter_map(Weak::upgrade) {
                        q.reset_to(all);
                    }
                }
                self.shared.info.lock().unwrap_or_else(|p| p.into_inner()).desktop = (w, h);
                self.activated_at = Instant::now();
                if resized && self.shared.reported.load(Ordering::SeqCst) {
                    self.shared.observer.event(self.shared.id, &Event::Resized { width: w, height: h });
                }
                return self.refresh().await;
            }
        }
    }

    async fn fastpath(&mut self, events: &[ironrdp_pdu::input::fast_path::FastPathInputEvent]) -> Result<(), EndReason> {
        if events.is_empty() {
            return Ok(());
        }
        let outputs = {
            let mut img = self.shared.image.lock().unwrap_or_else(|p| p.into_inner());
            self.stage.process_fastpath_input(&mut img, events)
        }
        .map_err(|e| EndReason::Protocol(format!("input: {}", e.report())))?;
        self.outputs(outputs).await
    }

    async fn release_all(&mut self) -> Result<(), EndReason> {
        let events = self.input.release_all();
        self.fastpath(&events).await
    }

    /// After a (re)activation: the whole desktop again, or, on a connection without the picture, Suppress Output.
    async fn refresh(&mut self) -> Result<(), EndReason> {
        if self.suppress_graphics {
            return self.send_suppress(true).await;
        }
        self.redraw().await
    }

    /// Suppress Output without a rectangle stops graphics updates; with the whole desktop it resumes them.
    async fn send_suppress(&mut self, on: bool) -> Result<(), EndReason> {
        use ironrdp_pdu::rdp::suppress_output::SuppressOutputPdu;
        let desktop_rect = (!on).then(|| InclusiveRectangle { left: 0, top: 0, right: self.desktop.0.saturating_sub(1), bottom: self.desktop.1.saturating_sub(1) });
        self.shared.suppressed.store(on, Ordering::SeqCst);
        let mut buf = WriteBuf::new();
        self.stage
            .encode_static(&mut buf, ShareDataPdu::SuppressOutput(SuppressOutputPdu { desktop_rect }))
            .map_err(|e| EndReason::Protocol(format!("suppress output: {}", e.report())))?;
        let frame = buf.into_inner();
        self.write(&frame).await
    }

    /// One message on the link channel, fragmented by `encode_dvc_messages` into DVC data PDUs of 1590 bytes.
    async fn link_send(&mut self, data: Vec<u8>) -> Result<(), SessionError> {
        let Some(channel_id) = self.stage.get_dvc::<crate::link::LinkDvc>().map(|d| d.channel_id()) else {
            return Err(SessionError::NotAvailable("the link channel is not open".into()));
        };
        let messages: Vec<ironrdp_dvc::DvcMessage> = vec![Box::new(crate::link::Raw(data))];
        let svc = ironrdp_dvc::encode_dvc_messages(channel_id, messages, ironrdp_svc::ChannelFlags::empty()).map_err(|e| SessionError::Protocol(format!("link: {e}")))?;
        let frame = self.stage.encode_dvc_messages(svc).map_err(|e| SessionError::Protocol(format!("link: {}", e.report())))?;
        self.write(&frame).await.map_err(SessionError::Ended)
    }

    async fn redraw(&mut self) -> Result<(), EndReason> {
        self.coverage = Coverage::new(self.desktop.0, self.desktop.1);
        let frames = self
            .stage
            .request_full_redraw(self.desktop.0, self.desktop.1, self.refresh_rect, self.suppress_output)
            .map_err(|e| EndReason::Protocol(format!("redraw: {}", e.report())))?;
        for f in frames {
            self.write(&f).await?;
        }
        Ok(())
    }

    /// `Err` ends the session.
    async fn command(&mut self, cmd: Command) -> Result<(), EndReason> {
        match cmd {
            Command::Input(ops, reply) => {
                for op in &ops {
                    if let Operation::MouseMove(pos) = op {
                        let mut p = self.shared.pointer.lock().unwrap_or_else(|p| p.into_inner());
                        (p.x, p.y) = (pos.x, pos.y);
                    }
                }
                let events = self.input.apply(ops);
                let r = self.fastpath(&events).await;
                let _ = reply.send(r.as_ref().map(|_| ()).map_err(|e| SessionError::Ended(e.clone())));
                r
            }
            Command::ReleaseAll(reply) => {
                let r = self.release_all().await;
                let _ = reply.send(r.as_ref().map(|_| ()).map_err(|e| SessionError::Ended(e.clone())));
                r
            }
            Command::SetClipboard(text, reply) => {
                let ready = {
                    let mut s = self.shared.clip.lock();
                    s.local = Some(text);
                    s.version += 1;
                    s.ready
                };
                // Before the channel is ready, the backend announces the text when the server asks for the format list.
                let r = if ready {
                    self.cliprdr(|c| c.initiate_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)])).await
                } else {
                    Ok(())
                };
                let _ = reply.send(r.clone());
                Ok(())
            }
            Command::Resize(w, h, reply) => {
                let r = if self.stage.display_control_ready() != Some(true) {
                    Err(SessionError::NotAvailable("the server's Display Control channel is not ready".into()))
                } else if self.activated_at.elapsed() < RESIZE_SETTLE {
                    // Held: the answer goes when the request is sent (`on_tick`).
                    let p = self.pending_resize.get_or_insert_with(|| PendingResize { size: (w, h), waiting: Vec::new() });
                    p.size = (w, h);
                    p.waiting.push(reply);
                    return Ok(());
                } else {
                    self.send_resize(w, h).await
                };
                let _ = reply.send(r.clone());
                match r {
                    Err(SessionError::Ended(reason)) => Err(reason),
                    _ => Ok(()),
                }
            }
            Command::Redraw(reply) => {
                let r = self.redraw().await;
                let _ = reply.send(r.as_ref().map(|_| ()).map_err(|e| SessionError::Ended(e.clone())));
                r
            }
            Command::LinkSend(data, reply) => {
                let r = self.link_send(data).await;
                let ended = match &r {
                    Err(SessionError::Ended(reason)) => Some(reason.clone()),
                    _ => None,
                };
                let _ = reply.send(r);
                ended.map_or(Ok(()), Err)
            }
            Command::Suppress(on, reply) => {
                // Also what the next reactivation sends: until job-28ir it suppressed a picture that had been turned on.
                self.suppress_graphics = on;
                let r = self.send_suppress(on).await;
                let _ = reply.send(r.as_ref().map(|_| ()).map_err(|e| SessionError::Ended(e.clone())));
                r
            }
            Command::Disconnect(_) => Ok(()),
        }
    }

    async fn cliprdr(
        &mut self,
        f: impl FnOnce(
            &mut CliprdrClient,
        ) -> ironrdp_pdu::PduResult<ironrdp_cliprdr::CliprdrSvcMessages<ironrdp_cliprdr::Client>>,
    ) -> Result<(), SessionError> {
        let Some(c) = self.stage.get_svc_processor_mut::<CliprdrClient>() else {
            return Err(SessionError::NotAvailable("the server did not open the clipboard channel".into()));
        };
        let messages = f(c).map_err(|e| SessionError::Protocol(format!("clipboard: {e}")))?;
        let frame = self
            .stage
            .process_svc_processor_messages(messages)
            .map_err(|e| SessionError::Protocol(format!("clipboard: {}", e.report())))?;
        self.write(&frame).await.map_err(SessionError::Ended)
    }

    async fn clip_message(&mut self, msg: ClipboardMessage) -> Result<(), EndReason> {
        let r = match msg {
            ClipboardMessage::SendInitiateCopy(formats) => self.cliprdr(|c| c.initiate_copy(&formats)).await,
            ClipboardMessage::SendFormatData(response) => self.cliprdr(|c| c.submit_format_data(response)).await,
            ClipboardMessage::SendInitiatePaste(format) => self.cliprdr(|c| c.initiate_paste(format)).await,
            _ => Ok(()),
        };
        match r {
            Err(SessionError::Ended(reason)) => Err(reason),
            Err(e) => {
                tracing::debug!(target: "partnerit_rdp", "clipboard: {}", e.message());
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    async fn send_resize(&mut self, w: u32, h: u32) -> Result<(), SessionError> {
        match self.stage.encode_resize(w, h, None, None) {
            None => Err(SessionError::NotAvailable("the server's Display Control channel is not ready".into())),
            Some(Err(e)) => Err(SessionError::Protocol(format!("resize: {}", e.report()))),
            Some(Ok(frame)) => self.write(&frame).await.map_err(SessionError::Ended),
        }
    }

    async fn on_tick(&mut self) -> Result<(), EndReason> {
        if self.activated_at.elapsed() >= RESIZE_SETTLE {
            if let Some(PendingResize { size: (w, h), waiting }) = self.pending_resize.take() {
                let r = self.send_resize(w, h).await;
                if let Err(e) = &r {
                    tracing::info!(target: "partnerit_rdp", session = self.shared.id, "held resize not sent: {}", e.message());
                }
                for tx in waiting {
                    let _ = tx.send(r.clone());
                }
                if let Err(SessionError::Ended(reason)) = r {
                    return Err(reason);
                }
            }
        }
        // The drive backend's deferred answers (the reference client pumps them every 50 ms).
        let messages = match self.stage.get_svc_processor_mut::<Rdpdr>() {
            Some(rdpdr) => rdpdr.poll_deferred_messages().map_err(|e| EndReason::Protocol(format!("drive: {e}")))?,
            None => Vec::new(),
        };
        if !messages.is_empty() {
            let frame = self
                .stage
                .process_svc_messages_by_name(&Rdpdr::NAME, messages)
                .map_err(|e| EndReason::Protocol(format!("drive: {}", e.report())))?;
            self.write(&frame).await?;
        }
        if !self.shared.display_control.load(Ordering::SeqCst) && self.stage.display_control_ready().unwrap_or(false) {
            self.shared.display_control.store(true, Ordering::SeqCst);
        }
        if let Some(l) = self.liveness {
            if self.last_rx.max(self.probed_at).elapsed() >= l.idle {
                self.probed_at = Instant::now();
                self.probe().await?;
            }
        }
        Ok(())
    }

    /// A small Refresh Rect (the top-left 16x16 pixels), which Windows answers with a bitmap update and xrdp does not;
    /// falls back to the full redraw (Suppress Output) when the server does not take Refresh Rect.
    async fn probe(&mut self) -> Result<(), EndReason> {
        if !self.refresh_rect {
            return self.redraw().await;
        }
        let mut buf = WriteBuf::new();
        let pdu = ShareDataPdu::RefreshRectangle(RefreshRectanglePdu {
            areas_to_refresh: vec![InclusiveRectangle { left: 0, top: 0, right: 15, bottom: 15 }],
        });
        self.stage.encode_static(&mut buf, pdu).map_err(|e| EndReason::Protocol(format!("probe: {}", e.report())))?;
        let frame = buf.filled().to_vec();
        self.write(&frame).await
    }

    /// Bumps the change counter when something waiters look at changed, and reports drive changes.
    fn publish_status(&mut self) {
        let clip_version = self.shared.clip.lock().version;
        let drive = self.shared.drive.status();
        if self.shared.drive.logged_on.load(Ordering::SeqCst) && !self.shared.logged_on.load(Ordering::SeqCst) {
            self.shared.logged_on.store(true, Ordering::SeqCst);
        }
        let now = Status {
            logged_on: self.shared.logged_on.load(Ordering::SeqCst),
            drive: Some(drive.clone()),
            clip_version,
            painted: self.shared.painted.load(Ordering::SeqCst) as u64,
            display_control: self.shared.display_control.load(Ordering::SeqCst),
            size: self.desktop,
        };
        if now != self.status {
            let drive_changed = self.status.drive.as_ref() != Some(&drive);
            self.status = now;
            if drive_changed
                && matches!(drive, DriveStatus::Accepted | DriveStatus::Refused(_))
                && self.shared.reported.load(Ordering::SeqCst)
                && self.told_drive.as_ref() != Some(&drive)
            {
                self.told_drive = Some(drive.clone());
                self.shared.observer.event(self.shared.id, &Event::Drive(drive));
            }
            self.shared.bump();
        }
    }

    /// Releases keys, sends the shutdown request and waits briefly for the server to end the connection.
    async fn shutdown(&mut self) {
        let _ = self.release_all().await;
        if let Ok(outputs) = self.stage.graceful_shutdown() {
            for out in outputs {
                if let ActiveStageOutput::ResponseFrame(frame) = out {
                    if self.write(&frame).await.is_err() {
                        return;
                    }
                }
            }
        }
        self.shutdown_sent = true;
        let deadline = tokio::time::Instant::now() + SHUTDOWN_WAIT;
        loop {
            match tokio::time::timeout_at(deadline, self.framed.read_pdu()).await {
                Ok(Ok((action, payload))) => {
                    if self.on_pdu(action, &payload).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    }
}

/// What one logon notification ([MS-RDPBCGR] 2.2.10.1.1.4.1.1) means for the logon.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LogonOutcome {
    /// The logon failed: the reason is final.
    Failed(ConnectError),
    /// Windows shows one of its logon dialogs in the session; the logon may still go on (job-4lj.129).
    Held(LogonNotice),
    /// `LOGON_MSG_SESSION_CONTINUE`: the logon goes on, a dialog reported before is over.
    Continues,
    /// Logged only: `LOGON_MSG_SESSION_TERMINATE` (the session's end follows and names itself), `FailedOther`,
    /// `Warning` and NTSTATUS values nothing maps yet.
    Other,
}

fn logon_outcome(error_type: LogonErrorNotificationType, error_data: LogonErrorNotificationData) -> LogonOutcome {
    match (error_type, error_data) {
        (_, LogonErrorNotificationData::ErrorCode(LogonErrorNotificationDataErrorCode::FailedBadPassword)) => {
            LogonOutcome::Failed(ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused })
        }
        (_, LogonErrorNotificationData::ErrorCode(LogonErrorNotificationDataErrorCode::FailedUpdatePassword)) => {
            LogonOutcome::Failed(ConnectError::AccountRestricted(AccountProblem::PasswordMustChange))
        }
        (LogonErrorNotificationType::NoPermission, _) => LogonOutcome::Failed(ConnectError::AccountRestricted(AccountProblem::LogonNotGranted)),
        (LogonErrorNotificationType::AccessDenied, _) => {
            LogonOutcome::Failed(ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused })
        }
        // Each of these says only that Winlogon shows a dialog in the session. Even a refusal is not reported as a
        // failure here: the session stays connected and the dialog may be followed by a new attempt at the computer;
        // a waiter stops at once on it instead (`LogonNotice::is_final`).
        (LogonErrorNotificationType::BumpOptions, _) => LogonOutcome::Held(LogonNotice::SessionContention),
        (LogonErrorNotificationType::SessionBusyOptions, _) => LogonOutcome::Held(LogonNotice::SessionBusy),
        (LogonErrorNotificationType::DisconnectRefused, _) => LogonOutcome::Held(LogonNotice::DisconnectRefused),
        (LogonErrorNotificationType::ReconnectOptions, _) => LogonOutcome::Held(LogonNotice::Reconnection),
        (LogonErrorNotificationType::SessionContinue, _) => LogonOutcome::Continues,
        _ => LogonOutcome::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logon_notifications_map_to_outcomes() {
        use LogonErrorNotificationType as T;
        // The LOGON_MSG_* types always carry a session id (as ironrdp decodes them).
        let id = || LogonErrorNotificationData::SessionId(2);
        assert_eq!(logon_outcome(T::BumpOptions, id()), LogonOutcome::Held(LogonNotice::SessionContention));
        assert_eq!(logon_outcome(T::SessionBusyOptions, id()), LogonOutcome::Held(LogonNotice::SessionBusy));
        assert_eq!(logon_outcome(T::DisconnectRefused, id()), LogonOutcome::Held(LogonNotice::DisconnectRefused));
        assert_eq!(logon_outcome(T::ReconnectOptions, id()), LogonOutcome::Held(LogonNotice::Reconnection));
        assert_eq!(logon_outcome(T::SessionContinue, id()), LogonOutcome::Continues);
        assert_eq!(logon_outcome(T::SessionTerminate, id()), LogonOutcome::Other);
        // The failures keep their mapping.
        assert_eq!(
            logon_outcome(T::NoPermission, id()),
            LogonOutcome::Failed(ConnectError::AccountRestricted(AccountProblem::LogonNotGranted))
        );
        let bad = LogonErrorNotificationData::ErrorCode(LogonErrorNotificationDataErrorCode::FailedBadPassword);
        assert_eq!(
            logon_outcome(T::NtStatus(0xC000_006D), bad),
            LogonOutcome::Failed(ConnectError::AuthenticationFailed { evidence: AuthEvidence::ServerRefused })
        );
        // Decoded from the wire values, as the server sends them.
        assert_eq!(logon_outcome(T::from_u32(0xFFFF_FFFB), id()), LogonOutcome::Held(LogonNotice::SessionContention));
        assert_eq!(logon_outcome(T::from_u32(0xFFFF_FFF8), id()), LogonOutcome::Held(LogonNotice::SessionBusy));
        // Only a refusal ends a wait at once, and every notice names the other account's session in its reason.
        assert!(LogonNotice::DisconnectRefused.is_final());
        assert!(!LogonNotice::SessionBusy.is_final() && !LogonNotice::SessionContention.is_final());
        let held = ConnectError::LogonHeld { notice: LogonNotice::SessionBusy, after: Duration::from_secs(30) };
        assert!(held.message().starts_with("no logon after 30 s: another account is signed in"), "{}", held.message());
        assert!(held.is_retryable());
    }

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect {
        Rect { left, top, right, bottom }
    }

    fn pending(q: &DamageQueue) -> Vec<Rect> {
        q.state.lock().unwrap().rects.clone()
    }

    #[test]
    fn a_rectangle_without_pixels_is_no_region() {
        let img = new_image(64, 48).unwrap();
        for r in [rect(10, 10, 5, 20), rect(10, 10, 20, 5), rect(63, 47, 0, 0), rect(64, 0, 70, 5)] {
            assert!(copy_region(&img, r).is_none(), "{r:?}");
        }
        let one = copy_region(&img, rect(63, 47, 900, 900)).unwrap();
        assert_eq!((one.width, one.height, one.rgba.len()), (1, 1, 4));
    }

    #[tokio::test]
    async fn a_step_the_server_never_finishes_ends_the_session() {
        let short = Duration::from_millis(50);
        let r = answered_within(short, std::future::pending::<Result<(), EndReason>>()).await;
        assert_eq!(r, Err(EndReason::NotAnswering(short)));
        assert_eq!(answered_within(REACTIVATE_WAIT, async { Ok(1) }).await, Ok(1));
    }

    #[test]
    fn damage_of_a_slow_consumer_coalesces() {
        // Many small disjoint rectangles: kept up to the limit, then merged into their bounding box.
        let q = DamageQueue::default();
        for i in 0..100u16 {
            q.push(rect(i * 10, 0, i * 10 + 1, 1));
            assert!(pending(&q).len() <= MAX_PENDING_RECTS, "bounded at push {i}");
        }
        let all: u64 = pending(&q).iter().map(|r| r.area()).sum();
        assert!(all <= rect(0, 0, 991, 1).area(), "never more pixels than the bounding box");

        // Repeated whole-desktop damage: one rectangle, not one copy per update.
        let q = DamageQueue::default();
        for _ in 0..50 {
            q.push(rect(0, 0, 1279, 799));
        }
        assert_eq!(pending(&q), vec![rect(0, 0, 1279, 799)]);

        // Disjoint rectangles whose areas fit in their bounding box stay apart.
        let q = DamageQueue::default();
        q.push(rect(0, 0, 9, 9));
        q.push(rect(100, 100, 109, 109));
        assert_eq!(pending(&q).len(), 2);
    }

    #[test]
    fn coverage_completes_once() {
        let mut c = Coverage::new(100, 40);
        assert!(!c.add(rect(0, 0, 63, 39)));
        assert!(c.add(rect(64, 0, 99, 39)), "the whole desktop painted");
        assert!(!c.add(rect(0, 0, 99, 39)), "reported once");
    }
}
