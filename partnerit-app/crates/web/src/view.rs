//! The view source: a tab's screencast (PNG frames) for the window's desktop view, with the view's flow control, and
//! the user's input. Shaped so the window (work package 8.3) can implement `desktop_view::Source` on it: frames are
//! whole PNG pictures of the viewport in frame (device) pixels, the size follows the frames, the pointer is the
//! user's last position, and the end is the session's [`crate::EndReason`]. PNG since work package 9.10c: the desktop
//! view compares each picture with the previous one and codes the changes itself, which needs lossless pictures (a
//! JPEG's noise would make text change everywhere and would be coded twice).
//!
//! Flow control: the browser's `Page.screencastFrameAck` is sent only when the view acknowledges a frame
//! ([`FrameStream::ack`]), so the view's drawing speed sets the rate. At most `max_unacked` frames are handed out
//! unacknowledged; a frame that arrives beyond that is held (unacknowledged to the browser) until the view catches up.
//!
//! The browser skips what changes while `max_unacked` frames are in flight to it (held ones count), and it does not
//! send the skipped state once it may send again: it sends a frame only when the page draws something new. A view that
//! stops acknowledging (the window's tab is hidden, job-7vpp) therefore got the frames of the first changes only, and
//! after it caught up the picture stayed on that intermediate state (a page half loaded, a field before the agent typed
//! into it) until the page changed again. So when the browser may have skipped a change (its frames in flight reached
//! the limit, or a frame was dropped) and the view has since acknowledged every frame, the view waits [`SETTLE`] for a
//! frame and, when none comes, restarts the screencast: the browser's first frame of a screencast is the current page.
//!
//! A new size (the view opens, the window is resized): the browser's first frames after `Emulation.
//! setDeviceMetricsOverride` can still be of the viewport before, scaled into the new frame size (job-j35e: a view opened
//! at 800x600 on a tab of 1280x800 got a first frame of 800x500). The window would draw that picture at the wrong size and
//! map the user's pointer by it, and its size would jump with the next frame. So until a frame of the new size comes, for
//! at most [`RESIZE_GRACE`], frames whose picture is another size are acknowledged and dropped;
//! when none of the new size comes meanwhile, the screencast is restarted as after a skip (above). Dropping was chosen
//! over waiting for the new metrics before the screencast starts: the browser gives no event when its compositor has
//! drawn at the new size, and a frame already in flight would come anyway.
//!
//! A screencast that sends nothing (job-o4rp): the browser sends its first frame by itself, but when it does not (the page
//! has drawn nothing at the new size yet), the next one comes only when the page changes, and the view stayed grey until
//! then, on a still page for good. So each start is watched: without a frame after [`QUIET`] it is started again, and from
//! the second time the picture is taken with a screenshot, which makes the browser draw, until a frame comes.
//!
//! The screencast's parameters ([`Screencast`]: the share of the viewport's size the pictures are scaled to, every n-th
//! frame) are the view's and may change while it runs ([`WebSession::set_screencast`]). A scaled picture is smaller
//! than the viewport ([`Frame::view_width`]); the desktop view keeps the default, the whole viewport.

use crate::error::{Result, WebError};
use crate::input::{InputState, UserInput};
use crate::session::{Inner, State, WebSession};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Weak;
use tokio::sync::mpsc;

/// One screencast frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub tab: String,
    /// The PNG as the browser encoded it.
    pub png: Vec<u8>,
    /// The picture's size in pixels (read from the PNG).
    pub width: u16,
    pub height: u16,
    /// The size the picture is shown at: the viewport times the device scale (larger than the picture when the
    /// screencast scales it down).
    pub view_width: u16,
    pub view_height: u16,
    /// The viewport's CSS size and the page's scroll offset at the frame (from the frame's metadata).
    pub css_width: f64,
    pub css_height: f64,
    pub scroll_x: f64,
    pub scroll_y: f64,
    /// Counts the tab's frames from 1.
    pub seq: u64,
}

/// The parameters of a view's screencast (`Page.startScreencast`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Screencast {
    /// The pictures' size as a share of the viewport's (times the device scale), at most 1: `maxWidth`, `maxHeight`.
    pub scale: f64,
    /// Only every n-th frame the browser draws is sent (`everyNthFrame`), at least 1.
    pub every_nth_frame: u32,
}

impl Default for Screencast {
    fn default() -> Self {
        Screencast { scale: 1.0, every_nth_frame: 1 }
    }
}

/// How long a view that caught up waits for a frame before it asks the browser for the current page (see the head).
pub const SETTLE: std::time::Duration = std::time::Duration::from_millis(300);

/// How long after a new size frames of another viewport size are dropped (see the head).
pub const RESIZE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a started screencast may send nothing before the view helps itself (see the head).
pub const QUIET: std::time::Duration = std::time::Duration::from_millis(700);
/// How long a screenshot in place of a frame may take: a page behind a script dialog gives none.
const SHOT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// In place of the browser's id for a picture that is no frame of the screencast: nothing to acknowledge.
const NO_FRAME: i64 = i64::MIN;

/// Tests: the frames of the browser are lost.
#[cfg(test)]
static SILENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Numbers the views, so that a stream that was replaced does not stop its successor when it is dropped.
static NEXT_VIEW: AtomicU64 = AtomicU64::new(1);

pub(crate) struct View {
    /// Which [`FrameStream`] this view belongs to.
    generation: u64,
    tx: mpsc::Sender<Frame>,
    max: usize,
    cast: Screencast,
    /// The browser's ids of frames handed out and not yet acknowledged by the view.
    unacked: VecDeque<i64>,
    /// Frames received beyond `max`, not acknowledged to the browser.
    held: VecDeque<(i64, Frame)>,
    seq: u64,
    pub css: (u32, u32),
    /// The browser may have skipped a change since the view last caught up: its frames in flight reached `max`, or a
    /// frame was dropped.
    skipped: bool,
    /// A check after [`SETTLE`] is waiting (at most one at a time).
    settling: bool,
    /// When the view got its size, until a frame of that size came: frames of another size are dropped meanwhile.
    resized: Option<std::time::Instant>,
    /// Counts the frames that came from the screencast, dropped ones too; a start is watched until it grows.
    came: u64,
    /// A start is being watched (at most one task at a time).
    watched: bool,
}

/// The PNG signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// The width and height of a PNG (its first chunk, `IHDR`); `None` when it is not a PNG or larger than a desktop.
pub fn png_size(b: &[u8]) -> Option<(u16, u16)> {
    if b.len() < 24 || b[..8] != PNG_SIGNATURE || &b[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
    let h = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
    Some((u16::try_from(w).ok()?, u16::try_from(h).ok()?))
}

/// A screencast frame from the browser (called by the event task: only state changes and posts).
pub(crate) fn on_frame(ws: &WebSession, session: &str, p: &Value) {
    let inner = &ws.inner;
    let id = p["sessionId"].as_i64().unwrap_or_default();
    #[cfg(test)]
    if SILENT.load(Ordering::Relaxed) {
        return;
    }
    let ack = |id: i64| inner.conn.post("Page.screencastFrameAck", json!({"sessionId": id}), Some(session));
    let mut st = inner.st();
    let Some((tab_id, tab)) = st.tabs.iter_mut().find(|(_, t)| t.session == session) else { return };
    let Some(view) = tab.view.as_mut() else {
        // A frame after the view stopped.
        ack(id);
        return;
    };
    view.came += 1;
    let Ok(png) = base64::engine::general_purpose::STANDARD.decode(p["data"].as_str().unwrap_or_default()) else {
        ack(id);
        return;
    };
    let Some((width, height)) = png_size(&png) else {
        ack(id);
        return;
    };
    let m = &p["metadata"];
    if let Some(at) = view.resized {
        // The picture's own size, not the frame's metadata: measured, a stale frame's metadata already names the new
        // viewport while its picture is the old one scaled into the new bounds (800x500 for 800x600).
        let scale = view.cast.scale.clamp(0.1, 1.0);
        let (w, h) = ((f64::from(view.css.0) * inner.dsf * scale).round(), (f64::from(view.css.1) * inner.dsf * scale).round());
        if (f64::from(width) - w).abs() <= 2.0 && (f64::from(height) - h).abs() <= 2.0 {
            view.resized = None;
        } else if at.elapsed() < RESIZE_GRACE {
            // A frame of the viewport before the new size: never shown. The browser sends the next one when the page
            // draws at the new size; should it not, the view asks for the current page (as after a skipped change).
            ack(id);
            view.skipped = true;
            if !view.settling && view.unacked.is_empty() && view.held.is_empty() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    view.skipped = false;
                    view.settling = true;
                    let (ws, tab, generation, seq) = (ws.clone(), tab_id.clone(), view.generation, view.seq);
                    rt.spawn(async move { ws.settle(tab, generation, seq).await });
                }
            }
            return;
        } else {
            view.resized = None;
        }
    }
    view.seq += 1;
    let (vw, vh) = (f64::from(view.css.0) * inner.dsf, f64::from(view.css.1) * inner.dsf);
    let frame = Frame {
        tab: tab_id.clone(),
        png,
        width,
        height,
        view_width: vw.round().clamp(1.0, f64::from(u16::MAX)) as u16,
        view_height: vh.round().clamp(1.0, f64::from(u16::MAX)) as u16,
        css_width: m["deviceWidth"].as_f64().unwrap_or_default(),
        css_height: m["deviceHeight"].as_f64().unwrap_or_default(),
        scroll_x: m["scrollOffsetX"].as_f64().unwrap_or_default(),
        scroll_y: m["scrollOffsetY"].as_f64().unwrap_or_default(),
        seq: view.seq,
    };
    if view.unacked.len() < view.max && view.held.is_empty() {
        if view.tx.try_send(frame).is_ok() {
            view.unacked.push_back(id);
        } else {
            // Dropped (the stream's buffer still holds frames of a screencast that was restarted): the view lacks it.
            view.skipped = true;
            ack(id);
        }
    } else {
        view.held.push_back((id, frame));
        // Safety valve (the browser keeps only a few frames in flight, so this is not expected): the oldest held
        // frame is dropped and acknowledged rather than letting memory grow.
        if view.held.len() > view.max * 2 {
            if let Some((old, _)) = view.held.pop_front() {
                ack(old);
            }
        }
    }
    // The browser holds back further frames while this many are in flight, and skips the changes meanwhile.
    if view.unacked.len() + view.held.len() >= view.max {
        view.skipped = true;
    }
}

/// The frames of one tab's view. Dropping it stops the screencast.
pub struct FrameStream {
    rx: mpsc::Receiver<Frame>,
    tab: String,
    generation: u64,
    inner: Weak<Inner>,
}

impl FrameStream {
    /// The next frame; `None` once the view or the session has ended.
    pub async fn next(&mut self) -> Option<Frame> {
        self.rx.recv().await
    }

    /// The view has drawn `count` frames: the browser may send more.
    pub fn ack(&self, count: usize) {
        if let Some(i) = self.inner.upgrade() {
            WebSession { inner: i }.ack_frames(&self.tab, count);
        }
    }

    pub fn tab(&self) -> &str {
        &self.tab
    }
}

impl Drop for FrameStream {
    fn drop(&mut self) {
        // Only its own view: a view opened on the tab after this one replaced it keeps running (work package 8.3: the
        // window reopens a view when the page switches tabs or is shown again, and the old stream is dropped late).
        if let Some(i) = self.inner.upgrade() {
            WebSession { inner: i }.stop_view_of(&self.tab, self.generation);
        }
    }
}

impl WebSession {
    /// Starts the view of a tab at a CSS size: the viewport is set to it, the screencast starts at the device scale
    /// with the parameters `cast`. At most `max_unacked` frames are handed out before the view acknowledges (the
    /// desktop view's window is 3; the browser is told the same, `maxFramesInFlight`). A view already open on the tab
    /// is replaced.
    pub async fn view(&self, tab: &str, css: (u32, u32), max_unacked: usize, cast: Screencast) -> Result<FrameStream> {
        let max = max_unacked.max(1);
        let (tx, rx) = mpsc::channel(max);
        let generation = NEXT_VIEW.fetch_add(1, Ordering::Relaxed);
        self.stop_view(tab);
        {
            let mut st = self.inner.st();
            let t = st.tabs.get_mut(tab).ok_or_else(|| WebError::NoSuchTab(tab.to_owned()))?;
            t.view = Some(View { generation, tx, max, cast, unacked: VecDeque::new(), held: VecDeque::new(), seq: 0, css, skipped: false, settling: false, resized: None, came: 0, watched: false });
        }
        // Before the calls: when they fail, or the caller gives up while they run, its drop ends the view.
        let stream = FrameStream { rx, tab: tab.to_owned(), generation, inner: std::sync::Arc::downgrade(&self.inner) };
        self.resize_view(tab, css).await?;
        Ok(stream)
    }

    /// Changes the parameters of the view's screencast; the screencast restarts with them when they differ. No error
    /// when no view is open on the tab.
    pub async fn set_screencast(&self, tab: &str, cast: Screencast) -> Result<()> {
        let css = {
            let mut st = self.inner.st();
            let Some(v) = st.tabs.get_mut(tab).and_then(|t| t.view.as_mut()) else { return Ok(()) };
            if v.cast == cast {
                return Ok(());
            }
            v.cast = cast;
            v.css
        };
        self.resize_view(tab, css).await
    }

    /// Changes the view's CSS size (the window was resized). The device scale stays the launch's.
    pub async fn resize_view(&self, tab: &str, css: (u32, u32)) -> Result<()> {
        let s = self.tab_session(tab)?;
        let css = (css.0.max(50), css.1.max(50));
        let mut cast = Screencast::default();
        let mut max = 3;
        let restart = match self.inner.st().tabs.get_mut(tab).and_then(|t| t.view.as_mut()) {
            Some(v) => {
                if v.css != css || v.seq == 0 {
                    v.resized = Some(std::time::Instant::now());
                }
                v.css = css;
                cast = v.cast;
                max = v.max;
                // The screencast restarts at the new size: frames of the old one are no longer acknowledged (the
                // browser forgets them), and the held ones were never shown.
                let was = !v.unacked.is_empty() || v.seq > 0;
                v.unacked.clear();
                v.held.clear();
                was
            }
            None => false,
        };
        let d = self.inner.dsf;
        let c = &self.inner.conn;
        if restart {
            let _ = c.call("Page.stopScreencast", json!({}), Some(&s)).await;
        }
        // Not waited for: the browser answers once the page has drawn at the new size, which a page on its way to another
        // one, a busy page or one behind a script dialog does late or never, while the screencast sends the picture there is
        // (job-o4rp). The calls are taken in the order they are sent.
        c.post("Emulation.setDeviceMetricsOverride", json!({"width": css.0, "height": css.1, "deviceScaleFactor": d, "mobile": false}), Some(&s));
        self.start_screencast(&s, css, cast, max).await?;
        self.watch_start(tab);
        Ok(())
    }

    /// Watches the screencast that was started until its first frame (see the head).
    fn watch_start(&self, tab: &str) {
        let (generation, came) = {
            let mut st = self.inner.st();
            let Some(v) = st.tabs.get_mut(tab).and_then(|t| t.view.as_mut()) else { return };
            if std::mem::replace(&mut v.watched, true) {
                return;
            }
            (v.generation, v.came)
        };
        let (ws, tab) = (self.clone(), tab.to_owned());
        tokio::spawn(async move {
            let mut quiet = 0u32;
            loop {
                tokio::time::sleep(QUIET).await;
                let (session, css, cast, max, idle) = {
                    let mut st = ws.inner.st();
                    let Some(t) = st.tabs.get_mut(&tab) else { return };
                    let session = t.session.clone();
                    let Some(v) = t.view.as_mut().filter(|v| v.generation == generation) else { return };
                    if v.came != came {
                        v.watched = false;
                        return;
                    }
                    (session, v.css, v.cast, v.max, v.unacked.is_empty())
                };
                quiet += 1;
                if quiet == 1 {
                    let _ = ws.inner.conn.call("Page.stopScreencast", json!({}), Some(&session)).await;
                    let _ = ws.start_screencast(&session, css, cast, max).await;
                } else if idle {
                    // The view has drawn the last picture (a hidden one draws none, and gets no more).
                    if quiet == 2 {
                        tracing::warn!("the screencast of a tab sends no picture: the view gets screenshots until it does");
                    }
                    let shot = ws.inner.conn.call_timeout("Page.captureScreenshot", json!({"format": "png"}), Some(&session), SHOT_WAIT).await;
                    if let Ok(v) = shot {
                        ws.show_screenshot(&tab, generation, came, &v);
                    }
                }
            }
        });
    }

    /// Hands a screenshot to the view in place of a frame, unless a frame came meanwhile.
    fn show_screenshot(&self, tab: &str, generation: u64, came: u64, answer: &Value) {
        let Ok(png) = base64::engine::general_purpose::STANDARD.decode(answer["data"].as_str().unwrap_or_default()) else { return };
        let Some((width, height)) = png_size(&png) else { return };
        let mut st = self.inner.st();
        let Some(v) = st.tabs.get_mut(tab).and_then(|t| t.view.as_mut()).filter(|v| v.generation == generation && v.came == came && v.unacked.is_empty()) else { return };
        let of = |css: u32| (f64::from(css) * self.inner.dsf).round().clamp(1.0, f64::from(u16::MAX)) as u16;
        let frame = Frame {
            tab: tab.to_owned(),
            png,
            width,
            height,
            view_width: of(v.css.0),
            view_height: of(v.css.1),
            css_width: f64::from(v.css.0),
            css_height: f64::from(v.css.1),
            scroll_x: 0.0,
            scroll_y: 0.0,
            seq: v.seq + 1,
        };
        if v.tx.try_send(frame).is_ok() {
            v.seq += 1;
            v.unacked.push_back(NO_FRAME);
        }
    }

    async fn start_screencast(&self, s: &str, css: (u32, u32), cast: Screencast, max: usize) -> Result<()> {
        let d = self.inner.dsf;
        let scale = cast.scale.clamp(0.1, 1.0);
        let (w, h) = ((css.0 as f64 * d * scale).round() as u32, (css.1 as f64 * d * scale).round() as u32);
        let params = json!({
            "format": "png",
            "maxWidth": w.max(1),
            "maxHeight": h.max(1),
            "everyNthFrame": cast.every_nth_frame.max(1),
            "maxFramesInFlight": max,
        });
        self.inner.conn.call("Page.startScreencast", params, Some(s)).await?;
        Ok(())
    }

    /// [`SETTLE`] after the view caught up from a time the browser may have skipped changes: when no frame came
    /// meanwhile, the screencast restarts and the browser sends the current page. Nothing when the view was replaced,
    /// a frame came, or frames are in flight again.
    async fn settle(&self, tab: String, generation: u64, seq: u64) {
        tokio::time::sleep(SETTLE).await;
        let (session, css, cast, max) = {
            let mut st = self.inner.st();
            let Some(t) = st.tabs.get_mut(&tab) else { return };
            let session = t.session.clone();
            let Some(v) = t.view.as_mut().filter(|v| v.generation == generation) else { return };
            v.settling = false;
            if v.seq != seq || !v.unacked.is_empty() || !v.held.is_empty() {
                return;
            }
            (session, v.css, v.cast, v.max)
        };
        let _ = self.inner.conn.call("Page.stopScreencast", json!({}), Some(&session)).await;
        if let Err(e) = self.start_screencast(&session, css, cast, max).await {
            tracing::debug!("the screencast of tab {tab} did not restart: {e}");
        }
    }

    /// The view drew `count` frames: acknowledges them to the browser and hands out held ones.
    pub fn ack_frames(&self, tab: &str, count: usize) {
        let mut st = self.inner.st();
        let Some(t) = st.tabs.get_mut(tab) else { return };
        let session = t.session.clone();
        let Some(v) = t.view.as_mut() else { return };
        for _ in 0..count {
            let Some(id) = v.unacked.pop_front() else { break };
            if id == NO_FRAME {
                continue;
            }
            self.inner.conn.post("Page.screencastFrameAck", json!({"sessionId": id}), Some(&session));
        }
        while v.unacked.len() < v.max {
            let Some((id, f)) = v.held.pop_front() else { break };
            if v.tx.try_send(f).is_ok() {
                v.unacked.push_back(id);
            } else {
                v.skipped = true;
                self.inner.conn.post("Page.screencastFrameAck", json!({"sessionId": id}), Some(&session));
            }
        }
        // Caught up after the browser may have skipped a change: look again in a moment (see the head). Outside a
        // runtime (never in the application) the check is left out.
        if v.skipped && !v.settling && v.unacked.is_empty() && v.held.is_empty() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                v.skipped = false;
                v.settling = true;
                let (ws, tab, generation, seq) = (self.clone(), tab.to_owned(), v.generation, v.seq);
                rt.spawn(async move { ws.settle(tab, generation, seq).await });
            }
        }
    }

    /// Frames handed out and not yet acknowledged by the view.
    pub fn unacked_frames(&self, tab: &str) -> usize {
        self.inner.st().tabs.get(tab).and_then(|t| t.view.as_ref()).map(|v| v.unacked.len()).unwrap_or(0)
    }

    /// Stops the tab's view when it is still the one of `generation`.
    pub(crate) fn stop_view_of(&self, tab: &str, generation: u64) {
        self.stop_view_if(tab, Some(generation));
    }

    pub(crate) fn stop_view(&self, tab: &str) {
        self.stop_view_if(tab, None);
    }

    fn stop_view_if(&self, tab: &str, generation: Option<u64>) {
        let mut st = self.inner.st();
        let Some(t) = st.tabs.get_mut(tab) else { return };
        if generation.is_some_and(|g| t.view.as_ref().map(|v| v.generation) != Some(g)) {
            return;
        }
        let Some(v) = t.view.take() else { return };
        let s = t.session.clone();
        self.inner.conn.post("Page.stopScreencast", json!({}), Some(&s));
        for id in v.unacked.into_iter().chain(v.held.into_iter().map(|h| h.0)).filter(|id| *id != NO_FRAME) {
            self.inner.conn.post("Page.screencastFrameAck", json!({"sessionId": id}), Some(&s));
        }
    }

    /// The user's input from the window's view (frame pixels). Sent without waiting for the page: a script dialog
    /// opened by a click would otherwise hold the call (spike 8.0).
    pub fn input_from_user(&self, tab: &str, events: &[UserInput]) -> Result<()> {
        let mut st = self.inner.st();
        if !st.tabs.contains_key(tab) {
            return Err(WebError::NoSuchTab(tab.to_owned()));
        }
        for e in events {
            if !self.waits_for_paste(&mut st, tab, e) {
                self.send_input(&mut st, tab, e);
            }
        }
        Ok(())
    }

    pub(crate) fn send_input(&self, st: &mut State, tab: &str, e: &UserInput) {
        let Some(t) = st.tabs.get_mut(tab) else { return };
        let edits = t.input.can_edit(e);
        let calls = t.input.translate(e, self.inner.dsf);
        self.send_calls(st, tab, calls, edits, (InputState::can_leave(e), InputState::can_move_focus(e)));
        self.pressed(st, tab, e);
    }

    /// Sends the calls of one input of the person: whether it can change a field, make the page leave, and move the focus.
    pub(crate) fn send_calls(&self, st: &mut State, tab: &str, calls: Vec<(&'static str, Value)>, edits: bool, (leaves, moves_focus): (bool, bool)) {
        let Some(t) = st.tabs.get_mut(tab) else { return };
        let mut last = None;
        for (m, p) in calls {
            // Counted until the browser answers: a reading of the page waits for it (`typed.rs`).
            last = Some(self.inner.conn.post_input(m, p, Some(&t.session)));
        }
        if let Some(c) = t.control.as_mut().filter(|_| edits) {
            if c.note_input(last, leaves, moves_focus) {
                self.follow_typing(tab.to_owned());
            }
        }
    }

    /// The user's pointer in frame pixels.
    pub fn pointer(&self, tab: &str) -> (f64, f64) {
        self.inner.st().tabs.get(tab).map(|t| t.input.pointer(self.inner.dsf)).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_png_size() {
        // The signature, then IHDR: length 13, width 640, height 300, 8-bit RGBA.
        let mut b = PNG_SIGNATURE.to_vec();
        b.extend_from_slice(&[0, 0, 0, 13]);
        b.extend_from_slice(b"IHDR");
        b.extend_from_slice(&640u32.to_be_bytes());
        b.extend_from_slice(&300u32.to_be_bytes());
        b.extend_from_slice(&[8, 6, 0, 0, 0]);
        assert_eq!(png_size(&b), Some((640, 300)));
        assert_eq!(png_size(b"not a png"), None);
        b[16..20].copy_from_slice(&70_000u32.to_be_bytes());
        assert_eq!(png_size(&b), None, "wider than a desktop can be");
    }

    /// job-o4rp: a browser whose screencast sends nothing gives the view its picture by screenshots, and the page's changes
    /// after it; its own frames take over when they come.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_screencast_is_replaced_by_screenshots() {
        if let Err(e) = crate::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        let (profile, downloads) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (ws, _events) = WebSession::launch(crate::SessionOptions::new(profile.path(), downloads.path())).await.expect("the browser starts");
        let tab = ws.first_tab().expect("a first tab");
        let wait = std::time::Duration::from_secs(20);
        SILENT.store(true, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let mut view = ws.view(&tab, (900, 600), 3, Screencast::default()).await.unwrap();
        let first = tokio::time::timeout(wait, view.next()).await.expect("a picture in time").unwrap();
        println!("the first picture after {:?}", started.elapsed());
        assert_eq!((first.width, first.height), (900, 600));
        // Not acknowledged: a hidden view gets no more.
        assert!(tokio::time::timeout(QUIET * 4, view.next()).await.is_err(), "no picture before the last one is drawn");
        view.ack(1);
        let session = ws.tab_session(&tab).unwrap();
        ws.inner.conn.call("Runtime.evaluate", json!({"expression": "document.documentElement.style.background = 'red'"}), Some(&session)).await.unwrap();
        let changed = async {
            loop {
                let f = view.next().await.unwrap();
                view.ack(1);
                if f.png != first.png {
                    return;
                }
            }
        };
        tokio::time::timeout(wait, changed).await.expect("the page's change");
        // Frames again: the screenshots stop.
        SILENT.store(false, Ordering::Relaxed);
        ws.resize_view(&tab, (800, 500)).await.unwrap();
        let resized = async {
            loop {
                let f = view.next().await.unwrap();
                view.ack(1);
                if (f.width, f.height) == (800, 500) {
                    return;
                }
            }
        };
        tokio::time::timeout(wait, resized).await.expect("a frame of the new size");
        tokio::time::sleep(QUIET * 2).await;
        assert!(!ws.inner.st().tabs[&tab].view.as_ref().unwrap().watched, "a frame ends the watch");
        let _ = ws.close().await;
    }
}
