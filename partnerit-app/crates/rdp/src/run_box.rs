//! Starting a program through the Run box of a Windows session (Win+R) without typing blind (job-28ir).
//!
//! The original (`rdp.sh`, `worker_start`) and this application until v0.3.0 pressed Win+R, waited a second, typed the
//! PowerShell worker's line and pressed Enter, whatever the session showed. Two things were wrong with that:
//!
//! - **The text can go into another program.** In a session whose shell does not answer (explorer ended), Win+R opens
//!   nothing and Windows hands the keys to the program in front: on the win11 VM a text window got `r`, and then the
//!   whole line and Enter would follow. The owner found the line in a text field of a web page.
//! - **Windows can drop every key.** While a client asks for no picture (Suppress Output,
//!   [`crate::ConnectOptions::suppress_graphics`]), Windows can leave the session without a foreground window, as for a
//!   minimised Remote Desktop client: keys arrive at the session and reach nothing. Seen from inside the session on
//!   the win11 VM: suppressed, no window in front and no Run box; picture on, Win+R works; suppressed again, dead again.
//!
//! So [`type_into_run_box`] turns the picture on for the start and goes on only while the picture proves each step:
//!
//! 1. **The shell answers.** The Win key alone puts no character anywhere. Pressed once it must change the picture (Start
//!    opens), pressed again it must bring the picture back, pressed a third time it must show the same change again. No
//!    animation, video or slowly loading page behaves so. Without this, nothing else is sent.
//! 2. **The Run box opens.** Win+R is pressed while Start is open and has the focus: where Windows does not take Win+R (a
//!    policy that turns the Windows key combinations off), the `r` stays in Start's own search and reaches no program.
//!    Then the Run box must be in the picture and Start must be gone. The box is recognised by its layout
//!    ([`find_run_box`]), which is the same in every language, theme and scaling: three equal buttons in a row under one
//!    wide field. When the same box stood there before, the mouse pointer tells a window from a picture of one.
//! 3. **The text arrives in it.** The first character goes alone, the others in parts of at most [`PART`]. The last
//!    character of each part must change the text in the field before anything else is sent, and Enter follows only the
//!    last character of the line.
//!
//! What it does not promise. Nothing here holds the focus. A program that takes it while the line is typed gets the rest
//! of that part, at most [`PART`] characters; the part's last character then does not show in the field, and neither
//! the rest of the line nor Enter is sent. A program that takes the focus in the moment between the last look at the
//! picture and the next key gets that key, which can be Enter. And a full-screen Remote Desktop client inside the session
//! shows the other computer's Start and Run box, which look the same.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use crate::error::SessionError;
use crate::input::{Combo, Key, TextMode};
use crate::session::{Frame, Hand, PointerShape, TYPE_DELAY};

/// Why [`type_into_run_box`] did not start the line. Unless it says otherwise, no character was typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunBoxError {
    /// The session gave no picture, so nothing in it could be checked.
    NoPicture(String),
    /// The Win key does not open Start: the shell (explorer) does not run or hangs, or Windows shows something in front of
    /// it (its first-run pages for a new account, a UAC prompt, a message at the sign-in).
    ShellNotAnswering,
    /// The shell answers, but Win+R brings no Run box.
    RunBoxMissing,
    /// The Run box was there, but what was typed did not show in it; Enter was not pressed.
    TextNotSeen,
    Session(SessionError),
}

impl RunBoxError {
    pub fn message(&self) -> String {
        match self {
            RunBoxError::NoPicture(why) => format!("the session's picture could not be read, so nothing was typed ({why})"),
            RunBoxError::ShellNotAnswering => {
                "the Windows desktop does not answer: the Windows key does not open Start in this session, so nothing was typed. The Windows shell (explorer) is not running or hangs, or Windows shows its own page or prompt in front of the desktop".into()
            }
            RunBoxError::RunBoxMissing => "the Run box did not appear after Win+R, so nothing was typed; Start does open in this session".into(),
            RunBoxError::TextNotSeen => "the typed text did not show in the Run box, so Enter was not pressed".into(),
            RunBoxError::Session(e) => e.message(),
        }
    }
}

impl fmt::Display for RunBoxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for RunBoxError {}

/// The most characters typed between two looks at the field.
const PART: usize = 30;
/// The most pixels of a desktop this looks at (8K). The server chooses the size, and up to four pictures are held at a
/// time, of 4 bytes a pixel.
const MOST_PIXELS: usize = 7680 * 4320;
/// How long the first whole picture may take.
const PICTURE_WAIT: Duration = Duration::from_secs(15);
/// The pause between two looks at the picture.
const LOOK: Duration = Duration::from_millis(150);
/// How long the picture is watched for what moves by itself (a video, a clock) before the first key.
const WATCH: Duration = Duration::from_millis(750);
/// How long Start may take to open or to close.
const START_WAIT: Duration = Duration::from_secs(4);
/// How long the Run box may take to appear.
const BOX_WAIT: Duration = Duration::from_secs(5);
/// How long typed text may take to show.
const TEXT_WAIT: Duration = Duration::from_secs(3);
/// How long the pointer's new shape may take to arrive.
const POINTER_WAIT: Duration = Duration::from_millis(600);
/// The pause before everything is tried again.
const AGAIN: Duration = Duration::from_millis(1000);
/// The fewest pixels Start changes. On the win11 VM it changed 93,000 over a white window; the clock, the weather and a
/// new button on the taskbar change up to 7,000.
const START_PIXELS: usize = 15_000;
/// Colours that differ by less in every channel are the same to the eye and to the lossy codecs.
const SAME: u8 = 16;

/// Opens the Run box, types `line` into it and presses Enter, each step only after the picture proved the one before
/// (see the module's description). Tries again until `limit` has passed since the call: right after a sign-in the shell
/// needs a moment. The picture is turned on for it, and off again when it was off.
pub async fn type_into_run_box(hand: &Hand<'_>, line: &str, limit: Duration) -> Result<(), RunBoxError> {
    let session = hand.session();
    let dark = session.suppressed();
    if dark {
        session.suppress(false).await.map_err(RunBoxError::Session)?;
    }
    let r = match session.wait_ready(PICTURE_WAIT).await {
        Ok(_) => start(&Shown(hand), line, limit).await,
        Err(SessionError::NotAvailable(why)) => Err(RunBoxError::NoPicture(why)),
        Err(e) => Err(RunBoxError::Session(e)),
    };
    if dark {
        let _ = session.suppress(true).await;
    }
    r
}

/// What the start sends to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stroke {
    /// The Win key alone, pressed and released.
    Win,
    WinR,
    Char(char),
    Enter,
    /// The pointer over this point; no click.
    Point(u16, u16),
}

/// A session as the start sees it; a test puts a drawn desktop in its place.
trait Desktop {
    /// The desktop; `None` when it has more than [`MOST_PIXELS`].
    fn frame(&self) -> Option<Frame>;
    /// The pointer's picture; `None` when it is hidden.
    fn pointer(&self) -> Option<PointerShape>;
    fn send(&self, s: Stroke) -> impl Future<Output = Result<(), SessionError>> + Send;
}

struct Shown<'a>(&'a Hand<'a>);

impl Desktop for Shown<'_> {
    fn frame(&self) -> Option<Frame> {
        self.0.session().frame_within(MOST_PIXELS)
    }

    fn pointer(&self) -> Option<PointerShape> {
        let p = self.0.session().pointer();
        // The system's default pointer has no picture of its own.
        p.visible.then(|| p.shape.map_or(PointerShape { width: 0, height: 0, hotspot_x: 0, hotspot_y: 0, rgba: Vec::new() }, |s| (*s).clone()))
    }

    async fn send(&self, s: Stroke) -> Result<(), SessionError> {
        match s {
            Stroke::Win => self.0.key_press(Key::LeftWin).await,
            Stroke::WinR => self.0.key_combo(&Combo::win_r()).await,
            Stroke::Char(c) => self.0.type_text(c.encode_utf8(&mut [0; 4]), TextMode::Unicode).await,
            Stroke::Enter => self.0.key_press(Key::Enter).await,
            Stroke::Point(x, y) => self.0.mouse_move(x, y).await,
        }
    }
}

async fn start<D: Desktop>(d: &D, line: &str, limit: Duration) -> Result<(), RunBoxError> {
    let deadline = Instant::now() + limit;
    let mut shell = false;
    loop {
        let found = match open_run_box(d).await {
            Ok(Some(b)) => return type_line(d, line, &b).await,
            Ok(None) if Instant::now() < deadline => continue,
            Ok(None) => RunBoxError::RunBoxMissing,
            Err(e @ (RunBoxError::ShellNotAnswering | RunBoxError::RunBoxMissing)) => e,
            Err(e) => return Err(e),
        };
        // The shell answered once: that says more than a later round it did not finish.
        shell |= found == RunBoxError::RunBoxMissing;
        if Instant::now() >= deadline {
            return Err(if shell { RunBoxError::RunBoxMissing } else { found });
        }
        tokio::time::sleep(AGAIN).await;
    }
}

fn picture<D: Desktop>(d: &D) -> Result<Frame, RunBoxError> {
    d.frame().ok_or_else(|| RunBoxError::NoPicture(format!("the desktop has more than {MOST_PIXELS} pixels")))
}

/// Looks at the picture until `f` gives something, for at most `wait`.
async fn look<D: Desktop, T>(d: &D, wait: Duration, mut f: impl FnMut(Frame) -> Option<T>) -> Result<Option<T>, RunBoxError> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(t) = f(picture(d)?) {
            return Ok(Some(t));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(LOOK).await;
    }
}

/// Steps 1 and 2: the Run box, open and in front. `None`: Start had been open and is closed now, so the next try begins
/// as it should.
async fn open_run_box<D: Desktop>(d: &D) -> Result<Option<RunBox>, RunBoxError> {
    let send = |s| async move { d.send(s).await.map_err(RunBoxError::Session) };
    let base = picture(d)?;
    // What moves by itself proves nothing.
    let mut quiet = vec![true; pixels(&base)];
    let until = Instant::now() + WATCH;
    while Instant::now() < until {
        tokio::time::sleep(LOOK).await;
        let f = picture(d)?;
        if !same_size(&f, &base) {
            return Err(RunBoxError::ShellNotAnswering);
        }
        for (i, q) in quiet.iter_mut().enumerate() {
            *q &= same(&f, &base, i);
        }
    }

    send(Stroke::Win).await?;
    // Start open: enough of the picture changed, and it stopped changing. Another size of the desktop ends this try: the
    // pictures and what was learned from them can be compared at one size only.
    let mut before: Option<Frame> = None;
    let open = look(d, START_WAIT, |f| {
        if !same_size(&f, &base) {
            before = None;
            return None;
        }
        let differs = |than: &Frame| (0..pixels(&f)).filter(|&i| quiet[i] && !same(&f, than, i)).count();
        if differs(&base) >= START_PIXELS && before.as_ref().is_some_and(|b| differs(b) < START_PIXELS / 20) {
            return Some(f);
        }
        before = Some(f);
        None
    })
    .await?
    .ok_or(RunBoxError::ShellNotAnswering)?;
    drop(before);
    // The pixels Start changed.
    let start: Vec<bool> = (0..pixels(&open)).map(|i| quiet[i] && !same(&open, &base, i)).collect();
    drop(quiet);
    // A start that was cut off (a cancelled sign-in) can leave Start open, and it is still open at the next sign-in (win11). Then this
    // Win key closed it, and Win+R would be pressed without Start in front of the programs.
    if outline(&base, &start) > outline(&open, &start) * 3 / 2 {
        return Ok(None);
    }
    // How much of the area Start took looks as in `than`, leaving out `except`.
    let looks = |f: &Frame, than: &Frame, except: Option<Area>| {
        if !same_size(f, than) {
            return 0.0;
        }
        let w = usize::from(f.width);
        let (mut all, mut alike) = (0usize, 0usize);
        for i in (0..start.len()).filter(|&i| start[i]) {
            if except.is_none_or(|a| !a.contains(i % w, i / w)) {
                all += 1;
                alike += usize::from(same(f, than, i));
            }
        }
        if all == 0 { 0.0 } else { alike as f64 / all as f64 }
    };

    send(Stroke::Win).await?;
    look(d, START_WAIT, |f| (looks(&f, &base, None) >= 0.9).then_some(())).await?.ok_or(RunBoxError::ShellNotAnswering)?;
    send(Stroke::Win).await?;
    // Start's content may differ a little the second time (a highlight, a tile that loaded).
    look(d, START_WAIT, |f| (looks(&f, &open, None) >= 0.7).then_some(())).await?.ok_or(RunBoxError::ShellNotAnswering)?;

    send(Stroke::WinR).await?;
    let mut last: Option<RunBox> = None;
    let found = look(d, BOX_WAIT, |f| {
        // Start gone: Windows took Win+R.
        let b = find_run_box(&f).filter(|b| looks(&f, &base, Some(b.dialog)) >= 0.8);
        let stays = b.is_some() && b == last;
        last = b;
        if stays { b } else { None }
    })
    .await?;
    match found {
        // The same box as before the first key: one left open, which Win+R brings to the front, or a picture of a box in
        // a program (a manual on a web page).
        Some(b) if find_run_box(&base).is_some_and(|old| old.dialog == b.dialog) && !is_real(d, &b).await? => Err(RunBoxError::RunBoxMissing),
        Some(b) => Ok(Some(b)),
        None => {
            if looks(&picture(d)?, &open, None) >= 0.7 {
                send(Stroke::Win).await?;
            }
            Err(RunBoxError::RunBoxMissing)
        }
    }
}

/// How strongly the area that Start takes stands out from what is around it, along its four sides: Start covers what was
/// there, so with Start the colours break at its sides, and without it a window or the wallpaper goes on there. A side at
/// the edge of the picture says nothing (Start as wide as a narrow desktop). `changed`: the pixels Start changed.
fn outline(f: &Frame, changed: &[bool]) -> usize {
    let (w, h) = (usize::from(f.width), usize::from(f.height));
    let (mut columns, mut rows) = (vec![0usize; w], vec![0usize; h]);
    for i in (0..changed.len()).filter(|&i| changed[i]) {
        columns[i % w] += 1;
        rows[i / w] += 1;
    }
    // Lines with only a few changed pixels are a button on the taskbar or a shadow.
    let inside = |lines: Vec<usize>| -> Vec<usize> {
        let most = lines.iter().max().copied().unwrap_or(0);
        (0..lines.len()).filter(|&n| lines[n] * 2 >= most).collect()
    };
    let (columns, rows) = (inside(columns), inside(rows));
    let (Some(&left), Some(&right), Some(&top), Some(&bottom)) = (columns.first(), columns.last(), rows.first(), rows.last()) else { return 0 };
    const BESIDE: usize = 6;
    let breaks = |a: (usize, usize), b: (usize, usize)| usize::from(!near(colour(f, a.1 * w + a.0), colour(f, b.1 * w + b.0), SAME));
    let mut sum = 0;
    for x in [left, right] {
        if x >= BESIDE && x + BESIDE < w {
            sum += rows.iter().map(|&y| breaks((x - BESIDE, y), (x + BESIDE, y))).sum::<usize>();
        }
    }
    for y in [top, bottom] {
        if y >= BESIDE && y + BESIDE < h {
            sum += columns.iter().map(|&x| breaks((x, y - BESIDE), (x, y + BESIDE))).sum::<usize>();
        }
    }
    sum
}

/// Whether the box is a window and no picture of one: the mouse pointer over a text field looks different from the one
/// over a button. The pointer is only moved, never clicked.
async fn is_real<D: Desktop>(d: &D, b: &RunBox) -> Result<bool, RunBoxError> {
    let mut over = Vec::new();
    for (x, y) in [((b.edges.left + b.edges.right) / 2, (b.edges.top + b.edges.bottom) / 2), b.button] {
        d.send(Stroke::Point(x as u16, y as u16)).await.map_err(RunBoxError::Session)?;
        tokio::time::sleep(POINTER_WAIT).await;
        over.push(d.pointer());
    }
    Ok(over[0].is_some() && over[1].is_some() && over[0] != over[1])
}

/// Step 3. The box opens with its last line selected, so the first character replaces it.
async fn type_line<D: Desktop>(d: &D, line: &str, b: &RunBox) -> Result<(), RunBoxError> {
    let send = |s| async move { d.send(s).await.map_err(RunBoxError::Session) };
    let chars: Vec<char> = line.chars().collect();
    let mut shown = settled(d, b, None).await?;
    let mut from = 0;
    while from < chars.len() {
        let to = if from == 0 { 1 } else { (from + PART).min(chars.len()) };
        let (last, others) = chars[from..to].split_last().expect("a part has a character");
        for c in others {
            send(Stroke::Char(*c)).await?;
            tokio::time::sleep(TYPE_DELAY).await;
        }
        if !others.is_empty() {
            // The characters are drawn a moment after they are sent. Those before the last one must be there, or they
            // would pass for it.
            shown = settled(d, b, Some(&shown)).await?;
        }
        send(Stroke::Char(*last)).await?;
        shown = look(d, TEXT_WAIT, |f| b.text(&f).filter(|t| t.differs(&shown))).await.map_err(unread)?.ok_or(RunBoxError::TextNotSeen)?;
        from = to;
    }
    send(Stroke::Enter).await
}

/// The field's text once two looks in a row show the same, and another one than `than`.
async fn settled<D: Desktop>(d: &D, b: &RunBox, than: Option<&Text>) -> Result<Text, RunBoxError> {
    let mut last: Option<Text> = None;
    look(d, TEXT_WAIT, |f| {
        let t = b.text(&f);
        if let (Some(t), Some(l)) = (&t, &last) {
            if !t.differs(l) && than.is_none_or(|than| t.differs(than)) {
                return last.take();
            }
        }
        last = t;
        None
    })
    .await
    .map_err(unread)?
    .ok_or(RunBoxError::TextNotSeen)
}

/// A picture that cannot be read any more once typing began: [`RunBoxError::NoPicture`] would say that nothing was typed.
fn unread(e: RunBoxError) -> RunBoxError {
    match e {
        RunBoxError::NoPicture(_) => RunBoxError::TextNotSeen,
        e => e,
    }
}

/// The pixels where the field shows its text ([`RunBox::text`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Text {
    width: usize,
    pixels: Vec<[u8; 3]>,
}

impl Text {
    /// Whether another text stands there: over at least three pixel columns, so a blinking caret alone does not count.
    fn differs(&self, than: &Text) -> bool {
        if self.width != than.width || self.pixels.len() != than.pixels.len() {
            return false;
        }
        let changed = |x: &usize| (*x..self.pixels.len()).step_by(self.width).any(|i| !near(self.pixels[i], than.pixels[i], SAME));
        match ((0..self.width).find(changed), (0..self.width).rev().find(changed)) {
            (Some(first), Some(last)) => last - first >= 2,
            _ => false,
        }
    }
}

fn pixels(f: &Frame) -> usize {
    usize::from(f.width) * usize::from(f.height)
}

fn same_size(a: &Frame, b: &Frame) -> bool {
    (a.width, a.height) == (b.width, b.height)
}

fn colour(f: &Frame, i: usize) -> [u8; 3] {
    [f.rgba[i * 4], f.rgba[i * 4 + 1], f.rgba[i * 4 + 2]]
}

fn near(a: [u8; 3], b: [u8; 3], by: u8) -> bool {
    a.iter().zip(b).all(|(x, y)| x.abs_diff(y) <= by)
}

fn same(a: &Frame, b: &Frame, i: usize) -> bool {
    near(colour(a, i), colour(b, i), SAME)
}

/// A rectangle, its edges included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Area {
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
}

impl Area {
    fn contains(&self, x: usize, y: usize) -> bool {
        (self.left..=self.right).contains(&x) && (self.top..=self.bottom).contains(&y)
    }
}

/// The Run box in a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunBox {
    /// The size of the desktop it was found in; in a picture of another size it is not looked for.
    size: (u16, u16),
    /// The text field from its upper to its lower edge, with a little beside its left end, where text begins.
    field: Area,
    /// A part of [`RunBox::field`] whose two edges are lines from end to end.
    edges: Area,
    /// About the whole box.
    dialog: Area,
    /// The middle of the button beside the first one (Cancel).
    button: (usize, usize),
    /// The most rows one of the field's edges takes.
    thick: usize,
}

impl RunBox {
    /// Whether the field is still where it was. One of its edges is enough: while a line is typed, Windows opens a list of
    /// earlier lines right above the field or below it, over that edge (win11: above).
    fn field_there(&self, f: &Frame) -> bool {
        let p = Picture { f, mirrored: false };
        let a = &self.edges;
        (f.width, f.height) == self.size && [a.top, a.bottom].iter().any(|&y| p.edge(y, a.left, a.right, self.thick))
    }
}

impl RunBox {
    /// The field's text as the picture shows it; `None` when the field is not where it was, or the desktop has another size.
    ///
    /// Only the rows in the middle, which every letter crosses. A list of earlier lines covers or shades the outer rows, and
    /// the field's border changes its colour with the focus: both change when another program takes the focus, and neither
    /// is text.
    fn text(&self, f: &Frame) -> Option<Text> {
        if !self.field_there(f) {
            return None;
        }
        let a = &self.field;
        let high = a.bottom - a.top;
        let width = a.right - a.left + 1;
        let rows = a.top + high * 35 / 100..=a.top + high * 85 / 100;
        let pixels = rows.flat_map(|y| (a.left..=a.right).map(move |x| y * usize::from(f.width) + x)).map(|i| colour(f, i)).collect();
        Some(Text { width, pixels })
    }
}

/// A picture read from left to right, or mirrored (Windows in a language written from right to left).
struct Picture<'a> {
    f: &'a Frame,
    mirrored: bool,
}

/// Neighbouring pixels of one colour in a row.
#[derive(Debug, Clone, Copy)]
struct Run {
    left: usize,
    right: usize,
}

impl Run {
    fn len(&self) -> usize {
        self.right - self.left + 1
    }
}

/// The largest difference in one button's or one background's colour (the lossy codecs) that is still one colour. The
/// Windows 11 buttons differ from the box's background by 13.
const PLAIN: u8 = 8;

impl Picture<'_> {
    fn width(&self) -> usize {
        usize::from(self.f.width)
    }

    fn at(&self, x: usize, y: usize) -> [u8; 3] {
        let x = if self.mirrored { self.width() - 1 - x } else { x };
        colour(self.f, y * self.width() + x)
    }

    fn runs(&self, y: usize, shortest: usize) -> Vec<Run> {
        let mut out = Vec::new();
        let mut left = 0;
        for x in 1..=self.width() {
            if x == self.width() || !near(self.at(x, y), self.at(left, y), PLAIN) {
                if x - left >= shortest {
                    out.push(Run { left, right: x - 1 });
                }
                left = x;
            }
        }
        out
    }

    /// Whether nearly all of `left..=right` in row `y` has one colour.
    fn plain(&self, y: usize, left: usize, right: usize) -> bool {
        let c = self.at((left + right) / 2, y);
        (left..=right).filter(|&x| near(self.at(x, y), c, PLAIN)).count() * 100 >= (right - left + 1) * 97
    }

    /// Whether a horizontal line of at most `thick` rows begins in row `y`: along nearly all of it the colour changes there
    /// and again below the line. The border between two backgrounds changes it once and is no line.
    fn edge(&self, y: usize, left: usize, right: usize, thick: usize) -> bool {
        if y == 0 || y + thick >= usize::from(self.f.height) {
            return false;
        }
        let changes = |x: usize, y: usize| !near(self.at(x, y), self.at(x, y - 1), PLAIN);
        let line = |x: usize| changes(x, y) && (y + 1..=y + thick).any(|y| changes(x, y));
        (left..=right).filter(|&x| line(x)).count() * 100 >= (right - left + 1) * 88
    }

    /// How far the colour of (x, y) goes up and down.
    fn column(&self, x: usize, y: usize) -> (usize, usize) {
        let c = self.at(x, y);
        let (mut top, mut bottom) = (y, y);
        while top > 0 && near(self.at(x, top - 1), c, PLAIN) {
            top -= 1;
        }
        while bottom + 1 < usize::from(self.f.height) && near(self.at(x, bottom + 1), c, PLAIN) {
            bottom += 1;
        }
        (top, bottom)
    }

    /// The Run box whose three buttons are the runs `b` of row `y`. The measures are parts of a button's width `l`,
    /// as the dialog's template has them (win11 at 100 %: buttons 84 wide and 22 high, 94 apart; the field 320 wide
    /// and 22 high, 41 above the buttons, its right end that of the last button), with room for other fonts.
    fn run_box(&self, b: [Run; 3], y: usize) -> Option<RunBox> {
        let l = b[1].len() as f64;
        let of = |k: f64| (l * k).round() as usize;
        let slack = of(0.04).max(3);
        if b.iter().any(|r| r.len().abs_diff(b[1].len()) > slack) {
            return None;
        }
        let (p1, p2) = (b[1].left - b[0].left, b[2].left - b[1].left);
        if p1.abs_diff(p2) > slack || !(of(1.03)..=of(1.35)).contains(&p1) {
            return None;
        }
        // The three have one height; read near their left ends, beside the words on them.
        let columns = b.map(|r| self.column(r.left + of(0.05).max(3), y));
        let (top, bottom) = columns[1];
        if columns.iter().any(|c| c.0.abs_diff(top) > 3 || c.1.abs_diff(bottom) > 3) || !(of(0.17)..=of(0.45)).contains(&(bottom - top + 1)) {
            return None;
        }
        // Nothing left of the first button.
        let end = b[2].right;
        let first = b[0].left;
        if first < of(0.85) || !self.plain((top + bottom) / 2, first - of(0.8), first - of(0.06).max(4)) {
            return None;
        }
        // The field above: two lines across, and only background between it and the buttons.
        let (left, right) = (end.checked_sub(of(3.3))?, end - of(0.08));
        let highest = top.checked_sub(of(1.5))?;
        let thick = 1 + of(0.013);
        let lines: Vec<usize> = (highest..top.saturating_sub(of(0.15))).filter(|&y| self.edge(y, left, right, thick)).collect();
        let below = *lines.last()?;
        let above = *lines.iter().find(|&&t| (of(0.18)..=of(0.45)).contains(&(below - t)))?;
        if !(of(0.15)..=of(1.0)).contains(&(top - below)) {
            return None;
        }
        // The field ends where the last button ends (else the box is mirrored).
        if end + of(0.4) < self.width() && self.edge(below, end + of(0.1), end + of(0.4), thick) {
            return None;
        }
        let gap = below + thick + 2..top.saturating_sub(thick + 2);
        if gap.is_empty() || gap.clone().filter(|&y| self.plain(y, first, end)).count() * 10 < gap.len() * 8 {
            return None;
        }
        let middle = (b[1].left + b[1].right) / 2;
        let area = |left: usize, top: usize, right: usize, bottom: usize| {
            let w = self.width() - 1;
            let right = right.min(w);
            if self.mirrored { Area { left: w - right, top, right: w - left, bottom } } else { Area { left, top, right, bottom } }
        };
        Some(RunBox {
            size: (self.f.width, self.f.height),
            field: area(end.saturating_sub(of(3.85)), above, right, below),
            edges: area(left, above, right, below),
            dialog: area(end.saturating_sub(of(4.7)), top.saturating_sub(of(2.1)), end + of(0.3), (bottom + of(0.4)).min(usize::from(self.f.height) - 1)),
            button: (if self.mirrored { self.width() - 1 - middle } else { middle }, (top + bottom) / 2),
            thick,
        })
    }
}

/// The Run box in the picture, wherever it is; at any scaling (buttons 60 to 500 pixels wide), light or dark.
fn find_run_box(f: &Frame) -> Option<RunBox> {
    [false, true].into_iter().find_map(|mirrored| {
        let p = Picture { f, mirrored };
        // A button is at least ten rows high.
        (0..usize::from(f.height)).step_by(3).find_map(|y| {
            let runs = p.runs(y, 60);
            let buttons: Vec<Run> = runs.into_iter().filter(|r| r.len() <= 500).collect();
            buttons.windows(3).find_map(|w| p.run_box([w[0], w[1], w[2]], y))
        })
    })
}

#[cfg(test)]
mod tests;
