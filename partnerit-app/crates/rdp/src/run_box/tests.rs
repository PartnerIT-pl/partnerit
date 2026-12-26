//! The start against a drawn desktop: every character is counted where it lands, in the program in front, in Start's
//! search or in the Run box. The drawn Run box has the measures of the real one (win11, 100 %).

use std::sync::Mutex;

use super::*;

/// What Windows does with the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shell {
    Works,
    /// Explorer ended: no Start, and Win+R reaches the program as `r` (seen on the win11 VM).
    Ended,
    /// The Windows key combinations are off by policy: Start opens, Win+R types `r` where the focus is.
    CombosOff,
    /// Every key is dropped (a session without a foreground window).
    Deaf,
    /// Win+R opens a message ("This operation has been cancelled due to restrictions..."), not the Run box.
    RunForbidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Program,
    Start,
    Run,
}

#[derive(Debug, Clone, Copy)]
struct Theme {
    page: [u8; 3],
    back: [u8; 3],
    panel: [u8; 3],
    button: [u8; 3],
    line: [u8; 3],
    text: [u8; 3],
    select: [u8; 3],
}

const LIGHT: Theme = Theme { page: [255; 3], back: [255; 3], panel: [240; 3], button: [253; 3], line: [122; 3], text: [0; 3], select: [0, 120, 215] };
const DARK: Theme = Theme { page: [30; 3], back: [43; 3], panel: [32; 3], button: [55; 3], line: [154; 3], text: [255; 3], select: [0, 120, 215] };
const CONTRAST: Theme = Theme { page: [0; 3], back: [0; 3], panel: [0; 3], button: [0; 3], line: [255; 3], text: [255; 3], select: [26, 235, 255] };

struct State {
    shell: Shell,
    focus: Focus,
    start: bool,
    message: bool,
    /// The Run box's text and whether it is selected.
    run: Option<(String, bool)>,
    program: String,
    /// A line of the program's text is selected, and whether a character replaced one.
    selected: bool,
    replaced: bool,
    search: String,
    launched: Vec<String>,
    sent: Vec<Stroke>,
    looks: u32,
    /// The program takes the focus back this many characters after the box opened.
    steal_after: Option<usize>,
    /// The program takes the focus back just before this stroke.
    steal_at: Option<Stroke>,
    pointer: (u16, u16),
    size: (u16, u16),
    /// The desktop gets this size after this many strokes.
    resize: Option<(usize, (u16, u16))>,
}

struct Drawn {
    /// Its pictures are over the limit.
    too_large: bool,
    scale: f64,
    theme: Theme,
    mirrored: bool,
    /// The program shows a video over most of its window.
    video: bool,
    /// The program's page shows a picture of a Run box.
    pictured: bool,
    /// Start looks like the page around it, and a window of Start's size stands where it opens: by its sides, Start seems open
    /// when it is closed and closed when it is open.
    blended: bool,
    /// The pointer keeps one shape everywhere.
    one_pointer: bool,
    /// The program takes the focus back after the first character, each time.
    greedy: bool,
    /// The box's caret does not blink.
    still_caret: bool,
    state: Mutex<State>,
}

impl Drawn {
    fn new(shell: Shell) -> Drawn {
        Drawn {
            too_large: false,
            scale: 1.0,
            theme: LIGHT,
            mirrored: false,
            video: false,
            pictured: false,
            blended: false,
            one_pointer: false,
            greedy: false,
            still_caret: false,
            state: Mutex::new(State {
                shell,
                focus: Focus::Program,
                start: false,
                message: false,
                run: None,
                selected: false,
                replaced: false,
                steal_at: None,
                program: String::new(),
                search: String::new(),
                launched: Vec::new(),
                sent: Vec::new(),
                looks: 0,
                steal_after: None,
                pointer: (0, 0),
                // Small: the pictures are drawn and searched without optimisation.
                size: (800, 600),
                resize: None,
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    async fn start(&self, seconds: u64) -> Result<(), RunBoxError> {
        super::start(self, LINE, Duration::from_secs(seconds)).await
    }
}

const LINE: &str = r"powershell -File \\tsclient\ai\agent.ps1";

struct Canvas(Frame);

impl Canvas {
    fn fill(&mut self, x: f64, y: f64, w: f64, h: f64, c: [u8; 3]) {
        let (fw, fh) = (usize::from(self.0.width), usize::from(self.0.height));
        let clip = |v: f64, max: usize| (v.round().max(0.0) as usize).min(max);
        for py in clip(y, fh)..clip(y + h, fh) {
            for px in clip(x, fw)..clip(x + w, fw) {
                self.0.rgba[(py * fw + px) * 4..][..4].copy_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
    }

    /// Characters as marks of different heights, `s` the scale; the last ones that fit.
    fn text(&mut self, x: f64, y: f64, room: f64, s: f64, text: &str, c: [u8; 3]) {
        let fits = (room / (6.0 * s)) as usize;
        let skip = text.chars().count().saturating_sub(fits);
        for (i, ch) in text.chars().skip(skip).enumerate() {
            let h = 4.0 + f64::from(ch as u32 % 7);
            self.fill(x + i as f64 * 6.0 * s, y + (11.0 - h) * s, 5.0 * s, h * s, c);
        }
    }

    fn run_box(&mut self, x: f64, y: f64, s: f64, t: &Theme, text: &str, selected: bool) {
        self.fill(x, y, 398.0 * s, 204.0 * s, t.line);
        self.fill(x + s, y + s, 396.0 * s, 142.0 * s, t.back);
        self.fill(x + s, y + 143.0 * s, 396.0 * s, 60.0 * s, t.panel);
        self.text(x + 75.0 * s, y + 50.0 * s, 300.0 * s, s, "Type the name of a program, folder", t.text);
        self.text(x + 12.0 * s, y + 104.0 * s, 40.0 * s, s, "Open:", t.text);
        self.fill(x + 63.0 * s, y + 99.0 * s, 321.0 * s, 23.0 * s, t.line);
        let thick = s.floor().max(1.0);
        self.fill(x + 63.0 * s + thick, y + 99.0 * s + thick, 321.0 * s - 2.0 * thick, 23.0 * s - 2.0 * thick, t.back);
        let length = (text.chars().count() as f64 * 6.0 * s).min(290.0 * s);
        if selected {
            self.fill(x + 69.0 * s, y + 102.0 * s, length, 15.0 * s, t.select);
        }
        self.text(x + 69.0 * s, y + 104.0 * s, 290.0 * s, s, text, t.text);
        for (i, left) in [110.0, 204.0, 299.0].into_iter().enumerate() {
            self.fill(x + left * s, y + 162.0 * s, 86.0 * s, 24.0 * s, if i == 0 { t.select } else { t.line });
            self.fill(x + left * s + thick, y + 162.0 * s + thick, 86.0 * s - 2.0 * thick, 24.0 * s - 2.0 * thick, t.button);
            self.text(x + (left + 25.0) * s, y + 168.0 * s, 40.0 * s, s, ["OK", "Cancel", "Browse"][i], t.text);
        }
    }
}

impl Desktop for Drawn {
    fn frame(&self) -> Option<Frame> {
        if self.too_large {
            return None;
        }
        let mut st = self.state();
        st.looks += 1;
        let ((w, h), s, t) = (st.size, self.scale, &self.theme);
        let (fw, fh) = (f64::from(w), f64::from(h));
        let mut c = Canvas(Frame { width: w, height: h, rgba: vec![255; usize::from(w) * usize::from(h) * 4] });
        c.fill(0.0, 0.0, fw, fh, t.page);
        for i in 0..12 {
            c.text(40.0, 60.0 + f64::from(i) * 40.0 * s, fw - 80.0, s, "a page the person was reading, line by line", t.text);
        }
        c.text(40.0, 20.0, fw - 80.0, s, &st.program, t.text);
        if self.video {
            c.fill(100.0, 80.0, fw - 200.0, fh - 200.0, [(st.looks * 37 % 256) as u8, (st.looks * 91 % 256) as u8, 60]);
        }
        if self.pictured {
            c.run_box(fw - 450.0 * s, 40.0, s, t, "cmd", false);
        }
        // The taskbar, with a clock.
        c.fill(0.0, fh - 48.0 * s, fw, 48.0 * s, t.panel);
        c.text(fw - 70.0 * s, fh - 40.0 * s, 60.0 * s, s, &format!("{}", st.looks / 10), t.text);
        let place = (fw / 2.0 - 320.0 * s, fh - 48.0 * s - 460.0 * s, 640.0 * s, 460.0 * s);
        if self.blended {
            c.fill(0.0, 0.0, fw, fh - 48.0 * s, t.page);
            c.fill(place.0, place.1, place.2, place.3, [90, 110, 160]);
        }
        if st.start {
            c.fill(place.0, place.1, place.2, place.3, if self.blended { t.page } else { [90, 110, 160] });
            c.text(fw / 2.0 - 300.0 * s, fh - 48.0 * s - 440.0 * s, 600.0 * s, s, &st.search, t.text);
        }
        if st.message {
            c.fill(fw / 2.0 - 200.0, fh / 2.0 - 60.0, 400.0, 120.0, t.panel);
            c.fill(fw / 2.0 + 100.0, fh / 2.0 + 25.0, 80.0, 24.0, t.line);
        }
        if let Some((text, selected)) = &st.run {
            let y = fh - (48.0 + 12.0 + 204.0) * s;
            c.run_box(16.0 * s, y, s, t, text, *selected);
            if st.focus == Focus::Run && !self.still_caret && st.looks / 4 % 2 == 0 {
                let x = 69.0 + (text.chars().count() as f64 * 6.0).min(290.0);
                c.fill((16.0 + x) * s, y + 103.0 * s, s.floor().max(1.0), 14.0 * s, t.text);
            }
            // The list of earlier lines, over the field's upper edge (win11).
            if st.focus == Focus::Run && !text.is_empty() && !selected {
                c.fill(79.0 * s, y + 20.0 * s, 321.0 * s, 82.0 * s, t.line);
                c.fill(80.0 * s, y + 21.0 * s, 319.0 * s, 80.0 * s, t.back);
                c.text(85.0 * s, y + 30.0 * s, 280.0 * s, s, "powershell an earlier line", t.text);
            }
        }
        if self.mirrored {
            let row = usize::from(w) * 4;
            for line in c.0.rgba.chunks_mut(row) {
                let flipped: Vec<u8> = line.chunks(4).rev().flatten().copied().collect();
                line.copy_from_slice(&flipped);
            }
        }
        Some(c.0)
    }

    /// A text pointer over the field of a real box, an arrow elsewhere.
    fn pointer(&self) -> Option<PointerShape> {
        let st = self.state();
        let (x, y) = (f64::from(st.pointer.0) / self.scale - 16.0, (f64::from(st.pointer.1) - f64::from(st.size.1)) / self.scale + 264.0);
        let text = !self.one_pointer && st.run.is_some() && (63.0..384.0).contains(&x) && (99.0..122.0).contains(&y);
        Some(PointerShape { width: if text { 3 } else { 12 }, height: 19, hotspot_x: 0, hotspot_y: 0, rgba: Vec::new() })
    }

    async fn send(&self, s: Stroke) -> Result<(), SessionError> {
        let mut st = self.state();
        st.sent.push(s);
        if let Some((_, size)) = st.resize.filter(|r| r.0 == st.sent.len()) {
            st.size = size;
        }
        if let Stroke::Point(x, y) = s {
            st.pointer = (x, y);
        }
        if st.shell == Shell::Deaf {
            return Ok(());
        }
        if st.steal_at.take_if(|at| *at == s).is_some() {
            st.focus = Focus::Program;
        }
        let typed = match (s, st.shell) {
            (Stroke::Point(..), _) => None,
            (Stroke::Win, Shell::Ended) => None,
            (Stroke::Win, _) => {
                st.start = !st.start;
                st.focus = if st.start { Focus::Start } else { Focus::Program };
                st.search.clear();
                None
            }
            (Stroke::WinR, Shell::Works) => {
                st.start = false;
                st.focus = Focus::Run;
                let last = st.run.take().map_or("cmd /c an earlier line that is long enough to be cut in the field of the box".into(), |r| r.0);
                // What was left there is not selected: the start has to do that.
                st.run = Some((last, false));
                None
            }
            (Stroke::WinR, Shell::RunForbidden) => {
                (st.start, st.message) = (false, true);
                None
            }
            (Stroke::WinR, _) => Some('r'),
            (Stroke::End | Stroke::SelectLine, _) => {
                let select = s == Stroke::SelectLine;
                match (st.focus, st.run.as_mut()) {
                    (Focus::Run, Some(run)) => run.1 = select && !run.0.is_empty(),
                    (Focus::Program, _) => st.selected = select,
                    _ => {}
                }
                None
            }
            (Stroke::Char(c), _) => {
                if st.steal_after == Some(st.sent.iter().filter(|s| matches!(s, Stroke::Char(_))).count() - 1) {
                    st.focus = Focus::Program;
                }
                if self.greedy && st.run.as_ref().is_some_and(|r| !r.1) {
                    st.focus = Focus::Program;
                }
                Some(c)
            }
            (Stroke::Enter, _) => Some('\n'),
        };
        match (typed, st.focus) {
            (None, _) => {}
            (Some('\n'), Focus::Run) => {
                let (text, _) = st.run.take().unwrap();
                st.launched.push(text);
                st.focus = Focus::Program;
            }
            (Some(c), Focus::Run) => {
                let (text, selected) = st.run.as_mut().unwrap();
                if std::mem::take(selected) {
                    text.clear();
                }
                text.push(c);
            }
            (Some(c), Focus::Start) => st.search.push(c),
            (Some(c), Focus::Program) => {
                st.replaced |= std::mem::take(&mut st.selected);
                st.program.push(c);
            }
        }
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn the_line_runs_from_the_run_box_and_no_program_gets_a_character() {
    let d = Drawn::new(Shell::Works);
    assert_eq!(d.start(10).await, Ok(()));
    let st = d.state();
    assert_eq!((st.launched.as_slice(), st.program.as_str(), st.search.as_str()), ([LINE.to_string()].as_slice(), "", ""));
}

/// The owner's case: another program in front and no Run box.
#[tokio::test(start_paused = true)]
async fn without_a_run_box_not_one_character_reaches_the_program_in_front() {
    for (shell, video, pictured) in [
        (Shell::Ended, false, false),
        (Shell::Ended, true, false),
        (Shell::Ended, false, true),
        (Shell::Ended, true, true),
        (Shell::CombosOff, false, false),
        (Shell::CombosOff, false, true),
        (Shell::RunForbidden, false, false),
        (Shell::RunForbidden, false, true),
        (Shell::Deaf, false, false),
        (Shell::Deaf, true, true),
    ] {
        let d = Drawn { video, pictured, ..Drawn::new(shell) };
        let r = d.start(8).await;
        let st = d.state();
        let case = format!("{shell:?} video {video} pictured {pictured}: {:?}", st.sent);
        assert_eq!(st.program, "", "{case}");
        assert!(!st.sent.iter().any(|s| matches!(s, Stroke::Char(_) | Stroke::Enter)), "{case}");
        assert!(st.launched.is_empty(), "{case}");
        let answers = matches!(shell, Shell::CombosOff | Shell::RunForbidden);
        assert_eq!(matches!(r, Err(RunBoxError::RunBoxMissing(_))), answers, "{r:?} {case}");
        assert_eq!(matches!(r, Err(RunBoxError::ShellNotAnswering)), !answers, "{r:?} {case}");
        assert!(!answers || !st.start, "Start is closed again: {case}");
        if !answers {
            assert!(!st.sent.contains(&Stroke::WinR), "Win+R itself is a character without a shell: {case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_the_shell_is_bounded_and_a_late_shell_is_used() {
    let d = Drawn::new(Shell::Ended);
    let t = Instant::now();
    assert!(d.start(15).await.is_err());
    assert!((15..=25).contains(&t.elapsed().as_secs()), "{:?}", t.elapsed());

    let d = std::sync::Arc::new(Drawn::new(Shell::Deaf));
    let run = tokio::spawn({
        let d = d.clone();
        async move { d.start(30).await }
    });
    tokio::time::sleep(Duration::from_secs(10)).await;
    d.state().shell = Shell::Works;
    assert_eq!(run.await.unwrap(), Ok(()));
    assert_eq!(d.state().launched, [LINE]);
}

#[tokio::test(start_paused = true)]
async fn a_box_left_open_and_a_page_with_a_video_or_a_picture_of_the_box_do_not_stop_the_start() {
    let left = Drawn::new(Shell::Works);
    left.state().run = Some(("half a line".into(), false));
    for d in [left, Drawn { video: true, ..Drawn::new(Shell::Works) }] {
        assert_eq!(d.start(10).await, Ok(()));
        let st = d.state();
        assert_eq!((st.launched.as_slice(), st.program.as_str()), ([LINE.to_string()].as_slice(), ""));
    }
}

/// Where Start cannot be told from what it covers, Win+R is pressed while Start is closed and the picture around the box is
/// not the first one. The box is used all the same: it is open, and its caret or the pointer over it says that it is real.
#[tokio::test(start_paused = true)]
async fn a_box_is_used_when_start_was_taken_for_closed() {
    for left_open in [false, true] {
        for (one_pointer, still_caret) in [(false, false), (true, false), (false, true)] {
            let d = Drawn { blended: true, one_pointer, still_caret, ..Drawn::new(Shell::Works) };
            if left_open {
                d.state().run = Some((String::new(), false));
            }
            let r = d.start(20).await;
            let st = d.state();
            let case = format!("left open {left_open} one pointer {one_pointer} still caret {still_caret}: {r:?} {:?}", st.sent);
            assert_eq!((r, st.launched.as_slice(), st.program.as_str()), (Ok(()), [LINE.to_string()].as_slice(), ""), "{case}");
        }
    }
    // Nothing says that it is a window: no character is sent, and the error says what was seen.
    let d = Drawn { blended: true, one_pointer: true, still_caret: true, ..Drawn::new(Shell::Works) };
    let r = d.start(12).await;
    assert!(matches!(&r, Err(RunBoxError::RunBoxMissing(why)) if why.contains("pointer")), "{r:?}");
    assert!(!d.state().sent.iter().any(|s| matches!(s, Stroke::Char(_) | Stroke::Enter)));
}

/// An empty field: Windows greys OK out, so that it nearly has the colour of the box (win11: 249 on 240, its lines 234). A
/// session of 16-bit colours leaves less of that.
#[test]
fn the_box_is_found_while_ok_is_greyed_out() {
    for scale in [1.0, 1.25, 1.5, 2.0] {
        for (button, line) in [([249; 3], [234; 3]), ([247; 3], [231; 3]), ([244; 3], [235; 3])] {
            for mirrored in [false, true] {
                let d = Drawn { scale, mirrored, ..Drawn::new(Shell::Works) };
                d.state().size = ((440.0 * scale) as u16 + 60, (290.0 * scale) as u16 + 30);
                d.state().run = Some((String::new(), false));
                let mut f = d.frame().unwrap();
                let (w, y0) = (usize::from(f.width), f64::from(f.height) - 264.0 * scale);
                let thick = scale.floor().max(1.0);
                for y in (y0 + 162.0 * scale).round() as usize..(y0 + 186.0 * scale).round() as usize {
                    for x in (126.0 * scale).round() as usize..(212.0 * scale).round() as usize {
                        let (dx, dy) = (x as f64 - 126.0 * scale, y as f64 - y0 - 162.0 * scale);
                        let edge = dx < thick || dy < thick || dx >= 86.0 * scale - thick || dy >= 24.0 * scale - thick;
                        let c = if edge { line } else { button };
                        let x = if mirrored { w - 1 - x } else { x };
                        f.rgba[(y * w + x) * 4..][..3].copy_from_slice(&c);
                    }
                }
                let case = format!("{scale} {button:?} mirrored {mirrored}");
                let b = find_run_box(&f).unwrap_or_else(|| panic!("not found: {case}"));
                assert!(b.field_there(&f), "{case}");
                // Without the first button it is another dialog.
                for y in (y0 + 160.0 * scale) as usize..(y0 + 188.0 * scale) as usize {
                    for x in (120.0 * scale) as usize..(214.0 * scale) as usize {
                        let x = if mirrored { w - 1 - x } else { x };
                        f.rgba[(y * w + x) * 4..][..3].copy_from_slice(&[240; 3]);
                    }
                }
                assert_eq!(find_run_box(&f), None, "two buttons: {case}");
            }
        }
    }
}

/// A sign-in that was cancelled in the middle leaves Start open.
/// Two shapes of a button's size at the end of the picture, as on a taskbar.
#[test]
fn shapes_at_the_last_rows_of_the_picture_are_no_run_box() {
    let (width, height) = (1280usize, 800usize);
    for below in 0..6 {
        let mut f = Frame { width: width as u16, height: height as u16, rgba: [240, 240, 240, 255].repeat(width * height) };
        for left in [500, 594] {
            for y in height - below - 22..height - below {
                f.rgba[(y * width + left) * 4..(y * width + left + 84) * 4].copy_from_slice(&[200, 200, 200, 255].repeat(84));
            }
        }
        // Something at the height of their upper edge where a greyed-out OK would be: its lower edge is looked for too.
        let line = (height - below - 22) * width + 406;
        f.rgba[line * 4..(line + 84) * 4].copy_from_slice(&[232, 232, 232, 255].repeat(84));
        assert!(find_run_box(&f).is_none(), "{below}");
    }
}

#[tokio::test(start_paused = true)]
async fn start_left_open_is_closed_first() {
    for (shell, theme) in [(Shell::Works, LIGHT), (Shell::Works, DARK), (Shell::CombosOff, LIGHT), (Shell::CombosOff, CONTRAST)] {
        let d = Drawn { theme, ..Drawn::new(shell) };
        {
            let mut st = d.state();
            (st.start, st.focus) = (true, Focus::Start);
        }
        let r = d.start(8).await;
        let st = d.state();
        assert_eq!(st.program, "", "{shell:?} {:?}", st.sent);
        assert_eq!(r.is_ok(), shell == Shell::Works, "{shell:?} {r:?} {:?}", st.sent);
    }
}

/// A program that takes the focus while the line is typed, at the first character, in the middle and at the last one: the box
/// stays visible, its list of earlier lines closes, and Enter is not pressed. A program that does so once, as one that starts
/// with the sign-in, does not stop the start: the whole line is typed again. One that always does ends it.
#[tokio::test(start_paused = true)]
async fn enter_stays_out_when_the_focus_moves_while_the_line_is_typed() {
    let line: Vec<char> = LINE.chars().collect();
    for after in [0, 1, 5, PART - 1, PART, PART + 1, line.len() - 2, line.len() - 1] {
        let d = Drawn::new(Shell::Works);
        d.state().steal_after = Some(after);
        assert_eq!(d.start(30).await, Ok(()), "after {after}");
        let st = d.state();
        assert_eq!(st.sent.iter().filter(|s| **s == Stroke::Enter).count(), 1, "after {after}");
        // The part of the line in which the focus moved is the most the program gets.
        assert!((1..=PART).contains(&st.program.len()), "after {after}: {:?}", st.program);
        assert!(LINE[after..].starts_with(&st.program), "after {after}: {:?}", st.program);
        assert_eq!(st.launched, [LINE], "after {after}: nothing of the first try is left in the line");
    }

    // Before the line: what stands in the program is not replaced.
    for at in [Stroke::End, Stroke::SelectLine, Stroke::Char(line[0])] {
        let d = Drawn::new(Shell::Works);
        d.state().steal_at = Some(at);
        assert_eq!(d.start(30).await, Ok(()), "{at:?}");
        let st = d.state();
        assert!(!st.replaced && st.program.len() <= 1, "{at:?}: {:?}", st.program);
        assert_eq!(st.launched, [LINE], "{at:?}");
    }

    let d = Drawn { greedy: true, ..Drawn::new(Shell::Works) };
    assert_eq!(d.start(60).await, Err(RunBoxError::TextNotSeen));
    let st = d.state();
    assert!(!st.sent.contains(&Stroke::Enter) && st.launched.is_empty() && !st.replaced);
    assert!(st.program.len() <= PART * TRIES as usize, "{:?}", st.program);
}

/// Another size of the desktop at any moment of the start: never a panic and never a character in the program. A start
/// is tried again at the new size, and the line runs once.
#[tokio::test(start_paused = true)]
async fn a_desktop_that_changes_its_size_ends_the_try() {
    // Three Win keys, Win+R, End, Shift+Home, then the line.
    const TYPED: usize = 6;
    for size in [(1000, 700), (700, 500), (600, 800)] {
        for after in [1, 2, 3, TYPED, TYPED + 1, TYPED + 10, TYPED + LINE.len() - 1, TYPED + LINE.len()] {
            let d = Drawn::new(Shell::Works);
            d.state().resize = Some((after, size));
            let r = d.start(30).await;
            let st = d.state();
            let case = format!("{size:?} after {after}: {r:?} {:?}", st.sent);
            assert_eq!(st.program, "", "{case}");
            assert_eq!(r, Ok(()), "{case}");
            assert_eq!(st.launched, [LINE], "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_picture_over_the_limit_is_not_looked_at() {
    let d = Drawn { too_large: true, ..Drawn::new(Shell::Works) };
    assert!(matches!(d.start(10).await, Err(RunBoxError::NoPicture(_))));
    assert!(d.state().sent.is_empty());
}

#[test]
fn the_box_is_found_at_every_scaling_and_in_every_theme() {
    for scale in [1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0] {
        for theme in [LIGHT, DARK, CONTRAST] {
            for mirrored in [false, true] {
                for (text, selected) in [("", false), ("a much longer line than the field of the box can show at once, cut", true)] {
                    let size = ((440.0 * scale) as u16 + 60, (290.0 * scale) as u16 + 30);
                    let d = Drawn { scale, theme, mirrored, ..Drawn::new(Shell::Works) };
                    d.state().size = size;
                    let frame = || d.frame().unwrap();
                    let case = format!("{scale} {theme:?} mirrored {mirrored} text {text:?}");
                    assert_eq!(find_run_box(&frame()), None, "no box: {case}");
                    d.state().start = true;
                    assert_eq!(find_run_box(&frame()), None, "Start: {case}");
                    d.state().start = false;
                    d.state().run = Some((text.into(), selected));
                    let f = frame();
                    let b = find_run_box(&f).unwrap_or_else(|| panic!("not found: {case}"));
                    let height = f64::from(size.1);
                    let (top, bottom) = (height - 264.0 * scale + 99.0 * scale, height - 264.0 * scale + 121.0 * scale);
                    assert!((b.field.top as f64 - top).abs() <= 2.0 * scale && (b.field.bottom as f64 - bottom).abs() <= 2.0 * scale, "{b:?}: {case}");
                    assert!(b.field_there(&f), "{case}");
                    // From its left end: one character is all that shows after the first key.
                    let start = if mirrored { f64::from(size.0) - 1.0 - b.field.right as f64 } else { b.field.left as f64 };
                    assert!((start - 79.0 * scale).abs() <= 3.0 * scale, "{b:?}: {case}");
                    // Another text shows as a change, the same text does not.
                    assert!(!b.text(&frame()).unwrap().differs(&b.text(&f).unwrap()), "{case}");
                    d.state().run = Some(("x".into(), false));
                    assert!(b.text(&frame()).unwrap().differs(&b.text(&f).unwrap()), "{case}");
                }
            }
        }
    }
}
