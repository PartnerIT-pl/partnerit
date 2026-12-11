//! job-8vg.52: late and lagged viewers of one terminal, against the bundled `partnerit-core` started privately for the test.
//!
//! A viewer that joins late or falls behind gets a paint of its own (a private `observe` channel). The first
//! subscriber of the shared channel must see none of it: no `Repaint`, no gap, no duplicate. Every late viewer's
//! screen, rebuilt from its paint and the bytes after it, must equal the first subscriber's screen.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_core_client::{AttachOptions, Output, RunSpec, Subscription};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const COLS: u16 = 100;
const ROWS: u16 = 30;
/// Numbered lines printed by the flood; each is `ESC[3xm L<n> ESC[0m CR LF`.
const N: u64 = 150_000;
const T: Duration = Duration::from_secs(90);

fn nz(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v.max(1)).unwrap()
}

/// One viewer: its subscription and the screen it rebuilds from what it receives. Bytes are fed to the screen only
/// when it is looked at (`vt100` in a debug build is slower than the flood, and a viewer busy parsing would lag).
struct Viewer {
    name: &'static str,
    sub: Subscription,
    parser: vt100::Parser,
    size: (u16, u16),
    /// Bytes received since the latest paint; `parsed` of them are in `parser`.
    since_paint: Vec<u8>,
    parsed: usize,
    /// The flood's end marker has arrived since the latest paint (or is in it).
    flood_ended: bool,
    repaints: usize,
    lagged: usize,
    /// On `Lagged`, ask for its own repaint at once (otherwise the lag is only counted).
    recover: bool,
}

const FLOOD_END: &[u8] = b"FLOOD_END_42";

impl Viewer {
    fn new(name: &'static str, sub: Subscription) -> Viewer {
        Viewer {
            name,
            sub,
            parser: vt100::Parser::new(nz(ROWS), nz(COLS), 0),
            size: (COLS, ROWS),
            since_paint: Vec::new(),
            parsed: 0,
            flood_ended: false,
            repaints: 0,
            lagged: 0,
            recover: false,
        }
    }

    async fn take(&mut self, o: Output) {
        match o {
            Output::Repaint(p) => {
                self.repaints += 1;
                if let Some(s) = self.sub.paint_size() {
                    self.size = s;
                }
                self.parser = vt100::Parser::new(nz(self.size.1), nz(self.size.0), 0);
                self.parser.process(&p);
                self.since_paint.clear();
                self.parsed = 0;
                self.flood_ended = contains(&p, FLOOD_END);
            }
            Output::Data(b) => {
                let from = self.since_paint.len().saturating_sub(FLOOD_END.len());
                self.since_paint.extend_from_slice(&b);
                self.flood_ended |= contains(&self.since_paint[from..], FLOOD_END);
            }
            Output::Lagged => {
                self.lagged += 1;
                if self.recover {
                    self.sub.repaint().await.unwrap_or_else(|e| panic!("{}: own repaint failed: {e}", self.name));
                }
            }
            Output::Closed(r) => panic!("{}: closed: {r:?}", self.name),
        }
    }

    async fn next(&mut self, what: &str, end: Instant) {
        let left = end.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, self.sub.recv()).await {
            Ok(Some(o)) => self.take(o).await,
            Ok(None) => panic!("{}: subscription ended waiting for {what}", self.name),
            Err(_) => {
                let screen = self.screen().contents();
                panic!("{}: timeout waiting for {what}; screen:\n{screen}", self.name)
            }
        }
    }

    /// Reads until the flood's end marker has arrived, without looking at the screen.
    async fn until_flood_end(&mut self) {
        let end = Instant::now() + T;
        while !self.flood_ended {
            self.next("the end of the flood", end).await;
        }
    }

    /// Reads until `pred` holds for the rebuilt screen.
    async fn until(&mut self, what: &str, pred: impl Fn(&vt100::Screen) -> bool) {
        let end = Instant::now() + T;
        while !pred(self.screen()) {
            self.next(what, end).await;
        }
    }

    fn screen(&mut self) -> &vt100::Screen {
        self.parser.process(&self.since_paint[self.parsed..]);
        self.parsed = self.since_paint.len();
        self.parser.screen()
    }

    /// Resizes the rebuilt screen, as a view does when it resizes the terminal.
    fn resize(&mut self, cols: u16, rows: u16) {
        self.screen();
        self.size = (cols, rows);
        self.parser.set_size(nz(rows), nz(cols));
    }

    fn state(&mut self) -> (String, (u16, u16), bool) {
        let s = self.screen();
        (s.contents_formatted(), s.cursor_position(), s.alternate_screen())
    }
}

/// The numbers of the flood's lines in `b`: `L` + digits + `ESC`. A line cut by the start of the stream has no `L`
/// and is not counted.
fn numbers(b: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'L' {
            let mut j = i + 1;
            let mut n: u64 = 0;
            while j < b.len() && b[j].is_ascii_digit() {
                n = n * 10 + u64::from(b[j] - b'0');
                j += 1;
            }
            if j > i + 1 && j < b.len() && b[j] == 0x1b {
                out.push(n);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn assert_consecutive(name: &str, ns: &[u64], first: Option<u64>) {
    assert!(!ns.is_empty(), "{name}: no numbered lines");
    if let Some(f) = first {
        assert_eq!(ns[0], f, "{name}: first number");
    }
    for w in ns.windows(2) {
        assert_eq!(w[1], w[0] + 1, "{name}: gap or duplicate after {}", w[0]);
    }
    assert_eq!(*ns.last().unwrap(), N, "{name}: last number");
}

fn has(s: &vt100::Screen, t: &str) -> bool {
    s.contents().contains(t)
}

fn count(s: &vt100::Screen, t: &str) -> usize {
    s.contents().matches(t).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn late_and_lagged_viewers_leave_the_shared_stream_alone() {
    let Some(fx) = Fx::new("viewers").await else { return };
    let client = fx.connect().await;
    let t = client.run(RunSpec::argv(["/bin/bash", "--norc", "--noprofile"])).await.unwrap();
    let mut opts = AttachOptions::new(COLS, ROWS);
    // The first subscriber reads all the time; a large budget keeps a slow test machine from making it lag.
    opts.subscriber_budget = 256 * 1024 * 1024;
    let (att, first) = client.attach(&t.address, opts).await.unwrap();
    let mut main = Viewer::new("first", first);
    main.until("the prompt", |s| s.contents().contains("$ ")).await;
    let main_repaints = main.repaints;
    assert_eq!(main_repaints, 1, "the first subscription starts with its paint");

    // A coloured, numbered flood. The late viewers join while it prints.
    att.send_input(format!("i=0; while [ $i -lt {N} ]; do i=$((i+1)); printf '\\e[3%dmL%d\\e[0m\\n' $((i%7+1)) $i; done; echo FLOOD_END_$((6*7))\n").as_bytes()).unwrap();
    let main_task = tokio::spawn(async move {
        main.until_flood_end().await;
        main
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let late = att.subscribe_with_paint().await.unwrap();
    assert_eq!(late.paint_size(), Some((COLS, ROWS)), "the paint is drawn at the terminal's size");
    let late_task = tokio::spawn(async move {
        let mut v = Viewer::new("late", late);
        v.until_flood_end().await;
        v
    });
    // A slow viewer with a small budget: it does not read for a while, lags, and recovers with its own repaint.
    let slow = att.subscribe_with_paint_budget(256 * 1024).await.unwrap();
    let slow_task = tokio::spawn(async move {
        let mut v = Viewer::new("slow", slow);
        v.recover = true;
        tokio::time::sleep(Duration::from_millis(400)).await;
        v.until_flood_end().await;
        v
    });
    // A subscriber of the shared channel without a screen asks for its own paint (the guard's way when its model
    // has no screen): it moves to a private channel, and nobody else notices.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let joined = att.subscribe();
    joined.repaint().await.unwrap();
    let joined_task = tokio::spawn(async move {
        let mut v = Viewer::new("joined", joined);
        v.until_flood_end().await;
        v
    });

    let mut main = main_task.await.unwrap();
    let mut late = late_task.await.unwrap();
    let mut slow = slow_task.await.unwrap();
    let mut joined = joined_task.await.unwrap();
    let mut all = [&mut main, &mut late, &mut slow, &mut joined];
    for v in all.iter_mut() {
        v.until("the prompt after the flood", |s| s.contents().trim_end().ends_with('$')).await;
    }

    // The first subscriber: no repaint, no lag, every number once, in order. It is still on the shared channel.
    assert_eq!(main.repaints, main_repaints, "the first subscriber got a repaint it did not ask for");
    assert_eq!(main.lagged, 0);
    assert_eq!(main.sub.paint_size(), None);
    let ns = numbers(&main.since_paint);
    assert_eq!(ns.len() as u64, N, "the first subscriber's numbers");
    assert_consecutive("first", &ns, Some(1));
    // The late viewers: one paint each (two for the slow one), then every number after it once, in order.
    assert_eq!((late.repaints, late.lagged), (1, 0), "late");
    assert_eq!((joined.repaints, joined.lagged), (1, 0), "joined");
    assert!(slow.lagged >= 1, "the slow viewer did not lag");
    assert_eq!(slow.repaints, 1 + slow.lagged, "slow: one repaint per lag");
    eprintln!("VIEWER slow lagged {} time(s)", slow.lagged);
    for v in [&late, &slow, &joined] {
        let ns = numbers(&v.since_paint);
        eprintln!("VIEWER {}: {} numbered lines after its paint, from {:?}", v.name, ns.len(), ns.first());
        assert_consecutive(v.name, &ns, None);
    }
    let want = main.state();
    for v in [&mut late, &mut slow, &mut joined] {
        assert_eq!(v.state(), want, "{}: screen after the flood differs from the first subscriber's", v.name);
    }

    // A resize at a quiet point (it has no position in the byte stream), then an alternate-screen program.
    att.resize(90, 25).unwrap();
    let mut all = [&mut main, &mut late, &mut slow, &mut joined];
    for v in all.iter_mut() {
        v.resize(90, 25);
    }
    att.send_input(b"stty size; echo RESIZED_$((2*3))\n").unwrap();
    for v in all.iter_mut() {
        v.until("the new size", |s| has(s, "25 90") && has(s, "RESIZED_6")).await;
    }
    att.send_input(b"printf '\\e[?1049h\\e[2J\\e[H\\e[1;32mALT %s\\e[0m\\n' $((6*7)); cat\n").unwrap();
    for v in all.iter_mut() {
        v.until("the alternate screen", |s| s.alternate_screen() && has(s, "ALT 42")).await;
    }
    // A viewer that joins on the alternate screen, at the new size.
    let alt = att.subscribe_with_paint().await.unwrap();
    assert_eq!(alt.paint_size(), Some((90, 25)));
    let mut alt = Viewer::new("alt", alt);
    att.send_input(b"\x1b[33mtyped\n").unwrap();
    let mut all = [&mut main, &mut late, &mut slow, &mut joined, &mut alt];
    for v in all.iter_mut() {
        v.until("cat's echo", |s| count(s, "typed") == 2).await;
    }
    let want = main.state();
    assert!(want.2, "on the alternate screen");
    for v in [&mut late, &mut slow, &mut joined, &mut alt] {
        assert_eq!(v.state(), want, "{}: alternate screen differs from the first subscriber's", v.name);
    }
    // Back to the main screen.
    att.send_input(b"\x03").unwrap();
    // bash drops what was typed before its prompt after an interrupt.
    main.until("the prompt after the interrupt", |s| s.contents().trim_end().ends_with('$')).await;
    att.send_input(b"printf '\\e[?1049l'; echo BACK_$((1+1))\n").unwrap();
    let mut all = [&mut main, &mut late, &mut slow, &mut joined, &mut alt];
    for v in all.iter_mut() {
        v.until("the main screen", |s| !s.alternate_screen() && has(s, "BACK_2")).await;
        v.until("the prompt", |s| s.contents().trim_end().ends_with('$')).await;
    }
    let want = main.state();
    for v in [&mut late, &mut slow, &mut joined, &mut alt] {
        assert_eq!(v.state(), want, "{}: main screen after the alternate one differs", v.name);
    }
    assert_eq!(main.repaints, main_repaints, "the first subscriber got a repaint it did not ask for");
    assert_eq!(main.lagged, 0);
    assert_eq!(client.get(&t.address).await.unwrap().cols, 90, "observe channels never resized the terminal");

    drop((att, main, late, slow, joined, alt));
    fx.finish().await;
}
