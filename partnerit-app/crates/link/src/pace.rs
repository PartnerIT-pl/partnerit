//! How fast frames get through one link, and the picture level each desktop view should send at (`PROTOCOL.md`,
//! sections 5.4 and 6). Only the core's end measures: it writes the frames and receives their ACKs.
//!
//! - **The round trip**: the core sends PING on the control tier every [`PING_EVERY`]; the window answers PONG at once.
//!   The base round trip is the least of the last [`RTT_SAMPLES`].
//! - **The delivery rate**: every acknowledged binary message gives a sample, the bytes acknowledged since the message
//!   started divided by the time since then (the time of the last acknowledgement before it started, or, when nothing
//!   was in flight, its start plus one base round trip). The rate is the largest sample of the last [`RATE_SPAN`];
//!   samples of less than [`RATE_SAMPLE_MIN`] bytes are left out (a keystroke's rectangle times the round trip, not the
//!   link), and without new samples the last rate stays.
//! - **Held acknowledgements** (job-7yv9): a window acknowledges a message when it has drawn it, and a hidden view draws
//!   nothing until it is shown. So the core also asks with a PING behind the last piece of every message that can give a
//!   sample, and behind small messages once they are as many bytes together; its PONG says when the message was there, and
//!   the messages of its view before it. A message acknowledged more than [`HELD`] after that counts as
//!   delivered at the PONG. An acknowledgement sooner than that is taken as it is, so a window that draws slowly
//!   still slows the rate as before. A small one that comes late with no arrival known gives no sample (job-2ulq: small messages a
//!   hidden view held for minutes gave a rate of some hundred bytes a second, and every view of the link waited).
//!   What the window holds is not on its way, so it counts neither against the frame byte window nor for the pacing.
//! - **The frame byte window**: the bytes of binary messages that are written and not acknowledged, over all views of
//!   the link. A view with nothing in flight may always start one message; another message starts only while the bytes
//!   in flight are under `max(`[`MIN_FRAME_WINDOW`]`, rate x (base round trip + `[`QUEUE_TIME`]`))`. On a transport whose
//!   socket cannot be given a small unsent-data limit (`TCP_NOTSENT_LOWAT`: SSH's channel, a TLS and WebSocket stack)
//!   this keeps the bytes queued below the link's tiers to about [`QUEUE_TIME`] of the link, so a keystroke's echo is
//!   not behind seconds of pictures.
//! - **Pacing**: a view may always start one message whatever the byte window says, and its pieces would otherwise
//!   reach the slowest hop's queue at once: a 100 KB picture is 0.4 s of queue at 2 Mbit/s, in front of every
//!   keystroke's echo. So while the frame bytes in flight are beyond the window, pieces leave no faster than
//!   [`PACING_GAIN`] times the rate. Within the window nothing is paced: the window bounds the queue there. Pacing
//!   every piece, or at a lower gain, held the rate estimate near its first, low sample (TCP's slow start) while the
//!   level rule stepped down (measured at 20 Mbit/s and 80 ms: a VNC scroll at 2.5 Mbit/s against 8.3 unpaced, a
//!   repaint 277 ms against 145).
//! - **The level** of a view (spike 9.0c: "choose the quality from the measured delivery rate", with hysteresis): the
//!   expected time of an update at a level is its bytes (the mean of the last updates at the current level, scaled by
//!   the source's relative sizes of the levels) divided by the rate, plus the base round trip. Above [`TARGET`] the view
//!   goes down to the best level expected within [`DOWN_TO`] of the target; when the next better level is expected
//!   within [`UP_AT`] of it, the view goes up to the best such level. A change needs [`MIN_UPDATES`] updates at the
//!   current level, and time since the last change: [`HOLD`] before a step up, [`FIRST_HOLD`] before a step down and
//!   after the view opened (so a fast link reaches the best level within a second, and a step up that the next, larger
//!   updates prove wrong is undone within a second; measured at 2 Mbit/s: small first updates of a scroll raised the
//!   level, and a hold of four seconds kept it there while the large ones queued).
//!
//! The spike measured the plan's first rule ("lower the quality while acknowledgements take longer than two round
//! trips") changing the quality 37 times in 14 s on a 20 Mbit/s link that carries the best quality: a big picture's
//! time on the wire is not queueing. This rule looks at the rate instead.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How often the core measures the round trip.
pub const PING_EVERY: Duration = Duration::from_secs(2);
/// Round-trip samples kept; the base round trip is their least.
pub const RTT_SAMPLES: usize = 5;
/// The span of the delivery-rate samples.
pub const RATE_SPAN: Duration = Duration::from_secs(4);
/// The least bytes of one delivery-rate sample.
pub const RATE_SAMPLE_MIN: u64 = 16 * 1024;
/// An acknowledgement this much later than the message's arrival was held by the window (a hidden view), not by the link.
pub const HELD: Duration = Duration::from_millis(500);
/// The least frame byte window (spike 9.0c: 32-64 KiB in flight brought a keystroke's echo to the idle round trip).
pub const MIN_FRAME_WINDOW: usize = 64 * 1024;
/// The queueing the frame byte window allows beyond one round trip of the link (100 ms measured a key echo of the round
/// trip plus 120 ms at 5 Mbit/s and 80 ms; the spike's budget is the round trip plus 30 ms). Its cost, measured at
/// 20 Mbit/s and 20 ms: an RDP scroll of 14.5 against 18.1 Mbit/s, 18 updates a second against 20.
pub const QUEUE_TIME: Duration = Duration::from_millis(30);
/// The multiple of the measured rate pieces go out at beyond the byte window: a faster link shows in the next samples
/// and the estimate can double per picture, and a picture adds at most half of itself as queue. Measured against 1.25:
/// a key echo under a scroll of 85 against 71 ms median at 2 Mbit/s and 20 ms, 65 against 45 at 5 Mbit/s and 20 ms,
/// and an RDP scroll of 14.7 against 11.2 Mbit/s at 20 Mbit/s and 80 ms.
pub const PACING_GAIN: f64 = 2.0;
/// The longest wait after one piece, whatever rate was measured: a rate measured wrong must not hold the pictures for minutes
/// (job-2ulq). It is a piece of 4 KiB at 16 KB a second.
pub const MAX_PIECE_WAIT: Duration = Duration::from_millis(250);
/// How late the pacing may fall behind its schedule and still catch up in a burst. More than the timer's step: a writer
/// woken later than this starts its schedule anew, and on Windows, whose timer steps by 15.6 ms, the 10 ms of the other
/// systems held every picture beyond the byte window to one piece a step, about 260 KB/s on any link (job-bnb).
pub const PACE_SLACK: Duration = Duration::from_millis(if cfg!(windows) { 35 } else { 10 });
/// The time one update should take at most (spike 9.0c: "a target of about 250-300 ms").
pub const TARGET: Duration = Duration::from_millis(250);
/// Going down: to the best level expected within this share of [`TARGET`].
pub const DOWN_TO: f64 = 0.8;
/// Going up: when the next better level is expected within this share of [`TARGET`].
pub const UP_AT: f64 = 0.6;
/// Updates at the current level a change needs.
pub const MIN_UPDATES: usize = 4;
/// The least time from a change of a view's level to a step up.
pub const HOLD: Duration = Duration::from_secs(4);
/// The least time from a view's opening to its first change, and from a change to a step down.
pub const FIRST_HOLD: Duration = Duration::from_secs(1);
/// The span over which the link quality's frames and bytes a second are counted.
const QUALITY_SPAN: Duration = Duration::from_secs(2);

/// What the link measured, for the person (the event `link_quality` of the core).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct LinkQuality {
    /// The last round trip measured, in milliseconds; `None` before the first answer.
    pub rtt_ms: Option<f64>,
    /// Updates of desktop views acknowledged a second, all views together, over the last two seconds.
    pub frames_per_second: f64,
    /// Bytes of desktop views acknowledged, in kbit a second, over the last two seconds.
    pub kbit_per_second: f64,
    /// The lowest level any desktop view is at now (an index into its levels, 0 the best); `None` when no view
    /// has levels. The link sets it, not the meter.
    pub picture_level: Option<usize>,
    /// Some view's picture is at a coarse level: the lower half of its levels (level 3 or 4 of 5).
    pub coarse: bool,
}

/// The measurements of one link (the core's end).
pub(crate) struct Meter {
    rtts: VecDeque<Duration>,
    rtt_last: Option<Duration>,
    samples: VecDeque<(Instant, f64)>,
    rate: Option<f64>,
    /// Bytes of binary messages acknowledged since the link started, and when the last of them was.
    delivered: u64,
    delivered_at: Option<Instant>,
    /// The number of the last message started.
    started: u64,
    /// Acknowledgements of the last [`QUALITY_SPAN`]: when, bytes, whether it ended an update.
    recent: VecDeque<(Instant, usize, bool)>,
}

/// What the meter records when a binary message starts going out.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SentMark {
    /// The message's number, which the PING behind it carries.
    pub(crate) no: u64,
    pub(crate) delivered: u64,
    /// Where its delivery-rate sample's time starts.
    pub(crate) from: Instant,
}

/// What the window has received and holds unacknowledged for longer than [`HELD`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HeldBytes {
    pub(crate) bytes: usize,
    /// When the last of them arrived.
    pub(crate) arrived: Option<Instant>,
}

impl HeldBytes {
    /// Adds a message in flight of `len` bytes that arrived at `arrived`, if the window holds it.
    pub(crate) fn add(&mut self, now: Instant, len: usize, arrived: Option<Instant>) {
        if arrived.is_some_and(|t| now.saturating_duration_since(t) > HELD) {
            self.bytes += len;
            self.arrived = self.arrived.max(arrived);
        }
    }
}

impl Meter {
    pub(crate) fn new() -> Meter {
        Meter { rtts: VecDeque::new(), rtt_last: None, samples: VecDeque::new(), rate: None, delivered: 0, delivered_at: None, started: 0, recent: VecDeque::new() }
    }

    #[cfg(test)]
    pub(crate) fn set_rate(&mut self, rate: f64) {
        self.rate = Some(rate);
    }

    pub(crate) fn on_rtt(&mut self, rtt: Duration) {
        self.rtt_last = Some(rtt);
        self.rtts.push_back(rtt);
        while self.rtts.len() > RTT_SAMPLES {
            self.rtts.pop_front();
        }
    }

    /// The least of the recent round trips.
    pub(crate) fn rtt(&self) -> Option<Duration> {
        self.rtts.iter().min().copied()
    }

    /// Bytes a second.
    pub(crate) fn rate(&self) -> Option<f64> {
        self.rate
    }

    /// A binary message starts going out while `in_flight` frame bytes of the link are unacknowledged, `held` of them by
    /// the window.
    pub(crate) fn mark(&mut self, now: Instant, in_flight: usize, held: HeldBytes) -> SentMark {
        let from = match self.delivered_at.max(held.arrived) {
            Some(t) if in_flight > held.bytes => t,
            _ => {
                // Nothing on its way: the first byte also has to travel one way and its ACK back. The messages that follow
                // this one before its ACK measure from here too, not from the last ACK before the pause.
                let from = now + self.rtt().unwrap_or_default();
                self.delivered_at = Some(from);
                from
            }
        };
        self.started += 1;
        SentMark { no: self.started, delivered: self.delivered + held.bytes as u64, from }
    }

    /// A binary message of `bytes` started at `mark` was acknowledged; `arrived`: when its PONG said that it was there.
    pub(crate) fn on_ack(&mut self, now: Instant, bytes: usize, mark: SentMark, arrived: Option<Instant>, ends_update: bool) {
        self.delivered += bytes as u64;
        self.delivered_at = Some(now);
        self.recent.push_back((now, bytes, ends_update));
        while self.recent.front().is_some_and(|(t, ..)| now.duration_since(*t) > QUALITY_SPAN) {
            self.recent.pop_front();
        }
        let (got, end) = match arrived.filter(|t| now.saturating_duration_since(*t) > HELD) {
            // Its own bytes only: what else was acknowledged by now may have come after it.
            Some(t) => (bytes as u64, t),
            // Saturating: messages of other views that were held at the mark may be acknowledged after this one.
            None => (self.delivered.saturating_sub(mark.delivered), now),
        };
        // Late, and nobody knows whether the link or the window took the time. A message of a sample's size is always asked
        // about: with no PONG yet its acknowledgement was the faster one.
        let unknown = arrived.is_none() && (bytes as u64) < RATE_SAMPLE_MIN && now.saturating_duration_since(mark.from) > HELD;
        if got >= RATE_SAMPLE_MIN && !unknown {
            // At least a millisecond: an ACK that comes sooner than expected (the clock's resolution, a round trip
            // measured long) must not give an endless rate.
            let secs = end.saturating_duration_since(mark.from).as_secs_f64().max(0.001);
            self.samples.push_back((now, got as f64 / secs));
        }
        while self.samples.front().is_some_and(|(t, _)| now.duration_since(*t) > RATE_SPAN) {
            self.samples.pop_front();
        }
        if let Some(best) = self.samples.iter().map(|s| s.1).reduce(f64::max) {
            self.rate = Some(best);
        }
    }

    /// How long the frames tier waits after writing `bytes` of a picture: `None` before the first rate is measured.
    pub(crate) fn pace(&self, bytes: usize) -> Option<Duration> {
        self.rate.filter(|r| *r > 0.0).map(|r| Duration::from_secs_f64((bytes as f64 / (r * PACING_GAIN)).min(MAX_PIECE_WAIT.as_secs_f64())))
    }

    /// The frame byte window of the link.
    pub(crate) fn frame_window(&self) -> usize {
        match (self.rate, self.rtt()) {
            (Some(rate), Some(rtt)) => ((rate * (rtt + QUEUE_TIME).as_secs_f64()) as usize).max(MIN_FRAME_WINDOW),
            _ => MIN_FRAME_WINDOW,
        }
    }

    pub(crate) fn quality(&self, now: Instant) -> LinkQuality {
        let recent = self.recent.iter().filter(|(t, ..)| now.duration_since(*t) <= QUALITY_SPAN);
        let (mut updates, mut bytes) = (0usize, 0usize);
        for (_, b, end) in recent {
            bytes += b;
            updates += usize::from(*end);
        }
        let secs = QUALITY_SPAN.as_secs_f64();
        LinkQuality {
            rtt_ms: self.rtt_last.map(|r| r.as_secs_f64() * 1e3),
            frames_per_second: updates as f64 / secs,
            kbit_per_second: bytes as f64 * 8.0 / 1e3 / secs,
            picture_level: None,
            coarse: false,
        }
    }
}

/// When the next piece of a picture may go, after one that takes `piece` went at `now`. A writer woken a little late keeps
/// its schedule and catches up, or the rounding of every piece's wait would eat the pacing gain (measured: the rate
/// stopped growing at about 6 Mbit/s). After a longer quiet moment than `slack` the schedule starts from now: it gives no
/// credit for a burst.
pub(crate) fn next_piece_at(schedule: Option<Instant>, now: Instant, piece: Duration, slack: Duration) -> Instant {
    schedule.filter(|t| *t + slack > now).unwrap_or(now) + piece
}

/// The level of one desktop view: an index into the source's levels, 0 the best (the largest pictures).
pub(crate) struct Adapt {
    /// The relative size of an update at each level, the best first (for example 1.0, 0.81, 0.70, ...).
    sizes: Vec<f64>,
    level: usize,
    changed_at: Instant,
    first: bool,
    /// Bytes of the last updates sent at the current level.
    updates: VecDeque<usize>,
}

impl Adapt {
    pub(crate) fn new(sizes: Vec<f64>, start: usize, now: Instant) -> Adapt {
        let sizes = if sizes.is_empty() { vec![1.0] } else { sizes };
        let level = start.min(sizes.len() - 1);
        Adapt { sizes, level, changed_at: now, first: true, updates: VecDeque::new() }
    }

    pub(crate) fn level(&self) -> usize {
        self.level
    }

    /// The level is in the lower half of the levels (the picture is noticeably coarser than the best).
    pub(crate) fn coarse(&self) -> bool {
        self.level * 2 >= self.sizes.len()
    }

    /// The source's sizes changed; the level, its hold and the updates measured stay. Ignored when the number of
    /// levels differs or a size is not positive.
    pub(crate) fn set_sizes(&mut self, sizes: Vec<f64>) {
        if sizes.len() == self.sizes.len() && sizes.iter().all(|s| s.is_finite() && *s > 0.0) {
            self.sizes = sizes;
        }
    }

    /// An update sent at `level` was acknowledged, `bytes` long. True when the level changed.
    pub(crate) fn on_update(&mut self, now: Instant, level: usize, bytes: usize, rate: Option<f64>, rtt: Option<Duration>) -> bool {
        if level != self.level {
            return false;
        }
        self.updates.push_back(bytes);
        while self.updates.len() > 2 * MIN_UPDATES {
            self.updates.pop_front();
        }
        let (Some(rate), Some(rtt)) = (rate, rtt) else { return false };
        let held = now.duration_since(self.changed_at);
        if self.updates.len() < MIN_UPDATES || held < FIRST_HOLD || rate <= 0.0 {
            return false;
        }
        let mean = self.updates.iter().sum::<usize>() as f64 / self.updates.len() as f64;
        let here = self.sizes[self.level].max(1e-6);
        let time = |l: usize| mean * self.sizes[l] / here / rate + rtt.as_secs_f64();
        let target = TARGET.as_secs_f64();
        let next = if time(self.level) > target {
            (0..self.sizes.len()).find(|l| *l > self.level && time(*l) <= DOWN_TO * target).unwrap_or(self.sizes.len() - 1)
        } else if self.level > 0 && (self.first || held >= HOLD) && time(self.level - 1) <= UP_AT * target {
            (0..self.level).find(|l| time(*l) <= UP_AT * target).unwrap_or(self.level - 1)
        } else {
            self.level
        };
        if next == self.level {
            return false;
        }
        self.level = next;
        self.changed_at = now;
        self.first = false;
        self.updates.clear();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RDP: [f64; 5] = [1.0, 0.81, 0.70, 0.62, 0.56];

    /// Feeds updates of the trace's size at the current level to the rule on a link of `rate` bytes a second and a
    /// round trip of `rtt`, one update every `every`, for `secs`; returns the level at the end and the changes.
    fn run(a: &mut Adapt, t0: &mut Instant, size85: f64, rate: f64, rtt: Duration, every: Duration, secs: f64) -> (usize, usize) {
        let mut changes = 0;
        let end = *t0 + Duration::from_secs_f64(secs);
        while *t0 < end {
            *t0 += every;
            let bytes = (size85 * RDP[a.level()]) as usize;
            if a.on_update(*t0, a.level(), bytes, Some(rate), Some(rtt)) {
                changes += 1;
            }
        }
        (a.level(), changes)
    }

    /// The pacing keeps its rate on a timer that wakes only every `tick`.
    #[test]
    fn the_pacing_keeps_its_rate_on_a_coarse_timer() {
        // Bytes a second that leave in two seconds, of pieces of 4 KiB paced at `rate`.
        let paced = |tick: f64, slack: Duration, rate: f64| {
            let t0 = Instant::now();
            let at = |n: u64| t0 + Duration::from_secs_f64(n as f64 * tick);
            let (mut sent, mut schedule) = (0u64, None);
            let steps = (2.0 / tick) as u64;
            for n in 0..steps {
                while schedule.is_none_or(|s| s <= at(n)) {
                    sent += 4096;
                    schedule = Some(next_piece_at(schedule, at(n), Duration::from_secs_f64(4096.0 / rate), slack));
                }
            }
            sent as f64 / (steps as f64 * tick)
        };
        let ms = Duration::from_millis;
        let windows = 0.015_625;
        for rate in [300_000.0, 1_000_000.0, 10_000_000.0] {
            assert!(paced(0.001, ms(10), rate) > 0.95 * rate, "{rate}");
            assert!(paced(windows, ms(35), rate) > 0.95 * rate, "{rate}");
        }
        assert!(paced(windows, ms(10), 10_000_000.0) < 300_000.0, "what the slack of the other systems gave");
    }

    #[test]
    fn a_fast_link_reaches_the_best_level_within_the_first_hold() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 2, t);
        // 20 Mbit/s, 20 ms, 187 KB updates at quality 85: 95 ms each.
        let (level, changes) = run(&mut a, &mut t, 187_000.0, 2.5e6, Duration::from_millis(20), Duration::from_millis(60), 1.5);
        assert_eq!((level, changes), (0, 1));
        let (level, changes) = run(&mut a, &mut t, 187_000.0, 2.5e6, Duration::from_millis(20), Duration::from_millis(60), 14.0);
        assert_eq!((level, changes), (0, 0), "no flapping on a link that carries the best level");
    }

    #[test]
    fn the_lower_half_of_the_levels_is_coarse() {
        let t = Instant::now();
        let coarse: Vec<bool> = (0..RDP.len()).map(|l| Adapt::new(RDP.to_vec(), l, t).coarse()).collect();
        assert_eq!(coarse, [false, false, false, true, true], "levels 3 and 4 of 5");
    }

    #[test]
    fn a_slow_link_goes_down_and_stays() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 2, t);
        // 2 Mbit/s, 80 ms: even quality 45 (105 KB) takes 0.5 s, so the view goes to the last level and stays.
        let (level, changes) = run(&mut a, &mut t, 187_000.0, 250_000.0, Duration::from_millis(80), Duration::from_millis(500), 14.0);
        assert_eq!((level, changes), (4, 1));
    }

    #[test]
    fn new_sizes_keep_the_level_and_change_the_prediction() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 2, t);
        a.set_sizes(vec![1.0, 1.0]);
        a.set_sizes(vec![1.0, 0.9, f64::NAN, 0.8, 0.7]);
        assert_eq!(a.sizes, RDP.to_vec(), "a list of another length or a size that is not a number is ignored");
        // A view whose updates are mostly lossless: the qualities change a tenth of an update.
        let mixed: Vec<f64> = RDP.iter().map(|s| 0.9 + 0.1 * s).collect();
        a.set_sizes(mixed.clone());
        assert_eq!((a.level(), &a.sizes), (2, &mixed));
        // 10 Mbit/s, 20 ms, 300 KB updates at the best level: 0.26 s. With JPEG-only sizes quality 65 is predicted
        // within 200 ms; when the qualities change a tenth of an update, no level is, and the view goes to the last.
        let first_change = |a: &mut Adapt, t: &mut Instant| {
            for _ in 0..20 {
                *t += Duration::from_millis(250);
                if a.on_update(*t, a.level(), 300_000, Some(1_250_000.0), Some(Duration::from_millis(20))) {
                    break;
                }
            }
            a.level()
        };
        let mut b = Adapt::new(RDP.to_vec(), 0, t);
        let mut c = Adapt::new(RDP.to_vec(), 0, t);
        c.set_sizes(mixed);
        let mut tc = t;
        assert_eq!((first_change(&mut b, &mut t), first_change(&mut c, &mut tc)), (2, 4));
    }

    #[test]
    fn the_rule_holds_between_changes_and_needs_updates() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 0, t);
        for _ in 0..3 {
            t += Duration::from_secs(1);
            assert!(!a.on_update(t, 0, 1_000_000, Some(250_000.0), Some(Duration::from_millis(80))), "fewer than four updates");
        }
        t += Duration::from_secs(1);
        assert!(a.on_update(t, 0, 1_000_000, Some(250_000.0), Some(Duration::from_millis(80))));
        let changed = a.level();
        for _ in 0..8 {
            t += Duration::from_millis(400);
            a.on_update(t, changed, 1, Some(1e9), Some(Duration::from_millis(1)));
        }
        assert_eq!(a.level(), changed, "the hold keeps the level from going up for four seconds");
        t += Duration::from_secs(1);
        assert!(a.on_update(t, changed, 1, Some(1e9), Some(Duration::from_millis(1))));
        assert_eq!(a.level(), 0, "then it goes straight up to the best level the link carries");
        assert!(!a.on_update(t, 3, 1, Some(1e9), None), "an update sent at another level does not count");
    }

    #[test]
    fn a_step_up_that_large_updates_prove_wrong_is_undone_within_a_second() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 2, t);
        // 2 Mbit/s, 20 ms: small first updates raise the level...
        let (level, _) = run(&mut a, &mut t, 5_000.0, 250_000.0, Duration::from_millis(20), Duration::from_millis(100), 1.5);
        assert_eq!(level, 0);
        // ...then large ones (a scroll, 187 KB at quality 85: 0.77 s each) take it down after four of them, not after
        // the four seconds a step up waits.
        let start = t;
        let (level, changes) = run(&mut a, &mut t, 187_000.0, 250_000.0, Duration::from_millis(20), Duration::from_millis(770), 3.5);
        assert_eq!((level, changes), (4, 1));
        assert!(t.duration_since(start) <= Duration::from_secs(4));
    }

    #[test]
    fn small_updates_never_lower_the_level() {
        let mut t = Instant::now();
        let mut a = Adapt::new(RDP.to_vec(), 0, t);
        // Typing: 1 KB rectangles on a 2 Mbit/s link.
        let (level, _) = run(&mut a, &mut t, 1_100.0, 250_000.0, Duration::from_millis(80), Duration::from_millis(100), 10.0);
        assert_eq!(level, 0);
    }

    #[test]
    fn the_meter_measures_rate_round_trip_and_window() {
        let mut m = Meter::new();
        let t0 = Instant::now();
        assert_eq!(m.frame_window(), MIN_FRAME_WINDOW);
        m.on_rtt(Duration::from_millis(90));
        m.on_rtt(Duration::from_millis(80));
        assert_eq!(m.rtt(), Some(Duration::from_millis(80)));
        // A 600 KB message sent from idle, acknowledged after 80 ms of round trip and one second on the wire.
        let idle = HeldBytes::default();
        let mark = m.mark(t0, 0, idle);
        m.on_ack(t0 + Duration::from_millis(1080), 600_000, mark, None, true);
        let rate = m.rate().unwrap();
        assert!((rate - 600_000.0).abs() < 1_000.0, "{rate}");
        // The window: rate x (80 ms + 30 ms) = 66 KB.
        assert!((m.frame_window() as f64 - 66_000.0).abs() < 1_000.0, "{}", m.frame_window());
        // A keystroke's rectangle gives no sample.
        let mark = m.mark(t0 + Duration::from_secs(2), 0, idle);
        m.on_ack(t0 + Duration::from_millis(2081), 1_100, mark, None, true);
        assert_eq!(m.rate(), Some(rate));
        let q = m.quality(t0 + Duration::from_millis(2100));
        assert_eq!(q.rtt_ms, Some(80.0));
        assert_eq!(q.frames_per_second, 1.0);
    }

    /// A view hidden for a minute: the window has its updates at once and acknowledges them when it is shown.
    #[test]
    fn acknowledgements_the_window_held_do_not_lower_the_rate() {
        let ms = Duration::from_millis;
        // 1 MB/s and a round trip of 20 ms: three updates of 40 KB arrive 40 ms after each other.
        let mut m = Meter::new();
        m.on_rtt(ms(20));
        let t0 = Instant::now();
        let marks: Vec<SentMark> = (0..3).map(|i| m.mark(t0, i * 40_000, HeldBytes::default())).collect();
        for (i, mark) in marks.into_iter().enumerate() {
            m.on_ack(t0 + Duration::from_secs(60), 40_000, mark, Some(t0 + ms(20 + 40 * (i as u64 + 1))), true);
        }
        let rate = m.rate().unwrap();
        assert!((rate - 1_000_000.0).abs() < 10_000.0, "{rate}");

        // One view holds an update while another goes on: the held bytes and the held time count for neither.
        let t1 = t0 + Duration::from_secs(70);
        let held = m.mark(t1, 0, HeldBytes::default());
        let mut waiting = HeldBytes::default();
        let later = t1 + Duration::from_secs(10);
        waiting.add(later, 40_000, Some(t1 + ms(60)));
        let mark = m.mark(later, 40_000, waiting);
        m.on_ack(later + ms(60), 40_000, mark, Some(later + ms(60)), true);
        let rate = m.rate().unwrap();
        assert!((rate - 1_000_000.0).abs() < 10_000.0, "{rate}");
        m.on_ack(later + ms(70), 40_000, held, Some(t1 + ms(60)), true);
        let rate = m.rate().unwrap();
        assert!((rate - 1_000_000.0).abs() < 10_000.0, "{rate}");

        // A window that draws in less than that is measured as before, by its acknowledgements.
        let mut m = Meter::new();
        m.on_rtt(ms(20));
        let mark = m.mark(t0, 0, HeldBytes::default());
        m.on_ack(t0 + ms(420), 40_000, mark, Some(t0 + ms(60)), true);
        assert!((m.rate().unwrap() - 100_000.0).abs() < 1_000.0);
    }
}
