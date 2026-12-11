//! Attach: the paint, live bytes, input, size ownership, focus, flow control and the echo latency.
// Unix only: Unix sockets, process groups and /proc. Windows has tests/windows.rs.
#![cfg(unix)]

mod common;

use common::client::{AttachOptions, Output, RunSpec};
use common::*;
use std::num::NonZeroU16;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const T: Duration = Duration::from_secs(10);

fn nz(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v.max(1)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn paint_then_live_bytes_in_order() {
    let core = Core::start();
    let c = core.connect().await;
    let mut spec = RunSpec::argv(["sh", "-c", "printf '\\033]2;A TITLE\\033\\\\\\033[31mRED\\033[0m plain\\n'; read x; seq 1 20000; echo DONE; exec cat"]);
    spec.size = Some((80, 24));
    let t = c.run(spec).await.unwrap();
    screen_until(&c, &t.address, "RED plain", T).await;
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(80, 24)).await.unwrap();
    assert_eq!((att.record().cols, att.record().rows), (80, 24));
    assert_eq!(att.record().title, "A TITLE");

    // The paint rebuilds the screen, colours included.
    let Some(Output::Repaint(paint)) = sub.recv().await else { panic!("the paint first") };
    assert_eq!(paint.as_slice(), att.first_paint().as_slice());
    let mut p = vt100::Parser::new(nz(24), nz(80), 0);
    p.process(&paint);
    assert!(p.screen().contents().starts_with("RED plain"), "{}", p.screen().contents());
    assert_eq!(p.screen().cell(0, 0).unwrap().fgcolor(), vt100::Color::Idx(1));
    assert_eq!(p.screen().cursor_position(), (1, 0));

    // Then every byte after it, in order.
    att.send_input(b"\n").unwrap();
    let mut buf = Vec::new();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"DONE\r\n")).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let nums: Vec<u32> = text.split("\r\n").filter_map(|l| l.parse().ok()).collect();
    assert_eq!(nums, (1..=20000).collect::<Vec<u32>>());
    p.process(&buf);
    let want = c.read(&t.address, 0, common::client::HistoryPolicy::Refuse).await.unwrap().text;
    assert_eq!(p.screen().contents().trim_end(), want);
    drop((att, sub));
    core.finish(&[]);
}

#[tokio::test(flavor = "multi_thread")]
async fn input_resize_and_focus() {
    let core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["sh"])).await.unwrap();
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(100, 30)).await.unwrap();
    let mut buf = Vec::new();
    att.send_input(b"stty size; echo S_$((1+1))\n").unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"30 100") && contains(b, b"S_2")).await.unwrap();

    att.resize(90, 25).unwrap();
    att.send_input(b"stty size; echo R_$((2+1))\n").unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"25 90") && contains(b, b"R_3")).await.unwrap();
    assert_eq!(c.get(&t.address).await.unwrap().cols, 90);

    // Focus reports reach a program only once it asked for them.
    att.focus(true).unwrap();
    att.send_input(b"printf '\\033[?1004h'; stty raw -echo; echo; echo F_READY; head -c 6 | od -An -c; stty sane\n").unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"F_READY\n")).await.unwrap();
    att.focus(false).unwrap();
    att.focus(true).unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"033   [   O 033   [   I")).await.unwrap();
    drop((att, sub));
    core.finish(&[t.pid.unwrap()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn size_belongs_to_the_latest_active_attach() {
    let core = Core::start();
    let (c1, c2, c3) = (core.connect().await, core.connect().await, core.connect().await);
    let t = c1.run(RunSpec::argv(["cat"])).await.unwrap();
    let size = |r: common::client::Terminal| (r.cols, r.rows);
    let (a1, _s1) = c1.attach(&t.address, AttachOptions::new(100, 30)).await.unwrap();
    assert_eq!(size(a1.record()), (100, 30), "the attach reply shows the size after the claim");
    let (a2, _s2) = c2.attach(&t.address, AttachOptions::new(80, 20)).await.unwrap();
    assert_eq!(size(c1.get(&t.address).await.unwrap()), (80, 20));
    // Typing reclaims the size; input a program sends on the user's behalf does not.
    a1.send_input(b"x").unwrap();
    assert!(wait_size(&c1, &t.address, (100, 30)).await);
    a2.send_automatic_input(b"y").unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(size(c1.get(&t.address).await.unwrap()), (100, 30));
    a2.resize(70, 22).unwrap();
    assert!(wait_size(&c1, &t.address, (70, 22)).await);
    // An observe attach sees the real size and never changes it; its input is dropped.
    let mut o = AttachOptions::new(50, 10);
    o.observe = true;
    let (a3, s3) = c3.attach(&t.address, o).await.unwrap();
    assert_eq!(size(a3.record()), (70, 22));
    assert!(a3.send_input(b"z").is_err(), "the client refuses input on an observe attach");
    drop((a3, s3));
    // The latest claimant leaves: the one before it applies; the last leaves: the default size.
    drop((a2, _s2));
    assert!(wait_size(&c1, &t.address, (100, 30)).await);
    drop((a1, _s1));
    assert!(wait_size(&c1, &t.address, (200, 120)).await);
    let screen = c1.read(&t.address, 0, common::client::HistoryPolicy::Refuse).await.unwrap().text;
    assert_eq!(screen, "xy", "typed and automatic input both reached the program");
    core.finish(&[t.pid.unwrap()]);
}

async fn wait_size(c: &common::client::Client, t: &str, want: (u16, u16)) -> bool {
    let end = Instant::now() + T;
    while Instant::now() < end {
        let r = c.get(t).await.unwrap();
        if (r.cols, r.rows) == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn echo_round_trip_is_fast() {
    let core = Core::start();
    let c = core.connect().await;
    // The program echoes every byte itself (no line discipline): the path a key takes in a full-screen program.
    let t = c.run(RunSpec::argv(["sh", "-c", "stty raw -echo; echo READY; exec cat"])).await.unwrap();
    screen_until(&c, &t.address, "READY", T).await;
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(80, 24)).await.unwrap();
    let Some(Output::Repaint(_)) = sub.recv().await else { panic!("the paint first") };
    let mut times = Vec::new();
    for i in 0..300u32 {
        let key = [b'a' + (i % 26) as u8];
        let start = Instant::now();
        att.send_input(&key).unwrap();
        loop {
            match tokio::time::timeout(T, sub.recv()).await.expect("the echo") {
                Some(Output::Data(b)) if b.contains(&key[0]) => break,
                Some(Output::Data(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        times.push(start.elapsed());
    }
    times.sort();
    let pick = |q: f64| times[((times.len() as f64 - 1.0) * q) as usize];
    let (median, p99, max) = (pick(0.5), pick(0.99), *times.last().unwrap());
    eprintln!("LATENCY echo round trip over {} keys: median {median:?}, p99 {p99:?}, max {max:?}", times.len());
    assert!(p99 < Duration::from_millis(100), "p99 {p99:?}");
    assert!(median < Duration::from_millis(20), "median {median:?}");
    drop((att, sub));
    core.finish(&[t.pid.unwrap()]);
}

// ---- a raw framed client, for what the library never does (withhold credit)

const DATA: u8 = 0;
const CREDIT: u8 = 1;
const CLOSE: u8 = 2;

fn frame(ch: u32, kind: u8, p: &[u8]) -> Vec<u8> {
    let mut v = ch.to_le_bytes().to_vec();
    v.push(kind);
    v.extend_from_slice(&(p.len() as u32).to_le_bytes());
    v.extend_from_slice(p);
    v
}

async fn read_frame(s: &mut UnixStream) -> (u32, u8, Vec<u8>) {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).await.unwrap();
    let len = u32::from_le_bytes([h[5], h[6], h[7], h[8]]) as usize;
    let mut p = vec![0u8; len];
    s.read_exact(&mut p).await.unwrap();
    (u32::from_le_bytes([h[0], h[1], h[2], h[3]]), h[4], p)
}

async fn raw_attach(core: &Core, terminal: &str) -> (UnixStream, u32) {
    let mut s = UnixStream::connect(&core.socket).await.unwrap();
    s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"hello\",\"params\":{\"framed\":true,\"generation\":1}}\n").await.unwrap();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await.unwrap();
        if b[0] == b'\n' {
            break;
        }
    }
    let call = format!("{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"terminal.attach\",\"params\":{{\"terminal\":\"{terminal}\",\"cols\":80,\"rows\":24}}}}");
    s.write_all(&frame(0, DATA, call.as_bytes())).await.unwrap();
    let (ch, kind, p) = read_frame(&mut s).await;
    assert_eq!((ch, kind), (0, DATA));
    let v: serde_json::Value = serde_json::from_slice(&p).unwrap();
    let channel = v["result"]["channel"].as_u64().expect("a channel") as u32;
    let (ch, kind, paint) = read_frame(&mut s).await;
    assert_eq!((ch, kind), (channel, DATA));
    assert!(paint.starts_with(b"\x18\x1b[!p"), "the paint starts with a reset");
    // The paint is DATA like any other: the library returns credit for it, and so does this client.
    s.write_all(&frame(channel, CREDIT, &(paint.len() as u32).to_le_bytes())).await.unwrap();
    (s, channel)
}

/// DATA bytes on `channel` until nothing comes for `quiet`; frames that start with the paint's reset are counted
/// separately.
async fn drain(s: &mut UnixStream, channel: u32, quiet: Duration, credit: bool, out: &mut Vec<u8>) -> (usize, usize) {
    let (mut bytes, mut paints) = (0, 0);
    while let Ok((ch, kind, p)) = tokio::time::timeout(quiet, read_frame(s)).await {
        assert_eq!((ch, kind), (channel, DATA), "only data");
        if credit {
            s.write_all(&frame(channel, CREDIT, &(p.len() as u32).to_le_bytes())).await.unwrap();
        }
        if p.starts_with(b"\x18\x1b[!p") {
            paints += 1;
            out.clear();
        } else {
            bytes += p.len();
        }
        out.extend_from_slice(&p);
    }
    (bytes, paints)
}

#[tokio::test(flavor = "multi_thread")]
async fn output_waits_for_credit_and_an_overflow_becomes_a_repaint() {
    let core = Core::start();
    let c = core.connect().await;
    let mut spec = RunSpec::argv(["sh", "-c", "read x; head -c 1000000 /dev/zero | tr '\\0' 'a'; echo; echo ONE_DONE; read x; head -c 9000000 /dev/zero | tr '\\0' 'b'; echo; echo TWO_DONE; exec cat"]);
    spec.size = Some((80, 24));
    let t = c.run(spec).await.unwrap();
    let (mut s, ch) = raw_attach(&core, &t.address).await;

    // Without credit the core stops at its window of 256 KiB.
    s.write_all(&frame(ch, DATA, b"\n")).await.unwrap();
    let mut out = Vec::new();
    let (held, _) = drain(&mut s, ch, Duration::from_millis(500), false, &mut out).await;
    assert_eq!(held, 256 * 1024, "the window");
    // With credit returned, the rest follows, complete and in order.
    s.write_all(&frame(ch, CREDIT, &(held as u32).to_le_bytes())).await.unwrap();
    let (rest, paints) = drain(&mut s, ch, Duration::from_millis(500), true, &mut out).await;
    assert_eq!(paints, 0);
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches('a').count(), 1_000_000);
    assert!(text.contains("ONE_DONE"), "{} bytes after the window", rest);

    // Far beyond the window and the backlog limit: the backlog is dropped and the client gets a repaint instead.
    s.write_all(&frame(ch, DATA, b"\n")).await.unwrap();
    screen_until(&c, &t.address, "TWO_DONE", Duration::from_secs(30)).await;
    out.clear();
    let (held, _) = drain(&mut s, ch, Duration::from_millis(300), false, &mut out).await;
    assert!(held <= 256 * 1024 + 4, "{held}");
    s.write_all(&frame(ch, CREDIT, &(held as u32).to_le_bytes())).await.unwrap();
    out.clear();
    let (_, paints) = drain(&mut s, ch, Duration::from_millis(500), true, &mut out).await;
    assert_eq!(paints, 1, "one repaint replaces the dropped bytes");
    let mut p = vt100::Parser::new(nz(24), nz(80), 0);
    p.process(&out);
    assert_eq!(p.screen().contents().trim_end(), c.read(&t.address, 0, common::client::HistoryPolicy::Refuse).await.unwrap().text);
    assert!(p.screen().contents().contains("TWO_DONE"));

    // The client closes the channel; the program goes on.
    s.write_all(&frame(ch, CLOSE, b"")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(c.get(&t.address).await.unwrap().is_live());
    core.finish(&[t.pid.unwrap()]);
}
