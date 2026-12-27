//! Both ends of a link over in-memory byte streams: every class of traffic, the scheduling and the secret answer.

mod common;

use partnerit_link::*;
use serde_json::json;
use serde_json::value::RawValue;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).unwrap()
}

async fn pair() -> (CoreEnd, Requests, WindowEnd, Questions) {
    pair_with(Options::default(), Options::default()).await
}

async fn pair_with(core: Options, window: Options) -> (CoreEnd, Requests, WindowEnd, Questions) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (core_r, core_w) = tokio::io::split(a);
    let (window_r, window_w) = tokio::io::split(b);
    common::open(core_r, core_w, window_r, window_w, core, window).await
}

/// A link whose core-to-window direction carries about `bytes_per_sec`: a slow network.
async fn throttled_pair(bytes_per_sec: usize) -> (CoreEnd, Requests, WindowEnd, Questions) {
    let (core_w, mut pump_in) = tokio::io::duplex(16 * 1024);
    let (mut pump_out, window_r) = tokio::io::duplex(16 * 1024);
    let (window_w, core_r) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let chunk = 4096;
        let pause = Duration::from_secs_f64(chunk as f64 / bytes_per_sec as f64);
        let mut buf = vec![0u8; chunk];
        loop {
            let n = match pump_in.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if pump_out.write_all(&buf[..n]).await.is_err() {
                return;
            }
            tokio::time::sleep(pause).await;
        }
    });
    let (core_r, _) = tokio::io::split(core_r);
    let (_, core_w) = tokio::io::split(core_w);
    let (window_r, _) = tokio::io::split(window_r);
    let (_, window_w) = tokio::io::split(window_w);
    common::open(core_r, core_w, window_r, window_w, Options::default(), Options::default()).await
}

async fn next_request(r: &mut Requests) -> Request {
    timeout(Duration::from_secs(5), r.recv()).await.expect("a request in time").expect("the link is open")
}

/// A binary message of `desktop_view.rs`: a rectangle at (x, y) of w x h on a desktop of 100 x 100, then `extra` bytes
/// whose first byte is `mark`.
fn picture(whole: bool, extra: usize, mark: u8) -> Vec<u8> {
    let (w, h) = if whole { (100u16, 100u16) } else { (10, 10) };
    let mut m = vec![0u8; 16 + extra.max(1)];
    m[0] = 2;
    m[1] = 1;
    for (i, v) in [0u16, 0, w, h, 100, 100].into_iter().enumerate() {
        m[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
    }
    m[16] = mark;
    m
}

#[tokio::test]
async fn commands_return_the_result_or_the_api_error() {
    let (_core, mut requests, window, _q) = pair().await;
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Request::Call(c) = next_request(&mut requests).await else { panic!("a call") };
            match c.command.as_str() {
                "echo" => {
                    let args = c.args.get().to_string();
                    c.reply.ok(&raw(&format!(r#"{{"got":{args}}}"#)));
                }
                "fail" => c.reply.err("terminal_not_found", json!({"id": "t9"})),
                _ => drop(c),
            }
        }
    });
    let r = window.call("echo", &raw(r#"{"b":2,"a":[1,"x"]}"#)).await.unwrap();
    assert_eq!(r.get(), r#"{"got":{"b":2,"a":[1,"x"]}}"#, "arguments and results pass through as written");
    let e = window.call("fail", &raw("null")).await.unwrap_err();
    assert_eq!(e, CallError::Api { code: "terminal_not_found".into(), data: json!({"id": "t9"}) });
    let e = window.call("dropped", &raw("{}")).await.unwrap_err();
    assert!(matches!(e, CallError::Api { ref code, .. } if code == "core_error"), "{e:?}");
    server.await.unwrap();
}

#[tokio::test]
async fn an_unknown_method_is_refused() {
    let (_core, _requests, mut r, mut w) = common::raw_window(Options::default()).await;
    let msg = br#"{"jsonrpc":"2.0","id":4,"method":"nope","params":{}}"#;
    w.write_all(&frame::encode(0, frame::DATA, msg)).await.unwrap();
    // The core's first PING may come before the reply.
    let f = loop {
        let f = frame::read_frame(&mut r).await.unwrap().unwrap();
        if f.kind != frame::PING {
            break f;
        }
    };
    let v: serde_json::Value = serde_json::from_slice(&f.payload).unwrap();
    assert_eq!(v["id"], 4);
    assert_eq!(v["error"]["data"]["kind"], "unknown_method");
}

#[tokio::test]
async fn events_carry_seq_and_a_slow_subscriber_hears_missed() {
    let (core, _requests, window, _q) = pair().await;
    core.emit("before", &raw("1"));
    let mut events = window.subscribe().await.unwrap();
    assert_eq!(events.seq, 1);
    core.emit("kb_changed", &raw("{\n  \"path\": \"a.md\"\n}"));
    core.emit("approvals", &raw("[]"));
    let Some(EventItem::Event { seq, name, payload }) = events.recv().await else { panic!() };
    assert_eq!((seq, name.as_str()), (2, "kb_changed"));
    assert_eq!(serde_json::from_str::<serde_json::Value>(payload.get()).unwrap(), json!({"path": "a.md"}));
    let Some(EventItem::Event { seq, name, .. }) = events.recv().await else { panic!() };
    assert_eq!((seq, name.as_str()), (3, "approvals"));

    // The window stops reading: past the credit and the backlog limit, lines are dropped.
    let big = raw(&format!("\"{}\"", "x".repeat(64 * 1024)));
    let n = (CREDIT_WINDOW as usize + EVENTS_BACKLOG) / (64 * 1024) + 4;
    for _ in 0..n {
        core.emit("sessions", &big);
    }
    let last = 3 + n as u64;
    let mut saw_missed = None;
    let mut seen = 0;
    while saw_missed.is_none() {
        match timeout(Duration::from_secs(5), events.recv()).await.unwrap() {
            Some(EventItem::Event { seq, .. }) => {
                seen += 1;
                assert!(seq <= last);
            }
            Some(EventItem::Missed { seq }) => saw_missed = Some(seq),
            other => panic!("{other:?}"),
        }
    }
    assert!(seen < n, "some lines were dropped");
    assert_eq!(saw_missed, Some(last), "missed names the last event dropped");
    core.emit("after", &raw("true"));
    let Some(EventItem::Event { seq, .. }) = events.recv().await else { panic!() };
    assert_eq!(seq, last + 1);
}

#[tokio::test]
async fn a_terminal_attach_sends_the_paint_first_then_live_bytes_and_takes_input() {
    let (_core, mut requests, window, _q) = pair().await;
    let server = tokio::spawn(async move {
        let Request::Attach(open) = next_request(&mut requests).await else { panic!("an attach") };
        assert_eq!(open.params.get(), r#"{"terminal":"t1"}"#);
        let mut s = open.accept(&raw(r#"{"cols":80,"rows":24}"#));
        s.sender.paint(b"PAINT");
        s.sender.push(b"live-1").unwrap();
        s.sender.push(b"live-2").unwrap();
        let mut got = Vec::new();
        while got.len() < 4 {
            got.push(s.receiver.recv().await.unwrap());
        }
        s.sender.close(Some(&json!({"reason": "exited", "exit_code": 0})));
        got
    });
    let (result, mut s) = window.attach(&raw(r#"{"terminal":"t1"}"#)).await.unwrap();
    assert_eq!(result.get(), r#"{"cols":80,"rows":24}"#);
    s.sender.push(b"ls\r").unwrap();
    s.sender.automatic_input(b"y").unwrap();
    s.sender.resize(120, 40).unwrap();
    s.sender.focus(true).unwrap();
    let mut out = Vec::new();
    loop {
        match s.receiver.recv().await.unwrap() {
            StreamItem::Data(b) => out.push(b),
            StreamItem::Closed(CloseReason::Closed(Some(r))) => {
                assert_eq!(r["reason"], "exited");
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(out.concat(), b"PAINTlive-1live-2");
    assert_eq!(out[0], b"PAINT", "the paint is one DATA frame, the first");
    assert!(s.receiver.recv().await.is_none());
    let got = server.await.unwrap();
    assert_eq!(got, vec![StreamItem::Data(b"ls\r".to_vec()), StreamItem::AutomaticInput(b"y".to_vec()), StreamItem::Resize { cols: 120, rows: 40 }, StreamItem::Focus(true)]);
}

#[tokio::test]
async fn a_terminal_that_overflows_is_repainted_once_credit_returns() {
    let (_core, mut requests, window, _q) = pair().await;
    let server = tokio::spawn(async move {
        let Request::Attach(open) = next_request(&mut requests).await else { panic!() };
        let s = open.accept(&raw("{}"));
        let chunk = vec![b'.'; 64 * 1024];
        let mut overflowed = false;
        for _ in 0..((CREDIT_WINDOW as usize + TERMINAL_BACKLOG) / chunk.len() + 2) {
            if s.sender.push(&chunk) == Err(PushError::Overflowed) {
                overflowed = true;
                break;
            }
        }
        assert!(overflowed);
        assert!(s.sender.wait_for_paint().await);
        s.sender.paint(b"FRESH-PAINT");
        s.sender.push(b"after").unwrap();
        s
    });
    let (_, mut s) = window.attach(&raw("{}")).await.unwrap();
    // Read nothing until the core has overflowed; then read everything.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut all = Vec::new();
    loop {
        let StreamItem::Data(b) = timeout(Duration::from_secs(5), s.receiver.recv()).await.unwrap().unwrap() else { panic!() };
        all.extend_from_slice(&b);
        if all.ends_with(b"FRESH-PAINTafter") {
            break;
        }
    }
    assert_eq!(all.len(), CREDIT_WINDOW as usize + b"FRESH-PAINTafter".len(), "the window's credit, then the paint");
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_relay_carries_megabytes_both_ways_without_loss() {
    let (_core, mut requests, window, _q) = pair().await;
    let size = 3 * 1024 * 1024;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let expected = data.clone();
    let server = tokio::spawn(async move {
        let Request::Relay(open) = next_request(&mut requests).await else { panic!() };
        assert_eq!(open.params.get(), r#"{"target":"server"}"#);
        let mut s = open.accept(&raw("{}"));
        // Echo everything back, through the metered `write`.
        let mut n = 0;
        while n < size {
            let StreamItem::Data(b) = s.receiver.recv().await.unwrap() else { panic!() };
            n += b.len();
            s.sender.write(&b).await.unwrap();
        }
    });
    let (_, s) = window.relay(&raw(r#"{"target":"server"}"#)).await.unwrap();
    let ByteStream { sender, mut receiver } = s;
    let writer = tokio::spawn(async move {
        for piece in data.chunks(100_000) {
            sender.write(piece).await.unwrap();
        }
    });
    let mut back = Vec::new();
    while back.len() < size {
        let StreamItem::Data(b) = timeout(Duration::from_secs(10), receiver.recv()).await.unwrap().unwrap() else { panic!() };
        back.extend_from_slice(&b);
    }
    assert!(back == expected);
    writer.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn a_view_carries_text_and_large_binary_messages_and_acknowledgements() {
    let (_core, mut requests, window, _q) = pair().await;
    let big = picture(false, 3 * PIECE + 5, 7);
    let sent = big.clone();
    let server = tokio::spawn(async move {
        let Request::View(open) = next_request(&mut requests).await else { panic!() };
        let mut v = open.accept(&raw(r#"{"view":1,"width":100,"height":100}"#));
        v.sender.send(ViewMessage::Text(r#"{"type":"size","width":100,"height":100}"#.into())).unwrap();
        v.sender.send(ViewMessage::Binary(sent)).unwrap();
        let mut got = Vec::new();
        while got.len() < 2 {
            got.push(v.events.recv().await.unwrap());
        }
        v.sender.close(&json!({"type": "closed", "code": "server_ended"}));
        got
    });
    let (result, mut v) = window.view(&raw(r#"{"session":"rdp-1"}"#)).await.unwrap();
    assert_eq!(result.get(), r#"{"view":1,"width":100,"height":100}"#);
    assert_eq!(v.recv().await.unwrap(), ViewItem::Message(ViewMessage::Text(r#"{"type":"size","width":100,"height":100}"#.into())));
    assert_eq!(v.recv().await.unwrap(), ViewItem::Message(ViewMessage::Binary(big)), "the parts are joined");
    v.input(r#"{"type":"key","code":28}"#).unwrap();
    v.ack(1);
    let ViewItem::Closed(CloseReason::Closed(Some(r))) = v.recv().await.unwrap() else { panic!() };
    assert_eq!(r["code"], "server_ended");
    // The ACK goes on the control tier and the input on the streams tier, so either may arrive first.
    let got = server.await.unwrap();
    assert!(got.contains(&ViewEvent::Input(r#"{"type":"key","code":28}"#.into())) && got.contains(&ViewEvent::Released(1)), "{got:?}");
}

#[tokio::test]
async fn a_slow_frame_reader_does_not_delay_terminal_bytes_or_a_question() {
    let (core, mut requests, window, mut questions) = pair().await;
    let (_, mut view) = {
        let w = window.clone();
        let open = tokio::spawn(async move { w.view(&raw("{}")).await.unwrap() });
        let Request::View(o) = next_request(&mut requests).await else { panic!() };
        let v = o.accept(&raw("{}"));
        let opened = open.await.unwrap();
        // The core sends pictures as fast as it can; the window's view never reads them.
        let sender = v.sender.clone();
        tokio::spawn(async move {
            let _keep = v;
            for i in 0..50u32 {
                if sender.send(ViewMessage::Binary(picture(false, 256 * 1024, i as u8))).is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        });
        opened
    };
    let w = window.clone();
    let attach = tokio::spawn(async move { w.attach(&raw("{}")).await.unwrap() });
    let Request::Attach(o) = next_request(&mut requests).await else { panic!() };
    let term = o.accept(&raw("{}"));
    let (_, mut ts) = attach.await.unwrap();
    for _ in 0..20 {
        let start = Instant::now();
        term.sender.push(b"echo").unwrap();
        let StreamItem::Data(b) = timeout(Duration::from_secs(2), ts.receiver.recv()).await.unwrap().unwrap() else { panic!() };
        assert_eq!(b, b"echo");
        assert!(start.elapsed() < Duration::from_millis(500), "terminal bytes waited {:?}", start.elapsed());
    }
    let start = Instant::now();
    let mut asked = core.ask("ssh_password", None, Some("s1"), &raw("{}")).unwrap();
    let Some(QuestionEvent::Asked(q)) = timeout(Duration::from_secs(2), questions.recv()).await.unwrap() else { panic!() };
    window.answer(&q.id, "ok", None).unwrap();
    let a = timeout(Duration::from_secs(2), asked.answer()).await.unwrap().unwrap();
    assert_eq!(a.choice, "ok");
    assert!(start.elapsed() < Duration::from_millis(500), "the question and its answer waited {:?}", start.elapsed());
    // The view got one picture: over the frame byte window (nothing measured yet: its least, 64 KiB) a second waits
    // until the first is acknowledged.
    let mut n = 0;
    while let Ok(Some(ViewItem::Message(ViewMessage::Binary(_)))) = timeout(Duration::from_millis(100), view.recv()).await {
        n += 1;
    }
    assert_eq!(n, 1);
    assert!(256 * 1024 > MIN_FRAME_WINDOW);
}

#[tokio::test]
async fn on_a_slow_transport_a_question_overtakes_large_pictures() {
    // About 1 MiB/s from the core to the window; three pictures of 1 MiB each would take three seconds.
    let (core, mut requests, window, mut questions) = throttled_pair(1024 * 1024).await;
    let w = window.clone();
    let open = tokio::spawn(async move { w.view(&raw("{}")).await.unwrap() });
    let Request::View(o) = next_request(&mut requests).await else { panic!() };
    let v = o.accept(&raw("{}"));
    let (_, _view) = open.await.unwrap();
    for i in 0..3 {
        v.sender.send(ViewMessage::Binary(picture(false, 1024 * 1024, i))).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    let _asked = core.ask("host_key", None, None, &raw(r#"{"fingerprint":"SHA256:visibly-fake"}"#)).unwrap();
    let Some(QuestionEvent::Asked(q)) = timeout(Duration::from_secs(5), questions.recv()).await.unwrap() else { panic!() };
    assert_eq!(q.kind, "host_key");
    assert!(start.elapsed() < Duration::from_millis(600), "the question waited {:?} behind the pictures", start.elapsed());
}

#[tokio::test]
async fn the_latest_whole_picture_replaces_unsent_ones() {
    let (_core, mut requests, window, _q) = throttled_pair(2 * 1024 * 1024).await;
    let w = window.clone();
    let open = tokio::spawn(async move { w.view(&raw("{}")).await.unwrap() });
    let Request::View(o) = next_request(&mut requests).await else { panic!() };
    let mut v = o.accept(&raw("{}"));
    let (_, mut view) = open.await.unwrap();
    let total = 30u32;
    for i in 1..=total {
        v.sender.send(ViewMessage::Binary(picture(true, 200 * 1024, i as u8))).unwrap();
    }
    let mut got = Vec::new();
    while got.last() != Some(&(total as u8)) {
        let Some(ViewItem::Message(ViewMessage::Binary(m))) = timeout(Duration::from_secs(10), view.recv()).await.unwrap() else { panic!() };
        got.push(m[16]);
        view.ack(1);
    }
    assert!(got.len() < total as usize, "unsent pictures were replaced: {got:?}");
    assert!(got.windows(2).all(|w| w[0] < w[1]), "pictures stay in order: {got:?}");
    // Every picture comes back as released: drawn by the window or replaced before it went out.
    let mut released = 0;
    while released < total {
        match timeout(Duration::from_secs(5), v.events.recv()).await.unwrap().unwrap() {
            ViewEvent::Released(n) => released += n,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(released, total);
}

const SECRET: &str = "visibly-fake-answer-7f3a";

#[tokio::test]
async fn a_secret_answer_reaches_the_asker_and_no_log_or_debug_output() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = |side: &'static str| -> Log {
        let lines = lines.clone();
        Arc::new(move |l: &str| lines.lock().unwrap().push(format!("{side}: {l}")))
    };
    let (core, mut requests, window, mut questions) =
        pair_with(Options { log: Some(log("core")), verbose: true, ..Options::default() }, Options { log: Some(log("window")), verbose: true, ..Options::default() }).await;
    let mut shown = Vec::<String>::new();

    let mut asked = core.ask("ssh_password", Some("core-1"), Some("s1"), &raw(r#"{"prompt":"Password:"}"#)).unwrap();
    let Some(ev) = questions.recv().await else { panic!() };
    shown.push(format!("{ev:?}"));
    let QuestionEvent::Asked(q) = ev else { panic!() };
    assert_eq!((q.kind.as_str(), q.core.as_deref(), q.session.as_deref()), ("ssh_password", Some("core-1"), Some("s1")));
    let secret = Secret::new(SECRET);
    window.answer(&q.id, "ok", Some(&secret)).unwrap();
    // A stray answer and a malformed one, both with the secret in them.
    window.answer("q999", "ok", Some(&secret)).unwrap();
    let answer = asked.answer().await.unwrap();
    assert_eq!(answer.value.as_ref().unwrap().expose(), SECRET);
    shown.push(format!("{answer:?} {answer:#?}"));

    // A call in the same link still works after the answers, and its Debug output shows no arguments.
    let w = window.clone();
    let call = tokio::spawn(async move { w.call("prompt_answer", &raw(&format!(r#"{{"value":"{SECRET}"}}"#))).await });
    let r = next_request(&mut requests).await;
    shown.push(format!("{r:?} {r:#?}"));
    let Request::Call(c) = r else { panic!() };
    c.reply.ok(&raw("null"));
    call.await.unwrap().unwrap();

    // A malformed answer sent as raw frames on a second link: its parse error must not be logged with its text.
    let (_core2, _r2, _rd, mut wr) = common::raw_window(Options { log: Some(log("core2")), verbose: true, ..Options::default() }).await;
    for bad in [format!(r#"{{"jsonrpc":"2.0","method":"answer","params":{{"id":7,"choice":"ok","value":"{SECRET}"}}}}"#), format!(r#"{{"jsonrpc":"2.0","method":"answer","params":{{"id":"q1","value":"{SECRET}"}}}}"#), format!(r#"{{"jsonrpc":"2.0","method":"answer","params":{{"id":"q1","choice":"ok","value":{{"{SECRET}":1}}}}}}"#), format!("{{\"broken {SECRET}")] {
        wr.write_all(&frame::encode(0, frame::DATA, bad.as_bytes())).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(window);
    core.closed().await;

    let lines = lines.lock().unwrap().clone();
    assert!(lines.iter().any(|l| l.contains("method=answer")), "verbose logging ran: {lines:?}");
    assert!(lines.iter().any(|l| l.contains("malformed answer")), "the malformed answers were logged: {lines:?}");
    assert!(lines.iter().any(|l| l.contains("q999")), "the stray answer was logged by id: {lines:?}");
    for l in lines.iter().chain(shown.iter()) {
        assert!(!l.contains("visibly-fake-answer"), "the secret leaked into: {l}");
    }
}

#[tokio::test]
async fn a_dropped_question_is_withdrawn_and_a_lost_link_ends_everything() {
    let (core, mut requests, window, mut questions) = pair().await;
    // A question that no frame carries is refused at once, and the link goes on.
    assert!(core.ask("approval", None, None, &raw(&format!("\"{}\"", "x".repeat(frame::MAX_PAYLOAD)))).is_err());
    assert!(!core.is_closed());

    let asked = core.ask("approval", None, None, &raw("{}")).unwrap();
    let id = asked.id().to_string();
    let Some(QuestionEvent::Asked(_)) = questions.recv().await else { panic!() };
    asked.withdraw();
    let Some(QuestionEvent::Withdrawn { id: w }) = questions.recv().await else { panic!() };
    assert_eq!(w, id);
    // An answer to a withdrawn question is ignored.
    window.answer(&id, "allow", None).unwrap();

    let mut asked = core.ask("approval", None, None, &raw("{}")).unwrap();
    let w = window.clone();
    let call = tokio::spawn(async move { w.call("slow", &raw("{}")).await });
    let Request::Call(_held) = next_request(&mut requests).await else { panic!() };
    drop(core);
    assert_eq!(timeout(Duration::from_secs(5), call).await.unwrap().unwrap().unwrap_err(), CallError::Lost);
    window.closed().await;
    assert!(window.is_closed());
    assert_eq!(asked.answer().await.unwrap_err(), QuestionEnded::Lost);
    assert!(timeout(Duration::from_secs(1), requests.recv()).await.unwrap().is_none(), "the requests end with the link");
    assert_eq!(window.call("x", &raw("{}")).await.unwrap_err(), CallError::Lost);
}

/// A link whose core-to-window direction carries `rate` bytes a second (changeable while it runs) and counts the bytes
/// it carried.
async fn shaped_pair(rate: Arc<std::sync::atomic::AtomicUsize>, carried: Arc<std::sync::atomic::AtomicUsize>, core: Options, window: Options) -> (CoreEnd, Requests, WindowEnd, Questions) {
    use std::sync::atomic::Ordering;
    let (core_w, mut pump_in) = tokio::io::duplex(16 * 1024);
    let (mut pump_out, window_r) = tokio::io::duplex(16 * 1024);
    let (window_w, core_r) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        // A schedule, not a pause after every read: a timer of 15.6 ms (Windows) would hold the fast link to 260 KB/s
        // (job-bnb). A pause of more than 50 ms without data gives no credit.
        let mut free_at = tokio::time::Instant::now();
        loop {
            let n = match pump_in.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            carried.fetch_add(n, Ordering::Relaxed);
            if pump_out.write_all(&buf[..n]).await.is_err() {
                return;
            }
            let r = rate.load(Ordering::Relaxed).max(1);
            let now = tokio::time::Instant::now();
            free_at = free_at.max(now.checked_sub(Duration::from_millis(50)).unwrap_or(now)) + Duration::from_secs_f64(n as f64 / r as f64);
            if free_at > now {
                tokio::time::sleep_until(free_at).await;
            }
        }
    });
    let (core_r, _) = tokio::io::split(core_r);
    let (_, core_w) = tokio::io::split(core_w);
    let (window_r, _) = tokio::io::split(window_r);
    let (_, window_w) = tokio::io::split(window_w);
    common::open(core_r, core_w, window_r, window_w, core, window).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_level_steps_down_on_a_slow_reader_and_up_again_when_it_is_fast() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // The relative sizes of RDP's levels (quality 85, 75, 65, 55, 45; spike 9.0c), an update of 300 KB at the best.
    const SIZES: [f64; 5] = [1.0, 0.81, 0.70, 0.62, 0.56];
    let rate = Arc::new(AtomicUsize::new(300 * 1024));
    let (core, mut requests, window, _q) = shaped_pair(rate.clone(), Default::default(), Options::default(), Options::default()).await;
    let w = window.clone();
    let open = tokio::spawn(async move { w.view(&raw("{}")).await.unwrap() });
    let Request::View(o) = next_request(&mut requests).await else { panic!() };
    let CoreView { sender, mut events } = o.accept(&raw("{}"));
    let (_, mut view) = open.await.unwrap();
    assert_eq!(sender.level(), None);
    sender.adapt(SIZES.to_vec(), 2);
    assert_eq!(sender.level(), Some(2));
    // The window draws at once; the source sends an update whenever the window of three has room.
    tokio::spawn(async move {
        while let Some(ViewItem::Message(m)) = view.recv().await {
            if matches!(m, ViewMessage::Binary(_)) {
                view.ack(1);
            }
        }
    });
    let levels = Arc::new(Mutex::new(Vec::new()));
    let (s2, l2) = (sender.clone(), levels.clone());
    let source = tokio::spawn(async move {
        let mut room = VIEW_WINDOW as u32;
        loop {
            while room > 0 {
                let level = s2.level().unwrap();
                l2.lock().unwrap().push(level);
                if s2.send(ViewMessage::Binary(picture(false, (300_000.0 * SIZES[level]) as usize, level as u8))).is_err() {
                    return;
                }
                room -= 1;
            }
            match events.recv().await {
                Some(ViewEvent::Released(n)) => room += n,
                Some(ViewEvent::Closed(_)) | None => return,
                _ => {}
            }
        }
    });
    // 300 KiB/s: an update at quality 65 takes 0.7 s, more than the target of 250 ms, and so does the lowest level.
    let deadline = Instant::now() + Duration::from_secs(8);
    while sender.level() != Some(SIZES.len() - 1) {
        assert!(Instant::now() < deadline, "the level did not go down: {:?}", levels.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let q = core.quality();
    assert!(q.rtt_ms.is_some(), "the core measured the round trip");
    assert_eq!((q.picture_level, q.coarse), (Some(SIZES.len() - 1), true), "the lowest level is a coarse picture: {q:?}");
    // The link becomes fast: after the hold the view goes back up to the best level.
    rate.store(64 * 1024 * 1024, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(12);
    while sender.level() != Some(0) {
        assert!(Instant::now() < deadline, "the level did not go up: {:?}", levels.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let q = core.quality();
    assert!(q.frames_per_second > 0.0 && q.kbit_per_second > 0.0, "{q:?}");
    assert_eq!((q.picture_level, q.coarse), (Some(0), false), "the best level is not coarse: {q:?}");
    source.abort();
}

#[tokio::test]
async fn compressed_and_plain_peers_interoperate() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let plain = Options { compression: false, ..Options::default() };
    for (core_opts, window_opts, compressed) in
        [(Options::default(), Options::default(), true), (Options::default(), plain.clone(), false), (plain.clone(), Options::default(), false)]
    {
        let carried = Arc::new(AtomicUsize::new(0));
        let (core, mut requests, window, _q) = shaped_pair(Arc::new(AtomicUsize::new(1 << 30)), carried.clone(), core_opts, window_opts).await;
        // A command's reply, terminal bytes both ways and an event line, each well over the least compressed size.
        let text = "visibly fake terminal output line\n".repeat(4000);
        let w = window.clone();
        let call = tokio::spawn(async move { w.call("x", &raw("{}")).await });
        let Request::Call(c) = next_request(&mut requests).await else { panic!() };
        c.reply.ok_json(&json!({ "text": text }));
        let got = call.await.unwrap().unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(got.get()).unwrap()["text"], text.as_str());
        let mut events = window.subscribe().await.unwrap();
        core.emit("kb_changed", &serde_json::value::to_raw_value(&json!({ "text": text })).unwrap());
        let Some(EventItem::Event { payload, .. }) = timeout(Duration::from_secs(5), events.recv()).await.unwrap() else { panic!() };
        assert!(payload.get().contains("visibly fake terminal output line"));
        let w = window.clone();
        let attach = tokio::spawn(async move { w.attach(&raw("{}")).await.unwrap() });
        let Request::Attach(o) = next_request(&mut requests).await else { panic!() };
        let ByteStream { sender: core_sender, receiver: mut core_receiver } = o.accept(&raw("{}"));
        let (_, ByteStream { sender: window_sender, receiver: mut window_receiver }) = attach.await.unwrap();
        core_sender.push(text.as_bytes()).unwrap();
        let mut got = Vec::new();
        while got.len() < text.len() {
            let Some(StreamItem::Data(b)) = timeout(Duration::from_secs(5), window_receiver.recv()).await.unwrap() else { panic!() };
            got.extend(b);
        }
        assert_eq!(got, text.as_bytes());
        window_sender.push(text.as_bytes()).unwrap();
        let mut back = Vec::new();
        while back.len() < text.len() {
            let Some(StreamItem::Data(b)) = timeout(Duration::from_secs(5), core_receiver.recv()).await.unwrap() else { panic!() };
            back.extend(b);
        }
        assert_eq!(back, text.as_bytes());
        // The core sent the text three times (reply, event, terminal): compressed it is a small part of that.
        let wire = carried.load(Ordering::Relaxed);
        if compressed {
            assert!(wire < text.len() / 4, "{wire} bytes on the wire");
        } else {
            assert!(wire > 2 * text.len(), "{wire} bytes on the wire");
        }
    }
}

/// One link of a window session whose events are numbered by `events`.
async fn link_in_session(events: EventSeq) -> (CoreEnd, Requests, WindowEnd, Questions) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (core_r, core_w) = tokio::io::split(a);
    let (window_r, mut window_w) = tokio::io::split(b);
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = common::acceptor_for(&key.public(), common::config(), Attempts::default());
    let core_side = tokio::spawn(async move {
        let v = acceptor.accept(core_r, core_w, common::incoming("local")).await.unwrap();
        v.welcome(Welcome { events, ..common::welcome() }, Options::default()).await.unwrap()
    });
    state_transport(&mut window_w, Transport::Local).await.unwrap();
    let (_, w, q) = connect(window_r, window_w, &common::hello(&key), &[], WINDOW_TIME_LIMIT, Options::default()).await.unwrap();
    let (_, c, r) = core_side.await.unwrap();
    (c, r, w, q)
}

#[tokio::test]
async fn a_session_s_events_go_on_across_its_links_and_a_window_hears_what_it_missed() {
    let events = EventSeq::new();
    let (core, _requests, window, _q) = link_in_session(events.clone()).await;
    let mut sub = window.subscribe().await.unwrap();
    core.emit("kb_changed", &raw("{}"));
    core.emit("approvals", &raw("[]"));
    let mut last = 0;
    for _ in 0..2 {
        let Some(EventItem::Event { seq, .. }) = timeout(Duration::from_secs(5), sub.recv()).await.unwrap() else { panic!() };
        last = seq;
    }
    assert_eq!(last, 2);
    core.close();
    window.closed().await;

    // No link: the core's program counts the event no window got.
    assert_eq!(events.skip(), 3);

    let (core, _requests, window, _q) = link_in_session(events.clone()).await;
    let mut sub = window.subscribe_since(Some(last)).await.unwrap();
    assert_eq!(sub.seq, 3, "the subscription answers the session's last number");
    let first = timeout(Duration::from_secs(5), sub.recv()).await.unwrap();
    assert!(matches!(first, Some(EventItem::Missed { seq: 3 })), "the gap is reported first: {first:?}");
    core.emit("kb_changed", &raw("{}"));
    let next = timeout(Duration::from_secs(5), sub.recv()).await.unwrap();
    assert!(matches!(&next, Some(EventItem::Event { seq: 4, name, .. }) if name == "kb_changed"), "{next:?}");

    // A window that saw everything hears no `missed`.
    let mut again = window.subscribe_since(Some(4)).await.unwrap();
    core.emit("approvals", &raw("[]"));
    let first = timeout(Duration::from_secs(5), again.recv()).await.unwrap();
    assert!(matches!(first, Some(EventItem::Event { seq: 5, .. })), "{first:?}");
}

#[tokio::test]
async fn the_window_learns_why_the_core_closed_its_link() {
    let (core, _requests, window, _q) = pair().await;
    core.close_because("taken_over", &json!({"window": "w-other", "transport": "wss"}));
    timeout(Duration::from_secs(5), window.closed()).await.expect("the link ends");
    let closing = window.closing().expect("the reason came before the end");
    assert_eq!(closing.reason, "taken_over");
    assert_eq!(closing.data, json!({"window": "w-other", "transport": "wss"}));

    // A link that just breaks has no reason.
    let (core, _requests, window, _q) = pair().await;
    core.close();
    timeout(Duration::from_secs(5), window.closed()).await.unwrap();
    assert_eq!(window.closing(), None);
}

/// A writer that fails every write once `broken` is set: a peer that is gone.
struct Breakable<W> {
    inner: W,
    broken: Arc<std::sync::atomic::AtomicBool>,
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Breakable<W> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The race of job-4lj.115: the core says `closing` and closes at once, and the window's writer fails before its
/// reader has read the notification. The window must still report the reason, not a broken link.
#[tokio::test]
async fn a_closing_that_arrived_before_the_write_failed_is_still_delivered() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let broken = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(AtomicBool::new(true));
    // core -> window goes through a pump that holds the bytes back while the gate is shut.
    let (core_w, mut pump_in) = tokio::io::duplex(256 * 1024);
    let (mut pump_out, window_r) = tokio::io::duplex(256 * 1024);
    let (window_w, core_r) = tokio::io::duplex(256 * 1024);
    let pump_gate = gate.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let n = match pump_in.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            while !pump_gate.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if pump_out.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    let (core_r, _) = tokio::io::split(core_r);
    let (_, core_w) = tokio::io::split(core_w);
    let (window_r, _) = tokio::io::split(window_r);
    let (_, window_w) = tokio::io::split(window_w);
    let window_w = Breakable { inner: window_w, broken: broken.clone() };
    let (core, _requests, window, _q) = common::open(core_r, core_w, window_r, window_w, Options::default(), Options::default()).await;

    gate.store(false, Ordering::SeqCst);
    broken.store(true, Ordering::SeqCst);
    core.close_because("taken_over", &json!({"window": "w-other", "transport": "wss"}));
    // The window's next write fails while the notification is still held back.
    let w = window.clone();
    tokio::spawn(async move {
        let _ = w.call("echo", &raw("{}")).await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    gate.store(true, Ordering::SeqCst);
    timeout(Duration::from_secs(5), window.closed()).await.expect("the link ends");
    let closing = window.closing().expect("the reason was read before the link was failed");
    assert_eq!(closing.reason, "taken_over");
}

fn call_frame(id: u32, command: &str) -> Vec<u8> {
    frame::encode(0, frame::DATA, json!({"jsonrpc": "2.0", "id": id, "method": "ui.call", "params": {"command": command, "args": {}}}).to_string().as_bytes())
}

/// The core ends a link whose window reads nothing: from that call on the link counts as ended, neither what came
/// before and was not taken nor what comes later is handed to the program, and the stream is closed within the limit.
#[tokio::test]
async fn a_link_the_core_ends_carries_nothing_out_any_more_although_the_window_reads_nothing() {
    let (core, mut requests, r, mut w) = common::raw_window(Options::default()).await;
    w.write_all(&call_frame(1, "first")).await.unwrap();
    let Request::Call(first) = next_request(&mut requests).await else { panic!("a call") };
    assert_eq!(first.command, "first");
    // More than the stream holds waits for a window that does not read.
    let _question = core.ask("approval", None, None, &raw(&format!("\"{}\"", "x".repeat(1024 * 1024)))).unwrap();
    w.write_all(&call_frame(2, "before the end")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    core.close_because("window_key_revoked", &json!({}));
    assert!(core.is_closed(), "the link has ended for the core's program");
    timeout(Duration::from_millis(100), core.closed()).await.expect("and everything that waits for its end goes on");
    let ended = Instant::now();
    let _ = w.write_all(&call_frame(3, "after the end")).await;
    assert!(timeout(Duration::from_secs(1), requests.recv()).await.expect("the requests end at once").is_none(), "nothing more is carried out");
    // The answer of a call that was already running goes nowhere.
    first.reply.ok(&raw("null"));

    // The window still does not read, and goes on writing: the core drops the stream all the same.
    let mut gone = false;
    while !gone && ended.elapsed() < CLOSE_TIME_LIMIT * 3 {
        gone = w.write_all(&call_frame(4, "again")).await.is_err();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(gone, "the stream was closed");
    assert!(ended.elapsed() < CLOSE_TIME_LIMIT * 2, "within the limit: {:?}", ended.elapsed());
    drop(r);
}

/// The channels of a link the core ended: input that waited in a terminal's channel and in a view's is not handed out,
/// and a request taken before the end opens a channel that has ended already.
#[tokio::test]
async fn the_channels_of_a_link_the_core_ended_hand_nothing_out() {
    let (core, mut requests, window, _q) = pair().await;
    let w = window.clone();
    let attach = tokio::spawn(async move { w.attach(&raw(r#"{"terminal":"t1"}"#)).await });
    let Request::Attach(open) = next_request(&mut requests).await else { panic!("an attach") };
    let mut terminal = open.accept(&raw("{}"));
    let (_, on_window) = attach.await.unwrap().unwrap();
    let w = window.clone();
    let view = tokio::spawn(async move { w.view(&raw(r#"{"session":"s"}"#)).await });
    let Request::View(open) = next_request(&mut requests).await else { panic!("a view") };
    let mut view_on_core = open.accept(&raw("{}"));
    let (_, view_on_window) = view.await.unwrap().unwrap();
    let w = window.clone();
    tokio::spawn(async move { w.attach(&raw(r#"{"terminal":"t2"}"#)).await });
    let Request::Attach(late) = next_request(&mut requests).await else { panic!("an attach") };

    on_window.sender.push(b"rm -r x\r").unwrap();
    view_on_window.input(r#"{"type":"key","code":28}"#).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    core.close();
    assert_eq!(timeout(Duration::from_secs(1), terminal.receiver.recv()).await.unwrap(), Some(StreamItem::Closed(CloseReason::Lost)));
    assert_eq!(terminal.receiver.recv().await, None);
    assert_eq!(terminal.sender.push(b"output"), Err(PushError::Closed));
    assert_eq!(timeout(Duration::from_secs(1), view_on_core.events.recv()).await.unwrap(), Some(ViewEvent::Closed(CloseReason::Lost)));
    assert_eq!(view_on_core.events.recv().await, None);
    let mut late = late.accept(&raw("{}"));
    assert_eq!(timeout(Duration::from_secs(1), late.receiver.recv()).await.expect("not left open"), Some(StreamItem::Closed(CloseReason::Lost)));
}

/// A window that reads slowly still hears why its link ended: the last bytes have their time.
#[tokio::test]
async fn a_slow_window_still_hears_why_its_link_ended() {
    let (core, _requests, window, _q) = throttled_pair(256 * 1024).await;
    let _question = core.ask("approval", None, None, &raw(&format!("\"{}\"", "x".repeat(300 * 1024)))).unwrap();
    core.close_because("taken_over", &json!({"window": "w-other"}));
    timeout(CLOSE_TIME_LIMIT * 2, window.closed()).await.expect("the link ends");
    assert_eq!(window.closing().expect("the reason came").reason, "taken_over");
}

/// The window's own end of a link goes on as before: what it sent before it closed is carried out.
#[tokio::test]
async fn what_a_window_sent_before_it_closed_its_link_is_carried_out() {
    let (_core, mut requests, r, mut w) = common::raw_window(Options::default()).await;
    w.write_all(&call_frame(1, "last words")).await.unwrap();
    w.shutdown().await.unwrap();
    drop((r, w));
    let Request::Call(c) = next_request(&mut requests).await else { panic!("a call") };
    assert_eq!(c.command, "last words");
    drop(c);
    assert!(timeout(Duration::from_secs(1), requests.recv()).await.unwrap().is_none());
}

/// What does not fit one frame does not break the link: an answer that is too large fails its command, a huge paint
/// goes on in further frames.
#[tokio::test]
async fn an_answer_and_a_paint_larger_than_a_frame_keep_the_link() {
    let (_core, mut requests, window, _q) = pair().await;
    let w = window.clone();
    let call = tokio::spawn(async move { w.call("audit_page", &raw("{}")).await });
    let Request::Call(c) = next_request(&mut requests).await else { panic!("a call") };
    c.reply.ok(&raw(&format!("\"{}\"", "x".repeat(frame::MAX_PAYLOAD))));
    let e = timeout(Duration::from_secs(10), call).await.unwrap().unwrap().unwrap_err();
    assert!(matches!(e, CallError::Api { ref code, .. } if code == "core_error"), "{e:?}");

    let w = window.clone();
    let attach = tokio::spawn(async move { w.attach(&raw(r#"{"terminal":"t1"}"#)).await });
    let Request::Attach(open) = next_request(&mut requests).await else { panic!("an attach") };
    let terminal = open.accept(&raw("{}"));
    let paint: Vec<u8> = (0..frame::MAX_PAYLOAD + 1000).map(|i| (i % 251) as u8).collect();
    terminal.sender.paint(&paint);
    let (_, mut on_window) = attach.await.unwrap().unwrap();
    let mut got = Vec::new();
    while got.len() < paint.len() {
        match timeout(Duration::from_secs(20), on_window.receiver.recv()).await.unwrap() {
            Some(StreamItem::Data(b)) => got.extend(b),
            other => panic!("{other:?}"),
        }
    }
    assert!(got == paint);
    assert!(!window.is_closed());
}
