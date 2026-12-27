//! The whole core in the test's process: only a listed window key gets a link, commands run by name over it, and a
//! terminal of the core is a byte stream that carries more output than one credit window without losing any. The
//! window session: a link that broke is resumed with its token (and the window hears what it missed), a wrong or used
//! token opens a new session, a second window takes the core over and the first is told, a terminal attached again is
//! painted with its history, and the desktop values of a link are given only while it is the current one.

mod program;

use partnerit_link::{EventItem, Resume, Secret, Transport, WindowKeyPair};
#[cfg(unix)]
use partnerit_link::{StreamItem, WindowEnd};
use partnerit_services::display::LinkPlace;
use partnerit_services::rt;
use program::*;
use serde_json::json;
use std::time::Duration;
use tokio::time::timeout;

/// Waits (at most ten seconds) until `f` holds.
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(tokio::time::Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// An event of the services, as they emit it to the attached window (or count it while none is attached).
fn emit(core: &Core, n: u64) {
    partnerit_services::ui::emit(core.program().services().ui().as_ref(), "test_probe", json!({ "n": n }));
}

/// The number of the next `test_probe` event on `events`.
async fn probe(events: &mut partnerit_link::EventReceiver) -> u64 {
    loop {
        match timeout(Duration::from_secs(10), events.recv()).await.expect("an event in time") {
            Some(EventItem::Event { seq, name, .. }) if name == "test_probe" => return seq,
            Some(EventItem::Event { .. }) => {}
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_window_resumes_its_session_after_its_link_broke_and_hears_what_it_missed() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (first, window, _q) = link(&socket, &key).await.unwrap();
        let mut events = window.subscribe().await.unwrap();
        emit(&core, 1);
        let seen = probe(&mut events).await;

        // The link breaks; the core goes on and counts what nobody got.
        window.close();
        until("the core sees the window detach", || !core.program().window_attached()).await;
        emit(&core, 2);

        let (second, window, _q) = link_resuming(&socket, &key, Transport::Local, None, Some(&resume_of(&first))).await.unwrap();
        assert_eq!(second.window_session, first.window_session, "the session is resumed");
        assert!(second.generation > first.generation, "a new generation: {} after {}", second.generation, first.generation);
        assert_ne!(second.resume_token.expose(), first.resume_token.expose(), "a fresh token");
        let mut events = window.subscribe_since(Some(seen)).await.unwrap();
        let missed = timeout(Duration::from_secs(10), events.recv()).await.unwrap();
        assert!(matches!(missed, Some(EventItem::Missed { seq }) if seq > seen), "the window hears that it missed events: {missed:?}");
        emit(&core, 3);
        assert!(probe(&mut events).await > seen + 1);
        assert_eq!(core.program().link_generation(), Some(second.generation));

        // The end of the first link is recorded beside the second one's welcome: wait for it.
        let core_data = core.data.clone();
        until("the links' records are written", || kinds(&core_data).iter().filter(|k| k.starts_with("core_link_")).count() >= 3).await;
        let opened = records(&core.data, "core_link_opened");
        assert_eq!(opened.len(), 1, "{opened:?} of {:?}", kinds(&core.data));
        assert_eq!(opened[0]["data"]["session"], first.window_session.as_str());
        assert_eq!(opened[0]["data"]["window"]["key"], key.public().to_text());
        assert_eq!(opened[0]["data"]["window"]["transport"], "local");
        let resumed = records(&core.data, "core_link_resumed");
        assert_eq!(resumed.len(), 1, "{resumed:?}");
        assert_eq!(resumed[0]["data"]["generation"], second.generation);
        let closed = records(&core.data, "core_link_closed");
        assert_eq!(closed.len(), 1, "{closed:?}");
        assert_eq!((closed[0]["data"]["generation"].as_u64(), closed[0]["data"]["reason"].as_str()), (Some(first.generation), Some("ended")));
    });
    core.stop();
}

/// A window acts in the moment it reads its welcome: everything that holds for the attached window holds by then. Links
/// follow each other as fast as they go, since what failed here (job-62fl, job-4qw4, job-npr) lasted microseconds.
#[test]
fn a_welcomed_window_is_the_attached_one_at_once() {
    const LINKS: usize = 200;
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let operator = core.program().services().operator();
    // Late counts of each kind; all of them are reported, not only the first.
    let (mut detached, mut old, mut shown_again) = (0, 0, 0);
    rt::block_on(async {
        let mut resume = None;
        let mut previous = None;
        for n in 0..LINKS {
            let change = format!("change {n}");
            let journal = partnerit_core::key_changes::KeyChanges::in_data_dir(&core.data);
            let other = WindowKeyPair::generate().unwrap().public().to_text();
            journal.add(partnerit_link::KeyChange { event: "window_key_revoked".into(), key: other, at: n as u64, window: None, label: Some(change.clone()), transport: None, by: "command".into() }, true).unwrap();
            let (welcomed, window, _q) = link_resuming(&socket, &key, Transport::Local, None, resume.as_ref()).await.unwrap();
            detached += usize::from(operator.window().as_str() != "attached" || !core.program().window_attached());
            old += usize::from(core.program().link_generation() != Some(welcomed.generation));
            assert!(welcomed.key_changes.iter().any(|c| c.label.as_deref() == Some(change.as_str())), "link {n}: the change is listed: {:?}", welcomed.key_changes);
            // A second link at once: it is shown nothing again, and its first request is answered.
            let (again, second, _q2) = link_resuming(&socket, &key, Transport::Local, None, Some(&resume_of(&welcomed))).await.unwrap();
            shown_again += usize::from(!again.key_changes.is_empty());
            assert_eq!(again.window_session, welcomed.window_session, "link {n}: resumed");
            assert!(call(&second, "core_refused_steps", json!(null)).await["steps"].as_array().unwrap().is_empty());
            resume = Some(resume_of(&again));
            // Every other round the link has ended before the next one comes; in the others it is replaced.
            if n % 2 == 0 {
                second.close();
            }
            previous = Some((window, second));
        }
        drop(previous);
    });
    assert_eq!((detached, old, shown_again), (0, 0, 0), "of {LINKS}: welcomed and not attached, welcomed and not the current link, changes shown twice");
    core.stop();
}

#[test]
fn a_wrong_or_used_token_opens_a_new_session() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (first, window, _q) = link(&socket, &key).await.unwrap();
        window.close();
        let wrong = Resume { session: first.window_session.clone(), token: Secret::new("visibly-fake-token") };
        let (second, window, _q) = link_resuming(&socket, &key, Transport::Local, None, Some(&wrong)).await.unwrap();
        assert_ne!(second.window_session, first.window_session, "a wrong token resumes nothing");
        window.close();

        // The second session's token resumes once; presented again it opens a new session.
        let (third, window, _q) = link_resuming(&socket, &key, Transport::Local, None, Some(&resume_of(&second))).await.unwrap();
        assert_eq!(third.window_session, second.window_session);
        window.close();
        let (fourth, _window, _q) = link_resuming(&socket, &key, Transport::Local, None, Some(&resume_of(&second))).await.unwrap();
        assert_ne!(fourth.window_session, second.window_session, "a used token resumes nothing");

        // Another window key cannot resume a session it did not open, even with its token.
        let other = WindowKeyPair::generate().unwrap();
        let both = format!("{} first\n{} other\n", key.public().to_text(), other.public().to_text());
        std::fs::write(core.data.join(partnerit_core::authorized::FILE), both).unwrap();
        let (fifth, _other_window, _q) = link_resuming(&socket, &other, Transport::Local, None, Some(&resume_of(&fourth))).await.unwrap();
        assert_ne!(fifth.window_session, fourth.window_session, "a session belongs to its window key");
    });
    core.stop();
}

#[test]
fn a_second_window_takes_the_core_over_and_the_first_is_told() {
    let core = Core::start(Default::default());
    let first_key = WindowKeyPair::generate().unwrap();
    let second_key = WindowKeyPair::generate().unwrap();
    let both = format!("{} first\n{} second\n", first_key.public().to_text(), second_key.public().to_text());
    std::fs::write(core.data.join(partnerit_core::authorized::FILE), both).unwrap();
    let socket = core.socket();
    rt::block_on(async {
        let (first, first_window, _q1) = link(&socket, &first_key).await.unwrap();
        let (second, second_window, _q2) = link_over(&socket, &second_key, Transport::Ssh).await.unwrap();
        timeout(Duration::from_secs(10), first_window.closed()).await.expect("the first window's link ends");
        let closing = first_window.closing().expect("the first window is told why");
        assert_eq!(closing.reason, "taken_over");
        assert_eq!(closing.data, json!({ "window": "window-test", "transport": "ssh" }));
        assert!(!second_window.is_closed());
        assert_eq!(core.program().link_generation(), Some(second.generation));
        let status = call(&second_window, "tools_status", json!(null)).await;
        assert_eq!(status["state"], "ready", "the second window works the core");

        let core_data = core.data.clone();
        until("the takeover is recorded", || !records(&core_data, "core_link_taken_over").is_empty()).await;
        let taken = records(&core.data, "core_link_taken_over");
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert_eq!(taken[0]["data"]["window"]["key"], second_key.public().to_text());
        assert_eq!(taken[0]["data"]["window"]["transport"], "ssh");
        assert_eq!(taken[0]["data"]["previous"]["window"]["key"], first_key.public().to_text());
        assert_eq!(taken[0]["data"]["previous"]["session"], first.window_session.as_str());
        until("the first link's end is recorded", || records(&core_data, "core_link_closed").iter().any(|r| r["data"]["reason"] == "taken_over")).await;

        // The first window comes back with its token: the session is gone, it opens a new one and takes the core back.
        let (third, _third_window, _q3) = link_resuming(&socket, &first_key, Transport::Local, None, Some(&resume_of(&first))).await.unwrap();
        assert_ne!(third.window_session, first.window_session);
        timeout(Duration::from_secs(10), second_window.closed()).await.expect("the second window's link ends");
        assert_eq!(second_window.closing().map(|c| c.reason).as_deref(), Some("taken_over"));
    });
    core.stop();
}

/// A window that reads nothing and goes on sending gets nothing carried out once `end` ended its link: a terminal it asks for
/// afterwards is not started, and the core drops the connection.
#[cfg(unix)]
fn nothing_is_carried_out_after(reason: &str, end: impl AsyncFnOnce(&Core, &WindowKeyPair)) {
    use partnerit_link::{frame, Meant};
    use tokio::io::AsyncWriteExt;
    let core = Core::start(Default::default());
    let (key, other) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
    std::fs::write(core.data.join(partnerit_core::authorized::FILE), format!("{} first\n{} second\n", key.public().to_text(), other.public().to_text())).unwrap();
    let request = |id: u32, command: &str, args: serde_json::Value| {
        frame::encode(0, frame::DATA, json!({"jsonrpc": "2.0", "id": id, "method": "ui.call", "params": {"command": command, "args": args}}).to_string().as_bytes())
    };
    let touch = |id: u32, file: &std::path::Path| request(id, "terminal_open", json!({"request": {"argv": ["touch", file], "cols": 80, "rows": 24}}));
    rt::block_on(async {
        let (mut r, mut w) = open_raw(&core.socket()).await;
        partnerit_link::state_transport(&mut w, Transport::Local).await.unwrap();
        let hello = partnerit_link::WindowHello { id: "window-raw", key: &key, resume: None, desktop: None };
        partnerit_link::window_handshake(&mut r, &mut w, &hello, Meant::Over(Transport::Local), &[], Duration::from_secs(10)).await.unwrap();
        let (before, after) = (core.data.join("before"), core.data.join("after"));
        w.write_all(&touch(1, &before)).await.unwrap();
        until("a request of an open link is carried out", || before.exists()).await;
        // Far more than the connection holds waits for a window that does not read.
        for i in 0..200 {
            emit(&core, i);
            partnerit_services::ui::emit(core.program().services().ui().as_ref(), "test_probe", json!({ "text": "x".repeat(16 * 1024) }));
            w.write_all(&request(100 + i as u32, "audit_page", json!({"limit": 200}))).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        end(&core, &other).await;
        until("the end of the link is recorded", || records(&core.data, "core_link_closed").iter().any(|r| r["data"]["reason"] == reason)).await;
        let ended = std::time::Instant::now();
        let mut gone = false;
        while !gone && ended.elapsed() < partnerit_link::CLOSE_TIME_LIMIT * 3 {
            gone = w.write_all(&touch(2, &after)).await.is_err();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "the core drops the connection");
        assert!(!after.exists(), "nothing is carried out any more");
        drop(r);
    });
    core.stop();
}

#[cfg(unix)]
#[test]
fn a_revoked_window_that_reads_nothing_gets_nothing_carried_out() {
    nothing_is_carried_out_after("window_key_revoked", async |core, other| {
        let left = format!("{} second\n", other.public().to_text());
        let key = partnerit_core::admin::list(&core.data).into_iter().find(|e| !left.contains(&e.key.to_text())).unwrap().key;
        partnerit_core::admin::revoke(&core.data, &key.to_text()).unwrap().expect("listed");
    });
}

#[cfg(unix)]
#[test]
fn a_replaced_window_that_reads_nothing_gets_nothing_carried_out() {
    nothing_is_carried_out_after("taken_over", async |core, other| {
        let (_, window, _q) = link(&core.socket(), other).await.unwrap();
        // The new window stays attached while the old one goes on trying.
        std::mem::forget((window, _q));
    });
}

/// Attaches terminal `id` with `history` rows of history; the first DATA frame (the paint) as text, and the stream.
#[cfg(unix)]
async fn paint_of(window: &WindowEnd, id: &str, history: u32) -> (String, partnerit_link::ByteStream) {
    let params = serde_json::value::to_raw_value(&json!({ "terminal": id, "history": history })).unwrap();
    let (_, mut stream) = window.attach(&params).await.unwrap();
    let first = timeout(Duration::from_secs(10), stream.receiver.recv()).await.unwrap().unwrap();
    let StreamItem::Data(paint) = first else { panic!("the paint comes first: {first:?}") };
    (String::from_utf8_lossy(&paint).into_owned(), stream)
}

// The terminal runs a `sh` script; tests/windows.rs covers the terminals on Windows.
#[cfg(unix)]
#[test]
fn a_terminal_attached_again_after_a_resume_is_painted_with_its_history() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (first, window, _q) = link(&socket, &key).await.unwrap();
        // The first line scrolls off a screen of 24 rows long before the program waits.
        let script = "echo HISTORY-FIRST; seq 1 200; echo OUTPUT-DONE; read x";
        let opened = call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 80, "rows": 24}})).await;
        let id = opened["id"].as_str().unwrap().to_string();
        let (mut text, mut stream) = paint_of(&window, &id, 0).await;
        timeout(Duration::from_secs(10), async {
            while !text.contains("OUTPUT-DONE") {
                if let Some(StreamItem::Data(b)) = stream.receiver.recv().await {
                    text.push_str(&String::from_utf8_lossy(&b));
                }
            }
        })
        .await
        .expect("the program printed everything");
        window.close();

        let (_, window, _q) = link_resuming(&socket, &key, Transport::Local, None, Some(&resume_of(&first))).await.unwrap();
        let (screen_only, _s1) = paint_of(&window, &id, 0).await;
        assert!(screen_only.contains("OUTPUT-DONE") && !screen_only.contains("HISTORY-FIRST"), "without history the paint is the screen: {screen_only:?}");
        let (with_history, mut s2) = paint_of(&window, &id, 10_000).await;
        assert!(with_history.contains("HISTORY-FIRST") && with_history.contains("OUTPUT-DONE"), "the paint carries the history: {with_history:?}");
        // The attach that paints history only watches the terminal; typing on its stream still reaches the program.
        s2.sender.write(b"bye\n").await.unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                match s2.receiver.recv().await {
                    Some(StreamItem::Closed(_)) | None => return,
                    Some(_) => {}
                }
            }
        })
        .await
        .expect("the program read the line and ended");
    });
    core.stop();
}

#[test]
fn the_desktop_values_of_a_link_are_given_only_while_it_is_the_current_one() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let place = || core.program().services().link().place();
    let desktop = |d: &str| LinkPlace::Local { desktop: vec![("DISPLAY".to_string(), d.to_string())] };
    rt::block_on(async {
        let d77 = serde_json::value::to_raw_value(&json!({"DISPLAY": ":77"})).unwrap();
        let (_, old, _q1) = link_as(&socket, &key, Transport::Local, Some(&d77)).await.unwrap();
        assert_eq!(place(), desktop(":77"), "the values are given before the welcome goes out");

        // A newer link replaces the values; the end of the older link, which comes after, takes nothing back.
        let d88 = serde_json::value::to_raw_value(&json!({"DISPLAY": ":88"})).unwrap();
        let (_, current, _q2) = link_as(&socket, &key, Transport::Local, Some(&d88)).await.unwrap();
        timeout(Duration::from_secs(10), old.closed()).await.unwrap();
        let core_data = core.data.clone();
        until("the older link's end is recorded", || records(&core_data, "core_link_closed").len() == 1).await;
        assert_eq!(place(), desktop(":88"), "the values of the current link stay");

        // The current link ends: its values are no longer given.
        current.close();
        until("the values of an ended link are taken back", || place() == LinkPlace::Local { desktop: Vec::new() }).await;
        assert_eq!(core.program().link_generation(), None);
    });
    core.stop();
}

/// Reads `stream` until its text holds `needle`; the text so far.
#[cfg(unix)]
async fn read_until(stream: &mut partnerit_link::ByteStream, mut text: String, needle: &str) -> String {
    timeout(Duration::from_secs(10), async {
        while !text.contains(needle) {
            match stream.receiver.recv().await {
                Some(StreamItem::Data(b)) => text.push_str(&String::from_utf8_lossy(&b)),
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{needle} did not come: {text:?}"));
    text
}

// The terminals run `sh` scripts; tests/windows.rs covers the terminals on Windows.
#[cfg(unix)]
#[test]
fn the_x11_display_of_an_ssh_link_goes_to_the_persons_terminals_of_the_current_link_only() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let place = || core.program().services().link().place();
    let forwarded = vec![("DISPLAY".to_string(), "localhost:10.0".to_string()), ("XAUTHORITY".to_string(), "/home/op/.Xauthority".to_string())];
    let script = "echo D=[$DISPLAY] A=[$XAUTHORITY] END; read x";
    rt::block_on(async {
        let open = |window: WindowEnd| async move {
            let opened = call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 80, "rows": 24}})).await;
            let id = opened["id"].as_str().unwrap().to_string();
            let (text, mut stream) = paint_of(&window, &id, 0).await;
            (read_until(&mut stream, text, "END").await, opened)
        };

        // A link that forwards X11: the welcome says a display arrived, and the person's terminal of this link has it.
        let (welcomed, first, _q1) = link_ssh_x11(&socket, &key, &forwarded).await.unwrap();
        assert!(welcomed.x11, "the welcome says the core holds the link's display");
        assert_eq!(place(), LinkPlace::Remote { x11: forwarded.clone() }, "the link's display is given");
        let (text, opened) = open(first.clone()).await;
        assert!(text.contains("D=[localhost:10.0] A=[/home/op/.Xauthority] END"), "the terminal of the current link has the display: {text:?}");
        assert!(opened.get("display_unavailable").is_none_or(|v| v.is_null()), "{opened}");

        // A newer link that forwards nothing replaces the values: its terminal has none of the older link's display.
        let (welcomed, second, _q2) = link_ssh_x11(&socket, &key, &[]).await.unwrap();
        assert!(!welcomed.x11, "forwarding asked for and no display arrived");
        assert_eq!(place(), LinkPlace::Remote { x11: Vec::new() }, "the newer link's place replaces the display");
        let (text, _) = open(second.clone()).await;
        assert!(!text.contains("localhost:10.0") && !text.contains(".Xauthority"), "a terminal of the link without a display: {text:?}");

        // A link that forwards, then ends: the display is withdrawn, the place stays a remote one.
        let (_, third, _q3) = link_ssh_x11(&socket, &key, &forwarded).await.unwrap();
        assert_eq!(place(), LinkPlace::Remote { x11: forwarded.clone() }, "the third link's display is given");
        third.close();
        until("the display of an ended link is withdrawn", || place() == LinkPlace::Remote { x11: Vec::new() } && core.program().link_generation().is_none()).await;
    });
    core.stop();
}

#[test]
fn only_a_listed_window_key_gets_a_link() {
    let core = Core::start(Default::default());
    let listed = WindowKeyPair::generate().unwrap();
    let other = WindowKeyPair::generate().unwrap();
    core.list(&listed.public());
    let socket = core.socket();
    rt::block_on(async {
        // The refusal comes in place of the welcome: no command, event or question reaches that window.
        let e = link(&socket, &other).await.err().expect("an unlisted key is refused");
        assert!(matches!(e, partnerit_link::HandshakeError::Refused { .. }), "{e:?}");
        assert!(!core.program().window_attached());

        let (welcomed, window, _questions) = link(&socket, &listed).await.expect("a listed key is welcomed");
        let id = core.program().core();
        assert_eq!((welcomed.core.instance.as_str(), welcomed.core.host.as_str(), welcomed.core.account.as_str()), (id.instance.as_str(), id.host.as_str(), id.account.as_str()));
        assert!(core.program().window_attached(), "the welcomed window is the attached one");
        let status = call(&window, "tools_status", json!(null)).await;
        assert_eq!(status["state"], "ready", "{status}");
        let e = window.call("no_such_command", &raw("{}")).await.err().unwrap();
        assert!(matches!(&e, partnerit_link::CallError::Api { code, .. } if code == "unknown_command"), "{e:?}");

        // The key leaves the file: the next link is refused.
        std::fs::write(core.data.join(partnerit_core::authorized::FILE), "").unwrap();
        assert!(link(&socket, &listed).await.is_err());
    });
    core.stop();
}

// The terminal runs a `sh` script; tests/windows.rs covers the terminals on Windows.
#[cfg(unix)]
#[test]
fn a_terminal_is_a_byte_stream_with_its_paint_first() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    const COUNT: usize = 1_500_000;
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        // The program waits for a line of input, so every byte it prints comes after the attach.
        let script = format!("read go; head -c {COUNT} /dev/zero | tr '\\0' x; exit 3");
        let opened = call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 100, "rows": 30}})).await;
        let id = opened["id"].as_str().unwrap().to_string();
        let (result, stream) = window.attach(&serde_json::value::to_raw_value(&json!({"terminal": id})).unwrap()).await.unwrap();
        assert_eq!(result.get(), json!({"terminal": id}).to_string());
        let (sender, mut receiver) = (stream.sender, stream.receiver);
        let first = tokio::time::timeout(Duration::from_secs(10), receiver.recv()).await.unwrap().unwrap();
        assert!(matches!(first, StreamItem::Data(_)), "the paint comes first: {first:?}");
        sender.write(b"go\n").await.unwrap();
        let mut xs = 0usize;
        let closed = tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                match receiver.recv().await {
                    Some(StreamItem::Data(b)) => xs += b.iter().filter(|c| **c == b'x').count(),
                    Some(StreamItem::Closed(r)) => return r,
                    Some(_) => {}
                    None => panic!("the stream ended without CLOSE"),
                }
            }
        })
        .await
        .expect("the program's output and its end arrive");
        assert_eq!(xs, COUNT, "every byte of output arrived, once");
        let partnerit_link::CloseReason::Closed(Some(reason)) = closed else { panic!("{closed:?}") };
        assert_eq!(reason["exit_code"], 3, "{reason}");
    });
    core.stop();
}

#[test]
fn a_stopping_core_tells_its_window_and_ends_the_link_at_once() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let window = rt::block_on(async { link(&socket, &key).await.unwrap().1 });
    let stopped = std::time::Instant::now();
    core.stop();
    rt::block_on(async {
        timeout(Duration::from_secs(5), window.closed()).await.expect("the link ends with the core, not 30 seconds later");
        let closing = window.closing().expect("the window is told why");
        assert_eq!((closing.reason.as_str(), closing.data), ("core_stopping", json!({})), "nothing but a stop");
    });
    assert!(stopped.elapsed() < Duration::from_secs(20), "{:?}", stopped.elapsed());
}

#[test]
fn end_all_and_stop_ends_the_work_stops_the_core_and_tells_the_window() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let window = rt::block_on(async {
        let (_, window, _q) = link(&socket, &key).await.unwrap();
        // A long-running program of the platform's own shell: Windows has no `sh`.
        let argv = if cfg!(windows) { json!(["cmd.exe", "/d", "/c", "ping -n 61 127.0.0.1 > nul"]) } else { json!(["sh", "-c", "sleep 60"]) };
        let opened = call(&window, "terminal_open", json!({"request": {"argv": argv, "cols": 80, "rows": 24}})).await;
        assert!(opened["id"].is_string());
        let answer = call(&window, "core_end_all_and_stop", json!(null)).await;
        assert_eq!(answer["stopping"], true, "{answer}");
        assert!(answer["ended"].is_object(), "{answer}");
        timeout(Duration::from_secs(10), core.program().stop_requested()).await.expect("the core is asked to stop");
        let core_data = core.data.clone();
        until("end all is recorded", || !records(&core_data, "core_ended_all").is_empty()).await;
        window
    });
    core.stop();
    rt::block_on(async {
        timeout(Duration::from_secs(5), window.closed()).await.expect("the link ends");
        assert_eq!(window.closing().expect("the window is told why").reason, "core_stopping");
    });
}

#[test]
fn the_windows_switch_for_the_local_browser_mode_replaces_the_cores_setting_and_a_change_is_audited() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &key).await.unwrap();
        assert!(!core.program().services().web_local(), "off until a window says otherwise");
        let services = core.program().services().clone();
        until("the services run", || services.running().is_some()).await;
        let on = call(&window, "core_web_local_set", json!({"core": "ssh:op@db1", "web_local": true})).await;
        assert_eq!(on, json!({"web_local": true, "changed": true}));
        assert!(services.web_local() && services.running().unwrap().web.mgr.web_local(), "the running manager follows");
        // The same choice on the next link is no change and no record.
        let same = call(&window, "core_web_local_set", json!({"core": "ssh:op@db1", "web_local": true})).await;
        assert_eq!(same["changed"], false);
        let off = call(&window, "core_web_local_set", json!({"core": "ssh:op@db1", "web_local": false})).await;
        assert_eq!(off["changed"], true);
        assert!(!services.web_local() && !services.running().unwrap().web.mgr.web_local());
        let core_data = core.data.clone();
        until("both changes are recorded", || records(&core_data, "web_local_set").len() == 2).await;
        let written = records(&core.data, "web_local_set");
        assert_eq!((written[0]["data"]["core"].as_str(), written[0]["data"]["web_local"].as_bool()), (Some("ssh:op@db1"), Some(true)), "{}", written[0]);
        assert_eq!(written[1]["data"]["web_local"], false);
        // Not a flag and unknown fields are refused, and the switch stays.
        for bad in [json!({"core": "c", "web_local": "yes"}), json!({"core": "c", "web_local": true, "x": 1}), json!({"web_local": true})] {
            let e = window.call("core_web_local_set", &raw(&bad.to_string())).await.unwrap_err();
            assert!(matches!(&e, partnerit_link::CallError::Api { code, .. } if code == "invalid_arguments"), "{e:?}");
        }
        assert!(!services.web_local());
    });
    core.stop();
}

#[test]
fn server_stop_of_the_terminals_stops_the_program_and_tells_the_window() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let window = rt::block_on(async {
        let (_, window, _q) = link(&socket, &key).await.unwrap();
        // A client of the terminals asks the core to stop, the way a terminal client's `server.stop` does.
        let pty = core.program().manager().pty().clone();
        let transport = partnerit_client::InProcessTransport::new(move |d| {
            tokio::spawn(pty.clone().serve_connection(d.read, d.write));
        });
        let client = partnerit_client::Client::connect(std::sync::Arc::new(transport), String::from("test-server-stop"), partnerit_client::ClientOptions::default()).await.unwrap();
        client.server_stop().await.unwrap();
        timeout(Duration::from_secs(10), core.program().stop_requested()).await.expect("the program is asked to stop");
        window
    });
    core.stop();
    rt::block_on(async {
        timeout(Duration::from_secs(5), window.closed()).await.expect("the link ends");
        assert_eq!(window.closing().expect("the window is told why").reason, "core_stopping");
    });
}
