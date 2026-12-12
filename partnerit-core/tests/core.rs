//! The methods of the core, driven through the application's client library.
// Unix only: process groups and /proc. Windows has tests/windows.rs.
#![cfg(unix)]

mod common;

use common::client::{AttachOptions, Error, Event, EventFilter, HistoryPolicy, Output, RunSpec};
use common::*;
use std::collections::BTreeMap;
use std::time::Duration;

const T: Duration = Duration::from_secs(10);

fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn hello_and_status() {
    let core = Core::start();
    let c = core.connect().await;
    let h = c.hello();
    assert_eq!(h.core.name, "partnerit-core");
    assert!(h.framed);
    assert_eq!(h.generation, 1);
    for m in ["terminal.run", "terminal.attach", "terminal.read", "events.subscribe", "server.stop"] {
        assert!(h.methods.iter().any(|x| x == m), "hello lists {m}");
    }
    let s = c.server_status().await.unwrap();
    assert_eq!(s.pid, core.pid());
    assert_eq!(s.core.id, h.core.id);
    assert_eq!((s.live, s.finished), (0, 0));
    let t = c.run(RunSpec::argv(["sleep", "100"])).await.unwrap();
    let s = c.server_status().await.unwrap();
    assert_eq!((s.live, s.finished), (1, 0));
    c.kill(&t.address).await.unwrap();
    let s = c.server_status().await.unwrap();
    assert_eq!((s.live, s.finished), (0, 1));
    core.finish(&[t.pid.unwrap()]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn run_list_get_label_kill_rm() {
    let core = Core::start();
    let c = core.connect().await;
    let mut spec = RunSpec::argv(["sleep", "100"]);
    spec.labels = labels(&[("role", "test")]);
    spec.name = Some("sleeper".into());
    spec.size = Some((90, 30));
    spec.cwd = Some("/tmp".into());
    let t = c.run(spec).await.unwrap();
    assert_eq!(t.address, "t1");
    assert!(t.is_live());
    assert_eq!((t.cols, t.rows), (90, 30));
    assert_eq!(t.cwd, "/tmp");
    assert_eq!(t.argv, ["sleep", "100"]);
    assert_eq!(t.name.as_deref(), Some("sleeper"));
    assert_eq!(t.labels.get("role").map(String::as_str), Some("test"));
    assert_eq!(t.labels.get("owner"), Some(&core.owner));
    assert!(t.created_ms > 0);
    let pid = t.pid.expect("a pid");
    assert!(alive(pid));

    // Default size, and a terminal of another label.
    let u = c.run(RunSpec::argv(["sleep", "100"])).await.unwrap();
    assert_eq!((u.cols, u.rows), (200, 120));
    assert_eq!(u.address, "t2");

    // get: by address and by name, with the foreground process.
    let g = c.get("sleeper").await.unwrap();
    assert_eq!(g.address, "t1");
    let fg = g.foreground.expect("foreground");
    assert_eq!((fg.pid, fg.name.as_str()), (pid, "sleep"));
    assert_eq!(fg.argv, ["sleep", "100"]);
    assert_eq!(fg.cwd, "/tmp");

    // list: live ones, by label.
    let l = c.list(false, &labels(&[("role", "test")])).await.unwrap();
    assert_eq!(l.iter().map(|t| t.address.as_str()).collect::<Vec<_>>(), ["t1"]);
    assert_eq!(c.list_owned(false).await.unwrap().len(), 2);

    // label: set and remove.
    let r = c.label("t1", &labels(&[("x", "1"), ("role", "")])).await.unwrap();
    assert_eq!(r.labels.get("x").map(String::as_str), Some("1"));
    assert!(!r.labels.contains_key("role"));
    assert!(c.list(false, &labels(&[("role", "test")])).await.unwrap().is_empty());

    // A live name is taken; rm of a live terminal is refused.
    let mut dup = RunSpec::argv(["true"]);
    dup.name = Some("sleeper".into());
    assert_eq!(rpc_kind(&c.run(dup).await.unwrap_err()).as_deref(), Some("name_taken"));
    assert_eq!(rpc_kind(&c.rm("t1").await.unwrap_err()).as_deref(), Some("live"));

    // kill: hangup first, so `signal` 1 and reason `killed`.
    let k = c.kill("t1").await.unwrap();
    assert_eq!(k.state, "finished");
    assert_eq!(k.reason.as_deref(), Some("killed"));
    assert_eq!(k.signal, Some(1));
    assert_eq!(k.exit_code, None);
    assert!(k.finished_ms.is_some());
    assert!(k.foreground.is_none());
    assert!(!alive(pid));
    // kill of a finished terminal returns its record.
    assert_eq!(c.kill("t1").await.unwrap().reason.as_deref(), Some("killed"));
    // The name is free again once its terminal finished.
    let mut again = RunSpec::argv(["sleep", "100"]);
    again.name = Some("sleeper".into());
    let t3 = c.run(again).await.unwrap();
    assert_eq!(c.get("sleeper").await.unwrap().address, t3.address, "a name finds the live terminal first");

    // list all includes the finished one; rm removes it.
    assert_eq!(c.list_owned(true).await.unwrap().len(), 3);
    assert_eq!(c.list_owned(false).await.unwrap().len(), 2);
    c.rm("t1").await.unwrap();
    assert_eq!(rpc_kind(&c.get("t1").await.unwrap_err()).as_deref(), Some("not_found"));
    assert_eq!(c.list_owned(true).await.unwrap().len(), 2);
    core.finish(&[pid, u.pid.unwrap(), t3.pid.unwrap()]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_have_kinds() {
    let core = Core::start();
    let c = core.connect().await;
    let e = c.run(RunSpec::argv(["/nonexistent/program"])).await.unwrap_err();
    assert_eq!(rpc_kind(&e).as_deref(), Some("spawn_failed"), "{e}");
    let mut bad_cwd = RunSpec::argv(["true"]);
    bad_cwd.cwd = Some("/nonexistent/dir".into());
    assert_eq!(rpc_kind(&c.run(bad_cwd).await.unwrap_err()).as_deref(), Some("spawn_failed"));
    for name in ["Bad", "t7", "-x", "a b", &"a".repeat(33)] {
        let mut s = RunSpec::argv(["true"]);
        s.name = Some(name.to_string());
        assert_eq!(rpc_kind(&c.run(s).await.unwrap_err()).as_deref(), Some("invalid_params"), "name {name:?}");
    }
    assert_eq!(rpc_kind(&c.get("t99").await.unwrap_err()).as_deref(), Some("not_found"));
    assert_eq!(rpc_kind(&c.get("nobody").await.unwrap_err()).as_deref(), Some("not_found"));
    let t = c.run(RunSpec::argv(["true"])).await.unwrap();
    finished(&c, &t.address).await;
    let e = c.attach(&t.address, AttachOptions::new(80, 24)).await.err().expect("attach to a finished terminal fails");
    assert_eq!(rpc_kind(&e).as_deref(), Some("finished"), "{e}");
    match e {
        Error::Rpc(r) => assert!(r.hint().is_some(), "errors carry a hint"),
        other => panic!("{other}"),
    }
    core.finish(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_code_signal_and_close_reasons() {
    let core = Core::start();
    let c = core.connect().await;

    // An exit code, seen by an attach as its close reason and in the record.
    let t = c.run(RunSpec::argv(["sh", "-c", "read x; exit 7"])).await.unwrap();
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(80, 24)).await.unwrap();
    att.send_input(b"go\n").unwrap();
    let mut closed = None;
    while let Ok(Some(o)) = tokio::time::timeout(T, sub.recv()).await {
        if let Output::Closed(r) = o {
            closed = Some(r);
            break;
        }
    }
    let r = closed.expect("a close");
    assert_eq!((r.reason.as_str(), r.exit_code, r.signal), ("exited", Some(7), None));
    assert!(r.raw.get("finished_ms").is_some_and(|v| v.is_u64()));
    let rec = finished(&c, &t.address).await;
    assert_eq!((rec.reason.as_deref(), rec.exit_code, rec.signal), (Some("exited"), Some(7), None));

    // A program killed by a signal it did not get from the core: reason `exited`, the signal.
    let t = c.run(RunSpec::argv(["sh", "-c", "kill -TERM $$"])).await.unwrap();
    let rec = finished(&c, &t.address).await;
    assert_eq!((rec.reason.as_deref(), rec.exit_code, rec.signal), (Some("exited"), None, Some(15)));

    // A program that ignores the hangup is terminated: `killed`, signal 15.
    let t = c.run(RunSpec::argv(["sh", "-c", "trap '' HUP; echo READY; while :; do sleep 0.05; done"])).await.unwrap();
    screen_until(&c, &t.address, "READY", T).await;
    let k = c.kill(&t.address).await.unwrap();
    assert_eq!((k.reason.as_deref(), k.signal), (Some("killed"), Some(15)));

    // A program that handles the hangup and exits 0: `killed`, exit code 0.
    let t = c.run(RunSpec::argv(["sh", "-c", "trap 'exit 0' HUP; echo READY; while :; do sleep 0.05; done"])).await.unwrap();
    screen_until(&c, &t.address, "READY", T).await;
    let k = c.kill(&t.address).await.unwrap();
    assert_eq!((k.reason.as_deref(), k.exit_code, k.signal), (Some("killed"), Some(0), None));
    core.finish(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_with_each_history_policy() {
    let core = Core::start();
    let c = core.connect().await;
    let mut spec = RunSpec::argv(["sh", "-c", "seq 1 100; echo END; exec cat"]);
    spec.size = Some((40, 10));
    let t = c.run(spec).await.unwrap();
    let screen = screen_until(&c, &t.address, "END", T).await;
    assert!(screen.contains("100\nEND"), "{screen}");
    assert!(!screen.contains("\n90\n"), "only the screen: {screen}");

    // lines = 0 needs no policy.
    let r = c.read(&t.address, 0, HistoryPolicy::Refuse).await.unwrap();
    assert_eq!((r.how.as_str(), r.complete), ("screen", true));
    assert_eq!(r.text, r.text.trim_end(), "text is trimmed");
    // History is refused by the client unless the caller allows it.
    assert!(matches!(c.read(&t.address, 20, HistoryPolicy::Refuse).await, Err(Error::HistoryReadRefused)));
    // Allowed on the main screen: the history above the screen, then the screen.
    let r = c.read(&t.address, 20, HistoryPolicy::Allow).await.unwrap();
    assert_eq!((r.how.as_str(), r.complete), ("history", true));
    let lines: Vec<&str> = r.text.lines().collect();
    assert_eq!(lines.first(), Some(&"73"), "{}", r.text);
    assert!(r.text.ends_with("99\n100\nEND"), "{}", r.text);
    // More than there is: what there is, not complete.
    let r = c.read(&t.address, 5000, HistoryPolicy::Allow).await.unwrap();
    assert_eq!((r.how.as_str(), r.complete), ("history", false));
    assert!(r.text.starts_with("1\n2\n3\n"), "{}", &r.text[..20]);

    // On the alternate screen a history read gives the screen and says it is not complete.
    let t2 = c.run(RunSpec::argv(["sh", "-c", "seq 1 300; printf '\\033[?1049hFULL'; exec cat"])).await.unwrap();
    screen_until(&c, &t2.address, "FULL", T).await;
    let r = c.read(&t2.address, 50, HistoryPolicy::Allow).await.unwrap();
    assert_eq!((r.how.as_str(), r.complete, r.text.as_str()), ("screen", false, "FULL"));

    // A finished terminal can be read (the application reads an early failure this way).
    let t3 = c.run(RunSpec::argv(["sh", "-c", "echo 'ssh: connect to host failed'; exit 255"])).await.unwrap();
    let rec = finished(&c, &t3.address).await;
    assert_eq!(rec.exit_code, Some(255));
    let r = c.read(&t3.address, 200, HistoryPolicy::Allow).await.unwrap();
    assert_eq!(r.text, "ssh: connect to host failed");
    core.finish(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn programs_get_a_plain_environment() {
    let core = Core::start();
    let c = core.connect().await;
    // The core adds no variables of its own: the program sees the core's environment, the run's `env` and TERM.
    let mut spec = RunSpec::argv(["sh", "-c", "env | cut -d= -f1 | sort | tr '\\n' ' '; echo; echo \"[$TERM][$EXTRA][$PWD]\"; exec cat"]);
    spec.env = labels(&[("EXTRA", "given")]);
    spec.cwd = Some("/tmp".into());
    let t = c.run(spec).await.unwrap();
    let s = screen_until(&c, &t.address, "]", T).await;
    let (names, values) = s.split_once('\n').unwrap();
    // What the shell itself sets is left out.
    let names: Vec<&str> = names.split_whitespace().filter(|n| !["PWD", "OLDPWD", "SHLVL", "_"].contains(n)).collect();
    assert_eq!(names, ["EXTRA", "HOME", "LANG", "PATH", "SHELL", "TERM"]);
    assert_eq!(values, "[xterm-256color][given][/tmp]");
    // A size of 0 or one too large is clamped.
    let mut spec = RunSpec::argv(["sh", "-c", "stty size; exec cat"]);
    spec.size = Some((0, 5000));
    let t = c.run(spec).await.unwrap();
    assert_eq!((t.cols, t.rows), (1, 1000));
    core.finish(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_are_answered_without_a_viewer() {
    let core = Core::start();
    let c = core.connect().await;
    // The program asks for the device attributes and the cursor position; nobody is attached.
    let script = "stty -echo -icanon; printf '\\033[c'; a=$(dd bs=1 count=9 2>/dev/null | od -An -c | tr -d ' \\n'); \
                  printf '\\033[3;5H\\033[6n'; b=$(dd bs=1 count=6 2>/dev/null | od -An -c | tr -d ' \\n'); \
                  printf '\\033[H\\033[2JDA[%s]CPR[%s]\\n' \"$a\" \"$b\"; exec cat";
    let t = c.run(RunSpec::argv(["sh", "-c", script])).await.unwrap();
    let s = screen_until(&c, &t.address, "CPR[", T).await;
    assert!(s.starts_with("DA[033[?62;22c]CPR[033[3;5R]"), "{s}");
    core.finish(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_follow_the_terminals() {
    let core = Core::start();
    let c = core.connect().await;
    let early = c.run(RunSpec::argv(["sleep", "100"])).await.unwrap();
    let mut ev = c.events(EventFilter { labels: labels(&[("owner", &core.owner)]), terminal: None }).await.unwrap();
    let Some(Event::Snapshot { seq: snap, terminals }) = tokio::time::timeout(T, ev.recv()).await.unwrap() else { panic!("a snapshot first") };
    assert_eq!(terminals.iter().map(|t| t.address.as_str()).collect::<Vec<_>>(), [early.address.as_str()]);

    let t = c.run(RunSpec::argv(["sh", "-c", "read x; exit 3"])).await.unwrap();
    c.label(&t.address, &labels(&[("x", "1")])).await.unwrap();
    let (att, _sub) = c.attach(&t.address, AttachOptions::new(70, 20)).await.unwrap();
    att.send_input(b"\n").unwrap();
    finished(&c, &t.address).await;
    c.rm(&t.address).await.unwrap();

    let mut got = Vec::new();
    let mut last = snap;
    while got.last().map(|(k, _): &(String, _)| k.as_str()) != Some("removed") {
        match tokio::time::timeout(T, ev.recv()).await.expect("an event") {
            Some(Event::Change { seq, terminal, kind, data }) => {
                assert!(seq > last, "sequence numbers grow");
                last = seq;
                assert_eq!(terminal, t.address);
                got.push((kind, data));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let kinds: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(kinds, ["created", "labels", "size", "finished", "removed"]);
    assert_eq!(got[0].1["address"], t.address.as_str());
    assert_eq!(got[1].1["labels"]["x"], "1");
    assert_eq!(got[2].1, serde_json::json!({"cols": 70, "rows": 20}));
    assert_eq!(got[3].1["exit_code"], 3);
    assert_eq!(got[3].1["reason"], "exited");
    drop(att);
    core.finish(&[early.pid.unwrap()]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn server_stop_ends_programs_and_asks_the_core_to_exit() {
    let core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["sh", "-c", "trap '' HUP; sleep 1000 & wait"])).await.unwrap();
    let (_att, mut sub) = c.attach(&t.address, AttachOptions::new(80, 24)).await.unwrap();
    let pid = t.pid.unwrap();
    assert!(wait_until(T, || session_members(pid).len() >= 2), "the background sleep started");
    c.server_stop().await.unwrap();
    let mut reason = None;
    while let Ok(Some(o)) = tokio::time::timeout(T, sub.recv()).await {
        if let Output::Closed(r) = o {
            reason = Some(r.reason);
            break;
        }
    }
    assert_eq!(reason.as_deref(), Some("server_stop"));
    let why = tokio::time::timeout(T, core.pty.exit_requested()).await.expect("the core asks to exit after server.stop");
    assert_eq!(why, "server.stop");
    core.pty.flush(T).await;
    assert!(wait_until(T, || session_members(pid).is_empty()), "{:?}", session_members(pid));
}
