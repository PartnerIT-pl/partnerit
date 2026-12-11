//! Integration tests against the bundled `partnerit-core`. Each test starts its own core as a child, in a private
//! temporary directory, and ends by stopping it and checking that it ended cleanly. The core's own behaviour is tested
//! in `partnerit-core/tests`; these cover the client and the launcher.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_core_client::{AttachOptions, Event, EventFilter, Error, HistoryPolicy, LostReason, Output, RunSpec};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(10);

fn bash() -> RunSpec {
    RunSpec::argv(["/bin/bash", "--norc", "--noprofile"])
}

#[tokio::test(flavor = "multi_thread")]
async fn type_and_round_trip() {
    let Some(fx) = Fx::new("type_and_round_trip").await else { return };
    let client = fx.connect().await;
    assert!(client.hello().features.iter().any(|f| f == "framed"));
    let t = client.run(bash()).await.unwrap();
    let (att, mut sub) = client.attach(&t.address, AttachOptions::new(120, 40)).await.unwrap();
    let mut buf = Vec::new();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"$ ")).await.unwrap();

    let mut times = Vec::new();
    for _ in 0..30 {
        let mut b = Vec::new();
        let t0 = Instant::now();
        att.send_input(b"echo MARK_$RANDOM\n").unwrap();
        read_until(&mut sub, &mut b, T, marker_out).await.unwrap();
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        read_until(&mut sub, &mut b, T, |x| x.ends_with(b"$ ")).await.unwrap();
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    eprintln!(
        "ROUND_TRIP n={} min={:.2}ms median={:.2}ms p95={:.2}ms max={:.2}ms",
        times.len(),
        times[0],
        times[times.len() / 2],
        times[(times.len() as f64 * 0.95) as usize - 1],
        times[times.len() - 1]
    );
    drop((att, sub));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn flood_credit_and_slow_subscriber() {
    let Some(fx) = Fx::new("flood").await else { return };
    let client = fx.connect().await;
    let t = client.run(bash()).await.unwrap();
    let mut opts = AttachOptions::new(120, 40);
    // The slow subscriber's budget stays well under the flood: it must lag, the fast one must not. The client returns
    // CREDIT on receipt, so how far the fast reader falls behind depends on the load of the machine. With the core
    // bundled before, 256 KiB and a 1.29 MB flood were enough; partnerit-core writes faster, and during a whole
    // workspace test run the fast reader fell more than 1 MiB behind, and in the stage-end run more than 2 MiB
    // (2026-12-10). So the fast subscriber gets a budget over the whole flood and the slow one its own, small budget:
    // only the slow one can lag, however loaded the machine is. A much larger flood does not help: over its own
    // backlog limit the core drops the bytes and sends a fresh paint instead.
    const BUDGET: usize = 8 * 1024 * 1024;
    const SLOW_BUDGET: usize = 1024 * 1024;
    opts.subscriber_budget = BUDGET;
    let (att, mut fast) = client.attach(&t.address, opts).await.unwrap();
    let mut slow = att.subscribe_with_paint_budget(SLOW_BUDGET).await.unwrap(); // never read until the flood is over
    let mut buf = Vec::new();
    read_until(&mut fast, &mut buf, T, |b| contains(b, b"$ ")).await.unwrap();

    let t0 = Instant::now();
    att.send_input(b"seq 1 500000; echo FLOOD_END_$((1+1))\n").unwrap();
    let mut got = Vec::new();
    // The fast subscriber must see everything; without CREDIT the stream would stop at 256 KiB.
    read_until(&mut fast, &mut got, Duration::from_secs(30), |b| contains(&b[b.len().saturating_sub(64)..], b"FLOOD_END_2")).await.unwrap();
    eprintln!("FLOOD received={} bytes in {} ms", got.len(), t0.elapsed().as_millis());
    assert!(got.len() > 3_800_000, "only {} bytes", got.len());
    assert!(contains(&got, b"\r\n499999\r\n500000\r\n"));

    let mut lagged = false;
    let mut data = 0usize;
    while let Some(o) = slow.try_recv() {
        match o {
            Output::Lagged => lagged = true,
            Output::Data(b) => data += b.len(),
            _ => {}
        }
    }
    assert!(lagged, "the slow subscriber was not told it lagged");
    assert!(data <= SLOW_BUDGET, "slow subscriber queued {data} bytes, over its budget");

    // It recovers with a repaint of its own (private) channel.
    slow.repaint().await.unwrap();
    let mut saw = false;
    while let Some(o) = tokio::time::timeout(T, slow.recv()).await.unwrap() {
        if matches!(o, Output::Repaint(_)) {
            saw = true;
            break;
        }
    }
    assert!(saw);
    drop((att, fast, slow));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resize_is_reflected() {
    let Some(fx) = Fx::new("resize").await else { return };
    let client = fx.connect().await;
    let t = client.run(bash()).await.unwrap();
    let (att, mut sub) = client.attach(&t.address, AttachOptions::new(100, 30)).await.unwrap();
    let mut buf = Vec::new();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"$ ")).await.unwrap();
    att.send_input(b"stty size\n").unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"30 100\r\n")).await.unwrap();
    att.resize(80, 24).unwrap();
    att.send_input(b"stty size\n").unwrap();
    read_until(&mut sub, &mut buf, T, |b| contains(b, b"24 80\r\n")).await.unwrap();
    assert_eq!((client.get(&t.address).await.unwrap().cols, client.get(&t.address).await.unwrap().rows), (80, 24));
    att.focus(true).unwrap();
    drop((att, sub));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn labels_get_list_read() {
    let Some(fx) = Fx::new("labels").await else { return };
    let client = fx.connect().await;
    let mut spec = RunSpec::argv(["/bin/sleep", "60"]);
    spec.labels.insert("target".into(), "local".into());
    spec.labels.insert("owner".into(), "someone-else".into()); // the client's owner label wins
    let t = client.run(spec).await.unwrap();
    assert_eq!(t.labels.get("owner").map(String::as_str), Some(client.owner()));
    assert_eq!(t.labels.get("target").map(String::as_str), Some("local"));

    let owned = client.list_owned(false).await.unwrap();
    assert_eq!(owned.len(), 1);
    let mut filt = BTreeMap::new();
    filt.insert("target".to_string(), "nowhere".to_string());
    assert!(client.list(false, &filt).await.unwrap().is_empty());
    filt.insert("target".to_string(), "local".to_string());
    assert_eq!(client.list(false, &filt).await.unwrap().len(), 1);

    let mut more = BTreeMap::new();
    more.insert("extra".to_string(), "1".to_string());
    assert_eq!(client.label(&t.address, &more).await.unwrap().labels.get("extra").map(String::as_str), Some("1"));
    let mut own = BTreeMap::new();
    own.insert("owner".to_string(), "x".to_string());
    assert!(client.label(&t.address, &own).await.is_err());

    let mut name = String::new();
    let end = Instant::now() + T;
    while Instant::now() < end {
        let g = client.get(&t.address).await.unwrap();
        if let Some(f) = g.foreground {
            name = f.name;
            if name == "sleep" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(name, "sleep");

    assert!(matches!(client.read(&t.address, 10, HistoryPolicy::Refuse).await, Err(Error::HistoryReadRefused)));
    client.read(&t.address, 0, HistoryPolicy::Refuse).await.unwrap();
    client.read(&t.address, 10, HistoryPolicy::Allow).await.unwrap();

    let err = client.get("t999").await.unwrap_err();
    assert_eq!(err.rpc_kind(), Some("not_found"));
    assert_eq!(client.rm(&t.address).await.unwrap_err().rpc_kind(), Some("live"));
    let k = client.kill(&t.address).await.unwrap();
    assert_eq!(k.state, "finished");
    client.rm(&t.address).await.unwrap();
    assert_eq!(client.rm(&t.address).await.unwrap_err().rpc_kind(), Some("not_found"));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_and_close_reasons() {
    let Some(fx) = Fx::new("events").await else { return };
    let client = fx.connect().await;
    let mut filter = EventFilter::default();
    filter.labels.insert("owner".into(), client.owner().into());
    let mut ev = client.events(filter).await.unwrap();
    assert!(matches!(ev.recv().await, Some(Event::Snapshot { .. })));

    // Exit: the close reason reaches the subscriber.
    let t = client.run(RunSpec::argv(["/bin/bash", "-c", "sleep 0.5; exit 3"])).await.unwrap();
    let (_att, mut sub) = client.attach(&t.address, AttachOptions::new(80, 24)).await.unwrap();
    let mut buf = Vec::new();
    let err = read_until(&mut sub, &mut buf, T, |_| false).await.unwrap_err();
    assert!(err.contains("reason: \"exited\"") && err.contains("exit_code: Some(3)"), "{err}");

    // Kill.
    let t2 = client.run(RunSpec::argv(["/bin/sleep", "60"])).await.unwrap();
    let (_att2, mut sub2) = client.attach(&t2.address, AttachOptions::new(80, 24)).await.unwrap();
    client.kill(&t2.address).await.unwrap();
    let err = read_until(&mut sub2, &mut Vec::new(), T, |_| false).await.unwrap_err();
    assert!(err.contains("reason: \"killed\""), "{err}");
    // A subscriber joining after the end gets the reason at once.
    let mut late = _att2.subscribe();
    assert!(matches!(late.recv().await, Some(Output::Closed(r)) if r.reason == "killed"));

    let mut seen = Vec::new();
    let end = Instant::now() + T;
    while Instant::now() < end && !(seen.contains(&(t.address.clone(), "created".to_string())) && seen.contains(&(t.address.clone(), "finished".to_string())) && seen.contains(&(t2.address.clone(), "finished".to_string()))) {
        if let Ok(Some(Event::Change { terminal, kind, .. })) = tokio::time::timeout(Duration::from_millis(500), ev.recv()).await {
            seen.push((terminal, kind));
        }
    }
    assert!(seen.contains(&(t.address.clone(), "created".to_string())), "{seen:?}");
    assert!(seen.contains(&(t.address.clone(), "finished".to_string())), "{seen:?}");
    assert!(seen.contains(&(t2.address.clone(), "finished".to_string())), "{seen:?}");

    // Events other than ours are filtered out.
    ev.resync().await.unwrap();
    assert!(matches!(ev.recv().await, Some(Event::Snapshot { .. })));
    drop((_att, _att2, sub, sub2, late, ev));
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_liveness_timeout() {
    // The core's heartbeat is 15 s, so 500 ms of silence must be declared lost.
    let opts = partnerit_core_client::ClientOptions { events_liveness: Duration::from_millis(500), ..Default::default() };
    let Some(fx) = Fx::with_options("liveness", opts).await else { return };
    let client = fx.connect().await;
    let mut ev = client.events(EventFilter::default()).await.unwrap();
    assert!(matches!(ev.recv().await, Some(Event::Snapshot { .. })));
    assert_eq!(ev.recv().await, Some(Event::Lost(LostReason::LivenessTimeout)));
    assert_eq!(ev.recv().await, None);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_ends_the_programs_and_removes_the_socket() {
    let Some(fx) = Fx::new("stop").await else { return };
    let client = fx.connect().await;
    let t = client.run(RunSpec::argv(["/bin/sleep", "60"])).await.unwrap();
    let pid = t.pid.expect("the record names the program's pid");
    assert!(alive(pid));
    let socket = fx.core.socket_path().to_path_buf();
    drop(client);
    fx.finish().await;
    assert!(!alive(pid), "the program outlived the core");
    assert!(!socket.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_handle_closes_the_parent_pipe_and_the_core_ends() {
    let Some(fx) = Fx::new("drop").await else { return };
    let client = fx.connect().await;
    let t = client.run(RunSpec::argv(["/bin/sleep", "60"])).await.unwrap();
    let program = t.pid.unwrap();
    let core = fx.core.pid().unwrap();
    let socket = fx.core.socket_path().to_path_buf();
    let Fx { core: handle, dir, .. } = fx;
    drop(handle);
    let ended = wait_for(T, || (!alive(core) && !alive(program) && !socket.exists()).then_some(())).await;
    assert!(ended.is_some(), "core alive {}, program alive {}, socket {}", alive(core), alive(program), socket.exists());
    tokio::time::timeout(T, client.disconnected()).await.expect("the client noticed the end");
    drop(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_socket_directory_open_to_others_is_refused_at_start() {
    use std::os::unix::fs::PermissionsExt;
    let Some(exe) = exe_or_skip("refused") else { return };
    let dir = private_dir();
    let l = launcher(exe, dir.path(), Default::default());
    // `EnvPolicy::private` (in `launcher`) made `run` with mode 0700; open it to others.
    std::fs::set_permissions(dir.path().join("run"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let t0 = Instant::now();
    let err = l.start().await.unwrap_err();
    assert!(matches!(err, Error::Launch(_)), "{err}");
    assert!(t0.elapsed() < Duration::from_secs(5), "the exit was noticed only after {:?}", t0.elapsed());
    assert!(!l.socket_path().exists());
}
