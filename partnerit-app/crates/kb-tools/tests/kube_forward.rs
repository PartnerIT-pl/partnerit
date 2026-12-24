//! The `kubectl port-forward` the core runs for a web session (job-kps7), with the fake `kubectl` of `kube_world` and a
//! stand-in for its `port-forward` (`tests/kube-forward/fake_port_forward.py`) that relays to a local test server. The
//! run against a real cluster is the services' `web_kube` test. All names and addresses are fake.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../../local-owner/tests/common/mod.rs"]
mod foreign;
mod kube_world;

use common::conv;
use kube_world::*;
use partnerit_kb_tools::{Asker, ForwardBy, ForwardRequest, ForwardTarget};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A server that answers every connection with `served`.
async fn backend() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let _ = c.read(&mut b).await;
                let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\nserved").await;
            });
        }
    });
    port
}

async fn fetch(port: u16) -> std::io::Result<String> {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    c.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_string(&mut out)).await.map_err(|_| std::io::Error::other("no answer"))??;
    Ok(out)
}

/// The world's `kubectl`, with `port-forward` handed to the stand-in.
fn wrapper(w: &World, backend: u16) -> std::path::PathBuf {
    let pf = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/kube-forward/fake_port_forward.py");
    let dir = w.dir.path().display().to_string();
    let script = format!("#!/bin/sh\ncase \" $* \" in *\" port-forward \"*) exec python3 -I '{}' '{dir}' 127.0.0.1:{backend} \"$@\";; esac\nexec '{dir}/kubectl' \"$@\"\n", pf.display());
    let path = w.path("kubectl-with-forward");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn req(context: &str) -> ForwardRequest {
    ForwardRequest { context: context.into(), kubeconfig: None, namespace: "monitoring".into(), target: ForwardTarget::Service("grafana".into()), port: 3000, session: "ai-grafana".into() }
}

fn alive(pid: &str) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists() && !std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default().contains(") Z ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_core_forwards_through_a_linked_context_restarts_it_and_ends_it() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the port-forward stand-in");
        return;
    }
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B)]);
    let served = backend().await;
    w.start_with(wrapper(&w, served));
    let record = w.link("prod").await.unwrap().record;
    let who = conv(81);

    // Refusals before anything runs: a malformed name, an unknown context, a context that is not linked.
    let bad = ForwardRequest { namespace: "-n".into(), ..req("prod") };
    assert_eq!(w.layer.open_port_forward(ForwardBy::Agent(&who), &bad).await.err().unwrap().code, "usage");
    let r = w.layer.open_port_forward(ForwardBy::Agent(&who), &req("nope")).await.err().unwrap();
    assert!(r.code == "unknown_context" && r.message.contains("kb_targets") && r.message.contains("Nothing was opened"), "{r:?}");
    let r = w.layer.open_port_forward(ForwardBy::Agent(&who), &req("lab")).await.err().unwrap();
    assert!(r.code == "not_linked" && r.message.contains("kb_add_cluster") && r.message.contains("ask the user"), "{r:?}");
    assert!(!w.path("pf-log").exists(), "nothing was started for a refusal");

    // The forward: kubectl with the context's file, the namespace and 127.0.0.1, a port of its own choice.
    let f = w.layer.open_port_forward(ForwardBy::Agent(&who), &req("prod")).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!((f.context(), f.record(), f.remote()), ("prod", record.id.as_str(), "monitoring/service/grafana:3000"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"), "the forward reaches the service");
    let log = std::fs::read_to_string(w.path("pf-log")).unwrap();
    let home = w.path("home/.kube/config").display().to_string();
    assert_eq!(log.trim(), format!("--kubeconfig {home} --context prod -n monitoring port-forward --address 127.0.0.1 service/grafana :3000"));
    let opened = w.audit("kube_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    let o = &opened[0];
    assert_eq!((&o["data"]["session"], &o["data"]["context"], &o["data"]["by"], &o["data"]["local_port"]), (&"ai-grafana".into(), &"prod".into(), &"agent".into(), &f.local_port().into()));
    assert!(o["data"]["command"].as_str().unwrap().contains("port-forward --address 127.0.0.1 service/grafana :3000"), "{o}");
    assert_eq!(o["host"].as_str(), Some(record.id.as_str()), "the record names the cluster: {o}");

    // kubectl ends on its own: the core starts it again on the same port.
    let first = std::fs::read_to_string(w.path("pf-pid")).unwrap();
    unsafe { libc::kill(first.trim().parse().unwrap(), libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let now = std::fs::read_to_string(w.path("pf-pid")).unwrap_or_default();
        if now != first && fetch(f.local_port()).await.is_ok_and(|t| t.ends_with("served")) {
            break;
        }
        assert!(Instant::now() < until, "the forward was not started again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(w.audit("kube_forward_restarted").len(), 1);
    assert!(std::fs::read_to_string(w.path("pf-log")).unwrap().lines().nth(1).unwrap().ends_with(&format!("service/grafana {}:3000", f.local_port())), "the same local port again");
    assert!(f.ended().is_none());

    // The session ends: the forward goes, kubectl with it, and the end is recorded once.
    let pid = std::fs::read_to_string(w.path("pf-pid")).unwrap();
    f.close("the web session ended").await;
    f.close("twice").await;
    assert_eq!(f.ended().as_deref(), Some("the web session ended"));
    assert!(fetch(f.local_port()).await.is_err(), "nothing listens any more");
    assert!(!alive(pid.trim()), "kubectl ended");
    let closed = w.audit("kube_forward_closed");
    assert!(closed.len() == 1 && closed[0]["data"]["reason"] == "the web session ended" && closed[0]["data"]["restarts"] == 1, "{closed:?}");

    // A forward that nobody closed, because the session did not come about, ends with its last owner.
    std::fs::remove_file(w.path("pf-pid")).unwrap();
    let dropped = w.layer.open_port_forward(ForwardBy::Agent(&who), &req("prod")).await.unwrap_or_else(|r| panic!("{r:?}"));
    let (port, pid) = (dropped.local_port(), std::fs::read_to_string(w.path("pf-pid")).unwrap());
    drop(dropped);
    let until = Instant::now() + Duration::from_secs(10);
    while alive(pid.trim()) || fetch(port).await.is_ok() {
        assert!(Instant::now() < until, "the forward outlived its session");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // A service that is not there: kubectl's own reason, nothing kept running, a failure record.
    std::fs::write(w.path("pf-mode"), "notfound").unwrap();
    let r = w.layer.open_port_forward(ForwardBy::Person, &req("prod")).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("does not exist") && r.message.contains("Nothing was opened"), "{r:?}");
    let failed = w.audit("kube_forward_failed");
    assert!(failed.len() == 1 && failed[0]["data"]["by"] == "person" && failed[0]["data"]["reason"] == "failed", "{failed:?}");
    assert!(!w.fx.audit_text().contains("Error from server"), "kubectl's output is not recorded");
    std::fs::remove_file(w.path("pf-mode")).unwrap();

    // A context whose file names another server is not used, as for a kubectl command.
    w.config(FILE, &[("prod", B), ("lab", B)]);
    w.layer.discover_contexts(Asker::Core).await;
    assert_eq!(w.state("prod").as_deref(), Some("moved"));
    let r = w.layer.open_port_forward(ForwardBy::Agent(&who), &req("prod")).await.err().unwrap();
    assert!(r.code == "context_unusable" && r.message.contains("Do not use this context"), "{r:?}");
}

/// Another account of this computer takes the local port while `kubectl` is started again (job-2hcv).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_forward_ends_when_another_account_took_its_port_during_a_restart() {
    let Some(mut other) = foreign::Foreign::start("kube") else { return };
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B)]);
    let served = backend().await;
    w.start_with(wrapper(&w, served));
    w.link("prod").await.unwrap();
    let f = w.layer.open_port_forward(ForwardBy::Person, &req("prod")).await.unwrap_or_else(|r| panic!("{r:?}"));
    std::fs::write(w.path("pf-mode"), "taken").unwrap();
    unsafe { libc::kill(std::fs::read_to_string(w.path("pf-pid")).unwrap().trim().parse().unwrap(), libc::SIGKILL) };
    let port = f.local_port();
    let _other = tokio::task::spawn_blocking(move || {
        other.listen(port);
        other
    })
    .await
    .unwrap();
    let why = tokio::time::timeout(Duration::from_secs(15), f.wait_ended()).await.expect("the forward ends");
    assert!(why.contains("user id 12345") && why.contains("could not be started again"), "{why}");
    assert!(!alive(std::fs::read_to_string(w.path("pf-pid")).unwrap().trim()), "kubectl ended");
    assert_eq!((w.audit("kube_forward_restarted").len(), w.audit("kube_forward_closed").len()), (1, 1), "no restart after it");
}
