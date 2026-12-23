//! The IAP TCP forward the core runs for a web session (job-3ie8), with a stand-in for `gcloud`
//! (`tests/gcp-iap/fake_gcloud.py`) that relays to a local test server. No Google Cloud project is contacted and no real
//! `gcloud` runs; every name, id and address is fake. The run through the MCP host and a browser is the services'
//! `web_iap_tests`.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../../local-owner/tests/common/mod.rs"]
mod foreign;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, ForwardBy, GcpSetup, IapRequest, KnowledgeLayer, Options, ProfileLink, Settings};
use partnerit_mcp::{Host, HostConfig};
use partnerit_systems::{CoreRef, Provider, Registry};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROJECT: &str = "shop-example-123";
const OTHER: &str = "lab-example-456";

struct Nobody;
impl partnerit_secrets::IncidentSink for Nobody {
    fn record(&self, _: partnerit_secrets::Incident) {}
}

struct World {
    fx: Fx,
    dir: tempfile::TempDir,
    _host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
}

impl World {
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn mode(&self, m: Option<&str>) {
        match m {
            Some(m) => std::fs::write(self.path("state/mode"), m).unwrap(),
            None => {
                let _ = std::fs::remove_file(self.path("state/mode"));
            }
        }
    }
    fn audit(&self, kind: &str) -> Vec<serde_json::Value> {
        self.fx.audit_records(kind)
    }
}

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

async fn world() -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let dir = tempfile::tempdir().unwrap();
    for d in ["kb", "registry", "home/.config/gcloud/configurations", "state"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    let gcloud_dir = dir.path().join("home/.config/gcloud");
    std::fs::write(gcloud_dir.join("active_config"), "prod\n").unwrap();
    std::fs::write(gcloud_dir.join("configurations/config_prod"), format!("[core]\naccount = alice@example.test\nproject = {PROJECT}\n\n[compute]\nregion = europe-west1\n")).unwrap();
    std::fs::write(gcloud_dir.join("configurations/config_lab"), format!("[core]\naccount = alice@example.test\nproject = {OTHER}\n")).unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb, fx.mgr(), partnerit_systems::AgentRegistry::new(systems), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let served = backend().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/gcp-iap/fake_gcloud.py");
    let program = dir.path().join("gcloud");
    std::fs::write(&program, format!("#!/bin/sh\nexec python3 -I '{}' '{}' 127.0.0.1:{served} \"$@\"\n", stand_in.display(), dir.path().join("state").display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = dir.path().join("home");
    let env = partnerit_kb::gcp::GCLOUD_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_gcp(GcpSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, config_dir: Some(gcloud_dir), active: None, home: Some(home) });
    World { fx, dir, _host: host, layer }
}

fn req(project: &str) -> IapRequest {
    IapRequest { project: project.into(), zone: "europe-west1-b".into(), instance: "grafana-1".into(), port: 3000, session: "ai-panel".into() }
}

fn alive(pid: &str) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists() && !std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default().contains(") Z ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_core_forwards_through_iap_in_a_linked_project_restarts_it_and_ends_it() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the gcloud stand-in");
        return;
    }
    let w = world().await;
    let account = w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Gcp), profile: PROJECT, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    let who = conv(93);

    // Refusals before anything runs: a malformed instance, an unknown project, a project that is not linked.
    let bad = IapRequest { instance: "--zone=x".into(), ..req(PROJECT) };
    assert_eq!(w.layer.open_iap_forward(ForwardBy::Agent(&who), &bad).await.err().unwrap().code, "usage");
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req("nope-example-000")).await.err().unwrap();
    assert!(r.code == "unknown_project" && r.message.contains("kb_targets") && r.message.contains("Nothing was opened"), "{r:?}");
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(OTHER)).await.err().unwrap();
    assert!(r.code == "not_linked" && r.message.contains("kb_add_cloud_account") && r.message.contains("ask the user"), "{r:?}");
    assert!(!w.path("state/iap-log").exists(), "nothing was started for a refusal");

    // The forward: gcloud compute start-iap-tunnel in the project, its zone, a local port of the core's choice.
    let f = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(PROJECT)).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!((f.project(), f.record(), f.remote()), (PROJECT, account.id.as_str(), "europe-west1-b/grafana-1:3000"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"), "the forward reaches the panel");
    let log = std::fs::read_to_string(w.path("state/iap-log")).unwrap();
    assert_eq!(log.trim(), format!("grafana-1 3000 --local-host-port=127.0.0.1:{} --zone europe-west1-b --project {PROJECT}", f.local_port()));
    let opened = w.audit("iap_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    let o = &opened[0];
    assert_eq!((&o["data"]["session"], &o["data"]["project"], &o["data"]["by"], &o["data"]["local_port"], &o["data"]["instance"], &o["data"]["zone"], &o["data"]["port"]), (&"ai-panel".into(), &PROJECT.into(), &"agent".into(), &f.local_port().into(), &"grafana-1".into(), &"europe-west1-b".into(), &3000.into()));
    assert_eq!(o["data"]["command"].as_str().unwrap(), format!("gcloud compute start-iap-tunnel grafana-1 3000 --local-host-port=127.0.0.1:{} --zone europe-west1-b --project {PROJECT}", f.local_port()));
    assert_eq!(o["host"].as_str(), Some(account.id.as_str()), "the record names the project's account: {o}");

    // gcloud ends on its own: the core starts it again on the same port.
    let first = std::fs::read_to_string(w.path("state/iap-pid")).unwrap();
    unsafe { libc::kill(first.trim().parse().unwrap(), libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let now = std::fs::read_to_string(w.path("state/iap-pid")).unwrap_or_default();
        if now != first && fetch(f.local_port()).await.is_ok_and(|t| t.ends_with("served")) {
            break;
        }
        assert!(Instant::now() < until, "the forward was not started again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(w.audit("iap_forward_restarted").len(), 1);
    let second = std::fs::read_to_string(w.path("state/iap-log")).unwrap().lines().nth(1).unwrap().to_string();
    assert!(second.contains(&format!("--local-host-port=127.0.0.1:{}", f.local_port())), "the same local port again: {second}");
    assert!(f.ended().is_none());

    // The session ends: a termination signal first, gcloud ends, the end is recorded once.
    let pid = std::fs::read_to_string(w.path("state/iap-pid")).unwrap();
    f.close("the web session ended").await;
    f.close("twice").await;
    assert_eq!(f.ended().as_deref(), Some("the web session ended"));
    assert!(fetch(f.local_port()).await.is_err(), "nothing listens any more");
    assert!(!alive(pid.trim()), "gcloud ended");
    assert!(std::fs::read_to_string(w.path("state/iap-terminated")).unwrap_or_default().contains(pid.trim()), "gcloud was asked to end, not killed");
    let closed = w.audit("iap_forward_closed");
    assert!(closed.len() == 1 && closed[0]["data"]["reason"] == "the web session ended" && closed[0]["data"]["restarts"] == 1, "{closed:?}");

    // The person's own forward asks no workspace and records no conversation.
    let f = w.layer.open_iap_forward(ForwardBy::Person, &req(PROJECT)).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"));
    f.close("the web session ended").await;
    assert!(w.audit("iap_forward_opened").iter().any(|o| o["data"]["by"] == "person" && o["conversation"].is_null()));

    // Refusals of a start: an expired login (the person's command, never run), IAP's permission refused, no firewall rule
    // for IAP's range, no gcloud. Nothing keeps running, each has a failure record, nothing of gcloud's output is recorded.
    w.mode(Some("expired"));
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(PROJECT)).await.err().unwrap();
    assert!(r.code == "login_expired" && r.message.contains("gcloud auth login") && r.message.contains("do not run gcloud auth login"), "{r:?}");
    assert!(!r.message.contains("alice"), "{r:?}");
    w.mode(Some("denied"));
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(PROJECT)).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("roles/iap.tunnelResourceAccessor") && r.message.contains("do not change IAM"), "{r:?}");
    w.mode(Some("firewall"));
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(PROJECT)).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("35.235.240.0/20") && r.message.contains("port 3000"), "{r:?}");
    w.mode(None);
    std::fs::remove_file(w.path("gcloud")).unwrap();
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&who), &req(PROJECT)).await.err().unwrap();
    assert!(r.code == "tool_missing" && r.message.contains("gcloud CLI is not installed"), "{r:?}");
    let failed: Vec<String> = w.audit("iap_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "iap_not_allowed", "iap_backend_unreachable", "tool_missing"]);
    let text = w.fx.audit_text();
    for never in ["Testing if tunnel connection works", "Listening on port", "Reauthentication failed", "alice@example.test", "[4033", "[4003", "Server shutdown complete"] {
        assert!(!text.contains(never), "gcloud's output is not recorded: {never}");
    }
    assert!(!std::fs::read_to_string(w.path("state/log")).unwrap().contains("auth login"), "PartnerIT never logs in");
}

/// Another account of this computer takes the local port between the core's choice and the CLI's `listen` (job-2hcv).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_forward_whose_port_another_account_took_is_not_handed_out() {
    let Some(mut other) = foreign::Foreign::start("iap") else { return };
    let w = world().await;
    w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Gcp), profile: PROJECT, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}"));
    w.mode(Some("taken"));
    let log = w.path("state/iap-log");
    let taker = std::thread::spawn(move || {
        for _ in 0..200 {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if let Some((_, rest)) = text.lines().next_back().and_then(|l| l.split_once("--local-host-port=127.0.0.1:")) {
                other.listen(rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap());
                return other;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("gcloud was not started");
    });
    let r = w.layer.open_iap_forward(ForwardBy::Agent(&conv(97)), &req(PROJECT)).await.err().expect("the port is another account's");
    let _other = taker.join().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("user id 12345") && r.message.contains("Nothing was opened"), "{r:?}");
    let failed = w.audit("iap_forward_failed");
    assert!(failed.len() == 1 && failed[0]["data"]["reason"] == "port_taken", "{failed:?}");
    assert!(w.audit("iap_forward_opened").is_empty());
    let pid = std::fs::read_to_string(w.path("state/iap-log").with_file_name("iap-pid")).unwrap();
    assert!(!alive(pid.trim()), "gcloud ended");
}
