//! The Azure Bastion tunnel the core runs for a web session (job-jh8v), with a stand-in for `az` and its bastion extension
//! (`tests/azure-bastion/fake_az.py`) that relays to a local test server. No Azure subscription is contacted and no real
//! `az` runs; every name, id and address is fake. The run through the MCP host and a browser is the services'
//! `web_bastion_tests`; the opt-in run against a real Bastion host is `bastion_real.rs`.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../../local-owner/tests/common/mod.rs"]
mod foreign;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, AzureSetup, BastionRequest, ForwardBy, KnowledgeLayer, Options, ProfileLink, Settings};
use partnerit_mcp::{Host, HostConfig};
use partnerit_systems::{CoreRef, Provider, Registry};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SHOP: &str = "11111111-2222-4333-8444-555555555555";
const LAB: &str = "11111111-2222-4333-8444-666666666666";
const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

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

/// The profile file of the Azure CLI with two subscriptions of one tenant.
pub fn profile() -> String {
    format!(
        "\u{feff}{{\"installationId\":\"FAKE-INSTALL\",\"subscriptions\":[\
{{\"id\":\"{SHOP}\",\"name\":\"Shop Production\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":true,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}},\
{{\"id\":\"{LAB}\",\"name\":\"Lab\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":false,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}}\
]}}"
    )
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
    for d in ["kb", "registry", "home/.azure", "state"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    std::fs::write(dir.path().join("home/.azure/azureProfile.json"), profile()).unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb, fx.mgr(), partnerit_systems::AgentRegistry::new(systems), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let served = backend().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/azure-bastion/fake_az.py");
    let program = dir.path().join("az");
    std::fs::write(&program, format!("#!/bin/sh\nexec python3 -I '{}' '{}' 127.0.0.1:{served} \"$@\"\n", stand_in.display(), dir.path().join("state").display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = dir.path().join("home");
    let env = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_azure(AzureSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, profile_file: Some(home.join(".azure/azureProfile.json")), home: Some(home) });
    World { fx, dir, _host: host, layer }
}

fn vm(sub: &str) -> String {
    format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1")
}

fn req(sub: &str) -> BastionRequest {
    BastionRequest { subscription: sub.into(), bastion: "bastion-1".into(), resource_group: "rg-net".into(), target: vm(sub), port: 3000, session: "ai-panel".into() }
}

fn alive(pid: &str) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists() && !std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default().contains(") Z ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_core_tunnels_through_a_bastion_in_a_linked_subscription_restarts_it_and_ends_it() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the az stand-in");
        return;
    }
    let w = world().await;
    let account = w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Azure), profile: SHOP, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    let who = conv(95);

    // Refusals before anything runs: a malformed Bastion name, a VM of another subscription, an unknown subscription, a
    // subscription that is not linked.
    let bad = BastionRequest { bastion: "--name=x".into(), ..req(SHOP) };
    assert_eq!(w.layer.open_bastion_forward(ForwardBy::Agent(&who), &bad).await.err().unwrap().code, "usage");
    let elsewhere = BastionRequest { target: vm(LAB), ..req(SHOP) };
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &elsewhere).await.err().unwrap();
    assert!(r.code == "usage" && r.message.contains("linked subscription"), "{r:?}");
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req("11111111-2222-4333-8444-999999999999")).await.err().unwrap();
    assert!(r.code == "unknown_subscription" && r.message.contains("kb_targets") && r.message.contains("Nothing was opened"), "{r:?}");
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(LAB)).await.err().unwrap();
    assert!(r.code == "not_linked" && r.message.contains("kb_add_cloud_account") && r.message.contains("ask the user"), "{r:?}");
    assert!(!w.path("state/bastion-log").exists(), "nothing was started for a refusal");

    // The forward: az network bastion tunnel in the subscription, a local port of the core's choice, warnings shown.
    let f = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!((f.subscription(), f.record(), f.remote()), (SHOP, account.id.as_str(), "rg-net/bastion-1/rg-apps/grafana-1:3000"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"), "the forward reaches the panel");
    let log = std::fs::read_to_string(w.path("state/bastion-log")).unwrap();
    let want = format!("--name bastion-1 --resource-group rg-net --target-resource-id {} --resource-port 3000 --port {} --subscription {SHOP}", vm(SHOP), f.local_port());
    assert_eq!(log.trim(), want);
    let opened = w.audit("bastion_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    let o = &opened[0];
    assert_eq!((&o["data"]["session"], &o["data"]["subscription"], &o["data"]["by"], &o["data"]["local_port"], &o["data"]["bastion"], &o["data"]["resource_group"], &o["data"]["port"]), (&"ai-panel".into(), &SHOP.into(), &"agent".into(), &f.local_port().into(), &"bastion-1".into(), &"rg-net".into(), &3000.into()));
    assert_eq!(o["data"]["command"].as_str().unwrap(), format!("az network bastion tunnel {want}"));
    assert_eq!(o["host"].as_str(), Some(account.id.as_str()), "the record names the subscription's account: {o}");

    // az ends on its own: the core starts it again on the same port.
    let first = std::fs::read_to_string(w.path("state/bastion-pid")).unwrap();
    unsafe { libc::kill(first.trim().parse().unwrap(), libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let now = std::fs::read_to_string(w.path("state/bastion-pid")).unwrap_or_default();
        if now != first && fetch(f.local_port()).await.is_ok_and(|t| t.ends_with("served")) {
            break;
        }
        assert!(Instant::now() < until, "the forward was not started again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(w.audit("bastion_forward_restarted").len(), 1);
    let second = std::fs::read_to_string(w.path("state/bastion-log")).unwrap().lines().nth(1).unwrap().to_string();
    assert!(second.contains(&format!("--port {}", f.local_port())), "the same local port again: {second}");
    assert!(f.ended().is_none());

    // The session ends: a termination signal first, az ends, the end is recorded once.
    let pid = std::fs::read_to_string(w.path("state/bastion-pid")).unwrap();
    f.close("the web session ended").await;
    f.close("twice").await;
    assert_eq!(f.ended().as_deref(), Some("the web session ended"));
    assert!(fetch(f.local_port()).await.is_err(), "nothing listens any more");
    assert!(!alive(pid.trim()), "az ended");
    assert!(std::fs::read_to_string(w.path("state/bastion-terminated")).unwrap_or_default().contains(pid.trim()), "az was asked to end, not killed");
    let closed = w.audit("bastion_forward_closed");
    assert!(closed.len() == 1 && closed[0]["data"]["reason"] == "the web session ended" && closed[0]["data"]["restarts"] == 1, "{closed:?}");

    // The person's own forward asks no workspace and records no conversation.
    let f = w.layer.open_bastion_forward(ForwardBy::Person, &req(SHOP)).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"));
    f.close("the web session ended").await;
    assert!(w.audit("bastion_forward_opened").iter().any(|o| o["data"]["by"] == "person" && o["conversation"].is_null()));

    // Refusals of a start: an expired login (the person's command, never run), no bastion extension (the person's install
    // command, never run), a Bastion host without native-client tunnels, an unknown Bastion host, no az. Nothing keeps
    // running, each has a failure record, nothing of az's output is recorded.
    w.mode(Some("expired"));
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.err().unwrap();
    assert!(r.code == "login_expired" && r.message.contains(&format!("az login --tenant {TENANT}")) && r.message.contains("do not run az login"), "{r:?}");
    assert!(!r.message.contains("alice"), "{r:?}");
    w.mode(Some("noext"));
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.err().unwrap();
    assert!(r.code == "tool_missing" && r.message.contains("az extension add --name bastion") && r.message.contains("do not install the extension yourself"), "{r:?}");
    w.mode(Some("basic"));
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("Standard or Premium") && r.message.contains("do not change the Bastion host"), "{r:?}");
    w.mode(Some("notfound"));
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("does not know the Bastion host bastion-1"), "{r:?}");
    w.mode(None);
    std::fs::remove_file(w.path("az")).unwrap();
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&who), &req(SHOP)).await.err().unwrap();
    assert!(r.code == "tool_missing" && r.message.contains("az CLI is not installed"), "{r:?}");
    let failed: Vec<String> = w.audit("bastion_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "extension_missing", "bastion_no_native_client", "not_found", "tool_missing"]);
    let text = w.fx.audit_text();
    for never in ["Opening tunnel on port", "Tunnel is ready", "Ctrl + C", "AADSTS70043", "alice@example.test", "misspelled", "SKU must be", "ResourceNotFound"] {
        assert!(!text.contains(never), "az's output is not recorded: {never}");
    }
    let log = std::fs::read_to_string(w.path("state/log")).unwrap();
    assert!(!log.lines().any(|l| l.starts_with("login") || l.starts_with("extension")), "PartnerIT never logs in or installs an extension: {log}");
}

/// Another account of this computer takes the local port between the core's choice and the CLI's `listen` (job-2hcv).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_forward_whose_port_another_account_took_is_not_handed_out() {
    let Some(mut other) = foreign::Foreign::start("bastion") else { return };
    let w = world().await;
    w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Azure), profile: SHOP, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}"));
    w.mode(Some("taken"));
    let log = w.path("state/bastion-log");
    let taker = std::thread::spawn(move || {
        for _ in 0..200 {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if let Some((_, rest)) = text.lines().next_back().and_then(|l| l.split_once("--port ")) {
                other.listen(rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap());
                return other;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("az was not started");
    });
    let r = w.layer.open_bastion_forward(ForwardBy::Agent(&conv(97)), &req(SHOP)).await.err().expect("the port is another account's");
    let _other = taker.join().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("user id 12345") && r.message.contains("Nothing was opened"), "{r:?}");
    let failed = w.audit("bastion_forward_failed");
    assert!(failed.len() == 1 && failed[0]["data"]["reason"] == "port_taken", "{failed:?}");
    assert!(w.audit("bastion_forward_opened").is_empty());
    let pid = std::fs::read_to_string(w.path("state/bastion-log").with_file_name("bastion-pid")).unwrap();
    assert!(!alive(pid.trim()), "az ended");
}
