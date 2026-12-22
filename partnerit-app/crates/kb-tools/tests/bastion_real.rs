//! The flow of `tests/bastion_forward.rs` against a REAL Azure Bastion host (job-jh8v). Opt-in: ignored by default, run by
//! `bastion_real.sh`, which documents the setup it needs (a Standard Bastion host with native client support and a VM
//! without a public address that serves a test page). Nothing here names an id: everything comes from the environment.
//!
//! - `PARTNERIT_REAL_AZ_SUBSCRIPTION`: the one subscription it may touch (the Bastion host's and the VM's);
//! - `PARTNERIT_REAL_AZ_PROGRAM`: an `az` program or wrapper whose tunnel's port is reachable from this computer (the
//!   script's wrapper runs the official container with the host's network) and which does not add `--only-show-errors`;
//! - `PARTNERIT_REAL_AZ_CONFIG_DIR`: the directory of the `az` login, where `azureProfile.json` is and where the person
//!   installed the `bastion` extension;
//! - `PARTNERIT_REAL_BASTION_NAME`, `PARTNERIT_REAL_BASTION_RESOURCE_GROUP`: the Bastion host;
//! - `PARTNERIT_REAL_BASTION_TARGET`: the VM's resource id;
//! - `PARTNERIT_REAL_BASTION_PORT` (default 80) and `PARTNERIT_REAL_BASTION_EXPECT` (default `PartnerIT bastion test`):
//!   the port of the VM's test page and a text the page contains.
//!
//! It reads only the profile file, links the subscription (`az account show` and the count of resource groups), opens the
//! tunnel as the person and as an agent, reads the page through it with a made-up host name in `Host`, closes it and
//! checks the audit records. It changes nothing in Azure.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, AzureSetup, BastionRequest, ForwardBy, Options, ProfileLink, Settings};
use partnerit_mcp::{Host, HostConfig};
use partnerit_systems::{CoreRef, Provider, Registry};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Nobody;
impl partnerit_secrets::IncidentSink for Nobody {
    fn record(&self, _: partnerit_secrets::Incident) {}
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// `GET /` through the tunnel with the panel's (made-up) private name; the body.
async fn fetch(port: u16) -> std::io::Result<String> {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    c.write_all(b"GET / HTTP/1.0\r\nHost: panel.internal.example.test\r\n\r\n").await?;
    // Read until the body is complete by its Content-Length, not until the connection ends: a Bastion tunnel does not pass
    // the server's close on to the local socket (seen in the real run of 2026-12-22), as a browser does not need it either.
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let n = tokio::time::timeout_at(deadline, c.read(&mut buf)).await.map_err(|_| std::io::Error::other("no answer"))??;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&out);
        if let Some(head_end) = text.find("\r\n\r\n") {
            let length = text[..head_end].lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().ok())).flatten();
            if length.is_some_and(|len| out.len() >= head_end + 4 + len) {
                break;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// The page through the tunnel, retried while the Bastion host sets up its first connection.
async fn page(port: u16) -> String {
    let mut last = String::new();
    for _ in 0..10 {
        match fetch(port).await {
            Ok(t) if !t.is_empty() => return t,
            Ok(_) => last = "an empty answer".into(),
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    panic!("no page through the tunnel: {last}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "needs a real az login and a paid Azure Bastion host: see the top of the file"]
async fn a_real_bastion_tunnel_reaches_the_vm_and_ends_with_the_session() {
    let (sub, program, dir) = (env("PARTNERIT_REAL_AZ_SUBSCRIPTION"), env("PARTNERIT_REAL_AZ_PROGRAM"), env("PARTNERIT_REAL_AZ_CONFIG_DIR"));
    let req = |session: &str| BastionRequest {
        subscription: sub.clone(),
        bastion: env("PARTNERIT_REAL_BASTION_NAME"),
        resource_group: env("PARTNERIT_REAL_BASTION_RESOURCE_GROUP"),
        target: env("PARTNERIT_REAL_BASTION_TARGET"),
        port: env_or("PARTNERIT_REAL_BASTION_PORT", "80").parse().expect("PARTNERIT_REAL_BASTION_PORT is a port"),
        session: session.into(),
    };
    let expect = env_or("PARTNERIT_REAL_BASTION_EXPECT", "PartnerIT bastion test");

    let fx = Fx::new(Script::new(), |_| {}).await;
    let tmp = tempfile::tempdir().unwrap();
    for d in ["kb", "registry", "home"] {
        std::fs::create_dir_all(tmp.path().join(d)).unwrap();
    }
    let kb = Arc::new(Kb::open(&tmp.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&tmp.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb, fx.mgr(), partnerit_systems::AgentRegistry::new(systems), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let env_vars = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_azure(AzureSetup { program: LocalProgram { program: program.clone().into(), env: env_vars, directory: Some(tmp.path().join("home")) }, profile_file: Some(std::path::Path::new(&dir).join("azureProfile.json")), home: None });

    let account = layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Azure), profile: &sub, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("link: {} {}", r.code, r.message)).record;
    eprintln!("linked");

    // The person's tunnel: the page of the VM through the Bastion host.
    let started = std::time::Instant::now();
    let f = layer.open_bastion_forward(ForwardBy::Person, &req("user-web-real")).await.unwrap_or_else(|r| panic!("open: {} {}", r.code, r.message));
    eprintln!("tunnel ready after {:?}", started.elapsed());
    let text = page(f.local_port()).await;
    assert!(text.contains(&expect), "the page through the tunnel lacks the expected text ({} bytes)", text.len());
    eprintln!("page read through the tunnel after {:?}", started.elapsed());
    f.close("the web session ended").await;
    assert_eq!(f.ended().as_deref(), Some("the web session ended"));
    assert!(fetch(f.local_port()).await.is_err(), "nothing listens after the close");

    // An agent's tunnel: the same, recorded with its conversation.
    let who = conv(97);
    let f = layer.open_bastion_forward(ForwardBy::Agent(&who), &req("ai-real")).await.unwrap_or_else(|r| panic!("open: {} {}", r.code, r.message));
    assert!(page(f.local_port()).await.contains(&expect));
    f.close("the web session ended").await;

    let opened = fx.audit_records("bastion_forward_opened");
    assert_eq!(opened.len(), 2, "{opened:?}");
    assert!(opened.iter().all(|o| o["host"].as_str() == Some(account.id.as_str())));
    assert!(opened.iter().all(|o| o["data"]["command"].as_str().unwrap().contains(&format!("--subscription {sub}"))));
    let closed = fx.audit_records("bastion_forward_closed");
    assert!(closed.len() == 2 && closed.iter().all(|c| c["data"]["restarts"] == 0), "{closed:?}");
    assert!(fx.audit_records("bastion_forward_failed").is_empty());
    let audit = fx.audit_text();
    for never in ["Opening tunnel on port", "Tunnel is ready", "Ctrl + C"] {
        assert!(!audit.contains(never), "az's output is not recorded: {never}");
    }
    eprintln!("done in {:?}", started.elapsed());
}
