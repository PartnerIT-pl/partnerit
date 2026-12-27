//! A web session to a panel on a private Azure VM end to end (job-jh8v), as an agent opens it: `tmux_web_open` with
//! `azure_bastion` through the MCP host, the knowledge layer's Azure Bastion tunnel in a linked subscription, the core's
//! browser with the panel's real name. `az` is a stand-in (`tests/azure-bastion/fake_az.py`) that relays to a test server
//! of this process: no Azure subscription is contacted and no real `az` runs. Prints SKIP without a browser or python3. All
//! names, ids, addresses and values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use crate::sessions::{kube_tunnel_rows, web_rows_with, HolderView};
use common::*;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_identity::ConversationId;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, AzureSetup, FarEnd, Options, ProfileLink, SessionSource, Settings};
use partnerit_systems::{CoreRef, Provider, Registry};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const URL: &str = "http://grafana.internal.example.test:3000/";
const SUB: &str = "11111111-2222-4333-8444-555555555555";
const OTHER: &str = "11111111-2222-4333-8444-666666666666";
const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const FORWARD: &str = "rg-net/bastion-1/rg-apps/grafana-1:3000";

fn vm(sub: &str) -> String {
    format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1")
}

/// The Azure CLI's profile file with two subscriptions of one tenant.
fn profile() -> String {
    format!(
        "{{\"subscriptions\":[\
{{\"id\":\"{SUB}\",\"name\":\"Shop Production\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":true,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}},\
{{\"id\":\"{OTHER}\",\"name\":\"Lab\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":false,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}}\
]}}"
    )
}

struct Nobody;
impl partnerit_secrets::IncidentSink for Nobody {
    fn record(&self, _: partnerit_secrets::Incident) {}
}

fn other(c: &ConversationId) -> HolderView {
    HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }
}

/// A server that answers every request with a page naming its `Host` header, as the panel on the private host would.
async fn host_echo() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let host = text.lines().find_map(|l| l.strip_prefix("Host: ").or_else(|| l.strip_prefix("host: "))).unwrap_or("").trim().to_string();
                let body = format!("<html><body><p>Host: {host}</p></body></html>");
                let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            });
        }
    });
    port
}

#[test]
fn a_panel_on_a_private_azure_vm_through_a_stand_in_bastion() {
    if let Err(e) = partnerit_web::find_browser(None) {
        println!("SKIP: no browser: {e}");
        return;
    }
    if Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the az stand-in");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
    rt.block_on(run());
}

async fn run() {
    let dir = tempfile::tempdir().unwrap();
    let backend = host_echo().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/azure-bastion/fake_az.py");
    let state = dir.path().join("state");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(home.join(".azure")).unwrap();
    std::fs::write(home.join(".azure/azureProfile.json"), profile()).unwrap();
    let program = dir.path().join("bin/az");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::write(&program, format!("#!/bin/sh\nexec python3 -I '{}' '{}' 127.0.0.1:{backend} \"$@\"\n", stand_in.display(), state.display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mode = |m: Option<&str>| match m {
        Some(m) => std::fs::write(state.join("mode"), m).unwrap(),
        None => {
            let _ = std::fs::remove_file(state.join("mode"));
        }
    };

    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    let host = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "test".into(), user_id: Some("user-test".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let env = partnerit_feed::partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_azure(AzureSetup { program: LocalProgram { program: program.clone().into(), env, directory: Some(home.clone()) }, profile_file: Some(home.join(".azure/azureProfile.json")), home: Some(home.clone()) });
    // The subscription's account and this core's link, as a link by the person leaves them (the stand-in checks it).
    let account = layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Azure), profile: SUB, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    assert_eq!(layer.linked_profiles().len(), 1, "the subscription is linked");

    let tmp = tempfile::tempdir().unwrap();
    let st = crate::web::settings(&tmp.path().join("run"), &tmp.path().join("data"), Some("user-test".into()));
    let (web, asked) = crate::web_prompts::allowing_tunnel_ends(fx.audit.clone(), st);
    assert!(web.mgr.set_bastion_tunnels(crate::web_bastion::forwards(&layer, &crate::tunnel_watch::TunnelWatch::on(&fx.audit))));
    partnerit_web_tools::register_tools(host.registry(), &web.mgr).unwrap();
    let who = ConversationId::native("test-web-bastion-a").unwrap();
    let call = |tool: &'static str, args: serde_json::Value| {
        let (host, who) = (&host, &who);
        async move { host.call_tool_direct(who, partnerit_mcp::CliKind::Claude, tool, args.as_object().cloned()).await }
    };
    let tunnel = json!({"subscription": SUB, "bastion": "bastion-1", "resource_group": "rg-net", "target": vm(SUB), "port": 3000});

    // 1. Refusals before a tunnel runs: a subscription that is not linked, two ways at once, a malformed resource group,
    //    an IP address as the target, a VM of another subscription; then an expired login, a missing bastion extension and
    //    a Bastion host without native-client tunnels, which az reports.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "azure_bastion": {"subscription": OTHER, "bastion": "bastion-1", "resource_group": "rg-net", "target": vm(OTHER), "port": 3000}})).await;
    assert!(is_error && text.contains("Nothing was opened") && text.contains("kb_add_cloud_account"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "azure_bastion": tunnel, "gcp_iap": {"project": "shop-example-123", "zone": "europe-west1-b", "instance": "grafana-1", "port": 80}})).await;
    assert!(is_error && text.contains("`azure_bastion`") && text.contains("Give only the one"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "azure_bastion": {"subscription": SUB, "bastion": "bastion-1", "resource_group": "--debug", "target": vm(SUB), "port": 3000}})).await;
    assert!(is_error && text.contains("resource_group"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "azure_bastion": {"subscription": SUB, "bastion": "bastion-1", "resource_group": "rg-net", "target": vm(SUB), "target_ip": "10.0.0.4", "port": 3000}})).await;
    assert!(is_error && text.contains("target_ip") && text.contains("3389"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "azure_bastion": {"subscription": SUB, "bastion": "bastion-1", "resource_group": "rg-net", "target": vm(OTHER), "port": 3000}})).await;
    assert!(is_error && text.contains("linked subscription"), "{text}");
    mode(Some("expired"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "azure_bastion": tunnel})).await;
    assert!(is_error && text.contains(&format!("az login --tenant {TENANT}")) && text.contains("do not run az login"), "{text}");
    mode(Some("noext"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "azure_bastion": tunnel})).await;
    assert!(is_error && text.contains("az extension add --name bastion") && text.contains("do not install the extension yourself"), "{text}");
    mode(Some("basic"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "azure_bastion": tunnel})).await;
    assert!(is_error && text.contains("Standard or Premium"), "{text}");
    mode(None);
    assert!(web.mgr.list().is_empty() && fx.audit_records("bastion_forward_opened").is_empty(), "nothing was opened");
    let end = web.mgr.lost().pop().and_then(|i| i.tunnel).and_then(|t| t.end).expect("the failed open is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str()), (true, "bastion_no_native_client"));

    // 2. The panel by its private name, which resolves nowhere here: the forward carries it, the page sees the name.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "name": "ai-grafana", "azure_bastion": tunnel})).await;
    assert!(!is_error, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
    assert_eq!((&v["tunnel"]["kind"], &v["tunnel"]["subscription"], &v["tunnel"]["forward"]), (&json!("azure_bastion"), &json!(SUB), &json!(FORWARD)), "{text}");
    assert_eq!(*asked.lock().unwrap(), [v["tunnel"]["forward"].as_str().unwrap()], "the person was asked where the address leads, once and not for the opens that failed");
    let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-grafana"})).await;
    assert!(!is_error && text.contains("Host: grafana.internal.example.test:3000"), "the page saw the panel's name: {text}");
    let (text, _) = call("tmux_web_sessions", json!({})).await;
    assert!(text.contains("azure_bastion") && text.contains(SUB), "the list names the tunnel: {text}");

    // 3. The sessions panel: the web row names the forward, and the forward has its own tunnel row with the session's name.
    let rows = web_rows_with(&web.mgr, other);
    let page = rows.iter().find(|r| r.name == "ai-grafana").and_then(|r| r.web.clone()).expect("the web row");
    assert_eq!((page.azure_bastion.as_deref(), page.azure_bastion_forward.as_deref(), page.gcp_iap.as_deref(), page.aws_ssm.as_deref(), page.via.as_deref(), page.kubernetes.as_deref()), (Some(SUB), Some(FORWARD), None, None, None, None));
    let tunnels = kube_tunnel_rows(&web.mgr);
    assert_eq!(tunnels.len(), 1, "{tunnels:?}");
    let t = tunnels[0].tunnel.clone().unwrap();
    assert_eq!((tunnels[0].name.as_str(), tunnels[0].target.as_str(), t.kind, t.remote.as_str()), ("ai-grafana", SUB, "azure_bastion", FORWARD));
    let local: u16 = t.local.strip_prefix("127.0.0.1:").and_then(|p| p.parse().ok()).expect("a TCP local end");

    // 4. The knowledge base: the session's host is the subscription's account, its way in a web entry of that record that
    //    names what the core forwards to.
    let src = crate::kb_sources::WebSource(Arc::downgrade(&web.mgr));
    assert!(matches!(src.far_end("ai-grafana"), Some(FarEnd::Record { record, .. }) if record == account.id));
    let way = src.connection("ai-grafana").expect("the way in");
    assert_eq!((way.url.as_deref(), way.azure_bastion.as_deref(), way.gcp_iap.as_deref(), way.via.as_deref()), (Some("http://grafana.internal.example.test:3000"), Some(FORWARD), None, None));
    layer.record_connection(&account, "web", &way).unwrap();
    let entry = kb.access_entries(&account.id, &account.systems, false).into_iter().find(|e| e.protocol == "web").expect("a web entry on the account");
    assert_eq!(entry.azure_bastion.as_deref(), Some(FORWARD));

    // 5. The agent closes the session: the tunnel goes with it, after a termination signal to az.
    let pid = std::fs::read_to_string(state.join("bastion-pid")).unwrap();
    let (text, is_error) = call("tmux_web_close", json!({"session": "ai-grafana"})).await;
    assert!(!is_error, "{text}");
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "the forward's row went");
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err(), "nothing listens on the forward's port");
    assert!(std::fs::read_to_string(state.join("bastion-terminated")).unwrap_or_default().contains(pid.trim()), "az was asked to end");

    // 6. The person's own session through a forward, ended by Disconnect.
    let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
    let b = partnerit_web_tools::WebBastion { subscription: SUB.into(), bastion: "bastion-1".into(), resource_group: "rg-net".into(), target: vm(SUB), port: 3000 };
    let opened = web
        .mgr
        .open_person(partnerit_web_tools::PersonOpen { url: URL.into(), by: "user-test".into(), attempt: attempt.clone(), azure_bastion: Some(b), ..Default::default() })
        .await
        .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
    let until = Instant::now() + Duration::from_secs(30);
    while attempt.state() == partnerit_tool_common::attempt::AttemptState::Running && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(attempt.state(), partnerit_tool_common::attempt::AttemptState::Succeeded, "the person's page loaded through the tunnel");
    let rows = kube_tunnel_rows(&web.mgr);
    assert!(rows.len() == 1 && rows[0].tunnel.as_ref().unwrap().kind == "azure_bastion", "{rows:?}");
    assert!(web.mgr.disconnect_by_user(&opened.session, "user-test").await);
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "Disconnect closed the person's tunnel");

    // 7. A tunnel that dies and cannot be started again ends its session.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "name": "ai-grafana-2", "azure_bastion": tunnel})).await;
    assert!(!is_error, "{text}");
    mode(Some("basic"));
    let pid: i32 = std::fs::read_to_string(state.join("bastion-pid")).unwrap().trim().parse().unwrap();
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(30);
    // Until the session's end is recorded: the browser shows ENDED a moment before the record is written.
    while !fx.audit_records("web_ended").iter().any(|l| l["data"]["session"] == "ai-grafana-2") {
        assert!(Instant::now() < until, "the session did not end with its tunnel");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let end = web.mgr.lost().into_iter().find(|i| i.name == "ai-grafana-2").and_then(|i| i.tunnel).and_then(|t| t.end).expect("the ended session is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str(), end.cause.as_deref()), (false, "restart_failed", Some("bastion_no_native_client")));
    mode(None);
    web.end("core_stopped", "the test ended").await;

    // 8. The audit log: the tunnels' opening and closing, the failures, the session's record names the tunnel, the
    //    agent's calls; nothing of az's output.
    let opened = fx.audit_records("bastion_forward_opened");
    assert_eq!(opened.len(), 3, "{opened:?}");
    let command = format!("az network bastion tunnel --name bastion-1 --resource-group rg-net --target-resource-id {} --resource-port 3000 --port ", vm(SUB));
    assert!(opened.iter().all(|o| o["host"] == json!(account.id) && o["data"]["command"].as_str().unwrap().starts_with(&command)), "{opened:?}");
    assert!(opened.iter().any(|o| o["data"]["by"] == "person" && o["conversation"].is_null()) && opened.iter().any(|o| o["data"]["by"] == "agent" && o["conversation"] == json!(who.as_str())));
    let closed = fx.audit_records("bastion_forward_closed");
    assert_eq!(closed.len(), 3, "{closed:?}");
    assert!(closed.iter().any(|l| l["data"]["reason"].as_str().is_some_and(|r| r.contains("could not be started again"))), "{closed:?}");
    let failed: Vec<String> = fx.audit_records("bastion_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "extension_missing", "bastion_no_native_client"]);
    let web_opened = fx.audit_records("web_opened");
    assert!(web_opened.iter().any(|l| l["data"]["tunnel"] == "azure_bastion" && l["data"]["subscription"] == SUB && l["data"]["forward"] == FORWARD), "{web_opened:?}");
    let calls: Vec<String> = fx.audit_records("tool_call_finished").iter().map(|l| l.to_string()).filter(|l| l.contains("tmux_web_open")).collect();
    assert!(calls.len() >= 9, "the opens are recorded as the agent's calls: {calls:?}");
    let ended = fx.audit_records("web_ended");
    assert!(ended.iter().all(|l| l["data"]["tunnelled"] == true), "{ended:?}");
    assert!(ended.iter().any(|l| l["data"]["code"] == "forward_closed" && l.to_string().contains("the Azure Bastion tunnel ended")), "the session's end names its tunnel: {ended:?}");
    let text = fx.audit_text();
    for never in ["Opening tunnel on port", "Tunnel is ready", "Ctrl + C", "AADSTS70043", "alice@example.test", "misspelled", "SKU must be"] {
        assert!(!text.contains(never), "az's output is not recorded: {never}");
    }
}
