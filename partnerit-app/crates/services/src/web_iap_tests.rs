//! A web session to a panel on a private Compute Engine instance end to end (job-3ie8), as an agent opens it:
//! `tmux_web_open` with `gcp_iap` through the MCP host, the knowledge layer's IAP TCP forward in a linked Google Cloud
//! project, the core's browser with the panel's real name. `gcloud` is a stand-in (`tests/gcp-iap/fake_gcloud.py`) that
//! relays to a test server of this process: no Google Cloud project is contacted and no real `gcloud` runs. Prints SKIP
//! without a browser or python3. All names, ids, addresses and values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use crate::sessions::{kube_tunnel_rows, web_rows_with, HolderView};
use common::*;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_identity::ConversationId;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, FarEnd, GcpSetup, Options, ProfileLink, SessionSource, Settings};
use partnerit_systems::{CoreRef, Provider, Registry};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const URL: &str = "http://grafana.internal.example.test:3000/";
const PROJECT: &str = "shop-example-123";
const OTHER: &str = "lab-example-456";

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
fn a_panel_on_a_private_google_cloud_instance_through_a_stand_in_iap() {
    if let Err(e) = partnerit_web::find_browser(None) {
        println!("SKIP: no browser: {e}");
        return;
    }
    if Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the gcloud stand-in");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
    rt.block_on(run());
}

async fn run() {
    let dir = tempfile::tempdir().unwrap();
    let backend = host_echo().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/gcp-iap/fake_gcloud.py");
    let state = dir.path().join("state");
    let home = dir.path().join("home");
    let gcloud_dir = home.join(".config/gcloud");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(gcloud_dir.join("configurations")).unwrap();
    std::fs::write(gcloud_dir.join("active_config"), "prod\n").unwrap();
    std::fs::write(gcloud_dir.join("configurations/config_prod"), format!("[core]\naccount = alice@example.test\nproject = {PROJECT}\n")).unwrap();
    std::fs::write(gcloud_dir.join("configurations/config_lab"), format!("[core]\naccount = alice@example.test\nproject = {OTHER}\n")).unwrap();
    let program = dir.path().join("bin/gcloud");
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
    let env = partnerit_feed::partnerit_kb::gcp::GCLOUD_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_gcp(GcpSetup { program: LocalProgram { program: program.clone().into(), env, directory: Some(home.clone()) }, config_dir: Some(gcloud_dir.clone()), active: None, home: Some(home.clone()) });
    // The project's account and this core's link, as a link by the person leaves them (the stand-in describes the project).
    let account = layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Gcp), profile: PROJECT, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    assert_eq!(layer.linked_profiles().len(), 1, "the project is linked");

    let tmp = tempfile::tempdir().unwrap();
    let st = crate::web::settings(&tmp.path().join("run"), &tmp.path().join("data"), Some("user-test".into()));
    let (web, asked) = crate::web_prompts::allowing_tunnel_ends(fx.audit.clone(), st);
    assert!(web.mgr.set_iap_tunnels(crate::web_iap::forwards(&layer, &crate::tunnel_watch::TunnelWatch::on(&fx.audit))));
    partnerit_web_tools::register_tools(host.registry(), &web.mgr).unwrap();
    let who = ConversationId::native("test-web-iap-a").unwrap();
    let call = |tool: &'static str, args: serde_json::Value| {
        let (host, who) = (&host, &who);
        async move { host.call_tool_direct(who, partnerit_mcp::CliKind::Claude, tool, args.as_object().cloned()).await }
    };
    let iap = json!({"project": PROJECT, "zone": "europe-west1-b", "instance": "grafana-1", "port": 3000});

    // 1. Refusals before a forward runs: a project that is not linked, two ways at once, a malformed zone; then an
    //    expired login, a refused IAP permission and a missing firewall rule, which gcloud reports.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "gcp_iap": {"project": OTHER, "zone": "europe-west1-b", "instance": "grafana-1", "port": 3000}})).await;
    assert!(is_error && text.contains("Nothing was opened") && text.contains("kb_add_cloud_account"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "gcp_iap": iap, "aws_ssm": {"profile": "p", "target": "i-0123456789abcdef0", "port": 80}})).await;
    assert!(is_error && text.contains("`gcp_iap`") && text.contains("Give only the one"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "gcp_iap": {"project": PROJECT, "zone": "europe-west1", "instance": "grafana-1", "port": 3000}})).await;
    assert!(is_error && text.contains("zone"), "{text}");
    mode(Some("expired"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "gcp_iap": iap})).await;
    assert!(is_error && text.contains("gcloud auth login") && text.contains("do not run gcloud auth login"), "{text}");
    mode(Some("denied"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "gcp_iap": iap})).await;
    assert!(is_error && text.contains("roles/iap.tunnelResourceAccessor"), "{text}");
    mode(Some("firewall"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "gcp_iap": iap})).await;
    assert!(is_error && text.contains("35.235.240.0/20"), "{text}");
    mode(None);
    assert!(web.mgr.list().is_empty() && fx.audit_records("iap_forward_opened").is_empty(), "nothing was opened");
    let end = web.mgr.lost().pop().and_then(|i| i.tunnel).and_then(|t| t.end).expect("the failed open is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str()), (true, "iap_backend_unreachable"));

    // 2. The panel by its private name, which resolves nowhere here: the forward carries it, the page sees the name.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "name": "ai-grafana", "gcp_iap": iap})).await;
    assert!(!is_error, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
    assert_eq!((&v["tunnel"]["kind"], &v["tunnel"]["project"], &v["tunnel"]["forward"]), (&json!("gcp_iap"), &json!(PROJECT), &json!("europe-west1-b/grafana-1:3000")), "{text}");
    assert_eq!(*asked.lock().unwrap(), [v["tunnel"]["forward"].as_str().unwrap()], "the person was asked where the address leads, once and not for the opens that failed");
    let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-grafana"})).await;
    assert!(!is_error && text.contains("Host: grafana.internal.example.test:3000"), "the page saw the panel's name: {text}");
    let (text, _) = call("tmux_web_sessions", json!({})).await;
    assert!(text.contains("gcp_iap") && text.contains(PROJECT), "the list names the forward: {text}");

    // 3. The sessions panel: the web row names the forward, and the forward has its own tunnel row with the session's name.
    let rows = web_rows_with(&web.mgr, other);
    let page = rows.iter().find(|r| r.name == "ai-grafana").and_then(|r| r.web.clone()).expect("the web row");
    assert_eq!((page.gcp_iap.as_deref(), page.gcp_iap_forward.as_deref(), page.aws_ssm.as_deref(), page.via.as_deref(), page.kubernetes.as_deref()), (Some(PROJECT), Some("europe-west1-b/grafana-1:3000"), None, None, None));
    let tunnels = kube_tunnel_rows(&web.mgr);
    assert_eq!(tunnels.len(), 1, "{tunnels:?}");
    let t = tunnels[0].tunnel.clone().unwrap();
    assert_eq!((tunnels[0].name.as_str(), tunnels[0].target.as_str(), t.kind, t.remote.as_str()), ("ai-grafana", PROJECT, "gcp_iap", "europe-west1-b/grafana-1:3000"));
    let local: u16 = t.local.strip_prefix("127.0.0.1:").and_then(|p| p.parse().ok()).expect("a TCP local end");

    // 4. The knowledge base: the session's host is the project's account, its way in a web entry of that record that
    //    names what the core forwards to.
    let src = crate::kb_sources::WebSource(Arc::downgrade(&web.mgr));
    assert!(matches!(src.far_end("ai-grafana"), Some(FarEnd::Record { record, .. }) if record == account.id));
    let way = src.connection("ai-grafana").expect("the way in");
    assert_eq!((way.url.as_deref(), way.gcp_iap.as_deref(), way.aws_ssm.as_deref(), way.via.as_deref()), (Some("http://grafana.internal.example.test:3000"), Some("europe-west1-b/grafana-1:3000"), None, None));
    layer.record_connection(&account, "web", &way).unwrap();
    let entry = kb.access_entries(&account.id, &account.systems, false).into_iter().find(|e| e.protocol == "web").expect("a web entry on the account");
    assert_eq!(entry.gcp_iap.as_deref(), Some("europe-west1-b/grafana-1:3000"));

    // 5. The agent closes the session: the forward goes with it, after a termination signal to gcloud.
    let pid = std::fs::read_to_string(state.join("iap-pid")).unwrap();
    let (text, is_error) = call("tmux_web_close", json!({"session": "ai-grafana"})).await;
    assert!(!is_error, "{text}");
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "the forward's row went");
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err(), "nothing listens on the forward's port");
    assert!(std::fs::read_to_string(state.join("iap-terminated")).unwrap_or_default().contains(pid.trim()), "gcloud was asked to end");

    // 6. The person's own session through a forward, ended by Disconnect.
    let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
    let i = partnerit_web_tools::WebIap { project: PROJECT.into(), zone: "europe-west1-b".into(), instance: "grafana-1".into(), port: 3000 };
    let opened = web
        .mgr
        .open_person(partnerit_web_tools::PersonOpen { url: URL.into(), by: "user-test".into(), attempt: attempt.clone(), gcp_iap: Some(i), ..Default::default() })
        .await
        .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
    let until = Instant::now() + Duration::from_secs(30);
    while attempt.state() == partnerit_tool_common::attempt::AttemptState::Running && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(attempt.state(), partnerit_tool_common::attempt::AttemptState::Succeeded, "the person's page loaded through the forward");
    let rows = kube_tunnel_rows(&web.mgr);
    assert!(rows.len() == 1 && rows[0].tunnel.as_ref().unwrap().kind == "gcp_iap", "{rows:?}");
    assert!(web.mgr.disconnect_by_user(&opened.session, "user-test").await);
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "Disconnect closed the person's forward");

    // 7. A forward that dies and cannot be started again ends its session.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the dashboards", "name": "ai-grafana-2", "gcp_iap": iap})).await;
    assert!(!is_error, "{text}");
    mode(Some("firewall"));
    let pid: i32 = std::fs::read_to_string(state.join("iap-pid")).unwrap().trim().parse().unwrap();
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(30);
    // Until the session's end is recorded: the browser shows ENDED a moment before the record is written.
    while !fx.audit_records("web_ended").iter().any(|l| l["data"]["session"] == "ai-grafana-2") {
        assert!(Instant::now() < until, "the session did not end with its forward");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let end = web.mgr.lost().into_iter().find(|i| i.name == "ai-grafana-2").and_then(|i| i.tunnel).and_then(|t| t.end).expect("the ended session is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str(), end.cause.as_deref()), (false, "restart_failed", Some("iap_backend_unreachable")));
    mode(None);
    web.end("core_stopped", "the test ended").await;

    // 8. The audit log: the forwards' opening and closing, the failures, the session's record names the forward, the
    //    agent's calls; nothing of gcloud's output.
    let opened = fx.audit_records("iap_forward_opened");
    assert_eq!(opened.len(), 3, "{opened:?}");
    assert!(opened.iter().all(|o| o["host"] == json!(account.id) && o["data"]["command"].as_str().unwrap().starts_with("gcloud compute start-iap-tunnel grafana-1 3000 --local-host-port=127.0.0.1:")), "{opened:?}");
    assert!(opened.iter().any(|o| o["data"]["by"] == "person" && o["conversation"].is_null()) && opened.iter().any(|o| o["data"]["by"] == "agent" && o["conversation"] == json!(who.as_str())));
    let closed = fx.audit_records("iap_forward_closed");
    assert_eq!(closed.len(), 3, "{closed:?}");
    assert!(closed.iter().any(|l| l["data"]["reason"].as_str().is_some_and(|r| r.contains("could not be started again"))), "{closed:?}");
    let failed: Vec<String> = fx.audit_records("iap_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "iap_not_allowed", "iap_backend_unreachable"]);
    let web_opened = fx.audit_records("web_opened");
    assert!(web_opened.iter().any(|l| l["data"]["tunnel"] == "gcp_iap" && l["data"]["project"] == PROJECT && l["data"]["forward"] == "europe-west1-b/grafana-1:3000"), "{web_opened:?}");
    let calls: Vec<String> = fx.audit_records("tool_call_finished").iter().map(|l| l.to_string()).filter(|l| l.contains("tmux_web_open")).collect();
    assert!(calls.len() >= 7, "the opens are recorded as the agent's calls: {calls:?}");
    let ended = fx.audit_records("web_ended");
    assert!(ended.iter().all(|l| l["data"]["tunnelled"] == true), "{ended:?}");
    assert!(ended.iter().any(|l| l["data"]["code"] == "forward_closed" && l.to_string().contains("the IAP TCP forward ended")), "the session's end names its forward: {ended:?}");
    let text = fx.audit_text();
    for never in ["Testing if tunnel connection works", "Listening on port", "Reauthentication failed", "alice@example.test", "[4033", "[4003", "Server shutdown complete"] {
        assert!(!text.contains(never), "gcloud's output is not recorded: {never}");
    }
}
