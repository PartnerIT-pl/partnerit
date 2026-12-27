//! A web session to a panel on a private AWS host end to end (job-m9st), as an agent opens it: `tmux_web_open` with
//! `aws_ssm` through the MCP host, the knowledge layer's Session Manager port forward with a linked AWS profile, the core's
//! browser with the panel's real name. `aws` and its `session-manager-plugin` are a stand-in
//! (`tests/aws-ssm/fake_aws.py`) that relays to a test server of this process: no AWS account is contacted and no real
//! `aws` runs. Prints SKIP without a browser or python3. All names, ids, addresses and values are fake.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use crate::sessions::{kube_tunnel_rows, web_rows_with, HolderView};
use common::*;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_identity::ConversationId;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, AwsSetup, FarEnd, Options, ProfileLink, SessionSource, Settings};
use partnerit_systems::{CoreRef, Registry};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const URL: &str = "http://panel.internal.example.test/";
const TARGET: &str = "i-0123456789abcdef0";
const CONFIG: &str = "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n\n[sso-session corp]\nsso_start_url = https://corp.example.test/start\n\n[profile lab]\nregion = eu-central-1\nsso_account_id = 111122223333\n";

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
fn a_panel_on_a_private_aws_host_through_a_stand_in_session_manager() {
    if let Err(e) = partnerit_web::find_browser(None) {
        println!("SKIP: no browser: {e}");
        return;
    }
    if Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the aws stand-in");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
    rt.block_on(run());
}

async fn run() {
    let dir = tempfile::tempdir().unwrap();
    let backend = host_echo().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/aws-ssm/fake_aws.py");
    let state = dir.path().join("state");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(home.join(".aws")).unwrap();
    std::fs::write(home.join(".aws/config"), CONFIG).unwrap();
    let program = dir.path().join("bin/aws");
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
    let env = partnerit_feed::partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_aws(AwsSetup { program: LocalProgram { program: program.clone().into(), env, directory: Some(home.clone()) }, config_file: Some(home.join(".aws/config")), credentials_file: Some(home.join(".aws/credentials")), home: Some(home.clone()) });
    // The account and this core's linked profile, as a link by the person leaves them (the stand-in answers the identity).
    let account = layer.link_profile(Asker::Person, &ProfileLink { profile: "shop-sso", ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    assert_eq!(layer.linked_profiles().len(), 1, "the profile is linked");

    let tmp = tempfile::tempdir().unwrap();
    let st = crate::web::settings(&tmp.path().join("run"), &tmp.path().join("data"), Some("user-test".into()));
    let (web, asked) = crate::web_prompts::allowing_tunnel_ends(fx.audit.clone(), st);
    assert!(web.mgr.set_ssm_tunnels(crate::web_ssm::forwards(&layer, &crate::tunnel_watch::TunnelWatch::on(&fx.audit))));
    partnerit_web_tools::register_tools(host.registry(), &web.mgr).unwrap();
    let who = ConversationId::native("test-web-ssm-a").unwrap();
    let call = |tool: &'static str, args: serde_json::Value| {
        let (host, who) = (&host, &who);
        async move { host.call_tool_direct(who, partnerit_mcp::CliKind::Claude, tool, args.as_object().cloned()).await }
    };
    let ssm = json!({"profile": "shop-sso", "target": TARGET, "port": 8080});

    // 1. Refusals before a forward runs: a profile that is not linked, two ways at once, a malformed id; then an expired
    //    SSO login and a missing plugin, which the CLI reports.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the panel", "aws_ssm": {"profile": "lab", "target": TARGET, "port": 8080}})).await;
    assert!(is_error && text.contains("Nothing was opened") && text.contains("kb_add_cloud_account"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "aws_ssm": ssm, "via": {"target": "tester@bastion.example.test"}})).await;
    assert!(is_error && text.contains("`aws_ssm`") && text.contains("Give only the one"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "aws_ssm": {"profile": "shop-sso", "target": "web-01", "port": 8080}})).await;
    assert!(is_error && text.contains("instance id"), "{text}");
    mode(Some("expired"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the panel", "aws_ssm": ssm})).await;
    assert!(is_error && text.contains("aws sso login --profile shop-sso") && text.contains("do not run aws sso login"), "{text}");
    mode(Some("plugin-missing"));
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the panel", "aws_ssm": ssm})).await;
    assert!(is_error && text.contains("session-manager-plugin"), "{text}");
    mode(None);
    assert!(web.mgr.list().is_empty() && fx.audit_records("ssm_forward_opened").is_empty(), "nothing was opened");
    let end = web.mgr.lost().pop().and_then(|i| i.tunnel).and_then(|t| t.end).expect("the failed open is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str()), (true, "plugin_missing"));

    // 2. The panel by its private name, which resolves nowhere here: the forward carries it, the page sees the name.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the panel", "name": "ai-panel", "aws_ssm": ssm})).await;
    assert!(!is_error, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
    assert_eq!((&v["tunnel"]["kind"], &v["tunnel"]["profile"], &v["tunnel"]["forward"]), (&json!("aws_ssm"), &json!("shop-sso"), &json!("i-0123456789abcdef0:8080")), "{text}");
    assert_eq!(*asked.lock().unwrap(), [v["tunnel"]["forward"].as_str().unwrap()], "the person was asked where the address leads, once and not for the opens that failed");
    let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-panel"})).await;
    assert!(!is_error && text.contains("Host: panel.internal.example.test"), "the page saw the panel's name: {text}");
    let (text, _) = call("tmux_web_sessions", json!({})).await;
    assert!(text.contains("aws_ssm") && text.contains("shop-sso"), "the list names the forward: {text}");

    // 3. The sessions panel: the web row names the forward, and the forward has its own tunnel row with the session's name.
    let rows = web_rows_with(&web.mgr, other);
    let page = rows.iter().find(|r| r.name == "ai-panel").and_then(|r| r.web.clone()).expect("the web row");
    assert_eq!((page.aws_ssm.as_deref(), page.aws_ssm_forward.as_deref(), page.via.as_deref(), page.kubernetes.as_deref()), (Some("shop-sso"), Some("i-0123456789abcdef0:8080"), None, None));
    let tunnels = kube_tunnel_rows(&web.mgr);
    assert_eq!(tunnels.len(), 1, "{tunnels:?}");
    let t = tunnels[0].tunnel.clone().unwrap();
    assert_eq!((tunnels[0].name.as_str(), tunnels[0].target.as_str(), t.kind, t.remote.as_str()), ("ai-panel", "shop-sso", "aws_ssm", "i-0123456789abcdef0:8080"));
    let local: u16 = t.local.strip_prefix("127.0.0.1:").and_then(|p| p.parse().ok()).expect("a TCP local end");

    // 4. The knowledge base: the session's host is the account, its way in a web entry of the account's record that names
    //    what the core forwards to.
    let src = crate::kb_sources::WebSource(Arc::downgrade(&web.mgr));
    assert!(matches!(src.far_end("ai-panel"), Some(FarEnd::Record { record, .. }) if record == account.id));
    let way = src.connection("ai-panel").expect("the way in");
    assert_eq!((way.url.as_deref(), way.aws_ssm.as_deref(), way.via.as_deref(), way.kubernetes.as_deref()), (Some("http://panel.internal.example.test"), Some("i-0123456789abcdef0:8080"), None, None));
    layer.record_connection(&account, "web", &way).unwrap();
    let entry = kb.access_entries(&account.id, &account.systems, false).into_iter().find(|e| e.protocol == "web").expect("a web entry on the account");
    assert_eq!(entry.aws_ssm.as_deref(), Some("i-0123456789abcdef0:8080"));

    // 5. The agent closes the session: the forward goes with it, after asking the plugin to end its session.
    let pid = std::fs::read_to_string(state.join("ssm-pid")).unwrap();
    let (text, is_error) = call("tmux_web_close", json!({"session": "ai-panel"})).await;
    assert!(!is_error, "{text}");
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "the forward's row went");
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err(), "nothing listens on the forward's port");
    assert!(std::fs::read_to_string(state.join("ssm-terminated")).unwrap_or_default().contains(pid.trim()), "the plugin was asked to end its session");

    // 6. The person's own session through a forward to a host the instance reaches, ended by Disconnect.
    let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
    let s = partnerit_web_tools::WebSsm { profile: "shop-sso".into(), target: TARGET.into(), port: 443, remote_host: Some("internal-lb.example.test".into()) };
    let opened = web
        .mgr
        .open_person(partnerit_web_tools::PersonOpen { url: URL.into(), by: "user-test".into(), attempt: attempt.clone(), aws_ssm: Some(s), ..Default::default() })
        .await
        .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
    let until = Instant::now() + Duration::from_secs(30);
    while attempt.state() == partnerit_tool_common::attempt::AttemptState::Running && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(attempt.state(), partnerit_tool_common::attempt::AttemptState::Succeeded, "the person's page loaded through the forward");
    let rows = kube_tunnel_rows(&web.mgr);
    assert!(rows.len() == 1 && rows[0].tunnel.as_ref().unwrap().remote == "i-0123456789abcdef0/internal-lb.example.test:443", "{rows:?}");
    assert!(web.mgr.disconnect_by_user(&opened.session, "user-test").await);
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "Disconnect closed the person's forward");

    // 7. A forward that dies and cannot be started again ends its session.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the panel", "name": "ai-panel-2", "aws_ssm": ssm})).await;
    assert!(!is_error, "{text}");
    mode(Some("not-connected"));
    let pid: i32 = std::fs::read_to_string(state.join("ssm-pid")).unwrap().trim().parse().unwrap();
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(30);
    // Until the session's end is recorded: the browser shows ENDED a moment before the record is written.
    while !fx.audit_records("web_ended").iter().any(|l| l["data"]["session"] == "ai-panel-2") {
        assert!(Instant::now() < until, "the session did not end with its forward");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let end = web.mgr.lost().into_iter().find(|i| i.name == "ai-panel-2").and_then(|i| i.tunnel).and_then(|t| t.end).expect("the ended session is kept for its row (job-kti1)");
    assert_eq!((end.failed, end.code.as_str(), end.cause.as_deref()), (false, "restart_failed", Some("target_not_connected")));
    mode(None);
    web.end("core_stopped", "the test ended").await;

    // 8. The audit log: the forwards' opening and closing, the failures, the session's record names the forward, the
    //    agent's calls; nothing of the CLI's or the plugin's output.
    let opened = fx.audit_records("ssm_forward_opened");
    assert_eq!(opened.len(), 3, "{opened:?}");
    assert!(opened.iter().all(|o| o["host"] == json!(account.id) && o["data"]["command"].as_str().unwrap().starts_with("aws ssm start-session --target i-0123456789abcdef0 --document-name AWS-StartPortForwardingSession")), "{opened:?}");
    assert!(opened.iter().any(|o| o["data"]["by"] == "person" && o["data"]["document"] == "AWS-StartPortForwardingSessionToRemoteHost") && opened.iter().any(|o| o["data"]["by"] == "agent" && o["conversation"] == json!(who.as_str())));
    let closed = fx.audit_records("ssm_forward_closed");
    assert_eq!(closed.len(), 3, "{closed:?}");
    assert!(closed.iter().any(|l| l["data"]["reason"].as_str().is_some_and(|r| r.contains("could not be started again"))), "{closed:?}");
    let failed: Vec<String> = fx.audit_records("ssm_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "plugin_missing"]);
    let web_opened = fx.audit_records("web_opened");
    assert!(web_opened.iter().any(|l| l["data"]["tunnel"] == "aws_ssm" && l["data"]["profile"] == "shop-sso" && l["data"]["forward"] == "i-0123456789abcdef0:8080"), "{web_opened:?}");
    let calls: Vec<String> = fx.audit_records("tool_call_finished").iter().map(|l| l.to_string()).filter(|l| l.contains("tmux_web_open")).collect();
    assert!(calls.len() >= 6, "the opens are recorded as the agent's calls: {calls:?}");
    let ended = fx.audit_records("web_ended");
    assert!(ended.iter().all(|l| l["data"]["tunnelled"] == true), "{ended:?}");
    assert!(ended.iter().any(|l| l["data"]["code"] == "forward_closed" && l.to_string().contains("the Session Manager port forward ended")), "the session's end names its forward: {ended:?}");
    let text = fx.audit_text();
    for never in ["SessionId", "alice-0123456789abcdef0", "Error loading SSO Token", "SessionManagerPlugin is not found", "Waiting for connections"] {
        assert!(!text.contains(never), "the CLI's output is not recorded: {never}");
    }
}
