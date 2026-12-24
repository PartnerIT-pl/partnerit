//! The Session Manager port forward the core runs for a web session (job-m9st), with a stand-in for `aws` and its
//! `session-manager-plugin` (`tests/aws-ssm/fake_aws.py`) that relays to a local test server. No AWS account is contacted
//! and no real `aws` runs; every name, id and address is fake. The run through the MCP host and a browser is the services'
//! `web_ssm_tests`.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../../local-owner/tests/common/mod.rs"]
mod foreign;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, AwsSetup, ForwardBy, GcpSetup, KnowledgeLayer, Options, ProfileLink, Settings, SsmRequest};
use partnerit_mcp::{Host, HostConfig};
use partnerit_systems::{CoreRef, Provider, Registry};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONFIG: &str = "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n\n[sso-session corp]\nsso_start_url = https://corp.example.test/start\n\n[profile lab]\nregion = eu-central-1\nsso_account_id = 111122223333\n";
const TARGET: &str = "i-0123456789abcdef0";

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
    for d in ["kb", "registry", "home/.aws", "state"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    std::fs::write(dir.path().join("home/.aws/config"), CONFIG).unwrap();
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb, fx.mgr(), partnerit_systems::AgentRegistry::new(systems), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let served = backend().await;
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/aws-ssm/fake_aws.py");
    let program = dir.path().join("aws");
    std::fs::write(&program, format!("#!/bin/sh\nexec python3 -I '{}' '{}' 127.0.0.1:{served} \"$@\"\n", stand_in.display(), dir.path().join("state").display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = dir.path().join("home");
    let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_aws(AwsSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, config_file: Some(home.join(".aws/config")), credentials_file: Some(home.join(".aws/credentials")), home: Some(home) });
    World { fx, dir, _host: host, layer }
}

fn req(profile: &str, remote_host: Option<&str>) -> SsmRequest {
    SsmRequest { profile: profile.into(), target: TARGET.into(), port: 8080, remote_host: remote_host.map(str::to_string), session: "ai-panel".into() }
}

fn alive(pid: &str) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists() && !std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default().contains(") Z ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_core_forwards_through_a_linked_profile_restarts_it_and_ends_it() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the aws stand-in");
        return;
    }
    let w = world().await;
    let account = w.layer.link_profile(Asker::Person, &ProfileLink { profile: "shop-sso", ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    let who = conv(91);

    // Refusals before anything runs: a malformed id, an unknown profile, a profile that is not linked.
    let bad = SsmRequest { target: "--target=i-1".into(), ..req("shop-sso", None) };
    assert_eq!(w.layer.open_ssm_forward(ForwardBy::Agent(&who), &bad).await.err().unwrap().code, "usage");
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("nope", None)).await.err().unwrap();
    assert!(r.code == "unknown_profile" && r.message.contains("kb_targets") && r.message.contains("Nothing was opened"), "{r:?}");
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("lab", None)).await.err().unwrap();
    assert!(r.code == "not_linked" && r.message.contains("kb_add_cloud_account") && r.message.contains("ask the user"), "{r:?}");
    assert!(!w.path("state/ssm-log").exists(), "nothing was started for a refusal");

    // The forward: aws ssm start-session with the profile, its region and a local port of the core's choice.
    let f = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("shop-sso", None)).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!((f.profile(), f.record(), f.remote()), ("shop-sso", account.id.as_str(), "i-0123456789abcdef0:8080"));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"), "the forward reaches the panel");
    let log = std::fs::read_to_string(w.path("state/ssm-log")).unwrap();
    let want = format!(r#"--target {TARGET} --document-name AWS-StartPortForwardingSession --parameters {{"localPortNumber":["{}"],"portNumber":["8080"]}} --profile shop-sso --region eu-central-1"#, f.local_port());
    // The parameters are JSON, compared as values: the order of their keys depends on the features of serde_json (job-46i1).
    let split = |t: &str| {
        let (head, rest) = t.split_once(" --parameters ").unwrap();
        let (json, tail) = rest.split_once(" --profile ").unwrap();
        (head.to_string(), serde_json::from_str::<serde_json::Value>(json).unwrap(), tail.to_string())
    };
    assert_eq!(split(log.trim()), split(&want));
    let opened = w.audit("ssm_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    let o = &opened[0];
    assert_eq!((&o["data"]["session"], &o["data"]["profile"], &o["data"]["by"], &o["data"]["local_port"], &o["data"]["target"], &o["data"]["document"]), (&"ai-panel".into(), &"shop-sso".into(), &"agent".into(), &f.local_port().into(), &TARGET.into(), &"AWS-StartPortForwardingSession".into()));
    assert!(o["data"]["command"].as_str().unwrap().starts_with("aws ssm start-session --target i-0123456789abcdef0"), "{o}");
    assert_eq!(o["host"].as_str(), Some(account.id.as_str()), "the record names the account: {o}");

    // The CLI ends on its own: the core starts it again on the same port.
    let first = std::fs::read_to_string(w.path("state/ssm-pid")).unwrap();
    unsafe { libc::kill(first.trim().parse().unwrap(), libc::SIGKILL) };
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let now = std::fs::read_to_string(w.path("state/ssm-pid")).unwrap_or_default();
        if now != first && fetch(f.local_port()).await.is_ok_and(|t| t.ends_with("served")) {
            break;
        }
        assert!(Instant::now() < until, "the forward was not started again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(w.audit("ssm_forward_restarted").len(), 1);
    let second = std::fs::read_to_string(w.path("state/ssm-log")).unwrap().lines().nth(1).unwrap().to_string();
    assert!(second.contains(&format!(r#""localPortNumber":["{}"]"#, f.local_port())), "the same local port again: {second}");
    assert!(f.ended().is_none());

    // The session ends: a termination signal first (the plugin ends its session on AWS's side), the CLI ends, the end is
    // recorded once.
    let pid = std::fs::read_to_string(w.path("state/ssm-pid")).unwrap();
    f.close("the web session ended").await;
    f.close("twice").await;
    assert_eq!(f.ended().as_deref(), Some("the web session ended"));
    assert!(fetch(f.local_port()).await.is_err(), "nothing listens any more");
    assert!(!alive(pid.trim()), "the CLI ended");
    assert!(std::fs::read_to_string(w.path("state/ssm-terminated")).unwrap_or_default().contains(pid.trim()), "the plugin was asked to end, not killed");
    let closed = w.audit("ssm_forward_closed");
    assert!(closed.len() == 1 && closed[0]["data"]["reason"] == "the web session ended" && closed[0]["data"]["restarts"] == 1, "{closed:?}");

    // A host the instance reaches: the other document and its `host` parameter.
    let f = w.layer.open_ssm_forward(ForwardBy::Person, &req("shop-sso", Some("internal-lb.example.test"))).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!(f.remote(), "i-0123456789abcdef0/internal-lb.example.test:8080");
    let params: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(w.path("state/ssm-params")).unwrap()).unwrap();
    assert_eq!((&params["document"], &params["parameters"]["host"]), (&"AWS-StartPortForwardingSessionToRemoteHost".into(), &serde_json::json!(["internal-lb.example.test"])));
    assert!(fetch(f.local_port()).await.unwrap().ends_with("served"));
    f.close("the web session ended").await;
    assert!(w.audit("ssm_forward_opened").iter().any(|o| o["data"]["by"] == "person" && o["conversation"].is_null() && o["data"]["remote_host"] == "internal-lb.example.test"));

    // Refusals of a start: an expired SSO login (the person's command, never run), no plugin, an instance that is not
    // connected. Nothing keeps running, each has a failure record, nothing of the CLI's output is recorded.
    w.mode(Some("expired"));
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("shop-sso", None)).await.err().unwrap();
    assert!(r.code == "login_expired" && r.message.contains("aws sso login --profile shop-sso") && r.message.contains("do not run aws sso login"), "{r:?}");
    assert!(!r.message.contains("corp.example"), "{r:?}");
    w.mode(Some("plugin-missing"));
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("shop-sso", None)).await.err().unwrap();
    assert!(r.code == "tool_missing" && r.message.contains("session-manager-plugin") && r.message.contains("Install the Session Manager plugin"), "{r:?}");
    w.mode(Some("not-connected"));
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&who), &req("shop-sso", None)).await.err().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("not connected to Session Manager"), "{r:?}");
    w.mode(None);
    let failed: Vec<String> = w.audit("ssm_forward_failed").iter().map(|f| f["data"]["reason"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(failed, ["login_expired", "plugin_missing", "target_not_connected"]);
    let text = w.fx.audit_text();
    for never in ["SessionId", "alice-0123456789abcdef0", "Error loading SSO Token", "SessionManagerPlugin is not found", "Waiting for connections"] {
        assert!(!text.contains(never), "the CLI's output is not recorded: {never}");
    }
    assert!(!std::fs::read_to_string(w.path("state/log")).unwrap().contains("sso login"), "PartnerIT never logs in");
}

/// job-ngw7: a linked binding of another provider whose profile is the same text is never taken for an AWS profile. A
/// Google Cloud project `shop-example-123` is linked; an `aws_ssm` forward naming that text is refused as an unknown AWS
/// profile, and no `aws` runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_google_cloud_project_of_the_same_name_is_no_aws_profile() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the stand-ins");
        return;
    }
    const PROJECT: &str = "shop-example-123";
    let w = world().await;
    let gcloud_dir = w.path("home/.config/gcloud");
    std::fs::create_dir_all(gcloud_dir.join("configurations")).unwrap();
    std::fs::write(gcloud_dir.join("active_config"), "prod\n").unwrap();
    std::fs::write(gcloud_dir.join("configurations/config_prod"), format!("[core]\naccount = alice@example.test\nproject = {PROJECT}\n")).unwrap();
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/gcp-iap/fake_gcloud.py");
    let gcloud = w.path("gcloud");
    std::fs::write(&gcloud, format!("#!/bin/sh\nexec python3 -I '{}' '{}' 127.0.0.1:9 \"$@\"\n", stand_in.display(), w.path("state").display())).unwrap();
    std::fs::set_permissions(&gcloud, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = w.path("home");
    let env = partnerit_kb::gcp::GCLOUD_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_gcp(GcpSetup { program: LocalProgram { program: gcloud.into(), env, directory: Some(home.clone()) }, config_dir: Some(gcloud_dir), active: None, home: Some(home) });
    w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Gcp), profile: PROJECT, ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}"));
    assert!(w.layer.linked_profiles().iter().any(|l| l.provider == "gcp" && l.profile == PROJECT), "the project is linked");
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&conv(92)), &req(PROJECT, None)).await.err().expect("refused");
    assert_eq!(r.code, "unknown_profile", "{r:?}");
    assert!(!w.path("state/ssm-log").exists(), "no aws ran with the project as its profile");
    assert!(w.audit("ssm_forward_opened").is_empty());
}

/// An entry an agent wrote says what the agent thinks; a forward goes only through a profile that this core checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_profile_that_only_an_agent_linked_carries_no_forward() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the aws stand-in");
        return;
    }
    let w = world().await;
    let account = w.layer.link_profile(Asker::Person, &ProfileLink { profile: "shop-sso", ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}")).record;
    let (core, config) = (w.layer.core_label().0, "~/.aws/config");
    let id = partnerit_kb::binding_id(&core, config, "lab");
    let write = |key: String, value: String| {
        let args = serde_json::json!({"host": account.id, "subject": "service", "key": key, "value": value, "basis": "a test", "protocol": "other"});
        let host = w._host.clone();
        async move {
            let (text, is_error) = host.call_tool_direct(&conv(93), partnerit_mcp::CliKind::Claude, "kb_fact", args.as_object().cloned()).await;
            assert!(!is_error, "{text}");
        }
    };
    for (field, value) in [("core", core.as_str()), ("config", config), ("profile", "lab")] {
        write(format!("access.cloud[{id}].{field}"), value.into()).await;
    }
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&conv(93)), &req("lab", None)).await.err().expect("refused");
    assert!(r.code == "not_linked" && r.message.contains("kb_add_cloud_account"), "{r:?}");
    assert!(!w.path("state/ssm-log").exists(), "no aws ran");
    // A region an agent suggests for the checked profile does not end its link.
    let own = w.layer.linked_profiles().into_iter().find(|l| l.profile == "shop-sso").unwrap().binding;
    write(format!("access.cloud[{own}].region"), "eu-west-1".into()).await;
    assert!(w.layer.linked_profiles().iter().any(|l| l.profile == "shop-sso" && l.state.as_deref() == Some("ok")));
}

/// Another account of this computer takes the local port between the core's choice and the CLI's `listen` (job-2hcv).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_forward_whose_port_another_account_took_is_not_handed_out() {
    let Some(mut other) = foreign::Foreign::start("ssm") else { return };
    let w = world().await;
    w.layer.link_profile(Asker::Person, &ProfileLink { profile: "shop-sso", ..ProfileLink::default() }).await.unwrap_or_else(|r| panic!("{r:?}"));
    w.mode(Some("taken"));
    let log = w.path("state/ssm-log");
    let taker = std::thread::spawn(move || {
        for _ in 0..200 {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if let Some((_, rest)) = text.lines().next_back().and_then(|l| l.split_once("\"localPortNumber\":[\"")) {
                other.listen(rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap());
                return other;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("aws was not started");
    });
    let r = w.layer.open_ssm_forward(ForwardBy::Agent(&conv(97)), &req("shop-sso", None)).await.err().expect("the port is another account's");
    let _other = taker.join().unwrap();
    assert!(r.code == "forward_failed" && r.message.contains("user id 12345") && r.message.contains("Nothing was opened"), "{r:?}");
    let failed = w.audit("ssm_forward_failed");
    assert!(failed.len() == 1 && failed[0]["data"]["reason"] == "port_taken", "{failed:?}");
    assert!(w.audit("ssm_forward_opened").is_empty());
    let pid = std::fs::read_to_string(w.path("state/ssm-log").with_file_name("ssm-pid")).unwrap();
    assert!(!alive(pid.trim()), "aws ended");
}
