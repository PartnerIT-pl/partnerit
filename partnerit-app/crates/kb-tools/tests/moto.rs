//! The collection of an AWS account against an emulated AWS (job-iwj4.10): moto in a local container, and the real AWS CLI in
//! a second container that shares its network, through a wrapper `aws` in the test's directory.
//!
//! It is `#[ignore]`d, because it needs Docker and starts two kinds of containers:
//! `cargo test -p partnerit-kb-tools --test moto -- --ignored --nocapture`. It prints SKIPPED without Docker, `curl` or the images
//! (`docker pull motoserver/moto:5.2.7 amazon/aws-cli:2.44.1`; the test downloads nothing). Moto runs with 512 MiB and publishes its
//! port on 127.0.0.1 only; it is removed at the end, also after a failure. The test proves with moto's own record of requests
//! that the core made no call other than the five reads of the design. All names, accounts and keys are fake (the key pair is the
//! example of the AWS documentation).
#![cfg(target_os = "linux")]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, AccountRequest, Asker, AwsSetup, Options, ProfileLink, Settings, Status};
use partnerit_mcp::{Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{ClusterAddition, ClusterEvidence, CoreRef, PlacementScope, Registry};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MOTO: &str = "motoserver/moto:5.2.7";
const CLI: &str = "amazon/aws-cli:2.44.1";
const SECRET_KEY: &str = "fake-secret-for-the-moto-test-only-000000";

struct NoIncidents;
impl IncidentSink for NoIncidents {
    fn record(&self, i: Incident) {
        panic!("a secret was found in an output: {}", i.rule);
    }
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-fv", &self.0]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

impl Container {
    fn port(&self) -> String {
        let o = Command::new("docker").args(["port", &self.0, "5000/tcp"]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or_default().rsplit(':').next().unwrap_or_default().to_string()
    }

    /// A request to moto's own interface; the body of the answer.
    fn api(&self, method: &str, path: &str) -> String {
        let o = Command::new("curl").args(["-s", "-X", method, &format!("http://127.0.0.1:{}{path}", self.port())]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// What the core asked moto, as `METHOD path` or `POST <Action>`.
    fn calls(&self) -> BTreeSet<String> {
        self.api("GET", "/moto-api/recorder/download-recording")
            .lines()
            .filter(|l| l.starts_with('{'))
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let method = v["method"].as_str().unwrap();
                let path = v["url"].as_str().unwrap().splitn(4, '/').nth(3).map(|p| format!("/{p}")).unwrap_or_else(|| "/".into());
                if method != "POST" {
                    return format!("{method} {path}");
                }
                let body = unbase64(v["body"].as_str().unwrap_or_default());
                let body = String::from_utf8_lossy(&body).into_owned();
                let target = v["headers"]["X-Amz-Target"].as_str().map(str::to_string);
                match (target, body.split('&').find_map(|p| p.strip_prefix("Action="))) {
                    (Some(t), _) => format!("POST {t}"),
                    (None, Some(a)) => format!("POST Action={a}"),
                    _ => format!("POST {path}"),
                }
            })
            .collect()
    }
}

/// Standard base64, as moto's recorder writes the body of a request (the test adds no dependency for it).
fn unbase64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0);
    for c in text.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    out
}

fn start(dir: &Path) -> Option<Container> {
    let quiet = |p: &str, args: &[&str]| Command::new(p).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    if !quiet("docker", &["info"]) || !quiet("curl", &["--version"]) {
        eprintln!("SKIPPED: Docker or curl is not available");
        return None;
    }
    for image in [MOTO, CLI] {
        if !quiet("docker", &["image", "inspect", image]) {
            eprintln!("SKIPPED: the image is missing: docker pull {image}");
            return None;
        }
    }
    let name = format!("partnerit-moto-{}", std::process::id());
    let c = Container(name.clone());
    let o = Command::new("docker").args(["run", "-d", "--name", &name, "--memory", "512m", "--memory-swap", "512m", "-p", "127.0.0.1::5000", "-e", "MOTO_ACCOUNT_ID=111122223333", MOTO]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let until = Instant::now() + Duration::from_secs(60);
    while !c.api("GET", "/moto-api/").contains("<") {
        assert!(Instant::now() < until, "moto did not start");
        std::thread::sleep(Duration::from_millis(500));
    }
    let d = dir.display();
    std::fs::write(dir.join("config"), "[profile shop]\nregion = eu-central-1\n").unwrap();
    std::fs::write(dir.join("credentials"), format!("[shop]\naws_access_key_id = FAKEFAKEFAKEFAKEFAKE\naws_secret_access_key = {SECRET_KEY}\n")).unwrap();
    let wrapper = dir.join("aws");
    std::fs::write(
        &wrapper,
        format!("#!/bin/sh\nexec docker run --rm -i --memory 256m --network container:{name} -e AWS_ENDPOINT_URL=http://127.0.0.1:5000 -e AWS_MAX_ATTEMPTS=2 -e AWS_CONFIG_FILE=/aws/config -e AWS_SHARED_CREDENTIALS_FILE=/aws/credentials -v {d}:/aws:ro {CLI} \"$@\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    Some(c)
}

fn admin(dir: &Path, args: &[&str]) -> String {
    let o = Command::new(dir.join("aws")).args(args).args(["--profile", "shop", "--output", "json", "--no-cli-pager"]).output().unwrap();
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts moto and AWS CLI containers; run with --ignored"]
async fn an_account_is_linked_and_collected_with_reads_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let Some(moto) = start(dir.path()) else { return };
    let d = dir.path();
    admin(d, &["iam", "create-account-alias", "--account-alias", "shop-prod"]);
    admin(d, &["s3api", "create-bucket", "--bucket", "shop-assets-example", "--create-bucket-configuration", "LocationConstraint=eu-central-1"]);
    admin(d, &["s3api", "put-bucket-tagging", "--bucket", "shop-assets-example", "--tagging", "TagSet=[{Key=Project,Value=shop-example},{Key=Env,Value=prod}]"]);
    admin(d, &["s3api", "create-bucket", "--bucket", "other-example", "--create-bucket-configuration", "LocationConstraint=eu-central-1"]);
    admin(d, &["s3api", "put-bucket-tagging", "--bucket", "other-example", "--tagging", "TagSet=[{Key=Project,Value=other}]"]);
    let created = admin(d, &["eks", "create-cluster", "--name", "prod-eu", "--role-arn", "arn:aws:iam::111122223333:role/eks", "--resources-vpc-config", "subnetIds=subnet-1,securityGroupIds=sg-1", "--query", "cluster.endpoint"]);
    let endpoint = created.trim().trim_matches('"').trim_end_matches('/').to_string();
    assert!(endpoint.starts_with("https://") && endpoint.contains(".eks."), "{endpoint}");
    assert!(moto.api("POST", "/moto-api/recorder/start-recording").contains("True"));

    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: None }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(NoIncidents), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_aws(AwsSetup { program: LocalProgram { program: d.join("aws").into(), env, directory: None }, config_file: Some(d.join("config")), credentials_file: Some(d.join("credentials")), home: None });
    let ClusterAddition::Created(eks) = systems.add_cluster(&ClusterEvidence::new(&endpoint, Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "eks", None, None).unwrap() else { panic!("not created") };

    let found = layer.discover_profiles(Asker::Core).await;
    assert_eq!(found.profiles.iter().map(|p| (p.profile.as_str(), p.login, p.region.as_deref())).collect::<Vec<_>>(), [("shop", "static", Some("eu-central-1"))]);
    assert!(moto.calls().is_empty(), "discovery contacts nothing");
    let linked = layer.link_profile(Asker::Person, &ProfileLink { profile: "shop", ..Default::default() }).await.unwrap();
    assert!(linked.created && linked.record.machine_name.as_deref() == Some("shop-prod"));
    let account = linked.record;
    assert_eq!(layer.linked_profiles()[0].state.as_deref(), Some("ok"));

    let shop = systems.create_system("Web shop", "shop", None, "person").unwrap();
    systems.place(&account.id, &shop.id, &PlacementScope { regions: vec!["eu-central-1".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() }).unwrap();
    let r = layer.collect_account(Asker::Person, &account.id, &AccountRequest::default()).await.unwrap();
    assert_eq!(r.outcome, "collected", "{r:?}");
    assert!(r.collectors.iter().all(|c| c.status == Status::Run) && r.clusters_linked == 1, "{r:?}");
    let facts: Vec<(String, String)> = kb.facts(&account.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    let has = |k: &str, v: &str| assert!(facts.iter().any(|(fk, fv)| fk == k && fv.contains(v)), "{k}={v} in {facts:#?}");
    has("cloud.account", "111122223333");
    has("cloud.alias", "shop-prod");
    has("region[eu-central-1].resource[eks:cluster/prod-eu].version", "1.");
    has("region[eu-central-1].resource[eks:cluster/prod-eu].endpoint", ".eks.");
    has("region[eu-central-1].resource[s3:shop-assets-example].tags", "Project=shop-example");
    assert!(!facts.iter().any(|(k, _)| k.contains("other-example")), "a resource with other tags is not in the system's view");
    let on_cluster: Vec<(String, String)> = kb.facts(&eks.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    assert!(on_cluster.contains(&("k8s.cloud.account".into(), "111122223333".into())) && on_cluster.contains(&("k8s.cloud.cluster".into(), "prod-eu".into())), "{on_cluster:?}");

    // Only reads, and only the five calls of the design.
    moto.api("POST", "/moto-api/recorder/stop-recording");
    let calls = moto.calls();
    let allowed: BTreeSet<String> = ["POST Action=GetCallerIdentity", "POST Action=ListAccountAliases", "GET /clusters", "GET /clusters/prod-eu", "POST ResourceGroupsTaggingAPI_20170126.GetResources"].map(String::from).into();
    assert_eq!(calls, allowed);

    // Nothing the key pair or the person is called is stored or audited.
    let everything = format!("{:?}{:?}{:?}", kb.facts(&account.id), kb.access_entries(&account.id, &account.systems, false), r);
    let audit: String = ["kb_local_command", "kb_account_linked", "kb_collected"].iter().flat_map(|k| fx.audit_records(k)).map(|v| v.to_string()).collect();
    for never in [SECRET_KEY, "FAKEFAKEFAKEFAKEFAKE"] {
        assert!(!everything.contains(never) && !audit.contains(never), "{never}");
    }
    let commands: Vec<serde_json::Value> = fx.audit_records("kb_local_command");
    assert!(commands.len() >= 5 && commands.iter().all(|c| c["data"]["program"] == "aws" && c["data"]["outcome"] == "ok"), "{commands:?}");
    eprintln!("calls made: {calls:?}");
}
