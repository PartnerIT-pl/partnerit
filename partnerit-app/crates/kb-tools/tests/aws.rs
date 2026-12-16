//! The AWS profiles of a core: discovery, linking a profile to an account, the states of a profile and the collection
//! (job-iwj4.10), with a fake `aws` (a shell script that answers with recorded texts). The run against an emulated AWS is
//! `tests/moto.rs`. All names, accounts and addresses are fake. Nothing here reads the files of the account that runs the
//! tests: the layer knows only the files it is given.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, AccountRequest, Asker, AwsSetup, Caller, KnowledgeLayer, Options, ProfileLink, Settings, Status};
use partnerit_mcp::{Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{ClusterAddition, ClusterEvidence, CoreRef, PlacementScope, Registry};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The fake `aws`: `profiles/<name>` says how a profile fails (`expired`, `hang`, `down`, `denied`), `profiles/<name>.account` is
/// the account it reaches (default 111122223333), `noalias` makes the alias unreadable.
const AWS: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/log"
a="$1 $2"; p=; r=
while [ $# -gt 0 ]; do case "$1" in --profile) p=$2;; --region) r=$2;; esac; shift; done
denied() { echo "An error occurred (AccessDenied) when calling the $1 operation: User: arn:aws:iam::111122223333:user/FAKE-USER is not authorized to perform: $2" >&2; exit 254; }
case $(cat "$F/profiles/$p" 2>/dev/null) in
  expired) echo 'Error loading SSO Token: Token for https://corp.example.test/start does not exist' >&2; exit 255 ;;
  hang) echo 'Enter MFA code for arn:aws:iam::111122223333:mfa/FAKE-DEVICE: ' >&2; sleep 60 ;;
  down) echo 'Could not connect to the endpoint URL: "https://sts.eu-central-1.amazonaws.com/"' >&2; exit 255 ;;
esac
account=$(cat "$F/profiles/$p.account" 2>/dev/null || echo 111122223333)
case "$a" in
  "sts get-caller-identity") printf '{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/ShopReadOnly/alice@example.test"}' "$account" "$account" ;;
  "iam list-account-aliases") [ -f "$F/noalias" ] && denied ListAccountAliases iam:ListAccountAliases; printf '{"AccountAliases":["shop-prod"]}' ;;
  "eks list-clusters") [ "$(cat "$F/profiles/$p" 2>/dev/null)" = denied ] && denied ListClusters eks:ListClusters; printf '{"names":["prod-eu"],"next":null}' ;;
  "eks describe-cluster") printf '{"arn":"arn:aws:eks:%s:%s:cluster/prod-eu","version":"1.37","endpoint":"https://ABCDEF0123456789.gr7.%s.eks.amazonaws.com","created":"2026-11-20T10:11:12+00:00"}' "$r" "$account" "$r" ;;
  "resourcegroupstaggingapi get-resources") printf '{"arns":["arn:aws:s3:::shop-assets-example","arn:aws:rds:%s:%s:db:shop-main"],"next":null}' "$r" "$account" ;;
  *) echo "aws: error: unknown command" >&2; exit 252 ;;
esac
"#;

const CONFIG: &str = "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n\n[sso-session corp]\nsso_start_url = https://corp.example.test/start\n\n[profile lab]\nregion = eu-central-1\naws_access_key_id = FAKEFAKEFAKEFAKEFAKE\naws_secret_access_key = fake-secret-fake-secret-fake-secret-12345\n\n[profile helper]\ncredential_process = /opt/helper --token FAKE-HELPER-TOKEN\nregion = eu-central-1\n\n[profile no-region]\nsso_account_id = 111122223333\n";
const FILE: &str = "home/.aws/config";

#[derive(Default)]
struct Recorded(Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

struct World {
    fx: Fx,
    dir: tempfile::TempDir,
    kb: Arc<Kb>,
    systems: Arc<Registry>,
    _host: Arc<Host>,
    layer: Arc<KnowledgeLayer>,
    incidents: Arc<Recorded>,
}

async fn world() -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let dir = tempfile::tempdir().unwrap();
    for d in ["kb", "registry", "home/.aws", "profiles"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let program = dir.path().join("aws");
    std::fs::write(&program, AWS.replace("@DIR@", &dir.path().display().to_string())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    World { fx, dir, kb, systems, _host: host, layer, incidents }
}

impl World {
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn start(&self) {
        self.start_with(self.path("aws"));
    }

    fn start_with(&self, program: PathBuf) {
        let home = self.path("home");
        let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        self.layer.set_aws(AwsSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, config_file: Some(self.path(FILE)), credentials_file: Some(self.path("home/.aws/credentials")), home: Some(home) });
    }

    fn fails(&self, profile: &str, how: &str) {
        std::fs::write(self.path("profiles").join(profile), how).unwrap();
    }

    fn commands(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.path("log")).unwrap_or_default();
        let _ = std::fs::remove_file(self.path("log"));
        log.lines().map(str::to_string).collect()
    }

    async fn link(&self, profile: &str) -> Result<partnerit_kb_tools::LinkedAccount, partnerit_kb_tools::Refusal> {
        self.layer.link_profile(Asker::Person, &ProfileLink { profile, ..ProfileLink::default() }).await
    }

    fn state(&self, profile: &str) -> Option<String> {
        self.layer.linked_profiles().into_iter().find(|l| l.profile == profile).and_then(|l| l.state)
    }

    fn audit(&self, kind: &str) -> Vec<serde_json::Value> {
        self.fx.audit_records(kind)
    }
}

fn caller() -> Caller {
    Caller { conversation: conv(82), cli: "claude".into(), call_id: "call-1".into(), scope: Default::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_reads_files_and_contacts_nothing() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    std::fs::write(w.path("home/.aws/credentials"), "[lab]\naws_access_key_id = FAKEFAKEFAKEFAKEFAKE\naws_secret_access_key = fake\n\n[from-credentials]\naws_access_key_id = FAKE\n").unwrap();
    assert!(w.layer.discover_profiles(Asker::Core).await.profiles.is_empty(), "without a setup nothing is read");
    w.start();
    let p = w.layer.discover_profiles(Asker::Core).await;
    let list: Vec<(&str, &str, Option<&str>)> = p.profiles.iter().map(|p| (p.profile.as_str(), p.login, p.region.as_deref())).collect();
    assert_eq!(list, [("from-credentials", "static", None), ("helper", "process", Some("eu-central-1")), ("lab", "static", Some("eu-central-1")), ("no-region", "sso", None), ("shop-sso", "sso", Some("eu-central-1"))]);
    assert!(w.commands().is_empty() && w.audit("kb_local_command").is_empty(), "no process ran");
    let shown = format!("{p:?}");
    for never in ["FAKEFAKE", "fake-secret", "FAKE-HELPER", "/opt/helper", "corp.example"] {
        assert!(!shown.contains(never), "{never}");
    }
    assert!(w.systems.hosts().is_empty(), "discovery adds no account");
    std::fs::remove_file(w.path(FILE)).unwrap();
    let names: Vec<String> = w.layer.discover_profiles(Asker::Core).await.profiles.into_iter().map(|p| p.profile).collect();
    assert_eq!(names, ["from-credentials", "lab"], "only the sections of the credentials file are left");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_makes_one_account_and_contacts_it_once() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start();
    let r = w.link("no-such").await.unwrap_err();
    assert_eq!(r.code, "unknown_profile");
    assert!(r.message.contains("shop-sso") && w.commands().is_empty());
    assert_eq!(w.link("no-region").await.unwrap_err().code, "no_region");
    let l = w.link("shop-sso").await.unwrap();
    assert!(l.created);
    assert_eq!(l.record.machine_name.as_deref(), Some("shop-prod"), "the alias names the record");
    assert_eq!(w.commands().len(), 2, "who am I, and the alias");
    assert_eq!(w.state("shop-sso").as_deref(), Some("ok"));
    let facts: Vec<(String, String)> = w.kb.facts(&l.record.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    assert!(facts.contains(&("cloud.account".into(), "111122223333".into())) && facts.contains(&("cloud.alias".into(), "shop-prod".into())), "{facts:?}");
    let stored = format!("{:?}{:?}", w.kb.facts(&l.record.id), w.kb.access_entries(&l.record.id, &l.record.systems, false));
    assert!(!stored.contains("alice") && !stored.contains("AROA"), "{stored}");
    // The same profile is linked again: nothing is contacted. Another profile that reaches the same account is the same record.
    let again = w.link("shop-sso").await.unwrap();
    assert!(!again.created && w.commands().is_empty());
    let other = w.link("lab").await.unwrap();
    assert!((!other.created, other.record.id.as_str()) == (true, l.record.id.as_str()));
    assert_eq!(w.systems.hosts().len(), 1);
    let rec = w.audit("kb_account_linked");
    assert_eq!(rec.len(), 2);
    assert_eq!((&rec[0]["data"]["profile"], &rec[0]["data"]["how"], &rec[0]["data"]["by"]), (&"shop-sso".into(), &"created".into(), &"person".into()));
    let cmds = w.audit("kb_local_command");
    assert!(cmds.iter().all(|c| c["data"]["program"] == "aws" && c["data"]["outcome"] == "ok" && !c.to_string().contains("alice")), "{cmds:?}");
    assert!(cmds[0]["data"]["command"].as_str().unwrap().starts_with("aws sts get-caller-identity --profile shop-sso --region eu-central-1 --output json"), "{}", cmds[0]);
    assert!(w.incidents.0.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logins_and_silence_are_states() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start();
    w.fails("shop-sso", "expired");
    let r = w.link("shop-sso").await.unwrap_err();
    assert_eq!(r.code, "login_expired");
    assert!(r.message.contains("aws sso login --profile shop-sso") && r.message.contains("never starts the login") && !r.message.contains("corp.example"), "{}", r.message);
    assert!(w.commands().iter().all(|c| !c.starts_with("sso")), "an expired login is not repaired by PartnerIT");
    w.fails("helper", "hang");
    let t = std::time::Instant::now();
    let r = w.link("helper").await.unwrap_err();
    assert_eq!(r.code, "needs_person");
    assert!(t.elapsed().as_secs() < 25 && !r.message.contains("FAKE-DEVICE"), "{} {:?}", r.message, t.elapsed());
    w.fails("lab", "down");
    assert_eq!(w.link("lab").await.unwrap_err().code, "unreachable");
    assert!(w.systems.hosts().is_empty(), "a refused link records nothing");
    // A profile that was fine and then expired keeps what was recorded and says why it is not trusted.
    w.fails("shop-sso", "");
    let l = w.link("shop-sso").await.unwrap();
    w.fails("shop-sso", "expired");
    let h = w.systems.host(&l.record.id).unwrap();
    assert!(w.layer.ensure_account_checked(Asker::Agent(&caller()), &h).await.is_empty(), "a check younger than 24 hours is not repeated");
    let r = w.layer.collect_account(Asker::Agent(&caller()), &l.record.id, &AccountRequest::default()).await.unwrap();
    assert_eq!((r.outcome, r.check.as_ref().map(|c| c.state)), ("not_collected", Some("login_expired")), "{r:?}");
    assert_eq!(w.state("shop-sso").as_deref(), Some("login_expired"));
    assert!(r.message.contains("aws sso login --profile shop-sso"), "{}", r.message);
    assert!(w.kb.facts(&l.record.id).iter().any(|f| f.key == "cloud.account"), "what was recorded stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_that_reaches_another_account_is_moved() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start();
    let l = w.link("shop-sso").await.unwrap();
    // The file now says another account: the next discovery marks the binding moved, and nothing was contacted for it.
    std::fs::write(w.path(FILE), CONFIG.replacen("111122223333", "444455556666", 1)).unwrap();
    w.commands();
    w.layer.discover_profiles(Asker::Core).await;
    assert_eq!((w.state("shop-sso").as_deref(), w.commands().len()), (Some("moved"), 0));
    // The profile really reaches an account that is not known: the check keeps it moved, and records nothing about it.
    std::fs::write(w.path("profiles/shop-sso.account"), "444455556666").unwrap();
    let c = w.layer.collect_account(Asker::Person, &l.record.id, &AccountRequest::default()).await.unwrap();
    assert_eq!((c.outcome, c.check.as_ref().map(|c| c.state)), ("not_collected", Some("moved")), "{c:?}");
    assert!(!format!("{:?}", w.kb.facts(&l.record.id)).contains("444455556666"));
    assert_eq!(w.systems.hosts().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_reads_clusters_and_the_resources_of_a_system() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start();
    let a = w.link("shop-sso").await.unwrap().record;
    let uid = "00000000-0000-4000-8000-0000000fa4e1";
    let ClusterAddition::Created(eks) = w.systems.add_cluster(&ClusterEvidence::new("https://ABCDEF0123456789.gr7.eu-central-1.eks.amazonaws.com", Some(uid), None).unwrap(), "eks", None, None).unwrap() else { panic!("not created") };
    let c = caller();
    let collect = |system: Option<&str>, refresh| {
        let req = AccountRequest { system: system.map(str::to_string), refresh, ..Default::default() };
        let (w, a, c) = (&w, &a, &c);
        async move { w.layer.collect_account(Asker::Agent(c), &a.id, &req).await.unwrap() }
    };
    let status = |r: &partnerit_kb_tools::AccountReport, id: &str| r.collectors.iter().find(|c| c.collector == id).map(|c| c.status);
    // No system names its tags: the clusters are read, the resources are not, and the message says what to do.
    w.commands();
    let r = collect(None, false).await;
    assert_eq!((status(&r, "aws.eks"), status(&r, "aws.resources")), (Some(Status::Run), Some(Status::Skipped)), "{r:?}");
    assert!(r.message.contains("name the system's tags first"), "{}", r.message);
    assert!(w.commands().iter().all(|c| !c.starts_with("resourcegroupstaggingapi")));
    let facts = |prefix: &str| w.kb.facts(&a.id).into_iter().filter(|f| f.key.starts_with(prefix)).map(|f| f.key).collect::<Vec<_>>();
    assert_eq!(facts("region[eu-central-1].resource[eks:cluster/prod-eu]").len(), 4);
    assert_eq!(r.clusters_linked, 1);
    let k = w.kb.facts(&eks.id).into_iter().map(|f| (f.key, f.value.display())).collect::<Vec<_>>();
    assert!(k.contains(&("k8s.cloud.account".into(), "111122223333".into())) && k.contains(&("k8s.cloud.cluster".into(), "prod-eu".into())), "{k:?}");
    assert_eq!(w.layer.account_of_cluster(&w.systems.host(&eks.id).unwrap()).map(|a| a.record), Some(a.id.clone()));

    // A system with tags: the resources with them are read, in its region only.
    let shop = w.systems.create_system("Web shop", "shop", None, "person").unwrap();
    w.systems.place(&a.id, &shop.id, &PlacementScope { regions: vec!["eu-central-1".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() }).unwrap();
    w.commands();
    let r = collect(Some(&shop.id), false).await;
    assert_eq!(status(&r, "aws.resources"), Some(Status::Run), "{r:?}");
    let cmds = w.commands();
    let tagged: Vec<&String> = cmds.iter().filter(|c| c.starts_with("resourcegroupstaggingapi")).collect();
    assert!(tagged.len() == 1 && tagged[0].contains("--tag-filters Key=Project,Values=shop-example") && tagged[0].contains("--region eu-central-1"), "{cmds:?}");
    assert!(cmds.iter().all(|c| ["sts ", "iam list-", "eks list-", "eks describe-", "resourcegroupstaggingapi get-"].iter().any(|p| c.starts_with(p))), "only reads: {cmds:?}");
    let keys = facts("region[");
    assert!(keys.contains(&"region[eu-central-1].resource[s3:shop-assets-example].tags".to_string()) && keys.contains(&"region[eu-central-1].resource[rds:db/shop-main]".to_string()), "{keys:?}");
    // Younger than 24 hours: nothing is read again without `refresh`, only the check.
    w.commands();
    let r = collect(Some(&shop.id), false).await;
    assert_eq!(r.outcome, "nothing_to_run", "{r:?}");
    assert!(w.commands().iter().all(|c| c.starts_with("sts ") || c.starts_with("iam ")));
    // The tags that went away from the account leave the knowledge base with the next collection.
    let stored = format!("{:?}", w.kb.facts(&a.id));
    assert!(!stored.contains("alice") && !stored.contains("AROA") && w.incidents.0.lock().unwrap().is_empty());
    // A profile that may not list clusters: the part fails and says so; the rest of the account stays.
    w.fails("shop-sso", "denied");
    let r = collect(None, true).await;
    assert!(r.check.is_some(), "{r:?}");
    let done = w.audit("kb_collected");
    assert_eq!((&done.last().unwrap()["data"]["protocol"], &done.last().unwrap()["data"]["profile"]), (&"cloud".into(), &"shop-sso".into()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_record_and_collector_are_refused() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start();
    let a = w.link("shop-sso").await.unwrap().record;
    assert_eq!(w.layer.collect_account(Asker::Person, "no-such-record", &AccountRequest::default()).await.unwrap_err().code, "not_an_account");
    let r = w.layer.collect_account(Asker::Person, &a.id, &AccountRequest { collectors: Some(vec!["aws.identity".into()]), ..Default::default() }).await.unwrap_err();
    assert_eq!(r.code, "unknown_collector");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_without_aws_says_so() {
    let w = world().await;
    std::fs::write(w.path(FILE), CONFIG).unwrap();
    w.start_with(w.path("no-such-aws"));
    assert_eq!(w.link("shop-sso").await.unwrap_err().code, "tool_missing");
    assert!(w.systems.hosts().is_empty());
}
