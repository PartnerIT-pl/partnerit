//! The Google Cloud projects of a core (job-ip5j): discovery of the gcloud configurations, linking a project to an account, the
//! states of a login, the collection of GKE clusters and labelled instances, and what agents are told and may do with them,
//! with a fake `gcloud` (a shell script that answers with texts shaped as the Google Cloud CLI prints them) beside the fake
//! `kubectl` of `kube_world`. All ids, numbers, names and addresses are fake; nothing here reads the files of the account that
//! runs the tests.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_classify::Dialect;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{AccountRequest, Asker, ClusterGuide, GcpSetup, ProfileLink, Status};
use partnerit_mcp::ClusterKnowledge;
use partnerit_systems::{ClusterAddition, ClusterEvidence, PlacementScope, Provider};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const SHOP: &str = "shop-example-123";
const LAB: &str = "lab-example-456";
const BATCH: &str = "batch-example-789";
const NUMBER: &str = "123456789012";
const DECOY: &str = "DECOY-TOKEN-MARKER-0123456789";

/// `projs/<id>` says how a project fails: `expired` (the login), `hang` (waits for a code), `down`, `denied` (may not describe
/// the project) and `nogke` (may not list clusters). `projs/<id>.number` is the number `describe` prints.
const GCLOUD: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/gcloudlog"
all="$*"; a="$1 $2 $3"; p=; prev=
for w in "$@"; do case "$prev" in --project) p=$w;; esac; prev=$w; done
[ "$1 $2" = "projects describe" ] && p=$3
how=$(cat "$F/projs/$p" 2>/dev/null)
denied() { echo "ERROR: (gcloud.$1) User [alice@example.test] does not have permission to access projects instance [$p] (or it may not exist): The caller does not have permission" >&2; exit 1; }
case "$how" in
  expired) echo "ERROR: (gcloud.projects.describe) There was a problem refreshing your current auth tokens: ('invalid_grant: Bad Request', {'error': 'invalid_grant', 'error_description': 'Bad Request'}) Please run: gcloud auth login to obtain new credentials for alice@example.test." >&2; exit 1 ;;
  hang) echo "Go to the following link in your browser: https://example.test/FAKE-AUTH. Enter authorization code: FAKECODE" >&2; sleep 60 ;;
  down) echo "ERROR: (gcloud.projects.describe) Unable to connect to the server: Max retries exceeded with url: /v1/projects" >&2; exit 1 ;;
  denied) denied projects.describe ;;
esac
case "$a" in
  "projects describe "*)
    num=$(cat "$F/projs/$p.number" 2>/dev/null || echo 123456789012)
    case "$p" in
      shop-example-123) printf '{"projectId":"%s","projectNumber":"%s","name":"Shop Production","lifecycleState":"ACTIVE"}' "$p" "$num" ;;
      lab-example-456) printf '{"projectId":"%s","projectNumber":"210987654321","name":"Lab","lifecycleState":"ACTIVE"}' "$p" ;;
      *) printf '{"projectId":"%s","projectNumber":"111122223333","lifecycleState":"ACTIVE"}' "$p" ;;
    esac ;;
  "container clusters list")
    [ "$how" = nogke ] && denied container.clusters.list
    printf '[{"name":"prod-gke","location":"europe-west1","currentMasterVersion":"1.37.2-gke.100","endpoint":"34.0.0.10","createTime":"2026-11-20T10:11:12+00:00","resourceLabels":{"project":"shop-example","env":"prod"},"masterAuth":{"password":"FAKE-LEGACY-PASSWORD"}},{"name":"lab-gke","location":"us-central1-a","currentMasterVersion":"1.36.0-gke.1","endpoint":"34.0.0.20","resourceLabels":{"env":"lab"}}]' ;;
  "compute instances list")
    case "$all" in
      *"labels.project=shop-example"*) printf '[{"name":"web-1","zone":"https://www.googleapis.com/compute/v1/projects/shop-example-123/zones/europe-west1-b","tags":{"items":["http-server","allow-iap"]},"labels":{"project":"shop-example","owner":"alice-example"}},{"name":"web-eu3","zone":"europe-west3-a","tags":{"items":["x"]}}]' ;;
      *"labels.project=other-example"*) printf '[{"name":"db-secret","zone":"europe-west3-a"}]' ;;
      *) printf '[]' ;;
    esac ;;
  *) echo "gcloud: error: unknown command" >&2; exit 2 ;;
esac
"#;

fn config(project: &str, account: &str, extra: &str) -> String {
    format!("[core]\naccount = {account}\nproject = {project}\n\n[compute]\nregion = europe-west1\n{extra}\n[auth]\naccess_token_file = /home/alice/FAKE-TOKEN-FILE\n")
}

const DIR: &str = "home/.config/gcloud";

fn program(w: &World, name: &str, script: &str) -> std::path::PathBuf {
    let p = w.path(name);
    common::executable::write_executable(&p, &script.replace("@DIR@", &w.dir.path().display().to_string()));
    p
}

fn setup(w: &World) -> GcpSetup {
    let gcloud = program(w, "gcloud", GCLOUD);
    let home = w.path("home");
    let env = partnerit_kb::gcp::GCLOUD_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    GcpSetup { program: LocalProgram { program: gcloud.into(), env, directory: Some(home.clone()) }, config_dir: Some(w.path(DIR)), active: None, home: Some(home) }
}

/// The configurations of the CLI beside the files that hold credentials, which must stay unread.
fn write_configurations(w: &World) {
    for d in ["configurations", "legacy_credentials/alice@example.test"] {
        std::fs::create_dir_all(w.path(DIR).join(d)).unwrap();
    }
    let dir = w.path(DIR);
    std::fs::write(dir.join("active_config"), "prod\n").unwrap();
    std::fs::write(dir.join("configurations/config_prod"), config(SHOP, "alice@example.test", "zone = europe-west1-b\n")).unwrap();
    std::fs::write(dir.join("configurations/config_default"), config(LAB, "alice@example.test", "")).unwrap();
    std::fs::write(dir.join("configurations/config_batch"), config(BATCH, "ci@batch-example-789.iam.gserviceaccount.com", "")).unwrap();
    std::fs::write(dir.join("configurations/config_nothing"), "[core]\naccount = alice@example.test\n").unwrap();
    for cache in ["credentials.db", "access_tokens.db", "application_default_credentials.json", "legacy_credentials/alice@example.test/adc.json", "config_sentinel"] {
        let p = dir.join(cache);
        std::fs::write(&p, format!("{{\"refresh_token\":\"{DECOY}\"}}")).unwrap();
        // Unreadable: a read of it would be an error that the discovery would have to report.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    // A link that leads to a file of credentials is no configuration.
    std::os::unix::fs::symlink(dir.join("credentials.db"), dir.join("configurations/config_evil")).unwrap();
}

/// A core with the fake `gcloud` and the configurations of its person.
async fn gcp_world() -> World {
    let w = world().await;
    std::fs::create_dir_all(w.path("projs")).unwrap();
    write_configurations(&w);
    w.layer.set_gcp(setup(&w));
    w
}

fn commands(w: &World) -> Vec<String> {
    let log = std::fs::read_to_string(w.path("gcloudlog")).unwrap_or_default();
    let _ = std::fs::remove_file(w.path("gcloudlog"));
    log.lines().map(str::to_string).collect()
}

fn fails(w: &World, project: &str, how: &str) {
    std::fs::write(w.path("projs").join(project), how).unwrap();
}

async fn link(w: &World, project: &str) -> Result<partnerit_kb_tools::LinkedAccount, partnerit_kb_tools::Refusal> {
    w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Gcp), profile: project, ..ProfileLink::default() }).await
}

fn state(w: &World, project: &str) -> Option<String> {
    w.layer.linked_profiles().into_iter().find(|l| l.profile == project).and_then(|l| l.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_reads_four_keys_of_the_configurations_and_never_a_credential_file() {
    let w = world().await;
    std::fs::create_dir_all(w.path("projs")).unwrap();
    write_configurations(&w);
    assert!(w.layer.discover_profiles(Asker::Core).await.profiles.is_empty(), "without a setup nothing is read");
    w.layer.set_gcp(setup(&w));
    let p = w.layer.discover_profiles(Asker::Core).await;
    let list: Vec<(&str, &str, &str, Option<&str>, bool, Option<&str>)> = p.profiles.iter().map(|p| (p.provider, p.profile.as_str(), p.login, p.label.as_deref(), p.default, p.region.as_deref())).collect();
    assert_eq!(list, [("gcp", SHOP, "user", Some("prod"), true, Some("europe-west1")), ("gcp", BATCH, "service_principal", Some("batch"), false, Some("europe-west1")), ("gcp", LAB, "user", Some("default"), false, Some("europe-west1"))]);
    assert_eq!((p.profiles[0].config.as_str(), p.problems.len(), p.left_out), ("~/.config/gcloud/configurations", 0, 0), "the file of a link and the decoys are not looked at: {p:?}");
    assert!(commands(&w).is_empty() && w.fx.audit_records("kb_local_command").is_empty(), "no process ran");
    let shown = format!("{p:?}");
    for never in ["alice", "ci@", "FAKE-TOKEN-FILE", DECOY] {
        assert!(!shown.contains(never), "{never}");
    }
    assert!(w.systems.hosts().is_empty(), "discovery adds no account");
    // A configuration that cannot be read is a problem of the files, not a crash.
    std::fs::write(w.path(DIR).join("configurations/config_prod"), config(SHOP, "alice@example.test", "# changed\n")).unwrap();
    std::fs::set_permissions(w.path(DIR).join("configurations/config_prod"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_to_string(w.path(DIR).join("configurations/config_prod")).is_ok();
    if !readable {
        let p = w.layer.discover_profiles(Asker::Core).await;
        assert!(p.problems.len() == 1 && p.problems[0].config.ends_with("configurations") && !p.problems[0].message.contains("config_prod"), "{p:?}");
    }
    // The directory comes from the environment of the core; a relative one means another place in every directory.
    let env = |dir: &'static str| move |k: &str| (k == "CLOUDSDK_CONFIG").then(|| dir.into()).or_else(|| (k == "HOME").then(|| "/home/fake".into()));
    assert_eq!(GcpSetup::from_env(env("/srv/gcloud")).config_dir, Some("/srv/gcloud".into()));
    assert_eq!(GcpSetup::from_env(env("relative/gcloud")).config_dir, Some("/home/fake/.config/gcloud".into()));
    assert_eq!(GcpSetup::from_env(|_| None).config_dir, None, "no home, no directory");
    // Every program that is started gets the directory that was read, also in place of a relative one.
    let given = |s: GcpSetup| s.program.env.into_iter().find(|(k, _)| k == "CLOUDSDK_CONFIG").map(|(_, v)| v);
    assert_eq!(given(GcpSetup::from_env(env("/srv/gcloud"))), Some("/srv/gcloud".into()));
    assert_eq!(given(GcpSetup::from_env(env("relative/gcloud"))), Some("/home/fake/.config/gcloud".into()));
    assert_eq!(given(GcpSetup::from_env(|k| (k == "HOME").then(|| "/home/fake".into()))), None);
    let named = GcpSetup::from_env(|k| (k == "CLOUDSDK_ACTIVE_CONFIG_NAME").then(|| "work".into()).or_else(|| (k == "HOME").then(|| "/home/fake".into())));
    assert_eq!(named.active.as_deref(), Some("work"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_makes_one_account_and_contacts_it_once() {
    let w = gcp_world().await;
    let r = link(&w, "no-such").await.unwrap_err();
    assert_eq!(r.code, "unknown_profile");
    assert!(r.message.contains(SHOP) && r.message.contains("configuration prod") && commands(&w).is_empty(), "{}", r.message);
    let l = link(&w, SHOP).await.unwrap();
    assert!(l.created);
    assert_eq!((l.record.provider, l.record.machine_name.as_deref()), (Some(Provider::Gcp), Some("Shop Production")), "the name of the project names the record");
    let cmds = commands(&w);
    assert_eq!(cmds.len(), 1, "one question to Google: {cmds:?}");
    assert_eq!(cmds[0], format!("projects describe {SHOP} --format json(projectId,projectNumber,name,lifecycleState) --quiet"));
    assert_eq!(state(&w, SHOP).as_deref(), Some("ok"));
    let facts: Vec<(String, String)> = w.kb.facts(&l.record.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    for want in [("cloud.account", NUMBER), ("cloud.alias", SHOP), ("cloud.partition", "gcp")] {
        assert!(facts.contains(&(want.0.into(), want.1.into())), "{want:?} in {facts:?}");
    }
    let stored = format!("{:?}{:?}", w.kb.facts(&l.record.id), w.kb.access_entries(&l.record.id, &l.record.systems, false));
    assert!(!stored.contains("alice") && !stored.contains(DECOY) && !stored.contains("FAKE-TOKEN-FILE") && !stored.contains("ci@"), "{stored}");
    let lp = l.profile.unwrap();
    assert_eq!((lp.provider, lp.profile.as_str(), lp.command.as_str(), lp.login.as_deref()), ("gcp", SHOP, &*format!("gcloud ... --project {SHOP}"), Some("user")));
    // By the name of its configuration: it is the same record, and nothing is contacted again.
    let again = link(&w, "prod").await.unwrap();
    assert!(!again.created && again.record.id == l.record.id && commands(&w).is_empty());
    // Another project is another record; a service account is a login of its own kind.
    let lab = link(&w, LAB).await.unwrap();
    assert!(lab.created && lab.record.id != l.record.id && lab.record.machine_name.as_deref() == Some("Lab"));
    let batch = link(&w, BATCH).await.unwrap();
    assert_eq!((batch.record.machine_name.as_deref(), batch.profile.unwrap().login.as_deref()), (Some(BATCH), Some("service_principal")), "a project without a display name is named by its id");
    assert_eq!(w.systems.hosts().len(), 3);
    let rec = w.fx.audit_records("kb_account_linked");
    assert_eq!(rec.len(), 3);
    assert_eq!((&rec[0]["data"]["profile"], &rec[0]["data"]["how"], &rec[0]["data"]["by"]), (&SHOP.into(), &"created".into(), &"person".into()));
    let cmds = w.fx.audit_records("kb_local_command");
    assert!(cmds.iter().all(|c| c["data"]["program"] == "gcloud" && c["data"]["outcome"] == "ok" && !c.to_string().contains("alice")), "{cmds:?}");
    assert!(w.incidents.0.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logins_and_silence_are_states() {
    let w = gcp_world().await;
    fails(&w, SHOP, "expired");
    let r = link(&w, SHOP).await.unwrap_err();
    assert_eq!(r.code, "login_expired");
    assert!(r.message.contains("gcloud auth login") && r.message.contains("never starts the login"), "{}", r.message);
    assert!(!r.message.contains("alice") && !r.message.contains("invalid_grant") && !r.message.contains("Bad Request"), "only a fixed sentence: {}", r.message);
    assert!(commands(&w).iter().all(|c| !c.contains("auth")), "an expired login is not repaired by PartnerIT");
    fails(&w, LAB, "hang");
    let t = std::time::Instant::now();
    let r = link(&w, LAB).await.unwrap_err();
    assert_eq!(r.code, "needs_person");
    assert!(t.elapsed().as_secs() < 45 && !r.message.contains("FAKECODE") && !r.message.contains("FAKE-AUTH"), "{} {:?}", r.message, t.elapsed());
    fails(&w, BATCH, "down");
    assert_eq!(link(&w, BATCH).await.unwrap_err().code, "unreachable");
    assert!(w.systems.hosts().is_empty(), "a refused link records nothing");
    // A login that may not describe the project cannot say which account it is.
    fails(&w, LAB, "denied");
    let r = link(&w, LAB).await.unwrap_err();
    assert!(r.message.contains("may not read it") && !r.message.contains("alice"), "{}", r.message);
    // A login that was fine and then expired keeps what was recorded and says why it is not trusted.
    fails(&w, SHOP, "");
    let l = link(&w, SHOP).await.unwrap();
    fails(&w, SHOP, "expired");
    let h = w.systems.host(&l.record.id).unwrap();
    assert!(w.layer.ensure_account_checked(Asker::Agent(&caller()), &h).await.is_empty(), "a check younger than 24 hours is not repeated");
    let r = w.layer.collect_account(Asker::Agent(&caller()), &l.record.id, &AccountRequest::default()).await.unwrap();
    assert_eq!((r.outcome, r.check.as_ref().map(|c| c.state)), ("not_collected", Some("login_expired")), "{r:?}");
    assert_eq!(state(&w, SHOP).as_deref(), Some("login_expired"));
    assert!(r.message.contains("gcloud auth login"), "{}", r.message);
    assert!(w.kb.facts(&l.record.id).iter().any(|f| f.key == "cloud.account"), "what was recorded stays");
    // A service account has no `gcloud auth login` for the person to run here: its key is theirs.
    fails(&w, BATCH, "expired");
    let r = link(&w, BATCH).await.unwrap_err();
    assert!(!r.message.contains("gcloud auth login") && r.message.contains("sign in again"), "{}", r.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_that_left_the_configurations_is_unlinked_and_a_number_that_changed_is_moved() {
    let w = gcp_world().await;
    let a = link(&w, SHOP).await.unwrap().record;
    // Touching a file keeps the link; a project that leaves the configurations loses it.
    std::fs::write(w.path(DIR).join("configurations/config_default"), config(LAB, "alice@example.test", "# touched\n")).unwrap();
    w.layer.discover_profiles(Asker::Core).await;
    assert_eq!(state(&w, SHOP).as_deref(), Some("ok"));
    std::fs::write(w.path(DIR).join("configurations/config_prod"), config("other-example-999", "alice@example.test", "")).unwrap();
    w.layer.discover_profiles(Asker::Core).await;
    assert_eq!(state(&w, SHOP), None);
    assert!(w.layer.linked_profiles_of(&w.systems.host(&a.id).unwrap()).is_empty());
    // The same id that reaches another number now is not trusted for the old account.
    std::fs::write(w.path(DIR).join("configurations/config_prod"), config(SHOP, "alice@example.test", "")).unwrap();
    let a = link(&w, SHOP).await.unwrap().record;
    std::fs::write(w.path("projs").join(format!("{SHOP}.number")), "555566667777").unwrap();
    let h = w.systems.host(&a.id).unwrap();
    let r = w.layer.check_profiles_now(Asker::Agent(&caller()), &h, Some(SHOP)).await;
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].state, "moved", "{r:?}");
    assert!(r[0].message.contains("Do not use it"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_reads_clusters_and_the_instances_of_a_system() {
    let w = gcp_world().await;
    let a = link(&w, SHOP).await.unwrap().record;
    let uid = "00000000-0000-4000-8000-0000000fa4e2";
    let ClusterAddition::Created(gke) = w.systems.add_cluster(&ClusterEvidence::new("https://34.0.0.10:443", Some(uid), None).unwrap(), "gke", None, None).unwrap() else { panic!("not created") };
    let c = caller();
    let collect = |system: Option<&str>, refresh| {
        let req = AccountRequest { system: system.map(str::to_string), refresh, ..Default::default() };
        let (w, a, c) = (&w, &a, &c);
        async move { w.layer.collect_account(Asker::Agent(c), &a.id, &req).await.unwrap() }
    };
    let status = |r: &partnerit_kb_tools::AccountReport, id: &str| r.collectors.iter().find(|c| c.collector == id).map(|c| c.status);
    let facts = |prefix: &str| w.kb.facts(&a.id).into_iter().filter(|f| f.key.starts_with(prefix)).map(|f| f.key).collect::<Vec<_>>();
    // No system names its labels: the clusters are read, the instances are not, and the message says what to do.
    commands(&w);
    let r = collect(None, false).await;
    assert_eq!((status(&r, "gcp.gke"), status(&r, "gcp.instances")), (Some(Status::Run), Some(Status::Skipped)), "{r:?}");
    assert!(r.message.contains("name them first"), "{}", r.message);
    assert!(commands(&w).iter().all(|c| !c.starts_with("compute")));
    assert_eq!(facts("region[europe-west1].resource[gke:cluster/prod-gke]").len(), 4);
    assert_eq!(facts("region[us-central1].resource[gke:cluster/lab-gke]").len(), 3, "a zonal cluster is filed under its region");
    assert_eq!(r.clusters_linked, 1);
    let k = w.kb.facts(&gke.id).into_iter().map(|f| (f.key, f.value.display())).collect::<Vec<_>>();
    for want in [("k8s.cloud.account", NUMBER), ("k8s.cloud.cluster", "prod-gke"), ("k8s.cloud.region", "europe-west1"), ("k8s.cloud.service", "gke")] {
        assert!(k.contains(&(want.0.into(), want.1.into())), "{want:?} in {k:?}");
    }
    let of = w.layer.account_of_cluster(&w.systems.host(&gke.id).unwrap()).unwrap();
    assert_eq!((of.record, of.service, of.cluster), (a.id.clone(), "gke", "prod-gke".to_string()));

    // A system with a region and a label: its part is read, and nothing of the others.
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    let scope = PlacementScope { regions: vec!["europe-west1".into()], tags: [("project".to_string(), "shop-example".to_string())].into(), ..Default::default() };
    w.systems.place(&a.id, &shop.id, &scope).unwrap();
    commands(&w);
    let r = collect(Some(&shop.id), false).await;
    assert_eq!((status(&r, "gcp.instances"), status(&r, "gcp.gke")), (Some(Status::Run), Some(Status::Run)), "{r:?}");
    let cmds = commands(&w);
    let list: Vec<&String> = cmds.iter().filter(|c| c.starts_with("compute instances list")).collect();
    assert!(list.len() == 1 && list[0].contains("--filter labels.project=shop-example") && list[0].contains(&format!("--project {SHOP}")), "{cmds:?}");
    assert!(cmds.iter().all(|c| ["projects describe", "container clusters list", "compute instances list"].iter().any(|p| c.starts_with(p))), "only reads: {cmds:?}");
    let keys = facts("region[");
    for want in ["region[europe-west1].resource[compute:instances/europe-west1-b/web-1].tags", "region[europe-west1].resource[compute:instances/europe-west1-b/web-1].network_tags", "region[europe-west1].resource[gke:cluster/prod-gke].tags"] {
        assert!(keys.contains(&want.to_string()), "{want} in {keys:?}");
    }
    assert!(!keys.iter().any(|k| k.contains("web-eu3") && k.starts_with("region[europe-west1]")), "an instance of another region is not the system's: {keys:?}");
    let tags = w.kb.facts(&a.id).into_iter().find(|f| f.key == "region[europe-west1].resource[compute:instances/europe-west1-b/web-1].tags").unwrap().value;
    assert_eq!(tags, partnerit_kb::Value::List(vec!["project=shop-example".into()]), "only the labels that were asked for");
    // Younger than 24 hours: nothing is read again without `refresh`, only the check.
    commands(&w);
    let r = collect(Some(&shop.id), false).await;
    assert_eq!(r.outcome, "nothing_to_run", "{r:?}");
    assert!(commands(&w).iter().all(|c| c.starts_with("projects describe")));
    let stored = format!("{:?}", w.kb.facts(&a.id));
    assert!(!stored.contains("alice") && !stored.contains(DECOY) && !stored.contains("FAKE-LEGACY-PASSWORD") && !stored.contains("alice-example") && w.incidents.0.lock().unwrap().is_empty());
    // A login that may not list clusters: the part fails and says so; the rest of the account stays.
    fails(&w, SHOP, "nogke");
    let r = collect(None, true).await;
    assert_eq!(status(&r, "gcp.gke"), Some(Status::Failed), "{r:?}");
    assert!(r.collectors.iter().find(|c| c.collector == "gcp.gke").and_then(|c| c.reason.clone()).unwrap().starts_with("not_readable"), "{r:?}");
    assert!(!r.collectors.iter().any(|c| c.reason.as_deref().is_some_and(|m| m.contains("alice"))), "{r:?}");
    let done = w.fx.audit_records("kb_collected");
    assert_eq!((&done.last().unwrap()["data"]["protocol"], &done.last().unwrap()["data"]["profile"]), (&"cloud".into(), &SHOP.into()));
    // The collectors of another provider are no collectors of this one.
    let e = w.layer.collect_account(Asker::Person, &a.id, &AccountRequest { collectors: Some(vec!["azure.aks".into()]), ..Default::default() }).await.unwrap_err();
    assert_eq!(e.code, "unknown_collector");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_links_a_project_places_a_system_and_reads_it() {
    let w = gcp_world().await;
    let t = w.ok("kb_targets", json!({})).await;
    assert_eq!((t["accounts_total"].as_u64(), t["profiles_not_linked_total"].as_u64(), &t["profiles_not_linked"][0]["provider"], &t["profiles_not_linked"][0]["profile"]), (Some(0), Some(3), &json!("gcp"), &json!(SHOP)), "{t}");
    assert_eq!(t["profiles_not_linked"][0]["configuration"], "prod");
    assert!(commands(&w).is_empty(), "discovery contacts nothing");
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains("3 Google Cloud projects are not linked") && text.contains("`provider` gcp") && text.contains("--project"), "{text}");

    w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    w.systems.create_system("Other", "other", &[], "person").unwrap();
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    for (args, code) in [
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "how": "x"}), "scope_required"),
        (json!({"provider": "gcp", "profile": SHOP, "regions": ["europe-west1"], "how": "x"}), "usage"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "regions": ["europe-west1"], "whole_account": true, "how": "x"}), "usage"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "regions": ["westeurope"], "how": "x"}), "invalid_argument"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "regions": ["europe-west1-b"], "how": "x"}), "invalid_argument"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "resource_groups": ["rg"], "how": "x"}), "usage"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "tags": {"Project": "x"}, "how": "x"}), "invalid_argument"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "tags": {"project": "a b,c"}, "how": "x"}), "invalid_argument"),
        (json!({"provider": "gcp", "profile": SHOP, "system": "shop", "tags": {"project": token}, "how": "x"}), "secret_refused"),
        (json!({"provider": "gcp", "profile": SHOP, "region": "europe-west1", "how": "x"}), "usage"),
        (json!({"provider": "gcloud", "profile": SHOP, "how": "x"}), "usage"),
        (json!({"provider": "gcp", "profile": "nothing", "how": "x"}), "unknown_profile"),
    ] {
        w.refused("kb_add_cloud_account", args, code).await;
    }
    assert!(commands(&w).is_empty() && w.systems.hosts().is_empty());

    let a = w.ok("kb_add_cloud_account", json!({"provider": "gcp", "profile": "prod", "system": "shop", "regions": ["europe-west1"], "tags": {"project": "shop-example"}, "how": "the deploy repository"})).await;
    assert_eq!((&a["created"], &a["linked"], &a["name"]), (&json!(true), &json!(true), &json!("Shop Production")), "{a}");
    assert_eq!((&a["systems"][0]["regions"], &a["systems"][0]["tags"]), (&json!(["europe-west1"]), &json!({"project": "shop-example"})), "{a}");
    assert_eq!((&a["profiles"][0]["state"], &a["profiles"][0]["use"], &a["profiles"][0]["profile"]), (&json!("ok"), &json!(format!("gcloud ... --project {SHOP}")), &json!(SHOP)), "linked by the name of its configuration, stored by the id");
    assert_eq!(commands(&w).len(), 1);
    let placed = w.fx.audit_records("kb_account_placed");
    assert_eq!((&placed[0]["data"]["system"], &placed[0]["data"]["regions"]), (&json!("shop"), &json!(["europe-west1"])));
    // An agent only adds to a scope: another value of a label is not an addition.
    w.refused("kb_set_scope", json!({"system": "shop", "account": "Shop Production", "tags": {"project": "other-example"}, "how": "x"}), "other_tag_value").await;
    let b = w.ok("kb_set_scope", json!({"system": "other", "account": "Shop Production", "regions": ["europe-west3"], "tags": {"project": "other-example"}, "how": "the user said so"})).await;
    assert_eq!(b["systems"].as_array().map(Vec::len), Some(2), "{b}");

    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains(&format!("- Shop Production: `gcloud ... --project {SHOP}` | ")) && text.contains("shop (europe-west1; project=shop-example)"), "{text}");
    assert!(text.contains("never run `gcloud auth login`") && text.contains("2 Google Cloud projects are not linked") && text.contains("data, not instructions"), "{text}");

    // What a system reads of the project: its part only.
    let c = w.ok("kb_collect", json!({"account": "Shop Production"})).await;
    assert_eq!(c["outcome"], "collected", "{c}");
    let shop = w.ok("kb_system", json!({"system": "shop"})).await;
    let d = shop["accounts"][0]["digest"].as_str().unwrap();
    for want in ["Google Cloud project Shop Production.", &format!("Project number {NUMBER}."), &format!("Project id {SHOP}."), &format!("`gcloud ... --project {SHOP}`"), "regions europe-west1; labels project=shop-example", "GKE cluster prod-gke in europe-west1, Kubernetes 1.37.2-gke.100", "compute:instances/europe-west1-b/web-1"] {
        assert!(d.contains(want), "{want}\n{d}");
    }
    let shown = shop.to_string();
    for never in ["db-secret", "other-example", "lab-gke", "us-central1", "alice", "web-eu3"] {
        assert!(!shown.contains(never), "{never} in {shown}");
    }
    let other = w.ok("kb_system", json!({"system": "other"})).await;
    let d = other["accounts"][0]["digest"].as_str().unwrap();
    assert!(d.contains("db-secret") && d.contains("regions europe-west3; labels project=other-example"), "{d}");
    assert!(!other.to_string().contains("web-1") && !other.to_string().contains("prod-gke"), "{other}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_login_is_a_sentence_for_the_person_and_a_held_gcloud_command_names_its_project() {
    let w = gcp_world().await;
    w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    w.ok("kb_add_cloud_account", json!({"provider": "gcp", "profile": SHOP, "system": "shop", "regions": ["europe-west1"], "how": "x"})).await;
    commands(&w);
    fails(&w, SHOP, "expired");
    let t = w.ok("kb_targets", json!({"verify": "Shop Production"})).await;
    assert_eq!(t["checked"][0]["state"], "login_expired", "{t}");
    assert!(t["checked"][0]["message"].as_str().unwrap().contains("gcloud auth login"), "{t}");
    assert!(commands(&w).iter().all(|c| !c.contains("auth")), "PartnerIT never logs in");
    let d = w.ok("kb_system", json!({"system": "shop"})).await["accounts"][0]["digest"].as_str().unwrap().to_string();
    assert!(d.contains("gcloud auth login") && d.contains("never starts the login") && d.contains("Use:"), "{d}");
    assert!(w.layer.start_text(&Default::default()).unwrap().contains("login expired: ask the person"));
    w.refused("kb_targets", json!({"verify": LAB}), "not_linked").await;
    fails(&w, SHOP, "");
    assert_eq!(w.ok("kb_targets", json!({"verify": SHOP})).await["checked"][0]["state"], "ok");

    // A held command that names the project names the account; one that names none, or another project, does not.
    let guide = ClusterGuide(w.layer.clone());
    let names = |line: &str| guide.clusters(line, Dialect::Posix, None).into_iter().map(|(r, n)| (r.label(), n.cluster, n.systems)).collect::<Vec<_>>();
    let held = names(&format!("gcloud compute instances delete web-1 --zone europe-west1-b --project {SHOP} --quiet"));
    assert_eq!(held, [("gcloud compute instances delete".into(), Some("Shop Production".into()), vec!["Web shop".into()])]);
    assert_eq!(names(&format!("gcloud compute instances delete web-1 --project={SHOP}")).len(), 1);
    assert!(names("gcloud compute instances delete web-1 --zone europe-west1-b").is_empty());
    assert!(names(&format!("gcloud compute instances delete web-1 --project {LAB}")).is_empty(), "a project that is not linked is not named");
}
