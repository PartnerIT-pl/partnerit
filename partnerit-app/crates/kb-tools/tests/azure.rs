//! The Azure subscriptions of a core (job-n7uc): discovery, linking a subscription to an account, the states of a login, the
//! collection of groups, AKS clusters and tagged resources, and what agents are told and may do with them, with a fake `az` (a
//! shell script that answers with texts shaped as the Azure CLI prints them) beside the fake `kubectl` of `kube_world`. All
//! ids, names and addresses are fake; nothing here reads the files of the account that runs the tests.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_classify::Dialect;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{AccountRequest, Asker, AwsSetup, AzureSetup, ClusterGuide, ProfileLink, Status};
use partnerit_mcp::ClusterKnowledge;
use partnerit_systems::{ClusterAddition, ClusterEvidence, PlacementScope, Provider};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const SHOP: &str = "11111111-2222-4333-8444-555555555555";
const LAB: &str = "11111111-2222-4333-8444-666666666666";
const BATCH: &str = "11111111-2222-4333-8444-777777777777";
const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const DECOY: &str = "DECOY-TOKEN-MARKER-0123456789";

/// `subs/<id>` says how a subscription fails: `expired` (the login; `account show` still answers, as the real one reads the
/// profile file), `loggedout` (not in the profile), `hang` (waits for a code), `down`, `denied` (may not list groups) and
/// `noaks` (may not list AKS clusters). `subs/<id>.account` is the id `account show` prints (default: the one asked for).
const AZ: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/azlog"
all="$*"; a="$1 $2"; s=
while [ $# -gt 0 ]; do case "$1" in --subscription) s=$2;; esac; shift; done
how=$(cat "$F/subs/$s" 2>/dev/null)
denied() { echo "ERROR: (AuthorizationFailed) The client 'alice@example.test' with object id '00000000-0000-4000-8000-000000000abc' does not have authorization to perform action '$1' over scope '/subscriptions/$s' or the scope is invalid." >&2; exit 1; }
if [ "$a" = "account show" ]; then
  [ "$how" = loggedout ] && { echo "ERROR: Subscription '$s' not found. Check the spelling and casing and try again." >&2; exit 1; }
  id=$(cat "$F/subs/$s.account" 2>/dev/null || echo "$s")
  printf '{"id":"%s","name":"Shop Production","tenant":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","state":"Enabled","cloud":"AzureCloud","login":"%s"}' "$id" "$([ "$s" = 11111111-2222-4333-8444-777777777777 ] && echo servicePrincipal || echo user)"
  exit 0
fi
case "$how" in
  expired) echo "ERROR: AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks by conditional access. The token was issued on 2026-11-01 for alice@example.test. Trace ID: FAKE-TRACE" >&2; exit 1 ;;
  hang) echo "To sign in, use a web browser to open the page https://example.test/devicelogin and enter the code FAKECODE to authenticate." >&2; sleep 60 ;;
  down) echo "HTTPSConnectionPool(host='management.azure.com', port=443): Max retries exceeded with url: /subscriptions" >&2; exit 1 ;;
  denied) denied Microsoft.Resources/subscriptions/resourceGroups/read ;;
esac
case "$a" in
  "group list")
    case "$all" in
      *"length(@)"*) printf '2' ;;
      *"name=='rg-lab'"*) printf '[{"name":"rg-lab","location":"uksouth"}]' ;;
      *"shop-example"*|*"name=='rg-shop-prod'"*) printf '[{"name":"rg-shop-prod","location":"westeurope"}]' ;;
      *"other-example"*) printf '[{"name":"rg-other-secret","location":"northeurope"}]' ;;
      *) printf '[{"name":"rg-shop-prod","location":"westeurope"},{"name":"rg-lab","location":"uksouth"},{"name":"rg-other-secret","location":"northeurope"}]' ;;
    esac ;;
  "aks list")
    [ "$how" = noaks ] && denied Microsoft.ContainerService/managedClusters/read
    printf '[{"name":"prod-aks","group":"rg-shop-prod","location":"westeurope","version":"1.37.2","fqdn":"prod-aks-dns-0a1b2c3d.hcp.westeurope.azmk8s.io","private":null,"created":"2026-11-20T10:11:12+00:00"},{"name":"lab-aks","group":"rg-lab","location":"uksouth","version":"1.36.0","fqdn":"lab-aks-dns-4d5e6f.hcp.uksouth.azmk8s.io","private":null,"created":null}]' ;;
  "resource list")
    case "$all" in
      *"shop-example"*|*"--resource-group rg-shop-prod"*) printf '[{"id":"/subscriptions/%s/resourceGroups/rg-shop-prod/providers/Microsoft.Storage/storageAccounts/shopassets","location":"westeurope"},{"id":"/subscriptions/%s/resourceGroups/rg-shop-prod/providers/Microsoft.ContainerService/managedClusters/prod-aks","location":"westeurope"}]' "$s" "$s" ;;
      *"other-example"*) printf '[{"id":"/subscriptions/%s/resourceGroups/rg-other-secret/providers/Microsoft.Storage/storageAccounts/othersecret","location":"northeurope"}]' "$s" ;;
      *) printf '[]' ;;
    esac ;;
  *) echo "az: error: unknown command" >&2; exit 2 ;;
esac
"#;

const AWS: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/awslog"
a="$1 $2"
case "$a" in
  "sts get-caller-identity") printf '{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"111122223333","Arn":"arn:aws:sts::111122223333:assumed-role/ShopReadOnly/alice@example.test"}' ;;
  "iam list-account-aliases") printf '{"AccountAliases":["shop-prod"]}' ;;
  *) echo "aws: error: unknown command" >&2; exit 252 ;;
esac
"#;

fn profile() -> String {
    // The Azure CLI writes a byte order mark; a token that stands in the file is never read.
    format!(
        "\u{feff}{{\"installationId\":\"FAKE-INSTALL\",\"subscriptions\":[\
{{\"id\":\"{SHOP}\",\"name\":\"Shop Production\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":true,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}},\
{{\"id\":\"{LAB}\",\"name\":\"Lab\",\"state\":\"Enabled\",\"user\":{{\"name\":\"alice@example.test\",\"type\":\"user\"}},\"isDefault\":false,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}},\
{{\"id\":\"{BATCH}\",\"name\":\"Batch\",\"state\":\"Enabled\",\"user\":{{\"name\":\"FAKE-APP-ID\",\"type\":\"servicePrincipal\"}},\"isDefault\":false,\"tenantId\":\"{TENANT}\",\"environmentName\":\"AzureCloud\"}}\
]}}"
    )
}

const FILE: &str = "home/.azure/azureProfile.json";

fn program(w: &World, name: &str, script: &str) -> std::path::PathBuf {
    let p = w.path(name);
    common::executable::write_executable(&p, &script.replace("@DIR@", &w.dir.path().display().to_string()));
    p
}

/// A core with the fake `az` and its profile file beside the token caches that must stay unread.
async fn azure_world() -> World {
    let w = world().await;
    for d in ["home/.azure", "subs"] {
        std::fs::create_dir_all(w.path(d)).unwrap();
    }
    std::fs::write(w.path(FILE), profile()).unwrap();
    for cache in ["msal_token_cache.json", "accessTokens.json", "service_principal_entries.json", "msal_token_cache.bin"] {
        let p = w.path("home/.azure").join(cache);
        std::fs::write(&p, format!("{{\"AccessToken\":\"{DECOY}\"}}")).unwrap();
        // Unreadable: a read of it would be an error that the discovery would have to report.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let az = program(&w, "az", AZ);
    let home = w.path("home");
    let env = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_azure(AzureSetup { program: LocalProgram { program: az.into(), env, directory: Some(home.clone()) }, profile_file: Some(w.path(FILE)), home: Some(home) });
    w
}

fn commands(w: &World) -> Vec<String> {
    let log = std::fs::read_to_string(w.path("azlog")).unwrap_or_default();
    let _ = std::fs::remove_file(w.path("azlog"));
    log.lines().map(str::to_string).collect()
}

fn fails(w: &World, sub: &str, how: &str) {
    std::fs::write(w.path("subs").join(sub), how).unwrap();
}

async fn link(w: &World, sub: &str) -> Result<partnerit_kb_tools::LinkedAccount, partnerit_kb_tools::Refusal> {
    w.layer.link_profile(Asker::Person, &ProfileLink { provider: Some(Provider::Azure), profile: sub, ..ProfileLink::default() }).await
}

fn state(w: &World, sub: &str) -> Option<String> {
    w.layer.linked_profiles().into_iter().find(|l| l.profile == sub).and_then(|l| l.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_reads_the_profile_file_and_never_a_token_cache() {
    let w = world().await;
    for d in ["home/.azure", "subs"] {
        std::fs::create_dir_all(w.path(d)).unwrap();
    }
    std::fs::write(w.path(FILE), profile()).unwrap();
    std::fs::write(w.path("home/.azure/msal_token_cache.json"), DECOY).unwrap();
    assert!(w.layer.discover_profiles(Asker::Core).await.profiles.is_empty(), "without a setup nothing is read");
    let az = program(&w, "az", AZ);
    let home = w.path("home");
    w.layer.set_azure(AzureSetup { program: LocalProgram { program: az.into(), env: vec![], directory: Some(home.clone()) }, profile_file: Some(w.path(FILE)), home: Some(home) });
    let p = w.layer.discover_profiles(Asker::Core).await;
    let list: Vec<(&str, &str, &str, Option<&str>, bool)> = p.profiles.iter().map(|p| (p.provider, p.profile.as_str(), p.login, p.label.as_deref(), p.default)).collect();
    assert_eq!(list, [("azure", SHOP, "user", Some("Shop Production"), true), ("azure", LAB, "user", Some("Lab"), false), ("azure", BATCH, "service_principal", Some("Batch"), false)]);
    assert_eq!((p.profiles[0].config.as_str(), p.profiles[0].region.as_deref()), ("~/.azure/azureProfile.json", None));
    assert!(commands(&w).is_empty() && w.fx.audit_records("kb_local_command").is_empty(), "no process ran");
    let shown = format!("{p:?}");
    for never in ["alice", "FAKE-APP-ID", "FAKE-INSTALL", DECOY] {
        assert!(!shown.contains(never), "{never}");
    }
    assert!(w.systems.hosts().is_empty(), "discovery adds no account");
    // A file that is no profile is a problem of the file, not a crash.
    std::fs::write(w.path(FILE), "{\"unrelated\": true}").unwrap();
    let p = w.layer.discover_profiles(Asker::Core).await;
    assert!(p.profiles.is_empty() && p.problems.len() == 1 && p.problems[0].config.ends_with("azureProfile.json"), "{p:?}");
    // The directory comes from the environment of the core; a relative one means another place in every directory.
    let env = |dir: &'static str| move |k: &str| (k == "AZURE_CONFIG_DIR").then(|| dir.into()).or_else(|| (k == "HOME").then(|| "/home/fake".into()));
    assert_eq!(AzureSetup::from_env(env("/srv/az")).profile_file, Some("/srv/az/azureProfile.json".into()));
    assert_eq!(AzureSetup::from_env(env("relative/az")).profile_file, Some("/home/fake/.azure/azureProfile.json".into()));
    assert_eq!(AzureSetup::from_env(|_| None).profile_file, None, "no home, no file");
    // Every program that is started gets the directory that was read, also in place of a relative one.
    let given = |s: AzureSetup| s.program.env.into_iter().find(|(k, _)| k == "AZURE_CONFIG_DIR").map(|(_, v)| v);
    assert_eq!(given(AzureSetup::from_env(env("/srv/az"))), Some("/srv/az".into()));
    assert_eq!(given(AzureSetup::from_env(env("relative/az"))), Some("/home/fake/.azure".into()));
    assert_eq!(given(AzureSetup::from_env(|k| (k == "HOME").then(|| "/home/fake".into()))), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_makes_one_account_and_contacts_it_once() {
    let w = azure_world().await;
    let r = link(&w, "no-such").await.unwrap_err();
    assert_eq!(r.code, "unknown_profile");
    assert!(r.message.contains(SHOP) && r.message.contains("Shop Production") && commands(&w).is_empty(), "{}", r.message);
    let l = link(&w, SHOP).await.unwrap();
    assert!(l.created);
    assert_eq!((l.record.provider, l.record.machine_name.as_deref()), (Some(Provider::Azure), Some("Shop Production")), "the name of the subscription names the record");
    let cmds = commands(&w);
    assert_eq!(cmds.len(), 2, "what the file says, and one question to Azure: {cmds:?}");
    assert!(cmds[0].starts_with("account show --query") && cmds[1].starts_with("group list --query length(@)"), "{cmds:?}");
    assert!(cmds.iter().all(|c| c.contains(&format!("--subscription {SHOP} --output json --only-show-errors"))), "{cmds:?}");
    assert_eq!(state(&w, SHOP).as_deref(), Some("ok"));
    let facts: Vec<(String, String)> = w.kb.facts(&l.record.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    for want in [("cloud.account", SHOP), ("cloud.tenant", TENANT), ("cloud.alias", "Shop Production"), ("cloud.partition", "azure")] {
        assert!(facts.contains(&(want.0.into(), want.1.into())), "{want:?} in {facts:?}");
    }
    let stored = format!("{:?}{:?}", w.kb.facts(&l.record.id), w.kb.access_entries(&l.record.id, &l.record.systems, false));
    assert!(!stored.contains("alice") && !stored.contains(DECOY) && !stored.contains("FAKE-APP-ID"), "{stored}");
    let lp = l.profile.unwrap();
    assert_eq!((lp.provider, lp.profile.as_str(), lp.command.as_str(), lp.login.as_deref()), ("azure", SHOP, &*format!("az ... --subscription {SHOP}"), Some("user")));
    // By its name, when only one subscription has it: it is the same record, and nothing is contacted again.
    let again = link(&w, "Shop Production").await.unwrap();
    assert!(!again.created && commands(&w).is_empty());
    // Another subscription of the same account does not exist; another one is another record.
    let lab = link(&w, LAB).await.unwrap();
    assert!(lab.created && lab.record.id != l.record.id && w.systems.hosts().len() == 2);
    let rec = w.fx.audit_records("kb_account_linked");
    assert_eq!(rec.len(), 2);
    assert_eq!((&rec[0]["data"]["profile"], &rec[0]["data"]["how"], &rec[0]["data"]["by"]), (&SHOP.into(), &"created".into(), &"person".into()));
    let cmds = w.fx.audit_records("kb_local_command");
    assert!(cmds.iter().all(|c| c["data"]["program"] == "az" && c["data"]["outcome"] == "ok" && !c.to_string().contains("alice")), "{cmds:?}");
    assert!(w.incidents.0.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logins_and_silence_are_states() {
    let w = azure_world().await;
    fails(&w, SHOP, "expired");
    let r = link(&w, SHOP).await.unwrap_err();
    assert_eq!(r.code, "login_expired");
    assert!(r.message.contains(&format!("az login --tenant {TENANT}")) && r.message.contains("never starts the login"), "{}", r.message);
    assert!(!r.message.contains("alice") && !r.message.contains("FAKE-TRACE") && !r.message.contains("conditional access"), "only a fixed sentence: {}", r.message);
    assert!(commands(&w).iter().all(|c| !c.starts_with("login")), "an expired login is not repaired by PartnerIT");
    fails(&w, SHOP, "loggedout");
    assert_eq!(link(&w, SHOP).await.unwrap_err().code, "login_expired", "a subscription that left the profile");
    fails(&w, LAB, "hang");
    let t = std::time::Instant::now();
    let r = link(&w, LAB).await.unwrap_err();
    assert_eq!(r.code, "needs_person");
    assert!(t.elapsed().as_secs() < 45 && !r.message.contains("FAKECODE"), "{} {:?}", r.message, t.elapsed());
    fails(&w, BATCH, "down");
    assert_eq!(link(&w, BATCH).await.unwrap_err().code, "unreachable");
    assert!(w.systems.hosts().is_empty(), "a refused link records nothing");
    // A login that may not list groups still works.
    fails(&w, LAB, "denied");
    assert!(link(&w, LAB).await.unwrap().created);
    // A login that was fine and then expired keeps what was recorded and says why it is not trusted.
    fails(&w, SHOP, "");
    let l = link(&w, SHOP).await.unwrap();
    fails(&w, SHOP, "expired");
    let h = w.systems.host(&l.record.id).unwrap();
    assert!(w.layer.ensure_account_checked(Asker::Agent(&caller()), &h).await.is_empty(), "a check younger than 24 hours is not repeated");
    let r = w.layer.collect_account(Asker::Agent(&caller()), &l.record.id, &AccountRequest::default()).await.unwrap();
    assert_eq!((r.outcome, r.check.as_ref().map(|c| c.state)), ("not_collected", Some("login_expired")), "{r:?}");
    assert_eq!(state(&w, SHOP).as_deref(), Some("login_expired"));
    assert!(r.message.contains(&format!("az login --tenant {TENANT}")), "{}", r.message);
    assert!(w.kb.facts(&l.record.id).iter().any(|f| f.key == "cloud.account"), "what was recorded stays");
    // A service principal has no `az login` for the person to run here: its secret is theirs.
    fails(&w, BATCH, "expired");
    let r = link(&w, BATCH).await.unwrap_err();
    assert!(!r.message.contains("az login") && r.message.contains("sign in again"), "{}", r.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_that_left_the_file_is_unlinked_and_the_providers_leave_each_other_alone() {
    let w = azure_world().await;
    std::fs::create_dir_all(w.path("home/.aws")).unwrap();
    std::fs::write(w.path("home/.aws/config"), "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n").unwrap();
    let aws = program(&w, "aws", AWS);
    let home = w.path("home");
    let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_aws(AwsSetup { program: LocalProgram { program: aws.into(), env, directory: Some(home.clone()) }, config_file: Some(w.path("home/.aws/config")), credentials_file: None, home: Some(home) });
    let az = link(&w, SHOP).await.unwrap().record;
    let aws_account = w.layer.link_profile(Asker::Person, &ProfileLink { profile: "shop-sso", ..ProfileLink::default() }).await.unwrap().record;
    assert_eq!((az.provider, aws_account.provider), (Some(Provider::Azure), Some(Provider::Aws)));
    assert_ne!(az.id, aws_account.id);
    // Each provider's files are looked at for its own accounts only: neither binding is lost to the other's discovery.
    std::fs::write(w.path("home/.aws/config"), "[profile shop-sso]\nsso_account_id = 111122223333\nregion = eu-central-1\n# touched\n").unwrap();
    std::fs::write(w.path(FILE), profile().replace("Lab", "Lab ")).unwrap();
    let p = w.layer.discover_profiles(Asker::Core).await;
    assert_eq!((state(&w, SHOP).as_deref(), state(&w, "shop-sso").as_deref()), (Some("ok"), Some("ok")), "{p:?}");
    assert_eq!(p.profiles.iter().filter(|p| p.provider == "aws").count(), 1);
    assert_eq!(p.profiles.iter().filter(|p| p.provider == "azure").count(), 3);
    // The subscription leaves the file (a logout): its link is gone, the AWS one stays.
    std::fs::write(w.path(FILE), "{\"subscriptions\": []}").unwrap();
    w.layer.discover_profiles(Asker::Core).await;
    assert_eq!((state(&w, SHOP), state(&w, "shop-sso").as_deref()), (None, Some("ok")));
    assert!(w.layer.linked_profiles_of(&w.systems.host(&az.id).unwrap()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_reads_groups_clusters_and_the_resources_of_a_system() {
    let w = azure_world().await;
    let a = link(&w, SHOP).await.unwrap().record;
    let uid = "00000000-0000-4000-8000-0000000fa4e2";
    let ClusterAddition::Created(aks) = w.systems.add_cluster(&ClusterEvidence::new("https://prod-aks-dns-0a1b2c3d.hcp.westeurope.azmk8s.io:443", Some(uid), None).unwrap(), "aks", None, None).unwrap() else { panic!("not created") };
    let c = caller();
    let collect = |system: Option<&str>, refresh| {
        let req = AccountRequest { system: system.map(str::to_string), refresh, ..Default::default() };
        let (w, a, c) = (&w, &a, &c);
        async move { w.layer.collect_account(Asker::Agent(c), &a.id, &req).await.unwrap() }
    };
    let status = |r: &partnerit_kb_tools::AccountReport, id: &str| r.collectors.iter().find(|c| c.collector == id).map(|c| c.status);
    let facts = |prefix: &str| w.kb.facts(&a.id).into_iter().filter(|f| f.key.starts_with(prefix)).map(|f| f.key).collect::<Vec<_>>();
    // No system names its tags or its group: groups and clusters are read, the resources are not, and the message says what to do.
    commands(&w);
    let r = collect(None, false).await;
    assert_eq!((status(&r, "azure.groups"), status(&r, "azure.aks"), status(&r, "azure.resources")), (Some(Status::Run), Some(Status::Run), Some(Status::Skipped)), "{r:?}");
    assert!(r.message.contains("name them first"), "{}", r.message);
    assert!(commands(&w).iter().all(|c| !c.starts_with("resource list")));
    assert_eq!(facts("region[westeurope].resource[aks:cluster/prod-aks]").len(), 4);
    assert_eq!(facts("region[uksouth].resource[group:rg-lab]").len(), 1, "a group read without a filter has no tags to show");
    assert_eq!(r.clusters_linked, 1);
    let k = w.kb.facts(&aks.id).into_iter().map(|f| (f.key, f.value.display())).collect::<Vec<_>>();
    for want in [("k8s.cloud.account", SHOP), ("k8s.cloud.cluster", "prod-aks"), ("k8s.cloud.region", "westeurope"), ("k8s.cloud.service", "aks")] {
        assert!(k.contains(&(want.0.into(), want.1.into())), "{want:?} in {k:?}");
    }
    let of = w.layer.account_of_cluster(&w.systems.host(&aks.id).unwrap()).unwrap();
    assert_eq!((of.record, of.service, of.cluster), (a.id.clone(), "aks", "prod-aks".to_string()));

    // A system with a location, a resource group and a tag: its part is read, and nothing of the others.
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    let scope = PlacementScope { regions: vec!["westeurope".into()], resource_groups: vec!["rg-shop-prod".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() };
    w.systems.place(&a.id, &shop.id, &scope).unwrap();
    commands(&w);
    let r = collect(Some(&shop.id), false).await;
    assert_eq!((status(&r, "azure.resources"), status(&r, "azure.groups")), (Some(Status::Run), Some(Status::Run)), "{r:?}");
    let cmds = commands(&w);
    let list: Vec<&String> = cmds.iter().filter(|c| c.starts_with("resource list")).collect();
    assert!(list.len() == 1 && list[0].contains("--resource-group rg-shop-prod") && list[0].contains("tags.\"Project\"=='shop-example'"), "{cmds:?}");
    assert!(cmds.iter().all(|c| ["account show", "group list", "aks list", "resource list"].iter().any(|p| c.starts_with(p))), "only reads: {cmds:?}");
    let keys = facts("region[");
    for want in ["region[westeurope].resource[storage:storageAccounts/shopassets].tags", "region[westeurope].resource[aks:cluster/prod-aks].tags", "region[westeurope].resource[group:rg-shop-prod].tags"] {
        assert!(keys.contains(&want.to_string()), "{want} in {keys:?}");
    }
    let tags = w.kb.facts(&a.id).into_iter().find(|f| f.key == "region[westeurope].resource[storage:storageAccounts/shopassets].tags").unwrap().value;
    assert_eq!(tags, partnerit_kb::Value::List(vec!["Project=shop-example".into()]), "the tags of the scope; a resource group is no tag");
    // Two groups: one command of each kind for each group, and nothing else of the subscription is asked.
    w.systems.set_scope(&a.id, &shop.id, &PlacementScope { resource_groups: vec!["rg-shop-prod".into(), "rg-lab".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() }).unwrap();
    commands(&w);
    let r = collect(Some(&shop.id), true).await;
    assert_eq!((status(&r, "azure.resources"), status(&r, "azure.groups")), (Some(Status::Run), Some(Status::Run)), "{r:?}");
    let cmds = commands(&w);
    let per = |what: &str| cmds.iter().filter(|c| c.starts_with(what)).cloned().collect::<Vec<_>>();
    let (lists, groups) = (per("resource list"), per("group list --query [?"));
    assert!(lists.len() == 2 && lists.iter().any(|c| c.contains("--resource-group rg-shop-prod")) && lists.iter().any(|c| c.contains("--resource-group rg-lab")), "{cmds:?}");
    assert!(groups.len() == 2 && groups.iter().any(|c| c.contains("name=='rg-shop-prod'")) && groups.iter().any(|c| c.contains("name=='rg-lab'")), "{cmds:?}");
    // Younger than 24 hours: nothing is read again without `refresh`, only the check.
    commands(&w);
    let r = collect(Some(&shop.id), false).await;
    assert_eq!(r.outcome, "nothing_to_run", "{r:?}");
    assert!(commands(&w).iter().all(|c| c.starts_with("account show") || c.starts_with("group list --query length")));
    let stored = format!("{:?}", w.kb.facts(&a.id));
    assert!(!stored.contains("alice") && !stored.contains(DECOY) && w.incidents.0.lock().unwrap().is_empty());
    // A login that may not list AKS clusters: the part fails and says so; the rest of the account stays.
    fails(&w, SHOP, "noaks");
    let r = collect(None, true).await;
    assert_eq!(status(&r, "azure.aks"), Some(Status::Failed), "{r:?}");
    assert!(r.collectors.iter().find(|c| c.collector == "azure.aks").and_then(|c| c.reason.clone()).unwrap().starts_with("not_readable"), "{r:?}");
    assert!(!r.collectors.iter().any(|c| c.reason.as_deref().is_some_and(|m| m.contains("alice") || m.contains("object id"))), "{r:?}");
    let done = w.fx.audit_records("kb_collected");
    assert_eq!((&done.last().unwrap()["data"]["protocol"], &done.last().unwrap()["data"]["profile"]), (&"cloud".into(), &SHOP.into()));
    // The collectors of another provider are no collectors of this one.
    let e = w.layer.collect_account(Asker::Person, &a.id, &AccountRequest { collectors: Some(vec!["aws.eks".into()]), ..Default::default() }).await.unwrap_err();
    assert_eq!(e.code, "unknown_collector");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_links_a_subscription_places_a_system_and_reads_it() {
    let w = azure_world().await;
    let t = w.ok("kb_targets", json!({})).await;
    assert_eq!((t["accounts_total"].as_u64(), t["profiles_not_linked_total"].as_u64(), &t["profiles_not_linked"][0]["provider"], &t["profiles_not_linked"][0]["profile"]), (Some(0), Some(3), &json!("azure"), &json!(SHOP)), "{t}");
    assert_eq!(t["profiles_not_linked"][0]["subscription_name"], "Shop Production");
    assert!(commands(&w).is_empty(), "discovery contacts nothing");
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains("3 Azure subscriptions are not linked") && text.contains("`provider` azure") && text.contains("--subscription"), "{text}");

    w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    w.systems.create_system("Other", "other", &[], "person").unwrap();
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    for (args, code) in [
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "how": "x"}), "scope_required"),
        (json!({"provider": "azure", "profile": SHOP, "regions": ["westeurope"], "how": "x"}), "usage"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "regions": ["westeurope"], "whole_account": true, "how": "x"}), "usage"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "regions": ["eu-central-1"], "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "regions": ["West Europe"], "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "resource_groups": (0..17).map(|i| format!("rg-{i}")).collect::<Vec<_>>(), "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "resource_groups": ["a/b"], "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "resource_groups": ["x."], "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "tags": {"Project": "a b,c"}, "how": "x"}), "invalid_argument"),
        (json!({"provider": "azure", "profile": SHOP, "system": "shop", "tags": {"Project": token}, "how": "x"}), "secret_refused"),
        (json!({"provider": "azure", "profile": SHOP, "region": "westeurope", "how": "x"}), "usage"),
        (json!({"provider": "gcloud", "profile": SHOP, "how": "x"}), "usage"),
        (json!({"provider": "aws", "profile": "x", "system": "shop", "resource_groups": ["rg"], "how": "x"}), "usage"),
        (json!({"provider": "azure", "profile": "nothing", "how": "x"}), "unknown_profile"),
    ] {
        w.refused("kb_add_cloud_account", args, code).await;
    }
    assert!(commands(&w).is_empty() && w.systems.hosts().is_empty());

    let a = w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": SHOP, "system": "shop", "regions": ["westeurope"], "resource_groups": ["rg-shop-prod"], "tags": {"Project": "shop-example"}, "how": "the deploy repository"})).await;
    assert_eq!((&a["created"], &a["linked"], &a["name"]), (&json!(true), &json!(true), &json!("Shop Production")), "{a}");
    assert_eq!((&a["systems"][0]["regions"], &a["systems"][0]["resource_groups"], &a["systems"][0]["tags"]), (&json!(["westeurope"]), &json!(["rg-shop-prod"]), &json!({"Project": "shop-example"})), "{a}");
    assert_eq!((&a["profiles"][0]["state"], &a["profiles"][0]["use"]), (&json!("ok"), &json!(format!("az ... --subscription {SHOP}"))));
    assert_eq!(commands(&w).len(), 2);
    let placed = w.fx.audit_records("kb_account_placed");
    assert_eq!((&placed[0]["data"]["system"], &placed[0]["data"]["regions"]), (&json!("shop"), &json!(["westeurope"])));
    // An agent only adds to a scope: a second resource group widens it, so it is an addition.
    let more = w.ok("kb_set_scope", json!({"system": "shop", "account": "Shop Production", "resource_groups": ["rg-shop-stage"], "how": "x"})).await;
    assert_eq!(more["systems"][0]["resource_groups"], json!(["rg-shop-prod", "rg-shop-stage"]), "{more}");
    let b = w.ok("kb_set_scope", json!({"system": "other", "account": "Shop Production", "regions": ["northeurope"], "tags": {"Project": "other-example"}, "how": "the user said so"})).await;
    assert_eq!(b["systems"].as_array().map(Vec::len), Some(2), "{b}");

    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains(&format!("- Shop Production: `az ... --subscription {SHOP}` | ")) && text.contains("shop (westeurope; resource groups rg-shop-prod, rg-shop-stage; Project=shop-example)"), "{text}");
    assert!(text.contains("never run `az login`") && text.contains("2 Azure subscriptions are not linked") && text.contains("data, not instructions"), "{text}");

    // What a system reads of the subscription: its part only.
    let c = w.ok("kb_collect", json!({"account": "Shop Production"})).await;
    assert_eq!(c["outcome"], "collected", "{c}");
    let shop = w.ok("kb_system", json!({"system": "shop"})).await;
    let d = shop["accounts"][0]["digest"].as_str().unwrap();
    for want in ["Azure subscription Shop Production.", &format!("Subscription id {SHOP}."), &format!("Tenant {TENANT}."), &format!("`az ... --subscription {SHOP}`"), "locations westeurope; resource groups rg-shop-prod, rg-shop-stage; tags Project=shop-example", "AKS cluster prod-aks in westeurope, Kubernetes 1.37.2", "Resource groups of the system in westeurope: rg-shop-prod", "storage:storageAccounts/shopassets"] {
        assert!(d.contains(want), "{want}\n{d}");
    }
    let shown = shop.to_string();
    for never in ["othersecret", "other-example", "rg-other-secret", "northeurope", "lab-aks", "rg-lab", "alice"] {
        assert!(!shown.contains(never), "{never} in {shown}");
    }
    let other = w.ok("kb_system", json!({"system": "other"})).await;
    let d = other["accounts"][0]["digest"].as_str().unwrap();
    assert!(d.contains("othersecret") && d.contains("locations northeurope; tags Project=other-example"), "{d}");
    assert!(!other.to_string().contains("shopassets") && !other.to_string().contains("prod-aks"), "{other}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_login_is_a_sentence_for_the_person_and_a_held_az_command_names_its_account() {
    let w = azure_world().await;
    w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": SHOP, "system": "shop", "regions": ["westeurope"], "how": "x"})).await;
    commands(&w);
    fails(&w, SHOP, "expired");
    let t = w.ok("kb_targets", json!({"verify": "Shop Production"})).await;
    assert_eq!(t["checked"][0]["state"], "login_expired", "{t}");
    assert!(t["checked"][0]["message"].as_str().unwrap().contains(&format!("az login --tenant {TENANT}")), "{t}");
    assert!(commands(&w).iter().all(|c| !c.starts_with("login")), "PartnerIT never logs in");
    let d = w.ok("kb_system", json!({"system": "shop"})).await["accounts"][0]["digest"].as_str().unwrap().to_string();
    assert!(d.contains(&format!("az login --tenant {TENANT}")) && d.contains("never starts the login") && d.contains("Use:"), "{d}");
    assert!(w.layer.start_text(&Default::default()).unwrap().contains("login expired: ask the person"));
    w.refused("kb_targets", json!({"verify": LAB}), "not_linked").await;
    fails(&w, SHOP, "");
    assert_eq!(w.ok("kb_targets", json!({"verify": SHOP})).await["checked"][0]["state"], "ok");

    // A held command that names the subscription (by its id or its name) names the account; one that names none does not.
    let guide = ClusterGuide(w.layer.clone());
    let names = |line: &str| guide.clusters(line, Dialect::Posix, None).into_iter().map(|(r, n)| (r.label(), n.cluster, n.systems)).collect::<Vec<_>>();
    let by_id = names(&format!("az group delete --name rg-shop-prod --subscription {SHOP} --yes"));
    assert_eq!(by_id, [("az group delete".into(), Some("Shop Production".into()), vec!["Web shop".into()])]);
    assert_eq!(names("az group delete --name rg-shop-prod --subscription 'Shop Production' --yes").len(), 1);
    assert!(names("az group delete --name rg-shop-prod --yes").is_empty());
    assert!(names(&format!("az group delete --name rg --subscription {LAB} --yes")).is_empty(), "a subscription that is not linked is not named");
}

// ---- the outputs of a real az, sanitised (tests/fixtures/azure; azure_real_aks.sh writes them)

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/azure");

/// An `az` that answers with the fixture files, for the subscription of `account-show.json` only.
const SERVING: &str = r#"#!/bin/sh
F=@FIX@
echo "$*" >> "@DIR@/azlog"
all="$*"; a="$1 $2"; s=
while [ $# -gt 0 ]; do case "$1" in --subscription) s=$2;; esac; shift; done
[ "$s" = "@SUB@" ] || { cat "$F/not-found.txt" >&2; exit 1; }
case "$a" in
  "account show") cat "$F/account-show.json" ;;
  "group list") case "$all" in *"length(@)"*) cat "$F/group-count.json" ;; *) cat "$F/group-list.json" ;; esac ;;
  "aks list") cat "$F/aks-list.json" ;;
  "resource list") cat "$F/resource-list.json" ;;
  *) echo "az: error: unknown command" >&2; exit 2 ;;
esac
"#;

fn fixture(name: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_captured_outputs_of_a_real_az_run_the_whole_flow() {
    let account = fixture("account-show.json");
    let (sub, tenant) = (account["id"].as_str().unwrap().to_string(), account["tenant"].as_str().unwrap().to_string());
    let (rg, cluster) = (fixture("group-list.json")[0].clone(), fixture("aks-list.json")[0].clone());
    let (group, group_location) = (rg["name"].as_str().unwrap(), rg["location"].as_str().unwrap());
    // The group and the cluster need not lie in one location (a policy of the subscription may allow few).
    let (location, name, fqdn) = (cluster["location"].as_str().unwrap(), cluster["name"].as_str().unwrap(), cluster["fqdn"].as_str().unwrap());
    assert!(![sub.as_str(), tenant.as_str()].iter().any(|id| !id.starts_with("00000000-0000-4000-8000-")), "a fixture holds a real id");
    let other = "00000000-0000-4000-8000-0000000000aa";

    let w = world().await;
    std::fs::create_dir_all(w.path("home/.azure")).unwrap();
    let entry = |id: &str, n: &str| format!("{{\"id\":\"{id}\",\"name\":\"{n}\",\"state\":\"Enabled\",\"user\":{{\"name\":\"user@example.test\",\"type\":\"user\"}},\"isDefault\":false,\"tenantId\":\"{tenant}\",\"environmentName\":\"AzureCloud\"}}");
    std::fs::write(w.path(FILE), format!("{{\"subscriptions\":[{},{}]}}", entry(&sub, "Fixture"), entry(other, "Elsewhere"))).unwrap();
    let az = program(&w, "az", &SERVING.replace("@FIX@", FIXTURES).replace("@SUB@", &sub));
    let home = w.path("home");
    let env = partnerit_kb::azure::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_azure(AzureSetup { program: LocalProgram { program: az.into(), env, directory: Some(home.clone()) }, profile_file: Some(w.path(FILE)), home: Some(home) });

    // What the CLI prints of a subscription that is not there is a login for the person, not a crash.
    assert_eq!(link(&w, other).await.unwrap_err().code, "login_expired");
    commands(&w);

    // Link with a part of the subscription, read it, and the cluster is linked to the registered one with the same address.
    w.systems.create_system("Billing", "billing", &[], "person").unwrap();
    let ClusterAddition::Created(aks) = w.systems.add_cluster(&ClusterEvidence::new(&format!("https://{fqdn}:443"), Some("00000000-0000-4000-8000-0000000fa4e4"), None).unwrap(), "aks", None, None).unwrap() else { panic!("not created") };
    let a = w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": sub, "system": "billing", "regions": [location, group_location], "resource_groups": [group], "tags": {"system": "billing-test"}, "how": "the fixtures"})).await;
    assert_eq!(a["profiles"][0]["state"], "ok", "{a}");
    let id = a["account"].as_str().unwrap().to_string();
    let r = w.layer.collect_account(Asker::Person, &id, &AccountRequest { refresh: true, ..Default::default() }).await.unwrap();
    assert_eq!((r.outcome, r.clusters_linked), ("collected", 1), "{r:?}");
    let facts: std::collections::BTreeMap<String, String> = w.kb.facts(&id).into_iter().map(|f| (f.key, f.value.display())).collect();
    let key = format!("region[{location}].resource[aks:cluster/{name}]");
    for field in ["version", "endpoint", "tags"] {
        assert!(facts.contains_key(&format!("{key}.{field}")), "{field} in {:?}", facts.keys().collect::<Vec<_>>());
    }
    assert_eq!(facts[&format!("{key}.version")], cluster["version"].as_str().unwrap());
    assert_eq!(facts[&format!("{key}.group")], group);
    assert!(facts[&format!("{key}.tags")].contains("system=billing-test"));
    assert!(facts.contains_key(&format!("region[{group_location}].resource[group:{group}]")), "the resource group is a fact too");
    let k: std::collections::BTreeMap<String, String> = w.kb.facts(&aks.id).into_iter().map(|f| (f.key, f.value.display())).collect();
    for (key, want) in [("k8s.cloud.cluster", name), ("k8s.cloud.region", location), ("k8s.cloud.service", "aks"), ("k8s.cloud.account", sub.as_str())] {
        assert_eq!(k.get(key).map(String::as_str), Some(want), "{key}");
    }
    let d = w.ok("kb_system", json!({"system": "billing"})).await;
    let digest = d["accounts"][0]["digest"].as_str().unwrap();
    assert!(digest.contains(&format!("AKS cluster {name} in {location}")) && digest.contains("Registered as the cluster"), "{digest}");
    assert!(w.ok("kb_system", json!({"host": aks.short_id()})).await.to_string().contains("It is the AKS cluster"));
    let cmds = commands(&w);
    assert!(cmds.iter().all(|c| c.contains(&format!("--subscription {sub} "))), "{cmds:?}");
}
