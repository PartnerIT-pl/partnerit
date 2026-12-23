//! A core that sees hundreds of cloud accounts (job-aojw), with generated files and invented names: Azure, Google Cloud and AWS
//! follow one rule. The start instructions have one line, `kb_targets` answers in pages with the linked accounts first, a
//! filter finds one, and disabled subscriptions are said by their number only.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

use kube_world::*;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{AwsSetup, AzureSetup, GcpSetup};
use serde_json::{json, Value};

const MANY: usize = 700;
const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

/// Answers what linking asks; every other command is one that discovery must not run.
const AZ: &str = r#"#!/bin/sh
echo "$*" >> "@DIR@/log"
case "$1 $2" in
  "account show") while [ $# -gt 0 ]; do [ "$1" = --subscription ] && s=$2; shift; done
    printf '{"id":"%s","name":"Linked","tenant":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","state":"Enabled","cloud":"AzureCloud","login":"user"}' "$s" ;;
  "group list") printf '1' ;;
  *) exit 2 ;;
esac
"#;

const GCLOUD: &str = r#"#!/bin/sh
echo "$*" >> "@DIR@/log"
case "$1 $2" in
  "projects describe") printf '{"projectId":"%s","projectNumber":"100000000412","name":"Linked","lifecycleState":"ACTIVE"}' "$3" ;;
  *) exit 2 ;;
esac
"#;

fn program(w: &World, script: &str) -> LocalProgram {
    let p = w.path("cloud-cli");
    std::fs::write(&p, script.replace("@DIR@", &w.dir.path().display().to_string())).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    LocalProgram { program: p.into(), env: Vec::new(), directory: Some(w.path("home")) }
}

fn write(w: &World, file: &str, text: &str) {
    let p = w.path("home").join(file);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn sub(n: usize) -> String {
    format!("11111111-2222-4333-8444-{n:012}")
}

/// Every fourth subscription is disabled, deleted or expired.
fn state(n: usize) -> &'static str {
    match n % 12 {
        3 => "Disabled",
        7 => "Deleted",
        11 => "expired",
        1 => "Warned",
        _ => "Enabled",
    }
}

fn subscriptions(disabled: impl Fn(usize) -> Option<&'static str>) -> String {
    let all: Vec<Value> = (0..MANY)
        .map(|n| json!({"id": sub(n), "name": format!("Team {n:03} {}", if n % 2 == 0 { "Prod" } else { "Test" }), "state": disabled(n).unwrap_or(state(n)), "user": {"name": "alice@example.test", "type": "user"}, "isDefault": n == 0, "tenantId": TENANT, "environmentName": "AzureCloud"}))
        .collect();
    json!({ "subscriptions": all }).to_string()
}

async fn azure() -> World {
    let w = world().await;
    write(&w, ".azure/azureProfile.json", &subscriptions(|_| None));
    w.layer.set_azure(AzureSetup { program: program(&w, AZ), profile_file: Some(w.path("home/.azure/azureProfile.json")), home: Some(w.path("home")) });
    w
}

/// The profiles of an answer, in its order.
fn free(v: &Value) -> Vec<String> {
    v["profiles_not_linked"].as_array().unwrap().iter().map(|p| p["profile"].as_str().unwrap().to_string()).collect()
}

/// Reads every page the way the answers say, and checks that each is bounded and that nothing is listed twice or left out.
async fn pages(w: &World, first: Value, total: usize) -> Vec<String> {
    let (mut all, mut args) = (Vec::new(), first);
    loop {
        let v = w.ok("kb_targets", args).await;
        let page = free(&v);
        assert!(page.len() + v["accounts"].as_array().unwrap().len() <= 50 && v.to_string().len() < 16_000, "{}", v.to_string().len());
        all.extend(page);
        let more = v["more_accounts"].as_str().unwrap();
        assert!(more.contains(&format!("of {total} ")), "{more}");
        match more.split_once("the next page is kb_targets ") {
            Some((_, next)) => args = serde_json::from_str(next).unwrap(),
            None => break,
        }
    }
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len(), "nothing twice");
    all
}

/// One short line, whatever the number.
async fn start_line(w: &World) -> String {
    w.layer.discover_profiles(partnerit_kb_tools::Asker::Core).await;
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.len() < 700, "{text}");
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("not linked to an account")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    lines[0].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundreds_of_subscriptions_are_one_line_and_pages_without_the_disabled_ones() {
    let w = azure().await;
    let line = start_line(&w).await;
    assert!(line.contains("525 Azure subscriptions are not linked") && line.contains("175 disabled") && line.contains("`filter`") && !line.contains("Team"), "{line}");

    let first = w.ok("kb_targets", json!({})).await;
    assert_eq!((free(&first).len(), first["profiles_not_linked_total"].as_u64()), (50, Some(525)), "{first}");
    assert!(first["disabled_left_out"].as_str().unwrap().starts_with("175 disabled") && first["more_accounts"].as_str().unwrap().contains("filter"), "{first}");
    let all = pages(&w, json!({}), 525).await;
    assert_eq!(all.len(), 525);
    assert!(all.contains(&sub(1)) && !all.contains(&sub(3)) && !all.contains(&sub(7)) && !all.contains(&sub(11)), "a warned one works, the disabled ones are out");
    let with = pages(&w, json!({"include_disabled": true}), MANY).await;
    assert_eq!(with.len(), MANY, "asked for, they are there, also on the next pages");

    // One is found by words of its name in any case, or by a part of its id.
    for (filter, n) in [("team 412", 412), ("PROD 412", 412), ("000000000412", 412)] {
        let v = w.ok("kb_targets", json!({ "filter": filter })).await;
        assert_eq!(free(&v), [sub(n)], "{filter}: {v}");
        assert!(v.get("more_accounts").is_none() && v.get("disabled_left_out").is_none(), "{v}");
    }
    let v = w.ok("kb_targets", json!({"filter": "team 403"})).await;
    assert!(free(&v).is_empty() && v["disabled_left_out"].as_str().unwrap().starts_with("1 disabled"), "a disabled one is said, not silently missing: {v}");
    assert_eq!(pages(&w, json!({"filter": "prod"}), 350).await.len(), 350, "the filter goes on to the next page");
    let v = w.ok("kb_targets", json!({"offset": 9000})).await;
    assert!(free(&v).is_empty() && v["more_accounts"].as_str().unwrap().contains("only 525"), "{v}");
    for bad in [json!(-1), json!(2_000_000)] {
        w.refused("kb_targets", json!({ "offset": bad }), "usage").await;
    }
    assert!(!w.path("log").exists(), "nothing was started");

    // The refusal of an unknown name names a few and how to find the right one.
    let text = w.refused("kb_add_cloud_account", json!({"provider": "azure", "profile": "Team 9999", "how": "x"}), "unknown_profile").await;
    assert!(text.contains("505 more") && text.contains("`filter`") && text.len() < 3000 && !text.contains(&sub(3)), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_account_comes_first_also_when_its_subscription_is_disabled_later() {
    let w = azure().await;
    let last = w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": sub(698), "how": "the user said so"})).await;
    w.ok("kb_add_cloud_account", json!({"provider": "azure", "profile": sub(600), "how": "the user said so"})).await;
    // The names in the file are what they were; the linked one is disabled now.
    write(&w, ".azure/azureProfile.json", &(subscriptions(|n| (n == 698).then_some("Disabled")) + " "));
    let v = w.ok("kb_targets", json!({})).await;
    let ids: BTreeSet<&str> = v["accounts"].as_array().unwrap().iter().map(|a| a["profiles"][0]["profile"].as_str().unwrap()).collect();
    assert_eq!(ids, BTreeSet::from([sub(698).as_str(), sub(600).as_str()]), "{v}");
    assert_eq!((v["accounts_total"].as_u64(), v["profiles_not_linked_total"].as_u64(), free(&v).len()), (Some(2), Some(523), 48), "one page holds both: {v}");
    assert_eq!(pages(&w, json!({}), 525).await.len(), 523, "the linked ones move no profile out of the pages");
    let v = w.ok("kb_targets", json!({"filter": sub(698)})).await;
    assert_eq!((v["accounts"][0]["account"].as_str(), v["profiles_not_linked_total"].as_u64()), (last["account"].as_str(), Some(0)), "{v}");
    let v = w.ok("kb_targets", json!({"offset": 50})).await;
    assert!(v["accounts"].as_array().unwrap().is_empty() && v["accounts_total"] == 2, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projects_and_profiles_follow_the_same_rule() {
    let w = world().await;
    for n in 0..MANY {
        write(&w, &format!(".config/gcloud/configurations/config_team{n:03}"), &format!("[core]\naccount = alice@example.test\nproject = invented-{n:03}-example\n"));
    }
    // A second configuration of one project is another name of it.
    write(&w, ".config/gcloud/configurations/config_zz-billing", "[core]\naccount = alice@example.test\nproject = invented-412-example\n");
    w.layer.set_gcp(GcpSetup { program: program(&w, GCLOUD), config_dir: Some(w.path("home/.config/gcloud")), active: None, home: Some(w.path("home")) });
    let line = start_line(&w).await;
    assert!(line.contains("700 Google Cloud projects are not linked") && line.contains("`filter`") && !line.contains("disabled"), "{line}");
    assert_eq!(pages(&w, json!({}), MANY).await.len(), MANY);
    for filter in ["invented-412", "Team412", "zz-billing"] {
        assert_eq!(free(&w.ok("kb_targets", json!({ "filter": filter })).await), ["invented-412-example"], "{filter}");
    }

    // With the profiles of `aws` beside them it is still one line, and one list.
    let config: String = (0..MANY).map(|n| format!("[profile invented{n:03}]\nsso_account_id = {n:012}\nsso_role_name = ReadOnly\nregion = eu-central-1\n")).collect();
    write(&w, ".aws/config", &config);
    w.layer.set_aws(AwsSetup { program: program(&w, "#!/bin/sh\necho \"$*\" >> \"@DIR@/log\"\nexit 2\n"), config_file: Some(w.path("home/.aws/config")), credentials_file: None, home: Some(w.path("home")) });
    let line = start_line(&w).await;
    assert!(line.contains("700 AWS profiles and 700 Google Cloud projects are not linked"), "{line}");
    assert_eq!(pages(&w, json!({}), 2 * MANY).await.len(), 2 * MANY);
    for filter in ["invented655", "000000000655"] {
        assert_eq!(free(&w.ok("kb_targets", json!({ "filter": filter })).await), ["invented655"], "{filter}");
    }
    assert!(!w.path("log").exists(), "nothing was started");

    // Linked, the project is found by the same names as before: its configurations are how the person calls it.
    w.layer.set_gcp(GcpSetup { program: program(&w, GCLOUD), config_dir: Some(w.path("home/.config/gcloud")), active: None, home: Some(w.path("home")) });
    let linked = w.ok("kb_add_cloud_account", json!({"provider": "gcp", "profile": "invented-412-example", "how": "the user said so"})).await;
    for filter in ["invented-412", "Team412", "zz-billing"] {
        let v = w.ok("kb_targets", json!({ "filter": filter })).await;
        assert_eq!((v["accounts_total"].as_u64(), &v["accounts"][0]["account"], v["profiles_not_linked_total"].as_u64()), (Some(1), &linked["account"], Some(0)), "{filter}: {v}");
    }
}

/// The window's list has every subscription, so that the person can choose any of them; an agent's answer has pages instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_window_is_offered_every_subscription() {
    let w = azure().await;
    let v = w.layer.targets_view(true).await;
    assert_eq!(v.profiles_free.len(), MANY);
    assert!(v.profiles_free[..525].iter().all(|p| !p.disabled) && v.profiles_free[525..].iter().all(|p| p.disabled), "the disabled ones are last");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_finds_a_cluster_and_a_context() {
    let w = world().await;
    w.cluster("shop", Some("00000000-0000-4000-8000-0000000000a1"), Some("ZmFrZS1jYS1zaG9w"));
    w.cluster("mail", Some("00000000-0000-4000-8000-0000000000a2"), Some("ZmFrZS1jYS1tYWls"));
    w.config(FILE, &[("shop-admin", "https://shop.example.test:6443"), ("mail-admin", "https://mail.example.test:6443")]);
    w.start();
    w.link("shop-admin").await.unwrap();
    let v = w.ok("kb_targets", json!({"filter": "MAIL"})).await;
    assert_eq!((v["clusters"].as_array().unwrap().len(), v["not_linked"].as_array().unwrap().len(), &v["not_linked"][0]["context"]), (0, 1, &json!("mail-admin")), "{v}");
    let v = w.ok("kb_targets", json!({"filter": "shop-admin"})).await;
    assert_eq!((v["clusters"].as_array().unwrap().len(), v["not_linked"].as_array().unwrap().len()), (1, 0), "{v}");
}
