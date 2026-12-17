//! What agents are told about AWS accounts, and how they add them (job-iwj4.11), with a fake `aws` (a shell script that answers
//! with recorded texts) beside the fake `kubectl` of `kube_world`: `kb_add_cloud_account`, `kb_targets`, `kb_set_scope`,
//! `kb_collect` and `kb_system` for an account, the index in the start instructions and the account of a held `aws` command.
//! All names, accounts and addresses are fake.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_classify::Dialect;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{AwsSetup, ClusterGuide};
use partnerit_mcp::ClusterKnowledge;
use partnerit_systems::{ClusterAddition, ClusterEvidence, Host};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

/// `profiles/<name>` says how a profile fails (`expired`), `profiles/<name>.account` is the account it reaches (default
/// 111122223333). The resources depend on the tag the search names.
const AWS: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/awslog"
all="$*"; a="$1 $2"; p=; r=
while [ $# -gt 0 ]; do case "$1" in --profile) p=$2;; --region) r=$2;; esac; shift; done
case $(cat "$F/profiles/$p" 2>/dev/null) in
  expired) echo 'Error loading SSO Token: Token for https://corp.example.test/start does not exist' >&2; exit 255 ;;
esac
account=$(cat "$F/profiles/$p.account" 2>/dev/null || echo 111122223333)
case "$a" in
  "sts get-caller-identity") printf '{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/ShopReadOnly/alice@example.test"}' "$account" "$account" ;;
  "iam list-account-aliases") printf '{"AccountAliases":["shop-prod"]}' ;;
  "eks list-clusters") printf '{"names":["prod-eu"],"next":null}' ;;
  "eks describe-cluster") printf '{"arn":"arn:aws:eks:%s:%s:cluster/prod-eu","version":"1.37","endpoint":"https://ABCDEF0123456789.gr7.%s.eks.amazonaws.com","created":"2026-11-20T10:11:12+00:00"}' "$r" "$account" "$r" ;;
  "resourcegroupstaggingapi get-resources")
    case "$all" in
      *Values=shop-example*) printf '{"arns":["arn:aws:s3:::shop-assets-example","arn:aws:rds:%s:%s:db:shop-main"],"next":null}' "$r" "$account" ;;
      *Values=other-example*) printf '{"arns":["arn:aws:s3:::other-secret-bucket"],"next":null}' ;;
      *) printf '{"arns":[],"next":null}' ;;
    esac ;;
  *) echo "aws: error: unknown command" >&2; exit 252 ;;
esac
"#;

const CONFIG: &str = "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n\n[sso-session corp]\nsso_start_url = https://corp.example.test/start\n\n[profile lab]\nregion = eu-west-1\ncredential_source = Ec2InstanceMetadata\n\n[profile no-region]\nsso_account_id = 111122223333\n";
const AWSFILE: &str = "home/.aws/config";

/// A core with the fake `aws` and the fake `kubectl`; the kubectl is started by the test that needs clusters.
async fn aws_world() -> World {
    let w = world().await;
    for d in ["home/.aws", "profiles"] {
        std::fs::create_dir_all(w.path(d)).unwrap();
    }
    std::fs::write(w.path(AWSFILE), CONFIG).unwrap();
    let program = w.path("aws");
    std::fs::write(&program, AWS.replace("@DIR@", &w.dir.path().display().to_string())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = w.path("home");
    let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_aws(AwsSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, config_file: Some(w.path(AWSFILE)), credentials_file: Some(w.path("home/.aws/credentials")), home: Some(home) });
    w
}

fn aws_commands(w: &World) -> Vec<String> {
    let log = std::fs::read_to_string(w.path("awslog")).unwrap_or_default();
    let _ = std::fs::remove_file(w.path("awslog"));
    log.lines().map(str::to_string).collect()
}

/// The account `shop-prod` linked through `shop-sso`, with the systems `shop` (tag Project=shop-example, region eu-central-1)
/// and `other` (tag Project=other-example, region eu-west-1).
async fn linked_account() -> (World, Host) {
    let w = aws_world().await;
    w.systems.create_system("Web shop", "shop", None, "person").unwrap();
    w.systems.create_system("Other", "other", None, "person").unwrap();
    let a = w.ok("kb_add_cloud_account", json!({"profile": "shop-sso", "system": "shop", "regions": ["eu-central-1"], "tags": {"Project": "shop-example"}, "how": "the deploy repository"})).await;
    let record = w.systems.host(a["account"].as_str().unwrap()).unwrap();
    w.ok("kb_set_scope", json!({"system": "other", "account": "shop-prod", "regions": ["eu-west-1"], "tags": {"Project": "other-example"}, "how": "the user said so"})).await;
    (w, record)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_adds_an_account_and_the_next_one_finds_it_in_its_instructions() {
    let w = aws_world().await;
    let told = Arc::new(Mutex::new(Vec::new()));
    let t = told.clone();
    w.layer.on_new_host(Arc::new(move |h: Host| t.lock().unwrap().push((h.id, h.systems.len()))));
    let t = w.ok("kb_targets", json!({})).await;
    assert_eq!((t["accounts_total"].as_u64(), t["profiles_not_linked_total"].as_u64(), &t["profiles_not_linked"][0]["profile"]), (Some(0), Some(3), &json!("lab")), "{t}");
    assert!(aws_commands(&w).is_empty(), "discovery contacts nothing");
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains("3 AWS profiles are not linked") && text.contains("kb_add_cloud_account") && text.len() < 600, "{text}");

    // Refusals that need no AWS: nothing is contacted or recorded.
    w.systems.create_system("Web shop", "shop", None, "person").unwrap();
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    for (args, code) in [
        (json!({"profile": "shop-sso", "system": "shop", "how": "x"}), "scope_required"),
        (json!({"profile": "shop-sso", "regions": ["eu-central-1"], "how": "x"}), "usage"),
        (json!({"profile": "shop-sso", "system": "shop", "regions": ["eu-central-1"], "whole_account": true, "how": "x"}), "usage"),
        (json!({"profile": "shop-sso", "system": "nothing", "regions": ["eu-central-1"], "how": "x"}), "unknown_system"),
        (json!({"profile": "shop-sso", "system": "shop", "regions": ["Not A Region"], "how": "x"}), "invalid_argument"),
        (json!({"profile": "shop-sso", "system": "shop", "tags": {"Project": "a b,c"}, "how": "x"}), "invalid_argument"),
        (json!({"profile": "shop-sso", "system": "shop", "tags": {"Project": token}, "how": "x"}), "secret_refused"),
        (json!({"profile": "shop-sso", "system": "shop", "regions": [token], "how": "x"}), "secret_refused"),
        (json!({"profile": "nothing", "how": "x"}), "unknown_profile"),
        (json!({"profile": "no-region", "how": "x"}), "no_region"),
    ] {
        w.refused("kb_add_cloud_account", args, code).await;
    }
    assert!(aws_commands(&w).is_empty() && told.lock().unwrap().is_empty() && w.systems.hosts().is_empty());

    let a = w.ok("kb_add_cloud_account", json!({"profile": "shop-sso", "system": "shop", "regions": ["eu-central-1"], "tags": {"Project": "shop-example"}, "how": "the deploy repository"})).await;
    assert_eq!((&a["created"], &a["linked"], &a["name"], &a["systems"][0]["regions"], &a["systems"][0]["tags"]), (&json!(true), &json!(true), &json!("shop-prod"), &json!(["eu-central-1"]), &json!({"Project": "shop-example"})), "{a}");
    assert_eq!(a["profiles"][0]["state"], "ok");
    assert_eq!(*told.lock().unwrap(), [(a["account"].as_str().unwrap().to_string(), 1)], "the person is notified once, when the system is known");
    let linked = w.audit("kb_account_linked");
    assert_eq!((&linked[0]["data"]["how"], &linked[0]["data"]["by"], &linked[0]["data"]["profile"]), (&json!("created"), &json!("agent"), &json!("shop-sso")));
    let placed = w.audit("kb_account_placed");
    assert_eq!((&placed[0]["data"]["system"], &placed[0]["data"]["regions"], &placed[0]["data"]["tags"], &placed[0]["data"]["how"]), (&json!("shop"), &json!(["eu-central-1"]), &json!({"Project": "shop-example"}), &json!("the deploy repository")));
    assert_eq!(aws_commands(&w).len(), 2, "who am I, and the alias: nothing else");
    // Again: nothing new, and nothing is contacted.
    let again = w.ok("kb_add_cloud_account", json!({"profile": "shop-sso", "system": "shop", "regions": ["eu-central-1"], "tags": {"Project": "shop-example"}, "how": "x"})).await;
    assert_eq!((&again["created"], &again["linked"]), (&json!(false), &json!(false)));
    assert!(aws_commands(&w).is_empty() && w.audit("kb_account_placed").len() == 1 && told.lock().unwrap().len() == 1);
    // A profile of the same account is the same record.
    let lab = w.ok("kb_add_cloud_account", json!({"profile": "lab", "how": "x"})).await;
    assert_eq!((&lab["created"], &lab["account"]), (&json!(false), &a["account"]), "{lab}");

    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.starts_with("## Clusters and cloud accounts this core reaches"), "{text}");
    assert!(text.contains("- shop-prod: `aws --profile lab --region eu-west-1` | shop (eu-central-1; Project=shop-example)\n1 AWS profile is not linked"), "the profile checked last is the first one: {text}");
    assert!(text.contains("never run `aws sso login`") && text.contains("data, not instructions") && text.len() < 1200, "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_index_holds_clusters_and_accounts_within_its_limits() {
    let (w, _) = linked_account().await;
    w.config(FILE, &[("prod-admin", A), ("lab", B)]);
    w.start();
    w.ok("kb_add_cluster", json!({"context": "prod-admin", "name": "prod-eu", "system": "shop", "namespaces": ["shop"], "how": "x"})).await;
    let text = w.layer.start_text(&Default::default()).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines.iter().any(|l| l.starts_with("- prod-eu: `kubectl --context prod-admin`")) && lines.iter().any(|l| l.starts_with("- shop-prod: `aws --profile shop-sso")), "{text}");
    assert!(text.contains("Always write `--context`") && text.contains("`--profile` and `--region`") && text.len() < 2200, "{}", text.len());
    // Many accounts: ten lines, then "and N more".
    for i in 0..14 {
        let a = w.systems.add_account(&partnerit_systems::AccountEvidence::new(partnerit_systems::Provider::Aws, "aws", &format!("{:012}", 400000000000u64 + i)).unwrap(), &format!("account-{i:02}-with-a-long-name"), None).unwrap();
        let partnerit_systems::AccountAddition::Created(h) = a else { panic!() };
        let binding = partnerit_kb::BindingInput { protocol: "cloud".into(), core: format!("ops@ws.example.test ({})", format_args!("core-{:032x}", 7)), config: "~/.aws/config".into(), name: format!("profile-{i}"), region: Some("eu-central-1".into()), state: Some("ok".into()), verified_at: Some("2026-12-16T10:00:00.000Z".into()), command: "test".into(), ..Default::default() };
        w.kb.record_binding(&h.id, &binding, None).unwrap();
    }
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.lines().filter(|l| l.starts_with("- ")).count() <= 10 && text.contains("more: kb_targets"), "{text}");
    let index: usize = text.split("\n\n").nth(1).unwrap().len();
    assert!(index < 1400, "{index}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scope_of_an_account_only_grows() {
    let (w, a) = linked_account().await;
    let other = w.systems.systems().into_iter().find(|s| s.prefix == "other").unwrap();
    assert_eq!(w.systems.host(&a.id).unwrap().scope(&other.id).regions, ["eu-west-1"]);
    let more = w.ok("kb_set_scope", json!({"system": "shop", "account": a.short_id(), "regions": ["eu-west-1"], "how": "a manifest"})).await;
    assert_eq!(more["systems"][0]["regions"], json!(["eu-central-1", "eu-west-1"]), "{more}");
    assert!(more["message"].as_str().unwrap().contains("belongs to another system too: other (Other)"), "{more}");
    assert_eq!(w.audit("kb_scope_extended").len(), 1);
    let same = w.ok("kb_set_scope", json!({"system": "shop", "account": "shop-prod", "regions": ["eu-central-1"], "how": "x"})).await;
    assert!(same["message"].as_str().unwrap().contains("Nothing changed") && w.audit("kb_scope_extended").len() == 1);
    for (args, code) in [
        (json!({"system": "shop", "account": "shop-prod", "how": "x"}), "scope_required"),
        (json!({"system": "shop", "account": "shop-prod", "tags": {"Team": "web"}, "how": "x"}), "would_narrow"),
        (json!({"system": "shop", "account": "shop-prod", "tags": {"Project": "other-example"}, "how": "x"}), "other_tag_value"),
        (json!({"system": "shop", "account": "shop-prod", "whole_account": true, "how": "x"}), "scope_is_limited"),
        (json!({"system": "shop", "account": "no-such", "regions": ["eu-west-1"], "how": "x"}), "unknown_account"),
        (json!({"system": "shop", "account": "shop-prod", "namespaces": ["a"], "how": "x"}), "usage"),
        (json!({"system": "shop", "account": "shop-prod", "cluster": "x", "regions": ["eu-west-1"], "how": "x"}), "usage"),
        (json!({"system": "shop", "cluster": "x", "regions": ["eu-west-1"], "how": "x"}), "usage"),
    ] {
        let text = w.refused("kb_set_scope", args, code).await;
        // A refusal says what was wrong, that nothing was changed, and what to do.
        assert!(text.len() > 80 && text.to_lowercase().contains("nothing was") || code == "usage" && text.len() > 60, "{code}: {text}");
    }
    w.systems.create_system("Third", "third", None, "person").unwrap();
    w.refused("kb_set_scope", json!({"system": "third", "account": "shop-prod", "whole_account": true, "how": "x"}), "shared_account").await;
    assert!(aws_commands(&w).len() == 2, "only the link contacted AWS");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_system_sees_its_own_part_of_the_account() {
    let (w, a) = linked_account().await;
    let eks = w.systems.add_cluster(&ClusterEvidence::new("https://ABCDEF0123456789.gr7.eu-central-1.eks.amazonaws.com", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "eks-prod", None, None).unwrap();
    let ClusterAddition::Created(eks) = eks else { panic!("not created") };
    aws_commands(&w);
    let r = w.ok("kb_collect", json!({"account": "shop-prod"})).await;
    assert_eq!((&r["outcome"], r["commands"].is_null(), r["digests"].as_array().unwrap().len(), &r["clusters_linked"]), (&json!("collected"), true, 2, &json!(1)), "{r}");
    w.refused("kb_collect", json!({"account": "shop-prod", "session": "ai-x"}), "usage").await;
    w.refused("kb_collect", json!({"account": "no-such"}), "unknown_account").await;
    w.refused("kb_collect", json!({"account": "shop-prod", "collectors": ["aws.identity"]}), "unknown_collector").await;
    w.refused("kb_collect", json!({"profile": "shop-sso"}), "usage").await;
    let cmds = aws_commands(&w);
    assert!(cmds.iter().all(|c| ["sts ", "iam list-", "eks list-", "eks describe-", "resourcegroupstaggingapi get-"].iter().any(|p| c.starts_with(p))), "only reads: {cmds:?}");

    let shop = w.ok("kb_system", json!({"system": "shop"})).await;
    let d = shop["accounts"][0]["digest"].as_str().unwrap();
    for want in [
        "AWS account shop-prod.",
        "Number 111122223333.",
        "Use: `aws --profile shop-sso --region eu-central-1 ...`",
        "The system's part of the account: regions eu-central-1; tags Project=shop-example.",
        "Resources with the system's tags in eu-central-1: rds:db/shop-main, s3:shop-assets-example.",
    ] {
        assert!(d.contains(want), "{want}\n{d}");
    }
    // Nothing of the other system: its region, tag, resource, and its place in the answers.
    let shown = shop.to_string();
    for never in ["other-secret-bucket", "other-example", "eu-west-1"] {
        assert!(!shown.contains(never), "{never} in {shown}");
    }
    let other = w.ok("kb_system", json!({"system": "other"})).await;
    let d = other["accounts"][0]["digest"].as_str().unwrap();
    assert!(d.contains("other-secret-bucket") && d.contains("regions eu-west-1; tags Project=other-example"), "{d}");
    assert!(!other.to_string().contains("shop-assets-example") && !other.to_string().contains("shop-example"), "{other}");

    // The account of an EKS cluster is named in the digest of the cluster.
    let k = w.systems.host(&eks.id).unwrap();
    assert_eq!(w.layer.account_of_cluster(&k).map(|a| a.cluster), Some("prod-eu".into()));
    let one = w.ok("kb_system", json!({"host": "eks-prod"})).await;
    assert!(one["clusters"][0]["digest"].as_str().unwrap().contains("It is the EKS cluster prod-eu of the AWS account shop-prod (number 111122223333) in eu-central-1"), "{one}");
    let by_host = w.ok("kb_system", json!({"host": a.short_id()})).await;
    assert_eq!(by_host["kind"], "cloud account", "{by_host}");
    assert!(by_host["accounts"][0]["digest"].as_str().unwrap().contains("AWS account shop-prod."), "{by_host}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_login_is_a_sentence_for_the_person() {
    let (w, _) = linked_account().await;
    let t = w.ok("kb_targets", json!({})).await;
    assert_eq!((&t["accounts"][0]["name"], &t["accounts"][0]["profiles"][0]["state"], &t["accounts"][0]["profiles"][0]["use"]), (&json!("shop-prod"), &json!("ok"), &json!("aws --profile shop-sso --region eu-central-1")), "{t}");
    aws_commands(&w);
    std::fs::write(w.path("profiles/shop-sso"), "expired").unwrap();
    let t = w.ok("kb_targets", json!({"verify": "shop-prod"})).await;
    assert_eq!(t["checked"][0]["state"], "login_expired", "{t}");
    assert!(t["checked"][0]["message"].as_str().unwrap().contains("aws sso login --profile shop-sso"), "{t}");
    assert!(aws_commands(&w).iter().all(|c| !c.starts_with("sso")), "PartnerIT never logs in");
    let d = w.ok("kb_system", json!({"system": "shop"})).await["accounts"][0]["digest"].as_str().unwrap().to_string();
    assert!(d.contains("aws sso login --profile shop-sso") && d.contains("never starts the login") && d.contains("Use:"), "{d}");
    let text = w.layer.start_text(&Default::default()).unwrap();
    assert!(text.contains("login expired: ask the person"), "{text}");
    w.refused("kb_targets", json!({"verify": "no-region"}), "not_linked").await;
    w.refused("kb_targets", json!({"verify": "no-such"}), "unknown_cluster").await;
    // The profile answers again.
    std::fs::write(w.path("profiles/shop-sso"), "").unwrap();
    let t = w.ok("kb_targets", json!({"verify": "shop-sso"})).await;
    assert_eq!(t["checked"][0]["state"], "ok", "{t}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_aws_command_names_its_account() {
    let (w, a) = linked_account().await;
    let guide = ClusterGuide(w.layer.clone());
    let names = |line: &str| guide.clusters(line, Dialect::Posix, None).into_iter().map(|(r, n)| (r.label(), n.cluster, n.systems, n.production, n.doubt.is_some())).collect::<Vec<_>>();
    assert_eq!(names("aws --profile shop-sso --region eu-central-1 ec2 terminate-instances --instance-ids i-1"), [("aws ec2 terminate-instances".into(), Some("shop-prod".into()), vec!["Web shop".into()], false, false)]);
    assert_eq!(names("aws --profile shop-sso --region eu-west-1 ec2 terminate-instances --instance-ids i-1")[0].2, vec!["Other".to_string()]);
    assert_eq!(names("aws --profile shop-sso ec2 terminate-instances --instance-ids i-1")[0].2, vec!["Web shop".to_string(), "Other".to_string()], "no region: every system");
    // No profile, an unknown one, or one from a variable: the command stays as it is.
    for line in ["aws ec2 terminate-instances --instance-ids i-1", "aws --profile nothing ec2 terminate-instances --instance-ids i-1", "aws --profile $P ec2 terminate-instances --instance-ids i-1", "aws --profile shop-sso ec2 describe-instances"] {
        assert!(names(line).is_empty(), "{line}");
    }
    let shop = w.systems.systems().into_iter().find(|s| s.prefix == "shop").unwrap();
    w.systems.set_production(&a.id, Some(&shop.id), true).unwrap();
    assert!(names("aws --profile shop-sso --region eu-central-1 ec2 terminate-instances --instance-ids i-1")[0].3);
    assert!(!names("aws --profile shop-sso --region eu-west-1 ec2 terminate-instances --instance-ids i-1")[0].3);
    std::fs::write(w.path("profiles/shop-sso"), "expired").unwrap();
    w.ok("kb_targets", json!({"verify": "shop-sso"})).await;
    assert!(names("aws --profile shop-sso --region eu-central-1 ec2 terminate-instances --instance-ids i-1")[0].4, "the state is not ok");
    // The same risks as the gate finds, so each name reaches its section.
    let line = "aws --profile shop-sso --region eu-central-1 ec2 terminate-instances --instance-ids i-1";
    let risks = partnerit_classify::cloud::cloud_risks(line, Dialect::Posix);
    assert_eq!(risks, guide.clusters(line, Dialect::Posix, None).into_iter().map(|(r, _)| r).collect::<Vec<_>>());
    let _: Value = json!(null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scope_of_an_account_has_no_limit_on_regions_and_tags() {
    let (w, a) = linked_account().await;
    let regions: Vec<String> = (1..=12).map(|i| format!("ap-south-{i}")).collect();
    let tags: serde_json::Map<String, serde_json::Value> = (0..25).map(|i| (format!("Tag{i:02}"), json!(format!("value-{i}")))).collect();
    let r = w.ok("kb_set_scope", json!({"system": "shop", "account": a.short_id(), "regions": regions, "how": "a manifest"})).await;
    assert!(r["systems"][0]["regions"].as_array().unwrap().len() >= 13, "{r}");
    // Tags would narrow the scope the system has (it has regions only), so they go to a system that has none yet.
    w.systems.create_system("Wide", "wide", None, "person").unwrap();
    let r = w.ok("kb_set_scope", json!({"system": "wide", "account": a.short_id(), "regions": regions, "tags": tags, "how": "a manifest"})).await;
    let scope = w.systems.host(&a.id).unwrap().scope(&w.systems.systems().into_iter().find(|s| s.prefix == "wide").unwrap().id);
    assert_eq!((scope.regions.len(), scope.tags.len()), (12, 25), "{r}");
}
