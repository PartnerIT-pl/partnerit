//! What the person does with clusters and accounts in the window (job-iwj4.13), with the fake `kubectl` of `kube_world` and a
//! fake `aws`: the list, the link with its question, placing, scopes, the mark "production", checking, collecting and
//! deleting. All names, addresses and accounts are fake.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use kube_world::*;
use partnerit_kb::{AccessKey, PersonFactInput};
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::person::{ContextLinkInput, DecisionInput, LinkAnswer, PersonError, ProfileLinkInput, ScopeInput};
use partnerit_kb_tools::AwsSetup;
use partnerit_systems::{CoreRef, ProductionMark, RecordKind};
use serde_json::json;

const BY: &str = "alice.example";

const AWS: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/awslog"
all="$*"; a="$1 $2"; p=; r=
while [ $# -gt 0 ]; do case "$1" in --profile) p=$2;; --region) r=$2;; esac; shift; done
case $(cat "$F/profiles/$p" 2>/dev/null) in
  expired) echo 'Error loading SSO Token: Token for https://corp.example.test/start does not exist' >&2; exit 255 ;;
esac
account=111122223333
case "$a" in
  "sts get-caller-identity") printf '{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/ShopReadOnly/alice@example.test"}' "$account" "$account" ;;
  "iam list-account-aliases") printf '{"AccountAliases":["shop-prod"]}' ;;
  "eks list-clusters") printf '{"names":[],"next":null}' ;;
  "resourcegroupstaggingapi get-resources") printf '{"arns":[],"next":null}' ;;
  *) echo "aws: error: unknown command" >&2; exit 252 ;;
esac
"#;

const CONFIG: &str = "[profile shop-sso]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = ShopReadOnly\nregion = eu-central-1\n\n[sso-session corp]\nsso_start_url = https://corp.example.test/start\n\n[profile lab]\nregion = eu-west-1\ncredential_source = Ec2InstanceMetadata\n";

fn aws(w: &World) {
    for d in ["home/.aws", "profiles"] {
        std::fs::create_dir_all(w.path(d)).unwrap();
    }
    std::fs::write(w.path("home/.aws/config"), CONFIG).unwrap();
    let program = w.path("aws");
    common::executable::write_executable(&program, &AWS.replace("@DIR@", &w.dir.path().display().to_string()));
    let home = w.path("home");
    let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    w.layer.set_aws(AwsSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, config_file: Some(w.path("home/.aws/config")), credentials_file: Some(w.path("home/.aws/credentials")), home: Some(home) });
}

fn context_input(context: &str) -> ContextLinkInput {
    ContextLinkInput { context: context.into(), ..Default::default() }
}

fn namespaces(list: &[&str]) -> Option<ScopeInput> {
    Some(ScopeInput { namespaces: list.iter().map(|s| s.to_string()).collect(), ..Default::default() })
}

fn whole() -> Option<ScopeInput> {
    Some(ScopeInput { whole: true, ..Default::default() })
}

fn linked(a: LinkAnswer) -> (partnerit_kb_tools::person::TargetRow, bool, Option<&'static str>) {
    match a {
        LinkAnswer::Linked { record, created, placement, .. } => (record, created, placement),
        other => panic!("{other:?}"),
    }
}

fn error_code<T: std::fmt::Debug>(r: Result<T, PersonError>) -> String {
    match r.expect_err("an error was expected") {
        PersonError::Code(c, _) => c.to_string(),
        PersonError::Refused(r) => r.code,
        PersonError::Registry(e) => format!("registry: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_shows_what_this_core_reaches_and_contacts_nothing() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("lab", B), ("lost", "https://nowhere.example.test:6443")]);
    w.start();
    aws(&w);
    let v = w.layer.targets_view(true).await;
    assert!(v.records.is_empty() && v.kube && v.aws, "{v:?}");
    assert_eq!(v.contexts_free.iter().map(|c| c.context.as_str()).collect::<Vec<_>>(), ["prod", "lab", "lost"]);
    assert_eq!(v.profiles_free.iter().map(|p| (p.profile.as_str(), p.login)).collect::<Vec<_>>(), [("lab", "instance"), ("shop-sso", "sso")]);
    assert!(w.commands().iter().all(|c| c.starts_with("config view")), "discovery runs no check");
    assert!(!std::path::Path::new(&w.path("awslog")).exists(), "nothing of AWS was asked");

    let (row, created, _) = linked(w.layer.link_context_by_person(BY, &ContextLinkInput { name: Some("prod-eu".into()), ..context_input("prod") }).await.unwrap());
    assert!(created && row.kind == RecordKind::Cluster && row.identity_confirmed && row.label == "prod-eu");
    let way = &row.ways[0];
    assert_eq!((way.context.as_deref(), way.state.as_deref(), way.meaning, way.command.as_str()), (Some("prod"), Some("ok"), "usable", "kubectl --context prod"));
    assert!(way.verified_at.is_some() && way.identity.as_deref() == Some("ops@example.test"));
    assert!(row.systems.is_empty() && row.other_cores.is_empty());
    assert_eq!((row.production, row.counts_as_production), (Some(ProductionMark::Suggested), false), "the name says production, which has no effect until the person confirms it");

    // Another core reaches it too, and a context moved.
    let id = row.record_id.clone();
    for (field, value) in [("core", json!("ops@jump-01.example.test (core-00000000000000000000000000000009)")), ("config", json!("~/.kube/other")), ("context", json!("prod-jump"))] {
        w.kb.add_person_fact(&id, &PersonFactInput { key: AccessKey::key("k8s", "jump", field), value: serde_json::from_value(value).unwrap(), basis: "test".into(), label: "test".into() }).unwrap();
    }
    w.systems.record_reach(&id, &CoreRef { instance: "core-00000000000000000000000000000009".into(), host: "jump-01.example.test".into(), account: "ops".into() }).unwrap();
    w.config(FILE, &[("prod", B), ("lab", B)]);
    w.commands();
    let v = w.layer.targets_view(true).await;
    let row = &v.records[0];
    assert_eq!(row.ways[0].state.as_deref(), Some("moved"));
    assert_eq!(row.ways[0].meaning, "do_not_use");
    assert_eq!((row.other_cores.len(), row.other_cores[0].meaning, row.other_cores[0].context.as_deref()), (1, "not_checked", Some("prod-jump")));
    assert_eq!(row.reachable_from.len(), 2);
    assert!(row.reachable_from[0].this_core && !row.reachable_from[1].this_core);
    assert!(w.commands().iter().all(|c| c.starts_with("config view")), "a moved context is found without a check");
    assert_eq!(v.contexts_free.iter().map(|c| c.context.as_str()).collect::<Vec<_>>(), ["lab"]);

    // Without discovery nothing is read at all.
    std::fs::write(w.path(FILE), "broken\n").unwrap();
    w.commands();
    assert_eq!(w.layer.targets_view(false).await.problems.len(), 0);
    assert!(w.commands().is_empty());
    let v = w.layer.targets_view(true).await;
    assert_eq!(v.problems[0].state, "unreadable");
    assert!(!format!("{v:?}").contains("FAKE-CONTENT"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linking_can_place_and_a_scope_is_never_left_out() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap();
    let input = |system: Option<&str>, scope: Option<ScopeInput>| ContextLinkInput { system_id: system.map(Into::into), scope, ..context_input("prod") };
    // Refused before anything is contacted or recorded.
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(Some(&shop.id), None)).await), "target_scope_required");
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(Some(&shop.id), Some(ScopeInput::default()))).await), "target_scope_required");
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(None, namespaces(&["shop"]))).await), "target_scope_invalid");
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(Some("no-such"), namespaces(&["shop"]))).await), "registry: unknown system no-such");
    let both = Some(ScopeInput { namespaces: vec!["shop".into()], whole: true, ..Default::default() });
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(Some(&shop.id), both)).await), "target_scope_invalid");
    let regions = Some(ScopeInput { regions: vec!["eu-central-1".into()], ..Default::default() });
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &input(Some(&shop.id), regions)).await), "target_scope_invalid", "a cluster has namespaces");
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &context_input("no-such")).await), "unknown_context");
    assert!(w.commands().iter().all(|c| c.starts_with("config view")) && w.systems.hosts().is_empty(), "nothing was contacted or recorded");

    let (row, created, placement) = linked(w.layer.link_context_by_person(BY, &input(Some(&shop.id), namespaces(&["shop", "shop-jobs"]))).await.unwrap());
    assert_eq!((created, placement), (true, Some("placed")));
    assert_eq!((row.systems[0].namespaces.clone(), row.systems[0].whole, row.systems[0].system.prefix.as_str()), (vec!["shop".to_string(), "shop-jobs".to_string()], false, "shop"));
    let placed = &w.audit("target_placed")[0];
    assert_eq!((&placed["user"], &placed["data"]["namespaces"], &placed["host"]), (&json!(BY), &json!(["shop", "shop-jobs"]), &json!(row.record_id)));
    assert_eq!(w.audit("kb_cluster_linked")[0]["data"]["by"], "person");
    // The same again: nothing is contacted, the scope is not touched.
    w.commands();
    let (again, created, placement) = linked(w.layer.link_context_by_person(BY, &input(Some(&shop.id), whole())).await.unwrap());
    assert_eq!((created, placement, again.systems[0].whole), (false, Some("already"), false));
    assert!(w.commands().iter().all(|c| c.starts_with("config view")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_cluster_is_a_question_and_the_same_call_with_the_decision_goes_on() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let first = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0;
    // A cluster at another address becomes the cluster of the same address: rebuilt.
    w.cluster("a", Some("cccccccc-0000-4000-8000-000000000003"), Some("ZmFrZS1j"));
    w.config("home/.kube/new.yaml", &[("prod", A)]);
    let ask = ContextLinkInput { config: Some("~/.kube/new.yaml".into()), name: Some("prod-new".into()), ..context_input("prod") };
    let LinkAnswer::Undecided { refusal, details, records, .. } = w.layer.link_context_by_person(BY, &ask).await.unwrap() else { panic!("a question was expected") };
    assert_eq!((refusal.as_str(), details.reason, &details.same[..], &details.differs[..]), ("cluster_rebuilt", "rebuilt", &["address"][..], &["uid"][..]));
    assert_eq!((details.records.clone(), records[0].record_id.clone(), details.address.as_str()), (vec![first.record_id.clone()], first.record_id.clone(), "a.example.test:6443"));
    assert_eq!(w.systems.hosts().len(), 1, "nothing was recorded");
    assert!(!format!("{details:?}").contains("cccccccc"), "no UID is shown");

    // Not a cluster: the decision names a record that is not one.
    let wrong = ContextLinkInput { decision: Some(DecisionInput::Same { record_id: "no-such".into() }), ..ask.clone() };
    assert_eq!(error_code(w.layer.link_context_by_person(BY, &wrong).await), "registry: unknown host no-such");

    let other = ContextLinkInput { decision: Some(DecisionInput::Another), ..ask.clone() };
    let (second, created, _) = linked(w.layer.link_context_by_person(BY, &other).await.unwrap());
    assert!(created && second.record_id != first.record_id && second.label == "prod-new");
    assert_eq!(w.systems.hosts().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_copy_names_what_differs() {
    let w = world().await;
    w.config(FILE, &[("prod", A), ("copy", B)]);
    w.start();
    let first = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0;
    // The cluster B has the UID of A, and another authority.
    w.cluster("b", Some(UID_A), Some("ZmFrZS1i"));
    let LinkAnswer::Undecided { refusal, details, .. } = w.layer.link_context_by_person(BY, &context_input("copy")).await.unwrap() else { panic!("a question was expected") };
    assert_eq!((refusal.as_str(), details.reason, &details.same[..], &details.differs[..]), ("cluster_ambiguous", "restored_copy", &["uid"][..], &["address", "authority"][..]));
    let same = ContextLinkInput { decision: Some(DecisionInput::Same { record_id: first.record_id.clone() }), ..context_input("copy") };
    let (row, created, _) = linked(w.layer.link_context_by_person(BY, &same).await.unwrap());
    assert!(!created && row.record_id == first.record_id && row.ways.len() == 2);
}

/// A tunnel to the known cluster, whose account may not read the certificate authority: the question does not call that a
/// difference, and the answer holds at the next check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authority_that_was_not_read_is_no_difference_and_the_answer_about_a_tunnel_lasts() {
    let tunnel = |port: u16| format!("https://127.0.0.1:{port}");
    let w = world().await;
    w.config(FILE, &[("prod", A), ("tunnel", &tunnel(6443)), ("admin-tunnel", &tunnel(6444)), ("viewer-tunnel", &tunnel(6444))]);
    w.start();
    let first = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0;
    let behind = w.path("clusters/127.0.0.1");
    std::fs::create_dir_all(&behind).unwrap();
    std::fs::write(behind.join("uid"), UID_A).unwrap();
    let evidence = |a: LinkAnswer| match a {
        LinkAnswer::Undecided { details, .. } => (details.reason, details.same, details.differs, details.not_read),
        other => panic!("a question was expected: {other:?}"),
    };
    let asked = evidence(w.layer.link_context_by_person(BY, &context_input("tunnel")).await.unwrap());
    assert_eq!(asked, ("restored_copy", vec!["uid"], vec!["address"], vec!["authority"]));
    let same = ContextLinkInput { decision: Some(DecisionInput::Same { record_id: first.record_id.clone() }), ..context_input("tunnel") };
    linked(w.layer.link_context_by_person(BY, &same).await.unwrap());
    let check = w.layer.check_now(partnerit_kb_tools::Asker::Core, &w.systems.host(&first.record_id).unwrap(), "~/.kube/config", "tunnel").await.unwrap();
    assert_eq!((check.state, w.state("tunnel").as_deref()), ("ok", Some("ok")), "{}", check.message);

    // An address the record has already, only observed so far, is no difference either.
    std::fs::write(behind.join("ca"), "ZmFrZS1h").unwrap();
    linked(w.layer.link_context_by_person(BY, &context_input("admin-tunnel")).await.unwrap());
    std::fs::remove_file(behind.join("ca")).unwrap();
    let asked = evidence(w.layer.link_context_by_person(BY, &context_input("viewer-tunnel")).await.unwrap());
    assert_eq!(asked, ("restored_copy", vec!["uid"], vec![], vec!["authority"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scope_is_placed_replaced_narrowed_and_taken_away_only_by_the_person() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let id = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0.record_id;
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap().id;
    let billing = w.systems.create_system("Billing", "bil", &[], "person").unwrap().id;
    let scope = |list: &[&str]| namespaces(list).unwrap();
    let whole = || ScopeInput { whole: true, ..Default::default() };

    assert_eq!(error_code(w.layer.place_by_person(BY, &id, &shop, &ScopeInput::default())), "target_scope_required");
    assert_eq!(error_code(w.layer.place_by_person(BY, "no-such", &shop, &whole())), "registry: unknown host no-such");
    assert_eq!(error_code(w.layer.place_by_person(BY, &id, "no-such", &whole())), "registry: unknown system no-such");
    assert!(w.systems.host(&id).unwrap().systems.is_empty());
    let row = w.layer.place_by_person(BY, &id, &shop, &scope(&["shop", "shop-jobs"])).unwrap();
    assert_eq!(row.systems[0].namespaces.len(), 2);
    assert_eq!(error_code(w.layer.place_by_person(BY, &id, &shop, &whole())), "target_already_placed");
    w.layer.place_by_person(BY, &id, &billing, &whole()).unwrap();

    // Narrowing: the whole record to two namespaces, and then to one. An agent could not, the person can.
    let row = w.layer.set_scope_by_person(BY, &id, &billing, &scope(&["billing", "prod-billing"])).unwrap();
    assert_eq!((row.systems[1].whole, row.systems[1].production), (false, Some(ProductionMark::Suggested)), "a name that says so suggests the mark");
    let row = w.layer.set_scope_by_person(BY, &id, &shop, &scope(&["shop"])).unwrap();
    assert_eq!(row.systems[0].namespaces, ["shop"]);
    let scoped = w.audit("target_scope_set");
    assert_eq!((&scoped.last().unwrap()["data"]["narrowed"], &scoped.last().unwrap()["data"]["before"]["namespaces"]), (&json!(true), &json!(["shop", "shop-jobs"])));
    let before = w.audit("target_scope_set").len();
    w.layer.set_scope_by_person(BY, &id, &shop, &scope(&["shop"])).unwrap();
    assert_eq!(w.audit("target_scope_set").len(), before, "no change, no record");
    assert_eq!(error_code(w.layer.set_scope_by_person(BY, &id, &shop, &ScopeInput { regions: vec!["eu-west-1".into()], ..Default::default() })), "target_scope_invalid");
    // A refusal names the field to blame (`data.field`), never the value.
    match w.layer.set_scope_by_person(BY, &id, &shop, &ScopeInput { namespaces: vec!["Bad Name".into()], ..Default::default() }).unwrap_err() {
        PersonError::Code("target_scope_invalid", d) => assert!(d["field"] == "namespaces" && !d["detail"].to_string().contains("Bad Name"), "{d}"),
        e => panic!("{e:?}"),
    }
    assert_eq!(error_code(w.layer.set_scope_by_person(BY, &id, "no-such", &whole())), "registry: unknown system no-such");
    let nowhere = w.systems.create_system("Nowhere", "nowhere", &[], "person").unwrap().id;
    assert_eq!(error_code(w.layer.set_scope_by_person(BY, &id, &nowhere, &whole())), "target_not_placed");
    let row = w.layer.set_scope_by_person(BY, &id, &shop, &whole()).unwrap();
    assert!(row.systems[0].whole);

    // A suggestion has no effect until the person confirms it; removing it keeps it away.
    assert!(!w.systems.host(&id).unwrap().is_production(Some(&billing)));
    let row = w.layer.set_production_by_person(BY, &id, Some(&billing), true).unwrap();
    assert_eq!((row.systems[1].production, row.systems[1].counts_as_production, row.counts_as_production), (Some(ProductionMark::Confirmed), true, false));
    let row = w.layer.set_production_by_person(BY, &id, None, true).unwrap();
    assert!(row.counts_as_production && row.systems.iter().all(|p| p.counts_as_production));
    let row = w.layer.set_production_by_person(BY, &id, None, false).unwrap();
    assert!(row.production.is_none() && !row.counts_as_production && row.systems[1].counts_as_production);
    w.layer.set_production_by_person(BY, &id, Some(&billing), false).unwrap();
    w.layer.set_scope_by_person(BY, &id, &billing, &scope(&["billing", "prod-billing"])).unwrap();
    assert_eq!(w.systems.host(&id).unwrap().production_in.get(&billing), None, "a removed mark does not come back for an old name");
    assert_eq!(error_code(w.layer.set_production_by_person(BY, &id, Some("no-such"), true)), "target_not_placed");
    let marks = w.audit("target_production_set");
    assert_eq!((marks.len(), &marks[0]["user"], &marks[0]["system"], &marks[0]["data"]["production"]), (4, &json!(BY), &json!(billing), &json!(true)));

    // Out of a system: its scope and its mark go with it; the other placement stays.
    let row = w.layer.unplace_by_person(BY, &id, &billing).unwrap();
    assert_eq!((row.systems.len(), row.systems[0].system.id.as_str()), (1, shop.as_str()));
    assert_eq!(error_code(w.layer.unplace_by_person(BY, &id, &billing)), "target_not_placed");
    assert_eq!(w.audit("target_unplaced")[0]["system"], json!(billing));
    assert!(w.systems.host(&id).unwrap().scopes.get(&billing).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_and_a_collection_run_on_the_persons_action_and_report_their_commands() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let id = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0.record_id;
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap().id;
    w.layer.place_by_person(BY, &id, &shop, &namespaces(&["shop"]).unwrap()).unwrap();
    std::fs::write(w.path("clusters/a.example.test/shop"), "web").unwrap();
    w.commands();

    let c = w.layer.check_by_person(&id, None).await.unwrap();
    assert_eq!((c.outcome, c.contexts.len(), c.contexts[0].state), ("checked", 1, "ok"));
    assert_eq!(error_code(w.layer.check_by_person(&id, Some("no-such")).await), "target_no_such_way");
    assert_eq!(w.audit("kb_local_command").last().unwrap()["data"]["by"], "person");

    assert!(w.layer.target_row(&w.systems.host(&id).unwrap()).last_collection.report.is_none());
    let done = w.layer.collect_by_person(&id, None).await.unwrap();
    assert_eq!((done.report["outcome"].as_str(), done.report["commands"].as_array().map(Vec::len).unwrap_or(0) > 3), (Some("collected"), true), "{}", done.report);
    let last = &done.record.last_collection;
    assert!(last.report.is_some() && last.at.is_some() && !last.runs.is_empty() && last.reported_by == Some("person"), "{last:?}");
    // Younger than 24 hours is collected again: the person asked.
    let again = w.layer.collect_by_person(&id, None).await.unwrap();
    assert_eq!(again.report["outcome"], "collected");
    // Only one system, and a system the cluster is not in.
    assert_eq!(w.layer.collect_by_person(&id, Some(&shop)).await.unwrap().report["outcome"], "collected");
    let other = w.systems.create_system("Other", "other", &[], "person").unwrap().id;
    assert_eq!(error_code(w.layer.collect_by_person(&id, Some(&other)).await), "not_in_system");

    // The login has expired: the state and the check say so, and nothing more is tried.
    w.fails("prod", Some("expired"));
    let c = w.layer.check_by_person(&id, None).await.unwrap();
    assert_eq!((c.contexts[0].state, c.record.ways[0].meaning), ("login_expired", "needs_login"));
    // Switched off by the person: nothing is contacted.
    w.fails("prod", None);
    w.layer.settings().set(&partnerit_kb_tools::SettingsTarget::Host(id.clone()), partnerit_kb_tools::Switches { disabled: vec![], collection_disabled: true }).unwrap();
    w.commands();
    let c = w.layer.check_by_person(&id, None).await.unwrap();
    assert_eq!((c.outcome, c.record.collection_disabled), ("collection_disabled", true));
    assert!(w.commands().is_empty());
    assert_eq!(w.layer.collect_by_person(&id, None).await.unwrap().report["outcome"], "disabled");
    // A host and a cluster that does not exist.
    assert_eq!(error_code(w.layer.collect_by_person("no-such", None).await), "registry: unknown host no-such");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_is_linked_and_its_expired_login_has_a_command() {
    let w = world().await;
    aws(&w);
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap().id;
    let bad = ProfileLinkInput { profile: "shop-sso".into(), system_id: Some(shop.clone()), scope: namespaces(&["shop"]), ..Default::default() };
    assert_eq!(error_code(w.layer.link_profile_by_person(BY, &bad).await), "target_scope_invalid", "namespaces belong to a cluster");
    assert_eq!(error_code(w.layer.link_profile_by_person(BY, &ProfileLinkInput { profile: "nothing".into(), ..Default::default() }).await), "unknown_profile");
    assert!(!w.path("awslog").exists(), "nothing was contacted");

    let scope = ScopeInput { regions: vec!["eu-central-1".into()], tags: [("Project".to_string(), "shop-example".to_string())].into(), ..Default::default() };
    let (row, created, placement) = linked(w.layer.link_profile_by_person(BY, &ProfileLinkInput { profile: "shop-sso".into(), system_id: Some(shop.clone()), scope: Some(scope), ..Default::default() }).await.unwrap());
    assert!(created && placement == Some("placed") && row.kind == RecordKind::CloudAccount && row.label == "shop-prod");
    assert_eq!((row.systems[0].regions.clone(), row.systems[0].tags.get("Project").cloned()), (vec!["eu-central-1".to_string()], Some("shop-example".to_string())));
    let way = &row.ways[0];
    assert_eq!((way.profile.as_deref(), way.region.as_deref(), way.login.as_deref(), way.meaning), (Some("shop-sso"), Some("eu-central-1"), Some("sso"), "usable"));
    assert!(way.login_command.is_none(), "no command while the login works");

    std::fs::write(w.path("profiles/shop-sso"), "expired").unwrap();
    let c = w.layer.check_by_person(&row.record_id, None).await.unwrap();
    assert_eq!((c.profiles[0].state, c.record.ways[0].meaning), ("login_expired", "needs_login"));
    assert_eq!(c.record.ways[0].login_command.as_deref(), Some("aws sso login --profile shop-sso"));
    let done = w.layer.collect_by_person(&row.record_id, None).await.unwrap();
    assert_eq!(done.report["outcome"], "not_collected");
    assert_eq!(error_code(w.layer.check_by_person(&row.record_id, Some("no-such")).await), "target_no_such_way");
    // A region of the scope may be narrowed to the other kind of part only by `set_scope`.
    let row = w.layer.set_scope_by_person(BY, &row.record_id, &shop, &ScopeInput { regions: vec!["eu-west-1".into()], ..Default::default() }).unwrap();
    assert_eq!(row.systems[0].regions, ["eu-west-1"]);
    assert!(row.systems[0].tags.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_is_deleted_with_a_typed_name_and_a_machine_is_not() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let id = linked(w.layer.link_context_by_person(BY, &ContextLinkInput { name: Some("prod-eu".into()), ..context_input("prod") }).await.unwrap()).0.record_id;
    let shop = w.systems.create_system("Web shop", "shop", &[], "person").unwrap().id;
    w.layer.place_by_person(BY, &id, &shop, &namespaces(&["shop"]).unwrap()).unwrap();
    w.layer.collect_by_person(&id, None).await.unwrap();

    let info = w.layer.delete_info_by_person(&id).unwrap();
    assert_eq!((info.confirm_name.as_str(), info.systems.len(), info.ways, info.issues), ("prod-eu", 1, 1, None));
    assert!(info.facts > 3);
    assert_eq!(error_code(w.layer.delete_by_person(BY, &id, "PROD-EU")), "target_name_mismatch");
    assert!(w.systems.host(&id).is_some());
    let done = w.layer.delete_by_person(BY, &id, " prod-eu ").unwrap();
    assert_eq!((done.systems.clone(), done.problems.is_empty(), done.removed.facts > 3), (vec![shop.clone()], true, true), "{done:?}");
    assert!(w.systems.host(&id).is_none() && w.kb.host_holdings(&id).facts == 0);
    assert!(w.layer.targets_view(false).await.records.is_empty());
    let record = &w.audit("target_deleted")[0];
    assert_eq!((&record["user"], &record["data"]["name"], &record["data"]["kind"]), (&json!(BY), &json!("prod-eu"), &json!("cluster")));
    assert_eq!(error_code(w.layer.delete_by_person(BY, &id, "prod-eu")), "registry: unknown host ".to_string() + &id);
    // The context is free again and links to a new record.
    assert_eq!(w.layer.targets_view(true).await.contexts_free.len(), 1);
    let (again, created, _) = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap());
    assert!(created && again.record_id != id);
}

/// The window unlinks a context with the existing `kb_access_retire` (`partnerit_services::access::retire`): a person fact
/// `access.k8s[<binding>].retired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_binding_unlinks_the_context_and_a_new_link_brings_it_back() {
    let w = world().await;
    w.config(FILE, &[("prod", A)]);
    w.start();
    let row = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap()).0;
    let binding = row.ways[0].binding.clone();
    let retire = |value: bool| {
        w.kb.add_person_fact(&row.record_id, &PersonFactInput { key: AccessKey::key("k8s", &binding, "retired"), value: partnerit_kb::Value::Bool(value), basis: "retired in the Systems view".into(), label: BY.into() }).unwrap();
    };
    retire(true);
    let v = w.layer.targets_view(true).await;
    assert!(v.records[0].ways.is_empty() && v.records[0].gone_ways.is_empty(), "no longer a way in of this core");
    assert_eq!(v.contexts_free.iter().map(|c| c.context.as_str()).collect::<Vec<_>>(), ["prod"], "the context is offered again");
    assert_eq!(w.layer.start_text(&Default::default()).map(|t| t.contains("kubectl --context prod")), Some(false));
    // Linking it again reaches the same record; the way in must be there again.
    let (again, created, _) = linked(w.layer.link_context_by_person(BY, &context_input("prod")).await.unwrap());
    assert!(!created && again.record_id == row.record_id);
    assert_eq!(again.ways.len(), 1, "a link that leaves the context unlinked would be no link: {again:?}");
}

/// The window sends a scope with the keys it reads back (`ui/src/targets.ts` `readScope`): `resource_groups` in snake
/// case. A camel-case rename would drop the groups silently and widen the system's part to the whole subscription.
#[test]
fn the_window_s_scope_keeps_its_resource_groups() {
    let s: ScopeInput = serde_json::from_value(json!({"resource_groups": ["rg-shop-prod", "rg-lab"], "tags": {"env": "prod"}})).unwrap();
    assert_eq!(s.resource_groups, vec!["rg-shop-prod".to_string(), "rg-lab".to_string()]);
    assert_eq!(s.tags.get("env").map(String::as_str), Some("prod"));
}
