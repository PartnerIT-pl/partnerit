//! Dangerous commands of cluster and cloud clients in the gate (job-iwj4.2): nothing is run to measure those of the cloud tools, also not next
//! to other risks (`kubectl`: tests/kube.rs), and the report says what the command names and where it acts.

use partnerit_classify::guard::{assess_local, assess_posix, assess_powershell, Assessment, Context};
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::{agent_text, measure, measure_all, CloudBasis, CloudSkip, ClusterDoubt, DesktopState, ExecError, ExecOutput, Executors, HoldItem, Limits, Note, Outcome, PosixCommand, PosixExecutor, PowerShellExecutor};
use std::time::Duration;

/// Fails the test when a measurement would run.
struct NothingRuns;

impl PosixExecutor for NothingRuns {
    fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        panic!("a measurement ran: {:?}", cmd.argv)
    }
}

impl PowerShellExecutor for NothingRuns {
    fn state(&self) -> BoxFuture<'_, Result<DesktopState, partnerit_gate::report::Unavailable>> {
        Box::pin(async { Err(partnerit_gate::report::Unavailable::NoSession) })
    }
    fn run<'a>(&'a self, script: &'a str, _: Duration) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        panic!("a measurement ran: {script}")
    }
}

impl Executors for NothingRuns {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(self)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        Some(self)
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        Some(self)
    }
}

#[tokio::test]
async fn the_report_names_the_target_and_runs_nothing() {
    let line = "helm uninstall cart; kubectl exec web -- rm -rf /data; aws s3 rb s3://a; aws s3 rb s3://b; gsutil rb gs://c";
    let report = measure_all(&[HoldItem::Local { command: line.into(), risks: assess_local(line) }], &NothingRuns, &Limits::default()).await;
    // More sections than the measurement budget: they use none of it.
    assert_eq!(report.sections.len(), 5);
    assert!(report.sections[0].notes_en().contains("Not measured: PartnerIT measures only kubectl commands"), "{}", report.sections[0].notes_en());

    // What the agent is told at once, before the measurement.
    let line = "kubectl --context prod delete namespace shop; helm uninstall cart; kubectl exec web -- rm -rf /data";
    let report = measure::cloud_report(line, &assess_local(line));
    let s = &report.sections[0];
    assert_eq!(s.title, "kubectl delete");
    assert_eq!(s.outcome, Outcome::Cloud { label: "kubectl delete".into(), effect: "delete".into(), place: None, measured: None });
    assert_eq!(s.summary_en(), "kubectl delete: deletes what it names in the cluster or the cloud account");
    assert_eq!(s.items, ["namespace shop"]);
    assert_eq!(
        s.notes,
        [
            Note::CloudWarning { about: "namespace".into() },
            Note::CloudScope { scope: "context".into(), value: Some("prod".into()) },
            Note::CloudUnmeasured { preview: Some("kubectl delete … --dry-run=server".into()), reason: None },
        ]
    );
    assert!(report.sections[1].notes_en().contains("The command names no context, so the current one applies."), "{}", report.sections[1].notes_en());
    assert_eq!(report.sections[2].title, "kubectl exec … -- rm -rf");

    let advice = agent_text::cloud_advice(&report);
    assert!(advice.contains("Held: kubectl delete. Named context: prod. To see the effect without an approval, run: kubectl delete … --dry-run=server"), "{advice}");
    assert_eq!(agent_text::cloud_advice(&measure::cloud_report("rm -rf x", &assess_local("rm -rf x"))), "", "other commands get no advice");
}

#[test]
fn a_known_cluster_is_named_and_an_unknown_one_is_never_shown_as_safe() {
    use measure::{name_clusters, ClusterName};
    use partnerit_classify::posix::PosixRisk;
    let line = "kubectl --context prod delete namespace shop; kubectl --context lab drain node-1; kubectl delete pod a b c d; rm -rf x";
    let risks: Vec<PosixRisk> = assess_local(line).into_iter().filter(|r| matches!(r, PosixRisk::Cloud(_))).collect();
    let risk = |i: usize| if let PosixRisk::Cloud(c) = &risks[i] { c.clone() } else { unreachable!() };
    let known = |c: &str, s: &[&str]| ClusterName { cluster: Some(c.into()), systems: s.iter().map(|s| s.to_string()).collect(), ..ClusterName::default() };
    let mut r = measure::cloud_report(line, &risks);
    let marked = ClusterName { production: true, doubt: Some(ClusterDoubt::Moved), ..known("prod-eu", &["Web shop"]) };
    name_clusters(&mut r, &risks, &[(risk(0), marked), (risk(1), known("lab", &[])), (risk(2), ClusterName::default())]);
    assert_eq!(r.sections[0].summary_en(), "kubectl delete: deletes namespace shop on prod-eu (system Web shop)");
    assert!(r.sections[0].notes_en().starts_with("Cluster: prod-eu (system Web shop). Marked as production. The context points at another server"), "{}", r.sections[0].notes_en());
    // The window gets the code; the sentence is for the agent and the audit log.
    assert_eq!(serde_json::to_value(&r.sections[0].notes[0]).unwrap()["doubt"], "moved");
    assert_eq!(r.sections[1].summary_en(), "kubectl drain: ends the pods that run on the node: node-1 on lab");
    assert!(r.sections[1].notes_en().starts_with("Cluster: lab (in no known system)."));
    assert_eq!(r.sections[2].summary_en(), "kubectl delete: deletes what it names in the cluster or the cloud account");
    assert!(r.sections[2].notes_en().starts_with("PartnerIT does not know which cluster this is"));
    assert!(agent_text::cloud_advice(&r).contains("Cluster: prod-eu (system Web shop)."));

    // An AWS account behind a profile is called an account.
    let aws = "aws --profile shop-sso --region eu-central-1 ec2 terminate-instances --instance-ids i-1";
    let risks: Vec<PosixRisk> = assess_local(aws).into_iter().filter(|r| matches!(r, PosixRisk::Cloud(_))).collect();
    let PosixRisk::Cloud(risk) = &risks[0] else { unreachable!() };
    let mut r = measure::cloud_report(aws, &risks);
    name_clusters(&mut r, &risks, &[(risk.clone(), ClusterName { cluster: Some("shop-prod".into()), systems: vec!["Web shop".into()], account: true, ..ClusterName::default() })]);
    assert!(r.sections[0].notes_en().starts_with("Account: shop-prod (system Web shop)."), "{}", r.sections[0].notes_en());

    let risks: Vec<PosixRisk> = assess_local(line).into_iter().filter(|r| matches!(r, PosixRisk::Cloud(_))).collect();
    let before = measure::cloud_report(line, &risks);
    let mut same = before.clone();
    name_clusters(&mut same, &risks, &[]);
    assert_eq!(same, before, "nothing is said about a command of another machine");
}

#[tokio::test]
async fn over_ssh_and_in_powershell() {
    // (`sudo`: another user's login, so nothing runs.)
    let line = "sudo kubectl drain node-1";
    let Assessment::Hold { risks, forced } = assess_posix(line, Context::Interactive, false) else { panic!("not held") };
    let item = HoldItem::RemotePosix { session: "ai-web".into(), origin: "ssh run".into(), command: line.into(), forced, risks };
    let r = measure_all(&[item], &NothingRuns, &Limits::default()).await;
    assert_eq!((r.sections[0].title.as_str(), r.sections[0].server.as_deref()), ("ssh run · kubectl drain", Some("ai-web")));

    let line = "kubectl delete ns shop";
    let Assessment::Hold { risks, forced } = assess_powershell(line, false) else { panic!("not held") };
    let item = HoldItem::RemotePowerShell { session: "ai-dc".into(), origin: "rdp exec".into(), command: line.into(), forced, risks };
    let r = measure_all(&[item], &NothingRuns, &Limits::default()).await;
    assert_eq!(r.sections.len(), 1);
    assert_eq!(r.sections[0].title, "rdp exec · kubectl delete");
    assert!(matches!(&r.sections[0].outcome, Outcome::Cloud { effect, .. } if effect == "delete"));
}

/// The names the window translates (`approvals.outcome.cloud`, `approvals.note.cloud_*` of both catalogues) are exactly the
/// names this crate sends.
#[test]
fn the_window_has_a_text_for_every_name() {
    use partnerit_classify::cloud::{CloudEffect::*, Scope, Warning};
    let effects = [Delete, Stop, Evict, Replace, Rollback, Unprotect, Public, RunInside].map(|e| e.name());
    let named = [Scope::Context, Scope::Cluster, Scope::Kubeconfig, Scope::Namespace, Scope::Profile, Scope::Region, Scope::Subscription, Scope::ResourceGroup, Scope::Project].map(Scope::name);
    let unnamed = [Scope::Context, Scope::Namespace, Scope::AllNamespaces, Scope::ManifestNamespace, Scope::Profile, Scope::Region, Scope::Subscription, Scope::Project].map(Scope::name);
    let warnings = [Warning::Namespace, Warning::CustomResourceDefinition, Warning::Volume].map(Warning::name);
    for lang in ["en", "pl"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../ui/src/locales/{lang}.json"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let keys = |p: &str| v.pointer(p).and_then(|o| o.as_object()).map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
        assert_eq!(keys("/approvals/outcome/cloud"), effects, "{lang}");
        assert_eq!(keys("/approvals/note/cloud_named"), named, "{lang}");
        assert_eq!(keys("/approvals/note/cloud_unnamed"), unnamed, "{lang}");
        assert_eq!(keys("/approvals/note/cloud_warning"), warnings, "{lang}");
        let name = |v: serde_json::Value| v.as_str().unwrap().to_string();
        assert_eq!(keys("/approvals/note/cloud_skip"), CloudSkip::ALL.map(|s| name(serde_json::to_value(s).unwrap())), "{lang}");
        assert_eq!(keys("/approvals/note/cloud_basis"), CloudBasis::ALL.map(|s| name(serde_json::to_value(s).unwrap())), "{lang}");
    }
}

/// A carried command whose paths or directory the line does not tell (job-jg3u) is not measured as something else.
#[tokio::test]
async fn unknown_paths_and_directories_are_not_measured() {
    for (line, want) in [
        ("sh -c 'cd /srv && rm -rf x'", Note::CdDash),
        ("sh -c 'cd /srv && git clean -fd'", Note::CdDash),
        ("ls | xargs rm -rf", Note::DynamicPath { paths: vec!["{}".into()] }),
    ] {
        let report = measure_all(&[HoldItem::Local { command: line.into(), risks: assess_local(line) }], &NothingRuns, &Limits::default()).await;
        assert_eq!(report.sections.len(), 1, "{line}");
        assert_eq!(report.sections[0].notes, [want], "{line}");
    }
}
