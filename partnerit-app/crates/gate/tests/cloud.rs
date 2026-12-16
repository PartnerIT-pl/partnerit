//! Dangerous commands of cluster and cloud clients in the gate (job-iwj4.2): nothing is run to measure them, also not next
//! to other risks, and the report says what the command names and where it acts.

use partnerit_classify::guard::{assess_local, assess_posix, assess_powershell, Assessment, Context};
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::{agent_text, measure, measure_all, DesktopState, ExecError, ExecOutput, Executors, HoldItem, Limits, Note, Outcome, PosixCommand, PosixExecutor, PowerShellExecutor};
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
    let line = "kubectl --context prod delete namespace shop; helm uninstall cart; kubectl exec web -- rm -rf /data; aws s3 rb s3://a; aws s3 rb s3://b";
    let risks = assess_local(line);
    let report = measure_all(&[HoldItem::Local { command: line.into(), risks: risks.clone() }], &NothingRuns, &Limits::default()).await;
    // More sections than the measurement budget: they use none of it.
    assert_eq!(report.sections.len(), 5);
    assert_eq!(report, measure::cloud_report(line, &risks));
    let s = &report.sections[0];
    assert_eq!(s.title, "kubectl delete");
    assert_eq!(s.outcome, Outcome::Cloud { label: "kubectl delete".into(), effect: "delete".into() });
    assert_eq!(s.summary_en(), "kubectl delete: deletes what it names in the cluster or the cloud account");
    assert_eq!(s.items, ["namespace shop"]);
    assert_eq!(
        s.notes,
        [
            Note::CloudWarning { about: "namespace".into() },
            Note::CloudScope { scope: "context".into(), value: Some("prod".into()) },
            Note::CloudUnmeasured { preview: Some("kubectl delete … --dry-run=server".into()) },
        ]
    );
    assert!(report.sections[1].notes_en().contains("The command names no context, so the current one applies."), "{}", report.sections[1].notes_en());
    assert_eq!(report.sections[2].title, "kubectl exec … -- rm -rf");

    let advice = agent_text::cloud_advice(&report);
    assert!(advice.contains("Held: kubectl delete. Named context: prod. To see the effect without an approval, run: kubectl delete … --dry-run=server"), "{advice}");
    assert_eq!(agent_text::cloud_advice(&measure::cloud_report("rm -rf x", &assess_local("rm -rf x"))), "", "other commands get no advice");
}

#[tokio::test]
async fn over_ssh_and_in_powershell() {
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
