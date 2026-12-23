//! The corpus of cluster and cloud commands (job-iwj4.2): every dangerous line is held with the expected labels by the
//! local hook's assessment, by the guard of an SSH session and for typed text; every harmless line is held by none of
//! them, except where another rule already held it.

use partnerit_classify::cloud::{cloud_risks, CloudEffect, Scope, Warning};
use partnerit_classify::guard::{assess_local_in, assess_posix, assess_powershell, assess_typed_text, Assessment, Context, Refusal};
use partnerit_classify::posix::PosixRisk;
use partnerit_classify::{Dialect, PsRisk};
use serde_json::Value;

fn corpus() -> Value {
    serde_json::from_str(include_str!("fixtures/cloud-corpus.json")).unwrap()
}

fn clouds(risks: &[PosixRisk]) -> Vec<String> {
    risks.iter().filter(|r| matches!(r, PosixRisk::Cloud(_))).map(PosixRisk::label).collect()
}

fn ps_clouds(a: Assessment<PsRisk>) -> Vec<String> {
    match a {
        Assessment::Hold { risks, .. } => risks.iter().filter(|r| matches!(r, PsRisk::Cloud(_))).map(PsRisk::label).collect(),
        _ => Vec::new(),
    }
}

/// The risks the SSH gate shows: a command refused by a destructive expression is assessed again as forced, as
/// `partnerit-ssh` does.
fn over_ssh(line: &str) -> (bool, Vec<String>) {
    match assess_posix(line, Context::Interactive, false) {
        Assessment::Pass => (false, Vec::new()),
        Assessment::Hold { risks, .. } => (true, clouds(&risks)),
        Assessment::Refused(Refusal::Destructive(_)) => match assess_posix(line, Context::Interactive, true) {
            Assessment::Hold { risks, .. } => (true, clouds(&risks)),
            other => panic!("{line}: {other:?}"),
        },
        Assessment::Refused(other) => panic!("{line}: {other:?}"),
    }
}

#[test]
fn dangerous_commands_are_held_everywhere() {
    let mut wrong = Vec::new();
    for (group, lines) in corpus()["held"].as_object().unwrap() {
        for (line, labels) in lines.as_object().unwrap() {
            let want: Vec<String> = labels.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
            let local = clouds(&assess_local_in(line, Dialect::Posix));
            let (held, ssh) = over_ssh(line);
            let typed = clouds(&assess_typed_text(line).risks);
            if local != want || ssh != want || typed != want || !held {
                wrong.push(format!("{group}: {line}\n  want {want:?}\n  local {local:?}\n  ssh {ssh:?}\n  typed {typed:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn harmless_commands_are_not_held() {
    let mut wrong = Vec::new();
    for (group, lines) in corpus()["harmless"].as_object().unwrap() {
        for line in lines.as_array().unwrap().iter().map(|l| l.as_str().unwrap()) {
            let local = assess_local_in(line, Dialect::Posix);
            let ssh = assess_posix(line, Context::Interactive, false);
            // PowerShell has no heredoc, so on a Windows line its body counts as statements (`Dialect::Windows`).
            let windows = !line.contains("<<") && !assess_local_in(line, Dialect::Windows).is_empty();
            if !local.is_empty() || ssh != Assessment::Pass || windows {
                wrong.push(format!("{group}: {line}\n  local {local:?}\n  ssh {ssh:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn windows_lines() {
    let c = corpus();
    let mut wrong = Vec::new();
    for (line, labels) in c["windows_held"].as_object().unwrap() {
        let want: Vec<String> = labels.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
        let (hook, exec) = (clouds(&assess_local_in(line, Dialect::Windows)), ps_clouds(assess_powershell(line, false)));
        if hook != want || exec != want {
            wrong.push(format!("{line}\n  want {want:?}\n  hook {hook:?}\n  exec {exec:?}"));
        }
    }
    for line in c["windows_harmless"].as_array().unwrap().iter().map(|l| l.as_str().unwrap()) {
        if !assess_local_in(line, Dialect::Windows).is_empty() || assess_powershell(line, false) != Assessment::Pass {
            wrong.push(format!("held: {line}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_person_sees_what_and_where() {
    let one = |line: &str| {
        let mut r = cloud_risks(line, Dialect::Posix);
        assert_eq!(r.len(), 1, "{line}: {r:?}");
        r.remove(0)
    };
    let some = |s: &str| Some(s.to_string());

    let r = one("kubectl --context prod delete ns shop cart");
    assert_eq!(r.objects, ["ns shop", "ns cart"]);
    assert_eq!(r.scopes, [(Scope::Context, some("prod"))], "a namespace is in no namespace");
    assert_eq!((r.effect, r.warning), (CloudEffect::Delete, Some(Warning::Namespace)));
    assert_eq!(r.preview.as_deref(), Some("kubectl delete … --dry-run=server"));

    let r = one("kubectl delete pvc data-0");
    assert_eq!(r.scopes, [(Scope::Context, None), (Scope::Namespace, None)]);
    assert_eq!(r.warning, Some(Warning::Volume));
    assert_eq!(one("kubectl delete customresourcedefinitions.apiextensions.k8s.io x").warning, Some(Warning::CustomResourceDefinition));

    let r = one("kubectl delete -f app.yaml --force");
    assert_eq!(r.objects, ["-f app.yaml", "--force"]);
    assert_eq!(r.scopes, [(Scope::Context, None), (Scope::ManifestNamespace, None)]);
    assert_eq!(one("kubectl delete pods --all -A").scopes, [(Scope::Context, None), (Scope::AllNamespaces, None)]);
    assert_eq!(one("kubectl delete pod $(kubectl get pods -o name)").objects, ["pod $(kubectl get pods -o name)"]);
    assert_eq!(one("kubectl delete pod $(cat /tmp/pods)").objects, ["pod $(cat /tmp/pods)"]);

    // What the line itself sets before the command.
    let r = one("export KUBECONFIG=/tmp/prod.yaml; kubectl config use-context prod && kubens shop && kubectl delete deploy web");
    assert_eq!(r.scopes, [(Scope::Context, some("prod")), (Scope::Kubeconfig, some("/tmp/prod.yaml")), (Scope::Namespace, some("shop"))]);
    let r = one("AWS_PROFILE=prod aws rds delete-db-instance --db-instance-identifier shop");
    assert_eq!(r.objects, ["--db-instance-identifier shop"]);
    assert_eq!(r.scopes, [(Scope::Profile, some("prod")), (Scope::Region, None)]);
    assert_eq!(one("aws --region eu-central-1 ec2 stop-instances --instance-ids i-1 i-2").scopes, [(Scope::Profile, None), (Scope::Region, some("eu-central-1"))]);
    assert_eq!(one("aws s3 rm s3://x/logs --recursive --profile p").scopes, [(Scope::Profile, some("p"))]);
    assert_eq!(one("aws s3 rm --recursive s3://x/logs").objects, ["s3://x/logs"]);

    let r = one("helm uninstall shop -n web --kube-context prod");
    assert_eq!((r.objects, r.scopes), (vec!["release shop".to_string()], vec![(Scope::Context, some("prod")), (Scope::Namespace, some("web"))]));

    // A password on the command line is not repeated among the objects.
    let r = one("aws rds modify-db-instance --db-instance-identifier shop --master-user-password Fake-Pass-1 --no-deletion-protection");
    assert!(!format!("{r:?}").contains("Fake-Pass-1"), "{r:?}");
    let many = format!("kubectl delete pod {}", (0..500).map(|i| format!("p{i}")).collect::<Vec<_>>().join(" "));
    assert_eq!(one(&many).objects.len(), 20);
}

/// The command inside a container is judged, and never measured as if it ran here: the only risk is the cloud command.
#[test]
fn a_command_inside_a_container_is_not_a_local_risk() {
    for line in ["kubectl exec web -- rm -rf build", "kubectl exec web -- python manage.py migrate", "kubectl exec web -- sh -c 'git reset --hard'"] {
        let risks = assess_local_in(line, Dialect::Posix);
        assert!(matches!(&risks[..], [PosixRisk::Cloud(r)] if r.effect == CloudEffect::RunInside), "{line}: {risks:?}");
    }
}

/// Nesting ends, also on a Windows line, which is read twice at each level.
#[test]
fn deep_nesting_ends() {
    let line = format!("{} ls", "kubectl exec a -- ".repeat(300));
    assert_eq!(cloud_risks(&line, Dialect::Windows).len(), 1);
    assert!(cloud_risks(&format!("{} uptime", "ssh h ".repeat(300)), Dialect::Windows).is_empty());
}

/// The same object in two clusters is two commands, also on a Windows line, which is read twice.
#[test]
fn the_same_object_in_two_places_is_two_commands() {
    let line = "kubectl --context prod delete ns shop; kubectl --context dev delete ns shop";
    for dialect in [Dialect::Posix, Dialect::Windows] {
        let contexts: Vec<_> = cloud_risks(line, dialect).into_iter().map(|r| r.scopes[0].1.clone().unwrap()).collect();
        assert_eq!(contexts, ["prod", "dev"], "{dialect:?}");
    }
}

/// The limits that the README and the module name. A change that closes one of them corrects both.
#[test]
fn documented_limits() {
    for line in [
        "kc delete ns shop",
        "$K delete ns shop",
        "alias kc=kubectl; kc delete ns shop",
        "./cleanup.sh",
        "echo 'kubectl delete ns shop' | sh",
        "kubectl patch ns shop --patch-file remove-finalizers.json",
        "docker run --rm bitnami/kubectl delete ns shop",
        "terraform destroy -auto-approve",
        "aws s3 rm s3://x/one-object",
    ] {
        assert!(cloud_risks(line, Dialect::Posix).is_empty(), "{line}");
    }
    let function = "wipe() { kubectl delete ns \"$1\"; }; wipe shop";
    assert_eq!(cloud_risks(function, Dialect::Posix).len(), 1, "a function defined in the same line is read");
}
