//! Cluster and cloud commands that a client, a machine or a container gets in a way of its own (job-skk0): each held line deletes
//! or stops something, or runs a command that is held in a shell; each other line does not.

use partnerit_classify::cloud::{cloud_risks, kube_commands, Choice, Scope};
use partnerit_classify::detect::Dialect;
use partnerit_classify::guard::{assess_local, assess_posix, Assessment, Context};

fn labels(line: &str) -> Vec<String> {
    match assess_posix(line, Context::Job, false) {
        Assessment::Hold { risks, .. } => risks.iter().map(|r| r.label()).collect(),
        Assessment::Refused(refusal) => vec![format!("refused {refusal:?}")],
        Assessment::Pass => Vec::new(),
    }
}

fn check(held: &[&str], passed: &[&str]) {
    let mut wrong: Vec<String> = held.iter().filter(|line| labels(line).is_empty()).map(|line| format!("not held: {line:?}")).collect();
    wrong.extend(passed.iter().map(|line| (line, labels(line))).filter(|(_, l)| !l.is_empty()).map(|(line, l)| format!("held: {line:?} {l:?}")));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn commands_on_another_machine() {
    check(
        &[
            "ssh node-1 -t kubectl delete ns shop",
            "ssh -p 22 node-1 -t -o BatchMode=yes -- kubectl delete ns shop",
            "ssh -t node-1 -l root 'kubectl delete ns shop'",
            "docker --context prod exec c kubectl delete ns shop",
            "docker -H tcp://h exec -it c kubectl delete ns shop",
            "docker container exec c kubectl delete ns shop",
            "docker compose exec app kubectl delete ns shop",
            "docker compose -f x.yml -p y exec -T app kubectl delete ns shop",
            "docker-compose exec app kubectl delete ns shop",
            "podman --connection c container exec c kubectl delete ns shop",
            "minikube -p staging kubectl -- delete ns shop",
            "minikube kubectl -p staging -- delete ns shop",
            "k3s --debug kubectl delete ns shop",
            "kubectl exec tools-0 -- ssh node-1 kubectl delete ns shop",
            "kubectl exec tools-0 -- docker exec c git reset --hard",
            "ssh a ssh b ssh c ssh d ssh e kubectl delete ns shop",
            // Text on the standard input.
            "echo 'kubectl delete ns shop' | kubectl exec -i tools-0 -- sh",
            "kubectl exec -i tools-0 -- bash <<< 'git reset --hard'",
            "kubectl exec -i tools-0 -- sh -s <<< 'git reset --hard'",
            "kubectl exec -i tools-0 -- sudo sh <<< 'git reset --hard'",
            "kubectl exec -i tools-0 -- ssh node-1 <<< 'kubectl delete ns shop'",
            "kubectl exec -i tools-0 -- sh -c 'cat | sh' <<< 'git reset --hard'",
            "echo 'kubectl delete ns shop' | ssh node-1",
            "echo 'kubectl delete ns shop' | ssh node-1 bash -s",
            "echo 'kubectl delete ns shop' | docker exec -i c sh",
            // Clients that run a command on a machine.
            r#"aws ssm start-session --target i-1 --document-name AWS-StartNonInteractiveCommand --parameters 'command=["git reset --hard"]'"#,
            r#"aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=["cd /srv","git reset --hard"]'"#,
            r#"aws ssm send-command --document-name AWS-RunShellScript --parameters '{"commands":["kubectl delete ns shop"]}'"#,
            "aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=git reset --hard'",
            r#"aws ssm send-command --cli-input-json '{"Parameters":{"commands":["git reset --hard"]}}'"#,
            r#"aws ssm send-command --document-name AWS-RunPowerShellScript --parameters 'commands=["Remove-Item -Recurse C:\\data"]'"#,
            "gcloud compute ssh vm-1 --command='git reset --hard'",
            "gcloud compute ssh vm-1 --zone z --command 'kubectl delete ns shop'",
            "gcloud compute ssh vm-1 -- -t kubectl delete ns shop",
            "echo 'kubectl delete ns shop' | gcloud compute ssh vm-1",
            "az vm run-command invoke -g g -n vm --command-id RunShellScript --scripts 'cd /srv' 'git reset --hard'",
            "az vm run-command invoke -g g -n vm --command-id RunPowerShellScript --scripts 'Remove-Item -Recurse C:\\data'",
            "az aks command invoke -g g -n c --command 'kubectl delete ns shop'",
            "az container exec -g g -n c --exec-command 'kubectl delete ns shop'",
        ],
        &[
            "ssh node-1 -t kubectl get pods",
            "ssh node-1",
            "ssh -N -L 1:h:2 node-1",
            "echo 'kubectl get pods' | ssh node-1",
            "docker --context prod ps",
            "docker compose up -d app",
            "docker exec -e A=kubectl c id",
            "docker exec c",
            "minikube -p staging kubectl -- get pods",
            "minikube start -p staging",
            "echo 'kubectl delete ns shop' | kubectl exec -i tools-0 -- tee /tmp/notes",
            "echo 'git status' | kubectl exec -i tools-0 -- sh",
            "aws ssm start-session --target i-1",
            r#"aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=["uptime","df -h"]'"#,
            "aws ssm send-command --cli-input-json file://request.json",
            "gcloud compute ssh vm-1 --command='uptime'",
            "gcloud compute ssh vm-1",
            "gcloud compute ssh delete --zone z",
            "az vm run-command invoke -g g -n vm --command-id RunShellScript --scripts 'uptime' 'df -h'",
            "az vm run-command list -g g -n vm",
            "az aks command invoke -g g -n c --command 'kubectl get pods'",
        ],
    );
    // What only the terminal's own shell reads: the local gate judges the same.
    assert!(!assess_local("kubectl exec -i tools-0 -- bash <<< 'git reset --hard'").is_empty());
}

#[test]
fn values_as_the_clients_read_them() {
    check(
        &[
            "gsutil -m rm gs://prod-backups/**",
            "gsutil rm 'gs://b/logs/2020-*.gz'",
            "cat list | gsutil -m rm -I",
            "gsutil -i sa@proj.iam.gserviceaccount.com rm -r gs://prod",
            "gsutil -m rsync -d -r . gs://prod",
            "gsutil rsync -rd . gs://prod",
            "gcloud storage rm 'gs://prod/**'",
            "gcloud storage rm --recurs gs://prod gs://prod/*",
            "cat list | gcloud storage rm -I",
            "gcloud storage rsync . gs://prod --delete-unmatched-destination-objects",
            "gcloud --access-token-file F compute instances stop web",
            "gcloud --flags-file F compute instances delete web",
            "helm upgrade --force web c --username --dry-run",
            "kubectl scale deploy web --replicas=00",
            "kubectl scale deploy web --replicas 0x0",
            "eksctl scale nodegroup --cluster c --name n --nodes 00",
            "aws ecs update-service --service s --desired-count 00",
            "kubectl delete ns shop --help=FALSE",
            "kubectl delete ns shop --help=false",
            "aws s3 sync help s3://docs-prod --delete",
            "aws s3 rm s3://b/help --recursive",
            "aws s3 rm s3://b/x --recurs",
            "aws s3 sync . s3://b --del",
            "az rest --meth delete --url https://management.example.test/x",
            r#"kubectl patch ns shop --type=json -p '[{"op":"replace","path":"/metadata/finalizers","value":null}]'"#,
            r#"kubectl patch ns shop --type=json -p '[{"value":[],"path":"/metadata/finalizers","op":"add"}]'"#,
            r#"kubectl patch ns shop --type=json -p '[{"path":"/metadata/finalizers/0","op":"remove"}]'"#,
            r#"kubectl patch deploy web --type=json -p '[{"op":"replace","value":0,"path":"/spec/replicas"}]'"#,
            r#"kubectl patch deploy web --type=json -p '[{"op":"replace","path":"/spec","value":{"replicas":0}}]'"#,
            r#"kubectl patch deploy web -p '{"spec":{"replicas": 0, "paused": true}}'"#,
            "kubectl patch deploy web -p '{spec: {replicas: 0}}'",
            r#"kubectl patch pvc x -p '{"metadata":{"finalizers":null}}'"#,
        ],
        &[
            "gsutil rm gs://b/one.txt",
            "gsutil -m cp -r 'gs://b/*' .",
            "gsutil ls 'gs://b/**'",
            "gsutil rsync -r . gs://prod",
            "gsutil rsync -r -d -n . gs://prod",
            "gsutil rsync -r -x 'd.*' . gs://prod",
            "gcloud storage rm gs://b/one.txt",
            "gcloud storage rsync . gs://prod",
            "gcloud storage rsync . gs://prod --delete-unmatched-destination-objects --dry-run",
            "kubectl scale deploy web --replicas=10",
            "aws ecs update-service --service s --desired-count 100",
            "kubectl delete ns shop --help",
            "kubectl delete ns shop --help=TRUE",
            "aws ec2 terminate-instances help",
            "aws --region eu-west-1 ec2 terminate-instances help",
            "aws s3 sync . s3://b --dryrun --delete",
            "az rest --method get --url https://management.example.test/x",
            r#"kubectl patch deploy web -p '{"spec":{"replicas":3}}'"#,
            r#"kubectl patch deploy web --type=json -p '[{"op":"test","path":"/spec/replicas","value":0},{"op":"replace","path":"/spec/replicas","value":2}]'"#,
            r#"kubectl patch deploy web -p '{"spec":{"revisionHistoryLimit":0,"replicas":10}}'"#,
            r#"kubectl patch deploy web -p '{"spec":{"replicas":'$N'}}'"#,
            r#"kubectl patch ns shop -p '{"metadata":{"finalizers":["example.test/keep"]}}'"#,
        ],
    );
}

#[test]
fn the_context_belongs_to_its_file() {
    let scope = |line: &str, scope: Scope| cloud_risks(line, Dialect::Posix).last().and_then(|r| r.scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone()));
    let context = |line: &str| scope(line, Scope::Context);
    assert_eq!(context("kubectl config use-context dev; kubectl delete ns shop").as_deref(), Some("dev"));
    assert_eq!(context("kubectl config use-context dev --kubeconfig other; kubectl delete ns shop"), None);
    assert_eq!(context("kubectl config use-context prod; kubectl --kubeconfig other config use-context dev; kubectl delete ns shop").as_deref(), Some("prod"));
    assert_eq!(context("kubectl config use-context dev; kubectl --kubeconfig other delete ns shop"), None);
    assert_eq!(context("kubectl --kubeconfig other config use-context dev; kubectl --kubeconfig other delete ns shop").as_deref(), Some("dev"));
    assert_eq!(context("kubectl config use-context dev --kubeconfig other; helm uninstall web"), None);
    assert_eq!(scope("kubectl config set-context --current --namespace dev --kubeconfig other; kubectl delete pod x", Scope::Namespace), None);
    assert_eq!(scope("kubectl config set-context --current --namespace dev; kubectl delete pod x", Scope::Namespace).as_deref(), Some("dev"));

    let choices = |line: &str| kube_commands(line, Dialect::Posix).into_iter().map(|c| (c.choice, c.context)).collect::<Vec<_>>();
    assert_eq!(choices("kubectl config use-context dev --kubeconfig other; kubectl get pods"), [(Choice::Local, None), (Choice::Missing, None)]);

    // Which of two values a command gets is not known, so both are named.
    let profile = |line: &str| scope(line, Scope::Profile);
    assert_eq!(profile("AWS_PROFILE=prod aws ec2 terminate-instances --instance-ids i-1").as_deref(), Some("prod"));
    assert_eq!(profile("AWS_PROFILE=dev aws sts get-caller-identity; AWS_PROFILE=prod aws ec2 terminate-instances --instance-ids i-1").as_deref(), Some("dev | prod"));
    assert_eq!(profile("AWS_PROFILE=prod aws sts get-caller-identity; AWS_PROFILE=prod aws ec2 terminate-instances --instance-ids i-1").as_deref(), Some("prod"));
}

/// An assignment that no command follows, and one behind `export`, holds for the rest of the line (job-z2lw).
#[test]
fn several_variables_in_one_assignment() {
    let scope = |line: &str, scope: Scope| cloud_risks(line, Dialect::Posix).last().and_then(|r| r.scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone()));
    for line in [
        "export AWS_PROFILE=prod AWS_REGION=eu-west-1; aws s3 rm s3://b --recursive",
        "export AWS_REGION=eu-west-1 AWS_PROFILE=prod; aws s3 rm s3://b --recursive",
        "export AWS_PROFILE=prod PATH; aws s3 rm s3://b --recursive",
        "AWS_PROFILE=prod AWS_REGION=eu-west-1; aws s3 rm s3://b --recursive",
        "AWS_PROFILE=prod AWS_REGION=eu-west-1 # both\naws s3 rm s3://b --recursive",
        "AWS_PROFILE=prod AWS_REGION=eu-west-1 \\\n  aws s3 rm s3://b --recursive",
        "AWS_PROFILE=prod \\\n  AWS_REGION=eu-west-1 aws s3 rm s3://b --recursive",
        "AWS_PROFILE=dev AWS_REGION=eu-west-1 kubectl get ns; AWS_PROFILE=prod aws s3 rm s3://b --recursive",
        "AWS_PROFILE=dev \\\n  terraform plan; AWS_PROFILE=prod aws s3 rm s3://b --recursive",
    ] {
        assert_eq!(scope(line, Scope::Profile).as_deref(), Some("prod"), "{line}");
    }
    assert_eq!(scope("export KUBECONFIG=~/.kube/prod NS=shop; kubectl delete ns shop", Scope::Kubeconfig).as_deref(), Some("~/.kube/prod"));
}

/// The complete name of an option is not the beginning of a longer one (job-z2lw).
#[test]
fn complete_options_stay_as_they_are() {
    check(
        &[
            "gcloud compute ssh vm-1 --zone z --tunnel-through-iap -- kubectl delete ns shop",
            "gcloud compute ssh vm-1 --tunnel-through-iap --command='kubectl delete ns shop'",
            "gcloud compute ssh vm-1 --tunnel-through-iap --command 'git reset --hard'",
            "gcloud compute ssh vm-1 --tunnel-through-iap --comm 'git reset --hard'",
        ],
        &["gcloud compute ssh vm-1 --tunnel-through-iap", "gcloud compute ssh vm-1 --tunnel-through-iap -- kubectl get ns", "gcloud compute ssh vm-1 --tunnel-through-iap --command 'git status'"],
    );
    let action = |line: &str| cloud_risks(line, Dialect::Posix).first().map(|r| r.action.clone());
    assert_eq!(action("aws guardduty update-detector --detector-id d --no-enable").as_deref(), Some("guardduty update-detector (protection off)"));
}

/// Options, values and verbs as the clients read them, where the rules knew one spelling only (job-z2lw).
#[test]
fn other_spellings_of_options_and_verbs() {
    check(
        &[
            // Every parameter of a document of the Systems Manager may be the one with the commands.
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters 'workingDirectory=[\"/srv\"],commands=[\"git reset --hard\"]'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters 'workingDirectory=/srv,commands=kubectl delete ns shop'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters executionTimeout=60 'commands=[\"git reset --hard\"]'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters 'workingDirectory=[\"/srv\"] git reset --hard'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --param 'commands=git reset --hard'",
            "podman exec -l kubectl delete ns shop",
            "podman exec -it --latest kubectl delete ns shop",
            "kubectl --log-flush-frequency 5s delete ns shop",
            "kubectl --some-new-option value delete ns shop",
            "kubectl $OPTS delete ns shop",
            "kubectl $OPTS -n shop $MORE delete pod x",
            "helm $OPTS uninstall web",
            "aws $OPTS ec2 terminate-instances --instance-ids i-1",
            "oc rsh web-0 sh -c 'git reset --hard' --help",
            "kubectl delete --raw /api/v1/namespaces/shop --dry-run=client",
            "kubectl run x --image=tools kubectl delete ns shop",
            "echo 'kubectl delete ns shop' | kubectl run -i x --image=tools sh",
            "aws --prof prod ec2 terminate-instances --instance-ids i-1",
            "aws --some-new-option value ec2 terminate-instances --instance-ids i-1",
            "aws rds modify-db-instance --db-instance-identifier x --no-deletion-prot",
            "gcloud storage rm --recurs gs://prod",
            "gcloud compute ssh vm --comm 'git reset --hard'",
            "az vm run-command invoke -g g -n vm --command-id RunShellScript --scr 'git reset --hard'",
            "aws s3api put-bucket-acl --bucket b --grant-read uri=http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            "gcloud compute instance-groups managed delete-instances grp --instances=vm-1",
            "az vmss delete-instances -g rg -n set --instance-ids 1",
        ],
        &[
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters 'workingDirectory=[\"/srv\"],commands=[\"git status\",\"df -h\"],executionTimeout=[\"60\"]'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters 'commands=make A=1 B=2,workingDirectory=/srv'",
            "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters '{\"commands\":[\"echo a=b\"],\"workingDirectory\":[\"/srv\"]}'",
            "podman exec -l ls /app",
            "podman exec --workdir /app web ls",
            "kubectl $OPTS get pods delete",
            "kubectl -n $NS logs delete",
            "kubectl --context $CTX get pods",
            "kubectl run web --image nginx --port 80",
            "oc rsh web-0 --help",
            "aws --debug ec2 describe-instances",
            "gcloud storage rm gs://prod/one.txt",
            "gcloud compute instances describe delete-instances",
            "az account get-access-token --resource https://x.example.test --help",
        ],
    );
}

/// The place that the person sees belongs to the command: not one that another command or a comment names.
#[test]
fn a_place_of_another_command_is_not_told() {
    let scope = |line: &str, scope: Scope| cloud_risks(line, Dialect::Posix)[0].scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone());
    for line in ["helm uninstall shop # HELM_KUBECONTEXT=staging", "HELM_KUBECONTEXT=staging true; helm uninstall shop"] {
        assert_eq!(scope(line, Scope::Context), None, "{line}");
        assert_eq!(kube_commands(line, Dialect::Posix)[0].choice, Choice::Unclear, "{line}");
    }
    assert_eq!(scope("kubectl config use-context staging --help; kubectl delete ns shop", Scope::Context), None);
    assert_eq!(scope("KUBECONFIG=/tmp/x ./deploy.sh; kubectl delete ns shop", Scope::Kubeconfig), None);
    for line in ["HELM_KUBECONTEXT=prod helm uninstall shop", "export HELM_KUBECONTEXT=prod; helm uninstall shop", "sh -c 'HELM_KUBECONTEXT=prod helm uninstall shop'", "env HELM_KUBECONTEXT=prod sudo -E helm uninstall shop"] {
        assert_eq!(scope(line, Scope::Context).as_deref(), Some("prod"), "{line}");
    }
}
