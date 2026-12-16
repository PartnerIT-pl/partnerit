//! The corpus of command lines: which print the value of a secret, and which do not.

use super::*;

fn form(line: &str, dialect: Dialect) -> String {
    match secret_output(line, dialect) {
        None => "-".into(),
        Some(o) => match o.form {
            OutputForm::Bare => "bare".into(),
            OutputForm::Fields { only: false, .. } => "fields".into(),
            OutputForm::Fields { only: true, .. } => "only".into(),
            OutputForm::KubernetesFragment => "fragment".into(),
        },
    }
}

#[track_caller]
fn check(dialect: Dialect, want: &str, lines: &[&str]) {
    let wrong: Vec<String> = lines.iter().map(|l| (l, form(l, dialect))).filter(|(_, f)| f != want).map(|(l, f)| format!("{f}: {l}")).collect();
    assert!(wrong.is_empty(), "expected {want}:\n{}", wrong.join("\n"));
}

fn posix(want: &str, lines: &[&str]) {
    check(Dialect::Posix, want, lines);
}

#[test]
fn kubectl_values() {
    posix(
        "bare",
        &[
            "kubectl get secret db -o jsonpath={.data.password}",
            "kubectl -n shop get secret/db -o jsonpath='{.data.password}' | base64 -d",
            "kubectl get secrets db -n shop -ojsonpath=\"{.data['tls\\.key']}\"",
            "kubectl get secret db -o=jsonpath='{.data}'",
            "kubectl get secret db -o jsonpath='{.data.user}{\":\"}{.data.password}'",
            "kubectl get secret -A -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.data.password}{\"\\n\"}{end}'",
            "kubectl get secret db -o go-template='{{.data.password | base64decode}}'",
            "kubectl get secret db -o go-template='{{range $k,$v := .data}}{{$k}}={{$v|base64decode}}{{\"\\n\"}}{{end}}'",
            "kubectl get secret db --template={{.data.password}}",
            "kubectl get secret db -o go-template --template '{{index .data \"password\"}}'",
            "kubectl get secret -o custom-columns=NAME:.metadata.name,PASS:.data.password",
            "kubectl get secret db -o jsonpath-file=/tmp/x",
            "kubectl get secret db -o go-template-file=x.tpl",
            "kubectl get secret -o custom-columns-file=x.txt",
            "kubectl get secret db -o jsonpath-as-json='{.data}'",
            "kubectl get cm,secret -o jsonpath='{.items[*].data}'",
            "kubectl get secrets.v1. db -o jsonpath='{.data.x}'",
            "kubectl get secret db -o json | jq -r .data.password",
            "kubectl get secret db -o json | jq -r '.data.password' | base64 --decode",
            "kubectl get secret db -o json | jq '.data | map_values(@base64d)'",
            "kubectl get secret db -o json | jq -r '.data | to_entries[] | \"\\(.key): \\(.value|@base64d)\"'",
            "kubectl get secret db -o yaml | yq '.data.password'",
            "kubectl get secret db -o yaml | awk '/password/ {print $2}'",
            "kubectl get secret db -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"data\"])'",
            "oc get secret db -o jsonpath='{.data.x}'",
            "oc extract secret/db --to=-",
            "kubectl view-secret db password",
            "k3s kubectl get secret db -o jsonpath='{.data.x}'",
        ],
    );
    posix(
        "fragment",
        &[
            "kubectl get secret db -o yaml | grep password",
            "kubectl get secret db -o yaml | head -5",
            "kubectl get secret db -o json | jq . | tail -n 20",
            "kubectl get --raw /api/v1/namespaces/shop/secrets/db",
            "kubectl get secret db -o jsonpath='{}'",
        ],
    );
    posix(
        "-",
        &[
            "kubectl get secret",
            "kubectl get secrets -A -o wide",
            "kubectl get secret db -o name",
            "kubectl describe secret db",
            "kubectl get secret db -o jsonpath='{.metadata.name}'",
            "kubectl get secret db -o jsonpath='{.metadata.annotations}'",
            "kubectl get secret db -o jsonpath='{.type}{\" data \"}'",
            "kubectl get secret -o jsonpath='{range .items[*]}{.metadata.name}{\"\\n\"}{end}'",
            "kubectl get secret -o custom-columns=NAME:.metadata.name,TYPE:.type",
            "kubectl get secret db -o go-template='{{range $k, $v := .data}}{{$k}}{{\"\\n\"}}{{end}}'",
            "kubectl get secret db -o json | jq '.data | keys'",
            "kubectl get secret db -o json | jq -r '.data|keys[]'",
            "kubectl get secret db -o json | jq '.data | map_values(length)'",
            "kubectl get secret db -o json | jq -r '.data | to_entries[].key'",
            "kubectl get secret -o json | jq -r '.items[] | select(.type==\"Opaque\") | .metadata.name'",
            // Whole objects: the rules for text know them by their kind.
            "kubectl get secret db -o yaml",
            "kubectl get secret db -o json | jq .",
            "kubectl get secret db -o yaml | tee",
            "kubectl get pods -o jsonpath='{.items[*].metadata.name}'",
            "kubectl get cm app -o jsonpath='{.data}'",
            "kubectl get externalsecret db -o jsonpath='{.data}'",
            "kubectl delete secret db",
            "kubectl get secret --help",
            "echo kubectl get secret db -o jsonpath={.data.password}",
            "git commit -m 'kubectl get secret db -o jsonpath={.data.x}'",
            "grep -r 'kubectl create token' docs",
        ],
    );
}

#[test]
fn tokens_and_credentials() {
    posix(
        "bare",
        &[
            "kubectl create token app -n shop --duration=1h",
            "oc whoami -t",
            "oc sa get-token builder",
            "kubectl create token app -o jsonpath='{.status.token}'",
            "kubectl config view --raw -o jsonpath='{.users[0].user.token}'",
            "kubectl config view --raw -o jsonpath='{.users[0].user}'",
            "aws configure get aws_secret_access_key",
            "aws configure get profile.prod.aws_session_token",
            "aws ecr get-login-password --region eu-west-1",
            "aws --region eu-west-1 ecr get-login-password",
            "aws rds generate-db-auth-token --hostname h --port 5432 --username u",
            "aws secretsmanager get-secret-value --secret-id db --query SecretString --output text",
            "aws secretsmanager get-secret-value --secret-id db | jq -r .SecretString",
            "aws secretsmanager get-secret-value --secret-id db --query SecretString --output text | jq -r .password",
            "aws secretsmanager get-secret-value --secret-id db --output text",
            "aws ssm get-parameter --name /db/pw --with-decryption --query Parameter.Value --output text",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query 'Parameters[*].[Name,Value]' --output text",
            "aws ssm get-parameter --name x --with-decryption --query Parameter --output text",
            "aws sts assume-role --role-arn a --role-session-name b --query 'Credentials.[AccessKeyId,SecretAccessKey]' --output text",
            "aws eks get-token --cluster-name c | jq -r .status.token",
            "aws kms decrypt --ciphertext-blob fileb://x --query Plaintext --output text | base64 -d",
            "az keyvault secret show --vault-name v -n db --query value -o tsv",
            "az account get-access-token --query accessToken -o tsv",
            "az storage account keys list -n a --query '[0].value' -o tsv",
            "gcloud auth print-access-token",
            "gcloud auth application-default print-access-token",
            "gcloud secrets versions access latest --secret=db",
            "gcloud --project p secrets versions access 3 --secret db",
            "gcloud config config-helper --format='value(credential.access_token)'",
        ],
    );
    posix(
        "fields",
        &[
            "kubectl config view --raw",
            "kubectl config view --minify --flatten --raw -o json",
            "kubectl create token app -o json",
            "aws secretsmanager get-secret-value --secret-id db",
            "aws secretsmanager batch-get-secret-value --secret-id-list a b",
            "aws secretsmanager get-secret-value --secret-id db | jq .",
            "aws ssm get-parameters --names a b --with-decryption",
            "aws ssm get-parameter --name a --with-decryption --query Parameter",
            "aws configure export-credentials --profile prod --format env",
            "aws sts assume-role --role-arn a --role-session-name b",
            "aws sts get-session-token",
            "aws eks get-token --cluster-name c",
            "aws ecr get-authorization-token",
            "az keyvault secret show --vault-name v -n db",
            "az account get-access-token",
            "az storage account keys list --account-name a",
            "gcloud secrets versions access 1 --secret db --format=json",
        ],
    );
    posix(
        "only",
        &["aws secretsmanager get-secret-value --secret-id db --query ARN", "aws secretsmanager get-secret-value --secret-id db | jq -r .VersionId"],
    );
    posix(
        "-",
        &[
            "kubectl config view",
            "kubectl config view --flatten",
            "kubectl config view --raw -o jsonpath='{.contexts[*].name}' | wc -l",
            "kubectl config current-context",
            "kubectl create serviceaccount app",
            "aws configure get region",
            "aws configure get aws_access_key_id",
            "aws configure list",
            "aws secretsmanager describe-secret --secret-id db",
            "aws secretsmanager list-secrets",
            "aws secretsmanager get-secret-value help",
            "aws secretsmanager get-secret-value --secret-id db --query ARN --output text",
            "aws ssm get-parameter --name /app/url",
            "aws ssm get-parameter --name /app/url --query Parameter.Value --output text",
            "aws ssm get-parameter --name x --no-with-decryption",
            "aws ssm describe-parameters",
            "aws sts get-caller-identity",
            "aws s3 presign s3://b/k",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query 'Parameters[].Name' --output text",
            "az keyvault secret list --vault-name v",
            "az account show",
            "gcloud secrets list",
            "gcloud secrets versions list db",
            "gcloud secrets versions access 1 --secret db --out-file=/tmp/x",
            // Found by the names in the values, when there are any.
            "helm get values app",
            "helm get values app | grep -A3 ingress",
            "helm get values app -o json | jq .replicas",
            "helm get manifest app",
        ],
    );
    posix("bare", &["helm get values app -o json | jq -r .auth.password", "helm get values app | grep -i password | awk '{print $2}'"]);
}

#[test]
fn where_the_output_goes() {
    const GET: &str = "kubectl get secret db -o jsonpath={.data.p}";
    let lines = |templates: &[&str]| templates.iter().map(|t| t.replace("GET", GET)).collect::<Vec<_>>();
    let shown = lines(&[
        "sudo GET",
        "timeout 20 GET",
        "KUBECONFIG=/tmp/k GET",
        "env KUBECONFIG=/tmp/k GET",
        "sh -c 'GET | base64 -d'",
        "sudo bash -lc \"GET\"",
        "watch -n 5 'GET'",
        "eval 'GET'",
        "GET; echo",
        "cd /srv && GET && echo done",
        "echo \"password: $(GET | base64 -d)\"",
        "printf '%s\\n' \"`GET`\"",
        "P=$(GET); echo \"$P\"",
        "P=$(GET)\nQ=$(echo $P | base64 -d)\necho ${Q}",
        "export P=$(GET) && printenv P",
        "base64 -d <<< \"$(GET)\"",
        "P=$(GET); base64 -d <<<$P",
        "cat <<EOF\npassword: $(GET)\nEOF",
        "for n in a b; do GET; done",
        "for v in $(GET); do echo $v; done",
        "GET | while read -r x; do echo \"$x\"; done",
        "if true; then GET; fi",
        "if GET; then echo ok; fi",
        "(GET)",
        "{ GET; } | base64 -d",
        "show() { GET; }; show",
        "GET > /tmp/p && cat /tmp/p",
        "GET > /tmp/p; base64 -d /tmp/p",
        "GET | tee /tmp/p",
        "GET 2>/dev/null",
        "GET 2>&1",
        "GET >&2",
        "GET > /dev/stdout",
        "GET | xargs echo",
        "GET | xargs -I% sh -c 'echo % | base64 -d'",
        "GET | some-unknown-filter",
        "diff <(GET) <(cat /tmp/x)",
        "kubectl exec tool -- GET",
        "kubectl exec -it tool -- sh -c 'GET | base64 -d'",
        "docker exec -i box GET",
        "ssh node1 \"GET\"",
        "K='kubectl -n shop'; $K get secret db -o jsonpath={.data.p}",
        "/usr/local/bin/GET",
        "set -x; P=$(GET)",
        "GET | cut -c1-4",
        "GET | openssl base64 -d",
    ]);
    posix("bare", &shown.iter().map(String::as_str).collect::<Vec<_>>());
    let hidden = lines(&[
        "GET > /tmp/p",
        "GET >/dev/null",
        "GET &>/dev/null",
        "GET > /dev/null 2>&1 && echo present",
        "GET | wc -c",
        "GET | base64 -d | wc -c",
        "GET | base64 -d | sha256sum",
        "GET | base64 -d > /etc/app/key",
        "GET | base64 -d | openssl x509 -noout -enddate",
        "GET | grep -q x && echo yes",
        "GET | kubeseal --format yaml",
        "{ GET; echo; } > /tmp/p",
        "(GET) | wc -l",
        "for n in a b; do GET; done | sort | md5sum",
        "P=$(GET)",
        "P=$(GET); [ -n \"$P\" ] && echo present",
        "P=$(GET); echo ${#P}",
        "P=$(GET); curl -s -H \"Authorization: Bearer $P\" https://api.example.test/health",
        "PGPASSWORD=$(GET | base64 -d) psql -h db -c 'select 1'",
        "curl -u \"app:$(GET)\" https://api.example.test",
        "GET | { read -r t; curl -H \"Bearer $t\" https://api.example.test; }",
        "GET | docker login -u x --password-stdin registry.example.test",
        "kubectl --token=$(GET) get pods",
        "GET | tee /tmp/p > /dev/null",
        "# GET",
        "cat <<'EOF'\nGET\nEOF",
        "echo 'GET'",
        "sh -c 'GET >/dev/null'",
        "kubectl exec tool -- sh -c 'GET > /tmp/p'",
    ]);
    posix("-", &hidden.iter().map(String::as_str).collect::<Vec<_>>());
    posix("-", &["aws ecr get-login-password | docker login --username AWS --password-stdin 1.dkr.ecr.eu-west-1.amazonaws.com", "eval \"$(aws configure export-credentials --format env)\""]);
}

#[test]
fn windows_lines() {
    check(
        Dialect::Windows,
        "bare",
        &[
            "kubectl get secret db -o jsonpath='{.data.p}'",
            "& 'C:\\Program Files\\kubectl\\kubectl.exe' get secret db -o jsonpath='{.data.p}'",
            "C:\\tools\\kubectl.exe get secret db -o jsonpath='{.data.p}'",
            "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((kubectl get secret db -o jsonpath='{.data.p}')))",
            "$p = kubectl get secret db -o jsonpath='{.data.p}'; Write-Output $p",
            "$p = kubectl get secret db -o jsonpath='{.data.p}'\n$p",
            "$s = kubectl get secret db -o json | ConvertFrom-Json; $s.data.password",
            "(aws secretsmanager get-secret-value --secret-id db | ConvertFrom-Json).SecretString",
            "kubectl get secret db `\n  -o jsonpath='{.data.p}'",
            "powershell -Command \"aws ecr get-login-password\"",
            "cmd /c aws ecr get-login-password",
        ],
    );
    check(
        Dialect::Windows,
        "-",
        &[
            "kubectl get secret db -o jsonpath='{.data.p}' | Out-Null",
            "kubectl get secret db -o jsonpath='{.data.p}' > $null",
            "$p = kubectl get secret db -o jsonpath='{.data.p}'",
            "$env:T = (aws ecr get-login-password); docker ps",
            "aws ecr get-login-password | docker login --username AWS --password-stdin r.example.test",
            "kubectl get secret db -o name",
        ],
    );
}

#[test]
fn the_words_of_the_command_are_told() {
    let literals = |l: &str| secret_output(l, Dialect::Posix).unwrap().literals;
    assert_eq!(literals("echo '--- token'; kubectl create token app; printf 'a\\nb\\n'"), ["--- token", "a", "b"]);
    assert_eq!(literals("kubectl get secret -o custom-columns=NAME:.metadata.name,P:.data.p"), ["NAME P"]);
    assert!(secret_output("kubectl create token app >&2", Dialect::Posix).unwrap().errors);
}

#[test]
fn odd_lines_end() {
    for line in ["(", ")", "((((", "{", "}", "done", "if", "for", "case x in", "a | | b", "$(", "`", "$($($(", "<(", "> ", "|&", "x() {", "<<<", "& & &", "[void](", "$x ="] {
        for d in [Dialect::Posix, Dialect::Windows] {
            let _ = secret_output(line, d);
            let _ = secret_output(&line.repeat(50), d);
            let _ = secret_output(&format!("{line} kubectl create token a {line}"), d);
        }
    }
    let _ = secret_output(&"(".repeat(20_000), Dialect::Posix);
    let _ = secret_output(&"$(kubectl create token a ".repeat(300), Dialect::Posix);
}
