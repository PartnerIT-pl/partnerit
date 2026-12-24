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
            "kubectl get secret db -o jsonpath='{.metadata.annotations.owner}'",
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
    for (open, close) in [("(", ")"), ("[", "]"), ("{a: ", "}"), ("map(", ")"), ("\"\\(", ")\""), (".a, ", ""), ("keys | ", "")] {
        for times in [20, 23, 40, 20_000] {
            let filter = format!("{}.data.x{}", open.repeat(times), close.repeat(times));
            let line = format!("kubectl get secret db -o json | jq '{filter}'");
            let found = secret_output(&line, Dialect::Posix);
            assert!(open.starts_with("keys") || found.is_some(), "{open} {times}");
        }
    }
    let _ = secret_output(&"(".repeat(20_000), Dialect::Posix);
    let _ = secret_output(&"$(kubectl create token a ".repeat(300), Dialect::Posix);
}

/// An expression over a secret is harmless only when it is known to print no value.
#[test]
fn expressions() {
    let jq = |filters: &[&str]| filters.iter().map(|f| format!("kubectl get secret db -o json | jq -r '{f}'")).collect::<Vec<_>>();
    let check = |want: &str, lines: Vec<String>| posix(want, &lines.iter().map(String::as_str).collect::<Vec<_>>());
    check(
        "bare",
        jq(&[
            ".data | to_entries[] | select(.key | has(\"password\")) | .value",
            ".data | to_entries | map(select(.key | length > 3)) | .[0].value",
            ".data | select(has(\"password\")) | .password",
            "(.data | keys), .data.password",
            "{a: (.data | keys), b: .data.password}",
            ".data.password as $p | .data | keys | $p",
            ".data | debug | keys",
            ".[]",
            ".[] | strings",
            "map_values(.)|.[]",
            "to_entries",
            "tostring",
            "\"\\(.metadata.name) \\(.data.password)\"",
            "\"\\(.)\"",
            ".metadata.name + .data.password",
            ".foo // .",
            "unknown_function",
            "with_entries(.value |= @base64d)",
            ".data | .password, to_entries[].key",
            ".data | to_entries[].key, .password",
            ".data | (.password, to_entries[]) | .key",
            "[.data | .password, to_entries[].key]",
            "path(..) , .[\"data\"]",
            ".data | with_entries(.key |= length)",
        ]),
    );
    check("fragment", jq(&["del(.kind)", "del(.metadata.managedFields, .kind)", "del(.kind) | .", ".items[0]", ".items[] | select(.type == \"Opaque\")", "[.items[]]"]));
    check(
        "-",
        jq(&[
            ".data | keys | join(\", \")",
            ".data | keys, length",
            "[.data | keys[]]",
            "(.data | keys)",
            ".items[] | .data | keys",
            ".data | has(\"password\")",
            ".data | to_entries | map(.key)",
            ".data | to_entries[].key, length",
            ".data | to_entries [] . key",
            ".data | to_entries[] | select(.value != \"\") | .key",
            "[.data | to_entries[] | .key]",
            ".metadata.name + \" \" + .type",
            "{name: .metadata.name, type}",
            "\"\\(.metadata.namespace)/\\(.metadata.name)\"",
            ".items | map(.metadata.name)",
            ".items | length",
            ".items[] | select(.metadata.name | startswith(\"db\")) | .metadata.name",
            ".metadata.labels[\"app.kubernetes.io/name\"]",
            ".metadata.name // .type",
        ]),
    );
    posix(
        "bare",
        &[
            "kubectl get secret db -o json | jq --tab -r .data.password",
            "kubectl get secret db -o json | jq --tab '.[]'",
            "kubectl get secret db -o jsonpath='{..password}'",
            "kubectl get secret db -o jsonpath='{.items[*].*}'",
            "kubectl get secret db -o jsonpath='{\"a\\\"b\"}{.data.password}{\"c\\\"d\"}'",
            "kubectl get secret db -o go-template='{{range $k, $v := .data}}{{$k}} {{.|base64decode}}{{end}}'",
            "kubectl get secret db -o go-template='{{range $k, $v := .data}}{{$k}}{{index $.data $k}}{{end}}'",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query \"Parameters[?Name=='pw']\" --output text",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query \"Parameters[?Name=='pw'] | [0]\" --output text",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query \"Parameters[?ends_with(Name, 'pw')]\" --output text",
            "aws ssm get-parameter --name x --with-decryption --query 'join(`,`, values(Parameter))' --output text",
            "aws secretsmanager get-secret-value --secret-id db --query 'merge(@, `{}`)' --output text",
            // Verbs that print the object, and an object that only a file names.
            "kubectl annotate secret db a=b -o jsonpath='{.data.password}'",
            "kubectl patch secret db -p '{}' -o jsonpath='{.data.password}'",
            "kubectl get -f secret.yaml -o jsonpath='{.data.password}'",
            "kubectl apply -f secret.yaml -o json | jq -r .data.password",
            "helm get manifest app | yq '.data.password'",
            "helm get manifest app | yq 'select(.kind == \"Secret\") | .data'",
            "helm get hooks app | yq '.stringData'",
            "helm get manifest app | awk '/password/ {print $2}'",
            // Other commands that answer with a credential.
            "aws cognito-idp describe-user-pool-client --user-pool-id p --client-id c --query UserPoolClient.ClientSecret --output text",
            "aws newservice get-thing --query Thing.MasterPassword --output text",
            "az containerapp secret show -n a -g g --secret-name s --query value -o tsv",
            "az newservice show --query properties.adminPassword -o tsv",
            "gcloud redis instances get-auth-string r --region x --format='value(authString)'",
        ],
    );
    posix(
        "fragment",
        &[
            "kubectl get secret db -o yaml | less",
            "kubectl get secret db -o yaml | more",
            "kubectl get secret db -o yaml | bat -l yaml",
            "kubectl get secret db -o yaml | yq 'del(.metadata.managedFields)'",
            "helm get manifest app | grep -A9 'kind: Secret'",
            "helm get manifest app | tail -20",
            "helm get manifest app | yq 'select(.kind == \"Deployment\") | .spec'",
        ],
    );
    posix(
        "-",
        &[
            "aws ssm get-parameters-by-path --path /db --with-decryption --query \"Parameters[?Type=='String'].Name\" --output text",
            "aws ssm get-parameters-by-path --path /db --with-decryption --query 'length(Parameters)' --output text",
            "kubectl get secret db -o go-template='{{range $name, $v := .data}}{{printf \"%s\\n\" $name}}{{end}}'",
            "kubectl get secret db -o go-template='{{- range $k, $v := .data -}}{{- $k -}}{{\" \"}}{{- end -}}'",
            "kubectl annotate secret db a=b",
            "kubectl annotate secret db a=b -o jsonpath='{.metadata.name}'",
            "kubectl get -f app.yaml -o jsonpath='{.status.phase}'",
            "kubectl apply -f app.yaml -o yaml",
            "kubectl patch deploy web -p '{}' -o jsonpath='{.spec.replicas}'",
            "helm get manifest app | yq '.metadata.name'",
            "helm get hooks app",
            "helm get notes app",
            "aws iam list-users --query 'Users[].UserName' --output text",
            "aws iam get-account-password-policy --query PasswordPolicy.MinimumPasswordLength --output text",
            "aws newservice get-thing --query Thing.MasterPassword",
            "az vm list --query '[].name' -o tsv",
            "gcloud projects list --format='value(projectId)'",
        ],
    );
}

/// Where a value goes that a program writes, and which programs print what they get.
#[test]
fn other_ways_to_the_output() {
    const GET: &str = "kubectl get secret db -o jsonpath={.data.p}";
    let check = |dialect, want: &str, templates: &[&str]| {
        let lines: Vec<String> = templates.iter().map(|t| t.replace("GET", GET)).collect();
        super::tests::check(dialect, want, &lines.iter().map(String::as_str).collect::<Vec<_>>());
    };
    check(
        Dialect::Posix,
        "bare",
        &[
            "GET | base64 -d | tee /dev/stderr | wc -c",
            "GET | tee /dev/tty | wc -c",
            "GET | tee /proc/self/fd/2 > /dev/null",
            "GET | tee >(base64 -d) | wc -c",
            "GET | dd of=/dev/stderr | wc -c",
            "GET | dd of=/dev/stdout",
            "GET | dd bs=1",
            "GET | dd of=/tmp/p; cat /tmp/p",
            "GET > /dev/stderr | wc -c",
            "P=$(GET | tee /dev/stderr)",
            "GET | base64 -d | openssl pkey -noout -text",
            "GET | base64 -d | openssl rsa -text -noout",
            "P=$(GET); jq -n --arg p \"$P\" '$p'",
            "P=$(GET); awk -v p=\"$P\" 'BEGIN {print p}'",
            "P=$(GET); python3 -c \"print('$P')\"",
            "GET | docker run -i --rm alpine base64 -d",
            "GET | podman run --rm --interactive alpine cat",
            "bash -xc 'P=$(GET); ./deploy'",
            "sh -x -c 'P=$(GET); ./deploy'",
            "bash -o xtrace -c 'P=$(GET); ./deploy'",
            "GET | grep -iesecret",
            "GET | grep -A1 -flist",
            "GET | rg -L password",
        ],
    );
    assert!(secret_output(&format!("{GET} | tee /dev/stderr | wc -c"), Dialect::Posix).unwrap().errors);
    check(
        Dialect::Posix,
        "-",
        &[
            "GET | tee /dev/null | wc -c",
            "GET | tee >(sha256sum) | wc -c",
            "GET | tee >(sha256sum) > /dev/null",
            "GET | dd of=/tmp/p",
            "GET | base64 -d | openssl pkey -noout",
            "GET | base64 -d | openssl x509 -noout -text",
            "P=$(GET); jq -n --arg p \"$P\" '{password: $p}' | kubectl apply -f -",
            "P=$(GET); python3 deploy.py --password \"$P\"",
            "GET | docker login -u u --password-stdin",
            "GET | docker secret create db -",
            "bash -c 'P=$(GET); ./deploy'",
            "bash -ec 'P=$(GET); ./deploy'",
            "GET | grep -qe secret",
            "GET | grep -c x",
            "GET | rg -l x",
        ],
    );
    check(
        Dialect::Windows,
        "bare",
        &[
            "GET > p.txt; Get-Content p.txt",
            "GET | Out-File p.txt; gc p.txt",
            "GET | Out-File -FilePath p.txt; type p.txt",
            "$p = GET; Set-Content p.txt $p; Get-Content p.txt",
        ],
    );
    check(Dialect::Windows, "-", &["GET > p.txt; Get-Content q.txt", "GET | Out-File p.txt", "GET | Set-Content p.txt; Remove-Item p.txt"]);
}

/// A program that edits a file in place prints nothing, so the rest of the line is not hidden. The file holds the value.
#[test]
fn edits_in_place() {
    let line = |edit: &str| format!("P=$(kubectl get secret db -o jsonpath={{.data.p}} | base64 -d); {edit}");
    let check = |want: &str, edits: &[&str]| {
        let lines: Vec<String> = edits.iter().map(|e| line(e)).collect();
        posix(want, &lines.iter().map(String::as_str).collect::<Vec<_>>());
    };
    check(
        "-",
        &[
            "sed -i \"s|__PW__|$P|\" app.conf && kubectl rollout status deploy/web",
            "sed -i.bak -e \"s|__PW__|$P|\" app.conf && ls",
            "sed -Ei \"s|__PW__|$P|\" app.conf",
            "sudo sed --in-place=.bak \"s|__PW__|$P|\" app.conf",
            "yq -i \".auth.password = \\\"$P\\\"\" values.yaml && helm lint .",
            "yq eval --inplace \".auth.password = \\\"$P\\\"\" values.yaml",
            "perl -pi -e \"s/__PW__/$P/\" app.conf",
            "perl -i.bak -pe \"s/__PW__/$P/\" app.conf",
            "gawk -i inplace -v p=\"$P\" '{sub(/__PW__/, p); print}' app.conf",
            "sed -i \"s|__PW__|$P|\" app.conf; cat other.conf",
        ],
    );
    check(
        "bare",
        &[
            "sed \"s|__PW__|$P|\" app.conf",
            "sed -e\"s|i|$P|\" app.conf",
            "sed -i \"s|__PW__|$P|w /dev/stdout\" app.conf",
            "sed -i \"s|__PW__|$P|\" app.conf; cat app.conf",
            "yq -i \".auth.password = \\\"$P\\\"\" values.yaml && cat values.yaml",
            "yq -oi \".auth.password = \\\"$P\\\"\" values.yaml",
            "perl -pe \"s/i/$P/\" app.conf",
            "perl -i -e \"print '$P'\"",
            "perl -pi -e \"print STDERR '$P'\" app.conf",
            "gawk -i inplace -v p=\"$P\" 'BEGIN {print p}' app.conf",
        ],
    );
}

/// What each client prints without the name of the value, and what is known to be none (job-z2lw).
#[test]
fn values_without_their_names() {
    posix(
        "bare",
        &[
            // An object as Go writes it, a variable of a loop, a filter without a field behind it.
            "kubectl get secret -o go-template='{{range .items}}{{.metadata.name}} {{.}}{{end}}'",
            "kubectl get secret -o go-template='{{range $i, $s := .items}}{{$s.metadata.name}} {{$s}}{{end}}'",
            "kubectl get secret db -o go-template='{{.}}'",
            "kubectl get secret db -o go-template='{{with .metadata}}{{.name}}{{end}}{{printf \"%v\" .}}'",
            "kubectl get secret -o jsonpath='{.items[?(@.metadata.name==\"db\")]}'",
            "kubectl get secret -o jsonpath='{range .items[*]}{.metadata.name}{@}{end}'",
            "kubectl get secret -o custom-columns=NAME:.metadata.name,ALL:.",
            // Text outside the braces hides no path.
            "kubectl get secret db -o jsonpath='\"{.data.password}\"'",
            "kubectl get secret db -o jsonpath='name: {.metadata.name} {.data.password}'",
            "kubectl get secret db -o jsonpath=\"{.metadata.name}/{['data']}\"",
            "kubectl get secret db -o jsonpath='{.metadata.name}/{@}'",
            "kubectl get secret db -o go-template='{{index .metadata.annotations \"kubectl.kubernetes.io/last-applied-configuration\"}}'",
            "kubectl get secret db -o go-template='{{index .metadata.annotations \"kubectl.kubernetes.io/l\\u0061st-applied-configuration\"}}'",
            "kubectl get secret db -o go-template='{{index .metadata \"annotations\"}} {{.metadata.annotations}}'",
            // The whole manifest in an annotation.
            "kubectl get secret db -o jsonpath='{.metadata.annotations}'",
            "kubectl get secret db -o jsonpath='{.metadata.annotations.kubectl\\.kubernetes\\.io/last-applied-configuration}'",
            "kubectl get secret db -o go-template='{{range $k, $v := .metadata.annotations}}{{$v}}{{end}}'",
            "kubectl get secret db -o json | jq -r '.metadata.annotations[\"kubectl.kubernetes.io/last-applied-configuration\"] | fromjson | .stringData.password'",
            "kubectl get secret db -o json | jq -r '.metadata | .annotations[\"x\"] | fromjson | .data'",
            // `jq`.
            "kubectl get secret db -o json | jq -r 'if .data | has(\"password\") | not then \"missing\" else .data.password end'",
            "kubectl get secret -o json | jq 'first(.items[].data)'",
            "kubectl get secret -o json | jq 'last(.items[] | .data)'",
            "kubectl get secret db -o json | jq '{(.data.password): .type}'",
            "aws secretsmanager get-secret-value --secret-id db | jq -r \"\\\"it's \\(.SecretString)\\\"\"",
            // The other clients.
            "helm get all app --template '{{.Release.Config.auth.password}}'",
            "helm get all app --template '{{.Release.Name}} {{.Release.Manifest}}'",
            "az functionapp keys list -g g -n app --query functionKeys.default -o tsv",
            "az functionapp keys list -g g -n app",
            "az batch account keys list -g g -n b --query primary -o tsv",
            "az batch account keys list -g g -n b --query '[primary, secondary]'",
            "az acr token credential generate -n t -r reg --query 'passwords[0].value' -o tsv",
            "az appconfig credential list -n a --query '[0].connectionString' -o tsv",
            "az communication list-key -g g -n c --query primaryKey -o tsv",
            "aws ssm get-parameter --name x --with-decrypt --query Parameter.Value --output text",
            "aws ssm get-parameter --name x --with-decryption --out text",
        ],
    );
    posix(
        "-",
        &[
            "kubectl get secret -o go-template='{{range .items}}{{.metadata.namespace}}/{{.metadata.name}}{{\"\\n\"}}{{end}}'",
            "kubectl get secret -o go-template='{{range $i, $s := .items}}{{$i}} {{$s.metadata.name}} {{$s.type}}{{end}}'",
            "kubectl get secret db -o go-template='{{with .metadata}}{{.name}} {{.namespace}}{{end}}'",
            "kubectl get secret db -o go-template='{{range $k, $v := .metadata.labels}}{{$k}}={{$v}}{{end}}'",
            "kubectl get secret db -o go-template='{{if .metadata.labels}}{{.metadata.name}}{{else}}none{{end}}'",
            "kubectl get secret -o go-template='{{len .items}}'",
            "kubectl get secret -o jsonpath='{.items[?(@.type==\"Opaque\")].metadata.name}'",
            "kubectl get secret -o jsonpath='{range .items[?(@.type==\"Opaque\")]}{.metadata.name}{\"\\n\"}{end}'",
            "kubectl get secret -o jsonpath='{.items[0].metadata.creationTimestamp}'",
            // Text between the fields.
            "kubectl get secret -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{\"\\n\"}{end}'",
            "kubectl get secret -A -o jsonpath='{range .items[*]}{.metadata.name}: {.type}{\"\\n\"}{end}'",
            "kubectl get secret -A -o jsonpath='{range .items[*]}{.metadata.namespace} - {.metadata.name}{\"\\n\"}{end}'",
            "kubectl get secret db -o jsonpath=\"{.metadata.namespace}{'/'}{.metadata.name}\"",
            "kubectl get secret db -o go-template='{{index .metadata.annotations \"cert-manager.io/issuer-name\"}}'",
            "kubectl get secret -o go-template='{{range .items}}{{.metadata.name}} {{index .metadata.annotations \"cert-manager.io/issuer-name\"}}{{\"\\n\"}}{{end}}'",
            "kubectl get secret -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,AGE:.metadata.creationTimestamp'",
            "kubectl get secret -o json | jq -r 'first(.items[].metadata.name)'",
            "kubectl get secret db -o json | jq '{(.metadata.name): .type}'",
            "kubectl get secret db -o json | jq '.metadata.annotations | keys'",
            "kubectl get secret db -o json | jq -r '.metadata.annotations[\"meta.helm.sh/release-name\"]'",
            "helm get all app --template '{{.Release.Name}} {{.Release.Info.Status}}'",
            "az storage account keys list -n st --query '[].permissions' -o tsv",
            "az functionapp list --query '[].name' -o tsv",
        ],
    );
}

/// Where a value goes within the line (job-z2lw): the input of a loop, `+=`, files, the environment, functions, error output.
#[test]
fn values_on_their_way() {
    const S: &str = "kubectl get secret db -o jsonpath={.data.p}";
    let with = |lines: &[&str]| lines.iter().map(|l| l.replace("SECRET", S)).collect::<Vec<_>>();
    let bare = with(&[
        "while read -r l; do echo \"$l\"; done < <(SECRET)",
        "while read -r l; do echo \"$l\"; done <<< \"$(SECRET)\"",
        "{ cat; } < <(SECRET)",
        "for k in a b; do OUT+=\"$(SECRET) \"; done; echo \"$OUT\"",
        "A[0]=$(SECRET); echo \"${A[0]}\"",
        ": \"${P:=$(SECRET)}\"; echo \"$P\"",
        "set -- $(SECRET); echo \"$1\"",
        "set -- $(SECRET); echo \"$@\"",
        "show() { echo \"$1\"; }; show \"$(SECRET)\"",
        "SECRET > p; cat ./p",
        "SECRET > ./p; cat p",
        "SECRET > p; cat *",
        "SECRET > p.txt; cat p*",
        "SECRET > p; cp p q; cat q",
        "SECRET > p; mv p /tmp/q; cat /tmp/q",
        "SECRET > p; cp p /dev/stdout",
        "SECRET | sponge p; cat p",
        "export P=$(SECRET); python3 -c 'import os; print(os.environ[\"P\"])'",
        "export P=$(SECRET); node -e 'console.log(process.env.P)'",
        "export P=$(SECRET); jq -n '$ENV.P'",
        "export P=$(SECRET); envsubst < app.tmpl",
        "P=$(SECRET); declare -p P",
        "export P=$(SECRET); export -p",
        "SECRET >&1",
        "{ SECRET >&3; } 3>&1",
        "SECRET | tee /dev/fd/3",
        "$(SECRET | base64 -d)",
        "P=$(SECRET); $P",
        "bash -euo pipefail -xc 'P=$(SECRET); ./deploy'",
        "SECRET | docker compose run --rm -T app base64 -d",
        "SECRET | docker run --interactive=true alpine base64 -d",
        "P=$(SECRET); curl -v -H \"X-Custom: $P\" https://api.example.com",
        "P=$(SECRET); curl -sSv -H \"X-Custom: $P\" https://api.example.com",
    ]);
    posix("bare", &bare.iter().map(String::as_str).collect::<Vec<_>>());
    let deep = format!("{S} | wc -c; {}{S}; {}", "{ ".repeat(14), "}; ".repeat(14));
    posix("bare", &[deep.as_str()]);
    let nothing = with(&[
        "while read -r l; do echo \"$l\"; done < names; SECRET | wc -c",
        "while read -r l; do kubectl apply -f \"$l\"; done < <(SECRET)",
        "SECRET > p; cat other",
        "SECRET > p; cp a b; cat b",
        "SECRET > p; kubectl apply -f p",
        "P=$(SECRET); python3 -c 'print(1 + 1)'",
        "P=$(SECRET); curl -s -H \"X-Custom: $P\" https://api.example.com",
        "P=$(SECRET); curl -so /dev/null -w '%{http_code}' -H \"X-Custom: $P\" https://api.example.com",
        "P=$(SECRET); export PATH=/opt/bin:$PATH; ./deploy",
        "show() { echo \"$1\"; }; P=$(SECRET); show ready",
        "SECRET >/dev/null 2>&1",
        "bash -euo pipefail -c 'P=$(SECRET); ./deploy'",
    ]);
    posix("-", &nothing.iter().map(String::as_str).collect::<Vec<_>>());
    for line in ["$p = SECRET; Write-Error $p", "$p = SECRET; Write-Warning \"p: $p\"", "$env:P = SECRET; gci env:"] {
        let line = line.replace("SECRET", S);
        assert!(secret_output(&line, Dialect::Windows).is_some_and(|o| o.form == OutputForm::Bare), "{line}");
    }
    // Standard error holds it too.
    for line in ["$(SECRET)", "P=$(SECRET); curl -v -H \"X-Custom: $P\" https://api.example.com"] {
        assert!(secret_output(&line.replace("SECRET", S), Dialect::Posix).is_some_and(|o| o.errors), "{line}");
    }
}

/// The work grows with the length of the line.
#[test]
fn long_lines_take_bounded_work() {
    const S: &str = "kubectl get secret db -o jsonpath={.data.p}";
    let started = std::time::Instant::now();
    for line in [
        format!("{}{S}; {}", "{ ".repeat(8_000), "}; ".repeat(8_000)),
        format!("{S} > p; {}", "cat p*; ".repeat(4_000)),
        format!("P=$({S}); {}", "echo $P$P; ".repeat(4_000)),
        "while read l; do echo $l; done < f; ".repeat(2_000),
        "{ x; } <<< a ".repeat(3_000),
        format!("A[0]={}", "$(x) ".repeat(6_000)),
    ] {
        let _ = secret_output(&line, Dialect::Posix);
    }
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// What an expression prints is a fact only when that is certain: variables, strings and brackets are read as the client reads them.
#[test]
fn expressions_that_print_more_than_they_seem_to() {
    posix(
        "bare",
        &[
            // The element of a list, and the object under another name.
            "kubectl get secret -o go-template='{{range $i := .items}}{{$i}}{{end}}'",
            "kubectl get secret db -o go-template='{{$a := $}}{{$a}}'",
            "kubectl get secret db -o go-template='{{$a:=.}}{{$a}}'",
            "kubectl get secret db -o go-template='{{$a := .kind}}{{$a = $}}{{$a}}'",
            "kubectl get secret -o go-template='{{$x := .kind}}{{range $i, $x := .items}}{{$x}}{{end}}'",
            "kubectl get secret -o go-template='{{range $x, $i := .items}}{{$i}}{{end}}'",
            "kubectl get secret db -o go-template='{{$a := $b}}{{$a}}'",
            // The end of an action in a string, and strings of the other kinds.
            "kubectl get secret db -o go-template='{{printf \"}}%v\" .}}'",
            "kubectl get secret db -o go-template='{{printf `}}%v` .}}'",
            "kubectl get secret db -o go-template='{{print `\"` . `\"`}}'",
            "kubectl get secret db -o go-template='{{.kind}}{{printf \"%v .}}'",
            "kubectl get secret db -o go-template='{{range $k, $v := .data}}{{printf \"}}%v\" $v}}{{end}}'",
            "helm get all app --template '{{printf \"}}%v\" .Release.Config}}'",
            // The names of the keys, with the object before them.
            "kubectl get secret db -o go-template='{{.}}{{range $k, $v := .data}}{{$k}}{{end}}'",
            // Brackets in strings, and a quote in the name of a field.
            "kubectl get secret -o jsonpath=\"{range .items[?(@.type!='[')]}{@}{end}\"",
            "kubectl get secret -o jsonpath='{range .items[?(@.type!=\"[\")]}{@}{end}'",
            "kubectl get secret -o jsonpath='{range .items[?(@.type==\"a\"}{@}{end}'",
            "kubectl get secret db -o jsonpath=\"{.metadata.labels.x'}{.data.password}\"",
            "kubectl get secret db -o jsonpath='{.metadata.labels.x\"}{.data.password}'",
            "kubectl get secret db -o jsonpath=\"{.metadata.name}{'}{.data.password}\"",
        ],
    );
    posix(
        "-",
        &[
            "kubectl get secret -o go-template='{{range $i, $s := .items}}{{$i}} {{$s.metadata.name}}{{end}}'",
            "kubectl get secret -o go-template='{{range $n, $s := .items}}{{$n}} {{$s.type}}{{end}}'",
            "kubectl get secret db -o go-template='{{$n := .metadata.name}}{{$n}}'",
            "kubectl get secret -o go-template='{{range .items}}{{.metadata.name}}: {{range $k, $v := .data}}{{$k}} {{end}}{{end}}'",
            "kubectl get secret db -o go-template='{{printf \"{{%s}}\" .metadata.name}}'",
            "kubectl get secret db -o go-template='{{printf `%s` .metadata.name}}{{/* names only }} */}}'",
            "kubectl get secret -o jsonpath=\"{range .items[?(@.type!='[')]}{.metadata.name}{'\\n'}{end}\"",
            "kubectl get secret -o jsonpath=\"{.items[?(@.metadata.labels['a/b']=='x')].metadata.name}\"",
            "kubectl get secret db -o jsonpath='{.metadata.name}{\"\\t\"}{.type}{\"\\n\"}'",
            "helm get all app --template '{{printf \"%s}}\" .Release.Name}}'",
        ],
    );
    // An option of `aws` in a short spelling that is complete elsewhere.
    posix("bare", &["aws apigateway get-api-key --api-key x --include --query value --output text"]);
    posix("-", &["aws s3 cp s3://b/x . --recursive --exclude '*' --include '*.txt'"]);
}

/// A value stays known where a line names it again, writes another file, or asks for something beside it.
#[test]
fn values_that_stay_known() {
    const S: &str = "kubectl get secret db -o jsonpath={.data.p}";
    let lines = |templates: &[&str]| templates.iter().map(|t| t.replace("GET", S)).collect::<Vec<_>>();
    let bare = lines(&[
        "GET > a/v; kubectl get secret db -o yaml > b/v; cat a/v",
        "P=\"[$(GET)]=ok\"; echo \"$P\"",
        "A[0]=\"$(GET)\"; echo \"${A[0]}\"",
        "set -x -- $(GET); ./deploy \"$1\"",
        "set -o xtrace -- $(GET); ./deploy \"$1\"",
        "set -- $(GET); echo \"$1\"",
        "export -p P=$(GET); echo \"$P\"",
        "P=$(GET); export -p",
        "P=$(GET); sed -i \"s/ENV_TOKEN/$P/\" app.conf >/dev/null; cat app.conf",
        "export P=$(GET); perl -i -pe 's/x/$ENV{P}/' app.conf; cat app.conf",
        "export P=$(GET); envsubst < app.tpl",
        "export P=$(GET); python3 -c 'import os; print(os.environ[\"P\"])'",
    ]);
    posix("bare", &bare.iter().map(String::as_str).collect::<Vec<_>>());
    let none = lines(&[
        "set -- $(GET); ./deploy \"$1\"",
        "P=$(GET); export -p Q=1 >/dev/null",
        "P=$(GET); sed -i \"s/TOKEN/$P/\" app.conf",
        "GET > a/v; kubectl get ns > b/w; cat b/w",
    ]);
    posix("-", &none.iter().map(String::as_str).collect::<Vec<_>>());
}
