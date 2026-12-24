//! Values that only the command tells (`src/output.rs`): the command line and its output as an agent gets them, in both
//! directions. Every value here is made up and says so.

use partnerit_classify::{secret_output, Dialect};
use partnerit_secrets::{RedactionContext, Rule};

const VALUE: &str = "Fake9Pass-not-real";
/// base64 of [`VALUE`].
const VALUE_64: &str = "RmFrZTlQYXNzLW5vdC1yZWFs";

/// The output as it is returned, and the rules of the hits.
fn run(command: &str, output: &str) -> (String, Vec<&'static str>) {
    let mut c = RedactionContext::with_key([9; 32]);
    let r = match secret_output(command, Dialect::Posix) {
        Some(of) => c.redact_output(output, &of),
        None => c.redact(output),
    };
    (r.text, r.hits.iter().map(|h| h.rule.id()).collect())
}

#[track_caller]
fn becomes(command: &str, output: &str, want: &str) {
    let (text, _) = run(command, output);
    assert_eq!(text, want, "{command}");
}

#[track_caller]
fn stays(command: &str, output: &str) {
    becomes(command, output, output);
}

const JSONPATH: &str = "kubectl get secret db -o jsonpath={.data.p}";
const GET_VALUE: &str = "aws secretsmanager get-secret-value --secret-id db";

#[test]
fn bare_values_are_hidden() {
    let k = "[REDACTED:kubernetes-secret:1]";
    becomes(JSONPATH, VALUE_64, k);
    becomes(&format!("{JSONPATH} | base64 -d; echo"), &format!("{VALUE}\n"), &format!("{k}\n"));
    // One that every rule takes for a placeholder or a word.
    for v in ["admin", "(a*b", "$abc", "[x", "true", "12345", "password", "<x", "ABCD="] {
        becomes(JSONPATH, v, k);
    }
    becomes(JSONPATH, "two words and more\n", &format!("{k}\n"));
    // A rule that knows the value by its name names the hit.
    becomes("kubectl get secret db -o jsonpath='{.data}'", "{\"password\":\"Zm9v\",\"user\":\"YmFy\"}", "{\"password\":\"[REDACTED:password:1]\",\"user\":\"[REDACTED:kubernetes-secret:2]\"}");
    becomes(
        "kubectl get secret db -o go-template='{{range $k,$v := .data}}{{$k}}: {{$v|base64decode}}{{\"\\n\"}}{{end}}'",
        "user: shop\npassword: x=y z\n",
        "user: [REDACTED:kubernetes-secret:1]\npassword: [REDACTED:kubernetes-secret:2]\n",
    );
    becomes(
        "kubectl get secret -o custom-columns=NAME:.metadata.name,PASS:.data.password",
        "NAME   PASS\ndb     Zm9vYmFy\napi    <none>\n",
        "NAME   PASS\n[REDACTED:kubernetes-secret:1]\n[REDACTED:kubernetes-secret:2]\n",
    );
    becomes(&format!("echo '== db'; {JSONPATH}"), "== db\nZm9v\n", &format!("== db\n{k}\n"));
    becomes("aws ecr get-login-password", "ZmFrZS1ub3QtcmVhbC10b2tlbg==\n", "[REDACTED:token:1]\n");
    becomes(&format!("{GET_VALUE} --query SecretString"), "\"fake value\"\n", "\"[REDACTED:secret:1]\"\n");
    becomes("aws configure get aws_secret_access_key", "fakefakefake\n", "[REDACTED:credential:1]\n");
    becomes(&format!("{GET_VALUE} --output text"), "arn:aws:x\t1.7\tdb\tfake value\tv1\nVERSIONSTAGES\tAWSCURRENT\n", "[REDACTED:secret:1]\n[REDACTED:secret:2]\n");
    // Many lines are one value.
    let many: String = (0..40).map(|i| format!("fake line {i}\n")).collect();
    becomes("gcloud secrets versions access latest --secret app-config", &many, "[REDACTED:secret:1]\n");
}

#[test]
fn answers_keep_their_names() {
    becomes(
        GET_VALUE,
        "{\n    \"ARN\": \"arn:aws:secretsmanager:eu-west-1:000000000000:secret:db-AbCdEf\",\n    \"Name\": \"db\",\n    \"VersionId\": \"11111111-2222\",\n    \"SecretString\": \"{\\\"username\\\":\\\"shop\\\",\\\"pin\\\":\\\"fake\\\"}\",\n    \"VersionStages\": [\n        \"AWSCURRENT\"\n    ],\n    \"CreatedDate\": \"2026-12-16T10:00:00+01:00\"\n}\n",
        "{\n    \"ARN\": \"arn:aws:secretsmanager:eu-west-1:000000000000:secret:db-AbCdEf\",\n    \"Name\": \"db\",\n    \"VersionId\": \"11111111-2222\",\n    \"SecretString\": \"[REDACTED:secret:1]\",\n    \"VersionStages\": [\n        \"AWSCURRENT\"\n    ],\n    \"CreatedDate\": \"2026-12-16T10:00:00+01:00\"\n}\n",
    );
    // YAML, also with the value on the lines below; a part of the JSON.
    becomes(GET_VALUE, "ARN: arn:aws:x\nName: db\nSecretString: fake one\nVersionId: v1\n", "ARN: arn:aws:x\nName: db\nSecretString: [REDACTED:secret:1]\nVersionId: v1\n");
    becomes(GET_VALUE, "Name: db\nSecretString: |\n  fake one\n  fake two\nVersionId: v1\n", "Name: db\nSecretString: |\n  [REDACTED:secret:1]\n  [REDACTED:secret:2]\nVersionId: v1\n");
    becomes(&format!("{GET_VALUE} | grep SecretString"), "    \"SecretString\": \"fake one\",\n", "    \"SecretString\": \"[REDACTED:secret:1]\",\n");
    becomes(&format!("{GET_VALUE} | head -4"), "{\n    \"Name\": \"db\",\n    \"SecretString\": \"fake one\",\n    \"VersionStages\": [\n", "{\n    \"Name\": \"db\",\n    \"SecretString\": \"[REDACTED:secret:1]\",\n    \"VersionStages\": [\n");
    // The CLI's own setting may ask for text without names.
    becomes(GET_VALUE, "arn:aws:x\tdb\tfake one\n", "[REDACTED:secret:1]\n");
    // Parameter Store: a plain parameter is configuration.
    becomes(
        "aws ssm get-parameters --names a b --with-decryption",
        "{\"Parameters\":[{\"Name\":\"/a\",\"Type\":\"SecureString\",\"Value\":\"fake one\",\"Version\":3},{\"Name\":\"/b\",\"Type\":\"String\",\"Value\":\"https://app.example.test\"}]}",
        "{\"Parameters\":[{\"Name\":\"/a\",\"Type\":\"SecureString\",\"Value\":\"[REDACTED:secret:1]\",\"Version\":3},{\"Name\":\"/b\",\"Type\":\"String\",\"Value\":\"https://app.example.test\"}]}",
    );
    becomes(
        "aws sts assume-role --role-arn a --role-session-name b",
        "{\"Credentials\":{\"AccessKeyId\":\"ASIAFAKE\",\"SecretAccessKey\":\"fake one\",\"SessionToken\":\"fake two\",\"Expiration\":\"2026-12-16\"}}",
        "{\"Credentials\":{\"AccessKeyId\":\"ASIAFAKE\",\"SecretAccessKey\":\"[REDACTED:token:1]\",\"SessionToken\":\"[REDACTED:token:2]\",\"Expiration\":\"2026-12-16\"}}",
    );
    becomes(
        "aws configure export-credentials --format env-no-export",
        "AWS_ACCESS_KEY_ID=ASIAFAKE\nAWS_SECRET_ACCESS_KEY=(fake\nAWS_CREDENTIAL_EXPIRATION=2026-12-16\n",
        "AWS_ACCESS_KEY_ID=ASIAFAKE\nAWS_SECRET_ACCESS_KEY=[REDACTED:credential:1]\nAWS_CREDENTIAL_EXPIRATION=2026-12-16\n",
    );
    becomes(
        "kubectl config view --raw",
        "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k.example.test\n  name: prod\nusers:\n- name: admin\n  user:\n    client-certificate-data: ZmFrZQ==\n    client-key-data: ZmFrZQ==\n    token: (fake\n",
        "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k.example.test\n  name: prod\nusers:\n- name: admin\n  user:\n    client-certificate-data: ZmFrZQ==\n    client-key-data: [REDACTED:secret:1]\n    token: [REDACTED:credential:2]\n",
    );
    becomes(
        "az storage account keys list -n a",
        "[\n  {\n    \"creationTime\": \"2026-01-01\",\n    \"keyName\": \"key1\",\n    \"permissions\": \"FULL\",\n    \"value\": \"fake one\"\n  }\n]\n",
        "[\n  {\n    \"creationTime\": \"2026-01-01\",\n    \"keyName\": \"key1\",\n    \"permissions\": \"FULL\",\n    \"value\": \"[REDACTED:credential:1]\"\n  }\n]\n",
    );
}

#[test]
fn parts_of_a_kubernetes_secret() {
    let yaml = "kubectl get secret db -o yaml";
    becomes(&format!("{yaml} | head -5"), "apiVersion: v1\ndata:\n  colour: Zm9vYmFy\n  size: YmFy\n", "apiVersion: v1\ndata:\n  colour: [REDACTED:kubernetes-secret:1]\n  size: [REDACTED:kubernetes-secret:2]\n");
    becomes(&format!("{yaml} | grep -A1 colour"), "  colour: Zm9vYmFy\n  size: YmFy\n", "  colour: [REDACTED:kubernetes-secret:1]\n  size: [REDACTED:kubernetes-secret:2]\n");
    becomes(&format!("{yaml} | tail -8"), "  size: YmFy\nkind: Secret\nmetadata:\n  labels:\n    app.kubernetes.io/name: db\n  name: db\ntype: Opaque\n", "  size: [REDACTED:kubernetes-secret:1]\nkind: Secret\nmetadata:\n  labels:\n    app.kubernetes.io/name: db\n  name: db\ntype: Opaque\n");
    becomes(&format!("{yaml} | grep -oP 'colour: \\K.*'"), "Zm9vYmFy\n", "[REDACTED:kubernetes-secret:1]\n");
    becomes("kubectl get --raw /api/v1/secrets", "{\"kind\":\"SecretList\",\"items\":[{\"metadata\":{\"name\":\"db\"},\"data\":{\"colour\":\"Zm9v\"}}]}\n", "{\"kind\":\"SecretList\",\"items\":[{\"metadata\":{\"name\":\"db\"},\"data\":{\"colour\":\"[REDACTED:kubernetes-secret:1]\"}}]}\n");
}

#[test]
fn messages_and_public_values_stay_readable() {
    stays(JSONPATH, "Error from server (NotFound): secrets \"db\" not found\n");
    stays(JSONPATH, "Error from server (Forbidden): secrets \"db\" is forbidden: User \"dev\" cannot get resource \"secrets\" in API group \"\" in the namespace \"shop\"\nExit code 1\n");
    stays(JSONPATH, "E1216 10:00:00.000000    1234 memcache.go:265] couldn't get current server API group list\nThe connection to the server localhost:8080 was refused - did you specify the right host or port?\n");
    stays(GET_VALUE, "\nAn error occurred (AccessDeniedException) when calling the GetSecretValue operation: User: arn:aws:iam::000000000000:user/dev is not authorized\n");
    stays("aws ecr get-login-password", "Unable to locate credentials. You can configure credentials by running \"aws configure\".\n");
    stays("aws ecr get-login-password", "bash: aws: command not found\n<exited with exit code 127>");
    stays(JSONPATH, "");
    stays("kubectl get secret -o jsonpath={.items[*].data.x}", "<none>\n");
    stays(&format!("{GET_VALUE} --query SecretBinary --output text"), "None\n");
    let pem = "-----BEGIN CERTIFICATE-----\nRmFrZQ==\n-----END CERTIFICATE-----\n";
    stays("kubectl get secret tls -o jsonpath='{.data.tls\\.crt}' | base64 -d", pem);
    stays("kubectl get secret tls -o jsonpath='{.data.tls\\.crt}'", "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tClJtRnJaUT09Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K");
    becomes("kubectl get secret tls -o go-template='{{.data}}'", &format!("{pem}fake one\n"), &format!("{pem}[REDACTED:kubernetes-secret:1]\n"));
    // A failed template quotes the whole object; the message itself stays.
    let quoted = "error: error executing jsonpath \"{.data.p[0]}\": Error executing template: not array or slice. Printing more information for debugging the template:\n\ttemplate was:\n\t\t{.data.p[0]}\n\tobject given to jsonpath engine was:\n\t\tmap[string]interface {}{\"apiVersion\":\"v1\", \"data\":map[string]interface {}{\"p\":\"Zm9v\"}, \"kind\":\"Secret\"}\n";
    let (text, _) = run("kubectl get secret db -o jsonpath='{.data.p[0]}'", quoted);
    assert!(!text.contains("Zm9v") && text.contains("not array or slice") && text.contains("template was:\n\t\t{.data.p[0]}\n"), "{text}");
    let of = secret_output(JSONPATH, Dialect::Posix).unwrap();
    let r = RedactionContext::new().redact_error_output(quoted, &of);
    assert!(!r.text.contains("Zm9v") && r.hits.len() == 1, "{}", r.text);
    let w = "Flag --x has been deprecated\n";
    assert_eq!(RedactionContext::new().redact_error_output(w, &of).text, w, "the error output is no value");
    // `jq` quotes the value it could not read.
    let (text, _) = run(&format!("{GET_VALUE} | jq -r '.SecretString|tonumber'"), "jq: error (at <stdin>:1): string (\"fake one\") cannot be parsed as a number\n");
    assert!(!text.contains("fake one"), "{text}");
}

/// What is in the secret does not decide what is hidden: names, comments, armour and labels in it are part of the value.
#[test]
fn the_content_of_a_value_does_not_end_it() {
    // The text format: the fields of the answer are not named, the lines of the secret may be.
    let (text, _) = run(GET_VALUE, "arn:aws:x\t1.7\tdb\tDB_HOST=db1\nfake one\nName: x\n{\nfake two\nVERSIONSTAGES\tAWSCURRENT\n");
    assert!(!text.contains("fake") && !text.contains("db1"), "{text}");
    let (text, _) = run(GET_VALUE, "APP_MODE=fast\nfake one\n{\"colour\":\"fake two\"}\n");
    assert!(!text.contains("fake") && !text.contains("fast"), "{text}");
    // A quoted text of YAML over several lines, and a plain one.
    becomes(
        GET_VALUE,
        "ARN: arn:aws:x\nSecretString: 'DB_HOST=x\n\n  fake one\n\n  fake two'\nVersionId: v1\n",
        "ARN: arn:aws:x\nSecretString: [REDACTED:secret:1]\n\n  [REDACTED:secret:2]\n\n  [REDACTED:secret:3]\nVersionId: v1\n",
    );
    // A label is no message.
    let k = "[REDACTED:kubernetes-secret:1]";
    for label in ["base64", "error", "sh", "warning"] {
        becomes(JSONPATH, &format!("{label}: Fake9Pass-not-real\n"), &format!("{label}: {k}\n"));
    }
    becomes(JSONPATH, "error: use Fake9Pass77 when the server is not there\n", &format!("error: {k}\n"));
    for message in [
        "error: You must be logged in to the server (Unauthorized)", "error: unknown flag: --jsonpath", "error: template format specified but no template given", "sh: 1: kubectl: not found",
        "base64: invalid input", "warning: ignored null byte in input", "bash: line 1: kubectl: command not found", "Warning: v1 Endpoints is deprecated in v1.33+",
    ] {
        stays(JSONPATH, &format!("{message}\n"));
    }
    // Only certificates are public, not what stands in or behind their armour.
    let (begin, end) = (format!("{0}BEGIN CERTIFICATE{0}", "-".repeat(5)), format!("{0}END CERTIFICATE{0}", "-".repeat(5)));
    let tls = "kubectl get secret tls -o go-template='{{.data}}'";
    becomes(tls, &format!("{begin}\nRmFrZQ==\n{end}fake one\n"), &format!("{begin}\nRmFrZQ==\n{end}{k}\n"));
    for text in [
        format!("{begin}\nRmFrZQ==\nfake one!\n{begin}\nRmFrZQ==\n{end}\n"),
        format!("{begin}\nRmFrZQ==\n"),
        format!("{{\"a\":\"{begin}\\nRmFrZQ==\\n{end}\\nfake one\"}}\n"),
    ] {
        let (shown, hits) = run(tls, &text);
        assert!(!shown.contains("fake one") && !hits.is_empty(), "{shown}");
    }
    stays(tls, &format!("{{\"a\":\"{begin}\\nRmFrZQ==\\n{end}\\n\"}}\n"));
    // A prompt that a comment looks like.
    let r = RedactionContext::with_key([9; 32]).redact_screen(&format!("# {JSONPATH} | base64 -d\nfake one\n# for the shop\nfake two\n"), &|_| None, None);
    assert!(!r.text.contains("fake") && !r.text.contains("shop"), "{}", r.text);
}

#[test]
fn metadata_commands_stay_untouched() {
    stays("kubectl get secret", "NAME   TYPE     DATA   AGE\ndb     Opaque   2      3d\n");
    stays("kubectl get secret db -o name", "secret/db\n");
    stays("kubectl describe secret db", "Name:         db\nType:  Opaque\n\nData\n====\npassword:  8 bytes\nusername:  4 bytes\n");
    stays("kubectl get secret db -o jsonpath='{.metadata.name}'", "db");
    stays("kubectl get secret db -o json | jq '.data | keys'", "[\n  \"password\",\n  \"username\"\n]\n");
    stays("aws secretsmanager describe-secret --secret-id db", "{\n    \"ARN\": \"arn:aws:x\",\n    \"Name\": \"db\",\n    \"RotationEnabled\": false\n}\n");
    stays("aws ssm get-parameter --name /app/url", "{\"Parameter\":{\"Name\":\"/app/url\",\"Type\":\"String\",\"Value\":\"https://app.example.test\"}}");
    stays(&format!("{JSONPATH} | wc -c"), "12\n");
    stays("aws ecr get-login-password | docker login --username AWS --password-stdin r.example.test", "Login Succeeded\n");
    stays(&format!("{GET_VALUE} --query ARN"), "\"arn:aws:secretsmanager:eu-west-1:000000000000:secret:db-AbCdEf\"\n");
}

#[test]
fn a_value_seen_again_keeps_its_number() {
    let mut c = RedactionContext::with_key([9; 32]);
    let of = |l: &str| secret_output(l, Dialect::Posix).unwrap();
    let other = "Other8Fake-not-real";
    assert_eq!(c.redact_output(other, &of("gcloud auth print-access-token")).hits[0].number, 1);
    let first = c.redact_output(VALUE_64, &of(JSONPATH));
    assert_eq!(first.text, "[REDACTED:kubernetes-secret:2]");
    assert_eq!(first.hits[0].rule.id(), "text.secret.output.kubernetes");
    // In an ordinary output, encoded or not, alone or behind a name.
    for (text, want) in [
        (format!("seen {VALUE} here"), "seen [REDACTED:kubernetes-secret:2] here"),
        (format!("x={VALUE_64}"), "x=[REDACTED:kubernetes-secret:2]"),
        (format!("[\"{VALUE}\", 1]"), "[\"[REDACTED:kubernetes-secret:2]\", 1]"),
        (format!("level=info dsn:{VALUE}\n"), "level=info dsn:[REDACTED:kubernetes-secret:2]\n"),
    ] {
        let r = c.redact(&text);
        assert_eq!((r.text.as_str(), r.hits.len(), r.hits[0].number), (want, 1, 2), "{text}");
    }
    assert_eq!(c.redact(&format!("{VALUE}x")).hits.len(), 0, "another word");
    assert_eq!(RedactionContext::with_key([9; 32]).redact(VALUE).hits.len(), 0, "another context");
    // Values that mean other things too are hidden where the command tells, and only there.
    for word in ["admin", "postgres", "db01.example.test", "12345678", "Opaque"] {
        assert_eq!(c.redact_output(word, &of(JSONPATH)).hits.len(), 1, "{word}");
        assert_eq!(c.redact(word).hits.len(), 0, "{word}");
    }
    // What is hidden once stays as it is.
    let again = c.redact_output("[REDACTED:kubernetes-secret:2]", &of(JSONPATH));
    assert_eq!((again.text.as_str(), again.hits.len()), ("[REDACTED:kubernetes-secret:2]", 0));
}

#[test]
fn a_screen_is_read_by_its_commands() {
    let mut c = RedactionContext::with_key([9; 32]);
    let none = |_: &str| None;
    let k = "[REDACTED:kubernetes-secret:1]";
    // Typed by a person or as raw input.
    let r = c.redact_screen(&format!("dev@web:~$ ls\na.txt\ndev@web:~$ {JSONPATH} | base64 -d\nfake one\ndev@web:/srv$ ls\nb.txt\n"), &none, None);
    assert_eq!(r.text, format!("dev@web:~$ ls\na.txt\ndev@web:~$ {JSONPATH} | base64 -d\n{k}\ndev@web:/srv$ ls\nb.txt\n"));
    // As the terminal protocol types it, finished and still running.
    let typed = |end: &str| {
        format!(
            "bash-5.3$ printf '\\n%s\\n' '__AIB_1a__'; __ai_tmux_cmd() {{ [ -n \"${{ZSH_VERSION-}}\" ] && emulate -L sh; \\\n> {JSONPATH}\n> }} ; __ai_tmux_cmd ; printf '\\n%s %s %s %s\\n' '__AIE_1a__' $? \"$(id -u 2>/dev/null)\"\n\n__AIB_1a__\n{end}"
        )
    };
    let r = c.redact_screen(&typed("fake one\n__AIE_1a__ 0 1000:u@h bash\nbash-5.3$ date\nWed\nbash-5.3$ "), &none, None);
    assert_eq!(r.text, typed(&format!("{k}\n__AIE_1a__ 0 1000:u@h bash\nbash-5.3$ date\nWed\nbash-5.3$ ")));
    let r = c.redact_screen(&typed("fake one"), &none, None);
    assert_eq!(r.text, typed(k));
    // The first line has left the window.
    let r = c.redact_screen(&format!("> {JSONPATH}\n> }} ; x\n\n__AIB_1a__\nfake one\n"), &none, None);
    assert!(r.text.ends_with(&format!("__AIB_1a__\n{k}\n")), "{}", r.text);
    // What the text of the command does not tell.
    let known = |l: &str| l.contains("j1.log").then(|| secret_output(JSONPATH, Dialect::Posix).unwrap());
    let r = c.redact_screen("$ tail /x/j1.log\nfake one\n$ date\nWed\n", &known, None);
    assert_eq!(r.text, format!("$ tail /x/j1.log\n{k}\n$ date\nWed\n"));
    // A full-screen program: its page is the output of a command that is not on the screen; the history above it is not.
    let history = "$ ls\na.txt\n";
    let of = secret_output(JSONPATH, Dialect::Posix).unwrap();
    let r = c.redact_screen(&format!("{history}fake one\n"), &none, Some((history.len(), &of)));
    assert_eq!((r.text, r.hits.len()), (format!("{history}{k}\n"), 1));
    // Stopped with Ctrl-C.
    let r = c.redact_screen(&format!("$ {JSONPATH}\nfake one\n^C\n$ "), &none, None);
    assert_eq!(r.text, format!("$ {JSONPATH}\n{k}\n^C\n$ "));
    let plain = "# price: $ 5\n$ kubectl get pods\nNAME READY\nweb 1/1\n$ cat notes > out\n";
    assert_eq!(c.redact_screen(plain, &none, None).text, plain);
}

#[test]
fn the_rules_have_names_and_no_input_panics() {
    for r in Rule::output() {
        assert_eq!(Rule::by_id(r.id()), Some(r));
        assert!(r.id().starts_with("text.secret.output.") && !r.description().is_empty());
        assert!(r.kind().chars().all(|c| c.is_ascii_lowercase() || c == '-'));
    }
    assert_eq!(run(JSONPATH, "fake").1, ["text.secret.output.kubernetes"]);
    let commands = [JSONPATH, GET_VALUE, "kubectl get secret db -o yaml | head", "kubectl config view --raw"];
    for text in ["żółć \"", "\"", "{\"a\": \"\\", "{", "[[[[", "ż: ", "data:", "\"data\":\n ż", "{\"a\":1}{", "|", ",", "\r\n\r", "SecretString", "SecretString:", "a=\u{e000}", "\"\\ż\"", "{\"ż\\ż\":\"ż\"}"] {
        for command in commands {
            for text in [text.to_string(), text.repeat(40), format!("{text}\n").repeat(40)] {
                let mut c = RedactionContext::new();
                c.redact_output(&text, &secret_output(command, Dialect::Posix).unwrap());
                c.redact_screen(&format!("$ {command}\n{text}"), &|_| None, None);
                c.redact(&text);
            }
        }
    }
}

/// Large outputs take time in proportion to their size, also once a value is known.
#[test]
fn large_outputs() {
    let mut c = RedactionContext::new();
    c.redact_output(VALUE, &secret_output(JSONPATH, Dialect::Posix).unwrap());
    let text = "level=info msg=\"fake request done\" id=Ab3dEf6hIj9lMn2pQr5 path=/a/b\n".repeat(16_000);
    let start = std::time::Instant::now();
    assert_eq!(c.redact(&text).hits.len(), 0);
    let known = start.elapsed();
    let start = std::time::Instant::now();
    RedactionContext::new().redact(&text);
    println!("{} bytes: {:?} with a known value, {:?} without", text.len(), known, start.elapsed());
    for (command, unit) in [(GET_VALUE, "[\n"), (JSONPATH, "[[[[[[[\n"), (JSONPATH, "$ kubectl\n"), (JSONPATH, "-----BEGIN CERTIFICATE-----\n"), (JSONPATH, "-----BEGIN CERTIFICATE-----\nAAAA\n"), ("kubectl get secret -o yaml | head", "  a: b\n")] {
        let of = secret_output(command, Dialect::Posix).unwrap();
        let start = std::time::Instant::now();
        c.redact_output(&unit.repeat(100_000), &of);
        c.redact_screen(&unit.repeat(20_000), &|_| None, None);
        println!("{unit:?}: {:?}", start.elapsed());
        assert!(start.elapsed().as_secs() < 60, "{unit:?}");
    }
}

/// The start of an answer that a pager or `tail` cut, a table whose cell goes on, a message about a value, and prompts of other shells.
#[test]
fn values_without_their_names_in_front() {
    let k = "[REDACTED:kubernetes-secret:1]";
    becomes(
        "kubectl get secret -o yaml | tail -8",
        &format!("  colour: {VALUE_64}\nkind: Secret\nmetadata:\n  name: db\n"),
        &format!("  colour: {k}\nkind: Secret\nmetadata:\n  name: db\n"),
    );
    let (text, _) = run("kubectl get secret -o yaml | tail -8", &format!("  colour: {VALUE_64}\nkind: Secret\n---\ndata:\n  shape: Zm9vYmFy\nkind: Secret\n"));
    assert!(!text.contains(VALUE_64) && !text.contains("Zm9v"), "{text}");
    let (text, _) = run(GET_VALUE, "|  Name         |  db        |\n|  SecretString |  first\nsecond part\nlast  |\n|  VersionId    |  1  |\n");
    assert!(!text.contains("first") && !text.contains("second") && !text.contains("last") && text.contains("VersionId    |  1"), "{text}");
    for (line, word) in [("cat: Winter2026: No such file or directory", "Winter2026"), ("bash: winterrain: command not found", "winterrain")] {
        let (text, _) = run(&format!("{JSONPATH} | base64 -d | xargs cat"), &format!("{line}\n"));
        assert!(!text.contains(word) && text.contains("not") | text.contains("No such"), "{text}");
    }
    stays(JSONPATH, "bash: line 1: kubectl: command not found\n");
    stays(JSONPATH, "cat: /run/secrets/db: Permission denied\n");
    for (prompt, next) in [("C:\\Users\\adm>", "C:\\Users>dir"), ("➜  ~ ", "➜  shop ls"), ("shop » ", "shop » ls"), ("$ ", "$ ls")] {
        let mut c = RedactionContext::with_key([9; 32]);
        let r = c.redact_screen(&format!("{prompt}{JSONPATH}\n{VALUE_64}\n{next}\nplain text\n"), &|_| None, None);
        assert_eq!(r.text, format!("{prompt}{JSONPATH}\n{k}\n{next}\nplain text\n"));
    }
    // A phrase is known again.
    let mut c = RedactionContext::with_key([9; 32]);
    let of = secret_output(JSONPATH, Dialect::Posix).expect("prints a secret");
    c.redact_output("winter!rain$storm\n", &of);
    assert!(!c.redact("login shop winter!rain$storm now").text.contains("rain"));
}
