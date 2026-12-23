//! Commands of the cluster and cloud command lines that print the value of a secret (job-cdhm), and what the expression of
//! a filter (`-o jsonpath=`, `--query`, `jq`) leaves of such an answer. [`crate::output`] follows where the output goes.
//!
//! Covered: see the functions [`kubectl`], [`aws`], [`az`], [`gcloud`] and the tables next to them. Deliberately not:
//! - `kubectl get secret -o yaml|json` as it stands: `partnerit-secrets` recognises the object by its `kind`. Only a part
//!   of it (`| grep`, `| head`, `| jq .data`) needs the command;
//! - `helm get values|all|manifest`: most of it is ordinary configuration the agent needs, and a value under a name such as
//!   `password:` is found by that name, so hiding everything would cost more than it protects. Only a filter that takes the
//!   value away from such a name (`| jq -r .auth.password`) makes the output a secret;
//! - other objects that may hold a password in an ordinary field (a ConfigMap, the environment of a container), for the
//!   same reason;
//! - `aws s3 presign`: the signed address is meant to be handed on, and it expires;
//! - `kubectl exec … -- env`, files read inside a container, and other clients (Terraform, an SDK, `curl` to the API).

use super::{basename, carried, quoted, tool_and_args, CloudTool, Parsed, AWS_VALUES, HELM_VALUES, KUBECTL_SHORTS, KUBECTL_VALUES};
use crate::output::SecretKind;

/// What a command prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub kind: SecretKind,
    pub form: Form,
}

/// Field names are compared without case, `_` and `-`, at the end of the name ([`field_matches`]).
type Names = &'static [&'static str];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The values themselves.
    Bare,
    /// An answer whose fields of these names hold the values; when the text shows no names, all of it may be a value.
    Fields(Names),
    /// Like `Fields`, but only these fields: the expression asked for others.
    Named(Names),
    /// Whole Kubernetes `Secret` objects, which the rules for text recognise.
    Object,
    /// Parts of `Secret` objects.
    Fragment,
    /// The values of a helm release; `named` when a filter chose the lines with a credential's name.
    Values { named: bool },
}

/// What a simple command means for the output of its line.
pub(crate) enum Reveal {
    Prints(Found),
    /// It runs another command line somewhere else (`ssh`, `docker exec`, `kubectl exec`).
    Runs(String),
}

const AWS_KEYS: Names = &["secretaccesskey", "sessiontoken"];
const KUBECONFIG: Names = &["token", "password", "clientkeydata", "clientsecret"];
const AZ_KEYS: Names = &["value", "key1", "key2", "primarykey", "secondarykey", "masterkey", "connectionstring"];

/// Objects that hold a value among other fields: an expression that ends here takes the value too.
const PARENTS: [&str; 22] = [
    "credentials", "parameter", "parameters", "secretvalues", "authorizationdata", "status", "rolecredentials", "accesskey", "servicespecificcredential",
    "keypair", "payload", "user", "users", "credential", "items", "keys", "passwords", "data", "stringdata", "properties", "attributes", "config",
];

fn norm(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// Whether a field name is one of `names`: `SecretAccessKey` and `AWS_SECRET_ACCESS_KEY` are both `secretaccesskey`.
pub(crate) fn field_matches(name: &str, names: &[&str]) -> bool {
    let name = norm(name);
    names.iter().any(|n| name.ends_with(n))
}

/// What `words` (one simple command from its command word on) prints, if it prints the value of a secret.
pub(crate) fn reveals(words: &[&str]) -> Option<Reveal> {
    if let Some(inner) = carried(words) {
        return Some(Reveal::Runs(inner));
    }
    let token = |form| Some(Reveal::Prints(Found { kind: SecretKind::Token, form }));
    let Some((tool, args)) = tool_and_args(words) else {
        // The credential helpers that kubeconfig files name.
        return match basename(words.first()?) {
            "aws-iam-authenticator" if words.contains(&"token") => token(if words.contains(&"--token-only") { Form::Bare } else { Form::Fields(&["token"]) }),
            "kubelogin" | "kubectl-oidc_login" if words.contains(&"get-token") => token(Form::Fields(&["token"])),
            "gke-gcloud-auth-plugin" if !words.contains(&"--version") => token(Form::Fields(&["token"])),
            _ => None,
        };
    };
    match tool {
        CloudTool::Kubectl => kubectl(args),
        CloudTool::Helm => helm(args).map(Reveal::Prints),
        CloudTool::Aws => aws(args).map(Reveal::Prints),
        CloudTool::Az => az(args).map(Reveal::Prints),
        CloudTool::Gcloud => gcloud(args).map(Reveal::Prints),
        CloudTool::Eksctl | CloudTool::Gsutil => None,
    }
}

// ---- kubectl ------------------------------------------------------------------------------------

/// - `get secret…` with an output that prints values without the object (`jsonpath`, `go-template`, `custom-columns`, their
///   `-file` forms, `--template`), unless the expression reads only metadata or only the names of the keys; `get --raw
///   …/secrets/…`;
/// - `create token`, `oc sa get-token`, `oc whoami -t`, `oc extract --to=-`, the plugins `view-secret` and `oidc-login`;
/// - `config view --raw`.
fn kubectl(words: &[&str]) -> Option<Reveal> {
    let config = words.contains(&"config") && words.contains(&"view");
    let mut values: Vec<&str> = KUBECTL_VALUES.iter().copied().filter(|v| !(config && *v == "raw")).collect();
    values.extend(["template", "sort-by", "label-columns", "subresource", "duration", "audience", "to", "keys"]);
    let mut shorts = KUBECTL_SHORTS.to_vec();
    shorts.push(('L', "label-columns", true));
    let p = Parsed::new(words, &values, &shorts);
    if p.help() {
        return None;
    }
    let at = usize::from(p.word(0) == Some("adm"));
    let (verb, sub) = (p.word(at)?, p.word(at + 1));
    let prints = |kind, form| Some(Reveal::Prints(Found { kind, form }));
    // `-o FORMAT`, `-o FORMAT=EXPRESSION`, `-o FORMAT --template EXPRESSION`.
    let (format, expression) = match p.value("output").map(|o| o.split_once('=').map_or((o, None), |(f, e)| (f, Some(e)))) {
        Some((f, e)) => (f, e.or(p.value("template"))),
        None => (if p.option("template").is_some() { "go-template" } else { "" }, p.value("template")),
    };
    let template = matches!(format, "jsonpath" | "jsonpath-as-json" | "go-template" | "template" | "custom-columns");
    match verb {
        "get" => {
            if let Some(path) = p.value("raw") {
                return path.split(['/', '?']).any(|s| s == "secrets").then_some(Reveal::Prints(Found { kind: SecretKind::Kubernetes, form: Form::Fragment }));
            }
            let secret = |w: &str| w.split(',').any(|k| matches!(k.split(['/', '.']).next().unwrap_or("").to_ascii_lowercase().as_str(), "secret" | "secrets"));
            let first = sub?;
            if !(secret(first) || p.positional.iter().skip(at + 2).any(|(_, w)| w.contains('/') && secret(w))) {
                return None;
            }
            if format.ends_with("-file") {
                // The expression is in a file.
                return prints(SecretKind::Kubernetes, Form::Bare);
            }
            if template {
                return match kubernetes_reach(expression?, format) {
                    Reach::Value => prints(SecretKind::Kubernetes, Form::Bare),
                    Reach::Whole => prints(SecretKind::Kubernetes, Form::Fragment),
                    Reach::Other | Reach::Names => None,
                };
            }
            matches!(format, "json" | "yaml" | "kyaml").then_some(Reveal::Prints(Found { kind: SecretKind::Kubernetes, form: Form::Object }))
        }
        "create" if sub == Some("token") => match format {
            "name" => None,
            "json" | "yaml" | "kyaml" => prints(SecretKind::Token, Form::Fields(&["token"])),
            _ if template => expression_form(expression?, &["token"], true).and_then(|f| prints(SecretKind::Token, f)),
            _ => prints(SecretKind::Token, Form::Bare),
        },
        "sa" | "serviceaccounts" if matches!(sub, Some("get-token" | "new-token")) => prints(SecretKind::Token, Form::Bare),
        "whoami" if p.on("show-token") || p.on("t") => prints(SecretKind::Token, Form::Bare),
        "oidc-login" if sub == Some("get-token") => prints(SecretKind::Token, Form::Fields(&["token"])),
        "view-secret" => prints(SecretKind::Kubernetes, Form::Bare),
        "extract" if p.value("to") == Some("-") && p.positional.iter().any(|(_, w)| w.starts_with("secret")) => prints(SecretKind::Kubernetes, Form::Bare),
        "config" if sub == Some("view") && p.on("raw") => {
            let form = if format.ends_with("-file") { Some(Form::Bare) } else if template { expression_form(expression?, KUBECONFIG, true) } else { Some(Form::Fields(KUBECONFIG)) };
            form.and_then(|f| prints(SecretKind::Credentials, f))
        }
        "exec" | "rsh" | "debug" | "run" => {
            let legacy = || p.positional.get(at + 2).filter(|_| matches!(verb, "exec" | "rsh")).map(|(i, _)| &words[*i..]);
            p.rest.or_else(legacy).map(|inner| Reveal::Runs(quoted(inner)))
        }
        _ => None,
    }
}

// ---- helm ---------------------------------------------------------------------------------------

fn helm(words: &[&str]) -> Option<Found> {
    let p = Parsed::new(words, &HELM_VALUES, &[('n', "namespace", true), ('o', "output", true), ('h', "help", false), ('a', "all", false)]);
    (p.word(0) == Some("get") && matches!(p.word(1), Some("values" | "all")) && !p.help())
        .then_some(Found { kind: SecretKind::Stored, form: Form::Values { named: false } })
}

// ---- aws ----------------------------------------------------------------------------------------

/// The operations whose answer holds a secret in fields of these names, as the AWS API names them.
const AWS_ANSWERS: [(&str, &[&str], SecretKind, Names); 24] = [
    ("secretsmanager", &["get-secret-value", "batch-get-secret-value"], SecretKind::Stored, &["secretstring", "secretbinary"]),
    ("secretsmanager", &["get-random-password"], SecretKind::Stored, &["randompassword"]),
    ("sts", &["assume-role", "assume-role-with-saml", "assume-role-with-web-identity", "assume-root", "get-session-token", "get-federation-token"], SecretKind::Credentials, AWS_KEYS),
    ("configure", &["export-credentials"], SecretKind::Credentials, AWS_KEYS),
    ("iam", &["create-access-key"], SecretKind::Credentials, AWS_KEYS),
    ("iam", &["create-service-specific-credential", "reset-service-specific-credential"], SecretKind::Credentials, &["servicepassword", "credentialsecret"]),
    ("sso", &["get-role-credentials"], SecretKind::Credentials, AWS_KEYS),
    ("sso-oidc", &["create-token", "create-token-with-iam"], SecretKind::Token, &["accesstoken", "refreshtoken", "idtoken"]),
    ("cognito-identity", &["get-credentials-for-identity"], SecretKind::Credentials, &["secretkey", "sessiontoken"]),
    ("eks", &["get-token"], SecretKind::Token, &["token"]),
    ("ecr", &["get-authorization-token"], SecretKind::Token, &["authorizationtoken"]),
    ("ecr-public", &["get-authorization-token"], SecretKind::Token, &["authorizationtoken"]),
    ("codeartifact", &["get-authorization-token"], SecretKind::Token, &["authorizationtoken"]),
    ("redshift", &["get-cluster-credentials", "get-cluster-credentials-with-iam"], SecretKind::Credentials, &["dbpassword"]),
    ("redshift-serverless", &["get-credentials"], SecretKind::Credentials, &["dbpassword"]),
    ("kms", &["decrypt", "generate-data-key", "generate-data-key-pair"], SecretKind::Stored, &["plaintext"]),
    ("ec2", &["get-password-data"], SecretKind::Credentials, &["passworddata"]),
    ("ec2", &["create-key-pair"], SecretKind::Credentials, &["keymaterial"]),
    ("lightsail", &["create-key-pair", "download-default-key-pair"], SecretKind::Credentials, &["privatekeybase64"]),
    ("lightsail", &["get-relational-database-master-user-password"], SecretKind::Credentials, &["masteruserpassword"]),
    ("mwaa", &["create-cli-token", "create-web-login-token"], SecretKind::Token, &["clitoken", "webtoken"]),
    ("apigateway", &["create-api-key"], SecretKind::Token, &["value"]),
    ("iot", &["create-keys-and-certificate", "create-provisioning-claim"], SecretKind::Credentials, &["privatekey"]),
    ("grafana", &["create-workspace-api-key", "create-workspace-service-account-token"], SecretKind::Token, &["key"]),
];

/// The operations that print a token or a password and nothing else.
const AWS_BARE: [(&str, &[&str]); 5] = [
    ("ecr", &["get-login-password", "get-login"]),
    ("ecr-public", &["get-login-password"]),
    ("rds", &["generate-db-auth-token"]),
    ("dsql", &["generate-db-connect-auth-token", "generate-db-connect-admin-auth-token"]),
    ("elasticache", &["generate-iam-auth-token"]),
];

fn aws(words: &[&str]) -> Option<Found> {
    let p = Parsed::new(words, &AWS_VALUES, &[]);
    let (service, operation) = (p.word(0)?, p.word(1)?);
    if p.help() || service == "help" || operation == "help" || (p.positional.len() == 3 && p.word(2) == Some("help")) || p.option("generate-cli-skeleton").is_some() || p.value("output") == Some("off") {
        return None;
    }
    if AWS_BARE.iter().any(|(s, ops)| *s == service && ops.contains(&operation)) {
        return Some(Found { kind: SecretKind::Token, form: Form::Bare });
    }
    if (service, operation) == ("configure", "get") {
        // `aws configure get [profile.NAME.]aws_secret_access_key`
        return field_matches(p.word(2)?, AWS_KEYS).then_some(Found { kind: SecretKind::Credentials, form: Form::Bare });
    }
    let parameter = service == "ssm"
        && matches!(operation, "get-parameter" | "get-parameters" | "get-parameters-by-path" | "get-parameter-history")
        && p.on("with-decryption")
        && p.option("no-with-decryption").is_none();
    let api_key = service == "apigateway" && ((operation == "get-api-key" && p.on("include-value")) || (operation == "get-api-keys" && p.on("include-values")));
    let (kind, names) = if parameter {
        (SecretKind::Stored, &["value"] as Names)
    } else if api_key {
        (SecretKind::Token, &["value"] as Names)
    } else {
        AWS_ANSWERS.iter().find(|(s, ops, ..)| *s == service && ops.contains(&operation)).map(|(_, _, k, n)| (*k, *n))?
    };
    let unnamed = matches!(p.value("output"), Some("text" | "table"));
    answer(kind, names, p.value("query"), unnamed)
}

/// An answer with named fields, cut by `query` and printed with or without the names.
fn answer(kind: SecretKind, names: Names, query: Option<&str>, unnamed: bool) -> Option<Found> {
    let form = match query {
        Some(q) => expression_form(q, names, unnamed)?,
        None if unnamed => Form::Bare,
        None => Form::Fields(names),
    };
    Some(Found { kind, form })
}

// ---- az, gcloud ---------------------------------------------------------------------------------

/// `az`: the value of a Key Vault secret, access tokens, the keys and connection strings of the services, a new password
/// of an application, a signature for storage, `aks get-credentials --file -`.
fn az(words: &[&str]) -> Option<Found> {
    let values = ["name", "resource-group", "subscription", "ids", "output", "query", "file", "resource", "account-name", "vault-name", "tenant"];
    let shorts = [('n', "name", true), ('g', "resource-group", true), ('o', "output", true), ('h', "help", false), ('f', "file", true), ('s', "subscription", true), ('t', "tenant", true)];
    let p = Parsed::new(words, &values, &shorts);
    if p.help() || p.value("output") == Some("none") {
        return None;
    }
    // The command stands before its options, and not every option is known here.
    let path: Vec<&str> = words.iter().copied().take_while(|w| !w.starts_with('-')).collect();
    let verb = *path.last()?;
    use SecretKind::{Credentials, Stored, Token};
    let (kind, names): (SecretKind, Names) = match path[..] {
        ["keyvault", "secret", "show" | "set", ..] => (Stored, &["value"]),
        ["account", "get-access-token", ..] => (Token, &["accesstoken"]),
        ["acr", "login", ..] if p.on("expose-token") => (Token, &["accesstoken", "refreshtoken"]),
        ["acr", "credential", "show" | "renew", ..] => (Credentials, &["value"]),
        ["ad", "sp", "create-for-rbac", ..] | ["ad", "sp" | "app", "credential", "reset", ..] => (Credentials, &["password"]),
        ["storage", .., "generate-sas"] => return Some(Found { kind: Credentials, form: Form::Bare }),
        ["webapp" | "functionapp", "deployment", "list-publishing-credentials" | "list-publishing-profiles", ..] => (Credentials, &["publishingpassword", "userpwd"]),
        ["aks", "get-credentials", ..] if p.value("file") == Some("-") => (Credentials, KUBECONFIG),
        [.., "show-connection-string"] | [.., "connection-string", "show"] => (Credentials, &["connectionstring"]),
        [.., "keys" | "key" | "admin-key" | "query-key", _] if matches!(verb, "list" | "renew" | "show") && path[0] != "keyvault" => (Credentials, AZ_KEYS),
        [.., _] if matches!(verb, "list-keys" | "regenerate-keys") => (Credentials, AZ_KEYS),
        _ => return None,
    };
    answer(kind, names, p.value("query"), matches!(p.value("output"), Some("tsv" | "table")))
}

/// `gcloud`: access and identity tokens, the value of a Secret Manager secret, `config config-helper`.
fn gcloud(words: &[&str]) -> Option<Found> {
    let values = ["project", "account", "configuration", "format", "verbosity", "impersonate-service-account", "filter", "secret", "out-file", "location", "audiences", "instance"];
    let p = Parsed::new(words, &values, &[('h', "help", false), ('q', "quiet", false)]);
    if p.help() {
        return None;
    }
    let mut path: Vec<&str> = p.positional.iter().map(|(_, w)| *w).collect();
    if matches!(path.first(), Some(&"alpha" | &"beta" | &"preview")) {
        path.remove(0);
    }
    let format = p.value("format").unwrap_or("");
    let expression = format.split_once('(').map(|(_, e)| e.trim_end_matches(')'));
    match path[..] {
        ["auth", "print-access-token" | "print-identity-token", ..] | ["auth", "application-default", "print-access-token", ..] | ["sql", "generate-login-token", ..] => {
            Some(Found { kind: SecretKind::Token, form: Form::Bare })
        }
        ["secrets", "versions", "access", ..] if p.option("out-file").is_none() => {
            let form = match expression {
                Some(e) => expression_form(e, &["data"], true)?,
                None if format.contains("json") || format.contains("yaml") => Form::Fields(&["data"]),
                None => Form::Bare,
            };
            Some(Found { kind: SecretKind::Stored, form })
        }
        ["config", "config-helper", ..] => answer(SecretKind::Token, &["accesstoken", "idtoken"], expression, expression.is_some()),
        _ => None,
    }
}

// ---- expressions --------------------------------------------------------------------------------

/// What an expression takes from an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The value.
    Value,
    /// An object that holds the value under its name.
    Whole,
    /// Other fields.
    Other,
    /// Only the names of fields, or a length.
    Names,
}

fn identifiers(e: &str) -> impl Iterator<Item = &str> {
    e.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).filter(|w| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
}

/// A JMESPath, `jq` or `yq` expression that gives only names or lengths: `.data | keys`, `keys(Parameters[0])`,
/// `.data | map_values(length)`, `.data | to_entries[].key`. One with a variable is not read.
fn names_only(e: &str) -> bool {
    let whole_stage = |s: &str| {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        let s = s.trim_start_matches('(').trim_end_matches([')', ']', '[']);
        s.starts_with("keys(") || matches!(s, "keys" | "keys_unsorted" | "length" | "map(length" | "map_values(length" | "type" | "map_values(type" | "map(type") || s.starts_with("length(") || s.starts_with("has(")
    };
    let entries = e.contains("to_entries") && e.contains(".key") && !e.contains("value") && !e.contains("tostring") && !e.contains("(.)");
    !e.contains('$') && (e.split('|').any(whole_stage) || entries)
}

/// What an expression takes from an answer whose values are in `names`.
fn reach(e: &str, names: &[&str]) -> Reach {
    if names_only(e) {
        return Reach::Names;
    }
    if identifiers(e).any(|i| field_matches(i, names)) {
        return Reach::Value;
    }
    let wild = e.contains("..") || ["to_entries", "with_entries", "tostring", "tojson", "values", "flatten", "@text", "@json", "@csv", "@tsv"].iter().any(|w| e.contains(w));
    // Each branch of the expression counts by its last name: `Credentials`, `[Name, Parameter]`, `.Parameters[0]`.
    let whole = |branch: &str| match identifiers(branch).last() {
        Some(last) => PARENTS.contains(&norm(last).as_str()),
        None => branch.contains(['.', '@', '*', '[']),
    };
    if wild || e.split([',', '|', '(', ')', '{', '}', '\n']).any(whole) {
        Reach::Whole
    } else {
        Reach::Other
    }
}

/// The form of an answer behind an expression; `None` when it holds no value. `unnamed`: the output prints no names.
fn expression_form(e: &str, names: Names, unnamed: bool) -> Option<Form> {
    match reach(e, names) {
        Reach::Value => Some(Form::Bare),
        Reach::Whole if unnamed => Some(Form::Bare),
        Reach::Whole => Some(Form::Fields(names)),
        Reach::Other if unnamed => None,
        Reach::Other => Some(Form::Named(names)),
        Reach::Names => None,
    }
}

/// What an expression takes from a Kubernetes `Secret`: its values are under `data` and `stringData`.
fn kubernetes_reach(e: &str, format: &str) -> Reach {
    let is_data = |i: &str| matches!(norm(i).as_str(), "data" | "stringdata");
    if format.contains("template") && template_names_only(e) {
        return Reach::Names;
    }
    if format == "jq" && names_only(e) {
        return Reach::Names;
    }
    // Text between double quotes in a jsonpath is printed as it stands; a key is written `['data']`.
    let code: String = if format.starts_with("jsonpath") { e.split('"').step_by(2).collect::<Vec<_>>().join(" ") } else { e.to_string() };
    if identifiers(&code).any(is_data) {
        return Reach::Value;
    }
    if format == "jq" && (e.contains("..") || ["to_entries", "tostring", "tojson", "@text", "@json"].iter().any(|w| e.contains(w))) {
        return Reach::Value;
    }
    if code.contains("..") || !identifiers(&code).any(|i| !matches!(i, "items" | "range" | "end" | "select" | "first" | "last")) {
        return Reach::Whole;
    }
    Reach::Other
}

/// `{{range $k, $v := .data}}{{$k}}{{end}}`: the usual way to list the names of the keys.
fn template_names_only(e: &str) -> bool {
    let Some((head, rest)) = e.split_once(":=") else { return false };
    let Some((_, variables)) = head.rsplit_once("range") else { return false };
    let Some((_, value)) = variables.split_once(',') else { return false };
    let value = value.trim();
    let Some((source, body)) = rest.split_once("}}") else { return false };
    let names = |s: &str| identifiers(s).any(|i| matches!(i, "data" | "stringData"));
    // `.` inside the range is the value too.
    let dot = body.split("{{").skip(1).any(|a| a.split("}}").next().unwrap_or("").split_whitespace().any(|w| w == "."));
    names(source) && !names(head) && !names(body) && !dot && value.starts_with('$') && !body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')).any(|w| w == value)
}

/// Names under which a chart keeps a credential.
const CREDENTIAL_NAMES: [&str; 10] = ["password", "passwd", "passphrase", "secret", "token", "apikey", "secretkey", "privatekey", "accesskey", "credentials"];

pub(crate) fn names_credential(text: &str) -> bool {
    identifiers(text).any(|i| field_matches(i, &CREDENTIAL_NAMES)) || text.to_ascii_lowercase().contains("passw")
}

impl Found {
    /// What is left behind a `jq` or `yq` expression.
    pub(crate) fn queried(self, e: &str) -> Option<Found> {
        let identity = e.trim() == "." || e.trim().is_empty();
        let form = match self.form {
            _ if identity => Some(self.form),
            Form::Bare => (!names_only(e)).then_some(Form::Bare),
            Form::Fields(names) => expression_form(e, names, false),
            Form::Named(names) => expression_form(e, names, false).map(|f| if matches!(f, Form::Fields(_)) { Form::Named(names) } else { f }),
            Form::Object | Form::Fragment => match kubernetes_reach(e, "jq") {
                Reach::Value => Some(Form::Bare),
                Reach::Whole => Some(self.form),
                Reach::Other | Reach::Names => None,
            },
            Form::Values { named } => Some(if names_credential(e) && !names_only(e) { Form::Bare } else { Form::Values { named } }),
        };
        form.map(|form| Found { form, ..self })
    }

    /// What is left behind a filter that keeps whole lines (`grep`, `head`).
    pub(crate) fn lines(self, arguments: &str) -> Found {
        let form = match self.form {
            Form::Object => Form::Fragment,
            Form::Values { named } => Form::Values { named: named || names_credential(arguments) },
            f => f,
        };
        Found { form, ..self }
    }

    /// What is left behind a filter that changes lines (`awk`, `cut`, `base64 -d`) or a program that is not known.
    pub(crate) fn text(self, arguments: &str) -> Found {
        let form = match self.form {
            Form::Values { named } if !named && !names_credential(arguments) => Form::Values { named },
            _ => Form::Bare,
        };
        Found { form, ..self }
    }
}
