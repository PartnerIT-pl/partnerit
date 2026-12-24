//! Commands of the cluster and cloud command lines that print the value of a secret (job-cdhm), and what the expression of
//! a filter (`-o jsonpath=`, `--query`, `jq`) leaves of such an answer. [`crate::output`] follows where the output goes.
//!
//! Covered: see the functions [`kubectl`], [`aws`], [`az`], [`gcloud`] and the tables next to them. Deliberately not:
//! - `kubectl get secret -o yaml|json` as it stands: `partnerit-secrets` recognises the object by its `kind`. Only a part
//!   of it (`| grep`, `| head`, `| jq .data`) needs the command;
//! - `helm get values|all|manifest|hooks`: most of it is ordinary configuration the agent needs, and a value under a name such
//!   as `password:` is found by that name, so hiding everything would cost more than it protects. Only a filter that takes the
//!   value away from such a name (`| jq -r .auth.password`), or the data of a `Secret` out of the manifests (`| yq .data`), makes
//!   the output a secret;
//! - other objects that may hold a password in an ordinary field (a ConfigMap, the environment of a container), for the
//!   same reason;
//! - `aws s3 presign`: the signed address is meant to be handed on, and it expires;
//! - `kubectl exec … -- env`, files read inside a container, and other clients (Terraform, an SDK, `curl` to the API).

use std::borrow::Cow;

use super::{basename, carried, full_options, quoted, tool_and_args, CloudTool, Parsed, AWS_VALUES, HELM_VALUES, KUBECTL_SHORTS, KUBECTL_VALUES};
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
    /// The manifests of a helm release: `Secret` objects among others, which the rules for text recognise.
    Manifests,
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
const AZ_KEYS: Names = &["value", "key1", "key2", "primarykey", "secondarykey", "masterkey", "connectionstring", "primary", "secondary"];
/// What a list of keys tells about a key besides its value.
const AZ_KEY_FACTS: [&str; 9] = ["keyname", "name", "permissions", "creationtime", "creationdate", "lastmodified", "id", "resourcegroup", "type"];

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
    let full = full_options(tool, args, false);
    let every = full_options(tool, args, true);
    let printed = |args: &[Cow<'_, str>]| reveals_with(tool, &args.iter().map(|a| &**a).collect::<Vec<_>>());
    printed(&full).or_else(|| if every == full { None } else { printed(&every) })
}

/// [`reveals`] for a tool with its arguments.
fn reveals_with(tool: CloudTool, args: &[&str]) -> Option<Reveal> {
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
    // An output of objects from the server, which every verb with `-o` prints.
    let object = |at: usize| {
        let secret = |w: &str| w.split(',').any(|k| matches!(k.split(['/', '.']).next().unwrap_or("").to_ascii_lowercase().as_str(), "secret" | "secrets"));
        let named = p.word(at + 1).is_some_and(secret) || p.positional.iter().skip(at + 2).any(|(_, w)| w.contains('/') && secret(w));
        // `-f FILE`: the file tells the kind. Only an expression over `data` speaks for a `Secret`.
        let in_file = p.option("filename").or(p.option("kustomize")).is_some();
        if !named && !in_file {
            return None;
        }
        if format.ends_with("-file") {
            // The expression is in a file.
            return prints(SecretKind::Kubernetes, Form::Bare).filter(|_| named);
        }
        if template {
            return match printed_reach(expression?, format, named) {
                Reach::Value => prints(SecretKind::Kubernetes, Form::Bare),
                Reach::Whole if named => prints(SecretKind::Kubernetes, Form::Fragment),
                Reach::Whole | Reach::Other | Reach::Names => None,
            };
        }
        matches!(format, "json" | "yaml" | "kyaml").then_some(Reveal::Prints(Found { kind: SecretKind::Kubernetes, form: if named { Form::Object } else { Form::Manifests } }))
    };
    match verb {
        "apply" | "annotate" | "label" | "patch" | "edit" | "replace" | "create" | "delete" | "wait" if sub != Some("token") => object(at),
        "set" => object(at + 1),
        "get" => {
            if let Some(path) = p.value("raw") {
                return path.split(['/', '?']).any(|s| s == "secrets").then_some(Reveal::Prints(Found { kind: SecretKind::Kubernetes, form: Form::Fragment }));
            }
            object(at)
        }
        "create" if sub == Some("token") => match format {
            "name" => None,
            "json" | "yaml" | "kyaml" => prints(SecretKind::Token, Form::Fields(&["token"])),
            _ if template => expression_form(expression?, &["token"], true, false).and_then(|f| prints(SecretKind::Token, f)),
            _ => prints(SecretKind::Token, Form::Bare),
        },
        "sa" | "serviceaccounts" if matches!(sub, Some("get-token" | "new-token")) => prints(SecretKind::Token, Form::Bare),
        "whoami" if p.on("show-token") || p.on("t") => prints(SecretKind::Token, Form::Bare),
        "oidc-login" if sub == Some("get-token") => prints(SecretKind::Token, Form::Fields(&["token"])),
        "view-secret" => prints(SecretKind::Kubernetes, Form::Bare),
        "extract" if p.value("to") == Some("-") && p.positional.iter().any(|(_, w)| w.starts_with("secret")) => prints(SecretKind::Kubernetes, Form::Bare),
        "config" if sub == Some("view") && p.on("raw") => {
            let form = if format.ends_with("-file") { Some(Form::Bare) } else if template { expression_form(expression?, KUBECONFIG, true, false) } else { Some(Form::Fields(KUBECONFIG)) };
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
    let values = [&HELM_VALUES[..], &["template", "revision"]].concat();
    let p = Parsed::new(words, &values, &[('n', "namespace", true), ('o', "output", true), ('h', "help", false), ('a', "all", false)]);
    if p.word(0) != Some("get") || p.help() {
        return None;
    }
    match p.word(1)? {
        // The template prints what it names, without the name.
        "all" if p.option("template").is_some() => {
            let facts = p.value("template").is_some_and(|t| actions_name_only(t, &["Release.Name", "Release.Namespace", "Release.Version", "Release.Info", "Release.Chart.Metadata"]));
            (!facts).then_some(Found { kind: SecretKind::Stored, form: Form::Bare })
        }
        "values" | "all" => Some(Found { kind: SecretKind::Stored, form: Form::Values { named: false } }),
        "manifest" | "hooks" => Some(Found { kind: SecretKind::Kubernetes, form: Form::Manifests }),
        _ => None,
    }
}

// ---- aws ----------------------------------------------------------------------------------------

/// The operations whose answer holds a secret in fields of these names, as the AWS API names them.
const AWS_ANSWERS: [(&str, &[&str], SecretKind, Names); 28] = [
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
    ("cognito-idp", &["describe-user-pool-client", "create-user-pool-client", "update-user-pool-client"], SecretKind::Credentials, &["clientsecret"]),
    ("cognito-idp", &["initiate-auth", "admin-initiate-auth", "respond-to-auth-challenge"], SecretKind::Token, &["accesstoken", "refreshtoken", "idtoken"]),
    ("sso-oidc", &["register-client"], SecretKind::Credentials, &["clientsecret"]),
    ("appsync", &["list-api-keys", "create-api-key"], SecretKind::Token, &["id"]),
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
        match AWS_ANSWERS.iter().find(|(s, ops, ..)| *s == service && ops.contains(&operation)) {
            Some((_, _, kind, names)) => (*kind, *names),
            None => return asks_for_credential(p.value("query"), matches!(p.value("output"), Some("text" | "table")), &[]),
        }
    };
    let unnamed = matches!(p.value("output"), Some("text" | "table"));
    answer(kind, names, p.value("query"), unnamed)
}

/// For a command that is not in the tables here: an expression that takes only the field of a credential, printed without its name
/// (`--query UserPoolClient.ClientSecret --output text`).
/// `more`: names that are credentials with this client.
fn asks_for_credential(query: Option<&str>, unnamed: bool, more: &[&str]) -> Option<Found> {
    // The last name of each branch is what is printed. (`PasswordLastUsed` and `password_policy` end in another word.)
    let e = without_literals(query?);
    let asked = e.split([',', '|', '{', '}', '(', ')']).filter_map(|branch| identifiers(branch).last()).any(|name| field_matches(name, &CREDENTIAL_NAMES) || field_matches(name, more));
    (unnamed && asked && !names_only(&e)).then_some(Found { kind: SecretKind::Credentials, form: Form::Bare })
}

/// An answer with named fields, cut by `query` and printed with or without the names.
fn answer(kind: SecretKind, names: Names, query: Option<&str>, unnamed: bool) -> Option<Found> {
    let form = match query {
        Some(q) => expression_form(q, names, unnamed, false)?,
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
        ["containerapp", "secret", "show", ..] => (Stored, &["value"]),
        ["containerapp", "secret", "list", ..] if p.on("show-values") => (Stored, &["value"]),
        ["storage", .., "generate-sas"] => return Some(Found { kind: Credentials, form: Form::Bare }),
        ["webapp" | "functionapp", "deployment", "list-publishing-credentials" | "list-publishing-profiles", ..] => (Credentials, &["publishingpassword", "userpwd"]),
        ["aks", "get-credentials", ..] if p.value("file") == Some("-") => (Credentials, KUBECONFIG),
        [.., "show-connection-string"] | [.., "connection-string", "show"] => (Credentials, &["connectionstring"]),
        [.., "keys" | "key" | "admin-key" | "query-key", _] if matches!(verb, "list" | "renew" | "show") && path[0] != "keyvault" => (Credentials, AZ_KEYS),
        [.., _] if matches!(verb, "list-keys" | "list-key" | "regenerate-keys" | "regenerate-key") => (Credentials, AZ_KEYS),
        ["acr", "token", "credential", "generate", ..] => (Credentials, &["value", "password"]),
        ["appconfig", "credential", "list" | "regenerate", ..] => (Credentials, AZ_KEYS),
        _ => return asks_for_credential(p.value("query"), matches!(p.value("output"), Some("tsv" | "table")), &["primarykey", "secondarykey", "masterkey", "connectionstring"]),
    };
    if names == AZ_KEYS {
        // Every field may be a key: those of a function app are named by their owner. Only what is known to describe one is none.
        let descriptive = |q: &str| identifiers_last(q).all(|name| AZ_KEY_FACTS.contains(&norm(&name).as_str()));
        match p.value("query").map(|q| (q, reach(q, names, false))) {
            Some((_, Reach::Names)) => return None,
            Some((q, Reach::Other)) if !descriptive(q) => return Some(Found { kind, form: Form::Bare }),
            Some(_) => {}
            None if path[0] == "functionapp" => return Some(Found { kind, form: Form::Bare }),
            None => {}
        }
    }
    answer(kind, names, p.value("query"), matches!(p.value("output"), Some("tsv" | "table")))
}

/// The last name of each branch of a JMESPath expression: what it prints.
fn identifiers_last(query: &str) -> impl Iterator<Item = String> {
    let e = without_literals(query);
    let last: Vec<String> = e.split([',', '|', '{', '}', '(', ')']).filter_map(|branch| identifiers(branch).last()).map(String::from).collect();
    last.into_iter()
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
                Some(e) => expression_form(e, &["data"], true, false)?,
                None if format.contains("json") || format.contains("yaml") => Form::Fields(&["data"]),
                None => Form::Bare,
            };
            Some(Found { kind: SecretKind::Stored, form })
        }
        ["redis", "instances" | "clusters", "get-auth-string", ..] => answer(SecretKind::Credentials, &["authstring"], expression, format.starts_with("value")),
        ["config", "config-helper", ..] => answer(SecretKind::Token, &["accesstoken", "idtoken"], expression, expression.is_some()),
        // `value(…)` prints no names.
        _ => asks_for_credential(expression, format.starts_with("value") || format.starts_with("get"), &[]),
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

/// The parts of an expression between `mark`, where neither a string nor a bracket is open.
fn parts<'e>(e: &'e str, mark: &str) -> Vec<&'e str> {
    let (mut out, mut from, mut open, mut quote, mut skip) = (Vec::new(), 0, 0_i32, None, 0);
    for (i, c) in e.char_indices() {
        if i < skip {
            continue;
        }
        match (quote, c) {
            (Some(_), '\\') => skip = i + 1 + e[i + 1..].chars().next().map_or(0, char::len_utf8),
            (Some(q), _) => {
                if c == q {
                    quote = None;
                }
            }
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => open += 1,
            (None, ')' | ']' | '}') => open -= 1,
            (None, _) if open == 0 && e[i..].starts_with(mark) => {
                out.push(&e[from..i]);
                from = i + mark.len();
                skip = from;
            }
            _ => {}
        }
    }
    out.push(&e[from..]);
    out
}

/// An expression longer or nested deeper than anybody writes is not read, so that reading it takes bounded work.
fn too_complex(e: &str) -> bool {
    let mut open = 0_usize;
    let mut deepest = 0;
    for c in e.chars() {
        match c {
            '(' | '[' | '{' => open += 1,
            ')' | ']' | '}' => open = open.saturating_sub(1),
            _ => {}
        }
        deepest = deepest.max(open);
    }
    e.len() > 8192 || deepest > 24
}

/// What is between the brackets that enclose the whole of `e`: `(X)`, `[X]`, `{X}`.
fn enclosed(e: &str, open: char, close: char) -> Option<&str> {
    let inner = e.strip_prefix(open)?.strip_suffix(close)?;
    // `(a) + (b)` is not enclosed.
    let mut depth = 0_i32;
    let balanced = inner.chars().all(|c| {
        depth += i32::from(c == open) - i32::from(c == close);
        depth >= 0
    });
    balanced.then_some(inner)
}

/// The argument when `e` is a call of `function` and nothing else.
fn call<'e>(e: &'e str, function: &str) -> Option<&'e str> {
    enclosed(e.strip_prefix(function)?.trim_start(), '(', ')')
}

/// Whether a `jq` expression could take something from elsewhere than from the stage before it, or print it on the way.
fn reads_elsewhere(e: &str) -> bool {
    e.contains('$') || identifiers(e).any(|i| matches!(i, "input" | "inputs" | "debug" | "stderr" | "getpath" | "env"))
}

/// A JMESPath, `jq` or `yq` expression that gives only names or lengths: `.data | keys`, `keys(Parameters[0])`,
/// `.data | map_values(length)`, `.data | to_entries[].key`. One with a variable is not read.
///
/// What comes behind such a stage works on names only. A stage counts when all of it gives names: `keys` in the condition of a
/// `select` says nothing about what the expression prints.
fn names_only(e: &str) -> bool {
    fn compact(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }
    fn stage(s: &str) -> bool {
        let s = s.trim();
        let branches = parts(s, ",");
        if branches.len() > 1 {
            return branches.into_iter().all(stage);
        }
        matches!(s, "keys" | "keys[]" | "keys_unsorted" | "keys_unsorted[]" | "length" | "type" | "utf8bytelength")
            || s.starts_with("to_entries") && compact(s) == "to_entries[].key"
            || ["keys", "length", "type", "has"].iter().any(|f| call(s, f).is_some())
            || enclosed(s, '(', ')').or_else(|| enclosed(s, '[', ']')).or_else(|| call(s, "map")).or_else(|| call(s, "map_values")).is_some_and(names_only)
    }
    // `to_entries` makes pairs of names and values; what follows takes the names. It has to be a stage of its own: another branch
    // beside it (`.password, to_entries[]`) gives something else.
    fn entries(stages: &[&str]) -> bool {
        let is_key = |s: &str| matches!(s, ".key" | ".[].key" | "[.[].key]" | "map(.key)");
        let Some(at) = stages.iter().position(|s| matches!(compact(s).as_str(), "to_entries" | "to_entries[]")) else { return false };
        stages[at + 1..]
            .iter()
            .map(|s| s.trim())
            .find(|s| !(*s == ".[]" || call(s, "select").is_some() || call(s, "map").is_some_and(|inner| call(inner.trim(), "select").is_some())))
            .is_some_and(|s| is_key(&compact(s)))
    }
    // The words of `jq` that hold other stages: `parts` does not see where such a construct ends, so a stage may be its condition.
    let constructs = || identifiers(e).any(|i| matches!(i, "if" | "then" | "elif" | "else" | "def" | "reduce" | "foreach" | "try" | "catch" | "label" | "as"));
    if too_complex(e) || constructs() {
        return false;
    }
    let stages = parts(e, "|");
    !reads_elsewhere(e) && (stages.iter().any(|s| stage(s)) || entries(&stages) || enclosed(e.trim(), '[', ']').is_some_and(|inner| entries(&parts(inner, "|"))))
}

/// The expression without the literals of JMESPath (`'x'`, `` `x` ``) and without its filters (`[?Name=='x']`): they choose, they
/// are not what is printed.
fn without_literals(e: &str) -> String {
    let mut out = String::new();
    let mut quote = None;
    let mut filter = 0;
    let mut chars = e.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    chars.next();
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            None if matches!(c, '\'' | '`') => {
                quote = Some(c);
                continue;
            }
            None => {}
        }
        if c == '[' && (filter > 0 || chars.peek() == Some(&'?')) {
            filter += 1;
            if filter == 1 {
                out.push_str("[]");
            }
        } else if c == ']' && filter > 0 {
            filter -= 1;
        } else if filter == 0 {
            out.push(c);
        }
    }
    out
}

/// Functions that choose, order or test, and leave what their argument is.
const PLAIN_FUNCTIONS: [&str; 26] = [
    "select", "map", "sort_by", "sort", "reverse", "first", "last", "contains", "starts_with", "ends_with", "startswith", "endswith", "test", "join", "length", "keys", "has", "type", "not_null",
    "max_by", "min_by", "unique", "unique_by", "not", "any", "all",
];

/// What an expression takes from an answer whose values are in `names`. `jq`: it is one of `jq` or `yq`, where `'` and a backtick
/// are ordinary characters.
fn reach(e: &str, names: &[&str], jq: bool) -> Reach {
    if names_only(e) {
        return Reach::Names;
    }
    let e = if jq { e.to_string() } else { without_literals(e) };
    let e = e.as_str();
    if identifiers(e).any(|i| field_matches(i, names)) {
        return Reach::Value;
    }
    // A function that is not known here may print all of it.
    let unknown = e.match_indices('(').any(|(at, _)| {
        let name = e[..at].trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default();
        !name.is_empty() && !PLAIN_FUNCTIONS.contains(&name)
    });
    let wild = unknown
        || e.contains("..")
        || e.contains(['$', '*']) && !identifiers(e).any(|i| !PARENTS.contains(&norm(i).as_str()))
        || ["to_entries", "with_entries", "tostring", "tojson", "values", "flatten", "@text", "@json", "@csv", "@tsv"].iter().any(|w| e.contains(w));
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
fn expression_form(e: &str, names: Names, unnamed: bool, jq: bool) -> Option<Form> {
    match reach(e, names, jq) {
        Reach::Value => Some(Form::Bare),
        Reach::Whole if unnamed => Some(Form::Bare),
        Reach::Whole => Some(Form::Fields(names)),
        Reach::Other if unnamed => None,
        Reach::Other => Some(Form::Named(names)),
        Reach::Names => None,
    }
}

/// What the expression of an output format (`-o jsonpath=`, `-o go-template=`, `-o custom-columns=`) takes from a Kubernetes
/// `Secret`, whose values are under `data` and `stringData`. `named`: the command names secrets; otherwise the object is in a file,
/// and only an expression over `data` speaks for one.
fn printed_reach(e: &str, format: &str, named: bool) -> Reach {
    let template = format.contains("template");
    if template && template_names_only(e) {
        return Reach::Names;
    }
    // An expression that is not understood to its end prints a value.
    let Some(code) = (if format.starts_with("jsonpath") { jsonpath_actions(e) } else { Some(e.to_string()) }) else { return Reach::Value };
    if identifiers(&code).any(is_data) || code.contains("..") || code.contains(".*") || code.contains("last-applied") {
        return Reach::Value;
    }
    if !identifiers(&code).any(|i| !matches!(i, "items" | "range" | "end" | "select" | "first" | "last")) {
        // A template writes an object as `map[…]`, which no rule for text recognises.
        return if template && named { Reach::Value } else { Reach::Whole };
    }
    // Only what is known to leave no value is harmless.
    let harmless = || if template { template_facts_only(e) } else { paths(&code).is_some_and(|paths| paths.iter().all(|p| is_fact(p))) };
    if !named || (!too_complex(e) && harmless()) { Reach::Other } else { Reach::Value }
}

/// The top-level fields of a `Secret` without a value, and `spec`, which it does not have (a list may hold other objects).
const FACTS: [&str; 7] = ["metadata", "kind", "type", "apiVersion", "immutable", "status", "spec"];

/// Whether a path starts at a field that holds no value. `kubectl apply` keeps the whole manifest in an annotation, so all
/// annotations together are no such field; a single one is, unless it is that one.
fn is_fact(path: &str) -> bool {
    // (A bracket at the end chooses among objects, or names a field.)
    let names: Vec<&str> = identifiers(path).skip_while(|i| *i == "items").collect();
    let manifest = path.contains("last-applied") || (names.contains(&"annotations") && names.last() == Some(&"annotations"));
    names.first().is_some_and(|name| FACTS.contains(name)) && !manifest
}

/// The paths of a jsonpath without its strings, or of `NAME:PATH,…` (`custom-columns`), without their filters: `[?(…)]` chooses.
/// `None` when a filter has no end or there is no path.
fn paths(code: &str) -> Option<Vec<String>> {
    let mut out = vec![String::new()];
    let mut filter = 0;
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // `[?(@.type!='[')]`
            '\'' | '"' if filter > 0 => loop {
                match chars.next()? {
                    '\\' => drop(chars.next()),
                    end if end == c => break,
                    _ => {}
                }
            },
            '[' if filter > 0 || chars.peek() == Some(&'?') => filter += 1,
            ']' if filter > 0 => filter -= 1,
            _ if filter > 0 => {}
            '{' | '}' | ',' | ' ' | '\t' | '\n' => out.push(String::new()),
            c => out.last_mut().expect("never empty").push(c),
        }
    }
    let path = |p: String| p.split_once(':').map_or(p.clone(), |(_, path)| path.to_string());
    let words: Vec<String> = out.into_iter().map(path).filter(|p| !p.is_empty()).collect();
    // (`{range .items[*]}` goes through the objects and prints none.)
    let printed = |i: &usize| !matches!(words[*i].as_str(), "range" | "end") && !(*i > 0 && words[i - 1] == "range" && words[*i].starts_with(".items"));
    let printed: Vec<String> = (0..words.len()).filter(printed).map(|i| words[i].clone()).collect();
    (filter == 0 && !printed.is_empty()).then_some(printed)
}

/// The actions of a jsonpath (`{…}`) without their strings. Text outside the braces and strings in them (`{"\n"}`, `{' '}`) are
/// printed as they stand; a string in brackets is a key (`['data']`). An expression without braces is taken whole. `None` when it is
/// not certain where a string ends: one without its end, or a quote in the name of a field, where it is an ordinary character.
fn jsonpath_actions(e: &str) -> Option<String> {
    if !e.contains('{') {
        return Some(outside_quotes(e));
    }
    let mut out = String::new();
    let (mut inside, mut brackets) = (false, 0_i32);
    // Whether a new element of the action may begin here.
    let mut begins = false;
    let mut chars = e.chars();
    while let Some(c) = chars.next() {
        match c {
            '{' if !inside => {
                (inside, brackets, begins) = (true, 0, true);
                out.push(c);
            }
            _ if !inside => {}
            '"' | '\'' => {
                if brackets == 0 && !begins {
                    return None;
                }
                let mut string = String::new();
                loop {
                    match chars.next()? {
                        end if end == c => break,
                        s => string.push(s),
                    }
                    if string.ends_with('\\') {
                        string.extend(chars.next());
                    }
                }
                if c == '\'' && brackets > 0 {
                    out.extend(['\''].into_iter().chain(string.chars()).chain(['\'']));
                } else {
                    out.push(' ');
                }
            }
            c => {
                brackets += i32::from(c == '[') - i32::from(c == ']');
                inside = c != '}';
                begins = c.is_whitespace() || matches!(c, ']' | ',' | '@' | '$');
                out.push(c);
            }
        }
    }
    (!inside).then_some(out)
}

/// The actions of a Go template (`{{…}}`) without the comments. `}}` in a string is a part of the string. `None` when an action or
/// a string in it has no end.
fn template_actions(e: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = e;
    while let Some((_, action)) = rest.split_once("{{") {
        if action.trim_start_matches('-').trim_start().starts_with("/*") {
            rest = action.split_once("*/")?.1.split_once("}}")?.1;
            continue;
        }
        let mut at = 0;
        while !action[at..].starts_with("}}") {
            at = behind_go_string(action, at)?.unwrap_or(at + action[at..].chars().next()?.len_utf8());
        }
        out.push(&action[..at]);
        rest = &action[at + 2..];
    }
    Some(out)
}

/// The index behind the string of Go that starts at `e[at..]` (`"…"`, `` `…` ``, `'…'`), or `Some(None)` when none does; `None` when it
/// has no end.
fn behind_go_string(e: &str, at: usize) -> Option<Option<usize>> {
    let mut chars = e[at..].char_indices();
    let Some((_, quote)) = chars.next().filter(|(_, c)| matches!(c, '"' | '`' | '\'')) else { return Some(None) };
    loop {
        match chars.next()? {
            (_, '\\') if quote != '`' => drop(chars.next()),
            (i, c) if c == quote => return Some(Some(at + i + 1)),
            _ => {}
        }
    }
}

/// An action of a Go template with a blank for each string. (Its strings have ends: [`template_actions`].)
fn without_go_strings(action: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    while let Some(c) = action[at..].chars().next() {
        match behind_go_string(action, at).flatten() {
            Some(end) => {
                out.push(' ');
                at = end;
            }
            None => {
                out.push(c);
                at += c.len_utf8();
            }
        }
    }
    out
}

/// An action of a Go template in which a single annotation is written as a path: `index .metadata.annotations "KEY"`. The one that
/// holds the whole manifest stays as it is, and so does an action with an escape, which could spell it in another way, or with a string
/// of another kind.
fn annotations_by_key(action: &str) -> String {
    if action.contains(['\\', '`', '\'']) {
        return action.to_string();
    }
    let mut out = String::new();
    for (i, part) in action.split('"').enumerate() {
        let mut before = out.split_whitespace().rev();
        let single = i % 2 == 1
            && before.next().is_some_and(|path| path.ends_with(".annotations"))
            && before.next().is_some_and(|word| word.trim_start_matches(['(', '-']) == "index")
            && !part.is_empty()
            && !part.contains("last-applied");
        if single {
            out.truncate(out.trim_end().len());
            out.push_str(".key ");
        } else if i % 2 == 1 {
            out.extend(['"'].into_iter().chain(part.chars()).chain(['"']));
        } else {
            out.push_str(part);
        }
    }
    out
}

/// Whether every action of a Go template prints only facts about the object. `{{.}}` and a variable that is not known print all.
fn template_facts_only(e: &str) -> bool {
    let Some(actions) = template_actions(e) else { return false };
    // What `.` is in the blocks that are open, and the variables whose value is a fact.
    let mut dots = vec![false];
    let mut known: Vec<String> = Vec::new();
    for action in actions {
        let code = without_go_strings(&annotations_by_key(action)).replace(":=", " := ");
        let words: Vec<&str> = code.trim_matches(|c: char| c == '-' || c.is_whitespace()).split(|c: char| c.is_whitespace() || matches!(c, ',' | '|')).filter(|w| !w.is_empty()).collect();
        let first = words.first().copied().unwrap_or_default();
        if first == "end" {
            dots.pop();
            continue;
        }
        let block = matches!(first, "range" | "with" | "if");
        let here = dots.last().copied().unwrap_or(false);
        // `$a := VALUE`, `range $i, $x := LIST`: what stands before the mark is given a value there, and only the value is read.
        let (names, read) = match words.iter().position(|w| *w == ":=") {
            Some(at) => (words[..at].iter().filter(|w| w.starts_with('$')).copied().collect(), &words[at + 1..]),
            None => (Vec::new(), &words[..]),
        };
        let mut fact = true;
        for word in read.iter().skip_while(|w| **w == "else").map(|w| w.trim_matches(['(', ')'])) {
            let path = word.split_once('.').map_or("", |(_, path)| path);
            fact &= match word.chars().next() {
                None => true,
                Some('.') if word == "." => here,
                // `.name` in `{{with .metadata}}`; a `Secret` has no such field of its own.
                Some('.') => is_fact(path) || here || ((block || first == "len") && path == "items") || matches!(path, "name" | "namespace" | "labels" | "creationTimestamp" | "uid"),
                Some('$') if path.is_empty() => known.iter().any(|k| k == word),
                Some('$') => is_fact(path) || known.iter().any(|k| word.starts_with(&format!("{k}."))),
                Some(_) => true,
            };
        }
        if !fact {
            return false;
        }
        let source = !read.iter().any(|w| w.trim_matches('(') == ".items");
        known.retain(|k| !names.contains(&k.as_str()));
        if source {
            known.extend(names.iter().map(|w| w.to_string()));
        } else if let ("range", [index, _]) = (first, &names[..]) {
            // The number of the element; the other one is the element.
            known.push(index.to_string());
        }
        if block {
            dots.push(if first == "if" { here } else { source });
        } else if first == "else" {
            // The other branch of a `with` or a `range` has the object from outside.
            let outer = dots.len().checked_sub(2).is_some_and(|i| dots[i]);
            if let Some(dot) = dots.last_mut() {
                *dot = *dot && outer;
            }
        }
    }
    true
}

/// Whether every action of a Go template is one of these paths, or a word without one.
fn actions_name_only(e: &str, facts: &[&str]) -> bool {
    template_actions(e).is_some_and(|actions| {
        actions.into_iter().all(|action| {
            without_go_strings(action).split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '|' | ',')).filter(|w| w.contains(['.', '$'])).all(|word| {
                word.strip_prefix('.').is_some_and(|path| facts.iter().any(|fact| path == *fact || path.strip_prefix(fact).is_some_and(|rest| rest.starts_with('.'))))
            })
        })
    })
}

fn is_data(name: &str) -> bool {
    matches!(norm(name).as_str(), "data" | "stringdata")
}

/// The text of a jsonpath without its strings, in which `\"` is a character.
fn outside_quotes(e: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = e.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                chars.next();
            }
            '"' => {
                quoted = !quoted;
                out.push(' ');
            }
            c if !quoted => out.push(c),
            _ => {}
        }
    }
    out
}

/// What a `jq` or `yq` expression takes from a `Secret` or a list of them. Only what is known to leave no value is harmless: a path
/// that starts at another field than the values, text made of such paths, names and lengths ([`names_only`]). Whatever is not
/// understood here prints a value.
fn jq_reach(e: &str) -> Reach {
    if names_only(e) {
        return Reach::Names;
    }
    if reads_elsewhere(e) || too_complex(e) {
        return Reach::Value;
    }
    let mut reached = Reach::Whole;
    for stage in parts(e, "|") {
        // Behind a stage that left other fields only those are there; a value stays a value. (A text that is read as JSON again may
        // be a whole manifest.)
        match reached {
            Reach::Whole => reached = jq_stage(stage.trim()),
            Reach::Other if identifiers(stage).any(|i| i == "fromjson" || i == "from_json" || is_data(i)) => reached = Reach::Value,
            _ => {}
        }
    }
    reached
}

fn jq_stage(s: &str) -> Reach {
    // The branches of a stage are printed one after another, or joined.
    for mark in [",", "//", " + ", "+"] {
        let branches = parts(s, mark);
        if branches.len() > 1 {
            let reached: Vec<Reach> = branches.into_iter().map(|b| jq_reach(b.trim())).collect();
            return if reached.contains(&Reach::Value) || (mark != "," && reached.contains(&Reach::Whole)) {
                Reach::Value
            } else if reached.contains(&Reach::Whole) {
                Reach::Whole
            } else {
                Reach::Other
            };
        }
    }
    if let Some(inner) = enclosed(s, '(', ')').or_else(|| enclosed(s, '[', ']')).or_else(|| call(s, "map")) {
        return jq_reach(inner);
    }
    if let Some(fields) = enclosed(s, '{', '}') {
        // `{name: .metadata.name, type}`
        let mut reached: Vec<Reach> = Vec::new();
        for field in parts(fields, ",").into_iter().map(|field| parts(field, ":")) {
            let name = field[0].trim();
            reached.push(if field.len() > 1 { jq_reach(field[1].trim()) } else { jq_path(&format!(".{name}")) });
            // The name of a field may be computed: `{(.metadata.name): .type}`, `{"\(.type)": 1}`.
            if name.starts_with(['(', '"', '@']) && !matches!(jq_reach(name), Reach::Other | Reach::Names) {
                return Reach::Value;
            }
        }
        return if reached.contains(&Reach::Value) { Reach::Value } else if reached.contains(&Reach::Whole) { Reach::Whole } else { Reach::Other };
    }
    if s.starts_with('"') && s.ends_with('"') {
        // `"\(.metadata.name): \(.type)"`
        let harmless = interpolations(s).into_iter().all(|inserted| matches!(jq_reach(inserted), Reach::Other | Reach::Names));
        return if harmless { Reach::Other } else { Reach::Value };
    }
    if let Some(removed) = call(s, "del") {
        // The rest of the object stays.
        return if parts(removed, ",").into_iter().all(|path| jq_path(path.trim()) != Reach::Value || is_plain_path(path.trim())) { Reach::Whole } else { Reach::Value };
    }
    // The first and the last thing that an expression gives.
    if let Some(inner) = call(s, "first").or_else(|| call(s, "last")) {
        return jq_reach(inner);
    }
    if ["select", "sort_by", "unique_by", "group_by"].iter().any(|f| call(s, f).is_some()) || matches!(s, "first" | "last" | "reverse" | "unique") {
        return Reach::Whole;
    }
    if matches!(s, "@tsv" | "@csv" | "empty" | "") {
        return if s == "empty" { Reach::Other } else { Reach::Value };
    }
    jq_path(s)
}

/// The expressions in a string of `jq`: `"a \(X) b"`. The rest of the string when one has no end.
fn interpolations(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some((_, inner)) = rest.split_once("\\(") {
        let mut depth = 1;
        let end = inner.char_indices().find(|(_, c)| {
            depth += i32::from(*c == '(') - i32::from(*c == ')');
            depth == 0
        });
        let end = end.map_or(inner.len(), |(end, _)| end);
        out.push(&inner[..end]);
        // One inside this one is read with it.
        rest = &inner[end..];
    }
    out
}

/// `.a.b["c"][0].d?`
fn is_plain_path(s: &str) -> bool {
    s.starts_with('.') && !s.contains("..") && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '[' | ']' | '"' | '/' | '?' | '\'' | '\\'))
}

fn jq_path(s: &str) -> Reach {
    if !is_plain_path(s) || identifiers(s).any(is_data) {
        return Reach::Value;
    }
    let mut names = identifiers(s).skip_while(|i| *i == "items");
    match names.next() {
        // `.`, `.items`, `.items[0]`; `.[]` gives the values of the fields without their names.
        None if s.trim_end_matches('?') == "." || s.starts_with(".items") => Reach::Whole,
        None => Reach::Value,
        Some("metadata" | "kind" | "type" | "apiVersion" | "immutable" | "status") if is_fact(s) => Reach::Other,
        // `.[0].metadata` over a list; `.x.data` was a value above. Another field of a `Secret` does not exist.
        Some(_) => Reach::Value,
    }
}

/// `{{range $k, $v := .data}}{{$k}}{{end}}`: the usual way to list the names of the keys. The body may print the key and text,
/// nothing else.
fn template_names_only(e: &str) -> bool {
    let Some((head, rest)) = e.split_once(":=") else { return false };
    let Some((before, variables)) = head.rsplit_once("range") else { return false };
    let Some((key, _)) = variables.split_once(',') else { return false };
    let key = key.trim();
    let Some((source, body)) = rest.split_once("}}") else { return false };
    let action = |a: &str| {
        let words = without_go_strings(a);
        words.trim_matches(|c: char| c == '-' || c.is_whitespace()).split_whitespace().all(|w| w == key || matches!(w, "end" | "print" | "println" | "printf"))
    };
    let harmless = before.rsplit_once("{{").is_some_and(|(before, _)| !identifiers(before).any(is_data) && template_facts_only(before));
    identifiers(source).any(is_data) && harmless && key.starts_with('$') && template_actions(body).is_some_and(|actions| actions.into_iter().all(action))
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
            Form::Fields(names) => expression_form(e, names, false, true),
            Form::Named(names) => expression_form(e, names, false, true).map(|f| if matches!(f, Form::Fields(_)) { Form::Named(names) } else { f }),
            // (An object that a filter touched may have lost its `kind`.)
            Form::Object | Form::Fragment => match jq_reach(e) {
                Reach::Value => Some(Form::Bare),
                Reach::Whole => Some(Form::Fragment),
                Reach::Other | Reach::Names => None,
            },
            Form::Manifests => match jq_reach(e) {
                Reach::Other | Reach::Names => None,
                Reach::Whole => Some(Form::Fragment),
                // Most of the objects are no secrets (`.spec.template`): only the data, or what may be all of it, is one.
                Reach::Value if identifiers(e).any(is_data) || identifiers(e).any(|i| i.eq_ignore_ascii_case("secret")) || !identifiers(e).any(|i| !matches!(i, "items" | "select" | "to_entries" | "tostring" | "tojson")) => Some(Form::Bare),
                Reach::Value => Some(Form::Fragment),
            },
            Form::Values { named } => Some(if names_credential(e) && !names_only(e) { Form::Bare } else { Form::Values { named } }),
        };
        form.map(|form| Found { form, ..self })
    }

    /// What is left behind a filter that keeps whole lines (`grep`, `head`).
    pub(crate) fn lines(self, arguments: &str) -> Found {
        let form = match self.form {
            Form::Object | Form::Manifests => Form::Fragment,
            Form::Values { named } => Form::Values { named: named || names_credential(arguments) },
            f => f,
        };
        Found { form, ..self }
    }

    /// What is left behind a filter that changes lines (`awk`, `cut`, `base64 -d`) or a program that is not known.
    pub(crate) fn text(self, arguments: &str) -> Found {
        let form = match self.form {
            Form::Values { named } if !named && !names_credential(arguments) => Form::Values { named },
            Form::Manifests if !names_credential(arguments) && !identifiers(arguments).any(is_data) => Form::Fragment,
            _ => Form::Bare,
        };
        Found { form, ..self }
    }
}
