//! The collectors of an AWS account (job-iwj4.10): the exact commands against the project's own guard, the reader of the AWS
//! files, and the parsers with outputs recorded from the AWS CLI 2.44 and moto 5.2. All names, accounts and keys are fake.

mod common;

use common::*;
use partnerit_kb::aws::{self, Reach};
use partnerit_kb::{account_collectors, ParseResult, Value};

const REACH: Reach<'static> = Reach { profile: "shop-readonly", region: "eu-central-1" };

fn tags() -> Vec<(String, String)> {
    vec![("Project".into(), "shop-example".into()), ("Env".into(), "prod".into())]
}

fn every_command() -> Vec<Vec<String>> {
    vec![REACH.identity(), REACH.aliases(), REACH.eks_clusters(), REACH.eks_cluster("prod-eu"), REACH.resources(&tags()).unwrap()]
}

#[test]
fn every_command_only_reads_and_names_its_profile_and_region() {
    use partnerit_classify::guard::{assess_posix, Assessment, Context};
    for a in every_command() {
        let text = a.join(" ");
        let line = std::iter::once("aws".to_string()).chain(a.iter().map(|w| format!("'{}'", w.replace('\'', r"'\''")))).collect::<Vec<_>>().join(" ");
        assert_eq!(assess_posix(&line, Context::Interactive, false), Assessment::Pass, "{line}");
        assert_eq!(partnerit_secrets::command_secret(&line, partnerit_secrets::CommandShell::Posix).map(|s| s.rule), None, "{line}");
        // Only an operation that reads.
        assert!(a[1].starts_with("get-") || a[1].starts_with("list-") || a[1].starts_with("describe-"), "{text}");
        let options = ["--profile", "shop-readonly", "--region", "eu-central-1", "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt", "--cli-connect-timeout", "5", "--cli-read-timeout", "15"];
        assert!(a.windows(options.len()).any(|w| w == options), "{text}");
        for never in ["configure", "export-credentials", "sso", "get-token", "get-login-password", "--debug", "cache", "credentials"] {
            assert!(!text.contains(never), "{never} in {text}");
        }
        // Only named fields: `--query` on every command that returns an object of a service.
        assert!(a[1] == "get-caller-identity" || a[1] == "list-account-aliases" || a.iter().any(|w| w == "--query"), "{text}");
    }
    for c in account_collectors() {
        assert!(!c.command.contains("shop") && (c.command.starts_with("aws ") || c.command.starts_with("reads ")), "{}: {}", c.id, c.command);
    }
    // Without a tag the call returns every resource that has or had a tag; a tag that is no word cannot be written into the filter.
    assert!(REACH.resources(&[]).is_none());
    for bad in ["a,b", "a b", "a'b", "", "a=b", "--debug x"] {
        assert!(REACH.resources(&[("Project".into(), bad.into())]).is_none(), "{bad:?}");
        assert!(REACH.resources(&[(bad.into(), "x".into())]).is_none(), "{bad:?}");
    }
    // The tagging API takes at most 50 tag filters in one request (its API reference): more are asked in several requests.
    let tags = |n: usize| (0..n).map(|i| (format!("k{i}"), "v".to_string())).collect::<Vec<_>>();
    assert!(REACH.resources(&tags(50)).is_some());
    assert!(REACH.resources(&tags(51)).is_none());
    let chunks: Vec<usize> = aws::tag_chunks(&tags(120)).map(<[_]>::len).collect();
    assert_eq!(chunks, [50, 50, 20], "a scope of 120 tags is read in three requests");
}

const CONFIG: &str = "\
[default]
region = eu-central-1

[profile shop-sso]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = ShopReadOnly
region = eu-central-1

[sso-session corp]
sso_start_url = https://corp.example.test/start
sso_region = eu-central-1

[profile shop-role]
role_arn = arn:aws:iam::111122223333:role/ci/ShopDeploy
source_profile = shop-static
mfa_serial = arn:aws:iam::999988887777:mfa/FAKE-DEVICE
region = eu-west-1

[profile lab-instance]
credential_source = Ec2InstanceMetadata
region = eu-north-1
s3 =
  max_concurrent_requests = 20
  region = FAKE-NESTED

[profile helper]
credential_process = /opt/helper --token FAKE-HELPER-TOKEN
region = us-east-1

[profile shop-static]
aws_access_key_id = FAKEFAKEFAKEFAKEFAKE
aws_secret_access_key = fake-secret-fake-secret-fake-secret-12345
region = eu-central-1

[profile --debug]
region = eu-central-1

[profile two words]
region = eu-central-1

[profile bare]
output = json

[services extra]
dynamodb =
  endpoint_url = http://localhost:8000
";

#[test]
fn the_files_give_names_and_a_few_fields() {
    let credentials = vec!["default".to_string(), "from-credentials".to_string(), "--bad".to_string()];
    let (p, left_out) = aws::parse_config(CONFIG, &credentials);
    let get = |n: &str| p.iter().find(|p| p.name == n).unwrap_or_else(|| panic!("{n}"));
    let view = |n: &str| (get(n).login, get(n).region.as_deref(), get(n).account.as_deref(), get(n).role.as_deref());
    assert_eq!(view("default"), ("static", Some("eu-central-1"), None, None), "its keys are in the credentials file");
    assert_eq!(view("shop-sso"), ("sso", Some("eu-central-1"), Some("111122223333"), Some("ShopReadOnly")));
    assert_eq!(view("shop-role"), ("role", Some("eu-west-1"), Some("111122223333"), Some("ShopDeploy")));
    assert_eq!(view("lab-instance"), ("instance", Some("eu-north-1"), None, None));
    assert_eq!(view("helper"), ("process", Some("us-east-1"), None, None));
    assert_eq!(view("shop-static"), ("static", Some("eu-central-1"), None, None));
    assert_eq!(view("from-credentials"), ("static", None, None, None));
    assert_eq!(view("bare"), ("unknown", None, None, None));
    assert_eq!(left_out, 3, "a name with a dash in front, one with a space, and one in the credentials file");
    assert!(p.iter().all(|p| p.name != "--debug" && p.name != "two words" && p.name != "corp" && p.name != "extra"));
    // Of the secrets in the file nothing is kept: not the keys, not the helper, not the device, not the nested region.
    let kept = format!("{p:?}");
    for never in ["FAKEFAKE", "fake-secret", "FAKE-HELPER", "/opt/helper", "FAKE-DEVICE", "999988887777", "FAKE-NESTED", "corp.example"] {
        assert!(!kept.contains(never), "{never}");
    }
    // Only the keys that are looked at, and only a value of the right form.
    let (p, _) = aws::parse_config("[profile a]\nregion = not a region\nsso_account_id = 12345\nsso_role_name = bad name\nrole_arn = arn:aws:iam::1:role/x\n", &[]);
    assert_eq!((p[0].region.clone(), p[0].account.clone(), p[0].role.clone(), p[0].login), (None, None, None, "role"));
    assert_eq!(aws::parse_config("", &[]), (vec![], 0));
    assert_eq!(aws::credential_sections("[shop-static]\n").as_deref(), Some("shop-static"));
    assert_eq!(aws::credential_sections("aws_secret_access_key = fake"), None);
    assert_eq!(aws::credential_sections("[ ]"), None);
    let token = fake_token();
    let (p, left_out) = aws::parse_config(&format!("[profile {token}]\nregion = eu-central-1\n"), &[]);
    assert_eq!((p.len(), left_out), (0, 1), "a profile name that looks like a secret is not shown");
}

const IDENTITY: &str = r#"{"UserId":"AROAFAKEFAKEFAKEFAKE:alice@example.test","Account":"111122223333","Arn":"arn:aws:sts::111122223333:assumed-role/ShopReadOnly/alice@example.test"}"#;

#[test]
fn the_identity_is_the_account_and_the_role_without_its_session() {
    let i = aws::parse_identity(IDENTITY).unwrap();
    assert_eq!((i.account.as_str(), i.partition.as_str(), i.identity.as_str()), ("111122223333", "aws", "assumed-role/ShopReadOnly"));
    let user = aws::parse_identity(r#"{"UserId":"AIDAFAKEFAKEFAKE","Account":"111122223333","Arn":"arn:aws-cn:iam::111122223333:user/dev/alice"}"#).unwrap();
    assert_eq!((user.partition.as_str(), user.identity.as_str()), ("aws-cn", "user/alice"));
    assert_eq!(aws::parse_identity(r#"{"UserId":"x","Account":"111122223333","Arn":"arn:aws:iam::111122223333:root"}"#).unwrap().identity, "root");
    for bad in ["", "not json", r#"{"Account":"1","Arn":"arn:aws:iam::1:root"}"#, r#"{"Account":"111122223333","Arn":"arn:aws:iam::999988887777:root"}"#, r#"{"Account":"111122223333","Arn":"arn:evil:iam::111122223333:root"}"#, r#"{"Account":"111122223333","Arn":"arn:aws:sts::111122223333:something/else"}"#] {
        assert_eq!(aws::parse_identity(bad), None, "{bad}");
    }
    assert!(!format!("{i:?}").contains("alice") && !format!("{i:?}").contains("AROA"), "neither the session nor the user id is kept");
    assert_eq!(aws::parse_alias(r#"{"AccountAliases":["shop-prod"]}"#).as_deref(), Some("shop-prod"));
    for bad in [r#"{"AccountAliases":[]}"#, r#"{"AccountAliases":["Shop Prod"]}"#, "", r#"{"AccountAliases":["x"]}"#] {
        assert_eq!(aws::parse_alias(bad), None, "{bad}");
    }
    let r = aws::identity_facts(&i, Some("shop-prod"));
    assert!(r.complete);
    assert_eq!(r.facts.iter().map(|f| (f.key.as_str(), f.value.display())).collect::<Vec<_>>(), [("cloud.account", "111122223333".into()), ("cloud.partition", "aws".into()), ("cloud.alias", "shop-prod".into())]);
    assert_eq!(aws::identity_facts(&i, None).facts.len(), 2);
}

fn keys(r: &ParseResult) -> Vec<&str> {
    r.facts.iter().map(|f| f.key.as_str()).collect()
}

fn value<'a>(r: &'a ParseResult, key: &str) -> Option<&'a Value> {
    r.facts.iter().find(|f| f.key == key).map(|f| &f.value)
}

#[test]
fn eks_clusters_keep_the_version_and_the_endpoint() {
    assert_eq!(aws::parse_eks_names(r#"{"names":["prod-eu","lab"],"next":null}"#), Some((vec!["prod-eu".into(), "lab".into()], false)));
    assert_eq!(aws::parse_eks_names(r#"{"names":["a"],"next":"eyJ0b2tlbiJ9"}"#), Some((vec!["a".into()], true)), "more than were asked for");
    assert_eq!(aws::parse_eks_names(r#"{"names":["evil name","ok"],"next":null}"#).unwrap().0, vec!["ok".to_string()]);
    assert_eq!(aws::parse_eks_names(""), None);
    let out = r#"{"arn":"arn:aws:eks:eu-central-1:111122223333:cluster/prod-eu","version":"1.37","endpoint":"https://ABCDEF0123456789.gr7.eu-central-1.eks.amazonaws.com","created":"2026-11-20T10:11:12.000000+00:00"}"#;
    let c = aws::parse_eks_cluster("prod-eu", out).unwrap();
    assert_eq!(c.arn, "arn:aws:eks:eu-central-1::cluster/prod-eu", "the account is a fact of its own");
    assert_eq!((c.version.as_deref(), c.endpoint.as_deref(), c.created.as_deref()), (Some("1.37"), Some("abcdef0123456789.gr7.eu-central-1.eks.amazonaws.com:443"), Some("2026-11-20")));
    assert_eq!(aws::parse_eks_cluster("x", r#"{"arn":"not an arn"}"#), None);
    let r = aws::eks_facts("eu-central-1", &[c.clone()], true);
    assert!(r.complete);
    assert_eq!(keys(&r), ["region[eu-central-1].resource[eks:cluster/prod-eu].arn", "region[eu-central-1].resource[eks:cluster/prod-eu].version", "region[eu-central-1].resource[eks:cluster/prod-eu].endpoint", "region[eu-central-1].resource[eks:cluster/prod-eu].created"]);
    assert!(!aws::eks_facts("eu-central-1", &[c], false).complete);
    let l = aws::eks_link_facts("111122223333", "11111111-2222-4333-8444-555555555555", "eu-central-1", "prod-eu");
    assert_eq!(keys(&l), ["k8s.cloud.account", "k8s.cloud.record", "k8s.cloud.cluster", "k8s.cloud.region"]);
}

#[test]
fn resources_are_named_without_their_account() {
    for (arn, name, short) in [
        ("arn:aws:rds:eu-central-1:111122223333:db:shop-main", "rds:db/shop-main", "arn:aws:rds:eu-central-1::db:shop-main"),
        ("arn:aws:s3:::shop-assets-example", "s3:shop-assets-example", "arn:aws:s3:::shop-assets-example"),
        ("arn:aws:ec2:eu-central-1:111122223333:instance/i-0123456789abcdef0", "ec2:instance/i-0123456789abcdef0", "arn:aws:ec2:eu-central-1::instance/i-0123456789abcdef0"),
        ("arn:aws:lambda:eu-central-1:111122223333:function:report:live", "lambda:function/report:live", "arn:aws:lambda:eu-central-1::function:report:live"),
    ] {
        assert_eq!(aws::resource_name(arn).as_deref(), Some(name), "{arn}");
        assert_eq!(aws::without_account(arn).map(|(_, a)| a).as_deref(), Some(short), "{arn}");
    }
    for bad in ["", "arn:aws:s3", "arn:evil:s3:::x", "arn:aws:s3:::two words", "arn:aws:s3:::a]b", "arn:aws:rds:eu-central-1:1:db:x"] {
        assert_eq!(aws::without_account(bad), None, "{bad}");
    }
    assert_eq!(aws::parse_arns(r#"{"arns":["arn:aws:s3:::a"],"next":null}"#), Some((vec!["arn:aws:s3:::a".into()], false)));
    assert_eq!(aws::parse_arns(r#"{"arns":[],"next":"x"}"#), Some((vec![], true)));
    assert_eq!(aws::parse_arns("[]"), None);
}

#[test]
fn what_a_system_sees_of_a_region_needs_its_tags() {
    let mut a = aws::RegionRead { region: "eu-central-1".into(), complete: true, ..Default::default() };
    a.add(&["arn:aws:s3:::shop-assets-example".into(), "arn:aws:rds:eu-central-1:111122223333:db:shop-main".into()], &tags());
    a.add(&["arn:aws:s3:::shop-assets-example".into()], &[("Team".into(), "web".into())]);
    let r = aws::resource_facts(&[a.clone()], vec![]);
    assert!(r.complete);
    assert_eq!(value(&r, "region[eu-central-1].resource[s3:shop-assets-example]"), Some(&Value::text("arn:aws:s3:::shop-assets-example")));
    assert_eq!(value(&r, "region[eu-central-1].resource[s3:shop-assets-example].tags"), Some(&Value::List(vec!["Env=prod".into(), "Project=shop-example".into(), "Team=web".into()])), "the tags of every filter that found it");
    assert_eq!(value(&r, "region[eu-central-1].resource[rds:db/shop-main].tags"), Some(&Value::List(vec!["Env=prod".into(), "Project=shop-example".into()])));
    // The filter of the scope (crates/kb/src/scope.rs) shows a resource only when every tag of the scope is in that list.
    let incomplete = aws::resource_facts(&[aws::RegionRead { complete: false, ..a }], vec![]);
    assert!(!incomplete.complete);
    // Past the limit the rest is left out, and the run says it is not complete.
    let mut big = aws::RegionRead { region: "eu-central-1".into(), complete: true, ..Default::default() };
    big.add(&(0..150).map(|i| format!("arn:aws:s3:::bucket-{i:03}")).collect::<Vec<_>>(), &tags());
    let r = aws::resource_facts(&[big], vec![]);
    assert!(!r.complete && r.facts.len() == 2 * aws::MAX_RESOURCES);
}
