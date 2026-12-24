//! The collectors of a Google Cloud project (job-ip5j): the exact commands against the project's own guard, the reader of the
//! gcloud configurations, and the parsers with outputs shaped as the Google Cloud CLI prints them. All names, ids and numbers
//! are fake.

mod common;

use partnerit_kb::gcp::{self, Reach};
use partnerit_kb::{account_collector, ParseResult, Value};
use std::collections::BTreeSet;

const PROJECT: &str = "shop-example-123";
const REACH: Reach<'static> = Reach { project: PROJECT };

fn labels() -> Vec<(String, String)> {
    vec![("project".into(), "shop-example".into()), ("env".into(), "prod".into())]
}

fn every_command() -> Vec<Vec<String>> {
    vec![REACH.describe(), REACH.clusters(), REACH.instances(&labels()).unwrap()]
}

#[test]
fn every_command_only_reads_and_names_its_project() {
    use partnerit_classify::guard::{assess_posix, Assessment, Context};
    for a in every_command() {
        let text = a.join(" ");
        let line = std::iter::once("gcloud".to_string()).chain(a.iter().map(|w| format!("'{}'", w.replace('\'', r"'\''")))).collect::<Vec<_>>().join(" ");
        assert_eq!(assess_posix(&line, Context::Interactive, false), Assessment::Pass, "{line}");
        assert_eq!(partnerit_secrets::command_secret(&line, partnerit_secrets::CommandShell::Posix).map(|s| s.rule), None, "{line}");
        // Only an operation that reads.
        assert!(matches!((a[0].as_str(), a[1].as_str(), a[2].as_str()), ("projects", "describe", _) | ("container", "clusters", "list") | ("compute", "instances", "list")), "{text}");
        // The project is named: the argument of `describe`, the option of the others.
        assert!(a.windows(2).any(|w| w == ["--project", PROJECT]) || a[..4] == ["projects", "describe", PROJECT, "--format"], "{text}");
        assert!(a.iter().any(|w| w == "--quiet"), "no prompt: {text}");
        for never in ["auth", "login", "print-access-token", "impersonate-service-account", "--impersonate-service-account", "config", "set", "delete", "components", "ssh", "--verbosity=debug", "--log-http"] {
            assert!(!text.split(' ').any(|w| w == never), "{never} in {text}");
        }
        // Only named fields: a projection on every command that returns objects of a service.
        let format = a.windows(2).find(|w| w[0] == "--format").map(|w| w[1].clone()).unwrap();
        assert!(format.starts_with("json(") && format.ends_with(')'), "{text}");
    }
    for c in gcp::account_collectors() {
        assert!(!c.command.contains("shop") && (c.command.starts_with("gcloud ") || c.command.starts_with("reads ")), "{}: {}", c.id, c.command);
        assert_eq!(account_collector(c.id).map(|d| d.id), Some(c.id), "the limits of a collector are found by its id, whatever the provider");
    }
    assert!(account_collector("aws.eks").is_some() && account_collector("azure.aks").is_some() && account_collector("nope").is_none());
}

#[test]
fn a_filter_is_written_only_when_it_is_safe_and_narrows() {
    // Without a filter the call lists every instance of the project.
    assert!(REACH.instances(&[]).is_none());
    for bad in ["a,b", "a b", "a'b", "", "a=b", "x\"y", "A", "a]", "a AND b"] {
        assert!(REACH.instances(&[("project".into(), bad.into())]).is_none(), "{bad:?}");
        assert!(REACH.instances(&[(bad.into(), "x".into())]).is_none(), "{bad:?}");
    }
    let q = REACH.instances(&labels()).unwrap();
    assert!(q.windows(2).any(|w| w == ["--filter", "labels.project=shop-example AND labels.env=prod"]), "{q:?}");
    assert!(q.windows(2).any(|w| w == ["--limit", "101"]), "one more than is kept");
    assert!(REACH.clusters().windows(2).any(|w| w == ["--limit", "51"]));
    assert!(gcp::filter_word("cost-center_1") && !gcp::filter_word("Cost") && !gcp::filter_word(&"a".repeat(64)));
    // Names that cannot be taken for an option or a path.
    assert!(gcp::project_id("shop-example-123") && gcp::project_id("example.com:shop-app") && !gcp::project_id("-debug") && !gcp::project_id("12345678") && !gcp::project_id("short") && !gcp::project_id("a b c d e f g") && !gcp::project_id("shop-"));
    assert!(gcp::region_name("europe-west1") && gcp::region_name("northamerica-northeast2") && !gcp::region_name("europe-west1-b") && !gcp::region_name("global") && !gcp::region_name("eu-central-1x"));
    assert!(gcp::zone_name("europe-west1-b") && !gcp::zone_name("europe-west1") && !gcp::zone_name("europe-west1-bb"));
    assert_eq!((gcp::region_of("europe-west1-b").as_deref(), gcp::region_of("europe-west1").as_deref(), gcp::region_of("global")), (Some("europe-west1"), Some("europe-west1"), None));
}

/// A configuration as the CLI writes it, with an account that must not be kept.
const CONFIG: &str = "[core]\naccount = alice@example.test\nproject = shop-example-123\ndisable_usage_reporting = False\n\n[compute]\nzone = europe-west1-b\nregion = europe-west1\n\n[auth]\nimpersonate_service_account = FAKE-IMPERSONATE@example.test\naccess_token_file = /home/alice/FAKE-TOKEN-FILE\n";

#[test]
fn a_configuration_gives_four_keys_and_the_kind_of_its_account() {
    let c = gcp::parse_configuration(CONFIG);
    assert_eq!((c.project.as_deref(), c.region.as_deref(), c.zone.as_deref(), c.login), (Some("shop-example-123"), Some("europe-west1"), Some("europe-west1-b"), "user"));
    let kept = format!("{c:?}");
    for never in ["alice", "FAKE-IMPERSONATE", "FAKE-TOKEN-FILE", "disable_usage"] {
        assert!(!kept.contains(never), "{never}");
    }
    let sa = gcp::parse_configuration("[core]\naccount = ci@shop-example-123.iam.gserviceaccount.com\nproject = lab-example-456\n");
    assert_eq!((sa.login, sa.project.as_deref()), ("service_principal", Some("lab-example-456")));
    // A value that has another form is dropped; a key of another section is not a key of the core.
    let odd = gcp::parse_configuration("\u{feff}[core]\nproject = --debug\n[other]\nproject = shop-example-123\n[compute]\nzone = nowhere\nregion = europe-west1\n");
    assert_eq!((odd.project, odd.zone, odd.region.as_deref(), odd.login), (None, None, Some("europe-west1"), "unknown"));
    assert_eq!(gcp::parse_configuration("").project, None);
}

#[test]
fn projects_are_named_by_id_with_the_configurations_that_name_them() {
    let files = vec![
        ("prod".to_string(), CONFIG.to_string()),
        ("default".to_string(), "[core]\nproject = lab-example-456\naccount = alice@example.test\n".to_string()),
        ("admin".to_string(), CONFIG.replace("alice@example.test", "ci@x.iam.gserviceaccount.com")),
        ("empty".to_string(), "[core]\n".to_string()),
        ("Bad Name".to_string(), CONFIG.to_string()),
    ];
    let (list, left_out) = gcp::projects_of(&files, "default");
    assert_eq!(left_out, 1, "a configuration whose name has no usable form");
    let view = |i: usize| (list[i].id.as_str(), list[i].configurations.clone(), list[i].default, list[i].region.as_deref(), list[i].login);
    assert_eq!(list.len(), 2, "a project that two configurations name is one");
    assert_eq!(view(0), ("lab-example-456", vec!["default".to_string()], true, None, "user"), "the project of the active configuration comes first");
    assert_eq!(view(1), ("shop-example-123", vec!["admin".to_string(), "prod".to_string()], false, Some("europe-west1"), "service_principal"));
    // Without a configuration of the active name nothing is the default.
    assert!(gcp::projects_of(&files, "missing").0.iter().all(|p| !p.default));
}

const DESCRIBE: &str = r#"{"projectId":"shop-example-123","projectNumber":"123456789012","name":"Shop Production","lifecycleState":"ACTIVE"}"#;

#[test]
fn the_identity_is_the_project_and_its_number() {
    let i = gcp::parse_identity(DESCRIBE, PROJECT).unwrap();
    assert_eq!((i.project.as_str(), i.number.as_str(), i.partition, i.label.as_deref(), i.state.as_deref()), (PROJECT, "123456789012", "gcp", Some("Shop Production"), Some("ACTIVE")));
    assert_eq!(gcp::parse_identity(DESCRIBE, "lab-example-456"), None, "another project than the one asked");
    for bad in ["", "not json", r#"{"projectId":"shop-example-123"}"#, r#"{"projectId":"shop-example-123","projectNumber":"12x"}"#] {
        assert_eq!(gcp::parse_identity(bad, PROJECT), None, "{bad}");
    }
    assert_eq!(gcp::parse_identity(&DESCRIBE.replace("\"123456789012\"", "123456789012"), PROJECT).map(|i| i.number), Some("123456789012".into()), "a number that is printed as a number");
    let r = gcp::identity_facts(&i);
    assert!(r.complete);
    assert_eq!(r.facts.iter().map(|f| (f.key.as_str(), f.value.display())).collect::<Vec<_>>(), [("cloud.account", "123456789012".into()), ("cloud.partition", "gcp".into()), ("cloud.alias", PROJECT.into())]);
    // The fingerprint of the account is its number: the registry takes a Google Cloud account by it.
    assert!(partnerit_systems::AccountEvidence::new(partnerit_systems::Provider::Gcp, "gcp", "123456789012").is_ok());
}

fn keys(r: &ParseResult) -> Vec<&str> {
    r.facts.iter().map(|f| f.key.as_str()).collect()
}

fn value<'a>(r: &'a ParseResult, key: &str) -> Option<&'a Value> {
    r.facts.iter().find(|f| f.key == key).map(|f| &f.value)
}

/// The projection may print a nested key as a nested object, or flat; both are read.
const GKE: &str = r#"[{"name":"prod-gke","location":"europe-west1","currentMasterVersion":"1.37.2-gke.100","endpoint":"34.0.0.10","createTime":"2026-11-20T10:11:12+00:00","resourceLabels":{"project":"shop-example","env":"prod","owner-email":"Alice Smith"},"masterAuth":{"password":"FAKE-LEGACY-PASSWORD"}},
{"name":"zonal-gke","location":"us-central1-a","currentMasterVersion":"1.36.0-gke.1","privateClusterConfig":{"privateEndpoint":"10.0.0.2"},"resourceLabels":{"env":"lab"}},
{"name":"flat-gke","location":"europe-west1","endpoint":"34.0.0.11","privateClusterConfig.privateEndpoint":"10.0.0.3"},
{"name":"evil name","location":"europe-west1"},{"name":"nowhere","location":"global"}]"#;

#[test]
fn gke_clusters_keep_the_version_both_addresses_and_only_the_labels_that_are_asked_for() {
    let (clusters, more) = gcp::parse_gke(GKE).unwrap();
    assert!(!more);
    assert_eq!(clusters.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["prod-gke", "zonal-gke", "flat-gke"], "a name or a location that has another form is left out");
    let c = &clusters[0];
    assert_eq!((c.location.as_str(), c.version.as_deref(), c.endpoint.as_deref(), c.created.as_deref()), ("europe-west1", Some("1.37.2-gke.100"), Some("34.0.0.10:443"), Some("2026-11-20")));
    assert_eq!((clusters[1].endpoint.clone(), clusters[1].private_endpoint.as_deref(), clusters[1].region().as_deref()), (None, Some("10.0.0.2:443"), Some("us-central1")), "a zonal cluster is filed under its region");
    assert_eq!(clusters[2].private_endpoint.as_deref(), Some("10.0.0.3:443"));
    assert_eq!(gcp::parse_gke("{}"), None);
    let wanted: Vec<BTreeSet<String>> = vec![["project=shop-example".to_string(), "env=prod".to_string()].into(), ["env=lab".to_string()].into(), BTreeSet::new()];
    let r = gcp::gke_facts(&clusters, &wanted, true);
    assert!(r.complete);
    assert_eq!(&keys(&r)[..5], ["region[europe-west1].resource[gke:cluster/prod-gke].location", "region[europe-west1].resource[gke:cluster/prod-gke].version", "region[europe-west1].resource[gke:cluster/prod-gke].endpoint", "region[europe-west1].resource[gke:cluster/prod-gke].created", "region[europe-west1].resource[gke:cluster/prod-gke].tags"]);
    assert_eq!(value(&r, "region[europe-west1].resource[gke:cluster/prod-gke].tags"), Some(&Value::List(vec!["env=prod".into(), "project=shop-example".into()])), "only the labels a system asked for");
    assert_eq!(value(&r, "region[us-central1].resource[gke:cluster/zonal-gke].tags"), Some(&Value::List(vec!["env=lab".into()])));
    assert!(value(&r, "region[europe-west1].resource[gke:cluster/flat-gke].tags").is_none(), "a cluster that has none of the asked labels has no tags to show");
    assert_eq!(value(&r, "region[us-central1].resource[gke:cluster/zonal-gke].location"), Some(&Value::text("us-central1-a")), "the exact location is kept");
    assert_eq!(value(&r, "region[us-central1].resource[gke:cluster/zonal-gke].endpoint"), Some(&Value::text("10.0.0.2:443")), "the private address stands when there is no public one");
    let shown = format!("{r:?}");
    for never in ["FAKE-LEGACY-PASSWORD", "Alice", "owner-email"] {
        assert!(!shown.contains(never), "{never}");
    }
    assert!(!gcp::gke_facts(&clusters, &wanted, false).complete);
    let big = format!("[{}]", (0..60).map(|i| format!(r#"{{"name":"c{i}","location":"europe-west1"}}"#)).collect::<Vec<_>>().join(","));
    let (list, more) = gcp::parse_gke(&big).unwrap();
    assert!(more && list.len() == gcp::MAX_GKE);
    let l = gcp::gke_link_facts("123456789012", "11111111-2222-4333-8444-999999999999", "europe-west1", "prod-gke");
    assert_eq!(keys(&l), ["k8s.cloud.account", "k8s.cloud.record", "k8s.cloud.cluster", "k8s.cloud.region", "k8s.cloud.service"]);
    assert_eq!(value(&l, "k8s.cloud.service"), Some(&Value::text("gke")));
}

const INSTANCES: &str = r#"[{"name":"web-1","zone":"https://www.googleapis.com/compute/v1/projects/shop-example-123/zones/europe-west1-b","tags":{"items":["http-server","allow-iap"],"fingerprint":"FAKE"},"labels":{"project":"shop-example","env":"prod","team-email":"alice@example.test"}},
{"name":"web-2","zone":"europe-west1-c","tags":{"items":["bad tag"]}},
{"name":"db-1","zone":"europe-west3-a"},
{"name":"bad name","zone":"europe-west1-b"},{"name":"no-zone"}]"#;

#[test]
fn instances_are_named_with_their_zone_and_keep_network_tags_not_labels() {
    let (items, more) = gcp::parse_instances(INSTANCES).unwrap();
    assert!(!more);
    assert_eq!(items.iter().map(|i| (i.name.as_str(), i.zone.as_str(), i.network_tags.len())).collect::<Vec<_>>(), [("web-1", "europe-west1-b", 2), ("web-2", "europe-west1-c", 0), ("db-1", "europe-west3-a", 0)]);
    assert_eq!(gcp::parse_instances("{}"), None);
    let mut reads = std::collections::BTreeMap::new();
    gcp::add_instances(&mut reads, &items[..2], &labels(), true);
    gcp::add_instances(&mut reads, &items[..1], &[("team".into(), "web".into())], true);
    gcp::add_instances(&mut reads, &items[2..], &[("env".into(), "lab".into())], false);
    let reads: Vec<_> = reads.into_values().collect();
    let r = gcp::instance_facts(&reads);
    assert!(!r.complete, "one region was not read completely");
    assert_eq!(value(&r, "region[europe-west1].resource[compute:instances/europe-west1-b/web-1]"), Some(&Value::text("zones/europe-west1-b/instances/web-1")));
    assert_eq!(value(&r, "region[europe-west1].resource[compute:instances/europe-west1-b/web-1].tags"), Some(&Value::List(vec!["env=prod".into(), "project=shop-example".into(), "team=web".into()])), "the labels of every filter that found it");
    assert_eq!(value(&r, "region[europe-west1].resource[compute:instances/europe-west1-b/web-1].network_tags"), Some(&Value::List(vec!["allow-iap".into(), "http-server".into()])));
    assert!(value(&r, "region[europe-west1].resource[compute:instances/europe-west1-c/web-2].network_tags").is_none());
    assert!(value(&r, "region[europe-west3].resource[compute:instances/europe-west3-a/db-1].tags").is_some(), "an instance is filed under the region of its zone");
    let shown = format!("{r:?}");
    for never in ["alice", "team-email", "FAKE"] {
        assert!(!shown.contains(never), "{never}");
    }
    // Past the limit the rest is left out, and the run says it is not complete.
    let big: Vec<gcp::Instance> = (0..150).map(|i| gcp::Instance { name: format!("vm-{i:03}"), zone: "europe-west1-b".into(), network_tags: BTreeSet::new() }).collect();
    let mut many = std::collections::BTreeMap::new();
    gcp::add_instances(&mut many, &big, &labels(), true);
    let r = gcp::instance_facts(&many.into_values().collect::<Vec<_>>());
    assert!(!r.complete && r.facts.len() == 2 * gcp::MAX_ITEMS);
}

/// Private addresses repeat between networks: such a cluster is recognised by its certificate authority as well.
#[test]
fn a_private_address_alone_makes_no_cluster_of_a_project() {
    use base64::Engine as _;
    let pem = |body: &str| base64::engine::general_purpose::STANDARD.encode(format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"));
    let list = |ca: &str| gcp::parse_gke(&format!(r#"[{{"name":"p","location":"europe-west1","privateClusterConfig":{{"privateEndpoint":"10.0.0.2"}},"masterAuth":{{"clusterCaCertificate":"{ca}"}}}}]"#)).unwrap().0.remove(0);
    let own = list(&pem("ZmFrZS1h"));
    let dir = tempfile::tempdir().unwrap();
    let registry = partnerit_systems::Registry::open(dir.path()).unwrap();
    let evidence = partnerit_systems::ClusterEvidence::new("https://10.0.0.2:443", Some("aaaaaaaa-0000-4000-8000-000000000001"), own.authority.as_deref()).unwrap();
    let partnerit_systems::ClusterAddition::Created(h) = registry.add_cluster(&evidence, "p", None, None).unwrap() else { panic!("not created") };
    assert!(own.is(&h) && !list(&pem("ZmFrZS1i")).is(&h) && !list("").is(&h));
}
