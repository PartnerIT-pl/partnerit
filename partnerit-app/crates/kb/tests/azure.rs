//! The collectors of an Azure subscription (job-n7uc): the exact commands against the project's own guard, the reader of the
//! Azure CLI's profile file, and the parsers with outputs shaped as the Azure CLI 2.x prints them. All names, ids and keys
//! are fake.

mod common;

use partnerit_kb::azure::{self, Reach};
use partnerit_kb::{account_collector, ParseResult, PlacementScope, Value};
use partnerit_systems::{Provider, RecordKind};

const SUB: &str = "11111111-2222-4333-8444-555555555555";
const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const REACH: Reach<'static> = Reach { subscription: SUB };

fn tags() -> Vec<(String, String)> {
    vec![("Project".into(), "shop-example".into()), ("Env".into(), "prod".into())]
}

fn every_command() -> Vec<Vec<String>> {
    vec![
        REACH.account(),
        REACH.probe(),
        REACH.groups(None, &[]).unwrap(),
        REACH.groups(Some("rg-shop-prod"), &tags()).unwrap(),
        REACH.aks_clusters(),
        REACH.resources(None, &tags()).unwrap(),
        REACH.resources(Some("rg-shop-prod"), &[]).unwrap(),
    ]
}

#[test]
fn every_command_only_reads_and_names_its_subscription() {
    use partnerit_classify::guard::{assess_posix, Assessment, Context};
    for a in every_command() {
        let text = a.join(" ");
        let line = std::iter::once("az".to_string()).chain(a.iter().map(|w| format!("'{}'", w.replace('\'', r"'\''")))).collect::<Vec<_>>().join(" ");
        assert_eq!(assess_posix(&line, Context::Interactive, false), Assessment::Pass, "{line}");
        assert_eq!(partnerit_secrets::command_secret(&line, partnerit_secrets::CommandShell::Posix).map(|s| s.rule), None, "{line}");
        // Only an operation that reads.
        assert!(matches!((a[0].as_str(), a[1].as_str()), ("account", "show") | ("group", "list") | ("aks", "list") | ("resource", "list")), "{text}");
        let options = ["--subscription", SUB, "--output", "json", "--only-show-errors"];
        assert!(a.windows(options.len()).any(|w| w == options), "{text}");
        for never in ["login", "logout", "get-access-token", "account list", "rest", "--refresh", "--debug", "cache", "token", "credentials", "set", "delete"] {
            assert!(!text.split(' ').any(|w| w == never), "{never} in {text}");
        }
        // Only named fields: a projection on every command that returns objects of a service.
        assert!(a.iter().any(|w| w == "--query"), "{text}");
    }
    for c in azure::account_collectors() {
        assert!(!c.command.contains("shop") && (c.command.starts_with("az ") || c.command.starts_with("reads ")), "{}: {}", c.id, c.command);
        assert_eq!(account_collector(c.id).map(|d| d.id), Some(c.id), "the limits of a collector are found by its id, whatever the provider");
    }
    assert!(account_collector("aws.eks").is_some() && account_collector("nope").is_none());
}

#[test]
fn a_filter_is_written_only_when_it_is_safe_and_narrows() {
    // Without a filter the call lists every resource of the subscription.
    assert!(REACH.resources(None, &[]).is_none());
    for bad in ["a,b", "a b", "a'b", "", "a=b", "x\"y", "a]"] {
        assert!(REACH.resources(None, &[("Project".into(), bad.into())]).is_none(), "{bad:?}");
        assert!(REACH.resources(None, &[(bad.into(), "x".into())]).is_none(), "{bad:?}");
        assert!(REACH.groups(None, &[("Project".into(), bad.into())]).is_none(), "{bad:?}");
    }
    for bad in ["a b", "a/b", "", "x'y", "x.", "x`y", "x\"y"] {
        assert!(REACH.resources(Some(bad), &[]).is_none(), "{bad:?}");
        assert!(REACH.groups(Some(bad), &[]).is_none(), "{bad:?}");
    }
    // A group with parentheses is a legal name and can be asked for; one with a slash is not.
    assert!(REACH.resources(Some("rg-shop(1)"), &[]).is_some() && REACH.groups(Some("rg.shop_1"), &[]).is_some());
    let q = REACH.resources(Some("rg-shop-prod"), &tags()).unwrap();
    assert!(q.windows(2).any(|w| w == ["--resource-group", "rg-shop-prod"]));
    assert!(q.iter().any(|w| w == "[?tags.\"Project\"=='shop-example' && tags.\"Env\"=='prod'] | [0:101].{id: id, location: location}"), "{q:?}");
    assert!(REACH.groups(None, &[]).unwrap().iter().any(|w| w == "[0:101].{name: name, location: location}"));
    assert!(azure::filter_word("Cost.Center:a/b+c@d_e-f") && !azure::group_name("a/b"));
    // Azure lets a name begin with a dash: it stays one word with its option, so it is no option itself.
    let q = REACH.resources(Some("-debug"), &[]).unwrap();
    assert!(q.iter().any(|w| w == "--resource-group=-debug") && !q.iter().any(|w| w == "-debug"), "{q:?}");
}

#[test]
fn what_a_scope_may_name_a_collection_reads() {
    let id = |group: &str| format!("/subscriptions/{SUB}/resourceGroups/{group}/providers/Microsoft.Storage/storageAccounts/shopassets");
    for group in ["rg-shop", "Zażółć-gęślą", "группа_1", "資源グループ", "-x", "a(1).b", &"ł".repeat(90)] {
        let scope = PlacementScope { resource_groups: vec![group.into()], ..Default::default() };
        assert!(scope.checked_in(RecordKind::CloudAccount, Some(Provider::Azure)).is_ok(), "{group}");
        assert!(REACH.resources(Some(group), &[]).is_some() && REACH.groups(Some(group), &[]).is_some(), "{group}");
        assert_eq!(azure::group_of(&id(group)).as_deref(), Some(group));
        let short = azure::without_subscription(&id(group)).unwrap();
        assert_eq!(short, format!("/resourceGroups/{group}/providers/Microsoft.Storage/storageAccounts/shopassets"));
        assert_eq!(azure::group_of_fact(&short).as_deref(), Some(group));
        let (items, _) = azure::parse_items(&format!(r#"[{{"id":"{}","location":"westeurope"}},{{"name":"{group}","location":"westeurope"}}]"#, id(group)), SUB).unwrap();
        assert_eq!(items.len(), 2, "{group}");
        let mut reads = std::collections::BTreeMap::new();
        azure::add_items(&mut reads, &items[..1], &[], true);
        let r = azure::resource_facts(&reads.into_values().collect::<Vec<_>>(), Vec::new());
        assert!(r.unparsed.is_empty() && value(&r, "region[westeurope].resource[storage:storageAccounts/shopassets]") == Some(&Value::text(&short)), "{r:?}");
        let (aks, _) = azure::parse_aks(&format!(r#"[{{"name":"prod","group":"{group}","location":"westeurope"}}]"#)).unwrap();
        assert_eq!(aks[0].group, group);
    }
    for bad in ["", "a b", "x.", "a]b", &"ł".repeat(91)] {
        let scope = PlacementScope { resource_groups: vec![bad.into()], ..Default::default() };
        assert!(scope.checked_in(RecordKind::CloudAccount, Some(Provider::Azure)).is_err() && azure::group_of(&id(bad)).is_none(), "{bad:?}");
    }
}

const PROFILE: &str = "\u{feff}{\"installationId\":\"FAKE-INSTALL\",\"subscriptions\":[\
{\"id\":\"11111111-2222-4333-8444-555555555555\",\"name\":\"Shop Production\",\"state\":\"Enabled\",\"user\":{\"name\":\"alice@example.test\",\"type\":\"user\"},\"isDefault\":true,\"tenantId\":\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\",\"environmentName\":\"AzureCloud\",\"homeTenantId\":\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\",\"managedByTenants\":[]},\
{\"id\":\"11111111-2222-4333-8444-666666666666\",\"name\":\"Lab\",\"state\":\"Disabled\",\"user\":{\"name\":\"FAKE-APP-ID\",\"type\":\"servicePrincipal\"},\"isDefault\":false,\"tenantId\":\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\",\"environmentName\":\"AzureUSGovernment\"},\
{\"id\":\"not-a-uuid\",\"name\":\"Broken\"},\
{\"id\":\"11111111-2222-4333-8444-777777777777\",\"name\":\"--debug \\\"x\\\"\",\"tenantId\":\"bad\"},\
{\"id\":\"11111111-2222-4333-8444-555555555555\",\"name\":\"Duplicate\"}\
],\"accessToken\":\"FAKE-TOKEN-VALUE\"}";

#[test]
fn the_profile_file_gives_ids_and_a_few_fields() {
    let (list, left_out) = azure::parse_profile(PROFILE).expect("a byte order mark is skipped");
    assert_eq!(left_out, 1, "an id that is no UUID");
    let view = |i: usize| (list[i].id.as_str(), list[i].label.as_deref(), list[i].tenant.as_deref(), list[i].default, list[i].state.as_deref(), list[i].partition, list[i].login);
    assert_eq!(list.len(), 3, "the repeated id is read once");
    assert_eq!(view(0), (SUB, Some("Shop Production"), Some(TENANT), true, Some("Enabled"), "azure", "user"));
    assert_eq!(view(1), ("11111111-2222-4333-8444-666666666666", Some("Lab"), Some(TENANT), false, Some("Disabled"), "azure-us-gov", "service_principal"));
    assert_eq!((list[2].label.clone(), list[2].tenant.clone()), (None, None), "a name or a tenant that has another form is dropped");
    // Of the secrets and the personal data in the file nothing is kept.
    let kept = format!("{list:?}");
    for never in ["FAKE-TOKEN", "FAKE-INSTALL", "alice", "FAKE-APP-ID", "example.test"] {
        assert!(!kept.contains(never), "{never}");
    }
    assert!(azure::parse_profile("").is_none() && azure::parse_profile("[]").is_none() && azure::parse_profile("{}").is_none());
    assert_eq!(azure::parse_profile("{\"subscriptions\": []}"), Some((vec![], 0)));
    let token = common_fake_token();
    let (p, left) = azure::parse_profile(&format!("{{\"subscriptions\":[{{\"id\":\"{SUB}\",\"name\":\"{token}\"}}]}}")).unwrap();
    assert_eq!((p[0].label.clone(), left), (None, 0), "a name that looks like a secret is not shown");
}

fn common_fake_token() -> String {
    format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
}

const IDENTITY: &str = r#"{"id":"11111111-2222-4333-8444-555555555555","name":"Shop Production","tenant":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","state":"Enabled","cloud":"AzureCloud","login":"user"}"#;

#[test]
fn the_identity_is_the_subscription_and_its_tenant() {
    let i = azure::parse_identity(IDENTITY, SUB).unwrap();
    assert_eq!((i.subscription.as_str(), i.tenant.as_str(), i.partition, i.login, i.label.as_deref(), i.state.as_deref()), (SUB, TENANT, "azure", "user", Some("Shop Production"), Some("Enabled")));
    assert_eq!(azure::parse_identity(IDENTITY, "11111111-2222-4333-8444-666666666666"), None, "another subscription than the one asked");
    for bad in ["", "not json", r#"{"id":"x","tenant":"y"}"#, r#"{"id":"11111111-2222-4333-8444-555555555555","tenant":"bad"}"#] {
        assert_eq!(azure::parse_identity(bad, SUB), None, "{bad}");
    }
    assert_eq!((azure::parse_count("3\n"), azure::parse_count("x")), (Some(3), None));
    let r = azure::identity_facts(&i);
    assert!(r.complete);
    assert_eq!(r.facts.iter().map(|f| (f.key.as_str(), f.value.display())).collect::<Vec<_>>(), [("cloud.account", SUB.into()), ("cloud.partition", "azure".into()), ("cloud.tenant", TENANT.into()), ("cloud.alias", "Shop Production".into())]);
}

fn keys(r: &ParseResult) -> Vec<&str> {
    r.facts.iter().map(|f| f.key.as_str()).collect()
}

fn value<'a>(r: &'a ParseResult, key: &str) -> Option<&'a Value> {
    r.facts.iter().find(|f| f.key == key).map(|f| &f.value)
}

const AKS: &str = r#"[{"name":"prod-aks","group":"rg-shop-prod","location":"westeurope","version":"1.37.2","fqdn":"prod-aks-dns-0a1b2c3d.hcp.westeurope.azmk8s.io","private":null,"created":"2026-11-20T10:11:12.000000+00:00"},
{"name":"private-aks","group":"rg-lab","location":"uksouth","version":"1.36.0","fqdn":null,"private":"private-aks-dns-4d5e6f.abcd1234.privatelink.uksouth.azmk8s.io","created":null},
{"name":"evil name","group":"rg-lab","location":"uksouth"}]"#;

#[test]
fn aks_clusters_keep_the_version_and_both_addresses() {
    let (clusters, more) = azure::parse_aks(AKS).unwrap();
    assert!(!more);
    assert_eq!(clusters.len(), 2, "a name that has another form is left out");
    let c = &clusters[0];
    assert_eq!((c.group.as_str(), c.location.as_str(), c.version.as_deref(), c.endpoint.as_deref(), c.created.as_deref()), ("rg-shop-prod", "westeurope", Some("1.37.2"), Some("prod-aks-dns-0a1b2c3d.hcp.westeurope.azmk8s.io:443"), Some("2026-11-20")));
    assert_eq!(clusters[1].endpoint, None);
    assert_eq!(clusters[1].private_endpoint.as_deref(), Some("private-aks-dns-4d5e6f.abcd1234.privatelink.uksouth.azmk8s.io:443"));
    assert_eq!(clusters[1].addresses().count(), 1);
    assert_eq!(azure::parse_aks("{}"), None);
    let r = azure::aks_facts(&clusters, true);
    assert!(r.complete);
    assert_eq!(&keys(&r)[..4], ["region[westeurope].resource[aks:cluster/prod-aks].group", "region[westeurope].resource[aks:cluster/prod-aks].version", "region[westeurope].resource[aks:cluster/prod-aks].endpoint", "region[westeurope].resource[aks:cluster/prod-aks].created"]);
    assert_eq!(value(&r, "region[uksouth].resource[aks:cluster/private-aks].endpoint"), Some(&Value::text("private-aks-dns-4d5e6f.abcd1234.privatelink.uksouth.azmk8s.io:443")), "the private address stands when there is no public one");
    assert!(!azure::aks_facts(&clusters, false).complete);
    let big = format!("[{}]", (0..60).map(|i| format!(r#"{{"name":"c{i}","group":"rg","location":"westeurope"}}"#)).collect::<Vec<_>>().join(","));
    let (list, more) = azure::parse_aks(&big).unwrap();
    assert!(more && list.len() == azure::MAX_AKS);
    let l = azure::aks_link_facts(SUB, "11111111-2222-4333-8444-999999999999", "westeurope", "prod-aks");
    assert_eq!(keys(&l), ["k8s.cloud.account", "k8s.cloud.record", "k8s.cloud.cluster", "k8s.cloud.region", "k8s.cloud.service"]);
}

#[test]
fn resources_are_named_without_their_subscription() {
    let id = |rest: &str| format!("/subscriptions/{SUB}/resourceGroups/{rest}");
    for (rest, name, short) in [
        ("rg-shop-prod/providers/Microsoft.Compute/virtualMachines/web-01", "compute:virtualMachines/web-01", "/resourceGroups/rg-shop-prod/providers/Microsoft.Compute/virtualMachines/web-01"),
        ("rg-shop-prod/providers/Microsoft.ContainerService/managedClusters/prod-aks", "aks:cluster/prod-aks", "/resourceGroups/rg-shop-prod/providers/Microsoft.ContainerService/managedClusters/prod-aks"),
        ("rg-shop-prod/providers/Microsoft.Sql/servers/db1/databases/main", "sql:servers/db1/databases/main", "/resourceGroups/rg-shop-prod/providers/Microsoft.Sql/servers/db1/databases/main"),
        ("rg-shop-prod", "group:rg-shop-prod", "/resourceGroups/rg-shop-prod"),
    ] {
        assert_eq!(azure::resource_name(&id(rest)).as_deref(), Some(name), "{rest}");
        assert_eq!(azure::without_subscription(&id(rest)).as_deref(), Some(short), "{rest}");
        assert!(!azure::without_subscription(&id(rest)).unwrap().contains(SUB));
    }
    assert_eq!(azure::group_of(&id("MC_rg_prod-aks_westeurope/providers/Microsoft.Compute/disks/d1")).as_deref(), Some("MC_rg_prod-aks_westeurope"));
    for bad in ["", "/subscriptions/x", "/resourceGroups/rg", &format!("/subscriptions/{SUB}/tenants/x"), &id("two words"), &id("rg/providers/Microsoft.X"), &id("rg/providers/Microsoft.Compute/virtualMachines/a]b"), &id("rg/providers/Microsoft.Compute/disks/two words")] {
        assert_eq!(azure::resource_name(bad), None, "{bad}");
    }
    let (items, more) = azure::parse_items(r#"[{"id":"/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/shopassets","location":"westeurope"},{"name":"rg-shop-prod","location":"uksouth"},{"nope":1}]"#, SUB).unwrap();
    assert!(!more);
    assert_eq!(items.iter().map(|i| (azure::resource_name(&i.id).unwrap(), i.location.as_str())).collect::<Vec<_>>(), [("storage:storageAccounts/shopassets".into(), "westeurope"), ("group:rg-shop-prod".into(), "uksouth")]);
    assert_eq!(azure::parse_items("{}", SUB), None);
}

#[test]
fn what_a_system_sees_of_a_location_needs_its_tags() {
    let id = |rest: &str| format!("/subscriptions/{SUB}/resourceGroups/rg-shop-prod/providers/{rest}");
    let mut reads = std::collections::BTreeMap::new();
    let items = vec![azure::Item { id: id("Microsoft.Storage/storageAccounts/shopassets"), location: "westeurope".into() }, azure::Item { id: id("Microsoft.ContainerService/managedClusters/prod-aks"), location: "westeurope".into() }];
    azure::add_items(&mut reads, &items, &tags(), true);
    let team = vec![("Team".to_string(), "web".to_string()), ("Owner".to_string(), "ops".to_string())];
    azure::add_items(&mut reads, &items[..1], &team, true);
    let reads: Vec<_> = reads.into_values().collect();
    let r = azure::resource_facts(&reads, vec![]);
    assert!(r.complete);
    assert_eq!(value(&r, "region[westeurope].resource[storage:storageAccounts/shopassets]"), Some(&Value::text("/resourceGroups/rg-shop-prod/providers/Microsoft.Storage/storageAccounts/shopassets")));
    assert_eq!(value(&r, "region[westeurope].resource[storage:storageAccounts/shopassets].tags"), Some(&Value::List(vec!["Env=prod".into(), "Owner=ops".into(), "Project=shop-example".into(), "Team=web".into()])), "the tags of every filter that found it");
    assert!(value(&r, "region[westeurope].resource[aks:cluster/prod-aks].tags").is_some(), "an AKS cluster has the key that the filter of the scope looks at");
    // The filter of the scope shows a resource only when every tag of the scope is in that list.
    let mut incomplete = reads.clone();
    incomplete[0].complete = false;
    assert!(!azure::resource_facts(&incomplete, vec![]).complete);
    // Past the limit the rest is left out, and the run says it is not complete.
    let mut many = std::collections::BTreeMap::new();
    let items: Vec<azure::Item> = (0..150).map(|i| azure::Item { id: id(&format!("Microsoft.Storage/storageAccounts/shop{i:03}")), location: "westeurope".into() }).collect();
    azure::add_items(&mut many, &items, &tags(), true);
    let r = azure::resource_facts(&many.into_values().collect::<Vec<_>>(), vec![]);
    assert!(!r.complete && r.facts.len() == 2 * azure::MAX_ITEMS);
}

#[test]
fn resource_groups_are_facts_of_the_same_shape() {
    let mut reads = std::collections::BTreeMap::new();
    let (items, _) = azure::parse_items(r#"[{"name":"rg-shop-prod","location":"westeurope"},{"name":"rg-lab","location":"uksouth"}]"#, SUB).unwrap();
    azure::add_items(&mut reads, &items[..1], &[("Project".into(), "shop-example".into())], true);
    azure::add_items(&mut reads, &items[1..], &[], true);
    let r = azure::group_facts(&reads.into_values().collect::<Vec<_>>());
    assert!(r.complete);
    assert_eq!(keys(&r), ["region[uksouth].resource[group:rg-lab]", "region[westeurope].resource[group:rg-shop-prod]", "region[westeurope].resource[group:rg-shop-prod].tags"], "a group read without a filter has no tags to show");
    assert_eq!(value(&r, "region[westeurope].resource[group:rg-shop-prod]"), Some(&Value::text("/resourceGroups/rg-shop-prod")));
}
