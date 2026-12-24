//! Clusters and cloud accounts in the registry: identity, scopes, the mark "production", and the line between the kinds.
//! All values are visibly fake.

use partnerit_systems::{
    cluster_address, AccountAddition, AccountEvidence, Adder, AmbiguityReason, ChangeKind, ClusterAddition, ClusterEvidence, ClusterObservation as Seen, Error, Evidence, Fingerprint, FingerprintKind, Host, HostAddition,
    Observation, PlacementScope, ProductionMark, Provider, RecordKind, Registry, ScopeChange,
};

const UID_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const UID_B: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const CA_1: &str = "SHA256:fake-authority-1";
const CA_2: &str = "SHA256:fake-authority-2";
const SERVER: &str = "https://k8s.example.test:6443";
const MOVED: &str = "https://new.example.test:6443";
const LOCAL: &str = "https://127.0.0.1:6443";

fn registry() -> (tempfile::TempDir, Registry) {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    (dir, r)
}

fn ev(server: &str, uid: Option<&str>, ca: Option<&str>) -> ClusterEvidence {
    ClusterEvidence::new(server, uid, ca).unwrap()
}

fn cluster(r: &Registry, e: &ClusterEvidence, name: &str) -> Host {
    match r.add_cluster(e, name, None, None).unwrap() {
        ClusterAddition::Created(h) => h,
        o => panic!("{o:?}"),
    }
}

fn account(r: &Registry, id: &str, name: &str) -> Host {
    match r.add_account(&AccountEvidence::new(Provider::Aws, "aws", id).unwrap(), name, None).unwrap() {
        AccountAddition::Created(h) => h,
        o => panic!("{o:?}"),
    }
}

fn ids(list: &[Host]) -> Vec<&str> {
    list.iter().map(|h| h.id.as_str()).collect()
}

fn machine(r: &Registry, host: &str, name: &str, key: &str) -> Host {
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{key}")).unwrap();
    match r.observe(&Evidence::new(host, 22, Some(name), vec![fp])).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    }
}

#[test]
fn rule_1_a_known_uid_is_the_known_cluster_whatever_its_context_name_or_address() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    assert_eq!((c.kind, c.machine_name.as_deref(), c.addresses[0].address.as_str()), (RecordKind::Cluster, Some("shop"), "k8s.example.test:6443"));
    // Another label for the same cluster makes no second record.
    assert!(matches!(r.add_cluster(&ev(SERVER, Some(UID_A), Some(CA_1)), "other-name", None, None).unwrap(), ClusterAddition::Found(Seen::Known { host, .. }) if host.id == c.id));
    // A new address with the known authority, and a new authority at the known address (a rotation): still rule 1.
    let Seen::Known { host, address_added: true, identified: false } = r.observe_cluster(&ev(MOVED, Some(UID_A), Some(CA_1))).unwrap() else { panic!() };
    assert_eq!(host.addresses.len(), 2);
    let Seen::Known { host, address_added: false, .. } = r.observe_cluster(&ev(SERVER, Some(UID_A), Some(CA_2))).unwrap() else { panic!() };
    assert_eq!(host.authorities, [CA_1, CA_2]);
    assert_eq!(r.hosts().len(), 1);
    // The same label on another cluster proves nothing either.
    assert_eq!(r.observe_cluster(&ev("https://far.example.test:6443", Some(UID_B), Some(CA_1))).unwrap(), Seen::Unknown);
}

#[test]
fn rule_2_another_uid_at_a_known_address_is_a_rebuilt_cluster_and_the_person_decides() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let new = ev(SERVER, Some(UID_B), Some(CA_2));
    let seq = r.last_change();
    assert!(matches!(r.observe_cluster(&new).unwrap(), Seen::Rebuilt { hosts } if ids(&hosts) == [c.id.as_str()]));
    assert!(matches!(r.add_cluster(&new, "shop", None, None).unwrap(), ClusterAddition::Found(Seen::Rebuilt { .. })));
    assert_eq!((r.last_change(), r.hosts().len()), (seq, 1), "nothing is merged or added by itself");
    // "It is this one": both identities are the record's from now on.
    r.confirm_cluster(&c.id, &new).unwrap();
    assert!(matches!(r.observe_cluster(&new).unwrap(), Seen::Known { host, .. } if host.id == c.id));

    // "It is another one": a second record, and the first does not take its evidence.
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let other = r.create_cluster(&new, "shop-2", None).unwrap();
    assert!(matches!(r.observe_cluster(&new).unwrap(), Seen::Known { host, .. } if host.id == other.id));
    assert!(matches!(r.observe_cluster(&ev(SERVER, Some(UID_A), Some(CA_1))).unwrap(), Seen::Known { host, .. } if host.id == c.id));
    assert!(r.confirm_cluster(&c.id, &new).is_err(), "the identity belongs to another record");
}

#[test]
fn rule_3_a_known_uid_at_a_new_address_with_another_authority_may_be_a_restored_copy() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let copy = ev(MOVED, Some(UID_A), Some(CA_2));
    let seq = r.last_change();
    assert!(matches!(r.observe_cluster(&copy).unwrap(), Seen::Ambiguous { hosts, reason: AmbiguityReason::PossibleCopy } if ids(&hosts) == [c.id.as_str()]));
    assert_eq!(r.last_change(), seq);
    // The person says it is a copy: two records with one UID, told apart by address and authority.
    let b = r.create_cluster(&copy, "shop-restored", None).unwrap();
    assert!(matches!(r.observe_cluster(&copy).unwrap(), Seen::Known { host, .. } if host.id == b.id));
    assert!(matches!(r.observe_cluster(&ev(SERVER, Some(UID_A), Some(CA_1))).unwrap(), Seen::Known { host, .. } if host.id == c.id));
    // Neither helps: no guess.
    assert!(matches!(r.observe_cluster(&ev("https://third.example.test", Some(UID_A), None)).unwrap(), Seen::Ambiguous { hosts, reason: AmbiguityReason::SeveralRecords } if hosts.len() == 2));
}

/// The UID is the word of the server that was asked. At a new address only the record's authority confirms it.
#[test]
fn rule_3_a_known_uid_without_a_confirmed_authority_at_a_new_address_is_the_person_s_decision() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let seq = r.last_change();
    let unread = ev(MOVED, Some(UID_A), None);
    for server in [MOVED, LOCAL] {
        assert!(matches!(r.observe_cluster(&ev(server, Some(UID_A), None)).unwrap(), Seen::Ambiguous { hosts, reason: AmbiguityReason::PossibleCopy } if ids(&hosts) == [c.id.as_str()]));
    }
    assert_eq!(r.last_change(), seq, "nothing is recorded");
    // At its own address the cluster stays the known one, and after the person's word so does the new address.
    assert!(matches!(r.observe_cluster(&ev(SERVER, Some(UID_A), None)).unwrap(), Seen::Known { .. }));
    r.confirm_cluster(&c.id, &unread).unwrap();
    assert!(matches!(r.observe_cluster(&unread).unwrap(), Seen::Known { host, .. } if host.id == c.id));

    // A record whose authority was never read has nothing that could confirm a new address.
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "shop");
    assert!(matches!(r.observe_cluster(&ev(MOVED, Some(UID_A), Some(CA_1))).unwrap(), Seen::Ambiguous { .. }));
    // A tunnel's address that the person confirmed is not asked about again.
    let tunnel = ev(LOCAL, Some(UID_A), None);
    assert!(matches!(r.observe_cluster(&tunnel).unwrap(), Seen::Ambiguous { .. }));
    r.confirm_cluster(&c.id, &tunnel).unwrap();
    assert!(matches!(r.observe_cluster(&tunnel).unwrap(), Seen::Known { .. }));
}

/// The record has an authority that the account behind the tunnel may not read: the answer holds for later checks, also after
/// a restart, until another authority is read there.
#[test]
fn rule_3_a_tunnel_that_the_person_confirmed_is_not_asked_about_again() {
    let (d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let tunnel = ev(LOCAL, Some(UID_A), None);
    // Only observed, through an account that reads the authority: the address alone is still no evidence.
    assert!(matches!(r.observe_cluster(&ev(LOCAL, Some(UID_A), Some(CA_1))).unwrap(), Seen::Known { address_added: true, .. }));
    assert!(matches!(r.observe_cluster(&tunnel).unwrap(), Seen::Ambiguous { reason: AmbiguityReason::PossibleCopy, .. }));
    r.confirm_cluster(&c.id, &tunnel).unwrap();
    assert!(matches!(r.observe_cluster(&tunnel).unwrap(), Seen::Known { host, address_added: false, .. } if host.id == c.id));
    drop(r);
    let r = Registry::open(d.path()).unwrap();
    assert!(matches!(r.observe_cluster(&tunnel).unwrap(), Seen::Known { .. }));
    // Another cluster behind the same port of the tunnel.
    assert!(matches!(r.observe_cluster(&ev(LOCAL, Some(UID_A), Some(CA_2))).unwrap(), Seen::Ambiguous { reason: AmbiguityReason::PossibleCopy, .. }));
    assert_eq!(r.observe_cluster(&ev(LOCAL, Some(UID_B), None)).unwrap(), Seen::Unknown);
}

#[test]
fn rule_4_without_the_uid_only_address_and_authority_together_decide() {
    let (_d, r) = registry();
    let unread = ev(SERVER, None, Some(CA_1));
    let c = cluster(&r, &unread, "shop");
    assert!(c.awaits_identity(), "identity not confirmed");
    assert!(matches!(r.observe_cluster(&unread).unwrap(), Seen::Unconfirmed { host } if host.id == c.id && host.awaits_identity()));
    // The address alone, with another or with no authority.
    for ca in [Some(CA_2), None] {
        assert!(matches!(r.observe_cluster(&ev(SERVER, None, ca)).unwrap(), Seen::Ambiguous { reason: AmbiguityReason::AddressOnly, .. }));
        assert!(matches!(r.observe_cluster(&ev(SERVER, Some(UID_A), ca)).unwrap(), Seen::Ambiguous { reason: AmbiguityReason::AddressOnly, .. }));
    }
    // The authority alone is no match: one organisation's clusters may share it.
    assert_eq!(r.observe_cluster(&ev(MOVED, None, Some(CA_1))).unwrap(), Seen::Unknown);
    // The first check that reads the UID completes the record.
    assert!(matches!(r.observe_cluster(&ev(SERVER, Some(UID_A), Some(CA_1))).unwrap(), Seen::Known { host, identified: true, .. } if host.id == c.id && !host.awaits_identity()));
    // A confirmed record seen through an account that may not read the UID.
    assert!(matches!(r.observe_cluster(&unread).unwrap(), Seen::Unconfirmed { host } if !host.awaits_identity()));
}

#[test]
fn a_loopback_address_alone_is_no_evidence() {
    let (_d, r) = registry();
    let a = cluster(&r, &ev(LOCAL, Some(UID_A), Some(CA_1)), "kind-a");
    assert_eq!(r.observe_cluster(&ev(LOCAL, Some(UID_B), Some(CA_2))).unwrap(), Seen::Unknown, "not rebuilt");
    let b = cluster(&r, &ev(LOCAL, Some(UID_B), Some(CA_2)), "kind-b");
    assert_ne!(a.id, b.id);
    assert!(matches!(r.observe_cluster(&ev(LOCAL, None, Some(CA_2))).unwrap(), Seen::Unconfirmed { host } if host.id == b.id));
    assert!(matches!(r.observe_cluster(&ev(LOCAL, Some(UID_A), Some("SHA256:fake-authority-3"))).unwrap(), Seen::Ambiguous { reason: AmbiguityReason::PossibleCopy, .. }));
}

#[test]
fn an_account_is_its_id_with_provider_and_partition() {
    let (_d, r) = registry();
    let a = account(&r, "000000000001", "shop");
    assert_eq!((a.kind, a.provider, a.addresses.len()), (RecordKind::CloudAccount, Some(Provider::Aws), 0));
    let evidence = |p: &str, id: &str| AccountEvidence::new(Provider::Aws, p, id).unwrap();
    assert!(matches!(r.add_account(&evidence("aws", "000000000001"), "renamed", None).unwrap(), AccountAddition::Known(h) if h.id == a.id));
    assert_eq!(r.find_account(&evidence("aws", "000000000001")).unwrap().id, a.id);
    assert!(r.find_account(&evidence("aws-cn", "000000000001")).is_none());
    assert_ne!(account(&r, "000000000002", "shop").id, a.id, "the same label is another account");
    for (p, id) in [(Provider::Aws, "123"), (Provider::Azure, "000000000001"), (Provider::Gcp, "my-project")] {
        assert!(AccountEvidence::new(p, "public", id).is_err());
    }
    assert!(ClusterEvidence::new(SERVER, Some("not-a-uid"), None).is_err());
}

#[test]
fn a_server_address_is_reduced_and_refused_without_repeating_it() {
    for (given, kept) in [
        ("https://K8s.Example.test", "k8s.example.test:443"),
        ("https://fake-user:fake-pass@k8s.example.test:6443/?token=fake#x", "k8s.example.test:6443"),
        ("https://rancher.example.test/k8s/clusters/c-1/", "rancher.example.test:443/k8s/clusters/c-1"),
        ("https://[2001:db8::1]:6443", "[2001:db8::1]:6443"),
        ("k8s.example.test:6443", "k8s.example.test:6443"),
    ] {
        assert_eq!(cluster_address(given).unwrap(), kept);
    }
    let secret = format!("https://k8s.example.test/{}{}", "ghp_", "x7Kq2Vw9Zr4Tn8Bm3Lc6Pd1Hs5Gj0FyQaWeU");
    for bad in ["", "ftp://k8s.example.test", "https://k8s.example.test:0", "https://a b", "https://k8s.example.test:port", secret.as_str()] {
        let e = cluster_address(bad).unwrap_err().to_string();
        assert!(!e.contains("ghp_") && !e.contains("k8s.example"), "{e}");
    }
}

#[test]
fn a_placement_has_a_scope_that_agents_only_extend() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "shared");
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let mail = r.create_system("Example mail", "mail", &[], "user-fake").unwrap().id;
    let ns = |l: &[&str]| PlacementScope::namespaces(l.iter().copied());
    assert!(r.place(&c.id, &shop, &ns(&["shop-web", "shop-db", "shop-web"])).unwrap());
    assert!(!r.place(&c.id, &shop, &ns(&["other"])).unwrap(), "placed already");
    assert_eq!(r.host(&c.id).unwrap().scope(&shop).namespaces, ["shop-db", "shop-web"]);
    assert_eq!(r.extend_scope(&c.id, &shop, &ns(&["shop-jobs"])).unwrap(), ScopeChange::Extended(ns(&["shop-db", "shop-jobs", "shop-web"])));
    assert_eq!(r.extend_scope(&c.id, &shop, &ns(&["shop-db"])).unwrap(), ScopeChange::Unchanged);
    // Without a scope the system has the whole cluster: a namespace would take the rest away.
    r.assign(&c.id, &mail).unwrap();
    assert_eq!(r.extend_scope(&c.id, &mail, &ns(&["mail"])).unwrap(), ScopeChange::WholeRecord);
    assert!(r.host(&c.id).unwrap().scope(&mail).is_empty());
    // The person sets and clears.
    r.set_scope(&c.id, &mail, &ns(&["mail"])).unwrap();
    r.set_scope(&c.id, &mail, &PlacementScope::default()).unwrap();
    assert!(r.host(&c.id).unwrap().scopes.keys().eq([&shop]));
    // The end of the placement ends its scope.
    r.unassign(&c.id, &shop).unwrap();
    assert!(r.host(&c.id).unwrap().scopes.is_empty());
    assert!(r.set_scope(&c.id, &shop, &ns(&["x"])).is_err(), "not placed there");
}

#[test]
fn an_accounts_scope_is_regions_and_tags() {
    let (_d, r) = registry();
    let a = account(&r, "000000000001", "shared");
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let scope = |regions: &[&str], tags: &[(&str, &str)]| PlacementScope { regions: regions.iter().map(|s| s.to_string()).collect(), tags: tags.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() };
    r.place(&a.id, &shop, &scope(&["eu-central-1"], &[("project", "shop")])).unwrap();
    assert!(matches!(r.extend_scope(&a.id, &shop, &scope(&["eu-west-1"], &[])).unwrap(), ScopeChange::Extended(s) if s.regions.len() == 2));
    assert_eq!(r.extend_scope(&a.id, &shop, &scope(&[], &[("project", "mail")])).unwrap(), ScopeChange::OtherTagValue("project".into()));
    // Another tag would exclude resources, so it is not an extension.
    assert_eq!(r.extend_scope(&a.id, &shop, &scope(&[], &[("team", "web")])).unwrap(), ScopeChange::WholeRecord);
}

#[test]
fn a_scope_belongs_to_its_kind_has_well_formed_names_and_holds_no_secret() {
    let (_d, r) = registry();
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "c");
    let a = account(&r, "000000000001", "a");
    let h = machine(&r, "web.example", "web", "k1");
    let token = format!("{}{}", "ghp_", "x7Kq2Vw9Zr4Tn8Bm3Lc6Pd1Hs5Gj0FyQaWeU");
    let region = PlacementScope { regions: vec!["eu-west-1".into()], ..Default::default() };
    let tag = |v: &str| PlacementScope { tags: [("owner".to_string(), v.to_string())].into(), ..Default::default() };
    for (host, bad) in [
        (&c.id, PlacementScope::namespaces(["Not_A_Namespace"])),
        (&c.id, region.clone()),
        (&a.id, PlacementScope::namespaces(["shop"])),
        (&a.id, tag(&token)),
        (&a.id, tag("two\nlines")),
    ] {
        let e = r.place(host, &shop, &bad).unwrap_err();
        assert!(matches!(e, Error::Invalid { .. }) && !e.to_string().contains("ghp_"), "{e}");
    }
    assert!(matches!(r.place(&h.id, &shop, &PlacementScope::default()), Err(Error::WrongKind { .. })));
    assert!(r.hosts_of(&shop).unwrap().is_empty(), "a refused placement leaves nothing behind");
    r.place(&a.id, &shop, &region).unwrap();
}

#[test]
fn a_scope_has_no_limit_on_how_many_namespaces_regions_and_tags_it_names() {
    let (_d, r) = registry();
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "c");
    let a = account(&r, "000000000001", "a");
    r.place(&c.id, &shop, &PlacementScope::namespaces((0..60).map(|i| format!("ns-{i:02}")))).unwrap();
    assert_eq!(r.host(&c.id).unwrap().scope(&shop).namespaces.len(), 60, "more than the old 32");
    assert!(matches!(r.extend_scope(&c.id, &shop, &PlacementScope::namespaces((60..100).map(|i| format!("ns-{i:02}")))).unwrap(), ScopeChange::Extended(s) if s.namespaces.len() == 100));
    let wide = PlacementScope {
        regions: (1..=14).map(|i| format!("eu-west-{i}")).collect(),
        tags: (0..30).map(|i| (format!("tag{i:02}"), format!("value-{i}"))).collect(),
        ..Default::default()
    };
    r.place(&a.id, &shop, &wide).unwrap();
    let kept = r.host(&a.id).unwrap().scope(&shop);
    assert_eq!((kept.regions.len(), kept.tags.len()), (14, 30), "more than the old 8 and 8");
}

#[test]
fn an_azure_subscription_is_divided_by_resource_groups() {
    let (_d, r) = registry();
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let azure = match r.add_account(&AccountEvidence::new(Provider::Azure, "public", "00000000-0000-0000-0000-000000000001").unwrap(), "sub", None) {
        Ok(AccountAddition::Created(h)) => h,
        o => panic!("{o:?}"),
    };
    let aws = account(&r, "000000000001", "a");
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "c");
    let groups = |l: &[&str]| PlacementScope { resource_groups: l.iter().map(|s| s.to_string()).collect(), ..Default::default() };
    // Sorted, repeats dropped without regard to case, the first spelling kept.
    r.place(&azure.id, &shop, &groups(&["rg-b", "RG-A", "rg-a", " rg-b "])).unwrap();
    assert_eq!(r.host(&azure.id).unwrap().scope(&shop).resource_groups, ["RG-A", "rg-b"]);
    assert!(!r.host(&azure.id).unwrap().scope(&shop).is_empty());
    // Added to by a union.
    assert!(matches!(r.extend_scope(&azure.id, &shop, &groups(&["rg-c"])).unwrap(), ScopeChange::Extended(s) if s.resource_groups.len() == 3));
    // Only an Azure subscription has them; the error never repeats the value.
    for host in [&aws.id, &c.id] {
        let e = r.place(host, &shop, &groups(&["rg-secret-like"])).unwrap_err().to_string();
        assert!(!e.contains("rg-secret-like"), "{e}");
    }
    for bad in ["a b", "a/b", "ends.", "x".repeat(91).as_str()] {
        assert!(r.set_scope(&azure.id, &shop, &groups(&[bad])).is_err(), "{bad:?}");
    }
    let many: Vec<String> = (0..17).map(|i| format!("rg-{i}")).collect();
    assert!(r.set_scope(&azure.id, &shop, &PlacementScope { resource_groups: many, ..Default::default() }).is_err());
    assert!(r.set_scope(&azure.id, &shop, &groups(&["rg-(1).x", "_a-b", "gr\u{f3}d\u{17a}"])).is_ok());
    // Any script, and the case of a non-ASCII letter does not matter either.
    r.set_scope(&azure.id, &shop, &groups(&["\u{141}\u{d3}D\u{179}", "\u{142}\u{f3}d\u{17a}"])).unwrap();
    assert_eq!(r.host(&azure.id).unwrap().scope(&shop).resource_groups.len(), 1);
    // The refusal names the field, never the value.
    let e = r.set_scope(&azure.id, &shop, &groups(&["a b"])).unwrap_err();
    assert!(matches!(e, partnerit_systems::Error::Invalid { what: "resource_groups", .. }));
}

#[test]
fn only_the_persons_mark_counts_as_production() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), None), "shop-prod2");
    let shop = r.create_system("Example shop", "shop", &[], "user-fake").unwrap().id;
    let mail = r.create_system("Example mail", "mail", &[], "user-fake").unwrap().id;
    assert_eq!(c.production, Some(ProductionMark::Suggested));
    r.place(&c.id, &shop, &PlacementScope::namespaces(["shop-production"])).unwrap();
    r.place(&c.id, &mail, &PlacementScope::namespaces(["mail-non-prod", "product"])).unwrap();
    let h = r.host(&c.id).unwrap();
    assert_eq!((h.production_in.get(&shop), h.production_in.get(&mail)), (Some(&ProductionMark::Suggested), None));
    assert!(!h.is_production(None) && !h.is_production(Some(&shop)), "a suggestion has no effect");

    r.set_production(&c.id, Some(&shop), true).unwrap();
    let h = r.host(&c.id).unwrap();
    assert!(h.is_production(Some(&shop)) && !h.is_production(Some(&mail)) && !h.is_production(None));
    // A removed suggestion does not come back for the namespaces that made it.
    r.set_production(&c.id, Some(&shop), false).unwrap();
    r.extend_scope(&c.id, &shop, &PlacementScope::namespaces(["shop-production", "shop-jobs"])).unwrap();
    assert!(!r.host(&c.id).unwrap().production_in.contains_key(&shop));
    // A confirmed mark of the record survives another label and covers every placement.
    r.set_production(&c.id, None, true).unwrap();
    r.set_machine_name(&c.id, "shop-dev").unwrap();
    assert!(r.host(&c.id).unwrap().is_production(Some(&mail)));
    let m = machine(&r, "db.example", "db-prod", "k1");
    assert_eq!(m.production, None);
    assert!(matches!(r.set_production(&m.id, None, true), Err(Error::WrongKind { .. })));
}

#[test]
fn the_functions_for_machines_neither_see_nor_change_the_other_kinds() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev("https://web.example:22", None, Some(CA_1)), "web");
    // A machine with the cluster's name at the cluster's address is a new machine, and no clone.
    let h = machine(&r, "web.example", "web", "k1");
    assert_ne!(h.id, c.id);
    assert!(r.clones().is_empty() && r.added_duplicates(&h.id, "web.example:22").is_empty());
    // Nor does a record an agent adds by address find the cluster.
    cluster(&r, &ev("https://api.example:22", Some(UID_B), None), "node");
    let added = r.add_host_by_agent("api.example", 22, Some("node"), "claude:fake", "seen in a config", false).unwrap();
    assert!(matches!(added, HostAddition::Created { .. }), "{added:?}");
    let cluster_key = Fingerprint::cluster(UID_A).unwrap();
    assert!(matches!(r.add_fingerprints(&c.id, &h.fingerprints), Err(Error::WrongKind { .. })));
    assert!(matches!(r.identify(&c.id, &h.fingerprints), Err(Error::WrongKind { .. })));
    assert!(matches!(r.add_fingerprints(&h.id, std::slice::from_ref(&cluster_key)), Err(Error::Invalid { .. })));
    assert!(matches!(r.observe(&Evidence::new("web.example", 22, None, vec![cluster_key])), Err(Error::Invalid { .. })));
    assert!(matches!(r.confirm_cluster(&h.id, &ev(SERVER, Some(UID_A), None)), Err(Error::WrongKind { .. })));
    let a = account(&r, "000000000001", "web");
    for (keep, absorb) in [(&h.id, &c.id), (&c.id, &h.id), (&c.id, &a.id)] {
        assert!(matches!(r.check_merge(keep, absorb), Err(Error::WrongKind { .. })));
        assert!(matches!(r.merge_hosts(keep, absorb), Err(Error::WrongKind { .. })));
    }
    // The other way round: an API server on a machine's address does not match the machine.
    assert_eq!(r.observe_cluster(&ev("https://web.example:2222", Some(UID_A), None)).unwrap(), Seen::Unknown);
}

#[test]
fn an_agent_adds_clusters_and_accounts_without_a_limit() {
    let (_d, r) = registry();
    let by = Adder { agent: "claude:fake", why: "the context of the repository" };
    let ClusterAddition::Created(c) = r.add_cluster(&ev(SERVER, Some(UID_A), None), "one", None, Some(by)).unwrap() else { panic!() };
    assert_eq!(c.added_by_agent.unwrap().agent, "claude:fake");
    assert!(matches!(r.add_cluster(&ev(MOVED, Some(UID_B), None), "two", None, Some(by)).unwrap(), ClusterAddition::Created(_)));
    for i in 0..60u32 {
        let id = AccountEvidence::new(Provider::Aws, "aws", &format!("{:012}", 100 + i)).unwrap();
        assert!(matches!(r.add_account(&id, &format!("acc{i}"), Some(by)).unwrap(), AccountAddition::Created(_)), "account {i}");
    }
}

#[test]
fn joining_two_records_of_one_cluster_keeps_hints_scopes_and_marks() {
    let (_d, r) = registry();
    let a = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "a");
    let b = r.create_cluster(&ev(MOVED, Some(UID_B), Some(CA_2)), "b", Some(Provider::Aws)).unwrap();
    let [both, whole, only_b] = ["both", "whole", "onlyb"].map(|p| r.create_system(&format!("Example {p}"), p, &[], "user-fake").unwrap().id);
    let ns = |l: &[&str]| PlacementScope::namespaces(l.iter().copied());
    r.place(&a.id, &both, &ns(&["x"])).unwrap();
    r.place(&b.id, &both, &ns(&["y"])).unwrap();
    r.place(&a.id, &whole, &ns(&["x"])).unwrap();
    r.assign(&b.id, &whole).unwrap();
    r.place(&b.id, &only_b, &ns(&["z"])).unwrap();
    r.set_production(&b.id, Some(&both), true).unwrap();
    r.check_merge(&a.id, &b.id).unwrap();
    let m = r.merge_hosts(&a.id, &b.id).unwrap();
    assert_eq!((m.scope(&both), m.scope(&whole), m.scope(&only_b)), (ns(&["x", "y"]), ns(&[]), ns(&["z"])));
    assert_eq!((m.authorities.len(), m.fingerprints.len(), m.provider), (2, 2, Some(Provider::Aws)));
    assert!(m.is_production(Some(&both)) && !m.is_production(Some(&whole)));
    // The absorbed record is still known as a cluster: changes about it may wait for the synchronisation.
    assert_eq!(r.other_kinds().get(&b.id), Some(&RecordKind::Cluster));
    assert!(r.changes_since(0).iter().any(|c| matches!(&c.kind, ChangeKind::PlacementScopeSet { system, .. } if *system == only_b)));
}

#[test]
fn a_person_deletes_a_cluster_or_an_account_and_not_a_machine() {
    let (_d, r) = registry();
    let c = cluster(&r, &ev(SERVER, Some(UID_A), Some(CA_1)), "shop");
    let sys = r.create_system("Shop", "shop", &[], "alice.example").unwrap();
    assert!(r.place(&c.id, &sys.id, &PlacementScope::namespaces(["shop"])).unwrap());
    let before = r.last_change();
    let done = r.delete_target(&c.id, "alice.example").unwrap();
    assert_eq!((done.host.id.as_str(), done.host.systems.clone()), (c.id.as_str(), vec![sys.id.clone()]));
    assert!(r.host(&c.id).is_none() && r.hosts_of(&sys.id).unwrap().is_empty());
    let changes = r.changes_since(before);
    assert!(matches!(&changes[0].kind, ChangeKind::HostUnassigned { .. }) && matches!(&changes[1].kind, ChangeKind::HostDeleted { host, .. } if *host == c.id));
    assert!(matches!(r.delete_target(&c.id, "alice.example"), Err(Error::UnknownHost(_))));
    // The kind of a deleted record is still known to the synchronisation.
    assert_eq!(r.other_kinds().get(&c.id), Some(&RecordKind::Cluster));

    let account = match r.add_account(&AccountEvidence::new(Provider::Aws, "aws", "123456789012").unwrap(), "shop-prod", None).unwrap() {
        AccountAddition::Created(h) => h,
        o => panic!("{o:?}"),
    };
    r.delete_target(&account.id, "alice.example").unwrap();
    assert!(r.hosts().is_empty());

    let machine = match r.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:fakeKey1").unwrap()])).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    };
    assert!(matches!(r.delete_target(&machine.id, "alice.example"), Err(Error::WrongKind { .. })));
    assert!(r.host(&machine.id).is_some());
}
