//! What a person adds, edits and deletes by hand. All values are visibly fake.

use partnerit_systems::{ChangeKind, ClusterEvidence, Error, Evidence, Fingerprint, FingerprintKind, Host, HostConflict, HostEdit, HostEdited, Observation, PersonHostAddition, Registry, SystemAddition, SystemEdit, FILE_NAME};

const BY: &str = "alice.example";

fn registry(dir: &tempfile::TempDir) -> Registry {
    Registry::open(dir.path()).unwrap()
}

fn fp(n: u32) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fakeKey{n}")).unwrap()
}

fn connect(r: &Registry, address: &str, name: Option<&str>, key: u32) -> Observation {
    r.observe(&Evidence::new(address, 22, name, vec![fp(key)])).unwrap()
}

fn added(a: PersonHostAddition) -> Host {
    match a {
        PersonHostAddition::Created(h) => h,
        other => panic!("{other:?}"),
    }
}

fn changed(e: Result<HostEdited, Error>) -> Host {
    match e.unwrap() {
        HostEdited::Changed { after, .. } => after,
        other => panic!("{other:?}"),
    }
}

fn file_version(dir: &tempfile::TempDir) -> serde_json::Value {
    serde_json::from_slice::<serde_json::Value>(&std::fs::read(dir.path().join(FILE_NAME)).unwrap()).unwrap()["version"].clone()
}

#[test]
fn a_person_adds_a_system_and_may_go_on_after_seeing_similar_ones() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let SystemAddition::Created(s) = r.create_system_by_person(" Web shop ", "shop", &[], BY, false).unwrap() else { panic!() };
    assert_eq!((s.name.as_str(), s.created_by.as_str(), s.added_by_agent.is_none()), ("Web shop", BY, true));
    assert!(r.hosts_of(&s.id).unwrap().is_empty());
    assert!(matches!(r.create_system_by_person("web-shop", "shop2", &[], BY, false).unwrap(), SystemAddition::Similar(l) if l[0].id == s.id));
    assert_eq!(r.systems().len(), 1);
    assert!(matches!(r.create_system_by_person("web-shop", "shop", &[], BY, true), Err(Error::DuplicatePrefix(_))), "`another` is about the name, not the prefix");
    assert!(matches!(r.create_system_by_person("web-shop", "shop2", &[], BY, true).unwrap(), SystemAddition::Created(_)));
    // No limit: an agent's conversation may add ten.
    for n in 0..15 {
        assert!(matches!(r.create_system_by_person("Web shop", &format!("many{n}"), &[], BY, true).unwrap(), SystemAddition::Created(_)));
    }
    assert_eq!(file_version(&d), 3, "an older build still reads the file");
    // A system group is what an older build would lose.
    assert!(matches!(r.create_system_by_person("Grouped", "grouped", &["retail".to_string(), "web".to_string()], BY, true).unwrap(), SystemAddition::Created(g) if g.areas == ["retail", "web"]));
    assert_eq!(file_version(&d), 7, "an older build refuses a file with system groups");
}

#[test]
fn a_persons_host_waits_for_its_identity_and_the_first_connection_completes_the_same_record() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let s = r.create_system("Shop", "shop", &[], BY).unwrap();
    let h = added(r.add_host_by_person("Web01.example.test", 22, Some("web01"), None, Some(&s.id), BY, false).unwrap());
    let by = h.added_by_person.clone().unwrap();
    assert_eq!((by.user.as_str(), h.added_by_agent.is_none(), h.awaits_identity(), h.not_connected_yet()), (BY, true, true, true));
    assert_eq!((h.addresses[0].address.as_str(), &h.systems), ("web01.example.test:22", &vec![s.id.clone()]));
    assert_eq!(file_version(&d), 3);
    drop(r);
    let r = registry(&d);
    let o = connect(&r, "web01.example.test", Some("web01"), 1);
    let first = o.first_connection().expect("the first connection");
    assert_eq!((first.id.as_str(), first.added_by_person.as_ref()), (h.id.as_str(), Some(&by)), "who added it stays");
    assert_eq!(r.hosts().len(), 1);

    // Nothing is left behind by a refused call.
    assert!(matches!(r.add_host_by_person("db01.example.test", 22, None, None, Some("no-such"), BY, false), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.add_host_by_person("db 01", 22, None, None, None, BY, false), Err(Error::Invalid { .. })));
    assert!(matches!(r.add_host_by_person("db01", 0, None, None, None, BY, false), Err(Error::Invalid { .. })));
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    for e in [r.add_host_by_person(&token, 22, None, None, None, BY, false), r.add_host_by_person("db01", 22, Some(&token), None, None, BY, false), r.add_host_by_person("db01", 22, None, Some(&token), None, BY, false)] {
        let text = e.unwrap_err().to_string();
        assert!(!text.contains(&token) && text.contains("secret"), "{text}");
    }
    assert_eq!(r.hosts().len(), 1);
}

#[test]
fn a_known_address_and_a_similar_host_are_shown_and_another_goes_on_when_the_two_can_be_told_apart() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let Observation::New { host: known } = connect(&r, "10.0.0.5", Some("web01"), 1) else { panic!() };
    // Another port, or the same name: similar.
    for (address, port, name) in [("10.0.0.5", 2222, None), ("10.0.0.9", 22, Some("WEB01.example.test"))] {
        let PersonHostAddition::Conflict(HostConflict::Similar(l)) = r.add_host_by_person(address, port, name, None, None, BY, false).unwrap() else { panic!() };
        assert_eq!(l[0].id, known.id);
        added(r.add_host_by_person(address, port, name, None, None, BY, true).unwrap());
    }
    // The same address: a name that differs is needed, whatever `another` says.
    for name in [None, Some("web01")] {
        for another in [false, true] {
            let a = r.add_host_by_person("10.0.0.5", 22, name, None, None, BY, another).unwrap();
            assert!(matches!(&a, PersonHostAddition::Conflict(HostConflict::SameAddress { hosts, another_possible: false }) if hosts[0].id == known.id), "{a:?}");
        }
    }
    assert!(matches!(r.add_host_by_person("10.0.0.5", 22, Some("db01"), None, None, BY, false).unwrap(), PersonHostAddition::Conflict(HostConflict::SameAddress { another_possible: true, .. })));
    let new = added(r.add_host_by_person("10.0.0.5", 22, Some("db01"), None, None, BY, true).unwrap());
    // Both records find their machine.
    assert_eq!(connect(&r, "10.0.0.5", Some("db01"), 2).first_connection().unwrap().id, new.id);
    assert!(matches!(connect(&r, "10.0.0.5", Some("web01"), 1), Observation::Known { host, name_changed: None, .. } if host.id == known.id));
}

#[test]
fn a_system_is_edited_in_one_step() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let s = r.create_system("Shop", "shop", &["retail".to_string()], BY).unwrap();
    r.create_system("Other", "other", &[], BY).unwrap();
    let before = r.last_change();
    let edit = |name: Option<&str>, prefix: Option<&str>, areas: Option<&[&str]>| SystemEdit { name: name.map(Into::into), prefix: prefix.map(Into::into), areas: areas.map(|a| a.iter().map(|g| g.to_string()).collect()) };
    assert!(matches!(r.edit_system(&s.id, &edit(Some("New"), Some("other"), None)), Err(Error::DuplicatePrefix(_))));
    assert!(matches!(r.edit_system(&s.id, &edit(Some("New"), None, Some(&["retail", "Not An Area"]))), Err(Error::Invalid { .. })));
    assert_eq!((r.last_change(), r.system(&s.id).unwrap().name.as_str()), (before, "Shop"), "a refused edit changes nothing");
    r.edit_system(&s.id, &edit(Some("Shop"), Some("shop"), Some(&[" retail", "retail", ""]))).unwrap();
    assert_eq!(r.last_change(), before, "the same values are no change (trimmed, without repeats and empty items)");
    // Several groups, in the order given; the whole list is the change.
    let (_, grouped) = r.edit_system(&s.id, &edit(None, None, Some(&["web", "retail"]))).unwrap();
    assert_eq!(grouped.areas, ["web", "retail"]);
    let before = r.last_change();

    let (old, new) = r.edit_system(&s.id, &edit(Some("Web shop"), Some("web"), Some(&[]))).unwrap();
    assert_eq!((old.prefix.as_str(), new.name.as_str(), new.prefix.as_str(), new.areas.is_empty()), ("shop", "Web shop", "web", true));
    let kinds: Vec<ChangeKind> = r.changes_since(before).into_iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        [
            ChangeKind::SystemRenamed { system: s.id.clone(), name: "Web shop".into() },
            ChangeKind::SystemPrefixSet { system: s.id.clone(), prefix: "web".into() },
            ChangeKind::SystemAreaSet { system: s.id.clone(), areas: vec![] },
        ]
    );
    assert_eq!(file_version(&d), 7, "an older build refuses kinds it cannot read, and groups (the change list names some)");
    drop(r);
    assert_eq!(registry(&d).system(&s.id).unwrap(), new);
}

#[test]
fn a_waiting_host_is_corrected_and_an_identified_one_keeps_what_its_connections_said() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let [a, b] = ["aa", "bb"].map(|p| r.create_system(p, p, &[], BY).unwrap().id);
    let h = added(r.add_host_by_person("web01.example.test", 22, Some("web1"), None, Some(&a), BY, false).unwrap());
    let other = added(r.add_host_by_person("db01.example.test", 22, Some("db01"), None, None, BY, false).unwrap());

    // An address another host has is not taken over.
    let taken = r.edit_host(&h.id, &HostEdit { address: Some(("db01.example.test".into(), 22)), ..Default::default() }, false).unwrap();
    assert!(matches!(taken, HostEdited::Conflict(HostConflict::SameAddress { hosts, another_possible: true }) if hosts[0].id == other.id));
    assert!(r.host(&h.id).unwrap().addresses[0].address.starts_with("web01"));

    let before = r.last_change();
    let edit = HostEdit { name: Some(Some("Shop front".into())), machine_name: Some(None), address: Some(("10.0.0.7".into(), 2222)), systems: Some(vec![b.clone()]) };
    let now = changed(r.edit_host(&h.id, &edit, false));
    assert_eq!((now.shown_name(), now.machine_name.as_deref(), now.systems.as_slice()), (Some("Shop front"), None, &[b.clone()][..]));
    assert_eq!(now.addresses.iter().map(|a| a.address.as_str()).collect::<Vec<_>>(), ["10.0.0.7:2222"]);
    let host = h.id.clone();
    assert_eq!(
        r.changes_since(before).into_iter().map(|c| c.kind).collect::<Vec<_>>(),
        [
            ChangeKind::HostAddressRemoved { host: host.clone(), address: "web01.example.test:22".into() },
            ChangeKind::HostAddressAdded { host: host.clone(), address: "10.0.0.7:2222".into() },
            ChangeKind::HostNameSet { host: host.clone(), machine_name: None },
            ChangeKind::HostGivenNameSet { host: host.clone(), given_name: Some("Shop front".into()) },
            ChangeKind::HostUnassigned { host: host.clone(), system: a.clone() },
            ChangeKind::HostAssigned { host: host.clone(), system: b.clone() },
        ]
    );

    // The first connection at the corrected address completes it; the person's name does not count as the machine's.
    let o = r.observe(&Evidence::new("10.0.0.7", 2222, Some("web01"), vec![fp(1)])).unwrap();
    assert_eq!(o.first_connection().unwrap().id, h.id);
    let now = r.host(&h.id).unwrap();
    assert_eq!((now.machine_name.as_deref(), now.shown_name()), (Some("web01"), Some("Shop front")));
    assert!(matches!(r.observe(&Evidence::new("10.0.0.7", 2222, Some("web01"), vec![fp(1)])).unwrap(), Observation::Known { name_changed: None, .. }));
    // From now on the address and the machine's name are not edited; a form that sends them back unchanged is fine.
    for (e, what) in [(HostEdit { address: Some(("10.0.0.8".into(), 22)), ..Default::default() }, "address"), (HostEdit { machine_name: Some(Some("x".into())), ..Default::default() }, "machine name")] {
        let e = r.edit_host(&h.id, &e, true).unwrap_err();
        assert!(matches!(&e, Error::Identified { what: w, .. } if *w == what), "{e}");
    }
    let same = HostEdit { name: Some(None), machine_name: Some(Some("web01".into())), address: Some(("10.0.0.7".into(), 2222)), systems: Some(vec![b.clone(), a.clone()]) };
    let now = changed(r.edit_host(&h.id, &same, false));
    assert_eq!((now.shown_name(), now.systems.as_slice()), (Some("web01"), &[b.clone(), a][..]));
    // An unknown system leaves everything as it was.
    let bad = HostEdit { name: Some(Some("Lost".into())), systems: Some(vec![b, "no-such".into()]), ..Default::default() };
    assert!(matches!(r.edit_host(&h.id, &bad, false), Err(Error::UnknownSystem(_))));
    assert_eq!(r.host(&h.id).unwrap().shown_name(), Some("web01"));
}

#[test]
fn a_cluster_takes_a_new_label_and_nothing_else() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let ev = ClusterEvidence::new("https://api.example.test:6443", Some("aaaaaaaa-0000-4000-8000-000000000001"), None).unwrap();
    let c = r.create_cluster(&ev, "shop", None).unwrap();
    let now = changed(r.edit_host(&c.id, &HostEdit { name: Some(Some("billing".into())), ..Default::default() }, false));
    assert_eq!((now.machine_name.as_deref(), now.given_name), (Some("billing"), None));
    assert!(matches!(r.edit_host(&c.id, &HostEdit { name: Some(None), ..Default::default() }, false), Err(Error::Invalid { .. })));
    assert!(matches!(r.edit_host(&c.id, &HostEdit { systems: Some(vec![]), ..Default::default() }, false), Err(Error::WrongKind { .. })));
    assert!(matches!(r.delete_host(&c.id, BY), Err(Error::WrongKind { .. })));
    assert_eq!(file_version(&d), 4);
}

#[test]
fn a_deleted_host_is_gone_and_a_later_connection_makes_a_new_record() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let s = r.create_system("Shop", "shop", &[], BY).unwrap();
    let Observation::New { host } = connect(&r, "web01.example.test", Some("web01"), 1) else { panic!() };
    r.assign(&host.id, &s.id).unwrap();
    let before = r.last_change();
    let done = r.delete_host(&host.id, BY).unwrap();
    assert_eq!(done.host.systems, [s.id.clone()]);
    assert!(r.hosts().is_empty() && r.hosts_of(&s.id).unwrap().is_empty());
    let changes = r.changes_since(before);
    assert!(matches!(&changes[0].kind, ChangeKind::HostUnassigned { host: h, system } if *h == host.id && *system == s.id));
    assert_eq!(serde_json::to_value(&changes[1]).unwrap(), serde_json::json!({"seq": before + 2, "at": changes[1].at, "type": "host_deleted", "host": host.id, "deleted_by": BY}));
    // Deleted twice, and a write of somebody who still holds the identifier.
    assert!(matches!(r.delete_host(&host.id, BY), Err(Error::UnknownHost(_))));
    assert!(matches!(r.assign(&host.id, &s.id), Err(Error::UnknownHost(_))));
    assert!(matches!(r.edit_host(&host.id, &HostEdit::default(), false), Err(Error::UnknownHost(_))));
    assert_eq!(r.last_change(), before + 2);
    drop(r);
    let r = registry(&d);
    let Observation::New { host: again } = connect(&r, "web01.example.test", Some("web01"), 1) else { panic!() };
    assert_ne!(again.id, host.id);
    assert!(again.systems.is_empty());
}

#[test]
fn a_host_in_use_is_told_by_its_key_name_and_address() {
    let d = tempfile::tempdir().unwrap();
    let r = registry(&d);
    let Observation::New { host } = connect(&r, "web01.example.test", Some("web01"), 1) else { panic!() };
    let at = |address: &str, name: Option<&str>, keys: Vec<Fingerprint>| host.may_be(&Evidence::new(address, 22, name, keys));
    assert!(at("10.0.0.9", None, vec![fp(1)]), "the key, at any address");
    assert!(!at("web01.example.test", Some("clone"), vec![fp(1)]), "a clone has another name");
    assert!(!at("web01.example.test", Some("web01"), vec![fp(2)]), "another key at the address is another machine now");
    assert!(at("web01.example.test", None, vec![]) && !at("db01.example.test", None, vec![]));
    let waiting = added(r.add_host_by_person("db01.example.test", 22, None, None, None, BY, false).unwrap());
    assert!(waiting.may_be(&Evidence::new("db01.example.test", 22, Some("db"), vec![fp(3)])));
}
