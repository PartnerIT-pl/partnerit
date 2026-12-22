//! Deleting a system (`Registry::delete_system`). All values are visibly fake.

use partnerit_systems::{ChangeKind, Error, Evidence, Fingerprint, FingerprintKind, Host, IssueHome, Observation, Registry};

fn host(r: &Registry, name: &str, key: &str) -> Host {
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{key}")).unwrap();
    match r.observe(&Evidence::new(&format!("{name}.example.test"), 22, Some(name), vec![fp])).unwrap() {
        Observation::New { host } => host,
        other => panic!("{other:?}"),
    }
}

#[test]
fn deleting_a_system_unassigns_its_hosts_keeps_a_tombstone_and_frees_the_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let a = host(&r, "web01", "fakeA");
    let b = host(&r, "db01", "fakeB");
    let c = host(&r, "app01", "fakeC");
    let shop = r.create_system("Shop", "shop", &["retail".to_string()], "user-a").unwrap();
    let other = r.create_system("Other", "other", &[], "user-a").unwrap();
    r.assign(&a.id, &shop.id).unwrap();
    r.assign(&a.id, &other.id).unwrap();
    r.assign(&b.id, &shop.id).unwrap();
    r.assign(&c.id, &other.id).unwrap();
    let before = r.last_change();

    let d = r.delete_system(&shop.id, "user-b").unwrap();
    assert_eq!(d.system, shop);
    assert_eq!(d.unassigned_hosts, [a.id.clone(), b.id.clone()]);
    assert_eq!(r.systems(), [other.clone()]);
    assert_eq!(r.host(&a.id).unwrap().systems, [other.id.clone()], "the placement in the other system stays");
    assert!(r.host(&b.id).unwrap().systems.is_empty(), "the host stays, without a system");
    assert!(matches!(r.issue_homes(&b.id).unwrap()[0], IssueHome::General { .. }));
    assert!(r.is_deleted(&shop.id) && !r.is_deleted(&other.id));

    // The changes: one unassignment per host, then the deletion; no name or prefix in it.
    let changes = r.changes_since(before);
    assert_eq!(changes.len(), 3);
    assert!(matches!(&changes[0].kind, ChangeKind::HostUnassigned { host, system } if host == &a.id && system == &shop.id));
    assert!(matches!(&changes[1].kind, ChangeKind::HostUnassigned { host, system } if host == &b.id && system == &shop.id));
    assert!(matches!(&changes[2].kind, ChangeKind::SystemDeleted { system, deleted_by } if system == &shop.id && deleted_by == "user-b"));
    let json = serde_json::to_value(&changes[2]).unwrap();
    assert_eq!(json["type"], "system_deleted");
    assert!(!json.to_string().contains("Shop") && !json.to_string().contains("\"shop\""), "{json}");

    // Deleted twice, an unknown one, and a host placed in it afterwards.
    assert!(matches!(r.delete_system(&shop.id, "user-b"), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.assign(&c.id, &shop.id), Err(Error::UnknownSystem(_))));
    assert_eq!(r.last_change(), before + 3, "a refused call records nothing");

    // Another station still describes the system: it is not brought back, whatever it offers.
    assert!(matches!(r.adopt_system(&shop.id.to_ascii_uppercase(), "Shop", "shop", &[], "user-b"), Err(Error::DeletedSystem(id)) if id == shop.id));
    assert!(matches!(r.adopt_system(&shop.id, "Shop v2", "shop2", &[], "user-b"), Err(Error::DeletedSystem(_))));
    assert_eq!(r.systems().len(), 1);

    // A new system may take the prefix: it is another system.
    let again = r.create_system("Shop again", "shop", &[], "user-b").unwrap();
    assert_ne!(again.id, shop.id);
    assert!(!r.is_deleted(&again.id));
    drop(r);

    // Everything survives a reopen.
    let r = Registry::open(dir.path()).unwrap();
    assert!(r.is_deleted(&shop.id));
    assert!(matches!(r.adopt_system(&shop.id, "Shop", "shop3", &[], "user-b"), Err(Error::DeletedSystem(_))));
    assert_eq!(r.systems().len(), 2);
}

#[test]
fn deleting_a_system_without_hosts_records_only_the_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let s = r.create_system("Empty", "empty", &[], "user-a").unwrap();
    let d = r.delete_system(&s.id, "user-a").unwrap();
    assert!(d.unassigned_hosts.is_empty());
    assert!(matches!(r.changes_since(1).as_slice(), [c] if matches!(c.kind, ChangeKind::SystemDeleted { .. })));
    assert!(matches!(r.delete_system("not-a-uuid", "user-a"), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.delete_system(&s.id, "bad\nuser"), Err(Error::Invalid { .. })));
}
