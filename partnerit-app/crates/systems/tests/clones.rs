//! What a person's answer to an open question about a machine with a known key leaves in the registry, so that the next
//! connection finds the right record (`Registry::lookup`). All values are visibly fake.

use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Lookup, Observation, Registry};

fn key(n: u8) -> Vec<Fingerprint> {
    vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fakeCloneKey{n}")).unwrap()]
}

fn ev(host: &str, name: Option<&str>, n: u8) -> Evidence {
    Evidence::new(host, 22, name, key(n))
}

fn open() -> (tempfile::TempDir, Registry) {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    (dir, r)
}

fn first(r: &Registry, e: &Evidence) -> partnerit_systems::Host {
    match r.observe(e).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    }
}

#[test]
fn a_clone_under_another_name_is_a_question_and_another_machine_answers_it_for_good() {
    let (_d, r) = open();
    let original = first(&r, &ev("alder.example.test", Some("alder"), 1));
    let clone = ev("alder-dev.example.test", Some("alder-dev"), 1);
    assert!(matches!(r.lookup(&clone), Lookup::NameDiffers { .. }));
    let own = r.create_host(&clone).unwrap();
    assert_eq!(r.lookup(&clone).known().map(|h| h.id), Some(own.id.clone()));
    assert_eq!(r.lookup(&ev("alder.example.test", Some("alder"), 1)).known().map(|h| h.id), Some(original.id));
}

#[test]
fn a_renamed_machine_is_the_same_one_after_the_name_is_accepted() {
    let (_d, r) = open();
    let host = first(&r, &ev("web01.example.test", Some("web01"), 2));
    let renamed = ev("web01.example.test", Some("shop-web"), 2);
    assert!(matches!(r.lookup(&renamed), Lookup::NameDiffers { .. }));
    r.set_machine_name(&host.id, "shop-web").unwrap();
    assert_eq!(r.lookup(&renamed).known().map(|h| h.id), Some(host.id));
}

#[test]
fn a_reinstalled_machine_is_the_same_one_after_its_new_key_is_added() {
    let (_d, r) = open();
    let host = first(&r, &ev("db01.example.test", Some("db01"), 3));
    let reinstalled = ev("db01.example.test", Some("db01"), 4);
    assert!(matches!(r.lookup(&reinstalled), Lookup::KeyChanged { .. }));
    r.add_fingerprints(&host.id, &reinstalled.fingerprints).unwrap();
    assert_eq!(r.lookup(&reinstalled).known().map(|h| h.id), Some(host.id));
}

#[test]
fn an_unnamed_machine_among_clones_is_settled_by_the_address() {
    let (_d, r) = open();
    let a = first(&r, &ev("a.example.test", Some("a"), 5));
    let b = r.create_host(&ev("b.example.test", Some("b"), 5)).unwrap();
    let unnamed = ev("c.example.test", None, 5);
    assert!(matches!(r.lookup(&unnamed), Lookup::Ambiguous { .. }));
    r.settle_here(&b.id, &unnamed).unwrap();
    assert_eq!(r.lookup(&unnamed).known().map(|h| h.id), Some(b.id.clone()));
    // The other record is as it was.
    assert_eq!(r.lookup(&ev("a.example.test", Some("a"), 5)).known().map(|h| h.id), Some(a.id));
}

#[test]
fn records_with_one_name_key_and_address_are_settled_by_taking_the_address_off_the_others() {
    let (_d, r) = open();
    let a = first(&r, &ev("x.example.test", Some("x"), 6));
    // The second record has the same name and key and, by hand, was reached at the same address and another one.
    let b = r.create_host(&ev("x.example.test", Some("x"), 6)).unwrap();
    let there = ev("x.example.test", Some("x"), 6);
    assert!(matches!(r.lookup(&there), Lookup::Ambiguous { .. }));
    // The other record would be left without an address: refused, the person deletes the duplicate.
    assert!(r.settle_here(&a.id, &there).is_err());
    // Once the first record was reached at another address too, the person can say the machine is the second one.
    r.observe(&ev("x2.example.test", Some("x"), 6)).unwrap();
    assert!(matches!(r.lookup(&there), Lookup::Ambiguous { .. }));
    r.settle_here(&b.id, &there).unwrap();
    assert_eq!(r.lookup(&there).known().map(|h| h.id), Some(b.id));
    assert_eq!(r.lookup(&ev("x2.example.test", Some("x"), 6)).known().map(|h| h.id), Some(a.id));
}

#[test]
fn a_clone_with_the_same_name_is_split_off_by_its_address() {
    let (_d, r) = open();
    let host = first(&r, &ev("alder.example.test", Some("alder"), 7));
    let clone = ev("10.0.0.7", Some("alder"), 7);
    assert!(matches!(r.observe(&clone).unwrap(), Observation::Known { address_added: true, .. }), "joined: one machine at two addresses");
    assert_eq!(r.lookup(&clone).known().map(|h| h.id.clone()), Some(host.id.clone()));
    // The only address cannot be split off, nor one the host does not have.
    assert!(r.split_address(&host.id, "elsewhere.example.test:22").is_err());
    let split = r.split_address(&host.id, "10.0.0.7:22").unwrap();
    assert_ne!(split.id, host.id);
    assert_eq!((split.machine_name.as_deref(), split.addresses.len()), (Some("alder"), 1));
    assert_eq!(r.lookup(&clone).known().map(|h| h.id), Some(split.id.clone()));
    assert_eq!(r.lookup(&ev("alder.example.test", Some("alder"), 7)).known().map(|h| h.id), Some(host.id.clone()));
    assert!(r.split_address(&host.id, "alder.example.test:22").is_err(), "its only address");
}

#[test]
fn asking_records_nothing() {
    let (_d, r) = open();
    first(&r, &ev("alder.example.test", Some("alder"), 8));
    let seq = r.last_change();
    for e in [ev("alder-dev.example.test", Some("alder-dev"), 8), ev("other.example.test", Some("other"), 9), ev("alder.example.test", Some("alder"), 8)] {
        let _ = r.lookup(&e);
    }
    assert_eq!(r.last_change(), seq);
}
