//! Adopting a system of another station (`Registry::adopt_system`). All values are visibly fake.

use partnerit_systems::{Adoption, ChangeKind, Error, Registry, FILE_NAME};

#[test]
fn adopting_a_remote_system_keeps_its_identity_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let id = "5e5e5e5e-0000-4000-8000-0000000000a1";
    let made = match r.adopt_system(&id.to_ascii_uppercase(), " Billing ", "bil", &["finance".to_string()], "user-b").unwrap() {
        Adoption::Created(s) => s,
        o => panic!("{o:?}"),
    };
    assert_eq!((made.id.as_str(), made.name.as_str(), made.prefix.as_str(), made.areas.as_slice()), (id, "Billing", "bil", ["finance".to_string()].as_slice()));
    let last = r.changes_since(0).pop().unwrap();
    assert!(matches!(&last.kind, ChangeKind::SystemCreated { system, adopted: true, .. } if system == id), "{last:?}");
    assert_eq!(serde_json::to_value(&last).unwrap()["adopted"], true);
    let seq = r.last_change();

    // Twice: nothing changes.
    match r.adopt_system(id, "Billing", "bil", &["finance".to_string()], "user-b").unwrap() {
        Adoption::Existing { differs, .. } => assert!(differs.is_empty()),
        o => panic!("{o:?}"),
    }
    assert_eq!(r.last_change(), seq);
    // The same identifier offered under another name: the local system stays, the difference is reported.
    match r.adopt_system(id, "Billing v2", "bil", &[], "user-b").unwrap() {
        Adoption::Existing { system, differs } => {
            assert_eq!(system.name, "Billing");
            assert_eq!(differs, vec!["name", "areas"]);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(r.last_change(), seq);

    // A local system that already uses the prefix: refused, nothing added.
    r.create_system("Local", "loc", &[], "user-b").unwrap();
    let before = r.systems().len();
    assert!(matches!(r.adopt_system("5e5e5e5e-0000-4000-8000-0000000000a2", "Other", "loc", &[], "user-b"), Err(Error::DuplicatePrefix(p)) if p == "loc"));
    assert_eq!(r.systems().len(), before);

    // Hostile values are refused like local input.
    let long = "n".repeat(101);
    for (id, name, prefix, area) in [
        ("../../etc", "x", "aa", vec![]),
        ("5e5e5e5e-0000-4000-8000-0000000000a3", "a\u{7}b", "aa", vec![]),
        ("5e5e5e5e-0000-4000-8000-0000000000a3", "ok", "A-B", vec![]),
        ("5e5e5e5e-0000-4000-8000-0000000000a3", "ok", "ab", vec!["../up".to_string()]),
        ("5e5e5e5e-0000-4000-8000-0000000000a3", "ok", "ab", (0..17).map(|i| format!("g{i}")).collect()),
        ("5e5e5e5e-0000-4000-8000-0000000000a3", long.as_str(), "ab", vec![]),
    ] {
        assert!(matches!(r.adopt_system(id, name, prefix, &area, "user-b"), Err(Error::Invalid { .. })), "{id} {name} {prefix} {area:?}");
    }
    drop(r);
    // The flag survives a reopen; a locally made system has no flag in the file.
    let r = Registry::open(dir.path()).unwrap();
    let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap();
    assert_eq!(text.matches("\"adopted\"").count(), 1, "only the adopted system carries the flag");
    assert_eq!(r.system(id).unwrap().name, "Billing");
}
