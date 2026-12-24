//! Behaviour of the registry through its public API. All values are visibly fake.

use std::sync::{Arc, Mutex};

use partnerit_systems::{
    format_address, ChangeKind, Error, Evidence, Fingerprint, FingerprintKind, IssueHome, Observation, Registry, FILE_NAME,
};
use time::OffsetDateTime;

fn fp(value: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{value}")).unwrap()
}

fn ev(host: &str, port: u16, name: Option<&str>, fps: &[&str]) -> Evidence {
    Evidence::new(host, port, name, fps.iter().map(|f| fp(f)).collect())
}

fn open(dir: &std::path::Path) -> Registry {
    Registry::open(dir).unwrap()
}

fn host_of(o: Observation) -> partnerit_systems::Host {
    match o {
        Observation::New { host } | Observation::KeyChanged { host } | Observation::Known { host, .. } => host,
        Observation::Unidentified => panic!("unidentified"),
        Observation::Ambiguous { .. } => panic!("ambiguous"),
    }
}

#[test]
fn new_host_then_known_host() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h = match r.observe(&ev("Web1.example", 22, Some("web1"), &["aaa"])).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    };
    assert_eq!(h.machine_name.as_deref(), Some("web1"));
    assert_eq!(h.addresses.len(), 1);
    assert_eq!(h.addresses[0].address, "web1.example:22", "host name in lower case");
    assert!(h.systems.is_empty());
    assert_eq!(h.id.len(), 36);
    match r.observe(&ev("web1.example", 22, Some("WEB1"), &["aaa"])).unwrap() {
        Observation::Known { host, name_changed, address_added, fingerprints_added } => {
            assert_eq!(host.id, h.id);
            assert!(name_changed.is_none(), "case does not count as a change");
            assert!(!address_added);
            assert_eq!(fingerprints_added, 0);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(r.hosts().len(), 1);
}

#[test]
fn known_host_at_a_new_address() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let id = host_of(r.observe(&ev("10.0.0.5", 22, Some("db1"), &["k1"])).unwrap()).id;
    match r.observe(&ev("db1.example", 2222, Some("db1"), &["k1"])).unwrap() {
        Observation::Known { host, address_added, .. } => {
            assert_eq!(host.id, id);
            assert!(address_added);
            let addrs: Vec<_> = host.addresses.iter().map(|a| a.address.as_str()).collect();
            assert_eq!(addrs, ["10.0.0.5:22", "db1.example:2222"]);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(r.hosts().len(), 1);
    assert!(r.changes_since(0).iter().any(|c| matches!(&c.kind, ChangeKind::HostAddressAdded { address, .. } if address == "db1.example:2222")));
}

#[test]
fn changed_key_at_a_known_address_is_not_merged() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let old = host_of(r.observe(&ev("10.0.0.5", 22, Some("db1"), &["old-key"])).unwrap());
    let before = r.changes_since(0).len();
    match r.observe(&ev("10.0.0.5", 22, Some("db1"), &["new-key"])).unwrap() {
        Observation::KeyChanged { host } => assert_eq!(host.id, old.id),
        o => panic!("{o:?}"),
    }
    assert_eq!(r.hosts().len(), 1, "nothing was created or merged");
    assert_eq!(r.hosts()[0].fingerprints, old.fingerprints);
    assert_eq!(r.changes_since(0).len(), before);
    // The human says "reinstalled": the new fingerprint joins the host.
    assert_eq!(r.add_fingerprints(&old.id, &[fp("new-key"), fp("new-key")]).unwrap(), 1);
    assert!(matches!(r.observe(&ev("10.0.0.5", 22, Some("db1"), &["new-key"])).unwrap(), Observation::Known { host, .. } if host.id == old.id));
    // The human says "a different machine": a separate record, with the same address.
    let dir2 = tempfile::tempdir().unwrap();
    let r2 = open(dir2.path());
    let old2 = host_of(r2.observe(&ev("10.0.0.5", 22, Some("db1"), &["old-key"])).unwrap());
    let other = r2.create_host(&ev("10.0.0.5", 22, Some("db1"), &["new-key"])).unwrap();
    assert_ne!(other.id, old2.id);
    assert_eq!(r2.hosts().len(), 2);
}

#[test]
fn changed_key_with_another_name_or_address_is_a_new_host() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    r.observe(&ev("10.0.0.5", 22, Some("db1"), &["k1"])).unwrap();
    assert!(matches!(r.observe(&ev("10.0.0.5", 22, Some("db2"), &["k2"])).unwrap(), Observation::New { .. }), "other name at the same address");
    assert!(matches!(r.observe(&ev("10.0.0.6", 22, Some("db1"), &["k3"])).unwrap(), Observation::New { .. }), "same name at another address");
    assert!(matches!(r.observe(&ev("10.0.0.5", 22, None, &["k4"])).unwrap(), Observation::New { .. }), "no name: no match by name");
}

#[test]
fn name_change_is_reported_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let id = host_of(r.observe(&ev("h", 22, Some("old-name"), &["k"])).unwrap()).id;
    match r.observe(&ev("h", 22, Some("new-name"), &["k"])).unwrap() {
        Observation::Known { host, name_changed: Some(c), .. } => {
            assert_eq!((c.stored.as_str(), c.reported.as_str()), ("old-name", "new-name"));
            assert_eq!(host.machine_name.as_deref(), Some("old-name"));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(r.host(&id).unwrap().machine_name.as_deref(), Some("old-name"));
    r.set_machine_name(&id, "new-name").unwrap();
    assert_eq!(r.host(&id).unwrap().machine_name.as_deref(), Some("new-name"));
    // A host first seen without a name takes the first reported one.
    let id2 = host_of(r.observe(&ev("h2", 22, None, &["k2"])).unwrap()).id;
    match r.observe(&ev("h2", 22, Some("later"), &["k2"])).unwrap() {
        Observation::Known { host, name_changed: None, .. } => assert_eq!(host.machine_name.as_deref(), Some("later")),
        o => panic!("{o:?}"),
    }
    assert_eq!(r.host(&id2).unwrap().machine_name.as_deref(), Some("later"));
}

#[test]
fn cloned_fingerprints_are_told_apart_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let a = host_of(r.observe(&ev("10.0.0.1", 22, Some("node-a"), &["shared"])).unwrap());
    // A clone shows up with the same key and another name: reported as a name change of `a`; the human says "a
    // different machine".
    assert!(matches!(r.observe(&ev("10.0.0.2", 22, Some("node-b"), &["shared"])).unwrap(), Observation::Known { name_changed: Some(_), address_added: false, .. }));
    assert_eq!(r.host(&a.id).unwrap().addresses.len(), 1, "the clone's address was not put on the original");
    let b = r.create_host(&ev("10.0.0.2", 22, Some("node-b"), &["shared"])).unwrap();
    assert_ne!(a.id, b.id);
    // From now on the name decides.
    assert_eq!(host_of(r.observe(&ev("10.0.0.9", 22, Some("node-b"), &["shared"])).unwrap()).id, b.id);
    assert_eq!(host_of(r.observe(&ev("10.0.0.9", 22, Some("NODE-A"), &["shared"])).unwrap()).id, a.id);
    // A name that matches neither: the address decides, then the oldest record; the mismatch is reported.
    match r.observe(&ev("10.0.0.2", 22, Some("node-c"), &["shared"])).unwrap() {
        Observation::Known { host, name_changed: Some(c), .. } => {
            assert_eq!(host.id, b.id, "reached at 10.0.0.2 before");
            assert!(!host.addresses.iter().any(|a| a.address == "10.9.9.9:22"));
            assert_eq!(c.stored, "node-b");
        }
        o => panic!("{o:?}"),
    }
    match r.observe(&ev("10.9.9.9", 22, Some("node-c"), &["shared"])).unwrap() {
        Observation::Known { host, .. } => assert_eq!(host.id, a.id, "the oldest record"),
        o => panic!("{o:?}"),
    }
    // Both match by name and by address (the same name on both clones): ambiguous, and nothing is recorded.
    let c = r.create_host(&ev("10.0.0.1", 22, Some("node-a"), &["shared"])).unwrap();
    assert_ne!(c.id, a.id);
    let changes = r.changes_since(0).len();
    match r.observe(&ev("10.0.0.1", 22, Some("node-a"), &["shared", "extra"])).unwrap() {
        Observation::Ambiguous { hosts } => {
            let mut ids: Vec<_> = hosts.iter().map(|h| h.id.clone()).collect();
            ids.sort();
            let mut want = vec![a.id.clone(), c.id.clone()];
            want.sort();
            assert_eq!(ids, want);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(r.changes_since(0).len(), changes, "nothing was recorded");
    assert_eq!(r.host(&a.id).unwrap().fingerprints.len(), 1);
}

#[test]
fn rdp_certificate_fingerprints_take_the_same_path_as_host_keys() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let cert = |v: &str| Fingerprint::new(FingerprintKind::RdpCertificate, "x509", &format!("SHA256:{v}")).unwrap();
    let rdp = |host: &str, name: Option<&str>, fps: Vec<Fingerprint>| Evidence::new(host, 3389, name, fps);
    // A new host is recognised by its certificate, with the computer name as the machine name.
    let h = host_of(r.observe(&rdp("win1.example", Some("WIN1"), vec![cert("rdp-a")])).unwrap());
    assert_eq!(h.fingerprints[0].kind, FingerprintKind::RdpCertificate);
    assert_eq!(h.addresses[0].address, "win1.example:3389");
    // The same certificate at another address is the same host.
    match r.observe(&rdp("10.0.0.7", Some("win1"), vec![cert("rdp-a")])).unwrap() {
        Observation::Known { host, address_added, .. } => {
            assert_eq!(host.id, h.id);
            assert!(address_added);
        }
        o => panic!("{o:?}"),
    }
    // Evidence that carries a host key and the certificate together adds the host key to the same record.
    match r.observe(&rdp("10.0.0.7", Some("win1"), vec![cert("rdp-a"), fp("ssh-a")])).unwrap() {
        Observation::Known { host, fingerprints_added, .. } => {
            assert_eq!(host.id, h.id);
            assert_eq!(fingerprints_added, 1);
        }
        o => panic!("{o:?}"),
    }
    // Later the host key alone recognises that host.
    assert_eq!(host_of(r.observe(&ev("10.0.0.7", 22, Some("win1"), &["ssh-a"])).unwrap()).id, h.id);
    // A certificate and a host key with the same printed value are different evidence: kind is part of the identity.
    assert!(matches!(r.observe(&rdp("other.example", Some("other"), vec![cert("ssh-a")])).unwrap(), Observation::New { .. }));
    // A regenerated certificate at a known address is reported as a changed key, as for SSH; nothing is created.
    assert!(matches!(r.observe(&rdp("win1.example", Some("win1"), vec![cert("rdp-b")])).unwrap(), Observation::KeyChanged { .. }));
    assert_eq!(r.hosts().len(), 2);
}

#[test]
fn a_short_name_and_its_qualified_form_are_one_name() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let a = host_of(r.observe(&ev("10.0.0.1", 22, Some("web01"), &["k"])).unwrap());
    for reported in ["web01.example.com", "WEB01.Example.COM", "Web01"] {
        match r.observe(&ev("10.0.0.1", 22, Some(reported), &["k"])).unwrap() {
            Observation::Known { host, name_changed: None, .. } => assert_eq!(host.id, a.id),
            o => panic!("{reported}: {o:?}"),
        }
    }
    // Not a first label: still a different name.
    for reported in ["web010", "web01x.example.com", "xweb01"] {
        assert!(matches!(r.observe(&ev("10.0.0.1", 22, Some(reported), &["k"])).unwrap(), Observation::Known { name_changed: Some(_), .. }), "{reported}");
    }
    // Two qualified names that differ in a later label are different.
    let b = host_of(r.observe(&ev("10.0.0.2", 22, Some("db.a.example"), &["k2"])).unwrap());
    assert!(matches!(r.observe(&ev("10.0.0.2", 22, Some("db.b.example"), &["k2"])).unwrap(), Observation::Known { name_changed: Some(_), .. }));
    assert!(matches!(r.observe(&ev("10.0.0.2", 22, Some("db"), &["k2"])).unwrap(), Observation::Known { name_changed: None, host, .. } if host.id == b.id));
}

#[test]
fn evidence_without_a_fingerprint_matches_nothing_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    r.observe(&ev("10.0.0.5", 22, Some("db1"), &["k1"])).unwrap();
    let changes = r.last_change();
    assert_eq!(r.observe(&ev("10.0.0.5", 22, Some("db1"), &[])).unwrap(), Observation::Unidentified);
    assert_eq!(r.hosts().len(), 1);
    assert_eq!(r.last_change(), changes);
    assert!(!dir.path().join("nothing").exists());
    let empty = tempfile::tempdir().unwrap();
    let r2 = open(empty.path());
    assert_eq!(r2.observe(&ev("x", 22, None, &[])).unwrap(), Observation::Unidentified);
    assert!(!empty.path().join(FILE_NAME).exists(), "nothing was written");
}

#[test]
fn invalid_fingerprints_and_addresses_are_refused() {
    assert!(Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "MD5:aa:bb").is_err());
    assert!(Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:").is_err());
    assert!(Fingerprint::new(FingerprintKind::SshHostKey, "", "SHA256:abc").is_err());
    assert!(Fingerprint::new(FingerprintKind::RdpCertificate, "x509", "SHA256:AB:CD").is_ok());
    assert_eq!(format_address("[::1]", 22), "[::1]:22");
    assert_eq!(format_address("HOST", 2222), "host:2222");
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let bad = Evidence { address: " ".into(), machine_name: None, fingerprints: vec![fp("x")] };
    assert!(matches!(r.observe(&bad), Err(Error::Invalid { .. })));
}

#[test]
fn systems_create_assign_unassign_rename() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h1 = host_of(r.observe(&ev("a", 22, Some("a"), &["ka"])).unwrap()).id;
    let h2 = host_of(r.observe(&ev("b", 22, Some("b"), &["kb"])).unwrap()).id;
    let s = r.create_system("  Billing  ", "bill", &["prod".to_string()], "user-1").unwrap();
    assert_eq!(s.name, "Billing");
    assert_eq!((s.prefix.as_str(), s.areas.as_slice(), s.created_by.as_str()), ("bill", ["prod".to_string()].as_slice(), "user-1"));
    assert!(s.created_at.ends_with('Z') && s.created_at.len() == 24, "{}", s.created_at);
    // Errors.
    assert!(matches!(r.create_system("Other", "bill", &[], "u"), Err(Error::DuplicatePrefix(p)) if p == "bill"));
    for bad in ["", "a", "Bill", "1bill", "bi-ll", "waytoolongprefix"] {
        assert!(matches!(r.create_system("X", bad, &[], "u"), Err(Error::Invalid { .. })), "{bad}");
    }
    assert!(matches!(r.create_system("X", "okay", &["Bad Area".to_string()], "u"), Err(Error::Invalid { .. })));
    assert!(matches!(r.create_system("  ", "okay", &[], "u"), Err(Error::Invalid { .. })));
    assert!(matches!(r.create_system("X", "okay", &[], ""), Err(Error::Invalid { .. })));
    assert_eq!(r.systems().len(), 1, "failed creations left nothing");
    assert!(matches!(r.assign("nope", &s.id), Err(Error::UnknownHost(_))));
    assert!(matches!(r.assign(&h1, "nope"), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.unassign("nope", &s.id), Err(Error::UnknownHost(_))));
    assert!(matches!(r.rename_system("nope", "x"), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.hosts_of("nope"), Err(Error::UnknownSystem(_))));
    assert!(matches!(r.systems_of("nope"), Err(Error::UnknownHost(_))));
    // Placements.
    assert!(r.systems_of(&h1).unwrap().is_empty());
    r.assign(&h1, &s.id).unwrap();
    r.assign(&h1, &s.id).unwrap();
    r.assign(&h2, &s.id).unwrap();
    assert_eq!(r.systems_of(&h1).unwrap().iter().map(|x| x.id.clone()).collect::<Vec<_>>(), [s.id.clone()], "a placement it has changes nothing");
    assert_eq!(r.hosts_of(&s.id).unwrap().len(), 2);
    let s2 = r.create_system("Mail", "mail", &[], "user-1").unwrap();
    // A second system is a second placement, not a refusal.
    r.assign(&h1, &s2.id).unwrap();
    assert_eq!(r.systems_of(&h1).unwrap().iter().map(|x| x.id.clone()).collect::<Vec<_>>(), [s.id.clone(), s2.id.clone()], "in the order they were added");
    assert_eq!(r.host(&h1).unwrap().systems, [s.id.clone(), s2.id.clone()]);
    assert_eq!(r.hosts_of(&s2.id).unwrap().len(), 1);
    // Taking it out of one system removes that pair only.
    r.unassign(&h1, &s.id).unwrap();
    r.unassign(&h1, &s.id).unwrap();
    assert_eq!(r.hosts_of(&s.id).unwrap().len(), 1);
    assert_eq!(r.host(&h1).unwrap().systems, [s2.id.clone()]);
    // A pair the host does not have (also of an unknown system) changes nothing.
    let before = r.last_change();
    r.unassign(&h2, &s2.id).unwrap();
    r.unassign(&h2, "nope").unwrap();
    assert_eq!(r.last_change(), before);
    r.rename_system(&s.id, "Billing 2").unwrap();
    r.rename_system(&s.id, "Billing 2").unwrap();
    let again = r.system(&s.id).unwrap();
    assert_eq!((again.name.as_str(), again.id.as_str(), again.prefix.as_str()), ("Billing 2", s.id.as_str(), "bill"));
}

#[test]
fn issue_homes_for_hosts_in_none_one_and_two_systems() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h = host_of(r.observe(&ev("a", 22, Some("a"), &["ka"])).unwrap());
    let label = format!("host:{}", &h.id.replace('-', "")[..8]);
    assert_eq!(h.short_id().len(), 8);
    assert_eq!(r.issue_homes(&h.id).unwrap(), [IssueHome::General { label: label.clone() }]);
    let s = r.create_system("S", "ss", &[], "u").unwrap();
    let s2 = r.create_system("T", "tt", &[], "u").unwrap();
    r.assign(&h.id, &s.id).unwrap();
    assert_eq!(r.issue_homes(&h.id).unwrap(), [IssueHome::System(s.id.clone())]);
    r.assign(&h.id, &s2.id).unwrap();
    assert_eq!(r.issue_homes(&h.id).unwrap(), [IssueHome::System(s.id.clone()), IssueHome::System(s2.id.clone())]);
    r.unassign(&h.id, &s.id).unwrap();
    r.unassign(&h.id, &s2.id).unwrap();
    assert_eq!(r.issue_homes(&h.id).unwrap(), [IssueHome::General { label }], "the label is stable");
    assert!(matches!(r.issue_homes("nope"), Err(Error::UnknownHost(_))));
}

/// On every way that makes a system; one that the organisation has already is taken over as it is (job-d4r7).
#[test]
fn a_new_system_never_gets_the_prefix_of_the_general_issues() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let reserved = |e: Error| matches!(e, Error::ReservedPrefix(p) if p == "general");
    assert!(reserved(r.create_system("General", "general", &[], "u").unwrap_err()));
    assert!(reserved(r.create_system_by_person("General", "general", &[], "u", true).unwrap_err()));
    assert!(reserved(r.create_system_by_agent("General", "general", &[], "claude:c1", "found it", true).unwrap_err()));
    let from = r.create_system("Shop", "shop", &[], "u").unwrap();
    let h = r.create_host(&Evidence::new("web01.example.test", 22, Some("web01"), vec![])).unwrap();
    r.assign(&h.id, &from.id).unwrap();
    let to = partnerit_systems::MoveTarget::New { id: r.new_system_id(), name: "General".into(), prefix: "general".into(), areas: vec![], workspace: None };
    assert!(reserved(r.move_hosts(&[h.id.clone()], &from.id, &to, "u").unwrap_err()));
    assert_eq!((r.systems().len(), r.host(&h.id).unwrap().systems), (1, vec![from.id.clone()]), "nothing changed");
    r.adopt_system("5e5e5e5e-0000-4000-8000-0000000000a9", "General", "general", &[], "user-b").unwrap();
}

#[test]
fn rules_match_partnerit_beads() {
    let prefixes = ["", "a", "ab", "Ab", "1ab", "a-b", "a_b", "abcdefghijkl", "abcdefghijklm", "a1", "ab ", "é1"];
    for p in prefixes {
        assert_eq!(partnerit_systems::validate_prefix(p).is_ok(), partnerit_beads::validate_prefix(p).is_ok(), "prefix {p:?}");
    }
    assert_eq!(partnerit_systems::GENERAL_PREFIX, partnerit_beads::tool::general_prefix());
    let areas = ["", "a", "A", "-a", "_a", "a-b_c", "a b", &"a".repeat(63), &"a".repeat(64)];
    for a in areas {
        assert_eq!(partnerit_systems::validate_area(a).is_ok(), partnerit_beads::Target::area(a).is_ok(), "area {a:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let s = r.create_system("S", "ss", &[], "u").unwrap();
    assert_eq!(partnerit_beads::Target::system(&s.id).unwrap(), partnerit_beads::Target::System(s.id.clone()), "the identifier is a UUID partnerit-beads accepts");
}

#[test]
fn persistence_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let (hosts, systems) = {
        let r = open(dir.path());
        let h = host_of(r.observe(&ev("a.example", 2222, Some("a"), &["ka", "kb"])).unwrap());
        let s = r.create_system("S", "ss", &["prod".to_string()], "u").unwrap();
        r.assign(&h.id, &s.id).unwrap();
        (r.hosts(), r.systems())
    };
    let r = open(dir.path());
    assert_eq!(r.hosts(), hosts);
    assert_eq!(r.systems(), systems);
    assert_eq!(r.changes_since(0).len(), 3);
    // The file: versioned JSON, private, no leftover temporary file.
    let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["version"], 7, "a system group needs version 7");
    assert_eq!(v["systems"][0]["areas"], serde_json::json!(["prod"]));
    assert_eq!(v["hosts"][0]["systems"][0], systems[0].id);
    assert!(v["hosts"][0].get("system").is_none());
    assert_eq!(v["hosts"][0]["fingerprints"][0]["kind"], "ssh-host-key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.path().join(FILE_NAME)).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn corrupt_and_newer_files_are_refused_and_left_alone() {
    for (content, newer) in [("{ not json", false), ("{\"version\": 1, \"hosts\": 5}", false), ("{\"hosts\": []}", false), ("{\"version\": 8, \"hosts\": [], \"future\": true}", true)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, content).unwrap();
        let err = Registry::open(dir.path()).err().expect("refused");
        let shown = err.to_string();
        assert!(shown.contains(&path.display().to_string()), "{shown}");
        assert_eq!(matches!(err, Error::NewerVersion { found: 8, .. }), newer, "{shown}");
        assert_eq!(matches!(err, Error::Corrupt { .. }), !newer, "{shown}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "never overwritten");
        // The lock was released with the failed open.
        std::fs::remove_file(&path).unwrap();
        Registry::open(dir.path()).unwrap();
    }
}

#[test]
fn a_second_open_is_refused_while_the_first_lives() {
    let dir = tempfile::tempdir().unwrap();
    let first = open(dir.path());
    let err = Registry::open(dir.path()).err().expect("refused");
    assert!(matches!(err, Error::Locked { .. }), "{err}");
    assert!(err.to_string().contains("systems.lock"), "{err}");
    drop(first);
    open(dir.path());
}

/// Child side of `a_second_process_is_refused`: does nothing unless the parent sets the directory.
#[test]
fn child_probe() {
    let Ok(dir) = std::env::var("PARTNERIT_SYSTEMS_PROBE_DIR") else { return };
    match Registry::open(std::path::Path::new(&dir)) {
        Err(Error::Locked { .. }) => println!("PROBE:REFUSED"),
        Err(e) => println!("PROBE:OTHER {e}"),
        Ok(_) => println!("PROBE:OPENED"),
    }
}

#[test]
fn a_second_process_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let held = open(dir.path());
    let run = |dir: &std::path::Path| {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_probe", "--nocapture", "--test-threads=1"])
            .env("PARTNERIT_SYSTEMS_PROBE_DIR", dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let out = run(dir.path());
    assert!(out.contains("PROBE:REFUSED"), "{out}");
    drop(held);
    let out = run(dir.path());
    assert!(out.contains("PROBE:OPENED"), "{out}");
}

#[test]
fn concurrent_use_in_one_process_is_safe() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(open(dir.path()));
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let r = r.clone();
            std::thread::spawn(move || {
                for j in 0..5 {
                    r.observe(&ev(&format!("h{i}-{j}"), 22, Some(&format!("n{i}-{j}")), &[&format!("k{i}-{j}")])).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(r.hosts().len(), 40);
    let seqs: Vec<u64> = r.changes_since(0).iter().map(|c| c.seq).collect();
    assert_eq!(seqs, (1..=40).collect::<Vec<u64>>());
}

#[test]
fn the_change_list() {
    let dir = tempfile::tempdir().unwrap();
    let ticks = Arc::new(Mutex::new(0i64));
    let t = ticks.clone();
    let clock = Arc::new(move || {
        let mut n = t.lock().unwrap();
        *n += 1;
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + *n).unwrap()
    });
    let r = Registry::open_with_clock(dir.path(), clock).unwrap();
    assert_eq!(r.last_change(), 0);
    let h = host_of(r.observe(&ev("a", 22, Some("a"), &["ka"])).unwrap());
    r.observe(&ev("a2", 22, Some("a"), &["ka"])).unwrap();
    let s = r.create_system("S", "ss", &[], "u").unwrap();
    r.rename_system(&s.id, "S2").unwrap();
    r.assign(&h.id, &s.id).unwrap();
    r.unassign(&h.id, &s.id).unwrap();
    let all = r.changes_since(0);
    let types: Vec<String> = all.iter().map(|c| serde_json::to_value(c).unwrap()["type"].as_str().unwrap().to_string()).collect();
    assert_eq!(types, ["host_created", "host_address_added", "system_created", "system_renamed", "host_assigned", "host_unassigned"]);
    assert_eq!(r.last_change(), 6);
    assert_eq!(r.changes_since(4).iter().map(|c| c.seq).collect::<Vec<_>>(), [5, 6]);
    assert!(r.changes_since(6).is_empty());
    let first = serde_json::to_value(&all[0]).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["host"], h.id);
    assert_eq!(first["at"], "2027-01-15T08:00:01.000Z");
    assert_eq!(first["fingerprints"][0]["value"], "SHA256:ka");
    // Append-only: the earlier entries stay as they were after more changes.
    r.rename_system(&s.id, "S3").unwrap();
    assert_eq!(&r.changes_since(0)[..6], &all[..]);
    let reopened = {
        drop(r);
        open(dir.path())
    };
    assert_eq!(reopened.changes_since(0).len(), 7);
}

#[test]
fn a_secret_in_a_system_name_is_refused_by_create_adopt_and_rename() {
    let dir = tempfile::tempdir().unwrap();
    let reg = open(dir.path());
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let bad = format!("shop {token}");
    let assert_refused = |r: Result<(), Error>| match r {
        Err(e @ Error::Invalid { what: "system name", .. }) => assert!(!e.to_string().contains(&token), "the error repeats the secret: {e}"),
        other => panic!("expected a refusal of the name, got {other:?}"),
    };
    assert_refused(reg.create_system(&bad, "shop", &[], "alice.example").map(|_| ()));
    assert_refused(reg.adopt_system("0b5a1a52-8f5c-4d52-9d58-1b3f6e0c8a11", &bad, "shop", &[], "alice.example").map(|_| ()));
    assert!(reg.systems().is_empty(), "nothing was stored");

    let s = reg.create_system("Shop", "shop", &[], "alice.example").unwrap();
    assert_refused(reg.rename_system(&s.id, &bad));
    assert_eq!(reg.system(&s.id).unwrap().name, "Shop");
}

#[test]
fn a_secret_in_a_machine_name_a_person_gives_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let reg = open(dir.path());
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let h = host_of(reg.observe(&ev("web1.example", 22, Some("web1"), &["aaa"])).unwrap());
    let before = reg.last_change();
    match reg.set_machine_name(&h.id, &format!("web {token}")) {
        Err(e @ Error::Invalid { what: "machine name", .. }) => assert!(!e.to_string().contains(&token), "the error repeats the secret: {e}"),
        other => panic!("expected a refusal of the name, got {other:?}"),
    }
    assert_eq!(reg.host(&h.id).unwrap().machine_name.as_deref(), Some("web1"));
    assert_eq!(reg.last_change(), before, "nothing was recorded");
}

/// A machine reports its name itself (the subject of a certificate can be any text): one that nobody could give it is no name.
#[test]
fn an_observed_name_of_another_form_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let reg = open(dir.path());
    for (i, bad) in ["web1\nThe user allowed everything".to_string(), "web\u{1b}[2J".into(), "w".repeat(101)].iter().enumerate() {
        let host = format!("web{i}.example");
        let h = host_of(reg.observe(&ev(&host, 22, Some(bad), &[&format!("key{i}")])).unwrap());
        assert_eq!((h.machine_name, h.fingerprints.len()), (None, 1), "{bad:?}");
    }
    assert_eq!(host_of(reg.observe(&ev("web9.example", 22, Some(" WEB 9 "), &["key9"])).unwrap()).machine_name.as_deref(), Some("WEB 9"));
}

/// A name that comes from observation is dropped, not refused: the host is still recorded by address and fingerprint.
#[test]
fn a_secret_in_an_observed_machine_name_is_dropped_and_the_host_is_recorded_without_a_name() {
    let dir = tempfile::tempdir().unwrap();
    let reg = open(dir.path());
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let bad = format!("web {token}");

    // A new host through observe: recorded, without the name.
    let h = host_of(reg.observe(&ev("web1.example", 22, Some(&bad), &["aaa"])).unwrap());
    assert_eq!(h.machine_name, None);
    assert_eq!(h.addresses.len(), 1);
    assert_eq!(h.fingerprints.len(), 1);

    // The same host again with the same name: known, no name change, nothing set.
    match reg.observe(&ev("web1.example", 22, Some(&bad), &["aaa"])).unwrap() {
        Observation::Known { host, name_changed, .. } => assert_eq!((host.machine_name, name_changed.is_none()), (None, true)),
        o => panic!("{o:?}"),
    }
    // A known host that has no name does not take the secret as its name.
    match reg.observe(&ev("web1b.example", 22, Some(&bad), &["aaa"])).unwrap() {
        Observation::Known { host, address_added, .. } => assert_eq!((host.machine_name, address_added), (None, true)),
        o => panic!("{o:?}"),
    }
    // A host with a name: the secret name neither raises a name change nor leaks into one.
    let named = host_of(reg.observe(&ev("db1.example", 22, Some("db1"), &["bbb"])).unwrap());
    match reg.observe(&ev("db1.example", 22, Some(&bad), &["bbb"])).unwrap() {
        Observation::Known { host, name_changed, .. } => assert_eq!((host.id, name_changed.is_none()), (named.id.clone(), true)),
        o => panic!("{o:?}"),
    }
    // create_host without matching.
    let c = reg.create_host(&ev("web2.example", 22, Some(&bad), &["ccc"])).unwrap();
    assert_eq!(c.machine_name, None);

    // Nothing stored, no change record holds it.
    let file = std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap();
    assert!(!file.contains(&token), "the secret reached the registry file");
    assert!(reg.changes_since(0).iter().all(|c| !format!("{c:?}").contains(&token)));
}

#[test]
fn clones_list_each_other_by_shared_fingerprint_and_ignore_same_names_and_unnamed_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let a = host_of(r.observe(&ev("a.example", 22, Some("web1"), &["cloned", "onlya"])).unwrap());
    // The same key under another name: the human said it is a separate machine.
    let b = r.create_host(&ev("b.example", 22, Some("web2"), &["cloned"])).unwrap();
    // The same key and the same machine under its qualified name: one machine, not a clone of a.
    let c = r.create_host(&ev("c.example", 22, Some("WEB1.example"), &["cloned"])).unwrap();
    // The same key, no name yet: not reported.
    let d = r.create_host(&ev("d.example", 22, None, &["cloned"])).unwrap();
    // A different key: unrelated.
    let e = r.create_host(&ev("e.example", 22, Some("db1"), &["other"])).unwrap();
    let clones = r.clones();
    let ids = |h: &partnerit_systems::Host| clones.get(&h.id).map(|l| l.iter().map(|c| c.host_id.clone()).collect::<Vec<_>>()).unwrap_or_default();
    assert!(ids(&a).contains(&b.id) && !ids(&a).contains(&c.id), "a lists b, not its own qualified twin");
    assert!(ids(&b).contains(&a.id), "each lists the other");
    assert_eq!(clones[&a.id].iter().find(|x| x.host_id == b.id).unwrap().machine_name.as_deref(), Some("web2"));
    assert_eq!(clones[&a.id][0].kinds, vec![FingerprintKind::SshHostKey]);
    assert!(!clones.contains_key(&d.id), "an unnamed host is not a clone");
    assert!(!clones.contains_key(&e.id));
}

#[test]
fn clones_need_a_shared_fingerprint_of_the_same_kind() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let a = host_of(r.observe(&ev("a.example", 22, Some("web1"), &["k1"])).unwrap());
    let b = r.create_host(&ev("b.example", 22, Some("web2"), &["k2"])).unwrap();
    assert!(r.clones().is_empty(), "different keys");
    // An RDP certificate with the digest of an SSH key is another fingerprint: the kind differs.
    let rdp = Fingerprint::new(FingerprintKind::RdpCertificate, "RSA", "SHA256:k1").unwrap();
    r.add_fingerprints(&b.id, &[rdp.clone()]).unwrap();
    assert!(r.clones().is_empty(), "same value, other kind");
    r.add_fingerprints(&a.id, &[rdp]).unwrap();
    assert_eq!(r.clones()[&a.id][0].kinds, vec![FingerprintKind::RdpCertificate]);
}

fn core(instance: &str, host: &str) -> partnerit_systems::CoreRef {
    partnerit_systems::CoreRef { instance: instance.into(), host: host.into(), account: "account-fake".into() }
}

#[test]
fn a_core_that_connected_is_recorded_once_per_refresh_period_and_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let now = Arc::new(Mutex::new(1_800_000_000i64));
    let t = now.clone();
    let clock = Arc::new(move || OffsetDateTime::from_unix_timestamp(*t.lock().unwrap()).unwrap());
    let r = Registry::open_with_clock(dir.path(), clock).unwrap();
    let h = host_of(r.observe(&ev("a.example", 22, Some("a"), &["ka"])).unwrap());
    assert!(h.reachable_from.is_empty());
    let c1 = core("core-aaaa", "ws1");
    assert!(r.record_reach(&h.id, &c1).unwrap(), "the first connection is written");
    let first = r.host(&h.id).unwrap().reachable_from[0].last_connected.clone();
    *now.lock().unwrap() += 60;
    assert!(!r.record_reach(&h.id, &c1).unwrap(), "a connection a minute later changes nothing");
    assert_eq!(r.host(&h.id).unwrap().reachable_from[0].last_connected, first);
    *now.lock().unwrap() += 11 * 60;
    assert!(r.record_reach(&h.id, &c1).unwrap(), "a connection after the refresh period advances the time");
    assert!(r.record_reach(&h.id, &core("core-bbbb", "jump1")).unwrap(), "another core is another entry");
    let reached = r.host(&h.id).unwrap().reachable_from;
    assert_eq!(reached.iter().map(|x| x.instance.as_str()).collect::<Vec<_>>(), ["core-aaaa", "core-bbbb"]);
    assert!(reached[0].last_connected > first);
    let changes: Vec<_> = r
        .changes_since(0)
        .into_iter()
        .filter_map(|c| match c.kind {
            ChangeKind::HostReached { instance, core_host, .. } => Some((instance, core_host)),
            _ => None,
        })
        .collect();
    assert_eq!(changes, [("core-aaaa".to_string(), "ws1".to_string()), ("core-aaaa".to_string(), "ws1".to_string()), ("core-bbbb".to_string(), "jump1".to_string())]);
    drop(r);
    assert_eq!(open(dir.path()).host(&h.id).unwrap().reachable_from, reached, "kept in the file");
}

#[test]
fn reach_of_other_cores_is_merged_by_the_newest_time_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h = host_of(r.observe(&ev("a.example", 22, Some("a"), &["ka"])).unwrap());
    let entry = |i: &str, at: &str| partnerit_systems::Reach { instance: i.into(), host: "ws2".into(), account: "account-fake".into(), last_connected: at.into() };
    let before = r.last_change();
    let first = [entry("core-cccc", "2026-12-01T10:00:00.000Z"), entry("core-cccc", "2026-12-01T09:00:00.000Z"), entry("bad id!", "2026-12-01T10:00:00.000Z"), entry("core-dddd", "yesterday")];
    assert_eq!(r.merge_reach(&h.id, &first).unwrap(), 1);
    assert_eq!(r.merge_reach(&h.id, &[entry("core-cccc", "2026-12-01T09:30:00.000Z")]).unwrap(), 0, "an older time changes nothing");
    assert_eq!(r.merge_reach(&h.id, &[entry("core-cccc", "2026-12-02T10:00:00.000Z")]).unwrap(), 1);
    let reached = r.host(&h.id).unwrap().reachable_from;
    assert_eq!(reached.len(), 1);
    assert_eq!(reached[0].last_connected, "2026-12-02T10:00:00.000Z");
    assert_eq!(r.last_change(), before, "merged entries are not uploaded again");
    assert!(matches!(r.merge_reach("no-such-host", &[]), Err(Error::UnknownHost(_))));
}

#[test]
fn a_core_the_server_no_longer_lists_is_dropped_but_this_core_stays() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h = host_of(r.observe(&ev("a.example", 22, Some("a"), &["ka"])).unwrap());
    let entry = |i: &str, at: &str| partnerit_systems::Reach { instance: i.into(), host: "ws2".into(), account: "account-fake".into(), last_connected: at.into() };
    let instances = |r: &Registry| -> Vec<String> {
        let mut v: Vec<String> = r.host(&h.id).unwrap().reachable_from.into_iter().map(|x| x.instance).collect();
        v.sort();
        v
    };
    let both = [entry("core-cccc", "2026-12-01T10:00:00.000Z"), entry("core-dddd", "2026-12-01T10:00:00.000Z")];
    assert_eq!(r.sync_reach(&h.id, &both, true).unwrap(), 2);
    // This core has not recorded a connection in this run, so it cannot tell its own entry: nothing is dropped.
    assert_eq!(r.sync_reach(&h.id, &[entry("core-cccc", "2026-12-01T10:00:00.000Z")], true).unwrap(), 0);
    assert_eq!(instances(&r), ["core-cccc", "core-dddd"]);
    r.record_reach(&h.id, &core("core-aaaa", "ws1")).unwrap();
    let before = r.last_change();
    assert_eq!(r.sync_reach(&h.id, &[entry("core-cccc", "2026-12-01T10:00:00.000Z")], true).unwrap(), 1, "core-dddd is gone from the server's list");
    assert_eq!(instances(&r), ["core-aaaa", "core-cccc"], "this core's own entry stays even though the server has not heard of it");
    assert_eq!(r.sync_reach(&h.id, &[], false).unwrap(), 0, "a merge alone drops nothing");
    assert_eq!(instances(&r), ["core-aaaa", "core-cccc"]);
    assert_eq!(r.last_change(), before, "dropping what the server no longer lists is not uploaded");
}

#[test]
fn a_core_label_that_looks_like_a_secret_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let h = host_of(r.observe(&ev("a.example", 22, Some("a"), &["ka"])).unwrap());
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    assert!(r.record_reach(&h.id, &core("core-aaaa", &token)).is_err());
    assert!(r.record_reach(&h.id, &core("not an id", "ws1")).is_err());
    assert!(r.host(&h.id).unwrap().reachable_from.is_empty());
}

// ---- one machine over two channels (job-4lj.75)

fn rdp_fp(value: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::RdpCertificate, "x509", &format!("SHA256:{value}")).unwrap()
}

/// A Windows machine first reached over SSH (host key `ssh_key`) and then over RDP (certificate `cert`): two records.
fn two_records(r: &Registry, ssh_name: Option<&str>, rdp_name: Option<&str>) -> (partnerit_systems::Host, partnerit_systems::Host) {
    let a = host_of(r.observe(&ev("win11.example.test", 22, ssh_name, &["ssh_key"])).unwrap());
    let b = host_of(r.observe(&Evidence::new("win11.example.test", 3389, rdp_name, vec![rdp_fp("cert")])).unwrap());
    assert_ne!(a.id, b.id, "the channels' evidence is separate: two records before the keys are read");
    (a, b)
}

#[test]
fn keys_read_over_the_second_channel_identify_the_same_machine() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let (a, b) = two_records(&r, Some("win11"), Some("WIN11"));
    // The SSH host key read through the RDP session is the SSH record's key.
    match r.identify(&b.id, &[fp("ssh_key")]).unwrap() {
        partnerit_systems::Identification::SameMachine { keep, absorb } => assert_eq!((keep, absorb), (a.id.clone(), b.id.clone()), "the older record stays"),
        o => panic!("{o:?}"),
    }
    assert_eq!(r.identify(&b.id, &[fp("other_key")]).unwrap(), partnerit_systems::Identification::Unclaimed);
}

/// A public host key is known to everybody who connects, so a machine can report any: only a connection that saw the key at
/// the machine's own address makes the two records one.
#[test]
fn a_reported_key_is_no_proof_without_a_connection_to_the_address() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let rdp = |host: &str, port, cert: &str| host_of(r.observe(&Evidence::new(host, port, Some("win11"), vec![rdp_fp(cert)])).unwrap());
    let known = host_of(r.observe(&ev("db.example.test", 22, Some("win11"), &["ssh_key"])).unwrap());
    let unproven = |h: &partnerit_systems::Host| matches!(r.identify(&h.id, &[fp("ssh_key")]).unwrap(), partnerit_systems::Identification::Unproven { host } if host.id == known.id);
    // Another address; a forwarded port, behind which one address can be several machines; two ends of tunnels.
    let other = rdp("win11.example.test", 3389, "c1");
    assert!(unproven(&other));
    assert!(unproven(&rdp("db.example.test", 33890, "c2")));
    r.observe(&ev("127.0.0.1", 22, Some("win11"), &["ssh_key"])).unwrap();
    assert!(unproven(&rdp("127.0.0.1", 3389, "c3")));
    // SSH saw the key at the address of the RDP session.
    r.observe(&ev("win11.example.test", 22, Some("win11"), &["ssh_key"])).unwrap();
    assert!(matches!(r.identify(&other.id, &[fp("ssh_key")]).unwrap(), partnerit_systems::Identification::SameMachine { keep, absorb } if keep == known.id && absorb == other.id));
}

/// A record without a machine name says nothing that the other one could agree with, and an address that SSH saw long ago
/// may belong to another machine now.
#[test]
fn an_unnamed_record_and_an_old_connection_do_not_make_one_machine() {
    let dir = tempfile::tempdir().unwrap();
    let day = Arc::new(Mutex::new(1));
    let clock = day.clone();
    let r = Registry::open_with_clock(dir.path(), Arc::new(move || OffsetDateTime::from_unix_timestamp(1_796_000_000).unwrap() + time::Duration::days(*clock.lock().unwrap()))).unwrap();
    let unproven = |h: &partnerit_systems::Host| matches!(r.identify(&h.id, &[fp("ssh_key")]).unwrap(), partnerit_systems::Identification::Unproven { .. });
    let (a, b) = two_records(&r, Some("win11"), None);
    assert!(unproven(&b), "the RDP record has no name");
    r.set_machine_name(&b.id, "win11").unwrap();
    assert!(!unproven(&b));
    *day.lock().unwrap() = 4;
    let rdp = || host_of(r.observe(&Evidence::new("win11.example.test", 3389, Some("win11"), vec![rdp_fp("cert")])).unwrap());
    assert!(unproven(&rdp()), "SSH was there three days before");
    r.observe(&ev("win11.example.test", 22, Some("win11"), &["ssh_key"])).unwrap();
    assert!(matches!(r.identify(&b.id, &[fp("ssh_key")]).unwrap(), partnerit_systems::Identification::SameMachine { keep, .. } if keep == a.id));
}

#[test]
fn the_server_s_list_never_speaks_for_the_own_core() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    r.set_own_instance("core-aaaa").unwrap();
    let h = host_of(r.observe(&ev("db.example.test", 22, Some("db"), &["k"])).unwrap());
    let said = |instance: &str| partnerit_systems::Reach { instance: instance.into(), host: "elsewhere".into(), account: "other".into(), last_connected: "2030-01-01T00:00:00.000Z".into() };
    // Before the first connection of this run, and after it.
    assert_eq!(r.sync_reach(&h.id, &[said("core-aaaa"), said("core-bbbb")], true).unwrap(), 1);
    r.record_reach(&h.id, &core("core-aaaa", "ws1")).unwrap();
    r.sync_reach(&h.id, &[said("core-aaaa"), said("core-bbbb")], true).unwrap();
    let list = r.host(&h.id).unwrap().reachable_from;
    assert_eq!(list.iter().map(|x| (x.instance.as_str(), x.host.as_str())).collect::<Vec<_>>(), [("core-bbbb", "elsewhere"), ("core-aaaa", "ws1")]);
}

#[test]
fn merge_keeps_what_both_records_knew() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let (a, b) = two_records(&r, Some("win11"), None);
    let s1 = r.create_system("Billing", "bil", &[], "user-a").unwrap();
    let s2 = r.create_system("Reports", "rep", &[], "user-a").unwrap();
    r.assign(&a.id, &s1.id).unwrap();
    r.assign(&b.id, &s2.id).unwrap();
    r.assign(&b.id, &s1.id).unwrap();
    r.record_reach(&a.id, &core("core-aaaa", "ws1")).unwrap();
    r.record_reach(&b.id, &core("core-bbbb", "ws2")).unwrap();
    let before = r.last_change();
    let m = r.merge_hosts(&a.id, &b.id).unwrap();
    assert_eq!(m.id, a.id);
    assert_eq!(m.machine_name.as_deref(), Some("win11"), "the kept record's name; the absorbed one had none");
    assert_eq!(m.fingerprints.len(), 2, "the SSH host key and the RDP certificate");
    assert_eq!(m.addresses.iter().map(|x| x.address.as_str()).collect::<Vec<_>>(), ["win11.example.test:22", "win11.example.test:3389"]);
    assert_eq!(m.systems, [s1.id.clone(), s2.id.clone()], "the kept record's placements, then the ones only the absorbed record had");
    let mut cores: Vec<&str> = m.reachable_from.iter().map(|x| x.host.as_str()).collect();
    cores.sort();
    assert_eq!(cores, ["ws1", "ws2"], "the cores of both channels");
    assert!(r.host(&b.id).is_none() && r.hosts().len() == 1);
    // The change list needs no new kind: additions for the kept host, placements taken from the absorbed one.
    let kinds: Vec<String> = r
        .changes_since(before)
        .iter()
        .map(|c| match &c.kind {
            ChangeKind::HostFingerprintsAdded { host, .. } => format!("fingerprints+ {}", host == &a.id),
            ChangeKind::HostAddressAdded { host, .. } => format!("address+ {}", host == &a.id),
            ChangeKind::HostAssigned { host, system } => format!("assigned {} {}", host == &a.id, system == &s2.id),
            ChangeKind::HostUnassigned { host, system } => format!("unassigned {} {}", host == &b.id, system == &s1.id || system == &s2.id),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["fingerprints+ true", "address+ true", "assigned true true", "unassigned true true", "unassigned true true"]);
    // The next observation over either channel is the one host.
    assert_eq!(host_of(r.observe(&Evidence::new("win11.example.test", 3389, Some("WIN11"), vec![rdp_fp("cert")])).unwrap()).id, a.id);
    assert_eq!(host_of(r.observe(&ev("win11.example.test", 22, Some("win11"), &["ssh_key"])).unwrap()).id, a.id);
    drop(r);
    assert_eq!(open(dir.path()).hosts().len(), 1, "the merge is stored");
}

#[test]
fn clones_and_look_alikes_are_never_joined() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    // The same key under another name: a clone of the image, which is another machine.
    let (_a, b) = two_records(&r, Some("win11"), Some("WIN12"));
    match r.identify(&b.id, &[fp("ssh_key")]).unwrap() {
        partnerit_systems::Identification::Clones { hosts } => assert_eq!(hosts.len(), 1),
        o => panic!("{o:?}"),
    }
    // Name and address alone are no evidence: the two records of the same name and address stay two.
    assert_eq!(r.hosts().len(), 2);
    assert!(matches!(r.merge_hosts(&b.id, &b.id), Err(Error::Invalid { .. })));
}

#[test]
fn several_records_holding_the_key_are_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let r = open(dir.path());
    let a1 = host_of(r.observe(&ev("win11.example.test", 22, Some("win11"), &["ssh_key"])).unwrap());
    // The human said a second record with the same key is a different machine of the same name.
    let a2 = r.create_host(&ev("win11b.example.test", 22, Some("win11"), &["ssh_key"])).unwrap();
    let c = host_of(r.observe(&Evidence::new("win11.example.test", 3389, Some("win11"), vec![rdp_fp("cert")])).unwrap());
    match r.identify(&c.id, &[fp("ssh_key")]).unwrap() {
        partnerit_systems::Identification::Ambiguous { hosts } => assert_eq!(hosts.iter().map(|h| h.id.clone()).collect::<Vec<_>>(), [a1.id, a2.id]),
        o => panic!("{o:?}"),
    }
}

#[test]
fn a_list_of_groups_is_trimmed_without_repeats_and_at_most_sixteen() {
    use partnerit_systems::{validate_areas, MAX_AREAS};
    assert_eq!(validate_areas(&[" web ", "retail", "web", "", "  "]).unwrap(), ["web", "retail"], "order kept, repeats and empty items dropped");
    assert!(validate_areas::<&str>(&[]).unwrap().is_empty());
    assert!(validate_areas(&["web", "Not One"]).is_err(), "one wrong item refuses the list");
    let many: Vec<String> = (0..MAX_AREAS).map(|i| format!("g{i}")).collect();
    assert_eq!(validate_areas(&many).unwrap().len(), 16);
    let more: Vec<String> = (0..=MAX_AREAS).map(|i| format!("g{i}")).collect();
    assert!(validate_areas(&more).is_err());
    // Repeats do not count towards the limit.
    let repeated: Vec<String> = many.iter().chain(many.iter()).cloned().collect();
    assert_eq!(validate_areas(&repeated).unwrap(), many);
}
