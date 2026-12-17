//! Systems and hosts an agent adds without a connection (job-68v7): the checks of the creation, and how the first
//! connection joins an added record or leaves it alone. All fingerprints and names are fake.

use partnerit_systems::{ChangeKind, Error, Evidence, Fingerprint, FingerprintKind, Host, HostAddition, Observation, Registry, SystemAddition};

const AGENT: &str = "claude:conv-example-1";
const WHY: &str = "Listed in the inventory of the shop.";

fn open() -> (tempfile::TempDir, Registry) {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    (dir, r)
}

fn ssh(v: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{v}")).unwrap()
}

fn cert(v: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::RdpCertificate, "SHA256", &format!("SHA256:{v}")).unwrap()
}

fn ev(host: &str, port: u16, name: Option<&str>, fp: Fingerprint) -> Evidence {
    Evidence::new(host, port, name, vec![fp])
}

fn add(r: &Registry, host: &str, port: u16, name: Option<&str>) -> HostAddition {
    r.add_host_by_agent(host, port, name, AGENT, WHY, false).unwrap()
}

fn added(r: &Registry, host: &str, port: u16, name: Option<&str>) -> Host {
    match add(r, host, port, name) {
        HostAddition::Created(h) => h,
        o => panic!("{o:?}"),
    }
}

#[test]
fn the_first_connection_gives_an_added_host_its_fingerprints() {
    let (dir, r) = open();
    let h = added(&r, "Web01.example.test", 22, Some("web01"));
    assert!(h.awaits_identity() && h.not_connected_yet());
    assert_eq!(h.addresses[0].address, "web01.example.test:22");
    let by = h.added_by_agent.clone().unwrap();
    assert_eq!((by.agent.as_str(), by.why.as_str()), (AGENT, WHY));

    let o = r.observe(&ev("web01.example.test", 22, Some("web01.example.test"), ssh("k1"))).unwrap();
    assert_eq!(o.first_connection().map(|x| x.id.as_str()), Some(h.id.as_str()));
    let Observation::Known { host, name_changed: None, fingerprints_added: 1, .. } = o else { panic!("{o:?}") };
    assert!(!host.awaits_identity() && !host.not_connected_yet());
    assert_eq!(host.added_by_agent, Some(by), "who added it stays");
    assert_eq!(r.hosts().len(), 1);
    // The second connection is an ordinary one, and from now on another key is a changed key.
    let o = r.observe(&ev("web01.example.test", 22, Some("web01"), ssh("k1"))).unwrap();
    assert!(matches!(o, Observation::Known { fingerprints_added: 0, .. }) && o.first_connection().is_none());
    assert!(matches!(r.observe(&ev("web01.example.test", 22, Some("web01"), ssh("k2"))).unwrap(), Observation::KeyChanged { .. }));
    let kinds: Vec<_> = r.changes_since(0).into_iter().map(|c| c.kind).collect();
    assert!(matches!(&kinds[..], [ChangeKind::HostCreated { fingerprints: none, .. }, ChangeKind::HostFingerprintsAdded { fingerprints: one, .. }] if none.is_empty() && one.len() == 1), "{kinds:?}");
    drop(r);
    let r = Registry::open(dir.path()).unwrap();
    assert_eq!(r.hosts()[0].added_by_agent.as_ref().unwrap().agent, AGENT, "kept in the file");
}

#[test]
fn a_missing_name_leaves_the_decision_to_the_address() {
    let (_d, r) = open();
    let h = added(&r, "10.0.0.5", 22, None);
    let Observation::Known { host, .. } = r.observe(&ev("10.0.0.5", 22, Some("db1"), ssh("k1"))).unwrap() else { panic!() };
    assert_eq!((host.id, host.machine_name.as_deref()), (h.id, Some("db1")), "the record takes the name too");
    // The connection reports no name.
    let h = added(&r, "10.0.0.6", 3389, Some("win1"));
    let Observation::Known { host, .. } = r.observe(&ev("10.0.0.6", 3389, None, cert("c1"))).unwrap() else { panic!() };
    assert_eq!((host.id, host.machine_name.as_deref()), (h.id, Some("win1")));
}

#[test]
fn another_machine_at_the_address_does_not_take_the_record() {
    let (_d, r) = open();
    let h = added(&r, "10.0.0.5", 22, Some("web01"));
    let Observation::New { host } = r.observe(&ev("10.0.0.5", 22, Some("db09"), ssh("k1"))).unwrap() else { panic!() };
    assert_ne!(host.id, h.id);
    assert!(r.host(&h.id).unwrap().awaits_identity(), "the added record waits on");
    assert!(r.added_duplicates(&host.id, "10.0.0.5:22").is_empty(), "nor is it joined");
    // An identified host was reached at the address, so a connection without a name decides nothing.
    let Observation::New { host } = r.observe(&ev("10.0.0.5", 22, None, ssh("k2"))).unwrap() else { panic!() };
    assert_ne!(host.id, h.id);
    // The machine the record is about: found by its name at the address.
    let Observation::Known { host, .. } = r.observe(&ev("10.0.0.5", 22, Some("web01"), ssh("k3"))).unwrap() else { panic!() };
    assert_eq!(host.id, h.id);
    // Another port behind the address may be another machine, with the same name too.
    let h = added(&r, "203.0.113.1", 2201, Some("debian"));
    assert!(matches!(r.observe(&ev("203.0.113.1", 2202, Some("debian"), ssh("k4"))).unwrap(), Observation::New { .. }));
    assert!(r.host(&h.id).unwrap().awaits_identity());
}

#[test]
fn a_clone_stays_a_question_and_a_changed_key_is_not_hidden() {
    let (_d, r) = open();
    let Observation::New { host: original } = r.observe(&ev("10.0.0.1", 22, Some("node-a"), ssh("shared"))).unwrap() else { panic!() };
    let h = added(&r, "10.0.0.2", 22, Some("node-b"));
    // The machine at the added address has the key of node-a under another name: the person decides, nothing is recorded.
    let Observation::Known { host, name_changed: Some(_), fingerprints_added: 0, .. } = r.observe(&ev("10.0.0.2", 22, Some("node-b"), ssh("shared"))).unwrap() else { panic!() };
    assert_eq!(host.id, original.id);
    assert!(r.host(&h.id).unwrap().awaits_identity());
    assert!(r.added_duplicates(&original.id, "10.0.0.2:22").is_empty());
    // An address with an identified host gives no second record, so its changed key stays a changed key.
    assert!(matches!(add(&r, "10.0.0.1", 22, Some("node-a")), HostAddition::Known(k) if k.id == original.id));
    assert!(matches!(r.observe(&ev("10.0.0.1", 22, Some("node-a"), ssh("new"))).unwrap(), Observation::KeyChanged { .. }));
}

#[test]
fn an_rdp_certificate_comes_first_and_the_ssh_key_is_told_as_for_every_host() {
    let (_d, r) = open();
    let h = added(&r, "win1.example.test", 3389, Some("WIN1"));
    r.observe(&ev("win1.example.test", 3389, Some("win1"), cert("c1"))).unwrap();
    assert_eq!(r.host(&h.id).unwrap().fingerprints, [cert("c1")]);
    // The SSH connection is at another port: its own record until the machine's key is read over RDP.
    let Observation::New { host } = r.observe(&ev("win1.example.test", 22, Some("win1"), ssh("k1"))).unwrap() else { panic!() };
    assert!(matches!(r.identify(&h.id, &[ssh("k1")]).unwrap(), partnerit_systems::Identification::SameMachine { keep, absorb } if keep == h.id && absorb == host.id));
}

#[test]
fn a_known_machine_at_an_added_address_is_the_records_machine() {
    let (_d, r) = open();
    let SystemAddition::Created(s) = r.create_system_by_agent("Shop", "shop", None, AGENT, WHY, false).unwrap() else { panic!() };
    let Observation::New { host: known } = r.observe(&ev("10.0.0.5", 22, Some("web01"), ssh("k1"))).unwrap() else { panic!() };
    let h = added(&r, "shop.example.test", 22, None);
    r.assign(&h.id, &s.id).unwrap();
    let Observation::Known { host, address_added: true, .. } = r.observe(&ev("shop.example.test", 22, Some("web01"), ssh("k1"))).unwrap() else { panic!() };
    assert_eq!(host.id, known.id);
    assert_eq!(r.added_duplicates(&known.id, "shop.example.test:22").iter().map(|x| x.id.clone()).collect::<Vec<_>>(), [h.id.clone()]);
    let joined = r.merge_hosts(&known.id, &h.id).unwrap();
    assert_eq!(joined.systems, [s.id]);
    assert_eq!(r.hosts().len(), 1);
}

#[test]
fn observe_added_joins_and_never_creates() {
    let (_d, r) = open();
    assert_eq!(r.observe_added(&ev("10.0.0.5", 22, None, ssh("k1"))).unwrap(), None);
    let h = added(&r, "10.0.0.5", 22, Some("web01"));
    assert_eq!(r.observe_added(&Evidence::new("10.0.0.5", 22, None, vec![])).unwrap(), None);
    assert_eq!(r.observe_added(&ev("10.0.0.5", 22, None, ssh("k1"))).unwrap().map(|x| x.id), Some(h.id));
    added(&r, "10.0.0.7", 22, None);
    assert_eq!(r.observe_added(&ev("10.0.0.7", 22, None, ssh("k1"))).unwrap(), None, "the key is another host's");
}

#[test]
fn candidates_are_returned_and_never_chosen() {
    let (_d, r) = open();
    let a = added(&r, "web01.example.test", 22, Some("web01"));
    assert!(matches!(add(&r, "WEB01.example.test", 22, None), HostAddition::Known(h) if h.id == a.id));
    assert!(matches!(add(&r, "web01.example.test", 22, Some("db1")), HostAddition::NameDiffers(h) if h.id == a.id));
    assert!(matches!(add(&r, "web01.example.test", 3389, None), HostAddition::Similar(l) if l.len() == 1 && l[0].id == a.id));
    assert!(matches!(add(&r, "10.0.0.9", 22, Some("WEB01.example.test")), HostAddition::Similar(l) if l.len() == 1));
    assert_eq!(r.hosts().len(), 1);
    assert!(matches!(r.add_host_by_agent("10.0.0.9", 22, Some("web01"), AGENT, WHY, true).unwrap(), HostAddition::Created(_)));
    // Two records at one address (made by the person's decision) are listed.
    r.create_host(&ev("10.0.0.9", 22, Some("other"), ssh("k"))).unwrap();
    assert!(matches!(add(&r, "10.0.0.9", 22, None), HostAddition::SameAddress(l) if l.len() == 2));

    let create = |name: &str, prefix: &str, another: bool| r.create_system_by_agent(name, prefix, None, AGENT, WHY, another);
    assert!(matches!(create("Web shop", "shop", false).unwrap(), SystemAddition::Created(s) if s.created_by == AGENT));
    for similar in ["web-shop", "Web shop test", "Web shap", "Shop"] {
        assert!(matches!(create(similar, "other", false).unwrap(), SystemAddition::Similar(l) if l.len() == 1), "{similar}");
    }
    assert!(matches!(create("Billing", "shop", false), Err(Error::DuplicatePrefix(_))));
    assert!(matches!(create("Web shop test", "shoptest", true).unwrap(), SystemAddition::Created(_)));
    assert!(matches!(create("Billing", "bil", false).unwrap(), SystemAddition::Created(_)));
}

#[test]
fn an_agent_adds_many_systems_and_hosts_without_a_limit() {
    let (dir, r) = open();
    for i in 0..60 {
        assert!(matches!(r.add_host_by_agent(&format!("10.0.0.{i}"), 22, None, AGENT, WHY, false).unwrap(), HostAddition::Created(_)), "host {i}");
    }
    for i in 0..15 {
        let (name, prefix) = (format!("Unrelated {}", ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima", "mike", "november", "oscar"][i]), format!("sys{}", ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o"][i]));
        assert!(matches!(r.create_system_by_agent(&name, &prefix, None, AGENT, WHY, false).unwrap(), SystemAddition::Created(_)), "system {i}");
    }
    drop(r);
    let r = Registry::open(dir.path()).unwrap();
    assert!(matches!(r.add_host_by_agent("10.0.1.1", 22, None, AGENT, WHY, false).unwrap(), HostAddition::Created(_)), "also after a restart");
    assert!(matches!(r.add_host_by_agent("10.0.0.1", 22, None, AGENT, WHY, false).unwrap(), HostAddition::Known(_)), "a known host is still found");
}

#[test]
fn bad_values_and_secrets_are_refused_without_a_trace() {
    let (_d, r) = open();
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    for (host, port) in [("", 22), ("a b", 22), ("root@web01", 22), ("https://web01", 22), ("web01", 0), ("web01/x", 22)] {
        assert!(matches!(r.add_host_by_agent(host, port, None, AGENT, WHY, false), Err(Error::Invalid { .. })), "{host}:{port}");
    }
    for (name, why) in [(Some(token.as_str()), WHY), (None, token.as_str()), (None, "two\nlines"), (None, " ")] {
        let e = r.add_host_by_agent("web01", 22, name, AGENT, why, false).unwrap_err();
        assert!(!e.to_string().contains(&token), "{e}");
    }
    let e = r.create_system_by_agent("Shop", "shop", None, AGENT, &token, false).unwrap_err();
    assert!(!e.to_string().contains(&token), "{e}");
    assert!(matches!(r.create_system_by_agent("Shop", "Bad Prefix", None, AGENT, WHY, false), Err(Error::Invalid { .. })));
    assert!(r.hosts().is_empty() && r.systems().is_empty() && r.last_change() == 0);
    assert!(matches!(added(&r, "[2001:db8::1]", 22, None).addresses[0].address.as_str(), "[2001:db8::1]:22"));
}
