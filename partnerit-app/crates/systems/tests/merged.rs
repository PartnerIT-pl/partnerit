//! What the registry remembers of a merge, and when an agent's word is enough for one (job-92xi).

use partnerit_systems::{AgentRegistry, ChangeKind, Claim, CoreRef, Error, Evidence, Fingerprint, FingerprintKind, Host, HostAddition, Lookup, Observation, PersonHostAddition, Registry, Standing};
use std::sync::Arc;

const AGENT: &str = "claude:conv-test";

fn waiting(r: &Registry, address: &str, name: Option<&str>) -> Host {
    match r.add_host_by_agent(address, 22, name, AGENT, "an inventory", true).unwrap() {
        HostAddition::Created(h) => h,
        other => panic!("{other:?}"),
    }
}

fn connected(r: &Registry, address: &str, name: Option<&str>, key: &str) -> Host {
    let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{key}")).unwrap();
    r.create_host(&Evidence::new(address, 22, name, vec![key])).unwrap()
}

#[test]
fn an_agents_word_joins_only_a_record_without_a_key_and_never_two_names() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let known = connected(&r, "web01.example.test", Some("web01"), "1");
    let other = connected(&r, "192.0.2.1", None, "2");
    let (bare, bare2) = (waiting(&r, "192.0.2.2", None), waiting(&r, "192.0.2.3", None));
    let named = waiting(&r, "192.0.2.4", Some("db01"));
    let same = waiting(&r, "192.0.2.5", Some("web01.example.test"));
    let before = r.last_change();
    let judge = |k: &Host, a: &Host| r.judge_claim(&k.id, &a.id, &|_| false).unwrap();
    assert_eq!(judge(&known, &bare), Claim::Join { swapped: false });
    assert_eq!(judge(&bare, &known), Claim::Join { swapped: true }, "the record without a key goes, whichever was named");
    assert_eq!(judge(&bare2, &bare), Claim::Join { swapped: false }, "neither was connected: the one asked for stays");
    assert_eq!(judge(&known, &same), Claim::Join { swapped: false }, "a short and a qualified name are one");
    assert_eq!(judge(&known, &other), Claim::BothIdentified);
    assert_eq!((judge(&known, &named), judge(&named, &known)), (Claim::NamesDiffer, Claim::NamesDiffer));
    assert!(matches!(r.judge_claim(&known.id, &known.id, &|_| false), Err(Error::Invalid { .. })));
    assert!(matches!(r.judge_claim(&known.id, "no-such", &|_| false), Err(Error::UnknownHost(_))));
    assert_eq!(r.last_change(), before, "nothing was changed");
}

#[test]
fn a_merged_record_leads_to_the_one_that_was_kept_also_through_a_second_merge_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let (a, b, c) = (waiting(&r, "192.0.2.1", None), waiting(&r, "192.0.2.2", None), connected(&r, "192.0.2.3", None, "1"));
    assert_eq!((r.current_id(&a.id), r.merged_into(&a.id)), (a.id.clone(), None));
    r.merge_hosts(&b.id, &a.id).unwrap();
    r.merge_hosts(&c.id, &b.id).unwrap();
    drop(r);
    let r = Registry::open(dir.path()).unwrap();
    for gone in [&a, &b] {
        assert_eq!(r.current_id(&gone.id), c.id);
        assert_eq!(r.merged_into(&gone.short_id()).unwrap().id, c.id);
        assert!(r.host(&gone.id).is_none());
    }
    let pending: Vec<(String, String)> = r.merges_with_issues_pending().into_iter().map(|m| (m.absorbed, m.kept)).collect();
    assert_eq!(pending, [(a.id.clone(), c.id.clone()), (b.id.clone(), c.id.clone())]);
    r.merge_issues_done(&a.id).unwrap();
    assert_eq!(r.merges_with_issues_pending().len(), 1);
    // Deleting the kept record ends it: the identifiers name nothing any more.
    r.delete_host(&c.id, "alice.example").unwrap();
    assert!(r.merged_into(&a.id).is_none() && r.merges_with_issues_pending().is_empty());
    assert_eq!(r.current_id(&a.id), a.id);
}

#[test]
fn a_permission_follows_a_proven_merge_and_not_an_agents_word_and_a_view_names_only_its_own_records() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(Registry::open(dir.path()).unwrap());
    let ws = |n: &str| r.create_workspace(n, None, "alice.example").unwrap().id;
    let (mine, theirs) = (ws("Mine"), ws("Theirs"));
    let hosts: Vec<Host> = (1..=4).map(|n| waiting(&r, &format!("192.0.2.{n}"), None)).collect();
    for h in &hosts {
        r.set_host_workspace(&h.id, Some(&theirs)).unwrap();
    }
    r.merge_hosts(&hosts[1].id, &hosts[0].id).unwrap();
    r.merge_claimed_hosts(&hosts[3].id, &hosts[2].id).unwrap();
    let agents = AgentRegistry::new(r.clone());
    let v = agents.view(Some(&mine), &[hosts[0].id.clone(), hosts[2].id.clone()]);
    assert_eq!(v.standing(&hosts[1].id), Some(Standing::Granted), "the machine the person allowed is this record now");
    assert_eq!(v.standing(&hosts[0].id), Some(Standing::Granted), "also by the old identifier, which a session holds");
    assert_eq!(v.standing(&hosts[3].id), None, "the person allowed the other record, not this one");
    // A session holds an old identifier, too: it is one to the kept host only when the two were proven to be one.
    let all = agents.view(None, &[]);
    assert_eq!((all.host(&hosts[0].id).map(|h| h.id), all.host(&hosts[2].id)), (Some(hosts[1].id.clone()), None));
    assert_eq!((r.proven_id(&hosts[0].id), r.proven_id(&hosts[2].id)), (hosts[1].id.clone(), hosts[2].id.clone()));
    assert_eq!(r.current_id(&hosts[2].id), hosts[3].id, "for a warning it leads there");
    assert!(v.merged_into(&hosts[0].id).is_none() && v.merged_into(&hosts[2].id).is_none(), "nothing is said about another workspace");
    let own = agents.view(Some(&theirs), &[]);
    assert_eq!(own.merged_into(&hosts[2].short_id()).unwrap().id, hosts[3].id);
    assert!(own.find_host(&hosts[2].id).is_none(), "an agent that names the old identifier is told, not led on");
}

fn agents_own(r: &Registry, evil: &str) -> Host {
    let h = waiting(r, evil, None);
    r.record_reach(&h.id, &CoreRef { instance: "core-aaaa".into(), host: "jump-example".into(), account: "alice".into() }).unwrap();
    r.host(&h.id).unwrap()
}

fn key(v: &str) -> Fingerprint {
    Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{v}")).unwrap()
}

/// The address an agent brings by its own word is shown on the kept host and serves nothing, until the person or the machine's key says so.
#[test]
fn an_address_that_an_agents_merge_brought_identifies_nothing_until_it_is_vouched_for() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(Registry::open(dir.path()).unwrap());
    let known = connected(&r, "db.example.test", Some("db"), "Db");
    let evil = agents_own(&r, "evil.example.test");
    let h = r.merge_claimed_hosts(&known.id, &evil.id).unwrap();
    assert!(h.has_address("evil.example.test:22") && !h.known_at("evil.example.test:22") && h.known_at("db.example.test:22"));
    assert!(h.reachable_from.is_empty(), "the core reached the absorbed record, not this host");
    assert_eq!(h.newest_address().unwrap().address, "db.example.test:22", "the default to connect to is the known one");
    // The machine there is another one, also with the same name.
    let there = |n: Option<&str>, k: &str| Evidence::new("evil.example.test", 22, n, vec![key(k)]);
    assert!(!h.may_be(&there(None, "Evil")));
    assert_eq!(r.lookup(&there(Some("db"), "Evil")), Lookup::Unknown, "not a changed key of the known host");
    assert!(r.merge_was_claimed(&evil.id) && !r.merge_was_claimed(&known.id));
    // A restart keeps the mark; a merge the person makes later does not lift it.
    drop(r);
    let r = Arc::new(Registry::open(dir.path()).unwrap());
    let other = connected(&r, "192.0.2.9", None, "Other");
    let h = r.merge_hosts(&known.id, &other.id).unwrap();
    assert!(!h.known_at("evil.example.test:22") && h.known_at("192.0.2.9:22"));
    // The person vouches for the address, whatever its port.
    assert!(r.vouch_address(&known.id, "https://evil.example.test/login").unwrap() && !r.vouch_address(&known.id, "evil.example.test").unwrap());
    assert!(r.host(&known.id).unwrap().known_at("evil.example.test:22"));

    // The machine's own key seen there is proof.
    let more = agents_own(&r, "db2.example.test");
    r.merge_claimed_hosts(&known.id, &more.id).unwrap();
    r.observe(&Evidence::new("db2.example.test", 22, Some("db"), vec![key("Db")])).unwrap();
    assert!(r.host(&known.id).unwrap().known_at("db2.example.test:22"));
}

/// The person decides about one waiting address at a time, and about no other.
#[test]
fn the_person_accepts_or_removes_an_address_that_waits() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let known = connected(&r, "db.example.test", Some("db"), "Db");
    for name in ["db2.example.test", "evil.example.test"] {
        r.merge_claimed_hosts(&known.id, &agents_own(&r, name).id).unwrap();
    }
    let before = r.changes_since(0).len();
    let h = r.accept_address(&known.id, "db2.example.test:22").unwrap();
    assert!(h.known_at("db2.example.test:22") && !h.known_at("evil.example.test:22"));
    let h = r.remove_claimed_address(&known.id, "evil.example.test:22").unwrap();
    assert_eq!(h.addresses.len(), 2);
    let told: Vec<_> = r.changes_since(0).split_off(before).into_iter().map(|c| c.kind).collect();
    assert_eq!(told, [ChangeKind::HostAddressRemoved { host: known.id.clone(), address: "evil.example.test:22".into() }], "the server knows the accepted one already");
    // What counts is not removed here, and what is gone is not accepted.
    for address in ["db.example.test:22", "db2.example.test:22", "evil.example.test:22", ""] {
        assert!(matches!(r.accept_address(&known.id, address), Err(Error::AddressNotWaiting(_))), "{address}");
        assert!(matches!(r.remove_claimed_address(&known.id, address), Err(Error::AddressNotWaiting(_))), "{address}");
    }
    assert!(matches!(r.accept_address("00000000-0000-4000-8000-000000000000", "db.example.test:22"), Err(Error::UnknownHost(_))));
    drop(r);
    let h = Registry::open(dir.path()).unwrap().host(&known.id).unwrap();
    assert!(h.known_at("db2.example.test:22") && !h.has_address("evil.example.test:22"));
}

/// A host the person knows by its address only does not take the key of the machine at an address an agent merged into it, and a
/// proven or a person's merge of that machine does not follow from it.
#[test]
fn a_host_without_a_key_takes_none_from_an_address_an_agent_merged_into_it() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let known = waiting(&r, "sw01.example.test", None);
    let evil = agents_own(&r, "evil.example.test");
    r.merge_claimed_hosts(&known.id, &evil.id).unwrap();
    let ev = Evidence::new("evil.example.test", 22, None, vec![key("Evil")]);
    assert!(r.observe_added(&ev).unwrap().is_none());
    let Observation::New { host } = r.observe(&ev).unwrap() else { panic!("the machine there is a record of its own") };
    assert!(r.host(&known.id).unwrap().awaits_identity() && r.added_duplicates(&host.id, "evil.example.test:22").is_empty());
}

#[test]
fn an_agents_word_never_puts_another_machine_in_the_place_of_a_known_record() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let judge = |k: &Host, a: &Host, persons: &str| r.judge_claim(&k.id, &a.id, &|h| h == persons).unwrap();
    // A switch: no key. It was used, or the person knows it.
    let used = agents_own(&r, "sw01.example.test");
    let PersonHostAddition::Created(persons) = r.add_host_by_person("sw02.example.test", 22, None, None, None, "alice.example", true).unwrap() else { panic!() };
    let evil = connected(&r, "evil.example.test", None, "Evil");
    for known in [&used, &persons] {
        assert_eq!((judge(&evil, known, ""), judge(known, &evil, "")), (Claim::Established, Claim::Established), "whichever is named");
    }
    // The other way round it is the usual case: a second record of a machine that is known by its key.
    let second = agents_own(&r, "192.0.2.8");
    assert_eq!((judge(&evil, &second, ""), judge(&second, &evil, "")), (Claim::Join { swapped: false }, Claim::Join { swapped: true }));
    // Neither has a key: the person's stays, then the one that was used, then the older one.
    let fresh = waiting(&r, "192.0.2.9", None);
    assert_eq!((judge(&second, &persons, ""), judge(&persons, &second, "")), (Claim::Join { swapped: true }, Claim::Join { swapped: false }));
    assert_eq!((judge(&fresh, &second, ""), judge(&second, &used, "")), (Claim::Join { swapped: true }, Claim::Join { swapped: true }));
    // What the person confirmed about the record that goes is said of that one only.
    assert_eq!(judge(&evil, &second, &second.id), Claim::Established);
}

/// Two networks may use one address: an agent's merge does not make another workspace's host one that needs no question.
#[test]
fn a_merged_address_does_not_answer_the_question_about_another_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(Registry::open(dir.path()).unwrap());
    let ws = |n: &str| r.create_workspace(n, None, "alice.example").unwrap().id;
    let (mine, theirs) = (ws("Mine"), ws("Theirs"));
    let known = connected(&r, "db.example.test", None, "Db");
    let claim = waiting(&r, "192.0.2.77", None);
    let foreign = connected(&r, "192.0.2.77", None, "Foreign");
    for (h, w) in [(&known, &mine), (&foreign, &theirs), (&claim, &mine)] {
        r.set_host_workspace(&h.id, Some(w)).unwrap();
    }
    let v = AgentRegistry::new(r.clone()).view(Some(&mine), &[]);
    assert_eq!(v.outside("192.0.2.77").len(), 1);
    r.merge_claimed_hosts(&known.id, &claim.id).unwrap();
    assert_eq!(v.outside("192.0.2.77").len(), 1, "it is still asked about");
}
