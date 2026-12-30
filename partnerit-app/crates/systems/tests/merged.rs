//! What the registry remembers of a merge, and when an agent's word is enough for one (job-92xi).

use partnerit_systems::{AgentRegistry, Claim, Error, Evidence, Fingerprint, FingerprintKind, Host, HostAddition, Registry, Standing};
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
    let judge = |k: &Host, a: &Host| r.judge_claim(&k.id, &a.id).unwrap();
    assert_eq!(judge(&known, &bare), Claim::Join { swapped: false });
    assert_eq!(judge(&bare, &known), Claim::Join { swapped: true }, "the record without a key goes, whichever was named");
    assert_eq!(judge(&bare2, &bare), Claim::Join { swapped: false }, "neither was connected: the one asked for stays");
    assert_eq!(judge(&known, &same), Claim::Join { swapped: false }, "a short and a qualified name are one");
    assert_eq!(judge(&known, &other), Claim::BothIdentified);
    assert_eq!((judge(&known, &named), judge(&named, &known)), (Claim::NamesDiffer, Claim::NamesDiffer));
    assert!(matches!(r.judge_claim(&known.id, &known.id), Err(Error::Invalid { .. })));
    assert!(matches!(r.judge_claim(&known.id, "no-such"), Err(Error::UnknownHost(_))));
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
    assert!(v.merged_into(&hosts[0].id).is_none() && v.merged_into(&hosts[2].id).is_none(), "nothing is said about another workspace");
    let own = agents.view(Some(&theirs), &[]);
    assert_eq!(own.merged_into(&hosts[2].short_id()).unwrap().id, hosts[3].id);
    assert!(own.find_host(&hosts[2].id).is_none(), "an agent that names the old identifier is told, not led on");
}
