//! Facts agents record while they work (`kb_fact`, job-4lj.73): kept beside the collectors' facts with their source,
//! date, conversation, basis, protocol and session; a collected fact of the same key wins for display and the conflict
//! is shown in the document and the digest; a placement's fact shows only in its system; secrets are refused. All values
//! are fake.

mod common;

use common::*;
use partnerit_kb::{AgentFactInput, Catalog, ChangeEvent, Error, HitKind, HostInfo, Platform, Scope, Subject, SystemInfo, Target, UNASSIGNED_SYSTEM_ID};

fn input(subject: Subject, name: Option<&str>, key: Option<&str>, value: &str) -> AgentFactInput {
    AgentFactInput {
        subject,
        name: name.map(str::to_string),
        key: key.map(str::to_string),
        value: value.into(),
        basis: "Get-Service printed it".into(),
        protocol: "rdp".into(),
        session: Some("ai-win-example".into()),
        author: "claude:conv-example".into(),
    }
}

fn two_systems() -> Catalog {
    Catalog {
        systems: vec![
            SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: None, areas: vec![] },
            SystemInfo { id: SYSTEM_2.into(), name: "Example mail".into(), role: None, areas: vec![] },
        ],
        hosts: vec![HostInfo { id: HOST_A.into(), name: Some("web-example-1".into()), systems: vec![SYSTEM.into(), SYSTEM_2.into()], ..Default::default() }],
    }
}

#[test]
fn an_agents_fact_is_kept_beside_the_collected_one_which_wins_and_the_conflict_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-12T09:00:00Z");
    let collected = kb.facts(HOST_A).into_iter().find(|f| matches!(f.value, partnerit_kb::Value::Text(_))).expect("a text fact");
    let agreeing = kb.facts(HOST_A).into_iter().find(|f| f.key != collected.key && matches!(f.value, partnerit_kb::Value::Text(_))).expect("a second text fact");

    clock.set("2026-12-12T10:01:00Z");
    let out = kb.add_agent_fact(HOST_A, None, &input(Subject::Other, None, Some(&collected.key), "a different value seen on screen")).unwrap();
    assert!(!out.unchanged && out.conflict(), "{out:?}");
    assert_eq!(out.collected.as_ref().map(|c| c.id.as_str()), Some(collected.id.as_str()));
    let ok = kb.add_agent_fact(HOST_A, None, &input(Subject::Other, None, Some(&agreeing.key), &agreeing.value.display())).unwrap();
    assert!(!ok.conflict() && ok.collected.is_some());
    let svc = kb.add_agent_fact(HOST_A, None, &input(Subject::Service, Some("nginx"), None, "reverse proxy for app-example:8080")).unwrap();
    assert_eq!(svc.fact.key, "service[nginx]");
    assert!(svc.collected.is_none() && !svc.conflict());

    // The collected facts are untouched: the collected value is still the current one.
    assert_eq!(kb.facts(HOST_A).iter().find(|f| f.key == collected.key).map(|f| f.value.clone()), Some(collected.value.clone()));

    let cat = catalog();
    let doc = kb.render(&Target::host(HOST_A).unwrap(), &cat).unwrap();
    let (facts_part, agents_part) = doc.split_once("## Facts recorded by agents").expect("the agents' section");
    assert!(facts_part.contains(&collected.value.display()), "the collected value is shown above");
    assert!(agents_part.contains("**conflict:**") && agents_part.contains("a different value seen on screen"), "{agents_part}");
    assert!(agents_part.contains("(agrees with the collected value"), "{agents_part}");
    assert!(agents_part.contains("`service[nginx]` (service)") && agents_part.contains("rdp session ai-win-example") && agents_part.contains("`claude:conv-example`"));
    assert!(agents_part.contains("Get-Service printed it") && agents_part.contains("2026-12-12"));
    // In the system's document as well: the facts belong to the host.
    let sys = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(sys.contains("## Facts recorded by agents") && sys.contains("service[nginx]"));

    let digest = kb.system_digest(&Target::host(HOST_A).unwrap(), &cat, 16384).unwrap();
    assert!(digest.contains("Facts recorded by agents: 3"), "{digest}");
    assert!(digest.contains("service[nginx] = reverse proxy"), "{digest}");
    assert!(digest.contains("Conflicts (collected value shown, the recorded one differs)") && digest.contains(&collected.key), "{digest}");

    let (hits, _) = kb.search("nginx reverse proxy", &Scope::All, &cat, 10);
    let hit = hits.iter().find(|h| h.kind == HitKind::AgentFact).expect("the agent's fact is found");
    assert_eq!(hit.key.as_deref(), Some("service[nginx]"));
    assert_eq!(hit.source, "agent claude:conv-example via rdp session ai-win-example");
}

#[test]
fn the_same_value_appends_nothing_a_new_one_supersedes_and_both_survive_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    {
        let kb = open(dir.path(), &clock);
        let first = kb.add_agent_fact(HOST_A, None, &input(Subject::Version, Some("postgresql"), None, "15.4")).unwrap();
        let seq = kb.last_change();
        let again = kb.add_agent_fact(HOST_A, None, &input(Subject::Version, Some("postgresql"), None, "15.4")).unwrap();
        assert!(again.unchanged && again.fact.id == first.fact.id);
        assert_eq!(kb.last_change(), seq, "nothing appended for the same value");
        clock.set("2026-12-12T11:00:00Z");
        let newer = kb.add_agent_fact(HOST_A, None, &input(Subject::Version, Some("postgresql"), None, "15.6")).unwrap();
        assert_eq!(newer.fact.supersedes.as_deref(), Some(first.fact.id.as_str()));
        let changes = kb.changes_since(seq).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind(), "agent_fact_added");
        assert_eq!(changes[0].system_id, UNASSIGNED_SYSTEM_ID);
        assert!(matches!(&changes[0].event, ChangeEvent::AgentFactAdded { fact, .. } if fact.value.display() == "15.6" && fact.protocol == "rdp"));
    }
    let kb = open(dir.path(), &clock);
    let facts = kb.agent_facts(HOST_A, &[]);
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].value.display(), "15.6");
    assert_eq!(facts[0].session.as_deref(), Some("ai-win-example"));
    assert!(kb.hosts().contains(&HOST_A.to_string()));
}

#[test]
fn a_placements_fact_shows_only_in_its_own_system() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let out = kb.add_agent_fact(HOST_A, Some(SYSTEM_2), &input(Subject::Role, None, None, "outgoing mail relay")).unwrap();
    assert_eq!(out.fact.system_id.as_deref(), Some(SYSTEM_2));
    let change = kb.changes_since(0).unwrap().pop().unwrap();
    assert_eq!(change.system_id, SYSTEM_2);
    assert!(dir.path().join("systems").join(SYSTEM_2).join("hosts").join(HOST_A).join("agent-facts.jsonl").is_file());

    let cat = two_systems();
    let mail = kb.render(&Target::system(SYSTEM_2).unwrap(), &cat).unwrap();
    let shop = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(mail.contains("outgoing mail relay"));
    assert!(!shop.contains("outgoing mail relay"), "a placement's fact stays in its system");
    let host = kb.render(&Target::host(HOST_A).unwrap(), &cat).unwrap();
    assert!(host.contains("outgoing mail relay") && host.contains("in the system Example mail"), "{host}");
    let (in_shop, _) = kb.search("relay", &Scope::System(SYSTEM.into()), &cat, 10);
    assert!(in_shop.is_empty(), "{in_shop:?}");
    let (in_mail, _) = kb.search("relay", &Scope::System(SYSTEM_2.into()), &cat, 10);
    assert_eq!(in_mail.len(), 1);

    // The host left the mail system: its fact there is not shown, but kept.
    let left = Catalog { hosts: vec![HostInfo { id: HOST_A.into(), name: None, systems: vec![SYSTEM.into()], ..Default::default() }], ..two_systems() };
    assert!(kb.agent_facts(HOST_A, &[SYSTEM.into()]).is_empty());
    assert!(!kb.render(&Target::host(HOST_A).unwrap(), &left).unwrap().contains("outgoing mail relay"));
    assert_eq!(kb.agent_facts(HOST_A, &[SYSTEM_2.into()]).len(), 1);
}

#[test]
fn a_secret_or_a_bad_argument_is_refused_and_nothing_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let token = fake_token();
    for f in [
        AgentFactInput { value: format!("api key {token}"), ..input(Subject::Config, None, None, "") },
        AgentFactInput { basis: format!("saw {token} in the panel"), ..input(Subject::Config, None, None, "x") },
        AgentFactInput { name: Some(token.clone()), ..input(Subject::Config, None, None, "x") },
        // A password without a form of its own is told by its name.
        input(Subject::Config, Some("db password"), None, "Zk7qVw2mXp"),
        input(Subject::Config, None, Some("config[db_password]"), "Zk7qVw2mXp"),
    ] {
        match kb.add_agent_fact(HOST_A, None, &f) {
            Err(Error::SecretInFact { rule }) => assert!(!Error::SecretInFact { rule }.to_string().contains(&token)),
            other => panic!("{other:?}"),
        }
    }
    for bad in ["", "Telnet", "serial console", "-x", &"a".repeat(33)] {
        assert!(matches!(kb.add_agent_fact(HOST_A, None, &AgentFactInput { protocol: bad.to_string(), ..input(Subject::Os, None, None, "x") }), Err(Error::Invalid { .. })), "{bad:?}");
    }
    assert!(matches!(kb.add_agent_fact(HOST_A, None, &input(Subject::Os, None, None, "  ")), Err(Error::Invalid { .. })));
    assert!(matches!(kb.add_agent_fact("not-a-uuid", None, &input(Subject::Os, None, None, "x")), Err(Error::Invalid { .. })));
    assert!(kb.agent_facts(HOST_A, &[]).is_empty());
    assert_eq!(kb.last_change(), 0);
    assert!(!dir.path().join("hosts").join(HOST_A).join("agent-facts.jsonl").exists());
}

/// The channel is an open name: a channel the application adds later (a serial console) records facts with its own
/// name, and they read back and render like any other.
#[test]
fn a_new_channel_records_facts_without_a_change_to_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    for (channel, value) in [("serial", "console on ttyS0 at 115200"), ("telnet", "switch management over telnet"), ("web", "IPS enabled in the panel")] {
        let f = AgentFactInput { protocol: channel.into(), session: None, ..input(Subject::Config, Some(channel), None, value) };
        assert!(!kb.add_agent_fact(HOST_A, None, &f).unwrap().unchanged);
    }
    drop(kb);
    let kb = open(dir.path(), &clock);
    let mut channels: Vec<String> = kb.agent_facts(HOST_A, &[]).into_iter().map(|f| f.protocol).collect();
    channels.sort();
    assert_eq!(channels, ["serial", "telnet", "web"]);
    assert!(partnerit_kb::KNOWN_CHANNELS.iter().all(|c| partnerit_kb::is_channel_name(c)));
}
