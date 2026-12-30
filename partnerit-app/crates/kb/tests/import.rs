//! Import of facts and notes of another station (`Kb::import`). All identifiers and names are fake.

mod common;

use common::*;
use partnerit_kb::{AgentFactInput, Catalog, Confidence, HostInfo, ImportSet, ImportedAgentFact, ImportedFact, ImportedNote, NoteDocument, NoteInput, NoteKind, Scope, Subject, SystemInfo, Target, Value};

const REMOTE_HOST: &str = "99999999-9999-4999-8999-999999999999";
const F1: &str = "f0000000-0000-4000-8000-000000000001";
const F2: &str = "f0000000-0000-4000-8000-000000000002";
const F3: &str = "f0000000-0000-4000-8000-000000000003";
const N1: &str = "e0000000-0000-4000-8000-000000000001";
const N2: &str = "e0000000-0000-4000-8000-000000000002";

fn fact(id: &str, key: &str, value: Value, at: &str) -> ImportedFact {
    ImportedFact {
        id: id.into(),
        key: key.into(),
        value,
        collector: "linux.identity".into(),
        command: "uname -n".into(),
        collected_at: at.into(),
        confidence: Confidence::Read,
        device: Some("device-a".into()),
        remote_host: Some(REMOTE_HOST.into()),
        own: false,
    }
}

fn note(id: &str, document: NoteDocument, text: &str) -> ImportedNote {
    ImportedNote {
        id: id.into(),
        document,
        kind: NoteKind::Observation,
        text: text.into(),
        basis: "seen in the crontab".into(),
        author: "user-a".into(),
        created_at: "2026-12-01T12:07:00Z".into(),
        refs: vec!["os.release.version_id".into()],
        revision: 0,
        edited_at: None,
        deleted_at: None,
        device: Some("device-a".into()),
        account: None,
        own: false,
    }
}

fn set(facts: Vec<ImportedFact>, notes: Vec<ImportedNote>) -> ImportSet {
    ImportSet { from: "server".into(), facts, notes, ..ImportSet::default() }
}

#[test]
fn an_import_is_stored_with_its_origin_and_a_second_one_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-10T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let changes_before = kb.last_change();
    let s = set(
        vec![fact(F1, "os.release.version_id", Value::text("12"), "2026-12-01T12:02:00Z"), fact(F2, "host.name", Value::text("web-example-1"), "2026-12-01T12:03:00.5Z")],
        vec![note(N1, NoteDocument::System, "Backups run at night"), note(N2, NoteDocument::Host, "The disk is nearly full")],
    );
    let r = kb.import(HOST_A, SYSTEM, &s).unwrap();
    assert_eq!((r.facts_added, r.notes_added, r.facts_rejected.len(), r.notes_rejected.len()), (2, 2, 0, 0), "{r:?}");
    assert_eq!(kb.last_change(), changes_before, "an import adds nothing to the change list (no echo upload)");

    let facts = kb.facts(HOST_A);
    let f1 = facts.iter().find(|f| f.id == F1).unwrap();
    assert_eq!(f1.host_id, HOST_A, "the fact belongs to the local host");
    let origin = f1.origin.as_ref().expect("marked with its origin");
    assert_eq!((origin.from.as_str(), origin.device.as_deref(), origin.remote_host.as_deref()), ("server", Some("device-a"), Some(REMOTE_HOST)));
    assert_eq!(origin.imported_at, "2026-12-10T10:00:00.000Z");
    assert_eq!(facts.iter().find(|f| f.id == F2).unwrap().collected_at, "2026-12-01T12:03:00.500Z", "times are normalised");
    assert_eq!(kb.hosts(), vec![HOST_A.to_string()]);
    assert!(dir.path().join("hosts").join(HOST_A).join("facts.jsonl").exists(), "the facts go to the host");
    let sys_notes = kb.notes(&Target::system(SYSTEM).unwrap());
    assert_eq!(sys_notes.len(), 1);
    assert_eq!(sys_notes[0].document_id, format!("system:{SYSTEM}"));
    assert!(sys_notes[0].origin.is_some());
    assert_eq!(kb.notes(&Target::host(HOST_A).unwrap())[0].document_id, format!("host:{HOST_A}"), "a host note goes to the local host's document");
    let placed = kb.notes_in(&Target::host(HOST_A).unwrap(), Some(SYSTEM));
    assert_eq!(placed.len(), 1, "in the placement (host, system)");
    assert!(dir.path().join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("notes.jsonl").exists());

    // The regenerated system document names the system and shows the imported value.
    let doc = kb.render(&Target::system(SYSTEM).unwrap(), &catalog()).unwrap();
    assert!(doc.contains("Example shop") && doc.contains("Backups run at night"), "{doc}");

    // Twice: nothing changes, also after a reopen.
    let again = kb.import(HOST_A, SYSTEM, &s).unwrap();
    assert!(again.is_empty() && again.facts_known == 2 && again.notes_known == 2, "{again:?}");
    let facts_file = dir.path().join("hosts").join(HOST_A).join("facts.jsonl");
    let bytes = std::fs::read(&facts_file).unwrap();
    drop(kb);
    let kb = open(dir.path(), &clock);
    let third = kb.import(HOST_A, SYSTEM, &s).unwrap();
    assert!(third.is_empty() && third.facts_known == 2 && third.notes_known == 2, "{third:?}");
    assert_eq!(std::fs::read(&facts_file).unwrap(), bytes);
    assert_eq!(kb.render(&Target::system(SYSTEM).unwrap(), &catalog()).unwrap(), doc, "the same document after a restart");
}

#[test]
fn the_local_reading_wins_unless_the_remote_one_is_newer() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-10T10:00:00Z");
    let kb = open(dir.path(), &clock);
    kb.record_run(HOST_A, &run("linux.identity", &fixture("linux-handwritten", "linux.identity")), Some(t("2026-12-05T10:00:00Z"))).unwrap();
    let local = kb.facts(HOST_A).into_iter().find(|f| f.key == "os.release.version_id").unwrap();
    let r = kb
        .import(HOST_A, SYSTEM, &set(vec![fact(F1, "os.release.version_id", Value::text("11"), "2026-12-01T00:00:00Z"), fact(F2, "os.release.pretty_name", Value::text("Newer"), "2026-12-09T00:00:00Z")], vec![]))
        .unwrap();
    assert_eq!((r.facts_added, r.facts_older), (1, 1), "{r:?}");
    let now = kb.facts(HOST_A);
    assert_eq!(now.iter().find(|f| f.key == "os.release.version_id").unwrap().id, local.id, "the older remote value does not replace the local one");
    let newer = now.iter().find(|f| f.key == "os.release.pretty_name").unwrap();
    assert_eq!(newer.id, F2);
    assert!(newer.supersedes.is_some(), "the newer remote value supersedes the local one");
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.facts(HOST_A).into_iter().find(|f| f.key == "os.release.pretty_name").unwrap().id, F2, "the same current value after a reopen");
}

#[test]
fn hostile_input_is_refused_or_redacted_like_local_input() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-10T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let token = fake_token();
    let mut bad_command = fact("f0000000-0000-4000-8000-0000000000c1", "a.b", Value::text("x"), "2026-12-01T00:00:00Z");
    bad_command.command = "ls\u{1b}[2J".into();
    let mut empty_command = fact("f0000000-0000-4000-8000-0000000000c2", "a.c", Value::text("x"), "2026-12-01T00:00:00Z");
    empty_command.command = "   ".into();
    let mut unknown = fact("f0000000-0000-4000-8000-0000000000c3", "a.d", Value::text("x"), "2026-12-01T00:00:00Z");
    unknown.collector = "evil.collector".into();
    let mut hostile_device = fact(F3, "a.e", Value::List(vec![format!("vendor {token}")]), "2026-12-01T00:00:00Z");
    hostile_device.device = Some(format!("dev {token}"));
    hostile_device.remote_host = Some("../../etc".into());
    let mut secret_command = fact("f0000000-0000-4000-8000-0000000000c4", "a.f", Value::text("x"), "2026-12-01T00:00:00Z");
    secret_command.command = format!("curl -H 'token: {token}' https://svc.example.test");
    let s = set(
        vec![
            fact("../../../etc/passwd", "a.a", Value::text("x"), "2026-12-01T00:00:00Z"),
            fact("f0000000-0000-4000-8000-0000000000c5", "a.g", Value::text("x"), "tomorrow"),
            bad_command,
            empty_command,
            unknown,
            hostile_device,
            secret_command,
            fact(F1, &format!("key.{token}"), Value::text("1"), "2026-12-01T00:00:00Z"),
        ],
        vec![
            note("not-a-uuid", NoteDocument::System, "x"),
            note(N1, NoteDocument::System, &format!("the token is {token}")),
            ImportedNote { author: "a\u{7}".into(), ..note(N2, NoteDocument::Host, "fine") },
        ],
    );
    let r = kb.import(HOST_A, SYSTEM, &s).unwrap();
    let reasons: Vec<&str> = r.facts_rejected.iter().map(|x| x.reason.as_str()).collect();
    assert_eq!(r.facts_rejected.len(), 5, "{reasons:?}");
    assert_eq!(r.facts_added, 3, "{r:?}");
    assert_eq!(r.notes_rejected.len(), 3, "{:?}", r.notes_rejected);
    assert!(r.notes_rejected.iter().any(|n| n.reason.contains("secret")));
    assert!(!r.secrets.is_empty());
    // No path outside the data root, no secret anywhere under it.
    assert!(!dir.path().join("etc").exists() && !dir.path().parent().unwrap().join("etc").join("passwd.jsonl").exists());
    for entry in walk(dir.path()) {
        let text = std::fs::read_to_string(&entry).unwrap_or_default();
        assert!(!text.contains(&token), "{} holds the secret", entry.display());
    }
    let stored = kb.facts(HOST_A);
    let f3 = stored.iter().find(|f| f.id == F3).unwrap();
    assert!(matches!(&f3.value, Value::List(l) if l[0].contains("[REDACTED:")));
    let o = f3.origin.as_ref().unwrap();
    assert!(o.device.is_none() && o.remote_host.is_none(), "a hostile device or host label is dropped: {o:?}");
    assert!(stored.iter().any(|f| f.id == F1 && f.key.contains("[REDACTED:") && !f.key.contains(&token)), "a secret in a key is stored as its marker");
    // A hostile origin label refuses the whole import, and the message does not repeat it.
    let err = kb.import(HOST_A, SYSTEM, &ImportSet { from: format!("x {token}"), ..ImportSet::default() }).unwrap_err();
    assert!(!err.to_string().contains(&token), "{err}");
    // Identifiers of the call itself.
    assert!(kb.import("../x", SYSTEM, &ImportSet { from: "server".into(), ..ImportSet::default() }).is_err());
    assert!(kb.import(HOST_A, "../x", &ImportSet { from: "server".into(), ..ImportSet::default() }).is_err());
    // Local notes still work next to imported ones.
    kb.add_note(&Target::system(SYSTEM).unwrap(), None, &NoteInput { kind: NoteKind::Conclusion, text: "local".into(), basis: "b".into(), author: "u".into(), refs: vec![] }).unwrap();
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

const A1: &str = "a0000000-0000-4000-8000-000000000001";
const A2: &str = "a0000000-0000-4000-8000-000000000002";
const A3: &str = "a0000000-0000-4000-8000-000000000003";
const A4: &str = "a0000000-0000-4000-8000-000000000004";

fn agent_fact(id: &str, key: &str, value: &str, at: &str, placement: bool) -> ImportedAgentFact {
    ImportedAgentFact {
        id: id.into(),
        key: key.into(),
        value: Value::text(value),
        subject: Some("service".into()),
        basis: "systemctl status nginx printed active".into(),
        protocol: "rdp".into(),
        session: Some("ai-web-example".into()),
        author: "claude:conv-remote".into(),
        recorded_at: at.into(),
        placement,
        device: Some("device-a".into()),
        remote_host: Some(REMOTE_HOST.into()),
        own: false,
        retracted: false,
    }
}

fn agent_set(agent_facts: Vec<ImportedAgentFact>) -> ImportSet {
    ImportSet { from: "server".into(), agent_facts, ..ImportSet::default() }
}

fn one_host_catalog() -> Catalog {
    Catalog {
        systems: vec![SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: None, areas: vec![] }],
        hosts: vec![HostInfo { id: HOST_A.into(), name: Some("web-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() }],
    }
}

#[test]
fn agents_facts_of_another_core_are_kept_marked_and_never_uploaded_again() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let changes_before = kb.last_change();
    let s = agent_set(vec![
        agent_fact(A1, "svc[nginx].role", "reverse proxy", "2026-12-12T09:00:00Z", false),
        agent_fact(A2, "net.listen[tcp/5432].process", "postgres", "2026-12-12T09:05:00.5Z", true),
    ]);
    let r = kb.import(HOST_A, SYSTEM, &s).unwrap();
    assert_eq!((r.agent_facts_added, r.agent_facts_known, r.agent_facts_older, r.agent_facts_rejected.len()), (2, 0, 0, 0), "{r:?}");
    assert!(!r.is_empty());
    assert_eq!(kb.last_change(), changes_before, "an import adds nothing to the change list (no echo upload)");

    let facts = kb.agent_facts(HOST_A, &[SYSTEM.to_string()]);
    assert_eq!(facts.len(), 2);
    let role = facts.iter().find(|f| f.id == A1).unwrap();
    assert_eq!((role.system_id.as_deref(), role.protocol.as_str(), role.session.as_deref(), role.author.as_str(), role.subject), (None, "rdp", Some("ai-web-example"), "claude:conv-remote", Subject::Service));
    assert_eq!(role.recorded_at, "2026-12-12T09:00:00.000Z");
    let origin = role.origin.as_ref().expect("marked as coming from another core");
    assert_eq!((origin.from.as_str(), origin.device.as_deref(), origin.remote_host.as_deref()), ("server", Some("device-a"), Some(REMOTE_HOST)));
    assert_eq!(facts.iter().find(|f| f.id == A2).unwrap().system_id.as_deref(), Some(SYSTEM), "a fact of the placement stays with the system");
    let hosts_file = dir.path().join("hosts").join(HOST_A).join("agent-facts.jsonl");
    assert!(hosts_file.exists(), "the fact of the host goes beside the host's own agents' facts");

    // Shown with its source, channel, author and date, and marked as coming from another core.
    let doc = kb.render(&Target::host(HOST_A).unwrap(), &one_host_catalog()).unwrap();
    let agents_part = doc.split_once("## Facts recorded by agents").expect("the agents' section").1;
    assert!(agents_part.contains("reverse proxy") && agents_part.contains("claude:conv-remote") && agents_part.contains("2026-12-12") && agents_part.contains("rdp session ai-web-example, on another core"), "{agents_part}");
    let hit = kb.search("reverse proxy", &Scope::All, &one_host_catalog(), 10).0.into_iter().find(|h| h.key.as_deref() == Some("svc[nginx].role")).expect("found by search");
    assert!(hit.source.contains("claude:conv-remote") && hit.source.contains("on another core"), "{}", hit.source);

    // The same import again, and an older version of a key: nothing changes.
    let again = kb.import(HOST_A, SYSTEM, &s).unwrap();
    assert_eq!((again.agent_facts_added, again.agent_facts_known), (0, 2), "{again:?}");
    let older = kb.import(HOST_A, SYSTEM, &agent_set(vec![agent_fact(A3, "svc[nginx].role", "web server", "2026-12-12T08:00:00Z", false)])).unwrap();
    assert_eq!((older.agent_facts_added, older.agent_facts_older), (0, 1), "{older:?}");
    // A later version replaces it and survives a reopen.
    let newer = kb.import(HOST_A, SYSTEM, &agent_set(vec![agent_fact(A4, "svc[nginx].role", "load balancer", "2026-12-12T09:30:00Z", false)])).unwrap();
    assert_eq!(newer.agent_facts_added, 1);
    assert_eq!(kb.last_change(), changes_before);
    drop(kb);
    let kb = open(dir.path(), &clock);
    let facts = kb.agent_facts(HOST_A, &[SYSTEM.to_string()]);
    let role = facts.iter().find(|f| f.key == "svc[nginx].role").unwrap();
    assert_eq!((role.id.as_str(), role.value.display().as_str(), role.supersedes.as_deref(), role.origin.is_some()), (A4, "load balancer", Some(A1), true));
}

#[test]
fn a_local_agents_fact_wins_when_newer_the_collected_one_wins_for_display_and_the_conflict_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", partnerit_kb::Platform::Linux, "2026-12-12T09:00:00Z");
    let collected = kb.facts(HOST_A).into_iter().find(|f| matches!(f.value, Value::Text(_))).expect("a text fact");
    // The local agent's fact of one key is newer than the remote one: it stays. A remote fact of a collected key shows
    // the conflict, the collected value is the one shown.
    clock.set("2026-12-12T11:00:00Z");
    let local = AgentFactInput {
        subject: Subject::Service,
        name: None,
        key: Some("svc[nginx].role".into()),
        value: "local reading".into(),
        basis: "ps printed it".into(),
        protocol: "ssh".into(),
        session: None,
        author: "claude:conv-local".into(),
    };
    kb.add_agent_fact(HOST_A, None, &local).unwrap();
    let changes = kb.last_change();
    let r = kb
        .import(HOST_A, SYSTEM, &agent_set(vec![
            agent_fact(A1, "svc[nginx].role", "remote reading", "2026-12-12T10:00:00Z", false),
            agent_fact(A2, &collected.key, "a value another core's agent saw", "2026-12-12T10:00:00Z", false),
        ]))
        .unwrap();
    assert_eq!((r.agent_facts_added, r.agent_facts_older), (1, 1), "{r:?}");
    assert_eq!(kb.last_change(), changes);
    let facts = kb.agent_facts(HOST_A, &[SYSTEM.to_string()]);
    assert_eq!(facts.iter().find(|f| f.key == "svc[nginx].role").unwrap().value.display(), "local reading");
    let doc = kb.render(&Target::host(HOST_A).unwrap(), &one_host_catalog()).unwrap();
    let agents_part = doc.split_once("## Facts recorded by agents").expect("the agents' section").1;
    assert!(agents_part.contains("**conflict:**") && agents_part.contains("a value another core's agent saw"), "{agents_part}");
    assert!(doc.split_once("## Facts recorded by agents").unwrap().0.contains(&collected.value.display()), "the collected value stays the one shown");
}

#[test]
fn an_agents_fact_with_a_secret_or_a_bad_field_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-12T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let token = fake_token();
    let mut with_secret = agent_fact(A1, "svc.token", "x", "2026-12-12T09:00:00Z", false);
    with_secret.value = Value::text(format!("the token is {token}"));
    let mut basis_secret = agent_fact(A2, "svc.a", "x", "2026-12-12T09:00:00Z", false);
    basis_secret.basis = format!("printed {token}");
    let mut bad_channel = agent_fact(A3, "svc.b", "x", "2026-12-12T09:00:00Z", false);
    bad_channel.protocol = "SSH ".into();
    let mut bad_time = agent_fact(A4, "svc.c", "x", "yesterday", false);
    bad_time.author = "claude:conv-remote".into();
    let r = kb.import(HOST_A, SYSTEM, &agent_set(vec![with_secret, basis_secret, bad_channel, bad_time, agent_fact("../x", "svc.d", "x", "2026-12-12T09:00:00Z", false)])).unwrap();
    assert_eq!((r.agent_facts_added, r.agent_facts_rejected.len()), (0, 5), "{:?}", r.agent_facts_rejected);
    assert!(r.agent_facts_rejected.iter().any(|x| x.reason.contains("secret")));
    for entry in walk(dir.path()) {
        let text = std::fs::read_to_string(&entry).unwrap_or_default();
        assert!(!text.contains(&token), "{} holds the secret", entry.display());
    }
    assert!(kb.agent_facts(HOST_A, &[SYSTEM.to_string()]).is_empty());
}
