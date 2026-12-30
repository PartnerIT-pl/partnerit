//! Deleting a retired way into a host completely (job-d1re): what goes from the files, what may bring it back and what must
//! not. All values are fake.

mod common;

use common::*;
use partnerit_kb::{
    AgentFactInput, BindingInput, ChangeEvent, Confidence, ConnectionInput, Error, ImportSet, ImportedAccessDeletion, ImportedAgentFact, ImportedFact, Kb, PersonFactInput, Subject, Value,
};
use std::path::Path;

const URL: &str = "https://switch-panel.example.test";

fn agent(key: &str, value: &str) -> AgentFactInput {
    AgentFactInput { subject: Subject::Network, name: None, key: Some(key.into()), value: value.into(), basis: "read from the runbook page".into(), protocol: "web".into(), session: None, author: "claude:conv-example".into() }
}

fn person(kb: &Kb, key: &str, value: Value) {
    kb.add_person_fact(HOST_A, &PersonFactInput { key: key.into(), value, basis: "entered in the Systems view".into(), label: "alice.example".into() }).unwrap();
}

fn panel() -> ConnectionInput {
    ConnectionInput {
        protocol: "web".into(), id: None, address: Some("switch-panel.example.test".into()), port: None, display: None, url: Some(URL.into()), account: None, domain: None, via: None, kubernetes: None, aws_ssm: None,
        gcp_iap: None, azure_bastion: None, serial_port: None, line: None, ready_lines: None, pages: vec![], systems: vec![], core: "alice@jump-example (core-aaaa)".into(), command: "opened the panel".into(),
    }
}

fn ids(kb: &Kb, host: &str) -> Vec<String> {
    kb.access_entries(host, &[SYSTEM.to_string(), SYSTEM_2.to_string()], true).into_iter().map(|e| e.id).collect()
}

fn retire(kb: &Kb, id: &str) {
    person(kb, &format!("access.web[{id}].retired"), Value::Bool(true));
}

fn delete(kb: &Kb, id: &str) -> partnerit_kb::AccessDeletion {
    kb.delete_access_entry(HOST_A, &[SYSTEM.to_string()], "web", id).unwrap()
}

/// Every file below `dir` that holds `text`.
fn files_with(dir: &Path, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            out.extend(files_with(&e.path(), text));
        } else if std::fs::read_to_string(e.path()).is_ok_and(|t| t.contains(text)) {
            out.push(e.path().display().to_string());
        }
    }
    out
}

/// A panel an agent wrote down, in two places, and used; the connection of the first use made an entry of its own.
fn with_panel(kb: &Kb, clock: &TestClock) {
    kb.record_agent_connection(HOST_A, &panel(), None).unwrap();
    kb.add_agent_fact(HOST_A, None, &agent("access.web[panel].url", URL)).unwrap();
    kb.add_agent_fact(HOST_A, None, &agent("access.web[panel].label", "switch-panel old label")).unwrap();
    clock.set("2026-12-30T10:01:00Z");
    kb.add_agent_fact(HOST_A, None, &agent("access.web[panel].label", "switch-panel label")).unwrap();
    kb.add_agent_fact(HOST_A, Some(SYSTEM_2), &agent("access.web[panel].product", "switch-panel product")).unwrap();
    kb.record_agent_connection(HOST_A, &panel(), None).unwrap();
    person(kb, "access.ssh[22].address", Value::text("web.example.test"));
    person(kb, "access.ssh[22].port", Value::Int(22));
    clock.set("2026-12-30T10:02:00Z");
}

fn collected(id: u32, key: &str, value: Value, at: &str, own: bool) -> ImportedFact {
    ImportedFact { id: format!("00000000-0000-4000-8000-{id:012}"), key: key.into(), value, collector: "connection.web".into(), command: "opened the panel".into(), collected_at: at.into(), confidence: Confidence::Read, device: None, remote_host: None, own }
}

fn stated(id: u32, key: &str, value: Value, at: &str, own: bool) -> ImportedAgentFact {
    ImportedAgentFact {
        id: format!("00000000-0000-4000-8000-{id:012}"), key: key.into(), value, subject: None, basis: "from another core".into(), protocol: "web".into(), session: None, author: "claude:conv-example".into(), recorded_at: at.into(),
        placement: false, device: None, remote_host: None, own, retracted: false,
    }
}

fn import(kb: &Kb, host: &str, set: ImportSet) -> partnerit_kb::ImportReport {
    kb.import(host, SYSTEM, &ImportSet { from: "server".into(), ..set }).unwrap()
}

fn deletion(entry: &str, at: &str, remote_host: &str) -> ImportedAccessDeletion {
    ImportedAccessDeletion { protocol: "web".into(), entry: entry.into(), deleted_at: at.into(), remote_host: remote_host.into() }
}

#[test]
fn a_deleted_entry_leaves_only_its_mark_in_every_place_and_the_numbers_of_the_changes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    assert_eq!(ids(&kb, HOST_A), ["22", "panel"], "the entry of the first connection shows as part of the named one");

    // Only what is retired, and only what there is.
    assert!(matches!(kb.delete_access_entry(HOST_A, &[], "web", "panel"), Err(Error::AccessEntryNotRetired(_))));
    assert!(matches!(kb.delete_access_entry(HOST_A, &[], "web", "other"), Err(Error::UnknownAccessEntry(_))));
    assert!(matches!(kb.delete_access_entry(HOST_B, &[], "web", "panel"), Err(Error::UnknownAccessEntry(_))));
    retire(&kb, "panel");
    let before = kb.last_change();

    let out = delete(&kb, "panel");
    assert_eq!(out.entries, ["panel", "https-443"], "what the connection had made goes too");
    assert!(out.facts > 5 && out.fields.contains(&"url".to_string()) && out.fields.contains(&"product".to_string()), "{out:?}");
    let gone = |kb: &Kb| {
        assert_eq!(ids(kb, HOST_A), ["22"], "nothing takes its place");
        assert!(kb.facts(HOST_A).iter().all(|f| !f.key.starts_with("access.web")) && kb.agent_facts(HOST_A, &[SYSTEM_2.into()]).iter().all(|f| !f.key.starts_with("access.web")));
        assert_eq!(files_with(dir.path(), "switch-panel"), Vec::<String>::new());
        let changes = kb.changes_since(0).unwrap();
        assert!(changes.iter().enumerate().all(|(i, c)| c.seq == i as u64 + 1), "no gaps");
        assert_eq!(kb.last_change(), before + 2, "one change for each id, also after an open");
        assert!(changes.iter().any(|c| matches!(&c.event, ChangeEvent::AccessEntryPurged { document_id } if *document_id == format!("host:{HOST_A}"))));
        let told: Vec<_> = changes.iter().filter(|c| c.kind() == "access_entry_deleted").map(|c| serde_json::to_value(c).unwrap()).collect();
        assert_eq!(told.len(), 2);
        for t in &told {
            let mut keys: Vec<_> = t.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(keys, ["at", "deleted_at", "document_id", "entry", "host_id", "kind", "protocol", "seq", "system_id"], "the mark holds no address and no name");
        }
    };
    gone(&kb);
    assert!(matches!(kb.delete_access_entry(HOST_A, &[], "web", "panel"), Err(Error::UnknownAccessEntry(_))));
    assert!(!dir.path().join("deletions.json").exists());
    drop(kb);
    gone(&open(dir.path(), &clock));
}

#[test]
fn what_others_still_hold_does_not_bring_it_back_and_a_new_use_or_word_does() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    retire(&kb, "panel");
    delete(&kb, "panel");

    // The server, or another core, has the older statements.
    let old = |own| ImportSet {
        facts: vec![collected(1, "access.web[https-443].url", Value::text(URL), "2026-12-30T10:01:00Z", own)],
        agent_facts: vec![stated(2, "access.web[panel].url", Value::text(URL), "2026-12-30T10:01:30Z", own)],
        ..ImportSet::default()
    };
    for own in [true, false] {
        assert!(import(&kb, HOST_A, old(own)).is_empty());
    }
    // Another person used the panel since: theirs.
    let later = |own| ImportSet {
        facts: vec![collected(3, "access.web[https-443].url", Value::text(URL), "2026-12-30T11:00:00Z", own)],
        agent_facts: vec![stated(4, "access.web[panel].url", Value::text(URL), "2026-12-30T11:00:00Z", own)],
        ..ImportSet::default()
    };
    assert!(import(&kb, HOST_A, later(false)).is_empty());
    // A core of this person that had not heard of it noted a use: that says nothing of where the panel is.
    let used = ImportSet { facts: vec![collected(5, "access.web[https-443].last_used", Value::text("2026-12-30"), "2026-12-30T10:30:00Z", true)], ..ImportSet::default() };
    assert_eq!(import(&kb, HOST_A, used).facts_added, 1);
    assert_eq!(ids(&kb, HOST_A), ["22"]);

    // The clock went back meanwhile: a real connection still counts as the later statement.
    clock.set("2026-12-30T09:00:00Z");
    kb.record_connection(HOST_A, &panel(), None).unwrap();
    let e = kb.access_entries(HOST_A, &[], false).into_iter().find(|e| e.id == "https-443").expect("made again");
    assert!(e.url.as_deref() == Some(URL) && !e.needs_confirmation && !e.retired, "{e:?}");
    // An agent's word makes it again too, to be confirmed.
    kb.add_agent_fact(HOST_A, None, &agent("access.web[panel].url", "https://switch-panel.example.test/ui")).unwrap();
    let e = kb.access_entries(HOST_A, &[], false).into_iter().find(|e| e.id == "panel").expect("written down again");
    assert!(e.needs_confirmation, "the person's word of before is gone: {e:?}");
    // Now that this person has the entry again, another person's later statement is told beside it as for any entry.
    assert_eq!(import(&kb, HOST_A, later(false)).agent_facts_added, 1);
    let shown = ids(&kb, HOST_A);
    drop(kb);
    assert_eq!(ids(&open(dir.path(), &clock), HOST_A), shown, "the marks take nothing later at an open");
}

#[test]
fn another_core_of_the_person_deletes_it_too_and_tells_the_server_under_its_own_identifier() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    let changes = kb.last_change();
    let set = |remote: &str| ImportSet { access_deletions: vec![deletion("panel", "2026-12-30T10:05:00.000Z", remote), deletion("https-443", "2026-12-30T10:05:00.000Z", remote)], ..ImportSet::default() };

    // The other core has the machine as HOST_B, so what this one sent is on the server under HOST_A.
    let r = import(&kb, HOST_A, set(HOST_B));
    assert_eq!((r.access_entries_deleted, r.is_empty()), (2, false));
    assert_eq!(ids(&kb, HOST_A), ["22"]);
    assert_eq!(kb.last_change(), changes + 2);
    assert_eq!(files_with(dir.path(), "switch-panel"), Vec::<String>::new());
    // Its own mark comes back, and the other one again.
    for remote in [HOST_A, HOST_B] {
        assert!(import(&kb, HOST_A, set(remote)).is_empty());
    }
    assert_eq!(kb.last_change(), changes + 2, "it is said once");

    // Known there under the same identifier: nothing to tell.
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    clock.set("2026-12-30T10:10:00Z");
    kb.record_connection(HOST_A, &ConnectionInput { url: Some("https://switch-panel.example.test:8443".into()), ..panel() }, None).unwrap();
    let changes = kb.last_change();
    assert_eq!(import(&kb, HOST_A, set(HOST_A)).access_entries_deleted, 2);
    assert_eq!((ids(&kb, HOST_A), kb.last_change()), (vec!["22".to_string(), "https-8443".into()], changes), "another way in stays");
    // What does not name an entry is passed over.
    let bad = |protocol: &str, entry: &str, at: &str| ImportedAccessDeletion { protocol: protocol.into(), entry: entry.into(), deleted_at: at.into(), remote_host: HOST_A.into() };
    let set = ImportSet { access_deletions: vec![bad("web", "../x", "2026-12-30T10:05:00Z"), bad("Web x", "https-8443", "2026-12-30T10:05:00Z"), bad("web", "https-8443", "soon")], ..ImportSet::default() };
    assert!(import(&kb, HOST_A, set).is_empty());
}

#[test]
fn a_deletion_that_stopped_is_finished_by_the_next_open() {
    // After each step of a deletion: the list written, the mark too, and the files too.
    for stage in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = open(dir.path(), &clock);
        with_panel(&kb, &clock);
        retire(&kb, "panel");
        let copies: Vec<(std::path::PathBuf, Vec<u8>)> = ["changes.jsonl".to_string(), format!("hosts/{HOST_A}/facts.jsonl"), format!("hosts/{HOST_A}/agent-facts.jsonl"), format!("systems/{SYSTEM_2}/hosts/{HOST_A}/agent-facts.jsonl")]
            .iter()
            .map(|f| (dir.path().join(f), std::fs::read(dir.path().join(f)).unwrap()))
            .collect();
        let last = kb.last_change();
        delete(&kb, "panel");
        let marks = dir.path().join("hosts").join(HOST_A).join("deleted-access.jsonl");
        let list: Vec<serde_json::Value> = std::fs::read_to_string(&marks).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        drop(kb);
        std::fs::write(dir.path().join("deletions.json"), serde_json::json!({ "systems": [], "hosts": [], "entries": list }).to_string()).unwrap();
        let back = if stage < 2 { &copies[..] } else { &copies[..1] };
        for (path, bytes) in back {
            std::fs::write(path, bytes).unwrap();
        }
        if stage == 0 {
            std::fs::remove_file(&marks).unwrap();
        }
        let kb = open(dir.path(), &clock);
        assert_eq!((ids(&kb, HOST_A), kb.last_change()), (vec!["22".to_string()], last + 2), "stage {stage}");
        assert_eq!(files_with(dir.path(), "switch-panel"), Vec::<String>::new(), "stage {stage}");
        assert!(!dir.path().join("deletions.json").exists());
        // The old statements do not come back either.
        assert!(import(&kb, HOST_A, ImportSet { facts: vec![collected(1, "access.web[https-443].url", Value::text(URL), "2026-12-30T10:01:00Z", true)], ..ImportSet::default() }).is_empty());
    }
    // A list that names something else is not carried out.
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z")));
    std::fs::write(dir.path().join("deletions.json"), serde_json::json!({ "entries": [{ "host_id": "../../etc", "protocol": "web", "entry": "x", "deleted_at": "2026-12-30T10:00:00.000Z" }] }).to_string()).unwrap();
    assert!(Kb::open(dir.path()).is_err());
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_written_now_is_cleaned_by_a_later_use() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    retire(&kb, "panel");
    let last = kb.last_change();
    let host = dir.path().join("hosts").join(HOST_A);
    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(host.join("probe"), "x").is_ok() {
        return; // root writes anywhere
    }
    delete(&kb, "panel");
    assert_eq!(ids(&kb, HOST_A), ["22"], "it counts as deleted");
    assert!(dir.path().join("deletions.json").exists());
    let sent = serde_json::to_string(&kb.changes_since(0).unwrap()).unwrap();
    assert!(!sent.contains("switch-panel"), "nothing of it is sent meanwhile");
    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(kb.last_change(), last + 2);
    assert_eq!(files_with(dir.path(), "switch-panel"), Vec::<String>::new());
}

#[test]
fn a_merge_neither_brings_a_deleted_entry_back_nor_deletes_one_of_the_kept_host() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    kb.record_connection(HOST_B, &panel(), None).unwrap();
    kb.add_agent_fact(HOST_B, None, &agent("access.web[panel].url", URL)).unwrap();
    clock.set("2026-12-30T10:05:00Z");
    retire(&kb, "panel");
    delete(&kb, "panel");
    kb.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!(ids(&kb, HOST_A), ["22"], "the absorbed record's older word");
    assert_eq!(files_with(dir.path(), "switch-panel"), files_with(dir.path(), "opened the panel"), "only the absorbed record's own changes");

    // The other way round: the mark moves with the record, unless the kept one has the way in.
    for has in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = open(dir.path(), &clock);
        with_panel(&kb, &clock);
        if has {
            kb.record_connection(HOST_B, &panel(), None).unwrap();
        }
        retire(&kb, "panel");
        delete(&kb, "panel");
        kb.merge_host(HOST_B, HOST_A).unwrap();
        assert!(!dir.path().join("hosts").join(HOST_A).exists());
        assert_eq!(ids(&kb, HOST_B), if has { vec!["22", "https-443"] } else { vec!["22"] });
        import(&kb, HOST_B, ImportSet { facts: vec![collected(1, "access.web[https-443].url", Value::text("https://old.example.test"), "2026-12-30T10:01:00Z", true)], ..ImportSet::default() });
        assert_eq!(ids(&kb, HOST_B), if has { vec!["22", "https-443"] } else { vec!["22"] });
        let marks = std::fs::read_to_string(dir.path().join("hosts").join(HOST_B).join("deleted-access.jsonl")).unwrap();
        assert_eq!(marks.lines().count(), if has { 1 } else { 2 }, "{marks}");
        assert!(marks.contains(HOST_B) && !marks.contains(HOST_A));
    }

    // An agent's merge carries no deletion.
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    retire(&kb, "panel");
    delete(&kb, "panel");
    kb.merge_claimed_host(HOST_B, HOST_A).unwrap();
    assert!(!dir.path().join("hosts").join(HOST_B).join("deleted-access.jsonl").exists());
}

#[test]
fn a_context_of_a_cluster_is_deleted_until_a_check_finds_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let found = BindingInput { protocol: "k8s".into(), core: "alice@jump-example (core-aaaa)".into(), config: "~/.kube/config".into(), name: "shop-example".into(), server: Some("https://api.example.test:6443".into()), state: Some("ok".into()), command: "kubectl version".into(), ..BindingInput::default() };
    let id = kb.record_binding(HOST_A, &found, None).unwrap().id;
    person(&kb, &format!("access.k8s[{id}].retired"), Value::Bool(true));
    let out = kb.delete_access_entry(HOST_A, &[], "k8s", &id).unwrap();
    assert_eq!(out.entries, std::slice::from_ref(&id));
    assert_eq!((ids(&kb, HOST_A).len(), files_with(dir.path(), "api.example.test").len()), (0, 0));
    assert_eq!(kb.record_binding(HOST_A, &found, None).unwrap().id, id);
    assert!(ids(&kb, HOST_A) == [id.clone()] && !kb.access_entries(HOST_A, &[], false)[0].retired, "as new");
}

#[test]
fn the_mark_of_a_deleted_host_goes_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    with_panel(&kb, &clock);
    retire(&kb, "panel");
    delete(&kb, "panel");
    kb.delete_host(HOST_A).unwrap();
    assert!(!dir.path().join("hosts").join(HOST_A).exists());
    assert!(kb.changes_since(0).unwrap().iter().all(|c| matches!(c.event, ChangeEvent::HostPurged { .. })));
}
