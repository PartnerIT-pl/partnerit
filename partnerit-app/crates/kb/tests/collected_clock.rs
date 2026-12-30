//! A clock that ran ahead and was corrected (job-fssk): a collected value read afterwards is the later statement of its key for
//! the server, another core and a merge, while the runs keep the time at which they ran. All values are fake.

mod common;

use std::collections::BTreeMap;

use common::*;
use partnerit_kb::{parse, ChangeEvent, ConnectionInput, Fact, ImportSet, ImportedFact, Kb, PersonFactInput, Value};

const KEY: &str = "pkg.count";
const AHEAD: &str = "2026-12-30T10:10:00Z";
const CORRECTED: &str = "2026-12-30T10:00:00Z";

fn packages(kb: &Kb, host: &str, count: u32) {
    let out = fixture("linux-handwritten", "linux.packages").replace("count\t612", &format!("count\t{count}"));
    kb.record_run(host, &run("linux.packages", &out), None).unwrap();
}

/// What the server gives of the changes of `kb`: of each key the fact with the latest time, unless that one is gone.
fn server(kb: &Kb, host: &str) -> BTreeMap<String, Fact> {
    let (mut latest, mut gone): (BTreeMap<String, Fact>, Vec<String>) = Default::default();
    for c in kb.changes_since(0).unwrap() {
        match c.event {
            ChangeEvent::FactAdded { fact, .. } | ChangeEvent::FactSuperseded { fact, .. } if fact.host_id == host => {
                if latest.get(&fact.key).is_none_or(|l| fact.collected_at >= l.collected_at) {
                    latest.insert(fact.key.clone(), fact);
                }
            }
            ChangeEvent::FactGone { fact_id, .. } => gone.push(fact_id),
            _ => {}
        }
    }
    latest.retain(|_, f| !gone.contains(&f.id));
    latest
}

fn import(kb: &Kb, facts: BTreeMap<String, Fact>) {
    let facts = facts
        .into_values()
        .map(|f| ImportedFact { id: f.id, key: f.key, value: f.value, collector: f.collector, command: f.command, collected_at: f.collected_at, confidence: f.confidence, device: None, remote_host: None, own: false })
        .collect();
    kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), facts, ..ImportSet::default() }).unwrap();
}

fn count(kb: &Kb, host: &str) -> Option<Value> {
    kb.facts(host).into_iter().find(|f| f.key == KEY).map(|f| f.value)
}

#[test]
fn a_value_read_after_the_clock_was_corrected_is_the_later_one_everywhere() {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let clock = TestClock::at(AHEAD);
    let (one, two) = (open(d1.path(), &clock), open(d2.path(), &clock));
    packages(&one, HOST_A, 700);
    assert!(count(&one, HOST_A).is_some(), "the key of the fixture: {:?}", one.facts(HOST_A).iter().map(|f| f.key.clone()).collect::<Vec<_>>());
    import(&two, server(&one, HOST_A));
    let first = count(&two, HOST_A);
    clock.set(CORRECTED);
    packages(&one, HOST_A, 701);
    let new = count(&one, HOST_A);
    assert_ne!(new, first);
    assert_eq!(server(&one, HOST_A).get(KEY).map(|f| f.value.clone()), new, "the server");
    import(&two, server(&one, HOST_A));
    assert_eq!(count(&two, HOST_A), new, "the other core");
    // The run says when it ran: the age of what is known is taken from it.
    assert_eq!(one.runs(HOST_A)[0].collected_at, "2026-12-30T10:00:00.000Z");
    // A record with a reading from between the two times does not win a merge.
    clock.set("2026-12-30T10:05:00Z");
    packages(&one, HOST_B, 650);
    one.merge_host(HOST_A, HOST_B).unwrap();
    assert_eq!(count(&one, HOST_A), new, "the merge");
    // With a clock that is right the time is the time.
    clock.set("2026-12-30T11:00:00Z");
    packages(&one, HOST_A, 702);
    assert_eq!(one.facts(HOST_A).into_iter().find(|f| f.key == KEY).unwrap().collected_at, "2026-12-30T11:00:00.000Z");
}

#[test]
fn a_key_that_was_gone_and_comes_back_after_the_correction_is_there_on_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at(AHEAD);
    let kb = open(dir.path(), &clock);
    let listening = fixture("linux-handwritten", "linux.listening");
    let without: String = listening.lines().filter(|l| !l.contains(":0050 ")).map(|l| format!("{l}\n")).collect();
    kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
    clock.set(CORRECTED);
    kb.record_run(HOST_A, &run("linux.listening", &without), None).unwrap();
    let port = |f: &&Fact| f.key.starts_with("net.listen[tcp/80]");
    assert_eq!(server(&kb, HOST_A).values().filter(port).count(), 0);
    // The time at which it was missed is the time of that run, also when the reading before is dated later.
    let gone: Vec<String> = kb.changes_since(0).unwrap().into_iter().filter_map(|c| match c.event { ChangeEvent::FactGone { gone_at, .. } => Some(gone_at), _ => None }).collect();
    assert!(!gone.is_empty() && gone.iter().all(|t| t == "2026-12-30T10:00:00.000Z"), "{gone:?}");
    drop(kb);
    let kb = open(dir.path(), &clock);
    clock.set("2026-12-30T10:01:00Z");
    kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
    assert_eq!(server(&kb, HOST_A).values().filter(port).count(), kb.facts(HOST_A).iter().filter(port).count());
    assert!(kb.facts(HOST_A).iter().any(|f| port(&f)));
}

#[test]
fn a_connection_after_the_correction_is_the_later_statement_too() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at(AHEAD);
    let kb = open(dir.path(), &clock);
    let login = |account: &str| {
        let input: ConnectionInput = serde_json::from_value(serde_json::json!({
            "protocol": "ssh", "address": "web.example.test", "port": 22, "account": account, "core": "core-example", "command": "a login"
        }))
        .unwrap();
        kb.record_connection(HOST_A, &input, None).unwrap()
    };
    let id = login("alice").id;
    clock.set(CORRECTED);
    login("bob");
    let key = format!("access.ssh[{id}].account");
    assert_eq!(server(&kb, HOST_A).get(&key).map(|f| f.value.clone()), Some(Value::text("bob")));
}

#[test]
fn a_time_the_caller_gives_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at(AHEAD);
    let kb = open(dir.path(), &clock);
    packages(&kb, HOST_A, 700);
    let out = fixture("linux-handwritten", "linux.packages").replace("count\t612", "count\t690");
    kb.record_run(HOST_A, &run("linux.packages", &out), Some(time::OffsetDateTime::from_unix_timestamp(1796119200).unwrap())).unwrap();
    assert_eq!(kb.facts(HOST_A).into_iter().find(|f| f.key == KEY).unwrap().collected_at, "2026-12-01T10:00:00.000Z");
}

#[test]
fn a_merge_takes_the_newer_of_a_value_and_the_kept_hosts_word_that_the_key_is_gone() {
    let listening = fixture("linux-handwritten", "linux.listening");
    let without: String = listening.lines().filter(|l| !l.contains(":0050 ")).map(|l| format!("{l}\n")).collect();
    let port = |f: &&Fact| f.key.starts_with("net.listen[tcp/80]");
    // When the kept host had the key and when it was gone; when the other record read it; whether it is there after the merge.
    for (had, gone, read, there) in [
        ("2026-12-30T10:00:00Z", "2026-12-30T11:00:00Z", "2026-12-30T09:00:00Z", false),
        ("2026-12-30T10:00:00Z", "2026-12-30T11:00:00Z", "2026-12-30T10:30:00Z", false),
        ("2026-12-30T10:00:00Z", "2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z", true),
        // Read by a clock that ran ahead: the server goes by that time, and still takes the key for gone.
        ("2026-12-30T13:00:00Z", "2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at(had);
        let kb = open(dir.path(), &clock);
        kb.record_run(HOST_A, &run("linux.listening", &listening), None).unwrap();
        clock.set(gone);
        kb.record_run(HOST_A, &run("linux.listening", &without), None).unwrap();
        clock.set(read);
        kb.record_run(HOST_B, &run("linux.listening", &listening), None).unwrap();
        kb.merge_host(HOST_A, HOST_B).unwrap();
        let case = format!("had {had}, gone {gone}, read {read}");
        for kb in [kb].into_iter().chain(std::iter::repeat_with(|| open(dir.path(), &clock)).take(1)) {
            assert_eq!(kb.facts(HOST_A).iter().any(|f| port(&f)), there, "{case}");
            assert_eq!(server(&kb, HOST_A).values().any(|f| port(&f)), there, "the server: {case}");
        }
    }
}

/// A run of the collector `linux.listening` that reports exactly these keys.
fn reports(kb: &Kb, host: &str, keys: &[(&str, i64)]) {
    let mut r = parse("linux.listening", &fixture("linux-handwritten", "linux.listening"), Some(0));
    assert!(r.complete);
    let one = r.facts[0].clone();
    r.facts = keys.iter().map(|(k, v)| { let mut f = one.clone(); (f.key, f.value) = (k.to_string(), Value::Int(*v)); f }).collect();
    kb.record(host, &r, Some(0), None).unwrap();
}

#[test]
fn a_merge_takes_the_absorbed_records_newer_word_that_a_key_is_gone() {
    let on_both = ["demo.both", "access.rdp[3389].port"];
    // When the kept host read the keys; when the other record had them and found them gone; whether they are there afterwards.
    for (read, had, gone, there) in [
        ("2026-12-30T09:00:00Z", "2026-12-30T08:00:00Z", "2026-12-30T10:00:00Z", false),
        ("2026-12-30T09:30:00Z", "2026-12-30T09:00:00Z", "2026-12-30T10:00:00Z", false),
        ("2026-12-30T11:00:00Z", "2026-12-30T09:00:00Z", "2026-12-30T10:00:00Z", true),
        // The other record's reading is dated by a clock that ran ahead; the kept host's was still made after the key was gone.
        ("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z", "2026-12-30T10:00:00Z", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at(read);
        let kb = open(dir.path(), &clock);
        let login = serde_json::from_value::<ConnectionInput>(serde_json::json!({"protocol": "ssh", "address": "web.example.test", "port": 22, "account": "alice", "core": "core-example", "command": "a login"})).unwrap();
        kb.record_connection(HOST_A, &login, None).unwrap();
        reports(&kb, HOST_A, &[("demo.both", 1), ("demo.never_there", 1), ("access.rdp[3389].port", 3389), ("access.ssh[22].port", 22), ("access.vnc[5901].port", 5901)]);
        kb.add_person_fact(HOST_A, &PersonFactInput { key: "access.vnc[5901].port".into(), value: Value::Int(5901), basis: "typed".into(), label: "alice.example".into() }).unwrap();
        clock.set(had);
        reports(&kb, HOST_B, &[("demo.both", 1), ("access.rdp[3389].port", 3389), ("access.ssh[22].port", 22), ("access.vnc[5901].port", 5901)]);
        clock.set(gone);
        reports(&kb, HOST_B, &[("demo.other", 1)]);
        kb.merge_host(HOST_A, HOST_B).unwrap();
        let case = format!("read {read}, had {had}, gone {gone}");
        for kb in [kb].into_iter().chain(std::iter::repeat_with(|| open(dir.path(), &clock)).take(1)) {
            let has = |key: &str| kb.facts(HOST_A).iter().any(|f| f.key == key);
            for key in on_both {
                assert_eq!((has(key), server(&kb, HOST_A).contains_key(key)), (there, there), "{key}: {case}");
            }
            assert!(has("demo.other") && has("demo.never_there"), "what was never collected there is not gone: {case}");
            assert!(has("access.ssh[22].port") && server(&kb, HOST_A).contains_key("access.ssh[22].port"), "a connection came in this way: {case}");
            let ways: Vec<String> = kb.access_entries(HOST_A, &[], false).into_iter().map(|e| e.protocol).collect();
            assert!(ways.contains(&"vnc".to_string()), "the person wrote it: {case}: {ways:?}");
        }
    }
}
