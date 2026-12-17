//! The fact store: supersession, gone facts, limits, persistence, the lock, placements of notes, secrets.

mod common;

use common::*;
use partnerit_kb::{
    parse, Confidence, Error, NoteInput, NoteKind, ParseResult, ParsedFact, Platform, Record, Target, Value, MAX_CURRENT_FACTS_PER_HOST, MAX_TEXT_BYTES,
    TRUNCATED_MARK,
};

fn lines(path: &std::path::Path) -> Vec<Record> {
    std::fs::read_to_string(path).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// A host's facts are always in its own directory, whatever systems it belongs to.
fn facts_path(dir: &std::path::Path, host: &str) -> std::path::PathBuf {
    dir.join("hosts").join(host).join("facts.jsonl")
}

#[test]
fn same_value_appends_nothing_and_a_new_value_supersedes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let out = fixture("linux-handwritten", "linux.identity");
    let first = kb.record_run(HOST_A, &run("linux.identity", &out), None).unwrap();
    assert!(first.complete && first.added >= 10 && first.superseded == 0);
    let before = lines(&facts_path(dir.path(), HOST_A)).len();
    clock.set("2026-12-09T10:00:00Z");
    let second = kb.record_run(HOST_A, &run("linux.identity", &out), None).unwrap();
    assert_eq!((second.added, second.superseded, second.gone), (0, 0, 0));
    assert_eq!(second.unchanged, first.added);
    let after = lines(&facts_path(dir.path(), HOST_A));
    assert_eq!(after.len(), before + 1, "only the run record was appended");
    assert!(matches!(after.last(), Some(Record::Run(r)) if r.collected_at.starts_with("2026-12-09")));

    let old = kb.facts(HOST_A).into_iter().find(|f| f.key == "os.release.version_id").unwrap();
    let changed = out.replace("VERSION_ID=\"12\"", "VERSION_ID=\"13\"");
    let third = kb.record_run(HOST_A, &run("linux.identity", &changed), None).unwrap();
    assert_eq!(third.superseded, 1);
    let new = kb.facts(HOST_A).into_iter().find(|f| f.key == "os.release.version_id").unwrap();
    assert_eq!(new.value, Value::text("13"));
    assert_eq!(new.supersedes.as_deref(), Some(old.id.as_str()));
    assert!(new.collected_at.starts_with("2026-12-09"));
    assert!(new.command.starts_with("echo '== os-release'"), "the fact carries the exact command");

    // Persisted: a fresh instance sees the same current state.
    let current = kb.facts(HOST_A);
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.facts(HOST_A), current);
    assert_eq!(kb.runs(HOST_A).len(), 1);
}

#[test]
fn a_key_a_complete_run_no_longer_reports_is_gone_and_an_incomplete_run_marks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let out = fixture("linux-handwritten", "linux.listening");
    kb.record_run(HOST_A, &run("linux.listening", &out), None).unwrap();
    assert!(kb.facts(HOST_A).iter().any(|f| f.key == "net.listen[tcp/80].addresses"));
    // Also a fact of another collector, which this collector must not touch.
    kb.record_run(HOST_A, &run("linux.accounts", &fixture("linux-handwritten", "linux.accounts")), None).unwrap();

    // Port 80 closed; the output is cut (no end mark): nothing may be marked gone.
    let without_80: String = out.lines().filter(|l| !l.contains(":0050 ")).map(|l| format!("{l}\n")).collect();
    let cut = without_80.replace("== end\n", "");
    let r = kb.record_run(HOST_A, &run("linux.listening", &cut), None).unwrap();
    assert!(!r.complete && r.gone == 0);
    assert!(kb.facts(HOST_A).iter().any(|f| f.key == "net.listen[tcp/80].addresses"));
    // A non-zero exit code: neither.
    let r = kb.record_run(HOST_A, &partnerit_kb::CollectorRun { collector: "linux.listening".into(), output: without_80.clone(), exit_code: Some(2) }, None).unwrap();
    assert!(!r.complete && r.gone == 0);

    // The complete run: gone.
    let r = kb.record_run(HOST_A, &run("linux.listening", &without_80), None).unwrap();
    assert!(r.complete);
    assert_eq!(r.gone, 2, "the addresses and the program of tcp/80");
    let keys: Vec<String> = kb.facts(HOST_A).into_iter().map(|f| f.key).collect();
    assert!(!keys.iter().any(|k| k.starts_with("net.listen[tcp/80]")));
    assert!(keys.iter().any(|k| k == "accounts.login_shell_count"), "other collectors' facts stay");
    let recs = lines(&facts_path(dir.path(), HOST_A));
    assert!(recs.iter().any(|r| matches!(r, Record::Gone(g) if g.key == "net.listen[tcp/80].addresses")));
    // Gone is persisted.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert!(!kb.facts(HOST_A).iter().any(|f| f.key.starts_with("net.listen[tcp/80]")));
    // It comes back as a new fact when the port opens again.
    let r = kb.record_run(HOST_A, &run("linux.listening", &out), None).unwrap();
    assert_eq!(r.added, 2);
}

fn result(facts: Vec<ParsedFact>) -> ParseResult {
    ParseResult { collector: "linux.identity".into(), facts, unparsed: vec![], complete: false, secrets: vec![] }
}

#[test]
fn limits() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let long = "x".repeat(MAX_TEXT_BYTES * 3);
    let list: Vec<String> = (0..200).map(|i| format!("item-{i}-{}", "y".repeat(400))).collect();
    let r = kb
        .record(
            HOST_A,
            &result(vec![
                ParsedFact { key: "test.long".into(), value: Value::Text(long), confidence: Confidence::Read },
                ParsedFact { key: "test.list".into(), value: Value::List(list), confidence: Confidence::Read },
                ParsedFact { key: format!("test.{}\u{7}", "k".repeat(400)), value: Value::Int(1), confidence: Confidence::Read },
            ]),
            Some(0),
            None,
        )
        .unwrap();
    assert_eq!(r.truncated_values, 2);
    let facts = kb.facts(HOST_A);
    let long = facts.iter().find(|f| f.key == "test.long").unwrap();
    match &long.value {
        Value::Text(s) => assert!(s.len() <= MAX_TEXT_BYTES && s.ends_with(TRUNCATED_MARK)),
        v => panic!("{v:?}"),
    }
    let list = facts.iter().find(|f| f.key == "test.list").unwrap();
    match &list.value {
        Value::List(l) => {
            assert_eq!(l.len(), partnerit_kb::MAX_LIST_ITEMS);
            assert!(l.iter().all(|i| i.len() <= partnerit_kb::MAX_LIST_ITEM_BYTES));
        }
        v => panic!("{v:?}"),
    }
    let k = facts.iter().find(|f| f.key.starts_with("test.kkk")).unwrap();
    assert!(k.key.len() <= partnerit_kb::MAX_KEY_BYTES && !k.key.contains('\u{7}'));

    // The number of current facts per host.
    let many: Vec<ParsedFact> = (0..MAX_CURRENT_FACTS_PER_HOST + 5).map(|i| ParsedFact { key: format!("bulk.k{i:05}"), value: Value::Int(i as i64), confidence: Confidence::Read }).collect();
    let r = kb.record(HOST_B, &result(many), Some(0), None).unwrap();
    assert_eq!(r.added, MAX_CURRENT_FACTS_PER_HOST);
    assert_eq!(r.dropped_over_limit, 5);
    assert_eq!(kb.facts(HOST_B).len(), MAX_CURRENT_FACTS_PER_HOST);
}

#[test]
fn a_second_process_is_refused_by_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // An operating-system file lock is per open file: a second open in this process stands for a second process.
    match partnerit_kb::Kb::open(dir.path()) {
        Err(Error::Locked { .. }) => {}
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a second instance opened the same root"),
    }
    drop(kb);
    partnerit_kb::Kb::open(dir.path()).unwrap();
}

#[test]
fn concurrent_writers_in_one_process() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let hosts = ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", "aaaaaaaa-0000-4000-8000-000000000003"];
    std::thread::scope(|s| {
        for (i, h) in hosts.iter().enumerate() {
            let kb = &kb;
            s.spawn(move || {
                for n in 0..20 {
                    let facts = vec![ParsedFact { key: "test.counter".into(), value: Value::Int(n), confidence: Confidence::Read }];
                    kb.record(h, &result(facts), Some(0), None).unwrap();
                    kb.add_note(&Target::host(h).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: format!("note {i}/{n}"), basis: "test".into(), author: "test:1".into(), refs: vec![] }).unwrap();
                }
            });
        }
    });
    let changes = kb.changes_since(0).unwrap();
    assert_eq!(changes.len(), 3 * 20 * 2);
    assert!(changes.windows(2).all(|w| w[1].seq == w[0].seq + 1), "sequence numbers without gaps");
    drop(kb);
    let kb = open(dir.path(), &clock);
    for h in hosts {
        assert_eq!(kb.facts(h)[0].value, Value::Int(19));
        assert_eq!(kb.notes(&Target::host(h).unwrap()).len(), 20);
    }
}

fn note_input(text: &str) -> NoteInput {
    NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "seen in the backup tool's schedule".into(), author: "user:7".into(), refs: vec![] }
}

fn note_texts(notes: &[partnerit_kb::Note]) -> Vec<String> {
    notes.iter().map(|n| n.text.clone()).collect()
}

#[test]
fn facts_stay_with_the_host_and_unplaced_notes_move_on_the_first_placement_only() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &note_input("Backups run at night.")).unwrap();
    let unplaced = dir.path().join("hosts").join(HOST_A).join("notes.jsonl");
    assert!(facts_path(dir.path(), HOST_A).exists() && unplaced.exists());
    let n = kb.facts(HOST_A).len();
    let host = Target::host(HOST_A).unwrap();
    assert_eq!(kb.notes_in(&host, None).len(), 1);

    // The first placement: the unplaced note moves into the system, recorded as host_placed from no system.
    assert!(kb.assign_host(HOST_A, SYSTEM).unwrap());
    assert!(!unplaced.exists());
    let placed = dir.path().join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("notes.jsonl");
    assert!(placed.exists());
    assert!(facts_path(dir.path(), HOST_A).exists(), "facts never move");
    assert!(!dir.path().join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("facts.jsonl").exists());
    assert_eq!(kb.facts(HOST_A).len(), n);
    assert!(kb.notes_in(&host, None).is_empty());
    let moved = kb.notes_in(&host, Some(SYSTEM));
    assert_eq!(note_texts(&moved), ["Backups run at night."]);
    assert_eq!(moved[0].system_id.as_deref(), Some(SYSTEM));
    let last = kb.changes_since(0).unwrap().pop().unwrap();
    let v = serde_json::to_value(&last).unwrap();
    assert_eq!(v["kind"], "host_placed");
    assert_eq!(v["system_id"], SYSTEM);
    assert_eq!(v["from_system_id"], partnerit_kb::UNASSIGNED_SYSTEM_ID);
    assert_eq!(v["document_id"], format!("host:{HOST_A}"));

    // A second placement has nothing to move: the notes do not move again.
    let seq = kb.last_change();
    assert!(!kb.assign_host(HOST_A, SYSTEM_2).unwrap());
    assert!(!kb.assign_host(HOST_A, SYSTEM).unwrap(), "already there");
    assert_eq!(kb.last_change(), seq, "nothing recorded");
    assert_eq!(note_texts(&kb.notes_in(&host, Some(SYSTEM))), ["Backups run at night."]);
    assert!(kb.notes_in(&host, Some(SYSTEM_2)).is_empty());
    // A note in each placement, each in its own file.
    kb.add_note(&host, Some(SYSTEM_2), &note_input("The mail queue is on /var.")).unwrap();
    assert!(dir.path().join("systems").join(SYSTEM_2).join("hosts").join(HOST_A).join("notes.jsonl").exists());

    // After a restart: the facts, and every note in its system.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.hosts(), vec![HOST_A.to_string()]);
    assert_eq!(kb.facts(HOST_A).len(), n);
    assert_eq!(note_texts(&kb.notes_in(&host, Some(SYSTEM))), ["Backups run at night."]);
    assert_eq!(kb.notes_in(&host, Some(SYSTEM_2))[0].system_id.as_deref(), Some(SYSTEM_2));
    assert_eq!(kb.notes(&host).len(), 2);
    assert_eq!(kb.host_notes(HOST_A, &[SYSTEM_2.to_string()]).len(), 1, "only the notes of the current systems");
    // A host without data has nothing to move.
    assert!(!kb.assign_host(HOST_B, SYSTEM).unwrap());
}

#[test]
fn an_interrupted_move_of_unplaced_notes_counts_each_note_once_and_is_finished_by_the_next_call() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &note_input("First.")).unwrap();
    clock.set("2026-12-08T10:01:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &note_input("Second.")).unwrap();
    drop(kb);
    // The move appended the notes to the placement and stopped before it removed the unplaced file.
    let unplaced = dir.path().join("hosts").join(HOST_A).join("notes.jsonl");
    let placed = dir.path().join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("notes.jsonl");
    std::fs::create_dir_all(placed.parent().unwrap()).unwrap();
    std::fs::copy(&unplaced, &placed).unwrap();

    let kb = open(dir.path(), &clock);
    let host = Target::host(HOST_A).unwrap();
    assert_eq!(kb.notes(&host).len(), 2, "each note once");
    assert!(kb.notes_in(&host, None).is_empty(), "the placed copy counts");
    assert!(!kb.assign_host(HOST_A, SYSTEM).unwrap(), "nothing left to move");
    assert!(!unplaced.exists(), "the leftover file is removed");
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(note_texts(&kb.notes_in(&host, Some(SYSTEM))), ["First.", "Second."]);
}

#[test]
fn a_secret_in_an_output_is_stored_as_a_marker_and_reported_by_rule() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let token = fake_token();
    let out = fixture("linux-handwritten", "linux.identity").replace("Standard PC (i440FX + PIIX, 1996)", &format!("Board {token}"));
    let parsed = parse("linux.identity", &out, Some(0));
    assert!(parsed.facts.iter().all(|f| !f.value.display().contains(&token)), "parse already redacts");
    let r = kb.record_run(HOST_A, &run("linux.identity", &out), None).unwrap();
    assert_eq!(r.secrets.len(), 1);
    assert_eq!(r.secrets[0].rule, "text.secret.github.token");
    assert_eq!(r.secrets[0].key.as_deref(), Some("hw.product"));
    let product = kb.facts(HOST_A).into_iter().find(|f| f.key == "hw.product").unwrap();
    // The rule keeps the token's public prefix and replaces the secret part.
    assert_eq!(product.value, Value::text("Board ghp_[REDACTED:github-token:1]"));

    // A parse result from elsewhere that still holds the secret is redacted on the way in.
    let raw = ParseResult {
        collector: "linux.identity".into(),
        facts: vec![ParsedFact { key: "hw.vendor".into(), value: Value::List(vec![format!("vendor {token}")]), confidence: Confidence::Read }],
        unparsed: vec![],
        complete: false,
        secrets: vec![],
    };
    let r = kb.record(HOST_A, &raw, Some(0), None).unwrap();
    assert_eq!(r.secrets.len(), 1);
    assert_eq!(r.secrets[0].key.as_deref(), Some("hw.vendor"));

    // Nothing unredacted on disk.
    for entry in walk(dir.path()) {
        let content = std::fs::read_to_string(&entry).unwrap_or_default();
        assert!(!content.contains(&token), "{} holds the secret", entry.display());
    }

    // A note with a secret is refused and nothing is stored.
    let before = kb.changes_since(0).unwrap().len();
    match kb.add_note(&Target::host(HOST_A).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: format!("the deploy token is {token}"), basis: "read in the wiki".into(), author: "user:7".into(), refs: vec![] }) {
        Err(Error::SecretInNote { rule }) => {
            assert_eq!(rule, "text.secret.github.token");
            assert!(!Error::SecretInNote { rule }.to_string().contains(&token));
        }
        other => panic!("{other:?}"),
    }
    assert!(kb.notes(&Target::host(HOST_A).unwrap()).is_empty());
    assert_eq!(kb.changes_since(0).unwrap().len(), before);
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn invalid_input_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    assert!(matches!(kb.record_run("not-a-uuid", &run("linux.identity", "x"), None), Err(Error::Invalid { .. })));
    assert!(matches!(kb.record_run(HOST_A, &run("no.such", "x"), None), Err(Error::UnknownCollector(_))));
    let note = |text: &str, basis: &str| NoteInput { kind: NoteKind::Conclusion, text: text.into(), basis: basis.into(), author: "user:1".into(), refs: vec![] };
    assert!(matches!(kb.add_note(&Target::Host(HOST_A.into()), None, &note("", "b")), Err(Error::Invalid { .. })));
    assert!(matches!(kb.add_note(&Target::Host(HOST_A.into()), None, &note("t", " ")), Err(Error::Invalid { .. })), "a conclusion says what it rests on");
    assert!(matches!(kb.add_note(&Target::Area("Bad Area".into()), None, &note("t", "b")), Err(Error::Invalid { .. })));
    kb.add_note(&Target::area("web").unwrap(), None, &note("All shops share the load balancer.", "the systems' documents")).unwrap();
    assert!(dir.path().join("areas/web/notes.jsonl").exists());
}

#[test]
fn a_long_note_with_many_references_is_kept_whole_up_to_the_size_of_a_queue_item() {
    use partnerit_kb::{json_bytes, NOTE_ITEM_BYTES};
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-17T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let host = Target::host(HOST_A).unwrap();
    // More than the old 4000 bytes and 20 references, and a basis as long.
    let long = NoteInput { kind: NoteKind::Conclusion, text: "word ".repeat(20_000), basis: "rests on ".repeat(5_000), author: "claude:conv-example".into(), refs: (0..45).map(|i| format!("service[unit-{i}]")).collect() };
    let stored = kb.add_note(&host, None, &long).unwrap();
    assert_eq!((stored.text.len(), stored.basis.len(), stored.refs.len()), (long.text.trim().len(), long.basis.trim().len(), 45));
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.notes(&host)[0].text, long.text.trim(), "also after a restart");

    // The ceiling counts the text as it is written in a JSON line: a line break takes two bytes there.
    let at_most = |k: usize| NoteInput { kind: NoteKind::Observation, text: format!("{}z", "a\n".repeat(k)), basis: "b".into(), author: "claude:conv-example".into(), refs: vec![] };
    let k = (NOTE_ITEM_BYTES - 6) / 3;
    assert!(json_bytes(&at_most(k).text) + 3 <= NOTE_ITEM_BYTES);
    kb.add_note(&host, None, &at_most(k)).unwrap();
    let Err(e) = kb.add_note(&host, None, &at_most(k + 1)) else { panic!("above the ceiling") };
    assert!(matches!(e, Error::TooBig { size, most, .. } if size > NOTE_ITEM_BYTES && most == NOTE_ITEM_BYTES), "{e}");
    let message = e.to_string();
    assert!(message.contains("200000") && message.contains("Nothing was stored") && message.contains("split"), "{message}");
    // The basis of a fact has the same ceiling.
    let fact = |basis: String| partnerit_kb::AgentFactInput { subject: partnerit_kb::Subject::Service, name: Some("nginx".into()), key: None, value: "running".into(), basis, protocol: "ssh".into(), session: None, author: "claude:conv-example".into() };
    kb.add_agent_fact(HOST_A, None, &fact("x".repeat(100_000))).unwrap();
    assert!(matches!(kb.add_agent_fact(HOST_A, None, &fact("x".repeat(NOTE_ITEM_BYTES))), Err(Error::TooBig { .. })));
}
