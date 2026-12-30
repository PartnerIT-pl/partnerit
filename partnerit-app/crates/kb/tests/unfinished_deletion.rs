//! A deletion of a system or a host that stops at any step is finished by the next open, and what it deletes is not given to
//! the synchronisation meanwhile (job-fssk). A step is stopped by an obstacle in its way. All values are fake.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use partnerit_kb::{AgentFactInput, Catalog, Kb, NoteInput, NoteKind, Platform, Subject, Target};

#[derive(Clone, Copy, Debug, PartialEq)]
enum What {
    System,
    Host,
}

const BOTH: [What; 2] = [What::System, What::Host];
/// In every text of what is deleted.
const DELETED: &str = "Of the deleted one";
const STAYS: &str = "Of the other one";

fn note(kb: &Kb, target: &Target, system: Option<&str>, text: &str) {
    kb.add_note(target, system, &NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "looked".into(), author: "claude:conv-example".into(), refs: vec![] }).unwrap();
}

fn fact(kb: &Kb, host: &str, system: Option<&str>, value: &str) {
    let input = AgentFactInput { subject: Subject::Role, name: None, key: None, value: value.into(), basis: "looked".into(), protocol: "ssh".into(), session: None, author: "claude:conv-example".into() };
    kb.add_agent_fact(host, system, &input).unwrap();
}

/// The system [`SYSTEM`] and the host [`HOST_A`], of which one is deleted, and the others, which stay.
fn prepared(dir: &Path, clock: &TestClock, what: What) -> Kb {
    let kb = open(dir, clock);
    let of = |deleted: bool| if deleted { DELETED } else { STAYS };
    for host in [HOST_A, HOST_B] {
        record_dir(&kb, host, "linux-handwritten", Platform::Linux, "2026-12-30T09:00:00Z");
        for system in [None, Some(SYSTEM), Some(SYSTEM_2)] {
            let text = of(if what == What::Host { host == HOST_A } else { system == Some(SYSTEM) });
            note(&kb, &Target::host(host).unwrap(), system, text);
            fact(&kb, host, system, text);
        }
    }
    note(&kb, &Target::system(SYSTEM).unwrap(), None, of(what == What::System));
    note(&kb, &Target::system(SYSTEM_2).unwrap(), None, STAYS);
    kb.write_document(&Target::system(SYSTEM).unwrap(), &Catalog::default()).unwrap();
    kb
}

fn delete(kb: &Kb, what: What) -> Result<(), partnerit_kb::Error> {
    match what {
        What::System => kb.delete_system(SYSTEM).map(drop),
        What::Host => kb.delete_host(HOST_A).map(drop),
    }
}

/// Every file under `dir` with its content.
fn files(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()) {
            if e.is_dir() {
                dirs.push(e);
            } else {
                out.push((e.strip_prefix(dir).unwrap().to_path_buf(), std::fs::read_to_string(&e).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// What the synchronisation reads.
fn uploaded(kb: &Kb) -> String {
    let changes = kb.changes_since(0).unwrap();
    assert!(changes.iter().enumerate().all(|(i, c)| c.seq == i as u64 + 1), "no gaps");
    serde_json::to_string(&changes).unwrap()
}

/// The files after a deletion that nothing stopped.
fn undisturbed(clock: &TestClock, what: What) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let kb = prepared(dir.path(), clock, what);
    delete(&kb, what).unwrap();
    let left = files(dir.path());
    assert!(left.iter().all(|(_, t)| !t.contains(DELETED)));
    left.len()
}

fn assert_finished(dir: &Path, clock: &TestClock, what: What, last: u64, case: &str) {
    for _ in 0..2 {
        let kb = open(dir, clock);
        assert_eq!(kb.last_change(), last, "{case}: no change is made up");
        assert!(!uploaded(&kb).contains(DELETED), "{case}");
        let left = files(dir);
        assert!(left.iter().all(|(_, t)| !t.contains(DELETED)), "{case}: {:?}", left.iter().filter(|(_, t)| t.contains(DELETED)).map(|(p, _)| p).collect::<Vec<_>>());
        assert_eq!(left.len(), undisturbed(clock, what), "{case}: {:?}", left.iter().map(|(p, _)| p).collect::<Vec<_>>());
        // The other host and the other system have everything: a note and a fact in each of their places.
        let held = kb.host_holdings(HOST_B);
        assert!(!kb.facts(HOST_B).is_empty(), "{case}");
        assert_eq!((held.notes, kb.notes(&Target::system(SYSTEM_2).unwrap()).len()), (if what == What::System { 2 } else { 3 }, 1), "{case}");
        assert_eq!(kb.host_holdings(HOST_A).notes, if what == What::System { 2 } else { 0 }, "{case}");
        assert_eq!(kb.facts(HOST_A).is_empty(), what == What::Host, "{case}");
    }
}

#[test]
fn a_deletion_that_cannot_be_noted_changes_nothing() {
    for what in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = prepared(dir.path(), &clock, what);
        let before = files(dir.path());
        std::fs::create_dir(dir.path().join("deletions.json.tmp")).unwrap();
        assert!(delete(&kb, what).is_err(), "{what:?}");
        assert_eq!(files(dir.path()), before, "{what:?}");
        drop(kb);
        std::fs::remove_dir(dir.path().join("deletions.json.tmp")).unwrap();
        // Nothing is deleted by the next open that was not begun.
        assert!(uploaded(&open(dir.path(), &clock)).contains(DELETED));
        assert_eq!(files(dir.path()), before, "{what:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_deletion_that_stopped_among_the_files_is_finished_by_the_next_open() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    for what in BOTH {
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let dir = tempfile::tempdir().unwrap();
        // The first directory that is removed, one in the middle, and one that comes after others.
        let hosts = |s: &str| dir.path().join("systems").join(s).join("hosts");
        let kb = prepared(dir.path(), &clock, what);
        let last = kb.last_change();
        let blocked = match what {
            What::System => hosts(SYSTEM).join(HOST_B),
            What::Host => hosts(SYSTEM).join(HOST_A),
        };
        mode(&blocked, 0o500);
        if std::fs::write(blocked.join("probe"), "").is_ok() {
            return; // Run as root: no directory refuses.
        }
        let error = delete(&kb, what).unwrap_err();
        assert!(matches!(error, partnerit_kb::Error::Io { .. }), "{error}");
        assert!(blocked.exists() && !uploaded(&kb).contains(DELETED), "{what:?}: nothing of it is sent meanwhile");
        drop(kb);
        // Still in the way: the knowledge base opens, without what is being deleted.
        let kb = open(dir.path(), &clock);
        assert!(!uploaded(&kb).contains(DELETED) && kb.last_change() == last, "{what:?}");
        assert_eq!(kb.search(DELETED, &partnerit_kb::Scope::All, &catalog(), 10).0.iter().filter(|h| h.excerpt.contains(DELETED)).count(), 0);
        drop(kb);
        mode(&blocked, 0o700);
        assert_finished(dir.path(), &clock, what, last, &format!("{what:?}"));
    }
}

#[test]
fn a_deletion_that_stopped_before_the_change_list_is_finished_by_the_next_open() {
    for what in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = prepared(dir.path(), &clock, what);
        let last = kb.last_change();
        let obstacle = dir.path().join("changes.jsonl.tmp");
        std::fs::create_dir(&obstacle).unwrap();
        assert!(delete(&kb, what).is_err());
        let own = match what {
            What::System => dir.path().join("systems").join(SYSTEM),
            What::Host => dir.path().join("hosts").join(HOST_A),
        };
        assert!(!own.exists(), "the files go first");
        assert!(std::fs::read_to_string(dir.path().join("changes.jsonl")).unwrap().contains(DELETED));
        assert!(!uploaded(&kb).contains(DELETED), "{what:?}");
        drop(kb);
        std::fs::remove_dir(&obstacle).unwrap();
        assert_finished(dir.path(), &clock, what, last, &format!("{what:?}"));
    }
}

#[test]
fn a_deletion_that_was_done_or_only_noted_when_it_stopped_is_finished_by_the_next_open() {
    for what in BOTH {
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        // The note of a real deletion, taken from one that was stopped.
        let marker = {
            let dir = tempfile::tempdir().unwrap();
            let kb = prepared(dir.path(), &clock, what);
            std::fs::create_dir(dir.path().join("changes.jsonl.tmp")).unwrap();
            delete(&kb, what).unwrap_err();
            std::fs::read(dir.path().join("deletions.json")).unwrap()
        };
        for done in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let kb = prepared(dir.path(), &clock, what);
            let last = kb.last_change();
            if done {
                delete(&kb, what).unwrap();
            }
            drop(kb);
            std::fs::write(dir.path().join("deletions.json"), &marker).unwrap();
            assert_finished(dir.path(), &clock, what, last, &format!("{what:?}, done: {done}"));
        }
    }
}

#[test]
fn a_later_deletion_finishes_the_earlier_one() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = prepared(dir.path(), &clock, What::System);
    let obstacle = dir.path().join("changes.jsonl.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    assert!(kb.delete_system(SYSTEM).is_err());
    std::fs::remove_dir(&obstacle).unwrap();
    kb.delete_host(HOST_A).unwrap();
    assert!(!dir.path().join("deletions.json").exists());
    assert!(!std::fs::read_to_string(dir.path().join("changes.jsonl")).unwrap().contains(DELETED));
}

#[test]
fn a_knowledge_base_that_stays_open_finishes_it_once_nothing_is_in_the_way() {
    for what in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let clock = TestClock::at("2026-12-30T10:00:00Z");
        let kb = prepared(dir.path(), &clock, what);
        let obstacle = dir.path().join("changes.jsonl.tmp");
        std::fs::create_dir(&obstacle).unwrap();
        assert!(delete(&kb, what).is_err());
        std::fs::remove_dir(&obstacle).unwrap();
        kb.last_change();
        assert!(files(dir.path()).iter().all(|(p, t)| !t.contains(DELETED) && !p.ends_with("deletions.json")), "{what:?}");
    }
}

#[test]
fn a_name_that_is_no_identifier_removes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    drop(prepared(dir.path(), &clock, What::Host));
    std::fs::write(dir.path().join("deletions.json"), r#"{"systems":[".."],"hosts":[]}"#).unwrap();
    let before = files(dir.path());
    assert!(matches!(Kb::open(dir.path()), Err(partnerit_kb::Error::Corrupt { .. })));
    assert_eq!(files(dir.path()), before);
}
