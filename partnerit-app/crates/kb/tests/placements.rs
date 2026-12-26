//! A host in several systems (epic job-1tm): facts belong to the host and show in every system's document; a note of a
//! placement shows only in its own system; notes of a system the host left stay and show again when it returns; the
//! migration of the first layout (one directory per host, under its one system) without loss. All values are fake.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use partnerit_kb::{Catalog, Error, HostInfo, Kb, NoteInput, NoteKind, Platform, Scope, SystemInfo, Target, NOTES_MARKER};

const MAIL_NOTE: &str = "Postfix relays only for the office network.";
const SHOP_NOTE: &str = "nginx terminates TLS for the shop.";
const FREE_NOTE: &str = "The machine sits in rack 4.";

/// Host A in the shop and in the mail system; host B only in the shop.
fn two_systems(a_systems: &[&str]) -> Catalog {
    Catalog {
        systems: vec![
            SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: None, areas: vec![] },
            SystemInfo { id: SYSTEM_2.into(), name: "Example mail".into(), role: None, areas: vec![] },
        ],
        hosts: vec![
            HostInfo { id: HOST_A.into(), name: Some("web-example-1".into()), systems: a_systems.iter().map(|s| s.to_string()).collect(), ..Default::default() },
            HostInfo { id: HOST_B.into(), name: Some("db-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() },
        ],
    }
}

fn note(text: &str) -> NoteInput {
    NoteInput { kind: NoteKind::Conclusion, text: text.into(), basis: "read in the configuration".into(), author: "claude:conv-example".into(), refs: vec![] }
}

fn notes_part(doc: &str) -> &str {
    doc.split_once(NOTES_MARKER).unwrap().1
}

/// Host A with facts, a note in each of its two systems and an unplaced note written before it had a system.
fn host_in_two_systems(dir: &Path, clock: &TestClock) -> Kb {
    let kb = open(dir, clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    record_dir(&kb, HOST_B, "linux-rocky", Platform::Linux, "2026-12-07T10:00:00Z");
    clock.set("2026-12-08T11:00:00Z");
    let a = Target::host(HOST_A).unwrap();
    kb.add_note(&a, Some(SYSTEM), &note(SHOP_NOTE)).unwrap();
    clock.set("2026-12-08T11:01:00Z");
    kb.add_note(&a, Some(SYSTEM_2), &note(MAIL_NOTE)).unwrap();
    clock.set("2026-12-08T11:02:00Z");
    kb.add_note(&a, None, &note(FREE_NOTE)).unwrap();
    kb
}

#[test]
fn a_host_in_two_systems_is_in_both_documents_and_each_shows_only_its_own_notes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = host_in_two_systems(dir.path(), &clock);
    let cat = two_systems(&[SYSTEM, SYSTEM_2]);

    let shop = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    let mail = kb.render(&Target::system(SYSTEM_2).unwrap(), &cat).unwrap();
    // The facts of the host are in both systems' documents.
    for doc in [&shop, &mail] {
        assert!(doc.contains("| web-example-1 | `11111111` |"), "{doc}");
        assert!(doc.contains("| nginx | 1.22.1-9+deb12u1 |"), "the host's facts: {doc}");
    }
    assert!(shop.contains("with 2 host(s)") && mail.contains("with 1 host(s)"));
    // Each system's notes part holds the host's notes in that system only.
    assert!(notes_part(&shop).contains(SHOP_NOTE) && !notes_part(&shop).contains(MAIL_NOTE));
    assert!(notes_part(&mail).contains(MAIL_NOTE) && !notes_part(&mail).contains(SHOP_NOTE));
    assert!(!shop.contains(FREE_NOTE) && !mail.contains(FREE_NOTE), "an unplaced note belongs to no system");

    // The same for the digests.
    let shop_digest = kb.system_digest(&Target::system(SYSTEM).unwrap(), &cat, 8000).unwrap();
    let mail_digest = kb.system_digest(&Target::system(SYSTEM_2).unwrap(), &cat, 8000).unwrap();
    assert!(shop_digest.contains(SHOP_NOTE) && !shop_digest.contains(MAIL_NOTE), "{shop_digest}");
    assert!(mail_digest.contains(MAIL_NOTE) && !mail_digest.contains(SHOP_NOTE), "{mail_digest}");
    assert!(shop_digest.contains("web-example-1") && mail_digest.contains("web-example-1"));

    // The host's document: its facts, its notes grouped by each current system, then the unplaced ones.
    let host = kb.render(&Target::host(HOST_A).unwrap(), &cat).unwrap();
    assert!(host.contains("- **Kind:** host `11111111-1111-4111-8111-111111111111` of the systems Example shop, Example mail"), "{host}");
    let notes = notes_part(&host);
    let (shop_at, mail_at, free_at) = (notes.find("### In the system Example shop").unwrap(), notes.find("### In the system Example mail").unwrap(), notes.find("### Without a system").unwrap());
    assert!(shop_at < notes.find(SHOP_NOTE).unwrap() && notes.find(SHOP_NOTE).unwrap() < mail_at);
    assert!(mail_at < notes.find(MAIL_NOTE).unwrap() && notes.find(MAIL_NOTE).unwrap() < free_at && free_at < notes.find(FREE_NOTE).unwrap());
    let host_digest = kb.system_digest(&Target::host(HOST_A).unwrap(), &cat, 8000).unwrap();
    assert!(host_digest.starts_with("Host \"web-example-1\" of the systems \"Example shop\", \"Example mail\"."), "{host_digest}");
    assert!(host_digest.contains("Notes: 3."));

    // Search: a fact hit carries both systems; a note its own; a system's scope has no note of another system.
    let (hits, _) = kb.search("nginx", &Scope::All, &cat, 50);
    let fact = hits.iter().find(|h| h.key.as_deref() == Some("pkg.version[nginx]")).unwrap();
    assert_eq!(fact.systems.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [SYSTEM, SYSTEM_2]);
    let (hits, _) = kb.search("postfix", &Scope::All, &cat, 50);
    assert_eq!(hits[0].systems.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Example mail"]);
    let (hits, total) = kb.search("postfix", &Scope::System(SYSTEM.into()), &cat, 50);
    assert_eq!(total, 0, "{hits:?}");
    let (hits, _) = kb.search("nginx terminates", &Scope::System(SYSTEM_2.into()), &cat, 100);
    assert!(!hits.iter().any(|h| h.kind == partnerit_kb::HitKind::Note), "the shop's note is not in the mail system's scope: {hits:?}");
    let (hits, _) = kb.search("nginx terminates", &Scope::System(SYSTEM.into()), &cat, 100);
    assert!(hits.iter().any(|h| h.kind == partnerit_kb::HitKind::Note), "but in the shop's");
    let (hits, _) = kb.search("nginx 1.22.1", &Scope::System(SYSTEM_2.into()), &cat, 50);
    assert!(hits.iter().any(|h| h.key.as_deref() == Some("pkg.version[nginx]")), "the host's facts are in both systems' scope");
    let (_, total) = kb.search("rack", &Scope::Host(HOST_A.into()), &cat, 50);
    assert_eq!(total, 1, "a host's scope has its unplaced notes");
}

#[test]
fn notes_of_a_system_the_host_left_are_kept_unshown_and_show_again_when_it_returns() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = host_in_two_systems(dir.path(), &clock);
    let a = Target::host(HOST_A).unwrap();
    let mail = Target::system(SYSTEM_2).unwrap();
    let placement_file = dir.path().join("systems").join(SYSTEM_2).join("hosts").join(HOST_A).join("notes.jsonl");
    let bytes = std::fs::read(&placement_file).unwrap();

    // The host left the mail system (the registry no longer places it there).
    let left = two_systems(&[SYSTEM]);
    for doc in [kb.render(&a, &left).unwrap(), kb.render(&mail, &left).unwrap(), kb.system_digest(&a, &left, 8000).unwrap(), kb.system_digest(&mail, &left, 8000).unwrap()] {
        assert!(!doc.contains(MAIL_NOTE), "{doc}");
    }
    assert!(!kb.render(&mail, &left).unwrap().contains("web-example-1"), "nor the host's facts");
    assert_eq!(kb.search("postfix", &Scope::All, &left, 50).1, 0);
    assert_eq!(kb.search("postfix", &Scope::Host(HOST_A.into()), &left, 50).1, 0);
    assert_eq!(kb.host_notes(HOST_A, &[SYSTEM.to_string()]).len(), 2, "its notes in the shop and the unplaced one");
    // Never moved or deleted: the file is as it was, and the note is still stored with its system.
    assert_eq!(std::fs::read(&placement_file).unwrap(), bytes);
    assert_eq!(kb.notes_in(&a, Some(SYSTEM_2)).len(), 1);
    assert_eq!(kb.notes(&a).len(), 3);
    // Also after a restart.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert!(!kb.render(&a, &left).unwrap().contains(MAIL_NOTE));

    // It came back: the note shows again, in the host's and the system's documents.
    let back = two_systems(&[SYSTEM, SYSTEM_2]);
    assert!(notes_part(&kb.render(&a, &back).unwrap()).contains(MAIL_NOTE));
    assert!(notes_part(&kb.render(&mail, &back).unwrap()).contains(MAIL_NOTE));
    assert!(kb.system_digest(&mail, &back, 8000).unwrap().contains(MAIL_NOTE));
    assert_eq!(kb.search("postfix", &Scope::System(SYSTEM_2.into()), &back, 50).1, 1);
}

#[test]
fn a_host_in_one_system_reads_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &note(SHOP_NOTE)).unwrap();
    let doc = kb.render(&Target::host(HOST_A).unwrap(), &catalog()).unwrap();
    assert!(doc.contains("- **Kind:** host `11111111-1111-4111-8111-111111111111` of the system Example shop"));
    assert!(!doc.contains("### In the system"), "one group needs no heading: {doc}");
    // Invalid places of a note.
    assert!(matches!(kb.add_note(&Target::system(SYSTEM).unwrap(), Some(SYSTEM_2), &note("x")), Err(Error::Invalid { .. })));
    assert!(matches!(kb.add_note(&Target::area("web").unwrap(), Some(SYSTEM), &note("x")), Err(Error::Invalid { .. })));
    assert!(matches!(kb.add_note(&Target::host(HOST_A).unwrap(), Some("../x"), &note("x")), Err(Error::Invalid { .. })));
}

// ---- the migration of the first layout

/// Every file under `dir`, relative, with its bytes (the lock file aside).
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.file_name().unwrap() != "kb.lock" {
                out.push((p.strip_prefix(root).unwrap().to_path_buf(), std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    std::fs::copy(from, to).unwrap();
}

/// A data root in the first layout, as the previous build left it: host A in the shop (its directory under the
/// system: facts, notes, document), host B in the mail system, host C (HOST_C) in no system (its directory in
/// `hosts/`), the shop's own notes, the change list. The files are written by this build in a scratch root and moved
/// to where the first layout kept them, so their lines are real.
fn old_layout(root: &Path) {
    let scratch = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    {
        let kb = open(scratch.path(), &clock);
        record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
        record_dir(&kb, HOST_B, "linux-rocky", Platform::Linux, "2026-12-07T10:00:00Z");
        record_dir(&kb, HOST_C, "freebsd", Platform::Freebsd, "2026-12-06T10:00:00Z");
        kb.add_note(&Target::host(HOST_A).unwrap(), None, &note(SHOP_NOTE)).unwrap();
        clock.set("2026-12-08T11:00:00Z");
        kb.add_note(&Target::host(HOST_B).unwrap(), None, &note(MAIL_NOTE)).unwrap();
        kb.add_note(&Target::host(HOST_C).unwrap(), None, &note(FREE_NOTE)).unwrap();
        kb.add_note(&Target::system(SYSTEM).unwrap(), None, &note("Both shops share one load balancer.")).unwrap();
        kb.write_document(&Target::host(HOST_A).unwrap(), &Catalog::default()).unwrap();
        kb.write_document(&Target::system(SYSTEM).unwrap(), &Catalog::default()).unwrap();
    }
    let s = scratch.path();
    for (host, system) in [(HOST_A, SYSTEM), (HOST_B, SYSTEM_2)] {
        let old = root.join("systems").join(system).join("hosts").join(host);
        for name in ["facts.jsonl", "notes.jsonl", "ARCHITECTURE.md"] {
            let from = s.join("hosts").join(host).join(name);
            if from.exists() {
                copy(&from, &old.join(name));
            }
        }
    }
    for name in ["facts.jsonl", "notes.jsonl"] {
        copy(&s.join("hosts").join(HOST_C).join(name), &root.join("hosts").join(HOST_C).join(name));
    }
    for name in ["notes.jsonl", "ARCHITECTURE.md"] {
        copy(&s.join("systems").join(SYSTEM).join(name), &root.join("systems").join(SYSTEM).join(name));
    }
    copy(&s.join("changes.jsonl"), &root.join("changes.jsonl"));
}

const HOST_C: &str = "55555555-5555-4555-8555-555555555555";

/// What the knowledge base holds for the three hosts, comparable before and after.
fn snapshot(kb: &Kb) -> String {
    let mut out = String::new();
    for h in [HOST_A, HOST_B, HOST_C] {
        let t = Target::host(h).unwrap();
        out.push_str(&format!("{h}\n{:?}\n{:?}\n", kb.facts(h), kb.runs(h)));
        for n in kb.notes(&t) {
            out.push_str(&format!("{} {:?} {}\n", n.id, n.system_id, n.text));
        }
    }
    for n in kb.notes(&Target::system(SYSTEM).unwrap()) {
        out.push_str(&format!("{} {:?} {}\n", n.id, n.system_id, n.text));
    }
    out.push_str(&format!("changes {}\n", kb.last_change()));
    out
}

#[test]
fn the_first_layout_is_migrated_without_loss() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    old_layout(root);
    let before = files(root);
    let old_facts = |h: &str, s: &str| root.join("systems").join(s).join("hosts").join(h).join("facts.jsonl");
    let bytes_of = |p: PathBuf| before.iter().find(|(f, _)| root.join(f) == p).unwrap().1.clone();
    let (facts_a, facts_b, doc_a) = (bytes_of(old_facts(HOST_A, SYSTEM)), bytes_of(old_facts(HOST_B, SYSTEM_2)), bytes_of(root.join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("ARCHITECTURE.md")));

    let clock = TestClock::at("2026-12-09T10:00:00Z");
    let kb = open(root, &clock);
    // The facts and the documents moved to the host, byte for byte; the notes stayed where they were.
    assert_eq!(std::fs::read(root.join("hosts").join(HOST_A).join("facts.jsonl")).unwrap(), facts_a);
    assert_eq!(std::fs::read(root.join("hosts").join(HOST_B).join("facts.jsonl")).unwrap(), facts_b);
    assert_eq!(std::fs::read(root.join("hosts").join(HOST_A).join("ARCHITECTURE.md")).unwrap(), doc_a);
    assert!(!old_facts(HOST_A, SYSTEM).exists() && !old_facts(HOST_B, SYSTEM_2).exists());
    assert!(!root.join("systems").join(SYSTEM).join("hosts").join(HOST_A).join("ARCHITECTURE.md").exists());
    // Nothing else changed: every other file is as it was, and only the marker was added.
    let after = files(root);
    let moved = |p: &PathBuf| p.to_string_lossy().contains("facts.jsonl") || p.ends_with(format!("{HOST_A}/ARCHITECTURE.md"));
    let unchanged: Vec<_> = before.iter().filter(|(p, _)| !moved(p)).collect();
    for (p, b) in &unchanged {
        assert_eq!(&after.iter().find(|(q, _)| q == p).unwrap_or_else(|| panic!("{} is gone", p.display())).1, b, "{} changed", p.display());
    }
    assert_eq!(std::fs::read_to_string(root.join("layout.json")).unwrap(), "{\"version\":2}");
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(kb.last_change(), kb.changes_since(0).unwrap().len() as u64, "no change recorded by the migration");

    // What it holds: the facts of every host, the notes of each placement in their system, the unplaced notes of the
    // host without a system, the system's notes.
    let cat = Catalog {
        systems: vec![SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: None, areas: vec![] }, SystemInfo { id: SYSTEM_2.into(), name: "Example mail".into(), role: None, areas: vec![] }],
        hosts: vec![
            HostInfo { id: HOST_A.into(), name: Some("web-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() },
            HostInfo { id: HOST_B.into(), name: Some("db-example-1".into()), systems: vec![SYSTEM_2.into()], ..Default::default() },
            HostInfo { id: HOST_C.into(), name: Some("bsd-example-1".into()), systems: vec![], ..Default::default() },
        ],
    };
    assert!(!kb.facts(HOST_A).is_empty() && !kb.facts(HOST_B).is_empty() && !kb.facts(HOST_C).is_empty());
    assert_eq!(kb.notes_in(&Target::host(HOST_A).unwrap(), Some(SYSTEM))[0].text, SHOP_NOTE);
    assert_eq!(kb.notes_in(&Target::host(HOST_B).unwrap(), Some(SYSTEM_2))[0].text, MAIL_NOTE);
    assert_eq!(kb.notes_in(&Target::host(HOST_C).unwrap(), None)[0].text, FREE_NOTE);
    let shop = kb.render(&Target::system(SYSTEM).unwrap(), &cat).unwrap();
    assert!(shop.contains(SHOP_NOTE) && shop.contains("Both shops share one load balancer.") && shop.contains("| nginx | 1.22.1-9+deb12u1 |"), "{shop}");
    assert!(kb.render(&Target::host(HOST_C).unwrap(), &cat).unwrap().contains(FREE_NOTE));
    let migrated = snapshot(&kb);

    // A second open finds the marker and changes nothing.
    drop(kb);
    let files_once = files(root);
    let kb = open(root, &clock);
    assert_eq!(files(root), files_once);
    assert_eq!(snapshot(&kb), migrated);
}

#[test]
fn a_migration_interrupted_before_the_marker_is_finished_by_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    old_layout(root);
    // The new place of host B is blocked (a file where its directory goes), so the migration stops after host A
    // (hosts are taken in the order of their system and host identifiers).
    let blocker = root.join("hosts").join(HOST_B);
    std::fs::write(&blocker, b"in the way").unwrap();
    let clock = TestClock::at("2026-12-09T10:00:00Z");
    assert!(matches!(Kb::open_with_clock(root, std::sync::Arc::new(|| time::OffsetDateTime::UNIX_EPOCH)), Err(Error::Io { .. })));
    assert!(root.join("hosts").join(HOST_A).join("facts.jsonl").exists(), "host A was moved");
    assert!(root.join("systems").join(SYSTEM_2).join("hosts").join(HOST_B).join("facts.jsonl").exists(), "host B was not");
    assert!(!root.join("layout.json").exists(), "the marker is written last");

    // The next open (the obstacle gone) finishes the rest.
    std::fs::remove_file(&blocker).unwrap();
    let kb = open(root, &clock);
    assert!(root.join("layout.json").exists());
    assert!(root.join("hosts").join(HOST_B).join("facts.jsonl").exists());
    assert!(!root.join("systems").join(SYSTEM_2).join("hosts").join(HOST_B).join("facts.jsonl").exists());
    assert!(!kb.facts(HOST_A).is_empty() && !kb.facts(HOST_B).is_empty());
    assert_eq!(kb.notes_in(&Target::host(HOST_B).unwrap(), Some(SYSTEM_2))[0].text, MAIL_NOTE);

    // The same result as a migration that was never interrupted.
    let other = tempfile::tempdir().unwrap();
    old_layout(other.path());
    let fresh = open(other.path(), &clock);
    assert_eq!(snapshot(&kb).lines().filter(|l| !l.contains("collected_at")).count(), snapshot(&fresh).lines().filter(|l| !l.contains("collected_at")).count());
    assert_eq!(kb.facts(HOST_B).len(), fresh.facts(HOST_B).len());
}

#[test]
fn facts_at_both_places_refuse_the_open_and_nothing_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    old_layout(root);
    copy(&root.join("hosts").join(HOST_C).join("facts.jsonl"), &root.join("hosts").join(HOST_A).join("facts.jsonl"));
    let before = files(root);
    let clock = TestClock::at("2026-12-09T10:00:00Z");
    let c = clock.0.clone();
    match Kb::open_with_clock(root, std::sync::Arc::new(move || *c.lock().unwrap())) {
        Err(e @ Error::LayoutConflict { .. }) => {
            let shown = e.to_string().replace('\\', "/"); // the separators of Windows
            assert!(shown.contains(&format!("systems/{SYSTEM}/hosts/{HOST_A}/facts.jsonl")) && shown.contains(&format!("hosts/{HOST_A}/facts.jsonl")), "{shown}");
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("opened"),
    }
    assert_eq!(files(root), before, "nothing was renamed");
}

#[test]
fn a_newer_layout_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("layout.json"), "{\"version\":3}").unwrap();
    let r = Kb::open_with_clock(dir.path(), std::sync::Arc::new(|| time::OffsetDateTime::UNIX_EPOCH));
    assert!(matches!(r, Err(Error::NewerLayout { found: 3, supported: 2, .. })));
    // An empty root gets the marker at its first open.
    let fresh = tempfile::tempdir().unwrap();
    drop(open(fresh.path(), &TestClock::at("2026-12-09T10:00:00Z")));
    assert_eq!(std::fs::read_to_string(fresh.path().join("layout.json")).unwrap(), "{\"version\":2}");
}
