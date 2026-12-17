//! Search ranking and bounds, the digest, and the three tool functions.

mod common;

use common::*;
use partnerit_kb::{
    kb_note, kb_search, kb_system, Catalog, HitKind, KbNoteArgs, KbSearchArgs, KbSystemArgs, NoteInput, NoteKind, Platform, Scope, Target, MAX_SEARCH_LIMIT,
};

fn setup(dir: &std::path::Path) -> (partnerit_kb::Kb, TestClock) {
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir, &clock);
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    record_dir(&kb, HOST_B, "linux-rocky", Platform::Linux, "2026-12-07T10:00:00Z");
    clock.set("2026-12-08T12:00:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &NoteInput { kind: NoteKind::Conclusion, text: "nginx terminates TLS for the shop.".into(), basis: "listening on 443, the only web server package".into(), author: "user:7".into(), refs: vec![] }).unwrap();
    (kb, clock)
}

#[test]
fn ranking_exact_then_all_words_then_newer_first() {
    let dir = tempfile::tempdir().unwrap();
    let (kb, _) = setup(dir.path());
    let cat = catalog();
    let (hits, total) = kb.search("nginx", &Scope::All, &cat, 50);
    assert!(total >= 6, "{total}");
    // Exact value matches first (the listening program lists are exactly "nginx").
    assert_eq!(hits[0].rank, 0);
    assert_eq!(hits[0].excerpt, "nginx");
    let ranks: Vec<u8> = hits.iter().map(|h| h.rank).collect();
    assert!(ranks.windows(2).all(|w| w[0] <= w[1]), "ordered by rank: {ranks:?}");
    assert!(hits.iter().any(|h| h.kind == HitKind::Note && h.source == "conclusion by user:7"));
    assert!(hits.iter().any(|h| h.key.as_deref() == Some("pkg.version[nginx]") && h.excerpt == "1.22.1-9+deb12u1" && h.source == "linux.packages"));
    let h = &hits[0];
    assert_eq!(h.systems, [partnerit_kb::SystemRef { id: SYSTEM.into(), name: "Example shop".into() }]);
    assert_eq!(h.host_name.as_deref(), Some("web-example-1"));
    assert_eq!(h.date, "2026-12-08");

    // Every word, across key, value and names.
    let (hits, _) = kb.search("db-example-1 openssl", &Scope::All, &cat, 10);
    assert_eq!(hits[0].rank, 1);
    assert_eq!(hits[0].key.as_deref(), Some("pkg.version[openssl]"));
    assert_eq!(hits[0].host_id.as_deref(), Some(HOST_B));

    // Newer first within a rank: the same key on both hosts, read on different days.
    let (hits, _) = kb.search("os.kernel.name", &Scope::All, &cat, 10);
    let dates: Vec<&str> = hits.iter().filter(|h| h.rank == 0).map(|h| h.date.as_str()).collect();
    assert_eq!(dates, ["2026-12-08", "2026-12-07"]);

    // A name.
    let (hits, _) = kb.search("example shop", &Scope::All, &cat, 10);
    assert!(hits.iter().any(|h| h.kind == HitKind::Name && h.rank == 0 && h.systems.first().map(|s| s.id.as_str()) == Some(SYSTEM)));
}

#[test]
fn bounds_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    let (kb, _) = setup(dir.path());
    let cat = catalog();
    let (hits, total) = kb.search("s", &Scope::All, &cat, 3);
    assert_eq!(hits.len(), 3);
    assert!(total > 3);
    let (hits, _) = kb.search("e", &Scope::All, &cat, 10_000);
    assert!(hits.len() <= MAX_SEARCH_LIMIT);
    assert!(kb.search("   ", &Scope::All, &cat, 10).0.is_empty());
    assert!(kb.search("no-such-word-anywhere", &Scope::All, &cat, 10).0.is_empty());
    let (hits, _) = kb.search("linux", &Scope::Host(HOST_B.into()), &cat, 100);
    assert!(!hits.is_empty() && hits.iter().all(|h| h.host_id.as_deref() == Some(HOST_B)));
    let long = "x".repeat(5000);
    let (hits, _) = kb.search(&long, &Scope::All, &cat, 10);
    assert!(hits.is_empty());
    for h in kb.search("e", &Scope::All, &cat, 100).0 {
        assert!(h.excerpt.chars().count() <= partnerit_kb::EXCERPT_CHARS + 1);
    }
}

#[test]
fn digest_for_a_known_and_an_unknown_system() {
    let dir = tempfile::tempdir().unwrap();
    let (kb, _) = setup(dir.path());
    let cat = catalog();
    let d = kb.system_digest(&Target::system(SYSTEM).unwrap(), &cat, 4096).unwrap();
    eprintln!("{d}");
    assert!(d.starts_with("System \"Example shop\", role: Web shop of the example company, area web, 2 host(s): db-example-1, web-example-1."));
    assert!(d.contains("Last collection: 2026-12-08 (24 collector run(s))"));
    assert!(d.contains("- web-example-1: Debian GNU/Linux 12 (bookworm), kernel 6.1.0-99-amd64, x86_64, 2 CPU(s), 3.8 GiB memory, virtualisation kvm."));
    assert!(d.contains("Listening: tcp/22 (sshd), tcp/80 (nginx), tcp/443 (nginx), tcp/5432, udp/53."));
    assert!(d.contains("Running services: cron.service, nginx.service"));
    assert!(d.contains("To be confirmed:"));
    assert!(d.contains("Notes: 1. Newest:\n  - 2026-12-08 conclusion by user:7: nginx terminates TLS for the shop."));
    assert_eq!(d, kb.system_digest(&Target::system(SYSTEM).unwrap(), &cat, 4096).unwrap(), "stable");
    let short = kb.system_digest(&Target::system(SYSTEM).unwrap(), &cat, 300).unwrap();
    assert!(short.len() <= 300 && short.contains("(digest cut: 300 of "));

    let unknown = kb.system_digest(&Target::system(SYSTEM_2).unwrap(), &Catalog::default(), 4096).unwrap();
    assert!(unknown.contains("Nothing is known yet: no collector has run, no agent recorded a fact and there are no notes."), "{unknown}");
    let unknown_host = kb.system_digest(&Target::host("99999999-9999-4999-8999-999999999999").unwrap(), &cat, 4096).unwrap();
    assert!(unknown_host.contains("Nothing is known yet"));
}

#[test]
fn tool_functions() {
    let dir = tempfile::tempdir().unwrap();
    let (kb, _) = setup(dir.path());
    let cat = catalog();
    let args: KbSearchArgs = serde_json::from_value(serde_json::json!({"query": "postgresql", "host": HOST_A.to_uppercase(), "limit": 5})).unwrap();
    let r = kb_search(&kb, &cat, &args).unwrap();
    assert!(!r.hits.is_empty() && r.hits.len() <= 5);
    assert!(r.hits.iter().all(|h| h.host_id.as_deref() == Some(HOST_A)));
    assert!(kb_search(&kb, &cat, &KbSearchArgs { query: "x".into(), system: Some(SYSTEM.into()), host: Some(HOST_A.into()), limit: None }).is_err());

    let r = kb_system(&kb, &cat, &KbSystemArgs { system: Some(SYSTEM.into()), host: None, max_bytes: Some(2000) }).unwrap();
    assert_eq!(r.document_id, format!("system:{SYSTEM}"));
    assert!(r.document_truncated && r.document.len() < 2400 && r.document.contains("(document cut: the first 2000 of "));
    assert!(r.digest.starts_with("System \"Example shop\""));
    assert!(kb_system(&kb, &cat, &KbSystemArgs { system: None, host: None, max_bytes: None }).is_err());

    let args: KbNoteArgs = serde_json::from_value(serde_json::json!({"host": HOST_B, "kind": "observation", "text": "The database host has no backups configured.", "basis": "the backup tool lists no job for it", "refs": ["pkg.count"]})).unwrap();
    let r = kb_note(&kb, &args, "copilot:conv-2").unwrap();
    assert_eq!(r.document_id, format!("host:{HOST_B}"));
    let notes = kb.notes(&Target::host(HOST_B).unwrap());
    assert_eq!(notes[0].author, "copilot:conv-2");
    assert_eq!(notes[0].refs, ["pkg.count"]);
}
