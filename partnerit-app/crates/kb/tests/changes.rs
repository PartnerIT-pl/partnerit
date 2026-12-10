//! The change list satisfies the server's `kb` stream: `indexOf` in `partnerit-server/server/lib/sync.ts`
//! needs `system_id`, and `fact_id` or `document_id`, each a non-empty string of at most 200 characters; the item
//! must stay below 256 KiB.

mod common;

use common::*;
use partnerit_kb::{NoteInput, NoteKind, Platform, Target, UNASSIGNED_SYSTEM_ID};
use serde_json::Value as J;

/// `text()` of `sync.ts`: a non-empty string of at most 200 characters (or a finite number).
fn server_text(v: &J) -> Option<String> {
    match v {
        J::String(s) if !s.is_empty() && s.chars().count() <= 200 => Some(s.clone()),
        J::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn uuid_like(s: &str) -> bool {
    s.len() == 36 && s.split('-').map(str::len).collect::<Vec<_>>() == [8, 4, 4, 4, 12]
}

#[test]
fn every_change_satisfies_the_server_index_rule() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-08T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // A host without a system: facts added, a note, a document.
    record_dir(&kb, HOST_A, "linux-handwritten", Platform::Linux, "2026-12-08T10:00:00Z");
    kb.add_note(&Target::host(HOST_A).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: "Seen.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    kb.write_document(&Target::host(HOST_A).unwrap(), &catalog()).unwrap();
    // Placed: the unplaced note moves; then superseded and gone facts, a placed note, a system note and document, an
    // area note.
    assert!(kb.assign_host(HOST_A, SYSTEM).unwrap());
    kb.add_note(&Target::host(HOST_A).unwrap(), Some(SYSTEM), &NoteInput { kind: NoteKind::Observation, text: "Placed.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    kb.write_document(&Target::host(HOST_A).unwrap(), &catalog()).unwrap();
    let changed = fixture("linux-handwritten", "linux.listening").replace("0100007F:1538", "0100007F:1539");
    kb.record_run(HOST_A, &run("linux.listening", &changed), None).unwrap();
    let packages = fixture("linux-handwritten", "linux.packages").replace("count\t612", "count\t613");
    kb.record_run(HOST_A, &run("linux.packages", &packages), None).unwrap();
    kb.add_note(&Target::system(SYSTEM).unwrap(), None, &NoteInput { kind: NoteKind::Conclusion, text: "Concluded.".into(), basis: "facts".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    kb.write_document(&Target::system(SYSTEM).unwrap(), &catalog()).unwrap();
    kb.add_note(&Target::area("web").unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: "Shared.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();

    let changes = kb.changes_since(0).unwrap();
    let mut kinds = std::collections::BTreeSet::new();
    for (i, c) in changes.iter().enumerate() {
        assert_eq!(c.seq, i as u64 + 1);
        let v = serde_json::to_value(c).unwrap();
        let size = serde_json::to_string(&v).unwrap().len();
        assert!(size < 16 * 1024, "item {} is {size} bytes", c.seq);
        // The server's second line of defence (`findSecret` in `secret-check.ts`) must not refuse an item.
        let text = serde_json::to_string(&v).unwrap();
        for refused in ["PRIVATE KEY-----", "Bearer ", "eyJ", "\"access_token\"", "\"refresh_token\"", "\"id_token\"", "\"bearer_token\"", "\"auth_token\"", "\"api_token\""] {
            assert!(!text.contains(refused), "item {} holds {refused}", c.seq);
        }
        let kind = server_text(&v["kind"]).expect("kind");
        let system_id = server_text(&v["system_id"]).expect("system_id");
        assert!(uuid_like(&system_id), "{system_id}");
        let object = server_text(&v["fact_id"]).or_else(|| server_text(&v["document_id"])).unwrap_or_else(|| panic!("{kind}: fact_id or document_id"));
        match kind.as_str() {
            "fact_added" | "fact_superseded" => {
                assert!(uuid_like(&object));
                assert_eq!(v["fact"]["id"], v["fact_id"]);
                assert!(v["fact"]["command"].as_str().unwrap().contains("== end"));
                assert!(v["fact"]["collected_at"].as_str().unwrap().ends_with('Z'));
                if kind == "fact_superseded" {
                    assert!(uuid_like(v["supersedes"].as_str().unwrap()));
                }
            }
            "fact_gone" => {
                assert!(uuid_like(&object));
                assert!(v["key"].is_string() && v["gone_at"].is_string());
            }
            "note_added" => {
                assert!(object.starts_with("host:") || object.starts_with("system:") || object.starts_with("area:"));
                assert!(uuid_like(v["note_id"].as_str().unwrap()));
                assert_eq!(v["note"]["document_id"], v["document_id"]);
            }
            "document_regenerated" => {
                let sha = v["sha256"].as_str().unwrap();
                assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
                assert!(v.get("text").is_none(), "the document text is not sent twice");
            }
            "host_placed" => {
                assert_eq!(object, format!("host:{HOST_A}"));
                assert_eq!(system_id, SYSTEM);
                assert_eq!(v["from_system_id"], UNASSIGNED_SYSTEM_ID);
            }
            other => panic!("unknown kind {other}"),
        }
        // Facts belong to the host, whatever its systems: the nil system, before and after the placement. A note
        // carries its system (a system's, a placement's) or nil (unplaced); a host's document nil, a system's its own.
        let expected = match kind.as_str() {
            "fact_added" | "fact_superseded" | "fact_gone" => UNASSIGNED_SYSTEM_ID,
            "note_added" => match v["note"]["text"].as_str().unwrap() {
                "Seen." | "Shared." => UNASSIGNED_SYSTEM_ID,
                "Placed." | "Concluded." => SYSTEM,
                other => panic!("unexpected note {other}"),
            },
            "document_regenerated" if object.starts_with("system:") => SYSTEM,
            "document_regenerated" => UNASSIGNED_SYSTEM_ID,
            _ => SYSTEM,
        };
        assert_eq!(system_id, expected, "change {} ({kind})", c.seq);
        if object.starts_with("area:") {
            assert_eq!(system_id, UNASSIGNED_SYSTEM_ID);
        }
        kinds.insert(kind);
    }
    let all: std::collections::BTreeSet<String> =
        ["fact_added", "fact_superseded", "fact_gone", "note_added", "document_regenerated", "host_placed"].iter().map(|s| s.to_string()).collect();
    assert_eq!(kinds, all);

    let n = changes.len() as u64;
    assert_eq!(kb.last_change(), n);
    assert_eq!(kb.changes_since(n - 2).unwrap().len(), 2);
    assert!(kb.changes_since(n).unwrap().is_empty());
    // The counter continues after a restart.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(kb.last_change(), n);
    kb.add_note(&Target::area("web").unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: "Again.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    assert_eq!(kb.changes_since(n).unwrap()[0].seq, n + 1);
}
