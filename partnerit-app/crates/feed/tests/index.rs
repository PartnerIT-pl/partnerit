//! `check_index` is a Rust copy of `indexOf` in `partnerit-server/server/lib/sync.ts`; these are the cases of
//! the server's own tests (`tests/sync-unit.ts`, "refuses ...") plus the limits of its `text()` helper.
//!
//! The rule, as read from `sync.ts`: `text(v)` is a string of 1 to 200 characters or a finite number; `audit` needs
//! nothing, `beads` needs `database_id`, `incidents` needs `incident_id`, `kb` needs `system_id` and `fact_id` or
//! `document_id`. A batch with one item that fails is refused as a whole (400), so no item may be enqueued that fails.

use partnerit_feed::check_index;
use partnerit_sync::Stream;
use serde_json::json;

#[test]
fn the_cases_of_the_servers_own_tests() {
    assert!(check_index(Stream::Incidents, &json!({"other": 1})).is_err());
    assert!(check_index(Stream::Incidents, &json!({"incident_id": "inc-1"})).is_ok());
    assert!(check_index(Stream::Kb, &json!({"system_id": "s1"})).is_err());
    assert!(check_index(Stream::Kb, &json!({"system_id": "s1", "document_id": "d1"})).is_ok());
    assert!(check_index(Stream::Kb, &json!({"system_id": "s1", "fact_id": "f1"})).is_ok());
    assert!(check_index(Stream::Kb, &json!({"fact_id": "f1"})).is_err());
    assert!(check_index(Stream::Beads, &json!({"seq": 1})).is_err());
    assert!(check_index(Stream::Beads, &json!({"database_id": "general", "seq": 1})).is_ok());
    assert!(check_index(Stream::Audit, &json!({})).is_ok(), "the audit stream needs no identifier");
}

#[test]
fn the_limits_of_text() {
    let ok = |v: serde_json::Value| check_index(Stream::Incidents, &json!({ "incident_id": v })).is_ok();
    assert!(ok(json!("x".repeat(200))));
    assert!(!ok(json!("x".repeat(201))));
    assert!(!ok(json!("")));
    assert!(ok(json!(7)), "a finite number is text");
    assert!(!ok(json!(null)));
    assert!(!ok(json!(["a"])));
    assert!(ok(json!("é".repeat(200))), "characters, not bytes");
    assert!(!ok(json!("😀".repeat(101))), "JavaScript counts UTF-16 units: 101 emoji are 202");
}
