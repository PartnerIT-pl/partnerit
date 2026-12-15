//! The registry file's format versions: a version 1 file (one `system` per host) is read without loss and written as
//! version 2 (`systems`, a list of placements) at the next change. All values are visibly fake.

use partnerit_systems::{ChangeKind, Registry, FILE_NAME, FORMAT_VERSION};

const HOST_PLACED: &str = "11111111-1111-4111-8111-111111111111";
const HOST_FREE: &str = "22222222-2222-4222-8222-222222222222";
const SYSTEM: &str = "33333333-3333-4333-8333-333333333333";
const SYSTEM_2: &str = "44444444-4444-4444-8444-444444444444";

/// A version 1 file as the previous build wrote it: one host in a system, one in none, two systems, the changes.
fn version_1() -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "hosts": [
            {
                "id": HOST_PLACED,
                "fingerprints": [{"kind": "ssh-host-key", "algorithm": "ED25519", "value": "SHA256:fake-placed"}],
                "machine_name": "web-example-1",
                "addresses": [{"address": "web.example:22", "first_seen": "2026-12-01T10:00:00.000Z", "last_seen": "2026-12-02T10:00:00.000Z"}],
                "system": SYSTEM
            },
            {
                "id": HOST_FREE,
                "fingerprints": [{"kind": "rdp-certificate", "algorithm": "RSA", "value": "SHA256:fake-free"}],
                "machine_name": null,
                "addresses": [{"address": "win.example:3389", "first_seen": "2026-12-01T11:00:00.000Z", "last_seen": "2026-12-01T11:00:00.000Z"}],
                "system": null
            }
        ],
        "systems": [
            {"id": SYSTEM, "name": "Example shop", "prefix": "shop", "area": "web", "created_at": "2026-12-01T10:01:00.000Z", "created_by": "user-fake"},
            {"id": SYSTEM_2, "name": "Example mail", "prefix": "mail", "area": null, "created_at": "2026-12-01T10:02:00.000Z", "created_by": "user-fake"}
        ],
        "changes": [
            {"seq": 1, "at": "2026-12-01T10:00:00.000Z", "type": "host_created", "host": HOST_PLACED, "machine_name": "web-example-1", "address": "web.example:22",
             "fingerprints": [{"kind": "ssh-host-key", "algorithm": "ED25519", "value": "SHA256:fake-placed"}]},
            {"seq": 2, "at": "2026-12-01T10:01:00.000Z", "type": "system_created", "system": SYSTEM, "name": "Example shop", "prefix": "shop", "area": "web", "created_by": "user-fake"},
            {"seq": 3, "at": "2026-12-01T10:01:30.000Z", "type": "host_assigned", "host": HOST_PLACED, "system": SYSTEM},
            {"seq": 4, "at": "2026-12-01T10:02:00.000Z", "type": "system_created", "system": SYSTEM_2, "name": "Example mail", "prefix": "mail", "area": null, "created_by": "user-fake"},
            {"seq": 5, "at": "2026-12-01T11:00:00.000Z", "type": "host_created", "host": HOST_FREE, "machine_name": null, "address": "win.example:3389",
             "fingerprints": [{"kind": "rdp-certificate", "algorithm": "RSA", "value": "SHA256:fake-free"}]}
        ]
    })
}

#[test]
fn a_version_1_file_is_read_without_loss_and_written_as_version_2_at_the_next_change() {
    assert_eq!(FORMAT_VERSION, 3);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    let original = serde_json::to_vec_pretty(&version_1()).unwrap();
    std::fs::write(&path, &original).unwrap();

    let r = Registry::open(dir.path()).unwrap();
    // The placement of the assigned host, and none for the other.
    assert_eq!(r.host(HOST_PLACED).unwrap().systems, [SYSTEM]);
    assert!(r.host(HOST_FREE).unwrap().systems.is_empty());
    assert_eq!(r.hosts_of(SYSTEM).unwrap().len(), 1);
    // Everything else as it was: names, addresses, fingerprints, systems, the change list.
    let placed = r.host(HOST_PLACED).unwrap();
    assert_eq!((placed.machine_name.as_deref(), placed.addresses[0].address.as_str(), placed.fingerprints[0].value.as_str()), (Some("web-example-1"), "web.example:22", "SHA256:fake-placed"));
    assert_eq!(r.systems().iter().map(|s| s.prefix.as_str()).collect::<Vec<_>>(), ["shop", "mail"]);
    assert_eq!(r.last_change(), 5);
    assert!(matches!(&r.changes_since(2)[0].kind, ChangeKind::HostAssigned { host, system } if host == HOST_PLACED && system == SYSTEM));
    let before = (r.hosts(), r.systems(), r.changes_since(0));
    // Reading writes nothing: the file is still the version 1 file.
    assert_eq!(std::fs::read(&path).unwrap(), original);

    // The next change writes the current version (3), with the placement list and without `system`.
    r.assign(HOST_PLACED, SYSTEM_2).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(v["version"], 3);
    assert_eq!(v["hosts"][0]["systems"], serde_json::json!([SYSTEM, SYSTEM_2]));
    assert_eq!(v["hosts"][1]["systems"], serde_json::json!([]));
    assert!(v["hosts"][0].get("system").is_none() && v["hosts"][1].get("system").is_none());
    assert_eq!(v["changes"].as_array().unwrap().len(), 6);
    drop(r);

    // Reopened: the earlier state plus the one change, nothing lost.
    let r = Registry::open(dir.path()).unwrap();
    assert_eq!(&r.changes_since(0)[..5], &before.2[..]);
    assert_eq!(r.systems(), before.1);
    let mut hosts = before.0;
    hosts[0].systems.push(SYSTEM_2.to_string());
    assert_eq!(r.hosts(), hosts);
}

#[test]
fn a_version_1_host_with_a_bad_system_is_refused_and_the_file_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    let mut v = version_1();
    v["hosts"][0]["system"] = serde_json::json!(5);
    let bytes = serde_json::to_vec(&v).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(Registry::open(dir.path()), Err(partnerit_systems::Error::Corrupt { .. })));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}
