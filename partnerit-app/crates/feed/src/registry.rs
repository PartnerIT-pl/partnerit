//! The registry source: the change list of `partnerit-systems` (`Registry::changes_since`), one item of the `registry`
//! stream each.
//!
//! Why a stream of its own and not part of `kb`: the `kb` stream's index rule needs a system and a fact or document,
//! which a host without a system does not have; the server folds `kb` items into the knowledge-base tables (every
//! item counts as a sighting of its system); and the feeder's restart fold moves a cursor by the `seq` of the items it
//! finds, so two change lists numbered independently cannot share one stream. An older server refuses the unknown
//! stream (400), which blocks only this stream in the uploader; an older application simply does not send it.
//!
//! The item is mapped explicitly from the registry's change (whose file format names the variant `type` and uses
//! `host` / `system`), so the wire does not follow the file:
//!
//! ```text
//! {"seq":1,"at":"…","kind":"system_created","system_id":"<uuid>","name":"Billing","prefix":"bil","areas":[],"created_by":"user-a"}
//! {"seq":2,"at":"…","kind":"system_adopted",…same fields…}            a system taken from the server's registry
//! {"seq":3,"at":"…","kind":"system_renamed","system_id":"<uuid>","name":"…"}
//! {"seq":4,"at":"…","kind":"host_created","host_id":"<uuid>","machine_name":"web01"|null,"address":"web01.example.test:22",
//!   "fingerprints":[{"kind":"ssh-host-key","algorithm":"ED25519","value":"SHA256:…"}]}
//! {"seq":5,"at":"…","kind":"host_address_added","host_id":"<uuid>","address":"…"}
//! {"seq":6,"at":"…","kind":"host_fingerprints_added","host_id":"<uuid>","fingerprints":[…]}
//! {"seq":7,"at":"…","kind":"host_name_set","host_id":"<uuid>","machine_name":"…"}
//! {"seq":8,"at":"…","kind":"host_assigned"|"host_unassigned","host_id":"<uuid>","system_id":"<uuid>"}
//! {"seq":10,"at":"…","kind":"system_deleted","system_id":"<uuid>","deleted_by":"user-a"}
//!                                                   the system was deleted; its `host_unassigned` items come first. The item
//!                                                   carries no name: the server removes what it holds of the system and
//!                                                   refuses later items about it
//! {"seq":14,"at":"…","kind":"system_area_set","system_id":"<uuid>","areas":["finance"]|[]}    set by a person: the whole list
//! {"seq":15,"at":"…","kind":"system_prefix_set","system_id":"<uuid>","prefix":"bill"}            likewise
//! {"seq":16,"at":"…","kind":"host_given_name_set","host_id":"<uuid>","given_name":"…"|null}      the name a person shows the machine by
//! {"seq":17,"at":"…","kind":"host_address_removed","host_id":"<uuid>","address":"…"}              a person corrected the address of a
//!                                                   host nobody had connected to; a `host_name_set` with `null` likewise
//! {"seq":18,"at":"…","kind":"host_deleted","host_id":"<uuid>","deleted_by":"user-a"}
//!                                                   as `system_deleted`, for one host record of this core
//! {"seq":9,"at":"…","kind":"host_reached","host_id":"<uuid>","instance":"core-…","core_host":"ws1","account":"alice"}
//!                                                   a core connected to the host at `at`
//! ```
//!
//! Workspaces (`partnerit_systems::workspace`):
//!
//! ```text
//! {"seq":19,"at":"…","kind":"workspace_created","workspace_id":"<uuid>","system_id":"<the same>","name":"Client X","parent_id":"<uuid>"|null,"created_by":"user-a"}
//! {"seq":20,"at":"…","kind":"workspace_renamed","workspace_id":"<uuid>","system_id":"<the same>","name":"…"}
//! {"seq":21,"at":"…","kind":"workspace_moved","workspace_id":"<uuid>","system_id":"<the same>","parent_id":"<uuid>"|null}
//! {"seq":22,"at":"…","kind":"workspace_deleted","workspace_id":"<uuid>","system_id":"<the same>","moved_to":"<uuid>"|null,"deleted_by":"user-a"}
//!                                                   one item for the whole deletion: the members keep the identifier
//! {"seq":23,"at":"…","kind":"system_workspace_set","system_id":"<uuid>","workspace_id":"<uuid>"|null}
//! {"seq":24,"at":"…","kind":"host_workspace_set","host_id":"<uuid>","workspace_id":"<uuid>"|null}
//! ```
//!
//! `at` is the time that decides between two values of one field. It can be later than the moment of the change: a change is
//! always written with a time after the one it replaces.
//!
//! A server that does not know a kind stores the item and does not fold it, and folds it after its upgrade (the rebuild). So
//! with an older server an edited value keeps its old form there, a deleted host only leaves its systems, and a cluster or an account
//! is a record without fingerprints until the upgrade.
//!
//! Clusters and cloud accounts (the server folds them since package 3b; `Config::hold_other_kinds` can keep them back) add: `record_kind`
//! (`cluster`, `cloud_account`) and `provider` in `host_created`, where `address` is `null` for an account; fingerprints
//! of the kinds `k8s-cluster` and `cloud-account`; and
//!
//! ```text
//! {"seq":11,"at":"…","kind":"placement_scope_set","host_id":"<uuid>","system_id":"<uuid>","scope":{"namespaces":["shop"]}}
//!                                                   the whole scope of the placement; {} is the whole record. The scope and
//!                                                   the mark of a placement end with its `host_unassigned`
//! {"seq":12,"at":"…","kind":"cluster_authority_added","host_id":"<uuid>","authority":"SHA256:…"}
//! {"seq":13,"at":"…","kind":"production_mark_set","host_id":"<uuid>","system_id":"<uuid>"|null,"mark":"suggested"|"confirmed"|null}
//! ```
//!
//! (`record_kind` and not `kind` as in the file: `kind` is the item's own.)
//!
//! Secrets: every string passes the last check as in the `kb` source. A hit is replaced by its marker and reported
//! (a name that held a secret reaches the server as the marker); if the check still finds something, the item becomes
//! a stub with `seq, at, kind, system_id, host_id, workspace_id` and `withheld`. Fingerprints are public (`SHA256:<base64>`), and a
//! test makes sure the detector leaves them alone. An item larger than [`ITEM_LIMIT`] (thousands of fingerprints) is
//! sent as a stub too.

use std::{collections::HashMap, sync::Arc};

use partnerit_sync::{Queue, Stream};
use partnerit_systems::{Change, ChangeKind, Fingerprint, Registry};
use serde_json::{json, Map, Value};

use crate::{
    cursor::{ListCursor, RegistryCursor},
    error::{SecretAction, Warning},
    feeder::SourceReport,
    guard::{admit, find_secret, redact, size_of, ITEM_LIMIT},
};

fn fingerprints(list: &[Fingerprint]) -> Value {
    Value::Array(list.iter().map(|f| serde_json::to_value(f).expect("a fingerprint serialises")).collect())
}

/// The wire item of one registry change (see the module documentation).
pub fn registry_item(change: &Change) -> Value {
    let mut v = match &change.kind {
        ChangeKind::SystemCreated { system, name, prefix, areas, created_by, adopted } => json!({
            "kind": if *adopted { "system_adopted" } else { "system_created" },
            "system_id": system, "name": name, "prefix": prefix, "areas": areas, "created_by": created_by,
        }),
        ChangeKind::SystemRenamed { system, name } => json!({"kind": "system_renamed", "system_id": system, "name": name}),
        ChangeKind::HostCreated { host, machine_name, address, fingerprints: f, kind, provider } => {
            let mut v = json!({"kind": "host_created", "host_id": host, "machine_name": machine_name, "address": address, "fingerprints": fingerprints(f)});
            // The item of a machine is as it always was.
            if !kind.is_host() {
                v["record_kind"] = json!(kind);
                v["provider"] = json!(provider);
            }
            v
        }
        ChangeKind::HostAddressAdded { host, address } => json!({"kind": "host_address_added", "host_id": host, "address": address}),
        ChangeKind::HostFingerprintsAdded { host, fingerprints: f } => json!({"kind": "host_fingerprints_added", "host_id": host, "fingerprints": fingerprints(f)}),
        ChangeKind::HostNameSet { host, machine_name } => json!({"kind": "host_name_set", "host_id": host, "machine_name": machine_name}),
        ChangeKind::HostAddressRemoved { host, address } => json!({"kind": "host_address_removed", "host_id": host, "address": address}),
        ChangeKind::HostGivenNameSet { host, given_name } => json!({"kind": "host_given_name_set", "host_id": host, "given_name": given_name}),
        ChangeKind::HostDeleted { host, deleted_by } => json!({"kind": "host_deleted", "host_id": host, "deleted_by": deleted_by}),
        ChangeKind::SystemAreaSet { system, areas } => json!({"kind": "system_area_set", "system_id": system, "areas": areas}),
        ChangeKind::SystemPrefixSet { system, prefix } => json!({"kind": "system_prefix_set", "system_id": system, "prefix": prefix}),
        ChangeKind::HostAssigned { host, system } => json!({"kind": "host_assigned", "host_id": host, "system_id": system}),
        ChangeKind::HostUnassigned { host, system } => json!({"kind": "host_unassigned", "host_id": host, "system_id": system}),
        ChangeKind::SystemDeleted { system, deleted_by } => json!({"kind": "system_deleted", "system_id": system, "deleted_by": deleted_by}),
        ChangeKind::HostReached { host, instance, core_host, account } => json!({"kind": "host_reached", "host_id": host, "instance": instance, "core_host": core_host, "account": account}),
        ChangeKind::ClusterAuthorityAdded { host, authority } => json!({"kind": "cluster_authority_added", "host_id": host, "authority": authority}),
        ChangeKind::PlacementScopeSet { host, system, scope } => json!({"kind": "placement_scope_set", "host_id": host, "system_id": system, "scope": scope}),
        ChangeKind::ProductionMarkSet { host, system, mark } => json!({"kind": "production_mark_set", "host_id": host, "system_id": system, "mark": mark}),
        // The `workspace_*` items carry the workspace's identifier in `system_id` too. A server from before the workspaces
        // refuses a batch with an item that names neither a host nor a system, and the stream would stop there; this way it
        // stores the items, does nothing with them and folds them after its upgrade. A newer server reads `workspace_id`.
        ChangeKind::WorkspaceCreated { workspace, name, parent, created_by } => {
            json!({"kind": "workspace_created", "workspace_id": workspace, "system_id": workspace, "name": name, "parent_id": parent, "created_by": created_by})
        }
        ChangeKind::WorkspaceRenamed { workspace, name } => json!({"kind": "workspace_renamed", "workspace_id": workspace, "system_id": workspace, "name": name}),
        ChangeKind::WorkspaceMoved { workspace, parent } => json!({"kind": "workspace_moved", "workspace_id": workspace, "system_id": workspace, "parent_id": parent}),
        ChangeKind::WorkspaceDeleted { workspace, moved_to, deleted_by } => {
            json!({"kind": "workspace_deleted", "workspace_id": workspace, "system_id": workspace, "moved_to": moved_to, "deleted_by": deleted_by})
        }
        ChangeKind::SystemWorkspaceSet { system, workspace } => json!({"kind": "system_workspace_set", "system_id": system, "workspace_id": workspace}),
        ChangeKind::HostWorkspaceSet { host, workspace } => json!({"kind": "host_workspace_set", "host_id": host, "workspace_id": workspace}),
    };
    let o = v.as_object_mut().expect("an object");
    o.insert("seq".into(), json!(change.seq));
    o.insert("at".into(), json!(change.at));
    v
}

pub(crate) fn pump(queue: &Queue, registry: &Arc<Registry>, cur: &mut RegistryCursor, limit: usize, hold: bool, rep: &mut SourceReport) {
    let after = cur.read_after(!hold);
    if registry.last_change() <= after {
        return;
    }
    let mut changes = registry.changes_since(after);
    changes.retain(|c| cur.waits(c.seq));
    let others = if hold { registry.other_kinds() } else { HashMap::new() };
    // Nothing about a copy whose system was deleted on the server is offered to it. The changes wait: they go when the server
    // has the system again, and after the person removed the copy, together with the deletion.
    let gone = registry.deleted_on_server();
    let mut taken = 0;
    for change in changes {
        if change.kind.host().is_some_and(|h| others.contains_key(h)) || change.kind.system().is_some_and(|s| gone.contains(s)) {
            cur.hold(change.seq);
            continue;
        }
        // Only what is sent counts: the waiting changes are read again at each pump and would fill every batch.
        if taken == limit {
            rep.more = true;
            break;
        }
        taken += 1;
        let id = format!("seq {}", change.seq);
        let mut payload = registry_item(&change);
        let redacted = redact(&mut payload);
        if let Some(first) = redacted.first() {
            rep.warnings.push(Warning::Secret { stream: "registry", id: id.clone(), rule: first.rule.to_string(), action: SecretAction::Redacted });
        }
        if let Some(rule) = find_secret(&payload) {
            payload = stub(&payload, json!({"reason": "secret", "rule": rule}));
            rep.warnings.push(Warning::Secret { stream: "registry", id: id.clone(), rule: rule.to_string(), action: SecretAction::Withheld });
        }
        let bytes = size_of(&payload);
        if bytes > ITEM_LIMIT {
            payload = stub(&payload, json!({"reason": "oversized", "bytes": bytes}));
            rep.warnings.push(Warning::Oversized { stream: "registry", id: id.clone(), bytes });
        }
        if let Err(e) = admit(Stream::Registry, &id, &payload) {
            rep.error = Some(e);
            rep.more = false;
            return;
        }
        match queue.enqueue(Stream::Registry, &payload) {
            Ok(n) => {
                cur.sent(change.seq);
                cur.queued = n;
                rep.last_number = n;
                rep.enqueued += 1;
            }
            Err(e) => {
                rep.error = Some(e.into());
                rep.more = false;
                return;
            }
        }
    }
}

fn stub(full: &Value, withheld: Value) -> Value {
    let mut out = Map::new();
    for key in ["seq", "at", "kind", "system_id", "host_id", "workspace_id"] {
        if let Some(v) = full.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    out.insert("withheld".into(), withheld);
    Value::Object(out)
}
