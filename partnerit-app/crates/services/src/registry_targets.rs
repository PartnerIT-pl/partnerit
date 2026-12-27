//! What a person does with clusters and cloud accounts in the window (job-iwj4.13): see the ones this core reaches and the
//! ones other cores reach, link a context or a profile, place a record in a system with a scope, mark it production, check
//! and collect it, and delete it. The logic and the shapes of the answers are `partnerit_kb_tools::person`; this module is
//! the window's commands on it (login, audit user, the event, the error codes). An agent has no tool that calls any of it.
//!
//! All commands need the login and the knowledge layer (`login_required`, `services_stopped`, `registry_unavailable`). A
//! record is a cluster or a cloud account (`registry_not_a_target` for a machine). Arguments are camelCase; answers are
//! snake_case. Types below are those of `partnerit_kb_tools::person` (`TargetRow`, `Way`, `PlacementView`, ...) and of the
//! page's `kb-api.ts`. After a change the event `kb_changed` is sent (facts and settings).
//!
//! # Scope
//!
//! `scope` is `{namespaces?, regions?, resourceGroups?, tags?, whole?}`. A cluster has namespaces, an account regions and tags. An empty scope
//! is the whole record, so it must be said: `whole: true` and no parts. A scope without `whole` and without parts is
//! `target_scope_required`; both together are `target_scope_invalid`.
//! `registry_host_assign` refuses a cluster or an account (`registry_scope_required`), so a record is never placed with an empty
//! scope by accident.
//!
//! # Commands
//!
//! - `registry_targets_list {discover?}` → `{core, kube, aws, records:[TargetRow], records_total, contexts_free:[{config,
//!   context, namespace, server, current}], profiles_free:[{config, profile, region, login, account, role,
//!   disabled}] (all that were read, those that can be used before the disabled ones),
//!   problems:[{tool:"kubeconfig"|"aws", config, state:"tool_missing"|"unreadable"}], left_out}`. Contacts nothing: with
//!   `discover` (default true) the files that changed are read first, offline (`kubectl config view` with named fields, the AWS
//!   configuration file). `kube` and `aws` say whether this core has the program and its files at all.
//!   `TargetRow = {record_id, short_id, kind:"cluster"|"cloud_account", provider:"aws"|"azure"|"gcp"|null, label,
//!   identity_confirmed, addresses:[string], account:{record, account, cluster, region}|null (the account of an EKS
//!   cluster), production:"suggested"|"confirmed"|null, counts_as_production, systems:[PlacementView], ways:[Way],
//!   gone_ways:[{binding, config, context|null, profile|null}], other_cores:[OtherWay], web_entries:[AccessEntry], reachable_from:[{instance, host,
//!   account, last_connected, this_core}], collection_disabled, last_collection:{runs:[{collector, collected_at, complete,
//!   reported}], at|null, report|null, reported_at|null, reported_by:"person"|"agent"|null}}`.
//!   `PlacementView = {system:{id, name, prefix}, namespaces, regions, resource_groups, tags, whole, production:"suggested"|"confirmed"|null,
//!   counts_as_production}`. `Way` (a context or a profile of this core that reaches the record) `= {binding, config,
//!   context|null, server|null, profile|null, region|null, login|null, login_command|null, command, state|null, meaning,
//!   verified_at|null, identity|null, rights|null, client_version|null}`: `login_command` only for an expired SSO login (PartnerIT
//!   never starts it). `state` is `ok`, `login_expired`, `unreachable`, `moved` (the file names another server than the
//!   checked one), `ambiguous` (the registry cannot tell whether it is still this cluster), `needs_person`, `tool_missing`,
//!   `failed`, or none (never checked). `meaning` is `usable`, `needs_login`, `needs_person`, `not_reached`, `tool_missing`,
//!   `do_not_use` (moved or ambiguous), `failed` or `not_checked`. `OtherWay = {core, config, context, profile, region,
//!   state, meaning, verified_at}` of another core (`core` is `<account>@<computer> (<instance>)`). A record with empty `ways`
//!   is reached only by other cores. `web_entries` are the web pages recorded behind a tunnel into the record, as `host_access`
//!   gives an entry (without `last_check`); `kb_access_set`, `kb_access_confirm` and `kb_access_retire` change them with the
//!   record's id as `hostId` (job-x4mf). `last_collection.runs` are kept; `report` (every command of the last collection of this
//!   core) is kept until the core stops.
//! - `registry_context_link {context, config?, name?, systemId?, scope?, decision?}` → `{state:"linked", record:TargetRow,
//!   created, identified, placement:"placed"|"already"|null}` or `{state:"undecided", refusal:"cluster_rebuilt"|
//!   "cluster_ambiguous", context, config, details:{reason:"rebuilt"|"restored_copy"|"address_only"|"several", records:[id],
//!   address, same:[...], differs:[...], not_read:[...]}, records:[TargetRow]}`. Contacts the cluster. `name` labels a new record
//!   (default the context's name). With `systemId` the cluster is placed afterwards and `scope` is required; without it
//!   `scope` is refused. `undecided`: nothing was recorded; the same call with `decision` goes on: `{choice:"same",
//!   recordId}` (rebuilt, moved or restored: the record is this cluster; `recordId` is one of `details.records`) or
//!   `{choice:"another"}` (a new record). `details.same`, `differs` and `not_read` name `address`, `uid` and `authority`.
//!   `placement:"already"`: the cluster was in the system; its scope is unchanged (use `registry_target_scope_set`). A
//!   context the person retired is linked again by this call. Errors: the refusals below and `target_scope_*`, `registry_unknown_system`,
//!   `registry_unknown_host` (a `recordId` that is no record).
//! - `registry_profile_link {profile, region?, name?, systemId?, scope?}` → `{state:"linked", ...}` as above (`identified` is
//!   true). `name` defaults to the account's alias, else the profile. There is no question for an account: its id is its identity.
//! - `registry_target_place {recordId, systemId, scope}` → `TargetRow`. Errors: `target_scope_required`, `target_scope_invalid`,
//!   `target_already_placed`, `registry_unknown_host`, `registry_unknown_system`, `registry_not_a_target`.
//! - `registry_target_scope_set {recordId, systemId, scope}` → `TargetRow`. Replaces the scope, also with a narrower one; only
//!   the person may. Errors as for placing, and `target_not_placed` (the record is not in the system).
//! - `registry_target_unplace {recordId, systemId}` → `TargetRow`. The scope and the mark of the placement end with it. Error
//!   `target_not_placed`. (`registry_host_unassign` also does it, with the same audit record.)
//! - `registry_target_production_set {recordId, systemId?, production}` → `TargetRow`. `production: true` sets the mark of the
//!   record (no `systemId`) or of the placement; it also confirms a suggestion. `false` removes the mark or the suggestion, and a
//!   removed suggestion does not come back for the same name. A suggestion alone changes nothing anywhere. Error
//!   `target_not_placed` (a `systemId` the record is not in).
//! - `registry_target_check {recordId, binding?}` → `{outcome:"checked"|"collection_disabled"|"no_way_in", contexts:[{config,
//!   context, record, state, message}], profiles:[{config, profile, record, state, message}], record:TargetRow}`. Contacts the
//!   record through the one context or profile `binding` names, or through at most three. `collection_disabled`: the person
//!   switched the collection off (`kb_settings_set`), so nothing was contacted. Error `target_no_such_way` (a `binding` this
//!   core does not have).
//! - `registry_target_collect {recordId, systemId?}` → `{report:ClusterReport|AccountReport, record:TargetRow}`. Contacts the
//!   record: a check, then the collectors, also what is younger than 24 hours. `systemId` limits it to one system's part. The
//!   report has `{record, label, check?, outcome:"collected"|"partial"|"nothing_to_run"|"disabled"|"not_collected", message,
//!   collectors:[{collector, status, reason?, complete?, added, superseded, unchanged, gone, to_confirm, secrets, seconds}],
//!   commands:[{command, outcome, seconds}], seconds}` (an account's also `clusters_linked`). Every command is also an audit
//!   record (`kb_local_command`). Errors: the refusals below, `not_in_system` (`target_not_in_system`).
//! - `registry_target_delete_info {recordId}` → `{record:TargetRow, confirm_name, systems:[{id, name, prefix}], notes, facts,
//!   ways, issues|null}`: what [`registry_target_delete`] would remove. Contacts nothing.
//! - `registry_target_delete {recordId, confirmName}` → `{record, short_id, kind, systems:[uuid], removed:{facts, notes},
//!   issues_untied, issues_failed, problems:[string]}`. `confirmName` is `confirm_name` as typed. Error `target_name_mismatch`
//!   (nothing was deleted). The contexts and profiles stay in their files; PartnerIT never changes them.
//!
//! # Unlinking a context or a profile
//!
//! The existing `kb_access_retire {hostId: recordId, protocol: "k8s"|"cloud", id: way.binding}` does it: the way is no longer
//! one of this core, the context or profile shows under `contexts_free` or `profiles_free` again, and it is audited as
//! `access_entry_retired`. Linking it again brings it back. No command was added for it.
//!
//! # The refusals of a contact
//!
//! A link, a check or a collection that cannot go on answers with one of these codes, with nothing recorded and `data.message`
//! (English) as detail: `target_tool_unavailable` (this core has no access to the files), `target_unknown_context`,
//! `target_unknown_profile`, `target_needs_file` (several files have the context), `target_tool_missing` (no `kubectl` or `aws`),
//! `target_file_unreadable`, `target_login_expired`, `target_needs_person` (a plugin waits for input or a browser),
//! `target_unreachable`, `target_region_needed`, `target_bad_region`, `target_no_way_in` (no context or profile of this core reaches
//! the record), `target_not_in_system`, `registry_not_a_target`, `registry_error` and `target_failed` (anything else, with
//! `data.reason`). Other codes: `target_scope_required`, `target_scope_invalid`, `target_already_placed`, `target_not_placed`,
//! `target_no_such_way`, `target_name_mismatch`, `registry_scope_required`.
//!
//! # Audit
//!
//! Every change by the person has a record with the person in `user_id`, the record in `host_id` and the system in `system_id`:
//! `target_placed`, `target_scope_set` (`data.narrowed`, `data.before`), `target_unplaced`, `target_production_set`,
//! `target_deleted`. A link is `kb_cluster_linked` or `kb_account_linked` (`data.by` is `person`), each program that ran is
//! `kb_local_command`, a retirement is `access_entry_retired`. `data` holds names, namespaces, regions and tag keys, never
//! the content of a file, a token or a note.

use std::sync::Arc;

use partnerit_kb_tools::person::{CheckAnswer, CollectAnswer, ContextLinkInput, LinkAnswer, PersonError, ProfileLinkInput, ScopeInput, TargetDeleteInfo, TargetDeleted, TargetRow, TargetsView};
use partnerit_kb_tools::{KnowledgeLayer, Refusal};
use serde::Deserialize;
use serde_json::json;

use crate::error::ApiError;
use crate::services::{Running, Services};

/// The code of a refusal of a contact (see the module documentation).
fn refusal_code(code: &str) -> &'static str {
    match code {
        "unavailable" => "target_tool_unavailable",
        "unknown_context" => "target_unknown_context",
        "unknown_profile" => "target_unknown_profile",
        "context_ambiguous" => "target_needs_file",
        "tool_missing" => "target_tool_missing",
        "unreadable" => "target_file_unreadable",
        "login_expired" => "target_login_expired",
        "needs_person" => "target_needs_person",
        "unreachable" => "target_unreachable",
        "no_region" => "target_region_needed",
        "bad_region" => "target_bad_region",
        "no_context" | "no_profile" => "target_no_way_in",
        "not_in_system" => "target_not_in_system",
        "not_a_cluster" | "not_an_account" => "registry_not_a_target",
        "registry_error" => "registry_error",
        _ => "target_failed",
    }
}

/// The error the page receives for a refusal of the knowledge layer.
pub fn person_error(e: PersonError) -> ApiError {
    match e {
        PersonError::Code(code, data) => ApiError::with(code, data),
        PersonError::Registry(e) => crate::registry::registry_error(e),
        PersonError::Refused(Refusal { code, message, .. }) => {
            let mapped = refusal_code(&code);
            let data = if mapped == "target_failed" { json!({ "reason": code, "message": message }) } else { json!({ "message": message }) };
            ApiError::with(mapped, data)
        }
    }
}

/// What every command needs: the login, the layer and the person's name.
fn layer_of(services: &Services) -> Result<(Arc<Running>, Arc<KnowledgeLayer>, String), ApiError> {
    let running = services.require_login()?;
    let layer = running.knowledge.clone().ok_or_else(|| ApiError::with("registry_unavailable", json!({ "detail": "the knowledge layer is not open" })))?;
    Ok((running, layer, services.user_label()))
}

/// The windows read their lists again.
fn changed(services: &Services, layer: &KnowledgeLayer) {
    crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { kb_seq: layer.kb().last_change(), facts: true, settings: true, ..Default::default() });
}

/// Runs a command of the layer that touches files, on a blocking thread.
async fn blocking<T: Send + 'static>(services: &Arc<Services>, f: impl FnOnce(&KnowledgeLayer, &str) -> Result<T, PersonError> + Send + 'static) -> Result<T, ApiError> {
    let services = services.clone();
    let (_, layer, by) = layer_of(&services)?;
    let out = crate::rt::spawn_blocking({
        let layer = layer.clone();
        move || f(&layer, &by)
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
    .map_err(person_error)?;
    changed(&services, &layer);
    Ok(out)
}

/// The clusters and accounts of the registry with the contexts and profiles (see the module documentation). Contacts nothing.
pub async fn registry_targets_list(services: &Arc<Services>, discover: bool) -> Result<TargetsView, ApiError> {
    let (_, layer, _) = layer_of(services)?;
    Ok(layer.targets_view(discover).await)
}

/// Links a context to the cluster it reaches; contacts the cluster.
pub async fn registry_context_link(services: &Arc<Services>, input: ContextLinkInput) -> Result<LinkAnswer, ApiError> {
    let (_, layer, by) = layer_of(services)?;
    let answer = layer.link_context_by_person(&by, &input).await.map_err(person_error)?;
    changed(services, &layer);
    Ok(answer)
}

/// Links a profile to the account it reaches; contacts AWS.
pub async fn registry_profile_link(services: &Arc<Services>, input: ProfileLinkInput) -> Result<LinkAnswer, ApiError> {
    let (_, layer, by) = layer_of(services)?;
    let answer = layer.link_profile_by_person(&by, &input).await.map_err(person_error)?;
    changed(services, &layer);
    Ok(answer)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Placement {
    pub record_id: String,
    pub system_id: String,
    pub scope: ScopeInput,
}

/// Places a record in a system with a scope.
pub async fn registry_target_place(services: &Arc<Services>, p: Placement) -> Result<TargetRow, ApiError> {
    blocking(services, move |l, by| l.place_by_person(by, &p.record_id, &p.system_id, &p.scope)).await
}

/// Replaces the scope of a placement.
pub async fn registry_target_scope_set(services: &Arc<Services>, p: Placement) -> Result<TargetRow, ApiError> {
    blocking(services, move |l, by| l.set_scope_by_person(by, &p.record_id, &p.system_id, &p.scope)).await
}

/// Takes a record out of a system.
pub async fn registry_target_unplace(services: &Arc<Services>, record_id: String, system_id: String) -> Result<TargetRow, ApiError> {
    blocking(services, move |l, by| l.unplace_by_person(by, &record_id, &system_id)).await
}

/// Sets or removes the mark "production".
pub async fn registry_target_production_set(services: &Arc<Services>, record_id: String, system_id: Option<String>, production: bool) -> Result<TargetRow, ApiError> {
    blocking(services, move |l, by| l.set_production_by_person(by, &record_id, system_id.as_deref(), production)).await
}

/// Checks the context or profile of a record now; contacts it.
pub async fn registry_target_check(services: &Arc<Services>, record_id: String, binding: Option<String>) -> Result<CheckAnswer, ApiError> {
    let (_, layer, _) = layer_of(services)?;
    let answer = layer.check_by_person(&record_id, binding.as_deref()).await.map_err(person_error)?;
    changed(services, &layer);
    Ok(answer)
}

/// Collects a record now; contacts it.
pub async fn registry_target_collect(services: &Arc<Services>, record_id: String, system_id: Option<String>) -> Result<CollectAnswer, ApiError> {
    let (_, layer, _) = layer_of(services)?;
    let answer = layer.collect_by_person(&record_id, system_id.as_deref()).await.map_err(person_error)?;
    changed(services, &layer);
    Ok(answer)
}

/// What the deletion of a record would remove.
pub async fn registry_target_delete_info(services: &Arc<Services>, record_id: String) -> Result<TargetDeleteInfo, ApiError> {
    let (_, layer, _) = layer_of(services)?;
    let l = layer.clone();
    crate::rt::spawn_blocking(move || l.delete_info_by_person(&record_id)).await.map_err(|_| ApiError::new("unknown"))?.map_err(person_error)
}

/// Deletes a cluster or an account for good, after the typed name.
pub async fn registry_target_delete(services: &Arc<Services>, record_id: String, confirm_name: String) -> Result<TargetDeleted, ApiError> {
    let done = blocking(services, move |l, by| l.delete_by_person(by, &record_id, &confirm_name)).await?;
    let (running, _, _) = layer_of(services)?;
    running.forget_observed(&done.record);
    for p in &done.problems {
        eprintln!("[PartnerIT] record {} was deleted, but {p}", done.short_id);
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_kb_tools::Refusal;

    fn refused(code: &str) -> ApiError {
        person_error(PersonError::Refused(Refusal { code: code.into(), message: "nothing ran".into(), undecided: None }))
    }

    #[test]
    fn a_refusal_of_a_contact_has_a_code_of_its_own_and_the_rest_a_reason() {
        for (core, window) in [("unavailable", "target_tool_unavailable"), ("tool_missing", "target_tool_missing"), ("login_expired", "target_login_expired"), ("no_context", "target_no_way_in"), ("not_an_account", "registry_not_a_target"), ("no_region", "target_region_needed")] {
            let e = refused(core);
            assert_eq!((e.code, e.data["message"].as_str(), e.data.get("reason")), (window, Some("nothing ran"), None), "{core}");
        }
        let e = refused("not_readable");
        assert_eq!((e.code, e.data["reason"].as_str()), ("target_failed", Some("not_readable")));
    }

    #[test]
    fn a_cluster_or_an_account_is_never_placed_with_an_empty_scope_by_accident() {
        use partnerit_feed::partnerit_systems::{AccountEvidence, ClusterEvidence, Provider, Registry};
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let system = registry.create_system("Shop", "shop", &[], "alice.example").unwrap();
        let cluster = registry.create_cluster(&ClusterEvidence::new("https://api.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "prod-eu", None).unwrap();
        let account = match registry.add_account(&AccountEvidence::new(Provider::Aws, "aws", "123456789012").unwrap(), "shop-prod", None).unwrap() {
            partnerit_feed::partnerit_systems::AccountAddition::Created(h) => h,
            other => panic!("{other:?}"),
        };
        for record in [&cluster, &account] {
            let e = crate::registry::host_assign(&registry, None, &record.id, &system.id, &|_, _, _, _| {}).unwrap_err();
            assert_eq!(e.code, "registry_scope_required");
            assert!(registry.host(&record.id).unwrap().systems.is_empty(), "nothing was placed");
        }
        // The same call for a name that makes a system for a cluster is refused as well, before the system exists.
        assert_eq!(crate::registry::system_create(&registry, None, &cluster.id, "New", "new1", &[], "alice.example", &|_, _, _, _| {}).unwrap_err().code, "registry_scope_required");
    }

    #[test]
    fn the_existing_retirement_unlinks_a_context_of_a_cluster_and_audits_as_a_way_in() {
        use partnerit_feed::partnerit_kb::{BindingInput, Kb};
        use partnerit_feed::partnerit_systems::{ClusterEvidence, Registry};
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let cluster = registry.create_cluster(&ClusterEvidence::new("https://api.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "prod-eu", None).unwrap();
        let core = "ops@ws.example.test (core-00000000000000000000000000000007)";
        kb.record_binding(&cluster.id, &BindingInput { protocol: "k8s".into(), core: core.into(), config: "~/.kube/config".into(), name: "prod".into(), server: Some("https://api.example.test:6443".into()), state: Some("ok".into()), command: "kubectl --context <context> version".into(), ..BindingInput::default() }, None).unwrap();
        let entry = kb.access_entries(&cluster.id, &[], false).into_iter().find(|e| e.protocol == "k8s").unwrap();
        let e = crate::access::retire(&registry, &kb, "alice.example", &cluster.id, "k8s", &entry.id).unwrap();
        assert!(e.entry.retired && kb.access_entries(&cluster.id, &[], false).iter().all(|e| e.protocol != "k8s"));
        assert_eq!(crate::access::retire(&registry, &kb, "alice.example", &cluster.id, "k8s", "no-such").unwrap_err().code, "kb_access_unknown_entry");
    }

    #[test]
    fn the_codes_of_the_registry_and_of_the_persons_commands_pass_through() {
        use partnerit_kb_tools::person::PersonError as P;
        assert_eq!(person_error(P::Code("target_scope_required", serde_json::Value::Null)).code, "target_scope_required");
        assert_eq!(person_error(P::Registry(partnerit_feed::partnerit_systems::Error::UnknownSystem("x".into()))).code, "registry_unknown_system");
        assert_eq!(person_error(P::Registry(partnerit_feed::partnerit_systems::Error::UnknownHost("x".into()))).code, "registry_unknown_host");
    }
}
