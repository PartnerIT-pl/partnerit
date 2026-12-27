//! What a person does with clusters and cloud accounts in the window (job-iwj4.13): see them, link a context or a profile,
//! place a record in a system with a scope, mark it production, check and collect it, and delete it. The commands of the
//! window (`partnerit-services`, `registry_targets.rs`) call these functions; the contract of the commands is in its
//! header, and this module holds the logic and the shapes of the answers. No agent tool calls any of it.
//!
//! # Rules
//!
//! - **Listing contacts nothing.** [`KnowledgeLayer::targets_view`] reads what the layer holds, after the offline discovery
//!   of the files that changed (`kubectl config view` with named fields, and the AWS configuration file). No cluster and no
//!   account is asked.
//! - **Contact happens on the person's action only**: linking, checking and collecting. Each of them is audited by the
//!   layer already (`kb_local_command` per program, `kb_cluster_linked`, `kb_account_linked`).
//! - **A scope is always said.** An empty scope means the whole record, so a placement without a scope needs
//!   `whole: true` and a scope together with `whole: true` is refused: the whole record is never given by an omission.
//!   Nothing is half done: the system, the scope and the record are checked before anything is contacted or written.
//! - **A suggestion has no effect.** The mark "production" that PartnerIT suggested from a name is shown as `suggested`;
//!   only the person's confirmation ([`KnowledgeLayer::set_production_by_person`]) makes it count.
//! - **Names from files are data.** Every string that came from a file or a cluster passes the secret check before it is
//!   shown. No content of a kubeconfig or an AWS file, no token and no key is read, kept or shown.
//!
//! # Audit
//!
//! The kinds this module writes (`user_id` is the person; `host_id` the record, `system_id` the system):
//! `target_placed`, `target_scope_set`, `target_unplaced`, `target_production_set` and `target_deleted`. `data` holds
//! names, namespaces, regions and tag keys, never the content of notes or facts.

use std::collections::BTreeMap;

use partnerit_audit::{Context, Event};
use partnerit_beads::{Filter, IssueUpdate};
use partnerit_kb::Target;
use partnerit_systems::{Host, PlacementScope, ProductionMark, Provider, RecordKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::aws::{LinkedProfile, ProfileView};
use crate::aws_check::{AccountReport, AccountRequest, ClusterAccount, ProfileCheck, ProfileLink};
use crate::collect::Refusal;
use crate::kube::{Asker, ContextView, FileProblem, LinkedContext};
use crate::kube_check::{ClusterReport, ClusterRequest, ContextCheck, Decision, LinkRequest, Undecided};
use crate::layer::{clean, KnowledgeLayer};
use crate::settings::SettingsTarget;
use crate::targets::label_of;

pub const PLACED_KIND: &str = "target_placed";
pub const SCOPE_SET_KIND: &str = "target_scope_set";
pub const UNPLACED_KIND: &str = "target_unplaced";
pub const PRODUCTION_SET_KIND: &str = "target_production_set";
pub const DELETED_KIND: &str = "target_deleted";

/// Most records and contexts a view lists; a person has a handful, and an unbounded list would be a hostile file's way into the
/// window. The profiles have the bound of what is read (2000 of each cloud): one login can see hundreds of subscriptions, and
/// the person must be able to choose any of them.
const LISTED: usize = 200;

// ---- errors

/// Why a command of the person did nothing.
#[derive(Debug)]
pub enum PersonError {
    /// A contact or a link was refused; nothing was recorded.
    Refused(Refusal),
    /// The registry refused.
    Registry(partnerit_systems::Error),
    /// The window's own code, with its data.
    Code(&'static str, Value),
}

impl From<partnerit_systems::Error> for PersonError {
    fn from(e: partnerit_systems::Error) -> Self {
        match scope_refusal(&e) {
            Some(refusal) => refusal,
            None => PersonError::Registry(e),
        }
    }
}

/// The JSON key of the scope field that a registry refusal is about (`namespaces`, `regions`, `tags`, `resource_groups`), when it is one.
fn scope_field(what: &str) -> Option<&'static str> {
    match what {
        "namespace" => Some("namespaces"),
        "region" => Some("regions"),
        "tag" => Some("tags"),
        "resource_groups" => Some("resource_groups"),
        _ => None,
    }
}

/// A refusal of a scope as the window's code `target_scope_invalid`; `data.field` names the field when one is to blame, and the
/// message never repeats a value.
fn scope_refusal(e: &partnerit_systems::Error) -> Option<PersonError> {
    let partnerit_systems::Error::Invalid { what, .. } = e else { return None };
    let field = scope_field(what);
    if field.is_none() && *what != "scope" {
        return None;
    }
    Some(PersonError::Code("target_scope_invalid", match field {
        Some(f) => json!({"detail": e.to_string(), "field": f}),
        None => json!({"detail": e.to_string()}),
    }))
}

impl From<Refusal> for PersonError {
    fn from(r: Refusal) -> Self {
        PersonError::Refused(r)
    }
}

fn code(c: &'static str) -> PersonError {
    PersonError::Code(c, Value::Null)
}

type Done<T> = Result<T, PersonError>;

// ---- the shapes of the answers

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemRef {
    pub id: String,
    pub name: String,
    pub prefix: String,
}

/// One placement of a record: the system, its part, and the marks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlacementView {
    pub system: SystemRef,
    /// Of a cluster. Empty with `whole`.
    pub namespaces: Vec<String>,
    /// Of an account.
    pub regions: Vec<String>,
    /// Of an Azure subscription.
    pub resource_groups: Vec<String>,
    pub tags: BTreeMap<String, String>,
    /// The system has the whole record.
    pub whole: bool,
    /// The mark of this placement: `suggested` has no effect, `confirmed` is the person's.
    pub production: Option<ProductionMark>,
    /// Whether a confirmed mark of the record or of this placement counts here (what the guards use).
    pub counts_as_production: bool,
}

/// How this core reaches the record: a context of a cluster or a profile of an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Way {
    /// The id of the access entry; what `kb_access_retire` (unlinking) and `registry_target_check` name.
    pub binding: String,
    /// The configuration file, as stored (`~/.kube/config`).
    pub config: String,
    /// A cluster: the context. A name that is not shown as it is (a secret) is replaced by its marker.
    pub context: Option<String>,
    pub server: Option<String>,
    /// An account: the profile, its region and how it logs in (`sso`, `role`, `instance`, `static`, `process`, `unknown`).
    pub profile: Option<String>,
    pub region: Option<String>,
    pub login: Option<String>,
    /// For an expired login of an SSO profile: what the person runs. PartnerIT never starts it.
    pub login_command: Option<String>,
    /// How a command for it starts (`kubectl --context prod`, `aws --profile shop --region eu-central-1`).
    pub command: String,
    /// `ok`, `login_expired`, `unreachable`, `moved`, `ambiguous`, `needs_person`, `tool_missing`, `failed`; `None`: no check
    /// has run.
    pub state: Option<String>,
    /// The state in a few words for styling: see [`meaning`].
    pub meaning: &'static str,
    /// The last check (UTC, RFC 3339).
    pub verified_at: Option<String>,
    pub identity: Option<String>,
    pub rights: Option<String>,
    pub client_version: Option<String>,
}

/// A binding whose context or profile is no longer in its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoneWay {
    pub binding: String,
    pub config: String,
    pub context: Option<String>,
    pub profile: Option<String>,
}

/// How another core reaches the record (a fact the synchronisation brought).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherWay {
    /// `<account>@<computer> (<instance>)`.
    pub core: String,
    pub config: Option<String>,
    pub context: Option<String>,
    pub profile: Option<String>,
    pub region: Option<String>,
    pub state: Option<String>,
    pub meaning: &'static str,
    pub verified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReachView {
    pub instance: String,
    pub host: String,
    pub account: String,
    pub last_connected: String,
    pub this_core: bool,
}

/// What a collector found last, from the knowledge base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunView {
    pub collector: String,
    pub collected_at: String,
    pub complete: bool,
    pub reported: usize,
}

/// The last collection as far as it is known: the runs of each collector (kept), and the report of the last collection that
/// this core ran since it started, with every command (not kept).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LastCollection {
    pub runs: Vec<RunView>,
    /// The newest `collected_at` of the runs.
    pub at: Option<String>,
    /// `ClusterReport` or `AccountReport` as the collection returned it.
    pub report: Option<Value>,
    /// When it ran, and who asked: `person` or `agent`.
    pub reported_at: Option<String>,
    pub reported_by: Option<&'static str>,
}

/// The account of an EKS cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EksAccount {
    pub record: String,
    pub account: String,
    pub cluster: String,
    pub region: String,
    /// `eks`, `aks` or `gke`.
    pub service: &'static str,
}

/// One cluster or cloud account of the registry.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetRow {
    pub record_id: String,
    pub short_id: String,
    pub kind: RecordKind,
    /// `aws`, `azure`, `gcp`, or none for a cluster of one's own.
    pub provider: Option<&'static str>,
    pub label: String,
    /// False while the account of the context may not read the cluster's identity: the record is known by its address only.
    pub identity_confirmed: bool,
    /// The addresses of the API server of a cluster.
    pub addresses: Vec<String>,
    /// The cloud account of an EKS cluster, once an account that lists it was collected.
    pub account: Option<EksAccount>,
    /// The mark of the whole record.
    pub production: Option<ProductionMark>,
    pub counts_as_production: bool,
    pub systems: Vec<PlacementView>,
    /// The contexts or profiles of this core that reach the record. Empty: only other cores reach it.
    pub ways: Vec<Way>,
    pub gone_ways: Vec<GoneWay>,
    pub other_cores: Vec<OtherWay>,
    /// The web pages recorded behind a tunnel into the record, for the list of its ways in (job-x4mf). The commands of a
    /// host's ways in (`kb_access_set`, `kb_access_confirm`, `kb_access_retire`) change them, with the record's id.
    pub web_entries: Vec<partnerit_kb::AccessEntry>,
    pub reachable_from: Vec<ReachView>,
    /// The person switched the collection of this record off (`kb_settings_set`).
    pub collection_disabled: bool,
    pub last_collection: LastCollection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreeContext {
    pub config: String,
    pub context: String,
    pub namespace: Option<String>,
    pub server: Option<String>,
    /// The current context of its file. No command relies on it.
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreeProfile {
    /// `aws`, `azure` or `gcp`.
    pub provider: &'static str,
    pub config: String,
    /// For Azure the id of the subscription, and `label` its name; for Google Cloud the id of the project, and `label` the gcloud configuration that names it.
    pub profile: String,
    pub label: Option<String>,
    pub region: Option<String>,
    pub login: &'static str,
    /// The account the file says it reaches, when it says it.
    pub account: Option<String>,
    pub role: Option<String>,
    /// Its file says that it cannot be used now (an Azure subscription).
    pub disabled: bool,
}

/// A file that could not be searched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileTrouble {
    /// `kubeconfig`, `aws`, `az` or `gcloud`.
    pub tool: &'static str,
    pub config: String,
    /// `tool_missing` or `unreadable`.
    pub state: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetsView {
    /// This core, `<account>@<computer> (<instance>)`; empty while it is not named.
    pub core: String,
    /// This core has a `kubectl` and its files; otherwise no cluster can be linked here.
    pub kube: bool,
    pub aws: bool,
    /// This core has an `az` and its profile file.
    pub azure: bool,
    /// This core has a `gcloud` and its configurations.
    pub gcp: bool,
    pub records: Vec<TargetRow>,
    pub records_total: usize,
    /// Contexts of this core that reach no cluster record.
    pub contexts_free: Vec<FreeContext>,
    /// All that were read, those that can be used before the disabled ones.
    pub profiles_free: Vec<FreeProfile>,
    pub problems: Vec<FileTrouble>,
    /// Contexts and profiles whose name cannot be used (control characters, or it looks like a secret).
    pub left_out: usize,
}

/// A scope as the window writes it: the part of the record, and an explicit `whole`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeInput {
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default)]
    pub regions: Vec<String>,
    /// Of an Azure subscription. Snake case like the scope the window reads (`PlacementView`), which is what it sends.
    #[serde(default, rename = "resource_groups")]
    pub resource_groups: Vec<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// The system gets the whole record. Without it an empty scope is refused.
    #[serde(default)]
    pub whole: bool,
}

impl ScopeInput {
    /// The scope the person means, or why not. `kind` says which parts a record may have.
    pub fn scope(&self, kind: RecordKind) -> Done<PlacementScope> {
        let scope = PlacementScope { namespaces: self.namespaces.clone(), regions: self.regions.clone(), tags: self.tags.clone(), resource_groups: self.resource_groups.clone() };
        match (scope.is_empty(), self.whole) {
            (true, false) => Err(code("target_scope_required")),
            (false, true) => Err(PersonError::Code("target_scope_invalid", json!({"detail": "a scope and the whole record together"}))),
            _ => scope.checked(kind).map(|_| scope).map_err(PersonError::from),
        }
    }
}

/// What the person decided about a cluster the registry could not tell.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "choice", rename_all = "snake_case")]
pub enum DecisionInput {
    /// It is this record: rebuilt, moved or restored. `recordId` is one of the records the question named.
    #[serde(rename_all = "camelCase")]
    Same { record_id: String },
    /// It is another cluster than the known ones.
    Another,
}

/// A context to link, as the window writes it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextLinkInput {
    pub context: String,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub system_id: Option<String>,
    #[serde(default)]
    pub scope: Option<ScopeInput>,
    #[serde(default)]
    pub decision: Option<DecisionInput>,
}

/// A profile to link.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileLinkInput {
    /// `aws` (the default), `azure` or `gcp`; for Azure `profile` is the id of a subscription, for Google Cloud the id of a project (or the name of a gcloud configuration that names one).
    #[serde(default)]
    pub provider: Option<String>,
    pub profile: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub system_id: Option<String>,
    #[serde(default)]
    pub scope: Option<ScopeInput>,
}

/// The answer of a link.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum LinkAnswer {
    Linked {
        record: TargetRow,
        /// The registry had no such record.
        created: bool,
        /// Clusters only: the check read the UID. Without it the identity is not confirmed.
        identified: bool,
        /// `placed` (the system has its part now), `already` (it was in the system; its scope is unchanged) or none asked.
        placement: Option<&'static str>,
    },
    /// Nothing was recorded. The same call with `decision` goes on.
    Undecided {
        /// `cluster_rebuilt` or `cluster_ambiguous`.
        refusal: String,
        context: String,
        config: Option<String>,
        details: Undecided,
        /// The records that may be this cluster, as the list shows them.
        records: Vec<TargetRow>,
    },
}

/// The answer of a live check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckAnswer {
    /// `checked`, `collection_disabled` (the person switched the collection off, so nothing was contacted), or `no_way_in`
    /// (no context or profile of this core reaches the record, or none left in its file).
    pub outcome: &'static str,
    pub contexts: Vec<ContextCheck>,
    pub profiles: Vec<ProfileCheck>,
    pub record: TargetRow,
}

/// What a person's collection did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CollectAnswer {
    /// `ClusterReport` or `AccountReport`.
    pub report: Value,
    pub record: TargetRow,
}

/// What the deletion of a cluster or an account would remove.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetDeleteInfo {
    pub record: TargetRow,
    /// The name to type.
    pub confirm_name: String,
    pub systems: Vec<SystemRef>,
    pub notes: usize,
    pub facts: usize,
    /// The contexts or profiles of every core that reach it (this core's and the others'): they are only forgotten, the files
    /// stay as they are.
    pub ways: usize,
    /// The issues tied to the record: they stay and lose the tie. `None`: an issue database could not be read.
    pub issues: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetDeleted {
    pub record: String,
    pub short_id: String,
    pub kind: RecordKind,
    pub systems: Vec<String>,
    pub removed: partnerit_kb::HostHoldings,
    pub issues_untied: usize,
    pub issues_failed: usize,
    pub problems: Vec<String>,
}

// ---- helpers

/// The state of a way in a few words, for styling: `usable`, `needs_login`, `needs_person`, `not_reached`, `tool_missing`,
/// `do_not_use` (moved or ambiguous: the cluster may be another one), `failed`, `not_checked`.
pub fn meaning(state: Option<&str>) -> &'static str {
    match state {
        None => "not_checked",
        Some("ok") => "usable",
        Some("login_expired") => "needs_login",
        Some("needs_person") => "needs_person",
        Some("unreachable") => "not_reached",
        Some("tool_missing") => "tool_missing",
        Some("moved" | "ambiguous") => "do_not_use",
        Some(_) => "failed",
    }
}

fn shown(s: &str) -> String {
    clean(s).chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn way_of_context(l: &LinkedContext) -> Way {
    Way {
        binding: l.binding.clone(),
        config: shown(&l.config),
        context: Some(shown(&l.context)),
        server: l.server.as_deref().map(shown),
        profile: None,
        region: None,
        login: None,
        login_command: None,
        command: shown(&l.command),
        state: l.state.clone(),
        meaning: meaning(l.state.as_deref()),
        verified_at: l.verified_at.clone(),
        identity: l.identity.as_deref().map(shown),
        rights: l.rights.as_deref().map(shown),
        client_version: l.client_version.as_deref().map(shown),
    }
}

fn way_of_profile(l: &LinkedProfile) -> Way {
    Way {
        binding: l.binding.clone(),
        config: shown(&l.config),
        context: None,
        server: None,
        profile: Some(shown(&l.profile)),
        region: l.region.clone(),
        login: l.login.clone(),
        login_command: l.login_command.as_deref().map(shown).filter(|_| l.state.as_deref() == Some("login_expired")),
        command: shown(&l.command),
        state: l.state.clone(),
        meaning: meaning(l.state.as_deref()),
        verified_at: l.verified_at.clone(),
        identity: l.identity.as_deref().map(shown),
        rights: None,
        client_version: None,
    }
}

impl KnowledgeLayer {
    fn system_ref(&self, id: &str) -> Option<SystemRef> {
        self.registry().system(id).map(|s| SystemRef { id: s.id, name: shown(&s.name), prefix: s.prefix })
    }

    fn placements_of(&self, h: &Host) -> Vec<PlacementView> {
        self.systems_of(h, &self.whole())
            .into_iter()
            .map(|s| {
                let scope = h.scope(&s.id);
                PlacementView {
                    namespaces: scope.namespaces.iter().map(|n| shown(n)).collect(),
                    regions: scope.regions.clone(),
                    resource_groups: scope.resource_groups.clone(),
                    tags: scope.tags.iter().map(|(k, v)| (shown(k), shown(v))).collect(),
                    whole: scope.is_empty(),
                    production: h.production_in.get(&s.id).copied(),
                    counts_as_production: h.is_production(Some(&s.id)),
                    system: SystemRef { id: s.id, name: shown(&s.name), prefix: s.prefix },
                }
            })
            .collect()
    }

    /// The row of one record, from memory.
    pub fn target_row(&self, h: &Host) -> TargetRow {
        let me = self.core.get().map(|c| c.instance.as_str());
        let mine = me.map(|i| format!("({i})"));
        let (ways, gone_ways) = match h.kind {
            RecordKind::Cluster => (
                self.linked_contexts_of(h).iter().map(way_of_context).collect::<Vec<_>>(),
                self.own_bindings(h, true).into_iter().filter_map(|e| e.binding.map(|b| GoneWay { binding: e.id, config: shown(&b.config.unwrap_or_default()), context: b.context.as_deref().map(shown), profile: None })).collect::<Vec<_>>(),
            ),
            RecordKind::CloudAccount => (
                self.linked_profiles_of(h).iter().map(way_of_profile).collect(),
                self.own_profile_bindings(h, true).into_iter().filter_map(|e| e.binding.map(|b| GoneWay { binding: e.id, config: shown(&b.config.unwrap_or_default()), context: None, profile: b.profile.as_deref().map(shown) })).collect(),
            ),
            RecordKind::Host => (Vec::new(), Vec::new()),
        };
        let (web_entries, bindings): (Vec<_>, Vec<_>) = self.kb.access_entries(&h.id, &h.systems, false).into_iter().partition(|e| e.protocol == "web");
        let other_cores = bindings
            .into_iter()
            .filter(|e| e.protocol == "k8s" || e.protocol == "cloud")
            .filter_map(|e| e.binding)
            .filter(|b| b.core.as_deref().is_some_and(|c| mine.as_deref().is_none_or(|m| !c.ends_with(m))))
            .map(|b| OtherWay {
                core: shown(b.core.as_deref().unwrap_or_default()),
                config: b.config.as_deref().map(shown),
                context: b.context.as_deref().map(shown),
                profile: b.profile.as_deref().map(shown),
                region: b.region.clone(),
                meaning: meaning(b.state.as_deref()),
                state: b.state,
                verified_at: b.verified_at,
            })
            .collect();
        let mut reach: Vec<ReachView> = h
            .reachable_from
            .iter()
            .map(|r| ReachView { instance: r.instance.clone(), host: shown(&r.host), account: shown(&r.account), last_connected: r.last_connected.clone(), this_core: Some(r.instance.as_str()) == me })
            .collect();
        reach.sort_by(|a, b| b.this_core.cmp(&a.this_core).then_with(|| b.last_connected.cmp(&a.last_connected)));
        let runs: Vec<RunView> = self.kb.runs(&h.id).into_iter().map(|r| RunView { collector: r.collector, collected_at: r.collected_at, complete: r.complete, reported: r.reported }).collect();
        let recent = self.last_collections.lock().unwrap_or_else(|p| p.into_inner()).get(&h.id).cloned();
        TargetRow {
            record_id: h.id.clone(),
            short_id: h.short_id(),
            kind: h.kind,
            provider: h.provider.map(|p| p.as_str()),
            label: label_of(h),
            identity_confirmed: !h.awaits_identity(),
            addresses: h.addresses.iter().map(|a| shown(&a.address)).collect(),
            account: (h.kind == RecordKind::Cluster).then(|| self.account_of_cluster(h)).flatten().map(|ClusterAccount { record, account, cluster, region, service }| EksAccount { record, account, cluster: shown(&cluster), region, service }),
            production: h.production,
            counts_as_production: h.is_production(None),
            systems: self.placements_of(h),
            ways,
            gone_ways,
            other_cores,
            web_entries,
            reachable_from: reach,
            collection_disabled: self.settings.switches(&h.id, None).collection_disabled,
            last_collection: LastCollection { at: runs.iter().map(|r| r.collected_at.clone()).max(), runs, report: recent.as_ref().map(|r| r.report.clone()), reported_at: recent.as_ref().map(|r| r.at.clone()), reported_by: recent.map(|r| r.by) },
        }
    }

    fn targets_of_kind(&self) -> Vec<Host> {
        let mut all: Vec<Host> = self.registry().hosts().into_iter().filter(|h| !h.is_host()).collect();
        all.sort_by_key(|h| (h.kind == RecordKind::CloudAccount, label_of(h), h.id.clone()));
        all
    }

    /// The clusters and accounts of the registry, those this core reaches and those that only other cores reach, with the
    /// contexts and profiles that reach none. `discover` reads the files that changed first (no cluster is contacted); without
    /// it only what the layer holds is shown.
    pub async fn targets_view(&self, discover: bool) -> TargetsView {
        let (kube, aws, azure, gcp) = (self.has_kube(), self.has_aws(), self.has_azure(), self.has_gcp());
        let contexts = if discover && kube { self.discover_contexts(Asker::Person).await } else { self.contexts() };
        let profiles = if discover && (aws || azure || gcp) { self.discover_profiles(Asker::Person).await } else { self.profiles() };
        let all = self.targets_of_kind();
        // The person sees the disabled ones too, after those that can be used.
        let mut free: Vec<&ProfileView> = profiles.profiles.iter().filter(|p| p.record.is_none()).collect();
        free.sort_by_key(|p| p.disabled);
        let mut problems: Vec<FileTrouble> = contexts.problems.iter().map(|p: &FileProblem| FileTrouble { tool: "kubeconfig", config: shown(&p.config), state: p.state }).collect();
        problems.extend(profiles.problems.iter().map(|p| FileTrouble { tool: if p.config.ends_with("azureProfile.json") { "az" } else if p.config.ends_with("configurations") { "gcloud" } else { "aws" }, config: shown(&p.config), state: p.state }));
        TargetsView {
            core: self.core_label().0,
            kube,
            aws,
            azure,
            gcp,
            records_total: all.len(),
            records: all.iter().take(LISTED).map(|h| self.target_row(h)).collect(),
            contexts_free: contexts.contexts.iter().filter(|c: &&ContextView| c.record.is_none()).take(LISTED).map(|c| FreeContext { config: shown(&c.config), context: shown(&c.context), namespace: c.namespace.as_deref().map(shown), server: c.server.as_deref().map(shown), current: c.current }).collect(),
            profiles_free: free.iter().map(|p| FreeProfile { provider: p.provider, config: shown(&p.config), profile: shown(&p.profile), label: p.label.as_deref().map(shown), region: p.region.clone(), login: p.login, account: p.account.clone(), role: p.role.as_deref().map(shown), disabled: p.disabled }).collect(),
            problems,
            left_out: contexts.left_out + profiles.left_out,
        }
    }

    fn target(&self, id: &str, kinds: &[RecordKind]) -> Done<Host> {
        let h = self.registry().host(id).ok_or_else(|| PersonError::Registry(partnerit_systems::Error::UnknownHost(id.to_string())))?;
        if !kinds.contains(&h.kind) {
            return Err(PersonError::Code("registry_not_a_target", json!({"detail": format!("{} is a {}", h.short_id(), h.kind.label())})));
        }
        Ok(h)
    }

    fn row_of(&self, id: &str) -> Done<TargetRow> {
        Ok(self.target_row(&self.target(id, &[RecordKind::Cluster, RecordKind::CloudAccount])?))
    }

    /// The audit record of a change of the person.
    fn audit_person(&self, by: &str, kind: &str, system: Option<&str>, record: &str, data: Value) {
        let ctx = Context { user_id: Some(by.to_string()), system_id: system.map(str::to_string), host_id: Some(record.to_string()), ..Context::default() };
        if let Err(e) = self.audit.append(&ctx, Event::Unknown { kind: kind.into(), data }) {
            eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
        }
    }

    fn after_placement(&self, record: &str) {
        if let Some(h) = self.registry().host(record) {
            self.sync_placement(&h);
            self.write_documents(&h);
        }
    }

    /// Checks the system and the scope of a placement before anything is contacted or written.
    fn wanted_placement(&self, system: &Option<String>, scope: &Option<ScopeInput>, kind: RecordKind) -> Done<Option<(String, PlacementScope)>> {
        match (system, scope) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(PersonError::Code("target_scope_invalid", json!({"detail": "a scope needs a system"}))),
            (Some(s), scope) => {
                if self.registry().system(s).is_none() {
                    return Err(PersonError::Registry(partnerit_systems::Error::UnknownSystem(s.clone())));
                }
                let scope = scope.as_ref().ok_or_else(|| code("target_scope_required"))?.scope(kind)?;
                Ok(Some((s.clone(), scope)))
            }
        }
    }

    fn place_checked(&self, by: &str, record: &str, system: &str, scope: &PlacementScope) -> Done<&'static str> {
        if self.registry().place(record, system, scope)? {
            self.after_placement(record);
            self.audit_person(by, PLACED_KIND, Some(system), record, json!({"namespaces": scope.namespaces, "regions": scope.regions, "resource_groups": scope.resource_groups, "tags": scope.tags.keys().collect::<Vec<_>>(), "whole": scope.is_empty()}));
            Ok("placed")
        } else {
            Ok("already")
        }
    }

    // ---- linking

    /// A binding the person retired (`kb_access_retire`) and now links again is a way in again: the person's mark `retired` is
    /// taken back for the binding of this core with this context or profile. Only a link by the person does this.
    fn revive_retired(&self, by: &str, record: &Host, protocol: &str, same: impl Fn(&partnerit_kb::AccessBinding) -> bool) {
        let mine = self.core.get().map(|c| format!("({})", c.instance));
        for e in self.kb.access_entries(&record.id, &record.systems, true).into_iter().filter(|e| e.protocol == protocol && e.retired) {
            let ours = e.binding.as_ref().is_some_and(|b| mine.as_ref().is_some_and(|m| b.core.as_deref().is_some_and(|c| c.ends_with(m.as_str()))) && same(b));
            if ours {
                let input = partnerit_kb::PersonFactInput { key: partnerit_kb::AccessKey::key(protocol, &e.id, "retired"), value: partnerit_kb::Value::Bool(false), basis: "linked again in the Systems view".into(), label: by.to_string() };
                if let Err(e) = self.kb.add_person_fact(&record.id, &input) {
                    eprintln!("[PartnerIT] the way in of the record {} could not be brought back: {e}", record.short_id());
                }
            }
        }
    }

    /// Links a context of this core to the cluster it reaches, by the person. Contacts the cluster. With `system_id` and a
    /// scope the cluster is placed afterwards. A cluster the registry cannot tell is [`LinkAnswer::Undecided`], and nothing
    /// was recorded; the same call with a decision goes on.
    pub async fn link_context_by_person(&self, by: &str, input: &ContextLinkInput) -> Done<LinkAnswer> {
        let wanted = self.wanted_placement(&input.system_id, &input.scope, RecordKind::Cluster)?;
        let decision = match &input.decision {
            None => None,
            Some(DecisionInput::Another) => Some(Decision::Another),
            Some(DecisionInput::Same { record_id }) => {
                self.target(record_id, &[RecordKind::Cluster])?;
                Some(Decision::Same(record_id.as_str()))
            }
        };
        let req = LinkRequest { context: &input.context, config: input.config.as_deref(), name: input.name.as_deref().map(str::trim).filter(|n| !n.is_empty()), provider: None, adder: None, decision };
        let linked = match self.link_context(Asker::Person, &req).await {
            Ok(l) => l,
            Err(r) => match r.undecided.clone() {
                Some(details) => {
                    let records = details.records.iter().filter_map(|id| self.registry().host(id)).map(|h| self.target_row(&h)).collect();
                    return Ok(LinkAnswer::Undecided { refusal: r.code, context: shown(&input.context), config: input.config.as_deref().map(shown), details, records });
                }
                None => return Err(r.into()),
            },
        };
        if linked.context.is_none() {
            let same_file = |b: &partnerit_kb::AccessBinding| input.config.as_deref().is_none_or(|w| b.config.as_deref().is_some_and(|c| c == w || (self.config_path(w).is_some() && self.config_path(w) == self.config_path(c))));
            self.revive_retired(by, &linked.record, "k8s", |b| b.context.as_deref() == Some(input.context.as_str()) && same_file(b));
        }
        let placement = match &wanted {
            Some((system, scope)) => Some(self.place_checked(by, &linked.record.id, system, scope)?),
            None => None,
        };
        let record = self.registry().host(&linked.record.id).unwrap_or(linked.record);
        Ok(LinkAnswer::Linked { record: self.target_row(&record), created: linked.created, identified: linked.identified, placement })
    }

    /// Links a profile of this core to the account it reaches, by the person. Contacts AWS.
    pub async fn link_profile_by_person(&self, by: &str, input: &ProfileLinkInput) -> Done<LinkAnswer> {
        let wanted = self.wanted_placement(&input.system_id, &input.scope, RecordKind::CloudAccount)?;
        let provider = match input.provider.as_deref() {
            None | Some("aws") => None,
            Some("azure") => Some(Provider::Azure),
            Some("gcp") => Some(Provider::Gcp),
            Some(_) => return Err(code("bad_provider")),
        };
        let req = ProfileLink { provider, profile: &input.profile, region: input.region.as_deref(), name: input.name.as_deref().map(str::trim).filter(|n| !n.is_empty()), adder: None };
        let linked = self.link_profile(Asker::Person, &req).await?;
        if linked.profile.is_none() {
            self.revive_retired(by, &linked.record, "cloud", |b| b.profile.as_deref() == Some(input.profile.as_str()));
        }
        let placement = match &wanted {
            Some((system, scope)) => Some(self.place_checked(by, &linked.record.id, system, scope)?),
            None => None,
        };
        let record = self.registry().host(&linked.record.id).unwrap_or(linked.record);
        Ok(LinkAnswer::Linked { record: self.target_row(&record), created: linked.created, identified: true, placement })
    }

    // ---- placing

    /// Places a record in a system with a scope. A record that is in the system already is refused: the scope is replaced
    /// with [`KnowledgeLayer::set_scope_by_person`].
    pub fn place_by_person(&self, by: &str, record: &str, system: &str, scope: &ScopeInput) -> Done<TargetRow> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        if self.registry().system(system).is_none() {
            return Err(PersonError::Registry(partnerit_systems::Error::UnknownSystem(system.to_string())));
        }
        let scope = scope.scope(h.kind)?;
        if h.systems.iter().any(|s| s == system) {
            return Err(code("target_already_placed"));
        }
        self.place_checked(by, &h.id, system, &scope)?;
        self.row_of(&h.id)
    }

    /// Replaces the scope of a placement, also with a narrower one. Only the person does this.
    pub fn set_scope_by_person(&self, by: &str, record: &str, system: &str, scope: &ScopeInput) -> Done<TargetRow> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        let scope = scope.scope(h.kind)?;
        if self.registry().system(system).is_none() {
            return Err(PersonError::Registry(partnerit_systems::Error::UnknownSystem(system.to_string())));
        }
        if !h.systems.iter().any(|s| s == system) {
            return Err(code("target_not_placed"));
        }
        let before = h.scope(system);
        self.registry().set_scope(&h.id, system, &scope)?;
        if before != scope {
            self.after_placement(&h.id);
            let narrowed = before.is_empty() || before.namespaces.iter().any(|n| !scope.namespaces.contains(n)) || before.regions.iter().any(|n| !scope.regions.contains(n))
                || before.resource_groups.iter().any(|n| !scope.resource_groups.contains(n))
                || (before.resource_groups.is_empty() && !scope.resource_groups.is_empty());
            self.audit_person(
                by,
                SCOPE_SET_KIND,
                Some(system),
                &h.id,
                json!({
                    "namespaces": scope.namespaces, "regions": scope.regions, "resource_groups": scope.resource_groups, "tags": scope.tags.keys().collect::<Vec<_>>(), "whole": scope.is_empty(), "narrowed": narrowed,
                    "before": {"namespaces": before.namespaces, "regions": before.regions, "resource_groups": before.resource_groups, "tags": before.tags.keys().collect::<Vec<_>>(), "whole": before.is_empty()},
                }),
            );
        }
        self.row_of(&h.id)
    }

    /// Takes a record out of a system: its scope and the mark of the placement end with it. The record stays in its other systems.
    pub fn unplace_by_person(&self, by: &str, record: &str, system: &str) -> Done<TargetRow> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        if !h.systems.iter().any(|s| s == system) {
            return Err(code("target_not_placed"));
        }
        self.registry().unassign(&h.id, system)?;
        let catalog = self.catalog();
        if let Ok(t) = Target::system(system) {
            let _ = self.kb.write_document(&t, &catalog);
        }
        let _ = self.kb.write_document(&Target::Host(h.id.clone()), &catalog);
        self.audit_person(by, UNPLACED_KIND, Some(system), &h.id, json!({"name": label_of(&h)}));
        self.row_of(&h.id)
    }

    /// Sets (`production`) or removes the mark "production" of a record, or of its placement in `system`. Setting confirms a
    /// suggestion; removing takes away a mark and a suggestion, and a removed suggestion does not come back by itself.
    pub fn set_production_by_person(&self, by: &str, record: &str, system: Option<&str>, production: bool) -> Done<TargetRow> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        if system.is_some_and(|s| !h.systems.iter().any(|x| x == s)) {
            return Err(code("target_not_placed"));
        }
        let before = system.map_or(h.production, |s| h.production_in.get(s).copied());
        self.registry().set_production(&h.id, system, production)?;
        let after = production.then_some(ProductionMark::Confirmed);
        if before != after {
            self.write_documents(&h);
            self.audit_person(by, PRODUCTION_SET_KIND, system, &h.id, json!({"production": production, "was": before, "name": label_of(&h)}));
        }
        self.row_of(&h.id)
    }

    // ---- contact

    /// Checks the contexts or profiles of a record now, whatever the age of the last check: the one named by `binding`, or at
    /// most three. Contacts the record.
    pub async fn check_by_person(&self, record: &str, binding: Option<&str>) -> Done<CheckAnswer> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        let (mut contexts, mut profiles) = (Vec::new(), Vec::new());
        let outcome = if self.settings.effective(&h.id, &h.systems).switches.collection_disabled {
            "collection_disabled"
        } else if h.kind == RecordKind::Cluster {
            let ways: Vec<LinkedContext> = self.linked_contexts_of(&h).into_iter().filter(|l| binding.is_none_or(|b| l.binding == b)).take(3).collect();
            for l in &ways {
                contexts.extend(self.check_now(Asker::Person, &h, &l.config, &l.context).await);
            }
            if ways.is_empty() { "no_way_in" } else { "checked" }
        } else {
            let wanted: Option<String> = match binding {
                None => None,
                Some(b) => Some(self.linked_profiles_of(&h).into_iter().find(|l| l.binding == b).map(|l| l.profile).ok_or_else(|| code("target_no_such_way"))?),
            };
            profiles = self.check_profiles_now(Asker::Person, &h, wanted.as_deref()).await;
            if profiles.is_empty() { "no_way_in" } else { "checked" }
        };
        if binding.is_some() && outcome == "no_way_in" {
            return Err(code("target_no_such_way"));
        }
        Ok(CheckAnswer { outcome, contexts, profiles, record: self.row_of(&h.id)? })
    }

    /// Collects a record now: the check first, then the collectors, also what is younger than 24 hours. Contacts the record.
    /// `system` limits it to the namespaces, or the regions and tags, of one system. The report is kept as the last one.
    pub async fn collect_by_person(&self, record: &str, system: Option<&str>) -> Done<CollectAnswer> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        let report: Value = if h.kind == RecordKind::Cluster {
            let req = ClusterRequest { system: system.map(str::to_string), refresh: true, ..ClusterRequest::default() };
            let r: ClusterReport = self.collect_cluster(Asker::Person, &h.id, &req).await?;
            serde_json::to_value(&r).unwrap_or_default()
        } else {
            let req = AccountRequest { system: system.map(str::to_string), refresh: true, ..AccountRequest::default() };
            let r: AccountReport = self.collect_account(Asker::Person, &h.id, &req).await?;
            serde_json::to_value(&r).unwrap_or_default()
        };
        self.keep_collection(&h.id, "person", report.clone());
        Ok(CollectAnswer { report, record: self.row_of(&h.id)? })
    }

    /// Keeps the report of a collection as the last one of its record (until this core stops).
    pub(crate) fn keep_collection(&self, record: &str, by: &'static str, report: Value) {
        let at = partnerit_audit::format_rfc3339_millis(time::OffsetDateTime::now_utc());
        self.last_collections.lock().unwrap_or_else(|p| p.into_inner()).insert(record.to_string(), crate::layer::KeptCollection { at, by, report });
    }

    // ---- deleting

    /// The issues tied to the record in every issue database of this core, and how many databases could not be read.
    fn tied_issues(&self, record: &Host) -> (Vec<(partnerit_beads::Database, partnerit_beads::Issue)>, usize) {
        let filter = Filter { labels: vec![format!("host:{}", record.short_id())], all: true, ..Filter::default() };
        let (mut found, mut unread) = (Vec::new(), 0);
        for db in self.beads.as_ref().map(partnerit_beads::Beads::databases).unwrap_or_default() {
            match db.list(&filter) {
                Ok(list) => found.extend(list.into_iter().map(|i| (db.clone(), i))),
                Err(_) => unread += 1,
            }
        }
        (found, unread)
    }

    /// The name the person types to confirm a deletion: the record's label.
    fn confirm_name(h: &Host) -> String {
        h.shown_name().map(str::to_string).unwrap_or_else(|| h.short_id())
    }

    /// What deleting a cluster or an account would remove. Contacts nothing.
    pub fn delete_info_by_person(&self, record: &str) -> Done<TargetDeleteInfo> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        let held = self.kb.host_holdings(&h.id);
        let (issues, unread) = self.tied_issues(&h);
        Ok(TargetDeleteInfo {
            confirm_name: Self::confirm_name(&h),
            systems: h.systems.iter().filter_map(|s| self.system_ref(s)).collect(),
            notes: held.notes,
            facts: held.facts,
            ways: self.kb.access_entries(&h.id, &h.systems, false).iter().filter(|e| e.protocol == "k8s" || e.protocol == "cloud").count(),
            issues: (self.beads.is_some() && unread == 0).then_some(issues.len()),
            record: self.target_row(&h),
        })
    }

    /// Deletes a cluster or an account for good, after the person typed its name: the registry removes the record and its
    /// placements (the commit point; the synchronisation sends `host_unassigned` and `host_deleted`), then the knowledge, the
    /// collection settings, the documents of its systems and the label `host:<short id>` of its issues. A step that fails
    /// after the commit point is in `problems` and does not undo the deletion. The contexts and profiles stay in their
    /// files, which PartnerIT never changes.
    pub fn delete_by_person(&self, by: &str, record: &str, confirm: &str) -> Done<TargetDeleted> {
        let h = self.target(record, &[RecordKind::Cluster, RecordKind::CloudAccount])?;
        let name = Self::confirm_name(&h);
        if confirm.trim() != name {
            return Err(code("target_name_mismatch"));
        }
        let gone = self.registry().delete_target(&h.id, by)?.host;
        let mut problems = Vec::new();
        let mut removed = Default::default();
        match self.kb.delete_host(&gone.id) {
            Ok(held) => removed = held,
            Err(e) => problems.push(format!("the knowledge of the record could not be removed: {e}")),
        }
        if let Err(e) = self.settings.remove(&SettingsTarget::Host(gone.id.clone())) {
            problems.push(format!("the collection settings of the record could not be removed: {e}"));
        }
        self.last_collections.lock().unwrap_or_else(|p| p.into_inner()).remove(&gone.id);
        let catalog = self.catalog();
        for s in &gone.systems {
            if let Err(e) = Target::system(s).and_then(|t| self.kb.write_document(&t, &catalog)) {
                problems.push(format!("the document of a system could not be written again: {e}"));
            }
        }
        let (issues, unread) = self.tied_issues(&gone);
        if unread > 0 {
            problems.push(format!("{unread} issue database(s) could not be read; issues there may keep the label of the record"));
        }
        let label = format!("host:{}", gone.short_id());
        let (mut issues_untied, mut issues_failed) = (0, 0);
        for (db, issue) in &issues {
            match db.update(&issue.id, &IssueUpdate { remove_labels: vec![label.clone()], ..IssueUpdate::default() }) {
                Ok(_) => issues_untied += 1,
                Err(_) => issues_failed += 1,
            }
        }
        self.audit_person(
            by,
            DELETED_KIND,
            None,
            &gone.id,
            json!({"name": name, "kind": gone.kind, "systems": gone.systems.len(), "facts": removed.facts, "notes": removed.notes, "issues_untied": issues_untied, "issues_failed": issues_failed, "problems": problems.len()}),
        );
        Ok(TargetDeleted { record: gone.id.clone(), short_id: gone.short_id(), kind: gone.kind, systems: gone.systems, removed, issues_untied, issues_failed, problems })
    }
}
