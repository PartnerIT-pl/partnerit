//! The incidents inbox (work package 5.5): the list of the secret incidents of this device with their state, and the
//! user's decision on an open one.
//!
//! The data is the incident store of `partnerit-secrets` (`<data directory>/incidents/<device id>.json`), which the incident
//! routes of the SSH tools and the hooks fill through the sink chain (queue first, then the store with its audit
//! record). An incident never holds the secret: it has the rule, the route, the tool and what it worked on, the redacted
//! lines around the marker, what the secret reached.
//!
//! The person who decides has to know which password it is, so [`incident_evidence`] shows the original lines of one open
//! incident, with the place of the value in them (owner's decision, 2026-12-17). They are in the memory of this core only
//! (`partnerit_secrets::Evidence`) and go nowhere but into the answer to the window that asked: not into an event, a
//! notification, a log or the queue. The audit log gets `incident_evidence_shown` without any of the text, once per
//! incident. The dispatcher runs the command for the link of a window alone ([`crate::dispatch`]).
//!
//! A decision (Confirm or Dismiss) goes through [`decide`] in this order: the store applies it once, by the logged-in
//! user, to an open incident only; the decision is put into the queue for the server (`QueueSink::record_state`);
//! the audit log gets `incident_confirmed` or `incident_dismissed` (the user, the incident's identifier and rule); the page
//! is told. If the queue refuses the item, the decision stands locally and the synchronisation status says so.
//!
//! A decision is taken back with [`incident_reopen`], in the same order: the incident is open again, the queue gets the state
//! `open` with the person, and the audit log a second record, `incident_reopened`; the record of the decision stays. Who may
//! do it: whoever may decide, which is the person signed in to this core, also when somebody else decided. The decision of
//! a colleague is as open to correction as one's own, and the record names both. There is no time limit. An agent can do
//! neither. The server has no decisions of its own: it shows what this core sends, to those who may see the incident.
//!
//! "Not a leak" about a prompt that was blocked also lets its values pass in that conversation, and taking it back ends that
//! (`secret_prompts.rs`). When a prompt with an allowed value was sent, the incident says so in `sent_with_consent` (`{by, at}`), whatever
//! its state is.
//!
//! The `incidents` event carries only counts (`open`, `total`) and a revision; the page asks for the list again while
//! the view is open.

use crate::audit_view::FacetCache;
use crate::error::ApiError;
use crate::services::Services;
use crate::workspaces::Scope;
use partnerit_audit::{Context, Event};
use partnerit_credentials::Secret;
use partnerit_secrets::{DecideError, Decision, Gone, Incident, IncidentStore, Origin, Route, Span, State, StateKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use crate::ui::{self, UiPort};
use time::OffsetDateTime;

/// The event that tells the page the incidents changed.
pub const EVENT: &str = "incidents";

static REVISION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub open: usize,
    pub total: usize,
    /// Grows with every change, so the page can tell that the list is stale.
    pub revision: u64,
    /// The same numbers for every workspace, so that a badge can show that incidents wait elsewhere. Without a workspace
    /// filter (and in the event) they equal `open` and `total`.
    pub all: AllCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AllCounts {
    pub open: usize,
    pub total: usize,
}

pub fn counts(store: &IncidentStore) -> Counts {
    let (open, total) = (store.open_count(), store.len());
    Counts { open, total, revision: REVISION.load(Ordering::SeqCst), all: AllCounts { open, total } }
}

/// Whether an incident is in a workspace: its system or its host is in it, or its conversation was started in it. The session
/// tools write the host as its address (a web session as its origin), not as the registry's identifier, so the address counts.
fn in_scope(i: &Incident, scope: &Scope) -> bool {
    scope.holds(i.where_.system.as_deref(), i.where_.host.as_deref(), i.who.conversation.as_ref().map(|c| c.as_str()))
        || i.where_.host.as_deref().is_some_and(|h| scope.has_host_address(h))
}

/// The counts of the incidents in `scope`; `all` are those of every incident.
fn scoped_counts(store: &IncidentStore, scope: &Scope) -> Counts {
    let mine: Vec<Incident> = store.list(None).into_iter().filter(|i| in_scope(i, scope)).collect();
    let open = mine.iter().filter(|i| StateKind::of(&i.state) == StateKind::Open).count();
    Counts { open, total: mine.len(), ..counts(store) }
}

/// Tells the page that something changed.
pub fn emit(ui: &dyn UiPort, store: &IncidentStore) {
    REVISION.fetch_add(1, Ordering::SeqCst);
    ui::emit(ui, EVENT, counts(store));
}

/// An incident with the CLI of the agent, when it is known.
#[derive(Debug, Clone, Serialize)]
pub struct IncidentRow {
    #[serde(flatten)]
    pub incident: Incident,
    /// `claude`, `copilot` or `codex` when the agent's CLI is known: from the route, the hook, or the launch of the window.
    pub cli: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentsList {
    #[serde(flatten)]
    pub counts: Counts,
    pub incidents: Vec<IncidentRow>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    Open,
    All,
}

fn cli_of(i: &Incident, launch_cli: impl Fn(&str) -> Option<&'static str>) -> Option<&'static str> {
    match i.route {
        Route::ClaudeCodeTool => return Some("claude"),
        Route::CopilotTool => return Some("copilot"),
        Route::CodexTool => return Some("codex"),
        Route::OpenCodeTool => return Some("opencode"),
        Route::PiTool => return Some("pi"),
        Route::GrokTool => return Some("grok"),
        Route::AntigravityTool => return Some("antigravity"),
        _ => {}
    }
    if let Origin::Hook { cli, .. } = &i.location.origin {
        match cli.as_str() {
            "claude" => return Some("claude"),
            "copilot" => return Some("copilot"),
            "codex" => return Some("codex"),
            "opencode" => return Some("opencode"),
            "pi" => return Some("pi"),
            "grok" => return Some("grok"),
            "antigravity" => return Some("antigravity"),
            _ => {}
        }
    }
    i.who.conversation.as_ref().and_then(|c| launch_cli(c.as_str()))
}

fn rows(store: &IncidentStore, only: Option<StateKind>, scope: Option<&Scope>, launch_cli: impl Fn(&str) -> Option<&'static str>) -> Vec<IncidentRow> {
    store.list(only).into_iter().filter(|i| scope.is_none_or(|s| in_scope(i, s))).map(|incident| IncidentRow { cli: cli_of(&incident, &launch_cli), incident }).collect()
}

/// What the audit record of a decision is about.
fn audit_context(incident: &Incident, user: &str) -> Context {
    Context {
        user_id: Some(user.to_string()),
        conversation: None,
        system_id: incident.where_.system.clone(),
        host_id: incident.where_.host.clone(),
        session_key: incident.where_.session.clone(),
    }
}

fn refused(e: DecideError) -> ApiError {
    ApiError::new(match e {
        DecideError::NotFound => "incident_not_found",
        DecideError::State(_) => "incident_decided",
        DecideError::Changed => "incident_decision_changed",
    })
}

/// The decision on one incident, for the tests of this module and the commands.
pub fn decide(services: &Services, id: &str, decision: Decision) -> Result<IncidentRow, ApiError> {
    let r = services.require_login()?;
    let user = services.user_label();
    let store = r.incident_store();
    let incident = store.decide(id, decision, &user, OffsetDateTime::now_utc()).map_err(refused)?;
    if let Some(sync) = r.sync_run() {
        // A failure is counted by the sink and shown in the synchronisation status.
        let _ = sync.sink.record_state(&incident.id, &incident.state);
    }
    let kind = match decision {
        Decision::Confirm => "incident_confirmed",
        Decision::Dismiss => "incident_dismissed",
    };
    let data = json!({ "incident_id": incident.id, "rule": incident.rule, "route": incident.route, "by": user });
    let _ = r.audit().append(&audit_context(&incident, &user), Event::Unknown { kind: kind.into(), data });
    if decision == Decision::Dismiss {
        r.secret_prompts.dismissed(&incident, &user);
    }
    emit(&**services.ui(), store);
    Ok(IncidentRow { cli: cli_of(&incident, |c| r.launch_cli(c)), incident })
}

/// The answer of [`incident_evidence`]. The one type that writes the original text out; only that command makes it.
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EvidenceAnswer {
    Available {
        #[serde(serialize_with = "exposed")]
        excerpt: Secret,
        /// The value in `excerpt`, in UTF-16 code units (`excerpt.slice(start, end)`); `null` when the rule does not say which
        /// part is the secret.
        value: Option<Span>,
        /// `excerpt` holds only the beginning of the value.
        value_cut: bool,
        /// `excerpt` starts, or ends, inside a line.
        cut_start: bool,
        cut_end: bool,
        /// The line of the original output or command on which `excerpt` starts, from 1.
        first_line: u64,
    },
    Unavailable {
        reason: Gone,
    },
}

fn exposed<S: serde::Serializer>(s: &Secret, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(s.expose())
}

/// The original text of an open incident, for the person in the window (module documentation). Errors: `incident_not_found`.
pub fn incident_evidence(services: &Services, id: &str) -> Result<EvidenceAnswer, ApiError> {
    let r = services.require_login()?;
    let store = r.incident_store();
    let incident = store.get(id).ok_or_else(|| refused(DecideError::NotFound))?;
    let e = match store.evidence(id) {
        Ok(e) => e,
        Err(reason) => return Ok(EvidenceAnswer::Unavailable { reason }),
    };
    if !store.note_look(id, true) {
        let user = services.user_label();
        let data = json!({ "incident_id": incident.id, "rule": incident.rule, "route": incident.route, "by": user });
        if let Err(e) = r.audit().append(&audit_context(&incident, &user), Event::Unknown { kind: "incident_evidence_shown".into(), data }) {
            // The next look is recorded instead.
            store.note_look(id, false);
            eprintln!("[PartnerIT] the incident_evidence_shown record could not be written: {e}");
        }
    }
    Ok(EvidenceAnswer::Available {
        excerpt: Secret::new(e.expose()),
        value: e.value(),
        value_cut: e.value_cut(),
        cut_start: e.cut_start(),
        cut_end: e.cut_end(),
        first_line: e.first_line(),
    })
}

/// The incidents, newest first; `open` only those waiting for a decision. With a `workspace`, only those of that workspace and
/// the workspaces under it (`counts` are then its numbers, and `counts.all` those of every incident).
pub async fn incidents_list(services: &Arc<Services>, facets: &Arc<FacetCache>, filter: Option<Filter>, workspace: Option<String>) -> Result<IncidentsList, ApiError> {
    let scope = crate::workspaces::scope_for(services, facets, workspace.as_deref(), true).await?;
    let r = services.require_login()?;
    let store = r.incident_store();
    let only = (filter.unwrap_or(Filter::All) == Filter::Open).then_some(StateKind::Open);
    let counts = scope.as_deref().map_or_else(|| counts(store), |s| scoped_counts(store, s));
    Ok(IncidentsList { counts, incidents: rows(store, only, scope.as_deref(), |c| r.launch_cli(c)) })
}

/// The open incidents and the total, for the button (the page reads them once, then follows `incidents`). With a `workspace`,
/// the numbers of that workspace, and `all` those of every incident.
pub async fn incidents_counts(services: &Arc<Services>, facets: &Arc<FacetCache>, workspace: Option<String>) -> Result<Counts, ApiError> {
    let scope = crate::workspaces::scope_for(services, facets, workspace.as_deref(), true).await?;
    let r = services.require_login()?;
    let store = r.incident_store();
    Ok(scope.as_deref().map_or_else(|| counts(store), |s| scoped_counts(store, s)))
}

/// The user confirms that a real secret leaked.
pub fn incident_confirm(services: &Arc<Services>, id: String) -> Result<IncidentRow, ApiError> {
    decide(&services, &id, Decision::Confirm)
}

/// The user says the incident is not a leak.
pub fn incident_dismiss(services: &Arc<Services>, id: String) -> Result<IncidentRow, ApiError> {
    decide(&services, &id, Decision::Dismiss)
}

/// The user takes back the decision made at `decided_at` (`state.at` of the incident, as the page shows it). Errors:
/// `incident_not_found`, `incident_decision_changed` (taken back already, or decided again since).
pub fn incident_reopen(services: &Services, id: &str, decided_at: &str) -> Result<IncidentRow, ApiError> {
    let r = services.require_login()?;
    let user = services.user_label();
    let store = r.incident_store();
    let at = partnerit_audit::format_rfc3339_millis(OffsetDateTime::now_utc());
    let (incident, undone) = store.reopen(id, decided_at).map_err(refused)?;
    if let Some(sync) = r.sync_run() {
        // As for a decision: the sink counts a failure.
        let _ = sync.sink.record_reopened(&incident.id, &user, &at);
    }
    let mut data = reopened_data(&incident, &undone, &user);
    if r.secret_prompts.reopened(&incident) {
        data["prompt_allowance_ended"] = json!(true);
    }
    let _ = r.audit().append(&audit_context(&incident, &user), Event::Unknown { kind: "incident_reopened".into(), data });
    emit(&**services.ui(), store);
    Ok(IncidentRow { cli: cli_of(&incident, |c| r.launch_cli(c)), incident })
}

/// The data of `incident_reopened`: `undone` is the decision taken back (`{state, by, at}`).
fn reopened_data(incident: &Incident, undone: &State, by: &str) -> serde_json::Value {
    json!({ "incident_id": incident.id, "rule": incident.rule, "route": incident.route, "by": by, "undone": undone })
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_secrets::{IncidentSink, Occurrence, RedactionContext, Where, Who, REACH_UNKNOWN};
    use partnerit_systems::Registry;
    use std::collections::BTreeMap;

    fn incident(id: &str, system: Option<&str>, host: Option<&str>, conversation: Option<&str>) -> Incident {
        let r = RedactionContext::with_key([4; 32]).redact("line one\npassword=Fk9Q-EXAMPLE-ST\n");
        let o = Occurrence {
            id: id.into(),
            who: Who { user: Some("u".into()), conversation: conversation.map(|c| partnerit_identity::ConversationId::native(c).unwrap()) },
            where_: Where { system: system.map(str::to_string), host: host.map(str::to_string), session: None },
            at: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
            route: Route::ToolResult,
            origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "k".into() },
            field: Some("output".into()),
            reached: REACH_UNKNOWN,
        };
        Incident::from_hit(&r.hits[0], o)
    }

    #[test]
    fn a_workspace_counts_and_lists_its_incidents_and_all_counts_every_one() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let a = registry.create_workspace("A", None, "alice.example").unwrap();
        let sub = registry.create_workspace("Sub", Some(&a.id), "alice.example").unwrap();
        let b = registry.create_workspace("B", None, "alice.example").unwrap();
        let (s_sub, s_b) = (registry.create_system("Two", "two", &[], "alice.example").unwrap().id, registry.create_system("Three", "three", &[], "alice.example").unwrap().id);
        registry.set_system_workspace(&s_sub, Some(&sub.id)).unwrap();
        registry.set_system_workspace(&s_b, Some(&b.id)).unwrap();
        let store = IncidentStore::open(dir.path().join("incidents.json"), None).unwrap();
        store.record(incident("i-sub", Some(&s_sub), None, None));
        store.record(incident("i-b", Some(&s_b), None, None));
        store.record(incident("i-conv", None, None, Some("conv-a")));
        store.record(incident("i-none", None, None, None));
        // What the session tools write: the address of the host, without the port, or the origin of a page.
        registry.add_host_by_person("Sub-01.example.test", 2222, None, None, Some(&s_sub), "alice.example", false).unwrap();
        for (id, place) in [("i-ssh", "sub-01.example.test"), ("i-web", "https://sub-01.example.test:8006"), ("i-other", "other.example.test")] {
            store.record(incident(id, Some(place), Some(place), None));
        }
        store.decide("i-sub", Decision::Dismiss, "alice.example", OffsetDateTime::now_utc()).unwrap();
        let launches: BTreeMap<String, String> = [("conv-a".to_string(), a.id.clone())].into();

        let scope = Scope::build(&registry, &a.id, &launches);
        let ids: Vec<String> = rows(&store, None, Some(&scope), |_| None).into_iter().map(|r| r.incident.id).collect();
        assert_eq!(ids.iter().collect::<std::collections::BTreeSet<_>>(), ["i-conv", "i-ssh", "i-sub", "i-web"].iter().map(|s| s.to_string()).collect::<std::collections::BTreeSet<_>>().iter().collect(), "{ids:?}");
        let c = scoped_counts(&store, &scope);
        assert_eq!((c.open, c.total, c.all.open, c.all.total), (3, 4, 6, 7), "the badge can show that incidents wait elsewhere");
        let sub_only = scoped_counts(&store, &Scope::build(&registry, &sub.id, &launches));
        assert_eq!((sub_only.open, sub_only.total), (2, 3));
        let nothing = scoped_counts(&store, &Scope::build(&registry, "no-such", &launches));
        assert_eq!((nothing.open, nothing.total, nothing.all.total), (0, 0, 7));
        let open_only: Vec<String> = rows(&store, Some(StateKind::Open), Some(&scope), |_| None).into_iter().map(|r| r.incident.id).collect();
        assert!(!open_only.contains(&"i-sub".to_string()) && open_only.len() == 3, "{open_only:?}");
        assert_eq!(counts(&store).all.total, 7, "without a workspace all is the total");
    }
}
