//! The incidents inbox (work package 5.5): the list of the secret incidents of this device with their state, and the
//! user's decision on an open one.
//!
//! The data is the incident store of `partnerit-secrets` (`<data directory>/incidents/<device id>.json`), which the incident
//! routes of the SSH tools and the hooks fill through the sink chain (queue first, then the store with its audit
//! record). An incident never holds the secret, so there is nothing here to hide and nothing the page could show of it:
//! the rule, the route, the position of the marker in the redacted text, what the secret reached.
//!
//! A decision (Confirm or Dismiss) goes through [`decide`] in this order: the store applies it once, by the logged-in
//! user, to an open incident only; the decision is put into the queue for the server (`QueueSink::record_state`);
//! the audit log gets `incident_confirmed` or `incident_dismissed` (the user, the incident's identifier and rule); the page
//! is told. If the queue refuses the item, the decision stands locally and the synchronisation status says so.
//!
//! The `incidents` event carries only counts (`open`, `total`) and a revision; the page asks for the list again while
//! the view is open.

use crate::error::ApiError;
use crate::services::Services;
use partnerit_audit::{Context, Event};
use partnerit_secrets::{DecideError, Decision, Incident, IncidentStore, Origin, Route, StateKind};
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
}

pub fn counts(store: &IncidentStore) -> Counts {
    Counts { open: store.open_count(), total: store.len(), revision: REVISION.load(Ordering::SeqCst) }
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
        _ => {}
    }
    if let Origin::Hook { cli, .. } = &i.location.origin {
        match cli.as_str() {
            "claude" => return Some("claude"),
            "copilot" => return Some("copilot"),
            "codex" => return Some("codex"),
            "opencode" => return Some("opencode"),
            "pi" => return Some("pi"),
            _ => {}
        }
    }
    i.who.conversation.as_ref().and_then(|c| launch_cli(c.as_str()))
}

fn rows(store: &IncidentStore, only: Option<StateKind>, launch_cli: impl Fn(&str) -> Option<&'static str>) -> Vec<IncidentRow> {
    store.list(only).into_iter().map(|incident| IncidentRow { cli: cli_of(&incident, &launch_cli), incident }).collect()
}

/// The decision on one incident, for the tests of this module and the commands.
pub fn decide(services: &Services, id: &str, decision: Decision) -> Result<IncidentRow, ApiError> {
    let r = services.require_login()?;
    let user = services.user_label();
    let store = r.incident_store();
    let incident = store.decide(id, decision, &user, OffsetDateTime::now_utc()).map_err(|e| match e {
        DecideError::NotFound => ApiError::new("incident_not_found"),
        DecideError::State(_) => ApiError::new("incident_decided"),
    })?;
    if let Some(sync) = r.sync_run() {
        // A failure is counted by the sink and shown in the synchronisation status.
        let _ = sync.sink.record_state(&incident.id, &incident.state);
    }
    let kind = match decision {
        Decision::Confirm => "incident_confirmed",
        Decision::Dismiss => "incident_dismissed",
    };
    let ctx = Context {
        user_id: Some(user.clone()),
        conversation: None,
        system_id: incident.where_.system.clone(),
        host_id: incident.where_.host.clone(),
        session_key: incident.where_.session.clone(),
    };
    let data = json!({ "incident_id": incident.id, "rule": incident.rule, "route": incident.route, "by": user });
    let _ = r.audit().append(&ctx, Event::Unknown { kind: kind.into(), data });
    emit(&**services.ui(), store);
    Ok(IncidentRow { cli: cli_of(&incident, |c| r.launch_cli(c)), incident })
}

/// The incidents, newest first; `open` only those waiting for a decision.
pub fn incidents_list(services: &Arc<Services>, filter: Option<Filter>) -> Result<IncidentsList, ApiError> {
    let r = services.require_login()?;
    let store = r.incident_store();
    let only = (filter.unwrap_or(Filter::All) == Filter::Open).then_some(StateKind::Open);
    Ok(IncidentsList { counts: counts(store), incidents: rows(store, only, |c| r.launch_cli(c)) })
}

/// The open incidents and the total, for the button (the page reads them once, then follows `incidents`).
pub fn incidents_counts(services: &Arc<Services>) -> Result<Counts, ApiError> {
    let r = services.require_login()?;
    Ok(counts(r.incident_store()))
}

/// The user confirms that a real secret leaked.
pub fn incident_confirm(services: &Arc<Services>, id: String) -> Result<IncidentRow, ApiError> {
    decide(&services, &id, Decision::Confirm)
}

/// The user says the incident is not a leak.
pub fn incident_dismiss(services: &Arc<Services>, id: String) -> Result<IncidentRow, ApiError> {
    decide(&services, &id, Decision::Dismiss)
}
