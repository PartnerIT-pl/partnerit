//! Moving machines from one system to another in one step (window only; no agent has these commands).
//!
//! The person moves one or more hosts out of system A into system B, which may be made in the same step. What moves:
//!
//! - the hosts' placement: they leave A and join B in one registry write (a placement in a third system stays);
//! - the notes of each pair (host, A): always, there is no way to leave them behind; they keep their identifiers and
//!   become the notes of the pair (host, B);
//! - the issues of A that are about the moving hosts: an issue moves when it names at least one moving host (the label
//!   `host:<short id>`) and no host that stays in A, open or closed, with its text, comments, state, labels and the
//!   dependencies among the moved issues. It gets a new identifier with B's prefix; the old one leads to it (see
//!   `partnerit_beads`, former identifiers). An issue that names a host that stays remains in A; so does an issue that names
//!   no host (it is about the system as a whole). A dependency between a moved issue and one that stays is not carried
//!   over: both issues get a comment that says so. The one that stays names the moved issue by its old identifier; the moved
//!   one names nothing, because who reads B may not be allowed to see A. The window shows the person both identifiers.
//!
//! What stays with the host: its facts and runs (they are the host's own), the agents' facts, and its placement in any other
//! system. Nothing is migrated for databases that already exist: the move works on them as they are.
//!
//! # Commands
//!
//! - `host_move_preview {hostIds, from, to?, new?}` → `HostMovePreview`: what the move would do, nothing changes. `to` is the
//!   identifier of the target system; `new` is `{name, prefix, areas?, workspace?}` for a target made in the step. Exactly one of
//!   the two. `problems` lists the codes that would refuse the move (`can_move` is `problems.is_empty()`):
//!   `host_not_in_system`, `same_system`, `prefix_used` (the target's workspace has a system with the prefix, `data` in
//!   `prefix_used_by`), `prefix_unavailable` (an area or the general database has it), `id_taken` (an identifier the issues would
//!   get is used in the target).
//! - `host_move {hostIds, from, to?, new?}` → `{moved:{hosts, notes, issues:[{old, new}]}, to:SystemHead, created, document_error}`.
//!   Errors: `registry_*` of the registry (`registry_prefix_taken` with `held_by` for a prefix the target's workspace uses),
//!   `host_move_refused` (`data.problems`: the codes above), `host_move_failed` (`data.detail`; nothing changed or the move is
//!   finished at the next start, `data.unfinished`), `registry_unavailable`.
//!
//! # Order, interruption
//!
//! The move writes a journal first (`<data>/beads/moves/`), copies the issues to B (a database made for the step when B is
//! new), checks the copy, writes the former identifiers of A, switches the registry (the hosts), moves the notes, deletes
//! the issues from A and removes the journal. The writes to A and B wait meanwhile. A start of the core, or the next call, finishes a
//! move whose registry switch had happened and undoes one whose switch had not. When the registry refuses the switch, the
//! copy is removed again and nothing is half done.
//!
//! # The record
//!
//! One audit record `hosts_moved` with `{from, to, created, hosts:[short id], notes, issues:[[old, new]], staying}`: pairs of
//! identifiers, no titles, so the server can link the two sides later.

use std::sync::Arc;

use partnerit_beads::{Beads, MovePlan, MoveSteps, Target as BeadsTarget};
use partnerit_feed::partnerit_kb::{Kb, Target as KbTarget};
use partnerit_feed::partnerit_systems::{Host, MoveTarget, Registry, System};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ApiError;
use crate::registry::{head_of, SystemHead};
use crate::registry_person::{documents, note_change, with, Stores};
use crate::services::Running;
use crate::workspaces::Places;

const MOVED: &str = "hosts_moved";

/// The target of the move as the window sends it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct NewSystem {
    pub name: String,
    pub prefix: String,
    /// The new system's groups; absent: none.
    #[serde(default)]
    pub areas: Vec<String>,
    #[serde(default)]
    pub workspace: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Move {
    pub host_ids: Vec<String>,
    pub from: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default, rename = "new")]
    pub new_system: Option<NewSystem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostLine {
    pub host_id: String,
    pub short_id: String,
    pub name: Option<String>,
    pub notes: usize,
    /// The systems the host stays in besides A, by name.
    pub other_systems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueLine {
    pub id: String,
    pub title: String,
    pub status: String,
    /// The identifier in B; for an issue that stays, `None`.
    pub new_id: Option<String>,
    /// For an issue that stays: the hosts that keep it in A (short identifiers).
    pub staying_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentLine {
    pub terminal: String,
    pub cli: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostMovePreview {
    pub from: SystemHead,
    /// The target; for a system to be made, its name, prefix and workspace with no identifier yet.
    pub to_name: String,
    pub to_prefix: String,
    pub to_id: Option<String>,
    pub to_exists: bool,
    pub hosts: Vec<HostLine>,
    pub notes: usize,
    pub issues_moving: Vec<IssueLine>,
    pub issues_staying: Vec<IssueLine>,
    /// Dependencies between a moving and a staying issue: `[staying id, moving id]` (either direction).
    pub links_cut: Vec<(String, String)>,
    pub agents_losing_access: Vec<AgentLine>,
    pub agents_gaining_access: Vec<AgentLine>,
    pub problems: Vec<&'static str>,
    pub prefix_used_by: Option<String>,
    pub can_move: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdPair {
    pub old: String,
    pub new: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Moved {
    pub hosts: usize,
    pub notes: usize,
    pub issues: Vec<IdPair>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostMoved {
    pub moved: Moved,
    pub to: SystemHead,
    pub created: bool,
    pub document_error: Option<String>,
}

/// The analysis of a move, shared by the preview and the move itself.
struct Analysis {
    from: System,
    hosts: Vec<Host>,
    target: MoveTarget,
    to_name: String,
    to_prefix: String,
    to_workspace: Option<String>,
    to_exists: bool,
    to_id: String,
    moving: Vec<(String, String, String, String)>, // old id, title, status, new id
    staying: Vec<IssueLine>,
    links_cut: Vec<(String, String)>,
    notes: Vec<(String, usize)>,
    problems: Vec<&'static str>,
    prefix_used_by: Option<String>,
}

fn tt_target(id: &str) -> BeadsTarget {
    BeadsTarget::System(id.to_string())
}

fn host_label(h: &Host) -> String {
    format!("host:{}", h.short_id())
}

fn analyse(s: &Stores<'_>, m: &Move) -> Result<Analysis, ApiError> {
    if m.host_ids.is_empty() {
        return Err(ApiError::with("registry_invalid", json!({ "detail": "no host to move", "field": "hostIds" })));
    }
    if m.to.is_some() == m.new_system.is_some() {
        return Err(ApiError::with("registry_invalid", json!({ "detail": "name the target system (to) or the system to make (new), not both and not neither", "field": "to" })));
    }
    let from = s.registry.system(&m.from).ok_or_else(|| ApiError::new("system_not_found"))?;
    let mut problems = Vec::new();
    let mut hosts = Vec::new();
    for id in &m.host_ids {
        let h = s.registry.host(id).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
        if !h.is_host() {
            return Err(ApiError::with("registry_not_a_host", json!({ "detail": "only a machine moves with its notes and issues" })));
        }
        if !h.systems.contains(&from.id) {
            problems.push("host_not_in_system");
        }
        if !hosts.iter().any(|x: &Host| x.id == h.id) {
            hosts.push(h);
        }
    }
    let (target, to_name, to_prefix, to_workspace, to_exists, to_id, prefix_used_by) = match (&m.to, &m.new_system) {
        (Some(to), None) => {
            let t = s.registry.system(to).ok_or_else(|| ApiError::new("system_not_found"))?;
            (MoveTarget::Existing(t.id.clone()), t.name.clone(), t.prefix.clone(), t.workspace.clone(), true, t.id, None)
        }
        (None, Some(n)) => {
            let id = s.registry.new_system_id();
            let prefix = n.prefix.trim().to_string();
            let used = s.registry.system_with_prefix_in(&prefix, n.workspace.as_deref()).map(|x| x.id);
            (
                MoveTarget::New { id: id.clone(), name: n.name.trim().to_string(), prefix: prefix.clone(), areas: n.areas.clone(), workspace: n.workspace.clone() },
                n.name.trim().to_string(),
                prefix,
                n.workspace.clone(),
                false,
                id,
                used,
            )
        }
        _ => unreachable!("checked above"),
    };
    if to_id == from.id {
        problems.push("same_system");
    }
    if prefix_used_by.is_some() {
        problems.push("prefix_used");
    }
    // Before anything is copied: the registry would refuse it only after the issues were.
    if !to_exists && to_prefix == partnerit_feed::partnerit_systems::GENERAL_PREFIX {
        problems.push("prefix_unavailable");
    } else if !to_exists {
        if let (Some(b), Ok(t)) = (s.beads, BeadsTarget::system(&to_id)) {
            if b.prefix_available(&t, &to_prefix).is_err() && !problems.contains(&"prefix_used") {
                problems.push("prefix_unavailable");
            }
        }
    }

    // The issues.
    let mut moving = Vec::new();
    let mut staying = Vec::new();
    let mut links_cut = Vec::new();
    if let (Some(b), Ok(t)) = (s.beads, BeadsTarget::system(&from.id)) {
        if let Ok(Some(db)) = b.existing(t) {
            let moving_labels: Vec<String> = hosts.iter().map(host_label).collect();
            let new_prefix = to_prefix.clone();
            let from_prefix = db.prefix().to_string();
            let lines = db.issue_lines().map_err(|e| ApiError::with("host_move_failed", json!({ "detail": e.to_string() })))?;
            let all: Vec<(String, String, String, Vec<String>, Vec<String>)> = lines
                .iter()
                .map(|v| {
                    let strings = |k: &str| -> Vec<String> { v.get(k).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect() };
                    let deps: Vec<String> = v.get("dependencies").and_then(Value::as_array).into_iter().flatten().filter_map(|d| d["depends_on_id"].as_str()).map(str::to_string).collect();
                    (v["id"].as_str().unwrap_or_default().to_string(), v["title"].as_str().unwrap_or_default().to_string(), v["status"].as_str().unwrap_or_default().to_string(), strings("labels"), deps)
                })
                .collect();
            let mut will_move: Vec<&str> = Vec::new();
            for (id, title, status, labels, _) in &all {
                let named: Vec<&String> = labels.iter().filter(|l| l.starts_with("host:")).collect();
                let mine = named.iter().any(|l| moving_labels.contains(l));
                let others: Vec<String> = named.iter().filter(|l| !moving_labels.contains(l)).map(|l| l.trim_start_matches("host:").to_string()).collect();
                if mine && others.is_empty() {
                    let rest = id.strip_prefix(&format!("{from_prefix}-")).unwrap_or(id);
                    moving.push((id.clone(), title.clone(), status.clone(), format!("{new_prefix}-{rest}")));
                    will_move.push(id);
                } else if mine {
                    staying.push(IssueLine { id: id.clone(), title: title.clone(), status: status.clone(), new_id: None, staying_hosts: others });
                }
            }
            for (id, _, _, _, deps) in &all {
                for d in deps {
                    let (a, b2) = (will_move.contains(&id.as_str()), will_move.contains(&d.as_str()));
                    if a != b2 && (a || b2) && all.iter().any(|x| x.0 == *d) {
                        links_cut.push((id.clone(), d.clone()));
                    }
                }
            }
            // An identifier the target already uses cannot be given again.
            if let (true, Ok(tt)) = (to_exists, BeadsTarget::system(&to_id)) {
                if let Ok(Some(target_db)) = b.existing(tt) {
                    let used: Vec<String> = target_db.issue_lines().unwrap_or_default().iter().filter_map(|v| v["id"].as_str().map(str::to_string)).collect();
                    let former = target_db.former_ids();
                    // An alias that leads to the very issue is its own former id: a move back is allowed.
                    let blocked = |m: &(String, String, String, String)| {
                        used.contains(&m.3) || (former.contains_key(&m.3) && !{ let r = b.resolve_id(&tt_target(&to_id), &m.3); r.target == BeadsTarget::System(from.id.clone()) && r.id == m.0 })
                    };
                    if moving.iter().any(blocked) {
                        problems.push("id_taken");
                    }
                }
            }
        }
    }
    let notes = match s.kb {
        Some(kb) => hosts.iter().map(|h| (h.id.clone(), KbTarget::host(&h.id).map(|t| kb.notes_in(&t, Some(&from.id)).iter().filter(|n| n.deleted_at.is_none()).count()).unwrap_or(0))).collect(),
        None => hosts.iter().map(|h| (h.id.clone(), 0)).collect(),
    };
    problems.dedup();
    Ok(Analysis { from, hosts, target, to_name, to_prefix, to_workspace, to_exists, to_id, moving, staying, links_cut, notes, problems, prefix_used_by })
}

/// Workspace-bound agents that see one of `hosts` before and do not after, or the reverse. An agent without a workspace
/// sees everything and is not named.
fn agents_changed(services: &crate::services::Services, running: &Running, s: &Stores<'_>, a: &Analysis) -> (Vec<AgentLine>, Vec<AgentLine>) {
    let tree = s.registry.workspace_tree();
    let _ = services;
    let sees = |ws: &str, systems: &[(Option<String>,)]| systems.iter().any(|(w,)| w.as_deref().is_some_and(|w| tree.within(w, ws)));
    let (mut losing, mut gaining) = (Vec::new(), Vec::new());
    for agent in running.agents.views().into_iter().filter(|v| !v.ended) {
        let Some(ws) = agent.workspace.as_ref().map(|w| w.id.clone()) else { continue };
        let (mut before_any, mut after_any) = (false, false);
        for h in &a.hosts {
            let before: Vec<(Option<String>,)> = h.systems.iter().filter_map(|id| s.registry.system(id)).map(|x| (x.workspace,)).collect();
            let mut after: Vec<(Option<String>,)> = h.systems.iter().filter(|id| **id != a.from.id).filter_map(|id| s.registry.system(id)).map(|x| (x.workspace,)).collect();
            after.push((a.to_workspace.clone(),));
            before_any |= sees(&ws, &before);
            after_any |= sees(&ws, &after);
        }
        let line = AgentLine { terminal: agent.terminal.clone(), cli: agent.cli };
        match (before_any, after_any) {
            (true, false) => losing.push(line),
            (false, true) => gaining.push(line),
            _ => {}
        }
    }
    (losing, gaining)
}

pub async fn host_move_preview(services: &Arc<crate::services::Services>, m: Move) -> Result<HostMovePreview, ApiError> {
    with(services, move |services, running, s, _| {
        let a = analyse(s, &m)?;
        let (agents_losing_access, agents_gaining_access) = agents_changed(services, running, s, &a);
        let places = Places::of(s.registry);
        let hosts = a
            .hosts
            .iter()
            .map(|h| HostLine {
                host_id: h.id.clone(),
                short_id: h.short_id(),
                name: h.shown_name().map(str::to_string),
                notes: a.notes.iter().find(|(id, _)| *id == h.id).map_or(0, |(_, n)| *n),
                other_systems: h.systems.iter().filter(|id| **id != a.from.id).filter_map(|id| s.registry.system(id)).map(|x| x.name).collect(),
            })
            .collect();
        Ok(HostMovePreview {
            from: head_of(&a.from, &places),
            to_name: a.to_name.clone(),
            to_prefix: a.to_prefix.clone(),
            to_id: a.to_exists.then(|| a.to_id.clone()),
            to_exists: a.to_exists,
            hosts,
            notes: a.notes.iter().map(|(_, n)| n).sum(),
            issues_moving: a.moving.iter().map(|(id, title, status, new)| IssueLine { id: id.clone(), title: title.clone(), status: status.clone(), new_id: Some(new.clone()), staying_hosts: Vec::new() }).collect(),
            issues_staying: a.staying.clone(),
            links_cut: a.links_cut.clone(),
            agents_losing_access,
            agents_gaining_access,
            can_move: a.problems.is_empty(),
            problems: a.problems.clone(),
            prefix_used_by: a.prefix_used_by.clone(),
        })
    })
    .await
}

/// The caller's part of a move: the registry switch and the notes.
struct Steps<'a> {
    registry: &'a Registry,
    kb: Option<&'a Kb>,
    by: String,
    /// What the switch makes when the target does not exist yet; absent on recovery (then the registry has it or the move is
    /// undone).
    target: Option<MoveTarget>,
}

fn ids(payload: &Value, key: &str) -> Vec<String> {
    payload[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

impl MoveSteps for Steps<'_> {
    fn switched(&self, payload: &Value) -> bool {
        let (from, to) = (payload["from"].as_str().unwrap_or_default(), payload["to"].as_str().unwrap_or_default());
        let hosts = ids(payload, "hosts");
        !hosts.is_empty() && hosts.iter().all(|h| self.registry.host(h).is_some_and(|h| h.systems.iter().any(|s| s == to) && !h.systems.iter().any(|s| s == from)))
    }

    fn switch(&self, payload: &Value) -> Result<(), String> {
        let from = payload["from"].as_str().unwrap_or_default();
        let to = payload["to"].as_str().unwrap_or_default();
        let target = self.target.clone().unwrap_or_else(|| MoveTarget::Existing(to.to_string()));
        self.registry.move_hosts(&ids(payload, "hosts"), from, &target, &self.by).map(|_| ()).map_err(|e| e.to_string())
    }

    fn carry_over(&self, payload: &Value) -> Result<(), String> {
        let (from, to) = (payload["from"].as_str().unwrap_or_default(), payload["to"].as_str().unwrap_or_default());
        if let Some(kb) = self.kb {
            for host in ids(payload, "hosts") {
                kb.move_host_notes(&host, from, to).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

/// Finishes or undoes the moves a stop left unfinished, and a change of a prefix. Called when the services start and
/// before a move. What could not be done is logged (one line each).
pub fn recover(beads: &Beads, registry: &Registry, kb: Option<&Kb>, by: &str) {
    let steps = Steps { registry, kb, by: by.to_string(), target: None };
    for problem in beads.recover_interrupted(&steps) {
        eprintln!("[PartnerIT] an interrupted move of issues or change of a prefix is not finished: {problem}");
    }
}

fn refused(problems: &[&'static str], used_by: &Option<String>) -> ApiError {
    if problems.contains(&"prefix_used") {
        return ApiError::with("registry_prefix_taken", json!({ "held_by": used_by, "problems": problems }));
    }
    ApiError::with("host_move_refused", json!({ "problems": problems }))
}

pub async fn host_move(services: &Arc<crate::services::Services>, m: Move) -> Result<HostMoved, ApiError> {
    with(services, move |services, running, s, by| {
        let (done, data, to) = perform(s, by, &m)?;
        note_change(services, running, s, MOVED, Some(&to), None, data);
        Ok(done)
    })
    .await
}

/// The move itself: the answer, the data of the audit record and the target's identifier.
pub(crate) fn perform(s: &Stores<'_>, by: &str, m: &Move) -> Result<(HostMoved, Value, String), ApiError> {
    if let Some(b) = s.beads {
        recover(b, s.registry, s.kb, by);
    }
    let a = analyse(s, m)?;
    if !a.problems.is_empty() {
        return Err(refused(&a.problems, &a.prefix_used_by));
    }
    let host_ids: Vec<String> = a.hosts.iter().map(|h| h.id.clone()).collect();
    let notes: usize = a.notes.iter().map(|(_, n)| n).sum();
    let payload = json!({ "hosts": host_ids, "from": a.from.id, "to": a.to_id });
    let steps = Steps { registry: s.registry, kb: s.kb, by: by.to_string(), target: Some(a.target.clone()) };
    let mut pairs: Vec<IdPair> = Vec::new();
    match (s.beads, a.moving.is_empty()) {
        (Some(b), false) => {
            let plan = MovePlan {
                from: BeadsTarget::system(&a.from.id).map_err(|e| failed(&e.to_string(), false))?,
                to: BeadsTarget::system(&a.to_id).map_err(|e| failed(&e.to_string(), false))?,
                to_prefix: a.to_prefix.clone(),
                ids: a.moving.iter().map(|x| x.0.clone()).collect(),
                payload: payload.clone(),
                stop_after: None,
            };
            let out = b.move_issues(&plan, &steps).map_err(|e| failed(&e.to_string(), matches!(e, partnerit_beads::Error::MoveUnfinished(_))))?;
            pairs = out.pairs.into_iter().map(|(old, new)| IdPair { old, new }).collect();
        }
        _ => {
            steps.switch(&payload).map_err(|e| failed(&e, false))?;
            steps.carry_over(&payload).map_err(|e| failed(&e, true))?;
        }
    }
    let to_system = s.registry.system(&a.to_id).ok_or_else(|| ApiError::new("system_not_found"))?;
    // The documents name the systems of the hosts.
    let systems = vec![a.from.id.clone(), a.to_id.clone()];
    let document_error = host_ids.iter().find_map(|h| documents(s, Some(h), &[])).or_else(|| documents(s, None, &systems));
    let data = json!({
        "from": a.from.id, "to": a.to_id, "created": !a.to_exists,
        "hosts": a.hosts.iter().map(Host::short_id).collect::<Vec<_>>(),
        "notes": notes,
        "issues": pairs.iter().map(|p| json!([p.old, p.new])).collect::<Vec<_>>(),
        "staying": a.staying.len(),
    });
    let done = HostMoved { moved: Moved { hosts: host_ids.len(), notes, issues: pairs }, to: head_of(&to_system, &Places::of(s.registry)), created: !a.to_exists, document_error };
    Ok((done, data, a.to_id))
}

fn failed(detail: &str, unfinished: bool) -> ApiError {
    ApiError::with("host_move_failed", json!({ "detail": detail, "unfinished": unfinished }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_person::{host_add, system_add, HostSaved, NewHost, SystemAdded};
    use partnerit_beads::{Filter, NewIssue};
    use partnerit_feed::partnerit_kb::{NoteInput, NoteKind};
    use partnerit_kb_tools::{Settings, SETTINGS_FILE};

    const BY: &str = "alice.example";

    struct Fixture {
        dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        settings: Settings,
        beads: Beads,
    }

    impl Fixture {
        fn stores(&self) -> Stores<'_> {
            Stores { registry: &self.registry, kb: Some(&self.kb), settings: Some(&self.settings), beads: Some(&self.beads), probes: None }
        }
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let settings = Settings::new(kb.root().join(SETTINGS_FILE));
        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin");
        let bd = partnerit_beads::VerifiedBd::locate(Some(&bin)).expect("the bundled bd (sidecars/fetch.sh)");
        let beads = Beads::new(partnerit_beads::Config::new(dir.path().join("beads"), BY), bd).unwrap();
        Fixture { dir, registry, kb, settings, beads }
    }

    fn system(f: &Fixture, name: &str, prefix: &str, workspace: Option<&str>) -> String {
        let id = match system_add(&f.stores(), name, prefix, &[], true, BY).unwrap() {
            SystemAdded::Added { system, .. } => system.id,
            other => panic!("{other:?}"),
        };
        if workspace.is_some() {
            f.registry.set_system_workspace(&id, workspace).unwrap();
        }
        id
    }

    fn host(f: &Fixture, address: &str, system: &str) -> Host {
        let n = NewHost { address: address.into(), port: 22, machine_name: Some(address.split('.').next().unwrap().into()), system_id: Some(system.into()), ..NewHost::default() };
        match host_add(&f.stores(), &n, BY).unwrap() {
            HostSaved::Added { host, .. } => f.registry.host(&host.host_id).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn note(f: &Fixture, host: &str, system: &str, text: &str) {
        let input = NoteInput { kind: NoteKind::Conclusion, text: text.into(), basis: "config".into(), author: "claude:conv-example".into(), refs: vec![] };
        f.kb.add_note(&KbTarget::host(host).unwrap(), Some(system), &input).unwrap();
    }

    fn issue(db: &partnerit_beads::Database, title: &str, hosts: &[&Host]) -> String {
        db.create(&NewIssue { title: title.into(), labels: hosts.iter().map(|h| host_label(h)).collect(), ..Default::default() }).unwrap().id
    }

    fn titles(db: &partnerit_beads::Database) -> Vec<String> {
        let mut v: Vec<String> = db.list(&Filter { all: true, ..Default::default() }).unwrap().into_iter().map(|i| i.title).collect();
        v.sort();
        v
    }

    fn mv(from: &str, hosts: &[&Host], to: Option<&str>, new: Option<NewSystem>) -> Move {
        Move { host_ids: hosts.iter().map(|h| h.id.clone()).collect(), from: from.into(), to: to.map(Into::into), new_system: new }
    }

    struct World {
        f: Fixture,
        w2: String,
        a: String,
        extra: String,
        h1: Host,
        h2: Host,
        h3: Host,
        ids: Vec<String>,
    }

    /// A system "Alder" with the prefix "alder" in one workspace; another workspace is to get one with the same name and prefix.
    fn world() -> World {
        let f = fixture();
        let w1 = f.registry.create_workspace("Client X", None, BY).unwrap().id;
        let w2 = f.registry.create_workspace("Client Y", None, BY).unwrap().id;
        let a = system(&f, "Alder", "alder", Some(&w1));
        let extra = system(&f, "Backups", "bkp", Some(&w1));
        let (h1, h2, h3) = (host(&f, "alder-dev.example.test", &a), host(&f, "alder-test.example.test", &a), host(&f, "birch.example.test", &a));
        f.registry.assign(&h1.id, &extra).unwrap();
        for (h, text) in [(&h1, "first"), (&h1, "second"), (&h2, "third")] {
            note(&f, &h.id, &a, text);
        }
        let h1 = f.registry.host(&h1.id).unwrap();
        let db = f.beads.database(BeadsTarget::system(&a).unwrap(), "alder").unwrap();
        let i1 = issue(&db, "patch alder-dev", &[&h1]);
        let i2 = issue(&db, "reboot alder-dev", &[&h1]);
        let i3 = issue(&db, "both machines", &[&h1, &h3]);
        let i4 = issue(&db, "about the system", &[]);
        db.dep_add(&i1, &i2, None).unwrap();
        db.dep_add(&i3, &i2, None).unwrap();
        let ids = vec![i1, i2, i3, i4];
        World { f, w2, a, extra, h1, h2, h3, ids }
    }

    #[test]
    fn hosts_move_to_a_new_system_with_the_same_name_and_prefix_in_another_workspace_and_take_their_notes_and_issues() {
        let w = world();
        let s = w.f.stores();
        let new = NewSystem { name: "Alder".into(), prefix: "alder".into(), areas: vec![], workspace: Some(w.w2.clone()) };
        // The prefix of the general issues is refused before anything is copied, whether or not their database exists.
        let general = mv(&w.a, &[&w.h1, &w.h2], None, Some(NewSystem { prefix: "general".into(), ..new.clone() }));
        assert_eq!(perform(&s, BY, &general).unwrap_err().data["problems"], json!(["prefix_unavailable"]));
        let m = mv(&w.a, &[&w.h1, &w.h2], None, Some(new));
        let a = analyse(&s, &m).unwrap();
        assert!(a.problems.is_empty(), "{:?}", a.problems);
        assert_eq!(a.notes.iter().map(|(_, n)| n).sum::<usize>(), 3);
        assert_eq!(a.moving.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().len(), 2);
        assert_eq!(a.staying.iter().map(|x| (x.title.as_str(), x.staying_hosts.clone())).collect::<Vec<_>>(), vec![("both machines", vec![w.h3.short_id()])]);
        assert_eq!(a.links_cut, vec![(w.ids[2].clone(), w.ids[1].clone())]);

        let (done, data, to) = perform(&s, BY, &m).unwrap();
        assert!(done.created && done.moved.hosts == 2 && done.moved.notes == 3 && done.moved.issues.len() == 2, "{done:?}");
        // The registry: a new system in the other workspace, the hosts there; the third placement of h1 stays.
        let b = w.f.registry.system(&to).unwrap();
        assert_eq!((b.name.as_str(), b.prefix.as_str()), ("Alder", "alder"));
        assert_eq!(w.f.registry.system(&w.a).unwrap().prefix, "alder");
        let h1 = w.f.registry.host(&w.h1.id).unwrap();
        assert_eq!(h1.systems, vec![w.extra.clone(), to.clone()]);
        assert_eq!(w.f.registry.host(&w.h2.id).unwrap().systems, vec![to.clone()]);
        assert_eq!(w.f.registry.host(&w.h3.id).unwrap().systems, vec![w.a.clone()]);
        // The notes.
        let notes_in = |h: &str, sys: &str| w.f.kb.notes_in(&KbTarget::host(h).unwrap(), Some(sys)).len();
        assert_eq!((notes_in(&w.h1.id, &to), notes_in(&w.h2.id, &to), notes_in(&w.h1.id, &w.a), notes_in(&w.h2.id, &w.a)), (2, 1, 0, 0));
        // The issues: each database has its own, no mixing; the staying ones are in A.
        let (da, db) = (w.f.beads.existing(BeadsTarget::system(&w.a).unwrap()).unwrap().unwrap(), w.f.beads.existing(BeadsTarget::system(&to).unwrap()).unwrap().unwrap());
        assert_eq!(titles(&da), vec!["about the system".to_string(), "both machines".to_string()]);
        assert_eq!(titles(&db), vec!["patch alder-dev".to_string(), "reboot alder-dev".to_string()]);
        // The same prefix on both sides: the old identifier leads to the issue in the other database.
        let r = w.f.beads.resolve_id(&BeadsTarget::system(&w.a).unwrap(), &w.ids[0]);
        assert_eq!((r.target, r.moved), (BeadsTarget::system(&to).unwrap(), true));
        // The staying issue that depended on a moved one says so.
        let both = da.issue_lines().unwrap().into_iter().find(|v| v["title"] == "both machines").unwrap();
        assert!(both["comments"].to_string().contains("moved to another system") && both["comments"].to_string().contains(&w.ids[1]), "{both}");
        // The audit data: pairs, no titles, no notes' text.
        let text = data.to_string();
        assert!(text.contains(&w.ids[0]) && !text.contains("patch alder-dev") && !text.contains("first"), "{text}");
    }

    #[test]
    fn a_target_whose_workspace_uses_the_prefix_is_refused_and_nothing_changes() {
        let w = world();
        let s = w.f.stores();
        // Into the workspace of the source (it uses "alder" itself), as a new system with that prefix.
        let w1 = w.f.registry.system(&w.a).unwrap().workspace.unwrap();
        let new = NewSystem { name: "Alder two".into(), prefix: "alder".into(), areas: vec![], workspace: Some(w1) };
        let e = perform(&s, BY, &mv(&w.a, &[&w.h1], None, Some(new))).unwrap_err();
        assert_eq!(e.code, "registry_prefix_taken");
        assert_eq!(w.f.registry.host(&w.h1.id).unwrap().systems, vec![w.a.clone(), w.extra.clone()].into_iter().filter(|x| w.f.registry.host(&w.h1.id).unwrap().systems.contains(x)).collect::<Vec<_>>());
        assert_eq!(w.f.kb.notes_in(&KbTarget::host(&w.h1.id).unwrap(), Some(&w.a)).len(), 2);
        let da = w.f.beads.existing(BeadsTarget::system(&w.a).unwrap()).unwrap().unwrap();
        assert_eq!(titles(&da).len(), 4);
        // A host that is not in the source.
        let other = host(&w.f, "elm.example.test", &w.extra);
        let e = perform(&s, BY, &mv(&w.a, &[&other], Some(&w.extra), None)).unwrap_err();
        assert_eq!((e.code, e.data["problems"][0].as_str()), ("host_move_refused", Some("host_not_in_system")));
    }

    #[test]
    fn a_failure_in_the_middle_leaves_nothing_half_done() {
        let w = world();
        let s = w.f.stores();
        // The workspace does not exist: the registry refuses at the switch, after the issues were copied.
        let new = NewSystem { name: "Gone".into(), prefix: "gone".into(), areas: vec![], workspace: Some("00000000-0000-4000-8000-0000000000aa".into()) };
        let e = perform(&s, BY, &mv(&w.a, &[&w.h1, &w.h2], None, Some(new))).unwrap_err();
        assert_eq!(e.code, "host_move_failed", "{e:?}");
        assert_eq!(w.f.registry.systems().len(), 2, "no system was made");
        assert_eq!(w.f.registry.host(&w.h2.id).unwrap().systems, vec![w.a.clone()]);
        assert_eq!(w.f.kb.notes_in(&KbTarget::host(&w.h2.id).unwrap(), Some(&w.a)).len(), 1);
        let da = w.f.beads.existing(BeadsTarget::system(&w.a).unwrap()).unwrap().unwrap();
        assert_eq!(titles(&da).len(), 4);
        let dirs: Vec<_> = std::fs::read_dir(w.f.dir.path().join("beads").join("systems")).unwrap().flatten().collect();
        assert_eq!(dirs.len(), 1, "no database was left for the system that was never made");
        assert!(std::fs::read_dir(w.f.dir.path().join("beads").join("moves")).map(|d| d.count() == 0).unwrap_or(true));
    }

    #[test]
    fn a_move_that_stopped_after_the_switch_is_finished_at_the_next_start() {
        let w = world();
        let s = w.f.stores();
        let to = system(&w.f, "Target", "tgt", None);
        let a = analyse(&s, &mv(&w.a, &[&w.h1], Some(&to), None)).unwrap();
        let payload = json!({ "hosts": [w.h1.id], "from": w.a, "to": to });
        let steps = Steps { registry: &w.f.registry, kb: Some(&w.f.kb), by: BY.into(), target: Some(a.target.clone()) };
        let plan = MovePlan {
            from: BeadsTarget::system(&w.a).unwrap(),
            to: BeadsTarget::system(&to).unwrap(),
            to_prefix: "tgt".into(),
            ids: a.moving.iter().map(|x| x.0.clone()).collect(),
            payload,
            stop_after: Some(partnerit_beads::MoveStep::Switched),
        };
        assert!(w.f.beads.move_issues(&plan, &steps).is_err());
        // Interrupted: the hosts are in the target, the notes and the issues are not yet.
        assert_eq!(w.f.kb.notes_in(&KbTarget::host(&w.h1.id).unwrap(), Some(&to)).len(), 0);
        recover(&w.f.beads, &w.f.registry, Some(&w.f.kb), BY);
        assert_eq!(w.f.kb.notes_in(&KbTarget::host(&w.h1.id).unwrap(), Some(&to)).len(), 2);
        let da = w.f.beads.existing(BeadsTarget::system(&w.a).unwrap()).unwrap().unwrap();
        assert_eq!(titles(&da), vec!["about the system".to_string(), "both machines".to_string()]);
        let db = w.f.beads.existing(BeadsTarget::system(&to).unwrap()).unwrap().unwrap();
        assert_eq!(titles(&db), vec!["patch alder-dev".to_string(), "reboot alder-dev".to_string()]);
    }
}
