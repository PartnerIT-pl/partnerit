//! The person's commands for workspaces (design `workspaces.md`, section 7; the model is [`partnerit_systems::workspace`]):
//! create, rename, move and delete them, and put systems and hosts into them. Only a person changes workspaces: these are
//! commands of the window's link, and no tool of an agent reaches them (`tool_reach_tests.rs` lists every tool).
//!
//! # Commands
//!
//! All need the login and the registry (`registry_unavailable` otherwise). `WorkspaceRow = {id, name, parent|null, path:[name],
//! systems, hosts, children, created_by, created_at}`: `parent` is the live workspace directly above (a deleted parent is
//! replaced by the first live one above it), `path` the names from the top level down to this one, and the counts are
//! those of direct members (`hosts` counts the hosts that are in no system and have this workspace of their own: a host in
//! systems follows them).
//!
//! - `workspaces_list` -> `{workspaces:[WorkspaceRow], none:{systems, hosts}, shared}`. `workspaces` are in tree order (a
//!   workspace, then those under it, by name). `none` counts what is in no workspace. `shared` says whether a server keeps the
//!   tree for the organisation (false in the standalone work mode).
//! - `workspace_create {name, parent}` -> `WorkspaceRow`. `parent` is an id or `null` (top level).
//! - `workspace_rename {id, name}` -> `WorkspaceRow`.
//! - `workspace_move {id, parent}` -> `WorkspaceRow`.
//! - `workspace_delete_info {id}` -> `{workspace:WorkspaceRow, target:WorkspaceRow|null, systems:[{id,name}], hosts:[{id,name}],
//!   children:[{id,name}], agents:[AgentView]}`: what the deletion would move one level up (`target`: the parent; `null` is "No
//!   workspace"), and the running agents that were started in this workspace (they keep what they had).
//! - `workspace_delete {id, expected:{systems, hosts, children}}` -> `{target:WorkspaceRow|null}`. `expected` are the ids the
//!   person saw; when the content is another one now nothing happens (`workspace_changed`).
//! - `registry_system_workspace_set {system, workspace|null}` -> `SystemHead`.
//! - `registry_host_workspace_set {host, workspace|null}` -> `HostRow`.
//!
//! Errors (`ApiError.code`): `workspace_name_taken` (`data.name`), `workspace_limit` (`data.what`, `data.most`),
//! `workspace_unknown`, `workspace_cycle`, `workspace_changed`, `host_follows_systems` (`data.systems:[{id,name}]`: the host is
//! in these systems and so in their workspaces), `registry_invalid` (`data.field` = `workspace name`: empty, too long, or
//! looks like a secret), `registry_unknown_system`, `registry_unknown_host`, `registry_unavailable`.
//!
//! # Event
//!
//! `workspaces-changed`, without a payload, after a change made here and after a download that changed something
//! ([`partnerit_feed::refresh_workspaces`], run by the refresh task and when a host is attached).
//!
//! # Audit
//!
//! Every change writes one record, with the person in `user_id`; `data` holds the names and identifiers before and after:
//! - `workspace_created` {workspace, name, parent, parent_name}
//! - `workspace_renamed` {workspace, name_before, name_after}
//! - `workspace_moved` {workspace, name, parent_before, parent_before_name, parent_after, parent_after_name}
//! - `workspace_deleted` {workspace, name, moved_to, moved_to_name, systems, hosts, children} (the numbers of members)
//! - `system_workspace_changed` {name, before, before_name, after, after_name}, `system_id` of the record is the system
//! - `host_workspace_changed` {name, before, before_name, after, after_name}, `host` of the record is the host
//!
//! A change that leaves the workspace as it was writes no record. Starting an agent in a workspace writes
//! `agent_launch_workspace` {workspace, name} with the conversation ([`write_launch_record`]), which is how audit and
//! incidents find the conversations of a workspace.
//!
//! # Filters
//!
//! [`Scope`] turns a workspace (and the workspaces under it) into sets of identifiers: its systems, its hosts, their
//! addresses and the conversations started in it. A record belongs to it when any of its system, host or conversation does
//! (design, "Attribution of records"). The audit view, its facets, the incidents and the issues use it. A scope whose
//! workspace is unknown holds nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use partnerit_audit::{Context, Event};
use partnerit_identity::ConversationId;
use partnerit_systems::{Error as RegistryError, Host, Registry, Tree, Workspace, WorkspaceContent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agents::AgentView;
use crate::audit_view::FacetCache;
use crate::error::ApiError;
use crate::registry::{head_of, host_row, registry_error, shown, HostRow, SystemHead};
use crate::rt;
use crate::services::{Running, Services};
use crate::ui;

/// The event of a change of the workspaces.
pub const EVENT: &str = "workspaces-changed";
pub const WORKSPACE_CREATED: &str = "workspace_created";
pub const WORKSPACE_RENAMED: &str = "workspace_renamed";
pub const WORKSPACE_MOVED: &str = "workspace_moved";
pub const WORKSPACE_DELETED: &str = "workspace_deleted";
pub const SYSTEM_WORKSPACE_CHANGED: &str = "system_workspace_changed";
pub const HOST_WORKSPACE_CHANGED: &str = "host_workspace_changed";
pub const AGENT_LAUNCH_WORKSPACE: &str = "agent_launch_workspace";

// ---- what the registry says about places

/// A workspace named for the page: a launch's, a holder's, a session's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceRef {
    pub id: String,
    /// Empty for a workspace that was deleted and had no live one above it (the agent that runs in it keeps what it had).
    pub name: String,
}

/// The workspace of every system and host of a registry, as they are read now, and where each system came from: one pass, so
/// the rows of a list agree.
#[derive(Debug, Default, Clone)]
pub struct Places {
    tree: Tree,
    systems: HashMap<String, Option<String>>,
    hosts: HashMap<String, Vec<String>>,
    own: HashMap<String, Option<String>>,
    adopted: HashMap<String, bool>,
}

impl Places {
    pub fn of(registry: &Registry) -> Places {
        let tree = registry.workspace_tree();
        let effective = |stored: Option<&str>| stored.and_then(|w| tree.effective(w)).map(str::to_string);
        let systems = registry.systems().iter().map(|s| (s.id.clone(), effective(s.workspace.as_deref()))).collect();
        let own = registry.hosts().iter().map(|h| (h.id.clone(), effective(h.workspace.as_deref()))).collect();
        let hosts = registry.host_workspaces();
        Places { tree, systems, hosts, own, adopted: registry.adopted_systems() }
    }

    /// The effective workspace of a system.
    pub fn system(&self, id: &str) -> Option<String> {
        self.systems.get(id).cloned().flatten()
    }

    /// Whether the system came from the server; `None`: not known.
    pub fn adopted(&self, system: &str) -> Option<bool> {
        self.adopted.get(system).copied()
    }

    /// The effective workspaces of a host: those of its systems, or its own.
    pub fn host(&self, id: &str) -> Vec<String> {
        self.hosts.get(id).cloned().unwrap_or_default()
    }

    /// The host's own workspace, which counts only while it is in no system.
    pub fn own(&self, id: &str) -> Option<String> {
        self.own.get(id).cloned().flatten()
    }

    /// For a launch's stored identifier, the first live workspace at or above it, as the gate and the filters read it.
    pub fn named(&self, id: &str) -> WorkspaceRef {
        let live = self.tree.effective(id).unwrap_or(id);
        WorkspaceRef { id: live.to_string(), name: shown(self.tree.name(live).unwrap_or_default()) }
    }

    /// The live workspaces as references, for the ids that are live.
    pub fn refs(&self, ids: &[String]) -> Vec<WorkspaceRef> {
        ids.iter().filter(|id| self.tree.is_live(id)).map(|id| self.named(id)).collect()
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }
}

// ---- rows

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceRow {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub path: Vec<String>,
    pub systems: usize,
    pub hosts: usize,
    pub children: usize,
    pub created_by: String,
    pub created_at: String,
}

/// What is in no workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NoneCounts {
    pub systems: usize,
    pub hosts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspacesList {
    pub workspaces: Vec<WorkspaceRow>,
    pub none: NoneCounts,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Member {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeleteInfo {
    pub workspace: WorkspaceRow,
    pub target: Option<WorkspaceRow>,
    pub systems: Vec<Member>,
    pub hosts: Vec<Member>,
    pub children: Vec<Member>,
    pub agents: Vec<AgentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Deleted {
    pub target: Option<WorkspaceRow>,
}

/// The ids the person saw in the deletion dialog.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Expected {
    #[serde(default)]
    pub systems: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub children: Vec<String>,
}

fn host_name(h: &Host) -> String {
    let name = h.shown_name().map(str::to_string).or_else(|| h.known_addresses().last().map(|a| a.address.clone())).unwrap_or_else(|| h.short_id());
    shown(&name)
}

/// The rows of every live workspace in tree order, and what is in none.
pub fn list(registry: &Registry, shared: bool) -> WorkspacesList {
    let tree = registry.workspace_tree();
    let (mut systems, mut hosts): (HashMap<String, usize>, HashMap<String, usize>) = Default::default();
    let mut none = NoneCounts { systems: 0, hosts: 0 };
    for s in registry.systems() {
        match s.workspace.as_deref().and_then(|w| tree.effective(w)) {
            Some(w) => *systems.entry(w.to_string()).or_default() += 1,
            None => none.systems += 1,
        }
    }
    for h in registry.hosts().iter().filter(|h| h.systems.is_empty()) {
        match h.workspace.as_deref().and_then(|w| tree.effective(w)) {
            Some(w) => *hosts.entry(w.to_string()).or_default() += 1,
            None => none.hosts += 1,
        }
    }
    let by_id: HashMap<String, Workspace> = registry.workspaces().into_iter().map(|w| (w.id.clone(), w)).collect();
    let row = |w: &Workspace| WorkspaceRow {
        id: w.id.clone(),
        name: shown(&w.name),
        parent: tree.parent(&w.id).map(str::to_string),
        path: tree.path(&w.id).into_iter().map(shown).collect(),
        systems: systems.get(&w.id).copied().unwrap_or(0),
        hosts: hosts.get(&w.id).copied().unwrap_or(0),
        children: tree.children(Some(&w.id)).len(),
        created_by: shown(&w.created_by),
        created_at: w.created_at.clone(),
    };
    // Depth first, each level by name: the page can draw the tree from the order alone.
    fn walk<'a>(tree: &'a Tree, parent: Option<&str>, by_id: &HashMap<String, Workspace>, out: &mut Vec<String>) {
        let mut ids = tree.children(parent);
        ids.sort_by_key(|id| (tree.name(id).unwrap_or("").to_lowercase(), id.to_string()));
        for id in ids {
            if by_id.contains_key(id) {
                out.push(id.to_string());
                walk(tree, Some(id), by_id, out);
            }
        }
    }
    let mut order = Vec::new();
    walk(&tree, None, &by_id, &mut order);
    WorkspacesList { workspaces: order.iter().filter_map(|id| by_id.get(id)).map(row).collect(), none, shared }
}

/// The row of one live workspace.
pub fn row_of(registry: &Registry, id: &str) -> Option<WorkspaceRow> {
    list(registry, false).workspaces.into_iter().find(|r| r.id == id)
}

/// The text of an error of the registry for the page.
fn error(e: RegistryError) -> ApiError {
    match e {
        RegistryError::UnknownWorkspace(id) => ApiError::with("workspace_unknown", json!({ "workspace": id })),
        RegistryError::WorkspaceNameTaken(name) => ApiError::with("workspace_name_taken", json!({ "name": shown(&name) })),
        RegistryError::WorkspaceLimit { what, most } => ApiError::with("workspace_limit", json!({ "what": what, "most": most })),
        RegistryError::WorkspaceCycle(_) => ApiError::new("workspace_cycle"),
        RegistryError::WorkspaceChanged(_) => ApiError::new("workspace_changed"),
        e => registry_error(e),
    }
}

// ---- the operations on the registry, with the audit record each one makes

/// A record for the audit log: its kind, the system or host it is about, and its data.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub kind: &'static str,
    pub system_id: Option<String>,
    pub host_id: Option<String>,
    pub data: Value,
}

fn name_of(tree: &Tree, id: Option<&str>) -> Value {
    id.and_then(|i| tree.name(i)).map_or(Value::Null, |n| json!(shown(n)))
}

pub fn create(registry: &Registry, name: &str, parent: Option<&str>, by: &str) -> Result<(WorkspaceRow, Record), ApiError> {
    let w = registry.create_workspace(name, parent, by).map_err(error)?;
    let tree = registry.workspace_tree();
    let data = json!({ "workspace": w.id, "name": shown(&w.name), "parent": w.parent, "parent_name": name_of(&tree, w.parent.as_deref()) });
    let row = row_of(registry, &w.id).ok_or_else(|| ApiError::new("workspace_unknown"))?;
    Ok((row, Record { kind: WORKSPACE_CREATED, system_id: None, host_id: None, data }))
}

pub fn rename(registry: &Registry, id: &str, name: &str) -> Result<(WorkspaceRow, Option<Record>), ApiError> {
    let (before, after) = registry.rename_workspace(id, name).map_err(error)?;
    let row = row_of(registry, id).ok_or_else(|| ApiError::new("workspace_unknown"))?;
    let record = (before.name != after.name).then(|| Record {
        kind: WORKSPACE_RENAMED,
        system_id: None,
        host_id: None,
        data: json!({ "workspace": id, "name_before": shown(&before.name), "name_after": shown(&after.name) }),
    });
    Ok((row, record))
}

pub fn move_to(registry: &Registry, id: &str, parent: Option<&str>) -> Result<(WorkspaceRow, Option<Record>), ApiError> {
    let tree_before = registry.workspace_tree();
    let before = tree_before.parent(id).map(str::to_string);
    let (workspace, _) = registry.move_workspace(id, parent).map_err(error)?;
    let tree = registry.workspace_tree();
    let after = tree.parent(id).map(str::to_string);
    let row = row_of(registry, id).ok_or_else(|| ApiError::new("workspace_unknown"))?;
    let record = (before != after).then(|| Record {
        kind: WORKSPACE_MOVED,
        system_id: None,
        host_id: None,
        data: json!({
            "workspace": id,
            "name": shown(&workspace.name),
            "parent_before": before,
            "parent_before_name": name_of(&tree_before, before.as_deref()),
            "parent_after": after,
            "parent_after_name": name_of(&tree, after.as_deref()),
        }),
    });
    Ok((row, record))
}

/// What the deletion of `id` would move.
pub fn delete_info(registry: &Registry, id: &str, agents: Vec<AgentView>) -> Result<DeleteInfo, ApiError> {
    let tree = registry.workspace_tree();
    if !tree.is_live(id) {
        return Err(ApiError::with("workspace_unknown", json!({ "workspace": id })));
    }
    let content = registry.workspace_content(id).map_err(error)?;
    let all = list(registry, false);
    let find = |wanted: &str| all.workspaces.iter().find(|r| r.id == wanted).cloned();
    let workspace = find(id).ok_or_else(|| ApiError::new("workspace_unknown"))?;
    let target = workspace.parent.as_deref().and_then(find);
    let systems = registry.systems();
    let hosts = registry.hosts();
    let named = |ids: &[String], name: &dyn Fn(&str) -> Option<String>| -> Vec<Member> {
        let mut m: Vec<Member> = ids.iter().map(|i| Member { id: i.clone(), name: name(i).unwrap_or_else(|| i.clone()) }).collect();
        m.sort_by_key(|m| (m.name.to_lowercase(), m.id.clone()));
        m
    };
    Ok(DeleteInfo {
        target,
        systems: named(&content.systems, &|i| systems.iter().find(|s| s.id == i).map(|s| shown(&s.name))),
        hosts: named(&content.hosts, &|i| hosts.iter().find(|h| h.id == i).map(host_name)),
        children: named(&content.children, &|i| tree.name(i).map(shown)),
        agents: agents.into_iter().filter(|a| a.workspace.as_ref().is_some_and(|w| w.id == id)).collect(),
        workspace,
    })
}

pub fn delete(registry: &Registry, id: &str, by: &str, expected: &Expected) -> Result<(Deleted, Record), ApiError> {
    let expected = WorkspaceContent { systems: expected.systems.clone(), hosts: expected.hosts.clone(), children: expected.children.clone() };
    let tree_before = registry.workspace_tree();
    let done = registry.delete_workspace(id, by, Some(&expected)).map_err(error)?;
    let data = json!({
        "workspace": id,
        "name": shown(&done.workspace.name),
        "moved_to": done.moved_to,
        "moved_to_name": name_of(&tree_before, done.moved_to.as_deref()),
        "systems": done.content.systems.len(),
        "hosts": done.content.hosts.len(),
        "children": done.content.children.len(),
    });
    let target = done.moved_to.as_deref().and_then(|t| row_of(registry, t));
    Ok((Deleted { target }, Record { kind: WORKSPACE_DELETED, system_id: None, host_id: None, data }))
}

fn change_data(tree: &Tree, name: &str, before: Option<&str>, after: Option<&str>) -> Value {
    json!({ "name": name, "before": before, "before_name": name_of(tree, before), "after": after, "after_name": name_of(tree, after) })
}

pub fn set_system(registry: &Registry, system: &str, workspace: Option<&str>) -> Result<(SystemHead, Option<Record>), ApiError> {
    let before = registry.set_system_workspace(system, workspace).map_err(error)?;
    let places = Places::of(registry);
    let s = registry.system(system).ok_or_else(|| ApiError::new("registry_unknown_system"))?;
    let after = places.system(system);
    let record = (before != after).then(|| Record {
        kind: SYSTEM_WORKSPACE_CHANGED,
        system_id: Some(s.id.clone()),
        host_id: None,
        data: change_data(places.tree(), &shown(&s.name), before.as_deref(), after.as_deref()),
    });
    Ok((head_of(&s, &places), record))
}

pub fn set_host(registry: &Registry, host: &str, workspace: Option<&str>) -> Result<(HostRow, Option<Record>), ApiError> {
    let before = match registry.set_host_workspace(host, workspace) {
        Ok(b) => b,
        Err(RegistryError::HostFollowsSystems(h)) => {
            let systems: Vec<Value> = registry.systems_of(&h).unwrap_or_default().into_iter().map(|s| json!({ "id": s.id, "name": shown(&s.name) })).collect();
            return Err(ApiError::with("host_follows_systems", json!({ "systems": systems })));
        }
        Err(e) => return Err(error(e)),
    };
    let places = Places::of(registry);
    let h = registry.host(host).ok_or_else(|| ApiError::new("registry_unknown_host"))?;
    let after = places.own(host);
    let record = (before != after).then(|| Record {
        kind: HOST_WORKSPACE_CHANGED,
        system_id: None,
        host_id: Some(h.id.clone()),
        data: change_data(places.tree(), &host_name(&h), before.as_deref(), after.as_deref()),
    });
    Ok((host_row(&h, &registry.clones(), &places), record))
}

// ---- the filters

/// A workspace and the workspaces under it, as sets of identifiers (see the module).
#[derive(Debug, Clone, Default)]
pub struct Scope {
    systems: HashSet<String>,
    hosts: HashSet<String>,
    /// The addresses of the hosts, lowercase, with and without the port.
    addresses: HashSet<String>,
    conversations: HashSet<String>,
}

fn host_part(address: &str) -> &str {
    match address.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => address,
    }
}

impl Scope {
    /// The scope of `workspace`. `launches` maps a conversation to the workspace it was started in (stored as it was).
    pub fn build(registry: &Registry, workspace: &str, launches: &BTreeMap<String, String>) -> Scope {
        let tree = registry.workspace_tree();
        let within = |stored: Option<&str>| stored.is_some_and(|w| tree.within(w, workspace));
        let systems: HashSet<String> = registry.systems().into_iter().filter(|s| within(s.workspace.as_deref())).map(|s| s.id).collect();
        let mut hosts = HashSet::new();
        let mut addresses = HashSet::new();
        for h in registry.hosts() {
            let inside = if h.systems.is_empty() { within(h.workspace.as_deref()) } else { h.systems.iter().any(|s| systems.contains(s)) };
            if inside {
                for a in &h.addresses {
                    let a = a.address.to_lowercase();
                    addresses.insert(host_part(&a).to_string());
                    addresses.insert(a);
                }
                hosts.insert(h.id);
            }
        }
        let conversations = launches.iter().filter(|(_, w)| tree.within(w, workspace)).map(|(c, _)| c.clone()).collect();
        Scope { systems, hosts, addresses, conversations }
    }

    /// The systems in scope, for the issue databases.
    pub fn system_ids(&self) -> BTreeSet<String> {
        self.systems.iter().cloned().collect()
    }

    pub fn has_system(&self, id: &str) -> bool {
        self.systems.contains(id.strip_prefix("system:").unwrap_or(id))
    }

    pub fn has_host(&self, id: &str) -> bool {
        self.hosts.contains(id.strip_prefix("host:").unwrap_or(id))
    }

    /// A server address as the audit log writes it (`host` or `host:port`).
    pub fn has_address(&self, address: &str) -> bool {
        self.addresses.contains(&address.to_lowercase())
    }

    /// The place of an incident: an address with or without a port, or the origin of a page (`https://host:8006`). Only the host
    /// counts, because the place seldom has the port the registry knows.
    pub fn has_host_address(&self, place: &str) -> bool {
        let place = place.split_once("://").map_or(place, |(_, rest)| rest);
        self.has_address(host_part(place.split('/').next().unwrap_or(place)))
    }

    pub fn has_conversation(&self, id: &str) -> bool {
        self.conversations.contains(id)
    }

    /// Whether a record with these references is in the scope; the address is tested apart (it needs the record's data).
    pub fn holds(&self, system: Option<&str>, host: Option<&str>, conversation: Option<&str>) -> bool {
        system.is_some_and(|s| self.has_system(s)) || host.is_some_and(|h| self.has_host(h)) || conversation.is_some_and(|c| self.has_conversation(c))
    }
}

/// The scope of `workspace` for a filter, or `None` when there is none (`All`). Reads the audit log's launch records through
/// the facet cache, so it runs on a blocking thread.
pub async fn scope_for(services: &Arc<Services>, facets: &Arc<FacetCache>, workspace: Option<&str>, with_launches: bool) -> Result<Option<Arc<Scope>>, ApiError> {
    let Some(id) = workspace.map(str::trim).filter(|w| !w.is_empty()).map(str::to_string) else { return Ok(None) };
    let running = services.require_login()?;
    let registry = running.systems.clone().ok_or_else(|| detail("registry_unavailable", "the registry of hosts and systems is not open"))?;
    let path = if with_launches { Some(services.audit_path()?) } else { None };
    let facets = facets.clone();
    rt::spawn_blocking(move || {
        let launches = match path {
            Some(p) => crate::audit_view::launch_workspaces(&facets, &p).map_err(|e| ApiError::with("audit_unreadable", json!({ "detail": e.to_string() })))?,
            None => BTreeMap::new(),
        };
        Ok(Some(Arc::new(Scope::build(&registry, &id, &launches))))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

// ---- the start of an agent

/// The workspace a start names, checked: it must be live, and the registry and the knowledge base must be open (isolation must
/// not depend on a part that failed to open).
pub fn check_launch(running: &Running, workspace: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(id) = workspace.map(str::trim).filter(|w| !w.is_empty()) else { return Ok(None) };
    let (Some(registry), Some(_)) = (&running.systems, &running.kb) else {
        return Err(detail("workspace_unavailable", "the registry of hosts and systems or the knowledge base is not open"));
    };
    if !registry.workspace_tree().is_live(id) {
        return Err(ApiError::with("workspace_unknown", json!({ "workspace": id })));
    }
    Ok(Some(id.to_string()))
}

/// The record `agent_launch_workspace` of a start in a workspace. Not an error when the log cannot be written (the start
/// stands), as for the other records of the person's acts.
pub fn write_launch_record(services: &Services, running: &Running, conversation: &str, workspace: &str) {
    let name = running.systems.as_ref().map(|r| Places::of(r).named(workspace).name).unwrap_or_default();
    let ctx = Context { user_id: Some(services.user_label()), conversation: ConversationId::native(conversation).ok(), ..Context::default() };
    let data = json!({ "workspace": workspace, "name": name });
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: AGENT_LAUNCH_WORKSPACE.into(), data }) {
        eprintln!("[PartnerIT] the record {AGENT_LAUNCH_WORKSPACE} could not be written to the audit log: {e}");
    }
}

/// The workspace an issue's system is in now, for the start of an agent that is given the issue.
pub fn workspace_of_system(registry: &Registry, system: &str) -> Option<String> {
    Places::of(registry).system(system)
}

// ---- the commands

fn detail(code: &'static str, text: impl ToString) -> ApiError {
    ApiError::with(code, json!({ "detail": text.to_string() }))
}

fn local(services: &Services) -> Result<(Arc<Running>, Arc<Registry>), ApiError> {
    let running = services.require_login()?;
    let registry = running.systems.clone().ok_or_else(|| detail("registry_unavailable", "the registry of hosts and systems is not open"))?;
    Ok((running, registry))
}

fn append(services: &Services, running: &Running, record: Record) {
    let ctx = Context { user_id: Some(services.user_label()), system_id: record.system_id, host_id: record.host_id, ..Context::default() };
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: record.kind.into(), data: record.data }) {
        eprintln!("[PartnerIT] the record {} could not be written to the audit log: {e}", record.kind);
    }
}

/// Tells the page that the workspaces changed.
pub fn changed(services: &Services) {
    ui::emit(&**services.ui(), EVENT, ());
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    rt::spawn_blocking(f).await.map_err(|_| ApiError::new("unknown"))?
}

pub async fn workspaces_list(services: &Arc<Services>) -> Result<WorkspacesList, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (_, registry) = local(&services)?;
        Ok(list(&registry, !services.is_standalone()))
    })
    .await
}

pub async fn workspace_create(services: &Arc<Services>, name: String, parent: Option<String>) -> Result<WorkspaceRow, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (row, record) = create(&registry, &name, parent.as_deref(), &services.user_label())?;
        append(&services, &running, record);
        changed(&services);
        Ok(row)
    })
    .await
}

pub async fn workspace_rename(services: &Arc<Services>, id: String, name: String) -> Result<WorkspaceRow, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (row, record) = rename(&registry, &id, &name)?;
        if let Some(r) = record {
            append(&services, &running, r);
        }
        changed(&services);
        Ok(row)
    })
    .await
}

pub async fn workspace_move(services: &Arc<Services>, id: String, parent: Option<String>) -> Result<WorkspaceRow, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (row, record) = move_to(&registry, &id, parent.as_deref())?;
        if let Some(r) = record {
            append(&services, &running, r);
        }
        changed(&services);
        Ok(row)
    })
    .await
}

pub async fn workspace_delete_info(services: &Arc<Services>, id: String) -> Result<DeleteInfo, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        delete_info(&registry, &id, running.agents.views())
    })
    .await
}

pub async fn workspace_delete(services: &Arc<Services>, id: String, expected: Expected) -> Result<Deleted, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (done, record) = delete(&registry, &id, &services.user_label(), &expected)?;
        append(&services, &running, record);
        changed(&services);
        Ok(done)
    })
    .await
}

pub async fn registry_system_workspace_set(services: &Arc<Services>, system: String, workspace: Option<String>) -> Result<SystemHead, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (head, record) = set_system(&registry, &system, workspace.as_deref())?;
        if let Some(r) = record {
            append(&services, &running, r);
        }
        changed(&services);
        Ok(head)
    })
    .await
}

pub async fn registry_host_workspace_set(services: &Arc<Services>, host: String, workspace: Option<String>) -> Result<HostRow, ApiError> {
    let services = services.clone();
    blocking(move || {
        let (running, registry) = local(&services)?;
        let (row, record) = set_host(&registry, &host, workspace.as_deref())?;
        if let Some(r) = record {
            append(&services, &running, r);
        }
        changed(&services);
        Ok(row)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};

    const BY: &str = "alice.example";

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        Fixture { _dir: dir, registry }
    }

    fn host(registry: &Registry, n: u8, name: &str) -> Host {
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeFingerprint{n}")).unwrap();
        match registry.observe(&Evidence::new(&format!("{name}.example.test"), 22, Some(name), vec![fp])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        }
    }

    fn ws(f: &Fixture, name: &str, parent: Option<&str>) -> String {
        create(&f.registry, name, parent, BY).unwrap().0.id
    }

    fn system(f: &Fixture, name: &str, prefix: &str) -> String {
        f.registry.create_system(name, prefix, &[], BY).unwrap().id
    }

    fn code<T>(r: Result<T, ApiError>) -> (&'static str, Value) {
        let e = r.err().expect("an error was expected");
        (e.code, e.data)
    }

    #[test]
    fn the_refusals_of_the_contract_have_their_codes() {
        let f = fixture();
        let prod = ws(&f, "Production", None);
        let dev = ws(&f, "Development", None);
        // The same name under the same parent, ignoring case; another parent is free.
        let (c, d) = code(create(&f.registry, " production ", None, BY));
        assert_eq!((c, d["name"].as_str()), ("workspace_name_taken", Some("production")));
        ws(&f, "production", Some(&dev));
        // An unknown parent, and an unknown workspace to rename or delete.
        assert_eq!(code(create(&f.registry, "Staging", Some("no-such"), BY)).0, "workspace_unknown");
        assert_eq!(code(rename(&f.registry, "no-such", "X")).0, "workspace_unknown");
        assert_eq!(code(delete(&f.registry, "no-such", BY, &Expected::default())).0, "workspace_unknown");
        // A name that is empty or looks like a secret is the registry's invalid value, with its field.
        let (c, d) = code(create(&f.registry, "   ", None, BY));
        assert_eq!((c, d["field"].as_str()), ("registry_invalid", Some("workspace name")));
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let (c, d) = code(create(&f.registry, &format!("shop {token}"), None, BY));
        assert_eq!(c, "registry_invalid");
        assert!(!d.to_string().contains(&token));
        // A cycle: into itself and into a workspace below it.
        let child = ws(&f, "Web", Some(&prod));
        assert_eq!(code(move_to(&f.registry, &prod, Some(&prod))).0, "workspace_cycle");
        assert_eq!(code(move_to(&f.registry, &prod, Some(&child))).0, "workspace_cycle");
        // The limits: the depth.
        let mut at = dev.clone();
        let mut made = 2;
        while made <= partnerit_systems::MAX_WORKSPACE_DEPTH {
            at = ws(&f, &format!("level {made}"), Some(&at));
            made += 1;
        }
        let (c, d) = code(create(&f.registry, "too deep", Some(&at), BY));
        assert_eq!((c, d["most"].as_u64()), ("workspace_limit", Some(partnerit_systems::MAX_WORKSPACE_DEPTH as u64)));
        // A system or a host that is unknown, and a workspace that is unknown for a system.
        let s = system(&f, "Shop", "shop");
        assert_eq!(code(set_system(&f.registry, "no-such", Some(&prod))).0, "registry_unknown_system");
        assert_eq!(code(set_system(&f.registry, &s, Some("no-such"))).0, "workspace_unknown");
        assert_eq!(code(set_host(&f.registry, "no-such", Some(&prod))).0, "registry_unknown_host");
    }

    #[test]
    fn a_host_in_a_system_follows_it_and_the_refusal_names_the_systems() {
        let f = fixture();
        let prod = ws(&f, "Production", None);
        let h = host(&f.registry, 1, "web01");
        // A host in no system has a workspace of its own.
        let (row, record) = set_host(&f.registry, &h.id, Some(&prod)).unwrap();
        assert_eq!((row.own_workspace.as_deref(), row.workspaces.clone()), (Some(prod.as_str()), vec![prod.clone()]));
        assert_eq!(record.unwrap().kind, HOST_WORKSPACE_CHANGED);
        // The same value again changes nothing and writes no record.
        assert!(set_host(&f.registry, &h.id, Some(&prod)).unwrap().1.is_none());
        let shop = system(&f, "Shop", "shop");
        f.registry.assign(&h.id, &shop).unwrap();
        let (c, d) = code(set_host(&f.registry, &h.id, None));
        assert_eq!(c, "host_follows_systems");
        assert_eq!(d["systems"], json!([{ "id": shop, "name": "Shop" }]));
        // It follows the system now.
        set_system(&f.registry, &shop, Some(&prod)).unwrap();
        assert_eq!(Places::of(&f.registry).host(&h.id), vec![prod]);
    }

    #[test]
    fn deleting_moves_the_content_one_level_up_and_a_changed_content_refuses() {
        let f = fixture();
        let all = ws(&f, "All shops", None);
        let prod = ws(&f, "Production", Some(&all));
        let web = ws(&f, "Web", Some(&prod));
        let shop = system(&f, "Shop", "shop");
        set_system(&f.registry, &shop, Some(&prod)).unwrap();
        let h = host(&f.registry, 1, "web01");
        set_host(&f.registry, &h.id, Some(&prod)).unwrap();

        let info = delete_info(&f.registry, &prod, Vec::new()).unwrap();
        assert_eq!(info.workspace.path, ["All shops", "Production"]);
        assert_eq!(info.target.as_ref().map(|t| t.id.clone()), Some(all.clone()));
        assert_eq!(info.systems, [Member { id: shop.clone(), name: "Shop".into() }]);
        assert_eq!(info.hosts, [Member { id: h.id.clone(), name: "web01".into() }]);
        assert_eq!(info.children, [Member { id: web.clone(), name: "Web".into() }]);
        let seen = Expected { systems: vec![shop.clone()], hosts: vec![h.id.clone()], children: vec![web.clone()] };

        // Something comes in after the person looked: nothing happens, and the workspace is still there.
        let late = system(&f, "Late", "late");
        set_system(&f.registry, &late, Some(&prod)).unwrap();
        assert_eq!(code(delete(&f.registry, &prod, BY, &seen)).0, "workspace_changed");
        assert!(row_of(&f.registry, &prod).is_some());
        assert_eq!(Places::of(&f.registry).system(&late).as_deref(), Some(prod.as_str()));

        // With what is there now, it goes: every member is read one level up, and the record has the numbers.
        let seen = Expected { systems: vec![shop.clone(), late.clone()], ..seen };
        let (done, record) = delete(&f.registry, &prod, BY, &seen).unwrap();
        assert_eq!(done.target.as_ref().map(|t| t.id.clone()), Some(all.clone()));
        assert_eq!(record.kind, WORKSPACE_DELETED);
        assert_eq!((record.data["systems"].as_u64(), record.data["hosts"].as_u64(), record.data["children"].as_u64()), (Some(2), Some(1), Some(1)));
        assert_eq!(record.data["moved_to_name"], json!("All shops"));
        let places = Places::of(&f.registry);
        assert_eq!(places.system(&shop).as_deref(), Some(all.as_str()));
        assert_eq!(places.system(&late).as_deref(), Some(all.as_str()));
        assert_eq!(places.own(&h.id).as_deref(), Some(all.as_str()));
        let listed = list(&f.registry, true);
        let rows: Vec<(&str, Option<&str>)> = listed.workspaces.iter().map(|r| (r.name.as_str(), r.parent.as_deref())).collect();
        assert_eq!(rows, [("All shops", None), ("Web", Some(all.as_str()))]);
        assert_eq!(listed.workspaces[0].systems, 2);

        // A top-level workspace goes to "No workspace".
        let (done, _) = delete(&f.registry, &all, BY, &Expected { systems: vec![shop.clone(), late.clone()], hosts: vec![h.id.clone()], children: vec![web] }).unwrap();
        assert!(done.target.is_none());
        let listed = list(&f.registry, true);
        assert_eq!((listed.none.systems, listed.none.hosts), (2, 1));
    }

    #[test]
    fn the_list_is_in_tree_order_with_the_counts_of_direct_members() {
        let f = fixture();
        let b = ws(&f, "Beta", None);
        let a = ws(&f, "alpha", None);
        let a2 = ws(&f, "Second", Some(&a));
        let a1 = ws(&f, "First", Some(&a));
        let s = system(&f, "Shop", "shop");
        set_system(&f.registry, &s, Some(&a1)).unwrap();
        let listed = list(&f.registry, false);
        let order: Vec<&str> = listed.workspaces.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(order, [a.as_str(), a1.as_str(), a2.as_str(), b.as_str()], "by name, a workspace before those under it");
        let first = &listed.workspaces[1];
        assert_eq!((first.path.clone(), first.parent.as_deref(), first.systems, first.hosts, first.children), (vec!["alpha".to_string(), "First".into()], Some(a.as_str()), 1, 0, 0));
        assert_eq!(listed.workspaces[0].children, 2);
        assert_eq!(listed.workspaces[0].systems, 0, "direct members only");
        assert!(!listed.shared);
    }

    #[test]
    fn a_scope_holds_the_nested_workspaces_systems_hosts_addresses_and_conversations() {
        let f = fixture();
        let a = ws(&f, "A", None);
        let a_sub = ws(&f, "Sub", Some(&a));
        let b = ws(&f, "B", None);
        let (in_a, in_sub, in_b, loose) = (system(&f, "One", "one"), system(&f, "Two", "two"), system(&f, "Three", "three"), system(&f, "Four", "four"));
        set_system(&f.registry, &in_a, Some(&a)).unwrap();
        set_system(&f.registry, &in_sub, Some(&a_sub)).unwrap();
        set_system(&f.registry, &in_b, Some(&b)).unwrap();
        let (h_a, h_sub, h_own, h_b, h_none) = (host(&f.registry, 1, "ha"), host(&f.registry, 2, "hs"), host(&f.registry, 3, "ho"), host(&f.registry, 4, "hb"), host(&f.registry, 5, "hn"));
        f.registry.assign(&h_a.id, &in_a).unwrap();
        f.registry.assign(&h_sub.id, &in_sub).unwrap();
        f.registry.assign(&h_b.id, &in_b).unwrap();
        f.registry.assign(&h_none.id, &loose).unwrap();
        set_host(&f.registry, &h_own.id, Some(&a_sub)).unwrap();
        let launches: BTreeMap<String, String> = [("conv-a".to_string(), a.clone()), ("conv-sub".into(), a_sub.clone()), ("conv-b".into(), b.clone())].into();

        let scope = Scope::build(&f.registry, &a, &launches);
        assert!(scope.has_system(&in_a) && scope.has_system(&in_sub), "the sub-workspace is included");
        assert!(!scope.has_system(&in_b) && !scope.has_system(&loose), "another workspace and none are outside");
        assert!(scope.has_system(&format!("system:{in_a}")), "the prefix of a reference is read");
        for h in [&h_a, &h_sub, &h_own] {
            assert!(scope.has_host(&h.id), "{}", h.id);
        }
        assert!(!scope.has_host(&h_b.id) && !scope.has_host(&h_none.id));
        assert!(scope.has_address("ha.example.test:22") && scope.has_address("HA.example.test") && !scope.has_address("hb.example.test"));
        assert!(scope.has_conversation("conv-a") && scope.has_conversation("conv-sub") && !scope.has_conversation("conv-b"));
        assert!(scope.holds(None, None, Some("conv-sub")) && scope.holds(Some(&in_sub), None, None) && !scope.holds(None, None, None));

        // The scope of the sub-workspace alone does not hold the parent's.
        let sub = Scope::build(&f.registry, &a_sub, &launches);
        assert!(sub.has_system(&in_sub) && !sub.has_system(&in_a) && !sub.has_conversation("conv-a"));

        // An unknown workspace holds nothing: it never means everything.
        let none = Scope::build(&f.registry, "no-such", &launches);
        assert!(!none.has_system(&in_a) && !none.has_host(&h_a.id) && !none.has_conversation("conv-a"));

        // A deleted workspace keeps its content in the scope of what it was.
        let (_, _) = delete(&f.registry, &a_sub, BY, &Expected { systems: vec![in_sub.clone()], hosts: vec![h_own.id.clone()], children: vec![] }).unwrap();
        let after = Scope::build(&f.registry, &a_sub, &launches);
        assert!(after.has_system(&in_sub), "the members keep their stored identifier");
    }

    #[test]
    fn a_system_moved_out_leaves_the_scope_with_the_next_read() {
        let f = fixture();
        let a = ws(&f, "A", None);
        let s = system(&f, "Shop", "shop");
        let (head, record) = set_system(&f.registry, &s, Some(&a)).unwrap();
        assert_eq!(head.workspace.as_deref(), Some(a.as_str()));
        let record = record.unwrap();
        assert_eq!((record.kind, record.system_id.as_deref()), (SYSTEM_WORKSPACE_CHANGED, Some(s.as_str())));
        assert_eq!((&record.data["before"], &record.data["after_name"]), (&Value::Null, &json!("A")));
        assert!(Scope::build(&f.registry, &a, &BTreeMap::new()).has_system(&s));
        let (head, record) = set_system(&f.registry, &s, None).unwrap();
        assert_eq!(head.workspace, None);
        assert_eq!(record.unwrap().data["before_name"], json!("A"));
        assert!(!Scope::build(&f.registry, &a, &BTreeMap::new()).has_system(&s));
    }

    #[test]
    fn every_change_of_the_person_has_its_record() {
        let f = fixture();
        let (row, created) = create(&f.registry, "Production", None, BY).unwrap();
        assert_eq!((created.kind, &created.data["name"], &created.data["parent"]), (WORKSPACE_CREATED, &json!("Production"), &Value::Null));
        let other = ws(&f, "Other", None);
        let (_, renamed) = rename(&f.registry, &row.id, "Live").unwrap();
        let renamed = renamed.unwrap();
        assert_eq!((renamed.kind, &renamed.data["name_before"], &renamed.data["name_after"]), (WORKSPACE_RENAMED, &json!("Production"), &json!("Live")));
        assert!(rename(&f.registry, &row.id, "Live").unwrap().1.is_none(), "the same name writes nothing");
        let (_, moved) = move_to(&f.registry, &row.id, Some(&other)).unwrap();
        let moved = moved.unwrap();
        assert_eq!((moved.kind, &moved.data["parent_before"], &moved.data["parent_after_name"]), (WORKSPACE_MOVED, &Value::Null, &json!("Other")));
        assert!(move_to(&f.registry, &row.id, Some(&other)).unwrap().1.is_none());
    }
}
